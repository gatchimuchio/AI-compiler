package aic;

import aic.R8GuardChannel.Ref;
import aic.R8HostProviders.PinnedFile;
import java.io.IOException;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.*;
import jdk.incubator.foreign.*;

/** Root-relative Win32 file endpoint. Native file handles remain inside the service backend. */
final class R8WindowsRootedIdentity {
    private static final MemoryAddress NULL=MemoryAddress.NULL;
    private static final int ATTR=0x80,READ_DATA=1,WRITE_DATA=2,APPEND_DATA=4,DELETE_ACCESS=0x10000,TRAVERSE=0x20,SYNCHRONIZE=0x100000,SHARE_READ=1,SHARE_WRITE=2,SHARE_DELETE=4,FILE_OPEN=1,FILE_CREATE=2;
    private static final int DIRECTORY=1,NON_DIRECTORY=0x40,SYNCHRONOUS=0x20,OPEN_REPARSE=0x200000,OBJ_DONT_REPARSE=0x1000;
    private static final int FILE_DISPOSITION_INFO_EX=21,FILE_DISPOSITION_DELETE=1,FILE_DISPOSITION_POSIX_SEMANTICS=2;
    private static final int ATTRIBUTE_DIRECTORY=0x10,ATTRIBUTE_DEVICE=0x40,ATTRIBUTE_REPARSE=0x400;
    private static final int TOKEN_QUERY=0x8,TOKEN_USER=1,ERROR_INSUFFICIENT_BUFFER=122,ACL_REVISION=2,SECURITY_DESCRIPTOR_REVISION=1;
    private static final int DACL_PROTECTED=0x1000,FILE_ALL_ACCESS=0x001F01FF,OWNER_DACL_SECURITY_INFORMATION=5;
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
    private final MethodHandle rootOpen,relativeOpen,information,close,lastError,readFile,writeFile,setFilePointer,setEndOfFile,flushFileBuffers,setFileInformation;
    private final MethodHandle getCurrentProcess,openProcessToken,getTokenInformation,isValidSid,getLengthSid,initializeSecurityDescriptor,initializeAcl,
            addAccessAllowedAce,setSecurityDescriptorOwner,setSecurityDescriptorDacl,setSecurityDescriptorControl,getKernelObjectSecurity,
            getSecurityDescriptorOwner,getSecurityDescriptorDacl,getSecurityDescriptorControl,getAclInformation,getAce;
    private final List<Held> unresolved=new ArrayList<>();
    private volatile boolean unknown;

    R8WindowsRootedIdentity(Map<String,PinnedFile> approved,R8Product.Target target,long maximumPinBytes,R8SymbolJson.Checkpoint check)throws IOException{
        pins=Map.copyOf(approved);String architecture=System.getProperty("os.arch","").toLowerCase(Locale.ROOT);
        need(R8Product.Host.current()==R8Product.Host.WINDOWS&&((target==R8Product.Target.T_WX&&Set.of("amd64","x86_64").contains(architecture))||(target==R8Product.Target.T_WA&&Set.of("arm64","aarch64").contains(architecture))),"Actual matching Windows identity ABI absent");
        PinnedFile kernel=pins.get("kernel32.dll"),ntdll=pins.get("ntdll.dll"),advapi=pins.get("advapi32.dll");
        need(kernel!=null&&ntdll!=null&&advapi!=null,"Actual approved Kernel32/Ntdll/Advapi pins required for rooted identity");
        need(I.byteSize()==4&&P.byteSize()==8&&CLinker.C_LONG.byteSize()==4,"Actual Windows native layout differs");
        R8FileIdentity.bindWindows(kernel.path(),kernel.sha256());for(var pin:pins.entrySet())verifyPin(pin.getKey(),pin.getValue(),maximumPinBytes,check);
        System.load(ntdll.path().toString());System.load(advapi.path().toString());
        Map<String,MemoryAddress> addresses=new LinkedHashMap<>();
        MethodHandle getModule=bind(addresses,"GetModuleHandleExW",I,I,P,P),moduleName=bind(addresses,"GetModuleFileNameW",I,P,P,I);
        rootOpen=bind(addresses,"CreateFileW",P,P,I,I,P,I,I,P);
        relativeOpen=bind(addresses,"NtCreateFile",I,P,I,P,P,P,I,I,I,I,P,I);
        information=bind(addresses,"GetFileInformationByHandleEx",I,P,I,P,I);close=bind(addresses,"CloseHandle",I,P);lastError=bind(addresses,"GetLastError",I);
        readFile=bind(addresses,"ReadFile",I,P,P,I,P,P);writeFile=bind(addresses,"WriteFile",I,P,P,I,P,P);
        setFilePointer=bind(addresses,"SetFilePointerEx",I,P,P,P,I);setEndOfFile=bind(addresses,"SetEndOfFile",I,P);
        flushFileBuffers=bind(addresses,"FlushFileBuffers",I,P);setFileInformation=bind(addresses,"SetFileInformationByHandle",I,P,I,P,I);
        getCurrentProcess=bind(addresses,"GetCurrentProcess",P);openProcessToken=bind(addresses,"OpenProcessToken",I,P,I,P);
        getTokenInformation=bind(addresses,"GetTokenInformation",I,P,I,P,I,P);isValidSid=bind(addresses,"IsValidSid",I,P);getLengthSid=bind(addresses,"GetLengthSid",I,P);
        initializeSecurityDescriptor=bind(addresses,"InitializeSecurityDescriptor",I,P,I);initializeAcl=bind(addresses,"InitializeAcl",I,P,I,I);
        addAccessAllowedAce=bind(addresses,"AddAccessAllowedAce",I,P,I,I,P);setSecurityDescriptorOwner=bind(addresses,"SetSecurityDescriptorOwner",I,P,P,I);
        setSecurityDescriptorDacl=bind(addresses,"SetSecurityDescriptorDacl",I,P,I,P,I);setSecurityDescriptorControl=bind(addresses,"SetSecurityDescriptorControl",I,P,CLinker.C_SHORT,CLinker.C_SHORT);
        getKernelObjectSecurity=bind(addresses,"GetKernelObjectSecurity",I,P,I,P,I,P);getSecurityDescriptorOwner=bind(addresses,"GetSecurityDescriptorOwner",I,P,P,P);
        getSecurityDescriptorDacl=bind(addresses,"GetSecurityDescriptorDacl",I,P,P,P,P);getSecurityDescriptorControl=bind(addresses,"GetSecurityDescriptorControl",I,P,P,P);
        getAclInformation=bind(addresses,"GetAclInformation",I,P,P,I,I);getAce=bind(addresses,"GetAce",I,P,I,P);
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
        Class<?>[] types=Arrays.stream(args).map(layout->layout.equals(P)?MemoryAddress.class:layout.equals(CLinker.C_SHORT)?short.class:int.class).toArray(Class<?>[]::new);
        return CLinker.getInstance().downcallHandle(address,MethodType.methodType(result.equals(P)?MemoryAddress.class:int.class,types),FunctionDescriptor.of(result,args));
    }
    private static int callInt(MethodHandle call,Object... args)throws IOException{try{return (int)call.invokeWithArguments(args);}catch(Throwable failure){throw new IOException("Actual Windows identity endpoint invocation unresolved",failure);}}
    private static MemoryAddress callPointer(MethodHandle call,Object... args)throws IOException{try{return (MemoryAddress)call.invokeWithArguments(args);}catch(Throwable failure){throw new IOException("Actual Windows identity endpoint invocation unresolved",failure);}}
    private static MemorySegment mem(long bytes,long alignment,ResourceScope scope){return MemorySegment.allocateNative(bytes,alignment,scope).fill((byte)0);}
    private static boolean valid(MemoryAddress handle){return handle!=null&&!handle.equals(NULL)&&handle.toRawLongValue()!=-1L;}
    private static BigInteger word(MemoryAddress address){return new BigInteger(Long.toUnsignedString(address.toRawLongValue()));}
    private static boolean within(MemorySegment region,MemoryAddress pointer,long bytes){
        BigInteger base=word(region.address()),at=word(pointer);
        return bytes>0&&at.compareTo(base)>=0&&at.add(BigInteger.valueOf(bytes)).compareTo(base.add(BigInteger.valueOf(region.byteSize())))<=0;
    }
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
        return openRelative(parent,component,ATTR|SYNCHRONIZE|(directory?TRAVERSE:0),SHARE_READ,FILE_OPEN,
                OPEN_REPARSE|SYNCHRONOUS|(directory?DIRECTORY:NON_DIRECTORY),MemoryAddress.NULL);
    }
    private Opened openRelative(MemoryAddress parent,String component,int desiredAccess,int shareAccess,int disposition,
                                int options,MemoryAddress securityDescriptor)throws IOException{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            // Exact adopted LLP64 UNICODE_STRING, OBJECT_ATTRIBUTES, IO_STATUS_BLOCK.
            MemorySegment name=wide(component,scope),unicode=mem(16,8,scope),attributes=mem(48,8,scope),io=mem(16,8,scope),out=mem(8,8,scope);
            MemoryAccess.setShortAtOffset(unicode,0,(short)(component.length()*2));MemoryAccess.setShortAtOffset(unicode,2,(short)((component.length()+1)*2));MemoryAccess.setAddressAtOffset(unicode,8,name.address());
            MemoryAccess.setIntAtOffset(attributes,0,48);MemoryAccess.setAddressAtOffset(attributes,8,parent);MemoryAccess.setAddressAtOffset(attributes,16,unicode.address());MemoryAccess.setIntAtOffset(attributes,24,OBJ_DONT_REPARSE);MemoryAccess.setAddressAtOffset(attributes,32,securityDescriptor);
            MemoryAccess.setIntAtOffset(io,0,0x7fffffff);MemoryAccess.setLongAtOffset(io,8,-1);
            final int status;try{status=callInt(relativeOpen,out.address(),desiredAccess,attributes.address(),io.address(),NULL,0x80,shareAccess,disposition,options,MemoryAddress.NULL,0);}
            catch(IOException failure){unknown=true;MemoryAddress possible=MemoryAccess.getAddress(out);if(valid(possible))unresolved.add(new Held(possible,component,null,new Status("NtCreateFile",null,null,null)));throw failure;}
            MemoryAddress h=MemoryAccess.getAddress(out);int finalStatus=MemoryAccess.getIntAtOffset(io,0);long info=MemoryAccess.getLongAtOffset(io,8);Status actual=new Status("NtCreateFile",hex(status),finalStatus==0x7fffffff?null:hex(finalStatus),info==-1?null:Long.toUnsignedString(info));
            long expectedInfo=disposition==FILE_CREATE?2:1;
            if(status==0&&finalStatus==0&&info==expectedInfo&&valid(h))return new Opened(h,actual);
            if(status<0&&!valid(h))throw new NativeFailure("Actual rooted relative open rejected",actual,false);
            if(valid(h))unresolved.add(new Held(h,component,null,actual));unknown=true;throw new NativeFailure("Actual rooted relative open outcome unresolved",actual,true);
        }
    }
    /** Construct an explicit protected owner-only DACL before the atomic relative create. */
    private MemorySegment ownerOnlySecurityDescriptor(ResourceScope scope)throws IOException{
        MemorySegment processToken=mem(8,8,scope),required=mem(4,4,scope);
        MemoryAddress process=callPointer(getCurrentProcess);need(callInt(openProcessToken,process,TOKEN_QUERY,processToken.address())!=0,"Actual Windows process token query access unavailable");
        MemoryAddress token=MemoryAccess.getAddress(processToken);need(valid(token),"Actual Windows process token handle unavailable");
        MemorySegment sid;
        try{
            int result=callInt(getTokenInformation,token,TOKEN_USER,NULL,0,required.address());
            need(result==0&&callInt(lastError)==ERROR_INSUFFICIENT_BUFFER,"Actual Windows TokenUser extent query differs");
            int bytes=MemoryAccess.getInt(required);need(bytes>=16&&bytes<=4096,"Actual Windows TokenUser extent exceeds its bound");
            MemorySegment user=mem(bytes,8,scope),returned=mem(4,4,scope);
            need(callInt(getTokenInformation,token,TOKEN_USER,user.address(),bytes,returned.address())!=0
                    &&MemoryAccess.getInt(returned)==bytes,"Actual Windows TokenUser readback differs");
            MemoryAddress sidAddress=MemoryAccess.getAddress(user);need(valid(sidAddress)&&callInt(isValidSid,sidAddress)!=0,"Actual Windows owner SID is invalid");
            int sidBytes=callInt(getLengthSid,sidAddress);need(sidBytes>=8&&sidBytes<=1024,"Actual Windows owner SID extent exceeds its bound");
            sid=mem(sidBytes,4,scope);sid.copyFrom(sidAddress.asSegment(sidBytes,scope));
            need(callInt(close,token)!=0,"Actual Windows process token handle retirement unavailable");
        }catch(IOException|RuntimeException failure){
            try{if(valid(token))callInt(close,token);}catch(IOException closeFailure){failure.addSuppressed(closeFailure);}throw failure;
        }
        MemorySegment acl=mem(16L+sid.byteSize(),4,scope),descriptor=mem(40,8,scope);
        need(callInt(initializeAcl,acl.address(),Math.toIntExact(acl.byteSize()),ACL_REVISION)!=0
                &&callInt(addAccessAllowedAce,acl.address(),ACL_REVISION,FILE_ALL_ACCESS,sid.address())!=0,
                "Actual Windows exact owner-only file ACL construction unavailable");
        need(callInt(initializeSecurityDescriptor,descriptor.address(),SECURITY_DESCRIPTOR_REVISION)!=0
                &&callInt(setSecurityDescriptorOwner,descriptor.address(),sid.address(),0)!=0
                &&callInt(setSecurityDescriptorDacl,descriptor.address(),1,acl.address(),0)!=0
                &&callInt(setSecurityDescriptorControl,descriptor.address(),(short)DACL_PROTECTED,(short)DACL_PROTECTED)!=0,
                "Actual Windows protected owner-only file descriptor construction unavailable");
        return descriptor;
    }
    /** Confirm the created handle carries the explicit protected owner-only DACL supplied at birth. */
    private void verifyOwnerOnlySecurity(MemoryAddress handle)throws IOException{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment required=mem(4,4,scope);
            need(callInt(getKernelObjectSecurity,handle,OWNER_DACL_SECURITY_INFORMATION,NULL,0,required.address())==0
                    &&callInt(lastError)==ERROR_INSUFFICIENT_BUFFER,"Actual Windows file security descriptor size observation differs");
            int bytes=MemoryAccess.getInt(required);need(bytes>=20&&bytes<=4096,"Actual Windows file security descriptor exceeds its bound");
            MemorySegment descriptor=mem(bytes,8,scope),ownerOut=mem(8,8,scope),ownerDefault=mem(4,4,scope),control=mem(4,4,scope),revision=mem(4,4,scope);
            need(callInt(getKernelObjectSecurity,handle,OWNER_DACL_SECURITY_INFORMATION,descriptor.address(),bytes,required.address())!=0
                    &&callInt(getSecurityDescriptorOwner,descriptor.address(),ownerOut.address(),ownerDefault.address())!=0,
                    "Actual Windows created-file owner descriptor unavailable");
            MemoryAddress owner=MemoryAccess.getAddress(ownerOut);need(valid(owner)&&within(descriptor,owner,8)&&callInt(isValidSid,owner)!=0,
                    "Actual Windows created-file owner SID is outside its descriptor");
            need(MemoryAccess.getInt(ownerDefault)==0,"Actual Windows created-file owner was defaulted");
            int sidBytes=callInt(getLengthSid,owner);need(sidBytes>=8&&sidBytes<=1024&&within(descriptor,owner,sidBytes),
                    "Actual Windows created-file owner SID extent differs");byte[] expectedOwner=owner.asSegment(sidBytes,scope).toByteArray();
            need(callInt(getSecurityDescriptorControl,descriptor.address(),control.address(),revision.address())!=0
                    &&MemoryAccess.getInt(revision)==SECURITY_DESCRIPTOR_REVISION
                    &&(Short.toUnsignedInt(MemoryAccess.getShort(control))&DACL_PROTECTED)!=0,
                    "Actual Windows created-file DACL is not protected");
            MemorySegment present=mem(4,4,scope),aclOut=mem(8,8,scope),aclDefault=mem(4,4,scope);
            need(callInt(getSecurityDescriptorDacl,descriptor.address(),present.address(),aclOut.address(),aclDefault.address())!=0
                    &&MemoryAccess.getInt(present)!=0&&MemoryAccess.getInt(aclDefault)==0,
                    "Actual Windows created-file DACL presence differs");
            MemoryAddress acl=MemoryAccess.getAddress(aclOut);need(valid(acl)&&within(descriptor,acl,8),"Actual Windows created-file DACL is outside its descriptor");
            MemorySegment aclInfo=mem(12,4,scope);need(callInt(getAclInformation,acl,aclInfo.address(),12,2)!=0&&MemoryAccess.getInt(aclInfo)==1,
                    "Actual Windows created-file DACL has unexpected ACE count");
            MemorySegment aceOut=mem(8,8,scope);need(callInt(getAce,acl,0,aceOut.address())!=0,"Actual Windows created-file owner ACE unavailable");
            MemoryAddress ace=MemoryAccess.getAddress(aceOut);need(valid(ace)&&within(descriptor,ace,8),"Actual Windows owner ACE is outside its descriptor");
            MemorySegment header=ace.asSegment(8,scope);int aceBytes=Short.toUnsignedInt(MemoryAccess.getShortAtOffset(header,2));
            need(MemoryAccess.getByte(header)==0&&MemoryAccess.getByteAtOffset(header,1)==0&&aceBytes==8+sidBytes
                    &&within(descriptor,ace,aceBytes)&&MemoryAccess.getIntAtOffset(header,4)==FILE_ALL_ACCESS,
                    "Actual Windows created-file owner ACE rights or shape differ");
            MemoryAddress aceSid=ace.addOffset(8);need(callInt(isValidSid,aceSid)!=0&&Arrays.equals(expectedOwner,aceSid.asSegment(sidBytes,scope).toByteArray()),
                    "Actual Windows created-file owner SID differs from its sole DACL principal");
        }
    }
    private record FileState(FileId identity,long size,long links){}
    private FileState fileState(MemoryAddress handle)throws IOException{
        FileId id=identity(handle,false);
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment standard=mem(24,8,scope);if(callInt(information,handle,1,standard.address(),24)==0)throw winFailure("FileStandardInfo");
            long size=MemoryAccess.getLongAtOffset(standard,8),links=Integer.toUnsignedLong(MemoryAccess.getIntAtOffset(standard,16));
            boolean directory=MemoryAccess.getByteAtOffset(standard,21)!=0;
            need(size>=0&&links>0&&!directory,"Actual rooted file size, link count or kind differs");return new FileState(id,size,links);
        }
    }
    private long moveCursor(MemoryAddress handle,long distance,int origin)throws IOException{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment input=mem(Long.BYTES,8,scope),output=mem(Long.BYTES,8,scope);MemoryAccess.setLong(input,distance);
            if(callInt(setFilePointer,handle,input.address(),output.address(),origin)==0)throw winFailure("SetFilePointerEx");
            long at=MemoryAccess.getLong(output);need(at>=0,"Actual Windows file cursor is negative");return at;
        }
    }
    private static long rawStatus(NativeFailure failure){
        if(failure.status==null||failure.status.nativeStatus()==null)return 0;
        String value=failure.status.nativeStatus();try{return Long.parseUnsignedLong(value.startsWith("0x")?value.substring(2):value,16);}catch(NumberFormatException invalid){return 0;}
    }

    /** One rooted content handle plus the retained root/parent chain. The file handle is never exported. */
    final class ServiceFile {
        private final Path root;private final String rootIdentity,pathSha256,fileSlot,finalName;
        private final byte[] relative;private final R8NativeServiceEffectBackend.OpenMode mode;
        private final List<Held> chain;private final FileId fileIdentity;private MemoryAddress content;
        private boolean closed,uncertain;
        private ServiceFile(Path root,String rootIdentity,byte[] relative,String fileSlot,String finalName,
                            R8NativeServiceEffectBackend.OpenMode mode,List<Held> chain,MemoryAddress content,FileId fileIdentity){
            this.root=root;this.rootIdentity=rootIdentity;this.relative=relative.clone();pathSha256=Archive.sha256(relative);this.fileSlot=fileSlot;this.finalName=finalName;
            this.mode=mode;this.chain=List.copyOf(chain);this.content=content;this.fileIdentity=fileIdentity;
        }
        synchronized Map<String,Object> verify()throws IOException{
            need(!closed&&!uncertain&&!unknown&&valid(content),"Actual Windows rooted file handle is closed or unresolved");
            verifyChain(chain);need(rootIdentity.equals(R8Policy.stableDirectoryIdentity(root)),"Actual Windows ROOT identity changed while file handle was held");
            FileState actual=fileState(content);need(fileIdentity.equals(actual.identity())&&chain.get(chain.size()-1).identity().equals(identity(chain.get(chain.size()-1).handle(),true))
                    &&fileIdentity.equals(observeName(chain.get(chain.size()-1).handle(),finalName)),"Actual Windows opened file or retained parent identity changed");
            return Json.obj("actual_file_identity",actual.identity().wire(),"actual_file_size",Long.toString(actual.size()),"actual_file_links",Long.toString(actual.links()),
                    "actual_root_file_identity",chain.get(0).identity().wire(),"actual_parent_file_identity",chain.get(chain.size()-1).identity().wire(),
                    "actual_file_slot",fileSlot,"actual_path_sha256",pathSha256,"actual_root_identity",rootIdentity);
        }
        synchronized long cursor()throws IOException{
            Map<String,Object> observed=verify();
            // FILE_APPEND_DATA handles append every write at EOF and do not
            // have the generic read/write access required by SetFilePointerEx.
            return mode==R8NativeServiceEffectBackend.OpenMode.APPEND_EXISTING
                    ?Long.parseLong(Json.text(observed.get("actual_file_size"))):moveCursor(content,0,1);
        }
        synchronized byte[] read(int maximum)throws IOException{
            need(mode==R8NativeServiceEffectBackend.OpenMode.OPEN_EXISTING_R||mode==R8NativeServiceEffectBackend.OpenMode.OPEN_EXISTING_RW,
                    "Actual Windows file handle has no read authority");
            need(maximum>=0,"Actual Windows read extent is negative");if(maximum==0){verify();return new byte[0];}
            verify();FileState before=fileState(content);long cursorBefore=cursor();
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                MemorySegment output=mem(maximum,8,scope),count=mem(Integer.BYTES,4,scope);
                if(callInt(readFile,content,output.address(),maximum,count.address(),MemoryAddress.NULL)==0)throw winFailure("ReadFile");
                long actual=Integer.toUnsignedLong(MemoryAccess.getInt(count));need(actual<=maximum,"Actual Windows read exceeded its admitted extent");
                byte[] bytes=output.asSlice(0,actual).toByteArray();verify();return bytes;
            }catch(NativeFailure failure){
                boolean unchanged=false;try{FileState after=fileState(content);long cursorAfter=cursor();
                    unchanged=fileIdentity.equals(after.identity())&&before.size()==after.size()&&cursorBefore==cursorAfter;
                }catch(IOException|RuntimeException observed){failure.addSuppressed(observed);}
                if(unchanged)throw failure;
                uncertain=true;throw failure;
            }catch(IOException|RuntimeException failure){uncertain=true;throw failure;}
        }
        synchronized long write(byte[] bytes)throws IOException{
            Objects.requireNonNull(bytes);need(mode!=R8NativeServiceEffectBackend.OpenMode.OPEN_EXISTING_R,"Actual Windows file handle has no write authority");
            verify();FileState before=fileState(content);long cursorBefore=cursor();
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                MemorySegment input=mem(Math.max(1,bytes.length),8,scope),count=mem(Integer.BYTES,4,scope);
                if(bytes.length>0)input.asSlice(0,bytes.length).copyFrom(MemorySegment.ofArray(bytes));
                if(callInt(writeFile,content,input.address(),bytes.length,count.address(),MemoryAddress.NULL)==0)throw winFailure("WriteFile");
                long actual=Integer.toUnsignedLong(MemoryAccess.getInt(count));need(actual<=bytes.length,"Actual Windows write exceeded its admitted extent");verify();return actual;
            }catch(NativeFailure failure){
                boolean unchanged=false;try{FileState after=fileState(content);long cursorAfter=cursor();
                    unchanged=fileIdentity.equals(after.identity())&&before.size()==after.size()&&cursorBefore==cursorAfter;
                }catch(IOException|RuntimeException observed){failure.addSuppressed(observed);}
                if(unchanged)throw failure;
                uncertain=true;throw failure;
            }catch(IOException|RuntimeException failure){uncertain=true;throw failure;}
        }
        synchronized long seek(long offset,R8NativeServiceEffectBackend.Origin origin)throws IOException{
            Objects.requireNonNull(origin);need(mode!=R8NativeServiceEffectBackend.OpenMode.APPEND_EXISTING,"Actual Windows append-only handle is not seekable");
            verify();int method=switch(origin){case BEGIN->0;case CURRENT->1;case END->2;};long result=moveCursor(content,offset,method);verify();return result;
        }
        synchronized Map<String,Object> truncate()throws IOException{
            need(mode==R8NativeServiceEffectBackend.OpenMode.TRUNCATE_EXISTING_W,"Actual Windows open mode does not permit truncation");
            verify();long before=fileState(content).size();moveCursor(content,0,0);
            if(callInt(setEndOfFile,content)==0)throw winFailure("SetEndOfFile");
            FileState after=fileState(content);need(after.identity().equals(fileIdentity)&&after.size()==0,"Actual Windows truncate readback differs");verify();
            return Json.obj("actual_file_size_before",Long.toString(before),"actual_file_size_after","0","actual_truncate_completed",true);
        }
        synchronized Map<String,Object> flush()throws IOException{
            Map<String,Object> before=verify();long cursor=cursor();if(callInt(flushFileBuffers,content)==0)throw winFailure("FlushFileBuffers");
            Map<String,Object> after=verify();need(Objects.equals(before.get("actual_file_identity"),after.get("actual_file_identity"))&&cursor==cursor(),"Actual Windows flush identity or cursor changed");
            return Json.obj("actual_file_identity",after.get("actual_file_identity"),"actual_cursor_before",Long.toString(cursor),"actual_cursor_after",Long.toString(cursor),"actual_flush_completed",true);
        }
        synchronized List<Map<String,Object>> close()throws IOException{
            need(!closed&&!uncertain&&valid(content),"Actual Windows file handle retirement is unresolved");closed=true;
            MemoryAddress selected=content;content=MemoryAddress.NULL;
            if(callInt(R8WindowsRootedIdentity.this.close,selected)==0){uncertain=true;unresolved.add(new Held(selected,finalName,fileIdentity,new Status("CloseHandle",null,null,null)));throw winFailure("CloseHandle(file)");}
            return closeChain(new ArrayList<>(chain));
        }
        synchronized boolean closed(){return closed&&!uncertain;}
        synchronized R8NativeServiceEffectBackend.OpenMode mode(){return mode;}
        synchronized FileId fileIdentity(){return fileIdentity;}
        synchronized String fileSlot(){return fileSlot;}
        synchronized String pathSha256(){return pathSha256;}
        synchronized Path root(){return root;}
        synchronized String rootIdentity(){return rootIdentity;}
        synchronized byte[] relative(){return relative.clone();}
    }

    private FileId observeName(MemoryAddress parent,String component)throws IOException{
        Opened opened=openRelative(parent,component,false);try{return identity(opened.handle(),false);}
        finally{if(callInt(close,opened.handle())==0){unknown=true;unresolved.add(new Held(opened.handle(),component,null,opened.status()));throw winFailure("CloseHandle(name verification)");}}
    }

    synchronized ServiceFile openService(R8Policy.Grant grant,String operation,R8EffectBroker.EffectKey effect,
            R8NativeEntryInput.Source source,R8EffectBroker.FileAllowance allowance,byte[] path,
            R8NativeServiceEffectBackend.OpenMode mode,R8NativeServiceEffectBackend.OpenAdmission expected,
            R8SymbolJson.Checkpoint check)throws IOException{
        Objects.requireNonNull(grant);Objects.requireNonNull(effect);Objects.requireNonNull(source);Objects.requireNonNull(allowance);Objects.requireNonNull(mode);Objects.requireNonNull(expected);Objects.requireNonNull(check);
        List<String> parts=components(path,grant.profile().cap("native_heap"),grant.profile().cap("native_heap"));
        need(!unknown&&"ROOT".equals(source.kind())&&"io.file.open".equals(effect.serviceId())&&source.resourceId().equals(effect.resourceId()),"Actual Windows open ROOT service scope differs");
        grant.requireEffect(effect.effectId(),effect.serviceId(),operation,effect.resourceId());
        Path root=source.root();String rootIdentity=source.rootIdentity();grant.requireRoot(source.rootAccess(),root,true);grant.requireRoot(allowance.access(),allowance.path(),allowance.existing());
        List<R8NativeEntryInput.FileNeed> slots=source.files().stream().filter(file->file.slotId().equals(allowance.slotId())&&file.path(root).equals(allowance.path())
                &&file.access()==allowance.access()&&file.existing()==allowance.existing()).toList();need(slots.size()==1,"Actual Windows open allowance is absent from the issued ROOT");
        List<String> approved=new ArrayList<>();for(Path component:slots.get(0).relative())approved.add(component.toString());need(parts.equals(approved),"Actual Windows open path differs from exact ROOT slot");
        need(expected.fileSlot().equals(allowance.slotId())&&expected.pathSha256().equals(Archive.sha256(path))&&expected.rootIdentity().equals(rootIdentity)
                &&expected.rootAccess()==source.rootAccess(),"Actual Windows open preflight proof differs");
        boolean create=mode==R8NativeServiceEffectBackend.OpenMode.CREATE_NEW_RW;
        need(allowance.existing()!=create,"Actual Windows file existence allowance differs from open mode");
        need(mode!=R8NativeServiceEffectBackend.OpenMode.CREATE_NEW_RW||source.rootAccess()==R8Policy.RootAccess.CREATE_PRIVATE
                &&allowance.access()==R8Policy.RootAccess.CREATE_PRIVATE,
                "Actual Windows private create lacks CREATE_PRIVATE ROOT authority");
        if(create){
            var owner=java.nio.file.Files.getOwner(root,java.nio.file.LinkOption.NOFOLLOW_LINKS);
            var current=root.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName(System.getProperty("user.name"));
            need(owner.equals(current)&&Archive.privateDirectory(root,false),"Actual Windows CREATE_PRIVATE root owner ACL differs");
        }
        List<Held> chain=new ArrayList<>();MemoryAddress content=MemoryAddress.NULL;boolean opened=false;
        try{
            check.check();Opened first=openRoot(root);retain(chain,first,"",true);FileId rootId=chain.get(0).identity();
            need(expected.rootFileIdentity()==null||expected.rootFileIdentity().sameFile(rootId),"Actual Windows opened ROOT identity differs from preflight");
            need(rootIdentity.equals(R8Policy.stableDirectoryIdentity(root)),"Actual Windows ROOT changed during open");
            String nativeRoot=Archive.sha256(Json.bytes(List.of("Win32-file-id-v1",rootId.volume()+":"+rootId.id(),java.nio.file.Files.getOwner(root,java.nio.file.LinkOption.NOFOLLOW_LINKS).getName())));
            need(rootIdentity.equals(nativeRoot),"Actual Windows physical ROOT differs from the issued root identity");
            for(int i=0;i<parts.size()-1;i++){check.check();Opened parent=openRelative(chain.get(chain.size()-1).handle(),parts.get(i),true);retain(chain,parent,parts.get(i),true);}
            FileId parentId=chain.get(chain.size()-1).identity();need(expected.parentFileIdentity()==null||expected.parentFileIdentity().sameFile(parentId),"Actual Windows opened parent differs from preflight");
            String name=parts.get(parts.size()-1);Opened before=null;try{before=openRelative(chain.get(chain.size()-1).handle(),name,false);}catch(NativeFailure absent){if(!missingName(absent))throw absent;}
            FileId old=before==null?null:identity(before.handle(),false);
            if(before!=null&&callInt(close,before.handle())==0){unknown=true;unresolved.add(new Held(before.handle(),name,old,before.status()));throw winFailure("CloseHandle(open preflight target)");}
            if(create){
                need(old==null&&expected.target()==null,"Actual Windows exclusive-create target exists or differs from preflight");
                confirmAbsent(chain.get(chain.size()-1).handle(),name);
            }else need(old!=null&&expected.target()!=null&&expected.target().sameFile(old),"Actual Windows open target changed after preflight");
            int access=switch(mode){case OPEN_EXISTING_R->READ_DATA|ATTR|SYNCHRONIZE;case OPEN_EXISTING_W,TRUNCATE_EXISTING_W->WRITE_DATA|ATTR|SYNCHRONIZE;case OPEN_EXISTING_RW,CREATE_NEW_RW->READ_DATA|WRITE_DATA|ATTR|SYNCHRONIZE;case APPEND_EXISTING->APPEND_DATA|ATTR|SYNCHRONIZE;};
            check.check();Opened selected;
            if(create){try(ResourceScope securityScope=ResourceScope.newConfinedScope()){
                MemorySegment security=ownerOnlySecurityDescriptor(securityScope);
                selected=openRelative(chain.get(chain.size()-1).handle(),name,access,SHARE_READ,FILE_CREATE,
                        OPEN_REPARSE|SYNCHRONOUS|NON_DIRECTORY,security.address());
            }}else selected=openRelative(chain.get(chain.size()-1).handle(),name,access,SHARE_READ,FILE_OPEN,
                    OPEN_REPARSE|SYNCHRONOUS|NON_DIRECTORY,MemoryAddress.NULL);
            content=selected.handle();FileState state=fileState(content);
            if(create)verifyOwnerOnlySecurity(content);
            need(state.identity().regular()&&(create?state.size()==0:old.sameFile(state.identity())),"Actual Windows opened file is not the exact preflight regular file or new-file extent");
            if(mode==R8NativeServiceEffectBackend.OpenMode.TRUNCATE_EXISTING_W){moveCursor(content,0,0);if(callInt(setEndOfFile,content)==0)throw winFailure("SetEndOfFile");state=fileState(content);need(state.size()==0&&old.sameFile(state.identity()),"Actual Windows truncate extent or identity differs");}
            verifyChain(chain);need(state.identity().equals(observeName(chain.get(chain.size()-1).handle(),name)),"Actual Windows exact opened name differs from its held file handle");
            ServiceFile result=new ServiceFile(root,rootIdentity,path,allowance.slotId(),name,mode,chain,content,state.identity());opened=true;return result;
        }finally{
            if(!opened){if(valid(content)){try{if(callInt(close,content)==0){unknown=true;unresolved.add(new Held(content,"service-file",null,new Status("CloseHandle",null,null,null)));}}catch(IOException failure){unknown=true;unresolved.add(new Held(content,"service-file",null,new Status("CloseHandle",null,null,null)));}}
                try{closeChain(chain);}catch(IOException failure){unknown=true;}}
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
        /** Apply the adopted handle-based delete once, then prove the original rooted name is absent. */
        synchronized Map<String,Object> delete(String expectedIdentitySha256)throws IOException{
            Objects.requireNonNull(expectedIdentitySha256);Map<String,Object> before=verifiedFacts();
            need(Boolean.TRUE.equals(before.get("actual_identity_descriptor_held"))&&expectedIdentitySha256.equals(before.get("expected_identity_sha256")),
                    "Actual Windows delete does not match a held exact file identity");
            FileId expected=chain.get(chain.size()-1).identity();MemoryAddress parent=chain.get(chain.size()-2).handle();
            Map<String,Object> facts=new LinkedHashMap<>(Json.obj("actual_file_slot",fileSlot,"actual_path_sha256",pathSha256,
                    "actual_file_identity",expected.wire(),"actual_delete_endpoint_started",false,"actual_disposition_returned_success",false,
                    "actual_name_absence_observed",false,"actual_identity_fd_retired",false,"actual_delete_no_action",false,"removed",false));
            Opened selected=null;boolean endpointStarted=false;
            try{
                check.check();verifyChain(chain);need(expected.equals(identity(chain.get(chain.size()-1).handle(),false)),"Actual Windows delete identity handle changed before target open");
                selected=openRelative(parent,finalComponent,DELETE_ACCESS|ATTR|SYNCHRONIZE,SHARE_READ|SHARE_WRITE|SHARE_DELETE,
                        FILE_OPEN,OPEN_REPARSE|SYNCHRONOUS|NON_DIRECTORY,MemoryAddress.NULL);
                FileId selectedIdentity=identity(selected.handle(),false);
                need(expected.equals(selectedIdentity)&&expected.equals(observeName(parent,finalComponent)),
                        "Actual Windows delete name no longer selects the held file identity");
                verifyChain(chain);check.check();
                boolean applied;
                try(ResourceScope scope=ResourceScope.newConfinedScope()){
                    MemorySegment disposition=mem(Integer.BYTES,Integer.BYTES,scope);
                    MemoryAccess.setInt(disposition,FILE_DISPOSITION_DELETE|FILE_DISPOSITION_POSIX_SEMANTICS);
                    endpointStarted=true;facts.put("actual_delete_endpoint_started",true);
                    applied=callInt(setFileInformation,selected.handle(),FILE_DISPOSITION_INFO_EX,disposition.address(),Integer.BYTES)!=0;
                }
                if(!applied){
                    NativeFailure rejected=winFailure("SetFileInformationByHandle(FileDispositionInfoEx)");
                    Opened closing=selected;selected=null;closeSelected(closing,expected);
                    FileId unchanged=observeName(parent,finalComponent);verifyChain(chain);
                    need(expected.equals(unchanged)&&expected.equals(identity(chain.get(chain.size()-1).handle(),false)),
                            "Actual Windows delete failure did not preserve the exact target identity");
                    facts.put("actual_delete_no_action",true);facts.put("actual_identity_lease_still_held",true);
                    facts.put("actual_native_error",rejected.status.nativeStatus());facts.put("actual_disposition_rejection",rejected.status.wire());
                    return Map.copyOf(facts);
                }
                facts.put("actual_disposition_returned_success",true);Opened closing=selected;selected=null;closeSelected(closing,expected);
                try{confirmAbsent(parent,finalComponent);}
                catch(IOException|RuntimeException unresolvedName){unknown=true;throw unresolvedName;}
                verifyChain(chain);need(expected.equals(identity(chain.get(chain.size()-1).handle(),false)),
                        "Actual Windows delete lost the original held file identity after disposition");
                facts.put("actual_name_absence_observed",true);facts.put("removed",true);
                facts.put("actual_identity_handle_retirements",retire());facts.put("actual_identity_fd_retired",true);
                return Map.copyOf(facts);
            }catch(IOException|RuntimeException failure){
                if(endpointStarted)unknown=true;
                if(selected!=null){try{closeSelected(selected,expected);}catch(IOException closeFailure){failure.addSuppressed(closeFailure);}}
                if(endpointStarted){facts.put("actual_delete_outcome_unknown",true);facts.put("actual_started_action_outcome_unresolved",true);
                    facts.put("actual_failure_class",failure.getClass().getName());return Map.copyOf(facts);}
                throw failure;
            }
        }
        private void closeSelected(Opened selected,FileId expected)throws IOException{
            if(callInt(close,selected.handle())==0){unknown=true;unresolved.add(new Held(selected.handle(),finalComponent,expected,selected.status()));throw winFailure("CloseHandle(delete target)");}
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
            try{Opened target=openRelative(parent,finalComponent,ATTR|SYNCHRONIZE,SHARE_READ|SHARE_DELETE,
                    FILE_OPEN,OPEN_REPARSE|SYNCHRONOUS|NON_DIRECTORY,MemoryAddress.NULL);retain(chain,target,finalComponent,false);}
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

    /** Read-only identity preflight matching the adopted service admission contract. */
    synchronized R8LinuxServiceEffects.OpenAdmission inspect(R8GuardSupervisor supervisor,R8ProtectedNativeManagedPlan.Binding binding,
            R8EffectBroker.Lease lease,R8EffectBroker.EffectKey effect,R8NativeEntryInput.Source source,
            R8EffectBroker.FileAllowance allowance,byte[] path,long pathLimit,long componentLimit,R8SymbolJson.Checkpoint check)throws IOException{
        return inspectBound(supervisor,binding,lease,effect,source,allowance,path,null,pathLimit,componentLimit,check);
    }
    synchronized R8LinuxServiceEffects.OpenAdmission inspectOpen(R8GuardSupervisor supervisor,R8ProtectedNativeManagedPlan.Binding binding,
            R8EffectBroker.Lease lease,R8EffectBroker.EffectKey effect,R8NativeEntryInput.Source source,
            R8EffectBroker.FileAllowance allowance,byte[] path,R8NativeServiceEffectBackend.OpenMode mode,
            long pathLimit,long componentLimit,R8SymbolJson.Checkpoint check)throws IOException{
        return inspectBound(supervisor,binding,lease,effect,source,allowance,path,Objects.requireNonNull(mode),pathLimit,componentLimit,check);
    }
    private R8LinuxServiceEffects.OpenAdmission inspectBound(R8GuardSupervisor supervisor,R8ProtectedNativeManagedPlan.Binding binding,
            R8EffectBroker.Lease lease,R8EffectBroker.EffectKey effect,R8NativeEntryInput.Source source,
            R8EffectBroker.FileAllowance allowance,byte[] path,R8NativeServiceEffectBackend.OpenMode mode,
            long pathLimit,long componentLimit,R8SymbolJson.Checkpoint check)throws IOException{
        Objects.requireNonNull(supervisor);Objects.requireNonNull(binding);Objects.requireNonNull(lease);Objects.requireNonNull(effect);
        Objects.requireNonNull(source);Objects.requireNonNull(allowance);Objects.requireNonNull(check);
        List<String> parts=components(path,pathLimit,componentLimit);
        boolean identity=mode==null&&"file.identity.observe".equals(effect.serviceId());
        boolean deleting=mode==null&&"io.file.delete".equals(effect.serviceId());
        String service=identity?"file.identity.observe":deleting?"io.file.delete":"io.file.open";
        need(!unknown&&lease.plan.equals(binding.plan())&&"ROOT".equals(source.kind())
                &&service.equals(effect.serviceId())&&source.resourceId().equals(effect.resourceId()),
                "Actual Windows rooted service inspection scope differs");
        binding.grant().requireEffect(effect.effectId(),effect.serviceId(),binding.plan().operationId(),effect.resourceId());
        Path root=source.root();String rootIdentity=source.rootIdentity();binding.grant().requireRoot(source.rootAccess(),root,true);
        List<R8NativeEntryInput.FileNeed> needs=source.files().stream().filter(file->file.slotId().equals(allowance.slotId())).toList();
        need(needs.size()==1,"Actual Windows identity inspection file slot is ambiguous");var need=needs.get(0);
        need(need.access()==allowance.access()&&need.existing()==allowance.existing()&&need.path(root).equals(allowance.path()),
                "Actual Windows service inspection allowance differs from ROOT issuance");
        List<String> approved=new ArrayList<>();for(Path component:need.relative())approved.add(component.toString());
        need(parts.equals(approved)&&root.isAbsolute()&&root.equals(root.normalize())
                &&rootIdentity.equals(R8Policy.stableDirectoryIdentity(root)),"Actual Windows service path or root identity differs");
        binding.grant().requireRoot(allowance.access(),allowance.path(),allowance.existing());
        if(deleting)need(source.rootAccess()==R8Policy.RootAccess.CREATE_PRIVATE&&allowance.access()==R8Policy.RootAccess.CREATE_PRIVATE&&allowance.existing(),
                "Actual Windows delete lacks an existing exact CREATE_PRIVATE file slot");
        if(mode!=null){boolean create=mode==R8NativeServiceEffectBackend.OpenMode.CREATE_NEW_RW;boolean write=mode!=R8NativeServiceEffectBackend.OpenMode.OPEN_EXISTING_R;
            need(!create||source.rootAccess()==R8Policy.RootAccess.CREATE_PRIVATE&&allowance.access()==R8Policy.RootAccess.CREATE_PRIVATE,
                    "Actual Windows CREATE_NEW_RW lacks exact private ROOT authority");
            if(create){
                var owner=java.nio.file.Files.getOwner(root,java.nio.file.LinkOption.NOFOLLOW_LINKS);
                var current=root.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName(System.getProperty("user.name"));
                need(owner.equals(current)&&Archive.privateDirectory(root,false),"Actual Windows CREATE_NEW_RW root owner ACL differs");
            }
            need(allowance.existing()!=create,"Actual Windows open mode and retained exact file-existence allowance differ");
            need(!write||allowance.access()!=R8Policy.RootAccess.READ_ONLY,"Actual Windows write mode lacks writable ROOT authority");}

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
            need(rootIdentity.equals(R8Policy.stableDirectoryIdentity(root)),"Actual Windows service root changed after relative-name inspection");
            if(mode!=null){boolean create=mode==R8NativeServiceEffectBackend.OpenMode.CREATE_NEW_RW;
                need(create?target==null:target!=null&&target.regular(),"Actual Windows open target presence or regular-file kind differs from its selected mode");}
            if(deleting)need(target==null||target.regular(),"Actual Windows delete target is not a regular file");
            FileId rootId=chain.get(0).identity(),parentId=chain.get(chain.size()-(target==null?1:2)).identity();
            List<Map<String,Object>> endpoints=chain.stream().map(Held::opened).map(Status::wire).toList();
            List<Map<String,Object>> retired=closeChain(chain);
            String admissionKind=identity?"ACTUAL_WINDOWS_OWNED_FILE_IDENTITY_ADMISSION":deleting?"ACTUAL_WINDOWS_OWNED_FILE_DELETE_ADMISSION":"ACTUAL_WINDOWS_OWNED_FILE_OPEN_ADMISSION";
            Ref evidence=supervisor.retainMetadata(identity?"windows-owned-file-identity-admission":deleting?"windows-owned-file-delete-admission":"windows-owned-file-open-admission",Json.obj(
                    "kind",admissionKind,"identity",binding.plan().identity(),"lease_id",lease.id,
                    "effect_id",effect.effectId(),"resource_id",effect.resourceId(),"actual_file_slot",allowance.slotId(),
                    "actual_relative_path_sha256",Archive.sha256(path),"actual_file_root_identity",rootIdentity,
                    "actual_root_access",source.rootAccess().name(),"actual_root_file_identity",rootId.wire(),
                    "actual_parent_file_identity",parentId.wire(),"actual_target_file_identity",target==null?null:target.wire(),
                    "actual_open_mode",mode==null?null:mode.name(),"actual_endpoint_observations",endpoints,"actual_relative_name_reobservations",names,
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
