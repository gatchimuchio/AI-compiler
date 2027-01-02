package aic;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import jdk.incubator.foreign.CLinker;
import jdk.incubator.foreign.FunctionDescriptor;
import jdk.incubator.foreign.MemoryAccess;
import jdk.incubator.foreign.MemoryAddress;
import jdk.incubator.foreign.MemoryLayout;
import jdk.incubator.foreign.MemorySegment;
import jdk.incubator.foreign.ResourceScope;
import jdk.incubator.foreign.SymbolLookup;

/**
 * Actual Windows control-plane admission readback. Called only inside the pinned
 * supervisor, after installed protected admission records are authenticated.
 * An anonymous inherited pipe is accepted only when the OS exposes its actual
 * identity and corresponding remote process ID through documented pipe APIs.
 */
final class R8WindowsSupervisorPeer {
    private static final MemoryAddress NULL=MemoryAddress.NULL;
    private static final MemoryLayout P=CLinker.C_POINTER,I=CLinker.C_INT;
    private static final int QUERY=0x1000,SYNCHRONIZE=0x100000,READ_CONTROL=0x20000,VM_READ=0x10;
    private static final int JOB_QUERY=4,JOB_TERMINATE=8;
    private static final int WAIT_TIMEOUT=258,ERROR_INSUFFICIENT_BUFFER=122;
    private static final int JOB_TIME=0x4,ACTIVE_LIMIT=0x8,JOB_MEMORY=0x200,KILL_ON_CLOSE=0x2000;
    private static final int BREAKAWAY=0x800,SILENT_BREAKAWAY=0x1000;
    private static final long EPOCH_DIFFERENCE_MS=11644473600000L;
    private R8WindowsSupervisorPeer(){}
    private static AicException blocked(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void within(boolean result,String reason){if(!result)throw new AicException("E_LIMIT",reason);}
    private static void require(boolean result,String reason){if(!result)throw blocked(reason);}
    private static String text(Map<String,Object> m,String key){return Json.text(m.get(key));}
    private static long number(Map<String,Object> m,String key){return R8Budget.unsigned(m.get(key));}
    private static void same(Object expected,Object actual,String reason){require(java.util.Objects.equals(expected,actual),reason);}
    private static boolean valid(MemoryAddress h){return h!=null&&!h.equals(NULL)&&h.toRawLongValue()!=-1L;}
    private static MemorySegment mem(long n,ResourceScope s){return MemorySegment.allocateNative(n,8,s).fill((byte)0);}
    private static int i32(MemorySegment b,long off){return MemoryAccess.getIntAtOffset(b,off);}
    private static long u32(MemorySegment b,long off){return Integer.toUnsignedLong(i32(b,off));}
    private static long i64(MemorySegment b,long off){return MemoryAccess.getLongAtOffset(b,off);}
    private static void putI(MemorySegment b,long off,int v){MemoryAccess.setIntAtOffset(b,off,v);}
    private static MemoryAddress pointer(MemorySegment b){return MemoryAccess.getAddress(b);}
    private static MemoryAddress wide(String value,ResourceScope scope){
        require(value!=null&&!value.isBlank()&&value.indexOf(0)<0&&value.length()<=32767,"Invalid exact Windows object name");
        MemorySegment b=mem(2L*(value.length()+1),scope);
        for(int i=0;i<value.length();i++)MemoryAccess.setShortAtOffset(b,i*2L,(short)value.charAt(i));
        return b.address();
    }
    private static String fromWide(MemorySegment b,long offset,int chars){
        StringBuilder s=new StringBuilder(chars);
        for(int i=0;i<chars;i++)s.append((char)MemoryAccess.getShortAtOffset(b,offset+i*2L));
        String result=s.toString();require(!result.isBlank()&&result.indexOf(0)<0,"Invalid actual Windows object identity");
        return result;
    }

    private static final class Win {
        private final CLinker linker=CLinker.getInstance();
        private final Map<String,MethodHandle> calls=new HashMap<>();
        Win(R8HostProviders.WindowsFacilities facilities){
            // Force actual pre-existing trusted kernel binding before consulting
            // a bootstrap-supplied library reference. This operation never
            // installs an absent binding from the claim.
            R8FileIdentity.identity(facilities.kernel32().path());
            R8FileIdentity.bindWindows(facilities.kernel32().path(),facilities.kernel32().sha256());
            bind("GetSystemDirectoryW",I,P,I);
            Path systemDirectory=actualSystemDirectory();
            verifySystemPin(facilities.kernel32(),"kernel32.dll",systemDirectory);
            load(facilities.psapi(),"psapi.dll",systemDirectory);
            load(facilities.advapi(),"advapi32.dll",systemDirectory);
            bind("GetLastError",I);bind("GetStdHandle",P,I);bind("GetFileType",I,P);
            bind("GetNamedPipeInfo",I,P,P,P,P,P);bind("GetNamedPipeHandleStateW",I,P,P,P,P,P,P,I);
            bind("GetNamedPipeServerProcessId",I,P,P);bind("GetNamedPipeClientProcessId",I,P,P);
            bind("GetFileInformationByHandleEx",I,P,I,P,I);bind("GetHandleInformation",I,P,P);
            bind("SetHandleInformation",I,P,I,I);
            bind("GetCurrentProcess",P);bind("DuplicateHandle",I,P,P,P,P,I,I,I);
            bindIfAvailable("CompareObjectHandles",I,P,P);
            bind("OpenProcess",P,I,I,I);bind("GetProcessId",I,P);bind("GetProcessTimes",I,P,P,P,P,P);
            bind("WaitForSingleObject",I,P,I);bind("QueryFullProcessImageNameW",I,P,I,P,P);
            bind("IsWow64Process2",I,P,P,P);
            bind("GetProcessMemoryInfo",I,P,P,I);bind("CloseHandle",I,P);
            bind("OpenJobObjectW",P,I,I,P);bind("IsProcessInJob",I,P,P,P);
            bind("QueryInformationJobObject",I,P,I,P,I,P);bind("QueryInterruptTimePrecise",null,P);
            bind("OpenProcessToken",I,P,I,P);bind("DuplicateToken",I,P,I,P);
            bind("GetTokenInformation",I,P,I,P,I,P);bind("GetSecurityDescriptorOwner",I,P,P,P);
            bind("IsValidSid",I,P);bind("GetLengthSid",I,P);bind("EqualSid",I,P,P);
            bind("ConvertStringSidToSidW",I,P,P);bind("LocalFree",P,P);
            bind("GetKernelObjectSecurity",I,P,I,P,I,P);
            bind("GetSecurityDescriptorDacl",I,P,P,P,P);bind("GetAclInformation",I,P,P,I,I);
            bind("GetAce",I,P,I,P);bind("AccessCheck",I,P,P,I,P,P,P,P,P);
        }
        private Path actualSystemDirectory(){
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                MemorySegment b=mem(65536,scope);int n=i("GetSystemDirectoryW",b.address(),32768);
                require(n>0&&n<32768,"Actual OS system directory unavailable");
                Path path=Path.of(fromWide(b,0,n)).normalize();require(path.isAbsolute(),"Actual OS system directory is not absolute");
                return path.toRealPath();
            }catch(java.io.IOException e){throw blocked("Actual OS system directory identity unavailable");}
        }
        private static void verifySystemPin(R8HostProviders.PinnedFile pin,String expectedName,Path systemDirectory){
            require(pin.path().getFileName().toString().equalsIgnoreCase(expectedName)
                    &&pin.sizeBytes()>0&&pin.sizeBytes()<=32L*1024*1024,"Exact approved Windows library absent");
            try{same(systemDirectory.resolve(expectedName).toRealPath(),pin.path(),"Native library must be actual system directory module");}
            catch(java.io.IOException e){throw blocked("Actual pinned Windows system DLL unavailable");}
            require(Archive.fileAttributes(pin.path()).size()==pin.sizeBytes()
                    &&Archive.sha256(R8FileIdentity.read(pin.path(),pin.sizeBytes())).equals(pin.sha256()),"Actual pinned DLL differs");
        }
        private static void load(R8HostProviders.PinnedFile pin,String expectedName,Path systemDirectory){
            verifySystemPin(pin,expectedName,systemDirectory);
            System.load(pin.path().toString());
            require(Archive.sha256(R8FileIdentity.read(pin.path(),pin.sizeBytes())).equals(pin.sha256()),"Pinned DLL changed");
        }
        private static Class<?> carrier(MemoryLayout l){return l==null?void.class:l.equals(P)?MemoryAddress.class:int.class;}
        private void bind(String name,MemoryLayout result,MemoryLayout... parameters){
            MemoryAddress address=SymbolLookup.loaderLookup().lookup(name).orElseThrow(()->blocked("Actual pinned Win32 API unavailable: "+name));
            Class<?>[] types=Arrays.stream(parameters).map(Win::carrier).toArray(Class<?>[]::new);
            FunctionDescriptor f=result==null?FunctionDescriptor.ofVoid(parameters):FunctionDescriptor.of(result,parameters);
            calls.put(name,linker.downcallHandle(address,MethodType.methodType(carrier(result),types),f));
        }
        private void bindIfAvailable(String name,MemoryLayout result,MemoryLayout... parameters){
            if(SymbolLookup.loaderLookup().lookup(name).isPresent())bind(name,result,parameters);
        }
        boolean supports(String name){return calls.containsKey(name);}
        Object call(String name,Object... args){try{return calls.get(name).invokeWithArguments(args);}
            catch(Throwable e){throw blocked("Actual Win32 observation failed: "+name);}}
        int i(String name,Object... args){return (int)call(name,args);}
        MemoryAddress p(String name,Object... args){return (MemoryAddress)call(name,args);}
        void ok(String name,Object... args){if(i(name,args)==0)throw blocked(name+" Win32 error "+Integer.toUnsignedString(i("GetLastError")));}
        void close(MemoryAddress handle){if(valid(handle))ok("CloseHandle",handle);}
        long now(){try(ResourceScope s=ResourceScope.newConfinedScope()){MemorySegment b=mem(8,s);call("QueryInterruptTimePrecise",b.address());return Math.multiplyExact(i64(b,0),100L);}}
    }
    private record ProcessIdentity(long pid,long creationTicks,String generation,Path image) {}
    private static MemoryAddress process(Win w,long pid,int rights){
        require(pid>0&&pid<=0xffff_ffffL,"Actual Windows PID out of range");
        MemoryAddress h=w.p("OpenProcess",rights,0,(int)pid);
        require(valid(h),"Actual protected process identity handle unavailable");
        return h;
    }
    private static ProcessIdentity identity(Win w,MemoryAddress h){
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            long pid=Integer.toUnsignedLong(w.i("GetProcessId",h));require(pid>0,"Actual PID unavailable");
            require(w.i("WaitForSingleObject",h,0)==WAIT_TIMEOUT,"Actual control process not live");
            MemorySegment times=mem(32,s);
            w.ok("GetProcessTimes",h,times.address(),times.address().addOffset(8),times.address().addOffset(16),times.address().addOffset(24));
            long ticks=i64(times,0);require(ticks>0,"Actual creation generation unavailable");
            // OpenJDK17's Windows ProcessHandle startInstant is FILETIME in milliseconds
            // rebased from 1601. The full actual 100 ns generation is also retained.
            Instant generation=Instant.ofEpochMilli(ticks/10000L-EPOCH_DIFFERENCE_MS);
            MemorySegment name=mem(65536,s),length=mem(4,s);putI(length,0,32768);
            w.ok("QueryFullProcessImageNameW",h,0,name.address(),length.address());
            int n=i32(length,0);require(n>0&&n<32768,"Actual process image extent invalid");
            Path image=Path.of(fromWide(name,0,n)).normalize();
            require(image.isAbsolute(),"Actual process image not absolute");
            return new ProcessIdentity(pid,ticks,generation.toString(),image);
        }
    }
    private static Map<String,Object> wire(ProcessIdentity p){
        return Json.obj("pid",Long.toUnsignedString(p.pid()),"creation_100ns_ticks",Long.toUnsignedString(p.creationTicks()),
                "generation",p.generation(),"image",p.image().toString());
    }
    /** Native creation generation for one actual live process, under the installed pinned Win32 binding. */
    static String actorGeneration(long pid,R8HostProviders.WindowsFacilities facilities){
        Win win=new Win(facilities);MemoryAddress handle=process(win,pid,QUERY|SYNCHRONIZE);
        try{
            ProcessIdentity first=identity(win,handle),last=identity(win,handle);
            same(pid,first.pid(),"Actual actor PID differs");same(first,last,"Actual actor generation changed");
            return Long.toUnsignedString(first.creationTicks());
        }finally{win.close(handle);}
    }
    private static void verifyIdentity(ProcessIdentity identity,long pid,String generation,Path image){
        same(pid,identity.pid(),"Actual process PID differs");
        same(generation,identity.generation(),"Actual process generation differs");
        if(image!=null)same(image,identity.image(),"Actual process image differs");
    }
    private static Map<String,Object> actualControlMachine(Win w,MemoryAddress self,R8HostProviders.HostFacts facts){
        require(R8HostProviders.windowsControlRouteAllowed(facts.controlArchitecture(),facts.nativeArchitecture()),
                "Approved Windows supervisor control ABI and native machine route unavailable");
        int expected=switch(facts.nativeArchitecture()){
            case X86_64->0x8664;case AARCH64->0xaa64;default->throw blocked("Actual Windows native machine outside approved scope");
        };
        int expectedProcess=facts.controlArchitecture()==facts.nativeArchitecture()?0:switch(facts.controlArchitecture()){
            case X86_64->0x8664;case AARCH64->0xaa64;default->throw blocked("Actual Windows control machine outside approved scope");
        };
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment process=mem(4,s),host=mem(4,s);w.ok("IsWow64Process2",self,process.address(),host.address());
            int processMachine=Short.toUnsignedInt(MemoryAccess.getShort(process)),nativeMachine=Short.toUnsignedInt(MemoryAccess.getShort(host));
            require(nativeMachine==expected&&processMachine==expectedProcess,
                    "Actual Windows control process or physical host differs from the approved route");
            return Json.obj("process_machine",Integer.toUnsignedString(processMachine),"native_machine",Integer.toUnsignedString(nativeMachine));
        }
    }
    private record Pipe(MemoryAddress handle,MemoryAddress proofHandle,String name,int flags,int inBuffer,int outBuffer,int instances,
                        long remotePid,Integer mode,boolean wasInheritable) {
        Map<String,Object> wire(){return Json.obj("object_name",name==null?R8GuardChannel.unknown("FileNameInfo unavailable; actual equivalent handle proof"):R8GuardChannel.known(name),
                "object_identity_mechanism",valid(proofHandle)?"DUPLICATE_AND_COMPARE_OBJECT_HANDLES":"ACTUAL_SINGLE_INSTANCE_PIPE_NAME","endpoint",((flags&1)!=0)?"SERVER":"CLIENT",
                "file_type","PIPE","peer_pid",Long.toUnsignedString(remotePid),"in_buffer_bytes",Integer.toUnsignedString(inBuffer),
                "out_buffer_bytes",Integer.toUnsignedString(outBuffer),"maximum_instances",Integer.toUnsignedString(instances),
                "mode",mode==null?R8GuardChannel.unknown("Pipe mode query unavailable; actual byte type established"):R8GuardChannel.known(Integer.toUnsignedString(mode)),
                "originally_inheritable",wasInheritable,"inheritance_after",false);}
    }
    private static Pipe observePipe(Win w,int standardHandle,long expectedParent,boolean retainIdentity){
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemoryAddress h=w.p("GetStdHandle",standardHandle);require(valid(h),"Actual inherited standard pipe unavailable");
            same(3,w.i("GetFileType",h),"Inherited control descriptor is not an actual pipe");
            MemorySegment flags=mem(4,scope),out=mem(4,scope),in=mem(4,scope),instances=mem(4,scope);
            w.ok("GetNamedPipeInfo",h,flags.address(),out.address(),in.address(),instances.address());
            int f=i32(flags,0);require((f&~1)==0,"Actual inherited control pipe is not byte-oriented");
            MemorySegment mode=mem(4,scope);
            Integer actualMode=null;
            if(w.i("GetNamedPipeHandleStateW",h,mode.address(),NULL,NULL,NULL,NULL,0)!=0){
                actualMode=i32(mode,0);require((actualMode&3)==0,"Actual inherited pipe is not synchronous byte mode");
            }
            // PIPE_SERVER_END => actual client peer; client end => server peer.
            // An anonymous-pipe implementation need not expose these APIs.
            MemorySegment pid=mem(4,scope);
            w.ok((f&1)!=0?"GetNamedPipeClientProcessId":"GetNamedPipeServerProcessId",h,pid.address());
            long remote=u32(pid,0);same(expectedParent,remote,"Actual inherited pipe endpoint peer differs");
            // FileNameInfo provides an actual kernel object name. A bare handle
            // number is only process local and cannot establish pipe distinctness.
            MemorySegment name=mem(65536,scope);
            String object=null;
            if(w.i("GetFileInformationByHandleEx",h,2,name.address(),65536)!=0){
                int bytes=i32(name,0);
                require(bytes>0&&(bytes&1)==0&&bytes<=65532,"Actual inherited pipe object-name extent invalid");
                object=fromWide(name,4,bytes/2);
            }
            MemorySegment handleFlags=mem(4,scope);w.ok("GetHandleInformation",h,handleFlags.address());
            boolean inheritance=(i32(handleFlags,0)&1)!=0;
            if(inheritance)w.ok("SetHandleInformation",h,1,0);
            w.ok("GetHandleInformation",h,handleFlags.address());
            require((i32(handleFlags,0)&1)==0,"Private supervisor pipe could be inherited by future payload");
            MemoryAddress proof=NULL;
            if(retainIdentity&&w.supports("CompareObjectHandles")){
                MemoryAddress self=w.p("GetCurrentProcess");MemorySegment duplicate=mem(8,scope);
                w.ok("DuplicateHandle",self,h,self,duplicate.address(),0,0,2);
                proof=pointer(duplicate);
                if(!valid(proof)||w.i("CompareObjectHandles",h,proof)==0){if(valid(proof))w.close(proof);throw blocked("Actual kernel pipe identity comparison unavailable");}
            }
            require(object!=null||w.supports("CompareObjectHandles"),"Actual inherited pipe object identity unavailable");
            return new Pipe(h,proof,object,f,i32(in,0),i32(out,0),i32(instances,0),remote,actualMode,inheritance);
        }
    }
    private static void recheckPipe(Win w,Pipe prior,int selector,long parent){
        Pipe after=observePipe(w,selector,parent,false);
        same(prior.handle(),after.handle(),"Inherited standard pipe handle changed");
        if(valid(prior.proofHandle()))require(w.i("CompareObjectHandles",after.handle(),prior.proofHandle())!=0,"Actual kernel pipe object identity changed");
        else same(prior.name(),after.name(),"Actual inherited pipe object name changed");
        same(prior.flags(),after.flags(),"Inherited pipe endpoint changed");
        same(prior.remotePid(),after.remotePid(),"Inherited pipe peer changed");
        require(!after.wasInheritable(),"Guard control pipe inheritance unexpectedly changed");
    }

    private static boolean member(Win w,MemoryAddress process,MemoryAddress job){
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment b=mem(4,s);w.ok("IsProcessInJob",process,job,b.address());return i32(b,0)!=0;
        }
    }
    private static List<Long> members(Win w,MemoryAddress job,int maximum){
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            int bytes=8+8*maximum;MemorySegment b=mem(bytes,s);
            w.ok("QueryInformationJobObject",job,3,b.address(),bytes,NULL);
            long assigned=u32(b,0),listed=u32(b,4);
            require(assigned==listed&&listed<=maximum,"Actual Job membership census incomplete");
            List<Long> out=new ArrayList<>();Set<Long> distinct=new HashSet<>();
            for(int i=0;i<(int)listed;i++){
                long pid=i64(b,8L+8L*i);require(pid>0&&pid<=0xffff_ffffL&&distinct.add(pid),"Actual Job member PID invalid");
                out.add(pid);
            }
            out.sort(Long::compare);return List.copyOf(out);
        }
    }
    private record Limits(long cpuTicks,long commitBytes,int processLimit,int flags,int rateFlags,int cpuRate,int endOfJobAction) {
        Map<String,Object> wire(){return Json.obj("job_user_cpu_limit_100ns",Long.toString(cpuTicks),
                "job_commit_limit_bytes",Long.toString(commitBytes),"active_process_limit",processLimit,
                "job_limit_flags",Integer.toUnsignedString(flags),"cpu_rate_flags",Integer.toUnsignedString(rateFlags),
                "hard_cpu_rate_100ths_percent",cpuRate,"end_of_job_action",endOfJobAction);}
    }
    private static Limits jobLimits(Win w,MemoryAddress job,R8GuardLauncher.ControlAdmission admission){
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment b=mem(144,s),rate=mem(8,s),end=mem(4,s);
            w.ok("QueryInformationJobObject",job,9,b.address(),144,NULL);
            w.ok("QueryInformationJobObject",job,15,rate.address(),8,NULL);
            w.ok("QueryInformationJobObject",job,6,end.address(),4,NULL);
            int flags=i32(b,16),required=JOB_TIME|ACTIVE_LIMIT|JOB_MEMORY|KILL_ON_CLOSE;
            require((flags&required)==required&&(flags&(BREAKAWAY|SILENT_BREAKAWAY))==0,
                    "Actual named Job lacks required closed-domain controls");
            long cpu=i64(b,8),commit=i64(b,120);int active=i32(b,40);
            int rateFlags=i32(rate,0),cpuRate=i32(rate,4),endAction=i32(end,0);
            same(admission.reservedProcessIdentities(),active,"Actual Job active process control differs");
            same(Math.multiplyExact(admission.cpuMs(),10000L),cpu,"Actual Job CPU-time control differs");
            require(commit>0,"Actual finite Job commitment control unavailable");
            require(rateFlags==5&&cpuRate>0&&cpuRate<=10000,"Actual Job hard CPU-rate control unavailable");
            require(endAction==0,"Actual Job end-of-time action does not terminate");
            return new Limits(cpu,commit,active,flags,rateFlags,cpuRate,endAction);
        }
    }
    private record Accounting(long cpuTicks,long total,long active,long terminatedByLimit){}
    private static Accounting accounting(Win w,MemoryAddress job){
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment b=mem(48,s);w.ok("QueryInformationJobObject",job,1,b.address(),48,NULL);
            long cpu=Math.addExact(i64(b,0),i64(b,8));require(cpu>=0,"Actual Job combined CPU accounting invalid");
            return new Accounting(cpu,u32(b,36),u32(b,40),u32(b,44));
        }
    }
    private static long workingSet(Win w,MemoryAddress process){
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment b=mem(72,s);putI(b,0,72);w.ok("GetProcessMemoryInfo",process,b.address(),72);
            long bytes=i64(b,16);require(bytes>=0,"Actual process working-set measurement unavailable");return bytes;
        }
    }
    /**
     * Independently verify the actual observer's current token has the required
     * specific rights. DuplicateToken is only used with AccessCheck; the
     * supervisor never impersonates, launches or performs an effect as observer.
     */
    private static MemoryAddress observerToken(Win w,MemoryAddress process){
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment original=mem(8,s),duplicate=mem(8,s);
            w.ok("OpenProcessToken",process,0x0008|0x0002,original.address());
            MemoryAddress h=pointer(original);require(valid(h),"Actual observer token unavailable");
            try{
                w.ok("DuplicateToken",h,2,duplicate.address());
                MemoryAddress token=pointer(duplicate);require(valid(token),"Actual observed token ACL check unavailable");
                return token;
            }finally{w.close(h);}
        }
    }
    private static MemorySegment descriptor(Win w,MemoryAddress object,ResourceScope s){
        MemorySegment needed=mem(4,s);
        int info=1|2|4;
        int probe=w.i("GetKernelObjectSecurity",object,info,NULL,0,needed.address());
        require(probe==0&&w.i("GetLastError")==ERROR_INSUFFICIENT_BUFFER,"Actual kernel object security descriptor unavailable");
        long bytes=u32(needed,0);require(bytes>=20&&bytes<=1_048_576L,"Actual security descriptor extent unbounded");
        MemorySegment sd=mem(bytes,s);
        w.ok("GetKernelObjectSecurity",object,info,sd.address(),(int)bytes,needed.address());
        require(u32(needed,0)<=bytes,"Actual security descriptor extent changed");
        // No generic ACE bits are accepted; the check uses actual specific
        // rights and avoids unknown generic-rights mapping of a kernel object.
        MemorySegment present=mem(4,s),dacl=mem(8,s),defaulted=mem(4,s);
        w.ok("GetSecurityDescriptorDacl",sd.address(),present.address(),dacl.address(),defaulted.address());
        require(i32(present,0)!=0&&valid(pointer(dacl)),"Actual controlled object has no explicit DACL");
        MemorySegment aclInfo=mem(12,s);w.ok("GetAclInformation",pointer(dacl),aclInfo.address(),12,2);
        long count=u32(aclInfo,0);require(count<=4096,"Actual DACL exceeds admission bound");
        for(int n=0;n<(int)count;n++){
            MemorySegment ace=mem(8,s);w.ok("GetAce",pointer(dacl),n,ace.address());
            MemoryAddress addr=pointer(ace);require(valid(addr),"Actual DACL entry unavailable");
            MemorySegment header=addr.asSegment(8,s);
            int type=Byte.toUnsignedInt(MemoryAccess.getByteAtOffset(header,0));
            int size=Short.toUnsignedInt(MemoryAccess.getShortAtOffset(header,2));
            require((type==0||type==1)&&size>=8&&(i32(header,4)&0xf0000000)==0,
                    "Actual DACL uses an unsupported generic/object/callback access rule");
        }
        return sd;
    }
    private static void access(Win w,MemoryAddress object,MemoryAddress token,int rights,boolean job){
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment sd=descriptor(w,object,s),mapping=mem(16,s);
            // Specific requested rights and descriptor ACE masks were checked
            // above. Supply only registered standard/object access masks.
            if(job){
                putI(mapping,0,READ_CONTROL|JOB_QUERY);putI(mapping,4,READ_CONTROL|1|2|8);
                putI(mapping,8,READ_CONTROL|SYNCHRONIZE);putI(mapping,12,0x1f001f);
            }else{
                putI(mapping,0,READ_CONTROL|0x400|VM_READ);putI(mapping,4,READ_CONTROL|0x20|0x8|0x200);
                putI(mapping,8,READ_CONTROL|SYNCHRONIZE);putI(mapping,12,0x1fffff);
            }
            MemorySegment privileges=mem(4096,s),length=mem(4,s),granted=mem(4,s),allowed=mem(4,s);
            putI(length,0,4096);
            w.ok("AccessCheck",sd.address(),token,rights,mapping.address(),privileges.address(),length.address(),granted.address(),allowed.address());
            require(i32(allowed,0)!=0&&(i32(granted,0)&rights)==rights&&i32(privileges,0)==0,
                    "Actual independent observer lacks required explicit control access");
        }
    }
    private static MemoryAddress processUser(Win w,MemoryAddress process,ResourceScope scope){
        MemorySegment tokenSlot=mem(8,scope);w.ok("OpenProcessToken",process,8,tokenSlot.address());
        MemoryAddress token=pointer(tokenSlot);require(valid(token),"Actual authorized process token user unavailable");
        try{
            MemorySegment length=mem(4,scope);int probe=w.i("GetTokenInformation",token,1,NULL,0,length.address());
            require(probe==0&&w.i("GetLastError")==ERROR_INSUFFICIENT_BUFFER,"Actual process token user size unavailable");
            long bytes=u32(length,0);require(bytes>=16&&bytes<=16384,"Actual process token user extent invalid");
            MemorySegment user=mem(bytes,scope);w.ok("GetTokenInformation",token,1,user.address(),(int)bytes,length.address());
            MemoryAddress sid=pointer(user);require(valid(sid)&&w.i("IsValidSid",sid)!=0,"Actual authorized process user SID invalid");return sid;
        }finally{w.close(token);}
    }
    private static MemoryAddress systemSid(Win w,String text,ResourceScope s){
        MemorySegment ptr=mem(8,s);w.ok("ConvertStringSidToSidW",wide(text,s),ptr.address());
        MemoryAddress sid=pointer(ptr);require(valid(sid)&&w.i("IsValidSid",sid)!=0,"Actual OS control principal SID unavailable");return sid;
    }
    private static boolean sameOne(Win w,MemoryAddress sid,List<MemoryAddress> approved){
        return valid(sid)&&w.i("IsValidSid",sid)!=0&&approved.stream().anyMatch(x->w.i("EqualSid",sid,x)!=0);
    }
    /** Prove no unapproved ACL principal can add/terminate processes or change the Job controls. */
    private static void protectedJob(Win w,MemoryAddress job,List<MemoryAddress> processes){
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            List<MemoryAddress> approved=new ArrayList<>();
            for(MemoryAddress p:processes)approved.add(processUser(w,p,s));
            MemoryAddress system=systemSid(w,"S-1-5-18",s),administrators=NULL;
            try{
                administrators=systemSid(w,"S-1-5-32-544",s);
                approved.add(system);approved.add(administrators);
                MemorySegment sd=descriptor(w,job,s),owner=mem(8,s),defaulted=mem(4,s);
                w.ok("GetSecurityDescriptorOwner",sd.address(),owner.address(),defaulted.address());
                require(sameOne(w,pointer(owner),approved),"Actual named Job owner is outside approved control participants");
                MemorySegment present=mem(4,s),acl=mem(8,s),info=mem(12,s);
                w.ok("GetSecurityDescriptorDacl",sd.address(),present.address(),acl.address(),defaulted.address());
                w.ok("GetAclInformation",pointer(acl),info.address(),12,2);
                int count=i32(info,0);int mutation=1|2|8|0x10|0x10000|0x40000|0x80000;
                for(int n=0;n<count;n++){
                    MemorySegment ace=mem(8,s);w.ok("GetAce",pointer(acl),n,ace.address());
                    MemoryAddress address=pointer(ace);MemorySegment header=address.asSegment(8,s);
                    int type=Byte.toUnsignedInt(MemoryAccess.getByteAtOffset(header,0));
                    int size=Short.toUnsignedInt(MemoryAccess.getShortAtOffset(header,2));
                    if(type==0&&(i32(header,4)&mutation)!=0){
                        MemoryAddress sid=address.addOffset(8);
                        require(size>=16&&w.i("IsValidSid",sid)!=0&&w.i("GetLengthSid",sid)<=size-8&&sameOne(w,sid,approved),
                                "Actual Job grants control mutation to an unapproved principal");
                    }
                }
            }finally{if(valid(administrators))w.p("LocalFree",administrators);w.p("LocalFree",system);}
        }
    }
    static Map<String,Object> verify(R8GuardLauncher.BootstrapClaim claim,R8GuardLauncher.ChildPeer child,
                                     Map<String,Object> domain,Map<String,Object> measurement,Map<String,Object> stop){
        var facts=claim.installation().facts();String arch=System.getProperty("os.arch","").toLowerCase(java.util.Locale.ROOT);
        boolean nativeJava=switch(facts.controlArchitecture()){
            case X86_64->Set.of("amd64","x86_64").contains(arch);
            case AARCH64->Set.of("aarch64","arm64").contains(arch);
            case RISCV64->false;
        };
        require(claim.host()==R8Product.Host.WINDOWS&&Runtime.version().feature()==17
                &&nativeJava&&R8HostProviders.windowsControlRouteAllowed(facts.controlArchitecture(),facts.nativeArchitecture())
                &&claim.installation().facilities() instanceof R8HostProviders.WindowsFacilities,
                "Actual qualified native Windows Java17 supervisor required");
        var windows=(R8HostProviders.WindowsFacilities)claim.installation().facilities();
        R8GuardLauncher.ControlAdmission admission=claim.controlAdmission();
        String jobName=text(domain,"domain_path");
        require(jobName.length()<=260&&!jobName.isBlank()&&jobName.indexOf(0)<0,"Actual named Job identity invalid");
        same(admission.runId(),text(domain,"run_id"),"Actual domain run differs");
        same(admission.runId(),text(measurement,"run_id"),"Actual measurement run differs");
        same(admission.runId(),text(stop,"run_id"),"Actual stop run differs");
        same(jobName,text(measurement,"domain_path"),"Actual measurement domain differs");
        same(jobName,text(stop,"domain_path"),"Actual stop domain differs");
        same("WINDOWS_JOB_ACCOUNTING_100NS",text(measurement,"cpu_source"),"Actual Windows CPU source differs");
        same("WINDOWS_PROCESS_WORKING_SET_BYTES",text(measurement,"rss_source"),"Actual Windows RSS source differs");
        same("WINDOWS_TERMINATE_JOB_OBJECT",text(stop,"stop_path"),"Actual Windows stop mechanism differs");
        require(number(measurement,"sample_period_ms")>0&&number(measurement,"sample_period_ms")<=250
                &&number(measurement,"maximum_gap_ms")>=number(measurement,"sample_period_ms")
                &&number(measurement,"maximum_gap_ms")<=500,"Actual control-plane monitor cadence unavailable");
        same(claim.parent().pid(),number(domain,"parent_pid"),"Protected parent PID differs");
        same(claim.parent().generation(),text(domain,"parent_generation"),"Protected parent generation differs");
        same(child.pid(),number(domain,"child_pid"),"Protected child PID differs");
        same(child.generation(),text(domain,"child_generation"),"Protected child generation differs");
        same(admission.cpuMs(),number(domain,"cpu_ms"),"Protected CPU budget differs");
        same(admission.rssBytes(),number(domain,"rss_bytes"),"Protected RSS budget differs");
        same(admission.wallMs(),number(domain,"wall_ms"),"Protected wall budget differs");
        same((long)admission.reservedProcessIdentities(),number(domain,"process_identities"),"Protected process budget differs");
        same((long)admission.reservedChildStarts(),number(domain,"child_starts"),"Protected child budget differs");
        same(ProcessHandle.current().pid(),child.pid(),"Actual supervisor process differs");
        same(claim.parent().pid(),ProcessHandle.current().parent().orElseThrow(()->blocked("Actual supervisor parent unavailable")).pid(),"Actual supervisor parent differs");
        long measuredBy=number(measurement,"observer_pid"),stoppedBy=number(stop,"observer_pid");
        require(measuredBy>0&&stoppedBy>0&&measuredBy!=child.pid()&&stoppedBy!=child.pid(),
                "Actual independent control-plane observers required");

        Win w;
        try{w=new Win(windows);}
        catch(AicException e){throw e;}
        catch(RuntimeException|LinkageError e){throw blocked("Actual qualified pinned Windows control ABI unavailable");}
        Map<ProcessAccess,MemoryAddress> handles=new LinkedHashMap<>();
        MemoryAddress job=NULL,measurementToken=NULL,stopToken=NULL;
        Pipe input=null,output=null;
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemoryAddress parent=held(w,handles,claim.parent().pid(),false),self=held(w,handles,child.pid(),true);
            ProcessIdentity parentIdentity=identity(w,parent),childIdentity=identity(w,self);
            Map<String,Object> machine=actualControlMachine(w,self,claim.installation().facts());
            verifyIdentity(parentIdentity,claim.parent().pid(),claim.parent().generation(),Path.of(claim.parent().commandPath()).normalize());
            verifyIdentity(childIdentity,child.pid(),child.generation(),child.javaExecutable());
            MemoryAddress measurementObserver=held(w,handles,measuredBy,false),stopObserver=held(w,handles,stoppedBy,false);
            ProcessIdentity measurementIdentity=identity(w,measurementObserver),stopIdentity=identity(w,stopObserver);
            verifyIdentity(measurementIdentity,measuredBy,text(measurement,"observer_generation"),null);
            verifyIdentity(stopIdentity,stoppedBy,text(stop,"observer_generation"),null);

            input=observePipe(w,-10,parentIdentity.pid(),true);output=observePipe(w,-11,parentIdentity.pid(),true);
            require(!input.handle().equals(output.handle()),"Actual input/output handle aliases");
            if(input.name()!=null&&output.name()!=null){
                require(!input.name().equalsIgnoreCase(output.name()),"Actual inherited directions refer to the same pipe name");
                require(valid(input.proofHandle())&&valid(output.proofHandle())||input.instances()==1&&output.instances()==1,
                        "Actual dedicated pipe object names are not single-instance");
            }else{
                require(valid(input.proofHandle())&&valid(output.proofHandle())&&input.flags()!=output.flags(),
                        "Actual separate inherited pipe directions not established");
                require(w.i("CompareObjectHandles",input.proofHandle(),output.proofHandle())==0&&w.i("GetLastError")==1656,
                        "Actual inherited control pipe kernel identities not distinct");
            }
            job=w.p("OpenJobObjectW",JOB_QUERY|READ_CONTROL,0,wide(jobName,scope));
            require(valid(job),"Actual independently admitted named Job unavailable");
            require(member(w,self,job),"Actual supervisor outside approved control Job");
            require(!member(w,measurementObserver,job)&&!member(w,stopObserver,job),"Actual independent observer is inside the controlled Job");
            boolean parentInJob=member(w,parent,job);
            Limits limits=jobLimits(w,job,admission);
            List<MemoryAddress> approvedParticipants=List.of(parent,self,measurementObserver,stopObserver);
            protectedJob(w,job,approvedParticipants);
            measurementToken=observerToken(w,measurementObserver);stopToken=observerToken(w,stopObserver);
            access(w,job,measurementToken,JOB_QUERY,true);
            access(w,job,stopToken,JOB_TERMINATE,true);

            long sweepStart=w.now();
            List<Long> before=members(w,job,admission.reservedProcessIdentities());
            require(before.contains(child.pid()),"Actual Job census omits current supervisor");
            Accounting initial=accounting(w,job);
            require(initial.active()==before.size(),"Actual initial Job accounting differs from census");
            within(initial.cpuTicks()<=Math.multiplyExact(admission.cpuMs(),10000L)&&initial.terminatedByLimit()==0,
                    "Actual initial control-plane CPU/control limit exceeded");
            within(initial.total()<=admission.reservedProcessIdentities()&&initial.total()-(parentInJob?1:0)<=admission.reservedChildStarts(),
                    "Actual initial control-plane actor reservation exceeded");
            long rss=0;List<Map<String,Object>> actualMembers=new ArrayList<>();
            for(long pid:before){
                MemoryAddress h=held(w,handles,pid,true);
                ProcessIdentity started=identity(w,h);require(member(w,h,job),"Actual process left guarded control Job");
                access(w,h,measurementToken,QUERY|VM_READ|SYNCHRONIZE,false);
                long observed=workingSet(w,h),point=w.now();
                rss=Math.addExact(rss,observed);
                within(rss<=admission.rssBytes(),"Actual observed control-plane RSS subset exceeds cap");
                same(started,identity(w,h),"Actual process generation changed during RSS census");
                require(member(w,h,job),"Actual process escaped during RSS census");
                actualMembers.add(Json.obj("identity",wire(started),"working_set_bytes",Long.toString(observed),"observed_mono_ns",Long.toString(point)));
            }
            List<Long> after=members(w,job,admission.reservedProcessIdentities());Accounting finalAccount=accounting(w,job);
            long sweepEnd=w.now();
            same(before,after,"Actual control Job membership changed during sweep");
            require(sweepEnd>=sweepStart&&sweepEnd-sweepStart<=200_000_000L,"Actual control-plane RSS sweep exceeded bounded evidence interval");
            require(finalAccount.active()==after.size()&&finalAccount.total()>=after.size()&&finalAccount.total()>=initial.total(),
                    "Actual Job cumulative actor accounting differs");
            within(finalAccount.total()<=admission.reservedProcessIdentities()
                    &&finalAccount.total()-(parentInJob?1:0)<=admission.reservedChildStarts(),"Actual control-plane actor reservation exceeded");
            require(finalAccount.cpuTicks()>=initial.cpuTicks(),"Actual control-plane cumulative CPU regressed");
            within(finalAccount.cpuTicks()<=Math.multiplyExact(admission.cpuMs(),10000L)
                    &&rss<=admission.rssBytes()&&finalAccount.terminatedByLimit()==0,"Actual control-plane resource cap exceeded");
            same(parentIdentity,identity(w,parent),"Actual parent identity changed");
            same(childIdentity,identity(w,self),"Actual child identity changed");
            same(measurementIdentity,identity(w,measurementObserver),"Actual measurement observer identity changed");
            same(stopIdentity,identity(w,stopObserver),"Actual stop observer identity changed");
            require(member(w,self,job)&&!member(w,measurementObserver,job)&&!member(w,stopObserver,job),"Actual independent control domain changed");
            same(limits,jobLimits(w,job,admission),"Actual named Job control readback changed");
            protectedJob(w,job,approvedParticipants);
            recheckPipe(w,input,-10,parentIdentity.pid());recheckPipe(w,output,-11,parentIdentity.pid());
            return Json.obj("kind","WINDOWS_INHERITED_PRIVATE_PIPE_JOB","run_id",admission.runId(),"job_name",jobName,
                    "actual_control_machine",machine,
                    "actual_parent",wire(parentIdentity),"actual_supervisor",wire(childIdentity),"actual_measurement_observer",wire(measurementIdentity),
                    "actual_stop_observer",wire(stopIdentity),"stdin",input.wire(),"stdout",output.wire(),
                    "actual_job_controls",limits.wire(),"parent_in_job",parentInJob,"actual_supervisor_membership",true,
                    "measurement_observer_outside_job",true,"stop_observer_outside_job",true,"stop_observer_specific_acl_access","JOB_OBJECT_TERMINATE",
                    "actual_job_owner_and_control_acl","APPROVED_PARTICIPANTS_AND_OS_SYSTEM_ADMINISTRATORS_ONLY",
                    "measurement_observer_specific_acl_access","JOB_OBJECT_QUERY_AND_MEMBER_PROCESS_ACCOUNTING",
                    "cpu_source",text(measurement,"cpu_source"),"rss_source",text(measurement,"rss_source"),
                    "stop_path",text(stop,"stop_path"),"cpu_total_100ns_ticks",Long.toString(finalAccount.cpuTicks()),
                    "rss_sum_working_set_bytes",Long.toString(rss),"physical_associated_count",Long.toString(finalAccount.total()),
                    "membership_before",before.stream().map(String::valueOf).toList(),"membership_after",after.stream().map(String::valueOf).toList(),
                    "actual_members",actualMembers,"sweep_started_mono_ns",Long.toString(sweepStart),"sweep_completed_mono_ns",Long.toString(sweepEnd),
                    "sample_period_ms",Long.toString(number(measurement,"sample_period_ms")),"maximum_gap_ms",Long.toString(number(measurement,"maximum_gap_ms")),
                    "approved_wall_limit_ms",Long.toString(admission.wallMs()),"wall_guard_observer",wire(measurementIdentity));
        }catch(AicException e){throw e;}
        catch(RuntimeException|LinkageError e){throw blocked("Actual Windows control-plane admission evidence unavailable");}
        finally{
            if(output!=null&&valid(output.proofHandle()))w.close(output.proofHandle());
            if(input!=null&&valid(input.proofHandle()))w.close(input.proofHandle());
            if(valid(stopToken))w.close(stopToken);if(valid(measurementToken))w.close(measurementToken);
            if(valid(job))w.close(job);for(MemoryAddress h:handles.values())w.close(h);
        }
    }
    private record ProcessAccess(long pid,int rights) {}
    private static MemoryAddress held(Win w,Map<ProcessAccess,MemoryAddress> handles,long pid,boolean member){
        int rights=QUERY|SYNCHRONIZE|(member?VM_READ|READ_CONTROL:0);
        ProcessAccess key=new ProcessAccess(pid,rights);MemoryAddress h=handles.get(key);
        if(h==null){h=process(w,pid,rights);handles.put(key,h);}
        return h;
    }
}
