package aic;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import jdk.incubator.foreign.CLinker;
import jdk.incubator.foreign.FunctionDescriptor;
import jdk.incubator.foreign.MemoryAccess;
import jdk.incubator.foreign.MemoryAddress;
import jdk.incubator.foreign.MemoryLayout;
import jdk.incubator.foreign.MemorySegment;
import jdk.incubator.foreign.ResourceScope;

/** Darwin-only inherited controller observation. Called inside the private supervisor,
 * after the assembly has independently acquired the protected admission records. */
final class R8MacSupervisorPeer {
    private R8MacSupervisorPeer() {}

    static final String CPU_SOURCE="libproc:proc_pid_rusage:RUSAGE_INFO_V0:ri_user_time+ri_system_time:mach_timebase_info";
    static final String RSS_SOURCE="libproc:proc_pidinfo:PROC_PIDTASKINFO:pti_resident_size";
    private static final int PIPE_TYPE=6, LIST_FDS=1, BSD_INFO=3, TASK_INFO=4, PIPE_INFO=6;
    private static final int BSD_SIZE=136, TASK_SIZE=96, PIPE_SIZE=184, FD_SIZE=8, RUSAGE_SIZE=96;
    private static final int READ=1, WRITE=2, MAX_FDS=32768;

    private record Actor(int pid,int parent,long uid,long realUid,long generation,long startSeconds,long startMicros,
                         long userTicks,long systemTicks,long resident,String image) {
        String nativeGeneration(){return Long.toUnsignedString(generation);}
        boolean sameGeneration(Actor other){return pid==other.pid&&parent==other.parent&&uid==other.uid&&realUid==other.realUid
                &&generation==other.generation&&startSeconds==other.startSeconds&&startMicros==other.startMicros&&image.equals(other.image);}
    }
    private record Pipe(int fd,int access,long handle,long peer) {
        boolean opposite(Pipe other){return handle==other.peer&&peer==other.handle&&access!=other.access;}
        String handleText(){return Long.toUnsignedString(handle,16);}
        String peerText(){return Long.toUnsignedString(peer,16);}
    }
    private record Endpoints(Pipe childInput,Pipe childOutput,Pipe parentOutput,Pipe parentInput) {}
    private record Limit(long soft,long hard) {}

    static Map<String,Object> verify(R8GuardLauncher.BootstrapClaim claim,R8GuardLauncher.ChildPeer child,
                                     Map<String,Object> domain,Map<String,Object> measurement,Map<String,Object> stop) {
        try {
            require(claim.host()==R8Product.Host.MACOS&&"Mac OS X".equals(System.getProperty("os.name"))
                    && Runtime.version().feature()==17&&Set.of("x86_64","amd64","aarch64","arm64").contains(System.getProperty("os.arch")),
                    "Actual Darwin Java17 control ABI unavailable");
            require(claim.installation().facilities() instanceof R8HostProviders.MacFacilities,"Darwin host facility absent");
            R8HostProviders.MacFacilities facilities=(R8HostProviders.MacFacilities)claim.installation().facilities();
            validateHeaders(facilities);
            int own=Math.toIntExact(child.pid()), parent=Math.toIntExact(claim.parent().pid());
            require(own>0&&parent>0&&own!=parent&&integer(Native.GETPID)==own&&integer(Native.GETPPID)==parent,
                    "Actual Darwin direct parent differs");
            Actor p0=actor(parent), c0=actor(own);
            require(c0.parent()==parent&&c0.uid()==Integer.toUnsignedLong(integer(Native.GETEUID))
                    &&c0.realUid()==Integer.toUnsignedLong(integer(Native.GETUID))&&p0.uid()==c0.uid()&&p0.realUid()==c0.realUid(),
                    "Actual Darwin peer ownership or direct relationship differs");
            require(Path.of(p0.image()).toRealPath().equals(Path.of(claim.parent().commandPath()))
                    &&Path.of(c0.image()).toRealPath().equals(child.javaExecutable()),"Actual libproc process image differs");
            checkJavaGeneration(p0,claim.parent().generation());checkJavaGeneration(c0,child.generation());

            Endpoints initial=endpoints(parent,own);
            String scope=scope(p0,c0);
            require(scope.equals(text(domain,"domain_path"))&&scope.equals(text(measurement,"domain_path"))
                    &&scope.equals(text(stop,"domain_path")),"Protected Darwin direct broker scope differs");
            require(CPU_SOURCE.equals(text(measurement,"cpu_source"))&&RSS_SOURCE.equals(text(measurement,"rss_source")),
                    "Actual Darwin CPU or resident metric differs");
            // Only the direct owner can provide the required wait4 terminal proof.
            // The independently protected stop record is the authority for its stop
            // facility. Peer FDs and matching UIDs cannot establish signal authority.
            for(Map<String,Object> observer:List.of(measurement,stop)){
                require(number(observer,"observer_pid")==parent&&claim.parent().generation().equals(text(observer,"observer_generation")),
                        "Independent Darwin direct broker observer unavailable");
            }
            require((scope+":SIGKILL/wait4").equals(text(stop,"stop_path")),"Protected Darwin owned-child stop facility differs");
            require(claim.installation().proofFiles().containsKey(R8HostProviders.ProofRole.STOP_AUTHORITY)
                    &&claim.installation().proofFiles().containsKey(R8HostProviders.ProofRole.ISOLATION),"Independent Darwin stop or containment proof absent");
            R8GuardLauncher.readPinnedMetadata(claim.installation().proofFiles().get(R8HostProviders.ProofRole.STOP_AUTHORITY));
            R8GuardLauncher.readPinnedMetadata(claim.installation().proofFiles().get(R8HostProviders.ProofRole.ISOLATION));

            R8GuardLauncher.ControlAdmission admission=claim.controlAdmission();
            long maxCpuSeconds=Math.addExact(admission.cpuMs(),999)/1000;
            long maxVa=Math.addExact(facilities.startupVaBytes(),admission.rssBytes());
            require(facilities.startupVaBytes()>0,"Actual supervisor VA reservation unavailable");
            Limit cpu=limit(0,maxCpuSeconds), data=limit(2,admission.rssBytes()), address=limit(5,maxVa);
            require(children(parent).contains(own),"Actual direct child absent from parent census");
            require(children(own).isEmpty(),"Unregistered physical supervisor descendants before protected start");
            long[] timebase=timebase();
            long continuous=longValue(Native.CONTINUOUS);
            require(continuous>0,"Darwin continuous clock unavailable");
            Actor p1=actor(parent), c1=actor(own);
            require(p0.sameGeneration(p1)&&c0.sameGeneration(c1)&&integer(Native.GETPPID)==parent,"Darwin peer generation changed during observation");
            checkJavaGeneration(p1,claim.parent().generation());checkJavaGeneration(c1,child.generation());
            require(initial.equals(endpoints(parent,own))&&children(own).isEmpty(),"Darwin inherited pipe or actor registry changed during observation");
            require(cpu.equals(limit(0,maxCpuSeconds))&&data.equals(limit(2,admission.rssBytes()))&&address.equals(limit(5,maxVa)),
                    "Actual Darwin control limits changed during observation");
            long cpuNs=ceilNanos(c1.userTicks(),c1.systemTicks(),timebase);
            require(cpuNs<=Math.multiplyExact(admission.cpuMs(),1_000_000L)&&c1.resident()<=admission.rssBytes(),
                    "Observed Darwin supervisor resource allowance exceeded");

            return Json.obj("kind","DARWIN_INHERITED_PIPE","parent_pid",Long.toString(parent),"parent_generation",claim.parent().generation(),
                    "parent_native_generation",p1.nativeGeneration(),"child_pid",Long.toString(own),"child_generation",child.generation(),
                    "child_native_generation",c1.nativeGeneration(),"uid",Long.toString(c1.uid()),"stdin_pipe",pipeEvidence(initial.childInput(),initial.parentOutput()),
                    "stdout_pipe",pipeEvidence(initial.childOutput(),initial.parentInput()),"domain",scope,
                    "domain_ref",admission.actualDomain().wire(),"reservation_ref",admission.reservation().wire(),
                    "measurement_ref",admission.measurement().wire(),"stop_ref",admission.independentStop().wire(),
                    "cpu_limit_seconds",limitEvidence(cpu),"data_limit_bytes",limitEvidence(data),"address_limit_bytes",limitEvidence(address),
                    "proc_info_header",facilities.procInfoHeader().ref("darwin-proc-info-sdk"),"resource_header",facilities.resourceHeader().ref("darwin-resource-sdk"),
                    "mach_timebase_numer",Long.toString(timebase[0]),"mach_timebase_denom",Long.toString(timebase[1]),
                    "observed_continuous_ticks",Long.toUnsignedString(continuous),"observed_cpu_ns_upper",Long.toString(cpuNs),
                    "observed_rss_bytes",Long.toString(c1.resident()),"observed_process_ids",List.of(Long.toString(own)),
                    "actual_actor_sample",Json.obj("pid",Long.toString(own),"generation",c1.nativeGeneration(),"user_ticks",Long.toString(c1.userTicks()),
                            "system_ticks",Long.toString(c1.systemTicks()),"rss_bytes",Long.toString(c1.resident())));
        }catch(AicException e){throw e;}
        catch(Exception|LinkageError e){throw blocked("Actual Darwin inherited peer, SDK ABI or control readback unavailable");}
    }

    private static String scope(Actor p,Actor c){return "darwin-owned-child:"+p.pid()+":"+p.nativeGeneration()+":"+c.pid()+":"+c.nativeGeneration();}
    private static Map<String,Object> pipeEvidence(Pipe child,Pipe parent){return Json.obj("child_fd",Integer.toString(child.fd()),
            "child_handle",child.handleText(),"child_peer",child.peerText(),"parent_fd",Integer.toString(parent.fd()),
            "parent_handle",parent.handleText(),"parent_peer",parent.peerText(),"child_access",Integer.toString(child.access()),"parent_access",Integer.toString(parent.access()));}
    private static Map<String,Object> limitEvidence(Limit l){return Json.obj("soft",Long.toString(l.soft()),"hard",Long.toString(l.hard()));}
    private static String text(Map<String,Object> m,String k){return Json.text(m.get(k));}
    private static long number(Map<String,Object> m,String k){return R8Budget.unsigned(m.get(k));}
    private static AicException blocked(String m){return new AicException("E_ENFORCEMENT_UNAVAILABLE",m);}
    private static void require(boolean b,String m){if(!b)throw blocked(m);}

    // Apple XNU proc_info.h and resource.h: validate exact member declarations
    // against the actual pinned SDK, then independently check returned libproc sizes.
    private static void validateHeaders(R8HostProviders.MacFacilities f){
        String proc=source(f.procInfoHeader()), resource=source(f.resourceHeader());
        macro(proc,"PROC_PIDLISTFDS",LIST_FDS);macro(proc,"PROC_PIDTBSDINFO",BSD_INFO);macro(proc,"PROC_PIDTASKINFO",TASK_INFO);
        macro(proc,"PROC_PIDFDPIPEINFO",PIPE_INFO);macro(proc,"PROX_FDTYPE_PIPE",PIPE_TYPE);
        fields(proc,"proc_fdinfo","int32_t proc_fd;uint32_t proc_fdtype;");
        fields(proc,"proc_fileinfo","uint32_t fi_openflags;uint32_t fi_status;off_t fi_offset;int32_t fi_type;uint32_t fi_guardflags;");
        fields(proc,"vinfo_stat","uint32_t vst_dev;uint16_t vst_mode;uint16_t vst_nlink;uint64_t vst_ino;uid_t vst_uid;gid_t vst_gid;"
                +"int64_t vst_atime;int64_t vst_atimensec;int64_t vst_mtime;int64_t vst_mtimensec;int64_t vst_ctime;int64_t vst_ctimensec;"
                +"int64_t vst_birthtime;int64_t vst_birthtimensec;off_t vst_size;int64_t vst_blocks;int32_t vst_blksize;uint32_t vst_flags;uint32_t vst_gen;uint32_t vst_rdev;int64_t vst_qspare[2];");
        fields(proc,"pipe_info","struct vinfo_stat pipe_stat;uint64_t pipe_handle;uint64_t pipe_peerhandle;int pipe_status;int rfu_1;");
        fields(proc,"pipe_fdinfo","struct proc_fileinfo pfi;struct pipe_info pipeinfo;");
        fields(proc,"proc_bsdinfo","uint32_t pbi_flags;uint32_t pbi_status;uint32_t pbi_xstatus;uint32_t pbi_pid;uint32_t pbi_ppid;"
                +"uid_t pbi_uid;gid_t pbi_gid;uid_t pbi_ruid;gid_t pbi_rgid;uid_t pbi_svuid;gid_t pbi_svgid;uint32_t rfu_1;"
                +"char pbi_comm[MAXCOMLEN];char pbi_name[2*MAXCOMLEN];uint32_t pbi_nfiles;uint32_t pbi_pgid;uint32_t pbi_pjobc;"
                +"uint32_t e_tdev;uint32_t e_tpgid;int32_t pbi_nice;uint64_t pbi_start_tvsec;uint64_t pbi_start_tvusec;");
        fields(proc,"proc_taskinfo","uint64_t pti_virtual_size;uint64_t pti_resident_size;uint64_t pti_total_user;uint64_t pti_total_system;"
                +"uint64_t pti_threads_user;uint64_t pti_threads_system;int32_t pti_policy;int32_t pti_faults;int32_t pti_pageins;int32_t pti_cow_faults;"
                +"int32_t pti_messages_sent;int32_t pti_messages_received;int32_t pti_syscalls_mach;int32_t pti_syscalls_unix;int32_t pti_csw;"
                +"int32_t pti_threadnum;int32_t pti_numrunning;int32_t pti_priority;");
        macro(resource,"RLIMIT_CPU",0);macro(resource,"RLIMIT_DATA",2);macro(resource,"RLIMIT_AS",5);macro(resource,"RUSAGE_INFO_V0",0);
        fields(resource,"rlimit","rlim_t rlim_cur;rlim_t rlim_max;");
        fields(resource,"rusage_info_v0","uint8_t ri_uuid[16];uint64_t ri_user_time;uint64_t ri_system_time;uint64_t ri_pkg_idle_wkups;"
                +"uint64_t ri_interrupt_wkups;uint64_t ri_pageins;uint64_t ri_wired_size;uint64_t ri_resident_size;uint64_t ri_phys_footprint;"
                +"uint64_t ri_proc_start_abstime;uint64_t ri_proc_exit_abstime;");
    }
    private static String source(R8HostProviders.PinnedFile pin){return new String(R8GuardLauncher.readPinnedMetadata(pin),StandardCharsets.UTF_8)
            .replaceAll("(?s)/\\*.*?\\*/","").replaceAll("(?m)//[^\\r\\n]*","");}
    private static void macro(String text,String name,int value){require(Pattern.compile("(?m)^\\s*#\\s*define\\s+"+name+"\\s+"+value+"[ \\t]*$").matcher(text).find(),"Darwin SDK selector differs: "+name);}
    private static void fields(String text,String name,String declarations){
        var m=Pattern.compile("\\bstruct\\s+"+name+"\\s*\\{([^{}]*)\\}\\s*;",Pattern.DOTALL).matcher(text);
        require(m.find()&&m.group(1).replaceAll("\\s+","").equals(declarations.replaceAll("\\s+","")),"Darwin SDK layout differs: "+name);
    }

    private static Actor actor(int pid)throws Exception{
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment first=buffer(RUSAGE_SIZE,s), last=buffer(RUSAGE_SIZE,s), bsd=buffer(BSD_SIZE,s), task=buffer(TASK_SIZE,s), path=buffer(4096,s);
            require(integer(Native.RUSAGE,pid,0,first.address())==0,"Darwin process generation unavailable");
            require(integer(Native.PIDINFO,pid,BSD_INFO,0L,bsd.address(),BSD_SIZE)==BSD_SIZE
                    &&integer(Native.PIDINFO,pid,TASK_INFO,0L,task.address(),TASK_SIZE)==TASK_SIZE,"Actual Darwin libproc layout differs");
            require(integer(Native.PIDPATH,pid,path.address(),4096)>0&&integer(Native.RUSAGE,pid,0,last.address())==0,"Actual Darwin process identity unavailable");
            long generation=MemoryAccess.getLongAtOffset(first,80), seconds=MemoryAccess.getLongAtOffset(bsd,120), micros=MemoryAccess.getLongAtOffset(bsd,128);
            require(generation!=0&&generation==MemoryAccess.getLongAtOffset(last,80)&&MemoryAccess.getLongAtOffset(first,88)==0
                    &&MemoryAccess.getLongAtOffset(last,88)==0&&MemoryAccess.getIntAtOffset(bsd,12)==pid&&seconds>0&&micros>=0&&micros<1_000_000,
                    "Darwin PID generation changed or invalid");
            long user=MemoryAccess.getLongAtOffset(last,16),system=MemoryAccess.getLongAtOffset(last,24),rss=MemoryAccess.getLongAtOffset(task,8);
            require(user>=0&&system>=0&&rss>0,"Darwin process metric outside supported range");
            return new Actor(pid,MemoryAccess.getIntAtOffset(bsd,16),Integer.toUnsignedLong(MemoryAccess.getIntAtOffset(bsd,20)),
                    Integer.toUnsignedLong(MemoryAccess.getIntAtOffset(bsd,28)),generation,seconds,micros,user,system,rss,CLinker.toJavaString(path));
        }
    }
    private static void checkJavaGeneration(Actor actor,String expected){
        ProcessHandle h=ProcessHandle.of(actor.pid()).filter(ProcessHandle::isAlive).orElseThrow(()->blocked("Actual Darwin process unavailable"));
        Instant start=h.info().startInstant().orElseThrow(()->blocked("Actual Darwin Java process generation unavailable"));
        require(expected.equals(start.toString())&&start.getEpochSecond()==actor.startSeconds(),"Java and native Darwin start identity differ");
    }
    private static Endpoints endpoints(int parent,int child)throws Exception{
        Pipe in=pipe(child,0),out=pipe(child,1);
        require(in.access()==READ&&out.access()==WRITE&&Set.of(in.handle(),in.peer(),out.handle(),out.peer()).size()==4,
                "Independent two-way inherited Darwin pipe endpoints unavailable");
        List<Pipe> from=new ArrayList<>(),to=new ArrayList<>();
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment list=buffer((long)MAX_FDS*FD_SIZE,s);
            int bytes=integer(Native.PIDINFO,parent,LIST_FDS,0L,list.address(),MAX_FDS*FD_SIZE);
            require(bytes>0&&bytes<MAX_FDS*FD_SIZE&&bytes%FD_SIZE==0,"Darwin parent descriptor census unavailable or truncated");
            Set<Integer> seen=new HashSet<>();
            for(int offset=0;offset<bytes;offset+=FD_SIZE){
                int fd=MemoryAccess.getIntAtOffset(list,offset),type=MemoryAccess.getIntAtOffset(list,offset+4);
                require(fd>=0&&seen.add(fd),"Darwin parent descriptor census invalid");
                if(type!=PIPE_TYPE)continue;
                Pipe p=pipe(parent,fd);
                if(in.opposite(p))from.add(p);
                if(out.opposite(p))to.add(p);
            }
        }
        require(from.size()==1&&to.size()==1&&from.get(0).access()==WRITE&&to.get(0).access()==READ,"Darwin inherited reciprocal parent endpoints missing or ambiguous");
        require(in.equals(pipe(child,0))&&out.equals(pipe(child,1))&&from.get(0).equals(pipe(parent,from.get(0).fd()))
                &&to.get(0).equals(pipe(parent,to.get(0).fd())),"Darwin reciprocal pipe descriptor generation changed");
        return new Endpoints(in,out,from.get(0),to.get(0));
    }
    private static Pipe pipe(int pid,int fd)throws Exception{
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment info=buffer(PIPE_SIZE,s);
            require(integer(Native.PIDFDINFO,pid,fd,PIPE_INFO,info.address(),PIPE_SIZE)==PIPE_SIZE,"Darwin pipe_fdinfo layout or descriptor unavailable");
            int access=MemoryAccess.getIntAtOffset(info,0)&(READ|WRITE);
            long handle=MemoryAccess.getLongAtOffset(info,160), peer=MemoryAccess.getLongAtOffset(info,168);
            require((access==READ||access==WRITE)&&handle!=0&&peer!=0&&handle!=peer,"Actual Darwin directional pipe identity unavailable");
            return new Pipe(fd,access,handle,peer);
        }
    }
    private static Set<Integer> children(int pid)throws Exception{
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment list=buffer(4096,s);
            MemoryAddress errno=(MemoryAddress)invoke(Native.ERRNO);
            require(!errno.equals(MemoryAddress.NULL),"Darwin errno unavailable");
            MemorySegment error=errno.asSegment(4,s);MemoryAccess.setInt(error,0);
            int n=integer(Native.LIST_CHILDREN,pid,list.address(),4096);
            require(n>=0&&n<1024&&MemoryAccess.getInt(error)==0,"Darwin direct child census unavailable or truncated");
            Set<Integer> found=new HashSet<>();
            for(int i=0;i<n;i++){int child=MemoryAccess.getIntAtOffset(list,i*4L);require(child>0&&found.add(child),"Darwin direct child census invalid");}
            return Set.copyOf(found);
        }
    }
    private static Limit limit(int selector,long maximum)throws Exception{
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment info=buffer(16,s);
            require(integer(Native.GETRLIMIT,selector,info.address())==0,"Actual Darwin getrlimit unavailable");
            long soft=MemoryAccess.getLongAtOffset(info,0),hard=MemoryAccess.getLongAtOffset(info,8);
            require(soft>0&&soft<=hard&&hard<=maximum&&hard<Long.MAX_VALUE,"Actual Darwin finite supervisor resource control unavailable");
            return new Limit(soft,hard);
        }
    }
    private static long[] timebase()throws Exception{
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment info=buffer(8,s);
            require(integer(Native.TIMEBASE,info.address())==0,"Mach timebase unavailable");
            long n=Integer.toUnsignedLong(MemoryAccess.getIntAtOffset(info,0)),d=Integer.toUnsignedLong(MemoryAccess.getIntAtOffset(info,4));
            require(n>0&&d>0,"Invalid Mach timebase");return new long[]{n,d};
        }
    }
    private static long ceilNanos(long user,long sys,long[] timebase){
        BigInteger sum=BigInteger.valueOf(user).add(BigInteger.valueOf(sys)).multiply(BigInteger.valueOf(timebase[0]));
        BigInteger divisor=BigInteger.valueOf(timebase[1]);return sum.add(divisor.subtract(BigInteger.ONE)).divide(divisor).longValueExact();
    }
    private static MemorySegment buffer(long n,ResourceScope s){return MemorySegment.allocateNative(n,8,s).fill((byte)0);}
    private static int integer(MethodHandle h,Object... args)throws Exception{return (int)invoke(h,args);}
    private static long longValue(MethodHandle h,Object... args)throws Exception{return (long)invoke(h,args);}
    private static Object invoke(MethodHandle h,Object... args)throws Exception{
        try{return h.invokeWithArguments(args);}catch(Throwable e){if(e instanceof Exception x)throw x;throw new IllegalStateException("Darwin fixed native call failed",e);}
    }
    /** Standard Apple LP64 libSystem/libproc symbols, loaded only on this private Darwin path. */
    private static final class Native {
        private static final CLinker C=CLinker.getInstance();
        private static final MemoryLayout I=CLinker.C_INT,L=CLinker.C_LONG,P=CLinker.C_POINTER;
        private static final Class<?> A=MemoryAddress.class;
        private static MethodHandle bind(String name,Class<?> result,MemoryLayout layout,Class<?>[] args,MemoryLayout... parameters){
            return C.downcallHandle(CLinker.systemLookup().lookup(name).orElseThrow(),MethodType.methodType(result,args),FunctionDescriptor.of(layout,parameters));
        }
        private static final MethodHandle GETPID=bind("getpid",int.class,I,new Class<?>[]{}),GETPPID=bind("getppid",int.class,I,new Class<?>[]{}),
                GETUID=bind("getuid",int.class,I,new Class<?>[]{}),GETEUID=bind("geteuid",int.class,I,new Class<?>[]{});
        private static final MethodHandle PIDINFO=bind("proc_pidinfo",int.class,I,new Class<?>[]{int.class,int.class,long.class,A,int.class},I,I,L,P,I),
                PIDFDINFO=bind("proc_pidfdinfo",int.class,I,new Class<?>[]{int.class,int.class,int.class,A,int.class},I,I,I,P,I),
                PIDPATH=bind("proc_pidpath",int.class,I,new Class<?>[]{int.class,A,int.class},I,P,I),
                RUSAGE=bind("proc_pid_rusage",int.class,I,new Class<?>[]{int.class,int.class,A},I,I,P),
                LIST_CHILDREN=bind("proc_listchildpids",int.class,I,new Class<?>[]{int.class,A,int.class},I,P,I),
                GETRLIMIT=bind("getrlimit",int.class,I,new Class<?>[]{int.class,A},I,P),TIMEBASE=bind("mach_timebase_info",int.class,I,new Class<?>[]{A},P),
                CONTINUOUS=bind("mach_continuous_time",long.class,L,new Class<?>[]{}),ERRNO=bind("__error",A,P,new Class<?>[]{});
    }
}
