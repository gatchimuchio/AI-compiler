package aic;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.util.List;
import java.util.Map;
import java.util.ArrayList;
import java.nio.file.Files;
import java.nio.file.Path;
import jdk.incubator.foreign.CLinker;
import jdk.incubator.foreign.FunctionDescriptor;
import jdk.incubator.foreign.MemoryAccess;
import jdk.incubator.foreign.MemoryAddress;
import jdk.incubator.foreign.MemorySegment;
import jdk.incubator.foreign.ResourceScope;

/** Linux LP64 clock binding, loaded only in the native-access supervisor. */
final class R8LinuxClock {
    private static final MethodHandle CLOCK = CLinker.getInstance().downcallHandle(
            CLinker.systemLookup().lookup("clock_gettime").orElseThrow(),
            MethodType.methodType(int.class, int.class, MemoryAddress.class),
            FunctionDescriptor.of(CLinker.C_INT, CLinker.C_INT, CLinker.C_POINTER));
    private static final MethodHandle PIDFD = CLinker.getInstance().downcallHandle(
            CLinker.systemLookup().lookup("pidfd_open").orElseThrow(),
            MethodType.methodType(int.class, int.class, int.class),
            FunctionDescriptor.of(CLinker.C_INT, CLinker.C_INT, CLinker.C_INT));
    private static final MethodHandle CLOSE = CLinker.getInstance().downcallHandle(
            CLinker.systemLookup().lookup("close").orElseThrow(),
            MethodType.methodType(int.class, int.class),
            FunctionDescriptor.of(CLinker.C_INT, CLinker.C_INT));
    private static final MethodHandle PRCTL = CLinker.getInstance().downcallHandle(
            CLinker.systemLookup().lookup("prctl").orElseThrow(),
            MethodType.methodType(int.class, int.class, long.class, long.class, long.class, long.class),
            FunctionDescriptor.of(CLinker.C_INT, CLinker.C_INT,
                    CLinker.asVarArg(CLinker.C_LONG), CLinker.asVarArg(CLinker.C_LONG),
                    CLinker.asVarArg(CLinker.C_LONG), CLinker.asVarArg(CLinker.C_LONG)));
    private static MethodHandle sym(String name,MethodType type,FunctionDescriptor descriptor){
        return CLinker.getInstance().downcallHandle(CLinker.systemLookup().lookup(name).orElseThrow(),type,descriptor);
    }
    private static final MethodHandle EXEC=sym("execve",MethodType.methodType(int.class,MemoryAddress.class,MemoryAddress.class,MemoryAddress.class),
            FunctionDescriptor.of(CLinker.C_INT,CLinker.C_POINTER,CLinker.C_POINTER,CLinker.C_POINTER));
    private static final MethodHandle CHDIR=sym("chdir",MethodType.methodType(int.class,MemoryAddress.class),
            FunctionDescriptor.of(CLinker.C_INT,CLinker.C_POINTER));
    private static final MethodHandle OPEN=sym("open",MethodType.methodType(int.class,MemoryAddress.class,int.class,int.class),
            FunctionDescriptor.of(CLinker.C_INT,CLinker.C_POINTER,CLinker.C_INT,CLinker.asVarArg(CLinker.C_INT)));
    private static final MethodHandle DUP2=sym("dup2",MethodType.methodType(int.class,int.class,int.class),
            FunctionDescriptor.of(CLinker.C_INT,CLinker.C_INT,CLinker.C_INT));
    private static final MethodHandle CLOSE_RANGE=sym("close_range",MethodType.methodType(int.class,int.class,int.class,int.class),
            FunctionDescriptor.of(CLinker.C_INT,CLinker.C_INT,CLinker.C_INT,CLinker.C_INT));
    private static final MethodHandle FCNTL_SET=sym("fcntl",MethodType.methodType(int.class,int.class,int.class,int.class),
            FunctionDescriptor.of(CLinker.C_INT,CLinker.C_INT,CLinker.C_INT,CLinker.asVarArg(CLinker.C_INT)));
    private static final MethodHandle FCNTL_GET=sym("fcntl",MethodType.methodType(int.class,int.class,int.class),
            FunctionDescriptor.of(CLinker.C_INT,CLinker.C_INT,CLinker.C_INT));
    private static final MethodHandle GETTID=sym("gettid",MethodType.methodType(int.class),FunctionDescriptor.of(CLinker.C_INT));
    private static final MethodHandle GET_AFFINITY=sym("sched_getaffinity",MethodType.methodType(int.class,int.class,long.class,MemoryAddress.class),FunctionDescriptor.of(CLinker.C_INT,CLinker.C_INT,CLinker.C_LONG,CLinker.C_POINTER));
    private static final MethodHandle SET_AFFINITY=sym("sched_setaffinity",MethodType.methodType(int.class,int.class,long.class,MemoryAddress.class),FunctionDescriptor.of(CLinker.C_INT,CLinker.C_INT,CLinker.C_LONG,CLinker.C_POINTER));
    private static final MethodHandle SECCOMP_SYSCALL=sym("syscall",MethodType.methodType(long.class,long.class,long.class,long.class,MemoryAddress.class),
            FunctionDescriptor.of(CLinker.C_LONG,CLinker.C_LONG,CLinker.asVarArg(CLinker.C_LONG),CLinker.asVarArg(CLinker.C_LONG),CLinker.asVarArg(CLinker.C_POINTER)));

    private R8LinuxClock() {}

    /** Runtime part of the independently source-pinned RV64 JDK17 ABI qualification.
     * Exercise actual LP64 size, integer return, pointer out-parameter and LP64D
     * floating-point return conventions through the installed linker and libc. */
    static void requireRv64Binding(){
        if(!"Linux".equals(System.getProperty("os.name"))||!"riscv64".equals(System.getProperty("os.arch"))||Runtime.version().feature()!=17)throw new IllegalStateException("Actual RV64 Linux JDK17 control ABI required");
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            if(CLinker.C_INT.byteSize()!=4||CLinker.C_LONG.byteSize()!=8||CLinker.C_POINTER.byteSize()!=8||CLinker.C_DOUBLE.byteSize()!=8)throw new IllegalStateException("Actual RV64 LP64D C ABI type geometry differs");
            MethodHandle getpid=sym("getpid",MethodType.methodType(int.class),FunctionDescriptor.of(CLinker.C_INT));
            if((int)getpid.invokeExact()!=ProcessHandle.current().pid())throw new IllegalStateException("Actual RV64 FFM process identity differs");
            MethodHandle convert=sym("strtod",MethodType.methodType(double.class,MemoryAddress.class,MemoryAddress.class),FunctionDescriptor.of(CLinker.C_DOUBLE,CLinker.C_POINTER,CLinker.C_POINTER));
            MemorySegment input=CLinker.toCString("1.25",scope),end=MemorySegment.allocateNative(8,8,scope);
            double value=(double)convert.invokeExact(input.address(),end.address());
            if(Double.doubleToRawLongBits(value)!=Double.doubleToRawLongBits(1.25d)||!MemoryAccess.getAddress(end).equals(input.address().addOffset(4)))throw new IllegalStateException("Actual RV64 JDK17 LP64D floating-point/pointer ABI differs");
            if(boottime()<=0)throw new IllegalStateException("Actual RV64 Linux boot clock unavailable");
        }catch(Throwable failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual source-selected RV64 JDK17 LP64D runtime binding unavailable: "+failure.getClass().getSimpleName());}
    }

    /** Actual LP64 Linux CPU mask. Bound includes every processor index representable in the retained mask. */
    static byte[] cpuAffinity(int tid)throws Exception{
        if(tid<=0)throw new IllegalArgumentException("Actual native actor identity unavailable");
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment mask=MemorySegment.allocateNative(8192,8,scope);mask.fill((byte)0);
            if((int)GET_AFFINITY.invokeExact(tid,mask.byteSize(),mask.address())!=0)throw new IllegalStateException("Actual Linux CPU affinity unavailable");return mask.toByteArray();
        }catch(Throwable failure){if(failure instanceof Exception e)throw e;throw new IllegalStateException("Actual Linux affinity binding unavailable",failure);}
    }
    /** Actual Linux RISC-V hwprobe over the exact admitted target CPU mask.
     * The kernel supplies the intersection of boolean feature bits. */
    static byte[] rvHardwareQuery(byte[] affinity)throws Exception{
        if(!"riscv64".equals(System.getProperty("os.arch"))||affinity.length!=8192||java.util.BitSet.valueOf(affinity).isEmpty())throw new IllegalArgumentException("Actual RV64 target affinity unavailable");
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MethodHandle hwprobe=sym("syscall",MethodType.methodType(long.class,long.class,MemoryAddress.class,long.class,long.class,MemoryAddress.class,long.class),
                    FunctionDescriptor.of(CLinker.C_LONG,CLinker.C_LONG,CLinker.asVarArg(CLinker.C_POINTER),CLinker.asVarArg(CLinker.C_LONG),CLinker.asVarArg(CLinker.C_LONG),CLinker.asVarArg(CLinker.C_POINTER),CLinker.asVarArg(CLinker.C_LONG)));
            MemorySegment pairs=MemorySegment.allocateNative(5*16,8,scope).fill((byte)0),mask=MemorySegment.allocateNative(affinity.length,8,scope);
            mask.copyFrom(MemorySegment.ofArray(affinity));for(int i=0;i<5;i++)MemoryAccess.setLongAtOffset(pairs,16L*i,i);
            long result=(long)hwprobe.invokeExact(258L,pairs.address(),5L,(long)affinity.length,mask.address(),0L);
            if(result!=0||!java.util.Arrays.equals(affinity,mask.toByteArray()))throw new IllegalStateException("Actual RISC-V hardware query failed or changed the target CPU set");
            for(int i=0;i<5;i++)if(MemoryAccess.getLongAtOffset(pairs,16L*i)!=i)throw new IllegalStateException("Actual RISC-V hardware query key unavailable");
            return pairs.toByteArray();
        }catch(Throwable failure){if(failure instanceof Exception e)throw e;throw new IllegalStateException("Actual RISC-V hardware probe binding unavailable",failure);}
    }
    static void cpuAffinity(int tid,byte[] exact)throws Exception{
        if(tid<=0||exact.length!=8192||java.util.BitSet.valueOf(exact).isEmpty())throw new IllegalArgumentException("Actual native CPU affinity mask differs");
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment mask=MemorySegment.allocateNative(exact.length,8,scope);mask.copyFrom(MemorySegment.ofArray(exact));
            if((int)SET_AFFINITY.invokeExact(tid,mask.byteSize(),mask.address())!=0||!java.util.Arrays.equals(exact,cpuAffinity(tid)))throw new IllegalStateException("Actual Linux CPU affinity readback differs");
        }catch(Throwable failure){if(failure instanceof Exception e)throw e;throw new IllegalStateException("Actual Linux affinity change unavailable",failure);}
    }

    static long boottime() throws Exception {
        try (ResourceScope scope = ResourceScope.newConfinedScope()) {
            MemorySegment time = MemorySegment.allocateNative(16, 8, scope);
            int rc = (int) CLOCK.invokeExact(7, time.address()); // CLOCK_BOOTTIME
            if (rc != 0) throw new IllegalStateException("clock_gettime(CLOCK_BOOTTIME) failed");
            long sec = MemoryAccess.getLongAtOffset(time, 0);
            long ns = MemoryAccess.getLongAtOffset(time, 8);
            if (sec < 0 || ns < 0 || ns >= 1_000_000_000L) throw new IllegalStateException("invalid boot clock");
            return Math.addExact(Math.multiplyExact(sec, 1_000_000_000L), ns);
        } catch (Throwable e) {
            if (e instanceof Exception ex) throw ex;
            throw new IllegalStateException("Linux native boot clock unavailable", e);
        }
    }

    static int pidfd(int pid) throws Exception {
        try {
            int fd = (int) PIDFD.invokeExact(pid, 0);
            if (fd < 0) throw new IllegalStateException("pidfd_open failed");
            return fd;
        } catch (Throwable e) { throw new IllegalStateException("pidfd unavailable", e); }
    }

    /** The trusted Java exec caller need not be the process-group leader. */
    static int currentTid()throws Exception{
        try{int tid=(int)GETTID.invokeExact();if(tid<=0)throw new IllegalStateException("Actual Linux exec caller TID unavailable");return tid;}
        catch(Throwable error){throw new IllegalStateException("Actual Linux gettid unavailable",error);}
    }

    /** Give the exact Java thread that will execute execve an independently observable
     * kernel comm value. The name contains only the random per-unit gate identifier. */
    static void nameNativeGateThread(String name)throws Exception{
        if(!name.matches("aicn-[0-9a-f]{8}"))throw new IllegalArgumentException("Invalid native gate thread identity");
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            long address=CLinker.toCString(name,scope).address().toRawLongValue();
            if((int)PRCTL.invokeExact(15,address,0L,0L,0L)!=0)throw new IllegalStateException("Actual native gate thread name unavailable");
        }catch(Throwable failure){if(failure instanceof Exception e)throw e;throw new IllegalStateException("Actual native gate thread binding unavailable",failure);}
    }

    static void closeFd(int fd) throws Exception {
        try {
            if ((int) CLOSE.invokeExact(fd) != 0) throw new IllegalStateException("close PID identity handle failed");
        } catch (Throwable e) { throw new IllegalStateException("PID handle close failed", e); }
    }

    static void protectBootstrap() throws Exception {
        try {
            // PR_SET_DUMPABLE=4: the admitted program must not open the
            // bootstrap's private channel through its /proc file descriptors.
            int set = (int) PRCTL.invokeExact(4, 0L, 0L, 0L, 0L);
            int get = (int) PRCTL.invokeExact(3, 0L, 0L, 0L, 0L);
            if (set != 0 || get != 0) throw new IllegalStateException("bootstrap process protection unavailable");
        } catch (Throwable e) { throw new IllegalStateException("bootstrap protection unavailable", e); }
    }
    private static MemoryAddress vector(List<String> values,ResourceScope scope){
        if(values.size()>65536)throw new IllegalArgumentException("Invalid worker argument extent");
        MemorySegment addresses=MemorySegment.allocateNative((values.size()+1L)*8,8,scope).fill((byte)0);
        long size=0;
        for(int i=0;i<values.size();i++){
            String v=values.get(i);
            if(v.indexOf(0)>=0)throw new IllegalArgumentException("NUL in worker argument");
            size=Math.addExact(size,v.getBytes(java.nio.charset.StandardCharsets.UTF_8).length+1L);
            if(size>1_048_576)throw new IllegalArgumentException("Worker argv/env extent exceeded");
            MemoryAccess.setAddressAtOffset(addresses,i*8L,CLinker.toCString(v,scope).address());
        }
        return addresses.address();
    }
    static void prepareWorkerExec()throws Exception{
        try{if((int)CLOSE_RANGE.invokeExact(3,-1,4)!=0)throw new IllegalStateException("CLOEXEC worker boundary unavailable");}
        catch(Throwable e){throw new IllegalStateException("Actual worker descriptor isolation unavailable",e);}
    }
    private record Filter(int code,int jt,int jf,int value){}
    /** Process creation is forbidden in a worker/tool payload. pthread clone remains available.
     * Linux seccomp_data: nr i32 at 0, arch u32 at 4, args[0] u64 at 16.
     * Use TSYNC for the existing trusted bootstrap JVM as well as inheriting across exec. */
    static int installNoChildProcessFilter()throws Exception{
        String arch=System.getProperty("os.arch","");boolean x64=arch.equals("amd64")||arch.equals("x86_64");
        boolean a64=arch.equals("aarch64")||arch.equals("arm64"),rv64=arch.equals("riscv64");
        if(!x64&&!a64&&!rv64)throw new IllegalStateException("Actual Linux no-process filter ABI unavailable");
        int architecture=x64?0xc000003e:rv64?0xc00000f3:0xc00000b7,clone=x64?56:220;
        int kill=0x80000000,deny=0x00050001,nosys=0x00050026,allow=0x7fff0000;
        int threadMask=0x00010000|0x00000100|0x00000800; // CLONE_THREAD|CLONE_VM|CLONE_SIGHAND
        List<Filter> program=new ArrayList<>(List.of(new Filter(0x20,0,0,4),new Filter(0x15,1,0,architecture),new Filter(0x06,0,0,kill),new Filter(0x20,0,0,0)));
        if(x64){ // Reject x32 and other multiplexed syscall numbers.
            program.add(new Filter(0x35,0,1,0x40000000));program.add(new Filter(0x06,0,0,kill));
            program.add(new Filter(0x15,0,1,57));program.add(new Filter(0x06,0,0,deny));
            program.add(new Filter(0x15,0,1,58));program.add(new Filter(0x06,0,0,deny));
        }
        // clone3's argument struct cannot be inspected by classic BPF. ENOSYS permits libc's clone fallback.
        program.add(new Filter(0x15,0,1,435));program.add(new Filter(0x06,0,0,nosys));
        program.add(new Filter(0x15,0,4,clone));program.add(new Filter(0x20,0,0,16));
        program.add(new Filter(0x54,0,0,threadMask));program.add(new Filter(0x15,1,0,threadMask));program.add(new Filter(0x06,0,0,deny));
        program.add(new Filter(0x06,0,0,allow));
        int before=seccompFilters();
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment bpf=MemorySegment.allocateNative(program.size()*8L,4,scope).fill((byte)0);
            for(int i=0;i<program.size();i++){
                Filter f=program.get(i);long at=i*8L;
                MemoryAccess.setShortAtOffset(bpf,at,(short)f.code());MemoryAccess.setByteAtOffset(bpf,at+2,(byte)f.jt());
                MemoryAccess.setByteAtOffset(bpf,at+3,(byte)f.jf());MemoryAccess.setIntAtOffset(bpf,at+4,f.value());
            }
            MemorySegment descriptor=MemorySegment.allocateNative(16,8,scope).fill((byte)0);
            MemoryAccess.setShortAtOffset(descriptor,0,(short)program.size());MemoryAccess.setAddressAtOffset(descriptor,8,bpf.address());
            long rc=(long)SECCOMP_SYSCALL.invokeExact(x64?317L:277L,1L,1L,descriptor.address());
            if(rc!=0)throw new IllegalStateException("Actual Linux seccomp TSYNC failed: "+rc);
            int after=seccompFilters();if(after!=Math.addExact(before,1))throw new IllegalStateException("Actual inherited no-process filter count differs");return after;
        }catch(Throwable e){if(e instanceof Exception ex)throw ex;throw new IllegalStateException("Actual Linux seccomp filter unavailable",e);}
    }
    private static int seccompFilters()throws Exception{
        String status=Files.readString(Path.of("/proc/self/status"));
        if(status.length()>65536||status.lines().noneMatch(row->row.matches("NoNewPrivs:\\s+1"))||status.lines().noneMatch(row->row.matches("Seccomp:\\s+2")))
            throw new IllegalStateException("Actual bootstrap isolation unavailable before seccomp TSYNC");
        return Integer.parseInt(status.lines().filter(row->row.startsWith("Seccomp_filters:")).findFirst().orElseThrow().substring("Seccomp_filters:".length()).strip());
    }
    /** Exact worker exec retains the manager-owned private duplex fd0/fd1.
     * No Java child reaper or status protocol competes with the worker channel. */
    static void execWorker(String directory,List<String> argv,Map<String,String> env,String stderr)throws Exception{
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            if((int)CHDIR.invokeExact(CLinker.toCString(directory,s).address())!=0)
                throw new IllegalStateException("Worker directory not established");
            int fd=(int)OPEN.invokeExact(CLinker.toCString(stderr,s).address(),1|64|128|0x20000,0600);
            if(fd<0||(int)DUP2.invokeExact(fd,2)!=2)throw new IllegalStateException("Worker stderr not established");
            if(fd!=2&&(int)CLOSE.invokeExact(fd)!=0)throw new IllegalStateException("Worker stderr descriptor retained");
            if((int)CLOSE_RANGE.invokeExact(3,-1,4)!=0)throw new IllegalStateException("CLOEXEC worker descriptor boundary unavailable");
            List<String> values=env.entrySet().stream().map(e->e.getKey()+"="+e.getValue()).toList();
            int rc=(int)EXEC.invokeExact(CLinker.toCString(argv.get(0),s).address(),vector(argv,s),vector(values,s));
            throw new IllegalStateException("Guarded worker exec returned "+rc);
        }catch(Throwable e){if(e instanceof Exception ex)throw ex;throw new IllegalStateException("Actual worker exec unavailable",e);}
    }
    /** Exact same-process executable transition for a separately admitted compiler tool. */
    static void execCompilerTool(String directory,List<String> argv,Map<String,String> env,String stdin,String stdout,String stderr)throws Exception{
        execTool(directory,argv,env,stdin,stdout,stderr,0);
    }
    /** The independently verified contiguous manager backing descriptors cross
     * exec; every other inherited descriptor remains close-on-exec. */
    static void execNativeWithLedger(String directory,List<String> argv,Map<String,String> env,String stdin,String stdout,String stderr,int backingCount)throws Exception{
        if(backingCount<1||backingCount>Integer.MAX_VALUE-3)throw new IllegalStateException("Actual native backing descriptor count differs");execTool(directory,argv,env,stdin,stdout,stderr,backingCount);
    }
    private static void execTool(String directory,List<String> argv,Map<String,String> env,String stdin,String stdout,String stderr,int backingCount)throws Exception{
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            if((int)CHDIR.invokeExact(CLinker.toCString(directory,s).address())!=0)throw new IllegalStateException("Tool directory not established");
            redirect(s,stdin.isEmpty()?"/dev/null":stdin,0,0|0x20000);
            redirect(s,stdout,1,1|64|128|0x20000);
            redirect(s,stderr,2,1|64|128|0x20000);
            if((int)CLOSE_RANGE.invokeExact(3,-1,4)!=0)throw new IllegalStateException("CLOEXEC tool descriptor boundary unavailable");
            for(int fd=3;fd<3+backingCount;fd++){int flags=(int)FCNTL_GET.invokeExact(fd,1);if(flags!=1||(int)FCNTL_SET.invokeExact(fd,2,0)!=0||(int)FCNTL_GET.invokeExact(fd,1)!=0)throw new IllegalStateException("Actual protected native backing exec transfer unavailable");}
            List<String> values=env.entrySet().stream().map(e->e.getKey()+"="+e.getValue()).toList();
            int rc=(int)EXEC.invokeExact(CLinker.toCString(argv.get(0),s).address(),vector(argv,s),vector(values,s));
            throw new IllegalStateException("Guarded tool exec returned "+rc);
        }catch(Throwable e){if(e instanceof Exception ex)throw ex;throw new IllegalStateException("Actual compiler tool exec unavailable",e);}
    }
    private static void redirect(ResourceScope scope,String path,int destination,int flags)throws Throwable{
        if(path.isEmpty())throw new IllegalStateException("Actual tool stream path unavailable");
        int fd=(int)OPEN.invokeExact(CLinker.toCString(path,scope).address(),flags,0600);
        if(fd<0||(int)DUP2.invokeExact(fd,destination)!=destination)throw new IllegalStateException("Actual tool stream descriptor unavailable");
        if(fd!=destination&&(int)CLOSE.invokeExact(fd)!=0)throw new IllegalStateException("Actual tool stream original descriptor not closed");
    }
}
