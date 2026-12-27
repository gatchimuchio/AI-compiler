package aic;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.util.List;
import java.util.Map;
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

    private R8LinuxClock() {}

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
}
