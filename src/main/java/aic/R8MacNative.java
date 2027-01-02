package aic;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import jdk.incubator.foreign.CLinker;
import jdk.incubator.foreign.FunctionDescriptor;
import jdk.incubator.foreign.MemoryAccess;
import jdk.incubator.foreign.MemoryAddress;
import jdk.incubator.foreign.MemoryLayout;
import jdk.incubator.foreign.MemorySegment;
import jdk.incubator.foreign.ResourceScope;

/** Fixed Darwin LP64 native binding table; only loaded by the trusted guard. */
final class R8MacNative {
    private static final CLinker C = CLinker.getInstance();
    private static final MemoryLayout P = CLinker.C_POINTER, I = CLinker.C_INT, L = CLinker.C_LONG;
    private static final Class<?> A = MemoryAddress.class;
    private static final MethodHandle PAGE_SIZE = bind("getpagesize", int.class, I, new Class<?>[]{});
    private static final MethodHandle PIPE = bind("pipe", int.class, I, new Class<?>[]{A}, P);
    private static final MethodHandle CLOSE = bind("close", int.class, I, new Class<?>[]{int.class}, I);
    private static final MethodHandle DUP2 = bind("dup2", int.class, I, new Class<?>[]{int.class, int.class}, I, I);
    private static final MethodHandle FCNTL = C.downcallHandle(CLinker.systemLookup().lookup("fcntl").orElseThrow(),
            MethodType.methodType(int.class,int.class,int.class,int.class),FunctionDescriptor.of(I,I,I,CLinker.asVarArg(I)));
    private static final MethodHandle READ = bind("read", long.class, L, new Class<?>[]{int.class, A, long.class}, I, P, L);
    private static final MethodHandle WRITE = bind("write", long.class, L, new Class<?>[]{int.class, A, long.class}, I, P, L);
    private static final MethodHandle FA_INIT = bind("posix_spawn_file_actions_init", int.class, I, new Class<?>[]{A}, P);
    private static final MethodHandle FA_DESTROY = bind("posix_spawn_file_actions_destroy", int.class, I, new Class<?>[]{A}, P);
    private static final MethodHandle FA_DUP = bind("posix_spawn_file_actions_adddup2", int.class, I, new Class<?>[]{A,int.class,int.class}, P,I,I);
    private static final MethodHandle FA_CLOSE = bind("posix_spawn_file_actions_addclose", int.class, I, new Class<?>[]{A,int.class}, P,I);
    private static final MethodHandle ATTR_INIT = bind("posix_spawnattr_init", int.class, I, new Class<?>[]{A}, P);
    private static final MethodHandle ATTR_DESTROY = bind("posix_spawnattr_destroy", int.class, I, new Class<?>[]{A}, P);
    private static final MethodHandle ATTR_FLAGS = bind("posix_spawnattr_setflags", int.class, I, new Class<?>[]{A,short.class}, P,CLinker.C_SHORT);
    private static final MethodHandle SPAWN = bind("posix_spawn", int.class, I, new Class<?>[]{A,A,A,A,A,A}, P,P,P,P,P,P);
    private static final MethodHandle EXEC = bind("execve", int.class, I, new Class<?>[]{A,A,A}, P,P,P);
    private static final MethodHandle CHDIR = bind("chdir", int.class, I, new Class<?>[]{A}, P);
    private static final MethodHandle SET_LIMIT = bind("setrlimit", int.class, I, new Class<?>[]{int.class,A}, I,P);
    private static final MethodHandle GET_LIMIT = bind("getrlimit", int.class, I, new Class<?>[]{int.class,A}, I,P);
    private static final MethodHandle RUSAGE = bind("proc_pid_rusage", int.class, I, new Class<?>[]{int.class,int.class,A}, I,I,P);
    private static final MethodHandle PIDINFO = bind("proc_pidinfo", int.class, I, new Class<?>[]{int.class,int.class,long.class,A,int.class}, I,I,L,P,I);
    private static final MethodHandle PIDPATH = bind("proc_pidpath", int.class, I, new Class<?>[]{int.class,A,int.class}, I,P,I);
    private static final MethodHandle SYSCTL = bind("sysctl",int.class,I,new Class<?>[]{A,int.class,A,A,A,long.class},P,I,P,P,P,L);
    private static final MethodHandle CLOCK = bind("mach_continuous_time", long.class, L, new Class<?>[]{});
    private static final MethodHandle TIMEBASE = bind("mach_timebase_info", int.class, I, new Class<?>[]{A}, P);
    private static final MethodHandle KILL = bind("kill", int.class, I, new Class<?>[]{int.class,int.class}, I,I);
    private static final MethodHandle WAIT = bind("wait4", int.class, I, new Class<?>[]{int.class,A,int.class,A}, I,P,I,P);
    private static final MethodHandle KQUEUE=bind("kqueue",int.class,I,new Class<?>[]{});
    private static final MethodHandle KEVENT64=bind("kevent64",int.class,I,
            new Class<?>[]{int.class,A,int.class,A,int.class,int.class,A},I,P,I,P,I,I,P);
    private static final MethodHandle DTABLE = bind("getdtablesize", int.class, I, new Class<?>[]{});
    private static final MethodHandle ERRNO = bind("__error", A, P, new Class<?>[]{});
    private static final MethodHandle OPEN = variadicOpen();
    private static final MethodHandle SANDBOX = bind("sandbox_init", int.class, I, new Class<?>[]{A,long.class,A}, P,L,P);
    private static final MethodHandle SANDBOX_CHECK = bind("sandbox_check", int.class, I, new Class<?>[]{int.class,A,int.class}, I,P,I);

    private static MethodHandle bind(String name, Class<?> result, MemoryLayout resultLayout,
                                     Class<?>[] args, MemoryLayout... layouts) {
        return C.downcallHandle(CLinker.systemLookup().lookup(name).orElseThrow(),
                MethodType.methodType(result, args), FunctionDescriptor.of(resultLayout, layouts));
    }
    private static MethodHandle variadicOpen() {
        return C.downcallHandle(CLinker.systemLookup().lookup("open").orElseThrow(),
                MethodType.methodType(int.class, A, int.class, int.class),
                FunctionDescriptor.of(I, P, I, CLinker.asVarArg(I)));
    }
    private static Object call(MethodHandle method, Object... args) throws Exception {
        try { return method.invokeWithArguments(args); }
        catch (Throwable e) { if (e instanceof Exception ex) throw ex; throw new IllegalStateException("native call failed", e); }
    }
    private static int integer(MethodHandle m, Object... a) throws Exception { return (int) call(m, a); }
    private static long number(MethodHandle m, Object... a) throws Exception { return (long) call(m, a); }
    private static int error() throws Exception {
        MemoryAddress p = (MemoryAddress) call(ERRNO);
        return MemoryAccess.getInt(p.asSegment(4, ResourceScope.globalScope()));
    }
    static void require(boolean ok, String message) throws Exception {
        if (!ok) throw new IllegalStateException(message);
    }
    private static void success(int value, String operation) throws Exception {
        require(value == 0, operation + " failed (" + value + ", errno=" + error() + ")");
    }
    private static MemorySegment nativeBuffer(long size, ResourceScope s) {
        return MemorySegment.allocateNative(size, 8, s).fill((byte) 0);
    }
    private static MemoryAddress str(String value, ResourceScope scope) {
        if (value.indexOf(0) >= 0) throw new IllegalArgumentException("NUL in native argument");
        return CLinker.toCString(value, scope).address();
    }
    private static MemoryAddress vector(List<String> values, ResourceScope scope) {
        if (values.size() > 65536) throw new IllegalArgumentException("native argument vector too large");
        MemorySegment result = nativeBuffer(Math.multiplyExact(values.size() + 1L, 8L), scope);
        long bytes = 0;
        for (int i = 0; i < values.size(); i++) {
            bytes = Math.addExact(bytes, values.get(i).getBytes(StandardCharsets.UTF_8).length + 1L);
            if (bytes > 1_048_576L) throw new IllegalArgumentException("native argument bytes too large");
            MemoryAccess.setAddressAtOffset(result, i * 8L, str(values.get(i), scope));
        }
        return result.address();
    }

    static final class Child {
        private final int pid,command,observations;
        private int stdinDescriptor,stdoutDescriptor,stderrDescriptor;
        Child(int pid,int command,int observations,int stdinDescriptor,int stdoutDescriptor,int stderrDescriptor){
            this.pid=pid;this.command=command;this.observations=observations;
            this.stdinDescriptor=stdinDescriptor;this.stdoutDescriptor=stdoutDescriptor;this.stderrDescriptor=stderrDescriptor;
        }
        int pid(){return pid;}
        int command(){return command;}
        int observations(){return observations;}
        synchronized int standardDescriptor(int descriptor)throws Exception{
            int result=switch(descriptor){case 0->stdinDescriptor;case 1->stdoutDescriptor;case 2->stderrDescriptor;default->throw new IllegalArgumentException("standard descriptor outside stdin/stdout/stderr");};
            require(result>=0,"Actual Darwin inherited standard descriptor is retired");return result;
        }
        synchronized int duplicateStandardDescriptor(int descriptor)throws Exception{return duplicateDescriptor(standardDescriptor(descriptor));}
        synchronized void closeStandardDescriptors()throws Exception{
            Exception failure=null;
            for(int descriptor=0;descriptor<3;descriptor++){
                int current=descriptor==0?stdinDescriptor:descriptor==1?stdoutDescriptor:stderrDescriptor;
                if(current<0)continue;
                // A close error leaves the numeric fd unsafe to reuse. Retire
                // its identity before the single native close attempt so a
                // later cleanup path cannot close a newly reused descriptor.
                if(descriptor==0)stdinDescriptor=-1;else if(descriptor==1)stdoutDescriptor=-1;else stderrDescriptor=-1;
                try{closeKnown(current);}
                catch(Exception error){if(failure==null)failure=error;else failure.addSuppressed(error);}
            }
            if(failure!=null)throw failure;
        }
    }
    private static final int F_DUPFD=0,F_GETFD=1,F_SETFD=2,FD_CLOEXEC=1;
    private static int duplicateDescriptor(int descriptor)throws Exception{
        int duplicate=integer(FCNTL,descriptor,F_DUPFD,16);require(duplicate>=16,"Actual Darwin descriptor duplication failed");
        try{success(integer(FCNTL,duplicate,F_SETFD,FD_CLOEXEC),"descriptor close-on-exec");return duplicate;}
        catch(Exception failure){try{close(duplicate);}catch(Exception close){failure.addSuppressed(close);}throw failure;}
    }
    private static int openStandardDescriptor(String selected,boolean write)throws Exception{
        boolean useNull=selected==null||selected.isEmpty();String path=useNull?"/dev/null":selected;int flags=write?1:0;
        if(write&&!useNull)flags|=0x0200|0x0800|0x0100;
        int opened;try(ResourceScope scope=ResourceScope.newConfinedScope()){opened=integer(OPEN,str(path,scope),flags,0600);}
        require(opened>=0,"Actual Darwin standard stream open failed (errno="+error()+")");
        int duplicate=-1;Exception failure=null;
        try{duplicate=duplicateDescriptor(opened);}catch(Exception error){failure=error;}
        try{closeKnown(opened);}catch(Exception error){if(failure==null)failure=error;else failure.addSuppressed(error);}
        if(failure!=null){if(duplicate>=0)try{closeKnown(duplicate);}catch(Exception error){failure.addSuppressed(error);}throw failure;}
        return duplicate;
    }
    private static void closeKnown(int descriptor)throws Exception{
        int closed=integer(CLOSE,descriptor);require(closed==0,"Actual Darwin descriptor close failed (errno="+error()+")");
        int present=integer(FCNTL,descriptor,F_GETFD,0);if(present>=0)throw new IllegalStateException("Actual Darwin descriptor remains after close");
        require(error()==9,"Actual Darwin close absence observation failed");
    }
    static Child spawn(String java, List<String> argv,String stdin,String stdout,String stderr) throws Exception {
        try (ResourceScope s = ResourceScope.newConfinedScope()) {
            MemorySegment inputs = nativeBuffer(8, s), outputs = nativeBuffer(8, s);
            success(integer(PIPE, inputs.address()), "pipe");
            int inR = MemoryAccess.getIntAtOffset(inputs, 0), inW = MemoryAccess.getIntAtOffset(inputs, 4);
            int outR = -1, outW = -1;
            int stdIn=-1,stdOut=-1,stdErr=-1;
            boolean owner = false;
            try {
                require(inR>=3&&inW>=3,"private spawn channel descriptor collision");
                success(integer(PIPE, outputs.address()), "pipe");
                outR = MemoryAccess.getIntAtOffset(outputs, 0); outW = MemoryAccess.getIntAtOffset(outputs, 4);
                require(outR>=3&&outW>=3,"private observation channel descriptor collision");
                stdIn=openStandardDescriptor(stdin,false);stdOut=openStandardDescriptor(stdout,true);stdErr=openStandardDescriptor(stderr,true);
                MemorySegment actions = nativeBuffer(8, s), attrs = nativeBuffer(8, s), pid = nativeBuffer(4, s);
                success(integer(FA_INIT, actions.address()), "spawn actions init");
                try {
                    success(integer(ATTR_INIT, attrs.address()), "spawn attrs init");
                    try {
                        // Darwin POSIX_SPAWN_CLOEXEC_DEFAULT: inherit only the
                        // explicitly bound descriptors in the spawn file actions.
                        success(integer(ATTR_FLAGS, attrs.address(), (short) 0x4000), "spawn close-on-exec policy");
                        success(integer(FA_DUP, actions.address(), inR, 0), "spawn stdin");
                        success(integer(FA_DUP, actions.address(), outW, 1), "spawn stdout");
                        success(integer(FA_DUP, actions.address(), outW, 2), "spawn stderr");
                        success(integer(FA_DUP,actions.address(),stdIn,10),"spawn inherited stdin source");
                        success(integer(FA_DUP,actions.address(),stdOut,11),"spawn inherited stdout source");
                        success(integer(FA_DUP,actions.address(),stdErr,12),"spawn inherited stderr source");
                        for (int fd : new int[]{inR,inW,outR,outW}) success(integer(FA_CLOSE, actions.address(), fd), "spawn descriptor close");
                        for(int fd:new int[]{stdIn,stdOut,stdErr})success(integer(FA_CLOSE,actions.address(),fd),"spawn standard source close");
                        int rc = integer(SPAWN, pid.address(), str(java, s), actions.address(), attrs.address(),
                                vector(argv, s), vector(List.of(), s));
                        require(rc == 0, "posix_spawn failed with " + rc);
                        int child = MemoryAccess.getInt(pid);
                        require(child > 0, "spawn PID not observed");
                        owner = true;
                        return new Child(child,inW,outR,stdIn,stdOut,stdErr);
                    } finally { integer(ATTR_DESTROY, attrs.address()); }
                } finally { integer(FA_DESTROY, actions.address()); }
            } finally {
                close(inR); close(outW);
                if (!owner) { close(inW); close(outR);for(int fd:new int[]{stdIn,stdOut,stdErr})if(fd>=0)try{closeKnown(fd);}catch(Exception ignored){} }
            }
        }
    }
    static void close(int fd) throws Exception { if (fd >= 0) integer(CLOSE, fd); }
    static void send(int fd, byte value) throws Exception {
        try (ResourceScope s = ResourceScope.newConfinedScope()) {
            MemorySegment b = nativeBuffer(1, s);
            MemoryAccess.setByte(b, value);
            require(number(WRITE, fd, b.address(), 1L) == 1, "guard command write not observed");
        }
    }
    static void sendBytes(int fd,byte[] data) throws Exception {
        require(data.length<=1_048_580,"guard transfer bound exceeded");
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment b=nativeBuffer(data.length,s);
            b.copyFrom(MemorySegment.ofArray(data));
            long offset=0;
            while(offset<data.length){
                long n=number(WRITE,fd,b.address().addOffset(offset),(long)data.length-offset);
                require(n>0&&n<=data.length-offset,"guard transfer incomplete");
                offset+=n;
            }
        }
    }
    static byte[] receive(int fd, int maximum) throws Exception {
        try (ResourceScope s = ResourceScope.newConfinedScope()) {
            MemorySegment b = nativeBuffer(maximum, s);
            long n = number(READ, fd, b.address(), (long) maximum);
            require(n >= 0 && n <= maximum, "guard read failed");
            return b.asSlice(0, n).toByteArray();
        }
    }
    static InputStream pipeInput(int fd){
        return new InputStream(){
            @Override public int read()throws IOException{
                byte[] one=new byte[1];int n=read(one,0,1);return n<0?-1:one[0]&255;
            }
            @Override public int read(byte[] b,int off,int len)throws IOException{
                java.util.Objects.checkFromIndexSize(off,len,b.length);if(len==0)return 0;
                try{byte[] actual=receive(fd,Math.min(len,65536));if(actual.length==0)return -1;
                    System.arraycopy(actual,0,b,off,actual.length);return actual.length;
                }catch(Exception e){throw new IOException("Actual Darwin pipe read failed",e);}
            }
        };
    }
    static OutputStream pipeOutput(int fd){
        return new OutputStream(){
            @Override public void write(int value)throws IOException{write(new byte[]{(byte)value},0,1);}
            @Override public void write(byte[] b,int off,int len)throws IOException{
                java.util.Objects.checkFromIndexSize(off,len,b.length);
                try{while(len>0){int count=Math.min(len,65536);sendBytes(fd,java.util.Arrays.copyOfRange(b,off,off+count));off+=count;len-=count;}}
                catch(Exception e){throw new IOException("Actual Darwin pipe write failed",e);}
            }
        };
    }

    static long[] timebase() throws Exception {
        try (ResourceScope s = ResourceScope.newConfinedScope()) {
            MemorySegment b = nativeBuffer(8, s);
            success(integer(TIMEBASE, b.address()), "mach_timebase_info");
            long num = Integer.toUnsignedLong(MemoryAccess.getIntAtOffset(b, 0));
            long den = Integer.toUnsignedLong(MemoryAccess.getIntAtOffset(b, 4));
            require(num > 0 && den > 0, "invalid Mach timebase");
            return new long[]{num, den};
        }
    }
    static long ticksToNs(long ticks, long[] basis) {
        if (ticks < 0) throw new IllegalArgumentException("Mach timestamp outside signed representable range");
        return BigInteger.valueOf(ticks).multiply(BigInteger.valueOf(basis[0]))
                .divide(BigInteger.valueOf(basis[1])).longValueExact();
    }
    static long cpuNsUpper(long ticks,long[] basis){
        if(ticks<0)throw new IllegalArgumentException("Mach CPU counter outside representable range");
        BigInteger[] fraction=BigInteger.valueOf(ticks).multiply(BigInteger.valueOf(basis[0]))
                .divideAndRemainder(BigInteger.valueOf(basis[1]));
        return fraction[0].add(fraction[1].signum()==0?BigInteger.ZERO:BigInteger.ONE).longValueExact();
    }
    static long now(long[] basis) throws Exception { return ticksToNs(number(CLOCK), basis); }

    record Observation(long userTicks, long systemTicks, long generation, long resident, int threads, String image) {}
    static Observation observe(int pid) throws Exception {
        try (ResourceScope s = ResourceScope.newConfinedScope()) {
            MemorySegment first = nativeBuffer(96, s), task = nativeBuffer(96, s), last = nativeBuffer(96, s);
            success(integer(RUSAGE, pid, 0, first.address()), "proc_pid_rusage V0");
            require(integer(PIDINFO, pid, 4, 0L, task.address(), 96) == 96, "PROC_PIDTASKINFO layout mismatch");
            MemorySegment path = nativeBuffer(4096, s);
            require(integer(PIDPATH, pid, path.address(), 4096) > 0, "proc_pidpath missing");
            success(integer(RUSAGE, pid, 0, last.address()), "proc_pid_rusage V0");
            long generation = MemoryAccess.getLongAtOffset(first, 80);
            require(generation != 0 && generation == MemoryAccess.getLongAtOffset(last, 80), "PID generation changed");
            long resident = MemoryAccess.getLongAtOffset(task, 8);
            int threads=MemoryAccess.getIntAtOffset(task,84);
            require(resident >= 0 && threads>0, "invalid resident bytes or thread census");
            return new Observation(MemoryAccess.getLongAtOffset(last, 16), MemoryAccess.getLongAtOffset(last, 24),
                    generation, resident, threads,CLinker.toJavaString(path));
        }
    }

    /** KERN_PROCARGS2 binds the actual argument vector as well as the image.
     * Bootstrap and guarded Java worker may use the same physical Java image. */
    static List<String> arguments(int pid) throws Exception {
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment mib=nativeBuffer(12,s),size=nativeBuffer(8,s);
            MemoryAccess.setIntAtOffset(mib,0,1); // CTL_KERN
            MemoryAccess.setIntAtOffset(mib,4,49); // KERN_PROCARGS2
            MemoryAccess.setIntAtOffset(mib,8,pid);
            success(integer(SYSCTL,mib.address(),3,MemoryAddress.NULL,size.address(),MemoryAddress.NULL,0L),"sysctl argument size");
            long n=MemoryAccess.getLong(size);
            require(n>=4&&n<=1_048_576,"actual argument extent unavailable");
            MemorySegment data=nativeBuffer(n,s);
            success(integer(SYSCTL,mib.address(),3,data.address(),size.address(),MemoryAddress.NULL,0L),"sysctl argument data");
            long actual=MemoryAccess.getLong(size);
            require(actual>=4&&actual<=n,"argument byte count mismatch");
            int argc=MemoryAccess.getIntAtOffset(data,0);
            require(argc>0&&argc<=65536,"argument count unavailable");
            byte[] raw=data.asSlice(0,actual).toByteArray();
            int off=4;
            while(off<raw.length&&raw[off]!=0)off++;
            while(off<raw.length&&raw[off]==0)off++;
            List<String> argv=new ArrayList<>();
            for(int i=0;i<argc;i++){
                int start=off;
                while(off<raw.length&&raw[off]!=0)off++;
                require(off<raw.length,"truncated actual argument vector");
                argv.add(new String(raw,start,off-start,StandardCharsets.UTF_8));
                off++;
            }
            return argv;
        }
    }

    record Exit(int status, long userNs, long systemNs) {
        boolean stopped(){return (status&0xff)==0x7f;}
        int stopSignal(){if(!stopped())throw new IllegalStateException("Actual Darwin wait4 observation is not a stop");return (status>>>8)&0xff;}
    }
    static Exit reap(int pid) throws Exception {
        return reap(pid,false);
    }
    static Exit reap(int pid,boolean reportOwnedStop) throws Exception {
        try (ResourceScope s = ResourceScope.newConfinedScope()) {
            MemorySegment status = nativeBuffer(4, s), usage = nativeBuffer(144, s);
            int rc = integer(WAIT, pid, status.address(), reportOwnedStop?3:1, usage.address()); // WNOHANG, WUNTRACED only during an admitted owned stop
            if (rc == 0) return null;
            require(rc == pid, "wait4 direct child identity unavailable, errno " + error());
            return new Exit(MemoryAccess.getInt(status), timeval(usage, 0), timeval(usage, 16));
        }
    }
    private static long timeval(MemorySegment usage, long off) throws Exception {
        long sec = MemoryAccess.getLongAtOffset(usage, off);
        int us = MemoryAccess.getIntAtOffset(usage, off + 8);
        require(sec >= 0 && us >= 0 && us < 1_000_000, "invalid wait4 resource usage");
        return Math.addExact(Math.multiplyExact(sec, 1_000_000_000L), Math.multiplyExact(us, 1000L));
    }
    static void kill(int pid) throws Exception {
        // Only the owning broker calls this for its unreaped direct child.
        int rc = integer(KILL, pid, 9);
        if (rc != 0) require(error() == 3, "SIGKILL failed"); // ESRCH still requires wait4
    }
    /** Darwin PROC_PIDTBSDINFO, checked against the selected SDK before use. */
    record ProcessState(int pid,int parent,int state,long generation) { }
    static ProcessState processState(int pid)throws Exception{
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment before=nativeBuffer(96,s),bsd=nativeBuffer(136,s),after=nativeBuffer(96,s);
            success(integer(RUSAGE,pid,0,before.address()),"pre-state process generation");
            require(integer(PIDINFO,pid,3,0L,bsd.address(),136)==136,"PROC_PIDTBSDINFO layout unavailable");
            success(integer(RUSAGE,pid,0,after.address()),"post-state process generation");
            long generation=MemoryAccess.getLongAtOffset(before,80);
            require(generation!=0&&generation==MemoryAccess.getLongAtOffset(after,80)
                    &&MemoryAccess.getLongAtOffset(before,88)==0&&MemoryAccess.getLongAtOffset(after,88)==0
                    &&MemoryAccess.getIntAtOffset(bsd,12)==pid,"Actual process generation/state differs");
            return new ProcessState(pid,MemoryAccess.getIntAtOffset(bsd,16),MemoryAccess.getIntAtOffset(bsd,4),generation);
        }
    }
    static void continueStopped(int pid)throws Exception{
        // SIGCONT releases the kernel-created POSIX_SPAWN_START_SUSPENDED stop.
        // The caller retains this unreaped child and has independently verified its state.
        success(integer(KILL,pid,19),"SIGCONT guarded native image");
    }
    static void requestCaptureStop(int pid,R8MacBootstrapPins.Debugger sdk)throws Exception{
        require(pid>0&&R8MacBootstrapPins.supportsLiveStop(sdk)&&sdk.layout().get("sigstop")==17,"Actual Darwin live receipt stop ABI unavailable");
        success(integer(KILL,pid,17),"SIGSTOP actual owned native capture");
    }
    /** Only the independently authorized supervisor's existing direct child may
     * be attached. OS refusal is final; no alternate tracing mechanism. */
    private static final class DebugCalls {
        static final MethodHandle PTRACE=bind("ptrace",int.class,I,new Class<?>[]{int.class,int.class,A,int.class},I,I,P,I);
    }
    static void attachDebugger(int pid,R8MacBootstrapPins.Debugger sdk)throws Exception{debugRequest(pid,sdk,"pt_attach",MemoryAddress.NULL);}
    static void continueDebugger(int pid,R8MacBootstrapPins.Debugger sdk)throws Exception{debugRequest(pid,sdk,"pt_continue",MemoryAddress.ofLong(1));}
    static void detachDebugger(int pid,R8MacBootstrapPins.Debugger sdk)throws Exception{debugRequest(pid,sdk,"pt_detach",MemoryAddress.ofLong(1));}
    private static void debugRequest(int pid,R8MacBootstrapPins.Debugger sdk,String operation,MemoryAddress address)throws Exception{
        require(pid>0&&sdk!=null&&sdk.layout().containsKey(operation),"Actual Darwin debugger request lacks approved SDK");
        int result=integer(DebugCalls.PTRACE,Math.toIntExact(sdk.layout().get(operation)),pid,address,0);
        require(result==0,"Actual Darwin "+operation+" failed, errno "+error());
    }
    /** The task-port acquisition uses the actual host's task_for_pid policy; a denial is final. */
    static final class TargetTask implements AutoCloseable {
        private static final class Calls {
            static final MethodHandle ACQUIRE=bind("task_for_pid",int.class,I,new Class<?>[]{int.class,int.class,A},I,I,P),
                    VERIFY=bind("pid_for_task",int.class,I,new Class<?>[]{int.class,A},I,P),
                    CLOSE=bind("mach_port_deallocate",int.class,I,new Class<?>[]{int.class,int.class},I,I),
                    THREADS=bind("task_threads",int.class,I,new Class<?>[]{int.class,A,A},I,P,P),
                    THREAD_INFO=bind("thread_info",int.class,I,new Class<?>[]{int.class,int.class,A,A},I,I,P,P),
                    THREAD_GET_STATE=bind("thread_get_state",int.class,I,new Class<?>[]{int.class,int.class,A,A},I,I,P,P),
                    THREAD_SET_STATE=bind("thread_set_state",int.class,I,new Class<?>[]{int.class,int.class,A,int.class},I,I,P,I),
                    TASK_INFO=bind("task_info",int.class,I,new Class<?>[]{int.class,int.class,A,A},I,I,P,P),
                    REGION_FILENAME=bind("proc_regionfilename",int.class,I,new Class<?>[]{int.class,long.class,A,int.class},I,L,P,I),
                    VM_REGION=bind("mach_vm_region",int.class,I,new Class<?>[]{int.class,A,A,int.class,A,A,A},I,P,P,I,P,P,P),
                    VM_READ=bind("mach_vm_read_overwrite",int.class,I,new Class<?>[]{int.class,long.class,long.class,long.class,A},I,L,L,L,P),
                    VM_WRITE=bind("mach_vm_write",int.class,I,new Class<?>[]{int.class,long.class,A,int.class},I,L,P,I),
                    VM_PROTECT=bind("mach_vm_protect",int.class,I,new Class<?>[]{int.class,long.class,long.class,int.class,int.class},I,L,L,I,I),
                    VM_DEALLOCATE=bind("mach_vm_deallocate",int.class,I,new Class<?>[]{int.class,long.class,long.class},I,L,L);
            static int self(){return MemoryAccess.getInt(CLinker.systemLookup().lookup("mach_task_self_").orElseThrow().asSegment(4,ResourceScope.globalScope()));}
        }
        private final int pid,self,port;
        private boolean closed;
        private TargetTask(int pid,int self,int port){this.pid=pid;this.self=self;this.port=port;}
        static TargetTask open(int pid)throws Exception{
            int self=Calls.self();require(self!=0&&pid>0,"Actual Mach task identity unavailable");
            try(ResourceScope s=ResourceScope.newConfinedScope()){
                MemorySegment value=nativeBuffer(4,s);
                int result=integer(Calls.ACQUIRE,self,pid,value.address());
                require(result==0,"Actual task_for_pid permission unavailable: "+result);
                int port=MemoryAccess.getInt(value);require(port!=0&&port!=self,"Actual target task send right unavailable");
                TargetTask task=new TargetTask(pid,self,port);
                try{task.verify();return task;}catch(Exception|LinkageError e){try{task.close();}catch(Exception suppressed){e.addSuppressed(suppressed);}throw e;}
            }
        }
        void verify()throws Exception{
            require(!closed,"Actual guarded task port closed");
            try(ResourceScope s=ResourceScope.newConfinedScope()){
                MemorySegment value=nativeBuffer(4,s);success(integer(Calls.VERIFY,port,value.address()),"pid_for_task");
                require(MemoryAccess.getInt(value)==pid,"Actual Mach task and owned process differ");
            }
        }
        /** The public Mach THREAD_IDENTIFIER_INFO returns a 64-bit kernel thread ID. */
        long primaryThreadId()throws Exception{
            return withPrimaryThread(TargetTask::threadId);
        }
        @FunctionalInterface private interface PrimaryThreadOperation<T>{T perform(int thread)throws Exception;}
        private <T>T withPrimaryThread(PrimaryThreadOperation<T> operation)throws Exception{
            verify();try(ResourceScope s=ResourceScope.newConfinedScope()){
                MemorySegment address=nativeBuffer(8,s),count=nativeBuffer(4,s);
                success(integer(Calls.THREADS,port,address.address(),count.address()),"actual task_threads");
                MemoryAddress threads=MemoryAccess.getAddress(address);int n=MemoryAccess.getInt(count);
                require(!threads.equals(MemoryAddress.NULL)&&n>0&&n<=1024,"Actual Mach thread array extent unavailable");
                try{
                    MemorySegment handles=threads.asSegment(Math.multiplyExact(4L,n),s);
                    require(n==1,"Actual suspended image does not have one primary thread");
                    int thread=MemoryAccess.getInt(handles);require(thread!=0,"Actual Mach primary thread right absent");
                    return operation.perform(thread);
                }finally{
                    MemorySegment handles=threads.asSegment(Math.multiplyExact(4L,n),s);Exception cleanup=null;
                    for(int i=0;i<n;i++)try{success(integer(Calls.CLOSE,self,MemoryAccess.getIntAtOffset(handles,4L*i)),"Mach thread right release");}catch(Exception e){if(cleanup==null)cleanup=e;else cleanup.addSuppressed(e);}
                    try{success(integer(Calls.VM_DEALLOCATE,self,threads.toRawLongValue(),Math.multiplyExact(4L,n)),"Mach thread list release");}catch(Exception e){if(cleanup==null)cleanup=e;else cleanup.addSuppressed(e);}
                    if(cleanup!=null)throw cleanup;
                }
            }
        }
        private static long threadId(int thread)throws Exception{
            try(ResourceScope s=ResourceScope.newConfinedScope()){
                MemorySegment info=nativeBuffer(24,s),words=nativeBuffer(4,s);MemoryAccess.setInt(words,6);
                success(integer(Calls.THREAD_INFO,thread,4,info.address(),words.address()),"THREAD_IDENTIFIER_INFO");
                long id=MemoryAccess.getLong(info);require(MemoryAccess.getInt(words)==6&&id!=0,"Actual Mach primary thread identifier layout or identity differs");return id;
            }
        }
        record ThreadState(long id,long pc,long sp,int flavor,int count,String rawSha256,String rawState) { }
        record RegisterImage(int flavor,int count,byte[] bytes){RegisterImage{bytes=bytes.clone();}String digest(){return Archive.sha256(bytes);}}
        record ResolverCall(ThreadState saved,RegisterImage extended,long stackPointer,long descriptor,long thunk){}
        private static RegisterImage registers(int thread,int flavor,int words,boolean optional)throws Exception{
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                MemorySegment bytes=nativeBuffer(Math.multiplyExact(4,words),scope),count=nativeBuffer(4,scope);MemoryAccess.setInt(count,words);
                int result=integer(Calls.THREAD_GET_STATE,thread,flavor,bytes.address(),count.address());
                if(optional&&result==4)return null;
                success(result,"actual Mach register-state readback");int actual=MemoryAccess.getInt(count);require(actual>0&&actual<=words,"Actual Mach register-state extent differs");
                return new RegisterImage(flavor,actual,Arrays.copyOf(bytes.toByteArray(),Math.multiplyExact(actual,4)));
            }
        }
        private static void setRegisters(int thread,RegisterImage image)throws Exception{
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                MemorySegment bytes=nativeBuffer(image.bytes().length,scope);bytes.copyFrom(MemorySegment.ofArray(image.bytes()));
                success(integer(Calls.THREAD_SET_STATE,thread,image.flavor(),bytes.address(),image.count()),"actual Mach register-state write");
            }
        }
        /** Preserve x86 extended state across the controlled resolver call. */
        private static RegisterImage extendedRegisters(int thread,R8Product.Target target,R8MacBootstrapPins.Debugger debugger)throws Exception{
            // DP15 permits the ordinary ABI caller-clobber set for the resolver.
            // Keep the existing x86 extended-state preservation without adding a
            // separate ARM NEON pin or preservation contract.
            if(target==R8Product.Target.T_MA)return null;
            // XNU mach/i386/thread_status.h and _structs.h, LP64 word counts.
            for(int flavor:new int[]{20,17,5}){int words=switch(flavor){case 20->611;case 17->211;default->131;};
                RegisterImage image=registers(thread,flavor,words,true);if(image!=null){require(image.count()==words,"Actual Darwin floating/vector state word count differs");return image;}}
            throw new IOException("Actual Darwin x86 floating/vector thread state unavailable");
        }
        ResolverCall enterTlvResolver(R8MacBootstrapPins.Selection sdk,long expectedThread,long returnPc,long thunk,long descriptor,long scratch,long extent)throws Exception{
            require(thunk>0&&descriptor>0&&scratch>0&&extent>=65536&&extent<=Integer.MAX_VALUE&&scratch<=Long.MAX_VALUE-extent,"Actual Darwin TLV resolver call geometry differs");
            R8Product.Target target=sdk.layout().containsKey("arm_debug_state64_flavor")?R8Product.Target.T_MA:R8Product.Target.T_MX;
            ThreadState saved=primaryThreadState(sdk,target);require(saved.id()==expectedThread&&saved.pc()==returnPc,"Actual Darwin resolver call must start from selected primary barrier");
            Region mapping=nextRegion(scratch,sdk);require(mapping!=null&&mapping.includes(scratch,extent)&&(mapping.protection()&7)==3,"Actual dedicated Darwin resolver scratch mapping unavailable");
            long stackPointer=target==R8Product.Target.T_MX?((scratch+extent)&~15L)-8:saved.sp();
            if(target==R8Product.Target.T_MX)require(stackPointer-scratch>=65528,"Actual Darwin resolver scratch stack is too small");
            byte[] returnWord=target==R8Product.Target.T_MX?ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(returnPc).array():null;
            return withPrimaryThread(thread->{
                require(threadId(thread)==expectedThread,"Actual Darwin resolver call worker changed");RegisterImage floating=extendedRegisters(thread,target,sdk.debugger());
                byte[] raw=HexFormat.of().parseHex(saved.rawState());ByteBuffer values=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
                if(target==R8Product.Target.T_MX){
                    require((values.getLong(136)&0x500)==0,"Actual Darwin resolver entry has trap or direction flag set");
                    values.putLong(32,descriptor);values.putLong(56,stackPointer);values.putLong(128,thunk);values.putLong(136,values.getLong(136)&~0x10000L);writeRemote(stackPointer,returnWord);
                }else{
                    require((saved.sp()&15)==0&&(thunk&3)==0&&(returnPc&3)==0,"Actual Darwin ARM64 resolver call alignment differs");
                    values.putLong(0,descriptor);values.putLong(240,returnPc);values.putLong(248,saved.sp());values.putLong(256,thunk);
                }
                setRegisters(thread,new RegisterImage(saved.flavor(),saved.count(),raw));
                RegisterImage actual=registers(thread,saved.flavor(),saved.count(),false);require(Arrays.equals(raw,actual.bytes()),"Actual Darwin TLV resolver call register readback differs");
                return new ResolverCall(saved,floating,stackPointer,descriptor,thunk);
            });
        }
        long restoreTlvResolver(R8MacBootstrapPins.Selection sdk,ResolverCall call)throws Exception{
            R8Product.Target target=sdk.layout().containsKey("arm_debug_state64_flavor")?R8Product.Target.T_MA:R8Product.Target.T_MX;
            ThreadState actual=primaryThreadState(sdk,target);
            require(actual.id()==call.saved().id()&&actual.pc()==call.saved().pc()&&actual.sp()==(target==R8Product.Target.T_MX?call.stackPointer()+8:call.saved().sp()),"Actual Darwin TLV resolver did not return by the selected call ABI");
            byte[] raw=HexFormat.of().parseHex(actual.rawState());long slot=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).getLong(0);
            require(slot>0&&(slot&7)==0,"Actual Darwin TLV resolver returned an invalid slot pointer");
            return withPrimaryThread(thread->{
                require(threadId(thread)==call.saved().id(),"Actual Darwin resolver return worker differs");
                RegisterImage saved=new RegisterImage(call.saved().flavor(),call.saved().count(),HexFormat.of().parseHex(call.saved().rawState()));
                if(call.extended()!=null)setRegisters(thread,call.extended());
                setRegisters(thread,saved);
                require(Arrays.equals(saved.bytes(),registers(thread,saved.flavor(),saved.count(),false).bytes()),"Actual Darwin resolver register retirement readback differs");
                if(call.extended()!=null)require(Arrays.equals(call.extended().bytes(),registers(thread,call.extended().flavor(),call.extended().count(),false).bytes()),"Actual Darwin resolver extended-state retirement readback differs");
                return slot;
            });
        }
        record DebugState(long thread,List<Long> addresses,long status,long control,byte[] raw){
            DebugState{addresses=List.copyOf(addresses);raw=raw.clone();}
        }
        record Breakpoints(long thread,List<Long> addresses,byte[] original,DebugState installed){
            Breakpoints{addresses=List.copyOf(addresses);original=original.clone();}
        }
        private static DebugState debugState(int thread,R8MacBootstrapPins.Debugger sdk)throws Exception{
            boolean arm=sdk.layout().containsKey("arm_debug_state64_flavor");long id=threadId(thread);
            int flavor=Math.toIntExact(sdk.layout().get(arm?"arm_debug_state64_flavor":"x86_debug_state64_flavor")),count=Math.toIntExact(sdk.layout().get(arm?"arm_debug_state64_count":"x86_debug_state64_count"));
            if(arm)require(flavor==15&&count==130&&sdk.layout().get("arm_debug_state64_bvr")==0&&sdk.layout().get("arm_debug_state64_bcr")==128&&sdk.layout().get("arm_debug_state64_mdscr_el1")==512&&sdk.layout().get("arm_debug_state64_execute_control")==0x1e5L,"Actual Darwin ARM64 debug thread-state geometry differs");
            else require(flavor==11&&count==16&&sdk.layout().get("x86_debug_state64_dr0")==0&&sdk.layout().get("x86_debug_state64_dr6")==48&&sdk.layout().get("x86_debug_state64_dr7")==56,"Actual Darwin x86-64 debug thread-state geometry differs");
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                MemorySegment bytes=nativeBuffer(Math.multiplyExact(4,count),scope),words=nativeBuffer(4,scope);MemoryAccess.setInt(words,count);
                success(integer(Calls.THREAD_GET_STATE,thread,flavor,bytes.address(),words.address()),arm?"actual ARM_DEBUG_STATE64 readback":"actual x86_DEBUG_STATE64 readback");
                require(MemoryAccess.getInt(words)==count&&threadId(thread)==id,"Actual Darwin debug thread identity or extent differs");
                byte[] raw=bytes.toByteArray();ByteBuffer body=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
                if(arm){List<Long> addresses=new ArrayList<>();long enabled=0;for(int i=0;i<16;i++){addresses.add(body.getLong(i*8));if((body.getLong(128+i*8)&1)!=0)enabled|=1L<<i;}return new DebugState(id,addresses,body.getLong(512),enabled,raw);}
                return new DebugState(id,List.of(body.getLong(0),body.getLong(8),body.getLong(16),body.getLong(24)),body.getLong(48),body.getLong(56),raw);
            }
        }
        private static void setDebugState(int thread,R8MacBootstrapPins.Debugger sdk,byte[] raw)throws Exception{
            boolean arm=sdk.layout().containsKey("arm_debug_state64_flavor");int flavor=Math.toIntExact(sdk.layout().get(arm?"arm_debug_state64_flavor":"x86_debug_state64_flavor")),count=Math.toIntExact(sdk.layout().get(arm?"arm_debug_state64_count":"x86_debug_state64_count"));
            require(raw.length==Math.multiplyExact(4,count),"Actual Darwin debug state extent differs");
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                MemorySegment state=nativeBuffer(raw.length,scope);state.copyFrom(MemorySegment.ofArray(raw));
                success(integer(Calls.THREAD_SET_STATE,thread,flavor,state.address(),count),arm?"actual stopped ARM_DEBUG_STATE64 write":"actual stopped x86_DEBUG_STATE64 write");
            }
        }
        /** Real per-primary-thread execute breakpoints; no target code or
         * page protection is changed. Existing debug authority is never replaced. */
        Breakpoints armExecuteBreakpoints(R8MacBootstrapPins.Debugger sdk,long expectedThread,List<Long> addresses)throws Exception{
            boolean arm=sdk.layout().containsKey("arm_debug_state64_flavor");
            require(!addresses.isEmpty()&&addresses.size()<=4&&new java.util.HashSet<>(addresses).size()==addresses.size()&&addresses.stream().allMatch(a->a>0&&(!arm||(a&3)==0)),"Actual Darwin execute breakpoint population differs");
            return withPrimaryThread(thread->{
                var before=debugState(thread,sdk);require(before.thread()==expectedThread,"Actual Darwin primary thread identity differs before debugger installation");
                byte[] raw=before.raw().clone();ByteBuffer data=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);long enabled=0;
                if(arm){
                    require((before.status()&1)==0&&before.control()==0,"Actual Darwin ARM64 primary thread already owns enabled breakpoints or single-step state");
                    for(int i=0;i<addresses.size();i++){data.putLong(i*8,addresses.get(i));data.putLong(128+i*8,sdk.layout().get("arm_debug_state64_execute_control"));enabled|=1L<<i;}
                }else{
                    require((before.control()&0xff)==0&&(before.status()&0xe000)==0,"Actual Darwin primary thread already owns enabled debug breakpoints or pending debug state");
                    for(int i=0;i<addresses.size();i++){data.putLong(i*8,addresses.get(i));enabled|=1L<<(2*i);}
                    data.putLong(48,before.status()&~15L);data.putLong(56,(before.control()&~0xffff00ffL)|enabled);
                }
                setDebugState(thread,sdk,raw);var installed=debugState(thread,sdk);
                if(arm){
                    require(installed.thread()==expectedThread&&installed.control()==enabled&&(installed.status()&1)==0&&installed.addresses().subList(0,addresses.size()).equals(addresses),"Actual Darwin ARM64 execute breakpoint readback differs");
                    ByteBuffer actual=ByteBuffer.wrap(installed.raw()).order(ByteOrder.LITTLE_ENDIAN);for(int i=0;i<addresses.size();i++)require(actual.getLong(128+i*8)==sdk.layout().get("arm_debug_state64_execute_control"),"Actual Darwin ARM64 breakpoint control readback differs");
                }else require(installed.thread()==expectedThread&&(installed.control()&0xffff00ffL)==enabled&&(installed.status()&15L)==0&&installed.addresses().subList(0,addresses.size()).equals(addresses),"Actual Darwin execute breakpoint readback differs");
                return new Breakpoints(expectedThread,addresses,before.raw(),installed);
            });
        }
        DebugState observeExecuteBreakpoint(R8MacBootstrapPins.Debugger sdk,Breakpoints armed,long pc)throws Exception{
            return withPrimaryThread(thread->{
                DebugState observed=debugState(thread,sdk);int index=armed.addresses().indexOf(pc);long enabled=0;boolean arm=sdk.layout().containsKey("arm_debug_state64_flavor");
                if(arm){for(int i=0;i<armed.addresses().size();i++)enabled|=1L<<i;ByteBuffer actual=ByteBuffer.wrap(observed.raw()).order(ByteOrder.LITTLE_ENDIAN);
                    require(index>=0&&observed.thread()==armed.thread()&&observed.control()==enabled&&(observed.status()&1)==0&&observed.addresses().subList(0,armed.addresses().size()).equals(armed.addresses()),"Actual Darwin ARM64 hardware execute breakpoint occurrence differs");
                    for(int i=0;i<armed.addresses().size();i++)require(actual.getLong(128+i*8)==sdk.layout().get("arm_debug_state64_execute_control"),"Actual Darwin ARM64 breakpoint control changed at stop");
                }else{long status=observed.status()&15;for(int i=0;i<armed.addresses().size();i++)enabled|=1L<<(2*i);
                    require(index>=0&&observed.thread()==armed.thread()&&status==(1L<<index)&&(observed.status()&0xe000)==0&&(observed.control()&0xffff00ffL)==enabled&&observed.addresses().subList(0,armed.addresses().size()).equals(armed.addresses()),"Actual Darwin hardware execute breakpoint occurrence differs");}
                return observed;
            });
        }
        void clearExecuteBreakpointStatus(R8MacBootstrapPins.Debugger sdk,Breakpoints armed,long pc)throws Exception{
            DebugState hit=observeExecuteBreakpoint(sdk,armed,pc);
            if(sdk.layout().containsKey("arm_debug_state64_flavor"))return;
            withPrimaryThread(thread->{require(threadId(thread)==armed.thread(),"Actual Darwin execute breakpoint worker differs");byte[] raw=hit.raw().clone();ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).putLong(48,hit.status()&~15L);
                setDebugState(thread,sdk,raw);DebugState readback=debugState(thread,sdk);require((readback.status()&15)==0&&readback.control()==hit.control()&&readback.addresses().equals(hit.addresses()),"Actual Darwin breakpoint status retirement differs");return null;});
        }
        DebugState restoreExecuteBreakpoints(R8MacBootstrapPins.Debugger sdk,Breakpoints armed)throws Exception{
            return withPrimaryThread(thread->{
                require(threadId(thread)==armed.thread(),"Actual Darwin debugger restore target thread differs");
                setDebugState(thread,sdk,armed.original());DebugState actual=debugState(thread,sdk);
                if(sdk.layout().containsKey("arm_debug_state64_flavor"))require(actual.thread()==armed.thread()&&actual.control()==0&&Arrays.equals(armed.original(),actual.raw()),"Actual Darwin ARM64 execute breakpoint retirement unavailable");
                else{ByteBuffer before=ByteBuffer.wrap(armed.original()).order(ByteOrder.LITTLE_ENDIAN);require(actual.thread()==armed.thread()&&(actual.control()&0xff)==0&&actual.addresses().equals(List.of(before.getLong(0),before.getLong(8),before.getLong(16),before.getLong(24))),"Actual Darwin execute breakpoint retirement unavailable");}
                return actual;
            });
        }
        /** Only decode the selected LP64 register state from the stopped owned target.
         * Pointer-authenticated register words are never stripped by guessing a mask. */
        ThreadState primaryThreadState(R8MacBootstrapPins.Selection sdk,R8Product.Target target)throws Exception{
            boolean intel=target==R8Product.Target.T_MX;
            require(intel||target==R8Product.Target.T_MA,"Actual Darwin thread architecture differs");
            String prefix=intel?"x86_thread_state64_":"arm_thread_state64_";
            Map<String,Long> layout=sdk.layout();
            int flavor=Math.toIntExact(layout.get(prefix+"flavor")),count=Math.toIntExact(layout.get(prefix+"count")),pcOffset=Math.toIntExact(layout.get(prefix+"pc")),spOffset=Math.toIntExact(layout.get(prefix+"sp"));
            require((intel&&flavor==4&&count==42&&pcOffset==128&&spOffset==56)||(!intel&&flavor==6&&count==68&&pcOffset==256&&spOffset==248),"Actual Darwin thread-state ABI differs");
            return withPrimaryThread(thread->{
                long id=threadId(thread);try(ResourceScope s=ResourceScope.newConfinedScope()){
                    MemorySegment state=nativeBuffer(Math.multiplyExact(4,count),s),words=nativeBuffer(4,s);MemoryAccess.setInt(words,count);
                    success(integer(Calls.THREAD_GET_STATE,thread,flavor,state.address(),words.address()),"thread_get_state actual stopped primary thread");
                    require(MemoryAccess.getInt(words)==count&&threadId(thread)==id,"Actual Darwin stopped primary register count or identity differs");
                    byte[] raw=state.toByteArray();ByteBuffer data=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
                    long pc=data.getLong(pcOffset),sp=data.getLong(spOffset);
                    require(pc>0&&sp>0&&(intel||(pc&3)==0),"Actual unsigned Darwin PC/SP unavailable");
                    return new ThreadState(id,pc,sp,flavor,count,Archive.sha256(raw),HexFormat.of().formatHex(raw));
                }
            });
        }
        /** Decode the four private callback carriers from the exact stopped Darwin primary thread. */
        record ServiceCallbackEntry(ThreadState state,long context,long plan,long arguments,long result,long returnAddress,Map<String,Object> registers){
            ServiceCallbackEntry{registers=Map.copyOf(registers);}
        }
        ServiceCallbackEntry serviceCallbackEntry(R8MacBootstrapPins.Selection sdk,R8Product.Target target,long expectedThread,long expectedPc,String expectedImage)throws Exception{
            ThreadState state=primaryThreadState(sdk,target);require(state.id()==expectedThread&&state.pc()==expectedPc,"Actual Darwin service callback stopped on a different thread or address");
            boolean arm=target==R8Product.Target.T_MA;ByteBuffer raw=ByteBuffer.wrap(HexFormat.of().parseHex(state.rawState())).order(ByteOrder.LITTLE_ENDIAN);
            long context,plan,arguments,result,returnAddress;Map<String,Object> words=new LinkedHashMap<>();
            if(arm){context=raw.getLong(0);plan=raw.getLong(8);arguments=raw.getLong(16);result=raw.getLong(24);returnAddress=raw.getLong(240);
                words.put("x0",Long.toUnsignedString(context));words.put("x1",Long.toUnsignedString(plan));words.put("x2",Long.toUnsignedString(arguments));words.put("x3",Long.toUnsignedString(result));words.put("x30",Long.toUnsignedString(returnAddress));
                require((state.sp()&15)==0&&returnAddress>0&&(returnAddress&3)==0,"Actual Darwin ARM64 service callback ABI alignment or link register differs");
            }else{
                context=raw.getLong(32);plan=raw.getLong(40);arguments=raw.getLong(24);result=raw.getLong(16);
                require((state.sp()&15)==8,"Actual Darwin x86-64 service callback entry stack alignment differs");
                Region stack=nextRegion(state.sp(),sdk);require(stack!=null&&stack.includes(state.sp(),8)&&(stack.protection()&3)==3&&(stack.protection()&4)==0,"Actual Darwin x86-64 callback return slot is not in writable nonexecutable stack memory");
                returnAddress=ByteBuffer.wrap(remoteBytes(state.sp(),8)).order(ByteOrder.LITTLE_ENDIAN).getLong();
                words.put("rdi",Long.toUnsignedString(context));words.put("rsi",Long.toUnsignedString(plan));words.put("rdx",Long.toUnsignedString(arguments));words.put("rcx",Long.toUnsignedString(result));words.put("rsp",Long.toUnsignedString(state.sp()));words.put("rip",Long.toUnsignedString(state.pc()));
                require(returnAddress>0,"Actual Darwin x86-64 callback return address is null");
            }
            Region continuation=nextRegion(returnAddress,sdk);require(continuation!=null&&continuation.includes(returnAddress,arm?4:1)&&(continuation.protection()&4)!=0&&Path.of(mappedFile(returnAddress)).toRealPath().equals(Path.of(expectedImage).toRealPath()),"Actual Darwin service callback continuation escapes the pinned caller image");
            require(context>0&&plan>0&&arguments>0&&result>0,"Actual Darwin service callback argument carrier is null");
            return new ServiceCallbackEntry(state,context,plan,arguments,result,returnAddress,words);
        }
        /** Retire a trapped adapter through its real target ABI after typed terminal publication. */
        ThreadState returnServiceCallback(R8MacBootstrapPins.Selection sdk,R8Product.Target target,long expectedThread,long expectedPc,long expectedSp,
                                          long expectedReturn,String expectedImage,int status)throws Exception{
            require(status>=0&&status<=2,"Actual Darwin private callback status differs");ServiceCallbackEntry entry=serviceCallbackEntry(sdk,target,expectedThread,expectedPc,expectedImage);
            require(entry.state().sp()==expectedSp&&entry.returnAddress()==expectedReturn,"Actual Darwin callback return coordinates changed before ABI settlement");
            byte[] update=HexFormat.of().parseHex(entry.state().rawState());ByteBuffer raw=ByteBuffer.wrap(update).order(ByteOrder.LITTLE_ENDIAN);boolean arm=target==R8Product.Target.T_MA;
            if(arm){raw.putLong(0,Integer.toUnsignedLong(status));raw.putLong(256,expectedReturn);}
            else{raw.putLong(0,Integer.toUnsignedLong(status));raw.putLong(56,Math.addExact(expectedSp,8));raw.putLong(128,expectedReturn);}
            withPrimaryThread(thread->{require(threadId(thread)==expectedThread,"Actual Darwin callback return primary thread changed");
                var before=registers(thread,entry.state().flavor(),entry.state().count(),false);require(Arrays.equals(before.bytes(),HexFormat.of().parseHex(entry.state().rawState())),"Actual Darwin callback registers changed before ABI return");
                setRegisters(thread,new RegisterImage(entry.state().flavor(),entry.state().count(),update));return null;});
            RegisterImage actual=withPrimaryThread(thread->registers(thread,entry.state().flavor(),entry.state().count(),false));require(Arrays.equals(update,actual.bytes()),"Actual Darwin callback ABI return register readback differs");
            ThreadState returned=primaryThreadState(sdk,target);require(returned.id()==expectedThread&&returned.pc()==expectedReturn&&returned.sp()==(arm?expectedSp:Math.addExact(expectedSp,8)),"Actual Darwin callback ABI continuation or stack restoration differs");
            return returned;
        }
        /** Actual vnode path for a mapped target address, as returned by libproc. */
        String mappedFile(long address)throws Exception{
            verify();require(address>0,"Actual mapped Darwin address unavailable");
            try(ResourceScope s=ResourceScope.newConfinedScope()){
                MemorySegment path=nativeBuffer(4096,s);int count=integer(Calls.REGION_FILENAME,pid,address,path.address(),4096);
                require(count>0&&count<4096,"Actual Darwin mapped file path unavailable");
                byte[] data=path.toByteArray(),raw=Arrays.copyOf(data,count);String value=new String(raw,StandardCharsets.UTF_8);
                require(data[count]==0&&value.startsWith("/")&&value.indexOf(0)<0&&Arrays.equals(raw,value.getBytes(StandardCharsets.UTF_8)),"Actual Darwin mapped file path is not exact UTF-8 absolute path");return value;
            }
        }
        /** Read the actual initial dyld image-info state through the owned task send right.
         * The kernel-created exec stop can precede initialization of dyld's image table. */
        Map<String,Object> observeDyld(R8MacBootstrapPins.Selection sdk,R8Product.Target target,long recordLimit,long byteLimit)throws Exception{
            verify();var layout=sdk.layout();int infoBytes=Math.toIntExact(layout.get("task_dyld_info_bytes")),
                    infoWords=Math.toIntExact(layout.get("task_dyld_info_count"));
            require(infoBytes==20&&infoWords==5&&recordLimit>0&&byteLimit>=40,"Actual adopted Darwin TASK_DYLD_INFO geometry unavailable");
            int page=integer(PAGE_SIZE);require(page>=4096&&(page&(page-1))==0,"Actual Darwin target-compatible page geometry unavailable");
            byte[] first=dyldInfo(infoBytes,infoWords);ByteBuffer taskInfo=ByteBuffer.wrap(first).order(ByteOrder.LITTLE_ENDIAN);
            long address=taskInfo.getLong(Math.toIntExact(layout.get("task_dyld_info_addr"))),extent=taskInfo.getLong(Math.toIntExact(layout.get("task_dyld_info_size")));
            int format=taskInfo.getInt(Math.toIntExact(layout.get("task_dyld_info_format")));
            Map<String,Object> result=new LinkedHashMap<>(Json.obj("task_dyld_info_bytes",HexFormat.of().formatHex(first),"info_address",Long.toUnsignedString(address),"info_extent",Long.toUnsignedString(extent),"info_format",Integer.toString(format),"sdk_identity_sha256",sdk.source().sha256(),"actual_sdk_header_digests",sdk.headerDigests()));
            if(address==0){require(extent==0,"Actual Darwin dyld location has inconsistent extent");result.put("state","DYLD_INFO_UNPUBLISHED");}
            else if(extent==0){require(address>0,"Actual Darwin dyld location differs");result.put("state","DYLD_INFO_EXTENT_UNPUBLISHED");}
            else{
                int prefixLength=Math.toIntExact(layout.get("dyld_infos_prefix_bytes"));
                require(address>0&&extent>=prefixLength&&extent<=byteLimit&&format==layout.get("task_dyld_info_64"),"Actual Darwin LP64 dyld info population differs from approved layout");
                byte[] prefix=remoteBytes(address,prefixLength);ByteBuffer data=ByteBuffer.wrap(prefix).order(ByteOrder.LITTLE_ENDIAN);
                long version=Integer.toUnsignedLong(data.getInt(Math.toIntExact(layout.get("dyld_infos_version")))),count=Integer.toUnsignedLong(data.getInt(Math.toIntExact(layout.get("dyld_infos_count"))));
                long array=data.getLong(Math.toIntExact(layout.get("dyld_infos_array")));
                result.putAll(Json.obj("dyld_prefix_bytes",HexFormat.of().formatHex(prefix),"version",Long.toString(version)));
                if(version>=1)result.putAll(Json.obj("image_count",Long.toString(count),"image_array",Long.toUnsignedString(array),"notification_address_raw",Long.toUnsignedString(data.getLong(Math.toIntExact(layout.get("dyld_infos_notification"))))));
                if(version>=2){int initialized=Byte.toUnsignedInt(data.get(Math.toIntExact(layout.get("dyld_infos_libsystem_initialized"))));require(initialized<=1,"Actual dyld libSystemInitialized value unavailable");result.put("libsystem_initialized",initialized==1);}
                if(version>=3)result.put("loader_image_address",Long.toUnsignedString(data.getLong(Math.toIntExact(layout.get("dyld_infos_loader_address")))));
                require(version==0||count<=recordLimit,"Actual dyld image population exceeds guarded record bound");
                if(version==0)result.put("state","DYLD_INFO_VERSION_UNPUBLISHED");
                else if(array==0||count==0){result.put("state",array==0&&count!=0?"DYLD_IMAGE_ARRAY_UNPUBLISHED":"DYLD_IMAGE_ARRAY_EMPTY");}
                else{
                    int stride=Math.toIntExact(layout.get("dyld_image_info_bytes"));long bytes=Math.multiplyExact(count,stride);
                    require(array>0&&bytes<=byteLimit&&bytes<=Integer.MAX_VALUE-8L,"Actual dyld image array extent exceeds guarded allowance");byte[] raw=remoteBytes(array,Math.toIntExact(bytes));ByteBuffer rows=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
                    List<Map<String,Object>> images=new ArrayList<>();long remaining=byteLimit-bytes;
                    for(int index=0;index<count;index++){
                        int at=Math.multiplyExact(index,stride);long image=rows.getLong(at+Math.toIntExact(layout.get("dyld_image_load_address"))),path=rows.getLong(at+Math.toIntExact(layout.get("dyld_image_file_path")));
                        require(image>0&&path>0&&remaining>0,"Actual dyld image address, path or evidence budget unavailable");
                        byte[] name=remoteCString(path,Math.toIntExact(Math.min(4096L,remaining)),page);remaining-=Math.addExact(name.length,1);
                        String text=new String(name,StandardCharsets.UTF_8);require(Arrays.equals(name,text.getBytes(StandardCharsets.UTF_8))&&text.startsWith("/"),"Actual Darwin loader image path is not exact UTF-8 absolute path");
                        var header=remoteImageHeader(image,sdk,target,remaining);remaining-=header.observedBytes();
                        var pin=R8MacBootstrapPins.compareTargetImage(sdk,text,header.uuid(),header.sha256());
                        images.add(Json.obj("load_address",Long.toString(image),"file_path_address",Long.toString(path),"path",text,"file_mod_date",Long.toUnsignedString(rows.getLong(at+Math.toIntExact(layout.get("dyld_image_file_mod_date")))),
                                "actual_mach_header_and_load_commands_sha256",header.sha256(),"actual_image_uuid",header.uuid(),"actual_target_header_pin",pin));
                    }
                    require(Arrays.equals(raw,remoteBytes(array,raw.length)),"Actual stopped Darwin image table changed during observation");
                    result.put("state","DYLD_IMAGE_ARRAY_OBSERVED");result.put("image_array_sha256",Archive.sha256(raw));result.put("images",images);
                }
                require(Arrays.equals(prefix,remoteBytes(address,prefixLength)),"Actual stopped Darwin dyld info changed during observation");
            }
            require(Arrays.equals(first,dyldInfo(infoBytes,infoWords)),"Actual Darwin kernel dyld location changed during observation");verify();
            result.put("pre_initializer_barrier_proved",false);return Map.copyOf(result);
        }
        private record RemoteImageHeader(String uuid,String sha256,long observedBytes){ }
        private RemoteImageHeader remoteImageHeader(long address,R8MacBootstrapPins.Selection sdk,R8Product.Target target,long remaining)throws Exception{
            var region=nextRegion(address,sdk);
            require(region!=null&&region.includes(address,32)&&(region.protection()&1)!=0&&remaining>=32,"Actual target dyld Mach-O header not readable within indicated extent");
            byte[] prefix=remoteBytes(address,32);ByteBuffer data=ByteBuffer.wrap(prefix).order(ByteOrder.LITTLE_ENDIAN);
            int cpu=target==R8Product.Target.T_MX?0x01000007:0x0100000c,count=data.getInt(16),commands=data.getInt(20);
            require((target==R8Product.Target.T_MX||target==R8Product.Target.T_MA)&&data.getInt(0)==0xfeedfacf&&data.getInt(4)==cpu&&count>0&&commands>=8&&count<=commands/8
                    &&commands<=Integer.MAX_VALUE-32&&32+2*(32L+commands)<=remaining&&region.includes(address,32L+commands),"Actual target dyld Mach-O command geometry differs");
            byte[] raw=remoteBytes(address,32+commands);require(Arrays.equals(prefix,Arrays.copyOf(raw,32)),"Actual target dyld image header changed");
            ByteBuffer body=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);int cursor=32;String uuid=null;
            for(int i=0;i<count;i++){
                require(cursor<=raw.length-8,"Actual target dyld command header truncated");
                int command=body.getInt(cursor),size=body.getInt(cursor+4);
                require(size>=8&&(size&7)==0&&size<=raw.length-cursor,"Actual target dyld command extent differs");
                if(command==0x1b){require(size==24&&uuid==null,"Actual target dyld UUID command differs");uuid=HexFormat.of().formatHex(raw,cursor+8,cursor+24);}
                cursor+=size;
            }
            require(cursor==raw.length&&Arrays.equals(raw,remoteBytes(address,raw.length)),"Actual target dyld image commands changed");
            return new RemoteImageHeader(uuid,Archive.sha256(raw),32+2L*raw.length);
        }
        private byte[] dyldInfo(int bytes,int words)throws Exception{
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                MemorySegment data=nativeBuffer(bytes,scope),count=nativeBuffer(4,scope);MemoryAccess.setInt(count,words);
                success(integer(Calls.TASK_INFO,port,17,data.address(),count.address()),"TASK_DYLD_INFO actual target readback");
                require(MemoryAccess.getInt(count)==words,"Actual Darwin TASK_DYLD_INFO count differs");return data.toByteArray();
            }
        }
        String observeSharedCacheUuid(R8MacBootstrapPins.Selection sdk,R8MacBootstrapPins.Debugger debug,Map<String,Object> observedDyld)throws Exception{
            verify();long version=R8Budget.unsigned(observedDyld.get("version")),base=R8Budget.unsigned(observedDyld.get("info_address")),extent=R8Budget.unsigned(observedDyld.get("info_extent"));
            long minimum=debug.layout().get("dyld_shared_cache_uuid_version"),offset=debug.layout().get("dyld_shared_cache_uuid_offset");
            int bytes=Math.toIntExact(debug.layout().get("dyld_shared_cache_uuid_bytes"));require(version>=minimum&&base>0&&bytes==16&&extent>=offset+bytes,"Actual target dyld shared-cache UUID geometry unavailable");
            byte[] first=remoteBytes(Math.addExact(base,offset),bytes),second=remoteBytes(Math.addExact(base,offset),bytes);
            require(Arrays.equals(first,second),"Actual stopped Darwin shared-cache UUID changed");verify();
            return Arrays.equals(first,new byte[16])?null:HexFormat.of().formatHex(first);
        }
        record Region(long address,long bytes,int protection,int maximum){
            boolean includes(long at,long extent){return at>=address&&extent>0&&at-address<bytes&&extent<=bytes-(at-address);}
        }
        /** Enumerate by kernel VM address, including the next mapping after an unmapped gap. */
        Region nextRegion(long cursor,R8MacBootstrapPins.Selection sdk)throws Exception{
            require(cursor>=0&&sdk.layout().get("vm_region_basic_info_64_bytes")==36L&&sdk.layout().get("vm_region_basic_count_64")==9L,"Actual Darwin VM region ABI unavailable");
            try(ResourceScope s=ResourceScope.newConfinedScope()){
                MemorySegment address=nativeBuffer(8,s),size=nativeBuffer(8,s),info=nativeBuffer(36,s),count=nativeBuffer(4,s),object=nativeBuffer(4,s);
                MemoryAccess.setLong(address,cursor);MemoryAccess.setInt(count,9);
                int status=integer(Calls.VM_REGION,port,address.address(),size.address(),9,info.address(),count.address(),object.address());
                int right=MemoryAccess.getInt(object);
                try{
                    if(status==1)return null;
                    success(status,"mach_vm_region actual target readback");
                    long base=MemoryAccess.getLong(address),bytes=MemoryAccess.getLong(size);
                    require(MemoryAccess.getInt(count)==9&&base>=0&&bytes>0&&base<=Long.MAX_VALUE-bytes&&base+bytes>cursor,"Actual Darwin VM region extent differs");
                    return new Region(base,bytes,MemoryAccess.getInt(info),MemoryAccess.getIntAtOffset(info,4));
                }finally{if(right!=0)success(integer(Calls.CLOSE,self,right),"Mach VM region right release");}
            }
        }
        byte[] remoteBytes(long address,int bytes)throws Exception{
            require(address>0&&bytes>0&&address<=Long.MAX_VALUE-bytes,"Actual Darwin remote read extent invalid");
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                MemorySegment data=nativeBuffer(bytes,scope),actual=nativeBuffer(8,scope);
                success(integer(Calls.VM_READ,port,address,(long)bytes,data.address().toRawLongValue(),actual.address()),"mach_vm_read_overwrite actual loader readback");
                require(MemoryAccess.getLong(actual)==bytes,"Actual Darwin remote read is partial");return data.toByteArray();
            }
        }
        void writeRemote(long address,byte[] exact)throws Exception{
            require(address>0&&exact.length>0&&address<=Long.MAX_VALUE-exact.length,"Actual Darwin remote write extent invalid");verify();
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                MemorySegment data=nativeBuffer(exact.length,scope);data.copyFrom(MemorySegment.ofArray(exact));
                success(integer(Calls.VM_WRITE,port,address,data.address(),exact.length),"mach_vm_write actual held target");
                require(Arrays.equals(exact,remoteBytes(address,exact.length)),"Actual Darwin remote write readback differs");
            }
        }
        int pageBytes()throws Exception{int page=integer(PAGE_SIZE);require(page>=4096&&(page&(page-1))==0,"Actual Darwin VM page geometry unavailable");return page;}
        void protectRemote(long address,long bytes,boolean maximum,int protection)throws Exception{
            verify();int page=pageBytes();require(address>0&&address%page==0&&bytes>0&&bytes%page==0&&address<=Long.MAX_VALUE-bytes&&(protection&6)!=6,"Actual guarded Darwin memory protection geometry differs");
            success(integer(Calls.VM_PROTECT,port,address,bytes,maximum?1:0,protection),"mach_vm_protect actual held target");
        }
        private byte[] remoteCString(long address,int maximum,int page)throws Exception{
            java.io.ByteArrayOutputStream name=new java.io.ByteArrayOutputStream();
            for(int index=0;index<maximum;){
                long at=Math.addExact(address,index);int count=Math.min(maximum-index,Math.min(256,page-Math.floorMod(at,page)));
                byte[] values=remoteBytes(at,count);
                for(byte value:values){if(value==0){require(name.size()>0,"Actual Darwin image name empty");return name.toByteArray();}name.write(value);}
                index+=count;
            }
            throw new IOException("Actual Darwin image path not terminated within guarded extent");
        }
        int port(){if(closed)throw new IllegalStateException("Actual guarded task port closed");return port;}
        @Override public void close()throws Exception{if(!closed){closed=true;success(integer(Calls.CLOSE,self,port),"guarded Mach task right release");}}
    }
    static int watchExec(int pid)throws Exception{
        int fd=integer(KQUEUE);
        require(fd>=0,"kqueue unavailable");
        boolean armed=false;
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment event=nativeBuffer(48,s);
            MemoryAccess.setLongAtOffset(event,0,pid);
            MemoryAccess.setShortAtOffset(event,8,(short)-5); // EVFILT_PROC
            MemoryAccess.setShortAtOffset(event,10,(short)(1|4|32)); // EV_ADD|ENABLE|CLEAR
            MemoryAccess.setIntAtOffset(event,12,0x20000000|0x80000000); // NOTE_EXEC|NOTE_EXIT
            int result=integer(KEVENT64,fd,event.address(),1,MemoryAddress.NULL,0,0,MemoryAddress.NULL);
            require(result==0,"exact child exec event registration failed");
            armed=true;return fd;
        }finally{if(!armed)close(fd);}
    }
    static boolean execObserved(int fd,int pid)throws Exception{
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment event=nativeBuffer(48,s),timeout=nativeBuffer(16,s);
            int count=integer(KEVENT64,fd,MemoryAddress.NULL,0,event.address(),1,0,timeout.address());
            require(count>=0&&count<=1,"exec event observation failed");
            if(count==0)return false;
            require(MemoryAccess.getLongAtOffset(event,0)==pid&&MemoryAccess.getShortAtOffset(event,8)==-5
                    &&(MemoryAccess.getShortAtOffset(event,10)&0x4000)==0,"unexpected process event identity/error");
            return (MemoryAccess.getIntAtOffset(event,12)&0x20000000)!=0;
        }
    }

    static void limit(int resource, long value) throws Exception {
        require(value > 0, "finite rlimit required");
        try (ResourceScope s = ResourceScope.newConfinedScope()) {
            MemorySegment b = nativeBuffer(16, s);
            MemoryAccess.setLongAtOffset(b, 0, value); MemoryAccess.setLongAtOffset(b, 8, value);
            success(integer(SET_LIMIT, resource, b.address()), "setrlimit");
            b.fill((byte) 0);
            success(integer(GET_LIMIT, resource, b.address()), "getrlimit");
            require(MemoryAccess.getLongAtOffset(b, 0) == value && MemoryAccess.getLongAtOffset(b, 8) == value,
                    "rlimit readback mismatch");
        }
    }
    static void isolate(String approvedProfile) throws Exception {
        try (ResourceScope s = ResourceScope.newConfinedScope()) {
            MemorySegment err = nativeBuffer(8, s);
            success(integer(SANDBOX, str(approvedProfile, s), 0L, err.address()), "sandbox_init");
            int pid = Math.toIntExact(ProcessHandle.current().pid());
            require(integer(SANDBOX_CHECK, pid, str("process-fork", s), 0) == 1
                    && integer(SANDBOX_CHECK, pid, str("network-outbound", s), 0) == 1,
                    "required sandbox denials not observed");
        }
    }
    static void redirectAndExec(String directory,List<String> argv,List<String> environment,
                                boolean guardWorker,boolean suspendedImage) throws Exception {
        try (ResourceScope s = ResourceScope.newConfinedScope()) {
            success(integer(CHDIR, str(directory, s)), "chdir");
            for (int fd = 0; fd < 3; fd++) {
                if(guardWorker&&fd<2)continue; // actual inherited duplex worker protocol
                int source=fd==0?10:fd==1?11:12;
                require(integer(DUP2,source,fd)==fd,"dup2 actual inherited standard stream failed");
            }
            int max = integer(DTABLE);
            require(max >= 3 && max <= 1_048_576, "descriptor extent unavailable");
            for (int fd = 3; fd < max; fd++) close(fd);
            if(suspendedImage){
                // XNU 11417.121.6 kern_exec.c applies START_SUSPENDED at image
                // activation before running the new task. SETEXEC prevents a fork.
                MemorySegment attrs=nativeBuffer(8,s);
                success(integer(ATTR_INIT,attrs.address()),"suspended exec attrs init");
                try{
                    success(integer(ATTR_FLAGS,attrs.address(),(short)(0x0040|0x0080)),"suspended exec flags");
                    int result=integer(SPAWN,MemoryAddress.NULL,str(argv.get(0),s),MemoryAddress.NULL,attrs.address(),vector(argv,s),vector(environment,s));
                    throw new IllegalStateException("Suspended SETEXEC returned "+result);
                }finally{integer(ATTR_DESTROY,attrs.address());}
            }
            int rc = integer(EXEC, str(argv.get(0), s), vector(argv, s), vector(environment, s));
            throw new IllegalStateException("execve returned " + rc + ", errno=" + error());
        }
    }
}
