package aic;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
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
    private static final MethodHandle PIPE = bind("pipe", int.class, I, new Class<?>[]{A}, P);
    private static final MethodHandle CLOSE = bind("close", int.class, I, new Class<?>[]{int.class}, I);
    private static final MethodHandle DUP2 = bind("dup2", int.class, I, new Class<?>[]{int.class, int.class}, I, I);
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

    record Child(int pid, int command, int observations) {}
    static Child spawn(String java, List<String> argv) throws Exception {
        try (ResourceScope s = ResourceScope.newConfinedScope()) {
            MemorySegment inputs = nativeBuffer(8, s), outputs = nativeBuffer(8, s);
            success(integer(PIPE, inputs.address()), "pipe");
            int inR = MemoryAccess.getIntAtOffset(inputs, 0), inW = MemoryAccess.getIntAtOffset(inputs, 4);
            int outR = -1, outW = -1;
            boolean owner = false;
            try {
                require(inR>=3&&inW>=3,"private spawn channel descriptor collision");
                success(integer(PIPE, outputs.address()), "pipe");
                outR = MemoryAccess.getIntAtOffset(outputs, 0); outW = MemoryAccess.getIntAtOffset(outputs, 4);
                require(outR>=3&&outW>=3,"private observation channel descriptor collision");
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
                        for (int fd : new int[]{inR,inW,outR,outW}) success(integer(FA_CLOSE, actions.address(), fd), "spawn descriptor close");
                        int rc = integer(SPAWN, pid.address(), str(java, s), actions.address(), attrs.address(),
                                vector(argv, s), vector(List.of(), s));
                        require(rc == 0, "posix_spawn failed with " + rc);
                        int child = MemoryAccess.getInt(pid);
                        require(child > 0, "spawn PID not observed");
                        owner = true;
                        return new Child(child, inW, outR);
                    } finally { integer(ATTR_DESTROY, attrs.address()); }
                } finally { integer(FA_DESTROY, actions.address()); }
            } finally {
                close(inR); close(outW);
                if (!owner) { close(inW); close(outR); }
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

    record Exit(int status, long userNs, long systemNs) {}
    static Exit reap(int pid) throws Exception {
        try (ResourceScope s = ResourceScope.newConfinedScope()) {
            MemorySegment status = nativeBuffer(4, s), usage = nativeBuffer(144, s);
            int rc = integer(WAIT, pid, status.address(), 1, usage.address()); // WNOHANG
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
    /** The task-port acquisition uses the actual host's task_for_pid policy; a denial is final. */
    static final class TargetTask implements AutoCloseable {
        private static final class Calls {
            static final MethodHandle ACQUIRE=bind("task_for_pid",int.class,I,new Class<?>[]{int.class,int.class,A},I,I,P),
                    VERIFY=bind("pid_for_task",int.class,I,new Class<?>[]{int.class,A},I,P),
                    CLOSE=bind("mach_port_deallocate",int.class,I,new Class<?>[]{int.class,int.class},I,I),
                    THREADS=bind("task_threads",int.class,I,new Class<?>[]{int.class,A,A},I,P,P),
                    THREAD_INFO=bind("thread_info",int.class,I,new Class<?>[]{int.class,int.class,A,A},I,I,P,P),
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
            verify();try(ResourceScope s=ResourceScope.newConfinedScope()){
                MemorySegment address=nativeBuffer(8,s),count=nativeBuffer(4,s);
                success(integer(Calls.THREADS,port,address.address(),count.address()),"actual task_threads");
                MemoryAddress threads=MemoryAccess.getAddress(address);int n=MemoryAccess.getInt(count);
                require(!threads.equals(MemoryAddress.NULL)&&n>0&&n<=1024,"Actual Mach thread array extent unavailable");
                try{
                    MemorySegment handles=threads.asSegment(Math.multiplyExact(4L,n),s);
                    require(n==1,"Actual suspended image does not have one primary thread");
                    int thread=MemoryAccess.getInt(handles);require(thread!=0,"Actual Mach primary thread right absent");
                    MemorySegment info=nativeBuffer(24,s),words=nativeBuffer(4,s);MemoryAccess.setInt(words,6);
                    success(integer(Calls.THREAD_INFO,thread,4,info.address(),words.address()),"THREAD_IDENTIFIER_INFO");
                    long id=MemoryAccess.getLong(info);require(MemoryAccess.getInt(words)==6&&id!=0,"Actual Mach primary thread identifier layout or identity differs");
                    return id;
                }finally{
                    MemorySegment handles=threads.asSegment(Math.multiplyExact(4L,n),s);Exception cleanup=null;
                    for(int i=0;i<n;i++)try{success(integer(Calls.CLOSE,self,MemoryAccess.getIntAtOffset(handles,4L*i)),"Mach thread right release");}catch(Exception e){if(cleanup==null)cleanup=e;else cleanup.addSuppressed(e);}
                    try{success(integer(Calls.VM_DEALLOCATE,self,threads.toRawLongValue(),Math.multiplyExact(4L,n)),"Mach thread list release");}catch(Exception e){if(cleanup==null)cleanup=e;else cleanup.addSuppressed(e);}
                    if(cleanup!=null)throw cleanup;
                }
            }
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
    static void redirectAndExec(String directory, List<String> argv, List<String> environment,
                                String stdin, String stdout, String stderr,boolean guardWorker,boolean suspendedImage) throws Exception {
        try (ResourceScope s = ResourceScope.newConfinedScope()) {
            success(integer(CHDIR, str(directory, s)), "chdir");
            for (int fd = 0; fd < 3; fd++) {
                if(guardWorker&&fd<2)continue; // actual inherited duplex worker protocol
                String dest = fd == 0 ? stdin : fd == 1 ? stdout : stderr;
                int flags = fd == 0 ? 0 : 1;
                if (dest.isEmpty()) dest = "/dev/null";
                else if (fd != 0) flags |= 0x0200 | 0x0800 | 0x0100; // CREAT|EXCL|NOFOLLOW, Darwin
                int actual = integer(OPEN, str(dest, s), flags, 0600);
                require(actual >= 0, "open guarded standard stream failed");
                require(integer(DUP2, actual, fd) == fd, "dup2 failed");
                if (actual != fd) close(actual);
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
