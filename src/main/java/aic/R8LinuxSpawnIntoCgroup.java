package aic;

import java.io.*;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.nio.file.Path;
import java.util.*;
import jdk.incubator.foreign.*;

/** Linux glibc 2.39 POSIX_SPAWN_SETCGROUP: actual creation inside a pre-admitted cgroup. */
final class R8LinuxSpawnIntoCgroup {
    private static final CLinker LINKER=CLinker.getInstance();
    private static final ValueLayout I=CLinker.C_INT,S=CLinker.C_SHORT,P=CLinker.C_POINTER;
    private static final MemoryAddress NULL=MemoryAddress.NULL;
    // glibc 2.39 spawn.h, GNU POSIX_SPAWN_SETCGROUP. No unsupported launch fallback.
    private static final short SETCGROUP=0x100;
    private static final int CLOEXEC=0x80000, DIRECTORY=0x10000, NOFOLLOW=0x20000;
    private static MethodHandle fn(String name,ValueLayout result,MemoryLayout... layouts){
        Class<?>[] args=Arrays.stream(layouts).map(x->x.equals(P)?MemoryAddress.class:x.equals(S)?short.class:int.class).toArray(Class<?>[]::new);
        return LINKER.downcallHandle(CLinker.systemLookup().lookup(name).orElseThrow(),MethodType.methodType(int.class,args),FunctionDescriptor.of(result,layouts));
    }
    private static int call(MethodHandle h,Object... args)throws IOException{
        try{return (int)h.invokeWithArguments(args);}catch(Throwable e){throw new IOException("Actual Linux spawn binding failed",e);}
    }
    private static void ok(int result)throws IOException{if(result!=0)throw new IOException("Actual Linux spawn operation failed: "+result);}
    private static final MethodHandle PIPE=fn("pipe2",I,P,I), CLOSE=fn("close",I,I), OPEN=fn("open",I,P,I),
            ATTR=fn("posix_spawnattr_init",I,P),ATTR_DESTROY=fn("posix_spawnattr_destroy",I,P),FLAGS=fn("posix_spawnattr_setflags",I,P,S),
            CGROUP=fn("posix_spawnattr_setcgroup_np",I,P,I),GET_CGROUP=fn("posix_spawnattr_getcgroup_np",I,P,P),GET_FLAGS=fn("posix_spawnattr_getflags",I,P,P),
            ACTIONS=fn("posix_spawn_file_actions_init",I,P),ACTIONS_DESTROY=fn("posix_spawn_file_actions_destroy",I,P),
            DUP=fn("posix_spawn_file_actions_adddup2",I,P,I,I),CLOSE_FROM=fn("posix_spawn_file_actions_addclosefrom_np",I,P,I),
            CHDIR=fn("posix_spawn_file_actions_addchdir_np",I,P,P),SPAWN=fn("posix_spawn",I,P,P,P,P,P,P),WAIT=fn("waitpid",I,I,P,I);
    private static MemoryAddress vector(List<String> strings,ResourceScope scope)throws IOException{
        if(strings.size()>65536)throw new IOException("Actual argument population exceeds bound");
        MemorySegment v=MemorySegment.allocateNative((strings.size()+1L)*8,8,scope).fill((byte)0);long total=0;
        for(int i=0;i<strings.size();i++){String value=strings.get(i);total+=value.getBytes(java.nio.charset.StandardCharsets.UTF_8).length+1L;
            if(value.indexOf(0)>=0||total>1_048_576)throw new IOException("Actual argument bytes outside admitted bound");MemoryAccess.setAddressAtOffset(v,i*8L,CLinker.toCString(value,scope).address());}
        return v.address();
    }
    static void available(){java.util.Objects.requireNonNull(SPAWN);}
    static Process start(Path cgroup,ProcessBuilder builder)throws IOException{
        List<Integer> fds=new ArrayList<>();int group=-1;boolean initializedAttr=false,initializedActions=false;
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            group=call(OPEN,CLinker.toCString(cgroup.toString(),scope).address(),DIRECTORY|NOFOLLOW|CLOEXEC);
            if(group<0)throw new IOException("Actual cgroup descriptor unavailable");
            for(int i=0;i<3;i++){
                MemorySegment pair=MemorySegment.allocateNative(8,4,scope);ok(call(PIPE,pair.address(),CLOEXEC));
                int a=MemoryAccess.getIntAtOffset(pair,0),b=MemoryAccess.getIntAtOffset(pair,4);fds.add(a);fds.add(b);
                if(a<3||b<3)throw new IOException("Standard descriptors unavailable before actual private launch");
            }
            // Opaque glibc-owned spawn records; aligned storage exceeds qualified LP64 native structure extent.
            MemorySegment attr=MemorySegment.allocateNative(4096,16,scope),actions=MemorySegment.allocateNative(4096,16,scope);
            try{
                ok(call(ATTR,attr.address()));initializedAttr=true;ok(call(ACTIONS,actions.address()));initializedActions=true;
                ok(call(FLAGS,attr.address(),SETCGROUP));ok(call(CGROUP,attr.address(),group));
                MemorySegment readback=MemorySegment.allocateNative(8,8,scope);ok(call(GET_CGROUP,attr.address(),readback.address()));
                if(MemoryAccess.getInt(readback)!=group)throw new IOException("Actual spawn cgroup descriptor readback differs");
                ok(call(GET_FLAGS,attr.address(),readback.address()));if(MemoryAccess.getShort(readback)!=SETCGROUP)throw new IOException("Actual spawn flags readback differs");
                ok(call(DUP,actions.address(),fds.get(0),0));ok(call(DUP,actions.address(),fds.get(3),1));ok(call(DUP,actions.address(),fds.get(5),2));
                ok(call(CLOSE_FROM,actions.address(),3));ok(call(CHDIR,actions.address(),CLinker.toCString(builder.directory().toString(),scope).address()));
                MemorySegment pid=MemorySegment.allocateNative(4,4,scope);
                List<String> env=builder.environment().entrySet().stream().map(e->e.getKey()+"="+e.getValue()).toList();
                ok(call(SPAWN,pid.address(),CLinker.toCString(builder.command().get(0),scope).address(),actions.address(),attr.address(),
                        vector(builder.command(),scope),vector(env,scope)));
                int actual=MemoryAccess.getInt(pid);if(actual<=0)throw new IOException("Actual spawned process identity unavailable");
                // Parent opens the exact private pipe endpoints via its own proc fd namespace; CLOEXEC originals are then closed.
                OutputStream input=null;InputStream output=null,error=null;
                try{
                    input=new FileOutputStream("/proc/self/fd/"+fds.get(1),true);
                    output=new FileInputStream("/proc/self/fd/"+fds.get(2));error=new FileInputStream("/proc/self/fd/"+fds.get(4));
                    return new Child(actual,input,output,error);
                }catch(IOException failure){if(input!=null)input.close();if(output!=null)output.close();if(error!=null)error.close();throw failure;}
            }finally{if(initializedActions)call(ACTIONS_DESTROY,actions.address());if(initializedAttr)call(ATTR_DESTROY,attr.address());}
        }finally{for(int fd:fds)call(CLOSE,fd);if(group>=0)call(CLOSE,group);}
    }
    private static final class Child extends Process {
        private final int pid;private final OutputStream input;private final InputStream output,error;private Integer exit;
        Child(int pid,OutputStream input,InputStream output,InputStream error){this.pid=pid;this.input=input;this.output=output;this.error=error;}
        @Override public long pid(){return pid;}
        @Override public ProcessHandle toHandle(){return ProcessHandle.of(pid).orElseThrow(()->new IllegalStateException("Actual spawned process handle unavailable"));}
        @Override public OutputStream getOutputStream(){return input;}
        @Override public InputStream getInputStream(){return output;}
        @Override public InputStream getErrorStream(){return error;}
        private synchronized Integer pollExit(){
            if(exit!=null)return exit;
            try(ResourceScope s=ResourceScope.newConfinedScope()){
                MemorySegment value=MemorySegment.allocateNative(4,4,s);
                int result=call(WAIT,pid,value.address(),1);if(result==0)return null;
                if(result!=pid)throw new IllegalStateException("Actual child wait identity unavailable");
                int raw=MemoryAccess.getInt(value);int signal=raw&0x7f;exit=signal==0?(raw>>>8)&255:128+signal;return exit;
            }catch(IOException failure){throw new IllegalStateException("Actual child wait failed",failure);}
        }
        @Override public int waitFor()throws InterruptedException{Integer e;while((e=pollExit())==null)Thread.sleep(5);return e;}
        @Override public int exitValue(){Integer e=pollExit();if(e==null)throw new IllegalThreadStateException();return e;}
        @Override public void destroy(){throw new UnsupportedOperationException("Only the scoped cgroup stop authority may terminate the control plane");}
        @Override public boolean isAlive(){return pollExit()==null;}
    }
}
