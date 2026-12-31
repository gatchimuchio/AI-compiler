package aic;

import java.io.IOException;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import jdk.incubator.foreign.*;

/** Linux LP64 ptrace binding: an exec event precedes the first image instruction,
 * and syscall entry and exit observations come from the kernel, not argv or file length. */
final class R8LinuxSyscallTrace {
    private static final CLinker LINKER=CLinker.getInstance();
    private static final MemoryAddress NULL=MemoryAddress.NULL;
    private static final int PTRACE_SEIZE=0x4206,PTRACE_SYSCALL=24,PTRACE_GET_SYSCALL_INFO=0x420e,PTRACE_PEEKDATA=2;
    private static final int PTRACE_O_TRACESYSGOOD=1,PTRACE_O_TRACEEXEC=16,PTRACE_O_EXITKILL=0x100000;
    static final int EXEC_EVENT=4,SYSCALL_STOP=0x85;
    private static final int WALL=0x40000000,WNOHANG=1;
    private static final MethodHandle TRACE=LINKER.downcallHandle(CLinker.systemLookup().lookup("ptrace").orElseThrow(),
            MethodType.methodType(long.class,int.class,int.class,MemoryAddress.class,MemoryAddress.class),
            FunctionDescriptor.of(CLinker.C_LONG,CLinker.C_INT,CLinker.asVarArg(CLinker.C_INT),CLinker.asVarArg(CLinker.C_POINTER),CLinker.asVarArg(CLinker.C_POINTER)));
    private static final MethodHandle WAIT=LINKER.downcallHandle(CLinker.systemLookup().lookup("waitpid").orElseThrow(),
            MethodType.methodType(int.class,int.class,MemoryAddress.class,int.class),
            FunctionDescriptor.of(CLinker.C_INT,CLinker.C_INT,CLinker.C_POINTER,CLinker.C_INT));
    private static final MethodHandle ERRNO=LINKER.downcallHandle(CLinker.systemLookup().lookup("__errno_location").orElseThrow(),
            MethodType.methodType(MemoryAddress.class),FunctionDescriptor.of(CLinker.C_POINTER));
    private R8LinuxSyscallTrace(){}
    static void available(){if(Runtime.version().feature()!=17||!"Linux".equals(System.getProperty("os.name"))||LINKER==null)throw new IllegalStateException("Actual LP64 Linux syscall observation unavailable");}
    static int auditArchitecture(){return switch(System.getProperty("os.arch")){case "amd64","x86_64"->0xc000003e;case "aarch64","arm64"->0xc00000b7;default->throw new IllegalStateException("Actual Linux syscall ABI unavailable");};}
    private static long trace(int request,int pid,long address,MemoryAddress data)throws IOException{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemoryAddress pointer=(MemoryAddress)ERRNO.invokeExact();MemorySegment errno=pointer.asSegment(4,scope);MemoryAccess.setInt(errno,0);
            long result=(long)TRACE.invokeExact(request,pid,MemoryAddress.ofLong(address),data);int error=MemoryAccess.getInt(errno);
            if(result==-1&&error!=0)throw new IOException("Linux ptrace request "+request+" failed with errno "+error);
            return result;
        }catch(Throwable failure){if(failure instanceof IOException io)throw io;throw new IOException("Actual Linux ptrace binding unavailable",failure);}
    }
    static void seize(int tid)throws IOException{
        if(trace(PTRACE_SEIZE,tid,0,MemoryAddress.ofLong(PTRACE_O_TRACESYSGOOD|PTRACE_O_TRACEEXEC|PTRACE_O_EXITKILL))!=0)throw new IOException("Actual kernel trace admission unavailable");
    }
    static void next(int tid,int signal)throws IOException{
        if(trace(PTRACE_SYSCALL,tid,0,MemoryAddress.ofLong(signal))!=0)throw new IOException("Actual syscall gate release unavailable");
    }
    /** A multithreaded trusted launcher may acquire its group leader PID at exec.
     * Poll only the two independently observed identities, never arbitrary child processes. */
    static Integer poll(int tid)throws IOException{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemoryAddress e=(MemoryAddress)ERRNO.invokeExact();MemorySegment errno=e.asSegment(4,scope);MemoryAccess.setInt(errno,0);
            MemorySegment status=MemorySegment.allocateNative(4,4,scope);int observed=(int)WAIT.invokeExact(tid,status.address(),WALL|WNOHANG);int error=MemoryAccess.getInt(errno);
            if(observed==0||observed==-1&&(error==10||error==4))return null;
            if(observed!=tid)throw new IOException("Actual trace wait identity differs: "+error);
            return MemoryAccess.getInt(status);
        }catch(Throwable failure){if(failure instanceof IOException io)throw io;throw new IOException("Actual Linux waitpid trace event unavailable",failure);}
    }
    static boolean stopped(int status){return (status&0xff)==0x7f;}
    static int signal(int status){return (status>>>8)&0xff;}
    static int event(int status){return status>>>16;}
    record Syscall(int phase,long number,long[] arguments,long result,boolean error){
        Syscall{arguments=arguments.clone();}
        @Override public long[] arguments(){return arguments.clone();}
    }
    static Syscall syscall(int tid)throws IOException{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment info=MemorySegment.allocateNative(88,8,scope).fill((byte)0);
            long extent=trace(PTRACE_GET_SYSCALL_INFO,tid,info.byteSize(),info.address());
            if(extent<24||MemoryAccess.getIntAtOffset(info,4)!=auditArchitecture())throw new IOException("Actual kernel syscall ABI or extent differs");
            int op=MemoryAccess.getByteAtOffset(info,0)&255;
            if(op==1&&extent>=80){long[] args=new long[6];for(int i=0;i<6;i++)args[i]=MemoryAccess.getLongAtOffset(info,32+8L*i);return new Syscall(op,MemoryAccess.getLongAtOffset(info,24),args,0,false);}
            if(op==2&&extent>=33)return new Syscall(op,-1,new long[0],MemoryAccess.getLongAtOffset(info,24),MemoryAccess.getByteAtOffset(info,32)!=0);
            throw new IOException("Actual kernel syscall entry/exit source unavailable: "+op);
        }
    }
    static byte[] read(int tid,long address,int length)throws IOException{
        if(address<=0||length<0||length>65536||address>Long.MAX_VALUE-length)throw new IOException("Actual trace memory read outside finite extent");
        byte[] bytes=new byte[length];
        for(int index=0;index<length;){long at=address+index,aligned=at&~7L;byte[] word=ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(trace(PTRACE_PEEKDATA,tid,aligned,NULL)).array();int offset=(int)(at-aligned),count=Math.min(8-offset,length-index);System.arraycopy(word,offset,bytes,index,count);index+=count;}
        return bytes;
    }
    static String string(int tid,long address,int maximum)throws IOException{
        if(address<=0||maximum<=0||maximum>4096)throw new IOException("Actual trace pathname extent differs");
        byte[] result=new byte[maximum];int count=0;
        while(count<maximum){long at=Math.addExact(address,count),aligned=at&~7L;byte[] word=ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(trace(PTRACE_PEEKDATA,tid,aligned,NULL)).array();int offset=(int)(at-aligned);
            while(offset<word.length&&count<maximum){int b=word[offset++]&255;if(b==0)return new String(Arrays.copyOf(result,count),java.nio.charset.StandardCharsets.UTF_8);result[count++]=(byte)b;}
        }
        throw new IOException("Actual trace pathname was not terminated in its bound");
    }
}
