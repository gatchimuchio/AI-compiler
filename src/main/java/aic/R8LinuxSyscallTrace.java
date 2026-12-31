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
    private static final int PTRACE_SEIZE=0x4206,PTRACE_SYSCALL=24,PTRACE_GET_SYSCALL_INFO=0x420e,PTRACE_PEEKDATA=2,PTRACE_POKEDATA=5,PTRACE_GETREGSET=0x4204;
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
    static java.util.Map<String,Object> terminal(int status)throws IOException{
        int signal=status&0x7f;if(signal==0)return Json.obj("kind","NORMAL_EXIT","source","Linux waitpid trace","native_status",Integer.toString((status>>>8)&255),"raw_wait_status",Integer.toString(status));
        if(signal!=0x7f)return Json.obj("kind","SIGNAL","source","Linux waitpid trace","native_status",Integer.toString(signal),"raw_wait_status",Integer.toString(status),"core_dumped",(status&128)!=0);
        throw new IOException("Actual Linux trace terminal wait status unavailable");
    }
    static java.util.Map<String,Object> registers(int tid)throws IOException{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            boolean x64=auditArchitecture()==0xc000003e;int expected=x64?216:272;
            MemorySegment bytes=MemorySegment.allocateNative(expected,8,scope),iov=MemorySegment.allocateNative(16,8,scope);
            MemoryAccess.setAddressAtOffset(iov,0,bytes.address());MemoryAccess.setLongAtOffset(iov,8,expected);
            if(trace(PTRACE_GETREGSET,tid,1,iov.address())!=0||MemoryAccess.getLongAtOffset(iov,8)!=expected)throw new IOException("Actual Linux closed register set differs");
            byte[] raw=bytes.toByteArray();ByteBuffer b=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);java.util.Map<String,Object> result=new java.util.LinkedHashMap<>();
            if(x64){String[] names={"r15","r14","r13","r12","rbp","rbx","r11","r10","r9","r8","rax","rcx","rdx","rsi","rdi","orig_rax","rip","cs","rflags","rsp","ss","fs_base","gs_base","ds","es","fs","gs"};for(String name:names)result.put(name,Long.toUnsignedString(b.getLong()));}
            else{for(int i=0;i<31;i++)result.put("x"+i,Long.toUnsignedString(b.getLong()));result.put("sp",Long.toUnsignedString(b.getLong()));result.put("pc",Long.toUnsignedString(b.getLong()));result.put("pstate",Long.toUnsignedString(b.getLong()));}
            return Json.obj("audit_arch",Integer.toUnsignedString(auditArchitecture()),"actual_register_bytes",java.util.HexFormat.of().formatHex(raw),"registers",result);
        }
    }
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
    static void write(int tid,long address,byte[] bytes)throws IOException{
        if(address<=0||bytes==null||bytes.length==0||bytes.length>65536||address>Long.MAX_VALUE-bytes.length)throw new IOException("Actual trace memory write outside finite extent");
        for(int index=0;index<bytes.length;){long at=address+index,aligned=at&~7L;byte[] word=ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(trace(PTRACE_PEEKDATA,tid,aligned,NULL)).array();int offset=(int)(at-aligned),count=Math.min(8-offset,bytes.length-index);System.arraycopy(bytes,index,word,offset,count);if(trace(PTRACE_POKEDATA,tid,aligned,MemoryAddress.ofLong(ByteBuffer.wrap(word).order(ByteOrder.LITTLE_ENDIAN).getLong()))!=0)throw new IOException("Actual protected target memory write unavailable");index+=count;}
        if(!Arrays.equals(bytes,read(tid,address,bytes.length)))throw new IOException("Actual protected target memory readback differs");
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
