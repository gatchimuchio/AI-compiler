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
    private static final int PTRACE_SEIZE=0x4206,PTRACE_INTERRUPT=0x4207,PTRACE_SYSCALL=24,PTRACE_CONT=7,PTRACE_GET_SYSCALL_INFO=0x420e,PTRACE_PEEKDATA=2,PTRACE_POKEDATA=5,PTRACE_GETREGSET=0x4204,PTRACE_SETREGSET=0x4205;
    private static final int PTRACE_O_TRACESYSGOOD=1,PTRACE_O_TRACEEXEC=16,PTRACE_O_EXITKILL=0x100000;
    static final int EXEC_EVENT=4,INTERRUPT_EVENT=128,SYSCALL_STOP=0x85;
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
    static void interrupt(int tid)throws IOException{
        if(trace(PTRACE_INTERRUPT,tid,0,NULL)!=0)throw new IOException("Actual protected native observation stop unavailable");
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
    private static byte[] rawRegisters(int tid)throws IOException{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            boolean x64=auditArchitecture()==0xc000003e;int expected=x64?216:272;
            MemorySegment bytes=MemorySegment.allocateNative(expected,8,scope),iov=MemorySegment.allocateNative(16,8,scope);
            MemoryAccess.setAddressAtOffset(iov,0,bytes.address());MemoryAccess.setLongAtOffset(iov,8,expected);
            if(trace(PTRACE_GETREGSET,tid,1,iov.address())!=0||MemoryAccess.getLongAtOffset(iov,8)!=expected)throw new IOException("Actual Linux closed register set differs");
            return bytes.toByteArray();
        }
    }
    static java.util.Map<String,Object> registers(int tid)throws IOException{
            boolean x64=auditArchitecture()==0xc000003e;byte[] raw=rawRegisters(tid);ByteBuffer b=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);java.util.Map<String,Object> result=new java.util.LinkedHashMap<>();
            if(x64){String[] names={"r15","r14","r13","r12","rbp","rbx","r11","r10","r9","r8","rax","rcx","rdx","rsi","rdi","orig_rax","rip","cs","rflags","rsp","ss","fs_base","gs_base","ds","es","fs","gs"};for(String name:names)result.put(name,Long.toUnsignedString(b.getLong()));}
            else{for(int i=0;i<31;i++)result.put("x"+i,Long.toUnsignedString(b.getLong()));result.put("sp",Long.toUnsignedString(b.getLong()));result.put("pc",Long.toUnsignedString(b.getLong()));result.put("pstate",Long.toUnsignedString(b.getLong()));}
            return Json.obj("audit_arch",Integer.toUnsignedString(auditArchitecture()),"actual_register_bytes",java.util.HexFormat.of().formatHex(raw),"registers",result);
    }
    record CallRegisters(long pc,long sp,java.util.Map<String,java.math.BigInteger> registers,
                         java.util.Map<String,java.math.BigInteger> fpControl,byte[] gpBytes,byte[] fpBytes){
        CallRegisters{registers=java.util.Map.copyOf(registers);fpControl=java.util.Map.copyOf(fpControl);gpBytes=gpBytes.clone();fpBytes=fpBytes.clone();}
        @Override public byte[] gpBytes(){return gpBytes.clone();}
        @Override public byte[] fpBytes(){return fpBytes.clone();}
    }
    /** LP64 NT_PRSTATUS/NT_PRFPREG kernel readback. The 128-bit SIMD lanes are retained intact. */
    static CallRegisters callRegisters(int tid)throws IOException{
        boolean x64=auditArchitecture()==0xc000003e;byte[] gp=rawRegisters(tid),fp=readRegset(tid,2,x64?512:528);
        return decodeCallRegisters(x64,gp,fp);
    }
    static CallRegisters decodeCallRegisters(boolean x64,byte[] gp,byte[] fp)throws IOException{
        if(gp.length!=(x64?216:272))throw new IOException("Actual native call general register extent differs");
        ByteBuffer general=words(gp),floating=words(fp);var registers=new java.util.LinkedHashMap<String,java.math.BigInteger>();var control=new java.util.LinkedHashMap<String,java.math.BigInteger>();
        if(x64){
            if(fp.length!=512)throw new IOException("Actual x64 NT_PRFPREG extent differs");
            String[] names={"r15","r14","r13","r12","rbp","rbx","r11","r10","r9","r8","rax","rcx","rdx","rsi","rdi","orig_rax","rip","cs","rflags","rsp","ss","fs_base","gs_base","ds","es","fs","gs"};
            for(String name:names)registers.put(name,unsignedWord(general.getLong()));
            for(int i=0;i<16;i++)registers.put("xmm"+i,littleUnsigned(fp,160+16*i,16));
            control.put("fcw",java.math.BigInteger.valueOf(Short.toUnsignedInt(floating.getShort(0))));
            control.put("mxcsr",java.math.BigInteger.valueOf(Integer.toUnsignedLong(floating.getInt(24))));
        }else{
            if(fp.length<520||fp.length>528)throw new IOException("Actual AArch64 NT_PRFPREG extent differs");
            for(int i=0;i<31;i++)registers.put("x"+i,unsignedWord(general.getLong()));
            for(String name:new String[]{"sp","pc","pstate"})registers.put(name,unsignedWord(general.getLong()));
            for(int i=0;i<32;i++)registers.put("v"+i,littleUnsigned(fp,16*i,16));
            control.put("fpsr",java.math.BigInteger.valueOf(Integer.toUnsignedLong(floating.getInt(512))));
            control.put("fpcr",java.math.BigInteger.valueOf(Integer.toUnsignedLong(floating.getInt(516))));
        }
        long pc=registers.get(x64?"rip":"pc").longValueExact(),sp=registers.get(x64?"rsp":"sp").longValueExact();
        if(pc<=0||sp<=0)throw new IOException("Actual native call program or stack address unavailable");
        return new CallRegisters(pc,sp,registers,control,gp,fp);
    }
    /** Execute the adopted user CPUID probe only at a held native entry stop, then restore the exact target state. */
    static int[] observeCpuid(int tid,int leaf,int subleaf,long deadline)throws IOException{
        if(auditArchitecture()!=0xc000003e)throw new IOException("Actual x86 CPUID target unavailable");
        byte[] prior=rawRegisters(tid),changed=prior.clone();long at=words(prior).getLong(pcOffset());byte[] original=read(tid,at,3);byte[] probe={(byte)0x0f,(byte)0xa2,(byte)0xcc};
        words(changed).putLong(10*8,Integer.toUnsignedLong(leaf)).putLong(11*8,Integer.toUnsignedLong(subleaf));
        setRegisters(tid,changed);write(tid,at,probe);resumeTrap(tid,Math.addExact(at,3),deadline);byte[] result=rawRegisters(tid);
        write(tid,at,original);setRegisters(tid,prior);if(!Arrays.equals(original,read(tid,at,3)))throw new IOException("Actual CPUID probe original code restoration differs");
        ByteBuffer values=words(result);return new int[]{(int)values.getLong(10*8),(int)values.getLong(5*8),(int)values.getLong(11*8),(int)values.getLong(12*8)};
    }
    static void observeOsXmm(int tid,long deadline)throws IOException{
        if(auditArchitecture()!=0xc000003e)throw new IOException("Actual x86 SIMD target unavailable");
        byte[] prior=rawRegisters(tid),fp=readRegset(tid,0x202,65536);long at=words(prior).getLong(pcOffset());byte[] original=read(tid,at,5),probe={(byte)0x66,(byte)0x0f,(byte)0xef,(byte)0xc0,(byte)0xcc};
        write(tid,at,probe);resumeTrap(tid,Math.addExact(at,5),deadline);byte[] observed=readRegset(tid,2,512);if(observed.length!=512||littleUnsigned(observed,160,16).signum()!=0)throw new IOException("Actual OS-enabled SSE2 register observation unavailable");
        write(tid,at,original);restoreRegset(tid,0x202,fp);setRegisters(tid,prior);if(!Arrays.equals(original,read(tid,at,5)))throw new IOException("Actual SSE2 probe original code restoration differs");
    }
    private static java.math.BigInteger unsignedWord(long value){return new java.math.BigInteger(Long.toUnsignedString(value));}
    private static java.math.BigInteger littleUnsigned(byte[] bytes,int offset,int length){byte[] big=new byte[length];for(int i=0;i<length;i++)big[length-1-i]=bytes[offset+i];return new java.math.BigInteger(1,big);}
    private static void setRegisters(int tid,byte[] exact)throws IOException{
        int extent=auditArchitecture()==0xc000003e?216:272;if(exact.length!=extent)throw new IOException("Actual target register restore extent differs");
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment bytes=MemorySegment.allocateNative(extent,8,scope),iov=MemorySegment.allocateNative(16,8,scope);
            bytes.copyFrom(MemorySegment.ofArray(exact));MemoryAccess.setAddressAtOffset(iov,0,bytes.address());MemoryAccess.setLongAtOffset(iov,8,extent);
            if(trace(PTRACE_SETREGSET,tid,1,iov.address())!=0||!Arrays.equals(exact,rawRegisters(tid)))throw new IOException("Actual target register restore readback differs");
        }
    }
    private static ByteBuffer words(byte[] bytes){return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);}
    private static int pcOffset(){return auditArchitecture()==0xc000003e?16*8:32*8;}
    static long programCounter(int tid)throws IOException{return words(rawRegisters(tid)).getLong(pcOffset());}
    record Breakpoint(long address,byte[] original){Breakpoint{original=original.clone();}@Override public byte[] original(){return original.clone();}}
    static Breakpoint installBreakpoint(int tid,long address)throws IOException{
        boolean x64=auditArchitecture()==0xc000003e;
        if(address<=0||!x64&&address%4!=0)throw new IOException("Actual Linux loader barrier alignment differs");
        byte[] trap=x64?new byte[]{(byte)0xcc}:words(new byte[4]).putInt(0xd4200000).array();
        byte[] original=read(tid,address,trap.length);
        if(Arrays.equals(original,trap))throw new IOException("Actual loader barrier is already trapped");
        write(tid,address,trap);
        if(!Arrays.equals(trap,read(tid,address,trap.length)))throw new IOException("Actual loader barrier trap readback differs");
        return new Breakpoint(address,original);
    }
    static long breakpointAddress(int tid)throws IOException{return Math.subtractExact(programCounter(tid),auditArchitecture()==0xc000003e?1:0);}
    static int breakpointSignalCode(int tid)throws IOException{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment info=MemorySegment.allocateNative(128,8,scope);
            if(trace(0x4202,tid,0,info.address())!=0||MemoryAccess.getIntAtOffset(info,0)!=5)throw new IOException("Actual breakpoint signal information unavailable");
            int code=MemoryAccess.getIntAtOffset(info,8);if(code!=1&&code!=128)throw new IOException("Actual native call stop is not a kernel breakpoint");return code;
        }
    }
    /** An independently trapped private call, with its actual ABI arguments and return site. */
    record CallbackCall(long address,long continuation,long stack,long context,long plan,long arguments,long result,byte[] registers){
        CallbackCall{registers=registers.clone();}
        @Override public byte[] registers(){return registers.clone();}
    }
    static CallbackCall readCallback(int tid,long address)throws IOException{
        boolean x64=auditArchitecture()==0xc000003e;
        if(breakpointAddress(tid)!=address)throw new IOException("Actual service callback stop differs from registered entry");
        byte[] regs=rawRegisters(tid);ByteBuffer values=words(regs);
        long sp=values.getLong((x64?19:31)*8),continuation;
        if(sp<=0||sp%16!=(x64?8:0))throw new IOException("Actual private service callback stack alignment differs");
        if(x64){
            continuation=words(read(tid,sp,8)).getLong();if(continuation<=5)throw new IOException("Actual private service return address unavailable");
            byte[] call=read(tid,continuation-5,5);
            if((call[0]&255)!=0xe8||Math.addExact(continuation,words(call).getInt(1))!=address)throw new IOException("Actual private service callback lacks matching direct CALL");
        }else{
            continuation=values.getLong(30*8);if(continuation<=4||continuation%4!=0)throw new IOException("Actual private service link register unavailable");
            int instruction=words(read(tid,continuation-4,4)).getInt();long displacement=(long)(instruction<<6>>6)*4;
            if((instruction&0xfc000000)!=0x94000000||Math.addExact(continuation-4,displacement)!=address)throw new IOException("Actual private service callback lacks matching direct BL");
        }
        long context=values.getLong((x64?14:0)*8),plan=values.getLong((x64?13:1)*8),args=values.getLong((x64?12:2)*8),result=values.getLong((x64?11:3)*8);
        if(context<=0||plan<=0||args<=0||result<=0||((context|plan|args|result)&7)!=0)throw new IOException("Actual private callback pointers are absent or misaligned");
        return new CallbackCall(address,continuation,sp,context,plan,args,result,regs);
    }
    /** Return from the observed call only; preserve every other actual machine register. */
    static void returnCallback(int tid,CallbackCall call,int status)throws IOException{
        if(status<0||status>2||!Arrays.equals(rawRegisters(tid),call.registers()))throw new IOException("Actual private service callback return custody differs");
        boolean x64=auditArchitecture()==0xc000003e;byte[] changed=call.registers();ByteBuffer values=words(changed);
        if(x64){if(words(read(tid,call.stack(),8)).getLong()!=call.continuation())throw new IOException("Actual private service stack return address changed");values.putLong(10*8,status).putLong(19*8,Math.addExact(call.stack(),8));}
        else values.putLong(0,status);
        values.putLong(pcOffset(),call.continuation());setRegisters(tid,changed);
    }
    static void restoreBreakpoint(int tid,Breakpoint barrier,boolean hit)throws IOException{
        write(tid,barrier.address(),barrier.original());
        if(!Arrays.equals(barrier.original(),read(tid,barrier.address(),barrier.original().length)))throw new IOException("Actual loader barrier instruction restoration differs");
        if(hit){byte[] regs=rawRegisters(tid);words(regs).putLong(pcOffset(),barrier.address());setRegisters(tid,regs);}
    }
    record LoaderCall(long address,long trapPc,byte[] instructions,byte[] registers,int fpKind,byte[] fpRegisters){ }
    private static byte[] readRegset(int tid,int kind,int maximum)throws IOException{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment area=MemorySegment.allocateNative(maximum,64,scope),iov=MemorySegment.allocateNative(16,8,scope);
            MemoryAccess.setAddressAtOffset(iov,0,area.address());MemoryAccess.setLongAtOffset(iov,8,maximum);
            if(trace(PTRACE_GETREGSET,tid,kind,iov.address())!=0)throw new IOException("Actual loader floating-point register read unavailable");
            long bytes=MemoryAccess.getLongAtOffset(iov,8);if(bytes<=0||bytes>maximum)throw new IOException("Actual loader register set extent differs");return area.asSlice(0,bytes).toByteArray();
        }
    }
    private static void restoreRegset(int tid,int kind,byte[] exact)throws IOException{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment area=MemorySegment.allocateNative(exact.length,64,scope),iov=MemorySegment.allocateNative(16,8,scope);
            area.copyFrom(MemorySegment.ofArray(exact));MemoryAccess.setAddressAtOffset(iov,0,area.address());MemoryAccess.setLongAtOffset(iov,8,exact.length);
            if(trace(PTRACE_SETREGSET,tid,kind,iov.address())!=0||!Arrays.equals(exact,readRegset(tid,kind,exact.length)))throw new IOException("Actual loader floating-point register restoration differs");
        }
    }
    /** Invoke only an independently selected loader query while the native image is held.
     * The caller drives the same syscall trace during the call and restores all modified state. */
    static LoaderCall startLoaderQuery(int tid,long function,long handle,long request,long resultAddress,long stackTop)throws IOException{
        boolean x64=auditArchitecture()==0xc000003e;
        if(function<=0||handle<=0||request<=0||resultAddress<=0||stackTop<=0||stackTop%16!=0)throw new IOException("Actual loader query call geometry differs");
        byte[] original=rawRegisters(tid),changed=original.clone();long at=words(original).getLong(pcOffset());int fpKind=x64?0x202:2;
        byte[] fp=readRegset(tid,fpKind,65536),stub=x64?new byte[]{(byte)0xff,(byte)0xd0,(byte)0xcc}:words(new byte[8]).putInt(0xd63f0200).putInt(0xd4200000).array();
        byte[] instructions=read(tid,at,stub.length);ByteBuffer r=words(changed);
        if(x64){r.putLong(10*8,function).putLong(14*8,handle).putLong(13*8,request).putLong(12*8,resultAddress).putLong(19*8,stackTop);}
        else{r.putLong(0,handle).putLong(8,request).putLong(16,resultAddress).putLong(16*8,function).putLong(31*8,stackTop);}
        write(tid,at,stub);setRegisters(tid,changed);
        return new LoaderCall(at,Math.addExact(at,x64?3:4),instructions,original,fpKind,fp);
    }
    static int finishLoaderQuery(int tid,LoaderCall actual)throws IOException{
        if(programCounter(tid)!=actual.trapPc())throw new IOException("Actual loader query terminal address differs");
        int result=(int)words(rawRegisters(tid)).getLong(auditArchitecture()==0xc000003e?10*8:0);
        write(tid,actual.address(),actual.instructions());restoreRegset(tid,actual.fpKind(),actual.fpRegisters());setRegisters(tid,actual.registers());
        if(!Arrays.equals(actual.instructions(),read(tid,actual.address(),actual.instructions().length)))throw new IOException("Actual loader query instruction restoration differs");
        return result;
    }
    private static void resumeTrap(int tid,long expectedPc,long deadline)throws IOException{
        if(trace(PTRACE_CONT,tid,0,NULL)!=0)throw new IOException("Actual protected bootstrap trap release unavailable");
        for(;;){Integer status=poll(tid);if(status!=null){if(!stopped(status)||signal(status)!=5||event(status)!=0||programCounter(tid)!=expectedPc)throw new IOException("Unexpected kernel observation during protected bootstrap trap");return;}
            if(System.nanoTime()-deadline>=0)throw new IOException("Actual protected bootstrap trap deadline expired");
            try{Thread.sleep(1);}catch(InterruptedException e){Thread.currentThread().interrupt();throw new IOException("Actual protected bootstrap trap interrupted",e);}}
    }
    /** At PTRACE_EVENT_EXEC only the controller-owned first trap executes. This
     * establishes the actual post-exec user register boundary, without executing
     * any loader or image instruction. The exact private code bytes are restored. */
    static void normalizeExecStop(int tid,long deadline)throws IOException{
        boolean x64=auditArchitecture()==0xc000003e;long at=programCounter(tid);
        byte[] trap=x64?new byte[]{(byte)0xcc}:words(new byte[4]).putInt(0xd4200000).array();byte[] original=read(tid,at,trap.length);
        write(tid,at,trap);resumeTrap(tid,x64?Math.addExact(at,1):at,deadline);byte[] stopped=rawRegisters(tid);write(tid,at,original);words(stopped).putLong(pcOffset(),at);setRegisters(tid,stopped);
    }
    /** Fixed shared mapping and descriptor retirement are the only injected kernel
     * operations exposed to the startup controller. The RX VMA remains RX; only
     * the tracer's private temporary instruction bytes are written and restored. */
    static long mapSharedLedger(int tid,long address,long bytes,int descriptor,long deadline)throws IOException{
        if(address<=0||bytes<=0||address>Long.MAX_VALUE-bytes||descriptor<3)throw new IOException("Actual fixed native ledger geometry differs");
        boolean x64=auditArchitecture()==0xc000003e;
        return bootstrapCall(tid,x64?9:222,new long[]{address,bytes,3,0x100001,descriptor,0},deadline); // MAP_FIXED_NOREPLACE|MAP_SHARED
    }
    static long closeLedgerDescriptor(int tid,int descriptor,long deadline)throws IOException{if(descriptor<3)throw new IOException("Actual native backing descriptor differs");return bootstrapCall(tid,auditArchitecture()==0xc000003e?3:57,new long[]{descriptor,0,0,0,0,0},deadline);}
    static long protectReadOnly(int tid,long address,long bytes,long deadline)throws IOException{if(address<=0||bytes<=0||address>Long.MAX_VALUE-bytes)throw new IOException("Actual startup input protection extent differs");return bootstrapCall(tid,auditArchitecture()==0xc000003e?10:226,new long[]{address,bytes,1,0,0,0},deadline);}
    private static long bootstrapCall(int tid,int syscall,long[] args,long deadline)throws IOException{
        boolean x64=auditArchitecture()==0xc000003e;byte[] originalRegisters=rawRegisters(tid),requested=originalRegisters.clone();long at=words(originalRegisters).getLong(pcOffset());
        byte[] stub;ByteBuffer regs=words(requested);
        if(x64){stub=words(new byte[8]).put((byte)0xb8).putInt(syscall).put((byte)0x0f).put((byte)0x05).put((byte)0xcc).array();int[] offsets={14*8,13*8,12*8,7*8,9*8,8*8};for(int i=0;i<6;i++)regs.putLong(offsets[i],args[i]);}
        else{stub=words(new byte[12]).putInt(0xd2800008|(syscall<<5)).putInt(0xd4000001).putInt(0xd4200000).array();for(int i=0;i<6;i++)regs.putLong(i*8,args[i]);}
        byte[] original=read(tid,at,stub.length);setRegisters(tid,requested);write(tid,at,stub);resumeTrap(tid,Math.addExact(at,x64?8:8),deadline);
        byte[] stopped=rawRegisters(tid);long result=words(stopped).getLong(x64?10*8:0);write(tid,at,original);setRegisters(tid,originalRegisters);return result;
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
