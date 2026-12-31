package aic;

import java.io.IOException;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import jdk.incubator.foreign.*;

/** Linux supervisor-only pathname socket with kernel peer PID and bounded I/O. */
final class R8LinuxModelSocket implements AutoCloseable {
    private static final CLinker LINKER=CLinker.getInstance();
    private static final ValueLayout I=CLinker.C_INT,L=CLinker.C_LONG,P=CLinker.C_POINTER;
    private static final int NONBLOCK_CLOEXEC=0x80000|0x800,MSG_NOSIGNAL=0x4000;
    private static final int POLLIN=1,POLLOUT=4;
    private static MethodHandle fn(String name,Class<?> result,MemoryLayout layout,MemoryLayout... args){
        Class<?>[] types=Arrays.stream(args).map(x->x.equals(P)?MemoryAddress.class:x.equals(L)?long.class:int.class).toArray(Class<?>[]::new);
        return LINKER.downcallHandle(CLinker.systemLookup().lookup(name).orElseThrow(),MethodType.methodType(result,types),FunctionDescriptor.of(layout,args));
    }
    private static final MethodHandle SOCKET=fn("socket",int.class,I,I,I,I),BIND=fn("bind",int.class,I,I,P,I),
            LISTEN=fn("listen",int.class,I,I,I),ACCEPT=fn("accept4",int.class,I,I,P,P,I),
            CLOSE=fn("close",int.class,I,I),POLL=fn("poll",int.class,I,P,L,I),SHUTDOWN=fn("shutdown",int.class,I,I,I),
            GETOPT=fn("getsockopt",int.class,I,I,I,I,P,P),SEND=fn("send",long.class,L,I,P,L,I),
            RECV=fn("recv",long.class,L,I,P,L,I),ERRNO=fn("__errno_location",MemoryAddress.class,P);
    private static int intCall(MethodHandle fn,Object... args)throws IOException{
        try{return (int)fn.invokeWithArguments(args);}catch(Throwable failure){throw new IOException("Linux model socket binding unavailable",failure);}
    }
    private static long longCall(MethodHandle fn,Object... args)throws IOException{
        try{return (long)fn.invokeWithArguments(args);}catch(Throwable failure){throw new IOException("Linux model socket I/O unavailable",failure);}
    }
    private static int errno()throws IOException{
        try{return MemoryAccess.getInt(((MemoryAddress)ERRNO.invokeExact()).asSegment(4,ResourceScope.globalScope()));}
        catch(Throwable failure){throw new IOException("Linux model socket errno unavailable",failure);}
    }
    private static void ok(int n)throws IOException{if(n<0)throw new IOException("Linux model socket operation failed");}
    private final int fd;
    private volatile boolean closed;
    private R8LinuxModelSocket(int fd){this.fd=fd;}
    record Peer(long pid,long uid,long gid){}
    static R8LinuxModelSocket listen(Path path)throws IOException{
        byte[] encoded=path.toString().getBytes(StandardCharsets.UTF_8);
        if(encoded.length>107||encoded.length==0)throw new IOException("Linux model socket path extent unavailable");
        int fd=intCall(SOCKET,1,1|NONBLOCK_CLOEXEC,0);ok(fd);
        R8LinuxModelSocket socket=new R8LinuxModelSocket(fd);
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment addr=MemorySegment.allocateNative(110,2,scope).fill((byte)0);
            MemoryAccess.setShort(addr,(short)1);
            addr.asSlice(2,encoded.length).copyFrom(MemorySegment.ofArray(encoded));
            ok(intCall(BIND,fd,addr.address(),encoded.length+3));
            ok(intCall(LISTEN,fd,1));
            return socket;
        }catch(IOException|RuntimeException failure){socket.close();throw failure;}
    }
    private void waitReady(int event,long deadline)throws IOException{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment pfd=MemorySegment.allocateNative(8,4,scope);
            MemoryAccess.setIntAtOffset(pfd,0,fd);MemoryAccess.setShortAtOffset(pfd,4,(short)event);
            while(!closed){
                long remaining=deadline-System.nanoTime();
                if(remaining<=0)throw new IOException("Linux model socket deadline");
                int millis=(int)Math.min(50,Math.max(1,remaining/1_000_000));
                MemoryAccess.setShortAtOffset(pfd,6,(short)0);
                int ready=intCall(POLL,pfd.address(),1L,millis);
                if(ready>0)return;
                if(ready<0&&errno()!=4)throw new IOException("Linux model socket wait failed");
            }
            throw new IOException("Linux model socket stopped");
        }
    }
    R8LinuxModelSocket accept(long deadline)throws IOException{
        while(true){
            waitReady(POLLIN,deadline);
            int accepted=intCall(ACCEPT,fd,MemoryAddress.NULL,MemoryAddress.NULL,NONBLOCK_CLOEXEC);
            if(accepted>=0)return new R8LinuxModelSocket(accepted);
            int error=errno();if(error!=4&&error!=11)throw new IOException("Linux model socket accept failed");
        }
    }
    Peer peer()throws IOException{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment cred=MemorySegment.allocateNative(12,4,scope),length=MemorySegment.allocateNative(4,4,scope);
            MemoryAccess.setInt(length,12);ok(intCall(GETOPT,fd,1,17,cred.address(),length.address()));
            if(MemoryAccess.getInt(length)!=12)throw new IOException("Linux model peer credential extent differs");
            return new Peer(MemoryAccess.getInt(cred),Integer.toUnsignedLong(MemoryAccess.getIntAtOffset(cred,4)),Integer.toUnsignedLong(MemoryAccess.getIntAtOffset(cred,8)));
        }
    }
    void readFully(byte[] bytes,long deadline)throws IOException{
        transfer(bytes,false,deadline);
    }
    void writeFully(byte[] bytes,long deadline)throws IOException{
        transfer(bytes,true,deadline);
    }
    private void transfer(byte[] bytes,boolean output,long deadline)throws IOException{
        if(bytes.length==0)return;
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment buffer=MemorySegment.allocateNative(Math.min(bytes.length,16384),1,scope);
            for(int offset=0;offset<bytes.length;){
                int n=Math.min((int)buffer.byteSize(),bytes.length-offset);
                if(output)buffer.asSlice(0,n).copyFrom(MemorySegment.ofArray(bytes).asSlice(offset,n));
                waitReady(output?POLLOUT:POLLIN,deadline);
                long used=longCall(output?SEND:RECV,fd,buffer.address(),(long)n,output?MSG_NOSIGNAL:0);
                if(used<0){int err=errno();if(err==4||err==11)continue;throw new IOException("Linux model local I/O failed");}
                if(used==0)throw new IOException("Linux model local channel closed");
                if(!output)MemorySegment.ofArray(bytes).asSlice(offset,used).copyFrom(buffer.asSlice(0,used));
                offset+=Math.toIntExact(used);
            }
        }
    }
    synchronized void shutdown(){if(closed)return;try{intCall(SHUTDOWN,fd,2);}catch(IOException failure){/* close below supplies final observation */}}
    @Override public synchronized void close()throws IOException{if(!closed){closed=true;ok(intCall(CLOSE,fd));}}
}
