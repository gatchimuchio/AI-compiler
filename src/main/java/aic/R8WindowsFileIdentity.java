package aic;

import java.io.IOException;
import java.io.InputStream;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import jdk.incubator.foreign.CLinker;
import jdk.incubator.foreign.FunctionDescriptor;
import jdk.incubator.foreign.MemoryAccess;
import jdk.incubator.foreign.MemoryAddress;
import jdk.incubator.foreign.MemorySegment;
import jdk.incubator.foreign.ResourceScope;
import jdk.incubator.foreign.SymbolLookup;

/** Win32 file IDs and non-reparse protected read handles. */
final class R8WindowsFileIdentity {
    private static final int FILE_ATTRIBUTE_TAG_INFO = 9, FILE_ID_INFO = 18;
    private static final int DIRECTORY = 0x10, REPARSE_POINT = 0x400;
    private static final int OPEN_EXISTING = 3, NO_REPARSE_BACKUP_SEMANTICS = 0x02200000;
    private static final int FILE_READ_ATTRIBUTES = 0x80, GENERIC_READ = 0x80000000;
    private static final MemoryAddress NULL = MemoryAddress.NULL;
    private final Path kernel;
    private final String kernelHash;
    private final MethodHandle processId, createFile, information, closeHandle, readFile, lastError, finalPath;

    R8WindowsFileIdentity(Path kernel, String expectedHash) {
        this.kernel = kernel;
        this.kernelHash = expectedHash;
        verifyKernel(kernel,expectedHash);
        String arch=System.getProperty("os.arch","").toLowerCase(Locale.ROOT);
        if (!Set.of("amd64","x86_64","aarch64","arm64").contains(arch)) {
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Qualified Windows x64/ARM64 JDK17 linker required for file identity");
        }
        try {
            System.load(kernel.toString());
            CLinker linker=CLinker.getInstance();
            if(CLinker.C_INT.byteSize()!=4||CLinker.C_LONG.byteSize()!=4||CLinker.C_POINTER.byteSize()!=8||CLinker.C_DOUBLE.byteSize()!=8)
                throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Actual Windows LLP64 ABI geometry differs");
            processId=linker.downcallHandle(symbol("GetCurrentProcessId"),MethodType.methodType(int.class),FunctionDescriptor.of(CLinker.C_INT));
            createFile=linker.downcallHandle(symbol("CreateFileW"),
                    MethodType.methodType(MemoryAddress.class,MemoryAddress.class,int.class,int.class,MemoryAddress.class,int.class,int.class,MemoryAddress.class),
                    FunctionDescriptor.of(CLinker.C_POINTER,CLinker.C_POINTER,CLinker.C_INT,CLinker.C_INT,CLinker.C_POINTER,CLinker.C_INT,CLinker.C_INT,CLinker.C_POINTER));
            information=linker.downcallHandle(symbol("GetFileInformationByHandleEx"),
                    MethodType.methodType(int.class,MemoryAddress.class,int.class,MemoryAddress.class,int.class),
                    FunctionDescriptor.of(CLinker.C_INT,CLinker.C_POINTER,CLinker.C_INT,CLinker.C_POINTER,CLinker.C_INT));
            closeHandle=linker.downcallHandle(symbol("CloseHandle"),MethodType.methodType(int.class,MemoryAddress.class),
                    FunctionDescriptor.of(CLinker.C_INT,CLinker.C_POINTER));
            readFile=linker.downcallHandle(symbol("ReadFile"),
                    MethodType.methodType(int.class,MemoryAddress.class,MemoryAddress.class,int.class,MemoryAddress.class,MemoryAddress.class),
                    FunctionDescriptor.of(CLinker.C_INT,CLinker.C_POINTER,CLinker.C_POINTER,CLinker.C_INT,CLinker.C_POINTER,CLinker.C_POINTER));
            lastError=linker.downcallHandle(symbol("GetLastError"),MethodType.methodType(int.class),FunctionDescriptor.of(CLinker.C_INT));
            finalPath=linker.downcallHandle(symbol("GetFinalPathNameByHandleW"),
                    MethodType.methodType(int.class,MemoryAddress.class,MemoryAddress.class,int.class,int.class),
                    FunctionDescriptor.of(CLinker.C_INT,CLinker.C_POINTER,CLinker.C_POINTER,CLinker.C_INT,CLinker.C_INT));
        } catch (LinkageError | RuntimeException failure) {
            if (failure instanceof AicException known) throw known;
            AicException unavailable=new AicException("E_ENFORCEMENT_UNAVAILABLE", "Pinned Win32 filesystem identity bindings unavailable");
            unavailable.addSuppressed(failure);
            throw unavailable;
        }
        try {
            long actual=Integer.toUnsignedLong((int)processId.invokeExact());
            if(actual!=ProcessHandle.current().pid())throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Actual Windows system ABI process identity differs");
        } catch(AicException failure){throw failure;}
        catch(Throwable failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Actual Windows system ABI call unavailable: "+failure.getClass().getSimpleName());}
        verifyKernel(kernel,expectedHash);
    }

    private static MemoryAddress symbol(String name) {
        return SymbolLookup.loaderLookup().lookup(name).orElseThrow(() ->
                new AicException("E_ENFORCEMENT_UNAVAILABLE", "Pinned Win32 symbol unavailable: "+name));
    }

    private static void verifyKernel(Path path,String hash) {
        if (path == null || !path.isAbsolute() || !path.normalize().equals(path)
                || !path.getFileName().toString().equalsIgnoreCase("kernel32.dll")
                || hash == null || !hash.matches("[0-9a-f]{64}")) {
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Pinned absolute kernel32 path and SHA-256 required");
        }
        var attributes=Archive.fileAttributes(path);
        if (attributes.size()>32L*1024*1024) throw new AicException("E_LIMIT", "System library exceeds identity bound");
        try (InputStream stream=Files.newInputStream(path,java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes=stream.readNBytes(32*1024*1024+1);
            if (bytes.length>32*1024*1024 || !Archive.sha256(bytes).equals(hash)) {
                throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "System DLL digest mismatch");
            }
        } catch (IOException e) {
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Cannot read pinned system library");
        }
    }

    void requireBinding(Path path,String hash) {
        if (!kernel.equals(path) || !kernelHash.equals(hash)) throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Windows filesystem binding changed");
        verifyKernel(path,hash);
    }

    private static MemorySegment wide(String value, ResourceScope scope) {
        if (value.indexOf('\0')>=0) throw new AicException("E_PERMISSION", "Windows path contains NUL");
        MemorySegment segment=MemorySegment.allocateNative((value.length()+1L)*2,2,scope).fill((byte)0);
        for (int i=0;i<value.length();i++) MemoryAccess.setShortAtOffset(segment,2L*i,(short)value.charAt(i));
        return segment;
    }

    private MemoryAddress open(Path path,int access,int share) throws IOException {
        try (ResourceScope scope=ResourceScope.newConfinedScope()) {
            MemoryAddress handle=(MemoryAddress)createFile.invokeExact(wide(path.toString(),scope).address(),
                    access,share,NULL,OPEN_EXISTING,NO_REPARSE_BACKUP_SEMANTICS,NULL);
            if (handle.equals(NULL) || handle.toRawLongValue()==-1L) throw osError("CreateFileW");
            return handle;
        } catch (IOException e) { throw e; }
        catch (Throwable e) { throw new IOException("Win32 file-open binding unavailable",e); }
    }

    private IOException osError(String operation) {
        try { return new IOException(operation+" failed: Win32 "+(int)lastError.invokeExact()); }
        catch (Throwable e) { return new IOException(operation+" status unavailable",e); }
    }

    private void close(MemoryAddress handle) throws IOException {
        try { if ((int)closeHandle.invokeExact(handle)==0) throw osError("CloseHandle"); }
        catch (IOException e) { throw e; }
        catch (Throwable e) { throw new IOException("Win32 close binding unavailable",e); }
    }

    private void query(MemoryAddress handle,int kind,MemorySegment buffer,int size) throws IOException {
        try { if ((int)information.invokeExact(handle,kind,buffer.address(),size)==0) throw osError("GetFileInformationByHandleEx"); }
        catch (IOException e) { throw e; }
        catch (Throwable e) { throw new IOException("Win32 file information binding unavailable",e); }
    }

    private record Identity(String volume,String id,boolean directory) {}

    private Identity queryIdentity(MemoryAddress handle) throws IOException {
        try (ResourceScope scope=ResourceScope.newConfinedScope()) {
            MemorySegment tag=MemorySegment.allocateNative(8,4,scope);
            query(handle,FILE_ATTRIBUTE_TAG_INFO,tag,8);
            int attributes=MemoryAccess.getIntAtOffset(tag,0);
            if ((attributes&REPARSE_POINT)!=0) throw new AicException("E_PERMISSION","Windows reparse point rejected");
            MemorySegment id=MemorySegment.allocateNative(24,8,scope);
            query(handle,FILE_ID_INFO,id,24);
            byte[] fileId=Arrays.copyOfRange(id.toByteArray(),8,24);
            if (Arrays.equals(fileId,new byte[16])) throw new IOException("File ID unavailable");
            return new Identity(Long.toUnsignedString(MemoryAccess.getLongAtOffset(id,0)),
                    HexFormat.of().formatHex(fileId),(attributes&DIRECTORY)!=0);
        }
    }

    private Identity observe(Path path) {
        try {
            MemoryAddress handle=open(path,FILE_READ_ATTRIBUTES,7);
            try { return queryIdentity(handle); }
            finally { close(handle); }
        } catch (IOException e) {
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Win32 file identity unavailable");
        }
    }

    String identity(Path path) {
        Identity identity=observe(path);
        return identity.volume+":"+identity.id;
    }

    String volume(Path path) { return observe(path).volume; }

    InputStream openRead(Path path) throws IOException {
        MemoryAddress handle=open(path,GENERIC_READ,1);
        try {
            if (queryIdentity(handle).directory) throw new IOException("Read target is a directory");
            return new NativeInput(handle);
        } catch (IOException | RuntimeException e) {
            try { close(handle); } catch (IOException closeFailure) { e.addSuppressed(closeFailure); }
            throw e;
        }
    }

    private String devicePath(MemoryAddress handle) throws IOException {
        try (ResourceScope scope=ResourceScope.newConfinedScope()) {
            int capacity=32768;
            MemorySegment buffer=MemorySegment.allocateNative(2L*capacity,2,scope).fill((byte)0);
            // VOLUME_NAME_NT | FILE_NAME_NORMALIZED
            int count=(int)finalPath.invokeExact(handle,buffer.address(),capacity,2);
            if (count<=0 || count>=capacity) throw osError("GetFinalPathNameByHandleW");
            StringBuilder result=new StringBuilder(count);
            for (int i=0;i<count;i++) result.append((char)MemoryAccess.getShortAtOffset(buffer,2L*i));
            if (result.indexOf("\0")>=0 || result.charAt(0)!='\\') throw new IOException("Invalid actual NT file path");
            return result.toString();
        } catch (IOException e) { throw e; }
        catch (Throwable e) { throw new IOException("Win32 final file path binding unavailable",e); }
    }

    /** Read and retain the same non-replaceable file handle before native process creation. */
    final class PinnedImage {
        private MemoryAddress handle;
        private final Path path;
        private final Identity identity;
        private final String deviceName, sha256;
        private final long size;
        private PinnedImage(MemoryAddress handle,Path path,Identity identity,String deviceName,String sha256,long size) {
            this.handle=handle;this.path=path;this.identity=identity;this.deviceName=deviceName;this.sha256=sha256;this.size=size;
        }
        String deviceName() { return deviceName; }
        String sha256() { return sha256; }
        long size() { return size; }
        String fileId() { return identity.volume+":"+identity.id; }
        synchronized boolean matchesDebugHandle(MemoryAddress candidate) throws IOException {
            verify();
            return candidate!=null&&!candidate.equals(NULL)&&candidate.toRawLongValue()!=-1L
                    &&identity.equals(queryIdentity(candidate))&&deviceName.equalsIgnoreCase(devicePath(candidate));
        }
        synchronized void verify() throws IOException {
            if (handle==null || !identity.equals(queryIdentity(handle)) || !identity.equals(observe(path))
                    || !deviceName.equalsIgnoreCase(devicePath(handle)))
                throw new IOException("Actual pinned native executable identity changed");
        }
        synchronized boolean closeKnown() {
            if (handle==null) return false;
            MemoryAddress current=handle;handle=null;
            try { close(current);return true; } catch (IOException failed) { return false; }
        }
    }

    PinnedImage pinImage(Path path,String expectedSha256,long maximumBytes) throws IOException {
        if (!path.isAbsolute() || !path.equals(path.toRealPath()) || expectedSha256==null
                || !expectedSha256.matches("[0-9a-f]{64}") || maximumBytes<=0)
            throw new IOException("Exact approved native executable pin required");
        // Deny write/delete sharing while the launch and guarded observation are in progress.
        MemoryAddress handle=open(path,GENERIC_READ,1);
        try {
            Identity id=queryIdentity(handle);
            if (id.directory || !id.equals(observe(path))) throw new IOException("Actual executable file identity differs");
            String name=devicePath(handle);
            java.security.MessageDigest digest=java.security.MessageDigest.getInstance("SHA-256");
            NativeInput stream=new NativeInput(handle);
            byte[] buffer=new byte[65536];long count=0;int n;
            while ((n=stream.read(buffer,0,buffer.length))!=-1) {
                if (n<=0 || n>maximumBytes-count) throw new IOException("Actual executable exceeds its admitted bound");
                count+=n;digest.update(buffer,0,n);
            }
            String hash=HexFormat.of().formatHex(digest.digest());
            if (count==0 || !expectedSha256.equals(hash)) throw new IOException("Actual executable digest differs");
            PinnedImage result=new PinnedImage(handle,path,id,name,hash,count);
            result.verify();
            return result; // NativeInput does not own the retained handle separately.
        } catch (java.security.NoSuchAlgorithmException impossible) {
            try { close(handle); } catch (IOException failure) { impossible.addSuppressed(failure); }
            throw new IOException("SHA-256 unavailable",impossible);
        } catch (IOException | RuntimeException failure) {
            try { close(handle); } catch (IOException closeFailure) { failure.addSuppressed(closeFailure); }
            throw failure;
        }
    }

    private final class NativeInput extends InputStream {
        private MemoryAddress handle;
        NativeInput(MemoryAddress handle) { this.handle=handle; }

        @Override public int read() throws IOException {
            byte[] one=new byte[1];
            return read(one,0,1)<0 ? -1 : Byte.toUnsignedInt(one[0]);
        }

        @Override public synchronized int read(byte[] bytes,int offset,int length) throws IOException {
            Objects.checkFromIndexSize(offset,length,bytes.length);
            if (handle==null) throw new IOException("Win32 file handle closed");
            if (length==0) return 0;
            int bounded=Math.min(length,65536);
            try (ResourceScope scope=ResourceScope.newConfinedScope()) {
                MemorySegment buffer=MemorySegment.allocateNative(bounded,8,scope);
                MemorySegment count=MemorySegment.allocateNative(4,4,scope).fill((byte)0);
                int ok=(int)readFile.invokeExact(handle,buffer.address(),bounded,count.address(),NULL);
                if (ok==0) {
                    int error=(int)lastError.invokeExact();
                    if (error==38) return -1;
                    throw new IOException("ReadFile failed: Win32 "+error);
                }
                int actual=MemoryAccess.getIntAtOffset(count,0);
                if (actual==0) return -1;
                if (actual<0 || actual>bounded) throw new IOException("Win32 read count invalid");
                System.arraycopy(buffer.asSlice(0,actual).toByteArray(),0,bytes,offset,actual);
                return actual;
            } catch (IOException e) { throw e; }
            catch (Throwable e) { throw new IOException("Win32 read binding unavailable",e); }
        }

        @Override public synchronized void close() throws IOException {
            if (handle != null) {
                MemoryAddress current=handle;
                handle=null;
                R8WindowsFileIdentity.this.close(current);
            }
        }
    }
}
