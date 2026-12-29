package aic;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import jdk.incubator.foreign.MemoryAddress;
import jdk.incubator.foreign.MemorySegment;
import jdk.incubator.foreign.ResourceScope;

/** Only loaded when the actual RV64 Java17 boot layer exposes the incubator memory API. No CLinker. */
final class R8RiscvScopedFileMapping implements R8RiscvProtectedMapping.LocalAccess {
    private final ResourceScope scope;private final MemorySegment segment;
    private R8RiscvScopedFileMapping(ResourceScope scope,MemorySegment segment){this.scope=scope;this.segment=segment;}
    static void preflight()throws ReflectiveOperationException{
        MemorySegment.class.getMethod("mapFile",Path.class,long.class,long.class,FileChannel.MapMode.class,ResourceScope.class);
        MemorySegment.class.getMethod("address");MemoryAddress.class.getMethod("toRawLongValue");ResourceScope.class.getMethod("close");
    }
    static R8RiscvProtectedMapping.LocalAccess open(Path path,long bytes)throws IOException{
        ResourceScope scope=ResourceScope.newSharedScope();MemorySegment segment=MemorySegment.mapFile(path,0,bytes,FileChannel.MapMode.READ_WRITE,scope);
        if(!segment.isMapped()||!segment.isNative()||segment.isReadOnly()||segment.byteSize()!=bytes||!scope.isAlive())throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual scoped RV64 mapped segment differs");
        return new R8RiscvScopedFileMapping(scope,segment);
    }
    @Override public R8RiscvProtectedMapping.Route route(){return R8RiscvProtectedMapping.Route.SCOPED_FOREIGN_MEMORY;}
    @Override public BigInteger actualAddress(){return new BigInteger(Long.toUnsignedString(segment.address().toRawLongValue()));}
    @Override public byte[] read(long offset,int bytes){return segment.asSlice(offset,bytes).toByteArray();}
    @Override public void write(long offset,byte[] value){segment.asSlice(offset,value.length).copyFrom(MemorySegment.ofArray(value));}
    @Override public void force(){segment.force();}
    @Override public boolean releaseLocal(){scope.close();return !scope.isAlive();}
}
