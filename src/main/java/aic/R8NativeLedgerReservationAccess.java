package aic;

import aic.R8NativeBootstrapHeap.LocalLedgerTransaction;
import aic.R8NativeBootstrapHeap.LocalTransactionKind;
import aic.R8NativeBootstrapHeap.RootAccountingTransaction;
import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Region;
import java.lang.invoke.VarHandle;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Map;
import java.util.List;
import java.util.Set;
import java.util.LinkedHashMap;
import java.util.Arrays;

/** Bounded, thread-confined byte access during a single admitted local ledger reservation transaction. */
final class R8NativeLedgerReservationAccess {
    private R8NativeLedgerReservationAccess(){}

    record Span(Region region,long offset,int bytes){
        Span{Objects.requireNonNull(region);require(offset>=0&&bytes>0&&offset<=region.bytes()-bytes,"Actual ledger transaction field is outside its admitted region");}
    }
    interface Access {
        byte[] read(Region region,long offset,int bytes)throws R8ExecutionGuard.GuardFailure;
        void write(Span exact,byte[] bytes)throws R8ExecutionGuard.GuardFailure;
        void fence()throws R8ExecutionGuard.GuardFailure;
    }
    @FunctionalInterface interface Mutation<T>{T perform(Access actual)throws R8ExecutionGuard.GuardFailure;}
    static boolean firstTransaction(Map<LocalTransactionKind,Ref> attempted,LocalLedgerTransaction transaction){
        if(attempted.containsKey(transaction.kind())||attempted.containsValue(transaction.evidence()))return false;
        return transaction.kind()==LocalTransactionKind.RESERVE?attempted.isEmpty():attempted.containsKey(LocalTransactionKind.RESERVE);
    }
    record Result<T>(T value,String actualFullBackingSha256){
        Result{require(actualFullBackingSha256!=null&&actualFullBackingSha256.matches("[0-9a-f]{64}"),"Actual local ledger full backing digest unavailable");}
    }
    record RootPhysicalResult<T>(T value,String beforeFullBackingSha256,String afterFullBackingSha256){}
    private record ExpectedWord(long before,long after){}

    // Physical callbacks belong only to the mapping object that already verified the transaction.
    @FunctionalInterface interface PhysicalRead {byte[] read(long offset,int bytes)throws R8ExecutionGuard.GuardFailure;}
    @FunctionalInterface interface PhysicalWrite {void write(long offset,byte[] bytes)throws R8ExecutionGuard.GuardFailure;}

    static <T>Result<T> perform(LocalLedgerTransaction transaction,Allocation allocation,Mutation<T> mutation,
                        R8SymbolJson.Checkpoint check,PhysicalRead physicalRead,PhysicalWrite physicalWrite)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(transaction);require(transaction.allocation().equals(allocation),"Actual ledger mutation allocation differs");
        return performFields(allocation,transaction.readRegions(),transaction.writeSpans(),null,mutation,check,physicalRead,physicalWrite);
    }
    /** No generic mutation is admitted here: all field values are already fixed by the actual root accounting claim. */
    static <T>RootPhysicalResult<T> performRoot(RootAccountingTransaction transaction,Allocation allocation,Mutation<T> mutation,
                             R8SymbolJson.Checkpoint check,PhysicalRead physicalRead,PhysicalWrite physicalWrite)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(transaction);require(transaction.allocation().equals(allocation),"Actual root ledger mutation allocation differs");
        Map<Span,ExpectedWord> expected=new LinkedHashMap<>();
        for(var delta:transaction.deltas()){
            require(expected.putIfAbsent(delta.used(),new ExpectedWord(delta.usedBefore(),delta.usedAfter()))==null
                    &&expected.putIfAbsent(delta.reserved(),new ExpectedWord(delta.reservedBefore(),delta.reservedAfter()))==null,"Actual root ledger expected field occurs twice");
        }
        MessageDigest before=sha256(),after=sha256();Set<Span> seen=new HashSet<>();VarHandle.fullFence();
        for(long offset=0;offset<allocation.mappedBytes();){
            check.check();int count=(int)Math.min(8192L,allocation.mappedBytes()-offset);byte[] actual=physicalRead.read(offset,count);
            require(actual!=null&&actual.length==count,"Actual root ledger before backing read is partial");
            before.update(actual);
            byte[] projected=actual.clone();ByteBuffer words=ByteBuffer.wrap(projected).order(ByteOrder.LITTLE_ENDIAN);
            for(var item:expected.entrySet()){
                Span field=item.getKey();long absolute=Math.addExact(field.region().address().subtract(allocation.base()).longValueExact(),field.offset());
                require(field.region().allocation().equals(allocation)&&field.bytes()==8&&absolute>=0&&absolute%8==0&&absolute<=allocation.mappedBytes()-8,"Actual root ledger U64 field differs");
                if(absolute>=offset&&absolute<offset+count){
                    int at=Math.toIntExact(absolute-offset);require(at<=count-8&&seen.add(field)&&words.getLong(at)==item.getValue().before(),"Actual root ledger U64 differs from verified reservation capture");
                    words.putLong(at,item.getValue().after());
                }
            }
            after.update(projected);offset=Math.addExact(offset,count);
        }
        String beforeHash=HexFormat.of().formatHex(before.digest()),expectedAfter=HexFormat.of().formatHex(after.digest());
        require(seen.equals(expected.keySet())&&beforeHash.equals(transaction.expectedBeforeSha256()),"Actual full pre-root ledger bytes differ from completed reservation");
        Result<T> physical=performFields(allocation,transaction.readRegions(),transaction.writeSpans(),expected,mutation,check,physicalRead,physicalWrite);
        require(expectedAfter.equals(physical.actualFullBackingSha256()),"Actual full post-root ledger changed outside exact counter fields");
        return new RootPhysicalResult<>(physical.value(),beforeHash,physical.actualFullBackingSha256());
    }
    private static <T>Result<T> performFields(Allocation allocation,List<Region> readRegions,List<Span> writeSpans,Map<Span,ExpectedWord> expected,Mutation<T> mutation,
                       R8SymbolJson.Checkpoint check,PhysicalRead physicalRead,PhysicalWrite physicalWrite)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(allocation);Objects.requireNonNull(mutation);
        Objects.requireNonNull(check);Objects.requireNonNull(physicalRead);Objects.requireNonNull(physicalWrite);
        for(Region region:readRegions)require(region.allocation().equals(allocation),"Actual ledger read region belongs to a different allocation");
        for(Span span:writeSpans)require(span.region().allocation().equals(allocation)&&readRegions.contains(span.region()),"Actual ledger write field lacks its admitted read region");

        final class BoundedAccess implements Access {
            private final Thread owner=Thread.currentThread();
            private final java.util.Set<Span> written=new HashSet<>();
            private boolean active=true;
            private void verify(){require(active&&Thread.currentThread()==owner,"Actual local ledger reservation access is no longer active on this thread");check.check();}
            private long offset(Region region,long at,int bytes){
                require(region.allocation().equals(allocation)&&at>=0&&bytes>0&&at<=region.bytes()-bytes,"Actual ledger mutation extent outside admitted region");
                long address=Math.addExact(region.address().subtract(allocation.base()).longValueExact(),at);
                require(address>=0&&address<=allocation.mappedBytes()-bytes,"Actual ledger mutation extent outside its mapped allocation");
                return address;
            }
            @Override public byte[] read(Region region,long at,int bytes)throws R8ExecutionGuard.GuardFailure{
                verify();require(readRegions.contains(region),"Actual ledger transaction does not admit this read region");
                byte[] observed=physicalRead.read(offset(region,at,bytes),bytes);
                require(observed!=null&&observed.length==bytes,"Actual local mapped ledger read has a partial extent");
                return observed;
            }
            @Override public void write(Span exact,byte[] value)throws R8ExecutionGuard.GuardFailure{
                verify();Objects.requireNonNull(exact);Objects.requireNonNull(value);
                require(writeSpans.contains(exact)&&value.length==exact.bytes()&&written.add(exact),"Actual ledger transaction does not admit this exact first write field");
                if(expected!=null)require(expected.containsKey(exact)&&Arrays.equals(value,wordBytes(expected.get(exact).after())),"Actual root ledger write value differs from verified conversion");
                physicalWrite.write(offset(exact.region(),exact.offset(),exact.bytes()),value.clone());
            }
            @Override public void fence(){verify();VarHandle.fullFence();}
        }
        BoundedAccess actual=new BoundedAccess();
        T result;
        try{actual.fence();result=mutation.perform(actual);actual.fence();require(actual.written.equals(java.util.Set.copyOf(writeSpans)),"Actual native ledger reservation omitted an admitted write field");}
        finally{actual.active=false;}
        // The callback no longer has access. Independently reobserve every byte of the same
        // charged physical allocation, including padding outside the individual ledger records.
        MessageDigest digest=sha256();
        for(long offset=0;offset<allocation.mappedBytes();){
            check.check();int count=(int)Math.min(8192L,allocation.mappedBytes()-offset);
            byte[] observed=physicalRead.read(offset,count);
            require(observed!=null&&observed.length==count,"Actual full local mapped ledger read has a partial extent");
            digest.update(observed);offset=Math.addExact(offset,count);
        }
        return new Result<>(result,HexFormat.of().formatHex(digest.digest()));
    }
    private static byte[] wordBytes(long word){return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(word).array();}
    private static MessageDigest sha256(){try{return MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException impossible){throw new AssertionError(impossible);}}

    private static void require(boolean valid,String message){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
