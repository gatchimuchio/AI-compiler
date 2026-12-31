package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Claim;
import aic.R8NativeLedgerBootstrap.Publication;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.io.IOException;
import java.io.InputStream;
import java.lang.invoke.VarHandle;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;

/** Actual RV64 Java17 protected file-backed local mapping, without a foreign function linker. */
final class R8RiscvProtectedMapping {
    private static final Path PROC=Path.of("/proc"),MAPS=Path.of("/proc/self/maps");
    private static final LinkOption NOFOLLOW=LinkOption.NOFOLLOW_LINKS;
    private static final BigInteger MAX=BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    enum Route { SCOPED_FOREIGN_MEMORY, NIO_RETAINED_VIEW }
    enum Retirement { RETIRED, PENDING_LOCAL_VIEW }
    private enum State { ALLOCATED, CLAIMED, LOCALLY_PUBLISHED, RETIRING, WAITING_LOCAL_VIEW, UNKNOWN, RETIRED }
    record Request(Binding binding,R8Policy.Action action,Path approvedRoot,Path freshFile,R8HostProviders.HostFacts hostFacts,
                   R8HostProviders.PinnedFile jdkRelease,Ref actualHostAdmission,long bytes,long maximumCharge,long maximumWrites,long maximumIo){
        Request{Objects.requireNonNull(binding);Objects.requireNonNull(action);Objects.requireNonNull(approvedRoot);Objects.requireNonNull(freshFile);Objects.requireNonNull(hostFacts);Objects.requireNonNull(jdkRelease);Objects.requireNonNull(actualHostAdmission);require(bytes>0&&maximumCharge>=bytes&&maximumWrites>=bytes&&maximumIo>=bytes,"Invalid actual RV64 mapping reservation request");}
    }
    record HostObservation(long pid,String generation,long filesystemUid,int pageBytes,String rootIdentity,String jdkReleaseSha256,Route route){ }
    record Reservation(Ref receipt,long chargeId,long allocationId,long generation,long maximumCharge,long maximumWrites,long maximumIo,
                       String operationId,String actionId,String leaseId,String slotId,Path exactFile){
        Reservation{Objects.requireNonNull(receipt);Objects.requireNonNull(exactFile);for(String id:List.of(operationId,actionId,leaseId,slotId))text(id);require(chargeId>0&&allocationId>0&&generation>0&&maximumCharge>0&&maximumWrites>0&&maximumIo>0,"Actual RV64 mapping reservation unavailable");}
    }
    record Observation(HostObservation host,Path file,String fileIdentity,String device,String inode,BigInteger address,long mappedBytes,
                       String initialSha256,String sharedBackingIdentity){
        Observation{Objects.requireNonNull(host);Objects.requireNonNull(file);Objects.requireNonNull(address);text(fileIdentity);text(device);text(inode);text(initialSha256);text(sharedBackingIdentity);require(mappedBytes>0&&address.signum()>0,"Actual RV64 mapped file extent unavailable");}
    }
    record MeteredWrite(Ref proof,R8GuardedWriteReceipt actual,long actualCumulativeIoBytes){MeteredWrite{Objects.requireNonNull(proof);Objects.requireNonNull(actual);require(actualCumulativeIoBytes>=0,"Actual protected file IO observation unavailable");}}
    record Committed(Ref receipt,long chargedBytes){Committed{Objects.requireNonNull(receipt);require(chargedBytes>0,"Actual mapping charge unavailable");}}
    record Custody(Path file,String fileIdentity,BigInteger address,long mappedBytes,boolean viewObserved,boolean viewReleased,boolean channelClosed,boolean fileRemoved){ }
    /** Installed controller holds the actual rooted file slot, total/per-root entry allowance, write/I/O bounds and native charge before creation. */
    interface Authority {
        void verifyHostAndExclusiveRoot(Request request,HostObservation actual)throws R8ExecutionGuard.GuardFailure;
        Reservation reserve(Request request,HostObservation actual,long roundedBytes)throws R8ExecutionGuard.GuardFailure;
        void verifyReservation(Request request,Reservation reservation,HostObservation actual,long roundedBytes)throws R8ExecutionGuard.GuardFailure;
        FileChannel createFile(Request request,Reservation reservation,SecureDirectoryStream<Path> directory)throws IOException,R8ExecutionGuard.GuardFailure;
        int writeFile(Request request,Reservation reservation,FileChannel channel,ByteBuffer buffer,long offset)throws IOException,R8ExecutionGuard.GuardFailure;
        String hashFile(Request request,Reservation reservation,FileChannel channel,boolean requireZero,R8SymbolJson.Checkpoint check)throws IOException,R8ExecutionGuard.GuardFailure;
        /** Actual independent initial file observation, not a physical-write count calculated from the Java buffer. */
        MeteredWrite initialWrite(Request request,Reservation reservation,Observation actual)throws R8ExecutionGuard.GuardFailure;
        Committed commit(Request request,Reservation reservation,Observation actual,MeteredWrite initial)throws R8ExecutionGuard.GuardFailure;
        void verifyCommit(Request request,Reservation reservation,Observation actual,MeteredWrite initial,Committed commit)throws R8ExecutionGuard.GuardFailure;
        void verifyExclusiveStart(Request request,Reservation reservation,Observation actual,Claim claim)throws R8ExecutionGuard.GuardFailure;
        void verifyLocalPublication(Request request,Reservation reservation,Observation actual,Claim claim,Publication publication)throws R8ExecutionGuard.GuardFailure;
        void verifyLocalLedgerTransaction(Request request,Reservation reservation,Observation actual,R8NativeBootstrapHeap.LocalLedgerTransaction actualTransaction)throws R8ExecutionGuard.GuardFailure;
        void verifyRetirement(Request request,Reservation reservation,Observation actual,Ref allReferenceRetirement)throws R8ExecutionGuard.GuardFailure;
        /** Actual final cumulative file/IO accounting and exact final content observation, before removing the owned file. */
        MeteredWrite finalWrite(Request request,Reservation reservation,Observation actual,Ref retirement,String observedSha256)throws R8ExecutionGuard.GuardFailure;
        void verifyFinalWrite(Request request,Reservation reservation,Observation actual,MeteredWrite initial,MeteredWrite terminal,Ref retirement)throws R8ExecutionGuard.GuardFailure;
        void release(Request request,Reservation reservation,Observation actual,Committed commit,MeteredWrite initial,MeteredWrite terminal,Ref retirement,Custody localRelease)throws R8ExecutionGuard.GuardFailure;
        void cancelUnstarted(Request request,Reservation reservation)throws R8ExecutionGuard.GuardFailure;
        void holdUnknown(Request request,Reservation reservation,Custody custody)throws R8ExecutionGuard.GuardFailure;
    }
    /** Implemented by two actual Java memory routes. Scoped class is never linked when the incubator module is absent. */
    interface LocalAccess {
        Route route();BigInteger actualAddress();byte[] read(long offset,int bytes);void write(long offset,byte[] value);void force();
        /** Returns true only when the API has deterministically closed the view. False is a dropped Java reference, with no release claim. */
        boolean releaseLocal();
    }
    private static final class NioAccess implements LocalAccess {
        private MappedByteBuffer buffer;
        NioAccess(FileChannel channel,long bytes)throws IOException{buffer=channel.map(FileChannel.MapMode.READ_WRITE,0,bytes);require(buffer.isDirect()&&buffer.capacity()==bytes&&!buffer.isReadOnly(),"Actual writable mapped file buffer unavailable");}
        @Override public Route route(){return Route.NIO_RETAINED_VIEW;}
        @Override public BigInteger actualAddress(){return null;} // Java17 public NIO has no address accessor
        @Override public byte[] read(long offset,int bytes){byte[] data=new byte[bytes];buffer.duplicate().position(Math.toIntExact(offset)).get(data);return data;}
        @Override public void write(long offset,byte[] value){buffer.duplicate().position(Math.toIntExact(offset)).put(value);}
        @Override public void force(){buffer.force();}
        @Override public boolean releaseLocal(){buffer=null;return false;} // no Cleaner, Unsafe, GC request or release inference
    }
    private record FileKey(long dev,BigInteger inode,long size,long uid,int mode,int links,String identity,Object basicKey){
        String device(){return Long.toHexString(major(dev))+":"+Long.toHexString(minor(dev));}
        boolean sameFile(FileKey other){return dev==other.dev&&inode.equals(other.inode)&&uid==other.uid&&identity.equals(other.identity)&&basicKey.equals(other.basicKey);}
    }
    private record Vma(BigInteger base,BigInteger upper,String permissions,BigInteger offset,long major,long minor,BigInteger inode){
        boolean sameFile(FileKey key){return major==R8RiscvProtectedMapping.major(key.dev())&&minor==R8RiscvProtectedMapping.minor(key.dev())&&inode.equals(key.inode());}
    }
    private record PreparedHost(HostObservation actual,FileKey root,Method scopedFactory){ }

    private final Request request;private final Authority authority;private final Reservation reservation;private final PreparedHost host;private final FileKey file;
    private final Observation actual;private final MeteredWrite initial;private final Committed commit;private final Allocation allocation;
    private final SecureDirectoryStream<Path> directory;private final FileChannel channel;private final Path slot;
    private LocalAccess access;private State state=State.ALLOCATED;private Claim start;private Ref pendingRetirement;private final Map<R8NativeBootstrapHeap.LocalTransactionKind,Ref> ledgerMutations=new EnumMap<>(R8NativeBootstrapHeap.LocalTransactionKind.class);private boolean unmapped,closed,removed;
    private R8RiscvProtectedMapping(Request request,Authority authority,Reservation reservation,PreparedHost host,FileKey file,Observation actual,MeteredWrite initial,Committed commit,Allocation allocation,SecureDirectoryStream<Path> directory,FileChannel channel,LocalAccess access){this.request=request;this.authority=authority;this.reservation=reservation;this.host=host;this.file=file;this.actual=actual;this.initial=initial;this.commit=commit;this.allocation=allocation;this.directory=directory;this.channel=channel;this.access=access;slot=request.freshFile().getFileName();}

    static R8RiscvProtectedMapping create(Request request,Authority authority,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(request);Objects.requireNonNull(authority);Objects.requireNonNull(check);check.check();PreparedHost host;long rounded;
        try{
            host=host(request,check);authority.verifyHostAndExclusiveRoot(request,host.actual());rounded=round(request.bytes(),host.actual().pageBytes());
            // Initial sequential sizing and initial/final readbacks are covered. Actual file and VM writes have independent controller accounting.
            require(rounded<=request.maximumCharge()&&rounded<=request.maximumWrites()&&Math.multiplyExact(rounded,3)<=request.maximumIo()&&rounded<=request.binding().grant().profile().cap("artifact_bytes")&&rounded<=Integer.MAX_VALUE-8L,"Actual RV64 file-backed mapping exceeds approved heap/file/IO bounds");
        }catch(IOException|RuntimeException|ReflectiveOperationException|LinkageError|R8ExecutionGuard.GuardFailure failure){var error=unavailable("Actual qualified RV64 mapping preflight unavailable",false);error.addSuppressed(failure);throw error;}
        Reservation reservation;try{reservation=Objects.requireNonNull(authority.reserve(request,host.actual(),rounded));}catch(RuntimeException failure){var error=unavailable("Actual RV64 mapping reservation unresolved",true);error.addSuppressed(failure);throw error;}
        SecureDirectoryStream<Path> directory=null;SeekableByteChannel opened=null;LocalAccess access=null;FileKey file=null;BigInteger address=null;boolean attempted=false,viewObserved=false;
        try{
            authority.verifyReservation(request,reservation,host.actual(),rounded);require(reservation.exactFile().equals(request.freshFile())&&reservation.slotId().equals(request.freshFile().getFileName().toString())&&reservation.maximumCharge()>=rounded&&reservation.maximumCharge()<=request.maximumCharge()&&reservation.maximumWrites()>=rounded&&reservation.maximumWrites()<=request.maximumWrites()&&reservation.maximumIo()>=Math.multiplyExact(rounded,3)&&reservation.maximumIo()<=request.maximumIo(),"Actual RV64 mapping reservation differs from approved file/bounds");
            check.check();directory=openDirectory(request.approvedRoot(),host.root());verifyRoot(request,host,directory);
            Path slot=request.freshFile().getFileName();attempted=true;
            try{opened=authority.createFile(request,reservation,directory);}
            catch(FileAlreadyExistsException known){attempted=false;throw known;}
            require(opened instanceof FileChannel,"Actual secure-directory file channel does not support mapping");FileChannel channel=(FileChannel)opened;
            file=observeFile(request,host,directory,slot,0);writeZero(request,authority,reservation,channel,rounded,check);channel.force(true);
            FileKey sized=observeFile(request,host,directory,slot,rounded);require(file.sameFile(sized)&&channel.size()==rounded,"Actual fresh mapping file changed during sizing");file=sized;
            String initialHash=authority.hashFile(request,reservation,channel,true,check);require(views(request,file,check).isEmpty(),"Actual fresh file already has a local mapping");
            // Mapping choice was frozen before the first file effect. A failed scoped creation is never retried using NIO.
            access=host.actual().route()==Route.SCOPED_FOREIGN_MEMORY?scoped(host.scopedFactory(),request.freshFile(),rounded):new NioAccess(channel,rounded);
            viewObserved=true;BigInteger returned=access.actualAddress();address=returned;Vma view=exactView(request,file,rounded,check);address=view.base();require(address.signum()>0&&address.mod(BigInteger.valueOf(host.actual().pageBytes())).signum()==0&&(returned==null&&access.route()==Route.NIO_RETAINED_VIEW||returned!=null&&access.route()==Route.SCOPED_FOREIGN_MEMORY&&returned.equals(address)),"Actual returned address and independent VMA observation differ");
            require(file.sameFile(observeFile(request,host,directory,slot,rounded)),"Actual mapped backing file changed");
            String identity=Archive.sha256(Json.bytes(Json.obj("actual_file_identity",file.identity(),"device",file.device(),"inode",file.inode().toString(),"actual_reservation_ref",reservation.receipt().wire())));
            Observation actual=new Observation(host.actual(),request.freshFile(),file.identity(),file.device(),file.inode().toString(),address,rounded,initialHash,identity);
            MeteredWrite initial=Objects.requireNonNull(authority.initialWrite(request,reservation,actual));verifyWrite(request,reservation,actual,initial,initialHash,null);require(initial.actual().physicalWriteBytes()>=rounded&&initial.actualCumulativeIoBytes()>=Math.multiplyExact(rounded,2),"Actual independent initial file write/IO receipt omits sequential sizing or readback");
            Committed commit=Objects.requireNonNull(authority.commit(request,reservation,actual,initial));authority.verifyCommit(request,reservation,actual,initial,commit);require(commit.chargedBytes()>=rounded&&commit.chargedBytes()<=reservation.maximumCharge(),"Actual committed RV64 mapping charge differs");
            Allocation allocation=new Allocation(reservation.chargeId(),reservation.allocationId(),reservation.generation(),identity,address,rounded,commit.chargedBytes(),commit.receipt());return new R8RiscvProtectedMapping(request,authority,reservation,host,file,actual,initial,commit,allocation,directory,channel,access);
        }catch(IOException|RuntimeException|ReflectiveOperationException|LinkageError|R8ExecutionGuard.GuardFailure failure){
            boolean uncertain=attempted;var error=unavailable(attempted?"Actual RV64 protected mapping creation unresolved":"Actual RV64 protected mapping refused before file creation",attempted);error.addSuppressed(failure);
            if(!attempted){try{if(directory!=null)directory.close();authority.cancelUnstarted(request,reservation);}catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure settlement){var lost=unavailable("Actual RV64 mapping cancellation unresolved",true);lost.addSuppressed(error);lost.addSuppressed(settlement);error=lost;uncertain=true;}}
            if(uncertain){try{authority.holdUnknown(request,reservation,new Custody(request.freshFile(),file==null?null:file.identity(),address,rounded,viewObserved,false,false,false));}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){error.addSuppressed(hold);}}throw error;
        }
    }
    synchronized Allocation localAllocation(){require(state!=State.UNKNOWN&&state!=State.RETIRED,"Actual local RV64 mapping unavailable");return allocation;}
    synchronized Region localRegion(long offset,long bytes){require((state==State.ALLOCATED||state==State.CLAIMED)&&offset>=0&&bytes>0&&offset<=allocation.mappedBytes()-bytes,"Unadmitted local RV64 mapping subregion");return new Region(allocation,allocation.base().add(BigInteger.valueOf(offset)),bytes);}
    synchronized void verifyProtectedExtent(BigInteger address,BigInteger extent,int alignment,BigInteger charge){require((state==State.ALLOCATED||state==State.CLAIMED)&&charge.equals(BigInteger.valueOf(allocation.charge()))&&alignment>0&&(alignment&(alignment-1))==0&&address.mod(BigInteger.valueOf(alignment)).signum()==0&&extent.signum()>0&&address.compareTo(allocation.base())>=0&&address.add(extent).compareTo(end(allocation.base(),allocation.mappedBytes()))<=0,"Actual charged RV64 mapping extent differs");}
    synchronized void begin(Claim claim,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{require(state==State.ALLOCATED&&claim.state()==R8NativeLedgerBootstrap.ClaimState.STARTED,"Actual exclusive single bootstrap START required");try{observe(check);authority.verifyExclusiveStart(request,reservation,actual,claim);start=claim;state=State.CLAIMED;}catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}}
    synchronized byte[] read(Claim claim,Region region,long offset,int bytes)throws R8ExecutionGuard.GuardFailure{long at=extent(claim,region,offset,bytes);try{return access.read(at,bytes);}catch(RuntimeException|LinkageError failure){throw unresolved(failure);}}
    synchronized void write(Claim claim,Region region,long offset,byte[] bytes)throws R8ExecutionGuard.GuardFailure{Objects.requireNonNull(bytes);long at=extent(claim,region,offset,bytes.length);writeLocal(at,bytes);}
    /** All controller-local mutations of the named mapping use the admitted file channel. Reobserve the actual shared view before publication. */
    private void writeLocal(long offset,byte[] value)throws R8ExecutionGuard.GuardFailure{
        try{
            ByteBuffer buffer=ByteBuffer.wrap(value);long at=offset;
            while(buffer.hasRemaining()){
                int n=authority.writeFile(request,reservation,channel,buffer,at);
                if(n<=0)throw new IOException("Actual protected RV64 mapped file write stalled");
                at=Math.addExact(at,n);
            }
            VarHandle.fullFence();require(Arrays.equals(value,access.read(offset,value.length)),"Actual shared RV64 view does not observe the admitted file mutation");
        }catch(IOException|RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    synchronized void fence(Claim claim){require(state==State.CLAIMED&&start.equals(claim)&&access!=null,"Actual RV64 protected bootstrap claim unavailable");VarHandle.fullFence();}
    private long extent(Claim claim,Region region,long offset,int bytes){require(state==State.CLAIMED&&start.equals(claim)&&access!=null&&region.allocation().equals(allocation)&&offset>=0&&bytes>0&&offset<=region.bytes()-bytes,"Unadmitted protected mapping read/write");long at=Math.addExact(region.address().subtract(allocation.base()).longValueExact(),offset);require(at>=0&&at<=allocation.mappedBytes()-bytes,"Actual RV64 mapping address extent differs");return at;}
    synchronized void finishLocal(Claim claim,Publication publication,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{require(state==State.CLAIMED&&start.equals(claim),"Actual RV64 publication claim differs");try{fence(claim);observe(check);authority.verifyLocalPublication(request,reservation,actual,claim,publication);state=State.LOCALLY_PUBLISHED;}catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}}
    /** Reserve exact common-ledger fields in the actual file-backed local view. */
    synchronized <T>R8NativeLedgerReservationAccess.Result<T> mutateLedger(R8NativeBootstrapHeap.LocalLedgerTransaction tx,R8NativeLedgerReservationAccess.Mutation<T> mutation,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(tx);Objects.requireNonNull(mutation);Objects.requireNonNull(check);
        require(state==State.LOCALLY_PUBLISHED&&access!=null&&R8NativeLedgerReservationAccess.firstTransaction(ledgerMutations,tx)&&allocation.equals(tx.allocation()),"Actual published local RV64 ledger mutation unavailable");
        try{
            observe(check);authority.verifyLocalLedgerTransaction(request,reservation,actual,tx);ledgerMutations.put(tx.kind(),tx.evidence());
            R8NativeLedgerReservationAccess.Result<T> result=R8NativeLedgerReservationAccess.perform(tx,allocation,mutation,check,access::read,this::writeLocal);
            observe(check);authority.verifyLocalLedgerTransaction(request,reservation,actual,tx);
            return result;
        }catch(IOException|RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    synchronized void hold()throws R8ExecutionGuard.GuardFailure{if(state==State.RETIRED||state==State.UNKNOWN)return;state=State.UNKNOWN;authority.holdUnknown(request,reservation,custody());}

    /** Deterministic scoped close or NIO reference relinquishment only after actual all-peer retirement. */
    synchronized Retirement retire(Ref retirement,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.ALLOCATED||state==State.LOCALLY_PUBLISHED,"Actual RV64 mapping retirement requires known state");Objects.requireNonNull(retirement);
        try{
            observe(check);authority.verifyRetirement(request,reservation,actual,retirement);pendingRetirement=retirement;state=State.RETIRING;access.force();boolean deterministic=access.releaseLocal();require(deterministic==(host.actual().route()==Route.SCOPED_FOREIGN_MEMORY),"Actual selected mapping close semantics differ");access=null;
            List<Vma> remaining=views(request,file,check);if(!remaining.isEmpty()){
                require(!deterministic&&remaining.size()==1&&sameView(remaining.get(0),actual.address(),actual.mappedBytes()),"Actual deterministic or exclusive former mapping retirement unresolved");state=State.WAITING_LOCAL_VIEW;return Retirement.PENDING_LOCAL_VIEW;
            }
            unmapped=true;return settleRetirement(check);
        }catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    /** No unmap request or retry here, only readback of the previously relinquished NIO view. */
    synchronized Retirement observeRetirement(R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.WAITING_LOCAL_VIEW&&pendingRetirement!=null&&access==null,"Actual NIO retirement is not awaiting local view disappearance");
        try{
            check.check();verifyRoot(request,host,directory);require(file.sameFile(observeFile(request,host,directory,slot,actual.mappedBytes())),"Actual retiring RV64 backing file changed");
            List<Vma> remaining=views(request,file,check);if(!remaining.isEmpty()){require(remaining.size()==1&&sameView(remaining.get(0),actual.address(),actual.mappedBytes()),"Unadmitted additional local mapping while awaiting retirement");return Retirement.PENDING_LOCAL_VIEW;}
            unmapped=true;return settleRetirement(check);
        }catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    private Retirement settleRetirement(R8SymbolJson.Checkpoint check)throws IOException,R8ExecutionGuard.GuardFailure{
        require(unmapped&&pendingRetirement!=null,"Actual local mapping disappearance unavailable");verifyRoot(request,host,directory);require(file.sameFile(observeFile(request,host,directory,slot,actual.mappedBytes()))&&channel.size()==actual.mappedBytes(),"Actual retiring file identity differs");
        channel.force(true);String digest=authority.hashFile(request,reservation,channel,false,check);MeteredWrite terminal=Objects.requireNonNull(authority.finalWrite(request,reservation,actual,pendingRetirement,digest));verifyWrite(request,reservation,actual,terminal,digest,initial);authority.verifyFinalWrite(request,reservation,actual,initial,terminal,pendingRetirement);
        channel.close();closed=true;require(file.sameFile(observeFile(request,host,directory,slot,actual.mappedBytes())),"Actual file identity changed before removal");
        directory.deleteFile(slot);try{directory.getFileAttributeView(slot,BasicFileAttributeView.class,NOFOLLOW).readAttributes();throw invalid("Actual fresh mapping file still exists after removal");}catch(NoSuchFileException absent){require(Files.notExists(request.freshFile(),NOFOLLOW),"Actual file removal path observation unavailable");removed=true;}
        verifyRoot(request,host,directory);directory.close();authority.release(request,reservation,actual,commit,initial,terminal,pendingRetirement,custody());state=State.RETIRED;return Retirement.RETIRED;
    }
    private Custody custody(){return new Custody(actual.file(),actual.fileIdentity(),actual.address(),actual.mappedBytes(),true,unmapped,closed,removed);}
    private R8ExecutionGuard.GuardFailure unresolved(Throwable cause){state=State.UNKNOWN;var error=unavailable("Actual RV64 protected mapping custody unresolved",true);error.addSuppressed(cause);try{authority.holdUnknown(request,reservation,custody());}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){error.addSuppressed(hold);}return error;}
    private void observe(R8SymbolJson.Checkpoint check)throws IOException{check.check();verifyRoot(request,host,directory);require(access!=null&&channel.isOpen()&&channel.size()==actual.mappedBytes()&&file.sameFile(observeFile(request,host,directory,slot,actual.mappedBytes()))&&exactView(request,file,actual.mappedBytes(),check).base().equals(actual.address()),"Actual local RV64 mapping identity differs");}

    private static PreparedHost host(Request request,R8SymbolJson.Checkpoint check)throws IOException,ReflectiveOperationException{
        R8Policy.Grant grant=request.binding().grant();require(grant.host()==R8Product.Host.LINUX&&grant.target()==R8Product.Target.T_LR&&(request.action()==R8Policy.Action.EXECUTE||request.action()==R8Policy.Action.VERIFY),"Actual RV64 native authorization required");grant.require(request.action());grant.require(R8Policy.Action.WRITE_STAGING);
        require(System.getProperty("os.name","").startsWith("Linux")&&System.getProperty("os.arch","").equals("riscv64")&&Runtime.version().feature()==17&&request.hostFacts().nativeArchitecture()==R8HostProviders.Architecture.RISCV64&&request.hostFacts().controlArchitecture()==R8HostProviders.Architecture.RISCV64&&Files.getFileStore(PROC).type().equals("proc"),"Actual native Linux RV64 Java17/procfs route unavailable");
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,request.approvedRoot(),true);grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,request.freshFile(),false);require(request.freshFile().getParent().equals(request.approvedRoot())&&Files.notExists(request.freshFile(),NOFOLLOW),"Actual fresh protected mapping path unavailable");
        require(request.maximumCharge()<=grant.profile().cap("native_heap")&&request.maximumWrites()<=grant.profile().cap("filesystem_write_bytes")&&request.maximumIo()<=grant.profile().cap("io_bytes")&&grant.profile().cap("per_path_file_count")>0&&grant.profile().cap("total_file_count")>0,"Actual mapping limits exceed selected resource profile");
        var pin=request.jdkRelease();require(pin.path().equals(Path.of(System.getProperty("java.home"),"release").toRealPath())&&pin.sizeBytes()<=grant.profile().cap("per_file_bytes"),"Actual selected RV64 JDK release identity differs");byte[] release=R8FileIdentity.read(pin.path(),pin.sizeBytes());require(release.length==pin.sizeBytes()&&Archive.sha256(release).equals(pin.sha256()),"Actual pinned JDK release differs");
        long uid=filesystemUid(request);FileKey root=key(request.approvedRoot());require(root.uid()==uid&&(root.mode()&0177777)==0040700,"Actual RV64 mapping root is not owner-private");int page=pageSize(request);
        Route route;Method factory=null;if(ModuleLayer.boot().findModule("jdk.incubator.foreign").isPresent()){
            Class<?> implementation=Class.forName("aic.R8RiscvScopedFileMapping",true,R8RiscvProtectedMapping.class.getClassLoader());implementation.getDeclaredMethod("preflight").invoke(null);factory=implementation.getDeclaredMethod("open",Path.class,long.class);route=Route.SCOPED_FOREIGN_MEMORY;
        }else route=Route.NIO_RETAINED_VIEW;
        check.check();return new PreparedHost(new HostObservation(ProcessHandle.current().pid(),generation(),uid,page,root.identity(),pin.sha256(),route),root,factory);
    }
    private static LocalAccess scoped(Method factory,Path file,long bytes)throws ReflectiveOperationException,IOException{try{return (LocalAccess)factory.invoke(null,file,bytes);}catch(InvocationTargetException failure){Throwable cause=failure.getCause();if(cause instanceof IOException io)throw io;if(cause instanceof RuntimeException runtime)throw runtime;throw failure;}}
    private static SecureDirectoryStream<Path> openDirectory(Path path,FileKey root)throws IOException{
        DirectoryStream<Path> opened=Files.newDirectoryStream(path);if(!(opened instanceof SecureDirectoryStream<?> secure)){opened.close();throw invalid("Actual descriptor-relative RV64 directory operations unavailable");}
        @SuppressWarnings("unchecked") SecureDirectoryStream<Path> result=(SecureDirectoryStream<Path>)secure;
        try{require(result.getFileAttributeView(BasicFileAttributeView.class).readAttributes().fileKey().equals(root.basicKey()),"Actual opened protected directory identity differs");return result;}
        catch(IOException|RuntimeException failure){result.close();throw failure;}
    }
    private static void verifyRoot(Request request,PreparedHost host,SecureDirectoryStream<Path> directory)throws IOException{FileKey current=key(request.approvedRoot());require(ProcessHandle.current().pid()==host.actual().pid()&&generation().equals(host.actual().generation())&&host.root().sameFile(current)&&current.uid()==host.actual().filesystemUid()&&(current.mode()&0177777)==0040700&&directory.getFileAttributeView(BasicFileAttributeView.class).readAttributes().fileKey().equals(host.root().basicKey()),"Actual RV64 protected root/process generation differs");}
    private static FileKey observeFile(Request request,PreparedHost host,SecureDirectoryStream<Path> directory,Path slot,long size)throws IOException{
        verifyRoot(request,host,directory);BasicFileAttributes relative=directory.getFileAttributeView(slot,BasicFileAttributeView.class,NOFOLLOW).readAttributes();FileKey file=key(request.freshFile());require(relative.isRegularFile()&&!relative.isSymbolicLink()&&relative.fileKey().equals(file.basicKey())&&relative.size()==size&&file.size()==size&&file.uid()==host.actual().filesystemUid()&&file.links()==1&&(file.mode()&0177777)==0100600,"Actual owner-only fresh backing file identity/extent differs");return file;
    }
    private static FileKey key(Path path)throws IOException{Map<String,Object> a=Files.readAttributes(path,"unix:dev,ino,size,uid,mode,nlink",NOFOLLOW);BasicFileAttributes b=Files.readAttributes(path,BasicFileAttributes.class,NOFOLLOW);Object fileKey=b.fileKey();require(fileKey!=null&&!b.isSymbolicLink(),"Actual RV64 file identity unavailable");return new FileKey(((Number)a.get("dev")).longValue(),unsigned(((Number)a.get("ino")).longValue()),((Number)a.get("size")).longValue(),Integer.toUnsignedLong(((Number)a.get("uid")).intValue()),((Number)a.get("mode")).intValue(),((Number)a.get("nlink")).intValue(),R8FileIdentity.identity(path),fileKey);}
    private static void writeZero(Request request,Authority authority,Reservation reservation,FileChannel channel,long bytes,R8SymbolJson.Checkpoint check)throws IOException,R8ExecutionGuard.GuardFailure{ByteBuffer zeros=ByteBuffer.allocate(8192);long at=0;while(at<bytes){check.check();zeros.clear().limit((int)Math.min(zeros.capacity(),bytes-at));while(zeros.hasRemaining()){int n=authority.writeFile(request,reservation,channel,zeros,at);if(n<=0)throw new IOException("Actual mapping sizing write stalled");at+=n;}}}
    private static void verifyWrite(Request request,Reservation reservation,Observation actual,MeteredWrite observed,String hash,MeteredWrite initial){
        R8GuardedWriteReceipt r=observed.actual();require(r.state()==R8GuardedWriteReceipt.State.KNOWN_COMPLETE&&r.runId().equals(Json.text(request.binding().plan().identity().get("run_id")))&&r.operationId().equals(reservation.operationId())&&r.actionId().equals(reservation.actionId())&&r.leaseId().equals(reservation.leaseId())&&r.slotId().equals(reservation.slotId())&&r.producerGuardIdentity().equals(request.binding().guardIdentity())&&r.path().equals(actual.file())&&actual.fileIdentity().equals(r.fileEntryIdentity())&&r.allocatedBytes()!=null&&r.cumulativeCreatedEntries()==1&&r.finalFileBytes()!=null&&r.finalFileBytes()==actual.mappedBytes()&&hash.equals(r.finalFileSha256())&&r.physicalWriteBytes()<=reservation.maximumWrites()&&r.physicalWriteOperations()>0&&observed.actualCumulativeIoBytes()<=reservation.maximumIo(),"Actual independently metered RV64 file receipt differs");
        if(initial!=null)require(!observed.proof().equals(initial.proof())&&r.physicalWriteBytes()>=initial.actual().physicalWriteBytes()&&r.physicalWriteOperations()>=initial.actual().physicalWriteOperations()&&observed.actualCumulativeIoBytes()>=Math.addExact(initial.actualCumulativeIoBytes(),actual.mappedBytes()),"Actual cumulative RV64 write/IO receipt regressed, omitted final readback or reused receipt");
    }
    private static byte[] proc(Request request,Path file)throws IOException{long bound=request.binding().grant().profile().cap("per_file_bytes");require(bound>0&&bound<Integer.MAX_VALUE-8L,"Actual proc read bound unavailable");try(InputStream in=Files.newInputStream(file)){byte[] bytes=in.readNBytes(Math.toIntExact(bound+1));require(bytes.length<=bound,"Actual proc metadata exceeds approved read bound");return bytes;}}
    private static long filesystemUid(Request request)throws IOException{for(String line:new String(proc(request,Path.of("/proc/self/status")),StandardCharsets.UTF_8).split("\\n"))if(line.startsWith("Uid:")){String[] fields=line.substring(4).trim().split("\\s+");require(fields.length==4,"Actual proc UID record differs");return Long.parseUnsignedLong(fields[3]);}throw invalid("Actual filesystem UID unavailable");}
    private static int pageSize(Request request)throws IOException{byte[] bytes=proc(request,Path.of("/proc/self/auxv"));require(bytes.length>0&&bytes.length%16==0,"Actual RV64 LP64 auxiliary vector geometry differs");ByteBuffer b=ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);Integer page=null;boolean terminated=false;while(b.hasRemaining()){long type=b.getLong(),value=b.getLong();if(type==0){terminated=true;break;}if(type==6){require(page==null&&value>=4096&&value<=Integer.MAX_VALUE&&(value&(value-1))==0,"Actual RV64 page size invalid");page=(int)value;}}require(terminated&&page!=null,"Actual RV64 AT_PAGESZ observation unavailable");return page;}
    private static List<Vma> views(Request request,FileKey key,R8SymbolJson.Checkpoint check)throws IOException{List<Vma> rows=new ArrayList<>();for(String line:new String(proc(request,MAPS),StandardCharsets.UTF_8).split("\\n")){check.check();if(line.isEmpty())continue;String[] fields=line.trim().split("\\s+",6);require(fields.length>=5,"Malformed actual proc mapping record");String[] range=fields[0].split("-",2),dev=fields[3].split(":",2);require(range.length==2&&dev.length==2,"Malformed actual proc address/device");Vma row=new Vma(new BigInteger(range[0],16),new BigInteger(range[1],16),fields[1],new BigInteger(fields[2],16),Long.parseLong(dev[0],16),Long.parseLong(dev[1],16),new BigInteger(fields[4]));require(row.base().signum()>=0&&row.upper().compareTo(row.base())>0&&row.upper().compareTo(MAX)<=0,"Actual proc mapping range invalid");if(row.sameFile(key))rows.add(row);}return List.copyOf(rows);}
    private static Vma exactView(Request request,FileKey key,long bytes,R8SymbolJson.Checkpoint check)throws IOException{List<Vma> rows=views(request,key,check);require(rows.size()==1&&sameView(rows.get(0),rows.get(0).base(),bytes),"Actual unique shared RW-NX fresh-file mapping differs");return rows.get(0);}
    private static boolean sameView(Vma row,BigInteger address,long bytes){return row.base().equals(address)&&row.upper().equals(end(address,bytes))&&row.permissions().equals("rw-s")&&row.offset().signum()==0;}
    private static long major(long dev){return ((dev>>>8)&0xfffL)|((dev>>>32)&0xfffff000L);}
    private static long minor(long dev){return (dev&0xffL)|((dev>>>12)&0xffffff00L);}
    private static String generation(){return ProcessHandle.current().info().startInstant().orElseThrow(()->invalid("Actual mapping owner generation unavailable")).toString();}
    private static BigInteger unsigned(long value){return new BigInteger(Long.toUnsignedString(value));}
    private static BigInteger end(BigInteger base,long bytes){BigInteger end=base.add(BigInteger.valueOf(bytes));require(end.compareTo(MAX)<=0,"Actual mapping extent overflow");return end;}
    private static long round(long bytes,int page){return Math.multiplyExact(Math.floorDiv(Math.addExact(bytes,page-1L),page),(long)page);}
    private static void text(String value){require(value!=null&&!value.isBlank()&&value.indexOf(0)<0,"Actual RV64 protected identity unavailable");}
    private static AicException invalid(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean ok,String reason){if(!ok)throw invalid(reason);}
    private static R8ExecutionGuard.GuardFailure unavailable(String reason,boolean uncertain){return new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE",reason,uncertain);}
}
