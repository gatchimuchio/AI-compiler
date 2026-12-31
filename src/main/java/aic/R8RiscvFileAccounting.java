package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeMappingAuthorities.FileAccounting;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ProtectedNativeManagedPlan.LeaseIdentity;

import java.io.IOException;
import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/** Controller-owned named backing effects charged to the same run-wide budget as the native lease. */
final class R8RiscvFileAccounting implements FileAccounting {
    private static final LinkOption NOFOLLOW=LinkOption.NOFOLLOW_LINKS;
    private static final String WRITES="filesystem_write_bytes",IO="io_bytes";
    private enum State { RESERVED, CREATING, OPEN, INITIAL, TERMINAL, RELEASED, CANCELLED, UNKNOWN }

    private final R8GuardSupervisor supervisor;
    private final R8Budget budget;
    private final Binding binding;
    private final LeaseIdentity lease;
    private final Map<Path,Entry> entries=new LinkedHashMap<>();

    private static final class Entry {
        final Slot slot;
        final R8RiscvProtectedMapping.Request request;
        final long extent;
        final Ref heapReservation;
        final String rootIdentity;
        final Set<String> coveringRoots;
        final R8Budget.Reservation bytes;
        final R8Budget.FileReservation file;
        State state=State.RESERVED;
        FileChannel channel;
        String fileIdentity,initialHash,finalHash;
        long writes,writeOperations,io,created;
        boolean fileSettled,bytesSettled;
        R8RiscvProtectedMapping.MeteredWrite initial,terminal;
        Ref retirement;
        Entry(Slot slot,R8RiscvProtectedMapping.Request request,long extent,Ref heapReservation,String rootIdentity,
              Set<String> coveringRoots,R8Budget.Reservation bytes,R8Budget.FileReservation file){
            this.slot=slot;this.request=request;this.extent=extent;this.heapReservation=heapReservation;
            this.rootIdentity=rootIdentity;this.coveringRoots=coveringRoots;this.bytes=bytes;this.file=file;
        }
    }

    R8RiscvFileAccounting(R8GuardSupervisor supervisor,R8Budget budget,Binding binding,LeaseIdentity lease){
        this.supervisor=Objects.requireNonNull(supervisor);this.budget=Objects.requireNonNull(budget);
        this.binding=Objects.requireNonNull(binding);this.lease=Objects.requireNonNull(lease);
        require(binding.grant().target()==R8Product.Target.T_LR&&binding.grant().host()==R8Product.Host.LINUX
                &&binding.grant().profile()==budget.profile()&&lease.action().equals(binding.plan().ref()),"Actual common RV64 file authority differs");
    }

    @Override public synchronized Slot reserve(Binding b,LeaseIdentity l,R8RiscvProtectedMapping.Request r,long bytes,Ref heapReservation){
        own(b,l);localOnly();
        require(r.binding()==binding&&bytes>0&&bytes<=r.maximumWrites()&&Math.multiplyExact(bytes,3)<=r.maximumIo()
                &&r.freshFile().getParent().equals(r.approvedRoot())&&Files.notExists(r.freshFile(),NOFOLLOW)&&!entries.containsKey(r.freshFile()),"Actual fresh RV64 file reservation differs");
        supervisor.verifyControllerNativeProof(heapReservation);
        Map<String,Object> heap=supervisor.readNativeAdmissionContent(heapReservation);
        require("ACTUAL_NATIVE_BOOTSTRAP_HEAP_RESERVATION".equals(heap.get("kind"))&&lease.leaseId().equals(heap.get("lease_id"))
                &&binding.plan().identity().equals(heap.get("identity"))&&Long.toString(bytes).equals(heap.get("rounded_bytes")),"Actual RV64 file reservation lacks its matching heap hold");
        Set<String> roots=b.grant().coveringRootIdentities(R8Policy.RootAccess.CREATE_PRIVATE,r.freshFile(),false);
        String rootIdentity=R8FileIdentity.identity(r.approvedRoot());
        require(r.maximumWrites()<=budget.profile().cap(WRITES)&&r.maximumIo()<=budget.profile().cap(IO),"Actual requested RV64 common file quota differs");
        R8Budget.Reservation transfer;
        R8Budget.FileReservation creation;
        synchronized(budget){
            transfer=budget.reserve(Map.of(WRITES,r.maximumWrites(),IO,r.maximumIo()),BigDecimal.ZERO);
            try{creation=budget.reserveFileEntries(roots,1);}
            catch(RuntimeException failure){budget.settle(transfer,R8Budget.Settlement.PROVEN_UNSENT,BigDecimal.ZERO);throw failure;}
        }
        try{
            Ref reservation=supervisor.retainMetadata("rv64-backing-file-reserve",Json.obj("kind","ACTUAL_RV64_BACKING_FILE_RESERVATION",
                    "identity",binding.plan().identity(),"lease",lease.wire(),"heap_reservation_ref",heapReservation.wire(),
                    "path",r.freshFile().toString(),"approved_root",r.approvedRoot().toString(),"root_identity",rootIdentity,
                    "covering_roots",roots.stream().sorted().toList(),"entry_allowance","1","file_extent",Long.toString(bytes),
                    "maximum_writes",Long.toString(r.maximumWrites()),"maximum_io",Long.toString(r.maximumIo()),"actual_common_budget_reserved",true));
            Slot slot=new Slot(reservation,l.operationId(),l.action().artifactId(),l.leaseId(),r.freshFile().getFileName().toString(),r.freshFile(),r.maximumWrites(),r.maximumIo());
            entries.put(slot.file(),new Entry(slot,r,bytes,heapReservation,rootIdentity,roots,transfer,creation));
            return slot;
        }catch(RuntimeException failure){
            synchronized(budget){budget.settleFileEntries(creation,R8Budget.Settlement.PROVEN_UNSENT);budget.settle(transfer,R8Budget.Settlement.PROVEN_UNSENT,BigDecimal.ZERO);}
            throw failure;
        }
    }

    @Override public synchronized void verifyReservation(Binding b,LeaseIdentity l,R8RiscvProtectedMapping.Request r,Slot slot,long bytes){
        Entry e=entry(b,l,slot);localOnly();root(e);
        require(e.request==r&&e.extent==bytes&&e.state==State.RESERVED,"Actual RV64 file reservation is no longer fresh");
    }

    @Override public synchronized FileChannel create(Binding b,LeaseIdentity l,Slot slot,SecureDirectoryStream<Path> directory)throws IOException{
        Entry e=entry(b,l,slot);localOnly();root(e);
        require(e.state==State.RESERVED&&e.created==0&&directory.getFileAttributeView(BasicFileAttributeView.class).readAttributes().fileKey()
                .equals(Files.readAttributes(e.request.approvedRoot(),BasicFileAttributes.class,NOFOLLOW).fileKey()),"Actual RV64 backing directory descriptor differs");
        e.state=State.CREATING;
        SeekableByteChannel created;
        try{created=directory.newByteChannel(Path.of(slot.slotId()),Set.of(StandardOpenOption.CREATE_NEW,StandardOpenOption.READ,StandardOpenOption.WRITE,NOFOLLOW),
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));}
        catch(FileAlreadyExistsException collision){e.state=State.RESERVED;throw collision;}
        // A successful exclusive creation is charged before any later inspection or write can fail.
        budget.consumeFileEntries(e.file,1);e.created=1;
        require(created instanceof FileChannel,"Actual secure RV64 named backing has no file channel");
        e.channel=(FileChannel)created;e.fileIdentity=R8FileIdentity.identity(slot.file());
        verifyOpen(e,e.channel,false);require(e.channel.size()==0,"Actual exclusively created RV64 file is not empty");
        e.state=State.OPEN;return e.channel;
    }

    @Override public synchronized int write(Binding b,LeaseIdentity l,Slot slot,FileChannel channel,ByteBuffer buffer,long offset)throws IOException{
        Entry e=entry(b,l,slot);localOnly();verifyOpen(e,channel,e.state==State.INITIAL);
        int requested=buffer.remaining();
        require((e.state==State.OPEN||e.state==State.INITIAL)&&e.finalHash==null&&requested>0&&offset>=0&&offset<=e.extent-requested,"Actual RV64 write outside the held file extent");
        long reservedReadback=e.state==State.OPEN?Math.multiplyExact(e.extent,2):e.extent;
        // Initial and terminal readbacks remain funded even after a short or repeated local write.
        if(requested>slot.maximumWrites()-e.writes||requested>slot.maximumIo()-e.io-reservedReadback)
            throw new AicException("E_LIMIT","RV64 backing file write exceeds held common allowance");
        int position=buffer.position();
        int n=channel.write(buffer,offset);
        if(n<0||n>requested||buffer.position()-position!=n)throw new IOException("Actual RV64 file write return differs");
        e.writeOperations=Math.incrementExact(e.writeOperations);
        if(n>0){
            // The actual returned byte count, including short writes, is the charge.
            synchronized(budget){budget.consume(e.bytes,WRITES,n);budget.consume(e.bytes,IO,n);}
            e.writes+=n;e.io+=n;
        }
        return n;
    }

    @Override public synchronized String readback(Binding b,LeaseIdentity l,Slot slot,FileChannel channel,boolean requireZero,R8SymbolJson.Checkpoint check)throws IOException{
        Entry e=entry(b,l,slot);localOnly();verifyOpen(e,channel,true);
        require(requireZero?e.state==State.OPEN&&e.initialHash==null:e.state==State.INITIAL&&e.finalHash==null,"Actual RV64 file readback attempted out of sequence");
        require(e.extent<=slot.maximumIo()-e.io,"Actual RV64 readback exceeds held common allowance");
        MessageDigest hash=digest();ByteBuffer data=ByteBuffer.allocate(8192);
        for(long at=0;at<e.extent;){
            check.check();data.clear().limit((int)Math.min(data.capacity(),e.extent-at));
            int n=channel.read(data,at);
            if(n<=0||n!=data.position())throw new IOException("Actual RV64 file readback returned an incomplete extent");
            budget.consume(e.bytes,IO,n);e.io+=n;
            if(requireZero)for(int i=0;i<n;i++)require(data.array()[i]==0,"Actual newly allocated RV64 backing contains nonzero bytes");
            hash.update(data.array(),0,n);at+=n;
        }
        verifyOpen(e,channel,true);
        String value=HexFormat.of().formatHex(hash.digest());if(requireZero)e.initialHash=value;else e.finalHash=value;
        return value;
    }

    @Override public synchronized R8RiscvProtectedMapping.MeteredWrite initial(Binding b,LeaseIdentity l,Slot slot,R8RiscvProtectedMapping.Observation actual){
        Entry e=entry(b,l,slot);localOnly();observe(e,actual);
        require(e.state==State.OPEN&&e.initialHash!=null&&e.initialHash.equals(actual.initialSha256())&&e.writes==e.extent&&e.io==Math.multiplyExact(e.extent,2),"Actual RV64 initial file transfer history differs");
        e.initial=receipt(e,actual,e.initialHash,null);e.state=State.INITIAL;return e.initial;
    }

    @Override public synchronized void verifyInitial(Binding b,LeaseIdentity l,Slot slot,R8RiscvProtectedMapping.Observation actual,R8RiscvProtectedMapping.MeteredWrite initial){
        Entry e=entry(b,l,slot);observe(e,actual);
        require(initial!=null&&initial.equals(e.initial)&&initial.actual().finalFileSha256().equals(e.initialHash),"Actual RV64 initial file receipt differs");
        supervisor.verifyControllerNativeProof(initial.proof());
    }

    @Override public synchronized R8RiscvProtectedMapping.MeteredWrite terminal(Binding b,LeaseIdentity l,Slot slot,R8RiscvProtectedMapping.Observation actual,Ref retirement,String sha256){
        Entry e=entry(b,l,slot);localOnly();observe(e,actual);supervisor.verifyControllerNativeProof(retirement);
        Map<String,Object> proof=supervisor.readNativeAdmissionContent(retirement);
        require(e.state==State.INITIAL&&sha256.equals(e.finalHash)&&e.initial!=null&&"ACTUAL_NATIVE_BOOTSTRAP_MAPPING_RETIREMENT".equals(proof.get("kind"))
                &&Boolean.TRUE.equals(proof.get("local_only_never_delegated"))&&Boolean.TRUE.equals(proof.get("all_references_retired"))
                &&lease.leaseId().equals(proof.get("lease_id"))&&binding.plan().identity().equals(proof.get("identity")),"Actual RV64 file retirement lacks complete controller-local IO history");
        e.retirement=retirement;e.terminal=receipt(e,actual,sha256,retirement);e.state=State.TERMINAL;return e.terminal;
    }

    @Override public synchronized void verifyTerminal(Binding b,LeaseIdentity l,Slot slot,R8RiscvProtectedMapping.Observation actual,R8RiscvProtectedMapping.MeteredWrite prior,R8RiscvProtectedMapping.MeteredWrite terminal,Ref retirement){
        Entry e=entry(b,l,slot);verifyInitial(b,l,slot,actual,prior);
        require(e.state==State.TERMINAL&&terminal.equals(e.terminal)&&retirement.equals(e.retirement)&&e.finalHash.equals(terminal.actual().finalFileSha256()),"Actual RV64 terminal file receipt differs");
        supervisor.verifyControllerNativeProof(terminal.proof());
    }

    @Override public synchronized void cancelUnstarted(Binding b,LeaseIdentity l,Slot slot){
        Entry e=entry(b,l,slot);require(e.state==State.RESERVED&&e.created==0&&e.writes==0&&e.io==0,"Actual RV64 file creation may have started");
        supervisor.retainMetadata("rv64-backing-file-unused",Json.obj("kind","ACTUAL_RV64_BACKING_FILE_UNUSED","lease",lease.wire(),"reservation_ref",slot.evidence().wire(),"actual_file_creation_unstarted",true));
        settle(e,R8Budget.Settlement.PROVEN_UNSENT);e.state=State.CANCELLED;
    }

    @Override public synchronized void holdUnknown(Binding b,LeaseIdentity l,Slot slot,R8RiscvProtectedMapping.Custody actual){
        Entry e=entry(b,l,slot);if(e.state==State.UNKNOWN)return;
        require(e.state!=State.RELEASED&&e.state!=State.CANCELLED,"Settled RV64 file cannot become unresolved");
        e.state=State.UNKNOWN;
        // Retain held counters even if retaining the explanatory evidence is itself unavailable.
        settle(e,R8Budget.Settlement.UNKNOWN);
        supervisor.retainMetadata("rv64-backing-file-unknown",Json.obj("kind","ACTUAL_RV64_BACKING_FILE_UNKNOWN","lease",lease.wire(),"reservation_ref",slot.evidence().wire(),
                "known_created_entries",Long.toString(e.created),"known_write_bytes",Long.toString(e.writes),"known_io_bytes",Long.toString(e.io),"actual_file_identity",actual.fileIdentity(),
                "view_observed",actual.viewObserved(),"view_released",actual.viewReleased(),"channel_closed",actual.channelClosed(),"file_removed",actual.fileRemoved()));
    }

    @Override public synchronized void release(Binding b,LeaseIdentity l,Slot slot,R8RiscvProtectedMapping.MeteredWrite initial,R8RiscvProtectedMapping.MeteredWrite terminal,Ref retirement,R8RiscvProtectedMapping.Custody released){
        Entry e=entry(b,l,slot);root(e);
        require(e.state==State.TERMINAL&&e.initial.equals(initial)&&e.terminal.equals(terminal)&&e.retirement.equals(retirement)&&e.channel!=null&&!e.channel.isOpen()
                &&slot.file().equals(released.file())&&e.fileIdentity.equals(released.fileIdentity())&&released.mappedBytes()==e.extent&&released.viewObserved()&&released.viewReleased()&&released.channelClosed()&&released.fileRemoved()
                &&Files.notExists(slot.file(),NOFOLLOW),"Actual RV64 file/view release incomplete");
        supervisor.retainMetadata("rv64-backing-file-release",Json.obj("kind","ACTUAL_RV64_BACKING_FILE_RELEASE","lease",lease.wire(),"reservation_ref",slot.evidence().wire(),"initial_ref",initial.proof().wire(),"terminal_ref",terminal.proof().wire(),"retirement_ref",retirement.wire(),"actual_file_absent",true,"actual_channel_closed",true));
        settle(e,R8Budget.Settlement.KNOWN_COMPLETE);e.state=State.RELEASED;
    }

    private R8RiscvProtectedMapping.MeteredWrite receipt(Entry e,R8RiscvProtectedMapping.Observation actual,String sha256,Ref retirement){
        String id=UUID.randomUUID().toString();
        // The independently reobserved mapping/file extent is the allocated file extent. Disk block occupancy is not inferred.
        R8GuardedWriteReceipt receipt=new R8GuardedWriteReceipt(lease.runId(),lease.operationId(),lease.action().artifactId(),lease.leaseId(),e.slot.slotId(),e.slot.file(),e.fileIdentity,e.extent,e.writeOperations,e.writes,e.created,e.extent,sha256,R8GuardedWriteReceipt.State.KNOWN_COMPLETE,lease.guardIdentity(),id);
        Ref proof=supervisor.retainMetadata("rv64-backing-file-observation",Json.obj("kind","ACTUAL_RV64_BACKING_FILE_OBSERVATION","identity",binding.plan().identity(),"lease",lease.wire(),"reservation_ref",e.slot.evidence().wire(),
                "prior_ref",e.initial==null?null:e.initial.proof().wire(),"retirement_ref",retirement==null?null:retirement.wire(),"actual_write",receipt.evidence(),"actual_cumulative_io_bytes",Long.toString(e.io),"actual_mapping_identity",actual.sharedBackingIdentity(),
                "write_count_source","ACTUAL_BOUNDED_FILE_CHANNEL_RETURNS","read_count_source","ACTUAL_BOUNDED_FILE_CHANNEL_RETURNS","allocated_extent_source","INDEPENDENTLY_REOBSERVED_FILE_AND_MAPPING_EXTENT"));
        return new R8RiscvProtectedMapping.MeteredWrite(proof,receipt,e.io);
    }

    private void settle(Entry e,R8Budget.Settlement mode){synchronized(budget){
        if(!e.fileSettled){budget.settleFileEntries(e.file,mode);e.fileSettled=true;}
        if(!e.bytesSettled){budget.settle(e.bytes,mode,mode==R8Budget.Settlement.UNKNOWN?null:BigDecimal.ZERO);e.bytesSettled=true;}
    }}
    private void own(Binding b,LeaseIdentity l){require(b==binding&&l.equals(lease),"Foreign RV64 common file authority scope");}
    private Entry entry(Binding b,LeaseIdentity l,Slot slot){own(b,l);Entry e=entries.get(slot.file());require(e!=null&&e.slot==slot,"Foreign RV64 file reservation");supervisor.verifyControllerNativeProof(slot.evidence());return e;}
    private void root(Entry e){require(e.rootIdentity.equals(R8FileIdentity.identity(e.request.approvedRoot())),"Actual RV64 private root identity differs");}
    private void localOnly(){var actors=supervisor.nativeActorAuthority().ledger().snapshot();require(lease.runId().equals(actors.runId())&&!actors.nativeDelegated()&&!actors.unresolved()&&actors.actors().stream().noneMatch(row->row.actor().admission().intent().domain()==R8ActorLedger.Domain.NATIVE),"Actual independent accounting for a delegated RV64 mapped file is unavailable");}
    private void verifyOpen(Entry e,FileChannel channel,boolean full)throws IOException{
        root(e);require(channel!=null&&e.channel==channel&&channel.isOpen()&&e.created==1&&e.fileIdentity.equals(R8FileIdentity.identity(e.slot.file())),"Actual metered RV64 file occurrence differs");
        var attrs=Files.readAttributes(e.slot.file(),"unix:mode,nlink,size",NOFOLLOW);
        long size=((Number)attrs.get("size")).longValue();
        require((((Number)attrs.get("mode")).intValue()&0177777)==0100600&&((Number)attrs.get("nlink")).intValue()==1&&size==channel.size()&&size<=e.extent&&(!full||size==e.extent),"Actual metered RV64 file identity or extent differs");
    }
    private void observe(Entry e,R8RiscvProtectedMapping.Observation actual){
        try{verifyOpen(e,e.channel,true);}
        catch(IOException failure){AicException error=new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual RV64 file readback identity unavailable");error.addSuppressed(failure);throw error;}
        require(actual.file().equals(e.slot.file())&&actual.fileIdentity().equals(e.fileIdentity)&&actual.mappedBytes()==e.extent,"Actual RV64 mapped file receipt identity differs");
    }
    private static MessageDigest digest(){try{return MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException impossible){throw new IllegalStateException(impossible);}}
    private static void require(boolean condition,String message){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
