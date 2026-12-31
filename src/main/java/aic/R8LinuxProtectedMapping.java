package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeLedgerBootstrap.Claim;
import aic.R8NativeLedgerBootstrap.Publication;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.io.IOException;
import java.io.InputStream;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.lang.invoke.VarHandle;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import jdk.incubator.foreign.CLinker;
import jdk.incubator.foreign.FunctionDescriptor;
import jdk.incubator.foreign.MemoryAddress;
import jdk.incubator.foreign.MemoryLayout;
import jdk.incubator.foreign.MemorySegment;
import jdk.incubator.foreign.ResourceScope;

/** Actual local Linux LP64 supervisor mapping for the protected shared-runtime bootstrap. */
final class R8LinuxProtectedMapping {
    // Linux UAPI memfd.h/fcntl.h, fixed LP64 mmap/fallocate ABI; /proc maps provides independent local VMA readback.
    // https://docs.kernel.org/6.14/userspace-api/mfd_noexec.html
    // https://docs.kernel.org/6.18/filesystems/proc.html
    private static final int CLOEXEC=1, ALLOW_SEALING=2, NOEXEC_SEAL=8;
    private static final int F_GETFD=1, FD_CLOEXEC=1, F_ADD_SEALS=1033, F_GET_SEALS=1034;
    private static final int SIZE_AND_EXEC_SEALS=1|2|4|32;
    private static final int PROT_READ_WRITE=1|2, MAP_SHARED=1;
    private static final Path PROC=Path.of("/proc"), MAPS=Path.of("/proc/self/maps");
    private static final BigInteger MAX=BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    private enum State { ALLOCATED, CLAIMED, LOCALLY_PUBLISHED, RETIRING, UNKNOWN, RETIRED }

    record Request(Binding binding,R8Policy.Action action,Path approvedRoot,R8HostProviders.PinnedFile libc,
                   Ref actualHostAdmission,long bytes,long maximumCharge){
        Request{
            Objects.requireNonNull(binding);Objects.requireNonNull(action);Objects.requireNonNull(approvedRoot);Objects.requireNonNull(libc);Objects.requireNonNull(actualHostAdmission);
            require(bytes>0&&maximumCharge>=bytes,"Invalid protected mapping reservation request");
        }
    }
    record HostObservation(long pid,String generation,String actualArchitecture,String rootIdentity,String libcIdentity,
                           String libcSha256,String libcDevice,String libcInode,int pageBytes,Map<String,String> nativeEntryPoints){
        HostObservation{nativeEntryPoints=Map.copyOf(nativeEntryPoints);}
    }
    record Reservation(Ref receipt,long chargeId,long allocationId,long generation,long maximumCharge){
        Reservation{Objects.requireNonNull(receipt);require(chargeId>0&&allocationId>0&&generation>0&&maximumCharge>0,"Actual D20 mapping reservation unavailable");}
    }
    /** Actual observed local handle and mapping, retained only in the trusted controller. */
    record Observation(HostObservation host,int descriptor,String device,String inode,int seals,int fdFlags,BigInteger address,
                       long mappedBytes,long reservedFileBytes,String sharedBackingIdentity){
        Observation{Objects.requireNonNull(host);Objects.requireNonNull(address);require(descriptor>=0&&mappedBytes>0&&reservedFileBytes==mappedBytes&&address.signum()>0,"Actual mapped extent unavailable");}
    }
    record Committed(Ref receipt,long chargedBytes){Committed{Objects.requireNonNull(receipt);require(chargedBytes>0,"Actual D20 mapping charge unavailable");}}
    /** Retain exact possibly live handle/address when the actual preparation or retirement result is unresolved. */
    record Custody(int descriptor,BigInteger address,long mappedBytes,boolean viewObserved,boolean localViewReleased,boolean localHandleClosed){ }
    record ManagerTransfer(Path source,String device,String inode,long bytes,long address,Ref admission,int descriptor,String role){
        ManagerTransfer{Objects.requireNonNull(source);Objects.requireNonNull(admission);require(bytes>0&&address>0&&descriptor>=3&&role!=null&&!role.isBlank()&&(descriptor==3)=="COMMON_LEDGER".equals(role)&&(!"STARTUP_INPUT_BANK".equals(role)||descriptor==4),"Actual protected manager transfer extent unavailable");}
        String name(){return transferName(descriptor,role);}
        Map<String,Object> wire(){return Json.obj("device",device,"inode",inode,"bytes",Long.toString(bytes),"descriptor",Integer.toString(descriptor),"name",name());}
    }
    static String transferName(int descriptor,String role){return "COMMON_LEDGER".equals(role)?"aic-protected-ledger":"STARTUP_INPUT_BANK".equals(role)?"aic-protected-input-bank":"aic-protected-runtime-"+descriptor;}
    static boolean validTransferName(int descriptor,String name){return descriptor==3?"aic-protected-ledger".equals(name):descriptor>=4&&(name.equals("aic-protected-runtime-"+descriptor)||descriptor==4&&name.equals("aic-protected-input-bank"));}
    static void verifyTransferPopulation(List<ManagerTransfer> transfers){require(!transfers.isEmpty()&&transfers.size()<=Integer.MAX_VALUE-3,"Actual manager backing population unavailable");Set<String> identities=new HashSet<>();for(int i=0;i<transfers.size();i++){ManagerTransfer t=transfers.get(i);require(t.descriptor()==i+3&&validTransferName(t.descriptor(),t.name())&&identities.add(t.device()+":"+t.inode()),"Actual manager backing descriptor order or identity differs");}}
    record TargetView(Ref admission,Ref observed,R8ProtectedActorAuthority.NativeGate gate,String sha256){TargetView{Objects.requireNonNull(admission);Objects.requireNonNull(observed);Objects.requireNonNull(gate);require(sha256.matches("[0-9a-f]{64}"),"Actual Linux target backing digest unavailable");}}
    /** These calls belong to the installed protected controller and actual common resource ledger.
     * They must authenticate immutable scope, establish exclusive bootstrap, and meter actual backing and overhead. */
    interface Authority {
        void verifyHost(Request request,HostObservation actual)throws R8ExecutionGuard.GuardFailure;
        Reservation reserve(Request request,HostObservation actual,long roundedBytes)throws R8ExecutionGuard.GuardFailure;
        void verifyReservation(Request request,Reservation reservation,HostObservation host,long roundedBytes)throws R8ExecutionGuard.GuardFailure;
        Committed commit(Request request,Reservation reservation,Observation actual)throws R8ExecutionGuard.GuardFailure;
        void verifyCommit(Request request,Reservation reservation,Observation actual,Committed commit)throws R8ExecutionGuard.GuardFailure;
        void verifyExclusiveStart(Request request,Reservation reservation,Observation actual,Claim claim)throws R8ExecutionGuard.GuardFailure;
        void verifyLocalPublication(Request request,Reservation reservation,Observation actual,Claim claim,Publication publication)throws R8ExecutionGuard.GuardFailure;
        void verifyLocalLedgerTransaction(Request request,Reservation reservation,Observation actual,R8NativeBootstrapHeap.LocalLedgerTransaction actualTransaction)throws R8ExecutionGuard.GuardFailure;
        /** Actual proof that every shared reference/process mapping has retired, or no reference was ever delegated. */
        void verifyRetirement(Request request,Reservation reservation,Observation actual,Ref proof)throws R8ExecutionGuard.GuardFailure;
        void release(Request request,Reservation reservation,Observation actual,Committed commit,Ref retirement,Custody localRelease)throws R8ExecutionGuard.GuardFailure;
        void cancelUnstarted(Request request,Reservation reservation)throws R8ExecutionGuard.GuardFailure;
        void holdUnknown(Request request,Reservation reservation,Custody custody)throws R8ExecutionGuard.GuardFailure;
    }
    private record FileKey(long device,BigInteger inode,long size,int mode,int links){
        String dev(){return Long.toHexString(major(device))+":"+Long.toHexString(minor(device));}
    }
    private record MapLine(BigInteger lower,BigInteger upper,String permissions,BigInteger offset,long major,long minor,BigInteger inode){
        boolean contains(BigInteger address){return lower.compareTo(address)<=0&&upper.compareTo(address)>0;}
        boolean file(FileKey key){return major==R8LinuxProtectedMapping.major(key.device())&&minor==R8LinuxProtectedMapping.minor(key.device())&&inode.equals(key.inode());}
    }
    private static final class Native {
        final CLinker linker=CLinker.getInstance();final Map<String,MemoryAddress> addresses=new LinkedHashMap<>();
        final MemoryLayout I=CLinker.C_INT,L=CLinker.C_LONG,P=CLinker.C_POINTER;
        final MethodHandle page=bind("getpagesize",int.class,I,new Class<?>[]{});
        final MethodHandle memfd=bind("memfd_create",int.class,I,new Class<?>[]{MemoryAddress.class,int.class},P,I);
        final MethodHandle chmod=bind("fchmod",int.class,I,new Class<?>[]{int.class,int.class},I,I);
        final MethodHandle truncate=bind("ftruncate",int.class,I,new Class<?>[]{int.class,long.class},I,L);
        final MethodHandle fallocate=bind("fallocate",int.class,I,new Class<?>[]{int.class,int.class,long.class,long.class},I,I,L,L);
        final MethodHandle fcntlGet=bind("fcntl",int.class,I,new Class<?>[]{int.class,int.class},I,I);
        final MethodHandle fcntlSet=bind("fcntl",int.class,I,new Class<?>[]{int.class,int.class,int.class},I,I,CLinker.asVarArg(I));
        final MethodHandle mmap=bind("mmap",MemoryAddress.class,P,new Class<?>[]{MemoryAddress.class,long.class,int.class,int.class,int.class,long.class},P,L,I,I,I,L);
        final MethodHandle munmap=bind("munmap",int.class,I,new Class<?>[]{MemoryAddress.class,long.class},P,L);
        final MethodHandle close=bind("close",int.class,I,new Class<?>[]{int.class},I);
        private MethodHandle bind(String name,Class<?> result,MemoryLayout resultLayout,Class<?>[] arguments,MemoryLayout... layout){
            MemoryAddress address=CLinker.systemLookup().lookup(name).orElseThrow(()->invalid("Actual qualified libc symbol unavailable: "+name));addresses.put(name,address);
            return linker.downcallHandle(address,MethodType.methodType(result,arguments),FunctionDescriptor.of(resultLayout,layout));
        }
        private Object call(MethodHandle handle,Object... args)throws R8ExecutionGuard.GuardFailure{
            try{return handle.invokeWithArguments(args);}catch(Throwable failure){var error=unavailable("Actual native mapping call outcome unavailable",true);error.addSuppressed(failure);throw error;}
        }
        int integer(MethodHandle handle,Object... args)throws R8ExecutionGuard.GuardFailure{return (int)call(handle,args);}
        MemoryAddress pointer(MethodHandle handle,Object... args)throws R8ExecutionGuard.GuardFailure{return (MemoryAddress)call(handle,args);}
    }
    private final Request request;private final Authority authority;private final Native api;private final Reservation reservation;
    private final Observation actual;private final Committed commit;private final Allocation allocation;private final ResourceScope scope;private final MemorySegment memory;
    private State state=State.ALLOCATED;private Claim start;private final Map<R8NativeBootstrapHeap.LocalTransactionKind,Ref> ledgerMutations=new EnumMap<>(R8NativeBootstrapHeap.LocalTransactionKind.class);private boolean unmapped,closed;
    private ManagerTransfer transfer;
    private TargetView target;
    private R8LinuxProtectedMapping(Request request,Authority authority,Native api,Reservation reservation,Observation actual,Committed commit,Allocation allocation,ResourceScope scope,MemorySegment memory){
        this.request=request;this.authority=authority;this.api=api;this.reservation=reservation;this.actual=actual;this.commit=commit;this.allocation=allocation;this.scope=scope;this.memory=memory;
    }

    /** Anonymous non-executable shared backing. No target-process access, handle inheritance or named filesystem creation. */
    static R8LinuxProtectedMapping create(Request request,Authority authority,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(request);Objects.requireNonNull(authority);Objects.requireNonNull(check);check.check();Native api;HostObservation host;long rounded;
        try{
            R8Policy.Grant grant=request.binding().grant();require(grant.host()==R8Product.Host.LINUX&&(request.action()==R8Policy.Action.EXECUTE||request.action()==R8Policy.Action.VERIFY),"Actual Linux native runtime authorization required");grant.require(request.action());grant.require(R8Policy.Action.WRITE_STAGING);
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,request.approvedRoot(),true);require(request.maximumCharge()<=grant.profile().cap("native_heap"),"Protected mapping exceeds selected native heap cap");
            String architecture=System.getProperty("os.arch","").toLowerCase(Locale.ROOT);require(System.getProperty("os.name","").startsWith("Linux")&&Set.of("amd64","x86_64","aarch64","arm64","riscv64").contains(architecture)&&Files.getFileStore(PROC).type().equals("proc"),"Qualified Linux LP64 native-access/procfs route unavailable");
            require(grant.target()==switch(architecture){case "amd64","x86_64"->R8Product.Target.T_LX;case "aarch64","arm64"->R8Product.Target.T_LA;case "riscv64"->R8Product.Target.T_LR;default->null;},"Actual Linux native target differs from mapping host architecture");
            if(architecture.equals("riscv64"))R8LinuxClock.requireRv64Binding();
            api=new Native();host=host(request,api,architecture,check);authority.verifyHost(request,host);
            rounded=round(request.bytes(),host.pageBytes());require(rounded<=request.maximumCharge(),"Actual page-rounded mapping exceeds reservation ceiling");
        }catch(IOException|RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){var error=unavailable("Actual qualified Linux protected mapping preflight unavailable",false);error.addSuppressed(failure);throw error;}
        Reservation reservation;
        try{reservation=Objects.requireNonNull(authority.reserve(request,host,rounded));}
        catch(RuntimeException failure){var error=unavailable("Actual protected mapping reservation outcome unresolved",true);error.addSuppressed(failure);throw error;}
        boolean attempted=false,view=false;int fd=-1;MemoryAddress base=null;ResourceScope scope=null;
        try{
            authority.verifyReservation(request,reservation,host,rounded);
            require(reservation.maximumCharge()>=rounded&&reservation.maximumCharge()<=request.maximumCharge(),"Actual mapping reservation differs from selected cap");
            check.check();require(host.rootIdentity().equals(R8FileIdentity.identity(request.approvedRoot())),"Actual protected root identity changed");
            try(ResourceScope nameScope=ResourceScope.newConfinedScope()){
                MemoryAddress name=CLinker.toCString("aic-protected-ledger",nameScope).address();attempted=true;fd=api.integer(api.memfd,name,CLOEXEC|ALLOW_SEALING|NOEXEC_SEAL);
            }
            if(fd<0){attempted=false;throw unavailable("Actual non-executable anonymous backing creation refused",false);}
            require(fd>=3,"Actual protected handle conflicts with standard streams");
            require(api.integer(api.chmod,fd,0600)==0,"Actual owner-only anonymous file permissions unavailable");
            require(api.integer(api.truncate,fd,rounded)==0&&api.integer(api.fallocate,fd,0,0L,rounded)==0,"Actual protected backing space allocation unavailable");
            require(api.integer(api.fcntlSet,fd,F_ADD_SEALS,SIZE_AND_EXEC_SEALS)==0,"Actual protected backing size/NX seal unavailable");
            int seals=api.integer(api.fcntlGet,fd,F_GET_SEALS),flags=api.integer(api.fcntlGet,fd,F_GETFD);
            FileKey key=key(fdPath(fd));verifyHandle(key,seals,flags,rounded);
            base=api.pointer(api.mmap,MemoryAddress.NULL,rounded,PROT_READ_WRITE,MAP_SHARED,fd,0L);
            require(base.toRawLongValue()!=-1L&&base.toRawLongValue()!=0,"Actual shared RW protected view unavailable");view=true;
            BigInteger address=word(base);require(address.mod(BigInteger.valueOf(host.pageBytes())).signum()==0,"Actual native map alignment differs");
            verifyView(maps(request,check),key,address,rounded);
            String identity=Archive.sha256(Json.bytes(Json.obj("device",key.dev(),"inode",key.inode().toString(),"actual_reservation_ref",reservation.receipt().wire())));
            Observation actual=new Observation(host,fd,key.dev(),key.inode().toString(),seals,flags,address,rounded,key.size(),identity);
            scope=ResourceScope.newSharedScope();MemorySegment memory=base.asSegment(rounded,scope);
            // The controller proves actual charged allocation size and overhead; a VMA or allocated file extent is not an RSS measurement.
            Committed commit=Objects.requireNonNull(authority.commit(request,reservation,actual));authority.verifyCommit(request,reservation,actual,commit);
            require(commit.chargedBytes()>=rounded&&commit.chargedBytes()<=reservation.maximumCharge(),"Actual charged mapping extent differs from reservation");
            Allocation allocation=new Allocation(reservation.chargeId(),reservation.allocationId(),reservation.generation(),identity,address,rounded,commit.chargedBytes(),commit.receipt());
            return new R8LinuxProtectedMapping(request,authority,api,reservation,actual,commit,allocation,scope,memory);
        }catch(IOException|RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){
            boolean uncertain=attempted;var error=unavailable(attempted?"Actual protected mapping creation unresolved":"Actual protected mapping creation refused before allocation",attempted);error.addSuppressed(failure);
            if(!attempted){try{authority.cancelUnstarted(request,reservation);}catch(RuntimeException|R8ExecutionGuard.GuardFailure settlement){var lost=unavailable("Actual protected mapping cancellation unresolved",true);lost.addSuppressed(error);lost.addSuppressed(settlement);error=lost;uncertain=true;}}
            if(uncertain){
                // Never free an unresolved allocation or repeat a lost mmap/commit. Controller retains exact possibly live custody.
                try{authority.holdUnknown(request,reservation,new Custody(fd,base==null?null:word(base),rounded,view,false,false));}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){error.addSuppressed(hold);}
            }
            throw error;
        }
    }

    /** Only this supervisor process's observed address. A target process cannot consume it without separate loader evidence. */
    synchronized Allocation localAllocation(){require(state!=State.RETIRED&&state!=State.UNKNOWN,"Actual live protected allocation unavailable");return allocation;}

    /** Before systemd may open a second reference, hold the actual common ledger's
     * delegated custody. The manager receives only this observed procfd. */
    synchronized ManagerTransfer beginManagerTransfer(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.LOCALLY_PUBLISHED&&transfer==null&&request.binding().equals(heap.binding()),"Actual Linux common ledger is not ready for a one-shot manager transfer");
        try{
            observe(check);var held=heap.reservationFor(allocation);Ref completed=heap.localLedgerTransactionCompletion(held);Ref role=heap.bootstrapRoleAssignment(held);
            require("COMMON_LEDGER".equals(supervisor.readNativeAdmissionContent(role).get("role")),"Actual Linux manager transfer is not the common ledger");
            Path source=Path.of("/proc",Long.toString(actual.host().pid()),"fd",Integer.toString(actual.descriptor()));
            require(Files.isSameFile(source,fdPath(actual.descriptor())),"Actual manager source descriptor differs");
            Ref proof=supervisor.retainMetadata("linux-native-ledger-manager-transfer",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_MAPPING_ADMISSION","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",allocation.receipt().wire(),"actual_role_assignment_ref",role.wire(),"actual_ledger_reservation_completion_ref",completed.wire(),"manager_open_file_path",source.toString(),"manager_fd_name","aic-protected-ledger","target_descriptor","3","actual_device",actual.device(),"actual_inode",actual.inode(),"actual_extent",Long.toString(actual.mappedBytes()),"actual_payload_unstarted",true));
            heap.beginDelegation(held,proof);transfer=new ManagerTransfer(source,actual.device(),actual.inode(),actual.mappedBytes(),actual.address().longValueExact(),proof,3,"COMMON_LEDGER");return transfer;
        }catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    /** A separate input-bank allocation is reserved before common ledger initialization;
     * it remains fresh until the actual target is gated. */
    synchronized ManagerTransfer beginInputBankTransfer(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        return beginFreshManagerTransfer(heap,supervisor,4,"STARTUP_INPUT_BANK",check);
    }
    synchronized ManagerTransfer beginRuntimeTransfer(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,int descriptor,String role,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(descriptor>=4&&!Set.of("COMMON_LEDGER","STARTUP_INPUT_BANK").contains(role),"Actual runtime backing transfer role differs");
        return beginFreshManagerTransfer(heap,supervisor,descriptor,role,check);
    }
    private ManagerTransfer beginFreshManagerTransfer(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,int descriptor,String assignedRole,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.ALLOCATED&&transfer==null&&request.binding().equals(heap.binding()),"Actual Linux input-bank allocation is not fresh");
        try{
            observe(check);var held=heap.reservationFor(allocation);Ref role=heap.bootstrapRoleAssignment(held);heap.verifyFreshBootstrapRole(held,role);
            require(assignedRole.equals(supervisor.readNativeAdmissionContent(role).get("role")),"Actual Linux fresh bootstrap role differs");
            Path source=Path.of("/proc",Long.toString(actual.host().pid()),"fd",Integer.toString(actual.descriptor()));require(Files.isSameFile(source,fdPath(actual.descriptor())),"Actual manager startup input-bank source differs");
            Ref proof=supervisor.retainMetadata("linux-native-fresh-manager-transfer",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_MAPPING_ADMISSION","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",allocation.receipt().wire(),"actual_role_assignment_ref",role.wire(),"manager_open_file_path",source.toString(),"manager_fd_name",transferName(descriptor,assignedRole),"target_descriptor",Integer.toString(descriptor),"actual_device",actual.device(),"actual_inode",actual.inode(),"actual_extent",Long.toString(actual.mappedBytes()),"actual_payload_unstarted",true));
            heap.beginDelegation(held,proof);transfer=new ManagerTransfer(source,actual.device(),actual.inode(),actual.mappedBytes(),actual.address().longValueExact(),proof,descriptor,assignedRole);return transfer;
        }catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    synchronized Ref publishInputBank(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8LinuxGuard.NativeRootGate gate,R8NativeRuntimeTablesBootstrap.WorkerRoot root,
            R8NativeStartupBank.Material material,Ref materialRef,long frameOffset,long bitmapOffset,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.ALLOCATED&&transfer!=null&&transfer.descriptor()==4&&target==null&&request.binding().equals(heap.binding())&&!material.absent(),"Actual fresh target input-bank custody unavailable");
        try{
            var held=heap.reservationFor(allocation);heap.verifyBootstrapDelegation(held,transfer.admission());supervisor.nativeActorAuthority().verifyNativeGate(heap.lease().operationId(),gate.proof());observe(check);
            Path fd=Path.of("/proc",Long.toString(gate.pid()),"fd","4");verifyTransferredDescriptor(fd,transfer.device(),transfer.inode(),transfer.bytes());Map<String,Object> mapped=gate.mapLedger(transfer);
            FileKey local=key(fdPath(actual.descriptor()));verifyView(parseMaps(gate.mappings(),check),local,actual.address(),actual.mappedBytes());require(Files.notExists(fd),"Actual transferred input-bank handle retained");
            String fresh=verifyTargetBytes(gate,check);java.security.MessageDigest digest=java.security.MessageDigest.getInstance("SHA-256");byte[] zeros=new byte[65536];for(long left=allocation.mappedBytes();left>0;){int count=(int)Math.min(left,zeros.length);digest.update(zeros,0,count);left-=count;}require(fresh.equals(HexFormat.of().formatHex(digest.digest())),"Actual startup input-bank backing is not untouched zero storage");
            Ref initialization=supervisor.retainMetadata("linux-native-startup-bank-init-reservation",Json.obj("kind","ACTUAL_LINUX_STARTUP_BANK_INITIALIZATION_RESERVATION","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",allocation.receipt().wire(),"actual_gate_ref",gate.proof().evidence().wire(),"startup_bank_ref",materialRef.wire(),"initial_zero_sha256",fresh));Claim claim=heap.beginGatedInitialization(initialization,List.of(allocation),gate.proof());authority.verifyExclusiveStart(request,reservation,actual,claim);
            long frame=Math.addExact(allocation.base().longValueExact(),frameOffset),bitmap=material.bitmapBytes()==0?0:Math.addExact(allocation.base().longValueExact(),bitmapOffset);
            require(frameOffset>=0&&frameOffset<=allocation.mappedBytes()-material.frameBytes()&&(frame&(material.alignment()-1))==0&&bitmapOffset>=Math.addExact(frameOffset,material.frameBytes())&&bitmapOffset<=allocation.mappedBytes()-material.bitmapBytes(),"Actual startup input-bank regions outside the charged backing");
            byte[] payload=supervisor.readNativeAdmissionBytes(new Ref(material.payload().artifactId(),material.payload().sha256(),material.payload().sizeBytes(),material.payload().mediaType(),material.payload().location()));byte[] marks=supervisor.readNativeAdmissionBytes(new Ref(material.bitmap().artifactId(),material.bitmap().sha256(),material.bitmap().sizeBytes(),material.bitmap().mediaType(),material.bitmap().location()));
            byte[] exact=R8NativeStartupBank.targetFrame(material,payload,bitmap,heap.binding().runtime().runtimeInstance());memory.asSlice(frameOffset,exact.length).copyFrom(MemorySegment.ofArray(exact));if(marks.length>0)memory.asSlice(bitmapOffset,marks.length).copyFrom(MemorySegment.ofArray(marks));VarHandle.fullFence();
            String initialized=verifyTargetBytes(gate,check);Map<String,Object> protection=gate.sealInputBank(transfer);String protectedHash=verifyTargetBytes(gate,check);require(initialized.equals(protectedHash),"Actual sealed startup input contents changed");
            Ref publication=supervisor.retainMetadata("linux-native-startup-bank-initialization-publication",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_GATED_INITIALIZATION_PUBLICATION","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"bootstrap_reservation_ref",initialization.wire(),"claim_ref",claim.evidence().wire(),"actual_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",gate.proof().root().birth().observation().wire(),"allocation_readbacks",List.of(Json.obj("allocation_ref",allocation.receipt().wire(),"mapping_identity",allocation.mappingIdentity(),"mapped_bytes",Long.toString(allocation.mappedBytes()),"sha256",protectedHash))));
            Ref proof=supervisor.retainMetadata("linux-native-startup-target-bank",Json.obj("kind","ACTUAL_NATIVE_STARTUP_TARGET_BANK_MAPPING","state","OBSERVED","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",allocation.receipt().wire(),"actual_role_assignment_ref",heap.bootstrapRoleAssignment(held).wire(),"actual_root_gate_ref",gate.proof().evidence().wire(),"actual_runtime_root_ref",root.actualObservation().wire(),"startup_bank_ref",materialRef.wire(),"actual_mapping_admission_ref",transfer.admission().wire(),"target_read_only",true,"payload_held",true,"frame_address",Long.toString(frame),"frame_bytes",Long.toString(material.frameBytes()),"bitmap_address",Long.toString(bitmap),"bitmap_bytes",Long.toString(material.bitmapBytes()),"actual_full_backing_sha256",protectedHash,"actual_syscall_and_vma",mapped,"actual_protection",protection));
            heap.observeLinuxInputBank(held,transfer.admission(),gate.proof(),claim,publication,proof,protectedHash);target=new TargetView(transfer.admission(),proof,gate.proof(),protectedHash);state=State.LOCALLY_PUBLISHED;return proof;
        }catch(IOException|java.security.NoSuchAlgorithmException|RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }

    /** File identity, extent and mode are observed independently in the trusted gate
     * and again by the supervisor before the manager's descriptor is consumed. */
    static void verifyTransferredDescriptor(Path path,String device,String inode,long bytes)throws IOException{
        FileKey observed=key(path);require(observed.dev().equals(device)&&observed.inode().toString().equals(inode)
                &&observed.size()==bytes&&observed.links()==0&&(observed.mode()&0177777)==0100600,"Actual transferred ledger descriptor identity differs");
    }

    synchronized TargetView mapTarget(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8LinuxGuard.NativeRootGate gate,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.LOCALLY_PUBLISHED&&transfer!=null&&target==null&&heap.binding().equals(request.binding()),"Actual transferred common ledger is not available for one target map");
        try{
            observe(check);var held=heap.reservationFor(allocation);heap.verifyBootstrapDelegation(held,transfer.admission());
            supervisor.nativeActorAuthority().verifyNativeGate(heap.lease().operationId(),gate.proof());
            Path descriptor=Path.of("/proc",Long.toString(gate.pid()),"fd",Integer.toString(transfer.descriptor()));verifyTransferredDescriptor(descriptor,transfer.device(),transfer.inode(),transfer.bytes());
            Map<String,Object> actualMap=gate.mapLedger(transfer);check.check();
            FileKey local=key(fdPath(actual.descriptor()));verifyView(parseMaps(gate.mappings(),check),local,actual.address(),actual.mappedBytes());
            require(Files.notExists(descriptor),"Actual target retained the manager's writable backing handle");
            String digest=verifyTargetBytes(gate,check);Ref proof=supervisor.retainMetadata("linux-native-ledger-target-view",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_LINUX_TARGET_VIEW","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",allocation.receipt().wire(),"mapping_admission_ref",transfer.admission().wire(),"actual_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",gate.proof().root().birth().observation().wire(),"actual_role_assignment_ref",heap.bootstrapRoleAssignment(held).wire(),"source_content","LOCALLY_INITIALIZED","actual_ledger_reservation_completion_ref",heap.localLedgerTransactionCompletion(held).wire(),"target_mapping_identity",allocation.mappingIdentity(),"target_region_address",allocation.base().toString(),"target_region_bytes",Long.toString(allocation.mappedBytes()),"target_current_protection","LINUX_MAP_SHARED_RW_NX","local_and_target_sha256",digest,"actual_syscall_and_vma",actualMap,"actual_exact_same_va",true,"actual_complete_target_byte_readback",true,"actual_native_payload_unstarted",true));
            heap.observeLinuxTargetView(held,transfer.admission(),gate.proof(),proof);target=new TargetView(transfer.admission(),proof,gate.proof(),digest);return target;
        }catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }

    /** Map a physically precharged, fresh runtime extent in the actual held target. */
    synchronized TargetView mapFreshRuntime(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8LinuxGuard.NativeRootGate gate,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.ALLOCATED&&transfer!=null&&!Set.of("COMMON_LEDGER","STARTUP_INPUT_BANK").contains(transfer.role())&&target==null&&request.binding().equals(heap.binding()),"Actual runtime mapping is not fresh");
        try{
            observe(check);var held=heap.reservationFor(allocation);heap.verifyBootstrapDelegation(held,transfer.admission());supervisor.nativeActorAuthority().verifyNativeGate(heap.lease().operationId(),gate.proof());
            Path descriptor=Path.of("/proc",Long.toString(gate.pid()),"fd",Integer.toString(transfer.descriptor()));verifyTransferredDescriptor(descriptor,transfer.device(),transfer.inode(),transfer.bytes());Map<String,Object> actualMap=gate.mapLedger(transfer);
            verifyView(parseMaps(gate.mappings(),check),key(fdPath(actual.descriptor())),actual.address(),actual.mappedBytes());require(Files.notExists(descriptor),"Actual runtime backing descriptor retained");
            String digest=verifyTargetBytes(gate,check);java.security.MessageDigest zero=java.security.MessageDigest.getInstance("SHA-256");byte[] zeros=new byte[65536];for(long left=allocation.mappedBytes();left>0;){int n=(int)Math.min(left,zeros.length);zero.update(zeros,0,n);left-=n;}
            require(digest.equals(HexFormat.of().formatHex(zero.digest())),"Actual fresh runtime backing was not zero");
            Ref proof=supervisor.retainMetadata("linux-native-fresh-runtime-target-view",runtimeViewWire(heap,gate,"ACTUAL_NATIVE_BOOTSTRAP_LINUX_FRESH_TARGET_VIEW",digest,Json.obj("actual_syscall_and_vma",actualMap,"source_content","FRESH_ZERO","actual_complete_target_zero_readback",true)));
            heap.observeLinuxFreshRuntime(held,transfer.admission(),gate.proof(),proof);target=new TargetView(transfer.admission(),proof,gate.proof(),digest);return target;
        }catch(IOException|java.security.NoSuchAlgorithmException|RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    private Map<String,Object> runtimeViewWire(R8NativeBootstrapHeap heap,R8LinuxGuard.NativeRootGate gate,String kind,String digest,Map<String,Object> details){
        Map<String,Object> proof=new LinkedHashMap<>(Json.obj("kind",kind,"identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",allocation.receipt().wire(),"mapping_admission_ref",transfer.admission().wire(),"actual_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",gate.proof().root().birth().observation().wire(),"actual_role_assignment_ref",heap.bootstrapRoleAssignment(heap.reservationFor(allocation)).wire(),"target_mapping_identity",allocation.mappingIdentity(),"target_region_address",allocation.base().toString(),"target_region_bytes",Long.toString(allocation.mappedBytes()),"target_current_protection","LINUX_MAP_SHARED_RW_NX","local_and_target_sha256",digest,"actual_exact_same_va",true,"actual_complete_target_byte_readback",true,"actual_native_payload_unstarted",true));proof.putAll(details);return proof;
    }
    synchronized String gatedReadback(Claim claim,R8LinuxGuard.NativeRootGate gate,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.CLAIMED&&start.equals(claim)&&target!=null&&target.gate().equals(gate.proof()),"Actual runtime initialization claim or mapped target differs");
        try{fence(claim);observe(check);verifyView(parseMaps(gate.mappings(),check),key(fdPath(actual.descriptor())),actual.address(),actual.mappedBytes());return verifyTargetBytes(gate,check);}
        catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    synchronized TargetView finishGatedRuntime(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Claim claim,Ref actualPublication,R8LinuxGuard.NativeRootGate gate,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        try{
            String digest=gatedReadback(claim,gate,check);var held=heap.reservationFor(allocation);
            Ref proof=supervisor.retainMetadata("linux-native-initialized-runtime-target-view",runtimeViewWire(heap,gate,"ACTUAL_NATIVE_BOOTSTRAP_LINUX_INITIALIZED_TARGET_VIEW",digest,Json.obj("initial_target_view_ref",target.observed().wire(),"actual_gated_initialization_publication_ref",actualPublication.wire())));
            heap.observeLinuxInitializedRuntime(held,transfer.admission(),gate.proof(),claim,actualPublication,proof,digest);state=State.LOCALLY_PUBLISHED;target=new TargetView(transfer.admission(),proof,gate.proof(),digest);return target;
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }

    private String verifyTargetBytes(R8LinuxGuard.NativeRootGate gate,R8SymbolJson.Checkpoint check)throws IOException{
        java.security.MessageDigest digest;try{digest=java.security.MessageDigest.getInstance("SHA-256");}catch(java.security.NoSuchAlgorithmException impossible){throw new IllegalStateException(impossible);}
        for(long offset=0;offset<allocation.mappedBytes();){check.check();int count=(int)Math.min(65536,allocation.mappedBytes()-offset);byte[] local=memory.asSlice(offset,count).toByteArray(),remote=gate.read(Math.addExact(actual.address().longValueExact(),offset),count);
            require(Arrays.equals(local,remote),"Actual target shared backing differs from local reservation bytes");digest.update(remote);offset+=count;}
        return HexFormat.of().formatHex(digest.digest());
    }
    synchronized <T>R8NativeLedgerReservationAccess.RootPhysicalResult<T> mutateRootLedger(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,
            R8NativeBootstrapHeap.LinuxRootLedgerTransaction transaction,R8LinuxGuard.NativeRootGate gate,R8NativeLedgerReservationAccess.Mutation<T> mutation,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.LOCALLY_PUBLISHED&&target!=null&&target.observed().equals(transaction.originalTargetView())&&target.gate().equals(gate.proof()),"Actual Linux common ledger root accounting target differs");
        try{
            observe(check);var held=heap.reservationFor(allocation);heap.verifyLinuxRootAccounting(held,transaction);
            require(verifyTargetBytes(gate,check).equals(transaction.expectedBeforeSha256()),"Actual root ledger target bytes changed before conversion");
            var result=R8NativeLedgerReservationAccess.performRoot(transaction,allocation,mutation,check,(offset,count)->memory.asSlice(offset,count).toByteArray(),(offset,value)->memory.asSlice(offset,value.length).copyFrom(MemorySegment.ofArray(value)));
            observe(check);heap.verifyLinuxRootAccounting(held,transaction);require(result.afterFullBackingSha256().equals(verifyTargetBytes(gate,check)),"Actual converted common ledger target readback differs");return result;
        }catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    synchronized Region localRegion(long offset,long bytes){require((state==State.ALLOCATED||state==State.CLAIMED)&&offset>=0&&bytes>0&&offset<=allocation.mappedBytes()-bytes,"Protected mapping subrange out of bounds or unavailable");return new Region(allocation,allocation.base().add(BigInteger.valueOf(offset)),bytes);}
    /** Delegate for R8NativeSidecars.Authority.protectedExtent. Never infer other identity domains from a pointer. */
    synchronized void verifyProtectedExtent(BigInteger address,BigInteger extent,int alignment,BigInteger charge){
        require(state==State.ALLOCATED||state==State.CLAIMED,"Actual exclusive bootstrap mapping unavailable");
        require(charge.equals(BigInteger.valueOf(allocation.charge()))&&alignment>0&&(alignment&(alignment-1))==0&&address.mod(BigInteger.valueOf(alignment)).signum()==0&&extent.signum()>0&&address.compareTo(allocation.base())>=0&&address.add(extent).compareTo(end(allocation.base(),allocation.mappedBytes()))<=0,"Actual protected extent differs from charged mapping");
    }
    synchronized void begin(Claim claim,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.ALLOCATED&&claim.state()==R8NativeLedgerBootstrap.ClaimState.STARTED,"Actual exclusive single bootstrap START required");
        try{observe(check);authority.verifyExclusiveStart(request,reservation,actual,claim);start=claim;state=State.CLAIMED;}
        catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    synchronized byte[] read(Claim claim,Region region,long offset,int bytes)throws R8ExecutionGuard.GuardFailure{
        long at=access(claim,region,offset,bytes);try{return memory.asSlice(at,bytes).toByteArray();}catch(RuntimeException|LinkageError failure){throw unresolved(failure);}
    }
    synchronized void write(Claim claim,Region region,long offset,byte[] value)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(value);long at=access(claim,region,offset,value.length);try{memory.asSlice(at,value.length).copyFrom(MemorySegment.ofArray(value));}catch(RuntimeException|LinkageError failure){throw unresolved(failure);}
    }
    synchronized void fence(Claim claim){require(state==State.CLAIMED&&start.equals(claim)&&scope.isAlive(),"Actual protected bootstrap claim no longer live");VarHandle.fullFence();}
    private long access(Claim claim,Region region,long offset,int bytes){
        require(state==State.CLAIMED&&start.equals(claim)&&scope.isAlive()&&region.allocation().equals(allocation)&&offset>=0&&bytes>0&&offset<=region.bytes()-bytes,"Unadmitted protected bootstrap read/write");
        long base=region.address().subtract(allocation.base()).longValueExact(),at=Math.addExact(base,offset);require(at>=0&&at<=allocation.mappedBytes()-bytes,"Actual mapped address extent differs");return at;
    }
    /** This is a local mapping closeout only. The loader must separately prove target mapping identity, protection and encoded addresses. */
    synchronized void finishLocal(Claim claim,Publication publication,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.CLAIMED&&start.equals(claim),"Actual bootstrap publication claim differs");
        try{fence(claim);observe(check);authority.verifyLocalPublication(request,reservation,actual,claim,publication);state=State.LOCALLY_PUBLISHED;}
        catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    /** Reserve exact common-ledger fields under the pre-payload owner transaction. */
    synchronized <T>R8NativeLedgerReservationAccess.Result<T> mutateLedger(R8NativeBootstrapHeap.LocalLedgerTransaction tx,R8NativeLedgerReservationAccess.Mutation<T> mutation,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(tx);Objects.requireNonNull(mutation);Objects.requireNonNull(check);
        require(state==State.LOCALLY_PUBLISHED&&R8NativeLedgerReservationAccess.firstTransaction(ledgerMutations,tx)&&allocation.equals(tx.allocation()),"Actual published local Linux ledger mutation unavailable");
        try{
            observe(check);authority.verifyLocalLedgerTransaction(request,reservation,actual,tx);ledgerMutations.put(tx.kind(),tx.evidence());
            R8NativeLedgerReservationAccess.Result<T> result=R8NativeLedgerReservationAccess.perform(tx,allocation,mutation,check,
                    (offset,bytes)->memory.asSlice(offset,bytes).toByteArray(),
                    (offset,bytes)->memory.asSlice(offset,bytes.length).copyFrom(MemorySegment.ofArray(bytes)));
            observe(check);authority.verifyLocalLedgerTransaction(request,reservation,actual,tx);
            return result;
        }catch(IOException|RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    /** Read the same charged, process-shared allocation after independently proved target retirement. */
    synchronized byte[] terminalRead(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Ref boundary,Region region,long offset,int bytes,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        try{verifyTerminalBoundary(heap,supervisor,boundary);observe(check);require(region.allocation().equals(allocation)&&offset>=0&&bytes>0&&offset<=region.bytes()-bytes,"Actual terminal region extent differs");
            long absolute=Math.addExact(region.address().subtract(allocation.base()).longValueExact(),offset);require(absolute>=0&&absolute<=allocation.mappedBytes()-bytes,"Actual terminal read escaped mapped backing");VarHandle.fullFence();byte[] result=memory.asSlice(absolute,bytes).toByteArray();VarHandle.fullFence();return result;
        }catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    /** Terminal mutations occur only after the exact live target is retired. Caller provides the independently observed word values. */
    synchronized <T>R8NativeLedgerReservationAccess.Result<T> terminalMutation(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Ref boundary,
                 R8NativeBootstrapHeap.LocalLedgerTransaction transaction,R8NativeLedgerReservationAccess.Mutation<T> mutation,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        try{verifyTerminalBoundary(heap,supervisor,boundary);observe(check);Map<String,Object> proof=supervisor.readNativeAdmissionContent(transaction.evidence());
            require("ACTUAL_LINUX_NATIVE_TERMINAL_LEDGER_TRANSACTION".equals(proof.get("kind"))&&boundary.wire().equals(proof.get("actual_terminal_boundary_ref"))&&heap.lease().leaseId().equals(proof.get("lease_id"))&&allocation.receipt().wire().equals(proof.get("allocation_ref")),"Actual Linux terminal mutation authority differs");
            var result=R8NativeLedgerReservationAccess.perform(transaction,allocation,mutation,check,(offset,count)->memory.asSlice(offset,count).toByteArray(),(offset,value)->memory.asSlice(offset,value.length).copyFrom(MemorySegment.ofArray(value)));observe(check);verifyTerminalBoundary(heap,supervisor,boundary);return result;
        }catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    private void verifyTerminalBoundary(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Ref boundary){
        require((state==State.LOCALLY_PUBLISHED||state==State.ALLOCATED)&&target!=null&&request.binding().equals(heap.binding())&&transfer!=null,"Actual published Linux target backing unavailable");supervisor.verifyControllerNativeProof(boundary);Map<String,Object> proof=supervisor.readNativeAdmissionContent(boundary);
        require("ACTUAL_LINUX_NATIVE_TERMINAL_BOUNDARY".equals(proof.get("kind"))&&heap.lease().runId().equals(proof.get("run_id"))&&heap.lease().operationId().equals(proof.get("operation_id"))&&heap.lease().leaseId().equals(proof.get("lease_id"))&&target.gate().root().birth().observation().wire().equals(proof.get("actual_root_birth_ref"))&&Boolean.TRUE.equals(proof.get("actual_all_target_actors_retired")),"Actual Linux terminal mapping owner or actor retirement differs");
        require(supervisor.readNativeAdmissionContent(Ref.read(proof.get("actual_root_retirement_ref"))).get("kind").equals("ACTUAL_ACTOR_RETIREMENT"),"Actual root retirement occurrence unavailable");
    }
    synchronized void retireTerminal(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Ref boundary,Ref history,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        verifyTerminalBoundary(heap,supervisor,boundary);supervisor.nativeActorAuthority().verifyClosedNativeHistory(history,heap.lease().operationId(),target.gate().root());
        Ref proof=supervisor.retainMetadata("linux-native-backing-terminal-retirement",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_MAPPING_RETIREMENT","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",allocation.receipt().wire(),"mapping_admission_ref",transfer.admission().wire(),"target_view_ref",target.observed().wire(),"actual_terminal_boundary_ref",boundary.wire(),"actual_actor_history_ref",history.wire(),"all_references_retired",true));retire(proof,check);
    }
    synchronized void hold()throws R8ExecutionGuard.GuardFailure{if(state==State.RETIRED||state==State.UNKNOWN)return;state=State.UNKNOWN;authority.holdUnknown(request,reservation,custody());}
    /** Actual quiescence/retirement authority precedes local unmap and close. No retry on ambiguous native release. */
    synchronized void retire(Ref retirement,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.ALLOCATED||state==State.LOCALLY_PUBLISHED,"Actual mapping retirement requires known state");Objects.requireNonNull(retirement);
        try{
            observe(check);authority.verifyRetirement(request,reservation,actual,retirement);state=State.RETIRING;scope.close();
            require(api.integer(api.munmap,MemoryAddress.ofLong(actual.address().longValue()),actual.mappedBytes())==0,"Actual protected local unmap unavailable");unmapped=true;
            FileKey key=key(fdPath(actual.descriptor()));require(key.dev().equals(actual.device())&&key.inode().toString().equals(actual.inode()),"Actual protected handle identity changed during retirement");
            require(maps(request,check).stream().noneMatch(row->row.file(key)&&overlap(row.lower(),row.upper(),actual.address(),end(actual.address(),actual.mappedBytes()))),"Actual protected local mapping still present");
            require(api.integer(api.close,actual.descriptor())==0,"Actual protected handle release unavailable");closed=true;
            authority.release(request,reservation,actual,commit,retirement,custody());state=State.RETIRED;
        }catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    private Custody custody(){return new Custody(actual.descriptor(),actual.address(),actual.mappedBytes(),true,unmapped,closed);}
    private R8ExecutionGuard.GuardFailure unresolved(Throwable cause){state=State.UNKNOWN;var error=unavailable("Actual protected mapping custody unresolved",true);error.addSuppressed(cause);try{authority.holdUnknown(request,reservation,custody());}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){error.addSuppressed(hold);}return error;}
    private void observe(R8SymbolJson.Checkpoint check)throws IOException,R8ExecutionGuard.GuardFailure{
        check.check();require(scope.isAlive()&&ProcessHandle.current().pid()==actual.host().pid()&&generation().equals(actual.host().generation())&&R8FileIdentity.identity(request.approvedRoot()).equals(actual.host().rootIdentity()),"Actual mapping process/scope generation differs");
        FileKey key=key(fdPath(actual.descriptor()));int seals=api.integer(api.fcntlGet,actual.descriptor(),F_GET_SEALS),flags=api.integer(api.fcntlGet,actual.descriptor(),F_GETFD);
        verifyHandle(key,seals,flags,actual.mappedBytes());require(key.dev().equals(actual.device())&&key.inode().toString().equals(actual.inode())&&seals==actual.seals()&&flags==actual.fdFlags(),"Actual protected backing handle identity differs");verifyView(maps(request,check),key,actual.address(),actual.mappedBytes());
    }
    private static HostObservation host(Request request,Native api,String architecture,R8SymbolJson.Checkpoint check)throws IOException,R8ExecutionGuard.GuardFailure{
        Path libc=request.libc().path();String identity=R8FileIdentity.identity(libc);require(request.libc().sizeBytes()<=request.binding().grant().profile().cap("per_file_bytes"),"Approved libc proof exceeds actual read bound");
        byte[] bytes=R8FileIdentity.read(libc,request.libc().sizeBytes());require(bytes.length==request.libc().sizeBytes()&&Archive.sha256(bytes).equals(request.libc().sha256())&&identity.equals(R8FileIdentity.identity(libc)),"Actual pinned libc image differs");
        FileKey key=key(libc);List<MapLine> maps=maps(request,check);Map<String,String> observed=new LinkedHashMap<>();api.addresses.forEach((name,pointer)->{BigInteger address=word(pointer);require(maps.stream().anyMatch(row->row.file(key)&&row.permissions().equals("r-xp")&&row.contains(address)),"Actual libc entrypoint outside pinned loaded executable mapping: "+name);observed.put(name,address.toString());});
        int page=api.integer(api.page);require(page>=4096&&(page&(page-1))==0,"Actual native page geometry unavailable");
        return new HostObservation(ProcessHandle.current().pid(),generation(),architecture,R8FileIdentity.identity(request.approvedRoot()),identity,request.libc().sha256(),key.dev(),key.inode().toString(),page,observed);
    }
    private static String generation(){return ProcessHandle.current().info().startInstant().orElseThrow(()->invalid("Actual mapping owner process generation unavailable")).toString();}
    private static Path fdPath(int fd){return Path.of("/proc/self/fd",Integer.toString(fd));}
    private static FileKey key(Path path)throws IOException{
        Map<String,Object> fields=Files.readAttributes(path,"unix:dev,ino,size,mode,nlink");return new FileKey(((Number)fields.get("dev")).longValue(),unsigned(((Number)fields.get("ino")).longValue()),((Number)fields.get("size")).longValue(),((Number)fields.get("mode")).intValue(),((Number)fields.get("nlink")).intValue());
    }
    private static void verifyHandle(FileKey key,int seals,int flags,long bytes){require(key.inode().signum()>0&&key.size()==bytes&&key.links()==0&&(key.mode()&0177777)==0100600&&seals==SIZE_AND_EXEC_SEALS&&flags>=0&&(flags&FD_CLOEXEC)!=0,"Actual owner-only fixed-size non-executable anonymous handle unavailable");}
    private static void verifyView(List<MapLine> maps,FileKey key,BigInteger address,long bytes){
        BigInteger upper=end(address,bytes);long matching=maps.stream().filter(row->row.file(key)&&row.lower().equals(address)&&row.upper().equals(upper)&&row.offset().signum()==0&&row.permissions().equals("rw-s")).count();
        require(matching==1&&maps.stream().filter(row->row.file(key)).count()==1,"Actual single shared RW-NX mapping observation differs");
    }
    private static List<MapLine> maps(Request request,R8SymbolJson.Checkpoint check)throws IOException{
        long bound=request.binding().grant().profile().cap("per_file_bytes");require(bound>0&&bound<Integer.MAX_VALUE-8L,"Actual mapping observation read bound unavailable");
        byte[] bytes;try(InputStream input=Files.newInputStream(MAPS)){bytes=input.readNBytes(Math.toIntExact(bound+1));}require(bytes.length<=bound,"Actual proc mapping metadata exceeds approved bound");
        return parseMaps(new String(bytes,StandardCharsets.UTF_8),check);
    }
    private static List<MapLine> parseMaps(String contents,R8SymbolJson.Checkpoint check){
        List<MapLine> rows=new ArrayList<>();for(String line:contents.split("\\n")){
            check.check();if(line.isEmpty())continue;String[] columns=line.trim().split("\\s+",6);require(columns.length>=5,"Malformed actual proc mapping record");String[] range=columns[0].split("-",2),dev=columns[3].split(":",2);require(range.length==2&&dev.length==2,"Malformed actual proc address/device");
            BigInteger lower=new BigInteger(range[0],16),upper=new BigInteger(range[1],16);require(lower.signum()>=0&&upper.compareTo(lower)>0&&upper.compareTo(MAX)<=0,"Actual proc mapping range invalid");
            rows.add(new MapLine(lower,upper,columns[1],new BigInteger(columns[2],16),Long.parseLong(dev[0],16),Long.parseLong(dev[1],16),new BigInteger(columns[4])));
        }return List.copyOf(rows);
    }
    private static long major(long device){return ((device>>>8)&0xfffL)|((device>>>32)&0xfffff000L);}
    private static long minor(long device){return (device&0xffL)|((device>>>12)&0xffffff00L);}
    private static boolean overlap(BigInteger a,BigInteger ae,BigInteger b,BigInteger be){return a.compareTo(be)<0&&b.compareTo(ae)<0;}
    private static BigInteger end(BigInteger base,long extent){BigInteger result=base.add(BigInteger.valueOf(extent));require(result.compareTo(MAX)<=0,"Actual map address overflow");return result;}
    private static BigInteger word(MemoryAddress value){return unsigned(value.toRawLongValue());}
    private static BigInteger unsigned(long value){return new BigInteger(Long.toUnsignedString(value));}
    private static long round(long value,int page){return Math.multiplyExact(Math.floorDiv(Math.addExact(value,page-1L),page),(long)page);}
    static long roundedCharge(long bytes)throws R8ExecutionGuard.GuardFailure{Native api=new Native();int page=api.integer(api.page);require(page>0&&(page&(page-1))==0,"Actual Linux page geometry unavailable");return round(bytes,page);}
    /** Controller installation readback. One empty non-payload backing is created,
     * mapped and retired before runtime admission; its extent is never offered to a target. */
    static Map<String,Object> observeInstallation(long metadataLimit)throws IOException,R8ExecutionGuard.GuardFailure{
        require(metadataLimit>0&&metadataLimit<Integer.MAX_VALUE-8L,"Actual mapping control metadata extent unavailable");Native api=new Native();int page=api.integer(api.page);require(page>=4096&&(page&(page-1))==0,"Actual kernel page geometry differs");int fd=-1;MemoryAddress base=null;boolean unmapAttempted=false,closeAttempted=false;
        try{
            try(ResourceScope name=ResourceScope.newConfinedScope()){fd=api.integer(api.memfd,CLinker.toCString("aic-controller-map-capability",name).address(),CLOEXEC|ALLOW_SEALING|NOEXEC_SEAL);}
            require(fd>=3&&api.integer(api.chmod,fd,0600)==0&&api.integer(api.truncate,fd,(long)page)==0&&api.integer(api.fallocate,fd,0,0L,(long)page)==0,"Actual native backing installation capability unavailable");require(api.integer(api.fcntlSet,fd,F_ADD_SEALS,SIZE_AND_EXEC_SEALS)==0,"Actual native NX backing seal unavailable");int seals=api.integer(api.fcntlGet,fd,F_GET_SEALS),flags=api.integer(api.fcntlGet,fd,F_GETFD);FileKey actual=key(fdPath(fd));verifyHandle(actual,seals,flags,page);
            MemoryAddress attempted=api.pointer(api.mmap,MemoryAddress.NULL,(long)page,PROT_READ_WRITE,MAP_SHARED,fd,0L);require(attempted.toRawLongValue()!=-1L&&attempted.toRawLongValue()!=0,"Actual controller shared RW-NX mapping refused");base=attempted;BigInteger address=word(base);verifyView(installationMaps(metadataLimit),actual,address,page);
            unmapAttempted=true;require(api.integer(api.munmap,base,(long)page)==0,"Actual controller mapping retirement refused");require(installationMaps(metadataLimit).stream().noneMatch(row->row.file(actual)),"Actual controller probe backing still mapped");closeAttempted=true;require(api.integer(api.close,fd)==0,"Actual controller probe backing handle retirement refused");
            Path retired=fdPath(fd);if(Files.exists(retired)){FileKey changed=key(retired);require(changed.device()!=actual.device()||!changed.inode().equals(actual.inode()),"Actual controller probe backing handle still open");}
            return Json.obj("kind","ACTUAL_LINUX_PROTECTED_MAPPING_INSTALLATION_OBSERVATION","actual_page_bytes",Integer.toString(page),"actual_descriptor_flags",Integer.toString(flags),"actual_backing_seals",Integer.toString(seals),"actual_mapping_protection","LINUX_MAP_SHARED_RW_NX","actual_mapping_unmapped",true,"actual_backing_handle_closed",true,"target_mapping","NOT_CREATED");
        }catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure failure){
            if(base!=null&&!unmapAttempted)try{require(api.integer(api.munmap,base,(long)page)==0,"Actual controller probe cleanup refused");}catch(RuntimeException|R8ExecutionGuard.GuardFailure cleanup){failure.addSuppressed(cleanup);}
            if(fd>=3&&!closeAttempted)try{require(api.integer(api.close,fd)==0,"Actual controller handle cleanup refused");}catch(RuntimeException|R8ExecutionGuard.GuardFailure cleanup){failure.addSuppressed(cleanup);}throw failure;
        }
    }
    private static List<MapLine> installationMaps(long limit)throws IOException{try(InputStream input=Files.newInputStream(MAPS)){byte[] bytes=input.readNBytes(Math.toIntExact(limit+1));require(bytes.length<=limit,"Actual installation mapping metadata exceeds bound");return parseMaps(new String(bytes,StandardCharsets.UTF_8),()->{});}}
    private static AicException invalid(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean ok,String reason){if(!ok)throw invalid(reason);}
    private static R8ExecutionGuard.GuardFailure unavailable(String reason,boolean uncertain){return new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE",reason,uncertain);}
}
