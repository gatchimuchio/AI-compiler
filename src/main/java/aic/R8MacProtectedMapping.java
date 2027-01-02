package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Claim;
import aic.R8NativeLedgerBootstrap.Publication;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.io.IOException;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.lang.invoke.VarHandle;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import jdk.incubator.foreign.CLinker;
import jdk.incubator.foreign.FunctionDescriptor;
import jdk.incubator.foreign.MemoryAccess;
import jdk.incubator.foreign.MemoryAddress;
import jdk.incubator.foreign.MemoryLayout;
import jdk.incubator.foreign.MemorySegment;
import jdk.incubator.foreign.ResourceScope;

/** Actual local Darwin LP64 shared mapping, with separately authenticated SDK and dyld image identity. */
final class R8MacProtectedMapping {
    // Fixed SDK ABI independently bound by the installed controller; corroboration xnu-11417.121.6:
    // https://github.com/apple-oss-distributions/xnu/blob/xnu-11417.121.6/bsd/sys/proc_info.h
    // https://github.com/apple-oss-distributions/xnu/blob/xnu-11417.121.6/osfmk/mach/vm_region.h
    // https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/shm_open.2.html
    private static final int O_RDWR=2,O_CREAT=0x200,O_EXCL=0x800,F_GETFD=1,FD_CLOEXEC=1;
    private static final int RW=3,MAP_SHARED=1,INHERIT_NONE=2,PROC_REGION_INFO=7,PROC_FD_SHM_INFO=5;
    private static final int FD_INFO_BYTES=1192,REGION_BYTES=96,VM_BASIC_COUNT=9;
    private static final MemoryAddress NULL=MemoryAddress.NULL;
    private static final BigInteger MAX=BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    private static final Set<String> SDK_HEADERS=Set.of("sys/proc_info.h","sys/mman.h","sys/fcntl.h","mach/mach_vm.h","mach/vm_region.h","mach/vm_prot.h","mach/vm_inherit.h","mach/mach_init.h","dlfcn.h","libproc.h","sys/sysctl.h","mach/task_info.h","mach-o/dyld_images.h","mach/thread_info.h","mach/thread_act.h","mach/i386/thread_status.h","mach/i386/_structs.h","mach/arm/thread_status.h","mach/arm/_structs.h");
    private static final Map<String,Long> SDK_LAYOUTS=Map.ofEntries(Map.entry("pointer_bytes",8L),Map.entry("off_t_bytes",8L),Map.entry("pshm_fdinfo_bytes",1192L),Map.entry("pshm_status",4L),Map.entry("pshm_mode",28L),Map.entry("pshm_uid",40L),Map.entry("pshm_gid",44L),Map.entry("pshm_size",112L),Map.entry("pshm_mappaddr",160L),Map.entry("pshm_name",168L),Map.entry("proc_regioninfo_bytes",96L),Map.entry("pri_protection",0L),Map.entry("pri_max_protection",4L),Map.entry("pri_inheritance",8L),Map.entry("pri_flags",12L),Map.entry("pri_offset",16L),Map.entry("pri_share_mode",60L),Map.entry("pri_obj_id",72L),Map.entry("pri_address",80L),Map.entry("pri_size",88L),Map.entry("vm_region_basic_info_64_bytes",36L),Map.entry("vm_region_basic_count_64",9L),Map.entry("dl_info_bytes",32L),
            Map.entry("task_dyld_info_count",5L),Map.entry("task_dyld_info_bytes",20L),Map.entry("task_dyld_info_addr",0L),Map.entry("task_dyld_info_size",8L),Map.entry("task_dyld_info_format",16L),Map.entry("task_dyld_info_64",1L),
            Map.entry("dyld_infos_prefix_bytes",40L),Map.entry("dyld_infos_version",0L),Map.entry("dyld_infos_count",4L),Map.entry("dyld_infos_array",8L),Map.entry("dyld_infos_notification",16L),Map.entry("dyld_infos_libsystem_initialized",25L),Map.entry("dyld_infos_loader_address",32L),Map.entry("dyld_image_info_bytes",24L),Map.entry("dyld_image_load_address",0L),Map.entry("dyld_image_file_path",8L),Map.entry("dyld_image_file_mod_date",16L),
            Map.entry("x86_thread_state64_flavor",4L),Map.entry("x86_thread_state64_count",42L),Map.entry("x86_thread_state64_pc",128L),Map.entry("x86_thread_state64_sp",56L),
            Map.entry("arm_thread_state64_flavor",6L),Map.entry("arm_thread_state64_count",68L),Map.entry("arm_thread_state64_pc",256L),Map.entry("arm_thread_state64_sp",248L));
    private enum State { ALLOCATED, CLAIMED, LOCALLY_PUBLISHED, RETIRING, UNKNOWN, RETIRED }
    /** Modern Darwin images may be resident in the dyld cache with no standalone library file. */
    record Module(String installName,String imageUuid,R8HostProviders.PinnedFile file,Ref actualModuleProof,Ref actualCacheImageProof){
        Module{text(installName);require(installName.startsWith("/usr/lib/")&&imageUuid!=null&&imageUuid.matches("[0-9a-f]{32}"),"Actual approved libSystem image identity unavailable");Objects.requireNonNull(actualModuleProof);require(file!=null||actualCacheImageProof!=null,"Actual pinned dylib or dyld cache image proof required");}
    }
    record Request(Binding binding,R8Policy.Action action,Path approvedRoot,R8HostProviders.HostFacts hostFacts,Path sdkRoot,
                   R8HostProviders.PinnedFile sdkVersion,Map<String,R8HostProviders.PinnedFile> sdkHeaders,Ref actualSdkAbiProof,
                   Map<String,Module> modules,Ref actualHostAdmission,long bytes,long maximumCharge){
        Request{Objects.requireNonNull(binding);Objects.requireNonNull(action);Objects.requireNonNull(approvedRoot);Objects.requireNonNull(hostFacts);Objects.requireNonNull(sdkRoot);Objects.requireNonNull(sdkVersion);sdkHeaders=Map.copyOf(sdkHeaders);Objects.requireNonNull(actualSdkAbiProof);modules=Map.copyOf(modules);Objects.requireNonNull(actualHostAdmission);require(bytes>0&&maximumCharge>=bytes,"Invalid Darwin protected mapping reservation");}
    }
    record ModuleObservation(String installName,String imageUuid,BigInteger imageBase,Map<String,String> actualSymbols,
                             String imageIdentitySha256,String cacheUuid){ModuleObservation{actualSymbols=Map.copyOf(actualSymbols);}}
    record InstallationObservation(int pid,String generation,int pageBytes,Map<String,String> sdkHeaderDigests,
                                   Map<String,Long> sdkAbiLayout,List<ModuleObservation> modules){
        InstallationObservation{sdkHeaderDigests=Map.copyOf(sdkHeaderDigests);sdkAbiLayout=Map.copyOf(sdkAbiLayout);modules=List.copyOf(modules);}
    }
    record HostObservation(int pid,String generation,String architecture,long uid,long gid,int pageBytes,String rootIdentity,
                           boolean translationQueryObserved,String sdkVersionSha256,Map<String,String> sdkHeaderDigests,Map<String,Long> sdkAbiLayout,List<ModuleObservation> actualModules){
        HostObservation{sdkHeaderDigests=Map.copyOf(sdkHeaderDigests);sdkAbiLayout=Map.copyOf(sdkAbiLayout);actualModules=List.copyOf(actualModules);}
    }
    record Reservation(Ref receipt,long chargeId,long allocationId,long generation,long maximumCharge,String exactTemporaryName){
        Reservation{Objects.requireNonNull(receipt);text(exactTemporaryName);require(chargeId>0&&allocationId>0&&generation>0&&maximumCharge>0,"Actual Darwin mapping reservation unavailable");}
    }
    record Observation(HostObservation host,int descriptor,String originalUnlinkedName,int fdFlags,int ownerMode,long ownerUid,long ownerGid,
                       long backingBytes,BigInteger address,long mappedBytes,int protection,int maximumProtection,int inheritance,int shareMode,long objectId,String sharedBackingIdentity){
        Observation{Objects.requireNonNull(host);text(originalUnlinkedName);Objects.requireNonNull(address);require(descriptor>=0&&address.signum()>0&&backingBytes==mappedBytes&&mappedBytes>0,"Actual Darwin protected view unavailable");}
    }
    record Committed(Ref receipt,long chargedBytes){Committed{Objects.requireNonNull(receipt);require(chargedBytes>0,"Actual mapping charge unavailable");}}
    record Custody(String temporaryName,int descriptor,BigInteger address,long mappedBytes,boolean nameUnlinked,boolean viewObserved,boolean viewReleased,boolean descriptorClosed){ }
    record TargetObservation(R8ActorLedger.Identity root,Ref gateProof,BigInteger address,long mappedBytes,long objectId,int protection,int maximumProtection,int inheritance,int shareMode,String backingIdentity,String localAndTargetSha256){ }
    record TargetView(Ref admission,Ref observed,TargetObservation actual){ }
    record RootLedgerView<T>(T value,Ref actualTargetView,String beforeFullSha256,String afterFullSha256){ }
    interface Authority {
        /** Authenticate current SDK layout/flags before any native VM record or dyld pointer is decoded. */
        void verifySdkAbi(Request request,Map<String,String> actualHeaderDigests,Map<String,Long> expectedLayout)throws R8ExecutionGuard.GuardFailure;
        void verifyModule(Request request,Module approved,ModuleObservation actual)throws R8ExecutionGuard.GuardFailure;
        void verifyHostAndSdkAbi(Request request,HostObservation actual)throws R8ExecutionGuard.GuardFailure;
        Reservation reserve(Request request,HostObservation actual,long roundedBytes,String exactTemporaryName)throws R8ExecutionGuard.GuardFailure;
        void verifyReservation(Request request,Reservation reservation,HostObservation actual,long roundedBytes)throws R8ExecutionGuard.GuardFailure;
        Committed commit(Request request,Reservation reservation,Observation actual)throws R8ExecutionGuard.GuardFailure;
        void verifyCommit(Request request,Reservation reservation,Observation actual,Committed commit)throws R8ExecutionGuard.GuardFailure;
        void verifyExclusiveStart(Request request,Reservation reservation,Observation actual,Claim claim)throws R8ExecutionGuard.GuardFailure;
        void verifyLocalPublication(Request request,Reservation reservation,Observation actual,Claim claim,Publication publication)throws R8ExecutionGuard.GuardFailure;
        void verifyLocalLedgerTransaction(Request request,Reservation reservation,Observation actual,R8NativeBootstrapHeap.LocalLedgerTransaction actualTransaction)throws R8ExecutionGuard.GuardFailure;
        void verifyRetirement(Request request,Reservation reservation,Observation actual,Ref allReferenceRetirement)throws R8ExecutionGuard.GuardFailure;
        void release(Request request,Reservation reservation,Observation actual,Committed commit,Ref retirement,Custody localRelease)throws R8ExecutionGuard.GuardFailure;
        void cancelUnstarted(Request request,Reservation reservation)throws R8ExecutionGuard.GuardFailure;
        void holdUnknown(Request request,Reservation reservation,Custody custody)throws R8ExecutionGuard.GuardFailure;
        Ref admitGatedTarget(Request request,Reservation reservation,Observation actual,R8MacGuard.NativeRootGate guard,R8ActorLedger.ActorRecord root)throws R8ExecutionGuard.GuardFailure;
        Ref admitFreshTarget(Request request,Reservation reservation,Observation actual,Ref role,String zeroHash,R8MacGuard.NativeRootGate guard,R8ActorLedger.ActorRecord root)throws R8ExecutionGuard.GuardFailure;
        Ref observeGatedTarget(Request request,Reservation reservation,Observation actual,Ref admission,TargetObservation target)throws R8ExecutionGuard.GuardFailure;
        Ref observeInitializedTarget(Request request,Reservation reservation,Observation actual,Claim claim,Ref publication,TargetView initial,TargetObservation target)throws R8ExecutionGuard.GuardFailure;
        Ref observeTargetRetirement(Request request,Reservation reservation,Observation actual,TargetView initial,Ref history)throws R8ExecutionGuard.GuardFailure;
        void verifyRootAccounting(Request request,Reservation reservation,Observation actual,R8NativeBootstrapHeap.DarwinRootLedgerTransaction transaction)throws R8ExecutionGuard.GuardFailure;
        Ref observeRootAccounting(Request request,Reservation reservation,Observation actual,R8NativeBootstrapHeap.DarwinRootLedgerTransaction transaction,TargetObservation target)throws R8ExecutionGuard.GuardFailure;
    }
    private record Fd(int status,int mode,long uid,long gid,long bytes,BigInteger mappedAddress,String name){ }
    private record Vm(int protection,int maximum,int inheritance,int flags,long offset,int shareMode,long objectId,BigInteger address,long bytes){ }
    private record HostMaterial(HostObservation observation,int task){ }
    private static final class Native {
        final CLinker linker=CLinker.getInstance();final MemoryLayout I=CLinker.C_INT,L=CLinker.C_LONG,P=CLinker.C_POINTER,B=CLinker.C_CHAR;
        final Map<String,MethodHandle> calls=new LinkedHashMap<>();final Map<String,MemoryAddress> addresses=new LinkedHashMap<>();
        Native(){
            bind("getpid",I);bind("geteuid",I);bind("getegid",I);bind("getpagesize",I);bind("__error",P);bind("sysctlbyname",I,P,P,P,P,L);
            bind("proc_pidinfo",I,I,I,L,P,I);bind("proc_pidfdinfo",I,I,I,I,P,I);bind("dladdr",I,P,P);
            bind("_dyld_get_shared_cache_uuid",B,P);bind("_dyld_get_shared_cache_range",P,P);
            bind("shm_open",I,P,I,CLinker.asVarArg(I));bind("shm_unlink",I,P);bind("ftruncate",I,I,L);bind("fcntl",I,I,I);
            bind("mmap",P,P,L,I,I,I,L);bind("munmap",I,P,L);bind("close",I,I);
            bind("mach_vm_protect",I,I,L,L,I,I);bind("mach_vm_inherit",I,I,L,L,I);bind("mach_vm_region",I,I,P,P,I,P,P,P);bind("mach_port_deallocate",I,I,I);
            bind("mach_vm_remap",I,I,P,L,L,I,I,L,I,P,P,I);bind("mach_vm_read_overwrite",I,I,L,L,L,P);
            bind("task_for_pid",I,I,I,P);bind("pid_for_task",I,I,P);bind("task_threads",I,I,P,P);bind("thread_info",I,I,I,P,P);
            bind("thread_get_state",I,I,I,P,P);bind("task_info",I,I,I,P,P);bind("mach_vm_deallocate",I,I,L,L);bind("proc_regionfilename",I,I,L,P,I);
            addresses.put("mach_task_self_",CLinker.systemLookup().lookup("mach_task_self_").orElseThrow(()->invalid("Actual own Mach task symbol unavailable")));
        }
        private Class<?> carrier(MemoryLayout layout){return layout.equals(P)?MemoryAddress.class:layout.equals(L)?long.class:layout.equals(B)?byte.class:int.class;}
        private void bind(String name,MemoryLayout result,MemoryLayout... args){MemoryAddress address=CLinker.systemLookup().lookup(name).orElseThrow(()->invalid("Actual Darwin symbol unavailable: "+name));addresses.put(name,address);Class<?>[] carriers=Arrays.stream(args).map(this::carrier).toArray(Class<?>[]::new);calls.put(name,linker.downcallHandle(address,MethodType.methodType(carrier(result),carriers),FunctionDescriptor.of(result,args)));}
        Object call(String name,Object... args)throws R8ExecutionGuard.GuardFailure{try{return calls.get(name).invokeWithArguments(args);}catch(Throwable failure){var error=unavailable("Actual Darwin mapping call outcome unavailable: "+name,true);error.addSuppressed(failure);throw error;}}
        int i(String name,Object... args)throws R8ExecutionGuard.GuardFailure{return (int)call(name,args);}
        MemoryAddress p(String name,Object... args)throws R8ExecutionGuard.GuardFailure{return (MemoryAddress)call(name,args);}
        void zero(String name,Object... args)throws R8ExecutionGuard.GuardFailure{require(i(name,args)==0,"Actual Darwin protected operation unavailable: "+name);}
    }
    private final Request request;private final Authority authority;private final Native api;private final HostMaterial host;private final Reservation reservation;
    private final Observation actual;private final Committed commit;private final Allocation allocation;private final ResourceScope scope;private final MemorySegment memory;
    private State state=State.ALLOCATED;private Claim start;private final Map<R8NativeBootstrapHeap.LocalTransactionKind,Ref> ledgerMutations=new EnumMap<>(R8NativeBootstrapHeap.LocalTransactionKind.class);private boolean unmapped,closed;
    private boolean peerAttempted,targetReadOnly;private Ref peerAdmission,freshRole,gatedPublication;private String freshHash;private TargetView peer,initializedPeer;
    private R8NativeBootstrapHeap.DarwinRootLedgerTransaction rootTransaction;
    private R8MacProtectedMapping(Request request,Authority authority,Native api,HostMaterial host,Reservation reservation,Observation actual,Committed commit,Allocation allocation,ResourceScope scope,MemorySegment memory){this.request=request;this.authority=authority;this.api=api;this.host=host;this.reservation=reservation;this.actual=actual;this.commit=commit;this.allocation=allocation;this.scope=scope;this.memory=memory;}

    static R8MacProtectedMapping create(Request request,Authority authority,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(request);Objects.requireNonNull(authority);Objects.requireNonNull(check);check.check();Native api;HostMaterial host;long rounded;String name;
        try{
            R8Policy.Grant grant=request.binding().grant();require(grant.host()==R8Product.Host.MACOS&&(request.action()==R8Policy.Action.EXECUTE||request.action()==R8Policy.Action.VERIFY),"Actual Darwin native runtime authorization required");grant.require(request.action());grant.require(R8Policy.Action.WRITE_STAGING);
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,request.approvedRoot(),true);require(request.maximumCharge()<=grant.profile().cap("native_heap"),"Actual Darwin mapping exceeds selected native heap cap");
            require(System.getProperty("os.name","").startsWith("Mac"),"Actual Darwin host unavailable");api=new Native();host=host(request,authority,api,check);authority.verifyHostAndSdkAbi(request,host.observation());
            rounded=round(request.bytes(),host.observation().pageBytes());require(rounded<=request.maximumCharge(),"Actual page-rounded Darwin mapping exceeds reservation ceiling");
            byte[] nonce=new byte[13];new SecureRandom().nextBytes(nonce);name="/aic-"+HexFormat.of().formatHex(nonce); // 31 ASCII bytes, one pre-reserved exclusive name
        }catch(IOException|RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){var error=unavailable("Actual qualified Darwin mapping preflight unavailable",false);error.addSuppressed(failure);throw error;}
        Reservation reservation;try{reservation=Objects.requireNonNull(authority.reserve(request,host.observation(),rounded,name));}catch(RuntimeException failure){var error=unavailable("Actual Darwin mapping reservation unresolved",true);error.addSuppressed(failure);throw error;}
        boolean attempted=false,unlinked=false,viewObserved=false;int fd=-1;MemoryAddress base=null;ResourceScope scope=null;
        try{
            authority.verifyReservation(request,reservation,host.observation(),rounded);require(reservation.exactTemporaryName().equals(name)&&reservation.maximumCharge()>=rounded&&reservation.maximumCharge()<=request.maximumCharge(),"Actual Darwin mapping reservation differs");
            check.check();require(host.observation().rootIdentity().equals(R8FileIdentity.identity(request.approvedRoot())),"Actual Darwin approved root changed");
            try(ResourceScope names=ResourceScope.newConfinedScope()){
                MemoryAddress nativeName=CLinker.toCString(name,names).address();attempted=true;fd=api.i("shm_open",nativeName,O_RDWR|O_CREAT|O_EXCL,0600);
                if(fd<0){attempted=false;throw unavailable("Actual exclusive POSIX shared object creation refused",false);}
                require(fd>=3,"Actual protected shared descriptor conflicts with standard streams");verifyFd(api,host.observation(),fd,name,0,BigInteger.ZERO);
                // The ephemeral name is removed before the first backing or mapping creation; no later name lookup or retry.
                api.zero("shm_unlink",nativeName);unlinked=true;
            }
            api.zero("ftruncate",fd,rounded);verifyFd(api,host.observation(),fd,name,rounded,BigInteger.ZERO);
            base=api.p("mmap",NULL,rounded,RW,MAP_SHARED,fd,0L);require(valid(base),"Actual Darwin shared RW view unavailable");viewObserved=true;BigInteger address=word(base);
            require(address.mod(BigInteger.valueOf(host.observation().pageBytes())).signum()==0,"Actual Darwin mapping page alignment differs");verifyFd(api,host.observation(),fd,name,rounded,address);
            Vm initial=region(api,host.observation().pid(),address);require(initial.address().equals(address)&&initial.bytes()==rounded&&initial.protection()==RW&&initial.offset()==0,"Actual Darwin initial shared VM extent differs");
            // Only the newly observed local range is affected. The maximum protection and fork inheritance are narrowed.
            api.zero("mach_vm_protect",host.task(),address.longValue(),rounded,1,RW);api.zero("mach_vm_inherit",host.task(),address.longValue(),rounded,INHERIT_NONE);
            Vm vm=exactView(api,host.observation().pid(),address,rounded);Fd owner=verifyFd(api,host.observation(),fd,name,rounded,address);int flags=api.i("fcntl",fd,F_GETFD);
            String identity=Archive.sha256(Json.bytes(Json.obj("actual_owner_pid",Integer.toString(host.observation().pid()),"actual_owner_generation",host.observation().generation(),"unlinked_name",name,"descriptor",fd,"actual_vm_object",Long.toString(vm.objectId()),"actual_reservation_ref",reservation.receipt().wire())));
            Observation actual=new Observation(host.observation(),fd,name,flags,owner.mode(),owner.uid(),owner.gid(),owner.bytes(),address,rounded,vm.protection(),vm.maximum(),vm.inheritance(),vm.shareMode(),vm.objectId(),identity);
            scope=ResourceScope.newSharedScope();MemorySegment memory=base.asSegment(rounded,scope);
            Committed commit=Objects.requireNonNull(authority.commit(request,reservation,actual));authority.verifyCommit(request,reservation,actual,commit);require(commit.chargedBytes()>=rounded&&commit.chargedBytes()<=reservation.maximumCharge(),"Actual Darwin committed mapping charge differs");
            Allocation allocation=new Allocation(reservation.chargeId(),reservation.allocationId(),reservation.generation(),identity,address,rounded,commit.chargedBytes(),commit.receipt());return new R8MacProtectedMapping(request,authority,api,host,reservation,actual,commit,allocation,scope,memory);
        }catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){
            boolean uncertain=attempted;var error=unavailable(attempted?"Actual Darwin protected mapping creation unresolved":"Actual Darwin protected mapping refused before allocation",attempted);error.addSuppressed(failure);
            if(!attempted){try{authority.cancelUnstarted(request,reservation);}catch(RuntimeException|R8ExecutionGuard.GuardFailure settlement){var lost=unavailable("Actual Darwin mapping cancellation unresolved",true);lost.addSuppressed(error);lost.addSuppressed(settlement);error=lost;uncertain=true;}}
            if(uncertain){try{authority.holdUnknown(request,reservation,new Custody(name,fd,base==null?null:word(base),rounded,unlinked,viewObserved,false,false));}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){error.addSuppressed(hold);}}throw error;
        }
    }

    /** Actual local controller address only; target-loader mapping evidence is indispensable. */
    synchronized Allocation localAllocation(){require(state!=State.UNKNOWN&&state!=State.RETIRED,"Actual local Darwin protected mapping unavailable");return allocation;}
    synchronized Region localRegion(long offset,long bytes){require((state==State.ALLOCATED||state==State.CLAIMED)&&offset>=0&&bytes>0&&offset<=allocation.mappedBytes()-bytes,"Unadmitted local Darwin mapping subregion");return new Region(allocation,allocation.base().add(BigInteger.valueOf(offset)),bytes);}
    synchronized void verifyProtectedExtent(BigInteger address,BigInteger extent,int alignment,BigInteger charge){require((state==State.ALLOCATED||state==State.CLAIMED)&&charge.equals(BigInteger.valueOf(allocation.charge()))&&alignment>0&&(alignment&(alignment-1))==0&&address.mod(BigInteger.valueOf(alignment)).signum()==0&&extent.signum()>0&&address.compareTo(allocation.base())>=0&&address.add(extent).compareTo(end(allocation.base(),allocation.mappedBytes()))<=0,"Actual charged Darwin mapping extent differs");}
    synchronized void begin(Claim claim,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{require(state==State.ALLOCATED&&claim.state()==R8NativeLedgerBootstrap.ClaimState.STARTED,"Actual exclusive single bootstrap START required");try{observe(check);authority.verifyExclusiveStart(request,reservation,actual,claim);start=claim;state=State.CLAIMED;}catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}}
    synchronized byte[] read(Claim claim,Region region,long offset,int bytes)throws R8ExecutionGuard.GuardFailure{long at=access(claim,region,offset,bytes);try{return memory.asSlice(at,bytes).toByteArray();}catch(RuntimeException|LinkageError failure){throw unresolved(failure);}}
    synchronized void write(Claim claim,Region region,long offset,byte[] bytes)throws R8ExecutionGuard.GuardFailure{Objects.requireNonNull(bytes);long at=access(claim,region,offset,bytes.length);try{memory.asSlice(at,bytes.length).copyFrom(MemorySegment.ofArray(bytes));}catch(RuntimeException|LinkageError failure){throw unresolved(failure);}}
    synchronized void fence(Claim claim){require(state==State.CLAIMED&&start.equals(claim)&&scope.isAlive(),"Actual Darwin bootstrap claim unavailable");VarHandle.fullFence();}
    private long access(Claim claim,Region region,long offset,int bytes){require(state==State.CLAIMED&&start.equals(claim)&&scope.isAlive()&&region.allocation().equals(allocation)&&offset>=0&&bytes>0&&offset<=region.bytes()-bytes,"Unadmitted protected bootstrap read/write");long at=Math.addExact(region.address().subtract(allocation.base()).longValueExact(),offset);require(at>=0&&at<=allocation.mappedBytes()-bytes,"Actual Darwin mapped address extent differs");return at;}
    synchronized void finishLocal(Claim claim,Publication publication,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{require(state==State.CLAIMED&&start.equals(claim),"Actual bootstrap publication claim differs");try{fence(claim);observe(check);authority.verifyLocalPublication(request,reservation,actual,claim,publication);state=State.LOCALLY_PUBLISHED;}catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}}
    /** Reserve exact common-ledger fields while the actual view belongs only to the controller. */
    synchronized <T>R8NativeLedgerReservationAccess.Result<T> mutateLedger(R8NativeBootstrapHeap.LocalLedgerTransaction tx,R8NativeLedgerReservationAccess.Mutation<T> mutation,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(tx);Objects.requireNonNull(mutation);Objects.requireNonNull(check);
        require(state==State.LOCALLY_PUBLISHED&&!peerAttempted&&R8NativeLedgerReservationAccess.firstTransaction(ledgerMutations,tx)&&allocation.equals(tx.allocation()),"Actual published local Darwin ledger mutation unavailable");
        try{
            observe(check);authority.verifyLocalLedgerTransaction(request,reservation,actual,tx);ledgerMutations.put(tx.kind(),tx.evidence());
            R8NativeLedgerReservationAccess.Result<T> result=R8NativeLedgerReservationAccess.perform(tx,allocation,mutation,check,
                    (offset,bytes)->memory.asSlice(offset,bytes).toByteArray(),
                    (offset,bytes)->memory.asSlice(offset,bytes.length).copyFrom(MemorySegment.ofArray(bytes)));
            observe(check);authority.verifyLocalLedgerTransaction(request,reservation,actual,tx);
            return result;
        }catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    /** Map the actual published common ledger after exec, while the owner retains the kernel-stopped target.
     * The source backing is remapped without copying or replacing any existing target region. */
    synchronized TargetView mapTarget(R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(gate);Objects.requireNonNull(root);Objects.requireNonNull(check);
        require(state==State.LOCALLY_PUBLISHED&&!peerAttempted&&peer==null,"Actual Darwin published mapping delegation already attempted or unavailable");
        return mapTarget(gate,root,null,check);
    }
    synchronized TargetView mapFreshTarget(R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,Ref role,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(role);require(state==State.ALLOCATED&&start==null&&!peerAttempted&&peer==null,"Actual Darwin virgin mapping already used or delegated");
        return mapTarget(gate,root,role,check);
    }
    private TargetView mapTarget(R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,Ref role,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        try{
            return gate.withGatedRoot(root,(remote,proof)->{
                check.check();observe(check);
                if(role==null)peerAdmission=authority.admitGatedTarget(request,reservation,actual,gate,root);
                else{freshHash=localZeroHash(check);freshRole=role;peerAdmission=authority.admitFreshTarget(request,reservation,actual,role,freshHash,gate,root);}
                peerAttempted=true;
                // VM_FLAGS_FIXED == 0, without VM_FLAGS_OVERWRITE. An occupied
                // target address is a refusal; no relocated or replacement view.
                try(ResourceScope nativeCall=ResourceScope.newConfinedScope()){
                    MemorySegment destination=mem(8,nativeCall),current=mem(4,nativeCall),maximum=mem(4,nativeCall);
                    MemoryAccess.setLong(destination,actual.address().longValue());
                    int result=api.i("mach_vm_remap",remote,destination.address(),actual.mappedBytes(),0L,0,host.task(),actual.address().longValue(),0,current.address(),maximum.address(),INHERIT_NONE);
                    require(result==0&&unsigned(MemoryAccess.getLong(destination)).equals(actual.address())&&MemoryAccess.getInt(current)==RW&&MemoryAccess.getInt(maximum)==RW,"Actual same-address Darwin shared remap or protection unavailable");
                }
                Vm view=exactView(api,Math.toIntExact(root.birth().identity().pid()),actual.address(),actual.mappedBytes());
                require(view.objectId()==actual.objectId(),"Actual Darwin target shared-object identity differs");
                String digest=compareTarget(remote,check);if(role!=null)require(freshHash.equals(digest),"Actual fresh Darwin target bytes differ from all-zero source");
                observe(check);require(view.equals(exactView(api,Math.toIntExact(root.birth().identity().pid()),actual.address(),actual.mappedBytes())),"Actual target mapping changed during readback");
                TargetObservation target=new TargetObservation(root.birth().identity(),proof.evidence(),actual.address(),actual.mappedBytes(),view.objectId(),view.protection(),view.maximum(),view.inheritance(),view.shareMode(),actual.sharedBackingIdentity(),digest);
                Ref receipt=authority.observeGatedTarget(request,reservation,actual,peerAdmission,target);
                peer=new TargetView(peerAdmission,receipt,target);
                if(role==null)gate.registerTerminalBacking(root,this,new Region(allocation,allocation.base(),allocation.mappedBytes()),"COMMON_LEDGER",peer);
                return peer;
            });
        }catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){if(peerAdmission!=null||peerAttempted)throw unresolved(failure);if(failure instanceof R8ExecutionGuard.GuardFailure guard)throw guard;var refused=unavailable("Actual Darwin target mapping preflight refused",false);refused.addSuppressed(failure);throw refused;}
    }
    private String localZeroHash(R8SymbolJson.Checkpoint check){
        try{MessageDigest hash=MessageDigest.getInstance("SHA-256");for(long offset=0;offset<actual.mappedBytes();){check.check();int n=(int)Math.min(65536,actual.mappedBytes()-offset);byte[] data=memory.asSlice(offset,n).toByteArray();for(byte b:data)require(b==0,"Actual virgin Darwin backing is not zero");hash.update(data);offset+=n;}return HexFormat.of().formatHex(hash.digest());}
        catch(NoSuchAlgorithmException failure){throw invalid("SHA-256 unavailable");}
    }
    synchronized String gatedVirginHash(R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.ALLOCATED&&start==null&&freshRole!=null&&peer!=null&&peer.actual().gateProof().equals(gate.proof().evidence())&&peer.actual().root().equals(root.birth().identity()),"Actual virgin Darwin target unavailable");
        try{return gate.withGatedRoot(root,(remote,proof)->{observe(check);Vm view=exactView(api,Math.toIntExact(root.birth().identity().pid()),actual.address(),actual.mappedBytes());String digest=compareTarget(remote,check);require(view.objectId()==actual.objectId()&&view.equals(exactView(api,Math.toIntExact(root.birth().identity().pid()),actual.address(),actual.mappedBytes()))&&freshHash.equals(digest),"Actual virgin Darwin mapping or zero image changed");return digest;});}
        catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    synchronized String gatedReadback(Claim claim,R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.CLAIMED&&start.equals(claim)&&peer!=null&&freshRole!=null&&gatedPublication==null,"Actual gated Darwin runtime claim unavailable");
        try{return gate.withGatedRoot(root,(remote,proof)->{require(peer.actual().gateProof().equals(proof.evidence())&&peer.actual().root().equals(root.birth().identity()),"Actual fresh Darwin target gate differs");observe(check);Vm before=exactView(api,Math.toIntExact(root.birth().identity().pid()),actual.address(),actual.mappedBytes());require(before.objectId()==actual.objectId(),"Actual gated Darwin object identity differs");fence(claim);String digest=compareTarget(remote,check);require(before.equals(exactView(api,Math.toIntExact(root.birth().identity().pid()),actual.address(),actual.mappedBytes())),"Actual gated Darwin mapping changed");observe(check);return digest;});}
        catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    synchronized TargetView finishGatedRuntime(Claim claim,Ref publication,R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(initializedPeer==null,"Actual Darwin initialized target already published");
        try{return gate.withGatedRoot(root,(remote,proof)->{String digest=gatedReadback(claim,gate,root,check);Vm view=exactView(api,Math.toIntExact(root.birth().identity().pid()),actual.address(),actual.mappedBytes());TargetObservation target=new TargetObservation(root.birth().identity(),proof.evidence(),actual.address(),actual.mappedBytes(),view.objectId(),view.protection(),view.maximum(),view.inheritance(),view.shareMode(),actual.sharedBackingIdentity(),digest);Ref observed=authority.observeInitializedTarget(request,reservation,actual,claim,publication,peer,target);gatedPublication=publication;initializedPeer=new TargetView(peerAdmission,observed,target);state=State.LOCALLY_PUBLISHED;return initializedPeer;});}
        catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    synchronized byte[] targetRead(Region region,long offset,int bytes,R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(peer!=null&&state!=State.UNKNOWN&&state!=State.RETIRED&&peer.actual().gateProof().equals(gate.proof().evidence())&&region.allocation().equals(allocation)&&offset>=0&&bytes>0&&offset<=region.bytes()-bytes,"Actual Darwin target read scope differs");long at=Math.addExact(region.address().subtract(allocation.base()).longValueExact(),offset);require(at>=0&&at<=allocation.mappedBytes()-bytes,"Actual Darwin target read extent differs");
        try{return gate.withGatedRoot(root,(remote,proof)->{observe(check);Vm view=targetView(root);require(view.objectId()==actual.objectId(),"Actual Darwin target object identity differs");try(ResourceScope s=ResourceScope.newConfinedScope()){MemorySegment data=mem(bytes,s),n=mem(8,s);api.zero("mach_vm_read_overwrite",remote,actual.address().add(BigInteger.valueOf(at)).longValue(),(long)bytes,data.address().toRawLongValue(),n.address());byte[] result=data.toByteArray();require(MemoryAccess.getLong(n)==bytes&&Arrays.equals(result,memory.asSlice(at,bytes).toByteArray())&&view.equals(targetView(root)),"Actual Darwin target read or shared mapping changed");return result;}});}
        catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    private Vm targetView(R8ActorLedger.ActorRecord root)throws R8ExecutionGuard.GuardFailure{
        int pid=Math.toIntExact(root.birth().identity().pid());if(!targetReadOnly)return exactView(api,pid,actual.address(),actual.mappedBytes());
        Vm vm=region(api,pid,actual.address());boolean shared=vm.shareMode()==4||vm.shareMode()==5||vm.shareMode()==7||vm.shareMode()==3&&(vm.flags()&2)!=0;
        require(vm.address().equals(actual.address())&&vm.bytes()==actual.mappedBytes()&&vm.protection()==1&&vm.maximum()==1&&vm.inheritance()==INHERIT_NONE&&vm.offset()==0&&(vm.flags()&1)==0&&shared&&vm.objectId()==actual.objectId(),"Actual exact shared read-only NX Darwin startup mapping differs");return vm;
    }
    synchronized TargetObservation sealTargetReadOnly(R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!targetReadOnly&&initializedPeer!=null&&state==State.LOCALLY_PUBLISHED&&peer.actual().gateProof().equals(gate.proof().evidence()),"Actual Darwin initialized startup mapping unavailable for seal");
        try{return gate.withGatedRoot(root,(remote,proof)->{check.check();observe(check);String before=compareTarget(remote,check);require(before.equals(initializedPeer.actual().localAndTargetSha256()),"Actual Darwin startup input bytes changed before protection seal");
            api.zero("mach_vm_protect",remote,actual.address().longValueExact(),actual.mappedBytes(),0,1);api.zero("mach_vm_protect",remote,actual.address().longValueExact(),actual.mappedBytes(),1,1);targetReadOnly=true;
            Vm view=targetView(root);String after=compareTarget(remote,check);require(before.equals(after)&&view.equals(targetView(root)),"Actual Darwin input-bank seal or exact bytes differ");return new TargetObservation(root.birth().identity(),proof.evidence(),actual.address(),actual.mappedBytes(),view.objectId(),view.protection(),view.maximum(),view.inheritance(),view.shareMode(),actual.sharedBackingIdentity(),after);});}
        catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    /** The local view retains the actual non-copy shared backing after the
     * guard has reaped its exact native child. The guard's one-shot terminal
     * permit supplies the physical no-writer boundary; it is not a receipt. */
    synchronized byte[] terminalRead(Region region,long offset,int bytes,R8MacGuard.NativeRootGate.TerminalPermit permit,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(peer!=null&&state!=State.UNKNOWN&&state!=State.RETIRED&&peer.actual().gateProof().equals(permit.gate().evidence())&&peer.actual().root().equals(permit.gate().root().birth().identity())&&region.allocation().equals(allocation)&&offset>=0&&bytes>0&&offset<=region.bytes()-bytes,"Actual Darwin terminal backing custody differs");
        long at=Math.addExact(region.address().subtract(allocation.base()).longValueExact(),offset);require(at>=0&&at<=allocation.mappedBytes()-bytes,"Actual Darwin terminal backing extent differs");
        try{
            permit.verify();observe(check);VarHandle.fullFence();byte[] actual=memory.asSlice(at,bytes).toByteArray();
            VarHandle.fullFence();require(Arrays.equals(actual,memory.asSlice(at,bytes).toByteArray()),"Actual Darwin terminal shared bytes changed after owned wait4");
            observe(check);permit.verify();return actual;
        }catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    /** Mutate only the selected shared ledger after the Darwin guard has
     * captured the exact wait4 terminal boundary and proved the child reaped. */
    synchronized <T>R8NativeLedgerReservationAccess.Result<T> terminalMutation(
            R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Ref boundary,
            R8MacGuard.NativeRootGate.TerminalPermit permit,
            R8NativeBootstrapHeap.LocalLedgerTransaction transaction,
            R8NativeLedgerReservationAccess.Mutation<T> mutation,
            R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        try{
            verifyTerminalBoundary(heap,supervisor,boundary,permit);observe(check);
            Map<String,Object> proof=supervisor.readNativeAdmissionContent(transaction.evidence());
            require("ACTUAL_DARWIN_NATIVE_TERMINAL_LEDGER_TRANSACTION".equals(proof.get("kind"))
                    &&boundary.wire().equals(proof.get("actual_terminal_boundary_ref"))
                    &&heap.lease().leaseId().equals(proof.get("lease_id"))
                    &&allocation.receipt().wire().equals(proof.get("allocation_ref")),
                    "Actual Darwin terminal ledger mutation authority differs");
            var result=R8NativeLedgerReservationAccess.perform(transaction,allocation,mutation,check,
                    (offset,count)->memory.asSlice(offset,count).toByteArray(),
                    (offset,value)->memory.asSlice(offset,value.length).copyFrom(MemorySegment.ofArray(value)));
            observe(check);verifyTerminalBoundary(heap,supervisor,boundary,permit);return result;
        }catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    /** Compare-and-write a selected runtime acknowledgement word after the
     * exact Darwin process-retirement boundary. The transaction reserves only
     * the caller-selected span and is re-read across the full local mapping. */
    synchronized void terminalCompareAndWrite(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Ref boundary,
                                               R8MacGuard.NativeRootGate.TerminalPermit permit,Region region,long offset,
                                               String role,byte[] expected,byte[] update,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(expected);Objects.requireNonNull(update);
        require(expected.length==update.length&&expected.length>0&&region.allocation().equals(allocation)
                &&offset>=0&&offset<=region.bytes()-expected.length,
                "Actual Darwin terminal compare-and-write extent differs");
        boolean allowed=role.equals("COMMON_LEDGER")&&offset==R8NativeSidecars.fieldOffset("LedgerDirectoryPrefix","next_identity")&&expected.length==8
                ||role.equals("NATIVE_OUTCOME_DIRECTORY")&&offset==R8NativeActorLowering.offset(R8NativeActorLowering.OUTCOMES,"retained_through")&&expected.length==16;
        require(allowed,"Actual Darwin terminal compare-and-write outside runtime acknowledgement fields");
        byte[] before=terminalRead(region,offset,expected.length,permit,check);
        require(Arrays.equals(before,expected),"Actual Darwin terminal compare-and-write prior bytes differ");
        var span=new R8NativeLedgerReservationAccess.Span(region,offset,expected.length);
        Ref evidence=supervisor.retainMetadata("darwin-terminal-runtime-acknowledgement",Json.obj(
                "kind","ACTUAL_DARWIN_NATIVE_TERMINAL_LEDGER_TRANSACTION",
                "identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),
                "allocation_ref",allocation.receipt().wire(),"actual_terminal_boundary_ref",boundary.wire(),
                "phase","OUTCOME_RETENTION_ACKNOWLEDGEMENT","role",role,
                "fields",List.of(Json.obj("address",region.address().add(BigInteger.valueOf(offset)).toString(),
                        "offset",Long.toString(offset),"bytes",Integer.toString(expected.length),
                        "before_sha256",Archive.sha256(expected),"after_sha256",Archive.sha256(update)))));
        var transaction=new R8NativeBootstrapHeap.LocalLedgerTransaction(
                R8NativeBootstrapHeap.LocalTransactionKind.SETTLE,allocation,List.of(region),List.of(span),evidence);
        var result=terminalMutation(heap,supervisor,boundary,permit,transaction,access->{
            require(Arrays.equals(access.read(region,offset,expected.length),expected),
                    "Actual Darwin terminal acknowledgement changed before write");
            access.write(span,update);access.fence();return Boolean.TRUE;
        },check);
        require(result.actualFullBackingSha256()!=null&&!result.actualFullBackingSha256().isBlank(),
                "Actual Darwin terminal acknowledgement full-backing readback missing");
        require(Arrays.equals(terminalRead(region,offset,update.length,permit,check),update),
                "Actual Darwin terminal acknowledgement write readback differs");
    }
    private void verifyTerminalBoundary(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Ref boundary,
                                        R8MacGuard.NativeRootGate.TerminalPermit permit)throws R8ExecutionGuard.GuardFailure{
        require((state==State.LOCALLY_PUBLISHED||state==State.ALLOCATED)&&peer!=null
                &&request.binding().equals(heap.binding())&&permit.gate().evidence().equals(peer.actual().gateProof())
                &&permit.gate().root().birth().identity().equals(peer.actual().root()),
                "Actual Darwin published target backing unavailable at terminal boundary");
        supervisor.verifyControllerNativeProof(boundary);permit.verify();Map<String,Object> proof=supervisor.readNativeAdmissionContent(boundary);
        require("ACTUAL_DARWIN_NATIVE_TERMINAL_BACKING_CAPTURE".equals(proof.get("kind"))
                &&heap.lease().runId().equals(proof.get("run_id"))
                &&heap.lease().operationId().equals(proof.get("operation_id"))
                &&heap.lease().leaseId().equals(proof.get("lease_id"))
                &&permit.gate().evidence().wire().equals(proof.get("actual_root_gate_ref"))
                &&permit.gate().root().birth().observation().wire().equals(proof.get("actual_root_birth_ref"))
                &&Boolean.TRUE.equals(proof.get("physical_root_reaped")),
                "Actual Darwin terminal owner or wait4 boundary differs");
        Ref actorBoundary=permit.actorBoundary();supervisor.verifyControllerNativeProof(actorBoundary);
        Map<String,Object> retired=supervisor.readNativeAdmissionContent(actorBoundary);
        require("ACTUAL_DARWIN_NATIVE_TERMINAL_BOUNDARY".equals(retired.get("kind"))
                &&heap.lease().runId().equals(retired.get("run_id"))
                &&heap.lease().operationId().equals(retired.get("operation_id"))
                &&heap.lease().leaseId().equals(retired.get("lease_id"))
                &&boundary.wire().equals(retired.get("actual_wait4_backing_capture_ref"))
                &&permit.gate().evidence().wire().equals(retired.get("actual_root_gate_ref"))
                &&permit.gate().root().birth().observation().wire().equals(retired.get("actual_root_birth_ref"))
                &&Boolean.TRUE.equals(retired.get("actual_all_target_actors_retired")),
                "Actual Darwin ledger transaction lacks the matching exact root-retirement boundary");
        List<Map<String,Object>> selected=Json.array(proof.get("actual_selected_shared_backing_readbacks")).stream().map(Json::object)
                .filter(row->allocation.receipt().wire().equals(row.get("allocation_ref"))).toList();
        require(selected.size()==1&&peer.observed().wire().equals(selected.get(0).get("actual_target_mapping_ref"))
                &&actual.address().toString().equals(selected.get(0).get("actual_region_address"))
                &&Long.toString(actual.mappedBytes()).equals(selected.get(0).get("actual_region_bytes")),
                "Actual Darwin terminal capture does not contain this exact shared allocation");
        permit.verify();
    }
    synchronized byte[] liveRead(Region region,long offset,int bytes,R8MacGuard.NativeRootGate.LivePermit permit,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(peer!=null&&state!=State.UNKNOWN&&state!=State.RETIRED&&peer.actual().gateProof().equals(permit.gate().evidence())&&region.allocation().equals(allocation)&&offset>=0&&bytes>0&&offset<=region.bytes()-bytes,"Actual Darwin live protected read custody differs");
        long at=Math.addExact(region.address().subtract(allocation.base()).longValueExact(),offset);require(at>=0&&at<=allocation.mappedBytes()-bytes,"Actual Darwin live protected read extent differs");
        try{permit.verify();observe(check);Vm view=targetView(permit.gate().root());byte[] local=memory.asSlice(at,bytes).toByteArray();
            try(ResourceScope nativeCall=ResourceScope.newConfinedScope()){
                MemorySegment value=mem(bytes,nativeCall),count=mem(8,nativeCall);api.zero("mach_vm_read_overwrite",permit.taskPort(),actual.address().add(BigInteger.valueOf(at)).longValue(),(long)bytes,value.address().toRawLongValue(),count.address());
                require(MemoryAccess.getLong(count)==bytes&&Arrays.equals(local,value.toByteArray())&&Arrays.equals(local,memory.asSlice(at,bytes).toByteArray())&&view.equals(targetView(permit.gate().root())),"Actual Darwin stopped shared readback differs");
            }permit.verify();return local;
        }catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    synchronized void liveCompareAndWrite(Region region,long offset,byte[] expected,byte[] update,R8MacGuard.NativeRootGate.LivePermit permit,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!targetReadOnly&&expected.length==update.length&&expected.length>0,"Actual Darwin live acknowledgement geometry differs");
        try{require(Arrays.equals(expected,liveRead(region,offset,expected.length,permit,check)),"Actual Darwin stopped acknowledgement predecessor differs");long at=Math.addExact(region.address().subtract(allocation.base()).longValueExact(),offset);
            memory.asSlice(at,update.length).copyFrom(MemorySegment.ofArray(update));VarHandle.fullFence();require(Arrays.equals(update,liveRead(region,offset,update.length,permit,check)),"Actual Darwin stopped acknowledgement readback differs");
        }catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    private String compareTarget(int target,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MessageDigest hash=MessageDigest.getInstance("SHA-256");MemorySegment data=mem(Math.min(65536,actual.mappedBytes()),s),size=mem(8,s);
            for(long offset=0;offset<actual.mappedBytes();){
                check.check();int length=(int)Math.min(data.byteSize(),actual.mappedBytes()-offset);long address=actual.address().add(BigInteger.valueOf(offset)).longValue();
                byte[] local=memory.asSlice(offset,length).toByteArray();MemoryAccess.setLong(size,0);
                api.zero("mach_vm_read_overwrite",target,address,(long)length,data.address().toRawLongValue(),size.address());
                require(MemoryAccess.getLong(size)==length&&Arrays.equals(local,data.asSlice(0,length).toByteArray())&&Arrays.equals(local,memory.asSlice(offset,length).toByteArray()),"Actual remote and local native backing bytes differ");
                hash.update(local);offset=Math.addExact(offset,length);
            }
            return HexFormat.of().formatHex(hash.digest());
        }catch(NoSuchAlgorithmException failure){throw invalid("SHA-256 digest unavailable");}
    }
    synchronized <T>RootLedgerView<T> mutateRootLedger(R8NativeBootstrapHeap.DarwinRootLedgerTransaction tx,R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8NativeLedgerReservationAccess.Mutation<T> mutation,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.LOCALLY_PUBLISHED&&peer!=null&&rootTransaction==null&&allocation.equals(tx.allocation())&&peer.observed().equals(tx.originalTargetView())&&gate.proof().equals(tx.gate())&&root.birth().identity().equals(peer.actual().root()),"Actual Darwin target root accounting unavailable or already attempted");
        try{return gate.withGatedRoot(root,(remote,proof)->{
            check.check();observe(check);authority.verifyRootAccounting(request,reservation,actual,tx);rootTransaction=tx;
            Vm view=exactView(api,Math.toIntExact(root.birth().identity().pid()),actual.address(),actual.mappedBytes());require(view.objectId()==actual.objectId()&&compareTarget(remote,check).equals(tx.expectedBeforeSha256())&&gate.primaryThread(root).equals(tx.primaryThread()),"Actual Darwin target ledger or root thread changed before accounting");
            var converted=R8NativeLedgerReservationAccess.performRoot(tx,allocation,mutation,check,(offset,count)->memory.asSlice(offset,count).toByteArray(),(offset,bytes)->memory.asSlice(offset,bytes.length).copyFrom(MemorySegment.ofArray(bytes)));
            VarHandle.fullFence();observe(check);require(view.equals(exactView(api,Math.toIntExact(root.birth().identity().pid()),actual.address(),actual.mappedBytes()))&&gate.primaryThread(root).equals(tx.primaryThread()),"Actual Darwin mapped ledger or primary thread changed after accounting");
            String after=compareTarget(remote,check);require(after.equals(converted.afterFullBackingSha256()),"Actual Darwin remote ledger did not observe exact root counter writes");
            TargetObservation target=new TargetObservation(root.birth().identity(),proof.evidence(),actual.address(),actual.mappedBytes(),view.objectId(),view.protection(),view.maximum(),view.inheritance(),view.shareMode(),actual.sharedBackingIdentity(),after);
            Ref observed=authority.observeRootAccounting(request,reservation,actual,tx,target);return new RootLedgerView<>(converted.value(),observed,converted.beforeFullBackingSha256(),after);
        });}catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    synchronized void hold()throws R8ExecutionGuard.GuardFailure{if(state==State.RETIRED||state==State.UNKNOWN)return;state=State.UNKNOWN;authority.holdUnknown(request,reservation,custody());}
    synchronized void retire(Ref retirement,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require((state==State.ALLOCATED||state==State.LOCALLY_PUBLISHED)&&!peerAttempted,"Actual Darwin mapping retirement requires known undelegated state or separately observed target retirement");Objects.requireNonNull(retirement);
        release(retirement,check);
    }
    synchronized void retireAfterProcess(Ref history,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(peer!=null&&(state==State.ALLOCATED||state==State.LOCALLY_PUBLISHED),"Actual Darwin delegated map retirement unavailable");
        try{Ref retirement=authority.observeTargetRetirement(request,reservation,actual,peer,history);release(retirement,check);}
        catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    private void release(Ref retirement,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        try{observe(check);authority.verifyRetirement(request,reservation,actual,retirement);state=State.RETIRING;scope.close();api.zero("munmap",MemoryAddress.ofLong(actual.address().longValue()),actual.mappedBytes());unmapped=true;
            verifyUnmapped(api,host.task(),actual.address(),actual.mappedBytes());api.zero("close",actual.descriptor());closed=true;authority.release(request,reservation,actual,commit,retirement,custody());state=State.RETIRED;
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    private Custody custody(){return new Custody(actual.originalUnlinkedName(),actual.descriptor(),actual.address(),actual.mappedBytes(),true,true,unmapped,closed);}
    private R8ExecutionGuard.GuardFailure unresolved(Throwable cause){state=State.UNKNOWN;var error=unavailable("Actual Darwin protected mapping custody unresolved",true);error.addSuppressed(cause);try{authority.holdUnknown(request,reservation,custody());}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){error.addSuppressed(hold);}return error;}
    private void observe(R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        check.check();require(scope.isAlive()&&ProcessHandle.current().pid()==actual.host().pid()&&generation().equals(actual.host().generation())&&R8FileIdentity.identity(request.approvedRoot()).equals(actual.host().rootIdentity()),"Actual Darwin process/root identity changed");
        Fd fd=verifyFd(api,actual.host(),actual.descriptor(),actual.originalUnlinkedName(),actual.mappedBytes(),actual.address());Vm vm=exactView(api,actual.host().pid(),actual.address(),actual.mappedBytes());require(fd.mode()==actual.ownerMode()&&fd.gid()==actual.ownerGid()&&api.i("fcntl",actual.descriptor(),F_GETFD)==actual.fdFlags()&&vm.objectId()==actual.objectId(),"Actual Darwin protected backing identity changed");
    }

    private static HostMaterial host(Request request,Authority authority,Native api,R8SymbolJson.Checkpoint check)throws IOException,R8ExecutionGuard.GuardFailure{
        String arch=System.getProperty("os.arch","").toLowerCase(Locale.ROOT);boolean x64=arch.equals("x86_64")||arch.equals("amd64"),arm=arch.equals("aarch64")||arch.equals("arm64");var expected=x64?R8HostProviders.Architecture.X86_64:R8HostProviders.Architecture.AARCH64;
        require((x64||arm)&&request.hostFacts().controlArchitecture()==expected&&request.hostFacts().nativeArchitecture()==expected&&request.binding().grant().target()==(x64?R8Product.Target.T_MX:R8Product.Target.T_MA),"Actual approved native Darwin architecture differs");
        int pid=api.i("getpid"),page=api.i("getpagesize");long uid=Integer.toUnsignedLong(api.i("geteuid")),gid=Integer.toUnsignedLong(api.i("getegid"));require(pid>0&&pid==ProcessHandle.current().pid()&&page>=4096&&(page&(page-1))==0,"Actual Darwin owner process/page geometry unavailable");
        boolean translationObserved;try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment value=mem(4,s),length=mem(8,s);MemoryAccess.setLong(length,4L);int rc=api.i("sysctlbyname",CLinker.toCString("sysctl.proc_translated",s).address(),value.address(),length.address(),NULL,0L);
            if(rc==0){require(MemoryAccess.getLong(length)==4&&MemoryAccess.getInt(value)==0,"Actual process is translated or translation observation differs");translationObserved=true;}
            else{require(MemoryAccess.getInt(api.p("__error").asSegment(4,s))==2,"Actual Darwin native translation observation unavailable");translationObserved=false;}
        }
        Map<String,String> sdk=verifySdk(request,check);authority.verifySdkAbi(request,sdk,SDK_LAYOUTS);
        List<ModuleObservation> modules=inspectModules(api,pid,expected,request.binding().grant().profile().cap("per_file_bytes"),check);
        for(ModuleObservation observed:modules){Module approved=request.modules().get(observed.installName());
            require(approved!=null&&approved.installName().equals(observed.installName())&&observed.imageUuid().equals(approved.imageUuid()),"Actual loaded Darwin image outside approved module binding");
            if(approved.file()!=null){require(approved.file().path().equals(Path.of(approved.installName()).toRealPath()),"Actual dylib file pin differs from loaded install name");pinned(request,approved.file());}
            authority.verifyModule(request,approved,observed);
        }
        int task;try(ResourceScope s=ResourceScope.newConfinedScope()){MemoryAddress data=api.addresses.get("mach_task_self_");requireReadable(api,pid,word(data),4);task=MemoryAccess.getInt(data.asSegment(4,s));require(task!=0,"Actual own Mach task port unavailable");}
        HostObservation observation=new HostObservation(pid,generation(),arch,uid,gid,page,R8FileIdentity.identity(request.approvedRoot()),translationObserved,request.sdkVersion().sha256(),sdk,SDK_LAYOUTS,modules);return new HostMaterial(observation,task);
    }
    /** Observe the selected SDK files and real libSystem image population before reserving backing. */
    static InstallationObservation inspectInstallation(R8Policy.Grant grant,R8HostProviders.HostFacts facts,Path sdkRoot,
            R8HostProviders.PinnedFile sdkVersion,Map<String,R8HostProviders.PinnedFile> headers,Map<String,Long> approvedLayout,
            R8SymbolJson.Checkpoint check)throws IOException,R8ExecutionGuard.GuardFailure{
        require(grant.host()==R8Product.Host.MACOS&&"Mac OS X".equals(System.getProperty("os.name"))&&Runtime.version().feature()==17&&approvedLayout.equals(SDK_LAYOUTS),"Actual Darwin Java17 SDK layout authority unavailable");
        String arch=System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);R8HostProviders.Architecture architecture=switch(arch){case "amd64","x86_64"->R8HostProviders.Architecture.X86_64;case "arm64","aarch64"->R8HostProviders.Architecture.AARCH64;default->throw invalid("Actual Darwin supervisor architecture unavailable");};
        require(facts.nativeArchitecture()==architecture&&facts.controlArchitecture()==architecture&&grant.target()==(architecture==R8HostProviders.Architecture.X86_64?R8Product.Target.T_MX:R8Product.Target.T_MA),"Actual Darwin supervisor and native target differ");
        long limit=grant.profile().cap("per_file_bytes");Map<String,String> digests=observeApprovedSdk(grant,sdkRoot,sdkVersion,headers,approvedLayout,check);
        Native api=new Native();int pid=api.i("getpid"),page=api.i("getpagesize");require(pid==ProcessHandle.current().pid()&&page>=4096&&(page&(page-1))==0,"Actual Darwin supervisor identity or page geometry unavailable");
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment value=mem(4,scope),length=mem(8,scope);MemoryAccess.setLong(length,4L);
            int code=api.i("sysctlbyname",CLinker.toCString("sysctl.proc_translated",scope).address(),value.address(),length.address(),NULL,0L);
            if(code==0)require(MemoryAccess.getLong(length)==4&&MemoryAccess.getInt(value)==0,"Actual Darwin supervisor is translated");
            else require(MemoryAccess.getInt(api.p("__error").asSegment(4,scope))==2,"Actual Darwin supervisor translation observation unavailable");
        }
        List<ModuleObservation> modules=inspectModules(api,pid,architecture,limit,check);check.check();
        return new InstallationObservation(pid,generation(),page,digests,SDK_LAYOUTS,modules);
    }
    static Map<String,String> observeApprovedSdk(R8Policy.Grant grant,Path sdkRoot,R8HostProviders.PinnedFile sdkVersion,Map<String,R8HostProviders.PinnedFile> headers,Map<String,Long> approvedLayout,R8SymbolJson.Checkpoint check)throws IOException{
        require(approvedLayout.equals(SDK_LAYOUTS),"Approved Darwin SDK ABI layout differs");grant.requireRoot(R8Policy.RootAccess.READ_ONLY,sdkRoot,true);grant.requireRoot(R8Policy.RootAccess.READ_ONLY,sdkVersion.path(),true);
        for(var pin:headers.values())grant.requireRoot(R8Policy.RootAccess.READ_ONLY,pin.path(),true);
        return verifySdk(sdkRoot,sdkVersion,headers,grant.profile().cap("per_file_bytes"),check);
    }
    private static Map<String,String> verifySdk(Request request,R8SymbolJson.Checkpoint check)throws IOException{
        return verifySdk(request.sdkRoot(),request.sdkVersion(),request.sdkHeaders(),request.binding().grant().profile().cap("per_file_bytes"),check);
    }
    private static Map<String,String> verifySdk(Path sdkRoot,R8HostProviders.PinnedFile sdkVersion,Map<String,R8HostProviders.PinnedFile> sdkHeaders,long limit,R8SymbolJson.Checkpoint check)throws IOException{
        require(sdkRoot.equals(sdkRoot.toRealPath())&&sdkHeaders.keySet().equals(SDK_HEADERS)&&sdkVersion.path().equals(sdkRoot.resolve("SDKSettings.json").toRealPath()),"Actual exact Darwin SDK header population differs");
        Map<String,Object> settings=Json.object(Json.parse(pinned(sdkVersion,limit)));require("15.5".equals(settings.get("Version"))&&"macosx15.5".equals(settings.get("CanonicalName")),"Actual macOS 15.5 SDK identity differs");
        Map<String,String> digests=new LinkedHashMap<>();for(var entry:sdkHeaders.entrySet()){check.check();require(entry.getValue().path().equals(sdkRoot.resolve("usr/include").resolve(entry.getKey()).toRealPath()),"Actual selected SDK header path differs");pinned(entry.getValue(),limit);digests.put(entry.getKey(),entry.getValue().sha256());}return Map.copyOf(digests);
    }
    private static byte[] pinned(Request request,R8HostProviders.PinnedFile pin){return pinned(pin,request.binding().grant().profile().cap("per_file_bytes"));}
    private static byte[] pinned(R8HostProviders.PinnedFile pin,long limit){require(pin.sizeBytes()>0&&pin.sizeBytes()<=limit,"Actual pinned Darwin input exceeds bound");String before=R8FileIdentity.identity(pin.path());byte[] bytes=R8FileIdentity.read(pin.path(),pin.sizeBytes());require(bytes.length==pin.sizeBytes()&&Archive.sha256(bytes).equals(pin.sha256())&&before.equals(R8FileIdentity.identity(pin.path())),"Actual pinned Darwin input differs");return bytes;}
    private record ImageHeader(String uuid,String identityDigest,long bytes){}
    private record CacheIdentity(String uuid,BigInteger base,long bytes){boolean includes(BigInteger at,long extent){return at.compareTo(base)>=0&&end(at,extent).compareTo(end(base,bytes))<=0;}}
    private static CacheIdentity currentCache(Native api)throws R8ExecutionGuard.GuardFailure{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment uuid=mem(16,scope),length=mem(8,scope);
            byte present=(byte)api.call("_dyld_get_shared_cache_uuid",uuid.address());
            MemoryAddress base=api.p("_dyld_get_shared_cache_range",length.address());long bytes=MemoryAccess.getLong(length);
            if(present==0){require(!valid(base)&&bytes==0,"Actual dyld cache identity is inconsistent");return null;}
            require(present==1&&valid(base)&&bytes>0&&!Arrays.equals(uuid.toByteArray(),new byte[16]),"Actual loaded dyld shared-cache identity unavailable");
            return new CacheIdentity(HexFormat.of().formatHex(uuid.toByteArray()),word(base),bytes);
        }
    }
    private static List<ModuleObservation> inspectModules(Native api,int pid,R8HostProviders.Architecture arch,long limit,R8SymbolJson.Checkpoint check)throws IOException,R8ExecutionGuard.GuardFailure{
        Map<String,BigInteger> bases=new LinkedHashMap<>();Map<String,Map<String,String>> symbols=new LinkedHashMap<>();
        for(var entry:api.addresses.entrySet()){
            check.check();BigInteger pointer=word(entry.getValue());Vm mapping=region(api,pid,pointer);require(mapping.address().compareTo(pointer)<=0&&end(mapping.address(),mapping.bytes()).compareTo(pointer)>0,"Actual Darwin symbol address outside live mapping");
            if(entry.getKey().equals("mach_task_self_"))require((mapping.protection()&1)!=0,"Actual Mach task data unavailable");else require((mapping.protection()&4)!=0&&(mapping.protection()&2)==0,"Actual fixed libSystem entrypoint is not in an executable read-only mapping");
            try(ResourceScope s=ResourceScope.newConfinedScope()){
                MemorySegment info=mem(32,s);require(api.i("dladdr",entry.getValue(),info.address())!=0,"Actual loaded Darwin symbol module unavailable");MemoryAddress namePointer=MemoryAccess.getAddress(info),basePointer=MemoryAccess.getAddressAtOffset(info,8);require(valid(namePointer)&&valid(basePointer),"Actual dyld module path/base unavailable");
                String path=cstring(api,pid,namePointer,s);require(path.startsWith("/usr/lib/"),"Actual libSystem component is outside the Darwin system image population");
                BigInteger base=word(basePointer),old=bases.putIfAbsent(path,base);require(old==null||old.equals(base),"Actual Darwin image base differs across symbols");symbols.computeIfAbsent(path,ignored->new LinkedHashMap<>()).put(entry.getKey(),pointer.toString());
            }
        }
        CacheIdentity cache=currentCache(api);List<ModuleObservation> result=new ArrayList<>();for(var entry:bases.entrySet()){
            check.check();ImageHeader header=imageHeader(api,pid,entry.getValue(),arch,limit);
            String cacheUuid=null;if(cache!=null&&cache.includes(entry.getValue(),header.bytes())){
                require(symbols.get(entry.getKey()).values().stream().map(BigInteger::new).allMatch(address->cache.includes(address,1)),"Actual loaded Darwin export outside its shared cache");cacheUuid=cache.uuid();
            }
            result.add(new ModuleObservation(entry.getKey(),header.uuid(),entry.getValue(),symbols.get(entry.getKey()),header.identityDigest(),cacheUuid));
        }return List.copyOf(result);
    }
    private static ImageHeader imageHeader(Native api,int pid,BigInteger base,R8HostProviders.Architecture arch,long limit)throws R8ExecutionGuard.GuardFailure{
        requireReadable(api,pid,base,32);try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemoryAddress pointer=MemoryAddress.ofLong(base.longValue());ByteBuffer header=ByteBuffer.wrap(pointer.asSegment(32,s).toByteArray()).order(ByteOrder.LITTLE_ENDIAN);require(header.getInt(0)==0xfeedfacf&&header.getInt(4)==(arch==R8HostProviders.Architecture.X86_64?0x01000007:0x0100000c),"Actual libSystem Mach-O image architecture differs");int count=header.getInt(16),bytes=header.getInt(20);require(count>0&&bytes>=8&&count<=bytes/8&&32L+bytes<=limit,"Actual loaded Mach-O commands exceed approved bound");requireReadable(api,pid,base,32L+bytes);
            byte[] raw=pointer.asSegment(32L+bytes,s).toByteArray();ByteBuffer all=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);int cursor=32;String uuid=null;for(int i=0;i<count;i++){require(cursor<=raw.length-8,"Actual Mach-O load command header truncated");int command=all.getInt(cursor),size=all.getInt(cursor+4);require(size>=8&&(size&7)==0&&size<=raw.length-cursor,"Actual Mach-O load command extent differs");if(command==0x1b){require(size==24&&uuid==null,"Actual Mach-O UUID command differs");uuid=HexFormat.of().formatHex(raw,cursor+8,cursor+24);}cursor+=size;}require(cursor==raw.length&&uuid!=null,"Actual loaded Mach-O UUID unavailable");return new ImageHeader(uuid,Archive.sha256(raw),raw.length);
        }
    }
    private static String cstring(Native api,int pid,MemoryAddress pointer,ResourceScope s)throws R8ExecutionGuard.GuardFailure{BigInteger at=word(pointer);Vm vm=region(api,pid,at);require((vm.protection()&1)!=0&&vm.address().compareTo(at)<=0&&end(vm.address(),vm.bytes()).compareTo(at)>0,"Actual dyld image path pointer unavailable");int count=end(vm.address(),vm.bytes()).subtract(at).min(BigInteger.valueOf(4096)).intValueExact();return cstring(pointer.asSegment(count,s).toByteArray());}
    private static String cstring(byte[] bytes){int end=0;while(end<bytes.length&&bytes[end]!=0)end++;require(end>0&&end<bytes.length,"Actual native string not terminated within observed extent");return new String(bytes,0,end,StandardCharsets.UTF_8);}
    private static void requireReadable(Native api,int pid,BigInteger address,long bytes)throws R8ExecutionGuard.GuardFailure{Vm vm=region(api,pid,address);require((vm.protection()&1)!=0&&vm.address().compareTo(address)<=0&&end(vm.address(),vm.bytes()).compareTo(end(address,bytes))>=0,"Actual readable native image extent unavailable");}
    private static Fd verifyFd(Native api,HostObservation host,int descriptor,String name,long bytes,BigInteger address)throws R8ExecutionGuard.GuardFailure{
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment value=mem(FD_INFO_BYTES,s);require(api.i("proc_pidfdinfo",host.pid(),descriptor,PROC_FD_SHM_INFO,value.address(),FD_INFO_BYTES)==FD_INFO_BYTES,"Actual Darwin shared descriptor observation unavailable");
            ByteBuffer data=ByteBuffer.wrap(value.toByteArray()).order(ByteOrder.LITTLE_ENDIAN);Fd fd=new Fd(data.getInt(4),Short.toUnsignedInt(data.getShort(28)),Integer.toUnsignedLong(data.getInt(40)),Integer.toUnsignedLong(data.getInt(44)),data.getLong(112),unsigned(data.getLong(160)),cstring(Arrays.copyOfRange(data.array(),168,FD_INFO_BYTES)));
            int flags=api.i("fcntl",descriptor,F_GETFD);require(fd.name().equals(name)&&fd.uid()==host.uid()&&(fd.mode()&0777)==0600&&fd.bytes()==bytes&&fd.mappedAddress().equals(address)&&flags>=0&&(flags&FD_CLOEXEC)!=0&&(fd.status()&2)!=0,"Actual private CLOEXEC POSIX shared descriptor/owner/extent differs");return fd;
        }
    }
    private static Vm region(Native api,int pid,BigInteger address)throws R8ExecutionGuard.GuardFailure{try(ResourceScope s=ResourceScope.newConfinedScope()){MemorySegment value=mem(REGION_BYTES,s);require(api.i("proc_pidinfo",pid,PROC_REGION_INFO,address.longValue(),value.address(),REGION_BYTES)==REGION_BYTES,"Actual Darwin VM region observation unavailable");ByteBuffer data=ByteBuffer.wrap(value.toByteArray()).order(ByteOrder.LITTLE_ENDIAN);long bytes=data.getLong(88);require(bytes>0,"Actual Darwin VM region extent unavailable");return new Vm(data.getInt(0),data.getInt(4),data.getInt(8),data.getInt(12),data.getLong(16),data.getInt(60),Integer.toUnsignedLong(data.getInt(72)),unsigned(data.getLong(80)),bytes);}}
    private static Vm exactView(Native api,int pid,BigInteger base,long bytes)throws R8ExecutionGuard.GuardFailure{Vm vm=region(api,pid,base);boolean shared=vm.shareMode()==4||vm.shareMode()==5||vm.shareMode()==7||vm.shareMode()==3&&(vm.flags()&2)!=0;require(vm.address().equals(base)&&vm.bytes()==bytes&&vm.protection()==RW&&vm.maximum()==RW&&vm.inheritance()==INHERIT_NONE&&vm.offset()==0&&(vm.flags()&1)==0&&shared&&vm.objectId()>0,"Actual exact shared RW-NX no-inherit Darwin mapping differs");return vm;}
    private static void verifyUnmapped(Native api,int task,BigInteger base,long bytes)throws R8ExecutionGuard.GuardFailure{
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment address=mem(8,s),size=mem(8,s),info=mem(36,s),count=mem(4,s),object=mem(4,s);MemoryAccess.setLong(address,base.longValue());MemoryAccess.setInt(count,VM_BASIC_COUNT);
            int rc=api.i("mach_vm_region",task,address.address(),size.address(),9,info.address(),count.address(),object.address());if(rc==1)return;require(rc==0,"Actual Darwin unmapped range observation unavailable");int objectPort=MemoryAccess.getInt(object);
            if(objectPort!=0)api.zero("mach_port_deallocate",task,objectPort);require(MemoryAccess.getInt(count)==VM_BASIC_COUNT&&MemoryAccess.getLong(size)>0&&unsigned(MemoryAccess.getLong(address)).compareTo(end(base,bytes))>=0,"Actual local former mapping range still occupied or unresolved");
        }
    }
    private static MemorySegment mem(long bytes,ResourceScope s){return MemorySegment.allocateNative(bytes,8,s).fill((byte)0);}
    private static String generation(){return ProcessHandle.current().info().startInstant().orElseThrow(()->invalid("Actual Darwin mapping owner generation unavailable")).toString();}
    private static boolean valid(MemoryAddress value){return value!=null&&!value.equals(NULL)&&value.toRawLongValue()!=-1L;}
    private static BigInteger word(MemoryAddress value){return unsigned(value.toRawLongValue());}
    private static BigInteger unsigned(long value){return new BigInteger(Long.toUnsignedString(value));}
    private static BigInteger end(BigInteger base,long bytes){BigInteger end=base.add(BigInteger.valueOf(bytes));require(end.compareTo(MAX)<=0,"Actual Darwin address extent overflow");return end;}
    private static long round(long bytes,int page){return Math.multiplyExact(Math.floorDiv(Math.addExact(bytes,page-1L),page),(long)page);}
    private static void text(String value){require(value!=null&&!value.isBlank()&&value.indexOf(0)<0,"Actual Darwin identity unavailable");}
    private static AicException invalid(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private static void require(boolean ok,String message){if(!ok)throw invalid(message);}
    private static R8ExecutionGuard.GuardFailure unavailable(String reason,boolean uncertain){return new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE",reason,uncertain);}
}
