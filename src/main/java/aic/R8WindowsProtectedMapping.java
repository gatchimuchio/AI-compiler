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
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import jdk.incubator.foreign.CLinker;
import jdk.incubator.foreign.FunctionDescriptor;
import jdk.incubator.foreign.MemoryAccess;
import jdk.incubator.foreign.MemoryHandles;
import jdk.incubator.foreign.MemoryAddress;
import jdk.incubator.foreign.MemoryLayout;
import jdk.incubator.foreign.MemorySegment;
import jdk.incubator.foreign.ResourceScope;
import jdk.incubator.foreign.SymbolLookup;

/** Actual local Win64-control paging-file backed shared mapping; target loader proof is separate. */
final class R8WindowsProtectedMapping {
    // Microsoft Win32 memoryapi.h, winnt.h, handleapi.h, securitybaseapi.h and libloaderapi.h.
    // https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-createfilemappingw
    // https://learn.microsoft.com/windows/win32/memory/closing-a-file-mapping-object
    private static final MemoryAddress NULL=MemoryAddress.NULL,INVALID_HANDLE=MemoryAddress.ofLong(-1);
    private static final int X64=0x8664,ARM64=0xaa64,PAGE_READONLY=2,PAGE_READWRITE=4,SEC_COMMIT=0x08000000,FILE_MAP_RW=6;
    private static final int MEM_COMMIT=0x1000,MEM_FREE=0x10000,MEM_MAPPED=0x40000,MEM_IMAGE=0x01000000;
    private static final int READ_CONTROL=0x20000,SECTION_OWNER_ACCESS=READ_CONTROL|1|2|4,PROTECTED_DACL=0x1000;
    private static final BigInteger MAX=BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    private static final Set<String> SYSTEM_MODULES=Set.of("kernel32.dll","kernelbase.dll","advapi32.dll","sechost.dll","ntdll.dll");
    private static final VarHandle DIRECTORY_LOCK=MemoryHandles.varHandle(int.class,ByteOrder.LITTLE_ENDIAN);
    private enum State { ALLOCATED, CLAIMED, LOCALLY_PUBLISHED, RETIRING, UNKNOWN, RETIRED }
    private enum PeerState { NONE, DELEGATING, MAPPING, MAPPED, NEVER_MAPPED, UNMAPPING, RETIRED, UNKNOWN }

    record Request(Binding binding,R8Policy.Action action,Path approvedRoot,R8HostProviders.HostFacts hostFacts,
                   Map<String,R8HostProviders.PinnedFile> systemModules,Ref actualHostAdmission,long bytes,long maximumCharge){
        Request{Objects.requireNonNull(binding);Objects.requireNonNull(action);Objects.requireNonNull(approvedRoot);Objects.requireNonNull(hostFacts);systemModules=Map.copyOf(systemModules);Objects.requireNonNull(actualHostAdmission);require(bytes>0&&maximumCharge>=bytes,"Invalid actual Windows mapping reservation");}
    }
    record HostObservation(long pid,String generation,String rootIdentity,int processMachine,int nativeMachine,int pageBytes,int allocationGranularity,
                           String ownerSidSha256,int depPolicy,boolean depPermanent,Map<String,Object> actualEntryPoints){
        HostObservation{actualEntryPoints=Map.copyOf(actualEntryPoints);}
    }
    record Reservation(Ref receipt,long chargeId,long allocationId,long generation,long maximumCharge){
        Reservation{Objects.requireNonNull(receipt);require(chargeId>0&&allocationId>0&&generation>0&&maximumCharge>0,"Actual D20 mapping reservation unavailable");}
    }
    /** Protected observation of actual distinct local handles referring to the same anonymous section. */
    record Observation(HostObservation host,BigInteger handle,BigInteger proofHandle,BigInteger address,long mappedBytes,
                       int allocationProtect,int currentProtect,int regionState,int regionType,int handleFlags,int proofFlags,
                       String ownerDaclSha256,String sharedBackingIdentity){
        Observation{Objects.requireNonNull(host);Objects.requireNonNull(handle);Objects.requireNonNull(proofHandle);Objects.requireNonNull(address);require(mappedBytes>0&&address.signum()>0,"Actual Windows mapped view unavailable");}
    }
    record Committed(Ref receipt,long chargedBytes){Committed{Objects.requireNonNull(receipt);require(chargedBytes>0,"Actual D20 mapping charge unavailable");}}
    record TargetObservation(R8ActorLedger.Identity root,Ref gateProof,BigInteger address,long mappedBytes,
                             String backingIdentity,int allocationProtect,int currentProtect,int regionState,int regionType,
                             String localAndTargetSha256){ }
    record TargetView(Ref admission,Ref observed,TargetObservation actual){ }
    record InitializedTargetView(TargetView mapped,Ref initializedPublication,Ref observed,TargetObservation actual){ }
    record RootLedgerView<T>(T value,Ref actualTargetView,String beforeFullSha256,String afterFullSha256){ }
    record TargetCustody(String state,R8ActorLedger.Identity root,Ref gateProof,Ref admission,Ref observed,
                         Ref retirement,BigInteger address,long mappedBytes,boolean mappingInvoked,boolean unmappingInvoked,
                         Ref freshRole,String freshHash,Ref initializedPublication,Ref initializedObservation,Ref rootAccountingTransaction,Ref rootAccountingTarget){ }
    record Custody(BigInteger handle,BigInteger proofHandle,BigInteger address,long mappedBytes,boolean viewObserved,boolean localUnmapped,boolean handleClosed,boolean proofClosed,TargetCustody target){
        Custody(BigInteger h,BigInteger p,BigInteger a,long n,boolean observed,boolean unmapped,boolean closed,boolean proofClosed){this(h,p,a,n,observed,unmapped,closed,proofClosed,null);}
    }
    /** Only the actual guard-created, not-yet-resumed root supplies its owned handle under its exclusive gate. */
    @FunctionalInterface interface SuspendedOperation<T>{T perform(MemoryAddress process,Ref gateProof)throws R8ExecutionGuard.GuardFailure;}
    @FunctionalInterface interface LiveOperation<T>{T perform(MemoryAddress process,Ref gateProof)throws R8ExecutionGuard.GuardFailure;}
    @FunctionalInterface interface GatedInitialization<T>{T perform()throws R8ExecutionGuard.GuardFailure;}
    interface Authority {
        void verifyHost(Request request,HostObservation actual)throws R8ExecutionGuard.GuardFailure;
        Reservation reserve(Request request,HostObservation actual,long roundedBytes)throws R8ExecutionGuard.GuardFailure;
        void verifyReservation(Request request,Reservation reservation,HostObservation actual,long roundedBytes)throws R8ExecutionGuard.GuardFailure;
        Committed commit(Request request,Reservation reservation,Observation actual)throws R8ExecutionGuard.GuardFailure;
        void verifyCommit(Request request,Reservation reservation,Observation actual,Committed commit)throws R8ExecutionGuard.GuardFailure;
        void verifyExclusiveStart(Request request,Reservation reservation,Observation actual,Claim claim)throws R8ExecutionGuard.GuardFailure;
        void verifyLocalPublication(Request request,Reservation reservation,Observation actual,Claim claim,Publication publication)throws R8ExecutionGuard.GuardFailure;
        void verifyLocalLedgerTransaction(Request request,Reservation reservation,Observation actual,R8NativeBootstrapHeap.LocalLedgerTransaction actualTransaction)throws R8ExecutionGuard.GuardFailure;
        void verifyRootLedgerAccounting(Request request,Reservation reservation,Observation actual,R8NativeBootstrapHeap.RootLedgerTransaction actualTransaction)throws R8ExecutionGuard.GuardFailure;
        Ref observeRootLedgerAccountingTarget(Request request,Reservation reservation,Observation actual,R8NativeBootstrapHeap.RootLedgerTransaction actualTransaction,TargetObservation target,String beforeFullSha256)throws R8ExecutionGuard.GuardFailure;
        Ref beginTargetDelegation(Request request,Reservation reservation,Observation actual,Publication local,R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,Ref gateProof)throws R8ExecutionGuard.GuardFailure;
        Ref beginFreshTargetDelegation(Request request,Reservation reservation,Observation actual,Ref exactRoleAssignment,String actualZeroSha256,R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,Ref gateProof)throws R8ExecutionGuard.GuardFailure;
        Ref observeTarget(Request request,Reservation reservation,Observation actual,Ref admission,TargetObservation target)throws R8ExecutionGuard.GuardFailure;
        void verifyGatedPublication(Request request,Reservation reservation,Observation actual,Claim claim,Ref actualPublication,String actualFullBackingSha256)throws R8ExecutionGuard.GuardFailure;
        Ref observeInitializedTarget(Request request,Reservation reservation,Observation actual,TargetView initial,Ref actualPublication,TargetObservation target)throws R8ExecutionGuard.GuardFailure;
        Ref observeTargetUnstarted(Request request,Reservation reservation,Observation actual,Ref admission,R8ActorLedger.Identity root,Ref gateProof,int error)throws R8ExecutionGuard.GuardFailure;
        Ref observeTargetRetirement(Request request,Reservation reservation,Observation actual,TargetView target,Ref gateProof)throws R8ExecutionGuard.GuardFailure;
        Ref observeTargetProcessRetirement(Request request,Reservation reservation,Observation actual,TargetView target,Ref actualNativeTerminalHistory)throws R8ExecutionGuard.GuardFailure;
        void verifyRetirement(Request request,Reservation reservation,Observation actual,Ref allReferenceRetirement)throws R8ExecutionGuard.GuardFailure;
        void release(Request request,Reservation reservation,Observation actual,Committed commit,Ref retirement,Custody localRelease)throws R8ExecutionGuard.GuardFailure;
        void cancelUnstarted(Request request,Reservation reservation)throws R8ExecutionGuard.GuardFailure;
        void holdUnknown(Request request,Reservation reservation,Custody custody)throws R8ExecutionGuard.GuardFailure;
    }
    private record View(BigInteger base,BigInteger allocation,long size,int allocationProtect,int state,int protect,int type){ }
    private record HostMaterial(HostObservation observation,byte[] ownerSid){HostMaterial{ownerSid=ownerSid.clone();}@Override public byte[] ownerSid(){return ownerSid.clone();}}
    private static final class Native {
        final CLinker linker=CLinker.getInstance();final MemoryLayout I=CLinker.C_INT,J=CLinker.C_LONG_LONG,S=CLinker.C_SHORT,P=CLinker.C_POINTER;
        final Map<String,MethodHandle> calls=new LinkedHashMap<>();final Map<String,MemoryAddress> addresses=new LinkedHashMap<>();
        Native(Request request)throws IOException,R8ExecutionGuard.GuardFailure{
            require(request.systemModules().keySet().containsAll(Set.of("kernel32.dll","advapi32.dll"))&&SYSTEM_MODULES.containsAll(request.systemModules().keySet()),"Actual approved Win32 system module population unavailable");
            var kernel=request.systemModules().get("kernel32.dll");R8FileIdentity.identity(kernel.path());R8FileIdentity.bindWindows(kernel.path(),kernel.sha256());
            bind("GetSystemDirectoryW",I,P,I);Path system=systemDirectory(this);
            for(var entry:request.systemModules().entrySet())verifyPin(request,entry.getKey(),entry.getValue(),system);
            // Only actual host-approved system advapi32 beside the existing pinned kernel module is loaded.
            System.load(request.systemModules().get("advapi32.dll").path().toString());
            bind("GetCurrentProcess",P);bind("GetCurrentProcessId",I);bind("GetLastError",I);bind("IsWow64Process2",I,P,P,P);
            bind("GetSystemInfo",null,P);bind("GetProcessMitigationPolicy",I,P,I,P,J);
            bind("GetModuleHandleExW",I,I,P,P);bind("GetModuleFileNameW",I,P,P,I);bind("VirtualQuery",J,P,P,J);
            bind("CreateFileMappingW",P,P,P,I,I,I,P);bind("MapViewOfFile",P,P,I,I,I,J);bind("UnmapViewOfFile",I,P);bind("CloseHandle",I,P);
            // Pinned peer mapping entrypoints are used only during the owned native root birth gate.
            // https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-mapviewoffile3
            // https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-unmapviewoffile2
            bind("MapViewOfFile3",P,P,P,P,J,J,I,I,P,I);bind("UnmapViewOfFile2",I,P,P,I);
            bind("VirtualQueryEx",J,P,P,P,J);bind("ReadProcessMemory",I,P,P,P,J,P);
            bind("GetProcessId",I,P);bind("GetProcessTimes",I,P,P,P,P,P);bind("WaitForSingleObject",I,P,I);
            bind("GetHandleInformation",I,P,P);bind("DuplicateHandle",I,P,P,P,P,I,I,I);bind("CompareObjectHandles",I,P,P);
            bind("OpenProcessToken",I,P,I,P);bind("GetTokenInformation",I,P,I,P,I,P);bind("IsValidSid",I,P);bind("GetLengthSid",I,P);bind("EqualSid",I,P,P);
            bind("InitializeSecurityDescriptor",I,P,I);bind("InitializeAcl",I,P,I,I);bind("AddAccessAllowedAce",I,P,I,I,P);
            bind("SetSecurityDescriptorOwner",I,P,P,I);bind("SetSecurityDescriptorDacl",I,P,I,P,I);bind("SetSecurityDescriptorControl",I,P,S,S);
            bind("GetKernelObjectSecurity",I,P,I,P,I,P);bind("GetSecurityDescriptorOwner",I,P,P,P);bind("GetSecurityDescriptorDacl",I,P,P,P,P);
            bind("GetSecurityDescriptorControl",I,P,P,P);bind("GetAclInformation",I,P,P,I,I);bind("GetAce",I,P,I,P);
        }
        private Class<?> carrier(MemoryLayout layout){if(layout==null)return void.class;if(layout.equals(P))return MemoryAddress.class;if(layout.equals(J))return long.class;if(layout.equals(S))return short.class;return int.class;}
        private void bind(String name,MemoryLayout result,MemoryLayout... args){
            MemoryAddress address=SymbolLookup.loaderLookup().lookup(name).or(()->CLinker.systemLookup().lookup(name)).orElseThrow(()->invalid("Actual Win32 symbol unavailable: "+name));addresses.put(name,address);
            Class<?>[] carriers=Arrays.stream(args).map(this::carrier).toArray(Class<?>[]::new);calls.put(name,linker.downcallHandle(address,MethodType.methodType(carrier(result),carriers),result==null?FunctionDescriptor.ofVoid(args):FunctionDescriptor.of(result,args)));
        }
        Object call(String name,Object... args)throws R8ExecutionGuard.GuardFailure{try{return calls.get(name).invokeWithArguments(args);}catch(Throwable failure){var error=unavailable("Actual Win32 mapping call outcome unavailable: "+name,true);error.addSuppressed(failure);throw error;}}
        int i(String name,Object... args)throws R8ExecutionGuard.GuardFailure{return (int)call(name,args);}
        long l(String name,Object... args)throws R8ExecutionGuard.GuardFailure{return (long)call(name,args);}
        MemoryAddress p(String name,Object... args)throws R8ExecutionGuard.GuardFailure{return (MemoryAddress)call(name,args);}
        void ok(String name,Object... args)throws R8ExecutionGuard.GuardFailure{require(i(name,args)!=0,"Actual Win32 operation unavailable: "+name);}
    }
    private final Request request;private final Authority authority;private final Native api;private final HostMaterial host;private final Reservation reservation;
    private final Observation actual;private final Committed commit;private final Allocation allocation;private final ResourceScope scope;private final MemorySegment memory;
    private State state=State.ALLOCATED;private Claim start;private Publication localPublication;private final Map<R8NativeBootstrapHeap.LocalTransactionKind,Ref> ledgerMutations=new EnumMap<>(R8NativeBootstrapHeap.LocalTransactionKind.class);private boolean unmapped,closed,proofClosed;
    private PeerState peer=PeerState.NONE;private R8ActorLedger.Identity peerRoot;private Ref peerGate,peerAdmission,peerObserved,peerRetirement;
    private BigInteger peerAddress;private TargetView peerView;private boolean peerMappingInvoked,peerUnmappingInvoked;
    private int peerProtection=PAGE_READWRITE;
    private Ref freshRole,gatedPublication;private String freshHash,gatedHash;private Thread gatedInitializationThread;
    private InitializedTargetView initializedPeer;
    private int liveReadPins;
    private Ref rootAccountingTransaction,rootAccountingTarget;
    private final Set<Ref> terminalMutations=new HashSet<>();
    private R8WindowsProtectedMapping(Request request,Authority authority,Native api,HostMaterial host,Reservation reservation,Observation actual,Committed commit,Allocation allocation,ResourceScope scope,MemorySegment memory){
        this.request=request;this.authority=authority;this.api=api;this.host=host;this.reservation=reservation;this.actual=actual;this.commit=commit;this.allocation=allocation;this.scope=scope;this.memory=memory;
    }
    static R8WindowsProtectedMapping create(Request request,Authority authority,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(request);Objects.requireNonNull(authority);Objects.requireNonNull(check);check.check();Native api;HostMaterial host;long rounded;
        try{
            R8Policy.Grant grant=request.binding().grant();require(grant.host()==R8Product.Host.WINDOWS&&(request.action()==R8Policy.Action.EXECUTE||request.action()==R8Policy.Action.VERIFY),"Actual Windows native runtime authorization required");grant.require(request.action());grant.require(R8Policy.Action.WRITE_STAGING);
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,request.approvedRoot(),true);require(request.maximumCharge()<=grant.profile().cap("native_heap"),"Actual Windows mapping exceeds selected native heap cap");
            R8Product.Target target=grant.target();R8HostProviders.Architecture expected=switch(target){case T_WX->R8HostProviders.Architecture.X86_64;case T_WA->R8HostProviders.Architecture.AARCH64;default->null;};
            String arch=System.getProperty("os.arch","").toLowerCase(Locale.ROOT);
            boolean nativeControl=expected==R8HostProviders.Architecture.X86_64?Set.of("amd64","x86_64").contains(arch):expected==R8HostProviders.Architecture.AARCH64&&Set.of("aarch64","arm64").contains(arch);
            require(expected!=null&&System.getProperty("os.name","").startsWith("Windows")&&nativeControl&&request.hostFacts().controlArchitecture()==expected&&request.hostFacts().nativeArchitecture()==expected,"Actual Windows native control ABI differs from the admitted target");
            api=new Native(request);host=host(request,api,check);authority.verifyHost(request,host.observation());
            rounded=round(request.bytes(),host.observation().pageBytes());require(rounded<=request.maximumCharge(),"Actual page-rounded Windows mapping exceeds reservation ceiling");
        }catch(IOException|RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){var error=unavailable("Actual qualified Windows mapping preflight unavailable",false);error.addSuppressed(failure);throw error;}
        Reservation reservation;try{reservation=Objects.requireNonNull(authority.reserve(request,host.observation(),rounded));}
        catch(RuntimeException failure){var error=unavailable("Actual Windows mapping reservation unresolved",true);error.addSuppressed(failure);throw error;}
        boolean attempted=false,viewObserved=false;MemoryAddress handle=null,proof=null,base=null;ResourceScope scope=null;
        try{
            authority.verifyReservation(request,reservation,host.observation(),rounded);require(reservation.maximumCharge()>=rounded&&reservation.maximumCharge()<=request.maximumCharge(),"Actual Windows mapping reservation differs");
            check.check();require(host.observation().rootIdentity().equals(R8FileIdentity.identity(request.approvedRoot())),"Actual approved mapping root identity changed");
            try(ResourceScope security=ResourceScope.newConfinedScope()){
                MemorySegment attributes=ownerAttributes(api,host.ownerSid(),security);attempted=true;
                handle=api.p("CreateFileMappingW",INVALID_HANDLE,attributes.address(),PAGE_READWRITE|SEC_COMMIT,(int)(rounded>>>32),(int)rounded,NULL);
            }
            if(handle.equals(NULL)){attempted=false;throw unavailable("Actual anonymous paging-file mapping creation refused",false);}
            require(valid(handle),"Actual Windows mapping handle unavailable");int flags=flags(api,handle);String dacl=ownerDacl(api,handle,host.ownerSid(),request.binding().grant().profile().cap("per_file_bytes"));
            try(ResourceScope scratch=ResourceScope.newConfinedScope()){
                MemorySegment out=mem(8,scratch);MemoryAddress self=api.p("GetCurrentProcess");api.ok("DuplicateHandle",self,handle,self,out.address(),0,0,2);proof=MemoryAccess.getAddress(out);
            }
            require(valid(proof)&&!proof.equals(handle)&&api.i("CompareObjectHandles",handle,proof)!=0,"Actual independent same-section handle proof unavailable");int proofFlags=flags(api,proof);
            require(dacl.equals(ownerDacl(api,proof,host.ownerSid(),request.binding().grant().profile().cap("per_file_bytes"))),"Actual duplicate mapping ACL differs");
            base=api.p("MapViewOfFile",handle,FILE_MAP_RW,0,0,rounded);require(valid(base),"Actual shared Windows RW view unavailable");viewObserved=true;
            BigInteger address=word(base);require(address.mod(BigInteger.valueOf(host.observation().allocationGranularity())).signum()==0,"Actual allocation-granularity alignment differs");
            View view=exactView(api,address,rounded);String identity=Archive.sha256(Json.bytes(Json.obj("actual_owner_pid",Long.toString(host.observation().pid()),"actual_owner_generation",host.observation().generation(),"handle",word(handle).toString(),"same_section_proof_handle",word(proof).toString(),"actual_reservation_ref",reservation.receipt().wire())));
            Observation actual=new Observation(host.observation(),word(handle),word(proof),address,rounded,view.allocationProtect(),view.protect(),view.state(),view.type(),flags,proofFlags,dacl,identity);
            scope=ResourceScope.newSharedScope();MemorySegment memory=base.asSegment(rounded,scope);
            Committed commit=Objects.requireNonNull(authority.commit(request,reservation,actual));authority.verifyCommit(request,reservation,actual,commit);
            require(commit.chargedBytes()>=rounded&&commit.chargedBytes()<=reservation.maximumCharge(),"Actual committed Windows mapping charge differs");
            Allocation allocation=new Allocation(reservation.chargeId(),reservation.allocationId(),reservation.generation(),identity,address,rounded,commit.chargedBytes(),commit.receipt());
            return new R8WindowsProtectedMapping(request,authority,api,host,reservation,actual,commit,allocation,scope,memory);
        }catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){
            boolean uncertain=attempted;var error=unavailable(attempted?"Actual Windows protected mapping creation unresolved":"Actual Windows protected mapping refused before allocation",attempted);error.addSuppressed(failure);
            if(!attempted){try{authority.cancelUnstarted(request,reservation);}catch(RuntimeException|R8ExecutionGuard.GuardFailure settlement){var lost=unavailable("Actual Windows mapping cancellation unresolved",true);lost.addSuppressed(error);lost.addSuppressed(settlement);error=lost;uncertain=true;}}
            if(uncertain){try{authority.holdUnknown(request,reservation,new Custody(handle==null?null:word(handle),proof==null?null:word(proof),base==null?null:word(base),rounded,viewObserved,false,false,false));}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){error.addSuppressed(hold);}}
            throw error;
        }
    }

    /** Actual local supervisor mapping only; encoded pointers require separate target-loader address proof. */
    synchronized Allocation localAllocation(){require(state!=State.UNKNOWN&&state!=State.RETIRED,"Actual live local Windows mapping unavailable");return allocation;}
    synchronized Region localRegion(long offset,long bytes){require((state==State.ALLOCATED||state==State.CLAIMED)&&offset>=0&&bytes>0&&offset<=allocation.mappedBytes()-bytes,"Unadmitted local Windows mapping subregion");return new Region(allocation,allocation.base().add(BigInteger.valueOf(offset)),bytes);}
    synchronized Ref callbackRoleAssignment(){require(freshRole!=null&&gatedPublication!=null&&initializedPeer!=null,"Actual callback mapping has no initialized role custody");return freshRole;}
    synchronized Ref callbackInitializedView(){require(gatedPublication!=null&&initializedPeer!=null,"Actual callback mapping has no initialized target view");return initializedPeer.observed();}

    /** Produce a continuity proof from the independently authenticated mapping-specific OS control.
     * Win32 geometry/retained handles alone cannot establish that an intervening unmap was prevented. */
    synchronized Ref retainLiveContinuity(R8NativeBootstrapHeap heap,R8GuardSupervisor guard,Region exact,Ref role,Ref view,
                 R8ProtectedActorAuthority.LiveWindowsRoot live,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        verifyLiveViewSelection(heap,exact,role,view,live);
        guard.nativeActorAuthority().verifyLiveWindowsRoot(request.binding().plan().operationId(),live);
        observeLiveTarget(guard,live,check);
        Map<String,Object> selected=Json.obj("identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),
                "allocation_ref",allocation.receipt().wire(),"role_ref",role.wire(),"pre_payload_target_view_ref",view.wire(),
                "actual_root_gate_ref",live.gate().evidence().wire(),"actual_root_birth_ref",live.root().birth().observation().wire(),
                "actual_startup_ref",live.startup().wire(),"actual_root_resume_ref",live.resume().wire(),"actual_mapping_identity",allocation.mappingIdentity(),
                "target_address",peerAddress.toString(),"mapped_bytes",Long.toString(allocation.mappedBytes()),
                "actual_section_owner_pid",Long.toString(actual.host().pid()),"actual_section_owner_generation",actual.host().generation(),
                "actual_section_handle",actual.handle().toString(),"actual_same_section_proof_handle",actual.proofHandle().toString());
        var source=guard.nativeActorAuthority().liveWindowsGate(request.binding().plan().operationId(),live).observeMappingContinuity(live,selected,check);
        Map<String,Object> authenticated=Json.object(Json.parse(source.observationBytes()));
        require("OS_EFFECT_WINDOWS_MAPPING_CONTINUITY/1".equals(authenticated.get("kind"))&&selected.equals(authenticated.get("mappingSelection"))
                &&"OBSERVED".equals(authenticated.get("state"))&&Boolean.TRUE.equals(authenticated.get("actualRetainedSharedBackingIdentityVerified"))
                &&Boolean.TRUE.equals(authenticated.get("actualNoReplacementOrUnmediatedUnmap"))&&Boolean.TRUE.equals(authenticated.get("actualProtectionRemainsArmed"))
                &&source.actualControl().wire().equals(authenticated.get("actualRawControlObservation")),"Actual mapping-specific isolation source differs");
        observeLiveTarget(guard,live,check);
        Ref observed=guard.retainNativeWitnessBytes("native-windows-mapping-continuity-controller-receipt","application/octet-stream",source.observationBytes());
        Ref control=guard.retainNativeWitnessBytes("native-windows-mapping-continuity-raw-control","application/octet-stream",source.controlBytes());
        Ref independent=guard.retainMetadata("native-windows-mapping-isolation-source",Json.obj(
                "kind","ACTUAL_NATIVE_WINDOWS_MAPPING_ISOLATION_SOURCE","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),
                "mapping_selection",selected,"authenticated_controller_observation_ref",source.observation().wire(),
                "retained_controller_observation_ref",observed.wire(),"authenticated_raw_control_ref",source.actualControl().wire(),
                "retained_raw_control_ref",control.wire()));
        Map<String,Object> continuity=new LinkedHashMap<>(selected);
        continuity.put("kind","ACTUAL_NATIVE_WINDOWS_LIVE_MAPPING_CONTINUITY");
        continuity.put("actual_retained_shared_backing_identity_verified",true);
        continuity.put("actual_no_replacement_or_unmediated_unmap",true);
        continuity.put("actual_independent_continuity_source_ref",independent.wire());
        Ref result=guard.retainMetadata("native-windows-live-mapping-continuity",continuity);
        heap.verifyWindowsLiveTargetView(allocation,role,view,live,result);
        return result;
    }

    private void verifyLiveViewSelection(R8NativeBootstrapHeap heap,Region exact,Ref role,Ref view,R8ProtectedActorAuthority.LiveWindowsRoot live){
        require(heap.binding().equals(request.binding())&&exact.allocation().equals(allocation)&&peer==PeerState.MAPPED&&peerRoot.equals(live.root().birth().identity())
                &&peerGate.equals(live.gate().evidence())&&peerView!=null
                &&((freshRole!=null&&freshRole.equals(role)&&((state==State.ALLOCATED&&initializedPeer==null&&peerView.observed().equals(view))||(state==State.LOCALLY_PUBLISHED&&initializedPeer!=null&&initializedPeer.observed().equals(view))))
                ||(freshRole==null&&state==State.LOCALLY_PUBLISHED&&localPublication!=null&&rootAccountingTransaction!=null&&Objects.equals(rootAccountingTarget,view)&&heap.bootstrapRoleAssignment(heap.reservationFor(allocation)).equals(role))),"Actual shared Windows live DATA mapping differs or is retired");
    }

    /** Source admission reads only the original charged target section, within the requested extent. */
    synchronized Ref retainIdentitySourceContinuity(R8NativeBootstrapHeap heap,R8GuardSupervisor guard,Region exact,
                 R8ProtectedActorAuthority.LiveWindowsRoot live,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(exact.allocation().equals(allocation)&&exact.address().add(BigInteger.valueOf(exact.bytes())).compareTo(allocation.base().add(BigInteger.valueOf(request.bytes())))<=0,"Actual identity source exceeds original requested protected backing");
        Ref role=heap.bootstrapRoleAssignment(heap.reservationFor(allocation));
        Ref view=freshRole==null?rootAccountingTarget:initializedPeer==null?null:initializedPeer.observed();
        require(view!=null,"Actual initialized identity source target view unavailable");
        return retainLiveContinuity(heap,guard,exact,role,view,live,check);
    }

    /** Pin only a known, still-delegated bootstrap DATA view. The source proves live custody again after release. */
    synchronized LiveReadPin pinLiveRead(R8NativeBootstrapHeap heap,R8GuardSupervisor guard,Region exact,Ref role,Ref view,
                 R8ProtectedActorAuthority.LiveWindowsRoot live,Ref continuity,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(heap);Objects.requireNonNull(guard);Objects.requireNonNull(exact);Objects.requireNonNull(role);Objects.requireNonNull(view);Objects.requireNonNull(live);Objects.requireNonNull(continuity);Objects.requireNonNull(check);
        verifyLiveViewSelection(heap,exact,role,view,live);
        guard.nativeActorAuthority().verifyLiveWindowsRoot(request.binding().plan().operationId(),live);
        heap.verifyWindowsLiveTargetView(allocation,role,view,live,continuity);
        guard.verifyControllerNativeProof(role);Map<String,Object> assignment=guard.readNativeAdmissionContent(role);String roleName=Json.text(assignment.get("role"));
        require(Set.of("MEMORY_DIRECTORY","PRIVATE_CALL_DIRECTORY","PRIVATE_CALL_RECORDS","PRIVATE_CALL_RETENTION","SERVICE_TERMINAL_DIRECTORY_AND_TABLES").contains(roleName),"Actual mapping role does not admit live receipt DATA observation");
        if("MEMORY_DIRECTORY".equals(roleName))require(exact.address().equals(allocation.base())&&exact.bytes()==1600,"Actual live memory directory prefix/table geometry differs");
        else if(roleName.startsWith("PRIVATE_CALL_")){
            Map<String,Object> backing=Json.object(assignment.get("backing"));long admitted=Long.parseLong(Json.text(backing.get("extent")));
            require(allocation.receipt().wire().equals(backing.get("allocation_ref"))&&admitted>0&&admitted<=allocation.mappedBytes()
                    &&exact.address().compareTo(allocation.base())>=0&&exact.address().add(BigInteger.valueOf(exact.bytes())).compareTo(allocation.base().add(BigInteger.valueOf(admitted)))<=0,
                    "Actual live private receipt DATA exceeds the assigned backing");
        }else{
            long admitted=Long.parseLong(Json.text(assignment.get("directory_extent")));
            require(admitted>0&&exact.address().equals(allocation.base())&&exact.bytes()==admitted,"Actual live service directory DATA exceeds its assigned header");
        }
        observeLiveTarget(guard,live,check);LiveReadPin pin=new LiveReadPin(exact,roleName,live,role,view,continuity,heap,guard);
        liveReadPins=Math.addExact(liveReadPins,1);return pin;
    }
    /** Physical geometry is reobserved on the retained process handle. This alone does not prove backing continuity. */
    private void observeLiveTarget(R8GuardSupervisor guard,R8ProtectedActorAuthority.LiveWindowsRoot live,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(peer==PeerState.MAPPED&&peerRoot.equals(live.root().birth().identity())&&peerGate.equals(live.gate().evidence()),"Actual live target mapping belongs to another root gate");
        guard.nativeActorAuthority().liveWindowsGate(request.binding().plan().operationId(),live).withLiveRoot(live,(process,gateProof)->{
            check.check();require(peerGate.equals(gateProof),"Actual live target gate differs");targetIdentity(process,peerRoot);View before=exactTargetView(process);
            observe(check);targetIdentity(process,peerRoot);require(before.equals(exactTargetView(process)),"Actual live target view geometry changed during observation");return null;
        });
    }
    final class LiveReadPin implements AutoCloseable {
        private final Region region;private final String roleName;private final R8ProtectedActorAuthority.LiveWindowsRoot live;
        private final Ref role,view,continuity;private final R8NativeBootstrapHeap heap;private final R8GuardSupervisor guard;
        private final Thread owner=Thread.currentThread();private final long baseOffset;private boolean active=true,gateHeld,gateUnresolved;
        private LiveReadPin(Region region,String roleName,R8ProtectedActorAuthority.LiveWindowsRoot live,Ref role,Ref view,Ref continuity,R8NativeBootstrapHeap heap,R8GuardSupervisor guard){
            this.region=region;this.roleName=roleName;this.live=live;this.role=role;this.view=view;this.continuity=continuity;this.heap=heap;this.guard=guard;baseOffset=region.address().subtract(allocation.base()).longValueExact();
        }
        private void own(){require(active&&Thread.currentThread()==owner,"Actual live mapping pin is not held on this observation thread");}
        private long lockOffset(){require("MEMORY_DIRECTORY".equals(roleName),"Actual memory directory alone owns the native metadata lock");return Math.addExact(baseOffset,R8NativeSidecars.fieldOffset("MemoryDirectoryPrefix","directory_lock"));}
        /** Single native lock acquisition attempt. No call, file operation, or blocking wait while held. */
        boolean tryAcquireDirectory()throws R8ExecutionGuard.GuardFailure{
            own();require(!gateHeld&&!gateUnresolved,"Actual directory metadata lock already owned or unresolved");long offset=lockOffset();
            try{
                int value=(int)DIRECTORY_LOCK.getVolatile(memory,offset);if(value!=0&&value!=1)throw unavailable("Actual protected directory lock word is invalid",true);
                if(!DIRECTORY_LOCK.compareAndSet(memory,offset,0,1))return false;
                gateHeld=true;return true;
            }catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){gateUnresolved=true;var lost=unavailable("Actual live protected memory directory lock acquisition unresolved",true);lost.addSuppressed(failure);throw lost;}
        }
        /** No write access to payload bytes is exposed. Copies are confined to the pre-admitted local region. */
        void copyInto(LiveReadPin directory,long offset,byte[] output,int destination,int count)throws R8ExecutionGuard.GuardFailure{
            own();directory.own();require(directory.gateHeld&&!directory.gateUnresolved&&"MEMORY_DIRECTORY".equals(directory.roleName)&&directory.live.equals(live)&&directory.heap==heap
                    &&offset>=0&&count>0&&offset<=region.bytes()-count&&destination>=0&&destination<=output.length-count,"Actual coherent live capture extent or exact directory ownership differs");
            try{MemorySegment.ofArray(output).asSlice(destination,count).copyFrom(memory.asSlice(Math.addExact(baseOffset,offset),count));}
            catch(RuntimeException|LinkageError failure){var error=unavailable("Actual bounded shared DATA capture failed",true);error.addSuppressed(failure);throw error;}
        }
        /** Release exactly one acquired lock. Never retry an ambiguous release or force an unlocked value. */
        void releaseDirectory()throws R8ExecutionGuard.GuardFailure{
            own();require(gateHeld&&!gateUnresolved,"Actual protected directory lock ownership unavailable for release");long offset=lockOffset();
            try{if(!DIRECTORY_LOCK.compareAndSet(memory,offset,1,0))throw unavailable("Actual directory lock ownership changed before release",true);gateHeld=false;}
            catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){gateHeld=false;gateUnresolved=true;var lost=unavailable("Actual live protected memory directory lock release unresolved",true);lost.addSuppressed(failure);throw lost;}
        }
        boolean gateUnresolved(){own();return gateUnresolved;}
        /** Verify the protected local backing and actual current custody after the metadata lock is released. */
        void verifyAfter(R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            own();require(!gateHeld&&!gateUnresolved,"Actual directory lock has no known release");
            synchronized(R8WindowsProtectedMapping.this){
                require((state==State.ALLOCATED||state==State.LOCALLY_PUBLISHED)&&peer==PeerState.MAPPED&&scope.isAlive()&&liveReadPins>0,"Actual live pinned mapping is no longer available");
                heap.verifyWindowsLiveTargetView(allocation,role,view,live,continuity);observeLiveTarget(guard,live,check);
            }
        }
        @Override public void close()throws R8ExecutionGuard.GuardFailure{
            own();
            try{if(gateHeld)releaseDirectory();}
            finally{
                synchronized(R8WindowsProtectedMapping.this){
                    active=false;require(liveReadPins>0,"Actual live backing pin accounting differs");liveReadPins--;
                    if(gateUnresolved)R8WindowsProtectedMapping.this.hold();
                }
            }
        }
    }
    /** Local physical extent delegate for R8NativeSidecars.Authority.protectedExtent. */
    synchronized void verifyProtectedExtent(BigInteger address,BigInteger extent,int alignment,BigInteger charge){require((state==State.ALLOCATED||state==State.CLAIMED)&&charge.equals(BigInteger.valueOf(allocation.charge()))&&alignment>0&&(alignment&(alignment-1))==0&&address.mod(BigInteger.valueOf(alignment)).signum()==0&&extent.signum()>0&&address.compareTo(allocation.base())>=0&&address.add(extent).compareTo(end(allocation.base(),allocation.mappedBytes()))<=0,"Actual charged Windows mapping extent differs");}
    synchronized void begin(Claim claim,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.ALLOCATED&&claim.state()==R8NativeLedgerBootstrap.ClaimState.STARTED&&localAccessAllowed(),"Actual exclusive single bootstrap START required");
        try{observe(check);authority.verifyExclusiveStart(request,reservation,actual,claim);start=claim;state=State.CLAIMED;}catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    synchronized byte[] read(Claim claim,Region region,long offset,int bytes)throws R8ExecutionGuard.GuardFailure{long at=access(claim,region,offset,bytes);try{return memory.asSlice(at,bytes).toByteArray();}catch(RuntimeException|LinkageError failure){throw unresolved(failure);}}
    synchronized void write(Claim claim,Region region,long offset,byte[] value)throws R8ExecutionGuard.GuardFailure{Objects.requireNonNull(value);long at=access(claim,region,offset,value.length);try{memory.asSlice(at,value.length).copyFrom(MemorySegment.ofArray(value));}catch(RuntimeException|LinkageError failure){throw unresolved(failure);}}
    synchronized void fence(Claim claim){require(state==State.CLAIMED&&start.equals(claim)&&scope.isAlive()&&localAccessAllowed(),"Actual Windows protected bootstrap claim unavailable");VarHandle.fullFence();}
    private boolean localAccessAllowed(){return peer==PeerState.NONE||peer==PeerState.MAPPED&&freshRole!=null&&gatedInitializationThread==Thread.currentThread();}
    private long access(Claim claim,Region region,long offset,int bytes){require(state==State.CLAIMED&&start.equals(claim)&&scope.isAlive()&&localAccessAllowed()&&region.allocation().equals(allocation)&&offset>=0&&bytes>0&&offset<=region.bytes()-bytes,"Unadmitted protected bootstrap read/write");long at=Math.addExact(region.address().subtract(allocation.base()).longValueExact(),offset);require(at>=0&&at<=allocation.mappedBytes()-bytes,"Actual Windows mapped address extent differs");return at;}
    synchronized void finishLocal(Claim claim,Publication publication,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(peer==PeerState.NONE&&state==State.CLAIMED&&start.equals(claim),"Actual bootstrap publication claim differs");try{fence(claim);observe(check);authority.verifyLocalPublication(request,reservation,actual,claim,publication);localPublication=publication;state=State.LOCALLY_PUBLISHED;}catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    /** Reserve exact common-ledger fields before any target mapping or delegation. */
    synchronized <T>R8NativeLedgerReservationAccess.Result<T> mutateLedger(R8NativeBootstrapHeap.LocalLedgerTransaction tx,R8NativeLedgerReservationAccess.Mutation<T> mutation,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(tx);Objects.requireNonNull(mutation);Objects.requireNonNull(check);
        require(state==State.LOCALLY_PUBLISHED&&peer==PeerState.NONE&&localPublication!=null&&R8NativeLedgerReservationAccess.firstTransaction(ledgerMutations,tx)&&allocation.equals(tx.allocation()),"Actual published local Windows ledger mutation unavailable");
        try{
            observe(check);authority.verifyLocalLedgerTransaction(request,reservation,actual,tx);ledgerMutations.put(tx.kind(),tx.evidence());
            R8NativeLedgerReservationAccess.Result<T> result=R8NativeLedgerReservationAccess.perform(tx,allocation,mutation,check,
                    (offset,bytes)->memory.asSlice(offset,bytes).toByteArray(),
                    (offset,bytes)->memory.asSlice(offset,bytes.length).copyFrom(MemorySegment.ofArray(bytes)));
            observe(check);authority.verifyLocalLedgerTransaction(request,reservation,actual,tx);
            return result;
        }catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    /** Convert only the exact preadmitted root counters while the owning Windows birth gate is held. */
    synchronized <T>RootLedgerView<T> mutateRootLedger(R8NativeBootstrapHeap.RootLedgerTransaction tx,R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,
                         R8NativeLedgerReservationAccess.Mutation<T> mutation,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(tx);Objects.requireNonNull(gate);Objects.requireNonNull(root);Objects.requireNonNull(mutation);Objects.requireNonNull(check);
        require(state==State.LOCALLY_PUBLISHED&&peer==PeerState.MAPPED&&localPublication!=null&&freshRole==null&&peerView!=null
                &&rootAccountingTransaction==null&&allocation.equals(tx.allocation())&&peerView.observed().equals(tx.originalTargetView())&&peerRoot.equals(root.birth().identity())
                &&tx.gate().equals(gate.proof())&&ledgerMutations.containsKey(R8NativeBootstrapHeap.LocalTransactionKind.RESERVE)&&!ledgerMutations.containsKey(R8NativeBootstrapHeap.LocalTransactionKind.SETTLE),
                "Actual guarded common ledger root conversion unavailable");
        try{
            return gate.withSuspendedRoot(root,(process,gateProof)->{
                require(peerGate.equals(gateProof)&&tx.gate().evidence().equals(gateProof)&&gate.primaryThread(root).equals(tx.primaryThread()),"Actual root accounting gate or primary thread differs");
                authority.verifyRootLedgerAccounting(request,reservation,actual,tx);rootAccountingTransaction=tx.evidence();
                observe(check);targetIdentity(process,peerRoot);View beforeView=exactTargetView(process);
                String before=targetReadback(process,check);
                require(before.equals(tx.expectedBeforeSha256())&&before.equals(peerView.actual().localAndTargetSha256()),"Actual reserved common ledger changed before root accounting");
                var result=R8NativeLedgerReservationAccess.performRoot(tx,allocation,mutation,check,
                        (offset,bytes)->memory.asSlice(offset,bytes).toByteArray(),
                        (offset,bytes)->memory.asSlice(offset,bytes.length).copyFrom(MemorySegment.ofArray(bytes)));
                observe(check);targetIdentity(process,peerRoot);
                require(beforeView.equals(exactTargetView(process))&&gate.primaryThread(root).equals(tx.primaryThread()),"Actual guarded root accounting view/generation changed");
                String after=targetReadback(process,check);
                require(result.beforeFullBackingSha256().equals(before)&&result.afterFullBackingSha256().equals(after),"Actual guarded root accounting local and target full readback differs");
                observe(check);targetIdentity(process,peerRoot);View afterView=exactTargetView(process);
                require(beforeView.equals(afterView),"Actual guarded common ledger target extent changed during conversion");
                authority.verifyRootLedgerAccounting(request,reservation,actual,tx);
                TargetObservation target=new TargetObservation(peerRoot,gateProof,peerAddress,actual.mappedBytes(),actual.sharedBackingIdentity(),afterView.allocationProtect(),afterView.protect(),afterView.state(),afterView.type(),after);
                rootAccountingTarget=Objects.requireNonNull(authority.observeRootLedgerAccountingTarget(request,reservation,actual,tx,target,before));
                return new RootLedgerView<>(result.value(),rootAccountingTarget,before,after);
            });
        }catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    /** Share this exact initialized section at its existing local VA with the guarded native root.
     *  The gate supplies its owned process handle, and no other peer or requested address is accepted. */
    synchronized TargetView mapTarget(R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(gate);Objects.requireNonNull(root);Objects.requireNonNull(check);
        require(state==State.LOCALLY_PUBLISHED&&peer==PeerState.NONE&&localPublication!=null,"Actual locally published section is not available for a first peer mapping");
        return mapTarget(gate,root,null,PAGE_READWRITE,check);
    }
    /** The initialized startup bank is delegated with read-only access from its first mapping. */
    synchronized TargetView mapReadOnlyInputBank(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Ref role,R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(gate);Objects.requireNonNull(root);Objects.requireNonNull(check);
        require(state==State.LOCALLY_PUBLISHED&&peer==PeerState.NONE&&localPublication!=null&&ledgerMutations.isEmpty(),"Actual initialized startup bank is not available for read-only target mapping");
        require(request.binding().equals(heap.binding()),"Actual read-only input bank scope differs");
        heap.verifyBootstrapRole(heap.reservationFor(allocation),role);
        require("STARTUP_INPUT_BANK".equals(supervisor.readNativeAdmissionContent(role).get("role")),"Actual requested read-only role is not a startup bank");
        return mapTarget(gate,root,null,PAGE_READONLY,check);
    }
    /** Map actual role-assigned virgin backing; complete local and target zero readback precedes use. */
    synchronized TargetView mapFreshTarget(R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,Ref exactRoleAssignment,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(gate);Objects.requireNonNull(root);Objects.requireNonNull(exactRoleAssignment);Objects.requireNonNull(check);
        require(state==State.ALLOCATED&&peer==PeerState.NONE&&start==null&&localPublication==null,"Actual virgin role-assigned section unavailable");
        return mapTarget(gate,root,exactRoleAssignment,PAGE_READWRITE,check);
    }
    private TargetView mapTarget(R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,Ref role,int protection,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        try{
            return gate.withSuspendedRoot(root,(process,gateProof)->{
                observe(check);targetIdentity(process,root.birth().identity());
                require(actual.address().mod(BigInteger.valueOf(actual.host().allocationGranularity())).signum()==0,"Actual local VA does not satisfy Windows fixed-view alignment");
                requireFreeTarget(process);
                String zeroHash=role==null?null:localDigest(true,check);
                peerRoot=root.birth().identity();peerGate=Objects.requireNonNull(gateProof);peer=PeerState.DELEGATING;
                if(role==null)peerAdmission=Objects.requireNonNull(authority.beginTargetDelegation(request,reservation,actual,localPublication,gate,root,gateProof));
                else{
                    freshRole=role;freshHash=zeroHash;
                    peerAdmission=Objects.requireNonNull(authority.beginFreshTargetDelegation(request,reservation,actual,role,zeroHash,gate,root,gateProof));
                }
                check.check();targetIdentity(process,peerRoot);requireFreeTarget(process);
                peer=PeerState.MAPPING;peerMappingInvoked=true;peerProtection=protection;
                MemoryAddress mapped=api.p("MapViewOfFile3",address(actual.handle()),process,address(actual.address()),0L,actual.mappedBytes(),0,protection,NULL,0);
                if(mapped.equals(NULL)){
                    int error=api.i("GetLastError");targetIdentity(process,peerRoot);requireFreeTarget(process);
                    peerRetirement=Objects.requireNonNull(authority.observeTargetUnstarted(request,reservation,actual,peerAdmission,peerRoot,gateProof,error));
                    peer=PeerState.NEVER_MAPPED;
                    throw unavailable("Actual guarded root cannot map the exact shared VA",false);
                }
                peerAddress=word(mapped);
                require(peerAddress.equals(actual.address()),"Actual target mapping returned a different VA");
                View remote=exactTargetView(process);
                String digest=targetReadback(process,check);
                if(role!=null)require(freshHash.equals(digest),"Actual fresh target zero backing changed during mapping");
                observe(check);targetIdentity(process,peerRoot);require(exactTargetView(process).equals(remote),"Actual target mapping changed during readback");
                TargetObservation observation=new TargetObservation(peerRoot,gateProof,peerAddress,actual.mappedBytes(),actual.sharedBackingIdentity(),remote.allocationProtect(),remote.protect(),remote.state(),remote.type(),digest);
                peerObserved=Objects.requireNonNull(authority.observeTarget(request,reservation,actual,peerAdmission,observation));
                peerView=new TargetView(peerAdmission,peerObserved,observation);peer=PeerState.MAPPED;
                return peerView;
            });
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
            if(peer==PeerState.NONE||peer==PeerState.NEVER_MAPPED){
                if(failure instanceof R8ExecutionGuard.GuardFailure known)throw known;
                var refused=unavailable("Actual gated target mapping refused before a shared view",false);refused.addSuppressed(failure);throw refused;
            }
            peer=PeerState.UNKNOWN;throw unresolved(failure);
        }
    }

    /** Exclusive actual birth gate for one coherent initialization of the previously fresh shared view. */
    synchronized <T>T withGatedInitialization(R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,GatedInitialization<T> initialization,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(gate);Objects.requireNonNull(root);Objects.requireNonNull(initialization);Objects.requireNonNull(check);
        require(state==State.ALLOCATED&&peer==PeerState.MAPPED&&freshRole!=null&&gatedInitializationThread==null&&peerRoot.equals(root.birth().identity()),"Actual virgin shared target initialization unavailable");
        try{
            return gate.withSuspendedRoot(root,(process,gateProof)->{
                require(peerGate.equals(gateProof),"Actual fresh view gate changed");
                observe(check);targetIdentity(process,peerRoot);exactTargetView(process);
                require(freshHash.equals(targetReadback(process,check)),"Actual fresh shared view changed before initialization");
                gatedInitializationThread=Thread.currentThread();
                try{
                    T result=initialization.perform();
                    require(state==State.LOCALLY_PUBLISHED&&gatedPublication!=null,"Actual gated initialization publication unavailable");
                    return result;
                }finally{gatedInitializationThread=null;}
            });
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
            gatedInitializationThread=null;
            if(failure instanceof R8ExecutionGuard.GuardFailure known&&!known.startedUnknown()
                    &&state==State.ALLOCATED&&start==null&&peer==PeerState.RETIRED&&peerRetirement!=null)throw known;
            peer=PeerState.UNKNOWN;throw unresolved(failure);
        }
    }
    synchronized void finishGated(Claim claim,Ref actualPublication,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(actualPublication);Objects.requireNonNull(check);
        require(peer==PeerState.MAPPED&&freshRole!=null&&gatedInitializationThread==Thread.currentThread()&&state==State.CLAIMED&&start.equals(claim)&&gatedPublication==null,"Actual gated initialization completion occurrence differs");
        try{
            fence(claim);observe(check);String digest=localDigest(false,check);
            authority.verifyGatedPublication(request,reservation,actual,claim,actualPublication,digest);
            gatedPublication=actualPublication;gatedHash=digest;state=State.LOCALLY_PUBLISHED;
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    /** Retain the initialized target content separately from the original zero backing observation. */
    /** Read only a region of this already initialized shared backing under the exact still-closed root gate. */
    synchronized byte[] readInitializedTarget(R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,Ref exactView,
                                               Region region,long offset,int count,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        boolean gated=initializedPeer!=null&&initializedPeer.observed().equals(exactView)&&gatedHash!=null;
        boolean bank=peerProtection==PAGE_READONLY&&peerView!=null&&peerView.observed().equals(exactView)&&localPublication!=null;
        boolean local=initializedPeer==null&&freshRole==null&&peerView!=null&&peerView.observed().equals(exactView)&&localPublication!=null;
        require(state==State.LOCALLY_PUBLISHED&&peer==PeerState.MAPPED&&(gated||bank||local)
                &&region.allocation().equals(allocation)&&offset>=0&&count>0&&offset<=region.bytes()-count,"Actual guarded initialized target read extent unavailable");
        long at=Math.addExact(region.address().subtract(allocation.base()).longValueExact(),offset);
        require(at>=0&&at<=allocation.mappedBytes()-count,"Actual published target read outside its admitted backing");
        try{
            return gate.withSuspendedRoot(root,(process,gateRef)->{
                require(peerGate.equals(gateRef)&&peerRoot.equals(root.birth().identity()),"Actual initialized target gate differs");
                observe(check);targetIdentity(process,peerRoot);View before=exactTargetView(process);
                VarHandle.fullFence();
                byte[] bytes=new byte[count];
                try(ResourceScope scratch=ResourceScope.newConfinedScope()){
                    MemorySegment remote=mem(Math.min(8192,count),scratch),read=mem(8,scratch);
                    for(int copied=0;copied<count;){
                        check.check();int length=Math.min((int)remote.byteSize(),count-copied);
                        long position=Math.addExact(at,copied);MemoryAccess.setLong(read,0L);
                        api.ok("ReadProcessMemory",process,address(actual.address().add(BigInteger.valueOf(position))),remote.address(),(long)length,read.address());
                        require(MemoryAccess.getLong(read)==length,"Actual published target readback has a partial extent");
                        byte[] observed=remote.asSlice(0,length).toByteArray();
                        require(Arrays.equals(observed,memory.asSlice(position,length).toByteArray()),"Actual initialized target bytes differ from the registered shared mapping");
                        System.arraycopy(observed,0,bytes,copied,length);copied+=length;
                    }
                }
                observe(check);targetIdentity(process,peerRoot);require(before.equals(exactTargetView(process)),"Actual initialized target view changed during bounded readback");
                return bytes;
            });
        }catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    /** Read a published, heap-accounted backing only from the actual held Windows target. */
    synchronized byte[] readHeldPublished(R8NativeBootstrapHeap heap,R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,
                                            Region region,long offset,int count,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(request.binding().equals(heap.binding())&&peerView!=null,"Actual held startup mapping differs from the native heap");
        Ref view=initializedPeer==null?peerView.observed():initializedPeer.observed();
        heap.verifyWindowsTargetView(heap.reservationFor(allocation),view,gate.proof());
        return readInitializedTarget(gate,root,view,region,offset,count,check);
    }
    synchronized InitializedTargetView observeInitializedTarget(R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(gate);Objects.requireNonNull(root);Objects.requireNonNull(check);
        require(state==State.LOCALLY_PUBLISHED&&peer==PeerState.MAPPED&&freshRole!=null&&gatedPublication!=null&&initializedPeer==null&&peerRoot.equals(root.birth().identity()),"Actual initialized shared target observation unavailable");
        try{
            return gate.withSuspendedRoot(root,(process,gateProof)->{
                require(peerGate.equals(gateProof),"Actual initialized target gate differs");
                observe(check);targetIdentity(process,peerRoot);View remote=exactTargetView(process);
                String digest=targetReadback(process,check);require(gatedHash.equals(digest),"Actual initialized target bytes differ from local publication");
                observe(check);targetIdentity(process,peerRoot);require(exactTargetView(process).equals(remote),"Actual initialized target mapping changed");
                TargetObservation target=new TargetObservation(peerRoot,gateProof,peerAddress,actual.mappedBytes(),actual.sharedBackingIdentity(),remote.allocationProtect(),remote.protect(),remote.state(),remote.type(),digest);
                Ref retained=Objects.requireNonNull(authority.observeInitializedTarget(request,reservation,actual,peerView,gatedPublication,target));
                initializedPeer=new InitializedTargetView(peerView,gatedPublication,retained,target);
                return initializedPeer;
            });
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){peer=PeerState.UNKNOWN;throw unresolved(failure);}
    }
    /** Verify an exact native-initialized role's still-virgin peer view while the same birth gate is held. */
    synchronized void verifyFreshTarget(TargetView target,Ref exactRoleAssignment,R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.ALLOCATED&&start==null&&peer==PeerState.MAPPED&&target==peerView&&Objects.equals(freshRole,exactRoleAssignment)&&peerRoot.equals(root.birth().identity()),"Actual untouched role-assigned target mapping differs");
        try{
            gate.withSuspendedRoot(root,(process,gateProof)->{
                require(peerGate.equals(gateProof),"Actual virgin target gate changed");observe(check);targetIdentity(process,peerRoot);exactTargetView(process);
                require(freshHash.equals(targetReadback(process,check)),"Actual role-assigned target is no longer virgin");
                return true;
            });
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){peer=PeerState.UNKNOWN;throw unresolved(failure);}
    }

    /** The same unopened birth gate can retire exactly its already observed mapped view. */
    synchronized Ref unmapTargetBeforeResume(R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,TargetView target,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(gate);Objects.requireNonNull(root);Objects.requireNonNull(target);Objects.requireNonNull(check);
        require((state==State.LOCALLY_PUBLISHED||state==State.ALLOCATED)&&peer==PeerState.MAPPED&&target==peerView&&peerRoot.equals(root.birth().identity()),"Actual peer mapping retirement occurrence differs");
        try{
            return gate.withSuspendedRoot(root,(process,gateProof)->{
                observe(check);targetIdentity(process,peerRoot);exactTargetView(process);
                peerGate=Objects.requireNonNull(gateProof);peer=PeerState.UNMAPPING;peerUnmappingInvoked=true;
                api.ok("UnmapViewOfFile2",process,address(actual.address()),0);
                targetIdentity(process,peerRoot);requireFreeTarget(process);observe(check);
                peerRetirement=Objects.requireNonNull(authority.observeTargetRetirement(request,reservation,actual,target,gateProof));
                peer=PeerState.RETIRED;
                return peerRetirement;
            });
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
            peer=PeerState.UNKNOWN;throw unresolved(failure);
        }
    }
    synchronized Ref actualTargetRetirement(){
        require((peer==PeerState.NEVER_MAPPED||peer==PeerState.RETIRED)&&peerRetirement!=null,"Actual target reference retirement unavailable");
        return peerRetirement;
    }
    synchronized boolean targetMappingUnattempted(){return peer==PeerState.NONE;}
    synchronized boolean targetRetirementObserved(){return (peer==PeerState.NEVER_MAPPED||peer==PeerState.RETIRED)&&peerRetirement!=null;}
    /** Read the actual retained section only after the protected actor authority proves that
     * every target actor using the section has retired. No local reconstruction is used. */
    synchronized byte[] terminalRead(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8ActorLedger.ActorRecord root,Ref history,
                                     Region region,long offset,int count,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        try{
            verifyTerminalOwnership(heap,supervisor,root,history);observe(check);
            require(region.allocation().equals(allocation)&&offset>=0&&count>0&&offset<=region.bytes()-count,"Actual Windows terminal region extent differs");
            long absolute=Math.addExact(region.address().subtract(allocation.base()).longValueExact(),offset);
            require(absolute>=0&&absolute<=allocation.mappedBytes()-count,"Actual Windows terminal read escaped retained section");
            VarHandle.fullFence();byte[] result=memory.asSlice(absolute,count).toByteArray();VarHandle.fullFence();
            observe(check);verifyTerminalOwnership(heap,supervisor,root,history);return result;
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    /** Post-target ledger writes are allowed only under a distinct protected transaction bound
     * to the exact already-retired native actor population and the actual root-accounted ledger. */
    synchronized <T>R8NativeLedgerReservationAccess.Result<T> terminalMutation(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,
            R8ActorLedger.ActorRecord root,Ref history,R8NativeBootstrapHeap.LocalLedgerTransaction tx,
            R8NativeLedgerReservationAccess.Mutation<T> mutation,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        try{
            verifyTerminalOwnership(heap,supervisor,root,history);observe(check);
            require(state==State.LOCALLY_PUBLISHED&&localPublication!=null&&freshRole==null&&rootAccountingTransaction!=null
                    &&rootAccountingTarget!=null&&allocation.equals(tx.allocation())&&tx.kind()==R8NativeBootstrapHeap.LocalTransactionKind.SETTLE,
                    "Actual Windows terminal common-ledger transaction unavailable");
            supervisor.verifyControllerNativeProof(tx.evidence());Map<String,Object> proof=supervisor.readNativeAdmissionContent(tx.evidence());
            require("ACTUAL_WINDOWS_NATIVE_TERMINAL_LEDGER_TRANSACTION".equals(proof.get("kind"))
                    &&request.binding().plan().identity().equals(proof.get("identity"))&&heap.lease().leaseId().equals(proof.get("lease_id"))
                    &&allocation.receipt().wire().equals(proof.get("allocation_ref"))&&history.wire().equals(proof.get("actual_actor_history_ref"))
                    &&rootAccountingTarget.wire().equals(proof.get("actual_root_accounting_target_ref"))&&terminalMutations.add(tx.evidence()),
                    "Actual Windows terminal mutation occurrence differs or was already attempted");
            var result=R8NativeLedgerReservationAccess.perform(tx,allocation,mutation,check,
                    (offset,count)->memory.asSlice(offset,count).toByteArray(),
                    (offset,value)->memory.asSlice(offset,value.length).copyFrom(MemorySegment.ofArray(value)));
            observe(check);verifyTerminalOwnership(heap,supervisor,root,history);return result;
        }catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    private void verifyTerminalOwnership(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8ActorLedger.ActorRecord root,Ref history){
        require((state==State.LOCALLY_PUBLISHED||state==State.ALLOCATED)&&peer==PeerState.MAPPED&&peerView!=null
                &&request.binding().equals(heap.binding())&&peerRoot.equals(root.birth().identity())&&liveReadPins==0,
                "Actual Windows retained mapping or closed live-read custody unavailable");
        supervisor.verifyControllerNativeProof(history);
        supervisor.nativeActorAuthority().verifyClosedNativeHistory(history,heap.lease().operationId(),root);
    }
    /** A live mapped peer may retire through the complete independently reconciled actor history. */
    synchronized Ref retireTargetAfterExit(Ref actualNativeTerminalHistory)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(actualNativeTerminalHistory);
        require((state==State.LOCALLY_PUBLISHED||state==State.ALLOCATED)&&peer==PeerState.MAPPED&&peerView!=null,"Actual mapped target is unavailable for terminal reconciliation");
        try{
            peerRetirement=Objects.requireNonNull(authority.observeTargetProcessRetirement(request,reservation,actual,peerView,actualNativeTerminalHistory));
            peer=PeerState.RETIRED;return peerRetirement;
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
            peer=PeerState.UNKNOWN;throw unresolved(failure);
        }
    }
    private void targetIdentity(MemoryAddress process,R8ActorLedger.Identity root)throws R8ExecutionGuard.GuardFailure{
        require(valid(process)&&Integer.toUnsignedLong(api.i("GetProcessId",process))==root.pid()&&api.i("WaitForSingleObject",process,0)==258,"Actual guarded native root is no longer live");
        try(ResourceScope scratch=ResourceScope.newConfinedScope()){
            MemorySegment created=mem(8,scratch),exit=mem(8,scratch),kernel=mem(8,scratch),user=mem(8,scratch);
            api.ok("GetProcessTimes",process,created.address(),exit.address(),kernel.address(),user.address());
            require(Long.toUnsignedString(MemoryAccess.getLong(created)).equals(root.generation()),"Actual guarded native root creation generation differs");
            MemorySegment machine=mem(4,scratch),nativeMachine=mem(4,scratch);
            api.ok("IsWow64Process2",process,machine.address(),nativeMachine.address());
            require(MemoryAccess.getShort(machine)==0&&Short.toUnsignedInt(MemoryAccess.getShort(nativeMachine))==actual.host().nativeMachine(),"Actual guarded root is not the selected native architecture");
        }
    }
    private void requireFreeTarget(MemoryAddress process)throws R8ExecutionGuard.GuardFailure{
        View free=targetQuery(process,actual.address());
        require(free.state()==MEM_FREE&&free.base().compareTo(actual.address())<=0&&end(free.base(),free.size()).compareTo(end(actual.address(),actual.mappedBytes()))>=0,"Exact local section VA is unavailable in the suspended native root");
    }
    private View targetQuery(MemoryAddress process,BigInteger at)throws R8ExecutionGuard.GuardFailure{
        try(ResourceScope scratch=ResourceScope.newConfinedScope()){
            MemorySegment value=mem(48,scratch);
            require(api.l("VirtualQueryEx",process,address(at),value.address(),48L)==48L,"Actual Win64 target memory region geometry unavailable");
            long bytes=MemoryAccess.getLongAtOffset(value,24);require(bytes>0,"Actual Win64 target memory region extent unavailable");
            return new View(word(MemoryAccess.getAddressAtOffset(value,0)),word(MemoryAccess.getAddressAtOffset(value,8)),bytes,MemoryAccess.getIntAtOffset(value,16),MemoryAccess.getIntAtOffset(value,32),MemoryAccess.getIntAtOffset(value,36),MemoryAccess.getIntAtOffset(value,40));
        }
    }
    private View exactTargetView(MemoryAddress process)throws R8ExecutionGuard.GuardFailure{
        View view=targetQuery(process,actual.address());
        require(view.base().equals(actual.address())&&view.allocation().equals(actual.address())&&view.size()==actual.mappedBytes()
                &&view.allocationProtect()==peerProtection&&view.protect()==peerProtection&&view.state()==MEM_COMMIT&&view.type()==MEM_MAPPED,
                "Actual same-VA committed shared target protection or geometry differs");
        return view;
    }
    private String targetReadback(MemoryAddress process,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        MessageDigest digest;
        try{digest=MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException impossible){throw new AssertionError(impossible);}
        VarHandle.fullFence();
        try(ResourceScope scratch=ResourceScope.newConfinedScope()){
            MemorySegment remote=mem(8192,scratch),read=mem(8,scratch);
            for(long offset=0;offset<actual.mappedBytes();){
                check.check();int length=(int)Math.min(remote.byteSize(),actual.mappedBytes()-offset);
                MemoryAccess.setLong(read,0L);
                api.ok("ReadProcessMemory",process,address(actual.address().add(BigInteger.valueOf(offset))),remote.address(),(long)length,read.address());
                require(MemoryAccess.getLong(read)==length,"Actual target readback has a partial extent");
                byte[] local=memory.asSlice(offset,length).toByteArray(),observed=remote.asSlice(0,length).toByteArray();
                require(Arrays.equals(local,observed),"Actual shared section bytes differ in the guarded native root");
                digest.update(observed);offset=Math.addExact(offset,length);
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }
    private String localDigest(boolean requireZero,R8SymbolJson.Checkpoint check){
        MessageDigest digest;
        try{digest=MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException impossible){throw new AssertionError(impossible);}
        VarHandle.fullFence();
        for(long offset=0;offset<actual.mappedBytes();){
            check.check();int length=(int)Math.min(8192L,actual.mappedBytes()-offset);
            byte[] observed=memory.asSlice(offset,length).toByteArray();
            if(requireZero)for(byte value:observed)require(value==0,"Actual virgin local backing contains initialized bytes");
            digest.update(observed);offset=Math.addExact(offset,length);
        }
        return HexFormat.of().formatHex(digest.digest());
    }
    synchronized void hold()throws R8ExecutionGuard.GuardFailure{if(state==State.RETIRED||state==State.UNKNOWN)return;state=State.UNKNOWN;holdPeer();authority.holdUnknown(request,reservation,custody());}
    synchronized void retire(Ref retirement,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require((state==State.ALLOCATED||state==State.LOCALLY_PUBLISHED)&&liveReadPins==0,"Actual mapping retirement requires known state and no active live observation");Objects.requireNonNull(retirement);
        try{
            observe(check);authority.verifyRetirement(request,reservation,actual,retirement);
            if(peer!=PeerState.NONE){peerRetirement=retirement;peer=PeerState.RETIRED;}
            state=State.RETIRING;scope.close();
            api.ok("UnmapViewOfFile",address(actual.address()));unmapped=true;View free=queryView(api,actual.address());require(free.state()==MEM_FREE&&free.base().compareTo(actual.address())<=0&&end(free.base(),free.size()).compareTo(end(actual.address(),actual.mappedBytes()))>=0,"Actual local unmapped extent unavailable");
            api.ok("CompareObjectHandles",address(actual.handle()),address(actual.proofHandle()));api.ok("CloseHandle",address(actual.handle()));closed=true;api.ok("CloseHandle",address(actual.proofHandle()));proofClosed=true;
            authority.release(request,reservation,actual,commit,retirement,custody());state=State.RETIRED;
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){throw unresolved(failure);}
    }
    private Custody custody(){TargetCustody target=peer==PeerState.NONE?null:new TargetCustody(peer.name(),peerRoot,peerGate,peerAdmission,peerObserved,peerRetirement,peerAddress,actual.mappedBytes(),peerMappingInvoked,peerUnmappingInvoked,freshRole,freshHash,gatedPublication,initializedPeer==null?null:initializedPeer.observed(),rootAccountingTransaction,rootAccountingTarget);return new Custody(actual.handle(),actual.proofHandle(),actual.address(),actual.mappedBytes(),true,unmapped,closed,proofClosed,target);}
    private void holdPeer(){if(peer!=PeerState.NONE&&peer!=PeerState.NEVER_MAPPED&&peer!=PeerState.RETIRED)peer=PeerState.UNKNOWN;}
    private R8ExecutionGuard.GuardFailure unresolved(Throwable cause){state=State.UNKNOWN;holdPeer();var error=unavailable("Actual Windows protected mapping custody unresolved",true);error.addSuppressed(cause);try{authority.holdUnknown(request,reservation,custody());}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){error.addSuppressed(hold);}return error;}
    private void observe(R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        check.check();require(scope.isAlive()&&ProcessHandle.current().pid()==actual.host().pid()&&generation().equals(actual.host().generation())&&R8FileIdentity.identity(request.approvedRoot()).equals(actual.host().rootIdentity()),"Actual local Windows process/root identity differs");
        MemoryAddress h=address(actual.handle()),p=address(actual.proofHandle());api.ok("CompareObjectHandles",h,p);require(flags(api,h)==actual.handleFlags()&&flags(api,p)==actual.proofFlags(),"Actual non-inherited section handle flags changed");
        require(ownerDacl(api,h,host.ownerSid(),request.binding().grant().profile().cap("per_file_bytes")).equals(actual.ownerDaclSha256()),"Actual protected mapping DACL changed");exactView(api,actual.address(),actual.mappedBytes());
    }

    private static HostMaterial host(Request request,Native api,R8SymbolJson.Checkpoint check)throws IOException,R8ExecutionGuard.GuardFailure{
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemoryAddress self=api.p("GetCurrentProcess");long pid=Integer.toUnsignedLong(api.i("GetCurrentProcessId"));require(pid==ProcessHandle.current().pid(),"Actual Win32 owner PID differs");
            MemorySegment process=mem(4,s),nativeMachine=mem(4,s);api.ok("IsWow64Process2",self,process.address(),nativeMachine.address());int machine=Short.toUnsignedInt(MemoryAccess.getShort(process)),nativeValue=Short.toUnsignedInt(MemoryAccess.getShort(nativeMachine));
            int expected=request.binding().grant().target()==R8Product.Target.T_WX?X64:request.binding().grant().target()==R8Product.Target.T_WA?ARM64:0;
            require(expected!=0&&nativeValue==expected&&machine==0&&request.hostFacts().controlArchitecture()==request.hostFacts().nativeArchitecture()&&request.hostFacts().nativeArchitecture()==(expected==X64?R8HostProviders.Architecture.X86_64:R8HostProviders.Architecture.AARCH64),"Actual approved Windows control/native machine differs");
            MemorySegment info=mem(48,s);api.call("GetSystemInfo",info.address());int page=MemoryAccess.getIntAtOffset(info,4),granularity=MemoryAccess.getIntAtOffset(info,40);require(page>=4096&&(page&(page-1))==0&&granularity>=page&&(granularity&(granularity-1))==0,"Actual Windows page/allocation geometry unavailable");
            MemorySegment dep=mem(8,s);api.ok("GetProcessMitigationPolicy",self,0,dep.address(),8L);int depFlags=MemoryAccess.getInt(dep);boolean permanent=MemoryAccess.getByteAtOffset(dep,4)!=0;require((depFlags&1)!=0&&permanent,"Actual controller permanent DEP unavailable");
            byte[] sid=tokenSid(api,self,request.binding().grant().profile().cap("per_file_bytes"));Map<String,Object> entries=entryPoints(request,api,check);
            return new HostMaterial(new HostObservation(pid,generation(),R8FileIdentity.identity(request.approvedRoot()),machine,nativeValue,page,granularity,Archive.sha256(sid),depFlags,permanent,entries),sid);
        }
    }
    private static Map<String,Object> entryPoints(Request request,Native api,R8SymbolJson.Checkpoint check)throws IOException,R8ExecutionGuard.GuardFailure{
        Map<String,Object> result=new LinkedHashMap<>();Set<Path> checked=new HashSet<>();Path system=systemDirectory(api);
        for(var entry:api.addresses.entrySet()){
            check.check();try(ResourceScope s=ResourceScope.newConfinedScope()){
                MemorySegment module=mem(8,s);api.ok("GetModuleHandleExW",4|2,entry.getValue(),module.address());MemoryAddress h=MemoryAccess.getAddress(module);require(valid(h),"Actual Win32 entrypoint module unavailable");
                MemorySegment text=mem(65536,s);int n=api.i("GetModuleFileNameW",h,text.address(),32768);require(n>0&&n<32768,"Actual Win32 entrypoint module path unavailable");Path path=Path.of(wide(text,n)).toRealPath();String name=path.getFileName().toString().toLowerCase(Locale.ROOT);var pin=request.systemModules().get(name);require(pin!=null&&pin.path().equals(path),"Actual forwarded Win32 entrypoint module not approved: "+name);
                if(checked.add(path))verifyPin(request,name,pin,system);View view=queryView(api,word(entry.getValue()));require(view.type()==MEM_IMAGE&&view.state()==MEM_COMMIT&&view.allocation().equals(word(h))&&(view.protect()==0x10||view.protect()==0x20)&&view.base().compareTo(word(entry.getValue()))<=0&&end(view.base(),view.size()).compareTo(word(entry.getValue()))>0,"Actual Win32 entrypoint executable image VMA differs");
                result.put(entry.getKey(),Json.obj("actual_module",path.toString(),"actual_file_identity",R8FileIdentity.identity(path),"sha256",pin.sha256(),"module_base",word(h).toString(),"entry",word(entry.getValue()).toString()));
            }
        }return Map.copyOf(result);
    }
    private static byte[] tokenSid(Native api,MemoryAddress self,long bound)throws R8ExecutionGuard.GuardFailure{
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment out=mem(8,s);api.ok("OpenProcessToken",self,8,out.address());MemoryAddress token=MemoryAccess.getAddress(out);require(valid(token),"Actual controller token unavailable");
            try{MemorySegment need=mem(4,s);require(api.i("GetTokenInformation",token,1,NULL,0,need.address())==0&&api.i("GetLastError")==122,"Actual TokenUser size observation unavailable");int bytes=MemoryAccess.getInt(need);require(bytes>=16&&bytes<=bound,"Actual TokenUser extent outside bound");MemorySegment value=mem(bytes,s);api.ok("GetTokenInformation",token,1,value.address(),bytes,need.address());return sid(api,MemoryAccess.getAddress(value),value,s);}
            finally{api.ok("CloseHandle",token);}
        }
    }
    private static MemorySegment ownerAttributes(Native api,byte[] owner,ResourceScope s)throws R8ExecutionGuard.GuardFailure{
        MemorySegment sid=mem(owner.length,s);sid.copyFrom(MemorySegment.ofArray(owner));api.ok("IsValidSid",sid.address());
        MemorySegment acl=mem(16L+owner.length,s);api.ok("InitializeAcl",acl.address(),Math.toIntExact(acl.byteSize()),2);api.ok("AddAccessAllowedAce",acl.address(),2,SECTION_OWNER_ACCESS,sid.address());
        MemorySegment descriptor=mem(40,s);api.ok("InitializeSecurityDescriptor",descriptor.address(),1);api.ok("SetSecurityDescriptorOwner",descriptor.address(),sid.address(),0);api.ok("SetSecurityDescriptorDacl",descriptor.address(),1,acl.address(),0);api.ok("SetSecurityDescriptorControl",descriptor.address(),(short)PROTECTED_DACL,(short)PROTECTED_DACL);
        MemorySegment attributes=mem(24,s);MemoryAccess.setIntAtOffset(attributes,0,24);MemoryAccess.setAddressAtOffset(attributes,8,descriptor.address());MemoryAccess.setIntAtOffset(attributes,16,0);return attributes;
    }
    private static String ownerDacl(Native api,MemoryAddress handle,byte[] owner,long bound)throws R8ExecutionGuard.GuardFailure{
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment need=mem(4,s);require(api.i("GetKernelObjectSecurity",handle,5,NULL,0,need.address())==0&&api.i("GetLastError")==122,"Actual Windows section security descriptor size unavailable");int bytes=MemoryAccess.getInt(need);require(bytes>=20&&bytes<=bound,"Actual section security descriptor exceeds approved bound");
            MemorySegment descriptor=mem(bytes,s);api.ok("GetKernelObjectSecurity",handle,5,descriptor.address(),bytes,need.address());
            MemorySegment ownerOut=mem(8,s),ownerDefault=mem(4,s);api.ok("GetSecurityDescriptorOwner",descriptor.address(),ownerOut.address(),ownerDefault.address());require(Arrays.equals(owner,sid(api,MemoryAccess.getAddress(ownerOut),descriptor,s)),"Actual section owner SID differs");
            MemorySegment control=mem(4,s),revision=mem(4,s);api.ok("GetSecurityDescriptorControl",descriptor.address(),control.address(),revision.address());int flags=Short.toUnsignedInt(MemoryAccess.getShort(control));require((flags&(PROTECTED_DACL|4))==(PROTECTED_DACL|4),"Actual section DACL is not explicit and protected");
            MemorySegment present=mem(4,s),aclOut=mem(8,s),aclDefault=mem(4,s);api.ok("GetSecurityDescriptorDacl",descriptor.address(),present.address(),aclOut.address(),aclDefault.address());MemoryAddress acl=MemoryAccess.getAddress(aclOut);require(MemoryAccess.getInt(present)!=0&&valid(acl)&&within(descriptor,acl,8),"Actual section DACL unavailable");
            MemorySegment info=mem(12,s);api.ok("GetAclInformation",acl,info.address(),12,2);require(MemoryAccess.getInt(info)==1,"Actual section DACL contains additional principals");MemorySegment aceOut=mem(8,s);api.ok("GetAce",acl,0,aceOut.address());MemoryAddress ace=MemoryAccess.getAddress(aceOut);require(within(descriptor,ace,8),"Actual DACL ACE header outside descriptor");MemorySegment head=ace.asSegment(8,s);int size=Short.toUnsignedInt(MemoryAccess.getShortAtOffset(head,2));require(MemoryAccess.getByte(head)==0&&MemoryAccess.getByteAtOffset(head,1)==0&&MemoryAccess.getIntAtOffset(head,4)==SECTION_OWNER_ACCESS&&size==8+owner.length&&within(descriptor,ace,size)&&Arrays.equals(owner,sid(api,ace.addOffset(8),descriptor,s)),"Actual section DACL differs from exact owner-only read/write rights");
            return Archive.sha256(Json.bytes(Json.obj("owner_sid_sha256",Archive.sha256(owner),"acl_mask",Integer.toUnsignedString(SECTION_OWNER_ACCESS),"protected",true,"entries",1)));
        }
    }
    private static byte[] sid(Native api,MemoryAddress sid,MemorySegment containing,ResourceScope s)throws R8ExecutionGuard.GuardFailure{require(valid(sid)&&within(containing,sid,8),"Actual SID header outside observed descriptor");MemorySegment header=sid.asSegment(8,s);int sub=Byte.toUnsignedInt(MemoryAccess.getByteAtOffset(header,1));long size=8L+4L*sub;require(sub<=15&&within(containing,sid,size),"Actual SID extent differs");api.ok("IsValidSid",sid);require(Integer.toUnsignedLong(api.i("GetLengthSid",sid))==size,"Actual SID observed length differs");return sid.asSegment(size,s).toByteArray();}
    private static boolean within(MemorySegment region,MemoryAddress pointer,long bytes){BigInteger base=word(region.address()),at=word(pointer);return bytes>0&&at.compareTo(base)>=0&&at.add(BigInteger.valueOf(bytes)).compareTo(end(base,region.byteSize()))<=0;}
    private static int flags(Native api,MemoryAddress handle)throws R8ExecutionGuard.GuardFailure{try(ResourceScope s=ResourceScope.newConfinedScope()){MemorySegment value=mem(4,s);api.ok("GetHandleInformation",handle,value.address());int flags=MemoryAccess.getInt(value);require(flags==0,"Actual section handle is inherited or cannot be closed");return flags;}}
    private static View queryView(Native api,BigInteger address)throws R8ExecutionGuard.GuardFailure{try(ResourceScope s=ResourceScope.newConfinedScope()){MemorySegment value=mem(48,s);require(api.l("VirtualQuery",address(address),value.address(),48L)==48,"Actual Win64 MEMORY_BASIC_INFORMATION geometry unavailable");long size=MemoryAccess.getLongAtOffset(value,24);require(size>0,"Actual Windows memory region size unavailable");return new View(word(MemoryAccess.getAddressAtOffset(value,0)),word(MemoryAccess.getAddressAtOffset(value,8)),size,MemoryAccess.getIntAtOffset(value,16),MemoryAccess.getIntAtOffset(value,32),MemoryAccess.getIntAtOffset(value,36),MemoryAccess.getIntAtOffset(value,40));}}
    private static View exactView(Native api,BigInteger base,long bytes)throws R8ExecutionGuard.GuardFailure{View view=queryView(api,base);require(view.base().equals(base)&&view.allocation().equals(base)&&view.size()==bytes&&view.allocationProtect()==PAGE_READWRITE&&view.protect()==PAGE_READWRITE&&view.state()==MEM_COMMIT&&view.type()==MEM_MAPPED,"Actual exact committed shared RW non-executable Windows view differs");return view;}
    private static Path systemDirectory(Native api)throws IOException,R8ExecutionGuard.GuardFailure{try(ResourceScope s=ResourceScope.newConfinedScope()){MemorySegment value=mem(65536,s);int chars=api.i("GetSystemDirectoryW",value.address(),32768);require(chars>0&&chars<32768,"Actual Windows system directory unavailable");return Path.of(wide(value,chars)).toRealPath();}}
    private static void verifyPin(Request request,String name,R8HostProviders.PinnedFile pin,Path system)throws IOException{require(SYSTEM_MODULES.contains(name)&&pin.path().equals(system.resolve(name).toRealPath())&&pin.sizeBytes()>0&&pin.sizeBytes()<=request.binding().grant().profile().cap("per_file_bytes"),"Actual approved pinned system module differs");String identity=R8FileIdentity.identity(pin.path());byte[] bytes=R8FileIdentity.read(pin.path(),pin.sizeBytes());require(bytes.length==pin.sizeBytes()&&Archive.sha256(bytes).equals(pin.sha256())&&identity.equals(R8FileIdentity.identity(pin.path())),"Actual system module bytes differ from pin");}
    private static MemorySegment mem(long bytes,ResourceScope s){return MemorySegment.allocateNative(bytes,8,s).fill((byte)0);}
    private static String wide(MemorySegment value,int chars){StringBuilder text=new StringBuilder(chars);for(int i=0;i<chars;i++)text.append((char)MemoryAccess.getShortAtOffset(value,2L*i));require(text.indexOf("\0")<0&&!text.isEmpty(),"Actual Win32 wide path unavailable");return text.toString();}
    private static String generation(){return ProcessHandle.current().info().startInstant().orElseThrow(()->invalid("Actual Windows mapping owner generation unavailable")).toString();}
    private static long round(long bytes,int page){return Math.multiplyExact(Math.floorDiv(Math.addExact(bytes,page-1L),page),(long)page);}
    private static BigInteger end(BigInteger base,long size){BigInteger result=base.add(BigInteger.valueOf(size));require(result.compareTo(MAX)<=0,"Actual Windows view address overflow");return result;}
    private static BigInteger word(MemoryAddress value){return new BigInteger(Long.toUnsignedString(value.toRawLongValue()));}
    private static MemoryAddress address(BigInteger bits){return MemoryAddress.ofLong(bits.longValue());}
    private static boolean valid(MemoryAddress p){return p!=null&&!p.equals(NULL)&&p.toRawLongValue()!=-1L;}
    private static AicException invalid(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean ok,String reason){if(!ok)throw invalid(reason);}
    private static R8ExecutionGuard.GuardFailure unavailable(String reason,boolean uncertain){return new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE",reason,uncertain);}
}
