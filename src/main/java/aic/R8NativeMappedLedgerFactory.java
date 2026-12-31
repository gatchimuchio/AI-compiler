package aic;

import aic.R8GuardChannel.Ref;
import aic.R8HostProviders.PinnedFile;
import aic.R8ManagedMeter.Metric;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLocalLedgerController.Sources;
import aic.R8NativeLocalLedgerController.WorkerSeed;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.nio.file.Path;
import java.util.*;

/** Creates and initializes the actual controller-local ledger mapping for the admitted native host. */
final class R8NativeMappedLedgerFactory {
    private R8NativeMappedLedgerFactory(){}

    sealed interface Inputs permits Linux,Windows,Darwin,Riscv {}
    record Linux(PinnedFile libc) implements Inputs {
        Linux{Objects.requireNonNull(libc);}
    }
    record Windows(Map<String,PinnedFile> systemModules) implements Inputs {
        Windows{systemModules=Map.copyOf(systemModules);}
    }
    record Darwin(Path sdkRoot,PinnedFile sdkVersion,Map<String,PinnedFile> sdkHeaders,Ref actualSdkAbi,
                  Map<String,R8MacProtectedMapping.Module> modules) implements Inputs {
        Darwin{Objects.requireNonNull(sdkRoot);Objects.requireNonNull(sdkVersion);sdkHeaders=Map.copyOf(sdkHeaders);Objects.requireNonNull(actualSdkAbi);modules=Map.copyOf(modules);}
    }
    /** Named backing creation and IO use the supervisor's common budget for this native lease. */
    record Riscv(Path freshFile,PinnedFile jdkRelease,long maximumWrites,long maximumIo) implements Inputs {
        Riscv{Objects.requireNonNull(freshFile);Objects.requireNonNull(jdkRelease);require(maximumWrites>0&&maximumIo>0,"Actual RV64 file and IO allowance unavailable");}
    }
    sealed interface LocalView permits LinuxView,WindowsView,DarwinView,RiscvView {
        Allocation allocation();
        R8NativeLocalLedgerController controller(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Sources sources,R8SymbolJson.Checkpoint check);
        <T>R8NativeLedgerReservationAccess.Result<T> mutateLedger(R8NativeBootstrapHeap.LocalLedgerTransaction transaction,R8NativeLedgerReservationAccess.Mutation<T> mutation,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        void hold()throws R8ExecutionGuard.GuardFailure;
        boolean retire(Ref proof,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
    }
    record LinuxView(R8LinuxProtectedMapping actual) implements LocalView {
        public Allocation allocation(){return actual.localAllocation();}
        public R8NativeLocalLedgerController controller(Binding b,R8NativeBootstrapHeap h,R8GuardSupervisor s,Sources sources,R8SymbolJson.Checkpoint k){return R8NativeLocalLedgerController.linux(b,h,s,actual,sources,k);}
        public <T>R8NativeLedgerReservationAccess.Result<T> mutateLedger(R8NativeBootstrapHeap.LocalLedgerTransaction t,R8NativeLedgerReservationAccess.Mutation<T> m,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{return actual.mutateLedger(t,m,k);}
        public void hold()throws R8ExecutionGuard.GuardFailure{actual.hold();}
        public boolean retire(Ref proof,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{actual.retire(proof,k);return true;}
    }
    record WindowsView(R8WindowsProtectedMapping actual) implements LocalView {
        public Allocation allocation(){return actual.localAllocation();}
        public R8NativeLocalLedgerController controller(Binding b,R8NativeBootstrapHeap h,R8GuardSupervisor s,Sources sources,R8SymbolJson.Checkpoint k){return R8NativeLocalLedgerController.windows(b,h,s,actual,sources,k);}
        public <T>R8NativeLedgerReservationAccess.Result<T> mutateLedger(R8NativeBootstrapHeap.LocalLedgerTransaction t,R8NativeLedgerReservationAccess.Mutation<T> m,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{return actual.mutateLedger(t,m,k);}
        public void hold()throws R8ExecutionGuard.GuardFailure{actual.hold();}
        public boolean retire(Ref proof,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{actual.retire(proof,k);return true;}
    }
    record DarwinView(R8MacProtectedMapping actual) implements LocalView {
        public Allocation allocation(){return actual.localAllocation();}
        public R8NativeLocalLedgerController controller(Binding b,R8NativeBootstrapHeap h,R8GuardSupervisor s,Sources sources,R8SymbolJson.Checkpoint k){return R8NativeLocalLedgerController.darwin(b,h,s,actual,sources,k);}
        public <T>R8NativeLedgerReservationAccess.Result<T> mutateLedger(R8NativeBootstrapHeap.LocalLedgerTransaction t,R8NativeLedgerReservationAccess.Mutation<T> m,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{return actual.mutateLedger(t,m,k);}
        public void hold()throws R8ExecutionGuard.GuardFailure{actual.hold();}
        public boolean retire(Ref proof,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{actual.retire(proof,k);return true;}
    }
    record RiscvView(R8RiscvProtectedMapping actual) implements LocalView {
        public Allocation allocation(){return actual.localAllocation();}
        public R8NativeLocalLedgerController controller(Binding b,R8NativeBootstrapHeap h,R8GuardSupervisor s,Sources sources,R8SymbolJson.Checkpoint k){return R8NativeLocalLedgerController.riscv(b,h,s,actual,sources,k);}
        public <T>R8NativeLedgerReservationAccess.Result<T> mutateLedger(R8NativeBootstrapHeap.LocalLedgerTransaction t,R8NativeLedgerReservationAccess.Mutation<T> m,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{return actual.mutateLedger(t,m,k);}
        public void hold()throws R8ExecutionGuard.GuardFailure{actual.hold();}
        public boolean retire(Ref proof,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{return actual.retire(proof,k)==R8RiscvProtectedMapping.Retirement.RETIRED;}
    }

    enum State { LOCAL_MAPPED, INITIALIZING, LOCAL_INITIALIZED, REFUSED, LOCAL_RETIREMENT_PENDING, RETIRED, UNKNOWN }
    record Initialized(R8NativeLocalLedgerController controller,R8NativeLedgerBootstrap.Result result){
        Initialized{Objects.requireNonNull(controller);Objects.requireNonNull(result);}
    }

    /** Actual controller-local view retained for a single initialization and explicit custody closeout. */
    static final class Mapped {
        private final Binding binding;
        private final R8NativeBootstrapHeap heap;
        private final R8GuardSupervisor supervisor;
        private final LocalView view;
        private final Allocation allocation;
        private final int depthCapacity,denialCapacity;
        private State state=State.LOCAL_MAPPED;

        private Mapped(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,LocalView view,int depthCapacity,int denialCapacity){
            this.binding=binding;this.heap=heap;this.supervisor=supervisor;this.view=view;
            allocation=view.allocation();this.depthCapacity=depthCapacity;this.denialCapacity=denialCapacity;
        }
        Binding binding(){return binding;}
        LocalView localView(){return view;}
        Allocation allocation(){return allocation;}
        synchronized State state(){return state;}
        synchronized <T>R8NativeLedgerReservationAccess.Result<T> mutateLedger(R8NativeBootstrapHeap.LocalLedgerTransaction transaction,R8NativeLedgerReservationAccess.Mutation<T> mutation,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            require(state==State.LOCAL_INITIALIZED&&allocation.equals(transaction.allocation()),"Actual initialized local common ledger mutation unavailable");try{return view.mutateLedger(transaction,mutation,check);}catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){state=State.UNKNOWN;throw failure;}
        }
        synchronized void holdReservationUnknown()throws R8ExecutionGuard.GuardFailure{if(state==State.UNKNOWN)return;require(state==State.LOCAL_INITIALIZED,"Actual local native ledger reservation custody unavailable");state=State.UNKNOWN;view.hold();}

        /** Invoke after the other startup allocations and identity reservations, before native payload access.
         *  The actual current quota includes observed named-file mapping effects on RV64. */
        synchronized Initialized initialize(R8NativeBudgetBridge.Prior prior,List<WorkerSeed> workers,long stopSignal,Ref actualStop,
                                            R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            require(state==State.LOCAL_MAPPED,"Actual local ledger initialization was already attempted or retired");
            require(prior!=null&&prior.matches(heap.lease()),"Actual common quota prior belongs to another lease");
            Objects.requireNonNull(check);Objects.requireNonNull(actualStop);workers=List.copyOf(workers);
            state=State.INITIALIZING;
            R8NativeLocalLedgerController controller;
            try{
                check.check();
                supervisor.verifyControllerNativeProof(actualStop);
                Map<String,Object> stop=supervisor.readNativeAdmissionContent(actualStop);
                require("ACTUAL_NATIVE_STOP_SIGNAL_RESERVATION".equals(stop.get("kind"))&&binding.plan().identity().equals(stop.get("identity"))
                        &&heap.lease().leaseId().equals(stop.get("lease_id"))&&stopSignal>0&&Long.toString(stopSignal).equals(stop.get("stop_signal_id")),
                        "Actual pre-payload stop signal reservation differs");
                Sources sources=R8NativeLocalLedgerController.sources(binding,heap,supervisor,prior,workers,stopSignal,actualStop);
                require(sources.depthCapacity()==depthCapacity&&sources.denialCapacity()==denialCapacity,"Actual selected ledger geometry changed");
                controller=view.controller(binding,heap,supervisor,sources,check);
            }catch(RuntimeException failure){
                state=State.REFUSED;
                throw unavailable("Actual initial counter or ledger construction unavailable",false,failure);
            }

            try{
                R8NativeLedgerBootstrap.Result result=R8NativeLedgerBootstrap.initialize(binding,controller,check);
                state=State.LOCAL_INITIALIZED;
                return new Initialized(controller,result);
            }catch(R8ExecutionGuard.GuardFailure failure){
                if(failure.startedUnknown())holdFailure(failure);
                else state=State.RETIRED; // bootstrap only reports known refusal after its actual cancellation
                throw failure;
            }catch(RuntimeException failure){
                var unknown=unavailable("Actual local ledger bootstrap result unresolved",true,failure);
                holdFailure(unknown);throw unknown;
            }
        }

        /** Local-only cleanup: the heap independently proves this allocation was never delegated. */
        synchronized boolean retireUnexposed(R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            Objects.requireNonNull(check);
            require(state==State.LOCAL_MAPPED||state==State.REFUSED||state==State.LOCAL_INITIALIZED,"Actual local-only retirement unavailable");
            Ref proof=heap.localRetirement(heap.reservationFor(allocation));
            try{
                boolean retired=view.retire(proof,check);
                state=retired?State.RETIRED:State.LOCAL_RETIREMENT_PENDING;
                return retired;
            }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
                var unknown=unavailable("Actual local mapping retirement unresolved",true,failure);
                holdFailure(unknown);throw unknown;
            }
        }
        synchronized boolean retireKnown(Ref actualRetirement,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            require(state==State.LOCAL_MAPPED||state==State.REFUSED||state==State.LOCAL_INITIALIZED,"Actual known ledger backing retirement unavailable");try{boolean retired=view.retire(actualRetirement,check);state=retired?State.RETIRED:State.LOCAL_RETIREMENT_PENDING;return retired;}catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){state=State.UNKNOWN;throw failure;}
        }

        /** A public RV64 NIO mapped buffer does not establish retirement until its actual VMA disappears. */
        synchronized boolean observePendingRetirement(R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            require(state==State.LOCAL_RETIREMENT_PENDING&&view instanceof RiscvView,"No actual RV64 pending local retirement");
            RiscvView rv=(RiscvView)view;
            try{
                boolean retired=rv.actual().observeRetirement(check)==R8RiscvProtectedMapping.Retirement.RETIRED;
                if(retired)state=State.RETIRED;
                return retired;
            }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
                var unknown=unavailable("Actual pending local mapping retirement unresolved",true,failure);
                holdFailure(unknown);throw unknown;
            }
        }
        private void holdFailure(R8ExecutionGuard.GuardFailure failure){
            state=State.UNKNOWN;
            try{view.hold();}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){failure.addSuppressed(hold);}
        }
    }

    /** Allocate physically using the existing actual OS mapping authority. No target mapping is observed here. */
    static Mapped map(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8HostProviders.Bound host,Path approvedRoot,
                      Ref actualExclusiveRoot,Ref actualApprovedPins,Inputs inputs,long maximumCharge,
                      R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(heap);Objects.requireNonNull(supervisor);Objects.requireNonNull(host);Objects.requireNonNull(approvedRoot);
        Objects.requireNonNull(inputs);Objects.requireNonNull(check);
        Binding b=heap.binding();
        require(host.grant==b.grant(),"Actual native ledger mapping grant differs");
        R8Policy.Action action=switch(b.plan().operation()){
            case EXECUTE->R8Policy.Action.EXECUTE;case VERIFY->R8Policy.Action.VERIFY;
            default->throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual native ledger mapping action is not EXECUTE or VERIFY");
        };
        require(host.grant.permittedActions().contains(action),"Actual native ledger action is not authorized");
        Set<Long> rootScopes=new HashSet<>(b.nativeRootScopes().values());
        require(rootScopes.size()==b.nativeRootScopes().size()&&rootScopes.stream().allMatch(id->id>0),"Actual native root scope population differs");
        int depth=Math.toIntExact(b.grant().profile().cap("native_threads"));
        int denial=Math.addExact(depth,1);
        require(denial<0xffffff,"Actual denial slot population exceeds adopted packed gate");
        int counters=Math.addExact(Metric.values().length-1,rootScopes.size());
        long bytes=R8NativeLocalLedgerController.requiredBytes(counters,depth,denial);
        require(maximumCharge>=bytes&&maximumCharge<=b.grant().profile().cap("native_heap"),"Actual native ledger mapping charge allowance unavailable");
        var facts=host.prepared.install.facts();
        R8Product.Target target=b.grant().target();
        boolean exactRoute=switch(target){
            case T_LX->inputs instanceof Linux&&host.grant.host()==R8Product.Host.LINUX&&facts.nativeArchitecture()==R8HostProviders.Architecture.X86_64;
            case T_LA->inputs instanceof Linux&&host.grant.host()==R8Product.Host.LINUX&&facts.nativeArchitecture()==R8HostProviders.Architecture.AARCH64;
            case T_LR->(inputs instanceof Riscv||inputs instanceof Linux&&R8HostProviders.rv64FfiSource(host.prepared.install)!=null)&&host.grant.host()==R8Product.Host.LINUX&&facts.nativeArchitecture()==R8HostProviders.Architecture.RISCV64;
            case T_WX->inputs instanceof Windows&&host.grant.host()==R8Product.Host.WINDOWS&&facts.nativeArchitecture()==R8HostProviders.Architecture.X86_64;
            case T_WA->inputs instanceof Windows&&host.grant.host()==R8Product.Host.WINDOWS&&facts.nativeArchitecture()==R8HostProviders.Architecture.AARCH64;
            case T_MX->inputs instanceof Darwin&&host.grant.host()==R8Product.Host.MACOS&&facts.nativeArchitecture()==R8HostProviders.Architecture.X86_64;
            case T_MA->inputs instanceof Darwin&&host.grant.host()==R8Product.Host.MACOS&&facts.nativeArchitecture()==R8HostProviders.Architecture.AARCH64;
        };
        require(exactRoute,"Actual native target-compatible ledger mapping host unavailable");
        check.check();
        Ref admission=R8NativeMappingAuthorities.retainHostAdmission(heap,supervisor,host,approvedRoot,actualExclusiveRoot,actualApprovedPins);
        LocalView view;
        if(inputs instanceof Linux in){
            var request=new R8LinuxProtectedMapping.Request(b,action,approvedRoot,in.libc(),admission,bytes,maximumCharge);
            view=new LinuxView(R8LinuxProtectedMapping.create(request,R8NativeMappingAuthorities.linux(heap,supervisor,host),check));
        }else if(inputs instanceof Windows in){
            var request=new R8WindowsProtectedMapping.Request(b,action,approvedRoot,facts,in.systemModules(),admission,bytes,maximumCharge);
            view=new WindowsView(R8WindowsProtectedMapping.create(request,R8NativeMappingAuthorities.windows(heap,supervisor,host),check));
        }else if(inputs instanceof Darwin in){
            var request=new R8MacProtectedMapping.Request(b,action,approvedRoot,facts,in.sdkRoot(),in.sdkVersion(),in.sdkHeaders(),in.actualSdkAbi(),in.modules(),admission,bytes,maximumCharge);
            view=new DarwinView(R8MacProtectedMapping.create(request,R8NativeMappingAuthorities.mac(heap,supervisor,host),check));
        }else{
            Riscv in=(Riscv)inputs;
            var request=new R8RiscvProtectedMapping.Request(b,action,approvedRoot,in.freshFile(),facts,in.jdkRelease(),admission,bytes,maximumCharge,in.maximumWrites(),in.maximumIo());
            view=new RiscvView(R8RiscvProtectedMapping.create(request,R8NativeMappingAuthorities.riscv(heap,supervisor,host,supervisor.nativeRiscvFileAccounting(b,heap.lease())),check));
        }
        try{return new Mapped(b,heap,supervisor,view,depth,denial);}
        catch(RuntimeException failure){
            var unknown=unavailable("Actual mapped ledger backing receipt unresolved",true,failure);
            try{view.hold();}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){unknown.addSuppressed(hold);}
            throw unknown;
        }
    }

    private static void require(boolean condition,String message){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private static R8ExecutionGuard.GuardFailure unavailable(String reason,boolean uncertain,Throwable cause){
        var failure=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE",reason,uncertain);failure.addSuppressed(cause);return failure;
    }
}
