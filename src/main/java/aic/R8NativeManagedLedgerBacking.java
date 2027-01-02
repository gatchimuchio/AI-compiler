package aic;

import aic.R8GuardChannel.Ref;
import aic.R8ProtectedNativeManagedPlan.*;
import java.util.*;

/** The product's protected managed-plan backend; local admission uses actual mapped ledger mutation. */
final class R8NativeManagedLedgerBacking implements NativeBacking {
    @FunctionalInterface interface Bootstrap {
        Prepared prepare(LeaseIdentity lease,Binding binding,R8NativeBudgetBridge.Prior actualCommonPrior,List<R8EffectBroker.FileAllowance> files,long deadlineNanos)throws R8ExecutionGuard.GuardFailure;
    }
    interface WindowsBootstrap extends Bootstrap {
        R8WindowsStartupCoordinator coordinator();
        void settlementAccepted(LeaseIdentity lease,Receipt settlement,R8NativeSidecars.Gate finalGate,long nextIdentity);
    }
    /** Actual installed Darwin bootstrap must supply and finish the other mapped runtime roots. */
    interface DarwinBootstrap extends Bootstrap {
        R8MacRuntimeBackings runtimeBackings();
        DarwinLoaderMaterial initializeTarget(Prepared prepared,LeaseIdentity lease,R8NativeLocalLedgerReservation.Result reservation,R8MacProtectedMapping.TargetView originalLedger,R8MacRootLedgerAccounting.Result rootAccounting,R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        Ref completeTarget(Prepared prepared,LeaseIdentity lease,R8NativeLocalLedgerReservation.Result reservation,R8MacProtectedMapping.TargetView originalLedger,R8MacRootLedgerAccounting.Result rootAccounting,R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,DarwinLoaderMaterial material,Ref actualAnchorPublication,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        void settlementAccepted(LeaseIdentity lease,Receipt settlement,R8NativeSidecars.Gate finalGate,long nextIdentity);
    }
    record DarwinLoaderMaterial(R8NativeStartupSources.Retained sources,R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,R8NativeLedgerBootstrap.Region scratch,long stackGrant,long stackObservation,Ref inputMapping,Map<String,R8MacGuard.NativeRootGate.LoaderIds> loaderIds){
        DarwinLoaderMaterial{Objects.requireNonNull(sources);Objects.requireNonNull(memory);Objects.requireNonNull(runtime);Objects.requireNonNull(scratch);loaderIds=Map.copyOf(loaderIds);}
    }
    interface LinuxBootstrap extends Bootstrap {
        R8LinuxStartupBank inputBank();
        List<R8LinuxProtectedMapping.ManagerTransfer> runtimeTransfers(int firstDescriptor,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        Ref completeTarget(Prepared prepared,LeaseIdentity lease,R8NativeLocalLedgerReservation.Result reservation,R8LinuxProtectedMapping.TargetView commonLedger,R8LinuxRootLedgerAccounting.Result rootAccounting,R8LinuxGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        LinuxTerminal terminal(Prepared prepared,LeaseIdentity lease,R8NativeLocalLedgerReservation.Result reservation,Map<String,Object> actualKernelExit,Map<String,Long> actualStreamAndFileCounters,Map<String,Long> actualFileEntries)throws R8ExecutionGuard.GuardFailure;
        void settlementAccepted(LeaseIdentity lease,Receipt settlement,R8NativeSidecars.Gate finalGate,long nextIdentity);
    }
    record LinuxTerminal(Ref actualLedger,Map<String,Long> commonCounters,Map<String,Long> managedCounters,Map<String,Long> managedFiles,Map<String,Object> nativeFacts,boolean unusedProved){
        LinuxTerminal{Objects.requireNonNull(actualLedger);commonCounters=Map.copyOf(commonCounters);managedCounters=Map.copyOf(managedCounters);managedFiles=Map.copyOf(managedFiles);nativeFacts=Map.copyOf(nativeFacts);}
    }
    record WindowsTerminal(Ref actualLedger,Map<String,Long> commonCounters,Map<String,Long> managedCounters,Map<String,Long> managedFiles,Map<String,Object> nativeFacts,boolean unusedProved){
        WindowsTerminal{Objects.requireNonNull(actualLedger);commonCounters=Map.copyOf(commonCounters);managedCounters=Map.copyOf(managedCounters);managedFiles=Map.copyOf(managedFiles);nativeFacts=Map.copyOf(nativeFacts);}
    }
    /** Actual installed native transaction and snapshot producer once the local reservation has been established. */
    interface RuntimeTransactions {
        void attach(LeaseIdentity lease,Binding binding,R8NativeLocalLedgerReservation.Result reservation)throws R8ExecutionGuard.GuardFailure;
        Receipt observation(LeaseIdentity lease,Ref actualReceipt,String observationId);
        default WindowsTerminal windowsTerminal(LeaseIdentity lease,Map<String,Object> actualOutcome,Map<String,Long> actualCommonCounters,Map<String,Long> actualFileEntries)throws R8ExecutionGuard.GuardFailure{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Windows terminal managed-ledger observer unavailable");}
        Receipt settleKnownUnused(LeaseIdentity lease,String nativeReservation,String settlementId,Ref priorReceipt)throws R8ExecutionGuard.GuardFailure;
        Receipt holdUnknown(LeaseIdentity lease,String nativeReservation,String observationId,Ref priorReceipt);
        void verifyPhysicalTransaction(LeaseIdentity lease,Binding binding,Receipt actual);
        NativeCapture capture(LeaseIdentity lease,Ref actualSnapshot);
        default void acceptVerifiedSettlement(LeaseIdentity lease,Receipt settlement)throws R8ExecutionGuard.GuardFailure{ }
    }
    record Prepared(R8GuardSupervisor supervisor,R8NativeBootstrapHeap heap,R8NativeMappedLedgerFactory.Mapped mapping,R8NativeMappedLedgerFactory.Initialized ledger,RuntimeTransactions runtime,R8SymbolJson.Checkpoint check){
        Prepared{Objects.requireNonNull(supervisor);Objects.requireNonNull(heap);Objects.requireNonNull(mapping);Objects.requireNonNull(ledger);Objects.requireNonNull(runtime);Objects.requireNonNull(check);}
    }
    private final Binding binding;private final Bootstrap bootstrap;
    private Prepared prepared;private LeaseIdentity lease;private R8NativeLocalLedgerReservation.Result local,localSettlement;
    private final Set<Ref> observedReceipts=new HashSet<>();private final Map<Ref,Receipt> verified=new LinkedHashMap<>();private boolean attempted,uncertain,settlementAttempted,unknownAttempted,windowsStartupAttempted,darwinStartupAttempted,linuxStartupAttempted,linuxTerminalAttempted;
    R8NativeManagedLedgerBacking(Binding binding,Bootstrap bootstrap){this.binding=Objects.requireNonNull(binding);this.bootstrap=Objects.requireNonNull(bootstrap);}

    boolean supportsWindowsStartup(){return bootstrap instanceof R8WindowsStartupCoordinator||bootstrap instanceof WindowsBootstrap;}
    boolean supportsDarwinStartup(){return bootstrap instanceof DarwinBootstrap;}
    boolean supportsLinuxStartup(){return bootstrap instanceof LinuxBootstrap;}
    synchronized List<R8LinuxProtectedMapping.ManagerTransfer> beginLinuxManagerTransfer(LeaseIdentity actual,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        own(actual);require(!uncertain&&!settlementAttempted&&!linuxStartupAttempted&&supportsLinuxStartup()&&prepared.mapping().localView() instanceof R8NativeMappedLedgerFactory.LinuxView,"Actual reserved Linux common ledger unavailable");
        try{var common=((R8NativeMappedLedgerFactory.LinuxView)prepared.mapping().localView()).actual().beginManagerTransfer(prepared.heap(),prepared.supervisor(),check);var linux=(LinuxBootstrap)bootstrap;R8LinuxStartupBank bank=linux.inputBank();var transfers=new ArrayList<R8LinuxProtectedMapping.ManagerTransfer>();transfers.add(common);if(bank!=null)transfers.add(bank.beginTransfer(check));transfers.addAll(linux.runtimeTransfers(3+transfers.size(),check));R8LinuxProtectedMapping.verifyTransferPopulation(transfers);return List.copyOf(transfers);}catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){uncertain=true;throw failure;}
    }
    synchronized Ref prepareLinuxTarget(LeaseIdentity actual,R8ProtectedActorAuthority authority,R8ExecutionGuard.Pending pending,R8SymbolJson.Checkpoint launchCheck)throws R8ExecutionGuard.GuardFailure{
        own(actual);require(!uncertain&&!settlementAttempted&&!linuxStartupAttempted&&supportsLinuxStartup()&&binding.grant().host()==R8Product.Host.LINUX&&prepared.supervisor().nativeActorAuthority()==authority&&prepared.mapping().localView() instanceof R8NativeMappedLedgerFactory.LinuxView,"Actual protected Linux startup source or common ledger unavailable");
        launchCheck.check();var slice=authority.activeNativeAdmission(actual.operationId());var root=authority.actualNativeRoot(slice);var gate=authority.currentNativeGate(actual.operationId());Object access=authority.nativeGateAccess(actual.operationId());
        require(access instanceof R8LinuxGuard.NativeRootGate&&gate.root().equals(root)&&"SUSPENDED_LINUX_IMAGE".equals(gate.phase()),"Actual Linux post-exec root gate unavailable");var linux=(R8LinuxGuard.NativeRootGate)access;
        Map<String,Object> armed=pending.evidence();require(linux.proof().equals(gate)&&gate.evidence().wire().equals(armed.get("actualNativeRootGate"))&&Boolean.TRUE.equals(armed.get("actualNativeImageSuspended"))&&Boolean.FALSE.equals(armed.get("payloadReleased")),"Actual pending Linux gate differs from protected managed root");
        linuxStartupAttempted=true;try{
            R8LinuxProtectedMapping mapping=((R8NativeMappedLedgerFactory.LinuxView)prepared.mapping().localView()).actual();
            var commonLedger=mapping.mapTarget(prepared.heap(),prepared.supervisor(),linux,launchCheck);
            var rootAccounting=R8LinuxRootLedgerAccounting.consume(binding,prepared.heap(),prepared.supervisor(),prepared.ledger(),mapping,commonLedger,local,linux,launchCheck);
            Ref endpoint=Objects.requireNonNull(((LinuxBootstrap)bootstrap).completeTarget(prepared,actual,local,commonLedger,rootAccounting,linux,root,launchCheck));launchCheck.check();prepared.supervisor().verifyControllerNativeProof(endpoint);authority.verifyNativeGate(actual.operationId(),gate);authority.registerLinuxStartup(gate,endpoint);return endpoint;
        }catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){uncertain=true;throw failure;}
    }
    synchronized LinuxTerminal linuxTerminal(LeaseIdentity actual,Map<String,Object> exit,Map<String,Long> counters,Map<String,Long> files)throws R8ExecutionGuard.GuardFailure{
        own(actual);require(!uncertain&&!settlementAttempted&&linuxStartupAttempted&&!linuxTerminalAttempted&&supportsLinuxStartup(),"Actual protected Linux terminal source unavailable");linuxTerminalAttempted=true;
        try{LinuxTerminal result=Objects.requireNonNull(((LinuxBootstrap)bootstrap).terminal(prepared,actual,local,exit,counters,files));prepared.supervisor().verifyControllerNativeProof(result.actualLedger());return result;}catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){uncertain=true;throw failure;}
    }
    synchronized WindowsTerminal windowsTerminal(LeaseIdentity actual,Map<String,Object> outcome,Map<String,Long> counters,Map<String,Long> files)throws R8ExecutionGuard.GuardFailure{
        own(actual);require(!uncertain&&!settlementAttempted&&windowsStartupAttempted&&supportsWindowsStartup()&&binding.grant().host()==R8Product.Host.WINDOWS,"Actual protected Windows terminal source unavailable");
        try{WindowsTerminal result=Objects.requireNonNull(prepared.runtime().windowsTerminal(actual,Map.copyOf(outcome),Map.copyOf(counters),Map.copyOf(files)));prepared.supervisor().verifyControllerNativeProof(result.actualLedger());return result;}catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){uncertain=true;throw failure;}
    }
    synchronized void captureLinuxBeforeExit(LeaseIdentity actual,R8LinuxRuntimeTransactions.LiveExitReader reader)throws R8ExecutionGuard.GuardFailure{
        own(actual);require(!uncertain&&linuxStartupAttempted&&!linuxTerminalAttempted&&prepared.runtime() instanceof R8LinuxRuntimeTransactions,"Actual live Linux runtime receipt capture unavailable");
        try{((R8LinuxRuntimeTransactions)prepared.runtime()).captureBeforeExit(reader);}catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){uncertain=true;throw failure;}
    }
    synchronized int drainLinuxAtStop(LeaseIdentity actual,R8LinuxRuntimeTransactions.LiveExitReader reader)throws R8ExecutionGuard.GuardFailure{
        own(actual);require(!uncertain&&linuxStartupAttempted&&!linuxTerminalAttempted&&prepared.runtime() instanceof R8LinuxRuntimeTransactions,"Actual live Linux runtime receipt drain unavailable");
        try{return ((R8LinuxRuntimeTransactions)prepared.runtime()).drainAtStop(reader);}catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){uncertain=true;throw failure;}
    }
    private R8WindowsStartupCoordinator windowsCoordinator(){return bootstrap instanceof R8WindowsStartupCoordinator direct?direct:bootstrap instanceof WindowsBootstrap deferred?deferred.coordinator():null;}
    synchronized R8WindowsStartupCoordinator.Ready prepareWindowsTarget(LeaseIdentity actual,R8ProtectedActorAuthority authority,R8ExecutionGuard.Pending pending,R8SymbolJson.Checkpoint launchCheck)throws R8ExecutionGuard.GuardFailure{
        own(actual);require(!uncertain&&!settlementAttempted&&!windowsStartupAttempted&&supportsWindowsStartup()&&binding.grant().host()==R8Product.Host.WINDOWS&&prepared.supervisor().nativeActorAuthority()==authority,"Actual guarded Windows startup managed lease unavailable or attempted");
        R8WindowsStartupCoordinator installed=Objects.requireNonNull(windowsCoordinator());require(installed.state()==R8WindowsStartupCoordinator.State.RESERVATION_OBSERVED,"Actual Windows startup reservation not observed");
        launchCheck.check();var slice=authority.activeNativeAdmission(actual.operationId());var root=authority.actualNativeRoot(slice);var gate=authority.currentNativeGate(actual.operationId());
        Object hostAccess=authority.nativeGateAccess(actual.operationId());require(hostAccess instanceof R8WindowsGuard.NativeRootGate&&gate.root().equals(root)&&"SUSPENDED_NATIVE_IMAGE".equals(gate.phase()),"Actual Windows protected root gate unavailable");
        R8WindowsGuard.NativeRootGate windows=(R8WindowsGuard.NativeRootGate)hostAccess;require(windows.proof().equals(gate),"Actual Windows protected root gate differs");
        prepared.supervisor().verifyControllerNativeProof(gate.evidence());Map<String,Object> gateProof=prepared.supervisor().readNativeAdmissionContent(gate.evidence());Map<String,Object> guard=Json.object(gateProof.get("actual_guard_observation")),armed=pending.evidence();
        require(actual.runId().equals(gateProof.get("run_id"))&&actual.operationId().equals(gateProof.get("operation_id"))&&Objects.equals(guard.get("actual_domain_identity"),armed.get("domain_identity"))&&guard.get("actual_domain_identity") instanceof String
                &&Long.toString(root.birth().identity().pid()).equals(armed.get("worker_pid"))&&root.birth().identity().generation().equals(armed.get("worker_creation_ticks"))
                &&Boolean.TRUE.equals(armed.get("nested_job_membership"))&&Boolean.TRUE.equals(armed.get("suspended_before_resume"))&&Boolean.TRUE.equals(armed.get("broker_armed")),"Actual pending guard differs from the managed native root occurrence");
        windowsStartupAttempted=true;
        try{var ready=installed.initializeTarget(windows,root,launchCheck);launchCheck.check();require(installed.ready()==ready&&ready.material().scope().root().equals(root)&&ready.material().scope().gate()==windows,"Actual Windows startup publication differs from selected root");authority.verifyNativeGate(actual.operationId(),gate);return ready;}
        catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){uncertain=true;throw failure;}
    }
    synchronized Ref prepareDarwinTarget(LeaseIdentity actual,R8ProtectedActorAuthority authority,R8ExecutionGuard.Pending pending,R8SymbolJson.Checkpoint launchCheck)throws R8ExecutionGuard.GuardFailure{
        own(actual);require(!uncertain&&!settlementAttempted&&!darwinStartupAttempted&&supportsDarwinStartup()&&binding.grant().host()==R8Product.Host.MACOS&&prepared.supervisor().nativeActorAuthority()==authority&&prepared.mapping().localView() instanceof R8NativeMappedLedgerFactory.DarwinView,"Actual installed Darwin startup source or common ledger unavailable");
        launchCheck.check();var slice=authority.activeNativeAdmission(actual.operationId());var root=authority.actualNativeRoot(slice);var gate=authority.currentNativeGate(actual.operationId());Object access=authority.nativeGateAccess(actual.operationId());
        require(access instanceof R8MacGuard.NativeRootGate&&gate.root().equals(root)&&"SUSPENDED_DARWIN_IMAGE".equals(gate.phase()),"Actual Darwin post-exec root gate unavailable");var mac=(R8MacGuard.NativeRootGate)access;
        Map<String,Object> armed=pending.evidence();require(mac.proof().equals(gate)&&gate.evidence().wire().equals(armed.get("actualNativeRootGate"))&&Boolean.TRUE.equals(armed.get("actualNativeImageSuspended"))&&Boolean.FALSE.equals(armed.get("payloadReleased")),"Actual pending Darwin gate differs from native managed root");
        darwinStartupAttempted=true;
        try{
            prepared.supervisor().verifyControllerNativeProof(gate.evidence());
            Map<String,Object> gateProof=prepared.supervisor().readNativeAdmissionContent(gate.evidence()),
                    guardObservation=Json.object(gateProof.get("actual_guard_observation"));
            require(Objects.equals(guardObservation.get("actual_initial_dyld_state"),mac.observeDyld(root)),"Actual Darwin loader state changed since protected exec suspension");
            require(Objects.equals(guardObservation.get("actual_initial_root_mapping"),mac.observeImage(root)),"Actual Darwin root image and initial loader-owned coordinates changed since protected exec suspension");
            require(Boolean.TRUE.equals(guardObservation.get("pre_initializer_barrier_proved"))&&Objects.equals(guardObservation.get("actual_loader_entry_barrier"),mac.observePreInitializerBarrier(root)),"Actual Darwin pre-initializer loader entry proof changed or is missing before protected mapping");
            require(Objects.equals(guardObservation.get("actual_initial_linked_loader_anchors"),mac.observeInitialLinkedAnchors(root)),"Actual Darwin selected runtime loader anchor or TLVP binding changed since protected exec suspension");
            R8MacProtectedMapping mapping=((R8NativeMappedLedgerFactory.DarwinView)prepared.mapping().localView()).actual();
            var target=mapping.mapTarget(mac,root,launchCheck);
            var accounting=R8MacRootLedgerAccounting.consume(binding,prepared.heap(),prepared.supervisor(),prepared.ledger(),mapping,local,mac,root,launchCheck);
            DarwinBootstrap darwin=(DarwinBootstrap)bootstrap;R8MacRuntimeBackings physical=Objects.requireNonNull(darwin.runtimeBackings());physical.mapTargets(mac,root,launchCheck);
            Ref loaderStop=mac.advanceLoader(root,launchCheck);
            DarwinLoaderMaterial material=Objects.requireNonNull(darwin.initializeTarget(prepared,actual,local,target,accounting,mac,root,launchCheck));
            Ref actualAnchors=mac.publishWorkerAnchors(root,binding,actual,physical,material.sources(),material.memory(),material.runtime(),material.scratch(),material.stackGrant(),material.stackObservation(),material.inputMapping(),material.loaderIds(),launchCheck);
            Ref endpoint=Objects.requireNonNull(darwin.completeTarget(prepared,actual,local,target,accounting,mac,root,material,actualAnchors,launchCheck));
            launchCheck.check();prepared.supervisor().verifyControllerNativeProof(endpoint);Map<String,Object> publication=prepared.supervisor().readNativeAdmissionContent(endpoint);Ref anchors=mac.actualLoaderAnchorPublication();
            require(anchors!=null&&loaderStop.wire().equals(publication.get("actual_loader_stop_ref"))&&anchors.wire().equals(publication.get("actual_loader_anchor_publication_ref"))&&physical.custody().wire().equals(publication.get("actual_ledger_custody_ref"))&&physical.meterBinding().wire().equals(publication.get("actual_actor_meter_binding_ref"))&&physical.meterPrior().wire().equals(publication.get("actual_actor_meter_prior_ref")),"Actual Darwin startup endpoint omitted loader stop, physical TLV anchor publication, complete runtime mapping custody or actor meter");
            prepared.supervisor().verifyControllerNativeProof(anchors);authority.verifyNativeGate(actual.operationId(),gate);authority.registerDarwinStartup(gate,endpoint);return endpoint;
        }catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){uncertain=true;throw failure;}
    }
    synchronized R8NativeBootstrapHeap.RootAccountingResult observedRootAccounting(LeaseIdentity actual){
        own(actual);R8WindowsStartupCoordinator installed=windowsCoordinator();if(installed!=null)return installed.observedRootAccounting();
        if(supportsLinuxStartup()&&prepared!=null)return prepared.heap().observedLinuxRootAccounting(prepared.mapping().allocation());
        return supportsDarwinStartup()&&prepared!=null?prepared.heap().observedDarwinRootAccounting(prepared.mapping().allocation()):null;
    }

    @Override public synchronized Receipt reserve(LeaseIdentity actual,Binding requested,R8NativeBudgetBridge.Prior prior,List<R8EffectBroker.FileAllowance> files,long deadline){
        require(!attempted&&binding.equals(requested)&&prior.matches(actual)&&System.nanoTime()-deadline<0,"Actual protected local native reservation unavailable or attempted");attempted=true;lease=actual;
        try{prepared=Objects.requireNonNull(bootstrap.prepare(actual,binding,prior,files,deadline));require(prepared.heap().binding().equals(binding)&&prepared.heap().lease().equals(actual)&&prepared.mapping().binding().equals(binding),"Actual prepared native ledger custody differs");prepared.check().check();
            local=R8NativeLocalLedgerReservation.reserve(binding,actual,prepared.heap(),prepared.supervisor(),prepared.mapping(),prepared.ledger(),files,prepared.check());prepared.runtime().attach(actual,binding,local);verified.put(local.receipt().evidence(),local.receipt());return local.receipt();
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){uncertain=true;if(prepared!=null)try{prepared.mapping().holdReservationUnknown();}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){failure.addSuppressed(hold);}AicException unresolved=new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual protected local native reservation or runtime binding unresolved");unresolved.addSuppressed(failure);throw unresolved;}
    }
    @Override public synchronized Receipt observation(LeaseIdentity actual,Ref receipt,String observationId){
        own(actual);require(!uncertain&&!settlementAttempted&&observedReceipts.add(receipt),"Actual native observation already attempted or custody unavailable");
        try{Receipt observed=prepared.runtime().observation(actual,receipt,observationId);require(receipt.equals(observed.evidence())&&observationId.equals(observed.observationId())&&observed.transition()==Transition.OBSERVE,"Actual native runtime observation identity differs");return register(observed);}catch(RuntimeException failure){uncertain=true;throw failure;}
    }
    @Override public synchronized Receipt settleKnownUnused(LeaseIdentity actual,String nativeReservation,String settlementId,Ref prior){
        own(actual);require(!uncertain&&!settlementAttempted&&verified.containsKey(prior),"Actual native settlement unavailable or already attempted");settlementAttempted=true;
        try{
            if(prior.equals(local.receipt().evidence())&&nativeReservation.equals(local.receipt().nativeReservation())&&prepared.heap().canSettleLocal(prepared.heap().reservationFor(prepared.mapping().allocation()))){localSettlement=R8NativeLocalLedgerReservation.settleUnused(binding,actual,prepared.heap(),prepared.supervisor(),prepared.mapping(),prepared.ledger(),local,settlementId,prepared.check());Receipt settled=localSettlement.receipt();verified.put(settled.evidence(),settled);return settled;}
            Receipt settled=prepared.runtime().settleKnownUnused(actual,nativeReservation,settlementId,prior);require(settled.transition()==Transition.SETTLE&&prior.equals(settled.priorReceipt())&&settlementId.equals(settled.observationId())&&nativeReservation.equals(settled.nativeReservation()),"Actual native runtime settlement identity differs");return register(settled);
        }catch(R8ExecutionGuard.GuardFailure failure){uncertain=true;AicException unresolved=new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual local native unused settlement unresolved");unresolved.addSuppressed(failure);throw unresolved;}catch(RuntimeException failure){uncertain=true;throw failure;}
    }
    @Override public synchronized Receipt holdUnknown(LeaseIdentity actual,String nativeReservation,String observationId,Ref prior){
        own(actual);require(verified.containsKey(prior)&&!unknownAttempted,"Actual native unknown custody already retained or prior differs");uncertain=true;unknownAttempted=true;
        Receipt result=prepared.runtime().holdUnknown(actual,nativeReservation,observationId,prior);require(result.transition()==Transition.UNKNOWN&&observationId.equals(result.observationId())&&prior.equals(result.priorReceipt()),"Actual native runtime unknown custody identity differs");return register(result);
    }
    private Receipt register(Receipt actual){prepared.supervisor().verifyControllerNativeProof(actual.evidence());prepared.runtime().verifyPhysicalTransaction(lease,binding,actual);
        R8NativeBootstrapHeap.RootAccountingResult accounting=observedRootAccounting(lease);if(accounting!=null)accounting.leaseConsumed().forEach((key,amount)->{Amount counter=actual.counters().get(key);require(counter!=null&&counter.spent()>=amount,"Actual terminal native receipt omitted known root process or child consumption");});
        require(verified.putIfAbsent(actual.evidence(),actual)==null,"Repeated actual native managed receipt occurrence");return actual;}
    @Override public synchronized void verifyReceipt(LeaseIdentity actual,Binding requested,Receipt receipt){
        own(actual);require(binding.equals(requested)&&receipt.equals(verified.get(receipt.evidence())),"Actual protected native receipt not from this backend occurrence");if(receipt.transition()==Transition.RESERVE)local.verify(actual,binding,receipt,prepared.supervisor());else if(localSettlement!=null&&localSettlement.receipt().equals(receipt))localSettlement.verify(actual,binding,receipt,prepared.supervisor());else prepared.runtime().verifyPhysicalTransaction(actual,binding,receipt);
    }
    @Override public synchronized NativeCapture capture(LeaseIdentity actual,Ref snapshot){
        own(actual);if(snapshot.equals(local.before().snapshotRef()))return local.before();if(snapshot.equals(local.after().snapshotRef()))return local.after();if(localSettlement!=null){if(snapshot.equals(localSettlement.before().snapshotRef()))return localSettlement.before();if(snapshot.equals(localSettlement.after().snapshotRef()))return localSettlement.after();}
        R8NativeBootstrapHeap.RootAccountingResult accounting=observedRootAccounting(actual);if(accounting!=null){if(snapshot.equals(accounting.before().snapshotRef()))return accounting.before();if(snapshot.equals(accounting.after().snapshotRef()))return accounting.after();}
        require(verified.values().stream().anyMatch(r->snapshot.equals(r.beforeSnapshot())||snapshot.equals(r.afterSnapshot())),"Actual native capture not bound to a registered protected receipt");NativeCapture captured=Objects.requireNonNull(prepared.runtime().capture(actual,snapshot));require(snapshot.equals(captured.snapshotRef()),"Actual native runtime capture identity differs");return captured;
    }
    @Override public synchronized void acceptVerifiedSettlement(LeaseIdentity actual,Binding requested,Receipt settlement){
        own(actual);require(binding.equals(requested)&&settlementAttempted&&settlement.transition()==Transition.SETTLE&&settlement.equals(verified.get(settlement.evidence())),"Actual verified native settlement occurrence unavailable");prepared.heap().acceptVerifiedManagedSettlement(settlement.evidence());
        try{
            R8NativeSidecars.Gate finalGate=null;long nextIdentity=0;
            if(bootstrap instanceof LinuxBootstrap||bootstrap instanceof WindowsBootstrap||bootstrap instanceof DarwinBootstrap){var captured=capture(actual,settlement.afterSnapshot());captured.verifyCaptured(actual,binding.actualControllerAdmission());var source=prepared.supervisor().readNativeAdmissionContent(settlement.afterSnapshot());var address=new java.math.BigInteger(Json.text(source.get("ledger_address")));var charge=new java.math.BigInteger(Json.text(source.get("ledger_charge")));byte[] bytes=captured.read(address,R8ManagedMeter.LEDGER_HEADER_BYTES,charge);Ref retained=Ref.read(source.get("ledger_bytes_ref"));require(Arrays.equals(bytes,prepared.supervisor().readNativeAdmissionBytes(retained)),"Actual accepted terminal native step gate readback differs");var record=R8NativeSidecars.decode("LedgerDirectoryPrefix",bytes,0);finalGate=R8NativeSidecars.verifyLedger(record,address,R8ManagedMeter.Limits.fromCaps(binding.grant().profile()::cap),captured);nextIdentity=record.word("next_identity").longValueExact();}
            prepared.runtime().acceptVerifiedSettlement(actual,settlement);
            if(bootstrap instanceof LinuxBootstrap linux)linux.settlementAccepted(actual,settlement,finalGate,nextIdentity);
            else if(bootstrap instanceof WindowsBootstrap windows)windows.settlementAccepted(actual,settlement,finalGate,nextIdentity);
            else if(bootstrap instanceof DarwinBootstrap darwin)darwin.settlementAccepted(actual,settlement,finalGate,nextIdentity);
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){uncertain=true;AicException error=new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual native local backing retirement unresolved");error.addSuppressed(failure);throw error;}
    }
    private void own(LeaseIdentity actual){require(lease!=null&&lease.equals(actual)&&prepared!=null&&local!=null,"Actual native managed ledger lease unavailable");}
    private static void require(boolean ok,String message){if(!ok)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
