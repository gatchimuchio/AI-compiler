package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Claim;
import aic.R8NativeLedgerBootstrap.Publication;
import aic.R8NativeBootstrapHeap.Physical;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ProtectedNativeManagedPlan.LeaseIdentity;
import java.math.BigInteger;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/** Installed controller-side bridge from actual local OS mappings to common D20 bootstrap heap custody. */
final class R8NativeMappingAuthorities {
    private R8NativeMappingAuthorities(){}

    /** The RV64 file slot additionally needs actual pre-consumption D20 file/write/IO accounting. */
    interface FileAccounting {
        record Slot(Ref evidence,String operationId,String actionId,String leaseId,String slotId,Path file,long maximumWrites,long maximumIo){
            public Slot{Objects.requireNonNull(evidence);Objects.requireNonNull(file);for(String id:List.of(operationId,actionId,leaseId,slotId))text(id);require(maximumWrites>0&&maximumIo>0,"Actual RV64 file allowance unavailable");}
        }
        Slot reserve(Binding b,LeaseIdentity l,R8RiscvProtectedMapping.Request r,long bytes,Ref heapReservation)throws R8ExecutionGuard.GuardFailure;
        void verifyReservation(Binding b,LeaseIdentity l,R8RiscvProtectedMapping.Request r,Slot slot,long bytes)throws R8ExecutionGuard.GuardFailure;
        FileChannel create(Binding b,LeaseIdentity l,Slot slot,SecureDirectoryStream<Path> directory)throws IOException,R8ExecutionGuard.GuardFailure;
        int write(Binding b,LeaseIdentity l,Slot slot,FileChannel channel,ByteBuffer buffer,long offset)throws IOException,R8ExecutionGuard.GuardFailure;
        String readback(Binding b,LeaseIdentity l,Slot slot,FileChannel channel,boolean requireZero,R8SymbolJson.Checkpoint check)throws IOException,R8ExecutionGuard.GuardFailure;
        R8RiscvProtectedMapping.MeteredWrite initial(Binding b,LeaseIdentity l,Slot slot,R8RiscvProtectedMapping.Observation a)throws R8ExecutionGuard.GuardFailure;
        void verifyInitial(Binding b,LeaseIdentity l,Slot slot,R8RiscvProtectedMapping.Observation a,R8RiscvProtectedMapping.MeteredWrite initial)throws R8ExecutionGuard.GuardFailure;
        R8RiscvProtectedMapping.MeteredWrite terminal(Binding b,LeaseIdentity l,Slot slot,R8RiscvProtectedMapping.Observation a,Ref retirement,String sha256)throws R8ExecutionGuard.GuardFailure;
        void verifyTerminal(Binding b,LeaseIdentity l,Slot slot,R8RiscvProtectedMapping.Observation a,R8RiscvProtectedMapping.MeteredWrite prior,R8RiscvProtectedMapping.MeteredWrite actual,Ref retirement)throws R8ExecutionGuard.GuardFailure;
        void cancelUnstarted(Binding b,LeaseIdentity l,Slot slot)throws R8ExecutionGuard.GuardFailure;
        void holdUnknown(Binding b,LeaseIdentity l,Slot slot,R8RiscvProtectedMapping.Custody actual)throws R8ExecutionGuard.GuardFailure;
        void release(Binding b,LeaseIdentity l,Slot slot,R8RiscvProtectedMapping.MeteredWrite initial,R8RiscvProtectedMapping.MeteredWrite terminal,Ref retirement,R8RiscvProtectedMapping.Custody released)throws R8ExecutionGuard.GuardFailure;
    }
    static R8LinuxProtectedMapping.Authority linux(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8HostProviders.Bound host){require(host.grant.host()==R8Product.Host.LINUX,"Actual Linux host required");return new Linux(new Core(heap,supervisor,host));}
    static R8WindowsProtectedMapping.Authority windows(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8HostProviders.Bound host){require(host.grant.host()==R8Product.Host.WINDOWS,"Actual Windows host required");return new Windows(new Core(heap,supervisor,host));}
    static R8MacProtectedMapping.Authority mac(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8HostProviders.Bound host){require(host.grant.host()==R8Product.Host.MACOS,"Actual Darwin host required");return new Mac(new Core(heap,supervisor,host));}
    static R8RiscvProtectedMapping.Authority riscv(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8HostProviders.Bound host,FileAccounting file){require(host.grant.host()==R8Product.Host.LINUX&&host.prepared.install.facts().nativeArchitecture()==R8HostProviders.Architecture.RISCV64,"Actual RV64 host required");return new Riscv(new Core(heap,supervisor,host),Objects.requireNonNull(file));}

    /** Consume prior actual controller-only root and approved pin proofs. Neither mode bits nor a digest alone grant this authority. */
    static Ref retainHostAdmission(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8HostProviders.Bound host,Path root,Ref actualExclusiveRoot,Ref actualApprovedPins){
        Core c=new Core(heap,supervisor,host);Map<String,Object> rp=c.rootProof(actualExclusiveRoot,root),pp=c.pinProof(actualApprovedPins);
        Map<String,Object> payload=c.scope("ACTUAL_NATIVE_BOOTSTRAP_HOST_ADMISSION");payload.putAll(Json.obj("root_path",root.toString(),"root_identity",rp.get("root_identity"),"supervisor_birth_ref",rp.get("supervisor_birth_ref"),"actual_supervisor_os_generation",rp.get("actual_supervisor_os_generation"),"controller_pid",Long.toString(ProcessHandle.current().pid()),"controller_java_generation",javaGeneration(),"actual_host_facts",hostFacts(host),"exclusive_root_ref",actualExclusiveRoot.wire(),"approved_pin_bindings_ref",actualApprovedPins.wire(),"approved_pins",pp.get("approved_pins"),"sdk_abi_ref",pp.get("sdk_abi_ref"),"module_proofs",pp.get("module_proofs")));
        return supervisor.retainMetadata("native-bootstrap-host-admission",payload);
    }
    private record Verified(Object request,Ref observation,Map<String,Object> host){}
    private static final class Entry {
        final Verified verified;final R8NativeBootstrapHeap.Reservation reservation;Physical physical;Allocation allocation;FileAccounting.Slot file;Ref macNameProof;String macName;boolean unknown,fileSettled;
        final Map<R8NativeBootstrapHeap.LocalTransactionKind,Ref> localLedgerTransactions=new EnumMap<>(R8NativeBootstrapHeap.LocalTransactionKind.class);
        Publication windowsLocal;R8ProtectedActorAuthority.NativeGate windowsGate;Ref windowsAdmission,windowsObserved,windowsRetirement;
        Ref windowsFresh,windowsRole,windowsGatedPublication,windowsInitializedTarget,windowsLedgerCompletion,windowsRootTransaction,windowsRootTarget;String windowsFreshHash,windowsGatedHash,windowsLedgerHash;
        R8WindowsProtectedMapping.TargetObservation windowsTarget;
        Publication macLocal;R8ProtectedActorAuthority.NativeGate macGate;Ref macAdmission,macObserved,macRole,macLedgerCompletion,macInitialized,macRetirement;String macFreshHash;
        Entry(Verified verified,R8NativeBootstrapHeap.Reservation reservation){this.verified=verified;this.reservation=reservation;}
    }
    private static final class Core {
        final R8NativeBootstrapHeap heap;final R8GuardSupervisor supervisor;final R8HostProviders.Bound host;final Binding binding;final LeaseIdentity lease;
        final Map<Object,Verified> verified=new IdentityHashMap<>();final Map<Ref,Entry> entries=new HashMap<>();
        Core(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8HostProviders.Bound host){this.heap=Objects.requireNonNull(heap);this.supervisor=Objects.requireNonNull(supervisor);this.host=Objects.requireNonNull(host);binding=heap.binding();lease=heap.lease();require(host.grant==binding.grant(),"Actual native mapping host grant differs from protected heap");requireScope();}
        void requireScope(){var actual=supervisor.nativeAdmissionScope();require(actual.identity().equals(binding.plan().identity())&&actual.authorization().equals(lease.authorization())&&actual.workerBinding().equals(lease.binding())&&actual.resourceProfile().equals(lease.resourceProfile()),"Actual live mapping scope differs");supervisor.verifyControllerNativeProof(binding.actualControllerAdmission());}
        Map<String,Object> scope(String kind){return Json.obj("kind",kind,"identity",binding.plan().identity(),"lease_id",lease.leaseId(),"lease",lease.wire(),"controller_admission_ref",binding.actualControllerAdmission().wire(),"provider",host.providerId(),"host_id",host.grant.host().id,"target_id",host.grant.target().id,"installation_sha256",host.prepared.installationDigest());}
        Map<String,Object> proof(Ref ref,String kind){supervisor.verifyControllerNativeProof(ref);Map<String,Object> actual=supervisor.readNativeAdmissionMetadata(ref,null,null);scope(kind).forEach((key,value)->require(Objects.equals(actual.get(key),value),"Actual protected mapping proof scope differs: "+key));return actual;}
        R8ActorLedger.ActorRecord controller(){var snapshot=supervisor.nativeActorAuthority().ledger().snapshot();require(snapshot.runId().equals(lease.runId())&&!snapshot.unresolved()&&!snapshot.knownLimitViolation()&&!snapshot.admissionsClosed()&&!snapshot.nativeDelegated()&&snapshot.actors().stream().noneMatch(a->a.actor().admission().intent().domain()==R8ActorLedger.Domain.NATIVE&&a.state()!=R8ActorLedger.State.RETIRED),"Actual controller-only bootstrap no longer holds");long pid=ProcessHandle.current().pid();var actor=snapshot.actors().stream().filter(a->a.state()==R8ActorLedger.State.LIVE&&a.actor().admission().intent().role()==R8ActorLedger.Role.SUPERVISOR&&a.actor().birth().identity().pid()==pid).map(R8ActorLedger.ActorView::actor).findFirst().orElseThrow(()->invalid("Actual live mapping supervisor unavailable"));supervisor.verifyNativeAdmissionReference(actor.birth().observation());return actor;}
        Map<String,Object> rootProof(Ref ref,Path root){requireScope();binding.grant().requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,root,true);var actor=controller();Map<String,Object> p=proof(ref,"ACTUAL_NATIVE_BOOTSTRAP_PRIVATE_ROOT");require(root.toString().equals(p.get("root_path"))&&R8FileIdentity.identity(root).equals(p.get("root_identity"))&&actor.birth().observation().wire().equals(p.get("supervisor_birth_ref"))&&actor.birth().identity().generation().equals(p.get("actual_supervisor_os_generation"))&&Long.toString(actor.birth().identity().pid()).equals(p.get("controller_pid"))&&javaGeneration().equals(p.get("controller_java_generation"))&&Boolean.TRUE.equals(p.get("controller_only_access_verified"))&&Boolean.TRUE.equals(p.get("native_payload_unstarted")),"Actual protected exclusive root differs");supervisor.verifyControllerNativeProof(Ref.read(p.get("actual_os_control_ref")));return p;}
        Map<String,Object> pinProof(Ref ref){Map<String,Object> p=proof(ref,"ACTUAL_NATIVE_BOOTSTRAP_PIN_BINDINGS");require(Boolean.TRUE.equals(p.get("actual_pin_approval_verified"))&&Boolean.TRUE.equals(p.get("actual_pin_identity_verified")),"Actual approved mapping pin population unavailable");supervisor.verifyControllerNativeProof(Ref.read(p.get("actual_pin_approval_ref")));Json.object(p.get("approved_pins"));Json.object(p.get("module_proofs"));if(p.get("sdk_abi_ref")!=null)supervisor.verifyControllerNativeProof(Ref.read(p.get("sdk_abi_ref")));return p;}
        Map<String,Object> admission(Binding requested,Ref evidence,Path root){require(requested==binding,"Actual mapping request belongs to a different protected ledger binding");Map<String,Object> p=proof(evidence,"ACTUAL_NATIVE_BOOTSTRAP_HOST_ADMISSION"),rp=rootProof(Ref.read(p.get("exclusive_root_ref")),root),pp=pinProof(Ref.read(p.get("approved_pin_bindings_ref")));require(root.toString().equals(p.get("root_path"))&&rp.get("root_identity").equals(p.get("root_identity"))&&rp.get("supervisor_birth_ref").equals(p.get("supervisor_birth_ref"))&&rp.get("actual_supervisor_os_generation").equals(p.get("actual_supervisor_os_generation"))&&Long.toString(ProcessHandle.current().pid()).equals(p.get("controller_pid"))&&javaGeneration().equals(p.get("controller_java_generation"))&&hostFacts(host).equals(p.get("actual_host_facts"))&&Objects.equals(pp.get("approved_pins"),p.get("approved_pins"))&&Objects.equals(pp.get("sdk_abi_ref"),p.get("sdk_abi_ref"))&&Objects.equals(pp.get("module_proofs"),p.get("module_proofs")),"Actual bootstrap host admission differs");return p;}
        void pins(Map<String,Object> proof,Map<String,R8HostProviders.PinnedFile> actual){Map<String,Object> approved=Json.object(proof.get("approved_pins"));actual.forEach((name,pin)->require(pinWire(pin).equals(approved.get(name)),"Actual mapping pin outside approved host population: "+name));}
        synchronized void admit(Object request,Binding requested,Ref evidence,Path root,long pid,String generation,String rootIdentity,Map<String,Object> actualHost,Map<String,R8HostProviders.PinnedFile> actualPins){Map<String,Object> approved=admission(requested,evidence,root);pins(approved,actualPins);require(pid==ProcessHandle.current().pid()&&javaGeneration().equals(generation)&&R8FileIdentity.identity(root).equals(rootIdentity)&&!verified.containsKey(request),"Actual mapping host identity differs or request already attempted");Map<String,Object> raw=scope("ACTUAL_NATIVE_BOOTSTRAP_HOST_OBSERVATION");raw.putAll(Json.obj("host_admission_ref",evidence.wire(),"actual_host",actualHost,"approved_root",root.toString(),"actual_root_identity",rootIdentity));Ref observation=supervisor.retainMetadata("native-bootstrap-actual-host-observation",raw);verified.put(request,new Verified(request,observation,Map.copyOf(actualHost)));}
        synchronized Entry reserve(Object request,Map<String,Object> actualHost,long rounded,long max){Verified v=verified.get(request);require(v!=null&&v.host().equals(actualHost)&&entries.values().stream().noneMatch(e->e.verified.request()==request),"Actual mapping reservation scope differs or already attempted");var r=heap.reserve(host.providerId(),v.observation(),rounded,max,actualHost);Entry e=new Entry(v,r);entries.put(r.receipt(),e);return e;}
        synchronized Entry entry(Object request,Ref receipt){Entry e=entries.get(receipt);require(e!=null&&e.verified.request()==request,"Foreign actual mapping reservation");return e;}
        synchronized Entry reservation(Object request,Ref receipt,long charge,long allocation,long generation,long max,long bytes){Entry e=entry(request,receipt);var r=e.reservation;require(r.chargeId()==charge&&r.allocationId()==allocation&&r.generation()==generation&&r.maximumCharge()==max,"Actual protected backing reservation differs");heap.verifyReservation(r,host.providerId(),bytes);return e;}
        private Physical physical(Entry e,Map<String,Object> actualHost,String identity,BigInteger address,long bytes,Map<String,Object> observation){require(e.verified.host().equals(actualHost),"Actual physical map host occurrence differs");return new Physical(identity,address,bytes,observation);}
        synchronized Allocation commit(Object request,Ref receipt,Map<String,Object> actualHost,String identity,BigInteger address,long bytes,Map<String,Object> observation){Entry e=entry(request,receipt);require(e.physical==null&&e.allocation==null,"Actual mapped backing commit already attempted");e.physical=physical(e,actualHost,identity,address,bytes,observation);e.allocation=heap.commit(e.reservation,e.physical);return e.allocation;}
        synchronized Entry observed(Object request,Ref receipt,Map<String,Object> actualHost,String identity,BigInteger address,long bytes,Map<String,Object> observation){Entry e=entry(request,receipt);require(e.allocation!=null&&e.physical!=null&&samePhysical(e.physical,physical(e,actualHost,identity,address,bytes,observation)),"Actual native backing observation changed");return e;}
        void verifiedCommit(Entry e,Ref receipt,long charge){require(receipt.equals(e.allocation.receipt())&&charge==e.allocation.chargedBytes(),"Actual allocation commit receipt differs");heap.verifyCommit(e.reservation,e.physical,e.allocation);}
        void start(Entry e,Claim claim){heap.verifyExclusiveStart(e.reservation,e.physical,claim);}
        void publish(Entry e,Claim claim,Publication publication){heap.verifyLocalPublication(e.reservation,e.physical,claim,publication);}
        synchronized void verifyLedgerTransaction(Entry e,R8NativeBootstrapHeap.LocalLedgerTransaction transaction){
            Ref prior=e.localLedgerTransactions.get(transaction.kind());
            require(prior==null?!e.localLedgerTransactions.containsValue(transaction.evidence()):prior.equals(transaction.evidence()),"Actual local ledger transaction occurrence differs");
            heap.verifyLocalLedgerTransaction(e.reservation,e.physical,transaction);e.localLedgerTransactions.put(transaction.kind(),transaction.evidence());
        }
        void retirement(Entry e,Ref proof){heap.verifyRetirement(e.reservation,e.physical,proof);}
        void release(Entry e,Ref proof,Ref receipt,long charge,Map<String,Object> local){verifiedCommit(e,receipt,charge);heap.release(e.reservation,e.physical,e.allocation,proof,local);}
        void cancel(Entry e){heap.cancelUnstarted(e.reservation);}
        synchronized void hold(Entry e,Map<String,Object> custody){
            if(e.unknown)return;e.unknown=true;
            Map<String,Object> evidence=new LinkedHashMap<>(custody);
            Ref reserve=e.localLedgerTransactions.get(R8NativeBootstrapHeap.LocalTransactionKind.RESERVE);
            Ref settle=e.localLedgerTransactions.get(R8NativeBootstrapHeap.LocalTransactionKind.SETTLE);
            if(reserve!=null)evidence.put("actual_local_ledger_reservation_transaction_ref",reserve.wire());
            if(settle!=null)evidence.put("actual_local_ledger_settlement_transaction_ref",settle.wire());
            if(e.windowsRootTransaction!=null)evidence.put("actual_root_accounting_transaction_ref",e.windowsRootTransaction.wire());
            if(e.windowsRootTarget!=null)evidence.put("actual_root_accounted_target_view_ref",e.windowsRootTarget.wire());
            if(e.macAdmission!=null)evidence.put("actual_darwin_target_mapping_admission_ref",e.macAdmission.wire());
            if(e.macObserved!=null)evidence.put("actual_darwin_target_mapping_observation_ref",e.macObserved.wire());
            heap.holdUnknown(e.reservation,evidence);
        }
    }
    private static final class Linux implements R8LinuxProtectedMapping.Authority {
        private final Core c;Linux(Core c){this.c=c;}
        @Override public void verifyHost(R8LinuxProtectedMapping.Request r,R8LinuxProtectedMapping.HostObservation h){c.admit(r,r.binding(),r.actualHostAdmission(),r.approvedRoot(),h.pid(),h.generation(),h.rootIdentity(),linux(h),Map.of("libc",r.libc()));}
        @Override public R8LinuxProtectedMapping.Reservation reserve(R8LinuxProtectedMapping.Request r,R8LinuxProtectedMapping.HostObservation h,long bytes){var a=c.reserve(r,linux(h),bytes,r.maximumCharge()).reservation;return new R8LinuxProtectedMapping.Reservation(a.receipt(),a.chargeId(),a.allocationId(),a.generation(),a.maximumCharge());}
        @Override public void verifyReservation(R8LinuxProtectedMapping.Request r,R8LinuxProtectedMapping.Reservation p,R8LinuxProtectedMapping.HostObservation h,long bytes){c.reservation(r,p.receipt(),p.chargeId(),p.allocationId(),p.generation(),p.maximumCharge(),bytes);}
        @Override public R8LinuxProtectedMapping.Committed commit(R8LinuxProtectedMapping.Request r,R8LinuxProtectedMapping.Reservation p,R8LinuxProtectedMapping.Observation a){var allocation=c.commit(r,p.receipt(),linux(a.host()),a.sharedBackingIdentity(),a.address(),a.mappedBytes(),linux(a));return new R8LinuxProtectedMapping.Committed(allocation.receipt(),allocation.chargedBytes());}
        private Entry e(R8LinuxProtectedMapping.Request r,R8LinuxProtectedMapping.Reservation p,R8LinuxProtectedMapping.Observation a){return c.observed(r,p.receipt(),linux(a.host()),a.sharedBackingIdentity(),a.address(),a.mappedBytes(),linux(a));}
        @Override public void verifyCommit(R8LinuxProtectedMapping.Request r,R8LinuxProtectedMapping.Reservation p,R8LinuxProtectedMapping.Observation a,R8LinuxProtectedMapping.Committed k){c.verifiedCommit(e(r,p,a),k.receipt(),k.chargedBytes());}
        @Override public void verifyExclusiveStart(R8LinuxProtectedMapping.Request r,R8LinuxProtectedMapping.Reservation p,R8LinuxProtectedMapping.Observation a,Claim claim){c.start(e(r,p,a),claim);}
        @Override public void verifyLocalPublication(R8LinuxProtectedMapping.Request r,R8LinuxProtectedMapping.Reservation p,R8LinuxProtectedMapping.Observation a,Claim claim,Publication publication){c.publish(e(r,p,a),claim,publication);}
        @Override public void verifyLocalLedgerTransaction(R8LinuxProtectedMapping.Request r,R8LinuxProtectedMapping.Reservation p,R8LinuxProtectedMapping.Observation a,R8NativeBootstrapHeap.LocalLedgerTransaction tx){c.verifyLedgerTransaction(e(r,p,a),tx);}
        @Override public void verifyRetirement(R8LinuxProtectedMapping.Request r,R8LinuxProtectedMapping.Reservation p,R8LinuxProtectedMapping.Observation a,Ref retirement){c.retirement(e(r,p,a),retirement);}
        @Override public void release(R8LinuxProtectedMapping.Request r,R8LinuxProtectedMapping.Reservation p,R8LinuxProtectedMapping.Observation a,R8LinuxProtectedMapping.Committed k,Ref retirement,R8LinuxProtectedMapping.Custody u){require(u.localViewReleased()&&u.localHandleClosed()&&u.viewObserved()&&u.descriptor()==a.descriptor()&&a.address().equals(u.address())&&u.mappedBytes()==a.mappedBytes(),"Actual Linux local mapping release incomplete");Map<String,Object> local=linux(u);local.put("all_local_views_and_handles_released",true);c.release(e(r,p,a),retirement,k.receipt(),k.chargedBytes(),local);}
        @Override public void cancelUnstarted(R8LinuxProtectedMapping.Request r,R8LinuxProtectedMapping.Reservation p){c.cancel(c.entry(r,p.receipt()));}
        @Override public void holdUnknown(R8LinuxProtectedMapping.Request r,R8LinuxProtectedMapping.Reservation p,R8LinuxProtectedMapping.Custody u){c.hold(c.entry(r,p.receipt()),linux(u));}
    }
    private static final class Windows implements R8WindowsProtectedMapping.Authority {
        private final Core c;Windows(Core c){this.c=c;}
        @Override public void verifyHost(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.HostObservation h){require(r.hostFacts().equals(c.host.prepared.install.facts()),"Actual approved Windows control facts differ");c.admit(r,r.binding(),r.actualHostAdmission(),r.approvedRoot(),h.pid(),h.generation(),h.rootIdentity(),windows(h),r.systemModules());}
        @Override public R8WindowsProtectedMapping.Reservation reserve(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.HostObservation h,long bytes){var a=c.reserve(r,windows(h),bytes,r.maximumCharge()).reservation;return new R8WindowsProtectedMapping.Reservation(a.receipt(),a.chargeId(),a.allocationId(),a.generation(),a.maximumCharge());}
        @Override public void verifyReservation(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.HostObservation h,long bytes){c.reservation(r,p.receipt(),p.chargeId(),p.allocationId(),p.generation(),p.maximumCharge(),bytes);}
        @Override public R8WindowsProtectedMapping.Committed commit(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a){var allocation=c.commit(r,p.receipt(),windows(a.host()),a.sharedBackingIdentity(),a.address(),a.mappedBytes(),windows(a));return new R8WindowsProtectedMapping.Committed(allocation.receipt(),allocation.chargedBytes());}
        private Entry e(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a){return c.observed(r,p.receipt(),windows(a.host()),a.sharedBackingIdentity(),a.address(),a.mappedBytes(),windows(a));}
        @Override public void verifyCommit(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a,R8WindowsProtectedMapping.Committed k){c.verifiedCommit(e(r,p,a),k.receipt(),k.chargedBytes());}
        @Override public void verifyExclusiveStart(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a,Claim claim){c.start(e(r,p,a),claim);}
        @Override public synchronized void verifyLocalPublication(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a,Claim claim,Publication publication){Entry e=e(r,p,a);require(e.windowsLocal==null,"Actual Windows mapping publication already retained");c.publish(e,claim,publication);e.windowsLocal=publication;}
        @Override public void verifyLocalLedgerTransaction(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a,R8NativeBootstrapHeap.LocalLedgerTransaction tx){c.verifyLedgerTransaction(e(r,p,a),tx);}
        @Override public synchronized void verifyRootLedgerAccounting(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a,R8NativeBootstrapHeap.RootLedgerTransaction tx){
            Entry e=e(r,p,a);
            require(e.windowsGate!=null&&e.windowsGate.equals(tx.gate())&&e.windowsFresh==null&&e.windowsLedgerCompletion!=null&&e.windowsLedgerCompletion.equals(tx.reserveCompletion())
                    &&e.windowsObserved!=null&&e.windowsObserved.equals(tx.originalTargetView())&&e.windowsLedgerHash.equals(tx.expectedBeforeSha256())
                    &&(e.windowsRootTransaction==null||e.windowsRootTransaction.equals(tx.evidence())),"Actual Windows root accounting mapping lineage differs");
            c.heap.verifyWindowsRootAccounting(e.reservation,e.physical,tx);e.windowsRootTransaction=tx.evidence();
        }
        @Override public synchronized Ref observeRootLedgerAccountingTarget(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a,R8NativeBootstrapHeap.RootLedgerTransaction tx,R8WindowsProtectedMapping.TargetObservation target,String beforeFullSha256){
            Entry e=e(r,p,a);verifyRootLedgerAccounting(r,p,a,tx);targetGeometry(a,target);
            require(e.windowsRootTarget==null&&e.windowsGate.root().birth().identity().equals(target.root())&&e.windowsGate.evidence().equals(target.gateProof())&&tx.expectedBeforeSha256().equals(beforeFullSha256),"Actual Windows root accounting target view differs");
            Map<String,Object> proof=targetScope("ACTUAL_NATIVE_BOOTSTRAP_ROOT_ACCOUNTING_TARGET_VIEW",e);
            proof.putAll(targetFacts(target));proof.putAll(Json.obj("observed_content","ROOT_ACCOUNTED","initial_target_view_ref",e.windowsObserved.wire(),"actual_root_accounting_transaction_ref",tx.evidence().wire(),
                    "before_full_backing_sha256",beforeFullSha256,"actual_primary_thread_id",Long.toUnsignedString(tx.primaryThread().threadId()),"actual_primary_thread_creation_ticks",Long.toUnsignedString(tx.primaryThread().creationTicks())));
            e.windowsRootTarget=c.supervisor.retainMetadata("native-bootstrap-windows-root-accounted-target-view",proof);
            c.heap.observeWindowsRootAccountingTarget(e.reservation,e.physical,tx,e.windowsRootTarget);
            return e.windowsRootTarget;
        }
        @Override public synchronized Ref beginTargetDelegation(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a,Publication local,R8WindowsGuard.NativeRootGate guard,R8ActorLedger.ActorRecord root,Ref gateProof){
            Entry e=e(r,p,a);c.requireScope();require(guard!=null&&e.windowsLocal!=null&&e.windowsLocal.equals(local)&&e.windowsAdmission==null&&e.windowsGate==null,"Actual Windows local publication or one-shot target delegation differs");
            R8ProtectedActorAuthority.NativeGate gate=currentGate(guard,root,gateProof);
            c.supervisor.verifyControllerNativeProof(local.observed());
            e.windowsRole=c.heap.bootstrapRoleAssignment(e.reservation);
            c.heap.verifyBootstrapRole(e.reservation,e.windowsRole);
            Map<String,Object> role=c.supervisor.readNativeAdmissionContent(e.windowsRole);
            if("COMMON_LEDGER".equals(role.get("role"))){
                Ref reserve=e.localLedgerTransactions.get(R8NativeBootstrapHeap.LocalTransactionKind.RESERVE);
                require(!e.localLedgerTransactions.containsKey(R8NativeBootstrapHeap.LocalTransactionKind.SETTLE),"Actual common ledger local unused settlement has already been attempted");
                Ref completion=c.heap.localLedgerTransactionCompletion(e.reservation);
                Map<String,Object> observed=c.supervisor.readNativeAdmissionContent(completion);
                require("ACTUAL_NATIVE_LEDGER_PREPAYLOAD_RESERVATION_COMPLETE".equals(observed.get("kind"))&&c.binding.plan().identity().equals(observed.get("identity"))
                        &&c.lease.leaseId().equals(observed.get("lease_id"))&&e.allocation.receipt().wire().equals(observed.get("allocation_ref"))
                        &&reserve!=null&&reserve.wire().equals(observed.get("transaction_ref"))
                        &&observed.get("actual_full_backing_sha256") instanceof String digest&&digest.matches("[0-9a-f]{64}"),
                        "Actual reserved common ledger completion and full backing digest unavailable");
                e.windowsLedgerCompletion=completion;e.windowsLedgerHash=Json.text(observed.get("actual_full_backing_sha256"));
            }
            return delegate(e,a,gate);
        }
        @Override public synchronized Ref beginFreshTargetDelegation(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a,Ref exactRoleAssignment,String actualZeroSha256,R8WindowsGuard.NativeRootGate guard,R8ActorLedger.ActorRecord root,Ref gateProof){
            Entry e=e(r,p,a);c.requireScope();
            require(e.windowsLocal==null&&e.windowsFresh==null&&e.windowsAdmission==null&&e.windowsGate==null&&actualZeroSha256.equals(zeroSha256(a.mappedBytes())),"Actual freshly observed Windows local backing differs");
            R8ProtectedActorAuthority.NativeGate gate=currentGate(guard,root,gateProof);
            c.heap.verifyFreshBootstrapRole(e.reservation,exactRoleAssignment);
            Map<String,Object> role=c.supervisor.readNativeAdmissionContent(exactRoleAssignment);
            require(!"COMMON_LEDGER".equals(role.get("role")),"Actual common ledger must complete its local pre-payload reservation before target delegation");
            Map<String,Object> fresh=c.scope("ACTUAL_NATIVE_BOOTSTRAP_FRESH_LOCAL_VIEW");
            fresh.putAll(Json.obj("allocation_ref",e.allocation.receipt().wire(),"actual_role_assignment_ref",exactRoleAssignment.wire(),
                    "actual_gate_ref",gate.evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),
                    "mapping_identity",a.sharedBackingIdentity(),"mapped_address",a.address().toString(),"mapped_bytes",Long.toString(a.mappedBytes()),
                    "actual_complete_zero_readback",true,"actual_local_full_backing_sha256",actualZeroSha256,"local_initialization_claim_state","UNSTARTED"));
            e.windowsRole=exactRoleAssignment;e.windowsFreshHash=actualZeroSha256;
            e.windowsFresh=c.supervisor.retainMetadata("native-bootstrap-windows-fresh-local-view",fresh);
            return delegate(e,a,gate);
        }
        private R8ProtectedActorAuthority.NativeGate currentGate(R8WindowsGuard.NativeRootGate guard,R8ActorLedger.ActorRecord root,Ref gateProof){
            Objects.requireNonNull(guard);
            var authority=c.supervisor.nativeActorAuthority();
            R8ProtectedActorAuthority.NativeGate gate=authority.currentNativeGate(c.binding.plan().operationId());
            require("SUSPENDED_NATIVE_IMAGE".equals(gate.phase())&&guard.proof().equals(gate)&&gate.evidence().equals(gateProof)&&gate.root().equals(root),"Actual owned Windows suspended native root gate differs");
            authority.verifyNativeGate(c.binding.plan().operationId(),gate);
            return gate;
        }
        private Ref delegate(Entry e,R8WindowsProtectedMapping.Observation a,R8ProtectedActorAuthority.NativeGate gate){
            var root=gate.root();
            Map<String,Object> admission=c.scope("ACTUAL_NATIVE_BOOTSTRAP_MAPPING_ADMISSION");
            admission.putAll(Json.obj("allocation_ref",e.allocation.receipt().wire(),"actual_gate_ref",gate.evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),"actual_root_prior_ref",root.priorAdmission().wire(),"root_pid",Long.toString(root.birth().identity().pid()),"root_generation",root.birth().identity().generation(),
                    "local_publication_ref",e.windowsLocal==null?null:e.windowsLocal.observed().wire(),"actual_fresh_local_view_ref",e.windowsFresh==null?null:e.windowsFresh.wire(),
                    "actual_role_assignment_ref",e.windowsRole==null?null:e.windowsRole.wire(),"source_content",e.windowsFresh==null?"LOCALLY_INITIALIZED":"FRESH_ZERO",
                    "local_mapping_identity",a.sharedBackingIdentity(),"selected_target_address",a.address().toString(),"selected_target_extent",Long.toString(a.mappedBytes()),"target_protection","PAGE_READWRITE"));
            if(e.windowsLedgerCompletion!=null)admission.put("actual_ledger_reservation_completion_ref",e.windowsLedgerCompletion.wire());
            e.windowsGate=gate;e.windowsAdmission=c.supervisor.retainMetadata("native-bootstrap-windows-target-admission",admission);
            c.heap.beginGatedDelegation(e.reservation,e.windowsAdmission,gate);
            return e.windowsAdmission;
        }
        private void activeTarget(Entry e,Ref admission,R8ActorLedger.Identity root,Ref gateProof){
            require(e.windowsGate!=null&&e.windowsAdmission!=null&&e.windowsAdmission.equals(admission)&&e.windowsGate.root().birth().identity().equals(root)&&e.windowsGate.evidence().equals(gateProof),"Actual Windows target mapping delegation occurrence differs");
            c.supervisor.nativeActorAuthority().verifyNativeGate(c.binding.plan().operationId(),e.windowsGate);
            c.heap.verifyBootstrapDelegation(e.reservation,admission);
            if(e.windowsLedgerCompletion!=null)require(e.windowsLedgerCompletion.equals(c.heap.localLedgerTransactionCompletion(e.reservation)),"Actual reserved common ledger completion changed");
        }
        private Map<String,Object> targetScope(String kind,Entry e){
            var root=e.windowsGate.root();Map<String,Object> result=c.scope(kind);
            result.putAll(Json.obj("allocation_ref",e.allocation.receipt().wire(),"mapping_admission_ref",e.windowsAdmission.wire(),"actual_gate_ref",e.windowsGate.evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),"actual_root_prior_ref",root.priorAdmission().wire(),"root_pid",Long.toString(root.birth().identity().pid()),"root_generation",root.birth().identity().generation(),
                    "local_publication_ref",e.windowsLocal==null?null:e.windowsLocal.observed().wire(),"actual_fresh_local_view_ref",e.windowsFresh==null?null:e.windowsFresh.wire(),
                    "actual_role_assignment_ref",e.windowsRole==null?null:e.windowsRole.wire(),"source_content",e.windowsFresh==null?"LOCALLY_INITIALIZED":"FRESH_ZERO"));
            if(e.windowsLedgerCompletion!=null)result.put("actual_ledger_reservation_completion_ref",e.windowsLedgerCompletion.wire());
            return result;
        }
        private static void targetGeometry(R8WindowsProtectedMapping.Observation a,R8WindowsProtectedMapping.TargetObservation target){targetGeometry(a,target,4);}
        private static void targetGeometry(R8WindowsProtectedMapping.Observation a,R8WindowsProtectedMapping.TargetObservation target,int expectedProtection){
            require(a.address().equals(target.address())&&a.mappedBytes()==target.mappedBytes()&&a.sharedBackingIdentity().equals(target.backingIdentity())&&target.allocationProtect()==expectedProtection&&target.currentProtect()==expectedProtection&&target.regionState()==0x1000&&target.regionType()==0x40000&&target.localAndTargetSha256().matches("[0-9a-f]{64}"),"Actual Windows gated target view geometry or content observation differs");
        }
        private static Map<String,Object> targetFacts(R8WindowsProtectedMapping.TargetObservation target){
            String protection=target.currentProtect()==2?"PAGE_READONLY":"PAGE_READWRITE";
            return Json.obj("target_mapping_identity",target.backingIdentity(),"target_region_address",target.address().toString(),"target_region_bytes",Long.toString(target.mappedBytes()),
                    "target_allocation_protection",protection,"target_current_protection",protection,"target_region_state","MEM_COMMIT","target_region_type","MEM_MAPPED",
                    "actual_section_handle_mapping_observed",true,"actual_exact_same_va",true,"actual_complete_target_byte_readback",true,
                    "local_and_target_sha256",target.localAndTargetSha256(),"actual_native_payload_unstarted",true);
        }
        @Override public synchronized Ref observeTarget(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a,Ref admission,R8WindowsProtectedMapping.TargetObservation target){
            Entry e=e(r,p,a);activeTarget(e,admission,target.root(),target.gateProof());
            require(e.windowsObserved==null&&e.windowsRetirement==null,"Actual Windows target view already observed or retired");
            Map<String,Object> assigned=c.supervisor.readNativeAdmissionContent(e.windowsRole);
            boolean inputBank="STARTUP_INPUT_BANK".equals(assigned.get("role"));
            targetGeometry(a,target,inputBank?2:4);
            if(inputBank){
                require(e.windowsLocal!=null&&e.windowsFresh==null,"Actual startup bank was not locally initialized before delegation");
                Map<String,Object> published=c.supervisor.readNativeAdmissionContent(e.windowsLocal.observed());
                require("ACTUAL_WINDOWS_STARTUP_BANK_LOCAL_PUBLICATION".equals(published.get("kind"))&&e.allocation.receipt().wire().equals(published.get("allocation_ref"))
                        &&e.windowsRole.wire().equals(published.get("actual_role_assignment_ref"))&&Objects.equals(assigned.get("startup_bank_ref"),published.get("startup_bank_ref"))
                        &&target.localAndTargetSha256().equals(published.get("actual_full_backing_sha256")),"Actual read-only startup bank differs from its initialized typed material");
            }
            if(e.windowsFresh!=null)require(e.windowsFreshHash.equals(target.localAndTargetSha256()),"Actual Windows fresh target byte readback differs");
            if(e.windowsLedgerCompletion!=null)require(e.windowsLedgerHash.equals(target.localAndTargetSha256()),"Actual common ledger target readback differs from the completed local reservation");
            Map<String,Object> result=targetScope("ACTUAL_NATIVE_BOOTSTRAP_TARGET_VIEW",e);
            result.putAll(targetFacts(target));result.put("actual_complete_target_zero_readback",e.windowsFresh!=null);
            e.windowsTarget=target;e.windowsObserved=c.supervisor.retainMetadata("native-bootstrap-windows-target-view",result);
            c.heap.observeWindowsTargetView(e.reservation,e.windowsAdmission,e.windowsGate,e.windowsObserved);
            return e.windowsObserved;
        }
        @Override public synchronized void verifyGatedPublication(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a,Claim claim,Ref actualPublication,String actualFullBackingSha256){
            Entry e=e(r,p,a);require(e.windowsFresh!=null&&e.windowsObserved!=null&&e.windowsGatedPublication==null&&e.windowsRetirement==null,"Actual Windows initialized fresh backing admission differs");
            activeTarget(e,e.windowsAdmission,e.windowsTarget.root(),e.windowsTarget.gateProof());
            c.heap.verifyGatedInitializationPublication(e.reservation,e.physical,claim,actualPublication,actualFullBackingSha256);
            e.windowsGatedPublication=actualPublication;e.windowsGatedHash=actualFullBackingSha256;
        }
        @Override public synchronized Ref observeInitializedTarget(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a,R8WindowsProtectedMapping.TargetView initial,Ref actualPublication,R8WindowsProtectedMapping.TargetObservation target){
            Entry e=e(r,p,a);activeTarget(e,initial.admission(),target.root(),target.gateProof());targetGeometry(a,target);
            require(e.windowsFresh!=null&&e.windowsObserved!=null&&e.windowsObserved.equals(initial.observed())&&Objects.equals(e.windowsTarget,initial.actual())&&e.windowsGatedPublication!=null
                    &&e.windowsGatedPublication.equals(actualPublication)&&e.windowsInitializedTarget==null&&e.windowsRetirement==null&&e.windowsGatedHash.equals(target.localAndTargetSha256()),"Actual initialized Windows target view differs from published backing");
            Map<String,Object> result=targetScope("ACTUAL_NATIVE_BOOTSTRAP_TARGET_INITIALIZED_VIEW",e);
            result.putAll(targetFacts(target));result.put("observed_content","GATED_INITIALIZED");result.put("initial_target_view_ref",initial.observed().wire());result.put("actual_gated_initialization_publication_ref",actualPublication.wire());
            e.windowsInitializedTarget=c.supervisor.retainMetadata("native-bootstrap-windows-initialized-target-view",result);
            c.heap.observeWindowsInitializedView(e.reservation,e.windowsAdmission,e.windowsGate,e.windowsInitializedTarget);
            return e.windowsInitializedTarget;
        }
        @Override public synchronized Ref observeTargetUnstarted(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a,Ref admission,R8ActorLedger.Identity root,Ref gateProof,int error){
            Entry e=e(r,p,a);activeTarget(e,admission,root,gateProof);require(e.windowsObserved==null&&e.windowsRetirement==null,"Actual Windows target view closeout already observed");
            Map<String,Object> result=targetScope("ACTUAL_NATIVE_BOOTSTRAP_MAPPING_RETIREMENT",e);
            result.putAll(Json.obj("all_references_retired",true,"actual_target_view_not_created",true,"actual_target_free_extent_observed",true,"map_win32_error",Integer.toUnsignedString(error),"actual_native_payload_unstarted",true));
            e.windowsRetirement=c.supervisor.retainMetadata("native-bootstrap-windows-target-unstarted",result);
            c.heap.observeWindowsTargetRetirement(e.reservation,e.windowsRetirement);
            return e.windowsRetirement;
        }
        @Override public synchronized Ref observeTargetRetirement(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a,R8WindowsProtectedMapping.TargetView target,Ref gateProof){
            Entry e=e(r,p,a);activeTarget(e,target.admission(),target.actual().root(),gateProof);
            require(e.windowsObserved!=null&&e.windowsObserved.equals(target.observed())&&Objects.equals(e.windowsTarget,target.actual())&&e.windowsRetirement==null,"Actual Windows target view retirement occurrence differs");
            Map<String,Object> result=targetScope("ACTUAL_NATIVE_BOOTSTRAP_MAPPING_RETIREMENT",e);
            result.putAll(Json.obj("all_references_retired",true,"target_view_ref",target.observed().wire(),"actual_target_view_unmapped",true,"actual_target_free_extent_observed",true,"actual_native_payload_unstarted",true));
            e.windowsRetirement=c.supervisor.retainMetadata("native-bootstrap-windows-target-retired",result);
            c.heap.observeWindowsTargetRetirement(e.reservation,e.windowsRetirement);
            return e.windowsRetirement;
        }
        @Override public synchronized Ref observeTargetProcessRetirement(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a,R8WindowsProtectedMapping.TargetView target,Ref actualNativeTerminalHistory){
            Entry e=e(r,p,a);
            require(e.windowsGate!=null&&e.windowsAdmission!=null&&e.windowsAdmission.equals(target.admission())
                    &&e.windowsObserved!=null&&e.windowsObserved.equals(target.observed())&&Objects.equals(e.windowsTarget,target.actual())&&e.windowsRetirement==null,"Actual Windows mapped target terminal occurrence differs");
            c.supervisor.nativeActorAuthority().verifyClosedNativeHistory(actualNativeTerminalHistory,c.binding.plan().operationId(),e.windowsGate.root());
            Map<String,Object> result=targetScope("ACTUAL_NATIVE_BOOTSTRAP_MAPPING_RETIREMENT",e);
            result.putAll(Json.obj("all_references_retired",true,"target_view_ref",target.observed().wire(),"actual_native_terminal_history_ref",actualNativeTerminalHistory.wire()));
            e.windowsRetirement=c.supervisor.retainMetadata("native-bootstrap-windows-target-process-retired",result);
            c.heap.observeWindowsTargetRetirement(e.reservation,e.windowsRetirement);
            return e.windowsRetirement;
        }
        @Override public synchronized void verifyRetirement(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a,Ref retirement){
            Entry e=e(r,p,a);
            if(e.windowsAdmission!=null){
                if(e.windowsRetirement!=null)require(e.windowsRetirement.equals(retirement),"Actual Windows target retirement receipt differs");
                else{
                    require(e.windowsObserved!=null&&e.windowsTarget!=null,"Actual Windows target reference retirement remains unproved");
                    c.supervisor.verifyControllerNativeProof(retirement);Map<String,Object> proof=c.supervisor.readNativeAdmissionContent(retirement);
                    require("ACTUAL_NATIVE_BOOTSTRAP_MAPPING_RETIREMENT".equals(proof.get("kind"))&&c.binding.plan().identity().equals(proof.get("identity"))
                            &&c.lease.leaseId().equals(proof.get("lease_id"))&&e.allocation.receipt().wire().equals(proof.get("allocation_ref"))
                            &&e.windowsAdmission.wire().equals(proof.get("mapping_admission_ref"))&&e.windowsObserved.wire().equals(proof.get("target_view_ref"))
                            &&e.windowsGate.root().birth().observation().wire().equals(proof.get("actual_root_birth_ref"))
                            &&Boolean.TRUE.equals(proof.get("all_references_retired"))&&proof.get("actual_native_terminal_history_ref")!=null,"Actual Windows post-run retirement evidence differs");
                    Ref history=Ref.read(proof.get("actual_native_terminal_history_ref"));
                    c.supervisor.nativeActorAuthority().verifyClosedNativeHistory(history,c.binding.plan().operationId(),e.windowsGate.root());
                    c.heap.observeWindowsTargetRetirement(e.reservation,retirement);
                    e.windowsRetirement=retirement;
                }
            }
            c.retirement(e,retirement);
        }
        @Override public void release(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Observation a,R8WindowsProtectedMapping.Committed k,Ref retirement,R8WindowsProtectedMapping.Custody u){require(u.localUnmapped()&&u.handleClosed()&&u.proofClosed()&&u.viewObserved()&&a.handle().equals(u.handle())&&a.proofHandle().equals(u.proofHandle())&&a.address().equals(u.address())&&u.mappedBytes()==a.mappedBytes(),"Actual Windows local mapping release incomplete");Map<String,Object> local=windows(u);local.put("all_local_views_and_handles_released",true);c.release(e(r,p,a),retirement,k.receipt(),k.chargedBytes(),local);}
        @Override public void cancelUnstarted(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p){c.cancel(c.entry(r,p.receipt()));}
        @Override public void holdUnknown(R8WindowsProtectedMapping.Request r,R8WindowsProtectedMapping.Reservation p,R8WindowsProtectedMapping.Custody u){c.hold(c.entry(r,p.receipt()),windows(u));}
    }
    private static final class Mac implements R8MacProtectedMapping.Authority {
        private final Core c;Mac(Core c){this.c=c;}
        @Override public void verifySdkAbi(R8MacProtectedMapping.Request r,Map<String,String> digests,Map<String,Long> layout){var approved=c.admission(r.binding(),r.actualHostAdmission(),r.approvedRoot());require(r.actualSdkAbiProof().wire().equals(approved.get("sdk_abi_ref")),"Actual Darwin SDK ABI proof was not approved");Map<String,Object> abi=c.proof(r.actualSdkAbiProof(),"ACTUAL_NATIVE_BOOTSTRAP_SDK_ABI");require("15.5".equals(abi.get("sdk_version"))&&"DARWIN_LP64".equals(abi.get("control_abi"))&&r.sdkVersion().sha256().equals(abi.get("sdk_version_sha256"))&&digests.equals(abi.get("header_digests"))&&layout.equals(numbers(abi.get("layout")))&&Boolean.TRUE.equals(abi.get("actual_sdk_layout_observed")),"Actual Darwin SDK ABI readback differs");c.pins(approved,macPins(r));}
        @Override public void verifyModule(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Module m,R8MacProtectedMapping.ModuleObservation a){
            var approved=c.admission(r.binding(),r.actualHostAdmission(),r.approvedRoot());Map<String,Object> selected=Json.object(Json.object(approved.get("module_proofs")).get(m.installName()));require(m.actualModuleProof().wire().equals(selected.get("actual_module_ref"))&&Objects.equals(m.actualCacheImageProof()==null?null:m.actualCacheImageProof().wire(),selected.get("actual_cache_image_ref")),"Actual Darwin module outside approved population");Map<String,Object> p=c.proof(m.actualModuleProof(),"ACTUAL_NATIVE_BOOTSTRAP_LIBRARY_BINDING");
            require(m.installName().equals(a.installName())&&m.imageUuid().equals(a.imageUuid())&&a.installName().equals(p.get("module_path"))&&a.imageUuid().equals(p.get("image_uuid"))&&a.imageBase().toString().equals(p.get("image_base"))&&a.actualSymbols().equals(p.get("resolved_exports"))&&a.imageIdentitySha256().equals(p.get("image_identity_sha256"))&&Boolean.TRUE.equals(p.get("actual_loaded_module_verified")),"Actual Darwin loaded module/exports differ");
            if(m.file()!=null){require(a.cacheUuid()==null&&"IMAGE_FILE".equals(p.get("backing_kind"))&&pinWire(m.file()).equals(p.get("actual_file_pin")),"Actual loaded Darwin image pin differs");c.pins(approved,Map.of("module:"+m.installName(),m.file()));}
            else{require(a.cacheUuid()!=null&&"DYLD_SHARED_CACHE".equals(p.get("backing_kind"))&&m.actualCacheImageProof()!=null,"Actual Darwin shared-cache proof unavailable");c.supervisor.verifyControllerNativeProof(m.actualCacheImageProof());Map<String,Object> cache=c.supervisor.readNativeAdmissionMetadata(m.actualCacheImageProof(),null,null);require("AIC.ActualDyldCacheImageBinding/1".equals(cache.get("schema"))&&a.installName().equals(cache.get("module_path"))&&a.imageUuid().equals(cache.get("image_uuid"))&&a.cacheUuid().equals(p.get("cache_uuid"))&&a.cacheUuid().equals(cache.get("cache_uuid"))&&a.imageIdentitySha256().equals(cache.get("image_identity_sha256"))&&Boolean.TRUE.equals(cache.get("actualLoadedImageVerified"))&&Boolean.TRUE.equals(cache.get("approvedImageIdentityVerified")),"Actual approved Darwin shared-cache identity unavailable");}
        }
        @Override public void verifyHostAndSdkAbi(R8MacProtectedMapping.Request r,R8MacProtectedMapping.HostObservation h){require(r.hostFacts().equals(c.host.prepared.install.facts()),"Actual approved Darwin control facts differ");verifySdkAbi(r,h.sdkHeaderDigests(),h.sdkAbiLayout());c.admit(r,r.binding(),r.actualHostAdmission(),r.approvedRoot(),h.pid(),h.generation(),h.rootIdentity(),mac(h),macPins(r));}
        @Override public R8MacProtectedMapping.Reservation reserve(R8MacProtectedMapping.Request r,R8MacProtectedMapping.HostObservation h,long bytes,String name){require(name.matches("/aic-[0-9a-f]{26}")&&c.entries.values().stream().noneMatch(e->name.equals(e.macName)),"Actual exclusive Darwin name reused or invalid");Entry e=c.reserve(r,mac(h),bytes,r.maximumCharge());var a=e.reservation;e.macName=name;try{e.macNameProof=c.supervisor.retainMetadata("native-bootstrap-darwin-name-reservation",Json.obj("identity",c.binding.plan().identity(),"lease_id",c.lease.leaseId(),"heap_reservation_ref",a.receipt().wire(),"exact_exclusive_name",name));}catch(RuntimeException failure){c.hold(e,Json.obj("actual_named_object_creation_unstarted",true,"reserved_name",name));throw failure;}return new R8MacProtectedMapping.Reservation(a.receipt(),a.chargeId(),a.allocationId(),a.generation(),a.maximumCharge(),name);}
        @Override public void verifyReservation(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.HostObservation h,long bytes){Entry e=c.reservation(r,p.receipt(),p.chargeId(),p.allocationId(),p.generation(),p.maximumCharge(),bytes);require(p.exactTemporaryName().equals(e.macName)&&e.macNameProof!=null,"Actual Darwin exclusive name reservation differs");c.supervisor.verifyControllerNativeProof(e.macNameProof);}
        @Override public R8MacProtectedMapping.Committed commit(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.Observation a){require(p.exactTemporaryName().equals(a.originalUnlinkedName()),"Actual Darwin shared object name differs");var allocation=c.commit(r,p.receipt(),mac(a.host()),a.sharedBackingIdentity(),a.address(),a.mappedBytes(),mac(a));return new R8MacProtectedMapping.Committed(allocation.receipt(),allocation.chargedBytes());}
        private Entry e(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.Observation a){return c.observed(r,p.receipt(),mac(a.host()),a.sharedBackingIdentity(),a.address(),a.mappedBytes(),mac(a));}
        @Override public void verifyCommit(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.Observation a,R8MacProtectedMapping.Committed k){c.verifiedCommit(e(r,p,a),k.receipt(),k.chargedBytes());}
        @Override public void verifyExclusiveStart(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.Observation a,Claim claim){c.start(e(r,p,a),claim);}
        @Override public synchronized void verifyLocalPublication(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.Observation a,Claim claim,Publication publication){Entry entry=e(r,p,a);c.publish(entry,claim,publication);entry.macLocal=publication;}
        @Override public void verifyLocalLedgerTransaction(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.Observation a,R8NativeBootstrapHeap.LocalLedgerTransaction tx){c.verifyLedgerTransaction(e(r,p,a),tx);}
        @Override public void verifyRetirement(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.Observation a,Ref retirement){Entry e=e(r,p,a);require(e.macAdmission==null||retirement.equals(e.macRetirement),"Actual Darwin target retirement was not observed");c.retirement(e,retirement);}
        @Override public void release(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.Observation a,R8MacProtectedMapping.Committed k,Ref retirement,R8MacProtectedMapping.Custody u){require(u.viewReleased()&&u.descriptorClosed()&&u.nameUnlinked()&&u.viewObserved()&&u.descriptor()==a.descriptor()&&a.originalUnlinkedName().equals(u.temporaryName())&&a.address().equals(u.address())&&u.mappedBytes()==a.mappedBytes(),"Actual Darwin local mapping release incomplete");Map<String,Object> local=mac(u);local.put("all_local_views_and_handles_released",true);c.release(e(r,p,a),retirement,k.receipt(),k.chargedBytes(),local);}
        @Override public void cancelUnstarted(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p){c.cancel(c.entry(r,p.receipt()));}
        @Override public void holdUnknown(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.Custody u){c.hold(c.entry(r,p.receipt()),mac(u));}
        @Override public synchronized Ref admitGatedTarget(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.Observation a,R8MacGuard.NativeRootGate guard,R8ActorLedger.ActorRecord root){
            Entry entry=e(r,p,a);var actors=c.supervisor.nativeActorAuthority();var gate=actors.currentNativeGate(c.binding.plan().operationId());
            require(gate.equals(guard.proof())&&gate.root().equals(root)&&"SUSPENDED_DARWIN_IMAGE".equals(gate.phase())&&actors.nativeGateAccess(c.binding.plan().operationId())==guard,"Actual guarded Darwin image mapping gate differs");
            require(entry.macLocal!=null&&entry.macAdmission==null&&entry.macObserved==null,"Actual locally published Darwin mapped backing already delegated or unavailable");
            entry.macRole=c.heap.bootstrapRoleAssignment(entry.reservation);
            Map<String,Object> role=c.supervisor.readNativeAdmissionContent(entry.macRole);
            require("COMMON_LEDGER".equals(role.get("role")),"Actual common ledger Darwin mapping role required");
            entry.macLedgerCompletion=c.heap.localLedgerTransactionCompletion(entry.reservation);entry.macGate=gate;
            Map<String,Object> admission=c.scope("ACTUAL_NATIVE_BOOTSTRAP_MAPPING_ADMISSION");admission.putAll(Json.obj("allocation_ref",entry.allocation.receipt().wire(),"actual_gate_ref",gate.evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),"actual_role_assignment_ref",entry.macRole.wire(),"local_publication_ref",entry.macLocal.observed().wire(),"actual_ledger_reservation_completion_ref",entry.macLedgerCompletion.wire(),"source_content","LOCALLY_INITIALIZED","local_mapping_identity",a.sharedBackingIdentity(),"selected_target_address",a.address().toString(),"selected_target_extent",Long.toString(a.mappedBytes()),"target_protection","MACH_VM_READ_WRITE_NX"));
            entry.macAdmission=c.supervisor.retainMetadata("native-bootstrap-darwin-target-admission",admission);c.heap.beginGatedDelegation(entry.reservation,entry.macAdmission,gate);return entry.macAdmission;
        }
        @Override public synchronized Ref admitFreshTarget(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.Observation a,Ref role,String zeroHash,R8MacGuard.NativeRootGate guard,R8ActorLedger.ActorRecord root){
            Entry entry=e(r,p,a);var actors=c.supervisor.nativeActorAuthority();var gate=actors.currentNativeGate(c.binding.plan().operationId());
            require(gate.equals(guard.proof())&&gate.root().equals(root)&&"SUSPENDED_DARWIN_IMAGE".equals(gate.phase())&&actors.nativeGateAccess(c.binding.plan().operationId())==guard&&entry.macLocal==null&&entry.macAdmission==null&&entry.macObserved==null&&zeroHash.matches("[0-9a-f]{64}"),"Actual virgin Darwin runtime gate or mapping differs");
            c.heap.verifyFreshBootstrapRole(entry.reservation,role);require(!"COMMON_LEDGER".equals(c.supervisor.readNativeAdmissionContent(role).get("role")),"Actual common ledger requires prior reservation publication");
            entry.macRole=role;entry.macGate=gate;entry.macFreshHash=zeroHash;
            Map<String,Object> admission=c.scope("ACTUAL_NATIVE_BOOTSTRAP_MAPPING_ADMISSION");admission.putAll(Json.obj("allocation_ref",entry.allocation.receipt().wire(),"actual_gate_ref",gate.evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),"actual_role_assignment_ref",role.wire(),"source_content","FRESH_ZERO","actual_local_zero_sha256",zeroHash,"local_mapping_identity",a.sharedBackingIdentity(),"selected_target_address",a.address().toString(),"selected_target_extent",Long.toString(a.mappedBytes()),"target_protection","MACH_VM_READ_WRITE_NX"));
            entry.macAdmission=c.supervisor.retainMetadata("native-bootstrap-darwin-fresh-target-admission",admission);c.heap.beginGatedDelegation(entry.reservation,entry.macAdmission,gate);return entry.macAdmission;
        }
        @Override public synchronized Ref observeGatedTarget(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.Observation a,Ref admission,R8MacProtectedMapping.TargetObservation target){
            Entry entry=e(r,p,a);require(entry.macGate!=null&&admission.equals(entry.macAdmission)&&entry.macObserved==null&&entry.macGate.root().birth().identity().equals(target.root())&&entry.macGate.evidence().equals(target.gateProof()),"Actual Darwin target mapping admission differs");
            c.supervisor.nativeActorAuthority().verifyNativeGate(c.binding.plan().operationId(),entry.macGate);c.heap.verifyBootstrapDelegation(entry.reservation,admission);
            boolean fresh=entry.macFreshHash!=null;
            String expected=fresh?entry.macFreshHash:Json.text(c.supervisor.readNativeAdmissionContent(entry.macLedgerCompletion).get("actual_full_backing_sha256"));
            require(a.sharedBackingIdentity().equals(target.backingIdentity())&&a.address().equals(target.address())&&a.mappedBytes()==target.mappedBytes()&&a.objectId()==target.objectId()&&target.protection()==3&&target.maximumProtection()==3&&target.inheritance()==2&&target.localAndTargetSha256().equals(expected),"Actual complete Darwin target shared RW-NX mapping differs");
            Map<String,Object> result=c.scope(fresh?"ACTUAL_NATIVE_BOOTSTRAP_DARWIN_FRESH_TARGET_VIEW":"ACTUAL_NATIVE_BOOTSTRAP_DARWIN_TARGET_VIEW");result.putAll(Json.obj("allocation_ref",entry.allocation.receipt().wire(),"mapping_admission_ref",entry.macAdmission.wire(),"actual_gate_ref",entry.macGate.evidence().wire(),"actual_root_birth_ref",entry.macGate.root().birth().observation().wire(),"actual_role_assignment_ref",entry.macRole.wire(),"actual_ledger_reservation_completion_ref",fresh?null:entry.macLedgerCompletion.wire(),"source_content",fresh?"FRESH_ZERO":"LOCALLY_INITIALIZED","target_mapping_identity",target.backingIdentity(),"target_region_address",target.address().toString(),"target_region_bytes",Long.toString(target.mappedBytes()),"target_vm_object_id",Long.toString(target.objectId()),"target_current_protection","MACH_VM_READ_WRITE_NX","target_maximum_protection","MACH_VM_READ_WRITE_NX","target_inheritance","VM_INHERIT_NONE","target_share_mode",Integer.toString(target.shareMode()),"actual_non_copy_remap_observed",true,"actual_exact_same_va",true,"actual_complete_target_byte_readback",true,"local_and_target_sha256",target.localAndTargetSha256(),"actual_native_payload_unstarted",true,"actual_complete_target_zero_readback",fresh));
            entry.macObserved=c.supervisor.retainMetadata("native-bootstrap-darwin-target-view",result);if(fresh)c.heap.observeDarwinFreshRuntime(entry.reservation,entry.macAdmission,entry.macGate,entry.macObserved);else c.heap.observeDarwinTargetView(entry.reservation,entry.macAdmission,entry.macGate,entry.macObserved);return entry.macObserved;
        }
        @Override public synchronized Ref observeInitializedTarget(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.Observation a,Claim claim,Ref publication,R8MacProtectedMapping.TargetView initial,R8MacProtectedMapping.TargetObservation target){
            Entry e=e(r,p,a);require(e.macFreshHash!=null&&e.macInitialized==null&&e.macAdmission.equals(initial.admission())&&e.macObserved.equals(initial.observed())&&e.macGate.root().birth().identity().equals(target.root())&&e.macGate.evidence().equals(target.gateProof())&&a.sharedBackingIdentity().equals(target.backingIdentity())&&a.address().equals(target.address())&&a.mappedBytes()==target.mappedBytes()&&a.objectId()==target.objectId()&&target.protection()==3&&target.maximumProtection()==3&&target.inheritance()==2,"Actual Darwin initialized target mapping differs");
            Map<String,Object> proof=new LinkedHashMap<>(c.supervisor.readNativeAdmissionContent(e.macObserved));proof.put("kind","ACTUAL_NATIVE_BOOTSTRAP_DARWIN_INITIALIZED_TARGET_VIEW");proof.put("source_content","GATED_INITIALIZED");proof.put("initial_target_view_ref",initial.observed().wire());proof.put("actual_gated_initialization_publication_ref",publication.wire());proof.put("actual_complete_target_zero_readback",false);proof.put("local_and_target_sha256",target.localAndTargetSha256());proof.put("target_share_mode",Integer.toString(target.shareMode()));
            Ref observed=c.supervisor.retainMetadata("native-bootstrap-darwin-initialized-target-view",proof);c.heap.observeDarwinInitializedRuntime(e.reservation,e.macAdmission,e.macGate,claim,publication,observed,target.localAndTargetSha256());e.macInitialized=observed;return observed;
        }
        @Override public synchronized Ref observeTargetRetirement(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.Observation a,R8MacProtectedMapping.TargetView initial,Ref history){
            Entry e=e(r,p,a);require(e.macGate!=null&&e.macRetirement==null&&e.macAdmission.equals(initial.admission())&&e.macObserved.equals(initial.observed()),"Actual Darwin target retirement occurrence differs");c.supervisor.nativeActorAuthority().verifyClosedNativeHistory(history,c.binding.plan().operationId(),e.macGate.root());
            Map<String,Object> proof=c.scope("ACTUAL_NATIVE_BOOTSTRAP_MAPPING_RETIREMENT");proof.putAll(Json.obj("allocation_ref",e.allocation.receipt().wire(),"mapping_admission_ref",e.macAdmission.wire(),"actual_root_gate_ref",e.macGate.evidence().wire(),"actual_root_birth_ref",e.macGate.root().birth().observation().wire(),"target_view_ref",e.macObserved.wire(),"actual_native_terminal_history_ref",history.wire(),"all_references_retired",true));
            Ref retired=c.supervisor.retainMetadata("native-bootstrap-darwin-target-process-retired",proof);c.heap.observeDarwinTargetRetirement(e.reservation,retired,e.macGate.root());e.macRetirement=retired;return retired;
        }
        @Override public synchronized void verifyRootAccounting(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.Observation a,R8NativeBootstrapHeap.DarwinRootLedgerTransaction tx){
            Entry entry=e(r,p,a);require(entry.macGate!=null&&entry.macGate.equals(tx.gate())&&entry.macObserved!=null&&entry.macObserved.equals(tx.originalTargetView())&&entry.macLedgerCompletion.equals(tx.reserveCompletion()),"Actual Darwin root accounting authority differs");c.heap.verifyDarwinRootAccounting(entry.reservation,entry.physical,tx);
        }
        @Override public synchronized Ref observeRootAccounting(R8MacProtectedMapping.Request r,R8MacProtectedMapping.Reservation p,R8MacProtectedMapping.Observation a,R8NativeBootstrapHeap.DarwinRootLedgerTransaction tx,R8MacProtectedMapping.TargetObservation target){
            verifyRootAccounting(r,p,a,tx);Entry entry=e(r,p,a);
            require(tx.gate().root().birth().identity().equals(target.root())&&tx.gate().evidence().equals(target.gateProof())&&a.sharedBackingIdentity().equals(target.backingIdentity())&&a.address().equals(target.address())&&a.mappedBytes()==target.mappedBytes()&&a.objectId()==target.objectId()&&target.protection()==3&&target.maximumProtection()==3&&target.inheritance()==2,"Actual shared Darwin ledger changed during root accounting");
            Map<String,Object> row=new LinkedHashMap<>(c.supervisor.readNativeAdmissionContent(entry.macObserved));row.put("kind","ACTUAL_NATIVE_BOOTSTRAP_DARWIN_ROOT_ACCOUNTING_TARGET_VIEW");row.put("actual_root_accounting_transaction_ref",tx.evidence().wire());row.put("initial_target_view_ref",entry.macObserved.wire());row.put("before_full_backing_sha256",tx.expectedBeforeSha256());row.put("local_and_target_sha256",target.localAndTargetSha256());row.put("target_share_mode",Integer.toString(target.shareMode()));row.put("actual_primary_thread_id",Long.toUnsignedString(tx.primaryThread().threadId()));
            Ref observed=c.supervisor.retainMetadata("native-bootstrap-darwin-root-accounting-target-view",row);c.heap.observeDarwinRootAccountingTarget(entry.reservation,entry.physical,tx,observed);return observed;
        }
    }
    private static final class Riscv implements R8RiscvProtectedMapping.Authority {
        private final Core c;private final FileAccounting file;Riscv(Core c,FileAccounting file){this.c=c;this.file=file;}
        @Override public void verifyHostAndExclusiveRoot(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.HostObservation h){require(r.hostFacts().equals(c.host.prepared.install.facts()),"Actual approved RV64 host facts differ");c.admit(r,r.binding(),r.actualHostAdmission(),r.approvedRoot(),h.pid(),h.generation(),h.rootIdentity(),riscv(h),Map.of("jdk_release",r.jdkRelease()));}
        @Override public R8RiscvProtectedMapping.Reservation reserve(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.HostObservation h,long bytes)throws R8ExecutionGuard.GuardFailure{
            Entry e=c.reserve(r,riscv(h),bytes,r.maximumCharge());var a=e.reservation;
            try{e.file=Objects.requireNonNull(file.reserve(c.binding,c.lease,r,bytes,a.receipt()));c.supervisor.verifyControllerNativeProof(e.file.evidence());file.verifyReservation(c.binding,c.lease,r,e.file,bytes);require(e.file.file().equals(r.freshFile())&&e.file.slotId().equals(r.freshFile().getFileName().toString())&&e.file.leaseId().equals(c.lease.leaseId())&&e.file.operationId().equals(c.lease.operationId())&&e.file.actionId().equals(c.lease.action().artifactId())&&e.file.maximumWrites()<=r.maximumWrites()&&e.file.maximumIo()<=r.maximumIo()&&e.file.maximumWrites()>=bytes&&e.file.maximumIo()>=Math.multiplyExact(bytes,3),"Actual rooted RV64 file allowance differs from native lease");return new R8RiscvProtectedMapping.Reservation(a.receipt(),a.chargeId(),a.allocationId(),a.generation(),a.maximumCharge(),e.file.maximumWrites(),e.file.maximumIo(),e.file.operationId(),e.file.actionId(),e.file.leaseId(),e.file.slotId(),e.file.file());}
            catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){var error=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual RV64 file reservation outcome unresolved",true);error.addSuppressed(failure);try{if(e.file!=null)file.holdUnknown(c.binding,c.lease,e.file,new R8RiscvProtectedMapping.Custody(r.freshFile(),null,null,bytes,false,false,false,false));}catch(RuntimeException|R8ExecutionGuard.GuardFailure unknown){error.addSuppressed(unknown);}try{c.hold(e,Json.obj("actual_file_creation_unstarted",true,"file_reservation_ref",e.file==null?null:e.file.evidence().wire()));}catch(RuntimeException unknown){error.addSuppressed(unknown);}throw error;}
        }
        @Override public void verifyReservation(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p,R8RiscvProtectedMapping.HostObservation h,long bytes)throws R8ExecutionGuard.GuardFailure{Entry e=c.reservation(r,p.receipt(),p.chargeId(),p.allocationId(),p.generation(),p.maximumCharge(),bytes);FileAccounting.Slot s=e.file;require(s!=null&&s.operationId().equals(p.operationId())&&s.actionId().equals(p.actionId())&&s.leaseId().equals(p.leaseId())&&s.slotId().equals(p.slotId())&&s.file().equals(p.exactFile())&&s.maximumIo()==p.maximumIo()&&s.maximumWrites()==p.maximumWrites(),"Actual RV64 file reservation identity differs");file.verifyReservation(c.binding,c.lease,r,s,bytes);}
        @Override public FileChannel createFile(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p,SecureDirectoryStream<Path> directory)throws IOException,R8ExecutionGuard.GuardFailure{return file.create(c.binding,c.lease,c.entry(r,p.receipt()).file,directory);}
        @Override public int writeFile(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p,FileChannel channel,ByteBuffer buffer,long offset)throws IOException,R8ExecutionGuard.GuardFailure{return file.write(c.binding,c.lease,c.entry(r,p.receipt()).file,channel,buffer,offset);}
        @Override public String hashFile(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p,FileChannel channel,boolean requireZero,R8SymbolJson.Checkpoint check)throws IOException,R8ExecutionGuard.GuardFailure{return file.readback(c.binding,c.lease,c.entry(r,p.receipt()).file,channel,requireZero,check);}
        @Override public R8RiscvProtectedMapping.MeteredWrite initialWrite(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p,R8RiscvProtectedMapping.Observation a)throws R8ExecutionGuard.GuardFailure{Entry e=c.entry(r,p.receipt());var m=Objects.requireNonNull(file.initial(c.binding,c.lease,e.file,a));c.supervisor.verifyControllerNativeProof(m.proof());file.verifyInitial(c.binding,c.lease,e.file,a,m);return m;}
        @Override public R8RiscvProtectedMapping.Committed commit(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p,R8RiscvProtectedMapping.Observation a,R8RiscvProtectedMapping.MeteredWrite initial)throws R8ExecutionGuard.GuardFailure{Entry e=c.entry(r,p.receipt());file.verifyInitial(c.binding,c.lease,e.file,a,initial);var allocation=c.commit(r,p.receipt(),riscv(a.host()),a.sharedBackingIdentity(),a.address(),a.mappedBytes(),riscv(a,e.file,initial));return new R8RiscvProtectedMapping.Committed(allocation.receipt(),allocation.chargedBytes());}
        private Entry e(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p,R8RiscvProtectedMapping.Observation a){Entry e=c.entry(r,p.receipt());require(e.physical!=null,"Actual RV64 committed physical observation unavailable");Map<String,Object> raw=riscv(a);raw.put("actual_file_reservation_ref",e.file.evidence().wire());raw.put("actual_initial_write_ref",e.physical.actual().get("actual_initial_write_ref"));raw.put("actual_initial_write",e.physical.actual().get("actual_initial_write"));raw.put("actual_initial_io_bytes",e.physical.actual().get("actual_initial_io_bytes"));return c.observed(r,p.receipt(),riscv(a.host()),a.sharedBackingIdentity(),a.address(),a.mappedBytes(),raw);}
        @Override public void verifyCommit(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p,R8RiscvProtectedMapping.Observation a,R8RiscvProtectedMapping.MeteredWrite initial,R8RiscvProtectedMapping.Committed k)throws R8ExecutionGuard.GuardFailure{Entry e=e(r,p,a);file.verifyInitial(c.binding,c.lease,e.file,a,initial);require(initial.proof().wire().equals(e.physical.actual().get("actual_initial_write_ref")),"Actual RV64 initial file accounting occurrence differs");c.verifiedCommit(e,k.receipt(),k.chargedBytes());}
        @Override public void verifyExclusiveStart(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p,R8RiscvProtectedMapping.Observation a,Claim claim){c.start(e(r,p,a),claim);}
        @Override public void verifyLocalPublication(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p,R8RiscvProtectedMapping.Observation a,Claim claim,Publication publication){c.publish(e(r,p,a),claim,publication);}
        @Override public void verifyLocalLedgerTransaction(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p,R8RiscvProtectedMapping.Observation a,R8NativeBootstrapHeap.LocalLedgerTransaction tx){c.verifyLedgerTransaction(e(r,p,a),tx);}
        @Override public void verifyRetirement(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p,R8RiscvProtectedMapping.Observation a,Ref retirement){c.retirement(e(r,p,a),retirement);}
        @Override public R8RiscvProtectedMapping.MeteredWrite finalWrite(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p,R8RiscvProtectedMapping.Observation a,Ref retirement,String sha)throws R8ExecutionGuard.GuardFailure{Entry e=e(r,p,a);c.retirement(e,retirement);var actual=Objects.requireNonNull(file.terminal(c.binding,c.lease,e.file,a,retirement,sha));c.supervisor.verifyControllerNativeProof(actual.proof());return actual;}
        @Override public void verifyFinalWrite(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p,R8RiscvProtectedMapping.Observation a,R8RiscvProtectedMapping.MeteredWrite initial,R8RiscvProtectedMapping.MeteredWrite terminal,Ref retirement)throws R8ExecutionGuard.GuardFailure{Entry e=e(r,p,a);require(initial.proof().wire().equals(e.physical.actual().get("actual_initial_write_ref")),"Actual RV64 initial file receipt differs");c.supervisor.verifyControllerNativeProof(terminal.proof());file.verifyTerminal(c.binding,c.lease,e.file,a,initial,terminal,retirement);}
        @Override public void release(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p,R8RiscvProtectedMapping.Observation a,R8RiscvProtectedMapping.Committed k,R8RiscvProtectedMapping.MeteredWrite initial,R8RiscvProtectedMapping.MeteredWrite terminal,Ref retirement,R8RiscvProtectedMapping.Custody u)throws R8ExecutionGuard.GuardFailure{require(u.viewReleased()&&u.channelClosed()&&u.fileRemoved()&&u.viewObserved()&&a.file().equals(u.file())&&a.fileIdentity().equals(u.fileIdentity())&&a.address().equals(u.address())&&u.mappedBytes()==a.mappedBytes(),"Actual RV64 local mapping/file release incomplete");Entry e=e(r,p,a);file.release(c.binding,c.lease,e.file,initial,terminal,retirement,u);e.fileSettled=true;Map<String,Object> local=riscv(u);local.put("actual_terminal_file_write_ref",terminal.proof().wire());local.put("all_local_views_and_handles_released",true);c.release(e,retirement,k.receipt(),k.chargedBytes(),local);}
        @Override public void cancelUnstarted(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p)throws R8ExecutionGuard.GuardFailure{Entry e=c.entry(r,p.receipt());file.cancelUnstarted(c.binding,c.lease,e.file);e.fileSettled=true;c.cancel(e);}
        @Override public void holdUnknown(R8RiscvProtectedMapping.Request r,R8RiscvProtectedMapping.Reservation p,R8RiscvProtectedMapping.Custody u)throws R8ExecutionGuard.GuardFailure{Entry e=c.entry(r,p.receipt());if(e.unknown)return;try{if(!e.fileSettled)file.holdUnknown(c.binding,c.lease,e.file,u);}finally{c.hold(e,riscv(u));}}
    }
    private static Map<String,Object> riscv(R8RiscvProtectedMapping.HostObservation h){return Json.obj("pid",Long.toString(h.pid()),"generation",h.generation(),"filesystem_uid",Long.toString(h.filesystemUid()),"page_bytes",Integer.toString(h.pageBytes()),"root_identity",h.rootIdentity(),"jdk_release_sha256",h.jdkReleaseSha256(),"route",h.route().name());}
    private static Map<String,Object> riscv(R8RiscvProtectedMapping.Observation a){return Json.obj("actual_host",riscv(a.host()),"file",a.file().toString(),"file_identity",a.fileIdentity(),"device",a.device(),"inode",a.inode(),"mapped_address",decimal(a.address()),"mapped_bytes",Long.toString(a.mappedBytes()),"initial_sha256",a.initialSha256(),"shared_backing_identity",a.sharedBackingIdentity());}
    private static Map<String,Object> riscv(R8RiscvProtectedMapping.Observation a,FileAccounting.Slot slot,R8RiscvProtectedMapping.MeteredWrite initial){Map<String,Object> raw=riscv(a);raw.putAll(Json.obj("actual_file_reservation_ref",slot.evidence().wire(),"actual_initial_write_ref",initial.proof().wire(),"actual_initial_write",initial.actual().evidence(),"actual_initial_io_bytes",Long.toString(initial.actualCumulativeIoBytes())));return raw;}
    private static Map<String,Object> riscv(R8RiscvProtectedMapping.Custody a){return Json.obj("file",a.file().toString(),"file_identity",a.fileIdentity(),"address",decimal(a.address()),"mapped_bytes",Long.toString(a.mappedBytes()),"view_observed",a.viewObserved(),"view_released",a.viewReleased(),"channel_closed",a.channelClosed(),"file_removed",a.fileRemoved());}
    private static Map<String,R8HostProviders.PinnedFile> macPins(R8MacProtectedMapping.Request r){Map<String,R8HostProviders.PinnedFile> result=new LinkedHashMap<>();result.put("sdk_version",r.sdkVersion());r.sdkHeaders().forEach((key,pin)->result.put("sdk:"+key,pin));r.modules().values().forEach(m->{if(m.file()!=null)result.put("module:"+m.installName(),m.file());});return Map.copyOf(result);}
    private static Map<String,Long> numbers(Object raw){Map<String,Long> result=new LinkedHashMap<>();Json.object(raw).forEach((key,value)->result.put(key,new java.math.BigDecimal(value.toString()).longValueExact()));return Map.copyOf(result);}
    private static Map<String,Object> mac(R8MacProtectedMapping.HostObservation h){return Json.obj("pid",Integer.toString(h.pid()),"generation",h.generation(),"architecture",h.architecture(),"uid",Long.toString(h.uid()),"gid",Long.toString(h.gid()),"page_bytes",Integer.toString(h.pageBytes()),"root_identity",h.rootIdentity(),"translation_query_observed",h.translationQueryObserved(),"sdk_version_sha256",h.sdkVersionSha256(),"sdk_header_digests",h.sdkHeaderDigests(),"sdk_abi_layout",h.sdkAbiLayout(),"actual_modules",h.actualModules().stream().map(m->Json.obj("install_name",m.installName(),"image_uuid",m.imageUuid(),"image_base",decimal(m.imageBase()),"actual_symbols",m.actualSymbols(),"image_identity_sha256",m.imageIdentitySha256(),"cache_uuid",m.cacheUuid())).toList());}
    private static Map<String,Object> mac(R8MacProtectedMapping.Observation a){return Json.obj("actual_host",mac(a.host()),"descriptor",Integer.toString(a.descriptor()),"original_unlinked_name",a.originalUnlinkedName(),"fd_flags",Integer.toString(a.fdFlags()),"owner_mode",Integer.toString(a.ownerMode()),"owner_uid",Long.toString(a.ownerUid()),"owner_gid",Long.toString(a.ownerGid()),"backing_bytes",Long.toString(a.backingBytes()),"mapped_address",decimal(a.address()),"mapped_bytes",Long.toString(a.mappedBytes()),"protection",Integer.toString(a.protection()),"maximum_protection",Integer.toString(a.maximumProtection()),"inheritance",Integer.toString(a.inheritance()),"share_mode",Integer.toString(a.shareMode()),"object_id",Long.toString(a.objectId()),"shared_backing_identity",a.sharedBackingIdentity());}
    private static Map<String,Object> mac(R8MacProtectedMapping.Custody a){return Json.obj("temporary_name",a.temporaryName(),"descriptor",Integer.toString(a.descriptor()),"address",decimal(a.address()),"mapped_bytes",Long.toString(a.mappedBytes()),"name_unlinked",a.nameUnlinked(),"view_observed",a.viewObserved(),"view_released",a.viewReleased(),"descriptor_closed",a.descriptorClosed());}
    private static Map<String,Object> linux(R8LinuxProtectedMapping.HostObservation h){return Json.obj("pid",Long.toString(h.pid()),"generation",h.generation(),"architecture",h.actualArchitecture(),"root_identity",h.rootIdentity(),"libc_identity",h.libcIdentity(),"libc_sha256",h.libcSha256(),"libc_device",h.libcDevice(),"libc_inode",h.libcInode(),"page_bytes",Integer.toString(h.pageBytes()),"actual_entry_points",h.nativeEntryPoints());}
    private static Map<String,Object> linux(R8LinuxProtectedMapping.Observation a){return Json.obj("actual_host",linux(a.host()),"descriptor",Integer.toString(a.descriptor()),"device",a.device(),"inode",a.inode(),"seals",Integer.toString(a.seals()),"fd_flags",Integer.toString(a.fdFlags()),"mapped_address",decimal(a.address()),"mapped_bytes",Long.toString(a.mappedBytes()),"reserved_file_bytes",Long.toString(a.reservedFileBytes()),"shared_backing_identity",a.sharedBackingIdentity());}
    private static Map<String,Object> linux(R8LinuxProtectedMapping.Custody a){return Json.obj("descriptor",Integer.toString(a.descriptor()),"address",decimal(a.address()),"mapped_bytes",Long.toString(a.mappedBytes()),"view_observed",a.viewObserved(),"local_view_released",a.localViewReleased(),"local_handle_closed",a.localHandleClosed());}
    private static Map<String,Object> windows(R8WindowsProtectedMapping.HostObservation h){return Json.obj("pid",Long.toString(h.pid()),"generation",h.generation(),"root_identity",h.rootIdentity(),"process_machine",Integer.toString(h.processMachine()),"native_machine",Integer.toString(h.nativeMachine()),"page_bytes",Integer.toString(h.pageBytes()),"allocation_granularity",Integer.toString(h.allocationGranularity()),"owner_sid_sha256",h.ownerSidSha256(),"dep_policy",Integer.toString(h.depPolicy()),"dep_permanent",h.depPermanent(),"actual_entry_points",h.actualEntryPoints());}
    private static Map<String,Object> windows(R8WindowsProtectedMapping.Observation a){return Json.obj("actual_host",windows(a.host()),"handle",decimal(a.handle()),"proof_handle",decimal(a.proofHandle()),"mapped_address",decimal(a.address()),"mapped_bytes",Long.toString(a.mappedBytes()),"allocation_protect",Integer.toString(a.allocationProtect()),"current_protect",Integer.toString(a.currentProtect()),"region_state",Integer.toString(a.regionState()),"region_type",Integer.toString(a.regionType()),"handle_flags",Integer.toString(a.handleFlags()),"proof_flags",Integer.toString(a.proofFlags()),"owner_dacl_sha256",a.ownerDaclSha256(),"shared_backing_identity",a.sharedBackingIdentity());}
    private static Map<String,Object> windows(R8WindowsProtectedMapping.Custody a){
        var target=a.target();
        Map<String,Object> peer=target==null?null:Json.obj("state",target.state(),"root_pid",target.root()==null?null:Long.toString(target.root().pid()),"root_generation",target.root()==null?null:target.root().generation(),"actual_gate_ref",target.gateProof()==null?null:target.gateProof().wire(),"mapping_admission_ref",target.admission()==null?null:target.admission().wire(),"target_view_ref",target.observed()==null?null:target.observed().wire(),"target_retirement_ref",target.retirement()==null?null:target.retirement().wire(),"actual_returned_address",decimal(target.address()),"selected_target_extent",Long.toString(target.mappedBytes()),"target_mapping_invoked",target.mappingInvoked(),"target_unmapping_invoked",target.unmappingInvoked(),"actual_role_assignment_ref",target.freshRole()==null?null:target.freshRole().wire(),"initial_zero_sha256",target.freshHash(),"actual_gated_initialization_publication_ref",target.initializedPublication()==null?null:target.initializedPublication().wire(),"actual_initialized_target_view_ref",target.initializedObservation()==null?null:target.initializedObservation().wire());
        if(peer!=null){
            peer.put("actual_root_accounting_transaction_ref",target.rootAccountingTransaction()==null?null:target.rootAccountingTransaction().wire());
            peer.put("actual_root_accounted_target_view_ref",target.rootAccountingTarget()==null?null:target.rootAccountingTarget().wire());
        }
        return Json.obj("handle",decimal(a.handle()),"proof_handle",decimal(a.proofHandle()),"address",decimal(a.address()),"mapped_bytes",Long.toString(a.mappedBytes()),"view_observed",a.viewObserved(),"local_unmapped",a.localUnmapped(),"handle_closed",a.handleClosed(),"proof_closed",a.proofClosed(),"actual_target_custody",peer);
    }
    private static String zeroSha256(long bytes){
        require(bytes>0,"Actual virgin mapping extent unavailable");
        try{
            MessageDigest digest=MessageDigest.getInstance("SHA-256");byte[] zero=new byte[8192];
            for(long left=bytes;left>0;){int count=(int)Math.min(left,zero.length);digest.update(zero,0,count);left-=count;}
            return HexFormat.of().formatHex(digest.digest());
        }catch(NoSuchAlgorithmException impossible){throw new AssertionError(impossible);}
    }
    private static boolean samePhysical(Physical a,Physical b){return a.identity().equals(b.identity())&&a.address().equals(b.address())&&a.mappedBytes()==b.mappedBytes()&&a.actual().equals(b.actual());}
    private static Map<String,Object> pinWire(R8HostProviders.PinnedFile p){return Json.obj("path",p.path().toString(),"sha256",p.sha256(),"size_bytes",Long.toString(p.sizeBytes()));}
    private static Map<String,Object> hostFacts(R8HostProviders.Bound host){var f=host.prepared.install.facts();return Json.obj("actual_os_build",f.actualOsBuild(),"os_version",f.osVersion(),"sdk_identity",f.sdkIdentity(),"supervisor_vendor",f.supervisorVendor(),"supervisor_version",f.supervisorVersion(),"native_architecture",f.nativeArchitecture().name(),"control_architecture",f.controlArchitecture().name());}
    private static String javaGeneration(){return ProcessHandle.current().info().startInstant().orElseThrow(()->invalid("Actual bootstrap supervisor process generation unavailable")).toString();}
    private static Object decimal(BigInteger value){return value==null?null:value.toString();}
    private static void text(String value){require(value!=null&&!value.isBlank(),"Actual mapping authority identity unavailable");}
    private static AicException invalid(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean ok,String reason){if(!ok)throw invalid(reason);}
}
