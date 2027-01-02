package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Region;
import jdk.incubator.foreign.CLinker;
import jdk.incubator.foreign.FunctionDescriptor;
import jdk.incubator.foreign.MemoryAccess;
import jdk.incubator.foreign.MemoryAddress;
import jdk.incubator.foreign.MemoryLayout;
import jdk.incubator.foreign.MemorySegment;
import jdk.incubator.foreign.ResourceScope;
import jdk.incubator.foreign.SymbolLookup;

import java.io.IOException;
import java.math.BigInteger;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

/** Win64 Java 17 supervisor transport; Job containment is not an effect sandbox by itself. */
final class R8WindowsGuard implements R8ExecutionGuard.Provider {
    private static final String PROVIDER_ID="AIC-HOST-WINDOWS-JOB/1";
    private static final MemoryAddress NULL = MemoryAddress.NULL;
    private static final MemoryLayout I=CLinker.C_INT, J=CLinker.C_LONG_LONG, P=CLinker.C_POINTER, S=CLinker.C_SHORT;
    private static final int JOB_TIME=0x4, ACTIVE_LIMIT=0x8, JOB_MEMORY=0x200, KILL_ON_CLOSE=0x2000;
    private static final int JOB_FLAGS=JOB_TIME|ACTIVE_LIMIT|JOB_MEMORY|KILL_ON_CLOSE;
    private static final int WAIT_OBJECT=0, WAIT_TIMEOUT=258;
    private static final long STOP_NS=5_000_000_000L;

    /** An admitted, actually implemented root/effect/endpoint isolation controller. */
    interface IsolationVerifier {
        IsolationAdmission verifyActual(R8ExecutionGuard.Spec spec,String verifiedAppContainerSid)
                throws R8ExecutionGuard.GuardFailure;
        ArmedIsolation armActual(IsolationAdmission admission,IsolationDomain domain) throws R8ExecutionGuard.GuardFailure;
    }
    interface ArmedIsolation {
        void closeAdmissions() throws R8ExecutionGuard.GuardFailure;
        IsolationSettlement settlementEvidence() throws R8ExecutionGuard.GuardFailure;
        default MappingContinuityObservation observeMappingContinuity(Map<String,Object> selected)throws R8ExecutionGuard.GuardFailure{
            throw new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual mapping-specific isolation observation unavailable",false);
        }
    }
    /** Independently authenticated mapping-specific OS controller evidence, including its original bytes. */
    record MappingContinuityObservation(R8GuardChannel.Ref observation,byte[] observationBytes,
                                        R8GuardChannel.Ref actualControl,byte[] controlBytes){
        MappingContinuityObservation{
            java.util.Objects.requireNonNull(observation);java.util.Objects.requireNonNull(actualControl);
            observationBytes=observationBytes.clone();controlBytes=controlBytes.clone();
            if(observation.sizeBytes()!=observationBytes.length||!observation.sha256().equals(Archive.sha256(observationBytes))
                    ||actualControl.sizeBytes()!=controlBytes.length||!actualControl.sha256().equals(Archive.sha256(controlBytes)))
                throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual mapping continuity evidence digest differs");
        }
        @Override public byte[] observationBytes(){return observationBytes.clone();}
        @Override public byte[] controlBytes(){return controlBytes.clone();}
    }
    record IsolationAdmission(String runId,String operationId,String providerId,String sid,
                              Set<String> effects,Map<String,Object> actualControlEvidence) {
        IsolationAdmission { effects=Set.copyOf(effects);actualControlEvidence=Map.copyOf(actualControlEvidence); }
        boolean exact(R8ExecutionGuard.Spec spec,String expectedSid) {
            return spec.runId().equals(runId)&&spec.operationId().equals(operationId)
                    && PROVIDER_ID.equals(providerId)&&expectedSid.equals(sid)
                    && effects.equals(spec.allowedEffects())&&!actualControlEvidence.isEmpty();
        }
    }
    record IsolationDomain(String runId,String operationId,String providerId,String identity,
                           long pid,long creationTicks,String sid,Path approvedRoot) {}
    /** Physical identity of the guard-created primary thread, tied to its exact root gate. */
    record RootThreadIdentity(long processId,long threadId,long creationTicks,R8GuardChannel.Ref gateEvidence){}
    record CallbackBacking(R8WindowsProtectedMapping mapping,R8NativeLedgerBootstrap.Region region,Ref role,Ref initializedView){
        CallbackBacking{java.util.Objects.requireNonNull(mapping);java.util.Objects.requireNonNull(region);java.util.Objects.requireNonNull(role);java.util.Objects.requireNonNull(initializedView);}
    }
    /** Only the guard that created this particular suspended root can supply its live handle. */
    final class NativeRootGate {
        private final R8ExecutionGuard.Spec spec;private final Born born;private final long creation;private final RunJob run;private final GroupJob group;private final MemoryAddress leaf;private final String sid;
        private final R8GuardActorActivation activation;private final R8ProtectedActorAuthority actorAuthority;private final R8ProtectedActorAuthority.NativeGate proof;
        private final MemoryAddress retainedProcess,retainedThread,retainedRun,retainedGroup,retainedLeaf;
        private final long threadCreation;
        private final R8WindowsFileIdentity.PinnedImage imagePin;
        private volatile R8EvidenceStore.ContentRef sharedImage;
        private volatile R8WindowsFileIdentity.PinnedImage sharedImagePin;
        private volatile R8GuardChannel.Ref sharedImagePinObservation;
        private R8WindowsLoaderPlan loaderPlan;
        private R8GuardChannel.Ref loaderStop;
        private volatile boolean callbackDebugger;
        private Thread callbackDebugThread;
        private volatile boolean nativeExitDebugger;
        private long nativeDebugEvents;
        private Integer nativeLastChanceExceptionCode;
        private long nativeLastChanceExceptionThread;
        private long nativeLastChanceExceptionAddress;
        private volatile Map<String,Object> nativeTerminalEvent=Map.of();
        private boolean nativeRipObserved;
        private R8GuardSupervisor callbackSupervisor;
        private final Map<Long,R8WindowsStartupEndpoint.IdentityCallback> identityCallbacks=new LinkedHashMap<>();
        private final Map<Long,R8WindowsStartupEndpoint.IdentityCallback> callbackPlans=new LinkedHashMap<>();
        private final Map<Long,Long> callbackPlanSites=new LinkedHashMap<>();
        private final Map<Long,CallbackBacking> callbackProviderBackings=new LinkedHashMap<>();
        private final Map<Long,List<CallbackBacking>> callbackTerminalReadBackings=new LinkedHashMap<>();
  private final Map<Long,List<CallbackBacking>> callbackTerminalFrameBackings=new LinkedHashMap<>();
        private final Map<Long,R8NativeServiceTerminalInstallation> callbackTerminalInstallations=new LinkedHashMap<>();
        private final Map<Long,R8LinuxServiceCallback.Controller> callbackControllers=new LinkedHashMap<>();
        private CallbackBacking callbackContextBacking;
        private R8GuardChannel.Ref callbackInstallation;
        private R8WindowsStartupCoordinator.TargetMaterial callbackMaterial;
        private R8WindowsServiceSourceAuthority callbackSourceAuthority;
        private R8WindowsServiceSourceAuthority.Pool callbackSuccessorPool;
        private R8WindowsServiceEffects callbackServiceEffects;
        private R8NativeServiceEvidenceRegistry callbackEvidenceRegistry;
        private long pendingCallbackPid,pendingCallbackTid;
        private int pendingDebugContinueStatus=0x00010002;
        private long loadedImageBase,loadedTeb,stoppedEntry;
        private volatile ArmedIsolation liveIsolation;
        private final java.util.concurrent.locks.ReentrantLock access=new java.util.concurrent.locks.ReentrantLock();private volatile boolean closed,closeFailure,handlesClosed,retainedForLive;
        private NativeRootGate(R8ExecutionGuard.Spec spec,Born born,long creation,RunJob run,GroupJob group,MemoryAddress leaf,String sid,R8GuardActorActivation activation,R8WindowsFileIdentity.PinnedImage imagePin,Map<String,Object> actualGuard)throws R8ExecutionGuard.GuardFailure{
            this.spec=spec;this.born=born;this.creation=creation;this.run=run;this.group=group;this.leaf=leaf;this.sid=sid;this.activation=activation;this.imagePin=java.util.Objects.requireNonNull(imagePin);
            actorAuthority=(R8ProtectedActorAuthority)spec.control().get("actualActorAuthority");List<MemoryAddress> retained=new ArrayList<>();
            try{for(MemoryAddress original:List.of(born.process(),born.thread(),run.job,group.job,leaf))retained.add(duplicateGateHandle(original));}
            catch(RuntimeException|R8ExecutionGuard.GuardFailure error){for(MemoryAddress handle:retained)if(api.i("CloseHandle",handle)==0)run.incomplete=true;throw error;}
            retainedProcess=retained.get(0);retainedThread=retained.get(1);retainedRun=retained.get(2);retainedGroup=retained.get(3);retainedLeaf=retained.get(4);
            try{
                threadCreation=observeInitialThread();
                verifyNativeImage(retainedProcess);
                Map<String,Object> facts=new LinkedHashMap<>(actualGuard);facts.put("retained_same_object_noninheritable_handles",5);
                facts.put("actual_pinned_image_file_id",imagePin.fileId());
                facts.put("actual_pinned_image_sha256",imagePin.sha256());
                facts.put("actual_pinned_image_bytes",Long.toString(imagePin.size()));
                facts.put("actual_process_image_device_path_matches_pin",true);
                facts.put("actual_primary_thread_id",Long.toUnsignedString(born.threadId()));
                facts.put("actual_primary_thread_creation_ticks",Long.toUnsignedString(threadCreation));
                facts.put("actual_primary_thread_owner_pid",Long.toUnsignedString(born.pid()));
                facts.put("actual_primary_thread_live",true);
                proof=activation.gated("SUSPENDED_NATIVE_IMAGE",facts);actorAuthority.attachNativeGateAccess(proof,this);
            }catch(RuntimeException|R8ExecutionGuard.GuardFailure error){for(MemoryAddress handle:retained)if(api.i("CloseHandle",handle)==0)run.incomplete=true;throw error;}
        }
        R8ProtectedActorAuthority.NativeGate proof(){return proof;}
        MemoryAddress duplicateInheritedStandardStream(int descriptor)throws R8ExecutionGuard.GuardFailure{
            access.lock();try{
                if(handlesClosed||processCreation(retainedProcess)!=creation||api.i("WaitForSingleObject",retainedProcess,0)!=WAIT_TIMEOUT
                        ||!member(retainedProcess,retainedRun)||!member(retainedProcess,retainedGroup)||!member(retainedProcess,retainedLeaf))
                    throw fail("Actual inherited standard-stream process custody is unavailable",false);
                MemoryAddress original=born.serviceStream(descriptor);if(!valid(original))throw fail("Actual inherited standard-stream endpoint is unavailable",false);
                return duplicateGateHandle(original);
            }finally{access.unlock();}
        }
        record StandardStreamTransfer(boolean success,int transferred,int nativeError,byte[] returned){
            StandardStreamTransfer{if(returned!=null)returned=returned.clone();}
            @Override public byte[] returned(){return returned==null?null:returned.clone();}
        }
        StandardStreamTransfer readInheritedStandardStream(int descriptor,MemoryAddress retained,int requested)throws R8ExecutionGuard.GuardFailure{
            return transferInheritedStandardStream(descriptor,retained,null,requested,true);
        }
        StandardStreamTransfer writeInheritedStandardStream(int descriptor,MemoryAddress retained,byte[] bytes)throws R8ExecutionGuard.GuardFailure{
            return transferInheritedStandardStream(descriptor,retained,Objects.requireNonNull(bytes).clone(),bytes.length,false);
        }
        private StandardStreamTransfer transferInheritedStandardStream(int descriptor,MemoryAddress retained,byte[] input,int requested,boolean receiving)throws R8ExecutionGuard.GuardFailure{
            if(requested<0||requested>Integer.MAX_VALUE-8||receiving!=(descriptor==0)||!receiving&&descriptor!=1&&descriptor!=2)
                throw fail("Actual inherited standard-stream direction or extent differs",false);
            access.lock();try{
                if(handlesClosed||processCreation(retainedProcess)!=creation||api.i("WaitForSingleObject",retainedProcess,0)!=WAIT_TIMEOUT
                        ||!member(retainedProcess,retainedRun)||!member(retainedProcess,retainedGroup)||!member(retainedProcess,retainedLeaf))
                    throw fail("Actual inherited standard-stream process custody is unavailable",false);
                if(!valid(retained))throw fail("Actual retained standard-stream endpoint is unavailable",false);
                MemoryAddress current=duplicateInheritedStandardStream(descriptor);
                try{if(api.i("CompareObjectHandles",retained,current)==0)throw fail("Actual inherited standard-stream identity changed",false);}
                finally{api.close(current);}
                try(ResourceScope scratch=ResourceScope.newConfinedScope()){
                    MemorySegment data=mem(Math.max(1,requested),scratch),count=mem(4,scratch);
                    if(!receiving&&requested>0)data.asSlice(0,requested).copyFrom(MemorySegment.ofArray(input));
                    int ok=receiving?api.i("ReadFile",retained,data.address(),requested,count.address(),NULL)
                            :api.i("WriteFile",retained,data.address(),requested,count.address(),NULL);
                    int transferred=getI(count,0);if(transferred<0||transferred>requested)throw fail("Actual inherited standard-stream count exceeds its request",true);
                    int error=ok==0?api.i("GetLastError"):0;
                    byte[] returned=receiving&&ok!=0?data.asSlice(0,transferred).toByteArray():null;
                    return new StandardStreamTransfer(ok!=0,transferred,error,returned);
                }
            }finally{access.unlock();}
        }
        boolean retireInheritedStandardStream(MemoryAddress retained){
            access.lock();try{if(!valid(retained))return true;return api.i("CloseHandle",retained)!=0;}catch(RuntimeException failure){return false;}finally{access.unlock();}
        }
        boolean retireConsoleStreams(){return callbackServiceEffects==null||callbackServiceEffects.retireConsoleStreams();}
        void verifyInheritedStandardStream(int descriptor,MemoryAddress retained)throws R8ExecutionGuard.GuardFailure{
            if(!valid(retained))throw fail("Actual retained standard-stream endpoint is unavailable",false);
            MemoryAddress current=duplicateInheritedStandardStream(descriptor);
            try{if(api.i("CompareObjectHandles",retained,current)==0)throw fail("Actual inherited standard-stream identity changed",false);}
            finally{api.close(current);}
        }
        /** Compare the actual process image name against the pre-creation file-handle pin. */
        private void verifyNativeImage(MemoryAddress process)throws R8ExecutionGuard.GuardFailure{
            try { imagePin.verify(); }
            catch(IOException failure){throw fail("Actual pinned native image identity unavailable",false);}
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                int capacity=32768;MemorySegment name=mem(2L*capacity,scope);
                int count=api.i("GetProcessImageFileNameW",process,name.address(),capacity);
                if(count<=0||count>=capacity)throw fail("Actual native process image device path unavailable",false);
                StringBuilder observed=new StringBuilder(count);
                for(int i=0;i<count;i++)observed.append((char)MemoryAccess.getShortAtOffset(name,2L*i));
                if(observed.indexOf("\0")>=0||!imagePin.deviceName().equalsIgnoreCase(observed.toString()))
                    throw fail("Actual native process image differs from the retained executable file",false);
            }
        }
        private long observeInitialThread()throws R8ExecutionGuard.GuardFailure{
            long owner=Integer.toUnsignedLong(api.i("GetProcessIdOfThread",retainedThread));
            long actualId=Integer.toUnsignedLong(api.i("GetThreadId",retainedThread));
            long created=threadCreation(retainedThread);
            if(owner==0||owner!=born.pid()||actualId==0||actualId!=born.threadId()||created==0||api.i("WaitForSingleObject",retainedThread,0)!=WAIT_TIMEOUT)
                throw fail("Actual guard-created primary thread identity or live state unavailable",false);
            return created;
        }
        RootThreadIdentity primaryThread(R8ActorLedger.ActorRecord root)throws R8ExecutionGuard.GuardFailure{
            if(!access.tryLock())throw fail("Actual suspended root already has a protected operation",false);
            try{
                verify(root);
                return new RootThreadIdentity(born.pid(),born.threadId(),threadCreation,proof.evidence());
            }finally{access.unlock();closeIfIdle();}
        }
        <T> T withSuspendedRoot(R8ActorLedger.ActorRecord root,R8WindowsProtectedMapping.SuspendedOperation<T> operation)throws R8ExecutionGuard.GuardFailure{
            if(!access.tryLock())throw fail("Actual suspended root already has a protected mapping operation",false);
            try{verify(root);T result=operation.perform(retainedProcess,proof.evidence());verify(root);return result;}finally{access.unlock();closeIfIdle();}
        }
        /** The independently admitted shared consumer has a second exact image occurrence.
         * Pin that file before release, retaining the handle through live CallPlan observations. */
        void pinAdmittedSharedImage(R8ActorLedger.ActorRecord root,R8GuardSupervisor supervisor,
                                   R8ProtectedNativeManagedPlan.Binding binding,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            withSuspendedRoot(root,(ownedProcess,gate)->{
                check.check();
                Map<String,Object> admission=supervisor.readNativeAdmissionContent(binding.plan().payload());
                if(!"SHARED_LIBRARY_CONSUMER".equals(admission.get("artifact_kind")))return null;
                if(sharedImage!=null||sharedImagePin!=null)throw fail("Actual shared image pin already attempted",false);
                if(!"AIC.NativeAdmission/2".equals(admission.get("schema"))||!binding.plan().identity().equals(admission.get("identity"))||!spec.operationId().equals(binding.plan().operationId()))
                    throw fail("Actual shared image admission identity differs",false);
                var executable=R8EvidenceStore.ContentRef.read(admission.get("executable_or_loader_ref"));
                var artifact=R8EvidenceStore.ContentRef.read(admission.get("artifact_ref"));
                Map<String,Object> runner=supervisor.readNativeAdmissionContent(guarded(R8EvidenceStore.ContentRef.read(admission.get("runner_ref"))));
                Map<String,Object> consumer=supervisor.readNativeAdmissionContent(guarded(R8EvidenceStore.ContentRef.read(admission.get("consumer_ref"))));
                var caller=R8NativeRunnerPreparation.validateLinkEvidence(Json.object(runner.get("native_link_evidence")),executable,binding.grant().target(),
                        binding.plan().identity(),ref->supervisor.readNativeAdmissionContent(guarded(ref)));
                var selected=R8NativeRunnerPreparation.validateSharedConsumer(consumer,caller,artifact,
                        R8EvidenceStore.ContentRef.read(runner.get("abi_witness_plan_ref")),binding.grant().target(),binding.plan().identity(),
                        ref->supervisor.readNativeAdmissionContent(guarded(ref)));
                if(!imagePin.sha256().equals(executable.sha256())||!selected.image().equals(artifact))throw fail("Actual shared consumer or library bytes differ",false);
                R8NativeRunnerPreparation.verifyRuntimeImage(selected,binding.grant().target(),R8Product.ArtifactKind.SHARED_LIBRARY,
                        ref->supervisor.readNativeAdmissionContent(guarded(ref)),ref->supervisor.readNativeArtifactBytes(guarded(ref)),binding.grant().profile(),check);
                Path path=supervisor.nativeAdmissionPath(guarded(artifact));
                try{
                    var pin=R8FileIdentity.pinWindowsExecutable(path,artifact.sha256(),Math.min(binding.grant().profile().cap("per_file_bytes"),artifact.sizeBytes()));
                    if(pin.size()!=artifact.sizeBytes()){
                        if(!pin.closeKnown())throw fail("Actual shared image pin retirement unresolved",true);
                        throw fail("Actual shared image extent differs",false);
                    }
                    sharedImage=artifact;sharedImagePin=pin;
                    sharedImagePinObservation=supervisor.retainMetadata("native-windows-shared-image-pin",Json.obj(
                            "kind","ACTUAL_NATIVE_WINDOWS_SHARED_IMAGE_PIN","identity",binding.plan().identity(),
                            "actual_root_gate_ref",gate.wire(),"actual_root_birth_ref",root.birth().observation().wire(),
                            "actual_native_payload_unstarted",true,"image_ref",artifact.wire(),"image_file_id",pin.fileId(),
                            "image_sha256",pin.sha256(),"image_bytes",Long.toString(pin.size()),"actual_device_path",pin.deviceName(),
                            "actual_no_write_or_delete_sharing",true));
                }catch(IOException failure){throw fail("Actual admitted shared image file pin unavailable",false);}
                return null;
            });
        }
        R8GuardChannel.Ref sharedImagePinEvidence(){return sharedImagePinObservation;}
        R8GuardChannel.Ref actualLoaderStop(){return loaderStop;}
        private boolean selectedIdentityCallbacks(){
            return spec.control().get("actualNativeEffectLease") instanceof R8EffectBroker.Lease lease&&lease.reservation.effects().keySet().stream().anyMatch(effect->R8WindowsStartupEndpoint.SUPPORTED_SERVICE_CALLBACKS.contains(effect.serviceId()));
        }
        boolean callbackDebuggerRetained(){return callbackDebugger;}
        boolean nativeExitDebuggerRetained(){return nativeExitDebugger;}

        private void recordNativeTerminalExit(long pid,long tid,int status){
            Map<String,Object> terminal=new LinkedHashMap<>();
            terminal.put("source","WaitForDebugEvent/EXIT_PROCESS_DEBUG_EVENT");
            terminal.put("process_id",Long.toUnsignedString(pid));terminal.put("thread_id",Long.toUnsignedString(tid));
            terminal.put("native_status",Integer.toUnsignedString(status));terminal.put("debug_event_ordinal",Long.toString(nativeDebugEvents));
            terminal.put("process_creation_ticks",Long.toUnsignedString(creation));terminal.put("actual_root_gate_ref",proof.evidence().wire());
            terminal.put("actual_image_sha256",imagePin.sha256());
            if(nativeRipObserved){terminal.put("kind","UNKNOWN");terminal.put("reason","Windows RIP_EVENT preceded process exit");}
            else if(nativeLastChanceExceptionCode!=null&&nativeLastChanceExceptionCode==status){
                terminal.put("kind","EXCEPTION");terminal.put("exception_code",Integer.toUnsignedString(nativeLastChanceExceptionCode));
                terminal.put("exception_thread_id",Long.toUnsignedString(nativeLastChanceExceptionThread));
                terminal.put("exception_address",Long.toUnsignedString(nativeLastChanceExceptionAddress));
                terminal.put("exception_first_chance",false);
            }else if(nativeLastChanceExceptionCode==null){terminal.put("kind","NORMAL_EXIT");}
            else{terminal.put("kind","UNKNOWN");terminal.put("reason","Last-chance exception code and actual process exit status differ");}
            if("UNKNOWN".equals(terminal.get("kind")))run.incomplete=true;
            nativeTerminalEvent=Map.copyOf(terminal);
        }

        /** Consume actual post-entry debug events without interpreting a raw process status as an exit cause. */
        void observeNativeExitEvents()throws R8ExecutionGuard.GuardFailure{
            if(!nativeExitDebugger)return;
            if(!access.tryLock())throw fail("Actual Windows native exit event observation is busy",true);
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                if(processCreation(retainedProcess)!=creation)throw fail("Actual Windows terminal event process generation differs",true);
                MemorySegment event=mem(176,scope);
                long allowance=((R8Policy.Grant)spec.control().get("grant")).profile().cap("record_count");
                while(true){
                    event.fill((byte)0);
                    if(api.i("WaitForDebugEvent",event.address(),0)==0){if(api.i("GetLastError")==121)return;throw fail("Actual Windows terminal debug-event observation unavailable",true);}
                    long pid=Integer.toUnsignedLong(getI(event,4)),tid=Integer.toUnsignedLong(getI(event,8));
                    int code=getI(event,0),continueStatus=0x00010002;boolean unrecognized=false;
                    if(pid!=born.pid()||tid==0)throw fail("Unadmitted Windows process or thread appeared in terminal debug stream",true);
                    if(nativeDebugEvents>=allowance){
                        if(code==1)continueStatus=0x80010001;
                        else if(code==3||code==6){MemoryAddress file=getP(event,16);if(valid(file))api.ok("CloseHandle",file);}
                        nativeTerminalEvent=Map.of("kind","UNKNOWN","source","WaitForDebugEvent","reason","Actual Windows debug-event allowance exhausted","debug_events",Long.toString(nativeDebugEvents),"unrecorded_event_code",code);
                        run.incomplete=true;api.ok("ContinueDebugEvent",(int)pid,(int)tid,continueStatus);
                        throw fail("Actual Windows debug-event allowance exhausted",true);
                    }
                    nativeDebugEvents++;
                    if(code==1){
                        int exceptionCode=getI(event,16);long address=getP(event,32).toRawLongValue();boolean firstChance=getI(event,168)==1;
                        continueStatus=0x80010001;
                        if(!firstChance){
                            nativeLastChanceExceptionCode=exceptionCode;nativeLastChanceExceptionThread=tid;nativeLastChanceExceptionAddress=address;
                        }
                    }else if(code==5){
                        recordNativeTerminalExit(pid,tid,getI(event,16));
                    }else if(code==3){
                        MemoryAddress file=getP(event,16);if(valid(file))api.ok("CloseHandle",file);
                    }else if(code==6){
                        MemoryAddress file=getP(event,16);if(valid(file))api.ok("CloseHandle",file);
                    }else if(code==9){
                        nativeRipObserved=true;
                        run.incomplete=true;
                        nativeTerminalEvent=Map.of("kind","UNKNOWN","source","WaitForDebugEvent/RIP_EVENT","reason","Windows process died outside the system debugger","error_code",Integer.toUnsignedString(getI(event,16)),"error_type",Integer.toUnsignedString(getI(event,20)),"debug_event_ordinal",Long.toString(nativeDebugEvents));
                    }else if(code<4||code>9){
                        nativeTerminalEvent=Map.of("kind","UNKNOWN","source","WaitForDebugEvent","reason","Unrecognized actual Windows debug event","debug_event_code",code,"debug_event_ordinal",Long.toString(nativeDebugEvents));
                        run.incomplete=true;unrecognized=true;
                    }
                    api.ok("ContinueDebugEvent",(int)pid,(int)tid,continueStatus);
                    if(unrecognized)throw fail("Unrecognized actual Windows debug event",true);
                    if(code==5)return;
                }
            }catch(RuntimeException failure){throw fail("Actual Windows native terminal event observation unresolved",true);}
            finally{access.unlock();}
        }

        Map<String,Object> nativeTerminalEvidence(int observedExitCode){
            Map<String,Object> observed=nativeTerminalEvent;
            if(observed.isEmpty())return Map.of("kind","UNKNOWN","source","WaitForSingleObject/GetExitCodeProcess","native_status",Integer.toUnsignedString(observedExitCode),"reason","No actual Windows EXIT_PROCESS_DEBUG_EVENT was observed");
            if(!Integer.toUnsignedString(observedExitCode).equals(observed.get("native_status")))return Map.of("kind","UNKNOWN","source",Objects.toString(observed.get("source"),"WaitForDebugEvent"),"native_status",Integer.toUnsignedString(observedExitCode),"reason","Actual process handle status differs from observed EXIT_PROCESS_DEBUG_EVENT","event",observed);
            return observed;
        }

        /** Run the approved Windows loader only. The actual PE entry is stopped before its
         * first instruction. The debugger remains attached to observe the actual terminal event. */
        void stopAtNativeEntry(R8WindowsLoaderPlan plan,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            if(loaderPlan!=null||loaderStop!=null||liveIsolation==null)throw fail("Actual Windows loader gate is not armed or was already attempted",false);
            loaderPlan=java.util.Objects.requireNonNull(plan);
            if(!access.tryLock())throw fail("Actual Windows loader gate already in use",false);
            boolean eventPending=false,detached=false,entryArmed=false;
            long eventPid=0,eventTid=0,imageBase=0,entry=0,teb=0,initialBreakpoint=0;
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                verify(proof.root());check.check();
                int targetMachine=machineCode(text(spec.control(),"expectedProcessMachine"));
                int hostMachine=machineCode(text(spec.control(),"hostNativeMachine"));
                R8Product.Target target=((R8Policy.Grant)spec.control().get("grant")).target();
                if(target!=R8Product.Target.T_WX&&target!=R8Product.Target.T_WA)throw fail("Actual Windows native target is outside the installed controller",false);
                int grantedMachine=target==R8Product.Target.T_WX?0x8664:0xaa64;
                if(targetMachine!=hostMachine||targetMachine!=grantedMachine)throw fail("Actual Windows native debugger host and target architecture differ",false);
                ContextLayout layout=ContextLayout.forMachine(targetMachine);
                // Win64 DEBUG_EVENT has the same pointer-width layout on x64 and ARM64.
                MemorySegment event=mem(176,scope);
                MemorySegment context=MemorySegment.allocateNative(layout.bytes(),16,scope).fill((byte)0);
                long recordLimit=((R8Policy.Grant)spec.control().get("grant")).profile().cap("record_count");
                for(long ordinal=0;ordinal<recordLimit;ordinal++){
                    check.check();event.fill((byte)0);
                    if(api.i("WaitForDebugEvent",event.address(),25)==0){
                        if(api.i("GetLastError")==121){ordinal--;continue;}
                        throw fail("Actual Windows loader debug event unavailable",true);
                    }
                    eventPending=true;eventPid=Integer.toUnsignedLong(getI(event,4));eventTid=Integer.toUnsignedLong(getI(event,8));
                    int code=getI(event,0);
                    if(eventPid!=born.pid()||eventTid!=born.threadId())throw fail("Unadmitted process or thread observed during guarded loader initialization",true);
                    if(code==3){ // CREATE_PROCESS_DEBUG_EVENT: no payload has executed.
                        if(entryArmed)throw fail("Repeated actual Windows loader process creation",true);
                        MemoryAddress file=getP(event,16),process=getP(event,24),thread=getP(event,32);
                        try {
                            if(!valid(file)||!imagePin.matchesDebugHandle(file)||api.i("CompareObjectHandles",process,retainedProcess)==0||api.i("CompareObjectHandles",thread,retainedThread)==0)
                                throw fail("Actual Windows debug process image or retained actor differs",true);
                            imageBase=getP(event,40).toRawLongValue();teb=getP(event,56).toRawLongValue();entry=Math.addExact(imageBase,plan.entry());
                            if(imageBase<=0||teb<=0||entry<=0||!plan.rootHash().equals(imagePin.sha256()))throw fail("Actual Windows debug image base or entry unavailable",true);
                            ImagePage page=imagePage(retainedProcess,BigInteger.valueOf(entry));
                            if(page.state()!=0x1000||page.type()!=0x1000000||!page.allocation().equals(BigInteger.valueOf(imageBase))||!Set.of(0x10,0x20).contains(page.protection())||!imagePin.deviceName().equalsIgnoreCase(mappedImageName(retainedProcess,BigInteger.valueOf(entry))))throw fail("Actual PE entry is outside exact pinned executable mapping",true);
                        }finally{if(valid(file))api.ok("CloseHandle",file);}
                        // Preserve image code. Reserve one architecture-native execution break;
                        // no borrowed or preexisting physical debug state is accepted.
                        getDebugContext(context,layout);requireNoDebugBreakpoints(context,layout);installEntryBreakpoint(context,layout,entry);
                        api.ok("SetThreadContext",retainedThread,context.address());getDebugContext(context,layout);
                        if(!entryBreakpointMatches(context,layout,entry))throw fail("Actual native entry execution breakpoint readback differs",true);
                        entryArmed=true;
                        api.ok("ContinueDebugEvent",(int)eventPid,(int)eventTid,0x00010002);eventPending=false;
                        if(api.i("ResumeThread",retainedThread)!=1)throw fail("Actual loader-only primary resume count differs",true);
                        continue;
                    }
                    if(!entryArmed)throw fail("Actual loader event precedes selected process admission",true);
                    if(code==6){ // LOAD_DLL_DEBUG_EVENT: validate before allowing loader execution.
                        MemoryAddress source=getP(event,16);
                        try{if(!valid(source))throw fail("Actual loader DLL file handle unavailable",true);plan.observe(source,getP(event,24).toRawLongValue());}
                        finally{if(valid(source))api.ok("CloseHandle",source);}
                    }else if(code==1){
                        int exception=getI(event,16);long address=getP(event,32).toRawLongValue();boolean first=getI(event,168)==1;
                        if(exception==0x80000003&&first&&initialBreakpoint==0&&address>0&&plan.trustedInitialBreakpoint(mappedImageName(retainedProcess,BigInteger.valueOf(address)))){
                            getDebugContext(context,layout);
                            if(!entryBreakpointMatches(context,layout,entry))throw fail("Actual loader execution breakpoint was lost before payload entry",true);
                            initialBreakpoint=address;
                        }else if(exception==0x80000004&&first&&address==entry&&initialBreakpoint>0){
                            // The execution breakpoint is reported before execution of the PE entry.
                            getDebugContext(context,layout);
                            if(instructionPointer(context,layout)!=entry||!entryBreakpointMatches(context,layout,entry)||!entryBreakpointHit(context,layout))throw fail("Actual entry debug trap register identity differs",true);
                            if(api.i("SuspendThread",retainedThread)!=0)throw fail("Actual stopped primary thread cannot be exclusively re-suspended",true);
                            clearEntryBreakpoint(context,layout);
                            api.ok("SetThreadContext",retainedThread,context.address());getDebugContext(context,layout);
                            if(instructionPointer(context,layout)!=entry||entryBreakpointMatches(context,layout,entry))throw fail("Actual entry execution breakpoint retirement differs",true);
                            api.ok("ContinueDebugEvent",(int)eventPid,(int)eventTid,0x00010002);eventPending=false;
                            boolean keepCallbacks=selectedIdentityCallbacks();
                            MemorySegment debugger=mem(4,scope);api.ok("CheckRemoteDebuggerPresent",retainedProcess,debugger.address());
                            if(getI(debugger,0)==0)throw fail("Actual loader debugger custody readback differs",true);
                            if(keepCallbacks){callbackDebugger=true;callbackDebugThread=Thread.currentThread();}
                            else{nativeExitDebugger=true;}
                            nativeDebugEvents=Math.addExact(ordinal,1);
                            verify(proof.root());getDebugContext(context,layout);
                            if(instructionPointer(context,layout)!=entry)throw fail("Actual payload entry was no longer suspended at the approved boundary",true);
                            loaderStop=plan.stopped(proof.evidence(),proof.root(),imageBase,entry,teb,born.threadId(),initialBreakpoint,detached);
                            loadedImageBase=imageBase;loadedTeb=teb;stoppedEntry=entry;return;
                        }else throw fail("Unadmitted exception or breakpoint before guarded native entry",true);
                    }else throw fail("Unadmitted Windows debug event before guarded native entry: "+code,true);
                    api.ok("ContinueDebugEvent",(int)eventPid,(int)eventTid,0x00010002);eventPending=false;
                }
                throw fail("Actual loader debug event record allowance exhausted",true);
            }catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure failure){
                // Do not allow a rejected DLL/exception to continue. Terminate under
                // the exact Job constraints first, then release the terminating event.
                if(!detached)try{
                    if(api.i("TerminateProcess",retainedProcess,1)==0)run.incomplete=true;
                    else{
                        if(eventPending)api.ok("ContinueDebugEvent",(int)eventPid,(int)eventTid,0x00010002);
                        api.ok("DebugActiveProcessStop",(int)born.pid());callbackDebugger=false;nativeExitDebugger=false;
                    }
                }catch(RuntimeException|R8ExecutionGuard.GuardFailure stop){run.incomplete=true;failure.addSuppressed(stop);}
                var refused=fail("Actual protected Windows loader startup unavailable: "+failure.getMessage(),true);refused.addSuppressed(failure);throw refused;
            }finally{access.unlock();closeIfIdle();}
        }
        private void getDebugContext(MemorySegment context,ContextLayout layout)throws R8ExecutionGuard.GuardFailure{
            context.fill((byte)0);setI(context,layout.flagsOffset(),layout.debugFlags());
            api.ok("GetThreadContext",retainedThread,context.address());
            if((getI(context,layout.flagsOffset())&layout.debugFlags())!=layout.debugFlags())throw fail("Actual native loader control and debug context unavailable",true);
        }
        private void requireNoDebugBreakpoints(MemorySegment context,ContextLayout layout)throws R8ExecutionGuard.GuardFailure{
            if(layout.machine()==0x8664){
                for(int offset:new int[]{72,80,88,96})if(getJ(context,offset)!=0)throw fail("Unexpected preexisting physical debug breakpoint",true);
                if((getJ(context,112)&0xffff00ffL)!=0)throw fail("Unexpected preexisting physical debug control",true);
                return;
            }
            for(int index=0;index<8;index++)if(getI(context,layout.breakpointControlOffset()+4*index)!=0||getJ(context,layout.breakpointValueOffset()+8*index)!=0)
                throw fail("Unexpected preexisting ARM64 physical debug breakpoint",true);
            for(int index=0;index<2;index++)if(getI(context,0x378+4*index)!=0||getJ(context,0x380+8*index)!=0)
                throw fail("Unexpected preexisting ARM64 physical watchpoint",true);
        }
        private void installEntryBreakpoint(MemorySegment context,ContextLayout layout,long entry)throws R8ExecutionGuard.GuardFailure{
            if(layout.machine()==0x8664){setJ(context,72,entry);setJ(context,112,getJ(context,112)|1);return;}
            if((entry&3)!=0)throw fail("Actual ARM64 PE entry is not instruction aligned",true);
            setJ(context,layout.breakpointValueOffset(),entry);
            setI(context,layout.breakpointControlOffset(),0x1e5);
        }
        private boolean entryBreakpointMatches(MemorySegment context,ContextLayout layout,long entry){
            return layout.machine()==0x8664?getJ(context,72)==entry&&(getJ(context,112)&0xffff00ffL)==1
                    :getJ(context,layout.breakpointValueOffset())==entry&&getI(context,layout.breakpointControlOffset())==0x1e5;
        }
        private boolean entryBreakpointHit(MemorySegment context,ContextLayout layout){return layout.machine()==0x8664?(getJ(context,104)&1)!=0:true;}
        private void clearEntryBreakpoint(MemorySegment context,ContextLayout layout){
            if(layout.machine()==0x8664){setJ(context,72,0);setJ(context,104,getJ(context,104)&~15L);setJ(context,112,getJ(context,112)&~1L);return;}
            setI(context,layout.breakpointControlOffset(),0);setJ(context,layout.breakpointValueOffset(),0);
        }
        private long instructionPointer(MemorySegment context,ContextLayout layout){return getJ(context,layout.instructionPointerOffset());}

        /** Exact existing debugger ownership and the already-observed immutable callback symbols. */
        Ref installIdentityCallbackTraps(R8ActorLedger.ActorRecord root,R8GuardSupervisor supervisor,Map<Long,R8WindowsStartupEndpoint.IdentityCallback> selected,
  Map<Long,CallbackBacking> providerBackings,Map<Long,List<CallbackBacking>> terminalBackings,Map<Long,List<CallbackBacking>> terminalFrameBackings,
                R8WindowsStartupCoordinator.TargetMaterial material,R8WindowsServiceSourceAuthority.Pool successorPool,
                R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            var terminal=material.serviceTerminals();
            if(!callbackDebugger||callbackDebugThread!=Thread.currentThread()||callbackInstallation!=null||selected.isEmpty()||!identityCallbacks.isEmpty()||liveIsolation==null)
                throw fail("Actual Windows held callback debugger/installation unavailable",false);
            if(material.scope().gate()!=this||!material.scope().root().equals(root)||material.scope().local().preallocation().supervisor()!=supervisor)throw fail("Actual held callback material is outside the original Windows root",false);
            return withSuspendedRoot(root,(process,gate)->{
                check.check();supervisor.verifyControllerNativeProof(terminal.actualPublication());
                Map<Long,R8WindowsServiceTerminalBootstrap.Installed> registrations=new TreeMap<>();for(var registered:terminal.installed()){
                    if(!R8WindowsStartupEndpoint.SUPPORTED_SERVICE_CALLBACKS.contains(registered.service().serviceId())||registrations.putIfAbsent(registered.service().sourceSite(),registered)!=null)throw fail("Actual Windows selected callback provider population differs",false);
                }
  if(!registrations.keySet().equals(selected.keySet())||!registrations.keySet().equals(providerBackings.keySet())||!registrations.keySet().equals(terminalBackings.keySet())||!registrations.keySet().equals(terminalFrameBackings.keySet()))throw fail("Actual Windows callback registration/linked/backing population differs",false);
                Map<Long,R8NativeServiceTerminalInstallation> terminalInstallations=new TreeMap<>();
                for(var installation:terminal.serviceInstallations()){
                    long sourceSite=installation.site().source().numericId();
                    if(!R8WindowsStartupEndpoint.SUPPORTED_SERVICE_CALLBACKS.contains(installation.site().source().service())||terminalInstallations.putIfAbsent(sourceSite,installation)!=null)
                        throw fail("Actual Windows common service-terminal installation population differs",false);
                }
                if(!terminalInstallations.keySet().equals(registrations.keySet()))throw fail("Actual Windows common service-terminal installation sites differ",false);
                var terminalPreallocation=material.scope().local().preallocation().serviceTerminals();
                long directoryGate=material.memory().publication().directoryAddress()
                        .add(BigInteger.valueOf(R8NativeSidecars.fieldOffset("MemoryDirectoryPrefix","directory_lock"))).longValueExact();
                for(var registered:registrations.entrySet()){
                    var installation=terminalInstallations.get(registered.getKey());
                    var slots=terminalPreallocation.slots();int ordinal=slots.indexOf(registered.getValue().slot());
                    if(ordinal<0)throw fail("Actual Windows common service-terminal provider slot is unregistered",false);
                    var providerTable=terminalPreallocation.providers();
                    var providerRow=new R8NativeLedgerBootstrap.Region(providerTable.region().allocation(),
                            providerTable.region().address().add(BigInteger.valueOf(Math.multiplyExact((long)ordinal,providerTable.stride()))),providerTable.stride());
                    if(!installation.site().equals(registered.getValue().indexSite())
                            ||!installation.physicalRegistration().equals(registered.getValue().actualRegistration())
                            ||!installation.providerRow().equals(providerRow)
                            ||installation.directoryGeneration()!=terminalPreallocation.directoryGeneration()
                            ||installation.directoryGate()!=directoryGate
                            ||installation.providerImage().length!=providerRow.bytes()
                            ||!Arrays.equals(installation.providerImage(),readLoaderMemory(process,providerRow.address().longValueExact(),Math.toIntExact(providerRow.bytes()))))
                        throw fail("Actual Windows common service-terminal installation differs from the guarded published provider row",false);
                }
                var pre=material.scope().local().preallocation();var worker=material.receipts().worker();var runtime=material.runtime().publication().roots().get(worker);var contextBacking=pre.runtime().workerBackings().stream().filter(item->item.worker().equals(worker)).findFirst().orElseThrow(()->fail("Actual callback worker context backing unavailable",false)).runtimeContext();
                var publication=material.runtime().publication().observed();supervisor.verifyControllerNativeProof(publication);List<Ref> contextViews=new ArrayList<>();
                for(Object value:Json.array(supervisor.readNativeAdmissionContent(publication).get("initialized_target_views"))){Ref ref=Ref.read(value);supervisor.verifyControllerNativeProof(ref);if(contextBacking.allocation().receipt().wire().equals(supervisor.readNativeAdmissionContent(ref).get("allocation_ref")))contextViews.add(ref);}
                if(runtime==null||!runtime.context().equals(contextBacking.region().address())||contextViews.size()!=1)throw fail("Actual Windows callback runtime context initialized view differs",false);
                pre.heap().verifyWindowsTargetView(pre.heap().reservationFor(contextBacking.allocation()),contextViews.get(0),proof);
                callbackContextBacking=new CallbackBacking(contextBacking.mapping(),contextBacking.region(),contextBacking.roleAssignment(),contextViews.get(0));
                var layout=ContextLayout.forMachine(machineCode(text(spec.control(),"expectedProcessMachine")));int capacity=layout.machine()==0x8664?4:8;
                List<Long> addresses=new ArrayList<>();Map<Long,byte[]> codeByAddress=new LinkedHashMap<>();List<Map<String,Object>> observed=new ArrayList<>();
                for(var registration:registrations.entrySet()){
                    check.check();var callback=selected.get(registration.getKey());supervisor.verifyControllerNativeProof(callback.observation());supervisor.verifyControllerNativeProof(registration.getValue().actualRegistration());
                    var backing=providerBackings.get(registration.getKey());if(!backing.region().equals(registration.getValue().actualProviderRoot())||!backing.initializedView().equals(registration.getValue().actualProviderRootView()))throw fail("Actual Windows callback provider protected backing differs",false);
                    pre.heap().verifyWindowsTargetView(pre.heap().reservationFor(backing.region().allocation()),backing.initializedView(),proof);
                    List<CallbackBacking> terminalAccess=terminalBackings.get(registration.getKey());if(terminalAccess.size()!=4)throw fail("Actual Windows callback terminal readback population differs",false);
                    var selectedSlot=registration.getValue().slot();Set<R8NativeLedgerBootstrap.Region> expectedReadRegions=Set.of(pre.serviceTerminals().directory(),pre.serviceTerminals().providers().region(),selectedSlot.tickets().region(),selectedSlot.receipts().region());
                    Set<R8NativeLedgerBootstrap.Region> actualReadRegions=terminalAccess.stream().map(CallbackBacking::region).collect(java.util.stream.Collectors.toSet());
                    if(expectedReadRegions.size()!=4||actualReadRegions.size()!=4||!actualReadRegions.equals(expectedReadRegions))throw fail("Actual Windows callback directory/provider/ticket/receipt read regions differ from the installed site",false);
                    for(CallbackBacking table:terminalAccess){
                        if(!table.region().allocation().equals(material.scope().local().preallocation().serviceTerminals().allocation())
                                ||!table.role().equals(material.scope().local().preallocation().serviceTerminals().role())
                                ||!table.initializedView().equals(terminal.initializedTargetView()))throw fail("Actual Windows callback terminal readback ancestry differs",false);
                        pre.heap().verifyWindowsTargetView(pre.heap().reservationFor(table.region().allocation()),table.initializedView(),proof);
                    }
  List<CallbackBacking> terminalFrames=terminalFrameBackings.get(registration.getKey());
  Set<R8LinuxServiceRuntimeRoot.Role> frameRoles=Set.of(R8LinuxServiceRuntimeRoot.Role.CONTROL_FRAME,R8LinuxServiceRuntimeRoot.Role.CONTROL_BITMAP,R8LinuxServiceRuntimeRoot.Role.EVIDENCE_FRAME,R8LinuxServiceRuntimeRoot.Role.EVIDENCE_BITMAP,R8LinuxServiceRuntimeRoot.Role.CARRIER_FRAME,R8LinuxServiceRuntimeRoot.Role.CARRIER_BITMAP);
  Map<R8LinuxServiceRuntimeRoot.Role,R8LinuxServiceRuntimeRoot.Backing> expectedFrames=registration.getValue().indexHeader().entrySet().stream().filter(entry->frameRoles.contains(entry.getKey())).collect(java.util.stream.Collectors.toMap(Map.Entry::getKey,Map.Entry::getValue));
  Set<R8NativeLedgerBootstrap.Region> expectedFrameRegions=expectedFrames.values().stream().map(R8LinuxServiceRuntimeRoot.Backing::region).collect(java.util.stream.Collectors.toSet());
  Set<R8NativeLedgerBootstrap.Region> actualFrameRegions=terminalFrames.stream().map(CallbackBacking::region).collect(java.util.stream.Collectors.toSet());
  if(terminalFrames.size()!=frameRoles.size()||expectedFrameRegions.size()!=frameRoles.size()||actualFrameRegions.size()!=frameRoles.size()||!actualFrameRegions.equals(expectedFrameRegions))throw fail("Actual Windows callback terminal frame backing population differs",false);
  for(CallbackBacking frame:terminalFrames)pre.heap().verifyWindowsTargetView(pre.heap().reservationFor(frame.region().allocation()),frame.initializedView(),proof);
                    var proof=supervisor.readNativeAdmissionContent(registration.getValue().actualRegistration());var linked=supervisor.readNativeAdmissionContent(callback.observation());long address=callback.address();
                    if(!callback.observation().wire().equals(proof.get("actual_linked_callback_ref"))||!gate.wire().equals(linked.get("actual_root_gate_ref"))||!Long.toString(registration.getKey()).equals(linked.get("source_site"))||!Long.toString(address).equals(linked.get("actual_callback_address"))||address!=callback.bound().placement().function()||address==stoppedEntry)throw fail("Actual Windows registered callback linked proof differs",false);
                    byte[] priorCode=codeByAddress.putIfAbsent(address,callback.code());if(priorCode!=null&&!Arrays.equals(priorCode,callback.code()))throw fail("Actual shared callback entry has conflicting linked code",false);
                    int breakpointSlot=addresses.indexOf(address);if(breakpointSlot<0){breakpointSlot=addresses.size();addresses.add(address);}
                    byte[] physical=readLoaderMemory(process,address,callback.code().length);if(!Arrays.equals(physical,callback.code())||!imagePin.deviceName().equalsIgnoreCase(mappedImageName(process,BigInteger.valueOf(address))))throw fail("Actual Windows callback code or pinned image changed before installation",false);
                    observed.add(Json.obj("source_site",Long.toString(registration.getKey()),"actual_callback_linked_ref",callback.observation().wire(),"actual_provider_registration_ref",registration.getValue().actualRegistration().wire(),"actual_callback_address",Long.toString(address),"actual_breakpoint_slot",breakpointSlot,"actual_code_sha256",Archive.sha256(physical)));
                }
                if(addresses.size()>capacity)throw fail("Actual finite physical Windows callback breakpoint slots unavailable for unique linked entries",false);
                try(ResourceScope scratch=ResourceScope.newConfinedScope()){
                    MemorySegment debugger=mem(4,scratch);api.ok("CheckRemoteDebuggerPresent",retainedProcess,debugger.address());if(getI(debugger,0)==0)throw fail("Actual Windows callback debugger was detached",false);
                    MemorySegment context=MemorySegment.allocateNative(layout.bytes(),16,scratch);getDebugContext(context,layout);requireNoDebugBreakpoints(context,layout);
                    if(instructionPointer(context,layout)!=stoppedEntry)throw fail("Actual Windows callback installation lost held PE entry",false);
                    for(int i=0;i<addresses.size();i++)installCallbackBreakpoint(context,layout,i,addresses.get(i));api.ok("SetThreadContext",retainedThread,context.address());getDebugContext(context,layout);
                    if(instructionPointer(context,layout)!=stoppedEntry||!callbackBreakpointsMatch(context,layout,addresses))throw fail("Actual Windows callback execution breakpoint readback differs",true);
                    for(var callback:selected.values())if(!Arrays.equals(readLoaderMemory(process,callback.address(),callback.code().length),callback.code()))throw fail("Actual Windows callback immutable code changed during breakpoint installation",true);
                }
                // Bind only the held, observed callback to the generic typed terminal controller.
  var lease=(R8EffectBroker.Lease)spec.control().get("actualNativeEffectLease");if(lease==null)throw fail("Actual Windows typed callback native effect lease unavailable",false);
  R8NativeServiceEvidenceRegistry registry=new R8NativeServiceEvidenceRegistry(supervisor,material.scope().local().preallocation().binding(),material.scope().local().preallocation().lease());
  R8WindowsServiceEffects effects=new R8WindowsServiceEffects(material,lease,registry,check);
  long serviceDeadline=Math.addExact(System.nanoTime(),Math.multiplyExact(spec.wallMs(),1_000_000L));
  var rootRuntime=java.util.Objects.requireNonNull(material.runtime().publication().roots().get(material.receipts().worker()),"Actual Windows service worker root unavailable");
  R8WindowsServiceSourceAuthority authority=new R8WindowsServiceSourceAuthority(material,lease,registry,effects,material.memory(),material.runtime(),rootRuntime,successorPool,serviceDeadline);
  for(var entry:registrations.entrySet()){long site=entry.getKey();var callback=selected.get(site);long address=callback.address(),plan=callback.bound().placement().plan().address();identityCallbacks.putIfAbsent(address,callback);if(callbackPlans.putIfAbsent(plan,callback)!=null||callbackPlanSites.putIfAbsent(plan,site)!=null)throw fail("Actual Windows callback immutable plan address is ambiguous",false);callbackProviderBackings.put(site,providerBackings.get(site));callbackTerminalReadBackings.put(site,terminalBackings.get(site));callbackTerminalFrameBackings.put(site,terminalFrameBackings.get(site));callbackTerminalInstallations.put(site,terminalInstallations.get(site));
      R8LinuxServiceCallback.Controller controller=new R8LinuxServiceCallback.Controller(R8NativeServiceTerminalContext.fromWindows(material),lease,registry,effects,terminalInstallations.get(site),callback.bound(),authority,serviceDeadline);
      if(callbackControllers.putIfAbsent(site,controller)!=null)throw fail("Actual Windows typed callback controller repeated",false);
  }callbackSupervisor=supervisor;callbackMaterial=material;callbackEvidenceRegistry=registry;callbackServiceEffects=effects;callbackSourceAuthority=authority;callbackSuccessorPool=successorPool;
                callbackInstallation=supervisor.retainMetadata("windows-native-identity-callback-trap-installation",Json.obj("kind","ACTUAL_WINDOWS_NATIVE_IDENTITY_CALLBACK_TRAP_INSTALLATION","identity",supervisor.nativeAdmissionScope().identity(),"lease_id",lease.id,"actual_root_gate_ref",gate.wire(),"actual_root_birth_ref",root.birth().observation().wire(),"actual_loader_stop_ref",loaderStop.wire(),"actual_terminal_directory_ref",terminal.actualPublication().wire(),"actual_common_service_terminal_installations",terminalInstallations.values().stream().map(entry->Json.obj("source_site",Long.toString(entry.site().source().numericId()),"actual_physical_registration_ref",entry.physicalRegistration().wire(),"provider_row_address",entry.providerRow().address().toString(),"provider_row_bytes",Long.toString(entry.providerRow().bytes()),"directory_generation",Long.toString(entry.directoryGeneration()),"directory_gate",Long.toString(entry.directoryGate()),"provider_image_sha256",Archive.sha256(entry.providerImage()))).toList(),"actual_primary_thread_id",Long.toString(born.threadId()),"actual_breakpoint_readbacks",observed,"actual_debugger_retained",true,"actual_payload_unstarted",true,"actual_dispatch_handler_installed",true,"actual_generic_controller_sites",callbackControllers.keySet().stream().map(value->Long.toString(value)).toList()));
                return callbackInstallation;
            });
        }
        private void installCallbackBreakpoint(MemorySegment context,ContextLayout layout,int slot,long address)throws R8ExecutionGuard.GuardFailure{
            if(layout.machine()==0x8664){setJ(context,72+8*slot,address);setJ(context,112,getJ(context,112)|(1L<<(2*slot)));return;}
            if((address&3)!=0)throw fail("Actual ARM64 callback entry is not instruction aligned",false);
            setJ(context,layout.breakpointValueOffset()+8*slot,address);setI(context,layout.breakpointControlOffset()+4*slot,0x1e5);
        }
        private boolean callbackBreakpointsMatch(MemorySegment context,ContextLayout layout,List<Long> addresses){
            if(layout.machine()==0x8664){long expected=0;for(int i=0;i<4;i++){long address=i<addresses.size()?addresses.get(i):0;if(getJ(context,72+8*i)!=address)return false;if(address!=0)expected|=1L<<(2*i);}return (getJ(context,112)&0xffff00ffL)==expected;}
            for(int i=0;i<8;i++){long address=i<addresses.size()?addresses.get(i):0;if(getJ(context,layout.breakpointValueOffset()+8*i)!=address||getI(context,layout.breakpointControlOffset()+4*i)!=(address==0?0:0x1e5))return false;}
            return true;
        }
        private void clearCallbackBreakpoints(MemorySegment context,ContextLayout layout){
            if(layout.machine()==0x8664){for(int i=0;i<4;i++)setJ(context,72+8*i,0);setJ(context,104,getJ(context,104)&~15L);setJ(context,112,getJ(context,112)&~0xffff00ffL);return;}
            for(int i=0;i<8;i++){setI(context,layout.breakpointControlOffset()+4*i,0);setJ(context,layout.breakpointValueOffset()+8*i,0);}
        }

        private List<CallbackBacking> actualCallbackBackings(R8WindowsStartupCoordinator.TargetMaterial material,
                CallbackBacking provider,CallbackBacking context,List<CallbackBacking> terminalReads,List<CallbackBacking> terminalFrames,
                R8WindowsServiceSourceAuthority.Pool successorPool,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            var pre=material.scope().local().preallocation();Set<R8NativeLedgerBootstrap.Allocation> required=new LinkedHashSet<>();
            required.add(provider.region().allocation());required.add(context.region().allocation());
            terminalReads.forEach(backing->required.add(backing.region().allocation()));terminalFrames.forEach(backing->required.add(backing.region().allocation()));
            required.add(successorPool.backing().allocation());required.add(pre.serviceTerminals().allocation());
            required.addAll(pre.memory().roles().keySet());required.addAll(pre.runtime().roles().keySet());
            if(pre.arena()==null)throw fail("Actual Windows callback has no initialized D20 arena custody",true);
            required.addAll(pre.arena().roles().keySet());
            var ledger=pre.receiptBacking().ledger();required.add(ledger.allocation());
            Map<R8NativeLedgerBootstrap.Allocation,R8WindowsProtectedMapping> mappings=new LinkedHashMap<>(pre.allocator().additional());
            for(var slot:pre.memory().slots())mappings.putIfAbsent(slot.allocation(),slot.mapping());
            for(var backing:pre.runtime().backings())mappings.putIfAbsent(backing.allocation(),backing.mapping());
            mappings.putIfAbsent(pre.serviceTerminals().allocation(),pre.serviceTerminals().mapping());
            var ledgerMapping=((R8NativeMappedLedgerFactory.WindowsView)ledger.localView()).actual();
            R8WindowsProtectedMapping previous=mappings.put(ledger.allocation(),ledgerMapping);
            if(previous!=null&&previous!=ledgerMapping)throw fail("Actual Windows callback ledger mapping identity is ambiguous",true);
            Map<R8NativeLedgerBootstrap.Allocation,CallbackBacking> result=new LinkedHashMap<>();
            for(var allocation:required){
                check.check();R8WindowsProtectedMapping mapping=mappings.get(allocation);
                if(mapping==null||!mapping.localAllocation().equals(allocation))throw fail("Actual Windows callback source or terminal allocation has no exact retained mapping",true);
                Ref role=mapping.callbackRoleAssignment(),view=mapping.callbackInitializedView();
                pre.heap().verifyWindowsTargetView(pre.heap().reservationFor(allocation),view,proof);
                Region region=new Region(allocation,allocation.base(),allocation.mappedBytes());
                if(result.putIfAbsent(allocation,new CallbackBacking(mapping,region,role,view))!=null)throw fail("Actual Windows callback allocation backing repeated",true);
            }
            return List.copyOf(result.values());
        }

        /** Consume only an actual debugger event. Capture uses the retained private ABI/frame contract;
         * a caller-supplied address or ticket cannot authorize the native effect. */
        private void continueHeldNonCallbackDebugEvent(MemorySegment event)throws R8ExecutionGuard.GuardFailure{
            long pid=pendingCallbackPid,tid=pendingCallbackTid;int code=getI(event,0),status=0x00010002;boolean unrecognized=false;
            if(pid!=born.pid()||tid==0)throw fail("Unadmitted process or thread appeared in retained Windows callback debugger",true);
            if(code==1){
                status=0x80010001;
                int exceptionCode=getI(event,16);long address=getP(event,32).toRawLongValue();boolean firstChance=getI(event,168)==1;
                if(!firstChance){nativeLastChanceExceptionCode=exceptionCode;nativeLastChanceExceptionThread=tid;nativeLastChanceExceptionAddress=address;}
            }else if(code==5){
                recordNativeTerminalExit(pid,tid,getI(event,16));
            }else if(code==3){
                MemoryAddress file=getP(event,16);if(valid(file))api.ok("CloseHandle",file);
            }else if(code==6){
                MemoryAddress file=getP(event,16);if(valid(file))api.ok("CloseHandle",file);
            }else if(code==9){
                nativeRipObserved=true;run.incomplete=true;
                nativeTerminalEvent=Map.of("kind","UNKNOWN","source","WaitForDebugEvent/RIP_EVENT","reason","Windows process died outside the system debugger","error_code",Integer.toUnsignedString(getI(event,16)),"error_type",Integer.toUnsignedString(getI(event,20)),"debug_event_ordinal",Long.toString(nativeDebugEvents));
            }else if(code<1||code>9){
                run.incomplete=true;unrecognized=true;
                nativeTerminalEvent=Map.of("kind","UNKNOWN","source","WaitForDebugEvent","reason","Unrecognized actual Windows debug event","debug_event_code",code,"debug_event_ordinal",Long.toString(nativeDebugEvents));
            }
            pendingDebugContinueStatus=status;
            api.ok("ContinueDebugEvent",(int)pid,(int)tid,status);
            pendingCallbackPid=0;pendingCallbackTid=0;pendingDebugContinueStatus=0x00010002;
            if(unrecognized)throw fail("Unrecognized actual Windows callback debug event",true);
        }
        void captureStoppedIdentityCallback(R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            if(!callbackDebugger||callbackDebugThread!=Thread.currentThread()||callbackInstallation==null||callbackSupervisor==null||callbackMaterial==null||pendingCallbackPid!=0)throw fail("Actual Windows callback debugger/dispatch custody unavailable",true);
            if(!access.tryLock())throw fail("Actual Windows callback mapping observation busy",true);
            boolean callbackContinued=false;
            try(ResourceScope scratch=ResourceScope.newConfinedScope()){
                MemorySegment event=mem(176,scratch);if(api.i("WaitForDebugEvent",event.address(),0)==0){if(api.i("GetLastError")==121)return;throw fail("Actual retained Windows callback debug event unavailable",true);}
                pendingCallbackPid=Integer.toUnsignedLong(getI(event,4));pendingCallbackTid=Integer.toUnsignedLong(getI(event,8));int eventCode=getI(event,0);
                pendingDebugContinueStatus=eventCode==1?0x80010001:0x00010002;nativeDebugEvents=Math.incrementExact(nativeDebugEvents);
                long allowance=((R8Policy.Grant)spec.control().get("grant")).profile().cap("record_count");long at=getP(event,32).toRawLongValue();
                boolean selectedCallback=eventCode==1&&getI(event,16)==0x80000004&&getI(event,168)==1&&pendingCallbackPid==born.pid()&&pendingCallbackTid==born.threadId()&&identityCallbacks.containsKey(at);
                if(nativeDebugEvents>allowance){
                    run.incomplete=true;pendingDebugContinueStatus=eventCode==1?0x80010001:0x00010002;
                    if(eventCode==3||eventCode==6){MemoryAddress file=getP(event,16);if(valid(file))api.ok("CloseHandle",file);}
                    nativeTerminalEvent=Map.of("kind","UNKNOWN","source","WaitForDebugEvent","reason","Actual Windows callback debug-event allowance exhausted","debug_events",Long.toString(nativeDebugEvents-1),"unrecorded_event_code",eventCode);
                    throw fail("Actual Windows callback debug-event allowance exhausted",true);
                }
                if(!selectedCallback){continueHeldNonCallbackDebugEvent(event);return;}
                var live=actorAuthority.liveWindowsRoot(spec.operationId());verifyLive(live);
                var layout=ContextLayout.forMachine(machineCode(text(spec.control(),"expectedProcessMachine")));MemorySegment context=MemorySegment.allocateNative(layout.bytes(),16,scratch).fill((byte)0);
                setI(context,layout.flagsOffset(),layout.debugFlags()|2);api.ok("GetThreadContext",retainedThread,context.address());
                List<Long> all=new ArrayList<>(identityCallbacks.keySet());if(instructionPointer(context,layout)!=at||!callbackBreakpointsMatch(context,layout,all)||layout.machine()==0x8664&&(getJ(context,104)&(1L<<all.indexOf(at)))==0)throw fail("Actual Windows callback stopped PC or breakpoint registers differ",true);
                long ctx,plan,args,result,continuation,sp=getJ(context,layout.stackPointerOffset());
                if(layout.machine()==0x8664){ctx=getJ(context,128);plan=getJ(context,136);args=getJ(context,184);result=getJ(context,192);continuation=readLoaderWord(retainedProcess,sp);}else{ctx=getJ(context,8);plan=getJ(context,16);args=getJ(context,24);result=getJ(context,32);continuation=getJ(context,248);}
                var callback=callbackPlans.get(plan);Long sourceSite=callbackPlanSites.get(plan);if(callback==null||sourceSite==null||callback.address()!=at)throw fail("Actual Windows callback plan is not bound to this stopped entry",true);
                var terminalInstallation=callbackTerminalInstallations.get(sourceSite);
                if(terminalInstallation==null)throw fail("Actual Windows callback has no exact common service-terminal installation",true);
                requireCallbackContinuation(layout,at,continuation);
                CallbackBacking providerBacking=callbackProviderBackings.get(sourceSite);if(providerBacking==null||callbackContextBacking==null)throw fail("Actual callback stopped frame backing unavailable",true);
                Ref providerBefore=callbackContinuity(providerBacking,live,check),contextBefore=callbackContinuity(callbackContextBacking,live,check);
                var placement=callback.bound().placement();verifyCallbackImage(at,callback.code(),placement.plan(),check);
  List<CallbackBacking> terminalReadBackings=callbackTerminalReadBackings.get(sourceSite),terminalFrames=callbackTerminalFrameBackings.get(sourceSite);
  if(terminalReadBackings==null||terminalFrames==null||terminalFrames.size()!=6)throw fail("Actual Windows callback ticket/receipt or typed terminal frame backing unavailable",true);
                if(callbackSuccessorPool==null||callbackSourceAuthority==null)throw fail("Actual Windows typed callback source or successor pool authority unavailable",true);
                List<CallbackBacking> memoryBackings=actualCallbackBackings(callbackMaterial,providerBacking,callbackContextBacking,terminalReadBackings,terminalFrames,callbackSuccessorPool,check);
                List<R8LinuxLinkMeter.CallbackRegion> callbackRanges=new ArrayList<>(List.of(placement.context(),placement.plan(),placement.arguments(),placement.argumentBitmap(),placement.result(),placement.resultBitmap()).stream()
                        .map(region->new R8LinuxLinkMeter.CallbackRegion(region.address(),region.extent())).toList());
                memoryBackings.stream().map(backing->new R8LinuxLinkMeter.CallbackRegion(backing.region().address().longValueExact(),backing.region().bytes())).forEach(callbackRanges::add);
                R8LinuxServiceCallback.Controller controller=callbackControllers.get(sourceSite);if(controller==null)throw fail("Actual Windows callback has no generic typed controller for this site",true);
                var selectedSlot=callbackMaterial.scope().local().preallocation().serviceTerminals().slots().stream()
                        .filter(slot->slot.site().sourceSite()==terminalInstallation.site().source().numericId()).toList();
                if(selectedSlot.size()!=1)throw fail("Actual Windows callback writable ticket/receipt slot is absent or ambiguous",true);
                var slot=selectedSlot.get(0);
                List<R8LinuxLinkMeter.CallbackRegion> callbackWritable=new ArrayList<>(controller.writable());callbackWritable.addAll(List.of(
                        new R8LinuxLinkMeter.CallbackRegion(placement.result().address(),placement.result().extent()),
                        new R8LinuxLinkMeter.CallbackRegion(placement.resultBitmap().address(),placement.resultBitmap().extent()),
                        new R8LinuxLinkMeter.CallbackRegion(terminalInstallation.providerRow().address().longValueExact(),terminalInstallation.providerRow().bytes()),
                        new R8LinuxLinkMeter.CallbackRegion(terminalInstallation.directoryGate(),Integer.BYTES),
                        new R8LinuxLinkMeter.CallbackRegion(slot.tickets().region().address().longValueExact(),slot.tickets().region().bytes()),
                        new R8LinuxLinkMeter.CallbackRegion(slot.receipts().region().address().longValueExact(),slot.receipts().region().bytes())));
                R8LinuxLinkMeter.CallbackAccess callbackMemory=callbackMemory(memoryBackings,callbackRanges,callbackWritable,
                        new R8LinuxLinkMeter.CallbackRegion(placement.plan().address(),placement.plan().extent()),callback.bound().immutablePlan(),at,callback.code(),placement.plan(),live,check,callbackSourceAuthority);
                byte[] providerRow=readStoppedWords(callbackMemory,terminalInstallation.providerRow().address().longValueExact(),Math.toIntExact(terminalInstallation.providerRow().bytes()));
                if(!Arrays.equals(providerRow,terminalInstallation.providerImage()))throw fail("Actual Windows callback provider row changed after common installation",true);
                var captured=R8LinuxServiceCallback.capture(callback.bound(),at,ctx,plan,args,result,callbackMemory::read);
                if(terminalInstallation.site().source().numericId()!=captured.sourceSite())throw fail("Actual Windows callback source differs from its common service-terminal installation",true);
                Ref providerAfter=callbackContinuity(providerBacking,live,check),contextAfter=callbackContinuity(callbackContextBacking,live,check);
                Ref ticket=captureIdentityTicket(live,captured,callbackMemory,check);
                Ref capture=callbackSupervisor.retainMetadata("windows-native-identity-callback-capture",Json.obj("kind","ACTUAL_WINDOWS_NATIVE_IDENTITY_CALLBACK_CAPTURE","identity",callbackSupervisor.nativeAdmissionScope().identity(),"actual_root_gate_ref",proof.evidence().wire(),"actual_callback_installation_ref",callbackInstallation.wire(),"actual_common_terminal_provider_registration_ref",terminalInstallation.physicalRegistration().wire(),"actual_common_terminal_provider_row_address",terminalInstallation.providerRow().address().toString(),"actual_common_terminal_provider_row_sha256",Archive.sha256(providerRow),"actual_linked_callback_ref",callback.observation().wire(),"actual_resume_ref",live.resume().wire(),"source_site",Long.toString(captured.sourceSite()),"actual_debug_pid",Long.toString(pendingCallbackPid),"actual_debug_tid",Long.toString(pendingCallbackTid),"actual_callback_address",Long.toString(at),"actual_return_address",Long.toString(continuation),"actual_stack_pointer",Long.toString(sp),"actual_callback_arguments",captured.arguments().entrySet().stream().map(e->Json.obj("word",e.getKey(),"value",Long.toUnsignedString(e.getValue()))).toList(),"actual_result_frame_sha256",Archive.sha256(captured.originalResult()),"actual_result_bitmap_sha256",Archive.sha256(captured.originalBitmap()),"actual_ticket_readback_ref",ticket==null?null:ticket.wire(),"actual_provider_mapping_before_ref",providerBefore.wire(),"actual_provider_mapping_after_ref",providerAfter.wire(),"actual_runtime_context_mapping_before_ref",contextBefore.wire(),"actual_runtime_context_mapping_after_ref",contextAfter.wire(),"actual_typed_ticket_dispatched",false));
                R8WindowsIdentitySourceAuthority.Admission sourceAdmission=null;
                if(captured.phase()==R8LinuxStreamServiceIssuer.RESERVE){
                    var serviceSite=callbackMaterial.scope().local().preallocation().startupSources().services().get(captured.sourceSite());
                    if(serviceSite==null)throw fail("Actual Windows stopped callback site is absent from retained service sources",true);
                    if("file.identity.observe".equals(serviceSite.service())){
                    var lease=(R8EffectBroker.Lease)spec.control().get("actualNativeEffectLease");
                    sourceAdmission=new R8WindowsIdentitySourceAuthority(callbackMaterial,(charge,address,bytes)->readIdentitySource(live,charge,address,bytes,check),check).observe(captured,lease,capture);
                    callbackSupervisor.verifyControllerNativeProof(sourceAdmission.evidence());
                    capture=callbackSupervisor.retainMetadata("windows-native-identity-callback-admission-link",Json.obj(
                            "kind","ACTUAL_WINDOWS_NATIVE_IDENTITY_CALLBACK_ADMISSION_LINK",
                            "identity",callbackSupervisor.nativeAdmissionScope().identity(),
                            "lease_id",callbackMaterial.scope().local().preallocation().lease().leaseId(),
                            "source_site",Long.toString(captured.sourceSite()),
                            "actual_callback_capture_ref",capture.wire(),
                            "actual_source_admission_ref",sourceAdmission.evidence().wire(),
                            "actual_service_site_identity",sourceAdmission.siteIdentity(),
                            "actual_typed_ir_ref",sourceAdmission.typedIr().wire(),
                            "actual_service_binding_ref",sourceAdmission.serviceBinding().wire(),
                            "actual_effect_id",sourceAdmission.effectId(),
                            "actual_resource_id",sourceAdmission.resourceId(),
                            "actual_actor_id",Long.toString(sourceAdmission.actor()),
                            "actual_actor_generation",Long.toString(sourceAdmission.actorGeneration()),
                            "actual_actor_scope",Long.toString(sourceAdmission.scope()),
                            "actual_worker_id",Long.toString(sourceAdmission.worker()),
                            "actual_worker_generation",Long.toString(sourceAdmission.workerGeneration()),
                            "actual_semantic_sequence",Long.toString(sourceAdmission.semanticSequence()),
                            "actual_admission_ordinal",Long.toString(sourceAdmission.admissionOrdinal()),
                            "actual_outcome_reservation_id",Long.toString(sourceAdmission.outcomeReservation()),
                            "actual_outcome_sequence",Long.toString(sourceAdmission.outcomeSequence()),
                            "actual_root_descriptor",Long.toString(sourceAdmission.rootDescriptor()),
                            "actual_rooted_path_admission_ref",sourceAdmission.rootedPathAdmission().evidence().wire(),
                            "actual_effect_token",Long.toString(sourceAdmission.effectToken()),
                            "actual_rooted_identity_installation_ref",sourceAdmission.rootedIdentityInstallation().wire(),
                            "actual_ticket_readback_ref",ticket==null?null:ticket.wire(),
                            "actual_effect_started",false,
                            "actual_typed_ticket_dispatched",false));
                    }else if(!R8WindowsStartupEndpoint.SUPPORTED_SERVICE_CALLBACKS.contains(serviceSite.service())){
                        throw fail("Actual Windows stopped callback service route remains fail-closed",true);
                    }
                }
                if(sourceAdmission!=null)callbackSourceAuthority.bindWindowsAdmission(sourceAdmission);
                R8LinuxLinkMeter.CallbackResult response=controller.invoke(new R8LinuxLinkMeter.CallbackEntry(at,continuation,sp,ctx,plan,args,result,Map.of()),callbackMemory);
                if(response.status()!=0)throw fail("Actual Windows typed callback returned a non-success ABI status",true);
                callbackSupervisor.verifyControllerNativeProof(response.actualTerminal());
                Map<String,Object> publicationBody=callbackSupervisor.readNativeAdmissionContent(response.actualTerminal());
                if(!"ACTUAL_LINUX_NATIVE_SERVICE_CALLBACK_RESPONSE".equals(publicationBody.get("kind"))
                        ||!Long.toString(captured.sourceSite()).equals(publicationBody.get("source_site"))
                        ||!Boolean.TRUE.equals(publicationBody.get("actual_publication_readback_verified")))
                    throw fail("Actual Windows generic callback result publication evidence differs",true);
                Ref terminalProof=Ref.read(publicationBody.get("actual_phase_ref"));callbackSupervisor.verifyControllerNativeProof(terminalProof);
                Map<String,Object> terminalBody=callbackSupervisor.readNativeAdmissionContent(terminalProof);
                if(!"ACTUAL_LINUX_NATIVE_SERVICE_TERMINAL_COMMIT".equals(terminalBody.get("kind")))throw fail("Actual Windows callback lacks a committed typed terminal",true);
                var published=R8LinuxServiceCallback.capture(callback.bound(),at,ctx,plan,args,result,callbackMemory::read);
                if(published.sourceSite()!=captured.sourceSite()||published.phase()!=captured.phase()||!published.arguments().equals(captured.arguments()))throw fail("Actual Windows callback typed dispatch changed its captured source or phase",true);
                byte[] resultImage=published.originalResult(),resultBitmap=published.originalBitmap();
                callbackSupervisor.verifyControllerNativeProof(response.actualTerminal());
                MemorySegment returnContext=MemorySegment.allocateNative(layout.bytes(),16,scratch).fill((byte)0);
                setI(returnContext,layout.flagsOffset(),layout.debugFlags()|2);api.ok("GetThreadContext",retainedThread,returnContext.address());
                if((getI(returnContext,layout.flagsOffset())&(layout.debugFlags()|2))!=(layout.debugFlags()|2)||instructionPointer(returnContext,layout)!=at
                        ||!callbackBreakpointsMatch(returnContext,layout,all)||layout.machine()==0x8664&&(getJ(returnContext,104)&(1L<<all.indexOf(at)))==0)
                    throw fail("Actual Windows callback stop changed before ABI return",true);
                if(layout.machine()==0x8664){
                    if(getJ(returnContext,layout.stackPointerOffset())!=sp||readLoaderWord(retainedProcess,sp)!=continuation)throw fail("Actual Windows callback x64 return address or stack changed",true);
                    setJ(returnContext,120,response.status());setJ(returnContext,layout.stackPointerOffset(),Math.addExact(sp,Long.BYTES));setJ(returnContext,layout.instructionPointerOffset(),continuation);
                    setJ(returnContext,104,getJ(returnContext,104)&~(1L<<all.indexOf(at)));
                }else{
                    if(getJ(returnContext,layout.stackPointerOffset())!=sp||getJ(returnContext,248)!=continuation)throw fail("Actual Windows callback ARM64 link or stack changed",true);
                    setJ(returnContext,8,response.status());setJ(returnContext,layout.instructionPointerOffset(),continuation);
                }
                Ref ready=callbackSupervisor.retainMetadata("windows-native-typed-callback-ready-to-return",Json.obj(
                        "kind","ACTUAL_WINDOWS_TYPED_CALLBACK_READY_TO_RETURN","identity",callbackSupervisor.nativeAdmissionScope().identity(),
                        "lease_id",callbackMaterial.scope().local().preallocation().lease().leaseId(),"source_site",Long.toString(captured.sourceSite()),
                        "actual_callback_capture_ref",capture.wire(),"actual_ticket_readback_ref",ticket==null?null:ticket.wire(),
                        "actual_callback_response_ref",response.actualTerminal().wire(),"actual_terminal_commit_ref",terminalProof.wire(),"actual_result_status",response.status(),
                        "actual_result_frame_sha256",Archive.sha256(resultImage),"actual_result_bitmap_sha256",Archive.sha256(resultBitmap),
                        "actual_callback_address",Long.toString(at),"actual_return_address",Long.toString(continuation),
                        "actual_stack_before",Long.toUnsignedString(sp),"actual_stack_after",Long.toUnsignedString(layout.machine()==0x8664?Math.addExact(sp,Long.BYTES):sp),
                        "actual_abi_return_register",layout.machine()==0x8664?"RAX":"X0","actual_abi_return_value",response.status(),
                        "actual_source_admission_ref",sourceAdmission==null?null:sourceAdmission.evidence().wire(),"actual_typed_ticket_dispatched",true,"actual_debug_event_held",true));
                api.ok("SetThreadContext",retainedThread,returnContext.address());
                MemorySegment readback=MemorySegment.allocateNative(layout.bytes(),16,scratch).fill((byte)0);setI(readback,layout.flagsOffset(),layout.debugFlags()|2);api.ok("GetThreadContext",retainedThread,readback.address());
                long expectedStack=layout.machine()==0x8664?Math.addExact(sp,Long.BYTES):sp;
                long actualReturn=layout.machine()==0x8664?getJ(readback,120):getJ(readback,8);
                if((getI(readback,layout.flagsOffset())&(layout.debugFlags()|2))!=(layout.debugFlags()|2)
                        ||instructionPointer(readback,layout)!=continuation||getJ(readback,layout.stackPointerOffset())!=expectedStack||actualReturn!=response.status()
                        ||!callbackBreakpointsMatch(readback,layout,all)||layout.machine()==0x8664&&(getJ(readback,104)&(1L<<all.indexOf(at)))!=0)
                    throw fail("Actual Windows callback ABI return context readback differs",true);
                if(layout.machine()==0x8664){
                    for(int offset:new int[]{128,136,144,160,168,176,184,192,200,208,216,224,232,240})
                        if(getJ(returnContext,offset)!=getJ(readback,offset))throw fail("Actual Windows x64 callback changed an unselected return register",true);
                }else{
                    for(int offset=16;offset<=248;offset+=8)if(getJ(returnContext,offset)!=getJ(readback,offset))throw fail("Actual Windows ARM64 callback changed an unselected return register",true);
                }
                byte[] contextImage=readback.toByteArray();
                Ref armed=callbackSupervisor.retainMetadata("windows-native-typed-callback-return-context",Json.obj(
                        "kind","ACTUAL_WINDOWS_TYPED_CALLBACK_RETURN_CONTEXT_READBACK","identity",callbackSupervisor.nativeAdmissionScope().identity(),
                        "lease_id",callbackMaterial.scope().local().preallocation().lease().leaseId(),"actual_ready_ref",ready.wire(),
                        "actual_terminal_commit_ref",terminalProof.wire(),"actual_callback_response_ref",response.actualTerminal().wire(),"actual_context_bytes_sha256",Archive.sha256(contextImage),
                        "actual_return_address",Long.toString(continuation),"actual_stack_pointer",Long.toString(expectedStack),
                        "actual_return_value",actualReturn,"actual_debug_breakpoint_population",all.stream().map(value->Long.toString(value)).toList(),
                        "actual_return_context_readback_verified",true,"actual_debug_event_held",true));
                long continuedPid=pendingCallbackPid,continuedTid=pendingCallbackTid;
                api.ok("ContinueDebugEvent",(int)continuedPid,(int)continuedTid,0x00010002);callbackContinued=true;pendingCallbackPid=0;pendingCallbackTid=0;
                callbackSupervisor.retainMetadata("windows-native-typed-callback-continued",Json.obj(
                        "kind","ACTUAL_WINDOWS_TYPED_CALLBACK_CONTINUED","identity",callbackSupervisor.nativeAdmissionScope().identity(),
                        "lease_id",callbackMaterial.scope().local().preallocation().lease().leaseId(),"actual_ready_ref",ready.wire(),
                        "actual_return_context_ref",armed.wire(),"actual_terminal_commit_ref",terminalProof.wire(),"actual_callback_response_ref",response.actualTerminal().wire(),
                        "actual_debug_pid",Long.toString(continuedPid),"actual_debug_tid",Long.toString(continuedTid),
                        "actual_continue_status","DBG_CONTINUE","actual_continue_debug_event_succeeded",true));
            }catch(IOException|RuntimeException failure){if(callbackContinued)run.incomplete=true;var unresolved=fail("Actual Windows protected callback dispatch or ABI return unresolved",true);unresolved.addSuppressed(failure);throw unresolved;}
            finally{access.unlock();}
        }
        private R8WindowsIdentitySourceAuthority.Observed readIdentitySource(R8ProtectedActorAuthority.LiveWindowsRoot live,long charge,long address,int bytes,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            if(pendingCallbackPid!=born.pid()||pendingCallbackTid!=born.threadId()||!access.isHeldByCurrentThread()||bytes<=0||address<=0)throw fail("Actual identity source is not protected by the held callback stop",true);
            var pre=callbackMaterial.scope().local().preallocation();var mappings=new LinkedHashMap<>(pre.allocator().additional());
            var ledger=pre.receiptBacking().ledger();var local=(R8NativeMappedLedgerFactory.WindowsView)ledger.localView();mappings.put(ledger.allocation(),local.actual());
            var selected=mappings.entrySet().stream().filter(e->e.getKey().charge()==charge&&BigInteger.valueOf(address).compareTo(e.getKey().base())>=0&&BigInteger.valueOf(address).add(BigInteger.valueOf(bytes)).compareTo(e.getKey().base().add(BigInteger.valueOf(e.getKey().mappedBytes())))<=0).toList();
            if(selected.size()!=1)throw fail("Actual identity source has no unique charged retained mapping",true);
            var item=selected.get(0);var region=new R8NativeLedgerBootstrap.Region(item.getKey(),BigInteger.valueOf(address),bytes);
            Ref before=item.getValue().retainIdentitySourceContinuity(pre.heap(),callbackSupervisor,region,live,check);byte[] raw=readStoppedWords(address,bytes,check);
            Ref after=item.getValue().retainIdentitySourceContinuity(pre.heap(),callbackSupervisor,region,live,check);if(!Arrays.equals(raw,readStoppedWords(address,bytes,check)))throw fail("Actual stopped identity source changed across continuity observation",true);
            Ref evidence=callbackSupervisor.retainMetadata("windows-native-identity-source-region",Json.obj("kind","ACTUAL_WINDOWS_NATIVE_IDENTITY_SOURCE_REGION_READBACK","identity",pre.binding().plan().identity(),"lease_id",pre.lease().leaseId(),"allocation_ref",item.getKey().receipt().wire(),"address",Long.toString(address),"extent",Integer.toString(bytes),"actual_bytes_sha256",Archive.sha256(raw),"actual_mapping_continuity_before_ref",before.wire(),"actual_mapping_continuity_after_ref",after.wire()));return new R8WindowsIdentitySourceAuthority.Observed(raw,evidence);
        }
        private boolean coveredByOneBacking(List<CallbackBacking> backings,long address,int bytes){
            return bytes>0&&backings.stream().filter(backing->{long base=backing.region().address().longValueExact();long extent=backing.region().bytes();return address>=base&&bytes<=extent&&address-base<=extent-bytes;}).count()==1;
        }
        private R8LinuxLinkMeter.CallbackAccess callbackMemory(List<CallbackBacking> backings,List<R8LinuxLinkMeter.CallbackRegion> ranges,
                List<R8LinuxLinkMeter.CallbackRegion> writable,R8LinuxLinkMeter.CallbackRegion immutablePlan,byte[] expectedPlan,
                long callbackAddress,byte[] callbackCode,R8LinuxServiceCallback.Region planRegion,
                R8ProtectedActorAuthority.LiveWindowsRoot live,R8SymbolJson.Checkpoint check,R8WindowsServiceSourceAuthority sourceAuthority)throws R8ExecutionGuard.GuardFailure{
            List<CallbackBacking> admittedBackings=List.copyOf(backings);
            if(pendingCallbackPid!=born.pid()||pendingCallbackTid!=born.threadId()||!access.isHeldByCurrentThread()||admittedBackings.isEmpty()||ranges.isEmpty()||writable.isEmpty()
                    ||expectedPlan.length!=immutablePlan.bytes()
                    ||ranges.stream().anyMatch(region->!coveredByOneBacking(admittedBackings,region.address(),Math.toIntExact(region.bytes()))&&!immutablePlan.contains(region.address(),Math.toIntExact(region.bytes())))
                    ||writable.stream().anyMatch(region->ranges.stream().noneMatch(allowed->allowed.contains(region.address(),Math.toIntExact(region.bytes())))
                            ||!coveredByOneBacking(admittedBackings,region.address(),Math.toIntExact(region.bytes()))))throw fail("Actual Windows callback memory authority is outside the retained runtime and provider frames",true);
            List<R8LinuxLinkMeter.CallbackRegion> admitted=List.copyOf(ranges),writeAdmitted=List.copyOf(writable);
            return new R8LinuxLinkMeter.CallbackAccess(){
                private void requireRange(long address,int bytes)throws IOException{
                    if(pendingCallbackPid!=born.pid()||pendingCallbackTid!=born.threadId()||!access.isHeldByCurrentThread()||bytes<=0
                            ||admitted.stream().noneMatch(region->region.contains(address,bytes)))throw new IOException("Actual Windows callback memory request escaped its registered frames");
                }
                private CallbackBacking protectedBacking(long address,int bytes)throws IOException{
                    List<CallbackBacking> selected=admittedBackings.stream().filter(backing->{long base=backing.region().address().longValue();long extent=backing.region().bytes();return address>=base&&bytes>0&&bytes<=extent&&address-base<=extent-bytes;}).toList();
                    if(selected.size()!=1)throw new IOException("Actual Windows callback request has no unique retained protected backing");
                    return selected.get(0);
                }
                private void writeProvenStorage(Ref proof,long address,byte[] expected,byte[] update,boolean diagnostic)throws IOException{
                    java.util.Objects.requireNonNull(proof);java.util.Objects.requireNonNull(expected);java.util.Objects.requireNonNull(update);requireRange(address,expected.length);
                    if(expected.length==0||update.length!=expected.length)throw new IOException("Actual Windows proven storage write extent differs");
                    if(diagnostic)sourceAuthority.verifyDiagnosticStorageWrite(proof,address,update.length);else sourceAuthority.verifyTerminalStorageWrite(proof,address,update.length);
                    try{
                        callbackSupervisor.verifyControllerNativeProof(proof);CallbackBacking backing=protectedBacking(address,expected.length);
                        check.check();Ref before=callbackContinuity(backing,live,check);byte[] initial=readLoaderMemory(retainedProcess,address,expected.length);
                        if(!Arrays.equals(initial,expected))throw new IOException("Actual Windows proven storage changed before publication");
                        try(ResourceScope scratch=ResourceScope.newConfinedScope()){
                            MemorySegment data=mem(update.length,scratch),count=mem(8,scratch);data.copyFrom(MemorySegment.ofArray(update));
                            api.ok("WriteProcessMemory",retainedProcess,MemoryAddress.ofLong(address),data.address(),(long)update.length,count.address());
                            if(getJ(count,0)!=update.length)throw new IOException("Actual Windows proven storage write was partial");
                        }
                        check.check();byte[] first=readLoaderMemory(retainedProcess,address,update.length),second=readLoaderMemory(retainedProcess,address,update.length);
                        Ref after=callbackContinuity(backing,live,check);
                        if(!Arrays.equals(first,update)||!Arrays.equals(second,update))throw new IOException("Actual Windows proven storage readback differs");
                        callbackSupervisor.verifyControllerNativeProof(before);callbackSupervisor.verifyControllerNativeProof(after);
                    }catch(IOException failure){throw failure;}catch(R8ExecutionGuard.GuardFailure|RuntimeException failure){throw new IOException("Actual Windows proven storage publication unresolved",failure);}
                }
                @Override public byte[] read(long address,int bytes)throws IOException{
                    requireRange(address,bytes);
                    if(immutablePlan.contains(address,bytes)){
                        int offset=Math.toIntExact(address-immutablePlan.address());
                        try{
                            check.check();verifyCallbackImage(callbackAddress,callbackCode,planRegion,check);byte[] first=readLoaderMemory(retainedProcess,address,bytes);
                            byte[] second=readLoaderMemory(retainedProcess,address,bytes);verifyCallbackImage(callbackAddress,callbackCode,planRegion,check);
                            if(!Arrays.equals(first,second)||!Arrays.equals(first,Arrays.copyOfRange(expectedPlan,offset,Math.addExact(offset,bytes))))throw new IOException("Actual immutable Windows callback plan changed across readback");
                            return first;
                        }catch(IOException failure){throw failure;}catch(R8ExecutionGuard.GuardFailure|RuntimeException failure){throw new IOException("Actual Windows callback image plan readback unavailable",failure);}
                    }
                    try{
                        CallbackBacking backing=protectedBacking(address,bytes);check.check();Ref before=callbackContinuity(backing,live,check);byte[] first=readLoaderMemory(retainedProcess,address,bytes);
                        check.check();byte[] second=readLoaderMemory(retainedProcess,address,bytes);Ref after=callbackContinuity(backing,live,check);
                        if(!Arrays.equals(first,second))throw new IOException("Actual stopped Windows callback bytes changed during readback");
                        callbackSupervisor.verifyControllerNativeProof(before);callbackSupervisor.verifyControllerNativeProof(after);return first;
                    }catch(IOException failure){throw failure;}catch(R8ExecutionGuard.GuardFailure|RuntimeException failure){throw new IOException("Actual Windows callback frame readback unavailable",failure);}
                }
                @Override public void compareAndWrite(long address,byte[] expected,byte[] update)throws IOException{
                    java.util.Objects.requireNonNull(expected);java.util.Objects.requireNonNull(update);requireRange(address,expected.length);
                    if(update.length!=expected.length||writeAdmitted.stream().noneMatch(region->region.contains(address,expected.length))||immutablePlan.contains(address,expected.length))throw new IOException("Actual Windows callback write escaped its result frames");
                    try{
                        CallbackBacking backing=protectedBacking(address,expected.length);check.check();Ref before=callbackContinuity(backing,live,check);byte[] initial=readLoaderMemory(retainedProcess,address,expected.length);
                        if(!Arrays.equals(initial,expected))throw new IOException("Actual Windows callback compare bytes changed before publication");
                        try(ResourceScope scratch=ResourceScope.newConfinedScope()){
                            MemorySegment data=mem(update.length,scratch),count=mem(8,scratch);data.copyFrom(MemorySegment.ofArray(update));
                            api.ok("WriteProcessMemory",retainedProcess,MemoryAddress.ofLong(address),data.address(),(long)update.length,count.address());
                            if(getJ(count,0)!=update.length)throw new IOException("Actual Windows callback publication was partial");
                        }
                        check.check();byte[] first=readLoaderMemory(retainedProcess,address,update.length),second=readLoaderMemory(retainedProcess,address,update.length);
                        Ref after=callbackContinuity(backing,live,check);
                        if(!Arrays.equals(first,update)||!Arrays.equals(second,update))throw new IOException("Actual Windows callback publication readback differs");
                        callbackSupervisor.verifyControllerNativeProof(before);callbackSupervisor.verifyControllerNativeProof(after);
                    }catch(IOException failure){throw failure;}catch(R8ExecutionGuard.GuardFailure|RuntimeException failure){throw new IOException("Actual Windows callback publication unresolved",failure);}
                }
                @Override public void writeDiagnosticStorage(Ref proof,long address,byte[] expected,byte[] update)throws IOException{writeProvenStorage(proof,address,expected,update,true);}
                @Override public void writeTerminalStorage(Ref proof,long address,byte[] expected,byte[] update)throws IOException{writeProvenStorage(proof,address,expected,update,false);}
                @Override public String maps(){return admitted.stream().map(region->Long.toUnsignedString(region.address())+":"+Long.toUnsignedString(region.bytes())).toList().toString();}
            };
        }
        private Ref callbackContinuity(CallbackBacking backing,R8ProtectedActorAuthority.LiveWindowsRoot live,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            return backing.mapping().retainLiveContinuity(callbackMaterial.scope().local().preallocation().heap(),callbackSupervisor,backing.region(),backing.role(),backing.initializedView(),live,check);
        }
        private void verifyCallbackImage(long address,byte[] expected,R8LinuxServiceCallback.Region plan,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            long codeEnd=Math.addExact(address,expected.length),planEnd=Math.addExact(plan.address(),plan.extent());
            for(long[] range:List.of(new long[]{address,codeEnd,0x20},new long[]{plan.address(),planEnd,2})){
                for(long cursor=range[0];cursor<range[1];){check.check();var page=imagePage(retainedProcess,BigInteger.valueOf(cursor));long end=page.base().add(BigInteger.valueOf(page.size())).longValueExact();
                    if(end<=cursor||page.protection()!=range[2]&&!(range[2]==0x20&&page.protection()==0x10)||page.state()!=0x1000||page.type()!=0x1000000||!page.allocation().equals(BigInteger.valueOf(loadedImageBase))||!imagePin.deviceName().equalsIgnoreCase(mappedImageName(retainedProcess,BigInteger.valueOf(cursor))))throw fail("Actual Windows callback or immutable plan mapping changed",true);cursor=end;}
            }
            if(!Arrays.equals(expected,readLoaderMemory(retainedProcess,address,expected.length)))throw fail("Actual Windows callback linked code changed after trap installation",true);
        }

        /** The already-published directory determines the only acceptable provider and ticket-table population. */
        private Ref captureIdentityTicket(R8ProtectedActorAuthority.LiveWindowsRoot live,R8LinuxServiceCallback.Invocation invocation,
                R8LinuxLinkMeter.CallbackAccess memory,R8SymbolJson.Checkpoint check)throws IOException,R8ExecutionGuard.GuardFailure{
            if(invocation.phase()==R8LinuxStreamServiceIssuer.RESERVE){if(invocation.ticket().signum()!=0)throw fail("Actual reservation callback supplied an existing ticket",true);return null;}
            var pre=callbackMaterial.scope().local().preallocation();var selected=pre.serviceTerminals();var terminal=callbackMaterial.serviceTerminals();var supervisor=callbackSupervisor;var run=pre.binding().runtime();var worker=callbackMaterial.receipts().worker();var runtime=callbackMaterial.runtime().publication().roots().get(worker);
            var provider=terminal.installed().stream().filter(item->item.service().sourceSite()==invocation.sourceSite()).findFirst().orElseThrow(()->fail("Actual callback provider not registered",true));var slot=provider.slot();int providerOrdinal=selected.slots().indexOf(slot);
            if(providerOrdinal<0||runtime==null||invocation.ticket().signum()<=0)throw fail("Actual callback provider or runtime occurrence unavailable",true);
            Ref continuity=selected.mapping().retainLiveContinuity(pre.heap(),supervisor,selected.backing(),selected.role(),terminal.initializedTargetView(),live,check);
            var directoryLayout=R8NativeServiceTerminalGeometry.layout("directory");var providerLayout=R8NativeServiceTerminalGeometry.layout("provider_row");var ticketLayout=R8NativeServiceTerminalGeometry.layout("ticket_row");var receiptLayout=R8NativeServiceTerminalGeometry.layout("receipt_binding_row");
            byte[] directory=readStoppedWords(memory,selected.directory().address().longValueExact(),Math.toIntExact(directoryLayout.bytes()));var directoryImage=R8NativeServiceTerminalGeometry.decode(directoryLayout,directory);
            for(var exact:Map.of("runtime_instance",run.runtimeInstance(),"run_ledger_identity",run.ledgerId(),"ledger_generation",run.generation(),"authority_id",run.authorityId(),"directory_identity",selected.directoryIdentity(),"directory_generation",selected.directoryGeneration(),"provider_table_identity",selected.providers().identity(),"provider_table_generation",selected.providers().generation(),"provider_base",selected.providers().region().address().longValueExact(),"provider_capacity",(long)selected.providers().capacity()).entrySet())sameTicketWord(directoryImage,exact.getKey(),exact.getValue());
            long providerUsed=directoryImage.word("provider_used").longValueExact();if(providerUsed!=selected.slots().size())throw fail("Actual callback provider population changed",true);
            long providerAddress=Math.addExact(selected.providers().region().address().longValueExact(),Math.multiplyExact((long)providerOrdinal,selected.providers().stride()));byte[] providerBytes=readStoppedWords(memory,providerAddress,Math.toIntExact(providerLayout.bytes()));var providerImage=R8NativeServiceTerminalGeometry.decode(providerLayout,providerBytes);
            sameTicketWord(providerImage,"provider_registration_id",slot.registration());sameTicketWord(providerImage,"provider_generation",slot.generation());sameTicketWord(providerImage,"source_site",slot.site().sourceSite());sameTicketWord(providerImage,"state",1);
            sameTicketWord(providerImage,"ticket_table_identity",slot.tickets().identity());sameTicketWord(providerImage,"ticket_table_generation",slot.tickets().generation());sameTicketWord(providerImage,"ticket_base",slot.tickets().region().address().longValueExact());sameTicketWord(providerImage,"ticket_capacity",slot.tickets().capacity());sameTicketWord(providerImage,"ticket_extent",slot.tickets().region().bytes());sameTicketWord(providerImage,"ticket_charge_id",slot.tickets().region().charge());sameTicketWord(providerImage,"ticket_backing_receipt_id",slot.tickets().backingReceipt());
            if(providerImage.word("ticket_used").compareTo(BigInteger.valueOf(slot.tickets().capacity()))>0)throw fail("Actual callback provider ticket usage exceeds capacity",true);
            sameTicketWord(providerImage,"receipt_table_identity",slot.receipts().identity());sameTicketWord(providerImage,"receipt_table_generation",slot.receipts().generation());sameTicketWord(providerImage,"receipt_base",slot.receipts().region().address().longValueExact());sameTicketWord(providerImage,"receipt_capacity",slot.receipts().capacity());sameTicketWord(providerImage,"receipt_extent",slot.receipts().region().bytes());sameTicketWord(providerImage,"receipt_charge_id",slot.receipts().region().charge());sameTicketWord(providerImage,"receipt_backing_receipt_id",slot.receipts().backingReceipt());
            long receiptUsed=providerImage.word("receipt_used").longValueExact();if(receiptUsed>slot.receipts().capacity())throw fail("Actual callback provider receipt usage exceeds capacity",true);
            byte[] found=null;long address=0;R8NativeServiceTerminalGeometry.Decoded ticket=null;
            for(int i=0;i<slot.tickets().capacity();i++){long at=Math.addExact(slot.tickets().region().address().longValueExact(),Math.multiplyExact((long)i,slot.tickets().stride()));byte[] raw=readStoppedWords(memory,at,Math.toIntExact(ticketLayout.bytes()));var candidate=R8NativeServiceTerminalGeometry.decode(ticketLayout,raw);if(candidate.word("ticket_id").equals(invocation.ticket())){if(found!=null)throw fail("Actual callback ticket identity duplicated",true);found=raw;address=at;ticket=candidate;}}
            if(found==null||ticket==null||ticket.word("record_generation").signum()<=0)throw fail("Actual stopped callback referenced an unregistered protected ticket",true);
            sameTicketWord(ticket,"provider_registration_id",slot.registration());sameTicketWord(ticket,"provider_generation",slot.generation());sameTicketWord(ticket,"source_site",invocation.sourceSite());sameTicketWord(ticket,"runtime_instance",run.runtimeInstance());sameTicketWord(ticket,"run_ledger_identity",run.ledgerId());sameTicketWord(ticket,"ledger_generation",run.generation());sameTicketWord(ticket,"authority_id",run.authorityId());sameTicketWord(ticket,"actor_id",runtime.actor());sameTicketWord(ticket,"actor_generation",runtime.actorGeneration());sameTicketWord(ticket,"actor_scope",runtime.registeredContext().scope());sameTicketWord(ticket,"worker_id",worker.id());sameTicketWord(ticket,"worker_generation",worker.generation());
            if(!ticket.word("source_token_id").equals(new BigInteger(Long.toUnsignedString(invocation.word("effect"))))||ticket.word("reservation_receipt_id").signum()<=0||ticket.word("provider_admission_id").signum()<=0||ticket.word("retention_ticket_id").signum()<=0)throw fail("Actual callback token or ticket admission differs",true);
            Ref receipts=captureIdentityReceiptBindings(memory,slot,providerImage,ticket,receiptLayout,receiptUsed,invocation.sourceSite());
            long phase=ticket.word("phase").longValueExact();long requested=invocation.phase();String expected=switch((int)requested){case (int)R8LinuxStreamServiceIssuer.START->"RESERVED";case (int)R8LinuxStreamServiceIssuer.DISPATCH->"START_INTENT";case (int)R8LinuxStreamServiceIssuer.REJECT->invocation.frame()==0?"RESERVED":"START_INTENT";case (int)R8LinuxStreamServiceIssuer.CLAIM->"TERMINAL_COMMITTED";case (int)R8LinuxStreamServiceIssuer.PUBLISH->"PUBLICATION_PENDING";case (int)R8LinuxStreamServiceIssuer.RELEASE_OBSERVED,(int)R8LinuxStreamServiceIssuer.RETIRE->"RELEASE_PENDING";case (int)R8LinuxStreamServiceIssuer.RELEASE_INTENT->phase==R8NativeServiceTerminalGeometry.phase("DURABLY_RETAINED")?"DURABLY_RETAINED":"RELEASE_PENDING";default->throw fail("Actual Windows identity callback phase has no adopted file service transition",true);};
            if(phase!=R8NativeServiceTerminalGeometry.phase(expected))throw fail("Actual stopped service ticket phase differs from callback request",true);
            Ref after=selected.mapping().retainLiveContinuity(pre.heap(),supervisor,selected.backing(),selected.role(),terminal.initializedTargetView(),live,check);if(!Arrays.equals(found,readStoppedWords(memory,address,found.length)))throw fail("Actual stopped ticket bytes changed after mapping continuity observation",true);
            Ref raw=supervisor.retainNativeWitnessBytes("windows-native-service-ticket-prefix","application/octet-stream",found);Ref providerRaw=supervisor.retainNativeWitnessBytes("windows-native-service-provider-row","application/octet-stream",providerBytes);
            return supervisor.retainMetadata("windows-native-identity-callback-ticket-readback",Json.obj("kind","ACTUAL_WINDOWS_NATIVE_IDENTITY_CALLBACK_TICKET_READBACK","identity",pre.binding().plan().identity(),"lease_id",pre.lease().leaseId(),"actual_root_gate_ref",proof.evidence().wire(),"actual_resume_ref",live.resume().wire(),"actual_terminal_publication_ref",terminal.actualPublication().wire(),"actual_provider_registration_ref",provider.actualRegistration().wire(),"actual_mapping_continuity_before_ref",continuity.wire(),"actual_mapping_continuity_after_ref",after.wire(),"actual_provider_row_ref",providerRaw.wire(),"actual_receipt_bindings_ref",receipts.wire(),"actual_ticket_row_ref",raw.wire(),"actual_ticket_address",Long.toString(address),"actual_ticket_words",ticket.wire(),"actual_requested_phase",Long.toString(requested),"actual_dispatch_started",false));
        }
        private Ref captureIdentityReceiptBindings(R8LinuxLinkMeter.CallbackAccess memory,R8WindowsServiceTerminalBootstrap.ProviderSlot slot,
                R8NativeServiceTerminalGeometry.Decoded provider,R8NativeServiceTerminalGeometry.Decoded ticket,
                R8NativeServiceTerminalGeometry.Layout layout,long used,long sourceSite)throws IOException,R8ExecutionGuard.GuardFailure{
            if(used<=0||used>slot.receipts().capacity())throw fail("Actual callback receipt table population is outside its adopted capacity",true);
            var expectedRoles=Map.ofEntries(Map.entry("reservation_receipt_id","RESERVATION"),Map.entry("terminal_receipt_id","TERMINAL"),
                    Map.entry("terminal_commit_receipt_id","TERMINAL_COMMIT"),Map.entry("consumer_claim_receipt_id","CONSUMER_CLAIM"),
                    Map.entry("result_publication_receipt_id","PUBLICATION"),Map.entry("suppression_receipt_id","SUPPRESSION"),
                    Map.entry("typed_projection_capture_receipt_id","TYPED_PROJECTION_CAPTURE"),Map.entry("raw_capture_receipt_id","RAW_CAPTURE"),
                    Map.entry("ticket_retirement_receipt_id","TICKET_RETIREMENT"));
            long phase=ticket.word("phase").longValueExact();Set<String> required=new LinkedHashSet<>(Set.of("reservation_receipt_id"));
            long terminalPrepared=R8NativeServiceTerminalGeometry.phase("TERMINAL_PREPARED"),terminalCommitted=R8NativeServiceTerminalGeometry.phase("TERMINAL_COMMITTED"),
                    claimed=R8NativeServiceTerminalGeometry.phase("CLAIMED"),publicationPending=R8NativeServiceTerminalGeometry.phase("PUBLICATION_PENDING"),
                    resultPublished=R8NativeServiceTerminalGeometry.phase("RESULT_PUBLISHED"),suppressed=R8NativeServiceTerminalGeometry.phase("NO_EXECUTABLE_PUBLICATION"),
                    durable=R8NativeServiceTerminalGeometry.phase("DURABLY_RETAINED"),retired=R8NativeServiceTerminalGeometry.phase("RETIRED"),unknown=R8NativeServiceTerminalGeometry.phase("UNKNOWN_HELD");
            if(phase<1||phase>unknown)throw fail("Actual callback ticket phase is outside the adopted terminal state machine",true);
            if(phase>=terminalPrepared&&phase<=retired)required.add("terminal_receipt_id");
            if(phase>=terminalCommitted&&phase<=retired)required.add("terminal_commit_receipt_id");
            long publicationKind=ticket.word("publication_kind").longValueExact();
            boolean durablePath=phase>=durable&&phase<=retired;
            boolean typedPublication=publicationKind==1||publicationKind==2;
            boolean published=phase==resultPublished||durablePath&&typedPublication;
            boolean suppressedPath=phase==suppressed||durablePath&&publicationKind==3;
            if(phase<resultPublished&&phase!=suppressed&&publicationKind!=0)
                throw fail("Actual callback ticket records publication before an adopted publication transition",true);
            if(phase==resultPublished&&!typedPublication)
                throw fail("Actual published callback ticket lacks the adopted typed-outcome publication kind",true);
            if(phase==suppressed&&publicationKind!=3)
                throw fail("Actual suppressed callback ticket lacks the adopted no-executable-publication kind",true);
            if(durablePath&&publicationKind!=1&&publicationKind!=2&&publicationKind!=3)
                throw fail("Actual durably retained callback ticket has an unknown publication kind",true);
            if(phase==claimed||phase==publicationPending||published)required.add("consumer_claim_receipt_id");
            if(phase==publicationPending||published)required.add("typed_projection_capture_receipt_id");
            if(published)required.add("result_publication_receipt_id");
            if(suppressedPath)required.add("suppression_receipt_id");
            if(phase<durable&&phase!=unknown&&ticket.word("durable_ack_id").signum()!=0)
                throw fail("Actual callback ticket contains a durable ACK before retention",true);
            if(durablePath&&ticket.word("durable_ack_id").signum()<=0)
                throw fail("Actual durably retained ticket has no durable ACK identity",true);
            if(phase==retired)required.add("ticket_retirement_receipt_id");
            if(phase==unknown)required.add("raw_capture_receipt_id");
            for(String field:required)if(ticket.word(field).signum()<=0)throw fail("Actual callback ticket phase lacks its required receipt binding: "+field,true);
            if(phase!=unknown){
                Set<String> allowed=new LinkedHashSet<>(required);
                if(suppressedPath){
                    if(ticket.word("consumer_claim_receipt_id").signum()>0)allowed.add("consumer_claim_receipt_id");
                    if(ticket.word("typed_projection_capture_receipt_id").signum()>0){
                        if(ticket.word("consumer_claim_receipt_id").signum()<=0)throw fail("Actual suppressed callback projection has no preceding consumer claim",true);
                        allowed.add("typed_projection_capture_receipt_id");
                    }
                }
                for(var item:expectedRoles.entrySet())if(ticket.word(item.getKey()).signum()>0&&!allowed.contains(item.getKey()))
                    throw fail("Actual callback ticket phase contains a receipt from a later or incompatible transition: "+item.getKey(),true);
            }
            Map<Long,R8NativeServiceTerminalGeometry.Decoded> found=new HashMap<>();Map<Long,byte[]> bytesById=new HashMap<>();long prior=0;
            long base=slot.receipts().region().address().longValueExact();
            for(long index=0;index<used;index++){
                long address=Math.addExact(base,Math.multiplyExact(index,layout.stride()));byte[] bytes=readStoppedWords(memory,address,Math.toIntExact(layout.bytes()));
                var row=R8NativeServiceTerminalGeometry.decodeReceiptBinding(bytes);long id=row.word("receipt_binding_id").longValueExact();
                if(id<=prior||id<=0||!R8NativeServiceTerminalGeometry.validReceiptRole(row.word("role_code").longValueExact())
                        ||row.word("state").longValueExact()<2||row.word("state").longValueExact()>3)throw fail("Actual callback receipt binding identity, role or state is invalid",true);
                prior=id;
                if(row.word("ticket_id").equals(ticket.word("ticket_id"))){
                    for(var exact:Map.ofEntries(Map.entry("provider_registration_id",slot.registration()),Map.entry("provider_generation",slot.generation()),
                            Map.entry("record_generation",ticket.word("record_generation").longValueExact()),Map.entry("semantic_outcome_reservation_id",ticket.word("semantic_outcome_reservation_id").longValueExact()),
                            Map.entry("semantic_outcome_sequence",ticket.word("semantic_outcome_sequence").longValueExact()),Map.entry("source_site",sourceSite),
                            Map.entry("semantic_sequence",ticket.word("semantic_sequence").longValueExact()),Map.entry("admission_ordinal",ticket.word("admission_ordinal").longValueExact())).entrySet())
                        if(!row.word(exact.getKey()).equals(new BigInteger(Long.toUnsignedString(exact.getValue()))))throw fail("Actual callback receipt binding ticket association differs: "+exact.getKey(),true);
                    if(found.putIfAbsent(id,row)!=null)throw fail("Actual callback receipt binding identity duplicated",true);bytesById.put(id,bytes);
                }
            }
            Map<String,Object> referenced=new LinkedHashMap<>();for(var item:expectedRoles.entrySet()){
                BigInteger referencedId=ticket.word(item.getKey());if(referencedId.signum()==0)continue;long id=referencedId.longValueExact();var row=found.get(id);byte[] bytes=bytesById.get(id);
                if(row==null||bytes==null||row.word("role_code").longValueExact()!=R8NativeServiceTerminalGeometry.receiptRole(item.getValue()))throw fail("Actual callback ticket receipt reference has no exact provider/ticket/role binding: "+item.getKey(),true);
                Ref raw=callbackSupervisor.retainNativeWitnessBytes("windows-native-service-receipt-binding","application/octet-stream",bytes);referenced.put(item.getKey(),Json.obj("receipt_binding_id",Long.toUnsignedString(id),"role",item.getValue(),"row_ref",raw.wire(),"row_sha256",Archive.sha256(bytes)));
            }
            Ref proof=callbackSupervisor.retainMetadata("windows-native-identity-callback-receipt-bindings",Json.obj("kind","ACTUAL_WINDOWS_NATIVE_IDENTITY_CALLBACK_RECEIPT_BINDINGS","identity",callbackSupervisor.nativeAdmissionScope().identity(),"lease_id",callbackMaterial.scope().local().preallocation().lease().leaseId(),"actual_provider_registration_id",Long.toUnsignedString(slot.registration()),"actual_provider_generation",Long.toUnsignedString(slot.generation()),"actual_receipt_table_identity",Long.toUnsignedString(slot.receipts().identity()),"actual_receipt_table_generation",Long.toUnsignedString(slot.receipts().generation()),"actual_receipt_used",Long.toUnsignedString(used),"actual_receipt_capacity",Long.toUnsignedString(slot.receipts().capacity()),"actual_provider_receipt_used",provider.word("receipt_used").toString(),"actual_ticket_id",ticket.word("ticket_id").toString(),"actual_record_generation",ticket.word("record_generation").toString(),"actual_ticket_receipt_bindings",referenced,"actual_ticket_receipt_bindings_exact",true));
            return proof;
        }
        private byte[] readStoppedWords(R8LinuxLinkMeter.CallbackAccess memory,long address,int bytes)throws IOException{return memory.read(address,bytes);}
        private byte[] readStoppedWords(long address,int bytes,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{check.check();byte[] first=readLoaderMemory(retainedProcess,address,bytes);check.check();if(!Arrays.equals(first,readLoaderMemory(retainedProcess,address,bytes)))throw fail("Actual protected callback source bytes changed while stopped",true);return first;}
        private void sameTicketWord(R8NativeServiceTerminalGeometry.Decoded row,String field,long expected)throws R8ExecutionGuard.GuardFailure{if(!row.word(field).equals(new BigInteger(Long.toUnsignedString(expected))))throw fail("Actual callback protected table word differs: "+field,true);}
        private void requireCallbackContinuation(ContextLayout layout,long at,long continuation)throws R8ExecutionGuard.GuardFailure{
            int extent=layout.machine()==0x8664?5:4;long call=continuation-extent;if(call<=0||!imagePin.deviceName().equalsIgnoreCase(mappedImageName(retainedProcess,BigInteger.valueOf(call))))throw fail("Actual Windows callback caller mapping differs",true);
            var page=imagePage(retainedProcess,BigInteger.valueOf(call));if(page.state()!=0x1000||page.type()!=0x1000000||!Set.of(0x10,0x20).contains(page.protection())||!page.allocation().equals(BigInteger.valueOf(loadedImageBase)))throw fail("Actual Windows callback caller is not pinned executable",true);
            byte[] code=readLoaderMemory(retainedProcess,call,extent);var words=java.nio.ByteBuffer.wrap(code).order(java.nio.ByteOrder.LITTLE_ENDIAN);long called;
            if(layout.machine()==0x8664){if(Byte.toUnsignedInt(code[0])!=0xe8)throw fail("Actual Windows callback caller is not its admitted direct rel32 call",true);called=Math.addExact(continuation,words.getInt(1));}
            else{int instruction=words.getInt();if((instruction&0xfc000000)!=0x94000000)throw fail("Actual ARM64 callback caller is not its admitted direct BL",true);long delta=((instruction&0x03ffffff)<<6)>>4;called=Math.addExact(call,delta);}
            if(called!=at)throw fail("Actual Windows callback continuation does not resolve its selected entry",true);
        }
        record PhysicalTls(long base,long index,long vector,long vectorExtent,long block,long blockExtent,long slot,
                           long actualIndexAddress,long actualOffsetAddress,long templateOffset,R8GuardChannel.Ref loaderStop){ }
        /** Reobserve the actual static TLS vector after the loader stop. The offset
         * is derived by the independent linked image consumer, never by the payload. */
        PhysicalTls observeLoaderTls(R8ActorLedger.ActorRecord root,long indexRva,long offsetRva,long templateOffset,long templateExtent,
                                      long byteLimit,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            if(loaderStop==null||loadedImageBase<=0||loadedTeb<=0||stoppedEntry<=0||indexRva<=0||offsetRva<=0||templateOffset<0||templateExtent<8||templateOffset>templateExtent-8||(templateOffset&7)!=0||templateExtent>byteLimit)
                throw fail("Actual Windows loader TLS contract or entry stop unavailable",false);
            return withSuspendedRoot(root,(process,gateRef)->{
                check.check();long indexAddress=Math.addExact(loadedImageBase,indexRva),offsetAddress=Math.addExact(loadedImageBase,offsetRva);
                ImagePage indexPage=imagePage(process,BigInteger.valueOf(indexAddress)),offsetPage=imagePage(process,BigInteger.valueOf(offsetAddress));
                if(!pinnedImageWord(process,indexPage,indexAddress,4,false)||!pinnedImageWord(process,offsetPage,offsetAddress,4,true))throw fail("Actual TLS index or immutable SECREL word is outside pinned PE image",false);
                long index=Integer.toUnsignedLong(java.nio.ByteBuffer.wrap(readLoaderMemory(process,indexAddress,4)).order(java.nio.ByteOrder.LITTLE_ENDIAN).getInt());
                long actualOffset=Integer.toUnsignedLong(java.nio.ByteBuffer.wrap(readLoaderMemory(process,offsetAddress,4)).order(java.nio.ByteOrder.LITTLE_ENDIAN).getInt());
                if(actualOffset!=templateOffset)throw fail("Actual linked Windows TLS SECREL differs from the selected loader template offset",false);
                // Win64 TEB.ThreadLocalStoragePointer at GS:0x58 (adopted recipe).
                long tebSlot=Math.addExact(loadedTeb,0x58),vector=readLoaderWord(process,tebSlot);
                if(vector<=0||(vector&7)!=0)throw fail("Actual Windows thread-local-storage vector unavailable",false);
                long indexOffset=Math.multiplyExact(index,8),entry=Math.addExact(vector,indexOffset);ImagePage vectorPage=imagePage(process,BigInteger.valueOf(vector));
                long vectorExtent=extent(vectorPage,vector,byteLimit);
                if(indexOffset>vectorExtent-8)throw fail("Actual Windows loader TLS module index outside the observed vector",false);
                long block=readLoaderWord(process,entry);if(block<=0||(block&7)!=0)throw fail("Actual selected Windows module TLS block unavailable",false);
                ImagePage blockPage=imagePage(process,BigInteger.valueOf(block));
                if(templateExtent>extent(blockPage,block,byteLimit))throw fail("Actual module TLS template exceeds the physical private allocation",false);
                long slot=Math.addExact(block,templateOffset);
                if(readLoaderWord(process,slot)!=0)throw fail("Actual selected native worker-local TLS root slot is already populated",false);
                check.check();try(ResourceScope scratch=ResourceScope.newConfinedScope()){
                    ContextLayout layout=ContextLayout.forMachine(machineCode(text(spec.control(),"expectedProcessMachine")));
                    MemorySegment control=MemorySegment.allocateNative(layout.bytes(),16,scratch);getDebugContext(control,layout);
                    if(instructionPointer(control,layout)!=stoppedEntry||readLoaderWord(process,tebSlot)!=vector||readLoaderWord(process,entry)!=block||readLoaderWord(process,slot)!=0||!indexPage.equals(imagePage(process,BigInteger.valueOf(indexAddress)))||!offsetPage.equals(imagePage(process,BigInteger.valueOf(offsetAddress)))||!vectorPage.equals(imagePage(process,BigInteger.valueOf(vector)))||!blockPage.equals(imagePage(process,BigInteger.valueOf(block)))||Integer.toUnsignedLong(java.nio.ByteBuffer.wrap(readLoaderMemory(process,indexAddress,4)).order(java.nio.ByteOrder.LITTLE_ENDIAN).getInt())!=index||Integer.toUnsignedLong(java.nio.ByteBuffer.wrap(readLoaderMemory(process,offsetAddress,4)).order(java.nio.ByteOrder.LITTLE_ENDIAN).getInt())!=templateOffset)
                        throw fail("Actual stopped Windows TLS observation changed during readback",false);
                }
                return new PhysicalTls(loadedImageBase,index,vector,vectorExtent,block,templateExtent,slot,indexAddress,offsetAddress,templateOffset,loaderStop);
            });
        }
        private boolean pinnedImageWord(MemoryAddress process,ImagePage page,long address,long bytes,boolean readonly)throws R8ExecutionGuard.GuardFailure{
            BigInteger at=BigInteger.valueOf(address);
            return page.state()==0x1000&&page.type()==0x1000000&&page.allocation().equals(BigInteger.valueOf(loadedImageBase))&&page.base().compareTo(at)<=0&&at.add(BigInteger.valueOf(bytes)).compareTo(page.base().add(BigInteger.valueOf(page.size())))<=0&&(!readonly?Set.of(2,4,8).contains(page.protection()):page.protection()==2)&&imagePin.deviceName().equalsIgnoreCase(mappedImageName(process,at));
        }
        private long extent(ImagePage page,long address,long byteLimit)throws R8ExecutionGuard.GuardFailure{
            BigInteger at=BigInteger.valueOf(address);long bytes=page.base().add(BigInteger.valueOf(page.size())).subtract(at).longValueExact();
            if(page.state()!=0x1000||page.type()!=0x20000||page.protection()!=4||page.base().compareTo(at)>0||bytes<8||bytes>byteLimit)throw fail("Actual Windows TLS backing is not a bounded committed private RW extent",false);
            return bytes;
        }
        private long readLoaderWord(MemoryAddress process,long address)throws R8ExecutionGuard.GuardFailure{return java.nio.ByteBuffer.wrap(readLoaderMemory(process,address,8)).order(java.nio.ByteOrder.LITTLE_ENDIAN).getLong();}
        private byte[] readLoaderMemory(MemoryAddress process,long address,int count)throws R8ExecutionGuard.GuardFailure{
            try(ResourceScope scratch=ResourceScope.newConfinedScope()){
                MemorySegment bytes=mem(count,scratch),actual=mem(8,scratch);api.ok("ReadProcessMemory",process,MemoryAddress.ofLong(address),bytes.address(),(long)count,actual.address());
                if(getJ(actual,0)!=count)throw fail("Actual Windows loader memory read incomplete",true);return bytes.toByteArray();
            }
        }
        private void bindIsolation(ArmedIsolation armed)throws R8ExecutionGuard.GuardFailure{
            if(closed||liveIsolation!=null||armed==null)throw fail("Actual native mapping isolation admission differs",false);
            liveIsolation=armed;
        }
        /** Reobserve the exact logical ROOT authority under the already-armed
         * native effect lease. The capability is a scoped identity, not a raw OS handle. */
        R8GuardChannel.Ref verifyEntryRootScope(R8ActorLedger.ActorRecord root,R8GuardSupervisor supervisor,
                R8ProtectedNativeManagedPlan.Binding binding,R8NativeEntryInput.Source source,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            return withSuspendedRoot(root,(process,gate)->{
                check.check();if(liveIsolation==null||!(spec.control().get("actualNativeEffectLease") instanceof R8EffectBroker.Lease lease)
                        ||!binding.plan().equals(lease.plan)||!lease.id.equals(spec.control().get("effectLeaseId"))||source.root()==null
                        ||!"ROOT".equals(source.kind())||source.root().startsWith(spec.approvedRoot())||spec.approvedRoot().startsWith(source.root()))
                    throw fail("Actual Windows entry ROOT is outside the armed dedicated native effect scope",false);
                R8NativeEntryInput.validateRoot(source,binding.grant());
                if(!source.rootIdentity().equals(R8FileIdentity.identity(source.root()))
                        ||lease.reservation.effects().keySet().stream().noneMatch(key->source.resourceId().equals(key.resourceId())))
                    throw fail("Actual Windows entry ROOT identity or effect resource differs",false);
                List<Map<String,Object>> admitted=new ArrayList<>();
                for(var file:source.files()){
                    Path path=file.path(source.root());var slots=lease.reservation.files().stream().filter(slot->slot.slotId().equals(file.slotId())).toList();
                    if(slots.size()!=1||!slots.get(0).path().equals(path)||slots.get(0).access()!=file.access()||slots.get(0).existing()!=file.existing())throw fail("Actual Windows entry ROOT file slot differs from the armed lease",false);
                    admitted.add(Json.obj("slot_id",file.slotId(),"path",path.toString(),"access",file.access().name(),"existing",file.existing()));
                }
                return supervisor.retainMetadata("windows-entry-root-scope",Json.obj("kind","ACTUAL_WINDOWS_ENTRY_ROOT_SCOPE_SELECTED","identity",binding.plan().identity(),"lease_id",lease.id,
                        "actual_root_gate_ref",gate.wire(),"actual_root_birth_ref",root.birth().observation().wire(),"actual_controller_admission_ref",binding.actualControllerAdmission().wire(),
                        "root_path",source.root().toString(),"root_identity",source.rootIdentity(),"root_access",source.rootAccess().name(),"resource_id",source.resourceId(),"actual_file_slots",admitted,"actual_armed_effect_scope",true));
            });
        }
        MappingContinuityObservation observeMappingContinuity(R8ProtectedActorAuthority.LiveWindowsRoot live,
                Map<String,Object> selected,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            return withLiveRoot(live,(process,gate)->{
                check.check();ArmedIsolation armed=liveIsolation;
                if(armed==null||!gate.wire().equals(selected.get("actual_root_gate_ref"))
                        ||!live.root().birth().observation().wire().equals(selected.get("actual_root_birth_ref")))
                    throw fail("Actual armed mapping isolation proof differs from live root",false);
                MappingContinuityObservation result=java.util.Objects.requireNonNull(armed.observeMappingContinuity(Map.copyOf(selected)));
                check.check();return result;
            });
        }
        private R8GuardChannel.Ref guarded(R8EvidenceStore.ContentRef ref){
            if(!ref.present())throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual native image occurrence unavailable");
            return new R8GuardChannel.Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());
        }
        private record ImagePage(BigInteger base,BigInteger allocation,long size,int protection,int state,int type) {}
        record ImagePlanObservation(BigInteger address,long rva,String imageSha256,String fileId,aic.R8GuardChannel.Ref gate,
                                    Map<String,Object> page,byte[] bytes) {
            ImagePlanObservation { page=Map.copyOf(page);bytes=bytes.clone(); }
            @Override public byte[] bytes(){return bytes.clone();}
        }
        record StaticImageObservation(BigInteger address,long rva,String imageSha256,String fileId,
                                      R8GuardChannel.Ref gate,List<Map<String,Object>> pages,byte[] bytes) {
            StaticImageObservation { pages=pages.stream().map(Map::copyOf).toList();bytes=bytes.clone(); }
            @Override public byte[] bytes(){return bytes.clone();}
        }
        private BigInteger unsignedAddress(MemoryAddress address){
            return new BigInteger(Long.toUnsignedString(address.toRawLongValue()));
        }
        private ImagePage imagePage(MemoryAddress process,BigInteger at)throws R8ExecutionGuard.GuardFailure{
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                MemorySegment value=mem(48,scope);
                if(api.l("VirtualQueryEx",process,MemoryAddress.ofLong(at.longValue()),value.address(),48L)!=48L)
                    throw fail("Actual native image page geometry unavailable",false);
                return new ImagePage(unsignedAddress(getP(value,0)),unsignedAddress(getP(value,8)),getJ(value,24),
                        getI(value,36),getI(value,32),getI(value,40));
            }
        }
        private String mappedImageName(MemoryAddress process,BigInteger at)throws R8ExecutionGuard.GuardFailure{
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                int capacity=32768;MemorySegment value=mem(2L*capacity,scope);
                int count=api.i("GetMappedFileNameW",process,MemoryAddress.ofLong(at.longValue()),value.address(),capacity);
                if(count<=0||count>=capacity)throw fail("Actual native image mapping name unavailable",false);
                StringBuilder result=new StringBuilder(count);
                for(int i=0;i<count;i++)result.append((char)MemoryAccess.getShortAtOffset(value,2L*i));
                if(result.indexOf("\0")>=0)throw fail("Actual native image mapping name invalid",false);
                return result.toString();
            }
        }
        private byte[] readImagePlan(MemoryAddress process,BigInteger at)throws R8ExecutionGuard.GuardFailure{
            int size=R8NativeHelperPlans.CALL_PLAN_BYTES;
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                MemorySegment value=mem(size,scope),count=mem(8,scope);
                api.ok("ReadProcessMemory",process,MemoryAddress.ofLong(at.longValue()),value.address(),(long)size,count.address());
                if(getJ(count,0)!=size)throw fail("Actual native CallPlan read was partial",true);
                return value.toByteArray();
            }
        }
        /** Actual primary OS stack allocation sampled while the exact guarded thread is suspended. */
        record PhysicalStackObservation(long grantId,long observationId,BigInteger allocationBase,BigInteger lower,
                                        BigInteger upper,BigInteger initialSp,long pageSize,List<Map<String,Object>> regions,
                                        RootThreadIdentity thread){
            PhysicalStackObservation{regions=List.copyOf(regions);}
            BigInteger extent(){return upper.subtract(lower);}
        }
        private BigInteger stackPointer()throws R8ExecutionGuard.GuardFailure{
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                ContextLayout layout=ContextLayout.forMachine(machineCode(text(spec.control(),"expectedProcessMachine")));
                MemorySegment context=MemorySegment.allocateNative(layout.bytes(),16,scope).fill((byte)0);
                int control=layout.controlFlags();setI(context,layout.flagsOffset(),control);
                api.ok("GetThreadContext",retainedThread,context.address());
                if((getI(context,layout.flagsOffset())&control)!=control)throw fail("Actual primary native control context unavailable",false);
                BigInteger sp=new BigInteger(Long.toUnsignedString(getJ(context,layout.stackPointerOffset())));
                int alignment=layout.machine()==0xaa64?16:8;
                if(sp.signum()<=0||sp.bitLength()>63||!sp.mod(BigInteger.valueOf(alignment)).equals(BigInteger.ZERO))
                    throw fail("Actual suspended primary stack pointer invalid",false);
                return sp;
            }
        }
        private long actualPageSize()throws R8ExecutionGuard.GuardFailure{
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                MemorySegment system=mem(48,scope);api.call("GetSystemInfo",system.address());
                long page=Integer.toUnsignedLong(getI(system,4));
                if(page<4096||(page&(page-1))!=0)throw fail("Actual Windows stack page size unavailable",false);
                return page;
            }
        }
        private List<ImagePage> stackRegions(MemoryAddress process,BigInteger allocation,long maximum,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            List<ImagePage> regions=new ArrayList<>();BigInteger cursor=allocation,limit=allocation.add(BigInteger.valueOf(maximum));
            // Every actual VAD row is in the same original private allocation. No caller
            // address or inferred TEB position can substitute for the observed stack pointer.
            while(true){
                check.check();ImagePage region=imagePage(process,cursor);
                if(!region.allocation().equals(allocation))break;
                if(!cursor.equals(region.base())||region.size()<=0||region.type()!=0x20000
                        ||(region.state()!=0x1000&&region.state()!=0x2000))
                    throw fail("Actual primary stack virtual-memory region invalid",false);
                if(region.state()==0x1000&&!Set.of(1,4,0x104).contains(region.protection()))
                    throw fail("Actual primary stack committed protection invalid",false);
                if(regions.size()>=65536)throw fail("Actual primary stack region count exceeds bounded observation",false);
                regions.add(region);cursor=cursor.add(BigInteger.valueOf(region.size()));
                if(cursor.compareTo(limit)>0||cursor.bitLength()>63)throw fail("Actual primary stack reservation exceeds resource admission",false);
            }
            return List.copyOf(regions);
        }
        PhysicalStackObservation observeSuspendedStack(R8ActorLedger.ActorRecord root,long grantId,long observationId,
                                                       long maximum,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            if(grantId<=0||observationId<=0||grantId==observationId||maximum<=0)throw fail("Actual worker stack reservation identities unavailable",false);
            return withSuspendedRoot(root,(process,gate)->{
                ContextLayout layout=ContextLayout.forMachine(machineCode(text(spec.control(),"expectedProcessMachine")));
                Machine child=machine(process);if(child.process()!=0||child.nativeMachine()!=layout.machine())
                    throw fail("Actual native primary stack context machine differs from the admitted controller",false);
                check.check();BigInteger sp=stackPointer();ImagePage live=imagePage(process,sp);
                if(live.state()!=0x1000||live.type()!=0x20000||live.protection()!=4||live.allocation().signum()<=0
                        ||sp.compareTo(live.base())<0||sp.compareTo(live.base().add(BigInteger.valueOf(live.size())))>=0)
                    throw fail("Actual suspended stack pointer does not occupy committed stack backing",false);
                long page=actualPageSize();List<ImagePage> regions=stackRegions(process,live.allocation(),maximum,check);
                if(regions.isEmpty()||!regions.contains(live))throw fail("Actual primary stack reservation incomplete",false);
                ImagePage last=regions.get(regions.size()-1);
                if(last.state()!=0x1000||last.protection()!=4)throw fail("Actual primary stack upper committed range unavailable",false);
                BigInteger upper=last.base().add(BigInteger.valueOf(last.size()));
                // Keep the lowest OS-reserved page outside the usable grant so a later
                // checked stack subtraction cannot consume the terminal overflow page.
                BigInteger lower=live.allocation().add(BigInteger.valueOf(page));
                if(lower.compareTo(sp)>0||sp.compareTo(upper)>=0)throw fail("Actual suspended stack usable interval invalid",false);
                check.check();
                if(!sp.equals(stackPointer())||!regions.equals(stackRegions(process,live.allocation(),maximum,check)))
                    throw fail("Actual suspended primary stack mapping changed during observation",false);
                List<Map<String,Object>> rows=regions.stream().map(r->Json.obj("base",r.base().toString(),"allocation_base",r.allocation().toString(),
                        "extent",Long.toString(r.size()),"state",Integer.toString(r.state()),"protection",Integer.toString(r.protection()),"type",Integer.toString(r.type()))).toList();
                return new PhysicalStackObservation(grantId,observationId,live.allocation(),lower,upper,sp,page,rows,
                        new RootThreadIdentity(born.pid(),born.threadId(),threadCreation,gate));
            });
        }
        /** One protected write into the exact linked zero template, with original image page protection restored.
         * Any uncertain write holds the gate suspended and prevents native payload release. */
        byte[] publishSuspendedLoaderAdmission(R8ActorLedger.ActorRecord root,BigInteger at,long rva,String imageSha,byte[] exact,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            if(exact.length!=R8NativeLoaderRoot.BYTES)throw fail("Exact loader publication extent required",false);
            return withSuspendedRoot(root,(process,gate)->{
                byte[] virgin=observeSuspendedLoaderAdmission(root,at,rva,imageSha,check);for(byte value:virgin)if(value!=0)throw fail("Actual loader directory was already published",false);
                check.check();try(ResourceScope scope=ResourceScope.newConfinedScope()){
                    MemorySegment previous=mem(4,scope),restored=mem(4,scope),count=mem(8,scope),data=mem(exact.length,scope);data.copyFrom(MemorySegment.ofArray(exact));
                    MemoryAddress address=MemoryAddress.ofLong(at.longValue());boolean changed=false;
                    try{
                        api.ok("VirtualProtectEx",process,address,(long)exact.length,4,previous.address());changed=true;
                        if(getI(previous,0)!=2)throw fail("Actual loader anchor page protection differed before publication",true);
                        api.ok("WriteProcessMemory",process,address,data.address(),(long)exact.length,count.address());if(getJ(count,0)!=exact.length)throw fail("Actual loader publication was partial",true);
                    }finally{if(changed)api.ok("VirtualProtectEx",process,address,(long)exact.length,getI(previous,0),restored.address());}
                }catch(RuntimeException failure){throw fail("Actual loader directory write/protection settlement unknown: "+failure.getMessage(),true);}
                byte[] observed=observeSuspendedLoaderAdmission(root,at,rva,imageSha,check);if(!Arrays.equals(exact,observed))throw fail("Actual loader publication bytes differ after sealing",true);return observed;
            });
        }
        /** Observe the exact guard-published private loader directory in the suspended image.
         * The target is admitted only with stable, read-only, pinned-image-resident bytes. */
        byte[] observeSuspendedLoaderAdmission(R8ActorLedger.ActorRecord root,BigInteger at,long rva,String imageSha,R8SymbolJson.Checkpoint check)
                throws R8ExecutionGuard.GuardFailure{
            if(at==null||at.signum()<=0||at.bitLength()>64||rva<0||rva>0xffffffffL||!imagePin.sha256().equals(imageSha))throw fail("Exact pinned loader directory placement unavailable",false);
            return withSuspendedRoot(root,(process,gate)->{
                check.check();try{imagePin.verify();}catch(IOException failure){throw fail("Actual loader image pin changed",false);}
                BigInteger end=at.add(BigInteger.valueOf(R8NativeLoaderRoot.BYTES)),cursor=at;List<ImagePage> pages=new ArrayList<>();
                while(cursor.compareTo(end)<0){
                    check.check();ImagePage page=imagePage(process,cursor);
                    if(page.size()<=0||page.base().compareTo(cursor)>0||!at.subtract(page.allocation()).equals(BigInteger.valueOf(rva))||page.protection()!=2||page.state()!=0x1000||page.type()!=0x1000000
                            ||!imagePin.deviceName().equalsIgnoreCase(mappedImageName(process,cursor)))throw fail("Root loader directory is not in the exact sealed linked image",false);
                    pages.add(page);cursor=page.base().add(BigInteger.valueOf(page.size()));if(pages.size()>R8NativeLoaderRoot.BYTES)throw fail("Loader directory mapping extent unresolved",false);
                }
                byte[] first,second;
                try(ResourceScope scope=ResourceScope.newConfinedScope()){
                    int size=R8NativeLoaderRoot.BYTES;MemorySegment bytes=mem(size,scope),count=mem(8,scope);
                    api.ok("ReadProcessMemory",process,MemoryAddress.ofLong(at.longValue()),bytes.address(),(long)size,count.address());if(getJ(count,0)!=size)throw fail("Actual loader directory readback incomplete",true);first=bytes.toByteArray();check.check();
                    api.ok("ReadProcessMemory",process,MemoryAddress.ofLong(at.longValue()),bytes.address(),(long)size,count.address());if(getJ(count,0)!=size)throw fail("Actual loader directory repeated readback incomplete",true);second=bytes.toByteArray();
                }
                cursor=at;for(ImagePage page:pages){if(!page.equals(imagePage(process,cursor))||!imagePin.deviceName().equalsIgnoreCase(mappedImageName(process,cursor)))throw fail("Actual loader directory mapping changed",false);cursor=page.base().add(BigInteger.valueOf(page.size()));}
                if(!Arrays.equals(first,second))throw fail("Actual sealed loader directory bytes changed",false);
                try{imagePin.verify();}catch(IOException failure){throw fail("Actual loader image pin changed during readback",false);}return first;
            });
        }
        /** Observe only the linked immutable CallPlan in the retained root executable. */
        ImagePlanObservation observeLiveImagePlan(R8ProtectedActorAuthority.LiveWindowsRoot live,BigInteger at,
                long expectedRva,String expectedImageSha256,byte[] expected,R8SymbolJson.Checkpoint check)
                throws R8ExecutionGuard.GuardFailure {
            return observePinnedImagePlan(live,at,expectedRva,expectedImageSha256,imagePin,expected,check);
        }
        ImagePlanObservation observeLiveSharedImagePlan(R8ProtectedActorAuthority.LiveWindowsRoot live,BigInteger at,long expectedRva,
                R8EvidenceStore.ContentRef selected,byte[] expected,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            if(selected==null||!selected.equals(sharedImage)||sharedImagePin==null||sharedImagePinObservation==null)throw fail("Actual admitted shared image pin unavailable",false);
            return observePinnedImagePlan(live,at,expectedRva,selected.sha256(),sharedImagePin,expected,check);
        }
        /** Observe static storage only in the pinned main PE image while its original root remains stopped before payload. */
        StaticImageObservation observeStoppedImageRva(R8ActorLedger.ActorRecord root,R8GuardChannel.Ref image,boolean mainImage,
                                                       long rva,int count,boolean writable,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            return observeStoppedImageRva(root,image,mainImage,rva,count,writable,false,check);
        }
        /** The selected service adapter must have its actual unchanged executable bytes in the held pinned PE image. */
        StaticImageObservation observeStoppedCallbackRva(R8ActorLedger.ActorRecord root,R8GuardChannel.Ref image,long rva,int count,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            return observeStoppedImageRva(root,image,true,rva,count,false,true,check);
        }
        private StaticImageObservation observeStoppedImageRva(R8ActorLedger.ActorRecord root,R8GuardChannel.Ref image,boolean mainImage,
                                                       long rva,int count,boolean writable,boolean executable,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            if(!(spec.control().get("grant") instanceof R8Policy.Grant grant)||!Set.of(R8Product.Target.T_WX,R8Product.Target.T_WA).contains(grant.target())
                    ||loaderStop==null||rva<0||rva>0xffff_ffffL||count<=0||image==null)
                throw fail("Exact stopped Windows static image source unavailable",false);
            R8WindowsFileIdentity.PinnedImage selectedPin;long selectedBase;
            if(mainImage){
                if(loadedImageBase<=0||!imagePin.sha256().equals(image.sha256())||imagePin.size()!=image.sizeBytes())
                    throw fail("Actual main-image static source differs from its retained image pin",false);
                selectedPin=imagePin;selectedBase=loadedImageBase;
            }else{
                if(loaderPlan==null)throw fail("Actual dependency static source has no admitted loader plan",false);
                try{var loaded=loaderPlan.loadedImage(image);selectedPin=loaded.pin();selectedBase=loaded.loaded().base();}
                catch(RuntimeException failure){var unresolved=fail("Actual dependency static source has no unique admitted loaded image",false);unresolved.addSuppressed(failure);throw unresolved;}
            }
            if(selectedBase<=0)throw fail("Actual loaded static image base unavailable",false);
            BigInteger base=BigInteger.valueOf(selectedBase),at=base.add(BigInteger.valueOf(rva));
            if(at.signum()<=0||at.bitLength()>63)throw fail("Actual Windows static image address exceeds native range",false);
            BigInteger end=at.add(BigInteger.valueOf(count));
            return withSuspendedRoot(root,(process,gate)->{
                check.check();
                try{selectedPin.verify();}catch(IOException failure){throw fail("Actual pinned Windows static image changed",false);}
                List<ImagePage> pages=new ArrayList<>();List<Map<String,Object>> facts=new ArrayList<>();BigInteger cursor=at;
                while(cursor.compareTo(end)<0){
                    check.check();ImagePage page=imagePage(process,cursor);BigInteger pageEnd=page.base().add(BigInteger.valueOf(page.size()));
                    boolean protection=executable?Set.of(0x10,0x20).contains(page.protection()):writable?Set.of(4,8).contains(page.protection()):page.protection()==2;
                    if(page.size()<=0||page.base().compareTo(cursor)>0||pageEnd.compareTo(cursor)<=0
                            ||!page.allocation().equals(base)||page.state()!=0x1000||page.type()!=0x1000000||!protection
                            ||!selectedPin.deviceName().equalsIgnoreCase(mappedImageName(process,cursor)))
                        throw fail("Actual Windows selected storage is outside the exact pinned image mapping/protection",false);
                    pages.add(page);facts.add(Json.obj("region_base",page.base().toString(),"allocation_base",page.allocation().toString(),
                            "region_bytes",Long.toString(page.size()),"protection",page.protection(),"state",page.state(),"type",page.type()));
                    cursor=pageEnd;
                    if(pages.size()>count)throw fail("Actual Windows static image mapping extent unresolved",false);
                }
                byte[] first=readLoaderMemory(process,at.longValueExact(),count);check.check();byte[] second=readLoaderMemory(process,at.longValueExact(),count);
                cursor=at;
                for(ImagePage page:pages){
                    ImagePage after=imagePage(process,cursor);
                    if(!page.equals(after)||!selectedPin.deviceName().equalsIgnoreCase(mappedImageName(process,cursor)))
                        throw fail("Actual Windows static image mapping changed during readback",false);
                    cursor=page.base().add(BigInteger.valueOf(page.size()));
                }
                if(!Arrays.equals(first,second))throw fail("Actual Windows static image readback changed while root was stopped",false);
                try{selectedPin.verify();}catch(IOException failure){throw fail("Actual pinned Windows static image changed during readback",false);}
                return new StaticImageObservation(at,rva,selectedPin.sha256(),selectedPin.fileId(),gate,facts,second);
            });
        }
        private ImagePlanObservation observePinnedImagePlan(R8ProtectedActorAuthority.LiveWindowsRoot live,BigInteger at,long expectedRva,
                String expectedImageSha256,R8WindowsFileIdentity.PinnedImage pinned,byte[] expected,R8SymbolJson.Checkpoint check)
                throws R8ExecutionGuard.GuardFailure{
            if(at==null||at.signum()<=0||at.bitLength()>64||expectedRva<0||expectedRva>0xffffffffL
                    ||expected==null||expected.length!=R8NativeHelperPlans.CALL_PLAN_BYTES)
                throw fail("Exact linked native CallPlan geometry required",false);
            byte[] requested=expected.clone();
            return withLiveRoot(live,(process,gate)->{
                check.check();
                try{pinned.verify();}catch(IOException failure){throw fail("Actual pinned CallPlan image file changed",false);}
                if(!pinned.sha256().equals(expectedImageSha256))throw fail("Actual linked image differs from retained image",false);
                ImagePage before=imagePage(process,at);
                BigInteger end=at.add(BigInteger.valueOf(requested.length));
                if(before.size()<=0||before.base().compareTo(at)>0
                        ||end.compareTo(before.base().add(BigInteger.valueOf(before.size())))>0
                        ||!at.subtract(before.allocation()).equals(BigInteger.valueOf(expectedRva))
                        ||before.protection()!=2||before.state()!=0x1000||before.type()!=0x1000000)
                    throw fail("Actual native CallPlan is not in its read-only image region",false);
                if(!pinned.deviceName().equalsIgnoreCase(mappedImageName(process,at)))
                    throw fail("Actual native CallPlan mapping differs from retained image",false);
                byte[] first=readImagePlan(process,at);check.check();
                byte[] second=readImagePlan(process,at);ImagePage after=imagePage(process,at);
                if(!before.equals(after)||!pinned.deviceName().equalsIgnoreCase(mappedImageName(process,at))
                        ||!Arrays.equals(requested,first)||!Arrays.equals(first,second))
                    throw fail("Actual native CallPlan bytes or image mapping changed",false);
                try{pinned.verify();}catch(IOException failure){throw fail("Actual pinned CallPlan image file changed during observation",false);}
                return new ImagePlanObservation(at,expectedRva,pinned.sha256(),pinned.fileId(),gate,
                        Json.obj("allocation_base",before.allocation().toString(),"region_base",before.base().toString(),
                                "region_bytes",Long.toString(before.size()),"protection",before.protection(),
                                "state",before.state(),"type",before.type()),first);
            });
        }
        /** Reobserve the guard-owned process after resume without exposing a reusable process handle. */
        <T> T withLiveRoot(R8ProtectedActorAuthority.LiveWindowsRoot live,R8WindowsProtectedMapping.LiveOperation<T> operation)throws R8ExecutionGuard.GuardFailure{
            if(!access.tryLock())throw fail("Actual live native root already has a protected observation",false);
            try{verifyLive(live);T result=operation.perform(retainedProcess,proof.evidence());verifyLive(live);return result;}
            finally{access.unlock();closeIfIdle();}
        }
        private void verifyLive(R8ProtectedActorAuthority.LiveWindowsRoot live)throws R8ExecutionGuard.GuardFailure{
            if(!closed||!retainedForLive||handlesClosed||!proof.equals(live.gate())||!proof.root().equals(live.root()))throw fail("Actual resumed native root handle custody unavailable",false);
            actorAuthority.verifyLiveWindowsRoot(spec.operationId(),live);
            if(processCreation(retainedProcess)!=creation||!member(retainedProcess,retainedRun)||!member(retainedProcess,retainedGroup)||!member(retainedProcess,retainedLeaf)||api.i("WaitForSingleObject",retainedProcess,0)!=WAIT_TIMEOUT)
                throw fail("Actual resumed native process generation or nested Jobs differ",false);
            verifyChild(spec,retainedProcess);verifyAppContainer(api,retainedProcess,sid);verifyNativeImage(retainedProcess);
        }
        private void verifyCallbackDispatchReady()throws R8ExecutionGuard.GuardFailure{
            if(!callbackDebugger)return;
            if(callbackDebugThread!=Thread.currentThread()||callbackInstallation==null||callbackSupervisor==null||callbackMaterial==null
                    ||callbackEvidenceRegistry==null||callbackServiceEffects==null||callbackSourceAuthority==null||callbackSuccessorPool==null
                    ||identityCallbacks.isEmpty()||callbackControllers.size()!=identityCallbacks.size()
                    ||!callbackControllers.keySet().equals(callbackTerminalInstallations.keySet())
                    ||!callbackControllers.keySet().equals(callbackProviderBackings.keySet())
                    ||!callbackControllers.keySet().equals(callbackTerminalReadBackings.keySet())
                    ||!callbackControllers.keySet().equals(callbackTerminalFrameBackings.keySet()))
                throw fail("Actual Windows callback dispatch, terminal backing, or effect authority is incomplete before payload release",false);
            callbackSupervisor.verifyControllerNativeProof(callbackInstallation);
            Map<String,Object> installed=callbackSupervisor.readNativeAdmissionContent(callbackInstallation);
            List<String> expectedSites=callbackControllers.keySet().stream().map(value->Long.toString(value)).toList();
            if(!(spec.control().get("actualNativeEffectLease") instanceof R8EffectBroker.Lease effectLease))
                throw fail("Actual Windows callback effect lease is unavailable before payload release",false);
            if(!"ACTUAL_WINDOWS_NATIVE_IDENTITY_CALLBACK_TRAP_INSTALLATION".equals(installed.get("kind"))
                    ||!callbackSupervisor.nativeAdmissionScope().identity().equals(installed.get("identity"))
                    ||!proof.evidence().wire().equals(installed.get("actual_root_gate_ref"))
                    ||!effectLease.id.equals(installed.get("lease_id"))
                    ||!Long.toString(born.threadId()).equals(installed.get("actual_primary_thread_id"))
                    ||!Boolean.TRUE.equals(installed.get("actual_debugger_retained"))
                    ||!Boolean.TRUE.equals(installed.get("actual_payload_unstarted"))
                    ||!Boolean.TRUE.equals(installed.get("actual_dispatch_handler_installed"))
                    ||!expectedSites.equals(installed.get("actual_generic_controller_sites")))
                throw fail("Actual Windows callback dispatch installation evidence differs from the retained root",false);
            try(ResourceScope scratch=ResourceScope.newConfinedScope()){
                MemorySegment debugger=mem(4,scratch);api.ok("CheckRemoteDebuggerPresent",retainedProcess,debugger.address());
                if(getI(debugger,0)==0)throw fail("Actual Windows callback debugger is not retained at payload release",false);
            }
        }
        private void verifyNativeExitObserverReady()throws R8ExecutionGuard.GuardFailure{
            if(!nativeExitDebugger)throw fail("Actual Windows native terminal observer is not retained before payload release",false);
            try(ResourceScope scratch=ResourceScope.newConfinedScope()){
                MemorySegment debugger=mem(4,scratch);api.ok("CheckRemoteDebuggerPresent",retainedProcess,debugger.address());
                if(getI(debugger,0)==0)throw fail("Actual Windows native terminal observer is detached before payload release",false);
            }
        }
        private void verify(R8ActorLedger.ActorRecord root)throws R8ExecutionGuard.GuardFailure{
            if(closed||!proof.root().equals(root)||born.pid()!=root.birth().identity().pid()||!Long.toUnsignedString(creation).equals(root.birth().identity().generation()))throw fail("Actual suspended native root gate differs or closed",false);
            actorAuthority.verifyNativeGate(spec.operationId(),proof);
            if(processCreation(retainedProcess)!=creation||!member(retainedProcess,retainedRun)||!member(retainedProcess,retainedGroup)||!member(retainedProcess,retainedLeaf)||api.i("WaitForSingleObject",retainedProcess,0)!=WAIT_TIMEOUT||api.i("WaitForSingleObject",retainedThread,0)!=WAIT_TIMEOUT)
                throw fail("Actual gated native root no longer has its original live generation and nested Jobs",false);
            if(observeInitialThread()!=threadCreation)throw fail("Actual primary thread generation changed",false);
            verifyChild(spec,retainedProcess);verifyAppContainer(api,retainedProcess,sid);verifyNativeImage(retainedProcess);
            if(closed)throw fail("Actual native root gate closed during physical verification",false);
        }
        void closeForRelease()throws R8ExecutionGuard.GuardFailure{
            if(!access.tryLock())throw fail("Protected native mapping operation remains active before release",false);
            try{
                verify(proof.root());
                if(loaderStop==null)throw fail("Actual pre-payload Windows loader entry stop unavailable",false);
                verifyCallbackDispatchReady();
                if(!callbackDebugger)verifyNativeExitObserverReady();
                if(sharedImage!=null){
                    if(sharedImagePin==null||sharedImagePinObservation==null)throw fail("Actual shared image pin incomplete before release",false);
                    try{sharedImagePin.verify();}catch(IOException failed){throw fail("Actual shared image pin changed before release",false);}
                }
                activation.beginNativeRelease();closed=true;retainedForLive=true;
            }finally{access.unlock();closeIfIdle();}
        }
        void closeForStop(){
            if(callbackDebugger&&!retainedForLive){
                if(access.tryLock())try{retireHeldCallbackDebugger();}catch(RuntimeException|R8ExecutionGuard.GuardFailure unresolved){closeFailure=true;run.incomplete=true;}finally{access.unlock();}
                else{closeFailure=true;run.incomplete=true;}
            }
            if(nativeExitDebugger&&!retainedForLive)try{retireNativeExitDebuggerAtEntry();}catch(RuntimeException|R8ExecutionGuard.GuardFailure unresolved){closeFailure=true;run.incomplete=true;}
            closed=true;retainedForLive=false;closeIfIdle();
        }
        private void retireNativeExitDebuggerAtEntry()throws R8ExecutionGuard.GuardFailure{
            if(!nativeExitDebugger)return;
            if(!access.tryLock())throw fail("Actual Windows entry debugger retirement is busy",true);
            try(ResourceScope scratch=ResourceScope.newConfinedScope()){
                int state=api.i("WaitForSingleObject",retainedProcess,0);
                if(state==WAIT_TIMEOUT){
                    var layout=ContextLayout.forMachine(machineCode(text(spec.control(),"expectedProcessMachine")));
                    MemorySegment context=MemorySegment.allocateNative(layout.bytes(),16,scratch);getDebugContext(context,layout);
                    if(instructionPointer(context,layout)!=stoppedEntry)throw fail("Actual Windows entry changed before debugger retirement",true);
                    requireNoDebugBreakpoints(context,layout);
                }else if(state!=WAIT_OBJECT)throw fail("Actual Windows entry process retirement state unavailable",true);
                api.ok("DebugActiveProcessStop",(int)born.pid());
                MemorySegment debugger=mem(4,scratch);api.ok("CheckRemoteDebuggerPresent",retainedProcess,debugger.address());
                if(getI(debugger,0)!=0)throw fail("Actual Windows entry debugger detachment unavailable",true);
                nativeExitDebugger=false;
            }finally{access.unlock();}
        }
        void retireNativeExitDebuggerAfterStop(boolean terminationRequested)throws R8ExecutionGuard.GuardFailure{
            if(!nativeExitDebugger)return;
            if(!terminationRequested||!access.tryLock())throw fail("Actual Windows terminal debugger stop custody unresolved",true);
            R8ExecutionGuard.GuardFailure unresolved=null;
            try{
                try{observeNativeExitEvents();}catch(R8ExecutionGuard.GuardFailure|RuntimeException failed){run.incomplete=true;unresolved=fail("Actual Windows terminal event finalization unresolved",true);unresolved.addSuppressed(failed);}
                try(ResourceScope scratch=ResourceScope.newConfinedScope()){
                    api.ok("DebugActiveProcessStop",(int)born.pid());
                    MemorySegment debugger=mem(4,scratch);api.ok("CheckRemoteDebuggerPresent",retainedProcess,debugger.address());
                    if(getI(debugger,0)!=0)throw fail("Actual stopped Windows terminal debugger detachment unavailable",true);
                    nativeExitDebugger=false;
                }catch(R8ExecutionGuard.GuardFailure|RuntimeException failed){
                    run.incomplete=true;
                    if(unresolved==null){unresolved=fail("Actual stopped Windows terminal debugger detachment unavailable",true);unresolved.addSuppressed(failed);}
                    else unresolved.addSuppressed(failed);
                }
                if(unresolved!=null)throw unresolved;
            }finally{access.unlock();}
        }
        private void retireHeldCallbackDebugger()throws R8ExecutionGuard.GuardFailure{
            if(!callbackDebugger)return;
            if(callbackDebugThread!=Thread.currentThread()||pendingCallbackPid!=0)throw fail("Actual callback debugger retirement is outside its owning thread/held event",true);
            try(ResourceScope scratch=ResourceScope.newConfinedScope()){
                MemorySegment debugger=mem(4,scratch);int state=api.i("WaitForSingleObject",retainedProcess,0);api.ok("CheckRemoteDebuggerPresent",retainedProcess,debugger.address());
                if(getI(debugger,0)==0){if(state!=WAIT_OBJECT)throw fail("Actual callback debugger unexpectedly detached while root lives",true);callbackDebugger=false;return;}
                if(state==WAIT_TIMEOUT){var layout=ContextLayout.forMachine(machineCode(text(spec.control(),"expectedProcessMachine")));MemorySegment context=MemorySegment.allocateNative(layout.bytes(),16,scratch);getDebugContext(context,layout);
                    if(instructionPointer(context,layout)!=stoppedEntry)throw fail("Actual callback debugger root is not held at its unstarted entry",true);
                    clearCallbackBreakpoints(context,layout);api.ok("SetThreadContext",retainedThread,context.address());getDebugContext(context,layout);requireNoDebugBreakpoints(context,layout);if(instructionPointer(context,layout)!=stoppedEntry)throw fail("Actual Windows held entry changed during callback breakpoint retirement",true);
                }else if(state!=WAIT_OBJECT)throw fail("Actual callback debugger process retirement observation unavailable",true);
                api.ok("DebugActiveProcessStop",(int)born.pid());api.ok("CheckRemoteDebuggerPresent",retainedProcess,debugger.address());if(getI(debugger,0)!=0)throw fail("Actual callback debugger detachment unavailable",true);callbackDebugger=false;
            }
        }
        /** A pending debug event is never continued until the independent Job stop has been requested. */
        void retireCallbackDebuggerAfterStop(boolean terminationRequested)throws R8ExecutionGuard.GuardFailure{
            if(!callbackDebugger)return;
            if(!terminationRequested||callbackDebugThread!=Thread.currentThread()||!access.tryLock())throw fail("Actual Windows callback debugger stop custody unresolved",true);
            try{
                if(pendingCallbackPid!=0){api.ok("ContinueDebugEvent",(int)pendingCallbackPid,(int)pendingCallbackTid,pendingDebugContinueStatus);pendingCallbackPid=0;pendingCallbackTid=0;pendingDebugContinueStatus=0x00010002;}
                api.ok("DebugActiveProcessStop",(int)born.pid());
                try(ResourceScope scratch=ResourceScope.newConfinedScope()){MemorySegment debugger=mem(4,scratch);api.ok("CheckRemoteDebuggerPresent",retainedProcess,debugger.address());if(getI(debugger,0)!=0)throw fail("Actual stopped callback debugger detachment unavailable",true);}
                callbackDebugger=false;
            }finally{access.unlock();}
        }
        private void closeIfIdle(){if(closed&&!retainedForLive&&!callbackDebugger&&!nativeExitDebugger&&access.tryLock())try{closeRetained();}finally{access.unlock();}}
        private void closeRetained(){if(handlesClosed)return;if(callbackServiceEffects!=null&&!callbackServiceEffects.retireConsoleStreams())closeFailure=true;for(MemoryAddress handle:List.of(retainedProcess,retainedThread,retainedRun,retainedGroup,retainedLeaf))try{if(api.i("CloseHandle",handle)==0)closeFailure=true;}catch(RuntimeException failed){closeFailure=true;}if(!imagePin.closeKnown())closeFailure=true;if(sharedImagePin!=null&&!sharedImagePin.closeKnown())closeFailure=true;if(loaderPlan!=null&&!loaderPlan.retire())closeFailure=true;handlesClosed=true;}
        boolean actualHandlesClosed(){return handlesClosed&&!closeFailure;}
    }
    enum SettlementState { KNOWN_COMPLETE, KNOWN_PARTIAL, UNKNOWN }
    record IsolationSettlement(String runId,String operationId,String providerId,String guardIdentity,
                               SettlementState state,List<String> effectObservationIds,
                               List<R8GuardedWriteReceipt> writeReceipts,Map<String,Object> observations) {
        IsolationSettlement {
            effectObservationIds=List.copyOf(effectObservationIds);
            writeReceipts=List.copyOf(writeReceipts);observations=Map.copyOf(observations);
        }
        boolean exact(IsolationDomain domain) {
            if(!domain.runId().equals(runId)||!domain.operationId().equals(operationId)
                    ||!domain.providerId().equals(providerId)||!domain.identity().equals(guardIdentity)
                    ||state==null||effectObservationIds.isEmpty()||observations.isEmpty()
                    ||new java.util.HashSet<>(effectObservationIds).size()!=effectObservationIds.size())return false;
            Set<String> slots=new java.util.HashSet<>();
            for(R8GuardedWriteReceipt r:writeReceipts)
                if(!runId.equals(r.runId())||!operationId.equals(r.operationId())
                        ||!guardIdentity.equals(r.producerGuardIdentity())||!r.path().startsWith(domain.approvedRoot())
                        ||!slots.add(r.slotId()))return false;
            return true;
        }
        Map<String,Object> evidence() {
            return Map.of("runId",runId,"operationId",operationId,"providerId",providerId,
                    "guardIdentity",guardIdentity,"state",state.name(),"effectObservationIds",effectObservationIds,
                    "writeReceipts",writeReceipts.stream().map(R8GuardedWriteReceipt::evidence).toList(),"observations",observations);
        }
    }

    private final Map<String,RunJob> runs=new HashMap<>();
    private record AdmissionKey(String runId,String operationId) {}
    private final Map<AdmissionKey,IsolationAdmission> admissions=new HashMap<>();
    private Win api;
    private String configuredLibraryIdentity;

    private static R8ExecutionGuard.GuardFailure fail(String message,boolean unknown) {
        return new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE",message,unknown);
    }
    private static R8ExecutionGuard.Preflight blocked(String message){
        return new R8ExecutionGuard.Preflight(false,message,Map.of("reason",message));
    }

    private static final class Win {
        private final CLinker linker=CLinker.getInstance();
        private final Map<String,MethodHandle> calls=new HashMap<>();
        Win(Path kernel,Path psapi,Path advapi) {
            System.load(kernel.toString());System.load(psapi.toString());System.load(advapi.toString());
            bind("CreateJobObjectW",P,P,P);bind("SetInformationJobObject",I,P,I,P,I);
            bind("QueryInformationJobObject",I,P,I,P,I,P);
            bind("AssignProcessToJobObject",I,P,P);bind("IsProcessInJob",I,P,P,P);
            bind("TerminateJobObject",I,P,I);bind("CloseHandle",I,P);
            bind("GetLastError",I);bind("GetActiveProcessorCount",I,S);
            bind("OpenProcess",P,I,I,I);bind("GetProcessTimes",I,P,P,P,P,P);
            bind("GetThreadId",I,P);bind("GetProcessIdOfThread",I,P);bind("GetThreadTimes",I,P,P,P,P,P);
            bind("GetThreadContext",I,P,P);bind("GetSystemInfo",null,P);
            bind("SetThreadContext",I,P,P);bind("SuspendThread",I,P);
            bind("WaitForDebugEvent",I,P,I);bind("ContinueDebugEvent",I,I,I,I);
            bind("DebugActiveProcessStop",I,I);bind("CheckRemoteDebuggerPresent",I,P,P);
            bind("GetProcessMemoryInfo",I,P,P,I);bind("GetProcessImageFileNameW",I,P,P,I);
            bind("GetMappedFileNameW",I,P,P,P,I);bind("VirtualQueryEx",J,P,P,P,J);bind("ReadProcessMemory",I,P,P,P,J,P);bind("WriteProcessMemory",I,P,P,P,J,P);bind("VirtualProtectEx",I,P,P,J,I,P);
            bind("WaitForSingleObject",I,P,I);
            bind("GetExitCodeProcess",I,P,P);bind("TerminateProcess",I,P,I);
            bind("GetCurrentProcess",P);bind("IsWow64Process2",I,P,P,P);bind("OpenProcessToken",I,P,I,P);
            bind("DuplicateHandle",I,P,P,P,P,I,I,I);bind("CompareObjectHandles",I,P,P);bind("GetHandleInformation",I,P,P);
            bind("GetTokenInformation",I,P,I,P,I,P);bind("EqualSid",I,P,P);
            bind("ConvertStringSidToSidW",I,P,P);bind("LocalFree",P,P);
            bind("CreateFileW",P,P,I,I,P,I,I,P);
            bind("CreatePipe",I,P,P,P,I);
            bind("SetHandleInformation",I,P,I,I);
            bind("PeekNamedPipe",I,P,P,I,P,P,P);
            bind("GetFileInformationByHandleEx",I,P,I,P,I);
            bind("GetFileSizeEx",I,P,P);
            bind("ReadFile",I,P,P,I,P,P);
            bind("WriteFile",I,P,P,I,P,P);
            bind("InitializeProcThreadAttributeList",I,P,I,I,P);
            bind("UpdateProcThreadAttribute",I,P,I,J,P,J,P,P);
            bind("DeleteProcThreadAttributeList",null,P);
            bind("CreateProcessW",I,P,P,P,P,I,I,P,P,P,P);
            bind("ResumeThread",I,P);bind("QueryInterruptTimePrecise",null,P);
        }
        private static Class<?> carrier(MemoryLayout l) {
            if (l==null)return void.class;if (l.equals(P))return MemoryAddress.class;
            if(l.equals(J))return long.class;if(l.equals(S))return short.class;
            return int.class;
        }
        private void bind(String name,MemoryLayout ret,MemoryLayout... params) {
            MemoryAddress addr=SymbolLookup.loaderLookup().lookup(name)
                    .or(()->CLinker.systemLookup().lookup(name)).orElseThrow(()->new IllegalStateException("Missing OS symbol "+name));
            Class<?>[] types=Arrays.stream(params).map(Win::carrier).toArray(Class<?>[]::new);
            FunctionDescriptor desc=ret==null?FunctionDescriptor.ofVoid(params):FunctionDescriptor.of(ret,params);
            calls.put(name,linker.downcallHandle(addr,MethodType.methodType(carrier(ret),types),desc));
        }
        Object call(String name,Object... args) {
            try {return calls.get(name).invokeWithArguments(args);}
            catch(Throwable e){throw new IllegalStateException("Win32 invocation failed: "+name,e);}
        }
        int i(String name,Object... args){return (int)call(name,args);}
        long l(String name,Object... args){return (long)call(name,args);}
        MemoryAddress p(String name,Object... args){return (MemoryAddress)call(name,args);}
        void ok(String name,Object... args) throws R8ExecutionGuard.GuardFailure {
            if(i(name,args)==0)throw fail(name+" Win32 error "+Integer.toUnsignedString(i("GetLastError")),false);
        }
        void close(MemoryAddress h){if(valid(h))i("CloseHandle",h);}
    }

    private static boolean valid(MemoryAddress h){return h!=null&&!h.equals(NULL)&&h.toRawLongValue()!=-1;}
    private static MemorySegment mem(long n,ResourceScope s){return MemorySegment.allocateNative(n,8,s).fill((byte)0);}
    private MemoryAddress duplicateGateHandle(MemoryAddress original)throws R8ExecutionGuard.GuardFailure{try(ResourceScope s=ResourceScope.newConfinedScope()){
        MemorySegment out=mem(8,s),flags=mem(4,s);MemoryAddress self=api.p("GetCurrentProcess");api.ok("DuplicateHandle",self,original,self,out.address(),0,0,2);MemoryAddress handle=getP(out,0);
        if(!valid(handle))throw fail("Actual independent native gate handle unavailable",true);
        try{api.ok("GetHandleInformation",handle,flags.address());if((getI(flags,0)&1)!=0||api.i("CompareObjectHandles",original,handle)==0)throw fail("Actual native gate handle identity or inheritance differs",false);return handle;}
        catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){if(api.i("CloseHandle",handle)==0)failure.addSuppressed(fail("Actual duplicate gate handle closure unresolved",true));throw failure;}
    }}
    private static MemoryAddress wstr(String value,ResourceScope scope) {
        if(value.indexOf('\0')>=0)throw new IllegalArgumentException("NUL in Windows argument");
        MemorySegment m=mem(Math.multiplyExact(value.length()+1L,2L),scope);
        for(int i=0;i<value.length();i++)MemoryAccess.setShortAtOffset(m,2L*i,(short)value.charAt(i));
        return m.address();
    }
    private static void setI(MemorySegment b,long off,int v){MemoryAccess.setIntAtOffset(b,off,v);}
    private static int getI(MemorySegment b,long off){return MemoryAccess.getIntAtOffset(b,off);}
    private static void setJ(MemorySegment b,long off,long v){MemoryAccess.setLongAtOffset(b,off,v);}
    private static long getJ(MemorySegment b,long off){return MemoryAccess.getLongAtOffset(b,off);}
    private static void setP(MemorySegment b,long off,MemoryAddress v){MemoryAccess.setAddressAtOffset(b,off,v);}
    private static MemoryAddress getP(MemorySegment b,long off){return MemoryAccess.getAddressAtOffset(b,off);}

    private static String hash(Path p) throws IOException {
        try(var in=Files.newInputStream(p)) {
            MessageDigest d=MessageDigest.getInstance("SHA-256");byte[] buf=new byte[65536];long total=0;
            int n;while((n=in.read(buf))!=-1){total+=n;if(total>268435456)throw new IOException("Image exceeds verification bound");d.update(buf,0,n);}
            return HexFormat.of().formatHex(d.digest());
        }catch(java.security.NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
    private static String domainIdentity(R8ExecutionGuard.Spec spec,long pid,long creation,String sid) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(
                    Json.bytes(List.of(PROVIDER_ID,spec.runId(),spec.operationId(),Long.toString(pid),
                            Long.toUnsignedString(creation),sid))));
        } catch(java.security.NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
    private static String text(Map<String,Object> c,String k) {
        Object v=c.get(k);if(!(v instanceof String s)||s.isBlank())throw new IllegalArgumentException("Missing actual "+k);return s;
    }
    private static long number(Map<String,Object> c,String k,long max) {
        Object v=c.get(k);long n=v instanceof Long x?x:v instanceof Integer x?x.longValue():Long.parseLong(text(c,k));
        if(n<=0||n>max)throw new IllegalArgumentException("Invalid actual "+k);return n;
    }
    private Path library(Map<String,Object> c,String file) throws IOException {
        Path system=Path.of(System.getenv("SystemRoot"),"System32").toRealPath();
        Path p=system.resolve(file).toRealPath();
        if(!p.startsWith(system)||!hash(p).equals(text(c,file+"Sha256")))
            throw new IOException("Pinned Windows library identity mismatch "+file);
        return p;
    }

    private static MemorySegment tokenInfo(Win w,MemoryAddress token,int type,ResourceScope scope)
            throws R8ExecutionGuard.GuardFailure {
        MemorySegment size=mem(8,scope);
        int first=w.i("GetTokenInformation",token,type,NULL,0,size.address());
        int n=getI(size,0);
        if(first!=0||w.i("GetLastError")!=122||n<=0||n>65536)throw fail("Invalid token info size",false);
        MemorySegment b=mem(n,scope);
        w.ok("GetTokenInformation",token,type,b.address(),n,size.address());
        if(getI(size,0)>n)throw fail("Token information overflow",false);
        return b;
    }
    private static void verifyAppContainer(Win w,MemoryAddress process,String sid)
            throws R8ExecutionGuard.GuardFailure {
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment tp=mem(8,s), sp=mem(8,s);
            w.ok("OpenProcessToken",process,8,tp.address());
            MemoryAddress token=getP(tp,0);
            try{
                w.ok("ConvertStringSidToSidW",wstr(sid,s),sp.address());
                MemoryAddress expected=getP(sp,0);
                try{
                    if(getI(tokenInfo(w,token,29,s),0)!=1||getI(tokenInfo(w,token,30,s),0)!=0)
                        throw fail("Actual restricted zero-capability AppContainer unavailable",false);
                    MemoryAddress actual=getP(tokenInfo(w,token,31,s),0);
                    if(!valid(actual)||w.i("EqualSid",actual,expected)==0)
                        throw fail("Actual AppContainer identity mismatch",false);
                }finally{w.p("LocalFree",expected);}
            }finally{w.close(token);}
        }
    }
    @Override public synchronized R8ExecutionGuard.Preflight preflight(R8ExecutionGuard.Spec spec) {
        try {
            if(R8Product.Host.current()!=R8Product.Host.WINDOWS)return blocked("Windows JDK17 native control ABI required");
            Map<String,Object> c=spec.control();
            if(!(c.get("grant") instanceof R8Policy.Grant grant)
                    || !(c.get("isolationVerifier") instanceof IsolationVerifier verifier))
                return blocked("Actual trusted Windows confinement and effect controller unavailable");
            String arch=System.getProperty("os.arch","").toLowerCase(java.util.Locale.ROOT);
            String controlMachine=Set.of("amd64","x86_64").contains(arch)?"AMD64":Set.of("aarch64","arm64").contains(arch)?"ARM64":null;
            String approvedControlMachine=text(c,"controlProcessMachine"),nativeMachine=text(c,"hostNativeMachine");
            String targetMachine=switch(grant.target()){case T_WX->"AMD64";case T_WA->"ARM64";default->null;};
            if(controlMachine==null||!controlMachine.equals(approvedControlMachine))
                return blocked("Actual Windows control JVM architecture differs from the approved controller");
            if(targetMachine==null||!targetMachine.equals(nativeMachine)||!targetMachine.equals(text(c,"expectedProcessMachine"))
                    ||!windowsControlRouteAllowed(approvedControlMachine,nativeMachine))
                return blocked("Actual Windows target, native host, worker and control architecture route differ");
            grant.require(R8Policy.Action.valueOf(text(c,"action")));
            grant.require(R8Policy.Action.WRITE_STAGING);
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,spec.workingDirectory(),true);
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,spec.stdout(),false);
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,spec.stderr(),false);
            if(spec.stdin()!=null)grant.requireRoot(R8Policy.RootAccess.READ_ONLY,spec.stdin(),true);
            long stderrLimit=streamLimit(spec,spec.stderr(),"stderr_bytes");
            if(!Boolean.TRUE.equals(c.get("guardWorker"))){
                long stdoutLimit=streamLimit(spec,spec.stdout(),"stdout_bytes"),total=Math.addExact(stdoutLimit,stderrLimit);
                var lease=(R8EffectBroker.Lease)c.get("actualNativeEffectLease");
                if(total>spec.outputLimit()||total>lease.reservation.bound("io_bytes")||total>lease.reservation.bound("filesystem_write_bytes")||total>lease.reservation.bound("total_artifact_bytes"))return blocked("Actual bounded stream captures do not fit the common reservation");
            }
            Path image=Path.of(spec.argv().get(0)).toRealPath();
            if(!image.equals(Path.of(spec.argv().get(0)))||!hash(image).equals(text(c,"executableSha256")))
                return blocked("Actual pinned image identity mismatch");
            Path k=library(c,"kernel32.dll"),p=library(c,"psapi.dll"),a=library(c,"advapi32.dll");
            R8FileIdentity.bindWindows(k,text(c,"kernel32.dllSha256"));
            String id=text(c,"kernel32.dllSha256")+text(c,"psapi.dllSha256")+text(c,"advapi32.dllSha256");
            if(api==null){api=new Win(k,p,a);configuredLibraryIdentity=id;}
            if(!id.equals(configuredLibraryIdentity))return blocked("Controller library identity changed");
            verifyHost(c);
            String sid=text(c,"appContainerSid");
            if(!sid.startsWith("S-1-15-2-"))return blocked("Approved AppContainer package SID required");
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                MemorySegment address=mem(8,scope);api.ok("ConvertStringSidToSidW",wstr(sid,scope),address.address());
                MemoryAddress expected=getP(address,0);if(!valid(expected))return blocked("Actual approved AppContainer SID unavailable");
                api.p("LocalFree",expected);
            }
            IsolationAdmission actual=bounded(()->verifier.verifyActual(spec,sid),5_000_000_000L);
            if(actual==null||!actual.exact(spec,sid))return blocked("Actual confinement broker proof unavailable");
            long wc=grant.profile().aggregate("cpu_ms"),wm=grant.profile().aggregate("memory_bytes");
            int wp=Math.toIntExact(grant.profile().cap("process_tree_limit")),cpus=cpuCount(c);
            MemoryAddress probe=api.p("CreateJobObjectW",NULL,NULL);
            if(!valid(probe))return blocked("Actual Job creation unavailable");
            Map<String,Object> probeReadback;
            try{probeReadback=configure(probe,wc,wm,wp,cpus);}finally{api.close(probe);}
            admissions.put(new AdmissionKey(spec.runId(),spec.operationId()),actual);
            return new R8ExecutionGuard.Preflight(true,"Actual Job and approved AppContainer SID preflight",Map.of(
                    "sdk_identity",text(c,"sdkIdentity"),"isolation",actual.actualControlEvidence(),"appcontainer_sid",sid,
                    "cpu_cpus",cpus,"whole_cpu_ms",wc,"whole_rss_bytes",wm,"probe_job_readback",probeReadback));
        }catch(Exception|LinkageError e){return blocked("Windows preflight unavailable: "+e.getClass().getSimpleName()+": "+e.getMessage());}
    }

    private int cpuCount(Map<String,Object> control) {
        int actual=api.i("GetActiveProcessorCount",(short)0xffff);
        if(actual<=0||number(control,"eligibleCpuCount",Integer.MAX_VALUE)!=actual)throw new IllegalStateException("Actual system CPU count unavailable");
        return (int)number(control,"cpuQuotaCpus",actual);
    }
    private Map<String,Object> configure(MemoryAddress job,long cpu,long rss,int count,int cpus)
            throws R8ExecutionGuard.GuardFailure {
        try(ResourceScope s=ResourceScope.newConfinedScope()) {
            MemorySegment b=mem(144,s);setJ(b,8,Math.multiplyExact(cpu,10000));
            setI(b,16,JOB_FLAGS);setI(b,40,count);setJ(b,120,rss);
            api.ok("SetInformationJobObject",job,9,b.address(),144);
            MemorySegment end=mem(4,s);api.ok("SetInformationJobObject",job,6,end.address(),4);
            int actual=api.i("GetActiveProcessorCount",(short)0xffff);
            int rate=(int)((10000L*cpus)/actual);
            if(rate<=0||rate>10000)throw fail("Invalid actual CPU hard cap",false);
            MemorySegment c=mem(8,s);setI(c,0,5);setI(c,4,rate);
            api.ok("SetInformationJobObject",job,15,c.address(),8);
            MemorySegment got=mem(144,s), cr=mem(8,s), endRead=mem(4,s);
            api.ok("QueryInformationJobObject",job,9,got.address(),144,NULL);
            api.ok("QueryInformationJobObject",job,15,cr.address(),8,NULL);
            api.ok("QueryInformationJobObject",job,6,endRead.address(),4,NULL);
            if(getJ(got,8)!=cpu*10000||getI(got,16)!=JOB_FLAGS||getI(got,40)!=count
                    ||getJ(got,120)!=rss||getI(cr,0)!=5||getI(cr,4)!=rate||getI(endRead,0)!=0)
                throw fail("Actual Job control readback mismatch",false);
            return Map.of("job_cpu_100ns",Long.toString(getJ(got,8)),"limit_flags",Integer.toUnsignedString(getI(got,16)),
                    "active_process_limit",getI(got,40),"job_commit_limit_bytes",Long.toString(getJ(got,120)),
                    "cpu_rate_flags",getI(cr,0),"cpu_rate_100ths_percent",getI(cr,4),"termination_action",getI(endRead,0),
                    "measurement_clock_ns",Long.toString(timeNs()));
        }
    }
    private record Accounting(long ticks,long cpuMs,int active,int total,int limitTerminated) {}
    private Accounting accounting(MemoryAddress job) throws R8ExecutionGuard.GuardFailure {
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment b=mem(48,s);api.ok("QueryInformationJobObject",job,1,b.address(),48,NULL);
            long ticks=Math.addExact(getJ(b,0),getJ(b,8));
            if(ticks<0)throw fail("Invalid cumulative CPU accounting",true);
            long ms=ticks/10000+(ticks%10000==0?0:1);
            return new Accounting(ticks,ms,getI(b,40),getI(b,36),getI(b,44));
        }
    }
    private List<Long> pids(MemoryAddress job,int max) throws R8ExecutionGuard.GuardFailure {
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            int size=8+8*max;MemorySegment b=mem(size,s);
            api.ok("QueryInformationJobObject",job,3,b.address(),size,NULL);
            int assigned=getI(b,0),listed=getI(b,4);
            if(assigned!=listed||listed<0||listed>max)throw fail("Incomplete Job PID census",true);
            List<Long> out=new ArrayList<>();
            for(int i=0;i<listed;i++){
                long pid=getJ(b,8L+8L*i);if(pid<=0||pid>0xffff_ffffL)throw fail("Invalid actual PID",true);
                out.add(pid);
            }
            if(out.stream().distinct().count()!=listed)throw fail("Duplicate Job PID",true);
            out.sort(Long::compare);return out;
        }
    }

    private record ProcessIdentity(long pid,long creationTicks) {}
    private record Resident(long bytes,List<Long> pids,List<Map<String,Object>> records,Set<ProcessIdentity> identities) {}
    private long timeNs(){
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment b=mem(8,s);api.call("QueryInterruptTimePrecise",b.address());
            return Math.multiplyExact(getJ(b,0),100);
        }
    }
    private long processCreation(MemoryAddress process) throws R8ExecutionGuard.GuardFailure {
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment b=mem(32,s);api.ok("GetProcessTimes",process,b.address(),
                    b.address().addOffset(8),b.address().addOffset(16),b.address().addOffset(24));
            return getJ(b,0);
        }
    }
    private long threadCreation(MemoryAddress thread) throws R8ExecutionGuard.GuardFailure {
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment b=mem(32,s);api.ok("GetThreadTimes",thread,b.address(),
                    b.address().addOffset(8),b.address().addOffset(16),b.address().addOffset(24));
            return getJ(b,0);
        }
    }
    private boolean member(MemoryAddress process,MemoryAddress job) throws R8ExecutionGuard.GuardFailure {
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment b=mem(4,s);api.ok("IsProcessInJob",process,job,b.address());return getI(b,0)!=0;
        }
    }
    private Resident resident(MemoryAddress job,int max,Map<ProcessIdentity,MemoryAddress> retained)
            throws R8ExecutionGuard.GuardFailure {
        List<Long> first=pids(job,max);long sum=0;
        List<Map<String,Object>> rows=new ArrayList<>();
        Set<ProcessIdentity> identities=new java.util.HashSet<>();
        for(long pid:first){
            MemoryAddress handle=api.p("OpenProcess",0x00101010,0,(int)pid);
            if(!valid(handle))throw fail("Job member handle unavailable",true);
            boolean retainedHere=false;
            try(ResourceScope s=ResourceScope.newConfinedScope()){
                long created=processCreation(handle);
                if(!member(handle,job))throw fail("Job member escaped or changed",true);
                MemorySegment b=mem(72,s);setI(b,0,72);
                api.ok("GetProcessMemoryInfo",handle,b.address(),72);
                long working=getJ(b,16);
                if(working<0||processCreation(handle)!=created||!member(handle,job))
                    throw fail("Unstable resident census",true);
                sum=Math.addExact(sum,working);
                ProcessIdentity identity=new ProcessIdentity(pid,created);
                identities.add(identity);
                if(!retained.containsKey(identity)){retained.put(identity,handle);retainedHere=true;}
                rows.add(Map.of("pid",Long.toString(pid),"creation_ticks",Long.toUnsignedString(created),
                        "working_set_bytes",Long.toString(working),"observed_ns",Long.toString(timeNs())));
            }finally{if(!retainedHere)api.close(handle);}
        }
        if(!first.equals(pids(job,max)))throw fail("Job membership changed during resident sweep",true);
        return new Resident(sum,first,rows,Set.copyOf(identities));
    }
    private static final class RunJob {
        final MemoryAddress job;final long cpu,rss;final int limit,cpus;final String sid;
        final Map<ProcessIdentity,MemoryAddress> observed=new LinkedHashMap<>();
        final Map<R8ExecutionGuard.Domain,GroupJob> groups=new java.util.EnumMap<>(R8ExecutionGuard.Domain.class);
        final List<Map<String,Object>> samples=new ArrayList<>();
        Map<String,Object> controlReadback=Map.of();
        final long recordLimit;
        long peak,lastNs,firstObservedNs;boolean incomplete,violation;int sessions;
        RunJob(MemoryAddress job,long cpu,long rss,int limit,int cpus,String sid,long recordLimit){
            this.job=job;this.cpu=cpu;this.rss=rss;this.limit=limit;this.cpus=cpus;this.sid=sid;this.recordLimit=recordLimit;
        }
    }
    private static final class GroupJob {
        final MemoryAddress job;
        final long cpu,rss;
        final Set<ProcessIdentity> observed=new java.util.HashSet<>();
        Map<String,Object> controlReadback=Map.of();
        long firstObservedNs;
        long peak;
        GroupJob(MemoryAddress job,long cpu,long rss){this.job=job;this.cpu=cpu;this.rss=rss;}
    }
    private GroupJob groupFor(RunJob run,R8ExecutionGuard.Spec spec,R8Budget.Profile profile)
            throws R8ExecutionGuard.GuardFailure {
        boolean nativeDomain=spec.domain()==R8ExecutionGuard.Domain.NATIVE;
        long cpu=profile.cap(nativeDomain?"native_cpu_time":"compile_cpu_time");
        long rss=profile.cap(nativeDomain?"native_memory":"compile_peak_memory");
        GroupJob group=run.groups.get(spec.domain());
        if(group!=null){
            if(group.cpu!=cpu||group.rss!=rss)throw fail("Actual per-domain aggregate scope changed",false);
            return group;
        }
        MemoryAddress job=api.p("CreateJobObjectW",NULL,NULL);
        if(!valid(job))throw fail("Actual per-domain aggregate Job unavailable",false);
        Map<String,Object> readback;
        try{readback=configure(job,cpu,rss,run.limit,run.cpus);}
        catch(R8ExecutionGuard.GuardFailure|RuntimeException e){api.close(job);throw fail("Aggregate Job control unavailable",false);}
        group=new GroupJob(job,cpu,rss);group.controlReadback=readback;group.firstObservedNs=timeNs();run.groups.put(spec.domain(),group);
        return group;
    }

    private static String quote(List<String> argv){
        List<String> out=new ArrayList<>();
        for(String arg:argv){
            StringBuilder b=new StringBuilder();
            b.append((char)34);int slash=0;
            for(int i=0;i<arg.length();i++){
                char ch=arg.charAt(i);
                if(ch==92){slash++;continue;}
                if(ch==34){for(int j=0;j<slash*2+1;j++)b.append((char)92);b.append(ch);}
                else {for(int j=0;j<slash;j++)b.append((char)92);b.append(ch);}
                slash=0;
            }
            for(int j=0;j<slash*2;j++)b.append((char)92);
            b.append((char)34);out.add(b.toString());
        }
        return String.join(" ",out);
    }

    private static MemoryAddress environment(Map<String,String> values,ResourceScope s) {
        TreeMap<String,String> sorted=new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for(Map.Entry<String,String> e:values.entrySet()){
            if(e.getKey().isEmpty()||e.getKey().indexOf('=')>=0||e.getKey().indexOf(0)>=0
                    ||e.getValue().indexOf(0)>=0||sorted.putIfAbsent(e.getKey(),e.getValue())!=null)
                throw new IllegalArgumentException("Invalid explicit environment");
        }
        int chars=1;
        for(var e:sorted.entrySet())chars=Math.addExact(chars,e.getKey().length()+e.getValue().length()+2);
        MemorySegment b=mem(2L*Math.max(chars,2),s);long offset=0;
        for(var e:sorted.entrySet()){
            String v=e.getKey()+"="+e.getValue();
            for(int i=0;i<v.length();i++){MemoryAccess.setShortAtOffset(b,offset,(short)v.charAt(i));offset+=2;}
            offset+=2;
        }
        return b.address();
    }
    private MemoryAddress stdHandle(String path,boolean read,boolean create,ResourceScope s)
            throws R8ExecutionGuard.GuardFailure {
        MemorySegment sa=mem(24,s);setI(sa,0,24);setI(sa,16,1);
        MemoryAddress h=api.p("CreateFileW",wstr(path,s),read?0x80000000:0x40000000,
                read?1:0,sa.address(),create?1:3,path.equals("NUL")?0x80:0x00200080,NULL);
        if(!valid(h))throw fail("Approved standard handle open failed",false);
        return h;
    }
    private final class Pipes implements AutoCloseable {
        final MemoryAddress read,write; final String identity=java.util.UUID.randomUUID().toString();
        final java.util.concurrent.atomic.AtomicBoolean closed=new java.util.concurrent.atomic.AtomicBoolean();
        final R8GuardChannel.Transport transport;
        Pipes(MemoryAddress read,MemoryAddress write){
            this.read=read;this.write=write;
            transport=new R8GuardChannel.Transport(new java.io.InputStream(){
                @Override public int read() throws IOException {byte[] b=new byte[1];return read(b,0,1)<0?-1:b[0]&255;}
                @Override public int read(byte[] b,int off,int len) throws IOException {
                    java.util.Objects.checkFromIndexSize(off,len,b.length);if(len==0)return 0;
                    if(closed.get())return -1;
                    try(ResourceScope s=ResourceScope.newConfinedScope()){
                        int requested=Math.min(65536,len);MemorySegment data=mem(requested,s),n=mem(4,s);
                        if(api.i("ReadFile",read,data.address(),requested,n.address(),NULL)==0){
                            int code=api.i("GetLastError");if(code==109||code==38)return -1;
                            throw new IOException("Private worker pipe read failed: "+code);
                        }
                        int got=getI(n,0);if(got<0||got>requested)throw new IOException("Invalid pipe read count");
                        if(got==0)return -1;
                        MemorySegment.ofArray(b).asSlice(off,got).copyFrom(data.asSlice(0,got));return got;
                    }
                }
            },new java.io.OutputStream(){
                @Override public void write(int value) throws IOException {write(new byte[]{(byte)value},0,1);}
                @Override public void write(byte[] b,int off,int len) throws IOException {
                    java.util.Objects.checkFromIndexSize(off,len,b.length);
                    while(len>0){if(closed.get())throw new IOException("Private worker pipe closed");
                        int requested=Math.min(65536,len);
                        try(ResourceScope s=ResourceScope.newConfinedScope()){
                            MemorySegment data=mem(requested,s),n=mem(4,s);
                            data.copyFrom(MemorySegment.ofArray(b).asSlice(off,requested));
                            if(api.i("WriteFile",write,data.address(),requested,n.address(),NULL)==0)
                                throw new IOException("Private worker pipe write failed: "+api.i("GetLastError"));
                            int sent=getI(n,0);if(sent<=0||sent>requested)throw new IOException("Invalid pipe write count");
                            off+=sent;len-=sent;
                        }
                    }
                }
            },this);
        }
        @Override public void close(){if(closed.compareAndSet(false,true)){api.close(read);api.close(write);}}
    }
    /** Independently captured actual stdout/stderr. Only the bounded pipe writer is inherited;
     * the new output file is controller-owned, with no write/delete sharing while held. */
    private final class StreamCapture {
        final Path path;final long limit;final MemoryAddress read,file;final String identity;
        final Thread thread;volatile boolean aborted,started,finished,eof,limitReached,unknown;
        volatile long written,operations;volatile String hash;volatile boolean closed;private boolean closeAttempted;
        StreamCapture(Path path,long limit,MemoryAddress read,MemoryAddress file,String identity){
            this.path=path;this.limit=limit;this.read=read;this.file=file;this.identity=identity;
            thread=new Thread(this::capture,"aic-win-bounded-output-"+path.getFileName());thread.setDaemon(true);
        }
        void start(){thread.start();started=true;}
        private void capture(){
            try(ResourceScope s=ResourceScope.newConfinedScope()){
                MessageDigest digest=MessageDigest.getInstance("SHA-256");MemorySegment available=mem(4,s),count=mem(4,s),data=mem(65536,s);
                while(!aborted){
                    setI(available,0,0);
                    if(api.i("PeekNamedPipe",read,NULL,0,NULL,available.address(),NULL)==0){int error=api.i("GetLastError");if(error==109||error==38){eof=true;break;}throw new IOException("Actual output pipe peek failed: "+error);}
                    long amount=Integer.toUnsignedLong(getI(available,0));
                    if(amount==0){Thread.sleep(5);continue;}
                    long remaining=limit-written;
                    if(remaining==0){limitReached=true;break;}
                    int selected=(int)Math.min(Math.min(amount,remaining),data.byteSize());setI(count,0,0);
                    if(api.i("ReadFile",read,data.address(),selected,count.address(),NULL)==0)throw new IOException("Actual reserved output pipe read failed: "+api.i("GetLastError"));
                    int accepted=getI(count,0);if(accepted<=0||accepted>selected)throw new IOException("Actual output pipe read count differs");
                    int offset=0;
                    while(offset<accepted){
                        int pending=accepted-offset;setI(count,0,0);
                        if(pending>limit-written)throw new IOException("Actual output write exceeds reserved extent");
                        if(api.i("WriteFile",file,data.address().addOffset(offset),pending,count.address(),NULL)==0)throw new IOException("Actual reserved output file write failed: "+api.i("GetLastError"));
                        int used=getI(count,0);if(used<=0||used>pending)throw new IOException("Actual output file write count differs");
                        digest.update(data.asSlice(offset,used).toByteArray());offset+=used;written=Math.addExact(written,used);operations=Math.incrementExact(operations);
                    }
                }
                if(aborted&&!eof&&!limitReached)unknown=true;
                MemorySegment length=mem(8,s);if(api.i("GetFileSizeEx",file,length.address())==0||getJ(length,0)!=written)unknown=true;
                hash=HexFormat.of().formatHex(digest.digest());
            }catch(Exception|LinkageError e){unknown=true;}
            finally{closeOwned();}
        }
        private synchronized void closeOwned(){
            if(closeAttempted)return;closeAttempted=true;
            boolean a=false,b=false;try{a=api.i("CloseHandle",read)!=0;}catch(RuntimeException e){unknown=true;}
            try{b=api.i("CloseHandle",file)!=0;}catch(RuntimeException e){unknown=true;}
            closed=a&&b;if(!closed)unknown=true;finished=true;
        }
        boolean await(long deadline){
            if(!started){unknown=true;closeOwned();return false;}
            try{long remaining=deadline-System.nanoTime();if(remaining>0&&!finished)thread.join(Math.max(1,remaining/1_000_000L));}
            catch(InterruptedException e){Thread.currentThread().interrupt();aborted=true;unknown=true;return false;}
            if(!finished){aborted=true;unknown=true;return false;}
            return closed&&!unknown&&(eof||limitReached);
        }
        void abort(){aborted=true;if(!started)closeOwned();}
        Map<String,Object> evidence(){return Json.obj("path",path.toString(),"reserved_extent",Long.toString(limit),"file_identity",identity,
                "physical_write_operations",Long.toString(operations),"physical_write_bytes",Long.toString(written),"sha256",hash,
                "pipe_eof",eof,"limit_exceeded",limitReached,"known",finished&&closed&&!unknown&&(eof||limitReached));}
        boolean verifyTerminal(){
            if(!finished||!closed||unknown||(!eof&&!limitReached)||hash==null)return false;
            try{
                if(!identity.equals(R8Policy.stableFileIdentity(path))||Files.size(path)!=written)return false;
                byte[] exact=R8FileIdentity.read(path,limit);return exact.length==written&&hash.equals(Archive.sha256(exact))&&identity.equals(R8Policy.stableFileIdentity(path))&&Files.size(path)==written;
            }catch(IOException|RuntimeException failure){return false;}
        }
        boolean matches(R8GuardedWriteReceipt r){return r.path().equals(path)&&identity.equals(r.fileEntryIdentity())&&r.cumulativeCreatedEntries()==1
                &&r.physicalWriteOperations()==operations&&r.physicalWriteBytes()==written&&Long.valueOf(written).equals(r.finalFileBytes())&&hash.equals(r.finalFileSha256())
                &&r.state()!=R8GuardedWriteReceipt.State.UNKNOWN&&(!limitReached||r.state()==R8GuardedWriteReceipt.State.KNOWN_PARTIAL);}
    }
    private record CapturedPipe(MemoryAddress writer,StreamCapture capture){}
    private long streamLimit(R8ExecutionGuard.Spec spec,Path path,String counter)throws R8ExecutionGuard.GuardFailure{
        var grant=(R8Policy.Grant)spec.control().get("grant");
        if(Boolean.TRUE.equals(spec.control().get("guardWorker"))){
            long selected=Math.min(spec.outputLimit(),grant.profile().cap(counter));
            if(selected!=spec.outputLimit()||selected>Integer.MAX_VALUE-8L)throw fail("Actual worker stream ceiling differs from reserved output budget",false);
            return selected;
        }
        if(!(spec.control().get("actualNativeEffectLease") instanceof R8EffectBroker.Lease lease)||!(spec.control().get("actualNativeOutputSlots") instanceof List<?> slots))throw fail("Actual native stream lease or slot population unavailable",false);
        List<R8NativeProcessBrokerProvider.Output> matching=new ArrayList<>();for(Object item:slots)if(item instanceof R8NativeProcessBrokerProvider.Output out&&spec.approvedRoot().resolve(out.slot()).equals(path))matching.add(out);
        if(matching.size()!=1)throw fail("Actual reserved native stream slot differs",false);
        var output=matching.get(0);boolean reserved=lease.reservation.files().stream().anyMatch(f->f.slotId().equals(output.slot())&&f.path().equals(path)&&f.writeSlot()&&!f.existing()&&f.maximumEntries()>=1);
        long bound=Math.min(output.extent(),output.writes());
        if(!reserved||output.entries()<1||output.extent()>lease.reservation.bound(counter)||bound<0||bound>Integer.MAX_VALUE-8L||bound>spec.outputLimit()||bound>grant.profile().cap("per_file_bytes"))throw fail("Actual reserved native stream bound differs",false);
        return bound;
    }
    private CapturedPipe capturePipe(R8ExecutionGuard.Spec spec,Path path,String counter,ResourceScope s)throws R8ExecutionGuard.GuardFailure{
        long limit=streamLimit(spec,path,counter);var grant=(R8Policy.Grant)spec.control().get("grant");grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,path,false);
        if(!Files.notExists(path,java.nio.file.LinkOption.NOFOLLOW_LINKS))throw fail("Actual capture slot not freshly absent",false);
        MemoryAddress read=NULL,writer=NULL,file=NULL;boolean handed=false;
        try{
            MemorySegment sa=mem(24,s),a=mem(8,s),b=mem(8,s);setI(sa,0,24);setI(sa,16,1);
            api.ok("CreatePipe",a.address(),b.address(),sa.address(),65536);read=getP(a,0);writer=getP(b,0);api.ok("SetHandleInformation",read,1,0);
            file=api.p("CreateFileW",wstr(path.toString(),s),0x40000000,1,NULL,1,0x00200080,NULL);
            if(!valid(file))throw fail("Actual controller-only stream file could not be created",false);
            MemorySegment flags=mem(4,s),tag=mem(8,s),id=mem(24,s);api.ok("GetHandleInformation",file,flags.address());
            if((getI(flags,0)&1)!=0)throw fail("Actual capture file handle is inheritable",false);
            api.ok("GetFileInformationByHandleEx",file,9,tag.address(),8);api.ok("GetFileInformationByHandleEx",file,18,id.address(),24);
            byte[] rawId=Arrays.copyOfRange(id.toByteArray(),8,24);
            if((getI(tag,0)&0x410)!=0||Arrays.equals(rawId,new byte[16]))throw fail("Actual capture file identity is reparse or unavailable",false);
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,path,true);
            String identity=Archive.sha256(Json.bytes(List.of("Win32-file-id-v1",Long.toUnsignedString(getJ(id,0))+":"+HexFormat.of().formatHex(rawId),Files.getOwner(path,java.nio.file.LinkOption.NOFOLLOW_LINKS).getName())));
            if(!identity.equals(R8Policy.stableFileIdentity(path)))throw fail("Actual held capture file identity differs from rooted path",false);
            StreamCapture capture=new StreamCapture(path,limit,read,file,identity);handed=true;return new CapturedPipe(writer,capture);
        }catch(IOException e){var failure=fail("Actual capture file identity unavailable",false);failure.addSuppressed(e);throw failure;}
        finally{if(!handed){api.close(read);api.close(writer);api.close(file);}}
    }
    private record Born(MemoryAddress process,MemoryAddress thread,long pid,long threadId,Pipes pipes,List<StreamCapture> captures,Map<Integer,MemoryAddress> serviceStreams,Set<Integer> closedServiceStreams) {
        Born{captures=List.copyOf(captures);serviceStreams=Map.copyOf(serviceStreams);closedServiceStreams=java.util.concurrent.ConcurrentHashMap.newKeySet();}
        MemoryAddress serviceStream(int descriptor){return serviceStreams.getOrDefault(descriptor,NULL);}
        boolean closeServiceStreams(Win api){boolean ok=true;for(var entry:serviceStreams.entrySet())if(closedServiceStreams.add(entry.getKey()))try{if(api.i("CloseHandle",entry.getValue())==0)ok=false;}catch(RuntimeException failure){ok=false;}return ok;}
        void closePipe(Win api){if(pipes!=null)pipes.close();closeServiceStreams(api);captures.forEach(StreamCapture::abort);}
        void startCaptures(){captures.forEach(StreamCapture::start);}
        boolean captureViolation(){return captures.stream().anyMatch(c->c.limitReached);}
        boolean captureUnknown(){return captures.stream().anyMatch(c->c.unknown);}
        R8ExecutionGuard.WorkerPipe workerPipe(long creation){
            return pipes==null?null:new R8ExecutionGuard.WorkerPipe(pipes.transport,pid,Long.toUnsignedString(creation),
                    Map.of("channel_id",pipes.identity,"kind","WIN32_INHERITED_ANONYMOUS_PIPES",
                            "explicit_handle_list",true,"parent_ends_noninheritable",true,"pid",Long.toString(pid),"localPid",Long.toString(pid),
                            "creation_ticks",Long.toUnsignedString(creation)));
        }
    }

    private Born spawn(R8ExecutionGuard.Spec spec,boolean loaderDebug) throws R8ExecutionGuard.GuardFailure {
        MemoryAddress in=NULL,out=NULL,err=NULL,parentRead=NULL,parentWrite=NULL;
        List<StreamCapture> captures=new ArrayList<>();Map<Integer,MemoryAddress> serviceStreams=new LinkedHashMap<>();
        boolean handed=false;
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            if(Boolean.TRUE.equals(spec.control().get("guardWorker"))){
                if(spec.domain()!=R8ExecutionGuard.Domain.COMPILER || spec.stdin()!=null
                        || !spec.argv().contains("aic.internal.guard.GuardedWorkerMain"))
                    throw fail("Private worker pipe requires exact internal worker entry",false);
                MemorySegment sa=mem(24,s);setI(sa,0,24);setI(sa,16,1);
                MemorySegment a=mem(8,s),b=mem(8,s);
                api.ok("CreatePipe",a.address(),b.address(),sa.address(),65536);
                in=getP(a,0);parentWrite=getP(b,0);
                api.ok("SetHandleInformation",parentWrite,1,0);
                api.ok("CreatePipe",a.address(),b.address(),sa.address(),65536);
                parentRead=getP(a,0);out=getP(b,0);
                api.ok("SetHandleInformation",parentRead,1,0);
                MemoryAddress applicationOut=stdHandle(spec.stdout().toString(),false,true,s);
                api.close(applicationOut);
            }else{
                in=stdHandle(spec.stdin()==null?"NUL":spec.stdin().toString(),true,false,s);
                CapturedPipe stdout=capturePipe(spec,spec.stdout(),"stdout_bytes",s);out=stdout.writer();captures.add(stdout.capture());
            }
            CapturedPipe stderr=capturePipe(spec,spec.stderr(),"stderr_bytes",s);err=stderr.writer();captures.add(stderr.capture());
            MemorySegment sidPointer=mem(8,s);
            api.ok("ConvertStringSidToSidW",wstr(text(spec.control(),"appContainerSid"),s),sidPointer.address());
            MemoryAddress appSid=getP(sidPointer,0);
            if(!valid(appSid))throw fail("Actual AppContainer SID conversion failed",false);
            try {
            MemorySegment size=mem(8,s);
            int probe=api.i("InitializeProcThreadAttributeList",NULL,2,0,size.address());
            long n=getJ(size,0);
            if(probe!=0||api.i("GetLastError")!=122||n<=0||n>65536)
                throw fail("Actual handle-list attribute size invalid",false);
            MemorySegment attrs=mem(n,s);
            api.ok("InitializeProcThreadAttributeList",attrs.address(),2,0,size.address());
            try{
                MemorySegment handles=mem(24,s);
                setP(handles,0,in);setP(handles,8,out);setP(handles,16,err);
                api.ok("UpdateProcThreadAttribute",attrs.address(),0,0x00020002L,handles.address(),24L,NULL,NULL);
                // Win64 SECURITY_CAPABILITIES: SID pointer, NULL capability array, count=0, reserved=0.
                MemorySegment security=mem(24,s);setP(security,0,appSid);setP(security,8,NULL);setI(security,16,0);setI(security,20,0);
                api.ok("UpdateProcThreadAttribute",attrs.address(),0,0x00020009L,security.address(),24L,NULL,NULL);
                MemorySegment startup=mem(112,s),info=mem(24,s);
                setI(startup,0,112);setI(startup,60,256);
                setP(startup,80,in);setP(startup,88,out);setP(startup,96,err);setP(startup,104,attrs.address());
                api.ok("CreateProcessW",wstr(spec.argv().get(0),s),wstr(quote(spec.argv()),s),
                        NULL,NULL,1,0x00080404|(loaderDebug?0x00000002:0),environment(spec.environment(),s),
                        wstr(spec.workingDirectory().toString(),s),startup.address(),info.address());
                Pipes pipes=valid(parentRead)&&valid(parentWrite)?new Pipes(parentRead,parentWrite):null;
                if(!Boolean.TRUE.equals(spec.control().get("guardWorker"))){serviceStreams.put(0,duplicateGateHandle(in));serviceStreams.put(1,duplicateGateHandle(out));serviceStreams.put(2,duplicateGateHandle(err));}
                handed=true;
                return new Born(getP(info,0),getP(info,8),Integer.toUnsignedLong(getI(info,16)),Integer.toUnsignedLong(getI(info,20)),pipes,captures,serviceStreams,Set.of());
            }finally{api.call("DeleteProcThreadAttributeList",attrs.address());}
            }finally{api.p("LocalFree",appSid);}
        }finally{api.close(in);api.close(out);api.close(err);if(!handed){serviceStreams.values().forEach(api::close);api.close(parentRead);api.close(parentWrite);captures.forEach(StreamCapture::abort);}}
    }

    private record ContextLayout(int machine,int bytes,int flagsOffset,int controlFlags,int debugFlags,
                                 int instructionPointerOffset,int stackPointerOffset,int breakpointControlOffset,int breakpointValueOffset){
        private static ContextLayout forMachine(int machine){
            return switch(machine){
                case 0x8664->new ContextLayout(machine,1232,48,0x00100001,0x00100011,248,152,112,72);
                case 0xaa64->new ContextLayout(machine,0x390,0,0x00400001,0x00400009,0x108,0x100,0x318,0x338);
                default->throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Windows native thread context machine is unsupported");
            };
        }
    }
    private record Machine(int process,int nativeMachine) {}
    private Machine machine(MemoryAddress process) throws R8ExecutionGuard.GuardFailure {
        try(ResourceScope s=ResourceScope.newConfinedScope()){
            MemorySegment p=mem(8,s),n=mem(8,s);
            api.ok("IsWow64Process2",process,p.address(),n.address());
            return new Machine(Short.toUnsignedInt(MemoryAccess.getShortAtOffset(p,0)),
                    Short.toUnsignedInt(MemoryAccess.getShortAtOffset(n,0)));
        }
    }
    private int machineCode(String id) throws R8ExecutionGuard.GuardFailure {
        return switch(id){case "AMD64"->0x8664;case "ARM64"->0xaa64;
            default->throw fail("Unregistered machine identity",false);};
    }
    private static boolean windowsControlRouteAllowed(String control,String nativeMachine){
        return nativeMachine.equals("AMD64")&&control.equals("AMD64")
                ||nativeMachine.equals("ARM64")&&(control.equals("AMD64")||control.equals("ARM64"));
    }
    private Machine verifyHost(Map<String,Object> control) throws R8ExecutionGuard.GuardFailure {
        Machine m=machine(api.p("GetCurrentProcess"));
        String nativeMachine=text(control,"hostNativeMachine"),controlMachine=text(control,"controlProcessMachine");
        if(!windowsControlRouteAllowed(controlMachine,nativeMachine))
            throw fail("Approved Windows control and physical machine route is invalid",false);
        int expected=machineCode(nativeMachine),expectedProcess=controlMachine.equals(nativeMachine)?0:machineCode(controlMachine);
        if(m.nativeMachine()!=expected || m.process()!=expectedProcess)
            throw fail("Actual Windows supervisor control ABI identity mismatch",false);
        return m;
    }

    private void verifyChild(R8ExecutionGuard.Spec spec,MemoryAddress process) throws R8ExecutionGuard.GuardFailure {
        Machine m=machine(process);int host=machineCode(text(spec.control(),"hostNativeMachine"));
        int expected=machineCode(text(spec.control(),"expectedProcessMachine"));
        if(m.nativeMachine()!=host || (m.process()==0?m.nativeMachine():m.process())!=expected
                || spec.domain()==R8ExecutionGuard.Domain.NATIVE && m.process()!=0)
            throw fail("Actual target process machine or native witness mismatch",false);
    }

    @Override public synchronized R8ExecutionGuard.Session start(R8ExecutionGuard.Spec spec)
            throws R8ExecutionGuard.GuardFailure {
        R8ExecutionGuard.Pending pending=arm(spec);
        try{return pending.release();}
        catch(R8ExecutionGuard.GuardFailure|RuntimeException e){pending.close();throw e;}
    }

    @Override public synchronized R8ExecutionGuard.Pending arm(R8ExecutionGuard.Spec spec)
            throws R8ExecutionGuard.GuardFailure {
        R8ExecutionGuard.Preflight prep=preflight(spec);
        if(!prep.ready())throw fail(prep.reason(),false);
        Map<String,Object> c=spec.control();String sid=text(c,"appContainerSid");
        IsolationAdmission admission=admissions.remove(new AdmissionKey(spec.runId(),spec.operationId()));
        if(admission==null||!admission.exact(spec,sid))throw fail("Actual broker admission lost",false);
        R8Budget.Profile profile=((R8Policy.Grant)c.get("grant")).profile();
        long wc=profile.aggregate("cpu_ms"),wm=profile.aggregate("memory_bytes");
        int wp=Math.toIntExact(profile.cap("process_tree_limit")),cpus=cpuCount(c);
        RunJob run=runs.get(spec.runId());boolean newRun=run==null;
        if(newRun){
            MemoryAddress parent=api.p("CreateJobObjectW",NULL,NULL);
            if(!valid(parent))throw fail("Actual parent Job creation failed",false);
            Map<String,Object> parentReadback;
            try{parentReadback=configure(parent,wc,wm,wp,cpus);}
            catch(R8ExecutionGuard.GuardFailure e){api.close(parent);throw e;}
            run=new RunJob(parent,wc,wm,wp,cpus,sid,profile.cap("record_count"));run.controlReadback=parentReadback;run.firstObservedNs=timeNs();runs.put(spec.runId(),run);
        }
        if(run.cpu!=wc||run.rss!=wm||run.limit!=wp||run.cpus!=cpus||!run.sid.equals(sid)
                ||run.incomplete||run.violation||spec.cpuMs()>wc||spec.rssBytes()>wm||spec.processLimit()>wp)
            throw fail("Parent Job authority or resource scope mismatch",false);
        GroupJob group;
        MemoryAddress job;
        try {
            group=groupFor(run,spec,profile);
            if(spec.cpuMs()>group.cpu||spec.rssBytes()>group.rss)
                throw fail("Leaf resource bound exceeds admitted aggregate domain",false);
            job=api.p("CreateJobObjectW",NULL,NULL);
            if(!valid(job))throw fail("Actual domain Job creation failed",false);
        } catch(R8ExecutionGuard.GuardFailure|RuntimeException e) {
            if(newRun){
                for(GroupJob g:run.groups.values())api.close(g.job);
                api.close(run.job);runs.remove(spec.runId());
            }
            throw fail("Actual domain admission unavailable: "+e.getMessage(),false);
        }
        Born born=null;ArmedIsolation armed=null;boolean counted=false,creationInvoked=false,debugCreated=false;R8GuardActorActivation actor=null;NativeRootGate nativeGate=null;R8WindowsFileIdentity.PinnedImage imagePin=null;R8WindowsLoaderPlan loaderPlan=null;
        try {
            Map<String,Object> leafReadback=configure(job,spec.cpuMs(),spec.rssBytes(),spec.processLimit(),cpus);
            actor=R8GuardActorActivation.beginRootOrCompiler(spec,prep);
            long loaderDeadline=Math.addExact(System.nanoTime(),Math.min(5_000_000_000L,Math.multiplyExact(spec.wallMs(),1_000_000L)));
            R8SymbolJson.Checkpoint loaderCheck=()->{if(System.nanoTime()-loaderDeadline>=0)throw new AicException("E_DEADLINE","Actual Windows loader start deadline elapsed");};
            if(actor.isNativeRoot()){
                loaderPlan=R8WindowsLoaderPlan.admit(spec,loaderCheck);
                imagePin=R8FileIdentity.pinWindowsExecutable(Path.of(spec.argv().get(0)),text(c,"executableSha256"),Math.min(268435456L,profile.cap("per_file_bytes")));
            }
            creationInvoked=true;born=spawn(spec,loaderPlan!=null);debugCreated=loaderPlan!=null;born.startCaptures();
            long created=processCreation(born.process());
            if(actor!=null)actor.born(born.pid(),Long.toUnsignedString(created),Map.of("provider",PROVIDER_ID,"pid",Long.toString(born.pid()),"creation_ticks",Long.toUnsignedString(created),"suspended_before_resume",true));
            verifyChild(spec,born.process());verifyAppContainer(api,born.process(),sid);
            api.ok("AssignProcessToJobObject",run.job,born.process());
            api.ok("AssignProcessToJobObject",group.job,born.process());
            api.ok("AssignProcessToJobObject",job,born.process());
            if(!member(born.process(),run.job)||!member(born.process(),group.job)||!member(born.process(),job))
                throw fail("Nested Job admission not established before resume",false);
            MemoryAddress duplicate=api.p("OpenProcess",0x00101010,0,(int)born.pid());
            if(!valid(duplicate))throw fail("Actual retained parent member handle unavailable",false);
            if(processCreation(duplicate)!=created){api.close(duplicate);throw fail("PID identity mismatch",false);}
            if(run.observed.putIfAbsent(new ProcessIdentity(born.pid(),created),duplicate)!=null){api.close(duplicate);throw fail("Duplicate actual process generation",false);}

            group.observed.add(new ProcessIdentity(born.pid(),created));
            IsolationVerifier verifier=(IsolationVerifier)c.get("isolationVerifier");
            IsolationDomain domain=new IsolationDomain(spec.runId(),spec.operationId(),PROVIDER_ID,
                    domainIdentity(spec,born.pid(),created,sid),born.pid(),created,sid,spec.approvedRoot());
            if(actor.isNativeRoot()){
                nativeGate=new NativeRootGate(spec,born,created,run,group,job,sid,actor,imagePin,Json.obj("provider",PROVIDER_ID,"pid",Long.toString(born.pid()),"creation_ticks",Long.toUnsignedString(created),"actual_domain_identity",domain.identity(),"actual_app_container_sid",sid,"nested_job_membership",true,"created_suspended",true,"leaf_job_readback",leafReadback,"preflight",prep.evidence()));
                imagePin=null; // ownership transferred to the retained root gate
            }
            armed=bounded(()->verifier.armActual(admission,domain),5_000_000_000L);
            if(armed==null)throw fail("Effect broker not armed for actual PID",false);
            if(nativeGate!=null){
                nativeGate.bindIsolation(armed);
                RunJob activeRun=run;Born activeBorn=born;
                R8SymbolJson.Checkpoint guardedLoaderCheck=()->{
                    loaderCheck.check();
                    if(timeNs()-activeRun.lastNs>=250_000_000L)try{parentSample(activeRun);}catch(R8ExecutionGuard.GuardFailure unavailable){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual loader Job monitoring unavailable");}
                    if(activeRun.incomplete||activeRun.violation||activeBorn.captureUnknown()||activeBorn.captureViolation())throw new AicException("E_RESOURCE_LIMIT","Actual loader Job or bounded stream admission terminated");
                };
                R8WindowsLoaderPlan actualLoader=java.util.Objects.requireNonNull(loaderPlan);loaderPlan=null;
                nativeGate.stopAtNativeEntry(actualLoader,guardedLoaderCheck);debugCreated=nativeGate.callbackDebuggerRetained();
            }
            if(run.sessions==0)run.lastNs=timeNs();
            parentSample(run);
            if(run.incomplete||run.violation)throw fail("Initial suspended Job census/control proof incomplete",false);
            run.sessions++;counted=true;
            WindowsPending pending=new WindowsPending(spec,run,group,job,born,created,armed,domain,prep.evidence(),leafReadback,actor,nativeGate);
            pending.begin();
            return pending;
        }catch(Exception e){
            boolean stopped=born==null,captureClosed=true;
            if(armed!=null)try{ArmedIsolation losing=armed;bounded(()->{losing.closeAdmissions();return true;},50_000_000L);}catch(Exception x){run.incomplete=true;}
            if(born!=null){
                try{
                    int terminated=api.i("TerminateProcess",born.process(),1);
                    if(debugCreated&&terminated!=0){
                        try(ResourceScope scope=ResourceScope.newConfinedScope()){
                            MemorySegment debugger=mem(4,scope);
                            if(api.i("CheckRemoteDebuggerPresent",born.process(),debugger.address())!=0&&getI(debugger,0)!=0&&api.i("DebugActiveProcessStop",(int)born.pid())==0)run.incomplete=true;
                        }
                    }
                    stopped=api.i("WaitForSingleObject",born.process(),5000)==WAIT_OBJECT;
                }catch(RuntimeException x){stopped=false;}
                finally{
                    if(nativeGate!=null&&!nativeGate.retireConsoleStreams())run.incomplete=true;
                    if(!born.closeServiceStreams(api))run.incomplete=true;
                    long captureDeadline=System.nanoTime()+250_000_000L;
                    for(StreamCapture capture:born.captures())captureClosed&=capture.await(captureDeadline)&&capture.verifyTerminal();
                     api.close(born.thread());api.close(born.process());if(!born.closeServiceStreams(api))run.incomplete=true;born.closePipe(api);
                }
            }
            boolean pinClosed=imagePin==null||imagePin.closeKnown();
            if(loaderPlan!=null)pinClosed&=loaderPlan.retire();
            if(!pinClosed)run.incomplete=true;
            if(nativeGate!=null){nativeGate.closeForStop();if(!nativeGate.actualHandlesClosed())run.incomplete=true;}
            api.close(job);
            if(counted)run.sessions--;
            boolean actorKnown=actor==null||actor.terminate(stopped,creationInvoked,Map.of("provider",PROVIDER_ID,"creation_invoked",creationInvoked,"wait_for_terminated",stopped,"reason","Actual guarded arm failure"));
            run.incomplete |= !stopped||!actorKnown||!captureClosed;
            if(newRun&&!run.incomplete&&run.sessions==0){
                for(MemoryAddress h:run.observed.values())api.close(h);
                for(GroupJob g:run.groups.values())api.close(g.job);
                api.close(run.job);runs.remove(spec.runId());
            }
            throw fail("Windows guarded launch unavailable: "+e.getMessage(),!stopped||!actorKnown||!pinClosed||!captureClosed);
        }
    }

    private final class WindowsPending implements R8ExecutionGuard.Pending {
        final R8ExecutionGuard.Spec spec; final RunJob run; final GroupJob group;
        final MemoryAddress job; final Born born; final long creation;
        final ArmedIsolation broker; final IsolationDomain domain; final Map<String,Object> readback;final R8GuardActorActivation actor;final NativeRootGate nativeGate;
        boolean released,closed; R8ExecutionGuard.Stop stopped;
        WindowsPending(R8ExecutionGuard.Spec spec,RunJob run,GroupJob group,MemoryAddress job,Born born,
                       long creation,ArmedIsolation broker,IsolationDomain domain,Map<String,Object> preflight,Map<String,Object> leafReadback,R8GuardActorActivation actor,NativeRootGate nativeGate) {
            this.spec=spec;this.run=run;this.group=group;this.job=job;this.born=born;this.nativeGate=nativeGate;
            this.creation=creation;this.broker=broker;this.domain=domain;this.actor=actor;
            readback=Map.ofEntries(Map.entry("preflight",preflight),Map.entry("domain_identity",domain.identity()),
                    Map.entry("parent_job_readback",run.controlReadback),Map.entry("domain_job_readback",group.controlReadback),
                    Map.entry("leaf_job_readback",leafReadback),Map.entry("initial_parent_sample",run.samples.get(run.samples.size()-1)),
                    Map.entry("worker_pid",Long.toString(born.pid())),Map.entry("worker_creation_ticks",Long.toUnsignedString(creation)),
                    Map.entry("nested_job_membership",true),Map.entry("suspended_before_resume",true),Map.entry("broker_armed",true));
        }
        void begin() {
            Thread watcher=new Thread(()->{
                while(true){
                    synchronized(R8WindowsGuard.this){
                        if(closed||released)return;
                        try{parentSample(run);if(run.incomplete||run.violation||born.captureUnknown()||born.captureViolation()){stop();return;}}
                        catch(Exception e){run.incomplete=true;try{stop();}catch(Exception ignored){}return;}
                    }
                    try{Thread.sleep(250);}catch(InterruptedException e){Thread.currentThread().interrupt();close();return;}
                }
            },"aic-windows-pending-guard");watcher.setDaemon(true);watcher.start();
        }
        @Override public Map<String,Object> evidence(){return readback;}
        @Override public R8ExecutionGuard.WorkerPipe workerPipe(){return born.workerPipe(creation);}
        @Override public R8ExecutionGuard.Session release() throws R8ExecutionGuard.GuardFailure {
            synchronized(R8WindowsGuard.this){
                if(closed||released||run.incomplete||run.violation||born.captureUnknown()||born.captureViolation())throw fail("Actual suspended admission no longer ready",false);
                if(nativeGate!=null)nativeGate.closeForRelease();
                long startNs=timeNs();
                int previousSuspendCount=api.i("ResumeThread",born.thread());
                if(previousSuspendCount!=1){run.incomplete=true;throw fail("Actual resume outcome not established",true);}
                if(nativeGate!=null)try{
                    actor.observeWindowsNativeResume(nativeGate.proof(),born.pid(),born.threadId(),previousSuspendCount);
                }catch(RuntimeException failure){
                    run.incomplete=true;var unresolved=fail("Actual Windows native root resume evidence unresolved",true);unresolved.addSuppressed(failure);throw unresolved;
                }
                released=true;api.close(born.thread());
                return new WindowsSession(spec,run,group,job,born.process(),new ProcessIdentity(born.pid(),creation),broker,domain,startNs,born,actor,nativeGate);
            }
        }
        @Override public R8ExecutionGuard.Stop stop() throws R8ExecutionGuard.GuardFailure {
            synchronized(R8WindowsGuard.this){
                if(stopped!=null)return stopped;
                if(released)throw fail("Pending control transferred to actual session",true);
                if(nativeGate!=null)nativeGate.closeForStop();
                closed=true;
                WindowsSession session=new WindowsSession(spec,run,group,job,born.process(),new ProcessIdentity(born.pid(),creation),broker,domain,timeNs(),born,actor,nativeGate);
                try{stopped=session.stop();if(nativeGate!=null&&!nativeGate.actualHandlesClosed()){run.incomplete=true;Map<String,Object> evidence=new LinkedHashMap<>(stopped.evidence());evidence.put("native_root_gate_handles_closed",false);stopped=new R8ExecutionGuard.Stop(stopped.quiescent(),false,evidence);}return stopped;}
                finally{api.close(born.thread());session.close();}
            }
        }
        @Override public void close(){synchronized(R8WindowsGuard.this){if(!released&&!closed)try{stop();}catch(Exception e){run.incomplete=true;}}}
    }

    private void parentSample(RunJob run) throws R8ExecutionGuard.GuardFailure {
        if(run.samples.size()>=run.recordLimit){run.violation=true;run.incomplete=true;throw fail("Actual monitor record bound exhausted",true);}
        long sweepStarted=timeNs();List<Long> before=pids(run.job,run.limit);
        Accounting account=accounting(run.job);
        Resident rss=resident(run.job,run.limit,run.observed);
        long now=timeNs();
        if(run.sessions!=0&&run.lastNs!=0&&now-run.lastNs>500_000_000L)run.incomplete=true;
        run.lastNs=now;run.peak=Math.max(run.peak,rss.bytes());
        run.violation|=account.cpuMs()>run.cpu||rss.bytes()>run.rss||rss.pids().size()>run.limit
                ||account.limitTerminated()>0;
        if(account.active()!=rss.pids().size())run.incomplete=true;
        Map<String,Object> domains=new LinkedHashMap<>();
        Map<String,Object> groupCpuNs=new LinkedHashMap<>(),groupRssBytes=new LinkedHashMap<>(),groupWall=new LinkedHashMap<>();
        Map<String,Object> groupMembership=new LinkedHashMap<>();
        for(Map.Entry<R8ExecutionGuard.Domain,GroupJob> entry:run.groups.entrySet()){
            GroupJob group=entry.getValue();
            Accounting groupCpu=accounting(group.job);
            Resident groupRss=resident(group.job,run.limit,run.observed);
            group.observed.addAll(groupRss.identities());
            group.peak=Math.max(group.peak,groupRss.bytes());
            run.violation|=groupCpu.cpuMs()>group.cpu||groupRss.bytes()>group.rss||groupCpu.limitTerminated()>0;
            if(groupCpu.active()!=groupRss.pids().size())run.incomplete=true;
            groupCpuNs.put(entry.getKey().name(),Long.toString(Math.multiplyExact(groupCpu.ticks(),100)));
            groupRssBytes.put(entry.getKey().name(),Long.toString(groupRss.bytes()));
            groupWall.put(entry.getKey().name(),Long.toString(Math.max(0,timeNs()-group.firstObservedNs)+100));
            for(Map<String,Object> member:groupRss.records()){
                String pid=(String)member.get("pid");Map<String,Object> identity=Map.of("group",entry.getKey().name(),"generation",member.get("creation_ticks"));
                if(groupMembership.putIfAbsent(pid,identity)!=null)run.incomplete=true;
            }
            domains.put(entry.getKey().name(),Map.of("cpu_100ns_ticks",Long.toString(groupCpu.ticks()),
                    "rss_bytes",Long.toString(groupRss.bytes()),"residents",groupRss.records(),
                    "active",groupCpu.active(),"limit_terminations",groupCpu.limitTerminated()));
        }
        List<Long> after=pids(run.job,run.limit);long sweepCompleted=timeNs();
        if(!before.equals(after)||!before.equals(rss.pids())||groupMembership.size()!=after.size())run.incomplete=true;
        for(R8ExecutionGuard.Domain absent:R8ExecutionGuard.Domain.values())if(!run.groups.containsKey(absent)){
            groupCpuNs.put(absent.name(),"0");groupRssBytes.put(absent.name(),"0");groupWall.put(absent.name(),"0");
        }
        Map<String,Object> membership=new LinkedHashMap<>();
        for(Long pid:after){Object identity=groupMembership.get(Long.toString(pid));if(identity==null)run.incomplete=true;else membership.put(Long.toString(pid),identity);}
        run.samples.add(Map.ofEntries(Map.entry("observed_ns",Long.toString(now)),Map.entry("cpu_100ns_ticks",Long.toString(account.ticks())),
                Map.entry("rss_bytes",Long.toString(rss.bytes())),Map.entry("residents",rss.records()),Map.entry("active",account.active()),
                Map.entry("limit_terminations",account.limitTerminated()),Map.entry("domains",domains),
                Map.entry("sweepStartedNs",Long.toString(sweepStarted)),Map.entry("sweepCompletedNs",Long.toString(sweepCompleted)),
                Map.entry("wholeRunWallNsUpper",Long.toString(Math.max(0,sweepCompleted-run.firstObservedNs)+100)),
                Map.entry("wholeRunCpuNs",Long.toString(Math.multiplyExact(account.ticks(),100))),Map.entry("wholeRunRssBytes",Long.toString(rss.bytes())),
                Map.entry("membershipBefore",before.equals(after)?Map.copyOf(membership):Map.of()),Map.entry("membershipAfter",Map.copyOf(membership)),
                Map.entry("groupCpuNs",groupCpuNs),Map.entry("groupRssBytes",groupRssBytes),Map.entry("groupWallNsUpper",groupWall)));
    }

    private final class WindowsSession implements R8ExecutionGuard.Session {
        private Integer observedNativeExitCode;
        private final R8ExecutionGuard.Spec spec;
        private final RunJob run;
        private final GroupJob group;
        private final MemoryAddress job,process;
        private final ArmedIsolation armed;
        private final IsolationDomain domain;
        private final long startNs;
        private final Born born;
        private final R8GuardActorActivation actor;
        private final NativeRootGate nativeGate;
        private final Map<ProcessIdentity,MemoryAddress> observed=new LinkedHashMap<>();
        private R8ExecutionGuard.Stop result;
        private boolean closed;
        WindowsSession(R8ExecutionGuard.Spec spec,RunJob run,GroupJob group,MemoryAddress job,MemoryAddress process,
                       ProcessIdentity primary,ArmedIsolation armed,IsolationDomain domain,long startNs,Born born,R8GuardActorActivation actor,NativeRootGate nativeGate){
            this.spec=spec;this.run=run;this.group=group;this.job=job;this.process=process;this.armed=armed;this.domain=domain;this.startNs=startNs;this.born=born;this.actor=actor;
            this.nativeGate=nativeGate;observed.put(primary,process);
        }
        @Override public R8ExecutionGuard.WorkerPipe workerPipe(){return born.workerPipe(domain.creationTicks());}

        private long observedStream(Path path)throws IOException{
            for(StreamCapture c:born.captures())if(c.path.equals(path))return c.written;
            return Files.size(path);
        }

        @Override public R8ExecutionGuard.Sample sample() throws R8ExecutionGuard.GuardFailure {
            synchronized(R8WindowsGuard.this){
                try{
                    if(nativeGate!=null){
                        if(nativeGate.callbackDebuggerRetained())nativeGate.captureStoppedIdentityCallback(()->{if(timeNs()-startNs>Math.multiplyExact(spec.wallMs(),1_000_000L)||run.incomplete||run.violation)throw new AicException("E_RESOURCE_LIMIT","Actual Windows callback execution deadline or resource gate closed");});
                        else nativeGate.observeNativeExitEvents();
                    }
                    Accounting a=accounting(job);Resident r=resident(job,spec.processLimit(),observed);
                    group.observed.addAll(r.identities());
                    parentSample(run);
                    long stdout=observedStream(spec.stdout()),stderr=observedStream(spec.stderr());
                    if(born.captureUnknown())run.incomplete=true;
                    boolean exceeded=stdout>spec.outputLimit()||stderr>spec.outputLimit()||run.violation||born.captureViolation()
                            ||a.limitTerminated()>0;
                    Map<String,Object> evidence=new LinkedHashMap<>(run.samples.get(run.samples.size()-1));
                    evidence.put("leaf_cpu_100ns_ticks",Long.toString(a.ticks()));evidence.put("leaf_residents",r.records());
                    evidence.put("stdout_bytes",Long.toString(stdout));evidence.put("stderr_bytes",Long.toString(stderr));
                    evidence.put("actual_bounded_stream_captures",born.captures().stream().map(StreamCapture::evidence).toList());
                    evidence.put("resource_violation",exceeded);evidence.put("wallNsUpper",Long.toString(Math.max(0,timeNs()-startNs)+100));
                    evidence.put("measuredCpuNs",Long.toString(Math.multiplyExact(a.ticks(),100)));
                    return new R8ExecutionGuard.Sample(timeNs(),a.cpuMs(),r.bytes(),r.pids().size(),r.pids(),
                            a.active()==r.pids().size()&&!run.incomplete,evidence);
                }catch(IOException|RuntimeException|R8ExecutionGuard.GuardFailure e){
                    run.incomplete=true;throw fail("Actual Windows sample unavailable",true);
                }
            }
        }

        @Override public boolean exited() throws R8ExecutionGuard.GuardFailure {
            synchronized(R8WindowsGuard.this){
                if(nativeGate!=null){
                    if(nativeGate.callbackDebuggerRetained())nativeGate.captureStoppedIdentityCallback(()->{if(timeNs()-startNs>Math.multiplyExact(spec.wallMs(),1_000_000L)||run.incomplete||run.violation)throw new AicException("E_RESOURCE_LIMIT","Actual Windows callback execution deadline or resource gate closed");});
                    else nativeGate.observeNativeExitEvents();
                }
                int r=api.i("WaitForSingleObject",process,0);
                if(r==WAIT_OBJECT)return true;
                if(r==WAIT_TIMEOUT)return false;
                throw fail("Native exit observation unavailable",true);
            }
        }
        @Override public int exitCode() throws R8ExecutionGuard.GuardFailure {
            synchronized(R8WindowsGuard.this){
                if(!exited())throw fail("Actual process has not exited",true);
                try(ResourceScope s=ResourceScope.newConfinedScope()){
                    MemorySegment n=mem(4,s);api.ok("GetExitCodeProcess",process,n.address());observedNativeExitCode=getI(n,0);return observedNativeExitCode;
                }
            }
        }

        @Override public Map<String,Object> terminalExitEvidence(){
            synchronized(R8WindowsGuard.this){
                if(observedNativeExitCode==null)return Map.of("kind","UNKNOWN","reason","Actual Windows process exit status unavailable");
                return nativeGate==null?Map.of("kind","UNKNOWN","source","WaitForSingleObject/GetExitCodeProcess","native_status",Integer.toUnsignedString(observedNativeExitCode),"reason","No exact Windows debug-event terminal observer is attached"):
                        nativeGate.nativeTerminalEvidence(observedNativeExitCode);
            }
        }

        @Override public R8ExecutionGuard.Stop stop() throws R8ExecutionGuard.GuardFailure {
            synchronized(R8WindowsGuard.this){
                if(result!=null)return result;
                long began=System.nanoTime(),deadline=began+STOP_NS;
                long stopClock=timeNs();
                Map<String,Object> evidence=new LinkedHashMap<>();
                boolean brokerComplete=true;
                try{bounded(()->{armed.closeAdmissions();return true;},50_000_000L);}
                catch(Exception e){brokerComplete=false;evidence.put("broker_close","UNKNOWN");}
                long gateClosed=timeNs();
                Accounting before=accounting(job);
                boolean forced=before.active()!=0;int terminate=1;
                long requested=timeNs();String requestedUtc=java.time.Instant.now().toString();
                if(forced)terminate=api.i("TerminateJobObject",job,1);long returned=timeNs();
                if(nativeGate!=null&&nativeGate.callbackDebuggerRetained())try{nativeGate.retireCallbackDebuggerAfterStop(terminate!=0);}
                catch(R8ExecutionGuard.GuardFailure unresolved){brokerComplete=false;run.incomplete=true;evidence.put("actual_callback_debugger_retirement","UNKNOWN");}
                if(nativeGate!=null&&nativeGate.nativeExitDebuggerRetained())try{nativeGate.retireNativeExitDebuggerAfterStop(terminate!=0);}
                catch(R8ExecutionGuard.GuardFailure unresolved){brokerComplete=false;run.incomplete=true;evidence.put("actual_native_exit_debugger_retirement","UNKNOWN");}
                long requestDelay=Math.max(0,timeNs()-stopClock)+100;
                evidence.put("forced",forced);
                evidence.put("terminate_succeeded",terminate!=0);
                evidence.put("stop_request_delay_ns",Long.toString(requestDelay));
                boolean waits=awaitHandles(observed,deadline);
                Accounting last=accounting(job);
                List<Long> remaining=pids(job,spec.processLimit());
                boolean quiet=last.active()==0&&remaining.isEmpty()&&waits;
                long quiescenceObserved=timeNs();
                String terminationUtc=quiet?java.time.Instant.now().toString():"UNKNOWN";

                boolean nativeActorKnown=actor==null||!actor.isNativeRoot()||actor.terminate(quiet,true,Json.obj("provider",PROVIDER_ID,"actual_pid",Long.toString(domain.pid()),"creation_ticks",Long.toUnsignedString(domain.creationTicks()),"wait_for_exact_handles",waits,"final_active",last.active(),"final_pids",remaining,"total_associated",last.total(),"observed_actors",observed.size(),"termination_observed_at",terminationUtc));
                if(!nativeActorKnown){brokerComplete=false;evidence.put("actor_retirement","UNKNOWN");}

                boolean consoleClosed=nativeGate==null||nativeGate.retireConsoleStreams();boolean inheritedStreamsClosed=born.closeServiceStreams(api);
                evidence.put("actual_inherited_console_handles_closed",consoleClosed&&inheritedStreamsClosed);
                if(!consoleClosed||!inheritedStreamsClosed){brokerComplete=false;run.incomplete=true;}

                boolean captured=quiet;
                for(StreamCapture capture:born.captures())if(!capture.await(deadline)||!capture.verifyTerminal()){captured=false;capture.abort();}
                evidence.put("actual_bounded_stream_captures",born.captures().stream().map(StreamCapture::evidence).toList());
                if(!captured){brokerComplete=false;evidence.put("actual_stream_terminal_custody","UNKNOWN");}

                try{
                    IsolationSettlement settled=bounded(armed::settlementEvidence,deadline-System.nanoTime());
                    if(settled==null||!settled.exact(domain))brokerComplete=false;
                    else {
                        evidence.put("effectBroker",settled.evidence());
                        brokerComplete&=settled.state()!=SettlementState.UNKNOWN
                                && settled.writeReceipts().stream().noneMatch(r->r.state()==R8GuardedWriteReceipt.State.UNKNOWN);
                        if(!Boolean.TRUE.equals(spec.control().get("guardWorker")))for(StreamCapture capture:born.captures())if(captured){
                            long matching=settled.writeReceipts().stream().filter(capture::matches).count();
                            if(matching!=1){brokerComplete=false;evidence.put("actual_stream_broker_receipt_reconciliation","UNKNOWN");}
                        }
                    }
                }catch(Exception e){brokerComplete=false;evidence.put("broker_settlement","UNKNOWN");}
                try{parentSample(run);}catch(Exception e){run.incomplete=true;}
                boolean breach=last.cpuMs()>spec.cpuMs()||run.violation||last.limitTerminated()>0||born.captureViolation()
                        ||Math.max(0,timeNs()-startNs)/1000000>spec.wallMs();
                try { breach |= Files.size(spec.stdout())>spec.outputLimit()||Files.size(spec.stderr())>spec.outputLimit(); }
                catch(IOException e){brokerComplete=false;}
                boolean complete=quiet&&brokerComplete&&!run.incomplete&&requestDelay<=100_000_000L
                        && timeNs()-stopClock<=STOP_NS&&System.nanoTime()<=deadline&&last.total()==observed.size();
                if(nativeGate!=null){
                    // Only retire the retained native-root observation handles after the
                    // actor and effect observations have had their final opportunity to
                    // use them. Session.close() is later than this completeness decision.
                    nativeGate.closeForStop();
                    boolean handlesClosed=nativeGate.actualHandlesClosed();
                    evidence.put("native_root_gate_handles_closed",handlesClosed);
                    if(!handlesClosed)complete=false;
                }
                evidence.put("final_cpu_100ns_ticks",Long.toString(last.ticks()));
                evidence.put("final_active",last.active());evidence.put("final_pids",remaining);
                evidence.put("total_associated",last.total());evidence.put("observed_actors",observed.size());
                evidence.put("os_control_limit_terminations",last.limitTerminated());
                evidence.put("resource_violation",breach);
                evidence.put("wallNsUpper",Long.toString(Math.max(0,timeNs()-startNs)+100));
                evidence.put("finalMeasuredCpuNs",Long.toString(Math.multiplyExact(last.ticks(),100)));
                evidence.put("stopSignalLatencyNs",Long.toString(requestDelay));
                evidence.put("gateClosedNs",brokerComplete?Long.toString(gateClosed):"UNKNOWN");
                evidence.put("stopRequestedNs",Long.toString(requested));
                evidence.put("stopReturnedNs",Long.toString(returned));
                evidence.put("quiescenceObservedNs",quiet?Long.toString(quiescenceObserved):"UNKNOWN");
                evidence.put("stopRequestedAtUtc",requestedUtc);evidence.put("terminationObservedAtUtc",terminationUtc);
                if(actor!=null&&!actor.isNativeRoot()&&!actor.terminate(quiet,true,evidence)){complete=false;evidence.put("actor_retirement","UNKNOWN");}
                if(!complete)run.incomplete=true;
                result=new R8ExecutionGuard.Stop(quiet,complete,evidence);
                return result;
            }
        }
        @Override public void close(){
            synchronized(R8WindowsGuard.this){
                if(closed)return;
                try{if(result==null)stop();}catch(Exception e){run.incomplete=true;}
                finally{
                    closed=true;
                    if(nativeGate!=null){nativeGate.closeForStop();if(!nativeGate.actualHandlesClosed())run.incomplete=true;}
                    for(MemoryAddress h:observed.values())api.close(h);
                    api.close(job);if(!born.closeServiceStreams(api))run.incomplete=true;born.closePipe(api);run.sessions--;
                }
            }
        }
    }

    private boolean awaitHandles(Map<ProcessIdentity,MemoryAddress> handles,long deadline) {
        for(MemoryAddress h:handles.values()){
            long ns=deadline-System.nanoTime();
            if(ns<=0)return false;
            int ms=(int)Math.min(5000,(ns+999999)/1000000);
            if(api.i("WaitForSingleObject",h,ms)!=WAIT_OBJECT)return false;
        }
        return true;
    }
    @Override public synchronized R8ExecutionGuard.WholeRun finalizeRun(String runId,long cpuMs,long rssBytes)
            throws R8ExecutionGuard.GuardFailure {
        RunJob run=runs.get(runId);
        if(run==null)return new R8ExecutionGuard.WholeRun(runId,0,0,false,false,false,
                Map.of("reason","Actual parent Job unavailable"));
        Map<String,Object> evidence=new LinkedHashMap<>();
        try{
            Accounting a=accounting(run.job);
            boolean forced=a.active()!=0;
            if(forced){run.incomplete=true;api.i("TerminateJobObject",run.job,1);}
            boolean waits=awaitHandles(run.observed,System.nanoTime()+STOP_NS);
            Accounting last=accounting(run.job);List<Long> pids=pids(run.job,run.limit);
            boolean quiet=last.active()==0&&pids.isEmpty()&&waits;
            boolean complete=quiet&&!run.incomplete&&run.sessions==0&&last.total()==run.observed.size();
            boolean violation=run.violation||last.cpuMs()>Math.min(cpuMs,run.cpu)
                    ||run.peak>Math.min(rssBytes,run.rss);
            Map<String,Object> domains=new LinkedHashMap<>();
            for(Map.Entry<R8ExecutionGuard.Domain,GroupJob> entry:run.groups.entrySet()){
                GroupJob group=entry.getValue();
                Accounting groupCpu=accounting(group.job);
                List<Long> groupPids=pids(group.job,run.limit);
                boolean groupQuiet=groupCpu.active()==0&&groupPids.isEmpty();
                quiet &= groupQuiet;
                complete &= groupQuiet && groupCpu.total()==group.observed.size();
                violation |= groupCpu.cpuMs()>group.cpu||group.peak>group.rss;
                domains.put(entry.getKey().name(),Map.of("cpu_100ns_ticks",Long.toString(groupCpu.ticks()),
                        "peak_resident_bytes",Long.toString(group.peak),"final_pids",groupPids,
                        "actual_associated",groupCpu.total(),"observed_actors",group.observed.size()));
            }

            evidence.put("parent_final_cpu_100ns_ticks",Long.toString(last.ticks()));
            evidence.put("parent_peak_resident_bytes",Long.toString(run.peak));
            evidence.put("parent_final_pids",pids);evidence.put("parent_total_associated",last.total());
            evidence.put("parent_observed_actors",run.observed.size());evidence.put("forced_parent_stop",forced);
            evidence.put("domains",domains);
            evidence.put("parent_measurement_samples",List.copyOf(run.samples));
            List<Map<String,Object>> actorLifecycle=new ArrayList<>();
            boolean actorComplete=complete;
            for(Map.Entry<ProcessIdentity,MemoryAddress> actor:run.observed.entrySet()){
                ProcessIdentity identity=actor.getKey();MemoryAddress h=actor.getValue();
                List<String> actualGroups=run.groups.entrySet().stream().filter(g->g.getValue().observed.contains(identity)).map(g->g.getKey().name()).toList();
                try(ResourceScope scope=ResourceScope.newConfinedScope()){
                    MemorySegment exit=mem(4,scope);
                    if(actualGroups.size()!=1||processCreation(h)!=identity.creationTicks()||api.i("WaitForSingleObject",h,0)!=WAIT_OBJECT){actorComplete=false;continue;}
                    api.ok("GetExitCodeProcess",h,exit.address());
                    actorLifecycle.add(Map.of("pid",Long.toString(identity.pid()),"generation",Long.toUnsignedString(identity.creationTicks()),
                            "domain",actualGroups.get(0),"exit_code",Integer.toUnsignedString(getI(exit,0)),
                            "exit_observed_ns",Long.toString(timeNs()),"actual_handle_wait_completed",true));
                }catch(RuntimeException|R8ExecutionGuard.GuardFailure absent){actorComplete=false;}
            }
            actorComplete &= actorLifecycle.size()==last.total();
            evidence.put("physicalStarts",last.total());evidence.put("actorLifecycle",actorLifecycle);evidence.put("actorLifecycleComplete",actorComplete);
            complete &= actorComplete;
            if(quiet&&run.sessions==0){
                for(MemoryAddress h:run.observed.values())api.close(h);
                for(GroupJob group:run.groups.values())api.close(group.job);
                api.close(run.job);runs.remove(runId);
            }
            return new R8ExecutionGuard.WholeRun(runId,last.cpuMs(),run.peak,complete,quiet,violation,evidence);
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure e){
            run.incomplete=true;
            try{api.i("TerminateJobObject",run.job,1);}catch(RuntimeException ignored){}
            throw fail("Actual parent Job final evidence unavailable",true);
        }
    }
    private static <T> T bounded(java.util.concurrent.Callable<T> operation,long ns) throws Exception {
        if(ns<=0)throw new java.util.concurrent.TimeoutException("No remaining control time");
        java.util.concurrent.FutureTask<T> task=new java.util.concurrent.FutureTask<>(operation);
        Thread t=new Thread(task,"aic-windows-control-broker");t.setDaemon(true);t.start();
        try{return task.get(ns,java.util.concurrent.TimeUnit.NANOSECONDS);}
        catch(Exception e){task.cancel(true);throw e;}
    }

    @Override public synchronized R8ExecutionGuard.Stop protectUnknownStart(R8ExecutionGuard.Spec spec)
            throws R8ExecutionGuard.GuardFailure {
        RunJob run=runs.get(spec.runId());
        if(run==null)return new R8ExecutionGuard.Stop(false,false,Map.of("reason","No retained exact parent Job identity"));
        R8ExecutionGuard.WholeRun whole=finalizeRun(spec.runId(),run.cpu,run.rss);
        return new R8ExecutionGuard.Stop(whole.quiescent(),whole.complete(),whole.evidence());
    }
}
