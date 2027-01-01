package aic;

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
import java.util.List;
import java.util.Map;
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

        /** Run the approved Windows loader only. The actual PE entry is stopped by a
         * hardware execution breakpoint before its first instruction and the exact
         * primary thread is re-suspended and detached before ordinary startup. */
        void stopAtNativeEntry(R8WindowsLoaderPlan plan,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            if(loaderPlan!=null||loaderStop!=null||liveIsolation==null)throw fail("Actual Windows loader gate is not armed or was already attempted",false);
            loaderPlan=java.util.Objects.requireNonNull(plan);
            if(!access.tryLock())throw fail("Actual Windows loader gate already in use",false);
            boolean eventPending=false,detached=false,entryArmed=false;
            long eventPid=0,eventTid=0,imageBase=0,entry=0,teb=0,initialBreakpoint=0;
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                verify(proof.root());check.check();
                // SDK Win64 DEBUG_EVENT (union offset 16, extent 176) and x64 CONTEXT.
                MemorySegment event=mem(176,scope);
                MemorySegment context=MemorySegment.allocateNative(1232,16,scope).fill((byte)0);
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
                        // Preserve image code. Reserve a single execution break in DR0; no
                        // borrowed or preexisting debug-register state is accepted.
                        getDebugContext(context);
                        for(int offset:new int[]{72,80,88,96})if(getJ(context,offset)!=0)throw fail("Unexpected preexisting physical debug breakpoint",true);
                        if((getJ(context,112)&0xffff00ffL)!=0)throw fail("Unexpected preexisting physical debug control",true);
                        setJ(context,72,entry);setJ(context,112,getJ(context,112)|1);
                        api.ok("SetThreadContext",retainedThread,context.address());getDebugContext(context);
                        if(getJ(context,72)!=entry||(getJ(context,112)&0xffff00ffL)!=1)throw fail("Actual native entry execution breakpoint readback differs",true);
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
                            getDebugContext(context);
                            if(getJ(context,72)!=entry||(getJ(context,112)&0xffff00ffL)!=1)throw fail("Actual loader execution breakpoint was lost before payload entry",true);
                            initialBreakpoint=address;
                        }else if(exception==0x80000004&&first&&address==entry&&initialBreakpoint>0){
                            // The execution breakpoint is reported before execution of the PE entry.
                            getDebugContext(context);
                            if(getJ(context,248)!=entry||getJ(context,72)!=entry||(getJ(context,104)&1)==0||(getJ(context,112)&0xffff00ffL)!=1)throw fail("Actual entry debug trap register identity differs",true);
                            if(api.i("SuspendThread",retainedThread)!=0)throw fail("Actual stopped primary thread cannot be exclusively re-suspended",true);
                            setJ(context,72,0);setJ(context,104,getJ(context,104)&~15L);setJ(context,112,getJ(context,112)&~1L);
                            api.ok("SetThreadContext",retainedThread,context.address());getDebugContext(context);
                            if(getJ(context,248)!=entry||getJ(context,72)!=0||(getJ(context,112)&0xffff00ffL)!=0)throw fail("Actual entry execution breakpoint retirement differs",true);
                            api.ok("ContinueDebugEvent",(int)eventPid,(int)eventTid,0x00010002);eventPending=false;
                            api.ok("DebugActiveProcessStop",(int)born.pid());detached=true;
                            MemorySegment debugger=mem(4,scope);api.ok("CheckRemoteDebuggerPresent",retainedProcess,debugger.address());
                            if(getI(debugger,0)!=0)throw fail("Actual loader debugger detachment unavailable",true);
                            verify(proof.root());getDebugContext(context);
                            if(getJ(context,248)!=entry)throw fail("Actual payload entry was no longer suspended at the approved boundary",true);
                            loaderStop=plan.stopped(proof.evidence(),proof.root(),imageBase,entry,teb,born.threadId(),initialBreakpoint);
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
                        api.ok("DebugActiveProcessStop",(int)born.pid());
                    }
                }catch(RuntimeException|R8ExecutionGuard.GuardFailure stop){run.incomplete=true;failure.addSuppressed(stop);}
                var refused=fail("Actual protected Windows loader startup unavailable: "+failure.getMessage(),true);refused.addSuppressed(failure);throw refused;
            }finally{access.unlock();closeIfIdle();}
        }
        private void getDebugContext(MemorySegment context)throws R8ExecutionGuard.GuardFailure{
            context.fill((byte)0);int requested=0x00100011;setI(context,48,requested);
            api.ok("GetThreadContext",retainedThread,context.address());
            if((getI(context,48)&requested)!=requested)throw fail("Actual x64 loader control and debug context unavailable",true);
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
                    MemorySegment control=MemorySegment.allocateNative(1232,16,scratch);getDebugContext(control);
                    if(getJ(control,248)!=stoppedEntry||readLoaderWord(process,tebSlot)!=vector||readLoaderWord(process,entry)!=block||readLoaderWord(process,slot)!=0||!indexPage.equals(imagePage(process,BigInteger.valueOf(indexAddress)))||!offsetPage.equals(imagePage(process,BigInteger.valueOf(offsetAddress)))||!vectorPage.equals(imagePage(process,BigInteger.valueOf(vector)))||!blockPage.equals(imagePage(process,BigInteger.valueOf(block)))||Integer.toUnsignedLong(java.nio.ByteBuffer.wrap(readLoaderMemory(process,indexAddress,4)).order(java.nio.ByteOrder.LITTLE_ENDIAN).getInt())!=index||Integer.toUnsignedLong(java.nio.ByteBuffer.wrap(readLoaderMemory(process,offsetAddress,4)).order(java.nio.ByteOrder.LITTLE_ENDIAN).getInt())!=templateOffset)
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
        /** Actual primary OS stack allocation sampled while the exact guarded thread is suspended.
         * CONTEXT64 uses the adopted 10.0.26100.0 SDK winnt.h control layout. The current
         * supervisor has the x64 FFM ABI; a native ARM64 context requires an independent installed observer. */
        record PhysicalStackObservation(long grantId,long observationId,BigInteger allocationBase,BigInteger lower,
                                        BigInteger upper,BigInteger initialSp,long pageSize,List<Map<String,Object>> regions,
                                        RootThreadIdentity thread){
            PhysicalStackObservation{regions=List.copyOf(regions);}
            BigInteger extent(){return upper.subtract(lower);}
        }
        private BigInteger stackPointer64()throws R8ExecutionGuard.GuardFailure{
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                MemorySegment context=MemorySegment.allocateNative(1232,16,scope).fill((byte)0);
                int control=0x00100001;setI(context,48,control);
                api.ok("GetThreadContext",retainedThread,context.address());
                if((getI(context,48)&control)!=control)throw fail("Actual primary x64 control context unavailable",false);
                BigInteger sp=new BigInteger(Long.toUnsignedString(getJ(context,152)));
                if(sp.signum()<=0||sp.bitLength()>63||!sp.mod(BigInteger.valueOf(8)).equals(BigInteger.ZERO))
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
                // The x64 CONTEXT ABI must belong to the actual native child and host.
                Machine child=machine(process);if(child.process()!=0||child.nativeMachine()!=0x8664)
                    throw fail("Actual native ARM64 stack context observer unavailable to x64 supervisor",false);
                check.check();BigInteger sp=stackPointer64();ImagePage live=imagePage(process,sp);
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
                if(!sp.equals(stackPointer64())||!regions.equals(stackRegions(process,live.allocation(),maximum,check)))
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
                if(sharedImage!=null){
                    if(sharedImagePin==null||sharedImagePinObservation==null)throw fail("Actual shared image pin incomplete before release",false);
                    try{sharedImagePin.verify();}catch(IOException failed){throw fail("Actual shared image pin changed before release",false);}
                }
                activation.beginNativeRelease();closed=true;retainedForLive=true;
            }finally{access.unlock();closeIfIdle();}
        }
        void closeForStop(){closed=true;retainedForLive=false;closeIfIdle();}
        private void closeIfIdle(){if(closed&&!retainedForLive&&access.tryLock())try{closeRetained();}finally{access.unlock();}}
        private void closeRetained(){if(handlesClosed)return;for(MemoryAddress handle:List.of(retainedProcess,retainedThread,retainedRun,retainedGroup,retainedLeaf))try{if(api.i("CloseHandle",handle)==0)closeFailure=true;}catch(RuntimeException failed){closeFailure=true;}if(!imagePin.closeKnown())closeFailure=true;if(sharedImagePin!=null&&!sharedImagePin.closeKnown())closeFailure=true;if(loaderPlan!=null&&!loaderPlan.retire())closeFailure=true;handlesClosed=true;}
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
            if(R8Product.Host.current()!=R8Product.Host.WINDOWS
                    || !Set.of("amd64","x86_64").contains(System.getProperty("os.arch").toLowerCase(java.util.Locale.ROOT)))
                return blocked("Win64 JDK17 native control ABI required");
            Map<String,Object> c=spec.control();
            if(!(c.get("grant") instanceof R8Policy.Grant grant)
                    || !(c.get("isolationVerifier") instanceof IsolationVerifier verifier))
                return blocked("Actual trusted Windows confinement and effect controller unavailable");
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
    private record Born(MemoryAddress process,MemoryAddress thread,long pid,long threadId,Pipes pipes,List<StreamCapture> captures) {
        Born{captures=List.copyOf(captures);}
        void closePipe(){if(pipes!=null)pipes.close();captures.forEach(StreamCapture::abort);}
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
        List<StreamCapture> captures=new ArrayList<>();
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
                handed=true;
                return new Born(getP(info,0),getP(info,8),Integer.toUnsignedLong(getI(info,16)),Integer.toUnsignedLong(getI(info,20)),pipes,captures);
            }finally{api.call("DeleteProcThreadAttributeList",attrs.address());}
            }finally{api.p("LocalFree",appSid);}
        }finally{api.close(in);api.close(out);api.close(err);if(!handed){api.close(parentRead);api.close(parentWrite);captures.forEach(StreamCapture::abort);}}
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
    private Machine verifyHost(Map<String,Object> control) throws R8ExecutionGuard.GuardFailure {
        Machine m=machine(api.p("GetCurrentProcess"));
        int expected=machineCode(text(control,"hostNativeMachine"));
        if(m.nativeMachine()!=expected || (m.process()==0?m.nativeMachine():m.process())!=0x8664)
            throw fail("Actual x64 supervisor control ABI identity mismatch",false);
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
                nativeGate.stopAtNativeEntry(actualLoader,guardedLoaderCheck);debugCreated=false;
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
                    long captureDeadline=System.nanoTime()+250_000_000L;
                    for(StreamCapture capture:born.captures())captureClosed&=capture.await(captureDeadline)&&capture.verifyTerminal();
                    api.close(born.thread());api.close(born.process());born.closePipe();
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
                return observedNativeExitCode==null?Map.of("kind","UNKNOWN","reason","Actual Windows process exit status unavailable"):
                        Map.of("kind","UNKNOWN","source","WaitForSingleObject/GetExitCodeProcess","native_status",Integer.toUnsignedString(observedNativeExitCode),"reason","Raw Windows process exit status alone does not identify normal return or exception");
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
                    api.close(job);born.closePipe();run.sessions--;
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
