package aic;

import aic.R8EffectBroker.EffectKey;
import aic.R8EffectBroker.FileAllowance;
import aic.R8EffectBroker.Lease;
import aic.R8EffectBroker.Usage;
import aic.R8GuardChannel.Ref;
import aic.R8NativeProcessBrokerProvider.Output;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;

/** D20 native process adapter for a genuinely installed, protected host effect-metering controller. */
final class R8OsEffectBrokerAdapter implements R8PosixBrokerBinding,R8WindowsGuard.IsolationVerifier {
    static final String LINUX="AIC-HOST-LINUX-CGROUP2/1",MAC="AIC-HOST-MACOS-BROKER/1",WINDOWS="AIC-HOST-WINDOWS-JOB/1";
    private static final long PREFLIGHT_NS=5_000_000_000L,CLOSE_NS=50_000_000L,SETTLE_NS=5_000_000_000L;
    private static final Set<String> REQUIRED_CONTROLS=Set.of("ROOT_CONFINEMENT","NO_UNMEDIATED_EFFECTS","STRICT_PRE_RESERVATION","PHYSICAL_EFFECT_METER","FILE_ENTRY_METER","PROTECTED_LEDGER","COMMON_ACTOR_LEDGER","ALL_ACTOR_AND_OUTPUT_WRITER_CLOSURE");
    private static final LinkOption NOFOLLOW=LinkOption.NOFOLLOW_LINKS;
    /** Existing actual authenticated OS controller. This interface does not grant it permission to synthesize measurements. */
    interface Controller {
        Ref preflight(Request exact,long deadline)throws R8ExecutionGuard.GuardFailure;
        Ref arm(Request exact,Ref preflight,DomainIdentity domain,R8PosixBrokerBinding.ChildStarter children,long deadline)throws R8ExecutionGuard.GuardFailure;
        Ref closeAdmissions(Request exact,Ref armed,DomainIdentity domain,long deadline)throws R8ExecutionGuard.GuardFailure;
        Ref settle(Request exact,Ref armed,Ref closed,DomainIdentity domain,long deadline)throws R8ExecutionGuard.GuardFailure;
        default Ref observeWindowsMappingContinuity(Request exact,Ref armed,DomainIdentity domain,Map<String,Object> selection,long deadline)throws R8ExecutionGuard.GuardFailure{
            throw new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Installed controller lacks mapping-specific Windows continuity observations",false);
        }
    }
    /** Installed controller identity authenticated independently by the existing trusted host proof/custody authority. */
    record Peer(String controllerId,String providerId,String installationSha256,Ref actualProviderIdentity,String privateChannelIdentity){
        Peer{nonempty(controllerId);nonempty(providerId);digest(installationSha256);Objects.requireNonNull(actualProviderIdentity);nonempty(privateChannelIdentity);}
    }
    interface ProtectedProofs {
        Peer authenticate(Controller installed,String providerId,String installationSha256,long deadline)throws R8ExecutionGuard.GuardFailure;
        /** Read only immutable receipts from that authenticated controller's actual protected ledger. */
        byte[] readActual(Peer peer,Ref actualRef,long maximumBytes,long deadline)throws R8ExecutionGuard.GuardFailure;
    }
    record Request(String scopeSha256,String runId,String operationId,String actionId,String leaseId,String actorId,
                   String providerId,String rootIdentity,Path approvedRoot,Map<String,Object> exact,Lease actualLease,
                   R8ProtectedActorAuthority actualActorAuthority,R8ExecutionGuard.Spec actualSpec,R8NativeSigning.Scope actualSignScope){
        Request{digest(scopeSha256);exact=R8ObjectModel.freezeMap(exact);Objects.requireNonNull(actualLease);Objects.requireNonNull(actualActorAuthority);Objects.requireNonNull(actualSpec);}
        @Override public String toString(){return "NativeEffectRequest["+runId+","+operationId+","+leaseId+","+scopeSha256+"]";}
    }
    record DomainIdentity(String runId,String operationId,String providerId,String guardIdentity,Path approvedRoot,
                          String rootIdentity,Long pid,String processGeneration,String sid){
        Map<String,Object> wire(){return Json.obj("runId",runId,"operationId",operationId,"providerId",providerId,"guardIdentity",guardIdentity,
                "approvedRoot",approvedRoot.toString(),"rootIdentity",rootIdentity,"pid",pid==null?null:Long.toString(pid),"processGeneration",processGeneration,"sid",sid);}
    }
    private enum Phase { PREFLIGHT,READY,ARMING,ARMED,CLOSING,CLOSED,SETTLING,SETTLED,UNKNOWN,BLOCKED }
    private record Meter(long ordinal,Map<String,Long> counters,Map<String,Long> files,Map<EffectKey,Usage> effects,
                         List<R8GuardedWriteReceipt> writes,List<String> observations,boolean complete,boolean closed,
                         boolean quiescent,boolean unused,R8PosixBrokerBinding.SettlementState terminalState,Ref source,List<Ref> actualMeasurements,ManagedSnapshot managed,Ref nativeWitness,Ref signCopy,Ref signTrust){ }
    private record ManagedSnapshot(Ref ledger,Map<String,Long> counters,Map<String,Long> files){ }
    private record PhaseProof(Ref reference,Meter meter,List<Ref> controls,Ref actualDomainEvidence){ }
    private record ClosedProof(Ref reference,long ordinal,Ref actualDomainEvidence,Ref actualGateClosure){ }
    private record Terminal(R8PosixBrokerBinding.SettlementState state,List<String> observations,List<R8GuardedWriteReceipt> writes,Map<String,Object> values){ }
    private static final class Entry {
        final Lease lease;final List<Output> outputs;final R8ExecutionGuard.Spec spec;final R8Policy.Grant grant;final Request request;final Peer peer;
        final Map<String,FileAllowance> files;final Map<String,Output> slots;final long maximumProofBytes;
        Phase phase=Phase.PREFLIGHT;PhaseProof prepared,armed;ClosedProof closed;DomainIdentity domain;Object admission;Terminal terminal;String failure;Object linuxLeafKey;
        Entry(Lease lease,List<Output> outputs,R8ExecutionGuard.Spec spec,R8Policy.Grant grant,Request request,Peer peer,Map<String,FileAllowance> files,Map<String,Output> slots){
            this.lease=lease;this.outputs=outputs;this.spec=spec;this.grant=grant;this.request=request;this.peer=peer;this.files=files;this.slots=slots;maximumProofBytes=grant.profile().cap("per_file_bytes");}
    }
    private final Controller controller;private final ProtectedProofs protectedProofs;
    private final Map<String,Entry> leases=new LinkedHashMap<>();private final Map<String,String> operations=new HashMap<>();
    R8OsEffectBrokerAdapter(Controller actualController,ProtectedProofs actualProtectedProofs){controller=Objects.requireNonNull(actualController);protectedProofs=Objects.requireNonNull(actualProtectedProofs);}
    R8HostProviders.RuntimeAdapters adapters(){return new R8HostProviders.RuntimeAdapters(this,this);}
    /** Preserve the independently authorized compile worker and non-native service routes. */
    R8HostProviders.RuntimeAdapters adapters(R8HostProviders.RuntimeAdapters baseline){
        Objects.requireNonNull(baseline);
        R8WindowsGuard.IsolationVerifier windows=new R8WindowsGuard.IsolationVerifier(){
            @Override public R8WindowsGuard.IsolationAdmission verifyActual(R8ExecutionGuard.Spec spec,String sid)throws R8ExecutionGuard.GuardFailure{
                if(nativeRequest(spec))return R8OsEffectBrokerAdapter.this.verifyActual(spec,sid);
                require(baseline.windowsIsolation()!=null,"Actual non-native Windows isolation authority unavailable",false);return baseline.windowsIsolation().verifyActual(spec,sid);
            }
            @Override public R8WindowsGuard.ArmedIsolation armActual(R8WindowsGuard.IsolationAdmission admission,R8WindowsGuard.IsolationDomain domain)throws R8ExecutionGuard.GuardFailure{
                if(nativeOccurrence(domain.runId(),domain.operationId()))return R8OsEffectBrokerAdapter.this.armActual(admission,domain);
                require(baseline.windowsIsolation()!=null,"Actual non-native Windows isolation authority unavailable",false);return baseline.windowsIsolation().armActual(admission,domain);
            }
        };
        R8PosixBrokerBinding posix=new R8PosixBrokerBinding(){
            @Override public Admission preflight(R8ExecutionGuard.Spec spec,String providerId)throws R8ExecutionGuard.GuardFailure{
                if(nativeRequest(spec))return R8OsEffectBrokerAdapter.this.preflight(spec,providerId);
                require(baseline.posixBroker()!=null,"Actual non-native POSIX effect authority unavailable",false);return baseline.posixBroker().preflight(spec,providerId);
            }
            @Override public Armed arm(Admission admission,Domain domain)throws R8ExecutionGuard.GuardFailure{
                if(nativeOccurrence(domain.runId(),domain.operationId()))return R8OsEffectBrokerAdapter.this.arm(admission,domain);
                require(baseline.posixBroker()!=null,"Actual non-native POSIX effect authority unavailable",false);return baseline.posixBroker().arm(admission,domain);
            }
        };
        return new R8HostProviders.RuntimeAdapters(windows,posix);
    }
    private static boolean nativeRequest(R8ExecutionGuard.Spec spec){return spec.domain()==R8ExecutionGuard.Domain.NATIVE||spec.control().containsKey("actualNativeEffectLease")||Set.of("LINK","SIGN").contains(spec.control().get("action"));}
    private synchronized boolean nativeOccurrence(String run,String operation){return operations.containsKey(key(run,operation));}

    @Override public R8PosixBrokerBinding.Admission preflight(R8ExecutionGuard.Spec spec,String providerId)throws R8ExecutionGuard.GuardFailure{
        require(Set.of(LINUX,MAC).contains(providerId),"Actual POSIX effect controller provider differs",false);Entry e=preflightEntry(spec,providerId,null);
        synchronized(e){if(e.admission==null)e.admission=new R8PosixBrokerBinding.Admission(spec.runId(),spec.operationId(),providerId,spec.allowedEffects(),admissionEvidence(e));return (R8PosixBrokerBinding.Admission)e.admission;}
    }
    @Override public R8WindowsGuard.IsolationAdmission verifyActual(R8ExecutionGuard.Spec spec,String sid)throws R8ExecutionGuard.GuardFailure{
        nonempty(sid);require(sid.equals(spec.control().get("appContainerSid")),"Actual Windows AppContainer SID differs",false);Entry e=preflightEntry(spec,WINDOWS,sid);
        synchronized(e){if(e.admission==null)e.admission=new R8WindowsGuard.IsolationAdmission(spec.runId(),spec.operationId(),WINDOWS,sid,spec.allowedEffects(),admissionEvidence(e));return (R8WindowsGuard.IsolationAdmission)e.admission;}
    }
    @Override public R8PosixBrokerBinding.Armed arm(R8PosixBrokerBinding.Admission admission,R8PosixBrokerBinding.Domain domain)throws R8ExecutionGuard.GuardFailure{
        Entry e=entry(admission.runId(),admission.operationId());DomainIdentity actual=new DomainIdentity(domain.runId(),domain.operationId(),domain.providerId(),domain.identity(),domain.approvedRoot(),e.request.rootIdentity(),null,null,null);
        armEntry(e,admission,actual,domain.directChildStarter());return new R8PosixBrokerBinding.Armed(){
            @Override public void closeAdmissions()throws R8ExecutionGuard.GuardFailure{close(e);}
            @Override public R8PosixBrokerBinding.Settlement settlementEvidence()throws R8ExecutionGuard.GuardFailure{Terminal t=settle(e);return new R8PosixBrokerBinding.Settlement(actual.runId(),actual.operationId(),actual.providerId(),actual.guardIdentity(),t.state(),t.observations(),t.writes(),t.values());}
        };
    }
    @Override public R8WindowsGuard.ArmedIsolation armActual(R8WindowsGuard.IsolationAdmission admission,R8WindowsGuard.IsolationDomain domain)throws R8ExecutionGuard.GuardFailure{
        Entry e=entry(admission.runId(),admission.operationId());DomainIdentity actual=new DomainIdentity(domain.runId(),domain.operationId(),domain.providerId(),domain.identity(),domain.approvedRoot(),e.request.rootIdentity(),domain.pid(),Long.toUnsignedString(domain.creationTicks()),domain.sid());
        require(domain.pid()>0&&domain.creationTicks()!=0&&admission.sid().equals(domain.sid()),"Actual Windows process generation or SID differs",false);armEntry(e,admission,actual,null);
        return new R8WindowsGuard.ArmedIsolation(){
            @Override public void closeAdmissions()throws R8ExecutionGuard.GuardFailure{close(e);}
            @Override public R8WindowsGuard.IsolationSettlement settlementEvidence()throws R8ExecutionGuard.GuardFailure{Terminal t=settle(e);return new R8WindowsGuard.IsolationSettlement(actual.runId(),actual.operationId(),actual.providerId(),actual.guardIdentity(),R8WindowsGuard.SettlementState.valueOf(t.state().name()),t.observations(),t.writes(),t.values());}
            @Override public R8WindowsGuard.MappingContinuityObservation observeMappingContinuity(Map<String,Object> selected)throws R8ExecutionGuard.GuardFailure{
                return mappingContinuity(e,selected);
            }
        };
    }
    private R8WindowsGuard.MappingContinuityObservation mappingContinuity(Entry e,Map<String,Object> selected)throws R8ExecutionGuard.GuardFailure{
        Map<String,Object> selection=R8ObjectModel.freezeMap(selected);
        synchronized(e){
            require(e.phase==Phase.ARMED&&e.domain!=null&&WINDOWS.equals(e.domain.providerId())&&e.armed!=null,
                    "Actual Windows root effect isolation is not armed",false);
            return bounded(()->{
                long until=deadline(PREFLIGHT_NS);
                Ref observed=controller.observeWindowsMappingContinuity(e.request,e.armed.reference(),e.domain,selection,until);
                byte[] bytes=read(e,observed,until);Map<String,Object> proof=Json.object(Json.parse(bytes));
                identity(e,proof,"OS_EFFECT_WINDOWS_MAPPING_CONTINUITY/1",e.domain);
                require(selection.equals(proof.get("mappingSelection"))&&e.armed.reference().wire().equals(proof.get("armedRef"))
                        &&number(proof.get("ordinal"))>=e.armed.meter().ordinal()&&"OBSERVED".equals(proof.get("state"))
                        &&Boolean.TRUE.equals(proof.get("actualRetainedSharedBackingIdentityVerified"))
                        &&Boolean.TRUE.equals(proof.get("actualNoReplacementOrUnmediatedUnmap"))&&Boolean.TRUE.equals(proof.get("actualProtectionRemainsArmed")),
                        "Actual authenticated Windows mapping continuity observation differs or is incomplete",false);
                Ref raw=Ref.read(proof.get("actualRawControlObservation"));
                require(!raw.equals(observed)&&raw.sizeBytes()>0,"Actual mapping-specific OS control evidence must be separate from its conclusion",false);
                return new R8WindowsGuard.MappingContinuityObservation(observed,bytes,raw,read(e,raw,until));
            },PREFLIGHT_NS,false);
        }
    }
    private Entry preflightEntry(R8ExecutionGuard.Spec spec,String provider,String sid)throws R8ExecutionGuard.GuardFailure{
        try{
            require(provider.equals(spec.control().get("providerId")),"Trusted host effect provider differs",false);
            require(spec.control().get("actualNativeEffectLease") instanceof Lease&&spec.control().get("actualNativeOutputSlots") instanceof List<?> && spec.control().get("actualActorAuthority") instanceof R8ProtectedActorAuthority,"Trusted native lease, output reservations or common actor authority unavailable",false);
            Lease lease=(Lease)spec.control().get("actualNativeEffectLease");List<Output> outputs=new ArrayList<>();for(Object value:(List<?>)spec.control().get("actualNativeOutputSlots")){require(value instanceof Output,"Trusted native output slot type differs",false);outputs.add((Output)value);}outputs=List.copyOf(outputs);
            R8ProtectedActorAuthority actorAuthority=(R8ProtectedActorAuthority)spec.control().get("actualActorAuthority");require(spec.runId().equals(actorAuthority.ledger().snapshot().runId()),"Common protected actor authority belongs to a different run",false);
            require(spec.runId().equals(lease.plan.identity().get("run_id"))&&spec.operationId().equals(lease.plan.operationId())&&lease.id.equals(spec.control().get("effectLeaseId"))&&lease.plan.ref().artifactId().equals(spec.control().get("effectActionId"))&&lease.plan.actorId().equals(spec.control().get("effectActorId")),"Actual native lease identity differs",false);
            require(Set.of(R8EffectBroker.Operation.LINK,R8EffectBroker.Operation.SIGN,R8EffectBroker.Operation.EXECUTE,R8EffectBroker.Operation.VERIFY).contains(lease.plan.operation())&&lease.reservation.permission().name().equals(spec.control().get("action"))&&lease.reservation.endpoint()==null,"Native host effect operation or delegated counter scope differs",false);
            require(Instant.now().isBefore(Instant.parse(lease.plan.expiresAt())),"Actual native effect lease admission has expired",false);
            boolean runtime=lease.plan.operation()==R8EffectBroker.Operation.EXECUTE||lease.plan.operation()==R8EffectBroker.Operation.VERIFY;
            require(lease.reservation.managed()==null?!runtime:lease.reservation.managed().mode()==R8EffectBroker.ManagedMode.PROTECTED_NATIVE,"Native execution requires actual protected runtime ledger reservation",false);
            boolean signing=lease.plan.operation()==R8EffectBroker.Operation.SIGN;R8NativeSigning.Scope signScope=spec.control().get("actualNativeSignScope") instanceof R8NativeSigning.Scope actual?actual:null;require(signing==(signScope!=null),"Actual SIGN scope absent or supplied for another operation",false);
            require(spec.control().get("grant") instanceof R8Policy.Grant,"Actual trusted host grant unavailable",false);R8Policy.Grant grant=(R8Policy.Grant)spec.control().get("grant");grant.require(lease.reservation.permission());
            require(grant.authorizationDigest().equals(spec.control().get("authorizationSha256"))&&grant.host()==host(provider),"Actual grant/host installation identity differs",false);
            if(lease.reservation.managed()!=null)for(String field:lease.reservation.managed().cumulativeFields())require(lease.reservation.bound(field)<=grant.profile().cap(field),"Actual managed lease bound exceeds approved profile",false);
            for(R8EffectBroker.RootNeed need:lease.reservation.roots())grant.requireRoot(need.access(),need.path(),need.existing());
            Map<String,FileAllowance> files=new LinkedHashMap<>();Map<String,Output> slots=new LinkedHashMap<>();
            for(FileAllowance allowance:lease.reservation.files()){
                require(files.putIfAbsent(allowance.slotId(),allowance)==null,"Duplicate exact native file allowance",false);grant.requireRoot(allowance.access(),allowance.path(),allowance.existing());
                require(grant.coveringRootIdentities(allowance.access(),allowance.path(),allowance.existing()).equals(allowance.coveringRoots()),"Native file allowance covering-root identity differs",false);
            }
            long bytes=0,writes=0;for(Output output:outputs){FileAllowance file=files.get(output.slot());require(file!=null&&file.writeSlot()&&!file.existing()&&file.path().startsWith(spec.approvedRoot())&&output.entries()<=file.maximumEntries()&&slots.putIfAbsent(output.slot(),output)==null,"Native output slot outside actual rooted reservation",false);bytes=Math.addExact(bytes,output.extent());writes=Math.addExact(writes,output.writes());}
            for(FileAllowance file:files.values())require(!file.writeSlot()||slots.containsKey(file.slotId()),"Native file write scope has no exact output slot reservation",false);
            require(bytes<=lease.reservation.bound("total_artifact_bytes")&&writes<=lease.reservation.bound("filesystem_write_bytes"),"Native output reservations exceed actual common lease bounds",false);
            if(signing){require(spec.domain()==R8ExecutionGuard.Domain.COMPILER&&!provider.equals(LINUX)&&signScope.destination().equals(spec.approvedRoot().resolve(signScope.signedSlot()))&&signScope.profile().get("target_id").equals(spec.control().get("targetProfileId"))&&signScope.profile().get("tool_sha256").equals(spec.control().get("executableSha256")),"Actual SIGN host/tool/destination scope differs",false);
                Output output=slots.get(signScope.signedSlot());FileAllowance destination=files.get(signScope.signedSlot());require(output!=null&&destination!=null&&destination.path().equals(signScope.destination())&&output.extent()>=signScope.original().sizeBytes()&&output.writes()>=signScope.original().sizeBytes()&&output.entries()>=1,"Actual SIGN fresh copy reservation is insufficient",false);
                grant.requireRoot(R8Policy.RootAccess.READ_ONLY,signScope.sourcePath(),true);grant.require(R8Policy.Action.WRITE_STAGING);require(lease.reservation.roots().stream().anyMatch(need->need.path().equals(signScope.sourcePath())&&need.access()==R8Policy.RootAccess.READ_ONLY&&need.existing()),"Actual SIGN source is outside exact read-only root reservation",false);}
            Set<String> effects=new HashSet<>();for(EffectKey key:lease.reservation.effects().keySet()){effects.add(key.effectId());grant.requireEffect(key.effectId(),key.serviceId(),spec.operationId(),key.resourceId());}
            require(effects.equals(spec.allowedEffects()),"Native effect permission population differs",false);
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,spec.approvedRoot(),true);String rootIdentity=R8FileIdentity.identity(spec.approvedRoot());
            String installation=text(spec.control().get("hostInstallationSha256"));digest(installation);Request request=request(spec,lease,provider,sid,rootIdentity,files,slots,grant.profile(),actorAuthority,signScope);
            Entry e;
            synchronized(this){
                Entry existing=leases.get(lease.id);if(existing!=null){require(existing.lease==lease&&existing.request.actualActorAuthority()==actorAuthority&&existing.outputs.equals(outputs)&&existing.request.scopeSha256().equals(request.scopeSha256()),"Native preflight replay changed exact trusted request",false);e=existing;}
                else{require(operations.putIfAbsent(key(spec.runId(),spec.operationId()),lease.id)==null,"Native operation already has another effect lease",false);
                    Peer peer=bounded(()->protectedProofs.authenticate(controller,provider,installation,deadline(PREFLIGHT_NS)),PREFLIGHT_NS,false);
                    require(peer!=null&&peer.providerId().equals(provider)&&peer.installationSha256().equals(installation),"Actual protected controller peer differs from selected host installation",false);
                    for(Output output:outputs)require(absent(files.get(output.slot()).path()),"Native output existed before actual metered admission",false);
                    e=new Entry(lease,outputs,spec,grant,request,peer,Map.copyOf(files),Map.copyOf(slots));leases.put(lease.id,e);}
            }
            synchronized(e){
                if(e.phase==Phase.READY)return e;require(e.phase==Phase.PREFLIGHT,"Native preflight is not repeatable after effect admission or failure",e.phase==Phase.UNKNOWN);
                try{Entry current=e;e.prepared=bounded(()->{long until=deadline(PREFLIGHT_NS);if(current.request.actualSignScope()!=null)verifySignSource(current,until);Ref ref=controller.preflight(current.request,until);return phase(current,ref,"PREFLIGHT",null,0,until,true);},PREFLIGHT_NS,false);
                    require(e.prepared.meter().complete()&&zero(e.prepared.meter())&&!e.prepared.meter().closed()&&!e.prepared.meter().quiescent()&&e.prepared.meter().writes().isEmpty(),"Actual preflight protected effect ledger is not empty and ready",false);e.phase=Phase.READY;return e;}
                catch(R8ExecutionGuard.GuardFailure failure){e.phase=failure.startedUnknown()?Phase.UNKNOWN:Phase.BLOCKED;e.failure=failure.getMessage();throw failure;}
            }
        }catch(R8ExecutionGuard.GuardFailure failure){throw failure;}
        catch(RuntimeException failure){throw unavailable("Native actual host/effect admission unavailable: "+failure.getClass().getSimpleName(),false);}
    }
    private static String key(String run,String operation){return run+"\u0000"+operation;}
    private Entry entry(String run,String operation)throws R8ExecutionGuard.GuardFailure{synchronized(this){Entry e=leases.get(operations.get(key(run,operation)));require(e!=null,"Actual native effect preflight occurrence unavailable",false);return e;}}
    private static Map<String,Object> admissionEvidence(Entry e){return Json.obj("actualControllerIdentity",e.peer.actualProviderIdentity().wire(),"privateChannelIdentity",e.peer.privateChannelIdentity(),"actualControlProofs",e.prepared.controls().stream().map(Ref::wire).toList(),"preflightProof",e.prepared.reference().wire(),"meterProof",e.prepared.meter().source().wire(),"scopeSha256",e.request.scopeSha256());}
    private void armEntry(Entry e,Object admission,DomainIdentity domain,R8PosixBrokerBinding.ChildStarter children)throws R8ExecutionGuard.GuardFailure{
        synchronized(e){
            require(e.phase==Phase.READY&&e.admission==admission&&e.request.runId().equals(domain.runId())&&e.request.operationId().equals(domain.operationId())&&e.request.providerId().equals(domain.providerId())&&e.request.approvedRoot().equals(domain.approvedRoot())&&e.request.rootIdentity().equals(domain.rootIdentity()),"Actual native domain arm differs from one authorized occurrence",false);
            require(Instant.now().isBefore(Instant.parse(e.lease.plan.expiresAt())),"Actual native effect lease expired before domain arm",false);
            nonempty(domain.guardIdentity());if(domain.providerId().equals(MAC))require(children!=null,"Actual Darwin controlled child broker route unavailable",false);else require(children==null,"Unexpected POSIX native child broker route",false);
            e.phase=Phase.ARMING;e.domain=domain;
            try{
                require(R8FileIdentity.identity(domain.approvedRoot()).equals(domain.rootIdentity()),"Actual rooted native effect domain changed before arm",false);
                if(domain.providerId().equals(LINUX))e.linuxLeafKey=linuxDomain(e,false);
                e.armed=bounded(()->{long until=deadline(PREFLIGHT_NS);if(e.request.actualSignScope()!=null){verifySignSource(e,until);require(absent(e.request.actualSignScope().destination()),"Actual SIGN destination existed before its metered copy START",true);}Ref ref=controller.arm(e.request,e.prepared.reference(),domain,children,until);PhaseProof proof=phase(e,ref,"ARMED",domain,e.prepared.meter().ordinal()+1,until,true);if(e.request.actualSignScope()!=null)verifySignCopy(e,proof.meter(),until);return proof;},PREFLIGHT_NS,true);
                monotonic(e.prepared.meter(),e.armed.meter());require(e.armed.meter().complete()&&!e.armed.meter().closed()&&!e.armed.meter().quiescent()&&!overLimit(e,e.armed.meter()),"Actual native effect control not fully armed before payload",true);e.phase=Phase.ARMED;
            }catch(R8ExecutionGuard.GuardFailure failure){e.phase=Phase.UNKNOWN;e.failure=failure.getMessage();throw failure;}
            catch(RuntimeException failure){e.phase=Phase.UNKNOWN;e.failure=failure.getClass().getSimpleName();throw unavailable("Actual native domain arm observation unavailable",true);}
        }
    }
    private void close(Entry e)throws R8ExecutionGuard.GuardFailure{
        synchronized(e){
            if(e.phase==Phase.CLOSED||e.phase==Phase.SETTLED)return;require(e.phase==Phase.ARMED,"Actual native effect closure cannot be replayed after uncertainty",true);e.phase=Phase.CLOSING;
            try{e.closed=bounded(()->{long until=deadline(CLOSE_NS);Ref ref=controller.closeAdmissions(e.request,e.armed.reference(),e.domain,until);Map<String,Object> row=proof(e,ref,until);identity(e,row,"OS_EFFECT_CLOSED/1",e.domain);long ordinal=number(row.get("ordinal"));
                    // Do not drain or hash large terminal measurements before the OS stop request.
                    require(flag(row,"admissionsClosed")&&ordinal>e.armed.meter().ordinal()&&e.domain.wire().equals(row.get("domain")),"Actual native effect admission gate was not observed closed",true);
                    return new ClosedProof(ref,ordinal,Ref.read(row.get("actualDomainEvidence")),Ref.read(row.get("actualGateClosure")));},CLOSE_NS,true);e.phase=Phase.CLOSED;
            }catch(R8ExecutionGuard.GuardFailure failure){e.phase=Phase.UNKNOWN;e.failure=failure.getMessage();throw failure;}
            catch(RuntimeException failure){e.phase=Phase.UNKNOWN;e.failure=failure.getClass().getSimpleName();throw unavailable("Actual native effect closure observation unavailable",true);}
        }
    }
    private Terminal settle(Entry e)throws R8ExecutionGuard.GuardFailure{
        synchronized(e){
            if(e.terminal!=null)return e.terminal;if(e.phase==Phase.UNKNOWN)return e.terminal=unknown(e,e.failure);require(e.phase==Phase.CLOSED,"Native effect settlement lacks actual closed admission",true);e.phase=Phase.SETTLING;
            try{e.terminal=bounded(()->{
                    long until=deadline(SETTLE_NS);if(e.domain.providerId().equals(LINUX))linuxDomain(e,true);
                    Map<String,Object> closedDomain=proof(e,e.closed.actualDomainEvidence(),until);identity(e,closedDomain,"OS_EFFECT_DOMAIN_OBSERVATION/1",e.domain);require(e.domain.wire().equals(closedDomain.get("domain")),"Actual closed OS controller domain differs",true);read(e,e.closed.actualGateClosure(),until);
                    Ref reference=controller.settle(e.request,e.armed.reference(),e.closed.reference(),e.domain,until);PhaseProof proof=phase(e,reference,"SETTLED",e.domain,e.closed.ordinal()+1,until,false);
                    Meter meter=proof.meter();monotonic(e.armed.meter(),meter);require(meter.complete()&&meter.closed()&&meter.quiescent()&&meter.terminalState()!=null&&meter.terminalState()!=R8PosixBrokerBinding.SettlementState.UNKNOWN,"Actual native metering domain or output writer remains unsettled",true);
                    if(e.domain.providerId().equals(LINUX))linuxDomain(e,true);
                    verifyFinalWrites(e,meter,until);boolean exceeded=overLimit(e,meter);boolean partial=exceeded||meter.terminalState()==R8PosixBrokerBinding.SettlementState.KNOWN_PARTIAL||meter.writes().stream().anyMatch(w->w.state()!=R8GuardedWriteReceipt.State.KNOWN_COMPLETE);
                    R8PosixBrokerBinding.SettlementState state=partial?R8PosixBrokerBinding.SettlementState.KNOWN_PARTIAL:R8PosixBrokerBinding.SettlementState.KNOWN_COMPLETE;
                    Ref nativeWitness=verifiedNativeWitness(e,meter.nativeWitness(),until);
                    Ref signTrust=null,signCopy=null;if(e.request.actualSignScope()!=null){verifySignSource(e,until);if(Objects.equals(e.armed.meter().signCopy(),meter.signCopy())){signCopy=meter.signCopy();signTrust=verifiedSignTrust(e,meter,until);}}
                    return new Terminal(state,meter.observations(),meter.writes(),observations(e,meter,proof,exceeded,nativeWitness,signCopy,signTrust));
                },SETTLE_NS,true);e.phase=Phase.SETTLED;return e.terminal;
            }catch(R8ExecutionGuard.GuardFailure failure){e.phase=Phase.UNKNOWN;e.failure=failure.getMessage();return e.terminal=unknown(e,e.failure);}
            catch(RuntimeException failure){e.phase=Phase.UNKNOWN;e.failure=failure.getClass().getSimpleName();return e.terminal=unknown(e,"Actual native effect settlement proof unavailable");}
        }
    }
    private PhaseProof phase(Entry e,Ref reference,String stage,DomainIdentity domain,long minimumOrdinal,long until,boolean requiredControls)throws R8ExecutionGuard.GuardFailure{
        Map<String,Object> raw=proof(e,reference,until);identity(e,raw,"OS_EFFECT_"+stage+"/1",domain);long ordinal=number(raw.get("ordinal"));require(ordinal>=minimumOrdinal,"Actual native effect phase ordinal regressed",domain!=null);
        List<Ref> controls=new ArrayList<>();Set<String> found=new HashSet<>();for(Object item:Json.array(raw.get("controlProofs"))){Ref ref=Ref.read(item);Map<String,Object> control=proof(e,ref,until);identity(e,control,"OS_EFFECT_CONTROL_OBSERVATION/1",domain);String id=text(control.get("controlId"));require(found.add(id)&&"OBSERVED".equals(control.get("state")),"Duplicate or unobserved actual OS control",domain!=null);nonempty(text(control.get("mechanism")));read(e,Ref.read(control.get("rawControlObservation")),until);controls.add(ref);}
        if(requiredControls){require(found.containsAll(REQUIRED_CONTROLS),"Actual OS controller lacks required effect isolation/strict physical metering controls",domain!=null);if(e.lease.reservation.managed()!=null)require(found.contains("PROTECTED_MANAGED_RUNTIME"),"Actual native protected shared runtime ledger control unavailable",domain!=null);if(e.request.actualSignScope()!=null)require(found.contains("SIGN_COPY_BEFORE_PAYLOAD")&&found.contains("INDEPENDENT_OS_SIGNATURE_TRUST"),"Actual protected sign copy or independent OS signature policy control unavailable",domain!=null);}
        Ref domainEvidence=raw.get("actualDomainEvidence") instanceof Map<?,?>?Ref.read(raw.get("actualDomainEvidence")):null;if(domain!=null){require(domainEvidence!=null,"Actual OS domain binding evidence missing",true);Map<String,Object> actual=proof(e,domainEvidence,until);identity(e,actual,"OS_EFFECT_DOMAIN_OBSERVATION/1",domain);require(domain.wire().equals(actual.get("domain")),"Actual effect controller bound a different OS process domain",true);}
        Ref meterRef=Ref.read(raw.get("meterRef"));Meter meter=meter(e,meterRef,domain,until);require(meter.ordinal()>=ordinal,"Actual protected metering proof predates phase",domain!=null);return new PhaseProof(reference,meter,List.copyOf(controls),domainEvidence);
    }
    private Meter meter(Entry e,Ref reference,DomainIdentity domain,long until)throws R8ExecutionGuard.GuardFailure{
        Map<String,Object> row=proof(e,reference,until);identity(e,row,"OS_EFFECT_METER_SNAPSHOT/1",domain);long ordinal=number(row.get("ordinal"));Map<String,Long> counters=amounts(row.get("cumulativeCounters")),files=amounts(row.get("cumulativeFileEntries"));Map<EffectKey,Usage> effects=new LinkedHashMap<>();
        for(Object raw:Json.array(row.get("cumulativeEffects"))){Map<String,Object> item=Json.object(raw);EffectKey key=new EffectKey(text(item.get("effectId")),text(item.get("serviceId")),(String)item.get("resourceId"));require(effects.putIfAbsent(key,new Usage(number(item.get("uses")),number(item.get("bytes"))))==null,"Repeated actual native metered effect",domain!=null);}
        require(counters.keySet().equals(e.lease.reservation.counters().keySet())&&files.keySet().equals(e.lease.reservation.filesManaged()?Set.of():e.files.keySet())&&effects.keySet().equals(e.lease.reservation.effects().keySet()),"Actual metering population differs from exact pre-reserved native lease",domain!=null);
        ManagedSnapshot managed=managed(e,row,domain,until);Map<String,Long> allFiles=e.lease.reservation.filesManaged()?managed.files():files;
        List<String> ids=new ArrayList<>();Set<String> observations=new HashSet<>();for(Object item:Json.array(row.get("effectObservationIds"))){String id=text(item);require(observations.add(id),"Actual effect observation identity reused",domain!=null);ids.add(id);}require(!ids.isEmpty(),"Actual metering observation identity absent",domain!=null);
        List<Ref> measured=new ArrayList<>();Set<Ref> seen=new HashSet<>();long measurementBytes=0;for(Object item:Json.array(row.get("actualMeasurementRefs"))){Ref ref=Ref.read(item);require(!reference.equals(ref)&&seen.add(ref),"Repeated or self-referencing raw native measurement reference",domain!=null);measurementBytes=Math.addExact(measurementBytes,ref.sizeBytes());require(measurementBytes<=e.grant.profile().cap("total_artifact_bytes"),"Actual physical measurement evidence exceeds admitted aggregate extent",domain!=null);read(e,ref,until);measured.add(ref);}require(!measured.isEmpty(),"Actual protected physical measurement references absent",domain!=null);
        List<R8GuardedWriteReceipt> writes=new ArrayList<>();Set<String> slots=new HashSet<>(),writeIds=new HashSet<>();for(Object raw:Json.array(row.get("writeReceipts"))){Map<String,Object> receipt=Json.object(raw);R8GuardedWriteReceipt actual=receipt(receipt);
            require(domain!=null&&actual.runId().equals(e.request.runId())&&actual.operationId().equals(e.request.operationId())&&actual.actionId().equals(e.request.actionId())&&actual.leaseId().equals(e.request.leaseId())&&actual.producerGuardIdentity().equals(domain.guardIdentity())&&slots.add(actual.slotId())&&writeIds.add(actual.observationId())&&observations.contains(actual.observationId()),"Actual cumulative write receipt identity differs from protected metering domain",true);
            FileAllowance file=e.files.get(actual.slotId());require(file!=null&&file.writeSlot()&&actual.path().equals(file.path())&&actual.cumulativeCreatedEntries()==allFiles.get(actual.slotId()),"Actual native write receipt path/creation ledger differs from reserved slot",true);writes.add(actual);}
        long physical=0,artifacts=0;for(R8GuardedWriteReceipt r:writes){physical=Math.addExact(physical,r.physicalWriteBytes());if(r.finalFileBytes()!=null)artifacts=Math.addExact(artifacts,r.finalFileBytes());}
        long actualPhysical=actualCounter(counters,managed,"filesystem_write_bytes"),actualArtifacts=actualCounter(counters,managed,"total_artifact_bytes");
        require(physical<=actualPhysical&&artifacts<=actualArtifacts,"Actual write bytes or artifact extent absent from protected common counters",domain!=null);
        boolean complete=flag(row,"complete"),closed=flag(row,"admissionsClosed"),quiescent=flag(row,"quiescent"),unused=flag(row,"unusedProved");
        require(!unused||complete&&closed&&quiescent,"Actual unused reservation proof lacks complete closed domain",domain!=null);
        R8PosixBrokerBinding.SettlementState terminal=row.get("terminalState")==null?null:R8PosixBrokerBinding.SettlementState.valueOf(text(row.get("terminalState")));require(terminal==null||closed&&quiescent,"Actual native effect terminal state precedes domain closure",domain!=null);
        Ref nativeWitness=null;
        if(domain!=null&&closed&&quiescent&&row.get("nativeWitnessRef")!=null){
            try{nativeWitness=Ref.read(row.get("nativeWitnessRef"));}
            catch(RuntimeException unavailable){/* Invalid optional native witness is kept UNKNOWN; actual measured effect settlement remains separate. */}
        }
        Ref signCopy=null,signTrust=null;if(e.request.actualSignScope()!=null&&domain!=null){if(row.get("nativeSignCopyRef")!=null)signCopy=Ref.read(row.get("nativeSignCopyRef"));if(closed&&quiescent&&row.get("nativeSignTrustRef")!=null){try{signTrust=Ref.read(row.get("nativeSignTrustRef"));}catch(RuntimeException unavailable){/* OS trust remains independently UNKNOWN. */}}}
        return new Meter(ordinal,Map.copyOf(counters),Map.copyOf(files),Map.copyOf(effects),List.copyOf(writes),List.copyOf(ids),complete,closed,quiescent,unused,terminal,reference,List.copyOf(measured),managed,nativeWitness,signCopy,signTrust);
    }
    private static long actualCounter(Map<String,Long> global,ManagedSnapshot managed,String field){return managed!=null&&managed.counters().containsKey(field)?managed.counters().get(field):global.getOrDefault(field,0L);}
    private static void verifySignSource(Entry e,long until)throws R8ExecutionGuard.GuardFailure{
        R8NativeSigning.Scope sign=e.request.actualSignScope();try{Path path=sign.sourcePath();e.grant.requireRoot(R8Policy.RootAccess.READ_ONLY,path,true);BasicFileAttributes previous=Archive.fileAttributes(path);require(sign.sourceEntryIdentity().equals(R8Policy.stableFileIdentity(path))&&previous.size()==sign.original().sizeBytes()&&previous.size()<=e.grant.profile().cap("artifact_bytes"),"Actual immutable SIGN source entry or extent differs",e.domain!=null);
            MessageDigest digest=MessageDigest.getInstance("SHA-256");long total=0;byte[] buffer=new byte[65536];try(InputStream input=R8FileIdentity.openRead(path)){int count;while((count=input.read(buffer))!=-1){before(until,e.domain!=null);require(count>0&&count<=previous.size()-total,"Actual SIGN source extent changed",e.domain!=null);digest.update(buffer,0,count);total+=count;}}
            BasicFileAttributes after=Archive.fileAttributes(path);require(total==previous.size()&&after.size()==total&&previous.lastModifiedTime().equals(after.lastModifiedTime())&&sign.sourceEntryIdentity().equals(R8Policy.stableFileIdentity(path))&&sign.original().sha256().equals(HexFormat.of().formatHex(digest.digest())),"Actual immutable SIGN source changed",e.domain!=null);
        }catch(R8ExecutionGuard.GuardFailure failure){throw failure;}catch(Exception unavailable){throw unavailable("Actual immutable SIGN source observation unavailable",e.domain!=null);}
    }
    private void verifySignCopy(Entry e,Meter meter,long until)throws R8ExecutionGuard.GuardFailure{
        R8NativeSigning.Scope sign=e.request.actualSignScope();require(meter.signCopy()!=null,"Actual metered SIGN copy proof absent before signer resume",true);Map<String,Object> copy=proof(e,meter.signCopy(),until);Output output=e.slots.get(sign.signedSlot());R8NativeSigning.validateCopy(copy,R8NativeSigning.identity(e.request,e.domain),sign.original(),sign.sourceEntryIdentity(),sign.signedSlot(),sign.destination(),output.writes(),output.entries());
        Ref startRef=Ref.read(copy.get("copyStartRef")),actualRef=Ref.read(copy.get("actualObservationRef"));Map<String,Object> start=proof(e,startRef,until),actual=proof(e,actualRef,until);R8NativeSigning.validateCopySources(copy,start,actual,R8NativeSigning.identity(e.request,e.domain));
        String startId=text(copy.get("startObservationId")),endId=text(copy.get("observationId"));int first=meter.observations().indexOf(startId),last=meter.observations().indexOf(endId);require(first>=0&&last>first,"Actual SIGN copy START/completion sequence absent from protected effect ledger",true);
        R8GuardedWriteReceipt write=meter.writes().stream().filter(w->w.slotId().equals(sign.signedSlot())).findFirst().orElse(null);require(write!=null&&write.state()!=R8GuardedWriteReceipt.State.UNKNOWN&&write.finalFileBytes()!=null&&write.finalFileBytes()==sign.original().sizeBytes()&&sign.original().sha256().equals(write.finalFileSha256())&&write.fileEntryIdentity().equals(copy.get("initialEntryIdentity"))&&write.physicalWriteBytes()==number(copy.get("physicalWriteBytes"))&&write.physicalWriteOperations()==number(copy.get("physicalWriteOperations"))&&write.cumulativeCreatedEntries()==number(copy.get("cumulativeCreatedEntries")),"Actual SIGN copy differs from cumulative reserved signed-output receipt",true);
        observedFile(sign.destination(),write,output.extent(),until);verifySignSource(e,until);
    }
    private Ref verifiedSignTrust(Entry e,Meter meter,long settlementDeadline){
        Ref ref=meter.signTrust();if(ref==null)return null;long available=settlementDeadline-System.nanoTime()-100_000_000L;if(available<=0)return null;
        try{return bounded(()->{long until=deadline(available);R8NativeSigning.Scope sign=e.request.actualSignScope();R8GuardedWriteReceipt write=meter.writes().stream().filter(w->w.slotId().equals(sign.signedSlot())).findFirst().orElse(null);require(write!=null&&write.state()==R8GuardedWriteReceipt.State.KNOWN_COMPLETE,"Actual sign trust has no final signed file receipt",true);Map<String,Object> trust=proof(e,ref,until);Map<String,Object> ids=R8NativeSigning.identity(e.request,e.domain);R8NativeSigning.validateTrust(trust,ids,sign.profile(),sign.signedSlot(),write.finalFileSha256(),write.fileEntryIdentity());
                Map<String,Object> policy=proof(e,Ref.read(trust.get("actualPolicyRef")),until),actual=proof(e,Ref.read(trust.get("actualObservationRef")),until);R8NativeSigning.validateTrustSources(trust,policy,actual,ids,sign.signerProfile(),sign.profile());return ref;},available,true);}
        catch(R8ExecutionGuard.GuardFailure|RuntimeException unavailable){return null;}
    }
    private Ref verifiedNativeWitness(Entry e,Ref actual,long settlementDeadline){
        if(actual==null)return null;
        long available=settlementDeadline-System.nanoTime()-100_000_000L;if(available<=0)return null;
        try{return bounded(()->{long witnessDeadline=deadline(available);Set<Ref> seen=new HashSet<>();long[] bytes={0};
                R8NativeRunWitnessProducer.verifyProtected(actual,e.request,e.domain,ref->{if(seen.add(ref)){bytes[0]=Math.addExact(bytes[0],ref.sizeBytes());require(bytes[0]<=e.grant.profile().cap("total_artifact_bytes")&&seen.size()<=e.grant.profile().cap("record_count"),"Actual protected native witness exceeds admitted proof population",true);}return read(e,ref,witnessDeadline);});return actual;},available,true);}
        catch(R8ExecutionGuard.GuardFailure|RuntimeException unavailable){return null;}
    }
    private ManagedSnapshot managed(Entry e,Map<String,Object> row,DomainIdentity domain,long until)throws R8ExecutionGuard.GuardFailure{
        R8EffectBroker.ManagedPlan plan=e.lease.reservation.managed();
        if(plan==null){require(!row.containsKey("managedLedgerRef")&&!row.containsKey("managedCumulativeCounters")&&!row.containsKey("managedCumulativeFileEntries"),"Actual native managed resources reported without a reservation",domain!=null);return null;}
        Ref ledger=Ref.read(row.get("managedLedgerRef"));Map<String,Long> counters=amounts(row.get("managedCumulativeCounters")),files=amounts(row.get("managedCumulativeFileEntries"));
        require(counters.keySet().equals(plan.cumulativeFields())&&files.keySet().equals(e.lease.reservation.filesManaged()?e.files.keySet():Set.of()),"Actual native managed ledger population differs from protected reservation",domain!=null);
        // The authenticated meter snapshot binds this actual existing protected runtime ledger ref to the lease, domain and cumulative amounts.
        read(e,ledger,until);return new ManagedSnapshot(ledger,counters,files);
    }
    private static boolean zero(Meter m){return m.counters().values().stream().allMatch(n->n==0)&&m.files().values().stream().allMatch(n->n==0)&&m.effects().values().stream().allMatch(u->u.uses()==0&&u.bytes()==0)&&(m.managed()==null||m.managed().counters().values().stream().allMatch(n->n==0)&&m.managed().files().values().stream().allMatch(n->n==0));}
    private static void monotonic(Meter before,Meter after)throws R8ExecutionGuard.GuardFailure{
        require(after.ordinal()>before.ordinal()&&after.observations().size()>=before.observations().size()&&after.observations().subList(0,before.observations().size()).equals(before.observations())&&(!before.closed()||after.closed())&&(!before.quiescent()||after.quiescent()),"Actual protected ledger occurrence regressed",true);
        for(String key:before.counters().keySet())require(after.counters().get(key)>=before.counters().get(key),"Actual cumulative physical resource counter regressed",true);
        for(String key:before.files().keySet())require(after.files().get(key)>=before.files().get(key),"Actual cumulative created-entry count regressed",true);
        require((before.managed()==null)==(after.managed()==null),"Actual protected native managed source changed",true);
        if(before.managed()!=null){for(String key:before.managed().counters().keySet())require(after.managed().counters().get(key)>=before.managed().counters().get(key),"Actual cumulative managed counter regressed",true);for(String key:before.managed().files().keySet())require(after.managed().files().get(key)>=before.managed().files().get(key),"Actual cumulative managed file count regressed",true);}
        for(EffectKey key:before.effects().keySet()){Usage a=before.effects().get(key),b=after.effects().get(key);require(b.uses()>=a.uses()&&b.bytes()>=a.bytes(),"Actual cumulative effect usage regressed",true);}
        for(R8GuardedWriteReceipt old:before.writes()){
            R8GuardedWriteReceipt newReceipt=after.writes().stream().filter(w->w.slotId().equals(old.slotId())).findFirst().orElse(null);require(newReceipt!=null&&newReceipt.physicalWriteOperations()>=old.physicalWriteOperations()&&newReceipt.physicalWriteBytes()>=old.physicalWriteBytes()&&newReceipt.cumulativeCreatedEntries()>=old.cumulativeCreatedEntries(),"Actual cumulative output write receipt regressed or disappeared",true);
            require(Objects.equals(old.fileEntryIdentity(),newReceipt.fileEntryIdentity())||newReceipt.cumulativeCreatedEntries()>old.cumulativeCreatedEntries(),"Actual native file identity replacement has no corresponding new creation",true);
        }
    }
    private static boolean overLimit(Entry e,Meter m){
        for(var bound:e.lease.reservation.counters().entrySet())if(m.counters().get(bound.getKey())>bound.getValue())return true;
        Map<String,Long> files=e.lease.reservation.filesManaged()?m.managed().files():m.files();for(var bound:e.files.entrySet())if(files.get(bound.getKey())>bound.getValue().maximumEntries())return true;
        if(m.managed()!=null)for(var used:m.managed().counters().entrySet())if(used.getValue()>e.lease.reservation.bound(used.getKey()))return true;
        for(var bound:e.lease.reservation.effects().entrySet()){Usage used=m.effects().get(bound.getKey());if(used.uses()>bound.getValue().uses()||used.bytes()>bound.getValue().bytes())return true;}
        for(R8GuardedWriteReceipt write:m.writes()){Output output=e.slots.get(write.slotId());if(write.physicalWriteBytes()>output.writes()||write.cumulativeCreatedEntries()>output.entries()||write.finalFileBytes()!=null&&write.finalFileBytes()>output.extent())return true;}return false;
    }
    private static void verifyFinalWrites(Entry e,Meter meter,long until)throws R8ExecutionGuard.GuardFailure{
        require(e.request.rootIdentity().equals(R8FileIdentity.identity(e.domain.approvedRoot())),"Actual native output root identity changed before settlement",true);
        Map<String,Long> files=e.lease.reservation.filesManaged()?meter.managed().files():meter.files();
        for(Output output:e.outputs){before(until,true);FileAllowance slot=e.files.get(output.slot());R8GuardedWriteReceipt actual=meter.writes().stream().filter(w->w.slotId().equals(output.slot())).findFirst().orElse(null);long entries=files.get(output.slot());
            if(actual==null){require(entries==0&&absent(slot.path()),"Native output absence or creation has no actual physical write receipt",true);continue;}
            require(actual.state()!=R8GuardedWriteReceipt.State.UNKNOWN,"Native output contains unknown guarded write receipt",true);
            if(actual.finalFileBytes()==null){require(actual.state()==R8GuardedWriteReceipt.State.KNOWN_PARTIAL&&absent(slot.path()),"Native partial output final identity remains unresolved",true);continue;}
            require(!absent(slot.path())&&actual.finalFileBytes()>=0,"Native metered final output missing",true);observedFile(slot.path(),actual,output.extent(),until);
        }
    }
    private static void observedFile(Path path,R8GuardedWriteReceipt receipt,long maximum,long until)throws R8ExecutionGuard.GuardFailure{
        try{BasicFileAttributes before=Archive.fileAttributes(path);String identity=R8Policy.stableFileIdentity(path);require(identity.equals(receipt.fileEntryIdentity())&&before.size()==receipt.finalFileBytes(),"Actual final output identity/extent differs from guarded write receipt",true);
            if(before.size()>maximum){require(identity.equals(R8FileIdentity.identity(path))&&Archive.fileAttributes(path).size()==before.size(),"Actual over-limit output identity changed",true);return;}
            MessageDigest digest=MessageDigest.getInstance("SHA-256");long count=0;byte[] buffer=new byte[65536];try(InputStream input=R8FileIdentity.openRead(path)){require(identity.equals(R8FileIdentity.identity(path)),"Actual rooted output identity changed during read",true);int used;while((used=input.read(buffer))!=-1){before(until,true);require(used>0&&used<=before.size()-count,"Actual output read exceeds retained final extent",true);digest.update(buffer,0,used);count+=used;}}
            BasicFileAttributes after=Archive.fileAttributes(path);require(count==before.size()&&after.size()==count&&after.lastModifiedTime().equals(before.lastModifiedTime())&&identity.equals(R8FileIdentity.identity(path))&&HexFormat.of().formatHex(digest.digest()).equals(receipt.finalFileSha256()),"Independent actual final output bytes/identity differ from metered receipt",true);
        }catch(R8ExecutionGuard.GuardFailure failure){throw failure;}catch(Exception failure){throw unavailable("Actual final output observation unavailable",true);}
    }
    private static boolean absent(Path path)throws R8ExecutionGuard.GuardFailure{try{Files.readAttributes(path,BasicFileAttributes.class,NOFOLLOW);return false;}catch(NoSuchFileException absent){return true;}catch(IOException|RuntimeException error){throw unavailable("Actual rooted output entry presence unavailable",false);}}
    private static Object linuxDomain(Entry entry,boolean stopped)throws R8ExecutionGuard.GuardFailure{
        try{String identity=entry.domain.guardIdentity();int colon=identity.indexOf(':');require(colon>0,"Linux actual effect cgroup identity differs",true);Path leaf=Path.of(identity.substring(colon+1));Path parent=Path.of(text(entry.spec.control().get("cgroupParent")));require(leaf.isAbsolute()&&leaf.equals(leaf.normalize())&&parent.isAbsolute()&&parent.equals(parent.normalize()),"Linux actual effect cgroup path not exact",true);
            require(leaf.getParent().equals(parent)&&leaf.equals(leaf.toRealPath())&&"domain".equals(Files.readString(leaf.resolve("cgroup.type"),StandardCharsets.UTF_8).trim()),"Linux effect controller cgroup scope/identity differs",true);Object key=Files.readAttributes(leaf,BasicFileAttributes.class,NOFOLLOW).fileKey();require(key!=null&&(!stopped||key.equals(entry.linuxLeafKey)),"Linux actual effect cgroup generation changed",true);
            String events=Files.readString(leaf.resolve("cgroup.events"),StandardCharsets.UTF_8),members=Files.readString(leaf.resolve("cgroup.procs"),StandardCharsets.UTF_8).trim();boolean populated=events.lines().anyMatch(line->line.equals("populated 1"));boolean empty=events.lines().anyMatch(line->line.equals("populated 0"));require(stopped?empty&&members.isEmpty():populated&&!members.isEmpty(),"Linux actual effect cgroup activity/quiescence differs",true);return key;
        }catch(R8ExecutionGuard.GuardFailure error){throw error;}catch(Exception error){throw unavailable("Linux actual effect cgroup readback unavailable",true);}
    }
    private static Map<String,Object> observations(Entry e,Meter meter,PhaseProof proof,boolean exceeded,Ref nativeWitness,Ref signCopy,Ref signTrust){
        Map<String,Object> result=Json.obj("leaseId",e.request.leaseId(),"actionId",e.request.actionId(),"actorId",e.request.actorId(),"cumulativeCounters",meter.counters(),"cumulativeFileEntries",meter.files(),"cumulativeEffects",effectRows(meter.effects()),"unusedProved",meter.unused()&&!exceeded,"known_resource_violation",exceeded,"actual_controller_identity",e.peer.actualProviderIdentity().wire(),"scopeSha256",e.request.scopeSha256(),"actual_armed_proof_ref",e.armed.reference().wire(),"actual_closed_proof_ref",e.closed.reference().wire(),"actual_terminal_proof_ref",proof.reference().wire(),"actual_meter_ref",meter.source().wire(),"actual_measurement_refs",meter.actualMeasurements().stream().map(Ref::wire).toList(),"actual_domain_evidence",proof.actualDomainEvidence().wire());
        if(meter.managed()!=null){result.put("managedLedgerRef",meter.managed().ledger().wire());result.put("managedCumulativeCounters",meter.managed().counters());result.put("managedCumulativeFileEntries",meter.managed().files());}
        if(nativeWitness!=null)result.put("nativeWitnessRef",nativeWitness.wire());if(signCopy!=null)result.put("nativeSignCopyRef",signCopy.wire());if(signTrust!=null)result.put("nativeSignTrustRef",signTrust.wire());return result;
    }
    private static Terminal unknown(Entry e,String reason){List<String> ids=e.armed!=null?e.armed.meter().observations():e.prepared.meter().observations();return new Terminal(R8PosixBrokerBinding.SettlementState.UNKNOWN,ids,List.of(),Json.obj("leaseId",e.request.leaseId(),"actionId",e.request.actionId(),"actorId",e.request.actorId(),"unusedProved",false,"scopeSha256",e.request.scopeSha256(),"actual_controller_identity",e.peer.actualProviderIdentity().wire(),"reason",Objects.toString(reason,"Actual complete effect settlement unavailable")));}
    private static Request request(R8ExecutionGuard.Spec spec,Lease lease,String provider,String sid,String root,Map<String,FileAllowance> allowances,Map<String,Output> outputs,R8Budget.Profile profile,R8ProtectedActorAuthority authority,R8NativeSigning.Scope signScope){
        List<Object> files=new ArrayList<>();allowances.values().stream().sorted(Comparator.comparing(FileAllowance::slotId)).forEach(file->{Output o=outputs.get(file.slotId());files.add(Json.obj("slotId",file.slotId(),"path",file.path().toString(),"access",file.access().name(),"existing",file.existing(),"coveringRoots",file.coveringRoots().stream().sorted().toList(),"maximumEntries",Long.toString(file.maximumEntries()),"writeSlot",file.writeSlot(),"outputExtent",o==null?null:Long.toString(o.extent()),"outputWrites",o==null?null:Long.toString(o.writes()),"outputEntries",o==null?null:Long.toString(o.entries()),"artifactId",o==null?null:o.artifactId(),"mediaType",o==null?null:o.mediaType()));});
        Map<String,Object> value=Json.obj("runId",spec.runId(),"operationId",spec.operationId(),"actionId",lease.plan.ref().artifactId(),"leaseId",lease.id,"actorId",lease.plan.actorId(),"providerId",provider,"reservationGuardIdentity",lease.reservation.guardIdentity(),"authorizationSha256",spec.control().get("authorizationSha256"),"hostInstallationSha256",spec.control().get("hostInstallationSha256"),"targetProfileId",spec.control().get("targetProfileId"),"executableSha256",spec.control().get("executableSha256"),"permission",lease.reservation.permission().name(),"executionDomain",spec.domain().name(),"wallMs",Long.toString(spec.wallMs()),"cpuMs",Long.toString(spec.cpuMs()),"rssBytes",Long.toString(spec.rssBytes()),"processLimit",Integer.toString(spec.processLimit()),"outputLimit",Long.toString(spec.outputLimit()),"approvedRoot",spec.approvedRoot().toString(),"rootIdentity",root,"appContainerSid",sid,"argv",spec.argv(),"workingDirectory",spec.workingDirectory().toString(),"stdin",spec.stdin()==null?null:spec.stdin().toString(),"stdout",spec.stdout().toString(),"stderr",spec.stderr().toString(),"environmentHashes",spec.environment().entrySet().stream().sorted(Map.Entry.comparingByKey()).map(x->Json.obj("key",x.getKey(),"sha256",Archive.sha256(x.getValue().getBytes(StandardCharsets.UTF_8)))).toList(),"expiresAt",lease.plan.expiresAt(),"counterBounds",lease.reservation.counters(),"fileAllowances",files,"effectBounds",effectRows(lease.reservation.effects()));
        if(lease.reservation.managed()!=null){value.put("managedMode",lease.reservation.managed().mode().name());value.put("managedFields",lease.reservation.managed().cumulativeFields().stream().sorted().toList());value.put("managedBounds",lease.reservation.managed().bounds());value.put("managedFiles",lease.reservation.filesManaged());}
        value.put("actionPlanRef",lease.plan.ref().wire());value.put("requiredControls",lease.plan.requiredControls());value.put("rootNeeds",lease.reservation.roots().stream().map(need->Json.obj("scope",need.scope().wire(),"access",need.access().name(),"path",need.path().toString(),"existing",need.existing())).toList());
        R8ActorLedger.Identity supervisor=authority.supervisor();value.put("commonActorAuthority",Json.obj("runId",spec.runId(),"supervisorPid",Long.toString(supervisor.pid()),"supervisorGeneration",supervisor.generation()));
        if(signScope!=null)value.put("actualSignScope",signScope.scopeWire());String digest=Archive.sha256(Json.canonicalMetadataBytes(value,profile.cap("per_file_bytes"),Math.toIntExact(profile.cap("parse_depth")),()->{}));return new Request(digest,spec.runId(),spec.operationId(),lease.plan.ref().artifactId(),lease.id,lease.plan.actorId(),provider,root,spec.approvedRoot(),value,lease,authority,spec,signScope);
    }
    private static List<Map<String,Object>> effectRows(Map<EffectKey,Usage> effects){return effects.entrySet().stream().sorted(Comparator.comparing((Map.Entry<EffectKey,Usage> item)->item.getKey().effectId()).thenComparing(item->item.getKey().serviceId()).thenComparing(item->Objects.toString(item.getKey().resourceId(),""))).map(item->Json.obj("effectId",item.getKey().effectId(),"serviceId",item.getKey().serviceId(),"resourceId",item.getKey().resourceId(),"uses",Long.toString(item.getValue().uses()),"bytes",Long.toString(item.getValue().bytes()))).toList();}
    private Map<String,Object> proof(Entry e,Ref ref,long until)throws R8ExecutionGuard.GuardFailure{return Json.object(Json.parse(read(e,ref,until)));}
    private byte[] read(Entry e,Ref ref,long until)throws R8ExecutionGuard.GuardFailure{before(until,e.domain!=null);require(ref.sizeBytes()<=e.maximumProofBytes,"Actual protected native proof exceeds admitted bytes",e.domain!=null);byte[] actual=protectedProofs.readActual(e.peer,ref,e.maximumProofBytes,until);require(actual!=null&&actual.length==ref.sizeBytes()&&Archive.sha256(actual).equals(ref.sha256()),"Actual protected native proof digest differs",e.domain!=null);return actual;}
    private static void identity(Entry e,Map<String,Object> data,String kind,DomainIdentity domain)throws R8ExecutionGuard.GuardFailure{
        Request r=e.request;require(kind.equals(data.get("kind"))&&r.scopeSha256().equals(data.get("scopeSha256"))&&e.peer.controllerId().equals(data.get("controllerId"))&&e.peer.privateChannelIdentity().equals(data.get("privateChannelIdentity"))&&r.runId().equals(data.get("runId"))&&r.operationId().equals(data.get("operationId"))&&r.actionId().equals(data.get("actionId"))&&r.leaseId().equals(data.get("leaseId"))&&r.actorId().equals(data.get("actorId"))&&r.providerId().equals(data.get("providerId"))&&Objects.equals(domain==null?null:domain.guardIdentity(),data.get("guardIdentity")),"Protected actual native effect proof identity differs",domain!=null);}
    private static R8GuardedWriteReceipt receipt(Map<String,Object> r){return new R8GuardedWriteReceipt(text(r.get("runId")),text(r.get("operationId")),text(r.get("actionId")),text(r.get("leaseId")),text(r.get("slotId")),Path.of(text(r.get("path"))),(String)r.get("fileEntryIdentity"),optional(r.get("allocatedBytes")),number(r.get("physicalWriteOperations")),number(r.get("physicalWriteBytes")),number(r.get("cumulativeCreatedEntries")),optional(r.get("finalFileBytes")),(String)r.get("finalFileSha256"),R8GuardedWriteReceipt.State.valueOf(text(r.get("state"))),text(r.get("producerGuardIdentity")),text(r.get("observationId")));}
    private static Map<String,Long> amounts(Object value){Map<String,Long> result=new LinkedHashMap<>();Json.object(value).forEach((key,raw)->result.put(key,number(raw)));return Map.copyOf(result);}
    private static long number(Object value){long n=new java.math.BigDecimal(Objects.requireNonNull(value).toString()).longValueExact();if(n<0)throw new IllegalArgumentException("Negative actual native meter amount");return n;}private static Long optional(Object value){return value==null?null:number(value);}
    private static boolean flag(Map<String,Object> m,String name){Object value=m.get(name);if(!(value instanceof Boolean actual))throw new IllegalArgumentException("Missing actual native meter state");return actual;}
    private static R8Product.Host host(String provider){return switch(provider){case WINDOWS->R8Product.Host.WINDOWS;case LINUX->R8Product.Host.LINUX;case MAC->R8Product.Host.MACOS;default->throw new IllegalArgumentException("Unknown actual host effect provider");};}
    private static String text(Object value){String s=Json.text(value);nonempty(s);return s;}private static void nonempty(String s){if(s==null||s.isBlank())throw new IllegalArgumentException("Missing actual native effect identifier");}private static void digest(String s){if(s==null||!s.matches("[0-9a-f]{64}"))throw new IllegalArgumentException("Invalid actual effect proof digest");}
    private static long deadline(long duration){return System.nanoTime()+duration;}
    private static void before(long until,boolean uncertain)throws R8ExecutionGuard.GuardFailure{require(until-System.nanoTime()>0,"Actual host effect proof deadline exceeded",uncertain);}
    private static void require(boolean condition,String message,boolean uncertain)throws R8ExecutionGuard.GuardFailure{if(!condition)throw unavailable(message,uncertain);}
    private static R8ExecutionGuard.GuardFailure unavailable(String message,boolean uncertain){return new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE",message,uncertain);}
    private static <T>T bounded(Callable<T> call,long timeout,boolean uncertain)throws R8ExecutionGuard.GuardFailure{
        FutureTask<T> future=new FutureTask<>(call);Thread thread=new Thread(future,"aic-protected-os-effect-observation");thread.setDaemon(true);thread.start();
        try{return future.get(timeout,TimeUnit.NANOSECONDS);}catch(InterruptedException interrupted){Thread.currentThread().interrupt();future.cancel(true);throw unavailable("Actual native controller observation interrupted",uncertain);}
        catch(TimeoutException timeoutFailure){future.cancel(true);throw unavailable("Actual native controller observation deadline exceeded",uncertain);}
        catch(ExecutionException failure){Throwable cause=failure.getCause();if(cause instanceof R8ExecutionGuard.GuardFailure guard)throw guard;throw unavailable("Actual protected host effect observation failed",uncertain);}
    }
}
