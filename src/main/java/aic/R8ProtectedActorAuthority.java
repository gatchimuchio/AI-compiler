package aic;

import aic.R8ActorLedger.*;
import aic.R8GuardChannel.Ref;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/** Trusted supervisor-side producer of the run-wide physical actor ledger. */
final class R8ProtectedActorAuthority implements R8ActorLedger.Authority {
    @FunctionalInterface interface ProtectedReader { byte[] read(Ref ref); }
    record BirthObservation(String operationId,Identity identity,Identity physicalParent,boolean beforePayloadResume,Map<String,Object> provider){
        BirthObservation{Objects.requireNonNull(identity);Objects.requireNonNull(physicalParent);provider=immutable(provider);}
    }
    record NoCreationObservation(String operationId,boolean provedNoCreation,Map<String,Object> provider){
        NoCreationObservation{provider=immutable(provider);}
    }
    record TerminalObservation(String operationId,Identity identity,boolean exactExitObserved,Map<String,Object> provider){
        TerminalObservation{Objects.requireNonNull(identity);provider=immutable(provider);}
    }
    /** The protected host observer, not the payload meter, supplies this cumulative census. */
    record NativeHistoryObservation(String operationId,List<Identity> observedBirths,int processes,int children,
                                    boolean complete,boolean quiescent,boolean noUnregisteredActors,Map<String,Object> provider){
        NativeHistoryObservation{observedBirths=List.copyOf(observedBirths);provider=immutable(provider);}
    }
    private record ReservationSource(LaunchIntent intent,Ref source){}
    private record NativeSource(String operation,Identity physicalParent,Charge charge,Ref source){}
    private record ActualBirth(AdmissionKey key,Ref prior,Birth birth){}
    private record ActualNoCreation(AdmissionKey key,Ref prior){}
    private record ActualTerminal(AdmissionKey key,Terminal terminal){}
    private static final class NativeState {
        final NativeAdmission slice;
        final NativeSource source;
        final Map<Long,ChildReservation> children=new LinkedHashMap<>();
        final Map<Identity,ActorRecord> actors=new LinkedHashMap<>();
        final List<Ref> noCreationRefs=new ArrayList<>();
        long next;
        volatile ActorRecord root;
        volatile R8ManagedMeter.RunIdentity meter;
        volatile Ref meterBinding;
        NativeGate gate;Object hostGateAccess;Ref startupPublication,releaseStart,resumeObservation,terminalBoundary,terminalReceiptClosure;
        boolean uncertain,payloadReleaseStarted;
        NativeState(NativeAdmission slice,NativeSource source){this.slice=slice;this.source=source;next=slice.generation();}
    }
    record ChildReservation(AdmissionKey key,Ref prior){}
    record NativeGate(ActorRecord root,String phase,Ref evidence){NativeGate{Objects.requireNonNull(root);Objects.requireNonNull(phase);Objects.requireNonNull(evidence);}}
    record LiveWindowsRoot(ActorRecord root,NativeGate gate,Ref startup,Ref resume){
        LiveWindowsRoot{for(Object actual:List.of(root,gate,startup,resume))Objects.requireNonNull(actual);}
    }

    private final String runId;
    private final R8Product.Host host;
    private final R8HostProviders.Facilities facilities;
    private final R8Policy.Grant grant;
    private final R8GuardEvidence.Retainer retain;
    private final ProtectedReader reader;
    private final R8ActorLedger ledger;
    private final Identity supervisor;
    private final Map<Identity,Instant> liveGenerations=new ConcurrentHashMap<>();
    private final Map<AdmissionKey,Ref> admissions=new ConcurrentHashMap<>();
    private final Map<Ref,LaunchIntent> preflights=new ConcurrentHashMap<>();
    private final Set<Ref> consumedPreflights=ConcurrentHashMap.newKeySet();
    private final Map<Ref,ActualBirth> births=new ConcurrentHashMap<>();
    private final Map<Ref,ActualNoCreation> noCreations=new ConcurrentHashMap<>();
    private final Map<Ref,ActualTerminal> terminals=new ConcurrentHashMap<>();
    private final Map<Ref,History> histories=new ConcurrentHashMap<>();
    private final Set<Ref> reconciledNativeHistories=ConcurrentHashMap.newKeySet();
    private final ThreadLocal<ReservationSource> reservationSource=new ThreadLocal<>();
    private final ThreadLocal<NativeSource> nativeSource=new ThreadLocal<>();
    private volatile NativeState nativeState;
    private Ref priorHistory;

    private R8ProtectedActorAuthority(String runId,R8Policy.Grant grant,Identity supervisor,R8HostProviders.Facilities facilities,
                                      R8GuardEvidence.Retainer retain,ProtectedReader reader){
        this.runId=runId;this.grant=grant;this.host=grant.host();this.supervisor=supervisor;this.facilities=Objects.requireNonNull(facilities);
        this.retain=Objects.requireNonNull(retain);this.reader=Objects.requireNonNull(reader);
        ledger=new R8ActorLedger(runId,Math.toIntExact(grant.profile().cap("process_tree_limit")),Math.toIntExact(grant.profile().cap("child_count")),this);
    }

    /** Bootstrap already belongs to the actual independently authenticated control plane. */
    static R8ProtectedActorAuthority initialize(R8GuardLauncher.VerifiedBootstrap verified,R8Policy.Grant grant,
            Map<String,Object> actualPeer,Ref controlReservation,Ref controlDomain,R8GuardEvidence.Retainer retain,ProtectedReader reader){
        var boot=verified.bootstrap();var actual=verified.child();var admitted=boot.controlAdmission();
        String run=boot.request().runId();require(run.equals(admitted.runId())&&grant.host()==boot.selection().host()
                &&grant.target()==boot.selection().target()&&grant.taskId().equals(boot.request().taskId()),"Actual control-plane admission scope differs");
        require(actual.pid()==ProcessHandle.current().pid()&&boot.parent().pid()!=actual.pid(),"Actual supervisor is not the verified child");
        Instant parentStart=live(boot.parent().pid()).info().startInstant().orElseThrow(()->blocked("Actual bootstrap parent generation unavailable"));
        Instant childStart=live(actual.pid()).info().startInstant().orElseThrow(()->blocked("Actual supervisor generation unavailable"));
        require(parentStart.toString().equals(boot.parent().generation())&&childStart.toString().equals(actual.generation())
                &&physicalParent(actual.pid())==boot.parent().pid(),"Actual supervisor physical parent or generation differs");
        String parentNative,childNative;List<Long> census;
        switch(grant.host()){
            case WINDOWS -> {
                require("WINDOWS_INHERITED_PRIVATE_PIPE_JOB".equals(actualPeer.get("kind"))&&run.equals(actualPeer.get("run_id")),"Actual Windows control-plane proof unavailable");
                Map<String,Object> p=Json.object(actualPeer.get("actual_parent")),c=Json.object(actualPeer.get("actual_supervisor"));
                require(number(p,"pid")==boot.parent().pid()&&number(c,"pid")==actual.pid()&&boot.parent().generation().equals(p.get("generation"))&&actual.generation().equals(c.get("generation")),"Actual Windows protected process identity differs");
                parentNative=Json.text(p.get("creation_100ns_ticks"));childNative=Json.text(c.get("creation_100ns_ticks"));
                census=pids(actualPeer.get("membership_after"));require(census.equals(pids(actualPeer.get("membership_before")))&&number(actualPeer,"physical_associated_count")==census.size(),"Incomplete prior Windows control-plane actor history");
            }
            case LINUX -> {
                require("LINUX_INHERITED_PIPE".equals(actualPeer.get("kind")),"Actual Linux control-plane proof unavailable");
                verifyPeerPair(actualPeer,boot,actual);verifyPeerRefs(actualPeer,admitted);parentNative=linuxIdentity(boot.parent().pid()).generation();childNative=linuxIdentity(actual.pid()).generation();
                census=pids(actualPeer.get("observed_process_ids"));
            }
            case MACOS -> {
                require("DARWIN_INHERITED_PIPE".equals(actualPeer.get("kind")),"Actual Darwin control-plane proof unavailable");
                verifyPeerPair(actualPeer,boot,actual);verifyPeerRefs(actualPeer,admitted);parentNative=String.valueOf(actualPeer.get("parent_native_generation"));childNative=String.valueOf(actualPeer.get("child_native_generation"));
                census=pids(actualPeer.get("observed_process_ids"));
            }
            default -> throw blocked("Actual host actor implementation unavailable");
        }
        // Extra control actors require their own actual earlier admission and birth/retirement transcript.
        require(census.equals(List.of(actual.pid())),"Prior control-plane contains actors without exact protected admission history");
        Identity parent=new Identity(boot.parent().pid(),parentNative),child=new Identity(actual.pid(),childNative);
        R8ProtectedActorAuthority a=new R8ProtectedActorAuthority(run,grant,child,boot.installation().facilities(),retain,reader);
        a.checkLive(parent);a.checkLive(child);
        a.exactImported(controlReservation,admitted.reservation());a.exactImported(controlDomain,admitted.actualDomain());
        Map<String,Object> reservation=a.read(controlReservation),domain=a.read(controlDomain);
        require("AIC.GuardControlPlaneReservation/1".equals(reservation.get("schema"))&&run.equals(reservation.get("run_id"))
                &&number(reservation,"reserved_process_identities")==admitted.reservedProcessIdentities()&&number(reservation,"reserved_child_starts")==admitted.reservedChildStarts(),"Actual prior control-plane reservation differs");
        require("AIC.GuardControlPlaneAdmission/1".equals(domain.get("schema"))&&run.equals(domain.get("run_id"))
                &&number(domain,"parent_pid")==parent.pid()&&number(domain,"child_pid")==child.pid()
                &&boot.parent().generation().equals(domain.get("parent_generation"))&&actual.generation().equals(domain.get("child_generation"))
                &&admitted.reservation().equals(Ref.read(domain.get("reservation_ref"))),"Actual prior supervisor birth differs from protected admission");
        LaunchIntent intent=new LaunchIntent("supervisor-control-plane",Domain.CONTROL,Role.SUPERVISOR,parent,null,Charge.PROCESS_AND_CHILD);
        AdmissionKey key=new AdmissionKey(run,1,intent);
        // This is a readback of the existing reserve-before-start contract, not a new admission.
        Ref prior=a.emit("actor-prior-admission",Json.obj("kind","ACTUAL_PRIOR_CONTROL_ACTOR_ADMISSION","admission",wire(key),"actual_precreation_reservation_ref",controlReservation.wire(),"actual_domain_ref",controlDomain.wire()));
        Ref birthRef=a.emit("actor-prior-birth",Json.obj("kind","ACTUAL_PRIOR_CONTROL_ACTOR_BIRTH","admission_ref",prior.wire(),"physical_identity",wire(child),"actual_physical_parent",wire(parent),"actual_control_domain_ref",controlDomain.wire(),"actual_peer",actualPeer));
        Birth birth=new Birth(child,parent,birthRef);ActorRecord record=new ActorRecord(key,prior,birth,null);
        a.admissions.put(key,prior);a.births.put(birthRef,new ActualBirth(key,prior,birth));
        a.priorHistory=a.emit("actor-prior-history",Json.obj("kind","ACTUAL_PRIOR_ACTOR_HISTORY","run_id",run,"actor",wire(record),"actual_control_plane_census",census.stream().map(String::valueOf).toList(),"complete",true,"quiescent",false));
        a.histories.put(a.priorHistory,new History(List.of(record),1,1,true,false,a.priorHistory));
        a.ledger.importPrior(a.priorHistory);return a;
    }
    R8ActorLedger ledger(){return ledger;}
    Identity supervisor(){return supervisor;}
    void requireLinuxScope(R8ExecutionGuard.Spec spec){
        Snapshot snapshot=ledger.snapshot();require(host==R8Product.Host.LINUX&&runId.equals(spec.runId())&&spec.control().get("grant")==grant
                &&snapshot.runId().equals(runId)&&!snapshot.unresolved()&&!snapshot.knownLimitViolation()&&!snapshot.admissionsClosed()
                &&snapshot.actors().stream().anyMatch(row->row.state()==State.LIVE&&row.actor().admission().intent().role()==Role.SUPERVISOR&&supervisor.equals(row.actor().birth().identity())),"Actual Linux actor authority differs from guard run or unavailable");
        checkLive(supervisor);
    }
    /** The direct cgroup-spawned supervisor need not be a systemd service MainPID.
     * Its independently admitted parent observes its termination and stops both exact scopes. */
    Map<String,Object> linuxIndependentWorkloadStop(Path workload){
        require(host==R8Product.Host.LINUX&&facilities instanceof R8HostProviders.LinuxFacilities linux&&linux.cgroupParent().equals(workload),"Actual independently approved Linux workload scope differs");
        var actual=ledger.snapshot().actors().stream().map(ActorView::actor).filter(a->a.birth().identity().equals(supervisor)&&a.terminal()==null).findFirst().orElseThrow(()->blocked("Actual live supervisor actor unavailable"));
        checkLive(supervisor);checkLive(actual.birth().actualPhysicalParent());
        Map<String,Object> peer=Json.object(read(actual.birth().observation()).get("actual_peer"));
        require("LINUX_INHERITED_PIPE".equals(peer.get("kind"))&&workload.toString().equals(peer.get("workload_path"))&&R8FileIdentity.identity(workload).equals(peer.get("workload_identity"))&&workload.resolve("cgroup.kill").toString().equals(peer.get("workload_stop_path"))&&Long.toString(actual.birth().actualPhysicalParent().pid()).equals(peer.get("actual_independent_workload_stop_owner")),"Actual independent workload stop authority differs");
        require(live(actual.birth().actualPhysicalParent().pid()).info().startInstant().orElseThrow(()->blocked("Actual independent observer generation unavailable")).toString().equals(peer.get("actual_independent_workload_stop_generation")),"Actual independent workload stop owner incarnation differs");
        return Json.obj("kind","ACTUAL_DIRECT_LINUX_SUPERVISOR_WORKLOAD_STOP_SCOPE","actual_supervisor_birth_ref",actual.birth().observation().wire(),"actual_stop_ref",peer.get("stop_ref"),"workload_path",workload.toString(),"workload_identity",peer.get("workload_identity"),"actual_independent_observer_pid",peer.get("actual_independent_workload_stop_owner"),"actual_independent_observer_generation",peer.get("actual_independent_workload_stop_generation"));
    }

    /** Capture the expected physical parent from the real host before dispatch. */
    Identity liveIdentity(long pid,String observedNativeGeneration){
        Identity identity=new Identity(pid,observedNativeGeneration);checkLive(identity);return identity;
    }
    Identity observedPhysicalParent(long childPid){
        long parent=physicalParent(childPid);
        for(Identity known:liveGenerations.keySet())if(known.pid()==parent){try{checkLive(known);return known;}catch(AicException changed){/* another incarnation is not the parent */}}
        if(host==R8Product.Host.LINUX)return liveIdentity(parent,linuxIdentity(parent).generation());
        if(host==R8Product.Host.MACOS)return liveIdentity(parent,darwinGeneration(parent));
        return liveIdentity(parent,windowsGeneration(parent));
    }

    /** Preflight and intent are obtained from the installed guard, before any process creation. */
    Ref preAdmission(R8ExecutionGuard.Spec spec,LaunchIntent intent,R8ExecutionGuard.Preflight actual){
        require(spec.runId().equals(runId)&&spec.operationId().equals(intent.operationId())&&actual.ready()&&!actual.evidence().isEmpty(),"Actual guard actor preflight unavailable or mismatched");
        require((spec.domain()==R8ExecutionGuard.Domain.COMPILER&&intent.domain()==Domain.COMPILER)||(spec.domain()==R8ExecutionGuard.Domain.NATIVE&&intent.domain()==Domain.NATIVE),"Actual host guard actor domain differs");
        validateIntent(intent);checkLive(intent.physicalParent());
        Ref ref=emit("actor-host-preflight",Json.obj("kind","ACTUAL_PROTECTED_ACTOR_PREFLIGHT","run_id",runId,"host",host.id,"authorization_sha256",grant.authorizationDigest(),"intent",wire(intent),"actual_provider_preflight",actual.evidence(),"actual_argv",spec.argv(),"approved_root",spec.approvedRoot().toString(),"before_creation",true));
        require(preflights.putIfAbsent(ref,intent)==null,"Duplicate actual actor preflight occurrence");return ref;
    }
    synchronized Reservation reserve(LaunchIntent intent,Ref actualPreflight){
        verifyPreflight(intent,actualPreflight);require(reservationSource.get()==null,"Nested actor reservation");
        reservationSource.set(new ReservationSource(intent,actualPreflight));try{return ledger.reserve(intent);}finally{reservationSource.remove();}
    }
    synchronized Identity birth(Reservation reservation,BirthObservation observation){
        AdmissionKey key=reservation.key();Birth actual=publishBirth(key,reservation.priorAdmission(),observation);
        return ledger.born(reservation,actual.observation());
    }
    synchronized void notStarted(Reservation reservation,NoCreationObservation actual){
        Ref ref=publishUnstarted(reservation.key(),reservation.priorAdmission(),actual);ledger.unstarted(reservation,ref);
    }
    synchronized void unknown(Reservation reservation,Ref actual){ledger.unknown(reservation,actual);}
    synchronized void retire(Identity identity,TerminalObservation actual){
        ActorRecord actor=ledger.snapshot().actors().stream().map(ActorView::actor).filter(a->a.birth().identity().equals(identity)&&a.terminal()==null).findFirst().orElseThrow(()->blocked("Exact live protected actor not found"));
        Ref ref=publishTerminal(actor,actual).observation();ledger.retire(identity,ref);
    }
    synchronized void terminationUnknown(Identity identity){ledger.terminationUnknown(identity);}

    synchronized NativeAdmission delegateNative(String operationId,Identity physicalParent,Charge charge,Ref preflight){
        LaunchIntent intent=new LaunchIntent(operationId,Domain.NATIVE,Role.NATIVE_ROOT,physicalParent,null,charge);
        verifyPreflight(intent,preflight);require(nativeState==null,"Another native actor slice remains outstanding");
        NativeSource source=new NativeSource(operationId,physicalParent,charge,preflight);nativeSource.set(source);
        try{NativeAdmission slice=ledger.delegateNative(operationId);nativeState=new NativeState(slice,source);return slice;}finally{nativeSource.remove();}
    }
    synchronized Identity nativeRoot(NativeAdmission slice,BirthObservation actual){
        NativeState n=nativeState(slice);require(n.root==null,"Actual native root already observed");
        AdmissionKey key=rootKey(slice,n.source);Birth birth=publishBirth(key,slice.priorAdmission(),actual);
        slice.observeNativeRoot(actual.identity(),birth.observation());n.root=new ActorRecord(key,slice.priorAdmission(),birth,null);n.actors.put(birth.identity(),n.root);return birth.identity();
    }
    synchronized NativeAdmission activeNativeAdmission(String operation){NativeState n=nativeState;require(n!=null&&n.source.operation().equals(operation)&&!n.uncertain,"Exact active native actor delegation unavailable");return n.slice;}
    synchronized ActorRecord actualNativeRoot(NativeAdmission slice){NativeState n=nativeState(slice);require(!n.uncertain&&n.root!=null,"Actual native root birth unavailable");ActorRecord root=n.actors.get(n.root.birth().identity());require(root!=null&&root.terminal()==null,"Actual native root is no longer live");checkLive(root.birth().identity());return root;}
    synchronized void verifyInitialNativeRoot(String operation,ActorRecord actual){NativeAdmission slice=activeNativeAdmission(operation);NativeState n=nativeState(slice);Snapshot snapshot=ledger.snapshot();require(!snapshot.knownLimitViolation()&&!snapshot.admissionsClosed()&&n.children.isEmpty()&&n.actors.size()==1&&actualNativeRoot(slice).equals(actual),"Actual initial native root identity or startup actor scope differs");}
    synchronized NativeGate recordNativeGate(NativeAdmission slice,String phase,Map<String,Object> actualGuard){NativeState n=nativeState(slice);ActorRecord root=actualNativeRoot(slice);verifyInitialNativeRoot(slice.operationId(),root);require(n.gate==null&&!n.payloadReleaseStarted&&!actualGuard.isEmpty()&&((host==R8Product.Host.WINDOWS&&phase.equals("SUSPENDED_NATIVE_IMAGE"))||(host==R8Product.Host.MACOS&&phase.equals("SUSPENDED_DARWIN_IMAGE")
                &&Boolean.TRUE.equals(actualGuard.get("actual_exec_event"))&&Boolean.TRUE.equals(actualGuard.get("actual_kernel_stopped"))&&Boolean.TRUE.equals(actualGuard.get("actual_task_port_verified"))&&Boolean.TRUE.equals(actualGuard.get("native_payload_image_observed"))&&Boolean.FALSE.equals(actualGuard.get("payload_released"))&&"1".equals(actualGuard.get("actual_primary_thread_count"))
                &&Long.toString(root.birth().identity().pid()).equals(actualGuard.get("pid"))&&root.birth().identity().generation().equals(actualGuard.get("generation")))||(host==R8Product.Host.LINUX&&phase.equals("SUSPENDED_LINUX_IMAGE")&&Boolean.TRUE.equals(actualGuard.get("actual_exec_event"))&&Boolean.TRUE.equals(actualGuard.get("one_actual_thread"))&&Boolean.FALSE.equals(actualGuard.get("payload_released"))&&Long.toString(root.birth().identity().pid()).equals(actualGuard.get("actual_pid"))&&root.birth().identity().generation().equals(actualGuard.get("generation"))&&actualGuard.get("actual_exec_stop_registers") instanceof Map<?,?>)),"Actual native root gate phase unavailable");
        Ref proof=emit("actor-native-root-gate",Json.obj("kind","ACTUAL_NATIVE_ROOT_PRE_PAYLOAD_GATE","run_id",runId,"operation_id",slice.operationId(),"native_admission_ref",slice.priorAdmission().wire(),"actual_root_birth_ref",root.birth().observation().wire(),"host",host.id,"phase",phase,"actual_guard_observation",actualGuard,"payload_release_started",false));n.gate=new NativeGate(root,phase,proof);return n.gate;}
    synchronized NativeGate currentNativeGate(String operation){NativeAdmission slice=activeNativeAdmission(operation);NativeState n=nativeState(slice);require(n.gate!=null&&!n.payloadReleaseStarted,"Actual native root pre-payload gate unavailable");verifyInitialNativeRoot(operation,n.gate.root());read(n.gate.evidence());return n.gate;}
    synchronized void verifyNativeGate(String operation,NativeGate gate){require(currentNativeGate(operation).equals(gate),"Actual native root gate occurrence differs");}
    synchronized void attachNativeGateAccess(NativeGate gate,Object actualHostAccess){String operation=gate.root().admission().intent().operationId();verifyNativeGate(operation,gate);NativeState n=nativeState(activeNativeAdmission(operation));require(n.hostGateAccess==null&&actualHostAccess!=null,"Actual native gate access already attached or unavailable");n.hostGateAccess=actualHostAccess;}
    synchronized Object nativeGateAccess(String operation){currentNativeGate(operation);NativeState n=nativeState(activeNativeAdmission(operation));require(n.hostGateAccess!=null,"Actual host-owned native gate access unavailable");return n.hostGateAccess;}
    synchronized void registerWindowsStartup(NativeGate gate,Ref actualStartup){
        String operation=gate.root().admission().intent().operationId();
        verifyNativeGate(operation,gate);
        NativeState n=nativeState(activeNativeAdmission(operation));
        require(host==R8Product.Host.WINDOWS&&n.meterBinding!=null&&n.startupPublication==null&&n.meter!=null&&n.slice.meterClaimed(n.meter),"Actual Windows startup admission or meter claim unavailable");
        Map<String,Object> proof=read(actualStartup);
        require("ACTUAL_NATIVE_WINDOWS_STARTUP_ENDPOINT".equals(proof.get("kind"))&&gate.evidence().wire().equals(proof.get("actual_root_gate_ref"))&&gate.root().birth().observation().wire().equals(proof.get("actual_root_birth_ref"))&&n.meterBinding.wire().equals(proof.get("actual_actor_meter_binding_ref"))&&Boolean.TRUE.equals(proof.get("actual_native_payload_unstarted")),"Actual native startup endpoint does not bind the same guarded root and meter");
        read(Ref.read(proof.get("actual_endpoint_observation_ref")));
        Map<String,Object> meter=read(n.meterBinding);
        require(Objects.equals(meter.get("actual_root_accounting_completion_ref"),proof.get("actual_root_accounting_completion_ref")),"Actual startup endpoint omitted the accounted native root");
        Map<String,Object> managed=read(Ref.read(proof.get("actual_root_managed_accounting_ref")));
        require("ACTUAL_NATIVE_WINDOWS_ROOT_MANAGED_ACCOUNTING_ADMISSION".equals(managed.get("kind"))&&Objects.equals(proof.get("actual_root_accounting_completion_ref"),managed.get("actual_root_accounting_completion_ref")),"Actual startup endpoint lacks its managed root accounting lineage");
        n.startupPublication=actualStartup;
    }
    synchronized void registerDarwinStartup(NativeGate gate,Ref actualStartup){
        String operation=gate.root().admission().intent().operationId();verifyNativeGate(operation,gate);
        NativeState n=nativeState(activeNativeAdmission(operation));
        require(host==R8Product.Host.MACOS&&"SUSPENDED_DARWIN_IMAGE".equals(gate.phase())&&n.hostGateAccess instanceof R8MacGuard.NativeRootGate&&n.meterBinding!=null&&n.startupPublication==null&&n.meter!=null&&n.slice.meterClaimed(n.meter),"Actual Darwin startup admission or meter claim unavailable");
        Map<String,Object> published=read(actualStartup),meter=read(n.meterBinding);
        require("ACTUAL_NATIVE_DARWIN_STARTUP_ENDPOINT".equals(published.get("kind"))&&gate.evidence().wire().equals(published.get("actual_root_gate_ref"))&&gate.root().birth().observation().wire().equals(published.get("actual_root_birth_ref"))&&n.meterBinding.wire().equals(published.get("actual_actor_meter_binding_ref"))&&Boolean.TRUE.equals(published.get("actual_native_payload_unstarted"))
                &&meter.get("actual_root_accounting_completion_ref")!=null&&Objects.equals(meter.get("actual_root_accounting_completion_ref"),published.get("actual_root_accounting_completion_ref")),"Actual Darwin startup endpoint, root accounting or actor meter differs");
        Map<String,Object> endpoint=read(Ref.read(published.get("actual_endpoint_observation_ref")));
        require(gate.evidence().wire().equals(endpoint.get("actual_root_gate_ref"))&&Boolean.TRUE.equals(endpoint.get("actual_complete_target_byte_readback")),"Actual Darwin startup endpoint observation unavailable");
        n.startupPublication=actualStartup;
    }
    synchronized void beginNativePayloadRelease(NativeAdmission slice){
        NativeState n=nativeState(slice);NativeGate gate=currentNativeGate(slice.operationId());
        require(n.meter!=null&&n.meterBinding!=null&&slice.meterClaimed(n.meter),"Actual native root ledger and actor meter claim unavailable before payload release");
        if(host==R8Product.Host.WINDOWS||host==R8Product.Host.MACOS||host==R8Product.Host.LINUX){require(n.startupPublication!=null,"Actual verified native startup endpoint unavailable before payload release");read(n.startupPublication);}
        n.payloadReleaseStarted=true;
        n.releaseStart=emit("actor-native-root-release-start",Json.obj("kind","ACTUAL_NATIVE_ROOT_PAYLOAD_RELEASE_START","run_id",runId,"operation_id",slice.operationId(),"actual_gate_ref",gate.evidence().wire(),"actual_meter_binding_ref",n.meterBinding.wire(),"actual_root_birth_ref",gate.root().birth().observation().wire(),"actual_startup_publication_ref",n.startupPublication==null?null:n.startupPublication.wire()));
    }
    synchronized void registerLinuxStartup(NativeGate gate,Ref actualStartup){
        String operation=gate.root().admission().intent().operationId();verifyNativeGate(operation,gate);NativeState n=nativeState(activeNativeAdmission(operation));
        require(host==R8Product.Host.LINUX&&"SUSPENDED_LINUX_IMAGE".equals(gate.phase())&&n.hostGateAccess instanceof R8LinuxGuard.NativeRootGate&&n.meterBinding!=null&&n.startupPublication==null&&n.meter!=null&&n.slice.meterClaimed(n.meter),"Actual Linux startup admission or meter claim unavailable");
        Map<String,Object> proof=read(actualStartup),meter=read(n.meterBinding);require("ACTUAL_NATIVE_LINUX_STARTUP_ENDPOINT".equals(proof.get("kind"))&&gate.evidence().wire().equals(proof.get("actual_root_gate_ref"))&&gate.root().birth().observation().wire().equals(proof.get("actual_root_birth_ref"))&&n.meterBinding.wire().equals(proof.get("actual_actor_meter_binding_ref"))&&Boolean.TRUE.equals(proof.get("actual_native_payload_unstarted"))&&meter.get("actual_root_accounting_completion_ref")!=null&&Objects.equals(meter.get("actual_root_accounting_completion_ref"),proof.get("actual_root_accounting_completion_ref")),"Actual Linux startup endpoint, root accounting or actor meter differs");
        Map<String,Object> endpoint=read(Ref.read(proof.get("actual_endpoint_observation_ref")));require(gate.evidence().wire().equals(endpoint.get("actual_root_gate_ref"))&&Boolean.TRUE.equals(endpoint.get("actual_complete_target_byte_readback")),"Actual Linux startup endpoint observation unavailable");n.startupPublication=actualStartup;
    }
    synchronized void observeLinuxNativeResume(NativeAdmission slice,NativeGate gate,long pid){NativeState n=nativeState(slice);require(host==R8Product.Host.LINUX&&n.payloadReleaseStarted&&n.releaseStart!=null&&n.startupPublication!=null&&n.resumeObservation==null&&gate.equals(n.gate)&&n.root.equals(gate.root())&&gate.root().birth().identity().pid()==pid&&n.hostGateAccess instanceof R8LinuxGuard.NativeRootGate,"Actual Linux ptrace release occurrence differs");n.resumeObservation=emit("actor-linux-native-root-resume",Json.obj("kind","ACTUAL_NATIVE_LINUX_ROOT_PTRACE_RESUME","run_id",runId,"operation_id",slice.operationId(),"actual_gate_ref",gate.evidence().wire(),"actual_root_birth_ref",gate.root().birth().observation().wire(),"actual_startup_ref",n.startupPublication.wire(),"actual_release_start_ref",n.releaseStart.wire(),"actual_process_id",Long.toString(pid),"actual_ptrace_syscall_accepted",true));}
    synchronized void observeWindowsNativeResume(NativeAdmission slice,NativeGate gate,long pid,long tid,int observedPreviousSuspendCount){
        NativeState n=nativeState(slice);
        require(host==R8Product.Host.WINDOWS&&n.payloadReleaseStarted&&n.releaseStart!=null&&n.startupPublication!=null&&n.resumeObservation==null
                &&gate.equals(n.gate)&&n.root.equals(gate.root())&&pid==gate.root().birth().identity().pid()&&observedPreviousSuspendCount==1,"Actual Windows suspended native root release occurrence differs");
        Map<String,Object> guard=Json.object(read(gate.evidence()).get("actual_guard_observation"));
        require(Long.toUnsignedString(tid).equals(guard.get("actual_primary_thread_id")),"Actual resumed Windows thread differs from the observed primary thread");
        n.resumeObservation=emit("actor-windows-native-root-resume",Json.obj("kind","ACTUAL_NATIVE_WINDOWS_ROOT_RESUME","run_id",runId,"operation_id",slice.operationId(),
                "actual_gate_ref",gate.evidence().wire(),"actual_root_birth_ref",gate.root().birth().observation().wire(),
                "actual_startup_ref",n.startupPublication.wire(),"actual_release_start_ref",n.releaseStart.wire(),
                "actual_process_id",Long.toUnsignedString(pid),"actual_primary_thread_id",Long.toUnsignedString(tid),
                "actual_previous_suspend_count",Integer.toString(observedPreviousSuspendCount),"actual_resume_observed",true));
    }
    synchronized void observeDarwinNativeResume(String operation,NativeGate gate,long pid){
        NativeState n=nativeState(activeNativeAdmission(operation));
        require(host==R8Product.Host.MACOS&&n.payloadReleaseStarted&&n.releaseStart!=null&&n.startupPublication!=null&&n.resumeObservation==null&&gate.equals(n.gate)&&n.root.equals(gate.root())&&gate.root().birth().identity().pid()==pid&&n.hostGateAccess instanceof R8MacGuard.NativeRootGate,"Actual Darwin SIGCONT release occurrence differs");
        n.resumeObservation=emit("actor-darwin-native-root-resume",Json.obj("kind","ACTUAL_NATIVE_DARWIN_ROOT_SIGCONT_RESULT","run_id",runId,"operation_id",operation,"actual_gate_ref",gate.evidence().wire(),"actual_root_birth_ref",gate.root().birth().observation().wire(),"actual_startup_ref",n.startupPublication.wire(),"actual_release_start_ref",n.releaseStart.wire(),"actual_process_id",Long.toString(pid),"actual_sigcont_accepted",true));
    }
    synchronized LiveWindowsRoot liveWindowsRoot(String operation){
        NativeAdmission slice=activeNativeAdmission(operation);NativeState n=nativeState(slice);
        require(host==R8Product.Host.WINDOWS&&n.payloadReleaseStarted&&n.gate!=null&&n.startupPublication!=null&&n.resumeObservation!=null,"Actual Windows native root resume observation unavailable");
        ActorRecord root=actualNativeRoot(slice);
        Map<String,Object> resume=read(n.resumeObservation);
        require("ACTUAL_NATIVE_WINDOWS_ROOT_RESUME".equals(resume.get("kind"))&&root.birth().observation().wire().equals(resume.get("actual_root_birth_ref"))&&n.gate.evidence().wire().equals(resume.get("actual_gate_ref"))&&Boolean.TRUE.equals(resume.get("actual_resume_observed")),"Actual resumed Windows root proof differs");
        return new LiveWindowsRoot(root,n.gate,n.startupPublication,n.resumeObservation);
    }
    synchronized void verifyLiveWindowsRoot(String operation,LiveWindowsRoot root){
        require(liveWindowsRoot(operation).equals(root),"Actual live Windows root occurrence differs");
    }
    synchronized R8WindowsGuard.NativeRootGate liveWindowsGate(String operation,LiveWindowsRoot root){
        verifyLiveWindowsRoot(operation,root);NativeState n=nativeState(activeNativeAdmission(operation));
        require(n.hostGateAccess instanceof R8WindowsGuard.NativeRootGate,"Actual live Windows guard handle custody unavailable");
        return (R8WindowsGuard.NativeRootGate)n.hostGateAccess;
    }
    /** Trusted host provider must reserve each actual native child before creation. */
    synchronized ChildReservation nativeChildReserve(NativeAdmission slice,LaunchIntent intent,Ref preflight){
        NativeState n=nativeState(slice);verifyPreflight(intent,preflight);
        require(intent.domain()==Domain.NATIVE&&intent.role()!=Role.NATIVE_ROOT&&intent.logicalParent()!=null&&intent.childStart()&&n.root!=null,"Native child differs from exclusive delegation");
        ActorRecord parent=n.actors.get(intent.logicalParent());require(parent!=null&&parent.terminal()==null,"Actual native child logical parent not live");
        int used=n.actors.size()+n.children.size(),childUsed=(int)n.actors.values().stream().filter(a->a.admission().intent().childStart()).count()+n.children.size();
        if(used>=slice.processCapacity()||childUsed>=slice.childCapacity())throw new AicException("E_LIMIT","Native child pre-admission exceeds delegated actor capacity");
        AdmissionKey key=new AdmissionKey(runId,Math.incrementExact(n.next),intent);n.next=key.reservationId();
        Ref prior=retainAdmission(key,preflight);ChildReservation child=new ChildReservation(key,prior);n.children.put(key.reservationId(),child);return child;
    }
    synchronized Identity nativeChildBirth(NativeAdmission slice,ChildReservation child,BirthObservation actual){
        NativeState n=nativeState(slice);require(n.children.get(child.key().reservationId())==child,"Foreign or settled native child reservation");
        Birth born=publishBirth(child.key(),child.prior(),actual);require(!n.actors.containsKey(born.identity()),"Duplicate native physical identity");
        n.children.remove(child.key().reservationId());n.actors.put(born.identity(),new ActorRecord(child.key(),child.prior(),born,null));return born.identity();
    }
    synchronized void nativeChildNotStarted(NativeAdmission slice,ChildReservation child,NoCreationObservation actual){
        NativeState n=nativeState(slice);require(n.children.get(child.key().reservationId())==child,"Foreign or settled native child reservation");
        n.noCreationRefs.add(publishUnstarted(child.key(),child.prior(),actual));n.children.remove(child.key().reservationId());
    }
    synchronized void nativeRetire(NativeAdmission slice,Identity identity,TerminalObservation actual){
        NativeState n=nativeState(slice);ActorRecord actor=n.actors.get(identity);require(actor!=null&&actor.terminal()==null,"Exact live native actor unavailable");
        Terminal terminal=publishTerminal(actor,actual);n.actors.put(identity,new ActorRecord(actor.admission(),actor.priorAdmission(),actor.birth(),terminal));
    }
    /** The native Linux trace and manager independently prove the exact retired root before shared backing reads. */
    synchronized Ref linuxTerminalBoundary(String operation,ActorRecord initialRoot,Ref trace){
        NativeState n=nativeState(activeNativeAdmission(operation));require(host==R8Product.Host.LINUX&&n.root.equals(initialRoot)&&n.payloadReleaseStarted&&n.resumeObservation!=null&&n.startupPublication!=null&&n.children.isEmpty()&&n.actors.size()==1,"Actual completed Linux actor scope unavailable");
        ActorRecord retired=n.actors.get(initialRoot.birth().identity());require(retired!=null&&retired.terminal()!=null&&retired.birth().equals(initialRoot.birth()),"Actual Linux native retirement unavailable");
        Map<String,Object> observed=read(trace),exit=read(retired.terminal().observation()),provider=Json.object(exit.get("actual_exact_exit_observation"));
        require("ACTUAL_LINUX_NATIVE_TERMINAL_TRACE".equals(observed.get("kind"))&&runId.equals(observed.get("run_id"))&&operation.equals(observed.get("operation_id"))
                &&Long.toString(retired.birth().identity().pid()).equals(observed.get("actual_root_pid"))&&retired.birth().identity().generation().equals(observed.get("actual_root_generation"))
                &&Boolean.TRUE.equals(observed.get("actual_cgroup_quiescent"))&&Boolean.TRUE.equals(observed.get("actual_single_root_trace_complete"))&&Boolean.TRUE.equals(observed.get("actual_no_unregistered_actor_birth"))
                &&"ACTUAL_LINUX_NATIVE_ROOT_RETIREMENT".equals(provider.get("kind"))&&Boolean.TRUE.equals(provider.get("actual_cgroup_quiescent"))&&Objects.equals(provider.get("kernel_exit"),observed.get("actual_kernel_exit")),"Actual Linux ptrace and OS root retirement proof differ");
        return emit("actor-linux-native-terminal-boundary",Json.obj("kind","ACTUAL_LINUX_NATIVE_TERMINAL_BOUNDARY","run_id",runId,"operation_id",operation,"lease_id",observed.get("lease_id"),
                "actual_root_birth_ref",initialRoot.birth().observation().wire(),"actual_root_gate_ref",n.gate.evidence().wire(),"actual_startup_ref",n.startupPublication.wire(),
                "actual_resume_ref",n.resumeObservation.wire(),"actual_root_retirement_ref",retired.terminal().observation().wire(),"actual_trace_terminal_ref",trace.wire(),"actual_all_target_actors_retired",true));
    }
    /** Bind the retained Darwin wait4 backing capture to the exact actor retirement.
     * The capture is only raw terminal evidence. It does not assert that private
     * receipts were closed or that the managed ledger was settled. */
    synchronized Ref darwinTerminalBoundary(String operation,ActorRecord initialRoot,Ref capture){
        NativeState n=nativeState(activeNativeAdmission(operation));
        require(host==R8Product.Host.MACOS&&n.root.equals(initialRoot)&&n.payloadReleaseStarted&&n.resumeObservation!=null
                &&n.startupPublication!=null&&n.children.isEmpty()&&!n.actors.isEmpty()&&n.terminalBoundary==null
                &&n.actors.values().stream().allMatch(actor->actor.terminal()!=null)
                &&n.hostGateAccess instanceof R8MacGuard.NativeRootGate,
                "Actual completed Darwin actor tree is not fully retired");
        ActorRecord retired=n.actors.get(initialRoot.birth().identity());
        require(retired!=null&&retired.terminal()!=null&&retired.birth().equals(initialRoot.birth()),
                "Actual Darwin root retirement unavailable");
        Map<String,Object> observed=read(capture),exit=read(retired.terminal().observation()),provider=Json.object(exit.get("actual_exact_exit_observation"));
        require("ACTUAL_DARWIN_NATIVE_TERMINAL_BACKING_CAPTURE".equals(observed.get("kind"))&&runId.equals(observed.get("run_id"))
                &&operation.equals(observed.get("operation_id"))&&retired.birth().observation().wire().equals(observed.get("actual_root_birth_ref"))
                &&n.gate.evidence().wire().equals(observed.get("actual_root_gate_ref"))&&Boolean.TRUE.equals(observed.get("physical_root_reaped"))
                &&provider.get("waitStatus") instanceof Number&&provider.get("waitUserNs") instanceof Number&&provider.get("waitSystemNs") instanceof Number
                &&Integer.toUnsignedString(((Number)provider.get("waitStatus")).intValue()).equals(observed.get("actual_wait4_status"))
                &&Long.toString(((Number)provider.get("waitUserNs")).longValue()).equals(observed.get("actual_wait4_user_ns"))
                &&Long.toString(((Number)provider.get("waitSystemNs")).longValue()).equals(observed.get("actual_wait4_system_ns"))
                &&Boolean.FALSE.equals(observed.get("actual_terminal_receipts_verified"))
                &&Boolean.FALSE.equals(observed.get("actual_managed_settlement_verified")),
                "Actual Darwin wait4 capture and exact retired-root observation differ");
        List<Map<String,Object>> directStops=Json.array(observed.get("actual_child_stop_refs")).stream().map(Json::object).toList();
        Set<String> directIdentities=directStops.stream().map(row->Json.text(row.get("pid"))+"/"+Json.text(row.get("generation"))).collect(java.util.stream.Collectors.toSet());
        Set<String> childActors=n.actors.values().stream().filter(actor->actor.admission().intent().childStart())
                .map(actor->Long.toString(actor.birth().identity().pid())+"/"+actor.birth().identity().generation()).collect(java.util.stream.Collectors.toSet());
        Map<String,Object> providerChildren=Json.object(provider.get("childStops"));
        require(Boolean.TRUE.equals(observed.get("actual_direct_children_quiescent"))
                &&R8Budget.unsigned(observed.get("actual_direct_child_count"))==directStops.size()
                &&directIdentities.size()==directStops.size()&&childActors.containsAll(directIdentities)
                &&providerChildren.size()==directStops.size()
                &&directStops.stream().allMatch(row->providerChildren.containsValue(row.get("actual_stop_evidence"))),
                "Actual Darwin wait4 capture lacks its exact direct-child stop population");
        Map<String,Object> resume=read(n.resumeObservation);
        require("ACTUAL_NATIVE_DARWIN_ROOT_SIGCONT_RESULT".equals(resume.get("kind"))&&n.gate.evidence().wire().equals(resume.get("actual_gate_ref"))
                &&initialRoot.birth().observation().wire().equals(resume.get("actual_root_birth_ref"))&&Boolean.TRUE.equals(resume.get("actual_sigcont_accepted")),
                "Actual Darwin payload release and terminal capture are not from the same gated root");
        List<Map<String,Object>> actorRetirements=n.actors.values().stream().map(actor->Json.obj(
                "actor_identity",wire(actor.birth().identity()),"actual_birth_ref",actor.birth().observation().wire(),
                "actual_retirement_ref",actor.terminal().observation().wire(),
                "child_start",actor.admission().intent().childStart())).toList();
        int childCount=Math.toIntExact(n.actors.values().stream().filter(actor->actor.admission().intent().childStart()).count());
        Ref boundary=emit("actor-darwin-native-terminal-boundary",Json.obj("kind","ACTUAL_DARWIN_NATIVE_TERMINAL_BOUNDARY","run_id",runId,
                "operation_id",operation,"lease_id",observed.get("lease_id"),"actual_root_birth_ref",initialRoot.birth().observation().wire(),
                "actual_root_gate_ref",n.gate.evidence().wire(),"actual_startup_ref",n.startupPublication.wire(),"actual_resume_ref",n.resumeObservation.wire(),
                "actual_root_retirement_ref",retired.terminal().observation().wire(),"actual_wait4_backing_capture_ref",capture.wire(),
                "actual_actor_retirements",actorRetirements,"actual_process_count",Integer.toString(n.actors.size()),
                "actual_child_count",Integer.toString(childCount),"actual_all_target_actors_retired",true,
                "actual_receipts_closed",false,"actual_managed_settlement_verified",false));
        n.terminalBoundary=boundary;return boundary;
    }
    /** Add durable private-receipt closure to the raw Darwin wait4 boundary without
     * rewriting that earlier observation or asserting managed-ledger settlement. */
    synchronized Ref reconcileDarwinPrivateReceipts(String operation,ActorRecord initialRoot,Ref boundary,Ref actualClosure){
        NativeState n=nativeState(activeNativeAdmission(operation));
        require(host==R8Product.Host.MACOS&&n.root.equals(initialRoot)&&n.terminalBoundary!=null&&n.terminalBoundary.equals(boundary)
                &&n.terminalReceiptClosure==null&&n.children.isEmpty()&&!n.actors.isEmpty()&&n.actors.values().stream().allMatch(actor->actor.terminal()!=null),
                "Actual Darwin terminal receipt reconciliation scope differs");
        Map<String,Object> terminal=read(boundary);require("ACTUAL_DARWIN_NATIVE_TERMINAL_BOUNDARY".equals(terminal.get("kind"))&&runId.equals(terminal.get("run_id"))
                &&operation.equals(terminal.get("operation_id"))&&initialRoot.birth().observation().wire().equals(terminal.get("actual_root_birth_ref"))
                &&Boolean.TRUE.equals(terminal.get("actual_all_target_actors_retired"))&&Boolean.FALSE.equals(terminal.get("actual_receipts_closed")),
                "Actual Darwin raw terminal boundary differs");
        Ref capture=Ref.read(terminal.get("actual_wait4_backing_capture_ref"));Map<String,Object> retained=read(capture),closure=read(actualClosure);
        require("ACTUAL_DARWIN_NATIVE_TERMINAL_BACKING_CAPTURE".equals(retained.get("kind"))&&operation.equals(retained.get("operation_id"))
                &&initialRoot.birth().observation().wire().equals(retained.get("actual_root_birth_ref"))&&capture.wire().equals(terminal.get("actual_wait4_backing_capture_ref"))
                &&"ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_CLOSURE".equals(closure.get("kind"))&&Objects.equals(retained.get("identity"),closure.get("identity"))
                &&terminal.get("lease_id").equals(closure.get("lease_id"))&&boundary.wire().equals(closure.get("actual_terminal_boundary_ref"))
                &&capture.wire().equals(closure.get("actual_terminal_backing_capture_ref"))&&Boolean.TRUE.equals(closure.get("all_native_receipts_known_and_retained"))
                &&Boolean.TRUE.equals(closure.get("native_receipt_admissions_closed"))&&Boolean.TRUE.equals(closure.get("actual_receipts_closed")),
                "Actual Darwin terminal receipt closure is not tied to the retired root and captured backing");
        Ref reconciled=emit("actor-darwin-private-receipt-terminal",Json.obj("kind","ACTUAL_DARWIN_NATIVE_PRIVATE_RECEIPT_TERMINAL","run_id",runId,"operation_id",operation,
                "lease_id",terminal.get("lease_id"),"actual_root_birth_ref",initialRoot.birth().observation().wire(),"actual_root_gate_ref",terminal.get("actual_root_gate_ref"),
                "actual_native_terminal_boundary_ref",boundary.wire(),"actual_wait4_backing_capture_ref",capture.wire(),"actual_private_receipt_closure_ref",actualClosure.wire(),
                "actual_all_target_actors_retired",true,"actual_receipts_closed",true,"all_native_receipts_known_and_retained",true,
                "native_receipt_admissions_closed",true,"actual_managed_settlement_verified",false));
        n.terminalReceiptClosure=reconciled;return reconciled;
    }
    synchronized Ref reconcileLinuxTerminal(String operation,ActorRecord initialRoot,Ref boundary,long meterProcesses,long meterChildren){
        NativeState n=nativeState(activeNativeAdmission(operation));Map<String,Object> proof=read(boundary);
        require("ACTUAL_LINUX_NATIVE_TERMINAL_BOUNDARY".equals(proof.get("kind"))&&runId.equals(proof.get("run_id"))&&operation.equals(proof.get("operation_id"))&&n.root.equals(initialRoot)&&initialRoot.birth().observation().wire().equals(proof.get("actual_root_birth_ref"))&&Boolean.TRUE.equals(proof.get("actual_all_target_actors_retired")),"Actual reconciled Linux terminal scope differs");
        ActorRecord retired=n.actors.get(initialRoot.birth().identity());require(n.children.isEmpty()&&n.actors.size()==1&&retired!=null&&retired.terminal()!=null&&retired.terminal().observation().wire().equals(proof.get("actual_root_retirement_ref")),"Actual terminal Linux actor population differs");
        int children=retired.admission().intent().childStart()?1:0;
        return reconcileNative(n.slice,new NativeHistoryObservation(operation,List.of(retired.birth().identity()),1,children,true,true,true,Json.obj("kind","ACTUAL_LINUX_PROTECTED_NATIVE_TERMINAL_HISTORY","actual_terminal_boundary_ref",boundary.wire(),"actual_trace_terminal_ref",proof.get("actual_trace_terminal_ref"))),meterProcesses,meterChildren);
    }
    /** Bind the actual protected runtime instance before the native meter claims its delegated baseline. */
    synchronized void bindNativeMeter(NativeAdmission slice,R8ManagedMeter.RunIdentity runtime,Ref actualBinding){
        NativeState n=nativeState(slice);require(n.root!=null&&n.meter==null,"Actual native meter root unavailable or already bound");
        Map<String,Object> proof=read(actualBinding);require("ACTUAL_NATIVE_ACTOR_METER_BINDING".equals(proof.get("kind"))&&runId.equals(proof.get("run_id"))&&slice.operationId().equals(proof.get("operation_id"))
                &&wire(runtime).equals(proof.get("runtime_identity"))&&n.root.birth().observation().wire().equals(proof.get("actual_root_birth_ref"))&&slice.priorAdmission().wire().equals(proof.get("native_admission_ref")),"Actual protected meter authority differs from native root");
        if(host==R8Product.Host.WINDOWS){
            NativeGate gate=currentNativeGate(slice.operationId());
            Map<String,Object> guard=Json.object(read(gate.evidence()).get("actual_guard_observation"));
            require(gate.evidence().wire().equals(proof.get("actual_guard_root_gate_ref"))&&Objects.equals(guard.get("actual_primary_thread_id"),proof.get("actual_primary_thread_id"))&&Objects.equals(guard.get("actual_primary_thread_creation_ticks"),proof.get("actual_primary_thread_creation_ticks"))&&guard.get("actual_primary_thread_id") instanceof String&&guard.get("actual_primary_thread_creation_ticks") instanceof String&&Boolean.TRUE.equals(guard.get("actual_primary_thread_live")),"Actual Windows native root meter binding lacks its observed primary thread");
            Map<String,Object> custody=read(Ref.read(proof.get("actual_ledger_custody_ref")));
            require("ACTUAL_NATIVE_BOOTSTRAP_LEDGER_CUSTODY".equals(custody.get("kind"))&&gate.evidence().wire().equals(custody.get("actual_root_gate_ref"))&&gate.root().birth().observation().wire().equals(custody.get("actual_root_birth_ref"))&&Boolean.TRUE.equals(custody.get("actual_native_counter_readback_verified")),"Actual Windows native root meter binding lacks its common ledger custody");
            require(Objects.equals(custody.get("actual_root_accounting_completion_ref"),proof.get("actual_root_accounting_completion_ref"))&&Objects.equals(custody.get("actual_root_accounting_after_snapshot_ref"),proof.get("actual_root_accounting_after_snapshot_ref")),"Actual Windows native meter lacks the same physically accounted root");
            Map<String,Object> accounting=read(Ref.read(proof.get("actual_root_accounting_completion_ref")));
            require("ACTUAL_NATIVE_WINDOWS_ROOT_LEDGER_ACCOUNTING_COMPLETE".equals(accounting.get("kind"))&&gate.evidence().wire().equals(accounting.get("actual_root_gate_ref"))&&gate.root().birth().observation().wire().equals(accounting.get("actual_root_birth_ref"))
                    &&Objects.equals(guard.get("actual_primary_thread_id"),accounting.get("actual_primary_thread_id"))&&Objects.equals(guard.get("actual_primary_thread_creation_ticks"),accounting.get("actual_primary_thread_creation_ticks"))
                    &&"1".equals(accounting.get("bootstrap_primary_thread_consumed"))&&Boolean.TRUE.equals(accounting.get("all_other_ledger_bytes_verified_preserved"))&&Boolean.TRUE.equals(accounting.get("actual_native_payload_unstarted")),"Actual Windows root slot conversion proof is unavailable");
        }else if(host==R8Product.Host.MACOS||host==R8Product.Host.LINUX){
            NativeGate gate=currentNativeGate(slice.operationId());
            require((host==R8Product.Host.MACOS?"SUSPENDED_DARWIN_IMAGE":"SUSPENDED_LINUX_IMAGE").equals(gate.phase())&&gate.evidence().wire().equals(proof.get("actual_guard_root_gate_ref")),"Actual POSIX actor meter gate differs");
            Map<String,Object> custody=read(Ref.read(proof.get("actual_ledger_custody_ref")));
            require("ACTUAL_NATIVE_BOOTSTRAP_LEDGER_CUSTODY".equals(custody.get("kind"))&&gate.evidence().wire().equals(custody.get("actual_root_gate_ref"))&&gate.root().birth().observation().wire().equals(custody.get("actual_root_birth_ref"))&&Boolean.TRUE.equals(custody.get("actual_native_counter_readback_verified"))
                    &&Objects.equals(custody.get("actual_root_accounting_completion_ref"),proof.get("actual_root_accounting_completion_ref"))&&Objects.equals(custody.get("actual_root_accounting_after_snapshot_ref"),proof.get("actual_root_accounting_after_snapshot_ref")),"Actual Darwin actor meter lacks its observed root accounting and common ledger custody");
            Map<String,Object> rootAccounting=read(Ref.read(proof.get("actual_root_accounting_completion_ref")));
            require((host==R8Product.Host.MACOS?"ACTUAL_NATIVE_DARWIN_ROOT_LEDGER_ACCOUNTING_COMPLETE":"ACTUAL_NATIVE_LINUX_ROOT_LEDGER_ACCOUNTING_COMPLETE").equals(rootAccounting.get("kind"))&&gate.evidence().wire().equals(rootAccounting.get("actual_root_gate_ref"))&&gate.root().birth().observation().wire().equals(rootAccounting.get("actual_root_birth_ref"))&&"1".equals(rootAccounting.get("bootstrap_primary_thread_consumed"))&&Boolean.TRUE.equals(rootAccounting.get("all_other_ledger_bytes_verified_preserved"))&&Boolean.TRUE.equals(rootAccounting.get("actual_native_payload_unstarted")),"Actual POSIX root slot conversion proof unavailable");
        }
        n.meter=runtime;n.meterBinding=actualBinding;
    }
    synchronized Ref reconcileNative(NativeAdmission slice,NativeHistoryObservation actual,long meterProcesses,long meterChildren){
        NativeState n=nativeState(slice);Ref history=publishNativeHistory(n,actual);
        slice.reconcile(history,meterProcesses,meterChildren);reconciledNativeHistories.add(history);nativeState=null;return history;
    }
    synchronized void verifyClosedNativeHistory(Ref actualHistory,String operation,ActorRecord initialRoot){History history=history(actualHistory);Map<String,Object> proof=read(actualHistory);require(reconciledNativeHistories.contains(actualHistory)&&"ACTUAL_NATIVE_ACTOR_HISTORY".equals(proof.get("kind"))&&operation.equals(proof.get("operation_id"))&&initialRoot.priorAdmission().wire().equals(proof.get("native_admission_ref"))&&history.complete()&&history.quiescent()&&history.actors().stream().allMatch(a->a.terminal()!=null)&&history.actors().stream().anyMatch(a->a.admission().equals(initialRoot.admission())&&a.priorAdmission().equals(initialRoot.priorAdmission())&&a.birth().equals(initialRoot.birth())),"Actual reconciled native actor retirement history differs from protected root");}
    synchronized Ref closedNativeHistory(String operation,ActorRecord initialRoot){
        List<Ref> matching=new ArrayList<>();
        for(Ref candidate:reconciledNativeHistories){
            Map<String,Object> actual=read(candidate);
            if(operation.equals(actual.get("operation_id"))&&initialRoot.priorAdmission().wire().equals(actual.get("native_admission_ref")))matching.add(candidate);
        }
        require(matching.size()==1,"Exact reconciled native actor retirement history unavailable");
        Ref result=matching.get(0);verifyClosedNativeHistory(result,operation,initialRoot);return result;
    }
    synchronized void nativeUnstarted(NativeAdmission slice,NoCreationObservation actual){
        NativeState n=nativeState(slice);require(n.root==null&&n.children.isEmpty()&&n.actors.isEmpty(),"Native creation already observed or unresolved");
        Ref affirmative=publishUnstarted(rootKey(slice,n.source),slice.priorAdmission(),actual);
        Ref history=emit("actor-native-unstarted",Json.obj("kind","ACTUAL_NATIVE_ACTOR_HISTORY","run_id",runId,"operation_id",slice.operationId(),"native_admission_ref",slice.priorAdmission().wire(),"actual_no_creation_ref",affirmative.wire(),"actors",List.of(),"processes","0","children","0","complete",true,"quiescent",true));
        histories.put(history,new History(List.of(),0,0,true,true,history));slice.unstarted(history);nativeState=null;
    }
    synchronized void nativeUnknown(NativeAdmission slice,Ref actual){NativeState n=nativeState(slice);n.uncertain=true;slice.unknown(actual);}

    @Override public Ref authorize(AdmissionKey key){
        ReservationSource source=reservationSource.get();require(source!=null&&source.intent().equals(key.intent())&&runId.equals(key.runId()),"No actual trusted pre-creation actor reservation source");
        return retainAdmission(key,source.source());
    }
    @Override public Birth observeBirth(AdmissionKey key,Ref prior,Ref actual){
        ActualBirth result=births.get(actual);require(result!=null&&result.key().equals(key)&&result.prior().equals(prior),"Unrecognized actual protected actor birth");read(actual);return result.birth();
    }
    @Override public void observeNotStarted(AdmissionKey key,Ref prior,Ref actual){
        ActualNoCreation result=noCreations.get(actual);require(result!=null&&result.key().equals(key)&&result.prior().equals(prior),"Unrecognized affirmative protected no-creation proof");read(actual);
    }
    @Override public Terminal observeTerminal(ActorRecord actor,Ref actual){
        ActualTerminal result=terminals.get(actual);require(result!=null&&result.key().equals(actor.admission())&&result.terminal().identity().equals(actor.birth().identity()),"Unrecognized exact protected process retirement");read(actual);return result.terminal();
    }
    @Override public History observePrior(String run,Ref actual){require(runId.equals(run)&&Objects.equals(priorHistory,actual),"Actual prior actor history not established");return history(actual);}
    @Override public NativeAuthorization authorizeNative(NativeAdmission slice){
        NativeSource source=nativeSource.get();require(source!=null&&source.operation().equals(slice.operationId())&&runId.equals(slice.runId()),"No actual trusted native delegation pre-creation source");
        if(source.charge()==Charge.PROCESS_AND_CHILD&&slice.childCapacity()<1)throw new AicException("E_LIMIT","Native root child capacity exhausted");
        AdmissionKey key=rootKey(slice,source);
        consumePreflight(key.intent(),source.source());
        Ref prior=emit("actor-native-admission",Json.obj("kind","ACTUAL_NATIVE_ACTOR_ADMISSION","admission",wire(key),"actual_preflight_ref",source.source().wire(),"prior_process_count",Integer.toString(slice.priorProcessCount()),"prior_child_count",Integer.toString(slice.priorChildCount()),"process_capacity",Integer.toString(slice.processCapacity()),"child_capacity",Integer.toString(slice.childCapacity())));
        require(admissions.putIfAbsent(key,prior)==null,"Duplicate native actor admission");return new NativeAuthorization(source.charge(),prior);
    }
    @Override public ActorRecord observeNativeRoot(NativeAdmission slice,Identity identity,Ref actual){
        NativeState n=nativeState(slice);AdmissionKey key=rootKey(slice,n.source);Birth observed=observeBirth(key,slice.priorAdmission(),actual);require(identity.equals(observed.identity()),"Actual native root incarnation differs");return new ActorRecord(key,slice.priorAdmission(),observed,null);
    }
    @Override public void authorizeMeterClaim(NativeAdmission slice,ActorRecord root,R8ManagedMeter.RunIdentity runtime){
        NativeState n=nativeState(slice);require(n.root!=null&&n.root.equals(root)&&runtime.equals(n.meter)&&n.meterBinding!=null,"Actual native meter instance has no protected actor binding");read(n.meterBinding);
    }
    @Override public History observeNative(NativeAdmission slice,Ref actual){
        nativeState(slice);Map<String,Object> wire=read(actual);require(slice.operationId().equals(wire.get("operation_id"))&&slice.priorAdmission().wire().equals(wire.get("native_admission_ref")),"Actual native history differs from delegated admission");return history(actual);
    }

    private Ref retainAdmission(AdmissionKey key,Ref preflight){
        consumePreflight(key.intent(),preflight);
        Ref ref=emit("actor-admission",Json.obj("kind","ACTUAL_ACTOR_PRECREATION_ADMISSION","admission",wire(key),"actual_preflight_ref",preflight.wire()));
        require(admissions.putIfAbsent(key,ref)==null,"Duplicate actual actor admission");return ref;
    }
    private Birth publishBirth(AdmissionKey key,Ref prior,BirthObservation actual){
        require(prior.equals(admissions.get(key))&&key.intent().operationId().equals(actual.operationId())&&actual.beforePayloadResume()&&key.intent().physicalParent().equals(actual.physicalParent()),"Actual process birth was not observed under exact prior admission before release");
        checkLive(actual.physicalParent());checkLive(actual.identity());require(physicalParent(actual.identity().pid())==actual.physicalParent().pid(),"Actual physical parent differs from pre-admission");
        checkLive(actual.physicalParent());
        require(births.values().stream().noneMatch(b->b.key().equals(key))&&noCreations.values().stream().noneMatch(b->b.key().equals(key)),"Actual actor admission already settled");
        for(ActualBirth previous:births.values())if(previous.birth().identity().pid()==actual.identity().pid()){
            require(!previous.birth().identity().equals(actual.identity())&&terminals.values().stream().anyMatch(t->t.key().equals(previous.key())&&t.terminal().identity().equals(previous.birth().identity())),"Physical actor PID reused without exact earlier retirement");
        }
        Ref ref=emit("actor-birth",Json.obj("kind","ACTUAL_ACTOR_BIRTH","admission",wire(key),"prior_admission_ref",prior.wire(),"physical_identity",wire(actual.identity()),"actual_physical_parent",wire(actual.physicalParent()),"before_payload_resume",true,"actual_host_birth_observation",actual.provider()));
        Birth birth=new Birth(actual.identity(),actual.physicalParent(),ref);births.put(ref,new ActualBirth(key,prior,birth));return birth;
    }
    private Ref publishUnstarted(AdmissionKey key,Ref prior,NoCreationObservation actual){
        require(prior.equals(admissions.get(key))&&key.intent().operationId().equals(actual.operationId())&&actual.provedNoCreation()&&births.values().stream().noneMatch(b->b.key().equals(key))&&noCreations.values().stream().noneMatch(b->b.key().equals(key)),"No affirmative exact protected no-creation observation");
        Ref ref=emit("actor-no-creation",Json.obj("kind","ACTUAL_ACTOR_NO_CREATION","admission",wire(key),"prior_admission_ref",prior.wire(),"proved_no_creation",true,"actual_host_no_creation_observation",actual.provider()));
        noCreations.put(ref,new ActualNoCreation(key,prior));return ref;
    }
    private Terminal publishTerminal(ActorRecord actor,TerminalObservation actual){
        require(actor.admission().intent().operationId().equals(actual.operationId())&&actor.birth().identity().equals(actual.identity())&&actual.exactExitObserved()&&actor.terminal()==null,"Actual terminal identity or affirmative exit observation differs");
        Instant generation=liveGenerations.get(actual.identity());require(generation!=null,"Previously observed physical identity unavailable");
        Optional<ProcessHandle> live=ProcessHandle.of(actual.identity().pid()).filter(ProcessHandle::isAlive);
        if(live.isPresent()){
            String actualGeneration=switch(host){case LINUX -> linuxIdentity(actual.identity().pid()).generation();case MACOS -> darwinGeneration(actual.identity().pid());case WINDOWS -> windowsGeneration(actual.identity().pid());};
            require(!actualGeneration.equals(actual.identity().generation()),"Actual physical actor remains live");
        }
        Ref ref=emit("actor-retirement",Json.obj("kind","ACTUAL_ACTOR_RETIREMENT","admission",wire(actor.admission()),"actual_birth_ref",actor.birth().observation().wire(),"physical_identity",wire(actual.identity()),"actual_exact_exit_observation",actual.provider()));
        Terminal terminal=new Terminal(actual.identity(),ref);terminals.put(ref,new ActualTerminal(actor.admission(),terminal));return terminal;
    }
    private Ref publishNativeHistory(NativeState n,NativeHistoryObservation actual){
        NativeAdmission slice=n.slice;require(slice.operationId().equals(actual.operationId()),"Actual native history operation differs");
        require(actual.processes()>=0&&actual.children()>=0&&actual.children()<=actual.processes()&&new HashSet<>(actual.observedBirths()).size()==actual.observedBirths().size(),"Actual cumulative physical actor census invalid");
        List<ActorRecord> records=List.copyOf(n.actors.values());Set<Identity> known=n.actors.keySet();
        boolean matched=known.equals(new LinkedHashSet<>(actual.observedBirths()))&&actual.processes()==known.size()&&actual.children()==records.stream().filter(a->a.admission().intent().childStart()).count();
        boolean complete=actual.complete()&&actual.noUnregisteredActors()&&matched&&n.children.isEmpty();
        boolean quiescent=complete&&actual.quiescent()&&records.stream().allMatch(a->a.terminal()!=null);
        Ref ref=emit("actor-native-history",Json.obj("kind","ACTUAL_NATIVE_ACTOR_HISTORY","run_id",runId,"operation_id",slice.operationId(),"native_admission_ref",slice.priorAdmission().wire(),"actual_host_history_observation",actual.provider(),"actual_observed_births",actual.observedBirths().stream().map(R8ProtectedActorAuthority::wire).toList(),"actors",records.stream().map(R8ProtectedActorAuthority::wire).toList(),"actual_no_creation_refs",n.noCreationRefs.stream().map(Ref::wire).toList(),"outstanding_admission_refs",n.children.values().stream().map(c->c.prior().wire()).toList(),"processes",Integer.toString(actual.processes()),"children",Integer.toString(actual.children()),"complete",complete,"quiescent",quiescent));
        // Preserve actual over-cap totals even if identities are incomplete. Other mismatches leave the slice unsettled.
        int processes=actual.processes()>slice.processCapacity()?actual.processes():records.size();
        int knownChildren=(int)records.stream().filter(a->a.admission().intent().childStart()).count();
        int children=actual.children()>slice.childCapacity()?actual.children():knownChildren;processes=Math.max(processes,children);
        histories.put(ref,new History(records,processes,children,complete,quiescent,ref));return ref;
    }
    private History history(Ref ref){History result=histories.get(ref);require(result!=null,"Actual protected actor history unavailable");read(ref);return result;}
    private NativeState nativeState(NativeAdmission slice){NativeState n=nativeState;require(n!=null&&n.slice==slice,"Foreign or settled native actor delegation");return n;}
    private AdmissionKey rootKey(NativeAdmission slice,NativeSource source){return new AdmissionKey(runId,slice.generation(),new LaunchIntent(slice.operationId(),Domain.NATIVE,Role.NATIVE_ROOT,source.physicalParent(),null,source.charge()));}
    private void verifyPreflight(LaunchIntent intent,Ref source){
        validateIntent(intent);checkLive(intent.physicalParent());require(intent.equals(preflights.get(source))&&!consumedPreflights.contains(source),"Actual protected actor preflight is unavailable or already consumed");Map<String,Object> proof=read(source);
        require("ACTUAL_PROTECTED_ACTOR_PREFLIGHT".equals(proof.get("kind"))&&runId.equals(proof.get("run_id"))&&host.id.equals(proof.get("host"))&&grant.authorizationDigest().equals(proof.get("authorization_sha256"))&&wire(intent).equals(proof.get("intent"))&&Boolean.TRUE.equals(proof.get("before_creation")),"Actual protected actor preflight differs");
    }
    private void consumePreflight(LaunchIntent intent,Ref source){verifyPreflight(intent,source);require(consumedPreflights.add(source),"Actual protected actor preflight already consumed");}
    private void validateIntent(LaunchIntent intent){
        require(Instant.now().isBefore(grant.expiry())&&intent.role()!=Role.SUPERVISOR&&intent.domain()!=Domain.CONTROL,"New protected actor admission is outside live authorized payload scope");
        if(intent.role()==Role.LINKER)grant.require(R8Policy.Action.LINK);
        if(intent.domain()==Domain.NATIVE){
            require(intent.role()!=Role.WORKER&&intent.role()!=Role.MODEL_ADAPTER,"Native delegation contains a compiler actor");
            R8Policy.Action action=intent.role()==Role.NATIVE_ROOT&&grant.operation()==R8Product.Operation.VERIFY?R8Policy.Action.VERIFY:R8Policy.Action.EXECUTE;
            grant.require(action);
        }
        else require(intent.role()!=Role.NATIVE_ROOT,"Compiler cannot directly reserve a native root");
    }

    /** OS-native generation is preserved, and Java process identity is an independent associated liveness check. */
    private void checkLive(Identity identity){
        ProcessHandle process=live(identity.pid());Instant first=process.info().startInstant().orElseThrow(()->blocked("Actual process generation unavailable"));
        switch(host){
            case LINUX -> require(identity.equals(linuxIdentity(identity.pid())),"Actual Linux process start tick differs");
            case MACOS -> require(identity.generation().equals(darwinGeneration(identity.pid())),"Actual Darwin process generation differs");
            case WINDOWS -> {
                long ticks;try{ticks=Long.parseUnsignedLong(identity.generation());}catch(NumberFormatException e){throw blocked("Actual Win32 process creation generation unavailable");}
                require(ticks>0&&Instant.ofEpochMilli(ticks/10_000L-11_644_473_600_000L).equals(first)&&identity.generation().equals(windowsGeneration(identity.pid())),"Actual Windows creation generation does not correspond to live process");
            }
        }
        require(process.isAlive()&&first.equals(process.info().startInstant().orElseThrow(()->blocked("Actual process generation changed"))),"Actual physical process changed during observation");
        Instant old=liveGenerations.putIfAbsent(identity,first);require(old==null||old.equals(first),"Actual physical actor identity reused");
    }
    private static ProcessHandle live(long pid){return ProcessHandle.of(pid).filter(ProcessHandle::isAlive).orElseThrow(()->blocked("Actual live physical process unavailable"));}
    private static long physicalParent(long pid){
        ProcessHandle p=live(pid);Instant generation=p.info().startInstant().orElseThrow(()->blocked("Actual child generation unavailable"));
        long parent=p.parent().filter(ProcessHandle::isAlive).orElseThrow(()->blocked("Actual physical parent unavailable")).pid();
        require(p.isAlive()&&generation.equals(p.info().startInstant().orElseThrow(()->blocked("Actual child generation changed")))&&p.parent().map(ProcessHandle::pid).orElse(-1L)==parent,"Actual physical parent changed during observation");return parent;
    }
    private static Identity linuxIdentity(long pid){
        try(var stream=Files.newInputStream(Path.of("/proc",Long.toString(pid),"stat"))){
            byte[] bytes=stream.readNBytes(16_385);require(bytes.length<=16_384,"Actual Linux process stat bound exceeded");String value=new String(bytes,StandardCharsets.UTF_8);
            int end=value.lastIndexOf(')');require(end>0&&value.startsWith(Long.toString(pid)+" ("),"Actual Linux process stat identity differs");
            String[] fields=value.substring(end+2).strip().split("\\s+");require(fields.length>19&&fields[19].matches("[0-9]+"),"Actual Linux process start tick unavailable");return new Identity(pid,fields[19]);
        }catch(IOException failure){throw blocked("Actual Linux physical process readback unavailable");}
    }
    private static String darwinGeneration(long pid){
        try{return Long.toString(R8MacNative.observe(Math.toIntExact(pid)).generation());}catch(Exception|LinkageError failure){throw blocked("Actual Darwin physical process readback unavailable");}
    }
    private String windowsGeneration(long pid){
        require(facilities instanceof R8HostProviders.WindowsFacilities,"Actual approved Win32 actor identity facilities unavailable");
        return R8WindowsSupervisorPeer.actorGeneration(pid,(R8HostProviders.WindowsFacilities)facilities);
    }
    private void exactImported(Ref retained,Ref original){require(retained.sha256().equals(original.sha256())&&retained.sizeBytes()==original.sizeBytes()&&retained.mediaType().equals(original.mediaType()),"Retained protected bootstrap source differs");read(retained);}
    private Map<String,Object> read(Ref ref){
        require(ref!=null&&ref.sizeBytes()<=grant.profile().cap("per_file_bytes")&&"application/json".equals(ref.mediaType()),"Actual protected actor evidence bound differs");
        byte[] bytes=Objects.requireNonNull(reader.read(ref));require(bytes.length==ref.sizeBytes()&&Archive.sha256(bytes).equals(ref.sha256()),"Actual protected actor evidence occurrence differs");
        return Json.object(Json.parse(bytes));
    }
    private Ref emit(String name,Map<String,Object> value){
        Ref ref=retain.retain(name,value);byte[] expected=Json.boundedBytes(value,grant.profile().cap("per_file_bytes"));
        require(ref!=null&&ref.sizeBytes()==expected.length&&ref.sha256().equals(Archive.sha256(expected))&&"application/json".equals(ref.mediaType()),"Actual retained actor evidence differs from producer output");read(ref);return ref;
    }
    private static Map<String,Object> immutable(Map<String,Object> source){require(source!=null&&!source.isEmpty(),"Actual host actor observation absent");return Json.object(Json.parse(Json.boundedBytes(source,1_048_576)));}
    private static void verifyPeerPair(Map<String,Object> p,R8GuardLauncher.Bootstrap boot,R8GuardLauncher.ChildPeer actual){require(number(p,"parent_pid")==boot.parent().pid()&&number(p,"child_pid")==actual.pid()&&boot.parent().generation().equals(p.get("parent_generation"))&&actual.generation().equals(p.get("child_generation")),"Actual protected peer identities differ");}
    private static void verifyPeerRefs(Map<String,Object> p,R8GuardLauncher.ControlAdmission admitted){require(admitted.actualDomain().equals(Ref.read(p.get("domain_ref")))&&admitted.reservation().equals(Ref.read(p.get("reservation_ref")))&&admitted.measurement().equals(Ref.read(p.get("measurement_ref")))&&admitted.independentStop().equals(Ref.read(p.get("stop_ref"))),"Actual protected peer control scope differs");}
    private static long number(Map<String,Object> map,String key){return R8Budget.unsigned(map.get(key));}
    private static List<Long> pids(Object raw){return Json.array(raw).stream().map(R8Budget::unsigned).sorted().toList();}
    private static Map<String,Object> wire(Identity id){return Json.obj("pid",Long.toString(id.pid()),"generation",id.generation());}
    private static Map<String,Object> wire(LaunchIntent intent){return Json.obj("operation_id",intent.operationId(),"domain",intent.domain().name(),"role",intent.role().name(),"physical_parent",wire(intent.physicalParent()),"logical_parent",intent.logicalParent()==null?null:wire(intent.logicalParent()),"charge",intent.charge().name());}
    private static Map<String,Object> wire(AdmissionKey key){return Json.obj("run_id",key.runId(),"reservation_id",Long.toString(key.reservationId()),"intent",wire(key.intent()));}
    private static Map<String,Object> wire(ActorRecord actor){return Json.obj("admission",wire(actor.admission()),"prior_admission_ref",actor.priorAdmission().wire(),"physical_identity",wire(actor.birth().identity()),"actual_physical_parent",wire(actor.birth().actualPhysicalParent()),"actual_birth_ref",actor.birth().observation().wire(),"actual_terminal_ref",actor.terminal()==null?null:actor.terminal().observation().wire());}
    private static Map<String,Object> wire(R8ManagedMeter.RunIdentity runtime){return Json.obj("runtime_instance",Long.toString(runtime.runtimeInstance()),"ledger_id",Long.toString(runtime.ledgerId()),"generation",Long.toString(runtime.generation()),"authority_id",Long.toString(runtime.authorityId()));}
    private static void require(boolean condition,String detail){if(!condition)throw blocked(detail);}
    private static AicException blocked(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
