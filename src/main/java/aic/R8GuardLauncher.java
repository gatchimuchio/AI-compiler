package aic;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

/** Product-owned private same-JAR supervisor launch; no native OS binding in the public faﾃｧade. */
public final class R8GuardLauncher {
    private static final String ENTRY="aic.internal.guard.GuardSupervisorMain";
    private static final String BOOTSTRAP="AIC.GuardSupervisorBootstrap/1", READY="AIC.GuardSupervisorReady/1";
    private static final int FRAME_LIMIT=R8GuardChannel.MAX_FRAME_BYTES, METADATA_LIMIT=16_777_216;
    private static final LinkOption NOFOLLOW=LinkOption.NOFOLLOW_LINKS;

    /** Locator obtained from the actual independently approved acquisition boundary. */
    record ApprovalSource(R8Policy.ApprovalKey key,String scopeRole,R8HostProviders.PinnedFile source,
                          String sourceIdentity,String authorizationDigest){
        ApprovalSource{
            Objects.requireNonNull(key);Objects.requireNonNull(source);
            required(scopeRole);required(sourceIdentity);required(authorizationDigest);
            if(!key.digest().equals(source.sha256()))throw unavailable("Approval source pin and digest differ");
        }
    }
    record RunRequest(String taskId,long revision,String runId,String subject,String purpose,
                      Set<R8Policy.Action> actions,R8HostProviders.PinnedFile authorization,
                      R8HostProviders.PinnedFile resources,Path evidenceRoot,R8HostProviders.Launch workerLaunch){
        RunRequest{
            required(taskId);required(runId);required(subject);required(purpose);
            if(revision<=0)throw unavailable("Invalid run revision");
            actions=Set.copyOf(actions);Objects.requireNonNull(authorization);Objects.requireNonNull(resources);
            exact(evidenceRoot);Objects.requireNonNull(workerLaunch);
            if(!runId.equals(workerLaunch.runId())||workerLaunch.kind()!=R8HostProviders.LaunchKind.WORKER)
                throw unavailable("Actual worker launch and run differ");
        }
        Map<String,Object> identity(){return Json.obj("task_id",taskId,"request_revision",Long.toString(revision),"run_id",runId);}
    }
    record Bounds(long maximumRequests,long maximumInboundBytes,long maximumOutboundBytes,long maximumStderrBytes){
        Bounds{
            if(maximumRequests<=0||maximumInboundBytes<5||maximumOutboundBytes<5||maximumStderrBytes<1||maximumStderrBytes>8_388_608L)
                throw unavailable("Finite approved control-channel bounds required");
        }
    }
    record ParentProcess(long pid,String generation,String commandPath,String argumentDigest){
        ParentProcess{if(pid<=0)throw unavailable("Missing parent process");required(generation);required(commandPath);required(argumentDigest);}
    }
    record Bootstrap(R8HostProviders.Selection selection,R8HostProviders.Installation installation,RunRequest request,
                     List<ApprovalSource> approvals,Bounds bounds,ControlAdmission controlAdmission,ParentProcess parent,String nonce){
        Bootstrap{
            Objects.requireNonNull(selection);Objects.requireNonNull(installation);Objects.requireNonNull(request);
            approvals=List.copyOf(approvals);Objects.requireNonNull(bounds);Objects.requireNonNull(controlAdmission);Objects.requireNonNull(parent);
            if(nonce==null||!nonce.matches("[0-9a-f]{64}"))throw unavailable("Invalid private launch nonce");
        }
    }
    record ChildPeer(long pid,String generation,Path javaExecutable,String javaSha256,String jarSha256,String nonce){
        ChildPeer{if(pid<=0)throw unavailable("Actual child identity unavailable");required(generation);exact(javaExecutable);required(javaSha256);required(jarSha256);required(nonce);}
    }
    record ReadyInfo(ChildPeer child,String channelIdentity,R8GuardChannel.Ref providerProfile,
                     R8GuardChannel.Ref actualProviderIdentity,Bounds bounds,R8GuardChannel.Scope controllerScope,
                     R8GuardChannel.Ref deadlineAuthorization,R8GuardChannel.Ref privateRoot,Path metadataRoot,R8GuardChannel.Ref operationPlan,R8GuardChannel.Ref domainPlan,R8GuardChannel.Ref measurementPlan){
        ReadyInfo{
            Objects.requireNonNull(child);required(channelIdentity);Objects.requireNonNull(providerProfile);Objects.requireNonNull(actualProviderIdentity);Objects.requireNonNull(bounds);
            Objects.requireNonNull(controllerScope);Objects.requireNonNull(deadlineAuthorization);Objects.requireNonNull(privateRoot);exact(metadataRoot);Objects.requireNonNull(operationPlan);Objects.requireNonNull(domainPlan);Objects.requireNonNull(measurementPlan);
            same(R8GuardChannel.Kind.CONTROLLER,controllerScope.kind(),"private controller scope role");same(null,controllerScope.workerBinding(),"controller has no worker binding");
            same(providerProfile,controllerScope.providerProfile(),"actual controller provider profile");
        }
    }
    record VerifiedBootstrap(Bootstrap bootstrap,R8Policy.ApprovalResolver resolver,ChildPeer child){}
    record BootstrapClaim(R8Product.Host host,R8Product.Target target,R8Product.Operation operation,
                          R8HostProviders.Installation installation,RunRequest request,List<ApprovalSource> approvals,
                          Bounds bounds,ControlAdmission controlAdmission,ParentProcess parent,String nonce){}

    /** Implemented only by the same-JAR, product-owned assembly boundary.  A claim
     * from stdin is not an authorization or independent protected peer proof. */
    interface ChildAssembler{
        R8Policy.ApprovalResolver authenticateInheritedPeer(BootstrapClaim claim,ChildPeer actualChild);
        void serve(VerifiedBootstrap verified,R8GuardChannel.Transport transport)throws IOException;
    }

    /** Independent pre-start reservation. The observed child's identity cannot yet exist. */
    record ControlReservation(String runId,R8GuardChannel.Ref reservation,R8GuardChannel.Ref measurement,
                              R8GuardChannel.Ref independentStop,int reservedProcessIdentities,
                              int reservedChildStarts,long cpuMs,long rssBytes,long wallMs){
        ControlReservation{
            required(runId);Objects.requireNonNull(reservation);Objects.requireNonNull(measurement);
            Objects.requireNonNull(independentStop);
            if(reservedProcessIdentities<1||reservedProcessIdentities>32||reservedChildStarts<1||reservedChildStarts>16
                    ||cpuMs<=0||rssBytes<=0||wallMs<=0)throw unavailable("Actual bounded control-plane reservation required");
        }
        ControlAdmission withObservedDomain(R8GuardChannel.Ref actualDomain){
            return new ControlAdmission(runId,reservation,actualDomain,measurement,independentStop,
                    reservedProcessIdentities,reservedChildStarts,cpuMs,rssBytes,wallMs);
        }
    }
    record ControlAdmission(String runId,R8GuardChannel.Ref reservation,R8GuardChannel.Ref actualDomain,
                            R8GuardChannel.Ref measurement,R8GuardChannel.Ref independentStop,
                            int reservedProcessIdentities,int reservedChildStarts,long cpuMs,long rssBytes,long wallMs){
        ControlAdmission{
            required(runId);Objects.requireNonNull(reservation);Objects.requireNonNull(actualDomain);
            Objects.requireNonNull(measurement);Objects.requireNonNull(independentStop);
            if(reservedProcessIdentities<1||reservedProcessIdentities>32||reservedChildStarts<1||reservedChildStarts>16
                    ||cpuMs<=0||rssBytes<=0||wallMs<=0)throw unavailable("Actual bounded control-plane reservation required");
        }
    }
    record ControlObservation(ChildPeer child,R8GuardChannel.Ref actualObservation,boolean complete,boolean quiescent,boolean exceeded){
        ControlObservation{Objects.requireNonNull(child);Objects.requireNonNull(actualObservation);}
    }
    enum LaunchStart { PROVED_UNSTARTED, START_OBSERVED, START_UNKNOWN }
    enum LaunchOutcome { PRESTART_REFUSED, FAILED_QUIESCENT, INTERRUPTED_UNKNOWN }
    /** Failure carries the actual start and settlement evidence separately from its diagnostic. */
    static final class LaunchFailure extends RuntimeException{
        final LaunchStart start;final LaunchOutcome outcome;final String diagnosticCode;
        final ControlReservation reservation;final ControlAdmission admission;
        final ChildPeer child;final ControlObservation initial,terminal;final R8GuardChannel.Ref settlementReceipt;
        LaunchFailure(LaunchStart start,LaunchOutcome outcome,String diagnosticCode,ControlReservation reservation,ControlAdmission admission,ChildPeer child,
                      ControlObservation initial,ControlObservation terminal,R8GuardChannel.Ref receipt,Throwable cause){
            super("Private supervisor launch "+outcome,cause);this.start=start;this.outcome=outcome;this.diagnosticCode=diagnosticCode;
            this.reservation=Objects.requireNonNull(reservation);this.admission=admission;this.child=child;this.initial=initial;this.terminal=terminal;settlementReceipt=receipt;
        }
    }
    static final class PublicationControlFailure extends RuntimeException{
        final String diagnosticCode;final ControlObservation actual;final R8GuardChannel.Ref stopReceipt;
        PublicationControlFailure(String diagnosticCode,ControlObservation actual,R8GuardChannel.Ref stopReceipt,Throwable cause){
            super("Current control-plane conformity unavailable",cause);this.diagnosticCode=diagnosticCode;this.actual=actual;this.stopReceipt=stopReceipt;
        }
    }
    /** Actual host adapter; establish the bounded control domain and reserve before any supervisor process start. */
    interface ControlPlane{
        ControlReservation reserve(R8HostProviders.Selection selection,R8HostProviders.Installation installation,RunRequest run,Bounds bounds,long deadline);
        /** Start the exact pinned builder only under independently proved prelaunch domain control (or approved suspended-start equivalent). */
        Process startAdmitted(ControlReservation reservation,ProcessBuilder exactBuilder,long deadline)throws IOException;
        /** Retain the actual observed child/domain before forming bootstrap bytes. */
        R8GuardChannel.Ref bindObservedDomain(ControlReservation reservation,ChildPeer actualChild,long deadline);
        ControlObservation observeStarted(ControlAdmission admission,ChildPeer actualChild,long deadline);
        /** Independent fresh whole-control-domain observation immediately before publication. */
        ControlObservation observeCurrent(ControlAdmission admission,ChildPeer actualChild,long deadline);
        R8GuardChannel.Ref cancelNotStarted(ControlReservation reservation,RunRequest run,String reason);
        R8GuardChannel.Ref requestStop(ControlReservation reservation,ChildPeer actualChild,RunRequest run,String reason);
        ControlObservation observeTerminal(ControlReservation reservation,ChildPeer actualChild,long deadline);
    }

    static final class Launched implements AutoCloseable{
        private final Bootstrap bootstrap;private final Process process;private final ReadyInfo ready;
        private final ControlPlane control;private final ControlReservation reservation;private final ControlAdmission admission;private final ControlObservation initialObservation;private final StderrCapture stderr;
        private final R8GuardChannel.Transport transport;private final AtomicBoolean closed=new AtomicBoolean();
        private volatile boolean quiescent;
        private volatile R8GuardChannel.Ref stopReceipt;
        private volatile ControlObservation publicationObservation;
        private Launched(Bootstrap b,Process p,ReadyInfo r,ControlPlane control,ControlReservation reservation,ControlAdmission admission,ControlObservation initialObservation,StderrCapture c){
            bootstrap=b;process=p;ready=r;this.control=control;this.reservation=reservation;this.admission=admission;this.initialObservation=initialObservation;stderr=c;
            transport=new R8GuardChannel.Transport(p.getInputStream(),p.getOutputStream(),this::closeTransport);
        }
        R8GuardChannel.Transport transport(){return transport;}
        ReadyInfo ready(){return ready;}
        Bootstrap bootstrap(){return bootstrap;}
        ChildPeer child(){return ready.child();}
        ControlAdmission admission(){return admission;}
        ControlObservation initialObservation(){return initialObservation;}
        R8GuardChannel.Ref stopReceipt(){return stopReceipt;}
        ControlObservation publicationObservation(){return publicationObservation;}
        synchronized ControlObservation observeBeforePublication(long deadline){
            ControlObservation actual=null,previous=publicationObservation;publicationObservation=null;RuntimeException failure=null;
            try{
                before(deadline);if(closed.get()||quiescent)throw unavailable("Actual control plane is no longer active");
                actual=Objects.requireNonNull(control.observeCurrent(admission,child(),deadline));
                same(child(),actual.child(),"current control-plane participant");
                if(initialObservation.actualObservation().equals(actual.actualObservation())||previous!=null&&previous.actualObservation().equals(actual.actualObservation()))throw unavailable("Current independent control-plane observation reused prior evidence");
                publicationObservation=actual;
                if(actual.exceeded())throw new AicException("E_LIMIT","Observed current control-plane resource limit exceeded");
                if(!actual.complete()||actual.quiescent()||!process.isAlive())throw unavailable("Current independent control-plane measurement or membership unavailable");
                before(deadline);return actual;
            }catch(RuntimeException e){failure=e;}
            try{stopReceipt=control.requestStop(reservation,child(),bootstrap.request(),"Current control-plane conformity not established before publication");}
            catch(RuntimeException stopFailure){failure.addSuppressed(stopFailure);}
            String code=failure instanceof AicException a?a.code():"E_ENFORCEMENT_UNAVAILABLE";
            throw new PublicationControlFailure(code,actual,stopReceipt,failure);
        }
        ControlObservation observeTerminal(long deadline){
            ControlObservation v=Objects.requireNonNull(control.observeTerminal(reservation,child(),deadline));
            same(child(),v.child(),"terminal control-plane participant");quiescent=v.complete()&&v.quiescent();return v;
        }
        byte[] capturedStderr(){return stderr.bytes();}
        boolean stderrOverflow(){return stderr.overflow;}
        boolean alive(){return process.isAlive();}
        private void closeTransport(){
            try{process.getOutputStream().close();}catch(IOException ignored){}
            try{process.getInputStream().close();}catch(IOException ignored){}
        }
        @Override public void close(){
            if(!closed.compareAndSet(false,true))return;
            try{process.getOutputStream().close();}catch(IOException ignored){}
            // Neither pipe close nor process exit establishes actual descendant quiescence.
            try{if(!quiescent)stopReceipt=control.requestStop(reservation,ready.child(),bootstrap.request(),"Private supervisor transport closed");}
            finally{try{process.getInputStream().close();}catch(IOException ignored){}}
        }
    }

    /** Ordinary controller route selects an actually implemented same-JAR host control plane. */
    static Launched launch(R8HostProviders.Selection selection,R8HostProviders.Installation installation,
                           RunRequest request,List<ApprovalSource> approvals,R8Policy.ApprovalResolver resolver,
                           Bounds bounds,long deadline){
        ControlPlane control=switch(selection.host()){
            case LINUX->new R8LinuxControlPlane(R8LocalApprovalLedger.openInstalled());
            case WINDOWS,MACOS->throw unavailable("Actual installed host control-plane producer unavailable: "+selection.host().id);
        };
        return launch(selection,installation,request,approvals,resolver,bounds,control,deadline);
    }
    static Launched launch(R8HostProviders.Selection selection,R8HostProviders.Installation installation,
                           RunRequest request,List<ApprovalSource> approvals,R8Policy.ApprovalResolver resolver,
                           Bounds bounds,ControlPlane control,long deadline){
        Objects.requireNonNull(resolver);Objects.requireNonNull(control);before(deadline);
        if(R8Product.Host.current()!=selection.host()||Runtime.version().feature()!=17)throw unavailable("Actual Java17/host selection mismatch");
        verifyPin(installation.supervisorJava());verifyPin(installation.supervisorJar());
        same(request.authorization().sha256(),sha(selection.authorizationBytes()),"authorization file pin");
        same(request.authorization().sizeBytes(),(long)selection.authorizationBytes().length,"authorization extent");
        verifyPin(request.authorization());verifyPin(request.resources());directory(installation.workingRoot());
        String role=R8HostProviders.controlApprovalRole(selection,installation);
        resolveActual(resolver,installation.controlApproval(),selection.authorizationBytes(),role);
        boolean hasControl=false;
        for(ApprovalSource source:approvals){
            R8Policy.ApprovalEvidence approved=resolveActual(resolver,source.key(),selection.authorizationBytes(),source.scopeRole());
            same(source.sourceIdentity(),approved.sourceIdentity(),"actual approval source identity");
            same(source.authorizationDigest(),approved.authorizationDigest(),"approval authorization source");
            verifyPin(source.source());same(source.source().sha256(),sha(approved.bytes()),"approval source bytes");
            if(source.key().equals(installation.controlApproval())&&source.scopeRole().equals(role))hasControl=true;
        }
        if(!hasControl)throw unavailable("No independently reacquirable actual host-control approval source");
        ParentProcess parent=observeParentController(installation);
        byte[] random=new byte[32];new SecureRandom().nextBytes(random);
        ControlReservation reservation=Objects.requireNonNull(control.reserve(selection,installation,request,bounds,deadline));
        Process process=null;ChildPeer observed=null;ControlAdmission admission=null;ControlObservation initial=null;boolean dispatchEntered=false;
        String nonce=HexFormat.of().formatHex(random);
        try{
            same(request.runId(),reservation.runId(),"actual control-plane run");
            before(deadline);verifyPin(installation.supervisorJava());verifyPin(installation.supervisorJar());
            ProcessBuilder builder=new ProcessBuilder(argv(installation));builder.directory(installation.workingRoot().toFile());builder.redirectErrorStream(false);
            Map<String,String> env=builder.environment();env.clear();env.putAll(installation.approvedEnvironment());
            dispatchEntered=true;process=Objects.requireNonNull(control.startAdmitted(reservation,builder,deadline));Process actual=process;
            StderrCapture stderr=new StderrCapture(actual.getErrorStream(),bounds.maximumStderrBytes(),()->control.requestStop(reservation,null,request,"Bounded supervisor diagnostics exceeded"));
            stderr.start();observed=observeChild(actual,installation,nonce,deadline);
            R8GuardChannel.Ref actualDomain=Objects.requireNonNull(control.bindObservedDomain(reservation,observed,deadline));
            admission=reservation.withObservedDomain(actualDomain);
            ControlObservation actualStart=Objects.requireNonNull(control.observeStarted(admission,observed,deadline));initial=actualStart;
            same(observed,actualStart.child(),"actual controlled participant");
            if(actualStart.exceeded())throw new AicException("E_LIMIT","Observed supervisor control-plane limit exceeded");
            if(!actualStart.complete()||actualStart.quiescent())throw unavailable("Supervisor control-plane start observation unavailable");
            Bootstrap bootstrap=new Bootstrap(selection,installation,request,approvals,bounds,admission,parent,nonce);
            byte[] body=encodeBootstrap(bootstrap);
            ReadyInfo ready=decodeReady(boundedExchange(actual,body,deadline),bootstrap,observed);
            return new Launched(bootstrap,actual,ready,control,reservation,admission,actualStart,stderr);
        }catch(IOException|RuntimeException failure){
            R8GuardChannel.Ref receipt=null;ControlObservation terminal=null;
            try{
                if(dispatchEntered)receipt=control.requestStop(reservation,observed,request,"Supervisor startup or handshake not established");
                else receipt=control.cancelNotStarted(reservation,request,"Supervisor start not dispatched");
            }
            catch(RuntimeException stopFailure){failure.addSuppressed(stopFailure);}
            finally{if(process!=null)try{process.getOutputStream().close();}catch(IOException ignored){}}
            if(dispatchEntered&&observed!=null&&deadline-System.nanoTime()>0)try{
                ControlObservation candidate=control.observeTerminal(reservation,observed,deadline);
                if(candidate!=null){same(observed,candidate.child(),"actual terminal control-plane participant");terminal=candidate;}
            }catch(RuntimeException observationFailure){failure.addSuppressed(observationFailure);}
            LaunchStart start=!dispatchEntered?LaunchStart.PROVED_UNSTARTED:process!=null?LaunchStart.START_OBSERVED:LaunchStart.START_UNKNOWN;
            LaunchOutcome outcome=!dispatchEntered?LaunchOutcome.PRESTART_REFUSED:terminal!=null&&terminal.complete()&&terminal.quiescent()?LaunchOutcome.FAILED_QUIESCENT:LaunchOutcome.INTERRUPTED_UNKNOWN;
            String diagnostic=failure instanceof AicException a?a.code():"E_ENFORCEMENT_UNAVAILABLE";
            throw new LaunchFailure(start,outcome,diagnostic,reservation,admission,observed,initial,terminal,receipt,failure);
        }
    }
    static List<String> argv(R8HostProviders.Installation installation){
        List<String> argv=new ArrayList<>();argv.add(installation.supervisorJava().path().toString());
        if(installation.facts().controlArchitecture()!=R8HostProviders.Architecture.RISCV64||R8HostProviders.rv64FfiSource(installation)!=null)
            argv.addAll(List.of("--add-modules","jdk.incubator.foreign","--enable-native-access=ALL-UNNAMED"));
        argv.addAll(List.of("-cp",installation.supervisorJar().path().toString(),ENTRY));return List.copyOf(argv);
    }
    private static ParentProcess observeParentController(R8HostProviders.Installation installation){
        ProcessHandle self=ProcessHandle.current();var info=self.info();Path command=actualCommand(info);
        verifyControllerJava(installation,command);
        try{same(installation.supervisorJar().path(),Path.of(R8GuardLauncher.class.getProtectionDomain().getCodeSource().getLocation().toURI()).toRealPath(),"controller same JAR");}
        catch(Exception e){throw unavailable("Actual controller JAR identity unavailable");}
        String generation=info.startInstant().orElseThrow(()->unavailable("Controller generation unavailable")).toString();
        String[] args=info.arguments().orElseThrow(()->unavailable("Actual controller argument identity unavailable"));
        return new ParentProcess(self.pid(),generation,command.toString(),sha(Json.bytes(List.of(args))));
    }
    private static void verifyControllerJava(R8HostProviders.Installation installation,Path command){
        if(command.equals(installation.supervisorJava().path()))verifyPin(installation.supervisorJava());
        else if(command.equals(installation.workerJava().path()))verifyPin(installation.workerJava());
        else throw unavailable("Controller executable outside pinned Java17 identities");
    }
    private static ChildPeer observeChild(Process child,R8HostProviders.Installation install,String nonce,long deadline){
        ProcessHandle h=child.toHandle();
        while(child.isAlive()){
            before(deadline);var info=h.info();if(info.command().isPresent()&&info.startInstant().isPresent()){
                same(install.supervisorJava().path(),actualCommand(info),"actual supervisor executable");
                same(ProcessHandle.current().pid(),h.parent().orElseThrow(()->unavailable("Actual child parent unavailable")).pid(),"supervisor parent");
                return new ChildPeer(h.pid(),info.startInstant().orElseThrow().toString(),install.supervisorJava().path(),install.supervisorJava().sha256(),install.supervisorJar().sha256(),nonce);
            }
            try{Thread.sleep(5);}catch(InterruptedException e){Thread.currentThread().interrupt();throw unavailable("Supervisor identity observation interrupted");}
        }
        throw unavailable("Supervisor exited before actual identity observed");
    }
    private static byte[] boundedExchange(Process child,byte[] body,long deadline){
        ExecutorService io=Executors.newSingleThreadExecutor(r->{Thread t=new Thread(r,"aic-guard-bootstrap-io");t.setDaemon(true);return t;});
        Future<byte[]> job=io.submit(()->{writeFrame(child.getOutputStream(),body);return readFrame(child.getInputStream());});
        try{return job.get(remaining(deadline),TimeUnit.NANOSECONDS);}
        catch(InterruptedException e){Thread.currentThread().interrupt();job.cancel(true);throw unavailable("Supervisor bootstrap interrupted");}
        catch(ExecutionException|TimeoutException e){job.cancel(true);throw unavailable("Supervisor bootstrap receipt unavailable");}
        finally{io.shutdownNow();}
    }
    private static final class StderrCapture{
        private final InputStream input;private final long cap;private final Runnable stop;
        private final ByteArrayOutputStream bytes=new ByteArrayOutputStream();private volatile boolean overflow;
        StderrCapture(InputStream input,long cap,Runnable stop){this.input=input;this.cap=cap;this.stop=stop;}
        void start(){Thread t=new Thread(this::drain,"aic-guard-supervisor-stderr");t.setDaemon(true);t.start();}
        private void drain(){byte[] chunk=new byte[8192];try{int n;while((n=input.read(chunk))!=-1){
            synchronized(bytes){int allowed=(int)Math.min(n,cap-bytes.size());if(allowed>0)bytes.write(chunk,0,allowed);if(allowed<n)overflow=true;}
            if(overflow){stop.run();return;}
        }}catch(IOException failure){stop.run();}}
        byte[] bytes(){synchronized(bytes){return bytes.toByteArray();}}
    }

    private static byte[] encodeBootstrap(Bootstrap b){
        List<Object> approvals=new ArrayList<>();for(ApprovalSource a:b.approvals())approvals.add(Json.obj("key",key(a.key()),"role",a.scopeRole(),
                "source",pin(a.source()),"source_identity",a.sourceIdentity(),"authorization_digest",a.authorizationDigest()));
        return boundedJson(Json.obj("schema",BOOTSTRAP,"host",b.selection().host().id,"target",b.selection().target()==null?"NONE":b.selection().target().id,
                "operation",b.selection().operation().name(),"installation",installation(b.installation()),"request",request(b.request()),"approvals",approvals,
                "bounds",bounds(b.bounds()),"control_admission",control(b.controlAdmission()),"parent",parent(b.parent()),"nonce",b.nonce()));
    }

    private static Map<String,Object> installation(R8HostProviders.Installation i){
        R8HostProviders.HostFacts f=i.facts();
        Map<String,Object> facts=Json.obj("os_build",f.actualOsBuild(),"os_version",f.osVersion(),"sdk_identity",f.sdkIdentity(),
                "vendor",f.supervisorVendor(),"version",f.supervisorVersion(),"native_arch",f.nativeArchitecture().name(),"control_arch",f.controlArchitecture().name());
        Map<String,Object> proofs=new LinkedHashMap<>();i.proofFiles().entrySet().stream().sorted(Map.Entry.comparingByKey())
                .forEach(e->proofs.put(e.getKey().name(),pin(e.getValue())));
        List<Object> programs=i.approvedPrograms().stream().map(p->(Object)Json.obj("role",p.role().name(),"file",pin(p.file()),
                "execution_path",p.executionPath().toString(),"architecture",p.architecture().name())).toList();
        Map<String,Object> facility;
        if(i.facilities() instanceof R8HostProviders.WindowsFacilities w)facility=Json.obj("kind","WINDOWS","kernel32",pin(w.kernel32()),"psapi",pin(w.psapi()),"advapi",pin(w.advapi()),
                "sid",w.appContainerSid(),"eligible_cpus",num(w.eligibleCpuCount()),"quota_cpus",num(w.cpuQuotaCpus()));
        else if(i.facilities() instanceof R8HostProviders.LinuxFacilities l)facility=Json.obj("kind","LINUX","systemd_run",pin(l.systemdRun()),"systemctl",pin(l.systemctl()),
                "cgroup_parent",l.cgroupParent().toString(),"parent_slice",l.parentSlice(),"isolation_root",l.isolationRoot().toString(),"sandbox_user",l.sandboxUser(),
                "worker_java_inside",l.workerJavaInside().toString(),"worker_jar_inside",l.workerJarInside().toString(),"worker_jar_image",pin(l.workerJarImage()),
                "quota_cpus",num(l.cpuQuotaCpus()),"compiler_tasks",num(l.compilerTaskLimit()),"supervisor_unit",l.supervisorUnit());
        else if(i.facilities() instanceof R8HostProviders.MacFacilities m)facility=Json.obj("kind","MACOS","sandbox_profile",pin(m.sandboxProfile()),
                "proc_info_header",pin(m.procInfoHeader()),"resource_header",pin(m.resourceHeader()),"spawn_header",pin(m.spawnHeader()),"event_header",pin(m.eventHeader()),
                "guard_root",m.guardControlRoot().toString(),"startup_va",num(m.startupVaBytes()));
        else throw unavailable("Unknown host facility");
        return Json.obj("facts",facts,"supervisor_java",pin(i.supervisorJava()),"supervisor_jar",pin(i.supervisorJar()),"worker_java",pin(i.workerJava()),
                "worker_release",pin(i.workerJdkRelease()),"working_root",i.workingRoot().toString(),"facility",facility,"proof_files",proofs,"programs",programs,
                "environment_hashes",hashes(i.approvedEnvironment()),"control_approval",key(i.controlApproval()));
    }
    private static Map<String,Object> request(RunRequest r){return Json.obj("task_id",r.taskId(),"revision",num(r.revision()),"run_id",r.runId(),"subject",r.subject(),
            "purpose",r.purpose(),"actions",r.actions().stream().map(Enum::name).sorted().toList(),"authorization",pin(r.authorization()),
            "resources",pin(r.resources()),"evidence_root",r.evidenceRoot().toString(),"worker_launch",worker(r.workerLaunch()));}
    private static Map<String,Object> worker(R8HostProviders.Launch l){
        Object mac=R8GuardChannel.na("Non-Darwin scope");
        if(l.macIsolation()!=null){R8MacGuard.HostIsolation m=l.macIsolation();mac=R8GuardChannel.known(Json.obj("os_version",m.osVersion(),"sdk_identity",m.sdkIdentity(),
                "approved_root",m.approvedRoot().toString(),"sandbox_sha256",m.sandboxSha256(),"executable_sha256",m.executableSha256(),"actual_evidence_refs",m.actualEvidenceRefs()));}
        return Json.obj("run_id",l.runId(),"operation_id",l.operationId(),"kind",l.kind().name(),"domain",l.domain().name(),"executable",pin(l.executable()),
                "execution_path",l.executionPath().toString(),"architecture",l.processArchitecture().name(),"arguments",l.arguments(),"working_directory",l.workingDirectory().toString(),
                "stdin",l.stdin()==null?R8GuardChannel.na("Private worker channel"):R8GuardChannel.known(l.stdin().toString()),"stdout",l.stdout().toString(),"stderr",l.stderr().toString(),
                "environment_hashes",hashes(l.environment()),"approved_root",l.approvedRoot().toString(),"effects",l.effects().stream().sorted().toList(),
                "wall_ms",num(l.wallMs()),"cpu_ms",num(l.cpuMs()),"rss_bytes",num(l.rssBytes()),"process_limit",num(l.processLimit()),"output_limit",num(l.outputLimit()),"mac_isolation",mac);
    }
    static Map<String,Object> nativeLaunchProposal(R8HostProviders.Launch launch){
        if(!Set.of(R8HostProviders.LaunchKind.LINK_TOOL,R8HostProviders.LaunchKind.SIGN_TOOL,R8HostProviders.LaunchKind.NATIVE_ARTIFACT).contains(launch.kind()))throw unavailable("Native action proposal has an unsupported launch role");return worker(launch);
    }
    private static Map<String,Object> pin(R8HostProviders.PinnedFile p){return Json.obj("path",p.path().toString(),"sha256",p.sha256(),"size_bytes",num(p.sizeBytes()));}
    private static Map<String,Object> key(R8Policy.ApprovalKey k){return Json.obj("record_id",k.recordId(),"digest",k.digest(),"authority",k.authority(),"purpose",k.purpose());}
    private static Map<String,Object> bounds(Bounds b){return Json.obj("requests",num(b.maximumRequests()),"in_bytes",num(b.maximumInboundBytes()),"out_bytes",num(b.maximumOutboundBytes()),"stderr_bytes",num(b.maximumStderrBytes()));}
    private static Map<String,Object> parent(ParentProcess p){return Json.obj("pid",num(p.pid()),"generation",p.generation(),"command",p.commandPath(),"arguments_sha256",p.argumentDigest());}
    private static Map<String,Object> control(ControlAdmission c){return Json.obj("run_id",c.runId(),"reservation",c.reservation().wire(),"domain",c.actualDomain().wire(),
            "measurement",c.measurement().wire(),"stop",c.independentStop().wire(),"processes",num(c.reservedProcessIdentities()),"children",num(c.reservedChildStarts()),
            "cpu_ms",num(c.cpuMs()),"rss_bytes",num(c.rssBytes()),"wall_ms",num(c.wallMs()));}
    private static Map<String,Object> hashes(Map<String,String> env){Map<String,Object> out=new LinkedHashMap<>();env.entrySet().stream().sorted(Map.Entry.comparingByKey()).forEach(e->out.put(e.getKey(),sha(e.getValue().getBytes(java.nio.charset.StandardCharsets.UTF_8))));return out;}

    private static BootstrapClaim decodeClaim(byte[] bytes){
        Map<String,Object> m=fields(Json.parse(bytes),"schema","host","target","operation","installation","request","approvals","bounds","control_admission","parent","nonce");
        same(BOOTSTRAP,str(m,"schema"),"bootstrap version");
        R8Product.Host host=R8Product.Host.from(str(m,"host"));same(R8Product.Host.current(),host,"actual bootstrap host");
        String target=str(m,"target");R8Product.Target t="NONE".equals(target)?null:R8Product.Target.from(target);
        R8HostProviders.Installation i=decodeInstallation(m.get("installation"));
        List<ApprovalSource> approvals=new ArrayList<>();Set<List<Object>> seen=new HashSet<>();
        for(Object value:Json.array(m.get("approvals"))){
            Map<String,Object> a=fields(value,"key","role","source","source_identity","authorization_digest");
            ApprovalSource source=new ApprovalSource(decodeKey(a.get("key")),str(a,"role"),decodePin(a.get("source")),str(a,"source_identity"),str(a,"authorization_digest"));
            if(!seen.add(List.of(source.key(),source.scopeRole())))throw unavailable("Duplicate approval locator");approvals.add(source);
        }
        String nonce=str(m,"nonce");if(!nonce.matches("[0-9a-f]{64}"))throw unavailable("Malformed bootstrap nonce");
        return new BootstrapClaim(host,t,R8Product.Operation.valueOf(str(m,"operation")),i,decodeRequest(m.get("request"),i.approvedEnvironment()),List.copyOf(approvals),
                decodeBounds(m.get("bounds")),decodeControl(m.get("control_admission")),decodeParent(m.get("parent")),nonce);
    }
    static R8HostProviders.Installation decodeInstallation(Object value){
        Map<String,Object> i=fields(value,"facts","supervisor_java","supervisor_jar","worker_java","worker_release","working_root","facility","proof_files","programs","environment_hashes","control_approval");
        Map<String,Object> f=fields(i.get("facts"),"os_build","os_version","sdk_identity","vendor","version","native_arch","control_arch");
        R8HostProviders.HostFacts facts=new R8HostProviders.HostFacts(str(f,"os_build"),str(f,"os_version"),str(f,"sdk_identity"),str(f,"vendor"),str(f,"version"),arch(f,"native_arch"),arch(f,"control_arch"));
        Map<R8HostProviders.ProofRole,R8HostProviders.PinnedFile> proofs=new EnumMap<>(R8HostProviders.ProofRole.class);
        Json.object(i.get("proof_files")).forEach((k,v)->proofs.put(R8HostProviders.ProofRole.valueOf(k),decodePin(v)));
        List<R8HostProviders.ApprovedProgram> programs=new ArrayList<>();for(Object v:Json.array(i.get("programs"))){
            Map<String,Object> p=fields(v,"role","file","execution_path","architecture");
            programs.add(new R8HostProviders.ApprovedProgram(R8HostProviders.ProgramRole.valueOf(str(p,"role")),decodePin(p.get("file")),path(p,"execution_path"),arch(p,"architecture")));
        }
        Map<String,String> env=decodeEnv(i.get("environment_hashes"),System.getenv());
        same(env.size(),System.getenv().size(),"explicit supervisor environment extent");
        return new R8HostProviders.Installation(facts,decodePin(i.get("supervisor_java")),decodePin(i.get("supervisor_jar")),decodePin(i.get("worker_java")),decodePin(i.get("worker_release")),
                path(i,"working_root"),decodeFacility(i.get("facility")),proofs,programs,env,decodeKey(i.get("control_approval")));
    }
    private static R8HostProviders.Facilities decodeFacility(Object value){
        Map<String,Object> f=Json.object(value);return switch(str(f,"kind")){
            case "WINDOWS"->{fields(f,"kind","kernel32","psapi","advapi","sid","eligible_cpus","quota_cpus");yield new R8HostProviders.WindowsFacilities(decodePin(f.get("kernel32")),decodePin(f.get("psapi")),decodePin(f.get("advapi")),str(f,"sid"),integer(f,"eligible_cpus"),integer(f,"quota_cpus"));}
            case "LINUX"->{fields(f,"kind","systemd_run","systemctl","cgroup_parent","parent_slice","isolation_root","sandbox_user","worker_java_inside","worker_jar_inside","worker_jar_image","quota_cpus","compiler_tasks","supervisor_unit");yield new R8HostProviders.LinuxFacilities(decodePin(f.get("systemd_run")),decodePin(f.get("systemctl")),path(f,"cgroup_parent"),str(f,"parent_slice"),path(f,"isolation_root"),str(f,"sandbox_user"),path(f,"worker_java_inside"),path(f,"worker_jar_inside"),decodePin(f.get("worker_jar_image")),integer(f,"quota_cpus"),integer(f,"compiler_tasks"),str(f,"supervisor_unit"));}
            case "MACOS"->{fields(f,"kind","sandbox_profile","proc_info_header","resource_header","spawn_header","event_header","guard_root","startup_va");yield new R8HostProviders.MacFacilities(decodePin(f.get("sandbox_profile")),decodePin(f.get("proc_info_header")),decodePin(f.get("resource_header")),decodePin(f.get("spawn_header")),decodePin(f.get("event_header")),path(f,"guard_root"),decimal(f,"startup_va"));}
            default->throw unavailable("Unknown private host facility");
        };
    }
    private static RunRequest decodeRequest(Object value,Map<String,String> approvedEnv){
        Map<String,Object> r=fields(value,"task_id","revision","run_id","subject","purpose","actions","authorization","resources","evidence_root","worker_launch");
        Set<R8Policy.Action> actions=new HashSet<>();for(String name:strings(r.get("actions")))if(!actions.add(R8Policy.Action.valueOf(name)))throw unavailable("Duplicate action");
        return new RunRequest(str(r,"task_id"),decimal(r,"revision"),str(r,"run_id"),str(r,"subject"),str(r,"purpose"),actions,decodePin(r.get("authorization")),decodePin(r.get("resources")),path(r,"evidence_root"),decodeWorker(r.get("worker_launch"),approvedEnv));
    }
    private static R8HostProviders.Launch decodeWorker(Object value,Map<String,String> approvedEnv){
        Map<String,Object> w=fields(value,"run_id","operation_id","kind","domain","executable","execution_path","architecture","arguments","working_directory","stdin","stdout","stderr","environment_hashes","approved_root","effects","wall_ms","cpu_ms","rss_bytes","process_limit","output_limit","mac_isolation");
        Object mac=option(w.get("mac_isolation"));R8MacGuard.HostIsolation isolation=null;
        if(mac!=null){Map<String,Object> m=fields(mac,"os_version","sdk_identity","approved_root","sandbox_sha256","executable_sha256","actual_evidence_refs");
            Map<String,String> refs=new LinkedHashMap<>();Json.object(m.get("actual_evidence_refs")).forEach((k,v)->refs.put(k,Json.text(v)));
            isolation=new R8MacGuard.HostIsolation(str(m,"os_version"),str(m,"sdk_identity"),path(m,"approved_root"),str(m,"sandbox_sha256"),str(m,"executable_sha256"),refs);
        }
        Object stdin=option(w.get("stdin"));List<String> effects=strings(w.get("effects"));Set<String> effectSet=Set.copyOf(effects);same(effects.size(),effectSet.size(),"effect set extent");
        return new R8HostProviders.Launch(str(w,"run_id"),str(w,"operation_id"),R8HostProviders.LaunchKind.valueOf(str(w,"kind")),R8ExecutionGuard.Domain.valueOf(str(w,"domain")),
                decodePin(w.get("executable")),path(w,"execution_path"),arch(w,"architecture"),strings(w.get("arguments")),path(w,"working_directory"),
                stdin==null?null:exact(Path.of(Json.text(stdin))),path(w,"stdout"),path(w,"stderr"),decodeEnv(w.get("environment_hashes"),approvedEnv),path(w,"approved_root"),effectSet,
                decimal(w,"wall_ms"),decimal(w,"cpu_ms"),decimal(w,"rss_bytes"),integer(w,"process_limit"),decimal(w,"output_limit"),isolation);
    }
    static R8HostProviders.Launch decodeNativeLaunchProposal(Object value,Map<String,String> approvedEnvironment){
        R8HostProviders.Launch launch=decodeWorker(value,approvedEnvironment);if(!Set.of(R8HostProviders.LaunchKind.LINK_TOOL,R8HostProviders.LaunchKind.SIGN_TOOL,R8HostProviders.LaunchKind.NATIVE_ARTIFACT).contains(launch.kind()))throw unavailable("Native action proposal has an unsupported launch role");return launch;
    }
    private static Object option(Object value){
        Map<String,Object> m=Json.object(value);
        return switch(str(m,"state")){
            case "KNOWN"->{fields(m,"state","value");yield Objects.requireNonNull(m.get("value"));}
            case "NOT_APPLICABLE"->{fields(m,"state","reason");required(str(m,"reason"));yield null;}
            default->throw unavailable("Unexpected bootstrap option state");
        };
    }
    private static Map<String,String> decodeEnv(Object value,Map<String,String> actual){
        Map<String,String> env=new LinkedHashMap<>();Json.object(value).forEach((k,v)->{
            String text=actual.get(k);if(text==null)throw unavailable("Approved environment entry unavailable");
            same(Json.text(v),sha(text.getBytes(java.nio.charset.StandardCharsets.UTF_8)),"explicit environment entry");env.put(k,text);
        });return Map.copyOf(env);
    }
    private static R8HostProviders.PinnedFile decodePin(Object value){Map<String,Object> p=fields(value,"path","sha256","size_bytes");return new R8HostProviders.PinnedFile(path(p,"path"),str(p,"sha256"),decimal(p,"size_bytes"));}
    private static R8Policy.ApprovalKey decodeKey(Object value){Map<String,Object> k=fields(value,"record_id","digest","authority","purpose");return new R8Policy.ApprovalKey(str(k,"record_id"),str(k,"digest"),str(k,"authority"),str(k,"purpose"));}
    private static Bounds decodeBounds(Object value){Map<String,Object> b=fields(value,"requests","in_bytes","out_bytes","stderr_bytes");return new Bounds(decimal(b,"requests"),decimal(b,"in_bytes"),decimal(b,"out_bytes"),decimal(b,"stderr_bytes"));}
    private static ParentProcess decodeParent(Object value){Map<String,Object> p=fields(value,"pid","generation","command","arguments_sha256");return new ParentProcess(decimal(p,"pid"),str(p,"generation"),str(p,"command"),str(p,"arguments_sha256"));}
    private static ControlAdmission decodeControl(Object value){Map<String,Object> c=fields(value,"run_id","reservation","domain","measurement","stop","processes","children","cpu_ms","rss_bytes","wall_ms");return new ControlAdmission(str(c,"run_id"),R8GuardChannel.Ref.read(c.get("reservation")),R8GuardChannel.Ref.read(c.get("domain")),R8GuardChannel.Ref.read(c.get("measurement")),R8GuardChannel.Ref.read(c.get("stop")),integer(c,"processes"),integer(c,"children"),decimal(c,"cpu_ms"),decimal(c,"rss_bytes"),decimal(c,"wall_ms"));}

    static void serveVerified(String[] args,ChildAssembler assembler)throws IOException{
        if(args.length!=0)throw unavailable("Private guard supervisor does not accept public arguments");Objects.requireNonNull(assembler);
        // The launcher has a distinct bounded bootstrap frame; subsequent bytes are GuardChannel/1 only.
        BootstrapClaim claim=decodeClaim(readFrame(System.in));
        same(claim.request().runId(),claim.controlAdmission().runId(),"control-plane run");
        ChildPeer actual=verifyChildContext(claim);
        R8Policy.ApprovalResolver independent=Objects.requireNonNull(assembler.authenticateInheritedPeer(claim,actual));
        // Only after the product-owned assembler has independently established the private peer and
        // approved control-domain binding may we reacquire pinned request inputs.
        byte[] auth=readPinnedMetadata(claim.request().authorization());
        R8HostProviders.Selection select=new R8HostProviders.Selection(claim.host(),claim.target(),claim.operation(),auth);
        R8Policy.ApprovalResolver resolver=(key,authorization,role)->{
            same(sha(auth),sha(authorization),"reacquired authorization identity");
            ApprovalSource locator=claim.approvals().stream().filter(a->a.key().equals(key)&&a.scopeRole().equals(role)).findFirst()
                    .orElseThrow(()->unavailable("Actual approval locator absent"));
            R8Policy.ApprovalEvidence value=resolveActual(independent,key,authorization,role);
            same(locator.sourceIdentity(),value.sourceIdentity(),"independently reacquired approval source");
            same(locator.authorizationDigest(),value.authorizationDigest(),"reacquired approval authorization");
            same(locator.sourceIdentity(),R8FileIdentity.identity(locator.source().path()),"actual independently reacquired locator identity");
            byte[] locatorBytes=R8FileIdentity.read(locator.source().path(),Math.min(locator.source().sizeBytes(),METADATA_LIMIT));
            same(locator.source().sizeBytes(),(long)locatorBytes.length,"reacquired approval file extent");
            same(sha(locatorBytes),sha(value.bytes()),"reacquired approval file content");
            return value;
        };
        resolveActual(resolver,claim.installation().controlApproval(),auth,R8HostProviders.controlApprovalRole(select,claim.installation()));
        Bootstrap bootstrap=new Bootstrap(select,claim.installation(),claim.request(),claim.approvals(),claim.bounds(),claim.controlAdmission(),claim.parent(),claim.nonce());
        R8GuardChannel.Transport pipe=new R8GuardChannel.Transport(System.in,System.out,()->{try{System.out.flush();System.out.close();}finally{System.in.close();}});
        assembler.serve(new VerifiedBootstrap(bootstrap,resolver,actual),pipe);
    }
    private static ChildPeer verifyChildContext(BootstrapClaim claim){
        R8HostProviders.Installation i=claim.installation();ParentProcess expected=claim.parent();
        ProcessHandle self=ProcessHandle.current(),parent=self.parent().orElseThrow(()->unavailable("Inherited controller unavailable"));
        var p=parent.info();same(expected.pid(),parent.pid(),"actual controller pid");
        same(expected.generation(),p.startInstant().orElseThrow(()->unavailable("Actual controller generation unavailable")).toString(),"controller generation");
        Path parentCommand=actualCommand(p);same(expected.commandPath(),parentCommand.toString(),"actual controller command");verifyControllerJava(i,parentCommand);
        String[] args=p.arguments().orElseThrow(()->unavailable("Actual controller argument identity unavailable"));
        same(expected.argumentDigest(),sha(Json.bytes(List.of(args))),"actual controller arguments");
        var selfInfo=self.info();same(i.supervisorJava().path(),actualCommand(selfInfo),"supervisor executable");verifyPin(i.supervisorJava());verifyPin(i.supervisorJar());
        try{same(i.supervisorJar().path(),Path.of(R8GuardLauncher.class.getProtectionDomain().getCodeSource().getLocation().toURI()).toRealPath(),"actual supervisor code source");}
        catch(Exception e){throw unavailable("Actual supervisor JAR identity unavailable");}
        String[] actualArgs=selfInfo.arguments().orElseThrow(()->unavailable("Actual supervisor arguments unavailable"));
        List<String> expectedArgs=argv(i);same(expectedArgs.subList(1,expectedArgs.size()),List.of(actualArgs),"exact private supervisor argv");
        return new ChildPeer(self.pid(),selfInfo.startInstant().orElseThrow(()->unavailable("Actual supervisor generation unavailable")).toString(),i.supervisorJava().path(),i.supervisorJava().sha256(),i.supervisorJar().sha256(),claim.nonce());
    }

    static void writeReady(R8GuardChannel.Transport transport,VerifiedBootstrap verified,String channelIdentity,
                           R8GuardChannel.Scope scope,R8GuardChannel.Ref actualProviderIdentity,
                           R8GuardChannel.Ref deadlineAuthorization,R8GuardChannel.Ref privateRoot,Path metadataRoot,R8GuardChannel.Ref operationPlan,R8GuardChannel.Ref domainPlan,R8GuardChannel.Ref measurementPlan)throws IOException{
        ReadyInfo ready=new ReadyInfo(verified.child(),channelIdentity,scope.providerProfile(),actualProviderIdentity,verified.bootstrap().bounds(),scope,deadlineAuthorization,privateRoot,metadataRoot,operationPlan,domainPlan,measurementPlan);
        ChildPeer child=ready.child();Map<String,Object> wire=Json.obj("schema",READY,"identity",verified.bootstrap().request().identity(),
                "child",Json.obj("pid",num(child.pid()),"generation",child.generation(),"java",child.javaExecutable().toString(),"java_sha256",child.javaSha256(),"jar_sha256",child.jarSha256(),"nonce",child.nonce()),
                "channel_identity",ready.channelIdentity(),"provider_profile",ready.providerProfile().wire(),"actual_provider_identity",ready.actualProviderIdentity().wire(),"bounds",bounds(ready.bounds()),
                "controller_scope",Json.obj("identity",scope.identity(),"channel_kind",scope.kind().name(),"provider_profile",scope.providerProfile().wire(),"authorization",scope.authorization().wire(),"resource_profile",scope.resourceProfile().wire(),"host_profile",scope.hostProfile().wire()),
                "deadline_authorization",deadlineAuthorization.wire(),"private_root",privateRoot.wire(),"metadata_root",metadataRoot.toString(),"operation_plan",operationPlan.wire(),"domain_plan",domainPlan.wire(),"measurement_plan",measurementPlan.wire());
        writeFrame(transport.output(),boundedJson(wire));
    }
    private static ReadyInfo decodeReady(byte[] bytes,Bootstrap bootstrap,ChildPeer actual){
        Map<String,Object> r=fields(Json.parse(bytes),"schema","identity","child","channel_identity","provider_profile","actual_provider_identity","bounds","controller_scope","deadline_authorization","private_root","metadata_root","operation_plan","domain_plan","measurement_plan");
        same(READY,str(r,"schema"),"supervisor receipt version");same(bootstrap.request().identity(),r.get("identity"),"supervisor run identity");
        Map<String,Object> c=fields(r.get("child"),"pid","generation","java","java_sha256","jar_sha256","nonce");
        ChildPeer child=new ChildPeer(decimal(c,"pid"),str(c,"generation"),path(c,"java"),str(c,"java_sha256"),str(c,"jar_sha256"),str(c,"nonce"));
        same(actual,child,"actual supervisor identity");Bounds bounds=decodeBounds(r.get("bounds"));same(bootstrap.bounds(),bounds,"approved channel budget");
        Map<String,Object> s=fields(r.get("controller_scope"),"identity","channel_kind","provider_profile","authorization","resource_profile","host_profile");
        same(bootstrap.request().identity(),s.get("identity"),"controller scope run identity");
        R8GuardChannel.Scope scope=new R8GuardChannel.Scope(Json.object(s.get("identity")),R8GuardChannel.Kind.valueOf(str(s,"channel_kind")),R8GuardChannel.Ref.read(s.get("provider_profile")),R8GuardChannel.Ref.read(s.get("authorization")),R8GuardChannel.Ref.read(s.get("resource_profile")),R8GuardChannel.Ref.read(s.get("host_profile")),null);
        same(bootstrap.request().authorization().sha256(),scope.authorization().sha256(),"actual registered authorization SHA");same(bootstrap.request().authorization().sizeBytes(),scope.authorization().sizeBytes(),"actual registered authorization extent");
        same(bootstrap.request().resources().sha256(),scope.resourceProfile().sha256(),"actual registered resource SHA");same(bootstrap.request().resources().sizeBytes(),scope.resourceProfile().sizeBytes(),"actual registered resource extent");
        byte[] host=R8Product.current().asset("DP01_ProfileRegistry.json");same(sha(host),scope.hostProfile().sha256(),"actual registered host profile SHA");same((long)host.length,scope.hostProfile().sizeBytes(),"actual registered host profile extent");
        // The controller's GuardChannel Authority verifies actual retained references and observes HELLO before accepting the session.
        return new ReadyInfo(child,str(r,"channel_identity"),R8GuardChannel.Ref.read(r.get("provider_profile")),R8GuardChannel.Ref.read(r.get("actual_provider_identity")),bounds,scope,R8GuardChannel.Ref.read(r.get("deadline_authorization")),R8GuardChannel.Ref.read(r.get("private_root")),path(r,"metadata_root"),R8GuardChannel.Ref.read(r.get("operation_plan")),R8GuardChannel.Ref.read(r.get("domain_plan")),R8GuardChannel.Ref.read(r.get("measurement_plan")));
    }
    private static byte[] boundedJson(Object value){return Json.boundedBytes(value,FRAME_LIMIT);}
    private static byte[] readFrame(InputStream in)throws IOException{
        byte[] prefix=in.readNBytes(4);if(prefix.length!=4)throw new EOFException("Incomplete private bootstrap frame length");
        int n=java.nio.ByteBuffer.wrap(prefix).getInt();if(n<1||n>FRAME_LIMIT)throw new IOException("Private bootstrap frame extent invalid");
        byte[] body=in.readNBytes(n);if(body.length!=n)throw new EOFException("Incomplete private bootstrap frame");return body;
    }
    private static void writeFrame(OutputStream out,byte[] bytes)throws IOException{
        if(bytes.length<1||bytes.length>FRAME_LIMIT)throw new IOException("Private bootstrap frame extent invalid");
        out.write(java.nio.ByteBuffer.allocate(4).putInt(bytes.length).array());out.write(bytes);out.flush();
    }
    private static R8Policy.ApprovalEvidence resolveActual(R8Policy.ApprovalResolver resolver,R8Policy.ApprovalKey key,byte[] auth,String role){
        R8Policy.ApprovalEvidence value=Objects.requireNonNull(resolver.resolve(key,auth.clone(),role));
        required(value.sourceIdentity());same(key.digest(),sha(value.bytes()),"actual approval digest");same(sha(auth),value.authorizationDigest(),"actual authorization digest");same(role,value.scopeRole(),"actual approval role");return value;
    }
    private static Path actualCommand(ProcessHandle.Info info){
        String command=info.command().orElseThrow(()->unavailable("Actual process executable unavailable"));
        try{return Path.of(command).toRealPath();}catch(IOException e){throw unavailable("Actual process executable unresolved");}
    }
    private static Path exact(Path path){if(path==null||!path.isAbsolute()||!path.equals(path.normalize()))throw unavailable("Exact local absolute path required");return path;}
    private static void directory(Path path){try{exact(path);if(!Files.isDirectory(path,NOFOLLOW)||!path.equals(path.toRealPath()))throw unavailable("Actual working directory identity unavailable");}catch(IOException e){throw unavailable("Actual working directory unavailable");}}
    private static void verifyPin(R8HostProviders.PinnedFile pin){readPin(pin,false);}
    static byte[] readPinnedMetadata(R8HostProviders.PinnedFile pin){if(pin.sizeBytes()>METADATA_LIMIT)throw unavailable("Pinned private metadata extent exceeded");return readPin(pin,true);}
    private static byte[] readPin(R8HostProviders.PinnedFile pin,boolean retain){
        try{
            Path p=exact(pin.path());BasicFileAttributes before=Files.readAttributes(p,BasicFileAttributes.class,NOFOLLOW);
            if(!before.isRegularFile()||before.isOther()||before.isSymbolicLink()||!p.equals(p.toRealPath())||before.size()!=pin.sizeBytes())throw unavailable("File pin identity mismatch");
            MessageDigest md=MessageDigest.getInstance("SHA-256");ByteArrayOutputStream buf=retain?new ByteArrayOutputStream((int)Math.min(pin.sizeBytes(),8192)):null;long count=0;
            try(InputStream in=Files.newInputStream(p,NOFOLLOW)){byte[] chunk=new byte[65536];int n;while((n=in.read(chunk))!=-1){if(n<=0)throw unavailable("Pinned read stalled");count=Math.addExact(count,n);if(count>pin.sizeBytes())throw unavailable("Pinned extent changed");md.update(chunk,0,n);if(buf!=null)buf.write(chunk,0,n);}}
            BasicFileAttributes after=Files.readAttributes(p,BasicFileAttributes.class,NOFOLLOW);
            if(count!=pin.sizeBytes()||!pin.sha256().equals(HexFormat.of().formatHex(md.digest()))||before.size()!=after.size()||!Objects.equals(before.fileKey(),after.fileKey())||!before.lastModifiedTime().equals(after.lastModifiedTime())||!p.equals(p.toRealPath())||!after.isRegularFile())throw unavailable("File pin changed");
            return buf==null?null:buf.toByteArray();
        }catch(IOException|NoSuchAlgorithmException e){throw unavailable("Pinned file unavailable");}
    }
    private static Map<String,Object> fields(Object value,String... fields){Map<String,Object> m=Json.object(value);if(!m.keySet().equals(Set.of(fields)))throw unavailable("Private bootstrap record field mismatch");return m;}
    private static List<String> strings(Object value){return Json.array(value).stream().map(Json::text).toList();}
    private static String str(Map<String,Object> value,String key){return Json.text(value.get(key));}
    private static Path path(Map<String,Object> value,String key){return exact(Path.of(str(value,key)));}
    private static R8HostProviders.Architecture arch(Map<String,Object> m,String k){return R8HostProviders.Architecture.valueOf(str(m,k));}
    private static long decimal(Map<String,Object> value,String key){return R8Budget.unsigned(value.get(key));}
    private static int integer(Map<String,Object> value,String key){long n=decimal(value,key);if(n>Integer.MAX_VALUE)throw unavailable("Private bootstrap integer range");return (int)n;}
    private static String num(long n){if(n<0)throw unavailable("Negative private bootstrap quantity");return Long.toString(n);}
    private static String sha(byte[] bytes){return Archive.sha256(bytes);}
    private static void same(Object expected,Object actual,String context){if(!Objects.equals(expected,actual))throw unavailable("Mismatch in "+context);}
    private static void required(String value){if(value==null||value.isBlank())throw unavailable("Missing private identity");}
    private static void before(long deadline){remaining(deadline);}
    private static long remaining(long deadline){long remaining=deadline-System.nanoTime();if(remaining<=0)throw new AicException("E_DEADLINE","Private supervisor deadline expired");return remaining;}
    private static AicException unavailable(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}

    private R8GuardLauncher(){}
}
