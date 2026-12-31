package aic;

import aic.R8ExecutionGuard.GuardFailure;
import aic.R8ExecutionGuard.Domain;
import aic.R8ExecutionGuard.Preflight;
import aic.R8ExecutionGuard.Provider;
import aic.R8ExecutionGuard.Sample;
import aic.R8ExecutionGuard.Session;
import aic.R8ExecutionGuard.Spec;
import aic.R8ExecutionGuard.Stop;
import aic.R8ExecutionGuard.WholeRun;

import java.io.IOException;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/** DP20 Linux cgroup-v2 provider, using an approved transient service manager. */
final class R8LinuxGuard implements Provider {
    private static final Path CGROUP = Path.of("/sys/fs/cgroup");
    private static final Path PROC = Path.of("/proc");
    private static final int MAX_CONTROL_BYTES = 262_144;
    private final Map<String, RunDomain> runs = new LinkedHashMap<>();

    private record Config(Path runTool, Path ctl, Path parent, String slice, Path isolation,
                          String user, Path java, Path jar, int cpus, int compilerTasks, Path root,
                          boolean nativeGate, String supervisorUnit,R8PosixBrokerBinding.Admission broker,
                          boolean managerLifetimeBound,Map<String,Object> independentLifetime,
                          R8LinuxManagerChannel manager,R8ProtectedActorAuthority actors) {}

    private static final class RunDomain {
        final Path parent;
        final Object key;
        final long initialCpuNs;
        final long initialBootNs;
        final boolean nativeClock;
        final R8LinuxManagerChannel manager;
        final R8ProtectedActorAuthority actors;
        volatile long peakRssBytes;
        volatile boolean known = true;
        volatile boolean violation;
        boolean finalized;
        record ActiveLeaf(Domain domain,boolean armed){}
        final Map<String,ActiveLeaf> activeUnits=new LinkedHashMap<>();
        final Map<String,R8PosixBrokerBinding.Armed> brokers=new LinkedHashMap<>();
        final List<Map<String,Object>> actorObservations=new ArrayList<>();
        final Map<Domain,Long> retiredCpu=new java.util.EnumMap<>(Domain.class);
        final Map<Domain,Long> groupStart=new java.util.EnumMap<>(Domain.class);
        final Set<String> operationIds=new LinkedHashSet<>();
        int operations;
        RunDomain(Path parent,boolean nativeClock,R8LinuxManagerChannel manager,R8ProtectedActorAuthority actors) throws Exception {
            this.parent = parent;
            this.nativeClock=nativeClock;
            this.manager=manager;
            this.actors=actors;
            key = Files.readAttributes(parent, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).fileKey();
            require(key != null, "parent identity unavailable");
            initialCpuNs = Math.multiplyExact(counters(parent.resolve("cpu.stat")).get("usage_usec"), 1000);
            initialBootNs=R8LinuxTime.now(nativeClock);
        }
        void identity() throws IOException {
            require(key.equals(Files.readAttributes(parent, BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS).fileKey()), "whole-run parent identity changed");
        }
        synchronized void register(String unit,Spec spec) throws Exception {
            require(!finalized&&known&&!violation&&operationIds.add(spec.operationId())&&!activeUnits.containsKey(unit),
                    "duplicate or closed run operation");
            activeUnits.put(unit,new ActiveLeaf(spec.domain(),false));
            if(!groupStart.containsKey(spec.domain()))groupStart.put(spec.domain(),R8LinuxTime.now(nativeClock));
            operations++;
        }
        synchronized void armed(String unit) throws IOException {
            ActiveLeaf leaf=activeUnits.get(unit);
            require(leaf!=null&&!leaf.armed,"unexpected leaf activation");
            activeUnits.put(unit,new ActiveLeaf(leaf.domain,true));
        }
        synchronized void finished(String unit,boolean complete,long finalCpuNs) {
            ActiveLeaf leaf=activeUnits.remove(unit);known&=complete;
            brokers.remove(unit);
            if(leaf!=null&&complete)retiredCpu.merge(leaf.domain,finalCpuNs,Math::addExact);
        }
        synchronized boolean active(){return !activeUnits.isEmpty();}
        synchronized void bindBroker(String unit,R8PosixBrokerBinding.Armed broker)throws GuardFailure{
            if(violation)throw new GuardFailure("E_GUARD_BLOCKED","whole-run admission already closed",false);
            if(broker!=null)brokers.put(unit,broker);
        }
        synchronized void observePeak(long rss){peakRssBytes=Math.max(peakRssBytes,rss);}
        synchronized void actorObservation(Map<String,Object> actual){actorObservations.add(Map.copyOf(actual));}
        synchronized List<Map<String,Object>> actorObservations(){return List.copyOf(actorObservations);}
        synchronized Map<Long,Domain> census() throws IOException {
            identity();
            Map<Long,Domain> observed=new LinkedHashMap<>();
            try(var stream=Files.walk(parent)) {
                for(Path p:stream.filter(q->Files.isDirectory(q,LinkOption.NOFOLLOW_LINKS)).toList()) {
                    for(String line:read(p.resolve("cgroup.procs")).split("\\n")) {
                        if(line.isBlank())continue;
                        require(!p.equals(parent),"unscoped process in parent domain");
                        String unit=parent.relativize(p).getName(0).toString();
                        ActiveLeaf leaf=activeUnits.get(unit);
                        require(leaf!=null,"unadmitted whole-run process group "+unit);
                        require(observed.put(Long.parseLong(line.trim()),leaf.domain)==null,"duplicate whole-run member");
                    }
                }
            }
            return observed;
        }
        synchronized Map<Domain,Long> groupCpu() throws IOException {
            Map<Domain,Long> result=new java.util.EnumMap<>(Domain.class);
            result.putAll(retiredCpu);
            for(var e:activeUnits.entrySet()){
                Path leaf=parent.resolve(e.getKey());
                if(!Files.exists(leaf,LinkOption.NOFOLLOW_LINKS)){
                    require(!e.getValue().armed,"active cgroup CPU observation lost");continue;
                }
                long cpu=Math.multiplyExact(counters(leaf.resolve("cpu.stat")).get("usage_usec"),1000L);
                result.merge(e.getValue().domain,cpu,Math::addExact);
            }
            return result;
        }
        synchronized long groupWall(Domain domain,long now) {
            return R8LinuxTime.elapsedUpper(nativeClock,groupStart.get(domain),now);
        }
        synchronized void stopForWholeViolation() throws IOException {
            if(violation)return;
            violation=true;identity();
            for(R8PosixBrokerBinding.Armed broker:brokers.values())
                try{broker.closeAdmissions();}catch(GuardFailure|RuntimeException e){known=false;}
            Files.writeString(parent.resolve("cgroup.kill"),"1",StandardCharsets.UTF_8);
        }
    }
    private synchronized RunDomain runningDomain(String id){return runs.get(id);}
    private synchronized RunDomain begin(Spec spec, Config c) throws Exception {
        RunDomain domain = runs.get(spec.runId());
        if (domain == null) {
            domain = new RunDomain(c.parent,c.nativeGate,c.manager,c.actors);
            runs.put(spec.runId(), domain);
        }
        domain.identity();
        require(domain.parent.equals(c.parent) && domain.manager==c.manager && !domain.finalized && domain.known,
                "whole-run parent or session state mismatch");
        return domain;
    }
    @Override public synchronized WholeRun finalizeRun(String runId, long cpuMs, long rssBytes) throws GuardFailure {
        RunDomain domain = runs.get(runId);
        if (domain == null || domain.active() || domain.finalized)
            return new WholeRun(runId, 0, 0, false, false, false, Map.of("reason", "whole-run parent not settled"));
        try {
            domain.identity();
            long end = Math.multiplyExact(counters(domain.parent.resolve("cpu.stat")).get("usage_usec"), 1000);
            require(end >= domain.initialCpuNs, "whole-run CPU counter regressed");
            long ms = Math.addExact(end - domain.initialCpuNs, 999_999L) / 1_000_000L;
            boolean empty = census(domain.parent).isEmpty()
                    && counters(domain.parent.resolve("cgroup.events")).getOrDefault("populated", -1L) == 0;
            domain.finalized = true;
            domain.manager.close();
            Map<Domain,Long> finalGroups=domain.groupCpu();
            boolean exceeded=domain.violation||ms>cpuMs||domain.peakRssBytes>rssBytes
                    ||finalGroups.getOrDefault(Domain.COMPILER,0L)>180_000_000_000L
                    ||finalGroups.getOrDefault(Domain.NATIVE,0L)>30_000_000_000L;
            var actorState=domain.actors.ledger().snapshot();boolean actorsComplete=actorState.allWorkloadTerminal()&&!actorState.unresolved()&&!actorState.nativeDelegated();
            return new WholeRun(runId, ms, domain.peakRssBytes, domain.known && empty&&actorsComplete, empty,exceeded,
                    Map.of("parent", domain.parent.toString(), "initialCpuNs", domain.initialCpuNs,
                            "finalCpuNs", end, "operationCount", domain.operations,
                            "measuredParentPeakRssBytes", domain.peakRssBytes,
                            "actualManagerChannel",domain.manager.evidence(),
                            "actorLifecycleObservations",domain.actorObservations(),"actorLifecycleComplete",actorsComplete,
                            "actual_common_actor_history_refs",actorState.retainedHistory().stream().map(R8GuardChannel.Ref::wire).toList()));
        } catch (Exception e) {
            domain.known = false;
            throw new GuardFailure("E_GUARD_UNKNOWN", String.valueOf(e.getMessage()), true);
        }
    }

    @Override public Preflight preflight(Spec spec) {
        Config c=null;RunDomain existing=runningDomain(spec.runId());
        try {
            c = configuration(spec,existing);
            return compilerLaunchPreflight(spec,c);
        } catch (Exception | LinkageError e) {
            return new Preflight(false, String.valueOf(e.getMessage()),
                    Map.of("provider", "AIC-HOST-LINUX-CGROUP2/1", "state", "BLOCKED"));
        }finally{if(c!=null&&existing==null)try{c.manager.close();}catch(IOException ignored){/* read-only preflight unavailable */}}
    }

    @Override public Session start(Spec spec) throws GuardFailure {return arm(spec).release();}

    @Override public R8ExecutionGuard.Pending arm(Spec spec) throws GuardFailure {
        LinuxSession session = null;Config config=null;RunDomain existing=runningDomain(spec.runId());
        try {
            config = configuration(spec,existing);
            Preflight launchPreflight=compilerLaunchPreflight(spec,config);
            require(launchPreflight.ready(),launchPreflight.reason());
            session = new LinuxSession(spec, config, begin(spec, config));
            session.run.register(session.unit,spec);
            if(spec.domain()==Domain.NATIVE)session.armNativeControls(launchPreflight);
            else{session.reserveCompilerActors(launchPreflight);session.armControls();}
            LinuxSession armed=session;
            armed.monitorPending();
            return new R8ExecutionGuard.Pending(){
                public Map<String,Object> evidence(){return armed.armEvidence;}
                public Session release()throws GuardFailure{return armed.release();}
                public Stop stop()throws GuardFailure{return armed.stop();}
                public void close(){armed.close();}
            };
        } catch (Exception | LinkageError e) {
            boolean unknown = session != null && session.admitted;
            if (session != null) {
                try {
                    Stop stop = session.stop();
                    unknown |= !stop.complete() || !stop.quiescent();
                } catch (Exception ignored) {
                    unknown = true;
                }
            }
            if(session==null&&config!=null&&existing==null)try{config.manager.close();}catch(IOException ignored){/* no process started */}
            throw new GuardFailure(unknown ? "E_GUARD_UNKNOWN" : "E_GUARD_BLOCKED",
                    String.valueOf(e.getMessage()), unknown);
        }
    }

    private static Config configuration(Spec s,RunDomain current) throws Exception {
        require("Linux".equals(System.getProperty("os.name")), "Linux host required");
        require(Runtime.version().feature() == 17, "actual JDK17 supervisor required");
        Map<String, Object> m = s.control();
        require(m.get("actualActorAuthority") instanceof R8ProtectedActorAuthority,"Actual common Linux actor authority unavailable");
        R8ProtectedActorAuthority actors=(R8ProtectedActorAuthority)m.get("actualActorAuthority");actors.requireLinuxScope(s);
        Path run = pinned(m, "systemdRun"), ctl = pinned(m, "systemctl");
        Path root = realDirectory(s.approvedRoot());
        Path isolation = realDirectory(path(m, "isolationRoot"));
        Path parent = realDirectory(path(m, "cgroupParent"));
        require(parent.startsWith(CGROUP) && !parent.equals(CGROUP)
                && Files.getFileStore(parent).type().equals("cgroup2"), "dedicated cgroup-v2 slice required");
        String slice = string(m, "parentSlice");
        require(slice.matches("[A-Za-z0-9_.-]+[.]slice") && !slice.equals("-.slice"), "invalid slice identity");
        String user = string(m, "sandboxUser");
        require(user.matches("[A-Za-z_][A-Za-z0-9_-]*") && !user.equals("root"), "non-root service identity required");
        int cpus = Math.toIntExact(Long.parseLong(String.valueOf(m.get("cpuQuotaCpus"))));
        require(cpus > 0 && cpus <= Runtime.getRuntime().availableProcessors(), "effective CPU allocation unavailable");
        require(s.processLimit() > 0 && s.rssBytes() > 0 && s.wallMs() > 0
                && s.cpuMs() > 0 && s.outputLimit() > 0, "finite admitted limits required");
        // No external service activity can be authorized by a bare effect name.
        R8PosixBrokerBinding.Admission broker=R8PosixBrokerBinding.authorize(s,"AIC-HOST-LINUX-CGROUP2/1");
        inRoot(root, s.workingDirectory(), true);
        for (Path p : new Path[]{s.stdin(), s.stdout(), s.stderr()}) if (p != null) inRoot(root, p, false);
        require(!s.argv().isEmpty() && Path.of(s.argv().get(0)).isAbsolute(), "absolute pinned executable required");
        Path java = path(m, "java"), jar = path(m, "jar");
        pin(sandboxFile(isolation, java), string(m, "javaSha256"));
        pin(sandboxFile(isolation, jar), string(m, "jarSha256"));
        Path exe = Path.of(s.argv().get(0)).normalize();
        Path image = exe.startsWith(root) ? inRoot(root, exe, true) : sandboxFile(isolation, exe);
        pin(image, string(m, "executableSha256"));
        require(Files.isExecutable(image), "payload not executable");
        for (String a : s.argv()) require(a.indexOf(0) < 0, "NUL in argv");
        for (var entry : s.environment().entrySet())
            require(entry.getKey().matches("[A-Za-z_][A-Za-z0-9_]*") && entry.getValue().indexOf(0) < 0,
                    "invalid environment");
        servicePath(root);
        servicePath(isolation);
        servicePath(s.workingDirectory());
        require("domain".equals(read(parent.resolve("cgroup.type")).trim()), "non-threaded domain required");
        require(Files.isWritable(parent.resolve("cgroup.kill")), "scoped cgroup.kill unavailable");
        Set<String> enabled = new LinkedHashSet<>(List.of(read(parent.resolve("cgroup.subtree_control")).trim().split("\\s+")));
        require(enabled.containsAll(Set.of("cpu", "memory", "pids")), "parent controllers not delegated");
        require(read(parent.resolve("cgroup.procs")).trim().isEmpty(), "parent contains unscoped payload");
        require("3221225472".equals(read(parent.resolve("memory.max")).trim()), "parent memory cap mismatch");
        require(!"max".equals(read(parent.resolve("pids.max")).trim())
                && read(parent.resolve("cpu.max")).trim().equals((cpus*100000L)+" 100000"), "parent CPU configuration mismatch");
        long compilerTasks=Long.parseLong(String.valueOf(m.get("compilerTaskLimit")));
        require(compilerTasks>0&&read(parent.resolve("pids.max")).trim().equals(Long.toString(Math.addExact(compilerTasks,16))),
                "whole-run task bound mismatch");
        long domainTasks=s.domain()==aic.R8ExecutionGuard.Domain.NATIVE?16:compilerTasks;
        require(s.processLimit()<=domainTasks,"requested task limit exceeds adopted domain");
        require(s.rssBytes()<=(s.domain()==aic.R8ExecutionGuard.Domain.NATIVE?1073741824L:2147483648L),
                "requested memory exceeds adopted domain");
        require("0".equals(read(parent.resolve("memory.swap.max")).trim()),"parent swap control mismatch");
        if(Files.exists(parent.resolve("cpu.max.burst")))
            require("0".equals(read(parent.resolve("cpu.max.burst")).trim()),"parent CPU burst enabled");
        R8LinuxManagerChannel manager=current==null?R8LinuxManagerChannel.open():current.manager;
        try{
        Map<String, String> p = manager.show(slice, "Id", "ControlGroup", "ActiveState", "MemoryMax", "TasksMax");
        require(parent.equals(cgroupPath(p.get("ControlGroup"))) && slice.equals(p.get("Id"))
                && "active".equals(p.get("ActiveState")) && "3221225472".equals(p.get("MemoryMax")),
                "manager/slice identity mismatch");
        if(current==null)require(census(parent).isEmpty(),"dedicated slice already has process members");
        else {
            require(current.parent.equals(parent)&&current.known&&!current.finalized,"existing run domain mismatch");
            current.census();
        }
        boolean rv64="riscv64".equals(System.getProperty("os.arch"));boolean nativeGate=!rv64||m.get("actualRv64FfiSource") instanceof R8HostProviders.PinnedFile;
        if(rv64&&nativeGate)R8LinuxClock.requireRv64Binding();
        String supervisorUnit = string(m,"supervisorUnit");
        require(supervisorUnit.matches("[A-Za-z0-9_.@-]+[.]service"), "invalid supervisor unit identity");
        Map<String,Object> independentLifetime=actors.linuxIndependentWorkloadStop(parent);
        boolean managerLifetimeBound=false;
        try{Map<String,String> owner = manager.show(supervisorUnit, "Id","MainPID","ActiveState","Restart","RemainAfterExit");
            managerLifetimeBound=supervisorUnit.equals(owner.get("Id"))&&"active".equals(owner.get("ActiveState"))&&Long.toString(ProcessHandle.current().pid()).equals(owner.get("MainPID"))&&"no".equals(owner.get("Restart"))&&"no".equals(owner.get("RemainAfterExit"));
        }catch(IOException unavailable){/* Direct admitted supervisor has an independently verified parent/cgroup stop owner. */}
        require(R8LinuxTime.now(nativeGate) > 0, "boot clock unavailable");
        return new Config(run, ctl, parent, slice, isolation, user, java, jar, cpus, Math.toIntExact(compilerTasks), root, nativeGate, supervisorUnit,broker,managerLifetimeBound,independentLifetime,manager,actors);
        }catch(Exception|LinkageError failure){if(current==null)try{manager.close();}catch(IOException ignored){}throw failure;}
    }

    private static Preflight compilerLaunchPreflight(Spec spec,Config config)throws Exception{
        String version=String.valueOf(config.manager.evidence().get("actual_manager_version"));
        var match=java.util.regex.Pattern.compile("^(?:v)?([0-9]+)(?:[. ~(-]|$)").matcher(version);
        boolean privatePids=match.find()&&Integer.parseInt(match.group(1))>=257;
        boolean compiler=spec.domain()==Domain.COMPILER;
        boolean nativeStartup=!compiler&&spec.control().get("actualNativeEffectLease") instanceof R8EffectBroker.Lease lease&&lease.reservation.managed() instanceof R8ProtectedNativeManagedPlan managed&&managed.supportsLinuxStartup()&&spec.control().get("actualGuardSupervisor") instanceof R8GuardSupervisor&&spec.control().get("posixBrokerBinding") instanceof R8LinuxLinkMeter&&config.broker!=null;
        boolean ready=(compiler||nativeStartup)&&config.nativeGate&&privatePids;
        String reason=ready?"Actual guarded same-PID launch plan available":!compiler?"Actual Linux native post-exec protected startup admission unavailable":!config.nativeGate?"Actual RV64 no-new-process and complete PRE/MAIN/POST actor authority unavailable":"Actual systemd PrivatePIDs service support unavailable";
        return new Preflight(ready,reason,Json.obj("provider","AIC-HOST-LINUX-CGROUP2/1","parent",config.parent.toString(),"slice",config.slice,
                "clock","CLOCK_BOOTTIME","state",ready?"PREFLIGHT_READY":"BLOCKED","actual_manager_channel",config.manager.evidence(),
                "actor_ledger_run",config.actors.ledger().snapshot().runId(),"actual_actor_admission_available",ready,
                "actor_plan",compiler?List.of("manager-client","same-PID compiler gate and exec","single stop-post gate"):List.of("authenticated manager direct root","held native exec-stop"),"before_payload_no_new_process_filter_required",true,
                "actual_independent_workload_stop",config.independentLifetime,"actual_manager_supervisor_lifetime_bound",config.managerLifetimeBound));
    }

    /** All target access runs on the owning ptrace thread while the exact native image is stopped. */
    static final class NativeRootGate {
        private final R8ProtectedActorAuthority.NativeGate proof;private final R8LinuxLinkMeter.Meter meter;private final long pid;
        NativeRootGate(R8ProtectedActorAuthority.NativeGate proof,R8LinuxLinkMeter.Meter meter,long pid){this.proof=proof;this.meter=meter;this.pid=pid;}
        R8ProtectedActorAuthority.NativeGate proof(){return proof;}long pid(){return pid;}
        Map<String,Object> registers()throws IOException{return meter.nativeRegisters();}
        long primaryThread()throws IOException{return meter.nativePrimaryThread();}
        String mappings()throws IOException{return meter.nativeMappings();}
        byte[] auxVector()throws IOException{return meter.nativeAuxVector();}
        byte[] read(long address,int length)throws IOException{return meter.nativeRead(address,length);}
        void write(long address,byte[] bytes)throws IOException{meter.nativeWrite(address,bytes);}
        Map<String,Object> mapLedger(R8LinuxProtectedMapping.ManagerTransfer transfer)throws IOException{return meter.mapNativeLedger(transfer);}
        Map<String,Object> sealInputBank(R8LinuxProtectedMapping.ManagerTransfer transfer)throws IOException{return meter.sealNativeBank(transfer);}
        Map<String,Object> advanceLoader(java.util.function.Function<String,Map<Long,byte[]>> barriers)throws IOException{return meter.advanceLoader(barriers);}
        Map<String,Object> queryLoader(long function,long linkMap,int request,R8NativeLedgerBootstrap.Region scratch)throws IOException{return meter.loaderQuery(function,linkMap,request,scratch);}
        byte[] publishLoaderAnchor(long address,byte[] exact,byte[] virgin,String mappingLine)throws IOException{return meter.publishLoaderAnchor(address,exact,virgin,mappingLine);}
        R8EffectBroker.Lease serviceLease()throws IOException{return meter.serviceLease();}
        long serviceDeadline(){return meter.serviceDeadline();}
        Map<String,Object> installServiceCallbacks(List<R8LinuxLinkMeter.ServiceCallback> selected,R8LinuxServiceEffects backend)throws IOException{return meter.installServiceCallbacks(selected,backend);}
        Map<String,Object> installServiceCallbacks(List<R8LinuxLinkMeter.ServiceCallback> selected,R8LinuxServiceEffects backend,List<R8LinuxEntryIssuance.Issued> issued)throws IOException{return meter.installServiceCallbacks(selected,backend,issued);}
        R8GuardChannel.Ref installNativeCall(R8LinuxLinkMeter.NativeCallPlan call)throws IOException{return meter.installNativeCall(call);}
        void installExecutableStartup(R8LinuxStartupCallWitness witness)throws IOException{meter.installExecutableStartup(witness);}
        void installPublicCopyGrants(R8LinuxPublicCopyGrants.Prepared prepared)throws IOException{meter.installPublicCopyGrants(prepared);}
        R8GuardChannel.Ref installSharedFini(R8LinuxLinkMeter.SharedFiniPlan plan)throws IOException{return meter.installSharedFini(plan);}
        void installNativeImageWitness(R8LinuxStartupCoordinator.Target target,R8GuardChannel.Ref loadedBarrier,R8SymbolJson.Checkpoint check)throws IOException{meter.installNativeImageWitness(target,loadedBarrier,check);}
    }

    private static final class LinuxSession implements Session {
        final Spec spec;
        final Config config;
        final RunDomain run;
        final String unit = "aic-r8-" + UUID.randomUUID().toString().replace("-", "") + ".service";
        final String nonce = UUID.randomUUID().toString();
        Process launch;
        DataInputStream observations;
        DataOutputStream commands;
        FutureTask<String> terminalRead;
        Map<String,Object> armEvidence=Map.of();
        R8ExecutionGuard.WorkerPipe workerPipe;
        long gatePid;
        String gateGeneration;
        R8ActorLedger.Reservation clientReservation,mainReservation,postReservation;
        R8ActorLedger.Identity clientActor,mainActor,postActor,managerActor;
        boolean creationInvoked,actorsSettled;
        R8ActorLedger.NativeAdmission nativeSlice;R8ProtectedActorAuthority.NativeGate nativeGate;
        R8GuardSupervisor.NativeReceiptSlot nativePermit;boolean nativePermitWritten;
        int gateFilterCount;
        R8PosixBrokerBinding.Armed effectBroker;
        R8LinuxLinkMeter.Meter linkMeter;
        R8PosixBrokerBinding.Domain brokerDomain;
        Path nioGate;
        Bootstrap.Pump nativeOut, nativeErr;
        Thread nativeOutThread, nativeErrThread;
        Path leaf;
        Object leafKey;
        String invocation;
        long startBoot, lastCpu, lastSample,peakRss;
        boolean resourceViolation;
        boolean admitted, complete = true;
        boolean managerStopDispatched;
        Stop terminal;
        int observedExit = -1;
        Map<String,Object> observedExitEvidence=Map.of("kind","UNKNOWN","reason","Actual native exit category unobserved");

        LinuxSession(Spec spec, Config config, RunDomain run) {
            this.spec = spec;
            this.config = config;
            this.run = run;
        }

        private boolean worker(){return Boolean.TRUE.equals(spec.control().get("guardWorker"));}
        private int actualTaskLimit(){return spec.domain()==Domain.NATIVE?16:config.compilerTasks;}
        private R8ActorLedger.Reservation reserveActor(Preflight actual,R8ActorLedger.Role role,R8ActorLedger.Identity parent){
            var intent=new R8ActorLedger.LaunchIntent(spec.operationId(),R8ActorLedger.Domain.COMPILER,role,parent,null,R8ActorLedger.Charge.PROCESS_AND_CHILD);
            return config.actors.reserve(intent,config.actors.preAdmission(spec,intent,actual));
        }
        void reserveCompilerActors(Preflight actual){
            managerActor=config.actors.liveIdentity(1,String.valueOf(config.manager.evidence().get("manager_native_generation")));
            // All three per-run actors are reserved before the first manager communication that can create one.
            clientReservation=reserveActor(actual,R8ActorLedger.Role.OTHER_HELPER,config.actors.supervisor());
            mainReservation=reserveActor(actual,worker()?R8ActorLedger.Role.WORKER:"LINK".equals(spec.control().get("action"))?R8ActorLedger.Role.LINKER:R8ActorLedger.Role.OTHER_HELPER,managerActor);
            postReservation=reserveActor(actual,R8ActorLedger.Role.BOOTSTRAP,managerActor);
        }
        private R8ActorLedger.Identity actorBorn(R8ActorLedger.Reservation reservation,long pid,String generation,Map<String,Object> actual){
            var identity=config.actors.liveIdentity(pid,generation);var parent=config.actors.observedPhysicalParent(pid);
            return config.actors.birth(reservation,new R8ProtectedActorAuthority.BirthObservation(spec.operationId(),identity,parent,true,actual));
        }
        void armNativeControls(Preflight preflight)throws Exception{
            R8GuardSupervisor supervisor=(R8GuardSupervisor)spec.control().get("actualGuardSupervisor");
            R8EffectBroker.Lease lease=(R8EffectBroker.Lease)spec.control().get("actualNativeEffectLease");
            R8ProtectedNativeManagedPlan managed=(R8ProtectedNativeManagedPlan)lease.reservation.managed();
            List<R8LinuxProtectedMapping.ManagerTransfer> transfers=managed.beginLinuxManagerTransfer(lease,()->{if(!java.time.Instant.now().isBefore(java.time.Instant.parse(lease.plan.expiresAt())))throw new AicException("E_DEADLINE","Actual Linux manager transfer deadline expired");});
            String gateThread="aicn-"+nonce.replace("-","").substring(0,8);byte[] permit=Json.bytes(Json.obj("permit",nonce));
            nativePermit=supervisor.reserveNativeReceiptSlot(permit.length,permit.length);Path permitPath=supervisor.nativeReceiptSlotPath(nativePermit);require(permitPath.startsWith(config.root)&&!Files.exists(permitPath,LinkOption.NOFOLLOW_LINKS),"Actual private native permit location unavailable");
            Map<String,Object> plan=Json.obj("nonce",nonce,"gateThread",gateThread,"permit",permitPath.toString(),"argv",spec.argv(),"environment",spec.environment(),"workingDirectory",spec.workingDirectory().toString(),"stdin",spec.stdin()==null?"":spec.stdin().toString(),"stdout",spec.stdout().toString(),"stderr",spec.stderr().toString(),"wallMs",Long.toString(spec.wallMs()),"backings",transfers.stream().map(R8LinuxProtectedMapping.ManagerTransfer::wire).toList());
            var retained=supervisor.retainMetadata("actual-linux-native-bootstrap-plan",plan);Path planPath=supervisor.nativeAdmissionPath(retained);require(planPath.startsWith(config.root)&&Files.size(planPath)<=MAX_CONTROL_BYTES,"Actual private native bootstrap plan unavailable");
            List<String> gateArgv=List.of(config.java.toString(),"-XX:ActiveProcessorCount=1","-XX:+UseSerialGC","-Xint","-XX:-UsePerfData","--add-modules","jdk.incubator.foreign","--enable-native-access=ALL-UNNAMED","-cp",config.jar.toString(),NativeBootstrap.class.getName(),planPath.toString(),retained.sha256());
            managerActor=config.actors.liveIdentity(1,String.valueOf(config.manager.evidence().get("manager_native_generation")));var intent=new R8ActorLedger.LaunchIntent(spec.operationId(),R8ActorLedger.Domain.NATIVE,R8ActorLedger.Role.NATIVE_ROOT,managerActor,null,R8ActorLedger.Charge.PROCESS_AND_CHILD);
            nativeSlice=config.actors.delegateNative(spec.operationId(),managerActor,R8ActorLedger.Charge.PROCESS_AND_CHILD,config.actors.preAdmission(spec,intent,preflight));
            startBoot=boot();creationInvoked=true;String job=config.manager.startNativeRoot(unit,config.slice,config.user,config.isolation,config.root,spec.workingDirectory(),gateArgv,config.cpus,spec.wallMs(),spec.rssBytes(),actualTaskLimit(),R8ExecutionGuard.fileExtentLimit(spec),config.supervisorUnit,config.managerLifetimeBound,transfers);
            Map<String,String> p;long tid=0;while(true){try{p=config.manager.show(unit,"Id","ControlGroup","InvocationID","MainPID","ControlPID","ActiveState","NoNewPrivileges","ProtectControlGroups","RootDirectory","PrivateNetwork","PrivateDevices","PrivateMounts","PrivatePIDs","RestrictNamespaces","RestrictSUIDSGID","Delegate","User","KillMode","ProtectSystem","CapabilityBoundingSet","AmbientCapabilities","BindPaths","ReadWritePaths","MemoryOOMGroup","BindsTo","After","LimitFSIZE","LimitFSIZESoft","Restart","RemainAfterExit","Type","PAMName");
                if("active".equals(p.get("ActiveState"))&&Long.parseLong(p.get("MainPID"))>0){long pid=Long.parseLong(p.get("MainPID"));tid=nativeGateThread(pid,gateThread);if(tid>0)break;}
            }catch(java.nio.file.NoSuchFileException unavailable){/* Trusted root identity has not appeared yet. */}require(elapsed(startBoot,boot())<=500_000_000L,"Actual native bootstrap observation interval exceeded");Thread.sleep(2);}
            invocation=p.get("InvocationID");gatePid=Long.parseLong(p.get("MainPID"));gateGeneration=generation(gatePid);
            require(String.join(" ",transfers.stream().map(t->t.source()+":"+t.name()+":0").toList()).equals(config.manager.show(unit,"OpenFile").get("OpenFile")),"Actual manager protected ledger transfer selection differs");
            for(var transfer:transfers)R8LinuxProtectedMapping.verifyTransferredDescriptor(PROC.resolve(Long.toString(gatePid)).resolve("fd/"+transfer.descriptor()),transfer.device(),transfer.inode(),transfer.bytes());
            require(invocation!=null&&invocation.matches("[0-9a-f]{32}")&&!invocation.equals("0".repeat(32))&&unit.equals(p.get("Id"))&&config.user.equals(p.get("User"))&&"no".equals(p.get("Delegate"))&&"control-group".equals(p.get("KillMode"))&&"no".equals(p.get("Restart"))&&"yes".equals(p.get("RemainAfterExit"))&&"exec".equals(p.get("Type"))&&"".equals(p.get("PAMName"))&&"0".equals(p.get("ControlPID")),"Actual native manager scope differs");
            for(String name:List.of("ExecStartPre","ExecStartPost","ExecStop","ExecStopPost","ExecReload"))require(config.manager.commands(unit,name).isEmpty(),"Unadmitted native lifecycle command: "+name);
            var main=config.manager.commands(unit,"ExecStart");require(main.size()==1&&!main.get(0).ignoreFailure()&&main.get(0).argv().equals(gateArgv)&&processArgv(gatePid).equals(gateArgv),"Actual native trusted gate command differs");
            for(String name:List.of("NoNewPrivileges","ProtectControlGroups","PrivateNetwork","PrivateDevices","PrivateMounts","PrivatePIDs","RestrictSUIDSGID","MemoryOOMGroup"))require("yes".equals(p.get(name)),"Actual native isolation property missing: "+name);
            require("strict".equals(p.get("ProtectSystem"))&&config.isolation.toString().equals(p.get("RootDirectory"))&&"yes".equals(p.get("RestrictNamespaces"))&&"".equals(p.get("CapabilityBoundingSet"))&&"".equals(p.get("AmbientCapabilities"))&&p.get("BindPaths").contains(config.root.toString())&&p.get("ReadWritePaths").contains(config.root.toString()),"Actual native root isolation differs");
            if(config.managerLifetimeBound)require(List.of(p.get("BindsTo").split("\\s+")).contains(config.supervisorUnit)&&List.of(p.get("After").split("\\s+")).contains(config.supervisorUnit),"Actual native manager lifetime binding absent");
            require(config.independentLifetime.equals(config.actors.linuxIndependentWorkloadStop(config.parent)),"Actual independent native workload stop scope differs");
            String extent=Long.toString(R8ExecutionGuard.fileExtentLimit(spec));require(extent.equals(p.get("LimitFSIZE"))&&extent.equals(p.get("LimitFSIZESoft")),"Actual native file extent cap differs");
            leaf=cgroupPath(p.get("ControlGroup"));require(leaf.getParent().equals(config.parent)&&Files.isWritable(leaf.resolve("cgroup.kill")),"Actual native leaf scope differs");leafKey=Files.readAttributes(leaf,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS).fileKey();require(leafKey!=null&&"domain".equals(read(leaf.resolve("cgroup.type")).trim()),"Actual native leaf identity unavailable");run.armed(unit);
            require(read(leaf.resolve("memory.max")).trim().equals(Long.toString(spec.rssBytes()))&&read(leaf.resolve("memory.swap.max")).trim().equals("0")&&read(leaf.resolve("memory.oom.group")).trim().equals("1")&&read(leaf.resolve("pids.max")).trim().equals(Integer.toString(actualTaskLimit()))&&read(leaf.resolve("cpu.max")).trim().equals((config.cpus*100000L)+" 100000")&&(!Files.exists(leaf.resolve("cpu.max.burst"))||read(leaf.resolve("cpu.max.burst")).trim().equals("0")),"Actual native cgroup resource limits differ");
            verifyNamespaceAndIsolation(gatePid);require(census(leaf).equals(List.of(gatePid))&&gateGeneration.equals(generation(gatePid)),"Actual native gate membership or generation differs");String namespace=read(PROC.resolve(Long.toString(gatePid)).resolve("status")).lines().filter(row->row.startsWith("NSpid:")).findFirst().orElseThrow();String[] ids=namespace.substring("NSpid:".length()).trim().split("\\s+");require(ids.length>1&&Long.parseLong(ids[0])==gatePid&&"1".equals(ids[ids.length-1]),"Actual native gate is not the private PID namespace root");gateFilterCount=seccompFilterCount(gatePid);require(gateFilterCount>=2,"Actual native no-child filter unavailable");
            var identity=config.actors.liveIdentity(gatePid,gateGeneration);var parent=config.actors.observedPhysicalParent(gatePid);mainActor=config.actors.nativeRoot(nativeSlice,new R8ProtectedActorAuthority.BirthObservation(spec.operationId(),identity,parent,true,Json.obj("kind","ACTUAL_LINUX_MANAGER_NATIVE_GATE_BIRTH","manager_job",job,"unit",unit,"invocation",invocation,"pid",Long.toString(gatePid),"generation",gateGeneration,"leaf",leaf.toString(),"actual_exec_caller",Long.toString(tid),"actual_no_process_filter_count",gateFilterCount)));
            Sample initial=sample();require(!Boolean.TRUE.equals(initial.evidence().get("resource_violation"))&&elapsed(startBoot,boot())<=500_000_000L,"Actual native startup resource observation gap");
            brokerDomain=new R8PosixBrokerBinding.Domain(spec.runId(),spec.operationId(),"AIC-HOST-LINUX-CGROUP2/1",invocation+":"+leaf,config.root,null);linkMeter=((R8LinuxLinkMeter)spec.control().get("posixBrokerBinding")).armAtGate(config.broker,brokerDomain,gatePid,tid,gateGeneration);effectBroker=linkMeter;run.bindBroker(unit,effectBroker);
            nativePermitWritten=true;var actualPermit=supervisor.writeNativeReceiptSlot(nativePermit,permit);require(supervisor.nativeAdmissionPath(actualPermit).equals(permitPath),"Actual native permit path differs");
            Map<String,Object> proof=new LinkedHashMap<>(linkMeter.actualExec());proof.put("payload_released",false);proof.put("actual_domain_identity",brokerDomain.identity());proof.put("actual_manager_invocation",invocation);nativeGate=config.actors.recordNativeGate(nativeSlice,"SUSPENDED_LINUX_IMAGE",proof);config.actors.attachNativeGateAccess(nativeGate,new NativeRootGate(nativeGate,linkMeter,gatePid));
            armEvidence=Json.obj("provider","AIC-HOST-LINUX-CGROUP2/1","unit",unit,"invocation",invocation,"leaf",leaf.toString(),"gatePid",gatePid,"gateGeneration",gateGeneration,"actualControls",p,"initialMeasurement",initial.evidence(),"actualNativeRootGate",nativeGate.evidence().wire(),"actualNativeImageSuspended",true,"payloadReleased",false,"actual_link_syscall_trace",linkMeter.armedEvidence(),"actual_native_exec_stop",proof,"cgroupReadback",Json.obj("cpu.max",read(leaf.resolve("cpu.max")).trim(),"memory.max",read(leaf.resolve("memory.max")).trim(),"memory.swap.max","0","memory.oom.group","1","pids.max",read(leaf.resolve("pids.max")).trim(),"domain","domain","actualCensus",census(leaf)),"actual_independent_workload_stop",config.independentLifetime,"actual_manager_supervisor_lifetime_bound",config.managerLifetimeBound,"actual_task_limit",actualTaskLimit(),"actual_physical_process_limit",spec.processLimit());
        }
        private static long nativeGateThread(long pid,String name)throws IOException{
            long found=0;Path root=PROC.resolve(Long.toString(pid));try(var tasks=Files.newDirectoryStream(root.resolve("task"))){int seen=0;for(Path task:tasks){require(++seen<=16,"Actual native gate task population exceeds limit");if(!name.equals(read(task.resolve("comm")).trim()))continue;String status=read(task.resolve("status"));int filters=Integer.parseInt(status.lines().filter(x->x.startsWith("Seccomp_filters:")).findFirst().orElseThrow().substring("Seccomp_filters:".length()).trim());require(found==0&&status.lines().anyMatch(x->x.matches("Tgid:\\s+"+pid))&&filters>=2,"Actual native exec caller identity or filter differs");found=Long.parseLong(task.getFileName().toString());}}
            return found;
        }
        void armControls() throws Exception {
            byte[] plan = Json.bytes(Json.obj("nonce", nonce, "argv", spec.argv(),
                    "environment", spec.environment(), "workingDirectory", spec.workingDirectory().toString(),
                    "stdin", spec.stdin() == null ? "" : spec.stdin().toString(),
                    "stdout", spec.stdout() == null ? "" : spec.stdout().toString(),
                    "stderr", spec.stderr() == null ? "" : spec.stderr().toString(),
                    "outputLimit", Long.toString(spec.outputLimit()), "wallMs", Long.toString(spec.wallMs()),"guardWorker",worker(),"compilerSamePid",true));
            require(plan.length <= MAX_CONTROL_BYTES, "bootstrap plan too large");
            List<String> command = new ArrayList<>(List.of(config.runTool.toString(), "--system",
                    "--unit=" + unit, "--slice=" + config.slice, "--quiet", "--wait", "--pipe","--no-ask-password",
                    "--service-type=exec", "--property=User=" + config.user,
                    "--property=RootDirectory=" + servicePath(config.isolation),
                    "--property=BindPaths=" + servicePath(config.root) + ":" + servicePath(config.root),
                    "--property=WorkingDirectory=" + servicePath(spec.workingDirectory()),
                    "--property=NoNewPrivileges=yes", "--property=ProtectControlGroups=yes",
                    "--property=ProtectSystem=strict", "--property=ReadWritePaths=" + servicePath(config.root),
                    "--property=PrivateNetwork=yes", "--property=PrivateDevices=yes",
                    "--property=PrivateMounts=yes", "--property=PrivatePIDs=yes", "--property=RestrictNamespaces=yes",
                    "--property=RestrictSUIDSGID=yes", "--property=CapabilityBoundingSet=",
                    "--property=AmbientCapabilities=", "--property=Delegate=no", "--property=KillMode=control-group","--property=Restart=no",
                    "--property=CPUAccounting=yes", "--property=MemoryAccounting=yes", "--property=TasksAccounting=yes",
                    "--property=CPUQuota=" + (config.cpus * 100L) + "%", "--property=CPUQuotaPeriodSec=100ms",
                    "--property=MemoryMax=" + spec.rssBytes(), "--property=MemorySwapMax=0",
                    "--property=MemoryOOMGroup=yes", "--property=TasksMax=" + actualTaskLimit(),
                    "--property=RuntimeMaxSec=" + Math.max(1, (spec.wallMs() + 999) / 1000) + "s",
                    "--property=SystemCallFilter=~@mount @reboot @swap @module @raw-io @privileged ptrace process_vm_readv process_vm_writev pidfd_getfd"));
            if(config.managerLifetimeBound)command.addAll(List.of("--property=BindsTo="+config.supervisorUnit,"--property=After="+config.supervisorUnit));
            if(config.nativeGate&&spec.control().containsKey("actualNativeEffectLease"))command.add("--property=LimitFSIZE="+R8ExecutionGuard.fileExtentLimit(spec));
            if (config.nativeGate) {
                command.addAll(List.of("--property=RemainAfterExit=no",
                        "--property=ExecStopPost=:"+servicePath(config.java)+" --add-modules jdk.incubator.foreign --enable-native-access=ALL-UNNAMED -cp "+servicePath(config.jar)+" "+PostGate.class.getName().replace("$","$$")));
                command.addAll(List.of("--",config.java.toString(),"--add-modules","jdk.incubator.foreign",
                        "--enable-native-access=ALL-UNNAMED","-cp",config.jar.toString(),Bootstrap.class.getName()));
            }
            else {
                // A standard manager starts the PRE command in the already
                // configured leaf. It terminates before the actual payload
                // exec, so a payload cannot access a concurrently running
                // gate's control descriptors. No foreign linker is needed.
                nioGate = Files.createTempDirectory(config.root, ".aic-rv-guard-",
                        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
                Files.setOwner(nioGate, nioGate.getFileSystem().getUserPrincipalLookupService()
                        .lookupPrincipalByName(config.user));
                String gateArgs = servicePath(config.java) + " -cp " + servicePath(config.jar) + " "
                        + NioGate.class.getName().replace("$","$$") + " " + servicePath(nioGate) + " " + nonce;
                command.addAll(List.of("--expand-environment=no", "--property=RemainAfterExit=no",
                        "--property=ExecStartPre=:" + gateArgs + " PRE",
                        "--property=ExecStopPost=:" + gateArgs + " POST",
                        "--property=LimitFSIZE=" + R8ExecutionGuard.fileExtentLimit(spec)));
                // Values are never serialized into the manager-client argv.
                // The trusted worker environment is provisioned separately
                // from model input and secret-bearing provider transport.
                for (var e : spec.environment().entrySet()) command.add("--setenv=" + e.getKey());
                command.add("--");
                command.addAll(spec.argv());
            }
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.environment().clear();
            if(!config.nativeGate)pb.environment().putAll(spec.environment());
            if (config.nativeGate) pb.redirectError(ProcessBuilder.Redirect.DISCARD);
            else if(!worker())pb.redirectInput(Path.of(spec.stdin() == null ? "/dev/null" : spec.stdin().toString()).toFile());
            startBoot = boot();
            creationInvoked=true;
            launch = pb.start();
            long clientPid=launch.pid();String clientGeneration=generation(clientPid);
            require(launch.isAlive()&&Files.isSameFile(PROC.resolve(Long.toString(clientPid)).resolve("exe"),config.runTool),"Actual pinned manager client image or liveness differs");
            clientActor=actorBorn(clientReservation,clientPid,clientGeneration,Json.obj("kind","ACTUAL_LINUX_MANAGER_CLIENT","pid",Long.toString(clientPid),"generation",clientGeneration,"approved_executable",config.runTool.toString(),"actual_manager_channel",config.manager.evidence(),"trusted_client_no_payload",true));
            String ready;
            if (config.nativeGate) {
                commands = new DataOutputStream(launch.getOutputStream());
                observations = new DataInputStream(launch.getInputStream());
                commands.writeInt(plan.length); commands.write(plan); commands.flush();
                FutureTask<String> readiness = new FutureTask<>(observations::readUTF);
                Thread readyReader = new Thread(readiness, "aic-linux-ready");
                readyReader.setDaemon(true); readyReader.start();
                ready = readiness.get(Math.min(spec.wallMs(), 5000L), TimeUnit.MILLISECONDS);
            } else {
                AtomicLong used = new AtomicLong();
                nativeErr = new Bootstrap.Pump(launch.getErrorStream(), spec.stderr().toString(), used, spec.outputLimit());
                if(!worker()){
                    nativeOut=new Bootstrap.Pump(launch.getInputStream(),spec.stdout().toString(),used,spec.outputLimit());
                    nativeOutThread=new Thread(nativeOut,"aic-rv-output");nativeOutThread.setDaemon(true);nativeOutThread.start();
                }
                nativeErrThread = new Thread(nativeErr, "aic-rv-error"); nativeErrThread.setDaemon(true); nativeErrThread.start();
                while (!Files.exists(nioGate.resolve("ready"), LinkOption.NOFOLLOW_LINKS)) {
                    require(launch.isAlive() && elapsed(startBoot,boot()) < Math.min(spec.wallMs(),5000)*1_000_000L,
                            "NIO gate acknowledgement unavailable");
                    Thread.sleep(5);
                }
                ready = read(nioGate.resolve("ready")).trim();
            }
            require(elapsed(startBoot,boot()) <= 500_000_000L, "initial bootstrap observation interval exceeded");
            Map<String, String> p = config.manager.show(unit, "Id", "ControlGroup", "InvocationID",
                    "MainPID", "ControlPID", "ActiveState", "NoNewPrivileges", "ProtectControlGroups", "RootDirectory",
                    "PrivateNetwork", "PrivateDevices", "PrivateMounts", "PrivatePIDs", "RestrictNamespaces",
                    "RestrictSUIDSGID", "Delegate", "User", "KillMode", "ProtectSystem",
                    "CapabilityBoundingSet", "AmbientCapabilities", "BindPaths", "ReadWritePaths", "MemoryOOMGroup",
                    "BindsTo", "After","LimitFSIZE","LimitFSIZESoft","Restart","RemainAfterExit","Type","PAMName");
            invocation = p.get("InvocationID");
            require(invocation != null && invocation.matches("[0-9a-f]{32}")
                    && !invocation.equals("00000000000000000000000000000000"), "unit invocation identity absent");
            require(unit.equals(p.get("Id")) && (config.nativeGate ? "active" : "activating").equals(p.get("ActiveState"))
                    && config.user.equals(p.get("User")) && "no".equals(p.get("Delegate"))
                    && "control-group".equals(p.get("KillMode"))&&"no".equals(p.get("Restart"))&&"no".equals(p.get("RemainAfterExit"))&&"exec".equals(p.get("Type"))&&"".equals(p.get("PAMName")), "actual launch identity mismatch");
            verifyManagerCommandPopulation();
            if(config.managerLifetimeBound)require(List.of(p.getOrDefault("BindsTo","").split("\\s+")).contains(config.supervisorUnit)
                    && List.of(p.getOrDefault("After","").split("\\s+")).contains(config.supervisorUnit),"manager supervisor lifetime binding absent");
            require(config.independentLifetime.equals(config.actors.linuxIndependentWorkloadStop(config.parent)),"Actual independent workload lifetime/stop scope differs");
            for (String field : List.of("NoNewPrivileges", "ProtectControlGroups", "PrivateNetwork",
                    "PrivateDevices", "PrivateMounts", "PrivatePIDs", "RestrictSUIDSGID", "MemoryOOMGroup"))
                require("yes".equals(p.get(field)), "isolation property not applied: " + field);
            require("strict".equals(p.get("ProtectSystem"))
                    && config.isolation.toString().equals(p.get("RootDirectory"))
                    && "yes".equals(p.get("RestrictNamespaces"))
                    && "".equals(p.get("CapabilityBoundingSet")) && "".equals(p.get("AmbientCapabilities")),
                    "root/capability/namespace isolation not applied");
            require(p.getOrDefault("BindPaths", "").contains(config.root.toString())
                    && p.getOrDefault("ReadWritePaths", "").contains(config.root.toString()), "private run mount absent");
            if(!config.nativeGate||spec.control().containsKey("actualNativeEffectLease")){
                String fileExtent=Long.toString(R8ExecutionGuard.fileExtentLimit(spec));
                require(fileExtent.equals(p.get("LimitFSIZE"))&&fileExtent.equals(p.get("LimitFSIZESoft")),"actual file-size resource limit mismatch");
            }
            leaf = cgroupPath(p.get("ControlGroup"));
            require(leaf.getParent().equals(config.parent), "service outside dedicated parent");
            leafKey = Files.readAttributes(leaf, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).fileKey();
            require(leafKey != null && "domain".equals(read(leaf.resolve("cgroup.type")).trim()), "leaf identity unavailable");
            run.armed(unit);
            require(read(leaf.resolve("memory.max")).trim().equals(Long.toString(spec.rssBytes())), "memory cap mismatch");
            require(read(leaf.resolve("memory.swap.max")).trim().equals("0"), "swap cap mismatch");
            require(read(leaf.resolve("memory.oom.group")).trim().equals("1"), "group OOM not established");
            require(read(leaf.resolve("pids.max")).trim().equals(Integer.toString(actualTaskLimit())), "actual Linux task cap mismatch");
            require(read(leaf.resolve("cpu.max")).trim().equals((config.cpus * 100000L) + " 100000"), "CPU quota mismatch");
            if (Files.exists(leaf.resolve("cpu.max.burst")))
                require(read(leaf.resolve("cpu.max.burst")).trim().equals("0"), "CPU burst enabled");
            long pid = Long.parseLong(p.get(config.nativeGate ? "MainPID" : "ControlPID"));
            gatePid=pid;gateGeneration=generation(pid);
            require(pid > 0 && census(leaf).equals(List.of(pid)), "initial gate membership mismatch");
            verifyNamespaceAndIsolation(pid);
            String status = read(PROC.resolve(Long.toString(pid)).resolve("status"));
            String ns = status.lines().filter(x -> x.startsWith("NSpid:")).findFirst().orElseThrow();
            String[] namespacePids = ns.substring("NSpid:".length()).trim().split("\\s+");
            String[] acknowledgement=ready.split(":",-1);
            require(namespacePids.length > 1&&acknowledgement.length==4&&nonce.equals(acknowledgement[0])&&namespacePids[namespacePids.length-1].equals(acknowledgement[1])&&"1".equals(acknowledgement[1]),
                    "incorrect gate namespace identity");
            gateFilterCount=Integer.parseInt(acknowledgement[2]);
            require(gateFilterCount>=2&&seccompFilterCount(pid)==gateFilterCount,"Actual synchronized no-process filter count missing from trusted compiler gate");
            long actualExecTid=hostExecTid(pid,Long.parseLong(acknowledgement[3]),gateFilterCount);
            mainActor=actorBorn(mainReservation,pid,gateGeneration,Json.obj("kind","ACTUAL_LINUX_SYSTEMD_COMPILER_GATE","unit",unit,"invocation",invocation,"leaf",leaf.toString(),"pid",Long.toString(pid),"generation",gateGeneration,"actual_single_namespace_init",true,"actual_no_process_filter_count",gateFilterCount,"payload_released",false));
            run.actorObservation(Map.of("operationId",spec.operationId(),"domain",spec.domain().name(),"pid",pid,
                    "generation",gateGeneration,"role","TRUSTED_BOOTSTRAP","invocation",invocation,
                    "observedMonoNs",boot(),"localPid",Long.parseLong(namespacePids[namespacePids.length-1])));
            require(Files.isWritable(leaf.resolve("cgroup.kill")), "leaf scope kill unavailable");
            Sample initial=sample();
            require(!Boolean.TRUE.equals(initial.evidence().get("resource_violation")),"startup resource limit exceeded");
            require(elapsed(startBoot,boot())<=500_000_000L,"initial resource observation gap");
            brokerDomain=new R8PosixBrokerBinding.Domain(spec.runId(),spec.operationId(),"AIC-HOST-LINUX-CGROUP2/1",
                            invocation+":"+leaf,config.root,null);
            if(spec.control().get("posixBrokerBinding") instanceof R8LinuxLinkMeter actual&&config.broker!=null){
                linkMeter=actual.armAtGate(config.broker,brokerDomain,pid,actualExecTid,gateGeneration);
                effectBroker=linkMeter;
            }else effectBroker=R8PosixBrokerBinding.arm(spec,config.broker,brokerDomain);
            run.bindBroker(unit,effectBroker);
            armEvidence=Map.of("provider","AIC-HOST-LINUX-CGROUP2/1","unit",unit,"invocation",invocation,
                    "leaf",leaf.toString(),"gatePid",gatePid,"gateGeneration",gateGeneration,
                    "actualControls",p,"initialMeasurement",initial.evidence(),"payloadReleased",false,
                    "cgroupReadback",Map.of("cpu.max",read(leaf.resolve("cpu.max")).trim(),
                            "memory.max",read(leaf.resolve("memory.max")).trim(),"memory.swap.max",read(leaf.resolve("memory.swap.max")).trim(),
                            "memory.oom.group",read(leaf.resolve("memory.oom.group")).trim(),"pids.max",read(leaf.resolve("pids.max")).trim(),
                            "domain",read(leaf.resolve("cgroup.type")).trim(),"actualCensus",census(leaf)));
            Map<String,Object> actualEvidence=new LinkedHashMap<>(armEvidence);actualEvidence.put("actual_independent_workload_stop",config.independentLifetime);actualEvidence.put("actual_manager_supervisor_lifetime_bound",config.managerLifetimeBound);actualEvidence.put("actual_task_limit",actualTaskLimit());actualEvidence.put("actual_physical_process_limit",spec.processLimit());
            if(linkMeter!=null)actualEvidence.put("actual_link_syscall_trace",linkMeter.armedEvidence());armEvidence=Map.copyOf(actualEvidence);
        }
        /** Independently map the trusted launcher's local exec TID to its physical host TID. */
        private static long hostExecTid(long pid,long localTid,int filters)throws IOException{
            require(localTid>0,"Actual trusted exec caller local TID unavailable");long found=0;
            try(var tasks=Files.newDirectoryStream(PROC.resolve(Long.toString(pid)).resolve("task"))){int count=0;for(Path task:tasks){
                require(++count<=4096,"Actual trusted launcher TID census exceeds bound");String actual=read(task.resolve("status"));
                String ns=actual.lines().filter(line->line.startsWith("NSpid:")).findFirst().orElseThrow();String[] ids=ns.substring("NSpid:".length()).strip().split("\\s+");
                if(ids.length<=1||Long.parseLong(ids[ids.length-1])!=localTid)continue;
                long physical=Long.parseLong(task.getFileName().toString());String tgid=actual.lines().filter(line->line.startsWith("Tgid:")).findFirst().orElseThrow().substring("Tgid:".length()).strip();
                String seccomp=actual.lines().filter(line->line.startsWith("Seccomp_filters:")).findFirst().orElseThrow().substring("Seccomp_filters:".length()).strip();
                require(found==0&&Long.parseLong(ids[0])==physical&&Long.parseLong(tgid)==pid&&Integer.parseInt(seccomp)==filters,"Actual exact exec caller or installed filter identity differs");found=physical;
            }}
            require(found>0,"Actual physical trusted exec caller unavailable");return found;
        }
        private void verifyManagerCommandPopulation()throws IOException{
            for(String name:List.of("ExecStartPre","ExecStartPost","ExecStop","ExecReload"))
                require(config.manager.commands(unit,name).isEmpty(),"Unadmitted manager lifecycle command: "+name);
            var main=config.manager.commands(unit,"ExecStart");var post=config.manager.commands(unit,"ExecStopPost");
            List<String> mainArgv=List.of(config.java.toString(),"--add-modules","jdk.incubator.foreign","--enable-native-access=ALL-UNNAMED","-cp",config.jar.toString(),Bootstrap.class.getName());
            List<String> postArgv=postArgv();
            require(main.size()==1&&post.size()==1&&!main.get(0).ignoreFailure()&&!post.get(0).ignoreFailure()
                    &&main.get(0).path().equals(config.java.toString())&&main.get(0).argv().equals(mainArgv)
                    &&post.get(0).path().equals(config.java.toString())&&post.get(0).argv().equals(postArgv)
                    &&post.get(0).startMonotonic()==0&&post.get(0).pid()==0,"Actual manager main/stop-post command population differs");
        }
        private static int seccompFilterCount(long pid)throws IOException{
            return Integer.parseInt(read(PROC.resolve(Long.toString(pid)).resolve("status")).lines().filter(line->line.startsWith("Seccomp_filters:")).findFirst().orElseThrow().substring("Seccomp_filters:".length()).trim());
        }
        private List<String> postArgv(){return List.of(config.java.toString(),"--add-modules","jdk.incubator.foreign","--enable-native-access=ALL-UNNAMED","-cp",config.jar.toString(),PostGate.class.getName());}
        private static List<String> processArgv(long pid)throws IOException{
            byte[] bytes=readLimited(PROC.resolve(Long.toString(pid)).resolve("cmdline"),MAX_CONTROL_BYTES);
            List<String> result=new ArrayList<>();int start=0;
            for(int at=0;at<bytes.length;at++)if(bytes[at]==0){result.add(new String(bytes,start,at-start,StandardCharsets.UTF_8));start=at+1;}
            require(start==bytes.length&&!result.isEmpty(),"Actual process argument extent unavailable");return result;
        }
        private boolean observePost()throws Exception{
            if(postActor!=null)return true;
            Map<String,String> current=config.manager.show(unit,"InvocationID","ControlGroup","SubState","ControlPID","MainPID","ExecMainCode","ExecMainStatus");
            require(invocation.equals(current.get("InvocationID"))&&leaf.equals(cgroupPath(current.get("ControlGroup"))),"Actual stop-post unit identity differs");
            if(!"stop-post".equals(current.get("SubState")))return false;
            long pid=Long.parseLong(current.get("ControlPID"));if(pid<=0||!census(leaf).equals(List.of(pid)))return false;
            String generation=generation(pid);if(!processArgv(pid).equals(postArgv())||seccompFilterCount(pid)<2)return false;
            List<R8LinuxManagerChannel.Command> commands=config.manager.commands(unit,"ExecStopPost");
            require(commands.size()==1&&commands.get(0).pid()==pid&&commands.get(0).startMonotonic()>0&&commands.get(0).endMonotonic()==0&&commands.get(0).argv().equals(postArgv())&&"0".equals(current.get("MainPID")),"Actual stop-post command/terminal occurrence differs");
            verifyNamespaceAndIsolation(pid);require(generation.equals(generation(pid)),"Actual stop-post process generation changed");
            postActor=actorBorn(postReservation,pid,generation,Json.obj("kind","ACTUAL_LINUX_STOP_POST_GATE","unit",unit,"invocation",invocation,"pid",Long.toString(pid),"generation",generation,"actual_control_pid",current.get("ControlPID"),"actual_manager_start_monotonic_usec",Long.toString(commands.get(0).startMonotonic()),"actual_no_process_filter_count",seccompFilterCount(pid)));
            if(mainActor!=null){
                int code=Integer.parseInt(current.get("ExecMainCode")),status=Integer.parseInt(current.get("ExecMainStatus"));
                require(code==1||code==2||code==3,"Actual compiler terminal category unavailable");
                config.actors.retire(mainActor,new R8ProtectedActorAuthority.TerminalObservation(spec.operationId(),mainActor,true,Json.obj("kind","ACTUAL_SYSTEMD_MAIN_TERMINAL","invocation",invocation,"exec_main_code",Integer.toString(code),"exec_main_status",Integer.toString(status),"actual_stop_post_birth",Long.toString(pid))));
            }
            return true;
        }
        private void settleUnknownActors(){
            if(actorsSettled)return;actorsSettled=true;
            if(nativeSlice!=null){try{if(!creationInvoked)config.actors.nativeUnstarted(nativeSlice,new R8ProtectedActorAuthority.NoCreationObservation(spec.operationId(),true,Map.of("actual_manager_creation_unstarted",true)));else{var supervisor=(R8GuardSupervisor)spec.control().get("actualGuardSupervisor");config.actors.nativeUnknown(nativeSlice,supervisor.retainMetadata("linux-native-actor-unknown",Json.obj("operation_id",spec.operationId(),"manager_creation_attempted",true,"unit",unit,"invocation",invocation)));}}catch(RuntimeException failure){complete=false;run.known=false;}return;}
            for(var reservation:java.util.Arrays.asList(clientReservation,mainReservation,postReservation)){
                if(reservation==null)continue;
                try{
                    var actor=reservation==clientReservation?clientActor:reservation==mainReservation?mainActor:postActor;
                    if(actor!=null){
                        if(config.actors.ledger().snapshot().actors().stream().anyMatch(a->a.actor().birth().identity().equals(actor)&&a.state()==R8ActorLedger.State.LIVE))config.actors.terminationUnknown(actor);
                    }else if(!creationInvoked)config.actors.notStarted(reservation,new R8ProtectedActorAuthority.NoCreationObservation(spec.operationId(),true,Map.of("actual_manager_client_creation_unstarted",true)));
                    else config.actors.unknown(reservation,null);
                }catch(RuntimeException unknown){complete=false;run.known=false;}
            }
        }
        synchronized Session release()throws GuardFailure{
            try{
                require(!admitted&&terminal==null&&!armEvidence.isEmpty()&&!run.violation&&run.known,"Pending Linux guard not releasable");
                if(spec.control().get("grant") instanceof R8Policy.Grant g)g.require(R8Policy.Action.valueOf((String)spec.control().get("action")));
                identity();require(generation(gatePid).equals(gateGeneration),"Trusted gate generation changed before release");
            // The permit is the single admission boundary. A partial write
            // has an unknown effect and cannot be retried.
            admitted = true;
            if(spec.domain()==Domain.NATIVE){config.actors.beginNativePayloadRelease(nativeSlice);linkMeter.releaseNative();config.actors.observeLinuxNativeResume(nativeSlice,nativeGate,gatePid);}
            else if (config.nativeGate) {
                commands.writeByte(1); commands.flush();
                if(linkMeter!=null)linkMeter.actualExec();
                if(!worker()&&spec.domain()!=Domain.COMPILER){
                    terminalRead = new FutureTask<>(observations::readUTF);
                    Thread resultReader = new Thread(terminalRead, "aic-linux-terminal");
                    resultReader.setDaemon(true); resultReader.start();
                }
            } else Files.writeString(nioGate.resolve("permit"),nonce,StandardCharsets.UTF_8,StandardOpenOption.CREATE_NEW);
                if(worker())attachWorker();
                return this;
            }catch(Exception|LinkageError e){try{stop();}catch(GuardFailure ignored){}
                throw new GuardFailure(admitted?"E_GUARD_UNKNOWN":"E_GUARD_BLOCKED",String.valueOf(e.getMessage()),admitted);}
        }
        @Override public R8ExecutionGuard.WorkerPipe workerPipe(){return workerPipe;}
        void monitorPending(){
            Thread monitor=new Thread(()->{
                while(true){
                    try{
                        Thread.sleep(200);
                        synchronized(this){
                            if(admitted||terminal!=null)return;
                            Sample current=sample();
                            if(Boolean.TRUE.equals(current.evidence().get("resource_violation"))){stop();return;}
                        }
                    }catch(InterruptedException e){Thread.currentThread().interrupt();try{stop();}catch(GuardFailure ignored){}return;}
                    catch(GuardFailure|RuntimeException e){try{stop();}catch(GuardFailure ignored){}return;}
                }
            },"aic-linux-armed-monitor");
            monitor.setDaemon(true);monitor.start();
        }
        private void attachWorker()throws Exception{
            long began=boot();
            while(elapsed(began,boot())<Math.min(spec.wallMs(),5000L)*1_000_000L){
                Map<String,String> p=config.manager.show(unit,"MainPID","InvocationID","ControlGroup","ActiveState");
                require(invocation.equals(p.get("InvocationID"))&&leaf.equals(cgroupPath(p.get("ControlGroup"))),
                        "Worker service identity changed");
                long pid=Long.parseLong(p.getOrDefault("MainPID","0"));
                if(pid>0&&census(leaf).contains(pid)&&(!config.nativeGate||pid==gatePid)){
                    String actualGeneration=generation(pid);
                    byte[] cmd=readLimited(PROC.resolve(Long.toString(pid)).resolve("cmdline"),MAX_CONTROL_BYTES);
                    List<String> actual=new ArrayList<>();
                    int start=0;
                    for(int n=0;n<cmd.length;n++)if(cmd[n]==0){
                        actual.add(new String(cmd,start,n-start,StandardCharsets.UTF_8));start=n+1;
                    }
                    if(start==cmd.length&&actual.equals(spec.argv())&&actualGeneration.equals(generation(pid))){
                        if(config.nativeGate)require(gateGeneration.equals(actualGeneration),"Worker physical identity differs from armed gate");
                        String namespaceStatus=read(PROC.resolve(Long.toString(pid)).resolve("status"));
                        String nsPid=namespaceStatus.lines().filter(x->x.startsWith("NSpid:")).findFirst().orElseThrow();
                        String[] ids=nsPid.substring("NSpid:".length()).trim().split("\\s+");
                        require(ids.length>1&&Long.parseLong(ids[0])==pid&&actualGeneration.equals(generation(pid)),
                                "Worker namespace/physical generation identity mismatch");
                        long localPid=Long.parseLong(ids[ids.length-1]);require(localPid>0,"Worker local PID unavailable");
                        InputStream input=config.nativeGate?observations:launch.getInputStream();
                        OutputStream output=config.nativeGate?commands:launch.getOutputStream();
                        workerPipe=new R8ExecutionGuard.WorkerPipe(new R8GuardChannel.Transport(input,output,()->{
                            try{output.close();}finally{input.close();}
                        }),pid,actualGeneration,Map.of("unit",unit,"invocation",invocation,"leaf",leaf.toString(),
                                "actualPid",pid,"localPid",localPid,"actualGeneration",actualGeneration,"argvObserved",true));
                        run.actorObservation(Map.of("operationId",spec.operationId(),"domain",spec.domain().name(),"pid",pid,
                                "generation",actualGeneration,"role","WORKER_EXEC_OBSERVED","invocation",invocation,
                                "observedMonoNs",boot(),"localPid",localPid));
                        return;
                    }
                }
                sample();Thread.sleep(10);
            }
            throw new IOException("Actual admitted worker identity/protocol pipe not established");
        }

        private long boot() throws Exception { return R8LinuxTime.now(config.nativeGate); }
        private long elapsed(long from,long to) { return R8LinuxTime.elapsedUpper(config.nativeGate,from,to); }

        private void verifyNamespaceAndIsolation(long pid) throws IOException {
            Path member = PROC.resolve(Long.toString(pid));
            for (String ns : List.of("pid", "mnt", "net"))
                require(!Files.readSymbolicLink(member.resolve("ns").resolve(ns))
                                .equals(Files.readSymbolicLink(PROC.resolve("self/ns").resolve(ns))),
                        "namespace not isolated: " + ns);
            String status = read(member.resolve("status"));
            require(status.lines().anyMatch(x -> x.trim().matches("NoNewPrivs:\\s+1"))
                    && status.lines().anyMatch(x -> x.trim().matches("Seccomp:\\s+2"))
                    && status.lines().anyMatch(x -> x.trim().matches("CapEff:\\s+0+"))
                    && status.lines().anyMatch(x -> x.trim().matches("CapBnd:\\s+0+")),
                    "actual privilege/seccomp readback unavailable");
            require(Files.isSameFile(member.resolve("root"),config.isolation),
                    "actual isolated root identity mismatch");
        }

        private void identity() throws IOException {
            require(leaf != null && Files.exists(leaf, LinkOption.NOFOLLOW_LINKS), "cgroup missing");
            Object key = Files.readAttributes(leaf, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).fileKey();
            require(leafKey != null && leafKey.equals(key), "leaf cgroup identity changed");
        }

        @Override public synchronized Sample sample() throws GuardFailure {
            try {
                identity();
                long now = boot();
                List<Long> before = census(leaf);
                Map<String, Object> members = new LinkedHashMap<>();
                long rss = 0;
                for (long pid : before) {
                    int fd = config.nativeGate ? R8LinuxClock.pidfd(Math.toIntExact(pid)) : -1;
                    try {
                        String first = generation(pid);
                        Map<String, Long> raw = smaps(pid);
                        long resident = Math.addExact(raw.get("Rss"), Math.addExact(raw.getOrDefault("Shared_Hugetlb", 0L),
                                raw.getOrDefault("Private_Hugetlb", 0L)));
                        require(first.equals(generation(pid)), "PID identity changed");
                        rss = Math.addExact(rss, resident);
                        members.put(Long.toString(pid), Map.of("start", first, "residentBytes", resident,
                                "rawBytes", raw, "observedNs", boot(), "pidfdObserved", fd >= 0,
                                "identityMethod", fd >= 0 ? "PIDFD_AND_START_TICK" : "CLOSED_CGROUP_AND_START_TICK"));
                    } finally { if (fd >= 0) R8LinuxClock.closeFd(fd); }
                }
                require(before.equals(census(leaf)), "incomplete member census");
                // Parent census is independent of the current leaf and
                // includes every concurrently admitted compiler/native unit.
                Map<Long,Domain> wholeBefore=run.census();
                require(wholeBefore.keySet().containsAll(before),"leaf missing from whole-run census");
                long wholeRss=0;
                Map<Domain,Long> groupRss=new java.util.EnumMap<>(Domain.class);
                Map<String,Object> parentMembers=new LinkedHashMap<>();
                for(long pid:wholeBefore.keySet()) {
                    int fd=config.nativeGate?R8LinuxClock.pidfd(Math.toIntExact(pid)):-1;
                    try{
                        String identity=generation(pid);
                        Map<String,Long> raw=smaps(pid);
                        long resident=Math.addExact(raw.get("Rss"),Math.addExact(raw.getOrDefault("Shared_Hugetlb",0L),
                                raw.getOrDefault("Private_Hugetlb",0L)));
                        require(identity.equals(generation(pid)),"whole-run PID identity changed");
                        wholeRss=Math.addExact(wholeRss,resident);
                        groupRss.merge(wholeBefore.get(pid),resident,Math::addExact);
                        parentMembers.put(Long.toString(pid),Map.of("start",identity,"residentBytes",resident,"rawBytes",raw,
                                "group",wholeBefore.get(pid).name(),"observedNs",boot(),"pidfdObserved",fd>=0));
                    }finally{if(fd>=0)R8LinuxClock.closeFd(fd);}
                }
                Map<Long,Domain> wholeAfter=run.census();
                require(wholeBefore.equals(wholeAfter),"incomplete whole-run member census");
                run.observePeak(wholeRss);
                peakRss=Math.max(peakRss,rss);
                Map<String, Long> cpu = counters(leaf.resolve("cpu.stat"));
                long cpuNs = Math.multiplyExact(cpu.get("usage_usec"), 1000);
                require(cpuNs >= lastCpu, "cumulative CPU regressed");
                long end = boot();
                require(elapsed(now,end) <= 200_000_000L, "resident sweep deadline exceeded");
                require(lastSample == 0 || elapsed(lastSample,end) <= 500_000_000L, "unobserved sample gap");
                lastSample = end; lastCpu = cpuNs;
                Map<String, Object> evidence = new LinkedHashMap<>();
                evidence.put("unit", unit); evidence.put("invocation", invocation); evidence.put("leaf", leaf.toString());
                Map<String,Long> parentCpu=counters(config.parent.resolve("cpu.stat"));
                evidence.put("rawCpu", cpu); evidence.put("rawParentCpu", parentCpu);
                Map<String,Long> memoryEvents=counters(leaf.resolve("memory.events"));
                Map<String,Long> pidsEvents=counters(leaf.resolve("pids.events"));
                evidence.put("members", members); evidence.put("memoryEvents", memoryEvents);
                evidence.put("parentMembers",parentMembers);evidence.put("wholeRunRssBytes",wholeRss);
                evidence.put("sweepStartedNs",now);evidence.put("sweepCompletedNs",end);
                Map<String,String> membershipBefore=new LinkedHashMap<>(),membershipAfter=new LinkedHashMap<>();
                wholeBefore.forEach((pid,d)->membershipBefore.put(Long.toString(pid),d.name()));
                wholeAfter.forEach((pid,d)->membershipAfter.put(Long.toString(pid),d.name()));
                evidence.put("membershipBefore",membershipBefore);evidence.put("membershipAfter",membershipAfter);
                Map<Domain,Long> groupCpu=run.groupCpu();
                Map<String,Long> groupedCpu=new LinkedHashMap<>(),groupedRss=new LinkedHashMap<>();
                groupCpu.forEach((d,v)->groupedCpu.put(d.name(),v));groupRss.forEach((d,v)->groupedRss.put(d.name(),v));
                Map<String,Long> groupedCpuRaw=new LinkedHashMap<>(),groupedWall=new LinkedHashMap<>();
                groupCpu.forEach((d,v)->groupedCpuRaw.put(d.name(),v/1000));
                synchronized(run){for(Domain d:run.groupStart.keySet())groupedWall.put(d.name(),run.groupWall(d,end));}
                for(Domain d:Domain.values()){
                    groupedCpu.putIfAbsent(d.name(),0L);groupedRss.putIfAbsent(d.name(),0L);
                    groupedCpuRaw.putIfAbsent(d.name(),0L);groupedWall.putIfAbsent(d.name(),0L);
                }
                evidence.put("groupCpuNs",groupedCpu);evidence.put("groupRssBytes",groupedRss);
                evidence.put("groupCpuRawUsageUsec",groupedCpuRaw);evidence.put("groupWallNsUpper",groupedWall);
                Map<Domain,Long> groupTasks=new java.util.EnumMap<>(Domain.class);
                synchronized(run){for(var active:run.activeUnits.entrySet())if(active.getValue().armed()){
                    Path activeLeaf=config.parent.resolve(active.getKey());groupTasks.merge(active.getValue().domain(),Long.parseLong(read(activeLeaf.resolve("pids.current")).trim()),Math::addExact);
                }}
                Map<String,Long> actualTaskCounts=new LinkedHashMap<>();for(Domain d:Domain.values())actualTaskCounts.put(d.name(),groupTasks.getOrDefault(d,0L));evidence.put("actual_group_pids_current",actualTaskCounts);
                long wholeCpu=Math.subtractExact(Math.multiplyExact(parentCpu.get("usage_usec"),1000L),run.initialCpuNs);
                long wholeWall=R8LinuxTime.elapsedUpper(config.nativeGate,run.initialBootNs,end);
                evidence.put("wholeRunCpuNs",wholeCpu);evidence.put("wholeRunWallNsUpper",wholeWall);
                boolean groupExceeded=groupCpu.getOrDefault(Domain.COMPILER,0L)>180_000_000_000L
                        ||groupCpu.getOrDefault(Domain.NATIVE,0L)>30_000_000_000L
                        ||groupRss.getOrDefault(Domain.COMPILER,0L)>2147483648L
                        ||groupRss.getOrDefault(Domain.NATIVE,0L)>1073741824L
                        ||groupTasks.getOrDefault(Domain.COMPILER,0L)>config.compilerTasks||groupTasks.getOrDefault(Domain.NATIVE,0L)>16
                        ||run.groupWall(spec.domain(),end)>(spec.domain()==Domain.COMPILER?300_000_000_000L:60_000_000_000L)
                        ||wholeCpu>210_000_000_000L||wholeRss>3221225472L||wholeWall>600_000_000_000L;
                if(groupExceeded)run.stopForWholeViolation();
                evidence.put("memoryCharge", read(leaf.resolve("memory.current")).trim());
                evidence.put("pidsEvents", pidsEvents);
                evidence.put("wallNsUpper", elapsed(startBoot,end)); evidence.put("measuredCpuNs", cpuNs);
                evidence.put("clockPrecisionNs",config.nativeGate ? 1 : 10_000_000);
                resourceViolation |= cpuNs>Math.multiplyExact(spec.cpuMs(),1_000_000L)||rss>spec.rssBytes()
                        || before.size()>spec.processLimit()||elapsed(startBoot,end)>Math.multiplyExact(spec.wallMs(),1_000_000L)
                        ||memoryEvents.getOrDefault("oom",0L)>0||memoryEvents.getOrDefault("oom_kill",0L)>0
                        ||pidsEvents.getOrDefault("max",0L)>0||run.violation;
                if (nativeOut != null || nativeErr!=null) {
                    resourceViolation|=nativeOut!=null&&nativeOut.limitExceeded||nativeErr!=null&&nativeErr.limitExceeded;
                    require((nativeOut==null||!nativeOut.failed||nativeOut.limitExceeded)
                            &&(nativeErr==null||!nativeErr.failed||nativeErr.limitExceeded),"output capture incomplete");
                }
                evidence.put("resource_violation",resourceViolation);
                return new Sample(end, Math.addExact(cpuNs, 999_999L) / 1_000_000L, rss, before.size(), before, true, evidence);
            } catch (Exception | LinkageError e) {
                complete = false;
                run.known = false;
                throw new GuardFailure("E_GUARD_UNKNOWN", String.valueOf(e.getMessage()), admitted);
            }
        }

        @Override public synchronized boolean exited() throws GuardFailure {
            if(spec.domain()==Domain.NATIVE){Map<String,Object> exit=linkMeter==null?null:linkMeter.kernelExit();if(exit==null)return false;observedExitEvidence=exit;int status=Integer.parseInt((String)exit.get("native_status"));observedExit="NORMAL_EXIT".equals(exit.get("kind"))?status:128+status;return true;}
            if (!config.nativeGate||worker()||spec.domain()==Domain.COMPILER) {
                try {
                    Map<String,String> p=config.manager.show(unit,"InvocationID","SubState","ExecMainCode","ExecMainStatus",
                            "ExecMainStartTimestampMonotonic","Result");
                    require(invocation.equals(p.get("InvocationID")),"terminal manager invocation mismatch");
                    if (!"stop-post".equals(p.get("SubState"))) return false;
                    if(spec.domain()==Domain.COMPILER&&!observePost())return false;
                    require(Long.parseLong(p.get("ExecMainStartTimestampMonotonic"))>0,
                            "manager main process start not established");
                    int code=Integer.parseInt(p.get("ExecMainCode")), value=Integer.parseInt(p.get("ExecMainStatus"));
                    require(code==1||code==2||code==3,"manager terminal mode unknown");
                    observedExit=code==1?value:128+value;
                    observedExitEvidence=Map.of("kind",code==1?"NORMAL_EXIT":"SIGNAL","source","systemd ExecMainCode/ExecMainStatus","invocation",invocation,"native_status",Integer.toString(value),"manager_code",Integer.toString(code));
                    return true;
                } catch (Exception e) {
                    complete=false;run.known=false;
                    throw new GuardFailure("E_GUARD_UNKNOWN",String.valueOf(e.getMessage()),admitted);
                }
            }
            if (terminalRead == null || !terminalRead.isDone()) {
                if (launch != null && launch.isAlive()) return false;
                complete = false;
                throw new GuardFailure("E_GUARD_UNKNOWN", "gate ended without actual payload result", admitted);
            }
            try {
                String[] parts = terminalRead.get().trim().split(":");
                require(parts.length == 3 && nonce.equals(parts[0]), "invalid gate result identity");
                observedExit = Integer.parseInt(parts[1]);
                observedExitEvidence=Map.of("kind","UNKNOWN","source","guarded Java launch gate","native_status",Integer.toString(observedExit),"reason","Java process exit value alone does not distinguish signal from normal exit");
                resourceViolation|="LIMIT".equals(parts[2]);
                require("COMPLETE".equals(parts[2])||"LIMIT".equals(parts[2]), "payload terminal/output observation incomplete");
                return true;
            } catch (Exception e) {
                complete = false;
                throw new GuardFailure("E_GUARD_UNKNOWN", String.valueOf(e.getMessage()), admitted);
            }
        }

        @Override public synchronized int exitCode() throws GuardFailure {
            if (!exited()) throw new GuardFailure("E_GUARD_UNKNOWN", "payload exit unobserved", admitted);
            return observedExit;
        }

        @Override public synchronized Map<String,Object> terminalExitEvidence(){return observedExitEvidence;}

        @Override public synchronized Stop stop() throws GuardFailure {
            if (terminal != null) return terminal;
            if(spec.domain()==Domain.NATIVE)return stopNative();
            try {
                long request = boot();
                if (launch == null) {settleUnknownActors();boolean known=!creationInvoked;run.finished(unit,known,0); return terminal = new Stop(known,known,Map.of("payloadStarted",false)); }
                if (leaf == null) {
                    Map<String, String> p = config.manager.show(unit, "ControlGroup", "InvocationID");
                    leaf = cgroupPath(p.get("ControlGroup"));
                    require(leaf.getParent().equals(config.parent), "unbound failed-start cgroup");
                    leafKey = Files.readAttributes(leaf, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).fileKey();
                    invocation = p.get("InvocationID");
                }
                identity();
                if(effectBroker!=null) {
                    try {effectBroker.closeAdmissions();}catch(GuardFailure e){complete=false;}
                }
                boolean gateKnown=complete;
                long gateClosed=boot();
                Map<String, Long> before = counters(leaf.resolve("cpu.stat"));
                // Preserve final CPU and actor history while the fixed stop-post gate holds the service. If main is live,
                // terminate its exact cgroup first and observe the ensuing pre-reserved stop-post birth before removing it.
                boolean hadPost=observePost();
                long signalRequested=boot();
                String signalRequestedUtc=java.time.Instant.now().toString();
                Files.writeString(leaf.resolve("cgroup.kill"), "1", StandardCharsets.UTF_8);
                long signalReturned=boot();
                long stopSignalLatency=elapsed(request,boot());
                complete&=stopSignalLatency<=100_000_000L;
                if(!hadPost){
                    while(!observePost()){
                        require(elapsed(request,boot())<5_000_000_000L,"Actual manager stop-post actor not observed after guarded termination");Thread.sleep(5);
                    }
                    Files.writeString(leaf.resolve("cgroup.kill"),"1",StandardCharsets.UTF_8);
                }
                while (true) {
                    identity();
                    if (counters(leaf.resolve("cgroup.events")).getOrDefault("populated", -1L) == 0
                            && census(leaf).isEmpty()) break;
                    require(elapsed(request,boot()) < 5_000_000_000L, "cgroup did not become empty");
                    Thread.sleep(10);
                }
                Map<String, Long> after = counters(leaf.resolve("cpu.stat"));
                long quiescence=boot();
                String observedUtc=java.time.Instant.now().toString();
                require(after.get("usage_usec") >= before.get("usage_usec"), "final CPU regressed");
                Map<String, Object> evidence = new LinkedHashMap<>(Map.of("unit", unit, "invocation", invocation,
                        "stopRequestNs", request, "stopObservedNs", boot(),
                        "populated", 0, "members", List.of(), "finalCpuStat", after,
                        "parentFinalCpuStat", counters(config.parent.resolve("cpu.stat")),
                        "memoryEvents", counters(leaf.resolve("memory.events"))));
                evidence.put("stopSignalLatencyNs",stopSignalLatency);
                evidence.put("wallNsUpper",elapsed(startBoot,boot()));
                if(gateKnown)evidence.put("gateClosedMonoNs",gateClosed);
                evidence.put("stopRequestedMonoNs",signalRequested);
                evidence.put("stopRequestedAtUtc",signalRequestedUtc);
                evidence.put("stopReturnedMonoNs",signalReturned);
                evidence.put("quiescenceMonoNs",quiescence);
                evidence.put("terminationObservedAtUtc",observedUtc);
                evidence.put("stopRequestResult","CGROUP_KILL_WRITE_OBSERVED");
                evidence.put("finalMembership",List.of());
                long finalCpu=Math.multiplyExact(after.get("usage_usec"),1000L);
                evidence.put("finalMeasuredCpuNs",finalCpu);
                run.actorObservation(Map.of("operationId",spec.operationId(),"domain",spec.domain().name(),
                        "invocation",invocation,"role","SCOPED_TERMINATION_OBSERVED","observedMonoNs",quiescence,
                        "observedUtc",observedUtc,"finalMembership",List.of(),"finalMeasuredCpuNs",finalCpu));
                Map<Domain,Long> finalGroups=run.groupCpu();
                resourceViolation|=finalCpu>Math.multiplyExact(spec.cpuMs(),1_000_000L)
                        ||peakRss>spec.rssBytes()||elapsed(startBoot,boot())>Math.multiplyExact(spec.wallMs(),1_000_000L)
                        ||nativeOut!=null&&nativeOut.limitExceeded||nativeErr!=null&&nativeErr.limitExceeded
                        ||finalGroups.getOrDefault(Domain.COMPILER,0L)>180_000_000_000L
                        ||finalGroups.getOrDefault(Domain.NATIVE,0L)>30_000_000_000L||run.violation;
                evidence.put("resource_violation",resourceViolation);
                if(nativeOutThread!=null){nativeOutThread.join(500);complete&=!nativeOutThread.isAlive()&&(!nativeOut.failed||nativeOut.limitExceeded);}
                if(nativeErrThread!=null){nativeErrThread.join(500);complete&=!nativeErrThread.isAlive()&&(!nativeErr.failed||nativeErr.limitExceeded);}
                if(effectBroker!=null) {
                    try {R8PosixBrokerBinding.Settlement settled=effectBroker.settlementEvidence();
                        complete&=settled!=null&&settled.exact(brokerDomain)&&settled.complete();
                        if(settled!=null)evidence.put("effectBroker",settled.evidence());
                    }catch(GuardFailure e){complete=false;}
                }
                managerStopDispatched=true;
                evidence.put("actualManagerStopJob",config.manager.stop(unit,invocation));
                if (commands != null) commands.close();
                if (observations != null) observations.close();
                require(postActor!=null&&clientActor!=null&&mainActor!=null,"Actual compiler actor population incomplete");
                config.actors.retire(postActor,new R8ProtectedActorAuthority.TerminalObservation(spec.operationId(),postActor,true,Json.obj("kind","ACTUAL_LINUX_STOP_POST_RETIREMENT","invocation",invocation,"actual_cgroup_quiescent",true,"actual_final_cpu_ns",Long.toString(finalCpu))));
                require(launch.waitFor(500,TimeUnit.MILLISECONDS)&&!launch.isAlive(),"Actual manager client retirement unavailable");
                config.actors.retire(clientActor,new R8ProtectedActorAuthority.TerminalObservation(spec.operationId(),clientActor,true,Json.obj("kind","ACTUAL_LINUX_MANAGER_CLIENT_RETIREMENT","unit",unit,"invocation",invocation,"actual_process_exit_code",Integer.toString(launch.exitValue()))));
                actorsSettled=true;
                run.finished(unit,complete,finalCpu);
                return terminal = new Stop(true, complete, evidence);
            } catch (Exception | LinkageError e) {
                complete = false;
                settleUnknownActors();
                run.finished(unit,false,0);
                try {
                    if(leaf!=null){identity();Files.writeString(leaf.resolve("cgroup.kill"),"1",StandardCharsets.UTF_8);}
                    if(!managerStopDispatched&&launch!=null&&invocation!=null){managerStopDispatched=true;config.manager.stop(unit,invocation);}
                } catch(Exception ignored) { /* actual stop result remains unresolved */ }
                return terminal = new Stop(false, false, Map.of("unit", unit, "error", String.valueOf(e.getMessage())));
            }
        }

        private Stop stopNative(){
            R8GuardSupervisor supervisor=(R8GuardSupervisor)spec.control().get("actualGuardSupervisor");
            try{
                if(nativePermit!=null&&!nativePermitWritten)supervisor.cancelUnusedNativeReceiptSlot(nativePermit);
                if(!creationInvoked){settleUnknownActors();run.finished(unit,true,0);return terminal=new Stop(true,true,Map.of("payloadStarted",false));}
                long request=boot();if(leaf==null){Map<String,String> p=config.manager.show(unit,"ControlGroup","InvocationID");leaf=cgroupPath(p.get("ControlGroup"));require(leaf.getParent().equals(config.parent),"Actual native failed-start cgroup scope differs");leafKey=Files.readAttributes(leaf,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS).fileKey();invocation=p.get("InvocationID");}
                identity();if(effectBroker!=null)effectBroker.closeAdmissions();long gateClosed=boot();Map<String,Long> before=counters(leaf.resolve("cpu.stat"));long signalRequested=boot();String requestedUtc=java.time.Instant.now().toString();Files.writeString(leaf.resolve("cgroup.kill"),"1",StandardCharsets.UTF_8);long signalReturned=boot();
                while(true){identity();if(counters(leaf.resolve("cgroup.events")).getOrDefault("populated",-1L)==0&&census(leaf).isEmpty())break;require(elapsed(request,boot())<5_000_000_000L,"Actual native cgroup did not become quiescent");Thread.sleep(5);}
                long quiescence=boot(),stopLatency=elapsed(request,signalReturned);String observedUtc=java.time.Instant.now().toString();Map<String,Long> after=counters(leaf.resolve("cpu.stat"));require(after.get("usage_usec")>=before.get("usage_usec"),"Actual native final CPU regressed");long finalCpu=Math.multiplyExact(after.get("usage_usec"),1000L);complete&=stopLatency<=100_000_000L;
                Map<Domain,Long> finalGroups=run.groupCpu();resourceViolation|=finalCpu>Math.multiplyExact(spec.cpuMs(),1_000_000L)||peakRss>spec.rssBytes()||elapsed(startBoot,boot())>Math.multiplyExact(spec.wallMs(),1_000_000L)||finalGroups.getOrDefault(Domain.NATIVE,0L)>30_000_000_000L||run.violation;
                Map<String,Object> result=new LinkedHashMap<>(Json.obj("unit",unit,"invocation",invocation,"stopRequestNs",request,"stopObservedNs",boot(),"populated",0,"members",List.of(),"finalCpuStat",after,"parentFinalCpuStat",counters(config.parent.resolve("cpu.stat")),"memoryEvents",counters(leaf.resolve("memory.events")),"stopSignalLatencyNs",stopLatency,"wallNsUpper",elapsed(startBoot,boot()),"gateClosedMonoNs",gateClosed,"stopRequestedMonoNs",signalRequested,"stopRequestedAtUtc",requestedUtc,"stopReturnedMonoNs",signalReturned,"quiescenceMonoNs",quiescence,"terminationObservedAtUtc",observedUtc,"stopRequestResult","CGROUP_KILL_WRITE_OBSERVED","finalMembership",List.of(),"finalMeasuredCpuNs",finalCpu,"resource_violation",resourceViolation));
                Map<String,Object> exit=linkMeter==null?null:linkMeter.awaitNativeExit();require(exit!=null&&mainActor!=null&&nativeSlice!=null,"Actual native root kernel terminal observation unavailable");observedExitEvidence=exit;int value=Integer.parseInt((String)exit.get("native_status"));observedExit="NORMAL_EXIT".equals(exit.get("kind"))?value:128+value;result.put("actual_native_kernel_exit",exit);
                var managerExit=config.manager.show(unit,"InvocationID","ExecMainCode","ExecMainStatus");require(invocation.equals(managerExit.get("InvocationID"))&&Integer.parseInt(managerExit.get("ExecMainStatus"))==value&&("NORMAL_EXIT".equals(exit.get("kind"))?"1".equals(managerExit.get("ExecMainCode")):Set.of("2","3").contains(managerExit.get("ExecMainCode"))),"Actual native manager exit and ptrace terminal differ");
                config.actors.nativeRetire(nativeSlice,mainActor,new R8ProtectedActorAuthority.TerminalObservation(spec.operationId(),mainActor,true,Json.obj("kind","ACTUAL_LINUX_NATIVE_ROOT_RETIREMENT","kernel_exit",exit,"manager_exit",managerExit,"actual_cgroup_quiescent",true,"actual_final_cpu_ns",Long.toString(finalCpu))));
                if(effectBroker!=null){var settled=effectBroker.settlementEvidence();complete&=settled!=null&&settled.exact(brokerDomain)&&settled.complete();if(settled!=null){result.put("effectBroker",settled.evidence());if(settled.exact(brokerDomain)&&settled.complete()&&Boolean.TRUE.equals(settled.observations().get("known_resource_violation"))){resourceViolation=true;result.put("resource_violation",true);}}}else complete=false;
                managerStopDispatched=true;result.put("actualManagerStopJob",config.manager.stop(unit,invocation));actorsSettled=complete;if(!complete)settleUnknownActors();run.finished(unit,complete,finalCpu);return terminal=new Stop(true,complete,result);
            }catch(Exception|LinkageError failure){complete=false;settleUnknownActors();run.finished(unit,false,0);try{if(leaf!=null){identity();Files.writeString(leaf.resolve("cgroup.kill"),"1",StandardCharsets.UTF_8);}if(!managerStopDispatched&&invocation!=null){managerStopDispatched=true;config.manager.stop(unit,invocation);}}catch(Exception ignored){}return terminal=new Stop(false,false,Json.obj("unit",unit,"error",String.valueOf(failure.getMessage())));}
        }

        @Override public void close() {
            try { stop(); } catch (GuardFailure ignored) { /* uncertainty remains unpublishable */ }
        }
    }

    /** RV64 JDK17 standard service-manager pre/post command. PRE terminates
     * before payload exec, POST holds the leaf until final observation. */
    public static final class NioGate {
        public static void main(String[] args) throws Exception {
            if (args.length!=3) System.exit(126);
            Path gate=Path.of(args[0]);
            if ("PRE".equals(args[2])) {
                Files.writeString(gate.resolve("ready"),args[1]+":"+ProcessHandle.current().pid(),
                        StandardCharsets.UTF_8,StandardOpenOption.CREATE_NEW);
                long deadline=System.nanoTime()+5_000_000_000L;
                while(!Files.exists(gate.resolve("permit"),LinkOption.NOFOLLOW_LINKS)) {
                    if(System.nanoTime()>=deadline)System.exit(126);
                    Thread.sleep(5);
                }
                if(!read(gate.resolve("permit")).equals(args[1]))System.exit(126);
            } else if ("POST".equals(args[2])) {
                // No result data comes from this process. The manager's
                // own ExecMain status is the terminal source.
                Thread.sleep(5000);
            } else System.exit(126);
        }
    }
    public static final class PostGate{
        public static void main(String[] args)throws Exception{if(args.length!=0)System.exit(126);R8LinuxClock.protectBootstrap();R8LinuxClock.installNoChildProcessFilter();Thread.sleep(5000);}
    }

    public static final class NativeBootstrap {
        public static void main(String[] args)throws Exception{
            require(args.length==2&&args[1].matches("[0-9a-f]{64}"),"Actual native bootstrap source differs");R8LinuxClock.protectBootstrap();Path path=Path.of(args[0]);require(path.isAbsolute()&&path.equals(path.normalize())&&Files.isRegularFile(path,LinkOption.NOFOLLOW_LINKS),"Actual native bootstrap plan path unavailable");
            byte[] data=readLimited(path,MAX_CONTROL_BYTES);require(Archive.sha256(data).equals(args[1]),"Actual native bootstrap plan digest differs");Map<String,Object> m=Json.object(Json.parse(data));require(m.keySet().equals(Set.of("nonce","gateThread","permit","argv","environment","workingDirectory","stdin","stdout","stderr","wallMs","backings")),"Actual native bootstrap plan shape differs");
            List<Object> backings=Json.array(m.get("backings"));require(backings.size()>=1&&backings.size()<=Integer.MAX_VALUE-3&&Integer.toString(backings.size()).equals(System.getenv("LISTEN_FDS"))&&Long.toString(ProcessHandle.current().pid()).equals(System.getenv("LISTEN_PID")),"Actual inherited manager descriptor population differs");
            List<String> names=new ArrayList<>();Set<String> backingIdentities=new LinkedHashSet<>();for(int i=0;i<backings.size();i++){Map<String,Object> backing=Json.object(backings.get(i));String name=Json.text(backing.get("name"));require(backing.keySet().equals(Set.of("device","inode","bytes","descriptor","name"))&&Integer.toString(3+i).equals(backing.get("descriptor"))&&R8LinuxProtectedMapping.validTransferName(i+3,name)&&backingIdentities.add(Json.text(backing.get("device"))+":"+Json.text(backing.get("inode"))),"Actual manager backing descriptor differs");names.add(name);R8LinuxProtectedMapping.verifyTransferredDescriptor(Path.of("/proc/self/fd/"+(3+i)),Json.text(backing.get("device")),Json.text(backing.get("inode")),R8Budget.unsigned(backing.get("bytes")));}
            require(String.join(":",names).equals(System.getenv("LISTEN_FDNAMES")),"Actual inherited manager descriptor names differ");
            Path permit=Path.of(Json.text(m.get("permit")));byte[] expected=Json.bytes(Json.obj("permit",Json.text(m.get("nonce"))));require(permit.isAbsolute()&&permit.equals(permit.normalize())&&!Files.exists(permit,LinkOption.NOFOLLOW_LINKS),"Actual native permit location differs");
            List<String> argv=Json.array(m.get("argv")).stream().map(Json::text).toList();Map<String,String> env=new LinkedHashMap<>();Json.object(m.get("environment")).forEach((k,v)->env.put(k,Json.text(v)));
            long deadline=Math.addExact(System.nanoTime(),TimeUnit.MILLISECONDS.toNanos(Long.parseLong(Json.text(m.get("wallMs")))));R8LinuxClock.prepareWorkerExec();R8LinuxClock.installNoChildProcessFilter();R8LinuxClock.nameNativeGateThread(Json.text(m.get("gateThread")));
            while(!Files.exists(permit,LinkOption.NOFOLLOW_LINKS)){require(System.nanoTime()<deadline,"Actual native bootstrap permit deadline exceeded");Thread.sleep(1);}
            require(Files.isRegularFile(permit,LinkOption.NOFOLLOW_LINKS)&&java.util.Arrays.equals(expected,readLimited(permit,expected.length)),"Actual native bootstrap permit differs");R8LinuxClock.execNativeWithLedger(Json.text(m.get("workingDirectory")),argv,env,Json.text(m.get("stdin")),Json.text(m.get("stdout")),Json.text(m.get("stderr")),backings.size());throw new IllegalStateException("Guarded Linux native exec returned");
        }
    }

    /** Product-owned trusted gate. The admitted payload is a descendant of the
     * manager-created, non-migratable cgroup, never an unattached child. */
    public static final class Bootstrap {
        public static void main(String[] args) throws Exception {
            if (args.length != 0) System.exit(126);
            R8LinuxClock.protectBootstrap();
            DataInputStream control = new DataInputStream(System.in);
            DataOutputStream report = new DataOutputStream(System.out);
            int size = control.readInt();
            if (size < 1 || size > MAX_CONTROL_BYTES) System.exit(126);
            byte[] data = control.readNBytes(size);
            if (data.length != size) System.exit(126);
            Map<String, Object> m = Json.object(Json.parse(data));
            String nonce = Json.text(m.get("nonce"));
            long wallMs = Long.parseLong(Json.text(m.get("wallMs")));
            boolean compiler=Boolean.TRUE.equals(m.get("compilerSamePid"));
            if(compiler)R8LinuxClock.prepareWorkerExec();
            int filters=compiler?R8LinuxClock.installNoChildProcessFilter():0;
            report.writeUTF(nonce + ":" + ProcessHandle.current().pid()+":"+filters+":"+R8LinuxClock.currentTid()); report.flush();
            long deadline = Math.addExact(System.nanoTime(), TimeUnit.MILLISECONDS.toNanos(wallMs));
            if (control.read() != 1) System.exit(126);
            if(Boolean.TRUE.equals(m.get("guardWorker"))){
                List<String> argv=Json.array(m.get("argv")).stream().map(Json::text).toList();
                Map<String,String> env=new LinkedHashMap<>();
                Json.object(m.get("environment")).forEach((k,v)->env.put(k,Json.text(v)));
                R8LinuxClock.execWorker(Json.text(m.get("workingDirectory")),argv,env,
                        Json.text(m.get("stderr")));
                throw new IllegalStateException("guarded worker exec returned");
            }
            if(compiler){
                List<String> argv=Json.array(m.get("argv")).stream().map(Json::text).toList();
                Map<String,String> env=new LinkedHashMap<>();Json.object(m.get("environment")).forEach((k,v)->env.put(k,Json.text(v)));
                R8LinuxClock.execCompilerTool(Json.text(m.get("workingDirectory")),argv,env,Json.text(m.get("stdin")),Json.text(m.get("stdout")),Json.text(m.get("stderr")));
                throw new IllegalStateException("guarded compiler tool exec returned");
            }
            // Channel loss is a failure of the exact transient service.
            // Manager KillMode=control-group closes descendants independently.
            Thread disconnect = new Thread(() -> {
                try { control.read(); } catch (IOException ignored) {}
                Runtime.getRuntime().halt(125);
            }, "aic-linux-control-liveness");
            disconnect.setDaemon(true); disconnect.start();
            List<String> argv = Json.array(m.get("argv")).stream().map(Json::text).toList();
            ProcessBuilder pb = new ProcessBuilder(argv);
            pb.directory(Path.of(Json.text(m.get("workingDirectory"))).toFile());
            pb.environment().clear();
            Json.object(m.get("environment")).forEach((k, v) -> pb.environment().put(k, Json.text(v)));
            String stdin = Json.text(m.get("stdin"));
            pb.redirectInput(Path.of(stdin.isEmpty() ? "/dev/null" : stdin).toFile());
            long max = Long.parseLong(Json.text(m.get("outputLimit")));
            AtomicLong used = new AtomicLong();
            Process child = pb.start();
            Pump out = new Pump(child.getInputStream(), Json.text(m.get("stdout")), used, max);
            Pump err = new Pump(child.getErrorStream(), Json.text(m.get("stderr")), used, max);
            Thread ot = new Thread(out, "aic-output"), et = new Thread(err, "aic-error");
            ot.start(); et.start();
            int result = child.waitFor();
            ot.join(); et.join();
            String state=out.limitExceeded||err.limitExceeded?"LIMIT":!out.failed&&!err.failed?"COMPLETE":"UNKNOWN";
            report.writeUTF(nonce + ":" + result + ":" + state);
            report.flush();
            // Retain the trusted gate for exact final cgroup observation.
            while (System.nanoTime() < deadline) Thread.sleep(20);
        }

        private static final class Pump implements Runnable {
            final InputStream input;
            final String destination;
            final AtomicLong used;
            final long limit;
            volatile boolean failed;
            volatile boolean limitExceeded;
            Pump(InputStream input, String destination, AtomicLong used, long limit) {
                this.input = input; this.destination = destination; this.used = used; this.limit = limit;
            }
            @Override public void run() {
                try (InputStream in = input; OutputStream out = destination.isEmpty() ? OutputStream.nullOutputStream()
                        : Files.newOutputStream(Path.of(destination), StandardOpenOption.CREATE_NEW)) {
                    byte[] bytes = new byte[8192];
                    int n;
                    while ((n = in.read(bytes)) != -1) {
                        long before = used.getAndAdd(n);
                        if (before < 0 || n > limit - before) { failed = true; limitExceeded=true; return; }
                        out.write(bytes, 0, n);
                    }
                } catch (IOException e) { failed = true; }
            }
        }
    }

    private static String servicePath(Path p) throws IOException {
        String v = p.toString();
        require(v.matches("/[A-Za-z0-9_./-]+"), "unambiguous service property path unavailable");
        return v;
    }
    private static Path cgroupPath(String value) throws IOException {
        require(value != null && value.startsWith("/") && !value.equals("/"), "missing manager cgroup path");
        Path p = CGROUP.resolve(value.substring(1)).normalize();
        require(p.startsWith(CGROUP) && !p.equals(CGROUP), "invalid manager cgroup path");
        return realDirectory(p);
    }
    private static Path sandboxFile(Path sandbox, Path inside) throws IOException {
        require(inside.isAbsolute() && inside.getNameCount() > 0, "absolute isolated image required");
        Path p = sandbox.resolve(inside.toString().substring(1)).normalize();
        require(p.startsWith(sandbox) && p.toRealPath().startsWith(sandbox), "isolated image escapes root");
        return p;
    }
    private static Path inRoot(Path root, Path p, boolean exists) throws IOException {
        require(p.isAbsolute() && p.normalize().startsWith(root), "run path outside approved root");
        p = p.normalize();
        if (exists) require(p.toRealPath().equals(p), "run path identity mismatch");
        else {
            require(p.getParent() != null && p.getParent().toRealPath().equals(p.getParent()), "run file parent mismatch");
            if (Files.exists(p, LinkOption.NOFOLLOW_LINKS))
                require(p.toRealPath().equals(p) && Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS), "unsafe run file");
        }
        return p;
    }
    private static Path realDirectory(Path p) throws IOException {
        p = p.toAbsolutePath().normalize();
        require(Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS) && p.toRealPath().equals(p), "directory identity not verified " + p);
        return p;
    }
    private static Path path(Map<String, Object> m, String k) throws IOException { return Path.of(string(m, k)); }
    private static String string(Map<String, Object> m, String k) throws IOException {
        Object x = m.get(k);
        require(x instanceof String && !((String) x).isBlank(), "missing trusted control " + k);
        return (String) x;
    }
    private static Path pinned(Map<String, Object> m, String key) throws Exception {
        Path p = path(m, key);
        require(p.isAbsolute() && p.toRealPath().equals(p.normalize()), "unverified tool path " + key);
        pin(p, string(m, key + "Sha256"));
        require(Files.isExecutable(p), "not executable " + key);
        return p;
    }
    private static void pin(Path p, String digest) throws Exception {
        require(digest.matches("[0-9a-f]{64}") && Files.isRegularFile(p), "unverified pinned file " + p);
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        try (InputStream in = Files.newInputStream(p)) {
            byte[] b = new byte[65536];
            int n;
            while ((n = in.read(b)) != -1) sha.update(b, 0, n);
        }
        require(digest.equals(HexFormat.of().formatHex(sha.digest())), "pinned byte identity mismatch " + p);
    }
    private static void require(boolean condition, String reason) throws IOException {
        if (!condition) throw new IOException(reason);
    }
    private static byte[] readLimited(Path p, int limit) throws IOException {
        try (InputStream in = Files.newInputStream(p, LinkOption.NOFOLLOW_LINKS)) {
            byte[] data = in.readNBytes(limit + 1);
            require(data.length <= limit, "control data over limit: " + p);
            return data;
        }
    }
    private static String read(Path p) throws IOException {
        return new String(readLimited(p, MAX_CONTROL_BYTES), StandardCharsets.UTF_8);
    }
    private static List<Long> census(Path root) throws IOException {
        LinkedHashSet<Long> seen = new LinkedHashSet<>();
        try (var stream = Files.walk(root)) {
            for (Path p : stream.filter(q -> Files.isDirectory(q, LinkOption.NOFOLLOW_LINKS)).toList()) {
                for (String line : read(p.resolve("cgroup.procs")).split("\\n")) {
                    if (!line.isBlank()) require(seen.add(Long.parseLong(line.trim())), "duplicate member");
                }
            }
        }
        return seen.stream().sorted().toList();
    }
    private static Map<String, Long> counters(Path p) throws IOException {
        Map<String, Long> result = new LinkedHashMap<>();
        for (String line : read(p).split("\\n")) {
            if (line.isBlank()) continue;
            String[] parts = line.trim().split("\\s+");
            require(parts.length == 2 && !result.containsKey(parts[0]), "invalid counter record " + p);
            long n = Long.parseLong(parts[1]);
            require(n >= 0, "negative OS counter " + p);
            result.put(parts[0], n);
        }
        return result;
    }
    private static String generation(long pid) throws IOException {
        String stat = read(PROC.resolve(Long.toString(pid)).resolve("stat"));
        int close = stat.lastIndexOf(')');
        require(close >= 0, "malformed proc stat");
        String[] tail = stat.substring(close + 2).trim().split("\\s+");
        require(tail.length > 19, "short proc stat");
        return tail[19]; // field 22, process start tick
    }
    private static Map<String, Long> smaps(long pid) throws IOException {
        Map<String, Long> result = new LinkedHashMap<>();
        for (String line : read(PROC.resolve(Long.toString(pid)).resolve("smaps_rollup")).split("\\n")) {
            int colon = line.indexOf(':');
            if (colon < 0) continue;
            String key = line.substring(0, colon);
            if (!Set.of("Rss", "Shared_Hugetlb", "Private_Hugetlb").contains(key)) continue;
            String[] parts = line.substring(colon + 1).trim().split("\\s+");
            require(parts.length == 2 && parts[1].equals("kB"), "unknown resident unit");
            long n = Long.parseLong(parts[0]);
            require(n >= 0 && !result.containsKey(key), "invalid resident observation");
            result.put(key, Math.multiplyExact(n, 1024));
        }
        require(result.containsKey("Rss"), "resident bytes unavailable");
        return result;
    }
}
