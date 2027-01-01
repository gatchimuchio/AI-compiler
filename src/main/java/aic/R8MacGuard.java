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
import aic.R8GuardChannel.Ref;

import java.io.IOException;
import java.io.InputStream;
import java.io.DataInputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/** DP20 Darwin provider. The supervisor owns its posix_spawn child directly,
 * and only this supervisor calls wait4 for that child. */
final class R8MacGuard implements Provider {
    /** Actual SDK and OS isolation/enforcement evidence bound by the trusted
     * host authority. The bootstrap also performs its own OS readback. */
    record HostIsolation(String osVersion,String sdkIdentity,Path approvedRoot,String sandboxSha256,
                         String executableSha256,Map<String,String> actualEvidenceRefs) {
        HostIsolation { actualEvidenceRefs=Map.copyOf(actualEvidenceRefs); }
    }
    private record Config(Path java, Path jar, Path root, Path controlRoot, Path profile,
                          Path executable, String sdk, long vaLimit, long[] timebase,
                          R8PosixBrokerBinding.Admission broker,R8MacBootstrapPins.Selection nativeSdk,
                          R8MacProtectedMapping.InstallationObservation nativeController) {}
    private final Map<String,RunDomain> runs=new LinkedHashMap<>();
    private static final class RunDomain {
        static final class Actor {
            final R8MacNative.Child child;
            final Domain domain;
            long generation;
            R8MacNative.Exit exit;
            boolean debuggerActive;
            R8MacNative.Exit debuggerStop;
            Actor(R8MacNative.Child child,Domain domain){this.child=child;this.domain=domain;}
        }
        record WholeObservation(long cpu,long rss,Map<String,Object> evidence){}
        final Map<String,Actor> actors=new LinkedHashMap<>();
        final Map<String,R8PosixBrokerBinding.Armed> brokers=new LinkedHashMap<>();
        final java.util.Set<String> active=new LinkedHashSet<>(),operations=new LinkedHashSet<>();
        final Map<Domain,Long> domainStart=new java.util.EnumMap<>(Domain.class);
        final long start;
        final long[] timebase;
        long peakRss;
        volatile boolean known=true,quiescent=true,violation;
        boolean finalized;
        int childStarts,physicalStarts;
        RunDomain(long[] timebase)throws Exception{this.timebase=timebase.clone();start=R8MacNative.now(timebase);}
        synchronized void register(Spec spec)throws Exception{
            require(!finalized&&known&&!violation&&operations.add(spec.operationId()),"whole-run Darwin broker state mismatch");
            active.add(spec.operationId());
            if(!domainStart.containsKey(spec.domain()))domainStart.put(spec.domain(),R8MacNative.now(timebase));
        }
        synchronized boolean active(){return !active.isEmpty();}
        synchronized void bindBroker(String operationId,R8PosixBrokerBinding.Armed broker)throws GuardFailure{
            if(violation)throw new GuardFailure("E_GUARD_BLOCKED","whole-run admission already closed",false);
            if(broker!=null)brokers.put(operationId,broker);
        }
        synchronized Actor spawn(Spec spec,Config config,List<String> argv,boolean child)throws Exception{
            require(known&&!violation&&!finalized&&physicalStarts<32&&(!child||childStarts<16)
                    &&!actors.containsKey(spec.operationId()),"whole-run physical actor admission exhausted");
            R8MacNative.Child nativeChild=R8MacNative.spawn(config.java.toString(),argv);
            Actor actor=new Actor(nativeChild,spec.domain());
            actors.put(spec.operationId(),actor);
            physicalStarts++;if(child)childStarts++;
            // If initial identity observation fails, retain the actual owned
            // PID for scoped kill/wait. Do not lose it by throwing out of spawn.
            try{actor.generation=R8MacNative.observe(nativeChild.pid()).generation();}
            catch(Exception e){known=false;}
            return actor;
        }
        synchronized R8MacNative.Exit reap(Actor actor)throws Exception{
            if(actor!=null&&actor.exit==null){
                var observation=R8MacNative.reap(actor.child.pid());
                if(observation!=null){
                    if(observation.stopped()){
                        require(actor.debuggerActive&&actor.debuggerStop==null,"Unexpected or repeated Darwin stopped wait event");
                        actor.debuggerStop=observation;
                    }else{actor.exit=observation;actor.debuggerStop=null;}
                }
            }
            return actor==null?null:actor.exit;
        }
        synchronized void beginDebugger(Actor actor)throws Exception{require(actor!=null&&reap(actor)==null&&!actor.debuggerActive&&actor.debuggerStop==null,"Actual direct Darwin child debugger custody unavailable");actor.debuggerActive=true;}
        synchronized R8MacNative.Exit takeDebuggerStop(Actor actor)throws Exception{
            require(actor!=null&&actor.debuggerActive&&reap(actor)==null,"Actual traced Darwin child terminated or trace custody unavailable");
            var stop=actor.debuggerStop;actor.debuggerStop=null;return stop;
        }
        synchronized void retireDebugger(Actor actor)throws Exception{require(actor!=null&&actor.debuggerActive&&actor.debuggerStop==null,"Actual Darwin tracer retirement custody differs");actor.debuggerActive=false;}
        synchronized R8MacNative.Observation observe(Actor actor)throws Exception{
            if(reap(actor)!=null)return null;
            try{
                R8MacNative.Observation o=R8MacNative.observe(actor.child.pid());
                require(actor.generation>0&&actor.generation==o.generation(),"broker actor identity changed");
                return o;
            }catch(Exception e){if(reap(actor)!=null)return null;throw e;}
        }
        synchronized void signal(Actor actor)throws Exception{
            if(actor!=null&&reap(actor)==null)R8MacNative.kill(actor.child.pid());
        }
        synchronized void finished(String operationId,boolean complete,boolean empty){
            active.remove(operationId);known&=complete;quiescent&=empty;
            brokers.remove(operationId);
        }
        synchronized void stopWhole()throws Exception{
            if(violation)return;
            violation=true;
            long began=R8MacNative.now(timebase);
            for(R8PosixBrokerBinding.Armed broker:brokers.values())
                try{broker.closeAdmissions();}catch(GuardFailure|RuntimeException e){known=false;}
            for(Actor actor:actors.values())signal(actor);
            require(R8MacNative.now(timebase)-began<=100_000_000L,"whole-run stop request interval exceeded");
        }
        private static final class CensusChanged extends Exception {}
        synchronized WholeObservation observeWhole()throws Exception{
            long began=R8MacNative.now(timebase);
            for(int attempt=0;attempt<3;attempt++){
                try{return sweepWhole(began);}
                catch(CensusChanged e){require(R8MacNative.now(timebase)-began<200_000_000L,"whole-run census changed throughout sweep");}
            }
            throw new IOException("whole-run census did not stabilize within sweep");
        }
        private WholeObservation sweepWhole(long began)throws Exception {
            long cpu=0,rss=0;
            Map<Domain,Long> cpuByDomain=new java.util.EnumMap<>(Domain.class),rssByDomain=new java.util.EnumMap<>(Domain.class);
            Map<Domain,Long> liveCpuTicks=new java.util.EnumMap<>(Domain.class),retiredCpuNs=new java.util.EnumMap<>(Domain.class);
            Map<String,Object> evidence=new LinkedHashMap<>();
            List<Actor> liveActors=new ArrayList<>();
            for(var e:actors.entrySet()){
                Actor actor=e.getValue();
                R8MacNative.Observation o=observe(actor);
                long actorCpu,actorRss;
                if(o==null){
                    actorCpu=Math.addExact(actor.exit.userNs(),actor.exit.systemNs());actorRss=0;
                    retiredCpuNs.merge(actor.domain,actorCpu,Math::addExact);
                    evidence.put(e.getKey(),Map.of("pid",actor.child.pid(),"state","RETIRED","waitStatus",actor.exit.status(),
                            "waitUserNs",actor.exit.userNs(),"waitSystemNs",actor.exit.systemNs(),"group",actor.domain.name(),
                            "generation",actor.generation));
                }else{
                    long ticks=Math.addExact(o.userTicks(),o.systemTicks());
                    liveCpuTicks.merge(actor.domain,ticks,Math::addExact);
                    actorCpu=R8MacNative.cpuNsUpper(ticks,timebase);
                    actorRss=o.resident();
                    liveActors.add(actor);
                    evidence.put(e.getKey(),Map.of("pid",actor.child.pid(),"state","LIVE","generation",o.generation(),
                            "userTicks",o.userTicks(),"systemTicks",o.systemTicks(),"residentBytes",actorRss,
                            "threadCount",o.threads(),"observedNs",R8MacNative.now(timebase),"group",actor.domain.name()));
                }
                cpu=Math.addExact(cpu,actorCpu);rss=Math.addExact(rss,actorRss);
                cpuByDomain.merge(actor.domain,actorCpu,Math::addExact);rssByDomain.merge(actor.domain,actorRss,Math::addExact);
            }
            for(Actor actor:liveActors)if(reap(actor)!=null)throw new CensusChanged();
            long end=R8MacNative.now(timebase);
            require(end-began<=200_000_000L,"whole-run Darwin resident sweep deadline exceeded");
            peakRss=Math.max(peakRss,rss);
            Map<String,Long> groupCpu=new LinkedHashMap<>(),groupRss=new LinkedHashMap<>();
            cpuByDomain.forEach((d,v)->groupCpu.put(d.name(),v));rssByDomain.forEach((d,v)->groupRss.put(d.name(),v));
            Map<String,Long> activeTicks=new LinkedHashMap<>(),retiredNs=new LinkedHashMap<>(),groupWall=new LinkedHashMap<>();
            liveCpuTicks.forEach((d,v)->activeTicks.put(d.name(),v));retiredCpuNs.forEach((d,v)->retiredNs.put(d.name(),v));
            domainStart.forEach((d,v)->groupWall.put(d.name(),end-v));
            for(Domain d:Domain.values()){
                groupCpu.putIfAbsent(d.name(),0L);groupRss.putIfAbsent(d.name(),0L);
                activeTicks.putIfAbsent(d.name(),0L);retiredNs.putIfAbsent(d.name(),0L);groupWall.putIfAbsent(d.name(),0L);
            }
            Map<String,String> census=new LinkedHashMap<>();
            for(Actor actor:liveActors)census.put(Integer.toString(actor.child.pid()),actor.domain.name());
            boolean exceeded=cpu>210_000_000_000L||rss>3221225472L||end-start>600_000_000_000L
                    ||cpuByDomain.getOrDefault(Domain.COMPILER,0L)>180_000_000_000L
                    ||cpuByDomain.getOrDefault(Domain.NATIVE,0L)>30_000_000_000L
                    ||rssByDomain.getOrDefault(Domain.COMPILER,0L)>2147483648L
                    ||rssByDomain.getOrDefault(Domain.NATIVE,0L)>1073741824L;
            // Group elapsed is measured while that domain has an actual live actor.
            for(Domain d:Domain.values()){
                boolean live=actors.values().stream().anyMatch(a->a.domain==d&&a.exit==null);
                if(live&&domainStart.containsKey(d)&&end-domainStart.get(d)>(d==Domain.COMPILER?300_000_000_000L:60_000_000_000L))exceeded=true;
            }
            if(exceeded)stopWhole();
            Map<String,Object> observed=new LinkedHashMap<>(Map.of("actors",evidence,"groupCpuNs",groupCpu,"groupRssBytes",groupRss,
                    "wholeRunCpuNs",cpu,"wholeRunRssBytes",rss,"wholeRunWallNsUpper",end-start,"resource_violation",violation,
                    "machNumer",timebase[0],"machDenom",timebase[1]));
            observed.put("groupLiveCpuTicks",activeTicks);observed.put("groupRetiredCpuNs",retiredNs);
            observed.put("groupWallNsUpper",groupWall);observed.put("sweepStartedNs",began);observed.put("sweepCompletedNs",end);
            observed.put("membershipBefore",new LinkedHashMap<>(census));observed.put("membershipAfter",new LinkedHashMap<>(census));
            return new WholeObservation(cpu,rss,observed);
        }
        synchronized WholeRun close(String runId,long cpuMs,long rssBytes)throws Exception{
            if(active()||finalized)return new WholeRun(runId,0,0,false,false,false,Map.of("reason","whole-run broker not settled"));
            long cpu=0;boolean empty=true;
            Map<Domain,Long> groups=new java.util.EnumMap<>(Domain.class);
            List<Map<String,Object>> lifecycle=new ArrayList<>();
            boolean lifecycleKnown=true;
            for(var entry:actors.entrySet()){
                Actor actor=entry.getValue();
                if(reap(actor)==null){empty=false;continue;}
                long actual=Math.addExact(actor.exit.userNs(),actor.exit.systemNs());
                cpu=Math.addExact(cpu,actual);groups.merge(actor.domain,actual,Math::addExact);
                lifecycleKnown&=actor.generation>0;
                lifecycle.add(Map.of("operationId",entry.getKey(),"domain",actor.domain.name(),"pid",actor.child.pid(),
                        "generation",actor.generation,"waitStatus",actor.exit.status(),"waitUserNs",actor.exit.userNs(),
                        "waitSystemNs",actor.exit.systemNs(),"terminal",true));
            }
            finalized=true;long ms=millis(cpu);
            Map<String,Object> evidence=new LinkedHashMap<>(Map.of("retiredDirectChildCpuNs",cpu,"measuredBrokerPeakRss",peakRss,
                    "operationCount",operations.size(),"physicalStarts",physicalStarts,"childStarts",childStarts));
            evidence.put("actorLifecycle",lifecycle);
            evidence.put("actorLifecycleComplete",known&&quiescent&&empty&&lifecycleKnown&&lifecycle.size()==physicalStarts);
            return new WholeRun(runId,ms,peakRss,known&&quiescent&&empty,quiescent&&empty,
                    violation||ms>cpuMs||peakRss>rssBytes||groups.getOrDefault(Domain.COMPILER,0L)>180_000_000_000L
                    ||groups.getOrDefault(Domain.NATIVE,0L)>30_000_000_000L,evidence);
        }
    }

    private synchronized RunDomain begin(Spec spec,Config c) throws Exception {
        RunDomain run=runs.get(spec.runId());
        if(run==null){run=new RunDomain(c.timebase);runs.put(spec.runId(),run);}
        require(java.util.Arrays.equals(run.timebase,c.timebase),"Mach timebase identity changed");
        run.register(spec);
        return run;
    }
    @Override public synchronized WholeRun finalizeRun(String runId,long cpuMs,long rssBytes)throws GuardFailure {
        RunDomain run=runs.get(runId);
        if(run==null)
            return new WholeRun(runId,0,0,false,false,false,Map.of("reason","whole-run broker not settled"));
        try{return run.close(runId,cpuMs,rssBytes);}
        catch(Exception e){run.known=false;throw new GuardFailure("E_GUARD_UNKNOWN",String.valueOf(e.getMessage()),true);}
    }

    @Override public Preflight preflight(Spec spec) {
        try {
            Config c = configuration(spec);
            return actualPreflight(c);
        } catch (Exception | LinkageError e) {
            return new Preflight(false, String.valueOf(e.getMessage()),
                    Map.of("provider", "AIC-HOST-MACOS-BROKER/1", "state", "BLOCKED"));
        }
    }
    private static Preflight actualPreflight(Config c){
        Map<String,Object> evidence=new LinkedHashMap<>(Map.of("provider","AIC-HOST-MACOS-BROKER/1","sdkIdentity",c.sdk,"machNumer",c.timebase[0],"machDenom",c.timebase[1],"isolatedRoot",c.root.toString(),"vaLimit",c.vaLimit));
        if(c.nativeController()!=null)evidence.put("actual_darwin_controller_sdk_binding",R8MacBootstrapPins.observationWire(c.nativeSdk(),c.nativeController()));
        return new Preflight(true,"Darwin pinned bootstrap route; actual sandbox and rlimit readback required",evidence);
    }

    @Override public Session start(Spec spec) throws GuardFailure{return arm(spec).release();}
    @Override public R8ExecutionGuard.Pending arm(Spec spec) throws GuardFailure {
        MacSession session = null;
        try {
            Config config=configuration(spec);
            session = new MacSession(spec,config,begin(spec,config),false);
            session.armControls();
            MacSession armed=session;armed.monitorPending();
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
                } catch (Exception ignored) { unknown = true; }
            }
            throw new GuardFailure(unknown ? "E_GUARD_UNKNOWN" : "E_GUARD_BLOCKED",
                    String.valueOf(e.getMessage()), unknown);
        }
    }

    private static Config configuration(Spec s) throws Exception {
        require("Mac OS X".equals(System.getProperty("os.name")), "macOS host required");
        require(Runtime.version().feature() == 17, "actual Java17 supervisor required");
        require(List.of("x86_64", "amd64", "aarch64", "arm64").contains(System.getProperty("os.arch")),
                "Darwin Java17 native ABI unavailable");
        Map<String, Object> m = s.control();
        Path java = pinned(m, "java"), jar = pinned(m, "jar");
        Path root = directory(s.approvedRoot()), control = directory(Path.of(string(m, "guardControlRoot")));
        require(!control.startsWith(root) && !root.startsWith(control), "independent private control root required");
        require(Files.getPosixFilePermissions(control).equals(PosixFilePermissions.fromString("rwx------")),
                "private control root permissions required");
        // The exact approved sandbox profile and SDK header bytes are supplied
        // by trusted host configuration; model effect strings cannot supply them.
        Path profile = pinned(m, "sandboxProfile");
        require(!profile.startsWith(root), "sandbox policy exposed to payload");
        Path procInfo=pinned(m, "procInfoHeader"); pinned(m, "resourceHeader"); Path spawnHeader=pinned(m, "spawnHeader");pinned(m,"eventHeader");
        if(s.domain()==Domain.NATIVE){
            String spawn=Files.readString(spawnHeader,StandardCharsets.UTF_8);
            require(Pattern.compile("(?m)^\\s*#\\s*define\\s+POSIX_SPAWN_SETEXEC\\s+0[xX]0*40\\b").matcher(spawn).find()
                    &&Pattern.compile("(?m)^\\s*#\\s*define\\s+POSIX_SPAWN_START_SUSPENDED\\s+0[xX]0*80\\b").matcher(spawn).find(),"Selected SDK suspended SETEXEC flags unavailable");
            String proc=Files.readString(procInfo,StandardCharsets.UTF_8).replaceAll("(?s)/\\*.*?\\*/", "").replaceAll("(?m)//[^\\r\\n]*", "");
            var layout=Pattern.compile("\\bstruct\\s+proc_bsdinfo\\s*\\{([^{}]*)\\}\\s*;",Pattern.DOTALL).matcher(proc);
            require(layout.find()&&layout.group(1).replaceAll("\\s+", "").equals("uint32_tpbi_flags;uint32_tpbi_status;uint32_tpbi_xstatus;uint32_tpbi_pid;uint32_tpbi_ppid;uid_tpbi_uid;gid_tpbi_gid;uid_tpbi_ruid;gid_tpbi_rgid;uid_tpbi_svuid;gid_tpbi_svgid;uint32_trfu_1;charpbi_comm[MAXCOMLEN];charpbi_name[2*MAXCOMLEN];uint32_tpbi_nfiles;uint32_tpbi_pgid;uint32_tpbi_pjobc;uint32_te_tdev;uint32_te_tpgid;int32_tpbi_nice;uint64_tpbi_start_tvsec;uint64_tpbi_start_tvusec;")
                    &&Pattern.compile("(?m)^\\s*#\\s*define\\s+PROC_PIDTBSDINFO\\s+3\\b").matcher(proc).find(),"Selected SDK Darwin process state layout unavailable");
        }
        String sdk = string(m, "sdkIdentity");
        require(string(m, "osVersion").equals(System.getProperty("os.version")), "actual host version mismatch");
        require(!s.argv().isEmpty(), "admitted executable required");
        Path exe = Path.of(s.argv().get(0)).toAbsolutePath().normalize();
        verify(exe, string(m, "executableSha256"));
        require(m.get("macHostIsolation") instanceof HostIsolation, "actual host isolation/enforcement binding unavailable");
        HostIsolation host=(HostIsolation)m.get("macHostIsolation");
        require(System.getProperty("os.version").equals(host.osVersion())&&sdk.equals(host.sdkIdentity())
                &&root.equals(host.approvedRoot())&&string(m,"sandboxProfileSha256").equals(host.sandboxSha256())
                &&string(m,"executableSha256").equals(host.executableSha256()),
                "host isolation evidence scope mismatch");
        require(host.actualEvidenceRefs().keySet().containsAll(List.of("sdkLayoutAndUnits","sandboxRootAndEndpoint",
                "noUnmediatedActors","rlimitEnforcement","brokerOwnershipAndStop","authority"))
                &&host.actualEvidenceRefs().values().stream().noneMatch(v->v==null||v.isBlank()),
                "incomplete actual host isolation evidence");
        require(Files.isExecutable(exe), "payload image not executable");
        R8PosixBrokerBinding.Admission broker=R8PosixBrokerBinding.authorize(s,"AIC-HOST-MACOS-BROKER/1");
        require(s.wallMs() > 0 && s.cpuMs() > 0 && s.rssBytes() > 0 && s.outputLimit() > 0
                && s.processLimit() > 0, "finite resource limits required");
        long startupVa = Long.parseLong(String.valueOf(m.get("startupVaBytes")));
        require(startupVa > 0, "pinned actual startup VA reservation unavailable");
        long va = Math.addExact(startupVa, s.rssBytes());
        inRoot(root, s.workingDirectory(), true);
        for (Path p : new Path[]{s.stdin(), s.stdout(), s.stderr()}) if (p != null) inRoot(root, p, false);
        for (String arg : s.argv()) require(arg.indexOf(0) < 0, "NUL in native argv");
        List<String> env = environment(s.environment());
        require(env.size() <= 65536, "environment too large");
        require(Files.size(profile) <= 262144, "sandbox profile too large");
        long[] basis = R8MacNative.timebase();
        require(R8MacNative.now(basis) > 0, "continuous Mach clock unavailable");
        R8MacNative.Observation self = R8MacNative.observe(Math.toIntExact(ProcessHandle.current().pid()));
        require(self.generation() > 0 && self.resident() >= 0, "actual native process layout unavailable");
        R8MacBootstrapPins.Selection nativeSdk=null;R8MacProtectedMapping.InstallationObservation nativeController=null;
        if(s.domain()==Domain.NATIVE){
            require(m.get("grant") instanceof R8Policy.Grant&&m.get("actualInstalledHostFacts") instanceof R8HostProviders.HostFacts&&m.get("actualDarwinSdkIdentityPin") instanceof R8HostProviders.PinnedFile,"Actual approved Darwin loader ABI authority unavailable");
            var grant=(R8Policy.Grant)m.get("grant");var sdkPin=(R8HostProviders.PinnedFile)m.get("actualDarwinSdkIdentityPin");
            long deadline=Math.addExact(System.nanoTime(),Math.multiplyExact(s.wallMs(),1_000_000L));
            R8SymbolJson.Checkpoint check=()->{if(System.nanoTime()-deadline>=0||!Instant.now().isBefore(grant.expiry()))throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin SDK and loaded-controller observation expired");};
            nativeSdk=R8MacBootstrapPins.gateSelection(grant,sdkPin,check);
            nativeController=R8MacBootstrapPins.observe(grant,(R8HostProviders.HostFacts)m.get("actualInstalledHostFacts"),nativeSdk,check);
        }
        return new Config(java, jar, root, control, profile, exe, sdk, va, basis,broker,nativeSdk,nativeController);
    }

    /** Custody of the exact kernel-stopped image, acquired without changing the host's task-port policy. */
    static final class NativeRootGate {
        @FunctionalInterface interface GatedOperation<T>{T perform(int taskPort, R8ProtectedActorAuthority.NativeGate proof)throws Exception;}
        record RootThreadIdentity(long processId,String processGeneration,long threadId, R8GuardChannel.Ref gateEvidence){ }
        private final MacSession session;
        private final R8ProtectedActorAuthority authority;
        private final String fileIdentity,imageHash;
        private R8ProtectedActorAuthority.NativeGate proof;
        private R8MacNative.TargetTask task;
        private long threadId;
        private Map<String,Object> loaderEntryBarrier;
        private R8MacStartupAnchors startupAnchors;
        private Map<String,Object> initialAnchors;
        private R8MacBootstrapPins.Debugger debugger;
        private R8MacStartupAnchors.AdvancePlan loaderAdvance;
        private R8MacNative.TargetTask.Breakpoints breakpoints;
        private Ref loaderStop;
        private long stoppedEntry;
        private boolean debuggerAttempted;
        private boolean releaseInvoked,closed;
        private NativeRootGate(MacSession session,String fileIdentity,String imageHash){
            this.session=session;this.fileIdentity=fileIdentity;this.imageHash=imageHash;
            authority=(R8ProtectedActorAuthority)session.spec.control().get("actualActorAuthority");
        }
        private void establish(String ready)throws Exception{
            require(task==null&&proof==null&&!releaseInvoked&&!closed,"Actual Darwin root gate already attempted");
            verifyPhysical();task=R8MacNative.TargetTask.open(session.child.pid());
            try{
                verifyPhysical();task.verify();threadId=task.primaryThreadId();
                Map<String,Object> dyld=observeInitialDyld(),rootImage=observeRootImage();loaderEntryBarrier=observeLoaderEntry(dyld);
                startupAnchors=R8MacStartupAnchors.admit(session.spec,(R8Policy.Grant)session.spec.control().get("grant"),rootImage,anchorDeadline());
                initialAnchors=startupAnchors.observeInitial(task,session.config.nativeSdk(),anchorDeadline());verifyPhysical();task.verify();
                proof=session.compilerActor.gated("SUSPENDED_DARWIN_IMAGE",Json.obj("provider","AIC-HOST-MACOS-BROKER/1","pid",Integer.toString(session.child.pid()),"generation",Long.toString(session.generation),
                        "actual_bootstrap_ready",ready,"actual_exec_event",true,"actual_kernel_stopped",true,"actual_task_port_verified",true,"actual_primary_thread_count","1","actual_primary_thread_id",Long.toUnsignedString(threadId),
                        "actual_controller_sdk_binding",R8MacBootstrapPins.observationWire(session.config.nativeSdk(),session.config.nativeController()),"actual_initial_dyld_state",dyld,"actual_initial_root_mapping",rootImage,
                        "actual_loader_entry_barrier",loaderEntryBarrier,"pre_initializer_barrier_proved",true,"actual_initial_linked_loader_anchors",initialAnchors,
                        "actual_executable_path",session.config.executable.toString(),"actual_executable_sha256",imageHash,"actual_executable_file_identity",fileIdentity,"actual_argv",session.spec.argv(),"native_payload_image_observed",true,"payload_released",false));
                authority.attachNativeGateAccess(proof,this);
            }catch(Exception|LinkageError failure){try{close();}catch(Exception suppressed){failure.addSuppressed(suppressed);}throw failure;}
        }
        R8ProtectedActorAuthority.NativeGate proof(){if(proof==null)throw new IllegalStateException("Actual Darwin root gate proof unavailable");return proof;}
        private void verifyPhysical()throws Exception{
            require(!releaseInvoked&&!closed&&session.terminal==null&&!session.run.violation&&session.execInvoked&&session.kernelExecObserved&&!session.admitted,"Actual Darwin root gate closed or released");
            int pid=session.child.pid();var before=R8MacNative.processState(pid);var live=session.run.observe(session.actorIdentity);
            require(before.state()==4&&before.parent()==ProcessHandle.current().pid()&&before.generation()==session.generation&&live!=null&&live.threads()==1&&live.generation()==session.generation
                    &&Path.of(live.image()).toRealPath().equals(session.config.executable.toRealPath())&&session.spec.argv().equals(R8MacNative.arguments(pid)),"Actual stopped native image identity differs");
            verify(session.config.executable,imageHash);require(fileIdentity.equals(R8FileIdentity.identity(session.config.executable)),"Actual guarded image file identity changed");
            require(before.equals(R8MacNative.processState(pid)),"Actual guarded Darwin image generation or stopped state changed");
        }
        private void verifyGate(R8ActorLedger.ActorRecord root)throws Exception{
            require(proof().root().equals(root)&&authority.nativeGateAccess(session.spec.operationId())==this,"Actual owned Darwin root gate differs");
            authority.verifyNativeGate(session.spec.operationId(),proof);verifyPhysical();task.verify();
            require(task.primaryThreadId()==threadId,"Actual kernel-stopped primary thread identity changed");
        }
        RootThreadIdentity primaryThread(R8ActorLedger.ActorRecord root)throws GuardFailure{
            return withGatedRoot(root,(remote,gate)->new RootThreadIdentity(root.birth().identity().pid(),root.birth().identity().generation(),threadId,gate.evidence()));
        }
        Map<String,Object> observeDyld(R8ActorLedger.ActorRecord root)throws GuardFailure{
            return withGatedRoot(root,(remote,gate)->observeInitialDyld());
        }
        Map<String,Object> observeImage(R8ActorLedger.ActorRecord root)throws GuardFailure{
            return withGatedRoot(root,(remote,gate)->observeRootImage());
        }
        Map<String,Object> observePreInitializerBarrier(R8ActorLedger.ActorRecord root)throws GuardFailure{
            return withGatedRoot(root,(remote,gate)->{
                Map<String,Object> current=observeLoaderEntry(observeInitialDyld());
                require(loaderEntryBarrier.equals(current),"Actual stopped Darwin pre-initializer loader entry changed");return current;
            });
        }
        Map<String,Object> observeInitialLinkedAnchors(R8ActorLedger.ActorRecord root)throws GuardFailure{
            return withGatedRoot(root,(remote,gate)->{
                Map<String,Object> observed=startupAnchors.observeInitial(task,session.config.nativeSdk(),anchorDeadline());
                require(initialAnchors.equals(observed),"Actual stopped Mach linker anchor and TLVP evidence changed");return observed;
            });
        }
        Map<String,Object> observeAppliedLinkedAnchors(R8ActorLedger.ActorRecord root)throws GuardFailure{
            return withGatedRoot(root,(remote,gate)->{
                require(loaderStop!=null&&stoppedEntry>0&&loaderAdvance!=null,"Actual Darwin post-loader debugger barrier unavailable");
                return startupAnchors.observeApplied(task,session.config.nativeSdk(),(R8Policy.Grant)session.spec.control().get("grant"),threadId,stoppedEntry,loaderAdvance,anchorDeadline());
            });
        }
        Ref actualLoaderStop(){return loaderStop;}
        /** Advance the owned suspended child under independently pinned x64
         * execute breakpoints for every generated loader-invocable entry. The
         * root remains ptrace-stopped throughout subsequent runtime publication. */
        Ref advanceLoader(R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws GuardFailure{
            synchronized(session){
                try{
                    verifyGate(root);require(!debuggerAttempted&&loaderStop==null,"Actual Darwin loader advance already attempted");
                    observePreInitializerBarrier(root);observeInitialLinkedAnchors(root);check.check();
                    var grant=(R8Policy.Grant)session.spec.control().get("grant");
                    debugger=R8MacBootstrapPins.debugger(grant,session.config.nativeSdk(),session.config.nativeController(),check);
                    loaderAdvance=startupAnchors.prepareAdvance(session.spec,grant,session.config.nativeSdk(),debugger,task,check);
                    debuggerAttempted=true;session.run.beginDebugger(session.actorIdentity);check.check();R8MacNative.attachDebugger(session.child.pid(),debugger);
                    R8MacNative.Exit attached=awaitDebuggerStop(check);require(attached.stopSignal()==debugger.layout().get("sigstop"),"Actual Darwin attach stop is not SIGSTOP");
                    verifyGate(root);observePreInitializerBarrier(root);observeInitialLinkedAnchors(root);
                    breakpoints=task.armExecuteBreakpoints(debugger,threadId,loaderAdvance.barriers());check.check();verifyGate(root);
                    R8MacNative.continueDebugger(session.child.pid(),debugger);
                    var stopped=awaitDebuggerStop(check);require(stopped.stopSignal()==debugger.layout().get("sigtrap"),"Actual Darwin loader stop is not the expected SIGTRAP");
                    verifyGate(root);var physical=task.primaryThreadState(session.config.nativeSdk(),grant.target());stoppedEntry=physical.pc();
                    var hit=task.observeExecuteBreakpoint(debugger,breakpoints,stoppedEntry);
                    Map<String,Object> population=startupAnchors.observeLoadedPopulation(task,session.config.nativeSdk(),debugger,grant,loaderEntryBarrier,stoppedEntry,loaderAdvance,check);
                    Map<String,Object> applied=startupAnchors.observeApplied(task,session.config.nativeSdk(),grant,threadId,stoppedEntry,loaderAdvance,check);
                    require(task.primaryThreadState(session.config.nativeSdk(),grant.target()).equals(physical),"Actual Darwin post-loader stopped thread changed");
                    var supervisor=(R8GuardSupervisor)session.spec.control().get("actualGuardSupervisor");var lease=(R8EffectBroker.Lease)session.spec.control().get("actualNativeEffectLease");
                    loaderStop=supervisor.retainMetadata("actual-darwin-post-dyld-stop",Json.obj("kind","ACTUAL_DARWIN_PREPAYLOAD_LOADER_STOP","identity",lease.plan.identity(),"lease_id",lease.id,
                            "actual_root_gate_ref",proof().evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),"actual_debugger_sdk_source_sha256",session.config.nativeSdk().source().sha256(),
                            "actual_loader_advance_admission",loaderAdvance.evidence(),"actual_attach_wait_status",Integer.toUnsignedString(attached.status()),"actual_breakpoint_wait_status",Integer.toUnsignedString(stopped.status()),
                            "actual_primary_thread_id",Long.toUnsignedString(threadId),"actual_stopped_pc",Long.toString(stoppedEntry),"actual_stopped_sp",Long.toString(physical.sp()),
                            "actual_initial_debug_state_sha256",Archive.sha256(breakpoints.original()),"actual_installed_debug_state_sha256",Archive.sha256(breakpoints.installed().raw()),
                            "actual_breakpoint_debug_state_sha256",Archive.sha256(hit.raw()),"actual_debugger_breakpoints",loaderAdvance.barriers().stream().map(address->Long.toString(address)).toList(),
                            "actual_approved_loader_population",population,"actual_applied_tlvp_observation",applied,"actual_primary_generated_entry_instruction_unexecuted",true,"actual_primary_thread_remains_debugger_stopped",true,
                            "actual_runtime_anchor_published",false));
                    check.check();verifyGate(root);return loaderStop;
                }catch(GuardFailure failure){throw failure;}catch(Exception|LinkageError failure){var unresolved=new GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin controlled loader advancement unavailable",debuggerAttempted);unresolved.addSuppressed(failure);throw unresolved;}
            }
        }
        private R8MacNative.Exit awaitDebuggerStop(R8SymbolJson.Checkpoint check)throws Exception{
            var deadline=anchorDeadline();long lastSample=System.nanoTime()-20_000_000L;
            for(;;){check.check();deadline.check();var observation=session.run.takeDebuggerStop(session.actorIdentity);if(observation!=null)return observation;
                long now=System.nanoTime();if(now-lastSample>=20_000_000L){require(!Boolean.TRUE.equals(session.sampleOwn().evidence().get("resource_violation"))&&!session.run.violation,"Actual Darwin loader advance exceeded guarded resource bound");lastSample=now;}Thread.sleep(1);}
        }
        private R8SymbolJson.Checkpoint anchorDeadline()throws Exception{
            var grant=(R8Policy.Grant)session.spec.control().get("grant");long remaining=Math.multiplyExact(session.spec.wallMs(),1_000_000L)-(R8MacNative.now(session.config.timebase)-session.startedAt);
            require(remaining>0,"Actual Darwin startup anchor deadline expired");long start=System.nanoTime();
            return ()->{if(System.nanoTime()-start>=remaining||!Instant.now().isBefore(grant.expiry()))throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin startup anchor observation expired");};
        }
        private Map<String,Object> observeRootImage()throws Exception{
            require(session.config.nativeSdk()!=null&&session.spec.control().get("grant") instanceof R8Policy.Grant,"Actual Darwin root mapping SDK identity unavailable");
            var grant=(R8Policy.Grant)session.spec.control().get("grant");
            long elapsed=R8MacNative.now(session.config.timebase)-session.startedAt;
            long remaining=Math.multiplyExact(session.spec.wallMs(),1_000_000L)-elapsed;
            require(remaining>0,"Actual Darwin root mapping observation deadline expired");
            long start=System.nanoTime();
            R8SymbolJson.Checkpoint check=()->{if(System.nanoTime()-start>=remaining||!Instant.now().isBefore(grant.expiry()))throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin root mapping observation expired");};
            return R8MacRootImageObservation.observe(task,session.config.nativeSdk(),grant,session.config.executable,fileIdentity,imageHash,check);
        }
        private Map<String,Object> observeInitialDyld()throws Exception{
            require(session.config.nativeSdk()!=null&&session.config.nativeController()!=null&&session.spec.control().get("grant") instanceof R8Policy.Grant,"Actual Darwin gate SDK identity unavailable");
            var grant=(R8Policy.Grant)session.spec.control().get("grant");var sdk=session.config.nativeSdk();
            return task.observeDyld(sdk,grant.target(),grant.profile().cap("record_count"),grant.profile().cap("per_file_bytes"));
        }
        private Map<String,Object> observeLoaderEntry(Map<String,Object> dyld)throws Exception{
            require(session.config.nativeSdk()!=null&&session.spec.control().get("grant") instanceof R8Policy.Grant,"Actual Darwin loader entry SDK authority unavailable");
            var grant=(R8Policy.Grant)session.spec.control().get("grant");long remaining=Math.multiplyExact(session.spec.wallMs(),1_000_000L)-(R8MacNative.now(session.config.timebase)-session.startedAt);
            require(remaining>0,"Actual Darwin loader entry observation deadline expired");long start=System.nanoTime();
            R8SymbolJson.Checkpoint check=()->{if(System.nanoTime()-start>=remaining||!Instant.now().isBefore(grant.expiry()))throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin loader entry observation expired");};
            return R8MacLoaderEntryGate.observe(task,session.config.nativeSdk(),grant,threadId,dyld,check);
        }
        <T>T withGatedRoot(R8ActorLedger.ActorRecord root,GatedOperation<T> operation)throws GuardFailure{
            synchronized(session){try{verifyGate(root);T result=operation.perform(task.port(),proof);verifyGate(root);return result;}
                catch(GuardFailure failure){throw failure;}catch(Exception|LinkageError failure){var refused=new GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual stopped Darwin task observation or mapping unavailable",false);refused.addSuppressed(failure);throw refused;}}
        }
        private void release()throws Exception{
            verifyGate(proof().root());require(loaderStop!=null&&debugger!=null&&breakpoints!=null,"Actual Darwin post-loader hardware gate and runtime publication unavailable");
            var physical=task.primaryThreadState(session.config.nativeSdk(),((R8Policy.Grant)session.spec.control().get("grant")).target());
            require(physical.pc()==stoppedEntry&&physical.id()==threadId,"Actual Darwin release no longer owns the generated entry stop");
            task.observeExecuteBreakpoint(debugger,breakpoints,physical.pc());session.compilerActor.beginNativeRelease();
            task.restoreExecuteBreakpoints(debugger,breakpoints);releaseInvoked=true;session.admitted=true;
            R8MacNative.detachDebugger(session.child.pid(),debugger);session.run.retireDebugger(session.actorIdentity);
            authority.observeDarwinNativeResume(session.spec.operationId(),proof,session.child.pid());
        }
        private void close()throws Exception{if(!closed){closed=true;if(task!=null)task.close();}}
    }

    private static final class MacSession implements Session {
        final Spec spec;
        final Config config;
        final RunDomain run;
        final boolean subordinate;
        final List<MacSession> children=new ArrayList<>();
        final String nonce = UUID.randomUUID().toString();
        R8MacNative.Child child;
        RunDomain.Actor actorIdentity;
        R8GuardActorActivation compilerActor;
        boolean creationInvoked;
        R8MacNative.Exit exit;
        Map<String,Object> armEvidence=Map.of();
        R8ExecutionGuard.WorkerPipe workerPipe;
        boolean commandClosed,observationClosed;
        int execWatch=-1;
        boolean kernelExecObserved;
        boolean execInvoked;
        NativeRootGate rootGate;
        R8PosixBrokerBinding.Armed effectBroker;
        R8PosixBrokerBinding.Domain brokerDomain;
        long generation, lastSample, lastCpu,startedAt,peakRss;
        boolean resourceViolation;
        boolean admitted, imageObserved, complete = true;
        Stop terminal;

        MacSession(Spec spec, Config config,RunDomain run,boolean subordinate) throws IOException {
            this.spec = spec; this.config = config;
            this.run=run;this.subordinate=subordinate;
        }

        private boolean worker(){return Boolean.TRUE.equals(spec.control().get("guardWorker"));}
        private boolean nativeRoot(){return spec.domain()==Domain.NATIVE&&!subordinate;}
        void armControls() throws Exception {
            String profile = Files.readString(config.profile, StandardCharsets.UTF_8);
            byte[] plan=Json.bytes(Json.obj("nonce", nonce, "argv", spec.argv(),
                    "environment", spec.environment(), "directory", spec.workingDirectory().toString(),
                    "stdin", spec.stdin() == null ? "" : spec.stdin().toString(),
                    "stdout", spec.stdout() == null ? "" : spec.stdout().toString(),
                    "stderr", spec.stderr() == null ? "" : spec.stderr().toString(),
                    "cpuSeconds", Long.toString(Math.max(1, (spec.cpuMs() + 999) / 1000)),
                    "dataLimit", Long.toString(spec.rssBytes()), "vaLimit", Long.toString(config.vaLimit),
                    "outputLimit", Long.toString(spec.outputLimit()),"fileSizeLimit",Long.toString(R8ExecutionGuard.fileExtentLimit(spec)), "sandboxProfile", profile,"guardWorker",worker(),"suspendedImage",nativeRoot()));
            require(plan.length<=1_048_576,"guard plan too large");
            List<String> argv = List.of(config.java.toString(), "--add-modules", "jdk.incubator.foreign",
                    "--enable-native-access=ALL-UNNAMED", "-cp", config.jar.toString(),
                    Bootstrap.class.getName());
            startedAt=R8MacNative.now(config.timebase);
            compilerActor=subordinate?R8GuardActorActivation.beginCompiler(spec,actualPreflight(config)):R8GuardActorActivation.beginRootOrCompiler(spec,actualPreflight(config));creationInvoked=true;
            actorIdentity=run.spawn(spec,config,argv,subordinate);
            child=actorIdentity.child;
            generation=actorIdentity.generation;
            require(generation>0,"initial owned actor generation unavailable");
            R8MacNative.Observation initial=run.observe(actorIdentity);
            if(compilerActor!=null){require(initial!=null&&initial.generation()==generation,"Actual Darwin actor birth identity unavailable");compilerActor.born(child.pid(),Long.toString(generation),Map.of("provider","AIC-HOST-MACOS-BROKER/1","pid",Long.toString(child.pid()),"generation",Long.toString(generation),"actual_owned_child_bootstrap",true,"payload_released",false));}
            require(initial!=null,"trusted bootstrap exited before initial observation");
            require(Path.of(initial.image()).toRealPath().equals(config.java.toRealPath()),"bootstrap image mismatch");
            require(!Boolean.TRUE.equals(sampleOwn().evidence().get("resource_violation")),"startup resource limit exceeded");
            FutureTask<Void> transfer=new FutureTask<>(()->{
                R8MacNative.sendBytes(child.command(),ByteBuffer.allocate(4+plan.length).putInt(plan.length).put(plan).array());
                return null;
            });
            Thread sender=new Thread(transfer,"aic-darwin-bootstrap-transfer");
            sender.setDaemon(true);sender.start();
            long transferStart=R8MacNative.now(config.timebase);
            while(!transfer.isDone()){
                require(R8MacNative.now(config.timebase)-transferStart<Math.min(5000L,spec.wallMs())*1_000_000L,
                        "bootstrap transfer deadline exceeded");
                try{transfer.get(200,TimeUnit.MILLISECONDS);}catch(java.util.concurrent.TimeoutException ignored){sampleOwn();}
            }
            transfer.get();
            FutureTask<String> ready = new FutureTask<>(() -> readReady(child.observations(), nonce));
            Thread reader = new Thread(ready, "aic-darwin-bootstrap-ready");
            reader.setDaemon(true);
            reader.start();
            long start=R8MacNative.now(config.timebase);
            while(!ready.isDone()) {
                require(R8MacNative.now(config.timebase)-start<Math.min(5000L,spec.wallMs())*1_000_000L,
                        "Darwin bootstrap readiness timeout");
                try {ready.get(200,TimeUnit.MILLISECONDS);}catch(java.util.concurrent.TimeoutException ignored){sampleOwn();}
            }
            String observed = ready.get();
            String limits=":"+Math.max(1,(spec.cpuMs()+999)/1000)+":"+spec.rssBytes()+":"+config.vaLimit+":"+R8ExecutionGuard.fileExtentLimit(spec)
                    +":"+Archive.sha256(Files.readAllBytes(config.profile));
            require(observed.equals(nonce+":READY"+limits),"bootstrap actual control readback mismatch");
            R8MacNative.Observation o = run.observe(actorIdentity);
            require(o!=null,"trusted bootstrap exited before admission");
            require(Path.of(o.image()).toRealPath().equals(config.java.toRealPath()), "bootstrap image mismatch");
            require(generation==o.generation(),"bootstrap generation changed before permit");
            require(!Boolean.TRUE.equals(sampleOwn().evidence().get("resource_violation")),"startup resource limit exceeded");
            RunDomain.WholeObservation whole=run.observeWhole();
            require(!Boolean.TRUE.equals(whole.evidence().get("resource_violation")),"whole-run startup resource limit exceeded");
            execWatch=R8MacNative.watchExec(child.pid());
            if(!subordinate) {
                brokerDomain=new R8PosixBrokerBinding.Domain(spec.runId(),spec.operationId(),"AIC-HOST-MACOS-BROKER/1",
                            nonce+":"+child.pid()+":"+generation,config.root,this::startAuthorizedChild);
                effectBroker=R8PosixBrokerBinding.arm(spec,config.broker,brokerDomain);
                run.bindBroker(spec.operationId(),effectBroker);
            }
            armEvidence=Map.of("provider","AIC-HOST-MACOS-BROKER/1","pid",child.pid(),"generation",generation,
                    "sdkIdentity",config.sdk,"rlimitReadback",Map.of("cpuSeconds",Math.max(1,(spec.cpuMs()+999)/1000),
                            "dataBytes",spec.rssBytes(),"vaBytes",config.vaLimit,"fileSizeBytes",R8ExecutionGuard.fileExtentLimit(spec),
                            "actualBootstrapObservation",observed),
                    "initialMeasurement",sampleOwn().evidence(),"wholeRun",whole.evidence(),"payloadReleased",false);
            if(nativeRoot())establishNativeGate(observed);
        }
        private void establishNativeGate(String ready)throws Exception{
            require(compilerActor!=null&&compilerActor.isNativeRoot()&&!execInvoked,"Actual native root reservation unavailable");
            String expected=string(spec.control(),"executableSha256");
            verify(config.executable,expected);String fileIdentity=R8FileIdentity.identity(config.executable);
            execInvoked=true;
            R8MacNative.send(child.command(),(byte)1);
            long began=R8MacNative.now(config.timebase);
            while(R8MacNative.now(config.timebase)-began<Math.min(5000L,spec.wallMs())*1_000_000L){
                observeExec();R8MacNative.Observation image=run.observe(actorIdentity);
                require(image!=null,"Native root exited before post-exec suspension");
                if(kernelExecObserved&&image.generation()==generation&&Path.of(image.image()).toRealPath().equals(config.executable.toRealPath())){
                    var state=R8MacNative.processState(child.pid());
                    if(state.generation()==generation&&state.state()==4&&state.parent()==ProcessHandle.current().pid()
                            &&R8MacNative.arguments(child.pid()).equals(spec.argv())){
                        require(image.threads()==1,"Suspended Darwin image has unexpected thread population");
                        verify(config.executable,expected);require(fileIdentity.equals(R8FileIdentity.identity(config.executable)),"Actual native payload file identity changed");
                        rootGate=new NativeRootGate(this,fileIdentity,expected);
                        rootGate.establish(ready);imageObserved=true;
                        Map<String,Object> evidence=new LinkedHashMap<>(armEvidence);evidence.put("actualNativeRootGate",rootGate.proof().evidence().wire());
                        evidence.put("actualNativeImageSuspended",true);evidence.put("actualNativeImageSha256",expected);armEvidence=Map.copyOf(evidence);
                        return;
                    }
                }
                require(!Boolean.TRUE.equals(sampleOwn().evidence().get("resource_violation")),"Actual guarded suspended exec resource limit exceeded");
                Thread.sleep(10);
            }
            throw new IOException("Actual suspended native image could not be independently observed");
        }
        synchronized Session release()throws GuardFailure{
            try{
                require(!admitted&&terminal==null&&!armEvidence.isEmpty()&&run.known&&!run.violation,"Pending Darwin guard not releasable");
                if(spec.control().get("grant") instanceof R8Policy.Grant g)g.require(R8Policy.Action.valueOf((String)spec.control().get("action")));
                require(run.observe(actorIdentity)!=null,"Armed bootstrap exited before release");
                if(nativeRoot()){
                    require(rootGate!=null,"Actual Darwin post-exec gate unavailable");
                    rootGate.release();
                }else{
                    // A write of the single permit byte is the effect admission for a normal worker/tool.
                    execInvoked=true;admitted=true;R8MacNative.send(child.command(), (byte) 1);
                }
                if(worker())attachWorker();
                return this;
            }catch(Exception|LinkageError e){
                try{stop();}catch(GuardFailure ignored){}
                throw new GuardFailure(admitted?"E_GUARD_UNKNOWN":"E_GUARD_BLOCKED",String.valueOf(e.getMessage()),admitted);
            }
        }
        @Override public R8ExecutionGuard.WorkerPipe workerPipe(){return workerPipe;}
        void monitorPending(){
            Thread thread=new Thread(()->{
                while(true){
                    try{Thread.sleep(200);synchronized(this){
                        if(admitted||terminal!=null)return;
                        Sample value=sample();
                        if(Boolean.TRUE.equals(value.evidence().get("resource_violation"))){stop();return;}
                    }}catch(InterruptedException e){Thread.currentThread().interrupt();try{stop();}catch(GuardFailure ignored){}return;}
                    catch(RuntimeException|GuardFailure e){try{stop();}catch(GuardFailure ignored){}return;}
                }
            },"aic-darwin-armed-monitor");
            thread.setDaemon(true);thread.start();
        }
        private void attachWorker()throws Exception{
            long start=R8MacNative.now(config.timebase);
            while(R8MacNative.now(config.timebase)-start<Math.min(spec.wallMs(),5000L)*1_000_000L){
                observeExec();
                R8MacNative.Observation o=run.observe(actorIdentity);
                require(o!=null,"Worker exited before protocol peer established");
                if(kernelExecObserved&&o.generation()==generation&&Path.of(o.image()).toRealPath().equals(config.executable.toRealPath())
                        &&R8MacNative.arguments(child.pid()).equals(spec.argv())){
                    imageObserved=true;
                    workerPipe=new R8ExecutionGuard.WorkerPipe(new R8GuardChannel.Transport(
                            R8MacNative.pipeInput(child.observations()),R8MacNative.pipeOutput(child.command()),this::closeTransport),
                            child.pid(),Long.toString(generation),Map.of("pid",child.pid(),"generation",generation,
                                    "localPid",child.pid(),"actualExecEvent",true,"actualArgv",true));
                    return;
                }
                sampleOwn();Thread.sleep(10);
            }
            throw new IOException("Actual guarded worker protocol peer not established");
        }
        private synchronized void closeTransport()throws Exception{
            if(child==null)return;
            if(!commandClosed){commandClosed=true;R8MacNative.close(child.command());}
            if(!observationClosed){observationClosed=true;R8MacNative.close(child.observations());}
        }

        private synchronized Session startAuthorizedChild(Spec approved) throws GuardFailure {
            MacSession actor=null;
            try {
                require(!subordinate&&admitted&&terminal==null&&children.size()<16,
                        "direct-child broker admission closed or exhausted");
                long live=1;
                for(MacSession a:children)if(a.child!=null&&run.reap(a.actorIdentity)==null)live++;
                require(live<spec.processLimit(),"physical actor admission bound reached");
                require(spec.runId().equals(approved.runId()) && approved.approvedRoot().equals(spec.approvedRoot())
                        && approved.cpuMs()<=spec.cpuMs()&&approved.rssBytes()<=spec.rssBytes()
                        && approved.wallMs()<=spec.wallMs()&&approved.processLimit()<=spec.processLimit()
                        && approved.outputLimit()<=spec.outputLimit()
                        && spec.allowedEffects().containsAll(approved.allowedEffects()),"child scope exceeds parent grant");
                require(children.stream().noneMatch(a->a.spec.operationId().equals(approved.operationId())),
                        "duplicate physical child admission");
                Config c=configuration(approved);
                actor=new MacSession(approved,c,run,true);
                children.add(actor);
                actor.armControls();
                return actor.release();
            } catch(Exception|LinkageError e) {
                boolean unknown=actor!=null&&actor.admitted;
                if(actor!=null)try{Stop stopped=actor.stop();unknown|=!stopped.quiescent()||!stopped.complete();}
                catch(Exception ignored){unknown=true;}
                if(actor!=null&&actor.child==null&&!unknown)children.remove(actor);
                if(unknown)complete=false;
                throw new GuardFailure(unknown?"E_GUARD_UNKNOWN":"E_GUARD_BLOCKED",String.valueOf(e.getMessage()),unknown);
            }
        }

        @Override public synchronized Sample sample() throws GuardFailure {
            long sweepStart;
            try{sweepStart=R8MacNative.now(config.timebase);}
            catch(Exception e){throw new GuardFailure("E_GUARD_UNKNOWN",String.valueOf(e.getMessage()),admitted);}
            Sample own=sampleOwn();
            long cpu=(long)own.evidence().get("measuredCpuNs"),rss=own.rssBytes();
            List<Long> ids=new ArrayList<>(own.processIds());
            Map<String,Object> measurements=new LinkedHashMap<>();
            measurements.put(spec.operationId(),own.evidence());
            boolean known=own.complete();
            for(MacSession a:children) {
                Sample value=a.sampleOwn();
                cpu=Math.addExact(cpu,(long)value.evidence().get("measuredCpuNs"));rss=Math.addExact(rss,value.rssBytes());
                ids.addAll(value.processIds());known&=value.complete();
                measurements.put(a.spec.operationId(),value.evidence());
                resourceViolation|=Boolean.TRUE.equals(value.evidence().get("resource_violation"));
            }
            try {
                RunDomain.WholeObservation whole=run.observeWhole();
                long end=R8MacNative.now(config.timebase);
                require(end-sweepStart<=200_000_000L && new LinkedHashSet<>(ids).size()==ids.size(),
                        "incomplete direct-child registry sweep");
                peakRss=Math.max(peakRss,rss);
                resourceViolation|=cpu>Math.multiplyExact(spec.cpuMs(),1_000_000L)||rss>spec.rssBytes()
                        ||ids.size()>spec.processLimit()||end-startedAt>Math.multiplyExact(spec.wallMs(),1_000_000L)
                        ||run.violation;
                Map<String,Object> sampleEvidence=new LinkedHashMap<>(whole.evidence());
                sampleEvidence.put("directChildRegistry",measurements);sampleEvidence.put("measuredCpuNs",cpu);
                sampleEvidence.put("wallNsUpper",end-startedAt);sampleEvidence.put("resource_violation",resourceViolation);
                sampleEvidence.put("wholeRun",whole.evidence());
                return new Sample(end,millis(cpu),rss,ids.size(),ids,known,sampleEvidence);
            }catch(Exception e){complete=false;run.known=false;throw new GuardFailure("E_GUARD_UNKNOWN",String.valueOf(e.getMessage()),admitted);}
        }

        private synchronized Sample sampleOwn() throws GuardFailure {
            try {
                require(child != null, "no owned child");
                long start = R8MacNative.now(config.timebase);
                R8MacNative.Observation o=run.observe(actorIdentity);
                if(o==null)exit=run.reap(actorIdentity);
                observeExec();
                if (exit != null) {
                    long total = Math.addExact(exit.userNs(), exit.systemNs());
                    require(total >= lastCpu, "final CPU counters regressed");
                    lastCpu = total;
                    int signal=exit.status()&0x7f;
                    resourceViolation|=total>Math.multiplyExact(spec.cpuMs(),1_000_000L)
                            ||start-startedAt>Math.multiplyExact(spec.wallMs(),1_000_000L)||signal==24||signal==25;
                    return new Sample(start, millis(total), 0, 0, List.of(), complete && (!admitted||imageObserved||kernelExecObserved),
                            Map.of("pid", child.pid(), "terminalStatus", exit.status(), "waitUserNs", exit.userNs(),
                                    "waitSystemNs", exit.systemNs(), "measuredCpuNs", total,"wallNsUpper",start-startedAt,
                                    "resource_violation",resourceViolation,"kernelExecObserved",kernelExecObserved));
                }
                require(o!=null,"missing live actor observation");
                require(o.generation() == generation, "owned child generation changed");
                Path image = Path.of(o.image()).toRealPath();
                if (execInvoked && image.equals(config.executable.toRealPath())
                        && R8MacNative.arguments(child.pid()).equals(spec.argv())) imageObserved = true;
                else require(image.equals(config.java.toRealPath()), "unexpected live image");
                long cpu = R8MacNative.cpuNsUpper(Math.addExact(o.userTicks(), o.systemTicks()), config.timebase);
                require(cpu >= lastCpu, "live CPU counters regressed");
                long end = R8MacNative.now(config.timebase);
                require(end - start <= 200_000_000L, "resident sweep deadline exceeded");
                require(lastSample == 0 || end - lastSample <= 500_000_000L, "unobserved sample gap");
                lastSample = end; lastCpu = cpu;
                long output = outputBytes(spec);
                peakRss=Math.max(peakRss,o.resident());
                resourceViolation|=output>spec.outputLimit()||o.resident()>spec.rssBytes()
                        ||cpu>Math.multiplyExact(spec.cpuMs(),1_000_000L)
                        ||end-startedAt>Math.multiplyExact(spec.wallMs(),1_000_000L);
                Map<String,Object> evidence=new LinkedHashMap<>(Map.of("pid", child.pid(), "generation", generation,
                        "image", o.image(),"userTicks", o.userTicks(), "systemTicks", o.systemTicks(),
                        "machNumer", config.timebase[0], "machDenom", config.timebase[1],
                        "measuredCpuNs", cpu, "residentBytes", o.resident(), "outputBytes", output));
                evidence.put("wallNsUpper",end-startedAt);evidence.put("threadCount",o.threads());
                evidence.put("resource_violation",resourceViolation);
                evidence.put("kernelExecObserved",kernelExecObserved);
                return new Sample(end, millis(cpu), o.resident(), 1, List.of((long) child.pid()), complete,evidence);
            } catch (Exception | LinkageError e) {
                complete = false;
                if(!subordinate)run.known=false;
                throw new GuardFailure("E_GUARD_UNKNOWN", String.valueOf(e.getMessage()), admitted);
            }
        }

        private void observeExit() throws Exception {
            if (exit == null && child != null) exit = run.reap(actorIdentity);
        }
        private void observeExec()throws Exception{
            if(execInvoked&&!kernelExecObserved&&execWatch>=0)kernelExecObserved=R8MacNative.execObserved(execWatch,child.pid());
        }

        @Override public synchronized boolean exited() throws GuardFailure {
            try { observeExit(); observeExec();return exit != null; }
            catch (Exception e) {
                complete = false;
                throw new GuardFailure("E_GUARD_UNKNOWN", String.valueOf(e.getMessage()), admitted);
            }
        }

        @Override public synchronized int exitCode() throws GuardFailure {
            if (!exited() || !(imageObserved||kernelExecObserved)) {
                complete = false;
                throw new GuardFailure("E_GUARD_UNKNOWN", "actual payload image and exit not both observed", admitted);
            }
            int signal = exit.status() & 0x7f;
            return signal == 0 ? (exit.status() >>> 8) & 0xff : 128 + signal;
        }

        @Override public synchronized Map<String,Object> terminalExitEvidence(){
            if(exit==null||!(imageObserved||kernelExecObserved))return Map.of("kind","UNKNOWN","reason","Actual wait4 payload exit unavailable");
            int status=exit.status(),signal=status&0x7f;
            if(signal==0)return Map.of("kind","NORMAL_EXIT","source","wait4","wait_status",Integer.toUnsignedString(status),"native_status",Integer.toString((status>>>8)&0xff));
            if(signal!=0x7f)return Map.of("kind","SIGNAL","source","wait4","wait_status",Integer.toUnsignedString(status),"native_status",Integer.toString(signal));
            return Map.of("kind","UNKNOWN","source","wait4","wait_status",Integer.toUnsignedString(status),"reason","Nonterminal or unclassified wait status");
        }

        @Override public synchronized Stop stop() throws GuardFailure {
            if (terminal != null) return terminal;
            if (child == null) {boolean known=compilerActor==null||compilerActor.terminate(false,creationInvoked,Map.of("provider","AIC-HOST-MACOS-BROKER/1","creation_invoked",creationInvoked,"payloadStarted",false));if(!subordinate)run.finished(spec.operationId(),known,true);return terminal = new Stop(true, known, Map.of("payloadStarted", false,"actor_observation_complete",known));}
            try {
                long request = R8MacNative.now(config.timebase);
                if(effectBroker!=null)try{effectBroker.closeAdmissions();}catch(GuardFailure e){complete=false;}
                boolean gateKnown=complete;
                long gateClosed=R8MacNative.now(config.timebase);
                long signalRequested=R8MacNative.now(config.timebase);
                String signalRequestedUtc=java.time.Instant.now().toString();
                for(MacSession a:children)a.forceSignal();
                observeExit();
                if (exit == null) run.signal(actorIdentity);
                long signalReturned=R8MacNative.now(config.timebase);
                long signalLatency=R8MacNative.now(config.timebase)-request;
                require(signalLatency<=100_000_000L,"scoped stop request latency exceeded");
                while (exit == null) {
                    require(R8MacNative.now(config.timebase) - request < 5_000_000_000L, "wait4 quiescence deadline exceeded");
                    Thread.sleep(10);
                    observeExit();
                }
                // All physical actors in this restricted route are this direct
                // child. The bootstrap verified the inherited denial before exec.
                long finalCpu = Math.addExact(exit.userNs(), exit.systemNs());
                require(finalCpu >= lastCpu, "final CPU accounting regressed");
                long output = outputBytes(spec);
                observeExec();
                boolean known = complete && (!admitted || imageObserved || kernelExecObserved);
                Map<String,Object> childStops=new LinkedHashMap<>();
                for(MacSession a:children) {
                    Stop stopped=a.stop();
                    known &= stopped.complete()&&stopped.quiescent();
                    childStops.put(a.spec.operationId(),stopped.evidence());
                    require(a.exit!=null,"unsettled direct-child resource evidence");
                    finalCpu=Math.addExact(finalCpu,Math.addExact(a.exit.userNs(),a.exit.systemNs()));
                    resourceViolation|=a.resourceViolation;
                }
                Map<String,Object> evidence=new LinkedHashMap<>(Map.of("pid", child.pid(), "generation", generation,
                        "waitStatus", exit.status(), "waitUserNs", exit.userNs(), "waitSystemNs", exit.systemNs(),
                        "stopRequestNs", request, "stopObservedNs", R8MacNative.now(config.timebase),
                        "emptyBrokerRegistry", true, "finalOutputBytes", output));
                evidence.put("childStops",childStops);
                evidence.put("kernelExecObserved",kernelExecObserved);
                evidence.put("stopSignalLatencyNs",signalLatency);
                evidence.put("finalMeasuredCpuNs",finalCpu);
                evidence.put("wallNsUpper",R8MacNative.now(config.timebase)-startedAt);
                if(gateKnown)evidence.put("gateClosedMonoNs",gateClosed);
                evidence.put("stopRequestedMonoNs",signalRequested);
                evidence.put("stopRequestedAtUtc",signalRequestedUtc);
                evidence.put("stopReturnedMonoNs",signalReturned);
                evidence.put("quiescenceMonoNs",R8MacNative.now(config.timebase));
                evidence.put("terminationObservedAtUtc",java.time.Instant.now().toString());
                evidence.put("stopRequestResult","OWNED_CHILD_SIGKILL_OR_WAIT4_OBSERVED");
                evidence.put("finalMembership",List.of());
                if(rootGate!=null){try{rootGate.close();evidence.put("actualMachTaskRightReleased",true);}catch(Exception failure){known=false;evidence.put("actualMachTaskRightReleased",false);}}
                resourceViolation|=output>spec.outputLimit()||peakRss>spec.rssBytes()
                        ||finalCpu>Math.multiplyExact(spec.cpuMs(),1_000_000L)
                        ||R8MacNative.now(config.timebase)-startedAt>Math.multiplyExact(spec.wallMs(),1_000_000L)
                        ||(exit.status()&0x7f)==24||(exit.status()&0x7f)==25||run.violation;
                evidence.put("resource_violation",resourceViolation);
                if(compilerActor!=null&&compilerActor.isNativeRoot()&&!compilerActor.terminate(exit!=null,true,evidence)){known=false;evidence.put("actor_retirement","UNKNOWN");}
                if(effectBroker!=null)try{R8PosixBrokerBinding.Settlement settled=effectBroker.settlementEvidence();
                    known&=settled!=null&&settled.exact(brokerDomain)&&settled.complete();
                    if(settled!=null)evidence.put("effectBroker",settled.evidence());
                }catch(GuardFailure e){known=false;}
                require(R8MacNative.now(config.timebase)-request<=5_000_000_000L,"whole broker quiescence deadline exceeded");
                if(compilerActor!=null&&!compilerActor.isNativeRoot()&&!compilerActor.terminate(exit!=null,true,evidence)){known=false;evidence.put("actor_retirement","UNKNOWN");}
                closeTransport();
                R8MacNative.close(execWatch);execWatch=-1;
                if(!subordinate)run.finished(spec.operationId(),known,true);
                return terminal = new Stop(true, known,evidence);
            } catch (Exception | LinkageError e) {
                complete = false;
                if(rootGate!=null)try{rootGate.close();}catch(Exception ignored){}
                if(compilerActor!=null)compilerActor.terminate(exit!=null,creationInvoked,Map.of("provider","AIC-HOST-MACOS-BROKER/1","actual_wait4_observed",exit!=null,"reason","Darwin terminal observation incomplete"));
                if(!subordinate)run.finished(spec.operationId(),false,false);
                try{forceSignal();for(MacSession a:children)a.forceSignal();}catch(Exception ignored){}
                return terminal = new Stop(false, false, Map.of("pid", child.pid(), "error", String.valueOf(e.getMessage())));
            }
        }

        private synchronized void forceSignal() throws Exception {
            observeExit();
            if(child!=null&&exit==null)run.signal(actorIdentity);
        }

        @Override public void close() {
            try { stop(); } catch (GuardFailure ignored) { /* uncertainty remains unpublishable */ }
        }
    }

    /** The same physical child becomes the payload through execve. The normal
     * worker never receives native-access capability. */
    public static final class Bootstrap {
        public static void main(String[] args) throws Exception {
            if (args.length != 0) System.exit(126);
            DataInputStream commands=new DataInputStream(System.in);
            int size=commands.readInt();
            require(size>0&&size<=1_048_576,"guard plan too large");
            byte[] data=commands.readNBytes(size);
            require(data.length==size,"guard plan incomplete");
            Map<String, Object> plan = Json.object(Json.parse(data));
            String nonce = Json.text(plan.get("nonce"));
            R8MacNative.limit(0, Long.parseLong(Json.text(plan.get("cpuSeconds")))); // RLIMIT_CPU
            R8MacNative.limit(1, Long.parseLong(Json.text(plan.get("fileSizeLimit")))); // RLIMIT_FSIZE
            R8MacNative.limit(2, Long.parseLong(Json.text(plan.get("dataLimit")))); // RLIMIT_DATA
            R8MacNative.limit(5, Long.parseLong(Json.text(plan.get("vaLimit")))); // RLIMIT_AS
            R8MacNative.isolate(Json.text(plan.get("sandboxProfile")));
            System.out.println(nonce+":READY:"+Json.text(plan.get("cpuSeconds"))+":"+Json.text(plan.get("dataLimit"))
                    +":"+Json.text(plan.get("vaLimit"))+":"+Json.text(plan.get("fileSizeLimit"))+":"
                    +Archive.sha256(Json.text(plan.get("sandboxProfile")).getBytes(StandardCharsets.UTF_8)));
            System.out.flush();
            if (commands.read() != 1) System.exit(126);
            List<String> argv = Json.array(plan.get("argv")).stream().map(Json::text).toList();
            Map<String, String> env = new java.util.LinkedHashMap<>();
            Json.object(plan.get("environment")).forEach((k,v) -> env.put(k, Json.text(v)));
            R8MacNative.redirectAndExec(Json.text(plan.get("directory")), argv, environment(env),
                    Json.text(plan.get("stdin")), Json.text(plan.get("stdout")), Json.text(plan.get("stderr")),
                    Boolean.TRUE.equals(plan.get("guardWorker")),Boolean.TRUE.equals(plan.get("suspendedImage")));
        }
    }

    private static String readReady(int fd, String nonce) throws Exception {
        StringBuilder line = new StringBuilder();
        while (line.length() < 256) {
            byte[] data = R8MacNative.receive(fd, 1);
            require(data.length == 1, "bootstrap observation ended");
            char c = (char) (data[0] & 0xff);
            if (c == '\n') {
                if (line.toString().startsWith(nonce + ":READY:")) return line.toString();
                // Diagnostic output on the trusted bootstrap pipe cannot
                // confer a readiness grant.
                line.setLength(0);
            } else line.append(c);
        }
        throw new IOException("bootstrap acknowledgement too long");
    }

    private static long outputBytes(Spec spec) throws IOException {
        long bytes = 0;
        for (Path p : new Path[]{spec.stdout(), spec.stderr()}) {
            if (p != null && Files.exists(p, LinkOption.NOFOLLOW_LINKS)) {
                require(Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS), "output identity unavailable");
                bytes = Math.addExact(bytes, Files.size(p));
            }
        }
        return bytes;
    }
    private static long millis(long ns) { return Math.addExact(ns, 999_999L) / 1_000_000L; }
    private static List<String> environment(Map<String,String> entries) throws IOException {
        ArrayList<String> env = new ArrayList<>();
        for (var e : entries.entrySet()) {
            require(e.getKey().matches("[A-Za-z_][A-Za-z0-9_]*") && e.getValue().indexOf(0) < 0,
                    "invalid explicit environment");
            env.add(e.getKey() + "=" + e.getValue());
        }
        return env;
    }
    private static String string(Map<String,Object> m, String key) throws IOException {
        Object v = m.get(key);
        require(v instanceof String && !((String) v).isBlank(), "missing trusted control " + key);
        return (String) v;
    }
    private static Path pinned(Map<String,Object> m, String key) throws Exception {
        Path p = Path.of(string(m,key));
        verify(p,string(m,key+"Sha256"));
        return p;
    }
    private static void verify(Path p, String expected) throws Exception {
        require(p.isAbsolute() && p.normalize().equals(p.toRealPath()) && Files.isRegularFile(p,LinkOption.NOFOLLOW_LINKS)
                && expected.matches("[0-9a-f]{64}"), "pinned file identity unavailable " + p);
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        try (InputStream in = Files.newInputStream(p)) {
            byte[] data = new byte[65536];
            int n;
            while ((n = in.read(data)) != -1) sha.update(data,0,n);
        }
        require(expected.equals(HexFormat.of().formatHex(sha.digest())), "pinned file digest mismatch " + p);
    }
    private static Path directory(Path p) throws IOException {
        require(p.isAbsolute() && p.normalize().equals(p.toRealPath())
                && Files.isDirectory(p,LinkOption.NOFOLLOW_LINKS), "directory identity mismatch " + p);
        return p.normalize();
    }
    private static void inRoot(Path root, Path p, boolean mustExist) throws IOException {
        require(p.isAbsolute() && p.normalize().startsWith(root), "run path escapes root");
        p = p.normalize();
        if (mustExist || Files.exists(p,LinkOption.NOFOLLOW_LINKS)) require(p.toRealPath().equals(p), "run path symlink");
        else require(p.getParent()!=null && p.getParent().toRealPath().equals(p.getParent()), "run parent mismatch");
    }
    private static void require(boolean condition, String message) throws IOException {
        if (!condition) throw new IOException(message);
    }
}
