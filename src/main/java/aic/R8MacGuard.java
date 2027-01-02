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
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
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
                          R8MacProtectedMapping.InstallationObservation nativeController,R8MacBootstrapPins.Debugger nativeDebugger,
                          Map<String,Object> nativeStartupSource) {}
    private final Map<String,RunDomain> runs=new LinkedHashMap<>();
    private static final class RunDomain {
        static final class Actor {
            final R8MacNative.Child child;
            final Domain domain;
            long generation;
            R8MacNative.Exit exit;
            boolean debuggerActive;
            boolean captureStopActive;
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
            R8MacNative.Child nativeChild=R8MacNative.spawn(config.java.toString(),argv,
                    spec.stdin()==null?null:spec.stdin().toString(),spec.stdout()==null?null:spec.stdout().toString(),spec.stderr()==null?null:spec.stderr().toString());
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
                var observation=R8MacNative.reap(actor.child.pid(),actor.captureStopActive);
                if(observation!=null){
                    if(observation.stopped()){
                        require((actor.debuggerActive||actor.captureStopActive)&&actor.debuggerStop==null,"Unexpected or repeated Darwin stopped wait event");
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
        synchronized void beginCaptureStop(Actor actor)throws Exception{require(actor!=null&&reap(actor)==null&&!actor.debuggerActive&&!actor.captureStopActive&&actor.debuggerStop==null,"Actual owned Darwin live stop custody unavailable");actor.captureStopActive=true;}
        synchronized R8MacNative.Exit takeCaptureStop(Actor actor)throws Exception{require(actor!=null&&actor.captureStopActive,"Actual Darwin capture stop not requested");if(reap(actor)!=null)return null;var stop=actor.debuggerStop;actor.debuggerStop=null;return stop;}
        synchronized void finishCaptureStop(Actor actor)throws Exception{require(actor!=null&&actor.captureStopActive&&actor.debuggerStop==null,"Actual Darwin coherent stop custody differs");actor.captureStopActive=false;}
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
        if(c.nativeController()!=null){evidence.put("actual_darwin_controller_sdk_binding",R8MacBootstrapPins.observationWire(c.nativeSdk(),c.nativeController()));evidence.put("actual_darwin_linked_startup_source",c.nativeStartupSource());}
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
        R8MacBootstrapPins.Selection nativeSdk=null;R8MacProtectedMapping.InstallationObservation nativeController=null;R8MacBootstrapPins.Debugger nativeDebugger=null;Map<String,Object> startupSource=null;
        if(s.domain()==Domain.NATIVE){
            require(m.get("grant") instanceof R8Policy.Grant&&m.get("actualInstalledHostFacts") instanceof R8HostProviders.HostFacts&&m.get("actualDarwinSdkIdentityPin") instanceof R8HostProviders.PinnedFile,"Actual approved Darwin loader ABI authority unavailable");
            var grant=(R8Policy.Grant)m.get("grant");var sdkPin=(R8HostProviders.PinnedFile)m.get("actualDarwinSdkIdentityPin");
            long deadline=Math.addExact(System.nanoTime(),Math.multiplyExact(s.wallMs(),1_000_000L));
            R8SymbolJson.Checkpoint check=()->{if(System.nanoTime()-deadline>=0||!Instant.now().isBefore(grant.expiry()))throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin SDK and loaded-controller observation expired");};
            nativeSdk=R8MacBootstrapPins.gateSelection(grant,sdkPin,check);
            nativeController=R8MacBootstrapPins.observe(grant,(R8HostProviders.HostFacts)m.get("actualInstalledHostFacts"),nativeSdk,check);
            nativeDebugger=R8MacBootstrapPins.debugger(grant,nativeSdk,nativeController,check);
            startupSource=R8MacStartupAnchors.admit(s,grant,null,check).selectedSource(s,grant,nativeSdk,nativeDebugger,check);
        }
        return new Config(java, jar, root, control, profile, exe, sdk, va, basis,broker,nativeSdk,nativeController,nativeDebugger,startupSource);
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
        private Ref loaderAnchorPublication;
        private record TerminalBacking(R8MacProtectedMapping mapping,R8NativeLedgerBootstrap.Region region,String role,Ref mapped){}
        private final Map<Long,TerminalBacking> terminalBackings=new LinkedHashMap<>();
        private Ref terminalBackingCapture;
        private Ref terminalBoundary;
        private R8NativeBootstrapHeap terminalHeap;
        private Ref terminalOutcomeEvidence;
        private Ref terminalReceiptEvidence;
        private TerminalPermit terminalPermit;
        private boolean captureAttempted;
        private R8MacOutcomeDrain liveOutcomeDrain;
        private R8MacPrivateReceiptDrain livePrivateDrain;
        private LivePermit livePermit;
        private Ref liveOutcomeAdmission;
        private Ref livePrivateEndpoint,startupCallProof;
        private Ref startupCallReturnObservation;
        private R8MacStartupAnchors.StartupCall startupCall;
        private long stoppedEntry;
        private boolean debuggerAttempted;
        private boolean debuggerRetired,serviceDispatchActive,serviceStopActive;
        private R8MacStartupCoordinator.Target serviceTarget;
        private R8MacServiceEffects serviceEffects;
        private R8MacNative.TargetTask.Breakpoints serviceBreakpoints;
        private final Map<Long,R8LinuxLinkMeter.ServiceCallback> serviceCallbacks=new LinkedHashMap<>();
        private final List<Ref> serviceCallbackObservations=new ArrayList<>();
        private R8MacNative.Exit serviceStop;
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
                require(session.config.nativeStartupSource().equals(startupAnchors.selectedSource(session.spec,(R8Policy.Grant)session.spec.control().get("grant"),session.config.nativeSdk(),session.config.nativeDebugger(),anchorDeadline())),"Actual Darwin held target startup source changed after prior admission");
                initialAnchors=startupAnchors.observeInitial(task,session.config.nativeSdk(),anchorDeadline());verifyPhysical();task.verify();
                proof=session.compilerActor.gated("SUSPENDED_DARWIN_IMAGE",Json.obj("provider","AIC-HOST-MACOS-BROKER/1","pid",Integer.toString(session.child.pid()),"generation",Long.toString(session.generation),
                        "actual_bootstrap_ready",ready,"actual_exec_event",true,"actual_kernel_stopped",true,"actual_task_port_verified",true,"actual_primary_thread_count","1","actual_primary_thread_id",Long.toUnsignedString(threadId),
                        "actual_controller_sdk_binding",R8MacBootstrapPins.observationWire(session.config.nativeSdk(),session.config.nativeController()),"actual_precreation_startup_source",session.config.nativeStartupSource(),"actual_initial_dyld_state",dyld,"actual_initial_root_mapping",rootImage,
                        "actual_loader_entry_barrier",loaderEntryBarrier,"pre_initializer_barrier_proved",true,"actual_initial_linked_loader_anchors",initialAnchors,
                        "actual_executable_path",session.config.executable.toString(),"actual_executable_sha256",imageHash,"actual_executable_file_identity",fileIdentity,"actual_argv",session.spec.argv(),"native_payload_image_observed",true,"payload_released",false));
                authority.attachNativeGateAccess(proof,this);
            }catch(Exception|LinkageError failure){try{close();}catch(Exception suppressed){failure.addSuppressed(suppressed);}throw failure;}
        }
        R8ProtectedActorAuthority.NativeGate proof(){if(proof==null)throw new IllegalStateException("Actual Darwin root gate proof unavailable");return proof;}
        synchronized int duplicateInheritedStandardStream(int descriptor)throws Exception{
            require(proof!=null&&!closed&&session.terminal==null&&session.execInvoked&&session.child!=null&&session.generation>0,
                    "Actual Darwin inherited standard stream gate is unavailable");
            R8MacNative.Observation live=session.run.observe(session.actorIdentity);
            require(live!=null&&live.generation()==session.generation&&Path.of(live.image()).toRealPath().equals(session.config.executable.toRealPath())
                    &&session.spec.argv().equals(R8MacNative.arguments(session.child.pid())),"Actual Darwin inherited standard stream process identity changed");
            return session.child.duplicateStandardDescriptor(descriptor);
        }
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
        R8MacNative.TargetTask.Region observeStoppedRegion(R8ActorLedger.ActorRecord root,long address)throws GuardFailure{
            return withGatedRoot(root,(remote,gate)->task.nextRegion(address,session.config.nativeSdk()));
        }
        String observeStoppedMappedFile(R8ActorLedger.ActorRecord root,long address)throws GuardFailure{
            return withGatedRoot(root,(remote,gate)->task.mappedFile(address));
        }
        byte[] observeStoppedBytes(R8ActorLedger.ActorRecord root,long address,int bytes)throws GuardFailure{
            return withGatedRoot(root,(remote,gate)->task.remoteBytes(address,bytes));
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
        Ref actualLoaderAnchorPublication(){return loaderAnchorPublication;}
        R8EffectBroker.Lease serviceLease()throws GuardFailure{
            try{
                Object candidate=session.spec.control().get("actualNativeEffectLease");
                require(candidate instanceof R8EffectBroker.Lease&&session.spec.control().get("actualGuardSupervisor") instanceof R8GuardSupervisor,"Actual Darwin native service lease unavailable");
                R8EffectBroker.Lease lease=(R8EffectBroker.Lease)candidate;
                R8GuardSupervisor supervisor=(R8GuardSupervisor)session.spec.control().get("actualGuardSupervisor");
                require(lease.plan.identity().equals(supervisor.nativeAdmissionScope().identity()),"Actual Darwin native service lease identity differs");
                return lease;
            }catch(Exception|LinkageError failure){var blocked=new GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin native service lease source unavailable",false);blocked.addSuppressed(failure);throw blocked;}
        }
        long serviceDeadline()throws GuardFailure{
            try{
                require(session.spec.wallMs()>0,"Actual Darwin native service wall bound unavailable");
                long elapsed=R8MacNative.now(session.config.timebase)-session.startedAt;
                long remaining=Math.subtractExact(Math.multiplyExact(session.spec.wallMs(),1_000_000L),elapsed);
                require(remaining>0,"Actual Darwin native service deadline expired");
                return Math.addExact(System.nanoTime(),remaining);
            }catch(GuardFailure failure){throw failure;}catch(Exception|LinkageError failure){var blocked=new GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin native service deadline source unavailable",false);blocked.addSuppressed(failure);throw blocked;}
        }
        R8MacStartupAnchors serviceStartupAnchors(R8ActorLedger.ActorRecord root)throws GuardFailure{
            return withGatedRoot(root,(remote,gate)->{
                require(loaderStop!=null&&startupAnchors!=null&&proof().root().equals(root),"Actual Darwin service callback loader gate or image source unavailable");
                return startupAnchors;
            });
        }
        /** Bind only callbacks whose exact generated code and protected mutable ranges are already mapped. */
        Ref installServiceCallbacks(R8MacStartupCoordinator.Target target,List<R8LinuxLinkMeter.ServiceCallback> callbacks,R8MacServiceEffects backend,R8SymbolJson.Checkpoint check)throws GuardFailure{
            return withGatedRoot(target.root(),(remote,gate)->{
                require(serviceTarget==null&&serviceEffects==null&&serviceCallbacks.isEmpty()&&serviceBreakpoints==null&&target.gate()==this&&loaderStop!=null&&(callbacks.isEmpty()?backend==null:backend!=null&&backend.belongsTo(target))&&target.local().startupSources().services().size()==callbacks.size(),"Actual Darwin service callback population, effect backend or loader gate differs");
                boolean arm=target.local().binding().grant().target()==R8Product.Target.T_MA;require((arm||target.local().binding().grant().target()==R8Product.Target.T_MX)&&callbacks.size()<=4,"Actual Darwin service callback breakpoint capacity or target differs");
                R8GuardSupervisor supervisor=target.local().supervisor();Set<Long> sites=new HashSet<>();List<Object> installed=new ArrayList<>();
                for(var callback:callbacks){
                    check.check();require(callback.handler() instanceof R8LinuxServiceCallback.Controller&&sites.add(callback.address()),"Actual Darwin callback is not bound to the typed controller or repeats an address");
                    require(Arrays.equals(callback.original(),task.remoteBytes(callback.address(),callback.original().length)),"Actual Darwin linked service callback first instruction differs");
                    String mapped=task.mappedFile(callback.address());require(Path.of(mapped).toRealPath().equals(Path.of(callback.mapping()).toRealPath()),"Actual Darwin callback mapping differs from its linked source");
                    var executable=task.nextRegion(callback.address(),session.config.nativeSdk());require(executable!=null&&executable.includes(callback.address(),callback.original().length)&&(executable.protection()&5)==5,"Actual Darwin service callback is not in readable executable mapping");
                    for(var writable:callback.writable()){
                        check.check();runtimeBacking(target,writable.address(),writable.bytes());
                        var region=task.nextRegion(writable.address(),session.config.nativeSdk());require(region!=null&&region.includes(writable.address(),writable.bytes())&&(region.protection()&3)==3&&(region.protection()&4)==0,"Actual Darwin callback backing is not writable nonexecutable memory");
                    }
                    require(serviceCallbacks.putIfAbsent(callback.address(),callback)==null,"Actual Darwin callback address repeats");
                    installed.add(Json.obj("symbol",callback.symbol(),"address",Long.toString(callback.address()),"mapping",mapped,"original_sha256",Archive.sha256(callback.original()),"writable_regions",callback.writable().stream().map(r->Json.obj("address",Long.toString(r.address()),"bytes",Long.toString(r.bytes()))).toList(),"effects",callback.effects().stream().sorted().toList()));
                }
                require(sites.size()==target.local().startupSources().services().size(),"Actual Darwin selected callback-site coverage differs");serviceTarget=target;serviceEffects=backend;
                Ref publication=supervisor.retainMetadata("darwin-native-service-callback-installation",Json.obj("kind","ACTUAL_DARWIN_NATIVE_SERVICE_CALLBACK_INSTALLATION","identity",target.local().binding().plan().identity(),"lease_id",target.local().lease().leaseId(),"actual_root_gate_ref",proof.evidence().wire(),"actual_loader_stop_ref",loaderStop.wire(),"actual_runtime_backing_custody_ref",target.local().runtimeBackings().custody().wire(),"actual_callback_entries",installed,"actual_service_site_count",Integer.toString(sites.size()),"actual_dispatch_state","CALLBACKS_REGISTERED_BEFORE_RELEASE","typed_service_effect_backend_bound",true,"payload_unstarted",true));
                supervisor.verifyControllerNativeProof(publication);return publication;
            });
        }
        private record RuntimeBacking(R8NativeLedgerBootstrap.Region region,String role,int protection){ }
        private RuntimeBacking runtimeBacking(R8MacStartupCoordinator.Target target,long address,long bytes)throws Exception{
            require(address>0&&bytes>0&&address<=Long.MAX_VALUE-bytes,"Actual Darwin service backing extent differs");Map<Long,RuntimeBacking> matches=new LinkedHashMap<>();
            for(var region:target.local().runtimeBackings().regions()){
                long base=region.address().longValueExact();if(address<base||address-base>region.bytes()||bytes>region.bytes()-(address-base))continue;
                Ref roleRef=target.local().runtimeBackings().role(region);target.local().supervisor().verifyControllerNativeProof(roleRef);String role=Json.text(target.local().supervisor().readNativeAdmissionContent(roleRef).get("role"));
                var view=target.local().runtimeBackings().freshTarget(region);target.local().supervisor().verifyControllerNativeProof(view.observed());
                require(view.actual().root().equals(target.root().birth().identity())&&view.actual().gateProof().equals(target.gate().proof().evidence())&&view.actual().address().equals(region.address())&&view.actual().mappedBytes()>=region.bytes(),"Actual Darwin service backing target mapping scope differs");
                var current=task.nextRegion(address,session.config.nativeSdk());require(current!=null&&current.address()==view.actual().address().longValueExact()&&current.bytes()==view.actual().mappedBytes()&&current.protection()==view.actual().protection()&&current.maximum()==view.actual().maximumProtection(),"Actual Darwin service backing VM mapping changed after target admission");
                matches.put(region.allocation().allocation(),new RuntimeBacking(region,role,view.actual().protection()));
            }
            for(TerminalBacking terminal:terminalBackings.values()){
                long base=terminal.region().address().longValueExact();if(address<base||address-base>terminal.region().bytes()||bytes>terminal.region().bytes()-(address-base))continue;
                target.local().supervisor().verifyControllerNativeProof(terminal.mapped());Map<String,Object> mappingProof=target.local().supervisor().readNativeAdmissionContent(terminal.mapped());var actual=task.nextRegion(address,session.config.nativeSdk());
                require(actual!=null&&actual.address()==base&&actual.bytes()==R8Budget.unsigned(mappingProof.get("target_region_bytes"))&&actual.protection()==R8Budget.unsigned(mappingProof.get("target_current_protection"))&&actual.maximum()==R8Budget.unsigned(mappingProof.get("target_maximum_protection"))&&actual.includes(address,bytes),"Actual Darwin terminal callback backing mapping changed");
                matches.put(terminal.region().allocation().allocation(),new RuntimeBacking(terminal.region(),terminal.role(),actual.protection()));
            }
            require(matches.size()==1,"Actual Darwin service address is outside one uniquely mapped runtime backing");return matches.values().iterator().next();
        }
        private boolean isRuntimeBacking(R8MacStartupCoordinator.Target target,long address,long bytes){
            if(address<=0||bytes<=0||address>Long.MAX_VALUE-bytes)return false;
            for(var region:target.local().runtimeBackings().regions()){
                long base=region.address().longValueExact();if(address>=base&&address-base<=region.bytes()&&bytes<=region.bytes()-(address-base))return true;
            }
            for(TerminalBacking backing:terminalBackings.values()){
                long base=backing.region().address().longValueExact();if(address>=base&&address-base<=backing.region().bytes()&&bytes<=backing.region().bytes()-(address-base))return true;
            }
            return false;
        }
        private void verifyServiceStop(R8LinuxLinkMeter.ServiceCallback callback)throws IOException{
            try{
                require(serviceDispatchActive&&serviceStopActive&&serviceStop!=null&&session.admitted&&!closed&&!session.run.violation,"Actual Darwin service callback stop custody unavailable");
                var actual=task.primaryThreadState(session.config.nativeSdk(),serviceTarget.local().binding().grant().target());
                require(actual.id()==threadId&&actual.pc()==callback.address()&&session.run.reap(session.actorIdentity)==null,"Actual Darwin service callback access escaped the held primary-thread stop");
            }catch(Exception failure){throw new IOException("Actual Darwin service callback stop authority unavailable",failure);}
        }
        private R8LinuxLinkMeter.CallbackAccess callbackAccess(R8LinuxLinkMeter.ServiceCallback callback){
            return new R8LinuxLinkMeter.CallbackAccess(){
                private boolean countedPrefixPublished;
                @Override public byte[] read(long address,int bytes)throws IOException{
                    verifyServiceStop(callback);try{
                        require(address>0&&bytes>0&&bytes<=1<<20&&address<=Long.MAX_VALUE-bytes,"Actual Darwin callback read extent differs");
                        boolean admitted=callback.writable().stream().anyMatch(region->region.contains(address,bytes));
                        if(!admitted&&isRuntimeBacking(serviceTarget,address,bytes)){
                            RuntimeBacking backing=runtimeBacking(serviceTarget,address,bytes);require((backing.protection()&1)!=0&&(backing.protection()&4)==0,"Actual Darwin callback read reached non-readable or executable runtime backing");
                        }else if(!admitted){var region=task.nextRegion(address,session.config.nativeSdk());require(region!=null&&region.includes(address,bytes)&&(region.protection()&1)!=0&&(region.protection()&2)==0&&Path.of(task.mappedFile(address)).toRealPath().equals(Path.of(callback.mapping()).toRealPath()),"Actual Darwin callback read escaped its pinned caller image or protected runtime backing");}
                        return task.remoteBytes(address,bytes);
                    }catch(Exception failure){throw new IOException("Actual Darwin stopped callback read unavailable",failure);}
                }
                @Override public String maps()throws IOException{
                    verifyServiceStop(callback);try{
                        List<String> rows=new ArrayList<>();List<R8LinuxLinkMeter.CallbackRegion> ranges=new ArrayList<>(callback.writable());ranges.add(new R8LinuxLinkMeter.CallbackRegion(callback.address(),callback.original().length));
                        for(var range:ranges){var actual=task.nextRegion(range.address(),session.config.nativeSdk());require(actual!=null&&actual.includes(range.address(),range.bytes()),"Actual Darwin callback mapping evidence incomplete");String name;try{name=task.mappedFile(range.address());}catch(Exception anonymous){name="<anonymous>";}rows.add(Long.toUnsignedString(actual.address(),16)+"-"+Long.toUnsignedString(Math.addExact(actual.address(),actual.bytes()),16)+" "+Integer.toString(actual.protection(),8)+" "+name);}
                        return String.join("\n",rows.stream().distinct().sorted().toList());
                    }catch(Exception failure){throw new IOException("Actual Darwin stopped callback mapping evidence unavailable",failure);}
                }
                @Override public void compareAndWrite(long address,byte[] expected,byte[] update)throws IOException{
                    verifyServiceStop(callback);try{
                        require(expected.length==update.length&&expected.length>0&&expected.length<=65536&&callback.writable().stream().anyMatch(region->region.contains(address,update.length)),"Actual Darwin service callback mutation exceeds registered writable range");
                        RuntimeBacking backing=runtimeBacking(serviceTarget,address,update.length);var mapping=task.nextRegion(address,session.config.nativeSdk());require(mapping!=null&&mapping.includes(address,update.length)&&(mapping.protection()&3)==3&&(mapping.protection()&4)==0&&(backing.protection()&7)==3,"Actual Darwin service callback target is not writable nonexecutable memory");
                        require(Arrays.equals(task.remoteBytes(address,expected.length),expected),"Actual Darwin service result prior bytes differ");task.writeRemote(address,update);require(Arrays.equals(task.remoteBytes(address,update.length),update),"Actual Darwin service result mutation readback differs");
                    }catch(Exception failure){throw new IOException("Actual Darwin service callback mutation unavailable",failure);}
                }
                @Override public Map<String,Long> countedOtherCounters()throws IOException{
                    verifyServiceStop(callback);try{long output=outputBytes(session.spec);return Map.of("io_bytes",output,"filesystem_write_bytes",output);}
                    catch(Exception failure){throw new IOException("Actual Darwin counted service counter observation unavailable",failure);}
                }
                @Override public void writeCountedPrefix(R8LinuxServiceCallback.CountedBuffer buffer,byte[] prefix)throws IOException{
                    verifyServiceStop(callback);try{
                        require(!countedPrefixPublished&&buffer.receiving()&&buffer.requested()>0&&prefix.length>0&&prefix.length<=buffer.requested()&&buffer.extent()==buffer.requested(),"Actual Darwin counted receive prefix publication differs");
                        R8GuardSupervisor supervisor=serviceTarget.local().supervisor();supervisor.verifyControllerNativeProof(buffer.evidence());Map<String,Object> proof=supervisor.readNativeAdmissionContent(buffer.evidence());
                        require("ACTUAL_LINUX_COUNTED_BUFFER_ADMISSION".equals(proof.get("kind"))&&serviceTarget.local().lease().leaseId().equals(proof.get("lease_id"))&&Boolean.TRUE.equals(proof.get("receiving")),"Actual Darwin counted receive proof differs");
                        Map<String,Long> fields=Map.ofEntries(Map.entry("descriptor",buffer.descriptor()),Map.entry("type_index",buffer.typeIndex()),Map.entry("allocation",buffer.allocation()),Map.entry("generation",buffer.generation()),Map.entry("offset",buffer.offset()),Map.entry("address",buffer.address()),Map.entry("extent",buffer.extent()),Map.entry("requested",buffer.requested()),Map.entry("pin",buffer.pinLease()),Map.entry("pin_observation",buffer.pinObservation()),Map.entry("backing_charge",buffer.backingCharge()),Map.entry("scope",buffer.scope()),Map.entry("actor",buffer.actor()),Map.entry("source_site",buffer.sourceSite()));
                        for(var field:fields.entrySet())require(field.getValue()==R8Budget.unsigned(proof.get(field.getKey())),"Actual Darwin counted receive proof coordinates differ");
                        RuntimeBacking backing=runtimeBacking(serviceTarget,buffer.address(),buffer.extent());require("NATIVE_HEAP_ARENA".equals(backing.role()),"Actual Darwin counted receive destination is outside the admitted native heap arena");var region=task.nextRegion(buffer.address(),session.config.nativeSdk());require(region!=null&&region.includes(buffer.address(),buffer.extent())&&(region.protection()&3)==3&&(region.protection()&4)==0,"Actual Darwin counted receive destination is not writable nonexecutable memory");
                        countedPrefixPublished=true;for(int offset=0;offset<prefix.length;){int count=Math.min(65536,prefix.length-offset);byte[] part=Arrays.copyOfRange(prefix,offset,offset+count);long at=Math.addExact(buffer.address(),offset);task.writeRemote(at,part);require(Arrays.equals(task.remoteBytes(at,count),part),"Actual Darwin counted receive prefix readback differs");offset+=count;}
                    }catch(Exception failure){throw new IOException("Actual Darwin counted receive publication unavailable",failure);}
                }
                @Override public void writeDiagnosticStorage(Ref authority,long at,byte[] expected,byte[] update)throws IOException{writeAuthorizedStorage(callback,authority,"ACTUAL_LINUX_SERVICE_DIAGNOSTIC_BACKING",at,expected,update);}
                @Override public void writeTerminalStorage(Ref authority,long at,byte[] expected,byte[] update)throws IOException{writeAuthorizedStorage(callback,authority,"ACTUAL_LINUX_SERVICE_TERMINAL_ROLE_ALLOCATION",at,expected,update);}
                private void writeAuthorizedStorage(R8LinuxLinkMeter.ServiceCallback selected,Ref authority,String kind,long at,byte[] expected,byte[] update)throws IOException{
                    verifyServiceStop(selected);try{
                        require(expected.length==update.length&&expected.length>0&&expected.length<=65536,"Actual Darwin typed service storage write extent differs");R8GuardSupervisor supervisor=serviceTarget.local().supervisor();supervisor.verifyControllerNativeProof(authority);Map<String,Object> proof=supervisor.readNativeAdmissionContent(authority);
                        require(kind.equals(proof.get("kind"))&&serviceTarget.local().binding().plan().identity().equals(proof.get("identity"))&&serviceTarget.local().lease().leaseId().equals(proof.get("lease_id")),"Actual Darwin typed service storage authority differs");long base=R8Budget.unsigned(proof.get("address")),extent=R8Budget.unsigned(proof.get("extent"));require(at>=base&&update.length<=extent&&at-base<=extent-update.length,"Actual Darwin typed service storage write exceeds admitted backing");
                        RuntimeBacking backing=runtimeBacking(serviceTarget,base,extent);require("NATIVE_HEAP_ARENA".equals(backing.role()),"Actual Darwin typed service storage is outside the native heap arena");var mapping=task.nextRegion(at,session.config.nativeSdk());require(mapping!=null&&mapping.includes(at,update.length)&&(mapping.protection()&3)==3&&(mapping.protection()&4)==0,"Actual Darwin typed service storage is not writable nonexecutable memory");
                        require(Arrays.equals(task.remoteBytes(at,expected.length),expected),"Actual Darwin typed service storage prior bytes differ");task.writeRemote(at,update);require(Arrays.equals(task.remoteBytes(at,update.length),update),"Actual Darwin typed service storage readback differs");
                    }catch(Exception failure){throw new IOException("Actual Darwin typed service storage publication unavailable",failure);}
                }
            };
        }
        private void dispatchServiceCallback()throws Exception{
            if(!serviceDispatchActive||serviceBreakpoints==null)return;R8MacNative.Exit ended=session.run.reap(session.actorIdentity);
            if(ended!=null){session.exit=ended;serviceDispatchActive=false;serviceBreakpoints=null;session.run.retireDebugger(session.actorIdentity);debuggerRetired=true;return;}
            R8MacNative.Exit stopped=session.run.takeDebuggerStop(session.actorIdentity);if(stopped==null)return;
            try{
                require(stopped.stopped()&&stopped.stopSignal()==debugger.layout().get("sigtrap"),"Actual Darwin native callback run stopped for an unselected signal");
                var state=task.primaryThreadState(session.config.nativeSdk(),serviceTarget.local().binding().grant().target());R8LinuxLinkMeter.ServiceCallback callback=serviceCallbacks.get(state.pc());
                require(callback!=null&&state.id()==threadId,"Actual Darwin native stop is outside the selected service callback registry");task.observeExecuteBreakpoint(debugger,serviceBreakpoints,state.pc());verifyReleasedStop();
                serviceStop=stopped;serviceStopActive=true;var actual=task.serviceCallbackEntry(session.config.nativeSdk(),serviceTarget.local().binding().grant().target(),threadId,state.pc(),callback.mapping());
                var invocation=new R8LinuxLinkMeter.CallbackEntry(state.pc(),actual.returnAddress(),state.sp(),actual.context(),actual.plan(),actual.arguments(),actual.result(),actual.registers());
                require(serviceCallbackObservations.size()<serviceTarget.local().binding().grant().profile().cap("record_count"),"Actual Darwin service callback observation bound exhausted");
                R8LinuxLinkMeter.CallbackResult result=Objects.requireNonNull(callback.handler().invoke(invocation,callbackAccess(callback)));R8GuardSupervisor supervisor=serviceTarget.local().supervisor();supervisor.verifyControllerNativeProof(result.actualTerminal());
                Map<String,Object> terminal=supervisor.readNativeAdmissionContent(result.actualTerminal());require(serviceTarget.local().lease().leaseId().equals(terminal.get("lease_id")),"Actual Darwin callback terminal belongs to another lease");
                Ref returned=supervisor.retainMetadata("darwin-native-service-callback-return",Json.obj("kind","ACTUAL_DARWIN_NATIVE_SERVICE_CALLBACK_RETURN","identity",serviceTarget.local().binding().plan().identity(),"lease_id",serviceTarget.local().lease().leaseId(),"symbol",callback.symbol(),"address",Long.toString(state.pc()),"return_address",Long.toString(actual.returnAddress()),"actual_argument_frame",Long.toString(actual.arguments()),"actual_result_frame",Long.toString(actual.result()),"actual_private_status",Integer.toString(result.status()),"actual_provider_terminal_ref",result.actualTerminal().wire(),"actual_callback_installation_state","LOADER_GATED_STOPPED_TASK_DISPATCH"));supervisor.verifyControllerNativeProof(returned);
                task.clearExecuteBreakpointStatus(debugger,serviceBreakpoints,state.pc());task.returnServiceCallback(session.config.nativeSdk(),serviceTarget.local().binding().grant().target(),threadId,state.pc(),state.sp(),actual.returnAddress(),callback.mapping(),result.status());
                serviceCallbackObservations.add(returned);serviceStop=null;serviceStopActive=false;R8MacNative.continueDebugger(session.child.pid(),debugger);
            }catch(Exception|LinkageError failure){serviceStop=null;serviceStopActive=false;serviceDispatchActive=false;session.run.known=false;try{session.run.signal(session.actorIdentity);}catch(Exception stop){failure.addSuppressed(stop);}throw failure;}
        }
        /** Actual shared protected receipt/outcome/ledger storage belonging to
         * this physical child. Register the exact mapped region before release. */
        void registerTerminalBacking(R8ActorLedger.ActorRecord actor,R8MacProtectedMapping mapping,R8NativeLedgerBootstrap.Region region,String role,R8MacProtectedMapping.TargetView target)throws GuardFailure{
            withGatedRoot(actor,(remote,gate)->{require(target.actual().gateProof().equals(gate.evidence())&&target.actual().root().equals(actor.birth().identity())&&region.allocation().equals(mapping.localAllocation()),"Actual Darwin captured backing mapping scope differs");
                if(R8MacRuntimeBackings.terminalCaptureRole(role)){
                    require(terminalBackings.putIfAbsent(region.allocation().allocation(),new TerminalBacking(mapping,region,role,target.observed()))==null,"Actual Darwin terminal backing repeated");}
                return null;});
        }
        static final class LivePermit {
            private final NativeRootGate owner;private final R8MacNative.Exit stop;
            private LivePermit(NativeRootGate owner,R8MacNative.Exit stop){this.owner=owner;this.stop=stop;}
            R8ProtectedActorAuthority.NativeGate gate(){return owner.proof();}
            int taskPort(){return owner.task.port();}
            void verify()throws GuardFailure{try{var session=owner.session;require(owner.livePermit==this&&owner.releaseInvoked&&session.admitted&&session.actorIdentity.captureStopActive&&session.run.reap(session.actorIdentity)==null&&stop.stopped()&&stop.stopSignal()==17,"Actual Darwin live stop token differs");
                var state=R8MacNative.processState(session.child.pid());require(state.pid()==gate().root().birth().identity().pid()&&state.parent()==ProcessHandle.current().pid()&&state.state()==4&&state.generation()==session.generation&&owner.task.primaryThreadId()==owner.threadId,"Actual Darwin live stopped process or worker identity differs");owner.task.verify();}
                catch(Exception failure){var error=new GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin live protected stop readback unavailable",true);error.addSuppressed(failure);throw error;}}
        }
        record PlanRead(byte[] bytes,Map<String,Object> source){PlanRead{bytes=bytes.clone();source=java.util.Collections.unmodifiableMap(new LinkedHashMap<>(source));}}
        interface LiveReader {byte[] read(long address,int bytes)throws IOException;void compareAndWrite(long address,byte[] expected,byte[] update)throws IOException;long monotonicNanos()throws IOException;PlanRead planSource(long address)throws IOException;}
        Ref installStartupCallSource(R8MacStartupCoordinator.Target target,R8SymbolJson.Checkpoint check)throws GuardFailure{
            return withGatedRoot(target.root(),(remote,proof)->{require(startupCall==null&&loaderAnchorPublication!=null&&target.gate()==this,"Actual Darwin startup call source installation differs");
                startupCall=startupAnchors.startupCall(session.spec,target.local().binding().grant(),target.local().supervisor(),task,session.config.nativeSdk(),check);
                startupCallProof=target.local().supervisor().retainMetadata("darwin-native-startup-call-source",Json.obj("kind","ACTUAL_DARWIN_NATIVE_STARTUP_CALL_SOURCE","identity",target.local().binding().plan().identity(),"lease_id",target.local().lease().leaseId(),"actual_root_gate_ref",proof.evidence().wire(),"actual_root_birth_ref",target.root().birth().observation().wire(),"actual_loader_anchor_publication_ref",loaderAnchorPublication.wire(),"actual_call_binding",startupCall.observation(),"actual_call_observed",false,"actual_return_observed",false));return startupCallProof;});
        }
        Ref installLiveOutcomeDrain(R8MacStartupCoordinator.Target target,R8MacInstalledRuntimeTables.Material material,R8SymbolJson.Checkpoint check)throws GuardFailure{
            return withGatedRoot(target.root(),(remote,proof)->{
                require(liveOutcomeDrain==null&&target.gate()==this&&loaderAnchorPublication!=null&&R8MacBootstrapPins.supportsLiveStop(debugger),"Actual independently approved Darwin live receipt stop/continue ABI unavailable");
                var actual=(R8GuardSupervisor)session.spec.control().get("actualGuardSupervisor");var lease=(R8EffectBroker.Lease)session.spec.control().get("actualNativeEffectLease");
                actual.verifyControllerNativeProof(material.runtime().publication().observed());actual.verifyControllerNativeProof(material.memory().publication().observed());
                var ring=material.runtime().admission().outcomes();require(terminalBackings.values().stream().anyMatch(r->r.role().equals("NATIVE_OUTCOME_DIRECTORY")&&r.region().equals(ring.directory()))&&terminalBackings.values().stream().anyMatch(r->r.role().equals("NATIVE_OUTCOME_ROWS")&&r.region().equals(ring.rows())),"Actual Darwin outcome ring lacks protected target mappings");
                liveOutcomeDrain=new R8MacOutcomeDrain(target.local(),material,target);terminalHeap=target.local().heap();check.check();
                liveOutcomeAdmission=actual.retainMetadata("darwin-native-live-outcome-drain-admission",Json.obj("kind","ACTUAL_DARWIN_NATIVE_LIVE_OUTCOME_DRAIN_ADMISSION","identity",lease.plan.identity(),"lease_id",lease.id,"actual_root_gate_ref",proof.evidence().wire(),"actual_root_birth_ref",target.root().birth().observation().wire(),"actual_loader_anchor_publication_ref",loaderAnchorPublication.wire(),"actual_runtime_publication_ref",material.runtime().publication().observed().wire(),"actual_outcome_directory_allocation_ref",ring.directory().allocation().receipt().wire(),"actual_outcome_rows_allocation_ref",ring.rows().allocation().receipt().wire(),"drain_authority",Long.toString(ring.drainAuthority()),"actual_live_stop_sdk_source_sha256",session.config.nativeSdk().source().sha256(),"durable_acknowledgement_required_before_recycle",true));return liveOutcomeAdmission;
            });
        }
        Ref prepareLivePrivateEndpoint(R8MacStartupCoordinator.Target target,R8MacInstalledRuntimeTables.Material material,Ref custody,R8SymbolJson.Checkpoint check)throws GuardFailure{
            return withGatedRoot(target.root(),(remote,proof)->{require(liveOutcomeDrain!=null&&liveOutcomeAdmission!=null&&livePrivateEndpoint==null&&startupCallProof!=null&&target.gate()==this,"Actual Darwin live private receipt source unavailable");
                var supervisor=target.local().supervisor();var receipt=material.receiptPrepared();var retention=material.retention();supervisor.verifyControllerNativeProof(custody);
                var reserved=supervisor.readNativeAdmissionContent(retention.reservation());var mapped=material.receiptMappings().get(R8NativeReceiptBootstrap.Role.RETENTION);require(mapped!=null,"Actual Darwin retention target mapping unavailable");
                supervisor.verifyControllerNativeProof(mapped.observed());check.check();
                livePrivateEndpoint=supervisor.retainMetadata("darwin-native-private-call-retention-endpoint",Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_ENDPOINT","identity",target.local().binding().plan().identity(),"lease_id",target.local().lease().leaseId(),"bootstrap_reservation_ref",receipt.reservation().wire(),"retention_reservation_ref",retention.reservation().wire(),"retention_mapping_observation_ref",mapped.observed().wire(),"retention_authority",Long.toString(receipt.retentionAuthority()),"retention_charge",Long.toString(receipt.retention().allocation().charge()),"native_process_birth_ref",target.root().birth().observation().wire(),"actual_memory_publication_ref",material.memory().publication().observed().wire(),"process_scope",Long.toString(material.memory().publication().processScope()),"actual_reserved_evidence_slots",reserved.get("actual_reserved_evidence_slots"),"actual_ledger_custody_ref",custody.wire(),"actual_live_outcome_drain_ref",liveOutcomeAdmission.wire(),"actual_startup_call_source_ref",startupCallProof.wire()));return livePrivateEndpoint;});
        }
        void attachLivePrivateDrain(R8MacStartupCoordinator.Target target,R8MacInstalledRuntimeTables.Material material,R8NativeReceiptBootstrap.TargetGrant grant,R8SymbolJson.Checkpoint check)throws GuardFailure{
            withGatedRoot(target.root(),(remote,proof)->{require(livePrivateEndpoint!=null&&livePrivateDrain==null&&target.gate()==this,"Actual Darwin private receipt drain admission repeated or absent");
                target.local().supervisor().verifyControllerNativeProof(grant.observed());livePrivateDrain=new R8MacPrivateReceiptDrain(target.local(),material,target,liveOutcomeDrain,grant);check.check();return null;});
        }
        private TerminalBacking captureBacking(long address,int bytes)throws IOException{
            require(address>0&&bytes>0&&address<=Long.MAX_VALUE-bytes,"Actual Darwin protected capture extent invalid");
            var found=terminalBackings.values().stream().filter(b->{long base=b.region().address().longValueExact();return address>=base&&address-base<=b.region().bytes()&&bytes<=b.region().bytes()-(address-base);}).toList();require(found.size()==1,"Actual Darwin capture address outside protected backing");return found.get(0);
        }
        private LiveReader terminalReader(TerminalPermit permit,Ref boundary,R8GuardSupervisor supervisor,R8SymbolJson.Checkpoint check){return new LiveReader(){
            public byte[] read(long address,int bytes)throws IOException{try{check.check();permit.verify();TerminalBacking b=captureBacking(address,bytes);long offset=address-b.region().address().longValueExact();byte[] result=b.mapping().terminalRead(b.region(),offset,bytes,permit,check);permit.verify();return result;}catch(Exception failure){throw new IOException("Actual Darwin terminal native outcome read unavailable",failure);}}
            public void compareAndWrite(long address,byte[] expected,byte[] update)throws IOException{try{
                check.check();permit.verify();require(expected.length==update.length,"Actual Darwin terminal outcome acknowledgement extent differs");TerminalBacking b=captureBacking(address,expected.length);long offset=address-b.region().address().longValueExact();
                boolean allowed=b.role().equals("COMMON_LEDGER")&&offset==R8NativeSidecars.fieldOffset("LedgerDirectoryPrefix","next_identity")&&expected.length==8
                        ||b.role().equals("NATIVE_OUTCOME_DIRECTORY")&&offset==R8NativeActorLowering.offset(R8NativeActorLowering.OUTCOMES,"retained_through")&&expected.length==16;
                require(allowed,"Actual Darwin terminal outcome acknowledgement write outside retained counters");
                b.mapping().terminalCompareAndWrite(terminalHeap,supervisor,boundary,permit,b.region(),offset,b.role(),expected,update,check);permit.verify();
            }catch(Exception failure){throw new IOException("Actual Darwin terminal outcome acknowledgement unavailable",failure);}}
            public long monotonicNanos()throws IOException{try{return R8MacNative.now(session.config.timebase);}catch(Exception failure){throw new IOException("Actual Darwin terminal capture Mach clock unavailable",failure);}}
            public PlanRead planSource(long address)throws IOException{throw new IOException("Terminal outcome consumer must not read a retired private CallPlan");}
        };}
        Ref terminalOutcomeEvidence()throws GuardFailure{requireTerminal(terminalOutcomeEvidence!=null,"Actual Darwin terminal outcome consumer did not close the outcome prefix");return terminalOutcomeEvidence;}
        Ref terminalReceiptEvidence()throws GuardFailure{requireTerminal(terminalReceiptEvidence!=null,"Actual Darwin terminal private receipt population was not reconciled");return terminalReceiptEvidence;}
        private LiveReader reader(LivePermit permit,R8SymbolJson.Checkpoint check){return new LiveReader(){
            public byte[] read(long address,int bytes)throws IOException{try{check.check();TerminalBacking b=captureBacking(address,bytes);return b.mapping().liveRead(b.region(),address-b.region().address().longValueExact(),bytes,permit,check);}catch(GuardFailure failure){throw new IOException("Actual Darwin protected stopped capture unavailable",failure);}}
            public void compareAndWrite(long address,byte[] expected,byte[] update)throws IOException{try{
                check.check();require(expected.length==update.length,"Actual Darwin acknowledgement extent differs");TerminalBacking b=captureBacking(address,expected.length);long offset=address-b.region().address().longValueExact();
                boolean allowed=b.role().equals("COMMON_LEDGER")&&offset==R8NativeSidecars.fieldOffset("LedgerDirectoryPrefix","next_identity")&&expected.length==8
                        ||b.role().equals("NATIVE_OUTCOME_DIRECTORY")&&offset==R8NativeActorLowering.offset(R8NativeActorLowering.OUTCOMES,"retained_through")&&expected.length==16
                        ||b.role().equals("PRIVATE_CALL_RECORDS")&&offset%R8NativePrivateReceipts.recordBytes(1)==1040&&expected.length==8&&Arrays.equals(expected,new byte[8])&&!Arrays.equals(update,new byte[8]);
                require(allowed,"Actual Darwin live acknowledgement write outside selected outcome evidence words");b.mapping().liveCompareAndWrite(b.region(),offset,expected,update,permit,check);
            }catch(GuardFailure failure){throw new IOException("Actual Darwin durable outcome acknowledgement unavailable",failure);}}
            public long monotonicNanos()throws IOException{try{return R8MacNative.now(session.config.timebase);}catch(Exception failure){throw new IOException("Actual Darwin live capture Mach clock unavailable",failure);}}
            public PlanRead planSource(long address)throws IOException{try{check.check();permit.verify();byte[] plan=task.remoteBytes(address,R8NativeHelperPlans.CALL_PLAN_BYTES);Map<String,Object> actual=startupAnchors.observePrivateCallPlan((R8GuardSupervisor)session.spec.control().get("actualGuardSupervisor"),task,session.config.nativeSdk(),address,plan,check);permit.verify();return new PlanRead(plan,actual);}catch(Exception failure){throw new IOException("Actual Darwin stopped immutable CallPlan source unavailable",failure);}}
        };}
        private void captureLiveOutcomes()throws GuardFailure{
            if(session.exit!=null||!session.admitted)return;
            if(debuggerAttempted&&!debuggerRetired){
                if(serviceDispatchActive)try{dispatchServiceCallback();}catch(GuardFailure failure){throw failure;}catch(Exception|LinkageError failure){var error=new GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin loader-gated service callback dispatch unresolved",true);error.addSuppressed(failure);throw error;}
                return;
            }
            if(liveOutcomeDrain==null)return;
            long began=System.nanoTime();R8SymbolJson.Checkpoint check=()->{if(System.nanoTime()-began>100_000_000L)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin live capture stop interval exceeded");};
            try{
                var alreadyExited=session.run.reap(session.actorIdentity);if(alreadyExited!=null){session.exit=alreadyExited;return;}
                var before=R8MacNative.processState(session.child.pid());require(before.state()!=4&&before.parent()==ProcessHandle.current().pid()&&before.generation()==session.generation,"Actual Darwin live capture source process differs");
                session.run.beginCaptureStop(session.actorIdentity);R8MacNative.requestCaptureStop(session.child.pid(),debugger);
                R8MacNative.Exit stop;for(;;){check.check();if(session.run.reap(session.actorIdentity)!=null){session.exit=session.run.reap(session.actorIdentity);session.run.finishCaptureStop(session.actorIdentity);return;}stop=session.run.takeCaptureStop(session.actorIdentity);if(stop!=null)break;Thread.sleep(1);}
                require(stop.stopSignal()==17,"Actual Darwin live capture stopped for an unexpected signal");livePermit=new LivePermit(this,stop);livePermit.verify();
                LiveReader reader=reader(livePermit,check);liveOutcomeDrain.drain(reader,false);if(livePrivateDrain!=null)livePrivateDrain.drain(reader,false,check);livePermit.verify();check.check();livePermit=null;
                R8MacNative.continueStopped(session.child.pid());session.run.finishCaptureStop(session.actorIdentity);
            }catch(Exception|LinkageError failure){livePermit=null;if(livePrivateDrain!=null)try{livePrivateDrain.holdUnknown();}catch(RuntimeException hold){failure.addSuppressed(hold);}var error=new GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin live outcome capture or resume unresolved",true);error.addSuppressed(failure);throw error;}
        }
        static final class TerminalPermit {
            private final NativeRootGate owner;private final R8MacNative.Exit exit;
            private TerminalPermit(NativeRootGate owner,R8MacNative.Exit exit){this.owner=owner;this.exit=exit;}
            R8ProtectedActorAuthority.NativeGate gate(){return owner.proof();}
            Ref actorBoundary()throws GuardFailure{return owner.terminalBoundary();}
            void verify()throws GuardFailure{try{require(owner.captureAttempted&&owner.releaseInvoked&&owner.session.admitted&&owner.session.exit==exit&&owner.session.run.reap(owner.session.actorIdentity)==exit&&!exit.stopped()&&owner.session.children.stream().allMatch(child->child.terminal!=null&&child.terminal.complete()&&child.terminal.quiescent()&&child.exit!=null)&&Long.toString(owner.session.generation).equals(gate().root().birth().identity().generation()),"Actual Darwin terminal permit no longer matches owned wait4 and child-reap history");}
                catch(Exception failure){var error=new GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin terminal shared backing read boundary unavailable",true);error.addSuppressed(failure);throw error;}}
        }
        /** Return the one-shot no-writer permit retained by the actual terminal
         * capture. Callers must still verify it around each shared-backing use. */
        synchronized TerminalPermit terminalPermit(Ref capture)throws GuardFailure{
            requireTerminal(terminalBackingCapture!=null&&terminalBackingCapture.equals(capture)&&terminalPermit!=null,
                    "Actual Darwin terminal backing permit unavailable or foreign");
            terminalPermit.verify();return terminalPermit;
        }
        synchronized Ref terminalBoundary()throws GuardFailure{
            requireTerminal(terminalBackingCapture!=null&&terminalBoundary!=null&&terminalPermit!=null,
                    "Actual Darwin actor retirement boundary unavailable");
            terminalPermit.verify();
            var supervisor=(R8GuardSupervisor)session.spec.control().get("actualGuardSupervisor");
            supervisor.verifyControllerNativeProof(terminalBoundary);
            Map<String,Object> proof=supervisor.readNativeAdmissionContent(terminalBoundary);
            requireTerminal("ACTUAL_DARWIN_NATIVE_TERMINAL_BOUNDARY".equals(proof.get("kind"))
                    &&terminalBackingCapture.wire().equals(proof.get("actual_wait4_backing_capture_ref"))
                    &&proof().evidence().wire().equals(proof.get("actual_root_gate_ref")),
                    "Actual Darwin terminal boundary no longer matches its wait4 capture");
            return terminalBoundary;
        }
        /** Called only in MacSession.stop after exact wait4 and physical actor
         * retirement. Preserve raw protected records for the normal terminal
         * observation; no receipt ACK or managed settlement is inferred. */
        private Ref captureTerminalBackings(R8MacNative.Exit exit,long remainingNanos)throws GuardFailure{
            requireTerminal(!captureAttempted&&terminalBackingCapture==null&&releaseInvoked&&!terminalBackings.isEmpty(),"Actual Darwin terminal capture unavailable or repeated");captureAttempted=true;
            TerminalPermit permit=new TerminalPermit(this,exit);terminalPermit=permit;permit.verify();
            var supervisor=(R8GuardSupervisor)session.spec.control().get("actualGuardSupervisor");var lease=(R8EffectBroker.Lease)session.spec.control().get("actualNativeEffectLease");var grant=(R8Policy.Grant)session.spec.control().get("grant");
            long began=System.nanoTime();long allowance=Math.min(remainingNanos,4_000_000_000L);R8SymbolJson.Checkpoint check=()->{if(System.nanoTime()-began>=allowance)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin terminal backing capture exceeded quiescence deadline");};
            List<Map<String,Object>> retained=new ArrayList<>();Set<String> roles=new HashSet<>();long captured=0;
            try{
                for(var backing:terminalBackings.values()){
                    check.check();var region=backing.region();supervisor.verifyControllerNativeProof(backing.mapped());requireTerminal(roles.add(backing.role()),"Actual Darwin terminal backing role repeated");
                    captured=Math.addExact(captured,region.bytes());requireTerminal(captured<=grant.profile().cap("artifact_bytes"),"Actual Darwin terminal capture extent exceeds evidence limit");
                    List<Map<String,Object>> chunks=new ArrayList<>();for(long at=0;at<region.bytes();){
                        check.check();int n=Math.toIntExact(Math.min(Math.min(65536,grant.profile().cap("per_file_bytes")),region.bytes()-at));requireTerminal(n>0,"Actual Darwin terminal evidence file extent unavailable");
                        byte[] bytes=backing.mapping().terminalRead(region,at,n,permit,check);Ref chunk=supervisor.retainNativeWitnessBytes("darwin-native-terminal-backing-"+backing.role().toLowerCase(java.util.Locale.ROOT),"application/octet-stream",bytes);
                        chunks.add(Json.obj("offset",Long.toString(at),"size_bytes",Integer.toString(n),"actual_bytes_ref",chunk.wire()));at+=n;}
                    retained.add(Json.obj("role",backing.role(),"allocation_ref",region.allocation().receipt().wire(),"actual_target_mapping_ref",backing.mapped().wire(),"actual_region_address",region.address().toString(),"actual_region_bytes",Long.toString(region.bytes()),"actual_local_shared_readbacks",chunks));
                }
                permit.verify();requireTerminal(roles.containsAll(Set.of("COMMON_LEDGER","PRIVATE_CALL_DIRECTORY","PRIVATE_CALL_RECORDS","PRIVATE_CALL_RETENTION","NATIVE_OUTCOME_DIRECTORY","NATIVE_OUTCOME_ROWS","NATIVE_OPERATION_GUARD","NATIVE_OPERATION_EVENT_TABLES","SERVICE_TERMINAL_DIRECTORY_AND_TABLES")),"Actual Darwin required terminal backing population incomplete");
                List<Map<String,Object>> childStops=session.children.stream().map(child->Json.obj("pid",Integer.toString(child.child.pid()),"generation",Long.toString(child.generation),"actual_stop_evidence",child.terminal.evidence())).toList();
                terminalBackingCapture=supervisor.retainMetadata("darwin-native-terminal-backing-capture",Json.obj("kind","ACTUAL_DARWIN_NATIVE_TERMINAL_BACKING_CAPTURE","identity",lease.plan.identity(),"lease_id",lease.id,"actual_root_gate_ref",proof().evidence().wire(),"actual_root_birth_ref",proof().root().birth().observation().wire(),"actual_loader_anchor_publication_ref",loaderAnchorPublication.wire(),"actual_wait4_status",Integer.toUnsignedString(exit.status()),"actual_wait4_user_ns",Long.toString(exit.userNs()),"actual_wait4_system_ns",Long.toString(exit.systemNs()),"physical_root_reaped",true,"actual_direct_child_count",Integer.toString(childStops.size()),"actual_child_stop_refs",childStops,"actual_direct_children_quiescent",true,"actual_selected_shared_backing_readbacks",retained,"actual_selected_backing_bytes",Long.toString(captured),"actual_service_terminal_backing_count",retained.stream().filter(row->Json.text(Json.object(row).get("role")).equals("SERVICE_TERMINAL_DIRECTORY_AND_TABLES")||Json.text(Json.object(row).get("role")).startsWith("NATIVE_SERVICE_")).count(),"actual_terminal_receipts_verified",false,"actual_managed_settlement_verified",false));
                terminalBoundary=authority.darwinTerminalBoundary(session.spec.operationId(),proof().root(),terminalBackingCapture);
                requireTerminal(liveOutcomeDrain!=null&&terminalHeap!=null,"Actual Darwin terminal outcome consumer was not installed before payload release");
                LiveReader terminalReader=terminalReader(permit,terminalBoundary,supervisor,check);
                liveOutcomeDrain.drain(terminalReader,true);
                terminalOutcomeEvidence=liveOutcomeDrain.terminalEvidence();supervisor.verifyControllerNativeProof(terminalOutcomeEvidence);
                supervisor.retainMetadata("darwin-native-terminal-outcome-consumer",Json.obj("kind","ACTUAL_DARWIN_NATIVE_TERMINAL_OUTCOME_CONSUMER","identity",lease.plan.identity(),"lease_id",lease.id,"actual_wait4_backing_capture_ref",terminalBackingCapture.wire(),"actual_terminal_boundary_ref",terminalBoundary.wire(),"actual_outcome_terminal_ref",terminalOutcomeEvidence.wire(),"actual_complete_prefix",true,"actual_terminal_step_gate_reconciled",true));
                requireTerminal(livePrivateDrain!=null,"Actual Darwin private receipt consumer was not installed before payload release");
                Ref retentionClosure=livePrivateDrain.finishAtTerminal(terminalReader,terminalBoundary,terminalBackingCapture,check);
                terminalReceiptEvidence=authority.reconcileDarwinPrivateReceipts(session.spec.operationId(),proof().root(),terminalBoundary,retentionClosure);
                supervisor.verifyControllerNativeProof(terminalReceiptEvidence);
                if(serviceEffects!=null){Ref serviceRetirement=serviceEffects.retireAfterKnownQuiescence(terminalBoundary);supervisor.retainMetadata("darwin-native-service-custody-terminal-retirement",Json.obj("kind","ACTUAL_DARWIN_NATIVE_SERVICE_CUSTODY_TERMINAL_RETIREMENT","identity",lease.plan.identity(),"lease_id",lease.id,"actual_terminal_boundary_ref",terminalBoundary.wire(),"actual_service_backend_retirement_ref",serviceRetirement.wire(),"actual_native_service_outcome_ref",terminalOutcomeEvidence.wire(),"actual_private_receipt_evidence_ref",terminalReceiptEvidence.wire(),"actual_terminal_quiescence_proved",true));}
                return terminalBackingCapture;
            }catch(IOException|RuntimeException|GuardFailure failure){try{supervisor.retainMetadata("darwin-native-terminal-backing-capture-unresolved",Json.obj("kind","ACTUAL_DARWIN_NATIVE_TERMINAL_BACKING_CAPTURE_UNKNOWN","identity",lease.plan.identity(),"lease_id",lease.id,"actual_root_gate_ref",proof().evidence().wire(),"actual_wait4_status",Integer.toUnsignedString(exit.status()),"actual_retained_readbacks",retained,"actual_terminal_receipts_verified",false));}catch(RuntimeException retain){failure.addSuppressed(retain);}var error=new GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin terminal protected backing capture incomplete",true);error.addSuppressed(failure);throw error;}
        }
        private static void requireTerminal(boolean valid,String reason)throws GuardFailure{if(!valid)throw new GuardFailure("E_ENFORCEMENT_UNAVAILABLE",reason,true);}
        record LoaderIds(long publication,long resolver,long slot){LoaderIds{if(publication<=0||resolver<=0||slot<=0||publication==resolver||publication==slot||resolver==slot)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin loader observation IDs not independently reserved");}}
        /** Complete actual primary-worker TLV acquisition and publish the exact
         * common runtime directory consumed by the linked native TLVP route. */
        Ref publishWorkerAnchors(R8ActorLedger.ActorRecord actor,R8ProtectedNativeManagedPlan.Binding binding,R8ProtectedNativeManagedPlan.LeaseIdentity lease,
                                 R8MacRuntimeBackings backings,R8NativeStartupSources.Retained sources,R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,
                                 R8NativeLedgerBootstrap.Region scratch,long stackGrant,long stackObservation,Ref inputMapping,Map<String,LoaderIds> ids,R8SymbolJson.Checkpoint check)throws GuardFailure{
            synchronized(session){boolean attempted=false;
                try{
                    verifyGate(actor);require(loaderStop!=null&&loaderAnchorPublication==null&&debugger!=null&&breakpoints!=null&&Set.of(R8Product.Target.T_MX,R8Product.Target.T_MA).contains(binding.grant().target())&&stackGrant>0&&stackObservation>0,"Actual Darwin controlled primary TLV publication unavailable");
                    var supervisor=(R8GuardSupervisor)session.spec.control().get("actualGuardSupervisor");var effectLease=(R8EffectBroker.Lease)session.spec.control().get("actualNativeEffectLease");
                    require(binding.plan().identity().equals(effectLease.plan.identity())&&binding.grant()==session.spec.control().get("grant")&&lease.leaseId().equals(effectLease.id)&&actor.equals(proof().root()),"Actual Darwin loader runtime lease or actor differs");
                    supervisor.verifyControllerNativeProof(runtime.publication().observed());supervisor.verifyControllerNativeProof(memory.publication().observed());
                    require(runtime.admission().activeWorkers().size()==1&&runtime.publication().roots().size()==1,"Actual Darwin primary loader worker population differs");
                    var seed=runtime.admission().activeWorkers().get(0);var worker=runtime.publication().roots().get(seed.worker());
                    require(worker!=null&&seed.physicalProcess().equals(actor)&&seed.nativeThreadIdentity()==threadId,"Actual Darwin loader worker identity differs");
                    supervisor.verifyControllerNativeProof(seed.nativeThreadObservation());supervisor.verifyControllerNativeProof(worker.actualObservation());
                    var sdk=session.config.nativeSdk();var selected=startupAnchors.resolvable(task,sdk,binding.grant(),threadId,stoppedEntry,loaderAdvance,check);
                    Set<String> expected=new HashSet<>();for(var anchor:sources.loaderAnchors())require(expected.add(anchor.key()),"Actual Darwin retained loader anchor repeated");
                    require(expected.equals(ids.keySet())&&expected.equals(selected.stream().map(R8MacStartupAnchors.ResolvableAnchor::key).collect(java.util.stream.Collectors.toSet())),"Actual Darwin loader anchor identity population differs");
                    Set<Long> observationIds=new HashSet<>();for(var value:ids.values())require(observationIds.add(value.publication())&&observationIds.add(value.resolver())&&observationIds.add(value.slot()),"Actual Darwin loader observation identity repeated");
                    Ref scratchProof=backings.loaderScratch(scratch,this,actor,check);long scratchBase=scratch.address().longValueExact();int scratchBytes=Math.toIntExact(scratch.bytes());
                    var initial=task.primaryThreadState(sdk,binding.grant().target());var stack=task.nextRegion(initial.sp(),sdk);
                    require(stack!=null&&stack.includes(initial.sp(),8)&&(stack.protection()&7)==3&&stack.bytes()<=binding.grant().profile().cap("native_memory")&&!stack.includes(scratchBase,1),"Actual Darwin primary worker stack mapping availability differs");
                    int argc=session.spec.argv().size();require(argc>0,"Actual Darwin startup argv empty");
                    List<Map<String,Object>> published=new ArrayList<>();Map<String,Long> slots=new LinkedHashMap<>();
                    for(var anchor:selected){
                        check.check();verifyGate(actor);require(Arrays.equals(new byte[scratchBytes],task.remoteBytes(scratchBase,scratchBytes)),"Actual Darwin resolver scratch changed before invocation");
                        attempted=true;task.clearExecuteBreakpointStatus(debugger,breakpoints,stoppedEntry);
                        var call=task.enterTlvResolver(sdk,threadId,stoppedEntry,anchor.thunk(),anchor.descriptor(),scratchBase,scratchBytes);
                        check.check();R8MacNative.continueDebugger(session.child.pid(),debugger);var stop=awaitDebuggerStop(check);
                        require(stop.stopSignal()==debugger.layout().get("sigtrap"),"Actual Darwin TLV resolver return did not hit a debugger trap");verifyGate(actor);
                        var actual=task.primaryThreadState(sdk,binding.grant().target());require(actual.pc()==stoppedEntry&&actual.id()==threadId,"Actual Darwin TLV resolver reached a different generated barrier");
                        var hit=task.observeExecuteBreakpoint(debugger,breakpoints,actual.pc());long slot=task.restoreTlvResolver(sdk,call);
                        require(task.primaryThreadState(sdk,binding.grant().target()).equals(initial),"Actual Darwin resolver affected held primary startup register state");
                        var slotRegion=task.nextRegion(slot,sdk);require(slotRegion!=null&&slotRegion.includes(slot,8)&&(slotRegion.protection()&7)==3&&!stack.includes(slot,1)&&Arrays.equals(new byte[8],task.remoteBytes(slot,8))&&backings.regions().stream().noneMatch(r->slot>=r.address().longValueExact()&&slot-r.address().longValueExact()<r.bytes()),"Actual Darwin loader TLS slot is not the virgin private worker storage");
                        require(!slots.containsValue(slot),"Actual distinct Darwin TLV templates yielded the same slot");slots.put(anchor.key(),slot);
                        task.writeRemote(scratchBase,new byte[scratchBytes]);verifyGate(actor);
                        var observedId=ids.get(anchor.key());Ref observed=supervisor.retainMetadata("darwin-native-loader-worker",Json.obj("kind","ACTUAL_DARWIN_LOADER_WORKER_ADMISSION","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_root_gate_ref",proof().evidence().wire(),"actual_loader_stop_ref",loaderStop.wire(),"actual_runtime_root_ref",worker.actualObservation().wire(),"actual_native_thread_ref",seed.nativeThreadObservation().wire(),"worker",Long.toString(worker.worker().id()),"worker_generation",Long.toString(worker.worker().generation()),"native_identity",Long.toUnsignedString(threadId),"actual_tlv_binding",anchor.actualBinding(),"actual_resolver_scratch_ref",scratchProof.wire(),"actual_resolver_return_wait_status",Integer.toUnsignedString(stop.status()),"actual_resolver_breakpoint_sha256",Archive.sha256(hit.raw()),"actual_saved_thread_sha256",call.saved().rawSha256(),"actual_saved_extended_state_sha256",call.extended().digest(),"actual_registers_restored",true,"actual_scratch_restored_sha256",Archive.sha256(new byte[scratchBytes]),"actual_slot_before_sha256",Archive.sha256(new byte[8]),"resolver_observation",Long.toString(observedId.resolver()),"slot_observation",Long.toString(observedId.slot()),"tls_slot",Long.toString(slot),"tls_slot_lower",Long.toString(slot),"tls_slot_extent","8","stack_grant",Long.toString(stackGrant),"stack_observation",Long.toString(stackObservation),"stack_lower",Long.toString(stack.address()),"stack_extent",Long.toString(stack.bytes()),"startup_argc",Integer.toString(argc),"startup_input_mapping_ref",inputMapping==null?null:inputMapping.wire()));
                        byte[] directory=R8NativeLoaderRoot.darwinDirectory(anchor.source(),binding,lease,supervisor,proof().evidence(),memory,runtime,observedId.publication(),observed);
                        Map<String,Object> row=new LinkedHashMap<>(startupAnchors.publish(task,sdk,anchor,directory,check));row.put("actual_worker_observation_ref",observed.wire());row.put("publication_observation_id",Long.toString(observedId.publication()));published.add(row);
                    }
                    verifyGate(actor);check.check();require(published.size()==expected.size(),"Actual Darwin published loader anchor population incomplete");
                    loaderAnchorPublication=supervisor.retainMetadata("darwin-native-loader-anchor-publication",Json.obj("kind","ACTUAL_DARWIN_NATIVE_LOADER_ANCHOR_PUBLICATION","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_root_gate_ref",proof().evidence().wire(),"actual_loader_stop_ref",loaderStop.wire(),"actual_runtime_publication_ref",runtime.publication().observed().wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),"runtime_loader_admissions",published,"actual_complete_target_byte_readback",true,"actual_primary_entry_still_held",true));return loaderAnchorPublication;
                }catch(Exception|LinkageError failure){if(failure instanceof GuardFailure guarded&&!attempted)throw guarded;var error=new GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin TLV slot or loader admission publication unresolved",attempted);error.addSuppressed(failure);throw error;}
            }
        }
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
                    require(debugger.equals(session.config.nativeDebugger()),"Actual Darwin debugger SDK selection changed after precreation admission");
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
            verifyGate(proof().root());require(loaderStop!=null&&loaderAnchorPublication!=null&&debugger!=null&&breakpoints!=null&&liveOutcomeDrain!=null&&liveOutcomeAdmission!=null&&livePrivateDrain!=null&&livePrivateEndpoint!=null&&startupCallProof!=null,"Actual Darwin post-loader hardware gate, runtime publication or live receipt source unavailable");
            var physical=task.primaryThreadState(session.config.nativeSdk(),((R8Policy.Grant)session.spec.control().get("grant")).target());
            require(physical.pc()==stoppedEntry&&physical.id()==threadId,"Actual Darwin release no longer owns the generated entry stop");
            R8SymbolJson.Checkpoint startupCallDeadline=anchorDeadline();
            task.observeExecuteBreakpoint(debugger,breakpoints,physical.pc());
            task.restoreExecuteBreakpoints(debugger,breakpoints);breakpoints=null;
            session.compilerActor.beginNativeRelease();releaseInvoked=true;session.admitted=true;
            startupCallReturnObservation=observeStartupCallReturn(startupCallDeadline);
            if(!serviceCallbacks.isEmpty()){
                require(serviceTarget!=null&&serviceCallbacks.size()<=4&&serviceBreakpoints==null,"Actual Darwin selected callbacks lack loader-gated service ownership");
                serviceBreakpoints=task.armExecuteBreakpoints(debugger,threadId,List.copyOf(serviceCallbacks.keySet()));serviceDispatchActive=true;
                R8MacNative.continueDebugger(session.child.pid(),debugger);
            }else{R8MacNative.detachDebugger(session.child.pid(),debugger);session.run.retireDebugger(session.actorIdentity);debuggerRetired=true;}
            authority.observeDarwinNativeResume(session.spec.operationId(),proof,session.child.pid());
        }
        private record StartupCallStop(R8MacNative.Exit exit,R8MacNative.TargetTask.ThreadState thread,R8MacNative.TargetTask.DebugState debug){}
        private void verifyReleasedStop()throws Exception{
            require(releaseInvoked&&session.admitted&&!closed&&session.terminal==null&&!session.run.violation,"Actual Darwin released-root observation is no longer active");
            int pid=session.child.pid();var before=R8MacNative.processState(pid);var live=session.run.observe(session.actorIdentity);
            require(before.state()==4&&before.parent()==ProcessHandle.current().pid()&&before.generation()==session.generation&&live!=null&&live.threads()==1&&live.generation()==session.generation
                    &&Path.of(live.image()).toRealPath().equals(session.config.executable.toRealPath())&&session.spec.argv().equals(R8MacNative.arguments(pid)),"Actual stopped Darwin startup call actor identity differs");
            verify(session.config.executable,imageHash);require(fileIdentity.equals(R8FileIdentity.identity(session.config.executable))&&before.equals(R8MacNative.processState(pid)),"Actual stopped Darwin startup call image or generation changed");
            task.verify();require(task.primaryThreadId()==threadId,"Actual stopped Darwin startup call primary thread changed");
        }
        private StartupCallStop awaitStartupCallStop(long address,byte[] expected,String expectedSha,R8SymbolJson.Checkpoint check)throws Exception{
            var grant=(R8Policy.Grant)session.spec.control().get("grant");require(grant!=null&&startupCall!=null&&address>0,"Actual Darwin startup call observation source unavailable");
            require(expected!=null||expectedSha!=null,"Actual Darwin startup instruction identity unavailable");
            if(expected!=null)require(Arrays.equals(expected,task.remoteBytes(address,expected.length)),"Actual Darwin startup call instruction changed before observation");
            var armed=task.armExecuteBreakpoints(debugger,threadId,List.of(address));R8MacNative.Exit wait=null;boolean stopped=false;
            try{
                check.check();R8MacNative.continueDebugger(session.child.pid(),debugger);wait=awaitDebuggerStop(check);stopped=wait.stopped();
                require(stopped&&wait.stopSignal()==debugger.layout().get("sigtrap"),"Actual Darwin startup call did not reach the selected hardware breakpoint");
                var actual=task.primaryThreadState(session.config.nativeSdk(),grant.target());require(actual.id()==threadId&&actual.pc()==address,"Actual Darwin startup call stopped on a different thread or address");
                var hit=task.observeExecuteBreakpoint(debugger,armed,actual.pc());byte[] instruction=task.remoteBytes(address,expected!=null?expected.length:grant.target()==R8Product.Target.T_MA?4:1);
                require(expected==null||Arrays.equals(instruction,expected),"Actual Darwin startup instruction bytes differ at the held stop");
                require(expectedSha==null||Archive.sha256(instruction).equals(expectedSha),"Actual Darwin startup instruction hash differs at the held stop");
                check.check();verifyReleasedStop();return new StartupCallStop(wait,actual,hit);
            }finally{if(stopped)task.restoreExecuteBreakpoints(debugger,armed);}
        }
        private Ref observeStartupCallReturn(R8SymbolJson.Checkpoint check)throws Exception{
            require(startupCallReturnObservation==null&&startupCall!=null&&startupCallProof!=null&&releaseInvoked&&session.admitted,"Actual Darwin startup call observation entered outside the admitted root");
            var grant=(R8Policy.Grant)session.spec.control().get("grant");boolean arm=grant.target()==R8Product.Target.T_MA;
            require(arm||grant.target()==R8Product.Target.T_MX,"Actual Darwin startup call target is not native");
            String started=java.time.Instant.now().toString();long startedNs=R8MacNative.now(session.config.timebase);
            StartupCallStop call=awaitStartupCallStop(startupCall.callAddress(),startupCall.code(),null,check);
            StartupCallStop entry=awaitStartupCallStop(startupCall.callee(),null,Json.text(startupCall.observation().get("actual_callee_instruction_sha256")),check);
            StartupCallStop returned=awaitStartupCallStop(startupCall.continuation(),null,Json.text(startupCall.observation().get("actual_continuation_instruction_sha256")),check);
            require(call.thread().pc()==startupCall.callAddress()&&entry.thread().pc()==startupCall.callee()&&returned.thread().pc()==startupCall.continuation(),"Actual Darwin startup call/entry/return PC sequence differs");
            byte[] callState=java.util.HexFormat.of().parseHex(call.thread().rawState()),entryState=java.util.HexFormat.of().parseHex(entry.thread().rawState()),returnState=java.util.HexFormat.of().parseHex(returned.thread().rawState());
            java.nio.ByteBuffer before=java.nio.ByteBuffer.wrap(callState).order(java.nio.ByteOrder.LITTLE_ENDIAN),callee=java.nio.ByteBuffer.wrap(entryState).order(java.nio.ByteOrder.LITTLE_ENDIAN),after=java.nio.ByteBuffer.wrap(returnState).order(java.nio.ByteOrder.LITTLE_ENDIAN);
            long callSp=call.thread().sp(),entrySp=entry.thread().sp(),returnSp=returned.thread().sp(),continuation=startupCall.continuation();byte[] returnWord;
            if(arm){
                require((callSp&15)==0&&entrySp==callSp&&returnSp==callSp&&callee.getLong(240)==continuation,"Actual Darwin ARM64 startup call stack or link-register return differs");
                returnWord=java.nio.ByteBuffer.allocate(Long.BYTES).order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(callee.getLong(240)).array();
            }else{
                require((callSp&15)==0&&entrySp==callSp-Long.BYTES&&returnSp==callSp,"Actual Darwin x86-64 startup call stack alignment or restoration differs");
                returnWord=task.remoteBytes(entrySp,Long.BYTES);require(java.nio.ByteBuffer.wrap(returnWord).order(java.nio.ByteOrder.LITTLE_ENDIAN).getLong()==continuation,"Actual Darwin x86-64 startup return address differs");
            }
            R8GuardSupervisor supervisor=(R8GuardSupervisor)session.spec.control().get("actualGuardSupervisor");
            R8GuardChannel.Ref callBytes=supervisor.retainNativeWitnessBytes("darwin-startup-call-state","application/octet-stream",callState);
            R8GuardChannel.Ref entryBytes=supervisor.retainNativeWitnessBytes("darwin-startup-entry-state","application/octet-stream",entryState);
            R8GuardChannel.Ref returnBytes=supervisor.retainNativeWitnessBytes("darwin-startup-return-state","application/octet-stream",returnState);
            R8GuardChannel.Ref returnAddressBytes=supervisor.retainNativeWitnessBytes("darwin-startup-return-address","application/octet-stream",returnWord);
            long endedNs=R8MacNative.now(session.config.timebase);String ended=java.time.Instant.now().toString();require(endedNs>=startedNs,"Actual Darwin startup call observation clock regressed");
            R8EvidenceStore.ContentRef abi=startupCall.abi();R8GuardChannel.Ref abiRef=new R8GuardChannel.Ref(abi.artifactId(),abi.sha256(),abi.sizeBytes(),abi.mediaType(),abi.location());
            List<String> required=Json.array(supervisor.readNativeAdmissionContent(abiRef).get("required_checks")).stream().map(Json::text).toList();
            Map<String,Object> abiChecks=verifyStartupCallAbi(supervisor,abiRef,grant.target(),before,callee,after,callSp,entrySp,returnSp);
            List<String> observed=abiChecks.keySet().stream().filter(required::contains).sorted().toList();List<String> unobserved=required.stream().filter(item->!observed.contains(item)).toList();
            return supervisor.retainMetadata("darwin-native-startup-call-return-control-observation",Json.obj("kind","ACTUAL_DARWIN_NATIVE_STARTUP_CALL_RETURN_CONTROL_OBSERVATION","state","OBSERVED_CONTROL_FLOW","identity",((R8EffectBroker.Lease)session.spec.control().get("actualNativeEffectLease")).plan.identity(),"lease_id",((R8EffectBroker.Lease)session.spec.control().get("actualNativeEffectLease")).id,"actual_root_gate_ref",proof().evidence().wire(),"actual_root_birth_ref",proof().root().birth().observation().wire(),"actual_startup_call_source_ref",startupCallProof.wire(),"actual_abi_witness_plan_ref",startupCall.abi().wire(),"actual_private_call_plan_ref",startupCall.plan().wire(),"actual_target_id",grant.target().id,"actual_thread_id",Long.toUnsignedString(threadId),"actual_call_address",Long.toString(startupCall.callAddress()),"actual_callee_address",Long.toString(startupCall.callee()),"actual_continuation_address",Long.toString(continuation),"actual_call_wait_status",Integer.toUnsignedString(call.exit().status()),"actual_entry_wait_status",Integer.toUnsignedString(entry.exit().status()),"actual_return_wait_status",Integer.toUnsignedString(returned.exit().status()),"actual_call_state_ref",callBytes.wire(),"actual_entry_state_ref",entryBytes.wire(),"actual_return_state_ref",returnBytes.wire(),"actual_return_address_bytes_ref",returnAddressBytes.wire(),"actual_return_stack_pointer_before",Long.toString(callSp),"actual_return_stack_pointer_at_entry",Long.toString(entrySp),"actual_return_stack_pointer_after",Long.toString(returnSp),"actual_call_breakpoint_state_sha256",Archive.sha256(call.debug().raw()),"actual_entry_breakpoint_state_sha256",Archive.sha256(entry.debug().raw()),"actual_return_breakpoint_state_sha256",Archive.sha256(returned.debug().raw()),"actual_call_started_at",started,"actual_return_observed_at",ended,"actual_call_elapsed_ns",Long.toString(endedNs-startedNs),"actual_call_return_observed",true,"actual_abi_witness_complete",unobserved.isEmpty(),"actual_abi_checks",abiChecks,"actual_observed_abi_checks",observed,"unobserved_abi_checks",unobserved,"actual_native_process_still_stopped_at_continuation",true));
        }
        private Map<String,Object> verifyStartupCallAbi(R8GuardSupervisor supervisor,R8GuardChannel.Ref abiRef,R8Product.Target target,
                java.nio.ByteBuffer before,java.nio.ByteBuffer callee,java.nio.ByteBuffer after,long callSp,long entrySp,long returnSp)throws Exception{
            Map<String,Object> abi=supervisor.readNativeAdmissionContent(abiRef);R8EvidenceStore.ContentRef physicalRef=R8EvidenceStore.ContentRef.read(abi.get("physical_signature_ref"));
            R8GuardChannel.Ref physicalGuardRef=new R8GuardChannel.Ref(physicalRef.artifactId(),physicalRef.sha256(),physicalRef.sizeBytes(),physicalRef.mediaType(),physicalRef.location());supervisor.verifyNativeAdmissionReference(physicalGuardRef);Map<String,Object> physical=supervisor.readNativeAdmissionContent(physicalGuardRef);
            require("NATIVE_EXECUTABLE_STARTUP_SIGNATURE".equals(physical.get("kind"))&&target.id.equals(physical.get("target"))&&startupCall.entry().wire().equals(physical.get("actual_entry_ref")),"Actual Darwin startup physical signature differs from the linked entry");
            List<String> arguments=Json.array(physical.get("arguments")).stream().map(Json::text).toList();require(arguments.equals(List.of("I32","NATIVE_POINTER64"))||arguments.equals(List.of("I32","NATIVE_POINTER64","NATIVE_POINTER64")),"Actual Darwin startup argument class population is unsupported");
            require("I32".equals(physical.get("result")),"Actual Darwin startup return class is not the adopted I32 carrier");
            boolean arm=target==R8Product.Target.T_MA;int[] offsets=arm?new int[]{0,8,16}:new int[]{32,40,24};List<Object> carriers=new ArrayList<>();
            for(int i=0;i<arguments.size();i++){
                String kind=arguments.get(i);long first=kind.equals("I32")?Integer.toUnsignedLong(before.getInt(offsets[i])):before.getLong(offsets[i]);
                long atEntry=kind.equals("I32")?Integer.toUnsignedLong(callee.getInt(offsets[i])):callee.getLong(offsets[i]);
                require(first==atEntry,"Actual Darwin startup argument carrier changed before callee entry");
                if(kind.equals("NATIVE_POINTER64"))require(first!=0&&(first&7)==0,"Actual Darwin startup pointer argument is null or unaligned");
                carriers.add(Json.obj("index",Integer.toString(i),"class",kind,"caller_bits_hex",Long.toUnsignedString(first,16),"callee_bits_hex",Long.toUnsignedString(atEntry,16),"register",arm?"x"+i:List.of("rdi","rsi","rdx").get(i)));
            }
            long result=arm?Integer.toUnsignedLong(after.getInt(0)):Integer.toUnsignedLong(after.getInt(0));
            List<Map<String,Object>> preserved=new ArrayList<>();int[] nonvolatile=arm?java.util.stream.IntStream.rangeClosed(19,29).map(i->i*8).toArray():new int[]{8,48,96,104,112,120};
            List<String> names=arm?java.util.stream.IntStream.rangeClosed(19,28).mapToObj(i->"x"+i).collect(java.util.stream.Collectors.toCollection(ArrayList::new)):new ArrayList<>(List.of("rbx","rbp","r12","r13","r14","r15"));
            if(arm)names.add("x29");
            for(int i=0;i<nonvolatile.length;i++){
                long initial=before.getLong(nonvolatile[i]),returned=after.getLong(nonvolatile[i]);require(initial==returned,"Actual Darwin startup call changed an ABI nonvolatile general register: "+names.get(i));
                preserved.add(Json.obj("register",names.get(i),"before_bits_hex",Long.toUnsignedString(initial,16),"after_bits_hex",Long.toUnsignedString(returned,16)));
            }
            return Json.obj("ARGUMENT_CLASS",Json.obj("actual_physical_signature_ref",physicalRef.wire(),"actual_argument_carriers",carriers),
                    "RETURN_CLASS",Json.obj("class","I32","carrier",arm?"w0":"eax","actual_return_bits_hex",Long.toUnsignedString(result,16)),
                    "LAYOUT",Json.obj("actual_argument_count",Integer.toString(arguments.size()),"actual_stack_argument_count","0","actual_pointer_carriers_aligned",true),
                    "CALL_CONVENTION",Json.obj("actual_target_abi",R8Product.current().target(target).abi(),"actual_call_address",Long.toString(startupCall.callAddress()),"actual_callee_address",Long.toString(startupCall.callee()),"actual_return_continuation",Long.toString(startupCall.continuation())),
                    "STACK_ALIGNMENT",Json.obj("actual_caller_sp",Long.toString(callSp),"actual_entry_sp",Long.toString(entrySp),"actual_return_sp",Long.toString(returnSp)),
                    "FRAME",Json.obj("actual_return_address",Long.toString(startupCall.continuation()),"actual_return_address_observed",true,"actual_stack_pointer_restored",callSp==returnSp),
                    "NONVOLATILE_GP",Json.obj("actual_preserved_registers",preserved));
        }
        R8GuardChannel.Ref startupCallReturnObservation(){return startupCallReturnObservation;}
        Map<String,Object> startupCallReturnEvidence(){
            return startupCallReturnObservation==null
                    ?Json.obj("state",releaseInvoked?"UNKNOWN":"NOT_RUN","abi_witness_complete",false)
                    :Json.obj("state","OBSERVED_CONTROL_FLOW","observation_ref",startupCallReturnObservation.wire(),"abi_witness_complete",false);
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
            child.closeStandardDescriptors();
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
                if(admitted&&rootGate!=null)rootGate.captureLiveOutcomes();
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
            // XNU __DARWIN_NSIG is 32 including signal zero. 0x7f is a stopped status.
            if(signal>0&&signal<32)return Map.of("kind","SIGNAL","source","wait4","wait_status",Integer.toUnsignedString(status),"native_status",Integer.toString(signal));
            return Map.of("kind","UNKNOWN","source","wait4","wait_status",Integer.toUnsignedString(status),"native_status",Integer.toString(signal),
                    "reason",signal==0x7f?"Nonterminal wait status":"Signal value outside the adopted Darwin signal set");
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
                if(rootGate!=null){evidence.put("startupCallReturnObservation",rootGate.startupCallReturnEvidence());try{rootGate.close();evidence.put("actualMachTaskRightReleased",true);}catch(Exception failure){known=false;evidence.put("actualMachTaskRightReleased",false);}}
                resourceViolation|=output>spec.outputLimit()||peakRss>spec.rssBytes()
                        ||finalCpu>Math.multiplyExact(spec.cpuMs(),1_000_000L)
                        ||R8MacNative.now(config.timebase)-startedAt>Math.multiplyExact(spec.wallMs(),1_000_000L)
                        ||(exit.status()&0x7f)==24||(exit.status()&0x7f)==25||run.violation;
                evidence.put("resource_violation",resourceViolation);
                if(compilerActor!=null&&compilerActor.isNativeRoot()){
                    if(!compilerActor.terminate(exit!=null,true,evidence)){known=false;evidence.put("actor_retirement","UNKNOWN");}
                    else if(admitted&&rootGate!=null){try{Ref captured=rootGate.captureTerminalBackings(exit,5_000_000_000L-(R8MacNative.now(config.timebase)-request));evidence.put("actual_native_backing_terminal_capture_ref",captured.wire());evidence.put("actual_native_terminal_boundary_ref",rootGate.terminalBoundary().wire());evidence.put("actual_native_outcome_terminal_ref",rootGate.terminalOutcomeEvidence().wire());evidence.put("actual_native_receipt_terminal_ref",rootGate.terminalReceiptEvidence().wire());evidence.put("actual_native_backing_terminal_capture_state","OBSERVED");}
                        catch(GuardFailure incomplete){known=false;evidence.put("actual_native_backing_terminal_capture_state","UNKNOWN");evidence.put("actual_native_backing_terminal_capture_error",incomplete.getMessage());}}
                }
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
            R8MacNative.redirectAndExec(Json.text(plan.get("directory")),argv,environment(env),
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
