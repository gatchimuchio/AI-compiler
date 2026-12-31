package aic;

import aic.R8GuardChannel.Ref;
import java.io.IOException;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;

/** Independently observed Linux control-plane domain supplied by the approved deployment. */
final class R8LinuxControlPlane implements R8GuardLauncher.ControlPlane {
    private static final Path CGROUP=Path.of("/sys/fs/cgroup");
    private static final long PERIOD=100,MAX_GAP=500_000_000L,MAX_SWEEP=200_000_000L;
    private final R8LocalApprovalLedger ledger;
    private Path group;private String groupIdentity;
    private Path workload;private String workloadIdentity;
    private R8GuardLauncher.ControlReservation reservation;
    private R8GuardLauncher.RunRequest request;
    private Process actual;
    private long start,last,peak,cpu;
    private boolean entered,complete=true,exceeded,terminated;
    private Ref stopReceipt;
    private ScheduledExecutorService monitor;
    R8LinuxControlPlane(R8LocalApprovalLedger ledger){this.ledger=Objects.requireNonNull(ledger);}
    private static AicException blocked(String text){return new AicException("E_ENFORCEMENT_UNAVAILABLE",text);}
    private static void require(boolean b,String text){if(!b)throw blocked(text);}
    private static String read(Path path)throws IOException{try(var in=Files.newInputStream(path)){byte[] data=in.readNBytes(65537);require(data.length<=65536,"Actual Linux control readback extent");return new String(data,java.nio.charset.StandardCharsets.UTF_8).strip();}}
    private static long metric(String data,String prefix,String suffix){String row=data.lines().filter(x->x.startsWith(prefix)).findFirst().orElseThrow(()->blocked("Actual Linux control metric unavailable")).substring(prefix.length()).strip();if(!suffix.isEmpty()){require(row.endsWith(suffix),"Actual Linux metric unit differs");row=row.substring(0,row.length()-suffix.length()).strip();}return Long.parseLong(row);}
    private static Path groupOf(long pid)throws IOException{String line=read(Path.of("/proc",Long.toString(pid),"cgroup")).lines().filter(x->x.startsWith("0::/")).findFirst().orElseThrow(()->blocked("Actual process cgroup unavailable"));return CGROUP.resolve(line.substring(4)).normalize();}
    private static Set<Long> members(Path root,String identity)throws IOException{require(identity.equals(R8FileIdentity.identity(root)),"Actual cgroup identity changed");Set<Long> ids=new HashSet<>();try(var walk=Files.walk(root)){var it=walk.iterator();int count=0;while(it.hasNext()){Path p=it.next();if(!Files.isDirectory(p,LinkOption.NOFOLLOW_LINKS))continue;require(++count<=1024,"Actual cgroup census too large");for(String line:read(p.resolve("cgroup.procs")).lines().toList())if(!line.isBlank())ids.add(Long.parseLong(line));}}return Set.copyOf(ids);}
    private Set<Long> members()throws IOException{return members(group,groupIdentity);}
    private boolean workloadQuiescent()throws IOException{return workloadIdentity.equals(R8FileIdentity.identity(workload))&&metric(read(workload.resolve("cgroup.events")),"populated ","")==0&&members(workload,workloadIdentity).isEmpty();}
    private void verify(R8GuardLauncher.ControlReservation r){require(r==reservation,"Actual Linux control reservation differs");}
    private static long number(Map<String,Object> m,String key){return R8Budget.unsigned(m.get(key));}
    private static String text(Map<String,Object> m,String key){return Json.text(m.get(key));}
    @Override public synchronized R8GuardLauncher.ControlReservation reserve(R8HostProviders.Selection selection,R8HostProviders.Installation installation,R8GuardLauncher.RunRequest run,R8GuardLauncher.Bounds bounds,long deadline){
        require(reservation==null&&selection.host()==R8Product.Host.LINUX&&Runtime.version().feature()==17&&System.nanoTime()<deadline,"Actual Linux control reservation unavailable");
        require(installation.facilities() instanceof R8HostProviders.LinuxFacilities,"Actual Linux facility unavailable");
        if(installation.facts().controlArchitecture()==R8HostProviders.Architecture.RISCV64){require(R8HostProviders.rv64FfiSource(installation)!=null,"Actual standard RV64 NIO/systemd pre-exec custody mechanism unavailable");R8LinuxClock.requireRv64Binding();}
        R8HostProviders.LinuxFacilities l=(R8HostProviders.LinuxFacilities)installation.facilities();
        // Existing owner-pinned privilege scope must provide the independently preconfigured control cgroup and bounds.
        R8HostProviders.prepare(selection,installation,ledger);
        byte[] resource=R8GuardLauncher.readPinnedMetadata(run.resources());
        R8Policy.Grant g=R8Policy.authorize(selection.authorizationBytes(),resource,run.taskId(),run.revision(),run.subject(),run.purpose(),selection.operation(),selection.host(),selection.target(),run.actions(),ledger);
        Map<String,Object> p=Json.object(Json.object(Json.parse(R8GuardLauncher.readPinnedMetadata(installation.proofFiles().get(R8HostProviders.ProofRole.PRIVILEGE_SCOPE)))).get("control_plane"));
        require(p.keySet().equals(Set.of("domain_path","cpu_ms","rss_bytes","wall_ms","task_limit")),"Actual independently approved Linux control-plane scope absent");
        long cpuMax=number(p,"cpu_ms"),rss=number(p,"rss_bytes"),wall=number(p,"wall_ms"),tasks=number(p,"task_limit");
        require(cpuMax>0&&rss>0&&wall>0&&tasks>0&&wall<=Math.min(g.profile().aggregate("wall_ms"),600_000L)
                &&g.profile().cap("process_tree_limit")>=1&&g.profile().cap("child_count")>=1,"Actual control-plane limits unavailable");
        try{
            group=Path.of(text(p,"domain_path"));require(group.isAbsolute()&&group.equals(group.toRealPath())&&group.startsWith(CGROUP)&&!group.equals(CGROUP)&&Files.getFileStore(group).type().equals("cgroup2"),"Actual preconfigured control cgroup absent");
            require(!group.startsWith(l.cgroupParent())&&!l.cgroupParent().startsWith(group)&&!groupOf(ProcessHandle.current().pid()).startsWith(group),"Independent controller/workload domains overlap");
            workload=l.cgroupParent();require(workload.equals(workload.toRealPath())&&workload.startsWith(CGROUP)&&!workload.equals(CGROUP)&&Files.getFileStore(workload).type().equals("cgroup2")&&!groupOf(ProcessHandle.current().pid()).startsWith(workload)&&Files.isWritable(workload.resolve("cgroup.kill")),"Actual independently stoppable workload cgroup unavailable");
            workloadIdentity=R8FileIdentity.identity(workload);require(workloadQuiescent(),"Actual dedicated workload scope already occupied");
            groupIdentity=R8FileIdentity.identity(group);require(members().isEmpty()&&metric(read(group.resolve("cgroup.events")),"populated ","")==0,"Actual control cgroup already occupied");
            require(metric(read(group.resolve("cpu.stat")),"usage_usec ","")==0,"Fresh per-run control cgroup required");
            require(Long.parseLong(read(group.resolve("memory.max")))<=rss&&Long.parseLong(read(group.resolve("pids.max")))==tasks
                    &&"0".equals(read(group.resolve("memory.swap.max")))&&Files.isWritable(group.resolve("cgroup.kill")),"Actual independent control hard bounds/stop unavailable");
            String cpuRate=read(group.resolve("cpu.max"));require(cpuRate.matches("[1-9][0-9]* [1-9][0-9]*"),"Actual finite control CPU rate unavailable");
            R8LinuxSpawnIntoCgroup.available();
            var observer=ProcessHandle.current();String gen=observer.info().startInstant().orElseThrow(()->blocked("Actual observer identity unavailable")).toString();
            Ref r=ledger.retainLinuxControlReceipt("reservation",Json.obj("schema","AIC.GuardControlPlaneReservation/1","run_id",run.runId(),"reserved_process_identities","1","reserved_child_starts","1"));
            Ref m=ledger.retainLinuxControlReceipt("measurement",Json.obj("schema","AIC.GuardControlPlaneMeasurement/1","run_id",run.runId(),"observer_pid",Long.toString(observer.pid()),"observer_generation",gen,"domain_path",group.toString(),"cpu_source",group.resolve("cpu.stat").toString(),"rss_source","/proc/<actual-pid>/smaps_rollup:Rss","sample_period_ms",Long.toString(PERIOD),"maximum_gap_ms","500"));
            Ref s=ledger.retainLinuxControlReceipt("independent-stop",Json.obj("schema","AIC.GuardControlPlaneStop/1","run_id",run.runId(),"observer_pid",Long.toString(observer.pid()),"observer_generation",gen,"domain_path",group.toString(),"stop_path",group.resolve("cgroup.kill").toString(),"workload_path",workload.toString(),"workload_identity",workloadIdentity,"workload_stop_path",workload.resolve("cgroup.kill").toString()));
            request=run;reservation=new R8GuardLauncher.ControlReservation(run.runId(),r,m,s,1,1,cpuMax,rss,wall);return reservation;
        }catch(IOException|NumberFormatException|LinkageError failure){throw blocked("Actual Linux control cgroup/CLONE_INTO_CGROUP unavailable");}
    }
    @Override public Process startAdmitted(R8GuardLauncher.ControlReservation r,ProcessBuilder exact,long deadline)throws IOException{
        synchronized(this){
            verify(r);require(!entered&&System.nanoTime()<deadline&&members().isEmpty(),"Actual control start reservation unavailable");entered=true;start=System.nanoTime();last=start;
            monitor=Executors.newSingleThreadScheduledExecutor(task->{Thread t=new Thread(task,"aic-linux-independent-control-monitor");t.setDaemon(true);return t;});
            monitor.scheduleAtFixedRate(this::poll,0,PERIOD,TimeUnit.MILLISECONDS);
        }
        // Actual creation into the cgroup, not a later cgroup.procs move. Independent monitor remains live during the native call.
        Process child=R8LinuxSpawnIntoCgroup.start(group,exact);
        synchronized(this){actual=child;if(stopReceipt!=null){forceKill();throw blocked("Independent control stopped during actual creation");}return actual;}
    }
    private synchronized void poll(){if(terminated)return;try{measure();if(!complete||exceeded)stopNow("Actual independent control monitor rejected scope");else if(actual!=null&&members().isEmpty()&&!workloadQuiescent())stopNow("Actual supervisor terminated before the dedicated workload became quiescent");}catch(RuntimeException|IOException failure){complete=false;try{stopNow("Actual control measurement incomplete");}catch(RuntimeException ignored){/* retained incomplete */}}}
    private Map<String,Object> measure()throws IOException{
        long began=System.nanoTime();if(last>0&&began-last>MAX_GAP)complete=false;last=began;
        Set<Long> before=members();long rss=0;List<Object> identities=new ArrayList<>();
        for(long pid:before){var h=ProcessHandle.of(pid).filter(ProcessHandle::isAlive).orElseThrow(()->blocked("Actual live control actor unavailable"));Instant gen=h.info().startInstant().orElseThrow(()->blocked("Actual control actor generation unavailable"));long bytes=Math.multiplyExact(metric(read(Path.of("/proc",Long.toString(pid),"smaps_rollup")),"Rss:","kB"),1024);require(gen.equals(h.info().startInstant().orElseThrow()),"Actual control actor incarnation changed");rss=Math.addExact(rss,bytes);identities.add(Json.obj("pid",Long.toString(pid),"generation",gen.toString(),"rss_bytes",Long.toString(bytes)));}
        long observedCpu=metric(read(group.resolve("cpu.stat")),"usage_usec ","");Set<Long> after=members();long end=System.nanoTime();
        if(!before.equals(after)||end-began>MAX_SWEEP||observedCpu<cpu)complete=false;
        if(actual!=null&&!before.isEmpty()&&!before.equals(Set.of(actual.pid())))complete=false;
        if(actual==null&&before.size()>1)complete=false;
        cpu=observedCpu;peak=Math.max(peak,rss);exceeded|=cpu>Math.multiplyExact(reservation.cpuMs(),1000)||rss>reservation.rssBytes()||end-start>Math.multiplyExact(reservation.wallMs(),1_000_000L)||before.size()>reservation.reservedProcessIdentities();
        boolean controlQuiet=before.isEmpty()&&after.isEmpty()&&metric(read(group.resolve("cgroup.events")),"populated ","")==0;
        boolean quiet=controlQuiet&&workloadQuiescent();
        return Json.obj("kind","ACTUAL_LINUX_CONTROL_OBSERVATION","run_id",request.runId(),"domain_path",group.toString(),"domain_identity",groupIdentity,"started_mono_ns",Long.toString(began),"completed_mono_ns",Long.toString(end),"cpu_usec",Long.toString(cpu),"resident_bytes",Long.toString(rss),"peak_resident_bytes",Long.toString(peak),"membership_before",before.stream().sorted().map(String::valueOf).toList(),"membership_after",after.stream().sorted().map(String::valueOf).toList(),"actor_samples",identities,"complete",complete,"quiescent",quiet,"exceeded",exceeded);
    }
    @Override public synchronized Ref bindObservedDomain(R8GuardLauncher.ControlReservation r,R8GuardLauncher.ChildPeer child,long deadline){
        verify(r);require(actual!=null&&actual.pid()==child.pid()&&System.nanoTime()<deadline,"Actual Linux child identity differs");
        try{require(groupOf(child.pid()).equals(group)&&members().equals(Set.of(child.pid())),"Actual child was not admitted in the exact preconfigured control cgroup");}
        catch(IOException failure){throw blocked("Actual child cgroup observation unavailable");}
        var parent=ProcessHandle.current();return ledger.retainLinuxControlReceipt("actual-domain",Json.obj("schema","AIC.GuardControlPlaneAdmission/1","run_id",r.runId(),"parent_pid",Long.toString(parent.pid()),"parent_generation",parent.info().startInstant().orElseThrow().toString(),"child_pid",Long.toString(child.pid()),"child_generation",child.generation(),"domain_path",group.toString(),"reservation_ref",r.reservation().wire(),"measurement_ref",r.measurement().wire(),"independent_stop_ref",r.independentStop().wire(),"cpu_ms",Long.toString(r.cpuMs()),"rss_bytes",Long.toString(r.rssBytes()),"wall_ms",Long.toString(r.wallMs()),"process_identities",Integer.toString(r.reservedProcessIdentities()),"child_starts",Integer.toString(r.reservedChildStarts())));
    }
    private synchronized R8GuardLauncher.ControlObservation observe(R8GuardLauncher.ChildPeer child,long deadline){
        require(actual!=null&&child.pid()==actual.pid()&&System.nanoTime()<deadline,"Actual independent observation identity/deadline differs");
        try{Map<String,Object> observed=measure();boolean quiet=Boolean.TRUE.equals(observed.get("quiescent"));Ref receipt=ledger.retainLinuxControlReceipt("sample",observed);if(!complete||exceeded)stopNow("Actual independent control observation rejected");return new R8GuardLauncher.ControlObservation(child,receipt,complete,quiet,exceeded);}
        catch(IOException failure){complete=false;stopNow("Actual independent control observation incomplete");throw blocked("Actual Linux resource observation unavailable");}
    }
    @Override public R8GuardLauncher.ControlObservation observeStarted(R8GuardLauncher.ControlAdmission a,R8GuardLauncher.ChildPeer child,long deadline){require(a.reservation().equals(reservation.reservation()),"Actual Linux admission differs");return observe(child,deadline);}
    @Override public R8GuardLauncher.ControlObservation observeCurrent(R8GuardLauncher.ControlAdmission a,R8GuardLauncher.ChildPeer child,long deadline){return observeStarted(a,child,deadline);}
    @Override public synchronized Ref cancelNotStarted(R8GuardLauncher.ControlReservation r,R8GuardLauncher.RunRequest run,String reason){verify(r);require(!entered&&run.equals(request),"Actual pre-start cancellation unavailable");return ledger.retainLinuxControlReceipt("cancel",Json.obj("run_id",r.runId(),"state","PROVED_UNSTARTED","reason",reason));}
    private void forceKill(){Exception error=null;
        try{require(workloadIdentity.equals(R8FileIdentity.identity(workload)),"Actual workload stop domain identity differs");Files.writeString(workload.resolve("cgroup.kill"),"1",StandardOpenOption.WRITE);}catch(IOException|RuntimeException failure){error=failure;}
        try{require(groupIdentity.equals(R8FileIdentity.identity(group)),"Actual control stop domain identity differs");Files.writeString(group.resolve("cgroup.kill"),"1",StandardOpenOption.WRITE);}catch(IOException|RuntimeException failure){if(error==null)error=failure;else error.addSuppressed(failure);}
        if(error!=null){complete=false;throw blocked("Actual independent Linux control/workload stop unavailable");}
    }
    private Ref stopNow(String reason){forceKill();if(stopReceipt!=null)return stopReceipt;return stopReceipt=ledger.retainLinuxControlReceipt("stop",Json.obj("run_id",request.runId(),"state","STOP_REQUEST_OBSERVED","domain_path",group.toString(),"workload_path",workload.toString(),"workload_stop_path",workload.resolve("cgroup.kill").toString(),"reason",reason));}
    @Override public synchronized Ref requestStop(R8GuardLauncher.ControlReservation r,R8GuardLauncher.ChildPeer child,R8GuardLauncher.RunRequest run,String reason){verify(r);require(request.equals(run),"Actual independent stop scope differs");return stopNow(reason);}
    @Override public R8GuardLauncher.ControlObservation observeTerminal(R8GuardLauncher.ControlReservation r,R8GuardLauncher.ChildPeer child,long deadline){verify(r);while(System.nanoTime()<deadline){var result=observe(child,deadline);if(result.quiescent()){synchronized(this){terminated=true;if(monitor!=null)monitor.shutdownNow();}return result;}try{Thread.sleep(10);}catch(InterruptedException e){Thread.currentThread().interrupt();break;}}throw blocked("Actual control terminal quiescence unavailable");}
}
