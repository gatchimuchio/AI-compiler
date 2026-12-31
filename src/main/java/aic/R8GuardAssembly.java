package aic;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Product-owned separate supervisor bootstrap. This public bridge is only a private protocol entry. */
public final class R8GuardAssembly {
    private static final String GUARD="DP20_RevisedGuardProtocol.schema.json";
    private R8GuardAssembly(){}
    public static int runPrivate(String[] args){
        try{R8GuardLauncher.serveVerified(args,new InstalledAssembler());return 0;}
        catch(AicException e){System.err.println("Guard bootstrap refused: "+e.code());return 4;}
        catch(IOException|RuntimeException e){System.err.println("Guard bootstrap unavailable");return 4;}
    }
    private static AicException blocked(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean ok,String reason){if(!ok)throw blocked(reason);}
    private static String str(Map<String,Object> m,String key){return Json.text(m.get(key));}
    private static long number(Map<String,Object> m,String key){return R8Budget.unsigned(m.get(key));}
    private static Map<String,Object> fields(Object v,String... names){Map<String,Object> m=Json.object(v);require(m.keySet().equals(Set.of(names)),"Control-plane admission evidence shape differs");return m;}
    private static void same(Object a,Object b,String reason){require(java.util.Objects.equals(a,b),reason);}

    /** Actual runtime integrations are constructed by the product's DI10/15/18 assembly, never from the bootstrap request. */
    interface RuntimeIntegrations {
        R8HostProviders.RuntimeAdapters hostAdapters();
        RequiredControlScope requiredScope(R8GuardLauncher.VerifiedBootstrap verified,R8Policy.Grant grant);
        R8GuardEvidence.ActualControl control(R8ControlInventory.Definition definition,R8ExecutionGuard.Spec spec,R8Policy.Grant grant,R8GuardEvidence.Retainer retain);
        R8EffectBroker.Provider effectProvider(R8Policy.Grant grant,R8Budget budget);
        default void installAuthorities(R8GuardLauncher.VerifiedBootstrap verified,R8Policy.Grant grant,R8HostProviders.Bound host,
                                        R8PrivateStage stage,R8Budget budget,R8LocalApprovalLedger ledger,byte[] authorization,
                                        java.util.function.Supplier<R8GuardSupervisor> supervisor)throws IOException{ }
        default void closeRuntime(){ }
        /** Installed measured model actor, with real egress control and a protected credential source. */
        default R8InstalledModelAuthority.MeasuredActor modelMeasuredActor(R8GuardLauncher.VerifiedBootstrap verified,R8Policy.Grant grant,R8HostProviders.Bound host,R8PrivateStage stage,java.util.function.Supplier<R8GuardSupervisor> supervisor){return null;}
        /** Host installation supplies the actual protected native runtime admission producer when present. */
        default R8NativeManagedAuthority.WindowsSelectionProducer windowsManagedAdmission(R8GuardLauncher.VerifiedBootstrap verified,R8Policy.Grant grant,R8HostProviders.Bound host,R8PrivateStage stage,java.util.function.Supplier<R8GuardSupervisor> supervisor){return null;}
        default R8NativeManagedAuthority.AdmissionProducer nativeManagedAdmission(R8GuardLauncher.VerifiedBootstrap verified,R8Policy.Grant grant,R8HostProviders.Bound host,R8PrivateStage stage,java.util.function.Supplier<R8GuardSupervisor> supervisor){
            if(grant.host()!=R8Product.Host.WINDOWS)return null;
            R8NativeManagedAuthority.WindowsSelectionProducer installed=windowsManagedAdmission(verified,grant,host,stage,supervisor);
            return installed==null?null:R8NativeManagedAuthority.windows(supervisor,host,installed);
        }
        default R8NativeProcessBrokerProvider.Authority nativeProcessAuthority(R8GuardLauncher.VerifiedBootstrap verified,R8Policy.Grant grant,R8HostProviders.Bound host,R8PrivateStage stage,java.util.function.Supplier<R8GuardSupervisor> supervisor){R8NativeManagedAuthority.AdmissionProducer actual=nativeManagedAdmission(verified,grant,host,stage,supervisor);return new R8NativeProcessAuthority(supervisor,host,actual==null?null:new R8NativeManagedAuthority(supervisor,actual));}
        default void attachActorAuthority(R8ProtectedActorAuthority actual){ }
        default void configure(R8Policy.Grant actual,R8Budget budget,R8ExecutionGuard.Spec spec,
                               R8GuardChannel.Ref authorization,R8GuardChannel.Ref resource,R8GuardChannel.Ref workerJar,
                               R8GuardChannel.Ref privateRoot,R8GuardChannel.Ref ownerApproval,Map<String,Object> resourceDocument){ }
        default R8GuardWorkerOutputBudget streamBudget(){return null;}
        String attemptId(R8GuardLauncher.VerifiedBootstrap verified);
        Map<String,Object> meterMap();
        Map<String,Object> runtime();
        void stop(String reason);
    }
    record RequiredControlScope(Set<String> fields,Set<R8Product.Stage> stages){
        RequiredControlScope{fields=Set.copyOf(fields);stages=Set.copyOf(stages);require(!fields.isEmpty()&&!stages.isEmpty(),"Actual admitted scope of required controls missing");}
    }
    private static final class InstalledAssembler implements R8GuardLauncher.ChildAssembler {
        private R8LocalApprovalLedger ledger;private Map<String,Object> actualPeer;
        @Override public R8Policy.ApprovalResolver authenticateInheritedPeer(R8GuardLauncher.BootstrapClaim claim,R8GuardLauncher.ChildPeer child){
            ledger=R8LocalApprovalLedger.openSupervisor(claim.installation());
            actualPeer=verifyPeerAndDomain(claim,child,ledger);
            return ledger;
        }
        @Override public void serve(R8GuardLauncher.VerifiedBootstrap verified,R8GuardChannel.Transport transport)throws IOException{
            require(ledger!=null&&actualPeer!=null,"Independent inherited controller admission absent");
            R8InstalledGuardRuntime runtime=new R8InstalledGuardRuntime();
            try{assemble(verified,transport,actualPeer,ledger,runtime);}finally{runtime.closeRuntime();}
        }
    }
    private static Map<String,Object> verifyPeerAndDomain(R8GuardLauncher.BootstrapClaim claim,R8GuardLauncher.ChildPeer child,R8LocalApprovalLedger ledger){
        R8GuardLauncher.ControlAdmission a=claim.controlAdmission();
        Map<String,Object> domain=fields(Json.parse(ledger.readProtectedRef(a.actualDomain())),"schema","run_id","parent_pid","parent_generation","child_pid","child_generation","domain_path","reservation_ref","measurement_ref","independent_stop_ref","cpu_ms","rss_bytes","wall_ms","process_identities","child_starts");
        same("AIC.GuardControlPlaneAdmission/1",domain.get("schema"),"Control-plane evidence version differs");same(a.runId(),domain.get("run_id"),"Control-plane run identity differs");
        same(claim.parent().pid(),number(domain,"parent_pid"),"Control-plane parent differs");same(claim.parent().generation(),str(domain,"parent_generation"),"Control-plane parent generation differs");
        same(child.pid(),number(domain,"child_pid"),"Control-plane child differs");same(child.generation(),str(domain,"child_generation"),"Control-plane child generation differs");
        same(a.reservation(),R8GuardChannel.Ref.read(domain.get("reservation_ref")),"Control-plane reservation differs");same(a.measurement(),R8GuardChannel.Ref.read(domain.get("measurement_ref")),"Control-plane measurement differs");same(a.independentStop(),R8GuardChannel.Ref.read(domain.get("independent_stop_ref")),"Independent stop authority differs");
        same(a.cpuMs(),number(domain,"cpu_ms"),"Control-plane CPU bound differs");same(a.rssBytes(),number(domain,"rss_bytes"),"Control-plane memory bound differs");same(a.wallMs(),number(domain,"wall_ms"),"Control-plane wall bound differs");
        same((long)a.reservedProcessIdentities(),number(domain,"process_identities"),"Control-plane process reservation differs");same((long)a.reservedChildStarts(),number(domain,"child_starts"),"Control-plane child reservation differs");
        Map<String,Object> reservation=fields(Json.parse(ledger.readProtectedRef(a.reservation())),"schema","run_id","reserved_process_identities","reserved_child_starts");
        same("AIC.GuardControlPlaneReservation/1",reservation.get("schema"),"Control-plane reservation version differs");same(a.runId(),reservation.get("run_id"),"Control-plane reservation run differs");same((long)a.reservedProcessIdentities(),number(reservation,"reserved_process_identities"),"Actual process reservation differs");same((long)a.reservedChildStarts(),number(reservation,"reserved_child_starts"),"Actual child reservation differs");
        Map<String,Object> measurement=fields(Json.parse(ledger.readProtectedRef(a.measurement())),"schema","run_id","observer_pid","observer_generation","domain_path","cpu_source","rss_source","sample_period_ms","maximum_gap_ms");
        same("AIC.GuardControlPlaneMeasurement/1",measurement.get("schema"),"Control-plane measurement version differs");same(a.runId(),measurement.get("run_id"),"Control-plane measurement run differs");same(str(domain,"domain_path"),str(measurement,"domain_path"),"Control-plane measurement scope differs");
        require(number(measurement,"sample_period_ms")>0&&number(measurement,"sample_period_ms")<=250&&number(measurement,"maximum_gap_ms")>=number(measurement,"sample_period_ms")&&number(measurement,"maximum_gap_ms")<=500,"Control-plane measurement cadence unavailable");
        verifyObserver(measurement,"observer_pid","observer_generation",child.pid());
        Object actualStop=Json.parse(ledger.readProtectedRef(a.independentStop()));
        Map<String,Object> stop=claim.host()==R8Product.Host.LINUX?fields(actualStop,"schema","run_id","observer_pid","observer_generation","domain_path","stop_path","workload_path","workload_identity","workload_stop_path"):
                fields(actualStop,"schema","run_id","observer_pid","observer_generation","domain_path","stop_path");
        same("AIC.GuardControlPlaneStop/1",stop.get("schema"),"Control-plane stop version differs");same(a.runId(),stop.get("run_id"),"Control-plane stop run differs");same(str(domain,"domain_path"),str(stop,"domain_path"),"Control-plane stop scope differs");verifyObserver(stop,"observer_pid","observer_generation",child.pid());
        return switch(claim.host()){
            case LINUX->verifyLinux(claim,child,domain,measurement,stop);
            case WINDOWS->R8WindowsSupervisorPeer.verify(claim,child,domain,measurement,stop);
            case MACOS->R8MacSupervisorPeer.verify(claim,child,domain,measurement,stop);
        };
    }
    private static void verifyObserver(Map<String,Object> data,String pidKey,String generationKey,long child){
        long pid=number(data,pidKey);require(pid>0&&pid!=child,"Independent observer identity absent");
        ProcessHandle observer=ProcessHandle.of(pid).filter(ProcessHandle::isAlive).orElseThrow(()->blocked("Independent control-plane observer unavailable"));
        same(str(data,generationKey),observer.info().startInstant().orElseThrow(()->blocked("Actual control-plane observer generation unavailable")).toString(),"Independent control-plane observer incarnation differs");
    }
    private static Map<String,Object> verifyLinux(R8GuardLauncher.BootstrapClaim claim,R8GuardLauncher.ChildPeer child,Map<String,Object> domain,Map<String,Object> measurement,Map<String,Object> stop){
        try{
            Path proc=Path.of("/proc"),own=proc.resolve(Long.toString(child.pid())),parent=proc.resolve(Long.toString(claim.parent().pid()));
            String in=Files.readSymbolicLink(own.resolve("fd/0")).toString(),out=Files.readSymbolicLink(own.resolve("fd/1")).toString();
            require(in.matches("pipe:\\[[0-9]+\\]")&&out.matches("pipe:\\[[0-9]+\\]")&&!in.equals(out)&&accessMode(own,0)==0&&accessMode(own,1)==1,"Actual private inherited pipe endpoints unavailable");
            boolean parentIn=false,parentOut=false;int count=0;
            try(var fds=Files.newDirectoryStream(parent.resolve("fd"))){for(Path fd:fds){
                require(++count<=4096,"Inherited peer descriptor census bound exceeded");String p;
                try{p=Files.readSymbolicLink(fd).toString();}catch(java.nio.file.NoSuchFileException closed){continue;}
                int descriptor=Integer.parseInt(fd.getFileName().toString());
                if(in.equals(p))parentIn|=accessMode(parent,descriptor)==1;
                if(out.equals(p))parentOut|=accessMode(parent,descriptor)==0;
            }}
            require(parentIn&&parentOut,"Actual inherited pipe peer does not own both endpoints");
            verifyObserver(Json.obj("pid",Long.toString(claim.parent().pid()),"generation",claim.parent().generation()),"pid","generation",child.pid());
            Path cgroup=Path.of(str(domain,"domain_path"));same(cgroup,cgroup.toRealPath(),"Control-plane cgroup identity differs");
            same(cgroup,linuxGroup(own),"Actual supervisor cgroup membership differs");
            require(!linuxGroup(proc.resolve(str(measurement,"observer_pid"))).startsWith(cgroup)&&!linuxGroup(proc.resolve(str(stop,"observer_pid"))).startsWith(cgroup),"Measurement or stop observer inside supervised domain");
            same(cgroup.resolve("cpu.stat").toString(),str(measurement,"cpu_source"),"Actual CPU source differs");
            same("/proc/<actual-pid>/smaps_rollup:Rss",str(measurement,"rss_source"),"Actual resident metric identity differs");
            same(cgroup.resolve("cgroup.kill").toString(),str(stop,"stop_path"),"Independent stop endpoint differs");
            require(Files.isRegularFile(cgroup.resolve("cgroup.kill"))&&Files.isReadable(cgroup.resolve("cpu.stat")),"Actual scoped cgroup stop or CPU endpoint absent");
            require(claim.installation().facilities() instanceof R8HostProviders.LinuxFacilities,"Actual Linux workload facilities unavailable");
            Path workload=((R8HostProviders.LinuxFacilities)claim.installation().facilities()).cgroupParent();
            same(workload,workload.toRealPath(),"Actual independent workload cgroup identity differs");same(workload.toString(),str(stop,"workload_path"),"Independent workload scope differs");
            same(R8FileIdentity.identity(workload),str(stop,"workload_identity"),"Actual independent workload cgroup generation differs");
            same(workload.resolve("cgroup.kill").toString(),str(stop,"workload_stop_path"),"Independent workload kill endpoint differs");
            require(!workload.startsWith(cgroup)&&!cgroup.startsWith(workload)&&!linuxGroup(parent).startsWith(workload)&&Files.isRegularFile(workload.resolve("cgroup.kill"))&&linuxCensus(workload,32).isEmpty(),"Actual independent workload stop scope is not exclusive and initially empty");
            same(claim.parent().pid(),number(stop,"observer_pid"),"Actual independent workload stop owner differs");same(claim.parent().generation(),str(stop,"observer_generation"),"Actual independent workload stop owner generation differs");
            String pids=smallFile(cgroup.resolve("pids.max"));require(!pids.equals("max")&&Long.parseLong(pids)>0,"Actual cgroup task control absent");
            Set<Long> actors=linuxCensus(cgroup,claim.controlAdmission().reservedProcessIdentities());
            require(actors.contains(child.pid()),"Actual supervisor absent from control-plane census");
            String memory=smallFile(cgroup.resolve("memory.max"));require(!memory.equals("max")&&Long.parseLong(memory)<=claim.controlAdmission().rssBytes(),"Actual cgroup memory control absent");
            String cpu=smallFile(cgroup.resolve("cpu.stat"));long cpuUs=metric(cpu,"usage_usec ","");
            long rss=0;List<Object> actorSamples=new ArrayList<>();for(long actor:actors){
                ProcessHandle h=ProcessHandle.of(actor).filter(ProcessHandle::isAlive).orElseThrow(()->blocked("Control-plane actor observation unavailable"));
                Instant before=h.info().startInstant().orElseThrow(()->blocked("Control-plane actor generation unavailable"));
                long bytes=Math.multiplyExact(metric(smallFile(proc.resolve(Long.toString(actor)).resolve("smaps_rollup")),"Rss:","kB"),1024L);
                same(before,h.info().startInstant().orElseThrow(()->blocked("Control-plane actor generation changed")),"Control-plane actor generation changed");
                rss=Math.addExact(rss,bytes);actorSamples.add(Json.obj("pid",Long.toString(actor),"generation",before.toString(),"rss_bytes",Long.toString(bytes)));
            }
            same(actors,linuxCensus(cgroup,claim.controlAdmission().reservedProcessIdentities()),"Control-plane actor census changed during measurement");
            require(cpuUs<=Math.multiplyExact(claim.controlAdmission().cpuMs(),1000L)&&rss<=claim.controlAdmission().rssBytes(),"Observed control-plane resource limit exceeded");
            return Json.obj("kind","LINUX_INHERITED_PIPE","parent_pid",Long.toString(claim.parent().pid()),"parent_generation",claim.parent().generation(),
                    "child_pid",Long.toString(child.pid()),"child_generation",child.generation(),"stdin_pipe",in,"stdout_pipe",out,"cgroup",cgroup.toString(),
                    "domain_ref",claim.controlAdmission().actualDomain().wire(),"reservation_ref",claim.controlAdmission().reservation().wire(),
                    "measurement_ref",claim.controlAdmission().measurement().wire(),"stop_ref",claim.controlAdmission().independentStop().wire(),"memory_control_readback",memory,"task_control_readback",pids,"observed_process_ids",actors.stream().sorted().map(String::valueOf).toList(),
                    "observed_cpu_usec",Long.toString(cpuUs),"observed_rss_bytes",Long.toString(rss),"actual_actor_samples",actorSamples,
                    "workload_path",workload.toString(),"workload_identity",str(stop,"workload_identity"),"workload_stop_path",str(stop,"workload_stop_path"),"actual_independent_workload_stop_owner",str(stop,"observer_pid"),"actual_independent_workload_stop_generation",str(stop,"observer_generation"));
        }catch(IOException|NumberFormatException|ArithmeticException e){throw blocked("Actual inherited private pipe or cgroup readback unavailable");}
    }
    private static int accessMode(Path process,int fd)throws IOException{
        String value=smallFile(process.resolve("fdinfo/"+fd)).lines().filter(l->l.startsWith("flags:")).findFirst().orElseThrow(()->blocked("Actual pipe access mode unavailable"));
        return (int)(Long.parseLong(value.substring(6).trim(),8)&3L);
    }
    private static Set<Long> linuxCensus(Path cgroup,int max)throws IOException{
        Set<Long> actors=new java.util.HashSet<>();int groups=0;
        try(var walk=Files.walk(cgroup)){var iterator=walk.iterator();while(iterator.hasNext()){
            Path path=iterator.next();if(!Files.isDirectory(path,java.nio.file.LinkOption.NOFOLLOW_LINKS))continue;
            require(++groups<=1024,"Bounded actual control-plane cgroup census unavailable");
            for(String line:smallFile(path.resolve("cgroup.procs")).lines().toList())if(!line.isBlank()){
                long pid=Long.parseLong(line);require(pid>0,"Invalid control-plane actor");actors.add(pid);require(actors.size()<=max,"Actual process reservation exceeded");
            }
        }}return Set.copyOf(actors);
    }
    private static long metric(String text,String prefix,String unit){
        String raw=text.lines().filter(l->l.startsWith(prefix)).findFirst().orElseThrow(()->blocked("Actual control-plane metric unavailable")).substring(prefix.length()).trim();
        if(!unit.isEmpty()){require(raw.endsWith(unit),"Actual control-plane metric unit differs");raw=raw.substring(0,raw.length()-unit.length()).trim();}
        require(raw.matches("[0-9]+"),"Invalid control-plane metric");return Long.parseLong(raw);
    }
    private static Path linuxGroup(Path proc)throws IOException{
        String group=smallFile(proc.resolve("cgroup"));String path=group.lines().filter(l->l.startsWith("0::/")).findFirst().orElseThrow(()->blocked("Actual unified Linux cgroup membership unavailable")).substring(4);
        Path root=Path.of("/sys/fs/cgroup");Path actual=root.resolve(path).normalize();require(actual.startsWith(root),"Actual cgroup scope escaped");return actual;
    }
    private static String smallFile(Path path)throws IOException{
        try(var in=Files.newInputStream(path)){byte[] b=in.readNBytes(65_537);require(b.length<=65_536,"Control-plane readback bound exceeded");return new String(b,java.nio.charset.StandardCharsets.UTF_8).strip();}
    }
    static Set<String> requiredControlIds(R8Policy.Grant grant){
        RequiredControlScope required=R8InstalledGuardRuntime.scope(grant);
        R8ControlInventory inventory=R8ControlInventory.from(grant);
        inventory.requireScope(required.fields(),required.stages());
        Set<String> ids=new java.util.HashSet<>();
        for(var definition:inventory.definitions()){
            if(!required.fields().contains(definition.field()))continue;
            if(definition.scope().startsWith("STAGE:")&&!required.stages().contains(R8Product.Stage.valueOf(definition.scope().substring(6))))continue;
            ids.add(definition.id());
        }
        return Set.copyOf(ids);
    }
    private record Stored(R8PrivateStage.Prepared item,R8GuardChannel.Ref ref,boolean metadata){}
    /** Common construction used by the fixed entrypoint and the later concrete runtime integrations. */
    static void assemble(R8GuardLauncher.VerifiedBootstrap verified,R8GuardChannel.Transport transport,Map<String,Object> peerEvidence,R8LocalApprovalLedger ledger,RuntimeIntegrations runtime)throws IOException{
        R8GuardLauncher.Bootstrap boot=verified.bootstrap();R8GuardLauncher.RunRequest request=boot.request();
        byte[] auth=boot.selection().authorizationBytes(),resources=R8GuardLauncher.readPinnedMetadata(request.resources());
        R8HostProviders.Prepared prepared=R8HostProviders.prepare(boot.selection(),boot.installation(),verified.resolver());
        R8Policy.Grant grant=R8Policy.authorize(auth,resources,request.taskId(),request.revision(),request.subject(),request.purpose(),boot.selection().operation(),boot.selection().host(),boot.selection().target(),request.actions(),verified.resolver());
        long processLimit=grant.profile().cap("process_tree_limit"),childLimit=grant.profile().cap("child_count");
        require(boot.controlAdmission().reservedProcessIdentities()<=processLimit&&request.workerLaunch().processLimit()<=processLimit-boot.controlAdmission().reservedProcessIdentities(),"Control-plane hold and worker process domain exceed whole-run actor cap");
        require(boot.controlAdmission().reservedChildStarts()<childLimit,"No remaining approved child start for guarded worker");
        R8ControlInventory inventory=R8ControlInventory.from(grant);
        R8Budget budget=new R8Budget(grant.profile());R8HostProviders.Bound host=prepared.bind(grant,runtime.hostAdapters());
        R8ExecutionGuard.Spec spec=host.spec(R8Policy.Action.READ_INPUT,R8Product.Stage.AUTHORIZATION,request.workerLaunch());
        R8ExecutionGuard.Provider provider=host.provider();
        R8PrivateStage stage=R8PrivateStage.createShared(host,budget,request.runId(),request.evidenceRoot());
        List<Stored> pre=new ArrayList<>();
        R8GuardChannel.Ref authorization=store(stage,pre,"authorization",auth,"application/json",true),profile=store(stage,pre,"resource-profile",resources,"application/json",true);
        R8GuardChannel.Ref hosts=store(stage,pre,"host-profile",R8Product.current().asset("DP01_ProfileRegistry.json"),"application/json",true);
        R8GuardChannel.Ref guardProtocol=store(stage,pre,"host-guard-protocol",R8Product.current().asset(GUARD),"application/json",true);
        require(grant.target()!=null,"Guarded worker needs an actual admitted target profile");
        R8Product.TargetProfile selectedTarget=R8Product.current().target(grant.target());require(selectedTarget!=null,"Actual selected target definition unavailable");
        R8GuardChannel.Ref targets=storeJson(stage,pre,"target-profile",Json.obj("target_id",grant.target().id,"version",selectedTarget.version(),"definition",selectedTarget.definition(),"design_binding",selectedTarget.designBinding()));
        R8HostProviders.ProviderEvidence retained=new R8HostProviders.ProviderEvidence(){
            @Override public Map<String,Object> asset(String asset,String id){
                return store(stage,pre,id,R8Product.current().asset(asset),
                        asset.endsWith(".jsonl")?"application/x-ndjson":"application/json",true).wire();
            }
            @Override public Map<String,Object> pin(R8HostProviders.PinnedFile pin,String id){
                return storePin(stage,pre,budget,pin,id).wire();
            }
            @Override public Map<String,Object> metadata(String id,Object value){
                return storeJson(stage,pre,id,value).wire();
            }
            @Override public Map<String,Object> exactJson(String id,byte[] bytes){
                Json.parse(bytes);return store(stage,pre,id,bytes,"application/json",true).wire();
            }
            @Override public Map<String,Object> approval(String id,byte[] actualBytes){
                return store(stage,pre,id,actualBytes,"application/octet-stream",false).wire();
            }
        };
        R8GuardChannel.Ref workerGrant=storeJson(stage,pre,"actual-worker-grant",R8Policy.workerProjection(grant,authorization,profile));
        Map<String,Object> providerDocument=new java.util.LinkedHashMap<>(host.providerProfile(retained));
        List<Object> sources=new ArrayList<>(Json.array(providerDocument.get("source_evidence_refs")));
        sources.add(workerGrant.wire());sources.add(targets.wire());sources.add(guardProtocol.wire());
        sources.addAll(R8NativeTargetInstallation.publish(host,targets,retained));
        sources.addAll(R8InstalledDependencyRegistry.publish(ledger,auth,retained));
        if(grant.operation()==R8Product.Operation.RUN){
            sources.addAll(R8InstalledRequestAuthority.publish(ledger,auth,retained));
            sources.addAll(R8InstalledModelSources.publish(ledger,auth,retained,boot.installation().supervisorJar()));
        }
        if(grant.permittedActions().contains(R8Policy.Action.COMMIT_ARTIFACT)){
            grant.require(R8Policy.Action.COMMIT_ARTIFACT);
            Path bundle=stage.directory(),marker=bundle.resolve(Archive.MANIFEST);
            R8Policy.Root create=grant.approvedRoot(R8Policy.RootAccess.CREATE_PRIVATE,bundle,true);
            R8Policy.Root commit=grant.approvedRoot(R8Policy.RootAccess.COMMIT_DESTINATION,marker,false);
            R8EvidenceStore.Origin origin=new R8EvidenceStore.Origin(new R8EvidenceStore.RunIdentity(request.taskId(),request.revision(),request.runId()),
                    bundle,R8FileIdentity.identity(bundle),Files.getOwner(bundle,java.nio.file.LinkOption.NOFOLLOW_LINKS).getName(),
                    create.path(),create.stableIdentity(),commit.path(),commit.stableIdentity(),Archive.MANIFEST,
                    R8EvidenceManifest.guardRef(authorization.wire()));
            sources.add(storeJson(stage,pre,"run-origin",origin.wire()).wire());
        }
        providerDocument.put("source_evidence_refs",List.copyOf(sources));
        R8Schema.ofAsset("DP20_RevisedProviderProtocol.schema.json").validate("ProviderProfile",providerDocument);
        R8GuardChannel.Ref providerProfile=storeJson(stage,pre,"provider-profile",providerDocument);
        R8GuardChannel.Ref reservationEvidence=store(stage,pre,"control-reservation",ledger.readProtectedRef(boot.controlAdmission().reservation()),"application/json",true);
        R8GuardChannel.Ref domainEvidence=store(stage,pre,"control-domain",ledger.readProtectedRef(boot.controlAdmission().actualDomain()),"application/json",true);
        R8GuardChannel.Ref measurementEvidence=store(stage,pre,"control-measurement",ledger.readProtectedRef(boot.controlAdmission().measurement()),"application/json",true);
        R8GuardChannel.Ref stop=store(stage,pre,"control-independent-stop",ledger.readProtectedRef(boot.controlAdmission().independentStop()),"application/json",true);
        String channel=UUID.randomUUID().toString();
        R8GuardChannel.Ref actualProvider=storeJson(stage,pre,"actual-provider",Json.obj("provider_id",host.providerId(),"run_identity",request.identity(),"java_sha256",verified.child().javaSha256(),
                "jar_sha256",verified.child().jarSha256(),"actual_child_pid",Long.toString(verified.child().pid()),"actual_child_generation",verified.child().generation(),"private_channel_identity",channel,"actual_peer",peerEvidence,
                "control_reservation_ref",reservationEvidence.wire(),"control_domain_ref",domainEvidence.wire(),"control_measurement_ref",measurementEvidence.wire(),"control_stop_ref",stop.wire()));
        R8GuardChannel.Ref privateRoot=storeJson(stage,pre,"private-stage-root",Json.obj("run_id",request.runId(),"path",stage.directory().toString(),"identity",R8FileIdentity.identity(stage.directory())));
        R8GuardChannel.Ref scopeRef=storeJson(stage,pre,"private-controller-scope",Json.obj("identity",request.identity(),"channel_identity",channel,"peer_ref",actualProvider.wire()));
        R8GuardChannel.Ref privilege=storePin(stage,pre,budget,prepared.install.proofFiles().get(R8HostProviders.ProofRole.PRIVILEGE_SCOPE),"host-proof-PRIVILEGE_SCOPE");
        Map<String,Object> approval=Json.object(Json.object(Json.parse(auth)).get("approval_ref"));
        R8Policy.ApprovalKey ownerKey=new R8Policy.ApprovalKey(str(approval,"record_id"),str(approval,"sha256"),str(approval,"authority"),str(approval,"purpose"));
        R8GuardChannel.Ref ownerApproval=store(stage,pre,"owner-approval",verified.resolver().resolve(ownerKey,auth,"AUTHORIZATION").bytes(),"application/octet-stream",false);
        R8GuardChannel.Ref isolation=storeJson(stage,pre,"actual-peer-isolation",peerEvidence);
        R8GuardChannel.Scope scope=new R8GuardChannel.Scope(request.identity(),R8GuardChannel.Kind.CONTROLLER,providerProfile,authorization,profile,hosts,null);
        R8GuardSupervisor[] holder=new R8GuardSupervisor[1];R8GuardEvidence.Retainer retain=(name,value)->{
            R8GuardSupervisor supervisor=holder[0];
            if(supervisor==null)return storeJson(stage,pre,"actual-control-"+(pre.size()+1),value);
            return supervisor.retainMetadata(name,value);
        };
        String attempt=runtime.attemptId(verified);
        require(attempt!=null&&!attempt.isBlank(),"Actual initial worker attempt identity unavailable");
        // Establish the protected actor admission history before producing logical actor control proofs.
        R8ProtectedActorAuthority authority=R8ProtectedActorAuthority.initialize(verified,grant,peerEvidence,reservationEvidence,domainEvidence,retain,ref->{
            for(Stored actual:pre)if(actual.metadata()&&actual.ref().equals(ref)){
                byte[] bytes=R8FileIdentity.read(actual.item().path(),ref.sizeBytes());
                require(bytes.length==ref.sizeBytes()&&Archive.sha256(bytes).equals(ref.sha256()),"Actual pre-retained actor proof differs");return bytes;
            }
            R8GuardSupervisor actual=holder[0];
            require(actual!=null,"Actual later actor proof producer unavailable");
            actual.verifyControllerNativeProof(ref);return actual.readNativeAdmissionBytes(ref);
        });
        R8ActorLedger.Snapshot activeActors=authority.ledger().snapshot();
        same(request.runId(),activeActors.runId(),"Actual actor ledger run differs");
        same(processLimit,(long)activeActors.processLimit(),"Actual actor ledger process cap differs");
        same(childLimit,(long)activeActors.childLimit(),"Actual actor ledger child cap differs");
        require(!activeActors.knownLimitViolation(),"Observed whole-run actor cap violation");
        runtime.attachActorAuthority(authority);
        runtime.installAuthorities(verified,grant,host,stage,budget,ledger,auth,()->holder[0]);
        RequiredControlScope required=runtime.requiredScope(verified,grant);inventory.requireScope(required.fields(),required.stages());
        R8GuardChannel.Ref actualJava=storePin(stage,pre,budget,request.workerLaunch().executable(),"actual-worker-java");
        R8GuardChannel.Ref actualJar=storePin(stage,pre,budget,boot.installation().supervisorJar(),"supervisor-jar");
        runtime.configure(grant,budget,spec,authorization,profile,actualJar,privateRoot,ownerApproval,Json.object(Json.parse(resources)));
        R8GuardEvidence.BindingInputs inputs=new R8GuardEvidence.BindingInputs(actualJava,actualJar,targets,ownerApproval,privilege,
                actualJar,actualProvider,isolation,stop,privateRoot,scopeRef,runtime.meterMap(),runtime.runtime(),prepared.install.facts().actualOsBuild(),prepared.install.facts().nativeArchitecture().name(),attempt);
        R8GuardSupervisor.AdmissionControl admission=new R8GuardEvidence.Admission(provider,grant,scope,inputs,
                inventory.bindScope(spec.operationId(),required.fields(),required.stages(),d->runtime.control(d,spec,grant,retain)),retain,runtime::stop,runtime.streamBudget());
        R8GuardSupervisor supervisor=new R8GuardSupervisor(scope,grant,budget,stage,provider,spec,admission,binding->{
            R8EffectBroker.Provider effects=runtime.effectProvider(grant,budget);
            if(grant.operation()==R8Product.Operation.RUN)
                effects=new R8ModelBrokerProvider(new R8InstalledModelAuthority(()->holder[0],grant,runtime.modelMeasuredActor(verified,grant,host,stage,()->holder[0])),effects);
            R8NativeProcessBrokerProvider.Authority nativeAuthority=runtime.nativeProcessAuthority(verified,grant,host,stage,()->holder[0]);
            if(nativeAuthority!=null)effects=new R8NativeProcessBrokerProvider(host,()->holder[0],stage,nativeAuthority,effects);
            return new R8EffectBroker(request.identity(),binding,authorization,profile,grant,budget,effects);
        });
        holder[0]=supervisor;
        try(supervisor){
            for(Stored s:pre)same(s.ref(),supervisor.register(stage,s.item(),s.ref().artifactId(),s.ref().mediaType(),s.metadata()),"Actual retained source registration differs");
            supervisor.attachActorAuthority(authority);
            supervisor.configureWorkerLaunch(actualJava,actualJar,workerRuntimeVersion(boot.installation().workerJdkRelease()),attempt,requiredControlIds(grant));
            R8GuardSupervisor.VerifiedPeer peer=new R8GuardSupervisor.VerifiedPeer(channel,actualProvider,boot.parent().pid(),boot.parent().generation(),peerEvidence);
            R8GuardLauncher.Bounds bounds=boot.bounds();long wall=Math.multiplyExact(boot.controlAdmission().wallMs(),1_000_000L);
            long authorized=Duration.between(Instant.now(),grant.expiry()).toNanos();require(authorized>0,"Guard authorization expired before private channel");long deadline=System.nanoTime()+Math.min(wall,authorized);
            Set<R8GuardChannel.Command> controllerCommands=java.util.EnumSet.allOf(R8GuardChannel.Command.class);
            controllerCommands.removeAll(Set.of(R8GuardChannel.Command.WORKER_DONE,R8GuardChannel.Command.STAGE_BOUNDARY));
            R8GuardChannel.Ref deadlineAuthorization=supervisor.authorizeDeadline(controllerCommands,deadline);
            R8GuardChannel.Server server=supervisor.attachController(transport,scope,(t,s,latest)->{same(t,transport,"Actual inherited controller transport differs");return peer;},bounds.maximumRequests(),bounds.maximumInboundBytes(),bounds.maximumOutboundBytes());
            R8GuardChannel.Ref operationPlan=supervisor.retainMetadata("controller-operation-plan",Json.obj("identity",scope.identity(),"operation_id",spec.operationId(),"authorization_ref",authorization.wire(),"resource_profile_ref",profile.wire(),"required_control_ids",requiredControlIds(grant).stream().sorted().toList()));
            supervisor.configurePublicationScope(operationPlan);
            R8GuardChannel.Ref domainPlan=supervisor.retainMetadata("controller-domain-plan",Json.obj("identity",scope.identity(),"operation_id",spec.operationId(),"argv",spec.argv(),"domain",spec.domain().name(),"private_root_ref",privateRoot.wire(),"resource_profile_ref",profile.wire()));
            R8GuardChannel.Ref measurementPlan=supervisor.retainMetadata("controller-measurement-plan",Json.obj("identity",scope.identity(),"operation_id",spec.operationId(),"resource_profile_ref",profile.wire(),"required_control_ids",requiredControlIds(grant).stream().sorted().toList()));
            R8GuardLauncher.writeReady(transport,verified,channel,scope,actualProvider,deadlineAuthorization,privateRoot,stage.directory(),operationPlan,domainPlan,measurementPlan);
            supervisor.serve(server,deadline);
            while(!server.ended()&&deadline-System.nanoTime()>0){try{Thread.sleep(10);}catch(InterruptedException e){Thread.currentThread().interrupt();throw blocked("Private supervisor interrupted");}}
            if(!server.ended())server.close();
        }
    }
    private static String workerRuntimeVersion(R8HostProviders.PinnedFile release){
        String exact=new String(R8GuardLauncher.readPinnedMetadata(release),java.nio.charset.StandardCharsets.UTF_8);
        return exact.lines().filter(line->line.startsWith("JAVA_RUNTIME_VERSION=\"")&&line.endsWith("\""))
                .map(line->line.substring("JAVA_RUNTIME_VERSION=\"".length(),line.length()-1)).findFirst()
                .map(version->Runtime.Version.parse(version).toString()).orElseThrow(()->blocked("Pinned worker runtime version unavailable"));
    }
    private static R8GuardChannel.Ref storePin(R8PrivateStage stage,List<Stored> pre,R8Budget budget,R8HostProviders.PinnedFile pin,String id){
        if(pin==null)throw blocked("Actual approved bootstrap pin unavailable");
        if(pin.sizeBytes()>budget.profile().cap("artifact_bytes"))
            throw new AicException("E_LIMIT","Actual approved bootstrap pin exceeds adopted artifact extent");
        for(Stored existing:pre)if(existing.ref().artifactId().equals(id)){
            require(existing.ref().sha256().equals(pin.sha256())&&existing.ref().sizeBytes()==pin.sizeBytes()
                    &&existing.ref().mediaType().equals("application/octet-stream"),"Actual approved bootstrap pin identity differs");
            return existing.ref();
        }
        byte[] bytes=R8FileIdentity.read(pin.path(),pin.sizeBytes());
        require(bytes.length==pin.sizeBytes()&&Archive.sha256(bytes).equals(pin.sha256()),"Actual approved bootstrap pin bytes differ");
        return store(stage,pre,id,bytes,"application/octet-stream",false);
    }
    private static R8GuardChannel.Ref storeJson(R8PrivateStage stage,List<Stored> pre,String id,Object data){return store(stage,pre,id,Json.bytes(data),"application/json",true);}
    private static R8GuardChannel.Ref store(R8PrivateStage stage,List<Stored> pre,String id,byte[] bytes,String media,boolean metadata){
        String digest=Archive.sha256(bytes);
        for(Stored existing:pre)if(existing.ref().artifactId().equals(id)){
            require(existing.ref().sha256().equals(digest)&&existing.ref().sizeBytes()==bytes.length
                    &&existing.ref().mediaType().equals(media)&&existing.metadata()==metadata,"Conflicting bootstrap artifact identity");
            return existing.ref();
        }
        R8PrivateStage.Prepared item=stage.write("bootstrap-"+UUID.randomUUID()+".data",bytes);
        R8GuardChannel.Ref reference=R8GuardChannel.Ref.read(stage.guardRef(item,id,media));pre.add(new Stored(item,reference,metadata));return reference;
    }
}
