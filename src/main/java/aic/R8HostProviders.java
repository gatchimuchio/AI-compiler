package aic;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Trusted authorization-to-current-host construction. */
final class R8HostProviders {
    private static final String ENTRY="aic.internal.guard.GuardSupervisorMain";
    private static final String WORKER="aic.internal.guard.GuardedWorkerMain";
    private static final String SUPPLY="DP20_RevisedProviderHostSupply.jsonl";
    enum Architecture { X86_64,AARCH64,RISCV64 }
    enum ProgramRole { LINK_TOOL,SIGN_TOOL,SERVICE_CHILD }
    enum LaunchKind { WORKER,LINK_TOOL,SIGN_TOOL,NATIVE_ARTIFACT,SERVICE_CHILD }
    enum ProofRole { OS_BUILD,SDK_IDENTITY,PRIVILEGE_SCOPE,ISOLATION,MEASUREMENT,STOP_AUTHORITY,SERVICE_PEER }
    /** Independent SDK approval may select a source-reviewed JDK17 RV64 native linker backport.
     * The stock JDK17 port has no such ABI. Both actual JDK binaries and the exact
     * reviewed ABI source remain tied to the immutable approved SDK selection. */
    static PinnedFile rv64FfiSource(Installation installation){
        if(installation.facts().controlArchitecture()!=Architecture.RISCV64)return null;
        PinnedFile sdk=installation.proofFiles().get(ProofRole.SDK_IDENTITY);if(sdk==null)return null;
        byte[] metadata=R8GuardLauncher.readPinnedMetadata(sdk);Object parsed;
        try{parsed=Json.parse(metadata);}catch(RuntimeException notJson){return null;}
        if(!(parsed instanceof Map<?,?>))return null;Object selected=Json.object(parsed).get("rv64_jdk17_ffi");if(selected==null)return null;
        Map<String,Object> proof=Json.object(selected);
        require(proof.keySet().equals(Set.of("control_abi","supervisor_java_sha256","worker_java_sha256","abi_source"))&&"Linux RV64 LP64D".equals(proof.get("control_abi"))&&installation.supervisorJava().sha256().equals(proof.get("supervisor_java_sha256"))&&installation.workerJava().sha256().equals(proof.get("worker_java_sha256")),"Actual independently approved RV64 JDK17 LP64D selection differs");
        Map<String,Object> selectedSource=Json.object(proof.get("abi_source"));require(selectedSource.keySet().equals(Set.of("path","sha256","size_bytes")),"Actual RV64 JDK17 ABI source pin differs");
        PinnedFile source=new PinnedFile(Path.of(Json.text(selectedSource.get("path"))),Json.text(selectedSource.get("sha256")),R8Budget.unsigned(selectedSource.get("size_bytes")));
        require(source.sizeBytes()>0,"Actual RV64 JDK17 ABI source unavailable");verifyBound(source);return source;
    }
    record Selection(R8Product.Host host,R8Product.Target target,R8Product.Operation operation,byte[] authorizationBytes){
        Selection{
            Objects.requireNonNull(host);Objects.requireNonNull(operation);
            require(authorizationBytes!=null&&authorizationBytes.length>0&&authorizationBytes.length<=16_777_216,"Host authorization extent invalid");
            authorizationBytes=authorizationBytes.clone();
        }
        @Override public byte[] authorizationBytes(){return authorizationBytes.clone();}
    }
    record PinnedFile(Path path,String sha256,long sizeBytes){
        PinnedFile{
            exactPath(path);
            require(sha256!=null&&sha256.matches("[0-9a-f]{64}")&&sizeBytes>=0&&sizeBytes<=268_435_456L,"Invalid file pin");
        }
        Map<String,Object> ref(String id){
            return Json.obj("artifact_id",id,"sha256",sha256,"size_bytes",Long.toString(sizeBytes),
                    "media_type","application/octet-stream","location",path.toString());
        }
    }
    record HostFacts(String actualOsBuild,String osVersion,String sdkIdentity,String supervisorVendor,
                     String supervisorVersion,Architecture nativeArchitecture,Architecture controlArchitecture){
        HostFacts{
            for(String v:new String[]{actualOsBuild,osVersion,sdkIdentity,supervisorVendor,supervisorVersion})text(v);
            Objects.requireNonNull(nativeArchitecture);Objects.requireNonNull(controlArchitecture);
        }
    }
    record ApprovedProgram(ProgramRole role,PinnedFile file,Path executionPath,Architecture architecture){
        ApprovedProgram{Objects.requireNonNull(role);Objects.requireNonNull(file);exactPath(executionPath);Objects.requireNonNull(architecture);}
    }
    sealed interface Facilities permits WindowsFacilities,LinuxFacilities,MacFacilities {}
    record WindowsFacilities(PinnedFile kernel32,PinnedFile psapi,PinnedFile advapi,String appContainerSid,
                             int eligibleCpuCount,int cpuQuotaCpus) implements Facilities {}
    record LinuxFacilities(PinnedFile systemdRun,PinnedFile systemctl,Path cgroupParent,String parentSlice,
                           Path isolationRoot,String sandboxUser,Path workerJavaInside,Path workerJarInside,
                           PinnedFile workerJarImage,int cpuQuotaCpus,int compilerTaskLimit,String supervisorUnit)
            implements Facilities {}
    record MacFacilities(PinnedFile sandboxProfile,PinnedFile procInfoHeader,PinnedFile resourceHeader,
                         PinnedFile spawnHeader,PinnedFile eventHeader,Path guardControlRoot,long startupVaBytes)
            implements Facilities {}
    record Installation(HostFacts facts,PinnedFile supervisorJava,PinnedFile supervisorJar,
                        PinnedFile workerJava,PinnedFile workerJdkRelease,Path workingRoot,Facilities facilities,
                        Map<ProofRole,PinnedFile> proofFiles,List<ApprovedProgram> approvedPrograms,
                        Map<String,String> approvedEnvironment,R8Policy.ApprovalKey controlApproval){
        Installation{
            Objects.requireNonNull(facts);Objects.requireNonNull(supervisorJava);Objects.requireNonNull(supervisorJar);
            Objects.requireNonNull(workerJava);Objects.requireNonNull(workerJdkRelease);exactPath(workingRoot);
            Objects.requireNonNull(facilities);Objects.requireNonNull(controlApproval);
            proofFiles=Map.copyOf(proofFiles);approvedPrograms=List.copyOf(approvedPrograms);
            approvedEnvironment=Map.copyOf(approvedEnvironment);
        }
    }
    record RuntimeAdapters(R8WindowsGuard.IsolationVerifier windowsIsolation,R8PosixBrokerBinding posixBroker){}
    record Launch(String runId,String operationId,LaunchKind kind,R8ExecutionGuard.Domain domain,
                  PinnedFile executable,Path executionPath,Architecture processArchitecture,
                  List<String> arguments,Path workingDirectory,Path stdin,Path stdout,Path stderr,
                  Map<String,String> environment,Path approvedRoot,Set<String> effects,long wallMs,long cpuMs,
                  long rssBytes,int processLimit,long outputLimit,R8MacGuard.HostIsolation macIsolation){
        Launch{
            text(runId);text(operationId);Objects.requireNonNull(kind);Objects.requireNonNull(domain);
            Objects.requireNonNull(executable);exactPath(executionPath);Objects.requireNonNull(processArchitecture);
            arguments=List.copyOf(arguments);environment=Map.copyOf(environment);effects=Set.copyOf(effects);
            exactPath(workingDirectory);exactPath(stdout);exactPath(stderr);exactPath(approvedRoot);
            if(stdin!=null)exactPath(stdin);
            require(wallMs>0&&cpuMs>0&&rssBytes>0&&processLimit>0&&outputLimit>0,"Finite launch limits required");
        }
    }
    private static AicException blocked(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private static void require(boolean b,String m){if(!b)throw blocked(m);}
    private static void text(String s){require(s!=null&&!s.isBlank(),"Required actual host value missing");}
    private static void exactPath(Path p){require(p!=null&&p.isAbsolute()&&p.equals(p.normalize()),"Exact local absolute path required");}
    private static String sha(byte[] bytes){return Archive.sha256(bytes);}
    private static Architecture architecture(String raw){
        return switch(raw.toLowerCase(Locale.ROOT)){
            case "amd64","x86_64"->Architecture.X86_64;case "aarch64","arm64"->Architecture.AARCH64;
            case "riscv64"->Architecture.RISCV64;default->throw blocked("Unqualified actual architecture");
        };
    }
    static boolean windowsControlRouteAllowed(Architecture control,Architecture nativeArchitecture){
        return nativeArchitecture==Architecture.X86_64&&control==Architecture.X86_64
                ||nativeArchitecture==Architecture.AARCH64&&(control==Architecture.X86_64||control==Architecture.AARCH64);
    }
    private static void verify(PinnedFile pin){
        try{
            Path p=pin.path();
            BasicFileAttributes before=Files.readAttributes(p,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
            require(before.isRegularFile()&&!before.isSymbolicLink()&&!before.isOther()&&p.equals(p.toRealPath())
                    &&before.size()==pin.sizeBytes(),"Pinned file identity/extent mismatch");
            MessageDigest md=MessageDigest.getInstance("SHA-256");long count=0;
            try(InputStream in=Files.newInputStream(p,LinkOption.NOFOLLOW_LINKS)){
                byte[] buf=new byte[65536];int n;
                while((n=in.read(buf))!=-1){
                    require(n>0,"Pinned file read stalled");count=Math.addExact(count,n);
                    require(count<=pin.sizeBytes(),"Pinned file extent changed");md.update(buf,0,n);
                }
            }
            BasicFileAttributes after=Files.readAttributes(p,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
            require(count==pin.sizeBytes()&&pin.sha256().equals(HexFormat.of().formatHex(md.digest()))
                    &&before.size()==after.size()&&Objects.equals(before.fileKey(),after.fileKey())
                    &&before.lastModifiedTime().equals(after.lastModifiedTime())&&p.equals(p.toRealPath()),"Pinned file changed");
        }catch(AicException e){throw e;}catch(Exception e){throw blocked("Cannot observe pinned file "+pin.path().getFileName());}
    }
    private static void directory(Path p){
        exactPath(p);
        try{require(Files.isDirectory(p,LinkOption.NOFOLLOW_LINKS)&&p.equals(p.toRealPath()),"Actual directory identity unavailable");}
        catch(IOException e){throw blocked("Actual directory unavailable");}
    }
    /** Once the native host file identity adapter is established, use actual
     * handle-derived identity as well as the pin. */
    private static void verifyBound(PinnedFile pin){
        try{
            String before=R8FileIdentity.identity(pin.path());
            MessageDigest md=MessageDigest.getInstance("SHA-256");long count=0;
            try(InputStream in=R8FileIdentity.openRead(pin.path())){
                byte[] b=new byte[65536];int n;
                while((n=in.read(b))!=-1){
                    require(n>0,"Pinned read stalled");count=Math.addExact(count,n);
                    require(count<=pin.sizeBytes(),"Pinned extent changed");md.update(b,0,n);
                }
            }
            require(count==pin.sizeBytes()&&pin.sha256().equals(HexFormat.of().formatHex(md.digest()))
                    &&before.equals(R8FileIdentity.identity(pin.path())),"Actual pinned file identity changed");
        }catch(AicException e){throw e;}catch(Exception e){throw blocked("Cannot verify actual pinned file handle");}
    }
    private static String providerId(R8Product.Host host){
        R8Product product=R8Product.current();
        String record=Json.text(Json.object(product.host(host).designBinding().get("guard_contract")).get("record_id"));
        return product.linesAsset(SUPPLY).stream().filter(r->host.id.equals(r.get("host_profile"))&&record.equals(r.get("id")))
                .map(r->Json.text(r.get("provider_profile_id"))).findFirst().orElseThrow(()->blocked("Adopted host provider absent"));
    }
    interface ProviderEvidence {
        Map<String,Object> asset(String asset,String id);
        Map<String,Object> pin(PinnedFile pin,String id);
        Map<String,Object> metadata(String id,Object value);
        Map<String,Object> exactJson(String id,byte[] bytes);
        Map<String,Object> approval(String id,byte[] actualBytes);
    }
    private static Path sandboxFile(LinuxFacilities l,Path inside){
        exactPath(inside);
        Path p=l.isolationRoot().resolve(inside.toString().substring(1)).normalize();
        require(p.startsWith(l.isolationRoot()),"Isolated image escapes approved root");return p;
    }
    private static void actualSupervisor(Installation i,R8Product.Host host){
        require(R8Product.Host.current()==host,"Actual and requested host differ");
        HostFacts f=i.facts();
        require(f.osVersion().equals(System.getProperty("os.version",""))&&f.supervisorVendor().equals(System.getProperty("java.vendor",""))
                &&f.supervisorVersion().equals(Runtime.version().toString())
                &&f.controlArchitecture()==architecture(System.getProperty("os.arch","")),"Actual OS/JDK/ABI differs from approval");
        try{
            Path java=Path.of(ProcessHandle.current().info().command().orElseThrow()).toRealPath();
            Path jar=Path.of(R8HostProviders.class.getProtectionDomain().getCodeSource().getLocation().toURI()).toRealPath();
            require(java.equals(i.supervisorJava().path())&&jar.equals(i.supervisorJar().path())&&Files.isRegularFile(jar),
                    "Actual Java17/same-product JAR identity differs");
        }catch(Exception e){throw blocked("Actual same-JAR Java17 supervisor identity unavailable");}
        verify(i.supervisorJava());verify(i.supervisorJar());
    }
    private static void systemDll(PinnedFile pin,String name){
        try{
            String root=System.getenv("SystemRoot");text(root);
            require(Path.of(root,"System32",name).toRealPath().equals(pin.path()),"Windows DLL path mismatch");
        }catch(IOException e){throw blocked("Actual Windows system directory unavailable");}
        verify(pin);
    }
    private static void platform(Installation i,R8Product.Host host){
        HostFacts f=i.facts();
        if(host==R8Product.Host.WINDOWS&&i.facilities() instanceof WindowsFacilities w){
            require(windowsControlRouteAllowed(f.controlArchitecture(),f.nativeArchitecture()),
                    "Actual Windows Java17 control ABI and native machine route unavailable");
            systemDll(w.kernel32(),"kernel32.dll");systemDll(w.psapi(),"psapi.dll");systemDll(w.advapi(),"advapi32.dll");
            require(w.appContainerSid()!=null&&w.appContainerSid().matches("S-1-15-2(?:-[0-9]+)+")
                    &&w.cpuQuotaCpus()>0&&w.cpuQuotaCpus()<=w.eligibleCpuCount(),"Actual AppContainer/CPU scope unavailable");
        }else if(host==R8Product.Host.LINUX&&i.facilities() instanceof LinuxFacilities l){
            require(f.controlArchitecture()==f.nativeArchitecture(),"Linux control architecture differs");
            for(PinnedFile p:List.of(l.systemdRun(),l.systemctl())){
                verify(p);require(p.path().getParent().equals(Path.of("/usr/bin"))||p.path().getParent().equals(Path.of("/bin")),
                        "Approved standard OS manager executable required");
            }
            require(l.systemdRun().path().getFileName().toString().equals("systemd-run")
                    &&l.systemctl().path().getFileName().toString().equals("systemctl"),"Unexpected Linux facility program");
            directory(l.cgroupParent());directory(l.isolationRoot());
            require(l.cgroupParent().startsWith(Path.of("/sys/fs/cgroup"))&&!l.cgroupParent().equals(Path.of("/sys/fs/cgroup"))
                    &&l.cpuQuotaCpus()>0&&l.compilerTaskLimit()>0,"Dedicated delegated run scope unavailable");
            require(sandboxFile(l,l.workerJavaInside()).equals(i.workerJava().path())
                    &&sandboxFile(l,l.workerJarInside()).equals(l.workerJarImage().path())
                    &&l.workerJarImage().sha256().equals(i.supervisorJar().sha256()),"Isolated worker same-JAR mismatch");
            verify(l.workerJarImage());
        }else if(host==R8Product.Host.MACOS&&i.facilities() instanceof MacFacilities m){
            require(f.controlArchitecture()==f.nativeArchitecture()&&f.nativeArchitecture()!=Architecture.RISCV64,"Darwin ABI unavailable");
            directory(m.guardControlRoot());require(m.startupVaBytes()>0,"Actual finite VA reservation unavailable");
            for(PinnedFile p:List.of(m.sandboxProfile(),m.procInfoHeader(),m.resourceHeader(),m.spawnHeader(),m.eventHeader()))verify(p);
        }else throw blocked("Host/facility scope mismatch");
        verify(i.workerJava());verify(i.workerJdkRelease());
        require(i.workerJdkRelease().path().getParent().equals(i.workerJava().path().getParent().getParent())
                &&i.workerJdkRelease().sizeBytes()<=1_048_576,"Actual worker JDK tree mismatch");
        try{require(Files.readString(i.workerJdkRelease().path()).lines().anyMatch(x->x.startsWith("JAVA_VERSION=\"17.")
                ||x.equals("JAVA_VERSION=\"17\"")),"Pinned worker JDK17 unavailable");}
        catch(IOException e){throw blocked("Worker JDK17 release unavailable");}
    }
    private static Map<String,Object> scope(Selection s,Installation i,String provider){
        Map<String,Object> p=new LinkedHashMap<>();
        HostFacts f=i.facts();
        p.put("host",s.host().id);p.put("target",s.target()==null?"NONE":s.target().id);p.put("operation",s.operation().name());
        p.put("provider",provider);p.put("workingRoot",i.workingRoot().toString());
        p.put("hostFacts",List.of(f.actualOsBuild(),f.osVersion(),f.sdkIdentity(),f.supervisorVendor(),f.supervisorVersion(),
                f.nativeArchitecture().name(),f.controlArchitecture().name()));
        p.put("supervisorJava",i.supervisorJava().ref("java"));p.put("supervisorJar",i.supervisorJar().ref("jar"));
        p.put("workerJava",i.workerJava().ref("worker-java"));p.put("workerRelease",i.workerJdkRelease().ref("worker-release"));
        Map<String,Object> proof=new LinkedHashMap<>();
        i.proofFiles().entrySet().stream().sorted(Map.Entry.comparingByKey())
                .forEach(e->proof.put(e.getKey().name(),e.getValue().ref(e.getKey().name())));
        p.put("proofs",proof);
        p.put("programs",i.approvedPrograms().stream().map(e->Json.obj("role",e.role().name(),"file",e.file().ref("program"),
                "executionPath",e.executionPath().toString(),"architecture",e.architecture().name())).toList());
        Map<String,String> env=new LinkedHashMap<>();
        i.approvedEnvironment().entrySet().stream().sorted(Map.Entry.comparingByKey())
                .forEach(e->env.put(e.getKey(),sha(e.getValue().getBytes(StandardCharsets.UTF_8))));
        p.put("environmentHashes",env);
        if(i.facilities() instanceof WindowsFacilities w)
            p.put("facility",Json.obj("kernel32",w.kernel32().ref("kernel32"),"psapi",w.psapi().ref("psapi"),
                    "advapi",w.advapi().ref("advapi"),"sid",w.appContainerSid(),"cpus",w.eligibleCpuCount(),"quota",w.cpuQuotaCpus()));
        else if(i.facilities() instanceof LinuxFacilities l)
            p.put("facility",Json.obj("systemdRun",l.systemdRun().ref("systemd-run"),"systemctl",l.systemctl().ref("systemctl"),
                    "parent",l.cgroupParent().toString(),"slice",l.parentSlice(),"isolation",l.isolationRoot().toString(),
                    "user",l.sandboxUser(),"javaInside",l.workerJavaInside().toString(),"jarInside",l.workerJarInside().toString(),
                    "jarImage",l.workerJarImage().ref("worker-jar"),"quota",l.cpuQuotaCpus(),"compilerTasks",l.compilerTaskLimit(),
                    "supervisorUnit",l.supervisorUnit()));
        else if(i.facilities() instanceof MacFacilities m)
            p.put("facility",Json.obj("sandbox",m.sandboxProfile().ref("sandbox"),"procInfo",m.procInfoHeader().ref("proc-info"),
                    "resource",m.resourceHeader().ref("resource"),"spawn",m.spawnHeader().ref("spawn"),"event",m.eventHeader().ref("event"),
                    "controlRoot",m.guardControlRoot().toString(),"startupVaBytes",Long.toString(m.startupVaBytes())));
        return p;
    }
    static String controlApprovalRole(Selection s,Installation i){
        String provider=providerId(s.host());
        return "HOST_GUARD_CONTROL:"+provider+":"+sha(Json.bytes(scope(s,i,provider)));
    }
    static Prepared prepare(Selection s,Installation i,R8Policy.ApprovalResolver resolver){
        Objects.requireNonNull(resolver);
        String provider=providerId(s.host());
        actualSupervisor(i,s.host());platform(i,s.host());directory(i.workingRoot());
        require(i.proofFiles().keySet().containsAll(Set.of(ProofRole.OS_BUILD,ProofRole.SDK_IDENTITY,ProofRole.PRIVILEGE_SCOPE,
                ProofRole.ISOLATION,ProofRole.MEASUREMENT,ProofRole.STOP_AUTHORITY)),"Actual host provision evidence incomplete");
        i.proofFiles().values().forEach(R8HostProviders::verify);i.approvedPrograms().forEach(p->verify(p.file()));
        for(var e:i.approvedEnvironment().entrySet())
            require(e.getKey().matches("[A-Za-z_][A-Za-z0-9_]*")&&e.getValue().indexOf(0)<0,"Invalid explicit environment");
        String configDigest=sha(Json.bytes(scope(s,i,provider))),authDigest=sha(s.authorizationBytes());
        R8Policy.ApprovalKey key=i.controlApproval();
        require("host.guard.control".equals(key.purpose()),"Host guard control approval required");
        String role="HOST_GUARD_CONTROL:"+provider+":"+configDigest;
        R8Policy.ApprovalEvidence actual=resolver.resolve(key,s.authorizationBytes(),role);
        require(actual!=null&&actual.sourceIdentity()!=null&&!actual.sourceIdentity().isBlank()
                &&authDigest.equals(actual.authorizationDigest())&&role.equals(actual.scopeRole())
                &&key.digest().equals(sha(actual.bytes())),"Actual scoped host control approval unavailable");
        // Initial DLL pin precedes R8Policy.authorize root capture.
        if(i.facilities() instanceof WindowsFacilities w)
            R8FileIdentity.bindWindows(w.kernel32().path(),w.kernel32().sha256());
        verifyBound(i.supervisorJava());verifyBound(i.supervisorJar());verifyBound(i.workerJava());
        verifyBound(i.workerJdkRelease());i.proofFiles().values().forEach(R8HostProviders::verifyBound);
        i.approvedPrograms().forEach(program->verifyBound(program.file()));
        return new Prepared(s,i,provider,authDigest,configDigest,actual.sourceIdentity(),actual.bytes(),
                Json.obj("approvalRecordId",key.recordId(),"approvalSha256",key.digest(),"authority",key.authority(),"scopeRole",role,
                        "purpose",key.purpose(),"sourceIdentity",actual.sourceIdentity(),"authorizationSha256",authDigest));
    }
    static final class Prepared{
        final Selection selection;final Installation install;
        final String providerId,authDigest,configDigest,approvalSource;
        final Map<String,Object> approvalRecord;
        private final byte[] approvalBytes;
        private Prepared(Selection s,Installation i,String provider,String auth,String config,String source,byte[] approvalBytes,Map<String,Object> ref){
            selection=s;install=i;providerId=provider;authDigest=auth;configDigest=config;approvalSource=source;approvalRecord=Map.copyOf(ref);this.approvalBytes=approvalBytes.clone();
        }
        String authorizationDigest(){return authDigest;}
        String installationDigest(){return configDigest;}
        Bound bind(R8Policy.Grant grant){return bind(grant,new RuntimeAdapters(null,null));}
        Bound bind(R8Policy.Grant grant,RuntimeAdapters adapters){
            require(selection.host()==grant.host()&&selection.target()==grant.target()&&selection.operation()==grant.operation()
                    &&authDigest.equals(grant.authorizationDigest()),"Grant differs from approved host selection");
            actualSupervisor(install,selection.host());
            R8ExecutionGuard.Provider provider=switch(selection.host()){
                case WINDOWS->new R8WindowsGuard();case LINUX->new R8LinuxGuard();case MACOS->new R8MacGuard();
            };
            return new Bound(this,grant,adapters,provider);
        }
    }
    static final class Bound{
        final Prepared prepared;final R8Policy.Grant grant;final RuntimeAdapters adapters;
        private final R8ExecutionGuard.Provider provider;
        private Bound(Prepared p,R8Policy.Grant g,RuntimeAdapters a,R8ExecutionGuard.Provider v){
            prepared=p;grant=g;adapters=a;provider=v;
        }
        R8ExecutionGuard.Provider provider(){return provider;}
        String providerId(){return prepared.providerId;}
        Map<String,Object> providerProfile(ProviderEvidence retained){
            Installation i=prepared.install;HostFacts f=i.facts();PinnedFile rvFfi=rv64FfiSource(i);boolean nio=f.controlArchitecture()==Architecture.RISCV64&&rvFfi==null;
            List<Map<String,Object>> sources=new ArrayList<>();
            sources.add(retained.asset(SUPPLY,prepared.providerId));
            sources.add(retained.asset("DP20_RevisedProviderJavaConstruction.jsonl","same-jar-construction-design"));
            i.proofFiles().forEach((role,pin)->sources.add(retained.pin(pin,"host-proof-"+role.name())));
            if(rvFfi!=null){R8LinuxClock.requireRv64Binding();sources.add(retained.pin(rvFfi,"approved-rv64-jdk17-abi-source"));}
            if(grant.permittedActions().contains(R8Policy.Action.LINK)&&i.approvedPrograms().stream().anyMatch(program->program.role()==ProgramRole.LINK_TOOL))
                sources.add(retained.metadata("native-link-host-inputs",nativeLinkInputs(retained,sources)));
            if(grant.permittedActions().contains(R8Policy.Action.SIGN))
                sources.addAll(R8InstalledNativeSigning.publish(this,retained));
            Map<String,Object> existing=i.facilities() instanceof LinuxFacilities l
                    ?Json.obj("state","KNOWN","value",retained.pin(l.systemdRun(),"systemd-run"))
                    :Json.obj("state","NOT_APPLICABLE","reason","Product same-JAR native OS adapter");
            Map<String,Object> peer=i.proofFiles().containsKey(ProofRole.SERVICE_PEER)
                    ?Json.obj("state","KNOWN","value",retained.pin(i.proofFiles().get(ProofRole.SERVICE_PEER),"host-proof-SERVICE_PEER"))
                    :Json.obj("state","UNKNOWN","reason","Actual local channel peer verified at HELLO");
            List<String> argv=new ArrayList<>(List.of(i.supervisorJava().path().toString()));
            if(!nio)argv.addAll(List.of("--add-modules","jdk.incubator.foreign","--enable-native-access=ALL-UNNAMED"));
            argv.addAll(List.of("-cp",i.supervisorJar().path().toString(),ENTRY));
            String abi=switch(grant.host()){
                case WINDOWS->f.controlArchitecture()==Architecture.AARCH64?"Windows ARM64":"Microsoft x64";
                case LINUX->nio?"Linux RV64 NIO/systemd":f.controlArchitecture()==Architecture.RISCV64?"Linux RV64 LP64D":f.controlArchitecture()==Architecture.AARCH64?"Linux AArch64":"System V AMD64";
                case MACOS->f.controlArchitecture()==Architecture.AARCH64?"Darwin arm64":"Darwin x86-64";
            };
            Map<String,Object> approval=new LinkedHashMap<>(prepared.approvalRecord);
            Map<String,Object> originalApproval=retained.approval("scoped-host-control-approval-original",prepared.approvalBytes.clone());
            approval.put("actual_approval_ref",originalApproval);
            Map<String,Object> controlApproval=retained.metadata("scoped-host-control-approval",approval);
            sources.add(originalApproval);sources.add(controlApproval);
            Map<String,Object> profile=Json.obj("schema","AIC.GuardProviderProfile/1","provider_id",prepared.providerId,"version","1",
                    "host_id",grant.host().id,"actual_os_build",f.actualOsBuild(),"architecture",f.nativeArchitecture().name(),
                    "protocol","AIC.GuardChannel/1","host_profile_ref",retained.asset("DP01_ProfileRegistry.json","host-profile"),
                    "target_registry_ref",retained.asset("DP24_FinalTargetRegistry.jsonl","R8-TARGET-REGISTRY"),
                    "host_registry_ref",retained.asset("DP24_FinalHostRegistry.jsonl","R8-HOST-REGISTRY"),
                    "provider_executable_ref",retained.pin(i.supervisorJava(),"supervisor-java"),"service_peer_identity_ref",peer,
                    "approved_control_effect_ref",controlApproval,
                    "privilege_scope_ref",retained.pin(i.proofFiles().get(ProofRole.PRIVILEGE_SCOPE),"host-proof-PRIVILEGE_SCOPE"),
                    "launch_argv_ref",retained.metadata("supervisor-launch-argv",argv),
                    "environment_policy_ref",retained.metadata("environment-policy",scope(prepared.selection,i,prepared.providerId).get("environmentHashes")),
                    "working_root_ref",retained.metadata("working-root",Json.obj("path",i.workingRoot().toString(),
                            "identity",R8FileIdentity.identity(i.workingRoot()))),"source_evidence_refs",sources,
                    "state","PROVISIONED_UNVERIFIED","implementation_kind",nio?"SAME_JAR_NIO_SYSTEM_MANAGER":"SAME_JAR_JDK17_FFM",
                    "supervisor_jar_ref",retained.pin(i.supervisorJar(),"supervisor-jar"),"supervisor_entrypoint",ENTRY,
                    "jdk17_identity_ref",retained.metadata("actual-jdk17",Json.obj("vendor",f.supervisorVendor(),"version",f.supervisorVersion(),
                            "fileSha256",i.supervisorJava().sha256())),"supervisor_abi",abi,
                    "os_control_adapter_ref",retained.asset("DP20_RevisedProviderJavaConstruction.jsonl","same-jar-construction-design"),
                    "existing_os_service_ref",existing);
            R8Schema.ofAsset("DP20_RevisedProviderProtocol.schema.json").validate("ProviderProfile",profile);
            return profile;
        }
        private Map<String,Object> nativeLinkInputs(ProviderEvidence retained,List<Map<String,Object>> sources){
            Installation i=prepared.install;List<Map<String,Object>> programs=new ArrayList<>();
            for(ApprovedProgram program:i.approvedPrograms())if(program.role()==ProgramRole.LINK_TOOL){
                verifyBound(program.file());Map<String,Object> binary=retained.pin(program.file(),"native-linker-binary-"+(programs.size()+1));sources.add(binary);
                programs.add(Json.obj("role",program.role().name(),"physical_path",program.file().path().toString(),"execution_path",program.executionPath().toString(),"size_bytes",Long.toString(program.file().sizeBytes()),"sha256",program.file().sha256(),"file_identity",R8Policy.stableFileIdentity(program.file().path()),"architecture",program.architecture().name(),"actual_binary_ref",binary));
            }
            PinnedFile sdk=i.proofFiles().get(ProofRole.SDK_IDENTITY);verifyBound(sdk);
            Map<String,Object> sdkPin=Json.obj("physical_path",sdk.path().toString(),"size_bytes",Long.toString(sdk.sizeBytes()),"sha256",sdk.sha256(),"file_identity",R8Policy.stableFileIdentity(sdk.path()));
            return Json.obj("kind","ACTUAL_NATIVE_LINK_HOST_INPUTS","state","ADMITTED","provider_id",providerId(),"host_id",grant.host().id,"target_id",grant.target()==null?"NONE":grant.target().id,"authorization_sha256",grant.authorizationDigest(),"installation_sha256",prepared.installationDigest(),"approval_record",prepared.approvalRecord,"actual_os_build",i.facts().actualOsBuild(),"native_architecture",i.facts().nativeArchitecture().name(),"working_root",i.workingRoot().toString(),"linux_isolation_root",i.facilities() instanceof LinuxFacilities l?l.isolationRoot().toString():null,"programs",programs,"sdk_pin",sdkPin);
        }
        R8ExecutionGuard.Spec spec(R8Policy.Action action,R8Product.Stage stage,Launch l){
            Installation i=prepared.install;
            grant.require(action);grant.require(R8Policy.Action.WRITE_STAGING);grant.requireEffectIds(l.operationId(),l.effects());
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,l.approvedRoot(),true);
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,l.workingDirectory(),true);
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,l.stdout(),false);
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,l.stderr(),false);
            if(l.stdin()!=null)grant.requireRoot(R8Policy.RootAccess.READ_ONLY,l.stdin(),true);
            require(l.workingDirectory().startsWith(l.approvedRoot())&&l.stdout().startsWith(l.approvedRoot())
                    &&l.stderr().startsWith(l.approvedRoot())&&i.approvedEnvironment().entrySet().containsAll(l.environment().entrySet()),
                    "Launch IO or environment outside exact approved scope");
            require(l.processArchitecture()==i.facts().nativeArchitecture(),"Actual native process architecture required");
            if(l.domain()==R8ExecutionGuard.Domain.NATIVE)
                require(grant.target()!=null&&nativeTarget(grant.host(),i.facts().nativeArchitecture())==grant.target(),
                        "Native action requires actual host/target equality");
            verifyLaunch(i,action,stage,l);verifyLimits(grant.profile(),stage,l);
            Map<String,Object> c=new LinkedHashMap<>();
            c.put("grant",grant);c.put("action",action.name());c.put("sdkIdentity",i.facts().sdkIdentity());
            c.put("actualInstalledHostFacts",i.facts());
            c.put("providerId",prepared.providerId);c.put("hostProfileId",grant.host().id);
            c.put("targetProfileId",grant.target()==null?"NONE":grant.target().id);
            c.put("hostInstallationSha256",prepared.configDigest);c.put("authorizationSha256",prepared.authDigest);
            c.put("hostControlApprovalSource",prepared.approvalSource);c.put("executableSha256",l.executable().sha256());
            c.put("guardWorker",l.kind()==LaunchKind.WORKER);
            if(i.facilities() instanceof WindowsFacilities w){
                require(adapters.windowsIsolation()!=null,"Actual Windows isolation controller unavailable");
                c.put("kernel32.dllSha256",w.kernel32().sha256());c.put("psapi.dllSha256",w.psapi().sha256());
                c.put("advapi32.dllSha256",w.advapi().sha256());c.put("appContainerSid",w.appContainerSid());
                c.put("eligibleCpuCount",w.eligibleCpuCount());c.put("cpuQuotaCpus",w.cpuQuotaCpus());
                c.put("hostNativeMachine",windowsMachine(i.facts().nativeArchitecture()));
                c.put("controlProcessMachine",windowsMachine(i.facts().controlArchitecture()));
                c.put("expectedProcessMachine",windowsMachine(l.processArchitecture()));c.put("isolationVerifier",adapters.windowsIsolation());
            }else if(i.facilities() instanceof LinuxFacilities f){
                putPin(c,"systemdRun",f.systemdRun());putPin(c,"systemctl",f.systemctl());
                c.put("cgroupParent",f.cgroupParent().toString());c.put("parentSlice",f.parentSlice());
                c.put("isolationRoot",f.isolationRoot().toString());c.put("sandboxUser",f.sandboxUser());
                c.put("java",f.workerJavaInside().toString());c.put("javaSha256",i.workerJava().sha256());
                c.put("jar",f.workerJarInside().toString());c.put("jarSha256",f.workerJarImage().sha256());
                c.put("cpuQuotaCpus",f.cpuQuotaCpus());c.put("compilerTaskLimit",f.compilerTaskLimit());c.put("supervisorUnit",f.supervisorUnit());
                PinnedFile privilege=i.proofFiles().get(ProofRole.PRIVILEGE_SCOPE);verifyBound(privilege);
                c.put("linuxPrivilegeScopeSha256",privilege.sha256());
                if(i.facts().controlArchitecture()==Architecture.RISCV64){PinnedFile source=rv64FfiSource(i);if(source!=null){R8LinuxClock.requireRv64Binding();c.put("actualRv64FfiSource",source);}}
            }else if(i.facilities() instanceof MacFacilities m){
                putPin(c,"java",i.supervisorJava());putPin(c,"jar",i.supervisorJar());putPin(c,"sandboxProfile",m.sandboxProfile());
                putPin(c,"procInfoHeader",m.procInfoHeader());putPin(c,"resourceHeader",m.resourceHeader());
                putPin(c,"spawnHeader",m.spawnHeader());putPin(c,"eventHeader",m.eventHeader());
                c.put("actualDarwinSdkIdentityPin",i.proofFiles().get(ProofRole.SDK_IDENTITY));
                c.put("guardControlRoot",m.guardControlRoot().toString());c.put("startupVaBytes",m.startupVaBytes());
                c.put("osVersion",i.facts().osVersion());require(l.macIsolation()!=null,"Actual scoped Darwin isolation unavailable");
                c.put("macHostIsolation",l.macIsolation());
            }
            if(grant.host()!=R8Product.Host.WINDOWS&&(!l.effects().isEmpty()||l.kind()==LaunchKind.LINK_TOOL||l.kind()==LaunchKind.SIGN_TOOL||l.kind()==LaunchKind.NATIVE_ARTIFACT)){
                require(adapters.posixBroker()!=null,"Actual POSIX effect broker unavailable");c.put("posixBrokerBinding",adapters.posixBroker());
            }
            List<String> argv=new ArrayList<>(List.of(l.executionPath().toString()));argv.addAll(l.arguments());
            return new R8ExecutionGuard.Spec(l.runId(),l.operationId(),l.domain(),argv,l.workingDirectory(),l.stdin(),
                    l.stdout(),l.stderr(),l.environment(),l.approvedRoot(),l.wallMs(),l.cpuMs(),l.rssBytes(),l.processLimit(),l.outputLimit(),l.effects(),c);
        }
        private void verifyLaunch(Installation i,R8Policy.Action action,R8Product.Stage stage,Launch l){
            verifyBound(l.executable());Path physical=l.executionPath();
            if(i.facilities() instanceof LinuxFacilities f&&!physical.startsWith(l.approvedRoot()))physical=sandboxFile(f,physical);
            require(physical.equals(l.executable().path()),"Actual execution path differs from approved image");
            for(String arg:l.arguments())require(arg.indexOf(0)<0,"NUL in native argument");
            switch(l.kind()){
                case WORKER->{
                    require(l.domain()==R8ExecutionGuard.Domain.COMPILER&&stage==R8Product.Stage.AUTHORIZATION
                            &&l.executable().equals(i.workerJava()),"Worker launch scope mismatch");
                    String jar=i.facilities() instanceof LinuxFacilities f?f.workerJarInside().toString():i.supervisorJar().path().toString();
                    require(l.arguments().size()>=3&&l.arguments().get(0).equals("-cp")&&l.arguments().get(1).equals(jar)
                            &&l.arguments().get(2).equals(WORKER),"Only exact pinned guarded worker entry allowed");
                }
                case LINK_TOOL->{
                    require(action==R8Policy.Action.LINK&&stage==R8Product.Stage.LINK&&l.domain()==R8ExecutionGuard.Domain.COMPILER,
                            "Link action/domain mismatch");program(i,l,ProgramRole.LINK_TOOL);
                }
                case SIGN_TOOL->{
                    require(action==R8Policy.Action.SIGN&&stage==R8Product.Stage.LINK&&l.domain()==R8ExecutionGuard.Domain.COMPILER,"Sign action/domain mismatch");program(i,l,ProgramRole.SIGN_TOOL);
                }
                case NATIVE_ARTIFACT->{
                    require(l.domain()==R8ExecutionGuard.Domain.NATIVE&&(action==R8Policy.Action.EXECUTE&&stage==R8Product.Stage.EXECUTE
                            ||action==R8Policy.Action.VERIFY&&(stage==R8Product.Stage.EXECUTE||stage==R8Product.Stage.VERIFY)),"Native action mismatch");
                    grant.requireRoot(action==R8Policy.Action.VERIFY?R8Policy.RootAccess.READ_ONLY:R8Policy.RootAccess.CREATE_PRIVATE,l.executable().path(),true);
                }
                case SERVICE_CHILD->{
                    require(action==R8Policy.Action.EXECUTE&&stage==R8Product.Stage.EXECUTE&&!l.effects().isEmpty(),
                            "Actual registered service effect admission required");program(i,l,ProgramRole.SERVICE_CHILD);
                }
            }
        }
    }
    private static void putPin(Map<String,Object> c,String key,PinnedFile p){c.put(key,p.path().toString());c.put(key+"Sha256",p.sha256());}
    private static void program(Installation i,Launch l,ProgramRole role){
        require(i.approvedPrograms().stream().anyMatch(p->p.role()==role&&p.file().equals(l.executable())
                &&p.executionPath().equals(l.executionPath())&&p.architecture()==l.processArchitecture()),"Executable outside approved registered programs");
    }
    private static String windowsMachine(Architecture a){
        return switch(a){case X86_64->"AMD64";case AARCH64->"ARM64";case RISCV64->throw blocked("Unqualified Windows machine");};
    }
    private static R8Product.Target nativeTarget(R8Product.Host h,Architecture a){
        return switch(h){
            case LINUX->switch(a){case X86_64->R8Product.Target.T_LX;case AARCH64->R8Product.Target.T_LA;case RISCV64->R8Product.Target.T_LR;};
            case WINDOWS->a==Architecture.X86_64?R8Product.Target.T_WX:a==Architecture.AARCH64?R8Product.Target.T_WA:null;
            case MACOS->a==Architecture.X86_64?R8Product.Target.T_MX:a==Architecture.AARCH64?R8Product.Target.T_MA:null;
        };
    }
    private static void verifyLimits(R8Budget.Profile p,R8Product.Stage st,Launch l){
        boolean nativeDomain=l.domain()==R8ExecutionGuard.Domain.NATIVE;
        long wall=p.cap(nativeDomain?"native_wall_time":"compile_wall_time"),cpu=p.cap(nativeDomain?"native_cpu_time":"compile_cpu_time"),
                rss=p.cap(nativeDomain?"native_memory":"compile_peak_memory"),actors=p.cap("process_tree_limit");
        if(l.kind()!=LaunchKind.WORKER){
            wall=Math.min(wall,p.stageCap("per_stage_wall",st));cpu=Math.min(cpu,p.stageCap("per_stage_cpu",st));
            rss=Math.min(rss,p.stageCap("per_stage_memory",st));
        }
        if(nativeDomain)actors=Math.min(actors,p.cap("native_threads"));
        long output=Math.min(p.cap("io_bytes"),Math.addExact(p.cap("stdout_bytes"),p.cap("stderr_bytes")));
        require(l.wallMs()<=wall&&l.cpuMs()<=cpu&&l.rssBytes()<=rss&&l.processLimit()<=actors&&l.outputLimit()<=output,
                "Launch limits exceed actual grant");
    }
    private R8HostProviders(){}
}
