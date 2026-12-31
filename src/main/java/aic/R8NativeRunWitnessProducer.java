package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import aic.R8Product.Target;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.util.*;

/** D15 consumer of actual controller-protected native observations for one guarded execution. */
final class R8NativeRunWitnessProducer implements R8NativeRunPipeline.WitnessProducer {
    private static final String SOURCE_KIND="AIC.NativeExecutionWitnessSource/1";
    private static final List<String> FACTS=List.of("os","cpu","loader","abi","runtimeExit");
    private static final Map<String,String> FACT_KIND=Map.of("os","OS","cpu","CPU","loader","LOADER","abi","ABI","runtimeExit","RUNTIME_EXIT");
    private static final Map<String,String> WITNESS_KIND=Map.of("os","ActualNativeOS","cpu","ActualNativeCPU","loader","ActualNativeLoader","abi","ActualNativeABI","runtimeExit","ActualNativeRuntimeExit");
    private static final List<String> IDENTITY=List.of("runId","operationId","actionId","leaseId","providerId","guardIdentity","actorId","actualProgramSha256");
    private static final Set<String> BASE_ABI_CHECKS=Set.of("ARGUMENT_CLASS","RETURN_CLASS","LAYOUT","STACK_ALIGNMENT","NONVOLATILE_GP","NONVOLATILE_FP_CONTROL","CALL_CONVENTION");
    private static final Set<String> OPTIONAL_ABI_CHECKS=Set.of("FLAGS","FRAME","UNWIND","VARARGS","AGGREGATE","CALLBACK","TLS","EXCEPTION");
    private final R8EvidenceStore store;private final String prefix;
    private record Context(ContentRef admission,ContentRef terminal,Map<String,Object> admitted,Map<String,Object> terminalRow,
                           Map<String,Object> identity,Map<String,Object> process,ContentRef processEvidence,Target target,Map<String,Object> runner,
                           Map<String,Object> consumer,R8NativeProcessClient.Result result,long deadline){ }
    private record Fact(ContentRef ref,Map<String,Object> value,List<ContentRef> sources){ }
    private record AbiPlan(ContentRef ref,ContentRef signature,String resultType,Set<String> checks){ }
    private record RuntimeResult(ContentRef witness,ContentRef result){ }

    /** Controller side verifies the actual raw refs before making any of them available to the worker. */
    interface ProtectedReader { byte[] read(Ref ref)throws R8ExecutionGuard.GuardFailure; }

    /** An actual live Linux payload snapshot. The controller separately retains the raw bytes in protected custody. */
    record LinuxLivePayload(Map<String,Object> identity,Map<String,Object> process,String invocation,String cgroupPath,
                            String executableIdentity,long observedMonoNs,Map<String,byte[]> readbacks){
        LinuxLivePayload{identity=R8ObjectModel.freezeMap(identity);process=R8ObjectModel.freezeMap(process);readbacks=copyBytes(readbacks);}
        @Override public Map<String,byte[]> readbacks(){return copyBytes(readbacks);}
        private static Map<String,byte[]> copyBytes(Map<String,byte[]> input){Map<String,byte[]> result=new LinkedHashMap<>();input.forEach((key,value)->result.put(key,value.clone()));return Collections.unmodifiableMap(result);}
    }

    /** Read only the exact live payload in the actual admitted cgroup; never derive a payload PID from a bootstrap. */
    static LinuxLivePayload captureLinuxPayload(R8OsEffectBrokerAdapter.Request request,R8OsEffectBrokerAdapter.DomainIdentity domain,long actualPid,
                                               String actualGeneration,Path approvedExecutable,long maximumBytes,long deadline)throws R8ExecutionGuard.GuardFailure{
        require(domain.runId().equals(request.runId())&&domain.operationId().equals(request.operationId())&&domain.providerId().equals(request.providerId())&&domain.approvedRoot().equals(request.approvedRoot()),"Actual guarded Linux payload domain unavailable");
        return captureLinuxPayload(identity(request,domain),domain.approvedRoot(),domain.rootIdentity(),text(request.exact().get("permission")),text(request.exact().get("targetProfileId")),actualPid,actualGeneration,approvedExecutable,maximumBytes,deadline);
    }
    /** Same kernel readback when the actual native gate owns the admitted
     * identity and rooted authority directly, without an adapter Request. */
    static LinuxLivePayload captureLinuxPayload(Map<String,Object> identity,Path approvedRoot,String rootIdentity,String permission,String targetId,long actualPid,
                                               String actualGeneration,Path approvedExecutable,long maximumBytes,long deadline)throws R8ExecutionGuard.GuardFailure{
        try{
            boundary(deadline);require(R8Product.Host.current()==R8Product.Host.LINUX&&R8OsEffectBrokerAdapter.LINUX.equals(identity.get("providerId")),"Actual guarded Linux payload domain unavailable");
            require(actualPid>0&&!amountString(actualGeneration).equals("0")&&maximumBytes>0&&maximumBytes<=Integer.MAX_VALUE-8L,"Actual Linux payload observation limits differ");
            require(rootIdentity.equals(R8FileIdentity.identity(approvedRoot))&&approvedExecutable.isAbsolute()&&approvedExecutable.equals(approvedExecutable.normalize())&&approvedExecutable.startsWith(approvedRoot),"Actual Linux executable outside the exact admitted root");
            require(Set.of("EXECUTE","VERIFY").contains(permission),"Actual Linux native payload observation requires the admitted artifact operation");
            String guardIdentity=text(identity.get("guardIdentity"));int split=guardIdentity.indexOf(':');require(split>0,"Actual Linux invocation identity unavailable");String invocation=guardIdentity.substring(0,split);Path leaf=Path.of(guardIdentity.substring(split+1)),proc=Path.of("/proc",Long.toString(actualPid));
            require(leaf.isAbsolute()&&leaf.equals(leaf.normalize())&&leaf.equals(leaf.toRealPath())&&leaf.startsWith(Path.of("/sys/fs/cgroup")),"Actual Linux cgroup identity differs");
            Object cgroupKey=Files.readAttributes(leaf,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS).fileKey();require(cgroupKey!=null,"Actual Linux cgroup file identity unavailable");
            long[] remaining={maximumBytes};Map<String,byte[]> raw=new LinkedHashMap<>();
            byte[] first=boundedRead(proc.resolve("stat"),remaining,deadline),membership=boundedRead(leaf.resolve("cgroup.procs"),remaining,deadline);same(actualGeneration,generation(first),"Actual Linux payload PID generation differs before observation");require(member(membership,actualPid),"Actual Linux payload outside exact admitted cgroup");raw.put("proc_stat_before",first);raw.put("cgroup_members_before",membership);
            BasicFileAttributes executable=Files.readAttributes(approvedExecutable,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);require(executable.isRegularFile()&&!executable.isSymbolicLink()&&executable.fileKey()!=null&&Files.isSameFile(proc.resolve("exe"),approvedExecutable),"Actual Linux payload has not executed the exact admitted image");
            String fileIdentity=R8Policy.stableFileIdentity(approvedExecutable);String sha=boundedFileDigest(approvedExecutable,executable.size(),maximumBytes,deadline);same(identity.get("actualProgramSha256"),sha,"Actual Linux payload executable hash differs");
            raw.put("proc_status",boundedRead(proc.resolve("status"),remaining,deadline));raw.put("proc_maps",boundedRead(proc.resolve("maps"),remaining,deadline));raw.put("cpuinfo",boundedRead(Path.of("/proc/cpuinfo"),remaining,deadline));raw.put("kernel_release",boundedRead(Path.of("/proc/sys/kernel/osrelease"),remaining,deadline));
            boolean nativeClock=!Target.T_LR.id.equals(targetId);long observed=R8LinuxTime.now(nativeClock);
            byte[] after=boundedRead(proc.resolve("stat"),remaining,deadline),afterMembers=boundedRead(leaf.resolve("cgroup.procs"),remaining,deadline);same(actualGeneration,generation(after),"Actual Linux payload PID generation changed during observation");require(member(afterMembers,actualPid)&&cgroupKey.equals(Files.readAttributes(leaf,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS).fileKey()),"Actual Linux payload cgroup changed during observation");
            BasicFileAttributes finalFile=Files.readAttributes(approvedExecutable,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);require(fileIdentity.equals(R8Policy.stableFileIdentity(approvedExecutable))&&executable.size()==finalFile.size()&&executable.lastModifiedTime().equals(finalFile.lastModifiedTime())&&Files.isSameFile(proc.resolve("exe"),approvedExecutable)&&rootIdentity.equals(R8FileIdentity.identity(approvedRoot)),"Actual Linux payload image or rooted authority changed during observation");
            raw.put("proc_stat_after",after);raw.put("cgroup_members_after",afterMembers);return new LinuxLivePayload(identity,Json.obj("pid",Long.toString(actualPid),"generation",actualGeneration),invocation,leaf.toString(),fileIdentity,observed,raw);
        }catch(Exception|LinkageError unavailable){throw new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual guarded Linux payload observation unavailable",true);}
    }
    private static byte[] boundedRead(Path path,long[] remaining,long deadline)throws Exception{
        require(remaining[0]>0,"Actual Linux observation byte allowance exhausted");ByteArrayOutputStream bytes=new ByteArrayOutputStream((int)Math.min(8192L,remaining[0]));byte[] buffer=new byte[8192];
        try(InputStream input=Files.newInputStream(path,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS)){for(;;){boundary(deadline);int count=input.read(buffer,0,(int)Math.min(buffer.length,remaining[0]+1));if(count<0)break;require(count>0&&count<=remaining[0],"Actual Linux observation byte allowance exhausted");bytes.write(buffer,0,count);remaining[0]-=count;}}return bytes.toByteArray();
    }
    private static String generation(byte[] stat){String value=new String(stat,StandardCharsets.UTF_8);int close=value.lastIndexOf(')');require(close>=0,"Actual Linux process stat malformed");String[] tail=value.substring(close+1).trim().split("\\s+");require(tail.length>19,"Actual Linux process start generation unavailable");return amountString(tail[19]);}
    private static boolean member(byte[] members,long pid){String expected=Long.toString(pid);return new String(members,StandardCharsets.UTF_8).lines().map(String::trim).anyMatch(expected::equals);}
    private static String boundedFileDigest(Path path,long size,long maximum,long deadline)throws Exception{
        require(size>=0&&size<=maximum,"Actual Linux executable observation exceeds admitted extent");MessageDigest digest=MessageDigest.getInstance("SHA-256");long total=0;byte[] buffer=new byte[65536];
        try(InputStream input=R8FileIdentity.openRead(path)){for(;;){boundary(deadline);int count=input.read(buffer);if(count<0)break;require(count>0&&count<=size-total,"Actual Linux executable extent changed during identity observation");digest.update(buffer,0,count);total+=count;}}
        require(total==size,"Actual Linux executable extent differs");return HexFormat.of().formatHex(digest.digest());
    }

    R8NativeRunWitnessProducer(R8EvidenceStore store,String prefix){this.store=Objects.requireNonNull(store);this.prefix=text(prefix);}
    private static AicException invalid(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean condition,String reason){if(!condition)throw invalid(reason);}
    private static void same(Object expected,Object actual,String reason){require(Objects.equals(expected,actual),reason);}
    private static String text(Object raw){String value=Json.text(raw);require(!value.isBlank(),"Missing actual native witness identifier");return value;}
    private static Map<String,Object> object(Object value){return Json.object(value);}
    private static Map<String,Object> optionalMap(Object value){return value instanceof Map<?,?>?object(value):Map.of();}
    private static String amountString(Object raw){String value=Objects.requireNonNull(raw).toString();require(value.matches("0|[1-9][0-9]*"),"Malformed actual native witness coordinate");return value;}
    private static BigInteger unsigned(Object raw){return new BigInteger(amountString(raw));}
    private static boolean yes(Map<String,Object> row,String name){return Boolean.TRUE.equals(row.get(name));}
    private static void boundary(long deadline){require(deadline-System.nanoTime()>0,"Actual native witness observation deadline exceeded");}
    private static Set<String> strings(Object raw){Set<String> result=new LinkedHashSet<>();for(Object value:Json.array(raw))require(result.add(text(value)),"Duplicate actual native witness identity");return Set.copyOf(result);}
    private static ContentRef missing(String reason){return ContentRef.notCreated(reason);}
    private static R8NativeRunObservation.Witness missingWitness(String reason){ContentRef absent=missing(reason);return new R8NativeRunObservation.Witness(absent,absent,absent,absent,absent,absent);}

    static Map<String,Object> identity(R8OsEffectBrokerAdapter.Request request,R8OsEffectBrokerAdapter.DomainIdentity domain){
        return Json.obj("runId",request.runId(),"operationId",request.operationId(),"actionId",request.actionId(),"leaseId",request.leaseId(),"providerId",request.providerId(),"guardIdentity",domain.guardIdentity(),"actorId",request.actorId(),"actualProgramSha256",request.exact().get("executableSha256"));
    }
    private static void exactIdentity(Map<String,Object> expected,Map<String,Object> observed){for(String field:IDENTITY)same(expected.get(field),observed.get(field),"Actual native witness identity differs: "+field);}
    private static Map<String,Object> processIdentity(Object raw){Map<String,Object> p=object(raw);String pid=amountString(p.get("pid"));require(!pid.equals("0"),"No actual native process ID");return Json.obj("pid",pid,"generation",amountString(p.get("generation")));}
    private static Map<String,Object> domainProcess(R8OsEffectBrokerAdapter.DomainIdentity domain){
        if(domain.pid()!=null)return Json.obj("pid",Long.toString(domain.pid()),"generation",domain.processGeneration());
        if(R8OsEffectBrokerAdapter.MAC.equals(domain.providerId())){String[] fields=domain.guardIdentity().split(":",-1);require(fields.length==3,"Actual Darwin process identity unavailable");return Json.obj("pid",amountString(fields[1]),"generation",amountString(fields[2]));}
        return Map.of(); // Linux actual root PID and generation also bind to the terminal's armed cgroup evidence.
    }
    private static Map<String,Ref> factReferences(Map<String,Object> bundle,Map<String,Object> expected){
        same(SOURCE_KIND,bundle.get("kind"),"Actual native witness source kind differs");exactIdentity(expected,bundle);processIdentity(bundle.get("process"));
        Map<String,Object> rows=object(bundle.get("observations"));require(FACTS.containsAll(rows.keySet()),"Unexpected actual native witness source kind");Map<String,Ref> result=new LinkedHashMap<>();
        for(String field:FACTS)if(rows.get(field)!=null)result.put(field,Ref.read(rows.get(field)));require(new HashSet<>(result.values()).size()==result.size(),"Repeated actual native witness fact reference");return Map.copyOf(result);
    }
    private static void factIdentity(Map<String,Object> row,String field,Map<String,Object> expected,Map<String,Object> process){
        same(FACT_KIND.get(field),row.get("kind"),"Actual native witness fact kind differs");exactIdentity(expected,row);same(process,processIdentity(row.get("process")),"Actual native witness process generation differs");require(row.get("complete") instanceof Boolean,"Actual native witness state absent");
    }
    private static List<Ref> sourceReferences(Map<String,Object> fact){
        List<Ref> refs=new ArrayList<>();for(Object item:Json.array(fact.get("sourceRefs")))refs.add(Ref.read(item));require(!refs.isEmpty()&&new HashSet<>(refs).size()==refs.size(),"Actual native witness instrument references absent or repeated");return List.copyOf(refs);
    }
    static void verifyProtected(Ref reference,R8OsEffectBrokerAdapter.Request request,R8OsEffectBrokerAdapter.DomainIdentity domain,ProtectedReader reader)throws R8ExecutionGuard.GuardFailure{
        Map<String,Object> expected=identity(request,domain);Map<String,Object> bundle=object(Json.parse(reader.read(reference)));Map<String,Object> process=processIdentity(bundle.get("process"));Map<String,Object> domainProcess=domainProcess(domain);
        if(!domainProcess.isEmpty())same(domainProcess,process,"Controller witness source identifies a different guarded process");
        Ref processRef=Ref.read(bundle.get("actualProcessEvidenceRef"));Map<String,Object> payload=object(Json.parse(reader.read(processRef)));payloadIdentity(payload,expected,process);if(R8OsEffectBrokerAdapter.LINUX.equals(domain.providerId())){
            int split=domain.guardIdentity().indexOf(':');require(split>0,"Actual Linux cgroup invocation identity unavailable");same(domain.guardIdentity().substring(0,split),payload.get("invocation"),"Actual Linux payload invocation differs");same(domain.guardIdentity().substring(split+1),payload.get("cgroupPath"),"Actual Linux payload cgroup differs");}
        Map<String,Ref> facts=factReferences(bundle,expected);Set<Ref> visited=new HashSet<>();visited.add(reference);visited.addAll(facts.values());
        require(visited.add(processRef),"Actual payload identity evidence overlaps another witness role");for(Ref source:sourceReferences(payload))if(visited.add(source))reader.read(source);
        for(var entry:facts.entrySet()){
            Map<String,Object> row=object(Json.parse(reader.read(entry.getValue())));factIdentity(row,entry.getKey(),expected,process);
            for(Ref source:sourceReferences(row))if(visited.add(source))reader.read(source);
        }
    }
    private static void payloadIdentity(Map<String,Object> raw,Map<String,Object> expected,Map<String,Object> process){
        same("AIC.NativePayloadProcessObservation/1",raw.get("kind"),"Actual payload identity instrument source differs");exactIdentity(expected,raw);same(process,processIdentity(raw.get("process")),"Actual payload process identity differs");
        require(yes(raw,"actual_exec_observed")&&yes(raw,"domain_membership_observed")&&yes(raw,"complete"),"Actual guarded payload exec or membership observation unavailable");same(expected.get("actualProgramSha256"),raw.get("actual_program_sha256"),"Actual payload exec image identity differs");
    }

    @Override public R8NativeRunObservation.Witness observe(ContentRef admission,R8NativeProcessClient.Result process,long deadline){
        Context context;Map<String,Ref> facts;
        try{
            boundary(deadline);store.checkpointGuarded();context=context(admission,process,deadline);
            if(!yes(context.terminalRow(),"started"))return missingWitness("Actual native process start unavailable");
            Map<String,Object> stop=optionalMap(context.terminalRow().get("actual_stop")),broker=optionalMap(stop.get("effectBroker")),observed=optionalMap(broker.get("observations"));
            require(observed.get("nativeWitnessRef")!=null,"Actual protected native witness source unavailable");
            ContentRef source=registered(Ref.read(observed.get("nativeWitnessRef")));Map<String,Object> bundle=store.readJson(source);
            facts=factReferences(bundle,context.identity());context=actualPayload(context,bundle);
        }catch(RuntimeException unavailable){return missingWitness("Actual protected native witness source unavailable: "+unavailable.getClass().getSimpleName());}
        Context actual=context;ContentRef os=observe(actual,facts,"os",fact->os(actual,fact));
        ContentRef cpu=observe(actual,facts,"cpu",fact->cpu(actual,fact));
        ContentRef loaded=observe(actual,facts,"loader",fact->loader(actual,fact));
        ContentRef abi=observe(actual,facts,"abi",fact->abi(actual,fact));
        RuntimeResult runtime=runtime(context,facts,abi);
        return new R8NativeRunObservation.Witness(os,cpu,loaded,abi,runtime.result(),runtime.witness());
    }
    private Context context(ContentRef admission,R8NativeProcessClient.Result result,long deadline){
        Map<String,Object> admitted=store.readJson(admission),terminal=store.readJson(result.terminal()),action=store.readJson(result.action());
        same("AIC.NativeProcessTerminal/1",terminal.get("schema"),"Actual terminal kind differs");same(store.identity().runId(),terminal.get("run_id"),"Actual terminal run differs");same(store.guardRef(admission).wire(),action.get("typed_payload_ref"),"Actual action does not consume exact native admission");
        same(result.action().artifactId(),terminal.get("action_id"),"Actual terminal action differs");same(action.get("operation_id"),terminal.get("operation_id"),"Actual terminal operation differs");same(result.effect().name(),terminal.get("effect"),"Actual terminal effect differs");
        same(store.readJson(result.lease()).get("lease_id"),terminal.get("lease_id"),"Actual terminal lease differs");same(ContentRef.read(admitted.get("executable_or_loader_ref")).sha256(),terminal.get("actual_program_sha256"),"Actual native executable differs");
        Map<String,Object> stop=optionalMap(terminal.get("actual_stop")),broker=optionalMap(stop.get("effectBroker")),settled=optionalMap(broker.get("observations"));
        String provider=text(terminal.get("provider_id"));same(provider,broker.get("providerId"),"Actual guard provider differs");same(terminal.get("run_id"),broker.get("runId"),"Actual guard run differs");same(terminal.get("operation_id"),broker.get("operationId"),"Actual guard operation differs");same(terminal.get("lease_id"),settled.get("leaseId"),"Actual guard lease differs");same(terminal.get("action_id"),settled.get("actionId"),"Actual guard action differs");same(action.get("actor_id"),settled.get("actorId"),"Actual guard actor differs");
        Map<String,Object> identity=Json.obj("runId",terminal.get("run_id"),"operationId",terminal.get("operation_id"),"actionId",terminal.get("action_id"),"leaseId",terminal.get("lease_id"),"providerId",provider,"guardIdentity",text(broker.get("guardIdentity")),"actorId",action.get("actor_id"),"actualProgramSha256",terminal.get("actual_program_sha256"));
        Map<String,Object> evidence=object(terminal.get("actual_evidence")),armed=optionalMap(evidence.get("armed"));if(armed.isEmpty())armed=object(evidence.get("preflight"));
        Map<String,Object> process=switch(provider){
            case R8OsEffectBrokerAdapter.LINUX->Json.obj("pid",amountString(armed.get("gatePid")),"generation",amountString(armed.get("gateGeneration")));
            case R8OsEffectBrokerAdapter.WINDOWS->Json.obj("pid",amountString(armed.get("worker_pid")),"generation",amountString(armed.get("worker_creation_ticks")));
            case R8OsEffectBrokerAdapter.MAC->Json.obj("pid",amountString(armed.get("pid")),"generation",amountString(armed.get("generation")));
            default->throw invalid("Unregistered actual native guard provider");
        };
        processIdentity(process);Target target=Target.from(text(object(admitted.get("target_profile")).get("id")));
        ContentRef consumer=ContentRef.read(admitted.get("consumer_ref"));Map<String,Object> consumerRow=consumer.present()?store.readJson(consumer):Map.of();
        return new Context(admission,result.terminal(),admitted,terminal,identity,process,null,target,store.readJson(ContentRef.read(admitted.get("runner_ref"))),consumerRow,result,deadline);
    }
    private Context actualPayload(Context context,Map<String,Object> bundle){
        Map<String,Object> process=processIdentity(bundle.get("process"));ContentRef ref=registered(Ref.read(bundle.get("actualProcessEvidenceRef")));Map<String,Object> payload=store.readJson(ref);payloadIdentity(payload,context.identity(),process);for(Ref raw:sourceReferences(payload))registered(raw);
        if(R8OsEffectBrokerAdapter.LINUX.equals(context.identity().get("providerId"))){
            // Linux's Java/bootstrap gate and the actual native program can have different PIDs.
            Map<String,Object> evidence=object(context.terminalRow().get("actual_evidence")),armed=optionalMap(evidence.get("armed"));if(armed.isEmpty())armed=object(evidence.get("preflight"));same(armed.get("invocation"),payload.get("invocation"),"Actual native payload belongs to a different Linux invocation");same(armed.get("leaf"),payload.get("cgroupPath"),"Actual native payload belongs to a different Linux cgroup");
            if(payload.get("observedMonoNs")!=null){BigInteger at=unsigned(payload.get("observedMonoNs"));for(Object item:Json.array(context.terminalRow().get("actual_samples"))){Map<String,Object> sample=optionalMap(object(item).get("evidence"));if(sample.get("sweepStartedNs")==null||sample.get("sweepCompletedNs")==null)continue;BigInteger begin=unsigned(sample.get("sweepStartedNs")),end=unsigned(sample.get("sweepCompletedNs"));
                    if(at.compareTo(begin)>=0&&at.compareTo(end)<=0){Map<String,Object> member=object(object(sample.get("members")).get(text(process.get("pid"))));same(process.get("generation"),amountString(member.get("start")),"Actual captured Linux payload generation differs from the corresponding guarded census");}}
            }
        }else same(context.process(),process,"Actual native payload differs from the guarded process generation");
        return new Context(context.admission(),context.terminal(),context.admitted(),context.terminalRow(),context.identity(),process,ref,context.target(),context.runner(),context.consumer(),context.result(),context.deadline());
    }
    private ContentRef registered(Ref actual){
        for(ContentRef prior:store.references())if(prior.present()&&actual.artifactId().equals(prior.artifactId())){same(actual,store.guardRef(prior),"Actual guarded witness content occurrence differs");store.verifyPresent(prior);return prior;}
        return store.registerGuarded(actual,true,null);
    }
    private Fact fact(Context context,Map<String,Ref> refs,String field){
        boundary(context.deadline());Ref raw=refs.get(field);require(raw!=null,"Actual native "+field+" witness source unavailable");ContentRef ref=registered(raw);Map<String,Object> row=store.readJson(ref);factIdentity(row,field,context.identity(),context.process());
        List<ContentRef> sources=new ArrayList<>();for(Ref source:sourceReferences(row)){boundary(context.deadline());require(!source.equals(raw),"Actual native fact refers to itself as an instrument observation");sources.add(registered(source));}return new Fact(ref,row,List.copyOf(sources));
    }
    private interface Derive {Map<String,Object> apply(Fact fact);}
    private ContentRef observe(Context context,Map<String,Ref> refs,String field,Derive derive){
        if(!refs.containsKey(field))return missing("Actual native "+field+" observation unavailable");
        Fact fact=null;try{fact=fact(context,refs,field);require(yes(fact.value(),"complete"),"Actual native "+field+" observation is incomplete");return retain(context,field,fact,derive.apply(fact),true);}
        catch(RuntimeException unavailable){if(fact==null)return missing("Actual native "+field+" proof unavailable");return retainIncomplete(context,field,fact,"Actual native "+field+" observation could not establish its complete contract");}
    }
    private ContentRef retain(Context context,String field,Fact fact,Map<String,Object> derived,boolean complete){
        boundary(context.deadline());Map<String,Object> row=Json.obj("kind",WITNESS_KIND.get(field),"admission_ref",context.admission().wire(),"actual_terminal_ref",context.terminal().wire(),"complete",complete,"actual_fact_ref",fact.ref().wire(),"actual_source_refs",fact.sources().stream().map(ContentRef::wire).toList(),"actual_process",context.process(),"actual_payload_identity_ref",context.processEvidence().wire());row.putAll(derived);
        return store.putNativeWitness(prefix+"-"+field,row);
    }
    private ContentRef retainIncomplete(Context context,String field,Fact fact,String reason){try{return retain(context,field,fact,Json.obj("reason",reason),false);}catch(RuntimeException unavailable){return missing(reason);}}
    private ContentRef source(Fact fact,Object raw){Ref exact=Ref.read(raw);for(ContentRef ref:fact.sources())if(exact.equals(store.guardRef(ref)))return ref;throw invalid("Actual native witness evidence is outside its protected instrument population");}
    private ContentRef expected(Object raw){ContentRef ref=ContentRef.read(raw);store.verifyPresent(ref);return ref;}
    private void exactGuard(ContentRef expected,Object actual,String reason){same(store.guardRef(expected),Ref.read(actual),reason);}

    private Map<String,Object> os(Context context,Fact fact){
        Map<String,Object> row=fact.value(),floor=object(R8Product.current().target(context.target()).definition().get("os_min_version"));
        String os=R8Product.current().target(context.target()).os();same(os,row.get("os"),"Actual target OS differs");same(object(context.admitted().get("host_profile")).get("id"),row.get("host_profile_id"),"Actual host profile differs");
        String provider=text(context.identity().get("providerId")),method=text(row.get("method"));String expectedMethod=switch(provider){case R8OsEffectBrokerAdapter.LINUX->"LINUX_UNAME_OS_RELEASE_GLIBC";case R8OsEffectBrokerAdapter.WINDOWS->"WINDOWS_RTL_GET_VERSION";case R8OsEffectBrokerAdapter.MAC->"DARWIN_SYSCTL_PRODUCT_BUILD";default->throw invalid("Unknown actual OS observation provider");};same(expectedMethod,method,"Actual OS observation method differs");
        ContentRef hostFacts=source(fact,row.get("host_facts_ref"));Map<String,Object> host=store.readJson(hostFacts);same(row.get("actual_os_build"),host.get("actual_os_build"),"Actual installed host build differs");same(row.get("host_profile_id"),host.getOrDefault("host_profile_id",host.get("host_id")),"Actual installed host profile differs");
        String osVersion=text(row.get("os_version"));text(row.get("actual_os_build"));text(row.get("sdk_identity"));same(row.get("sdk_identity"),host.get("sdk_identity"),"Actual installed SDK identity differs");
        switch(provider){
            case R8OsEffectBrokerAdapter.LINUX->{String distribution=context.target()==Target.T_LR?"debian":"ubuntu";same(distribution,row.get("distribution"),"Actual Linux distribution differs");require(versionAtLeast(text(row.get("distribution_version")),context.target()==Target.T_LR?"13":"24.04")&&versionAtLeast(text(row.get("kernel_version")),text(floor.get("kernel_floor")))&&versionAtLeast(text(row.get("libc_version")),text(floor.get("libc_floor"))),"Actual Linux target floor unavailable");same("glibc",row.get("libc"),"Actual native libc differs");}
            case R8OsEffectBrokerAdapter.WINDOWS->require(versionAtLeast(osVersion,text(floor.get("build_floor"))),"Actual Windows target floor unavailable");
            case R8OsEffectBrokerAdapter.MAC->require(versionAtLeast(osVersion,text(floor.get("release_floor"))),"Actual Darwin target floor unavailable");
            default->throw invalid("Unknown actual OS observation provider");
        }
        return Json.obj("actual_os_build",row.get("actual_os_build"),"os",os,"os_version",osVersion,"sdk_identity",row.get("sdk_identity"),"actual_installed_host_ref",hostFacts.wire(),"method",method);
    }
    private static boolean versionAtLeast(String actual,String minimum){
        String[] values=actual.split("[.-]",-1),floor=minimum.split("\\.");require(values.length>=floor.length,"Actual native OS version precision unavailable");
        for(int i=0;i<floor.length;i++){require(values[i].matches("[0-9]+")&&floor[i].matches("[0-9]+"),"Actual native OS version is not numeric");int compare=new BigInteger(values[i]).compareTo(new BigInteger(floor[i]));if(compare!=0)return compare>0;}return true;
    }
    private Map<String,Object> cpu(Context context,Fact fact){
        Map<String,Object> row=fact.value();var profile=R8Product.current().target(context.target());String architecture=profile.architecture();same(architecture,row.get("architecture"),"Actual CPU architecture differs");same(architecture,row.get("process_architecture"),"Actual payload machine differs");
        String method=text(row.get("method"));Set<String> methods=switch(architecture){case "x86_64"->Set.of("CPUID_OS_ENABLED_FEATURES");case "aarch64"->Set.of("AARCH64_HWCAP_SYSTEM_FEATURES");case "riscv64"->Set.of("RISCV_HWPROBE_AUXV");default->Set.of();};require(methods.contains(method),"Actual CPU feature observation method differs");
        same(context.runner().get("execution_kind"),row.get("execution_kind"),"Actual native execution provenance differs");require(Set.of("LOCAL_NATIVE","REMOTE_AUTHORIZED_NATIVE").contains(row.get("execution_kind"))&&yes(row,"physical_execution_proved")&&"NATIVE".equals(row.get("translation_state")),"Physical native execution identity unavailable");
        String vendor=text(row.get("cpu_vendor"));if(architecture.equals("x86_64"))require(Set.of("GenuineIntel","AuthenticAMD").contains(vendor),"Actual Intel/AMD native vendor identity unavailable");
        Set<String> actualFeatures=strings(row.get("isa_features"));require(actualFeatures.containsAll(profile.requiredFeatures()),"Actual native CPU/OS-enabled ISA baseline unavailable");
        Set<String> eligible=strings(row.get("eligible_cpu_ids"));require(!eligible.isEmpty(),"Actual eligible physical CPU population unavailable");Map<String,Object> all=object(row.get("cpu_observations"));same(eligible,all.keySet(),"Actual physical CPU observation population differs");
        for(var item:all.entrySet()){Map<String,Object> observed=object(item.getValue());same(vendor,observed.get("vendor"),"Eligible physical CPU vendor differs");Set<String> features=strings(observed.get("features"));require(features.containsAll(profile.requiredFeatures()),"Eligible physical CPU ISA features unavailable");
            Map<String,Object> raw=store.readJson(source(fact,observed.get("raw_ref")));same("NATIVE_CPU_FEATURES",raw.get("kind"),"Actual physical CPU feature instrument differs");exactIdentity(context.identity(),raw);same(item.getKey(),raw.get("physical_cpu_id"),"Actual physical CPU feature observation identifies another CPU");same(vendor,raw.get("vendor"),"Actual physical CPU identity differs");same(features,strings(raw.get("features")),"Actual CPU feature population differs from protected observation");require(yes(raw,"complete"),"Actual CPU feature observation incomplete");}
        Map<String,Object> physical=store.readJson(source(fact,row.get("physical_execution_ref")));same("NATIVE_PHYSICAL_EXECUTION",physical.get("kind"),"Actual physical execution instrument differs");exactIdentity(context.identity(),physical);same(context.process(),processIdentity(physical.get("process")),"Actual physical execution process differs");same("NATIVE",physical.get("translation_state"),"Actual physical execution uses translation or emulation");same(eligible,strings(physical.get("eligible_cpu_ids")),"Actual physical CPU population differs from execution observation");require(yes(physical,"complete")&&yes(physical,"physical_execution_proved"),"Actual physical execution evidence unavailable");
        return Json.obj("cpu_vendor",vendor,"architecture",architecture,"isa_features",actualFeatures.stream().sorted().toList(),"eligible_cpu_ids",eligible.stream().sorted().toList(),"execution_kind",row.get("execution_kind"),"method",method);
    }

    private record LoadedRange(BigInteger start,BigInteger end,String permissions,BigInteger fileOffset){ }
    private record LoadedImage(Ref ref,String path,String identity,String sha256,String role,String device,String inode,List<LoadedRange> ranges){ }
    private static final BigInteger ADDRESS_SPACE=BigInteger.ONE.shiftLeft(64);
    private static LoadedImage image(Object raw){
        Map<String,Object> row=object(raw);Ref ref=Ref.read(row.get("image_ref"));String path=text(row.get("loaded_path")),identity=text(row.get("file_identity")),sha=text(row.get("sha256")),role=text(row.get("role"));
        same(ref.sha256(),sha,"Actual loaded image digest differs");require(Set.of("EXECUTABLE","DEPENDENCY","REQUESTED_SHARED").contains(role),"Actual loaded image role differs");
        List<LoadedRange> ranges=new ArrayList<>();for(Object value:Json.array(row.get("ranges"))){Map<String,Object> r=object(value);BigInteger start=unsigned(r.get("address")),size=unsigned(r.get("extent")),end=start.add(size);String permissions=text(r.get("permissions"));require(size.signum()>0&&end.compareTo(ADDRESS_SPACE)<=0&&permissions.matches("[r-][w-][x-]"),"Actual loaded image mapping geometry differs");ranges.add(new LoadedRange(start,end,permissions,unsigned(r.get("file_offset"))));}
        require(!ranges.isEmpty()&&(role.equals("DEPENDENCY")||ranges.stream().anyMatch(r->r.permissions().charAt(2)=='x')),"Actual loaded executable range unavailable");return new LoadedImage(ref,path,identity,sha,role,row.get("linux_device") instanceof String device?device:null,row.get("linux_inode")==null?null:amountString(row.get("linux_inode")),List.copyOf(ranges));
    }
    private Map<String,Object> loader(Context context,Fact fact){
        Map<String,Object> row=fact.value();String provider=text(context.identity().get("providerId")),method=text(row.get("method"));same(switch(provider){case R8OsEffectBrokerAdapter.LINUX->"LINUX_PROC_MAPS_AND_LOADER_EVENTS";case R8OsEffectBrokerAdapter.WINDOWS->"WINDOWS_LOADER_MODULE_EVENTS";case R8OsEffectBrokerAdapter.MAC->"DARWIN_DYLD_IMAGE_EVENTS";default->throw invalid("Unknown native loader source");},method,"Actual loader observation method differs");
        require(yes(row,"all_loads_observed")&&yes(row,"initial_image_observed")&&yes(row,"loader_finalized"),"Actual loader observation does not cover the native load lifetime");
        ContentRef eventRef=source(fact,row.get("actual_loader_events_ref"));Map<String,Object> events=store.readJson(eventRef);exactIdentity(context.identity(),events);same(context.process(),processIdentity(events.get("process")),"Actual loader observation generation differs");same("NATIVE_LOADER_EVENTS",events.get("kind"),"Actual loader event source kind differs");require(yes(events,"complete"),"Actual loader event observation coverage unavailable");same(row.get("images"),events.get("images"),"Actual loader image population differs from protected event source");
        ContentRef executable=expected(context.admitted().get("executable_or_loader_ref")),artifact=expected(context.admitted().get("artifact_ref"));Map<Ref,ContentRef> approved=new LinkedHashMap<>();for(Object item:Json.array(context.admitted().get("dependency_refs"))){ContentRef ref=expected(item);approved.put(store.guardRef(ref),ref);}
        List<ContentRef> loaded=new ArrayList<>();List<LoadedImage> actual=new ArrayList<>();Set<Ref> refs=new HashSet<>();boolean main=false,shared=false;
        for(Object item:Json.array(row.get("images"))){boundary(context.deadline());Map<String,Object> imageRow=object(item);LoadedImage image=image(imageRow);require(refs.add(image.ref()),"Repeated actual loaded image identity");actual.add(image);
            ContentRef identityRef=source(fact,imageRow.get("actual_image_identity_ref"));Map<String,Object> identity=store.readJson(identityRef);same("NATIVE_LOADED_IMAGE_IDENTITY",identity.get("kind"),"Actual loaded-image identity instrument differs");exactIdentity(context.identity(),identity);same(context.process(),processIdentity(identity.get("process")),"Actual loaded image process differs");same(image.ref(),Ref.read(identity.get("image_ref")),"Actual loaded file source ref differs");same(image.path(),identity.get("loaded_path"),"Actual loaded path differs");same(image.identity(),identity.get("file_identity"),"Actual loaded file entry identity differs");same(image.sha256(),identity.get("sha256"),"Actual loaded file hash differs");same(imageRow.get("ranges"),identity.get("ranges"),"Actual loaded image mapping ranges differ");require(yes(identity,"complete")&&yes(identity,"actual_file_identity_observed"),"Actual loaded image file identity unavailable");
            if(provider.equals(R8OsEffectBrokerAdapter.LINUX)){require(image.device()!=null&&image.device().matches("[0-9a-f]+:[0-9a-f]+")&&image.inode()!=null&&!image.inode().equals("0"),"Actual Linux loaded image device/inode unavailable");same(image.device(),identity.get("linux_device"),"Actual loaded file device differs");same(image.inode(),amountString(identity.get("linux_inode")),"Actual loaded file inode differs");}
            switch(image.role()){
                case "EXECUTABLE"->{same(store.guardRef(executable),image.ref(),"Actual loaded executable differs from admission");require(!main,"Repeated actual executable image");main=true;}
                case "REQUESTED_SHARED"->{same("SHARED_LIBRARY_CONSUMER",context.admitted().get("artifact_kind"),"Actual shared image is outside the artifact route");same(store.guardRef(artifact),image.ref(),"Actual requested shared image differs from admission");require(!shared,"Repeated actual requested shared image");shared=true;}
                case "DEPENDENCY"->{ContentRef ref=approved.get(image.ref());require(ref!=null,"Actual loader dependency is outside the exact authorized dependency lock");loaded.add(ref);}
                default->throw invalid("Unknown actual loader image role");
            }
        }
        require(main&&(!"SHARED_LIBRARY_CONSUMER".equals(context.admitted().get("artifact_kind"))||shared),"Actual artifact load identity unavailable");
        if(provider.equals(R8OsEffectBrokerAdapter.LINUX)){ContentRef maps=source(fact,row.get("actual_proc_maps_ref"));validateLinuxMaps(store.readVerified(maps),actual);}
        if(shared){source(fact,row.get("actual_export_call_fini_ref"));require(yes(row,"exact_export_calls_observed")&&yes(row,"shared_finalization_observed"),"Actual requested shared library call/finalization evidence unavailable");}
        return Json.obj("actual_loaded_dependency_refs",loaded.stream().map(ContentRef::wire).toList(),"actual_loaded_images",row.get("images"),"method",method,"actual_loader_events_ref",eventRef.wire());
    }
    /** Decode actual protected /proc/PID/maps bytes; a snapshot is corroboration, not a full loader lifetime. */
    private static void validateLinuxMaps(byte[] bytes,List<LoadedImage> images){
        String maps=new String(bytes,StandardCharsets.UTF_8);require(Arrays.equals(bytes,maps.getBytes(StandardCharsets.UTF_8)),"Actual proc maps UTF-8 malformed");Set<String> executablePaths=new HashSet<>();
        for(String line:maps.split("\\R")){
            if(line.isBlank())continue;String[] fields=line.trim().split("\\s+",6);require(fields.length>=5&&fields[0].matches("[0-9a-f]+-[0-9a-f]+")&&fields[1].matches("[r-][w-][x-][ps]")&&fields[2].matches("[0-9a-f]+")&&fields[3].matches("[0-9a-f]+:[0-9a-f]+")&&fields[4].matches("[0-9]+"),"Actual proc maps row malformed");
            if(fields[1].charAt(2)!='x')continue;String name=fields.length==6?fields[5]:"";
            if(Set.of("[vdso]","[vsyscall]").contains(name))continue;
            require(!name.isBlank()&&name.startsWith("/")&&!name.endsWith(" (deleted)")&&!fields[4].equals("0"),"Actual executable mapping lacks locked loaded file identity");
            String[] limits=fields[0].split("-");BigInteger start=new BigInteger(limits[0],16),end=new BigInteger(limits[1],16),fileOffset=new BigInteger(fields[2],16);require(end.compareTo(start)>0&&end.compareTo(ADDRESS_SPACE)<=0,"Actual executable mapping geometry differs");
            List<LoadedImage> matches=images.stream().filter(i->i.path().equals(name)&&sameDevice(i.device(),fields[3])&&new BigInteger(i.inode()).equals(new BigInteger(fields[4]))&&i.ranges().stream().anyMatch(r->r.start().equals(start)&&r.end().equals(end)&&r.fileOffset().equals(fileOffset)&&r.permissions().equals(fields[1].substring(0,3)))).toList();
            require(matches.size()==1,"Actual proc maps executable range lacks exact observed loader image binding");executablePaths.add(name);
        }
        require(images.stream().filter(i->i.role().equals("EXECUTABLE")).allMatch(i->executablePaths.contains(i.path())),"Actual main executable mapping absent from protected proc maps");
    }
    private static boolean sameDevice(String a,String b){String[] left=a.split(":"),right=b.split(":");return new BigInteger(left[0],16).equals(new BigInteger(right[0],16))&&new BigInteger(left[1],16).equals(new BigInteger(right[1],16));}

    private AbiPlan abiPlan(Context context){
        Object raw=context.consumer().getOrDefault("abi_witness_plan_ref",context.runner().get("abi_witness_plan_ref"));require(raw!=null,"Actual pre-admitted ABI witness plan unavailable");
        if(context.consumer().containsKey("abi_witness_plan_ref")&&context.runner().containsKey("abi_witness_plan_ref"))same(context.consumer().get("abi_witness_plan_ref"),context.runner().get("abi_witness_plan_ref"),"Actual admitted ABI witness plans differ");
        ContentRef ref=expected(raw);Map<String,Object> plan=store.readJson(ref);same(context.target().id,plan.get("target_id"),"Actual admitted ABI plan target differs");same(R8Product.current().target(context.target()).abi(),plan.get("abi"),"Actual admitted native ABI differs");
        ContentRef signature=expected(plan.get("signature_ref"));String resultType=text(plan.get("result_type_id"));Set<String> checks=strings(plan.get("required_checks")),allowed=new HashSet<>(BASE_ABI_CHECKS);allowed.addAll(OPTIONAL_ABI_CHECKS);require(checks.containsAll(BASE_ABI_CHECKS)&&allowed.containsAll(checks),"Exact admitted ABI witness check population unavailable");return new AbiPlan(ref,signature,resultType,checks);
    }
    private Map<String,Object> abi(Context context,Fact fact){
        AbiPlan plan=abiPlan(context);Map<String,Object> row=fact.value();exactGuard(plan.ref(),row.get("abi_plan_ref"),"Actual ABI witness plan differs");exactGuard(plan.signature(),row.get("signature_ref"),"Actual ABI witness signature differs");
        exactGuard(expected(context.admitted().get("executable_or_loader_ref")),row.get("executable_ref"),"Actual ABI witness executable differs");exactGuard(expected(context.admitted().get("input_ref")),row.get("input_ref"),"Actual ABI witness input differs");exactGuard(expected(context.admitted().get("artifact_ref")),row.get("artifact_ref"),"Actual ABI witness original artifact differs");
        ContentRef consumer=ContentRef.read(context.admitted().get("consumer_ref"));if(consumer.present())exactGuard(consumer,row.get("consumer_ref"),"Actual independent ABI caller differs");else require(row.get("consumer_ref")==null,"Actual ABI caller identity differs from EXE admission");
        same(R8Product.current().target(context.target()).abi(),row.get("abi"),"Actual native ABI differs");require(Set.of("PRODUCT_NATIVE_BRIDGE","INDEPENDENT_NATIVE_CALLER").contains(row.get("provenance")),"Actual ABI caller provenance unavailable");
        Map<String,Object> actual=object(row.get("checks"));same(plan.checks(),actual.keySet(),"Actual ABI check population differs from admitted signature plan");for(Object item:actual.values()){Map<String,Object> check=object(item);same("OBSERVED_MATCH",check.get("state"),"Actual native ABI check not established");source(fact,check.get("actual_observation_ref"));}
        return Json.obj("signature_ref",plan.signature().wire(),"abi_plan_ref",plan.ref().wire(),"abi",row.get("abi"),"checks",actual,"provenance",row.get("provenance"));
    }
    private RuntimeResult runtime(Context context,Map<String,Ref> facts,ContentRef abi){
        ContentRef noResult=missing("Actual native typed result unavailable");if(!facts.containsKey("runtimeExit"))return new RuntimeResult(missing("Actual native checked runtime exit unavailable"),noResult);
        Fact fact=null;try{
            fact=fact(context,facts,"runtimeExit");Map<String,Object> row=fact.value();require(yes(row,"complete"),"Actual runtime exit report incomplete");String kind=text(row.get("exit_kind"));Map<String,Object> derived=Json.obj("exit_kind",kind);
            if(kind.equals("NORMAL_EXIT")){
                require(abi.present()&&yes(store.readJson(abi),"complete")&&yes(row,"normal_return_proved"),"Actual typed normal return ABI proof unavailable");AbiPlan plan=abiPlan(context);exactGuard(plan.signature(),row.get("signature_ref"),"Actual return signature differs");
                ContentRef observedReturn=source(fact,row.get("actual_return_ref"));ContentRef typed=source(fact,row.get("typed_result_ref"));Map<String,Object> value=store.readJson(typed);same("AIC.NativeTypedResult/1",value.get("kind"),"Actual typed result record differs");exactIdentity(context.identity(),value);same(context.process(),processIdentity(value.get("process")),"Actual return process differs");exactGuard(plan.signature(),value.get("signature_ref"),"Actual normalized return signature differs");same(plan.resultType(),value.get("result_type_id"),"Actual normalized return result type differs");exactGuard(observedReturn,value.get("actual_return_ref"),"Actual typed result has a different raw return observation");require(value.containsKey("value"),"Actual typed return value missing");
                String nativeCode=text(row.get("native_code"));derived.put("normal_return_proved",true);derived.put("native_code",nativeCode);derived.put("typed_result_ref",typed.wire());derived.put("actual_return_ref",observedReturn.wire());
                actualOsExit(context,fact,derived,nativeCode,"NORMAL_EXIT");return new RuntimeResult(retain(context,"runtimeExit",fact,derived,true),typed);
            }
            if(kind.equals("TRAP")){ContentRef first=source(fact,row.get("first_trap_ref"));Map<String,Object> trap=store.readJson(first);same("FIRST_CHECKED_TRAP",trap.get("kind"),"Actual first checked trap source differs");exactIdentity(context.identity(),trap);same(context.process(),processIdentity(trap.get("process")),"Actual first trap process differs");require(yes(trap,"first_trap")&&yes(trap,"protected_runtime"),"Actual first trap custody unavailable");same(row.get("trap_code"),trap.get("trap_code"),"Actual first trap code differs");same(row.get("source_node"),trap.get("source_node"),"Actual first trap source differs");derived.put("trap_code",text(trap.get("trap_code")));derived.put("source_node",text(trap.get("source_node")));derived.put("first_trap_ref",first.wire());}
            else if(kind.equals("EXCEPTION")){String code=text(row.get("native_code"));actualOsExit(context,fact,derived,code,"EXCEPTION");require("EXCEPTION".equals(derived.get("os_exit_kind")),"Actual native exception identity unavailable");derived.put("native_code",code);}
            else throw invalid("Actual checked runtime result category unavailable");
            return new RuntimeResult(retain(context,"runtimeExit",fact,derived,true),noResult);
        }catch(RuntimeException unavailable){return new RuntimeResult(fact==null?missing("Actual checked runtime exit proof unavailable"):retainIncomplete(context,"runtimeExit",fact,"Actual native typed return or first-trap observation incomplete"),noResult);}
    }
    private void actualOsExit(Context context,Fact fact,Map<String,Object> derived,String code,String expected){
        Map<String,Object> terminal=optionalMap(optionalMap(context.terminalRow().get("actual_evidence")).get("terminal_exit"));
        if(expected.equals(terminal.get("kind"))&&code.equals(terminal.get("native_status"))){derived.put("os_exit_kind",expected);derived.put("os_exit_evidence_ref",context.terminal().wire());return;}
        require(!Set.of("NORMAL_EXIT","SIGNAL","EXCEPTION").contains(Objects.toString(terminal.get("kind"),"")),"Actual provider OS exit conflicts with runtime category");
        ContentRef source=source(fact,fact.value().get("actual_os_exit_ref"));Map<String,Object> raw=store.readJson(source);same("NATIVE_OS_TERMINATION",raw.get("kind"),"Actual OS exit instrumentation kind differs");exactIdentity(context.identity(),raw);same(context.process(),processIdentity(raw.get("process")),"Actual OS exit process differs");same(expected,raw.get("exit_kind"),"Actual independently observed OS exit category differs");same(code,raw.get("native_status"),"Actual independently observed OS exit status differs");require(yes(raw,"complete")&&yes(raw,"independent_os_observation"),"Actual independently observed OS exit category unavailable");
        derived.put("os_exit_kind",expected);derived.put("os_exit_evidence_ref",source.wire());
    }
}
