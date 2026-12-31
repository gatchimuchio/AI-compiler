package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;

/** Actual stopped Linux payload and loader image producer for the D15 witness
 * consumer. Mapping lifetime evidence is finalized only after traced exit. */
final class R8LinuxNativeImageWitness {
    private R8LinuxNativeImageWitness(){}
    private static final BigInteger ADDRESS_SPACE=BigInteger.ONE.shiftLeft(64);
    private static final Set<String> KERNEL_CODE=Set.of("[vdso]","[vsyscall]");
    private static final Set<Long> X64_MAP=Set.of(9L,10L,11L,25L,30L,67L,216L,329L,59L,322L);
    private static final Set<Long> ARM_MAP=Set.of(222L,226L,215L,216L,196L,197L,234L,288L,221L,281L);
    record MappingEvent(long ordinal,long number,long[] arguments,long result,boolean error,boolean denied,byte[] postMaps){
        MappingEvent{if(ordinal<=0||number<0||arguments.length!=6)throw new IllegalArgumentException("Actual mapping syscall coordinate differs");arguments=arguments.clone();postMaps=postMaps==null?null:postMaps.clone();}
        @Override public long[] arguments(){return arguments.clone();}
        @Override public byte[] postMaps(){return postMaps==null?null:postMaps.clone();}
    }
    record Snapshot(R8GuardSupervisor supervisor,Map<String,Object> identity,Map<String,Object> process,Ref processEvidence,
                    Map<String,Ref> sourceReadbacks,Ref loadedBarrier,List<ObservedImage> images,List<String> issues,boolean shared,R8Product.Target target,long evidenceByteLimit){
        Snapshot{identity=Map.copyOf(identity);process=Map.copyOf(process);sourceReadbacks=Map.copyOf(sourceReadbacks);images=List.copyOf(images);issues=List.copyOf(issues);}
        boolean initialImagesComplete(){return issues.isEmpty();}
    }
    private record FileKey(String device,String inode){
        static FileKey read(Path path)throws IOException{var attributes=Files.readAttributes(path,"unix:dev,ino",LinkOption.NOFOLLOW_LINKS);long dev=((Number)attributes.get("dev")).longValue();long major=(dev>>>8&0xfffL)|(dev>>>32&0xfffff000L),minor=(dev&0xffL)|(dev>>>12&0xffffff00L);return new FileKey(Long.toHexString(major)+":"+Long.toHexString(minor),Long.toUnsignedString(((Number)attributes.get("ino")).longValue()));}
    }
    private record Range(BigInteger start,BigInteger end,String permissions,BigInteger offset,FileKey key,String path){
        boolean executable(){return permissions.charAt(2)=='x';}
        BigInteger extent(){return end.subtract(start);}
        Map<String,Object> wire(){return Json.obj("address",start.toString(),"extent",extent().toString(),"permissions",permissions.substring(0,3),"file_offset",offset.toString());}
    }
    private record FileMapping(FileKey key,String path){}
    record ObservedImage(Ref ref,String path,String fileIdentity,String role,String device,String inode,List<Range> ranges,Ref observation){
        ObservedImage{ranges=List.copyOf(ranges);}
        Map<String,Object> wire(){return Json.obj("image_ref",ref.wire(),"loaded_path",path,"file_identity",fileIdentity,"sha256",ref.sha256(),"role",role,"linux_device",device,"linux_inode",inode,"ranges",ranges.stream().map(Range::wire).toList(),"actual_image_identity_ref",observation.wire());}
    }
    private record ActualFile(Path path,FileKey key,String identity,long bytes,String sha,byte[] content){}

    static Snapshot capture(R8LinuxStartupCoordinator.Target target,Map<String,Object> identity,Map<String,Object> process,
                            String guardObservedMaps,Ref actualLoadedBarrier,long deadline,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        var local=target.local();var supervisor=local.supervisor();var binding=local.binding();var plan=binding.plan();var root=target.root().birth().identity();var grant=binding.grant();
        require(grant.host()==R8Product.Host.LINUX&&Set.of(R8Product.Target.T_LX,R8Product.Target.T_LA).contains(grant.target()),"Actual native Linux image witness target unavailable");
        same(identity,"runId",plan.identity().get("run_id"));same(identity,"operationId",plan.operationId());same(identity,"actionId",plan.ref().artifactId());same(identity,"leaseId",local.lease().leaseId());same(identity,"providerId",R8OsEffectBrokerAdapter.LINUX);same(identity,"actorId",plan.actorId());same(process,"pid",Long.toString(root.pid()));same(process,"generation",root.generation());
        supervisor.nativeActorAuthority().verifyNativeGate(plan.operationId(),target.gate().proof());supervisor.verifyControllerNativeProof(actualLoadedBarrier);
        var gate=supervisor.readNativeAdmissionContent(target.gate().proof().evidence());same(gate,"phase","SUSPENDED_LINUX_IMAGE");same(gate,"payload_release_started",false);same(Json.object(gate.get("actual_guard_observation")),"actual_domain_identity",identity.get("guardIdentity"));
        var barrier=supervisor.readNativeAdmissionContent(actualLoadedBarrier);same(barrier,"kind","ACTUAL_LINUX_NATIVE_PRE_PAYLOAD_LOADER_BARRIER");same(barrier,"identity",plan.identity());same(barrier,"lease_id",local.lease().leaseId());same(barrier,"actual_gate_ref",target.gate().proof().evidence().wire());
        var admitted=supervisor.readNativeAdmissionContent(plan.payload());same(admitted,"schema","AIC.NativeAdmission/2");same(admitted,"identity",plan.identity());same(Json.object(admitted.get("target_profile")),"id",grant.target().id);
        Ref executable=guarded(ContentRef.read(admitted.get("executable_or_loader_ref"))),artifact=guarded(ContentRef.read(admitted.get("artifact_ref")));same(identity,"actualProgramSha256",executable.sha256());supervisor.verifyNativeAdmissionReference(executable);Path approvedExecutable=supervisor.nativeAdmissionPath(executable);
        Map<String,Object> exclusive=supervisor.readNativeAdmissionContent(local.plan().exclusiveRoot());same(exclusive,"root_path",local.plan().approvedRoot().toString());String rootIdentity=Json.text(exclusive.get("root_identity"));
        long metadataLimit=Math.min(grant.profile().cap("per_file_bytes"),Integer.MAX_VALUE-8L),imageLimit=grant.profile().cap("artifact_bytes");
        var live=R8NativeRunWitnessProducer.captureLinuxPayload(identity,local.plan().approvedRoot(),rootIdentity,plan.operation().name(),grant.target().id,root.pid(),root.generation(),approvedExecutable,Math.min(Math.max(metadataLimit,executable.sizeBytes()),Integer.MAX_VALUE-8L),deadline);
        same(live.process(),"pid",process.get("pid"));same(live.process(),"generation",process.get("generation"));require(executable.sizeBytes()<=imageLimit,"Actual native payload exceeds artifact extent");
        Map<String,byte[]> raw=live.readbacks();byte[] actualMaps=raw.get("proc_maps");require(utf8(actualMaps).strip().equals(Objects.requireNonNull(guardObservedMaps).strip()),"Actual independently observed Linux maps differ from held loader");
        var rawRefs=new LinkedHashMap<String,Ref>();for(var entry:raw.entrySet()){check.check();require(entry.getValue().length<=metadataLimit,"Actual Linux process source exceeds metadata extent");rawRefs.put(entry.getKey(),supervisor.retainNativeWitnessBytes("linux-native-payload-"+entry.getKey(),"application/octet-stream",entry.getValue()));}
        List<Ref> processSources=new ArrayList<>(rawRefs.values());processSources.add(target.gate().proof().evidence());processSources.add(actualLoadedBarrier);
        Ref processEvidence=supervisor.retainMetadata("linux-native-payload-identity",body(identity,process,"kind","AIC.NativePayloadProcessObservation/1","complete",true,"actual_exec_observed",true,"domain_membership_observed",true,"actual_program_sha256",executable.sha256(),"invocation",live.invocation(),"cgroupPath",live.cgroupPath(),"actual_executable_file_identity",live.executableIdentity(),"observedMonoNs",Long.toString(live.observedMonoNs()),"actual_gate_ref",target.gate().proof().evidence().wire(),"actual_loaded_barrier_ref",actualLoadedBarrier.wire(),"sourceRefs",wireRefs(processSources)));
        boolean shared="SHARED_LIBRARY_CONSUMER".equals(admitted.get("artifact_kind"));Map<Ref,String> admittedImages=new LinkedHashMap<>();admittedImages.put(executable,"EXECUTABLE");if(shared)admittedImages.put(artifact,"REQUESTED_SHARED");
        for(Object value:Json.array(admitted.get("dependency_refs"))){Ref ref=guarded(ContentRef.read(value));supervisor.verifyNativeAdmissionReference(ref);require(admittedImages.putIfAbsent(ref,"DEPENDENCY")==null,"Actual native admitted dependency population repeats image");}
        var runner=supervisor.readNativeAdmissionContent(guarded(ContentRef.read(admitted.get("runner_ref"))));var linked=R8NativeRunnerPreparation.validateLinkEvidence(Json.object(runner.get("native_link_evidence")),ContentRef.read(admitted.get("executable_or_loader_ref")),grant.target(),plan.identity(),c->supervisor.readNativeAdmissionContent(guarded(c)));
        Set<Ref> exactDependencies=new HashSet<>();for(ContentRef ref:linked.dependencies())exactDependencies.add(guarded(ref));if(shared)exactDependencies.remove(artifact);require(exactDependencies.equals(admittedImages.entrySet().stream().filter(e->e.getValue().equals("DEPENDENCY")).map(Map.Entry::getKey).collect(java.util.stream.Collectors.toSet())),"Actual native dependency set differs from linked closure");
        long page=R8Budget.unsigned(supervisor.readNativeAdmissionContent(target.initialStack().evidence()).get("actual_target_page_bytes"));require(page>=4096&&(page&(page-1))==0,"Actual Linux target page geometry differs");
        List<Range> maps=maps(actualMaps);Map<FileMapping,List<Range>> grouped=new LinkedHashMap<>();List<String> issues=new ArrayList<>();
        for(Range map:maps)if(map.executable()&&!KERNEL_CODE.contains(map.path())&&(!map.path().startsWith("/")||map.path().endsWith(" (deleted)")||map.key().inode().equals("0")))issues.add("Executable mapping lacks live locked file identity at "+map.start());
        Set<FileMapping> executableFiles=new LinkedHashSet<>();for(Range map:maps)if(map.executable()&&map.path().startsWith("/")&&!map.path().endsWith(" (deleted)")&&!map.key().inode().equals("0"))executableFiles.add(new FileMapping(map.key(),map.path()));
        for(Range map:maps){FileMapping file=new FileMapping(map.key(),map.path());if(executableFiles.contains(file))grouped.computeIfAbsent(file,unused->new ArrayList<>()).add(map);}
        List<ObservedImage> images=new ArrayList<>();Set<Ref> used=new HashSet<>();Path proc=Path.of("/proc",Long.toString(root.pid()));
        for(var group:grouped.entrySet()){
            check.check();boundary(deadline);
            try{
                ActualFile actual=readFile(proc,group.getKey(),group.getValue(),imageLimit,deadline,check);List<Ref> matches=admittedImages.keySet().stream().filter(ref->ref.sizeBytes()==actual.bytes()&&ref.sha256().equals(actual.sha())).toList();
                if(matches.contains(executable)&&Files.isSameFile(proc.resolve("exe"),actual.path()))matches=List.of(executable);
                require(matches.size()==1&&!used.contains(matches.get(0)),"Actual mapped image does not identify one admitted image occurrence");Ref ref=matches.get(0);String role=admittedImages.get(ref);require(!role.equals("EXECUTABLE")||Files.isSameFile(proc.resolve("exe"),actual.path()),"Actual executable VMA does not bind payload inode");
                validateElf(actual.content(),group.getValue(),grant.target(),page,check);supervisor.verifyNativeAdmissionReference(ref);
                List<Map<String,Object>> ranges=group.getValue().stream().map(Range::wire).toList();Ref observed=supervisor.retainMetadata("linux-native-loaded-image-identity",body(identity,process,"kind","NATIVE_LOADED_IMAGE_IDENTITY","complete",true,"actual_file_identity_observed",true,"image_ref",ref.wire(),"loaded_path",group.getKey().path(),"actual_resolved_file_path",actual.path().toString(),"file_identity",actual.identity(),"sha256",actual.sha(),"linux_device",actual.key().device(),"linux_inode",actual.key().inode(),"ranges",ranges,"actual_proc_maps_ref",rawRefs.get("proc_maps").wire(),"actual_loaded_barrier_ref",actualLoadedBarrier.wire(),"actual_elf_executable_load_ranges_verified",true));
                used.add(ref);images.add(new ObservedImage(ref,group.getKey().path(),actual.identity(),role,actual.key().device(),actual.key().inode(),group.getValue(),observed));
            }catch(IOException|RuntimeException missing){issues.add("Actual executable mapped image identity unavailable at "+group.getValue().get(0).start());}
        }
        if(images.stream().noneMatch(i->i.role().equals("EXECUTABLE")))issues.add("Actual executable image observation unavailable");if(shared&&images.stream().noneMatch(i->i.role().equals("REQUESTED_SHARED")))issues.add("Actual requested shared image observation unavailable");
        check.check();boundary(deadline);return new Snapshot(supervisor,identity,process,processEvidence,rawRefs,actualLoadedBarrier,images,issues,shared,grant.target(),metadataLimit);
    }

    /** Actual kernel trace and image-specific evidence are joined at quiescence.
     * A late or unidentifiable executable mapping remains incomplete. */
    static Ref finish(Snapshot snapshot,Ref traceTerminal,byte[] initialExecMaps,List<MappingEvent> events,boolean traceCoverage,
                      Map<String,Object> actualExit,Ref sharedCallFini,long deadline){
        boundary(deadline);var s=snapshot.supervisor();s.verifyControllerNativeProof(traceTerminal);var terminal=s.readNativeAdmissionContent(traceTerminal);
        same(terminal,"kind","ACTUAL_LINUX_NATIVE_TERMINAL_TRACE");same(terminal,"run_id",snapshot.identity().get("runId"));same(terminal,"operation_id",snapshot.identity().get("operationId"));same(terminal,"lease_id",snapshot.identity().get("leaseId"));same(terminal,"actual_root_pid",snapshot.process().get("pid"));same(terminal,"actual_root_generation",snapshot.process().get("generation"));same(terminal,"actual_cgroup_identity",snapshot.identity().get("guardIdentity"));same(terminal,"actual_kernel_exit",actualExit);
        boolean quiescent=Boolean.TRUE.equals(terminal.get("actual_cgroup_quiescent"))&&Boolean.TRUE.equals(terminal.get("actual_single_root_trace_complete"))&&Boolean.TRUE.equals(terminal.get("actual_no_unregistered_actor_birth"));
        List<String> issues=new ArrayList<>(snapshot.issues());Set<Ref> sources=new LinkedHashSet<>();sources.add(snapshot.loadedBarrier());sources.add(traceTerminal);Ref baseline=snapshot.sourceReadbacks().get("proc_maps");sources.add(baseline);snapshot.images().forEach(image->sources.add(image.observation()));
        Set<Long> numbers=snapshot.target()==R8Product.Target.T_LX?X64_MAP:ARM_MAP;Map<Long,Long> seen=new LinkedHashMap<>();Map<String,Ref> mapRefs=new LinkedHashMap<>();mapRefs.put(baseline.sha256(),baseline);List<Map<String,Object>> eventRows=new ArrayList<>();boolean initial=false;
        if(initialExecMaps!=null&&initialExecMaps.length>0){Ref first=mapRef(s,initialExecMaps,mapRefs,sources,snapshot.evidenceByteLimit());initial=first!=null&&initialMatches(snapshot,initialExecMaps,issues);}
        if(!initial)issues.add("Actual initial executable mappings not completely observed");
        long previous=0;for(MappingEvent event:events){boundary(deadline);if(event.ordinal()<=previous||!numbers.contains(event.number())){issues.add("Actual mapping syscall observation order or number differs");continue;}previous=event.ordinal();seen.merge(event.number(),1L,Math::addExact);
            Ref post=null;boolean returned=!event.denied();if(returned&&!event.error()){
                byte[] bytes=event.postMaps();if(bytes==null||bytes.length==0)issues.add("Successful mapping syscall lacks actual map readback at "+event.ordinal());else{post=mapRef(s,bytes,mapRefs,sources,snapshot.evidenceByteLimit());if(post==null||!mapsCovered(snapshot,bytes))issues.add("Executable mapping change lacks exact observed image at "+event.ordinal());}
            }else if(event.postMaps()!=null){post=mapRef(s,event.postMaps(),mapRefs,sources,snapshot.evidenceByteLimit());if(post==null||!mapsCovered(snapshot,event.postMaps()))issues.add("Actual mapping error/denial readback unresolved at "+event.ordinal());}
            eventRows.add(Json.obj("ordinal",Long.toString(event.ordinal()),"syscall",Long.toUnsignedString(event.number()),"arguments",Arrays.stream(event.arguments()).mapToObj(Long::toUnsignedString).toList(),"result",Long.toString(event.result()),"actual_error",event.error(),"actual_preexecution_denial",event.denied(),"actual_return_observed",returned,"actual_post_maps_ref",post==null?null:post.wire()));
        }
        Map<String,Object> population=Json.object(terminal.get("actual_syscall_population"));for(long number:numbers){long expected=population.containsKey(Long.toString(number))?R8Budget.unsigned(population.get(Long.toString(number))):0;if(expected!=seen.getOrDefault(number,0L))issues.add("Actual mapping syscall population incomplete for "+number);}
        if(!traceCoverage||!quiescent)issues.add("Actual native mapping trace lifetime is incomplete");
        boolean sharedFinalized=!snapshot.shared();if(snapshot.shared()&&sharedCallFini!=null){s.verifyControllerNativeProof(sharedCallFini);sources.add(sharedCallFini);}
        // The Linux loader tracer currently has no exact shared export/fini
        // execution observer. A retained reference alone cannot establish it.
        if(!sharedFinalized)issues.add("Actual requested shared export/finalization observation incomplete");boolean complete=issues.isEmpty();
        List<Map<String,Object>> images=snapshot.images().stream().map(ObservedImage::wire).toList();Ref eventRef=s.retainMetadata("linux-native-loader-events",body(snapshot.identity(),snapshot.process(),"kind","NATIVE_LOADER_EVENTS","complete",complete,"images",images,"actual_initial_exec_maps_ref",initialExecMaps==null?null:mapRefs.get(Archive.sha256(initialExecMaps))==null?null:mapRefs.get(Archive.sha256(initialExecMaps)).wire(),"actual_post_loader_maps_ref",baseline.wire(),"actual_trace_terminal_ref",traceTerminal.wire(),"actual_mapping_syscall_events",eventRows,"actual_trace_coverage",traceCoverage,"actual_cgroup_quiescence",quiescent,"issues",issues));sources.add(eventRef);
        Map<String,Object> fact=body(snapshot.identity(),snapshot.process(),"kind","LOADER","method","LINUX_PROC_MAPS_AND_LOADER_EVENTS","complete",complete,"all_loads_observed",complete,"initial_image_observed",initial,"loader_finalized",quiescent&&sharedFinalized,"actual_loader_events_ref",eventRef.wire(),"actual_proc_maps_ref",baseline.wire(),"images",images,"sourceRefs",wireRefs(sources),"issues",issues);
        if(snapshot.shared()){fact.put("actual_export_call_fini_ref",sharedCallFini==null?null:sharedCallFini.wire());fact.put("exact_export_calls_observed",sharedFinalized);fact.put("shared_finalization_observed",sharedFinalized);}
        return s.retainMetadata("linux-native-loader-fact",fact);
    }

    private static Ref mapRef(R8GuardSupervisor s,byte[] bytes,Map<String,Ref> known,Set<Ref> sources,long cap){if(bytes.length>cap)return null;String digest=Archive.sha256(bytes);Ref ref=known.get(digest);if(ref==null){ref=s.retainNativeWitnessBytes("linux-native-loader-map-readback","application/octet-stream",bytes);known.put(digest,ref);}sources.add(ref);return ref;}
    private static boolean initialMatches(Snapshot snapshot,byte[] raw,List<String> issues){try{List<Range> initial=maps(raw);return mapsCovered(snapshot,raw)&&snapshot.images().stream().filter(i->i.role().equals("EXECUTABLE")).anyMatch(i->initial.stream().anyMatch(r->r.executable()&&r.path().equals(i.path())&&r.key().equals(new FileKey(i.device(),i.inode()))));}catch(RuntimeException invalid){issues.add("Actual initial exec-stop maps malformed");return false;}}
    private static boolean mapsCovered(Snapshot snapshot,byte[] raw){try{for(Range r:maps(raw)){if(!r.executable()||KERNEL_CODE.contains(r.path()))continue;List<ObservedImage> candidates=snapshot.images().stream().filter(i->i.path().equals(r.path())&&new FileKey(i.device(),i.inode()).equals(r.key())).toList();if(candidates.size()!=1||!covers(candidates.get(0).ranges(),r))return false;}return true;}catch(RuntimeException invalid){return false;}}
    private static boolean covers(List<Range> actual,Range observed){BigInteger pos=observed.start();for(Range range:actual.stream().filter(Range::executable).sorted(Comparator.comparing(Range::start)).toList()){if(range.end().compareTo(pos)<=0||range.start().compareTo(pos)>0)continue;if(!range.permissions().equals(observed.permissions())||!range.offset().add(pos.subtract(range.start())).equals(observed.offset().add(pos.subtract(observed.start()))))return false;pos=range.end().min(observed.end());if(pos.equals(observed.end()))return true;}return false;}
    private static List<Range> maps(byte[] raw){List<Range> result=new ArrayList<>();BigInteger previous=BigInteger.ZERO;for(String line:utf8(raw).split("\\R")){if(line.isBlank())continue;String[] fields=line.trim().split("\\s+",6);require(fields.length>=5&&fields[0].matches("[0-9a-f]+-[0-9a-f]+")&&fields[1].matches("[r-][w-][x-][ps]")&&fields[2].matches("[0-9a-f]+")&&fields[3].matches("[0-9a-f]+:[0-9a-f]+")&&fields[4].matches("[0-9]+"),"Actual Linux maps row differs");String[] limits=fields[0].split("-"),dev=fields[3].split(":");BigInteger start=new BigInteger(limits[0],16),end=new BigInteger(limits[1],16);require(start.compareTo(previous)>=0&&end.compareTo(start)>0&&end.compareTo(ADDRESS_SPACE)<=0,"Actual Linux maps range differs");previous=end;result.add(new Range(start,end,fields[1],new BigInteger(fields[2],16),new FileKey(new BigInteger(dev[0],16).toString(16)+":"+new BigInteger(dev[1],16).toString(16),new BigInteger(fields[4]).toString()),fields.length==6?fields[5]:""));}require(!result.isEmpty(),"Actual Linux maps population empty");return List.copyOf(result);}
    private static ActualFile readFile(Path proc,FileMapping expected,List<Range> rows,long maximum,long deadline,R8SymbolJson.Checkpoint check)throws IOException{
        Path presented=Path.of(expected.path());require(presented.isAbsolute()&&presented.equals(presented.normalize()),"Actual Linux mapping path differs");Set<Path> paths=new LinkedHashSet<>();for(Path candidate:List.of(presented,proc.resolve("root").resolve(presented.toString().substring(1))))try{Path real=candidate.toRealPath();if(expected.key().equals(FileKey.read(real)))paths.add(real);}catch(IOException unavailable){/* Another namespace path may resolve the same inode. */}
        Range first=rows.stream().filter(Range::executable).findFirst().orElseThrow();Path mapped=proc.resolve("map_files").resolve(first.start().toString(16)+"-"+first.end().toString(16));try{Path real=mapped.toRealPath();if(expected.key().equals(FileKey.read(real)))paths.add(real);}catch(IOException unavailable){/* maps dev/inode and direct kernel stat remain available. */}
        require(!paths.isEmpty(),"Actual mapped ELF file inode unavailable");Path actual=paths.iterator().next();for(Path candidate:paths)require(Files.isSameFile(actual,candidate),"Actual mapped file path resolves inconsistent inode");
        var before=Files.readAttributes(actual,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);require(before.isRegularFile()&&before.fileKey()!=null&&before.size()>0&&before.size()<=maximum,"Actual mapped ELF exceeds admitted file bounds");String identity=R8FileIdentity.identity(actual);check.check();boundary(deadline);byte[] bytes=R8FileIdentity.read(actual,before.size());check.check();boundary(deadline);
        var after=Files.readAttributes(actual,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);require(before.fileKey().equals(after.fileKey())&&before.size()==after.size()&&before.lastModifiedTime().equals(after.lastModifiedTime())&&expected.key().equals(FileKey.read(actual))&&identity.equals(R8FileIdentity.identity(actual))&&bytes.length==before.size(),"Actual mapped ELF file changed during readback");return new ActualFile(actual,expected.key(),identity,before.size(),Archive.sha256(bytes),bytes);
    }
    private record Segment(BigInteger offset,BigInteger end,BigInteger virtual){}
    private static void validateElf(byte[] bytes,List<Range> ranges,R8Product.Target target,long page,R8SymbolJson.Checkpoint check){var in=new R8NativeImageReader.Bytes(bytes,check);require(in.u32(0)==0x464c457fL&&in.u8(4)==2&&in.u8(5)==1&&in.u16(18)==(target==R8Product.Target.T_LX?62:183)&&in.u16(54)==56,"Actual mapped ELF type or machine differs");long table=in.u64(32),count=in.u16(56);in.range(table,Math.multiplyExact(count,56));BigInteger p=BigInteger.valueOf(page);List<Segment> executable=new ArrayList<>();for(long i=0;i<count;i++){check.check();long at=table+i*56;if(in.u32(at)!=1||(in.u32(at+4)&1)==0)continue;long file=in.u64(at+8),virtual=in.u64(at+16),size=in.u64(at+32);if(size==0)continue;in.range(file,size);require(file%page==virtual%page,"Actual ELF executable PT_LOAD page congruence differs");BigInteger start=BigInteger.valueOf(file).divide(p).multiply(p),end=BigInteger.valueOf(file).add(BigInteger.valueOf(size)).add(p.subtract(BigInteger.ONE)).divide(p).multiply(p);executable.add(new Segment(start,end,BigInteger.valueOf(virtual).divide(p).multiply(p)));}Set<BigInteger> intersection=null;for(Range r:ranges){if(!r.executable())continue;Set<BigInteger> bias=new HashSet<>();for(Segment segment:executable)if(r.offset().compareTo(segment.offset())>=0&&r.offset().add(r.extent()).compareTo(segment.end())<=0){BigInteger address=segment.virtual().add(r.offset().subtract(segment.offset()));BigInteger candidate=r.start().subtract(address);if(candidate.signum()>=0&&candidate.mod(p).signum()==0)bias.add(candidate);}require(!bias.isEmpty(),"Actual ELF executable map has no PT_LOAD source");if(intersection==null)intersection=bias;else intersection.retainAll(bias);}require(intersection!=null&&intersection.size()==1,"Actual mapped ELF load bias differs or is ambiguous");}
    private static String utf8(byte[] raw){String value=new String(raw,StandardCharsets.UTF_8);require(Arrays.equals(raw,value.getBytes(StandardCharsets.UTF_8)),"Actual Linux map bytes are not exact UTF-8");return value;}
    private static Ref guarded(ContentRef ref){require(ref.present(),"Actual admitted native content reference unavailable");return new Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());}
    private static List<Object> wireRefs(Collection<Ref> refs){return new LinkedHashSet<>(refs).stream().map(ref->(Object)ref.wire()).toList();}
    private static Map<String,Object> body(Map<String,Object> identity,Map<String,Object> process,Object... fields){Map<String,Object> result=new LinkedHashMap<>(identity);result.put("process",process);for(int i=0;i<fields.length;i+=2)result.put((String)fields[i],fields[i+1]);return result;}
    private static void boundary(long deadline){require(System.nanoTime()<deadline,"Actual Linux image evidence observation expired");}
    private static void same(Map<String,Object> source,String key,Object expected){require(Objects.equals(source.get(key),expected),"Actual Linux native image observation differs: "+key);}
    private static void require(boolean condition,String reason){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
