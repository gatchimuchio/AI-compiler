package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import jdk.incubator.foreign.*;
import java.io.IOException;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;

/** Live Linux OS evidence sourced from the actual admitted payload root and
 * the physically pinned libc also mapped in the guarded native process. */
final class R8LinuxNativeHostWitness {
    private R8LinuxNativeHostWitness(){}
    private record FileKey(String device,String inode){
        static FileKey read(Path path)throws IOException{var a=Files.readAttributes(path,"unix:dev,ino",LinkOption.NOFOLLOW_LINKS);long dev=((Number)a.get("dev")).longValue();return new FileKey(Long.toHexString((dev>>>8&0xfffL)|(dev>>>32&0xfffff000L))+":"+Long.toHexString((dev&0xffL)|(dev>>>12&0xffffff00L)),Long.toUnsignedString(((Number)a.get("ino")).longValue()));}
    }
    private record Vma(long start,long end,String mode,String device,String inode,String path){
        boolean contains(long address,long size){return start>=0&&end>start&&address>=start&&size>0&&address<=end-size;}
        static Vma read(String row){String[] t=row.trim().split("\\s+",6),limits=t[0].split("-"),dev=t[3].split(":");return new Vma(Long.parseUnsignedLong(limits[0],16),Long.parseUnsignedLong(limits[1],16),t[1],Long.toHexString(Long.parseLong(dev[0],16))+":"+Long.toHexString(Long.parseLong(dev[1],16)),t[4],t.length==6?t[5]:"");}
    }
    private record NativeFacts(String system,String release,String build,String machine,String libc,long unameAddress,long libcVersionAddress,long versionData,String imageIdentity,FileKey key,byte[] rawUname,byte[] rawLibc,byte[] maps){}

    static Map<String,Ref> capture(R8LinuxNativeImageWitness.Snapshot image,R8LinuxStartupCoordinator.Target actual,
                                   R8HostProviders.HostFacts installed,long deadline,R8SymbolJson.Checkpoint check){
        var local=actual.local();var s=local.supervisor();var grant=local.binding().grant();var root=actual.root().birth().identity();Map<String,Ref> results=new LinkedHashMap<>();
        require(installed!=null&&image.supervisor()==s&&image.target()==grant.target()&&image.process().equals(Json.obj("pid",Long.toString(root.pid()),"generation",root.generation())),"Actual Linux host witness belongs to another admission");
        check.check();boundary(deadline);s.nativeActorAuthority().verifyNativeGate(local.binding().plan().operationId(),actual.gate().proof());
        Ref hostAdmission=null;List<Ref> osSources=new ArrayList<>();osSources.add(image.processEvidence());
        try{
            var reservation=local.heap().reservationFor(local.mapping().allocation());var admitted=s.readNativeAdmissionContent(reservation.receipt());hostAdmission=Ref.read(admitted.get("actual_host_admission_ref"));s.verifyControllerNativeProof(hostAdmission);var bootstrap=s.readNativeAdmissionContent(hostAdmission);same(bootstrap,"kind","ACTUAL_NATIVE_BOOTSTRAP_HOST_ADMISSION");same(bootstrap,"identity",local.binding().plan().identity());same(bootstrap,"lease_id",local.lease().leaseId());
            var actualHost=Json.object(bootstrap.get("actual_host_facts"));same(actualHost,"actual_os_build",installed.actualOsBuild());same(actualHost,"os_version",installed.osVersion());same(actualHost,"sdk_identity",installed.sdkIdentity());same(actualHost,"supervisor_vendor",installed.supervisorVendor());same(actualHost,"supervisor_version",installed.supervisorVersion());same(actualHost,"native_architecture",installed.nativeArchitecture().name());same(actualHost,"control_architecture",installed.controlArchitecture().name());osSources.add(hostAdmission);
            require(installed.osVersion().equals(System.getProperty("os.version"))&&installed.supervisorVendor().equals(System.getProperty("java.vendor"))&&installed.supervisorVersion().equals(Runtime.version().toString()),"Actual installed Linux host facts changed");
            var payload=s.readNativeAdmissionContent(local.binding().plan().payload());String hostId=Json.text(Json.object(payload.get("host_profile")).get("id"));same(Json.object(payload.get("host_profile")),"id",grant.host().id);
            var runner=s.readNativeAdmissionContent(guarded(ContentRef.read(payload.get("runner_ref"))));Ref provider=guarded(ContentRef.read(runner.get("actual_provider_profile_ref")));s.verifyNativeAdmissionReference(provider);var providerRow=s.readNativeAdmissionContent(provider);same(providerRow,"host_id",hostId);same(providerRow,"actual_os_build",installed.actualOsBuild());same(providerRow,"architecture",installed.nativeArchitecture().name());
            long cap=Math.min(grant.profile().cap("per_file_bytes"),Integer.MAX_VALUE-8L);Path proc=Path.of("/proc",Long.toString(root.pid())),physicalRoot=proc.resolve("root").toRealPath();
            // A minimal approved isolation root may omit distribution identification files.
            // In that case observe the actual host distribution, then verify the same kernel and pinned libc in the payload below.
            boolean hostRelease=Files.notExists(physicalRoot.resolve("etc/os-release"),LinkOption.NOFOLLOW_LINKS)&&Files.notExists(physicalRoot.resolve("usr/lib/os-release"),LinkOption.NOFOLLOW_LINKS);
            Path releaseRoot=hostRelease?Path.of("/").toRealPath():physicalRoot,releasePath=osRelease(releaseRoot);
            var releaseBefore=Files.readAttributes(releasePath,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);String releaseIdentity=R8FileIdentity.identity(releasePath);byte[] release=bounded(releasePath,cap,deadline);var releaseAfter=Files.readAttributes(releasePath,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);Map<String,String> distribution=release(release);
            require(physicalRoot.equals(proc.resolve("root").toRealPath())&&releasePath.equals(osRelease(releaseRoot))&&(!hostRelease||(Files.notExists(physicalRoot.resolve("etc/os-release"),LinkOption.NOFOLLOW_LINKS)&&Files.notExists(physicalRoot.resolve("usr/lib/os-release"),LinkOption.NOFOLLOW_LINKS)))&&releaseIdentity.equals(R8FileIdentity.identity(releasePath))&&releaseBefore.size()==release.length&&releaseBefore.size()==releaseAfter.size()&&releaseBefore.lastModifiedTime().equals(releaseAfter.lastModifiedTime()),"Actual native OS release root or file changed");
            NativeFacts nativeFacts=nativeFacts(actual,image,cap,deadline,check);String kernel=exactText(s.readNativeAdmissionBytes(image.sourceReadbacks().get("kernel_release"))).strip();require(kernel.equals(nativeFacts.release())&&kernel.equals(installed.osVersion())&&"Linux".equals(nativeFacts.system()),"Actual uname and payload kernel release differ");
            String expectedMachine=switch(grant.target()){case T_LX->"x86_64";case T_LA->"aarch64";case T_LR->"riscv64";default->throw new IllegalArgumentException("Actual Linux target required");};require(expectedMachine.equals(nativeFacts.machine())&&installed.nativeArchitecture().name().equals(expectedMachine.toUpperCase(Locale.ROOT)),"Actual Linux uname machine differs from installed target");
            String distributionId=Objects.requireNonNull(distribution.get("ID")),distributionVersion=Objects.requireNonNull(distribution.get("VERSION_ID"));require(distributionId.matches("[a-z0-9._-]+")&&distributionVersion.matches("[0-9]+(?:\\.[0-9]+)*"),"Actual payload distribution release fields differ");
            Ref osRelease=s.retainNativeWitnessBytes("linux-native-payload-os-release","application/octet-stream",release),uname=s.retainNativeWitnessBytes("linux-native-uname","application/octet-stream",nativeFacts.rawUname()),rawVersion=s.retainNativeWitnessBytes("linux-native-glibc-version","application/octet-stream",nativeFacts.rawLibc()),libcMaps=s.retainNativeWitnessBytes("linux-native-proven-libc-maps","application/octet-stream",nativeFacts.maps());
            osSources.add(osRelease);osSources.add(uname);osSources.add(rawVersion);osSources.add(libcMaps);osSources.add(image.sourceReadbacks().get("kernel_release"));
            var libc=local.plan().libc();Ref nativeSource=s.retainMetadata("linux-native-os-instrument",body(image,"kind","ACTUAL_LINUX_NATIVE_OS_INSTRUMENT","actual_os_release_ref",osRelease.wire(),"actual_os_release_path",releasePath.toString(),"actual_uname_ref",uname.wire(),"actual_kernel_release_ref",image.sourceReadbacks().get("kernel_release").wire(),"actual_kernel_build_version",nativeFacts.build(),"actual_glibc_version_ref",rawVersion.wire(),"actual_libc_mappings_ref",libcMaps.wire(),"actual_libc_pin",libc.ref("actual-libc"),"actual_libc_file_identity",nativeFacts.imageIdentity(),"actual_libc_device",nativeFacts.key().device(),"actual_libc_inode",nativeFacts.key().inode(),"actual_uname_address",Long.toString(nativeFacts.unameAddress()),"actual_glibc_version_address",Long.toString(nativeFacts.libcVersionAddress()),"actual_glibc_version_data",Long.toString(nativeFacts.versionData()),"actual_same_mapped_libc_verified",true));osSources.add(nativeSource);
            Ref host=s.retainMetadata("linux-native-installed-host-facts",body(image,"kind","ACTUAL_LINUX_INSTALLED_HOST_FACTS","host_profile_id",hostId,"actual_os_build",installed.actualOsBuild(),"os_version",kernel,"sdk_identity",installed.sdkIdentity(),"actual_approved_host_admission_ref",hostAdmission.wire(),"actual_provider_profile_ref",provider.wire(),"actual_os_instrument_ref",nativeSource.wire(),"actual_kernel_build_version",nativeFacts.build(),"complete",true));osSources.add(host);
            var floor=Json.object(R8Product.current().target(grant.target()).definition().get("os_min_version"));boolean rv64=grant.target()==R8Product.Target.T_LR;boolean complete=(rv64?"debian".equals(distributionId)&&atLeast(distributionVersion,"13"):"ubuntu".equals(distributionId)&&atLeast(distributionVersion,"24.04"))&&atLeast(kernel,Json.text(floor.get("kernel_floor")))&&atLeast(nativeFacts.libc(),Json.text(floor.get("libc_floor")));
            Ref os=s.retainMetadata("linux-native-os-fact",body(image,"kind","OS","complete",complete,"method","LINUX_UNAME_OS_RELEASE_GLIBC","os",R8Product.current().target(grant.target()).os(),"host_profile_id",hostId,"actual_os_build",installed.actualOsBuild(),"os_version",kernel,"sdk_identity",installed.sdkIdentity(),"distribution",distributionId,"distribution_version",distributionVersion,"kernel_version",kernel,"libc","glibc","libc_version",nativeFacts.libc(),"actual_os_release_scope",hostRelease?"PHYSICAL_HOST_DISTRIBUTION_WITH_VERIFIED_PAYLOAD_KERNEL_LIBC":"STOPPED_PAYLOAD_ROOT","host_facts_ref",host.wire(),"sourceRefs",refs(osSources)));results.put("os",os);
        }catch(IOException|RuntimeException|LinkageError missing){
            // Preserve the actual raw inputs already in protected custody; a
            // missing qualified instrument never becomes an observed OS match.
            results.put("os",s.retainMetadata("linux-native-os-incomplete",body(image,"kind","OS","complete",false,"method","LINUX_UNAME_OS_RELEASE_GLIBC","sourceRefs",refs(osSources),"reason","Actual installed host, target OS release or same-mapped glibc observation incomplete")));
        }
        check.check();boundary(deadline);List<Ref> cpuSources=new ArrayList<>(List.of(image.processEvidence(),image.sourceReadbacks().get("proc_status"),image.sourceReadbacks().get("cpuinfo")));if(hostAdmission!=null)cpuSources.add(hostAdmission);
        String status=exactText(s.readNativeAdmissionBytes(image.sourceReadbacks().get("proc_status")));String eligible=status.lines().filter(row->row.startsWith("Cpus_allowed_list:")).map(row->row.substring(row.indexOf(':')+1).strip()).findFirst().orElse("");
        // These kernel data are useful actual observations, but the adopted
        // per-CPU CPUID/OS-enabled or physical-execution instrument is absent.
        Map<String,Object> cpu=body(image,"kind","CPU","complete",false,"method","LINUX_PROC_CPUINFO_AND_PROCESS_AFFINITY","architecture",R8Product.current().target(grant.target()).architecture(),"actual_scheduler_eligible_cpu_list",eligible,"actual_cpuinfo_ref",image.sourceReadbacks().get("cpuinfo").wire(),"actual_proc_status_ref",image.sourceReadbacks().get("proc_status").wire(),"physical_execution_proved",false,"translation_state","UNKNOWN","reason","Actual adopted all-eligible-CPU feature and physical execution instrument unavailable");
        if(grant.target()==R8Product.Target.T_LA){
            try{byte[] aux=bounded(Path.of("/proc",Long.toString(root.pid()),"auxv"),Math.min(grant.profile().cap("per_file_bytes"),Integer.MAX_VALUE-8L),deadline);var initial=s.readNativeAdmissionContent(actual.initialStack().evidence());same(initial,"actual_auxv_sha256",Archive.sha256(aux));require(aux.length>0&&aux.length%16==0,"Actual AArch64 auxiliary-vector geometry differs");ByteBuffer words=ByteBuffer.wrap(aux).order(ByteOrder.LITTLE_ENDIAN);Map<Long,Long> values=new LinkedHashMap<>();boolean ended=false;while(words.remaining()>=16){long key=words.getLong(),value=words.getLong();if(key==0){require(value==0&&words.remaining()==0,"Actual AArch64 auxiliary-vector terminator differs");ended=true;break;}require(values.putIfAbsent(key,value)==null,"Actual AArch64 auxiliary-vector key repeated");}require(ended&&values.containsKey(16L),"Actual AArch64 HWCAP not established");Ref raw=s.retainNativeWitnessBytes("linux-native-aarch64-auxv","application/octet-stream",aux);cpuSources.add(raw);cpuSources.add(actual.initialStack().evidence());cpu.put("method","AARCH64_HWCAP_SYSTEM_FEATURES");cpu.put("actual_auxv_ref",raw.wire());cpu.put("actual_hwcap",Long.toUnsignedString(values.get(16L)));cpu.put("actual_hwcap2",values.containsKey(26L)?Long.toUnsignedString(values.get(26L)):null);}
            catch(IOException|RuntimeException unavailable){cpu.put("actual_auxv_observation","UNKNOWN");}
        }
        if(grant.target()==R8Product.Target.T_LR){
            try{
                Map<String,Object> rv=rvFeatures(image,actual,root.pid(),deadline,check,cpuSources);
                cpu.putAll(rv);
                // Kernel user-visible capabilities do not establish physical execution provenance.
                cpu.put("reason","Actual RV64 ISA features observed; independent physical execution source unavailable");
            }catch(Exception|LinkageError unavailable){cpu.put("actual_rv64_features_observation","UNKNOWN");}
        }
        cpu.put("sourceRefs",refs(cpuSources));results.put("cpu",s.retainMetadata("linux-native-cpu-incomplete",cpu));
        return Map.copyOf(results);
    }

    private static Map<String,Object> rvFeatures(R8LinuxNativeImageWitness.Snapshot image,R8LinuxStartupCoordinator.Target actual,long pid,long deadline,R8SymbolJson.Checkpoint check,List<Ref> sources)throws Exception{
        var s=actual.local().supervisor();var grant=actual.local().binding().grant();check.check();boundary(deadline);
        byte[] aux=bounded(Path.of("/proc",Long.toString(pid),"auxv"),Math.min(grant.profile().cap("per_file_bytes"),Integer.MAX_VALUE-8L),deadline);
        same(s.readNativeAdmissionContent(actual.initialStack().evidence()),"actual_auxv_sha256",Archive.sha256(aux));
        require(aux.length>0&&aux.length%16==0,"Actual RV64 auxiliary-vector extent differs");Map<Long,Long> auxWords=new LinkedHashMap<>();ByteBuffer data=ByteBuffer.wrap(aux).order(ByteOrder.LITTLE_ENDIAN);boolean ended=false;
        while(data.remaining()>=16){long key=data.getLong(),value=data.getLong();if(key==0){require(value==0&&!data.hasRemaining(),"Actual RV64 auxiliary-vector terminal differs");ended=true;break;}require(auxWords.putIfAbsent(key,value)==null,"Actual RV64 auxiliary-vector key repeated");}
        require(ended&&auxWords.containsKey(16L),"Actual RV64 HWCAP unavailable");long hwcap=auxWords.get(16L),mask=0;for(char extension:"IMAFDC".toCharArray())mask|=1L<<(extension-'A');require((hwcap&mask)==mask,"Actual RV64 HWCAP baseline unavailable");
        byte[] affinity=R8LinuxClock.cpuAffinity(Math.toIntExact(pid));BitSet eligible=BitSet.valueOf(affinity);require(!eligible.isEmpty()&&eligible.cardinality()<=grant.profile().cap("record_count"),"Actual RV64 eligible CPU population exceeds allowance");
        byte[] probe=R8LinuxClock.rvHardwareQuery(affinity);ByteBuffer words=ByteBuffer.wrap(probe).order(ByteOrder.LITTLE_ENDIAN);long base=words.getLong(3*16+8),ext=words.getLong(4*16+8);require((base&1)==1&&(ext&3)==3,"Actual RV64 kernel hwprobe IMA/FD/C intersection differs");
        // Kernel hwprobe v6.12 exposes IMA/FD/C; proc ISA strings supply the
        // separately named Zicsr and Zifencei for every eligible processor.
        Map<Integer,String> isa=new TreeMap<>();String cpuInfo=exactText(s.readNativeAdmissionBytes(image.sourceReadbacks().get("cpuinfo")));
        Integer cpu=null;for(String line:cpuInfo.lines().toList()){
            int at=line.indexOf(':');if(at<0)continue;String key=line.substring(0,at).strip(),value=line.substring(at+1).strip();
            if(key.equals("processor"))cpu=Integer.valueOf(value);else if(key.equals("isa")&&cpu!=null)require(isa.putIfAbsent(cpu,value)==null,"Actual RV64 per-CPU ISA field repeated");
        }
        for(int id=eligible.nextSetBit(0);id>=0;id=eligible.nextSetBit(id+1)){
            String observed=isa.get(id);require(observed!=null&&observed.startsWith("rv64")&&Arrays.asList(observed.split("_")).containsAll(List.of("zicsr","zifencei")),"Actual RV64 Zicsr/Zifencei ISA extension evidence unavailable for CPU "+id);
        }
        check.check();boundary(deadline);require(Arrays.equals(affinity,R8LinuxClock.cpuAffinity(Math.toIntExact(pid))),"Actual native RV64 eligible CPU mask changed");
        Ref rawAux=s.retainNativeWitnessBytes("linux-native-rv64-auxv","application/octet-stream",aux),rawAffinity=s.retainNativeWitnessBytes("linux-native-rv64-affinity","application/octet-stream",affinity),rawProbe=s.retainNativeWitnessBytes("linux-native-rv64-hwprobe","application/octet-stream",probe);
        sources.addAll(List.of(rawAux,rawAffinity,rawProbe,actual.initialStack().evidence()));
        return Json.obj("method","RISCV_HWPROBE_AUXV","process_architecture","riscv64","actual_auxv_ref",rawAux.wire(),"actual_hwcap",Long.toUnsignedString(hwcap),"actual_hwprobe_ref",rawProbe.wire(),"actual_affinity_ref",rawAffinity.wire(),"actual_hwprobe_base",Long.toUnsignedString(base),"actual_hwprobe_extension0",Long.toUnsignedString(ext),"eligible_cpu_ids",eligible.stream().mapToObj(String::valueOf).toList(),"isa_features",List.of("RV64I","M","A","F","D","C","Zicsr","Zifencei"),"actual_rv64_features_observation","OBSERVED");
    }

    private static NativeFacts nativeFacts(R8LinuxStartupCoordinator.Target actual,R8LinuxNativeImageWitness.Snapshot image,long cap,long deadline,R8SymbolJson.Checkpoint check)throws IOException{
        var libc=actual.local().plan().libc();Path file=libc.path();require(file.equals(file.toRealPath())&&libc.sizeBytes()>0&&libc.sizeBytes()<=cap,"Actual pinned Linux libc unavailable");String identity=R8FileIdentity.identity(file);FileKey key=FileKey.read(file);byte[] actualBytes=R8FileIdentity.read(file,libc.sizeBytes());require(actualBytes.length==libc.sizeBytes()&&Archive.sha256(actualBytes).equals(libc.sha256()),"Actual pinned Linux libc hash differs");
        long selected=image.images().stream().filter(v->v.ref().sha256().equals(libc.sha256())&&v.ref().sizeBytes()==libc.sizeBytes()&&v.device().equals(key.device())&&v.inode().equals(key.inode())&&v.fileIdentity().equals(identity)).count();require(selected==1,"Actual payload libc does not bind identical physical pinned image");
        byte[] maps=bounded(Path.of("/proc/self/maps"),cap,deadline);List<Vma> rows=exactText(maps).lines().filter(line->!line.isBlank()).map(Vma::read).toList();CLinker linker=CLinker.getInstance();MemoryAddress uname=CLinker.systemLookup().lookup("uname").orElseThrow(),version=CLinker.systemLookup().lookup("gnu_get_libc_version").orElseThrow();require(mapped(rows,key,file,uname.toRawLongValue(),1,true)&&mapped(rows,key,file,version.toRawLongValue(),1,true),"Actual OS instrument entry points outside same pinned libc mapping");
        MethodHandle queryUname=linker.downcallHandle(uname,MethodType.methodType(int.class,MemoryAddress.class),FunctionDescriptor.of(CLinker.C_INT,CLinker.C_POINTER));MethodHandle queryVersion=linker.downcallHandle(version,MethodType.methodType(MemoryAddress.class),FunctionDescriptor.of(CLinker.C_POINTER));
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            check.check();boundary(deadline);MemorySegment uts=MemorySegment.allocateNative(390,1,scope);uts.fill((byte)0);int rc;MemoryAddress data;try{rc=(int)queryUname.invokeExact(uts.address());data=(MemoryAddress)queryVersion.invokeExact();}catch(Throwable unavailable){throw new IOException("Actual native uname/glibc call unavailable",unavailable);}
            require(rc==0&&!data.equals(MemoryAddress.NULL)&&mapped(rows,key,file,data.toRawLongValue(),64,false),"Actual uname or glibc version pointer differs");byte[] unameBytes=uts.toByteArray(),versionBytes=data.asSegment(64,scope).toByteArray();String system=cString(unameBytes,0,65),kernel=cString(unameBytes,2*65,65),build=cString(unameBytes,3*65,65),machine=cString(unameBytes,4*65,65),glibc=cString(versionBytes,0,64);require(glibc.matches("[0-9]+(?:\\.[0-9]+)+"),"Actual glibc version is malformed");
            check.check();boundary(deadline);require(identity.equals(R8FileIdentity.identity(file))&&key.equals(FileKey.read(file)),"Actual pinned libc identity changed during query");byte[] after=bounded(Path.of("/proc/self/maps"),cap,deadline);List<Vma> current=exactText(after).lines().filter(line->!line.isBlank()).map(Vma::read).toList();require(mapped(current,key,file,uname.toRawLongValue(),1,true)&&mapped(current,key,file,version.toRawLongValue(),1,true)&&mapped(current,key,file,data.toRawLongValue(),64,false),"Actual libc symbol mapping changed during query");
            // Retain only the actual NUL-terminated version string, not nearby
            // unrelated bytes in the pinned library's read-only data page.
            // Exclude unrelated node and domain names from the retained utsname
            // fields, preserving exactly the four 65-byte observed values.
            byte[] visibleUname=new byte[4*65];for(int i=0;i<4;i++)System.arraycopy(unameBytes,new int[]{0,2,3,4}[i]*65,visibleUname,i*65,65);
            require(Archive.sha256(R8FileIdentity.read(file,libc.sizeBytes())).equals(libc.sha256()),"Actual pinned libc content changed during query");return new NativeFacts(system,kernel,build,machine,glibc,uname.toRawLongValue(),version.toRawLongValue(),data.toRawLongValue(),identity,key,visibleUname,Arrays.copyOf(versionBytes,glibc.length()+1),after);
        }
    }
    private static boolean mapped(List<Vma> rows,FileKey key,Path file,long address,long bytes,boolean executable){return rows.stream().anyMatch(row->row.path().equals(file.toString())&&row.device().equals(key.device())&&row.inode().equals(key.inode())&&row.mode().startsWith("r")&&(!executable||row.mode().charAt(2)=='x')&&row.contains(address,bytes));}
    private static String cString(byte[] raw,int start,int extent){int end=start;while(end<start+extent&&raw[end]!=0)end++;require(end>start&&end<start+extent,"Actual native string is not bounded NUL-terminated");return exactText(Arrays.copyOfRange(raw,start,end));}
    private static Path osRelease(Path root)throws IOException{Path release=root.resolve("etc/os-release");if(Files.isSymbolicLink(release)){Path target=Files.readSymbolicLink(release);release=target.isAbsolute()?root.resolve(target.toString().substring(1)):release.getParent().resolve(target);}else if(!Files.exists(release,LinkOption.NOFOLLOW_LINKS))release=root.resolve("usr/lib/os-release");Path real=release.normalize().toRealPath();require(real.startsWith(root)&&Files.isRegularFile(real,LinkOption.NOFOLLOW_LINKS),"Actual payload os-release outside stopped root");return real;}
    private static Map<String,String> release(byte[] raw){Map<String,String> selected=new LinkedHashMap<>();for(String line:exactText(raw).lines().toList()){String trimmed=line.strip();if(trimmed.isEmpty()||trimmed.startsWith("#"))continue;int split=trimmed.indexOf('=');if(split<1)continue;String key=trimmed.substring(0,split);if(!Set.of("ID","VERSION_ID").contains(key))continue;String value=trimmed.substring(split+1);if(value.length()>=2&&((value.startsWith("\"")&&value.endsWith("\""))||(value.startsWith("'")&&value.endsWith("'"))))value=value.substring(1,value.length()-1);require(selected.putIfAbsent(key,value)==null,"Actual payload OS release field repeated");}return selected;}
    private static byte[] bounded(Path path,long cap,long deadline)throws IOException{boundary(deadline);try(var input=Files.newInputStream(path,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS)){byte[] raw=input.readNBytes(Math.toIntExact(cap+1));require(raw.length<=cap,"Actual Linux host instrument exceeds bound");boundary(deadline);return raw;}}
    private static boolean atLeast(String observed,String floor){String[] a=observed.split("[.-]",-1),b=floor.split("\\.");if(a.length<b.length)return false;for(int i=0;i<b.length;i++){if(!a[i].matches("[0-9]+")||!b[i].matches("[0-9]+"))return false;int cmp=new java.math.BigInteger(a[i]).compareTo(new java.math.BigInteger(b[i]));if(cmp!=0)return cmp>0;}return true;}
    private static String exactText(byte[] raw){String result=new String(raw,StandardCharsets.UTF_8);require(Arrays.equals(raw,result.getBytes(StandardCharsets.UTF_8)),"Actual Linux host source is not exact UTF-8");return result;}
    private static Ref guarded(ContentRef ref){require(ref.present(),"Actual native host evidence reference unavailable");return new Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());}
    private static Map<String,Object> body(R8LinuxNativeImageWitness.Snapshot image,Object... fields){var result=new LinkedHashMap<>(image.identity());result.put("process",image.process());for(int i=0;i<fields.length;i+=2)result.put((String)fields[i],fields[i+1]);return result;}
    private static List<Object> refs(Collection<Ref> refs){return new LinkedHashSet<>(refs).stream().map(ref->(Object)ref.wire()).toList();}
    private static void boundary(long deadline){require(System.nanoTime()<deadline,"Actual native host observation expired");}
    private static void same(Map<String,Object> source,String field,Object value){require(Objects.equals(source.get(field),value),"Actual native host observation differs: "+field);}
    private static void require(boolean condition,String reason){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
