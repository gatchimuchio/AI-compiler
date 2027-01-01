package aic;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;

/** Installed Linux linker controller. Every mutating syscall is held before
 * kernel execution and charged against its exact broker-reserved output slot.
 * The independently measured cgroup remains the process and stop authority. */
final class R8LinuxLinkMeter implements R8PosixBrokerBinding {
    private static final String PROVIDER="AIC-HOST-LINUX-CGROUP2/1";
    private static final Set<String> COUNTERS=Set.of("stdout_bytes","stderr_bytes","io_bytes","total_artifact_bytes","filesystem_write_bytes");
    private static final LinkOption NOFOLLOW=LinkOption.NOFOLLOW_LINKS;
    private final Map<String,Entry> entries=new LinkedHashMap<>();
    private record ServiceFile(R8EffectBroker.FileAllowance allowance,String initialIdentity){}
    private record Entry(R8ExecutionGuard.Spec spec,R8EffectBroker.Lease lease,Admission admission,Map<Path,Slot> slots,Map<String,ServiceFile> serviceFiles,String rootIdentity){}
    record CallbackRegion(long address,long bytes){
        CallbackRegion{if(address<=0||bytes<=0||address>Long.MAX_VALUE-bytes)throw new IllegalArgumentException("Actual service callback region extent differs");}
        boolean contains(long at,long length){return at>=address&&length>0&&length<=bytes&&at-address<=bytes-length;}
    }
    record CallbackEntry(long address,long returnAddress,long stackPointer,long context,long plan,long arguments,long result,Map<String,Object> registers){
        CallbackEntry{registers=Map.copyOf(registers);}
    }
    record CallbackResult(int status,R8GuardChannel.Ref actualTerminal){
        CallbackResult{if(status<0||status>2)throw new IllegalArgumentException("Actual private service callback status differs");Objects.requireNonNull(actualTerminal);}
    }
    interface CallbackAccess{
        byte[] read(long address,int bytes)throws IOException;
        void compareAndWrite(long address,byte[] expected,byte[] update)throws IOException;
        String maps()throws IOException;
        default void writeCountedPrefix(R8LinuxServiceCallback.CountedBuffer buffer,byte[] prefix)throws IOException{throw new IOException("Actual counted buffer publication unavailable");}
        default Map<String,Long> countedOtherCounters()throws IOException{throw new IOException("Actual counted service counter observation unavailable");}
        default void writeDiagnosticStorage(R8GuardChannel.Ref proof,long at,byte[] expected,byte[] update)throws IOException{throw new IOException("Actual diagnostic backing publication unavailable");}
        default void writeTerminalStorage(R8GuardChannel.Ref proof,long at,byte[] expected,byte[] update)throws IOException{throw new IOException("Actual terminal backing publication unavailable");}
    }
    @FunctionalInterface interface CallbackHandler{CallbackResult invoke(CallbackEntry actual,CallbackAccess memory)throws IOException;}
    record ServiceCallback(String symbol,long address,byte[] original,String mapping,List<CallbackRegion> writable,Set<String> effects,CallbackHandler handler){
        ServiceCallback{Objects.requireNonNull(symbol);Objects.requireNonNull(mapping);Objects.requireNonNull(handler);original=original.clone();writable=List.copyOf(writable);effects=Set.copyOf(effects);}
        @Override public byte[] original(){return original.clone();}
    }
    record NativeCallPlan(R8GuardChannel.Ref abiPlan,R8GuardChannel.Ref callerImage,R8GuardChannel.Ref targetImage,
                          R8GuardChannel.Ref exportRef,R8GuardChannel.Ref contribution,String exportName,String beforeSymbol,String afterSymbol,
                          long callAddress,long continuation,long branchTarget,long exportAddress,byte[] callCode,byte[] afterCode,byte[] targetCode,
                          String callerMapping,String targetMapping,String branchMapping,long stackBytes,Map<String,Object> admitted){
        NativeCallPlan{callCode=callCode.clone();afterCode=afterCode.clone();targetCode=targetCode.clone();admitted=Map.copyOf(admitted);}
        @Override public byte[] callCode(){return callCode.clone();}@Override public byte[] afterCode(){return afterCode.clone();}@Override public byte[] targetCode(){return targetCode.clone();}
    }
    record FiniEntry(String role,String arrayIndex,long virtualEntry,long address,byte[] original,String mapping){
        FiniEntry{original=original.clone();}
        @Override public byte[] original(){return original.clone();}
        Map<String,Object> wire(){return Json.obj("role",role,"array_index",arrayIndex,"virtual_entry",Long.toString(virtualEntry),"actual_address",Long.toString(address),"actual_mapping",mapping,"actual_instruction_sha256",Archive.sha256(original));}
    }
    record SharedFiniPlan(R8GuardChannel.Ref image,R8GuardChannel.Ref callInstallation,long bias,long dynamicAddress,R8GuardChannel.Ref dynamicReadback,long arrayAddress,R8GuardChannel.Ref arrayReadback,List<FiniEntry> entries){
        SharedFiniPlan{entries=List.copyOf(entries);}
    }
    private static final class Slot {
        final R8NativeProcessBrokerProvider.Output bounds;final Path path;
        String identity;long created,operations,written;
        Slot(R8NativeProcessBrokerProvider.Output bounds,Path path){this.bounds=bounds;this.path=path;}
    }
    private static R8ExecutionGuard.GuardFailure blocked(String text){return new R8ExecutionGuard.GuardFailure("E_GUARD_BLOCKED",text,false);}
    private static R8ExecutionGuard.GuardFailure unknown(String text){return new R8ExecutionGuard.GuardFailure("E_GUARD_UNKNOWN",text,true);}
    private static void need(boolean value,String detail)throws IOException{if(!value)throw new IOException(detail);}
    private static String text(Path file)throws IOException{try(InputStream input=Files.newInputStream(file)){byte[] bytes=input.readNBytes(65537);need(bytes.length<=65536,"Actual kernel metadata exceeds bound");return new String(bytes,StandardCharsets.UTF_8).strip();}}
    private static boolean absent(Path file)throws IOException{try{Files.readAttributes(file,BasicFileAttributes.class,NOFOLLOW);return false;}catch(java.nio.file.NoSuchFileException absent){return true;}}
    private static String field(Path file,String prefix)throws IOException{return text(file).lines().filter(row->row.startsWith(prefix)).findFirst().orElseThrow(()->new IOException("Actual kernel field absent: "+prefix)).substring(prefix.length()).strip();}
    @Override public synchronized Admission preflight(R8ExecutionGuard.Spec spec,String provider)throws R8ExecutionGuard.GuardFailure{
        try{
            boolean nativeRoot=spec.domain()==R8ExecutionGuard.Domain.NATIVE;
            need(PROVIDER.equals(provider)&&PROVIDER.equals(spec.control().get("providerId"))&&(nativeRoot?Set.of("EXECUTE","VERIFY").contains(spec.control().get("action")):spec.domain()==R8ExecutionGuard.Domain.COMPILER&&"LINK".equals(spec.control().get("action"))),"Installed Linux physical syscall operation differs");
            need(spec.control().get("actualNativeEffectLease") instanceof R8EffectBroker.Lease&&spec.control().get("actualNativeOutputSlots") instanceof List<?> &&spec.control().get("actualActorAuthority") instanceof R8ProtectedActorAuthority,"Actual native lease, rooted slots and actor authority unavailable");
            R8EffectBroker.Lease lease=(R8EffectBroker.Lease)spec.control().get("actualNativeEffectLease");
            Set<String> reservedCounters=new HashSet<>(lease.reservation.counters().keySet());if(lease.reservation.managed()!=null)reservedCounters.addAll(lease.reservation.managed().cumulativeFields());
            Set<String> effects=lease.reservation.effects().keySet().stream().map(R8EffectBroker.EffectKey::effectId).collect(java.util.stream.Collectors.toUnmodifiableSet());
            need(spec.allowedEffects().equals(effects)&&(nativeRoot?lease.reservation.effects().keySet().stream().allMatch(e->Set.of("io.stream.seek","io.file.open","file.identity.observe","io.file.delete","io.handle.close","io.stream.read","io.stream.write","io.stream.flush").contains(e.serviceId())):effects.isEmpty()),"Actual native service provider population differs from the protected effect lease");
            need((nativeRoot?Set.of(R8EffectBroker.Operation.EXECUTE,R8EffectBroker.Operation.VERIFY).contains(lease.plan.operation())&&lease.reservation.managed() instanceof R8ProtectedNativeManagedPlan actual&&actual.supportsLinuxStartup():lease.plan.operation()==R8EffectBroker.Operation.LINK&&lease.reservation.managed()==null)&&spec.operationId().equals(lease.plan.operationId())&&spec.runId().equals(lease.plan.identity().get("run_id"))&&lease.id.equals(spec.control().get("effectLeaseId"))&&(nativeRoot?reservedCounters.containsAll(COUNTERS):COUNTERS.equals(reservedCounters)),"Actual native lease, protected runtime or counter population differs");
            need(spec.control().get("linuxPrivilegeScopeSha256") instanceof String hash&&hash.matches("[0-9a-f]{64}")&&spec.control().get("hostControlApprovalSource") instanceof String source&&!source.isBlank(),"Independently approved Linux privilege/control source unavailable");
            String caps=field(Path.of("/proc/self/status"),"CapEff:");need(new java.math.BigInteger(caps,16).testBit(19),"Actual approved supervisor CAP_SYS_PTRACE unavailable");
            R8LinuxSyscallTrace.available();int arch=R8LinuxSyscallTrace.auditArchitecture();
            R8Policy.Grant grant=(R8Policy.Grant)spec.control().get("grant");grant.require(R8Policy.Action.valueOf((String)spec.control().get("action")));
        need(effects.isEmpty()||Set.of(R8Product.Target.T_LX,R8Product.Target.T_LA,R8Product.Target.T_LR).contains(grant.target()),"Actual service controller not installed for this Linux target");
            for(var effect:lease.reservation.effects().keySet())grant.requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());
            Path root=spec.approvedRoot();grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,root,true);need(root.equals(root.toRealPath()),"Actual private linker root redirected");
            Entry prior=entries.get(spec.operationId());if(prior!=null){need(prior.spec()==spec&&prior.lease()==lease,"Repeated Linux trace scope differs");return prior.admission();}
            Map<Path,Slot> slots=new LinkedHashMap<>();Set<String> names=new HashSet<>();
            for(Object value:(List<?>)spec.control().get("actualNativeOutputSlots")){
                need(value instanceof R8NativeProcessBrokerProvider.Output,"Actual native output slot type differs");var out=(R8NativeProcessBrokerProvider.Output)value;Path path=root.resolve(out.slot()).normalize();
                need(path.getParent().equals(root)&&path.getFileName().toString().equals(out.slot())&&absent(path)&&names.add(out.slot()),"Actual LINK slot is not fresh, unique and rooted");
                var allowance=lease.reservation.files().stream().filter(f->f.slotId().equals(out.slot())).findFirst().orElseThrow(()->new IOException("Actual output file reservation missing"));
                grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,path,false);need(allowance.path().equals(path)&&allowance.writeSlot()&&!allowance.existing()&&allowance.maximumEntries()>=out.entries(),"Actual output slot differs from the common reservation");slots.put(path,new Slot(out,path));
            }
            need(slots.containsKey(spec.stdout())&&slots.containsKey(spec.stderr())&&!spec.stdout().equals(spec.stderr()),"Actual stream and write closure population differs");
            Map<String,ServiceFile> serviceFiles=new LinkedHashMap<>();Set<Path> paths=new HashSet<>();
            boolean openAllowed=nativeRoot&&lease.reservation.effects().keySet().stream().anyMatch(e->Set.of("io.file.open","file.identity.observe","io.file.delete").contains(e.serviceId()));
            for(var close:lease.reservation.effects().keySet())if(Set.of("io.handle.close","io.stream.read","io.stream.write","io.stream.flush").contains(close.serviceId()))
                need(close.resourceId()!=null&&lease.reservation.effects().keySet().stream().anyMatch(open->"io.file.open".equals(open.serviceId())&&close.resourceId().equals(open.resourceId())),"Actual handle-close lease lacks a file-open resource authority");
            for(var allowance:lease.reservation.files()){
                need(paths.add(allowance.path()),"Actual rooted file path is reserved more than once");
                if(slots.containsKey(allowance.path())){need(slots.get(allowance.path()).bounds.slot().equals(allowance.slotId()),"Actual ptrace output and lease file identity differ");continue;}
                need(openAllowed&&!allowance.path().startsWith(root)&&!root.startsWith(allowance.path())&&names.add(allowance.slotId()),"Actual service file allowance overlaps the evidence namespace or lacks admitted file service");
                need(!allowance.writeSlot(),"Actual service file slot must carry typed service receipts");
                grant.requireRoot(allowance.access(),allowance.path(),allowance.existing());
                String initial=null;
                if(allowance.existing()){
                    var attributes=Files.readAttributes(allowance.path(),BasicFileAttributes.class,NOFOLLOW);
                    need(attributes.isRegularFile()&&!attributes.isOther()&&!attributes.isSymbolicLink()&&allowance.path().equals(allowance.path().toRealPath()),"Actual existing service file is not the exact rooted regular file");
                    initial=R8Policy.stableFileIdentity(allowance.path());
                }else need(absent(allowance.path()),"Actual reserved fresh service file already exists");
                need(serviceFiles.putIfAbsent(allowance.slotId(),new ServiceFile(allowance,initial))==null,"Actual service file allowance repeated");
            }
            need(lease.reservation.files().size()==slots.size()+serviceFiles.size()&&(!openAllowed||!serviceFiles.isEmpty()),"Actual complete distinct file-service and ptrace allowance population differs");
            Admission admission=new Admission(spec.runId(),spec.operationId(),provider,effects,Json.obj("kind","ACTUAL_LINUX_LINK_SYSCALL_CONTROL_PREFLIGHT","approved_privilege_scope_sha256",spec.control().get("linuxPrivilegeScopeSha256"),"actual_supervisor_cap_eff",caps,"audit_arch",Integer.toUnsignedString(arch),"actual_lease_id",lease.id,"exact_output_slots",slots.values().stream().map(slot->slot.bounds.slot()).sorted().toList(),"exact_service_file_slots",serviceFiles.keySet().stream().sorted().toList(),"trace_arm_required_before_exec",true));
            entries.put(spec.operationId(),new Entry(spec,lease,admission,Map.copyOf(slots),Map.copyOf(serviceFiles),R8FileIdentity.identity(root)));return admission;
        }catch(IOException|RuntimeException|LinkageError failure){throw blocked(String.valueOf(failure.getMessage()));}
    }
    @Override public Armed arm(Admission admission,Domain domain)throws R8ExecutionGuard.GuardFailure{throw blocked("Exact observed Linux bootstrap exec-caller identity required before physical trace arm");}
    synchronized Meter armAtGate(Admission admission,Domain domain,long pid,long tid,String generation)throws R8ExecutionGuard.GuardFailure{
        Entry entry=entries.get(admission.operationId());if(entry==null||entry.admission()!=admission||!entry.spec().runId().equals(domain.runId())||!entry.spec().operationId().equals(domain.operationId())||!PROVIDER.equals(domain.providerId())||!entry.spec().approvedRoot().equals(domain.approvedRoot()))throw blocked("Actual Linux trace gate domain differs");
        try{
            Meter meter=new Meter(entry,domain,Math.toIntExact(pid),Math.toIntExact(tid),generation);meter.attach();return meter;
        }catch(IOException|RuntimeException failure){throw blocked("Actual Linux trace gate arm failed: "+failure.getMessage());}
    }

    /** The trace relationship is owned by one real supervisor thread. Its kernel
     * EXITKILL flag closes payload access if that owner exits unexpectedly. */
    static final class Meter implements Armed {
        private final Entry entry;private final Domain domain;private final int pid,caller;private final String generation;private final Path leaf,proc;
        private final Object leafKey;private final R8Product.Target nativeTarget;private final boolean x64,rv64;private final long deadline;
        private final CompletableFuture<Map<String,Object>> attached=new CompletableFuture<>(),exec=new CompletableFuture<>();
        private final CompletableFuture<Void> done=new CompletableFuture<>();private final Map<String,Long> calls=new TreeMap<>();
        private volatile boolean closed,denied,complete;private volatile String reason;private long entered,returned;private Pending pending;
        private final BlockingQueue<GateRequest<?>> gateRequests=new LinkedBlockingQueue<>();private final CompletableFuture<Void> nativeResume=new CompletableFuture<>();private volatile boolean nativeReleased;private volatile Map<String,Object> exitObservation;
        private Map<String,Object> loaderBarrier;private long lastStartupSample;private int publishedLoaderAnchors;private boolean callbackInstallationsObserved;
        private final List<Map<String,Object>> loaderSamples=new ArrayList<>();
        private final Map<Long,ServiceCallback> serviceCallbacks=new LinkedHashMap<>();
        private R8LinuxServiceEffects serviceBackend;
        private List<R8GuardChannel.Ref> serviceInitialIssues=List.of();
        private record IssuedFileRoot(Path path,String identity){}
        private final Map<String,IssuedFileRoot> serviceFileRoots=new LinkedHashMap<>();
        private boolean initialOpenAuthority;
        private final List<R8GuardChannel.Ref> callbackObservations=new ArrayList<>();
        private NativeCallPlan nativeCall;private R8GuardChannel.Ref nativeCallInstallation,exportEntry;
        private final Map<Long,R8LinuxSyscallTrace.Breakpoint> nativeCallBreakpoints=new LinkedHashMap<>();
        private R8LinuxNativeCallSnapshot callBefore,callAfter;
        private R8LinuxStartupCallWitness executableStartup;private R8LinuxSyscallTrace.Breakpoint startupMainTrap,startupMainReturnTrap;private String startupMainReturnMapping;
        private R8LinuxPublicCopyGrants.Prepared publicCopyGrants;private R8GuardChannel.Ref copyAdmission,copyRetirement;
        private SharedFiniPlan sharedFini;private R8GuardChannel.Ref sharedFiniInstallation;
        private final List<Map<String,Object>> sharedFiniObservations=new ArrayList<>();
        private final Map<Long,R8LinuxSyscallTrace.Breakpoint> finiBreakpoints=new LinkedHashMap<>();
        private record ActiveFini(int index,long returnAddress,long callerStack,String returnMapping,R8GuardChannel.Ref entry,R8LinuxSyscallTrace.Breakpoint continuation){}
        private ActiveFini activeFini;private long traceStopOrdinal;
        private R8LinuxNativeImageWitness.Snapshot imageWitness;
        private Map<String,R8GuardChannel.Ref> hostWitnesses=Map.of();
        private byte[] initialExecMaps;
        private R8LinuxSyscallTrace.Syscall mappingPending;private long mappingOrdinal,mappingBytes;private boolean mappingCoverage=true;
        private final List<R8LinuxNativeImageWitness.MappingEvent> mappingEvents=new ArrayList<>();
        private record GateRequest<T>(Callable<T> action,CompletableFuture<T> result){void perform(){try{result.complete(action.call());}catch(Exception|LinkageError failure){result.completeExceptionally(failure);}}}
        private record Pending(String kind,Slot slot,long maximum,boolean existing,long beforeExtent,long expectedExtent){}
        Meter(Entry entry,Domain domain,int pid,int caller,String generation)throws IOException{
            this.entry=entry;this.domain=domain;this.pid=pid;this.caller=caller;this.generation=generation;proc=Path.of("/proc",Integer.toString(pid));
            int split=domain.identity().indexOf(':');need(split>0,"Actual Linux cgroup identity missing");leaf=Path.of(domain.identity().substring(split+1));
            Path parent=Path.of((String)entry.spec().control().get("cgroupParent"));need(leaf.isAbsolute()&&leaf.getParent().equals(parent)&&leaf.equals(leaf.toRealPath()),"Actual scoped linker cgroup differs");
            leafKey=Files.readAttributes(leaf,BasicFileAttributes.class,NOFOLLOW).fileKey();need(leafKey!=null&&text(leaf.resolve("cgroup.procs")).equals(Integer.toString(pid)),"Actual linker gate is not the sole cgroup process");
            nativeTarget=switch(R8LinuxSyscallTrace.auditArchitecture()){case R8LinuxSyscallTrace.AUDIT_X64->R8Product.Target.T_LX;case R8LinuxSyscallTrace.AUDIT_A64->R8Product.Target.T_LA;case R8LinuxSyscallTrace.AUDIT_RV64->R8Product.Target.T_LR;default->throw new IOException("Actual Linux trace architecture unavailable");};x64=nativeTarget==R8Product.Target.T_LX;rv64=nativeTarget==R8Product.Target.T_LR;deadline=System.nanoTime()+Math.multiplyExact(Math.min(entry.spec().wallMs(),300_000L),1_000_000L);
        }
        private void attach()throws IOException{
            Thread trace=new Thread(this::capture,"aic-linux-link-trace-"+entry.lease().id);trace.setDaemon(true);trace.start();
            await(attached,Math.min(deadline,System.nanoTime()+2_000_000_000L));
        }
        Map<String,Object> armedEvidence()throws IOException{return await(attached,deadline);}
        Map<String,Object> actualExec()throws IOException{return await(exec,deadline);}
        private boolean nativeRoot(){return entry.spec().domain()==R8ExecutionGuard.Domain.NATIVE;}
        private <T>T gateCall(Callable<T> action)throws IOException{need(nativeRoot()&&!nativeReleased&&!closed&&!done.isDone(),"Actual Linux native exec-stop is unavailable");actualExec();CompletableFuture<T> result=new CompletableFuture<>();gateRequests.add(new GateRequest<>(action,result));return await(result,deadline);}
        Map<String,Object> nativeRegisters()throws IOException{return gateCall(()->{live();return R8LinuxSyscallTrace.registers(pid);});}
        long nativePrimaryThread()throws IOException{return gateCall(()->{live();try(var tasks=Files.list(proc.resolve("task"))){List<Path> observed=tasks.toList();need(observed.size()==1&&observed.get(0).getFileName().toString().equals(Integer.toString(pid)),"Actual Linux native primary thread population differs");return (long)pid;}});}
        String nativeMappings()throws IOException{return gateCall(()->{live();return text(proc.resolve("maps"));});}
        byte[] nativeAuxVector()throws IOException{return gateCall(()->{live();try(var input=Files.newInputStream(proc.resolve("auxv"))){byte[] bytes=input.readNBytes(4097);need(bytes.length>0&&bytes.length<=4096&&bytes.length%16==0,"Actual Linux ELF auxiliary vector extent differs");return bytes;}});}
        byte[] nativeRead(long address,int length)throws IOException{return gateCall(()->{live();return R8LinuxSyscallTrace.read(pid,address,length);});}
        void nativeWrite(long address,byte[] bytes)throws IOException{byte[] exact=bytes.clone();gateCall(()->{live();need(address>0&&exact.length>0&&address<=Long.MAX_VALUE-exact.length,"Actual native memory extent differs");boolean matched=false;for(String row:text(proc.resolve("maps")).lines().toList()){String[] a=row.split("\\s+",3),range=a[0].split("-");if(range.length!=2||a.length<2)continue;long lo=Long.parseUnsignedLong(range[0],16),hi=Long.parseUnsignedLong(range[1],16);if(lo>=0&&hi>=0&&address>=lo&&address+exact.length<=hi&&a[1].startsWith("rw-")&&!a[1].contains("x")){matched=true;break;}}need(matched,"Actual writable nonexecutable target map unavailable");R8LinuxSyscallTrace.write(pid,address,exact);return null;});}
        private boolean execBoundaryNormalized;private final Map<Integer,R8LinuxProtectedMapping.ManagerTransfer> protectedBackings=new HashMap<>();
        Map<String,Object> mapNativeLedger(R8LinuxProtectedMapping.ManagerTransfer transfer)throws IOException{
            return gateCall(()->{
                live();need(protectedBackings.putIfAbsent(transfer.descriptor(),transfer)==null,"Actual Linux shared backing mapping already attempted");
                try{
                    Path fd=proc.resolve("fd/"+transfer.descriptor());R8LinuxProtectedMapping.verifyTransferredDescriptor(fd,transfer.device(),transfer.inode(),transfer.bytes());
                    long pc=R8LinuxSyscallTrace.programCounter(pid);String before=text(proc.resolve("maps"));boolean executable=false;
                    for(String row:before.lines().toList()){
                        String[] c=row.trim().split("\\s+",6),bounds=c[0].split("-");if(bounds.length!=2||c.length<5)continue;
                        long lo=Long.parseUnsignedLong(bounds[0],16),hi=Long.parseUnsignedLong(bounds[1],16);
                        if(lo>=0&&hi>=0&&pc>=lo&&pc<=hi-16&&"r-xp".equals(c[1])&&c.length==6&&c[5].startsWith("/"))executable=true;
                        need(lo<0||hi<0||transfer.address()>=hi||Math.addExact(transfer.address(),transfer.bytes())<=lo,"Actual target ledger address collides with an existing mapping");
                    }
                    need(executable,"Actual stopped executable instruction extent unavailable");
                    if(!execBoundaryNormalized){R8LinuxSyscallTrace.normalizeExecStop(pid,deadline);execBoundaryNormalized=true;}Map<String,Object> normalized=R8LinuxSyscallTrace.registers(pid);
                    long result=R8LinuxSyscallTrace.mapSharedLedger(pid,transfer.address(),transfer.bytes(),transfer.descriptor(),deadline);
                    need(result==transfer.address(),"Actual kernel fixed-no-replace shared mapping unavailable: "+result);
                    R8LinuxProtectedMapping.verifyTransferredDescriptor(fd,transfer.device(),transfer.inode(),transfer.bytes());
                    long closedDescriptor=R8LinuxSyscallTrace.closeLedgerDescriptor(pid,transfer.descriptor(),deadline);need(closedDescriptor==0&&Files.notExists(fd,NOFOLLOW),"Actual kernel backing descriptor retirement unavailable");
                    live();Map<String,Object> restored=R8LinuxSyscallTrace.registers(pid);need(normalized.equals(restored),"Actual native entry register restoration differs");
                    String after=text(proc.resolve("maps"));return Json.obj("actual_shared_mmap_result",Long.toString(result),"actual_descriptor_close_result",Long.toString(closedDescriptor),"actual_maps_before",before,"actual_maps_after",after,"actual_normalized_entry_registers",normalized,"actual_restored_entry_registers",restored);
                }catch(IOException|RuntimeException failure){try{kill();}catch(IOException stop){failure.addSuppressed(stop);}throw failure;}
            });
        }
        Map<String,Object> sealNativeBank(R8LinuxProtectedMapping.ManagerTransfer transfer)throws IOException{
            return gateCall(()->{
                live();need(transfer.descriptor()==4&&"STARTUP_INPUT_BANK".equals(transfer.role())&&transfer.equals(protectedBackings.get(4)),"Actual startup bank mapping not observed");
                try{
                    long result=R8LinuxSyscallTrace.protectReadOnly(pid,transfer.address(),transfer.bytes(),deadline);need(result==0,"Actual native startup bank read-only protection unavailable");
                    String maps=text(proc.resolve("maps"));boolean exact=false;for(String row:maps.lines().toList()){
                        String[] c=row.trim().split("\\s+",6),bounds=c[0].split("-");if(c.length<5||bounds.length!=2)continue;
                        long lo=Long.parseUnsignedLong(bounds[0],16),hi=Long.parseUnsignedLong(bounds[1],16);
                        if(lo==transfer.address()&&hi==Math.addExact(lo,transfer.bytes())){String[] dev=c[3].split(":");String device=Long.toHexString(Long.parseLong(dev[0],16))+":"+Long.toHexString(Long.parseLong(dev[1],16));need("r--s".equals(c[1])&&new java.math.BigInteger(c[2],16).signum()==0&&device.equals(transfer.device())&&c[4].equals(transfer.inode()),"Actual sealed input bank VMA differs");exact=true;}
                    }
                    need(exact,"Actual sealed input bank VMA absent");return Json.obj("actual_mprotect_result",Long.toString(result),"actual_maps",maps,"actual_protection","LINUX_MAP_SHARED_READ_ONLY_NX");
                }catch(IOException|RuntimeException failure){try{kill();}catch(IOException stop){failure.addSuppressed(stop);}throw failure;}
            });
        }
        /** The loader is allowed to establish mappings/TLS behind the same kernel syscall gate.
         * Stop before the first verified generated entry or loader callback. */
        Map<String,Object> advanceLoader(java.util.function.Function<String,Map<Long,byte[]>> plannedBarriers)throws IOException{
            return gateCall(()->{
                need(loaderBarrier==null&&execBoundaryNormalized,"Actual Linux loader barrier already advanced or initial exec boundary unresolved");
                Map<Long,R8LinuxSyscallTrace.Breakpoint> armed=new LinkedHashMap<>();
                long entryCount=entered,returnCount=returned;startupSample(true);
                try{
                    refreshBarriers(plannedBarriers,armed);need(!armed.isEmpty(),"Actual executable loader barrier unavailable");
                    Long hit=traceHeld(armed.keySet(),()->refreshBarriers(plannedBarriers,armed));
                    for(var bp:armed.values())R8LinuxSyscallTrace.restoreBreakpoint(pid,bp,bp.address()==hit);
                    need(R8LinuxSyscallTrace.programCounter(pid)==hit&&pending==null,"Actual restored loader barrier differs");startupSample(true);
                    loaderBarrier=Json.obj("actual_stopped_address",Long.toString(hit),"actual_barriers",armed.keySet().stream().map(String::valueOf).toList(),"actual_registers",R8LinuxSyscallTrace.registers(pid),
                            "actual_maps",text(proc.resolve("maps")),"actual_loader_syscall_entries",Long.toString(entered-entryCount),"actual_loader_syscall_returns",Long.toString(returned-returnCount),"actual_startup_resource_samples",List.copyOf(loaderSamples));
                    return loaderBarrier;
                }catch(Exception failure){try{kill();}catch(IOException stop){failure.addSuppressed(stop);}throw failure;}
            });
        }
        @FunctionalInterface private interface LoaderRefresh{void readback()throws IOException;}
        private void refreshBarriers(java.util.function.Function<String,Map<Long,byte[]>> plan,Map<Long,R8LinuxSyscallTrace.Breakpoint> armed)throws IOException{
            Map<Long,byte[]> selected=plan.apply(text(proc.resolve("maps")));
            need(selected.keySet().containsAll(armed.keySet()),"Actual loader changed an armed generated image mapping");
            for(var point:selected.entrySet())if(!armed.containsKey(point.getKey())){
                byte[] actual=R8LinuxSyscallTrace.read(pid,point.getKey(),point.getValue().length);need(Arrays.equals(actual,point.getValue()),"Actual generated loader barrier instruction differs from linked image");
                armed.put(point.getKey(),R8LinuxSyscallTrace.installBreakpoint(pid,point.getKey()));
            }
        }
        private Long traceHeld(Set<Long> barriers,LoaderRefresh refresh)throws Exception{
            R8LinuxSyscallTrace.next(pid,0);
            while(!closed&&System.nanoTime()<deadline){
                startupSample(false);Integer status=R8LinuxSyscallTrace.poll(pid);if(status==null){Thread.sleep(1);continue;}
                need(R8LinuxSyscallTrace.stopped(status)&&R8LinuxSyscallTrace.event(status)==0,"Actual held loader terminated or produced an unexpected process event");
                int signal=R8LinuxSyscallTrace.signal(status);
                if(signal==5){long at=R8LinuxSyscallTrace.breakpointAddress(pid);need(pending==null&&barriers.contains(at),"Unadmitted actual loader trap");return at;}
                need(signal==R8LinuxSyscallTrace.SYSCALL_STOP,"Actual held loader received an unexpected signal");
                var syscall=R8LinuxSyscallTrace.syscall(pid);
                if(syscall.phase()==1){need(pending==null,"Actual loader syscall entry omitted prior return");entered++;pending=before(syscall);need(pending.slot()==null&&!"EXIT".equals(pending.kind()),"Actual loader attempted an external write or premature exit before payload release");}
                else{need(pending!=null,"Actual loader syscall return omitted entry");after(pending,syscall);pending=null;returned++;refresh.readback();}
                R8LinuxSyscallTrace.next(pid,0);
            }
            throw new IOException("Actual held loader observation deadline exceeded");
        }
        private void startupSample(boolean force)throws IOException{
            long now=System.nanoTime();if(!force&&lastStartupSample!=0&&now-lastStartupSample<100_000_000L)return;
            need(!closed&&now<deadline&&(lastStartupSample==0||now-lastStartupSample<=500_000_000L),"Actual loader resource observation interval exceeded");live();
            long cpu=Long.parseLong(text(leaf.resolve("cpu.stat")).lines().filter(s->s.startsWith("usage_usec ")).findFirst().orElseThrow().substring(11));
            long memory=Long.parseLong(text(leaf.resolve("memory.current")));long tasks=Long.parseLong(text(leaf.resolve("pids.current")));
            String rssLine=field(proc.resolve("smaps_rollup"),"Rss:");String[] rssParts=rssLine.split("\\s+");need(rssParts.length==2&&"kB".equals(rssParts[1]),"Actual held loader resident extent unavailable");
            long rss=Math.multiplyExact(Long.parseLong(rssParts[0]),1024L);
            need(cpu<=Math.multiplyExact(entry.spec().cpuMs(),1000L)&&memory<=entry.spec().rssBytes()&&rss<=entry.spec().rssBytes()&&tasks==1,"Actual held loader resource limit exceeded");
            loaderSamples.add(Json.obj("monotonic_ns",Long.toString(now),"cpu_us",Long.toString(cpu),"memory_current",Long.toString(memory),"resident_bytes",Long.toString(rss),"actual_tasks",Long.toString(tasks)));
            lastStartupSample=now;
        }
        Map<String,Object> loaderQuery(long function,long linkMap,int request,R8NativeLedgerBootstrap.Region scratch)throws IOException{
            return gateCall(()->{
                need(loaderBarrier!=null&&Set.of(9,10).contains(request)&&scratch.bytes()>=65536,"Actual loader query request or scratch scope differs");
                long at=scratch.address().longValueExact(),top=(Math.addExact(at,scratch.bytes()))&~15L;
                need(protectedBackings.values().stream().anyMatch(b->"LOADER_QUERY_STACK".equals(b.role())&&at>=b.address()&&Math.addExact(at,scratch.bytes())<=Math.addExact(b.address(),b.bytes())),"Actual loader query is outside its charged protected backing");
                try{
                    live();startupSample(true);R8LinuxSyscallTrace.write(pid,at,new byte[8]);
                    var call=R8LinuxSyscallTrace.startLoaderQuery(pid,function,linkMap,request,at,top);
                    long breakpoint=call.trapPc()-(x64?1:0);traceHeld(Set.of(breakpoint),()->{});
                    int result=R8LinuxSyscallTrace.finishLoaderQuery(pid,call);byte[] data=R8LinuxSyscallTrace.read(pid,at,8);long value=ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).getLong();
                    R8LinuxSyscallTrace.write(pid,at,new byte[8]);startupSample(true);
                    return Json.obj("actual_function_address",Long.toString(function),"actual_link_map",Long.toString(linkMap),"actual_request",Integer.toString(request),"actual_status",Integer.toString(result),"actual_value",Long.toUnsignedString(value),"actual_call_registers_restored",true);
                }catch(Exception failure){try{kill();}catch(IOException stop){failure.addSuppressed(stop);}throw failure;}
            });
        }
        byte[] publishLoaderAnchor(long address,byte[] exact,byte[] virgin,String mappingLine)throws IOException{
            byte[] immutable=exact.clone(),expected=virgin.clone();return gateCall(()->{
                need(loaderBarrier!=null&&immutable.length==R8NativeLoaderRoot.BYTES&&Arrays.equals(expected,new byte[immutable.length]),"Actual loader anchor publication extent or initial state differs");
                String maps=text(proc.resolve("maps"));need(maps.lines().anyMatch(mappingLine::equals),"Actual read-only loader anchor VMA changed");
                String[] columns=mappingLine.split("\\s+",6),bounds=columns[0].split("-");need(columns.length==6&&"r--p".equals(columns[1])&&bounds.length==2,"Actual loader anchor is outside private read-only image mapping");
                long lower=Long.parseUnsignedLong(bounds[0],16),upper=Long.parseUnsignedLong(bounds[1],16);need(address>=lower&&address<=upper-immutable.length,"Actual loader anchor exceeds exact read-only image range");
                need(Arrays.equals(expected,R8LinuxSyscallTrace.read(pid,address,immutable.length)),"Actual loader anchor was not virgin");
                R8LinuxSyscallTrace.write(pid,address,immutable);byte[] data=R8LinuxSyscallTrace.read(pid,address,immutable.length);
                need(Arrays.equals(immutable,data)&&maps.equals(text(proc.resolve("maps"))),"Actual sealed read-only loader anchor publication differs");publishedLoaderAnchors++;return data;
            });
        }
        /** Install only callbacks whose actual linked symbol and provider-owned backing have been resolved while held. */
        R8EffectBroker.Lease serviceLease()throws IOException{return gateCall(()->entry.lease());}
        long serviceDeadline(){return deadline;}
        Map<String,Object> installServiceCallbacks(List<ServiceCallback> selected,R8LinuxServiceEffects backend)throws IOException{
            return installServiceCallbacks(selected,backend,List.of());
        }
        Map<String,Object> installServiceCallbacks(List<ServiceCallback> selected,R8LinuxServiceEffects backend,List<R8LinuxEntryIssuance.Issued> initialIssues)throws IOException{
            List<ServiceCallback> callbacks=List.copyOf(selected);
            List<R8LinuxEntryIssuance.Issued> issued=List.copyOf(initialIssues);
            return gateCall(()->{
                live();need(loaderBarrier!=null&&!callbackInstallationsObserved&&serviceCallbacks.isEmpty()&&(backend==null)==callbacks.isEmpty(),"Actual service callback installation is outside the held linked-image boundary");
                serviceInitialIssues=verifyInitialIssues(issued);
                if(backend!=null)backend.bindServiceFileSlots(entry.serviceFiles().keySet());
                String maps=text(proc.resolve("maps"));Set<String> names=new HashSet<>(),effects=new HashSet<>();Set<Long> addresses=new HashSet<>();
                for(ServiceCallback callback:callbacks){
                    need(callback.symbol().matches("aic_d20_service_callback_[0-9a-f]{64}")&&names.add(callback.symbol())&&addresses.add(callback.address())&&callback.original().length==(x64?1:4)&&executableMappingContains(callback.mapping(),callback.address(),callback.original().length)&&maps.lines().anyMatch(callback.mapping()::equals)&&Arrays.equals(callback.original(),R8LinuxSyscallTrace.read(pid,callback.address(),callback.original().length))&&!callback.writable().isEmpty(),"Actual linked service callback symbol or code differs");
                    for(CallbackRegion region:callback.writable())requireServiceMapping(region.address(),region.bytes(),maps);
                    effects.addAll(callback.effects());
                }
                need(effects.equals(entry.spec().allowedEffects()),"Actual installed callback effect population differs from admitted launch");
                List<Map<String,Object>> installed=new ArrayList<>();
                for(ServiceCallback callback:callbacks){
                    var trap=R8LinuxSyscallTrace.installBreakpoint(pid,callback.address());
                    need(Arrays.equals(trap.original(),callback.original()),"Actual service callback original code changed before trap installation");
                    serviceCallbacks.put(callback.address(),callback);
                    installed.add(Json.obj("symbol",callback.symbol(),"address",Long.toString(callback.address()),"actual_mapping",callback.mapping(),"actual_original_sha256",Archive.sha256(callback.original()),"actual_trap_bytes_sha256",Archive.sha256(R8LinuxSyscallTrace.read(pid,callback.address(),callback.original().length)),"writable_subranges",callback.writable().stream().map(r->Json.obj("address",Long.toString(r.address()),"bytes",Long.toString(r.bytes()))).toList()));
                }
                serviceBackend=backend;callbackInstallationsObserved=true;return Json.obj("kind","ACTUAL_LINUX_SERVICE_CALLBACK_TRAP_INSTALLATION","actual_pid",Integer.toString(pid),"generation",generation,"actual_callback_entries",installed,"actual_effect_ids",effects.stream().sorted().toList(),"actual_initial_issuance_refs",serviceInitialIssues.stream().map(R8GuardChannel.Ref::wire).toList(),"actual_service_file_slots",entry.serviceFiles().keySet().stream().sorted().toList(),"payload_unstarted",true);
            });
        }
        private List<R8GuardChannel.Ref> verifyInitialIssues(List<R8LinuxEntryIssuance.Issued> issued)throws IOException{
            var supervisor=supervisor();var authority=supervisor.nativeActorAuthority();var gate=authority.currentNativeGate(entry.spec().operationId());
            need(gate.root().birth().identity().pid()==pid&&gate.root().birth().identity().generation().equals(generation),"Actual initial authority root gate differs from ptrace occurrence");
            var managed=(R8ProtectedNativeManagedPlan)entry.lease().reservation.managed();var binding=managed.actualGuardBinding();var admission=binding.actualControllerAdmission();supervisor.verifyControllerNativeProof(admission);
            var containment=R8GuardChannel.Ref.read(supervisor.readNativeAdmissionContent(admission).get("actual_containment_ref"));
            Set<String> openResources=new HashSet<>();
            for(var effect:entry.lease().reservation.effects().keySet())if(Set.of("io.file.open","file.identity.observe","io.file.delete").contains(effect.serviceId())){
                need(effect.resourceId()!=null,"Actual open effect resource is absent");openResources.add(effect.resourceId());
            }
            Set<String> rootResources=new HashSet<>(),tokens=new HashSet<>(),descriptors=new HashSet<>(),issuedSlots=new HashSet<>();List<R8GuardChannel.Ref> refs=new ArrayList<>();
            for(var issue:issued){
                var ref=Objects.requireNonNull(issue.proof());supervisor.verifyControllerNativeProof(ref);Map<String,Object> proof=supervisor.readNativeAdmissionContent(ref);
                need("ACTUAL_LINUX_ENTRY_ISSUANCE".equals(proof.get("kind"))&&entry.lease().plan.identity().equals(proof.get("identity"))&&entry.lease().id.equals(proof.get("lease_id"))
                        &&gate.evidence().wire().equals(proof.get("actual_root_gate_ref"))&&entry.lease().plan.authorization().wire().equals(proof.get("actual_authorization_ref"))
                        &&Long.toString(issue.descriptorId()).equals(proof.get("actual_descriptor_id"))&&Long.toString(issue.payloadId()).equals(proof.get("actual_payload_id"))
                        &&Long.toString(issue.actor()).equals(proof.get("actor"))&&Long.toString(issue.generation()).equals(proof.get("actor_generation"))
                        &&Long.toString(issue.resourceScope()).equals(proof.get("resource_scope"))&&Long.toString(issue.lifetime()).equals(proof.get("lifetime"))
                        &&issue.kind().equals(proof.get("argument_kind"))&&descriptors.add(Json.text(proof.get("actual_descriptor_id")))&&!refs.contains(ref),"Actual controller initial issuance scope or descriptor differs");
                for(String name:List.of("actual_runtime_root_ref","actual_startup_template_ref","actual_memory_publication_ref","actual_source_ref","actual_plan_ref","actual_descriptor_bytes_ref","actual_slice_bytes_ref","actual_payload_bytes_ref","actual_source_acquisition_ref","actual_plan_acquisition_ref","actual_signature_acquisition_ref")){
                    var source=R8GuardChannel.Ref.read(proof.get(name));supervisor.verifyNativeAdmissionReference(source);
                }
                String kind=Json.text(proof.get("argument_kind"));
                if("ROOT".equals(kind)){
                    String resource=Json.text(proof.get("resource_id"));
                    need(issue.root()!=null&&issue.root().isAbsolute()&&issue.root().equals(issue.root().normalize())&&!issue.root().startsWith(entry.spec().approvedRoot())&&!entry.spec().approvedRoot().startsWith(issue.root())&&issue.root().toString().equals(proof.get("root_path"))&&issue.rootIdentity().equals(proof.get("root_identity"))&&resource.equals(issue.resourceId())&&issue.rootAccess().name().equals(proof.get("root_access"))
                            &&entry.lease().reservation.effects().keySet().stream().anyMatch(effect->resource.equals(effect.resourceId())),"Actual issued root is outside the exact lease resource or private file namespace");
                    String observedRoot=R8LinuxServiceRoot.verify(supervisor,binding.grant(),containment,issue.root(),issue.rootIdentity(),issue.rootAccess());
                    need(issue.rootIdentity().equals(observedRoot),"Actual independently contained service root identity differs");
                    for(Object raw:Json.array(proof.get("actual_file_slots"))){
                        Map<String,Object> file=Json.object(raw);String slot=Json.text(file.get("slot_id"));ServiceFile selected=entry.serviceFiles().get(slot);
                        need(selected!=null&&!selected.allowance().path().equals(issue.root())&&selected.allowance().path().startsWith(issue.root())&&selected.allowance().path().toString().equals(file.get("path"))&&selected.allowance().access().name().equals(file.get("access"))&&Boolean.valueOf(selected.allowance().existing()).equals(file.get("existing"))&&observedRoot.equals(file.get("root_identity")),"Actual ROOT issuance file scope differs from controller-owned file reservation");
                        var witness=new IssuedFileRoot(issue.root(),observedRoot);var prior=serviceFileRoots.putIfAbsent(slot,witness);need(prior==null||prior.equals(witness),"Actual service slot belongs to conflicting dedicated roots");
                        issuedSlots.add(slot);
                    }
                    rootResources.add(resource);
                }else if("EFFECT_TOKEN".equals(kind)){
                    need(issue.effectDomain().equals(proof.get("effect_domain")),"Actual issued token effect-domain differs");tokens.add(issue.effectDomain());
                }
                else throw new IOException("Actual initial authority kind is unavailable for the service gate");
                refs.add(ref);
            }
            need(openResources.isEmpty()||rootResources.containsAll(openResources)&&issuedSlots.equals(entry.serviceFiles().keySet())&&!tokens.isEmpty(),"Actual initial ROOT and EFFECT_TOKEN issuance unavailable for admitted file open");
            if(!openResources.isEmpty()){
                for(String service:List.of("io.file.open","file.identity.observe","io.file.delete","io.handle.close","io.stream.read","io.stream.write","io.stream.seek","io.stream.flush")){
                    if(entry.lease().reservation.effects().keySet().stream().noneMatch(effect->service.equals(effect.serviceId())))continue;
                    Map<String,Object> contract=Json.object(R8ServiceRegistry.row(service).get("canonical_effect_contract"));
                    need(Json.array(contract.get("admission_base")).stream().anyMatch(tokens::contains),"Actual initial token is not authorized for rooted file service domain: "+service);
                }
            }
            initialOpenAuthority=!openResources.isEmpty();return List.copyOf(refs);
        }
        private static boolean executableMappingContains(String mapping,long address,long bytes){
            String[] row=mapping.trim().split("\\s+",6);if(row.length<5||!"r-xp".equals(row[1])||"0".equals(row[4]))return false;String[] bounds=row[0].split("-");if(bounds.length!=2)return false;
            long start=Long.parseUnsignedLong(bounds[0],16),end=Long.parseUnsignedLong(bounds[1],16);return start>=0&&end>start&&address>=start&&bytes>0&&address<=end&&bytes<=end-address;
        }
        private Map<String,Object> witnessIdentity(){return Json.obj("runId",domain.runId(),"operationId",domain.operationId(),"actionId",entry.lease().plan.ref().artifactId(),"leaseId",entry.lease().id,"providerId",domain.providerId(),"guardIdentity",domain.identity(),"actorId",entry.lease().plan.actorId(),"actualProgramSha256",entry.spec().control().get("executableSha256"));}
        private Map<String,Object> witnessProcess(){return Json.obj("pid",Integer.toString(pid),"generation",generation);}
        private R8GuardSupervisor supervisor(){return (R8GuardSupervisor)entry.spec().control().get("actualGuardSupervisor");}
        R8GuardChannel.Ref installNativeCall(NativeCallPlan plan)throws IOException{
            return gateCall(()->{
                live();need(loaderBarrier!=null&&nativeCall==null&&nativeCallBreakpoints.isEmpty(),"Actual independent caller observation already installed or loader still unheld");
                need(plan.callCode().length==R8LinuxSyscallTrace.callExtent(nativeTarget)&&plan.afterCode().length==(x64?1:4)&&plan.targetCode().length==(x64?1:4)&&plan.callAddress()>0&&plan.continuation()==Math.addExact(plan.callAddress(),plan.callCode().length)&&plan.exportAddress()!=plan.callAddress()&&plan.exportAddress()!=plan.continuation(),"Actual independent caller call/return geometry differs");
                String maps=text(proc.resolve("maps"));
                need(maps.lines().anyMatch(plan.callerMapping()::equals)&&maps.lines().anyMatch(plan.targetMapping()::equals)&&maps.lines().anyMatch(plan.branchMapping()::equals)&&executableMappingContains(plan.callerMapping(),plan.callAddress(),plan.callCode().length)&&executableMappingContains(plan.callerMapping(),plan.continuation(),plan.afterCode().length)&&executableMappingContains(plan.targetMapping(),plan.exportAddress(),plan.targetCode().length)&&executableMappingContains(plan.branchMapping(),plan.branchTarget(),1),"Actual independent caller executable mapping differs");
                need(Arrays.equals(plan.callCode(),R8LinuxSyscallTrace.read(pid,plan.callAddress(),plan.callCode().length))&&Arrays.equals(plan.afterCode(),R8LinuxSyscallTrace.read(pid,plan.continuation(),plan.afterCode().length))&&Arrays.equals(plan.targetCode(),R8LinuxSyscallTrace.read(pid,plan.exportAddress(),plan.targetCode().length)),"Actual independent caller or selected export source bytes changed");
                need(plan.stackBytes()>=0&&plan.stackBytes()<=((R8Policy.Grant)entry.spec().control().get("grant")).profile().cap("per_file_bytes")&&plan.stackBytes()<=Integer.MAX_VALUE-8L,"Actual independent caller stack witness extent exceeds reservation");
                boolean startup="EXE".equals(plan.admitted().get("artifact_kind"));
                for(long address:new long[]{plan.callAddress(),plan.exportAddress(),plan.continuation()}){need(!serviceCallbacks.containsKey(address),"Actual call and service observation traps alias");if(!startup||address!=plan.exportAddress())nativeCallBreakpoints.put(address,R8LinuxSyscallTrace.installBreakpoint(pid,address));}
                nativeCall=plan;
                nativeCallInstallation=supervisor().retainMetadata("linux-native-call-trap-installation",Json.obj("kind","ACTUAL_LINUX_NATIVE_CALL_TRAP_INSTALLATION","identity",witnessIdentity(),"process",witnessProcess(),"abi_plan_ref",plan.abiPlan().wire(),"call_address",Long.toString(plan.callAddress()),"continuation",Long.toString(plan.continuation()),"call_target",Long.toString(plan.branchTarget()),"caller_image_ref",plan.callerImage().wire(),"actual_target_image_ref",plan.targetImage().wire(),"actual_link_contribution_ref",plan.contribution().wire(),"actual_export_ref",startup?null:plan.exportRef().wire(),"actual_export_name",startup?null:plan.exportName(),"actual_startup_entry_ref",startup?plan.exportRef().wire():null,"call_code_hex",HexFormat.of().formatHex(plan.callCode()),"before_symbol",plan.beforeSymbol(),"after_symbol",plan.afterSymbol(),"actual_caller_mapping",plan.callerMapping(),"actual_target_mapping",plan.targetMapping(),"actual_branch_mapping",plan.branchMapping(),"actual_target_symbol_name",plan.exportName(),"actual_target_address",Long.toString(plan.exportAddress()),"actual_direct_target_proved",plan.branchTarget()==plan.exportAddress(),"stack_extent",Long.toString(plan.stackBytes()),"actual_three_breakpoints_installed",!startup,"actual_call_and_continuation_breakpoints_installed",true,"actual_startup_entry_breakpoint_deferred",startup,"payload_unstarted",true));
                supervisor().verifyControllerNativeProof(nativeCallInstallation);return nativeCallInstallation;
            });
        }
        void installExecutableStartup(R8LinuxStartupCallWitness witness)throws IOException{
            gateCall(()->{live();need(nativeCall!=null&&"EXE".equals(nativeCall.admitted().get("artifact_kind"))&&nativeCallInstallation.equals(witness.installation())&&executableStartup==null&&!nativeReleased,"Actual executable startup observation installation differs");long address=witness.mainAddress();String maps=text(proc.resolve("maps"));need(!nativeCallBreakpoints.containsKey(address)&&!serviceCallbacks.containsKey(address)&&maps.lines().anyMatch(witness.mainMapping()::equals)&&executableMappingContains(witness.mainMapping(),address,witness.mainCode().length)&&Arrays.equals(witness.mainCode(),R8LinuxSyscallTrace.read(pid,address,witness.mainCode().length)),"Actual C main entry mapping or code differs");startupMainTrap=R8LinuxSyscallTrace.installBreakpoint(pid,address);witness.mainInstalled(supervisor().retainMetadata("linux-executable-main-trap-installation",Json.obj("kind","ACTUAL_LINUX_EXECUTABLE_MAIN_TRAP_INSTALLATION","identity",witnessIdentity(),"process",witnessProcess(),"actual_private_call_installation_ref",nativeCallInstallation.wire(),"actual_image_ref",nativeCall.callerImage().wire(),"actual_link_contribution_ref",nativeCall.contribution().wire(),"actual_main_address",Long.toString(address),"actual_main_mapping",witness.mainMapping(),"actual_main_original_sha256",Archive.sha256(witness.mainCode()),"actual_main_breakpoint_sha256",Archive.sha256(R8LinuxSyscallTrace.read(pid,address,witness.mainCode().length)),"payload_unstarted",true)));executableStartup=witness;return null;});
        }
        void installPublicCopyGrants(R8LinuxPublicCopyGrants.Prepared prepared)throws IOException{
            gateCall(()->{live();need(nativeRoot()&&!nativeReleased&&publicCopyGrants==null&&prepared!=null,"Actual public caller copy grants were not reserved at the held native gate");publicCopyGrants=prepared;return null;});
        }
        private R8LinuxPublicCopyGrants.Access publicCopyAccess()throws IOException{
            var stopped=stoppedNativeReader();int owner=actualTracerTid();
            return new R8LinuxPublicCopyGrants.Access(){
                @Override public byte[] read(long at,int count)throws IOException{return stopped.read(at,count);}
                @Override public String maps()throws IOException{return stopped.maps();}
                @Override public void compareAndWrite(long at,byte[] expected,byte[] update)throws IOException{
                    need(actualTracerTid()==owner&&expected.length==update.length&&expected.length>0&&expected.length<=((R8Policy.Grant)entry.spec().control().get("grant")).profile().cap("per_file_bytes")&&publicCopyGrants.authorizedWriteRanges().stream().anyMatch(range->range.covers(at,update.length)),"Actual public caller copy table mutation exceeds registered region");
                    var transfer=protectedBackings.values().stream().filter(t->at>=t.address()&&update.length<=t.bytes()&&at-t.address()<=t.bytes()-update.length).findFirst().orElseThrow(()->new IOException("Actual public caller copy table mutation is outside controller-protected mapped backing"));
                    requireProtectedMapping(transfer,maps());need(Arrays.equals(read(at,expected.length),expected),"Actual public caller copy table prior bytes differ");R8LinuxSyscallTrace.write(pid,at,update);need(Arrays.equals(read(at,update.length),update),"Actual public caller copy table mutation readback differs");
                }
            };
        }
        R8GuardChannel.Ref installSharedFini(SharedFiniPlan plan)throws IOException{
            return gateCall(()->{
                live();need(nativeCall!=null&&nativeCallInstallation.equals(plan.callInstallation())&&nativeCall.targetImage().equals(plan.image())&&sharedFini==null&&finiBreakpoints.isEmpty(),"Actual shared finalizer plan does not bind the independent export call");
                var supervisor=supervisor();supervisor.verifyControllerNativeProof(plan.dynamicReadback());if(plan.arrayReadback()!=null)supervisor.verifyControllerNativeProof(plan.arrayReadback());
                String maps=text(proc.resolve("maps"));Map<Long,FiniEntry> distinct=new LinkedHashMap<>();
                for(FiniEntry entry:plan.entries()){
                    need(entry.address()==Math.addExact(plan.bias(),entry.virtualEntry())&&entry.original().length==(x64?1:4)&&maps.lines().anyMatch(entry.mapping()::equals)&&executableMappingContains(entry.mapping(),entry.address(),entry.original().length)&&Arrays.equals(entry.original(),R8LinuxSyscallTrace.read(pid,entry.address(),entry.original().length)),"Actual selected shared fini entry source differs");
                    need(!nativeCallBreakpoints.containsKey(entry.address())&&!serviceCallbacks.containsKey(entry.address()),"Actual shared finalizer and other observation traps alias");
                    FiniEntry earlier=distinct.putIfAbsent(entry.address(),entry);need(earlier==null||Arrays.equals(earlier.original(),entry.original())&&earlier.mapping().equals(entry.mapping()),"Actual repeated shared fini entry differs");
                }
                for(FiniEntry entry:distinct.values())finiBreakpoints.put(entry.address(),R8LinuxSyscallTrace.installBreakpoint(pid,entry.address()));
                sharedFini=plan;sharedFiniInstallation=supervisor.retainMetadata("linux-native-shared-fini-installation",Json.obj("kind","ACTUAL_LINUX_NATIVE_SHARED_FINI_INSTALLATION","identity",witnessIdentity(),"process",witnessProcess(),"actual_shared_image_ref",plan.image().wire(),"actual_call_installation_ref",plan.callInstallation().wire(),"actual_image_bias",Long.toString(plan.bias()),"actual_dynamic_address",Long.toString(plan.dynamicAddress()),"actual_dynamic_readback_ref",plan.dynamicReadback().wire(),"actual_fini_array_address",Long.toString(plan.arrayAddress()),"actual_fini_array_readback_ref",plan.arrayReadback()==null?null:plan.arrayReadback().wire(),"actual_fini_plan",plan.entries().stream().map(FiniEntry::wire).toList(),"payload_unstarted",true));
                supervisor.verifyControllerNativeProof(sharedFiniInstallation);return sharedFiniInstallation;
            });
        }
        void installNativeImageWitness(R8LinuxStartupCoordinator.Target target,R8GuardChannel.Ref loadedBarrier,R8SymbolJson.Checkpoint check)throws IOException{
            gateCall(()->{need(imageWitness==null&&nativeRoot()&&loaderBarrier!=null,"Actual native image witness installation differs");imageWitness=R8LinuxNativeImageWitness.capture(target,witnessIdentity(),witnessProcess(),text(proc.resolve("maps")),loadedBarrier,deadline,check);
                var installed=(R8HostProviders.HostFacts)entry.spec().control().get("actualInstalledHostFacts");need(installed!=null,"Actual installed native host identity unavailable");Map<String,R8GuardChannel.Ref> facts=new LinkedHashMap<>(R8LinuxNativeHostWitness.capture(imageWitness,target,installed,deadline,check));
                if(x64)facts.put("cpu",captureX64Cpu(check));hostWitnesses=Map.copyOf(facts);
                // A known or unresolved mandatory target floor must be detected while payload is held.
                var os=supervisor().readNativeAdmissionContent(Objects.requireNonNull(facts.get("os")));need(Boolean.TRUE.equals(os.get("complete")),"Actual native OS/kernel/glibc target floor unavailable before payload release");
                var cpu=supervisor().readNativeAdmissionContent(Objects.requireNonNull(facts.get("cpu")));
                if(x64){Set<String> observed=new HashSet<>();for(Object feature:Json.array(cpu.get("isa_features")))observed.add(Json.text(feature));need(observed.containsAll(R8Product.current().target(R8Product.Target.T_LX).requiredFeatures()),"Actual mandatory x64 ISA/OS features unavailable before payload release");}
                else if(rv64){
                    need("RISCV_HWPROBE_AUXV".equals(cpu.get("method"))&&"OBSERVED".equals(cpu.get("actual_rv64_features_observation")),"Actual mandatory RV64 hardware probe unavailable before payload release");
                    Set<String> observed=new HashSet<>();for(Object feature:Json.array(cpu.get("isa_features")))observed.add(Json.text(feature));need(observed.containsAll(R8Product.current().target(R8Product.Target.T_LR).requiredFeatures()),"Actual mandatory RV64GC feature set unavailable before payload release");
                }
                else{need("AARCH64_HWCAP_SYSTEM_FEATURES".equals(cpu.get("method"))&&cpu.get("actual_hwcap") instanceof String hwcap&&(Long.parseUnsignedLong(hwcap)&3)==3,"Actual mandatory AArch64 FP/AdvSIMD HWCAP unavailable before payload release");}
                return null;});
        }
        /** Probe every actual eligible CPU with the held target itself, restoring its exact affinity and code. */
        private R8GuardChannel.Ref captureX64Cpu(R8SymbolJson.Checkpoint check)throws Exception{
            live();long pc=R8LinuxSyscallTrace.programCounter(pid);need(text(proc.resolve("maps")).lines().anyMatch(row->executableMappingContains(row,pc,5)),"Actual held native CPU probe instruction range unavailable");
            byte[] original=R8LinuxClock.cpuAffinity(pid);BitSet eligible=BitSet.valueOf(original);R8Policy.Grant grant=(R8Policy.Grant)entry.spec().control().get("grant");
            need(!eligible.isEmpty()&&eligible.cardinality()<=grant.profile().cap("record_count"),"Actual eligible CPU observation population exceeds allowance");
            Map<String,Object> perCpu=new LinkedHashMap<>();Set<String> common=new LinkedHashSet<>();Set<R8GuardChannel.Ref> sources=new LinkedHashSet<>();Set<String> vendors=new HashSet<>();boolean hypervisor=false,first=true;
            R8GuardSupervisor s=supervisor();var affinityBefore=s.retainNativeWitnessBytes("linux-native-cpu-affinity-original","application/octet-stream",original);sources.add(affinityBefore);
            try{
                for(int cpu=eligible.nextSetBit(0);cpu>=0;cpu=eligible.nextSetBit(cpu+1)){
                    check.check();startupSample(false);byte[] one=new byte[original.length];one[cpu/8]=(byte)(1<<(cpu%8));R8LinuxClock.cpuAffinity(pid,one);
                    int[] basic=R8LinuxSyscallTrace.observeCpuid(pid,0,0,deadline);need(actualProcessor()==cpu&&Integer.compareUnsigned(basic[0],1)>=0,"Actual CPUID basic leaf or physical CPU index differs");
                    int[] features=R8LinuxSyscallTrace.observeCpuid(pid,1,0,deadline);need(actualProcessor()==cpu,"Actual CPUID feature CPU changed");
                    int[] extended=R8LinuxSyscallTrace.observeCpuid(pid,0x80000000,0,deadline);need(actualProcessor()==cpu&&Integer.compareUnsigned(extended[0],0x80000001)>=0,"Actual extended CPUID leaf or physical CPU differs");
                    int[] mode=R8LinuxSyscallTrace.observeCpuid(pid,0x80000001,0,deadline);need(actualProcessor()==cpu,"Actual extended CPUID feature CPU changed");
                    byte[] name=ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN).putInt(basic[1]).putInt(basic[3]).putInt(basic[2]).array();String vendor=new String(name,StandardCharsets.US_ASCII);vendors.add(vendor);hypervisor|=(features[2]&0x80000000)!=0;
                    Set<String> actual=new TreeSet<>();if((features[3]&1)!=0)actual.add("FPU");if((features[3]&(1<<8))!=0)actual.add("CX8");if((features[3]&(1<<15))!=0)actual.add("CMOV");if((features[3]&(1<<23))!=0)actual.add("MMX");if((features[3]&(1<<24))!=0)actual.add("FXSR");if((features[3]&(1<<25))!=0)actual.add("SSE");if((features[3]&(1<<26))!=0)actual.add("SSE2");if((mode[3]&(1<<29))!=0)actual.add("x86_64");if((mode[3]&(1<<11))!=0)actual.add("SCE");
                    if(actual.containsAll(Set.of("FXSR","SSE","SSE2"))){R8LinuxSyscallTrace.observeOsXmm(pid,deadline);need(actualProcessor()==cpu,"Actual OS-enabled SIMD probe CPU changed");actual.add("OSFXSR");}
                    need(Arrays.equals(one,R8LinuxClock.cpuAffinity(pid)),"Actual CPU probe affinity changed");var mask=s.retainNativeWitnessBytes("linux-native-cpu-affinity-single","application/octet-stream",one);sources.add(mask);
                    Map<String,Object> raw=new LinkedHashMap<>(witnessIdentity());raw.putAll(Json.obj("kind","NATIVE_CPU_FEATURES","process",witnessProcess(),"physical_cpu_id",Integer.toString(cpu),"vendor",vendor,"features",actual.stream().toList(),"complete",true,"cpuid_leaf_0",cpuidWire(basic),"cpuid_leaf_1",cpuidWire(features),"cpuid_leaf_80000000",cpuidWire(extended),"cpuid_leaf_80000001",cpuidWire(mode),"actual_target_affinity_ref",mask.wire(),"actual_os_xmm_instruction_observed",actual.contains("OSFXSR"),"actual_cpuid_probe_code_and_registers_restored",true));var observation=s.retainMetadata("linux-native-physical-cpu-features",raw);sources.add(observation);perCpu.put(Integer.toString(cpu),Json.obj("vendor",vendor,"features",actual.stream().toList(),"raw_ref",observation.wire()));
                    if(first){common.addAll(actual);first=false;}else common.retainAll(actual);
                }
            }finally{R8LinuxClock.cpuAffinity(pid,original);}
            need(Arrays.equals(original,R8LinuxClock.cpuAffinity(pid)),"Actual original native CPU affinity was not restored");var restored=s.retainNativeWitnessBytes("linux-native-cpu-affinity-restored","application/octet-stream",original);sources.add(restored);
            String vendor=vendors.size()==1?vendors.iterator().next():"UNKNOWN";boolean physical=!hypervisor&&vendors.size()==1&&Set.of("GenuineIntel","AuthenticAMD").contains(vendor);boolean complete=physical&&common.containsAll(R8Product.current().target(R8Product.Target.T_LX).requiredFeatures());
            List<String> ids=eligible.stream().mapToObj(String::valueOf).toList();Map<String,Object> proof=new LinkedHashMap<>(witnessIdentity());proof.putAll(Json.obj("kind","NATIVE_PHYSICAL_EXECUTION","process",witnessProcess(),"translation_state",physical?"NATIVE":"UNKNOWN","physical_execution_proved",physical,"eligible_cpu_ids",ids,"actual_original_affinity_ref",affinityBefore.wire(),"actual_restored_affinity_ref",restored.wire(),"actual_hypervisor_reported",hypervisor,"complete",physical));var physicalRef=s.retainMetadata("linux-native-physical-execution",proof);sources.add(physicalRef);
            var readbacks=imageWitness.sourceReadbacks();if(readbacks.containsKey("cpuinfo"))sources.add(readbacks.get("cpuinfo"));if(readbacks.containsKey("proc_status"))sources.add(readbacks.get("proc_status"));Map<String,Object> fact=new LinkedHashMap<>(witnessIdentity());fact.putAll(Json.obj("kind","CPU","process",witnessProcess(),"complete",complete,"architecture","x86_64","process_architecture","x86_64","method","CPUID_OS_ENABLED_FEATURES","execution_kind","LOCAL_NATIVE","physical_execution_proved",physical,"translation_state",physical?"NATIVE":"UNKNOWN","cpu_vendor",vendor,"isa_features",common.stream().sorted().toList(),"eligible_cpu_ids",ids,"cpu_observations",perCpu,"physical_execution_ref",physicalRef.wire(),"sourceRefs",sources.stream().map(R8GuardChannel.Ref::wire).toList()));
            return s.retainMetadata("linux-native-cpu-fact",fact);
        }
        private int actualProcessor()throws IOException{live();String stat=text(proc.resolve("stat"));int close=stat.lastIndexOf(')');need(close>0,"Actual native CPU process stat malformed");String[] fields=stat.substring(close+2).split("\\s+");need(fields.length>36,"Actual last native CPU index unavailable");return Integer.parseInt(fields[36]);}
        private static List<String> cpuidWire(int[] values){return Arrays.stream(values).mapToObj(Integer::toUnsignedString).toList();}
        private byte[] actualCallStack(long sp,long extent)throws IOException{
            if(extent==0)return new byte[0];need(sp>0&&sp<=Long.MAX_VALUE-extent,"Actual caller stack range overflows");
            int matches=0;for(String line:text(proc.resolve("maps")).lines().toList()){String[] columns=line.trim().split("\\s+",6);if(columns.length!=6||!"rw-p".equals(columns[1])||!"[stack]".equals(columns[5]))continue;String[] bounds=columns[0].split("-");long low=Long.parseUnsignedLong(bounds[0],16),high=Long.parseUnsignedLong(bounds[1],16);if(low>=0&&high>low&&sp>=low&&sp<=high&&extent<=high-sp)matches++;}
            need(matches==1,"Actual caller stack read is outside the registered primary stack mapping");byte[] result=new byte[Math.toIntExact(extent)];
            for(int offset=0;offset<result.length;){need(System.nanoTime()<deadline,"Actual caller stack observation deadline exceeded");int count=Math.min(65536,result.length-offset);byte[] block=R8LinuxSyscallTrace.read(pid,Math.addExact(sp,offset),count);System.arraycopy(block,0,result,offset,count);offset+=count;}
            return result;
        }
        private static Map<String,String> registerWire(Map<String,java.math.BigInteger> values){Map<String,String> result=new LinkedHashMap<>();values.forEach((key,value)->result.put(key,value.toString()));return result;}
        private boolean handleNativeCallStop(int signal)throws IOException{
            if(signal!=5||!nativeReleased||nativeCallBreakpoints.isEmpty())return false;long address=R8LinuxSyscallTrace.breakpointAddress(pid);var breakpoint=nativeCallBreakpoints.get(address);if(breakpoint==null)return false;
            live();need(pending==null&&!closed&&nativeCallInstallation!=null,"Actual independent caller stop occurred outside admitted execution");int signalCode=R8LinuxSyscallTrace.breakpointSignalCode(pid);R8LinuxSyscallTrace.restoreBreakpoint(pid,breakpoint,true);nativeCallBreakpoints.remove(address);
            var registers=R8LinuxSyscallTrace.callRegisters(pid);need(registers.pc()==address,"Actual restored independent caller PC differs");
            String mapping=address==nativeCall.exportAddress()?nativeCall.targetMapping():nativeCall.callerMapping();need(text(proc.resolve("maps")).lines().anyMatch(mapping::equals),"Actual independent caller stopped mapping changed");
            boolean entry=address==nativeCall.exportAddress();String phase=address==nativeCall.callAddress()?"BEFORE":entry?"ENTRY":"AFTER";
            if("BEFORE".equals(phase))need(callBefore==null&&exportEntry==null&&callAfter==null&&Arrays.equals(nativeCall.callCode(),R8LinuxSyscallTrace.read(pid,address,nativeCall.callCode().length)),"Actual before-call occurrence or linked call bytes differ");
            else if(entry)need(callBefore!=null&&exportEntry==null&&callAfter==null&&Arrays.equals(nativeCall.targetCode(),R8LinuxSyscallTrace.read(pid,address,nativeCall.targetCode().length)),"Actual selected export entry was not reached from observed caller");
            else need(callBefore!=null&&exportEntry!=null&&callAfter==null&&Arrays.equals(nativeCall.afterCode(),R8LinuxSyscallTrace.read(pid,address,nativeCall.afterCode().length)),"Actual return occurred without the selected export entry or continuation bytes differ");
            long callerSp=entry?Math.addExact(registers.sp(),x64?8:0):registers.sp();long returned=0;byte[] returnSlot=null;
            if(entry){returnSlot=x64?R8LinuxSyscallTrace.read(pid,registers.sp(),8):null;returned=x64?ByteBuffer.wrap(returnSlot).order(ByteOrder.LITTLE_ENDIAN).getLong():registers.registers().get(rv64?"ra":"x30").longValueExact();need(callerSp==callBefore.stackPointer()&&returned==nativeCall.continuation(),"Actual selected export stack/link return address differs from caller");}
            else if("AFTER".equals(phase))need(callerSp==callBefore.stackPointer(),"Actual independent native caller stack pointer not restored");
            byte[] stack=actualCallStack(callerSp,nativeCall.stackBytes());R8GuardSupervisor s=supervisor();
            var gp=s.retainNativeWitnessBytes("linux-native-call-gp-registers","application/octet-stream",registers.gpBytes());var fp=s.retainNativeWitnessBytes("linux-native-call-fp-registers","application/octet-stream",registers.fpBytes());var memory=s.retainNativeWitnessBytes("linux-native-call-stack","application/octet-stream",stack);
            Map<String,Object> evidence=Json.obj("kind",executableStartup!=null?(entry?"ACTUAL_LINUX_STARTUP_PRIVATE_ENTRY":"ACTUAL_LINUX_STARTUP_PRIVATE_CALL_STOP"):(entry?"ACTUAL_LINUX_NATIVE_EXPORT_ENTRY":"ACTUAL_LINUX_NATIVE_CALL_STOP"),"identity",witnessIdentity(),"process",witnessProcess(),"phase",phase,"actual_installation_ref",nativeCallInstallation.wire(),"program_counter",Long.toString(address),"stack_pointer",Long.toString(registers.sp()),"caller_stack_pointer",Long.toString(callerSp),"actual_gp_fp_registers",registerWire(registers.registers()),"actual_fp_control",registerWire(registers.fpControl()),"actual_stack_ref",memory.wire(),"actual_raw_gp_ref",gp.wire(),"actual_raw_fp_ref",fp.wire(),"actual_call_instruction_restored",true,"actual_kernel_breakpoint_signal_code",Integer.toString(signalCode),"trace_stop_ordinal",Long.toString(++traceStopOrdinal));
            if(entry){evidence.put("actual_return_address",Long.toString(returned));evidence.put("actual_return_slot_ref",returnSlot==null?null:s.retainNativeWitnessBytes("linux-native-export-return-slot","application/octet-stream",returnSlot).wire());}else if("AFTER".equals(phase))evidence.put("actual_export_entry_ref",exportEntry.wire());
            var ref=s.retainMetadata("linux-native-call-stop",evidence);s.verifyControllerNativeProof(ref);
            if(executableStartup!=null){
                executableStartup.privateStop(phase,registers,ref,witnessIdentity(),witnessProcess(),traceStopOrdinal,stoppedNativeReader());
                if("BEFORE".equals(phase)){
                    long selected=nativeCall.exportAddress();need(!nativeCallBreakpoints.containsKey(selected)&&text(proc.resolve("maps")).lines().anyMatch(nativeCall.targetMapping()::equals)&&Arrays.equals(nativeCall.targetCode(),R8LinuxSyscallTrace.read(pid,selected,nativeCall.targetCode().length)),"Actual selected startup entry source changed before call");
                    nativeCallBreakpoints.put(selected,R8LinuxSyscallTrace.installBreakpoint(pid,selected));
                    executableStartup.privateEntryInstalled(s.retainMetadata("linux-startup-entry-trap-installation",Json.obj("kind","ACTUAL_LINUX_STARTUP_PRIVATE_ENTRY_TRAP_INSTALLATION","identity",witnessIdentity(),"process",witnessProcess(),"actual_private_call_installation_ref",nativeCallInstallation.wire(),"actual_before_call_ref",ref.wire(),"actual_target_address",Long.toString(selected),"actual_target_mapping",nativeCall.targetMapping(),"actual_original_sha256",Archive.sha256(nativeCall.targetCode()),"actual_breakpoint_sha256",Archive.sha256(R8LinuxSyscallTrace.read(pid,selected,nativeCall.targetCode().length)))));
                }
            }
            if(entry){exportEntry=ref;if(publicCopyGrants!=null){need(copyAdmission==null,"Actual public copy grants already admitted");copyAdmission=publicCopyGrants.admit(callBefore,ref,callerSp,publicCopyAccess());s.verifyControllerNativeProof(copyAdmission);}}
            else{var actual=new R8LinuxNativeCallSnapshot(phase,address,callerSp,registers.registers(),registers.fpControl(),stack,ref,nativeCall.callAddress(),nativeCall.continuation(),nativeCall.branchTarget(),nativeCallInstallation);if("BEFORE".equals(phase))callBefore=actual;else{callAfter=actual;if(publicCopyGrants!=null){need(copyAdmission!=null&&copyRetirement==null,"Actual public copy grant lifetime unavailable");copyRetirement=publicCopyGrants.retire(actual,publicCopyAccess());s.verifyControllerNativeProof(copyRetirement);}}}
            return true;
        }
        private boolean handleExecutableMainStop(int signal)throws IOException{
            if(signal!=5||!nativeReleased||executableStartup==null)return false;long address=R8LinuxSyscallTrace.breakpointAddress(pid);boolean returning=startupMainReturnTrap!=null&&startupMainReturnTrap.address()==address;
            var trap=returning?startupMainReturnTrap:startupMainTrap;if(trap==null||trap.address()!=address)return false;
            live();need(pending==null&&!closed,"Actual executable C main stop occurred outside admitted payload");int code=R8LinuxSyscallTrace.breakpointSignalCode(pid);R8LinuxSyscallTrace.restoreBreakpoint(pid,trap,true);var regs=R8LinuxSyscallTrace.callRegisters(pid);need(regs.pc()==address,"Actual restored C main PC differs");String maps=text(proc.resolve("maps"));
            if(!returning){need(executableStartup.mainEntry()==null&&maps.lines().anyMatch(executableStartup.mainMapping()::equals)&&Arrays.equals(executableStartup.mainCode(),R8LinuxSyscallTrace.read(pid,address,executableStartup.mainCode().length)),"Actual C main entry source differs");long continuation=x64?ByteBuffer.wrap(R8LinuxSyscallTrace.read(pid,regs.sp(),8)).order(ByteOrder.LITTLE_ENDIAN).getLong():regs.registers().get(rv64?"ra":"x30").longValueExact();startupMainReturnMapping=actualFiniCallerMapping(continuation,maps);need(!nativeCallBreakpoints.containsKey(continuation)&&!serviceCallbacks.containsKey(continuation),"Actual C main continuation aliases observation trap");startupMainReturnTrap=R8LinuxSyscallTrace.installBreakpoint(pid,continuation);startupMainTrap=null;executableStartup.mainStop(false,regs,continuation,executableStartup.mainMapping(),code,witnessIdentity(),witnessProcess(),++traceStopOrdinal,stoppedNativeReader());}
            else{need(callAfter!=null&&actualFiniCallerMapping(address,maps).equals(startupMainReturnMapping),"Actual C main return lacks selected private call or approved CRT continuation");startupMainReturnTrap=null;executableStartup.mainStop(true,regs,address,startupMainReturnMapping,code,witnessIdentity(),witnessProcess(),++traceStopOrdinal,stoppedNativeReader());}
            return true;
        }
        private String actualFiniCallerMapping(long address,String maps)throws IOException{
            need(imageWitness!=null,"Actual shared finalizer loader image observations unavailable");List<String> matches=new ArrayList<>();
            for(String line:maps.lines().toList()){
                if(!executableMappingContains(line,address,x64?1:4))continue;
                String[] row=line.trim().split("\\s+",6);if(row.length!=6)continue;String[] device=row[3].split(":");if(device.length!=2)continue;
                String major=Long.toHexString(Long.parseLong(device[0],16)),minor=Long.toHexString(Long.parseLong(device[1],16));String inode=new java.math.BigInteger(row[4]).toString();
                if(imageWitness.images().stream().anyMatch(image->"DEPENDENCY".equals(image.role())&&image.path().equals(row[5])&&image.device().equals(major+":"+minor)&&image.inode().equals(inode)))matches.add(line);
            }
            need(matches.size()==1,"Actual shared finalizer return is outside observed loader dependency");return matches.get(0);
        }
        private boolean handleSharedFiniStop(int signal)throws IOException{
            if(signal!=5||!nativeReleased||sharedFini==null)return false;long address=R8LinuxSyscallTrace.breakpointAddress(pid);
            boolean returning=activeFini!=null&&address==activeFini.returnAddress();var trap=returning?activeFini.continuation():finiBreakpoints.get(address);
            if(trap==null)return false;live();need(pending==null&&!closed&&callAfter!=null&&exportEntry!=null,"Actual shared finalizer stop occurred outside observed completed export call");
            int signalCode=R8LinuxSyscallTrace.breakpointSignalCode(pid);R8LinuxSyscallTrace.restoreBreakpoint(pid,trap,true);var registers=R8LinuxSyscallTrace.callRegisters(pid);need(registers.pc()==address,"Actual shared finalizer restored PC differs");
            String maps=text(proc.resolve("maps"));R8GuardSupervisor s=supervisor();int index=sharedFiniObservations.size();
            need(index<sharedFini.entries().size(),"Actual shared finalizer stop exceeds retained dynamic population");FiniEntry selected=sharedFini.entries().get(index);
            var raw=s.retainNativeWitnessBytes("linux-native-shared-fini-gp","application/octet-stream",registers.gpBytes());
            Map<String,Object> evidence=Json.obj("kind",returning?"ACTUAL_LINUX_NATIVE_SHARED_FINI_RETURN":"ACTUAL_LINUX_NATIVE_SHARED_FINI_ENTRY","identity",witnessIdentity(),"process",witnessProcess(),"actual_fini_installation_ref",sharedFiniInstallation.wire(),"plan_index",Integer.toString(index),"program_counter",Long.toString(address),"stack_pointer",Long.toString(registers.sp()),"actual_raw_gp_ref",raw.wire(),"actual_instruction_restored",true,"actual_kernel_breakpoint_signal_code",Integer.toString(signalCode),"trace_stop_ordinal",Long.toString(++traceStopOrdinal));
            if(!returning){
                need(activeFini==null&&address==selected.address()&&maps.lines().anyMatch(selected.mapping()::equals)&&Arrays.equals(selected.original(),R8LinuxSyscallTrace.read(pid,address,selected.original().length)),"Actual shared finalizer entry order or mapping differs");finiBreakpoints.remove(address);
                byte[] slot=x64?R8LinuxSyscallTrace.read(pid,registers.sp(),8):null;long returnAddress=x64?ByteBuffer.wrap(slot).order(ByteOrder.LITTLE_ENDIAN).getLong():registers.registers().get(rv64?"ra":"x30").longValueExact();
                long callerStack=Math.addExact(registers.sp(),x64?8:0);String returnMapping=actualFiniCallerMapping(returnAddress,maps);
                need(returnAddress!=address&&!serviceCallbacks.containsKey(returnAddress)&&!nativeCallBreakpoints.containsKey(returnAddress)&&!finiBreakpoints.containsKey(returnAddress),"Actual shared finalizer continuation aliases observation trap");
                var continuation=R8LinuxSyscallTrace.installBreakpoint(pid,returnAddress);
                evidence.putAll(Json.obj("actual_return_address",Long.toString(returnAddress),"actual_mapping",selected.mapping(),"actual_return_mapping",returnMapping,"actual_return_slot_ref",slot==null?null:s.retainNativeWitnessBytes("linux-native-shared-fini-return-slot","application/octet-stream",slot).wire()));
                var ref=s.retainMetadata("linux-native-shared-fini-entry",evidence);s.verifyControllerNativeProof(ref);activeFini=new ActiveFini(index,returnAddress,callerStack,returnMapping,ref,continuation);
            }else{
                need(activeFini.index()==index&&registers.sp()==activeFini.callerStack()&&actualFiniCallerMapping(address,maps).equals(activeFini.returnMapping()),"Actual shared finalizer return stack or loader mapping differs");
                evidence.putAll(Json.obj("actual_return_address",Long.toString(address),"actual_mapping",activeFini.returnMapping(),"actual_entry_ref",activeFini.entry().wire()));
                var ref=s.retainMetadata("linux-native-shared-fini-return",evidence);s.verifyControllerNativeProof(ref);sharedFiniObservations.add(Json.obj("plan_index",Integer.toString(index),"entry_ref",activeFini.entry().wire(),"return_ref",ref.wire()));activeFini=null;
                for(int later=index+1;later<sharedFini.entries().size();later++)if(sharedFini.entries().get(later).address()==selected.address()){
                    need(Arrays.equals(selected.original(),R8LinuxSyscallTrace.read(pid,selected.address(),selected.original().length)),"Actual repeated shared finalizer source changed");finiBreakpoints.put(selected.address(),R8LinuxSyscallTrace.installBreakpoint(pid,selected.address()));break;
                }
            }
            return true;
        }
        private void requireServiceMapping(long address,long bytes,String maps)throws IOException{
            need(address>0&&bytes>0&&address<=Long.MAX_VALUE-bytes,"Actual service region extent differs");
            var transfer=protectedBackings.values().stream().filter(t->(t.role().startsWith("SERVICE_")||t.role().startsWith("NATIVE_SERVICE_")||Set.of("MEMORY_DIRECTORY","MEMORY_TABLE_DescriptorHeader","MEMORY_TABLE_AllocationHeader","MEMORY_TABLE_InitMapRecord","MEMORY_TABLE_SliceDescriptor","MEMORY_TABLE_FreeIntervalRecord","COMMON_LEDGER").contains(t.role()))&&address>=t.address()&&bytes<=t.bytes()&&address-t.address()<=t.bytes()-bytes).findFirst().orElseThrow(()->new IOException("Actual callback region outside independently admitted service backing"));
            requireProtectedMapping(transfer,maps);
        }
        private static void requireProtectedMapping(R8LinuxProtectedMapping.ManagerTransfer transfer,String maps)throws IOException{
            String[] dev=transfer.device().split(":");int matches=0;
            for(String line:maps.lines().toList()){
                String[] row=line.trim().split("\\s+",6);if(row.length<5)continue;String[] bounds=row[0].split("-"),device=row[3].split(":");if(bounds.length!=2||device.length!=2)continue;
                if(row[1].equals("rw-s")&&Long.parseUnsignedLong(bounds[0],16)==transfer.address()&&Long.parseUnsignedLong(bounds[1],16)==Math.addExact(transfer.address(),transfer.bytes())&&Long.parseUnsignedLong(row[2],16)==0&&row[4].equals(transfer.inode())&&Long.parseUnsignedLong(device[0],16)==Long.parseUnsignedLong(dev[0],16)&&Long.parseUnsignedLong(device[1],16)==Long.parseUnsignedLong(dev[1],16))matches++;
            }
            need(matches==1,"Actual writable protected backing identity differs");
        }
        private boolean handleServiceCallback(int signal)throws IOException{
            if(signal!=5||!nativeReleased||serviceCallbacks.isEmpty())return false;
            long address=R8LinuxSyscallTrace.breakpointAddress(pid);ServiceCallback callback=serviceCallbacks.get(address);if(callback==null)return false;
            live();need(pending==null&&!closed,"Actual service callback occurred during an unresolved syscall or closed admission");
            var call=R8LinuxSyscallTrace.readCallback(pid,address);String mappings=text(proc.resolve("maps"));
            int callExtent=R8LinuxSyscallTrace.callExtent(nativeTarget);need(mappings.lines().anyMatch(callback.mapping()::equals)&&executableMappingContains(callback.mapping(),call.continuation()-callExtent,callExtent),"Actual service callback return site lies outside the registered mapped image");
            int owner=actualTracerTid();
            var stopped=stoppedNativeReader();CallbackAccess access=new CallbackAccess(){
                private boolean countedPublished;
                @Override public byte[] read(long at,int count)throws IOException{return stopped.read(at,count);}
                @Override public String maps()throws IOException{return stopped.maps();}
                @Override public void writeDiagnosticStorage(R8GuardChannel.Ref proof,long at,byte[] expected,byte[] update)throws IOException{
                    need(actualTracerTid()==owner&&pending==null&&!closed&&expected.length==update.length&&expected.length>0&&expected.length<=512,"Actual diagnostic storage write differs");
                    var authority=supervisor();authority.verifyControllerNativeProof(proof);Map<String,Object> material=authority.readNativeAdmissionContent(proof);
                    need("ACTUAL_LINUX_SERVICE_DIAGNOSTIC_BACKING".equals(material.get("kind"))&&entry.lease().plan.identity().equals(material.get("identity"))&&entry.lease().id.equals(material.get("lease_id")),"Actual diagnostic storage authority differs");
                    long base=R8Budget.unsigned(material.get("address")),extent=R8Budget.unsigned(material.get("extent"));need(at>=base&&update.length<=extent&&at-base<=extent-update.length,"Actual diagnostic publication exceeds reserved backing");
                    var transfer=protectedBackings.values().stream().filter(t->"NATIVE_HEAP_ARENA".equals(t.role())&&base>=t.address()&&extent<=t.bytes()&&base-t.address()<=t.bytes()-extent).findFirst().orElseThrow(()->new IOException("Actual diagnostic backing outside protected native arena"));
                    requireProtectedMapping(transfer,maps());need(Arrays.equals(read(at,expected.length),expected),"Actual diagnostic prior bytes differ");R8LinuxSyscallTrace.write(pid,at,update);need(Arrays.equals(read(at,update.length),update),"Actual diagnostic publication readback differs");
                }
                @Override public void writeTerminalStorage(R8GuardChannel.Ref proof,long at,byte[] expected,byte[] update)throws IOException{
                    need(actualTracerTid()==owner&&pending==null&&!closed&&expected.length==update.length&&expected.length>0&&expected.length<=65536,"Actual terminal storage write differs");
                    var authority=supervisor();authority.verifyControllerNativeProof(proof);Map<String,Object> material=authority.readNativeAdmissionContent(proof);
                    need("ACTUAL_LINUX_SERVICE_TERMINAL_ROLE_ALLOCATION".equals(material.get("kind"))&&entry.lease().plan.identity().equals(material.get("identity"))&&entry.lease().id.equals(material.get("lease_id")),"Actual terminal storage authority differs");
                    long base=R8Budget.unsigned(material.get("address")),extent=R8Budget.unsigned(material.get("extent"));need(at>=base&&update.length<=extent&&at-base<=extent-update.length,"Actual terminal publication exceeds reserved backing");
                    var transfer=protectedBackings.values().stream().filter(t->"NATIVE_HEAP_ARENA".equals(t.role())&&base>=t.address()&&extent<=t.bytes()&&base-t.address()<=t.bytes()-extent).findFirst().orElseThrow(()->new IOException("Actual terminal backing outside protected native arena"));
                    requireProtectedMapping(transfer,maps());need(Arrays.equals(read(at,expected.length),expected),"Actual terminal prior bytes differ");R8LinuxSyscallTrace.write(pid,at,update);need(Arrays.equals(read(at,update.length),update),"Actual terminal publication readback differs");
                }
                @Override public Map<String,Long> countedOtherCounters()throws IOException{
                    need(actualTracerTid()==owner&&pending==null&&!closed,"Actual counted counter observation is outside the stopped service boundary");
                    maps();
                    long writes=0;for(Slot slot:entry.slots().values())writes=Math.addExact(writes,slot.written);
                    long streams=Math.addExact(entry.slots().get(entry.spec().stdout()).written,entry.slots().get(entry.spec().stderr()).written);
                    return Map.of("io_bytes",streams,"filesystem_write_bytes",writes);
                }
                @Override public void writeCountedPrefix(R8LinuxServiceCallback.CountedBuffer buffer,byte[] prefix)throws IOException{
                    need(actualTracerTid()==owner&&!countedPublished&&!closed&&pending==null&&buffer.receiving()&&buffer.requested()>0&&prefix.length>0&&prefix.length<=buffer.requested()&&buffer.extent()==buffer.requested(),"Actual counted prefix publication is outside the granted stopped receive");
                    var authority=supervisor();authority.verifyControllerNativeProof(buffer.evidence());
                    Map<String,Object> proof=authority.readNativeAdmissionContent(buffer.evidence());
                    need("ACTUAL_LINUX_COUNTED_BUFFER_ADMISSION".equals(proof.get("kind"))&&entry.lease().plan.identity().equals(proof.get("identity"))&&entry.lease().id.equals(proof.get("lease_id"))&&Boolean.TRUE.equals(proof.get("receiving")),"Actual counted prefix proof belongs to another service lease or direction");
                    Map<String,Long> fields=Map.ofEntries(Map.entry("descriptor",buffer.descriptor()),Map.entry("type_index",buffer.typeIndex()),Map.entry("allocation",buffer.allocation()),Map.entry("generation",buffer.generation()),Map.entry("offset",buffer.offset()),Map.entry("address",buffer.address()),Map.entry("extent",buffer.extent()),Map.entry("requested",buffer.requested()),Map.entry("pin",buffer.pinLease()),Map.entry("pin_observation",buffer.pinObservation()),Map.entry("backing_charge",buffer.backingCharge()),Map.entry("scope",buffer.scope()),Map.entry("actor",buffer.actor()),Map.entry("source_site",buffer.sourceSite()));
                    for(var field:fields.entrySet())need(field.getValue()==R8Budget.unsigned(proof.get(field.getKey())),"Actual counted prefix proof coordinates differ: "+field.getKey());
                    var transfer=protectedBackings.values().stream().filter(t->"NATIVE_HEAP_ARENA".equals(t.role())&&buffer.address()>=t.address()&&buffer.extent()<=t.bytes()&&buffer.address()-t.address()<=t.bytes()-buffer.extent()).findFirst().orElseThrow(()->new IOException("Actual counted receive range is outside protected native arena"));
                    requireProtectedMapping(transfer,maps());countedPublished=true;
                    for(int offset=0;offset<prefix.length;){
                        int count=Math.min(65536,prefix.length-offset);byte[] part=Arrays.copyOfRange(prefix,offset,offset+count);long at=Math.addExact(buffer.address(),offset);
                        R8LinuxSyscallTrace.write(pid,at,part);need(Arrays.equals(read(at,count),part),"Actual counted receive prefix readback differs");offset+=count;
                    }
                }
                @Override public void compareAndWrite(long at,byte[] expected,byte[] update)throws IOException{
                    need(actualTracerTid()==owner&&expected.length==update.length&&expected.length>0&&expected.length<=65536&&callback.writable().stream().anyMatch(region->region.contains(at,update.length)),"Actual service callback mutation exceeds its independently granted region");
                    requireServiceMapping(at,update.length,maps());need(Arrays.equals(read(at,expected.length),expected),"Actual service result prior bytes differ");
                    R8LinuxSyscallTrace.write(pid,at,update);need(Arrays.equals(read(at,update.length),update),"Actual service result mutation readback differs");
                }
            };
            need(callbackObservations.size()<((R8Policy.Grant)entry.spec().control().get("grant")).profile().cap("record_count"),"Actual callback observation record allowance exhausted");
            CallbackEntry actual=new CallbackEntry(address,call.continuation(),call.stack(),call.context(),call.plan(),call.arguments(),call.result(),R8LinuxSyscallTrace.registers(pid));
            CallbackResult result=Objects.requireNonNull(callback.handler().invoke(actual,access));
            R8GuardSupervisor supervisor=(R8GuardSupervisor)entry.spec().control().get("actualGuardSupervisor");supervisor.verifyControllerNativeProof(result.actualTerminal());
            Map<String,Object> proof=supervisor.readNativeAdmissionContent(result.actualTerminal());need(entry.lease().id.equals(proof.get("lease_id")),"Actual callback terminal belongs to another lease");
            var observed=supervisor.retainMetadata("linux-native-service-callback-return",Json.obj("kind","ACTUAL_LINUX_NATIVE_SERVICE_CALLBACK_RETURN","identity",entry.lease().plan.identity(),"lease_id",entry.lease().id,"symbol",callback.symbol(),"address",Long.toString(address),"return_address",Long.toString(call.continuation()),"actual_argument_frame",Long.toString(call.arguments()),"actual_result_frame",Long.toString(call.result()),"actual_private_status",Integer.toString(result.status()),"actual_provider_terminal_ref",result.actualTerminal().wire()));
            supervisor.verifyControllerNativeProof(observed);R8LinuxSyscallTrace.returnCallback(pid,call,result.status());callbackObservations.add(observed);return true;
        }
        void releaseNative()throws IOException{gateCall(()->{need(loaderBarrier!=null&&publishedLoaderAnchors>0&&callbackInstallationsObserved&&imageWitness!=null,"Actual native loader, process witness or service callback startup publication missing");need(serviceBackend==null||!serviceBackend.unknown()&&(initialOpenAuthority&&!serviceInitialIssues.isEmpty()||serviceBackend.ownedStreamAvailable()),"Actual initial file-open authority or trusted owned-stream handle unavailable");need(!imageWitness.shared()||sharedFiniInstallation!=null,"Actual requested shared finalizer population unavailable before payload release");need(nativeCall==null||!"EXE".equals(nativeCall.admitted().get("artifact_kind"))||executableStartup!=null&&startupMainTrap!=null,"Actual executable C main/private entry witness unavailable before payload release");startupSample(true);nativeReleased=true;return null;});await(nativeResume,deadline);}
        Map<String,Object> kernelExit(){if(!done.isDone())return null;return exitObservation;}
        Map<String,Object> awaitNativeExit()throws IOException{await(done,System.nanoTime()+500_000_000L);return exitObservation;}
        private void nativeHold()throws Exception{while(!nativeReleased&&!closed&&System.nanoTime()<deadline){startupSample(false);GateRequest<?> request=gateRequests.poll(5,TimeUnit.MILLISECONDS);if(request!=null)request.perform();}need(nativeReleased&&!closed,"Actual protected Linux root startup never released");R8LinuxSyscallTrace.next(pid,0);nativeResume.complete(null);}
        private static <T>T await(CompletableFuture<T> value,long deadline)throws IOException{
            try{long left=deadline-System.nanoTime();need(left>0||value.isDone(),"Actual trace observation deadline exceeded");return value.get(Math.max(0,left),TimeUnit.NANOSECONDS);}
            catch(InterruptedException failure){Thread.currentThread().interrupt();throw new IOException("Actual trace observation interrupted",failure);}catch(ExecutionException|TimeoutException failure){throw new IOException("Actual trace observation unavailable",failure);}
        }
        private void live()throws IOException{
            need(leafKey.equals(Files.readAttributes(leaf,BasicFileAttributes.class,NOFOLLOW).fileKey())&&R8FileIdentity.identity(entry.spec().approvedRoot()).equals(entry.rootIdentity()),"Actual traced domain identity changed");
            String stat=text(proc.resolve("stat"));int end=stat.lastIndexOf(')');need(end>0&&stat.substring(end+2).split("\\s+")[19].equals(generation),"Actual traced process generation changed");
        }
        private void capture(){
            try{
                live();Path callerStatus=proc.resolve("task").resolve(Integer.toString(caller)).resolve("status");need(Integer.parseInt(field(callerStatus,"Tgid:"))==pid,"Actual exec caller moved out of process group");
                R8LinuxSyscallTrace.seize(caller);int tracer=R8LinuxClock.currentTid();need(Integer.parseInt(field(callerStatus,"TracerPid:"))==tracer,"Actual ptrace ownership readback differs");
                attached.complete(Json.obj("actual_kernel_ptrace_seize",true,"actual_tracee_tid",Integer.toString(caller),"actual_gate_pid",Integer.toString(pid),"actual_tracer_tid",Integer.toString(tracer),"trace_exec",true,"trace_syscall_good",true,"exit_kill",true));
                boolean executed=false,initialExecReturnPossible=true,interruptOutstanding=false;
                long nextDrain=System.nanoTime();
                while(System.nanoTime()<deadline){
                    Integer status=R8LinuxSyscallTrace.poll(pid);if(status==null&&!executed&&caller!=pid)status=R8LinuxSyscallTrace.poll(caller);
                    if(status==null){
                        if(nativeReleased&&pending==null&&!interruptOutstanding&&System.nanoTime()>=nextDrain){R8LinuxSyscallTrace.interrupt(pid);interruptOutstanding=true;}
                        Thread.sleep(1);continue;
                    }
                    if(!R8LinuxSyscallTrace.stopped(status)){exitObservation=R8LinuxSyscallTrace.terminal(status);complete=executed&&(pending==null||pending.slot()==null);done.complete(null);return;}
                    int signal=R8LinuxSyscallTrace.signal(status),event=R8LinuxSyscallTrace.event(status);
                    if(!executed){
                        need(event==R8LinuxSyscallTrace.EXEC_EVENT&&signal==5,"Unexpected kernel event before actual linker exec");verifyExec();executed=true;
                        String observedMaps=nativeRoot()?text(proc.resolve("maps")):null;if(observedMaps!=null)initialExecMaps=observedMaps.getBytes(StandardCharsets.UTF_8);
                        exec.complete(Json.obj("actual_exec_event",true,"actual_pid",Integer.toString(pid),"generation",generation,"actual_program_sha256",entry.spec().control().get("executableSha256"),"one_actual_thread",true,"actual_output_streams_observed",true,"actual_exec_stop_registers",nativeRoot()?R8LinuxSyscallTrace.registers(pid):null,"actual_exec_stop_maps",observedMaps));
                        if(closed){kill();continue;}if(nativeRoot())nativeHold();else R8LinuxSyscallTrace.next(pid,0);continue;
                    }
                    if(event==R8LinuxSyscallTrace.INTERRUPT_EVENT&&signal==5&&nativeReleased){
                        interruptOutstanding=false;
                        if(pending==null){drainNativeAtStop();nextDrain=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(25);}
                        if(closed){kill();continue;}R8LinuxSyscallTrace.next(pid,0);continue;
                    }
                    if(event!=0)throw new IOException("Unexpected post-exec process trace event");
                    if(signal==R8LinuxSyscallTrace.SYSCALL_STOP){
                        interruptOutstanding=false;var syscall=R8LinuxSyscallTrace.syscall(pid);
                        if(syscall.phase()==1){initialExecReturnPossible=false;need(pending==null,"Actual syscall entry omitted prior return");entered++;if(closed){kill();continue;}try{pending=before(syscall);}catch(Rejected deniedCall){recordMappingReturn(null,true);denied=true;reason=deniedCall.getMessage();kill();continue;}}
                        else if(initialExecReturnPossible&&pending==null&&!syscall.error()&&syscall.result()==0){initialExecReturnPossible=false;}
                        else {need(pending!=null,"Actual syscall return omitted entry");after(pending,syscall);pending=null;returned++;}
                        if(nativeReleased&&pending==null&&System.nanoTime()>=nextDrain){drainNativeAtStop();nextDrain=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(25);}
                        if(closed){kill();continue;}R8LinuxSyscallTrace.next(pid,0);
                    }else{
                        if(pending!=null&&pending.slot()!=null)throw new IOException("Signal interrupted actual mutating syscall before its return");
                        if(handleExecutableMainStop(signal)||handleNativeCallStop(signal)||handleSharedFiniStop(signal)||handleServiceCallback(signal)){if(closed){kill();continue;}R8LinuxSyscallTrace.next(pid,0);}else R8LinuxSyscallTrace.next(pid,signal);
                    }
                }
                throw new IOException("Actual complete kernel trace terminal observation deadline exceeded");
            }catch(Throwable failure){reason=Objects.toString(failure.getMessage(),failure.getClass().getName());attached.completeExceptionally(failure);exec.completeExceptionally(failure);nativeResume.completeExceptionally(failure);for(GateRequest<?> request:gateRequests)request.result().completeExceptionally(failure);complete=false;try{kill();}catch(IOException ignored){}done.complete(null);}
        }
        private void drainNativeAtStop()throws IOException{
            try{((R8ProtectedNativeManagedPlan)entry.lease().reservation.managed()).drainLinuxAtStop(entry.lease(),stoppedNativeReader());}
            catch(R8ExecutionGuard.GuardFailure|RuntimeException failure){throw new IOException("Actual stopped native evidence drain unresolved",failure);}
        }
        private static int actualTracerTid()throws IOException{
            try{return R8LinuxClock.currentTid();}catch(Exception failure){throw new IOException("Actual Linux tracer thread identity unavailable",failure);}
        }
        private R8LinuxRuntimeTransactions.LiveExitReader stoppedNativeReader()throws IOException{
            live();int owner=actualTracerTid();
            try(var tasks=Files.list(proc.resolve("task"))){need(tasks.count()==1,"Actual protected native observation requires one admitted stopped thread");}
            need(nativeReleased&&Integer.parseInt(field(proc.resolve("status"),"TracerPid:"))==owner,"Actual native stopped reader lacks ptrace ownership");
            return new R8LinuxRuntimeTransactions.LiveExitReader(){
                private void verify()throws IOException{live();need(actualTracerTid()==owner&&Integer.parseInt(field(proc.resolve("status"),"TracerPid:"))==owner,"Actual native stopped reader changed owner");}
                @Override public byte[] read(long address,int bytes)throws IOException{verify();return R8LinuxSyscallTrace.read(pid,address,bytes);}
                @Override public String maps()throws IOException{verify();return text(proc.resolve("maps"));}
                @Override public void compareAndWrite(long address,byte[] expected,byte[] update)throws IOException{
                    verify();need(expected.length==update.length&&(expected.length==8||expected.length==16)&&address>0,"Actual native acknowledgement extent differs");
                    R8LinuxProtectedMapping.ManagerTransfer transfer=protectedBackings.values().stream().filter(t->address>=t.address()&&address<=Math.addExact(t.address(),t.bytes())-update.length).findFirst().orElseThrow(()->new IOException("Native acknowledgement is outside admitted shared mapping"));
                    long offset=address-transfer.address();
                    boolean permitted=switch(transfer.role()){
                        case "COMMON_LEDGER" -> expected.length==8&&offset==R8NativeSidecars.fieldOffset("LedgerDirectoryPrefix","next_identity");
                        case "NATIVE_OUTCOME_DIRECTORY" -> expected.length==16&&offset==R8NativeActorLowering.offset(R8NativeActorLowering.OUTCOMES,"retained_through");
                        case "PRIVATE_CALL_RECORDS" -> expected.length==8&&offset%R8NativePrivateReceipts.recordBytes(1)==1040;
                        default -> false;
                    };
                    need(permitted,"Actual native acknowledgement field is outside the retention contract");
                    String[] device=transfer.device().split(":");int matches=0;
                    for(String line:maps().lines().toList()){
                        String[] row=line.trim().split("\\s+",6);if(row.length<5)continue;String[] bounds=row[0].split("-"),dev=row[3].split(":");if(bounds.length!=2||dev.length!=2)continue;
                        if(Long.parseUnsignedLong(bounds[0],16)==transfer.address()&&Long.parseUnsignedLong(bounds[1],16)==Math.addExact(transfer.address(),transfer.bytes())&&row[1].equals("rw-s")&&Long.parseUnsignedLong(row[2],16)==0&&Long.parseUnsignedLong(dev[0],16)==Long.parseUnsignedLong(device[0],16)&&Long.parseUnsignedLong(dev[1],16)==Long.parseUnsignedLong(device[1],16)&&row[4].equals(transfer.inode()))matches++;
                    }
                    need(matches==1&&Arrays.equals(read(address,expected.length),expected),"Actual native acknowledgement mapping or prior bytes differ");
                    R8LinuxSyscallTrace.write(pid,address,update);
                    need(Arrays.equals(read(address,update.length),update),"Actual native acknowledgement readback differs");
                }
            };
        }
        private void kill()throws IOException{closed=true;need(leafKey.equals(Files.readAttributes(leaf,BasicFileAttributes.class,NOFOLLOW).fileKey()),"Actual linked cgroup changed before scoped stop");Files.writeString(leaf.resolve("cgroup.kill"),"1",StandardCharsets.UTF_8);}
        private void verifyExec()throws Exception{
            live();try(var tasks=Files.list(proc.resolve("task"))){need(tasks.count()==1,"Actual linker image has an unexpected actor thread");}
            Path expected=Path.of(entry.spec().argv().get(0));if(!expected.startsWith(entry.spec().approvedRoot()))expected=Path.of((String)entry.spec().control().get("isolationRoot")).resolve(expected.toString().substring(1));
            need(Files.isSameFile(proc.resolve("exe"),expected)&&digest(expected,268_435_456L).equals(entry.spec().control().get("executableSha256")),"Actual linker image pin differs at kernel exec-stop");
            for(Slot slot:entry.slots().values()){
                if(slot.path.equals(entry.spec().stdout())||slot.path.equals(entry.spec().stderr())){
                    int fd=slot.path.equals(entry.spec().stdout())?1:2;need(Files.isSameFile(proc.resolve("fd/"+fd),slot.path)&&Files.size(slot.path)==0,"Actual trusted pre-exec output descriptor differs");observeEntry(slot);
                }else need(absent(slot.path),"Actual non-stream output created before image execution");
            }
        }
        private static final class Rejected extends IOException{Rejected(String reason){super(reason);}}
        private static void admit(boolean value,String reason)throws Rejected{if(!value)throw new Rejected(reason);}
        private static Pending passive(String kind){return new Pending(kind,null,0,false,0,-1);}
        private int number(long n){return Math.toIntExact(n);}
        private boolean syscall(long n,int x,int arm){return n==(x64?x:arm);}
        private void startMappingObservation(R8LinuxSyscallTrace.Syscall actual)throws IOException{
            if(!nativeRoot())return;long n=actual.number();
            boolean mapping=x64?Set.of(9L,10L,11L,25L,30L,67L,216L,329L,59L,322L).contains(n):Set.of(222L,226L,215L,216L,196L,197L,234L,288L,221L,281L).contains(n);
            if(mapping){need(mappingPending==null,"Actual mapping syscall entry omitted prior return");mappingPending=actual;mappingOrdinal=entered;}
        }
        private void recordMappingReturn(R8LinuxSyscallTrace.Syscall observed,boolean beforeKernelDenied)throws IOException{
            if(mappingPending==null)return;
            var enteredMapping=mappingPending;mappingPending=null;byte[] maps=null;
            if(!beforeKernelDenied){need(observed!=null&&observed.phase()==2,"Actual mapping syscall return missing");if(!observed.error())try{maps=text(proc.resolve("maps")).getBytes(StandardCharsets.UTF_8);}catch(IOException unavailable){mappingCoverage=false;}}
            R8Policy.Grant grant=(R8Policy.Grant)entry.spec().control().get("grant");long bytes=maps==null?0:maps.length;
            if(mappingEvents.size()>=grant.profile().cap("record_count")||bytes>grant.profile().cap("artifact_bytes")-mappingBytes){mappingCoverage=false;return;}
            mappingBytes=Math.addExact(mappingBytes,bytes);mappingEvents.add(new R8LinuxNativeImageWitness.MappingEvent(mappingOrdinal,enteredMapping.number(),enteredMapping.arguments(),beforeKernelDenied?-1:observed.result(),beforeKernelDenied||observed.error(),beforeKernelDenied,maps));
        }
        private Pending before(R8LinuxSyscallTrace.Syscall actual)throws IOException{
            live();startMappingObservation(actual);long n=actual.number();long[] a=actual.arguments();calls.merge(Long.toUnsignedString(n),1L,Math::addExact);
            if(syscall(n,1,64)||syscall(n,18,68)||syscall(n,20,66)){
                Slot slot=descriptor(number(a[0]));admit(slot!=null,"Actual LINK write to a non-reserved descriptor");long requested=a[2];
                if(syscall(n,20,66)){admit(requested>=0&&requested<=1024,"Actual LINK iovec population exceeds guard");byte[] bytes=R8LinuxSyscallTrace.read(pid,a[1],Math.toIntExact(requested*16));ByteBuffer iov=ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);requested=0;for(int i=0;i<bytes.length;i+=16){long count=iov.getLong(i+8);admit(count>=0,"Actual LINK iovec extent invalid");requested=Math.addExact(requested,count);}}
                long pos=syscall(n,18,68)?a[3]:descriptorPosition(number(a[0]),slot);admit(requested>=0&&pos>=0&&requested<=slot.bounds.writes()-slot.written&&pos<=slot.bounds.extent()&&requested<=slot.bounds.extent()-pos,"Actual LINK write would consume beyond the slot reservation");
                if(slot.path.equals(entry.spec().stdout())||slot.path.equals(entry.spec().stderr())){
                    Slot stdout=entry.slots().get(entry.spec().stdout()),stderr=entry.slots().get(entry.spec().stderr());String metric=slot==stdout?"stdout_bytes":"stderr_bytes";
                    admit(requested<=entry.lease().reservation.bound(metric)-slot.written&&requested<=entry.lease().reservation.bound("io_bytes")-Math.addExact(stdout.written,stderr.written),"Actual LINK stream write would exceed its pre-reserved cumulative stream counter");
                }
                return new Pending("WRITE",slot,requested,true,Files.size(slot.path),-1);
            }
            if(syscall(n,2,-1)||syscall(n,257,56)){
                boolean legacy=syscall(n,2,-1);int dir=legacy?-100:number(a[0]);String path=R8LinuxSyscallTrace.string(pid,a[legacy?0:1],4096);long flags=a[legacy?1:2];
                // O_TMPFILE includes O_DIRECTORY; the extra high bit is the actual temporary-file creation request.
                admit((flags&0x400000)==0,"Actual unregistered temporary file creation denied");
                if((flags&(3|0x40|0x200|0x400))==0)return passive("READ_OPEN");
                Slot slot=pathSlot(dir,path);admit(slot!=null,"Actual LINK open would create or mutate an unreserved path");boolean existing=!absent(slot.path);
                if(existing){need(slot.identity!=null&&slot.identity.equals(R8Policy.stableFileIdentity(slot.path)),"Actual LINK slot identity changed before open");}else admit((flags&0x40)!=0&&slot.created<slot.bounds.entries(),"Actual LINK entry creation exceeds reservation");
                if((flags&0x40)!=0){long mode=a[legacy?2:3];long umask=Long.parseLong(field(proc.resolve("status"),"Umask:"),8);admit((mode&~0777L)==0&&((mode&~umask)&0022)==0,"Actual LINK creation mode would leave an unprotected file");}
                return new Pending("OPEN",slot,0,existing,existing?Files.size(slot.path):0,-1);
            }
            if(syscall(n,77,46)||syscall(n,76,45)){
                Slot slot=syscall(n,77,46)?descriptor(number(a[0])):knownSlot(pathSlot(-100,R8LinuxSyscallTrace.string(pid,a[0],4096)));admit(slot!=null&&a[1]>=0&&a[1]<=slot.bounds.extent(),"Actual LINK truncate exceeds exact output extent");
                return new Pending("TRUNCATE",slot,0,true,Files.size(slot.path),a[1]);
            }
            if(syscall(n,90,-1)||syscall(n,91,52)||syscall(n,268,53)){
                Slot slot;long mode;if(syscall(n,91,52)){slot=descriptor(number(a[0]));mode=a[1];}else if(syscall(n,90,-1)){slot=knownSlot(pathSlot(-100,R8LinuxSyscallTrace.string(pid,a[0],4096)));mode=a[1];}else{slot=knownSlot(pathSlot(number(a[0]),R8LinuxSyscallTrace.string(pid,a[1],4096)));mode=a[2];}
                admit(slot!=null&&(mode&~0777L)==0&&(mode&0022)==0,"Actual LINK permission change would escape the reserved output");return new Pending("MODE",slot,0,true,Files.size(slot.path),-1);
            }
            if(syscall(n,87,-1)||syscall(n,263,35)){
                Slot slot=knownSlot(syscall(n,87,-1)?pathSlot(-100,R8LinuxSyscallTrace.string(pid,a[0],4096)):pathSlot(number(a[0]),R8LinuxSyscallTrace.string(pid,a[1],4096)));
                admit(slot!=null&&slot.identity!=null&&!absent(slot.path)&&(syscall(n,87,-1)||a[2]==0),"Actual LINK removal outside its exact output slot");return new Pending("UNLINK",slot,0,true,Files.size(slot.path),-1);
            }
            if(syscall(n,9,222)){admit((a[3]&0x0f)==2||(a[3]&0x20)!=0&&a[4]==-1,"Actual file-shared mapping would bypass cumulative output metering");if(nativeRoot()&&(a[3]&(0x10|0x100000))!=0)admit(!overlapsProtected(a[0],a[1]),"Actual fixed mapping would replace a protected native backing");return passive("PRIVATE_MAP");}
            if(nativeRoot()&&(syscall(n,10,226)||syscall(n,11,215)||syscall(n,28,233)||syscall(n,25,216))){
                admit(!overlapsProtected(a[0],a[1]),"Actual native memory operation would modify protected backing custody");
                if(syscall(n,25,216)&&(a[3]&2)!=0)admit(!overlapsProtected(a[4],a[2]),"Actual native remapping would replace a protected backing");
                return passive("PRIVATE_MEMORY_CONTROL");
            }
            if(syscall(n,72,25)){admit(Set.of(0L,1L,2L,3L,4L,1030L).contains(a[1]),"Actual unadmitted LINK fcntl mutation");return passive("FD_CONTROL");}
            if(syscall(n,16,29)){admit(a[1]==0x5401L||a[1]==0x541bL||a[1]==0x5413L,"Actual unadmitted LINK ioctl");return passive("FD_QUERY");}
            if(syscall(n,302,261)){admit(a[2]==0&&(a[0]==0||a[0]==pid),"Actual LINK resource limit mutation denied");return passive("LIMIT_QUERY");}
            if(rv64&&n==258){ // Linux v6.12 __NR_riscv_hwprobe (arch-specific slot 14).
                R8Policy.Grant grant=(R8Policy.Grant)entry.spec().control().get("grant");
                admit(a[1]>0&&a[1]<=grant.profile().cap("record_count")&&a[1]<=Long.MAX_VALUE/16&&a[0]>0&&a[2]>=0&&a[2]<=grant.profile().cap("per_file_bytes")&&(a[2]==0?a[3]==0:a[3]>0)&&(a[4]==0||a[4]==1),"Actual RV64 hardware query exceeds the admitted bounds");
                if(nativeRoot())admit(!overlapsProtected(a[0],16*a[1])&&(a[3]==0||!overlapsProtected(a[3],a[2])),"Actual RV64 hardware query would write a protected native backing");
                return passive("RV64_HARDWARE_QUERY");
            }
            if(rv64&&n==259){ // Linux __NR_riscv_flush_icache: local/all threads of this process.
                admit(a[0]>=0&&a[1]>=a[0]&&(a[2]==0||a[2]==1),"Actual RV64 instruction-cache control arguments unavailable");
                return passive("RV64_LOCAL_ICACHE");
            }
            // Process creation, socket/IPC, write-capable mappings, renames, io_uring,
            // arbitrary ioctls and unidentified future syscalls never pass this entry gate.
            Set<Long> allowed=x64?SAFE_X64:SAFE_A64;admit(allowed.contains(n),"Actual LINK syscall not admitted before execution: "+n);
            boolean exiting=syscall(n,60,93)||syscall(n,231,94);
            if(exiting&&nativeRoot()&&nativeReleased){
                try{var reader=stoppedNativeReader();((R8ProtectedNativeManagedPlan)entry.lease().reservation.managed()).captureLinuxBeforeExit(entry.lease(),reader);if(executableStartup!=null)executableStartup.captureExit(reader);}catch(R8ExecutionGuard.GuardFailure|RuntimeException failure){throw new IOException("Actual native pre-exit receipt capture unresolved",failure);}
            }
            return passive(exiting?"EXIT":"READ_OR_LOCAL");
        }
        private boolean overlapsProtected(long address,long bytes){if(address<0||bytes<0||address>Long.MAX_VALUE-bytes)return true;long end=address+bytes;return protectedBackings.values().stream().anyMatch(t->address<Math.addExact(t.address(),t.bytes())&&t.address()<end);}
        private static final Set<Long> SAFE_X64=Set.of(0L,3L,4L,5L,6L,7L,8L,10L,11L,12L,13L,14L,15L,17L,19L,21L,23L,24L,25L,28L,32L,33L,35L,39L,60L,63L,79L,89L,96L,97L,98L,99L,102L,104L,107L,108L,110L,131L,137L,138L,158L,186L,202L,204L,217L,218L,228L,229L,231L,262L,267L,269L,273L,292L,318L,332L,334L,439L);
        private static final Set<Long> SAFE_A64=Set.of(23L,24L,48L,57L,61L,62L,63L,65L,67L,78L,79L,80L,93L,94L,96L,98L,99L,101L,113L,114L,132L,134L,135L,139L,160L,163L,165L,168L,169L,172L,173L,174L,175L,176L,177L,178L,179L,214L,215L,216L,226L,233L,278L,291L,293L,439L);
        private void after(Pending action,R8LinuxSyscallTrace.Syscall observation)throws IOException{
            recordMappingReturn(observation,false);
            if(action.slot()==null)return;Slot slot=action.slot();long result=observation.result();
            switch(action.kind()){
                case "WRITE"->{if(!observation.error()){need(result>=0&&result<=action.maximum(),"Actual LINK write return exceeded reservation");slot.operations=Math.incrementExact(slot.operations);slot.written=Math.addExact(slot.written,result);}need(slot.identity.equals(R8Policy.stableFileIdentity(slot.path))&&Files.size(slot.path)<=slot.bounds.extent(),"Actual LINK file identity/extent changed after write");}
                case "OPEN"->{if(!absent(slot.path)){if(!action.existing())observeEntry(slot);else need(slot.identity.equals(R8Policy.stableFileIdentity(slot.path)),"Actual LINK open replaced a known entry");need(Files.size(slot.path)<=slot.bounds.extent(),"Actual LINK open extent exceeded");}if(!observation.error())need(descriptor(number(result))==slot,"Actual LINK open returned a different file descriptor");}
                case "TRUNCATE"->{if(!observation.error())need(Files.size(slot.path)==action.expectedExtent(),"Actual LINK truncate extent differs");need(slot.identity.equals(R8Policy.stableFileIdentity(slot.path)),"Actual LINK truncate identity changed");}
                case "MODE"->need(slot.identity.equals(R8Policy.stableFileIdentity(slot.path)),"Actual LINK mode change identity changed");
                case "UNLINK"->{if(!observation.error())need(absent(slot.path),"Actual LINK removed entry remains present");}
                default->throw new IOException("Unrecognized actual mutating LINK syscall");
            }
        }
        private long descriptorPosition(int fd,Slot slot)throws IOException{
            Path info=proc.resolve("fdinfo/"+fd);long flags=Long.parseLong(field(info,"flags:"),8);return (flags&0x400)!=0?Files.size(slot.path):Long.parseLong(field(info,"pos:"));
        }
        private Slot descriptor(int fd)throws IOException{
            if(fd<0)return null;Path actual=proc.resolve("fd/"+fd);if(!Files.exists(actual))return null;
            for(Slot slot:entry.slots().values())if(!absent(slot.path)&&Files.isSameFile(actual,slot.path)){
                need(slot.identity!=null&&slot.identity.equals(R8Policy.stableFileIdentity(slot.path)),"Actual LINK descriptor refers to a replaced output entry");return slot;
            }return null;
        }
        private Slot pathSlot(int dir,String name)throws IOException{
            Path path=Path.of(name);if(!path.isAbsolute()){
                Path base=proc.resolve(dir==-100?"cwd":"fd/"+dir);if(!Files.isSameFile(base,entry.spec().approvedRoot())||path.getNameCount()!=1)return null;path=entry.spec().approvedRoot().resolve(path);
            }
            if(!path.equals(path.normalize())||!entry.spec().approvedRoot().equals(path.getParent()))return null;
            Slot slot=entry.slots().get(path);if(slot!=null&&!absent(path)){var attributes=Files.readAttributes(path,BasicFileAttributes.class,NOFOLLOW);need(attributes.isRegularFile()&&!attributes.isSymbolicLink()&&!attributes.isOther(),"Actual LINK output path is not a regular rooted file");}
            return slot;
        }
        private Slot knownSlot(Slot slot)throws IOException{
            if(slot==null||absent(slot.path))return null;need(slot.identity!=null&&slot.identity.equals(R8Policy.stableFileIdentity(slot.path)),"Actual LINK pathname refers to a replaced output entry");return slot;
        }
        private void observeEntry(Slot slot)throws IOException{
            var attributes=Files.readAttributes(slot.path,BasicFileAttributes.class,NOFOLLOW);need(attributes.isRegularFile()&&!attributes.isSymbolicLink()&&!attributes.isOther(),"Actual LINK created entry is not a regular file");
            slot.identity=R8Policy.stableFileIdentity(slot.path);slot.created=Math.incrementExact(slot.created);need(slot.created<=slot.bounds.entries(),"Actual LINK creation count exceeded reservation");
        }
        private record ServiceTotals(Map<String,Long> counters,Map<String,Long> files,List<Map<String,Object>> effects,List<R8GuardChannel.Ref> observations,List<Map<String,Object>> finalFiles){}
        /** Independently retained kernel service terminal occurrences must reconcile to the
         * actual backend's current cumulative ledger before settlement is possible. */
        private ServiceTotals serviceTotals()throws IOException{
            Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> actualEffects=new LinkedHashMap<>();
            Map<String,Long> counters=new LinkedHashMap<>(),files=new LinkedHashMap<>();
            Map<String,Map<String,Object>> createdIdentity=new LinkedHashMap<>();Set<String> liveSlots=new HashSet<>();
            for(var file:entry.serviceFiles().entrySet())if(file.getValue().allowance().existing())liveSlots.add(file.getKey());
            record HeldObservation(String slot,String root,String pathHash,String digest,Map<String,Object> identity,Map<String,Object> rootIdentity,Map<String,Object> parentIdentity,R8GuardChannel.Ref evidence){}
            Map<Map<String,Object>,HeldObservation> heldIdentities=new LinkedHashMap<>();
            Map<Map<String,Object>,String> openedHandles=new HashMap<>();
            List<R8GuardChannel.Ref> refs=List.of();
            if(serviceBackend!=null){
                need(!serviceBackend.unknown(),"Actual controller service settlement unresolved");refs=serviceBackend.observations();
                need(new HashSet<>(refs).size()==refs.size(),"Actual controller service observation repeated");
                var supervisor=supervisor();Set<R8GuardChannel.Ref> dispatches=new HashSet<>();
                for(var ref:refs){
                    supervisor.verifyControllerNativeProof(ref);Map<String,Object> terminal=supervisor.readNativeAdmissionContent(ref);
                    need("ACTUAL_LINUX_OS_SERVICE_TERMINAL_OBSERVATION".equals(terminal.get("kind"))&&entry.lease().plan.identity().equals(terminal.get("identity"))&&entry.lease().id.equals(terminal.get("lease_id"))&&"STARTED".equals(terminal.get("start"))&&Set.of("COMPLETED","KNOWN_ERROR","PARTIAL").contains(terminal.get("outcome")),"Actual controller service terminal occurrence differs or remains unknown");
                    var dispatchRef=R8GuardChannel.Ref.read(terminal.get("actual_dispatch_intent_ref"));need(dispatches.add(dispatchRef),"Actual controller service dispatch repeated");supervisor.verifyControllerNativeProof(dispatchRef);Map<String,Object> dispatch=supervisor.readNativeAdmissionContent(dispatchRef);
                    need("ACTUAL_LINUX_OS_SERVICE_DISPATCH_INTENT".equals(dispatch.get("kind"))&&entry.lease().plan.identity().equals(dispatch.get("identity"))&&entry.lease().id.equals(dispatch.get("lease_id"))&&Objects.equals(terminal.get("key"),dispatch.get("key"))&&Objects.equals(terminal.get("service_id"),dispatch.get("service_id"))&&Objects.equals(terminal.get("effect_id"),dispatch.get("effect_id")),"Actual service request and terminal occurrence differ");
                    var effect=new R8EffectBroker.EffectKey(Json.text(dispatch.get("effect_id")),Json.text(dispatch.get("service_id")),(String)dispatch.get("resource_id"));
                    var bound=entry.lease().reservation.effects().get(effect);need(bound!=null,"Actual service dispatch is outside protected effect reservation");
                    Map<String,Object> facts=Json.object(terminal.get("actual_kernel_observation"));
                    boolean receiving="io.stream.read".equals(effect.serviceId()),sending="io.stream.write".equals(effect.serviceId());
                    long transferred=0;Map<String,Long> expectedCounters=new LinkedHashMap<>(counters);
                    if(receiving||sending){
                        Map<String,Object> operands=Json.object(dispatch.get("actual_operand_scope")),handle=Json.object(operands.get("owned_handle"));
                        need(handle.equals(facts.get("owned_handle"))&&effect.resourceId()!=null&&effect.resourceId().equals(openedHandles.get(handle))&&Boolean.TRUE.equals(facts.get("actual_count_known"))&&Boolean.TRUE.equals(facts.get("actual_cursor_confirmed")),"Actual counted dispatch lacks observed owned file, accepted count and serialized cursor");
                        long requested=serviceAmount(operands.get("requested"));transferred=serviceAmount(facts.get("count"));
                        need(requested>0&&transferred<=requested,"Actual counted service extent differs");
                        long before=serviceAmount(facts.get("actual_cursor_before")),after=serviceAmount(facts.get("actual_cursor_after")),nativeErrno=serviceAmount(terminal.get("native_errno"));
                        var beforeFile=Json.object(facts.get("actual_file_identity_before"));var afterFile=Json.object(facts.get("actual_file_identity_after"));
                        need(sameServiceFile(beforeFile,afterFile),"Actual counted service changed held file identity");
                        if("KNOWN_ERROR".equals(terminal.get("outcome"))){
                            need(transferred==0&&nativeErrno>0&&after==before&&Boolean.TRUE.equals(facts.get("actual_endpoint_returned_failure")),"Actual known counted error lacks empty confirmed prefix and unchanged cursor");
                            if(sending)need(serviceAmount(beforeFile.get("size_bytes"))==serviceAmount(afterFile.get("size_bytes")),"Actual known send failure changed sink extent");
                        }else{
                            need(Boolean.TRUE.equals(facts.get("actual_prefix_counter_observed")),"Actual counted prefix lacks resource ledger consumption");
                            if(receiving){
                                boolean complete="COMPLETED".equals(terminal.get("outcome")),partial="PARTIAL".equals(terminal.get("outcome")),eof=Boolean.TRUE.equals(facts.get("eof"));
                                need((complete&&nativeErrno==0||partial&&transferred>0&&(nativeErrno>0||eof))&&after==Math.addExact(before,transferred)&&serviceAmount(facts.get("actual_returned_bytes"))==transferred&&Json.text(facts.get("actual_returned_sha256")).matches("[0-9a-f]{64}"),"Actual read terminal lacks confirmed returned bytes or observed partial status");
                                if(eof&&complete)need(transferred==0,"Actual POSIX read EOF lacks zero returned count");
                            }else{
                                long base=serviceAmount(facts.get("actual_write_base")),beforeSize=serviceAmount(beforeFile.get("size_bytes")),afterSize=serviceAmount(afterFile.get("size_bytes")),end=Math.addExact(base,transferred);
                                need(("COMPLETED".equals(terminal.get("outcome"))?transferred==requested&&nativeErrno==0:"PARTIAL".equals(terminal.get("outcome"))&&(transferred<requested||nativeErrno>0&&transferred>0))&&after==(transferred==0?before:end)&&afterSize==(transferred==0?beforeSize:Math.max(beforeSize,end))&&Json.text(facts.get("actual_input_prefix_sha256")).matches("[0-9a-f]{64}"),"Actual write terminal lacks confirmed accepted prefix, sink extent, or short-count status");
                            }
                            expectedCounters.merge("io_bytes",transferred,Math::addExact);
                            if(sending)expectedCounters.merge("filesystem_write_bytes",transferred,Math::addExact);
                        }
                    }
                    var prior=actualEffects.getOrDefault(effect,new R8EffectBroker.Usage(0,0));actualEffects.put(effect,new R8EffectBroker.Usage(Math.incrementExact(prior.uses()),Math.addExact(prior.bytes(),transferred)));
                    var observedEffects=serviceEffectRows(terminal.get("cumulative_effects"));
                    need(observedEffects.equals(actualEffects),"Actual controller service use count differs from retained dispatch population");
                    Map<String,Long> next=serviceAmounts(terminal.get("cumulative_counters"));
                    need(next.equals(expectedCounters),"Actual service cumulative counters differ from independently retained accepted byte counts");
                    for(var amount:next.entrySet())need(Set.of("io_bytes","total_artifact_bytes","filesystem_write_bytes").contains(amount.getKey())&&amount.getValue()>=counters.getOrDefault(amount.getKey(),0L)&&amount.getValue()<=entry.lease().reservation.bound(amount.getKey()),"Actual service cumulative resource counter differs");
                    for(var previous:counters.entrySet())need(next.containsKey(previous.getKey()),"Actual service cumulative counter disappeared");
                    counters=next;
                    Map<String,Long> nextFiles=serviceAmounts(terminal.get("cumulative_file_entries"));
                    if("io.file.open".equals(effect.serviceId())){
                        Map<String,Object> operands=Json.object(dispatch.get("actual_operand_scope"));String slot=Json.text(operands.get("actual_file_slot"));ServiceFile selected=entry.serviceFiles().get(slot);var root=serviceFileRoots.get(slot);
                        need(selected!=null&&root!=null&&slot.equals(facts.get("actual_file_slot"))&&Archive.sha256(root.path().relativize(selected.allowance().path()).toString().getBytes(java.nio.charset.StandardCharsets.UTF_8)).equals(operands.get("actual_path_sha256"))&&Objects.equals(operands.get("actual_path_sha256"),facts.get("actual_path_sha256")),"Actual controller file open path differs from reserved rooted slot");
                        var admissionRef=R8GuardChannel.Ref.read(operands.get("actual_open_admission_ref"));supervisor.verifyControllerNativeProof(admissionRef);var admission=supervisor.readNativeAdmissionContent(admissionRef);
                        need("ACTUAL_LINUX_OWNED_FILE_OPEN_ADMISSION".equals(admission.get("kind"))&&slot.equals(admission.get("actual_file_slot"))&&root.identity().equals(admission.get("actual_file_root_identity"))&&sameServiceFile(Json.object(admission.get("actual_root_file_identity")),Json.object(facts.get("actual_root_identity")))&&sameServiceFile(Json.object(admission.get("actual_parent_file_identity")),Json.object(facts.get("actual_parent_identity"))),"Actual open root and parent identity differs from prestart proof");
                        String mode=Json.text(operands.get("actual_open_mode"));boolean created=Boolean.TRUE.equals(facts.get("created")),truncated=Boolean.TRUE.equals(facts.get("truncated")),issued=Boolean.TRUE.equals(facts.get("handle_issued"));long errno=serviceAmount(terminal.get("native_errno"));
                        need(mode.equals(facts.get("actual_open_mode"))&&! (created&&truncated)&&Boolean.TRUE.equals(facts.get("actual_root_fd_retired"))&&(Boolean.TRUE.equals(facts.get("actual_parent_fd_shared_with_root"))||Boolean.TRUE.equals(facts.get("actual_parent_fd_retired"))),"Actual file open mode or temporary descriptor retirement differs");
                        if("COMPLETED".equals(terminal.get("outcome"))){
                            need(issued&&errno==0&&created=="CREATE_NEW_RW".equals(mode)&&truncated=="TRUNCATE_EXISTING_W".equals(mode)&&Boolean.TRUE.equals(facts.get("actual_final_open_returned_fd"))&&Boolean.TRUE.equals(facts.get("actual_name_identity_confirmed")),"Actual completed open lacks mode-specific mutation and owned descriptor proof");
                        }else if("PARTIAL".equals(terminal.get("outcome"))){
                            need(!issued&&errno>0&&(created||truncated)&&Boolean.TRUE.equals(facts.get("actual_final_open_returned_fd"))&&Boolean.TRUE.equals(facts.get("actual_mutation_confirmed"))&&Boolean.TRUE.equals(facts.get("actual_name_identity_confirmed"))&&Boolean.TRUE.equals(facts.get("actual_opened_fd_retired")),"Actual partial open lacks confirmed file change and retired unissued descriptor");
                            boolean failureObserved=false;for(String role:List.of("actual_root_fd","actual_parent_fd","actual_opened_fd"))if(facts.get(role+"_close_native_errno")!=null&&serviceAmount(facts.get(role+"_close_native_errno"))==errno)failureObserved|=Boolean.TRUE.equals(facts.get(role+"_descriptor_absence_observed"))&&Boolean.TRUE.equals(facts.get(role+"_retired"));need(failureObserved,"Actual partial open lacks observed native failure with exact closure confirmation");
                        }else{
                            need("KNOWN_ERROR".equals(terminal.get("outcome"))&&!issued&&!created&&!truncated&&errno>0&&Boolean.TRUE.equals(facts.get("actual_name_unchanged")),"Actual known file open failure lacks no-change observation");
                            if(Boolean.TRUE.equals(facts.get("actual_final_openat2_failure")))need(!Boolean.TRUE.equals(facts.get("actual_final_open_returned_fd"))&&serviceAmount(facts.get("actual_final_open_native_errno"))==errno&&Objects.equals(facts.get("actual_file_identity_before"),facts.get("actual_file_identity_after")),"Actual failed openat2 did not establish unchanged target and no issued descriptor");
                            else need(Boolean.TRUE.equals(facts.get("actual_opened_fd_retired"))&&Boolean.TRUE.equals(facts.get("actual_name_identity_confirmed"))&&(!Boolean.TRUE.equals(facts.get("actual_truncate_endpoint_started"))||Boolean.TRUE.equals(facts.get("actual_truncate_failure_unchanged"))),"Actual later known open failure lacks no mutation and closure proof");
                        }
                        if(created){
                            need(!selected.allowance().existing()&&"CREATE_NEW_RW".equals(mode)&&selected.allowance().access()==R8Policy.RootAccess.CREATE_PRIVATE&&!selected.allowance().writeSlot()&&Boolean.TRUE.equals(facts.get("actual_file_entry_accounted"))&&Boolean.TRUE.equals(facts.get("actual_mutation_confirmed")),"Actual created service file was not pre-reserved or observed");
                            files.merge(slot,1L,Math::addExact);need(files.get(slot)<=selected.allowance().maximumEntries(),"Actual service file creation exceeds reservation");
                            need(liveSlots.add(slot)&&createdIdentity.putIfAbsent(slot,Json.object(facts.get("actual_file_identity")))==null,"Actual service creation duplicated a live file entry");
                        }
                        if(truncated)need(!selected.allowance().writeSlot()&&selected.allowance().access()==R8Policy.RootAccess.CREATE_PRIVATE&&"TRUNCATE_EXISTING_W".equals(mode)&&Boolean.TRUE.equals(facts.get("actual_truncate_returned_success"))&&Boolean.TRUE.equals(facts.get("actual_mutation_confirmed"))&&serviceAmount(Json.object(facts.get("actual_file_identity")).get("size_bytes"))==0,"Actual service truncation exceeds rooted authority or lacks zero-extent observation");
                        if(issued){Map<String,Object> handle=Json.object(facts.get("owned_handle"));need("COMPLETED".equals(terminal.get("outcome"))&&effect.resourceId()!=null&&openedHandles.putIfAbsent(handle,effect.resourceId())==null,"Actual opened file handle issuance differs or was repeated");}
                    }else if("file.identity.observe".equals(effect.serviceId())){
                        Map<String,Object> scope=Json.object(dispatch.get("actual_operand_scope"));String slot=Json.text(scope.get("actual_file_slot"));ServiceFile selected=entry.serviceFiles().get(slot);var root=serviceFileRoots.get(slot);
                        need(selected!=null&&root!=null&&Archive.sha256(root.path().relativize(selected.allowance().path()).toString().getBytes(java.nio.charset.StandardCharsets.UTF_8)).equals(scope.get("actual_path_sha256")),"Actual identity observation path differs from rooted slot");
                        if("COMPLETED".equals(terminal.get("outcome"))){
                            need(liveSlots.contains(slot)&&root.identity().equals(facts.get("authorized_root_id"))&&slot.equals(facts.get("actual_file_slot"))&&Objects.equals(scope.get("actual_path_sha256"),facts.get("actual_path_sha256"))&&Boolean.TRUE.equals(facts.get("actual_identity_descriptor_held"))&&Json.text(facts.get("expected_identity_sha256")).matches("[0-9a-f]{64}"),"Actual file identity observation is outside independently metered rooted held file");
                            Map<String,Object> actualIdentity=Json.object(facts.get("actual_file_identity"));Map<String,Object> created=createdIdentity.get(slot);
                            if(created!=null)need(sameServiceFile(created,actualIdentity),"Actual observed service-created file identity differs");
                            var held=new HeldObservation(slot,root.identity(),Json.text(scope.get("actual_path_sha256")),Json.text(facts.get("expected_identity_sha256")),actualIdentity,Json.object(facts.get("actual_root_file_identity")),Json.object(facts.get("actual_parent_file_identity")),ref);
                            need(heldIdentities.putIfAbsent(Json.object(facts.get("identity_lease")),held)==null,"Actual identity lease repeated");
                        }else need("KNOWN_ERROR".equals(terminal.get("outcome"))&&Boolean.TRUE.equals(facts.get("actual_identity_observation_failure"))&&Boolean.FALSE.equals(facts.get("actual_identity_descriptor_held"))&&Boolean.TRUE.equals(facts.get("actual_name_unchanged")),"Actual failed identity observation does not establish absent new identity lease");
                    }else if("io.file.delete".equals(effect.serviceId())){
                        Map<String,Object> scope=Json.object(dispatch.get("actual_operand_scope"));String slot=Json.text(scope.get("actual_file_slot"));ServiceFile selected=entry.serviceFiles().get(slot);var root=serviceFileRoots.get(slot);
                        need(selected!=null&&root!=null&&selected.allowance().access()==R8Policy.RootAccess.CREATE_PRIVATE&&!selected.allowance().writeSlot()&&root.identity().equals(scope.get("actual_file_root_identity"))&&Archive.sha256(root.path().relativize(selected.allowance().path()).toString().getBytes(java.nio.charset.StandardCharsets.UTF_8)).equals(scope.get("actual_path_sha256")),"Actual delete path or writable root scope differs");
                        var key=Json.object(scope.get("actual_identity_lease"));var held=heldIdentities.get(key);
                        need(held!=null&&held.slot().equals(slot)&&held.root().equals(root.identity())&&held.pathHash().equals(scope.get("actual_path_sha256"))&&held.digest().equals(scope.get("expected_identity_sha256"))&&held.evidence().wire().equals(scope.get("actual_identity_observation_ref"))&&key.equals(facts.get("actual_identity_lease"))&&slot.equals(facts.get("actual_file_slot")),"Actual delete claim differs from retained identity observation");
                        if("KNOWN_ERROR".equals(terminal.get("outcome"))){
                            need(Boolean.TRUE.equals(facts.get("actual_delete_no_action"))&&(Boolean.TRUE.equals(facts.get("actual_name_unchanged"))||Boolean.TRUE.equals(facts.get("actual_delete_preunlink_failure"))&&Boolean.FALSE.equals(facts.get("actual_delete_endpoint_started")))&&Boolean.TRUE.equals(facts.get("actual_identity_lease_still_held"))&&Boolean.FALSE.equals(facts.get("actual_identity_fd_retired"))&&Boolean.FALSE.equals(facts.get("removed")),"Actual failed delete cannot consume the held identity or alter current file presence");
                            if(Boolean.TRUE.equals(facts.get("actual_target_absent")))need(!liveSlots.contains(slot),"Actual missing target contradicts the metered live namespace");
                            if(Boolean.TRUE.equals(facts.get("actual_delete_endpoint_started")))need(sameServiceFile(held.identity(),Json.object(facts.get("actual_file_identity"))),"Actual unchanged delete target differs from held identity");
                        }else{
                            need(Set.of("COMPLETED","PARTIAL").contains(terminal.get("outcome"))&&Boolean.TRUE.equals(facts.get("removed"))&&Boolean.TRUE.equals(facts.get("actual_unlink_returned_success"))&&Boolean.TRUE.equals(facts.get("actual_name_absence_observed"))&&Boolean.TRUE.equals(facts.get("actual_identity_fd_retired"))&&sameServiceFile(held.identity(),Json.object(facts.get("actual_file_identity")))&&sameServiceFile(held.rootIdentity(),Json.object(facts.get("actual_root_file_identity")))&&sameServiceFile(held.parentIdentity(),Json.object(facts.get("actual_parent_file_identity"))),"Actual removed file or identity lease closure differs");
                            long nativeError=serviceAmount(terminal.get("native_errno"));need(("PARTIAL".equals(terminal.get("outcome")))==(nativeError>0),"Actual delete partial status lacks a native failure");
                            need(Boolean.TRUE.equals(facts.get("actual_root_fd_retired"))&&(Boolean.TRUE.equals(facts.get("actual_parent_fd_shared_with_root"))||Boolean.TRUE.equals(facts.get("actual_parent_fd_retired"))),"Actual deleted file namespace guards did not retire");
                            if(nativeError>0){boolean confirmed=false;for(String role:List.of("actual_identity_fd","actual_root_fd","actual_parent_fd"))if(facts.get(role+"_close_native_errno")!=null&&serviceAmount(facts.get(role+"_close_native_errno"))==nativeError)confirmed|=Boolean.TRUE.equals(facts.get(role+"_descriptor_absence_observed"))&&Boolean.TRUE.equals(facts.get(role+"_retired"));need(confirmed,"Actual partial deletion lacks the exact known close-error and descriptor-absence evidence");}
                            need(liveSlots.remove(slot)&&heldIdentities.remove(key)==held,"Actual deletion repeated or lacked a live exact identity");createdIdentity.remove(slot);
                        }
                    }else if("io.stream.flush".equals(effect.serviceId())){
                        Map<String,Object> scope=Json.object(dispatch.get("actual_operand_scope")),handle=Json.object(scope.get("owned_handle"));
                        need("COMPLETED".equals(terminal.get("outcome"))&&handle.equals(facts.get("owned_handle"))&&effect.resourceId()!=null&&effect.resourceId().equals(openedHandles.get(handle))
                                &&Boolean.TRUE.equals(facts.get("actual_flush_completed"))&&"0".equals(facts.get("actual_unbuffered_pending_bytes"))&&"0".equals(facts.get("actual_written_bytes"))&&"0".equals(facts.get("actual_write_endpoint_starts"))&&Boolean.FALSE.equals(facts.get("durability_requested")),"Actual empty unbuffered flush lacks retained live handle and zero pending data evidence");
                    }else if("io.handle.close".equals(effect.serviceId())){
                        Map<String,Object> scope=Json.object(dispatch.get("actual_operand_scope")),handle=Json.object(scope.get("owned_handle"));
                        var admissionRef=R8GuardChannel.Ref.read(scope.get("actual_close_admission_ref"));supervisor.verifyControllerNativeProof(admissionRef);var admission=supervisor.readNativeAdmissionContent(admissionRef);
                        long nativeError=serviceAmount(terminal.get("native_errno"));boolean complete="COMPLETED".equals(terminal.get("outcome"));
                        need((complete&&nativeError==0||"KNOWN_ERROR".equals(terminal.get("outcome"))&&nativeError>0&&Boolean.TRUE.equals(facts.get("actual_owned_fd_descriptor_absence_observed")))&&nativeError==serviceAmount(facts.get("actual_owned_fd_close_native_errno"))&&handle.equals(facts.get("owned_handle"))&&effect.resourceId()!=null&&effect.resourceId().equals(openedHandles.get(handle)),"Actual close return or independent error-closure observation differs from owned generation");
                        need("ACTUAL_LINUX_OWNED_FILE_CLOSE_ADMISSION".equals(admission.get("kind"))&&handle.equals(admission.get("owned_handle"))&&Objects.equals(admission.get("actual_file_identity"),facts.get("actual_file_identity"))&&Objects.equals(admission.get("actual_file_slot"),facts.get("actual_file_slot"))&&Boolean.TRUE.equals(facts.get("actual_close_endpoint_started"))&&Boolean.TRUE.equals(facts.get("actual_close_state_known"))&&Boolean.TRUE.equals(facts.get("actual_handle_closed"))&&Boolean.TRUE.equals(facts.get("actual_owned_fd_retired"))&&Boolean.TRUE.equals(facts.get("actual_handle_registry_retired"))&&Boolean.TRUE.equals(facts.get("actual_flush_completed"))&&"0".equals(facts.get("actual_unbuffered_pending_bytes"))&&"0".equals(facts.get("actual_written_bytes"))&&"0".equals(facts.get("actual_write_endpoint_starts")),"Actual owned close lacks exact retired generation and separately observed empty flush");
                        need(effect.resourceId().equals(openedHandles.remove(handle)),"Actual close generation retirement repeated");
                    }
                    need(nextFiles.equals(files),"Actual service file count differs from independently observed creation events");
                }
                need(counters.equals(serviceBackend.cumulativeCounters())&&files.equals(serviceBackend.cumulativeFileEntries())&&actualEffects.equals(serviceBackend.cumulativeEffects()),"Actual retained and live controller cumulative service accounting differs");
            }else need(entry.serviceFiles().isEmpty()&&entry.lease().reservation.effects().isEmpty(),"Actual reserved service population is missing its controller");
            List<Map<String,Object>> effects=new ArrayList<>();
            for(var row:entry.lease().reservation.effects().entrySet()){
                var amount=actualEffects.getOrDefault(row.getKey(),new R8EffectBroker.Usage(0,0));need(amount.uses()<=row.getValue().uses()&&amount.bytes()<=row.getValue().bytes(),"Actual service effect exceeds protected lease");
                effects.add(Json.obj("effectId",row.getKey().effectId(),"serviceId",row.getKey().serviceId(),"resourceId",row.getKey().resourceId(),"uses",Long.toString(amount.uses()),"bytes",Long.toString(amount.bytes())));
            }
            List<Map<String,Object>> finalFiles=new ArrayList<>();
            for(var item:entry.serviceFiles().entrySet()){
                String slot=item.getKey();ServiceFile selected=item.getValue();Path path=selected.allowance().path();long created=files.getOrDefault(slot,0L);files.put(slot,created);boolean exists=!absent(path);
                var root=serviceFileRoots.get(slot);need(root!=null&&path.startsWith(root.path())&&root.identity().equals(R8FileIdentity.identity(root.path())),"Actual terminal dedicated service root identity differs");
                need(exists==liveSlots.contains(slot),"Actual terminal service file entry differs from independently metered creation and deletion");
                String identity=null;
                if(exists){
                    var attributes=Files.readAttributes(path,BasicFileAttributes.class,NOFOLLOW);need(attributes.isRegularFile()&&!attributes.isOther()&&!attributes.isSymbolicLink()&&path.equals(path.toRealPath()),"Actual terminal service file path or type differs");
                    identity=R8Policy.stableFileIdentity(path);
                    if(!createdIdentity.containsKey(slot))need(selected.allowance().existing()&&selected.initialIdentity().equals(identity),"Actual pre-existing service file identity changed");
                    else{
                        Map<String,Object> actual=Files.readAttributes(path,"unix:dev,ino,size",NOFOLLOW),observed=createdIdentity.get(slot);
                        need(observed!=null&&Long.toUnsignedString(((Number)actual.get("dev")).longValue()).equals(observed.get("device"))&&Long.toUnsignedString(((Number)actual.get("ino")).longValue()).equals(observed.get("inode")),"Actual service-created entry differs from retained kernel identity");
                    }
                }
                finalFiles.add(Json.obj("slot_id",slot,"actual_entry_identity",identity,"created_entries",Long.toString(created),"exists",exists));
            }
            return new ServiceTotals(Map.copyOf(counters),Map.copyOf(files),List.copyOf(effects),List.copyOf(refs),List.copyOf(finalFiles));
        }
        private static boolean sameServiceFile(Map<String,Object> first,Map<String,Object> second){return first!=null&&second!=null&&Objects.equals(first.get("device"),second.get("device"))&&Objects.equals(first.get("inode"),second.get("inode"));}
        private static Map<String,Long> serviceAmounts(Object value){
            Map<String,Long> result=new LinkedHashMap<>();Json.object(value).forEach((name,amount)->result.put(name,serviceAmount(amount)));return result;
        }
        private static long serviceAmount(Object value){long amount=value instanceof Number n?new java.math.BigDecimal(n.toString()).longValueExact():R8Budget.unsigned(value);if(amount<0)throw new IllegalArgumentException("Negative actual service counter");return amount;}
        private static Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> serviceEffectRows(Object value)throws IOException{
            Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> result=new LinkedHashMap<>();
            for(Object raw:Json.array(value)){
                Map<String,Object> row=Json.object(raw);var key=new R8EffectBroker.EffectKey(Json.text(row.get("effect_id")),Json.text(row.get("service_id")),(String)row.get("resource_id"));
                need(result.putIfAbsent(key,new R8EffectBroker.Usage(serviceAmount(row.get("uses")),serviceAmount(row.get("bytes"))))==null,"Actual service effect counter repeated");
            }return result;
        }
        @Override public void closeAdmissions(){closed=true;}
        @Override public Settlement settlementEvidence()throws R8ExecutionGuard.GuardFailure{
            try{
                await(done,System.nanoTime()+500_000_000L);need(complete&&closed&&leafKey.equals(Files.readAttributes(leaf,BasicFileAttributes.class,NOFOLLOW).fileKey())&&text(leaf.resolve("cgroup.procs")).isEmpty()&&text(leaf.resolve("cgroup.events")).lines().anyMatch(x->x.equals("populated 0")),"Actual complete trace/closed cgroup evidence unavailable");
                List<R8GuardedWriteReceipt> receipts=new ArrayList<>();Map<String,Long> files=new LinkedHashMap<>();long total=0,writes=0,out=0,err=0;
                for(Slot slot:entry.slots().values()){
                    files.put(slot.bounds.slot(),slot.created);if(slot.created==0){need(absent(slot.path),"Unobserved actual LINK output creation");continue;}
                    Long size=null;String sha=null;if(!absent(slot.path)){need(slot.identity.equals(R8Policy.stableFileIdentity(slot.path)),"Actual LINK settled identity differs");size=Files.size(slot.path);need(size<=slot.bounds.extent(),"Actual settled LINK extent exceeds reservation");sha=digest(slot.path,slot.bounds.extent());total=Math.addExact(total,size);}
                    if(slot.path.equals(entry.spec().stdout()))out=slot.written;if(slot.path.equals(entry.spec().stderr()))err=slot.written;writes=Math.addExact(writes,slot.written);
                    receipts.add(new R8GuardedWriteReceipt(domain.runId(),domain.operationId(),entry.lease().plan.ref().artifactId(),entry.lease().id,slot.bounds.slot(),slot.path,slot.identity,null,slot.operations,slot.written,slot.created,size,sha,size==null||denied?R8GuardedWriteReceipt.State.KNOWN_PARTIAL:R8GuardedWriteReceipt.State.KNOWN_COMPLETE,domain.identity(),entry.lease().id+"-linux-slot-"+slot.bounds.slot()));
                }
                Map<String,Long> counters=new LinkedHashMap<>(Map.of("stdout_bytes",out,"stderr_bytes",err,"io_bytes",Math.addExact(out,err),"total_artifact_bytes",total,"filesystem_write_bytes",writes));
                ServiceTotals service=serviceTotals();
                for(var resource:service.counters().entrySet())counters.merge(resource.getKey(),resource.getValue(),Math::addExact);
                for(var file:service.files().entrySet())need(files.putIfAbsent(file.getKey(),file.getValue())==null,"Actual service and ptrace file ledgers overlap");
                List<Map<String,Object>> serviceEffects=service.effects();
                for(var amount:counters.entrySet())need(amount.getValue()<=entry.lease().reservation.bound(amount.getKey()),"Actual LINK cumulative counter exceeded reservation");
                Map<String,Object> actual=new LinkedHashMap<>(Json.obj("leaseId",entry.lease().id,"actionId",entry.lease().plan.ref().artifactId(),"actorId",entry.lease().plan.actorId(),"cumulativeCounters",counters,"cumulativeFileEntries",files,"cumulativeEffects",List.copyOf(serviceEffects),"unusedProved",true,"known_resource_violation",false,"actual_exec",actualExec(),"actual_trace_arm",armedEvidence(),"actual_syscall_entries",Long.toString(entered),"actual_syscall_returns",Long.toString(returned),"actual_syscall_population",calls,"all_mutating_calls_observed",true,"actual_cgroup_quiescence",true,"actual_denied_syscall",reason));
                if(nativeRoot()){
                    need(exitObservation!=null&&nativeReleased,"Actual protected native exit or release unavailable");
                    R8GuardSupervisor supervisor=(R8GuardSupervisor)entry.spec().control().get("actualGuardSupervisor");
                    // The tracer admitted exactly one post-exec thread and no process/thread creation syscall.
                    // Only the terminal path with the complete syscall trace and empty original cgroup issues this occurrence.
                    var trace=supervisor.retainMetadata("linux-native-terminal-trace",Json.obj("kind","ACTUAL_LINUX_NATIVE_TERMINAL_TRACE",
                            "run_id",domain.runId(),"operation_id",domain.operationId(),"lease_id",entry.lease().id,"action_ref",entry.lease().plan.ref().wire(),
                            "actual_root_pid",Integer.toString(pid),"actual_root_generation",generation,"actual_cgroup_identity",domain.identity(),
                            "actual_kernel_exit",exitObservation,"actual_exec_stop",actualExec(),"actual_trace_arm",armedEvidence(),
                            "actual_syscall_entries",Long.toString(entered),"actual_syscall_returns",Long.toString(returned),"actual_syscall_population",calls,
                            "actual_cgroup_quiescent",true,"actual_single_root_trace_complete",true,"actual_no_unregistered_actor_birth",true,
                            "actual_cumulative_counters",counters,"actual_file_entries",files,"actual_cumulative_effects",serviceEffects,"actual_service_callback_refs",callbackObservations.stream().map(R8GuardChannel.Ref::wire).toList(),"actual_service_kernel_refs",service.observations().stream().map(R8GuardChannel.Ref::wire).toList(),"actual_service_cumulative_counters",service.counters(),"actual_service_file_entries",service.files(),"actual_service_final_files",service.finalFiles(),"actual_service_initial_issuance_refs",serviceInitialIssues.stream().map(R8GuardChannel.Ref::wire).toList(),
                            "actual_native_call_installation_ref",nativeCallInstallation==null?null:nativeCallInstallation.wire(),"actual_native_call_before_ref",callBefore==null?null:callBefore.evidence().wire(),"actual_native_export_entry_ref",exportEntry==null?null:exportEntry.wire(),"actual_native_call_after_ref",callAfter==null?null:callAfter.evidence().wire(),"actual_public_copy_admission_ref",copyAdmission==null?null:copyAdmission.wire(),"actual_public_copy_retirement_ref",copyRetirement==null?null:copyRetirement.wire(),"actual_shared_fini_installation_ref",sharedFiniInstallation==null?null:sharedFiniInstallation.wire(),"actual_shared_fini_observations",List.copyOf(sharedFiniObservations),"actual_startup_main_entry_ref",executableStartup==null||executableStartup.mainEntry()==null?null:executableStartup.mainEntry().wire(),"actual_startup_main_return_ref",executableStartup==null||executableStartup.mainReturn()==null?null:executableStartup.mainReturn().wire(),"actual_startup_memory_rows_ref",executableStartup==null||executableStartup.memoryRows()==null?null:executableStartup.memoryRows().wire()));
                    Map<String,Object> terminalInput=new LinkedHashMap<>(exitObservation);terminalInput.put("actual_trace_terminal_ref",trace.wire());
                    var managed=(R8ProtectedNativeManagedPlan)entry.lease().reservation.managed();var terminal=managed.linuxTerminal(entry.lease(),Map.copyOf(terminalInput),counters,files);
                    if(serviceBackend!=null)serviceBackend.retireAfterKnownQuiescence(R8GuardChannel.Ref.read(terminal.nativeFacts().get("actual_terminal_boundary_ref")));
                    need(terminal.commonCounters().keySet().equals(entry.lease().reservation.counters().keySet())&&terminal.managedCounters().keySet().containsAll(managed.cumulativeFields())&&counters.entrySet().stream().allMatch(row->Objects.equals((managed.cumulativeFields().contains(row.getKey())?terminal.managedCounters():terminal.commonCounters()).get(row.getKey()),row.getValue()))&&terminal.managedFiles().equals(entry.lease().reservation.filesManaged()?files:Map.of()),"Actual managed and kernel syscall count evidence differs");
                    actual.put("cumulativeCounters",terminal.commonCounters());actual.put("cumulativeFileEntries",entry.lease().reservation.filesManaged()?Map.of():files);actual.put("managedLedgerRef",terminal.actualLedger().wire());actual.put("managedCumulativeCounters",terminal.managedCounters());actual.put("managedCumulativeFileEntries",terminal.managedFiles());actual.put("unusedProved",terminal.unusedProved());actual.put("actual_native_facts",terminal.nativeFacts());actual.put("actual_kernel_exit",exitObservation);
                    actual.put("known_resource_violation",Boolean.TRUE.equals(terminal.nativeFacts().get("actual_managed_resource_denial")));
                    R8GuardChannel.Ref witness=finishNativeWitness(trace,Boolean.TRUE.equals(actual.get("known_resource_violation")),terminal.nativeFacts());if(witness!=null)actual.put("nativeWitnessRef",witness.wire());
                }
                return new Settlement(domain.runId(),domain.operationId(),domain.providerId(),domain.identity(),denied?SettlementState.KNOWN_PARTIAL:SettlementState.KNOWN_COMPLETE,List.of(entry.lease().id+"-linux-trace-terminal"),receipts,actual);
            }catch(IOException|RuntimeException failure){throw unknown("Actual Linux physical output settlement unavailable: "+failure.getMessage());}
        }
        private R8GuardChannel.Ref finishNativeWitness(R8GuardChannel.Ref trace,boolean resourceDenied,Map<String,Object> terminalFacts){
            if(imageWitness==null)return null;
            R8GuardSupervisor s=supervisor();Map<String,Object> identity=witnessIdentity(),process=witnessProcess();Map<String,R8GuardChannel.Ref> facts=new LinkedHashMap<>(hostWitnesses);List<String> missing=new ArrayList<>();
            try{
                R8GuardChannel.Ref shared=null;
                if(sharedFini!=null&&sharedFiniInstallation!=null&&callBefore!=null&&exportEntry!=null&&callAfter!=null&&activeFini==null&&finiBreakpoints.isEmpty()&&sharedFiniObservations.size()==sharedFini.entries().size()&&complete&&"NORMAL_EXIT".equals(exitObservation.get("kind")))
                    shared=s.retainMetadata("linux-native-shared-export-fini",Json.obj("kind","ACTUAL_LINUX_NATIVE_SHARED_EXPORT_FINI","identity",identity,"process",process,"actual_shared_image_ref",sharedFini.image().wire(),"actual_trace_terminal_ref",trace.wire(),"actual_call_installation_ref",nativeCallInstallation.wire(),"actual_call_before_ref",callBefore.evidence().wire(),"actual_export_entry_ref",exportEntry.wire(),"actual_call_after_ref",callAfter.evidence().wire(),"actual_fini_installation_ref",sharedFiniInstallation.wire(),"actual_fini_observations",List.copyOf(sharedFiniObservations)));
                facts.put("loader",R8LinuxNativeImageWitness.finish(imageWitness,trace,initialExecMaps,List.copyOf(mappingEvents),mappingCoverage&&mappingPending==null&&complete,exitObservation,shared,deadline));
            }
            catch(RuntimeException unavailable){missing.add("Actual loader witness incomplete: "+unavailable.getClass().getSimpleName());}
            if(executableStartup!=null){try{if(!resourceDenied)facts.putAll(executableStartup.finish(identity,process,trace,terminalFacts,nativeCall.admitted()));else missing.add("Actual executable startup typed result unavailable after resource denial");}catch(RuntimeException unavailable){missing.add("Actual executable startup witness incomplete: "+unavailable.getClass().getSimpleName());}}
            else if(nativeCall!=null&&callBefore!=null&&callAfter!=null&&exportEntry!=null&&(publicCopyGrants==null||copyAdmission!=null&&copyRetirement!=null)){
                R8LinuxNativeReturnWitness.Observed returned=null;try{returned=R8LinuxNativeReturnWitness.observe(s,identity,process,nativeCall.abiPlan(),callBefore,callAfter);}
                catch(RuntimeException unavailable){missing.add("Actual native return carrier or logical projection incomplete: "+unavailable.getClass().getSimpleName());}
                try{facts.put("abi",R8LinuxNativeAbiWitness.abi(s,identity,process,nativeCall.abiPlan(),nativeCall.admitted(),callBefore,callAfter,returned==null?null:returned.raw()));}
                catch(RuntimeException unavailable){missing.add("Actual native ABI observation incomplete: "+unavailable.getClass().getSimpleName());}
                if(!resourceDenied&&returned!=null&&returned.normalized()&&facts.containsKey("abi")&&"NORMAL_EXIT".equals(exitObservation.get("kind"))){
                    try{facts.put("runtimeExit",R8LinuxNativeReturnWitness.finish(s,identity,process,nativeCall.abiPlan(),returned,trace,facts.get("abi")).runtimeExit());}
                    catch(RuntimeException unavailable){missing.add("Actual typed native result terminal proof incomplete: "+unavailable.getClass().getSimpleName());}
                }else missing.add("Actual typed normal return was not established");
            }else missing.add("Complete independently observed native caller, export entry or public copy lifetime were not available");
            for(String name:List.of("os","cpu","loader","abi","runtimeExit"))if(!facts.containsKey(name))missing.add("Native witness fact unavailable: "+name);
            Map<String,Object> bundle=new LinkedHashMap<>(identity);Map<String,Object> observations=new LinkedHashMap<>();facts.forEach((name,ref)->observations.put(name,ref.wire()));
            bundle.putAll(Json.obj("kind","AIC.NativeExecutionWitnessSource/1","process",process,"actualProcessEvidenceRef",imageWitness.processEvidence().wire(),"observations",observations,"unresolved_observations",missing));
            return s.retainMetadata("linux-native-execution-witness-source",bundle);
        }
        private static String digest(Path path,long maximum)throws IOException{
            try{var before=Files.readAttributes(path,BasicFileAttributes.class,NOFOLLOW);String identity=R8Policy.stableFileIdentity(path);need(before.isRegularFile()&&before.size()<=maximum,"Actual file digest extent unavailable");MessageDigest digest=MessageDigest.getInstance("SHA-256");long count=0;byte[] block=new byte[65536];try(InputStream input=Files.newInputStream(path,NOFOLLOW)){int n;while((n=input.read(block))>=0){need(n>0&&n<=before.size()-count,"Actual file digest extent regressed");count+=n;digest.update(block,0,n);}}
                var after=Files.readAttributes(path,BasicFileAttributes.class,NOFOLLOW);need(count==before.size()&&after.size()==count&&before.lastModifiedTime().equals(after.lastModifiedTime())&&identity.equals(R8Policy.stableFileIdentity(path)),"Actual settled file changed during digest");return HexFormat.of().formatHex(digest.digest());
            }catch(java.security.NoSuchAlgorithmException failure){throw new IOException("Actual SHA-256 unavailable",failure);}
        }
    }
}
