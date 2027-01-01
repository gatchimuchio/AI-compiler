package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8MachineIR.Register;
import aic.R8NativeFrameAdmission.Region;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeRuntimeRoot.Endpoint;
import aic.R8NativeRuntimeRoot.NativeGrant;
import aic.R8NativeRuntimeRoot.SlotGrant;
import aic.R8NativeRuntimeRoot.WorkerSlot;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import static aic.R8NativeGuardLowering.*;

/** Direct machine-code consumer of an independently guarded loader's sealed admission directory.
 * The object contains only a zero, read-only template. No physical address or observation ID
 * is invented by compilation. A missing loader publication always rejects before TLS dereference. */
final class R8NativeLoaderRoot implements R8NativeRuntimeTablesBootstrap.StartupSource {
    private static final long MAGIC=word("AICLRG1\0".getBytes(StandardCharsets.US_ASCII),0);
    static final int MAX_WORKERS=16, HEADER=128, WORDS=46, ROW_BYTES=8*WORDS, BYTES=HEADER+MAX_WORKERS*ROW_BYTES;
    enum Field {
        WORKER,WORKER_GENERATION,NATIVE_IDENTITY,RESOLVER_OBSERVATION,TLS_INDEX,TLS_VECTOR,TLS_VECTOR_EXTENT,TLS_BLOCK,TLS_BLOCK_EXTENT,
        TLS_SLOT,TLS_SLOT_LOWER,TLS_SLOT_EXTENT,SLOT_OBSERVATION,CONTEXT,INSTANCE,LEDGER,DIRECTORY,ACTORS,SERVICES,OUTCOMES,GUARD,
        RUN,LEDGER_GENERATION,AUTHORITY,PROCESS_SCOPE,ACTOR,ACTOR_GENERATION,ROOT_OBSERVATION,
        CONTEXT_ALLOCATION,CONTEXT_GENERATION,CONTEXT_SCOPE,CONTEXT_SCOPE_IDENTITY,CONTEXT_LIFETIME,CONTEXT_CHARGE,CONTEXT_REGION_CONTRACT,CONTEXT_RECEIPT,
        STACK_GRANT,STACK_LOWER,STACK_EXTENT,STACK_OBSERVATION,STARTUP_ARGC,
        INPUT_FRAME,INPUT_FRAME_EXTENT,INPUT_BITMAP,INPUT_BITMAP_EXTENT,INPUT_OBSERVATION;
        long offset(){return ordinal()*8L;}
    }
    record StackAdmission(Reg grantId,Reg lower,Reg extent,Reg observation) {}
    record InputAdmission(Reg frame,Reg extent,Reg bitmap,Reg bitmapExtent,Reg observation){}
    static R8NativeLoaderRoot authority(){return new R8NativeLoaderRoot();}
    private R8NativeLoaderRoot(){}
    private static boolean windows(R8Product.Target target){return target==R8Product.Target.T_WX||target==R8Product.Target.T_WA;}
    private static Reg physical(String name){return new Reg(new Register("PHYSICAL",name,"GPR",64));}
    private static Reg value(R8WordBuilder b,Reg row,Field field){return loadWord(b,row,field.offset());}
    private static void digest(R8WordBuilder b,Reg directory,int at,String sha,Label refused){
        byte[] bytes=HexFormat.of().parseHex(sha);for(int off=0;off<32;off+=8)constant(b,loadWord(b,directory,at+off),word(bytes,off),refused);
    }
    Reg beforeResolve(R8WordBuilder b,Endpoint endpoint,Label refused){
        Reg directory=b.fresh("guarded-loader-admission-directory");
        AtomicInteger fixup=new AtomicInteger();R8NativeSymbolAddress.emitPrivate(b,directory,endpoint.loaderAdmission(),()->directory.register().name()+"-fixup-"+fixup.getAndIncrement(),refused);
        pointer(b,directory,8,refused);b.pointer(directory,"STATIC");
        constant(b,loadWord(b,directory,0),MAGIC,refused);constant(b,loadWord(b,directory,8),BYTES,refused);
        nonzero(b,loadWord(b,directory,16),refused);Reg count=loadWord(b,directory,24);nonzero(b,count,refused);atMost(b,count,b.literal(MAX_WORKERS),refused);
        digest(b,directory,32,endpoint.profile().sha256(),refused);digest(b,directory,64,endpoint.loaderContract().sha256(),refused);digest(b,directory,96,endpoint.rootContract().sha256(),refused);
        return directory;
    }
    /** No user address is followed: all rows lie within the statically bounded image anchor. */
    private Reg select(R8WordBuilder b,Reg directory,Field match,Reg observed,Label refused){
        pointer(b,observed,8,refused);Reg index=b.fresh("loader-worker-index"),found=b.fresh("loader-worker-row"),count=loadWord(b,directory,24);
        b.literal(index,0);b.literal(found,0);Label scan=b.label("loader-worker-scan"),next=b.label("loader-worker-next"),done=b.label("loader-worker-done");
        b.mark(scan);b.branchZero(ult(b,index,count),done);
        Reg row=checkedAdd(b,checkedAdd(b,directory,b.literal(HEADER),refused),checkedMultiply(b,index,ROW_BYTES,refused),refused);b.pointer(row,"STATIC");
        b.branchZero(eq(b,value(b,row,match),observed),next);constant(b,found,0,refused);b.move(found,row);
        b.mark(next);b.move(index,checkedAdd(b,index,b.literal(1),refused));b.jump(scan);b.mark(done);
        pointer(b,found,8,refused);b.pointer(found,"STATIC");return found;
    }
    private static NativeGrant material(R8WordBuilder b,Reg row,boolean windows,Label refused){
        for(Field field:List.of(Field.WORKER,Field.WORKER_GENERATION,Field.NATIVE_IDENTITY,Field.RESOLVER_OBSERVATION,Field.SLOT_OBSERVATION,Field.ROOT_OBSERVATION))nonzero(b,value(b,row,field),refused);
        return new NativeGrant(value(b,row,Field.WORKER),value(b,row,Field.WORKER_GENERATION),value(b,row,Field.NATIVE_IDENTITY),value(b,row,Field.RESOLVER_OBSERVATION),
                windows?value(b,row,Field.TLS_INDEX):null,windows?value(b,row,Field.TLS_VECTOR):null,windows?value(b,row,Field.TLS_VECTOR_EXTENT):null,
                windows?value(b,row,Field.TLS_BLOCK):null,windows?value(b,row,Field.TLS_BLOCK_EXTENT):null,row);
    }
    @Override public NativeGrant admit(R8WordBuilder b,Endpoint endpoint,Label refused){
        if(!windows(b.target()))throw invalid("Actual non-Windows loader admission requires a verified resolver result");
        Reg directory=beforeResolve(b,endpoint,refused),vector=b.fresh("actual-loader-tls-vector");
        if(b.target()==R8Product.Target.T_WX)b.direct("windows.tls.teb_vector.gs58",java.util.Map.of("dest",vector));
        else b.direct("ldr.8.unsignedoff",java.util.Map.of("rt",vector,"address",new aic.R8MachineIR.Mem(physical("x18").register(),null,1,java.math.BigInteger.valueOf(88),64,8,"TLS","BASE_ONLY")));
        return material(b,select(b,directory,Field.TLS_VECTOR,vector,refused),true,refused);
    }
    NativeGrant admitResolved(R8WordBuilder b,Endpoint endpoint,Reg directory,Reg actualSlot,Label refused){
        if(windows(b.target()))throw invalid("Windows slot requires prior TLS vector and block admission");
        return material(b,select(b,directory,Field.TLS_SLOT,actualSlot,refused),false,refused);
    }
    @Override public SlotGrant observe(R8WordBuilder b,Endpoint endpoint,NativeGrant grant,Reg actualSlot,Label refused){
        Reg row=grant.admissionRow();if(row==null)throw invalid("Actual independent loader worker row absent");
        equal(b,actualSlot,value(b,row,Field.TLS_SLOT),refused);return new SlotGrant(value(b,row,Field.TLS_SLOT),value(b,row,Field.TLS_SLOT_LOWER),value(b,row,Field.TLS_SLOT_EXTENT),
                value(b,row,Field.WORKER),value(b,row,Field.WORKER_GENERATION),value(b,row,Field.NATIVE_IDENTITY),value(b,row,Field.SLOT_OBSERVATION));
    }
    @Override public Root actualRoot(R8WordBuilder b,Endpoint endpoint,NativeGrant grant,SlotGrant slot,Label refused){
        Reg row=grant.admissionRow();if(row==null)throw invalid("Actual independent loader worker row absent");
        for(Field field:List.of(Field.CONTEXT,Field.LEDGER,Field.DIRECTORY,Field.ACTORS,Field.SERVICES,Field.OUTCOMES,Field.GUARD))pointer(b,value(b,row,field),8,refused);
        for(Field field:List.of(Field.INSTANCE,Field.RUN,Field.LEDGER_GENERATION,Field.AUTHORITY,Field.PROCESS_SCOPE,Field.ACTOR,Field.ACTOR_GENERATION,Field.ROOT_OBSERVATION))nonzero(b,value(b,row,field),refused);
        return new Root(value(b,row,Field.CONTEXT),value(b,row,Field.INSTANCE),value(b,row,Field.LEDGER),value(b,row,Field.DIRECTORY),value(b,row,Field.ACTORS),value(b,row,Field.SERVICES),value(b,row,Field.OUTCOMES),value(b,row,Field.GUARD),
                value(b,row,Field.RUN),value(b,row,Field.LEDGER_GENERATION),value(b,row,Field.AUTHORITY),value(b,row,Field.PROCESS_SCOPE),value(b,row,Field.ACTOR),value(b,row,Field.ACTOR_GENERATION),value(b,row,Field.WORKER),value(b,row,Field.WORKER_GENERATION),value(b,row,Field.ROOT_OBSERVATION),stack(b,grant,refused),input(b,row));
    }
    private static InputAdmission input(R8WordBuilder b,Reg row){return new InputAdmission(value(b,row,Field.INPUT_FRAME),value(b,row,Field.INPUT_FRAME_EXTENT),value(b,row,Field.INPUT_BITMAP),value(b,row,Field.INPUT_BITMAP_EXTENT),value(b,row,Field.INPUT_OBSERVATION));}
    @Override public R8NativeRuntimeTablesBootstrap.StartupMaterial initialization(R8WordBuilder b,Endpoint endpoint,WorkerSlot admitted,Label refused){
        Reg row=admitted.nativeGrant().admissionRow();Root root=actualRoot(b,endpoint,admitted.nativeGrant(),admitted.slotGrant(),refused);
        for(Field field:List.of(Field.CONTEXT_ALLOCATION,Field.CONTEXT_GENERATION,Field.CONTEXT_SCOPE,Field.CONTEXT_SCOPE_IDENTITY,Field.CONTEXT_LIFETIME,Field.CONTEXT_CHARGE,Field.CONTEXT_REGION_CONTRACT,Field.CONTEXT_RECEIPT))nonzero(b,value(b,row,field),refused);
        Region backing=new Region("HEAP","THREAD",root.context(),value(b,row,Field.CONTEXT_ALLOCATION),value(b,row,Field.CONTEXT_GENERATION),value(b,row,Field.CONTEXT_SCOPE),value(b,row,Field.CONTEXT_SCOPE_IDENTITY),value(b,row,Field.CONTEXT_LIFETIME),value(b,row,Field.CONTEXT_CHARGE),value(b,row,Field.CONTEXT_REGION_CONTRACT),value(b,row,Field.CONTEXT_RECEIPT));
        return new R8NativeRuntimeTablesBootstrap.StartupMaterial(root,backing);
    }
    static StackAdmission stack(R8WordBuilder b,NativeGrant grant,Label refused){
        Reg row=grant.admissionRow();if(row==null)throw invalid("Actual loader stack admission unavailable");
        Reg id=value(b,row,Field.STACK_GRANT),lower=value(b,row,Field.STACK_LOWER),extent=value(b,row,Field.STACK_EXTENT),observation=value(b,row,Field.STACK_OBSERVATION);
        nonzero(b,id,refused);pointer(b,lower,8,refused);nonzero(b,extent,refused);checkedAdd(b,lower,extent,refused);nonzero(b,observation,refused);return new StackAdmission(id,lower,extent,observation);
    }
    /** The expected count is frozen by the same actual precreation actor admission
     * that authorized this native root. Zero is deliberately unavailable, not a wildcard. */
    static Reg startupArgc(R8WordBuilder b,NativeGrant grant,Label refused){
        if(grant.admissionRow()==null)throw invalid("Actual guarded startup input selection unavailable");
        Reg argc=value(b,grant.admissionRow(),Field.STARTUP_ARGC);nonzero(b,argc,refused);atMost(b,argc,b.literal(Integer.MAX_VALUE),refused);return argc;
    }
    private static long actualStartupArgc(R8WindowsStartupCoordinator.TargetMaterial material,R8GuardSupervisor supervisor){
        var root=material.scope().root();var admission=root.priorAdmission();supervisor.verifyControllerNativeProof(admission);
        var prior=supervisor.readNativeAdmissionContent(admission);
        if(!"ACTUAL_NATIVE_ACTOR_ADMISSION".equals(prior.get("kind")))throw invalid("Actual native startup precreation admission unavailable");
        var ref=aic.R8GuardChannel.Ref.read(prior.get("actual_preflight_ref"));supervisor.verifyControllerNativeProof(ref);
        var preflight=supervisor.readNativeAdmissionContent(ref);
        if(!"ACTUAL_PROTECTED_ACTOR_PREFLIGHT".equals(preflight.get("kind"))||!Boolean.TRUE.equals(preflight.get("before_creation"))||
                !root.admission().runId().equals(preflight.get("run_id"))||!material.scope().local().preallocation().binding().grant().authorizationDigest().equals(preflight.get("authorization_sha256")))
            throw invalid("Actual guarded startup invocation preflight differs");
        var argv=Json.array(preflight.get("actual_argv"));if(argv.isEmpty())throw invalid("Actual guarded startup argv absent");
        for(Object arg:argv)if(!(arg instanceof String text)||text.indexOf(0)>=0)throw invalid("Actual guarded startup argv invalid");
        return argv.size();
    }
    /** Common loader row method: only the actual held target mapping observation may supply nonzero startup addresses. */
    static R8NativeStartupBank.Mapping admittedInput(R8GuardSupervisor supervisor,java.util.Map<String,Object> physical,R8GuardChannel.Ref gate,
            R8NativeRuntimeTablesBootstrap.WorkerRoot root,long instance){
        Object source=physical.get("startup_input_mapping_ref");
        return R8NativeStartupBank.verifyMapping(supervisor,source==null?null:R8GuardChannel.Ref.read(source),gate,root.actualObservation(),root.worker().id(),root.worker().generation(),instance);
    }
    static void writeInput(java.util.function.BiConsumer<Field,Long> put,R8NativeStartupBank.Mapping actual){
        put.accept(Field.INPUT_FRAME,actual.address());put.accept(Field.INPUT_FRAME_EXTENT,actual.bytes());put.accept(Field.INPUT_BITMAP,actual.bitmap());put.accept(Field.INPUT_BITMAP_EXTENT,actual.bitmapBytes());put.accept(Field.INPUT_OBSERVATION,actual.observation());
    }
    /** The Linux loader provider supplies actual TLS, stack and worker observations
     * while the linker-selected image is stopped. The image row binds the same
     * common runtime publication consumed by generated native root code. */
    static byte[] linuxDirectory(java.util.Map<String,Object> anchor,R8LinuxStartupCoordinator.Target target,
                                 R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,
                                 long publication,aic.R8GuardChannel.Ref observation){
        var local=target.local();var supervisor=local.supervisor();var binding=local.binding();var gate=target.gate().proof().evidence();
        if(publication<=0||runtime.publication().roots().size()!=1||runtime.admission().activeWorkers().size()!=1)throw invalid("Actual Linux loader publication identity or worker population differs");
        supervisor.verifyControllerNativeProof(observation);var physical=supervisor.readNativeAdmissionContent(observation);
        var seed=runtime.admission().activeWorkers().get(0);var root=runtime.publication().roots().get(seed.worker());
        if(root==null||!"ACTUAL_LINUX_LOADER_WORKER_ADMISSION".equals(physical.get("kind"))||!binding.plan().identity().equals(physical.get("identity"))||!local.lease().leaseId().equals(physical.get("lease_id"))
                ||!gate.wire().equals(physical.get("actual_root_gate_ref"))||!root.actualObservation().wire().equals(physical.get("actual_runtime_root_ref"))||!seed.nativeThreadObservation().wire().equals(physical.get("actual_native_thread_ref"))
                ||root.worker().id()!=R8Budget.unsigned(physical.get("worker"))||root.worker().generation()!=R8Budget.unsigned(physical.get("worker_generation")))throw invalid("Actual independent Linux loader worker observation differs");
        var context=root.registeredContext();var allocation=context.region().allocation();if(!"THREAD".equals(context.scopeKind()))throw invalid("Actual Linux loader context is outside worker lifetime");
        ByteBuffer b=ByteBuffer.allocate(BYTES).order(ByteOrder.LITTLE_ENDIAN);b.putLong(0,MAGIC).putLong(8,BYTES).putLong(16,publication).putLong(24,1);
        for(int offset:new int[]{32,64,96}){String key=offset==32?"runtime_profile_ref":offset==64?"loader_contract_ref":"root_contract_ref";var ref=aic.R8EvidenceStore.ContentRef.read(anchor.get(key));
            if(!ref.present()||offset==32&&!ref.sha256().equals(runtime.publication().runtimeProfile().sha256()))throw invalid("Actual linked Linux runtime directory contract differs");
            supervisor.verifyReference(new aic.R8GuardChannel.Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location()),supervisor.nativeAdmissionScope());b.position(offset);b.put(HexFormat.of().parseHex(ref.sha256()));}
        java.util.function.BiConsumer<Field,Long> put=(field,value)->b.putLong(HEADER+Math.toIntExact(field.offset()),value);
        put.accept(Field.WORKER,root.worker().id());put.accept(Field.WORKER_GENERATION,root.worker().generation());put.accept(Field.NATIVE_IDENTITY,seed.nativeThreadIdentity());
        put.accept(Field.CONTEXT,root.context().longValueExact());put.accept(Field.INSTANCE,binding.runtime().runtimeInstance());put.accept(Field.LEDGER,root.ledger().longValueExact());put.accept(Field.DIRECTORY,root.memoryDirectory().longValueExact());put.accept(Field.ACTORS,root.actors().longValueExact());put.accept(Field.SERVICES,root.services().longValueExact());put.accept(Field.OUTCOMES,root.outcomes().longValueExact());put.accept(Field.GUARD,root.guard().longValueExact());put.accept(Field.RUN,binding.runtime().ledgerId());put.accept(Field.LEDGER_GENERATION,binding.runtime().generation());put.accept(Field.AUTHORITY,binding.runtime().authorityId());put.accept(Field.PROCESS_SCOPE,memory.publication().processScope());put.accept(Field.ACTOR,root.actor());put.accept(Field.ACTOR_GENERATION,root.actorGeneration());put.accept(Field.ROOT_OBSERVATION,root.observationId());
        put.accept(Field.CONTEXT_ALLOCATION,allocation.allocation());put.accept(Field.CONTEXT_GENERATION,allocation.generation());put.accept(Field.CONTEXT_SCOPE,context.scope());put.accept(Field.CONTEXT_SCOPE_IDENTITY,context.scopeIdentity());put.accept(Field.CONTEXT_LIFETIME,context.lifetime());put.accept(Field.CONTEXT_CHARGE,allocation.charge());put.accept(Field.CONTEXT_REGION_CONTRACT,context.regionContract());put.accept(Field.CONTEXT_RECEIPT,context.receiptId());
        for(Field field:List.of(Field.RESOLVER_OBSERVATION,Field.TLS_SLOT,Field.TLS_SLOT_LOWER,Field.TLS_SLOT_EXTENT,Field.SLOT_OBSERVATION,Field.STACK_GRANT,Field.STACK_LOWER,Field.STACK_EXTENT,Field.STACK_OBSERVATION)){
            long value=R8Budget.unsigned(physical.get(field.name().toLowerCase(java.util.Locale.ROOT)));if(value<=0)throw invalid("Actual Linux loader observation missing: "+field);put.accept(field,value);}
        long slot=b.getLong(HEADER+Math.toIntExact(Field.TLS_SLOT.offset())),lower=b.getLong(HEADER+Math.toIntExact(Field.TLS_SLOT_LOWER.offset())),extent=b.getLong(HEADER+Math.toIntExact(Field.TLS_SLOT_EXTENT.offset()));
        if(slot<lower||extent<8||slot-lower>extent-8||b.getLong(HEADER+Math.toIntExact(Field.STACK_EXTENT.offset()))>binding.grant().profile().cap("native_memory"))throw invalid("Actual Linux TLS or stack geometry exceeds admission");
        var initial=supervisor.readNativeAdmissionContent(target.initialStack().evidence());if(!gate.wire().equals(initial.get("actual_gate_ref")))throw invalid("Actual initial Linux startup invocation differs");
        long argc=Json.array(initial.get("actual_argv")).size();if(argc<=0)throw invalid("Actual Linux startup arguments unavailable");put.accept(Field.STARTUP_ARGC,argc);
        writeInput(put,admittedInput(supervisor,physical,gate,root,binding.runtime().runtimeInstance()));return b.array();
    }

    /** The Darwin loader row is selected by the actual TLV resolver result and
     * current worker identity, with the same native consumer as ELF. */
    static byte[] darwinDirectory(java.util.Map<String,Object> anchor,R8ProtectedNativeManagedPlan.Binding binding,
                                 R8ProtectedNativeManagedPlan.LeaseIdentity lease,R8GuardSupervisor supervisor,aic.R8GuardChannel.Ref gate,
                                 R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,long publication,aic.R8GuardChannel.Ref observation){
        if(publication<=0||runtime.admission().activeWorkers().size()!=1||runtime.publication().roots().size()!=1)throw invalid("Actual Darwin loader worker population differs");
        supervisor.verifyControllerNativeProof(observation);var physical=supervisor.readNativeAdmissionContent(observation);
        var seed=runtime.admission().activeWorkers().get(0);var root=runtime.publication().roots().get(seed.worker());
        if(root==null||!"ACTUAL_DARWIN_LOADER_WORKER_ADMISSION".equals(physical.get("kind"))||!binding.plan().identity().equals(physical.get("identity"))||!lease.leaseId().equals(physical.get("lease_id"))
                ||!gate.wire().equals(physical.get("actual_root_gate_ref"))||!root.actualObservation().wire().equals(physical.get("actual_runtime_root_ref"))||!seed.nativeThreadObservation().wire().equals(physical.get("actual_native_thread_ref"))
                ||root.worker().id()!=R8Budget.unsigned(physical.get("worker"))||root.worker().generation()!=R8Budget.unsigned(physical.get("worker_generation"))||seed.nativeThreadIdentity()!=R8Budget.unsigned(physical.get("native_identity")))throw invalid("Actual independent Darwin loader worker observation differs");
        var context=root.registeredContext();var allocation=context.region().allocation();if(!"THREAD".equals(context.scopeKind()))throw invalid("Actual Darwin loader context outside worker lifetime");
        ByteBuffer b=ByteBuffer.allocate(BYTES).order(ByteOrder.LITTLE_ENDIAN);b.putLong(0,MAGIC).putLong(8,BYTES).putLong(16,publication).putLong(24,1);
        for(int offset:new int[]{32,64,96}){String key=offset==32?"runtime_profile_ref":offset==64?"loader_contract_ref":"root_contract_ref";var ref=aic.R8EvidenceStore.ContentRef.read(anchor.get(key));
            if(!ref.present()||offset==32&&!ref.sha256().equals(runtime.publication().runtimeProfile().sha256()))throw invalid("Actual linked Darwin runtime directory contract differs");
            supervisor.verifyReference(new aic.R8GuardChannel.Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location()),supervisor.nativeAdmissionScope());b.position(offset);b.put(HexFormat.of().parseHex(ref.sha256()));}
        java.util.function.BiConsumer<Field,Long> put=(field,value)->b.putLong(HEADER+Math.toIntExact(field.offset()),value);
        put.accept(Field.WORKER,root.worker().id());put.accept(Field.WORKER_GENERATION,root.worker().generation());put.accept(Field.NATIVE_IDENTITY,seed.nativeThreadIdentity());
        put.accept(Field.CONTEXT,root.context().longValueExact());put.accept(Field.INSTANCE,binding.runtime().runtimeInstance());put.accept(Field.LEDGER,root.ledger().longValueExact());put.accept(Field.DIRECTORY,root.memoryDirectory().longValueExact());put.accept(Field.ACTORS,root.actors().longValueExact());put.accept(Field.SERVICES,root.services().longValueExact());put.accept(Field.OUTCOMES,root.outcomes().longValueExact());put.accept(Field.GUARD,root.guard().longValueExact());put.accept(Field.RUN,binding.runtime().ledgerId());put.accept(Field.LEDGER_GENERATION,binding.runtime().generation());put.accept(Field.AUTHORITY,binding.runtime().authorityId());put.accept(Field.PROCESS_SCOPE,memory.publication().processScope());put.accept(Field.ACTOR,root.actor());put.accept(Field.ACTOR_GENERATION,root.actorGeneration());put.accept(Field.ROOT_OBSERVATION,root.observationId());
        put.accept(Field.CONTEXT_ALLOCATION,allocation.allocation());put.accept(Field.CONTEXT_GENERATION,allocation.generation());put.accept(Field.CONTEXT_SCOPE,context.scope());put.accept(Field.CONTEXT_SCOPE_IDENTITY,context.scopeIdentity());put.accept(Field.CONTEXT_LIFETIME,context.lifetime());put.accept(Field.CONTEXT_CHARGE,allocation.charge());put.accept(Field.CONTEXT_REGION_CONTRACT,context.regionContract());put.accept(Field.CONTEXT_RECEIPT,context.receiptId());
        for(Field field:List.of(Field.RESOLVER_OBSERVATION,Field.TLS_SLOT,Field.TLS_SLOT_LOWER,Field.TLS_SLOT_EXTENT,Field.SLOT_OBSERVATION,Field.STACK_GRANT,Field.STACK_LOWER,Field.STACK_EXTENT,Field.STACK_OBSERVATION,Field.STARTUP_ARGC)){
            long value=R8Budget.unsigned(physical.get(field.name().toLowerCase(java.util.Locale.ROOT)));if(value<=0)throw invalid("Actual Darwin loader observation missing: "+field);put.accept(field,value);}
        long slot=b.getLong(HEADER+Math.toIntExact(Field.TLS_SLOT.offset())),lower=b.getLong(HEADER+Math.toIntExact(Field.TLS_SLOT_LOWER.offset())),extent=b.getLong(HEADER+Math.toIntExact(Field.TLS_SLOT_EXTENT.offset()));
        if(slot!=lower||extent!=8||b.getLong(HEADER+Math.toIntExact(Field.STACK_EXTENT.offset()))>binding.grant().profile().cap("native_memory"))throw invalid("Actual Darwin TLS or stack geometry exceeds admission");
        writeInput(put,admittedInput(supervisor,physical,gate,root,binding.runtime().runtimeInstance()));return b.array();
    }
    /** Serialize only the observed Windows worker/loader material from the actual target startup.
     * Missing physical loader or stack observation is a hard admission failure. */
    static byte[] windowsDirectory(java.util.Map<String,Object> anchor,R8WindowsStartupCoordinator.TargetMaterial material,
            R8GuardSupervisor supervisor,long publication,List<Object> observations){
        if(publication<=0||observations.isEmpty()||observations.size()>MAX_WORKERS)throw invalid("Actual loader publication and worker observations required");
        ByteBuffer out=ByteBuffer.allocate(BYTES).order(ByteOrder.LITTLE_ENDIAN);
        out.putLong(0,MAGIC).putLong(8,BYTES).putLong(16,publication).putLong(24,observations.size());
        for(int offset:new int[]{32,64,96}){
            String key=offset==32?"runtime_profile_ref":offset==64?"loader_contract_ref":"root_contract_ref";
            var ref=aic.R8EvidenceStore.ContentRef.read(anchor.get(key));out.position(offset);out.put(HexFormat.of().parseHex(ref.sha256()));
        }
        var runtime=material.runtime();var binding=material.scope().local().preallocation().binding();
        for(int i=0;i<observations.size();i++){
            var observed=Json.object(observations.get(i));var ref=aic.R8GuardChannel.Ref.read(observed.get("observation_ref"));supervisor.verifyControllerNativeProof(ref);
            var physical=supervisor.readNativeAdmissionContent(ref);
            var worker=new R8ProtectedNativeManagedPlan.Worker(R8Budget.unsigned(physical.get("worker")),R8Budget.unsigned(physical.get("worker_generation")));
            var root=runtime.publication().roots().get(worker);var seed=runtime.admission().activeWorkers().stream().filter(w->w.worker().equals(worker)).findFirst().orElseThrow(()->invalid("Actual root loader worker not registered"));
            if(root==null)throw invalid("Actual root publication unavailable");var context=root.registeredContext();var allocation=context.region().allocation();
            int start=HEADER+i*ROW_BYTES;java.util.function.BiConsumer<Field,Long> put=(field,value)->out.putLong(start+Math.toIntExact(field.offset()),value);
            put.accept(Field.WORKER,worker.id());put.accept(Field.WORKER_GENERATION,worker.generation());put.accept(Field.NATIVE_IDENTITY,seed.nativeThreadIdentity());
            put.accept(Field.CONTEXT,root.context().longValueExact());put.accept(Field.INSTANCE,binding.runtime().runtimeInstance());put.accept(Field.LEDGER,root.ledger().longValueExact());put.accept(Field.DIRECTORY,root.memoryDirectory().longValueExact());put.accept(Field.ACTORS,root.actors().longValueExact());put.accept(Field.SERVICES,root.services().longValueExact());put.accept(Field.OUTCOMES,root.outcomes().longValueExact());put.accept(Field.GUARD,root.guard().longValueExact());put.accept(Field.RUN,binding.runtime().ledgerId());put.accept(Field.LEDGER_GENERATION,binding.runtime().generation());put.accept(Field.AUTHORITY,binding.runtime().authorityId());put.accept(Field.PROCESS_SCOPE,material.memory().publication().processScope());put.accept(Field.ACTOR,root.actor());put.accept(Field.ACTOR_GENERATION,root.actorGeneration());put.accept(Field.ROOT_OBSERVATION,root.observationId());
            put.accept(Field.STARTUP_ARGC,actualStartupArgc(material,supervisor));put.accept(Field.CONTEXT_ALLOCATION,allocation.allocation());put.accept(Field.CONTEXT_GENERATION,allocation.generation());put.accept(Field.CONTEXT_SCOPE,context.scope());put.accept(Field.CONTEXT_SCOPE_IDENTITY,context.scopeIdentity());put.accept(Field.CONTEXT_LIFETIME,context.lifetime());put.accept(Field.CONTEXT_CHARGE,allocation.charge());put.accept(Field.CONTEXT_REGION_CONTRACT,context.regionContract());put.accept(Field.CONTEXT_RECEIPT,context.receiptId());
            for(Field field:List.of(Field.RESOLVER_OBSERVATION,Field.TLS_INDEX,Field.TLS_VECTOR,Field.TLS_VECTOR_EXTENT,Field.TLS_BLOCK,Field.TLS_BLOCK_EXTENT,Field.TLS_SLOT,Field.TLS_SLOT_LOWER,Field.TLS_SLOT_EXTENT,Field.SLOT_OBSERVATION,Field.STACK_GRANT,Field.STACK_LOWER,Field.STACK_EXTENT,Field.STACK_OBSERVATION))put.accept(field,R8Budget.unsigned(physical.get(field.name().toLowerCase(java.util.Locale.ROOT))));
            writeInput(put,admittedInput(supervisor,physical,material.scope().gate().proof().evidence(),root,binding.runtime().runtimeInstance()));
        }
        byte[] exact=out.array();verifyWindowsDirectory(exact,anchor,material,supervisor,observations);return exact;
    }
    /** Guard-side independent readback. The immutable link anchor is checked against actual runtime-table
     * publication and physical loader admission observations; caller bytes cannot establish identity. */
    static void verifyWindowsDirectory(byte[] exact,java.util.Map<String,Object> anchor,
            R8WindowsStartupCoordinator.TargetMaterial material,R8GuardSupervisor supervisor,List<Object> observations){
        if(exact.length!=BYTES)throw invalid("Actual loader directory extent differs");
        ByteBuffer bytes=ByteBuffer.wrap(exact).order(ByteOrder.LITTLE_ENDIAN);
        if(bytes.getLong(0)!=MAGIC||bytes.getLong(8)!=BYTES||bytes.getLong(16)<=0)throw invalid("Actual sealed loader publication missing");
        var runtime=material.runtime();var binding=material.scope().local().preallocation().binding();
        int count=Math.toIntExact(bytes.getLong(24));if(count<1||count>MAX_WORKERS||count!=runtime.publication().roots().size()||count!=observations.size())throw invalid("Actual loader worker population differs");
        for(int offset:new int[]{32,64,96}){
            String key=offset==32?"runtime_profile_ref":offset==64?"loader_contract_ref":"root_contract_ref";
            var ref=aic.R8EvidenceStore.ContentRef.read(anchor.get(key));
            if(!ref.present()||!HexFormat.of().formatHex(exact,offset,offset+32).equals(ref.sha256()))throw invalid("Actual loader image directory contract digest differs");
            supervisor.verifyReference(new aic.R8GuardChannel.Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location()),supervisor.nativeAdmissionScope());
            if(offset==32&&!ref.sha256().equals(runtime.publication().runtimeProfile().sha256()))throw invalid("Actual target runtime profile not bound to loader directory");
        }
        java.util.Set<R8ProtectedNativeManagedPlan.Worker> seen=new java.util.HashSet<>();
        for(int i=0;i<count;i++){
            int at=HEADER+i*ROW_BYTES;java.util.function.ToLongFunction<Field> read=field->bytes.getLong(at+Math.toIntExact(field.offset()));
            var worker=new R8ProtectedNativeManagedPlan.Worker(read.applyAsLong(Field.WORKER),read.applyAsLong(Field.WORKER_GENERATION));
            if(!seen.add(worker))throw invalid("Repeated actual loader worker");
            var root=runtime.publication().roots().get(worker);var seed=runtime.admission().activeWorkers().stream().filter(w->w.worker().equals(worker)).findFirst().orElseThrow(()->invalid("Actual admitted loader worker absent"));
            if(root==null||read.applyAsLong(Field.NATIVE_IDENTITY)!=seed.nativeThreadIdentity()||read.applyAsLong(Field.ROOT_OBSERVATION)!=root.observationId())throw invalid("Actual loader worker root observation differs");
            var context=root.registeredContext();var allocation=context.region().allocation();
            if(!"THREAD".equals(context.scopeKind()))throw invalid("Actual loader context is outside worker lifetime");
            java.util.Map<Field,Long> required=new java.util.EnumMap<>(Field.class);
            required.put(Field.CONTEXT,root.context().longValueExact());required.put(Field.INSTANCE,binding.runtime().runtimeInstance());required.put(Field.LEDGER,root.ledger().longValueExact());required.put(Field.DIRECTORY,root.memoryDirectory().longValueExact());required.put(Field.ACTORS,root.actors().longValueExact());required.put(Field.SERVICES,root.services().longValueExact());required.put(Field.OUTCOMES,root.outcomes().longValueExact());required.put(Field.GUARD,root.guard().longValueExact());required.put(Field.RUN,binding.runtime().ledgerId());required.put(Field.LEDGER_GENERATION,binding.runtime().generation());required.put(Field.AUTHORITY,binding.runtime().authorityId());required.put(Field.PROCESS_SCOPE,material.memory().publication().processScope());required.put(Field.ACTOR,root.actor());required.put(Field.ACTOR_GENERATION,root.actorGeneration());
            required.put(Field.CONTEXT_ALLOCATION,allocation.allocation());required.put(Field.CONTEXT_GENERATION,allocation.generation());required.put(Field.CONTEXT_SCOPE,context.scope());required.put(Field.CONTEXT_SCOPE_IDENTITY,context.scopeIdentity());required.put(Field.CONTEXT_LIFETIME,context.lifetime());required.put(Field.CONTEXT_CHARGE,allocation.charge());required.put(Field.CONTEXT_REGION_CONTRACT,context.regionContract());required.put(Field.CONTEXT_RECEIPT,context.receiptId());
            for(var item:required.entrySet())if(read.applyAsLong(item.getKey())!=item.getValue())throw invalid("Actual initialized loader root field differs: "+item.getKey());
            var observation=Json.object(observations.get(i));var source=aic.R8GuardChannel.Ref.read(observation.get("observation_ref"));supervisor.verifyControllerNativeProof(source);
            var actual=supervisor.readNativeAdmissionContent(source);
            if(!"ACTUAL_WINDOWS_LOADER_WORKER_ADMISSION".equals(actual.get("kind"))||!material.scope().gate().proof().evidence().wire().equals(actual.get("actual_root_gate_ref"))||!seed.nativeThreadObservation().wire().equals(actual.get("actual_native_thread_ref"))||!root.actualObservation().wire().equals(actual.get("actual_runtime_root_ref")))throw invalid("Actual independent Windows loader worker observation absent");
            var stackRef=aic.R8GuardChannel.Ref.read(actual.get("actual_stack_grant_ref"));
            var loaderRef=aic.R8GuardChannel.Ref.read(actual.get("actual_loader_tls_source_ref"));
            supervisor.verifyControllerNativeProof(stackRef);supervisor.verifyControllerNativeProof(loaderRef);
            var stack=supervisor.readNativeAdmissionContent(stackRef);var loader=supervisor.readNativeAdmissionContent(loaderRef);
            if(!"ACTUAL_WINDOWS_PRIMARY_NATIVE_STACK_GRANT".equals(stack.get("kind"))||!"ACTUAL_WINDOWS_LOADER_WORKER_ADMISSION".equals(loader.get("kind")))throw invalid("Actual loader and primary stack observations unavailable");
            for(String field:List.of("worker","worker_generation","actual_root_gate_ref","actual_native_thread_ref","actual_runtime_root_ref"))
                if(!java.util.Objects.equals(actual.get(field),stack.get(field))||!java.util.Objects.equals(actual.get(field),loader.get(field)))throw invalid("Actual stack/loader worker identity differs: "+field);
            var stackGrant=material.scope().local().preallocation().runtime().workerBackings().stream().filter(w->w.worker().equals(worker))
                    .findFirst().orElseThrow(()->invalid("Actual protected worker stack identity reservation absent"));
            if(R8Budget.unsigned(stack.get("stack_grant"))!=stackGrant.stackGrant()||R8Budget.unsigned(stack.get("stack_observation"))!=stackGrant.stackObservation()
                    ||!material.scope().local().preallocation().runtime().selection().wire().equals(stack.get("worker_stack_selection_ref")))throw invalid("Actual worker stack IDs differ from startup reservation");
            for(Field field:List.of(Field.STACK_GRANT,Field.STACK_LOWER,Field.STACK_EXTENT,Field.STACK_OBSERVATION)){
                String key=field.name().toLowerCase(java.util.Locale.ROOT);
                if(!java.util.Objects.equals(actual.get(key),stack.get(key)))throw invalid("Actual independent stack observation differs: "+field);
            }
            for(Field field:List.of(Field.RESOLVER_OBSERVATION,Field.TLS_INDEX,Field.TLS_VECTOR,Field.TLS_VECTOR_EXTENT,Field.TLS_BLOCK,Field.TLS_BLOCK_EXTENT,Field.TLS_SLOT,Field.TLS_SLOT_LOWER,Field.TLS_SLOT_EXTENT,Field.SLOT_OBSERVATION)){
                String key=field.name().toLowerCase(java.util.Locale.ROOT);
                if(!java.util.Objects.equals(actual.get(key),loader.get(key)))throw invalid("Actual installed loader observation differs: "+field);
            }
            for(Field field:List.of(Field.RESOLVER_OBSERVATION,Field.TLS_INDEX,Field.TLS_VECTOR,Field.TLS_VECTOR_EXTENT,Field.TLS_BLOCK,Field.TLS_BLOCK_EXTENT,Field.TLS_SLOT,Field.TLS_SLOT_LOWER,Field.TLS_SLOT_EXTENT,Field.SLOT_OBSERVATION,Field.STACK_GRANT,Field.STACK_LOWER,Field.STACK_EXTENT,Field.STACK_OBSERVATION)){
                long observed=R8Budget.unsigned(actual.get(field.name().toLowerCase(java.util.Locale.ROOT)));
                if(field!=Field.TLS_INDEX&&observed<=0||read.applyAsLong(field)!=observed)throw invalid("Actual loader observation differs: "+field);
            }
            if(read.applyAsLong(Field.STARTUP_ARGC)!=actualStartupArgc(material,supervisor))throw invalid("Actual guarded startup argc selection differs");
            writeInput((field,value)->{if(read.applyAsLong(field)!=value)throw invalid("Actual sealed startup input mapping differs: "+field);},admittedInput(supervisor,actual,material.scope().gate().proof().evidence(),root,binding.runtime().runtimeInstance()));
            long index=read.applyAsLong(Field.TLS_INDEX),vectorExtent=read.applyAsLong(Field.TLS_VECTOR_EXTENT),block=read.applyAsLong(Field.TLS_BLOCK),blockExtent=read.applyAsLong(Field.TLS_BLOCK_EXTENT),slot=read.applyAsLong(Field.TLS_SLOT),slotLower=read.applyAsLong(Field.TLS_SLOT_LOWER),slotExtent=read.applyAsLong(Field.TLS_SLOT_EXTENT);
            if(index>0xffffffffL||Math.addExact(Math.multiplyExact(index,8),8)>vectorExtent||slot<block||slotLower!=block||slotExtent!=blockExtent||Math.addExact(slot,8)>Math.addExact(block,blockExtent)||read.applyAsLong(Field.STACK_EXTENT)>binding.grant().profile().cap("native_memory"))throw invalid("Actual Windows loader TLS or stack geometry exceeds admission");
        }
        for(int offset=HEADER+count*ROW_BYTES;offset<BYTES;offset++)if(exact[offset]!=0)throw invalid("Unadmitted loader worker data in sealed directory");
    }

}
