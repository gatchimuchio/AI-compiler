package aic;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/** Private worker-side transport assigned by the actual host provider. */
final class R8GuardWorker {
    private static final String BOOTSTRAP_SCHEMA = "AIC.InternalWorkerBootstrap/2";
    private static final int MAX_BOOTSTRAP_BYTES = 1_048_576;
    private static final long MAX_IMAGE_BYTES = 268_435_456L;
    private static final LinkOption NOFOLLOW = LinkOption.NOFOLLOW_LINKS;

    private R8GuardWorker() {}

    record MetadataSlot(String slot,String artifactId,String mediaType,long maxBytes) {
        MetadataSlot {
            relativeSlot(slot);
            if (artifactId==null || artifactId.isBlank() || mediaType==null || mediaType.isBlank()
                    || maxBytes<=0 || maxBytes>16_777_216L) throw invalid("Invalid pre-reserved worker metadata slot");
        }
        Map<String,Object> wire() {
            return Json.obj("slot",slot,"artifact_id",artifactId,"media_type",mediaType,"max_bytes",Long.toString(maxBytes));
        }
        static MetadataSlot read(Object value) {
            Map<String,Object> m=Json.object(value);
            if(!m.keySet().equals(Set.of("slot","artifact_id","media_type","max_bytes")))throw invalid("Unknown metadata slot field");
            return new MetadataSlot(Json.text(m.get("slot")),Json.text(m.get("artifact_id")),Json.text(m.get("media_type")),decimal(m,"max_bytes"));
        }
    }

    /** Exact two-file reservation supplied by the actual supervisor before worker launch. */
    record PayloadSlot(String slot,String receiptSlot,String artifactId,String receiptArtifactId,String mediaType,long maxBytes,long receiptMaxBytes){
        PayloadSlot{
            relativeSlot(slot);relativeSlot(receiptSlot);
            if(slot.equals(receiptSlot)||artifactId==null||artifactId.isBlank()||receiptArtifactId==null||receiptArtifactId.isBlank()||artifactId.equals(receiptArtifactId)
                    ||mediaType==null||mediaType.isBlank()||maxBytes<0||receiptMaxBytes<=0)throw invalid("Invalid exact worker payload and receipt slot reservation");
        }
        Map<String,Object> wire(){return Json.obj("slot",slot,"receipt_slot",receiptSlot,"artifact_id",artifactId,"receipt_artifact_id",receiptArtifactId,"media_type",mediaType,
                "max_bytes",Long.toString(maxBytes),"receipt_max_bytes",Long.toString(receiptMaxBytes));}
        static PayloadSlot read(Object value){
            Map<String,Object> m=Json.object(value);if(!m.keySet().equals(Set.of("slot","receipt_slot","artifact_id","receipt_artifact_id","media_type","max_bytes","receipt_max_bytes")))throw invalid("Unknown payload reservation field");
            return new PayloadSlot(Json.text(m.get("slot")),Json.text(m.get("receipt_slot")),Json.text(m.get("artifact_id")),Json.text(m.get("receipt_artifact_id")),Json.text(m.get("media_type")),decimal(m,"max_bytes"),decimal(m,"receipt_max_bytes"));
        }
    }

    record ApplicationOutput(Path root,Path path,long maxBytes,boolean precreated) {
        ApplicationOutput {
            if(root==null||path==null||!root.isAbsolute()||!path.isAbsolute()||!root.equals(root.normalize())
                    ||!path.equals(path.normalize())||!path.startsWith(root)||path.equals(root)||maxBytes<0||maxBytes>8_388_608L)
                throw invalid("Application output outside actual reserved worker root");
        }
        Map<String,Object> wire(){return Json.obj("root",root.toString(),"path",path.toString(),"max_bytes",Long.toString(maxBytes),"precreated",precreated);}
        static ApplicationOutput read(Object value){
            Map<String,Object> m=Json.object(value);
            if(!m.keySet().equals(Set.of("root","path","max_bytes","precreated"))||!(m.get("precreated") instanceof Boolean existing))
                throw invalid("Application output binding fields differ");
            return new ApplicationOutput(Path.of(Json.text(m.get("root"))),Path.of(Json.text(m.get("path"))),decimal(m,"max_bytes"),existing);
        }
    }

    /** Exact immutable pending byte-input declaration. Payload is absent until guarded copy. */
    record InputSlot(String inputId,String slot,long sizeBytes,String expectedDigest) {
        InputSlot {
            relativeSlot(slot);
            if(inputId==null||inputId.isBlank()||sizeBytes<0||sizeBytes>16_777_216L
                    ||expectedDigest!=null&&!expectedDigest.matches("[0-9a-f]{64}"))throw invalid("Invalid pending input declaration");
        }
        Map<String,Object> wire(){return Json.obj("input_id",inputId,"slot",slot,"size_bytes",Long.toString(sizeBytes),
                "expected_sha256",expectedDigest==null?R8GuardChannel.na("Caller supplied no expected digest"):R8GuardChannel.known(expectedDigest));}
    }

    record PendingInputPlan(Map<String,Object> identity,List<InputSlot> inputs) {
        PendingInputPlan {
            identity=Map.copyOf(identity);inputs=List.copyOf(inputs);
            var names=new java.util.HashSet<String>();var ids=new java.util.HashSet<String>();
            for(InputSlot input:inputs){
                if(!ids.add(input.inputId())||!names.add(input.slot()))throw invalid("Duplicate pending input identity or slot");
            }
        }
        Map<String,Object> wire(){return Json.obj("schema","AIC.GuardPendingInputPlan/1","identity",identity,
                "inputs",inputs.stream().map(InputSlot::wire).toList());}
        static PendingInputPlan read(Object value){
            Map<String,Object> m=Json.object(value);
            if(!m.keySet().equals(Set.of("schema","identity","inputs"))||!"AIC.GuardPendingInputPlan/1".equals(m.get("schema")))
                throw invalid("Unregistered pending input plan");
            List<InputSlot> inputs=Json.array(m.get("inputs")).stream().map(item->{
                Map<String,Object> source=Json.object(item);
                if(!source.keySet().equals(Set.of("input_id","slot","size_bytes","expected_sha256")))throw invalid("Pending input fields differ");
                String expected=expectedDigest(source.get("expected_sha256"));
                return new InputSlot(Json.text(source.get("input_id")),Json.text(source.get("slot")),decimal(source,"size_bytes"),
                        expected);
            }).toList();
            return new PendingInputPlan(Json.object(m.get("identity")),inputs);
        }
    }

    record Bootstrap(R8GuardChannel.Scope scope, R8GuardChannel.Ref launchPlan,
                     R8GuardChannel.Ref providerIdentity, String channelIdentity,
                     long workerLocalPid, long workerPhysicalPid, String workerGeneration,
                     Path metadataRoot, String metadataOwner,
                     long maximumRequests, long maximumInboundBytes, long maximumOutboundBytes,
                     long admissionDeadlineEpochMs, List<String> importSlots,List<MetadataSlot> controlSlots,List<PayloadSlot> payloadSlots,
                     ApplicationOutput applicationOutput) {
        Bootstrap {
            Objects.requireNonNull(scope); Objects.requireNonNull(launchPlan);
            Objects.requireNonNull(providerIdentity); Objects.requireNonNull(channelIdentity);
            Objects.requireNonNull(workerGeneration); Objects.requireNonNull(metadataOwner);
            importSlots = List.copyOf(importSlots);
            controlSlots = List.copyOf(controlSlots);
            payloadSlots=List.copyOf(payloadSlots);
            Objects.requireNonNull(applicationOutput);
            if (scope.kind() != R8GuardChannel.Kind.WORKER || channelIdentity.isBlank()
                    || workerLocalPid <= 0 || workerPhysicalPid <= 0 || workerGeneration.isBlank() || metadataOwner.isBlank()
                    || metadataRoot == null || !metadataRoot.isAbsolute() || !metadataRoot.equals(metadataRoot.normalize())
                    || admissionDeadlineEpochMs <= 0 || Set.copyOf(importSlots).size() != importSlots.size())
                throw invalid("Invalid private worker launch scope");
            for (String slot : importSlots) relativeSlot(slot);
            var reserved=new java.util.HashSet<String>();
            for(String slot:importSlots)for(String derived:List.of(slot,slot+".relay",slot+".receipt.json",slot+".ready.json",slot+".accepted.json")){
                relativeSlot(derived);
                if(!reserved.add(derived))throw invalid("Conflicting worker import slots");
            }
            var identifiers=new java.util.HashSet<String>();
            for(MetadataSlot slot:controlSlots)if(!reserved.add(slot.slot())||!identifiers.add(slot.artifactId()))throw invalid("Duplicate worker control slot or artifact ID");
            for(PayloadSlot slot:payloadSlots)if(!reserved.add(slot.slot())||!reserved.add(slot.receiptSlot())||!identifiers.add(slot.artifactId())||!identifiers.add(slot.receiptArtifactId()))throw invalid("Conflicting payload/receipt reservation identity");
            if(applicationOutput.path().getParent().equals(metadataRoot)&&reserved.contains(applicationOutput.path().getFileName().toString()))
                throw invalid("Application output conflicts with reserved worker slot");
            new R8GuardChannel.PeerBinding(providerIdentity, channelIdentity, maximumRequests,
                    maximumInboundBytes, maximumOutboundBytes);
        }

        Bootstrap(R8GuardChannel.Scope scope,R8GuardChannel.Ref launchPlan,R8GuardChannel.Ref providerIdentity,String channelIdentity,
                  long workerLocalPid,long workerPhysicalPid,String workerGeneration,Path metadataRoot,String metadataOwner,
                  long maximumRequests,long maximumInboundBytes,long maximumOutboundBytes,long admissionDeadlineEpochMs,List<String> importSlots,List<MetadataSlot> controlSlots,
                  ApplicationOutput applicationOutput){
            this(scope,launchPlan,providerIdentity,channelIdentity,workerLocalPid,workerPhysicalPid,workerGeneration,metadataRoot,metadataOwner,
                    maximumRequests,maximumInboundBytes,maximumOutboundBytes,admissionDeadlineEpochMs,importSlots,controlSlots,List.of(),applicationOutput);
        }

        Map<String,Object> wire() {
            return Json.obj("schema", BOOTSTRAP_SCHEMA, "identity", scope.identity(),
                    "provider_profile_ref", scope.providerProfile().wire(), "authorization_ref", scope.authorization().wire(),
                    "resource_profile_ref", scope.resourceProfile().wire(), "host_profile_ref", scope.hostProfile().wire(),
                    "worker_binding_ref", scope.workerBinding().wire(), "launch_plan_ref", launchPlan.wire(),
                    "provider_identity_ref", providerIdentity.wire(), "private_channel_identity", channelIdentity,
                    "worker_local_pid", Long.toString(workerLocalPid), "worker_physical_pid", Long.toString(workerPhysicalPid),
                    "worker_process_generation", workerGeneration,
                    "metadata_root", metadataRoot.toString(), "metadata_owner", metadataOwner,
                    "maximum_requests", Long.toString(maximumRequests), "maximum_inbound_bytes", Long.toString(maximumInboundBytes),
                    "maximum_outbound_bytes", Long.toString(maximumOutboundBytes),
                    "admission_deadline_epoch_ms", Long.toString(admissionDeadlineEpochMs), "import_slots", importSlots,
                    "control_slots",controlSlots.stream().map(MetadataSlot::wire).toList(),"payload_slots",payloadSlots.stream().map(PayloadSlot::wire).toList(),"application_output",applicationOutput.wire());
        }

        static Bootstrap read(Object value) {
            Map<String,Object> m = Json.object(value);
            if (!m.keySet().equals(Set.of("schema", "identity", "provider_profile_ref", "authorization_ref",
                    "resource_profile_ref", "host_profile_ref", "worker_binding_ref", "launch_plan_ref",
                    "provider_identity_ref", "private_channel_identity", "worker_local_pid", "worker_physical_pid", "worker_process_generation",
                    "metadata_root", "metadata_owner", "maximum_requests", "maximum_inbound_bytes",
                    "maximum_outbound_bytes", "admission_deadline_epoch_ms", "import_slots","control_slots","payload_slots","application_output")) || !BOOTSTRAP_SCHEMA.equals(m.get("schema")))
                throw invalid("Unknown private worker bootstrap fields");
            var scope = new R8GuardChannel.Scope(Json.object(m.get("identity")), R8GuardChannel.Kind.WORKER,
                    ref(m,"provider_profile_ref"), ref(m,"authorization_ref"), ref(m,"resource_profile_ref"),
                    ref(m,"host_profile_ref"), ref(m,"worker_binding_ref"));
            return new Bootstrap(scope, ref(m,"launch_plan_ref"), ref(m,"provider_identity_ref"),
                    Json.text(m.get("private_channel_identity")), decimal(m,"worker_local_pid"), decimal(m,"worker_physical_pid"),
                    Json.text(m.get("worker_process_generation")), Path.of(Json.text(m.get("metadata_root"))),
                    Json.text(m.get("metadata_owner")), decimal(m,"maximum_requests"), decimal(m,"maximum_inbound_bytes"),
                    decimal(m,"maximum_outbound_bytes"), decimal(m,"admission_deadline_epoch_ms"),
                    Json.array(m.get("import_slots")).stream().map(Json::text).toList(),
                    Json.array(m.get("control_slots")).stream().map(MetadataSlot::read).toList(),Json.array(m.get("payload_slots")).stream().map(PayloadSlot::read).toList(),ApplicationOutput.read(m.get("application_output")));
        }
    }

    /** Supervisor sends this only after provider-owned physical pipe binding. */
    static void writeBootstrap(R8GuardChannel.Transport actualPipe, Bootstrap boot) throws IOException {
        byte[] bytes = Json.boundedBytes(boot.wire(),MAX_BOOTSTRAP_BYTES);
        if (bytes.length == 0 || bytes.length > MAX_BOOTSTRAP_BYTES) throw new IOException("Worker bootstrap bound");
        DataOutputStream output = new DataOutputStream(actualPipe.output());
        output.writeInt(bytes.length);
        output.write(bytes);
        output.flush();
    }

    private static Bootstrap readBootstrap(InputStream input) throws IOException {
        DataInputStream in = new DataInputStream(input);
        int size = in.readInt();
        if (size < 1 || size > MAX_BOOTSTRAP_BYTES) throw invalid("Missing bounded inherited bootstrap");
        byte[] bytes = in.readNBytes(size);
        if (bytes.length != size) throw invalid("Incomplete inherited bootstrap");
        return Bootstrap.read(Json.parse(bytes));
    }

    /** Inherited physical stdin/stdout carry the protocol only. */
    static Session admit(String[] args) throws IOException {
        if (args.length != 0 || Runtime.version().feature() != 17) throw invalid("Private Java 17 worker entry required");
        List<String> arguments = ManagementFactory.getRuntimeMXBean().getInputArguments();
        if (arguments.stream().anyMatch(a -> a.startsWith("--enable-native-access")
                || a.contains("jdk.incubator.foreign") || a.startsWith("-javaagent") || a.startsWith("-agentpath")
                || a.startsWith("-agentlib") || a.startsWith("--patch-module")))
            throw invalid("Worker contains non-adopted native or instrumentation options");
        InputStream input = new FileInputStream(FileDescriptor.in);
        OutputStream output = new FileOutputStream(FileDescriptor.out);
        System.setIn(InputStream.nullInputStream());
        System.setOut(new PrintStream(OutputStream.nullOutputStream(), false, java.nio.charset.StandardCharsets.UTF_8));
        Bootstrap bootstrap = readBootstrap(input);
        R8GuardChannel.Transport pipe = new R8GuardChannel.Transport(input, output, () -> {
            try { input.close(); } finally { output.close(); }
        });
        Session session=new Session(bootstrap,pipe);
        try {session.attachApplicationOutput();return session;}
        catch(IOException | RuntimeException failure){session.close();throw failure;}
    }

    @FunctionalInterface
    interface Work {
        /** The ordinary typed compiler worker consumes its verified launch inputs. */
        void execute(Session session,List<R8GuardChannel.Ref> imported) throws Exception;
    }

    /** Shared guarded lifecycle for the ordinary same-JAR worker entrypoint. */
    static void run(String[] args,Work work) throws Exception {
        Objects.requireNonNull(work);
        try(Session session=admit(args)) {
            List<R8GuardChannel.Ref> imported=session.importPending();
            work.execute(session,imported);
            if(!session.done)throw invalid("Worker exited without actual terminal payload and acknowledged WORKER_DONE");
        }
    }

    static final class Session implements AutoCloseable {
        private final Bootstrap boot;
        private final PrivateAuthority authority;
        private final R8GuardChannel.Client client;
        private final Map<String,Object> launchPlan;
        private final long deadline;
        private final Map<String,MetadataSlot> metadataByArtifact=new java.util.LinkedHashMap<>();
        private final Map<String,PayloadSlot> payloadByArtifact=new java.util.LinkedHashMap<>();
        private final Map<R8GuardChannel.Ref,R8GuardChannel.Ref> inputAcquisitions=new java.util.LinkedHashMap<>();
        private final R8Budget.Profile resourceProfile;
        private final Set<String> producedControlSlots=new java.util.HashSet<>();
        private final Set<String> producedPayloadSlots=new java.util.HashSet<>();
        private final Set<String> completedControlSlots=new java.util.HashSet<>(),completedPayloadSlots=new java.util.HashSet<>();
        private PrintStream applicationOutput;
        private boolean done;

        private Session(Bootstrap boot, R8GuardChannel.Transport pipe) {
            this.boot = boot;
            authority = new PrivateAuthority(boot, pipe);
            deadline = authority.deadline;
            launchPlan = authority.verifyLaunchPlan();
            for(MetadataSlot slot:boot.controlSlots())metadataByArtifact.put(slot.artifactId(),slot);
            for(PayloadSlot slot:boot.payloadSlots())payloadByArtifact.put(slot.artifactId(),slot);
            resourceProfile=R8Budget.Profile.from(Json.object(Json.parse(authority.readVerifiedMetadata(boot.scope().resourceProfile(),MAX_BOOTSTRAP_BYTES,boot.scope()))));
            client = new R8GuardChannel.Client(pipe, boot.scope(), authority, new R8GuardChannel.RunState(boot.scope()));
            try { acknowledge(client.hello(null, deadline)); }
            catch (RuntimeException e) { client.close(); throw e; }
        }

        R8GuardChannel.Scope scope() { return boot.scope(); }
        String physicalActorId() { requireActive(); return Long.toString(boot.workerPhysicalPid()); }
        Path metadataRoot() { return boot.metadataRoot(); }
        Map<String,Object> launchPlan() { return launchPlan; }
        R8Budget.Profile resourceProfile(){return resourceProfile;}
        R8GuardChannel.Ref sourceAcquisition(R8GuardChannel.Ref input){
            R8GuardChannel.Ref actual=inputAcquisitions.get(input);
            if(actual==null)throw invalid("Actual original source acquisition proof unavailable");
            return actual;
        }
        long deadline() { return deadline; }
        boolean active() { return !done && !client.ended() && !client.run.snapshot().unknown() && System.nanoTime() - deadline < 0; }

        private void attachApplicationOutput() throws IOException {
            requireActive();
            ApplicationOutput permit=boot.applicationOutput();
            requireContained(permit.root(),permit.root(),true);
            requireContained(permit.root(),permit.path().getParent(),true);
            FileChannel file;
            if(permit.precreated()){
                requireContained(permit.root(),permit.path(),false);
                if(Files.size(permit.path())!=0)throw invalid("Precreated worker stdout is not empty");
                file=FileChannel.open(permit.path(),Set.of(StandardOpenOption.WRITE,StandardOpenOption.APPEND,NOFOLLOW));
            }else file=createPrivate(permit.path());
            applicationOutput=new PrintStream(new OutputStream(){
                long used;
                @Override public synchronized void write(int b)throws IOException {write(new byte[]{(byte)b},0,1);}
                @Override public synchronized void write(byte[] bytes,int off,int len)throws IOException{
                    Objects.checkFromIndexSize(off,len,bytes.length);requireActive();
                    if(len>permit.maxBytes()-used)throw new AicException("E_LIMIT","Worker application stdout limit");
                    var buffer=java.nio.ByteBuffer.wrap(bytes,off,len);
                    while(buffer.hasRemaining()){
                        int n=file.write(buffer);if(n<=0)throw new IOException("Worker application output stalled");used+=n;
                    }
                }
                @Override public synchronized void flush()throws IOException{file.force(false);}
                @Override public synchronized void close()throws IOException{try{file.force(true);}finally{file.close();}}
            },true,java.nio.charset.StandardCharsets.UTF_8);
            System.setOut(applicationOutput);
        }

        byte[] readVerified(R8GuardChannel.Ref source, long limit) {
            requireActive();
            return authority.readVerifiedMetadata(source, limit, boot.scope());
        }

        /** The controller reserves every exact slot and maximum before worker start. */
        synchronized R8GuardChannel.Ref produceControlMetadata(String slot,Object value) throws IOException {
            requireActive(); authority.requireRoot();
            MetadataSlot permit=metadataByArtifact.values().stream().filter(candidate->candidate.slot().equals(slot)).findFirst()
                    .orElseThrow(()->invalid("Control metadata slot was not pre-reserved"));
            byte[] content=Json.boundedBytes(value,permit.maxBytes());
            return writeControlMetadata(permit,content);
        }

        synchronized R8GuardChannel.Ref produceControlMetadataBytes(String slot,byte[] exact) throws IOException {
            requireActive();authority.requireRoot();
            MetadataSlot permit=metadataByArtifact.values().stream().filter(candidate->candidate.slot().equals(slot)).findFirst()
                    .orElseThrow(()->invalid("Control metadata slot was not pre-reserved"));
            if(exact==null||exact.length>permit.maxBytes())throw invalid("Actual control metadata exceeds its reserved slot");
            byte[] content=exact.clone();
            Json.parse(content);
            return writeControlMetadata(permit,content);
        }

        /** The real artifact ID is known only once the compiler has produced the metadata.
         * Obtain an exact one-use slot from the actual supervisor before opening the file. */
        synchronized R8GuardChannel.Ref produceMetadata(String artifactId,byte[] exact)throws IOException{
            requireActive();authority.requireRoot();Objects.requireNonNull(exact);
            if(exact.length>resourceProfile.cap("per_file_bytes"))throw new AicException("E_LIMIT","Worker metadata exceeds actual per-file cap");
            MetadataSlot permit=metadataByArtifact.get(artifactId);
            if(permit==null){
                permit=MetadataSlot.read(client.reserveWorkerArtifact(artifactId,"application/json",exact.length,true,deadline));
                same(artifactId,permit.artifactId(),"actual allocated metadata identity");same("application/json",permit.mediaType(),"actual allocated metadata type");
                same(Math.max(1L,exact.length),permit.maxBytes(),"actual allocated metadata extent");
                metadataByArtifact.put(artifactId,permit);
            }
            return produceControlMetadataBytes(permit.slot(),exact);
        }

        private R8GuardChannel.Ref writeControlMetadata(MetadataSlot permit,byte[] content)throws IOException{
            String slot=permit.slot();
            if(!producedControlSlots.add(slot))throw invalid("Worker control metadata slot already used");
            Path target=metadataRoot().resolve(relativeSlot(slot));
            try(FileChannel output=createPrivate(target)) {
                Channels.newOutputStream(output).write(content);output.force(true);
            }
            requireContained(metadataRoot(),target,false);
            byte[] observed=readExact(target,content.length);
            if(!java.util.Arrays.equals(content,observed))throw invalid("Actual worker metadata changed during write");
            R8GuardChannel.Ref actual=new R8GuardChannel.Ref(permit.artifactId(),Archive.sha256(observed),observed.length,permit.mediaType(),slot);
            completedControlSlots.add(slot);return actual;
        }

        /** Ordinary payload bytes are written and independently read back inside the measured worker. */
        synchronized void requirePayloadCapacity(String artifactId,String mediaType,long bytes){
            if(bytes<0||bytes>payloadCapacity(artifactId,mediaType))throw new AicException("E_LIMIT","Materialization exceeds actual worker payload limit");
            reservePayload(artifactId,mediaType,bytes);
        }

        synchronized String reservePayloadSlot(String artifactId,String mediaType,long bytes){
            requirePayloadCapacity(artifactId,mediaType,bytes);
            return payloadByArtifact.get(artifactId).slot();
        }

        synchronized long payloadCapacity(String artifactId,String mediaType){
            requireActive();
            PayloadSlot permit=payloadByArtifact.get(artifactId);
            if(permit==null)return resourceProfile.cap("artifact_bytes");
            same(mediaType,permit.mediaType(),"actual allocated payload type");
            if(producedPayloadSlots.contains(permit.slot()))throw invalid("Actual payload slot was already used");
            return permit.maxBytes();
        }

        private PayloadSlot reservePayload(String artifactId,String mediaType,long bytes){
            requireActive();PayloadSlot permit=payloadByArtifact.get(artifactId);
            if(permit==null){
                permit=PayloadSlot.read(client.reserveWorkerArtifact(artifactId,mediaType,bytes,false,deadline));
                same(artifactId,permit.artifactId(),"actual allocated payload identity");same(mediaType,permit.mediaType(),"actual allocated payload type");
                same(bytes,permit.maxBytes(),"actual allocated payload extent");payloadByArtifact.put(artifactId,permit);
            }
            same(mediaType,permit.mediaType(),"actual allocated payload type");
            if(producedPayloadSlots.contains(permit.slot())||bytes>permit.maxBytes())throw invalid("Actual payload slot unavailable or too small");
            return permit;
        }

        synchronized R8GuardChannel.Ref producePayload(String artifactId,String mediaType,byte[] exact)throws IOException{
            requireActive();authority.requireRoot();Objects.requireNonNull(exact);
            if(exact.length>resourceProfile.cap("artifact_bytes"))throw new AicException("E_LIMIT","Worker payload exceeds actual artifact cap");
            PayloadSlot permit=reservePayload(artifactId,mediaType,exact.length);
            if(exact.length>permit.maxBytes())throw new AicException("E_LIMIT","Worker payload exceeds actual pre-reservation");
            if(!producedPayloadSlots.add(permit.slot()))throw invalid("Actual payload slot was already used");
            Path target=metadataRoot().resolve(permit.slot()),receipt=metadataRoot().resolve(permit.receiptSlot());
            String expected=Archive.sha256(exact);long written=0,operations=0;
            try(FileChannel output=createPrivate(target)){
                java.nio.ByteBuffer bytes=java.nio.ByteBuffer.wrap(exact);
                while(bytes.hasRemaining()){
                    requireActive();int count=output.write(bytes);if(count<=0)throw new IOException("Worker payload write made no progress");
                    written=Math.addExact(written,count);operations=Math.addExact(operations,1);
                }
                output.force(true);
            }
            requireContained(metadataRoot(),target,false);BasicFileAttributes before=Files.readAttributes(target,BasicFileAttributes.class,NOFOLLOW);
            if(!before.isRegularFile()||before.size()!=written||written!=exact.length)throw invalid("Actual payload write extent differs");
            MessageDigest reread=sha();long observed=0;
            try(InputStream input=Files.newInputStream(target,StandardOpenOption.READ,NOFOLLOW)){
                byte[] chunk=new byte[65536];int count;
                while((count=input.read(chunk))!=-1){
                    requireActive();if(count<=0||count>written-observed)throw invalid("Actual worker payload reread exceeded extent");
                    reread.update(chunk,0,count);observed+=count;
                }
            }
            BasicFileAttributes after=Files.readAttributes(target,BasicFileAttributes.class,NOFOLLOW);requireContained(metadataRoot(),target,false);
            String digest=HexFormat.of().formatHex(reread.digest());
            if(observed!=written||!expected.equals(digest)||!sameAttributes(before,after)||!before.creationTime().equals(after.creationTime()))throw invalid("Actual independent payload reread differs");
            R8GuardChannel.Ref actual=new R8GuardChannel.Ref(permit.artifactId(),digest,observed,permit.mediaType(),permit.slot());
            byte[] proof=Json.boundedBytes(Json.obj("schema","AIC.GuardedPayloadReceipt/1","run_identity",scope().identity(),"binding_ref",scope().workerBinding().wire(),"payload_ref",actual.wire(),
                    "receipt_slot",permit.receiptSlot(),"receipt_artifact_id",permit.receiptArtifactId(),"worker_pid",Long.toString(boot.workerPhysicalPid()),"worker_local_pid",Long.toString(ProcessHandle.current().pid()),"worker_generation",boot.workerGeneration(),
                    "written_bytes",Long.toString(written),"write_operations",Long.toString(operations),"reread_bytes",Long.toString(observed),"created_entries","1","created_at",after.creationTime().toInstant().toString(),"modified_at",after.lastModifiedTime().toInstant().toString(),
                    "worker_file_key",after.fileKey()==null?R8GuardChannel.na("Worker NIO does not expose stable file key; supervisor verifies native file identity"):R8GuardChannel.known(after.fileKey().toString())),permit.receiptMaxBytes());
            requireActive();authority.requireRoot();try(FileChannel output=createPrivate(receipt)){
                java.nio.ByteBuffer bytes=java.nio.ByteBuffer.wrap(proof);while(bytes.hasRemaining()){requireActive();if(output.write(bytes)<=0)throw new IOException("Worker payload receipt write stalled");}output.force(true);
            }
            requireContained(metadataRoot(),receipt,false);completedPayloadSlots.add(permit.slot());return actual;
        }

        R8GuardChannel.Response request(R8GuardChannel.Command command, Map<String,Object> body, long commandDeadline) {
            requireActive();
            if (command == R8GuardChannel.Command.HELLO || command == R8GuardChannel.Command.WORKER_DONE)
                throw invalid("Use the actual private worker lifecycle");
            return acknowledge(client.request(command, body, boot.scope().authorization(), earlier(commandDeadline, deadline)));
        }

        R8GuardChannel.Response requestEffect(R8GuardChannel.Command command,Map<String,Object> body,long commandDeadline){
            requireActive();
            if(!Set.of(R8GuardChannel.Command.RESERVE_ACTION,R8GuardChannel.Command.START_ACTION,
                    R8GuardChannel.Command.REPORT_EFFECT,R8GuardChannel.Command.SETTLE_ACTION).contains(command))
                throw invalid("Exact private effect command required");
            return client.request(command,body,boot.scope().authorization(),earlier(commandDeadline,deadline));
        }

        void stageBoundary(String operationId, R8Product.Stage stage, boolean entering,
                           R8GuardChannel.Ref stageSnapshot, R8GuardChannel.Ref managedLedger, long commandDeadline) {
            request(R8GuardChannel.Command.STAGE_BOUNDARY, Json.obj("binding_ref", boot.scope().workerBinding().wire(),
                    "identity", boot.scope().identity(), "operation_id", operationId, "stage", stage.name(),
                    "transition", entering ? "ENTER" : "EXIT", "stage_snapshot_ref", stageSnapshot.wire(),
                    "managed_ledger_ref", managedLedger == null ? R8GuardChannel.na("No applicable managed ledger")
                            : R8GuardChannel.known(managedLedger.wire())), commandDeadline);
        }

        /** Completion ACK is not quiescence; the worker must then exit. */
        synchronized void done(R8GuardChannel.Ref terminalPayload, R8GuardChannel.Ref managedLedger,
                  List<R8GuardChannel.Ref> terminalStages) {
            requireActive();
            authority.requireRoot();
            for(String slot:producedControlSlots)if(!completedControlSlots.contains(slot)&&!Files.notExists(metadataRoot().resolve(slot),NOFOLLOW))throw invalid("Actual incomplete control metadata remains in an attempted worker slot");
            for(PayloadSlot slot:payloadByArtifact.values())if(producedPayloadSlots.contains(slot.slot())&&!completedPayloadSlots.contains(slot.slot())
                    &&(!Files.notExists(metadataRoot().resolve(slot.slot()),NOFOLLOW)||!Files.notExists(metadataRoot().resolve(slot.receiptSlot()),NOFOLLOW)))
                throw invalid("Actual incomplete payload or receipt remains in an attempted worker slot");
            if(applicationOutput!=null){applicationOutput.flush();if(applicationOutput.checkError())throw invalid("Actual application stdout settlement failed");}
            authority.verifyReference(Objects.requireNonNull(terminalPayload), boot.scope());
            if (managedLedger != null) authority.verifyReference(managedLedger, boot.scope());
            for (R8GuardChannel.Ref stage : terminalStages) authority.verifyReference(stage, boot.scope());
            acknowledge(client.request(R8GuardChannel.Command.WORKER_DONE,
                    Json.obj("binding_ref", boot.scope().workerBinding().wire(),
                            "worker_terminal_payload_ref", R8GuardChannel.known(terminalPayload.wire()),
                            "managed_ledger_ref", managedLedger == null ? R8GuardChannel.na("No managed ledger applicable")
                                    : R8GuardChannel.known(managedLedger.wire()),
                            "terminal_stage_refs", terminalStages.stream().map(R8GuardChannel.Ref::wire).toList()),
                    boot.scope().authorization(), deadline));
            done = true;
        }

        /** Ordered, independently measured import in the guarded compiler domain. */
        List<R8GuardChannel.Ref> importPending() throws IOException, InterruptedException {
            requireActive();
            Object planRef = actualValue(Json.object(launchPlan.get("pending_input_plan_ref")));
            if (planRef == null && !boot.importSlots().isEmpty()) throw invalid("Pending input plan missing");
            if (planRef == null) return List.of();
            PendingInputPlan pending=PendingInputPlan.read(Json.parse(readVerified(R8GuardChannel.Ref.read(planRef),MAX_BOOTSTRAP_BYTES)));
            same(scope().identity(),pending.identity(),"pending input run");
            same(boot.importSlots(),pending.inputs().stream().map(InputSlot::slot).toList(),"ordered admitted input slots");
            var profile = R8Budget.Profile.from(Json.object(Json.parse(readVerified(scope().resourceProfile(), MAX_BOOTSTRAP_BYTES))));
            long aggregate = Math.min(profile.cap("aggregate_input_bytes"),profile.cap("io_bytes"));
            long perFile=Math.min(profile.cap("per_file_bytes"),profile.streamCap());
            long declaredTotal=0;
            for(InputSlot input:pending.inputs()){
                if(input.sizeBytes()>perFile||input.sizeBytes()>aggregate-declaredTotal)
                    throw invalid("Pending input population exceeds admitted aggregate allowance");
                declaredTotal+=input.sizeBytes();
            }
            java.util.ArrayList<R8GuardChannel.Ref> refs = new java.util.ArrayList<>();
            for (InputSlot input : pending.inputs()) {
                R8GuardChannel.Ref ref = importOne(input,Math.min(aggregate,perFile));
                aggregate -= ref.sizeBytes();
                refs.add(ref);
            }
            List<R8GuardChannel.Ref> selections=Json.array(launchPlan.get("input_refs")).stream().map(R8GuardChannel.Ref::read)
                    .filter(ref->R8SourceBundle.INPUT_SELECTION.equals(ref.artifactId())).toList();
            if(selections.size()>1)throw invalid("Repeated actual compile source acquisition selection");
            if(!selections.isEmpty()){
                var selected=R8SourceBundle.Selection.read(Json.parse(readVerified(selections.get(0),MAX_BOOTSTRAP_BYTES)));
                if(!selected.mode().equals("symbol")){
                    R8GuardChannel.Ref source=refs.stream().filter(ref->ref.artifactId().equals(selected.sourceId())).findFirst()
                            .orElseThrow(()->invalid("Actual selected bundle source missing"));
                    var bundle=R8SourceBundle.read(readVerified(source,perFile),selected.mode());
                    List<InputSlot> expected=R8SourceBundle.supplemental(bundle,refs,pending.inputs().size());
                    PendingInputPlan supplemental=awaitBundleSupplement(source);
                    same(scope().identity(),supplemental.identity(),"Bundle supplement identity");
                    same(expected,supplemental.inputs(),"Exact supplemental guarded source population");
                    long supplementalBytes=0;
                    for(InputSlot input:supplemental.inputs()){
                        if(input.sizeBytes()>perFile||input.sizeBytes()>aggregate-supplementalBytes)throw invalid("Bundle supplement exceeds admitted aggregate allowance");
                        supplementalBytes+=input.sizeBytes();
                    }
                    for(InputSlot input:supplemental.inputs()){
                        R8GuardChannel.Ref ref=importOne(input,Math.min(aggregate,perFile));
                        aggregate-=ref.sizeBytes();refs.add(ref);
                    }
                }
            }
            return List.copyOf(refs);
        }

        private PendingInputPlan awaitBundleSupplement(R8GuardChannel.Ref source)throws IOException,InterruptedException{
            Path marker=metadataRoot().resolve(R8SourceBundle.READY);
            Map<String,Object> accepted;
            while(true){
                requireActive();
                try{
                    BasicFileAttributes actual=Files.readAttributes(marker,BasicFileAttributes.class,NOFOLLOW);
                    requireContained(metadataRoot(),marker,false);
                    if(actual.size()>MAX_BOOTSTRAP_BYTES)throw invalid("Bundle input plan acceptance exceeds bound");
                    accepted=Json.object(Json.parse(readExact(marker,actual.size())));break;
                }catch(java.nio.file.NoSuchFileException|AicException incomplete){Thread.sleep(5);}
            }
            same(Set.of("kind","identity","binding_ref","source_ref","pending_input_plan_ref"),accepted.keySet(),"Bundle input plan acceptance fields");
            same("ACTUAL_GUARDED_BUNDLE_INPUT_PLAN",accepted.get("kind"),"Bundle input plan acceptance kind");
            same(scope().identity(),accepted.get("identity"),"Bundle input plan run");
            same(scope().workerBinding(),R8GuardChannel.Ref.read(accepted.get("binding_ref")),"Bundle input plan guard");
            same(source,R8GuardChannel.Ref.read(accepted.get("source_ref")),"Actual selected bundle source occurrence");
            return PendingInputPlan.read(Json.parse(readVerified(R8GuardChannel.Ref.read(accepted.get("pending_input_plan_ref")),MAX_BOOTSTRAP_BYTES)));
        }

        private R8GuardChannel.Ref importOne(InputSlot declared, long limit) throws IOException, InterruptedException {
            String slot=declared.slot();
            Path root = boot.metadataRoot();
            Path ready = root.resolve(slot + ".ready.json");
            Map<String,Object> metadata;
            while (true) {
                requireActive();
                try {
                    Files.readAttributes(ready, BasicFileAttributes.class, NOFOLLOW);
                    requireContained(root, ready, false);
                    long readySize = Files.size(ready);
                    if (readySize > MAX_BOOTSTRAP_BYTES) throw invalid("Import readiness record exceeds bound");
                    metadata = Json.object(Json.parse(readExact(ready, readySize)));
                    break;
                } catch (java.nio.file.NoSuchFileException absent) {
                    Thread.sleep(5);
                } catch (AicException incompleteRecord) {
                    // The exact private writer can create the slot before
                    // completing its bounded record. Never consume partial bytes.
                    Thread.sleep(5);
                }
            }
            authority.requireRoot();
            if (!metadata.keySet().equals(Set.of("schema", "run_id", "input_id", "import_id", "binding_ref",
                    "relay_slot", "source_slot", "receipt_slot", "size_bytes", "expected_sha256"))
                    || !"AIC.GuardedImportReady/1".equals(metadata.get("schema"))) throw invalid("Invalid import readiness metadata");
            same(scope().identity().get("run_id"), metadata.get("run_id"), "import run");
            same(declared.inputId(),metadata.get("input_id"),"pending input identity");
            same(scope().workerBinding(), ref(metadata,"binding_ref"), "import guard binding");
            same(slot, metadata.get("source_slot"), "assigned source slot");
            same(slot + ".relay", metadata.get("relay_slot"), "assigned relay slot");
            same(slot + ".receipt.json", metadata.get("receipt_slot"), "assigned receipt slot");
            long size = decimal(metadata,"size_bytes");
            same(declared.sizeBytes(),size,"declared input extent");
            same(declared.expectedDigest(),expectedDigest(metadata.get("expected_sha256")),"pending expected digest");
            if (size > limit) throw invalid("Actual imported source exceeds worker input allowance");
            Path relay = root.resolve(slot + ".relay"), target = root.resolve(slot);
            requireContained(root, relay, false);
            BasicFileAttributes before = Files.readAttributes(relay, BasicFileAttributes.class, NOFOLLOW);
            if (before.size() != size) throw invalid("Relay size differs from exact import declaration");
            MessageDigest digest = sha();
            long copied = 0;
            try (InputStream source = Files.newInputStream(relay, StandardOpenOption.READ, NOFOLLOW);
                 FileChannel destinationChannel = createPrivate(target)) {
                OutputStream destination=Channels.newOutputStream(destinationChannel);
                byte[] buffer = new byte[8192];
                int count;
                while ((count = source.read(buffer)) != -1) {
                    requireActive();
                    if (count <= 0 || count > size - copied) throw invalid("Actual relay read exceeded reservation");
                    destination.write(buffer, 0, count); digest.update(buffer, 0, count); copied += count;
                }
                destinationChannel.force(true);
            }
            BasicFileAttributes after = Files.readAttributes(relay, BasicFileAttributes.class, NOFOLLOW);
            if (copied != size || !sameAttributes(before, after)) throw invalid("Actual source relay changed or was incomplete");
            String hash = HexFormat.of().formatHex(digest.digest());
            Object expected = actualValue(Json.object(metadata.get("expected_sha256")));
            if (expected != null) same(expected, hash, "caller-declared expected source digest");
            requireContained(root, target, false);
            byte[] receipt = Json.boundedBytes(Json.obj("schema", "AIC.GuardedImportReceipt/1", "run_id", metadata.get("run_id"),
                    "input_id", metadata.get("input_id"), "import_id", metadata.get("import_id"),
                    "binding_ref", scope().workerBinding().wire(), "source_slot", slot, "size_bytes", Long.toString(copied),
                    "sha256", hash, "worker_pid", Long.toString(boot.workerPhysicalPid()), "worker_generation", boot.workerGeneration()),MAX_BOOTSTRAP_BYTES);
            requireActive();
            try (FileChannel receiptChannel=createPrivate(root.resolve(slot + ".receipt.json"))) {
                Channels.newOutputStream(receiptChannel).write(receipt);
                receiptChannel.force(true);
            }
            R8GuardChannel.Ref actual=new R8GuardChannel.Ref(Json.text(metadata.get("input_id")),hash,copied,"application/octet-stream",slot);
            Path accepted=root.resolve(slot+".accepted.json");
            Map<String,Object> acknowledgment;
            while(true){
                requireActive();
                try{
                    BasicFileAttributes observed=Files.readAttributes(accepted,BasicFileAttributes.class,NOFOLLOW);
                    requireContained(root,accepted,false);
                    if(observed.size()>MAX_BOOTSTRAP_BYTES)throw invalid("Accepted import record exceeds bound");
                    acknowledgment=Json.object(Json.parse(readExact(accepted,observed.size())));break;
                }catch(java.nio.file.NoSuchFileException|AicException incomplete){Thread.sleep(5);}
            }
            if(!acknowledgment.keySet().equals(Set.of("schema","binding_ref","run_id","import_id","source_ref","source_acquisition_ref")))throw invalid("Invalid actual accepted input scope");
            same("AIC.GuardedImportAccepted/1",acknowledgment.get("schema"),"accepted import schema");
            same(scope().workerBinding(),R8GuardChannel.Ref.read(acknowledgment.get("binding_ref")),"accepted import binding");
            same(metadata.get("run_id"),acknowledgment.get("run_id"),"accepted import run");
            same(metadata.get("import_id"),acknowledgment.get("import_id"),"accepted import identity");
            same(actual,R8GuardChannel.Ref.read(acknowledgment.get("source_ref")),"actual worker copy accepted by supervisor");
            R8GuardChannel.Ref acquisition=R8GuardChannel.Ref.read(acknowledgment.get("source_acquisition_ref"));
            Map<String,Object> proof=Json.object(Json.parse(readVerified(acquisition,MAX_BOOTSTRAP_BYTES)));
            same("ACTUAL_GUARDED_SOURCE_ACQUISITION",proof.get("kind"),"Actual original source acquisition kind");
            same(scope().identity(),proof.get("identity"),"Actual source acquisition run");
            same(scope().authorization(),R8GuardChannel.Ref.read(proof.get("authorization_ref")),"Actual original source acquisition authorization");
            same(scope().workerBinding(),R8GuardChannel.Ref.read(proof.get("binding_ref")),"Actual original source acquisition guard");
            same(actual,R8GuardChannel.Ref.read(proof.get("source_ref")),"Actual original source acquisition bytes");
            same("OBSERVED",proof.get("state"),"Actual source acquisition state");
            if(inputAcquisitions.putIfAbsent(actual,acquisition)!=null)throw invalid("Duplicate actual source acquisition");
            return actual;
        }

        private void requireActive() { if (!active()) throw invalid("Private worker admission is not active"); }
        @Override public void close() {
            try {if(applicationOutput!=null)applicationOutput.close();}
            finally{client.close();}
        }
    }

    private static final class PrivateAuthority implements R8GuardChannel.Authority {
        final Bootstrap boot;
        final R8GuardChannel.Transport exactPipe;
        final long deadline;
        final AtomicBoolean protectiveStop = new AtomicBoolean();
        private long inbound, outbound;

        PrivateAuthority(Bootstrap boot, R8GuardChannel.Transport exactPipe) {
            this.boot = boot; this.exactPipe = exactPipe;
            long remainingMs = boot.admissionDeadlineEpochMs() - System.currentTimeMillis();
            if (remainingMs <= 0 || remainingMs > 600_000L || ProcessHandle.current().pid() != boot.workerLocalPid())
                throw invalid("Actual worker identity or admission deadline differs");
            deadline = System.nanoTime() + remainingMs * 1_000_000L;
            requireRoot();
        }

        Map<String,Object> verifyLaunchPlan() {
            Map<String,Object> plan = Json.object(Json.parse(readVerifiedMetadata(boot.launchPlan(), MAX_BOOTSTRAP_BYTES, boot.scope())));
            R8Schema.ofAsset("DP20_RevisedProviderProtocol.schema.json").validate("WorkerLaunchPlan", plan);
            same(boot.scope().identity(), plan.get("identity"), "worker identity");
            same(boot.scope().workerBinding(), ref(plan,"binding_ref"), "guard binding");
            same(boot.scope().authorization(), ref(plan,"authorization_ref"), "launch authorization");
            same(boot.scope().resourceProfile(), ref(plan,"resource_profile_ref"), "launch resource profile");
            same(Runtime.version().toString(), Json.text(plan.get("jdk_version")), "actual worker JDK");
            try {
                Path jar = Path.of(R8GuardWorker.class.getProtectionDomain().getCodeSource().getLocation().toURI());
                Path java = Path.of(ProcessHandle.current().info().command().orElseThrow());
                verifyImage(jar, ref(plan,"compiler_jar_ref"));
                verifyImage(java, ref(plan,"java_executable_ref"));
            } catch (Exception ex) { throw invalid("Actual same-JAR Java worker identity not established"); }
            return Map.copyOf(plan);
        }

        @Override public R8GuardChannel.PeerBinding authenticate(R8GuardChannel.Transport transport, R8GuardChannel.Scope scope) {
            if (transport != exactPipe || !scope.equals(boot.scope()) || ProcessHandle.current().pid() != boot.workerLocalPid())
                throw invalid("Worker requires actual assigned private transport");
            verifyReference(boot.providerIdentity(), scope);
            verifyReference(scope.workerBinding(), scope);
            return new R8GuardChannel.PeerBinding(boot.providerIdentity(), boot.channelIdentity(), boot.maximumRequests(),
                    boot.maximumInboundBytes(), boot.maximumOutboundBytes());
        }

        @Override public long authorize(R8GuardChannel.Request request, R8GuardChannel.Scope scope,
                                         R8GuardChannel.PeerBinding peer, long callerDeadline) {
            same(boot.scope(), scope, "worker command scope");
            same(boot.channelIdentity(), peer.privateChannelIdentity(), "private channel");
            if (protectiveStop.get() || Instant.now().toEpochMilli() >= boot.admissionDeadlineEpochMs())
                throw invalid("Worker admission expired");
            Object auth = actualValue(request.deadlineAuthorization());
            if (auth != null) same(scope.authorization(), R8GuardChannel.Ref.read(auth), "worker authorization");
            requireRoot();
            return earlier(callerDeadline, deadline);
        }

        @Override public byte[] readVerifiedMetadata(R8GuardChannel.Ref ref, long maximum, R8GuardChannel.Scope scope) {
            same(boot.scope(), scope, "private metadata scope");
            requireRoot();
            if (maximum < 0 || ref.sizeBytes() > maximum || ref.sizeBytes() > MAX_IMAGE_BYTES)
                throw invalid("Private metadata exceeds admitted read bound");
            Path actual = boot.metadataRoot().resolve(relativeSlot(ref.location()));
            requireContained(boot.metadataRoot(), actual, false);
            byte[] bytes = readExact(actual, ref.sizeBytes());
            same(ref.sha256(), Archive.sha256(bytes), "actual metadata digest");
            requireRoot();
            return bytes;
        }

        @Override public void verifyReference(R8GuardChannel.Ref ref, R8GuardChannel.Scope scope) {
            readVerifiedMetadata(ref, MAX_IMAGE_BYTES, scope);
        }

        @Override public R8GuardChannel.ReplyProof verifyReply(R8GuardChannel.Request request, R8GuardChannel.Response response,
                                                             R8GuardChannel.Scope scope, R8GuardChannel.PeerBinding peer) {
            same(request.requestId(), response.requestId(), "worker reply request");
            same(request.command(), response.command(), "worker reply command");
            Object receiptValue = actualValue(response.receipt());
            if (receiptValue == null) throw invalid("Guard reply has no actual receipt");
            R8GuardChannel.Ref receipt = R8GuardChannel.Ref.read(receiptValue);
            Map<String,Object> record = Json.object(Json.parse(readVerifiedMetadata(receipt, MAX_BOOTSTRAP_BYTES, scope)));
            if (!"AIC.GuardSupervisorReceipt/1".equals(record.get("schema"))) throw invalid("Unregistered actual supervisor receipt");
            same(scope.identity(), record.get("run_identity"), "receipt scope");
            same(request.requestId(), record.get("request_id"), "receipt request");
            same(request.command().name(), record.get("command"), "receipt command");
            R8GuardChannel.Effect effect = R8GuardChannel.Effect.valueOf(Json.text(record.get("effect")));
            Object observed = actualValue(Json.object(record.get("actual_observation_ref")));
            String observationIdentity = receipt.artifactId() + "#" + receipt.sha256();
            if (observed != null) {
                R8GuardChannel.Ref observation = R8GuardChannel.Ref.read(observed);
                verifyReference(observation, scope);
                observationIdentity = observation.artifactId() + "#" + observation.sha256();
            } else if (Set.of(R8GuardChannel.Effect.START_OBSERVED, R8GuardChannel.Effect.COMPLETED,
                    R8GuardChannel.Effect.PARTIAL, R8GuardChannel.Effect.PROVED_UNSTARTED).contains(effect))
                throw invalid("Reply effect lacks its actual observation");
            Instant.parse(Json.text(record.get("observed_at")));
            return new R8GuardChannel.ReplyProof(effect, observationIdentity);
        }

        @Override public void verifyEvent(R8GuardChannel.Event event, R8GuardChannel.Scope scope,
                                          R8GuardChannel.PeerBinding peer) {
            same(boot.channelIdentity(), peer.privateChannelIdentity(), "event private channel");
            Object binding = actualValue(event.binding());
            if (binding != null) same(scope.workerBinding(), R8GuardChannel.Ref.read(binding), "event binding");
            Object evidence = actualValue(event.evidence());
            if (evidence == null) throw invalid("Guard event lacks actual independent evidence");
            verifyReference(R8GuardChannel.Ref.read(evidence), scope);
            Instant.parse(event.observedAt());
        }

        @Override public synchronized void retainFrame(String direction, byte[] exact, R8GuardChannel.Scope scope,
                                                       R8GuardChannel.PeerBinding peer) {
            same(boot.scope(), scope, "frame retention scope");
            if (exact.length < 1 || exact.length > R8GuardChannel.MAX_FRAME_BYTES) throw invalid("Frame retention bound exceeded");
            // The trusted supervisor persists the exact frames. Worker-side
            // consumption is independently bounded at the physical transport.
            if (direction.equals("INBOUND")) inbound = Math.addExact(inbound, exact.length + 4L);
            else if (direction.equals("OUTBOUND")) outbound = Math.addExact(outbound, exact.length + 4L);
            else if (!direction.equals("OUTBOUND_PREPARED")) throw invalid("Unknown frame direction");
            if (inbound > peer.maximumInboundBytes() || outbound > peer.maximumOutboundBytes())
                throw invalid("Actual private channel byte allowance exhausted");
        }

        @Override public void requestProtectiveStop(R8GuardChannel.Scope scope, R8GuardChannel.PeerBinding peer, String reason) {
            // The provider observes independent pipe loss and stops its domain.
            // Worker-side work also ceases immediately.
            if (protectiveStop.compareAndSet(false, true)) {
                try { exactPipe.closeAction().close(); } catch (Exception ignored) { /* unknown remains */ }
                Runtime.getRuntime().halt(125);
            }
        }

        private void requireRoot() {
            requireContained(boot.metadataRoot(), boot.metadataRoot(), true);
            try { same(boot.metadataOwner(), Files.getOwner(boot.metadataRoot(), NOFOLLOW).getName(), "private root owner"); }
            catch (IOException e) { throw invalid("Private metadata root owner unavailable"); }
        }
    }

    private static void verifyImage(Path path, R8GuardChannel.Ref ref) throws IOException {
        if (ref.sizeBytes() > MAX_IMAGE_BYTES || !path.isAbsolute() || !path.toRealPath().equals(path.normalize()))
            throw invalid("Pinned worker image path or size differs");
        MessageDigest digest = sha();
        BasicFileAttributes before = Files.readAttributes(path, BasicFileAttributes.class, NOFOLLOW);
        if (!before.isRegularFile() || before.size() != ref.sizeBytes()) throw invalid("Pinned worker image size differs");
        long consumed = 0;
        try (InputStream stream = Files.newInputStream(path, StandardOpenOption.READ, NOFOLLOW)) {
            byte[] buffer = new byte[8192];
            int count;
            while ((count = stream.read(buffer)) != -1) {
                if (count <= 0 || count > ref.sizeBytes() - consumed) throw invalid("Pinned worker image read bound exceeded");
                digest.update(buffer, 0, count); consumed += count;
            }
        }
        BasicFileAttributes after = Files.readAttributes(path, BasicFileAttributes.class, NOFOLLOW);
        if (consumed != ref.sizeBytes() || !sameAttributes(before, after)) throw invalid("Pinned worker image changed");
        same(ref.sha256(), HexFormat.of().formatHex(digest.digest()), "actual worker image hash");
    }

    private static byte[] readExact(Path path, long bytes) {
        try {
            BasicFileAttributes before = Files.readAttributes(path, BasicFileAttributes.class, NOFOLLOW);
            if (!before.isRegularFile() || before.size() != bytes || bytes < 0 || bytes > Integer.MAX_VALUE - 1)
                throw invalid("Private metadata regular file or exact size differs");
            byte[] result;
            try (InputStream in = Files.newInputStream(path, StandardOpenOption.READ, NOFOLLOW)) { result = in.readNBytes((int)bytes + 1); }
            BasicFileAttributes after = Files.readAttributes(path, BasicFileAttributes.class, NOFOLLOW);
            if (result.length != bytes || !sameAttributes(before, after)) throw invalid("Private metadata changed during read");
            return result;
        } catch (IOException e) { throw invalid("Private metadata unavailable"); }
    }

    private static boolean sameAttributes(BasicFileAttributes a, BasicFileAttributes b) {
        return b.isRegularFile() && a.size() == b.size() && a.lastModifiedTime().equals(b.lastModifiedTime())
                && Objects.equals(a.fileKey(), b.fileKey());
    }

    private static FileChannel createPrivate(Path path) throws IOException {
        FileAttribute<?>[] attributes=Files.getFileAttributeView(path.getParent(),PosixFileAttributeView.class,NOFOLLOW)!=null
                ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))}
                : new FileAttribute<?>[]{R8WorkerFileAcl.workerFileAttribute(path.getParent())};
        return FileChannel.open(path,Set.of(StandardOpenOption.WRITE,StandardOpenOption.CREATE_NEW,NOFOLLOW),attributes);
    }

    private static void requireContained(Path root, Path path, boolean directory) {
        try {
            if (!path.isAbsolute() || !path.equals(path.normalize()) || !path.startsWith(root) || !path.equals(path.toRealPath()))
                throw invalid("Unverified private metadata path");
            BasicFileAttributes a = Files.readAttributes(path, BasicFileAttributes.class, NOFOLLOW);
            if (a.isSymbolicLink() || (directory ? !a.isDirectory() : !a.isRegularFile())) throw invalid("Private metadata path kind differs");
        } catch (IOException e) { throw invalid("Private metadata identity unavailable"); }
    }

    private static Path relativeSlot(String name) {
        Path path = Path.of(name);
        if (path.isAbsolute() || path.getNameCount() != 1 || !path.equals(path.normalize())
                || name.length()>128 || !name.matches("[A-Za-z0-9][A-Za-z0-9._-]*") || name.endsWith("."))
            throw invalid("Expected exact allocated private slot");
        String base=name.split("\\.",2)[0].toUpperCase(java.util.Locale.ROOT);
        if(Set.of("CON","PRN","AUX","NUL").contains(base)||base.matches("COM[1-9]|LPT[1-9]"))
            throw invalid("Reserved platform device name");
        return path;
    }

    private static MessageDigest sha() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException e) { throw new AssertionError(e); }
    }

    private static R8GuardChannel.Response acknowledge(R8GuardChannel.Response response) {
        if (response.outcome() != R8GuardChannel.Outcome.ACKNOWLEDGED)
            throw new AicException("E_GUARD_BLOCKED", "Private command " + response.command() + " ended " + response.outcome());
        return response;
    }

    private static long earlier(long a, long b) { return a - b <= 0 ? a : b; }
    private static Object actualValue(Map<String,Object> value) { return "KNOWN".equals(value.get("state")) ? value.get("value") : null; }
    private static String expectedDigest(Object value){
        Map<String,Object> m=Json.object(value);
        String state=Json.text(m.get("state"));
        if("KNOWN".equals(state)&&m.keySet().equals(Set.of("state","value"))){
            String hash=Json.text(m.get("value"));if(hash.matches("[0-9a-f]{64}"))return hash;
        }
        if(Set.of("UNKNOWN","NOT_APPLICABLE").contains(state)&&m.keySet().equals(Set.of("state","reason"))
                &&!Json.text(m.get("reason")).isBlank())return null;
        throw invalid("Invalid expected input digest Value");
    }
    private static R8GuardChannel.Ref ref(Map<String,Object> m, String key) { return R8GuardChannel.Ref.read(m.get(key)); }
    private static long decimal(Map<String,Object> m, String key) {
        String value = Json.text(m.get(key));
        if (!value.matches("0|[1-9][0-9]*")) throw invalid("Noncanonical worker decimal");
        try { return Long.parseLong(value); } catch (NumberFormatException e) { throw invalid("Worker decimal outside bound"); }
    }
    private static void same(Object expected, Object actual, String label) {
        if (!Objects.equals(expected, actual)) throw invalid(label + " differs");
    }
    private static AicException invalid(String message) { return new AicException("E_GUARD_BLOCKED", message); }
}
