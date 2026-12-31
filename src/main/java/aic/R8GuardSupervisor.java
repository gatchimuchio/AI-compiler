package aic;

import java.io.ByteArrayOutputStream;
import java.math.BigDecimal;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import aic.R8EvidenceStore.ContentRef;

/** Trusted same-JAR run control plane. No public request can construct its authority. */
final class R8GuardSupervisor implements R8GuardChannel.Authority, R8GuardChannel.Handler, AutoCloseable {
    private static final String PROTOCOL = "DP20_RevisedProviderProtocol.schema.json";
    private static final String GUARD = "DP20_RevisedGuardProtocol.schema.json";

    interface PeerVerifier {
        VerifiedPeer authenticate(R8GuardChannel.Transport transport, R8GuardChannel.Scope scope,
                                  R8ExecutionGuard.Sample latestWorkerSample);
    }
    record VerifiedPeer(String privateChannelIdentity, R8GuardChannel.Ref actualProviderIdentity,
                        long processId, String processGeneration, Map<String,Object> evidence) {
        VerifiedPeer {
            if (privateChannelIdentity == null || privateChannelIdentity.isBlank()
                    || actualProviderIdentity == null || processId <= 0 || processGeneration == null
                    || processGeneration.isBlank() || evidence == null || evidence.isEmpty())
                throw blocked("Private peer identity not established");
            evidence = Map.copyOf(evidence);
        }
    }
    /** Actual pre-resume setup/readback. A feasibility probe alone cannot establish ARMED. */
    interface AdmissionControl {
        Probe probe(R8ExecutionGuard.Spec spec, Set<String> requiredIds, long deadline);
        Armed arm(R8ExecutionGuard.Spec spec, R8ExecutionGuard.Pending pending, Map<String,Object> exactArmRequest, long deadline);
        void protectiveStop(String reason);
        default void requireStage(R8Product.Stage stage){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual stage admission unavailable");}
        default void beforeArm(){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual worker stream admission unavailable");}
        default void armFailed(){}
        default void settleWorkerStreams(R8ExecutionGuard.Outcome outcome){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual worker stream settlement unavailable");}
    }
    record Probe(R8GuardChannel.Ref hostIdentity, Set<String> availableControls,
                 List<R8GuardChannel.Ref> actualControlProofs, R8GuardChannel.Ref measurement,
                 R8GuardChannel.Ref isolation, R8GuardChannel.Ref stop) {
        Probe { availableControls=Set.copyOf(availableControls); actualControlProofs=List.copyOf(actualControlProofs); }
    }
    record Armed(Map<String,Object> binding, Map<String,Object> measurement,
                 R8GuardChannel.Ref privateRoot, R8GuardChannel.Ref sessionScope) {
        Armed { binding=Map.copyOf(binding); measurement=Map.copyOf(measurement); }
    }
    interface BrokerFactory { R8EffectBroker create(R8GuardChannel.Ref binding); }
    private record Entry(R8PrivateStage stage, R8PrivateStage.Prepared item, boolean metadata) {}
    private record WorkerSlot(R8GuardWorker.MetadataSlot metadata,R8PrivateStage.Reservation reservation) {}
    private record WorkerPayloadSlot(R8GuardWorker.PayloadSlot permit,R8PrivateStage.Reservation payload,R8PrivateStage.Reservation receipt) {}
    private record Peer(R8GuardChannel.Scope scope, R8GuardChannel.PeerBinding binding, VerifiedPeer verified) {}
    private record Deadline(long expires, Set<R8GuardChannel.Command> commands) {}
    private record Reply(R8GuardChannel.HandlerReply wire,R8GuardChannel.ReplyProof proof) {}
    private record PublishPlan(R8PrivateStage stage,R8PrivateStage.Prepared manifest,Path destination,
                               R8GuardChannel.Ref manifestRef,R8GuardChannel.Ref gateRef) {}
    private record DirectPublication(R8EvidenceStore store,R8EvidenceManifest.PreparedManifest prepared,
                                     R8StageJournal journal,R8GuardChannel.Ref ticket,Entry output,
                                     ContentRef outputRef,Path outputPath,String outputParentIdentity,ContentRef resultRef) {}
    private record RunPublication(R8EvidenceStore store,R8EvidenceManifest.PreparedManifest prepared,
                                  R8StageJournal journal,R8GuardChannel.Ref ticket,ContentRef resultRef){}
    private record FailurePlan(R8Policy.Grant retention,R8Budget retentionBudget,R8GuardChannel.Ref evidenceRef,Path destination) {}
    private record ReconciliationPlan(R8Policy.Grant observation,R8GuardChannel.Ref expected,String priorRequestId,Path destination) {}
    private record Stage(R8Budget.StageTicket ticket,R8Product.Stage stage,SamplePoint before) {}
    private record SamplePoint(R8ExecutionGuard.Sample sample,long received) {}
    record StageSample(R8ExecutionGuard.Sample sample,String stageId,Map<String,Long> baselineCpuNs,R8ExecutionGuard.Sample baselineSample) {
        StageSample { baselineCpuNs=Map.copyOf(baselineCpuNs); }
    }
    private record StageContext(String stageId,Map<String,Long> baselineCpuNs,R8ExecutionGuard.Sample baselineSample) {}

    private final R8GuardChannel.Scope controller;
    private final R8GuardChannel.RunState run;
    private final R8Policy.Grant grant;
    private final R8Budget budget;
    private final R8PrivateStage evidence;
    private R8PrivateStage restrictedEvidence;
    private R8Policy.Grant restrictedGrant;
    private final R8ExecutionGuard.Provider provider;
    private R8ExecutionGuard.Spec spec;
    private final AdmissionControl admission;
    private final BrokerFactory brokerFactory;
    private final Map<R8GuardChannel.Ref,Entry> entries=new HashMap<>();
    private final Set<R8GuardChannel.Ref> controllerProducedMetadata=new HashSet<>();
    private final Map<String,WorkerSlot> workerSlots=new LinkedHashMap<>();
    private final Map<String,WorkerPayloadSlot> workerPayloadSlots=new LinkedHashMap<>();
    private final Map<R8GuardChannel.Ref,R8GuardChannel.Ref> workerPayloadReceipts=new LinkedHashMap<>();
    private final IdentityHashMap<R8GuardChannel.Transport,Peer> peers=new IdentityHashMap<>();
    private final Map<String,Peer> channelIds=new HashMap<>();
    private final Map<R8GuardChannel.Ref,Deadline> deadlines=new HashMap<>();
    private final Map<String,Reply> replies=new HashMap<>();
    private final Map<R8GuardChannel.Ref,PublishPlan> publications=new HashMap<>();
    private final Map<R8GuardChannel.Ref,FailurePlan> failurePlans=new HashMap<>();
    private final Map<R8GuardChannel.Ref,ReconciliationPlan> reconciliationPlans=new HashMap<>();
    private final Map<String,PublishPlan> attemptedPublications=new HashMap<>();
    private final Map<String,R8PrivateStage.Publication> publicationObservations=new HashMap<>();
    private final Map<String,Import> imports=new ConcurrentHashMap<>();
    private final Map<String,Stage> stages=new ConcurrentHashMap<>();
    private final CompletableFuture<SamplePoint> first=new CompletableFuture<>();
    private final CompletableFuture<R8ExecutionGuard.Outcome> terminal=new CompletableFuture<>();
    private volatile SamplePoint latest;
    private volatile StageContext stageContext;
    private final List<StageSample> stageSamples=java.util.Collections.synchronizedList(new ArrayList<>());
    private volatile boolean stopRequested;
    private volatile String stopReason;
    private volatile long workerDeadlineNanos;
    private Thread monitor;
    private R8ExecutionGuard.Pending pending;
    private volatile R8ExecutionGuard.WorkerPipe workerPipe;
    private R8GuardChannel.Ref providerIdentity,capability,binding,measurement,launchPlan,workerTerminal,managedLedger;
    private R8EffectBroker broker;
    private R8ActorLedger actorLedger;
    private R8ProtectedActorAuthority actorAuthority;
    private R8ExecutionGuard.PublicationProof publicationProof;
    private R8GuardChannel.Ref finalResource;
    private R8GuardChannel.Ref finalGuardObservation,publicationScope;
    private List<R8GuardChannel.Ref> workerTerminalStages=List.of();
    private DirectPublication directPublication;
    private RunPublication runPublication;
    private boolean directPublicationPreparationAttempted;
    private R8GuardChannel.Ref actorLifecycle;
    private final List<Map<String,Object>> admissionEvents=new ArrayList<>();
    private Map<String,Object> firstTrap=unknown("Actual trap observation not established");
    private boolean finalEligible;
    private long admissionSequence;
    private boolean closed;
    private long serial;

    /** The actual runtime producer imports independently observed control-plane
     * actor admissions before allowing any measured worker start. */
    synchronized void attachActorLedger(R8ActorLedger ledger) {
        if(actorLedger!=null||monitor!=null||pending!=null)throw rejected("Actor ledger already fixed or worker admission begun");
        R8ActorLedger.Snapshot actual=Objects.requireNonNull(ledger).snapshot();
        if(!spec.runId().equals(actual.runId())||actual.processLimit()!=budget.profile().cap("process_tree_limit")
                ||actual.childLimit()!=budget.profile().cap("child_count")||actual.unresolved()||actual.knownLimitViolation()
                ||actual.processSpent()<1||actual.actors().stream().noneMatch(a->a.actor().admission().intent().role()==R8ActorLedger.Role.SUPERVISOR))
            throw blocked("Actual common control-plane actor history or bounded scope unavailable");
        actorLedger=ledger;
    }
    synchronized void attachActorAuthority(R8ProtectedActorAuthority authority){
        Objects.requireNonNull(authority);attachActorLedger(authority.ledger());actorAuthority=authority;
        Map<String,Object> control=new LinkedHashMap<>(spec.control());control.put("actualActorAuthority",authority);
        spec=new R8ExecutionGuard.Spec(spec.runId(),spec.operationId(),spec.domain(),spec.argv(),spec.workingDirectory(),spec.stdin(),spec.stdout(),spec.stderr(),spec.environment(),spec.approvedRoot(),spec.wallMs(),spec.cpuMs(),spec.rssBytes(),spec.processLimit(),spec.outputLimit(),spec.allowedEffects(),control);
    }
    synchronized R8ProtectedActorAuthority nativeActorAuthority(){if(actorAuthority==null)throw blocked("Actual protected actor authority unavailable");return actorAuthority;}

    R8GuardSupervisor(R8GuardChannel.Scope controller,R8Policy.Grant grant,R8Budget budget,
                      R8PrivateStage evidence,R8ExecutionGuard.Provider provider,
                      R8ExecutionGuard.Spec spec,AdmissionControl admission,BrokerFactory brokerFactory) {
        this.controller=Objects.requireNonNull(controller); this.grant=Objects.requireNonNull(grant);
        this.budget=Objects.requireNonNull(budget); this.evidence=Objects.requireNonNull(evidence);
        this.provider=Objects.requireNonNull(provider); this.spec=Objects.requireNonNull(spec);
        this.admission=Objects.requireNonNull(admission); this.brokerFactory=Objects.requireNonNull(brokerFactory);
        if (controller.kind()!=R8GuardChannel.Kind.CONTROLLER || controller.workerBinding()!=null
                || !controller.authorization().sha256().equals(grant.authorizationDigest())
                || !spec.runId().equals(controller.identity().get("run_id"))
                || !spec.runId().equals(evidence.runId()) || !grant.taskId().equals(controller.identity().get("task_id"))
                || !Long.toString(grant.revision()).equals(controller.identity().get("request_revision"))
                || budget.profile()!=grant.profile())
            throw blocked("Actual grant, budget, domain and controller identity disagree");
        grant.require(R8Policy.Action.WRITE_STAGING);
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,evidence.directory(),true);
        this.run=new R8GuardChannel.RunState(controller);
        this.importRelay=new StageImportRelay();
    }

    private static AicException blocked(String reason) { return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason); }
    private static AicException rejected(String reason) { return new AicException("E_PERMISSION",reason); }
    private static String now() { return Instant.now().toString(); }
    private static String id() { return UUID.randomUUID().toString(); }
    private static String text(Map<String,Object> x,String key) { return Json.text(x.get(key)); }
    private static R8GuardChannel.Ref ref(Map<String,Object> x,String key) { return R8GuardChannel.Ref.read(x.get(key)); }
    private static long dec(Map<String,Object> x,String key) { return Long.parseLong(text(x,key)); }
    private static Map<String,Object> known(R8GuardChannel.Ref ref) { return R8GuardChannel.known(ref.wire()); }
    private static Map<String,Object> na(String reason) { return R8GuardChannel.na(reason); }
    private static Map<String,Object> unknown(String reason) { return R8GuardChannel.unknown(reason); }
    private static R8GuardChannel.Ref optionalRef(Object value) {
        Map<String,Object> v=Json.object(value);
        return "KNOWN".equals(v.get("state"))? R8GuardChannel.Ref.read(v.get("value")) : null;
    }
    private static void same(Object a,Object b,String what) {
        if (!Objects.equals(a,b)) throw rejected("Guard identity differs: "+what);
    }
    private static void before(long deadline) {
        if (System.nanoTime()-deadline>=0) throw new AicException("E_DEADLINE","Guard action deadline expired");
    }
    private static void schema(String asset,String type,Object object) {
        R8Schema.ofAsset(asset).validate(type,object);
    }

    // Only actual prepared private files are accepted into the trusted reference index.
    synchronized R8GuardChannel.Ref register(R8PrivateStage stage,R8PrivateStage.Prepared item,
                                             String artifactId,String mediaType,boolean metadata) {
        same(spec.runId(),stage.runId(),"artifact run");
        Path bundle=stage==restrictedEvidence?stage.directory():evidence.directory();
        R8GuardChannel.Ref r=R8GuardChannel.Ref.read(stage.guardRef(item,artifactId,mediaType,bundle));
        Entry previous=entries.putIfAbsent(r,new Entry(stage,item,metadata));
        if (previous!=null && (previous.item()!=item || previous.metadata()!=metadata))
            throw rejected("Reference aliases another prepared item");
        return r;
    }
    /** Transfer only actual registered, retained ordinary run evidence after
     * independent worker quiescence. The reference is never reconstructed
     * from a worker-supplied location. */
    synchronized R8EvidenceStore.ContentRef transferEvidenceTo(R8EvidenceStore destination,
                                                                R8GuardChannel.Ref source,
                                                                R8EvidenceStore.TypedSchema typedSchema) {
        if(!finalEligible||publicationProof==null)throw blocked("Actual terminal worker evidence unavailable");
        same(evidence.directory(),destination.bundleRoot(),"ordinary evidence bundle");
        Entry actual=entries.get(source);
        if(actual==null||actual.stage()==restrictedEvidence)throw rejected("Unregistered ordinary evidence occurrence");
        verifyReference(source,controller);
        R8GuardChannel.Ref receipt=workerPayloadReceipts.get(source);
        if(receipt!=null){
            verifyReference(receipt,controller);Entry proof=entries.get(receipt);
            R8EvidenceStore.ContentRef knownReceipt=destination.references().stream().filter(r->receipt.artifactId().equals(r.artifactId())).findFirst().orElse(null);
            if(knownReceipt==null)knownReceipt=destination.acceptPrepared(proof.stage(),proof.item(),receipt.artifactId(),receipt.mediaType(),true,null);
            destination.verifyPresent(knownReceipt);same(receipt,destination.guardRef(knownReceipt),"Retained actual worker payload receipt");
        }
        R8EvidenceStore.ContentRef retained=destination.acceptPrepared(actual.stage(),actual.item(),source.artifactId(),
                source.mediaType(),actual.metadata(),typedSchema);
        same(source,destination.guardRef(retained),"transferred actual evidence occurrence");
        return retained;
    }
    /** Transfer all actual registered ordinary occurrences, including transitive provider and worker receipts. */
    synchronized List<R8EvidenceStore.ContentRef> transferAllOrdinaryEvidence(R8EvidenceStore destination,Map<R8GuardChannel.Ref,R8EvidenceStore.TypedSchema> actualTyped){
        if(!finalEligible||publicationProof==null)throw blocked("Actual terminal worker evidence unavailable");
        same(evidence.directory(),destination.bundleRoot(),"ordinary evidence bundle");
        Objects.requireNonNull(actualTyped);Map<R8GuardChannel.Ref,Entry> ordinary=new LinkedHashMap<>();
        for(var e:entries.entrySet())if(e.getValue().stage()!=restrictedEvidence)ordinary.put(e.getKey(),e.getValue());
        for(var e:actualTyped.entrySet())if(!ordinary.containsKey(e.getKey())||!ordinary.get(e.getKey()).metadata()||e.getValue()==null)throw rejected("Typed transfer declaration is not actual ordinary control metadata");
        List<R8GuardChannel.Ref> canonical=ordinary.keySet().stream().sorted(Comparator.comparing(R8GuardChannel.Ref::artifactId).thenComparing(R8GuardChannel.Ref::location).thenComparing(R8GuardChannel.Ref::sha256)).toList();
        Set<String> ids=new HashSet<>(),paths=new HashSet<>();for(R8GuardChannel.Ref ref:canonical)if(!ids.add(ref.artifactId())||!paths.add(ref.location()))throw rejected("Ordinary evidence registry contains ambiguous IDs or locations");
        List<R8EvidenceStore.ContentRef> retained=new ArrayList<>();
        for(R8GuardChannel.Ref ref:canonical){
            verifyReference(ref,controller);R8EvidenceStore.TypedSchema typed=actualTyped.get(ref);
            R8EvidenceStore.ContentRef existing=destination.references().stream().filter(r->ref.artifactId().equals(r.artifactId())).findFirst().orElse(null);
            if(existing==null){existing=transferEvidenceTo(destination,ref,typed);}
            else{
                destination.verifyPresent(existing);same(ref,destination.guardRef(existing),"Actual previously transferred ordinary occurrence");
                if(typed!=null)destination.attachActualType(existing,typed);
            }
            retained.add(existing);
        }
        return List.copyOf(retained);
    }
    synchronized R8GuardChannel.Ref retainMetadata(String name,Object value) {
        return retain(name,Json.boundedBytes(value,budget.profile().cap("per_file_bytes")),"application/json",true);
    }
    synchronized R8GuardChannel.Ref retainNativeWitnessBytes(String name,String mediaType,byte[] actual){
        if(actual==null||actual.length>budget.profile().cap("per_file_bytes")||!Set.of("application/octet-stream","text/plain; charset=utf-8","text/plain").contains(mediaType))throw blocked("Bounded actual native witness bytes unavailable");
        return retain(name,actual.clone(),mediaType,true);
    }
    synchronized R8GuardChannel.Ref retainModelBytes(String name,String mediaType,byte[] actual){
        if(actual==null||actual.length>budget.profile().cap("artifact_bytes")||!Set.of("application/json","application/octet-stream","text/plain; charset=utf-8").contains(mediaType))throw blocked("Actual model payload extent or media unavailable");
        return retain(name,actual.clone(),mediaType,false);
    }
    synchronized void closeModelAdmissions(String reason){protectiveStop(reason);}
    /** Actual controller-only evidence slots held before native receipt effects are admitted. */
    static final class NativeReceiptSlot {
        private enum State { RESERVED, WRITING, WRITTEN, CANCELLED, UNKNOWN }
        private final R8PrivateStage.Reservation reservation;private final String artifact;private State state=State.RESERVED;
        private NativeReceiptSlot(R8PrivateStage.Reservation reservation,String artifact){this.reservation=reservation;this.artifact=artifact;}
        String artifact(){return artifact;}
        long maximumBytes(){return reservation.maximumBytes();}
        long maximumWriteBytes(){return reservation.maximumWriteBytes();}
    }
    private final Map<String,NativeReceiptSlot> nativeReceiptSlots=new LinkedHashMap<>();
    private final Set<R8GuardChannel.Ref> nativeReceiptRetentions=new HashSet<>();
    private final Map<R8GuardChannel.Ref,NativeReceiptSlot> nativeServiceEvidenceReservations=new LinkedHashMap<>();
    synchronized void registerNativeServiceEvidenceReservation(R8GuardChannel.Ref reservation,NativeReceiptSlot slot){
        verifyNativeReceiptSlot(slot);verifyControllerNativeProof(reservation);
        Map<String,Object> proof=readNativeAdmissionContent(reservation);
        if(!"ACTUAL_NATIVE_SERVICE_OBSERVATION_RESERVATION".equals(proof.get("kind"))||!slot.artifact().equals(proof.get("slot_artifact_id"))
                ||!Boolean.TRUE.equals(proof.get("actual_write_reserved"))||slot.state!=NativeReceiptSlot.State.RESERVED
                ||nativeServiceEvidenceReservations.containsValue(slot)||nativeServiceEvidenceReservations.putIfAbsent(reservation,slot)!=null)
            throw blocked("Actual native service observation reservation is already registered or incomplete");
    }
    synchronized void settleNativeServiceEvidenceReservation(R8GuardChannel.Ref reservation,R8GuardChannel.Ref settlement){
        NativeReceiptSlot slot=nativeServiceEvidenceReservations.get(reservation);if(slot==null)throw blocked("Actual native service evidence reservation unavailable");
        verifyControllerNativeProof(settlement);Map<String,Object> actual=readNativeAdmissionContent(settlement);
        if(!reservation.wire().equals(actual.get("actual_observation_reservation_ref")))throw blocked("Actual service evidence settlement belongs to another reservation");
        if("ACTUAL_NATIVE_SERVICE_OBSERVATION_DURABLE_ACK".equals(actual.get("kind"))){
            R8GuardChannel.Ref observed=R8GuardChannel.Ref.read(actual.get("service_observation_ref"));
            verifyControllerNativeProof(observed);
            if(slot.state!=NativeReceiptSlot.State.WRITTEN||!slot.artifact().equals(observed.artifactId())||!observed.sha256().equals(actual.get("verified_sha256"))
                    ||!Long.toString(observed.sizeBytes()).equals(actual.get("verified_size_bytes"))||!Boolean.TRUE.equals(actual.get("actual_force_and_independent_readback")))
                throw blocked("Actual native service observation durable acknowledgement differs");
        }else if(!"ACTUAL_NATIVE_SERVICE_OBSERVATION_UNUSED_SETTLEMENT".equals(actual.get("kind"))||slot.state!=NativeReceiptSlot.State.CANCELLED
                ||!slot.artifact().equals(actual.get("slot_artifact_id"))||!Boolean.TRUE.equals(actual.get("actual_no_artifact_created"))){
            throw blocked("Actual native service observation unused settlement differs");
        }
        nativeServiceEvidenceReservations.remove(reservation);
    }
    synchronized void holdNativeServiceEvidenceReservation(R8GuardChannel.Ref reservation){
        NativeReceiptSlot slot=nativeServiceEvidenceReservations.get(reservation);
        if(slot==null)throw blocked("Actual native service evidence reservation custody unavailable");
        holdNativeReceiptSlot(slot);stopRequested=true;
    }
    synchronized void registerNativeReceiptRetention(R8GuardChannel.Ref reservation){
        verifyControllerNativeProof(reservation);Map<String,Object> source=readNativeAdmissionContent(reservation);if(!"ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_RESERVATION".equals(source.get("kind"))||!nativeReceiptRetentions.add(reservation))throw blocked("Actual private-call retention reservation unavailable or already registered");
    }
    synchronized void settleNativeReceiptRetention(R8GuardChannel.Ref reservation,R8GuardChannel.Ref closure){
        verifyControllerNativeProof(closure);Map<String,Object> source=readNativeAdmissionContent(closure);if(!Set.of("ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_CLOSURE","ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_PROVED_UNUSED").contains(source.get("kind"))||!reservation.wire().equals(source.get("retention_reservation_ref"))||!nativeReceiptRetentions.remove(reservation))throw blocked("Actual private-call retention closure unavailable");
    }
    synchronized void holdNativeReceiptRetention(R8GuardChannel.Ref reservation){if(!nativeReceiptRetentions.contains(reservation))throw blocked("Actual private-call retention custody unavailable");stopRequested=true;}
    synchronized NativeReceiptSlot reserveNativeReceiptSlot(long maximumBytes,long maximumWriteBytes){
        String name="native-private-call-retention-"+(++serial)+"-"+id();
        return reserveNativeEvidenceSlot(name,maximumBytes,maximumWriteBytes);
    }
    synchronized NativeReceiptSlot reserveNativeServiceObservationSlot(long admissionOrdinal,long maximumBytes,long maximumWriteBytes){
        if(admissionOrdinal<=0)throw blocked("Actual native service observation requires a positive admitted ordinal");
        return reserveNativeEvidenceSlot("service-observation-"+admissionOrdinal,maximumBytes,maximumWriteBytes);
    }
    private NativeReceiptSlot reserveNativeEvidenceSlot(String name,long maximumBytes,long maximumWriteBytes){
        nativeAdmissionScope();
        if(closed||maximumBytes<=0||maximumBytes>budget.profile().cap("per_file_bytes")||maximumWriteBytes<maximumBytes)throw blocked("Actual native receipt evidence quota unavailable");
        requireWorkerArtifactIdAvailable(name);
        var reservation=evidence.reserve(name+".data",maximumBytes,maximumWriteBytes,1);
        NativeReceiptSlot slot=new NativeReceiptSlot(reservation,name);
        nativeReceiptSlots.put(name,slot);
        return slot;
    }
    private void verifyNativeReceiptSlot(NativeReceiptSlot slot){if(slot==null||nativeReceiptSlots.get(slot.artifact())!=slot)throw rejected("Actual native receipt evidence slot belongs to another controller");}
    synchronized Path nativeReceiptSlotPath(NativeReceiptSlot slot){verifyNativeReceiptSlot(slot);if(slot.state!=NativeReceiptSlot.State.RESERVED)throw blocked("Native receipt slot is no longer pending");return evidence.directory().resolve(slot.artifact()+".data");}
    synchronized R8GuardChannel.Ref writeNativeReceiptSlot(NativeReceiptSlot slot,byte[] actual){
        verifyNativeReceiptSlot(slot);if(slot.state!=NativeReceiptSlot.State.RESERVED||actual==null||actual.length>slot.maximumBytes()||actual.length>slot.maximumWriteBytes())throw blocked("Actual native receipt evidence write unavailable or already attempted");
        byte[] immutable=actual.clone();slot.state=NativeReceiptSlot.State.WRITING;
        try{
            R8PrivateStage.Prepared prepared=evidence.writeReserved(slot.reservation,immutable);R8GuardChannel.Ref ref=register(evidence,prepared,slot.artifact(),"application/json",true);controllerProducedMetadata.add(ref);
            if(!Arrays.equals(readNativeAdmissionBytes(ref),immutable))throw rejected("Actual retained native receipt bytes differ on independent readback");slot.state=NativeReceiptSlot.State.WRITTEN;return ref;
        }catch(RuntimeException failure){slot.state=NativeReceiptSlot.State.UNKNOWN;evidence.retainUnresolvedWorkerSlot(slot.reservation);throw failure;}
    }
    synchronized void cancelUnusedNativeReceiptSlot(NativeReceiptSlot slot){
        verifyNativeReceiptSlot(slot);if(slot.state!=NativeReceiptSlot.State.RESERVED)throw blocked("Native receipt evidence slot cannot be cancelled after a possible write");
        if(!evidence.cancelUncreatedWorkerSlot(slot.reservation)){slot.state=NativeReceiptSlot.State.UNKNOWN;throw blocked("Actual unused receipt evidence slot absence unresolved");}slot.state=NativeReceiptSlot.State.CANCELLED;
    }
    synchronized void holdNativeReceiptSlot(NativeReceiptSlot slot){
        verifyNativeReceiptSlot(slot);if(slot.state==NativeReceiptSlot.State.WRITTEN||slot.state==NativeReceiptSlot.State.CANCELLED||slot.state==NativeReceiptSlot.State.UNKNOWN)return;
        slot.state=NativeReceiptSlot.State.UNKNOWN;evidence.retainUnresolvedWorkerSlot(slot.reservation);
    }
    private void holdOutstandingNativeReceiptSlots(){
        for(NativeReceiptSlot slot:nativeReceiptSlots.values())if(slot.state==NativeReceiptSlot.State.RESERVED||slot.state==NativeReceiptSlot.State.WRITING){holdNativeReceiptSlot(slot);stopRequested=true;}
        if(!nativeReceiptRetentions.isEmpty()||!nativeServiceEvidenceReservations.isEmpty())stopRequested=true;
    }
    synchronized void bindRestrictedEvidenceStage(R8PrivateStage restricted,R8Policy.Grant retention,R8Budget retentionBudget) {
        if(monitor!=null||restrictedEvidence!=null||retention==grant||retentionBudget==budget||retention.profile()!=retentionBudget.profile())
            throw rejected("Actual separate restricted evidence stage required before work");
        same(spec.runId(),restricted.runId(),"failure evidence run");
        retention.require(R8Policy.Action.WRITE_STAGING);retention.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,restricted.directory(),true);
        restrictedEvidence=restricted;restrictedGrant=retention;
    }
    private synchronized R8GuardChannel.Ref retain(String name,byte[] bytes,String media,boolean metadata) {
        if (closed) throw blocked("Guard supervisor closed");
        String slot="guard-"+(++serial)+"-"+id()+".data";
        R8PrivateStage target=(budget.limitViolated()||stopRequested||!Instant.now().isBefore(grant.expiry()))&&restrictedEvidence!=null
                ?restrictedEvidence:evidence;
        R8GuardChannel.Ref ref=register(target,target.write(slot,bytes),name+"-"+serial,media,metadata);
        if(metadata)controllerProducedMetadata.add(ref);return ref;
    }
    private synchronized Entry requireEntry(R8GuardChannel.Ref r) {
        Entry e=entries.get(r);
        if(e==null){
            WorkerPayloadSlot payload=workerPayloadSlots.get(r.location());
            if(payload!=null){
                if(!payload.permit().artifactId().equals(r.artifactId())||!payload.permit().mediaType().equals(r.mediaType())||r.sizeBytes()>payload.permit().maxBytes())throw rejected("Actual reserved payload reference differs");
                R8GuardChannel.Ref actual=acceptProducedWorkerPayload(payload,r);same(r,actual,"actual reserved worker payload");return entries.get(actual);
            }
            WorkerSlot slot=workerSlots.get(r.location());
            if(slot==null||!slot.metadata().artifactId().equals(r.artifactId())||!slot.metadata().mediaType().equals(r.mediaType())
                    ||r.sizeBytes()>slot.metadata().maxBytes()||workerPipe==null||terminal.isDone())
                throw rejected("Unregistered guard evidence reference");
            R8GuardChannel.Ref actual=acceptObservedWorkerMetadata(slot,r);same(r,actual,"actual reserved worker metadata");e=entries.get(r);
        }
        return e;
    }
    synchronized void reserveWorkerSlot(R8GuardWorker.MetadataSlot slot) {
        if(monitor!=null)throw rejected("Prelaunch worker slot requested after launch");
        reserveMetadataSlot(slot);
    }
    private void reserveMetadataSlot(R8GuardWorker.MetadataSlot slot){
        if(workerSlots.containsKey(slot.slot()))throw rejected("Worker slot already used");
        if(!slot.mediaType().equals("application/json"))throw rejected("Only bounded control metadata in worker slot");
        requireWorkerArtifactIdAvailable(slot.artifactId());
        workerSlots.put(slot.slot(),new WorkerSlot(slot,evidence.reserve(slot.slot(),slot.maxBytes())));
    }
    /** Exact bounded payload and immutable receipt reservation; no unguarded payload writer. */
    synchronized void reserveWorkerPayloadSlot(R8GuardWorker.PayloadSlot slot){
        if(monitor!=null)throw rejected("Prelaunch worker payload slot requested after launch");
        reservePayloadSlot(slot);
    }
    private void reservePayloadSlot(R8GuardWorker.PayloadSlot slot){
        Objects.requireNonNull(slot);if(workerPayloadSlots.containsKey(slot.slot()))throw rejected("Worker payload slot used");
        if(slot.receiptMaxBytes()>budget.profile().cap("per_file_bytes"))throw new AicException("E_LIMIT","Worker receipt metadata exceeds actual per-file cap");
        requireWorkerArtifactIdAvailable(slot.artifactId());requireWorkerArtifactIdAvailable(slot.receiptArtifactId());
        R8PrivateStage.Reservation payload=evidence.reserve(slot.slot(),slot.maxBytes());
        try{
            R8PrivateStage.Reservation receipt=evidence.reserve(slot.receiptSlot(),slot.receiptMaxBytes());
            workerPayloadSlots.put(slot.slot(),new WorkerPayloadSlot(slot,payload,receipt));
        }catch(RuntimeException failure){try{evidence.cancelNotCreated(payload);}catch(RuntimeException cancelFailure){failure.addSuppressed(cancelFailure);}throw failure;}
    }
    private record WorkerLaunchSource(R8GuardChannel.Ref java,R8GuardChannel.Ref jar,String version,String attempt,Set<String> controls) {}
    private WorkerLaunchSource workerLaunchSource;
    private final Set<R8GuardChannel.Ref> launchMetadata=new HashSet<>();
    private final CompletableFuture<R8GuardChannel.Ref> workerDoneObserved=new CompletableFuture<>();
    synchronized void configureWorkerLaunch(R8GuardChannel.Ref java,R8GuardChannel.Ref jar,String version,String attempt,Set<String> controls){
        if(workerLaunchSource!=null||binding!=null)throw rejected("Worker launch source already configured");
        verifyReference(java,controller);verifyReference(jar,controller);
        workerLaunchSource=new WorkerLaunchSource(java,jar,version,attempt,Set.copyOf(controls));
    }
    synchronized void configurePublicationScope(R8GuardChannel.Ref actual){
        if(publicationScope!=null||monitor!=null)throw rejected("Publication scope already fixed or actual worker started");
        Map<String,Object> scope=metadata(actual,null,null);
        same(controller.identity(),scope.get("identity"),"Publication operation scope");
        same(spec.operationId(),scope.get("operation_id"),"Publication operation identity");
        publicationScope=actual;
    }
    private Map<String,Object> controllerTransfer(R8GuardChannel.SlotRequest request,R8GuardChannel.Scope scope,
            R8GuardChannel.PeerBinding actualPeer,long deadline){
        peer(scope,actualPeer);before(deadline);grant.require(R8Policy.Action.WRITE_STAGING);
        same(binding,request.binding(),"controller transfer binding");
        if(!request.metadata()||request.controllerPayload()==null||request.bytes()>R8GuardChannel.MAX_FRAME_BYTES/2L)
            throw rejected("Controller metadata transfer extent or type differs");
        byte[] bytes=Base64.getDecoder().decode(request.controllerPayload());
        if(bytes.length!=request.bytes())throw rejected("Controller transfer extent differs");
        String id=request.artifactId();
        if(id.equals("controller-worker-terminal")){
            if(bytes.length!=0||monitor==null)throw rejected("No admitted worker terminal scope");
            R8GuardChannel.Ref observed=await(workerDoneObserved,deadline);verifyReference(observed,controller);
            return Json.obj("terminal_observation_ref",observed.wire());
        }
        if(id.equals("controller-prepare-publication")){
            grant.require(R8Policy.Action.COMMIT_ARTIFACT);
            Map<String,Object> command=Json.object(Json.parse(bytes));
            return grant.operation()==R8Product.Operation.RUN?prepareRunPublication(command):prepareDirectPublication(command);
        }
        if(id.equals(R8SourceBundle.SUPPLEMENT))return admitBundleSupplement(Json.object(Json.parse(bytes)),deadline);
        if(id.equals("controller-source-import-binding"))return bindOriginalImportSource(Json.object(Json.parse(bytes)),deadline);
        if(stopRequested||workerLaunchSource==null||monitor!=null||launchPlan!=null)throw blocked("Controller launch metadata scope closed");
        Map<String,Object> document=Json.object(Json.parse(bytes));
        synchronized(this){
            if(id.equals("controller-launch-plan")){
                if(!document.keySet().equals(Set.of("input_refs","pending_input_plan_ref")))throw rejected("Worker launch input fields differ");
                List<R8GuardChannel.Ref> inputRefs=Json.array(document.get("input_refs")).stream().map(R8GuardChannel.Ref::read).toList();
                R8GuardChannel.Ref pending=optionalRef(document.get("pending_input_plan_ref"));
                if(!launchMetadata.containsAll(inputRefs)||pending!=null&&!launchMetadata.contains(pending))throw rejected("Unregistered controller input reference");
                Map<String,Object> profile=metadata(controller.providerProfile(),PROTOCOL,"ProviderProfile");
                R8GuardChannel.Ref options=retainMetadata("actual-worker-jvm-options",Json.obj("argv",spec.argv()));
                WorkerLaunchSource source=workerLaunchSource;
                Map<String,Object> plan=Json.obj("schema","AIC.GuardedWorkerLaunchPlan/1","identity",controller.identity(),"attempt_id",source.attempt()==null?na("Run-level worker"):R8GuardChannel.known(source.attempt()),
                        "operation_id",spec.operationId(),"binding_ref",binding.wire(),"authorization_ref",controller.authorization().wire(),"resource_profile_ref",controller.resourceProfile().wire(),
                        "java_executable_ref",source.java().wire(),"compiler_jar_ref",source.jar().wire(),"jdk_version",source.version(),"jvm_options_ref",options.wire(),"worker_entrypoint","aic.internal.guard.GuardedWorkerMain",
                        "worker_channel_protocol",R8GuardChannel.PROTOCOL,"group","COMPILER","environment_policy_ref",profile.get("environment_policy_ref"),"working_root_ref",profile.get("working_root_ref"),
                        "input_refs",inputRefs.stream().map(R8GuardChannel.Ref::wire).toList(),"required_control_ids",source.controls().stream().sorted().toList(),"pending_input_plan_ref",document.get("pending_input_plan_ref"));
                schema(PROTOCOL,"WorkerLaunchPlan",plan);R8GuardChannel.Ref actual=retainMetadata("actual-worker-launch-plan",plan);registerLaunchPlan(actual);
                return Json.obj("artifact_ref",actual.wire());
            }
            if(!id.matches("[a-z][a-z0-9-]{0,100}")||id.startsWith("controller-"))throw rejected("Invalid controller input artifact identity");
            if(id.equals("pending-input-plan")){
                R8GuardWorker.PendingInputPlan plan=R8GuardWorker.PendingInputPlan.read(document);
                same(controller.identity(),plan.identity(),"pending input plan run");
                for(R8GuardWorker.InputSlot item:plan.inputs()){requireWorkerArtifactIdAvailable(item.inputId());if(item.inputId().equals(id))throw rejected("Import ID aliases pending plan");}
            }
            requireWorkerArtifactIdAvailable(id);
            R8Budget.Reservation charge=id.equals("pending-input-plan")?null:budget.reserve(Map.of("aggregate_input_bytes",(long)bytes.length),BigDecimal.ZERO);
            try{
                if(charge!=null)budget.consume(charge,"aggregate_input_bytes",bytes.length);
                R8GuardChannel.Ref actual=register(evidence,evidence.write("controller-input-"+id()+".data",bytes),id,"application/json",true);
                if(charge!=null)budget.settle(charge,R8Budget.Settlement.KNOWN_COMPLETE,BigDecimal.ZERO);
                launchMetadata.add(actual);return Json.obj("artifact_ref",actual.wire());
            }catch(RuntimeException failure){if(charge!=null)budget.settle(charge,R8Budget.Settlement.UNKNOWN,null);throw failure;}
        }
    }
    /** Dynamic compiler output allocation uses the same supervisor staging and common budget
     * as every other artifact. The worker cannot choose a path or consume an unreserved slot. */
    @Override public Map<String,Object> reserveWorkerArtifact(R8GuardChannel.SlotRequest request,
            R8GuardChannel.Scope scope,R8GuardChannel.PeerBinding actualPeer,long deadline){
        if(scope.kind()==R8GuardChannel.Kind.CONTROLLER)return controllerTransfer(request,scope,actualPeer,deadline);
        synchronized(this){
        peer(scope,actualPeer);before(Math.min(deadline,workerDeadlineNanos));grant.require(R8Policy.Action.WRITE_STAGING);
        if(scope.kind()!=R8GuardChannel.Kind.WORKER||workerPipe==null||terminal.isDone()||stopRequested||
                !Objects.equals(binding,request.binding())||!current().sample().processIds().contains(workerPipe.pid()))
            throw blocked("Actual active guarded worker allocation unavailable");
        // The next request follows the previous synchronous worker write. Admit observed complete
        // slots first, so unused reservations are returned only after independent readback.
        try{acceptWorkerPayloadOutputs();acceptWorkerControlOutputs();}
        catch(RuntimeException incomplete){protectiveStop("Actual earlier worker artifact observation incomplete");throw new R8GuardChannel.ChannelFailure("Earlier worker artifact settlement unavailable",true,request.requestId());}
        if(request.bytes()>budget.profile().cap(request.metadata()?"per_file_bytes":"artifact_bytes"))
            throw new AicException("E_LIMIT","Worker output exceeds actual artifact cap");
        String slot="worker-output-"+id()+".data";
        if(request.metadata()){
            R8GuardWorker.MetadataSlot permit=new R8GuardWorker.MetadataSlot(slot,request.artifactId(),request.mediaType(),Math.max(1,request.bytes()));
            reserveMetadataSlot(permit);return permit.wire();
        }
        String receiptSlot="worker-output-receipt-"+id()+".json",receiptId="worker-receipt-"+id();
        long receiptBound=Math.min(budget.profile().cap("per_file_bytes"),Math.addExact(8192L,Math.multiplyExact(4L,request.artifactId().getBytes(java.nio.charset.StandardCharsets.UTF_8).length)));
        R8GuardWorker.PayloadSlot permit=new R8GuardWorker.PayloadSlot(slot,receiptSlot,request.artifactId(),receiptId,request.mediaType(),request.bytes(),receiptBound);
        reservePayloadSlot(permit);return permit.wire();
        }
    }
    private void requireWorkerArtifactIdAvailable(String id){
        if(nativeReceiptSlots.containsKey(id)||entries.keySet().stream().anyMatch(r->r.artifactId().equals(id))||workerSlots.values().stream().anyMatch(s->s.metadata().artifactId().equals(id))
                ||workerPayloadSlots.values().stream().anyMatch(s->s.permit().artifactId().equals(id)||s.permit().receiptArtifactId().equals(id)))throw rejected("Worker artifact identity already registered or reserved");
    }
    private synchronized R8GuardChannel.Ref acceptProducedWorkerPayload(WorkerPayloadSlot slot,R8GuardChannel.Ref expected){
        if(workerPipe==null||terminal.isDone())throw blocked("Actual live guarded worker payload observation unavailable");
        R8PrivateStage.ProducedPayload actual=evidence.acceptWorkerPayload(slot.payload(),slot.receipt(),slot.permit(),expected,workerPipe,current().sample(),controller.identity(),binding);
        R8GuardChannel.Ref payload=register(evidence,actual.payload(),slot.permit().artifactId(),slot.permit().mediaType(),false);
        same(actual.declared(),payload,"Actual worker payload descriptor");
        R8GuardChannel.Ref receipt=register(evidence,actual.receipt(),slot.permit().receiptArtifactId(),"application/json",true);
        workerPayloadReceipts.put(payload,receipt);
        workerPayloadSlots.remove(slot.permit().slot());return payload;
    }
    private synchronized void acceptWorkerPayloadOutputs(){
        for(WorkerPayloadSlot slot:new ArrayList<>(workerPayloadSlots.values())){
            if(!evidence.payloadFilesAbsent(slot.payload(),slot.receipt()))acceptProducedWorkerPayload(slot,null);
        }
    }
    private synchronized R8GuardChannel.Ref acceptObservedWorkerMetadata(WorkerSlot slot,R8GuardChannel.Ref expected){
        if(workerPipe==null||terminal.isDone())throw blocked("Actual live guarded worker metadata observation unavailable");
        R8PrivateStage.ObservedMetadata observed=evidence.acceptObservedWorkerMetadata(slot.reservation(),slot.metadata(),expected,workerPipe,current().sample());
        R8GuardChannel.Ref actual=register(evidence,observed.item(),slot.metadata().artifactId(),slot.metadata().mediaType(),true);
        same(observed.ref(),actual,"Actual worker control metadata descriptor");workerSlots.remove(slot.metadata().slot());return actual;
    }
    private synchronized void acceptWorkerControlOutputs(){
        for(WorkerSlot slot:new ArrayList<>(workerSlots.values()))if(!evidence.workerSlotAbsent(slot.reservation()))acceptObservedWorkerMetadata(slot,null);
    }
    synchronized R8GuardChannel.Ref payloadReceipt(R8GuardChannel.Ref actualPayload){
        R8GuardChannel.Ref ref=workerPayloadReceipts.get(actualPayload);if(ref==null)throw rejected("Actual worker payload receipt not registered");return ref;
    }
    @Override public byte[] readVerifiedMetadata(R8GuardChannel.Ref r,long max,R8GuardChannel.Scope s) {
        checkScope(s); Entry e=requireEntry(r);
        if (!e.metadata() || r.sizeBytes()>max || r.sizeBytes()>budget.profile().cap("per_file_bytes"))
            throw rejected("Reference is not within verified control metadata bound");
        verifyReference(r,s);
        byte[] bytes=R8FileIdentity.read(e.item().path(),r.sizeBytes());
        if (bytes.length!=r.sizeBytes() || !Archive.sha256(bytes).equals(r.sha256()))
            throw rejected("Control metadata changed");
        return bytes;
    }
    @Override public void verifyReference(R8GuardChannel.Ref r,R8GuardChannel.Scope s) {
        checkScope(s); Entry e=requireEntry(r);
        R8Policy.Grant owner=e.stage()==restrictedEvidence?restrictedGrant:grant;
        owner.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,e.item().path(),true);
        same(R8FileIdentity.identity(e.item().path()),e.item().fileKey(),"prepared file identity");
        same(Archive.fileAttributes(e.item().path()).size(),r.sizeBytes(),"prepared file length");
        same(Archive.fileAttributes(e.item().path()).lastModifiedTime(),e.item().modified(),"prepared file generation");
    }
    private synchronized void checkScope(R8GuardChannel.Scope s) {
        same(controller.identity(),s.identity(),"run"); same(controller.authorization(),s.authorization(),"grant");
        same(controller.resourceProfile(),s.resourceProfile(),"resources");
        same(controller.hostProfile(),s.hostProfile(),"host"); same(controller.providerProfile(),s.providerProfile(),"provider");
        if (s.kind()==R8GuardChannel.Kind.WORKER) same(binding,s.workerBinding(),"worker binding");
    }
    private Map<String,Object> metadata(R8GuardChannel.Ref r,String asset,String type) {
        Map<String,Object> v=Json.object(Json.parse(readVerifiedMetadata(r,budget.profile().cap("per_file_bytes"),controller)));
        if (asset!=null) schema(asset,type,v);
        return v;
    }

    /** Actual control-plane reads used by the registered native-action authority. */
    synchronized Map<String,Object> readNativeAdmissionMetadata(R8GuardChannel.Ref ref,String asset,String definition){return metadata(ref,asset,definition);}
    synchronized Map<String,Object> readNativeAdmissionContent(R8GuardChannel.Ref ref){
        return Json.object(Json.parse(readNativeAdmissionBytes(ref)));
    }
    synchronized byte[] readNativeAdmissionBytes(R8GuardChannel.Ref ref){verifyReference(ref,controller);if(ref.sizeBytes()>budget.profile().cap("per_file_bytes"))throw blocked("Native control content exceeds metadata bound");byte[] bytes=R8FileIdentity.read(requireEntry(ref).item().path(),ref.sizeBytes());if(!Archive.sha256(bytes).equals(ref.sha256()))throw rejected("Native control content changed");return bytes;}
    synchronized byte[] readNativeArtifactBytes(R8GuardChannel.Ref ref){
        verifyReference(ref,controller);Entry entry=requireEntry(ref);
        long bound=budget.profile().cap(entry.metadata()?"per_file_bytes":"artifact_bytes");
        if(ref.sizeBytes()>bound)throw blocked("Actual native artifact content exceeds the declared storage bound");
        byte[] bytes=R8FileIdentity.read(entry.item().path(),ref.sizeBytes());
        if(bytes.length!=ref.sizeBytes()||!Archive.sha256(bytes).equals(ref.sha256()))throw rejected("Actual native artifact content differs");
        return bytes;
    }
    synchronized Path nativeAdmissionPath(R8GuardChannel.Ref ref){verifyReference(ref,controller);return requireEntry(ref).item().path();}
    synchronized void verifyNativeAdmissionReference(R8GuardChannel.Ref ref){verifyReference(ref,controller);}
    synchronized R8GuardChannel.Ref requireNativeAcquiredInput(R8GuardChannel.Ref source){
        verifyNativeAdmissionReference(source);
        R8GuardChannel.Ref acquisition=sourceAcquisitions.get(source);
        if(acquisition==null)throw blocked("Actual independent native input acquisition unavailable");
        verifyControllerNativeProof(acquisition);
        Map<String,Object> actual=readNativeAdmissionContent(acquisition);
        same("ACTUAL_GUARDED_SOURCE_ACQUISITION",actual.get("kind"),"Actual native input acquisition kind");
        same("OBSERVED",actual.get("state"),"Actual native input acquisition state");
        same(controller.identity(),actual.get("identity"),"Actual native input run");
        same(controller.authorization().wire(),actual.get("authorization_ref"),"Actual native input authorization");
        same(binding.wire(),actual.get("binding_ref"),"Actual native input worker binding");
        same(source.wire(),actual.get("source_ref"),"Actual native input source occurrence");
        same(source.sha256(),actual.get("sha256"),"Actual native input digest");
        return acquisition;
    }
    synchronized void verifyControllerNativeProof(R8GuardChannel.Ref ref){
        if(!controllerProducedMetadata.contains(ref))throw blocked("Actual native authority proof is not a controller-produced occurrence");verifyReference(ref,controller);
    }
    synchronized void requireNativeControlIds(Set<String> mandatory,List<String> declared){
        if(capability==null)throw blocked("Actual guard control capability unavailable");Map<String,Object> actual=metadata(capability,PROTOCOL,"CapabilitySnapshot");
        Set<String> provided=Set.copyOf(Json.array(actual.get("available_control_ids")).stream().map(Json::text).toList());
        if(new HashSet<>(declared).size()!=declared.size()||!declared.containsAll(mandatory)||!provided.containsAll(declared))throw blocked("Native action omits required or unavailable actual guard controls");
    }
    synchronized void requireActualLinkIsolation(R8HostProviders.Launch launch){
        nativeAdmissionScope();same(evidence.directory(),launch.approvedRoot(),"actual link output root");
        same(evidence.directory(),launch.workingDirectory(),"actual link working directory");
        if(grant.host()==R8Product.Host.MACOS){
            if(!(spec.control().get("macHostIsolation") instanceof R8MacGuard.HostIsolation actual))throw blocked("Actual approved Darwin host isolation unavailable");
            same(new R8MacGuard.HostIsolation(actual.osVersion(),actual.sdkIdentity(),evidence.directory(),actual.sandboxSha256(),launch.executable().sha256(),actual.actualEvidenceRefs()),launch.macIsolation(),"actual Darwin link isolation scope");
        }
    }
    synchronized R8GuardChannel.Ref retainNativeActorPermit(String operationId,String activeStageOperation){
        R8GuardChannel.Scope scope=nativeAdmissionScope();Stage parent=stages.get(activeStageOperation);
        if(parent==null||!Set.of(R8Product.Stage.LINK,R8Product.Stage.EXECUTE,R8Product.Stage.AUTHORIZATION).contains(parent.stage())||actorLedger==null)
            throw blocked("Actual active native stage and common actor ledger unavailable");
        R8ActorLedger.Snapshot snapshot=actorLedger.snapshot();R8ActorLedger.ActorView worker=snapshot.actors().stream().filter(a->a.state()==R8ActorLedger.State.LIVE&&a.actor().admission().intent().role()==R8ActorLedger.Role.WORKER&&a.actor().birth().identity().pid()==workerPipe.pid()&&a.actor().birth().identity().generation().equals(workerPipe.processGeneration())).findFirst().orElseThrow(()->blocked("Actual live requesting worker actor not established"));
        if(snapshot.unresolved()||snapshot.knownLimitViolation()||snapshot.admissionsClosed())throw blocked("Actual actor ledger cannot admit native request");
        return retainMetadata("native-actor-permit",Json.obj("schema","AIC.NativeActorPermit/1","run_id",scope.identity().get("run_id"),"operation_id",operationId,"actor_id",Long.toString(workerPipe.pid()),"actor_generation",workerPipe.processGeneration(),"stage_operation_id",activeStageOperation,"stage",parent.stage().name(),"actual_worker_birth_ref",worker.actor().birth().observation().wire(),"actual_worker_admission_ref",worker.actor().priorAdmission().wire(),"state","ADMITTED"));
    }
    synchronized R8GuardChannel.Scope nativeAdmissionScope(){
        if(binding==null||workerPipe==null||stopRequested)throw blocked("Actual live native action control binding unavailable");
        return new R8GuardChannel.Scope(controller.identity(),R8GuardChannel.Kind.WORKER,controller.providerProfile(),controller.authorization(),controller.resourceProfile(),controller.hostProfile(),binding);
    }
    synchronized R8RiscvFileAccounting nativeRiscvFileAccounting(R8ProtectedNativeManagedPlan.Binding admitted,R8ProtectedNativeManagedPlan.LeaseIdentity lease){
        R8GuardChannel.Scope scope=nativeAdmissionScope();
        if(grant!=admitted.grant()||grant.target()!=R8Product.Target.T_LR||grant.host()!=R8Product.Host.LINUX
                ||!scope.identity().equals(admitted.plan().identity())||!scope.authorization().equals(lease.authorization())
                ||!scope.resourceProfile().equals(lease.resourceProfile())||!scope.workerBinding().equals(lease.binding())
                ||!lease.runId().equals(spec.runId())||!lease.action().equals(admitted.plan().ref()))
            throw blocked("Actual RV64 mapping accounting scope differs from the common supervisor budget");
        verifyControllerNativeProof(admitted.actualControllerAdmission());
        return new R8RiscvFileAccounting(this,budget,admitted,lease);
    }
    synchronized R8GuardChannel.Ref authorizeDeadline(Set<R8GuardChannel.Command> commands,long expiresNanos) {
        grant.require(R8Policy.Action.WRITE_STAGING); before(expiresNanos);
        if (commands.isEmpty()) throw rejected("Empty deadline scope");
        long permitted=Math.min(expiresNanos-System.nanoTime(),
                java.time.Duration.between(Instant.now(),grant.expiry()).toNanos());
        if(permitted<=0)throw rejected("Deadline scope expired");
        long until=System.nanoTime()+permitted;
        R8GuardChannel.Ref r=retainMetadata("deadline",Json.obj("run_identity",controller.identity(),
                "commands",commands.stream().map(Enum::name).sorted().toList(),
                "deadline_monotonic_ns",Long.toString(until),"authorization_ref",controller.authorization().wire()));
        deadlines.put(r,new Deadline(until,Set.copyOf(commands))); return r;
    }
    synchronized R8GuardChannel.Server attachController(R8GuardChannel.Transport transport,R8GuardChannel.Scope scope,
                  PeerVerifier verifier,long maxRequests,long maxIn,long maxOut) {
        same(scope.kind(),R8GuardChannel.Kind.CONTROLLER,"controller role");
        return attach(transport,scope,verifier,maxRequests,maxIn,maxOut);
    }
    synchronized R8GuardChannel.Server attachWorker(R8GuardChannel.Transport transport,R8GuardChannel.Scope scope,
                  PeerVerifier verifier,long maxRequests,long maxIn,long maxOut) {
        same(scope.kind(),R8GuardChannel.Kind.WORKER,"worker role");
        if(workerPipe==null || workerPipe.transport()!=transport || latest==null
                || !latest.sample().processIds().contains(workerPipe.pid()) || terminal.isDone())
            throw blocked("Actual guarded worker pipe/membership unavailable");
        return attach(transport,scope,verifier,maxRequests,maxIn,maxOut);
    }
    private R8GuardChannel.Server attach(R8GuardChannel.Transport t,R8GuardChannel.Scope s,PeerVerifier v,
                                        long maximum,long in,long out) {
        checkScope(s);
        if(peers.containsKey(t))throw rejected("Private transport already attached");
        VerifiedPeer observed=v.authenticate(t,s,latest==null?null:latest.sample());
        verifyReference(observed.actualProviderIdentity(),s);
        if(s.kind()==R8GuardChannel.Kind.WORKER) {
            same(workerPipe.pid(),observed.processId(),"worker PID");
            same(workerPipe.processGeneration(),observed.processGeneration(),"worker incarnation");
        } else if(observed.processId()!=ProcessHandle.current().pid()){
            ProcessHandle parent=ProcessHandle.current().parent().orElseThrow(()->blocked("Actual inherited controller PID unavailable"));
            same(parent.pid(),observed.processId(),"actual inherited controller parent PID");
            same(parent.info().startInstant().orElseThrow(()->blocked("Actual parent incarnation unavailable")).toString(),
                    observed.processGeneration(),"actual inherited controller incarnation");
        }
        if(providerIdentity==null)providerIdentity=observed.actualProviderIdentity();
        same(providerIdentity,observed.actualProviderIdentity(),"supervisor provider identity");
        if(channelIds.containsKey(observed.privateChannelIdentity()))throw rejected("Private channel identity reused");
        if(maximum>budget.profile().cap("record_count")||in>budget.profile().aggregate("memory_bytes")
                ||out>budget.profile().aggregate("memory_bytes"))throw rejected("Private channel bound exceeds run budget");
        R8GuardChannel.PeerBinding p=new R8GuardChannel.PeerBinding(providerIdentity,observed.privateChannelIdentity(),maximum,in,out);
        Peer peer=new Peer(s,p,observed);peers.put(t,peer);channelIds.put(p.privateChannelIdentity(),peer);
        retainMetadata("authenticated-peer",observed.evidence());
        return new R8GuardChannel.Server(t,s,this,run,this);
    }
    R8ExecutionGuard.WorkerPipe workerPipe(){return workerPipe;}
    R8GuardChannel.Server serveInheritedController(R8GuardChannel.Transport transport,VerifiedPeer actual,
                                                    long maxRequests,long maxIn,long maxOut,long deadline){
        R8GuardChannel.Server server=attachController(transport,controller,(t,s,sample)->{
            same(transport,t,"inherited private transport");return actual;
        },maxRequests,maxIn,maxOut);
        serve(server,deadline);return server;
    }
    /** Same-process controller acquires both pipe ends here, outside public input handling. */
    synchronized R8GuardChannel.Client openController(R8GuardChannel.Ref identity,long maxRequests,long maxIn,long maxOut,long deadline) {
        verifyReference(identity,controller);
        try {
            java.io.PipedInputStream serverIn=new java.io.PipedInputStream(65536),clientIn=new java.io.PipedInputStream(65536);
            java.io.PipedOutputStream clientOut=new java.io.PipedOutputStream(serverIn),serverOut=new java.io.PipedOutputStream(clientIn);
            R8GuardChannel.Transport serverTransport=new R8GuardChannel.Transport(serverIn,serverOut,()->{serverIn.close();serverOut.close();});
            R8GuardChannel.Transport clientTransport=new R8GuardChannel.Transport(clientIn,clientOut,()->{clientIn.close();clientOut.close();});
            ProcessHandle self=ProcessHandle.current();String generation=self.info().startInstant().orElseThrow(()->blocked("Actual controller incarnation unavailable")).toString();
            R8GuardChannel.Server server=attachController(serverTransport,controller,(transport,scope,sample)->
                    new VerifiedPeer(id(),identity,self.pid(),generation,Json.obj("kind","SAME_JAR_PRIVATE_IN_PROCESS_PIPE",
                            "pid",Long.toString(self.pid()),"generation",generation)),maxRequests,maxIn,maxOut);
            peers.put(clientTransport,peers.get(serverTransport));
            R8GuardChannel.Client client=new R8GuardChannel.Client(clientTransport,controller,this,new R8GuardChannel.RunState(controller));
            serve(server,deadline);return client;
        }catch(java.io.IOException e){throw blocked("Private controller transport unavailable");}
    }
    void serve(R8GuardChannel.Server server,long deadline) {
        java.util.concurrent.atomic.AtomicBoolean hello=new java.util.concurrent.atomic.AtomicBoolean(),finished=new java.util.concurrent.atomic.AtomicBoolean();
        Thread heartbeat=new Thread(()->{
            while(!finished.get()&&!server.ended()){
                try {
                    if(hello.get()&&first.isDone()&&!terminal.isDone()&&!run.snapshot().workerDone()){
                        SamplePoint p=current();R8GuardChannel.Ref observed=retainSample(p.sample());
                        server.event(known(binding),R8GuardChannel.known(spec.operationId()),"HEARTBEAT",known(observed),now(),Math.min(deadline,System.nanoTime()+250_000_000L));
                    }
                    Thread.sleep(250);
                }catch(InterruptedException e){Thread.currentThread().interrupt();return;}
                catch(RuntimeException e){protectiveStop("Authenticated heartbeat delivery unavailable");return;}
            }
        },"aic-guard-server-heartbeat");heartbeat.setDaemon(true);heartbeat.start();
        Thread loop=new Thread(()->{
            try{
                while(!finished.get()&&!server.ended()){
                    R8GuardChannel.Response r=server.serveNext(deadline);
                    if(r.command()==R8GuardChannel.Command.HELLO&&r.outcome()==R8GuardChannel.Outcome.ACKNOWLEDGED)hello.set(true);
                    if(r.command()==R8GuardChannel.Command.START_WORKER&&r.outcome()==R8GuardChannel.Outcome.ACKNOWLEDGED){
                        Map<String,Object> plan=metadata(launchPlan,PROTOCOL,"WorkerLaunchPlan");
                        R8GuardChannel.Ref pending=optionalRef(plan.get("pending_input_plan_ref"));
                        List<String> slots=pending==null?List.of():R8GuardWorker.PendingInputPlan.read(metadata(pending,null,null)).inputs().stream().map(R8GuardWorker.InputSlot::slot).toList();
                        R8GuardChannel.PeerBinding controllerPeer=server.peer;
                        long expiry=System.currentTimeMillis()+Math.max(0L,(deadline-System.nanoTime())/1_000_000L);
                        R8GuardChannel.Server worker=bootstrapWorker(slots,controllerPeer.maximumRequests(),controllerPeer.maximumInboundBytes(),controllerPeer.maximumOutboundBytes(),expiry);
                        serve(worker,deadline);
                    }
                    if(r.command()==R8GuardChannel.Command.IMPORT_END&&r.outcome()==R8GuardChannel.Outcome.ACKNOWLEDGED){
                        R8GuardChannel.Ref source=ref(r.body(),"source_ref");verifyReference(source,controller);
                        R8GuardChannel.Ref acquisition=sourceAcquisitions.get(source);
                        if(acquisition==null)throw rejected("Actual source acquisition missing for accepted relay");
                        evidence.write(source.location()+".accepted.json",Json.bytes(Json.obj("schema","AIC.GuardedImportAccepted/1",
                                "binding_ref",binding.wire(),"run_id",spec.runId(),"import_id",r.body().get("import_id"),"source_ref",source.wire(),"source_acquisition_ref",acquisition.wire())));
                    }
                    if(r.command()==R8GuardChannel.Command.WORKER_DONE&&r.outcome()==R8GuardChannel.Outcome.ACKNOWLEDGED){
                        workerDoneObserved.complete(ref(r.body(),"worker_done_receipt_ref"));
                    }
                    if(r.command()==R8GuardChannel.Command.CLOSE || r.command()==R8GuardChannel.Command.WORKER_DONE)break;
                }
            }catch(RuntimeException e){if(!run.snapshot().workerDone())protectiveStop("Private guard server disconnected");}
            finally{finished.set(true);heartbeat.interrupt();server.close();}
        },"aic-guard-server");loop.setDaemon(true);loop.start();
    }
    /** Establish the worker protocol only on its actual provider-owned inherited pipe. */
    R8GuardChannel.Server bootstrapWorker(List<String> importSlots,long maxRequests,long maxIn,long maxOut,
                                          long deadlineEpochMs) {
        R8ExecutionGuard.WorkerPipe pipe=workerPipe;
        if(pipe==null||latest==null||!latest.sample().processIds().contains(pipe.pid()))
            throw blocked("Actual worker pipe and membership absent");
        String channelIdentity=id();
        if(Set.copyOf(importSlots).size()!=importSlots.size())throw rejected("Duplicate worker import slots");
        Map<String,Object> launch=metadata(launchPlan,PROTOCOL,"WorkerLaunchPlan");
        R8GuardChannel.Ref inputPlan=optionalRef(launch.get("pending_input_plan_ref"));
        if(inputPlan==null&&!importSlots.isEmpty())throw rejected("Missing actual pending input plan");
        if(inputPlan!=null){
            R8GuardWorker.PendingInputPlan plan=R8GuardWorker.PendingInputPlan.read(metadata(inputPlan,null,null));
            same(controller.identity(),plan.identity(),"pending input plan identity");
            same(importSlots,plan.inputs().stream().map(R8GuardWorker.InputSlot::slot).toList(),"ordered pending input slots");
            Map<String,R8GuardWorker.InputSlot> exact=new LinkedHashMap<>();for(R8GuardWorker.InputSlot input:plan.inputs())exact.put(input.slot(),input);
            admittedInputs=Map.copyOf(exact);
        }
        admittedImportSlots=Set.copyOf(importSlots);
        R8GuardChannel.Scope s=new R8GuardChannel.Scope(controller.identity(),R8GuardChannel.Kind.WORKER,
                controller.providerProfile(),controller.authorization(),controller.resourceProfile(),controller.hostProfile(),binding);
        long localPid=Long.parseLong(String.valueOf(pipe.evidence().get("localPid")));
        try {
            long bootstrapExpiry=Math.min(Math.min(deadlineEpochMs,grant.expiry().toEpochMilli()),System.currentTimeMillis()+Math.min(600_000L,budget.remainingRunWallMs()));
            long remainingMs=bootstrapExpiry-System.currentTimeMillis();
            if(remainingMs<=0)throw blocked("Worker admission deadline expired");
            workerDeadlineNanos=Math.addExact(System.nanoTime(),Math.multiplyExact(remainingMs,1_000_000L));
            String owner=java.nio.file.Files.getOwner(evidence.directory(),java.nio.file.LinkOption.NOFOLLOW_LINKS).getName();
            R8GuardChannel.Server server=attachWorker(pipe.transport(),s,(transport,scope,sample)->{
                same(pipe.transport(),transport,"provider-owned pipe");
                if(!sample.processIds().contains(pipe.pid()))throw blocked("Worker departed admitted domain");
                return new VerifiedPeer(channelIdentity,providerIdentity,pipe.pid(),pipe.processGeneration(),pipe.evidence());
            },maxRequests,maxIn,maxOut);
            R8GuardWorker.writeBootstrap(pipe.transport(),new R8GuardWorker.Bootstrap(s,launchPlan,providerIdentity,
                    channelIdentity,localPid,pipe.pid(),pipe.processGeneration(),evidence.directory(),owner,
                    maxRequests,maxIn,maxOut,bootstrapExpiry,importSlots,workerSlots.values().stream().map(WorkerSlot::metadata).toList(),workerPayloadSlots.values().stream().map(WorkerPayloadSlot::permit).toList(),
                    new R8GuardWorker.ApplicationOutput(spec.approvedRoot(),spec.stdout(),Math.min(spec.outputLimit(),budget.profile().cap("stdout_bytes")),
                            java.nio.file.Files.exists(spec.stdout(),java.nio.file.LinkOption.NOFOLLOW_LINKS))));
            return server;
        } catch(java.io.IOException|RuntimeException e){protectiveStop("Private worker bootstrap failed");throw blocked("Actual inherited worker bootstrap unavailable");}
    }
    @Override public synchronized R8GuardChannel.PeerBinding authenticate(R8GuardChannel.Transport t,R8GuardChannel.Scope s) {
        checkScope(s); Peer p=peers.get(t);
        if(p==null || !p.scope().equals(s))throw rejected("Unregistered private channel");
        return p.binding();
    }
    private synchronized Peer peer(R8GuardChannel.Scope s,R8GuardChannel.PeerBinding p) {
        checkScope(s);Peer actual=channelIds.get(p.privateChannelIdentity());
        if(actual==null || !actual.binding().equals(p)||!actual.scope().equals(s))throw rejected("Actual peer scope lost");
        return actual;
    }
    @Override public long authorize(R8GuardChannel.Request q,R8GuardChannel.Scope s,R8GuardChannel.PeerBinding p,long deadline) {
        peer(s,p);
        if(q.command()==R8GuardChannel.Command.STOP) return System.nanoTime()+5_000_000_000L;
        if(q.command()==R8GuardChannel.Command.REPORT_EFFECT || q.command()==R8GuardChannel.Command.SETTLE_ACTION
                || q.command()==R8GuardChannel.Command.WORKER_DONE || q.command()==R8GuardChannel.Command.FINALIZE_WORKER)
            return deadline; // settlement and actual terminal evidence never authorizes another external action
        before(deadline); grant.require(R8Policy.Action.WRITE_STAGING);
        if(q.command()==R8GuardChannel.Command.PUBLISH)grant.require(R8Policy.Action.COMMIT_ARTIFACT);
        if(q.command()==R8GuardChannel.Command.IMPORT_BEGIN || q.command()==R8GuardChannel.Command.IMPORT_CHUNK
                ||q.command()==R8GuardChannel.Command.IMPORT_END)grant.require(R8Policy.Action.READ_INPUT);
        R8GuardChannel.Ref r=optionalRef(q.deadlineAuthorization());
        if(r!=null){
            if(s.kind()==R8GuardChannel.Kind.WORKER&&r.equals(controller.authorization())){
                before(workerDeadlineNanos);verifyReference(r,s);return Math.min(deadline,workerDeadlineNanos);
            }
            Deadline d;
            synchronized(this){d=deadlines.get(r);}
            if(d==null||!d.commands().contains(q.command()))throw rejected("Unissued action/deadline scope");
            verifyReference(r,s);before(d.expires());deadline=Math.min(deadline,d.expires());
        }
        return deadline;
    }
    @Override public synchronized R8GuardChannel.ReplyProof verifyReply(R8GuardChannel.Request q,R8GuardChannel.Response r,
                                   R8GuardChannel.Scope s,R8GuardChannel.PeerBinding p) {
        peer(s,p);Reply actual=replies.get(q.requestId());
        if(actual==null||!Objects.equals(actual.wire().sessionId(),r.sessionId())
                ||actual.wire().outcome()!=r.outcome()||!actual.wire().body().equals(r.body())
                ||!actual.wire().receipt().equals(r.receipt()))throw rejected("Response does not match actual supervisor observation");
        return actual.proof();
    }
    @Override public void retainFrame(String direction,byte[] bytes,R8GuardChannel.Scope s,R8GuardChannel.PeerBinding p) {
        peer(s,p); retain("guard-frame-"+direction.toLowerCase(java.util.Locale.ROOT),bytes,"application/json",true);
    }
    @Override public void verifyEvent(R8GuardChannel.Event event,R8GuardChannel.Scope s,R8GuardChannel.PeerBinding p) {
        peer(s,p);R8GuardChannel.Ref r=optionalRef(event.evidence());
        if(r==null)throw rejected("Unobserved event");
        verifyReference(r,s);
    }
    @Override public void requestProtectiveStop(R8GuardChannel.Scope s,R8GuardChannel.PeerBinding p,String reason) {
        peer(s,p); protectiveStop(reason);
    }
    private void protectiveStop(String reason) {
        stopReason=reason;stopRequested=true;
        R8EffectBroker b=broker;
        if(b!=null)try{b.closeAdmissions(reason);}catch(RuntimeException ignored){}
        if(monitor==null&&pending!=null)try{pending.stop();}catch(Exception ignored){}
        if(importRelay!=null)try{importRelay.stop();}catch(RuntimeException ignored){}
        synchronized(this){for(Import i:imports.values())try{budget.settle(i.reservation(),R8Budget.Settlement.UNKNOWN,null);}catch(RuntimeException ignored){}}
        try{admission.protectiveStop(reason);}catch(RuntimeException ignored){}
    }
    private Reply ack(R8GuardChannel.Request q,String session,Map<String,Object> body,
                      R8GuardChannel.Effect effect,R8GuardChannel.Ref observation) {
        R8GuardChannel.Ref receipt=retainMetadata("guard-command-receipt",Json.obj("schema","AIC.GuardSupervisorReceipt/1",
                "run_identity",controller.identity(),"request_id",q.requestId(),"command",q.command().name(),
                "effect",effect.name(),"actual_observation_ref",observation==null?na("Control receipt"):known(observation),
                "observed_at",now()));
        return new Reply(new R8GuardChannel.HandlerReply(session,R8GuardChannel.Outcome.ACKNOWLEDGED,known(receipt),body),
                new R8GuardChannel.ReplyProof(effect,receipt.artifactId()));
    }
    private Reply ack(R8GuardChannel.Request q,Map<String,Object> body,R8GuardChannel.Ref observation) {
        return ack(q,q.sessionId(),body,R8GuardChannel.Effect.NOT_APPLICABLE,observation);
    }
    private Reply failure(R8GuardChannel.Request q,R8GuardChannel.Outcome outcome,String reason,boolean uncertain) {
        if(uncertain)protectiveStop(reason);
        // Even if retaining failure evidence also fails the transport must fail closed.
        R8GuardChannel.Ref diagnostic=retainMetadata("guard-command-failure",Json.obj("request_id",q.requestId(),
                "command",q.command().name(),"reason",reason,"observed_at",now()));
        R8GuardChannel.Effect effect=uncertain?R8GuardChannel.Effect.UNKNOWN:R8GuardChannel.Effect.PROVED_UNSTARTED;
        R8GuardChannel.Ref receipt=retainMetadata("guard-command-receipt",Json.obj("schema","AIC.GuardSupervisorReceipt/1",
                "run_identity",controller.identity(),"request_id",q.requestId(),"command",q.command().name(),
                "effect",effect.name(),"actual_observation_ref",known(diagnostic),"observed_at",now()));
        return new Reply(new R8GuardChannel.HandlerReply(q.sessionId(),outcome,known(receipt),
                Json.obj("reason",reason,"effects_state",uncertain?"UNKNOWN":"NO_EFFECT",
                        "evidence_refs",List.of(diagnostic.wire()),"diagnostic_refs",List.of(diagnostic.wire()),
                        "retained_lease_refs",List.of())),
                new R8GuardChannel.ReplyProof(effect,diagnostic.artifactId()));
    }
    @Override public R8GuardChannel.HandlerReply execute(R8GuardChannel.Request q,long deadline) {
        Reply reply;
        try { reply=dispatch(q,deadline); }
        catch(R8EffectBroker.BrokerFailure e) {reply=failure(q,e.unknown?R8GuardChannel.Outcome.UNKNOWN:R8GuardChannel.Outcome.BLOCKED,e.getMessage(),e.unknown);}
        catch(AicException e) {
            boolean started=first.isDone()&&!first.isCompletedExceptionally();
            boolean effect=q.command()==R8GuardChannel.Command.START_WORKER||q.command()==R8GuardChannel.Command.START_ACTION
                    ||q.command()==R8GuardChannel.Command.REPORT_EFFECT||q.command()==R8GuardChannel.Command.SETTLE_ACTION
                    ||q.command()==R8GuardChannel.Command.PUBLISH||q.command()==R8GuardChannel.Command.IMPORT_END
                    ||q.command()==R8GuardChannel.Command.IMPORT_BEGIN||q.command()==R8GuardChannel.Command.IMPORT_CHUNK
                    ||q.command()==R8GuardChannel.Command.STAGE_BOUNDARY||q.command()==R8GuardChannel.Command.WORKER_DONE
                    ||q.command()==R8GuardChannel.Command.FINALIZE_WORKER||q.command()==R8GuardChannel.Command.APPEND_FAILURE_EVIDENCE;
            boolean uncertain=started&&effect;
            reply=failure(q,uncertain?R8GuardChannel.Outcome.UNKNOWN:
                    e.code().equals("E_PERMISSION")||e.code().equals("E_SCHEMA")?R8GuardChannel.Outcome.REJECTED:R8GuardChannel.Outcome.BLOCKED,
                    e.getMessage(),uncertain);
        } catch(RuntimeException e){reply=failure(q,R8GuardChannel.Outcome.UNKNOWN,"Required control observation unavailable",true);}
        synchronized(this){
            if(replies.putIfAbsent(q.requestId(),reply)!=null)throw rejected("Repeated supervisor request");
        }
        return reply.wire();
    }
    private Reply dispatch(R8GuardChannel.Request q,long deadline) {
        return switch(q.command()){
            case HELLO -> hello(q);
            case PROBE -> probe(q,deadline);
            case ARM -> arm(q,deadline);
            case START_WORKER -> start(q,deadline);
            case IMPORT_BEGIN -> beginImport(q);
            case IMPORT_CHUNK -> chunkImport(q);
            case IMPORT_END -> endImport(q,deadline);
            case STAGE_BOUNDARY -> stageBoundary(q,deadline);
            case RESERVE_ACTION -> reserveAction(q,deadline);
            case START_ACTION -> startAction(q,deadline);
            case REPORT_EFFECT -> reportEffect(q);
            case SETTLE_ACTION -> settleAction(q);
            case OBSERVE -> observe(q,deadline);
            case WORKER_DONE -> workerDone(q);
            case STOP -> stop(q,deadline);
            case FINALIZE_WORKER -> finalizeWorker(q,deadline);
            case PUBLISH -> publish(q);
            case HEARTBEAT -> ack(q,Json.obj("observed_mono_ns",Long.toUnsignedString(System.nanoTime())),null);
            case CLOSE -> ack(q,Json.obj("terminal_observation_ref",finalResource==null?na("No actual worker"):known(finalResource)),finalResource);
            case APPEND_FAILURE_EVIDENCE -> appendFailure(q);
            case RECONCILE -> reconcile(q);
        };
    }
    private Reply hello(R8GuardChannel.Request q) {
        String session=id();
        R8GuardChannel.Ref scope=retainMetadata("guard-session-scope",Json.obj("run_identity",controller.identity(),
                "session_id",session,"channel_kind",q.kind().name(),"actual_provider_identity_ref",providerIdentity.wire()));
        return ack(q,session,Json.obj("session_id",session,"server_nonce",id(),"provider_profile_ref",controller.providerProfile().wire(),
                "actual_provider_identity_ref",providerIdentity.wire(),"session_scope_ref",scope.wire()),
                R8GuardChannel.Effect.NOT_APPLICABLE,scope);
    }
    private Reply probe(R8GuardChannel.Request q,long deadline) {
        before(deadline);
        if(actorLedger==null)throw blocked("Actual common run actor admission ledger unavailable");
        R8ExecutionGuard.Preflight actual=provider.preflight(spec);
        if(!actual.ready())throw blocked(actual.reason());
        Set<String> required=new HashSet<>();
        for(Object v:Json.array(q.body().get("required_control_ids")))required.add(Json.text(v));
        Probe p=admission.probe(spec,Set.copyOf(required),deadline);
        if(p==null||!p.availableControls().containsAll(required)||p.actualControlProofs().isEmpty())
            throw blocked("Actual required control proof unavailable");
        List<R8GuardChannel.Ref> refs=new ArrayList<>(p.actualControlProofs());
        refs.addAll(List.of(p.hostIdentity(),p.measurement(),p.isolation(),p.stop()));
        for(R8GuardChannel.Ref r:refs)verifyReference(r,controller);
        Map<String,Object> value=Json.obj("schema","AIC.GuardProviderCapabilitySnapshot/1",
                "provider_profile_ref",controller.providerProfile().wire(),"actual_provider_identity_ref",providerIdentity.wire(),
                "host_identity_ref",p.hostIdentity().wire(),"observed_at",now(),
                "available_control_ids",p.availableControls().stream().sorted().toList(),
                "actual_control_proof_refs",p.actualControlProofs().stream().map(R8GuardChannel.Ref::wire).toList(),
                "measurement_capability_ref",known(p.measurement()),"isolation_capability_ref",known(p.isolation()),
                "stop_capability_ref",known(p.stop()),"state","ESTABLISHED","reason",actual.reason());
        schema(PROTOCOL,"CapabilitySnapshot",value);capability=retainMetadata("guard-capability",value);
        return ack(q,Json.obj("capability_snapshot_ref",capability.wire()),capability);
    }
    private Reply arm(R8GuardChannel.Request q,long deadline) {
        before(deadline);same(capability,ref(q.body(),"capability_snapshot_ref"),"capability");
        admission.beforeArm();
        try { pending=provider.arm(spec); }
        catch(R8ExecutionGuard.GuardFailure e){
            admission.armFailed();
            if(e.startedUnknown()){protectiveStop(e.getMessage());throw new IllegalStateException("Actual initial arming uncertain");}
            throw blocked(e.getMessage());
        }
        try{
            if(pending.evidence().isEmpty())throw blocked("Actual armed controls not observed");
            Armed a=admission.arm(spec,pending,q.body(),deadline);
            Map<String,Object> m=a.measurement();
            schema(GUARD,"MeasurementPlan",m);same("READY",m.get("state"),"actual measurement state");
            same(spec.runId(),m.get("run_id"),"measurement run");
            R8GuardChannel.Ref existing=optionalRef(a.binding().get("measurement_plan_ref"));
            if(existing==null)measurement=retainMetadata("guard-measurement",m);
            else{same(m,metadata(existing,GUARD,"MeasurementPlan"),"already retained measurement plan");measurement=existing;}
            Map<String,Object> b=new LinkedHashMap<>(a.binding());
            b.put("measurement_plan_ref",known(measurement));schema(GUARD,"GuardBinding",b);
            same("ARMED",b.get("state"),"actual guard state");
            same(spec.runId(),b.get("run_id"),"guard run");
            same(spec.operationId(),b.get("operation_id"),"guard operation");
            same(controller.authorization(),ref(b,"authorization_ref"),"actual authorization");
            same(controller.resourceProfile(),ref(b,"resource_profile_ref"),"actual profile");
            binding=retainMetadata("guard-binding",b);
            verifyReference(a.privateRoot(),controller);verifyReference(a.sessionScope(),controller);
            admissionEvent("VERIFY_IDENTITY",List.of(providerIdentity,capability),null,"Actual pinned provider and authenticated controller",true);
            admissionEvent("AUTHORIZE",List.of(controller.authorization(),controller.resourceProfile()),null,"Actual owner grant and bounded resources",true);
            admissionEvent("CONTROL_READBACK",List.of(measurement,retainMetadata("guard-armed-control-readback",pending.evidence())),null,"Actual pre-resume control readback",true);
            admissionEvent("ARM",List.of(binding,measurement),null,"Actual pre-resume controls armed",true);
            broker=Objects.requireNonNull(brokerFactory.create(binding));
            return ack(q,Json.obj("guard_binding_ref",binding.wire(),"measurement_plan_ref",measurement.wire(),
                     "staging_root_ref",a.privateRoot().wire(),"session_scope_ref",a.sessionScope().wire()),binding);
        }catch(RuntimeException e){admission.armFailed();protectiveStop("Guard arm evidence incomplete");throw e;}
    }
    synchronized void registerLaunchPlan(R8GuardChannel.Ref r) {
        if(binding==null||launchPlan!=null||monitor!=null)throw blocked("No available armed launch scope");
        Map<String,Object> p=metadata(r,PROTOCOL,"WorkerLaunchPlan");
        same(binding,ref(p,"binding_ref"),"launch binding");
        same(controller.authorization(),ref(p,"authorization_ref"),"launch grant");
        same(controller.resourceProfile(),ref(p,"resource_profile_ref"),"launch resource profile");
        same(spec.operationId(),p.get("operation_id"),"launch operation");same(controller.identity(),p.get("identity"),"launch run");
        same(spec.control().get("executableSha256"),ref(p,"java_executable_ref").sha256(),"actual pinned worker executable");
        Map<String,Object> actualProvider=metadata(controller.providerProfile(),PROTOCOL,"ProviderProfile");
        same(ref(actualProvider,"supervisor_jar_ref").sha256(),ref(p,"compiler_jar_ref").sha256(),"actual pinned same-JAR worker");
        same(ref(actualProvider,"supervisor_jar_ref").sizeBytes(),ref(p,"compiler_jar_ref").sizeBytes(),"same-JAR extent");
        if(!Boolean.TRUE.equals(spec.control().get("guardWorker")))throw blocked("Actual private worker execution plan missing");
        launchPlan=r;
    }
    private Reply start(R8GuardChannel.Request q,long deadline) {
        before(deadline);same(launchPlan,ref(q.body(),"worker_launch_plan_ref"),"trusted launch plan");
        if(pending==null||monitor!=null)throw blocked("Actual prepared worker admission unavailable");
        monitor=new Thread(()->{
            try{
                R8ExecutionGuard.Outcome result=R8ExecutionGuard.execute(provider,spec,new R8ExecutionGuard.MonitorControl(){
                    @Override public void released(R8ExecutionGuard.Session s){workerPipe=s.workerPipe();if(workerPipe==null)stopRequested=true;}
                    @Override public void started(R8ExecutionGuard.Sample sample){
                        SamplePoint point=new SamplePoint(sample,System.nanoTime());latest=point;first.complete(point);
                    }
                    @Override public void observed(R8ExecutionGuard.Sample sample){
                        StageContext c=stageContext;
                        stageSamples.add(new StageSample(sample,c==null?null:c.stageId(),c==null?Map.of():c.baselineCpuNs(),c==null?null:c.baselineSample()));
                        if(stageSamples.size()>=budget.profile().cap("record_count"))stopRequested=true;
                        latest=new SamplePoint(sample,System.nanoTime());
                    }
                    @Override public boolean stopRequested(){return stopRequested;}
                },pending);
                terminal.complete(result);
                if(!first.isDone())first.completeExceptionally(blocked("Initial actual worker sample unavailable"));
            }catch(RuntimeException|LinkageError e){
                first.completeExceptionally(e);terminal.completeExceptionally(e);protectiveStop("Monitor lost");
            }
        },"aic-guard-monitor-"+spec.operationId());
        monitor.setDaemon(true);monitor.start();
        SamplePoint started=await(first,deadline);
        if(workerPipe==null||!started.sample().processIds().contains(workerPipe.pid())){
            protectiveStop("Actual private peer not in admitted worker membership");
            throw new IllegalStateException("Worker start observed without verified channel");
        }
        R8GuardChannel.Ref identity=retainMetadata("guard-worker-identity",Json.obj("run_id",spec.runId(),"operation_id",spec.operationId(),
                "pid",Long.toString(workerPipe.pid()),"process_generation",workerPipe.processGeneration(),"actual_pipe",workerPipe.evidence()));
        R8GuardChannel.Ref observation=retainSample(started.sample());
        admissionEvent("START_OBSERVED",List.of(identity,observation),Long.toString(workerPipe.pid())+"/"+workerPipe.processGeneration(),"Actual admitted worker member observed",true);
        return ack(q,q.sessionId(),Json.obj("worker_identity_ref",identity.wire(),"start_observation_ref",observation.wire()),
                R8GuardChannel.Effect.START_OBSERVED,observation);
    }
    private static <T> T await(CompletableFuture<T> f,long deadline) {
        long remaining=deadline-System.nanoTime();
        if(remaining<=0)throw new AicException("E_DEADLINE","Actual guard observation deadline reached");
        try{return f.get(remaining,TimeUnit.NANOSECONDS);}
        catch(InterruptedException e){Thread.currentThread().interrupt();throw blocked("Actual guard wait interrupted");}
        catch(ExecutionException|TimeoutException e){throw blocked("Actual guard observation unavailable");}
    }
    private R8GuardChannel.Ref retainSample(R8ExecutionGuard.Sample sample) {
        return retainMetadata("guard-sample",Json.obj("monotonic_ns",Long.toString(sample.monotonicNs()),
                "cpu_ms",Long.toString(sample.cpuMs()),"rss_bytes",Long.toString(sample.rssBytes()),
                "process_count",sample.processCount(),"process_ids",sample.processIds(),"complete",sample.complete(),"evidence",sample.evidence()));
    }
    private SamplePoint current() {
        SamplePoint p=latest;
        if(p==null||!p.sample().complete()||System.nanoTime()-p.received()>500_000_000L)
            throw blocked("Actual current resource observation unavailable");
        return p;
    }
    private static Map<String,Long> groupMetrics(R8ExecutionGuard.Sample sample,String field) {
        Object raw=sample.evidence().get(field);if(!(raw instanceof Map<?,?> values))throw blocked("Actual group resource accounting unavailable: "+field);
        Map<String,Long> result=new LinkedHashMap<>();
        for(Map.Entry<?,?> e:values.entrySet())result.put(String.valueOf(e.getKey()),Long.parseLong(String.valueOf(e.getValue())));
        return Map.copyOf(result);
    }
    List<StageSample> actualStageSamples(){synchronized(stageSamples){return List.copyOf(stageSamples);}}
    interface ImportRelay {
        String begin(R8GuardChannel.Request request,long exactBytes);
        long append(String importId,long offset,byte[] bytes);
        R8GuardChannel.Ref finish(String importId,long exactBytes,String expectedSha,long deadline);
        void stop();
    }
    private record Import(String slot,long expectedBytes,String expectedSha,R8Budget.Reservation reservation,
                          String relayId,long[] observed) {}
    private ImportRelay importRelay;
    private Set<String> admittedImportSlots=Set.of();
    private Map<String,R8GuardWorker.InputSlot> admittedInputs=Map.of();
    private R8GuardChannel.Ref bundleSupplement;
    private Set<String> bundleSupplementSlots=Set.of();
    private record OriginalImport(Path path,String rootIdentity,String fileIdentity,long size,String modifiedAt){}
    private final Map<String,OriginalImport> originalImports=new LinkedHashMap<>();
    private final Map<R8GuardChannel.Ref,R8GuardChannel.Ref> sourceAcquisitions=new LinkedHashMap<>();

    private synchronized Map<String,Object> bindOriginalImportSource(Map<String,Object> body,long deadline){
        before(deadline);grant.require(R8Policy.Action.READ_INPUT);
        if(stopRequested||monitor==null||launchPlan==null||!body.keySet().equals(Set.of("input_id","slot","pending_input_plan_ref","absolute_path","root_identity","file_identity","size_bytes","modified_at")))throw rejected("Actual original import scope unavailable");
        String slot=text(body,"slot");var admitted=admittedInputs.get(slot);
        if(admitted==null||originalImports.containsKey(slot))throw rejected("Missing or repeated exact original import slot");
        same(admitted.inputId(),body.get("input_id"),"Original import identity");same(admitted.sizeBytes(),dec(body,"size_bytes"),"Original import extent");
        var launch=metadata(launchPlan,PROTOCOL,"WorkerLaunchPlan");
        var plan=bundleSupplementSlots.contains(slot)?bundleSupplement:optionalRef(launch.get("pending_input_plan_ref"));
        same(plan,ref(body,"pending_input_plan_ref"),"Original import admitted plan");
        Path path=Path.of(text(body,"absolute_path"));
        OriginalImport actual=observeOriginalImport(path);
        same(actual.rootIdentity(),body.get("root_identity"),"Original input approved root");same(actual.fileIdentity(),body.get("file_identity"),"Original input stable identity");
        same(actual.size(),admitted.sizeBytes(),"Original input size");same(actual.modifiedAt(),body.get("modified_at"),"Original input modification generation");
        originalImports.put(slot,actual);return Json.obj("bound",true);
    }
    private OriginalImport observeOriginalImport(Path path){
        var root=grant.approvedRoot(R8Policy.RootAccess.READ_ONLY,path,true);
        var extent=Archive.fileAttributes(path);
        if(!extent.isRegularFile())throw rejected("Original input must be a stable regular file");
        String fileId=R8Policy.stableFileIdentity(path);R8Policy.verifyIdentity(root);
        return new OriginalImport(path,root.stableIdentity(),fileId,extent.size(),extent.lastModifiedTime().toString());
    }

    /** Expand the acquired, explicitly declared bundle exactly once. Both peers independently
     * derive the same ordered slots from the actual initial guarded manifest bytes. */
    private synchronized Map<String,Object> admitBundleSupplement(Map<String,Object> document,long deadline){
        before(deadline);grant.require(R8Policy.Action.READ_INPUT);
        if(stopRequested||grant.operation()!=R8Product.Operation.COMPILE||monitor==null||launchPlan==null
                ||bundleSupplement!=null||!imports.isEmpty())throw rejected("Actual bundle supplement scope unavailable");
        Map<String,Object> launch=metadata(launchPlan,PROTOCOL,"WorkerLaunchPlan");
        List<R8GuardChannel.Ref> selections=Json.array(launch.get("input_refs")).stream().map(R8GuardChannel.Ref::read)
                .filter(ref->R8SourceBundle.INPUT_SELECTION.equals(ref.artifactId())).toList();
        if(selections.size()!=1)throw rejected("Exact admitted compile source selection unavailable");
        var selected=R8SourceBundle.Selection.read(metadata(selections.get(0),null,null));
        if(selected.mode().equals("symbol"))throw rejected("Symbol input has no bundle supplement");
        R8GuardChannel.Ref initialPlan=optionalRef(launch.get("pending_input_plan_ref"));
        var initial=R8GuardWorker.PendingInputPlan.read(metadata(initialPlan,null,null));
        List<R8GuardChannel.Ref> acquired=new ArrayList<>();
        for(var slot:initial.inputs()){
            R8GuardChannel.Ref ref=ordinarySource(slot.inputId());
            same(slot.slot(),ref.location(),"Initial acquired private source slot");
            same(slot.sizeBytes(),ref.sizeBytes(),"Initial acquired source extent");
            if(slot.expectedDigest()!=null)same(slot.expectedDigest(),ref.sha256(),"Initial acquired source digest");
            acquired.add(ref);
        }
        R8GuardChannel.Ref source=acquired.stream().filter(ref->ref.artifactId().equals(selected.sourceId())).findFirst()
                .orElseThrow(()->rejected("Actual initial bundle source missing"));
        var bundle=R8SourceBundle.read(readNativeAdmissionBytes(source),selected.mode());
        var expected=R8SourceBundle.supplemental(bundle,acquired,initial.inputs().size());
        var actual=R8GuardWorker.PendingInputPlan.read(document);
        same(controller.identity(),actual.identity(),"Bundle supplement identity");same(expected,actual.inputs(),"Exact declared bundle input population");
        Map<String,R8GuardWorker.InputSlot> expanded=new LinkedHashMap<>(admittedInputs);
        Set<String> slots=new LinkedHashSet<>();
        long bytes=0;
        for(var slot:expected){
            requireWorkerArtifactIdAvailable(slot.inputId());
            if(expanded.putIfAbsent(slot.slot(),slot)!=null||!slots.add(slot.slot()))throw rejected("Repeated bundle private slot");
            bytes=Math.addExact(bytes,slot.sizeBytes());
        }
        if(bytes>Math.min(budget.remaining("aggregate_input_bytes"),budget.remaining("io_bytes")))throw new AicException("E_LIMIT","Bundle supplement exceeds remaining actual input allowance");
        R8GuardChannel.Ref retained=retainMetadata("actual-bundle-input-plan",actual.wire());
        admittedInputs=Map.copyOf(expanded);admittedImportSlots=Set.copyOf(expanded.keySet());bundleSupplementSlots=Set.copyOf(slots);bundleSupplement=retained;
        var marker=evidence.write(R8SourceBundle.READY,Json.canonicalBytes(Json.obj("kind","ACTUAL_GUARDED_BUNDLE_INPUT_PLAN","identity",controller.identity(),
                "binding_ref",binding.wire(),"source_ref",source.wire(),"pending_input_plan_ref",retained.wire()),budget.profile().cap("per_file_bytes")));
        register(evidence,marker,"bundle-input-plan-acceptance","application/json",true);
        return Json.obj("artifact_ref",retained.wire());
    }
    private record RelayState(String inputId,String slot,R8PrivateStage.ImportRelay relay,
                              R8PrivateStage.Reservation source,R8PrivateStage.Reservation receipt) {}
    private final class StageImportRelay implements ImportRelay {
        private final Map<String,RelayState> active=new HashMap<>();
        @Override public synchronized String begin(R8GuardChannel.Request q,long n){
            String slot=text(q.body(),"private_target_slot"),input=text(q.body(),"input_id");
            if(!admittedImportSlots.contains(slot))throw rejected("Unadmitted guarded import slot");
            R8GuardWorker.InputSlot declared=admittedInputs.get(slot);
            if(declared==null)throw rejected("Missing pending input declaration");
            same(declared.inputId(),input,"pending input identity");same(declared.sizeBytes(),n,"pending input size");
            Map<String,Object> digest=Json.object(q.body().get("expected_sha256"));
            same(declared.expectedDigest(),"KNOWN".equals(digest.get("state"))?digest.get("value"):null,"pending input digest");
            R8PrivateStage.Reservation relay=null,source=null,receipt=null;
            try{
                relay=evidence.reserve(slot+".relay",n);source=evidence.reserve(slot,n);
                receipt=evidence.reserve(slot+".receipt.json",Math.min(1_048_576L,budget.profile().cap("per_file_bytes")));
            }catch(RuntimeException e){
                if(receipt!=null)evidence.cancelNotCreated(receipt);if(source!=null)evidence.cancelNotCreated(source);
                if(relay!=null)evidence.cancelNotCreated(relay);throw e;
            }
            String i=id();
            try{active.put(i,new RelayState(input,slot,evidence.beginImportRelay(relay),source,receipt));return i;}
            catch(RuntimeException e){evidence.cancelNotCreated(source);evidence.cancelNotCreated(receipt);throw e;}
        }
        @Override public synchronized long append(String id,long offset,byte[] bytes){
            RelayState r=active.get(id);if(r==null)throw rejected("No actual relay scope");
            evidence.writeImportChunk(r.relay(),offset,bytes);return r.relay().forwarded();
        }
        @Override public R8GuardChannel.Ref finish(String id,long exact,String expected,long deadline){
            RelayState r;synchronized(this){r=active.get(id);}
            if(r==null)throw rejected("No actual relay scope");
            evidence.finishImportRelay(r.relay());
            evidence.write(r.slot()+".ready.json",Json.bytes(Json.obj("schema","AIC.GuardedImportReady/1",
                    "run_id",spec.runId(),"input_id",r.inputId(),"import_id",id,"binding_ref",binding.wire(),
                    "relay_slot",r.slot()+".relay","source_slot",r.slot(),"receipt_slot",r.slot()+".receipt.json",
                    "size_bytes",Long.toString(exact),"expected_sha256",expected==null?na("No caller digest"):R8GuardChannel.known(expected))));
            Path path=r.receipt().path();
            while(true){
                before(deadline);current();
                try{
                    if(java.nio.file.Files.exists(path,java.nio.file.LinkOption.NOFOLLOW_LINKS)){
                        byte[] bytes=R8FileIdentity.read(path,r.receipt().maximumBytes());
                        Map<String,Object> candidate=Json.object(Json.parse(bytes));
                        if("AIC.GuardedImportReceipt/1".equals(candidate.get("schema"))&&candidate.containsKey("worker_generation"))break;
                    }
                }catch(AicException incomplete){/* writer may still be publishing exact receipt */}
                try{Thread.sleep(5);}catch(InterruptedException e){Thread.currentThread().interrupt();throw blocked("Guarded import receipt interrupted");}
            }
            R8PrivateStage.Imported actual=evidence.acceptImportedSource(r.relay(),r.source(),r.receipt(),workerPipe,current().sample(),binding,r.inputId(),id,expected);
            register(evidence,actual.relay(),"relay-"+id,"application/octet-stream",false);
            register(evidence,actual.workerReceipt(),"receipt-"+id,"application/json",true);
            synchronized(this){active.remove(id);}
            return register(evidence,actual.source(),r.inputId(),"application/octet-stream",false);
        }
        @Override public synchronized void stop(){
            for(RelayState r:active.values())evidence.abortImportRelay(r.relay(),r.source(),r.receipt());active.clear();
        }
    }
    synchronized void bindImportRelay(ImportRelay relay) {
        if(monitor!=null||importRelay!=null)throw rejected("Import relay already fixed or worker launched");
        importRelay=Objects.requireNonNull(relay);
    }
    private Reply beginImport(R8GuardChannel.Request q) {
        if(importRelay==null)throw blocked("Actual guarded import relay unavailable");
        Map<String,Object> plan=metadata(launchPlan,PROTOCOL,"WorkerLaunchPlan");
        String slot=text(q.body(),"private_target_slot");
        R8GuardChannel.Ref expectedPlan=bundleSupplementSlots.contains(slot)?bundleSupplement:optionalRef(plan.get("pending_input_plan_ref"));
        same(expectedPlan,ref(q.body(),"reservation_ref"),"actual admitted import plan");
        OriginalImport original=originalImports.get(slot);
        if(original==null)throw rejected("Original source was not independently bound before guarded relay");
        same(original,observeOriginalImport(original.path()),"Original source identity at relay start");
        verifyReference(ref(q.body(),"reservation_ref"),controller);
        long n=dec(q.body(),"size_bytes");
        if(n<0||n>Math.min(budget.profile().cap("per_file_bytes"),budget.profile().streamCap()))
            throw new AicException("E_LIMIT","Import exceeds actual admitted byte bound");
        R8Budget.Reservation reservation=budget.reserve(Map.of("aggregate_input_bytes",n,"io_bytes",n),BigDecimal.ZERO);
        Map<String,Object> value=Json.object(q.body().get("expected_sha256"));
        String expected="KNOWN".equals(value.get("state"))?Json.text(value.get("value")):null;
        try{
            String relay=importRelay.begin(q,n);
            synchronized(this){
                if(imports.containsKey(relay))throw rejected("Import relay identity reused");
                imports.put(relay,new Import(slot,n,expected,reservation,relay,new long[]{0}));
            }
            return ack(q,Json.obj("import_id",relay,"accepted_offset","0"),null);
        }catch(RuntimeException e){budget.settle(reservation,R8Budget.Settlement.UNKNOWN,null);throw e;}
    }
    private Reply chunkImport(R8GuardChannel.Request q) {
        Import i=imports.get(text(q.body(),"import_id"));
        if(i==null)throw rejected("Unknown actual import");
        long offset=dec(q.body(),"offset_bytes");same(i.observed()[0],offset,"import offset");
        byte[] data=Base64.getDecoder().decode(text(q.body(),"chunk_base64"));
        if(data.length!=dec(q.body(),"raw_size_bytes")||data.length>i.expectedBytes()-offset)
            throw rejected("Import extent differs");
        budget.consume(i.reservation(),"aggregate_input_bytes",data.length);
        budget.consume(i.reservation(),"io_bytes",data.length);
        long observed=importRelay.append(i.relayId(),offset,data);
        same(offset+data.length,observed,"actual accepted relay extent");i.observed()[0]=observed;
        return ack(q,Json.obj("import_id",i.relayId(),"accepted_offset",Long.toString(observed)),null);
    }
    private Reply endImport(R8GuardChannel.Request q,long deadline) {
        Import i=imports.get(text(q.body(),"import_id"));
        if(i==null||i.observed()[0]!=i.expectedBytes())throw rejected("Import incomplete");
        R8GuardChannel.Ref actual=importRelay.finish(i.relayId(),i.expectedBytes(),i.expectedSha(),deadline);
        verifyReference(actual,controller);
        same(i.expectedBytes(),actual.sizeBytes(),"actual import bytes");
        if(i.expectedSha()!=null)same(i.expectedSha(),actual.sha256(),"actual guarded worker SHA");
        Object claimed=Json.object(q.body().get("sha256")).get("value");
        if(claimed!=null)same(claimed,actual.sha256(),"import terminal SHA");
        OriginalImport original=originalImports.get(i.slot());
        if(original==null)throw rejected("Original import identity unavailable at completion");
        same(original,observeOriginalImport(original.path()),"Original source identity after guarded relay");
        R8GuardChannel.Ref acquisition=retainMetadata("actual-source-acquisition",Json.obj("kind","ACTUAL_GUARDED_SOURCE_ACQUISITION",
                "identity",controller.identity(),"authorization_ref",controller.authorization().wire(),"binding_ref",binding.wire(),
                "input_id",actual.artifactId(),"source_ref",actual.wire(),"absolute_path",original.path().toString(),
                "root_identity",original.rootIdentity(),"file_identity",original.fileIdentity(),"size_bytes",Long.toString(original.size()),
                "modified_at",original.modifiedAt(),"sha256",actual.sha256(),"state","OBSERVED"));
        if(sourceAcquisitions.putIfAbsent(actual,acquisition)!=null)throw rejected("Repeated actual source acquisition");
        budget.settle(i.reservation(),R8Budget.Settlement.KNOWN_COMPLETE,BigDecimal.ZERO);
        imports.remove(i.relayId());
        return ack(q,Json.obj("import_id",i.relayId(),"source_ref",actual.wire()),actual);
    }
    private Reply stageBoundary(R8GuardChannel.Request q,long deadline) {
        before(deadline);Map<String,Object> b=q.body();String op=text(b,"operation_id");
        R8Product.Stage stage=R8Product.Stage.valueOf(text(b,"stage"));admission.requireStage(stage);
        R8GuardChannel.Ref snapshot=ref(b,"stage_snapshot_ref");
        Map<String,Object> actualStage=metadata(snapshot,R8EvidenceStore.EVIDENCE_SCHEMA,"StageRecord");
        same(controller.identity(),actualStage.get("identity"),"Actual stage snapshot run");same(op,actualStage.get("operation_id"),"Actual stage snapshot operation");same(stage.name(),actualStage.get("stage"),"Actual stage snapshot stage");
        R8StageJournal.Status actualStatus=R8StageJournal.Status.valueOf(text(actualStage,"status"));
        if("ENTER".equals(b.get("transition"))?actualStatus!=R8StageJournal.Status.READY:!actualStatus.terminal())throw rejected("Actual stage snapshot does not establish the requested boundary");
        R8GuardChannel.Ref managed=optionalRef(b.get("managed_ledger_ref"));if(managed!=null)verifyReference(managed,controller);
        SamplePoint p=current();
        if("ENTER".equals(b.get("transition"))){
            if(stages.containsKey(op))throw rejected("Stage duplicated");
            Stage active=stages.values().stream().findFirst().orElse(null);
            if(active==null){
                active=new Stage(budget.startStage(stage),stage,p);
                stageContext=new StageContext(stage.name(),groupMetrics(p.sample(),"groupCpuNs"),p.sample());
            }else if(active.stage()!=stage)throw rejected("Different actual stage already active");
            // Several same-stage module occurrences share one measured physical group interval.
            stages.put(op,active);
        }else{
            Stage active=stages.get(op);
            if(active==null||active.stage()!=stage)throw rejected("No matching actual stage");
            stages.remove(op);
            if(stages.isEmpty()){
            long at=System.nanoTime();
            while(p.received()<at){
                before(deadline);try{Thread.sleep(5);}catch(InterruptedException e){Thread.currentThread().interrupt();throw blocked("Stage sample interrupted");}
                p=current();
            }
            String group=stage==R8Product.Stage.EXECUTE?"NATIVE":"COMPILER";
            Map<String,Long> initial=groupMetrics(active.before().sample(),"groupCpuNs");
            Map<String,Long> finalCpu=groupMetrics(p.sample(),"groupCpuNs");
            Long endCpu=finalCpu.get(group);if(endCpu==null)throw blocked("Actual stage group CPU unavailable");
            long cpu=Math.subtractExact(endCpu,initial.getOrDefault(group,0L));
            long peak=0;
            for(StageSample observed:actualStageSamples())if(stage.name().equals(observed.stageId()))
                peak=Math.max(peak,groupMetrics(observed.sample(),"groupRssBytes").getOrDefault(group,0L));
            peak=Math.max(peak,groupMetrics(p.sample(),"groupRssBytes").getOrDefault(group,0L));
            stageContext=null;budget.finishStage(active.ticket(),Math.addExact(cpu,999999L)/1_000_000L,peak,true);
            }
        }
        R8GuardChannel.Ref sample=retainSample(p.sample());
        R8GuardChannel.Ref event=retainMetadata("guard-stage-boundary",Json.obj("operation_id",op,"stage",stage.name(),
                "transition",text(b,"transition"),"stage_snapshot_ref",snapshot.wire(),"actual_sample_ref",sample.wire(),"observed_at",now()));
        return ack(q,Json.obj("boundary_observation_ref",event.wire(),"resource_sample_ref",sample.wire()),event);
    }
    private Reply reserveAction(R8GuardChannel.Request q,long deadline){
        R8GuardChannel.Ref plan=ref(q.body(),"action_plan_ref");
        R8EffectBroker.Reserved reserved=broker.reserve(plan,metadata(plan,PROTOCOL,"ActionPlan"),q.sessionId(),deadline);
        R8GuardChannel.Ref reservation=retainMetadata("guard-reservation",reserved.reservationEvidence());
        Map<String,Object> lease=broker.bindReservation(reserved.lease(),reservation);
        R8GuardChannel.Ref lr=retainMetadata("guard-lease",lease);
        return ack(q,Json.obj("lease_ref",lr.wire(),"reservation_ref",reservation.wire()),reservation);
    }
    private R8EffectBroker.Lease lease(R8GuardChannel.Request q){
        return broker.lease(metadata(ref(q.body(),"lease_ref"),PROTOCOL,"EffectLease"));
    }
    private R8GuardChannel.Ref effectEvidence(R8EffectBroker.Observation o){
        if(broker.actualObservation(o.observationId())!=o)throw rejected("Actual observation identity unavailable");
        return retainMetadata("guard-effect",Json.obj("observation_id",o.observationId(),"run_id",o.runId(),
                "operation_id",o.operationId(),"action_id",o.actionId(),"lease_id",o.leaseId(),
                "actor_id",o.actorId(),"guard_identity",o.guardIdentity(),"sequence",Long.toString(o.sequence()),
                "effect",o.effect().name(),"actual_counters",o.actualCounters(),"actual_file_entries",o.actualFileEntries(),
                "broker_snapshot",broker.snapshot()));
    }
    private Reply startAction(R8GuardChannel.Request q,long deadline){
        R8EffectBroker.Lease lease=lease(q);R8EffectBroker.Observation o=broker.start(lease,ref(q.body(),"action_plan_ref"),deadline);
        R8GuardChannel.Ref event=effectEvidence(o);R8GuardChannel.Ref lr=retainMetadata("guard-lease-active",broker.leaseWire(lease));
        broker.bindLocalActivationEvidence(lease,event);
        if(o.effect()==R8GuardChannel.Effect.PROVED_UNSTARTED){
            R8GuardChannel.Ref receipt=retainMetadata("guard-command-receipt",Json.obj("schema","AIC.GuardSupervisorReceipt/1",
                    "run_identity",controller.identity(),"request_id",q.requestId(),"command",q.command().name(),
                    "effect",o.effect().name(),"actual_observation_ref",known(event),"observed_at",now()));
            return new Reply(new R8GuardChannel.HandlerReply(q.sessionId(),R8GuardChannel.Outcome.BLOCKED,known(receipt),
                    Json.obj("reason","Actual action proved unstarted","effects_state","NO_EFFECT","evidence_refs",List.of(event.wire()),
                            "diagnostic_refs",List.of(),"retained_lease_refs",List.of(lr.wire()))),
                    new R8GuardChannel.ReplyProof(o.effect(),event.artifactId()));
        }
        return ack(q,q.sessionId(),Json.obj("lease_ref",lr.wire(),"start_or_intent_observation_ref",event.wire()),o.effect(),event);
    }
    private Reply reportEffect(R8GuardChannel.Request q){
        R8EffectBroker.Observation o=broker.report(lease(q),ref(q.body(),"effect_event_ref"),
                R8GuardChannel.Effect.valueOf(text(q.body(),"observed_kind")));
        R8GuardChannel.Ref event=effectEvidence(o);
        return ack(q,q.sessionId(),Json.obj("actual_observation_ref",event.wire()),o.effect(),event);
    }
    private Reply settleAction(R8GuardChannel.Request q){
        R8EffectBroker.Lease lease=lease(q);R8EffectBroker.SettlementResult result=broker.settle(lease,ref(q.body(),"settlement_evidence_ref"));
        R8GuardChannel.Ref event=retainMetadata("guard-effect-settlement",result.evidence());
        if(childCompileGuards.containsKey(lease.plan.operationId())&&nativeCompileSettlements.putIfAbsent(lease.plan.operationId(),event)!=null)
            throw rejected("Repeated native compile effect settlement observation");
        return ack(q,q.sessionId(),Json.obj("settlement_ref",event.wire()),result.effect(),event);
    }
    private Reply observe(R8GuardChannel.Request q,long deadline) {
        R8GuardChannel.Ref scope=ref(q.body(),"observation_scope_ref");
        Map<String,Object> actual=Json.object(Json.parse(readVerifiedMetadata(scope,budget.profile().cap("per_file_bytes"),controller)));
        if("AIC.NativeLinkCapacityScope/1".equals(actual.get("schema")))return observeNativeLinkCapacity(q,scope,actual,deadline);
        if("AIC.NativeRunCapacityScope/1".equals(actual.get("schema")))return observeNativeRunCapacity(q,scope,actual,deadline);
        if("AIC.DependencyAcquisitionScope/1".equals(actual.get("schema")))return observeDependencyAcquisition(q,actual,deadline);
        if("AIC.NativeConsumerSourceScope/1".equals(actual.get("schema")))return observeConsumerSource(q,actual,deadline);
        if("AIC.ModelCapacityScope/1".equals(actual.get("schema"))){
            same(binding,ref(actual,"binding_ref"),"model capacity binding");same(controller.identity(),actual.get("identity"),"model capacity run");
            String operation=text(actual,"operation_id");same(operation,q.body().get("operation_id"),"model capacity operation");
            boolean repair="REPAIR_ADMISSION".equals(actual.get("purpose"));
            Stage model=stages.get(operation);
            if(repair){
                grant.require(R8Policy.Action.MODEL_REPAIR);
                if(!stages.isEmpty()||!broker.allSettled()||budget.limitViolated())throw blocked("Repair capacity requires completed and settled prior effects");
            }else if(model==null||model.stage()!=R8Product.Stage.MODEL_INVOKE)throw blocked("Actual active MODEL_INVOKE stage unavailable");
            if(actorLedger==null||workerPipe==null||!current().sample().processIds().contains(workerPipe.pid()))throw blocked("Actual live guarded compiler actor unavailable");
            var actor=retainMetadata("actual-model-worker",Json.obj("run_id",controller.identity().get("run_id"),"operation_id",operation,"actor_id",Long.toString(workerPipe.pid()),"actor_generation",workerPipe.processGeneration(),"binding_ref",binding.wire()));
            Map<String,Object> remaining=new LinkedHashMap<>();for(String field:List.of("model_logical_attempts","model_physical_requests","network_request_count","model_input_tokens","model_output_tokens","network_out_bytes","network_in_bytes"))remaining.put(field,Long.toString(budget.remaining(field)));
            if(repair)for(String field:List.of("aggregate_input_bytes","total_artifact_bytes","io_bytes","filesystem_write_bytes","total_file_count"))
                remaining.put(field,Long.toString(budget.remaining(field)));
            Map<String,Object> result=Json.obj("schema","AIC.ModelCapacity/1","identity",controller.identity(),"binding_ref",binding.wire(),"operation_id",operation,"scope_ref",scope.wire(),"actor_ref",actor.wire(),"remaining",remaining,"remaining_cost_usd",budget.remainingModelCost().toPlainString(),"guard_identity",binding.sha256(),"wall_ms",Long.toString(budget.allowance(R8Product.Stage.MODEL_INVOKE).wallMs()));
            if(repair){result.put("purpose","REPAIR_ADMISSION");result.put("actual_ledger",budget.snapshot());result.put("run_wall_ms",Long.toString(budget.remainingRunWallMs()));}
            var observation=retainMetadata("model-capacity",result);
            return ack(q,Json.obj("observation_ref",observation.wire()),observation);
        }
        if("AIC.ModelObservationScope/1".equals(actual.get("schema"))){
            same(binding,ref(actual,"binding_ref"),"model observation binding");same(controller.identity(),actual.get("identity"),"model observation run");
            same(q.body().get("operation_id"),actual.get("operation_id"),"model observation operation");
            R8EffectBroker.Lease modelLease=broker.lease(metadata(ref(actual,"lease_ref"),PROTOCOL,"EffectLease"));
            same(modelLease.plan.sessionId(),q.sessionId(),"model observation session");same(modelLease.plan.operationId(),actual.get("operation_id"),"model lease operation");
            R8GuardChannel.Ref observation=broker.observeModel(modelLease,deadline);verifyReference(observation,controller);
            return ack(q,Json.obj("observation_ref",observation.wire()),observation);
        }
        if("AIC.NativeProcessObservationScope/1".equals(actual.get("schema"))){
            same(binding,R8GuardChannel.Ref.read(actual.get("binding_ref")),"native observation binding");
            same(q.body().get("operation_id"),actual.get("operation_id"),"native observation requested operation");
            R8EffectBroker.Lease nativeLease=broker.lease(metadata(ref(actual,"lease_ref"),PROTOCOL,"EffectLease"));
            same(nativeLease.plan.sessionId(),q.sessionId(),"native observation session");
            same(nativeLease.plan.operationId(),actual.get("operation_id"),"native lease operation");
            R8GuardChannel.Ref observation=broker.observeNativeProcess(nativeLease,text(actual,"phase"),deadline);
            verifyReference(observation,controller);return ack(q,Json.obj("observation_ref",observation.wire()),observation);
        }
        same(spec.operationId(),q.body().get("operation_id"),"observation operation");
        R8GuardChannel.Ref sample=retainSample(current().sample());
        return ack(q,Json.obj("observation_ref",sample.wire()),sample);
    }
    private synchronized Reply observeDependencyAcquisition(R8GuardChannel.Request q,Map<String,Object> actual,long deadline){
        before(deadline);grant.require(R8Policy.Action.READ_INPUT);same(controller.identity(),actual.get("identity"),"Current dependency run");
        same(binding,ref(actual,"binding_ref"),"Current dependency guard");same(spec.operationId(),actual.get("operation_id"),"Current dependency worker operation");same(q.body().get("operation_id"),actual.get("operation_id"),"Current dependency observation operation");
        R8GuardChannel.Ref source=ref(actual,"source_ref"),prior=ref(actual,"initial_acquisition_ref");same(sourceAcquisitions.get(source),prior,"Actual initial original acquisition occurrence");
        verifyControllerNativeProof(prior);verifyReference(source,controller);Map<String,Object> acquired=metadata(prior,null,null);
        Path path=Path.of(text(acquired,"absolute_path"));OriginalImport before=observeOriginalImport(path);
        same(before.rootIdentity(),acquired.get("root_identity"),"Original dependency root");same(before.fileIdentity(),acquired.get("file_identity"),"Original dependency file identity");same(before.size(),source.sizeBytes(),"Original dependency extent");same(before.modifiedAt(),acquired.get("modified_at"),"Original dependency generation");
        if(source.sizeBytes()>budget.profile().cap("artifact_bytes"))throw blocked("Original dependency exceeds actual artifact allowance");
        R8Budget.Reservation io=budget.reserve(Map.of("io_bytes",source.sizeBytes()),BigDecimal.ZERO);boolean known=false;
        try{
            java.security.MessageDigest digest=java.security.MessageDigest.getInstance("SHA-256");byte[] buffer=new byte[65536];long consumed=0;
            try(var in=R8FileIdentity.openRead(path)){for(int n;(n=in.read(buffer,0,(int)Math.min(buffer.length,source.sizeBytes()-consumed)))!=-1&&consumed<source.sizeBytes();){before(deadline);if(n<1||n>source.sizeBytes()-consumed)throw rejected("Original dependency extent changed during observation");budget.consume(io,"io_bytes",n);digest.update(buffer,0,n);consumed+=n;}}
            same(source.sizeBytes(),consumed,"Observed actual dependency extent");same(source.sha256(),java.util.HexFormat.of().formatHex(digest.digest()),"Observed actual original dependency SHA");same(before,observeOriginalImport(path),"Actual original dependency after digest observation");
            known=true;
        }catch(AicException failure){throw failure;}catch(Exception failure){throw blocked("Actual dependency digest observation unavailable");}
        finally{budget.settle(io,known?R8Budget.Settlement.KNOWN_COMPLETE:R8Budget.Settlement.UNKNOWN,known?BigDecimal.ZERO:null);}
        R8GuardChannel.Ref measured=retainMetadata("actual-dependency-reobservation",Json.obj("kind","ACTUAL_GUARDED_SOURCE_ACQUISITION","identity",controller.identity(),"authorization_ref",controller.authorization().wire(),"binding_ref",binding.wire(),"input_id",source.artifactId(),"source_ref",source.wire(),"absolute_path",path.toString(),"root_identity",before.rootIdentity(),"file_identity",before.fileIdentity(),"size_bytes",Long.toString(before.size()),"modified_at",before.modifiedAt(),"sha256",source.sha256(),"state","OBSERVED","initial_acquisition_ref",prior.wire()));
        return ack(q,Json.obj("observation_ref",measured.wire()),measured);
    }
    /** A RUN may consume its own already measured native artifact, retaining the exact bytes and source stage. */
    private synchronized Reply observeConsumerSource(R8GuardChannel.Request q,Map<String,Object> actual,long deadline){
        before(deadline);grant.require(R8Policy.Action.LINK);grant.require(R8Policy.Action.EXECUTE);
        if(grant.operation()!=R8Product.Operation.RUN)throw rejected("Native consumer source requires current RUN authorization");
        same(controller.identity(),actual.get("identity"),"Actual consumer source run");same(binding,ref(actual,"binding_ref"),"Actual consumer source guard");
        same(spec.operationId(),actual.get("operation_id"),"Actual consumer source worker operation");same(q.body().get("operation_id"),actual.get("operation_id"),"Actual consumer observation operation");
        var kind=R8Product.ArtifactKind.valueOf(text(actual,"artifact_kind"));if(kind==R8Product.ArtifactKind.EXE)throw rejected("Independent consumer source must be a native object or library");
        R8GuardChannel.Ref source=ref(actual,"source_ref"),stage=ref(actual,"source_stage_ref"),record=ref(actual,"source_record_ref");verifyReference(source,controller);verifyReference(stage,controller);verifyReference(record,controller);
        Map<String,Object> producing=metadata(stage,"DP19_Evidence.draft.schema.json","StageRecord");same(controller.identity(),producing.get("identity"),"Actual source stage run");same("PASS",producing.get("status"),"Actual source writer state");same(kind==R8Product.ArtifactKind.OBJECT?"OBJECT_WRITE":"LINK",producing.get("stage"),"Actual source writer stage");
        var outputs=Json.array(producing.get("output_refs")).stream().map(R8EvidenceStore.ContentRef::read).toList();
        if(!outputs.containsAll(List.of(R8EvidenceManifest.guardRef(source.wire()),R8EvidenceManifest.guardRef(record.wire()))))throw rejected("Source writer stage does not bind exact output and producer record");
        if(kind==R8Product.ArtifactKind.SHARED_LIBRARY){NativeOutputReceipt actualOutput=nativeOutputReceipts.get(source);if(actualOutput==null||actualOutput.lease().plan.operation()!=R8EffectBroker.Operation.LINK&&actualOutput.lease().plan.operation()!=R8EffectBroker.Operation.SIGN)throw blocked("Actual measured final shared library unavailable");}
        else if(!workerPayloadReceipts.containsKey(source))throw blocked("Actual measured internal object/archive output unavailable");
        Path path=nativeAdmissionPath(source);same(evidence.directory(),path.getParent(),"Same-run native consumer source root");var root=grant.approvedRoot(R8Policy.RootAccess.CREATE_PRIVATE,path,true);
        String fileIdentity=R8Policy.stableFileIdentity(path);R8GuardChannel.Ref measured=retainMetadata("actual-consumer-source",Json.obj("kind","ACTUAL_GUARDED_CONSUMER_SOURCE_ACQUISITION","state","OBSERVED","identity",controller.identity(),"authorization_ref",controller.authorization().wire(),"binding_ref",binding.wire(),"artifact_kind",kind.name(),"source_ref",source.wire(),"source_stage_ref",stage.wire(),"source_record_ref",record.wire(),"absolute_path",path.toString(),"root_identity",root.stableIdentity(),"file_identity",fileIdentity,"size_bytes",Long.toString(source.sizeBytes()),"sha256",source.sha256()));
        return ack(q,Json.obj("observation_ref",measured.wire()),measured);
    }
    /** Read-only observation of the actual common budget and guarded staging scope. The native
     * effect reservation remains a separate action and rechecks the live resource balance. */
    private synchronized Reply observeNativeLinkCapacity(R8GuardChannel.Request q,R8GuardChannel.Ref requested,
                                                         Map<String,Object> actual,long deadline){
        before(Math.min(deadline,workerDeadlineNanos));grant.require(R8Policy.Action.LINK);grant.require(R8Policy.Action.WRITE_STAGING);
        R8GuardChannel.Scope scope=nativeAdmissionScope();
        same(scope.workerBinding(),ref(actual,"binding_ref"),"native link capacity binding");
        same(scope.identity(),actual.get("identity"),"native link capacity run");
        String operation=text(actual,"operation_id");same(operation,q.body().get("operation_id"),"native link capacity operation");
        Stage link=stages.get(operation);
        if((link==null&&!operation.equals(spec.operationId()))||(link!=null&&link.stage()!=R8Product.Stage.LINK))
            throw rejected("Native link capacity observation outside authorized worker or LINK occurrence");
        SamplePoint sample=current();
        if(!sample.sample().processIds().contains(workerPipe.pid())||actorLedger==null)throw blocked("Actual worker or native actor scope unavailable");
        R8ActorLedger.Snapshot actors=actorLedger.snapshot();
        if(actors.unresolved()||actors.knownLimitViolation()||actors.admissionsClosed())throw blocked("Actual native actor admissions unavailable");
        int processLimit=Math.min(actors.processLimit()-actors.processSpent()-actors.processHeld(),actors.childLimit()-actors.childSpent()-actors.childHeld());
        if(grant.host()==R8Product.Host.LINUX)processLimit=Math.min(processLimit,Integer.parseInt(String.valueOf(spec.control().get("compilerTaskLimit"))));
        if(processLimit<=0)throw new AicException("E_LIMIT","Actual native actor capacity unavailable");
        R8Budget.Allowance allowance=budget.allowance(R8Product.Stage.LINK);
        long cpu=allowance.cpuMs(),wall=Math.min(allowance.wallMs(),(workerDeadlineNanos-System.nanoTime())/1_000_000L);
        if(link!=null){
            long used=Math.subtractExact(groupMetrics(sample.sample(),"groupCpuNs").getOrDefault("COMPILER",0L),
                    groupMetrics(link.before().sample(),"groupCpuNs").getOrDefault("COMPILER",0L));
            cpu-=Math.addExact(used,999_999L)/1_000_000L;
            wall=Math.min(wall,allowance.wallMs()-Math.max(0L,(System.nanoTime()-link.before().received())/1_000_000L));
        }
        if(cpu<=0||wall<=0)throw new AicException("E_LIMIT","Actual LINK CPU or wall capacity exhausted");
        Path root=evidence.directory();grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,root,true);
        Map<String,Object> remaining=new LinkedHashMap<>();
        for(String field:List.of("stdout_bytes","stderr_bytes","io_bytes","total_artifact_bytes","filesystem_write_bytes"))
            remaining.put(field,Long.toString(budget.remaining(field)));
        Map<String,Object> mac=null;
        if(grant.host()==R8Product.Host.MACOS){
            if(!(spec.control().get("macHostIsolation") instanceof R8MacGuard.HostIsolation isolation))throw blocked("Actual approved Darwin isolation unavailable");
            mac=Json.obj("os_version",isolation.osVersion(),"sdk_identity",isolation.sdkIdentity(),"sandbox_sha256",isolation.sandboxSha256(),"actual_evidence_refs",isolation.actualEvidenceRefs());
        }
        R8GuardChannel.Ref retained=retainMetadata("native-link-capacity",Json.obj("schema","AIC.NativeLinkCapacity/1","identity",scope.identity(),
                "binding_ref",scope.workerBinding().wire(),"operation_id",operation,"scope_ref",requested.wire(),
                "root",root.toString(),"root_identity",R8Policy.stableDirectoryIdentity(root),"remaining",remaining,
                "wall_ms",Long.toString(wall),"cpu_ms",Long.toString(cpu),"rss_bytes",Long.toString(allowance.rssBytes()),
                "process_limit",Integer.toString(processLimit),"file_entries_available",Long.toString(budget.remainingFileEntries(grant.coveringRootIdentities(R8Policy.RootAccess.CREATE_PRIVATE,root,true))),"mac_isolation",mac));
        return ack(q,Json.obj("observation_ref",retained.wire()),retained);
    }
    private synchronized Reply observeNativeRunCapacity(R8GuardChannel.Request q,R8GuardChannel.Ref requested,
                                                        Map<String,Object> actual,long deadline){
        before(Math.min(deadline,workerDeadlineNanos));grant.require(R8Policy.Action.EXECUTE);grant.require(R8Policy.Action.WRITE_STAGING);
        if(grant.operation()!=R8Product.Operation.RUN)throw rejected("Native run capacity requires actual RUN authorization");
        R8GuardChannel.Scope scope=nativeAdmissionScope();
        same(scope.workerBinding(),ref(actual,"binding_ref"),"native run capacity binding");
        same(scope.identity(),actual.get("identity"),"native run capacity identity");
        String operation=text(actual,"operation_id");same(operation,q.body().get("operation_id"),"native run capacity operation");
        R8GuardChannel.Ref stageRef=ref(actual,"stage_ref");
        Map<String,Object> stage=metadata(stageRef,"DP19_Evidence.draft.schema.json","StageRecord");
        same(scope.identity(),stage.get("identity"),"native run stage identity");same(operation,stage.get("operation_id"),"native run stage operation");
        if(!"EXECUTE".equals(stage.get("stage"))||!"NOT_RUN".equals(stage.get("status"))||stages.containsKey(operation))
            throw rejected("Native run capacity must precede executable stage admission");
        SamplePoint sample=current();
        if(!sample.sample().processIds().contains(workerPipe.pid())||actorLedger==null)throw blocked("Actual worker or native actor scope unavailable");
        R8ActorLedger.Snapshot actors=actorLedger.snapshot();
        if(actors.unresolved()||actors.knownLimitViolation()||actors.admissionsClosed())throw blocked("Actual native actor admissions unavailable");
        int processLimit=Math.min(actors.processLimit()-actors.processSpent()-actors.processHeld(),actors.childLimit()-actors.childSpent()-actors.childHeld());
        R8Budget.Allowance allowance=budget.allowance(R8Product.Stage.EXECUTE);
        long wall=Math.min(allowance.wallMs(),Math.min(budget.remainingRunWallMs(),(workerDeadlineNanos-System.nanoTime())/1_000_000L));
        if(processLimit<=0||allowance.cpuMs()<=0||wall<=0)throw new AicException("E_LIMIT","Actual EXECUTE capacity exhausted");
        Path root=evidence.directory();grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,root,true);
        Map<String,Object> remaining=new LinkedHashMap<>();
        for(String field:List.of("stdout_bytes","stderr_bytes","io_bytes","total_artifact_bytes","filesystem_write_bytes"))remaining.put(field,Long.toString(budget.remaining(field)));
        Map<String,Object> mac=null;
        if(grant.host()==R8Product.Host.MACOS){
            if(!(spec.control().get("macHostIsolation") instanceof R8MacGuard.HostIsolation isolation))throw blocked("Actual approved Darwin isolation unavailable");
            mac=Json.obj("os_version",isolation.osVersion(),"sdk_identity",isolation.sdkIdentity(),"sandbox_sha256",isolation.sandboxSha256(),"actual_evidence_refs",isolation.actualEvidenceRefs());
        }
        R8GuardChannel.Ref retained=retainMetadata("native-run-capacity",Json.obj("schema","AIC.NativeRunCapacity/1","identity",scope.identity(),
                "binding_ref",scope.workerBinding().wire(),"operation_id",operation,"scope_ref",requested.wire(),"stage_ref",stageRef.wire(),
                "root",root.toString(),"root_identity",R8Policy.stableDirectoryIdentity(root),"remaining",remaining,
                "wall_ms",Long.toString(wall),"cpu_ms",Long.toString(allowance.cpuMs()),"rss_bytes",Long.toString(allowance.rssBytes()),
                "process_limit",Integer.toString(processLimit),"file_entries_available",Long.toString(budget.remainingFileEntries(grant.coveringRootIdentities(R8Policy.RootAccess.CREATE_PRIVATE,root,true))),"mac_isolation",mac));
        return ack(q,Json.obj("observation_ref",retained.wire()),retained);
    }
    private Reply workerDone(R8GuardChannel.Request q) {
        if(!imports.isEmpty()||!stages.isEmpty()||!broker.allSettled())
            throw blocked("Terminal worker has unresolved operations");
        try{acceptWorkerControlOutputs();acceptWorkerPayloadOutputs();}catch(RuntimeException failure){protectiveStop("Actual worker output receipt or storage settlement incomplete");throw failure;}
        workerTerminal=optionalRef(q.body().get("worker_terminal_payload_ref"));
        managedLedger=optionalRef(q.body().get("managed_ledger_ref"));
        if(workerTerminal==null)throw blocked("Actual worker terminal payload unavailable");
        verifyReference(workerTerminal,controller);
        if(managedLedger!=null)verifyReference(managedLedger,controller);
        workerTerminalStages=Json.array(q.body().get("terminal_stage_refs")).stream().map(R8GuardChannel.Ref::read).toList();
        for(R8GuardChannel.Ref r:workerTerminalStages)verifyReference(r,controller);
        R8GuardChannel.Ref receipt=retainMetadata("worker-terminal-observation",Json.obj("binding_ref",binding.wire(),
                "actual_worker_pid",Long.toString(workerPipe.pid()),"worker_generation",workerPipe.processGeneration(),
                "worker_terminal_payload_ref",known(workerTerminal),"managed_ledger_ref",q.body().get("managed_ledger_ref"),"terminal_stage_refs",q.body().get("terminal_stage_refs"),"observed_at",now()));
        return ack(q,Json.obj("worker_done_receipt_ref",receipt.wire()),receipt);
    }
    private Reply stop(R8GuardChannel.Request q,long deadline) {
        protectiveStop("Explicit protective stop");
        R8ExecutionGuard.Outcome result=monitor==null?null:await(terminal,deadline);
        R8GuardChannel.Ref stopRef=retainMetadata("guard-stop",result==null
                ?Json.obj("reason","Actual armed work stopped before observed start")
                :Json.obj("status",result.status().name(),"stop",result.stop()==null?unknown("Stop evidence absent"):result.stop().evidence()));
        boolean complete=result!=null&&result.stop()!=null&&result.stop().complete()&&result.stop().quiescent();
        return ack(q,q.sessionId(),Json.obj("stop_observation_ref",stopRef.wire()),
                complete?R8GuardChannel.Effect.COMPLETED:R8GuardChannel.Effect.UNKNOWN,stopRef);
    }
    private final Map<String,R8ExecutionGuard.Outcome> externalOutcomes=new ConcurrentHashMap<>();
    private final Set<String> requiredOperations=ConcurrentHashMap.newKeySet();
    private record ChildCompileGuard(R8EffectBroker.Lease lease,R8GuardChannel.Ref scopeRef,
                                     Set<String> fields,Set<R8Product.Stage> stages,String stageOperation,
                                     R8GuardEvidence.Admission admission,Probe probe,
                                     R8ProtectedNativeManagedPlan managed,
                                     List<Map<String,Object>> events){}
    private final Map<String,ChildCompileGuard> childCompileGuards=new ConcurrentHashMap<>();
    private final Map<String,Armed> childArmed=new ConcurrentHashMap<>();
    private final Map<String,R8GuardChannel.Ref> childBindings=new ConcurrentHashMap<>(),childMeasurements=new ConcurrentHashMap<>();
    private final Map<String,R8GuardEvidence.Final> childGuardFinals=new LinkedHashMap<>();
    private final Map<String,R8GuardChannel.Ref> nativeCompileTerminals=new ConcurrentHashMap<>(),nativeCompileSettlements=new ConcurrentHashMap<>();
    private final Map<String,R8GuardChannel.Ref> nativeStartupEndpoints=new ConcurrentHashMap<>();
    synchronized void recordNativeStartupEndpoint(R8EffectBroker.Lease lease,R8GuardChannel.Ref endpoint){
        ChildCompileGuard child=childCompileGuards.get(lease.plan.operationId());
        if(child==null||child.managed()==null||child.lease()!=lease||!childArmed.containsKey(lease.plan.operationId()))throw blocked("Actual native startup guard scope unavailable");
        verifyControllerNativeProof(endpoint);
        if(nativeStartupEndpoints.putIfAbsent(lease.plan.operationId(),endpoint)!=null)throw rejected("Repeated actual native startup endpoint");
    }
    synchronized void registerNativeCompileTerminal(R8EffectBroker.Lease lease,R8GuardChannel.Ref terminal){
        if(!childCompileGuards.containsKey(lease.plan.operationId()))return;
        verifyControllerNativeProof(terminal);
        if(nativeCompileTerminals.putIfAbsent(lease.plan.operationId(),terminal)!=null)throw rejected("Repeated native compile terminal observation");
    }
    private record NativeOutputReceipt(R8GuardChannel.Ref terminal,R8GuardedWriteReceipt write,R8EffectBroker.Lease lease){}
    private final Map<R8GuardChannel.Ref,NativeOutputReceipt> nativeOutputReceipts=new LinkedHashMap<>();

    synchronized void registerSettledNativeOutput(R8GuardChannel.Ref output,R8GuardChannel.Ref terminal,R8GuardedWriteReceipt receipt,R8EffectBroker.Lease lease){
        verifyReference(output,controller);verifyControllerNativeProof(terminal);
        Map<String,Object> actual=metadata(terminal,null,null);
        same("AIC.NativeProcessTerminal/1",actual.get("schema"),"Native output terminal schema");
        same(receipt.operationId(),actual.get("operation_id"),"Native output operation");
        same(receipt.leaseId(),actual.get("lease_id"),"Native output lease");
        same(lease.id,receipt.leaseId(),"Actual settled output lease occurrence");
        same(lease.plan.operationId(),receipt.operationId(),"Actual settled output process occurrence");
        same(receipt.finalFileSha256(),output.sha256(),"Native output retained SHA");
        same(receipt.finalFileBytes(),output.sizeBytes(),"Native output retained extent");
        same(receipt.path(),requireEntry(output).item().path(),"Native output retained path");
        if(nativeOutputReceipts.putIfAbsent(output,new NativeOutputReceipt(terminal,receipt,lease))!=null)
            throw rejected("Repeated actual settled native output");
    }

    /** Only the destination of a successful actual LINK action may become an immutable signing source. */
    synchronized void requireActualSignSource(R8GuardChannel.Ref original,R8Product.ArtifactKind kind){
        NativeOutputReceipt receipt=nativeOutputReceipts.get(original);
        if(receipt==null||receipt.lease().plan.operation()!=R8EffectBroker.Operation.LINK
                ||receipt.write().state()!=R8GuardedWriteReceipt.State.KNOWN_COMPLETE)
            throw blocked("Actual completed LINK image source unavailable for SIGN");
        Map<String,Object> terminal=metadata(receipt.terminal(),null,null),plan=readNativeAdmissionContent(receipt.lease().plan.payload());
        schema(R8NativeLinkCommand.SCHEMA,"LinkPlan",plan);
        same("AIC.LinkPlan/2",plan.get("schema"),"Signing source actual link plan");
        same(controller.identity(),plan.get("identity"),"Signing source actual run");
        same(kind.name(),plan.get("artifact_kind"),"Signing source actual artifact kind");
        same(grant.target().id,Json.object(plan.get("target_profile")).get("id"),"Signing source actual target");
        same(plan.get("destination_slot"),receipt.write().slotId(),"Actual unsigned linker destination slot");
        same("COMPLETED",terminal.get("effect"),"Actual unsigned linker termination effect");
        same("COMPLETE",terminal.get("guard_status"),"Actual unsigned linker guard result");
        same(true,terminal.get("started"),"Actual unsigned linker start observation");
        same("0",Objects.toString(terminal.get("observed_exit_code")),"Actual unsigned linker exit result");
        same(receipt.write().fileEntryIdentity(),R8Policy.stableFileIdentity(requireEntry(original).item().path()),"Actual unsigned linker image generation");
    }

    private synchronized ChildCompileGuard admitCompileTool(R8ExecutionGuard.Spec child,R8EffectBroker.Lease lease,
                                                              R8HostProviders.Launch launch,long deadline){
        boolean nativeChild=child.domain()==R8ExecutionGuard.Domain.NATIVE;
        if(!Set.of(R8Product.Operation.COMPILE,R8Product.Operation.RUN,R8Product.Operation.VERIFY).contains(grant.operation()))return null;
        if(nativeChild?!Set.of(R8EffectBroker.Operation.EXECUTE,R8EffectBroker.Operation.VERIFY).contains(lease.plan.operation())
                :!Set.of(R8EffectBroker.Operation.LINK,R8EffectBroker.Operation.SIGN).contains(lease.plan.operation()))
            throw rejected("Unexpected external operation for guarded execution domain");
        R8ProtectedNativeManagedPlan managed=nativeChild&&lease.reservation.managed() instanceof R8ProtectedNativeManagedPlan actual?actual:null;
        if(nativeChild&&managed==null)throw blocked("Actual protected native runtime admission unavailable");
        if(managed!=null){same(lease.plan,managed.actualGuardBinding().plan(),"Actual native managed plan");same(grant,managed.actualGuardBinding().grant(),"Actual native managed grant");verifyControllerNativeProof(managed.actualGuardBinding().actualControllerAdmission());}
        Map<String,Object> proposal=metadata(lease.plan.reservationPlan(),null,null);
        String stageOperation=text(proposal,"parent_stage_operation_id");
        Stage stage=stages.get(stageOperation);
        R8Product.Stage childStage=nativeChild?R8Product.Stage.EXECUTE:R8Product.Stage.LINK;
        if(stage==null||stage.stage()!=childStage)throw blocked("Actual external process lacks active "+childStage+" stage");
        Set<R8Product.Stage> childStages=Set.of(childStage);
        Set<String> fields=new HashSet<>(Set.of("id","version","approval_ref","allowed_ops","filesystem_roots","authorization_expiry",
                "process_tree_limit","child_count","aggregate_stage_budgets",
                "per_stage_cpu","per_stage_memory","per_stage_wall","artifact_bytes","total_artifact_bytes",
                "filesystem_write_bytes","total_file_count","per_path_file_count","stdout_bytes","stderr_bytes","io_bytes"));
        fields.addAll(lease.reservation.counters().keySet());
        if(nativeChild){fields.addAll(Set.of("native_cpu_time","native_memory","native_wall_time","native_heap","native_stack_depth","native_steps","native_threads"));fields.addAll(managed.cumulativeFields());}
        else fields.addAll(Set.of("compile_cpu_time","compile_peak_memory","compile_wall_time"));
        Map<String,Object> parent=metadata(binding,GUARD,"GuardBinding"),parentPlan=metadata(measurement,GUARD,"MeasurementPlan");
        Map<String,Map<String,Object>> parentProofs=new LinkedHashMap<>();
        for(Object value:Json.array(parent.get("control_proofs"))){Map<String,Object> proof=Json.object(value);parentProofs.put(text(proof,"control_id"),proof);}
        ContentRef nativeProgram=nativeChild?ContentRef.read(readNativeAdmissionContent(lease.plan.payload()).get("executable_or_loader_ref")):null;
        R8GuardChannel.Ref executable=nativeChild?new R8GuardChannel.Ref(nativeProgram.artifactId(),nativeProgram.sha256(),nativeProgram.sizeBytes(),nativeProgram.mediaType(),nativeProgram.location()):entries.entrySet().stream().filter(e->!e.getValue().metadata()&&e.getKey().sha256().equals(launch.executable().sha256())&&e.getKey().sizeBytes()==launch.executable().sizeBytes())
                .map(Map.Entry::getKey).findFirst()
                .orElseThrow(()->blocked("Actual approved native tool binary occurrence unavailable"));
        verifyReference(executable,controller);
        same(launch.executable().sha256(),executable.sha256(),"Actual native process digest");same(launch.executable().sizeBytes(),executable.sizeBytes(),"Actual native process extent");
        R8GuardChannel.Ref admitted=retainMetadata("native-compile-tool-admission",Json.obj("kind","ACTUAL_NATIVE_COMPILE_TOOL_ADMISSION","identity",controller.identity(),
                "operation_id",child.operationId(),"parent_stage_operation_id",stageOperation,"action_ref",lease.plan.ref().wire(),
                "lease",broker.leaseWire(lease),"executable_ref",executable.wire(),"tool_path",launch.executionPath().toString(),
                "argv",child.argv(),"working_directory",child.workingDirectory().toString(),"wall_ms",child.wallMs(),"cpu_ms",child.cpuMs(),
                "rss_bytes",child.rssBytes(),"process_limit",child.processLimit(),"domain",child.domain().name(),"actual_parent_binding_ref",binding.wire(),
                "actual_managed_admission_ref",managed==null?na("Compiler tool"):R8GuardChannel.known(managed.actualGuardBinding().actualControllerAdmission().wire()),"observed_at",now()));
        List<R8GuardEvidence.ControlRequirement> controls=R8ControlInventory.from(grant).bindScope(child.operationId(),fields,childStages,d->{
            if(managed!=null&&Set.of("native_heap","native_stack_depth","native_steps","native_threads").contains(d.field())){
                R8GuardChannel.Ref nativeAdmission=managed.actualGuardBinding().actualControllerAdmission();
                R8GuardChannel.Ref configuration=retainMetadata("actual-native-managed-control",Json.obj("kind","ACTUAL_NATIVE_MANAGED_CONTROL","operation_id",child.operationId(),
                        "control_id",d.id(),"limit",Long.toString(d.limit()),"actual_native_admission_ref",nativeAdmission.wire(),"action_ref",lease.plan.ref().wire()));
                return new R8GuardEvidence.ActualControl(child.operationId()+"/"+d.id(),configuration,admitted,null,nativeAdmission,List.of(configuration,admitted,nativeAdmission,lease.plan.ref()),
                        "Protected native managed admission verified against the exact resource contract and effect lease.");
            }
            Map<String,Object> proof=parentProofs.get(d.id());
            if(proof==null||!"ESTABLISHED".equals(proof.get("proof_state")))throw blocked("Actual shared compiler control unavailable for tool: "+d.id());
            R8GuardChannel.Ref parentConfiguration=optionalRef(proof.get("configuration_readback_ref"));
            verifyReference(parentConfiguration,controller);
            R8GuardChannel.Ref configuration=retainMetadata("native-compile-tool-control",Json.obj("kind","ACTUAL_SHARED_COMPILE_TOOL_CONTROL",
                    "operation_id",child.operationId(),"control_id",d.id(),"limit",Long.toString(d.limit()),"actual_parent_control_ref",parentConfiguration.wire(),"actual_tool_admission_ref",admitted.wire()));
            return new R8GuardEvidence.ActualControl(child.operationId()+"/"+d.id(),configuration,optionalRef(proof.get("domain_membership_ref")),
                    optionalRef(proof.get("hard_bound_ref")),admitted,List.of(configuration,parentConfiguration,admitted,lease.plan.ref()),
                    "Shared admitted compiler controls and actual child effect reservation apply to this measured LINK tool.");
        });
        Set<String> ids=Set.copyOf(controls.stream().map(R8GuardEvidence.ControlRequirement::id).toList());
        if(!new HashSet<>(lease.plan.requiredControls()).containsAll(ids))throw blocked("Actual tool action omitted required LINK control population");
        Map<String,Object> meterMap=Json.object(parent.get("meter_map_ref")),runtimeSource=Json.object(parent.get("runtime_ref"));
        if(managed!=null){
            var actualSources=R8NativeStartupSources.read(managed.actualGuardBinding(),this,()->before(deadline));
            var charges=actualSources.modules().stream().map(module->Json.obj("module",module.module().wire(),"actual_charge_map_ref",module.inputs().get("charge_map_ref").wire(),
                    "actual_legal_ir_ref",module.legal().wire(),"actual_runtime_profile_ref",module.inputs().get("runtime_profile_ref").wire())).toList();
            R8GuardChannel.Ref actualMeter=retainMetadata("actual-native-operation-meter-map",Json.obj("kind","ACTUAL_NATIVE_OPERATION_METER_MAP","identity",controller.identity(),
                    "operation_id",child.operationId(),"actual_native_admission_ref",managed.actualGuardBinding().actualControllerAdmission().wire(),"actual_semantic_catalog_ref",actualSources.catalog().wire(),"actual_modules",charges));
            meterMap=R8GuardChannel.known(actualMeter.wire());runtimeSource=R8GuardChannel.known(actualSources.registry().wire());
        }
        R8GuardEvidence.BindingInputs inputs=new R8GuardEvidence.BindingInputs(executable,ref(parent,"compiler_jar_ref"),ref(parent,"target_profile_ref"),
                ref(parent,"owner_approval_ref"),ref(parent,"privilege_scope_ref"),optionalRef(parent.get("guard_binary_ref")),providerIdentity,
                ref(parentPlan,"actual_host_control_ref"),ref(parentPlan,"stop_capability_ref"),admitted,admitted,
                meterMap,runtimeSource,text(parent,"actual_os_build"),text(parent,"architecture"),text(parent,"attempt_id"));
        R8GuardEvidence.Admission actual=new R8GuardEvidence.Admission(provider,grant,controller,inputs,controls,this::retainMetadata,this::protectiveStop,null);
        Probe probe=actual.probe(child,ids,deadline);
        ChildCompileGuard result=new ChildCompileGuard(lease,admitted,fields,childStages,stageOperation,actual,probe,managed,new ArrayList<>());
        if(childCompileGuards.putIfAbsent(child.operationId(),result)!=null)throw rejected("Repeated child compiler guard scope");
        return result;
    }

    private void childEvent(ChildCompileGuard child,Map<String,Object> armed,String kind,List<R8GuardChannel.Ref> refs,String observationTime){
        Map<String,Object> bound=childArmed.get(child.lease().plan.operationId()).binding();
        Map<String,Object> event=Json.obj("event_seq",Long.toString(child.events().size()+1L),"binding_id",bound.get("binding_id"),
                "actor_identity",R8GuardChannel.known(child.lease().plan.actorId()),"domain_identity",R8GuardChannel.known(R8GuardEvidence.domainIdentity(armed)),
                "observed_at",R8GuardChannel.known(observationTime),"event_kind",kind,"evidence_refs",refs.stream().map(R8GuardChannel.Ref::wire).toList(),"state","PASS","reason","Actual guarded native compile tool observation");
        schema(GUARD,"AdmissionEvent",event);child.events().add(event);
    }
    synchronized void admitAdditionalOperation(R8ExecutionGuard.Spec child) {
        same(spec.runId(),child.runId(),"child run");if(finalResource!=null||!requiredOperations.add(child.operationId()))
            throw rejected("Repeated/closed additional operation");
    }
    R8ExecutionGuard.MonitorControl additionalMonitorControl(R8ExecutionGuard.Spec child){return additionalMonitorControl(child,null,null,Long.MAX_VALUE);}
    R8ExecutionGuard.MonitorControl additionalMonitorControl(R8ExecutionGuard.Spec child,R8EffectBroker.Lease lease,R8HostProviders.Launch launch,long deadline){
        ChildCompileGuard compile=lease==null?null:admitCompileTool(child,lease,launch,deadline);
        admitAdditionalOperation(child);
        return new R8ExecutionGuard.MonitorControl(){
            private Map<String,Object> armedEvidence;
            @Override public void armedForRelease(R8ExecutionGuard.Pending pending){
                if(compile==null)return;
                armedEvidence=pending.evidence();Armed actual=compile.admission().arm(child,pending,Map.of(),deadline);
                R8GuardChannel.Ref childMeasurement=optionalRef(actual.binding().get("measurement_plan_ref"));
                R8GuardChannel.Ref childBinding=retainMetadata("native-compile-tool-guard-binding",actual.binding());
                childArmed.put(child.operationId(),actual);childBindings.put(child.operationId(),childBinding);childMeasurements.put(child.operationId(),childMeasurement);
                childEvent(compile,armedEvidence,"VERIFY_IDENTITY",List.of(compile.scopeRef(),ref(actual.binding(),"executable_ref")),now());
                childEvent(compile,armedEvidence,"AUTHORIZE",List.of(compile.scopeRef(),compile.lease().plan.ref()),now());
                childEvent(compile,armedEvidence,"CONTROL_READBACK",List.of(childMeasurement,retainMetadata("native-compile-tool-armed-readback",armedEvidence)),now());
                childEvent(compile,armedEvidence,"ARM",List.of(childBinding,childMeasurement),now());
            }
            @Override public void started(R8ExecutionGuard.Sample firstSample){
                if(compile!=null){
                    if(compile.managed()!=null){R8GuardChannel.Ref endpoint=nativeStartupEndpoints.get(child.operationId());if(endpoint==null)throw blocked("Actual native start endpoint unavailable");childEvent(compile,armedEvidence,"START_OBSERVED",List.of(retainSample(firstSample),endpoint),now());}
                    else childEvent(compile,armedEvidence,"START_OBSERVED",List.of(retainSample(firstSample)),now());
                }
            }
            @Override public void observed(R8ExecutionGuard.Sample sample){
                StageContext c=stageContext;
                stageSamples.add(new StageSample(sample,c==null?null:c.stageId(),c==null?Map.of():c.baselineCpuNs(),c==null?null:c.baselineSample()));
                if(stageSamples.size()>=budget.profile().cap("record_count"))stopRequested=true;
            }
            @Override public boolean stopRequested(){return stopRequested;}
        };
    }
    synchronized void observeAdditionalOperation(R8ExecutionGuard.Outcome outcome){
        same(spec.runId(),outcome.runId(),"child outcome run");
        if(!requiredOperations.contains(outcome.operationId())||externalOutcomes.putIfAbsent(outcome.operationId(),outcome)!=null)
            throw rejected("Unadmitted or repeated child outcome");
    }
    synchronized void retainTerminalWitness(R8GuardChannel.Ref actualLifecycle,List<Map<String,Object>> actualEvents,
                                            Map<String,Object> actualTrap) {
        if(finalResource!=null||actorLifecycle!=null)throw rejected("Terminal witness already fixed");
        verifyReference(actualLifecycle,controller);
        for(Map<String,Object> event:actualEvents){
            schema(GUARD,"AdmissionEvent",event);Map<String,Object> exact=new LinkedHashMap<>(event);
            exact.put("event_seq",Long.toString(++admissionSequence));admissionEvents.add(Map.copyOf(exact));
        }
        actorLifecycle=actualLifecycle;firstTrap=Map.copyOf(actualTrap);
    }
    private synchronized void admissionEvent(String kind,List<R8GuardChannel.Ref> evidenceRefs,String actor,String reason,boolean actual){
        Map<String,Object> b=metadata(binding,GUARD,"GuardBinding");
        Map<String,Object> event=Json.obj("event_seq",Long.toString(++admissionSequence),"binding_id",b.get("binding_id"),
                "actor_identity",actor==null?na("Control plane"):R8GuardChannel.known(actor),
                "domain_identity",R8GuardChannel.known(R8GuardEvidence.domainIdentity(pending.evidence())),"observed_at",R8GuardChannel.known(now()),
                "event_kind",kind,"evidence_refs",evidenceRefs.stream().map(R8GuardChannel.Ref::wire).toList(),
                "state",actual?"PASS":"UNKNOWN","reason",reason);
        schema(GUARD,"AdmissionEvent",event);admissionEvents.add(Map.copyOf(event));
    }
    /** First denial comes from the accepted native settlement's independently retained ring and gate winner. */
    private record NativeTrap(String operation,R8GuardChannel.Ref source,long detected,Map<String,Object> event){
        Map<String,Object> forBinding(Map<String,Object> binding){Map<String,Object> actual=new LinkedHashMap<>(event);actual.put("binding_id",binding.get("binding_id"));R8Schema.ofAsset(GUARD).validate("StepChargeEvent",actual);return R8GuardChannel.known(actual);}
    }
    private NativeTrap nativeTrap(String operation,ChildCompileGuard child,R8ProtectedNativeManagedPlan.TerminalProof terminal){
        if(!terminal.gateClosed())return null;
        Map<String,Object> steps=readNativeAdmissionContent(terminal.stepEvidence());Map<String,Object> stepLease=Json.object(steps.get("lease"));
        same(terminal.snapshot().wire(),steps.get("after_snapshot_ref"),"First denial step receipt snapshot");same(operation,stepLease.get("operation_id"),"First denial operation");same(terminal.leaseId(),stepLease.get("lease_id"),"First denial lease");
        R8GuardChannel.Ref outcomeRef=R8GuardChannel.Ref.read(steps.get("actual_outcome_terminal_ref"));verifyControllerNativeProof(outcomeRef);Map<String,Object> outcome=readNativeAdmissionContent(outcomeRef);
        same("ACTUAL_LINUX_NATIVE_OUTCOME_TERMINAL",outcome.get("kind"),"Actual first denial outcome kind");same(controller.identity(),outcome.get("identity"),"Actual first denial run identity");same(operation,outcome.get("operation_id"),"Actual first denial outcome operation");same(terminal.leaseId(),outcome.get("lease_id"),"Actual first denial outcome lease");same(true,outcome.get("actual_complete_prefix"),"Actual first denial terminal outcome prefix");same(Long.toString(terminal.admittedSteps()),outcome.get("actual_admitted_steps"),"First denial actual admitted steps");same(Long.toString(terminal.remainingSteps()),outcome.get("actual_remaining_steps"),"First denial actual remaining steps");same(terminal.resourceDenial(),outcome.get("actual_managed_resource_denial"),"First denial resource classification");
        R8GuardChannel.Ref source=R8GuardChannel.Ref.read(outcome.get("actual_first_denial_source_ref"));verifyControllerNativeProof(source);Map<String,Object> actual=readNativeAdmissionContent(source);
        same("ACTUAL_LINUX_NATIVE_FIRST_DENIAL_SOURCE",actual.get("kind"),"Actual first denial source kind");same(controller.identity(),actual.get("identity"),"Actual first denial source run");same(operation,actual.get("operation_id"),"Actual first denial source operation");same(terminal.leaseId(),actual.get("lease_id"),"Actual first denial source lease");same(outcome.get("actual_root_birth_ref"),actual.get("actual_root_birth_ref"),"Actual first denial root generation");same(outcome.get("actual_retention_ref"),actual.get("actual_retention_ref"),"Actual first denial retained outcome population");same(outcome.get("actual_first_denial_cell_ref"),actual.get("actual_denial_cell_ref"),"Actual first denial winning cell");same(outcome.get("actual_first_denied_row_ref"),actual.get("actual_denied_row_ref"),"Actual first denied outcome row");same(terminal.denialWinner(),actual.get("actual_denial_winner"),"Actual terminal gate denial winner");same(outcome.get("actual_step_gate_word"),actual.get("actual_gate_word"),"Actual winning denial gate word");same(terminal.resourceDenial(),actual.get("actual_denial_resource"),"Actual first denial source classification");same("CLOCK_BOOTTIME",actual.get("actual_clock"),"Actual first denial clock");same(outcome.get("actual_first_denial_detected_mono_ns"),actual.get("actual_detected_mono_ns"),"Actual first denial detection time");
        for(String key:List.of("actual_denial_cell_ref","actual_denied_row_ref","actual_retention_ref"))verifyControllerNativeProof(R8GuardChannel.Ref.read(actual.get(key)));
        long detected=R8Budget.unsigned(actual.get("actual_detected_mono_ns"));String reason=R8NativeSidecars.enumValue("ENUM_GATE_REASON",java.math.BigInteger.valueOf(terminal.gateReason()));same(reason,actual.get("actual_gate_reason"),"Actual first denial reason");
        same(Long.toString(terminal.remainingSteps()),actual.get("actual_remaining_before"),"Actual denied step remaining before");same(Long.toString(terminal.remainingSteps()),actual.get("actual_remaining_after"),"Actual denied step remaining after");same("0",actual.get("actual_admission_ordinal"),"A denied semantic occurrence was never admitted");
        Map<String,Object> event=Json.obj("binding_id",childArmed.get(operation).binding().get("binding_id"),"site_id",actual.get("actual_site_id"),"actor_id",actual.get("actual_actor_id"),"global_admission_seq",actual.get("actual_admission_ordinal"),"thread_order_seq",actual.get("actual_thread_order_seq"),"remaining_before",actual.get("actual_remaining_before"),"remaining_after",actual.get("actual_remaining_after"),"edge_id",actual.get("actual_edge_id"),"state",terminal.resourceDenial()?"DENIED_RESOURCE_TRAP":"DENIED_GATE_CLOSED","trap_reason",R8GuardChannel.known(reason),"effect_observation_ref",R8GuardChannel.known(source.wire()));
        schema(GUARD,"StepChargeEvent",event);return new NativeTrap(operation,source,detected,event);
    }
    private Reply finalizeWorker(R8GuardChannel.Request q,long deadline) {
        if(finalResource!=null||monitor==null)throw blocked("Guard terminal observation unavailable");
        R8ExecutionGuard.Outcome result=await(terminal,deadline);
        if(result.stop()!=null&&result.stop().complete()&&result.stop().quiescent()){
            for(WorkerSlot unused:workerSlots.values())if(!evidence.cancelUncreatedWorkerSlot(unused.reservation()))stopRequested=true;workerSlots.clear();
            for(WorkerPayloadSlot unused:workerPayloadSlots.values())if(!evidence.cancelUncreatedPayload(unused.payload(),unused.receipt()))stopRequested=true;
            workerPayloadSlots.clear();
        }else if(!workerPayloadSlots.isEmpty()||!workerSlots.isEmpty()){
            for(WorkerPayloadSlot unused:workerPayloadSlots.values())evidence.retainUnresolvedPayload(unused.payload(),unused.receipt());
            for(WorkerSlot unused:workerSlots.values())evidence.retainUnresolvedWorkerSlot(unused.reservation());
            workerPayloadSlots.clear();workerSlots.clear();stopRequested=true;
        }
        holdOutstandingNativeReceiptSlots();
        R8GuardChannel.Ref declared=optionalRef(q.body().get("worker_terminal_payload_ref"));
        if(workerTerminal!=null)same(workerTerminal,declared,"terminal worker payload");
        if(managedLedger!=null)same(managedLedger,optionalRef(q.body().get("managed_ledger_ref")),"managed ledger");
        admission.settleWorkerStreams(result);
        List<R8ExecutionGuard.Outcome> all=new ArrayList<>(externalOutcomes.values());all.add(result);
        Map<String,R8ProtectedNativeManagedPlan.TerminalProof> nativeManaged=new LinkedHashMap<>();
        Map<String,NativeTrap> nativeTraps=new LinkedHashMap<>();
        Set<String> nativeStarts=new HashSet<>();
        boolean managedDenial=false;
        for(R8ExecutionGuard.Outcome outcome:all){
            if(!outcome.started()||outcome.domain()!=R8ExecutionGuard.Domain.NATIVE)continue;
            nativeStarts.add(outcome.operationId());
            ChildCompileGuard child=childCompileGuards.get(outcome.operationId());
            if(child==null||child.managed()==null||!nativeStartupEndpoints.containsKey(outcome.operationId()))continue;
            try{
                R8ProtectedNativeManagedPlan.TerminalProof proof=child.managed().terminalProof(child.lease());
                for(R8GuardChannel.Ref source:List.of(proof.settlement(),proof.snapshot(),proof.stepEvidence()))verifyControllerNativeProof(source);
                managedDenial|=proof.resourceDenial();
                if(!proof.liveLeaseResourcesRemain()){
                    nativeManaged.put(outcome.operationId(),proof);
                    NativeTrap trap=nativeTrap(outcome.operationId(),child,proof);if(trap!=null)nativeTraps.put(outcome.operationId(),trap);
                }
            }catch(RuntimeException incomplete){/* Missing verified settlement keeps native finalization ineligible. */}
        }
        NativeTrap runTrap=null;
        if(nativeManaged.values().stream().filter(R8ProtectedNativeManagedPlan.TerminalProof::gateClosed).count()==nativeTraps.size()&&!nativeTraps.isEmpty()){
            runTrap=nativeTraps.values().stream().min(Comparator.comparingLong(NativeTrap::detected)).orElseThrow();firstTrap=runTrap.forBinding(metadata(binding,GUARD,"GuardBinding"));
        }
        if(managedLedger==null&&!nativeStarts.isEmpty()&&nativeManaged.keySet().equals(nativeStarts)&&workerTerminal!=null&&broker.allSettled()&&budget.evidenceComplete()){
            managedLedger=retainMetadata("actual-run-managed-ledger",Json.obj("kind","ACTUAL_RUN_MANAGED_LEDGER","identity",controller.identity(),
                    "worker_terminal_ref",workerTerminal.wire(),"budget",budget.snapshot(),"effects",broker.snapshot(),
                    "native_operations",nativeManaged.entrySet().stream().map(e->Json.obj("operation_id",e.getKey(),"startup_endpoint_ref",nativeStartupEndpoints.get(e.getKey()).wire(),"protected_terminal",e.getValue().wire())).toList()));
            if(nativeManaged.values().stream().noneMatch(R8ProtectedNativeManagedPlan.TerminalProof::gateClosed))firstTrap=na("Every actual native operation has a verified open terminal step gate");
        }
        if(managedLedger==null&&Set.of(R8Product.Operation.COMPILE,R8Product.Operation.RUN).contains(grant.operation())&&workerTerminal!=null
                &&all.stream().noneMatch(o->o.domain()==R8ExecutionGuard.Domain.NATIVE)
                &&broker.allSettled()&&budget.evidenceComplete()){
            // The direct compiler has no native managed heap, stack or step
            // effects. Its actual shared compiler-resource and broker ledger
            // is settled by this supervisor, not a synthetic worker counter.
            managedLedger=retainMetadata("direct-compile-managed-ledger",Json.obj("kind","ACTUAL_COMPILE_MANAGED_LEDGER",
                    "identity",controller.identity(),"worker_terminal_ref",workerTerminal.wire(),"budget",budget.snapshot(),
                    "effects",broker.snapshot(),"native_managed_scope",na("No actual native execution occurred")));
        }
        Set<String> expected=new HashSet<>(requiredOperations);expected.add(spec.operationId());
        publicationProof=R8ExecutionGuard.publicationProof(provider,spec.runId(),expected,all,
                budget.profile().aggregate("cpu_ms"),budget.profile().aggregate("memory_bytes"));
        if(actorLifecycle==null)
            actorLifecycle=R8GuardEvidence.actorLifecycleFromWhole(this::retainMetadata,publicationProof.wholeRun());
        ActorLedgerEvidence actors=retainActorLedger(all);
        if(result.stop()!=null&&result.stop().complete()&&result.stop().quiescent())
            admissionEvent("TERM_OBSERVED",List.of(retainMetadata("guard-worker-actual-stop",result.stop().evidence())),
                    workerPipe==null?null:Long.toString(workerPipe.pid())+"/"+workerPipe.processGeneration(),"Actual guarded worker and descendants terminated",true);
        boolean completeChildGuards=true;
        for(var entry:childCompileGuards.entrySet()){
            String operation=entry.getKey();ChildCompileGuard child=entry.getValue();R8ExecutionGuard.Outcome outcome=externalOutcomes.get(operation);
            R8GuardChannel.Ref terminalRef=nativeCompileTerminals.get(operation),settlement=nativeCompileSettlements.get(operation);
            try{
                if(outcome==null||!outcome.started()||terminalRef==null||settlement==null||childArmed.get(operation)==null)throw blocked("Actual native compile guard terminal missing");
                Map<String,Object> term=metadata(terminalRef,null,null),settled=metadata(settlement,null,null);
                same(operation,term.get("operation_id"),"Native terminal operation");same(operation,settled.get("operation_id"),"Native settlement operation");
                same(child.lease().id,term.get("lease_id"),"Native terminal lease");same(child.lease().id,settled.get("lease_id"),"Native settled lease");
                R8ProtectedNativeManagedPlan.TerminalProof childManaged=nativeManaged.get(operation);NativeTrap trap=nativeTraps.get(operation);
                boolean knownManagedDenial=childManaged!=null&&childManaged.resourceDenial()&&trap!=null&&"LIMIT_EXCEEDED".equals(term.get("guard_status"))&&"PARTIAL".equals(term.get("effect"));
                String terminalEffect=knownManagedDenial?"PARTIAL":"COMPLETED";
                if(!terminalEffect.equals(term.get("effect"))||!(knownManagedDenial?"LIMIT_EXCEEDED":"COMPLETE").equals(term.get("guard_status"))||!"SETTLED".equals(settled.get("state"))
                        ||!Boolean.FALSE.equals(settled.get("unknown"))||(!knownManagedDenial&&!Boolean.FALSE.equals(settled.get("known_violation")))
                        ||!R8GuardChannel.known(terminalEffect).equals(settled.get("terminal_effect"))||!R8GuardChannel.known(true).equals(settled.get("unused_reservation_proved")))
                    throw blocked("Actual native compile terminal effect or settlement incomplete");
                childEvent(child,Json.object(outcome.evidence().get("armed")),"TERM_OBSERVED",List.of(terminalRef,settlement),text(term,"observed_end_at"));
                Set<R8ExecutionGuard.Sample> actualSamples=Collections.newSetFromMap(new IdentityHashMap<>());actualSamples.addAll(outcome.samples());
                List<StageSample> selected=actualStageSamples().stream().filter(sample->actualSamples.contains(sample.sample())).toList();
                if(child.managed()!=null&&childManaged==null)throw blocked("Actual protected native terminal receipt missing");
                Map<String,Object> childTrap=child.managed()==null?na("Compiler tool has no native semantic trap"):
                        childManaged.gateClosed()?trap==null?unknown("Actual closed native step gate requires binding-specific denial evidence"):trap.forBinding(childArmed.get(operation).binding()):na("Actual native terminal step gate is open");
                R8GuardEvidence.Final segment=R8GuardEvidence.finish(this::retainMetadata,childArmed.get(operation).binding(),childBindings.get(operation),childMeasurements.get(operation),
                        budget,broker,selected,List.of(outcome),publicationProof,terminalRef,managedLedger,actorLifecycle,actors.reference(),actors.complete(),actors.violation(),
                        child.events(),childTrap,stopRequested,childManaged!=null&&childManaged.resourceDenial(),trap==null?null:trap.operation(),trap==null?-1:trap.detected());
                childGuardFinals.put(operation,segment);completeChildGuards&=segment.complete();
            }catch(RuntimeException incomplete){completeChildGuards=false;}
        }
        if(!childGuardFinals.keySet().equals(requiredOperations)||!nativeManaged.keySet().equals(nativeStarts))completeChildGuards=false;
        R8GuardEvidence.Final actual=R8GuardEvidence.finish(this::retainMetadata,metadata(binding,GUARD,"GuardBinding"),
                binding,measurement,budget,broker,actualStageSamples(),all,publicationProof,workerTerminal,managedLedger,
                actorLifecycle,actors.reference(),actors.complete()&&completeChildGuards,actors.violation(),admissionEvents,firstTrap,stopRequested,managedDenial,runTrap==null?null:runTrap.operation(),runTrap==null?-1:runTrap.detected());
        finalResource=actual.resourceRef();finalGuardObservation=actual.observationRef();finalEligible=actual.eligible()&&childGuardFinals.values().stream().allMatch(R8GuardEvidence.Final::eligible);
        if(finalEligible)evidence.retireSharedAccess(publicationProof);
        return ack(q,Json.obj("execution_guard_observation_ref",actual.observationRef().wire(),"final_resource_evidence_ref",finalResource.wire()),finalResource);
    }

    private record ActorLedgerEvidence(R8GuardChannel.Ref reference,boolean complete,boolean violation) {}

    private ActorLedgerEvidence retainActorLedger(List<R8ExecutionGuard.Outcome> outcomes) {
        if(actorLedger==null)return new ActorLedgerEvidence(null,false,false);
        actorLedger.closeAdmissions();R8ActorLedger.Snapshot actual=actorLedger.snapshot();
        boolean complete=actual.allWorkloadTerminal()&&!actual.unresolved()&&!actual.nativeDelegated()
                &&actual.processHeld()==0&&actual.childHeld()==0;
        List<Map<String,Object>> rows=new ArrayList<>();Set<Long> observedPids=new HashSet<>();Set<String> observedOperations=new HashSet<>();
        boolean exactWorker=false;
        for(R8ActorLedger.ActorView view:actual.actors()){
            R8ActorLedger.ActorRecord actor=view.actor();R8ActorLedger.LaunchIntent intent=actor.admission().intent();
            R8ActorLedger.Identity identity=actor.birth().identity();observedPids.add(identity.pid());observedOperations.add(intent.operationId());
            if(workerPipe!=null&&identity.pid()==workerPipe.pid()&&identity.generation().equals(workerPipe.processGeneration())
                    &&intent.role()==R8ActorLedger.Role.WORKER&&view.state()==R8ActorLedger.State.RETIRED)exactWorker=true;
            complete&=registeredActual(actor.priorAdmission())&&registeredActual(actor.birth().observation());
            if(actor.terminal()!=null)complete&=registeredActual(actor.terminal().observation());
            rows.add(Json.obj("admission_id",Long.toString(actor.admission().reservationId()),"operation_id",intent.operationId(),
                    "domain",intent.domain().name(),"role",intent.role().name(),"charge",intent.charge().name(),
                    "pid",Long.toString(identity.pid()),"generation",identity.generation(),"state",view.state().name(),
                    "physical_parent_pid",Long.toString(actor.birth().actualPhysicalParent().pid()),
                    "physical_parent_generation",actor.birth().actualPhysicalParent().generation(),
                    "prior_admission_ref",actor.priorAdmission().wire(),"birth_ref",actor.birth().observation().wire(),
                    "terminal_ref",actor.terminal()==null?unknown("Actual actor remains unsettled"):known(actor.terminal().observation())));
        }
        for(R8GuardChannel.Ref ref:actual.retainedHistory())complete&=registeredActual(ref);
        for(R8ExecutionGuard.Outcome outcome:outcomes)if(outcome.started()){
            complete&=observedOperations.contains(outcome.operationId());
            for(R8ExecutionGuard.Sample sample:outcome.samples())complete&=observedPids.containsAll(sample.processIds());
        }
        complete&=exactWorker;
        R8GuardChannel.Ref record=retainMetadata("guard-common-actor-ledger",Json.obj("schema","AIC.RunActorLedger/1",
                "run_id",actual.runId(),"process_limit",actual.processLimit(),"child_limit",actual.childLimit(),
                "process_spent",actual.processSpent(),"child_spent",actual.childSpent(),"process_held",actual.processHeld(),
                "child_held",actual.childHeld(),"actors",rows,"history_refs",actual.retainedHistory().stream().map(R8GuardChannel.Ref::wire).toList(),
                "native_delegated",actual.nativeDelegated(),"all_workload_terminal",actual.allWorkloadTerminal(),
                "all_actors_terminal",actual.allActorsTerminal(),"unresolved",actual.unresolved(),
                "known_limit_violation",actual.knownLimitViolation(),"complete",complete));
        return new ActorLedgerEvidence(record,complete,actual.knownLimitViolation());
    }

    private boolean registeredActual(R8GuardChannel.Ref ref){
        try{verifyReference(ref,controller);return true;}catch(RuntimeException unavailable){return false;}
    }

    private static List<ContentRef> contentRefs(Object raw){return Json.array(raw).stream().map(ContentRef::read).toList();}
    private R8GuardChannel.Ref ordinarySource(String artifactId){
        List<R8GuardChannel.Ref> matches=entries.keySet().stream().filter(ref->ref.artifactId().equals(artifactId)).toList();
        if(matches.size()!=1)throw blocked("Actual ordinary source occurrence missing or ambiguous: "+artifactId);
        R8GuardChannel.Ref ref=matches.get(0);verifyReference(ref,controller);return ref;
    }
    /** Verify the independently retained, settled physical tool occurrences
     * named by the worker's typed LINK plan and its terminal stage output. */
    private String requireNativeToolOccurrence(R8EvidenceStore store,ContentRef terminal,ContentRef result,ContentRef requiredOutput){
        R8GuardChannel.Ref terminalRef=store.guardRef(terminal),resultRef=store.guardRef(result);
        verifyControllerNativeProof(terminalRef);verifyControllerNativeProof(resultRef);
        Map<String,Object> actual=store.readJson(terminal),outputs=store.readJson(result);
        String operation=text(actual,"operation_id");
        same(nativeCompileTerminals.get(operation),terminalRef,"Exact actual native tool terminal");
        same("AIC.NativeProcessResult/1",outputs.get("schema"),"Actual tool result schema");
        same(terminalRef.wire(),outputs.get("terminal_ref"),"Actual tool result terminal");
        same(actual.get("lease_id"),outputs.get("lease_id"),"Actual tool result lease");
        if(!nativeCompileSettlements.containsKey(operation)||!childGuardFinals.containsKey(operation)||!childGuardFinals.get(operation).eligible())
            throw blocked("Actual native tool settlement or independent resource proof unavailable");
        Set<R8GuardChannel.Ref> observed=new HashSet<>();
        for(Object value:Json.array(outputs.get("outputs"))){
            Map<String,Object> output=Json.object(value);R8GuardChannel.Ref retained=ref(output,"ref");NativeOutputReceipt receipt=nativeOutputReceipts.get(retained);
            if(receipt==null||!receipt.terminal().equals(terminalRef)||!observed.add(retained))throw rejected("Actual native output receipt differs from settled tool occurrence");
            same(Json.parse(Json.bytes(receipt.write().evidence())),output.get("actual_write_receipt"),"Native output write receipt");
            verifyReference(retained,controller);
        }
        if(observed.isEmpty()||requiredOutput!=null&&!observed.contains(store.guardRef(requiredOutput)))
            throw rejected("Actual selected native output not in the settled physical output population");
        return operation;
    }
    private void requireLinkedPublication(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,
                                           R8Product.ArtifactKind kind,ContentRef output){
        ContentRef detail=journal.actualBoundOutput(operation,R8StageJournal.Role.LINK_OUTPUT,"TOOL_STDOUT_STDERR_STATUS");
        Map<String,Object> row=store.readJson(detail);same("OS_NATIVE_LINKER",row.get("kind"),"Actual native LINK result source");
        ContentRef linkRecord=ContentRef.read(row.get("actual_link_record_ref"));Map<String,Object> link=store.readJson(linkRecord);
        schema(R8NativeLinkCommand.SCHEMA,"LinkRecord",link);same("PASS",link.get("state"),"Native LINK result status");
        same(store.identity().wire(),link.get("identity"),"Native LINK record run");
        ContentRef linkPlan=ContentRef.read(link.get("plan_ref"));Map<String,Object> plan=store.readJson(linkPlan);
        schema(R8NativeLinkCommand.SCHEMA,"LinkPlan",plan);same(kind.name(),plan.get("artifact_kind"),"Native LINK artifact kind");
        same("OS_NATIVE_LINKER",plan.get("mode"),"Native LINK realization");
        Map<String,Object> startup=store.readJson(ContentRef.read(plan.get("startup_and_export_ref")));
        Map<String,Object> qualification=store.readJson(ContentRef.read(startup.get("actual_tool_qualification_ref")));
        same("ADMITTED_NATIVE_LINKER",qualification.get("kind"),"Native LINK qualification kind");same("OBSERVED",qualification.get("state"),"Native LINK qualification status");
        same(grant.target().id,qualification.get("target_id"),"Qualified native LINK target");
        ContentRef version=ContentRef.read(qualification.get("version_terminal_ref")),help=ContentRef.read(qualification.get("map_option_terminal_ref"));
        Set<String> actualOperations=new HashSet<>();
        actualOperations.add(requireNativeToolOccurrence(store,version,ContentRef.read(qualification.get("version_output_record_ref")),null));
        if(!actualOperations.add(requireNativeToolOccurrence(store,help,ContentRef.read(qualification.get("map_option_output_record_ref")),null)))throw rejected("Native LINK qualification probes alias");
        ContentRef emitted=ContentRef.read(link.get("output_ref")),linkTerminal=ContentRef.read(row.get("actual_terminal_ref"));
        String linked=requireNativeToolOccurrence(store,linkTerminal,ContentRef.read(row.get("actual_output_record_ref")),emitted);
        if(!actualOperations.add(linked))throw rejected("Native LINK terminal aliases qualification occurrence");
        same(operation.operationId(),linked,"Actual native LINK operation");
        same(nativeCompileSettlements.get(linked),store.guardRef(ContentRef.read(row.get("actual_settlement_ref"))),"Native LINK exact effect settlement");
        ContentRef binary=ContentRef.read(qualification.get("actual_executable_ref"));store.verifyPresent(binary);
        for(ContentRef occurrence:List.of(version,help,linkTerminal))same(binary.sha256(),store.readJson(occurrence).get("actual_program_sha256"),"Qualified native tool byte identity");
        if(Boolean.TRUE.equals(row.get("sign_required"))){
            same(output,ContentRef.read(row.get("final_artifact_ref")),"Actual final signed artifact");
            same("PASS",row.get("state"),"Native signing result state");
            String signed=requireNativeToolOccurrence(store,ContentRef.read(row.get("sign_terminal_ref")),ContentRef.read(row.get("sign_output_record_ref")),output);
            if(!actualOperations.add(signed))throw rejected("Native SIGN terminal aliases prior occurrence");
            same(nativeCompileSettlements.get(signed),store.guardRef(ContentRef.read(row.get("sign_settlement_ref"))),"Native SIGN exact effect settlement");
        }else same(output,emitted,"Actual unsigned native LINK artifact");
        if(grant.operation()==R8Product.Operation.RUN){
            if(!requiredOperations.containsAll(actualOperations)||!externalOutcomes.keySet().containsAll(actualOperations))throw rejected("Actual RUN native tool occurrence population incomplete");
        }else{
            same(requiredOperations,actualOperations,"Exact required physical native tool occurrence population");
            same(externalOutcomes.keySet(),actualOperations,"Observed physical native tool occurrence population");
        }
    }
    /** Reacquire the exact worker publication prefix under the independent
     * final resource proof. The controller may request preparation once. */
    private synchronized Map<String,Object> prepareDirectPublication(Map<String,Object> command){
        if(directPublicationPreparationAttempted||grant.operation()!=R8Product.Operation.COMPILE||!finalEligible
                ||publicationProof==null||finalResource==null||finalGuardObservation==null||publicationScope==null)
            throw blocked("Actual one-shot direct compile publication scope unavailable");
        if(!command.keySet().equals(Set.of("request_id","worker_terminal_ref","final_resource_ref","output_path")))
            throw rejected("Direct compile publication preparation fields differ");
        same(workerTerminal,ref(command,"worker_terminal_ref"),"Ordinary worker terminal");
        same(finalResource,ref(command,"final_resource_ref"),"Ordinary final resource evidence");
        directPublicationPreparationAttempted=true;
        grant.require(R8Policy.Action.COMMIT_ARTIFACT);publicationProof.requireEligible();budget.requireCommitStart();
        Map<String,Object> completed=metadata(workerTerminal,null,null);
        same(controller.identity(),completed.get("identity"),"Direct compile terminal run");
        same("AICompilerGuardedWorkerTerminal",completed.get("kind"),"Direct compile terminal kind");
        same("COMPILE",completed.get("operation"),"Direct compile terminal operation");
        same("PASS",completed.get("status"),"Actual worker successful staging");
        Map<String,Object> publication=Json.object(completed.get("publication"));
        ContentRef request=ContentRef.read(publication.get("request_ref")),body=ContentRef.read(publication.get("staged_result_ref")),output=ContentRef.read(publication.get("output_ref"));
        List<ContentRef> profiles=contentRefs(publication.get("profile_refs"));
        Map<R8GuardChannel.Ref,R8EvidenceStore.TypedSchema> types=new LinkedHashMap<>();
        for(Object raw:Json.array(publication.get("typed_refs"))){
            Map<String,Object> entry=Json.object(raw);
            if(!entry.keySet().equals(Set.of("ref","asset","definition"))||
                    types.putIfAbsent(ref(entry,"ref"),new R8EvidenceStore.TypedSchema(text(entry,"asset"),text(entry,"definition")))!=null)
                throw rejected("Repeated or invalid worker typed evidence declaration");
        }
        R8EvidenceStore.RunIdentity identity=R8EvidenceStore.RunIdentity.read(controller.identity());
        R8PrivateStage assembly=R8PrivateStage.create(grant,budget,spec.runId(),evidence.directory());
        R8EvidenceStore store=R8EvidenceStore.controller(identity,evidence.directory(),grant,budget,assembly);
        transferAllOrdinaryEvidence(store,types);
        List<R8StageJournal.StageView> views=workerTerminalStages.stream().map(r->R8EvidenceManifest.guardRef(r.wire()))
                .map(r->R8StageJournal.retainedView(store,r)).toList();
        R8StageJournal.JournalSnapshot prefix=new R8StageJournal.JournalSnapshot(identity,contentRefs(completed.get("stage_refs")),
                contentRefs(completed.get("event_refs")),contentRefs(completed.get("binding_refs")),
                contentRefs(completed.get("artifact_refs")),views,true,false);
        R8StageJournal journal=R8StageJournal.resumePublication(store,prefix);
        R8StageJournal.Operation commit=journal.publicationOperation();
        same(body,journal.actualBoundOutput(commit,R8StageJournal.Role.RESULT,"STAGED_RUN_RESULT"),"Worker staged result binding");
        same(R8EvidenceManifest.guardRef(controller.authorization().wire()),
                journal.actualBoundOutput(commit,R8StageJournal.Role.AUTHORIZATION,"COMMIT_GRANT"),"Worker commit authority");
        Map<String,Object> compile=store.readJson(request);R8Schema.ofAsset("DP18_PublicContracts.candidate.schema.json").validate("CompileRequest",compile);
        R8Product.ArtifactKind kind=R8Product.ArtifactKind.from(text(compile,"emit_kind"));
        boolean external=kind==R8Product.ArtifactKind.EXE||kind==R8Product.ArtifactKind.SHARED_LIBRARY;
        R8Product.Stage outputStage=kind==R8Product.ArtifactKind.OBJECT?R8Product.Stage.OBJECT_WRITE:R8Product.Stage.LINK;
        List<R8StageJournal.StageView> outputs=journal.snapshot().stages().stream().filter(v->v.operation().stage()==outputStage&&v.status()==R8StageJournal.Status.PASS).toList();
        if(outputs.size()!=1)throw rejected("Ordinary direct compile output producer absent or ambiguous");
        same(output,journal.actualBoundOutput(outputs.get(0).operation(),
                kind==R8Product.ArtifactKind.OBJECT?R8StageJournal.Role.OBJECT:R8StageJournal.Role.LINK_OUTPUT,
                kind==R8Product.ArtifactKind.OBJECT?"ACTUAL_OBJECT_BYTES":"ACTUAL_EXE_STATIC_SHARED"),"Actual emitted byte occurrence");
        Map<String,Object> staged=store.readJson(body);R8Schema.ofAsset("DP18_PublicContracts.candidate.schema.json").validate("CommandResponse",staged);
        same("COMPILED",staged.get("status"),"Actual staged compile status");
        same(List.of(output),contentRefs(staged.get("artifacts")),"Actual staged compile artifact population");
        same("NOT_CREATED",ContentRef.read(staged.get("result_ref")).availability().name(),"No premature result marker");
        same(R8EvidenceStore.known(kind.wire),Json.object(staged.get("scope")).get("requested_emit_kind"),"Actual staged emission kind");
        R8GuardChannel.Ref destinationPlan=ordinarySource("compile-output-destination");
        if(!launchMetadata.contains(destinationPlan))throw rejected("Output destination not retained before actual work");
        Map<String,Object> placement=metadata(destinationPlan,null,null);
        same("DIRECT_COMPILE_DESTINATION",placement.get("kind"),"Actual destination plan kind");
        same(compile.get("output_path"),placement.get("requested_path"),"Actual requested output path");
        same(command.get("output_path"),placement.get("absolute_path"),"Actual controller output destination");
        Path cwd=Path.of(text(placement,"controller_cwd")),destination=Path.of(text(placement,"absolute_path"));
        if(!cwd.isAbsolute()||!destination.isAbsolute()||!destination.equals(destination.normalize()))throw rejected("Ordinary output destination not absolute and normalized");
        same(cwd.resolve(Path.of(text(compile,"output_path"))).normalize(),destination,"Actual output path resolution");
        same(destination.getParent().toString(),placement.get("parent_path"),"Actual output parent");
        grant.requireRoot(R8Policy.RootAccess.COMMIT_DESTINATION,destination,false);
        same(R8FileIdentity.identity(destination.getParent()),placement.get("parent_identity"),"Actual output parent identity");
        Entry actualOutput=requireEntry(store.guardRef(output));
        if(actualOutput.metadata()||actualOutput.stage()!=evidence||!(external?nativeOutputReceipts.containsKey(store.guardRef(output)):workerPayloadReceipts.containsKey(store.guardRef(output))))
            throw rejected("Output is not the exact independently received result payload");
        if(external)requireLinkedPublication(store,journal,outputs.get(0).operation(),kind,output);
        if(!R8FileIdentity.sameVolume(actualOutput.item().path(),destination.getParent()))throw blocked("Actual output and result bundle require the same local filesystem");

        R8GuardAssembly.RequiredControlScope required=R8InstalledGuardRuntime.scope(grant);
        Set<String> stageOperations=journal.snapshot().stages().stream().filter(v->required.stages().contains(v.operation().stage()))
                .map(v->v.operation().operationId()).collect(java.util.stream.Collectors.toSet());
        if(!external&&(!externalOutcomes.isEmpty()||!requiredOperations.isEmpty()))throw blocked("Direct internal object/archive publication has an unexpected external operation");
        ContentRef resource=R8EvidenceManifest.guardRef(controller.resourceProfile().wire()),protocol=R8EvidenceManifest.guardRef(ordinarySource("host-guard-protocol").wire());
        ContentRef resourceFinal=R8EvidenceManifest.guardRef(finalResource.wire()),guardFinal=R8EvidenceManifest.guardRef(finalGuardObservation.wire());
        R8EvidenceManifest.OperationScope operation=new R8EvidenceManifest.OperationScope(spec.operationId(),R8EvidenceManifest.Phase.COMPILE,true,
                R8EvidenceManifest.guardRef(publicationScope.wire()),required.fields(),required.stages(),stageOperations);
        R8EvidenceManifest.OperationObservation observation=new R8EvidenceManifest.OperationObservation(spec.operationId(),terminal.getNow(null),
                guardFinal,ContentRef.notCreated("Actual compiler worker has terminal observation"),List.of());
        List<R8EvidenceManifest.OperationScope> scopes=new ArrayList<>(List.of(operation));List<R8EvidenceManifest.OperationObservation> observations=new ArrayList<>(List.of(observation));
        for(String childId:requiredOperations.stream().sorted().toList()){
            ChildCompileGuard child=childCompileGuards.get(childId);R8GuardEvidence.Final childFinal=childGuardFinals.get(childId);
            if(child==null||childFinal==null)throw blocked("Required actual external compile segment evidence missing");
            scopes.add(new R8EvidenceManifest.OperationScope(childId,R8EvidenceManifest.Phase.COMPILE,true,R8EvidenceManifest.guardRef(child.scopeRef().wire()),child.fields(),child.stages(),Set.of(child.stageOperation())));
            observations.add(new R8EvidenceManifest.OperationObservation(childId,externalOutcomes.get(childId),R8EvidenceManifest.guardRef(childFinal.observationRef().wire()),ContentRef.notCreated("Actual native tool has terminal observation"),List.of()));
        }
        R8EvidenceManifest.Gate gate=R8EvidenceManifest.evaluate(store,new R8EvidenceManifest.GateRequest(grant,budget,scopes,observations,
                journal.snapshot(),resource,protocol,resourceFinal,publicationProof));
        gate.requireAllow(store);
        budget.requireCommitStart();
        R8GuardChannel.Ref check=retainMetadata("direct-compile-publication-precheck",Json.obj("kind","ACTUAL_DIRECT_COMPILE_PUBLICATION_PRECHECK",
                "identity",controller.identity(),"destination_plan_ref",destinationPlan.wire(),"output_ref",output.wire(),"state","READY",
                "actual_parent_identity",R8FileIdentity.identity(destination.getParent()),"authorization_expires_at",grant.expiry().toString(),
                "commit_start_deadline_ms",Long.toString(budget.profile().cap("commit_start_deadline")),"observed_at",now()));
        ContentRef deadlineCheck=transferEvidenceTo(store,check,null);
        journal.bind(commit,R8StageJournal.Role.RESOURCE_LEDGER,"DEADLINE_CHECK",deadlineCheck,List.of(request,output),List.of());
        journal.bind(commit,R8StageJournal.Role.RESOURCE_LEDGER,"FINAL_RESOURCE_EVIDENCE",resourceFinal,List.of(guardFinal),List.of());
        ContentRef originRef=R8EvidenceManifest.guardRef(ordinarySource("run-origin").wire());
        R8EvidenceStore.Origin origin=R8EvidenceStore.Origin.read(store.readJson(originRef));
        Path marker=origin.bundleRoot().resolve(origin.commitMarkerRelative()).normalize();
        List<ContentRef> builds=store.references().stream().filter(r->new R8EvidenceStore.TypedSchema(R8EvidenceStore.EVIDENCE_SCHEMA,"BuildRecord").equals(store.typedSchema(r))).toList();
        R8EvidenceManifest.PreparedManifest manifest=R8EvidenceManifest.prepare(store,journal,commit,gate,
                new R8EvidenceManifest.ManifestInputs(request,body,originRef,builds,profiles,marker));
        for(ContentRef actual:store.references()){
            R8GuardChannel.Ref guardRef=store.guardRef(actual);
            if(!entries.containsKey(guardRef))register(assembly,store.prepared(actual),actual.artifactId(),actual.mediaType(),true);
        }
        R8GuardChannel.Ref root=retainMetadata("direct-compile-commit-root",Json.obj("absolute_path",origin.commitRoot().toString(),"root_identity",origin.commitRootIdentity()));
        R8GuardChannel.Ref ticket=retainMetadata("direct-compile-commit-ticket",Json.obj(
                "schema","AIC.GuardCommitTicket/1","identity",controller.identity(),"request_id",text(command,"request_id"),"binding_ref",binding.wire(),
                "publication_gate_ref",store.guardRef(manifest.gateRef()).wire(),"final_resource_evidence_ref",finalResource.wire(),
                "staged_manifest_ref",store.guardRef(manifest.manifestRef()).wire(),"commit_grant_ref",controller.authorization().wire(),
                "destination_root_ref",root.wire(),"destination_relative_marker",origin.commitRoot().relativize(marker).toString().replace('\\','/'),
                "expected_destination_state","ABSENT","commit_deadline_ms",Long.toString(budget.profile().cap("commit_start_deadline")),
                "authorization_expires_at",grant.expiry().toString(),"publisher_profile_ref",controller.providerProfile().wire()));
        registerPublication(ticket,assembly,manifest.prepared(),marker,store.guardRef(manifest.manifestRef()),store.guardRef(manifest.gateRef()));
        directPublication=new DirectPublication(store,manifest,journal,ticket,actualOutput,output,destination,text(placement,"parent_identity"),body);
        return Json.obj("commit_ticket_ref",ticket.wire());
    }
    /** RUN retains the artifact inside its result bundle and commits one immutable manifest. */
    private synchronized Map<String,Object> prepareRunPublication(Map<String,Object> command){
        if(directPublicationPreparationAttempted||grant.operation()!=R8Product.Operation.RUN||!finalEligible
                ||publicationProof==null||finalResource==null||finalGuardObservation==null||publicationScope==null)throw blocked("Actual one-shot RUN publication scope unavailable");
        if(!command.keySet().equals(Set.of("request_id","worker_terminal_ref","final_resource_ref","output_path")))throw rejected("RUN publication preparation fields differ");
        same(workerTerminal,ref(command,"worker_terminal_ref"),"Ordinary RUN terminal");same(finalResource,ref(command,"final_resource_ref"),"Ordinary RUN resource evidence");
        directPublicationPreparationAttempted=true;grant.require(R8Policy.Action.COMMIT_ARTIFACT);publicationProof.requireEligible();budget.requireCommitStart();
        Map<String,Object> completed=metadata(workerTerminal,null,null);
        same(controller.identity(),completed.get("identity"),"RUN terminal run");same("AICompilerGuardedWorkerTerminal",completed.get("kind"),"RUN terminal kind");
        same("RUN",completed.get("operation"),"RUN terminal operation");same("PASS",completed.get("status"),"Actual worker successful staging");
        Map<String,Object> publication=Json.object(completed.get("publication"));
        ContentRef request=ContentRef.read(publication.get("request_ref")),body=ContentRef.read(publication.get("staged_result_ref")),output=ContentRef.read(publication.get("output_ref"));
        List<ContentRef> profiles=contentRefs(publication.get("profile_refs"));Map<R8GuardChannel.Ref,R8EvidenceStore.TypedSchema> types=new LinkedHashMap<>();
        for(Object raw:Json.array(publication.get("typed_refs"))){Map<String,Object> entry=Json.object(raw);
            if(!entry.keySet().equals(Set.of("ref","asset","definition"))||types.putIfAbsent(ref(entry,"ref"),new R8EvidenceStore.TypedSchema(text(entry,"asset"),text(entry,"definition")))!=null)throw rejected("Repeated or invalid worker typed evidence declaration");}
        R8EvidenceStore.RunIdentity identity=R8EvidenceStore.RunIdentity.read(controller.identity());
        R8PrivateStage assembly=R8PrivateStage.create(grant,budget,spec.runId(),evidence.directory());
        R8EvidenceStore store=R8EvidenceStore.controller(identity,evidence.directory(),grant,budget,assembly);transferAllOrdinaryEvidence(store,types);
        List<R8StageJournal.StageView> views=workerTerminalStages.stream().map(r->R8EvidenceManifest.guardRef(r.wire())).map(r->R8StageJournal.retainedView(store,r)).toList();
        var prior=new R8StageJournal.JournalSnapshot(identity,contentRefs(completed.get("stage_refs")),contentRefs(completed.get("event_refs")),contentRefs(completed.get("binding_refs")),contentRefs(completed.get("artifact_refs")),views,true,false);
        R8StageJournal journal=R8StageJournal.resumePublication(store,prior);var commit=journal.publicationOperation();
        views=journal.snapshot().stages();
        same(body,journal.actualBoundOutput(commit,R8StageJournal.Role.RESULT,"STAGED_RUN_RESULT"),"Worker staged RUN result binding");
        same(R8EvidenceManifest.guardRef(controller.authorization().wire()),journal.actualBoundOutput(commit,R8StageJournal.Role.AUTHORIZATION,"COMMIT_GRANT"),"Worker RUN commit authority");
        R8Schema.ofAsset(R8RequestIntake.SCHEMA).validate("RequestEnvelope",store.readJson(request));
        Map<String,Object> staged=store.readJson(body);R8Schema.ofAsset("DP18_PublicContracts.candidate.schema.json").validate("RunResult",staged);
        if(!Set.of("COMPILED","EXECUTED","VERIFIED_WITHIN_SCOPE").contains(staged.get("status")))throw rejected("Actual successful staged RUN required");
        same(List.of(output),contentRefs(staged.get("artifacts")),"Actual staged RUN artifact population");
        same("NOT_CREATED",ContentRef.read(staged.get("result_ref")).availability().name(),"No premature RUN result marker");
        var requested=Json.object(Json.object(staged.get("scope")).get("requested_emit_kind"));same("KNOWN",requested.get("state"),"Actual RUN artifact selection");
        var kind=R8Product.ArtifactKind.from(text(requested,"value"));boolean external=kind==R8Product.ArtifactKind.EXE||kind==R8Product.ArtifactKind.SHARED_LIBRARY;
        R8Product.Stage outputStage=kind==R8Product.ArtifactKind.OBJECT?R8Product.Stage.OBJECT_WRITE:R8Product.Stage.LINK;
        var role=kind==R8Product.ArtifactKind.OBJECT?R8StageJournal.Role.OBJECT:R8StageJournal.Role.LINK_OUTPUT;
        String slot=kind==R8Product.ArtifactKind.OBJECT?"ACTUAL_OBJECT_BYTES":"ACTUAL_EXE_STATIC_SHARED";
        List<R8StageJournal.StageView> outputs=views.stream().filter(v->v.operation().stage()==outputStage&&v.status()==R8StageJournal.Status.PASS)
                .filter(v->output.equals(journal.actualBoundOutput(v.operation(),role,slot))).toList();
        if(outputs.size()!=1)throw rejected("Ordinary RUN actual original artifact producer absent or ambiguous");
        Entry actualOutput=requireEntry(store.guardRef(output));
        if(actualOutput.metadata()||actualOutput.stage()!=evidence||!(external?nativeOutputReceipts.containsKey(store.guardRef(output)):workerPayloadReceipts.containsKey(store.guardRef(output))))throw rejected("Actual RUN artifact was not independently received");
        if(external)requireLinkedPublication(store,journal,outputs.get(0).operation(),kind,output);
        R8GuardChannel.Ref selection=ordinarySource(R8RunController.SELECTION);if(!launchMetadata.contains(selection))throw rejected("RUN destination not retained before actual worker start");
        var placement=metadata(selection,null,null);same(R8RunController.DRAFT,placement.get("schema"),"Actual RUN destination selection");
        Path resultRoot=Path.of(text(placement,"result_directory"));same(resultRoot.toString(),command.get("output_path"),"Actual requested RUN result directory");
        if(!resultRoot.isAbsolute()||!resultRoot.equals(resultRoot.normalize())||!evidence.directory().startsWith(resultRoot)||evidence.directory().equals(resultRoot))throw rejected("Actual RUN bundle outside selected result directory");
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,resultRoot,true);grant.requireRoot(R8Policy.RootAccess.COMMIT_DESTINATION,resultRoot,true);
        var ctl=R8InstalledGuardRuntime.scope(grant);Set<String> stageOperations=views.stream().filter(v->ctl.stages().contains(v.operation().stage())).map(v->v.operation().id()).collect(java.util.stream.Collectors.toSet());
        ContentRef resource=R8EvidenceManifest.guardRef(controller.resourceProfile().wire()),protocol=R8EvidenceManifest.guardRef(ordinarySource("host-guard-protocol").wire());
        ContentRef resourceFinal=R8EvidenceManifest.guardRef(finalResource.wire()),guardFinal=R8EvidenceManifest.guardRef(finalGuardObservation.wire());
        List<R8EvidenceManifest.OperationScope> scopes=new ArrayList<>(List.of(new R8EvidenceManifest.OperationScope(spec.operationId(),R8EvidenceManifest.Phase.COMPILE,true,R8EvidenceManifest.guardRef(publicationScope.wire()),ctl.fields(),ctl.stages(),stageOperations)));
        List<R8EvidenceManifest.OperationObservation> observations=new ArrayList<>(List.of(new R8EvidenceManifest.OperationObservation(spec.operationId(),terminal.getNow(null),guardFinal,ContentRef.notCreated("Actual compiler worker terminal observation retained"),List.of())));
        for(String childId:requiredOperations.stream().sorted().toList()){
            ChildCompileGuard child=childCompileGuards.get(childId);R8GuardEvidence.Final childFinal=childGuardFinals.get(childId);
            if(child==null||childFinal==null)throw blocked("Actual external RUN segment lacks independent binding and final resource evidence");
            scopes.add(new R8EvidenceManifest.OperationScope(childId,child.managed()==null?R8EvidenceManifest.Phase.COMPILE:R8EvidenceManifest.Phase.NATIVE,true,R8EvidenceManifest.guardRef(child.scopeRef().wire()),child.fields(),child.stages(),Set.of(child.stageOperation())));
            observations.add(new R8EvidenceManifest.OperationObservation(childId,externalOutcomes.get(childId),R8EvidenceManifest.guardRef(childFinal.observationRef().wire()),ContentRef.notCreated("Actual native tool terminal observation retained"),List.of()));
        }
        var gate=R8EvidenceManifest.evaluate(store,new R8EvidenceManifest.GateRequest(grant,budget,scopes,observations,journal.snapshot(),resource,protocol,resourceFinal,publicationProof));gate.requireAllow(store);budget.requireCommitStart();
        ContentRef originRef=R8EvidenceManifest.guardRef(ordinarySource("run-origin").wire());var origin=R8EvidenceStore.Origin.read(store.readJson(originRef));Path marker=origin.bundleRoot().resolve(origin.commitMarkerRelative()).normalize();
        var check=retainMetadata("run-publication-precheck",Json.obj("kind","ACTUAL_RUN_PUBLICATION_PRECHECK","identity",controller.identity(),"destination_plan_ref",selection.wire(),"output_ref",output.wire(),"state","READY","actual_parent_identity",R8FileIdentity.identity(resultRoot),"authorization_expires_at",grant.expiry().toString(),"commit_start_deadline_ms",Long.toString(budget.profile().cap("commit_start_deadline")),"observed_at",now()));
        ContentRef deadlineCheck=transferEvidenceTo(store,check,null);journal.bind(commit,R8StageJournal.Role.RESOURCE_LEDGER,"DEADLINE_CHECK",deadlineCheck,List.of(request,output),List.of());
        journal.bind(commit,R8StageJournal.Role.RESOURCE_LEDGER,"FINAL_RESOURCE_EVIDENCE",resourceFinal,List.of(guardFinal),List.of());
        var revision=journal.selectedRevisionBinding(commit);if(revision==null||!revision.content().present())throw rejected("Actual RUN selected revision unavailable");
        List<ContentRef> builds=store.references().stream().filter(r->new R8EvidenceStore.TypedSchema(R8EvidenceStore.EVIDENCE_SCHEMA,"BuildRecord").equals(store.typedSchema(r))).toList();
        var manifest=R8EvidenceManifest.prepare(store,journal,commit,gate,new R8EvidenceManifest.ManifestInputs(request,body,originRef,builds,profiles,marker,revision.content()));
        for(ContentRef content:store.references()){R8GuardChannel.Ref actual=store.guardRef(content);if(!entries.containsKey(actual))register(assembly,store.prepared(content),content.artifactId(),content.mediaType(),true);}
        R8GuardChannel.Ref root=retainMetadata("run-commit-root",Json.obj("absolute_path",origin.commitRoot().toString(),"root_identity",origin.commitRootIdentity()));
        var ticket=retainMetadata("run-commit-ticket",Json.obj("schema","AIC.GuardCommitTicket/1","identity",controller.identity(),"request_id",text(command,"request_id"),"binding_ref",binding.wire(),
                "publication_gate_ref",store.guardRef(manifest.gateRef()).wire(),"final_resource_evidence_ref",finalResource.wire(),"staged_manifest_ref",store.guardRef(manifest.manifestRef()).wire(),
                "commit_grant_ref",controller.authorization().wire(),"destination_root_ref",root.wire(),"destination_relative_marker",origin.commitRoot().relativize(marker).toString().replace('\\','/'),"expected_destination_state","ABSENT","commit_deadline_ms",Long.toString(budget.profile().cap("commit_start_deadline")),"authorization_expires_at",grant.expiry().toString(),"publisher_profile_ref",controller.providerProfile().wire()));
        registerPublication(ticket,assembly,manifest.prepared(),marker,store.guardRef(manifest.manifestRef()),store.guardRef(manifest.gateRef()));runPublication=new RunPublication(store,manifest,journal,ticket,body);return Json.obj("commit_ticket_ref",ticket.wire());
    }

    synchronized void registerPublication(R8GuardChannel.Ref ticket,R8PrivateStage stage,R8PrivateStage.Prepared manifest,
                                          Path destination,R8GuardChannel.Ref finalManifest,R8GuardChannel.Ref gate) {
        if(finalResource==null||publicationProof==null||!finalEligible)throw blocked("Actual final resource gate absent or ineligible");
        publicationProof.requireEligible();budget.requireCommitStart();
        verifyReference(finalManifest,controller);verifyReference(gate,controller);
        same(requireEntry(finalManifest).item(),manifest,"staged manifest");
        Map<String,Object> t=metadata(ticket,PROTOCOL,"CommitTicket");
        same(finalResource,ref(t,"final_resource_evidence_ref"),"ticket resource proof");
        same(finalManifest,ref(t,"staged_manifest_ref"),"ticket manifest");
        same(gate,ref(t,"publication_gate_ref"),"ticket gate");
        same(controller.authorization(),ref(t,"commit_grant_ref"),"ticket grant");
        same(grant.expiry(),Instant.parse(text(t,"authorization_expires_at")),"ticket expiry");
        grant.requireRoot(R8Policy.RootAccess.COMMIT_DESTINATION,destination,false);
        Map<String,Object> root=metadata(ref(t,"destination_root_ref"),null,null);
        Path base=Path.of(text(root,"absolute_path")).normalize();
        same(R8FileIdentity.identity(base),text(root,"root_identity"),"actual destination root");
        Path rel=Path.of(text(t,"destination_relative_marker"));
        if(rel.isAbsolute()||rel.startsWith("..")||!rel.equals(rel.normalize()))throw rejected("Invalid destination marker");
        same(base.resolve(rel),destination,"ticket destination");
        if(publications.putIfAbsent(ticket,new PublishPlan(stage,manifest,destination,finalManifest,gate))!=null)
            throw rejected("Publication ticket reused");
    }
    private Reply publish(R8GuardChannel.Request q){
        R8GuardChannel.Ref submitted=ref(q.body(),"commit_ticket_ref");
        PublishPlan p=publications.remove(submitted);
        if(p==null)throw rejected("Unregistered trusted commit ticket");
        budget.requireCommitStart();publicationProof.requireEligible();
        evidence.retireSharedAccess(publicationProof);
        attemptedPublications.put(q.requestId(),p);
        if(directPublication!=null&&directPublication.ticket().equals(submitted))
            return publishDirectCompile(q,p,directPublication);
        if(runPublication!=null&&runPublication.ticket().equals(submitted))return publishRun(q,p,runPublication);
        R8PrivateStage.Publication actual=p.stage().publish(p.manifest(),p.destination(),publicationProof);
        publicationObservations.put(q.requestId(),actual);
        R8GuardChannel.Ref observed=retainMetadata("guard-commit-observation",Json.obj("state",actual.state().name(),
                "destination",actual.destination().toString(),"sha256",actual.sha256(),
                "commit_started_at",actual.startedAt()==null?na("Publication call proved unstarted"):R8GuardChannel.known(actual.startedAt().toString()),
                "observed_at",actual.observedAt().toString(),
                "deadline_exceeded",actual.deadlineExceeded(),"diagnostic",actual.diagnostic()));
        R8GuardChannel.Effect effect=switch(actual.state()){
            case COMMITTED->R8GuardChannel.Effect.COMPLETED;
            case CONFLICT->R8GuardChannel.Effect.PROVED_UNSTARTED;
            case FAILED,UNKNOWN->R8GuardChannel.Effect.UNKNOWN;
        };
        return ack(q,q.sessionId(),Json.obj("manifest_observation_ref",observed.wire(),"commit_observation_ref",known(observed)),effect,observed);
    }

    private Reply publishRun(R8GuardChannel.Request q,PublishPlan plan,RunPublication run){
        R8PrivateStage.Publication actual=R8EvidenceManifest.publish(run.prepared(),run.journal());publicationObservations.put(q.requestId(),actual);
        var observed=R8EvidenceManifest.observePublication(run.prepared(),actual);
        try{
            R8PrivateStage postStage=R8PrivateStage.create(grant,budget,spec.runId(),evidence.directory());
            R8EvidenceStore post=R8EvidenceStore.controllerContinuation(run.store(),grant,budget,postStage);
            R8StageJournal postJournal=R8StageJournal.resumePublication(post,run.prepared().prefix());
            observed=R8EvidenceManifest.observeCommit(run.prepared(),actual,post,postJournal);
            for(ContentRef content:post.references()){if(content.equals(observed.manifest()))continue;R8GuardChannel.Ref ref=post.guardRef(content);if(!entries.containsKey(ref))register(postStage,post.prepared(content),content.artifactId(),content.mediaType(),true);}
        }catch(RuntimeException unavailable){/* A known successful marker must remain a known publication. */}
        R8GuardChannel.Ref receipt=retainMetadata("run-publication-observation",Json.obj("kind","ACTUAL_RUN_PUBLICATION","identity",controller.identity(),"actual_manifest",publicationObservation(actual),"manifest_ref",observed.manifest().wire(),"post_commit_observation_ref",observed.observation().wire(),"post_evidence_complete",observed.postEvidenceComplete(),"staged_result_ref",run.resultRef().wire()));
        R8GuardChannel.Effect effect=observed.committed()?R8GuardChannel.Effect.COMPLETED:actual.state()==R8PrivateStage.PublicationState.CONFLICT?R8GuardChannel.Effect.PROVED_UNSTARTED:R8GuardChannel.Effect.UNKNOWN;
        return ack(q,q.sessionId(),Json.obj("manifest_observation_ref",receipt.wire(),"commit_observation_ref",known(receipt)),effect,receipt);
    }
    private static Map<String,Object> publicationObservation(R8PrivateStage.Publication actual){
        return Json.obj("state",actual.state().name(),"destination",actual.destination().toString(),"sha256",actual.sha256(),
                "started_at",actual.startedAt()==null?na("Actual link proved not started"):R8GuardChannel.known(actual.startedAt().toString()),
                "observed_at",actual.observedAt().toString(),"deadline_exceeded",actual.deadlineExceeded(),"diagnostic",actual.diagnostic());
    }
    /** The requested native filename is an independent no-replace output link.
     * Only the subsequent manifest marker establishes ordinary result commit. */
    private Reply publishDirectCompile(R8GuardChannel.Request q,PublishPlan plan,DirectPublication direct){
        R8PrivateStage.Publication alias=null;boolean aliasVerified=false;
        try{
            same(direct.outputParentIdentity(),R8FileIdentity.identity(direct.outputPath().getParent()),"Actual output destination parent changed");
            alias=direct.output().stage().publishOutputAlias(direct.output().item(),direct.outputPath(),publicationProof);
            if(alias.state()==R8PrivateStage.PublicationState.COMMITTED&&alias.diagnostic()==null){
                direct.output().stage().verifyPublishedIdentity(direct.output().item(),alias);aliasVerified=true;
            }
        }catch(AicException failure){
            // Link admission failures occur before start; if a link observation
            // itself has become uncertain we retain UNKNOWN rather than retry.
            if(alias==null)alias=new R8PrivateStage.Publication(R8PrivateStage.PublicationState.UNKNOWN,direct.outputPath(),
                    direct.outputRef().sha256(),null,Instant.now(),budget.deadlineReached(),failure.code());
        }
        R8PrivateStage.Publication actual;
        if(aliasVerified){
            try{actual=R8EvidenceManifest.publish(direct.prepared(),direct.journal());}
            catch(AicException unavailable){
                actual=new R8PrivateStage.Publication(R8PrivateStage.PublicationState.FAILED,plan.destination(),
                        plan.manifestRef().sha256(),null,Instant.now(),budget.deadlineReached(),unavailable.code());
            }
        }else{
            R8PrivateStage.PublicationState status=alias.state()==R8PrivateStage.PublicationState.CONFLICT
                    ?R8PrivateStage.PublicationState.CONFLICT:R8PrivateStage.PublicationState.FAILED;
            actual=new R8PrivateStage.Publication(status,plan.destination(),plan.manifestRef().sha256(),null,Instant.now(),
                    budget.deadlineReached(),alias.diagnostic()==null?"E_RESULT_COMMIT":alias.diagnostic());
        }
        publicationObservations.put(q.requestId(),actual);
        R8EvidenceManifest.ObservedPublication observed=R8EvidenceManifest.observePublication(direct.prepared(),actual);
        ContentRef outputObservation=ContentRef.notCreated("Separate actual output observation not retained");
        try{
            R8PrivateStage postStage=R8PrivateStage.create(grant,budget,spec.runId(),evidence.directory());
            R8EvidenceStore post=R8EvidenceStore.controllerContinuation(direct.store(),grant,budget,postStage);
            R8StageJournal postJournal=R8StageJournal.resumePublication(post,direct.prepared().prefix());
            R8GuardChannel.Ref outputProof=retainMetadata("direct-compile-output-placement",Json.obj("identity",controller.identity(),
                    "output_ref",direct.outputRef().wire(),"manifest_sha256",plan.manifestRef().sha256(),"actual_output_verified",aliasVerified,
                    "actual",publicationObservation(alias)));
            outputObservation=transferEvidenceTo(post,outputProof,null);
            observed=R8EvidenceManifest.observeCommit(direct.prepared(),actual,post,postJournal);
            for(ContentRef content:post.references()){
                if(content.equals(observed.manifest()))continue; // public marker proof is retained separately, not registered as a private slot
                R8GuardChannel.Ref guardRef=post.guardRef(content);
                if(!entries.containsKey(guardRef))register(postStage,post.prepared(content),content.artifactId(),content.mediaType(),true);
            }
        }catch(RuntimeException unavailable){
            // A genuine marker publication is not undone by an unavailable
            // separate observation or a subsequently expired grant.
        }
        R8GuardChannel.Ref receipt=retainMetadata("direct-compile-publication-observation",Json.obj("kind","ACTUAL_DIRECT_COMPILE_PUBLICATION",
                "identity",controller.identity(),"actual_output",publicationObservation(alias),"output_ref",direct.outputRef().wire(),
                "output_verified",aliasVerified,"output_observation_ref",outputObservation.wire(),"actual_manifest",publicationObservation(actual),
                "manifest_ref",observed.manifest().wire(),"post_commit_observation_ref",observed.observation().wire(),
                "post_evidence_complete",observed.postEvidenceComplete(),"staged_result_ref",direct.resultRef().wire()));
        R8GuardChannel.Effect effect=observed.committed()&&aliasVerified?R8GuardChannel.Effect.COMPLETED:
                alias.state()==R8PrivateStage.PublicationState.CONFLICT?R8GuardChannel.Effect.PROVED_UNSTARTED:
                        alias.state()==R8PrivateStage.PublicationState.COMMITTED?R8GuardChannel.Effect.PARTIAL:R8GuardChannel.Effect.UNKNOWN;
        return ack(q,q.sessionId(),Json.obj("manifest_observation_ref",receipt.wire(),"commit_observation_ref",known(receipt)),effect,receipt);
    }
    synchronized R8PrivateStage.Publication actualPublication(String requestId){return publicationObservations.get(requestId);}
    /** The separate authorized failure-evidence writer may only append the identified record. */
    synchronized void registerFailureRetention(R8GuardChannel.Ref ticket,R8Policy.Grant retention,R8Budget retentionBudget,
                                               R8GuardChannel.Ref failureRecord,Path destination) {
        Map<String,Object> t=metadata(ticket,PROTOCOL,"FailureEvidenceTicket");
        same(controller.identity(),t.get("identity"),"failure evidence run");
        same(retention.authorizationDigest(),ref(t,"retention_grant_ref").sha256(),"retention grant");
        if(retention==grant||retentionBudget==budget||retentionBudget.profile()!=retention.profile())throw rejected("Independent restricted retention scope required");
        retention.require(R8Policy.Action.COMMIT_ARTIFACT);retention.require(R8Policy.Action.READ_INPUT);
        same(failureRecord,ref(t,"failure_evidence_ref"),"restricted failure record");
        Entry source=requireEntry(failureRecord);if(!source.metadata())throw rejected("Failure append requires a verified evidence record");
        retention.requireRoot(R8Policy.RootAccess.READ_ONLY,source.item().path(),true);
        retention.requireRoot(R8Policy.RootAccess.COMMIT_DESTINATION,destination,false);
        Map<String,Object> root=metadata(ref(t,"destination_evidence_root_ref"),null,null);
        Path base=Path.of(text(root,"absolute_path"));same(R8FileIdentity.identity(base),text(root,"root_identity"),"restricted retention root");
        Path rel=Path.of(text(t,"destination_relative_record"));if(rel.isAbsolute()||rel.startsWith("..")||!rel.equals(rel.normalize()))throw rejected("Invalid evidence marker");
        same(base.resolve(rel),destination,"restricted retention path");
        if(failurePlans.putIfAbsent(ticket,new FailurePlan(retention,retentionBudget,failureRecord,destination))!=null)throw rejected("Repeated failure ticket");
    }
    private Reply appendFailure(R8GuardChannel.Request q){
        FailurePlan p=failurePlans.remove(ref(q.body(),"failure_evidence_ticket_ref"));
        if(p==null)throw rejected("No independently authorized restricted evidence ticket");
        if(finalEligible&&!run.snapshot().unknown()&&!run.snapshot().stopped())throw rejected("Restricted evidence path has no failure gate");
        p.retention().require(R8Policy.Action.COMMIT_ARTIFACT);
        Entry e=requireEntry(p.evidenceRef());
        p.retention().requireRoot(R8Policy.RootAccess.READ_ONLY,e.item().path(),true);
        Path target=p.retention().requireRoot(R8Policy.RootAccess.COMMIT_DESTINATION,p.destination(),false);
        if(!R8FileIdentity.sameVolume(e.item().path(),target.getParent()))throw blocked("Restricted append requires same-volume atomic link");
        same(e.item().fileKey(),R8FileIdentity.identity(e.item().path()),"restricted evidence actual source");
        R8Budget.FileReservation hold=p.retentionBudget().reserveFileEntries(p.retention().coveringRootIdentities(R8Policy.RootAccess.COMMIT_DESTINATION,target,false),1);
        try{java.nio.file.Files.createLink(target,e.item().path());}
        catch(java.nio.file.FileAlreadyExistsException conflict){
            p.retentionBudget().settleFileEntries(hold,R8Budget.Settlement.PROVEN_UNSENT);throw rejected("Restricted append destination exists");
        }catch(java.io.IOException|UnsupportedOperationException failure){
            p.retentionBudget().settleFileEntries(hold,R8Budget.Settlement.UNKNOWN);throw new IllegalStateException("Restricted append outcome unknown");
        }
        p.retentionBudget().consumeFileEntries(hold,1);p.retentionBudget().settleFileEntries(hold,R8Budget.Settlement.KNOWN_COMPLETE);
        same(e.item().fileKey(),R8FileIdentity.identity(target),"appended restricted evidence identity");
        R8GuardChannel.Ref stored=retainMetadata("guard-restricted-evidence-append",Json.obj("actual_source_ref",p.evidenceRef().wire(),
                "actual_destination",target.toString(),"file_identity",e.item().fileKey(),"observed_at",now()));
        return ack(q,q.sessionId(),Json.obj("stored_evidence_ref",stored.wire()),R8GuardChannel.Effect.COMPLETED,stored);
    }
    synchronized void registerReconciliation(R8GuardChannel.Ref observationGrant,R8Policy.Grant observer,String priorRequestId,
                                             R8GuardChannel.Ref expectedIdentity,Path destination) {
        PublishPlan attempt=attemptedPublications.get(priorRequestId);
        if(attempt==null||!attempt.destination().equals(destination)||!attempt.manifestRef().equals(expectedIdentity))
            throw rejected("No exact previous publication identity");
        same(observer.authorizationDigest(),observationGrant.sha256(),"independent observation grant");
        observer.require(R8Policy.Action.OBSERVE_EFFECT);observer.requireRoot(R8Policy.RootAccess.READ_ONLY,destination,false);
        reconciliationPlans.put(observationGrant,new ReconciliationPlan(observer,expectedIdentity,priorRequestId,destination));
    }
    private Reply reconcile(R8GuardChannel.Request q){
        ReconciliationPlan p=reconciliationPlans.remove(ref(q.body(),"observation_grant_ref"));
        if(p==null)throw rejected("Current independent reconciliation authority absent");
        same(p.priorRequestId(),q.body().get("prior_request_id"),"prior request");
        same(p.expected(),ref(q.body(),"expected_identity_ref"),"expected identity");
        p.observation().require(R8Policy.Action.OBSERVE_EFFECT);
        Path target=p.observation().requireRoot(R8Policy.RootAccess.READ_ONLY,p.destination(),false);
        String observed;
        try{
            if(java.nio.file.Files.notExists(target,java.nio.file.LinkOption.NOFOLLOW_LINKS))observed="ABSENT_OBSERVED";
            else{
                byte[] current=R8FileIdentity.read(target,p.expected().sizeBytes());
                observed=current.length==p.expected().sizeBytes()&&Archive.sha256(current).equals(p.expected().sha256())?"EXACT_PRESENT_OBSERVED":"DIFFERENT_PRESENT_OBSERVED";
            }
        }catch(AicException e){observed="UNKNOWN";}
        R8GuardChannel.Ref proof=retainMetadata("guard-reconciliation",Json.obj("prior_request_id",p.priorRequestId(),"expected_identity_ref",p.expected().wire(),
                "current_observation",observed,"observed_at",now()));
        return ack(q,q.sessionId(),Json.obj("reconciliation_observation_ref",proof.wire()),
                "UNKNOWN".equals(observed)?R8GuardChannel.Effect.UNKNOWN:R8GuardChannel.Effect.NOT_APPLICABLE,proof);
    }
    @Override public void close(){
        if(monitor!=null&&!terminal.isDone()||pending!=null&&monitor==null)protectiveStop("Supervisor closed");
        if(importRelay!=null)importRelay.stop();
        synchronized(this){holdOutstandingNativeReceiptSlots();closed=true;}
    }
}
