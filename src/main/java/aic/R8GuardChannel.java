package aic;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/** Trusted private AIC.GuardChannel/1 transport and correlation state. */
final class R8GuardChannel {
    static final String PROTOCOL = "AIC.GuardChannel/1";
    static final int MAX_FRAME_BYTES = 1_048_576;
    static final int MAX_IMPORT_CHUNK_BYTES = 262_144;
    static final int MAX_PENDING_FRAMES = 16;
    static final long HEARTBEAT_PERIOD_NS = 250_000_000L;
    static final long MAX_HEARTBEAT_GAP_NS = 500_000_000L;
    private static final String PROVIDER_SCHEMA = "DP20_RevisedProviderProtocol.schema.json";
    private static final String GUARD_SCHEMA = "DP20_RevisedGuardProtocol.schema.json";
    private static final String SLOT_PROTOCOL = "AIC.InternalWorkerArtifactReservation/1";

    enum Kind { CONTROLLER, WORKER }
    enum Command {
        HELLO, PROBE, ARM, START_WORKER, IMPORT_BEGIN, IMPORT_CHUNK, IMPORT_END,
        STAGE_BOUNDARY, RESERVE_ACTION, START_ACTION, REPORT_EFFECT, OBSERVE,
        SETTLE_ACTION, WORKER_DONE, STOP, FINALIZE_WORKER, PUBLISH,
        APPEND_FAILURE_EVIDENCE, RECONCILE, HEARTBEAT, CLOSE
    }
    enum Outcome { ACKNOWLEDGED, BLOCKED, REJECTED, FAILED, UNKNOWN }
    enum Effect { NOT_APPLICABLE, START_INTENT, START_OBSERVED, COMPLETED, PARTIAL, PROVED_UNSTARTED, UNKNOWN }
    private enum LeaseState { RESERVED, ACTIVATING, START_INTENT, STARTED, COMPLETED, PARTIAL, UNSTARTED, UNKNOWN, SETTLED }

    record Ref(String artifactId, String sha256, long sizeBytes, String mediaType, String location) {
        Ref {
            nonempty(artifactId); nonempty(mediaType); nonempty(location);
            if (!sha256.matches("[0-9a-f]{64}") || sizeBytes < 0) throw invalid("Invalid guard reference");
        }
        static Ref read(Object value) {
            schema(PROVIDER_SCHEMA, "Ref", value);
            Map<String, Object> m = object(value);
            return new Ref(text(m, "artifact_id"), text(m, "sha256"), dec(m.get("size_bytes")),
                    text(m, "media_type"), text(m, "location"));
        }
        Map<String, Object> wire() {
            return Json.obj("artifact_id", artifactId, "sha256", sha256, "size_bytes", Long.toString(sizeBytes),
                    "media_type", mediaType, "location", location);
        }
    }

    record Scope(Map<String, Object> identity, Kind kind, Ref providerProfile, Ref authorization,
                 Ref resourceProfile, Ref hostProfile, Ref workerBinding) {
        Scope {
            identity = immutableObject(identity);
            schema(PROVIDER_SCHEMA, "RunIdentity", identity);
            Objects.requireNonNull(kind); Objects.requireNonNull(providerProfile);
            Objects.requireNonNull(authorization); Objects.requireNonNull(resourceProfile); Objects.requireNonNull(hostProfile);
            if (kind == Kind.WORKER && workerBinding == null) throw invalid("Worker requires an actual binding");
        }
    }

    /** Actual finite channel bounds and peer identity are established before HELLO. */
    record PeerBinding(Ref actualProviderIdentity, String privateChannelIdentity,
                       long maximumRequests, long maximumInboundBytes, long maximumOutboundBytes) {
        PeerBinding {
            Objects.requireNonNull(actualProviderIdentity); nonempty(privateChannelIdentity);
            if (maximumRequests <= 0 || maximumInboundBytes < 5 || maximumOutboundBytes < 5)
                throw invalid("Missing finite channel resource bounds");
        }
    }

    record Transport(InputStream input, OutputStream output, AutoCloseable closeAction) {
        Transport { Objects.requireNonNull(input); Objects.requireNonNull(output); Objects.requireNonNull(closeAction); }
    }

    record Request(long sequence, String requestId, String sessionId, Kind kind, Command command,
                   Map<String, Object> deadlineAuthorization, Map<String, Object> body) {
        Request { deadlineAuthorization = immutableObject(deadlineAuthorization); body = immutableObject(body); }
        Map<String, Object> wire() {
            return Json.obj("protocol", PROTOCOL, "frame_kind", "REQUEST", "sequence", Long.toString(sequence),
                    "request_id", requestId, "session_id", sessionId == null ? na("Before HELLO") : known(sessionId),
                    "channel_kind", kind.name(), "deadline_authorization_ref", deadlineAuthorization,
                    "command", command.name(), "body", body);
        }
        static Request read(Map<String, Object> m) {
            if ("HELLO".equals(m.get("command")) && !"NOT_APPLICABLE".equals(object(m.get("session_id")).get("state")))
                throw invalid("A new HELLO requires an explicit initial absent session");
            return new Request(dec(m.get("sequence")), text(m, "request_id"), optionalText(m.get("session_id")),
                    Kind.valueOf(text(m, "channel_kind")), Command.valueOf(text(m, "command")),
                    object(m.get("deadline_authorization_ref")), object(m.get("body")));
        }
    }

    record Response(long sequence, String requestId, String sessionId, Command command, Outcome outcome,
                    Map<String, Object> receipt, Map<String, Object> body) {
        Response { receipt = immutableObject(receipt); body = immutableObject(body); }
        Map<String, Object> wire() {
            return Json.obj("protocol", PROTOCOL, "frame_kind", "RESPONSE", "sequence", Long.toString(sequence),
                    "request_id", requestId, "session_id", sessionId == null ? na("Session not established") : known(sessionId),
                    "receipt_ref", receipt, "command", command.name(), "command_outcome", outcome.name(), "body", body);
        }
        static Response read(Map<String, Object> m) {
            return new Response(dec(m.get("sequence")), text(m, "request_id"), optionalText(m.get("session_id")),
                    Command.valueOf(text(m, "command")), Outcome.valueOf(text(m, "command_outcome")),
                    object(m.get("receipt_ref")), object(m.get("body")));
        }
    }

    record Event(long sequence, String sessionId, Map<String, Object> binding, Map<String, Object> operation,
                 String kind, Map<String, Object> evidence, String observedAt) {
        Event { binding = immutableObject(binding); operation = immutableObject(operation); evidence = immutableObject(evidence); }
        Map<String, Object> wire() {
            return Json.obj("protocol", PROTOCOL, "frame_kind", "EVENT", "event_sequence", Long.toString(sequence),
                    "session_id", sessionId, "binding_ref", binding, "operation_id", operation,
                    "event_kind", kind, "event_ref", evidence, "observed_at", observedAt);
        }
        static Event read(Map<String, Object> m) {
            return new Event(dec(m.get("event_sequence")), text(m, "session_id"), object(m.get("binding_ref")),
                    object(m.get("operation_id")), text(m, "event_kind"), object(m.get("event_ref")), text(m, "observed_at"));
        }
    }

    record ReplyProof(Effect effect, String observationIdentity) {
        ReplyProof { Objects.requireNonNull(effect); nonempty(observationIdentity); }
    }

    /** Internal staging allocation on the inherited worker transport. The adopted guard
     * commands and their schemas remain unchanged. No effect start is authorized here. */
    record SlotRequest(long sequence,String requestId,String sessionId,Ref binding,String artifactId,
                       String mediaType,long bytes,boolean metadata,String controllerPayload) {
        SlotRequest {
            nonempty(requestId);nonempty(sessionId);nonempty(artifactId);nonempty(mediaType);
            Objects.requireNonNull(binding);
            if(sequence<0||bytes<0||metadata&&!mediaType.equals("application/json"))throw invalid("Invalid internal staging allocation");
        }
        Map<String,Object> wire(){return Json.obj("protocol",SLOT_PROTOCOL,"frame_kind","WORKER_SLOT_REQUEST","sequence",Long.toString(sequence),
                "request_id",requestId,"session_id",sessionId,"binding_ref",binding.wire(),"artifact_id",artifactId,
                "media_type",mediaType,"bytes",Long.toString(bytes),"metadata",metadata,"controller_payload",controllerPayload);}
        static SlotRequest read(Map<String,Object> m){
            if(!SLOT_PROTOCOL.equals(m.get("protocol"))||!m.keySet().equals(Set.of("protocol","frame_kind","sequence","request_id","session_id","binding_ref","artifact_id","media_type","bytes","metadata","controller_payload"))||!(m.get("metadata") instanceof Boolean metadata))throw invalid("Invalid internal staging request frame");
            return new SlotRequest(dec(m.get("sequence")),text(m,"request_id"),text(m,"session_id"),ref(m,"binding_ref"),
                    text(m,"artifact_id"),text(m,"media_type"),dec(m.get("bytes")),metadata,(String)m.get("controller_payload"));
        }
    }
    record SlotReply(long sequence,String requestId,String sessionId,Map<String,Object> permit,String errorCode) {
        SlotReply {
            nonempty(requestId);nonempty(sessionId);permit=immutableObject(permit);
            if(sequence<0||errorCode==null&&permit.isEmpty()||errorCode!=null&&!permit.isEmpty())throw invalid("Invalid internal staging reply");
        }
        Map<String,Object> wire(){return Json.obj("protocol",SLOT_PROTOCOL,"frame_kind","WORKER_SLOT_RESPONSE","sequence",Long.toString(sequence),
                "request_id",requestId,"session_id",sessionId,"permit",permit,"error_code",errorCode);}
        static SlotReply read(Map<String,Object> m){
            if(!SLOT_PROTOCOL.equals(m.get("protocol"))||!m.keySet().equals(Set.of("protocol","frame_kind","sequence","request_id","session_id","permit","error_code"))||m.get("error_code")!=null&&!(m.get("error_code") instanceof String))throw invalid("Invalid internal staging reply frame");
            return new SlotReply(dec(m.get("sequence")),text(m,"request_id"),text(m,"session_id"),object(m.get("permit")),(String)m.get("error_code"));
        }
    }

    /**
     * Actual trusted supervisor/launcher implements these methods, inaccessible from public API
     * or model payload. Authenticate the private OS peer independently of nonce; authorize actual
     * scope/deadline; verify reference bytes, actor/operation/effect observations and receipt identity.
     * Protective stop survives loss of this transport, independently of an ordinary action grant.
     */
    interface Authority {
        PeerBinding authenticate(Transport transport, Scope scope);
        long authorize(Request request, Scope scope, PeerBinding peer, long callerDeadlineNanos);
        byte[] readVerifiedMetadata(Ref ref, long maximumBytes, Scope scope);
        void verifyReference(Ref ref, Scope scope);
        ReplyProof verifyReply(Request request, Response response, Scope scope, PeerBinding peer);
        void verifyEvent(Event event, Scope scope, PeerBinding peer);
        void retainFrame(String direction, byte[] exactUtf8Body, Scope scope, PeerBinding peer);
        void requestProtectiveStop(Scope scope, PeerBinding peer, String reason);
        default Map<String,Object> reserveWorkerArtifact(SlotRequest request,Scope scope,PeerBinding peer,long deadline){
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual supervised staging allocator unavailable");
        }
    }

    interface Handler { HandlerReply execute(Request request, long absoluteDeadlineNanos); }

    record HandlerReply(String sessionId, Outcome outcome, Map<String, Object> receipt, Map<String, Object> body) {
        HandlerReply { Objects.requireNonNull(outcome); receipt = immutableObject(receipt); body = immutableObject(body); }
    }

    static final class ChannelFailure extends RuntimeException {
        final boolean unknown;
        final String requestId;
        ChannelFailure(String message, boolean unknown, String requestId) {
            super(message); this.unknown = unknown; this.requestId = requestId;
        }
    }

    /** Reserve both frame bounds before allocation or write; partial frame is not refunded. */
    static final class Framing {
        private final InputStream input;
        private final OutputStream output;
        private final long maxIn, maxOut;
        private long inBytes, outBytes;

        Framing(Transport transport, PeerBinding peer) {
            input = transport.input(); output = transport.output();
            maxIn = peer.maximumInboundBytes(); maxOut = peer.maximumOutboundBytes();
        }
        byte[] read() throws IOException {
            if (maxIn - inBytes < 4) throw new IOException("Inbound frame budget exhausted");
            inBytes += 4;
            byte[] header = readExactly(input, 4);
            long length = 0;
            for (byte b : header) length = (length << 8) | (b & 0xffL);
            if (length < 1 || length > MAX_FRAME_BYTES || length > maxIn - inBytes)
                throw new IOException("Invalid or unadmitted frame length");
            inBytes += length;
            return readExactly(input, (int) length);
        }
        synchronized void write(byte[] bytes) throws IOException {
            int n = bytes.length;
            if (n < 1 || n > MAX_FRAME_BYTES || maxOut - outBytes < 4L + n)
                throw new IOException("Outbound frame budget exhausted");
            outBytes += 4L + n;
            output.write(new byte[]{(byte) (n >>> 24), (byte) (n >>> 16), (byte) (n >>> 8), (byte) n});
            output.write(bytes); output.flush();
        }
        private static byte[] readExactly(InputStream stream, int size) throws IOException {
            byte[] bytes = new byte[size]; int offset = 0;
            while (offset < size) {
                int n = stream.read(bytes, offset, size - offset);
                if (n < 0) throw new EOFException("Incomplete private channel frame");
                if (n == 0) throw new IOException("Non-progressing private channel read");
                offset += n;
            }
            return bytes;
        }
    }

    record StateSnapshot(Ref binding, boolean workerStarted, boolean workerDone, boolean stopped,
                         boolean finalized, boolean eligible, boolean publicationAttempted,
                         boolean publicationObserved, boolean unknown, Map<String, String> leaseStates) {}

    /** The provider shares this instance between its controller and worker sessions. */
    static final class RunState {
        private final Map<String, Object> identity;
        private final Ref providerProfile, authorization, resourceProfile, hostProfile;
        private Ref capability, binding, finalEvidence;
        private boolean workerAttempted, workerStarted, workerDone, stopped, finalized, eligible;
        private boolean publicationAttempted, publicationObserved, unknown;
        private final Map<String, ImportState> imports = new LinkedHashMap<>();
        private final Set<String> inputIds = new HashSet<>(), inputSlots = new HashSet<>();
        private final Map<String, String> stages = new LinkedHashMap<>();
        private final Set<String> exitedStages = new HashSet<>();
        private final Set<Ref> actionPlans = new HashSet<>(), effectEvents = new HashSet<>();
        private final Map<String, Lease> leases = new LinkedHashMap<>();
        private final Map<Ref, Lease> leaseRefs = new HashMap<>();

        RunState(Scope scope) {
            identity = scope.identity(); providerProfile = scope.providerProfile(); authorization = scope.authorization();
            resourceProfile = scope.resourceProfile(); hostProfile = scope.hostProfile(); binding = scope.workerBinding();
            // A new controller attached to a prior binding is an observer/reconciler, not a new launch authority.
            if (scope.kind() == Kind.CONTROLLER && binding != null) {
                workerAttempted = true; stopped = true; unknown = true;
            }
        }
        private synchronized void attach(Scope scope) {
            same(identity, scope.identity(), "run identity"); same(providerProfile, scope.providerProfile(), "provider profile");
            same(authorization, scope.authorization(), "authorization"); same(resourceProfile, scope.resourceProfile(), "resource profile");
            same(hostProfile, scope.hostProfile(), "host profile");
            if (scope.kind() == Kind.WORKER) same(binding, scope.workerBinding(), "worker guard binding");
        }
        synchronized StateSnapshot snapshot() {
            Map<String, String> states = new LinkedHashMap<>();
            leases.forEach((key, lease) -> states.put(key, lease.state.name()));
            return new StateSnapshot(binding, workerStarted, workerDone, stopped, finalized, eligible,
                    publicationAttempted, publicationObserved, unknown, Map.copyOf(states));
        }
        private void requireBinding(Ref ref) { same(binding, ref, "guard binding"); }
        private void requireActive() {
            if (binding == null || stopped || unknown || finalized || workerDone || !workerStarted)
                throw invalid("No active admitted worker scope");
        }
        private void markUnknown() {
            unknown = true; stopped = true; eligible = false;
            leases.values().forEach(lease -> {
                if (Set.of(LeaseState.RESERVED, LeaseState.ACTIVATING, LeaseState.START_INTENT, LeaseState.STARTED).contains(lease.state))
                    lease.state = LeaseState.UNKNOWN;
            });
        }
    }

    private static final class ImportState {
        final long total;
        final String expectedHash;
        long offset;
        boolean complete;
        ImportState(long total, String expectedHash) { this.total = total; this.expectedHash = expectedHash; }
    }

    private static final class Lease {
        final String id, session, operation, actor;
        final Ref plan, reservation, binding;
        final String expiresAt;
        LeaseState state = LeaseState.RESERVED;
        boolean intentReported;
        Lease(Map<String, Object> metadata) {
            id = text(metadata, "lease_id"); session = text(metadata, "session_id");
            operation = text(metadata, "operation_id"); actor = text(metadata, "actor_id");
            plan = ref(metadata, "action_plan_ref"); reservation = ref(metadata, "reservation_ref");
            binding = ref(metadata, "binding_ref"); expiresAt = text(metadata, "expires_at");
        }
        void match(Map<String, Object> metadata) {
            same(id, text(metadata, "lease_id"), "lease identity"); same(session, text(metadata, "session_id"), "lease session");
            same(operation, text(metadata, "operation_id"), "lease operation"); same(actor, text(metadata, "actor_id"), "lease actor");
            same(plan, ref(metadata, "action_plan_ref"), "lease plan"); same(reservation, ref(metadata, "reservation_ref"), "lease reservation");
            same(binding, ref(metadata, "binding_ref"), "lease binding"); same(expiresAt, text(metadata, "expires_at"), "lease expiry");
        }
    }

    private record Pending(Request request, Map<String, Object> plan, Lease lease) {}

    private static final class SessionState {
        private final Scope scope;
        private final RunState run;
        private final Authority authority;
        private final PeerBinding peer;
        private final boolean serverSide;
        private final Set<String> requestIds = new HashSet<>();
        private final Set<Ref> receipts = new HashSet<>();
        private String session;
        private long lastRequest = -1, lastResponse = -1, lastEvent = -1;
        private Pending pending;
        private boolean closed;

        SessionState(Scope scope, RunState run, Authority authority, PeerBinding peer, boolean serverSide) {
            this.scope = scope; this.run = run; this.authority = authority; this.peer = peer;
            this.serverSide = serverSide;
            run.attach(scope);
        }
        String sessionId() { synchronized (run) { return session; } }

        void prepareSlot(SlotRequest q){
            synchronized(run){
                if((scope.kind()==Kind.CONTROLLER)!=(q.controllerPayload()!=null)||closed||pending!=null||session==null||run.stopped||run.unknown||scope.kind()==Kind.WORKER&&run.workerDone||
                        q.sequence()<=lastRequest||requestIds.size()>=peer.maximumRequests()||!requestIds.add(q.requestId()))
                    throw invalid("Invalid or unavailable internal worker allocation session");
                same(session,q.sessionId(),"internal staging session");same(run.binding,q.binding(),"internal staging binding");
                lastRequest=q.sequence();
            }
        }
        void acceptSlot(SlotRequest q,SlotReply r){
            synchronized(run){
                if(r.sequence()!=q.sequence()||r.sequence()<=lastResponse||!q.requestId().equals(r.requestId()))throw invalid("Uncorrelated internal staging response");
                same(session,r.sessionId(),"internal staging response session");lastResponse=r.sequence();
                if(scope.kind()==Kind.CONTROLLER&&q.artifactId().equals("controller-worker-terminal")&&r.errorCode()==null){
                    Ref receipt=Ref.read(r.permit().get("terminal_observation_ref"));authority.verifyReference(receipt,scope);
                    run.workerDone=true;
                }
            }
        }

        void prepare(Request q) {
            synchronized (run) {
                if (closed || pending != null || q.kind() != scope.kind() || q.sequence() <= lastRequest
                        || requestIds.contains(q.requestId()) || requestIds.size() >= peer.maximumRequests())
                    throw invalid("Invalid, duplicate, or concurrent guard request");
                if (q.command() == Command.HELLO) {
                    if (session != null || q.sessionId() != null) throw invalid("Duplicate or foreign HELLO");
                } else {
                    if (session == null) throw invalid("Guard session has not been authenticated");
                    same(session, q.sessionId(), "request session");
                }
                if (scope.kind() == Kind.WORKER && Set.of(Command.PROBE, Command.ARM, Command.START_WORKER,
                        Command.FINALIZE_WORKER, Command.PUBLISH, Command.APPEND_FAILURE_EVIDENCE,
                        Command.RECONCILE, Command.CLOSE).contains(q.command())) throw invalid("Controller-only guard command");
                if (scope.kind() == Kind.CONTROLLER && Set.of(Command.WORKER_DONE, Command.STAGE_BOUNDARY).contains(q.command()))
                    throw invalid("Worker-only guard command");
                if (Set.of(Command.ARM, Command.START_WORKER, Command.IMPORT_BEGIN, Command.IMPORT_CHUNK,
                        Command.IMPORT_END, Command.RESERVE_ACTION, Command.START_ACTION, Command.PUBLISH,
                        Command.APPEND_FAILURE_EVIDENCE).contains(q.command()) && optionalRef(q.deadlineAuthorization()) == null)
                    throw invalid("External action requires a bound deadline authorization");
                Map<String, Object> b = q.body(), plan = null;
                Lease lease = null;
                switch (q.command()) {
                    case HELLO -> {
                        same(scope.providerProfile(), ref(b, "provider_profile_ref"), "HELLO profile");
                        same(scope.kind().name(), text(b, "channel_kind"), "HELLO channel kind");
                        Map<String, Object> profile = metadata(scope.providerProfile(), PROVIDER_SCHEMA, "ProviderProfile");
                        same(scope.hostProfile(), ref(profile, "host_profile_ref"), "provider host profile");
                        if ("BLOCKED".equals(profile.get("state"))) throw invalid("Provider profile blocked");
                        if (scope.kind() == Kind.WORKER) {
                            if (serverSide && !run.workerAttempted) throw invalid("Worker connection precedes the actual launch admission");
                            same(scope.workerBinding(), optionalRef(b.get("session_binding_ref")), "worker HELLO binding");
                            Map<String, Object> binding = metadata(scope.workerBinding(), GUARD_SCHEMA, "GuardBinding");
                            for (String field : List.of("task_id", "run_id", "request_revision")) same(run.identity.get(field), binding.get(field), "worker " + field);
                            same(scope.authorization(), ref(binding, "authorization_ref"), "worker authority");
                            same(scope.resourceProfile(), ref(binding, "resource_profile_ref"), "worker resource profile");
                            same(scope.hostProfile(), ref(binding, "host_profile_ref"), "worker host profile");
                            if (!Set.of("ARMED", "START_OBSERVED").contains(text(binding, "state"))) throw invalid("Worker guard not established");
                        }
                    }
                    case PROBE -> {
                        if (run.binding != null || run.capability != null) throw invalid("PROBE cannot replace established controls");
                        matchScopeRefs(b);
                    }
                    case ARM -> {
                        if (run.binding != null || run.stopped || run.unknown || run.capability == null)
                            throw invalid("ARM requires an established capability snapshot");
                        matchScopeRefs(b); same(run.capability, ref(b, "capability_snapshot_ref"), "ARM capability");
                    }
                    case START_WORKER -> {
                        if (run.binding == null || run.workerAttempted || run.stopped || run.unknown) throw invalid("Worker start unavailable or already used");
                        plan = metadata(ref(b, "worker_launch_plan_ref"), PROVIDER_SCHEMA, "WorkerLaunchPlan"); checkPlan(plan);
                        run.workerAttempted = true;
                    }
                    case IMPORT_BEGIN -> {
                        run.requireActive(); run.requireBinding(ref(b, "binding_ref"));
                        same(scope.authorization(), ref(b, "authorization_ref"), "import authorization"); dec(b.get("size_bytes"));
                        String input = text(b, "input_id"), slot = text(b, "private_target_slot");
                        if (run.inputIds.contains(input) || run.inputSlots.contains(slot)) throw invalid("Input or private slot already used");
                        run.inputIds.add(input); run.inputSlots.add(slot);
                    }
                    case IMPORT_CHUNK -> {
                        run.requireActive(); ImportState i = importing(b); long n = dec(b.get("raw_size_bytes"));
                        if (dec(b.get("offset_bytes")) != i.offset || n < 1 || n > MAX_IMPORT_CHUNK_BYTES || n > i.total - i.offset)
                            throw invalid("Input chunk offset or bound differs");
                        validateBase64Shape(text(b, "chunk_base64"), n);
                    }
                    case IMPORT_END -> {
                        run.requireActive(); ImportState i = importing(b);
                        if (i.offset != i.total || dec(b.get("size_bytes")) != i.total) throw invalid("Incomplete ordered import");
                        String declared = optionalText(b.get("sha256"));
                        if (i.expectedHash != null && declared != null) same(i.expectedHash, declared, "input digest");
                    }
                    case STAGE_BOUNDARY -> {
                        run.requireActive(); run.requireBinding(ref(b, "binding_ref")); same(run.identity, b.get("identity"), "stage run");
                        if (run.imports.values().stream().anyMatch(i -> !i.complete)) throw invalid("Input import unfinished");
                        String id = text(b, "operation_id"), stage = text(b, "stage");
                        if (text(b, "transition").equals("ENTER")) {
                            if (run.stages.containsKey(id) || run.exitedStages.contains(id)) throw invalid("Duplicate stage entry");
                        } else if (!stage.equals(run.stages.get(id))) throw invalid("Stage exit differs from observed entry");
                    }
                    case RESERVE_ACTION -> {
                        run.requireActive(); Ref planRef = ref(b, "action_plan_ref");
                        plan = metadata(planRef, PROVIDER_SCHEMA, "ActionPlan"); checkPlan(plan);
                        if (!run.actionPlans.add(planRef)) throw invalid("Action plan already submitted");
                    }
                    case START_ACTION -> {
                        run.requireActive(); lease = activeLease(b); same(lease.plan, ref(b, "action_plan_ref"), "lease action plan");
                        if (lease.state != LeaseState.RESERVED) throw invalid("Effect lease already activated");
                        lease.state = LeaseState.ACTIVATING;
                    }
                    case REPORT_EFFECT -> {
                        lease = activeLease(b); checkEffectTransition(lease, Effect.valueOf(text(b, "observed_kind")));
                        if (!run.effectEvents.add(ref(b, "effect_event_ref"))) throw invalid("Effect event already reported");
                    }
                    case SETTLE_ACTION -> {
                        lease = activeLease(b);
                        if (!Set.of(LeaseState.COMPLETED, LeaseState.PARTIAL, LeaseState.UNSTARTED, LeaseState.UNKNOWN).contains(lease.state))
                            throw invalid("Settlement needs actual terminal or unknown observation");
                    }
                    case OBSERVE, RECONCILE, HEARTBEAT -> run.requireBinding(ref(b, "binding_ref"));
                    case WORKER_DONE -> {
                        run.requireBinding(ref(b, "binding_ref"));
                        if (!run.workerStarted || run.workerDone) throw invalid("Absent or duplicate worker completion");
                        if (!run.stages.isEmpty() && !run.stopped && !run.unknown) throw invalid("Unclosed actual stage boundaries");
                    }
                    case STOP -> { run.requireBinding(ref(b, "binding_ref")); run.stopped = true; run.eligible = false; }
                    case FINALIZE_WORKER -> {
                        run.requireBinding(ref(b, "binding_ref"));
                        if (run.finalized || serverSide && run.workerStarted && !run.workerDone && !run.stopped && !run.unknown)
                            throw invalid("Finalization requires terminal worker/stop evidence");
                        if (!serverSide && !run.stopped && optionalRef(b.get("worker_terminal_payload_ref")) == null)
                            throw invalid("Normal finalization requires actual terminal worker payload");
                    }
                    case PUBLISH -> {
                        if (!run.finalized || !run.eligible || run.unknown || run.stopped || run.publicationAttempted
                                || run.leases.values().stream().anyMatch(l -> l.state != LeaseState.SETTLED)) throw invalid("Ordinary publication not admitted");
                        plan = metadata(ref(b, "commit_ticket_ref"), PROVIDER_SCHEMA, "CommitTicket");
                        same(run.identity, plan.get("identity"), "commit run"); run.requireBinding(ref(plan, "binding_ref"));
                        same(run.finalEvidence, ref(plan, "final_resource_evidence_ref"), "commit final resource evidence");
                        same(q.requestId(), text(plan, "request_id"), "commit ticket request");
                        run.publicationAttempted = true;
                    }
                    case APPEND_FAILURE_EVIDENCE -> {
                        if (run.eligible && !run.unknown && !run.stopped) throw invalid("Failure evidence outside actual gate outcome");
                        plan = metadata(ref(b, "failure_evidence_ticket_ref"), PROVIDER_SCHEMA, "FailureEvidenceTicket");
                        same(run.identity, plan.get("identity"), "failure evidence run"); same(q.requestId(), text(plan, "request_id"), "failure ticket request");
                    }
                    case CLOSE -> {
                        same(run.binding, optionalRef(b.get("binding_ref")), "terminal guard binding");
                        if (run.binding != null && (!run.finalized || run.unknown || run.leases.values().stream().anyMatch(l -> l.state != LeaseState.SETTLED)))
                            throw invalid("Unsettled scope cannot be retired");
                    }
                }
                lastRequest = q.sequence(); requestIds.add(q.requestId()); pending = new Pending(q, plan, lease);
            }
        }

        private void matchScopeRefs(Map<String, Object> b) {
            same(scope.providerProfile(), ref(b, "provider_profile_ref"), "provider scope");
            same(scope.authorization(), ref(b, "authorization_ref"), "grant scope");
            same(scope.resourceProfile(), ref(b, "resource_profile_ref"), "resource scope");
            if (b.containsKey("host_profile_ref")) same(scope.hostProfile(), ref(b, "host_profile_ref"), "host scope");
        }
        private void checkPlan(Map<String, Object> plan) {
            same(run.identity, plan.get("identity"), "plan identity"); run.requireBinding(ref(plan, "binding_ref"));
            same(scope.authorization(), ref(plan, "authorization_ref"), "plan authority");
            same(scope.resourceProfile(), ref(plan, "resource_profile_ref"), "plan resource profile");
        }
        private ImportState importing(Map<String, Object> b) {
            ImportState i = run.imports.get(text(b, "import_id"));
            if (i == null || i.complete) throw invalid("Unknown or completed import");
            return i;
        }
        private Lease activeLease(Map<String, Object> b) {
            Lease lease = run.leaseRefs.get(ref(b, "lease_ref"));
            // Authority additionally verifies actual actor/session permission for a mediated action.
            if (lease == null || lease.state == LeaseState.SETTLED) throw invalid("Unknown or settled effect lease");
            if (scope.kind() == Kind.WORKER) same(session, lease.session, "worker lease session");
            return lease;
        }
        private Map<String, Object> metadata(Ref reference, String asset, String definition) {
            long cap = 16_777_216L;
            if (reference.sizeBytes() > cap) throw invalid("Guard metadata exceeds adopted per-file bound");
            byte[] bytes = authority.readVerifiedMetadata(reference, cap, scope);
            if (bytes.length != reference.sizeBytes() || !sha(bytes).equals(reference.sha256())) throw invalid("Guard metadata identity differs");
            Object parsed = Json.parse(bytes); schema(asset, definition, parsed);
            // This is a private freshly parsed metadata tree; it has the separate per-file bound.
            return object(parsed);
        }

        void accept(Response response, ReplyProof proof) {
            synchronized (run) {
                if (pending == null) throw invalid("Unsolicited guard response");
                Request q = pending.request();
                if (response.sequence() <= lastResponse || !response.requestId().equals(q.requestId()) || response.command() != q.command())
                    throw invalid("Response does not correlate with pending request");
                if (q.command() != Command.HELLO) same(session, response.sessionId(), "response session");
                lastResponse = response.sequence();
                if (response.outcome() != Outcome.ACKNOWLEDGED) {
                    String effects = text(response.body(), "effects_state");
                    if (response.outcome() == Outcome.UNKNOWN || effects.equals("UNKNOWN") || effects.equals("STARTED")
                            || proof.effect() == Effect.UNKNOWN) run.markUnknown();
                    else if (effects.equals("OBSERVED") || effects.equals("PARTIAL")) {
                        run.stopped = true; run.eligible = false;
                        if (pending.lease() != null && proof.effect() == Effect.COMPLETED) pending.lease().state = LeaseState.COMPLETED;
                        else if (pending.lease() != null && proof.effect() == Effect.PARTIAL) pending.lease().state = LeaseState.PARTIAL;
                        else if (pending.lease() != null) run.markUnknown();
                    }
                    else if (pending.lease() != null && q.command() == Command.START_ACTION) {
                        // The one-use activation cannot be resent; separate actual no-start settlement is required.
                        if (proof.effect() == Effect.PROVED_UNSTARTED) pending.lease().state = LeaseState.UNSTARTED;
                        else run.markUnknown();
                    }
                    pending = null;
                    return;
                }
                Ref receipt = optionalRef(response.receipt());
                if (receipt == null) throw invalid("Acknowledgment has no actual receipt");
                authority.verifyReference(receipt, scope);
                if (!receipts.add(receipt)) throw invalid("Command receipt already used");
                Map<String, Object> b = response.body();
                if (proof.effect() == Effect.UNKNOWN && q.command() != Command.RECONCILE) run.markUnknown();
                switch (q.command()) {
                    case HELLO -> {
                        same(response.sessionId(), text(b, "session_id"), "HELLO session");
                        same(scope.providerProfile(), ref(b, "provider_profile_ref"), "HELLO provider");
                        same(peer.actualProviderIdentity(), ref(b, "actual_provider_identity_ref"), "actual provider identity");
                        authority.verifyReference(ref(b, "session_scope_ref"), scope);
                        session = response.sessionId();
                        // Authority must have verified actual guarded worker identity and membership.
                        if (scope.kind() == Kind.WORKER) run.workerStarted = true;
                    }
                    case PROBE -> {
                        Ref c = ref(b, "capability_snapshot_ref"); Map<String, Object> v = metadata(c, PROVIDER_SCHEMA, "CapabilitySnapshot");
                        same(scope.providerProfile(), ref(v, "provider_profile_ref"), "capability provider");
                        same(peer.actualProviderIdentity(), ref(v, "actual_provider_identity_ref"), "capability provider identity");
                        if (!text(v, "state").equals("ESTABLISHED")
                                || !Json.array(v.get("available_control_ids")).containsAll(Json.array(q.body().get("required_control_ids")))) {
                            run.stopped = true; run.eligible = false;
                        } else run.capability = c;
                    }
                    case ARM -> {
                        Ref binding = ref(b, "guard_binding_ref"); Map<String, Object> v = metadata(binding, GUARD_SCHEMA, "GuardBinding");
                        for (String field : List.of("task_id", "run_id", "request_revision")) same(run.identity.get(field), v.get(field), "binding " + field);
                        same(scope.authorization(), ref(v, "authorization_ref"), "binding authority");
                        same(scope.resourceProfile(), ref(v, "resource_profile_ref"), "binding profile");
                        same(scope.hostProfile(), ref(v, "host_profile_ref"), "binding host");
                        if (!text(v, "state").equals("ARMED")) {
                            run.binding = binding; run.stopped = true; run.eligible = false; break;
                        }
                        Ref m = ref(b, "measurement_plan_ref");
                        same(m, optionalRef(v.get("measurement_plan_ref")), "binding measurement plan");
                        Map<String, Object> plan = metadata(m, GUARD_SCHEMA, "MeasurementPlan");
                        if (!text(plan, "state").equals("READY")) {
                            run.binding = binding; run.stopped = true; run.eligible = false; break;
                        }
                        same(run.identity.get("run_id"), plan.get("run_id"), "measurement run");
                        run.binding = binding;
                    }
                    case START_WORKER -> {
                        if (proof.effect() == Effect.PROVED_UNSTARTED) { run.stopped = true; run.eligible = false; break; }
                        if (proof.effect() != Effect.START_OBSERVED) { run.markUnknown(); break; }
                        run.workerStarted = true;
                    }
                    case IMPORT_BEGIN -> {
                        String id = text(b, "import_id");
                        if (run.imports.containsKey(id) || dec(b.get("accepted_offset")) != 0) throw invalid("Invalid initial import observation");
                        run.imports.put(id, new ImportState(dec(q.body().get("size_bytes")), optionalText(q.body().get("expected_sha256"))));
                    }
                    case IMPORT_CHUNK -> {
                        ImportState i = importing(q.body()); same(q.body().get("import_id"), b.get("import_id"), "input import identity");
                        long next = i.offset + dec(q.body().get("raw_size_bytes"));
                        if (dec(b.get("accepted_offset")) != next) throw invalid("Input acknowledgment offset differs");
                        i.offset = next;
                    }
                    case IMPORT_END -> {
                        ImportState i = importing(q.body()); same(q.body().get("import_id"), b.get("import_id"), "terminal import identity");
                        Ref source = ref(b, "source_ref"); if (source.sizeBytes() != i.total) throw invalid("Imported input length differs");
                        if (i.expectedHash != null) same(i.expectedHash, source.sha256(), "actual imported digest");
                        String requested = optionalText(q.body().get("sha256"));
                        if (requested != null) same(requested, source.sha256(), "terminal declared digest");
                        authority.verifyReference(source, scope); i.complete = true;
                    }
                    case STAGE_BOUNDARY -> {
                        String id = text(q.body(), "operation_id");
                        if (text(q.body(), "transition").equals("ENTER")) run.stages.put(id, text(q.body(), "stage"));
                        else { run.stages.remove(id); run.exitedStages.add(id); }
                    }
                    case RESERVE_ACTION -> {
                        Ref r = ref(b, "lease_ref"); Map<String, Object> v = metadata(r, PROVIDER_SCHEMA, "EffectLease");
                        Lease lease = new Lease(v);
                        if (!text(v, "state").equals("RESERVED") || run.leases.containsKey(lease.id)) throw invalid("Duplicate or active new lease");
                        same(session, lease.session, "reserved lease session"); run.requireBinding(lease.binding);
                        same(ref(q.body(), "action_plan_ref"), lease.plan, "reserved action plan");
                        same(ref(b, "reservation_ref"), lease.reservation, "effect reservation");
                        same(text(pending.plan(), "actor_id"), lease.actor, "lease actor");
                        same(text(pending.plan(), "operation_id"), lease.operation, "lease operation");
                        same(text(pending.plan(), "expires_at"), lease.expiresAt, "lease expiry");
                        run.leases.put(lease.id, lease); run.leaseRefs.put(r, lease);
                    }
                    case START_ACTION -> {
                        Lease lease = pending.lease(); Ref r = ref(b, "lease_ref");
                        Map<String, Object> v = metadata(r, PROVIDER_SCHEMA, "EffectLease"); lease.match(v);
                        if (proof.effect() == Effect.START_INTENT) lease.state = LeaseState.START_INTENT;
                        else if (proof.effect() == Effect.START_OBSERVED) lease.state = LeaseState.STARTED;
                        else { lease.state = LeaseState.UNKNOWN; run.markUnknown(); }
                        run.leaseRefs.put(r, lease);
                    }
                    case REPORT_EFFECT -> {
                        Effect e = Effect.valueOf(text(q.body(), "observed_kind")); same(e, proof.effect(), "actual effect observation kind");
                        updateEffect(pending.lease(), e); if (e == Effect.UNKNOWN) run.markUnknown();
                    }
                    case SETTLE_ACTION -> {
                        Lease lease = pending.lease();
                        if (lease.state == LeaseState.UNKNOWN || proof.effect() == Effect.UNKNOWN) { run.markUnknown(); break; }
                        Effect expected = switch (lease.state) {
                            case COMPLETED -> Effect.COMPLETED;
                            case PARTIAL -> Effect.PARTIAL;
                            case UNSTARTED -> Effect.PROVED_UNSTARTED;
                            default -> throw invalid("Settlement has no observed terminal state");
                        };
                        same(expected, proof.effect(), "settlement observation"); lease.state = LeaseState.SETTLED;
                    }
                    case WORKER_DONE -> run.workerDone = true;
                    case FINALIZE_WORKER -> finalizeEvidence(b);
                    case PUBLISH -> {
                        if (proof.effect() == Effect.COMPLETED) run.publicationObserved = true;
                        else if (proof.effect() == Effect.PROVED_UNSTARTED) { run.stopped = true; run.eligible = false; }
                        else run.markUnknown();
                    }
                    case STOP -> { run.stopped = true; run.eligible = false; if (proof.effect() == Effect.UNKNOWN) run.markUnknown(); }
                    case CLOSE -> closed = true;
                    case OBSERVE, APPEND_FAILURE_EVIDENCE, RECONCILE, HEARTBEAT -> { /* independent actual observation verified */ }
                }
                pending = null;
            }
        }

        private void finalizeEvidence(Map<String, Object> b) {
            Ref finalRef = ref(b, "final_resource_evidence_ref");
            Map<String, Object> e = metadata(finalRef, GUARD_SCHEMA, "FinalResourceEvidence"); run.requireBinding(ref(e, "binding_ref"));
            Map<String, Object> o = metadata(ref(b, "execution_guard_observation_ref"), GUARD_SCHEMA, "ExecutionGuardObservation");
            run.requireBinding(ref(o, "binding_ref")); same(finalRef, optionalRef(o.get("final_resource_evidence_ref")), "terminal resource evidence");
            run.finalEvidence = finalRef; run.finalized = true;
            run.eligible = !run.unknown && !run.stopped && run.workerStarted && (!serverSide || run.workerDone) && run.stages.isEmpty()
                    && run.leases.values().stream().allMatch(l -> l.state == LeaseState.SETTLED)
                    && Boolean.TRUE.equals(e.get("normal_publication_eligible")) && "PASS".equals(e.get("resource_result"))
                    && "COMPLETE".equals(e.get("required_evidence_state")) && Boolean.TRUE.equals(optional(e.get("payload_quiescent")))
                    && Boolean.FALSE.equals(optional(e.get("resource_violation_observed"))) && !"UNKNOWN".equals(o.get("result_state"));
        }

        boolean activeLiveness() {
            synchronized (run) { return session != null && run.workerStarted && !run.finalized && !closed && !run.workerDone; }
        }
        boolean expectedEnd() { synchronized (run) { return closed || scope.kind() == Kind.WORKER && run.workerDone; } }

        boolean loss(boolean maybeSent) {
            synchronized (run) {
                boolean uncertain = run.workerStarted || maybeSent && pending != null && pending.request().command() != Command.HELLO
                        && pending.request().command() != Command.PROBE;
                if (uncertain) run.markUnknown(); else { run.stopped = true; run.eligible = false; }
                pending = null; closed = true;
                return uncertain;
            }
        }
        void acceptEvent(Event event) {
            synchronized (run) {
                if (closed || session == null || !session.equals(event.sessionId()) || event.sequence() <= lastEvent)
                    throw invalid("Invalid event sequence/session");
                if (run.binding != null) same(run.binding, optionalRef(event.binding()), "event binding");
                Ref observed = optionalRef(event.evidence());
                if (observed == null) {
                    if (run.workerStarted) run.markUnknown(); else { run.stopped = true; run.eligible = false; }
                    if (event.kind().equals("HEARTBEAT")) throw invalid("Heartbeat lacks actual observation evidence");
                }
                if (serverSide && Set.of("ACTUAL_EFFECT_START", "ACTUAL_EFFECT_OBSERVED").contains(event.kind())) {
                    String operation = optionalText(event.operation());
                    if (operation == null || run.leases.values().stream().noneMatch(l -> l.operation.equals(operation)))
                        throw invalid("Effect event has no correlated operation lease");
                }
                lastEvent = event.sequence();
                if (Set.of("LIMIT", "STOP", "CHANNEL_LOSS").contains(event.kind())) {
                    run.stopped = true; run.eligible = false;
                    if (event.kind().equals("CHANNEL_LOSS") || optionalRef(event.evidence()) == null) run.markUnknown();
                }
            }
        }
    }

    private static void checkEffectTransition(Lease lease, Effect observed) {
        boolean allowed = switch (observed) {
            case START_INTENT -> lease.state == LeaseState.START_INTENT && !lease.intentReported;
            case START_OBSERVED -> lease.state == LeaseState.START_INTENT;
            case COMPLETED, PARTIAL -> lease.state == LeaseState.STARTED;
            case PROVED_UNSTARTED -> lease.state == LeaseState.RESERVED || lease.state == LeaseState.START_INTENT;
            case UNKNOWN -> lease.state != LeaseState.SETTLED;
            case NOT_APPLICABLE -> false;
        };
        if (!allowed) throw invalid("Effect observation conflicts with one-use lease state");
    }
    private static void updateEffect(Lease lease, Effect observed) {
        checkEffectTransition(lease, observed);
        if (observed == Effect.START_INTENT) lease.intentReported = true;
        lease.state = switch (observed) {
            case START_INTENT -> LeaseState.START_INTENT;
            case START_OBSERVED -> LeaseState.STARTED;
            case COMPLETED -> LeaseState.COMPLETED;
            case PARTIAL -> LeaseState.PARTIAL;
            case PROVED_UNSTARTED -> LeaseState.UNSTARTED;
            case UNKNOWN -> LeaseState.UNKNOWN;
            case NOT_APPLICABLE -> throw invalid("No actual effect observation");
        };
    }

    private record Received(Response response, ChannelFailure failure) {}

    private abstract static class Endpoint implements AutoCloseable {
        final Scope scope;
        final RunState run;
        final Authority authority;
        final PeerBinding peer;
        final Transport transport;
        final Framing framing;
        final SessionState state;
        final ExecutorService writes = daemonExecutor("aic-guard-write");
        private final AtomicBoolean ended = new AtomicBoolean();
        private final AtomicBoolean protectiveStopRequested = new AtomicBoolean();
        volatile ChannelFailure failure;

        Endpoint(Transport transport, Scope scope, Authority authority, RunState run, boolean serverSide) {
            this.transport = Objects.requireNonNull(transport); this.scope = Objects.requireNonNull(scope);
            this.authority = Objects.requireNonNull(authority); this.run = Objects.requireNonNull(run);
            peer = Objects.requireNonNull(authority.authenticate(transport, scope), "actual peer binding");
            framing = new Framing(transport, peer); state = new SessionState(scope, run, authority, peer, serverSide);
        }

        final long authorize(Request request, long hint) {
            long approved = authority.authorize(request, scope, peer, hint);
            long now = System.nanoTime(), allowed = Math.min(hint - now, approved - now);
            if (allowed <= 0) throw invalid("Guard command deadline is not available");
            return now + allowed;
        }

        final void send(Map<String, Object> frame, long deadline, AtomicInteger sent) throws IOException, TimeoutException {
            byte[] bytes = encode(frame);
            Future<?> future = writes.submit(() -> {
                if (deadline - System.nanoTime() <= 0) throw new ChannelFailure("Private write deadline expired before start", false, null);
                authority.retainFrame("OUTBOUND_PREPARED", bytes.clone(), scope, peer);
                if (deadline - System.nanoTime() <= 0) throw new ChannelFailure("Private write deadline expired before start", false, null);
                if (!sent.compareAndSet(0, 1)) return;
                try {
                    framing.write(bytes);
                    sent.set(2);
                    authority.retainFrame("OUTBOUND", bytes.clone(), scope, peer);
                } catch (IOException e) { throw new ChannelFailure("Private channel write interrupted", true, null); }
            });
            try { await(future, deadline); }
            catch (IOException | TimeoutException | RuntimeException e) {
                sent.compareAndSet(0, -1); future.cancel(true); throw e;
            }
        }

        final void stopChannel(String reason, boolean maybeSent, String requestId) {
            if (!ended.compareAndSet(false, true)) return;
            // Do not wait for a metadata read or state monitor before protective stop is dispatched.
            requestProtectiveStop(reason);
            boolean unknown = state.loss(maybeSent);
            failure = new ChannelFailure(reason, unknown, requestId);
            channelEnded();
            shutTransport();
        }

        final void stopIfUncertain() {
            if (run.snapshot().unknown()) requestProtectiveStop("Actual guard observation unresolved");
        }

        final void stopForEvent(Event event) {
            if (Set.of("LIMIT", "CHANNEL_LOSS").contains(event.kind()))
                requestProtectiveStop("Actual scoped guard event: " + event.kind());
            else stopIfUncertain();
        }

        private void requestProtectiveStop(String reason) {
            // The actual provider owns the surviving stop function; never await it through the failed stream.
            if (protectiveStopRequested.compareAndSet(false, true))
                daemonThread("aic-guard-protective-stop", () -> authority.requestProtectiveStop(scope, peer, reason)).start();
        }

        final boolean ended() { return ended.get(); }

        final ChannelFailure stoppedFailure(String reason, String requestId) {
            ChannelFailure observed = failure;
            return observed != null ? observed : new ChannelFailure(reason, run.snapshot().unknown(), requestId);
        }

        void channelEnded() {}

        private void shutTransport() {
            writes.shutdownNow();
            daemonThread("aic-guard-close-transport", () -> {
                try { transport.closeAction().close(); } catch (Exception ignored) { /* no quiescence inference */ }
            }).start();
        }

        @Override public void close() {
            if (!state.expectedEnd()) { stopChannel("Private channel closed without terminal observation", true, null); return; }
            if (ended.compareAndSet(false, true)) { channelEnded(); shutTransport(); }
        }
    }

    static final class Client extends Endpoint {
        private final ArrayBlockingQueue<Received> inbound = new ArrayBlockingQueue<>(MAX_PENDING_FRAMES);
        private final ArrayBlockingQueue<SlotReply> slotInbound=new ArrayBlockingQueue<>(1);
        private final AtomicBoolean busy = new AtomicBoolean();
        private final String nonce;
        private final ScheduledExecutorService watchdog;
        private volatile long lastHeartbeat = System.nanoTime();
        private volatile AtomicInteger currentSend;
        private volatile Request currentRequest;
        private volatile SlotRequest currentSlot;
        private volatile boolean heartbeatRequired;
        private long nextSequence;

        Client(Transport transport, Scope scope, Authority authority, RunState run) {
            super(transport, scope, authority, run, false);
            byte[] nonceBits = new byte[32]; new SecureRandom().nextBytes(nonceBits);
            nonce = HexFormat.of().formatHex(nonceBits);
            watchdog = Executors.newSingleThreadScheduledExecutor(r -> daemonThread("aic-guard-heartbeat", r));
            watchdog.scheduleAtFixedRate(() -> {
                if (!ended() && heartbeatRequired && System.nanoTime() - lastHeartbeat > MAX_HEARTBEAT_GAP_NS)
                    stopChannel("Required authenticated guard heartbeat missing", true, null);
            }, HEARTBEAT_PERIOD_NS, HEARTBEAT_PERIOD_NS, TimeUnit.NANOSECONDS);
            daemonThread("aic-guard-reader", this::receive).start();
        }

        synchronized String upcomingRequestId() { return nonce + "-" + nextSequence; }
        /** The following request is reserved by an immediately preceding
         * correlated controller ticket-preparation slot. */
        synchronized String followingRequestId(){if(nextSequence>=Long.MAX_VALUE-1)throw invalid("Guard request sequence exhausted");return nonce+"-"+(nextSequence+1);}

        Response hello(Ref deadlineGrant, long deadline) {
            return request(Command.HELLO, Json.obj("provider_profile_ref", scope.providerProfile().wire(),
                    "client_nonce", nonce, "channel_kind", scope.kind().name(), "session_binding_ref",
                    scope.workerBinding() == null ? na("Controller bootstrap") : known(scope.workerBinding().wire())), deadlineGrant, deadline);
        }

        Response request(Command command, Map<String, Object> body, Ref deadlineGrant, long deadline) {
            return requestWithId(upcomingRequestId(), command, body, deadlineGrant, deadline);
        }

        Map<String,Object> reserveWorkerArtifact(String artifactId,String mediaType,long bytes,boolean metadata,long deadline){
            return exchangeSlot(artifactId,mediaType,bytes,metadata,null,deadline);
        }
        Map<String,Object> controllerMetadata(String artifactId,byte[] bytes,long deadline){
            return exchangeSlot(artifactId,"application/json",bytes.length,true,java.util.Base64.getEncoder().encodeToString(bytes),deadline);
        }
        private Map<String,Object> exchangeSlot(String artifactId,String mediaType,long bytes,boolean metadata,String controllerPayload,long deadline){
            if(!busy.compareAndSet(false,true))throw invalid("Only one outstanding private request is permitted");
            AtomicInteger sent=new AtomicInteger();SlotRequest request=null;boolean prepared=false;
            try{
                if(ended()||System.nanoTime()>=deadline)throw invalid("Internal staging allocation unavailable");
                synchronized(this){
                    if(nextSequence==Long.MAX_VALUE)throw invalid("Guard request sequence exhausted");
                    request=new SlotRequest(nextSequence,upcomingRequestId(),state.sessionId(),state.run.snapshot().binding(),artifactId,mediaType,bytes,metadata,controllerPayload);nextSequence++;
                }
                state.prepareSlot(request);prepared=true;currentSlot=request;currentSend=sent;
                send(request.wire(),deadline,sent);
                long remaining=deadline-System.nanoTime();if(remaining<=0)throw new TimeoutException();
                SlotReply reply=null;
                while(reply==null){
                    if(ended())throw stoppedFailure("Internal staging allocation channel closed",request.requestId());
                    remaining=deadline-System.nanoTime();if(remaining<=0)throw new TimeoutException();
                    reply=slotInbound.poll(Math.min(remaining,100_000_000L),TimeUnit.NANOSECONDS);
                }
                if(reply.errorCode()!=null){prepared=false;throw new AicException(reply.errorCode(),"Actual supervisor refused staging reservation");}
                heartbeatRequired=state.activeLiveness();return reply.permit();
            }catch(InterruptedException e){Thread.currentThread().interrupt();if(prepared)stopChannel("Internal staging allocation interrupted",sent.get()>0,request.requestId());throw stoppedFailure("Internal staging allocation interrupted",request==null?null:request.requestId());}
            catch(IOException|TimeoutException e){stopChannel("Internal staging allocation observation unavailable",sent.get()>0,request==null?null:request.requestId());throw stoppedFailure("Internal staging allocation observation unavailable",request==null?null:request.requestId());}
            catch(RuntimeException e){if(prepared&&!ended())stopChannel("Internal staging allocation correlation failed",sent.get()>0,request.requestId());throw e;}
            finally{currentSlot=null;currentSend=null;busy.set(false);}
        }

        /** The caller may pin this exact request ID in a CommitTicket or FailureEvidenceTicket before transmission. */
        Response requestWithId(String requestId, Command command, Map<String, Object> body, Ref deadlineGrant, long deadline) {
            if (!busy.compareAndSet(false, true)) throw invalid("Only one outstanding guard request is permitted");
            AtomicInteger sent = new AtomicInteger(); boolean prepared = false;
            try {
                if (ended()) throw failure == null ? new ChannelFailure("Guard channel closed", false, requestId) : failure;
                long seq;
                synchronized (this) {
                    same(upcomingRequestId(), requestId, "reserved request identity");
                    if (nextSequence == Long.MAX_VALUE) throw invalid("Guard request sequence exhausted");
                    seq = nextSequence++;
                }
                Request request = new Request(seq, requestId, state.sessionId(), scope.kind(), command,
                        deadlineGrant == null ? na("Bootstrap authorization verified separately") : known(deadlineGrant.wire()), body);
                schema(PROVIDER_SCHEMA, "RequestFrame", request.wire());
                long exactDeadline = authorize(request, deadline);
                state.prepare(request); prepared = true;
                currentRequest = request; currentSend = sent;
                send(request.wire(), exactDeadline, sent);
                long remaining = exactDeadline - System.nanoTime();
                if (remaining <= 0) throw new TimeoutException();
                Received incoming = inbound.poll(remaining, TimeUnit.NANOSECONDS);
                if (incoming == null) throw new TimeoutException();
                if (incoming.failure() != null) throw incoming.failure();
                return incoming.response(); // reader has already validated causal state before later EVENT frames
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                if (prepared) stopChannel("Guard request interrupted", sent.get() > 0, requestId);
                throw new ChannelFailure("Guard request interrupted", failure != null && failure.unknown, requestId);
            } catch (IOException | TimeoutException e) {
                stopChannel("Guard command completion unavailable before deadline", sent.get() > 0, requestId);
                throw stoppedFailure("Guard command completion unavailable", requestId);
            } catch (RuntimeException e) {
                if (prepared && !ended()) stopChannel("Guard request correlation or observation failed", sent.get() > 0, requestId);
                throw e;
            } finally { currentSend = null; currentRequest = null; busy.set(false); }
        }

        private void receive() {
            try {
                while (!ended()) {
                    byte[] bytes = framing.read();
                    authority.retainFrame("INBOUND", bytes.clone(), scope, peer);
                    Map<String, Object> m = decode(bytes);
                    if (text(m, "frame_kind").equals("EVENT")) {
                        Event event = Event.read(m); authority.verifyEvent(event, scope, peer); state.acceptEvent(event);
                        if (event.kind().equals("HEARTBEAT")) lastHeartbeat = System.nanoTime();
                        stopForEvent(event);
                    } else if (text(m,"frame_kind").equals("WORKER_SLOT_RESPONSE")){
                        SlotRequest request=currentSlot;AtomicInteger actualSend=currentSend;
                        if(!busy.get()||request==null||actualSend==null||actualSend.get()<=0)throw invalid("Unsolicited internal staging response");
                        SlotReply reply=SlotReply.read(m);state.acceptSlot(request,reply);
                        if(!slotInbound.offer(reply))throw invalid("Duplicate internal staging response");
                    } else if (text(m, "frame_kind").equals("RESPONSE")) {
                        AtomicInteger actualSend = currentSend;
                        Request request = currentRequest;
                        if (!busy.get() || actualSend == null || actualSend.get() <= 0 || request == null)
                            throw invalid("Unsolicited response");
                        Response response = Response.read(m);
                        ReplyProof proof = Objects.requireNonNull(authority.verifyReply(request, response, scope, peer));
                        state.accept(response, proof);
                        stopIfUncertain();
                        if (request.command() == Command.START_WORKER || request.command() == Command.HELLO) lastHeartbeat = System.nanoTime();
                        heartbeatRequired = state.activeLiveness();
                        if (!inbound.offer(new Received(response, null))) throw invalid("Excessive pending response");
                    } else throw invalid("Client received a request frame");
                }
            } catch (IOException | RuntimeException e) {
                if (!ended() && !state.expectedEnd()) stopChannel("Private guard receive unavailable or malformed", true, null);
                else close();
            }
        }
        @Override void channelEnded() {
            watchdog.shutdownNow();
            if (failure != null) { inbound.clear(); inbound.offer(new Received(null, failure)); }
        }
    }

    /** Provider-side endpoint; the host handler actually performs and observes the authorized actions. */
    static final class Server extends Endpoint {
        private final Handler handler;
        private final ExecutorService reads = daemonExecutor("aic-guard-server-read");
        private final ExecutorService actions = daemonExecutor("aic-guard-server-action");
        private final AtomicBoolean serving = new AtomicBoolean();
        private long nextEvent;

        Server(Transport transport, Scope scope, Authority authority, RunState run, Handler handler) {
            super(transport, scope, authority, run, true); this.handler = Objects.requireNonNull(handler);
        }

        Response serveNext(long deadline) {
            if (!serving.compareAndSet(false, true)) throw invalid("Concurrent private server request");
            Request request = null; boolean dispatched = false;
            try {
                if (ended()) throw failure == null ? new ChannelFailure("Guard server closed", false, null) : failure;
                Map<String,Object> m;
                while(true){
                    Future<byte[]> incoming=reads.submit(framing::read);byte[] bytes=await(incoming,deadline);
                    authority.retainFrame("INBOUND",bytes.clone(),scope,peer);m=decode(bytes);
                    if(!text(m,"frame_kind").equals("WORKER_SLOT_REQUEST"))break;
                    SlotRequest slot=SlotRequest.read(m);state.prepareSlot(slot);
                    SlotReply reply;
                    try{
                        Map<String,Object> permit=authority.reserveWorkerArtifact(slot,scope,peer,deadline);
                        reply=new SlotReply(slot.sequence(),slot.requestId(),slot.sessionId(),permit,null);
                    }catch(AicException failure){
                        if(failure.getSuppressed().length!=0)throw failure;
                        reply=new SlotReply(slot.sequence(),slot.requestId(),slot.sessionId(),Map.of(),failure.code());
                    }
                    state.acceptSlot(slot,reply);send(reply.wire(),deadline,new AtomicInteger());
                }
                if (!text(m, "frame_kind").equals("REQUEST")) throw invalid("Server received nonrequest frame");
                request = Request.read(m); long exactDeadline = authorize(request, deadline); state.prepare(request);
                Request actualRequest = request;
                Future<HandlerReply> action = actions.submit(() -> {
                    if (exactDeadline - System.nanoTime() <= 0) throw new ChannelFailure("Guard action deadline expired before dispatch", false, actualRequest.requestId());
                    return handler.execute(actualRequest, exactDeadline);
                });
                dispatched = true;
                HandlerReply reply;
                try { reply = await(action, exactDeadline); }
                catch (TimeoutException e) { action.cancel(true); throw e; }
                Response response = new Response(request.sequence(), request.requestId(), reply.sessionId(), request.command(),
                        reply.outcome(), reply.receipt(), reply.body());
                schema(PROVIDER_SCHEMA, "ResponseFrame", response.wire());
                ReplyProof proof = Objects.requireNonNull(authority.verifyReply(request, response, scope, peer));
                state.accept(response, proof);
                stopIfUncertain();
                send(response.wire(), exactDeadline, new AtomicInteger());
                return response;
            } catch (IOException | TimeoutException | RuntimeException e) {
                if (!ended() && !state.expectedEnd()) stopChannel("Private guard server request interrupted or invalid", dispatched,
                        request == null ? null : request.requestId());
                if (failure != null) throw failure;
                throw e instanceof RuntimeException runtime ? runtime : new ChannelFailure("Private guard server stopped", dispatched, null);
            } finally { serving.set(false); }
        }

        synchronized void event(Map<String, Object> binding, Map<String, Object> operation, String kind,
                                Map<String, Object> evidence, String observedAt, long deadline) {
            if (ended() || state.sessionId() == null || nextEvent == Long.MAX_VALUE) throw invalid("Event channel unavailable");
            Event event = new Event(nextEvent++, state.sessionId(), binding, operation, kind, evidence, observedAt);
            schema(PROVIDER_SCHEMA, "EventFrame", event.wire());
            authority.verifyEvent(event, scope, peer); state.acceptEvent(event);
            stopForEvent(event);
            try { send(event.wire(), deadline, new AtomicInteger()); }
            catch (IOException | TimeoutException | RuntimeException e) {
                stopChannel("Guard event delivery unknown", true, null);
                throw stoppedFailure("Guard event delivery unknown", null);
            }
        }
        @Override void channelEnded() { reads.shutdownNow(); actions.shutdownNow(); }
    }

    static Map<String, Object> known(Object value) { return Json.obj("state", "KNOWN", "value", value); }
    static Map<String, Object> na(String reason) { return Json.obj("state", "NOT_APPLICABLE", "reason", reason); }
    static Map<String, Object> unknown(String reason) { return Json.obj("state", "UNKNOWN", "reason", reason); }

    /** Validate the exact canonical encoded extent/pad bits without allocating decoded input. */
    private static void validateBase64Shape(String encoded,long rawBytes) {
        if(rawBytes<=0||rawBytes>MAX_IMPORT_CHUNK_BYTES||encoded.length()!=4*((rawBytes+2)/3))
            throw invalid("Inconsistent import chunk extent");
        int padding=(int)((3-rawBytes%3)%3),meaningful=encoded.length()-padding,last=-1;
        for(int i=0;i<meaningful;i++){
            char c=encoded.charAt(i);
            last=c>='A'&&c<='Z'?c-'A':c>='a'&&c<='z'?c-'a'+26:c>='0'&&c<='9'?c-'0'+52:c=='+'?62:c=='/'?63:-1;
            if(last<0)throw invalid("Malformed import base64 alphabet");
        }
        for(int i=meaningful;i<encoded.length();i++)if(encoded.charAt(i)!='=')throw invalid("Missing canonical base64 padding");
        if(padding==2&&(last&15)!=0||padding==1&&(last&3)!=0)throw invalid("Noncanonical import base64 pad bits");
    }

    private static Object optional(Object value) {
        Map<String, Object> m = object(value);
        return "KNOWN".equals(text(m, "state")) ? m.get("value") : null;
    }
    private static String optionalText(Object value) {
        Object v = optional(value); return v == null ? null : Json.text(v);
    }
    private static Ref optionalRef(Object value) {
        Object v = optional(value); return v == null ? null : Ref.read(v);
    }
    private static Ref ref(Map<String, Object> m, String field) { return Ref.read(m.get(field)); }
    private static Map<String, Object> object(Object value) { return Json.object(value); }
    private static String text(Map<String, Object> m, String field) { return Json.text(m.get(field)); }
    private static long dec(Object value) {
        String s = Json.text(value);
        if (!s.matches("0|[1-9][0-9]*") || s.length() > 19) throw invalid("Noncanonical or out-of-range counter");
        try { return Long.parseLong(s); } catch (NumberFormatException e) { throw invalid("Guard counter exceeds supported bound"); }
    }
    private static void same(Object expected, Object actual, String label) {
        if (!Objects.equals(expected, actual)) throw invalid(label + " differs");
    }
    private static void nonempty(String value) {
        if (value == null || value.isEmpty()) throw invalid("Required protocol text absent");
    }
    private static AicException invalid(String message) { return new AicException("E_SCHEMA", message); }
    private static String sha(byte[] bytes) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    private static final class Schemas {
        static final R8Schema PROVIDER = R8Schema.ofAsset(PROVIDER_SCHEMA);
        static final R8Schema GUARD = R8Schema.ofAsset(GUARD_SCHEMA);
    }
    private static void schema(String asset, String def, Object value) {
        switch (asset) {
            case PROVIDER_SCHEMA -> Schemas.PROVIDER.validate(def, value);
            case GUARD_SCHEMA -> Schemas.GUARD.validate(def, value);
            default -> throw invalid("Unregistered guard schema asset");
        }
    }

    private static Map<String, Object> decode(byte[] bytes) {
        if (bytes.length < 1 || bytes.length > MAX_FRAME_BYTES) throw invalid("Guard frame byte bound");
        Map<String, Object> m = immutableObject(object(Json.parse(bytes)));
        validateFrame(m);
        return m;
    }
    private static byte[] encode(Map<String, Object> frame) {
        Map<String, Object> safe = immutableObject(frame); validateFrame(safe);
        byte[] bytes = Json.bytes(safe);
        if (bytes.length < 1 || bytes.length > MAX_FRAME_BYTES) throw invalid("Guard frame byte bound");
        return bytes;
    }
    private static void validateFrame(Map<String, Object> m) {
        if("WORKER_SLOT_REQUEST".equals(m.get("frame_kind"))){SlotRequest.read(m);return;}
        if("WORKER_SLOT_RESPONSE".equals(m.get("frame_kind"))){SlotReply.read(m);return;}
        String definition = switch (text(m, "frame_kind")) {
            case "REQUEST" -> "RequestFrame";
            case "RESPONSE" -> "ResponseFrame";
            case "EVENT" -> "EventFrame";
            default -> throw invalid("Unknown guard frame kind");
        };
        schema(PROVIDER_SCHEMA, definition, m);
    }

    /** Copy and size-check the complete JSON tree before serializing outbound bytes. */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> immutableObject(Map<String, Object> value) {
        return (Map<String, Object>) copy(Objects.requireNonNull(value), 0, new Size());
    }
    private static final class Size {
        long bytes;
        void add(long n) {
            if (n < 0 || n > MAX_FRAME_BYTES - bytes) throw invalid("Guard JSON byte bound"); bytes += n;
        }
        void string(String value) {
            add(2);
            for (int i = 0; i < value.length(); i++) {
                char c = value.charAt(i);
                if (Character.isHighSurrogate(c)) {
                    if (++i >= value.length() || !Character.isLowSurrogate(value.charAt(i))) throw invalid("Malformed Unicode in guard JSON");
                    add(4);
                } else if (Character.isLowSurrogate(c)) throw invalid("Malformed Unicode in guard JSON");
                else if (c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t') add(2);
                else if (c < 32) add(6);
                else add(c < 128 ? 1 : c < 2048 ? 2 : 3);
            }
        }
    }
    private static Object copy(Object v, int depth, Size size) {
        if (depth >= 128) throw invalid("Guard JSON nesting bound");
        if (v instanceof Map<?, ?> map) {
            size.add(2); Map<String, Object> result = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!(entry.getKey() instanceof String key) || result.containsKey(key)) throw invalid("Invalid guard JSON member");
                if (!result.isEmpty()) size.add(1); size.string(key); size.add(1);
                result.put(key, copy(entry.getValue(), depth + 1, size));
            }
            return Collections.unmodifiableMap(result);
        }
        if (v instanceof List<?> list) {
            size.add(2); List<Object> result = new ArrayList<>();
            for (Object item : list) { if (!result.isEmpty()) size.add(1); result.add(copy(item, depth + 1, size)); }
            return Collections.unmodifiableList(result);
        }
        if (v instanceof String s) { size.string(s); return s; }
        if (v == null) { size.add(4); return null; }
        if (v instanceof Boolean b) { size.add(b ? 4 : 5); return b; }
        // Frozen guard counts are canonical decimal strings; protocol has no arbitrary numeric values.
        throw invalid("Unexpected guard JSON scalar type");
    }

    private static Thread daemonThread(String name, Runnable task) {
        Thread t = new Thread(task, name); t.setDaemon(true); return t;
    }
    private static ExecutorService daemonExecutor(String name) {
        return Executors.newSingleThreadExecutor(r -> daemonThread(name, r));
    }
    private static <T> T await(Future<T> future, long deadline) throws IOException, TimeoutException {
        long remaining = deadline - System.nanoTime();
        if (remaining <= 0) { future.cancel(true); throw new TimeoutException(); }
        try { return future.get(remaining, TimeUnit.NANOSECONDS); }
        catch (InterruptedException e) { future.cancel(true); Thread.currentThread().interrupt(); throw new IOException("Private channel interrupted", e); }
        catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof IOException io) throw io;
            if (cause instanceof RuntimeException runtime) throw runtime;
            throw new IOException("Private guard worker interrupted", cause);
        } catch (TimeoutException e) { future.cancel(true); throw e; }
    }

    private R8GuardChannel() {}
}
