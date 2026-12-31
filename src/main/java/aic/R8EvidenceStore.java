package aic;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/** Immutable, root-bound R8 content references and actual producer storage. */
final class R8EvidenceStore {
    static final String EVIDENCE_SCHEMA="DP19_Evidence.draft.schema.json";
    private static final LinkOption NOFOLLOW=LinkOption.NOFOLLOW_LINKS;

    enum Availability { PRESENT, HASH_ONLY, MISSING, NOT_CREATED }

    record RunIdentity(String taskId,long revision,String runId) {
        RunIdentity {
            nonempty(taskId);nonempty(runId);
            if(revision<0)throw invalid("Invalid request revision");
        }
        Map<String,Object> wire(){return Json.obj("task_id",taskId,"request_revision",Long.toString(revision),"run_id",runId);}
        static RunIdentity read(Object value){
            R8Schema.ofAsset(EVIDENCE_SCHEMA).validate("RunIdentity",value);
            Map<String,Object> m=Json.object(value);
            return new RunIdentity(Json.text(m.get("task_id")),R8Budget.unsigned(m.get("request_revision")),Json.text(m.get("run_id")));
        }
    }

    /** A PRESENT descriptor is not itself proof of current availability. */
    static final class ContentRef {
        private final Map<String,Object> wire;
        private final Availability availability;
        private ContentRef(Map<String,Object> value){
            R8Schema.ofAsset(EVIDENCE_SCHEMA).validate("ContentRef",value);
            wire=immutableObject(value);availability=Availability.valueOf(Json.text(wire.get("availability")));
        }
        static ContentRef read(Object value){return new ContentRef(Json.object(value));}
        static ContentRef present(String id,String media,long size,String digest,String location){
            nonempty(id);nonempty(media);relative(location);
            if(size<0||digest==null||!digest.matches("[0-9a-f]{64}"))throw invalid("Invalid actual content extent or digest");
            return read(Json.obj("availability","PRESENT","artifact_id",id,"media_type",media,
                    "size_bytes",Long.toString(size),"sha256",digest,"location",location));
        }
        static ContentRef notCreated(String reason){nonempty(reason);return read(Json.obj("availability","NOT_CREATED","reason",reason));}
        static ContentRef hashOnly(String id,ObservedHash actual,String reason){
            nonempty(id);nonempty(reason);Objects.requireNonNull(actual);
            return read(Json.obj("availability","HASH_ONLY","artifact_id",id,"sha256",actual.sha256(),"reason",reason,
                    "size_bytes",actual.sizeBytes()==null?unknown("Actual extent unavailable"):known(Long.toString(actual.sizeBytes())),
                    "media_type",actual.mediaType()==null?unknown("Actual media type unavailable"):known(actual.mediaType())));
        }
        static ContentRef missing(ContentRef prior,String reason){
            Objects.requireNonNull(prior);nonempty(reason);
            if(prior.availability==Availability.NOT_CREATED)return prior;
            if(prior.availability==Availability.MISSING)return read(Json.obj("availability","MISSING","artifact_id",prior.artifactId(),
                    "reason",reason,"prior_sha256",prior.wire.get("prior_sha256"),"prior_size_bytes",prior.wire.get("prior_size_bytes"),
                    "prior_media_type",prior.wire.get("prior_media_type"),"last_location",prior.wire.get("last_location")));
            if(prior.present())return read(Json.obj("availability","MISSING","artifact_id",prior.artifactId(),"reason",reason,
                    "prior_sha256",known(prior.sha256()),"prior_size_bytes",known(Long.toString(prior.sizeBytes())),
                    "prior_media_type",known(prior.mediaType()),"last_location",known(prior.location())));
            return read(Json.obj("availability","MISSING","artifact_id",prior.artifactId(),"reason",reason,
                    "prior_sha256",known(prior.sha256()),"prior_size_bytes",prior.wire.get("size_bytes"),
                    "prior_media_type",prior.wire.get("media_type"),"last_location",unknown("No retained location")));
        }
        Map<String,Object> wire(){return wire;}
        Availability availability(){return availability;}
        boolean present(){return availability==Availability.PRESENT;}
        String artifactId(){return optionalText(wire.get("artifact_id"));}
        String mediaType(){return optionalText(wire.get("media_type"));}
        String sha256(){return optionalText(wire.get("sha256"));}
        String location(){return optionalText(wire.get("location"));}
        String reason(){return optionalText(wire.get("reason"));}
        long sizeBytes(){if(!present())throw invalid("Exact current extent unavailable");return R8Budget.unsigned(wire.get("size_bytes"));}
        @Override public boolean equals(Object other){return other instanceof ContentRef ref&&wire.equals(ref.wire);}
        @Override public int hashCode(){return wire.hashCode();}
        @Override public String toString(){return Json.stringify(wire);}
    }

    /** Only an actual digest observation may be classified as HASH_ONLY. */
    record ObservedHash(String sha256,Long sizeBytes,String mediaType,R8GuardChannel.Ref observation) {
        ObservedHash {
            if(sha256==null||!sha256.matches("[0-9a-f]{64}")||sizeBytes!=null&&sizeBytes<0)
                throw invalid("Actual digest observation differs");
            Objects.requireNonNull(observation);
        }
    }

    interface Reader {
        Path bundleRoot();
        String rootIdentity();
        String ownerIdentity();
        Path resolve(ContentRef ref);
        String fileIdentity(ContentRef ref);
        byte[] readVerified(ContentRef ref);
        ContentRef observe(ContentRef ref);
    }

    /** Remote payload creation must have a real guarded effect reservation. */
    interface GuardedPayloadWriter {
        R8GuardChannel.Ref write(String artifactId,String mediaType,byte[] exact);
    }
    interface GuardedMetadataWriter {
        R8GuardChannel.Ref write(String artifactId,byte[] exact);
    }
    record WorkerMetadataPermit(String artifactId,String slot) {
        WorkerMetadataPermit{nonempty(artifactId);nonempty(slot);if(relative(slot).getNameCount()!=1)throw invalid("Worker metadata must use a reserved slot");}
    }
    record TypedSchema(String asset,String def) {
        static final String ROOT="$root";
        TypedSchema{nonempty(asset);nonempty(def);}
        void validate(Object value){
            R8Schema schema=R8Schema.ofAsset(asset);
            if(ROOT.equals(def))schema.validateRoot(value);else schema.validate(def,value);
        }
    }
    private record Stored(ContentRef ref,R8PrivateStage sourceStage,R8PrivateStage.Prepared prepared,
                          R8GuardChannel.Ref guardRef,boolean controlMetadata,TypedSchema typedSchema,
                          R8PrivateStage.Publication publication) {}

    private final RunIdentity identity;
    private final Path bundleRoot;
    private final String bundleIdentity,ownerIdentity;
    private final R8Policy.Grant grant;
    private final R8Budget.Profile profile;
    private final R8PrivateStage stage;
    private final R8GuardWorker.Session worker;
    private final GuardedPayloadWriter workerPayload;
    private final GuardedMetadataWriter workerMetadata;
    private Reader independentRetention;
    private final Map<String,Stored> stored=new LinkedHashMap<>();

    private R8EvidenceStore(RunIdentity identity,Path bundleRoot,String bundleIdentity,String ownerIdentity,
                            R8Policy.Grant grant,R8Budget.Profile profile,R8PrivateStage stage,
                            R8GuardWorker.Session worker,GuardedPayloadWriter workerPayload,GuardedMetadataWriter workerMetadata){
        this.identity=Objects.requireNonNull(identity);this.bundleRoot=bundleRoot;this.bundleIdentity=bundleIdentity;this.ownerIdentity=ownerIdentity;
        this.grant=grant;this.profile=Objects.requireNonNull(profile);this.stage=stage;this.worker=worker;
        this.workerPayload=workerPayload;this.workerMetadata=workerMetadata;
        nonempty(bundleIdentity);nonempty(ownerIdentity);
    }

    /** Controller writes only bounded control/publication metadata, through
     * the actual authorized private stage. Worker payloads remain separate. */
    static R8EvidenceStore controller(RunIdentity identity,Path bundleRoot,R8Policy.Grant grant,
                                      R8Budget budget,R8PrivateStage stage){
        same(identity.taskId(),grant.taskId(),"bundle task");same(identity.revision(),grant.revision(),"bundle revision");
        same(identity.runId(),stage.runId(),"bundle stage run");
        if(grant.profile()!=budget.profile())throw invalid("Bundle resource profile differs");
        Path root=grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,bundleRoot,true);
        if(!stage.directory().startsWith(root))throw invalid("Metadata stage outside actual bundle");
        return new R8EvidenceStore(identity,root,R8FileIdentity.identity(root),actualOwner(root),grant,budget.profile(),stage,null,null,null);
    }

    /** Worker uses its observed scope, guarded writes and actual bounded slots. */
    static R8EvidenceStore guarded(RunIdentity identity,Path bundleRoot,R8GuardWorker.Session worker,
                                   R8GuardChannel.Ref actualOrigin,R8Budget.Profile profile,
                                   List<WorkerMetadataPermit> permits){
        return guarded(identity,bundleRoot,worker,actualOrigin,profile,permits,(id,media,bytes)->{
            try{return worker.producePayload(id,media,bytes);}
            catch(IOException failure){throw new AicException("E_RESULT_COMMIT","Actual guarded payload write incomplete");}
        });
    }

    static R8EvidenceStore guarded(RunIdentity identity,Path bundleRoot,R8GuardWorker.Session worker,
                                   R8GuardChannel.Ref actualOrigin,R8Budget.Profile profile,
                                   List<WorkerMetadataPermit> permits,GuardedPayloadWriter payloadWriter){
        Map<String,WorkerMetadataPermit> byId=new LinkedHashMap<>();
        for(WorkerMetadataPermit permit:permits)if(byId.putIfAbsent(permit.artifactId(),permit)!=null)throw invalid("Duplicate worker metadata permit");
        return guarded(identity,bundleRoot,worker,actualOrigin,profile,payloadWriter,(id,payload)->{
            WorkerMetadataPermit permit=byId.get(id);
            try{return permit==null?worker.produceMetadata(id,payload):worker.produceControlMetadataBytes(permit.slot(),payload);}
            catch(IOException failure){throw new AicException("E_RESULT_COMMIT","Actual worker metadata write incomplete");}
        });
    }

    /** Actual brokered producers may obtain a new exact guarded slot for
     * variable-size content rather than reserving all worst-case slots at launch. */
    static R8EvidenceStore guarded(RunIdentity identity,Path bundleRoot,R8GuardWorker.Session worker,
                                   R8GuardChannel.Ref actualOrigin,R8Budget.Profile profile,
                                   GuardedPayloadWriter payloadWriter,GuardedMetadataWriter metadataWriter){
        same(identity.wire(),worker.scope().identity(),"actual worker run");
        same(bundleRoot.toAbsolutePath().normalize(),bundleRoot,"exact bundle root");
        same(bundleRoot,worker.metadataRoot(),"guard/evidence bundle root");
        byte[] bytes=worker.readVerified(actualOrigin,1_048_576);
        Origin origin=Origin.read(Json.parse(bytes));
        same(identity,origin.identity(),"actual guarded bundle origin");
        same(bundleRoot,origin.bundleRoot(),"actual guarded bundle path");
        same(origin.bundleOwner(),actualOwner(bundleRoot),"actual guarded bundle owner");
        R8EvidenceStore store=new R8EvidenceStore(identity,bundleRoot,origin.bundleRootIdentity(),origin.bundleOwner(),null,profile,null,
                worker,Objects.requireNonNull(payloadWriter),Objects.requireNonNull(metadataWriter));
        store.registerGuarded(actualOrigin,true,null);
        return store;
    }

    RunIdentity identity(){return identity;}
    Path bundleRoot(){return bundleRoot;}
    String rootIdentity(){return bundleIdentity;}
    String ownerIdentity(){return ownerIdentity;}
    R8PrivateStage stage(){if(stage==null)throw invalid("Actual bounded publication metadata stage unavailable in worker");return stage;}

    synchronized void requireGuardedAdmission(ContentRef guard,ContentRef authorization,ContentRef resources){
        if(worker==null||!worker.active())throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual guarded request worker unavailable");
        verifyPresent(guard);verifyPresent(authorization);verifyPresent(resources);
        same(worker.scope().identity(),identity.wire(),"Actual guarded request identity");
        same(worker.scope().workerBinding(),guardRef(guard),"Actual worker guard binding");
        same(worker.scope().authorization(),guardRef(authorization),"Actual worker authorization");
        same(worker.scope().resourceProfile(),guardRef(resources),"Actual worker resource profile");
    }
    synchronized void requireGuardProviderProfile(ContentRef profile){
        if(worker==null||!worker.active())throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual guarded provider scope unavailable");
        verifyPresent(profile);same(worker.scope().providerProfile(),guardRef(profile),"actual worker provider profile");
    }

    void checkpointGuarded(){
        if(worker==null||!worker.active())
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual bounded guarded worker no longer active");
    }

    boolean guardStageBoundary(R8StageJournal.Operation operation,ContentRef snapshot,boolean entering){
        if(worker==null)return false; // The separate publication controller is observed by its own guard gate.
        verifyPresent(snapshot);
        worker.stageBoundary(operation.id(),operation.stage(),entering,guardRef(snapshot),null,worker.deadline());
        return true;
    }

    synchronized ContentRef putJson(String artifactId,String schemaAsset,String def,Map<String,Object> payload){
        return putTypedJson(artifactId,new TypedSchema(schemaAsset,def),payload);
    }

    synchronized ContentRef putJsonRoot(String artifactId,String schemaAsset,Map<String,Object> payload){
        return putTypedJson(artifactId,new TypedSchema(schemaAsset,TypedSchema.ROOT),payload);
    }

    synchronized ContentRef putNativeObservationScope(String artifactId,String operationId,ContentRef lease,String phase){
        if(worker==null||!Set.of("TERMINAL","RESULT").contains(phase))throw invalid("Actual native observation requires the guarded worker and its finite protocol phase");
        verifyPresent(lease);Map<String,Object> value=readJson(lease);
        R8Schema.ofAsset("DP20_RevisedProviderProtocol.schema.json").validate("EffectLease",value);
        same(operationId,value.get("operation_id"),"actual native lease operation");
        return putMetadata(artifactId,Json.canonicalBytes(Json.obj("schema","AIC.NativeProcessObservationScope/1","operation_id",operationId,"binding_ref",worker.scope().workerBinding().wire(),"lease_ref",guardRef(lease).wire(),"phase",phase),profile.cap("per_file_bytes")),null);
    }

    synchronized ContentRef putNativeLinkCapacityScope(String artifactId,String operationId){
        checkpointGuarded();
        return putMetadata(artifactId,Json.canonicalBytes(Json.obj("schema","AIC.NativeLinkCapacityScope/1",
                "binding_ref",worker.scope().workerBinding().wire(),"operation_id",operationId,
                "identity",identity.wire()),profile.cap("per_file_bytes")),null);
    }
    synchronized ContentRef putNativeRunCapacityScope(String artifactId,String operationId,ContentRef stage){
        checkpointGuarded();verifyPresent(stage);
        return putMetadata(artifactId,Json.canonicalBytes(Json.obj("schema","AIC.NativeRunCapacityScope/1",
                "binding_ref",worker.scope().workerBinding().wire(),"operation_id",operationId,
                "identity",identity.wire(),"stage_ref",guardRef(stage).wire()),profile.cap("per_file_bytes")),null);
    }
    synchronized ContentRef putDependencyAcquisitionScope(String artifactId,String operationId,ContentRef source,ContentRef prior){
        checkpointGuarded();verifyPresent(source);verifyPresent(prior);
        return putMetadata(artifactId,Json.canonicalBytes(Json.obj("schema","AIC.DependencyAcquisitionScope/1","identity",identity.wire(),
                "binding_ref",worker.scope().workerBinding().wire(),"operation_id",operationId,"source_ref",guardRef(source).wire(),"initial_acquisition_ref",guardRef(prior).wire()),profile.cap("per_file_bytes")),null);
    }
    synchronized ContentRef putNativeConsumerSourceScope(String artifactId,String operationId,R8Product.ArtifactKind kind,ContentRef source,ContentRef stage,ContentRef record){
        checkpointGuarded();for(ContentRef item:List.of(source,stage,record))verifyPresent(item);
        return putMetadata(artifactId,Json.canonicalBytes(Json.obj("schema","AIC.NativeConsumerSourceScope/1","identity",identity.wire(),"operation_id",operationId,"binding_ref",worker.scope().workerBinding().wire(),"artifact_kind",kind.name(),"source_ref",guardRef(source).wire(),"source_stage_ref",guardRef(stage).wire(),"source_record_ref",guardRef(record).wire()),profile.cap("per_file_bytes")),null);
    }

    synchronized ContentRef putNativeWitness(String artifactId,Map<String,Object> payload){
        if(worker==null||!Set.of("ActualNativeOS","ActualNativeCPU","ActualNativeLoader","ActualNativeABI","ActualNativeRuntimeExit").contains(payload.get("kind")))throw invalid("Unregistered guarded native witness kind");
        ContentRef admission=ContentRef.read(payload.get("admission_ref")),terminal=ContentRef.read(payload.get("actual_terminal_ref"));verifyPresent(admission);verifyPresent(terminal);
        Map<String,Object> run=readJson(admission);R8Schema.ofAsset(R8NativeLinkCommand.SCHEMA).validate("RunAdmission",run);same(identity.wire(),run.get("identity"),"native witness run");
        Map<String,Object> actual=readJson(terminal);same("AIC.NativeProcessTerminal/1",actual.get("schema"),"native witness terminal");same(identity.runId(),actual.get("run_id"),"native witness terminal run");
        return putMetadata(artifactId,Json.canonicalBytes(payload,profile.cap("per_file_bytes")),null);
    }
    synchronized ContentRef putNativeLaunchProposal(String artifactId,Map<String,Object> payload){
        if(worker==null||!"AIC.NativeLaunchProposal/1".equals(payload.get("schema")))throw invalid("Native launch proposal requires guarded worker control metadata");
        same(identity.wire(),payload.get("identity"),"native launch proposal identity");return putMetadata(artifactId,Json.canonicalBytes(payload,profile.cap("per_file_bytes")),null);
    }
    synchronized ContentRef putModelControl(String artifactId,Map<String,Object> payload){
        checkpointGuarded();
        if(worker==null||!Set.of("AIC.ModelLogicalProposal/1","AIC.ModelDispatchProposal/1","AIC.ModelObservationScope/1","AIC.ModelCapacityScope/1").contains(payload.get("schema")))throw invalid("Unregistered guarded model control occurrence");
        same(identity.wire(),payload.get("identity"),"model control run identity");
        same(worker.scope().workerBinding().wire(),payload.get("binding_ref"),"model control worker identity");
        return putMetadata(artifactId,Json.canonicalBytes(payload,profile.cap("per_file_bytes")),null);
    }
    synchronized ContentRef putNativeToolQualification(String artifactId,Map<String,Object> payload){
        checkpointGuarded();
        if(!payload.keySet().equals(Set.of("kind","identity","program_sha256","argv"))||!"NATIVE_TOOL_QUALIFICATION".equals(payload.get("kind")))throw invalid("Unregistered native tool qualification metadata shape");
        same(identity.wire(),payload.get("identity"),"native tool qualification identity");
        String digest=Json.text(payload.get("program_sha256"));List<Object> argv=Json.array(payload.get("argv"));
        if(!digest.matches("[0-9a-f]{64}")||argv.size()!=2||argv.stream().anyMatch(value->!(value instanceof String s)||s.isBlank()||s.indexOf(0)>=0))throw invalid("Invalid exact native tool qualification program or argument");
        return putMetadata(artifactId,Json.canonicalBytes(payload,profile.cap("per_file_bytes")),null);
    }

    private ContentRef putTypedJson(String artifactId,TypedSchema typed,Map<String,Object> payload){
        Objects.requireNonNull(payload);typed.validate(payload);
        byte[] bytes=Json.canonicalBytes(payload,profile.cap("per_file_bytes"));
        return putMetadata(artifactId,bytes,typed);
    }

    private ContentRef putMetadata(String artifactId,byte[] bytes,TypedSchema typed){
        requireUnused(artifactId);verifyBundle();
        if(stage!=null){
            R8PrivateStage.Prepared actual=stage.write("evidence-"+UUID.randomUUID()+".data",bytes);
            return acceptPrepared(stage,actual,artifactId,"application/json",true,typed);
        }
        R8GuardChannel.Ref actual=workerMetadata.write(artifactId,bytes.clone());
        verifyProduced(actual,artifactId,"application/json",bytes);
        return registerGuarded(actual,true,typed);
    }

    synchronized void requirePayloadCapacity(String artifactId,String mediaType,long bytes){
        requireUnused(artifactId);nonempty(mediaType);verifyBundle();
        if(worker==null)throw new AicException("E_PERMISSION","Payload materialization requires the actual monitored worker");
        if(bytes<0||bytes>profile.cap("artifact_bytes"))throw new AicException("E_LIMIT","Artifact exceeds admitted bytes");
        worker.requirePayloadCapacity(artifactId,mediaType,bytes);
    }

    synchronized String reservePayloadSlot(String artifactId,String mediaType,long bytes){
        requireUnused(artifactId);nonempty(mediaType);verifyBundle();
        if(worker==null)throw new AicException("E_PERMISSION","Payload reservation requires the actual monitored worker");
        if(bytes<0||bytes>profile.cap("artifact_bytes"))throw new AicException("E_LIMIT","Artifact exceeds admitted bytes");
        return worker.reservePayloadSlot(artifactId,mediaType,bytes);
    }

    synchronized long payloadCapacity(String artifactId,String mediaType){
        requireUnused(artifactId);nonempty(mediaType);verifyBundle();
        if(worker==null)throw new AicException("E_PERMISSION","Payload materialization requires the actual monitored worker");
        return Math.min(profile.cap("artifact_bytes"),worker.payloadCapacity(artifactId,mediaType));
    }

    synchronized ContentRef putBytes(String artifactId,String mediaType,byte[] bytes){
        Objects.requireNonNull(bytes);requireUnused(artifactId);nonempty(mediaType);verifyBundle();
        if(worker==null)throw new AicException("E_PERMISSION","Payload writes require the actual monitored worker");
        if(bytes.length>profile.cap("artifact_bytes"))throw new AicException("E_LIMIT","Artifact exceeds admitted bytes");
        R8GuardChannel.Ref actual=workerPayload.write(artifactId,mediaType,bytes.clone());
        verifyProduced(actual,artifactId,mediaType,bytes);
        return registerGuarded(actual,false,null);
    }

    private void verifyProduced(R8GuardChannel.Ref actual,String id,String media,byte[] expected){
        if(actual==null||!id.equals(actual.artifactId())||!media.equals(actual.mediaType())||actual.sizeBytes()!=expected.length
                ||!Archive.sha256(expected).equals(actual.sha256()))throw invalid("Actual guarded producer result differs");
    }

    /** Already verified worker/staging receipt, never inferred from a pathname. */
    synchronized ContentRef acceptPrepared(R8PrivateStage source,R8PrivateStage.Prepared prepared,String artifactId,String media,
                                            boolean controlMetadata,TypedSchema typed){
        requireUnused(artifactId);verifyBundle();
        if(stage==null||source==null||prepared==null||!source.runId().equals(identity.runId()))throw invalid("Actual registered stage run differs");
        source.verifyPreparedIdentity(prepared);
        if(typed!=null){
            if(!controlMetadata)throw invalid("Controller cannot infer typed payload from a stored content descriptor");
            byte[] actual=R8FileIdentity.read(prepared.path(),prepared.bytes());
            if(!prepared.sha256().equals(Archive.sha256(actual)))throw invalid("Actual typed metadata digest differs");
            typed.validate(Json.parse(actual));
        }
        String relative=location(bundleRoot,prepared.path());
        ContentRef content=ContentRef.present(artifactId,media,prepared.bytes(),prepared.sha256(),relative);
        R8GuardChannel.Ref guardRef=R8GuardChannel.Ref.read(source.guardRef(prepared,artifactId,media,bundleRoot));
        same(content.location(),guardRef.location(),"exact RP05 artifact location");
        return register(new Stored(content,source,prepared,guardRef,controlMetadata,typed,null));
    }

    synchronized ContentRef registerGuarded(R8GuardChannel.Ref actual,boolean controlMetadata,TypedSchema typed){
        Objects.requireNonNull(actual);requireUnused(actual.artifactId());verifyBundle();
        if(worker==null)throw invalid("Guarded source must be registered by its actual worker consumer");
        Path slot=relative(actual.location());
        if(slot.getNameCount()!=1)throw invalid("Guard source outside exact worker slot namespace");
        long limit=controlMetadata?profile.cap("per_file_bytes"):profile.cap("artifact_bytes");
        byte[] bytes=worker.readVerified(actual,limit);
        if(bytes.length!=actual.sizeBytes()||!Archive.sha256(bytes).equals(actual.sha256()))throw invalid("Actual guarded bytes differ");
        if(typed!=null)typed.validate(Json.parse(bytes));
        ContentRef content=ContentRef.present(actual.artifactId(),actual.mediaType(),actual.sizeBytes(),actual.sha256(),
                location(bundleRoot,worker.metadataRoot().resolve(slot)));
        return register(new Stored(content,null,null,actual,controlMetadata,typed,null));
    }

    synchronized ContentRef registerPublished(R8PrivateStage source,R8PrivateStage.Prepared item,
                                               R8PrivateStage.Publication actual,String artifactId){
        requireUnused(artifactId);verifyBundle();
        if(stage==null||!identity.runId().equals(source.runId()))throw invalid("Actual committed run identity differs");
        source.requireObservedPublication(item,actual);
        String relative=location(bundleRoot,actual.destination());
        ContentRef marker=ContentRef.present(artifactId,"application/json",item.bytes(),actual.sha256(),relative);
        R8GuardChannel.Ref guardRef=new R8GuardChannel.Ref(artifactId,actual.sha256(),item.bytes(),"application/json",relative);
        Stored retained=new Stored(marker,source,item,guardRef,true,new TypedSchema(EVIDENCE_SCHEMA,"Manifest"),actual);
        if(independentRetention==null)source.verifyPublishedIdentity(item,actual);
        else verifyIndependent(retained,independentRetention);
        return register(retained);
    }

    private ContentRef register(Stored actual){
        if(stored.putIfAbsent(actual.ref().artifactId(),actual)!=null)throw invalid("Conflicting immutable artifact identity");
        return actual.ref();
    }

    private void requireUnused(String id){nonempty(id);if(stored.containsKey(id))throw invalid("Artifact identity already used: "+id);}

    synchronized List<ContentRef> references(){return stored.values().stream().map(Stored::ref).toList();}

    static R8EvidenceStore controllerContinuation(R8EvidenceStore prior,R8Policy.Grant grant,
                                                   R8Budget budget,R8PrivateStage stage){
        return controllerContinuation(prior,grant,budget,stage,null);
    }

    static R8EvidenceStore controllerContinuation(R8EvidenceStore prior,R8Policy.Grant grant,
                                                   R8Budget budget,R8PrivateStage stage,Reader independent){
        R8EvidenceStore next=controller(prior.identity,prior.bundleRoot,grant,budget,stage);
        same(prior.bundleIdentity,next.bundleIdentity,"retained bundle identity");
        same(prior.ownerIdentity,next.ownerIdentity,"retained bundle owner");
        next.independentRetention=independent;
        synchronized(prior){
            if(prior.worker!=null)throw invalid("Worker continuation requires actual supervisor receipt transfer");
            for(Stored actual:prior.stored.values()){
                if(independent==null)prior.verifyPresent(actual.ref());
                else next.verifyIndependent(actual,independent);
                next.register(actual);
            }
        }
        return next;
    }

    private Stored requireRegistered(ContentRef ref){
        if(ref==null||!ref.present())throw invalid("Actual PRESENT content required");
        Stored actual=stored.get(ref.artifactId());
        if(actual==null||!actual.ref().equals(ref))throw invalid("Content reference is not the exact registered occurrence");
        return actual;
    }

    synchronized void verifyPresent(ContentRef ref){
        Stored actual=requireRegistered(ref);verifyBundle();
        if(independentRetention!=null&&actual.sourceStage()!=stage)verifyIndependent(actual,independentRetention);
        else if(actual.publication()!=null)actual.sourceStage().verifyPublishedIdentity(actual.prepared(),actual.publication());
        else if(actual.prepared()!=null)actual.sourceStage().verifyPreparedIdentity(actual.prepared());
        else if(worker!=null)worker.readVerified(actual.guardRef(),actual.controlMetadata()?profile.cap("per_file_bytes"):profile.cap("artifact_bytes"));
        else throw invalid("Actual immutable artifact producer unavailable");
    }

    synchronized byte[] readVerified(ContentRef ref){
        Stored actual=requireRegistered(ref);verifyBundle();
        if(worker!=null)return worker.readVerified(actual.guardRef(),actual.controlMetadata()?profile.cap("per_file_bytes"):profile.cap("artifact_bytes"));
        if(!actual.controlMetadata())throw new AicException("E_PERMISSION","Only bounded metadata may be re-read in the trusted controller");
        verifyPresent(ref);
        Path file=actual.publication()==null?actual.prepared().path():actual.publication().destination();
        byte[] bytes=independentRetention!=null&&actual.sourceStage()!=stage
                ?independentRetention.readVerified(ref):R8FileIdentity.read(file,ref.sizeBytes());
        if(bytes.length!=ref.sizeBytes()||!Archive.sha256(bytes).equals(ref.sha256()))throw invalid("Actual stored control metadata differs");
        return bytes;
    }

    /** Separate, current read authority may observe the immutable source
     * after the original action authorization or resource budget has closed. */
    synchronized void verifyRetainedOccurrence(ContentRef ref,Reader independent){
        Stored actual=requireRegistered(ref);
        verifyIndependent(actual,independent);
    }

    private void verifyIndependent(Stored actual,Reader independent){
        ContentRef ref=actual.ref();
        if(actual.prepared()==null)throw invalid("Actual local producer receipt unavailable");
        same(bundleRoot,independent.bundleRoot(),"independent source root");
        same(bundleIdentity,independent.rootIdentity(),"independent source root identity");
        same(ownerIdentity,independent.ownerIdentity(),"independent source owner");
        Path current=independent.resolve(ref);
        Path recorded=actual.publication()==null?actual.prepared().path():actual.publication().destination();
        same(recorded,current,"actual retained occurrence path");
        BasicFileAttributes attrs=Archive.fileAttributes(current);
        same(actual.prepared().fileKey(),independent.fileIdentity(ref),"actual retained file identity");
        same(actual.prepared().bytes(),attrs.size(),"actual retained file size");
        same(actual.prepared().modified(),attrs.lastModifiedTime(),"actual retained file generation");
    }

    synchronized byte[] readRetainedMetadata(ContentRef ref,Reader independent){
        Stored actual=requireRegistered(ref);
        if(!actual.controlMetadata())throw new AicException("E_PERMISSION","Independent controller retention reads only actual control metadata");
        verifyRetainedOccurrence(ref,independent);
        byte[] bytes=independent.readVerified(ref);
        verifyRetainedOccurrence(ref,independent);
        return bytes;
    }

    Map<String,Object> readJson(ContentRef ref){return Json.object(Json.parse(readVerified(ref)));}
    synchronized R8PrivateStage.Prepared prepared(ContentRef ref){
        Stored actual=requireRegistered(ref);if(actual.prepared()==null)throw invalid("Actual local prepared item unavailable");
        verifyPresent(ref);return actual.prepared();
    }
    synchronized R8GuardChannel.Ref guardRef(ContentRef ref){return requireRegistered(ref).guardRef();}
    synchronized TypedSchema typedSchema(ContentRef ref){return requireRegistered(ref).typedSchema();}

    synchronized void attachActualType(ContentRef ref,TypedSchema typed){
        Stored actual=requireRegistered(ref);
        Objects.requireNonNull(typed);
        if(!actual.controlMetadata())throw invalid("Typed control record requires retained control metadata");
        if(actual.typedSchema()!=null){
            same(actual.typedSchema(),typed,"immutable registered schema");
            return;
        }
        typed.validate(Json.parse(readVerified(ref)));
        stored.put(ref.artifactId(),new Stored(actual.ref(),actual.sourceStage(),actual.prepared(),
                actual.guardRef(),actual.controlMetadata(),typed,actual.publication()));
    }

    /** Actual original root/owner provenance retained as existing publication
     * gate parent metadata. The public Manifest shape is unchanged. */
    record Origin(RunIdentity identity,Path bundleRoot,String bundleRootIdentity,String bundleOwner,
                  Path createRoot,String createRootIdentity,Path commitRoot,String commitRootIdentity,
                  String commitMarkerRelative,ContentRef commitGrantRef) {
        Origin {
            Objects.requireNonNull(identity);Objects.requireNonNull(commitGrantRef);
            for(Path path:List.of(bundleRoot,createRoot,commitRoot))if(!path.isAbsolute()||!path.equals(path.normalize()))
                throw invalid("Origin requires exact canonical absolute paths");
            if(!bundleRoot.startsWith(createRoot)||!bundleRoot.startsWith(commitRoot)||!commitGrantRef.present())
                throw invalid("Origin root or actual commit grant differs");
            relative(commitMarkerRelative);
            for(String text:List.of(bundleRootIdentity,bundleOwner,createRootIdentity,commitRootIdentity))nonempty(text);
        }
        Map<String,Object> wire(){return Json.obj("schema","AIC.RunOrigin/1","identity",identity.wire(),
                "bundle_root",bundleRoot.toString(),"bundle_root_identity",bundleRootIdentity,"bundle_owner",bundleOwner,
                "create_root",createRoot.toString(),"create_root_identity",createRootIdentity,
                "commit_root",commitRoot.toString(),"commit_root_identity",commitRootIdentity,
                "commit_marker_relative",commitMarkerRelative,"commit_grant_ref",commitGrantRef.wire());}
        static Origin read(Object value){
            Map<String,Object> m=Json.object(value);
            if(!m.keySet().equals(java.util.Set.of("schema","identity","bundle_root","bundle_root_identity","bundle_owner",
                    "create_root","create_root_identity","commit_root","commit_root_identity","commit_marker_relative","commit_grant_ref"))
                    ||!"AIC.RunOrigin/1".equals(m.get("schema")))throw invalid("Unregistered original bundle identity record");
            return new Origin(RunIdentity.read(m.get("identity")),Path.of(Json.text(m.get("bundle_root"))),
                    Json.text(m.get("bundle_root_identity")),Json.text(m.get("bundle_owner")),Path.of(Json.text(m.get("create_root"))),
                    Json.text(m.get("create_root_identity")),Path.of(Json.text(m.get("commit_root"))),Json.text(m.get("commit_root_identity")),
                    Json.text(m.get("commit_marker_relative")),
                    ContentRef.read(m.get("commit_grant_ref")));
        }
    }

    synchronized ContentRef putOrigin(ContentRef commitGrantRef,Path commitDestination){
        if(stage==null)throw invalid("Origin requires actual trusted root and commit authorization");
        grant.require(R8Policy.Action.COMMIT_ARTIFACT);verifyBundle();verifyPresent(commitGrantRef);
        same(grant.authorizationDigest(),commitGrantRef.sha256(),"actual immutable commit authorization");
        R8Policy.Root create=grant.approvedRoot(R8Policy.RootAccess.CREATE_PRIVATE,bundleRoot,true);
        R8Policy.Root commit=grant.approvedRoot(R8Policy.RootAccess.COMMIT_DESTINATION,commitDestination,false);
        if(!commitDestination.startsWith(bundleRoot)||commitDestination.equals(bundleRoot))throw invalid("Publication marker outside actual run bundle");
        Origin origin=new Origin(identity,bundleRoot,bundleIdentity,ownerIdentity,create.path(),create.stableIdentity(),
                commit.path(),commit.stableIdentity(),location(bundleRoot,commitDestination),commitGrantRef);
        Map<String,Object> wire=origin.wire();
        return putMetadata("run-origin",Json.canonicalBytes(wire,profile.cap("per_file_bytes")),null);
    }

    private void verifyBundle(){
        if(stage!=null){
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,bundleRoot,true);
            same(bundleIdentity,R8FileIdentity.identity(bundleRoot),"actual bundle identity");
        }else{
            if(!worker.active())throw invalid("Actual worker admission is no longer active");
            validateDirectory(bundleRoot);
        }
        same(ownerIdentity,actualOwner(bundleRoot),"actual bundle owner");
    }

    /** Current authorized read-only source. Caller must execute useful source
     * reads in its measured worker domain (or read bounded controller metadata). */
    static Reader openReader(R8Policy.Grant grant,R8Budget budget,Path bundleRoot){
        if(grant.profile()!=budget.profile())throw invalid("Readback resource profile differs");
        grant.require(R8Policy.Action.READ_INPUT);
        Path root=grant.requireRoot(R8Policy.RootAccess.READ_ONLY,bundleRoot,true);
        validateDirectory(root);
        return new AuthorizedReader(grant,budget,root,R8FileIdentity.identity(root),actualOwner(root));
    }

    private static final class AuthorizedReader implements Reader {
        private final R8Policy.Grant grant;
        private final R8Budget budget;
        private final Path root;
        private final String rootIdentity,owner;
        private final java.util.Set<String> countedFiles=new java.util.HashSet<>();

        private AuthorizedReader(R8Policy.Grant grant,R8Budget budget,Path root,String rootIdentity,String owner){
            this.grant=grant;this.budget=budget;this.root=root;this.rootIdentity=rootIdentity;this.owner=owner;
        }
        @Override public Path bundleRoot(){return root;}
        @Override public String rootIdentity(){verifyRoot();return rootIdentity;}
        @Override public String ownerIdentity(){verifyRoot();return owner;}

        private void verifyRoot(){
            grant.require(R8Policy.Action.READ_INPUT);grant.requireRoot(R8Policy.RootAccess.READ_ONLY,root,true);
            same(rootIdentity,R8FileIdentity.identity(root),"current read bundle root identity");
            same(owner,actualOwner(root),"current read bundle owner");
        }

        @Override public Path resolve(ContentRef ref){
            verifyRoot();if(ref==null||!ref.present())throw invalid("Actual PRESENT read reference required");
            Path path=root.resolve(relative(ref.location()));
            grant.requireRoot(R8Policy.RootAccess.READ_ONLY,path,true);
            return path;
        }

        @Override public String fileIdentity(ContentRef ref){return R8Policy.stableFileIdentity(resolve(ref));}

        @Override public synchronized byte[] readVerified(ContentRef ref){
            Path path=resolve(ref);long cap=readCap();
            if(ref.sizeBytes()>cap)throw new AicException("E_LIMIT","Saved artifact exceeds admitted read extent");
            countFile(path);
            if(Archive.fileAttributes(path).size()!=ref.sizeBytes())
                throw new AicException("E_ARTIFACT_HASH","Current actual saved artifact extent differs");
            byte[] bytes=readCounted(path,ref.sizeBytes());
            if(bytes.length!=ref.sizeBytes()||!Archive.sha256(bytes).equals(ref.sha256()))
                throw new AicException("E_ARTIFACT_HASH","Current actual saved artifact differs");
            verifyRoot();return bytes;
        }

        @Override public synchronized ContentRef observe(ContentRef ref){
            Objects.requireNonNull(ref);
            if(!ref.present())return ref;
            try{
                Path path=resolve(ref);countFile(path);
                long cap=readCap();
                BasicFileAttributes attributes=Archive.fileAttributes(path);
                if(attributes.size()>cap)return ContentRef.missing(ref,"Current artifact exceeds admitted observation allowance");
                byte[] actual=readCounted(path,attributes.size());String digest=Archive.sha256(actual);
                verifyRoot();
                if(actual.length==ref.sizeBytes()&&digest.equals(ref.sha256()))return ref;
                return ContentRef.present(ref.artifactId()+"@observed-"+digest.substring(0,16),ref.mediaType(),actual.length,digest,ref.location());
            }catch(AicException unavailable){return ContentRef.missing(ref,"Current required content unavailable: "+unavailable.code());}
        }

        private long readCap(){
            return Math.min(budget.profile().cap("per_file_bytes"),budget.profile().cap("artifact_bytes"));
        }

        private byte[] readCounted(Path path,long allowance){
            if(allowance<0||allowance>readCap())throw new AicException("E_LIMIT","Saved input extent exceeds admitted limit");
            R8Budget.Reservation ticket=budget.reserve(Map.of("aggregate_input_bytes",allowance,"io_bytes",allowance),java.math.BigDecimal.ZERO);
            byte[] bytes;
            try{
                bytes=R8FileIdentity.read(path,allowance);
            }catch(AicException failure){
                budget.settle(ticket,R8Budget.Settlement.UNKNOWN,java.math.BigDecimal.ZERO);
                throw failure;
            }
            budget.consume(ticket,"aggregate_input_bytes",bytes.length);
            budget.consume(ticket,"io_bytes",bytes.length);
            budget.settle(ticket,R8Budget.Settlement.KNOWN_COMPLETE,java.math.BigDecimal.ZERO);
            return bytes;
        }

        private void countFile(Path path){
            String identity=R8Policy.stableFileIdentity(path);
            if(countedFiles.contains(identity))return;
            R8Budget.FileReservation entry=budget.reserveFileEntries(grant.coveringRootIdentities(R8Policy.RootAccess.READ_ONLY,path,true),1);
            budget.consumeFileEntries(entry,1);budget.settleFileEntries(entry,R8Budget.Settlement.KNOWN_COMPLETE);
            countedFiles.add(identity);
        }
    }

    private static void validateDirectory(Path path){
        try{
            if(!path.isAbsolute()||!path.equals(path.normalize())||!path.equals(path.toRealPath())
                    ||!Files.isDirectory(path,NOFOLLOW)||Files.isSymbolicLink(path))throw invalid("Actual bundle directory unavailable or aliased");
        }catch(IOException failure){throw invalid("Actual bundle directory unavailable");}
    }

    private static String actualOwner(Path path){
        try{return Files.getOwner(path,NOFOLLOW).getName();}
        catch(IOException|UnsupportedOperationException failure){throw invalid("Actual content owner unavailable");}
    }

    private static void same(Object expected,Object actual,String label){if(!Objects.equals(expected,actual))throw invalid(label+" differs");}

    static Map<String,Object> known(Object value){return Json.obj("state","KNOWN","value",value);}
    static Map<String,Object> unknown(String reason){nonempty(reason);return Json.obj("state","UNKNOWN","reason",reason);}
    static Map<String,Object> na(String reason){nonempty(reason);return Json.obj("state","NOT_APPLICABLE","reason",reason);}
    private static String optionalText(Object v){return v instanceof String s?s:null;}
    private static void nonempty(String value){if(value==null||value.isBlank())throw invalid("Required evidence identity or reason missing");}
    private static AicException invalid(String reason){return new AicException("E_ARTIFACT_CONFLICT",reason);}
    private static Map<String,Object> immutableObject(Map<String,Object> value){
        Map<String,Object> result=new LinkedHashMap<>();value.forEach((key,child)->result.put(key,freeze(child)));return java.util.Collections.unmodifiableMap(result);
    }
    private static Object freeze(Object value){
        if(value instanceof Map<?,?>)return immutableObject(Json.object(value));
        if(value instanceof List<?> list)return list.stream().map(R8EvidenceStore::freeze).toList();
        return value;
    }
    static Path relative(String location){
        nonempty(location);
        if(location.contains("\\")||location.contains(":"))throw invalid("Content location must use canonical root-relative slash form");
        Path path=Path.of(location);
        if(path.isAbsolute()||!path.equals(path.normalize())||!location.equals(path.toString().replace('\\','/'))
                ||path.startsWith("..")||path.toString().equals("."))throw invalid("Content location escapes or aliases bundle root");
        return path;
    }
    private static String location(Path root,Path path){
        if(!path.isAbsolute()||!path.equals(path.normalize())||!path.startsWith(root)||path.equals(root))throw invalid("Actual artifact outside unique run bundle");
        String result=root.relativize(path).toString().replace('\\','/');relative(result);return result;
    }
}
