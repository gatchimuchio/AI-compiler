package aic;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Controller side of the actual inherited supervisor channel. */
final class R8GuardController {
    record Input(String inputId,Path path,long sizeBytes,String expectedSha256) {
        Input {
            if(inputId==null||inputId.isBlank()||path==null||!path.isAbsolute()||!path.equals(path.normalize())||sizeBytes<0||
                    expectedSha256!=null&&!expectedSha256.matches("[0-9a-f]{64}"))throw rejected("Invalid bounded input declaration");
        }
    }
    record Result(R8GuardChannel.Ref terminal,R8GuardChannel.Ref managedLedger,List<R8GuardChannel.Ref> terminalStages,
                  R8GuardChannel.Ref binding,R8GuardChannel.Ref finalResource,R8GuardChannel.Ref guardObservation,Path metadataRoot,
                  R8GuardChannel.Client client,R8GuardChannel.Ref deadlineAuthorization,R8GuardLauncher.Launched launched,long deadline,
                  java.util.concurrent.atomic.AtomicReference<R8GuardLauncher.ControlObservation> terminalControl,
                  java.util.concurrent.atomic.AtomicBoolean retirementAttempted) implements AutoCloseable {
        Result { terminalStages=List.copyOf(terminalStages); }
        R8GuardChannel.Ref publish(Path output){
            String request=client.followingRequestId();
            Map<String,Object> prepared=client.controllerMetadata("controller-prepare-publication",Json.bytes(Json.obj(
                    "request_id",request,"worker_terminal_ref",terminal.wire(),"final_resource_ref",finalResource.wire(),
                    "output_path",output.toString())),deadline);
            R8GuardChannel.Ref ticket=ref(prepared,"commit_ticket_ref");
            R8GuardChannel.Response response=client.requestWithId(request,R8GuardChannel.Command.PUBLISH,
                    Json.obj("commit_ticket_ref",ticket.wire()),deadlineAuthorization,deadline);
            if(response.outcome()!=R8GuardChannel.Outcome.ACKNOWLEDGED)
                throw blocked("Actual supervisor publication did not return a correlated effect observation");
            return ref(response.body(),"manifest_observation_ref");
        }
        /** One explicit normal retirement and independent outer-domain terminal readback. */
        R8GuardLauncher.ControlObservation finish(){
            synchronized(terminalControl){
                R8GuardLauncher.ControlObservation previous=terminalControl.get();if(previous!=null)return previous;
                if(!retirementAttempted.compareAndSet(false,true))throw blocked("Supervisor retirement outcome was already unresolved");
                try{
                    reply(client,R8GuardChannel.Command.CLOSE,Json.obj("binding_ref",known(binding),"terminal_evidence_ref",known(finalResource)),deadlineAuthorization,deadline);
                    R8GuardLauncher.ControlObservation observed=launched.observeTerminal(deadline);
                    if(!observed.complete()||!observed.quiescent()||observed.exceeded())throw blocked("Independent supervisor termination or resource conformity unavailable");
                    terminalControl.set(observed);client.close();return observed;
                }catch(RuntimeException failure){launched.close();throw failure;}
            }
        }
        @Override public void close(){if(!retirementAttempted.get())finish();}
    }
    private record FileInput(Input declaration,String identity,BasicFileAttributes extent,R8GuardWorker.InputSlot slot) {}
    private static AicException rejected(String message){return new AicException("E_PERMISSION",message);}
    private static AicException blocked(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private static void same(Object expected,Object actual,String field){if(!Objects.equals(expected,actual))throw rejected("Controller scope differs: "+field);}
    private static R8GuardChannel.Ref ref(Map<String,Object> m,String key){return R8GuardChannel.Ref.read(m.get(key));}
    private static R8GuardChannel.Ref optional(Object raw){Map<String,Object> m=Json.object(raw);return "KNOWN".equals(m.get("state"))?R8GuardChannel.Ref.read(m.get("value")):null;}
    private static Map<String,Object> known(R8GuardChannel.Ref r){return r==null?R8GuardChannel.na("No actual reference"):R8GuardChannel.known(r.wire());}
    private static Map<String,Object> reply(R8GuardChannel.Client client,R8GuardChannel.Command command,Map<String,Object> body,R8GuardChannel.Ref auth,long deadline){
        R8GuardChannel.Response r=client.request(command,body,auth,deadline);
        if(r.outcome()!=R8GuardChannel.Outcome.ACKNOWLEDGED)throw blocked("Guard command "+command+" returned "+r.outcome()+": "+r.body());
        return r.body();
    }
    static Result run(R8GuardLauncher.Launched launched,R8Policy.Grant grant,List<Input> inputs,Map<String,byte[]> metadata,long deadline){
        Authority authority=new Authority(launched,grant,deadline);
        R8GuardLauncher.ReadyInfo ready=launched.ready(); R8GuardChannel.Scope scope=ready.controllerScope();
        R8GuardChannel.Ref auth=ready.deadlineAuthorization();
        R8GuardChannel.Client client=new R8GuardChannel.Client(launched.transport(),scope,authority,new R8GuardChannel.RunState(scope));
        try{
            if(client.hello(auth,deadline).outcome()!=R8GuardChannel.Outcome.ACKNOWLEDGED)throw blocked("Actual supervisor HELLO rejected");
            R8GuardChannel.Ref capability=ref(reply(client,R8GuardChannel.Command.PROBE,Json.obj("provider_profile_ref",scope.providerProfile().wire(),"authorization_ref",scope.authorization().wire(),
                    "required_control_ids",R8GuardAssembly.requiredControlIds(grant).stream().sorted().toList(),"host_profile_ref",scope.hostProfile().wire(),"resource_profile_ref",scope.resourceProfile().wire(),"operation_scope_ref",ready.operationPlan().wire()),auth,deadline),"capability_snapshot_ref");
            R8GuardChannel.Ref binding=ref(reply(client,R8GuardChannel.Command.ARM,Json.obj("provider_profile_ref",scope.providerProfile().wire(),"capability_snapshot_ref",capability.wire(),"authorization_ref",scope.authorization().wire(),
                    "resource_profile_ref",scope.resourceProfile().wire(),"worker_domain_plan_ref",ready.domainPlan().wire(),"private_root_plan_ref",ready.privateRoot().wire(),"measurement_plan_ref",ready.measurementPlan().wire()),auth,deadline),"guard_binding_ref");
            List<FileInput> declared=new ArrayList<>();long total=0;
            if(!inputs.isEmpty())grant.require(R8Policy.Action.READ_INPUT);
            for(Input input:inputs){
                grant.requireRoot(R8Policy.RootAccess.READ_ONLY,input.path(),true);
                BasicFileAttributes extent=Archive.fileAttributes(input.path());
                if(!extent.isRegularFile()||extent.size()!=input.sizeBytes())throw rejected("Input extent differs before guarded relay");
                total=Math.addExact(total,extent.size());
                if(extent.size()>grant.profile().cap("per_file_bytes")||total>grant.profile().cap("aggregate_input_bytes"))throw new AicException("E_LIMIT","Input extent exceeds approved resources");
                R8GuardWorker.InputSlot slot=new R8GuardWorker.InputSlot(input.inputId(),"controller-import-"+declared.size()+".data",extent.size(),input.expectedSha256());
                declared.add(new FileInput(input,R8FileIdentity.identity(input.path()),extent,slot));
            }
            List<R8GuardChannel.Ref> inputRefs=new ArrayList<>();
            for(Map.Entry<String,byte[]> entry:metadata.entrySet()){
                R8GuardChannel.Ref retained=ref(client.controllerMetadata(entry.getKey(),entry.getValue(),deadline),"artifact_ref");
                same(entry.getKey(),retained.artifactId(),"controller input identity");same(Archive.sha256(entry.getValue()),retained.sha256(),"controller input bytes");authority.verifyReference(retained,scope);inputRefs.add(retained);
            }
            R8GuardWorker.PendingInputPlan pending=new R8GuardWorker.PendingInputPlan(scope.identity(),declared.stream().map(FileInput::slot).toList());
            R8GuardChannel.Ref pendingRef=ref(client.controllerMetadata("pending-input-plan",Json.bytes(pending.wire()),deadline),"artifact_ref");
            authority.verifyReference(pendingRef,scope);
            R8GuardChannel.Ref plan=ref(client.controllerMetadata("controller-launch-plan",Json.bytes(Json.obj("input_refs",inputRefs.stream().map(R8GuardChannel.Ref::wire).toList(),"pending_input_plan_ref",known(pendingRef))),deadline),"artifact_ref");
            authority.verifyReference(plan,scope);
            reply(client,R8GuardChannel.Command.START_WORKER,Json.obj("worker_launch_plan_ref",plan.wire()),auth,deadline);
            List<R8GuardChannel.Ref> acquired=new ArrayList<>();
            for(FileInput file:declared)acquired.add(importFile(file,client,authority,grant,binding,pendingRef,auth,deadline));
            if(metadata.containsKey(R8SourceBundle.INPUT_SELECTION)){
                R8SourceBundle.Selection selected=R8SourceBundle.Selection.read(Json.parse(metadata.get(R8SourceBundle.INPUT_SELECTION)));
                if(!selected.mode().equals("symbol")){
                    var source=acquired.stream().filter(ref->ref.artifactId().equals(selected.sourceId())).findFirst().orElseThrow(()->rejected("Actual bundle source unavailable"));
                    var bundle=R8SourceBundle.read(authority.readVerifiedMetadata(source,grant.profile().cap("per_file_bytes"),scope),selected.mode());
                    var supplemental=R8SourceBundle.supplemental(bundle,acquired,declared.size());
                    List<FileInput> extra=new ArrayList<>();
                    Path base=declared.stream().filter(file->file.declaration().inputId().equals(selected.sourceId())).findFirst().orElseThrow().declaration().path().getParent();
                    Path output=Path.of(Json.text(Json.object(Json.parse(metadata.get("compile-output-destination"))).get("absolute_path")));
                    Map<String,R8EvidenceStore.ContentRef> references=new java.util.LinkedHashMap<>();
                    if(bundle!=null)for(var ref:bundle.references()){
                        references.put(ref.artifactId(),ref);
                        Path exact=bundlePath(base,ref,output);
                        for(FileInput initial:declared)if(initial.declaration().inputId().equals(ref.artifactId()))
                            same(exact,initial.declaration().path(),"Explicit bundle source path");
                    }
                    for(var slot:supplemental){
                        Path path=bundlePath(base,references.get(slot.inputId()),output);
                        grant.requireRoot(R8Policy.RootAccess.READ_ONLY,path,true);
                        BasicFileAttributes extent=Archive.fileAttributes(path);
                        if(!extent.isRegularFile()||extent.size()!=slot.sizeBytes())throw rejected("Bundle input extent differs from declared exact reference");
                        total=Math.addExact(total,extent.size());
                        if(extent.size()>grant.profile().cap("per_file_bytes")||total>grant.profile().cap("aggregate_input_bytes"))throw new AicException("E_LIMIT","Bundle input exceeds approved aggregate extent");
                        extra.add(new FileInput(new Input(slot.inputId(),path,slot.sizeBytes(),slot.expectedDigest()),R8FileIdentity.identity(path),extent,slot));
                    }
                    R8GuardWorker.PendingInputPlan extension=new R8GuardWorker.PendingInputPlan(scope.identity(),supplemental);
                    R8GuardChannel.Ref extensionRef=ref(client.controllerMetadata(R8SourceBundle.SUPPLEMENT,Json.bytes(extension.wire()),deadline),"artifact_ref");
                    authority.verifyReference(extensionRef,scope);
                    for(FileInput file:extra)acquired.add(importFile(file,client,authority,grant,binding,extensionRef,auth,deadline));
                }
            }
            R8GuardChannel.Ref terminalObservation=ref(client.controllerMetadata("controller-worker-terminal",new byte[0],deadline),"terminal_observation_ref");
            Map<String,Object> observation=authority.metadata(terminalObservation,scope);
            same(binding,ref(observation,"binding_ref"),"terminal worker binding");
            R8GuardChannel.Ref terminal=optional(observation.get("worker_terminal_payload_ref")),managed=optional(observation.get("managed_ledger_ref"));
            if(terminal==null)throw blocked("Actual worker terminal payload absent");
            authority.verifyReference(terminal,scope);if(managed!=null)authority.verifyReference(managed,scope);
            List<R8GuardChannel.Ref> stages=Json.array(observation.get("terminal_stage_refs")).stream().map(R8GuardChannel.Ref::read).toList();
            for(R8GuardChannel.Ref stage:stages)authority.verifyReference(stage,scope);
            Map<String,Object> finalization=reply(client,R8GuardChannel.Command.FINALIZE_WORKER,Json.obj("binding_ref",binding.wire(),"worker_terminal_payload_ref",known(terminal),"managed_ledger_ref",known(managed)),auth,deadline);
            return new Result(terminal,managed,stages,binding,ref(finalization,"final_resource_evidence_ref"),ref(finalization,"execution_guard_observation_ref"),ready.metadataRoot(),client,auth,launched,deadline,new java.util.concurrent.atomic.AtomicReference<>(),new java.util.concurrent.atomic.AtomicBoolean());
        }catch(RuntimeException failure){client.close();throw failure;}
    }
    private static Path bundlePath(Path base,R8EvidenceStore.ContentRef ref,Path output){
        Path declared=Path.of(ref.location());
        Path path=declared.isAbsolute()?declared.normalize():base.resolve(R8EvidenceStore.relative(ref.location())).normalize();
        if(declared.isAbsolute()&&!declared.equals(path)||!declared.isAbsolute()&&!path.startsWith(base)||path.equals(output))throw rejected("Bundle input escapes its explicit source base or aliases output");
        return path;
    }
    private static R8GuardChannel.Ref importFile(FileInput file,R8GuardChannel.Client client,Authority authority,R8Policy.Grant grant,R8GuardChannel.Ref binding,R8GuardChannel.Ref reservation,R8GuardChannel.Ref auth,long deadline){
        Input input=file.declaration();R8GuardWorker.InputSlot slot=file.slot();
        R8Policy.Root originalRoot=grant.approvedRoot(R8Policy.RootAccess.READ_ONLY,input.path(),true);
        client.controllerMetadata("controller-source-import-binding",Json.bytes(Json.obj("input_id",input.inputId(),"slot",slot.slot(),
                "pending_input_plan_ref",reservation.wire(),"absolute_path",input.path().toString(),"root_identity",originalRoot.stableIdentity(),
                "file_identity",file.identity(),"size_bytes",Long.toString(file.extent().size()),"modified_at",file.extent().lastModifiedTime().toString())),deadline);
        Map<String,Object> begun=reply(client,R8GuardChannel.Command.IMPORT_BEGIN,Json.obj("binding_ref",binding.wire(),"authorization_ref",authority.ready.controllerScope().authorization().wire(),"input_id",input.inputId(),"size_bytes",Long.toString(input.sizeBytes()),
                "expected_sha256",slot.expectedDigest()==null?R8GuardChannel.na("No declared source hash"):R8GuardChannel.known(slot.expectedDigest()),"private_target_slot",slot.slot(),"reservation_ref",reservation.wire()),auth,deadline);
        String id=Json.text(begun.get("import_id"));long offset=0;MessageDigest digest;
        try{digest=MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException e){throw new IllegalStateException(e);}
        grant.requireRoot(R8Policy.RootAccess.READ_ONLY,input.path(),true);
        same(file.identity(),R8FileIdentity.identity(input.path()),"source identity before read");
        try(InputStream stream=R8FileIdentity.openRead(input.path())){
            same(file.identity(),R8FileIdentity.identity(input.path()),"source identity after open");
            while(offset<input.sizeBytes()){
                if(System.nanoTime()>=deadline)throw new AicException("E_DEADLINE","Bounded source relay deadline reached");
                byte[] chunk=stream.readNBytes((int)Math.min(R8GuardChannel.MAX_IMPORT_CHUNK_BYTES,input.sizeBytes()-offset));
                if(chunk.length==0)throw rejected("Source shortened during guarded import");
                digest.update(chunk);
                Map<String,Object> accepted=reply(client,R8GuardChannel.Command.IMPORT_CHUNK,Json.obj("import_id",id,"offset_bytes",Long.toString(offset),"raw_size_bytes",Long.toString(chunk.length),"chunk_base64",Base64.getEncoder().encodeToString(chunk)),auth,deadline);
                offset+=chunk.length;same(Long.toString(offset),accepted.get("accepted_offset"),"relay accepted extent");
            }
        }catch(IOException e){throw new AicException("E_INPUT","Bounded source relay failed");}
        BasicFileAttributes after=Archive.fileAttributes(input.path());
        same(file.identity(),R8FileIdentity.identity(input.path()),"source identity after read");same(file.extent().lastModifiedTime(),after.lastModifiedTime(),"source modification time");same(file.extent().size(),after.size(),"source extent after read");
        String actual=HexFormat.of().formatHex(digest.digest());if(input.expectedSha256()!=null)same(input.expectedSha256(),actual,"external source digest");
        Map<String,Object> end=reply(client,R8GuardChannel.Command.IMPORT_END,Json.obj("import_id",id,"size_bytes",Long.toString(offset),"sha256",R8GuardChannel.known(actual)),auth,deadline);
        R8GuardChannel.Ref source=ref(end,"source_ref");same(input.inputId(),source.artifactId(),"imported identity");same(actual,source.sha256(),"worker copied digest");same(offset,source.sizeBytes(),"worker copied extent");authority.verifyReference(source,authority.ready.controllerScope());
        return source;
    }
    private static final class Authority implements R8GuardChannel.Authority {
        final R8GuardLauncher.Launched launched;final R8GuardLauncher.ReadyInfo ready;final R8Policy.Grant grant;final long deadline;final String identity,owner;
        Authority(R8GuardLauncher.Launched launched,R8Policy.Grant grant,long deadline){
            this.launched=launched;this.ready=launched.ready();this.grant=grant;this.deadline=deadline;
            same(grant.authorizationDigest(),ready.controllerScope().authorization().sha256(),"actual controller authorization");
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,ready.metadataRoot(),true);
            identity=R8FileIdentity.identity(ready.metadataRoot());
            try{owner=Files.getOwner(ready.metadataRoot(),LinkOption.NOFOLLOW_LINKS).getName();}catch(IOException e){throw blocked("Actual stage root ownership unavailable");}
            Map<String,Object> root=metadata(ready.privateRoot(),ready.controllerScope());same(identity,root.get("identity"),"protected stage root identity");same(ready.metadataRoot().toString(),root.get("path"),"protected stage root path");same(ready.controllerScope().identity().get("run_id"),root.get("run_id"),"protected stage root run");
        }
        private void requireRoot(){
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,ready.metadataRoot(),true);same(identity,R8FileIdentity.identity(ready.metadataRoot()),"actual stage identity");
            try{same(owner,Files.getOwner(ready.metadataRoot(),LinkOption.NOFOLLOW_LINKS).getName(),"actual stage owner");}catch(IOException e){throw blocked("Actual stage root ownership unavailable");}
        }
        @Override public R8GuardChannel.PeerBinding authenticate(R8GuardChannel.Transport pipe,R8GuardChannel.Scope scope){
            same(launched.transport(),pipe,"actual inherited controller pipe");same(ready.controllerScope(),scope,"actual controller scope");verifyReference(ready.actualProviderIdentity(),scope);
            return new R8GuardChannel.PeerBinding(ready.actualProviderIdentity(),ready.channelIdentity(),ready.bounds().maximumRequests(),ready.bounds().maximumInboundBytes(),ready.bounds().maximumOutboundBytes());
        }
        @Override public long authorize(R8GuardChannel.Request request,R8GuardChannel.Scope scope,R8GuardChannel.PeerBinding peer,long callerDeadline){
            same(ready.controllerScope(),scope,"controller scope");same(ready.channelIdentity(),peer.privateChannelIdentity(),"private controller channel");same(ready.deadlineAuthorization(),optional(request.deadlineAuthorization()),"actual deadline authority");
            if(!Instant.now().isBefore(grant.expiry()))throw rejected("Controller grant expired");requireRoot();return Math.min(callerDeadline,deadline);
        }
        @Override public byte[] readVerifiedMetadata(R8GuardChannel.Ref ref,long max,R8GuardChannel.Scope scope){
            same(ready.controllerScope(),scope,"metadata scope");requireRoot();
            if(ref.sizeBytes()>max||ref.sizeBytes()>grant.profile().cap("artifact_bytes"))throw new AicException("E_LIMIT","Controller metadata read exceeds approved extent");
            Path path=ready.metadataRoot().resolve(R8EvidenceStore.relative(ref.location())).normalize();
            if(!path.startsWith(ready.metadataRoot())||path.equals(ready.metadataRoot()))throw rejected("Reference outside exact protected stage");
            R8Policy.stableFileIdentity(path);
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,path,true);byte[] bytes=R8FileIdentity.read(path,ref.sizeBytes());
            same(ref.sizeBytes(),(long)bytes.length,"actual reference extent");same(ref.sha256(),Archive.sha256(bytes),"actual reference digest");requireRoot();return bytes;
        }
        Map<String,Object> metadata(R8GuardChannel.Ref r,R8GuardChannel.Scope s){return Json.object(Json.parse(readVerifiedMetadata(r,16_777_216L,s)));}
        @Override public void verifyReference(R8GuardChannel.Ref ref,R8GuardChannel.Scope scope){readVerifiedMetadata(ref,grant.profile().cap("artifact_bytes"),scope);}
        @Override public R8GuardChannel.ReplyProof verifyReply(R8GuardChannel.Request q,R8GuardChannel.Response r,R8GuardChannel.Scope scope,R8GuardChannel.PeerBinding peer){
            R8GuardChannel.Ref receipt=optional(r.receipt());if(receipt==null)throw rejected("No actual supervisor receipt");Map<String,Object> record=metadata(receipt,scope);
            same("AIC.GuardSupervisorReceipt/1",record.get("schema"),"receipt schema");same(scope.identity(),record.get("run_identity"),"receipt run");same(q.requestId(),record.get("request_id"),"receipt request");same(q.command().name(),record.get("command"),"receipt command");
            R8GuardChannel.Effect effect=R8GuardChannel.Effect.valueOf(Json.text(record.get("effect")));R8GuardChannel.Ref observation=optional(record.get("actual_observation_ref"));
            if(observation!=null)verifyReference(observation,scope);else if(Set.of(R8GuardChannel.Effect.START_OBSERVED,R8GuardChannel.Effect.COMPLETED,R8GuardChannel.Effect.PARTIAL,R8GuardChannel.Effect.PROVED_UNSTARTED).contains(effect))throw rejected("Actual effect observation absent");
            Instant.parse(Json.text(record.get("observed_at")));return new R8GuardChannel.ReplyProof(effect,receipt.artifactId()+"#"+receipt.sha256());
        }
        @Override public void verifyEvent(R8GuardChannel.Event event,R8GuardChannel.Scope scope,R8GuardChannel.PeerBinding peer){
            R8GuardChannel.Ref evidence=optional(event.evidence());if(evidence==null)throw blocked("Event observation unavailable");verifyReference(evidence,scope);Instant.parse(event.observedAt());
        }
        @Override public void retainFrame(String direction,byte[] bytes,R8GuardChannel.Scope scope,R8GuardChannel.PeerBinding peer){
            same(ready.controllerScope(),scope,"frame scope");if(bytes.length<1||bytes.length>R8GuardChannel.MAX_FRAME_BYTES)throw blocked("Actual frame extent differs");
            // Exact private frames are already retained on the independently admitted supervisor side.
        }
        @Override public void requestProtectiveStop(R8GuardChannel.Scope scope,R8GuardChannel.PeerBinding peer,String reason){launched.close();}
    }
}
