package aic;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Ordinary direct-compile controller. The actual supervisor controls all source transfer and worker execution. */
final class R8DirectCompileController {
    private static final long CONTROL_METADATA_LIMIT=16_777_216L;
    private static final LinkOption NOFOLLOW=LinkOption.NOFOLLOW_LINKS;
    private static final String DRAFT="AIC.InternalDirectCompileDraft/1";
    private R8DirectCompileController(){}

    private record Configuration(ProfileRef ref,Path path,byte[] bytes) {
        Configuration{bytes=bytes.clone();}
        R8HostProviders.PinnedFile pin(){return new R8HostProviders.PinnedFile(path,ref.sha256(),bytes.length);}
    }
    private record Plan(ProfileRef target,ProfileRef format,ProfileRef semantic,CompileRequest.EmitKind emit,
                        Configuration resources,Configuration optimization,Path auth,ContentRef authRef,
                        Path output,Path source,ContentRef sourceRef,String sourceKind,
                        List<ContentRef> dependencies,Path importLock,Path linkOptions,Map<String,Object> exactRequest) {
        Plan{dependencies=List.copyOf(dependencies);}
        List<Map<String,Object>> profiles(){return List.of(target.wire(),format.wire(),semantic.wire(),resources.ref().wire(),optimization.ref().wire());}
    }
    private static AicException error(String code,String detail){return new AicException(code,detail);}
    private static void require(boolean accepted,String code,String reason){if(!accepted)throw error(code,reason);}
    private static Path absolute(Path path){return path.toAbsolutePath().normalize();}
    private static byte[] metadata(Path path){return R8FileIdentity.read(absolute(path),CONTROL_METADATA_LIMIT);}
    private static ProfileRef profileArgument(String value){
        Object actual=value.startsWith("{")?Json.parse(value.getBytes(java.nio.charset.StandardCharsets.UTF_8)):Json.parse(metadata(Path.of(value)));
        return ProfileRef.read(actual);
    }
    private static Configuration configuration(R8LocalApprovalLedger ledger,ProfileRef ref,boolean optimization){
        return configuration(ledger,ledger.profile(ref.sha256()),ref,optimization);
    }
    private static Configuration configuration(R8LocalApprovalLedger ledger,String arg,boolean optimization){
        if(arg.startsWith("{"))return configuration(ledger,profileArgument(arg),optimization);
        Path file=absolute(Path.of(arg));byte[] bytes=metadata(file);Map<String,Object> body=Json.object(Json.parse(bytes));
        if(body.keySet().equals(Set.of("id","version","sha256")))return configuration(ledger,ProfileRef.read(body),optimization);
        ProfileRef selected=optimization?new ProfileRef("DP12-OPTIMIZATION","1",Archive.sha256(bytes)):
                new ProfileRef(Json.text(body.get("id")),Json.text(body.get("version")),Archive.sha256(bytes));
        return configuration(ledger,file,selected,optimization);
    }
    private static Configuration configuration(R8LocalApprovalLedger ledger,Path path,ProfileRef exact,boolean optimization){
        Path actual=absolute(path);byte[] bytes=metadata(actual);Map<String,Object> body=Json.object(Json.parse(bytes));
        require(exact.sha256().equals(Archive.sha256(bytes)),"E_PROFILE_UNKNOWN","Actual profile bytes differ from the exact selection");
        if(optimization){
            require(exact.id().equals("DP12-OPTIMIZATION")&&exact.version().equals("1"),"E_PROFILE_UNKNOWN","Invalid exact optimization identity");
            R8Schema.ofAsset(R8LegalIR.SCHEMA).validate("OptimizationProfile",body);
        }else{
            require(exact.id().equals(body.get("id"))&&exact.version().equals(body.get("version")),"E_PROFILE_UNKNOWN","Actual resource profile identity differs");
            R8Budget.Profile.from(body);
        }
        return new Configuration(exact,actual,bytes);
    }

    static CompileResult compile(CompileRequest request){
        if(request==null)return response(null,List.of(),"INVALID_USAGE","INVALID_USAGE",2,R8Product.Stage.REQUEST_CHECK,
                "E_USAGE","CompileRequest is required",absent(),false);
        try{
            R8Schema.ofAsset(CompileRequest.SCHEMA).validate("CompileRequest",request.wire());
            R8LocalApprovalLedger ledger=R8LocalApprovalLedger.openInstalled();
            List<ContentRef> dependencies=new ArrayList<>(request.dependencies().moduleRefs());
            for(var optional:List.of(request.dependencies().importLockRef(),request.dependencies().linkOptionsRef()))
                if(optional.state()==CompileRequest.ReferenceState.KNOWN)dependencies.add(optional.value());
            Plan plan=new Plan(request.targetProfile(),request.formatProfile(),request.semanticProfile(),request.emitKind(),
                    configuration(ledger,request.resourceProfile(),false),configuration(ledger,request.optimizationProfile(),true),
                    absolute(Path.of(request.authorization().location())),request.authorization(),absolute(request.outputPath()),
                    absolute(Path.of(request.sourceRef().location())),request.sourceRef(),"auto",dependencies,null,null,request.wire());
            return submit(ledger,plan);
        }catch(AicException failure){return prestart(request.emitKind(),failure);}
        catch(LinkageError failure){return prestart(request.emitKind(),error("E_ENFORCEMENT_UNAVAILABLE","Actual installed host control binding unavailable"));}
        catch(IllegalArgumentException failure){return response(request.emitKind(),List.of(),"INVALID_USAGE","INVALID_USAGE",2,
                R8Product.Stage.REQUEST_CHECK,"E_USAGE","Invalid compile request path or profile",absent(),false);}
    }

    static CompileResult cli(Map<String,String> options,String source){
        CompileRequest.EmitKind emit=null;
        try{
            emit=CompileRequest.EmitKind.read(options.get("--emit"));
            if("-".equals(source))throw error("E_ENFORCEMENT_UNAVAILABLE","Actual guarded stdin acquisition provider unavailable");
            String kind=options.getOrDefault("--source-kind","symbol");
            R8LocalApprovalLedger ledger=R8LocalApprovalLedger.openInstalled();
            Plan plan=new Plan(profileArgument(options.get("--target")),profileArgument(options.get("--format")),profileArgument(options.get("--semantic-profile")),emit,
                    configuration(ledger,options.get("--resource-profile"),false),configuration(ledger,options.get("--optimization-profile"),true),
                    absolute(Path.of(options.get("--authorization"))),null,absolute(Path.of(options.get("-o"))),absolute(Path.of(source)),null,kind,
                    List.of(),options.containsKey("--import-lock")?absolute(Path.of(options.get("--import-lock"))):null,
                    options.containsKey("--link-options")?absolute(Path.of(options.get("--link-options"))):null,null);
            return submit(ledger,plan);
        }catch(AicException failure){return prestart(emit,failure);}
        catch(LinkageError failure){return prestart(emit,error("E_ENFORCEMENT_UNAVAILABLE","Actual installed host control binding unavailable"));}
        catch(IllegalArgumentException failure){return response(emit,List.of(),"INVALID_USAGE","INVALID_USAGE",2,R8Product.Stage.REQUEST_CHECK,
                "E_USAGE","Invalid compile option, path or profile",absent(),false);}
    }

    private static CompileResult submit(R8LocalApprovalLedger ledger,Plan plan){
        boolean startObserved=false;
        try{
            R8Product.Host host=R8Product.Host.current();R8Product.Target target=R8Product.Target.from(plan.target().id());
            R8HostProviders.Installation installation=ledger.installation(host,target);
            byte[] authBytes=metadata(plan.auth());String authSha=Archive.sha256(authBytes);
            if(plan.authRef()!=null)require(authSha.equals(plan.authRef().sha256())&&authBytes.length==plan.authRef().sizeBytes(),
                    "E_ARTIFACT_CONFLICT","Actual authorization differs from declared reference");
            Map<String,Object> auth=Json.object(Json.parse(authBytes));
            R8HostProviders.Selection selection=new R8HostProviders.Selection(host,target,R8Product.Operation.COMPILE,authBytes);
            Map<List<Object>,R8GuardLauncher.ApprovalSource> sources=new LinkedHashMap<>();
            R8Policy.ApprovalResolver resolver=(key,bytes,role)->{
                R8LocalApprovalLedger.ResolvedApproval actual=ledger.resolveLocated(key,bytes,role);
                R8GuardLauncher.ApprovalSource locator=actual.locator(key);
                R8GuardLauncher.ApprovalSource prior=sources.putIfAbsent(List.of(key,role),locator);
                require(prior==null||prior.equals(locator),"E_PERMISSION","Approval source changed during admission");
                return actual.evidence();
            };
            R8HostProviders.prepare(selection,installation,resolver);
            String task=Json.text(auth.get("task_id")),subject=Json.text(auth.get("subject")),purpose=Json.text(auth.get("purpose"));
            long revision=R8Budget.unsigned(auth.get("request_revision"));
            Set<R8Policy.Action> actions=EnumSet.of(R8Policy.Action.READ_INPUT,R8Policy.Action.WRITE_STAGING,R8Policy.Action.COMMIT_ARTIFACT);
            if(plan.emit()!=CompileRequest.EmitKind.OBJECT)actions.add(R8Policy.Action.LINK);
            else if(plan.linkOptions()!=null||plan.exactRequest()!=null&&"KNOWN".equals(Json.object(Json.object(plan.exactRequest().get("dependencies")).get("link_options_ref")).get("state")))
                throw error("E_PERMISSION","Object emission does not admit link options");
            if(R8InstalledNativeSigning.required(installation,target,R8Product.ArtifactKind.from(plan.emit().value())))actions.add(R8Policy.Action.SIGN);
            R8Policy.Grant grant=R8Policy.authorize(authBytes,plan.resources().bytes(),task,revision,subject,purpose,R8Product.Operation.COMPILE,host,target,actions,resolver);
            validateSelectedProfiles(plan,target);
            R8Budget.Profile limits=grant.profile();
            Path root=installation.workingRoot();grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,root,true);
            grant.requireRoot(R8Policy.RootAccess.COMMIT_DESTINATION,plan.output(),false);
            if(Files.exists(plan.output(),NOFOLLOW))throw error("E_ARTIFACT_CONFLICT","Compile destination already exists");
            List<R8GuardController.Input> inputs=new ArrayList<>();
            String sourceId=plan.sourceRef()==null?"compile-source":plan.sourceRef().artifactId();
            inputs.add(input(grant,sourceId,plan.source(),plan.sourceRef()));
            for(ContentRef dependency:plan.dependencies())inputs.add(input(grant,dependency.artifactId(),absolute(Path.of(dependency.location())),dependency));
            if(plan.importLock()!=null)inputs.add(input(grant,"compile-import-lock",plan.importLock(),null));
            if(plan.linkOptions()!=null)inputs.add(input(grant,"compile-link-options",plan.linkOptions(),null));
            for(var approved:R8InstalledDependencyRegistry.approvedInputReferences(ledger,authBytes)){
                ContentRef exact=new ContentRef(approved.wire());
                var acquired=input(grant,exact.artifactId(),absolute(Path.of(exact.location())),exact);
                int prior=-1;
                for(int i=0;i<inputs.size();i++)if(inputs.get(i).inputId().equals(acquired.inputId())){prior=i;break;}
                if(prior<0)inputs.add(acquired);
                else{
                    var selectedInput=inputs.get(prior);
                    require(selectedInput.path().equals(acquired.path())&&selectedInput.sizeBytes()==acquired.sizeBytes()
                            &&(selectedInput.expectedSha256()==null||selectedInput.expectedSha256().equals(acquired.expectedSha256())),
                            "E_ARTIFACT_CONFLICT","Independently approved dependency input differs from declared source occurrence");
                    inputs.set(prior,acquired);
                }
            }
            require(inputs.stream().map(R8GuardController.Input::inputId).distinct().count()==inputs.size(),"E_ARTIFACT_CONFLICT","Repeated compile input identity");
            long total=0;for(var input:inputs)total=Math.addExact(total,input.sizeBytes());
            require(total<=limits.cap("aggregate_input_bytes"),"E_LIMIT","Declared compile input exceeds aggregate input cap");
            Map<String,byte[]> requestMetadata=new LinkedHashMap<>();
            requestMetadata.put(R8SourceBundle.INPUT_SELECTION,Json.canonicalBytes(new R8SourceBundle.Selection(sourceId,plan.sourceKind()).wire(),limits.cap("per_file_bytes")));
            String requestedOutput=plan.exactRequest()==null?plan.output().toString():Json.text(plan.exactRequest().get("output_path"));
            requestMetadata.put("compile-output-destination",Json.canonicalBytes(Json.obj("kind","DIRECT_COMPILE_DESTINATION",
                    "requested_path",requestedOutput,"controller_cwd",Path.of("").toAbsolutePath().normalize().toString(),
                    "absolute_path",plan.output().toString(),"parent_path",plan.output().getParent().toString(),
                    "parent_identity",R8FileIdentity.identity(plan.output().getParent())),limits.cap("per_file_bytes")));
            byte[] optimization=plan.optimization().bytes();
            // Configuration is exact control metadata, not a model/candidate substitution.
            if(!plan.optimization().path().getParent().equals(ledger.root()))grant.requireRoot(R8Policy.RootAccess.READ_ONLY,plan.optimization().path(),true);
            requestMetadata.put("compile-optimization-profile",optimization);
            if(plan.exactRequest()!=null){requestMetadata.put("compile-request",Json.canonicalBytes(plan.exactRequest(),limits.cap("per_file_bytes")));}
            else{
                Map<String,Object> draft=Json.obj("schema",DRAFT,"source_id",sourceId,"source_kind",plan.sourceKind(),
                        "format_profile",plan.format().wire(),"semantic_profile",plan.semantic().wire(),"target_profile",plan.target().wire(),
                        "emit_kind",plan.emit().value(),"optimization_profile",plan.optimization().ref().wire(),"output_path",plan.output().toString(),
                        "resource_profile",plan.resources().ref().wire(),"import_lock_id",plan.importLock()==null?null:"compile-import-lock",
                        "link_options_id",plan.linkOptions()==null?null:"compile-link-options");
                requestMetadata.put("compile-request-draft",Json.canonicalBytes(draft,limits.cap("per_file_bytes")));
            }
            require(limits.cap("process_tree_limit")>=2,"E_LIMIT","No actor capacity for both supervisor and worker");
            String run=UUID.randomUUID().toString();String operation=run+"-compiler-worker";
            Path java=installation.workerJava().path(),jar=installation.supervisorJar().path();
            if(installation.facilities() instanceof R8HostProviders.LinuxFacilities linux){java=linux.workerJavaInside();jar=linux.workerJarInside();}
            require(host!=R8Product.Host.MACOS,"E_ENFORCEMENT_UNAVAILABLE","Actual scoped Darwin control-plane launch producer unavailable");
            Path stdout=root.resolve(".aic-r8-worker-"+run+".stdout"),stderr=root.resolve(".aic-r8-worker-"+run+".stderr");
            long wall=limits.cap("compile_wall_time"),cpu=limits.cap("compile_cpu_time"),rss=limits.cap("compile_peak_memory");
            long stream=Math.min(limits.cap("io_bytes"),Math.addExact(limits.cap("stdout_bytes"),limits.cap("stderr_bytes")));
            R8HostProviders.Launch worker=new R8HostProviders.Launch(run,operation,R8HostProviders.LaunchKind.WORKER,R8ExecutionGuard.Domain.COMPILER,
                    installation.workerJava(),java,installation.facts().nativeArchitecture(),List.of("-cp",jar.toString(),"aic.internal.guard.GuardedWorkerMain"),
                    root,null,stdout,stderr,installation.approvedEnvironment(),root,Set.of(),wall,cpu,rss,Math.toIntExact(limits.cap("process_tree_limit")-1),stream,null);
            R8GuardLauncher.RunRequest actual=new R8GuardLauncher.RunRequest(task,revision,run,subject,purpose,actions,
                    new R8HostProviders.PinnedFile(plan.auth(),authSha,authBytes.length),plan.resources().pin(),root,worker);
            long requests=Math.addExact(128,Math.addExact(Math.multiplyExact(limits.cap("total_file_count"),8),Math.multiplyExact(4,limits.cap("aggregate_input_bytes")/R8GuardChannel.MAX_IMPORT_CHUNK_BYTES+inputs.size())));
            long wireLimit=Math.multiplyExact(requests,R8GuardChannel.MAX_FRAME_BYTES+4L);
            R8GuardLauncher.Bounds bounds=new R8GuardLauncher.Bounds(requests,wireLimit,wireLimit,Math.min(8_388_608L,limits.cap("stderr_bytes")));
            long expiry=Duration.between(Instant.now(),grant.expiry()).toMillis();
            long duration=Math.min(expiry,limits.aggregate("wall_ms"));require(duration>0,"E_DEADLINE","Compile grant expired before controller start");
            long deadline=Math.addExact(System.nanoTime(),Math.multiplyExact(duration,1_000_000L));
            try(R8GuardLauncher.Launched launched=R8GuardLauncher.launch(selection,installation,actual,List.copyOf(sources.values()),resolver,bounds,deadline)){
                startObserved=true;
                try(R8GuardController.Result result=R8GuardController.run(launched,grant,inputs,requestMetadata,deadline)){
                    CompileResult response=terminal(plan,result,run);
                    try{result.finish();return response;}
                    catch(RuntimeException retirement){
                        if(!"PRESENT".equals(response.resultRef().wire().get("availability")))throw retirement;
                        return withPublicationWarning(response,"Independent supervisor terminal evidence became unavailable after observed commit");
                    }
                }
            }
        }catch(R8GuardLauncher.LaunchFailure failure){
            return response(plan.emit(),plan.profiles(),failure.start==R8GuardLauncher.LaunchStart.PROVED_UNSTARTED?"BLOCKED":"UNKNOWN",
                    failure.start==R8GuardLauncher.LaunchStart.PROVED_UNSTARTED?"BLOCKED":"RESOURCE_EVIDENCE_UNKNOWN",4,
                    R8Product.Stage.AUTHORIZATION,failure.diagnosticCode,"Actual guarded supervisor launch did not establish a complete worker start",absent(),failure.start!=R8GuardLauncher.LaunchStart.PROVED_UNSTARTED);
        }catch(R8GuardChannel.ChannelFailure failure){
            return response(plan.emit(),plan.profiles(),"UNKNOWN","RESOURCE_EVIDENCE_UNKNOWN",4,R8Product.Stage.AUTHORIZATION,
                    "E_ENFORCEMENT_UNAVAILABLE","Actual guarded controller channel did not establish complete terminal evidence",absent(),true);
        }catch(AicException failure){
            return startObserved?response(plan.emit(),plan.profiles(),"UNKNOWN","RESOURCE_EVIDENCE_UNKNOWN",4,R8Product.Stage.AUTHORIZATION,
                    failure.code,"Guarded compile terminated without complete observed terminal evidence",absent(),true):prestart(plan.emit(),failure);
        }catch(LinkageError failure){
            return response(plan.emit(),plan.profiles(),startObserved?"UNKNOWN":"BLOCKED",startObserved?"RESOURCE_EVIDENCE_UNKNOWN":"BLOCKED",4,
                    R8Product.Stage.AUTHORIZATION,"E_ENFORCEMENT_UNAVAILABLE","Actual installed host control binding unavailable",absent(),startObserved);
        }
    }
    private static R8GuardController.Input input(R8Policy.Grant grant,String id,Path path,ContentRef declared){
        grant.requireRoot(R8Policy.RootAccess.READ_ONLY,path,true);R8Policy.stableFileIdentity(path);
        try{
            BasicFileAttributes a=Files.readAttributes(path,BasicFileAttributes.class,NOFOLLOW);
            long bytes=a.size();require(a.isRegularFile()&&bytes<=Math.min(grant.profile().cap("per_file_bytes"),grant.profile().streamCap()),"E_LIMIT","Actual source extent exceeds admitted bound");
            if(declared!=null)require(declared.sizeBytes()==bytes,"E_ARTIFACT_CONFLICT","Actual source extent differs from declared reference");
            return new R8GuardController.Input(id,path,bytes,declared==null?null:declared.sha256());
        }catch(IOException failure){throw error("E_INPUT","Actual authorized source metadata unavailable");}
    }
    private static void validateSelectedProfiles(Plan plan,R8Product.Target target){
        R8Product product=R8Product.current();var t=product.target(target);
        byte[] targetBytes=Json.bytes(Json.obj("target_id",target.id,"version",t.version(),"definition",t.definition(),"design_binding",t.designBinding()));
        require(t.version().equals(plan.target().version())&&Archive.sha256(targetBytes).equals(plan.target().sha256()),"E_PROFILE_UNKNOWN","Exact selected target profile differs");
        byte[] format=product.exactRowAsset("DP24_FinalFormatRegistry.jsonl","id",plan.format().id());
        require(Archive.sha256(format).equals(plan.format().sha256())&&plan.format().version().equals(Json.object(Json.parse(format)).get("version")),"E_PROFILE_UNKNOWN","Exact selected format differs");
        byte[] semantic=product.asset("DP05_FinalSemanticProfile.json");Map<String,Object> s=Json.object(Json.parse(semantic));
        require(Archive.sha256(semantic).equals(plan.semantic().sha256())&&plan.semantic().id().equals(s.get("id"))&&plan.semantic().version().equals(s.get("version")),"E_PROFILE_UNKNOWN","Exact semantic profile differs");
    }
    private static R8EvidenceStore.ContentRef absent(){return R8EvidenceStore.ContentRef.notCreated("No normal result or published evidence established");}
    private static CompileResult prestart(CompileRequest.EmitKind emit,AicException failure){
        String code=failure.code;
        String status=code.equals("E_ENFORCEMENT_UNAVAILABLE")?"BLOCKED":code.equals("E_DEADLINE")?"TIMEOUT":code.equals("E_ARTIFACT_CONFLICT")?"CONFLICT":
                code.equals("E_LIMIT")?"FAILED_BUILD":code.equals("E_PROFILE_UNKNOWN")?"UNSUPPORTED":"REJECTED";
        String classification=switch(status){case "BLOCKED","TIMEOUT","UNSUPPORTED"->status;case "CONFLICT"->"PRE_EFFECT_CONFLICT";case "FAILED_BUILD"->"RESOURCE_LIMIT_EXCEEDED";default->"AUTHORIZATION_REJECTED";};
        int exit=switch(status){case "BLOCKED","TIMEOUT"->4;case "FAILED_BUILD"->3;default->2;};
        return response(emit,List.of(),status,classification,exit,R8Product.Stage.REQUEST_CHECK,code,failure.getMessage(),absent(),false);
    }
    private static Map<String,Object> verified(Path root,R8GuardChannel.Ref ref,String schema,String definition){
        Path relative=R8EvidenceStore.relative(ref.location());Path actualPath=root.resolve(relative);
        require(actualPath.normalize().startsWith(root),"E_ARTIFACT_CONFLICT","Actual terminal ref outside private stage");
        R8Policy.stableFileIdentity(actualPath);
        byte[] bytes=R8FileIdentity.read(actualPath,Math.min(CONTROL_METADATA_LIMIT,ref.sizeBytes()));
        require(bytes.length==ref.sizeBytes()&&Archive.sha256(bytes).equals(ref.sha256()),"E_ARTIFACT_CONFLICT","Actual terminal evidence content differs");
        Map<String,Object> actual=Json.object(Json.parse(bytes));if(schema!=null)R8Schema.ofAsset(schema).validate(definition,actual);return actual;
    }
    private static R8GuardChannel.Ref guardRef(R8EvidenceStore.ContentRef ref){
        require(ref.present(),"E_ARTIFACT_CONFLICT","Actual publication reference absent");
        return new R8GuardChannel.Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());
    }
    private static CompileResult withPublicationWarning(CompileResult prior,String message){
        Map<String,Object> result=new LinkedHashMap<>(prior.response());
        List<Object> diagnostics=new ArrayList<>(Json.array(result.get("diagnostics")));
        diagnostics.add(R8StageJournal.Diagnostic.simple(R8Product.Stage.RESULT_COMMIT,"E_ENFORCEMENT_UNAVAILABLE","PUBLICATION",R8StageJournal.Severity.WARNING,
                message,R8EvidenceStore.ContentRef.read(result.get("result_ref")),R8StageJournal.Effects.OBSERVED).wire());
        result.put("diagnostics",diagnostics);return new CompileResult(result);
    }
    private static CompileResult publish(Plan plan,R8GuardController.Result observed,Map<String,Object> worker,String run){
        R8GuardChannel.Ref receipt=observed.publish(plan.output());
        Map<String,Object> actual=verified(observed.metadataRoot(),receipt,null,null);
        require("ACTUAL_DIRECT_COMPILE_PUBLICATION".equals(actual.get("kind"))&&worker.get("identity").equals(actual.get("identity")),
                "E_ARTIFACT_CONFLICT","Actual publication observation identity differs");
        Map<String,Object> output=Json.object(actual.get("actual_output")),marker=Json.object(actual.get("actual_manifest"));
        require(plan.output().toString().equals(output.get("destination")),"E_ARTIFACT_CONFLICT","Actual output destination differs");
        R8EvidenceStore.ContentRef published=R8EvidenceStore.ContentRef.read(actual.get("manifest_ref"));
        if(!published.present()){
            boolean conflict="CONFLICT".equals(output.get("state"))||"CONFLICT".equals(marker.get("state"));
            String diagnostic=marker.get("diagnostic") instanceof String value?value:"E_RESULT_COMMIT";
            boolean expired="E_DEADLINE".equals(diagnostic)&&!"COMMITTED".equals(output.get("state"));
            return response(plan.emit(),plan.profiles(),conflict?"CONFLICT":expired?"TIMEOUT":"UNKNOWN",
                    conflict?"RESULT_PUBLICATION_CONFLICT":expired?"TIMEOUT":"UNKNOWN",conflict?3:4,R8Product.Stage.RESULT_COMMIT,
                    diagnostic,"Actual output placement "+output.get("state")+"; ordinary result marker "+marker.get("state"),
                    R8EvidenceManifest.guardRef(receipt.wire()),true);
        }
        require(Boolean.TRUE.equals(actual.get("output_verified"))&&"COMMITTED".equals(output.get("state"))&&"COMMITTED".equals(marker.get("state"))
                &&published.sha256().equals(marker.get("sha256"))&&observed.metadataRoot().resolve(R8EvidenceStore.relative(published.location())).toString().equals(marker.get("destination")),
                "E_ARTIFACT_CONFLICT","Actual marker or output placement not verified");
        Map<String,Object> manifest=verified(observed.metadataRoot(),guardRef(published),R8EvidenceStore.EVIDENCE_SCHEMA,"Manifest");
        require(run.equals(Json.object(manifest.get("identity")).get("run_id"))&&worker.get("identity").equals(manifest.get("identity")),
                "E_ARTIFACT_CONFLICT","Actual committed manifest belongs to another run");
        R8EvidenceStore.ContentRef staged=R8EvidenceStore.ContentRef.read(actual.get("staged_result_ref")),artifact=R8EvidenceStore.ContentRef.read(actual.get("output_ref"));
        require(staged.wire().equals(manifest.get("result_ref"))&&artifact.sha256().equals(output.get("sha256")),
                "E_ARTIFACT_CONFLICT","Actual committed staged result or output identity differs");
        Map<String,Object> result=new LinkedHashMap<>(verified(observed.metadataRoot(),guardRef(staged),CompileRequest.SCHEMA,"CommandResponse"));
        require("COMPILED".equals(result.get("status"))&&List.of(artifact.wire()).equals(result.get("artifacts")),"E_ARTIFACT_CONFLICT","Actual published response projection differs");
        result.put("result_ref",published.wire());
        result.put("evidence_ref",actual.get("post_commit_observation_ref"));
        CompileResult response=new CompileResult(result);
        return Boolean.TRUE.equals(actual.get("post_evidence_complete"))?response:withPublicationWarning(response,"Actual committed manifest exists; separate post-commit evidence incomplete");
    }
    private static CompileResult terminal(Plan plan,R8GuardController.Result observed,String run){
        String guardSchema="DP20_RevisedGuardProtocol.schema.json";
        Map<String,Object> finalResource=verified(observed.metadataRoot(),observed.finalResource(),guardSchema,"FinalResourceEvidence");
        Map<String,Object> guard=verified(observed.metadataRoot(),observed.guardObservation(),guardSchema,"ExecutionGuardObservation");
        require(observed.binding().wire().equals(finalResource.get("binding_ref"))&&observed.binding().wire().equals(guard.get("binding_ref"))
                &&observed.finalResource().wire().equals(Json.object(guard.get("final_resource_evidence_ref")).get("value")),"E_ARTIFACT_CONFLICT","Resource and worker binding evidence differ");
        R8EvidenceStore.ContentRef cause=R8EvidenceManifest.guardRef(observed.finalResource().wire());
        if(!"COMPLETE".equals(finalResource.get("required_evidence_state")))return response(plan.emit(),plan.profiles(),"UNKNOWN","RESOURCE_EVIDENCE_UNKNOWN",4,R8Product.Stage.RESULT_COMMIT,"E_ENFORCEMENT_UNAVAILABLE","Actual worker resource evidence incomplete",cause,true);
        if("FAIL".equals(finalResource.get("resource_result")))return response(plan.emit(),plan.profiles(),"FAILED_BUILD","RESOURCE_LIMIT_EXCEEDED",3,R8Product.Stage.RESULT_COMMIT,"E_LIMIT","Actual guarded compile resource violation",cause,true);
        if(!"PASS".equals(finalResource.get("resource_result"))||!Boolean.TRUE.equals(finalResource.get("normal_publication_eligible"))){
            boolean timeout="TIMEOUT".equals(guard.get("result_state"));return response(plan.emit(),plan.profiles(),timeout?"TIMEOUT":"BLOCKED",timeout?"TIMEOUT":"BLOCKED",4,R8Product.Stage.RESULT_COMMIT,timeout?"E_DEADLINE":"E_ENFORCEMENT_UNAVAILABLE","Actual guarded compile was not publication eligible",cause,true);
        }
        Map<String,Object> worker=verified(observed.metadataRoot(),observed.terminal(),null,null);
        require("AICompilerGuardedWorkerTerminal".equals(worker.get("kind"))&&"COMPILE".equals(worker.get("operation"))&&run.equals(Json.object(worker.get("identity")).get("run_id")),"E_ARTIFACT_CONFLICT","Worker terminal identity differs from ordinary compile");
        R8EvidenceStore.ContentRef terminal=R8EvidenceManifest.guardRef(observed.terminal().wire());
        R8Product.Stage stage=R8Product.Stage.REQUEST_CHECK;
        for(R8GuardChannel.Ref ref:observed.terminalStages()){
            Map<String,Object> record=verified(observed.metadataRoot(),ref,R8EvidenceStore.EVIDENCE_SCHEMA,"StageRecord");
            require(worker.get("identity").equals(record.get("identity")),"E_ARTIFACT_CONFLICT","Terminal stage belongs to another compile");
            if(worker.get("status").equals(record.get("status"))){stage=R8Product.Stage.valueOf(Json.text(record.get("stage")));break;}
        }
        String code=Json.text(worker.get("code")),detail=Json.text(worker.get("message"));
        return switch(R8StageJournal.Status.valueOf(Json.text(worker.get("status")))){
            case BLOCKED->response(plan.emit(),plan.profiles(),"BLOCKED","BLOCKED",4,stage,code,detail,terminal,true);
            case REJECTED->response(plan.emit(),plan.profiles(),"REJECTED","AUTHORIZATION_REJECTED",2,stage,code,detail,terminal,true);
            case UNSUPPORTED->response(plan.emit(),plan.profiles(),"UNSUPPORTED","UNSUPPORTED",2,stage,code,detail,terminal,true);
            case TIMEOUT->response(plan.emit(),plan.profiles(),"TIMEOUT","TIMEOUT",4,stage,code,detail,terminal,true);
            case FAIL->response(plan.emit(),plan.profiles(),stage==R8Product.Stage.PARSE_VALIDATE?"FAILED_SEMANTIC":"FAILED_BUILD",stage==R8Product.Stage.PARSE_VALIDATE?"SEMANTIC_FAIL":"BUILD_EXECUTION_FAILURE",stage==R8Product.Stage.PARSE_VALIDATE?5:3,stage,code,detail,terminal,true);
            case CONFLICT->response(plan.emit(),plan.profiles(),"CONFLICT","PRE_EFFECT_CONFLICT",2,stage,code,detail,terminal,true);
            case INCONCLUSIVE->response(plan.emit(),plan.profiles(),"INCONCLUSIVE","INCONCLUSIVE",4,stage,code,detail,terminal,true);
            case PASS->publish(plan,observed,worker,run);
            default->response(plan.emit(),plan.profiles(),"UNKNOWN","UNKNOWN",4,stage,code,detail,terminal,true);
        };
    }
    static CompileResult invalidUsage(String detail){return response(null,List.of(),"INVALID_USAGE","INVALID_USAGE",2,R8Product.Stage.REQUEST_CHECK,"E_USAGE",detail,absent(),false);}
    private static CompileResult response(CompileRequest.EmitKind emit,List<Map<String,Object>> profiles,String status,String category,int exit,R8Product.Stage stage,String code,String message,R8EvidenceStore.ContentRef cause,boolean started){
        if(message==null||message.isBlank())message="Actual compile operation did not complete";
        Map<String,Object> diagnostic=R8StageJournal.Diagnostic.simple(stage,code,category,R8StageJournal.Severity.ERROR,message,cause,
                started?R8StageJournal.Effects.UNKNOWN:R8StageJournal.Effects.NO_EFFECT).wire();
        return new CompileResult(Json.obj("schema","AIC.CommandResponse/2","command","compile","status",status,"exit_code",exit,
                "scope",Json.obj("requested_mode",emit==null?"USAGE_CHECK":"COMPILE_ONLY","requested_emit_kind",emit==null?R8EvidenceStore.na("No valid emission selection"):R8EvidenceStore.known(emit.value()),"satisfied",false,"failure_class",category,"source_result_ref",absent().wire(),"verdict_set_ref",absent().wire(),"native_exit",Json.obj("kind","NOT_APPLICABLE","reason","Compile never executes the target","observation_ref",absent().wire()),"unresolved_conditions",List.of(message)),
                "diagnostics",List.of(diagnostic),"artifacts",List.of(),"result_ref",absent().wire(),"profile_refs",profiles,"evidence_ref",absent().wire()));
    }
}
