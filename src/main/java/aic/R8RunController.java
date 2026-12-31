package aic;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Ordinary R8 RUN admission and protected worker transfer, shared by Java and CLI. */
final class R8RunController {
    static final String DRAFT="AIC.InternalRunAcquisition/1";
    static final String SELECTION="run-input-selection";
    private static final long METADATA_LIMIT=16_777_216;
    private static final String REQUEST_SCHEMA="DP02_FinalRequestEnvelope.schema.json";
    private static final LinkOption NOFOLLOW=LinkOption.NOFOLLOW_LINKS;
    private R8RunController(){}

    private record Selection(boolean raw,Path source,ContentRef sourceRef,Path context,ContentRef contextRef,
                             Path result,RunRequest.AuthorizationBinding authorization,Map<String,Object> exactRequest){}
    private record Plan(Selection selection,Map<String,Object> input,ContentRef authorization,Path authPath,byte[] auth,
                        ProfileRef target,ProfileRef resource,Path resourcePath,byte[] resourceBytes,
                        String requestedMode,Map<String,Object> requestedEmit,List<Map<String,Object>> profiles){}

    static RunResult run(RunRequest request){
        if(request==null)return invalidUsage("RunRequest is required");
        try{
            R8Schema.ofAsset(CompileRequest.SCHEMA).validate("RunRequest",request.wire());
            if(request.input() instanceof RunRequest.RawInput raw)
                return submit(new Selection(true,path(raw.rawSourceRef()),raw.rawSourceRef(),path(raw.contextRef()),raw.contextRef(),
                        absolute(request.resultDirectory()),request.authorization(),request.wire()));
            var envelope=(RunRequest.ConfirmedEnvelope)request.input();
            return submit(new Selection(false,path(envelope.requestEnvelopeRef()),envelope.requestEnvelopeRef(),null,null,
                    absolute(request.resultDirectory()),request.authorization(),request.wire()));
        }catch(AicException failure){return prestart(null,failure);}
        catch(IllegalArgumentException failure){return invalidUsage("Invalid ordinary R8 RunRequest path or reference");}
        catch(LinkageError failure){return prestart(null,new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual installed R8 host binding unavailable"));}
    }

    static boolean recognizedEnvelope(Path request){
        try{return "AIC.Request/2".equals(Json.object(Json.parse(metadata(absolute(request)))).get("schema"));}
        catch(RuntimeException failure){return false;}
    }

    static RunResult cli(Map<String,String> args){
        try{
            boolean raw=args.containsKey("--request-text");
            Path source=absolute(Path.of(args.get(raw?"--request-text":"--request")));
            Path context=raw?absolute(Path.of(args.get("--context"))):null;
            Path control=raw?context:source;byte[] controlBytes=metadata(control);
            ContentRef controlRef=reference(raw?"run-context":"run-envelope",control,controlBytes,"application/json");
            Map<String,Object> body=Json.object(Json.parse(controlBytes));
            RunRequest.AuthorizationBinding binding=RunRequest.AuthorizationBinding.inputBound();
            if(args.containsKey("--authorization")){
                Path supplied=absolute(Path.of(args.get("--authorization")));byte[] bytes=metadata(supplied);
                ContentRef actual=reference("run-authority",supplied,bytes,"application/json");
                Object declared=raw?known(body.get("authorization_ref")):body.get("authorization");
                if(declared!=null){ContentRef original=new ContentRef(Json.object(declared));
                    require(absoluteRelative(control.getParent(),original.location()).equals(supplied)&&original.sha256().equals(actual.sha256())
                            &&original.sizeBytes()==bytes.length,"E_PERMISSION","Explicit authorization differs from the input-bound reference");actual=original;}
                binding=RunRequest.AuthorizationBinding.exact(actual);
            }
            return submit(new Selection(raw,source,raw?null:controlRef,context,raw?controlRef:null,
                    absolute(Path.of(args.get("--result-dir"))),binding,null));
        }catch(AicException failure){return prestart(null,failure);}
        catch(IllegalArgumentException failure){return invalidUsage("Invalid R8 run option, path or reference");}
        catch(LinkageError failure){return prestart(null,new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual installed R8 host binding unavailable"));}
    }

    private static RunResult submit(Selection selection){
        Plan plan=null;boolean started=false;
        try{
            R8LocalApprovalLedger ledger=R8LocalApprovalLedger.openInstalled();plan=prepare(ledger,selection);
            R8Product.Host host=R8Product.Host.current();R8Product.Target target=R8Product.Target.from(plan.target().id());
            R8HostProviders.Installation installation=ledger.installation(host,target);
            R8HostProviders.Selection hostSelection=new R8HostProviders.Selection(host,target,R8Product.Operation.RUN,plan.auth());
            Map<List<Object>,R8GuardLauncher.ApprovalSource> approvalSources=new LinkedHashMap<>();
            R8Policy.ApprovalResolver resolver=(key,bytes,role)->{
                var actual=ledger.resolveLocated(key,bytes,role);var locator=actual.locator(key);
                var previous=approvalSources.putIfAbsent(List.of(key,role),locator);
                require(previous==null||previous.equals(locator),"E_PERMISSION","Approval source changed during admission");return actual.evidence();
            };
            R8HostProviders.prepare(hostSelection,installation,resolver);
            Map<String,Object> auth=Json.object(Json.parse(plan.auth())),resources=Json.object(Json.parse(plan.resourceBytes()));
            String task=Json.text(auth.get("task_id")),subject=Json.text(auth.get("subject")),purpose=Json.text(auth.get("purpose"));
            long revision=R8Budget.unsigned(auth.get("request_revision"));
            // The worker selects individual conditional operations from the confirmed intent. This is only their authorized ceiling.
            Set<R8Policy.Action> actions=EnumSet.of(R8Policy.Action.READ_INPUT,R8Policy.Action.WRITE_STAGING,R8Policy.Action.COMMIT_ARTIFACT);
            Set<String> both=new LinkedHashSet<>(Json.array(auth.get("allowed_ops")).stream().map(Json::text).toList());
            both.retainAll(Json.array(resources.get("allowed_ops")).stream().map(Json::text).toList());
            var conditionals=Json.array(Json.object(Json.object(R8Product.current().objectAsset("DP20_ReferenceResourceProfile.json").get("operation_sets")).get("run")).get("conditional"));
            Object operationKind=selection.raw()?known(plan.input().get("operation")):plan.input().get("operation");
            for(Object conditional:conditionals){String name=Json.text(conditional);if(!both.contains(name))continue;
                boolean requested=switch(name){
                    case "MODEL_INTAKE"->selection.raw();
                    case "MODEL_GENERATE","MODEL_EDIT","MODEL_REPAIR"->operationKind==null||name.equals("MODEL_"+operationKind)||name.equals("MODEL_REPAIR");
                    case "EXECUTE","OBSERVE_EFFECT"->!plan.requestedMode().equals("COMPILE_ONLY");
                    case "VERIFY"->Set.of("VERIFY_REQUIRED","USAGE_CHECK").contains(plan.requestedMode());
                    case "LINK","SIGN"->!plan.requestedMode().equals("COMPILE_ONLY")||!"KNOWN".equals(plan.requestedEmit().get("state"))||!"object".equals(plan.requestedEmit().get("value"));
                    default->true;
                };if(requested)actions.add(R8Policy.Action.valueOf(name));
            }
            R8Policy.Grant grant=R8Policy.authorize(plan.auth(),plan.resourceBytes(),task,revision,subject,purpose,R8Product.Operation.RUN,host,target,actions,resolver);
            R8Budget.Profile limits=grant.profile();Path work=installation.workingRoot(),result=selection.result();
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,work,true);
            require(Files.isDirectory(result,NOFOLLOW)&&result.startsWith(work),"E_ENFORCEMENT_UNAVAILABLE","The selected RUN result directory must be an established protected directory within the admitted installation working root");
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,result,true);grant.requireRoot(R8Policy.RootAccess.COMMIT_DESTINATION,result,true);
            if(host==R8Product.Host.MACOS)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual scoped Darwin control-plane launch producer unavailable");

            Inputs population=new Inputs(grant,result,plan.authorization(),plan.authPath());
            String sourceId=selection.sourceRef()==null?"run-raw-source":selection.sourceRef().artifactId();
            population.add(sourceId,selection.source(),selection.sourceRef(),false,0);
            String contextId=null;
            if(selection.raw()){
                contextId=selection.contextRef().artifactId();population.add(contextId,selection.context(),selection.contextRef(),false,0);
            }
            Path controlBase=(selection.raw()?selection.context():selection.source()).getParent();
            population.scan(plan.input(),controlBase,0);
            for(var dependency:R8InstalledDependencyRegistry.approvedInputReferences(ledger,plan.auth())){
                ContentRef exact=new ContentRef(dependency.wire());population.add(exact.artifactId(),path(exact),exact,false,0);
            }
            Map<String,byte[]> metadata=new LinkedHashMap<>();
            retainProfiles(ledger,plan,metadata,limits);
            for(ProfileRef nested:population.profiles){
                if(plan.profiles().contains(nested.wire())||metadata.values().stream().anyMatch(bytes->Archive.sha256(bytes).equals(nested.sha256())))continue;
                byte[] bytes;try{bytes=exactProfile(ledger,nested);}catch(AicException missing){if(!Set.of("E_PERMISSION","E_ENFORCEMENT_UNAVAILABLE").contains(missing.code))throw missing;continue;}
                require(bytes.length<=limits.cap("per_file_bytes"),"E_LIMIT","Actual nested profile extent exceeds resource cap");
                metadata.put("run-reference-profile-"+nested.sha256(),bytes);
            }
            if(selection.exactRequest()!=null)metadata.put("run-request",Json.canonicalBytes(selection.exactRequest(),limits.cap("per_file_bytes")));
            Map<String,Object> draft=Json.obj("schema",DRAFT,"mode",selection.raw()?"RAW":"CONFIRMED","source_id",sourceId,"context_id",contextId,
                    "original_input_ref",selection.sourceRef()==null?null:selection.sourceRef().wire(),"original_context_ref",selection.contextRef()==null?null:selection.contextRef().wire(),
                    "authorization",selection.authorization().wire(),"selected_authorization_ref",plan.authorization().wire(),"result_directory",result.toString(),
                    "target_profile",plan.target().wire(),"resource_profile",plan.resource().wire(),"requested_mode",plan.requestedMode(),"requested_emit_kind",plan.requestedEmit());
            metadata.put(SELECTION,Json.canonicalBytes(draft,limits.cap("per_file_bytes")));
            require(limits.cap("process_tree_limit")>=2,"E_LIMIT","No capacity for both supervisor and worker");
            String run=UUID.randomUUID().toString(),operation=run+"-compiler-worker";
            Path java=installation.workerJava().path(),jar=installation.supervisorJar().path();
            if(installation.facilities() instanceof R8HostProviders.LinuxFacilities linux){java=linux.workerJavaInside();jar=linux.workerJarInside();}
            Path stdout=work.resolve(".aic-r8-worker-"+run+".stdout"),stderr=work.resolve(".aic-r8-worker-"+run+".stderr");
            long streams=Math.min(limits.cap("io_bytes"),Math.addExact(limits.cap("stdout_bytes"),limits.cap("stderr_bytes")));
            var launch=new R8HostProviders.Launch(run,operation,R8HostProviders.LaunchKind.WORKER,R8ExecutionGuard.Domain.COMPILER,
                    installation.workerJava(),java,installation.facts().nativeArchitecture(),List.of("-cp",jar.toString(),"aic.internal.guard.GuardedWorkerMain"),
                    work,null,stdout,stderr,installation.approvedEnvironment(),work,Set.of(),limits.cap("compile_wall_time"),limits.cap("compile_cpu_time"),
                    limits.cap("compile_peak_memory"),Math.toIntExact(limits.cap("process_tree_limit")-1),streams,null);
            var actual=new R8GuardLauncher.RunRequest(task,revision,run,subject,purpose,actions,
                    new R8HostProviders.PinnedFile(plan.authPath(),Archive.sha256(plan.auth()),plan.auth().length),
                    new R8HostProviders.PinnedFile(plan.resourcePath(),plan.resource().sha256(),plan.resourceBytes().length),result,launch);
            long requests=Math.addExact(128,Math.addExact(Math.multiplyExact(limits.cap("total_file_count"),8),
                    Math.multiplyExact(4,limits.cap("aggregate_input_bytes")/R8GuardChannel.MAX_IMPORT_CHUNK_BYTES+population.entries.size())));
            long wireLimit=Math.multiplyExact(requests,R8GuardChannel.MAX_FRAME_BYTES+4L);
            var bounds=new R8GuardLauncher.Bounds(requests,wireLimit,wireLimit,Math.max(1,Math.min(8_388_608L,limits.cap("stderr_bytes"))));
            long duration=Math.min(Duration.between(Instant.now(),grant.expiry()).toMillis(),limits.aggregate("wall_ms"));
            require(duration>0,"E_DEADLINE","RUN authorization expired before controller start");
            long deadline=Math.addExact(System.nanoTime(),Math.multiplyExact(duration,1_000_000L));
            try(var guarded=R8GuardLauncher.launch(hostSelection,installation,actual,List.copyOf(approvalSources.values()),resolver,bounds,deadline)){
                started=true;
                try(var observed=R8GuardController.run(guarded,grant,List.copyOf(population.entries.values()),metadata,deadline)){
                    RunResult terminal=terminal(plan,observed,run);
                    try{observed.finish();return terminal;}
                    catch(RuntimeException failure){if(terminal.resultRef().availability()!=ContentRef.Availability.PRESENT)throw failure;
                        return publicationWarning(terminal,"Actual committed RUN manifest exists; supervisor retirement evidence unavailable");}
                }
            }
        }catch(R8GuardLauncher.LaunchFailure failure){
            boolean uncertain=failure.start!=R8GuardLauncher.LaunchStart.PROVED_UNSTARTED;
            return failed(plan,uncertain?"UNKNOWN":"BLOCKED",uncertain?"RESOURCE_EVIDENCE_UNKNOWN":"BLOCKED",4,R8Product.Stage.AUTHORIZATION,
                    failure.diagnosticCode,"Actual guarded RUN start was not established",absent(),uncertain);
        }catch(R8GuardChannel.ChannelFailure failure){return failed(plan,"UNKNOWN","RESOURCE_EVIDENCE_UNKNOWN",4,R8Product.Stage.AUTHORIZATION,"E_ENFORCEMENT_UNAVAILABLE","Actual RUN channel terminal evidence unavailable",absent(),true);}
        catch(AicException failure){return started?failed(plan,"UNKNOWN","RESOURCE_EVIDENCE_UNKNOWN",4,R8Product.Stage.AUTHORIZATION,failure.code,"Actual guarded RUN did not establish terminal evidence",absent(),true):prestart(plan,failure);}
        catch(LinkageError failure){return failed(plan,started?"UNKNOWN":"BLOCKED",started?"RESOURCE_EVIDENCE_UNKNOWN":"BLOCKED",4,R8Product.Stage.AUTHORIZATION,"E_ENFORCEMENT_UNAVAILABLE","Actual installed host control binding unavailable",absent(),started);}
    }

    private static Plan prepare(R8LocalApprovalLedger ledger,Selection selection){
        Path control=selection.raw()?selection.context():selection.source();ContentRef reference=selection.raw()?selection.contextRef():selection.sourceRef();
        byte[] bytes=metadata(control);verifyExact(reference,bytes);Map<String,Object> input=Json.object(Json.parse(bytes));
        R8Schema.ofAsset(REQUEST_SCHEMA).validate(selection.raw()?"RawContext":"RequestEnvelope",input);
        var selected=R8RequestScope.selectAuthorization(selection.authorization().wire(),input);ContentRef authorization=new ContentRef(selected.wire());
        Path authPath=absoluteRelative(control.getParent(),authorization.location());byte[] auth=metadata(authPath);verifyExact(authorization,auth);
        Map<String,Object> actualAuth=Json.object(Json.parse(auth));
        ProfileRef target=profile(input,"target_profile",selection.raw());
        ProfileRef resources=profile(input,"resource_profile",selection.raw());
        require(target!=null&&resources!=null,"E_ENFORCEMENT_UNAVAILABLE","Actual target and resource profile required for guarded RUN admission");
        require(resources.wire().equals(actualAuth.get("resource_profile_ref")),"E_PERMISSION","Input resource profile differs from actual authorization");
        Path resourcePath=ledger.profile(resources.sha256());byte[] resourceBytes=metadata(resourcePath);
        require(resources.sha256().equals(Archive.sha256(resourceBytes)),"E_PROFILE_UNKNOWN","Actual resource profile bytes differ");R8Budget.Profile.from(Json.object(Json.parse(resourceBytes)));
        var profiles=new ArrayList<Map<String,Object>>();for(String key:List.of("target_profile","format_profile","semantic_profile","execution_profile","model_profile","resource_profile")){
            ProfileRef selectedProfile=profile(input,key,selection.raw());if(selectedProfile!=null&&!profiles.contains(selectedProfile.wire()))profiles.add(selectedProfile.wire());
        }
        String mode="USAGE_CHECK";Map<String,Object> emit=R8EvidenceStore.unknown("Actual artifact kind awaits confirmed intent");
        ProfileRef execution=profile(input,"execution_profile",selection.raw());
        if(execution!=null){var actual=Json.object(Json.parse(exactProfile(ledger,execution)));Object kind=actual.get("emit_kind");
            if(kind instanceof String value){R8Product.ArtifactKind artifact;try{artifact=R8Product.ArtifactKind.valueOf(value);}catch(IllegalArgumentException bad){artifact=R8Product.ArtifactKind.from(value);}emit=R8EvidenceStore.known(artifact.wire);}
        }
        Object verification=input.get("verification");
        if(verification instanceof Map<?,?> row){Object scope=selection.raw()?known(row.get("mode")):row.get("mode");if(scope instanceof String selectedMode)mode=switch(selectedMode){case "COMPILE_ONLY"->"COMPILE_ONLY";case "EXECUTE_UNVERIFIED"->"EXECUTE_ONLY";case "VERIFY_WITHIN_SCOPE"->"VERIFY_REQUIRED";default->mode;};}
        return new Plan(selection,input,authorization,authPath,auth,target,resources,resourcePath,resourceBytes,mode,emit,List.copyOf(profiles));
    }

    private static void retainProfiles(R8LocalApprovalLedger ledger,Plan plan,Map<String,byte[]> metadata,R8Budget.Profile budget){
        for(String field:List.of("format_profile","semantic_profile","execution_profile","model_profile")){
            ProfileRef exact=profile(plan.input(),field,plan.selection().raw());
            if(exact==null&&field.equals("model_profile")&&plan.selection().raw()){
                var endpoints=Json.array(Json.object(Json.parse(plan.auth())).get("allowed_model_endpoints")).stream().map(Json::object)
                        .filter(e->Json.array(e.get("allowed_operations")).contains("MODEL_INTAKE")).map(e->ProfileRef.read(e.get("model_profile_ref"))).distinct().toList();
                if(endpoints.size()==1)exact=endpoints.get(0);
            }
            if(exact==null)continue;
            byte[] bytes=switch(field){case "format_profile"->R8Product.current().exactRowAsset("DP24_FinalFormatRegistry.jsonl","id",exact.id());
                case "semantic_profile"->R8Product.current().asset("DP05_FinalSemanticProfile.json");default->exactProfile(ledger,exact);};
            require(bytes.length<=budget.cap("per_file_bytes")&&exact.sha256().equals(Archive.sha256(bytes)),"E_PROFILE_UNKNOWN","Exact selected RUN profile bytes differ");
            metadata.put("run-"+field.replace('_','-'),bytes);
            if(field.equals("execution_profile")){
                var record=Json.object(Json.parse(bytes));if(record.get("optimization_profile")!=null){
                    ProfileRef optimization=ProfileRef.read(record.get("optimization_profile"));byte[] settings=exactProfile(ledger,optimization);
                    R8Schema.ofAsset(R8LegalIR.SCHEMA).validate("OptimizationProfile",Json.parse(settings));
                    require("DP12-OPTIMIZATION".equals(optimization.id())&&"1".equals(optimization.version())&&settings.length<=budget.cap("per_file_bytes"),"E_PROFILE_UNKNOWN","Exact RUN optimization profile invalid");
                    metadata.put("run-optimization-profile",settings);
                }
            }
        }
    }

    private static final class Inputs {
        final R8Policy.Grant grant;final Path output,authPath;final ContentRef authorization;
        final Map<String,R8GuardController.Input> entries=new LinkedHashMap<>();final Set<String> scanned=new LinkedHashSet<>();final Set<ProfileRef> profiles=new LinkedHashSet<>();long total;
        Inputs(R8Policy.Grant grant,Path output,ContentRef authorization,Path authPath){this.grant=grant;this.output=output;this.authorization=authorization;this.authPath=authPath;}
        void add(String id,Path path,ContentRef reference,boolean scan,int depth){
            require(!path.equals(output),"E_PERMISSION","RUN input aliases selected result directory");
            if(path.equals(authPath)){require(reference!=null&&reference.sha256().equals(authorization.sha256())&&reference.sizeBytes()==authorization.sizeBytes(),"E_PERMISSION","Repeated authorization input differs");return;}
            grant.requireRoot(R8Policy.RootAccess.READ_ONLY,path,true);R8Policy.stableFileIdentity(path);
            try{
                var extent=Files.readAttributes(path,java.nio.file.attribute.BasicFileAttributes.class,NOFOLLOW);
                require(extent.isRegularFile()&&extent.size()<=Math.min(grant.profile().cap("per_file_bytes"),grant.profile().streamCap()),"E_LIMIT","Actual RUN input extent exceeds admission");
                if(reference!=null)require(reference.sizeBytes()==extent.size(),"E_ARTIFACT_CONFLICT","Declared RUN input extent differs");
                var acquired=new R8GuardController.Input(id,path,extent.size(),reference==null?null:reference.sha256());var previous=entries.putIfAbsent(id,acquired);
                require(previous==null||previous.equals(acquired),"E_ARTIFACT_CONFLICT","Actual input reference identity is ambiguous");
                if(previous==null){total=Math.addExact(total,extent.size());require(total<=Math.min(grant.profile().cap("aggregate_input_bytes"),grant.profile().cap("io_bytes"))&&entries.size()<=grant.profile().cap("total_file_count"),"E_LIMIT","Declared RUN input population exceeds admission");}
                if(scan&&reference!=null&&scanned.add(id)){
                    byte[] exact=R8FileIdentity.read(path,Math.min(grant.profile().cap("per_file_bytes"),METADATA_LIMIT));verifyExact(reference,exact);
                    scan(Json.parse(exact),path.getParent(),depth+1);
                }
            }catch(IOException failure){throw new AicException("E_INPUT","Actual RUN input metadata unavailable");}
        }
        void scan(Object value,Path base,int depth){
            require(depth<=grant.profile().cap("parse_depth"),"E_LIMIT","RUN declaration reference nesting exceeds admission");
            if(value instanceof Map<?,?> raw){Map<String,Object> row=Json.object(raw);
                if(row.keySet().equals(Set.of("id","version","sha256"))){profiles.add(ProfileRef.read(row));return;}
                if("PRESENT".equals(row.get("availability"))&&row.containsKey("artifact_id")&&row.containsKey("location")){
                    ContentRef ref=new ContentRef(row);Path actual=absoluteRelative(base,ref.location());String media=Json.text(row.get("media_type"));
                    boolean json=media.equals("application/json")||media.endsWith("+json");add(ref.artifactId(),actual,ref,json,depth);return;
                }
                for(Object child:row.values())scan(child,base,depth+1);
            }else if(value instanceof List<?> list)for(Object child:list)scan(child,base,depth+1);
        }
    }

    private static RunResult terminal(Plan plan,R8GuardController.Result observed,String run){
        String schema="DP20_RevisedGuardProtocol.schema.json";
        Map<String,Object> resource=verified(observed.metadataRoot(),observed.finalResource(),schema,"FinalResourceEvidence");
        Map<String,Object> guard=verified(observed.metadataRoot(),observed.guardObservation(),schema,"ExecutionGuardObservation");
        require(observed.binding().wire().equals(resource.get("binding_ref"))&&observed.binding().wire().equals(guard.get("binding_ref"))
                &&observed.finalResource().wire().equals(Json.object(guard.get("final_resource_evidence_ref")).get("value")),"E_ARTIFACT_CONFLICT","Actual final RUN resource evidence differs from guard");
        var cause=R8EvidenceManifest.guardRef(observed.finalResource().wire());
        if(!"COMPLETE".equals(resource.get("required_evidence_state")))return failed(plan,"UNKNOWN","RESOURCE_EVIDENCE_UNKNOWN",4,R8Product.Stage.RESULT_COMMIT,"E_ENFORCEMENT_UNAVAILABLE","Actual RUN resource evidence incomplete",cause,true);
        Map<String,Object> worker=verified(observed.metadataRoot(),observed.terminal(),null,null);
        require("AICompilerGuardedWorkerTerminal".equals(worker.get("kind"))&&"RUN".equals(worker.get("operation"))&&run.equals(Json.object(worker.get("identity")).get("run_id")),"E_ARTIFACT_CONFLICT","Actual RUN worker terminal identity differs");
        R8Product.Stage stage=R8Product.Stage.REQUEST_CHECK;
        for(var ref:observed.terminalStages()){
            var record=verified(observed.metadataRoot(),ref,R8EvidenceStore.EVIDENCE_SCHEMA,"StageRecord");
            require(worker.get("identity").equals(record.get("identity")),"E_ARTIFACT_CONFLICT","RUN terminal stage belongs to another run");
            if(worker.get("status").equals(record.get("status"))){stage=R8Product.Stage.valueOf(Json.text(record.get("stage")));break;}
        }
        if("FAIL".equals(resource.get("resource_result")))return failed(plan,stage==R8Product.Stage.EXECUTE||stage==R8Product.Stage.LINK?"FAILED_EXECUTION":"FAILED_BUILD","RESOURCE_LIMIT_EXCEEDED",3,stage,"E_LIMIT","Actual guarded RUN resource limit exceeded",cause,true);
        String code=Json.text(worker.get("code")),detail=Json.text(worker.get("message"));var terminal=R8EvidenceManifest.guardRef(observed.terminal().wire());
        return switch(R8StageJournal.Status.valueOf(Json.text(worker.get("status")))){
            case BLOCKED->failed(plan,"BLOCKED","BLOCKED",4,stage,code,detail,terminal,true);
            case REJECTED->failed(plan,"REJECTED","AUTHORIZATION_REJECTED",2,stage,code,detail,terminal,true);
            case UNSUPPORTED->failed(plan,"UNSUPPORTED","UNSUPPORTED",2,stage,code,detail,terminal,true);
            case TIMEOUT->failed(plan,"TIMEOUT","TIMEOUT",4,stage,code,detail,terminal,true);
            case CONFLICT->failed(plan,"CONFLICT","PRE_EFFECT_CONFLICT",2,stage,code,detail,terminal,true);
            case INCONCLUSIVE->failed(plan,"INCONCLUSIVE","INCONCLUSIVE",4,stage,code,detail,terminal,true);
            case FAIL->failed(plan,stage==R8Product.Stage.PARSE_VALIDATE?"FAILED_SEMANTIC":stage==R8Product.Stage.EDIT_CHECK||stage==R8Product.Stage.VERIFY?"FAILED_REQUIREMENT":stage==R8Product.Stage.EXECUTE||stage==R8Product.Stage.LINK?"FAILED_EXECUTION":"FAILED_BUILD",stage==R8Product.Stage.PARSE_VALIDATE?"SEMANTIC_FAIL":stage==R8Product.Stage.EDIT_CHECK?"PRESERVATION_FAIL":stage==R8Product.Stage.VERIFY?"REQUIREMENT_FAIL":"BUILD_EXECUTION_FAILURE",Set.of(R8Product.Stage.PARSE_VALIDATE,R8Product.Stage.EDIT_CHECK,R8Product.Stage.VERIFY).contains(stage)?5:3,stage,code,detail,terminal,true);
            case PASS->publish(plan,observed,worker,run);
            default->failed(plan,"UNKNOWN","UNKNOWN",4,stage,code,detail,terminal,true);
        };
    }

    private static RunResult publish(Plan plan,R8GuardController.Result observed,Map<String,Object> worker,String run){
        R8GuardChannel.Ref receipt=observed.publish(plan.selection().result());Map<String,Object> actual=verified(observed.metadataRoot(),receipt,null,null);
        require("ACTUAL_RUN_PUBLICATION".equals(actual.get("kind"))&&worker.get("identity").equals(actual.get("identity")),"E_ARTIFACT_CONFLICT","Actual RUN publication receipt differs");
        var published=R8EvidenceStore.ContentRef.read(actual.get("manifest_ref"));var marker=Json.object(actual.get("actual_manifest"));
        if(!published.present()){
            boolean conflict="CONFLICT".equals(marker.get("state"));String code=marker.get("diagnostic") instanceof String value?value:"E_RESULT_COMMIT";
            boolean expired="E_DEADLINE".equals(code)&&marker.get("started_at")==null;
            return failed(plan,conflict?"CONFLICT":expired?"TIMEOUT":"UNKNOWN",conflict?"RESULT_PUBLICATION_CONFLICT":expired?"TIMEOUT":"UNKNOWN",conflict?3:4,R8Product.Stage.RESULT_COMMIT,code,"Actual RUN manifest state: "+marker.get("state"),R8EvidenceManifest.guardRef(receipt.wire()),true);
        }
        require("COMMITTED".equals(marker.get("state"))&&published.sha256().equals(marker.get("sha256"))
                &&observed.metadataRoot().resolve(R8EvidenceStore.relative(published.location())).toString().equals(marker.get("destination")),"E_ARTIFACT_CONFLICT","Actual RUN committed marker identity differs");
        Map<String,Object> manifest=verified(observed.metadataRoot(),guardRef(published),R8EvidenceStore.EVIDENCE_SCHEMA,"Manifest");
        require(worker.get("identity").equals(manifest.get("identity"))&&run.equals(Json.object(manifest.get("identity")).get("run_id")),"E_ARTIFACT_CONFLICT","Committed RUN manifest belongs to another run");
        var staged=R8EvidenceStore.ContentRef.read(actual.get("staged_result_ref"));
        require(staged.wire().equals(manifest.get("result_ref")),"E_ARTIFACT_CONFLICT","Committed RUN result identity differs");
        Map<String,Object> response=new LinkedHashMap<>(verified(observed.metadataRoot(),guardRef(staged),CompileRequest.SCHEMA,"RunResult"));
        response.put("result_ref",published.wire());response.put("evidence_ref",actual.get("post_commit_observation_ref"));
        RunResult result=new RunResult(response);
        return Boolean.TRUE.equals(actual.get("post_evidence_complete"))?result:publicationWarning(result,"Actual committed RUN manifest exists; separate post-commit evidence incomplete");
    }
    private static R8GuardChannel.Ref guardRef(R8EvidenceStore.ContentRef ref){return new R8GuardChannel.Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());}
    private static RunResult publicationWarning(RunResult result,String detail){
        Map<String,Object> response=new LinkedHashMap<>(result.response());List<Object> diagnostics=new ArrayList<>(Json.array(response.get("diagnostics")));
        diagnostics.add(R8StageJournal.Diagnostic.simple(R8Product.Stage.RESULT_COMMIT,"E_ENFORCEMENT_UNAVAILABLE","PUBLICATION",R8StageJournal.Severity.WARNING,detail,
                R8EvidenceStore.ContentRef.read(response.get("result_ref")),R8StageJournal.Effects.OBSERVED).wire());
        response.put("diagnostics",diagnostics);return new RunResult(response);
    }

    private static ProfileRef profile(Map<String,Object> input,String field,boolean raw){Object actual=raw?known(input.get(field)):input.get(field);return actual==null?null:ProfileRef.read(actual);}
    private static Object known(Object raw){if(raw==null)return null;Map<String,Object> state=Json.object(raw);return "KNOWN".equals(state.get("state"))?state.get("value"):null;}
    private static byte[] exactProfile(R8LocalApprovalLedger ledger,ProfileRef exact){byte[] bytes=metadata(ledger.profile(exact.sha256()));require(exact.sha256().equals(Archive.sha256(bytes)),"E_PROFILE_UNKNOWN","Actual selected profile digest differs");return bytes;}
    private static byte[] metadata(Path path){return R8FileIdentity.read(path,METADATA_LIMIT);}
    private static Path absolute(Path path){return path.toAbsolutePath().normalize();}
    private static Path path(ContentRef ref){return absolute(Path.of(ref.location()));}
    private static Path absoluteRelative(Path base,String location){Path path=Path.of(location);if(path.isAbsolute())return absolute(path);Path resolved=base.resolve(R8EvidenceStore.relative(location)).normalize();require(resolved.startsWith(base),"E_PERMISSION","Declared reference escapes its input document base");return resolved;}
    private static ContentRef reference(String id,Path path,byte[] bytes,String media){return ContentRef.present(id,media,bytes.length,Archive.sha256(bytes),path.toString());}
    private static void verifyExact(ContentRef ref,byte[] bytes){require(ref!=null&&ref.sizeBytes()==bytes.length&&ref.sha256().equals(Archive.sha256(bytes)),"E_ARTIFACT_CONFLICT","Actual control document differs from declared content identity");}
    private static Map<String,Object> verified(Path root,R8GuardChannel.Ref ref,String schema,String def){
        Path file=root.resolve(R8EvidenceStore.relative(ref.location())).normalize();require(file.startsWith(root),"E_ARTIFACT_CONFLICT","RUN terminal occurrence escapes protected root");
        byte[] bytes=R8FileIdentity.read(file,Math.min(METADATA_LIMIT,ref.sizeBytes()));require(bytes.length==ref.sizeBytes()&&Archive.sha256(bytes).equals(ref.sha256()),"E_ARTIFACT_CONFLICT","Actual RUN terminal bytes differ");
        Map<String,Object> result=Json.object(Json.parse(bytes));if(schema!=null)R8Schema.ofAsset(schema).validate(def,result);return result;
    }
    private static R8EvidenceStore.ContentRef absent(){return R8EvidenceStore.ContentRef.notCreated("No normal RUN result established");}
    private static void require(boolean ok,String code,String detail){if(!ok)throw new AicException(code,detail);}
    static RunResult invalidUsage(String detail){return failed(null,"INVALID_USAGE","INVALID_USAGE",2,R8Product.Stage.REQUEST_CHECK,"E_USAGE",detail,absent(),false);}
    private static RunResult prestart(Plan plan,AicException problem){
        String status=switch(problem.code){case "E_ENFORCEMENT_UNAVAILABLE","E_REQUIRED_UNRESOLVED"->"BLOCKED";case "E_DEADLINE"->"TIMEOUT";case "E_PROFILE_UNKNOWN"->"UNSUPPORTED";case "E_ARTIFACT_CONFLICT"->"CONFLICT";case "E_LIMIT"->"FAILED_BUILD";default->"REJECTED";};
        String category=switch(status){case "CONFLICT"->"PRE_EFFECT_CONFLICT";case "FAILED_BUILD"->"RESOURCE_LIMIT_EXCEEDED";case "REJECTED"->"AUTHORIZATION_REJECTED";default->status;};
        return failed(plan,status,category,Set.of("BLOCKED","TIMEOUT").contains(status)?4:status.equals("FAILED_BUILD")?3:2,R8Product.Stage.REQUEST_CHECK,problem.code,problem.getMessage(),absent(),false);
    }
    private static RunResult failed(Plan plan,String status,String classification,int exit,R8Product.Stage stage,String code,String message,R8EvidenceStore.ContentRef cause,boolean started){
        String reason=message==null||message.isBlank()?"Actual ordinary RUN did not complete":message;
        Map<String,Object> diagnostic=R8StageJournal.Diagnostic.simple(stage,code,classification,R8StageJournal.Severity.ERROR,reason,cause,started?R8StageJournal.Effects.UNKNOWN:R8StageJournal.Effects.NO_EFFECT).wire();
        String mode=plan==null?"USAGE_CHECK":plan.requestedMode();Map<String,Object> emit=plan==null?R8EvidenceStore.unknown("No confirmed artifact selection"):plan.requestedEmit();
        boolean nativeUncertain=started&&Set.of(R8Product.Stage.EXECUTE,R8Product.Stage.VERIFY,R8Product.Stage.RESULT_COMMIT).contains(stage);
        return new RunResult(Json.obj("schema","AIC.CommandResponse/2","command","run","status",status,"exit_code",exit,"scope",Json.obj("requested_mode",mode,"requested_emit_kind",emit,
                "satisfied",false,"failure_class",classification,"source_result_ref",absent().wire(),"verdict_set_ref",absent().wire(),"native_exit",Json.obj("kind",mode.equals("COMPILE_ONLY")?"NOT_APPLICABLE":nativeUncertain?"UNKNOWN":"NOT_RUN","reason","No independently observed native terminal supplied to public response","observation_ref",absent().wire()),"unresolved_conditions",List.of(reason)),
                "diagnostics",List.of(diagnostic),"artifacts",List.of(),"result_ref",absent().wire(),"profile_refs",plan==null?List.of():plan.profiles(),"evidence_ref",absent().wire()));
    }
}
