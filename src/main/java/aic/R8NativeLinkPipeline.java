package aic;

import aic.R8EvidenceStore.ContentRef;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** The ordinary guarded LINK stage for executable and shared images. */
final class R8NativeLinkPipeline {
    private static final Set<String> SIGN_PREFLIGHT_FAILURES=Set.of("E_PERMISSION","E_ENFORCEMENT_UNAVAILABLE","E_ACTION_NOT_ALLOWED","E_CAPABILITY_UNSUPPORTED");
    record Result(R8StageJournal.Status status,ContentRef linkRecord,ContentRef artifact,ContentRef structure,
                  ContentRef contributions,ContentRef buildRecord,List<R8StageJournal.Diagnostic> diagnostics,
                  ContentRef originalLinkedArtifact,ContentRef signRecord,ContentRef signInvocation){
        Result{diagnostics=List.copyOf(diagnostics);}
    }
    record Prepared(R8NativeLinkCommand.Command command,ContentRef plan,R8NativeLinkStaging.Selection selected){
        Prepared{Objects.requireNonNull(command);Objects.requireNonNull(plan);Objects.requireNonNull(selected);}
    }
    record Admitted(Prepared prepared,R8NativeProcessClient.Plan action){
        Admitted{Objects.requireNonNull(prepared);Objects.requireNonNull(action);
            require(prepared.plan().equals(action.payload()),"Actual native link action payload differs");}
    }
    /** Freeze the actual selected objects, independently qualified toolchain and authorized native command. */
    static Prepared prepare(R8EvidenceStore store,R8NativeLinkStaging.Selection selected,R8Product.Target target,
            R8Product.ArtifactKind kind,R8NativeLinkPreparation.ToolWitness tool,R8NativeLinkPreparation.StartupOrder startup,
            R8NativeLinkPreparation.Sdk sdk,R8NativeLinkPreparation.Loader loader,ContentRef runtimeRegistry,
            Map<String,Object> targetProfile,Map<String,Object> resourceIdentity,ContentRef resources,ContentRef authorization,
            ContentRef guard,Path destination,Path mapDestination,R8Budget.Profile budget,String prefix,R8SymbolJson.Checkpoint check){
        check.check();store.requireGuardedAdmission(guard,authorization,resources);
        require(tool.host().grant().target()==target&&tool.host().grant().profile()==budget
                &&tool.host().grant().authorizationDigest().equals(authorization.sha256())
                &&resources.sha256().equals(resourceIdentity.get("sha256")),"Actual native link authorization or resources differ");
        var staging=selected.staging();var bindings=selected.bindings();
        var prepared=R8NativeLinkPreparation.prepare(store,target,kind,staging,bindings,tool,startup,selected.publicExports(),sdk,loader,budget,prefix,check);
        var command=R8NativeLinkCommand.create(store,target,kind,prepared.tool(),prepared.orderedInputs(),prepared.startup(),destination,mapDestination);
        var evidence=new R8NativeLinkCommand.LinkEvidence(bindings.evidence(),staging.ordersAndSymbols(),staging.sections(),
                staging.relocations(),runtimeRegistry,resourceIdentity,authorization,guard);
        ContentRef plan=R8NativeLinkCommand.retainPlan(store,prefix+"-link-plan",command,targetProfile,evidence);
        return new Prepared(command,plan,selected);
    }
    /** Bind the frozen command to one authorized guarded launch and its exact output population. */
    static Admitted admit(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,
            R8NativeProcessClient client,Prepared prepared,R8Policy.Grant grant,ContentRef target,ContentRef resources,
            R8NativeProcessClient.LaunchAdmission admitted,String prefix){
        store.checkpointGuarded();var command=prepared.command();var launch=admitted.launch();
        var view=journal.view(operation);
        require(operation.stage()==R8Product.Stage.LINK&&Set.of(R8StageJournal.Status.READY,R8StageJournal.Status.RUNNING).contains(view.status())
                &&view.inputRefs().contains(prepared.selected().staging().selection()),"Actual admitted native LINK selection required");
        grant.require(R8Policy.Action.LINK);grant.require(R8Policy.Action.WRITE_STAGING);
        Map<String,Object> plan=store.readJson(prepared.plan());
        require(prepared.selected().staging().ordersAndSymbols().wire().equals(plan.get("orders_and_symbols_ref"))
                &&prepared.selected().staging().sections().wire().equals(plan.get("section_plan_ref"))
                &&prepared.selected().staging().relocations().wire().equals(plan.get("relocations_ref")),
                "Frozen native LINK plan differs from the admitted selection");
        R8RequestScope.validateProfile(store,Json.object(plan.get("target_profile")),R8RequestScope.ProfileKind.TARGET,target,grant);
        store.requireGuardedAdmission(ContentRef.read(plan.get("guard_proof_ref")),ContentRef.read(plan.get("authorization_ref")),resources);
        require(grant.target()==command.target()&&grant.authorizationDigest().equals(ContentRef.read(plan.get("authorization_ref")).sha256())
                &&resources.sha256().equals(Json.object(plan.get("resource_profile")).get("sha256"))
                &&command.argv().equals(plan.get("argv")),"Actual guarded link scope differs from frozen command");
        require(launch.kind()==R8HostProviders.LaunchKind.LINK_TOOL&&launch.domain()==R8ExecutionGuard.Domain.COMPILER
                &&launch.runId().equals(store.identity().runId())&&launch.operationId().equals(operation.id())
                &&launch.executionPath().equals(command.tool().executable())
                &&launch.executable().sha256().equals(command.tool().executableBytes().sha256())
                &&launch.executable().sizeBytes()==command.tool().executableBytes().sizeBytes()
                &&launch.arguments().equals(command.arguments()),"Actual native linker launch differs from qualified command");
        require(launch.stdin()==null&&java.time.Instant.now().isBefore(admitted.expiry())&&!admitted.expiry().isAfter(grant.expiry()),
                "Actual native linker input or expiry differs");
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,launch.approvedRoot(),true);
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,launch.workingDirectory(),true);
        require(launch.workingDirectory().startsWith(launch.approvedRoot()),"Actual linker working directory is outside its root");
        Set<Path> expected=new java.util.HashSet<>(List.of(command.destination(),command.mapDestination(),launch.stdout(),launch.stderr()));
        Set<Path> actual=new java.util.HashSet<>();
        for(var output:admitted.outputs()){
            Path path=launch.approvedRoot().resolve(output.slot()).normalize();
            require(path.startsWith(launch.approvedRoot())&&!path.equals(launch.approvedRoot())&&actual.add(path),
                    "Actual native linker output slot is repeated or outside its root");
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,path,false);
        }
        require(expected.size()==4&&expected.equals(actual),"Actual native linker output population differs");
        require(launch.effects().equals(admitted.effects().keySet().stream().map(R8EffectBroker.EffectKey::effectId)
                .collect(java.util.stream.Collectors.toUnmodifiableSet())),"Actual native linker effect population differs");
        if(admitted.separatePermission().present())store.verifyPresent(admitted.separatePermission());
        List<ContentRef> roots=R8NativeProcessClient.scopedRoots(store,grant,admitted.roots());
        ContentRef proposal=client.propose(prefix+"-launch-proposal",operation.id(),launch,admitted.roots(),admitted.outputs(),
                admitted.globalCounters(),admitted.effects());
        var action=new R8NativeProcessClient.Plan(operation.id(),client.physicalActorId(),operation.attemptId(),
                R8EffectBroker.Operation.LINK,prepared.plan(),target,proposal,admitted.separatePermission(),roots,admitted.controls(),admitted.expiry());
        return new Admitted(prepared,action);
    }
    @FunctionalInterface interface SigningFactory {SignWork prepare(ContentRef linkedImage,ContentRef linkedStructure,ContentRef actualLinkRecord);}
    record SignWork(ContentRef plan,R8NativeProcessClient.Plan action,ContentRef toolIdentity,Path destination,Long signingStartDeadline,Long signingTerminalDeadline){
        SignWork{Objects.requireNonNull(plan);Objects.requireNonNull(action);Objects.requireNonNull(toolIdentity);Objects.requireNonNull(destination);}
        SignWork(ContentRef plan,R8NativeProcessClient.Plan action,ContentRef toolIdentity,Path destination){this(plan,action,toolIdentity,destination,null,null);}
    }
    private R8NativeLinkPipeline(){ }
    private static ContentRef absent(String reason){return ContentRef.notCreated(reason);}
    private static void require(boolean condition,String reason){if(!condition)throw new AicException("E_LINK",reason);}
    private static ContentRef retain(R8EvidenceStore store,R8Budget.Profile budget,String id,Object value){return store.putBytes(id,"application/json",Json.canonicalBytes(value,budget.cap("per_file_bytes")));}
    static Result execute(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,R8NativeProcessClient client,
                          Admitted admitted,
                          List<R8NativeDependencyClosure.LockedImage> allowedDependencies,ContentRef buildBasis,List<ContentRef> profiles,
                          R8Budget.Profile budget,String prefix,long startDeadline,long terminalDeadline,R8SymbolJson.Checkpoint check){
        return execute(store,journal,operation,client,admitted,allowedDependencies,buildBasis,profiles,budget,prefix,startDeadline,terminalDeadline,check,null);
    }
    /** The optional signer is supplied only for an explicitly required and separately authorized SIGN action. */
    static Result execute(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,R8NativeProcessClient client,
                          Admitted admitted,
                          List<R8NativeDependencyClosure.LockedImage> allowedDependencies,ContentRef buildBasis,List<ContentRef> profiles,
                          R8Budget.Profile budget,String prefix,long startDeadline,long terminalDeadline,R8SymbolJson.Checkpoint check,SigningFactory signing){
        Objects.requireNonNull(admitted);var action=admitted.action();var prepared=admitted.prepared();
        var command=prepared.command();var linkPlan=prepared.plan();var staging=prepared.selected().staging();
        check.check();store.checkpointGuarded();R8StageJournal.StageView view=journal.view(operation);
        require(operation.stage()==R8Product.Stage.LINK&&java.util.Set.of(R8StageJournal.Status.READY,R8StageJournal.Status.RUNNING).contains(view.status()),"Actual admitted LINK operation required");
        require(action.operation()==R8EffectBroker.Operation.LINK&&operation.id().equals(action.operationId())&&java.util.Objects.equals(operation.attemptId(),action.attemptId())&&linkPlan.equals(action.payload()),"Native link action differs from actual stage and frozen link plan");
        store.verifyPresent(view.latestStageRef());store.verifyPresent(staging.selection());store.verifyPresent(buildBasis);for(ContentRef profile:profiles)store.verifyPresent(profile);
        R8NativeLinkCommand.verifyCurrentInputs(store,command);check.check();
        R8NativeProcessClient.Result process=client.execute(action,prefix+"-process",startDeadline,terminalDeadline,(plan,actualAction,start)->journal.recordNativeStart(operation,actualAction,plan.reservation(),start));view=journal.view(operation);
        R8NativeToolQualification.recordEvents(journal,operation,process);
        ContentRef invocation=absent("No actual native tool invocation"),structure=absent("Linked structure unvalidated"),contribution=absent("Linked contribution unvalidated"),image=absent("No validated native linked artifact"),build=absent("Native build record unavailable");
        R8StageJournal.Status status;List<R8StageJournal.Diagnostic> diagnostics=new ArrayList<>();
        if(process.effect()==R8GuardChannel.Effect.PROVED_UNSTARTED){status=R8StageJournal.Status.BLOCKED;diagnostics.add(diagnostic("E_ENFORCEMENT_UNAVAILABLE","Actual native link process was proved unstarted",process.terminal(),R8StageJournal.Effects.NO_EFFECT));}
        else if(process.effect()!=R8GuardChannel.Effect.COMPLETED){status=R8StageJournal.Status.UNKNOWN;diagnostics.add(diagnostic("E_ENFORCEMENT_UNAVAILABLE","Actual native link did not reach complete observation",process.terminal(),process.effect()==R8GuardChannel.Effect.UNKNOWN?R8StageJournal.Effects.UNKNOWN:R8StageJournal.Effects.PARTIAL));}
        else{
            try{
                var validated=R8NativeLinkObservation.inspect(store,command,linkPlan,process,allowedDependencies,view.latestStageRef(),budget,prefix,check);invocation=validated.invocation();structure=validated.observation();
                Map<String,Object> linked=R8NativeLinkContribution.observe(store,staging,command,validated.image(),structure,validated.map(),budget.cap("per_file_bytes"),check);
                contribution=retain(store,budget,prefix+"-link-contributions",linked);
                Map<String,Object> closure=store.readJson(validated.dependencies());
                boolean importsBound=Json.array(closure.get("explicit_import_matches")).stream().map(Json::object)
                        .filter(row->validated.image().artifactId().equals(row.get("source")))
                        .allMatch(row->List.of("MATCHED_LOCKED_EXPORT","MATCHED_LOCKED_EXPORT_CANDIDATE","REQUIRES_FORWARDED_OR_RESOLVER_OBSERVATION").contains(row.get("state")));
                if("OBSERVED".equals(linked.get("state"))&&importsBound){image=validated.image();status=R8StageJournal.Status.PASS;}
                else{status=R8StageJournal.Status.UNKNOWN;diagnostics.add(diagnostic("E_LINK","Actual linked contribution, relocation or approved import binding remains unestablished",contribution,R8StageJournal.Effects.OBSERVED));}
            }catch(AicException failure){
                status=switch(failure.code()){case "E_DEADLINE"->R8StageJournal.Status.TIMEOUT;case "E_ENFORCEMENT_UNAVAILABLE"->R8StageJournal.Status.UNKNOWN;default->R8StageJournal.Status.FAIL;};
                diagnostics.add(diagnostic(failure.code(),failure.getMessage(),process.terminal(),R8StageJournal.Effects.OBSERVED));
            }
        }
        Map<String,Object> actualTerminal=store.readJson(process.terminal());
        if(!invocation.present()&&"AIC.NativeProcessTerminal/1".equals(actualTerminal.get("schema"))&&Boolean.TRUE.equals(actualTerminal.get("started")))
            invocation=R8NativeLinkObservation.retainInvocation(store,command,process,view.latestStageRef(),budget,prefix+"-failed");
        ContentRef record=store.putJson(prefix+"-link-record",R8NativeLinkCommand.SCHEMA,"LinkRecord",Json.obj("schema","AIC.LinkRecord/2","identity",store.identity().wire(),"plan_ref",linkPlan.wire(),"link_invocation_ref",invocation.wire(),"output_ref",image.wire(),"validated_structure_ref",structure.wire(),"relocation_resolution_ref",contribution.wire(),"state",status.name(),"diagnostics",diagnostics.stream().map(R8StageJournal.Diagnostic::wire).toList()));
        ContentRef original=image,originalStructure=structure,signPlan=absent("No admitted SIGN action"),signRecord=absent("No actual SIGN record"),signInvocation=absent("No actual signer invocation");R8NativeProcessClient.Result signProcess=null;R8NativeSigning.Result signed=null;
        if(signing!=null&&status==R8StageJournal.Status.PASS){
            image=absent("Required separate SIGN action has not established a final image");structure=absent("Required signed image structure unavailable");
            boolean activationAttempted=false;
            try{
                check.check();SignWork work=Objects.requireNonNull(signing.prepare(original,originalStructure,record));signPlan=work.plan();validateSigningWork(store,operation,action,command,original,originalStructure,work);
                long signEnd=work.signingTerminalDeadline()==null?terminalDeadline:Math.min(terminalDeadline,work.signingTerminalDeadline());long signStart=work.signingStartDeadline()==null?signEnd:Math.min(signEnd,work.signingStartDeadline());if(signStart-System.nanoTime()<=0)throw new AicException("E_DEADLINE","Required separate SIGN start deadline expired");
                activationAttempted=true;signProcess=client.execute(work.action(),prefix+"-sign-process",signStart,signEnd,(plan,actualAction,start)->journal.recordNativeStart(operation,actualAction,plan.reservation(),start));R8NativeToolQualification.recordEvents(journal,operation,signProcess);check.check();signed=R8NativeSigning.observe(store,budget,prefix+"-sign",signPlan,signProcess,check);signRecord=signed.record();status=signed.status();
                Map<String,Object> actualSignTerminal=store.readJson(signProcess.terminal());if("AIC.NativeProcessTerminal/1".equals(actualSignTerminal.get("schema"))&&Boolean.TRUE.equals(actualSignTerminal.get("started")))signInvocation=retainSignInvocation(store,work,original,signProcess,view.latestStageRef(),budget,prefix+"-sign");
                if(status==R8StageJournal.Status.PASS){require(signInvocation.present(),"Actual successful signer invocation unavailable for build provenance");image=signed.artifact();structure=signed.structure();}
                else diagnostics.add(diagnostic(status==R8StageJournal.Status.TIMEOUT?"E_DEADLINE":status==R8StageJournal.Status.FAIL?"E_LINK":"E_ENFORCEMENT_UNAVAILABLE","Required separate SIGN observation: "+store.readJson(signRecord).get("reason"),signRecord,status==R8StageJournal.Status.BLOCKED?R8StageJournal.Effects.NO_EFFECT:status==R8StageJournal.Status.UNKNOWN?R8StageJournal.Effects.UNKNOWN:R8StageJournal.Effects.OBSERVED));
            }catch(AicException failure){status=failure.code().equals("E_DEADLINE")?R8StageJournal.Status.TIMEOUT:!activationAttempted&&SIGN_PREFLIGHT_FAILURES.contains(failure.code())?R8StageJournal.Status.BLOCKED:Set.of("E_LINK","E_LIMIT").contains(failure.code())?R8StageJournal.Status.FAIL:R8StageJournal.Status.UNKNOWN;diagnostics.add(diagnostic(failure.code(),failure.getMessage(),signRecord.present()?signRecord:signPlan.present()?signPlan:record,activationAttempted?R8StageJournal.Effects.UNKNOWN:R8StageJournal.Effects.NO_EFFECT));image=absent("Required SIGN provenance or actual trust unavailable");structure=absent("Required SIGN provenance or actual trust unavailable");}
            catch(RuntimeException unavailable){status=activationAttempted?R8StageJournal.Status.UNKNOWN:R8StageJournal.Status.BLOCKED;diagnostics.add(diagnostic("E_ENFORCEMENT_UNAVAILABLE","Required explicit SIGN action observation unavailable",signPlan.present()?signPlan:record,activationAttempted?R8StageJournal.Effects.UNKNOWN:R8StageJournal.Effects.NO_EFFECT));image=absent("Required actual SIGN observation unavailable");structure=absent("Required actual SIGN observation unavailable");}
        }
        Map<String,Object> detailRow=Json.obj("kind","OS_NATIVE_LINKER","actual_link_record_ref",record.wire(),"actual_terminal_ref",process.terminal().wire(),"actual_settlement_ref",process.settlement().wire(),"actual_output_record_ref",process.actualOutputRecord().wire(),"tool_invocation_ref",invocation.wire(),"raw_observed_output_refs",process.outputs().values().stream().map(ContentRef::wire).toList(),"actual_command_receipts",process.commandReceipts().stream().map(ContentRef::wire).toList());
        List<ContentRef> detailParents=new ArrayList<>(List.of(linkPlan,record,process.terminal(),process.settlement()));if(signing!=null){detailRow.put("sign_required",true);detailRow.put("sign_plan_ref",signPlan.wire());detailRow.put("sign_record_ref",signRecord.wire());detailRow.put("sign_invocation_ref",signInvocation.wire());detailRow.put("final_artifact_ref",image.wire());detailRow.put("state",status.name());if(signPlan.present())detailParents.add(signPlan);if(signRecord.present())detailParents.add(signRecord);if(signInvocation.present())detailParents.add(signInvocation);if(signProcess!=null){detailRow.put("sign_terminal_ref",signProcess.terminal().wire());detailRow.put("sign_settlement_ref",signProcess.settlement().wire());detailRow.put("sign_output_record_ref",signProcess.actualOutputRecord().wire());detailRow.put("sign_raw_observed_output_refs",signProcess.outputs().values().stream().map(ContentRef::wire).toList());detailRow.put("sign_command_receipts",signProcess.commandReceipts().stream().map(ContentRef::wire).toList());detailParents.add(signProcess.terminal());detailParents.add(signProcess.settlement());}}
        ContentRef detail=retain(store,budget,prefix+"-link-operation",detailRow);
        if(journal.view(operation).status()==R8StageJournal.Status.RUNNING)journal.bind(operation,R8StageJournal.Role.LINK_OUTPUT,"TOOL_STDOUT_STDERR_STATUS",detail,detailParents.stream().filter(ContentRef::present).toList(),profiles);
        if(status==R8StageJournal.Status.PASS){
            LinkedHashSet<ContentRef> outputs=new LinkedHashSet<>(List.of(original,originalStructure,contribution,detail,image,structure));List<ContentRef> artifactParents=new ArrayList<>(List.of(linkPlan,record,structure,contribution,staging.selection())),buildParents=new ArrayList<>(List.of(image,record,detail,structure,contribution,buildBasis));
            if(signing!=null){outputs.add(signed.signature());outputs.add(signed.trust());outputs.add(signPlan);artifactParents.add(signRecord);artifactParents.add(signInvocation);buildParents.add(signRecord);buildParents.add(signInvocation);build=R8BuildProvenance.retainNativeLink(store,prefix+"-build-record",buildBasis,operation,record,invocation,signRecord,signInvocation,List.copyOf(outputs));}
            else build=R8BuildProvenance.retainNativeLink(store,prefix+"-build-record",buildBasis,operation,record,invocation,List.copyOf(outputs));
            journal.bind(operation,R8StageJournal.Role.LINK_OUTPUT,"ACTUAL_EXE_STATIC_SHARED",image,List.copyOf(artifactParents),profiles);
            journal.bind(operation,R8StageJournal.Role.BUILD_RECORD,"ACTUAL_PROVENANCE",build,List.copyOf(buildParents),profiles);
        }
        return new Result(status,record,image,structure,contribution,build,diagnostics,original,signRecord,signInvocation);
    }
    private static void validateSigningWork(R8EvidenceStore store,R8StageJournal.Operation operation,R8NativeProcessClient.Plan linkAction,R8NativeLinkCommand.Command command,ContentRef image,ContentRef structure,SignWork signing){
        require(signing.action().operation()==R8EffectBroker.Operation.SIGN&&signing.action().payload().equals(signing.plan())&&!linkAction.operationId().equals(signing.action().operationId())&&Objects.equals(operation.attemptId(),signing.action().attemptId()),"Required SIGN must use its own exact action and the same attempt");
        Map<String,Object> plan=store.readJson(signing.plan()),profile=store.readJson(ContentRef.read(plan.get("signer_profile_ref")));R8NativeSigning.validatePlan(plan,profile);require(store.identity().wire().equals(plan.get("identity"))&&command.target().id.equals(plan.get("target_id"))&&command.kind().wire.equals(plan.get("artifact_kind"))&&image.wire().equals(plan.get("original_artifact_ref"))&&structure.wire().equals(plan.get("original_structure_ref"))&&signing.destination().getFileName().toString().equals(plan.get("signed_slot")),"Actual SIGN plan differs from original linked image, structure or reserved destination");R8NativeSigning.signerArguments(command.target(),profile,signing.destination());
        Map<String,Object> tool=store.readJson(signing.toolIdentity());R8Schema.ofAsset(R8EvidenceStore.EVIDENCE_SCHEMA).validate("ToolIdentity",tool);ContentRef binary=ContentRef.read(tool.get("binary"));store.verifyPresent(binary);require(binary.sha256().equals(profile.get("tool_sha256"))&&R8EvidenceStore.known(profile.get("tool_path")).equals(tool.get("path"))&&R8EvidenceStore.known(profile.get("tool_version")).equals(tool.get("version")),"Actual D19 signer tool identity differs from the selected independently qualified signer");
    }
    private static ContentRef retainSignInvocation(R8EvidenceStore store,SignWork work,ContentRef original,R8NativeProcessClient.Result actual,ContentRef actualStage,R8Budget.Profile budget,String prefix){
        store.verifyPresent(actualStage);Map<String,Object> terminal=store.readJson(actual.terminal()),plan=store.readJson(work.plan()),profile=store.readJson(ContentRef.read(plan.get("signer_profile_ref"))),tool=store.readJson(work.toolIdentity());R8Schema.ofAsset(R8EvidenceStore.EVIDENCE_SCHEMA).validate("ToolIdentity",tool);
        List<String> argv=new ArrayList<>(List.of(Json.text(profile.get("tool_path"))));argv.addAll(R8NativeSigning.signerArguments(R8Product.Target.from(Json.text(plan.get("target_id"))),profile,work.destination()));require("AIC.NativeProcessTerminal/1".equals(terminal.get("schema"))&&Boolean.TRUE.equals(terminal.get("started"))&&work.action().operationId().equals(terminal.get("operation_id"))&&argv.equals(terminal.get("actual_argv"))&&profile.get("tool_sha256").equals(terminal.get("actual_program_sha256")),"Actual observed native signer invocation differs from approved command");
        ContentRef env=retain(store,budget,prefix+"-environment",Json.obj("actual_terminal_ref",actual.terminal().wire(),"working_directory",terminal.get("working_directory"),"environment_value_hashes",terminal.get("environment_value_hashes"),"provider_id",terminal.get("provider_id")));
        return store.putJson(prefix+"-invocation",R8EvidenceStore.EVIDENCE_SCHEMA,"ToolInvocation",Json.obj("invocation_id",terminal.get("operation_id"),"tool",tool,"argv",argv,"working_directory",R8EvidenceStore.known(terminal.get("working_directory")),"input_refs",List.of(original.wire()),"output_refs",actual.outputs().values().stream().map(ContentRef::wire).toList(),"environment_ref",env.wire(),"stage_ref",actualStage.wire()));
    }
    private static R8StageJournal.Diagnostic diagnostic(String code,String detail,ContentRef cause,R8StageJournal.Effects effects){return R8StageJournal.Diagnostic.simple(R8Product.Stage.LINK,code,"NATIVE_LINK",R8StageJournal.Severity.ERROR,detail==null?"Actual native link observation unavailable":detail,cause,effects);}
}
