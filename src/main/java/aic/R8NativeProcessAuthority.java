package aic;

import aic.R8EvidenceStore.ContentRef;
import java.nio.file.Path;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/** Protected controller-owned native launch permit registry. A worker can only consume an already admitted exact permit. */
final class R8NativeProcessAuthority implements R8NativeProcessBrokerProvider.Authority {
    record Registration(String operationId,String actorId,String attemptId,R8EffectBroker.Operation operation,
                        R8GuardChannel.Ref payload,R8GuardChannel.Ref target,R8GuardChannel.Ref permission,
                        List<R8GuardChannel.Ref> roots,List<String> controls,Instant expiry,R8GuardChannel.Ref actualActorProof,
                        R8NativeProcessBrokerProvider.Admission admission){
        Registration{for(Object value:List.of(operationId,actorId,operation,payload,target,expiry,actualActorProof,admission))Objects.requireNonNull(value);roots=List.copyOf(roots);controls=List.copyOf(controls);}
    }
    private record Registered(Registration entry,R8GuardChannel.Scope scope,R8GuardChannel.Ref permit){ }
    interface ManagedAuthority {R8EffectBroker.ManagedPlan authorize(R8EffectBroker.Plan plan,R8HostProviders.Launch launch,R8Policy.Grant grant,long deadline);}
    private final Supplier<R8GuardSupervisor> supervisor;private final R8HostProviders.Bound host;
    private final ManagedAuthority managedAuthority;
    private final Map<R8GuardChannel.Ref,Registered> permits=new LinkedHashMap<>();
    private final Set<String> issued=new java.util.HashSet<>(),consumed=new java.util.HashSet<>();
    R8NativeProcessAuthority(Supplier<R8GuardSupervisor> supervisor,R8HostProviders.Bound host){this(supervisor,host,null);}
    R8NativeProcessAuthority(Supplier<R8GuardSupervisor> supervisor,R8HostProviders.Bound host,ManagedAuthority managedAuthority){this.supervisor=Objects.requireNonNull(supervisor);this.host=Objects.requireNonNull(host);this.managedAuthority=managedAuthority;}
    private static AicException invalid(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean condition,String reason){if(!condition)throw invalid(reason);}
    private static void same(Object expected,Object actual,String label){require(Objects.equals(expected,actual),"Actual native permit "+label+" differs");}
    private R8GuardSupervisor guard(){return Objects.requireNonNull(supervisor.get());}
    private static R8GuardChannel.Ref content(Object value){ContentRef ref=ContentRef.read(value);require(ref.present(),"Actual native payload content unavailable");return new R8GuardChannel.Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());}
    private static R8Product.Stage stage(R8EffectBroker.Operation operation){return switch(operation){case LINK,SIGN->R8Product.Stage.LINK;case EXECUTE,VERIFY->R8Product.Stage.EXECUTE;default->throw invalid("No admitted native launch operation");};}

    /** Called by the actual controller's typed launch producer after actual input/actor/root preflight. */
    synchronized R8GuardChannel.Ref register(Registration entry){
        R8GuardSupervisor guard=guard();R8GuardChannel.Scope scope=guard.nativeAdmissionScope();R8HostProviders.Launch launch=entry.admission().launch();R8EffectBroker.ReservationPlan reservation=entry.admission().reservation();
        same(scope.identity().get("run_id"),launch.runId(),"run");same(entry.operationId(),launch.operationId(),"operation");require(Instant.now().isBefore(entry.expiry())&&!entry.expiry().isAfter(host.grant.expiry()),"Native permit expires outside actual grant");
        R8Policy.Action action=R8Policy.Action.valueOf(entry.operation().name());same(action,reservation.permission(),"action scope");host.spec(action,stage(entry.operation()),launch);
        Set<String> requiredFields=new java.util.HashSet<>(Set.of("id","version","approval_ref","allowed_ops","filesystem_roots","authorization_expiry","process_tree_limit","child_count","aggregate_stage_budgets","per_stage_wall","per_stage_cpu","per_stage_memory","artifact_bytes","total_artifact_bytes","filesystem_write_bytes","per_path_file_count","total_file_count","stdout_bytes","stderr_bytes","io_bytes"));
        if(action==R8Policy.Action.LINK||action==R8Policy.Action.SIGN)requiredFields.addAll(Set.of("compile_cpu_time","compile_peak_memory","compile_wall_time"));else requiredFields.addAll(Set.of("native_cpu_time","native_memory","native_wall_time","native_heap","native_stack_depth","native_steps","native_threads"));
        requiredFields.addAll(reservation.counters().keySet());if(reservation.managed()!=null)requiredFields.addAll(reservation.managed().cumulativeFields());
        R8ControlInventory inventory=R8ControlInventory.from(host.grant);inventory.requireScope(requiredFields,Set.of(stage(entry.operation())));
        Set<String> mandatory=inventory.definitions().stream().filter(d->requiredFields.contains(d.field())&&(!d.scope().startsWith("STAGE:")||d.scope().equals("STAGE:"+stage(entry.operation()).name()))).map(R8ControlInventory.Definition::id).collect(java.util.stream.Collectors.toUnmodifiableSet());guard.requireNativeControlIds(mandatory,entry.controls());
        guard.verifyNativeAdmissionReference(entry.payload());guard.verifyNativeAdmissionReference(entry.target());guard.verifyControllerNativeProof(entry.actualActorProof());
        for(R8GuardChannel.Ref ref:entry.roots())guard.verifyNativeAdmissionReference(ref);if(entry.permission()!=null)guard.verifyNativeAdmissionReference(entry.permission());
        Map<String,Object> actor=guard.readNativeAdmissionMetadata(entry.actualActorProof(),null,null);same("AIC.NativeActorPermit/1",actor.get("schema"),"actor proof schema");same(scope.identity().get("run_id"),actor.get("run_id"),"actor proof run");same(entry.actorId(),actor.get("actor_id"),"actor proof identity");same(entry.operationId(),actor.get("operation_id"),"actor proof operation");same("ADMITTED",actor.get("state"),"actor proof state");
        verifyPayload(guard,entry,scope);
        if(!issued.add(entry.operationId()))throw invalid("Native physical launch operation already registered");
        List<Map<String,Object>> fileScopes=reservation.files().stream().map(file->Json.obj("slot",file.slotId(),"path",file.path().toString(),"access",file.access().name(),"existing",file.existing(),"covering_roots",file.coveringRoots().stream().sorted().toList(),"maximum_entries",Long.toString(file.maximumEntries()),"write_slot",file.writeSlot())).toList();
        List<Map<String,Object>> effects=reservation.effects().entrySet().stream().map(e->Json.obj("effect_id",e.getKey().effectId(),"service_id",e.getKey().serviceId(),"resource_id",e.getKey().resourceId(),"uses",Long.toString(e.getValue().uses()),"bytes",Long.toString(e.getValue().bytes()))).toList();
        R8GuardChannel.Ref permit=guard.retainMetadata("native-launch-permit",Json.obj("schema","AIC.NativeLaunchPermit/1","identity",scope.identity(),"binding_ref",scope.workerBinding().wire(),"operation_id",entry.operationId(),"actor_id",entry.actorId(),"actor_proof_ref",entry.actualActorProof().wire(),"operation_kind",entry.operation().name(),"payload_ref",entry.payload().wire(),"target_ref",entry.target().wire(),"authorization_ref",scope.authorization().wire(),"resource_profile_ref",scope.resourceProfile().wire(),"root_scope_refs",entry.roots().stream().map(R8GuardChannel.Ref::wire).toList(),"required_controls",entry.controls(),"guard_identity",reservation.guardIdentity(),"counters",reservation.counters(),"files",fileScopes,"effects",effects,"outputs",entry.admission().outputs().stream().map(o->Json.obj("slot",o.slot(),"artifact_id",o.artifactId(),"extent",Long.toString(o.extent()),"write_bytes",Long.toString(o.writes()),"entries",Long.toString(o.entries()))).toList(),"expires_at",entry.expiry().toString()));
        permits.put(permit,new Registered(entry,scope,permit));return permit;
    }
    @Override public synchronized R8NativeProcessBrokerProvider.Admission resolve(R8EffectBroker.Plan plan,R8Policy.Grant grant,long deadline){
        require(grant==host.grant&&deadline-System.nanoTime()>0,"Native effect permit scope or deadline unavailable");Registered registered=permits.get(plan.reservationPlan());
        if(registered==null){Registration observed=resolveProposal(plan,grant,deadline);R8GuardChannel.Ref permit=register(observed);registered=permits.get(permit);permits.put(plan.reservationPlan(),registered);}
        Registration entry=registered.entry();
        same(registered.scope().identity(),plan.identity(),"run identity");same(registered.scope().workerBinding(),plan.binding(),"guard binding");same(registered.scope().authorization(),plan.authorization(),"authorization");same(registered.scope().resourceProfile(),plan.resourceProfile(),"resource profile");
        same(entry.operationId(),plan.operationId(),"operation identity");same(entry.actorId(),plan.actorId(),"actor identity");same(entry.attemptId(),plan.attemptId(),"attempt identity");same(entry.operation(),plan.operation(),"operation kind");same(entry.payload(),plan.payload(),"payload");same(entry.target(),plan.targetOrService(),"target");same(entry.permission(),plan.effectPermissionRef(),"effect permission");same(entry.roots(),plan.rootScopes(),"root population");same(entry.controls(),plan.requiredControls(),"control population");same(entry.expiry(),Instant.parse(plan.expiresAt()),"expiry");
        require(Instant.now().isBefore(entry.expiry())&&consumed.add(entry.operationId()),"Native launch permit expired or already used");guard().verifyNativeAdmissionReference(registered.permit());return entry.admission();
    }
    private Registration resolveProposal(R8EffectBroker.Plan plan,R8Policy.Grant grant,long deadline){
        R8GuardSupervisor guard=guard();Map<String,Object> proposal=guard.readNativeAdmissionMetadata(plan.reservationPlan(),null,null);
        same("AIC.NativeLaunchProposal/1",proposal.get("schema"),"launch proposal schema");same(plan.identity(),proposal.get("identity"),"proposal run identity");
        require(proposal.keySet().equals(Set.of("schema","identity","parent_stage_operation_id","launch","root_needs","outputs","counter_bounds","effect_bounds")),"Native launch proposal contains unknown fields");
        R8HostProviders.Launch launch=R8GuardLauncher.decodeNativeLaunchProposal(proposal.get("launch"),host.prepared.install.approvedEnvironment());
        Map<String,Object> primary=guard.readNativeAdmissionMetadata(plan.binding(),"DP20_RevisedGuardProtocol.schema.json","GuardBinding");String identity=Json.text(primary.get("binding_id"));
        List<R8EffectBroker.RootNeed> roots=new ArrayList<>();for(Object item:Json.array(proposal.get("root_needs"))){Map<String,Object> root=Json.object(item);require(root.keySet().equals(Set.of("scope_ref","access","path","existing")),"Invalid native root proposal");R8GuardChannel.Ref scope=R8GuardChannel.Ref.read(root.get("scope_ref"));require(plan.rootScopes().contains(scope),"Root proposal lacks actual declared scope ref");
            R8Policy.RootAccess access=R8Policy.RootAccess.valueOf(Json.text(root.get("access")));Path path=Path.of(Json.text(root.get("path")));boolean existing=Boolean.TRUE.equals(root.get("existing"));grant.requireRoot(access,path,existing);roots.add(new R8EffectBroker.RootNeed(scope,access,path,existing));}
        List<R8NativeProcessBrokerProvider.Output> outputs=new ArrayList<>();List<R8EffectBroker.FileAllowance> files=new ArrayList<>();Set<String> slots=new java.util.HashSet<>();
        for(Object item:Json.array(proposal.get("outputs"))){Map<String,Object> raw=Json.object(item);require(raw.keySet().equals(Set.of("slot","artifact_id","media_type","extent","writes","entries")),"Invalid native output proposal");R8NativeProcessBrokerProvider.Output output=new R8NativeProcessBrokerProvider.Output(Json.text(raw.get("slot")),Json.text(raw.get("artifact_id")),Json.text(raw.get("media_type")),R8Budget.unsigned(raw.get("extent")),R8Budget.unsigned(raw.get("writes")),R8Budget.unsigned(raw.get("entries")));
            require(slots.add(output.slot()),"Repeated native output proposal");Path path=launch.approvedRoot().resolve(output.slot()).normalize();require(path.getParent().equals(launch.approvedRoot())&&path.getFileName().toString().equals(output.slot()),"Native output proposal escapes admitted root");Set<String> covering=grant.coveringRootIdentities(R8Policy.RootAccess.CREATE_PRIVATE,path,false);files.add(new R8EffectBroker.FileAllowance(output.slot(),path,R8Policy.RootAccess.CREATE_PRIVATE,false,covering,output.entries(),true));outputs.add(output);}
        Map<String,Long> counters=new LinkedHashMap<>();Json.object(proposal.get("counter_bounds")).forEach((field,value)->counters.put(field,R8Budget.unsigned(value)));
        Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> effects=new LinkedHashMap<>();for(Object item:Json.array(proposal.get("effect_bounds"))){Map<String,Object> raw=Json.object(item);require(raw.keySet().equals(Set.of("effect_id","service_id","resource_id","uses","bytes")),"Invalid native effect proposal");R8EffectBroker.EffectKey key=new R8EffectBroker.EffectKey(Json.text(raw.get("effect_id")),Json.text(raw.get("service_id")),(String)raw.get("resource_id"));require(effects.putIfAbsent(key,new R8EffectBroker.Usage(R8Budget.unsigned(raw.get("uses")),R8Budget.unsigned(raw.get("bytes"))))==null,"Repeated native effect proposal");}
        R8EffectBroker.ManagedPlan managed=null;if(plan.operation()==R8EffectBroker.Operation.EXECUTE||plan.operation()==R8EffectBroker.Operation.VERIFY){require(managedAuthority!=null,"Actual protected native managed authority unavailable");managed=managedAuthority.authorize(plan,launch,grant,deadline);require(managed!=null&&managed.mode()==R8EffectBroker.ManagedMode.PROTECTED_NATIVE,"Actual protected native managed plan unavailable");}
        R8EffectBroker.ReservationPlan reservation=new R8EffectBroker.ReservationPlan(identity,R8Policy.Action.valueOf(plan.operation().name()),null,roots,counters,BigDecimal.ZERO,files,effects,null,managed);
        R8GuardChannel.Ref actor=guard.retainNativeActorPermit(plan.operationId(),Json.text(proposal.get("parent_stage_operation_id")));
        R8NativeSigning.Scope sign=plan.operation()==R8EffectBroker.Operation.SIGN?signingScope(guard,guard.readNativeAdmissionMetadata(plan.payload(),null,null),launch,outputs):null;
        return new Registration(plan.operationId(),plan.actorId(),plan.attemptId(),plan.operation(),plan.payload(),plan.targetOrService(),plan.effectPermissionRef(),plan.rootScopes(),plan.requiredControls(),Instant.parse(plan.expiresAt()),actor,new R8NativeProcessBrokerProvider.Admission(launch,reservation,outputs,sign));
    }
    private void verifyPayload(R8GuardSupervisor guard,Registration entry,R8GuardChannel.Scope scope){
        R8HostProviders.Launch launch=entry.admission().launch();List<String> argv=new ArrayList<>(List.of(launch.executionPath().toString()));argv.addAll(launch.arguments());
        Map<String,Object> payload=guard.readNativeAdmissionMetadata(entry.payload(),null,null);
        if(entry.operation()==R8EffectBroker.Operation.LINK){
            if("AIC.LinkPlan/2".equals(payload.get("schema"))){
                R8Schema.ofAsset(R8NativeLinkCommand.SCHEMA).validate("LinkPlan",payload);same(scope.identity(),payload.get("identity"),"link run identity");same(argv,payload.get("argv"),"link executable and argument array");same(host.grant.target().id,Json.object(payload.get("target_profile")).get("id"),"link target");
                R8GuardChannel.Ref tool=content(payload.get("linker_tool_ref"));Map<String,Object> identity=guard.readNativeAdmissionMetadata(tool,R8EvidenceStore.EVIDENCE_SCHEMA,"ToolIdentity");R8GuardChannel.Ref executable=content(identity.get("binary"));guard.verifyNativeAdmissionReference(executable);same(launch.executable().sha256(),executable.sha256(),"pinned linker executable");
                for(Object input:Json.array(payload.get("input_objects")))guard.verifyNativeAdmissionReference(content(input));
                for(String key:List.of("dependency_lock","orders_and_symbols_ref","section_plan_ref","relocations_ref","runtime_registry_ref","startup_and_export_ref","authorization_ref","guard_proof_ref"))guard.verifyNativeAdmissionReference(content(payload.get(key)));
                verifyLinkArguments(guard,entry,payload,tool,executable);
            }else{
                same("NATIVE_TOOL_QUALIFICATION",payload.get("kind"),"link tool qualification payload");same(argv,payload.get("argv"),"qualification argv");same(launch.executable().sha256(),payload.get("program_sha256"),"qualification executable pin");
                List<String> actual=launch.arguments();boolean allowed=switch(host.grant.target()){case T_LX,T_LA,T_LR->actual.equals(List.of("--version"))||actual.equals(List.of("--help"));case T_WX,T_WA->actual.equals(List.of("/?"));case T_MX,T_MA->actual.equals(List.of("-v","-version_details"))||actual.equals(List.of("-help","--help"));};require(allowed,"Unregistered native linker qualification action");
            }
        }else if(entry.operation()==R8EffectBroker.Operation.SIGN){
            same(scope.identity(),payload.get("identity"),"signing run identity");same(host.grant.target().id,payload.get("target_id"),"signing target");
            same(signingScope(guard,payload,launch,entry.admission().outputs()),entry.admission().signingScope(),"actual signing source and fresh destination scope");
        }else{
            R8Schema.ofAsset(R8NativeLinkCommand.SCHEMA).validate("RunAdmission",payload);same(scope.identity(),payload.get("identity"),"native run admission identity");same(host.grant.target().id,Json.object(payload.get("target_profile")).get("id"),"native runner target");same(argv,payload.get("argv"),"admitted native consumer argv");
            R8GuardChannel.Ref actualExecutable=content(payload.get("executable_or_loader_ref"));guard.verifyNativeAdmissionReference(actualExecutable);same(launch.executable().sha256(),actualExecutable.sha256(),"native consumer executable bytes");
            for(String key:List.of("artifact_ref","input_ref","runner_ref","authorization_ref","guard_proof_ref","workdir_root_ref"))guard.verifyNativeAdmissionReference(content(payload.get(key)));
            for(Object input:Json.array(payload.get("dependency_refs")))guard.verifyNativeAdmissionReference(content(input));
        }
    }
    private R8NativeSigning.Scope signingScope(R8GuardSupervisor guard,Map<String,Object> payload,R8HostProviders.Launch launch,List<R8NativeProcessBrokerProvider.Output> outputs){
        R8GuardChannel.Ref signer=content(payload.get("signer_profile_ref"));guard.verifyControllerNativeProof(signer);Map<String,Object> profile=guard.readNativeAdmissionMetadata(signer,null,null);
        R8NativeSigning.validatePlan(payload,profile);same(launch.executionPath().toString(),profile.get("tool_path"),"actual signer tool path");same(launch.executable().sha256(),profile.get("tool_sha256"),"actual signer tool digest");
        R8GuardChannel.Ref original=content(payload.get("original_artifact_ref"));Path source=guard.nativeAdmissionPath(original);Map<String,Object> structure=guard.readNativeAdmissionContent(content(payload.get("original_structure_ref")));same(original,content(structure.get("image_ref")),"unsigned image structure and exact source");
        String signedSlot=Json.text(payload.get("signed_slot"));Path destination=launch.approvedRoot().resolve(signedSlot).normalize();require(!destination.equals(source)&&outputs.stream().anyMatch(output->output.slot().equals(signedSlot)),"Signer requires a distinct fresh reserved output slot");
        same(R8NativeSigning.signerArguments(host.grant.target(),profile,destination),launch.arguments(),"independently reconstructed signer argv");
        return new R8NativeSigning.Scope(original,source,R8Policy.stableFileIdentity(source),signedSlot,destination,signer,profile);
    }

    private void verifyLinkArguments(R8GuardSupervisor guard,Registration entry,Map<String,Object> payload,R8GuardChannel.Ref tool,R8GuardChannel.Ref executable){
        R8Product.Target target=host.grant.target();R8Product.ArtifactKind kind=R8Product.ArtifactKind.valueOf(Json.text(payload.get("artifact_kind")));R8HostProviders.Launch launch=entry.admission().launch();
        boolean elf=target==R8Product.Target.T_LX||target==R8Product.Target.T_LA||target==R8Product.Target.T_LR,windows=target==R8Product.Target.T_WX||target==R8Product.Target.T_WA;
        Map<String,Object> startup=guard.readNativeAdmissionContent(content(payload.get("startup_and_export_ref")));same("ACTUAL_NATIVE_STARTUP_AND_EXPORT",startup.get("kind"),"startup admission");same(target.id,startup.get("target"),"startup target");same(kind.name(),startup.get("artifact_kind"),"startup artifact");same(tool,content(startup.get("actual_tool_identity_ref")),"startup tool");
        Map<String,Object> qualification=guard.readNativeAdmissionContent(content(startup.get("actual_tool_qualification_ref")));same("ADMITTED_NATIVE_LINKER",qualification.get("kind"),"tool qualification");same("OBSERVED",qualification.get("state"),"tool qualification state");same(target.id,qualification.get("target_id"),"qualified tool target");same(launch.executionPath().toString(),qualification.get("execution_path"),"qualified tool path");same(executable,content(qualification.get("actual_executable_ref")),"qualified tool executable");
        for(String field:List.of("version_terminal_ref","map_option_terminal_ref")){
            R8GuardChannel.Ref observed=content(qualification.get(field));guard.verifyControllerNativeProof(observed);Map<String,Object> probe=guard.readNativeAdmissionMetadata(observed,null,null);same("AIC.NativeProcessTerminal/1",probe.get("schema"),"tool probe schema");same("COMPLETE",probe.get("guard_status"),"tool probe guard");same("COMPLETED",probe.get("effect"),"tool probe effect");same(executable.sha256(),probe.get("actual_program_sha256"),"tool probe executable");
            List<String> expected=field.startsWith("version")?(elf?List.of("--version"):windows?List.of("/?"):List.of("-v","-version_details")):(elf?List.of("--help"):windows?List.of("/?"):List.of("-help","--help"));
            List<String> probeArgv=new ArrayList<>(List.of(launch.executionPath().toString()));probeArgv.addAll(expected);same(probeArgv,probe.get("actual_argv"),"actual qualification probe argv");
        }
        Map<String,Object> order=guard.readNativeAdmissionContent(content(startup.get("actual_dependency_order_ref")));same("ACTUAL_NATIVE_LINK_DEPENDENCY_ORDER",order.get("kind"),"approved link input order");same(target.id,order.get("target"),"link input target");
        List<Path> ordered=new ArrayList<>();List<Object> objectRefs=new ArrayList<>();Set<String> inputIds=new java.util.HashSet<>();boolean generated=false;
        for(Object value:Json.array(order.get("actual_ordered_input_refs"))){Map<String,Object> input=Json.object(value);String role=Json.text(input.get("role"));require(Set.of("OBJECT","ARCHIVE","RUNTIME_OBJECT","CRT","LOCKED_LIBRARY","IMPORT_LIBRARY","SDK_STUB").contains(role)&&inputIds.add(Json.text(input.get("input_id"))),"Actual ordered linker input role or identity invalid");
            R8GuardChannel.Ref artifact=content(input.get("artifact_ref"));Path actual=verifiedInputPath(guard,artifact,content(input.get("actual_path_binding_ref")));same(actual.toString(),input.get("argument_path"),"actual ordered input path");ordered.add(actual);
            if(Set.of("OBJECT","ARCHIVE","RUNTIME_OBJECT").contains(role))objectRefs.add(input.get("artifact_ref"));generated|=role.equals("OBJECT");
        }
        require(generated,"Actual native linker input population contains no generated object");same(payload.get("input_objects"),objectRefs,"exact actual object/archive input order");
        String slot=Json.text(payload.get("destination_slot"));Path destination=launch.approvedRoot().resolve(slot).normalize();
        require(entry.admission().outputs().stream().anyMatch(output->output.slot().equals(slot)),"Native image output slot not admitted");
        Path map=null;for(int i=0;i<launch.arguments().size();i++){
            String argument=launch.arguments().get(i);String prefix=elf?"-Map=":windows?"/MAP:":"-map";
            if(elf||windows){if(argument.startsWith(prefix)){require(map==null,"Repeated linker map path");map=Path.of(argument.substring(prefix.length()));}}
            else if(argument.equals(prefix)){require(map==null&&i+1<launch.arguments().size(),"Invalid link map argument");map=Path.of(launch.arguments().get(++i));}
        }
        require(map!=null&&map.isAbsolute()&&map.equals(map.normalize())&&!map.equals(destination),"Actual link map output path unavailable");Path mapPath=map;require(entry.admission().outputs().stream().anyMatch(output->mapPath.equals(launch.approvedRoot().resolve(output.slot()).normalize())),"Actual link map output slot not admitted");
        Path sdkRoot=null;
        if(!elf){Map<String,Object> sdk=guard.readNativeAdmissionContent(content(startup.get("actual_sdk_identity_ref")));same("ACTUAL_NATIVE_SDK_IDENTITY",sdk.get("kind"),"SDK identity");same(target.id,sdk.get("target"),"SDK target");
            R8GuardChannel.Ref sdkProof=content(sdk.get("actual_qualification_ref"));R8HostProviders.PinnedFile approved=host.prepared.install.proofFiles().get(R8HostProviders.ProofRole.SDK_IDENTITY);require(approved!=null,"Actual approved SDK proof unavailable");same(approved.sha256(),sdkProof.sha256(),"approved SDK proof digest");same(approved.sizeBytes(),sdkProof.sizeBytes(),"approved SDK proof extent");guard.verifyNativeAdmissionReference(sdkProof);
            String executionRoot=Json.text(sdk.get("execution_root"));Map<String,Object> approvedScope=guard.readNativeAdmissionContent(sdkProof);same(executionRoot,approvedScope.get("execution_root"),"approved SDK execution root");sdkRoot=Path.of(executionRoot);
        }
        Path exports=null;ContentRef exportFile=ContentRef.read(startup.get("export_file_ref"));
        if(kind==R8Product.ArtifactKind.SHARED_LIBRARY){
            R8GuardChannel.Ref exportRef=content(exportFile.wire());exports=verifiedInputPath(guard,exportRef,content(startup.get("export_file_path_binding_ref")));List<R8NativeLinkCommand.Export> declarations=new ArrayList<>();
            for(Object value:Json.array(startup.get("exports"))){Map<String,Object> raw=Json.object(value);ContentRef declaration=ContentRef.read(raw.get("declaration_ref"));Integer ordinal=raw.get("ordinal")==null?null:Integer.valueOf(Json.text(raw.get("ordinal")));R8NativeLinkCommand.Export item=new R8NativeLinkCommand.Export(Json.text(raw.get("name")),Json.text(raw.get("target_name")),(String)raw.get("version"),ordinal,Boolean.TRUE.equals(raw.get("noname")),declaration);R8NativeLinkCommand.verifyExportDeclaration(item,guard.readNativeAdmissionContent(content(declaration.wire())));declarations.add(item);}
            require(java.util.Arrays.equals(guard.readNativeAdmissionBytes(exportRef),R8NativeLinkCommand.renderExports(target,Json.text(startup.get("image_name")),declarations)),"Actual export-control file differs from declared export population");
        }else require(!exportFile.present()&&Json.array(startup.get("exports")).isEmpty(),"Executable native link has undeclared export-control file");
        List<String> exact=R8NativeLinkCommand.exactArguments(target,kind,(String)startup.get("entry"),(String)startup.get("image_name"),sdkRoot,exports,ordered,destination,mapPath,qualification);
        same(exact,launch.arguments(),"independently reconstructed frozen native linker argument population");
    }
    private static Path verifiedInputPath(R8GuardSupervisor guard,R8GuardChannel.Ref artifact,R8GuardChannel.Ref binding){
        Path actual=guard.nativeAdmissionPath(artifact);Map<String,Object> proof=guard.readNativeAdmissionContent(binding);same("LINK_INPUT_PATH",proof.get("kind"),"actual linker input path proof");same(artifact,content(proof.get("source_ref")),"actual linker input artifact");same(actual.toString(),proof.get("execution_path"),"actual registered linker input path");guard.verifyNativeAdmissionReference(content(proof.get("actual_file_observation_ref")));return actual;
    }
}
