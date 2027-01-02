package aic;

import aic.R8EvidenceStore.ContentRef;
import java.nio.file.Path;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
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
    interface ManagedAuthority {R8EffectBroker.ManagedPlan authorize(R8EffectBroker.Plan plan,R8HostProviders.Launch launch,R8Policy.Grant grant,Map<String,Long> actualCounterBounds,List<R8EffectBroker.FileAllowance> actualFiles,Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> actualEffects,long deadline);}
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
        if(action==R8Policy.Action.LINK||action==R8Policy.Action.SIGN)guard.requireActualLinkIsolation(launch);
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
        if(plan.operation()==R8EffectBroker.Operation.EXECUTE||plan.operation()==R8EffectBroker.Operation.VERIFY)
            addProtectedEntryFiles(guard,plan,grant,launch,roots,effects,slots,files);
        R8EffectBroker.ManagedPlan managed=null;if(plan.operation()==R8EffectBroker.Operation.EXECUTE||plan.operation()==R8EffectBroker.Operation.VERIFY){require(managedAuthority!=null,"Actual protected native managed authority unavailable");managed=managedAuthority.authorize(plan,launch,grant,Map.copyOf(counters),List.copyOf(files),Map.copyOf(effects),deadline);require(managed!=null&&managed.mode()==R8EffectBroker.ManagedMode.PROTECTED_NATIVE,"Actual protected native managed plan unavailable");
            // The verified managed reservation owns these fields and is mirrored into the same run-wide budget.
            for(String field:managed.cumulativeFields())if(counters.containsKey(field)){require(counters.get(field).equals(managed.bounds().get(field)),"Actual native managed counter reservation differs from launch proposal: "+field);counters.remove(field);}
        }
        R8EffectBroker.ReservationPlan reservation=new R8EffectBroker.ReservationPlan(identity,R8Policy.Action.valueOf(plan.operation().name()),null,roots,counters,BigDecimal.ZERO,files,effects,null,managed);
        R8GuardChannel.Ref actor=guard.retainNativeActorPermit(plan.operationId(),Json.text(proposal.get("parent_stage_operation_id")));
        R8NativeSigning.Scope sign=plan.operation()==R8EffectBroker.Operation.SIGN?signingScope(guard,guard.readNativeAdmissionMetadata(plan.payload(),null,null),launch,outputs):null;
        return new Registration(plan.operationId(),plan.actorId(),plan.attemptId(),plan.operation(),plan.payload(),plan.targetOrService(),plan.effectPermissionRef(),plan.rootScopes(),plan.requiredControls(),Instant.parse(plan.expiresAt()),actor,new R8NativeProcessBrokerProvider.Admission(launch,reservation,outputs,sign));
    }
    /** Derive service file slots from the independently acquired typed sources.
     * Worker output reservations cannot stand in for service permissions. */
    private void addProtectedEntryFiles(R8GuardSupervisor guard,R8EffectBroker.Plan plan,R8Policy.Grant grant,
                                        R8HostProviders.Launch launch,List<R8EffectBroker.RootNeed> roots,
                                        Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> effects,Set<String> slots,
                                        List<R8EffectBroker.FileAllowance> files){
        Map<String,Object> run=guard.readNativeAdmissionContent(plan.payload());
        Map<String,Object> runner=guard.readNativeAdmissionContent(content(run.get("runner_ref")));
        Map<String,Object> abi=guard.readNativeAdmissionContent(content(runner.get("abi_witness_plan_ref")));
        if(!abi.containsKey("startup_bank_ref"))return;
        ContentRef materialRef=ContentRef.read(abi.get("startup_bank_ref"));
        Map<String,Object> template=guard.readNativeAdmissionContent(content(materialRef.wire()));
        var material=R8NativeStartupBank.readMaterial(materialRef,template);
        if(material.protectedArguments().isEmpty())return;
        require(Objects.equals(template.get("input_ref"),run.get("input_ref")),"Actual protected startup material belongs to another input");
        Map<String,Object> input=guard.readNativeAdmissionContent(content(run.get("input_ref")));
        Map<String,Object> state=Json.object(input.get("initial_state_ref"));
        require(R8NativeEntryInput.isPlan(state),"Actual protected initialization source is missing");
        require(grant.host()==R8Product.Host.LINUX,"Actual protected entry file authority unavailable on this host");
        ContentRef planRef=ContentRef.read(state.get("value")),signature=ContentRef.read(input.get("signature_ref"));
        guard.requireNativeAcquiredInput(content(planRef.wire()));guard.requireNativeAcquiredInput(content(signature.wire()));
        var initial=R8NativeEntryInput.parsePlan(guard.readNativeAdmissionContent(content(planRef.wire())));
        List<R8NativeEntryInput.Binding> bindings=new ArrayList<>();Set<Path> filePaths=new HashSet<>();
        files.forEach(file->filePaths.add(file.path()));
        Set<String> selectedIds=initial.protectedArguments().stream().map(R8NativeEntryInput.Binding::parameterId).collect(java.util.stream.Collectors.toUnmodifiableSet());
        for(Object raw:Json.array(input.get("arguments"))){
            Map<String,Object> argument=Json.object(raw);String parameter=Json.text(argument.get("parameter_id"));
            if(!selectedIds.contains(parameter))continue;
            ContentRef sourceRef=ContentRef.read(argument.get("typed_value_ref"));guard.requireNativeAcquiredInput(content(sourceRef.wire()));
            var source=R8NativeEntryInput.parseSource(guard.readNativeAdmissionContent(content(sourceRef.wire())));
            require(source.parameterId().equals(parameter)&&source.typeId().equals(argument.get("type_id")),"Actual initial protected source identity differs");
            bindings.add(new R8NativeEntryInput.Binding(parameter,source.typeId(),sourceRef.sha256()));
            R8NativeEntryInput.validateRoot(source,grant);
            if(!"ROOT".equals(source.kind()))continue;
            require(!source.root().startsWith(launch.approvedRoot())&&!launch.approvedRoot().startsWith(source.root()),"Actual protected service root overlaps compiler evidence");
            require(roots.stream().anyMatch(root->root.scope().equals(plan.authorization())&&root.path().equals(source.root())
                    &&root.access()==source.rootAccess()&&root.existing()),"Protected ROOT source is absent from actual launch scope");
            require(effects.keySet().stream().anyMatch(key->Objects.equals(key.resourceId(),source.resourceId())),"Protected ROOT resource is absent from actual effect reservation");
            for(var file:source.files()){
                Path path=file.path(source.root());
                require(roots.stream().anyMatch(root->root.scope().equals(plan.authorization())&&root.path().equals(path)
                        &&root.access()==file.access()&&root.existing()==file.existing()),"Protected file source is absent from actual launch scope");
                require(slots.add(file.slotId())&&filePaths.add(path),"Protected service file conflicts with another native slot");
                Set<String> covering=grant.coveringRootIdentities(file.access(),path,file.existing());
                files.add(new R8EffectBroker.FileAllowance(file.slotId(),path,file.access(),file.existing(),covering,file.existing()?0:1,false));
            }
        }
        R8NativeEntryInput.verifyPlan(initial,Json.text(input.get("entry_id")),signature,bindings);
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
                require(payload.keySet().equals(Set.of("kind","identity","program_sha256","argv")),"Native linker qualification metadata population differs");same("NATIVE_TOOL_QUALIFICATION",payload.get("kind"),"link tool qualification payload");same(scope.identity(),payload.get("identity"),"link tool qualification run");same(argv,payload.get("argv"),"qualification argv");same(launch.executable().sha256(),payload.get("program_sha256"),"qualification executable pin");
                List<String> actual=launch.arguments();R8Product.Target target=host.grant.target();boolean allowed=actual.size()==1&&(R8NativeLinkPreparation.versionArgs(target).contains(actual.get(0))||R8NativeLinkPreparation.helpArgs(target).contains(actual.get(0)));require(allowed,"Unregistered native linker qualification action");
            }
        }else if(entry.operation()==R8EffectBroker.Operation.SIGN){
            same(scope.identity(),payload.get("identity"),"signing run identity");same(host.grant.target().id,payload.get("target_id"),"signing target");
            same(signingScope(guard,payload,launch,entry.admission().outputs()),entry.admission().signingScope(),"actual signing source and fresh destination scope");
        }else{
            R8Schema.ofAsset(R8NativeLinkCommand.SCHEMA).validate("RunAdmission",payload);same(scope.identity(),payload.get("identity"),"native run admission identity");same(host.grant.target().id,Json.object(payload.get("target_profile")).get("id"),"native runner target");same(argv,payload.get("argv"),"admitted native consumer argv");
            R8GuardChannel.Ref actualExecutable=content(payload.get("executable_or_loader_ref"));guard.verifyNativeAdmissionReference(actualExecutable);same(launch.executable().sha256(),actualExecutable.sha256(),"native consumer executable bytes");same(launch.executable().sizeBytes(),actualExecutable.sizeBytes(),"native consumer executable extent");
            same(guard.nativeAdmissionPath(actualExecutable),launch.executionPath(),"retained native consumer executable path");
            for(String key:List.of("artifact_ref","input_ref","runner_ref","authorization_ref","guard_proof_ref","workdir_root_ref"))guard.verifyNativeAdmissionReference(content(payload.get(key)));
            for(Object input:Json.array(payload.get("dependency_refs")))guard.verifyNativeAdmissionReference(content(input));
            same(scope.authorization(),content(payload.get("authorization_ref")),"native run actual authorization");same(scope.workerBinding(),content(payload.get("guard_proof_ref")),"native run actual guard binding");same(scope.resourceProfile().sha256(),Json.object(payload.get("resource_profile")).get("sha256"),"native run actual resource profile");same(host.grant.host().id,Json.object(payload.get("host_profile")).get("id"),"native run actual host");
            Map<String,Object> runner=guard.readNativeAdmissionContent(content(payload.get("runner_ref")));same("ACTUAL_SCOPED_NATIVE_RUNNER",runner.get("kind"),"actual native runner record");same("ADMITTED_PLAN",runner.get("state"),"native runner admission state");same("LOCAL_NATIVE",runner.get("execution_kind"),"actual local native guard route");same(scope.providerProfile(),content(runner.get("actual_provider_profile_ref")),"actual runner provider scope");same(payload.get("target_profile"),runner.get("target_profile"),"native runner target profile");same(payload.get("host_profile"),runner.get("host_profile"),"native runner host profile");same(actualExecutable,content(runner.get("actual_executable_ref")),"actual runner executable occurrence");same(launch.executionPath().toString(),runner.get("program_path"),"actual runner execution path");guard.verifyNativeAdmissionReference(content(runner.get("abi_witness_plan_ref")));
            ContentRef original=ContentRef.read(payload.get("artifact_ref")),executableRef=ContentRef.read(payload.get("executable_or_loader_ref")),consumerRef=ContentRef.read(payload.get("consumer_ref"));String kind=Json.text(payload.get("artifact_kind"));
            var actualImage=R8NativeRunnerPreparation.validateLinkEvidence(Json.object(runner.get("native_link_evidence")),executableRef,
                    host.grant.target(),scope.identity(),ref->guard.readNativeAdmissionContent(content(ref.wire())));
            verifyStableNativeClosure(guard,actualImage);
            List<ContentRef> admittedDependencies=Json.array(payload.get("dependency_refs")).stream().map(ContentRef::read).toList();
            List<ContentRef> expectedDependencies=actualImage.dependencies();
            if(kind.equals("SHARED_LIBRARY_CONSUMER")){
                Map<String,Object> consumer=guard.readNativeAdmissionContent(content(consumerRef.wire()));
                var shared=R8NativeRunnerPreparation.validateSharedConsumer(consumer,actualImage,original,ContentRef.read(runner.get("abi_witness_plan_ref")),
                        host.grant.target(),scope.identity(),ref->guard.readNativeAdmissionContent(content(ref.wire())));
                verifyStableNativeClosure(guard,shared);
                R8NativeRunnerPreparation.verifyRuntimeImage(shared,host.grant.target(),R8Product.ArtifactKind.SHARED_LIBRARY,
                        ref->guard.readNativeAdmissionContent(content(ref.wire())),ref->guard.readNativeArtifactBytes(content(ref.wire())),
                        host.grant.profile(),()->{if(!Instant.now().isBefore(entry.expiry()))throw new AicException("E_DEADLINE","Native shared image admission deadline expired");});
                expectedDependencies=expectedDependencies.stream().filter(ref->!ref.equals(original)).toList();
            }
            if(kind.equals("OBJECT_CONSUMER")||kind.equals("STATIC_LIBRARY_CONSUMER")){
                Map<String,Object> consumer=guard.readNativeAdmissionContent(content(consumerRef.wire()));
                R8NativeRunnerPreparation.validateRelocatableConsumer(consumer,actualImage,
                        kind.equals("OBJECT_CONSUMER")?R8Product.ArtifactKind.OBJECT:R8Product.ArtifactKind.STATIC_LIBRARY,
                        original,ContentRef.read(runner.get("abi_witness_plan_ref")),host.grant.target(),scope.identity(),
                        ref->guard.readNativeAdmissionContent(content(ref.wire())),ref->guard.readNativeArtifactBytes(content(ref.wire())),host.grant.profile(),
                        ()->{if(!Instant.now().isBefore(entry.expiry()))throw new AicException("E_DEADLINE","Native relocatable consumer admission deadline expired");});
            }
            require(admittedDependencies.size()==expectedDependencies.size()&&new HashSet<>(admittedDependencies).equals(new HashSet<>(expectedDependencies)),
                    "Native admission dependency population differs from validated linked image");
            R8NativeRunnerPreparation.verifyRuntimeImage(actualImage,host.grant.target(),R8Product.ArtifactKind.EXE,
                    ref->guard.readNativeAdmissionContent(content(ref.wire())),ref->guard.readNativeArtifactBytes(content(ref.wire())),
                    host.grant.profile(),()->{if(!Instant.now().isBefore(entry.expiry()))throw new AicException("E_DEADLINE","Native image admission deadline expired");});
            if(kind.equals("EXE")){same(original,executableRef,"direct native executable source");require(!consumerRef.present(),"Direct executable has an independent consumer substitution");}
            else{guard.verifyNativeAdmissionReference(content(consumerRef.wire()));Map<String,Object> consumer=guard.readNativeAdmissionContent(content(consumerRef.wire()));same(original.wire(),consumer.get("original_artifact_ref"),"independent native consumer original artifact");same(executableRef.wire(),consumer.get("executable_ref"),"independent native consumer executable");same(kind,consumer.get("artifact_kind"),"independent native consumer route");require(!original.equals(executableRef),"Non-executable artifact cannot act as its own native consumer");if(consumer.containsKey("abi_witness_plan_ref"))same(runner.get("abi_witness_plan_ref"),consumer.get("abi_witness_plan_ref"),"independent consumer ABI witness plan");}
            Map<String,Object> root=guard.readNativeAdmissionContent(content(payload.get("workdir_root_ref")));same("ACTUAL_NATIVE_WORKDIR_ROOT",root.get("kind"),"native root evidence kind");same(scope.identity().get("run_id"),root.get("run_id"),"native root run");same(host.grant.authorizationDigest(),root.get("authorization_sha256"),"native root authorization");same(launch.approvedRoot().toString(),root.get("approved_root"),"native actual output root");same(launch.workingDirectory().toString(),root.get("working_directory"),"native actual working directory");same(R8Policy.stableDirectoryIdentity(launch.approvedRoot()),root.get("approved_root_identity"),"native actual output root generation");same(R8Policy.stableDirectoryIdentity(launch.workingDirectory()),root.get("working_directory_identity"),"native actual work directory generation");same(host.grant.approvedRoot(R8Policy.RootAccess.CREATE_PRIVATE,launch.approvedRoot(),true).stableIdentity(),root.get("grant_root_identity"),"native granted root identity");
            Map<String,Object> env=guard.readNativeAdmissionContent(content(payload.get("authorized_env_ref")));same("ACTUAL_NATIVE_AUTHORIZED_ENVIRONMENT",env.get("kind"),"native authorized environment record");same(scope.identity().get("run_id"),env.get("run_id"),"native environment run");same(host.grant.authorizationDigest(),env.get("authorization_sha256"),"native environment authorization");Map<String,Object> hashes=new LinkedHashMap<>();launch.environment().forEach((key,value)->hashes.put(key,Archive.sha256(value.getBytes(java.nio.charset.StandardCharsets.UTF_8))));same(hashes,env.get("value_sha256"),"exact native authorized environment values");
            ContentRef input=ContentRef.read(payload.get("input_ref"));Map<String,Object> inputBinding=guard.readNativeAdmissionContent(content(runner.get("input_binding_ref")));R8NativeRunnerPreparation.validateInputBinding(inputBinding,input,argv,launch.stdin());if(launch.stdin()!=null)same(guard.nativeAdmissionPath(content(input.wire())),launch.stdin(),"actual native stdin occurrence path");else{Map<String,Object> materialized=guard.readNativeAdmissionContent(content(inputBinding.get("typed_argument_plan_ref")));same("ACTUAL_NATIVE_ARGUMENT_MATERIALIZATION",materialized.get("kind"),"actual native argument producer");same(input.wire(),materialized.get("input_ref"),"native argument materialization input");same(argv,materialized.get("argv"),"native argument materialization actual argv");}
        }
    }
    private R8NativeSigning.Scope signingScope(R8GuardSupervisor guard,Map<String,Object> payload,R8HostProviders.Launch launch,List<R8NativeProcessBrokerProvider.Output> outputs){
        R8InstalledNativeSigning.verifyApproved(guard,host,payload,launch);
        R8GuardChannel.Ref signer=content(payload.get("signer_profile_ref"));Map<String,Object> profile=guard.readNativeAdmissionMetadata(signer,null,null);
        R8NativeSigning.validatePlan(payload,profile);same(launch.executionPath().toString(),profile.get("tool_path"),"actual signer tool path");same(launch.executable().sha256(),profile.get("tool_sha256"),"actual signer tool digest");
        R8GuardChannel.Ref original=content(payload.get("original_artifact_ref"));guard.requireActualSignSource(original,R8Product.ArtifactKind.from(Json.text(payload.get("artifact_kind"))));Path source=guard.nativeAdmissionPath(original);Map<String,Object> structure=guard.readNativeAdmissionContent(content(payload.get("original_structure_ref")));same(original,content(structure.get("image_ref")),"unsigned image structure and exact source");
        String signedSlot=Json.text(payload.get("signed_slot"));Path destination=launch.approvedRoot().resolve(signedSlot).normalize();require(!destination.equals(source)&&outputs.stream().anyMatch(output->output.slot().equals(signedSlot)),"Signer requires a distinct fresh reserved output slot");
        same(R8NativeSigning.signerArguments(host.grant.target(),profile,destination),launch.arguments(),"independently reconstructed signer argv");
        return new R8NativeSigning.Scope(original,source,R8Policy.stableFileIdentity(source),signedSlot,destination,signer,profile);
    }

    private void verifyLinkArguments(R8GuardSupervisor guard,Registration entry,Map<String,Object> payload,R8GuardChannel.Ref tool,R8GuardChannel.Ref executable){
        R8Product.Target target=host.grant.target();R8Product.ArtifactKind kind=R8Product.ArtifactKind.valueOf(Json.text(payload.get("artifact_kind")));R8HostProviders.Launch launch=entry.admission().launch();
        boolean elf=target==R8Product.Target.T_LX||target==R8Product.Target.T_LA||target==R8Product.Target.T_LR,windows=target==R8Product.Target.T_WX||target==R8Product.Target.T_WA;
        Map<String,Object> startup=guard.readNativeAdmissionContent(content(payload.get("startup_and_export_ref")));same("ACTUAL_NATIVE_STARTUP_AND_EXPORT",startup.get("kind"),"startup admission");same(target.id,startup.get("target"),"startup target");same(kind.name(),startup.get("artifact_kind"),"startup artifact");same(tool,content(startup.get("actual_tool_identity_ref")),"startup tool");
        Map<String,Object> qualification=guard.readNativeAdmissionContent(content(startup.get("actual_tool_qualification_ref")));same("ADMITTED_NATIVE_LINKER",qualification.get("kind"),"tool qualification");same("OBSERVED",qualification.get("state"),"tool qualification state");same(target.id,qualification.get("target_id"),"qualified tool target");same(launch.executionPath().toString(),qualification.get("execution_path"),"qualified tool path");same(executable,content(qualification.get("actual_executable_ref")),"qualified tool executable");
        Map<String,Object> installation=guard.readNativeAdmissionContent(content(qualification.get("actual_installation_ref")));
        same("ACTUAL_HOST_LINKER_INSTALLATION",installation.get("kind"),"native linker installation kind");same(host.grant.host().id,installation.get("host"),"native linker host");same(target.id,installation.get("target"),"native linker installation target");
        R8GuardChannel.Ref hostInputs=content(installation.get("native_host_inputs_ref"));Map<String,Object> provider=guard.readNativeAdmissionContent(guard.nativeAdmissionScope().providerProfile());require(Json.array(provider.get("source_evidence_refs")).stream().map(R8GuardChannel.Ref::read).anyMatch(hostInputs::equals),"Native linker host inputs do not occur in the actual guarded provider profile");
        Map<String,Object> hostWitness=guard.readNativeAdmissionContent(hostInputs);same("ACTUAL_NATIVE_LINK_HOST_INPUTS",hostWitness.get("kind"),"actual host input witness");same("ADMITTED",hostWitness.get("state"),"actual host input witness state");same(host.prepared.installationDigest(),hostWitness.get("installation_sha256"),"actual host input installation identity");same(host.grant.authorizationDigest(),hostWitness.get("authorization_sha256"),"actual host input authorization");same(host.grant.host().id,hostWitness.get("host_id"),"actual host input host");same(target.id,hostWitness.get("target_id"),"actual host input target");
        same(host.prepared.installationDigest(),installation.get("installation_sha256"),"native linker approved installation identity");same(host.prepared.approvalRecord,installation.get("host_approval"),"native linker actual approval record");
        same(launch.executionPath().toString(),installation.get("execution_path"),"native linker installation execution path");same(executable,content(installation.get("actual_executable_ref")),"native linker installation executable");same(host.prepared.install.facts().nativeArchitecture().name(),installation.get("actual_host_architecture"),"native linker actual host architecture");same(host.prepared.install.facts().actualOsBuild(),installation.get("actual_host_build"),"native linker actual OS build");
        Map<String,Object> executableObservation=Json.object(installation.get("actual_program"));same(launch.executable().path().toString(),executableObservation.get("physical_path"),"native linker approved physical image");same(launch.executable().sha256(),executableObservation.get("sha256"),"native linker observed executable digest");same(launch.executable().sizeBytes(),R8Budget.unsigned(executableObservation.get("size_bytes")),"native linker observed executable extent");same(R8Policy.stableFileIdentity(launch.executable().path()),executableObservation.get("file_identity"),"native linker actual executable generation");
        require(Json.array(hostWitness.get("programs")).stream().map(Json::object).filter(row->launch.executionPath().toString().equals(row.get("execution_path"))&&"LINK_TOOL".equals(row.get("role"))).anyMatch(row->executable.equals(R8GuardChannel.Ref.read(row.get("actual_binary_ref")))&&List.of("physical_path","sha256","size_bytes","file_identity").stream().allMatch(field->Objects.equals(row.get(field),executableObservation.get(field)))),"Actual guarded native linker witness does not bind selected executable occurrence");
        require(Json.array(provider.get("source_evidence_refs")).stream().map(R8GuardChannel.Ref::read).anyMatch(executable::equals),"Selected linker executable is absent from the actual provider input population");
        for(String field:List.of("version_terminal_ref","map_option_terminal_ref")){
            R8GuardChannel.Ref observed=content(qualification.get(field));guard.verifyControllerNativeProof(observed);Map<String,Object> probe=guard.readNativeAdmissionMetadata(observed,null,null);same("AIC.NativeProcessTerminal/1",probe.get("schema"),"tool probe schema");same("COMPLETE",probe.get("guard_status"),"tool probe guard");same("COMPLETED",probe.get("effect"),"tool probe effect");same(executable.sha256(),probe.get("actual_program_sha256"),"tool probe executable");
            same(host.providerId(),probe.get("provider_id"),"tool probe actual provider");require(Boolean.TRUE.equals(probe.get("started"))&&probe.get("observed_exit_code") instanceof Number,"Actual tool probe completion and exit observation required");
            List<String> allowed=field.startsWith("version")?R8NativeLinkPreparation.versionArgs(target):R8NativeLinkPreparation.helpArgs(target);
            List<String> probeArgv=Json.array(probe.get("actual_argv")).stream().map(Json::text).toList();
            require(probeArgv.size()==2&&launch.executionPath().toString().equals(probeArgv.get(0))&&allowed.contains(probeArgv.get(1)),"Actual qualification probe argv differs from admitted single version/help probe");
            R8GuardChannel.Ref output=content(qualification.get(field.startsWith("version")?"version_output_record_ref":"map_option_output_record_ref"));
            String actualText=qualificationOutput(guard,observed,probe,output);
            if(field.startsWith("version"))same(R8NativeLinkPreparation.version(target,actualText),qualification.get("actual_version"),"native linker version independently derived from actual output");
            else require(R8NativeLinkPreparation.hasMapOption(target,actualText),"Actual linker help output does not establish the adopted map option");
        }
        Map<String,Object> order=guard.readNativeAdmissionContent(content(startup.get("actual_dependency_order_ref")));same("ACTUAL_NATIVE_LINK_DEPENDENCY_ORDER",order.get("kind"),"approved link input order");same(target.id,order.get("target"),"link input target");same(kind.name(),order.get("artifact_kind"),"link input artifact kind");
        Map<String,Object> orderApproval=guard.readNativeAdmissionContent(content(order.get("approved_startup_order_ref")));
        same("APPROVED_NATIVE_STARTUP_ORDER",orderApproval.get("kind"),"native startup order kind");same("ADMITTED",orderApproval.get("state"),"native startup order state");same(host.grant.authorizationDigest(),orderApproval.get("authorization_sha256"),"native startup authorization");same(target.id,orderApproval.get("target_id"),"native startup target");same(kind.name(),orderApproval.get("artifact_kind"),"native startup artifact kind");
        for(String field:List.of("entry","image_name","initial_crt","runtime_and_libraries","final_crt"))same(startup.get(field),orderApproval.get(field),"native startup order "+field);
        Map<String,Object> approvedSelection=null;
        Map<String,Map<String,Object>> approvedRegistrations=new LinkedHashMap<>();
        R8GuardChannel.Ref approvedSource=null;
        if(orderApproval.containsKey("approved_sdk_source_ref")){
            approvedSource=content(orderApproval.get("approved_sdk_source_ref"));
            require(approvedSource.equals(providerSource(provider,"host-proof-SDK_IDENTITY")),"Startup order is not bound to the actual approved SDK installation");
            approvedSelection=Json.object(Json.object(guard.readNativeAdmissionContent(approvedSource).get("native_target_installation")).get("native_link_inputs"));
            Map<String,String> approvedIds=new LinkedHashMap<>();
            for(Object raw:Json.array(approvedSelection.get("registrations"))){Map<String,Object> row=Json.object(raw);String id=Json.text(row.get("id")),resolved="native-installed-"+id+"-resolution";require(approvedIds.putIfAbsent(id,resolved)==null&&approvedRegistrations.putIfAbsent(resolved,row)==null,"Repeated approved installed registration");}
            for(Object raw:Json.array(Json.object(approvedSelection.get("sdk")).getOrDefault("stubs",List.of()))){String id=Json.text(Json.object(raw).get("id"));require(approvedIds.putIfAbsent(id,id)==null,"Repeated approved installed SDK stub");}
            List<Map<String,Object>> matching=Json.array(approvedSelection.get("startup_orders")).stream().map(Json::object).filter(row->kind.name().equals(row.get("artifact_kind"))).toList();require(matching.size()==1,"Actual installation lacks one exact approved startup order");
            Map<String,Object> approvedOrder=matching.get(0);
            for(String field:List.of("entry","image_name"))same(approvedOrder.get(field),startup.get(field),"approved startup "+field);
            for(String field:List.of("initial_crt","runtime_and_libraries","final_crt")){
                List<String> expected=new ArrayList<>();for(Object item:Json.array(approvedOrder.get(field))){String id=approvedIds.get(Json.text(item));require(id!=null,"Installed startup registration unavailable");expected.add(id);}same(expected,startup.get(field),"approved installed startup "+field);
            }
        }
        Map<String,Object> d10=guard.readNativeAdmissionContent(content(order.get("actual_d10_binding_ref")));boolean independent="ACTUAL_NATIVE_CONSUMER_LINK_BINDINGS".equals(d10.get("kind"));
        require(independent||"ACTUAL_D10_NATIVE_LINK_BINDINGS".equals(d10.get("kind")),"Actual native dependency binding differs");same(target.id,d10.get("target"),"native dependency target");
        if(independent){
            require(kind==R8Product.ArtifactKind.EXE&&host.grant.operation()==R8Product.Operation.RUN,"Same-run independent consumer must use authorized EXE link");
            Map<String,Object> base=guard.readNativeAdmissionContent(content(d10.get("actual_original_binding_ref")));same("ACTUAL_D10_NATIVE_LINK_BINDINGS",base.get("kind"),"Original consumer source D10 binding");
            for(String field:List.of("target","module_graph_ref","native_declaration_plan_ref","actual_approved_selections"))same(base.get(field),d10.get(field),"Original consumer binding scope: "+field);
            List<Object> exact=new ArrayList<>(Json.array(base.get("locked_native_artifacts")));exact.add(d10.get("actual_consumer_source"));same(exact,d10.get("locked_native_artifacts"),"Exact original native consumer and dependency population");
            Map<String,Object> bridge=guard.readNativeAdmissionContent(content(d10.get("actual_consumer_caller_ref")));same("ACTUAL_NATIVE_CONSUMER_SOURCE",bridge.get("kind"),"Actual encoded independent consumer source");same(guard.nativeAdmissionScope().identity(),bridge.get("identity"),"Actual consumer source run");same(Json.object(d10.get("actual_consumer_source")).get("artifact_ref"),bridge.get("original_artifact_ref"),"Actual independent caller original artifact");
        }
        Map<String,Object> graph=guard.readNativeAdmissionContent(content(d10.get("module_graph_ref")));
        same("ResolvedModuleGraph",graph.get("kind"),"actual resolved native module graph");same(target.id,graph.get("target"),"actual resolved graph target");
        same(graph.get("native_link_plan"),d10.get("native_declaration_plan_ref"),"actual graph-bound native declaration plan");
        Map<String,Object> declarationsPlan=guard.readNativeAdmissionContent(content(d10.get("native_declaration_plan_ref")));
        var approvedOrder=new R8NativeLinkPreparation.StartupOrder((String)startup.get("entry"),(String)startup.get("image_name"),
                Json.array(startup.get("initial_crt")).stream().map(Json::text).toList(),Json.array(startup.get("runtime_and_libraries")).stream().map(Json::text).toList(),
                Json.array(startup.get("final_crt")).stream().map(Json::text).toList(),ContentRef.read(order.get("approved_startup_order_ref")));
        List<String> declaredNativeInputs=R8NativeLinkPreparation.declaredNativeInputs(declarationsPlan,d10,approvedOrder);
        same(declaredNativeInputs,order.get("actual_declared_native_input_order"),"actual D10 native dependency input order");
        Map<String,Map<String,Object>> locked=new LinkedHashMap<>();
        for(Object value:Json.array(d10.get("locked_native_artifacts"))){Map<String,Object> row=Json.object(value);require(locked.putIfAbsent(Json.text(row.get("id")),row)==null,"Repeated actual D10 native dependency identity");}
        Set<String> originalIds=new java.util.HashSet<>();
        for(Object value:Json.array(order.get("actual_acquired_originals"))){Map<String,Object> original=Json.object(value);String id=Json.text(original.get("id"));Map<String,Object> binding=locked.get(id);require(binding!=null&&originalIds.add(id),"Native acquired source is absent or repeated in actual D10 binding");same(binding.get("role"),original.get("role"),"native acquired source role");same(binding.get("dependency_lock_ref"),original.get("lock_ref"),"native acquired source lock");same(binding.get("actual_resolution_ref"),original.get("resolution_ref"),"native acquired source resolution");
            ContentRef artifact=ContentRef.read(binding.get("artifact_ref"));guard.verifyNativeAdmissionReference(content(artifact.wire()));Map<String,Object> lock=guard.readNativeAdmissionContent(content(original.get("lock_ref"))),resolution=guard.readNativeAdmissionContent(content(original.get("resolution_ref")));
            Map<String,Object> acquisition=R8NativeLinkBindings.verifyResolution(artifact,ContentRef.read(original.get("lock_ref")),lock,resolution,target,guard.nativeAdmissionScope().identity(),ref->guard.readNativeAdmissionContent(content(ref.wire()))),readback=Json.object(original.get("original_readback"));
            verifyStableAcquisitionProof(guard,resolution,acquisition);
            same(artifact.wire(),acquisition.get("content_ref"),"native acquisition bytes");same(acquisition.get("absolute_path"),readback.get("physical_path"),"native acquisition path");same(acquisition.get("file_identity"),readback.get("file_identity"),"native acquisition file identity");same(acquisition.get("root_identity"),readback.get("root_identity"),"native acquisition root");
            if(approvedSelection!=null&&approvedRegistrations.containsKey(id)){
                Map<String,Object> registration=approvedRegistrations.get(id);same(approvedSource,content(lock.get("approved_sdk_source_ref")),"installed dependency approval source");same(registration.get("id"),lock.get("approved_registration_id"),"installed approved registration identity");same(registration.get("role"),binding.get("role"),"approved installed dependency role");verifyPin(artifact,Json.object(registration.get("file")),readback);
                same(providerSource(provider,"native-installed-registration-"+registration.get("id")),content(artifact.wire()),"approved acquired registration occurrence");
            }
            if(Boolean.TRUE.equals(resolution.get("native_consumer_source"))){
                require(independent&&Objects.equals(Json.object(d10.get("actual_consumer_source")).get("id"),id),"Same-run consumer dependency outside exact source selection");verifyConsumerAcquisition(guard,artifact,lock,resolution,acquisition);R8NativeLinkPreparation.verifyPrivateConsumerIdentity(host.grant,artifact,readback);
            }else R8NativeLinkPreparation.verifyOriginalIdentity(host.grant,artifact,readback);
        }
        same(locked.keySet(),originalIds,"exact actual acquired native dependency population");
        require(originalIds.containsAll(approvedRegistrations.keySet()),"Approved installed registration population is incomplete");
        Map<String,Object> symbols=guard.readNativeAdmissionContent(content(payload.get("orders_and_symbols_ref")));
        same("SELECTED_NATIVE_OBJECT_ORDER_AND_SYMBOLS",symbols.get("kind"),"selected object's actual order contract");same(order.get("actual_staged_selection_ref"),symbols.get("actual_group_selection_ref"),"native object selection identity");
        Map<String,R8GuardChannel.Ref> selected=new LinkedHashMap<>();
        for(Object value:Json.array(symbols.get("actual_staged_object_order"))){Map<String,Object> row=Json.object(value);R8GuardChannel.Ref object=content(row.get("object_ref"));guard.verifyNativeAdmissionReference(object);require(selected.putIfAbsent(Json.text(row.get("object_id")),object)==null,"Repeated actual selected native object");}
        List<String> exactOrder=new ArrayList<>();for(Object value:Json.array(startup.get("initial_crt")))exactOrder.add(Json.text(value));exactOrder.addAll(selected.keySet());exactOrder.addAll(declaredNativeInputs);for(Object value:Json.array(startup.get("runtime_and_libraries")))exactOrder.add(Json.text(value));for(Object value:Json.array(startup.get("final_crt")))exactOrder.add(Json.text(value));
        List<String> observedOrder=new ArrayList<>();List<Path> ordered=new ArrayList<>();List<Object> objectRefs=new ArrayList<>();Set<String> inputIds=new java.util.HashSet<>();boolean generated=false;
        for(Object value:Json.array(order.get("actual_ordered_input_refs"))){Map<String,Object> input=Json.object(value);String role=Json.text(input.get("role"));require(Set.of("OBJECT","ARCHIVE","RUNTIME_OBJECT","CRT","LOCKED_LIBRARY","IMPORT_LIBRARY","SDK_STUB").contains(role)&&inputIds.add(Json.text(input.get("input_id"))),"Actual ordered linker input role or identity invalid");
            String id=Json.text(input.get("input_id"));R8GuardChannel.Ref artifact=content(input.get("artifact_ref"));Path actual=verifiedInputPath(guard,artifact,content(input.get("actual_path_binding_ref")));same(actual.toString(),input.get("argument_path"),"actual ordered input path");ordered.add(actual);observedOrder.add(id);
            if(locked.containsKey(id)){same(locked.get(id).get("role"),role,"ordered acquired input role");same(content(locked.get(id).get("artifact_ref")),artifact,"ordered acquired input bytes");}
            else if(role.equals("OBJECT")){same(selected.get(id),artifact,"ordered generated object from actual staged selection");}
            else {require(role.equals("SDK_STUB"),"Ordered native input has no actual acquired dependency or generated object");if(approvedSelection!=null)same(providerSource(provider,"native-installed-stub-"+id),artifact,"ordered installed SDK stub occurrence");}
            if(Set.of("OBJECT","ARCHIVE","RUNTIME_OBJECT").contains(role))objectRefs.add(input.get("artifact_ref"));generated|=selected.containsKey(id)&&role.equals("OBJECT");
        }
        require(generated,"Actual native linker input population contains no generated object");same(exactOrder,observedOrder,"exact selected object/CRT/dependency startup order");same(payload.get("input_objects"),objectRefs,"exact actual object/archive input order");
        String slot=Json.text(payload.get("destination_slot"));Path destination=launch.approvedRoot().resolve(slot).normalize();
        require(entry.admission().outputs().stream().anyMatch(output->output.slot().equals(slot)),"Native image output slot not admitted");
        Path map=null;for(int i=0;i<launch.arguments().size();i++){
            String argument=launch.arguments().get(i);String prefix=elf?"-Map=":windows?"/MAP:":"-map";
            if(elf||windows){if(argument.startsWith(prefix)){require(map==null,"Repeated linker map path");map=Path.of(argument.substring(prefix.length()));}}
            else if(argument.equals(prefix)){require(map==null&&i+1<launch.arguments().size(),"Invalid link map argument");map=Path.of(launch.arguments().get(++i));}
        }
        require(map!=null&&map.isAbsolute()&&map.equals(map.normalize())&&!map.equals(destination),"Actual link map output path unavailable");Path mapPath=map;require(entry.admission().outputs().stream().anyMatch(output->mapPath.equals(launch.approvedRoot().resolve(output.slot()).normalize())),"Actual link map output slot not admitted");
        same(List.of(startup.get("actual_sdk_identity_ref"),startup.get("actual_loader_identity_ref")),payload.get("sdk_and_loader_refs"),"native link SDK and loader population");
        Map<String,Object> sdk=guard.readNativeAdmissionContent(content(startup.get("actual_sdk_identity_ref")));same("ACTUAL_NATIVE_SDK_IDENTITY",sdk.get("kind"),"SDK identity");same(target.id,sdk.get("target"),"SDK target");
        R8GuardChannel.Ref sdkProof=content(sdk.get("actual_qualification_ref"));R8HostProviders.PinnedFile approved=host.prepared.install.proofFiles().get(R8HostProviders.ProofRole.SDK_IDENTITY);require(approved!=null,"Actual approved SDK proof unavailable");same(approved.sha256(),sdkProof.sha256(),"approved SDK proof digest");same(approved.sizeBytes(),sdkProof.sizeBytes(),"approved SDK proof extent");guard.verifyNativeAdmissionReference(sdkProof);
        Map<String,Object> actualSdkPin=Json.object(hostWitness.get("sdk_pin")),sdkReadback=Json.object(sdk.get("actual_qualification_file_readback"));for(String field:List.of("physical_path","sha256","size_bytes","file_identity"))same(actualSdkPin.get(field),sdkReadback.get(field),"actual guarded SDK pin "+field);same(R8Policy.stableFileIdentity(approved.path()),sdkReadback.get("file_identity"),"actual SDK proof file generation");
        String executionRoot=Json.text(sdk.get("execution_root"));Map<String,Object> approvedScope=guard.readNativeAdmissionContent(sdkProof);
        ContentRef versionFile;
        if(approvedSelection!=null){
            same(approvedSource,sdkProof,"installed SDK startup approval identity");approvedScope=Json.object(approvedSelection.get("sdk"));
            versionFile=ContentRef.read(sdk.get("actual_version_file_ref"));same(providerSource(provider,"native-installed-sdk-version"),content(versionFile.wire()),"approved acquired SDK version occurrence");verifyPin(versionFile,Json.object(approvedScope.get("version_file")),Json.object(sdk.get("actual_version_file")));
            Map<String,Object> observations=guard.readNativeAdmissionContent(providerSource(provider,"native-installed-link-acquisitions"));same(sdkProof.sha256(),observations.get("approved_sdk_sha256"),"actual installed acquisition approval");same(host.grant.authorizationDigest(),observations.get("authorization_sha256"),"actual installed acquisition authorization");same(target.id,observations.get("target_id"),"actual installed acquisition target");same(sdk.get("physical_root"),observations.get("sdk_root"),"actual installed SDK root");same(sdk.get("actual_root_identity"),observations.get("sdk_root_identity"),"actual installed SDK root identity");
            Map<String,Map<String,Object>> declaredStubs=new LinkedHashMap<>();for(Object raw:Json.array(approvedScope.getOrDefault("stubs",List.of()))){Map<String,Object> row=Json.object(raw);require(declaredStubs.putIfAbsent(Json.text(row.get("id")),row)==null,"Repeated approved SDK stub");}
            for(Object raw:Json.array(sdk.get("actual_sdk_stubs"))){Map<String,Object> row=Json.object(raw);String id=Json.text(row.get("id"));Map<String,Object> declaration=declaredStubs.remove(id);require(declaration!=null,"Unexpected observed SDK stub");ContentRef artifact=ContentRef.read(row.get("artifact_ref"));same(providerSource(provider,"native-installed-stub-"+id),content(artifact.wire()),"approved SDK stub acquisition");same(declaration.get("install_name"),Json.object(row.get("actual_observation")).get("actual_install_name"),"approved SDK stub install name");Map<String,Object> observed=Json.object(row.get("actual_original_file"));verifyPin(artifact,Json.object(declaration.get("file")),observed);R8NativeLinkPreparation.verifyOriginalIdentity(host.grant,artifact,observed);same(content(artifact.wire()),content(guard.readNativeAdmissionContent(content(row.get("input_binding_ref"))).get("source_ref")),"actual SDK stub input binding");}
            require(declaredStubs.isEmpty(),"Approved SDK stub observations incomplete");
        }else{
            same("ACTUAL_NATIVE_SDK_QUALIFICATION",approvedScope.get("kind"),"approved SDK qualification");same("OBSERVED",approvedScope.get("state"),"actual SDK qualification state");same(target.id,approvedScope.get("target_id"),"actual SDK qualification target");versionFile=ContentRef.read(approvedScope.get("version_file_ref"));
        }
        same(executionRoot,approvedScope.get("execution_root"),"approved SDK execution root");same(sdk.get("physical_root"),approvedScope.get("physical_root"),"approved SDK physical root");same(sdk.get("sdk_version"),approvedScope.get("sdk_version"),"approved SDK version");
        guard.verifyNativeAdmissionReference(content(versionFile.wire()));R8NativeLinkPreparation.verifyOriginalIdentity(host.grant,versionFile,Json.object(sdk.get("actual_version_file")));
        Path sdkRoot=Path.of(executionRoot);
        Map<String,Object> loader=guard.readNativeAdmissionContent(content(startup.get("actual_loader_identity_ref")));same("ACTUAL_NATIVE_LOADER_IDENTITY",loader.get("kind"),"actual loader identity");same(target.id,loader.get("target"),"actual loader target");ContentRef loaderImage=ContentRef.read(loader.get("actual_file_ref"));guard.verifyNativeAdmissionReference(content(loaderImage.wire()));R8NativeLinkPreparation.verifyOriginalIdentity(host.grant,loaderImage,Json.object(loader.get("actual_file_observation")));
        if(approvedSelection!=null){
            Path sdkPhysical=Path.of(Json.text(approvedScope.get("physical_root")));Path mapped=sdkRoot;
            if(host.prepared.install.facilities() instanceof R8HostProviders.LinuxFacilities linux&&!sdkRoot.startsWith(host.prepared.install.workingRoot()))mapped=linux.isolationRoot().resolve(sdkRoot.toString().substring(1)).normalize();
            same(sdkPhysical,mapped,"approved SDK execution/physical mapping");same(host.grant.approvedRoot(R8Policy.RootAccess.READ_ONLY,sdkPhysical,true).stableIdentity(),sdk.get("actual_root_identity"),"actual SDK approved root identity");
            Map<String,Object> declaration=Json.object(approvedSelection.get("loader"));same(declaration.get("native_path"),loader.get("native_path"),"approved target loader path");same(providerSource(provider,"native-installed-loader"),content(loaderImage.wire()),"approved actual loader occurrence");verifyPin(loaderImage,Json.object(declaration.get("file")),Json.object(loader.get("actual_file_observation")));
            Map<String,Object> version=guard.readNativeAdmissionContent(content(loader.get("actual_loader_version_ref")));same("ACTUAL_NATIVE_LOADER_VERSION",version.get("kind"),"actual loader version kind");same("OBSERVED",version.get("state"),"actual loader version state");same(loaderImage.wire(),version.get("actual_file_ref"),"actual loader version image");same(loader.get("actual_loader_version"),version.get("version"),"actual loader version value");
            ContentRef source=ContentRef.read(version.get("source_ref"));same(providerSource(provider,"native-installed-loader-version"),content(source.wire()),"approved loader version source occurrence");
            Map<String,Object> original=guard.readNativeAdmissionContent(content(source.wire()));same("ACTUAL_NATIVE_LOADER_VERSION",original.get("kind"),"approved loader version source kind");same("OBSERVED",original.get("state"),"approved loader version source state");same(target.id,original.get("target_id"),"approved loader version target");same(loaderImage.sha256(),original.get("file_sha256"),"approved loader version image digest");same(declaration.get("native_path"),original.get("native_path"),"approved loader version native path");same(version.get("version"),original.get("version"),"approved actual loader version");
            Map<String,Object> acquisitions=guard.readNativeAdmissionContent(providerSource(provider,"native-installed-link-acquisitions"));Map<String,Object> captured=Json.object(Json.object(acquisitions.get("files")).get("loader-version"));Map<String,Object> readback=Json.obj("physical_path",captured.get("absolute_path"),"root_identity",captured.get("root_identity"),"file_identity",captured.get("file_identity"),"size_bytes",Long.toString(source.sizeBytes()),"sha256",source.sha256());
            same(content(source.wire()),R8GuardChannel.Ref.read(captured.get("actual_ref")),"approved observed loader version source");verifyPin(source,Json.object(declaration.get("version_observation")),readback);R8NativeLinkPreparation.verifyOriginalIdentity(host.grant,source,readback);
        }
        Path exports=null;ContentRef exportFile=ContentRef.read(startup.get("export_file_ref"));List<R8NativeLinkCommand.Export> declarations=new ArrayList<>();
        if(kind==R8Product.ArtifactKind.SHARED_LIBRARY){
            R8GuardChannel.Ref exportRef=content(exportFile.wire());exports=verifiedInputPath(guard,exportRef,content(startup.get("export_file_path_binding_ref")));
            for(Object value:Json.array(startup.get("exports"))){Map<String,Object> raw=Json.object(value);ContentRef declaration=ContentRef.read(raw.get("declaration_ref"));Integer ordinal=raw.get("ordinal")==null?null:Integer.valueOf(Json.text(raw.get("ordinal")));R8NativeLinkCommand.Export item=new R8NativeLinkCommand.Export(Json.text(raw.get("name")),Json.text(raw.get("target_name")),(String)raw.get("version"),ordinal,Boolean.TRUE.equals(raw.get("noname")),declaration,(String)raw.get("native_artifact_format"),(String)raw.get("provider_name"),(String)raw.get("provider_dependency_id"),(String)raw.get("provider_install_name"),(String)raw.get("declared_export_id"),Json.text(raw.get("export_kind")));R8NativeLinkCommand.verifyExportDeclaration(item,guard.readNativeAdmissionContent(content(declaration.wire())));declarations.add(item);}
            require(java.util.Arrays.equals(guard.readNativeAdmissionBytes(exportRef),R8NativeLinkCommand.renderExports(target,Json.text(startup.get("image_name")),declarations)),"Actual export-control file differs from declared export population");
        }else require(!exportFile.present()&&Json.array(startup.get("exports")).isEmpty(),"Executable native link has undeclared export-control file");
        List<String> exact=R8NativeLinkCommand.exactArguments(target,kind,(String)startup.get("entry"),(String)startup.get("image_name"),sdkRoot,exports,declarations,ordered,destination,mapPath,qualification);
        same(exact,launch.arguments(),"independently reconstructed frozen native linker argument population");
    }
    private void verifyStableAcquisitionProof(R8GuardSupervisor guard,Map<String,Object> resolution,Map<String,Object> acquisition){
        if(!resolution.containsKey("declared_content_ref")||!"FILE".equals(acquisition.get("kind")))return;
        R8GuardChannel.Ref current=content(acquisition.get("proof_ref"));guard.verifyControllerNativeProof(current);Map<String,Object> proof=guard.readNativeAdmissionContent(current);
        var scope=guard.nativeAdmissionScope();same(scope.workerBinding(),R8GuardChannel.Ref.read(proof.get("binding_ref")),"Actual dependency readback guard binding");same(scope.authorization(),R8GuardChannel.Ref.read(proof.get("authorization_ref")),"Actual dependency readback authorization");
        R8GuardChannel.Ref initial=R8GuardChannel.Ref.read(proof.get("initial_acquisition_ref"));guard.verifyControllerNativeProof(initial);Map<String,Object> prior=guard.readNativeAdmissionContent(initial);
        same("ACTUAL_GUARDED_SOURCE_ACQUISITION",prior.get("kind"),"Initial actual dependency source acquisition");same("OBSERVED",prior.get("state"),"Initial actual dependency acquisition state");
        for(String field:List.of("identity","binding_ref","authorization_ref","source_ref","input_id","absolute_path","root_identity","file_identity","sha256","size_bytes","modified_at"))same(prior.get(field),proof.get(field),"Actual retained dependency acquisition continuity: "+field);
    }
    private void verifyConsumerAcquisition(R8GuardSupervisor guard,ContentRef source,Map<String,Object> lock,Map<String,Object> resolution,Map<String,Object> acquisition){
        R8GuardChannel.Ref proofRef=content(acquisition.get("proof_ref"));guard.verifyControllerNativeProof(proofRef);Map<String,Object> proof=guard.readNativeAdmissionContent(proofRef);var scope=guard.nativeAdmissionScope();
        same("ACTUAL_GUARDED_CONSUMER_SOURCE_ACQUISITION",proof.get("kind"),"Actual same-run consumer source authority");same("OBSERVED",proof.get("state"),"Actual consumer source observed state");same(scope.identity(),proof.get("identity"),"Actual consumer source run");same(scope.workerBinding(),R8GuardChannel.Ref.read(proof.get("binding_ref")),"Actual consumer source guard");same(scope.authorization(),R8GuardChannel.Ref.read(proof.get("authorization_ref")),"Actual consumer source authorization");same(scope.authorization(),content(resolution.get("authorization_ref")),"Actual consumer dependency authorization");same(content(source.wire()),R8GuardChannel.Ref.read(proof.get("source_ref")),"Actual original source bytes");same(proofRef.sha256(),resolution.get("approval_source_identity"),"Actual consumer source approval occurrence");
        same(content(lock.get("actual_original_stage_ref")),R8GuardChannel.Ref.read(proof.get("source_stage_ref")),"Actual original source stage");same(content(lock.get("actual_original_record_ref")),R8GuardChannel.Ref.read(proof.get("source_record_ref")),"Actual original source record");
        for(String field:List.of("absolute_path","root_identity","file_identity"))same(acquisition.get(field),proof.get(field),"Actual consumer source acquisition continuity: "+field);
        same(source.sha256(),proof.get("sha256"),"Actual original artifact SHA");same(source.sizeBytes(),R8Budget.unsigned(proof.get("size_bytes")),"Actual original artifact extent");
        String kind=Json.text(lock.get("dependency_kind"));same(switch(kind){case "OBJECT"->"OBJECT";case "STATIC"->"STATIC_LIBRARY";case "SHARED"->"SHARED_LIBRARY";default->throw new AicException("E_LINK","Invalid same-run source kind");},proof.get("artifact_kind"),"Actual consumer source kind");
    }
    private void verifyStableNativeClosure(R8GuardSupervisor guard,R8NativeRunnerPreparation.LinkedImage image){
        Map<String,Object> closure=guard.readNativeAdmissionContent(content(image.dependencyClosure().wire()));
        for(Object raw:Json.array(closure.get("actual_dependencies"))){
            Map<String,Object> row=Json.object(raw),resolution=guard.readNativeAdmissionContent(content(row.get("actual_acquisition_ref")));
            if(Boolean.TRUE.equals(resolution.get("native_consumer_source"))){Map<String,Object> lock=guard.readNativeAdmissionContent(content(row.get("dependency_lock_ref"))),acquisition=Json.object(resolution.get("actual_acquisition"));ContentRef source=ContentRef.read(row.get("actual_image_ref"));verifyConsumerAcquisition(guard,source,lock,resolution,acquisition);R8NativeLinkPreparation.verifyPrivateConsumerIdentity(host.grant,source,Json.obj("physical_path",acquisition.get("absolute_path"),"file_identity",acquisition.get("file_identity"),"root_identity",acquisition.get("root_identity"),"sha256",source.sha256(),"size_bytes",Long.toString(source.sizeBytes())));continue;}
            if(!resolution.containsKey("declared_content_ref"))continue;
            Map<String,Object> acquisition=Json.object(resolution.get("actual_acquisition"));verifyStableAcquisitionProof(guard,resolution,acquisition);
            ContentRef source=ContentRef.read(row.get("actual_image_ref"));R8NativeLinkPreparation.verifyOriginalIdentity(host.grant,source,Json.obj("physical_path",acquisition.get("absolute_path"),"file_identity",acquisition.get("file_identity"),"root_identity",acquisition.get("root_identity"),"sha256",source.sha256(),"size_bytes",Long.toString(source.sizeBytes())));
        }
    }
    private static R8GuardChannel.Ref providerSource(Map<String,Object> provider,String id){
        List<R8GuardChannel.Ref> matches=Json.array(provider.get("source_evidence_refs")).stream().map(R8GuardChannel.Ref::read).filter(ref->id.equals(ref.artifactId())).toList();require(matches.size()==1,"Actual provider retained source unavailable: "+id);return matches.get(0);
    }
    private static void verifyPin(ContentRef artifact,Map<String,Object> approved,Map<String,Object> observed){
        same(approved.get("path"),observed.get("physical_path"),"approved original file path");same(approved.get("sha256"),artifact.sha256(),"approved original file digest");same(R8Budget.unsigned(approved.get("size_bytes")),artifact.sizeBytes(),"approved original file extent");
    }
    private static String qualificationOutput(R8GuardSupervisor guard,R8GuardChannel.Ref observed,Map<String,Object> terminal,R8GuardChannel.Ref reference){
        guard.verifyControllerNativeProof(reference);Map<String,Object> result=guard.readNativeAdmissionMetadata(reference,null,null);
        same("AIC.NativeProcessResult/1",result.get("schema"),"tool probe output schema");same(terminal.get("lease_id"),result.get("lease_id"),"tool probe output lease");same(observed,R8GuardChannel.Ref.read(result.get("terminal_ref")),"tool probe output terminal");
        List<Object> outputs=Json.array(result.get("outputs"));require(outputs.size()==2,"Actual tool probe requires exactly two output streams");
        StringBuilder text=new StringBuilder();Set<String> slots=new java.util.HashSet<>();
        for(Object value:outputs){Map<String,Object> row=Json.object(value);String slot=Json.text(row.get("slot"));require(slots.add(slot),"Repeated actual tool probe output slot");
            R8GuardChannel.Ref ref=R8GuardChannel.Ref.read(row.get("ref"));guard.verifyNativeAdmissionReference(ref);Map<String,Object> receipt=Json.object(row.get("actual_write_receipt"));
            same(terminal.get("lease_id"),receipt.get("leaseId"),"tool probe output write lease");same(slot,receipt.get("slotId"),"tool probe output write slot");same(ref.sha256(),receipt.get("finalFileSha256"),"tool probe output written digest");
            text.append(new String(guard.readNativeAdmissionBytes(ref),java.nio.charset.StandardCharsets.UTF_8)).append('\n');
        }
        return text.toString();
    }
    private static Path verifiedInputPath(R8GuardSupervisor guard,R8GuardChannel.Ref artifact,R8GuardChannel.Ref binding){
        Path actual=guard.nativeAdmissionPath(artifact);Map<String,Object> proof=guard.readNativeAdmissionContent(binding);same("LINK_INPUT_PATH",proof.get("kind"),"actual linker input path proof");same(artifact,content(proof.get("source_ref")),"actual linker input artifact");same(actual.toString(),proof.get("execution_path"),"actual registered linker input path");guard.verifyNativeAdmissionReference(content(proof.get("actual_file_observation_ref")));return actual;
    }
}
