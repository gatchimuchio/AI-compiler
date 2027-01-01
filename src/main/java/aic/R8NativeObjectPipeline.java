package aic;

import aic.R8EvidenceStore.ContentRef;
import java.util.*;

/** Connect the actual D12, D13 and D14 producers for one resolved native source module. */
final class R8NativeObjectPipeline {
    private R8NativeObjectPipeline(){}
    record Context(R8SemanticValidation.Accepted accepted,R8ModuleResolver.ModuleKey module,
                   R8AggregateDomain aggregate,R8AtomicDomain atomic,R8ServiceDomain services,R8AbiDomain abi,
                   R8ForeignAuthority foreign,R8NativeSectionProducer sections,R8NativeCompilation.Platform actualPlatform,
                   R8Budget budget,ContentRef resourceProfile,Map<String,Object> targetProfile,Map<String,Object> optimization,
                   ContentRef staticLifecycle,List<ContentRef> profiles,ContentRef buildBasis){
        Context{
            for(Object value:List.of(accepted,module,aggregate,atomic,services,abi,foreign,sections,actualPlatform,budget,resourceProfile,targetProfile,optimization,staticLifecycle,buildBasis))Objects.requireNonNull(value);
            profiles=List.copyOf(profiles);targetProfile=Map.copyOf(targetProfile);optimization=Map.copyOf(optimization);
            require(accepted.graph().moduleId().equals(module.moduleId())&&accepted.graph().target().id.equals(targetProfile.get("id")),"Actual accepted module/target differs from native object pipeline");
        }
    }
    record LowerRequest(Context context,R8StageJournal.Operation operation,ContentRef resource,String prefix){LowerRequest{for(Object v:List.of(context,operation,resource,prefix))Objects.requireNonNull(v);}}
    private record PreparedLower(Context context,R8StageJournal.Operation operation,R8NativeCompilation authority,R8Lowering.PreparedModule module){}
    record Lowered(Context context,R8StageJournal.Operation operation,R8Lowering.Result actual,ContentRef registry,
                   R8NativeStartupEntry.Selection startup){}
    record Encoded(Lowered lower,R8StageJournal.Operation operation,R8DirectEncoder.Result actual){}
    record ObjectProfiles(Map<String,Object> format,ContentRef formatRef,Map<String,Object> abi,ContentRef abiRef,
                          ContentRef sdk,ContentRef bigObj,ContentRef atom,Map<String,R8FrameMetadata.LanguagePlan> language){
        ObjectProfiles{format=Map.copyOf(format);abi=Map.copyOf(abi);language=Map.copyOf(language);for(ContentRef ref:List.of(formatRef,abiRef,sdk,bigObj,atom))Objects.requireNonNull(ref);}
    }
    record Written(Encoded encoded,R8StageJournal.Operation operation,R8NativeLinkBindings.ObjectEvidence actual){}

    /** Retain the exact compile-time identity registries actually consumed by each lowered module. */
    static ContentRef registry(R8EvidenceStore store,List<Written> objects,R8ModuleResolver.ResolvedGraph resolved,
                               R8Budget.Profile budget,String id,R8SymbolJson.Checkpoint check) {
        require(!objects.isEmpty(),"Complete actual native registry population required");
        List<Map<String,Object>> rows=new ArrayList<>();Set<R8ModuleResolver.ModuleKey> seen=new HashSet<>();
        for(var object:objects) {
            check.check();var lower=object.encoded().lower();var context=lower.context();ContentRef proof=lower.registry();
            require(context.actualPlatform().compilerInstallation().resolved()==resolved&&seen.add(context.module()),
                    "Repeated or unrelated actual native registry");
            store.verifyPresent(proof);Map<String,Object> row=store.readJson(proof);
            require("NATIVE_COMPILED_IDENTITY_REGISTRY".equals(row.get("kind"))
                    &&context.accepted().typedRef().wire().equals(row.get("typed_ir_ref"))
                    &&"COMPILE_PLAN".equals(row.get("state")),"Actual native registry differs from its accepted module");
            require(context.actualPlatform() instanceof R8InstalledNativePlatform,"Actual installed native runtime startup source unavailable");
            ContentRef startup=((R8InstalledNativePlatform)context.actualPlatform()).runtimeStartupSource(lower.actual().sections().globals());store.verifyPresent(startup);
            rows.add(Json.obj("module",context.module().wire(),"object_id",object.actual().id(),
                    "typed_ir_ref",context.accepted().typedRef().wire(),"registry_ref",proof.wire(),
                    "object_ref",object.actual().emitted().objectRef().wire(),"runtime_startup_source_ref",startup.wire()));
        }
        require(seen.equals(new HashSet<>(resolved.resolution().modules().stream().map(R8ModuleResolver.Module::key).toList())),
                "Actual native registry population does not cover the resolved modules");
        check.check();return store.putBytes(id,"application/json",Json.canonicalBytes(Json.obj(
                "kind","ACTUAL_NATIVE_COMPILED_REGISTRY_POPULATION","state","COMPILE_PLAN",
                "resolved_graph_ref",resolved.graphRef().wire(),"modules",rows),budget.cap("per_file_bytes"),
                Math.toIntExact(budget.cap("parse_depth")),check::check));
    }

    /** Actual inputs and resource occurrences for the three native object stages of one resolved module. */
    record BuildUnit(Context context,String attempt,List<R8StageJournal.Dependency> validationDependencies,
                     ContentRef lowerResource,ContentRef encodeResource,ContentRef writeResource,
                     ContentRef encodingTable,ContentRef relocationTable,ContentRef encoderBuild,ContentRef writerIdentity,
                     ObjectProfiles objectProfiles,String objectId,String prefix){
        BuildUnit{
            for(Object value:List.of(context,attempt,lowerResource,encodeResource,writeResource,encodingTable,
                    relocationTable,encoderBuild,writerIdentity,objectProfiles,objectId,prefix))Objects.requireNonNull(value);
            validationDependencies=List.copyOf(validationDependencies);
            require(!attempt.isBlank()&&!objectId.isBlank()&&!prefix.isBlank()&&!validationDependencies.isEmpty(),
                    "Actual native build identity or validation predecessors unavailable");
        }
    }

    /** Construct the root native build input from the successful semantic occurrence, retaining
     * the same domain instances and the exact installed target and resolved module graph. */
    static BuildUnit rootUnit(R8EvidenceStore store,R8StageJournal journal,
                              R8SemanticDomains.Validation validation,R8NativeCompilation.Platform platform,
                              ContentRef resourceProfile,Map<String,Object> optimization,List<ContentRef> profiles,
                              ContentRef buildBasis,List<R8StageJournal.Dependency> preservationDependencies,
                              ContentRef lowerResource,ContentRef encodeResource,ContentRef writeResource,
                              ObjectProfiles objectProfiles,String objectId,String prefix){
        BuildUnit result=moduleUnit(store,journal,validation,platform,resourceProfile,optimization,profiles,buildBasis,preservationDependencies,
                List.of(),lowerResource,encodeResource,writeResource,objectProfiles,objectId,prefix);
        require(result.context().actualPlatform().compilerInstallation().resolved().resolution().root().graph()==result.context().accepted().graph(),
                "Actual root build unit must belong to admitted resolved root");
        return result;
    }

    static BuildUnit moduleUnit(R8EvidenceStore store,R8StageJournal journal,
                              R8SemanticDomains.Validation validation,R8NativeCompilation.Platform platform,
                              ContentRef resourceProfile,Map<String,Object> optimization,List<ContentRef> profiles,
                              ContentRef buildBasis,List<R8StageJournal.Dependency> preservationDependencies,
                              List<R8SemanticDomains.Validation> moduleValidations,
                              ContentRef lowerResource,ContentRef encodeResource,ContentRef writeResource,
                              ObjectProfiles objectProfiles,String objectId,String prefix){
        store.checkpointGuarded();
        R8SemanticDomains domains=validation.admitted(journal);
        var accepted=validation.result().accepted();
        var installation=Objects.requireNonNull(platform.compilerInstallation());
        var resolved=installation.resolved();
        var local=domains.resolved();
        List<R8ModuleResolver.Module> selected=resolved.resolution().modules().stream().filter(module->module.graph()==accepted.graph()).toList();
        require(selected.size()==1&&local.resolution().root().graph()==accepted.graph()&&selected.get(0).key().equals(local.resolution().root().key())&&
                (resolved.resolution().root().graph()==accepted.graph()?local==resolved:selected.get(0).validation().equals(accepted.reportRef()))&&
                installation.grant()==validation.grant()&&installation.target().equals(validation.target()),
                "Native installation differs from an exact admitted module, grant or target");
        require(objectProfiles.abi().equals(installation.abiProfile())&&objectProfiles.abiRef().equals(installation.abi()),
                "Object ABI selection differs from the installed native compiler");
        store.requireGuardedAdmission(installation.guard(),installation.authorization(),resourceProfile);
        for(ContentRef ref:List.of(buildBasis,lowerResource,encodeResource,writeResource,objectProfiles.formatRef(),
                objectProfiles.abiRef()))store.verifyPresent(ref);
        for(ContentRef ref:List.of(objectProfiles.sdk(),objectProfiles.bigObj(),objectProfiles.atom()))
            if(ref.present())store.verifyPresent(ref);
        R8StageJournal.Operation operation=validation.operation();
        List<R8StageJournal.Dependency> predecessors=new ArrayList<>();
        predecessors.add(prior(journal,operation));
        for(var other:moduleValidations){
            if(other==validation)continue;
            other.admitted(journal);
            require(operation.attemptId().equals(other.operation().attemptId())&&resolved.resolution().modules().stream()
                    .anyMatch(module->module.graph()==other.result().accepted().graph()),"Native module validation predecessor differs from actual resolved population");
            predecessors.add(prior(journal,other.operation()));
        }
        for(var dependency:preservationDependencies){
            require(dependency.use()==R8StageJournal.DependencyUse.PRIOR_STAGE&&
                    dependency.predecessor().stage()==R8Product.Stage.EDIT_CHECK&&
                    Objects.equals(operation.attemptId(),dependency.predecessor().attemptId())&&
                    journal.view(dependency.predecessor()).status()==R8StageJournal.Status.PASS,
                    "Native root preservation predecessor is not an actual successful same-attempt check");
            predecessors.add(dependency);
        }
        for(ContentRef ref:profiles)store.verifyPresent(ref);
        Map<String,Object> target=R8ModuleResolver.profileRef(installation.grant().target().id,
                R8Product.current().target(installation.grant().target()).version(),installation.target());
        ContentRef forms=store.putBytes(prefix+"-encoding-registry","application/json",
                R8Product.current().asset("DP13_FinalFormRegistry.jsonl"));
        ContentRef relocations=store.putBytes(prefix+"-relocation-registry","application/json",
                R8Product.current().asset("DP13_FinalRelocationRegistry.jsonl"));
        R8NativeSectionProducer sections=new R8NativeSectionProducer(store,accepted,validation.budget().profile(),
                installation.abiProfile(),prefix+"-sections",store::checkpointGuarded);
        Context context=new Context(accepted,selected.get(0).key(),domains.aggregate(),domains.atomic(),
                domains.services(),domains.abi(),domains.foreign(),sections,platform,validation.budget(),resourceProfile,
                target,optimization,resolved.initPlan(),profiles,buildBasis);
        return new BuildUnit(context,operation.attemptId(),predecessors,lowerResource,encodeResource,writeResource,
                forms,relocations,buildBasis,buildBasis,objectProfiles,objectId,prefix);
    }

    /** Consume the complete resolved population, closing each real stage before admitting its successor. */
    static List<Written> buildAll(R8EvidenceStore store,R8StageJournal journal,List<BuildUnit> units,R8SymbolJson.Checkpoint check){
        require(!units.isEmpty(),"Complete native build population required");
        Map<R8TypedCore.Graph,BuildUnit> byGraph=new IdentityHashMap<>();Set<String> ids=new HashSet<>(),prefixes=new HashSet<>();
        String attempt=units.get(0).attempt();
        for(BuildUnit unit:units){
            check.check();require(attempt.equals(unit.attempt())&&byGraph.putIfAbsent(unit.context().accepted().graph(),unit)==null
                    &&ids.add(unit.objectId())&&prefixes.add(unit.prefix()),"Repeated or cross-attempt native build unit");
            R8NativeLinkCommand.artifactProfile(unit.context().accepted().graph().target(),R8Product.ArtifactKind.OBJECT);
        }
        Map<R8StageJournal.Operation,ContentRef> opened=new LinkedHashMap<>();
        try{
            List<LowerRequest> lowerRequests=new ArrayList<>();
            for(BuildUnit unit:units){
                var op=start(journal,R8Product.Stage.LOWER,unit.attempt(),unit.prefix()+"-lower-stage",
                        List.of(unit.context().accepted().typedRef()),unit.validationDependencies(),unit.lowerResource(),opened);
                lowerRequests.add(new LowerRequest(unit.context(),op,unit.lowerResource(),unit.prefix()));
            }
            List<Lowered> lowered=lowerAll(store,journal,lowerRequests,check);
            for(Lowered lower:lowered)finish(journal,lower.operation(),byGraph.get(lower.context().accepted().graph()).lowerResource());
            List<Written> result=new ArrayList<>();
            for(Lowered lower:lowered){
                check.check();BuildUnit unit=Objects.requireNonNull(byGraph.get(lower.context().accepted().graph()));
                var encodeOp=start(journal,R8Product.Stage.ENCODE,attempt,unit.prefix()+"-encode-stage",
                        List.of(lower.actual().machine().mirRef()),List.of(prior(journal,lower.operation())),unit.encodeResource(),opened);
                Encoded encoded=encode(store,journal,encodeOp,lower,unit.encodeResource(),unit.encodingTable(),unit.relocationTable(),
                        unit.encoderBuild(),unit.prefix(),check);finish(journal,encodeOp,unit.encodeResource());
                var writeOp=start(journal,R8Product.Stage.OBJECT_WRITE,attempt,unit.prefix()+"-write-stage",
                        List.of(encoded.actual().manifestRef()),List.of(prior(journal,encodeOp)),unit.writeResource(),opened);
                Written written=write(store,journal,writeOp,encoded,unit.objectProfiles(),unit.writeResource(),unit.relocationTable(),
                        unit.writerIdentity(),unit.objectId(),unit.prefix(),check);finish(journal,writeOp,unit.writeResource());result.add(written);
            }
            return List.copyOf(result);
        }catch(RuntimeException failure){
            // Close already opened local occurrences without claiming successful construction for unfinished modules.
            for(var entry:opened.entrySet())try{
                var op=entry.getKey();var resource=entry.getValue();var status=journal.view(op).status();
                if(status==R8StageJournal.Status.RUNNING||status==R8StageJournal.Status.READY||status==R8StageJournal.Status.NOT_RUN){
                    String code=failure instanceof AicException a?a.code():"E_ARTIFACT_CONFLICT";
                    String reason="Native build batch stopped before this occurrence completed: "+Objects.toString(failure.getMessage(),code);
                    boolean started=status==R8StageJournal.Status.RUNNING;
                    var diagnostic=R8StageJournal.Diagnostic.simple(op.stage(),code,"NATIVE_BUILD",R8StageJournal.Severity.ERROR,
                            reason,resource,started?R8StageJournal.Effects.OBSERVED:R8StageJournal.Effects.NO_EFFECT);
                    if(started)journal.finishWithBindings(op,R8StageJournal.Status.UNKNOWN,List.of(),List.of(diagnostic),resource);
                    else journal.refuse(op,R8StageJournal.Status.BLOCKED,List.of(diagnostic),resource);
                }
            }catch(RuntimeException unresolved){failure.addSuppressed(unresolved);}
            throw failure;
        }
    }
    private static R8StageJournal.Dependency prior(R8StageJournal journal,R8StageJournal.Operation operation){
        return journal.dependency(operation,R8StageJournal.DependencyUse.PRIOR_STAGE,ContentRef.notCreated("Same native build attempt"));
    }
    private static R8StageJournal.Operation start(R8StageJournal journal,R8Product.Stage stage,String attempt,String id,
            List<ContentRef> inputs,List<R8StageJournal.Dependency> dependencies,ContentRef resource,
            Map<R8StageJournal.Operation,ContentRef> opened){
        var operation=journal.open(stage,attempt,id,inputs,dependencies);opened.put(operation,resource);
        journal.ready(operation,inputs,resource);journal.startLocal(operation,resource);return operation;
    }
    private static void finish(R8StageJournal journal,R8StageJournal.Operation operation,ContentRef resource){
        journal.finishWithBindings(operation,R8StageJournal.Status.PASS,List.of(),List.of(),resource);
    }

    static Lowered lower(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,Context context,
                         ContentRef actualResource,String prefix,R8SymbolJson.Checkpoint check){
        return lowerAll(store,journal,List.of(new LowerRequest(context,operation,actualResource,prefix)),check).get(0);
    }
    /** Prepare every independently resolved accepted module before any machine body selection. */
    static List<Lowered> lowerAll(R8EvidenceStore store,R8StageJournal journal,List<LowerRequest> requests,R8SymbolJson.Checkpoint check){
        if(requests.isEmpty())throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Complete actual resolved LOWER population required");var resolved=requests.get(0).context().actualPlatform().compilerInstallation().resolved();Map<R8TypedCore.Graph,LowerRequest> byGraph=new java.util.IdentityHashMap<>();Set<String> operations=new java.util.HashSet<>();String attempt=requests.get(0).operation().attemptId();for(LowerRequest request:requests){check.check();var context=request.context();require(request.operation().stage()==R8Product.Stage.LOWER&&Objects.equals(attempt,request.operation().attemptId())&&operations.add(request.operation().id())&&context.actualPlatform().compilerInstallation().resolved()==resolved&&byGraph.putIfAbsent(context.accepted().graph(),request)==null,"Actual resolved LOWER stage/module population differs");}
        List<LowerRequest> ordered=new java.util.ArrayList<>();for(var module:resolved.resolution().modules()){var request=byGraph.get(module.graph());require(request!=null&&request.context().module().equals(module.key()),"Actual independently resolved module has no exact LOWER request");ordered.add(request);}require(ordered.size()==requests.size(),"Unresolved module LOWER request supplied");List<PreparedLower> prepared=new java.util.ArrayList<>();for(LowerRequest request:ordered)prepared.add(prepare(store,journal,request,check));
        var boundaries=R8NativeResolvedCompilation.prepare(store,prepared.stream().map(p->new R8NativeResolvedCompilation.Unit(p.authority(),p.module().legal(),p.module().passes())).toList(),check);List<Lowered> result=new java.util.ArrayList<>();for(PreparedLower unit:prepared)result.add(select(journal,unit,Objects.requireNonNull(boundaries.get(unit.context().accepted().graph()))));return List.copyOf(result);
    }
    private static PreparedLower prepare(R8EvidenceStore store,R8StageJournal journal,LowerRequest input,R8SymbolJson.Checkpoint check){
        var context=input.context();var operation=input.operation();var actualResource=input.resource();String prefix=input.prefix();
        running(store,journal,operation,R8Product.Stage.LOWER,actualResource,check);
        for(ContentRef ref:List.of(context.accepted().typedRef(),context.accepted().reportRef(),context.resourceProfile(),context.staticLifecycle(),context.buildBasis()))store.verifyPresent(ref);
        require(journal.view(operation).inputRefs().contains(context.accepted().typedRef()),"Actual accepted typed module is absent from admitted LOWER input population");
        R8NativeCompilation authority=new R8NativeCompilation(store,context.accepted(),context.aggregate().layouts(context.accepted()),context.atomic(),context.services(),context.abi(),context.foreign(),context.budget().profile(),context.actualPlatform(),context.sections(),context.resourceProfile(),actualResource,prefix+"-native",check);
        R8Lowering.PreparedModule actual=R8Lowering.prepare(store,journal,operation,context.accepted(),context.aggregate(),context.budget(),actualResource,context.resourceProfile(),context.targetProfile(),context.optimization(),context.staticLifecycle(),context.profiles(),context.sections(),authority,context.buildBasis(),prefix+"-lower",check);return new PreparedLower(context,operation,authority,actual);
    }
    private static Lowered select(R8StageJournal journal,PreparedLower prepared,R8NativeSelector.Boundary boundary){
        var context=prepared.context();var operation=prepared.operation();R8Lowering.Result actual=prepared.module().select(boundary);
        require(actual.legal().graph()==context.accepted().graph()&&actual.machine().mirRef().equals(journal.actualBoundOutput(operation,R8StageJournal.Role.MIR,"LEGALIZED_IR")),"Actual LOWER output differs from accepted module occurrence");
        // Finalize exact native object symbol and export plans while the actual selected placement is available.
        context.sections().symbols(actual);return new Lowered(context,operation,actual,prepared.authority().registryProof(),
                prepared.authority().material().startupSelection());
    }

    static Encoded encode(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,Lowered lower,
                          ContentRef actualResource,ContentRef encodingTable,ContentRef relocationTable,ContentRef encoderBuild,
                          String prefix,R8SymbolJson.Checkpoint check){
        running(store,journal,operation,R8Product.Stage.ENCODE,actualResource,check);sameAttempt(operation,lower.operation());
        require(lower.actual().machine().mirRef().equals(journal.requireOutput(lower.operation(),R8StageJournal.Role.MIR,"LEGALIZED_IR"))&&journal.view(operation).inputRefs().contains(lower.actual().machine().mirRef()),"Actual selected lower occurrence is absent from admitted ENCODE inputs");
        var actual=R8DirectEncoder.build(store,journal,operation,lower.actual(),lower.context().budget().profile(),encodingTable,relocationTable,encoderBuild,actualResource,lower.context().profiles(),prefix+"-encode",check);
        require(actual.manifestRef().equals(journal.actualBoundOutput(operation,R8StageJournal.Role.MACHINE_BYTES,"ENCODED_SECTIONS")),"Actual encoder manifest differs from produced occurrence");return new Encoded(lower,operation,actual);
    }

    static Written write(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,Encoded encoded,ObjectProfiles profiles,
                         ContentRef actualResource,ContentRef relocationTable,ContentRef writerIdentity,String objectId,String prefix,R8SymbolJson.Checkpoint check){
        running(store,journal,operation,R8Product.Stage.OBJECT_WRITE,actualResource,check);sameAttempt(operation,encoded.operation());
        require(encoded.actual().manifestRef().equals(journal.requireOutput(encoded.operation(),R8StageJournal.Role.MACHINE_BYTES,"ENCODED_SECTIONS"))&&journal.view(operation).inputRefs().contains(encoded.actual().manifestRef()),"Actual selected encoder occurrence is absent from admitted OBJECT_WRITE inputs");
        Context context=encoded.lower().context();List<R8ObjectWriter.SymbolInput> symbols=context.sections().symbols(encoded.lower().actual());
        var writerInputs=new R8ObjectWriter.Inputs(symbols,profiles.language(),profiles.format(),profiles.formatRef(),profiles.abi(),profiles.abiRef(),profiles.sdk(),profiles.bigObj(),profiles.atom());
        R8ObjectWriter.Result actual=R8ObjectWriter.build(store,journal,operation,encoded.lower().actual(),encoded.actual(),writerInputs,context.budget().profile(),actualResource,relocationTable,writerIdentity,context.profiles(),prefix+"-object",check);
        require(actual.objectRef().equals(journal.actualBoundOutput(operation,R8StageJournal.Role.OBJECT,"ACTUAL_OBJECT_BYTES")),"Actual object bytes differ from produced OBJECT_WRITE occurrence");
        R8NativeLinkBindings.ObjectEvidence linkInput=new R8NativeLinkBindings.ObjectEvidence(objectId,context.module(),actual,symbols,context.sections().exportBindings());return new Written(encoded,operation,linkInput);
    }
    private static void running(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,R8Product.Stage stage,ContentRef actualResource,R8SymbolJson.Checkpoint check){check.check();store.checkpointGuarded();store.verifyPresent(actualResource);require(operation.stage()==stage&&journal.view(operation).status()==R8StageJournal.Status.RUNNING,"Actual running native build stage unavailable: "+stage);}
    private static void sameAttempt(R8StageJournal.Operation current,R8StageJournal.Operation earlier){require(Objects.equals(current.attemptId(),earlier.attemptId())&&!current.id().equals(earlier.id()),"Actual native build stage attempt or operation identity differs");}
    private static void require(boolean actual,String detail){if(!actual)throw new AicException("E_ARTIFACT_CONFLICT",detail);}
}
