package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8StageJournal.DependencyUse;
import aic.R8StageJournal.Operation;
import aic.R8StageJournal.Role;
import aic.R8StageJournal.Status;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Same-JAR private worker. Direct compile uses the real guarded source, request and
 * semantic stages before producing native build inputs. Public API selection is separate. */
public final class R8GuardedCompilationWorker {
    private static final String PUBLIC_SCHEMA="DP18_PublicContracts.candidate.schema.json";
    private R8GuardedCompilationWorker(){}

    public static int runPrivate(String[] args){
        try{R8GuardWorker.run(args,R8GuardedCompilationWorker::execute);return 0;}
        catch(AicException failure){System.err.println("Guarded worker interrupted: "+failure.code());return 4;}
        catch(Exception failure){System.err.println("Guarded worker did not complete");return 4;}
    }

    record DirectIntent(R8Product.ArtifactKind emittedKind,ContentRef intentPlan,ContentRef requestEnvelope)
            implements R8NativeCompilation.Intent {
        @Override public boolean readyForAuthorization(){return intentPlan.present()&&requestEnvelope.present();}
    }

    record Prepared(R8EvidenceStore store,R8StageJournal journal,R8Policy.Grant grant,R8Budget budget,
                    ContentRef request,ContentRef guard,ContentRef authorization,ContentRef resources,
                    ContentRef target,List<ContentRef> profiles,Map<String,Object> optimization,
                    R8NativeCompilation.Intent intent,R8SemanticDomains.Validation validation,List<R8SemanticDomains.Validation> modules,
                    List<R8StageJournal.Dependency> preservationDependencies){
        Prepared{profiles=List.copyOf(profiles);optimization=Map.copyOf(optimization);modules=List.copyOf(modules);preservationDependencies=List.copyOf(preservationDependencies);}
        Prepared(R8EvidenceStore store,R8StageJournal journal,R8Policy.Grant grant,R8Budget budget,
                 ContentRef request,ContentRef guard,ContentRef authorization,ContentRef resources,ContentRef target,
                 List<ContentRef> profiles,Map<String,Object> optimization,R8NativeCompilation.Intent intent,
                 R8SemanticDomains.Validation validation,List<R8SemanticDomains.Validation> modules){
            this(store,journal,grant,budget,request,guard,authorization,resources,target,profiles,optimization,intent,validation,modules,List.of());
        }
    }
    record NativeBuild(ContentRef artifact,List<R8NativeObjectPipeline.Written> objects,
                       R8NativeStaticArchivePipeline.BuildResult archive,R8NativeLinkCoordinator.Result linked,
                       R8NativeObjectPipeline.BuildUnit root,R8ModuleResolver.ResolvedGraph resolved,ContentRef basis){
        NativeBuild{objects=List.copyOf(objects);}
    }
    private record ModuleSource(String declaredId,ContentRef source,ContentRef acquisition,Map<String,Object> format){}
    private record InspectedModule(ModuleSource source,ContentRef inputFormat,R8FormatCodec.Selection selection,R8SymbolCodec.Decoded decoded,String prefix){
        String id(){return R8TypedCore.text(R8TypedCore.record(R8TypedCore.record(decoded.root()).field("module")),"id");}
        List<Map<String,Object>> aicDependencies(){
            var module=R8TypedCore.record(R8TypedCore.record(decoded.root()).field("module"));
            return R8TypedCore.records(module,"dependencies").stream().map(R8ForeignBinding::wire)
                    .map(row->Json.object(row.get("identity"))).filter(row->"AIC_MODULE".equals(row.get("kind"))).toList();
        }
    }
    private record ParsedModule(ModuleSource source,Operation operation,R8FormatCodec.Structural structural,String prefix){}

    private static void require(boolean condition,String code,String message){if(!condition)throw new AicException(code,message);}
    private static ContentRef absent(){return ContentRef.notCreated("No preceding cause for direct compile");}
    private static R8GuardChannel.Ref providerSource(Map<String,Object> provider,String id){
        List<R8GuardChannel.Ref> matches=Json.array(provider.get("source_evidence_refs")).stream().map(R8GuardChannel.Ref::read).filter(r->r.artifactId().equals(id)).toList();
        require(matches.size()==1,"E_ENFORCEMENT_UNAVAILABLE","Actual installed source unavailable: "+id);return matches.get(0);
    }
    private static ContentRef register(R8EvidenceStore store,R8GuardChannel.Ref actual,boolean metadata){
        for(ContentRef prior:store.references())if(prior.artifactId().equals(actual.artifactId())){
            require(store.guardRef(prior).equals(actual),"E_ARTIFACT_CONFLICT","Repeated actual input identity differs");return prior;
        }
        return store.registerGuarded(actual,metadata,null);
    }
    private static ContentRef input(Map<String,ContentRef> inputs,String id){
        ContentRef actual=inputs.get(id);require(actual!=null,"E_INPUT","Exact guarded input unavailable: "+id);return actual;
    }
    private static ContentRef declaredInput(Map<String,ContentRef> inputs,Object value){
        ContentRef declared=ContentRef.read(value);ContentRef actual=input(inputs,declared.artifactId());
        require(actual.sizeBytes()==declared.sizeBytes()&&actual.sha256().equals(declared.sha256()),"E_ARTIFACT_CONFLICT","Guarded import does not match declared input identity");return actual;
    }
    private static ContentRef optionalInput(Map<String,ContentRef> inputs,Object raw){
        Map<String,Object> optional=Json.object(raw);String state=Json.text(optional.get("state"));
        if(state.equals("KNOWN"))return declaredInput(inputs,optional.get("value"));
        require(state.equals("NOT_APPLICABLE"),"E_ENFORCEMENT_UNAVAILABLE","Explicit dependency scope is unknown");return null;
    }
    private static ContentRef adoptedProfile(R8EvidenceStore store,Map<String,Object> declared,R8RequestScope.ProfileKind kind,
                                             R8Policy.Grant grant,String id,byte[] bytes){
        require(Archive.sha256(bytes).equals(declared.get("sha256")),"E_PROFILE_UNKNOWN","Requested frozen profile digest differs");
        ContentRef ref=store.putBytes(id,"application/json",bytes);R8RequestScope.validateProfile(store,declared,kind,ref,grant);return ref;
    }
    private static R8StageJournal.Dependency prior(R8StageJournal journal,Operation operation){
        return journal.dependency(operation,DependencyUse.PRIOR_STAGE,absent());
    }
    private static Operation open(R8StageJournal journal,R8Product.Stage stage,String attempt,String id,List<ContentRef> inputs,
                                  List<R8StageJournal.Dependency> predecessors,ContentRef resource){
        Operation operation=journal.open(stage,attempt,id,inputs,predecessors);journal.ready(operation,inputs,resource);journal.startLocal(operation,resource);return operation;
    }

    /** Produce the real /2 source reference only after the guarded import receipt is confirmed. */
    private static ContentRef compileRequest(R8EvidenceStore store,Map<String,ContentRef> inputs,ContentRef authorization,R8Budget budget){
        ContentRef supplied=inputs.get("compile-request"),draft=inputs.get("compile-request-draft");
        require(supplied==null||draft==null,"E_ARTIFACT_CONFLICT","Conflicting direct compile requests");
        if(supplied!=null)return supplied;
        require(draft!=null,"E_INPUT","Exact guarded compile request or CLI acquisition draft unavailable");
        Map<String,Object> value=store.readJson(draft);
        require(value.keySet().equals(Set.of("schema","source_id","source_kind","format_profile","semantic_profile","target_profile",
                "emit_kind","optimization_profile","output_path","resource_profile","import_lock_id","link_options_id"))
                &&"AIC.InternalDirectCompileDraft/1".equals(value.get("schema"))
                &&Set.of("symbol","bundle").contains(value.get("source_kind")),"E_SCHEMA","Invalid guarded direct compile acquisition draft");
        ContentRef source=input(inputs,Json.text(value.get("source_id")));
        Object lock=value.get("import_lock_id"),link=value.get("link_options_id");
        Map<String,Object> dependencies=Json.obj("module_refs",List.of(),
                "import_lock_ref",lock==null?R8EvidenceStore.na("No explicitly selected import lock"):R8EvidenceStore.known(input(inputs,Json.text(lock)).wire()),
                "link_options_ref",link==null?R8EvidenceStore.na("No explicitly selected link options"):R8EvidenceStore.known(input(inputs,Json.text(link)).wire()));
        Map<String,Object> actual=Json.obj("schema","AIC.CompileRequest/2","source_ref",source.wire(),"format_profile",value.get("format_profile"),
                "semantic_profile",value.get("semantic_profile"),"target_profile",value.get("target_profile"),"emit_kind",value.get("emit_kind"),
                "optimization_profile",value.get("optimization_profile"),"dependencies",dependencies,"output_path",value.get("output_path"),
                "resource_profile",value.get("resource_profile"),"authorization",authorization.wire());
        R8Schema.ofAsset(PUBLIC_SCHEMA).validate("CompileRequest",actual);
        ContentRef request=store.putBytes("compile-request","application/json",Json.canonicalBytes(actual,budget.profile().cap("per_file_bytes")));
        inputs.put("compile-request",request);return request;
    }

    /** Consume independently admitted request and source bytes; candidate data cannot mint an authority. */
    static Prepared prepare(R8EvidenceStore store,R8StageJournal journal,R8Policy.Grant grant,R8Budget budget,
                            Map<String,ContentRef> inputs,Map<String,ContentRef> acquisitionProofs,ContentRef guard,ContentRef authorization,ContentRef resources,
                            ContentRef target,ContentRef admission,String attempt,R8InstalledDependencyRegistry registry){
        require(grant.operation()==R8Product.Operation.COMPILE,"E_PERMISSION","Direct compile requires exact compile authorization");
        grant.require(R8Policy.Action.READ_INPUT);grant.require(R8Policy.Action.WRITE_STAGING);
        store.requireGuardedAdmission(guard,authorization,resources);
        ContentRef request=compileRequest(store,inputs,authorization,budget);
        Operation check=open(journal,R8Product.Stage.REQUEST_CHECK,null,attempt+"-request",List.of(request,authorization,resources,target),List.of(),admission);
        Map<String,Object> body=store.readJson(request);
        R8Schema.ofAsset(PUBLIC_SCHEMA).validate("CompileRequest",body);
        ContentRef originalSource=declaredInput(inputs,body.get("source_ref"));ContentRef declaredAuthorization=ContentRef.read(body.get("authorization"));
        require(authorization.sha256().equals(declaredAuthorization.sha256())&&authorization.sizeBytes()==declaredAuthorization.sizeBytes(),"E_PERMISSION","Compile request uses a different authorization");
        R8RequestScope.validateProfile(store,Json.object(body.get("target_profile")),R8RequestScope.ProfileKind.TARGET,target,grant);
        R8RequestScope.validateProfile(store,Json.object(body.get("resource_profile")),R8RequestScope.ProfileKind.RESOURCE,resources,grant);
        R8Product.ArtifactKind kind=R8Product.ArtifactKind.from(Json.text(body.get("emit_kind")));
        if(kind!=R8Product.ArtifactKind.OBJECT)grant.require(R8Policy.Action.LINK);
        require(grant.permittedActions().stream().noneMatch(a->Set.of(R8Policy.Action.MODEL_INTAKE,R8Policy.Action.MODEL_GENERATE,R8Policy.Action.MODEL_EDIT,R8Policy.Action.MODEL_REPAIR,R8Policy.Action.EXECUTE,R8Policy.Action.VERIFY).contains(a)),"E_PERMISSION","Direct compile grant contains an unrelated model or execution action");
        Map<String,Object> dependencies=Json.object(body.get("dependencies"));
        List<ContentRef> declaredModules=Json.array(dependencies.get("module_refs")).stream().map(ref->declaredInput(inputs,ref)).toList();
        ContentRef importLock=optionalInput(inputs,dependencies.get("import_lock_ref"));
        ContentRef linkOptions=optionalInput(inputs,dependencies.get("link_options_ref"));
        require(linkOptions==null,"E_ENFORCEMENT_UNAVAILABLE","Actual explicitly approved link-option interpretation unavailable");
        Map<String,Object> format=Json.object(body.get("format_profile")),semantic=Json.object(body.get("semantic_profile"));
        ContentRef acquisition=inputs.get(R8SourceBundle.INPUT_SELECTION);R8SourceBundle.Bundle bundle=null;
        if(acquisition!=null){
            var selected=R8SourceBundle.Selection.read(store.readJson(acquisition));
            require(originalSource.artifactId().equals(selected.sourceId()),"E_ARTIFACT_CONFLICT","Actual source acquisition selection differs from compile request");
            bundle=R8SourceBundle.read(store.readVerified(originalSource),selected.mode());
        }
        List<ModuleSource> moduleSources=new ArrayList<>();
        List<ContentRef> sourceParents=new ArrayList<>(List.of(originalSource));
        ContentRef originalAcquisition=input(acquisitionProofs,originalSource.artifactId());sourceParents.add(originalAcquisition);
        List<ContentRef> selectedLocks=new ArrayList<>();if(importLock!=null)selectedLocks.add(importLock);
        if(bundle!=null){
            require(bundle.format().equals(format)&&bundle.semantic().equals(semantic),"E_PROFILE_UNKNOWN","SourceBundle profiles differ from exact compile request");
            for(ContentRef declared:bundle.references()){
                ContentRef actual=declaredInput(inputs,declared.wire());if(!sourceParents.contains(actual))sourceParents.add(actual);
                ContentRef proof=input(acquisitionProofs,actual.artifactId());if(!sourceParents.contains(proof))sourceParents.add(proof);
            }
            require(bundle.migrationPlan()==null,"E_ENFORCEMENT_UNAVAILABLE","Actual explicitly approved legacy migration authority unavailable");
            if(bundle.dependencyLock()!=null){ContentRef lock=declaredInput(inputs,bundle.dependencyLock().wire());if(!selectedLocks.contains(lock))selectedLocks.add(lock);}
            for(var module:bundle.modules()){
                ContentRef source=declaredInput(inputs,module.source().wire());
                moduleSources.add(new ModuleSource(module.id(),source,input(acquisitionProofs,source.artifactId()),module.format()));
            }
            require(moduleSources.stream().map(ModuleSource::source).toList().containsAll(declaredModules),"E_ARTIFACT_CONFLICT","Compile module references differ from selected explicit bundle");
        }else{
            moduleSources.add(new ModuleSource(null,originalSource,originalAcquisition,format));
            for(ContentRef source:declaredModules){
                ContentRef proof=input(acquisitionProofs,source.artifactId());
                moduleSources.add(new ModuleSource(null,source,proof,format));sourceParents.add(source);sourceParents.add(proof);
            }
        }
        for(ContentRef lock:selectedLocks){if(!sourceParents.contains(lock))sourceParents.add(lock);ContentRef proof=input(acquisitionProofs,lock.artifactId());if(!sourceParents.contains(proof))sourceParents.add(proof);}
        require(moduleSources.stream().map(ModuleSource::source).distinct().count()==moduleSources.size(),"E_ARTIFACT_CONFLICT","Repeated exact module source");
        ContentRef formatRef=adoptedProfile(store,format,R8RequestScope.ProfileKind.FORMAT,grant,"direct-format",R8Product.current().exactRowAsset("DP24_FinalFormatRegistry.jsonl","id",Json.text(format.get("id"))));
        ContentRef semanticRef=adoptedProfile(store,semantic,R8RequestScope.ProfileKind.SEMANTIC,grant,"direct-semantic",R8Product.current().asset("DP05_FinalSemanticProfile.json"));
        Map<String,Object> optimizationId=Json.object(body.get("optimization_profile"));
        List<ContentRef> optimizationCandidates=inputs.values().stream().filter(r->r.sha256().equals(optimizationId.get("sha256"))).distinct().toList();
        require(optimizationCandidates.size()==1,"E_PROFILE_UNKNOWN","Exact optimization configuration missing or ambiguous");
        ContentRef optimizationRef=optimizationCandidates.get(0);Map<String,Object> optimization=store.readJson(optimizationRef);
        require("DP12-OPTIMIZATION".equals(optimizationId.get("id"))&&"1".equals(optimizationId.get("version")),"E_PROFILE_UNKNOWN","Optimization configuration identity differs");
        R8Schema.ofAsset(R8LegalIR.SCHEMA).validate("OptimizationProfile",optimization);
        Map<String,Object> selection=Json.object(optimization.get("selection"));
        List<ContentRef> profiles=List.of(formatRef,semanticRef,target,resources,optimizationRef);
        journal.declareAttempt(attempt,R8StageJournal.AttemptKind.DIRECT,originalSource,null,absent());
        journal.bind(check,Role.RAW_REQUEST,"STORED_ORIGINAL",originalSource,List.of(request,originalAcquisition),profiles);
        journal.finishWithBindings(check,Status.PASS,List.of(),List.of(),admission);
        Operation auth=open(journal,R8Product.Stage.AUTHORIZATION,attempt,attempt+"-authorization",List.of(request,authorization,guard,admission),List.of(journal.dependency(check,DependencyUse.RUN_LEVEL,absent())),admission);
        ContentRef plan=store.putBytes("direct-compile-intent","application/json",Json.canonicalBytes(Json.obj("kind","AUTHORIZED_DIRECT_COMPILE_INTENT","identity",store.identity().wire(),"attempt_id",attempt,"compile_request_ref",request.wire(),"source_ref",originalSource.wire(),"module_source_refs",moduleSources.stream().map(module->module.source().wire()).toList(),"source_acquisitions",sourceParents.stream().map(ContentRef::wire).toList(),"emitted_kind",kind.name(),"target_profile_ref",target.wire(),"authorization_ref",authorization.wire(),"guard_ref",guard.wire()),budget.profile().cap("per_file_bytes")));
        journal.bind(auth,Role.AUTHORIZATION,"ACCEPTED_GRANT",authorization,List.of(request,guard,plan),profiles);
        journal.bind(auth,Role.RESOURCE_LEDGER,"ADMISSION_SNAPSHOT",admission,List.of(authorization,guard),profiles);
        journal.finishWithBindings(auth,Status.PASS,List.of(),List.of(),admission);
        journal.registerDirectModulePopulation(attempt,plan,moduleSources.stream().map(ModuleSource::source).toList());
        R8FormatCodec codec=new R8FormatCodec(store,journal,grant,guard,authorization,resources);
        var selected=codec.resolve(formatRef,semanticRef,R8FormatCodec.InputRole.NORMAL_SYMBOL_INPUT);
        DirectIntent intent=new DirectIntent(kind,plan,request);List<InspectedModule> inspected=new ArrayList<>();
        List<R8SemanticDomains.Validation> validations=new ArrayList<>();Map<String,R8ModuleResolver.Module> acceptedModules=new LinkedHashMap<>();
        List<R8ModuleResolver.Registration> priorRegistrations=new ArrayList<>();
        InspectedModule invalidInspection=null;
        for(int i=0;i<moduleSources.size();i++){
            ModuleSource module=moduleSources.get(i);String prefix=attempt+"-module-"+i;
            ContentRef inputFormat=module.format().equals(format)?formatRef:adoptedProfile(store,module.format(),R8RequestScope.ProfileKind.FORMAT,grant,prefix+"-format",R8Product.current().exactRowAsset("DP24_FinalFormatRegistry.jsonl","id",Json.text(module.format().get("id"))));
            var inputSelection=codec.resolve(inputFormat,semanticRef,R8FormatCodec.InputRole.NORMAL_SYMBOL_INPUT);
            R8SymbolCodec.Decoded decoded=null;
            if(moduleSources.size()>1){
                try{
                    byte[] exact=store.readVerified(module.source());long maximum=Math.min(budget.profile().cap("per_file_bytes"),budget.profile().streamCap());
                    var raw=R8SymbolJson.parse(exact,maximum,Math.toIntExact(budget.profile().cap("parse_depth")),store::checkpointGuarded);
                    decoded=R8SymbolCodec.decode(raw,inputSelection.format,Json.text(inputSelection.semanticProfile.get("version")),R8SymbolCodec.Limits.from(budget.profile()),store::checkpointGuarded);
                }catch(R8SymbolJson.Fault|AicException failure){
                    invalidInspection=new InspectedModule(module,inputFormat,inputSelection,null,prefix);break;
                }
            }
            inspected.add(new InspectedModule(module,inputFormat,inputSelection,decoded,prefix));
        }
        List<InspectedModule> ordered;
        try{ordered=invalidInspection!=null?List.of(invalidInspection):inspected.size()==1?inspected:dependencyOrder(inspected,bundle==null?originalSource:null);}
        catch(AicException failure){
            InspectedModule module=inspected.get(0);
            Operation op=open(journal,R8Product.Stage.PARSE_VALIDATE,attempt,module.prefix()+"-graph-refused",List.of(module.source().source(),module.source().acquisition(),module.inputFormat(),semanticRef,plan),List.of(prior(journal,auth)),admission);
            var diagnostic=R8StageJournal.Diagnostic.simple(R8Product.Stage.PARSE_VALIDATE,failure.code(),"MODULE_GRAPH",R8StageJournal.Severity.ERROR,failure.getMessage(),plan,R8StageJournal.Effects.NO_EFFECT);
            journal.finishWithBindings(op,Status.FAIL,List.of(),List.of(diagnostic),admission);throw failure;
        }
        R8SemanticDomains.Validation root=null;
        for(InspectedModule module:ordered){
            List<ContentRef> parseInputs=new ArrayList<>(List.of(module.source().source(),module.source().acquisition(),module.inputFormat(),semanticRef,plan));
            if(!module.inputFormat().equals(formatRef))parseInputs.add(formatRef);
            List<R8StageJournal.Dependency> predecessors=new ArrayList<>(List.of(prior(journal,auth)));
            for(var accepted:validations){ContentRef report=accepted.result().accepted().reportRef();parseInputs.add(report);predecessors.add(journal.dependency(accepted.operation(),DependencyUse.PRIOR_STAGE,report));}
            Operation operation=open(journal,R8Product.Stage.PARSE_VALIDATE,attempt,module.prefix()+"-parse",parseInputs,predecessors,admission);
            var structural=codec.decodeAndConvert(operation,module.source().source(),module.selection(),selected,module.prefix()+"-symbol");
            List<ContentRef> scopeLocks=module==ordered.get(ordered.size()-1)?selectedLocks:List.of();
            var validation=validateModule(store,journal,codec,grant,target,admission,budget,authorization,registry,acceptedModules,priorRegistrations,new ParsedModule(module.source(),operation,structural,module.prefix()),scopeLocks);
            validations.add(validation);
            if(validation.result().status()!=Status.PASS){
                return new Prepared(store,journal,grant,budget,request,guard,authorization,resources,target,profiles,selection,intent,validation,validations);
            }
            require(invalidInspection==null,"E_ARTIFACT_CONFLICT","Source inspection and guarded parse observations differ");
            var actual=validation.result().accepted();var resolved=validation.admitted(journal).resolved();
            var accepted=R8ModuleResolver.accepted(actual,resolved.resolution().root().storage(),store);
            require(acceptedModules.putIfAbsent(actual.graph().moduleId(),accepted)==null,"E_ARTIFACT_CONFLICT","Repeated accepted module identity");
            root=validation;
        }
        require(root!=null&&root.admitted(journal).resolved().resolution().modules().size()==validations.size(),"E_ARTIFACT_CONFLICT","Resolved root does not encompass the explicit module population");
        return new Prepared(store,journal,grant,budget,request,guard,authorization,resources,target,profiles,selection,intent,root,validations);
    }

    /** Dependency modules are accepted before the importer. A source bundle must have one
     * actual root and its resolved dependency closure must cover every selected module. */
    private static List<InspectedModule> dependencyOrder(List<InspectedModule> modules,ContentRef explicitRoot){
        Map<String,InspectedModule> byId=new LinkedHashMap<>();
        for(InspectedModule module:modules){
            String id=module.id();
            require(module.source().declaredId()==null||module.source().declaredId().equals(id),"E_ARTIFACT_CONFLICT","Parsed module ID differs from explicit source bundle");
            require(byId.putIfAbsent(id,module)==null,"E_ARTIFACT_CONFLICT","Repeated parsed module identity");
        }
        Map<String,Set<String>> remaining=new LinkedHashMap<>();Set<String> referenced=new java.util.LinkedHashSet<>();
        for(InspectedModule module:modules){
            Set<String> deps=new java.util.LinkedHashSet<>();
            for(Map<String,Object> identity:module.aicDependencies()){
                String id=Json.text(identity.get("module_id"));InspectedModule dependency=byId.get(id);
                require(dependency!=null,"E_INPUT","Explicit AIC module dependency missing: "+id);
                var root=R8TypedCore.record(dependency.decoded().root());var source=R8TypedCore.record(root.field("module"));
                String version=R8TypedCore.text(R8TypedCore.record(source.field("metadata")),"module_version");
                require(dependency.source().source().sha256().equals(identity.get("source_sha256"))
                        &&version.equals(identity.get("module_version"))&&R8TypedCore.text(root,"semantic_version").equals(identity.get("semantic_version")),
                        "E_ARTIFACT_CONFLICT","Declared module dependency differs from actual selected module: "+id);
                deps.add(id);referenced.add(id);
            }
            remaining.put(module.id(),deps);
        }
        List<String> roots=byId.keySet().stream().filter(id->!referenced.contains(id)).toList();
        require(roots.size()==1,"E_ABI","Explicit module graph requires one resolved root and no disconnected roots");
        if(explicitRoot!=null)require(byId.get(roots.get(0)).source().source().equals(explicitRoot),"E_ABI","Explicit source is not the root of its complete dependency graph");
        List<InspectedModule> ordered=new ArrayList<>();Set<String> complete=new java.util.LinkedHashSet<>();
        while(ordered.size()<modules.size()){
            var available=remaining.entrySet().stream().filter(row->!complete.contains(row.getKey())&&complete.containsAll(row.getValue())).map(Map.Entry::getKey).toList();
            require(!available.isEmpty(),"E_ABI","Explicit source module graph contains a dependency cycle");
            for(String id:available){complete.add(id);ordered.add(byId.get(id));}
        }
        require(ordered.get(ordered.size()-1).id().equals(roots.get(0)),"E_ABI","Selected modules do not resolve to the declared root");
        return List.copyOf(ordered);
    }

    private static R8SemanticDomains.Validation validateModule(R8EvidenceStore store,R8StageJournal journal,R8FormatCodec codec,
            R8Policy.Grant grant,ContentRef target,ContentRef admission,R8Budget budget,ContentRef authorization,
            R8InstalledDependencyRegistry registry,Map<String,R8ModuleResolver.Module> acceptedModules,
            List<R8ModuleResolver.Registration> prior,ParsedModule module,List<ContentRef> scopeLocks){
        R8SemanticDomains.Registrations[] selected=new R8SemanticDomains.Registrations[1];
        var authorities=new R8SemanticDomains.Authorities(authorization,registry.approvals(),registry.acquisition(),null,null,graph->{
            require(module.source().declaredId()==null||module.source().declaredId().equals(graph.moduleId()),"E_ARTIFACT_CONFLICT","Actual module identity differs from explicit declaration");
            selected[0]=registry.registrations(graph,acceptedModules,prior);
            for(ContentRef lock:scopeLocks)registry.verifySelectedLock(lock,selected[0].dependencies());
            return selected[0];
        });
        var validated=R8SemanticDomains.validate(store,journal,codec,module.operation(),module.structural(),grant,target,admission,budget,authorities,module.prefix()+"-validation");
        journal.finishWithBindings(module.operation(),validated.result().status(),List.of(),validated.result().diagnostics(),admission);
        if(validated.result().status()==Status.PASS){prior.clear();prior.addAll(selected[0].dependencies());}
        return validated;
    }

    /** Actual root compiler input consumed by the ordinary native object pipeline once its
     * installed platform and build provenance are available. */
    static R8NativeObjectPipeline.BuildUnit nativeRoot(Prepared prepared,R8NativeCompilation.Platform actual,
            ContentRef buildBasis,ContentRef lowerResource,ContentRef encodeResource,ContentRef writeResource,
            R8NativeObjectPipeline.ObjectProfiles profiles,String objectId,String prefix){
        require(actual.compilerInstallation().intent()==prepared.intent(),"E_ARTIFACT_CONFLICT","Installed native compiler uses a different direct intention");
        return R8NativeObjectPipeline.rootUnit(prepared.store(),prepared.journal(),prepared.validation(),actual,prepared.resources(),prepared.optimization(),
                prepared.profiles(),buildBasis,prepared.preservationDependencies(),lowerResource,encodeResource,writeResource,profiles,objectId,prefix);
    }

    /** Same selected native construction for direct compile and an admitted model attempt. */
    static NativeBuild buildNative(R8GuardWorker.Session worker,Prepared prepared,ContentRef providerProfile,ContentRef admission,String attempt)throws IOException{
        var store=prepared.store();var journal=prepared.journal();var grant=prepared.grant();var resources=prepared.resources();
        R8Product.Target selectedTarget=grant.target();R8Product.ArtifactKind selectedKind=prepared.intent().emittedKind();
        Map<String,Object> selectedArtifactProfile=R8NativeLinkCommand.artifactProfile(selectedTarget,selectedKind);
        require(selectedTarget.id.equals(selectedArtifactProfile.get("target"))&&selectedKind.name().equals(selectedArtifactProfile.get("artifact_kind")),
                "E_ARTIFACT_CONFLICT","Adopted target/artifact profile differs before native construction");
        var material=R8NativeTargetInstallation.material(store,journal,prepared.validation(),prepared.intent(),prepared.guard(),prepared.authorization(),resources,providerProfile,prepared.target(),attempt+"-target");
        ContentRef basis=R8BuildProvenance.workerBasis(worker,prepared,material,attempt+"-build-identity");
        var selected=material.bind(R8NativeLoaderRoot.authority());var domains=prepared.validation().admitted(journal);
        var profiles=new R8NativeObjectPipeline.ObjectProfiles(selected.objectFormatProfile(),selected.objectFormat(),selected.abiProfile(),selected.abi(),selected.sdk(),absent(),absent(),Map.of());
        List<R8NativeObjectPipeline.BuildUnit> units=new ArrayList<>();R8NativeObjectPipeline.BuildUnit root=null;
        for(int i=0;i<prepared.modules().size();i++){
            var validation=prepared.modules().get(i);String prefix=attempt+"-native-module-"+i;
            var platform=new R8InstalledNativePlatform(store,selected.installation(),validation.result().accepted(),validation.admitted(journal),resources,prefix+"-installed");
            var actual=R8NativeObjectPipeline.moduleUnit(store,journal,validation,platform,resources,prepared.optimization(),prepared.profiles(),basis,
                    validation==prepared.validation()?prepared.preservationDependencies():List.of(),prepared.modules(),
                    admission,admission,admission,profiles,prefix+"-object",prefix);
            units.add(actual);if(validation==prepared.validation())root=actual;
        }
        var resolved=domains.resolved();require(root!=null&&units.size()==resolved.resolution().modules().size(),"E_ARTIFACT_CONFLICT","Exact native module build population unavailable");
        R8Product.ArtifactKind kind=prepared.intent().emittedKind();Map<String,Object> body=store.readJson(resources);
        var resourceIdentity=R8ModuleResolver.profileRef(Json.text(body.get("id")),Json.text(body.get("version")),resources);
        if(kind==R8Product.ArtifactKind.STATIC_LIBRARY){
            var archive=R8NativeStaticArchivePipeline.buildAndArchive(store,journal,resolved,units,
                    new R8NativeStaticArchivePipeline.BuildInputs(grant,prepared.target(),root.context().targetProfile(),resources,resourceIdentity,prepared.authorization(),prepared.guard(),basis,prepared.profiles(),attempt+"-archive",null,attempt+"-archive-build"),store::checkpointGuarded);
            if(archive.status()!=Status.PASS)throw failure(journal,archive.operation());
            return new NativeBuild(archive.archive().archive(),archive.objects(),archive,null,root,resolved,basis);
        }
        if(kind==R8Product.ArtifactKind.OBJECT&&units.size()>1)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Single direct object publication for multiple modules requires an admitted combined-object producer");
        var objects=R8NativeObjectPipeline.buildAll(store,journal,units,store::checkpointGuarded);
        require(objects.size()==units.size(),"E_ARTIFACT_CONFLICT","Native build must retain its complete object population");
        if(kind==R8Product.ArtifactKind.OBJECT)return new NativeBuild(objects.get(0).actual().emitted().objectRef(),objects,null,null,root,resolved,basis);
        var linkInputs=linkInputs(worker,prepared,root,basis,providerProfile,kind,attempt+"-native-link");
        var linked=R8NativeLinkCoordinator.linkBuilt(store,journal,new R8NativeProcessClient(worker,store),resolved,units,objects,linkInputs,store::checkpointGuarded);
        if(linked.status()!=Status.PASS)throw failure(journal,linked.operation());
        require(linked.linked()!=null&&linked.linked().artifact().present(),"E_ARTIFACT_CONFLICT","Successful native link has no actual image");
        return new NativeBuild(linked.linked().artifact(),objects,null,linked,root,resolved,basis);
    }

    static R8NativeLinkCoordinator.Inputs linkInputs(R8GuardWorker.Session worker,Prepared prepared,R8NativeObjectPipeline.BuildUnit root,
            ContentRef basis,ContentRef providerProfile,R8Product.ArtifactKind kind,String prefix){
        var store=prepared.store();var grant=prepared.grant();var resources=prepared.resources();var target=prepared.target();
        Map<String,Object> body=store.readJson(resources);var resourceIdentity=R8ModuleResolver.profileRef(Json.text(body.get("id")),Json.text(body.get("version")),resources);
        var installed=R8InstalledNativeLinkInputs.read(store,grant,providerProfile,prepared.authorization(),kind);
        var launch=R8InstalledNativeLinkLaunch.prepare(store,worker,grant,target,providerProfile,prefix);
        var signing=R8InstalledNativeSigning.prepare(store,worker,grant,target,providerProfile,kind,prefix+"-sign");
        return new R8NativeLinkCoordinator.Inputs(grant,kind,target,root.context().targetProfile(),resources,resourceIdentity,prepared.authorization(),prepared.guard(),basis,
                prepared.profiles(),installed.startupObjects(),installed.startupOrder(),installed.sdk(),installed.loader(),providerProfile,launch.linker(),launch.version(),
                launch.options(),launch.destination(),launch.mapDestination(),launch.logicalBase(),launch.maximumBytes(),installed.dependencies(),launch.launch(),signing,launch.startDeadline(),launch.terminalDeadline(),prefix);
    }

    static AicException failure(R8StageJournal journal,Operation operation){
        var diagnostic=journal.view(operation).diagnostics().stream().findFirst().orElse(null);
        return diagnostic==null?new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual native operation did not complete: "+operation.stage()):new AicException(diagnostic.code(),diagnostic.message());
    }

    /** Every inactive stage has either the explicit compile-only scope or a real earlier
     * unsuccessful occurrence as its causal reason. No absent stage is promoted to PASS. */
    private static void closeUnstarted(R8StageJournal journal,R8Policy.Grant grant,ContentRef admission,String code,String detail,Status outcome){
        var views=journal.snapshot().stages();
        var failed=views.stream().filter(v->v.status().terminal()&&v.status()!=Status.PASS&&v.status()!=Status.NOT_APPLICABLE).findFirst().orElse(null);
        if(failed==null&&outcome!=Status.PASS){
            Operation op=journal.open(R8Product.Stage.REQUEST_CHECK,null,"worker-request-refused",List.of(admission),List.of());
            journal.refuse(op,outcome,List.of(R8StageJournal.Diagnostic.simple(op.stage(),code,"GUARDED_WORKER",R8StageJournal.Severity.ERROR,detail,admission,R8StageJournal.Effects.NO_EFFECT)),admission);
            failed=journal.view(op);
        }
        Set<R8Product.Stage> directExcluded=Set.of(R8Product.Stage.MODEL_PREPARE,R8Product.Stage.MODEL_INVOKE,R8Product.Stage.EXTRACT,R8Product.Stage.EDIT_CHECK,R8Product.Stage.EXECUTE,R8Product.Stage.VERIFY);
        for(R8Product.Stage stage:R8Product.Stage.values()){
            if(journal.snapshot().stages().stream().anyMatch(v->v.operation().stage()==stage))continue;
            boolean excluded=grant.operation()==R8Product.Operation.COMPILE&&directExcluded.contains(stage);
            if(excluded){Operation inactive=journal.open(stage,null,"worker-inactive-"+stage.name(),List.of(admission),List.of());journal.skip(inactive,admission,"Direct compile does not request this stage");continue;}
            if(failed==null)throw new AicException("E_ARTIFACT_CONFLICT","Successful direct compile has a missing required occurrence: "+stage);
            if(stage.ordinal()<=failed.operation().stage().ordinal()){
                if(grant.operation()!=R8Product.Operation.RUN)throw new AicException("E_ARTIFACT_CONFLICT","Missing earlier worker occurrence: "+stage);
                Operation inactive=journal.open(stage,null,"worker-unobserved-"+stage.name(),List.of(failed.latestStageRef()),List.of());
                journal.refuse(inactive,Status.BLOCKED,List.of(R8StageJournal.Diagnostic.simple(stage,"E_ENFORCEMENT_UNAVAILABLE","RUN_DEPENDENCY",R8StageJournal.Severity.ERROR,
                        "RUN terminated without an admitted occurrence of this stage",failed.latestStageRef(),R8StageJournal.Effects.NO_EFFECT)),admission);continue;
            }
            Operation inactive=journal.open(stage,null,"worker-pending-"+stage.name(),List.of(failed.latestStageRef()),
                    List.of(journal.dependency(failed.operation(),DependencyUse.RUN_LEVEL,failed.latestStageRef())));
            journal.leaveNotRun(inactive,failed.latestStageRef(),"Required earlier stage did not succeed");
        }
    }

    /** The worker retains the exact staged success result while still measured.
     * Only the independent supervisor can authorize and execute its publication. */
    private static ContentRef preparePublication(Prepared prepared,ContentRef staged,ContentRef admission){
        R8EvidenceStore store=prepared.store();R8StageJournal journal=prepared.journal();
        store.verifyPresent(staged);
        Map<String,Object> request=store.readJson(prepared.request());
        List<Object> profiles=List.of(request.get("target_profile"),request.get("format_profile"),
                request.get("semantic_profile"),request.get("resource_profile"),request.get("optimization_profile"));
        ContentRef result=store.putJson("staged-compile-result",PUBLIC_SCHEMA,"CommandResponse",Json.obj(
                "schema","AIC.CommandResponse/2","command","compile","status","COMPILED","exit_code",0,
                "scope",Json.obj("requested_mode","COMPILE_ONLY","requested_emit_kind",R8EvidenceStore.known(prepared.intent().emittedKind().wire),
                        "satisfied",true,"failure_class","NONE","source_result_ref",absent().wire(),"verdict_set_ref",absent().wire(),
                        "native_exit",Json.obj("kind","NOT_APPLICABLE","reason","Compile never executes the target","observation_ref",absent().wire()),
                        "unresolved_conditions",List.of()),
                "diagnostics",List.of(),"artifacts",List.of(staged.wire()),"result_ref",absent().wire(),"profile_refs",profiles,"evidence_ref",absent().wire()));
        List<R8StageJournal.Dependency> predecessors=journal.snapshot().stages().stream()
                .map(v->journal.dependency(v.operation(),DependencyUse.TERMINAL_RESULT,v.latestStageRef())).toList();
        ContentRef protocol=store.references().stream().filter(r->"host-guard-protocol".equals(r.artifactId())).findFirst()
                .orElseThrow(()->new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual publication guard protocol unavailable"));
        List<ContentRef> commitProfiles=new ArrayList<>(prepared.profiles());commitProfiles.add(protocol);
        List<ContentRef> commitInputs=new ArrayList<>(List.of(prepared.request(),staged,result,prepared.authorization(),admission));commitInputs.addAll(commitProfiles);
        Operation commit=journal.open(R8Product.Stage.RESULT_COMMIT,null,"worker-result-commit",commitInputs,predecessors);
        journal.ready(commit,commitInputs,admission);
        journal.bind(commit,Role.RESULT,"STAGED_RUN_RESULT",result,List.of(prepared.request(),staged),commitProfiles);
        journal.bind(commit,Role.AUTHORIZATION,"COMMIT_GRANT",prepared.authorization(),List.of(prepared.request(),prepared.guard()),commitProfiles);
        R8EvidenceManifest.pinSelectedRevision(store,journal,commit,prepared.request(),absent());
        return result;
    }

    private static ContentRef prepareRunPublication(R8EvidenceStore store,R8StageJournal journal,R8OrdinaryRunWorker.Result actual,
            ContentRef guard,ContentRef authorization,ContentRef admission){
        store.verifyPresent(actual.request());store.verifyPresent(actual.artifact());store.verifyPresent(actual.revision());
        Map<String,Object> envelope=store.readJson(actual.request());
        List<Object> profiles=List.of(envelope.get("target_profile"),envelope.get("format_profile"),envelope.get("semantic_profile"),
                envelope.get("resource_profile"),envelope.get("execution_profile"),envelope.get("model_profile"));
        boolean compileOnly=actual.mode()==R8RequestOracle.Mode.COMPILE_ONLY;
        Map<String,Object> nativeExit=Json.obj("kind","NOT_APPLICABLE","reason","Confirmed compile-only scope","observation_ref",absent().wire());
        if(!compileOnly){
            require(!actual.executions().isEmpty(),"E_ARTIFACT_CONFLICT","Actual execution result population unavailable");
            var last=actual.executions().get(actual.executions().size()-1);var observation=last.observed().nativeObservation();
            Map<String,Object> exit=Json.object(store.readJson(observation).get("exit"));
            require("NORMAL_EXIT".equals(exit.get("kind")),"E_ENFORCEMENT_UNAVAILABLE","Actual native normal exit evidence unavailable");
            nativeExit=Json.obj("kind","EXIT_CODE","code",exit.get("native_code"),"termination_observed",true,"observation_ref",observation.wire());
        }
        ContentRef result=store.putJson("staged-run-result",PUBLIC_SCHEMA,"CommandResponse",Json.obj("schema","AIC.CommandResponse/2","command","run",
                "status",compileOnly?"COMPILED":"EXECUTED","exit_code",0,"scope",Json.obj("requested_mode",compileOnly?"COMPILE_ONLY":"EXECUTE_ONLY",
                        "requested_emit_kind",R8EvidenceStore.known(actual.kind().wire),"satisfied",true,"failure_class","NONE","source_result_ref",absent().wire(),
                        "verdict_set_ref",absent().wire(),"native_exit",nativeExit,"unresolved_conditions",List.of()),"diagnostics",List.of(),"artifacts",List.of(actual.artifact().wire()),
                "result_ref",absent().wire(),"profile_refs",profiles,"evidence_ref",absent().wire()));
        var predecessors=new ArrayList<R8StageJournal.Dependency>();
        for(var stage:journal.snapshot().stages())predecessors.add(journal.dependency(stage.operation(),stage.operation()==actual.selectedAttempt()?DependencyUse.SELECTED_ATTEMPT:DependencyUse.TERMINAL_RESULT,
                stage.operation()==actual.selectedAttempt()?actual.revision():stage.latestStageRef()));
        ContentRef protocol=store.references().stream().filter(ref->"host-guard-protocol".equals(ref.artifactId())).findFirst().orElseThrow(()->new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual publication guard protocol unavailable"));
        List<ContentRef> commitProfiles=new ArrayList<>(actual.profiles());commitProfiles.add(protocol);
        var inputs=new java.util.LinkedHashSet<>(List.of(actual.request(),actual.artifact(),actual.revision(),result,authorization,admission));inputs.addAll(commitProfiles);
        for(var execution:actual.executions())inputs.add(execution.observed().nativeObservation());
        Operation commit=journal.open(R8Product.Stage.RESULT_COMMIT,null,"worker-result-commit",List.copyOf(inputs),predecessors);
        journal.ready(commit,List.copyOf(inputs),admission);
        journal.bind(commit,Role.RESULT,"STAGED_RUN_RESULT",result,List.of(actual.request(),actual.artifact(),actual.revision()),commitProfiles);
        journal.bind(commit,Role.AUTHORIZATION,"COMMIT_GRANT",authorization,List.of(actual.request(),guard),commitProfiles);
        R8EvidenceManifest.pinSelectedRevision(store,journal,commit,actual.request(),actual.revision());return result;
    }

    private static void refuseNativeStage(R8StageJournal journal,String attempt,ContentRef admission,String code,String detail,Status status){
        var stages=journal.snapshot().stages();
        var remaining=List.of(R8Product.Stage.LOWER,R8Product.Stage.ENCODE,R8Product.Stage.OBJECT_WRITE,R8Product.Stage.LINK,R8Product.Stage.RESULT_COMMIT);
        R8Product.Stage stage=remaining.stream().filter(candidate->stages.stream().noneMatch(v->v.operation().stage()==candidate)).findFirst()
                .orElseThrow(()->new AicException("E_ARTIFACT_CONFLICT","Native failure has no unfinished build occurrence"));
        var previous=stages.stream().filter(v->v.status()==Status.PASS&&v.operation().stage().ordinal()<stage.ordinal())
                .max(java.util.Comparator.comparingInt(v->v.operation().stage().ordinal())).orElseThrow();
        Operation op=journal.open(stage,attempt,attempt+"-refused-"+stage.name(),List.of(previous.latestStageRef()),List.of(prior(journal,previous.operation())));
        journal.refuse(op,status,List.of(R8StageJournal.Diagnostic.simple(stage,code,"NATIVE_BUILD",R8StageJournal.Severity.ERROR,detail,admission,R8StageJournal.Effects.NO_EFFECT)),admission);
    }

    private static void execute(R8GuardWorker.Session worker,List<R8GuardChannel.Ref> imported)throws IOException{
        R8Policy.Grant grant=R8Policy.workerGrant(worker);R8Budget budget=new R8Budget(grant.profile());
        var scope=worker.scope();Map<String,Object> provider=Json.object(Json.parse(worker.readVerified(scope.providerProfile(),budget.profile().cap("per_file_bytes"))));
        var identity=R8EvidenceStore.RunIdentity.read(scope.identity());
        R8EvidenceStore store=R8EvidenceStore.guarded(identity,worker.metadataRoot(),worker,providerSource(provider,"run-origin"),budget.profile(),List.of());
        R8StageJournal journal=new R8StageJournal(store);Map<String,ContentRef> inputs=new LinkedHashMap<>(),acquisitionProofs=new LinkedHashMap<>();
        ContentRef guard=register(store,scope.workerBinding(),true),authorization=register(store,scope.authorization(),true),resources=register(store,scope.resourceProfile(),true);
        ContentRef target=register(store,providerSource(provider,"target-profile"),true),admission=register(store,providerSource(provider,"actual-worker-grant"),true);
        register(store,providerSource(provider,"host-guard-protocol"),true);
        for(R8GuardChannel.Ref actual:imported){
            inputs.put(actual.artifactId(),register(store,actual,false));
            acquisitionProofs.put(actual.artifactId(),register(store,worker.sourceAcquisition(actual),true));
        }
        for(Object value:Json.array(worker.launchPlan().get("input_refs"))){R8GuardChannel.Ref actual=R8GuardChannel.Ref.read(value);ContentRef ref=register(store,actual,actual.mediaType().equals("application/json"));inputs.putIfAbsent(actual.artifactId(),ref);}
        String attempt=identity.runId()+"-attempt-1";Status status=Status.BLOCKED;String code="E_ENFORCEMENT_UNAVAILABLE";String detail="Actual installed native compiler platform unavailable";
        ContentRef stagedResult=absent(),stagedOutput=absent(),publicationRequest=absent();List<ContentRef> publicationProfiles=List.of();
        try{
            if(grant.operation()==R8Product.Operation.COMPILE){
                ContentRef providerProfile=register(store,scope.providerProfile(),true);
                var registry=new R8InstalledDependencyRegistry(store,worker,grant,authorization,providerProfile,inputs,acquisitionProofs);
                Prepared prepared=prepare(store,journal,grant,budget,inputs,acquisitionProofs,guard,authorization,resources,target,admission,attempt,registry);
                status=prepared.validation().result().status();
                if(status==Status.PASS){
                    try{
                        NativeBuild built=buildNative(worker,prepared,providerProfile,admission,attempt);
                        R8Product.ArtifactKind kind=prepared.intent().emittedKind();ContentRef staged=built.artifact();
                        if(kind==R8Product.ArtifactKind.OBJECT){
                            Operation inactive=journal.open(R8Product.Stage.LINK,null,attempt+"-link-inactive",List.of(staged),List.of());
                            journal.skip(inactive,admission,"Object emission has no link stage");
                        }
                        stagedResult=preparePublication(prepared,staged,admission);
                        stagedOutput=staged;publicationRequest=prepared.request();publicationProfiles=prepared.profiles();
                        code="NONE";detail="Native "+kind+" bytes retained for independent authorized publication";status=Status.PASS;
                    }catch(AicException failure){
                        code=failure.code();detail=failure.getMessage();
                        var failed=journal.snapshot().stages().stream().filter(v->v.status().terminal()&&v.status()!=Status.PASS&&v.status()!=Status.NOT_APPLICABLE).findFirst().orElse(null);
                        if(failed!=null)status=failed.status();
                        else{
                            status=code.equals("E_ENFORCEMENT_UNAVAILABLE")?Status.BLOCKED:Status.REJECTED;
                            refuseNativeStage(journal,attempt,admission,code,detail,status);
                        }
                    }
                }
                else if(!prepared.validation().result().diagnostics().isEmpty()){var diagnostic=prepared.validation().result().diagnostics().get(0);code=diagnostic.code();detail=diagnostic.message();}
            }else if(grant.operation()==R8Product.Operation.RUN){
                ContentRef providerProfile=register(store,scope.providerProfile(),true);
                var actual=R8OrdinaryRunWorker.run(worker,store,journal,grant,budget,inputs,acquisitionProofs,guard,authorization,resources,target,admission,providerProfile);
                status=actual.status();code=actual.code();detail=actual.detail();
                if(status==Status.PASS){
                    stagedResult=prepareRunPublication(store,journal,actual,guard,authorization,admission);
                    stagedOutput=actual.artifact();publicationRequest=actual.request();publicationProfiles=actual.profiles();
                }
            }else detail="Actual integrated worker operation unavailable for "+grant.operation();
        }catch(AicException failure){code=failure.code();detail=failure.getMessage();status=code.equals("E_ENFORCEMENT_UNAVAILABLE")?Status.BLOCKED:Status.REJECTED;
            var terminalFailure=journal.snapshot().stages().stream().filter(v->v.status().terminal()&&v.status()!=Status.PASS&&v.status()!=Status.NOT_APPLICABLE).findFirst().orElse(null);
            if(terminalFailure!=null)status=terminalFailure.status();
            for(var view:journal.snapshot().stages())if(view.status()==Status.READY||view.status()==Status.RUNNING){
                boolean effectStarted=view.status()==Status.RUNNING&&Set.of(R8Product.Stage.MODEL_INVOKE,R8Product.Stage.LINK,R8Product.Stage.EXECUTE,R8Product.Stage.RESULT_COMMIT).contains(view.operation().stage());
                Status actualStatus=effectStarted?Status.UNKNOWN:status;if(effectStarted)status=Status.UNKNOWN;
                var diagnostic=R8StageJournal.Diagnostic.simple(view.operation().stage(),code,"GUARDED_WORKER",R8StageJournal.Severity.ERROR,detail,admission,effectStarted?R8StageJournal.Effects.UNKNOWN:R8StageJournal.Effects.NO_EFFECT);
                if(view.status()==Status.READY)journal.refuse(view.operation(),actualStatus,List.of(diagnostic),admission);
                else journal.finishWithBindings(view.operation(),actualStatus,List.of(),List.of(diagnostic),admission);
            }
        }
        closeUnstarted(journal,grant,admission,code,detail,status);
        R8StageJournal.JournalSnapshot snapshot=journal.snapshot();
        require(snapshot.complete()&&!snapshot.poisoned(),"E_ENFORCEMENT_UNAVAILABLE","Actual worker stage evidence incomplete");
        List<Map<String,Object>> typed=new ArrayList<>();
        if(status==Status.PASS)for(ContentRef content:store.references()){
            R8EvidenceStore.TypedSchema type=store.typedSchema(content);
            if(type!=null)typed.add(Json.obj("ref",store.guardRef(content).wire(),"asset",type.asset(),"definition",type.def()));
        }
        ContentRef terminal=register(store,worker.produceMetadata("worker-terminal-payload",Json.canonicalBytes(Json.obj("kind","AICompilerGuardedWorkerTerminal","identity",identity.wire(),"operation",grant.operation().name(),"status",status.name(),"code",code,"message",detail,"stage_refs",snapshot.stageRefs().stream().map(ContentRef::wire).toList(),"event_refs",snapshot.eventRefs().stream().map(ContentRef::wire).toList(),"binding_refs",snapshot.bindingRefs().stream().map(ContentRef::wire).toList(),"artifact_refs",snapshot.artifactRefs().stream().map(ContentRef::wire).toList(),
                "publication",status==Status.PASS?Json.obj("request_ref",publicationRequest.wire(),"staged_result_ref",stagedResult.wire(),"output_ref",stagedOutput.wire(),"profile_refs",publicationProfiles.stream().map(ContentRef::wire).toList(),"typed_refs",typed):null),budget.profile().cap("per_file_bytes"))),true);
        worker.done(store.guardRef(terminal),null,snapshot.stages().stream().map(view->store.guardRef(view.latestStageRef())).toList());
    }
}
