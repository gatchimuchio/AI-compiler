package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8ObjectModel.Symbol;
import aic.R8Product.Target;
import aic.R8StaticLinker.*;
import aic.R8SymbolJson.Checkpoint;

import java.util.*;

/** Joins actual D10 declarations/approved lock occurrences to actual emitted D14 object and linker inputs. */
final class R8NativeLinkBindings {
    private R8NativeLinkBindings() {}

    record ObjectEvidence(String id, R8ModuleResolver.ModuleKey module, R8ObjectWriter.Result emitted,
                          List<R8ObjectWriter.SymbolInput> symbols, List<R8NativeSectionProducer.ExportBinding> exports) {
        ObjectEvidence { identity(id); Objects.requireNonNull(emitted); symbols = List.copyOf(symbols); exports = List.copyOf(exports); }
    }
    /** Extra startup/runtime/import-library input must have actual independently approved D10-compatible lock and acquisition proofs. */
    record RuntimeRegistration(String role, ContentRef artifact, ContentRef dependencyLock, ContentRef resolution) {
        RuntimeRegistration {
            require(Set.of("CRT", "RUNTIME_OBJECT", "IMPORT_LIBRARY", "LOCKED_LIBRARY", "ARCHIVE").contains(role), "Unadmitted D10-compatible startup/runtime native input role");
            Objects.requireNonNull(artifact); Objects.requireNonNull(dependencyLock); Objects.requireNonNull(resolution);
        }
    }
    record LockedArtifact(String id, String role, ContentRef artifact, ContentRef dependencyLock, ContentRef resolution,
                          Map<String,Object> nativeObservation, List<String> loaderProviders) {
        LockedArtifact { nativeObservation = R8ObjectModel.freezeMap(nativeObservation); loaderProviders = List.copyOf(loaderProviders); }
        Map<String,Object> wire() { return Json.obj("id", id, "role", role, "artifact_ref", artifact.wire(), "dependency_lock_ref", dependencyLock.wire(),
                "actual_resolution_ref", resolution.wire(), "native_observation", nativeObservation, "loader_providers", loaderProviders); }
    }
    record Bound(Map<String,ObjectUnit> objects, Map<String,DependencyLock> dependencies, List<ApprovedSelection> approvedSelections,
                 List<LockedArtifact> nativeArtifacts, ContentRef evidence) {
        Bound { objects = Collections.unmodifiableMap(new LinkedHashMap<>(objects)); dependencies = Collections.unmodifiableMap(new LinkedHashMap<>(dependencies));
            approvedSelections = List.copyOf(approvedSelections); nativeArtifacts = List.copyOf(nativeArtifacts); }
    }
    private record ActualLock(DependencyLock lock, ContentRef artifact, ContentRef proof, ContentRef resolution,
                              Map<String,Object> declaration, Map<String,Object> acquisition, String role, Map<String,Object> observation) {}
    private record NativeDeclaration(ObjectEvidence owner, Symbol symbol, R8ObjectWriter.SymbolInput input,
                                     String logicalId, String logicalName, String declarationSha256, Linkage linkage,
                                     ContentRef actualDeclaration, String dependencyId) {}

    /** Qualified identity is the retained exact D10 dependency resolution occurrence, not an unscoped module-local dependency ID. */
    static String dependencyId(R8ModuleResolver.Dependency actual) { return actual.proof().artifactId(); }

    static Bound bind(R8EvidenceStore store, Target target, R8ModuleResolver.ResolvedGraph resolved, List<ObjectEvidence> inputs,
                      List<RuntimeRegistration> startup, R8Budget.Profile budget, String evidenceId, Checkpoint check) {
        check.check(); store.checkpointGuarded(); Objects.requireNonNull(resolved);
        Map<String,Object> graph = store.readJson(resolved.graphRef()), declarationPlan = store.readJson(resolved.nativeLinkPlan());
        require("ResolvedModuleGraph".equals(graph.get("kind")) && target.id.equals(graph.get("target")) && resolved.nativeLinkPlan().wire().equals(graph.get("native_link_plan")),
                "Actual D10 module graph does not bind retained native declaration plan");
        require("NativeLinkDeclarationPlan".equals(declarationPlan.get("kind")) && target.id.equals(Json.object(declarationPlan.get("target_profile")).get("id")),
                "Actual D10 native declaration plan refers to another target");
        require(resolved.resolution().root().graph().target() == target, "Actual D10 resolved root target differs");
        for (ContentRef evidence : resolved.evidence()) store.verifyPresent(evidence);

        Map<R8ModuleResolver.ModuleKey,R8ModuleResolver.Module> modules = new LinkedHashMap<>();
        for (R8ModuleResolver.Module module : resolved.resolution().modules()) {
            require(modules.putIfAbsent(module.key(), module) == null && module.graph().target() == target, "Actual D10 module identity is repeated or differs in target");
            for (ContentRef ref : List.of(module.source(),module.canonical(),module.validation(),module.storage()))store.verifyPresent(ref);
        }
        require(Json.array(declarationPlan.get("modules")).equals(modules.keySet().stream().map(R8ModuleResolver.ModuleKey::wire).toList()), "Retained D10 module population or order differs");
        Map<String,ObjectEvidence> objectInputs = new LinkedHashMap<>();
        for (ObjectEvidence input : inputs) {
            check.check();require(objectInputs.putIfAbsent(input.id(),input)==null,"Duplicate actual emitted link object identity");
            verifyObject(store,target,input,budget,check);
            require(input.module()==null||modules.containsKey(input.module()),"Actual emitted object refers to an unapproved source module");
            if(input.module()!=null)verifyModuleObject(store,input,modules.get(input.module()));
        }

        Map<String,ActualLock> locks = new LinkedHashMap<>(); List<Object> declaredDependencies = Json.array(declarationPlan.get("dependencies"));
        List<ContentRef> exactResolutions = new ArrayList<>();
        for (R8ModuleResolver.Dependency dependency : resolved.resolution().dependencies()) {
            check.check(); for(ContentRef evidence:dependency.evidence())store.verifyPresent(evidence);
            String id = dependencyId(dependency); exactResolutions.add(dependency.proof());
            require(declaredDependencies.stream().map(Json::object).anyMatch(row -> dependency.proof().wire().equals(row.get("resolution_ref"))
                            && dependency.artifact().wire().equals(row.get("artifact")) && dependency.owner().moduleId().equals(row.get("owner_module_id"))
                            && dependency.declaration().id().equals(row.get("dependency_id"))),"Actual D10 dependency occurrence differs from exact native declaration plan");
            Set<R8ModuleResolver.ModuleKey> providerModules=new LinkedHashSet<>();
            if(dependency.module()!=null){
                providerModules.add(dependency.module().key());
                for(R8ModuleResolver.Import imported:resolved.resolution().imports())if(imported.dependency()==dependency&&imported.module()!=null){
                    Map<String,Object> proof=store.readJson(imported.evidence());
                    require(imported.module().key().wire().equals(proof.get("actual_module"))&&dependency.proof().wire().equals(proof.get("dependency_resolution")),"Private re-export provider differs from actual D10 import resolution");
                    providerModules.add(imported.module().key());
                }
            }
            List<String> providers=inputs.stream().filter(i->providerModules.contains(i.module())).map(ObjectEvidence::id).toList();
            ActualLock actual = verifyLock(store,target,id,dependency.artifact(),dependency.lock(),dependency.proof(),null,providers,budget,check);
            require(locks.putIfAbsent(id,actual)==null,"Duplicate exact D10 acquired dependency identity");
        }
        require(declaredDependencies.size()==exactResolutions.size(),"Retained D10 native dependency population differs");
        for(RuntimeRegistration input:startup){
            check.check();String id=input.resolution().artifactId();
            ActualLock actual=verifyLock(store,target,id,input.artifact(),input.dependencyLock(),input.resolution(),input.role(),List.of(),budget,check);
            ActualLock previous=locks.putIfAbsent(id,actual);
            if(previous!=null){require(previous.artifact().equals(actual.artifact())&&previous.proof().equals(actual.proof())&&previous.resolution().equals(actual.resolution()),"Startup/runtime input differs from admitted dependency occurrence");locks.put(id,actual);}
        }

        List<Map<String,Object>> rows=Json.array(graph.get("symbol_table")).stream().map(Json::object).toList();
        List<NativeDeclaration> actualDeclarations=new ArrayList<>();Map<String,ObjectUnit> units=new LinkedHashMap<>();
        for(ObjectEvidence input:inputs){
            check.check();Map<String,Linkage> linkage=new LinkedHashMap<>();Map<String,R8ObjectWriter.SymbolInput> planned=new LinkedHashMap<>();
            for(R8ObjectWriter.SymbolInput symbol:input.symbols())require(planned.putIfAbsent(symbol.symbol().id(),symbol)==null,"Duplicate actual native symbol input identity");
            for(Symbol symbol:input.emitted().plan().symbols()){
                check.check();if(symbol.binding().equals("LOCAL"))continue;R8ObjectWriter.SymbolInput actual=planned.get(symbol.id());
                require(actual!=null&&actual.symbol().equals(symbol),"Public/undefined native object symbol lacks actual typed producer plan: "+symbol.id());
                NativeDeclaration declaration=declaration(store,target,resolved,input,actual,rows,locks,budget,check);
                require(linkage.putIfAbsent(symbol.id(),declaration.linkage())==null,"Duplicate actual native external linkage");actualDeclarations.add(declaration);
            }
            byte[] bytes=store.readVerified(input.emitted().objectRef());units.put(input.id(),new ObjectUnit(input.id(),input.emitted().plan(),bytes,linkage));
        }

        List<LockedArtifact> artifacts = actualNativeArtifacts(target,locks,actualDeclarations,check);
        List<ApprovedSelection> approvals=new ArrayList<>();List<Map<String,Object>> approvalEvidence=new ArrayList<>();
        for(Object raw:Json.array(declarationPlan.get("approved_weak_selections"))){
            check.check();Map<String,Object> wrapper=Json.object(raw),selection=Json.object(wrapper.get("selection"));
            ContentRef proof=ContentRef.read(wrapper.get("proof_ref"));store.verifyPresent(proof);
            require("ApprovedWeakLinkSelection".equals(selection.get("kind"))&&target.id.equals(Json.object(selection.get("target_profile")).get("id"))
                            && resolved.resolution().root().key().wire().equals(selection.get("root"))&&store.readJson(proof).equals(selection)
                            && wrapper.get("approval_source_identity") instanceof String v&&!v.isBlank(),"Actual approved D10 weak-selection proof does not match retained root/target/winner");
            String external=Json.text(selection.get("external_name"));List<SymbolId> candidates=new ArrayList<>();
            for(Object candidate:Json.array(selection.get("candidates")))candidates.add(actualCandidate(target,external,Json.object(candidate),actualDeclarations));
            SymbolId winner=actualCandidate(target,external,Json.object(selection.get("winner")),actualDeclarations);
            String nativeName=nativeName(target,external);ApprovedSelection approval=new ApprovedSelection(nativeName,candidates,winner,proof.sha256());approvals.add(approval);
            approvalEvidence.add(Json.obj("native_name",nativeName,"candidate_symbols",candidates.stream().map(SymbolId::wire).toList(),"winner",winner.wire(),"d10_approval_ref",proof.wire()));
        }
        Map<String,DependencyLock> dependencies=new LinkedHashMap<>();locks.forEach((id,lock)->dependencies.put(id,lock.lock()));
        List<Map<String,Object>> bindingEvidence=new ArrayList<>();for(NativeDeclaration declaration:actualDeclarations){Linkage linkage=declaration.linkage();bindingEvidence.add(Json.obj("object_id",declaration.owner().id(),"symbol_id",declaration.symbol().id(),"native_name",declaration.symbol().name(),"logical_id",declaration.logicalId(),"logical_name",declaration.logicalName(),
                "declaration_sha256",declaration.declarationSha256(),"symbol_plan_ref",declaration.input().planRef().wire(),"declaration_ref",declaration.actualDeclaration().wire(),"abi_sha256",linkage.abiSha256(),"signature_sha256",linkage.signatureSha256(),"symbol_version",linkage.version(),"dependency_id",declaration.dependencyId(),"required",linkage.required(),"weak_guarded",linkage.weakGuarded()));}
        ContentRef proof=store.putBytes(evidenceId,"application/json",Json.canonicalBytes(Json.obj("kind","ACTUAL_D10_NATIVE_LINK_BINDINGS","target",target.id,"module_graph_ref",resolved.graphRef().wire(),"native_declaration_plan_ref",resolved.nativeLinkPlan().wire(),"actual_native_declarations",bindingEvidence,"actual_approved_selections",approvalEvidence,"locked_native_artifacts",artifacts.stream().map(LockedArtifact::wire).toList(),
                "dependency_locks",locks.values().stream().map(lock->Json.obj("id",lock.lock().id(),"version",lock.lock().version(),"artifact_ref",lock.artifact().wire(),"dependency_lock_ref",lock.proof().wire(),"actual_resolution_ref",lock.resolution().wire(),"abi_sha256",lock.lock().abiSha256(),"verified_object_providers",lock.lock().verifiedObjectProviders())).toList()),budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));
        return new Bound(units,dependencies,approvals,artifacts,proof);
    }

    private static ActualLock verifyLock(R8EvidenceStore store,Target target,String id,ContentRef artifact,ContentRef lockRef,
                                         ContentRef resolutionRef,String requestedRole,List<String> providers,R8Budget.Profile budget,Checkpoint check){
        check.check();for(ContentRef ref:List.of(artifact,lockRef,resolutionRef))store.verifyPresent(ref);
        Map<String,Object> lock=store.readJson(lockRef),resolution=store.readJson(resolutionRef),identity=Json.object(lock.get("identity"));
        require("DependencyLock".equals(lock.get("kind"))&&"DependencyResolution".equals(resolution.get("kind"))
                        &&artifact.wire().equals(lock.get("content_ref"))&&lockRef.wire().equals(resolution.get("lock_ref"))
                        &&Objects.equals(lock.get("dependency_id"),resolution.get("dependency_id"))&&Objects.equals(lock.get("owner_module_id"),resolution.get("owner_module_id"))
                        &&Objects.equals(lock.get("owner_module_version"),resolution.get("owner_module_version"))
                        &&target.id.equals(Json.object(resolution.get("target_profile")).get("id"))
                        &&resolution.get("approval_source_identity") instanceof String approved&&!approved.isBlank(),"Actual native dependency lock, approval or resolution identity differs");
        Map<String,Object> acquisition=Json.object(resolution.get("actual_acquisition")),abi=Json.object(lock.get("abi_profile"));
        require(artifact.wire().equals(acquisition.get("content_ref"))&&abi.equals(resolution.get("abi_profile")),"Actual native acquired bytes or ABI profile differs from lock");
        store.verifyPresent(ContentRef.read(acquisition.get("proof_ref")));store.verifyPresent(ContentRef.read(resolution.get("authorization_ref")));
        String abiSha=Json.text(abi.get("sha256")),kind=Json.text(identity.get("kind")),declared=Json.text(lock.get("dependency_kind"));
        String version=switch(kind){case "AIC_MODULE"->Json.text(identity.get("module_version"));case "NATIVE_ARTIFACT"->Json.text(identity.get("release_version"));case "OS_SERVICE"->Json.text(identity.get("api_version"));default->throw invalid("Unknown actual native dependency identity kind");};
        Map<String,Object> observation=Map.of();String role;
        if(kind.equals("AIC_MODULE")){
            require(requestedRole==null&&"FILE".equals(acquisition.get("kind"))&&"DP09-PRIVATE-CALL".equals(abi.get("id")),"AIC source dependency cannot substitute native startup or ordinary linker artifact");
            require(resolution.get("module_identity") instanceof Map<?,?>,"AIC source module identity absent from actual resolution");role="AIC_MODULE";
        }else if(kind.equals("OS_SERVICE")){
            require(requestedRole==null&&"REGISTERED_OS_SERVICE".equals(acquisition.get("kind")),"OS service registry cannot substitute native tool file input");role="OS_SERVICE";
        }else{
            require(providers.isEmpty()&&"FILE".equals(acquisition.get("kind"))&&("DP09-ABI-"+target.id).equals(abi.get("id")),"Actual external native dependency target ABI or acquisition kind differs");
            for(String field:List.of("absolute_path","root_identity","file_identity"))require(acquisition.get(field) instanceof String value&&!value.isBlank(),"Actual acquired native source file identity is absent");
            ContentRef metadata=ContentRef.read(resolution.get("native_metadata_ref"));store.verifyPresent(metadata);
            require(metadata.wire().equals(lock.get("native_metadata_ref")),"Actual native metadata does not match approved lock occurrence");
            Map<String,Object> registered=store.readJson(metadata);
            require("NativeDependencyMetadata".equals(registered.get("kind"))&&artifact.wire().equals(registered.get("artifact_ref")),"Actual admitted native symbol metadata refers to different acquired source");
            byte[] bytes=store.readVerified(artifact);long maximum=budget.cap("artifact_bytes");
            switch(declared){
                case "STATIC"->{
                    observation=R8NativeArchive.read(target,bytes,maximum,check);
                    boolean imports=Json.array(observation.get("members")).stream().map(Json::object).anyMatch(member->"SHORT_IMPORT".equals(member.get("member_kind")));
                    if(target==Target.T_WX||target==Target.T_WA){List<R8CoffLongImport.Binding> longImports=R8CoffLongImport.observe(target,bytes,observation,check);Map<String,Object> enriched=new LinkedHashMap<>(observation);
                        enriched.put("long_form_import_bindings",longImports.stream().map(R8CoffLongImport.Binding::wire).toList());observation=enriched;imports|=!longImports.isEmpty();}
                    role=imports?"IMPORT_LIBRARY":"ARCHIVE";
                    Set<String> indexed=new HashSet<>();for(Object raw:Json.array(observation.get("primary_index")))indexed.add(Json.text(Json.object(raw).get("symbol")));
                    for(Object raw:Json.array(registered.get("symbols"))){Map<String,Object> symbol=Json.object(raw);require(indexed.contains(Json.text(symbol.get("native_name"))),"Registered native archive symbol is absent from actual member index");}
                    if(requestedRole!=null)require(imports?requestedRole.equals("IMPORT_LIBRARY"):Set.of("ARCHIVE","CRT","LOCKED_LIBRARY").contains(requestedRole),"Exact acquired archive is incompatible with requested startup/import role");
                }
                case "OBJECT"->{
                    List<String> names=R8NativeArchive.eligibleSymbols(target,bytes,check);
                    for(Object raw:Json.array(registered.get("symbols")))require(names.contains(Json.text(Json.object(raw).get("native_name"))),"Registered native object symbol is absent from actual native symbol table");
                    observation=Json.obj("format","NATIVE_RELOCATABLE_INPUT","eligible_symbols",names,"actual_sha256",artifact.sha256());
                    role="LOCKED_LIBRARY";if(requestedRole!=null)require(Set.of("CRT","RUNTIME_OBJECT","LOCKED_LIBRARY").contains(requestedRole),"Exact acquired object is incompatible with requested startup/runtime role");
                }
                case "SHARED"->{
                    observation=R8NativeImageReader.readDependency(target,bytes,maximum,check);
                    role=target==Target.T_WX||target==Target.T_WA?"LOADER_IMAGE":"LOCKED_LIBRARY";
                    require(requestedRole==null||requestedRole.equals("LOCKED_LIBRARY")&&role.equals("LOCKED_LIBRARY"),"A PE DLL is a locked loader image; an actual import library is required for link input");
                }
                default->throw invalid("Unsupported actual native dependency declaration kind: "+declared);
            }
            if(requestedRole!=null)role=requestedRole;
        }
        String lockKind=kind.equals("AIC_MODULE")?kind:kind.equals("OS_SERVICE")?kind:declared;
        DependencyLock actual=new DependencyLock(id,version,artifact.sha256(),abiSha,lockKind,providers);
        return new ActualLock(actual,artifact,lockRef,resolutionRef,lock,acquisition,role,observation);
    }

    private static List<LockedArtifact> actualNativeArtifacts(Target target,Map<String,ActualLock> locks,List<NativeDeclaration> declarations,Checkpoint check){
        Map<String,ActualLock> loaders=new HashMap<>();
        for(ActualLock actual:locks.values())if(actual.role().equals("LOADER_IMAGE")){
            String base=java.nio.file.Path.of(Json.text(actual.acquisition().get("absolute_path"))).getFileName().toString();
            Map<String,Object> loader=Json.object(actual.observation().get("loader"));Object exported=loader.get("export_library");
            for(String name:exported instanceof String value?List.of(base,value):List.of(base)){
                String key=name.toLowerCase(Locale.ROOT);ActualLock prior=loaders.putIfAbsent(key,actual);require(prior==null||prior.lock().id().equals(actual.lock().id()),"Ambiguous admitted DLL loader identity");
            }
        }
        List<LockedArtifact> result=new ArrayList<>();
        for(ActualLock actual:locks.values()){
            check.check();if(actual.role().equals("AIC_MODULE")||actual.role().equals("OS_SERVICE"))continue;
            List<String> providers=new ArrayList<>();
            if(actual.role().equals("IMPORT_LIBRARY")){
                require(target==Target.T_WX||target==Target.T_WA,"Native import library assigned to non-PE target");
                Set<String> needed=new HashSet<>();for(NativeDeclaration declaration:declarations)if(actual.lock().id().equals(declaration.dependencyId())&&declaration.symbol().definition().equals("UNDEFINED"))needed.add(declaration.symbol().name());
                for(Object raw:Json.array(actual.observation().get("members"))){
                    Map<String,Object> member=Json.object(raw);if(!"SHORT_IMPORT".equals(member.get("member_kind")))continue;
                    Map<String,Object> binding=Json.object(member.get("import_binding"));String dll=Json.text(binding.get("dll"));
                    ActualLock dependency=loaders.get(dll.toLowerCase(Locale.ROOT));
                    boolean required=Json.array(member.get("eligible_symbols")).stream().map(Json::text).anyMatch(needed::contains);
                    if(required)require(dependency!=null,"Selected required import-library symbol identifies DLL outside exact admitted loader dependency lock: "+dll);
                    if(dependency!=null&&!providers.contains(dependency.lock().id()))providers.add(dependency.lock().id());
                }
                for(Object raw:Json.array(actual.observation().getOrDefault("long_form_import_bindings",List.of()))){
                    Map<String,Object> binding=Json.object(raw);String dll=Json.text(binding.get("dll"));ActualLock dependency=loaders.get(dll.toLowerCase(Locale.ROOT));
                    boolean required=Json.array(binding.get("eligible_symbols")).stream().map(Json::text).anyMatch(needed::contains);
                    if(required)require(dependency!=null,"Required actual long-form import binding identifies DLL outside admitted loader dependency lock: "+dll);
                    if(dependency!=null&&!providers.contains(dependency.lock().id()))providers.add(dependency.lock().id());
                }
            }
            result.add(new LockedArtifact(actual.lock().id(),actual.role(),actual.artifact(),actual.proof(),actual.resolution(),actual.observation(),providers));
        }
        if(target==Target.T_WX||target==Target.T_WA)for(NativeDeclaration declaration:declarations){
            check.check();if(!declaration.symbol().definition().equals("UNDEFINED")||declaration.dependencyId()==null)continue;
            ActualLock provider=locks.get(declaration.dependencyId());if(provider==null||!provider.role().equals("LOADER_IMAGE"))continue;
            boolean matched=false;
            for(LockedArtifact candidate:result)if(candidate.role().equals("IMPORT_LIBRARY"))for(Object raw:Json.array(candidate.nativeObservation().get("members"))){
                Map<String,Object> member=Json.object(raw);if(!"SHORT_IMPORT".equals(member.get("member_kind")))continue;
                Map<String,Object> binding=Json.object(member.get("import_binding"));ActualLock dll=loaders.get(Json.text(binding.get("dll")).toLowerCase(Locale.ROOT));
                if(dll!=null&&dll.lock().id().equals(provider.lock().id())&&Json.array(member.get("eligible_symbols")).contains(declaration.symbol().name()))matched=true;
            }
            for(LockedArtifact candidate:result)if(candidate.role().equals("IMPORT_LIBRARY"))for(Object raw:Json.array(candidate.nativeObservation().getOrDefault("long_form_import_bindings",List.of()))){
                Map<String,Object> binding=Json.object(raw);ActualLock dll=loaders.get(Json.text(binding.get("dll")).toLowerCase(Locale.ROOT));
                if(dll!=null&&dll.lock().id().equals(provider.lock().id())&&Json.array(binding.get("eligible_symbols")).contains(declaration.symbol().name()))matched=true;
            }
            if(!matched&&declaration.linkage().required())throw unavailable("Required PE DLL declaration lacks actual admitted import-library member binding: "+declaration.symbol().name());
        }
        return List.copyOf(result);
    }

    private static NativeDeclaration declaration(R8EvidenceStore store,Target target,R8ModuleResolver.ResolvedGraph resolved,ObjectEvidence owner,
                                                 R8ObjectWriter.SymbolInput input,List<Map<String,Object>> rows,Map<String,ActualLock> locks,
                                                 R8Budget.Profile budget,Checkpoint check){
        Symbol symbol=input.symbol();store.verifyPresent(input.planRef());store.verifyPresent(input.sourceRef());
        require(store.readJson(input.planRef()).equals(R8ObjectWriter.symbolPlan(symbol,input.sourceRef(),input.abiProfile(),input.dependency(),input.signature(),input.required())),"Actual native symbol producer plan differs from emitted symbol/linkage");
        R8Schema.ofAsset("DP02_FinalRequestEnvelope.schema.json").validate("ProfileRef",input.abiProfile());String abi=Json.text(input.abiProfile().get("sha256"));
        String logicalId=null,logicalName=null,signature=null,version="UNVERSIONED",dependency=null;ContentRef declaration=input.sourceRef();
        Map<String,Object> row=null;
        if(owner.module()!=null){
            String module=owner.module().moduleId();List<R8NativeSectionProducer.ExportBinding> exports=owner.exports().stream().filter(e->e.symbolId().equals(symbol.id())).toList();
            List<R8ModuleResolver.Import> imports=resolved.resolution().imports().stream().filter(i->i.owner().moduleId().equals(module)
                    &&(i.evidence().equals(input.sourceRef())||i.dependency().proof().equals(input.dependency())&&i.nativeSymbol()!=null&&i.nativeSymbol().nativeName().equals(symbol.name()))).toList();
            if(symbol.definition().equals("UNDEFINED")&&!imports.isEmpty()){
                require(imports.size()==1,"Actual emitted import has ambiguous D10 declaration occurrence");R8ModuleResolver.Import selected=imports.get(0);
                logicalId=selected.declaration().id();row=symbolRow(rows,module,logicalId);logicalName=Json.text(selected.expected().get("name"));
                if(selected.nativeSymbol()!=null)require(symbol.name().equals(selected.nativeSymbol().nativeName()),"Actual emitted native import name differs from locked native declaration");
                if(selected.dependency().module()==null)require(abi.equals(locks.get(dependencyId(selected.dependency())).lock().abiSha256()),"Actual imported symbol ABI differs from admitted native dependency ABI");
                dependency=dependencyId(selected.dependency());declaration=selected.evidence();version=version(Json.object(selected.expected().get("symbol_version")));
                if(input.signature().present())store.verifyPresent(input.signature());else throw unavailable("Actual native imported symbol typed signature/type evidence unavailable");
            }else if(!exports.isEmpty()){
                require(exports.size()==1,"One native symbol has ambiguous actual export registration");var export=exports.get(0);store.verifyPresent(export.proof());
                Map<String,Object> binding=store.readJson(export.proof());require("NATIVE_EXPORT_BINDING".equals(binding.get("kind"))&&export.declarationId().equals(binding.get("declared_export_id"))
                                &&input.planRef().wire().equals(binding.get("actual_symbol_plan"))&&symbol.name().equals(export.nativeName()),"Actual native export proof refers to different typed symbol plan");
                row=symbolRow(rows,module,export.declarationId());logicalId=Json.text(binding.get("declared_symbol_id"));logicalName=knownText(row.get("external_name"));
                require(logicalName!=null&&nativeName(target,logicalName).equals(symbol.name()),"Actual exported symbol spelling differs from D10 declaration");declaration=export.proof();
            }else{
                Object id=symbol.attributes().get("logical_function_id");if(id==null)id=symbol.attributes().get("global_id");
                if(id instanceof String logical){
                    List<Map<String,Object>> found=rows.stream().filter(r->module.equals(r.get("module_id"))&&logical.equals(r.get("internal_id"))&&knownText(r.get("external_name"))!=null).toList();
                    if(found.size()==1&&nativeName(target,knownText(found.get(0).get("external_name"))).equals(symbol.name())){row=found.get(0);logicalId=logical;logicalName=knownText(row.get("external_name"));}
                }
            }
        }
        if(row!=null){
            require(symbol.visibility().equals(row.get("visibility")),"Actual emitted native symbol visibility differs from admitted D10 declaration");
            signature=Json.text(Json.object(row.get("type_or_signature")).get("sha256"));
        }
        else{
            require(input.signature().present(),"Actual non-D10 native runtime symbol lacks exact registered signature/type evidence: "+symbol.id());store.verifyPresent(input.signature());signature=input.signature().sha256();
            Object explicit=symbol.attributes().get("symbol_version");if(explicit instanceof String v){identity(v);version=v;}
        }
        if(dependency==null&&symbol.definition().equals("UNDEFINED")&&input.dependency().present()){
            List<ActualLock> actual=locks.values().stream().filter(lock->input.dependency().equals(lock.resolution())||input.dependency().equals(lock.proof())).toList();
            require(actual.size()<=1,"Native runtime symbol dependency proof is ambiguous");if(actual.size()==1)dependency=actual.get(0).lock().id();
            else if(row==null)throw unavailable("Actual native runtime external dependency lock binding unavailable: "+symbol.id());
        }
        if(dependency!=null)require(locks.containsKey(dependency)&&abi.equals(locks.get(dependency).lock().abiSha256()),"Actual native dependency ABI binding differs");
        boolean weakGuarded=false;
        if(symbol.definition().equals("UNDEFINED")&&symbol.binding().equals("WEAK")&&!input.required()&&symbol.weakFallbackSymbolId()==null){
            Object raw=symbol.attributes().get("weak_absence_proof_ref");if(raw!=null){ContentRef proof=ContentRef.read(raw);store.verifyPresent(proof);Map<String,Object> actual=store.readJson(proof);
                require(symbol.id().equals(actual.get("symbol_id"))&&input.sourceRef().wire().equals(actual.get("declaration_ref"))
                                &&input.signature().wire().equals(actual.get("signature_ref"))&&"ADMITTED".equals(actual.get("state")),"Optional weak-use proof does not bind actual native declaration/signature");weakGuarded=true;}
            if(!weakGuarded)throw unavailable("Actual optional native weak-absence guard evidence unavailable: "+symbol.id());
        }
        Linkage linkage=new Linkage(version,abi,signature,input.required(),weakGuarded,dependency);
        return new NativeDeclaration(owner,symbol,input,logicalId,logicalName,signature,linkage,declaration,dependency);
    }

    private static SymbolId actualCandidate(Target target,String external,Map<String,Object> candidate,List<NativeDeclaration> actual){
        String internal=Json.text(candidate.get("internal_id")),hash=Json.text(candidate.get("declaration_sha256")),linkage=Json.text(candidate.get("linkage"));
        String nativeName=nativeName(target,external);Object module=candidate.get("module");
        List<NativeDeclaration> matches=actual.stream().filter(d->d.owner().module()!=null&&d.owner().module().wire().equals(module)&&internal.equals(d.logicalId())
                && hash.equals(d.declarationSha256())&&nativeName.equals(d.symbol().name())&&d.symbol().binding().equals(linkage)&&!d.symbol().definition().equals("UNDEFINED")).toList();
        if(matches.size()!=1)throw unavailable("Approved D10 weak selection candidate lacks exact actual emitted definition: "+external+"/"+internal);
        NativeDeclaration chosen=matches.get(0);return new SymbolId(chosen.owner().id(),chosen.symbol().id());
    }

    private static Map<String,Object> symbolRow(List<Map<String,Object>> rows,String module,String id){
        List<Map<String,Object>> found=rows.stream().filter(row->module.equals(row.get("module_id"))&&id.equals(row.get("internal_id"))).toList();
        require(found.size()==1,"Exact D10 symbol declaration row is unavailable or ambiguous: "+module+"/"+id);return found.get(0);
    }
    private static String knownText(Object raw){Map<String,Object> value=Json.object(raw);return "KNOWN".equals(value.get("kind"))?Json.text(value.get("value")):null;}
    private static String version(Map<String,Object> raw){return switch(Json.text(raw.get("kind"))){case "NONE"->"UNVERSIONED";case "SOME"->Json.text(raw.get("value"));default->throw invalid("Unregistered actual native symbol version discriminator");};}
    private static String nativeName(Target target,String logical){return target==Target.T_MX||target==Target.T_MA?"_"+logical:logical;}

    private static void verifyObject(R8EvidenceStore store,Target target,ObjectEvidence input,R8Budget.Profile budget,Checkpoint check){
        var result=input.emitted();require(result.plan().target()==target,"Actual emitted object target differs");
        for(ContentRef ref:List.of(result.objectRef(),result.formatRef(),result.sourceMap(),result.observation(),result.provenance(),result.buildRecord()))store.verifyPresent(ref);
        Map<String,Object> format=store.readJson(result.formatRef());R8Schema.ofAsset(R8ObjectWriter.SCHEMA).validate("FormatRecord",format);
        require(result.objectRef().wire().equals(format.get("output_artifact_ref"))&&result.plan().targetProfile().equals(format.get("target_profile"))&&result.observation().wire().equals(format.get("validation_record_ref")),"Actual emitted native object format/observation identity differs");
        Map<String,Object> observation=store.readJson(result.observation());require(result.objectRef().wire().equals(observation.get("object_ref"))&&Boolean.TRUE.equals(observation.get("structural_match")),"Actual emitted object lacks independent native readback");
        Map<String,Object> read=R8ObjectWriter.read(target,store.readVerified(result.objectRef()),result.plan().maximumBytes(),check);
        require(Arrays.equals(Json.canonicalBytes(read,budget.cap("per_file_bytes")),Json.canonicalBytes(observation.get("actual_observation"),budget.cap("per_file_bytes"))),"Actual native object source readback differs");
    }
    private static void verifyModuleObject(R8EvidenceStore store,ObjectEvidence input,R8ModuleResolver.Module module){
        Map<String,Object> format=store.readJson(input.emitted().formatRef());
        Map<String,Object> bytes=store.readJson(ContentRef.read(format.get("machine_byte_sections_ref"))),mir=store.readJson(ContentRef.read(bytes.get("mir_ref"))),typed=store.readJson(ContentRef.read(mir.get("source_ref")));
        require(module.canonical().wire().equals(typed.get("canonical_source")),"Emitted native object MIR is derived from different actual D10 canonical module source");
    }
    private static void identity(String value){require(value!=null&&!value.isBlank()&&!value.contains("\u0000"),"Actual native link identity absent");}
    private static void require(boolean value,String detail){if(!value)throw invalid(detail);}
    private static AicException invalid(String detail){return new AicException("E_LINK",detail);}
    private static AicException unavailable(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
