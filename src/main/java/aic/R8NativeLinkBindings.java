package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8ObjectModel.Symbol;
import aic.R8Product.Target;
import aic.R8TypedCore.Decl;
import aic.R8StaticLinker.*;
import aic.R8SymbolJson.Checkpoint;

import java.util.*;
import java.util.function.Function;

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
            require(Set.of("CRT", "RUNTIME_OBJECT", "IMPORT_LIBRARY", "LOCKED_LIBRARY", "ARCHIVE", "LOADER_IMAGE").contains(role), "Unadmitted D10-compatible startup/runtime native input role");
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
                NativeDeclaration declaration=declaration(store,target,resolved,input,actual,rows,locks,objectInputs.values(),budget,check);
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

    /** Verify the approved lexical lock and its separately guarded, retained acquisition. */
    static Map<String,Object> verifyResolution(ContentRef artifact,ContentRef lockRef,Map<String,Object> lock,Map<String,Object> resolution,
            Target target,Object runIdentity,Function<ContentRef,Map<String,Object>> read){
        require("DependencyLock".equals(lock.get("kind"))&&"DependencyResolution".equals(resolution.get("kind"))
                &&lockRef.wire().equals(resolution.get("lock_ref"))&&Objects.equals(lock.get("dependency_id"),resolution.get("dependency_id"))
                &&Objects.equals(lock.get("owner_module_id"),resolution.get("owner_module_id"))&&Objects.equals(lock.get("owner_module_version"),resolution.get("owner_module_version"))
                &&target.id.equals(Json.object(resolution.get("target_profile")).get("id"))&&resolution.get("approval_source_identity") instanceof String approved&&!approved.isBlank(),"Actual native dependency lock, approval or resolution identity differs");
        Map<String,Object> acquisition=Json.object(resolution.get("actual_acquisition"));
        require(artifact.wire().equals(acquisition.get("content_ref"))&&Objects.equals(lock.get("abi_profile"),resolution.get("abi_profile")),"Actual dependency acquisition or ABI differs from lock");
        boolean retained=resolution.containsKey("declared_lock_ref");require(retained==resolution.containsKey("declared_content_ref"),"Incomplete original-to-retained dependency identity mapping");
        if(!retained){
            require(artifact.wire().equals(lock.get("content_ref")),"Actual dependency differs from exact approved lock");
            if("PRODUCT_DERIVED_NATIVE_IMPORT_LIBRARY".equals(acquisition.get("kind"))){
                ContentRef derivationRef=ContentRef.read(acquisition.get("proof_ref"));Map<String,Object> derivation=read.apply(derivationRef);
                require("STATIC".equals(lock.get("dependency_kind"))&&"PRODUCT_DERIVED_NATIVE_IMPORT_LIBRARY".equals(derivation.get("kind"))
                                &&"OBSERVED".equals(derivation.get("state"))&&runIdentity.equals(derivation.get("identity"))
                                &&target.id.equals(derivation.get("target_id"))&&artifact.wire().equals(derivation.get("derived_artifact_ref"))
                                &&artifact.sha256().equals(derivation.get("derived_sha256"))&&artifact.sizeBytes()==R8Budget.unsigned(derivation.get("derived_size_bytes"))
                                &&derivationRef.wire().equals(resolution.get("derivation_ref"))
                                &&Objects.equals(derivation.get("source_loader_dependency_id"),resolution.get("source_loader_dependency_id")),
                        "Product-derived PE import library does not bind its same-run loader export evidence and exact bytes");
                require(acquisition.get("absolute_path") instanceof String path&&!path.isBlank()
                                &&acquisition.get("root_identity") instanceof String root&&!root.isBlank()
                                &&acquisition.get("file_identity") instanceof String file&&!file.isBlank(),
                        "Product-derived PE import library lacks a bounded current-file identity");
            }
            return acquisition;
        }
        ContentRef originalLock=ContentRef.read(resolution.get("declared_lock_ref")),original=ContentRef.read(resolution.get("declared_content_ref"));
        require(sameRetainedContent(originalLock,lockRef)&&sameRetainedContent(original,artifact)&&original.wire().equals(lock.get("content_ref")),"Actual retained dependency differs from approved original lock or bytes");
        Map<String,Object> approvedAcquisition=Json.object(lock.get("acquisition"));
        require(approvedAcquisition.keySet().equals(Set.of("kind","content_ref","absolute_path","root_identity","file_identity","provider_identity"))&&original.wire().equals(approvedAcquisition.get("content_ref")),"Independent approved original acquisition differs");
        for(String field:List.of("kind","absolute_path","root_identity","file_identity","provider_identity"))require(Objects.equals(approvedAcquisition.get(field),acquisition.get(field)),"Actual retained dependency source identity differs from approved acquisition: "+field);
        if("FILE".equals(acquisition.get("kind"))){
            Map<String,Object> proof=read.apply(ContentRef.read(acquisition.get("proof_ref")));
            require("ACTUAL_GUARDED_SOURCE_ACQUISITION".equals(proof.get("kind"))&&"OBSERVED".equals(proof.get("state"))&&runIdentity.equals(proof.get("identity"))
                    &&artifact.equals(R8EvidenceManifest.guardRef(proof.get("source_ref")))&&ContentRef.read(resolution.get("authorization_ref")).equals(R8EvidenceManifest.guardRef(proof.get("authorization_ref")))
                    &&artifact.sha256().equals(proof.get("sha256"))&&artifact.sizeBytes()==R8Budget.unsigned(proof.get("size_bytes"))&&proof.containsKey("initial_acquisition_ref"),"Current independently observed retained dependency source proof differs");
            for(String field:List.of("absolute_path","root_identity","file_identity"))require(Objects.equals(acquisition.get(field),proof.get(field)),"Actual guarded dependency acquisition identity differs: "+field);
        }
        return acquisition;
    }

    private static boolean sameRetainedContent(ContentRef original,ContentRef retained){return original.present()&&retained.present()&&original.artifactId().equals(retained.artifactId())&&original.sha256().equals(retained.sha256())&&original.sizeBytes()==retained.sizeBytes();}

    private static ActualLock verifyLock(R8EvidenceStore store,Target target,String id,ContentRef artifact,ContentRef lockRef,
                                         ContentRef resolutionRef,String requestedRole,List<String> providers,R8Budget.Profile budget,Checkpoint check){
        check.check();for(ContentRef ref:List.of(artifact,lockRef,resolutionRef))store.verifyPresent(ref);
        Map<String,Object> lock=store.readJson(lockRef),resolution=store.readJson(resolutionRef),identity=Json.object(lock.get("identity"));
        Map<String,Object> acquisition=verifyResolution(artifact,lockRef,lock,resolution,target,store.identity().wire(),store::readJson),abi=Json.object(lock.get("abi_profile"));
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
            boolean retained=resolution.containsKey("declared_content_ref");ContentRef approvedMetadata=ContentRef.read(lock.get("native_metadata_ref"));
            require(retained?sameRetainedContent(approvedMetadata,metadata):metadata.equals(approvedMetadata),"Actual native metadata does not match approved lock occurrence");
            Map<String,Object> registered=store.readJson(metadata);
            require("NativeDependencyMetadata".equals(registered.get("kind"))&&(retained?resolution.get("declared_content_ref"):artifact.wire()).equals(registered.get("artifact_ref")),"Actual admitted native symbol metadata refers to different acquired source");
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
                    role="OBJECT";if(requestedRole!=null)require(Set.of("CRT","RUNTIME_OBJECT","LOCKED_LIBRARY").contains(requestedRole),"Exact acquired object is incompatible with requested startup/runtime role");
                }
                case "SHARED"->{
                    observation=R8NativeImageReader.readDependency(target,bytes,maximum,check);
                    role=target==Target.T_WX||target==Target.T_WA?"LOADER_IMAGE":"LOCKED_LIBRARY";
                    require(requestedRole==null||requestedRole.equals(role),"A PE DLL is a locked loader image; an actual import library is required for link input");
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
            boolean slot=Boolean.TRUE.equals(declaration.symbol().attributes().get("native_import_pointer_slot"));
            String exported=slot?Json.text(declaration.symbol().attributes().get("native_export_name")):null;
            boolean functionSlot=slot&&"FUNCTION".equals(declaration.symbol().attributes().get("native_import_slot_kind"));
            if(slot){
                long matches=Json.array(provider.observation().get("exports")).stream().map(Json::object)
                        .filter(e->exported.equals(e.get("name"))&&(functionSlot?"CODE":"DATA").equals(e.get("kind"))).count();
                require(matches==1,"Actual Windows import lacks a unique named export of the declared kind in its locked DLL: "+exported);
            }
            boolean matched=false;
            for(LockedArtifact candidate:result)if(candidate.role().equals("IMPORT_LIBRARY"))for(Object raw:Json.array(candidate.nativeObservation().get("members"))){
                Map<String,Object> member=Json.object(raw);if(!"SHORT_IMPORT".equals(member.get("member_kind")))continue;
                Map<String,Object> binding=Json.object(member.get("import_binding"));ActualLock dll=loaders.get(Json.text(binding.get("dll")).toLowerCase(Locale.ROOT));
                if(dll!=null&&dll.lock().id().equals(provider.lock().id())&&indexedMember(candidate.nativeObservation(),declaration.symbol().name(),member.get("header_offset"))
                        &&Json.array(member.get("eligible_symbols")).contains(declaration.symbol().name())
                        &&(!slot||exported.equals(binding.get("imported_name"))&&(functionSlot?"0".equals(String.valueOf(binding.get("import_type"))):Set.of("1","2").contains(String.valueOf(binding.get("import_type"))))))matched=true;
            }
            for(LockedArtifact candidate:result)if(candidate.role().equals("IMPORT_LIBRARY"))for(Object raw:Json.array(candidate.nativeObservation().getOrDefault("long_form_import_bindings",List.of()))){
                Map<String,Object> binding=Json.object(raw);ActualLock dll=loaders.get(Json.text(binding.get("dll")).toLowerCase(Locale.ROOT));
                if(dll!=null&&dll.lock().id().equals(provider.lock().id())&&indexedMember(candidate.nativeObservation(),declaration.symbol().name(),binding.get("member_header_offset"))
                        &&Json.array(binding.get("eligible_symbols")).contains(declaration.symbol().name())
                        &&(!slot||declaration.symbol().name().equals(binding.get("pointer_symbol"))&&exported.equals(binding.get("imported_name"))&&(functionSlot||binding.get("public_symbol")==null)))matched=true;
            }
            if(!matched&&declaration.linkage().required())throw unavailable("Required PE DLL declaration lacks actual admitted import-library member binding: "+declaration.symbol().name());
        }
        return List.copyOf(result);
    }

    private static boolean indexedMember(Map<String,Object> archive,String symbol,Object offset){
        if(offset==null)return false;
        return Json.array(archive.get("primary_index")).stream().map(Json::object)
                .anyMatch(e->symbol.equals(e.get("symbol"))&&String.valueOf(offset).equals(String.valueOf(e.get("member_header_offset"))));
    }

    private static NativeDeclaration declaration(R8EvidenceStore store,Target target,R8ModuleResolver.ResolvedGraph resolved,ObjectEvidence owner,
                                                 R8ObjectWriter.SymbolInput input,List<Map<String,Object>> rows,Map<String,ActualLock> locks,
                                                 Collection<ObjectEvidence> allObjects,R8Budget.Profile budget,Checkpoint check){
        Symbol symbol=input.symbol();store.verifyPresent(input.planRef());store.verifyPresent(input.sourceRef());
        require(store.readJson(input.planRef()).equals(R8ObjectWriter.symbolPlan(symbol,input.sourceRef(),input.abiProfile(),input.dependency(),input.signature(),input.required())),"Actual native symbol producer plan differs from emitted symbol/linkage");
        R8Schema.ofAsset("DP02_FinalRequestEnvelope.schema.json").validate("ProfileRef",input.abiProfile());String abi=Json.text(input.abiProfile().get("sha256"));
        if(Boolean.TRUE.equals(symbol.attributes().get("native_aic_function_reference")))return resolvedFunctionDeclaration(store,resolved,owner,input,abi,locks,allObjects);
        if(Boolean.TRUE.equals(symbol.attributes().get("native_aic_data_reference")))return resolvedDataDeclaration(store,resolved,owner,input,abi,locks,allObjects);
        if(Boolean.TRUE.equals(symbol.attributes().get("native_private_internal"))||Boolean.TRUE.equals(symbol.attributes().get("native_private_internal_reference")))return internalDeclaration(store,resolved,owner,input,abi,locks,allObjects);
        String logicalId=null,logicalName=null,signature=null,version="UNVERSIONED",dependency=null;ContentRef declaration=input.sourceRef();
        Map<String,Object> row=null;
        if(owner.module()!=null){
            String module=owner.module().moduleId();List<R8NativeSectionProducer.ExportBinding> exports=owner.exports().stream().filter(e->e.symbolId().equals(symbol.id())).toList();
            List<R8ModuleResolver.Import> imports=resolved.resolution().imports().stream().filter(i->i.owner().moduleId().equals(module)&&i.evidence().equals(input.sourceRef())).toList();
            if(imports.isEmpty())imports=resolved.resolution().imports().stream().filter(i->i.owner().moduleId().equals(module)
                    &&i.dependency().proof().equals(input.dependency())&&i.nativeSymbol()!=null&&i.nativeSymbol().nativeName().equals(symbol.name())).toList();
            if(symbol.definition().equals("UNDEFINED")&&!imports.isEmpty()){
                require(imports.size()==1,"Actual emitted import has ambiguous D10 declaration occurrence");R8ModuleResolver.Import selected=imports.get(0);
                logicalId=selected.declaration().id();row=symbolRow(rows,module,logicalId);logicalName=Json.text(selected.expected().get("name"));
                if(selected.nativeSymbol()!=null){
                    if(Boolean.TRUE.equals(symbol.attributes().get("native_import_pointer_slot"))){
                        String slotKind=(String)symbol.attributes().getOrDefault("native_import_slot_kind","DATA");
                        require((target==Target.T_WX||target==Target.T_WA)&&symbol.kind().equals("OBJECT")
                                        &&Set.of("DATA","FUNCTION").contains(slotKind)&&slotKind.equals(R8TypedCore.text(selected.declaration().syntax(),"kind"))
                                        &&"SHARED".equals(R8TypedCore.text(selected.dependency().declaration().syntax(),"kind"))
                                        &&symbol.name().equals("__imp_"+selected.nativeSymbol().nativeName())
                                        &&selected.nativeSymbol().nativeName().equals(symbol.attributes().get("native_export_name"))
                                        &&selected.nativeSymbol().declaration().wire().equals(symbol.attributes().get("native_declaration_ref")),"Actual emitted Windows data import slot differs from D10");
                        ContentRef slot=ContentRef.read(symbol.attributes().get("native_import_slot_ref"));store.verifyPresent(slot);Map<String,Object> plan=store.readJson(slot);
                        require("NATIVE_COFF_IMPORT_POINTER_SLOT".equals(plan.get("kind"))&&"COMPILE_PLAN".equals(plan.get("state"))
                                        &&target.id.equals(plan.get("target"))&&symbol.id().equals(plan.get("symbol_id"))&&symbol.name().equals(plan.get("slot_name"))
                                        &&slotKind.equals(plan.getOrDefault("import_kind","DATA"))
                                        &&selected.nativeSymbol().nativeName().equals(plan.get("native_export_name"))
                                        &&selected.nativeSymbol().declaration().wire().equals(plan.get("native_declaration_ref"))
                                        &&selected.evidence().wire().equals(plan.get("import_resolution_ref"))
                                        &&selected.dependency().proof().wire().equals(plan.get("dependency_ref")),"Actual emitted Windows data import slot plan differs");
                    }else {
                        require(symbol.name().equals(selected.nativeSymbol().nativeName()),"Actual emitted native import name differs from locked native declaration");
                        if(Boolean.TRUE.equals(symbol.attributes().get("native_import_static"))){
                            validateStaticNativeImport(store,target,selected,symbol,input,locks,check);
                        }
                        if(Boolean.TRUE.equals(symbol.attributes().get("native_import_got"))){
                            String kind=R8TypedCore.text(selected.declaration().syntax(),"kind");
                            require(target!=Target.T_WX&&target!=Target.T_WA&&symbol.visibility().equals("DEFAULT")
                                            &&("DATA".equals(kind)&&symbol.kind().equals("OBJECT")||"FUNCTION".equals(kind)&&symbol.kind().equals("FUNCTION")),"Actual native import GOT target or kind differs");
                            ContentRef got=ContentRef.read(symbol.attributes().get("native_import_got_ref"));store.verifyPresent(got);Map<String,Object> plan=store.readJson(got);
                            require("NATIVE_IMPORT_GOT_PLAN".equals(plan.get("kind"))&&"COMPILE_PLAN".equals(plan.get("state"))&&target.id.equals(plan.get("target"))
                                            &&symbol.id().equals(plan.get("symbol_id"))&&symbol.name().equals(plan.get("native_symbol_name"))
                                            &&selected.nativeSymbol().declaration().wire().equals(plan.get("native_declaration_ref"))
                                            &&selected.evidence().wire().equals(plan.get("import_resolution_ref"))
                                            &&selected.dependency().proof().wire().equals(plan.get("dependency_ref")),"Actual native import GOT plan differs from D10");
                        }
                    }
                }
                if(selected.dependency().module()==null)require(abi.equals(locks.get(dependencyId(selected.dependency())).lock().abiSha256()),"Actual imported symbol ABI differs from admitted native dependency ABI");
                dependency=dependencyId(selected.dependency());declaration=selected.evidence();version=version(Json.object(selected.expected().get("symbol_version")));
                if(input.signature().present())store.verifyPresent(input.signature());else throw unavailable("Actual native imported symbol typed signature/type evidence unavailable");
                if(!exports.isEmpty())for(var export:exports){
                    if(export.peForwarder())verifyPeForwarderExport(store,target,resolved,owner,input,rows,locks,selected,export);
                    else if(export.machReexport())verifyMachReexportExport(store,target,resolved,owner,input,rows,locks,selected,export);
                    else throw invalid("Actual native import export binding is not an admitted artifact re-export");
                }
            }else if(!exports.isEmpty()){
                require(exports.stream().noneMatch(R8NativeSectionProducer.ExportBinding::nativeArtifactReexport),
                        "Native artifact re-export is not an actual emitted native import reference");
                for(var export:exports){
                    store.verifyPresent(export.proof());Map<String,Object> binding=store.readJson(export.proof());
                    require("NATIVE_EXPORT_BINDING".equals(binding.get("kind"))&&export.declarationId().equals(binding.get("declared_export_id"))
                            &&input.planRef().wire().equals(binding.get("actual_symbol_plan"))
                            &&(export.nativeArtifactReexport()?Objects.equals(export.nativeArtifactFormat(),binding.get("native_artifact_format"))
                            &&Objects.equals(export.forwarderProviderName(),binding.get("native_artifact_provider_name"))
                            &&Objects.equals(export.forwarderDependencyId(),binding.get("native_artifact_dependency_id"))
                            :symbol.name().equals(export.nativeName())),"Actual native export proof refers to different typed symbol plan");
                    require(export.declarationModule().wire().equals(binding.get("declared_module"))
                            &&resolved.resolution().modules().stream().anyMatch(m->m.key().equals(export.declarationModule())),
                            "Actual native export declaring module differs from D10");
                    Map<String,Object> candidate=symbolRow(rows,export.declarationModule().moduleId(),export.declarationId());
                    String kind=Json.text(binding.get("declared_symbol_kind"));
                    boolean peForwarder=export.peForwarder(),machReexport=export.machReexport(),nativeArtifactReexport=export.nativeArtifactReexport();
                    boolean callableReexport=kind.equals("IMPORT")&&symbol.kind().equals("FUNCTION")&&!nativeArtifactReexport;
                    String id=Json.text(kind.equals("IMPORT")?binding.get(nativeArtifactReexport?"declared_symbol_id":callableReexport?"resolved_owner_function_id":"resolved_owner_global_id"):binding.get("declared_symbol_id"));
                    String name=knownText(candidate.get("external_name"));
                    require(name!=null&&(nativeArtifactReexport?nativeName(target,name).equals(export.nativeName()):nativeName(target,name).equals(symbol.name())),
                            "Actual exported symbol spelling differs from D10 declaration");
                    Map<String,Object> effectiveRow=candidate;String effectiveName=name;
                    if(kind.equals("IMPORT")){
                        ContentRef route=ContentRef.read(binding.get("actual_binding_proof"));store.verifyPresent(route);Map<String,Object> actual=store.readJson(route);
                        if(machReexport){
                            List<R8ModuleResolver.Import> importedMatches=resolved.resolution().imports().stream()
                                    .filter(i->i.declaration().id().equals(id)&&resolved.resolution().modules().stream()
                                            .anyMatch(m->m.key().equals(export.declarationModule())&&m.graph()==i.owner())).toList();
                            require(importedMatches.size()==1,"Actual Mach-O re-export does not bind one exact D10 native import");
                            R8ModuleResolver.Import imported=importedMatches.get(0);R8ModuleResolver.NativeSymbol provider=imported.nativeSymbol();
                            require(provider!=null&&provider.nativeName().equals(export.forwarderProviderName())
                                    &&dependencyId(imported.dependency()).equals(export.forwarderDependencyId()),
                                    "Actual Mach-O re-export import differs from its exact provider identity");
                            effectiveRow=symbolRow(rows,export.declarationModule().moduleId(),id);effectiveName=provider.nativeName();
                            Map<String,Object> importDefinition=Json.object(effectiveRow.get("definition"));
                            require("IMPORT".equals(effectiveRow.get("linkage"))&&"KNOWN".equals(importDefinition.get("kind"))
                                    &&imported.evidence().wire().equals(importDefinition.get("value"))
                                    &&Objects.equals(Json.object(effectiveRow.get("type_or_signature")).get("sha256"),Json.object(candidate.get("type_or_signature")).get("sha256"))
                                    &&Objects.equals(effectiveRow.get("abi"),candidate.get("abi"))&&provider.linkage().equals(candidate.get("linkage")),
                                    "Actual Mach-O re-export import signature or ABI differs from its public declaration");
                        }else if(peForwarder){
                            List<R8ModuleResolver.Import> importedMatches=resolved.resolution().imports().stream()
                                    .filter(i->i.declaration().id().equals(id)&&resolved.resolution().modules().stream()
                                            .anyMatch(m->m.key().equals(export.declarationModule())&&m.graph()==i.owner())).toList();
                            require(importedMatches.size()==1,"Actual PE forwarder does not bind one exact D10 native import");
                            R8ModuleResolver.Import imported=importedMatches.get(0);R8ModuleResolver.NativeSymbol provider=imported.nativeSymbol();
                            String providerKind=R8TypedCore.text(imported.declaration().syntax(),"kind");String dependencyId=dependencyId(imported.dependency());
                            require((target==Target.T_WX||target==Target.T_WA)&&"NATIVE_PE_FORWARDER_REEXPORT_DECLARATION".equals(actual.get("kind"))
                                    &&resolved.graphRef().wire().equals(actual.get("resolved_graph_ref"))
                                    &&export.declarationModule().wire().equals(actual.get("declared_module"))
                                    &&export.declarationId().equals(actual.get("declared_export_id"))&&id.equals(actual.get("declared_import_id"))
                                    &&provider!=null&&imported.module()==null&&imported.dependency().identityKind().equals("NATIVE_ARTIFACT")
                                    &&R8TypedCore.text(imported.dependency().declaration().syntax(),"kind").equals("SHARED")
                                    &&provider.nativeName().equals(export.forwarderProviderName())&&dependencyId.equals(export.forwarderDependencyId())
                                    &&dependencyId.equals(actual.get("provider_dependency_id"))
                                    &&imported.dependency().proof().wire().equals(actual.get("provider_dependency_resolution_ref"))
                                    &&imported.dependency().artifact().wire().equals(actual.get("provider_artifact_ref"))
                                    &&provider.declaration().wire().equals(actual.get("provider_native_declaration_ref"))
                                    &&provider.nativeName().equals(actual.get("provider_native_name"))&&providerKind.equals(actual.get("provider_kind"))
                                    &&export.nativeName().equals(actual.get("export_name"))&&candidate.equals(actual.get("d10_export_symbol")),
                                    "Actual PE forwarder provider/declaration identity differs from locked D10 native import");
                            require("KNOWN".equals(Json.object(candidate.get("definition")).get("kind"))
                                    &&imported.evidence().wire().equals(Json.object(candidate.get("definition")).get("value")),
                                    "Actual PE forwarder export does not retain its exact D10 import definition");
                            ActualLock providerLock=locks.get(dependencyId);
                            require(providerLock!=null&&providerLock.role().equals("LOADER_IMAGE")
                                    &&providerLock.artifact().equals(imported.dependency().artifact())
                                    &&providerLock.proof().equals(imported.dependency().lock())
                                    &&providerLock.resolution().equals(imported.dependency().proof()),
                                    "Actual PE forwarder lacks its exact locked provider image");
                            String providerExportKind=providerKind.equals("FUNCTION")?"CODE":"DATA";
                            long providerExportMatches=Json.array(providerLock.observation().get("exports")).stream().map(Json::object)
                                    .filter(e->provider.nativeName().equals(e.get("name"))&&providerExportKind.equals(e.get("kind"))).count();
                            require(providerExportMatches==1,"Actual PE forwarder provider image lacks one direct export of the declared kind");
                            effectiveRow=symbolRow(rows,export.declarationModule().moduleId(),id);effectiveName=provider.nativeName();
                            Map<String,Object> importDefinition=Json.object(effectiveRow.get("definition"));
                            require("IMPORT".equals(effectiveRow.get("linkage"))&&"KNOWN".equals(importDefinition.get("kind"))
                                    &&imported.evidence().wire().equals(importDefinition.get("value"))
                                    &&Objects.equals(Json.object(effectiveRow.get("type_or_signature")).get("sha256"),Json.object(candidate.get("type_or_signature")).get("sha256"))
                                    &&Objects.equals(effectiveRow.get("abi"),candidate.get("abi")),"Actual PE forwarder import signature or ABI differs from its export");
                        }else if(callableReexport){
                            require("NATIVE_FUNCTION_REEXPORT_DECLARATION".equals(actual.get("kind"))&&resolved.graphRef().wire().equals(actual.get("resolved_graph_ref"))
                                    &&export.declarationModule().wire().equals(actual.get("declared_module"))&&export.declarationId().equals(actual.get("declared_export_id"))
                                    &&owner.module().wire().equals(actual.get("owner_module"))&&id.equals(actual.get("owner_function_id"))
                                    &&id.equals(symbol.attributes().get("logical_function_id"))&&Boolean.TRUE.equals(symbol.attributes().get("native_export_wrapper"))
                                    &&candidate.equals(actual.get("d10_symbol")),"Actual native callable re-export does not bind its owning D10 function");
                            ContentRef imported=ContentRef.read(actual.get("actual_import_resolution_ref"));store.verifyPresent(imported);
                            require("KNOWN".equals(Json.object(candidate.get("definition")).get("kind"))&&imported.wire().equals(Json.object(candidate.get("definition")).get("value"))
                                    &&resolved.resolution().imports().stream().anyMatch(i->i.evidence().equals(imported)
                                    &&i.declaration().id().equals(actual.get("declared_import_id"))
                                    &&resolved.resolution().modules().stream().anyMatch(m->m.key().equals(export.declarationModule())&&m.graph()==i.owner())
                                    &&i.module()!=null&&i.module().key().equals(owner.module())&&i.function()!=null&&i.function().id().equals(id)),
                                    "Actual native callable re-export import resolution differs");
                            require(resolved.resolution().modules().stream().filter(m->m.key().equals(owner.module())).anyMatch(m->{
                                var terminal=m.graph().exports().get(Json.text(actual.get("owner_export_id")));
                                if(terminal==null)return false;var ref=R8TypedCore.record(terminal.syntax().field("symbol"));
                                return "FUNCTION".equals(R8TypedCore.text(ref,"kind"))&&id.equals(R8TypedCore.text(ref,"id"));
                            }),"Actual native callable re-export owning public declaration differs");
                        }else {
                        require("NATIVE_GLOBAL_REEXPORT_DECLARATION".equals(actual.get("kind"))&&resolved.graphRef().wire().equals(actual.get("resolved_graph_ref"))
                                &&export.declarationModule().wire().equals(actual.get("declared_module"))&&export.declarationId().equals(actual.get("declared_export_id"))
                                &&owner.module().wire().equals(actual.get("owner_module"))&&id.equals(actual.get("owner_global_id"))
                                &&id.equals(symbol.attributes().get("global_id"))&&candidate.equals(actual.get("d10_symbol")),
                                "Actual native data re-export does not bind its owning D10 global");
                        ContentRef imported=ContentRef.read(actual.get("actual_import_resolution_ref"));store.verifyPresent(imported);
                        require("KNOWN".equals(Json.object(candidate.get("definition")).get("kind"))&&imported.wire().equals(Json.object(candidate.get("definition")).get("value"))&&resolved.resolution().imports().stream().anyMatch(i->
                                i.evidence().equals(imported)&&i.declaration().id().equals(actual.get("declared_import_id"))
                                &&resolved.resolution().modules().stream().anyMatch(m->m.key().equals(export.declarationModule())&&m.graph()==i.owner())
                                &&i.module()!=null&&i.module().key().equals(owner.module())&&i.data()!=null&&i.data().id().equals(id)),
                                "Actual native data re-export import resolution differs");
                        }
                    }else require(export.declarationModule().equals(owner.module()),"Direct native export belongs to another object");
                    if(row==null){row=effectiveRow;logicalId=id;logicalName=effectiveName;declaration=export.proof();}
                    else require(logicalId.equals(id)&&logicalName.equals(effectiveName)&&Objects.equals(row.get("linkage"),effectiveRow.get("linkage"))
                            &&Objects.equals(row.get("visibility"),effectiveRow.get("visibility"))&&Objects.equals(Json.object(row.get("type_or_signature")).get("sha256"),Json.object(effectiveRow.get("type_or_signature")).get("sha256"))
                            &&Objects.equals(row.get("abi"),effectiveRow.get("abi")),"Repeated native exports disagree on their actual D10 declaration");
                }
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
            if(actual.isEmpty()&&Boolean.TRUE.equals(symbol.attributes().get("runtime_target_loader_symbol")))
                actual=locks.values().stream().filter(lock->input.dependency().equals(lock.artifact())
                        &&Set.of("CRT","RUNTIME_OBJECT","IMPORT_LIBRARY","LOCKED_LIBRARY","ARCHIVE").contains(lock.role())).toList();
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

    private static void verifyPeForwarderExport(R8EvidenceStore store,Target target,R8ModuleResolver.ResolvedGraph resolved,
            ObjectEvidence owner,R8ObjectWriter.SymbolInput input,List<Map<String,Object>> rows,Map<String,ActualLock> locks,
            R8ModuleResolver.Import imported,R8NativeSectionProducer.ExportBinding export){
        Symbol symbol=input.symbol();store.verifyPresent(export.proof());Map<String,Object> binding=store.readJson(export.proof());
        require(export.peForwarder()&&(target==Target.T_WX||target==Target.T_WA)&&owner.module()!=null
                &&export.declarationModule().equals(owner.module())&&export.symbolId().equals(symbol.id())
                &&"NATIVE_EXPORT_BINDING".equals(binding.get("kind"))&&export.declarationId().equals(binding.get("declared_export_id"))
                &&export.declarationModule().wire().equals(binding.get("declared_module"))
                &&input.planRef().wire().equals(binding.get("actual_symbol_plan"))
                &&export.forwarderProviderName().equals(binding.get("native_forwarder_provider_name"))
                &&export.forwarderDependencyId().equals(binding.get("native_forwarder_dependency_id")),
                "Actual PE forwarder proof differs from its emitted imported symbol");
        ContentRef route=ContentRef.read(binding.get("actual_binding_proof"));store.verifyPresent(route);Map<String,Object> actual=store.readJson(route);
        R8ModuleResolver.NativeSymbol provider=imported.nativeSymbol();String kind=R8TypedCore.text(imported.declaration().syntax(),"kind");
        String dependencyId=dependencyId(imported.dependency());
        require("NATIVE_PE_FORWARDER_REEXPORT_DECLARATION".equals(actual.get("kind"))
                &&resolved.graphRef().wire().equals(actual.get("resolved_graph_ref"))&&target.id.equals(actual.get("target"))
                &&export.declarationId().equals(actual.get("declared_export_id"))
                &&imported.declaration().id().equals(actual.get("declared_import_id"))
                &&provider!=null&&imported.module()==null&&imported.dependency().identityKind().equals("NATIVE_ARTIFACT")
                &&R8TypedCore.text(imported.dependency().declaration().syntax(),"kind").equals("SHARED")
                &&provider.nativeName().equals(export.forwarderProviderName())&&dependencyId.equals(export.forwarderDependencyId())
                &&dependencyId.equals(actual.get("provider_dependency_id"))
                &&imported.dependency().proof().wire().equals(actual.get("provider_dependency_resolution_ref"))
                &&imported.dependency().artifact().wire().equals(actual.get("provider_artifact_ref"))
                &&provider.declaration().wire().equals(actual.get("provider_native_declaration_ref"))
                &&provider.nativeName().equals(actual.get("provider_native_name"))&&kind.equals(actual.get("provider_kind")),
                "Actual PE forwarder does not retain one exact shared-artifact native provider");
        List<Map<String,Object>> declared=rows.stream().filter(row->export.declarationModule().moduleId().equals(row.get("module_id"))
                &&export.declarationId().equals(row.get("internal_id"))).toList();
        require(declared.size()==1,"Actual PE forwarder D10 export declaration is absent or ambiguous");Map<String,Object> candidate=declared.get(0);
        R8ModuleResolver.Module module=resolved.resolution().modules().stream().filter(m->m.key().equals(export.declarationModule())).findFirst().orElse(null);
        Decl declaration=module==null?null:module.graph().exports().get(export.declarationId());
        require(declaration!=null&&candidate.equals(actual.get("d10_export_symbol"))
                &&export.nativeName().equals(nativeName(target,Json.text(candidate.get("external_name"))))
                &&export.nativeName().equals(nativeName(target,R8TypedCore.text(declaration.syntax(),"name")))
                &&R8TypedCore.text(declaration.syntax(),"visibility").equals(candidate.get("visibility"))
                &&"KNOWN".equals(Json.object(candidate.get("definition")).get("kind"))
                &&imported.evidence().wire().equals(Json.object(candidate.get("definition")).get("value")),
                "Actual PE forwarder output name or D10 export/import relationship differs");
        Map<String,Object> importRow=symbolRow(rows,export.declarationModule().moduleId(),imported.declaration().id());
        Map<String,Object> importDefinition=Json.object(importRow.get("definition"));
        require("IMPORT".equals(importRow.get("linkage"))&&"KNOWN".equals(importDefinition.get("kind"))
                &&imported.evidence().wire().equals(importDefinition.get("value"))
                &&Objects.equals(Json.object(importRow.get("type_or_signature")).get("sha256"),Json.object(candidate.get("type_or_signature")).get("sha256"))
                &&Objects.equals(importRow.get("abi"),candidate.get("abi"))&&provider.linkage().equals(candidate.get("linkage")),
                "Actual PE forwarder declaration type/linkage differs from its native import");
        ActualLock providerLock=locks.get(dependencyId);
        require(providerLock!=null&&providerLock.role().equals("LOADER_IMAGE")&&providerLock.artifact().equals(imported.dependency().artifact())
                &&providerLock.proof().equals(imported.dependency().lock())&&providerLock.resolution().equals(imported.dependency().proof()),
                "Actual PE forwarder has no exact provider image lock");
        String exportKind=kind.equals("FUNCTION")?"CODE":"DATA";
        long matches=Json.array(providerLock.observation().get("exports")).stream().map(Json::object)
                .filter(row->provider.nativeName().equals(row.get("name"))&&exportKind.equals(row.get("kind"))).count();
        require(matches==1,"Actual PE forwarder provider image lacks one direct export of the declared type");
    }

    private static void verifyMachReexportExport(R8EvidenceStore store,Target target,R8ModuleResolver.ResolvedGraph resolved,
            ObjectEvidence owner,R8ObjectWriter.SymbolInput input,List<Map<String,Object>> rows,Map<String,ActualLock> locks,
            R8ModuleResolver.Import imported,R8NativeSectionProducer.ExportBinding export){
        Symbol symbol=input.symbol();store.verifyPresent(export.proof());Map<String,Object> binding=store.readJson(export.proof());
        require(export.machReexport()&&(target==Target.T_MX||target==Target.T_MA)&&owner.module()!=null
                &&export.declarationModule().equals(owner.module())&&export.symbolId().equals(symbol.id())&&symbol.definition().equals("UNDEFINED")
                &&"NATIVE_EXPORT_BINDING".equals(binding.get("kind"))&&export.declarationId().equals(binding.get("declared_export_id"))
                &&export.declarationModule().wire().equals(binding.get("declared_module"))&&input.planRef().wire().equals(binding.get("actual_symbol_plan"))
                &&"MACHO_REEXPORT".equals(binding.get("native_artifact_format"))
                &&export.forwarderProviderName().equals(binding.get("native_artifact_provider_name"))
                &&export.forwarderDependencyId().equals(binding.get("native_artifact_dependency_id")),
                "Actual Mach-O re-export proof differs from its emitted native import");
        ContentRef route=ContentRef.read(binding.get("actual_binding_proof"));store.verifyPresent(route);Map<String,Object> actual=store.readJson(route);
        R8ModuleResolver.NativeSymbol provider=imported.nativeSymbol();String kind=R8TypedCore.text(imported.declaration().syntax(),"kind");
        String dependencyId=dependencyId(imported.dependency());
        require("NATIVE_MACHO_EXTERNAL_ARTIFACT_REEXPORT_DECLARATION".equals(actual.get("kind"))
                &&resolved.graphRef().wire().equals(actual.get("resolved_graph_ref"))&&target.id.equals(actual.get("target"))
                &&export.declarationId().equals(actual.get("declared_export_id"))&&imported.declaration().id().equals(actual.get("declared_import_id"))
                &&provider!=null&&imported.module()==null&&imported.dependency().identityKind().equals("NATIVE_ARTIFACT")
                &&R8TypedCore.text(imported.dependency().declaration().syntax(),"kind").equals("SHARED")
                &&provider.nativeName().equals(export.forwarderProviderName())&&dependencyId.equals(export.forwarderDependencyId())
                &&dependencyId.equals(actual.get("provider_dependency_id"))
                &&imported.dependency().proof().wire().equals(actual.get("provider_dependency_resolution_ref"))
                &&imported.dependency().artifact().wire().equals(actual.get("provider_artifact_ref"))
                &&provider.declaration().wire().equals(actual.get("provider_native_declaration_ref"))
                &&provider.nativeName().equals(actual.get("provider_native_name"))&&kind.equals(actual.get("provider_kind"))
                &&export.nativeName().equals(actual.get("export_name")),
                "Actual Mach-O re-export does not retain one exact shared-artifact provider declaration");
        List<Map<String,Object>> declared=rows.stream().filter(row->export.declarationModule().moduleId().equals(row.get("module_id"))
                &&export.declarationId().equals(row.get("internal_id"))).toList();
        require(declared.size()==1,"Actual Mach-O re-export D10 export declaration is absent or ambiguous");Map<String,Object> candidate=declared.get(0);
        R8ModuleResolver.Module module=resolved.resolution().modules().stream().filter(m->m.key().equals(export.declarationModule())).findFirst().orElse(null);
        Decl declaration=module==null?null:module.graph().exports().get(export.declarationId());
        require(declaration!=null&&candidate.equals(actual.get("d10_export_symbol"))
                &&export.nativeName().equals(nativeName(target,Json.text(candidate.get("external_name"))))
                &&export.nativeName().equals(nativeName(target,R8TypedCore.text(declaration.syntax(),"name")))
                &&R8TypedCore.text(declaration.syntax(),"visibility").equals(candidate.get("visibility"))
                &&"KNOWN".equals(Json.object(candidate.get("definition")).get("kind"))
                &&imported.evidence().wire().equals(Json.object(candidate.get("definition")).get("value")),
                "Actual Mach-O re-export public name or D10 import declaration differs");
        Map<String,Object> importRow=symbolRow(rows,export.declarationModule().moduleId(),imported.declaration().id());
        Map<String,Object> importDefinition=Json.object(importRow.get("definition"));
        require("IMPORT".equals(importRow.get("linkage"))&&"KNOWN".equals(importDefinition.get("kind"))
                &&imported.evidence().wire().equals(importDefinition.get("value"))
                &&Objects.equals(Json.object(importRow.get("type_or_signature")).get("sha256"),Json.object(candidate.get("type_or_signature")).get("sha256"))
                &&Objects.equals(importRow.get("abi"),candidate.get("abi"))&&provider.linkage().equals(candidate.get("linkage")),
                "Actual Mach-O re-export import signature or ABI differs from its public declaration");
        ActualLock providerLock=locks.get(dependencyId);
        require(providerLock!=null&&providerLock.role().equals("LOCKED_LIBRARY")&&providerLock.artifact().equals(imported.dependency().artifact())
                &&providerLock.proof().equals(imported.dependency().lock())&&providerLock.resolution().equals(imported.dependency().proof())
                &&"MACHO64".equals(providerLock.observation().get("format"))&&target.id.equals(providerLock.observation().get("target")),
                "Actual Mach-O re-export lacks its exact locked provider dylib");
        Map<String,Object> providerLoader=Json.object(providerLock.observation().get("loader"));
        require(providerLoader.get("install_name") instanceof String name&&!name.isBlank(),"Actual Mach-O provider has no exact install name");
        long direct=Json.array(providerLock.observation().get("exports")).stream().map(Json::object)
                .filter(row->provider.nativeName().equals(row.get("name"))&&row.get("address")!=null&&row.get("provider")==null&&row.get("resolver")==null).count();
        require(direct==1,"Actual Mach-O provider dylib lacks one direct named export");
    }

    /** A direct address must bind an actual static definition, never a DLL import slot or an unindexed member. */
    private static void validateStaticNativeImport(R8EvidenceStore store,Target target,R8ModuleResolver.Import selected,
            Symbol symbol,R8ObjectWriter.SymbolInput input,Map<String,ActualLock> locks,Checkpoint check){
        check.check();
        boolean windows=target==Target.T_WX||target==Target.T_WA;
        boolean elf=target==Target.T_LX||target==Target.T_LA||target==Target.T_LR;
        String kind=R8TypedCore.text(selected.declaration().syntax(),"kind");
        var nativeSymbol=selected.nativeSymbol();
        require(nativeSymbol!=null&&(windows||elf&&Set.of("HIDDEN","PROTECTED").contains(nativeSymbol.visibility()))
                &&"STATIC".equals(R8TypedCore.text(selected.dependency().declaration().syntax(),"kind"))
                &&(kind.equals("DATA")&&symbol.kind().equals("OBJECT")||kind.equals("FUNCTION")&&symbol.kind().equals("FUNCTION"))
                &&symbol.visibility().equals(nativeSymbol.visibility())&&symbol.name().equals(nativeSymbol.nativeName())
                &&!Boolean.TRUE.equals(symbol.attributes().get("native_import_pointer_slot"))
                &&!Boolean.TRUE.equals(symbol.attributes().get("native_import_got")),
                "Actual direct native import target, kind or visibility differs");
        ContentRef ref=ContentRef.read(symbol.attributes().get("native_import_static_ref"));
        store.verifyPresent(ref);
        Map<String,Object> plan=store.readJson(ref);
        require("NATIVE_STATIC_IMPORT_ADDRESS_PLAN".equals(plan.get("kind"))&&"COMPILE_PLAN".equals(plan.get("state"))
                &&target.id.equals(plan.get("target"))&&symbol.id().equals(plan.get("symbol_id"))
                &&symbol.name().equals(plan.get("native_symbol_name"))&&kind.equals(plan.get("import_kind"))
                &&nativeSymbol.visibility().equals(plan.get("native_visibility"))
                &&nativeSymbol.declaration().wire().equals(plan.get("native_declaration_ref"))
                &&selected.evidence().wire().equals(plan.get("import_resolution_ref"))
                &&selected.dependency().proof().wire().equals(plan.get("dependency_ref"))
                &&input.dependency().equals(selected.dependency().proof()),
                "Actual direct native import plan differs from its resolved declaration");
        ActualLock locked=locks.get(dependencyId(selected.dependency()));
        require(locked!=null&&locked.lock().kind().equals("STATIC")
                &&Set.of("ARCHIVE","IMPORT_LIBRARY").contains(locked.role())
                &&locked.artifact().equals(selected.dependency().artifact())
                &&locked.proof().equals(selected.dependency().lock())
                &&locked.resolution().equals(selected.dependency().proof()),
                "Actual direct native import lacks its exact locked archive");
        Map<String,Object> archive=locked.observation();
        Set<String> importMembers=new HashSet<>();
        for(Object raw:Json.array(archive.getOrDefault("long_form_import_bindings",List.of()))){
            check.check();importMembers.add(String.valueOf(Json.object(raw).get("member_header_offset")));
        }
        List<Map<String,Object>> members=Json.array(archive.get("members")).stream().map(Json::object).toList();
        boolean found=false;
        for(Object raw:Json.array(archive.get("primary_index"))){
            check.check();Map<String,Object> entry=Json.object(raw);
            if(!symbol.name().equals(entry.get("symbol")))continue;
            int ordinal=Math.toIntExact(Long.parseLong(String.valueOf(entry.get("member_ordinal"))));
            require(ordinal>=0&&ordinal<members.size(),"Actual native archive index member is out of bounds");
            Map<String,Object> member=members.get(ordinal);
            String offset=String.valueOf(entry.get("member_header_offset"));
            require(offset.equals(String.valueOf(member.get("header_offset")))&&"OBJECT".equals(member.get("member_kind"))
                    &&!importMembers.contains(offset)&&Json.array(member.get("eligible_symbols")).contains(symbol.name()),
                    "Actual direct native import resolves to a DLL import or invalid archive member");
            found=true;
        }
        require(found,"Actual direct native import is absent from the locked archive index");
    }


    /** Bind address-only AIC function imports to their actual nonpreemptible owning body. */
    private static NativeDeclaration resolvedFunctionDeclaration(R8EvidenceStore store,R8ModuleResolver.ResolvedGraph resolved,
            ObjectEvidence caller,R8ObjectWriter.SymbolInput input,String abi,Map<String,ActualLock> locks,Collection<ObjectEvidence> objects){
        Symbol symbol=input.symbol();
        require(caller.module()!=null&&symbol.definition().equals("UNDEFINED")&&symbol.binding().equals("GLOBAL")
            &&symbol.visibility().equals("DEFAULT")&&symbol.kind().equals("FUNCTION")&&input.required()
            &&input.signature().present()&&input.dependency().present(),"Actual resolved AIC code reference is not an undefined function");
        Map<String,Object> plan=store.readJson(input.sourceRef());
        require("NATIVE_RESOLVED_AIC_FUNCTION_REFERENCE".equals(plan.get("kind"))&&"COMPILE_PLAN".equals(plan.get("state"))
            &&resolved.graphRef().wire().equals(plan.get("resolved_graph_ref"))&&caller.module().wire().equals(plan.get("caller_module"))
            &&Boolean.FALSE.equals(plan.get("same_object"))&&symbol.id().equals(plan.get("symbol_id"))
            &&symbol.name().equals(plan.get("native_name"))&&input.signature().wire().equals(plan.get("owner_signature_ref")),
            "Actual resolved AIC code reference plan differs");
        String ownerId=Json.text(plan.get("owner_symbol_id"));Object ownerKey=plan.get("owner_module");
        var providers=objects.stream().filter(o->o.module()!=null&&o.module().wire().equals(ownerKey)
            &&o.symbols().stream().anyMatch(x->x.symbol().id().equals(ownerId))).toList();
        require(providers.size()==1,"Actual resolved AIC code owner is absent or ambiguous");var provider=providers.get(0);
        var definitions=provider.symbols().stream().filter(x->x.symbol().id().equals(ownerId)).toList();
        require(definitions.size()==1,"Actual resolved AIC code definition is ambiguous");var definition=definitions.get(0);
        InternalDefinition actual=verifyInternalDefinition(store,resolved,provider,definition);
        require(definition.symbol().kind().equals("FUNCTION")&&definition.symbol().name().equals(symbol.name())
            &&definition.sourceRef().wire().equals(plan.get("owner_definition_ref"))&&definition.signature().equals(input.signature())
            &&definition.abiProfile().equals(input.abiProfile())&&actual.function().id().equals(plan.get("owner_function_id")),
            "Actual resolved AIC code symbol differs from owning body");
        List<Object> imports=Json.array(plan.get("actual_imports"));require(!imports.isEmpty(),"Actual resolved AIC code import population is empty");
        Set<String> seen=new HashSet<>();String firstDependency=null;
        for(Object raw:imports){
            Map<String,Object> item=Json.object(raw);String id=Json.text(item.get("import_id"));
            require(seen.add(id),"Duplicate actual resolved AIC code import");
            ContentRef resolution=ContentRef.read(item.get("resolution_ref")),dependency=ContentRef.read(item.get("dependency_ref"));
            store.verifyPresent(resolution);store.verifyPresent(dependency);
            var matches=resolved.resolution().imports().stream().filter(i->i.declaration().id().equals(id)
                &&i.evidence().equals(resolution)&&i.dependency().proof().equals(dependency)&&i.module()==actual.module()
                &&i.function()==actual.function()&&actual.function().id().equals(item.get("function_id"))
                &&resolved.resolution().modules().stream().anyMatch(m->m.key().equals(caller.module())&&m.graph()==i.owner())).toList();
            require(matches.size()==1&&Json.array(actual.registration().get("actual_import_resolution_refs")).contains(resolution.wire()),
                "Actual resolved AIC code import differs from owning registration");
            String dep=dependencyId(matches.get(0).dependency());if(firstDependency==null)firstDependency=dep;
            require(locks.containsKey(dep)&&abi.equals(locks.get(dep).lock().abiSha256())
                &&locks.get(dep).lock().verifiedObjectProviders().contains(provider.id()),
                "Actual resolved AIC code import lacks its acquired provider and ABI");
            if(dep.equals(firstDependency))require(input.dependency().equals(dependency),"Actual resolved AIC code reference dependency differs");
        }
        require(firstDependency!=null,"Actual resolved AIC code dependency is absent");String signature=input.signature().sha256();
        return new NativeDeclaration(caller,symbol,input,null,null,signature,
            new Linkage("UNVERSIONED",abi,signature,true,false,firstDependency),input.sourceRef(),firstDependency);
    }

    /** Verify a static AIC data relocation against the actual exported object and every D10 import occurrence. */
    private static NativeDeclaration resolvedDataDeclaration(R8EvidenceStore store,R8ModuleResolver.ResolvedGraph resolved,
            ObjectEvidence caller,R8ObjectWriter.SymbolInput input,String abi,Map<String,ActualLock> locks,Collection<ObjectEvidence> objects){
        Symbol symbol=input.symbol();
        require(caller.module()!=null&&symbol.definition().equals("UNDEFINED")&&symbol.binding().equals("GLOBAL")
            &&symbol.visibility().equals("DEFAULT")&&symbol.kind().equals("OBJECT")&&input.required()
            &&input.signature().present()&&input.dependency().present(),"Actual resolved AIC data reference is not an undefined object symbol");
        Map<String,Object> plan=store.readJson(input.sourceRef());
        require("NATIVE_RESOLVED_AIC_DATA_REFERENCE".equals(plan.get("kind"))&&"COMPILE_PLAN".equals(plan.get("state"))
            &&resolved.graphRef().wire().equals(plan.get("resolved_graph_ref"))&&caller.module().wire().equals(plan.get("caller_module"))
            &&Boolean.FALSE.equals(plan.get("same_object"))&&symbol.id().equals(plan.get("symbol_id"))
            &&symbol.name().equals(plan.get("native_name"))&&input.signature().wire().equals(plan.get("owner_signature_ref")),
            "Actual resolved AIC data reference plan differs");
        Object ownerKey=plan.get("owner_module");String ownerId=Json.text(plan.get("owner_symbol_id"));
        var providers=objects.stream().filter(o->o.module()!=null&&o.module().wire().equals(ownerKey)
            &&o.symbols().stream().anyMatch(x->x.symbol().id().equals(ownerId))).toList();
        require(providers.size()==1,"Actual resolved AIC data owner is absent or ambiguous");
        ObjectEvidence provider=providers.get(0);
        var definitions=provider.symbols().stream().filter(x->x.symbol().id().equals(ownerId)).toList();
        require(definitions.size()==1,"Actual resolved AIC data definition is ambiguous");
        var definition=definitions.get(0);
        require(definition.symbol().definition().equals("SECTION")&&definition.symbol().kind().equals("OBJECT")
            &&Set.of("GLOBAL","WEAK").contains(definition.symbol().binding())&&definition.symbol().name().equals(symbol.name())
            &&definition.sourceRef().wire().equals(plan.get("owner_definition_ref"))&&definition.signature().equals(input.signature())
            &&definition.abiProfile().equals(input.abiProfile()),"Actual resolved AIC data symbol differs from owning definition");
        List<Object> imports=Json.array(plan.get("actual_imports"));require(!imports.isEmpty(),"Actual resolved AIC data import population is empty");
        Set<String> seen=new HashSet<>();String firstDependency=null;
        for(Object raw:imports){
            Map<String,Object> item=Json.object(raw);String id=Json.text(item.get("import_id"));
            require(seen.add(id),"Duplicate actual resolved AIC data import");
            ContentRef resolution=ContentRef.read(item.get("resolution_ref")),dependency=ContentRef.read(item.get("dependency_ref"));
            store.verifyPresent(resolution);store.verifyPresent(dependency);
            var matches=resolved.resolution().imports().stream().filter(i->i.declaration().id().equals(id)
                &&i.evidence().equals(resolution)&&i.dependency().proof().equals(dependency)
                &&i.module()!=null&&i.module().key().equals(provider.module())&&i.data()!=null
                &&resolved.resolution().modules().stream().anyMatch(m->m.key().equals(caller.module())&&m.graph()==i.owner())).toList();
            require(matches.size()==1,"Actual resolved AIC data import owner or target differs");
            var actual=matches.get(0);String exportId=Json.text(item.get("owner_export_id"));
            var export=actual.module().graph().exports().get(exportId);
            require(export!=null,"Actual resolved AIC data owning export is absent");
            var target=R8TypedCore.record(export.syntax().field("symbol"));
            require("GLOBAL".equals(R8TypedCore.text(target,"kind"))&&actual.data().id().equals(R8TypedCore.text(target,"id")),
                "Actual resolved AIC data export does not own the imported global");
            ContentRef exportDeclaration=ContentRef.read(item.get("owner_export_declaration_ref"));store.verifyPresent(exportDeclaration);
            var bindings=provider.exports().stream().filter(e->e.declarationModule().equals(provider.module())&&e.declarationId().equals(exportId)&&e.symbolId().equals(ownerId)).toList();
            require(bindings.size()==1,"Actual resolved AIC data native export binding is absent");
            store.verifyPresent(bindings.get(0).proof());Map<String,Object> binding=store.readJson(bindings.get(0).proof());
            require("NATIVE_EXPORT_BINDING".equals(binding.get("kind"))&&exportId.equals(binding.get("declared_export_id"))
                &&"GLOBAL".equals(binding.get("declared_symbol_kind"))&&actual.data().id().equals(binding.get("declared_symbol_id"))
                &&definition.planRef().wire().equals(binding.get("actual_symbol_plan"))
                &&exportDeclaration.wire().equals(binding.get("actual_binding_proof")),
                "Actual resolved AIC data export proof differs from emitted definition");
            String dep=dependencyId(actual.dependency());if(firstDependency==null)firstDependency=dep;
            require(locks.containsKey(dep)&&abi.equals(locks.get(dep).lock().abiSha256())
                &&locks.get(dep).lock().verifiedObjectProviders().contains(provider.id()),
                "Actual resolved AIC data import lacks its acquired provider and ABI");
            if(dep.equals(firstDependency))require(input.dependency().equals(dependency),"Actual resolved AIC data reference dependency differs");
        }
        require(firstDependency!=null,"Actual resolved AIC data dependency is absent");
        String signature=input.signature().sha256();
        return new NativeDeclaration(caller,symbol,input,null,null,signature,
            new Linkage("UNVERSIONED",abi,signature,true,false,firstDependency),input.sourceRef(),firstDependency);
    }

    private record InternalDefinition(R8ModuleResolver.Module module,R8TypedCore.Function function,ContentRef entry,Map<String,Object> registration){}
    private static InternalDefinition verifyInternalDefinition(R8EvidenceStore store,R8ModuleResolver.ResolvedGraph resolved,ObjectEvidence owner,R8ObjectWriter.SymbolInput input){
        Symbol symbol=input.symbol();require(owner.module()!=null&&symbol.definition().equals("SECTION")&&symbol.binding().equals("GLOBAL")&&symbol.visibility().equals("HIDDEN")&&Boolean.TRUE.equals(symbol.attributes().get("native_private_internal"))&&input.required()&&input.signature().present()&&!input.dependency().present()&&owner.exports().stream().noneMatch(e->e.symbolId().equals(symbol.id())),"Actual internal private native symbol is not an exact hidden definition");
        var module=resolved.resolution().modules().stream().filter(m->m.key().equals(owner.module())).findFirst().orElseThrow(()->unavailable("Actual internal definition owner absent from resolved graph"));Map<String,Object> plan=store.readJson(input.sourceRef());require("NATIVE_PRIVATE_INTERNAL_DEFINITION".equals(plan.get("kind"))&&"COMPILE_PLAN".equals(plan.get("state"))&&resolved.graphRef().wire().equals(plan.get("resolved_graph_ref"))&&owner.module().wire().equals(plan.get("owner_module"))&&symbol.id().equals(plan.get("symbol_id"))&&symbol.name().equals(plan.get("native_name"))&&symbol.kind().equals(plan.get("symbol_kind"))&&input.signature().wire().equals(plan.get("actual_signature_ref"))&&"GLOBAL".equals(plan.get("binding"))&&"HIDDEN".equals(plan.get("visibility"))&&Boolean.FALSE.equals(plan.get("declared_public_export")),"Actual emitted internal definition differs from generated private registration");
        ContentRef source=ContentRef.read(plan.get("actual_declaration_ref")),entry;store.verifyPresent(source);store.verifyPresent(input.signature());if(symbol.kind().equals("FUNCTION")){
            require(symbol.name().equals("aic_private_"+Archive.sha256(symbol.id().getBytes(java.nio.charset.StandardCharsets.UTF_8))),"Actual generated internal private code name differs");entry=source;
        }else{
            require(symbol.kind().equals("OBJECT")&&symbol.name().equals("aic_immutable_"+Archive.sha256(symbol.id().getBytes(java.nio.charset.StandardCharsets.UTF_8))),"Actual generated immutable CallPlan name differs");Map<String,Object> pre=store.readJson(source),call=store.readJson(input.signature());require("NATIVE_PREPLACEMENT_SYMBOL_PLAN".equals(pre.get("kind"))&&"FUNCTION_CALL_PLAN".equals(pre.get("source_kind"))&&symbol.id().equals(pre.get("symbol_id"))&&input.signature().wire().equals(pre.get("declaration_ref"))&&"AIC.PrivateFunctionCallPlan/1".equals(call.get("schema"))&&call.get("plan_bytes_ref").equals(pre.get("actual_payload_ref")),"Actual internal CallPlan symbol declaration/bytes differs");entry=ContentRef.read(call.get("entry_ref"));ContentRef bytes=ContentRef.read(call.get("plan_bytes_ref"));byte[] exact=store.readVerified(bytes);require(symbol.size()==R8NativeHelperPlans.CALL_PLAN_BYTES&&exact.length==symbol.size(),"Actual internal immutable CallPlan extent differs");var section=owner.emitted().plan().sections().stream().filter(s->s.id().equals(symbol.sectionId())).findFirst().orElseThrow(()->unavailable("Actual immutable CallPlan object storage absent"));byte[] raw=section.raw();require(raw!=null&&section.kind().equals("RODATA")&&!section.permissions().contains("WRITE")&&symbol.offset()<=raw.length-symbol.size()&&Arrays.equals(exact,Arrays.copyOfRange(raw,Math.toIntExact(symbol.offset()),Math.toIntExact(symbol.offset()+symbol.size()))),"Actual linked internal CallPlan bytes differ from immutable producer");
        }
        store.verifyPresent(entry);Map<String,Object> entryPlan=store.readJson(entry);String functionId=Json.text(entryPlan.get("function_id"));var function=module.graph().functions().get(functionId);require(function!=null&&"AIC.PrivateFunctionEntry/1".equals(entryPlan.get("schema")),"Actual internal definition owning FunctionEntry differs");if(symbol.kind().equals("FUNCTION"))require(input.signature().wire().equals(entryPlan.get("signature_ref"))&&functionId.equals(symbol.attributes().get("logical_function_id")),"Actual emitted private body does not bind owning FunctionEntry");else require(entryPlan.get("signature_ref").equals(store.readJson(input.signature()).get("signature_ref")),"Actual immutable CallPlan signature differs from owning FunctionEntry");
        List<Object> imports=Json.array(plan.get("actual_import_resolution_refs")),lifecycle=Json.array(plan.get("actual_lifecycle_occurrences"));require(!imports.isEmpty()||!lifecycle.isEmpty(),"Actual internal definition lacks resolved cross-object source");for(Object ref:imports){ContentRef actual=ContentRef.read(ref);store.verifyPresent(actual);require(resolved.resolution().imports().stream().anyMatch(i->i.evidence().equals(actual)&&i.owner()!=module.graph()&&i.module()==module&&i.function()==function),"Internal native definition cites an unrelated D10 import");}for(Object site:lifecycle)require(resolved.resolution().root()!=module&&java.util.stream.Stream.concat(resolved.lifecycle().init().stream(),resolved.lifecycle().fini().stream()).anyMatch(e->e.module()==module&&e.function()==function&&e.occurrenceId().equals(site)),"Internal native definition cites an unrelated lifecycle occurrence");
        if(symbol.kind().equals("OBJECT")){Map<String,Object> call=store.readJson(input.signature()),site=store.readJson(ContentRef.read(call.get("callsite_ref"))),callee=store.readJson(ContentRef.read(site.get("callee_identity_ref")));require(entry.wire().equals(site.get("entry_ref"))&&entry.wire().equals(callee.get("callee_function_entry_ref")),"Actual immutable cross-object CallPlan callsite differs");if(!imports.isEmpty())require(imports.size()==1&&imports.contains(callee.get("actual_dependency_resolution_ref"))&&lifecycle.isEmpty(),"Actual imported immutable CallPlan exact D10 source differs");else require(lifecycle.size()==1&&lifecycle.contains(site.get("site_id")),"Actual lifecycle immutable CallPlan exact source differs");}
        return new InternalDefinition(module,function,entry,plan);
    }
    private static NativeDeclaration internalDeclaration(R8EvidenceStore store,R8ModuleResolver.ResolvedGraph resolved,ObjectEvidence owner,R8ObjectWriter.SymbolInput input,String abi,Map<String,ActualLock> locks,Collection<ObjectEvidence> allObjects){
        Symbol symbol=input.symbol();String dependencyId=null;String logical;if(Boolean.TRUE.equals(symbol.attributes().get("native_private_internal"))){InternalDefinition actual=verifyInternalDefinition(store,resolved,owner,input);logical=actual.function().id();}
        else{
            require(owner.module()!=null&&symbol.definition().equals("UNDEFINED")&&symbol.binding().equals("GLOBAL")&&symbol.visibility().equals("DEFAULT")&&input.required()&&input.signature().present()&&input.dependency().present()&&owner.exports().stream().noneMatch(e->e.symbolId().equals(symbol.id())),"Actual internal native reference is not an exact private undefined relocation identity");Map<String,Object> use=store.readJson(input.sourceRef());require("NATIVE_PRIVATE_INTERNAL_REFERENCE".equals(use.get("kind"))&&"COMPILE_PLAN".equals(use.get("state"))&&resolved.graphRef().wire().equals(use.get("resolved_graph_ref"))&&owner.module().wire().equals(use.get("caller_module"))&&symbol.id().equals(use.get("symbol_id"))&&symbol.name().equals(use.get("native_name"))&&symbol.kind().equals(use.get("symbol_kind"))&&input.signature().wire().equals(use.get("actual_signature_ref"))&&input.dependency().wire().equals(use.get("actual_dependency_ref"))&&Boolean.FALSE.equals(use.get("declared_public_export")),"Actual internal native reference differs from product linkage registration");
            Object actualModule=use.get("owner_module");String actualId=Json.text(use.get("actual_owner_symbol_id"));List<ObjectEvidence> found=allObjects.stream().filter(o->o.module()!=null&&o.module().wire().equals(actualModule)&&!o.module().equals(owner.module())&&o.symbols().stream().anyMatch(s->s.symbol().id().equals(actualId))).toList();require(found.size()==1,"Actual private internal reference has no unique generated owning object");ObjectEvidence provider=found.get(0);var definitions=provider.symbols().stream().filter(s->s.symbol().id().equals(actualId)).toList();require(definitions.size()==1,"Actual generated owning native symbol identity is ambiguous");var definition=definitions.get(0);InternalDefinition actual=verifyInternalDefinition(store,resolved,provider,definition);logical=actual.function().id();require(definition.sourceRef().wire().equals(use.get("actual_owner_definition_ref"))&&definition.symbol().name().equals(symbol.name())&&definition.symbol().kind().equals(symbol.kind())&&definition.signature().equals(input.signature())&&definition.abiProfile().equals(input.abiProfile()),"Actual generated private reference does not bind exact owning code/CallPlan plan");
            ContentRef reason=ContentRef.read(use.get("actual_resolution_ref"));store.verifyPresent(reason);if(use.get("actual_import_id") instanceof String importId){var matches=resolved.resolution().imports().stream().filter(i->i.evidence().equals(reason)&&i.declaration().id().equals(importId)&&i.module()==actual.module()&&i.function()==actual.function()&&resolved.resolution().modules().stream().anyMatch(m->m.key().equals(owner.module())&&m.graph()==i.owner())).toList();require(matches.size()==1&&matches.get(0).dependency().proof().equals(input.dependency())&&Json.array(actual.registration().get("actual_import_resolution_refs")).contains(reason.wire()),"Actual private internal D10 import owner/source differs");dependencyId=dependencyId(matches.get(0).dependency());require(locks.containsKey(dependencyId)&&abi.equals(locks.get(dependencyId).lock().abiSha256())&&locks.get(dependencyId).lock().verifiedObjectProviders().contains(provider.id()),"Actual internal import lacks exact D10 acquired module provider/ABI");}
            else{require(owner.module().equals(resolved.resolution().root().key())&&reason.equals(resolved.initPlan())&&input.dependency().equals(resolved.initPlan()),"Actual private lifecycle reference lacks exact root and resolved plan");var matches=java.util.stream.Stream.concat(resolved.lifecycle().init().stream(),resolved.lifecycle().fini().stream()).filter(e->e.module()==actual.module()&&e.function()==actual.function()&&e.wire().equals(use.get("actual_lifecycle_occurrence"))).toList();require(matches.size()==1&&Json.array(actual.registration().get("actual_lifecycle_occurrences")).contains(matches.get(0).occurrenceId()),"Actual private lifecycle reference names another owning occurrence");}
            ContentRef linkage=ContentRef.read(use.get("actual_linkage_ref"));store.verifyPresent(linkage);Map<String,Object> pair=store.readJson(linkage);String role=symbol.kind().equals("FUNCTION")?"code":"plan";require("SAME_RESOLVED_IMAGE".equals(pair.get("scope"))&&resolved.graphRef().wire().equals(pair.get("resolved_graph_ref"))&&owner.module().wire().equals(pair.get("caller_module"))&&provider.module().wire().equals(pair.get("owner_module"))&&reason.wire().equals(pair.get("actual_resolution_ref"))&&symbol.id().equals(pair.get("actual_"+role+"_pointer_slot_symbol_id"))&&actualId.equals(pair.get("actual_owning_"+role+"_symbol_id"))&&definition.sourceRef().wire().equals(pair.get("actual_owning_"+role+"_definition_ref")),"Actual private internal code/plan paired native linkage differs");ContentRef call=ContentRef.read(pair.get("call_plan_ref")),registration=ContentRef.read(pair.get("actual_owning_registration_ref"));store.verifyPresent(call);store.verifyPresent(registration);Map<String,Object> registered=store.readJson(registration);require(call.wire().equals(registered.get("call_plan_ref"))&&resolved.graphRef().wire().equals(registered.get("resolved_graph_ref"))&&actual.entry().wire().equals(store.readJson(call).get("entry_ref"))&&pair.get("actual_owning_code_symbol_id").equals(registered.get("actual_private_code_symbol_id"))&&pair.get("actual_owning_plan_symbol_id").equals(registered.get("actual_immutable_plan_symbol_id")),"Actual paired private code/plan owning registration differs");if(symbol.kind().equals("OBJECT"))require(call.equals(input.signature()),"Actual private immutable CallPlan reference carries another plan");
        }
        String signature=input.signature().sha256();return new NativeDeclaration(owner,symbol,input,logical,null,signature,new Linkage("UNVERSIONED",abi,signature,true,false,dependencyId),input.sourceRef(),dependencyId);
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
