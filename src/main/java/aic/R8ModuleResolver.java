package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8TypedCore.*;
import aic.R8SymbolCodec.RecordValue;
import java.math.BigInteger;
import java.nio.file.Path;
import java.util.*;

/** D10 resolved module/dependency identities. IR declarations are lookup keys, never grants. */
final class R8ModuleResolver {
    static final String SCHEMA="DP10_FinalServiceArtifacts.schema.json";
    enum SourceKind { FILE,REGISTERED_OS_SERVICE }
    record ModuleKey(String moduleId,String moduleVersion,String semanticVersion,String sourceSha256){
        ModuleKey{nonempty(moduleId);nonempty(moduleVersion);nonempty(semanticVersion);digest(sourceSha256);}
        Map<String,Object> wire(){return Json.obj("module_id",moduleId,"module_version",moduleVersion,"semantic_version",semanticVersion,"source_sha256",sourceSha256);}
    }
    static final class Module {
        private final Graph graph;private final ModuleKey key;private final ContentRef source,canonical,validation,storage;
        private Module(Graph graph,ModuleKey key,ContentRef source,ContentRef canonical,ContentRef validation,ContentRef storage){this.graph=graph;this.key=key;this.source=source;this.canonical=canonical;this.validation=validation;this.storage=storage;}
        Graph graph(){return graph;}ModuleKey key(){return key;}ContentRef source(){return source;}ContentRef canonical(){return canonical;}ContentRef validation(){return validation;}ContentRef storage(){return storage;}
    }
    record ProfileBinding(Map<String,Object> profile,ContentRef content){
        ProfileBinding{profile=Map.copyOf(profile);profileKey(profile);present(content);if(!profile.get("sha256").equals(content.sha256()))throw invalid("Exact profile digest and content reference differ");}
    }
    /** Current original identity from protected source acquisition, not a path supplied by IR. */
    record Acquisition(SourceKind kind,ContentRef content,Path path,String rootIdentity,String fileIdentity,String providerIdentity,ContentRef proof){
        Acquisition{Objects.requireNonNull(kind);present(content);present(proof);if(kind==SourceKind.FILE){Objects.requireNonNull(path);require(path.isAbsolute()&&path.normalize().equals(path),"Exact acquired absolute source required");nonempty(rootIdentity);nonempty(fileIdentity);require(providerIdentity==null,"File source cannot substitute a provider registration");}else{require(path==null&&rootIdentity==null&&fileIdentity==null,"OS service registry must not claim implicit file search");nonempty(providerIdentity);}}
        Map<String,Object> wire(){return Json.obj("kind",kind.name(),"content_ref",content.wire(),"absolute_path",path==null?null:path.toString(),"root_identity",rootIdentity,"file_identity",fileIdentity,"provider_identity",providerIdentity,"proof_ref",proof.wire());}
    }
    /** Actual DP20 measured source/registration readback. Must independently observe current original root/file or provider identity, actual bytes and retained proof. */
    interface AcquisitionAuthority {Acquisition observe(R8Policy.Grant grant,Registration selected);}
    record OriginalBindings(ContentRef declaredLock,Map<ContentRef,ContentRef> retained,Map<String,Object> approvedLock){
        OriginalBindings{present(declaredLock);retained=Map.copyOf(retained);approvedLock=R8ObjectModel.freezeMap(approvedLock);}
        ContentRef actual(Object original){ContentRef declared=ContentRef.read(original),found=retained.get(declared);if(found==null)throw unavailable("Exact original dependency reference has no retained acquisition");return found;}
    }
    record Registration(Graph owner,String dependencyId,R8Policy.ApprovalKey approval,ContentRef lock,ContentRef provenance,
                        ContentRef license,Acquisition acquisition,Module module,ContentRef nativeMetadata,List<ProfileBinding> profiles,OriginalBindings originals){
        Registration{Objects.requireNonNull(owner);nonempty(dependencyId);Objects.requireNonNull(approval);present(lock);present(provenance);present(license);Objects.requireNonNull(acquisition);profiles=List.copyOf(profiles);if(module==null)present(nativeMetadata);else require(nativeMetadata==null,"AIC source dependency and native artifact registration are distinct");}
        Registration(Graph owner,String dependencyId,R8Policy.ApprovalKey approval,ContentRef lock,ContentRef provenance,
                     ContentRef license,Acquisition acquisition,Module module,ContentRef nativeMetadata,List<ProfileBinding> profiles){
            this(owner,dependencyId,approval,lock,provenance,license,acquisition,module,nativeMetadata,profiles,null);
        }
    }
    record ExportIdentity(ModuleKey module,String internalId,String linkage,String declarationSha256){
        ExportIdentity{Objects.requireNonNull(module);nonempty(internalId);require(Set.of("GLOBAL","WEAK").contains(linkage),"Exact public linkage required");digest(declarationSha256);}
        Map<String,Object> wire(){return Json.obj("module",module.wire(),"internal_id",internalId,"linkage",linkage,"declaration_sha256",declarationSha256);}
    }
    /** Independently approved exact winner. Approval may be acquired after current source exists, avoiding a source/lock hash cycle. */
    record LinkSelection(String externalName,List<ExportIdentity> candidates,ExportIdentity winner,R8Policy.ApprovalKey approval,ContentRef proof){
        LinkSelection{nonempty(externalName);candidates=List.copyOf(candidates);require(candidates.size()>1&&new HashSet<>(candidates).size()==candidates.size()&&candidates.contains(winner),"Exact weak selection candidate/winner population required");Objects.requireNonNull(approval);present(proof);}
        Map<String,Object> document(ModuleKey root,Map<String,Object> target){return Json.obj("kind","ApprovedWeakLinkSelection","root",root.wire(),"target_profile",target,"external_name",externalName,"candidates",candidates.stream().map(ExportIdentity::wire).toList(),"winner",winner.wire());}
    }
    record NativeSymbol(String name,Map<String,Object> version,String visibility,String linkage,Map<String,Object> signatureOrType,String nativeName,ContentRef declaration){
        NativeSymbol{nonempty(name);version=Map.copyOf(version);nonempty(visibility);nonempty(linkage);signatureOrType=Map.copyOf(signatureOrType);nonempty(nativeName);present(declaration);}
    }
    private record NativeMetadata(ContentRef ref,String format,List<NativeSymbol> symbols){NativeMetadata{symbols=List.copyOf(symbols);}}
    static final class Dependency {
        private final Registration registration;private final Decl declaration;private final String identityKind;private final Map<String,Object> identity;private final Acquisition actual;private final NativeMetadata nativeMetadata;private final Map<List<String>,ContentRef> profiles;private final ContentRef proof;
        private Dependency(Registration registration,Decl declaration,String kind,Map<String,Object> identity,Acquisition actual,NativeMetadata nativeMetadata,Map<List<String>,ContentRef> profiles,ContentRef proof){this.registration=registration;this.declaration=declaration;this.identityKind=kind;this.identity=Map.copyOf(identity);this.actual=actual;this.nativeMetadata=nativeMetadata;this.profiles=Map.copyOf(profiles);this.proof=proof;}
        Graph owner(){return registration.owner();}Decl declaration(){return declaration;}String identityKind(){return identityKind;}Map<String,Object> identity(){return identity;}Module module(){return registration.module();}ContentRef artifact(){return actual.content();}ContentRef proof(){return proof;}ContentRef lock(){return registration.lock();}ContentRef provenance(){return registration.provenance();}ContentRef license(){return registration.license();}ContentRef metadata(){return nativeMetadata==null?null:nativeMetadata.ref();}Acquisition acquisition(){return actual;}
        List<ContentRef> evidence(){LinkedHashSet<ContentRef> refs=new LinkedHashSet<>(List.of(proof,artifact(),lock(),provenance(),license(),actual.proof()));refs.addAll(profiles.values());if(metadata()!=null)refs.add(metadata());return List.copyOf(refs);}
    }
    static final class Import {
        private final Graph owner;private final Decl declaration;private final Dependency dependency;private final Map<String,Object> expected;private final NativeSymbol nativeSymbol;private final Module selectedModule;private final Function function;private final Decl data;private final ContentRef evidence;
        private Import(Graph owner,Decl declaration,Dependency dependency,Map<String,Object> expected,NativeSymbol nativeSymbol,Module selectedModule,Function function,Decl data,ContentRef evidence){this.owner=owner;this.declaration=declaration;this.dependency=dependency;this.expected=Map.copyOf(expected);this.nativeSymbol=nativeSymbol;this.selectedModule=selectedModule;this.function=function;this.data=data;this.evidence=evidence;}
        Graph owner(){return owner;}Decl declaration(){return declaration;}Dependency dependency(){return dependency;}Map<String,Object> expected(){return expected;}NativeSymbol nativeSymbol(){return nativeSymbol;}Module module(){return selectedModule;}Function function(){return function;}Decl data(){return data;}ContentRef evidence(){return evidence;}
    }
    record Resolution(Module root,List<Module> modules,List<Dependency> dependencies,List<Import> imports){Resolution{modules=List.copyOf(modules);dependencies=List.copyOf(dependencies);imports=List.copyOf(imports);}}
    record ResolvedGraph(Resolution resolution,R8ModuleLifecycle.Plan lifecycle,ContentRef graphRef,ContentRef nativeLinkPlan,ContentRef effectPlan,ContentRef initPlan,List<ContentRef> evidence){ResolvedGraph{evidence=List.copyOf(evidence);}}
    private final R8EvidenceStore store;private final R8Policy.Grant grant;private final ContentRef authorization;
    private final R8Policy.ApprovalResolver approvals;private final AcquisitionAuthority acquisition;private final String prefix;private final R8SymbolJson.Checkpoint checkpoint;
    private final List<LinkSelection> linkSelections;
    private final Map<Graph,Map<String,Registration>> registrations=new IdentityHashMap<>();private final Map<Graph,Map<String,Dependency>> dependencies=new IdentityHashMap<>();private final Map<Graph,Map<String,Import>> imports=new IdentityHashMap<>();private int next;
    R8ModuleResolver(R8EvidenceStore store,R8Policy.Grant grant,ContentRef authorization,R8Policy.ApprovalResolver approvals,
                     AcquisitionAuthority acquisition,List<Registration> registrations,String prefix,R8SymbolJson.Checkpoint checkpoint){this(store,grant,authorization,approvals,acquisition,registrations,List.of(),prefix,checkpoint);}
    R8ModuleResolver(R8EvidenceStore store,R8Policy.Grant grant,ContentRef authorization,R8Policy.ApprovalResolver approvals,AcquisitionAuthority acquisition,List<Registration> registrations,List<LinkSelection> selections,String prefix,R8SymbolJson.Checkpoint checkpoint){
        this.linkSelections=List.copyOf(selections);this.store=Objects.requireNonNull(store);this.grant=Objects.requireNonNull(grant);this.authorization=authorization;this.approvals=approvals;this.acquisition=acquisition;this.prefix=prefix;this.checkpoint=checkpoint;
        present(authorization);store.verifyPresent(authorization);exact(grant.authorizationDigest(),authorization.sha256(),"Actual dependency authorization content");exact(store.identity().taskId(),grant.taskId(),"Dependency authorization task");exact(store.identity().revision(),grant.revision(),"Dependency authorization revision");
        for(Registration registered:registrations)if(this.registrations.computeIfAbsent(registered.owner(),k->new LinkedHashMap<>()).putIfAbsent(registered.dependencyId(),registered)!=null)throw invalid("Duplicate per-module dependency registration");
    }
    R8Policy.Grant grant(){return grant;}ContentRef authorization(){return authorization;}
    private String id(String suffix){return prefix+"-"+(next++)+"-"+suffix;}
    private ContentRef retain(String suffix,Map<String,Object> body){return store.putBytes(id(suffix),"application/json",Json.canonicalBytes(body,grant.profile().cap("per_file_bytes"),Math.toIntExact(grant.profile().cap("parse_depth")),checkpoint::check));}
    private static String version(Graph graph){return R8TypedCore.text(R8TypedCore.record(graph.module().field("metadata")),"module_version");}
    private static String semantic(Graph graph){return R8TypedCore.text(R8TypedCore.record(graph.decoded().root()),"semantic_version");}
    private static ModuleKey key(Graph graph,ContentRef source){return new ModuleKey(graph.moduleId(),version(graph),semantic(graph),source.sha256());}
    /** Independent prior accepted source graph for AIC module imports. */
    static Module accepted(R8SemanticValidation.Accepted accepted,ContentRef globalStorage,R8EvidenceStore store){
        Objects.requireNonNull(accepted);present(globalStorage);store.verifyPresent(globalStorage);store.verifyPresent(accepted.typedRef());store.verifyPresent(accepted.reportRef());
        Map<String,Object> report=store.readJson(accepted.reportRef());exact("PASS",report.get("status"),"Prior AIC module acceptance");exact(accepted.typedRef().wire(),report.get("typed_ir_ref"),"Prior accepted typed IR");
        ContentRef source=ContentRef.read(report.get("raw_ref")),canonical=ContentRef.read(report.get("canonical_ref"));store.verifyPresent(source);store.verifyPresent(canonical);
        Map<String,Object> typed=store.readJson(accepted.typedRef());exact(canonical.wire(),typed.get("canonical_source"),"Prior accepted canonical source");exact(accepted.semanticHash(),typed.get("semantic_hash"),"Prior accepted semantic identity");
        Graph graph=accepted.graph();return new Module(graph,key(graph,source),source,canonical,accepted.reportRef(),globalStorage);
    }
    /** Current root before semantic receipt. The same privately issued structural candidate supplies raw/canonical identities. */
    Module current(Graph graph,R8FormatCodec.Structural candidate){
        require(candidate!=null&&candidate.candidate()&&candidate.decoded()==graph.decoded(),"Exact current structural candidate/graph identity differs");ContentRef source=candidate.raw(),canonical=candidate.canonical();store.verifyPresent(source);store.verifyPresent(canonical);
        R8LogicalLayout.Layouts layouts=R8LogicalLayout.compute(graph,null,checkpoint);List<Object> globals=new ArrayList<>();
        for(Decl g:graph.globals().values()){
            checkpoint.check();R8LogicalLayout.Layout layout=layouts.get(g.type().id());globals.add(Json.obj("id",g.id(),"type_id",g.type().id(),"logical_size",layout.size().toString(),"logical_alignment",layout.alignment().toString(),"declaration",R8ForeignBinding.wire(g.syntax())));
        }
        ContentRef storage=retain("global-declaration-plan",Json.obj("kind","GlobalStorageDeclarationPlan","module",key(graph,source).wire(),"canonical_source",canonical.wire(),"constants",graph.constantOrder(),"runtime_initializers",graph.initializerOrder(),"globals",globals));
        return new Module(graph,key(graph,source),source,canonical,canonical,storage);
    }
    /** Canonical lock preimage: includes every selected dependency identity field except the self-reference to this lock. */
    static Map<String,Object> lockDocument(Registration r){
        Decl decl=r.owner().dependencies().get(r.dependencyId());require(decl!=null,"Registration dependency absent from owner graph");Map<String,Object> body=R8ForeignBinding.wire(decl.syntax()),identity=new LinkedHashMap<>(Json.object(body.get("identity")));identity.remove("dependency_lock_ref");
        List<Map<String,Object>> profiles=new ArrayList<>();for(ProfileBinding p:r.profiles())profiles.add(Json.obj("profile",p.profile(),"content_ref",p.content().wire()));profiles.sort(Comparator.comparing(p->profileKey(Json.object(p.get("profile"))).toString()));
        return Json.obj("kind","DependencyLock","owner_module_id",r.owner().moduleId(),"owner_module_version",version(r.owner()),"semantic_version",semantic(r.owner()),"dependency_id",r.dependencyId(),"dependency_kind",body.get("kind"),"identity",identity,"content_ref",body.get("content_ref"),"abi_profile",body.get("abi_profile"),"acquisition",r.acquisition().wire(),"aic_module",r.module()==null?null:r.module().key().wire(),"native_metadata_ref",r.nativeMetadata()==null?null:r.nativeMetadata().wire(),"profiles",profiles);
    }
    private static void original(Registration registration,ContentRef actual,Object declared,String label){
        if(registration.originals()==null)exact(actual.wire(),declared,label);else exact(actual,registration.originals().actual(declared),label);
    }
    private static void validateStableLock(Registration selected,Map<String,Object> body,Map<String,Object> actual){
        var originals=selected.originals();exact(originals.approvedLock(),actual,"Independent original lock bytes");
        Map<String,Object> identity=new LinkedHashMap<>(Json.object(body.get("identity")));Object lock=identity.remove("dependency_lock_ref");
        exact(originals.declaredLock().wire(),lock,"Declared original dependency lock");
        Graph owner=selected.owner();exact("DependencyLock",actual.get("kind"),"Approved lock kind");exact(owner.moduleId(),actual.get("owner_module_id"),"Approved lock owner module");
        exact(version(owner),actual.get("owner_module_version"),"Approved lock owner version");exact(semantic(owner),actual.get("semantic_version"),"Approved lock owner semantic version");
        exact(selected.dependencyId(),actual.get("dependency_id"),"Approved lock dependency ID");exact(body.get("kind"),actual.get("dependency_kind"),"Approved dependency kind");
        exact(identity,actual.get("identity"),"Approved original identity");exact(body.get("content_ref"),actual.get("content_ref"),"Approved original source reference");exact(body.get("abi_profile"),actual.get("abi_profile"),"Approved declared ABI");
        Acquisition received=selected.acquisition();Map<String,Object> a=Json.object(actual.get("acquisition"));
        exact(Set.of("kind","content_ref","absolute_path","root_identity","file_identity","provider_identity"),a.keySet(),"Stable dependency acquisition fields");
        exact(received.kind().name(),a.get("kind"),"Approved dependency acquisition kind");exact(body.get("content_ref"),a.get("content_ref"),"Original dependency acquisition content");
        exact(received.path()==null?null:received.path().toString(),a.get("absolute_path"),"Independent dependency path");exact(received.rootIdentity(),a.get("root_identity"),"Independent dependency root");exact(received.fileIdentity(),a.get("file_identity"),"Independent dependency file identity");exact(received.providerIdentity(),a.get("provider_identity"),"Independent dependency provider identity");
        exact(selected.module()==null?null:selected.module().key().wire(),actual.get("aic_module"),"Approved dependency module identity");
        if(selected.nativeMetadata()==null)exact(null,actual.get("native_metadata_ref"),"No native registration for AIC module");else original(selected,selected.nativeMetadata(),actual.get("native_metadata_ref"),"Exact native metadata reference");
        List<Object> profiles=Json.array(actual.get("profiles"));require(profiles.size()==selected.profiles().size(),"Exact dependency profile population");
        Set<List<String>> seen=new HashSet<>();for(Object p:profiles){Map<String,Object> row=Json.object(p),profile=Json.object(row.get("profile"));List<String> k=profileKey(profile);require(seen.add(k),"Duplicate stable dependency profile");var matched=selected.profiles().stream().filter(x->profileKey(x.profile()).equals(k)).toList();require(matched.size()==1,"Exact stable profile binding required");original(selected,matched.get(0).content(),row.get("content_ref"),"Approved original profile occurrence");}
    }
    Dependency resolve(Graph owner,Decl declaration){
        checkpoint.check();require(owner.dependencies().get(declaration.id())==declaration,"Exact dependency declaration identity required");Map<String,Dependency> byId=dependencies.computeIfAbsent(owner,g->new LinkedHashMap<>());Dependency prior=byId.get(declaration.id());if(prior!=null){verifyCurrent(prior);return prior;}
        Registration selected=registrations.getOrDefault(owner,Map.of()).get(declaration.id());if(selected==null||approvals==null||acquisition==null)throw unavailable("Actual authorized dependency lock and source registration unavailable: "+declaration.id());
        Map<String,Object> body=R8ForeignBinding.wire(declaration.syntax()),identity=Json.object(body.get("identity"));String kind=Json.text(identity.get("kind"));
        original(selected,selected.lock(),identity.get("dependency_lock_ref"),"Declared dependency lock occurrence");original(selected,selected.provenance(),identity.get("provenance_ref"),"Declared dependency provenance occurrence");original(selected,selected.license(),identity.get("license_ref"),"Declared dependency license occurrence");original(selected,selected.acquisition().content(),body.get("content_ref"),"Declared dependency content occurrence");
        store.verifyPresent(selected.lock());store.verifyPresent(selected.provenance());store.verifyPresent(selected.license());
        R8Policy.ApprovalKey approval=selected.approval();exact(selected.lock().sha256(),approval.digest(),"Approved dependency lock digest");String role="DEPENDENCY_LOCK:"+owner.moduleId()+":"+version(owner)+":"+declaration.id();
        byte[] approvedAuth=store.readVerified(authorization);R8Policy.ApprovalEvidence observedApproval=approvals.resolve(approval,approvedAuth,role);
        if(observedApproval==null||observedApproval.sourceIdentity()==null||observedApproval.sourceIdentity().isBlank())throw unavailable("Independent approved dependency lock unavailable");
        exact(grant.authorizationDigest(),observedApproval.authorizationDigest(),"Dependency lock approval scope");exact(role,observedApproval.scopeRole(),"Dependency lock approval role");exact(selected.lock().sha256(),Archive.sha256(observedApproval.bytes()),"Independent approved dependency lock bytes");
        if(selected.originals()==null)exact(lockDocument(selected),store.readJson(selected.lock()),"Actual dependency lock fields differ from selected declaration/registration");else validateStableLock(selected,body,store.readJson(selected.lock()));
        Acquisition actual=observe(selected);Map<List<String>,ContentRef> profiles=new LinkedHashMap<>();for(ProfileBinding profile:selected.profiles()){
            store.verifyPresent(profile.content());List<String> k=profileKey(profile.profile());if(profiles.putIfAbsent(k,profile.content())!=null)throw invalid("Duplicate dependency profile binding");
        }
        Map<String,Object> target=Json.object(identity.get("target_profile_ref")),abi=Json.object(body.get("abi_profile")),auth=Json.object(identity.get("authorization_ref"));
        exact(owner.target(),grant.target(),"Dependency target authority");exact(owner.target().id,target.get("id"),"Declared dependency target");
        ContentRef targetRef=profile(profiles,target);R8RequestScope.validateProfile(store,target,R8RequestScope.ProfileKind.TARGET,targetRef,grant);
        exact(grant.authorizationId(),auth.get("id"),"Dependency authorization ID");exact(authorization,profile(profiles,auth),"Dependency authorization bytes");profile(profiles,abi);
        String dependencyKind=Json.text(body.get("kind"));NativeMetadata nativeMetadata=null;
        switch(kind){
            case "AIC_MODULE"->{
                require(selected.module()!=null&&actual.kind()==SourceKind.FILE&&!dependencyKind.equals("OS_SERVICE"),"AIC module dependency requires independently accepted source module");Module module=selected.module();
                require(module.graph().target()==owner.target(),"AIC dependency target differs");exact(module.key().moduleId(),identity.get("module_id"),"AIC dependency module ID");exact(module.key().moduleVersion(),identity.get("module_version"),"AIC dependency module version");exact(module.key().semanticVersion(),identity.get("semantic_version"),"AIC dependency semantic version");exact(module.key().sourceSha256(),identity.get("source_sha256"),"AIC dependency source identity");
                require(actual.content().equals(module.source())||actual.content().equals(module.canonical()),"AIC registered content does not equal independently accepted source/canonical module bytes");store.verifyPresent(module.validation());store.verifyPresent(module.storage());exact("DP09-PRIVATE-CALL",abi.get("id"),"AIC dependency ABI");
            }
            case "NATIVE_ARTIFACT"->{
                require(selected.module()==null&&actual.kind()==SourceKind.FILE&&!dependencyKind.equals("OS_SERVICE"),"Native artifact dependency cannot substitute AIC source or ambient OS service");exact("DP09-ABI-"+owner.target().id,abi.get("id"),"Native dependency ABI");
                nativeMetadata=readNative(selected,identity,abi,actual);String format=inspectContainer(store.readVerified(actual.content()),owner.target(),dependencyKind,checkpoint);exact(format,nativeMetadata.format(),"Registered native container format");
            }
            case "OS_SERVICE"->{
                require(selected.module()==null&&actual.kind()==SourceKind.REGISTERED_OS_SERVICE&&dependencyKind.equals("OS_SERVICE"),"OS service dependency requires actual registered provider");
                exact("DP09-ABI-"+owner.target().id,abi.get("id"),"OS native provider ABI");profile(profiles,Json.object(identity.get("service_table_ref")));profile(profiles,Json.object(identity.get("sdk_profile_ref")));exact(actual.providerIdentity(),identity.get("provider"),"Registered OS provider identity");nativeMetadata=readNative(selected,identity,abi,actual);exact("OS_SERVICE",nativeMetadata.format(),"Registered OS service metadata kind");
                Set<String> ids=new LinkedHashSet<>();for(Map<String,Object> row:R8Product.current().linesAsset("DP10_FinalServiceRegistry.jsonl"))ids.add(Json.text(row.get("service_id")));for(NativeSymbol symbol:nativeMetadata.symbols())require(ids.contains(symbol.name())&&!symbol.name().equals("service.call"),"Unregistered or generic service dispatcher is not callable import");
            }
            default->throw invalid("Unknown dependency identity kind");
        }
        Map<String,Object> resolution=Json.obj("kind","DependencyResolution","owner_module_id",owner.moduleId(),"owner_module_version",version(owner),"dependency_id",declaration.id(),"lock_ref",selected.lock().wire(),"approval_source_identity",observedApproval.sourceIdentity(),"authorization_ref",authorization.wire(),"actual_acquisition",actual.wire(),"target_profile",target,"abi_profile",abi,"native_metadata_ref",nativeMetadata==null?null:nativeMetadata.ref().wire(),"module_identity",selected.module()==null?null:selected.module().key().wire());
        if(selected.originals()!=null){resolution.put("declared_lock_ref",selected.originals().declaredLock().wire());resolution.put("declared_content_ref",body.get("content_ref"));}
        ContentRef proof=retain("dependency-resolution",resolution);
        Dependency resolved=new Dependency(selected,declaration,kind,identity,actual,nativeMetadata,profiles,proof);byId.put(declaration.id(),resolved);return resolved;
    }
    private Acquisition observe(Registration selected){
        grant.require(R8Policy.Action.READ_INPUT);Acquisition actual=acquisition.observe(grant,selected);if(actual==null)throw unavailable("Actual guarded dependency acquisition unavailable");
        if(selected.originals()==null)exact(selected.acquisition(),actual,"Current original dependency acquisition identity");else{Acquisition prior=selected.acquisition();exact(prior.kind(),actual.kind(),"Current original acquisition kind");exact(prior.content(),actual.content(),"Current exact retained source");exact(prior.path(),actual.path(),"Current original source path");exact(prior.rootIdentity(),actual.rootIdentity(),"Current original root");exact(prior.fileIdentity(),actual.fileIdentity(),"Current original file identity");exact(prior.providerIdentity(),actual.providerIdentity(),"Current original provider");}
        store.verifyPresent(actual.content());store.verifyPresent(actual.proof());
        if(actual.kind()==SourceKind.FILE&&selected.originals()==null){R8Policy.Root root=grant.approvedRoot(R8Policy.RootAccess.READ_ONLY,actual.path(),true);exact(root.stableIdentity(),actual.rootIdentity(),"Approved dependency root identity");exact(R8Policy.stableFileIdentity(actual.path()),actual.fileIdentity(),"Current original dependency file identity");}
        return actual;
    }
    private void verifyCurrent(Dependency dependency){observe(dependency.registration);store.verifyPresent(dependency.proof());store.verifyPresent(dependency.lock());store.verifyPresent(dependency.provenance());store.verifyPresent(dependency.license());if(dependency.metadata()!=null)store.verifyPresent(dependency.metadata());}
    ContentRef profile(Dependency dependency,Map<String,Object> expected){verifyCurrent(dependency);ContentRef ref=profile(dependency.profiles,expected);store.verifyPresent(ref);return ref;}
    Map<String,Object> approvedProfile(Dependency dependency,ContentRef content){verifyCurrent(dependency);List<List<String>> candidates=dependency.profiles.entrySet().stream().filter(e->e.getValue().equals(content)).map(Map.Entry::getKey).toList();if(candidates.size()!=1)throw unavailable("Exact unique approved profile for dependency content unavailable");List<String> key=candidates.get(0);return Json.obj("id",key.get(0),"version",key.get(1),"sha256",key.get(2));}
    private static ContentRef profile(Map<List<String>,ContentRef> profiles,Map<String,Object> expected){ContentRef ref=profiles.get(profileKey(expected));if(ref==null)throw unavailable("Actual pinned dependency profile unavailable: "+expected.get("id"));return ref;}
    private NativeMetadata readNative(Registration registration,Map<String,Object> identity,Map<String,Object> abi,Acquisition acquisition){
        ContentRef evidence=registration.nativeMetadata();present(evidence);store.verifyPresent(evidence);Map<String,Object> metadata=store.readJson(evidence);
        exact("NativeDependencyMetadata",metadata.get("kind"),"Registered native metadata record");original(registration,acquisition.content(),metadata.get("artifact_ref"),"Native registration artifact identity");exact(identity.get("target_profile_ref"),metadata.get("target_profile"),"Native metadata target");exact(abi,metadata.get("abi_profile"),"Native metadata ABI");
        exact(identity.get("kind").equals("OS_SERVICE")?identity.get("provider"):identity.get("component_name"),metadata.get("component"),"Registered component/provider identity");exact(identity.get("kind").equals("OS_SERVICE")?identity.get("api_version"):identity.get("release_version"),metadata.get("version"),"Registered component/API version");
        List<NativeSymbol> symbols=new ArrayList<>();Set<List<Object>> keys=new HashSet<>();for(Object raw:Json.array(metadata.get("symbols"))){
            checkpoint.check();Map<String,Object> m=Json.object(raw);ContentRef declaration=registration.originals()==null?ContentRef.read(m.get("native_declaration_ref")):registration.originals().actual(m.get("native_declaration_ref"));NativeSymbol symbol=new NativeSymbol(Json.text(m.get("name")),Json.object(m.get("symbol_version")),Json.text(m.get("visibility")),Json.text(m.get("linkage")),Json.object(m.get("signature_or_type")),Json.text(m.get("native_name")),declaration);
            require(keys.add(List.of(symbol.name(),symbol.version())),"Ambiguous exact native registered symbol/version");require(Set.of("GLOBAL","WEAK").contains(symbol.linkage()),"Native dependency symbol must be registered exported definition");store.verifyPresent(symbol.declaration());symbols.add(symbol);
        }
        return new NativeMetadata(evidence,Json.text(metadata.get("format")),symbols);
    }
    /** Current bounded artifact header/archive member checks. Native link/load resolution and
     * symbol addresses are later guarded observations, never claims made by this declaration step. */
    private static String inspectContainer(byte[] bytes,R8Product.Target target,String dependencyKind,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();boolean archive=starts(bytes,0,bytes.length,"!<arch>\n");
        if(archive){require(dependencyKind.equals("STATIC"),"Archive only permitted by exact static dependency kind");int offset=8,members=0;while(offset<bytes.length){
            checkpoint.check();range(bytes,offset,60,bytes.length);require(bytes[offset+58]=='`'&&bytes[offset+59]=='\n',"Malformed native archive member header");String name=ascii(bytes,offset,16).trim(),rawSize=ascii(bytes,offset+48,10).trim();int size=decimal(rawSize);int begin=offset+60;range(bytes,begin,size,bytes.length);int end=begin+size;int objectStart=begin;
            if(name.startsWith("#1/")){int count=decimal(name.substring(3));require(count<=size,"Native archive long member name exceeds storage");name=ascii(bytes,begin,count).replace("\u0000","");objectStart+=count;}
            boolean index=name.equals("/")||name.equals("//")||name.equals("/SYM64/")||name.startsWith("__.SYMDEF");if(!index){require(objectStart<end,"Empty native archive object member");inspectImage(bytes,objectStart,end,target,"OBJECT");members++;}
            offset=end;if((offset&1)!=0){range(bytes,offset,1,bytes.length);offset++;}
        }require(offset==bytes.length&&members>0,"Empty or malformed native archive");return "ARCHIVE";}
        require(!starts(bytes,0,bytes.length,"!<thin>\n"),"Thin archives are not contained native dependencies");require(!dependencyKind.equals("STATIC"),"Declared static dependency is not a native archive");return inspectImage(bytes,0,bytes.length,target,dependencyKind);
    }
    private static String inspectImage(byte[] bytes,int start,int end,R8Product.Target target,String dependencyKind){
        range(bytes,start,4,end);boolean linux=Set.of(R8Product.Target.T_LX,R8Product.Target.T_LA,R8Product.Target.T_LR).contains(target),darwin=target==R8Product.Target.T_MX||target==R8Product.Target.T_MA;
        if(linux){range(bytes,start,64,end);require((bytes[start]&255)==127&&bytes[start+1]=='E'&&bytes[start+2]=='L'&&bytes[start+3]=='F'&&(bytes[start+4]&255)==2&&(bytes[start+5]&255)==1&&(bytes[start+6]&255)==1,"Actual native dependency is not ELF64 little-endian");
            int machine=u16(bytes,start+18),expected=target==R8Product.Target.T_LX?62:target==R8Product.Target.T_LA?183:243;require(machine==expected,"ELF dependency machine differs");int type=u16(bytes,start+16);require(type==(dependencyKind.equals("SHARED")?3:1),"ELF object/shared dependency kind differs");
            long flags=u32(bytes,start+48);if(target==R8Product.Target.T_LR)require((flags&6)==4&&(flags&~7L)==0,"RV64 dependency lacks compatible LP64D flags");else require(flags==0,"ELF dependency has unsupported native flags");return "ELF64";
        }
        if(darwin){range(bytes,start,32,end);require(u32(bytes,start)==0xfeedfacfL,"Actual native dependency is not selected little-endian Mach-O64 slice");long cpu=u32(bytes,start+4),sub=u32(bytes,start+8)&0xffffffL;require(cpu==(target==R8Product.Target.T_MX?0x01000007L:0x0100000cL),"Mach-O CPU target differs");require(target==R8Product.Target.T_MX?sub==3:sub==0||sub==1,"Unadopted Mach-O CPU subtype");require(u32(bytes,start+12)==(dependencyKind.equals("SHARED")?6:1),"Mach-O native dependency kind differs");return "MACH_O64";}
        int machine=target==R8Product.Target.T_WX?0x8664:0xaa64;
        if(dependencyKind.equals("SHARED")){range(bytes,start,64,end);require(bytes[start]=='M'&&bytes[start+1]=='Z',"Native shared dependency is not PE image");long peOffset=u32(bytes,start+60);require(peOffset<=end-start-26L,"PE header offset outside actual image");int at=start+(int)peOffset;range(bytes,at,26,end);require(bytes[at]=='P'&&bytes[at+1]=='E'&&bytes[at+2]==0&&bytes[at+3]==0&&u16(bytes,at+4)==machine&&u16(bytes,at+24)==0x20b&&(u16(bytes,at+22)&0x2000)!=0,"PE dependency target/PE32+/DLL differs");return "PE32_PLUS";}
        range(bytes,start,20,end);if(u16(bytes,start)==0&&u16(bytes,start+2)==65535){require(u16(bytes,start+6)==machine,"COFF import/big-object machine differs");}else require(u16(bytes,start)==machine&&u16(bytes,start+16)==0,"COFF object machine/header differs");return "COFF";
    }
    private static int decimal(String text){try{require(text.matches("[0-9]+"),"Native archive decimal header malformed");return Integer.parseInt(text);}catch(NumberFormatException e){throw invalid("Native archive extent overflow");}}
    private static String ascii(byte[] bytes,int offset,int size){return new String(bytes,offset,size,java.nio.charset.StandardCharsets.US_ASCII);}
    private static boolean starts(byte[] bytes,int start,int end,String token){byte[] expected=token.getBytes(java.nio.charset.StandardCharsets.US_ASCII);if(start<0||end-start<expected.length)return false;for(int i=0;i<expected.length;i++)if(bytes[start+i]!=expected[i])return false;return true;}
    private static void range(byte[] bytes,int offset,int size,int end){require(offset>=0&&size>=0&&end<=bytes.length&&offset<=end&&size<=end-offset,"Malformed native dependency extent");}
    private static int u16(byte[] bytes,int p){return (bytes[p]&255)|((bytes[p+1]&255)<<8);}
    private static long u32(byte[] bytes,int p){return Integer.toUnsignedLong((bytes[p]&255)|((bytes[p+1]&255)<<8)|((bytes[p+2]&255)<<16)|((bytes[p+3]&255)<<24));}
    Import resolveImport(Graph owner,Decl imported){return resolveImport(owner,imported,new IdentityHashMap<>());}
    private Import resolveImport(Graph owner,Decl imported,Map<Graph,Set<String>> active){
        checkpoint.check();require(owner.imports().get(imported.id())==imported,"Exact declared import identity required");Map<String,Import> known=imports.computeIfAbsent(owner,k->new LinkedHashMap<>());Import prior=known.get(imported.id());if(prior!=null){verifyCurrent(prior.dependency());store.verifyPresent(prior.evidence());return prior;}
        Set<String> stack=active.computeIfAbsent(owner,g->new LinkedHashSet<>());if(!stack.add(imported.id()))throw invalid("Circular re-export has no concrete definition");
        try{
            RecordValue syntax=imported.syntax();String dependencyId=R8TypedCore.text(syntax,"dependency_id"),name=R8TypedCore.text(syntax,"name");Decl dep=owner.dependencies().get(dependencyId);require(dep!=null,"Import lacks exact dependency declaration");Dependency resolved=resolve(owner,dep);
            Map<String,Object> shape=R8ForeignBinding.wire(R8TypedCore.record(syntax.field("signature")));List<Map<String,Object>> matches=Json.array(resolved.identity().get("expected_symbols")).stream().map(Json::object).filter(row->name.equals(row.get("name"))&&shape.equals(row.get("signature_or_type"))).toList();
            require(matches.size()==1,"Exact expected import symbol/version/signature absent or ambiguous: "+name);Map<String,Object> expected=matches.get(0);NativeSymbol nativeSymbol=null;Module module=null;Function function=null;Decl data=null;
            if(resolved.identityKind().equals("AIC_MODULE")){
                module=resolved.module();Graph target=module.graph();require(target.target()==owner.target(),"AIC imported profile differs");require(!"SERVICE".equals(R8TypedCore.text(syntax,"kind")),"AIC private module cannot substitute OS service");
                exact("DP09-PRIVATE-CALL",R8TypedCore.text(syntax,"abi"),"AIC private import ABI");require("NONE".equals(Json.object(expected.get("symbol_version")).get("kind"))&&"NONE".equals(Json.object(expected.get("abi_conversion_ref")).get("kind")),"Private import cannot invent native symbol version/conversion");
                List<Decl> exports=target.exports().values().stream().filter(e->name.equals(R8TypedCore.text(e.syntax(),"name"))).toList();require(exports.size()==1,"Actual AIC exported definition absent or ambiguous");Decl exported=exports.get(0);exact(expected.get("visibility"),R8TypedCore.text(exported.syntax(),"visibility"),"Actual AIC exported visibility");RecordValue symbol=R8TypedCore.record(exported.syntax().field("symbol"));String symbolKind=R8TypedCore.text(symbol,"kind"),symbolId=R8TypedCore.text(symbol,"id");
                if(symbolKind.equals("FUNCTION")){function=target.functions().get(symbolId);require(function!=null&&imported.signature()!=null,"Imported AIC callable definition differs");sameSignature(owner,imported.signature(),target,function.signature(),new HashSet<>());}
                else if(symbolKind.equals("GLOBAL")){data=target.globals().get(symbolId);require(data!=null&&imported.type()!=null,"Imported AIC data definition differs");sameType(owner,imported.type(),target,data.type(),new HashSet<>());}
                else if(symbolKind.equals("IMPORT")){
                    Import reexport=resolveImport(target,target.imports().get(symbolId),active);require(reexport.module()!=null,"Private AIC re-export must resolve actual private module body or data");module=reexport.module();function=reexport.function();data=reexport.data();if(function!=null){require(imported.signature()!=null,"AIC re-export callable type differs");sameSignature(owner,imported.signature(),module.graph(),function.signature(),new HashSet<>());}else{require(data!=null&&imported.type()!=null,"AIC re-export data type differs");sameType(owner,imported.type(),module.graph(),data.type(),new HashSet<>());}
                }else throw invalid("Unknown actual AIC exported symbol kind");
            }else{
                List<NativeSymbol> observed=resolved.nativeMetadata.symbols().stream().filter(s->s.name().equals(name)&&s.version().equals(expected.get("symbol_version"))&&s.signatureOrType().equals(shape)).toList();require(observed.size()==1,"Registered native declaration/symbol version does not match import");nativeSymbol=observed.get(0);exact(expected.get("visibility"),nativeSymbol.visibility(),"Native import visibility");
                if(resolved.identityKind().equals("OS_SERVICE")){require("SERVICE".equals(R8TypedCore.text(syntax,"kind"))&&imported.signature()!=null&&"AIC.service.logical.1".equals(imported.signature().abi()),"OS service import requires admitted logical ServiceTable signature");verifyServiceSignature(name,imported.signature());}
                else {require(!"SERVICE".equals(R8TypedCore.text(syntax,"kind")),"Native artifact cannot substitute registered OS service");exact("DP09-ABI-"+owner.target().id,R8TypedCore.text(syntax,"abi"),"Exact native import ABI");}
                Object conversion=R8ForeignBinding.optional(expected.get("abi_conversion_ref"));if(conversion==null)throw invalid("Native import has no explicit declared conversion");profile(resolved,Json.object(conversion));
            }
            ContentRef evidence=retain("import-resolution",Json.obj("kind","ResolvedImport","owner_module",owner.moduleId(),"import_id",imported.id(),"dependency_resolution",resolved.proof().wire(),"expected_symbol",expected,"actual_module",module==null?null:module.key().wire(),"actual_function",function==null?null:function.id(),"actual_global",data==null?null:data.id(),"native_symbol",nativeSymbol==null?null:Json.obj("name",nativeSymbol.name(),"native_name",nativeSymbol.nativeName(),"version",nativeSymbol.version(),"declaration_ref",nativeSymbol.declaration().wire())));
            Import result=new Import(owner,imported,resolved,expected,nativeSymbol,module,function,data,evidence);known.put(imported.id(),result);return result;
        }finally{stack.remove(imported.id());}
    }
    private void verifyServiceSignature(String service,Signature signature){
        Map<String,Object> registry=Json.object(Json.parse(R8Product.current().exactRowAsset("DP09_FinalWireABIBindings.jsonl","id","DP09-SERVICE-DISPATCH-LOGICAL")));Map<String,Object> actual=R8ForeignBinding.signatureRef(signature,checkpoint);
        boolean known=Json.array(registry.get("registry_sources")).stream().map(Json::object).filter(r->service.equals(r.get("record_id"))).anyMatch(r->Json.array(r.get("signature_refs")).contains(actual));
        require(known,"Logical OS service import signature is not an exact admitted ServiceTable case");
    }
    R8CallRuntime.Imported internalImport(Graph caller,Decl imported,Signature signature){
        Import actual=resolveImport(caller,imported);require(actual.module()!=null&&actual.function()!=null&&imported.signature()!=null,"Actual private AIC callable import not resolved");sameSignature(caller,signature,actual.module().graph(),actual.function().signature(),new HashSet<>());
        store.verifyPresent(actual.module().validation());store.verifyPresent(actual.evidence());return new R8CallRuntime.Imported(actual.module().graph(),actual.function(),actual.module().key().moduleVersion(),actual.evidence());
    }
    private void sameSignature(Graph left,Signature a,Graph right,Signature b,Set<String> visited){
        require(a!=null&&b!=null,"Exact cross-module signature required");exact(R8ForeignBinding.signatureHash(a,checkpoint),R8ForeignBinding.signatureHash(b,checkpoint),"Exact cross-module signature declaration");String key="signature:"+a.id();if(!visited.add(key))return;
        for(int i=0;i<a.parameters().size();i++)sameType(left,a.parameters().get(i).type(),right,b.parameters().get(i).type(),visited);
        if(a.resultType()!=null&&!a.resultType().isVoid())sameType(left,a.resultType(),right,b.resultType(),visited);
    }
    private void sameType(Graph left,Type a,Graph right,Type b,Set<String> visited){
        require(a!=null&&b!=null,"Exact cross-module TypeRef required");exact(a.id(),b.id(),"Cross-module type ID");exact(R8ForeignBinding.wire(a.syntax()),R8ForeignBinding.wire(b.syntax()),"Cross-module type declaration");if(!visited.add("type:"+a.id()))return;
        for(Component component:a.components())if(component.typeId()!=null)sameType(left,left.type(component.typeId()),right,right.type(component.typeId()),visited);
        switch(a.kind()){
            case ARRAY,VECTOR,DYNAMIC_ARRAY->sameType(left,left.type(a.elementTypeId()),right,right.type(a.elementTypeId()),visited);
            case REFERENCE,RAW_PTR->sameType(left,left.type(a.referentTypeId()),right,right.type(a.referentTypeId()),visited);
            case VARIANT->sameType(left,left.type(a.field("tag_type")),right,right.type(a.field("tag_type")),visited);
            case FUNCTION_REF->sameSignature(left,left.signatures().get(a.field("signature")),right,right.signatures().get(a.field("signature")),visited);
            case TASK,THREAD->{String result=a.field("result_type");if(!result.equals("void"))sameType(left,left.type(result),right,right.type(result),visited);}
            default->{ }
        }
    }
    Resolution resolveGraph(Module root){
        Map<ModuleKey,Module> visited=new LinkedHashMap<>();ArrayDeque<Module> pending=new ArrayDeque<>();pending.add(root);List<Dependency> edges=new ArrayList<>();List<Import> symbols=new ArrayList<>();
        while(!pending.isEmpty()){
            checkpoint.check();Module module=pending.removeFirst();Module existing=visited.putIfAbsent(module.key(),module);if(existing!=null){require(existing.graph()==module.graph()||existing.canonical().sha256().equals(module.canonical().sha256()),"Module version/content identity collision");continue;}
            Graph graph=module.graph();for(Decl declaration:graph.dependencies().values()){Dependency dependency=resolve(graph,declaration);edges.add(dependency);if(dependency.module()!=null)pending.addLast(dependency.module());}
            for(Decl declaration:graph.imports().values())symbols.add(resolveImport(graph,declaration));
        }
        return new Resolution(root,List.copyOf(visited.values()),edges,symbols);
    }
    /** Current declaration graph receipt before TypedIR acceptance; all plans are declarative, no native loader or initializer action. */
    ResolvedGraph resolveCurrent(Graph graph,R8FormatCodec.Structural candidate,Map<String,Object> targetProfile,ContentRef actualTarget,ContentRef resourceLedger){
        checkpoint.check();R8RequestScope.validateProfile(store,targetProfile,R8RequestScope.ProfileKind.TARGET,actualTarget,grant);store.verifyPresent(resourceLedger);
        Resolution resolution=resolveGraph(current(graph,candidate));for(Dependency dependency:resolution.dependencies())exact(targetProfile,dependency.identity().get("target_profile_ref"),"Dependency target profile is not the exact current selected profile");
        R8ModuleLifecycle.Plan lifecycle=R8ModuleLifecycle.plan(resolution,checkpoint);LinkedHashSet<ContentRef> parents=new LinkedHashSet<>(List.of(authorization,actualTarget,resourceLedger));List<Object> moduleRows=new ArrayList<>(),dependencyRows=new ArrayList<>(),nativeEdges=new ArrayList<>(),symbolRows=new ArrayList<>(),effects=new ArrayList<>(),exports=new ArrayList<>();
        Map<String,Map<String,Object>> abiCache=new LinkedHashMap<>();Map<String,Map<String,Object>> declarationCache=new LinkedHashMap<>();Map<String,List<ExportIdentity>> publicNames=new LinkedHashMap<>();
        for(Module module:resolution.modules()){
            checkpoint.check();Graph actual=module.graph();parents.addAll(List.of(module.source(),module.canonical(),module.validation(),module.storage()));
            moduleRows.add(Json.obj("module_id",module.key().moduleId(),"semantic_version",module.key().semanticVersion(),"source",module.source().wire(),"module_content",module.canonical().wire(),"dependency_ids",new ArrayList<>(actual.dependencies().keySet()),"global_storage_plan",module.storage().wire(),"target",actual.target().id));
            for(Function f:actual.functions().values()){
                checkpoint.check();Map<String,Object> attrs=R8ForeignBinding.wire(R8TypedCore.record(f.syntax().field("attributes")));String linkage=Json.text(attrs.get("linkage"));Object external=R8ForeignBinding.optional(attrs.get("external_name"));String visibility=R8TypedCore.text(f.syntax(),"visibility");Map<String,Object> signature=typeProfile(f.signature().id(),"1",R8ForeignBinding.wire(f.signature().syntax()),declarationCache,parents);
                Map<String,Object> abi=abiProfile(f.signature().abi(),abiCache,parents);String nativeName=external==null?null:Json.text(external);
                symbolRows.add(symbol(f.id(),module.key().moduleId(),nativeName,linkage,visibility,signature,module.canonical(),null,"TEXT",instructionAlignment(actual.target()),abi));
                if(nativeName!=null&&!linkage.equals("LOCAL"))publicSymbol(publicNames,nativeName,new ExportIdentity(module.key(),f.id(),linkage,Json.text(signature.get("sha256"))));
                effects.add(Json.obj("module",module.key().wire(),"function_id",f.id(),"signature_ref",signature,"effects",f.effects().stream().sorted().toList()));
            }
            Map<String,RecordValue> globalPolicies=new LinkedHashMap<>();RecordValue meta=R8TypedCore.record(actual.module().field("metadata"));for(RecordValue policy:R8TypedCore.records(meta,"global_bindings"))globalPolicies.put(R8TypedCore.text(policy,"global_id"),policy);
            for(Decl g:actual.globals().values()){
                checkpoint.check();RecordValue policy=globalPolicies.get(g.id());String linkage=policy==null?"LOCAL":R8TypedCore.text(policy,"linkage"),visibility=policy==null?"INTERNAL":R8TypedCore.text(policy,"visibility");String external=policy==null?null:optionalText(R8ForeignBinding.wire(policy).get("external_name"));
                Map<String,Object> t=typeProfile(g.type().id(),module.key().semanticVersion(),R8ForeignBinding.wire(g.type().syntax()),declarationCache,parents);
                symbolRows.add(symbol(g.id(),module.key().moduleId(),external,linkage,visibility,t,module.canonical(),null,R8TypedCore.text(g.syntax(),"storage"),new BigInteger(R8TypedCore.text(g.syntax(),"alignment")),abiProfile("DP09-ABI-"+actual.target().id,abiCache,parents)));
                if(external!=null&&!linkage.equals("LOCAL"))publicSymbol(publicNames,external,new ExportIdentity(module.key(),g.id(),linkage,Json.text(t.get("sha256"))));
            }
            // Explicit export names bind the declared internal symbol, including deliberate aliases.
            for(Decl e:actual.exports().values()){
                checkpoint.check();String external=R8TypedCore.text(e.syntax(),"name"),visibility=R8TypedCore.text(e.syntax(),"visibility");RecordValue source=R8TypedCore.record(e.syntax().field("symbol"));String kind=R8TypedCore.text(source,"kind"),symbolId=R8TypedCore.text(source,"id");Function f=actual.functions().get(symbolId);Decl g=actual.globals().get(symbolId);Map<String,Object> t,abi;String linkage;ContentRef definition=module.canonical();BigInteger alignment;ModuleKey definitionModule=module.key();String definitionId=symbolId;
                if(kind.equals("FUNCTION")){require(f!=null,"Export function body absent");Map<String,Object> attrs=R8ForeignBinding.wire(R8TypedCore.record(f.syntax().field("attributes")));linkage=Json.text(attrs.get("linkage"));t=typeProfile(f.signature().id(),"1",R8ForeignBinding.wire(f.signature().syntax()),declarationCache,parents);abi=abiProfile(f.signature().abi(),abiCache,parents);alignment=instructionAlignment(actual.target());}
                else if(kind.equals("GLOBAL")){require(g!=null,"Export global body absent");RecordValue policy=globalPolicies.get(symbolId);linkage=policy==null?"LOCAL":R8TypedCore.text(policy,"linkage");t=typeProfile(g.type().id(),module.key().semanticVersion(),R8ForeignBinding.wire(g.type().syntax()),declarationCache,parents);abi=abiProfile("DP09-ABI-"+actual.target().id,abiCache,parents);alignment=new BigInteger(R8TypedCore.text(g.syntax(),"alignment"));}
                else{Import sourceImport=resolveImport(actual,actual.imports().get(symbolId));linkage=sourceImport.nativeSymbol()==null?"GLOBAL":sourceImport.nativeSymbol().linkage();if(sourceImport.module()!=null){definitionModule=sourceImport.module().key();if(sourceImport.function()!=null){definitionId=sourceImport.function().id();String declaredLinkage=R8TypedCore.text(R8TypedCore.record(sourceImport.function().syntax().field("attributes")),"linkage");linkage=declaredLinkage.equals("WEAK")?"WEAK":"GLOBAL";}else{definitionId=sourceImport.data().id();RecordValue sourceMeta=R8TypedCore.record(sourceImport.module().graph().module().field("metadata"));for(RecordValue globalPolicy:R8TypedCore.records(sourceMeta,"global_bindings"))if(definitionId.equals(R8TypedCore.text(globalPolicy,"global_id"))&&"WEAK".equals(R8TypedCore.text(globalPolicy,"linkage")))linkage="WEAK";}}t=importTypeProfile(sourceImport,parents,declarationCache);abi=Json.object(R8ForeignBinding.wire(sourceImport.dependency().declaration().syntax()).get("abi_profile"));alignment=sourceImport.data()!=null?new BigInteger(R8TypedCore.text(sourceImport.data().syntax(),"alignment")):sourceImport.function()!=null?instructionAlignment(actual.target()):BigInteger.ONE;definition=sourceImport.evidence();parents.add(definition);}
                if(linkage.equals("LOCAL"))linkage="GLOBAL";publicSymbol(publicNames,external,new ExportIdentity(definitionModule,definitionId,linkage,Json.text(t.get("sha256"))));
                symbolRows.add(symbol(e.id(),module.key().moduleId(),external,linkage,visibility,t,definition,null,null,alignment,abi));exports.add(Json.obj("module",module.key().wire(),"export_id",e.id(),"external_name",external,"target_symbol",R8ForeignBinding.wire(source),"visibility",visibility,"linkage",linkage));
            }
        }
        for(Dependency dependency:resolution.dependencies()){
            checkpoint.check();parents.addAll(dependency.evidence());Map<String,Object> body=R8ForeignBinding.wire(dependency.declaration().syntax()),abi=Json.object(body.get("abi_profile"));List<String> required=resolution.imports().stream().filter(i->i.dependency()==dependency).map(i->i.declaration().id()).distinct().toList();
            dependencyRows.add(Json.obj("dependency_id",dependency.declaration().id(),"kind",body.get("kind"),"target",graph.target().id,"content",dependency.artifact().wire(),"abi",abi,"required_symbol_ids",required,"license_evidence",dependency.license().wire(),"authorization",dependency.identity().get("authorization_ref"),"lock_record",profileRef(dependency.lock().artifactId(),"1",dependency.lock())));
            nativeEdges.add(Json.obj("owner_module_id",dependency.owner().moduleId(),"owner_module_version",version(dependency.owner()),"dependency_id",dependency.declaration().id(),"dependency_kind",body.get("kind"),"identity_kind",dependency.identityKind(),"resolution_ref",dependency.proof().wire(),"artifact",dependency.artifact().wire(),"required_import_ids",required,"metadata_ref",dependency.metadata()==null?null:dependency.metadata().wire()));
        }
        for(Import imported:resolution.imports()){
            checkpoint.check();parents.add(imported.evidence());parents.addAll(imported.dependency().evidence());if(imported.nativeSymbol()!=null)parents.add(imported.nativeSymbol().declaration());String kind=R8TypedCore.text(imported.declaration().syntax(),"kind");Map<String,Object> t=importTypeProfile(imported,parents,declarationCache),abi=Json.object(R8ForeignBinding.wire(imported.dependency().declaration().syntax()).get("abi_profile"));
            BigInteger alignment=imported.data()==null?BigInteger.ONE:new BigInteger(R8TypedCore.text(imported.data().syntax(),"alignment"));symbolRows.add(symbol(imported.declaration().id(),imported.owner().moduleId(),Json.text(imported.expected().get("name")),"IMPORT",Json.text(imported.expected().get("visibility")),t,imported.evidence(),imported.dependency().declaration().id(),null,alignment,abi));
        }
        List<Map<String,Object>> approvedWinners=resolveWeakSelections(resolution.root().key(),targetProfile,publicNames,parents);
        ContentRef link=retain("native-link-declaration-plan",Json.obj("kind","NativeLinkDeclarationPlan","target_profile",targetProfile,"modules",resolution.modules().stream().map(m->m.key().wire()).toList(),"dependencies",nativeEdges,"exports",exports,"approved_weak_selections",approvedWinners,"import_resolutions",resolution.imports().stream().map(i->i.evidence().wire()).toList(),"boundary","Exact pinned declaration inputs/order and symbol contracts, actual object/link/load observability remains required"));
        ContentRef effect=retain("module-effect-plan",Json.obj("kind","ModuleEffectPlan","target_profile",targetProfile,"resource_ledger_ref",resourceLedger.wire(),"authorization_ref",authorization.wire(),"functions",effects,"lifecycle_effects",lifecycle.init().stream().map(R8ModuleLifecycle.Entry::wire).toList(),"finalizer_effects",lifecycle.fini().stream().map(R8ModuleLifecycle.Entry::wire).toList()));
        ContentRef init=retain("module-init-plan",lifecycle.wire());parents.addAll(List.of(link,effect,init));
        Map<String,Object> document=Json.obj("kind","ResolvedModuleGraph","target",graph.target().id,"module_bindings",moduleRows,"dependency_bindings",dependencyRows,"symbol_table",symbolRows,"stable_init_order",lifecycle.init().stream().map(R8ModuleLifecycle.Entry::occurrenceId).toList(),"stable_fini_order",lifecycle.fini().stream().map(R8ModuleLifecycle.Entry::occurrenceId).toList(),"native_link_plan",link.wire(),"effect_plan",effect.wire(),"init_plan",init.wire());
        ContentRef graphRef=store.putJson(id("resolved-module-graph"),SCHEMA,"ModuleGraph",document);return new ResolvedGraph(resolution,lifecycle,graphRef,link,effect,init,List.copyOf(parents));
    }
    /** Exact DI10 declaration-phase integration. The returned instance is later consumed by lowering/runtime. */
    static final class ModuleAuthorityAdapter implements R8ServiceDomain.ModuleAuthority {
        private final R8ModuleResolver resolver;private final ContentRef targetEvidence;private ResolvedGraph actual;
        ModuleAuthorityAdapter(R8ModuleResolver resolver,ContentRef targetEvidence){this.resolver=Objects.requireNonNull(resolver);present(targetEvidence);this.targetEvidence=targetEvidence;}
        @Override public R8SemanticValidation.Check declarations(Graph graph,R8OpcodeValidator.BoundGraph bound,R8FormatCodec.Structural source,Map<String,Object> target,ContentRef resource,R8Budget budget,R8SymbolJson.Checkpoint checkpoint){
            checkpoint.check();require(bound.graph()==graph&&budget.profile()==resolver.grant.profile(),"Actual module declaration graph/resource profile differs");if(actual!=null)throw invalid("Duplicate module graph declaration resolution");
            actual=resolver.resolveCurrent(graph,source,target,targetEvidence,resource);return new R8SemanticValidation.Check(List.of(),List.of(new R8SemanticValidation.DomainArtifact("MODULE_GRAPH",graph.moduleId(),actual.graphRef(),actual.evidence())));
        }
        ResolvedGraph resolved(Graph graph){if(actual==null||actual.resolution().root().graph()!=graph)throw unavailable("Actual resolved module graph occurrence unavailable");resolver.store.verifyPresent(actual.graphRef());return actual;}
    }
    private static void publicSymbol(Map<String,List<ExportIdentity>> names,String externalName,ExportIdentity incoming){
        List<ExportIdentity> candidates=names.computeIfAbsent(externalName,k->new ArrayList<>());for(ExportIdentity prior:candidates)if(prior.module().equals(incoming.module())&&prior.internalId().equals(incoming.internalId())){require(prior.equals(incoming),"Public aliases disagree on actual symbol declaration/linkage");return;}candidates.add(incoming);
    }
    private List<Map<String,Object>> resolveWeakSelections(ModuleKey root,Map<String,Object> target,Map<String,List<ExportIdentity>> names,Set<ContentRef> parents){
        List<Map<String,Object>> resolved=new ArrayList<>();for(var item:names.entrySet()){
            checkpoint.check();List<ExportIdentity> candidates=item.getValue();if(candidates.size()<=1)continue;List<ExportIdentity> strong=candidates.stream().filter(c->c.linkage().equals("GLOBAL")).toList();if(strong.size()>1)throw invalid("Duplicate strong declared external symbol: "+item.getKey());
            List<LinkSelection> matching=linkSelections.stream().filter(s->s.externalName().equals(item.getKey())&&new HashSet<>(s.candidates()).equals(new HashSet<>(candidates))).toList();if(matching.size()!=1||approvals==null)throw unavailable("Exact approved weak/link winner unavailable: "+item.getKey());LinkSelection selection=matching.get(0);
            if(!strong.isEmpty())require(selection.winner().equals(strong.get(0)),"Approved weak override cannot displace an actual strong definition");store.verifyPresent(selection.proof());exact(selection.proof().sha256(),selection.approval().digest(),"Weak selection approved digest");
            exact(selection.document(root,target),store.readJson(selection.proof()),"Exact actual weak-selection root/target/candidates/winner");String role="LINK_SELECTION:"+grant.target().id+":"+item.getKey();R8Policy.ApprovalEvidence proof=approvals.resolve(selection.approval(),store.readVerified(authorization),role);
            if(proof==null||proof.sourceIdentity()==null||proof.sourceIdentity().isBlank())throw unavailable("Independent weak winner approval source unavailable");exact(grant.authorizationDigest(),proof.authorizationDigest(),"Weak winner approval authorization");exact(role,proof.scopeRole(),"Weak winner approval scope");exact(selection.proof().sha256(),Archive.sha256(proof.bytes()),"Actual independently approved winner bytes");parents.add(selection.proof());resolved.add(Json.obj("selection",selection.document(root,target),"approval_source_identity",proof.sourceIdentity(),"proof_ref",selection.proof().wire()));
        }return List.copyOf(resolved);
    }
    private Map<String,Object> importTypeProfile(Import imported,Set<ContentRef> parents,Map<String,Map<String,Object>> cache){
        Decl declaration=imported.declaration();return declaration.signature()!=null?typeProfile(declaration.signature().id(),"1",R8ForeignBinding.wire(declaration.signature().syntax()),cache,parents):typeProfile(declaration.type().id(),semantic(imported.owner()),R8ForeignBinding.wire(declaration.type().syntax()),cache,parents);
    }
    private Map<String,Object> typeProfile(String id,String version,Map<String,Object> document,Map<String,Map<String,Object>> cache,Set<ContentRef> parents){
        byte[] bytes=Json.canonicalBytes(document,grant.profile().cap("per_file_bytes"),Math.toIntExact(grant.profile().cap("parse_depth")),checkpoint::check);String digest=Archive.sha256(bytes),key=id+"\n"+version+"\n"+digest;Map<String,Object> prior=cache.get(key);if(prior!=null)return prior;ContentRef ref=store.putBytes(id("symbol-type"),"application/json",bytes);parents.add(ref);Map<String,Object> result=profileRef(id,version,ref);cache.put(key,result);return result;
    }
    private Map<String,Object> abiProfile(String abi,Map<String,Map<String,Object>> cache,Set<ContentRef> parents){
        Map<String,Object> prior=cache.get(abi);if(prior!=null)return prior;String row=abi.equals("AIC.service.logical.1")?"DP09-SERVICE-DISPATCH-LOGICAL":abi;byte[] bytes=R8Product.current().exactRowAsset("DP09_FinalWireABIBindings.jsonl","id",row);ContentRef ref=store.putBytes(id("abi-wire-profile"),"application/json",bytes);parents.add(ref);Map<String,Object> result=profileRef(abi,"1",ref);cache.put(abi,result);return result;
    }
    private static BigInteger instructionAlignment(R8Product.Target target){return BigInteger.valueOf(target==R8Product.Target.T_LR?2:Set.of(R8Product.Target.T_LA,R8Product.Target.T_MA,R8Product.Target.T_WA).contains(target)?4:1);}
    private static Map<String,Object> symbol(String id,String module,String name,String linkage,String visibility,Map<String,Object> type,ContentRef definition,String dep,String section,BigInteger alignment,Map<String,Object> abi){
        return Json.obj("internal_id",id,"module_id",module,"external_name",name==null?none("No declared public external name"):known(name),"linkage",linkage,"visibility",visibility,"type_or_signature",type,"definition",definition==null?none("No actual definition occurrence"):known(definition.wire()),"dependency_id",dep==null?none("Local declaration"):known(dep),"section",section==null?none("Native object section not assigned at declaration stage"):known(section),"alignment",alignment.toString(),"abi",abi);
    }
    private static Map<String,Object> known(Object value){return Json.obj("kind","KNOWN","value",value);}
    private static Map<String,Object> none(String reason){return Json.obj("kind","NONE","reason",reason);}
    private static String optionalText(Object raw){Object value=R8ForeignBinding.optional(raw);return value==null?null:Json.text(value);}
    static Map<String,Object> profileRef(String id,String version,ContentRef ref){present(ref);return Json.obj("id",id,"version",version,"sha256",ref.sha256());}
    static List<String> profileKey(Map<String,Object> ref){require(ref.keySet().equals(Set.of("id","version","sha256")),"Exact versioned profile reference required");String id=Json.text(ref.get("id")),version=Json.text(ref.get("version")),digest=Json.text(ref.get("sha256"));nonempty(id);nonempty(version);digest(digest);return List.of(id,version,digest);}
    static void exact(Object expected,Object actual,String reason){if(!Objects.equals(expected,actual))throw invalid(reason+" differs");}
    static void require(boolean condition,String reason){if(!condition)throw invalid(reason);}
    static void nonempty(String value){if(value==null||value.isBlank())throw invalid("Exact dependency identity required");}
    static void digest(String value){if(value==null||!value.matches("[0-9a-f]{64}"))throw invalid("Exact dependency SHA-256 required");}
    static void present(ContentRef ref){if(ref==null||!ref.present())throw unavailable("Actual dependency evidence unavailable");}
    static AicException invalid(String reason){return new AicException("E_ABI",reason);}
    static AicException unavailable(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
