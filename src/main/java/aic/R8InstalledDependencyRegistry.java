package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import aic.R8TypedCore.Graph;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.ArrayList;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Independently approved dependency locks and actual protected source copies for the current compiler run. */
final class R8InstalledDependencyRegistry {
    private static final String MANIFEST="installed-dependency-approvals";
    private record Approved(R8Policy.ApprovalKey key,String role,String sourceIdentity,ContentRef retained,Map<String,Object> document){}
    private final R8EvidenceStore store;private final R8GuardWorker.Session worker;private final R8Policy.Grant grant;
    private final ContentRef authorization;private final Map<String,ContentRef> inputs,proofs;
    private final List<Ref> providerSources;
    private final Map<String,Approved> approved=new LinkedHashMap<>();private int next;
    private final Map<ContentRef,R8ModuleResolver.Acquisition> reobserved=new LinkedHashMap<>();

    R8InstalledDependencyRegistry(R8EvidenceStore store,R8GuardWorker.Session worker,R8Policy.Grant grant,ContentRef authorization,
            ContentRef providerProfile,Map<String,ContentRef> inputs,Map<String,ContentRef> acquisitionProofs){
        this.store=store;this.worker=worker;this.grant=grant;this.authorization=authorization;this.inputs=Map.copyOf(inputs);this.proofs=Map.copyOf(acquisitionProofs);
        store.requireGuardProviderProfile(providerProfile);store.verifyPresent(authorization);Map<String,Object> provider=store.readJson(providerProfile);
        providerSources=Json.array(provider.get("source_evidence_refs")).stream().map(Ref::read).distinct().toList();
        Ref manifest=source(provider,MANIFEST);Map<String,Object> manifestBody=store.readJson(register(manifest,true));
        require("ACTUAL_INSTALLED_DEPENDENCY_APPROVALS".equals(manifestBody.get("kind"))&&grant.authorizationDigest().equals(manifestBody.get("authorization_sha256")),"Actual dependency approval registry authorization differs");
        for(Object value:Json.array(manifestBody.get("approvals"))){Map<String,Object> row=Json.object(value);String role=Json.text(row.get("scope_role"));
            Ref occurrence=Ref.read(row.get("actual_lock_ref"));require(source(provider,occurrence.artifactId()).equals(occurrence),"Unregistered actual approved lock occurrence");
            ContentRef retained=register(occurrence,false);var key=new R8Policy.ApprovalKey(Json.text(row.get("record_id")),Json.text(row.get("sha256")),Json.text(row.get("authority")),Json.text(row.get("approval_purpose")));
            require(key.digest().equals(retained.sha256())&&role.startsWith("DEPENDENCY_LOCK:"),"Actual lock proof differs from independent approval");
            Map<String,Object> document=store.readJson(retained);validateDocument(document);require(role.equals(role(document)),"Actual approved lock role differs from its owner edge");
            require(approved.putIfAbsent(role,new Approved(key,role,Json.text(row.get("source_identity")),retained,document))==null,"Ambiguous independently approved dependency role");
        }
    }

    static List<Map<String,Object>> publish(R8LocalApprovalLedger ledger,byte[] auth,R8HostProviders.ProviderEvidence retained){
        List<Map<String,Object>> sources=new ArrayList<>(),rows=new ArrayList<>();
        for(var actual:ledger.dependencyApprovals(auth)){
            var evidence=actual.approval().evidence();byte[] bytes=evidence.bytes();Map<String,Object> document=Json.object(Json.parse(bytes));validateDocument(document);
            require(actual.role().equals(role(document)),"Independent dependency role differs from actual approved lock edge");
            Map<String,Object> ref=retained.approval("installed-dependency-lock-"+rows.size(),bytes);sources.add(ref);var key=actual.key();
            rows.add(Json.obj("record_id",key.recordId(),"sha256",key.digest(),"authority",key.authority(),"approval_purpose",key.purpose(),
                    "scope_role",actual.role(),"source_identity",evidence.sourceIdentity(),"actual_lock_ref",ref));
        }
        sources.add(retained.metadata(MANIFEST,Json.obj("kind","ACTUAL_INSTALLED_DEPENDENCY_APPROVALS","authorization_sha256",Archive.sha256(auth),"approvals",rows)));
        return List.copyOf(sources);
    }

    private static String role(Map<String,Object> doc){return "DEPENDENCY_LOCK:"+doc.get("owner_module_id")+":"+doc.get("owner_module_version")+":"+doc.get("dependency_id");}
    private static String version(Graph graph){return R8TypedCore.text(R8TypedCore.record(graph.module().field("metadata")),"module_version");}

    private static void validateDocument(Map<String,Object> lock){
        Set<String> expected=Set.of("kind","owner_module_id","owner_module_version","semantic_version","dependency_id","dependency_kind","identity","content_ref","abi_profile","acquisition","aic_module","native_metadata_ref","profiles","native_declaration_refs");
        Set<String> required=new LinkedHashSet<>(expected);required.remove("native_declaration_refs");
        require(expected.containsAll(lock.keySet())&&lock.keySet().containsAll(required)&&"DependencyLock".equals(lock.get("kind")),"Malformed immutable original dependency lock");
        Map<String,Object> a=Json.object(lock.get("acquisition"));
        require(a.keySet().equals(Set.of("kind","content_ref","absolute_path","root_identity","file_identity","provider_identity"))
                &&Objects.equals(lock.get("content_ref"),a.get("content_ref")),"Immutable dependency lock must identify original acquisition, independent of the current run proof");
        if("FILE".equals(a.get("kind"))){Path path=Path.of(Json.text(a.get("absolute_path")));require(path.isAbsolute()&&path.equals(path.normalize())&&a.get("provider_identity")==null,"Original approved dependency path differs");}
        else require("REGISTERED_OS_SERVICE".equals(a.get("kind")),"Unknown approved dependency acquisition kind");
        ContentRef content=ContentRef.read(lock.get("content_ref"));require(content.present(),"Approved dependency content absent");
        Map<String,Object> identity=Json.object(lock.get("identity"));require(!identity.containsKey("dependency_lock_ref"),"Dependency lock contains its self-reference");
        ContentRef.read(identity.get("provenance_ref"));ContentRef.read(identity.get("license_ref"));
        Json.array(lock.get("profiles"));
    }

    /** Controller-side initial imports use explicit approved paths, not ambient dependency search. */
    static List<ContentRef> approvedInputReferences(R8LocalApprovalLedger ledger,byte[] authorization){
        Map<String,ContentRef> refs=new LinkedHashMap<>();
        for(var actual:ledger.dependencyApprovals(authorization)){
            Map<String,Object> document=Json.object(Json.parse(actual.approval().evidence().bytes()));validateDocument(document);
            collectInputs(document,refs);
        }
        return List.copyOf(refs.values());
    }
    private static void collectInputs(Map<String,Object> lock,Map<String,ContentRef> refs){
        Map<String,Object> a=Json.object(lock.get("acquisition")),identity=Json.object(lock.get("identity"));
        if("FILE".equals(a.get("kind"))){Map<String,Object> content=new LinkedHashMap<>(Json.object(lock.get("content_ref")));content.put("location",a.get("absolute_path"));add(refs,ContentRef.read(content));}
        add(refs,ContentRef.read(identity.get("provenance_ref")));add(refs,ContentRef.read(identity.get("license_ref")));
        if(lock.get("native_metadata_ref")!=null)add(refs,ContentRef.read(lock.get("native_metadata_ref")));
        for(Object pin:Json.array(lock.getOrDefault("native_declaration_refs",List.of())))add(refs,ContentRef.read(pin));
        // Target, ABI and authorization profiles already supplied by the admitted controller retain their own exact identities.
        Map<String,Object> target=Json.object(identity.get("target_profile_ref")),auth=Json.object(identity.get("authorization_ref"));
        for(Object raw:Json.array(lock.get("profiles"))){Map<String,Object> row=Json.object(raw),p=Json.object(row.get("profile"));String id=Json.text(p.get("id"));
            if(!p.equals(target)&&!p.equals(auth)&&!id.equals("DP09-ABI-"+target.get("id")))add(refs,ContentRef.read(row.get("content_ref")));
        }
    }
    private static void add(Map<String,ContentRef> refs,ContentRef reference){require(reference.present(),"Approved dependency file unavailable");ContentRef previous=refs.putIfAbsent(reference.artifactId(),reference);require(previous==null||previous.equals(reference),"Conflicting independently approved input reference");}

    R8Policy.ApprovalResolver approvals(){return (key,bytes,role)->{
        Approved actual=approved.get(role);require(actual!=null&&actual.key().equals(key)&&Arrays.equals(bytes,store.readVerified(authorization)),"Actual independent lock approval scope unavailable");
        return new R8Policy.ApprovalEvidence(store.readVerified(actual.retained()),authorization.sha256(),role,actual.sourceIdentity());
    };}

    R8ModuleResolver.AcquisitionAuthority acquisition(){return (actualGrant,selected)->{
        require(actualGrant==grant&&selected.originals()!=null,"Original dependency authority differs");
        ContentRef content=selected.acquisition().content(),prior=proofs.get(content.artifactId());require(prior!=null,"Actual initial dependency acquisition unavailable");
        // Static graph consumers share the same immutable, reobserved acquisition. Actual native link admission rechecks the original again.
        var previous=reobserved.get(content);if(previous!=null){store.verifyPresent(content);store.verifyPresent(previous.proof());return previous;}
        String op=Json.text(worker.launchPlan().get("operation_id"));ContentRef observation=store.putDependencyAcquisitionScope("dependency-reobserve-"+(next++),op,content,prior);
        var response=worker.request(R8GuardChannel.Command.OBSERVE,Json.obj("binding_ref",worker.scope().workerBinding().wire(),"operation_id",op,"observation_scope_ref",store.guardRef(observation).wire()),worker.deadline());
        ContentRef current=register(Ref.read(response.body().get("observation_ref")),true);Map<String,Object> data=store.readJson(current);
        require(store.guardRef(prior).wire().equals(data.get("initial_acquisition_ref")),"Actual dependency current observation source differs");
        var actual=actualAcquisition(content,current);reobserved.put(content,actual);return actual;
    };}

    private R8ModuleResolver.Acquisition actualAcquisition(ContentRef content,ContentRef proof){
        Map<String,Object> actual=store.readJson(proof);
        require("ACTUAL_GUARDED_SOURCE_ACQUISITION".equals(actual.get("kind"))&&"OBSERVED".equals(actual.get("state"))
                &&store.identity().wire().equals(actual.get("identity"))&&worker.scope().authorization().wire().equals(actual.get("authorization_ref"))
                &&worker.scope().workerBinding().wire().equals(actual.get("binding_ref"))&&store.guardRef(content).wire().equals(actual.get("source_ref"))
                &&content.sha256().equals(actual.get("sha256"))&&content.sizeBytes()==R8Budget.unsigned(actual.get("size_bytes")),"Actual independently observed original dependency acquisition differs");
        return new R8ModuleResolver.Acquisition(R8ModuleResolver.SourceKind.FILE,content,Path.of(Json.text(actual.get("absolute_path"))),Json.text(actual.get("root_identity")),Json.text(actual.get("file_identity")),null,proof);
    }

    R8SemanticDomains.Registrations registrations(Graph graph,Map<String,R8ModuleResolver.Module> acceptedModules,List<R8ModuleResolver.Registration> prior){
        List<R8ModuleResolver.Registration> result=new ArrayList<>(prior);
        for(var declaration:graph.dependencies().values()){
            String role="DEPENDENCY_LOCK:"+graph.moduleId()+":"+version(graph)+":"+declaration.id();Approved selection=approved.get(role);require(selection!=null,"Actual independently approved dependency missing: "+role);
            Map<String,Object> lock=selection.document(),body=R8ForeignBinding.wire(declaration.syntax()),identity=Json.object(body.get("identity"));
            ContentRef declaredLock=ContentRef.read(identity.get("dependency_lock_ref"));require(declaredLock.sha256().equals(selection.key().digest())&&declaredLock.sizeBytes()==selection.retained().sizeBytes(),"Declared dependency lock differs from independent approved bytes");
            Map<ContentRef,ContentRef> originals=new LinkedHashMap<>();originals.put(declaredLock,selection.retained());
            ContentRef declared=ContentRef.read(body.get("content_ref")),content=acquired(declared,originals),provenance=acquired(ContentRef.read(identity.get("provenance_ref")),originals),license=acquired(ContentRef.read(identity.get("license_ref")),originals);
            require("FILE".equals(Json.object(lock.get("acquisition")).get("kind")),"Actual separately registered OS provider authority unavailable");
            ContentRef initial=proofs.get(content.artifactId());require(initial!=null,"Actual dependency source acquisition receipt missing");
            var source=actualAcquisition(content,initial);var declaredAcquisition=Json.object(lock.get("acquisition"));
            require(source.path().toString().equals(declaredAcquisition.get("absolute_path"))&&source.fileIdentity().equals(declaredAcquisition.get("file_identity"))&&source.rootIdentity().equals(declaredAcquisition.get("root_identity")),"Actual dependency source differs from approved original file and root");
            R8ModuleResolver.Module module=null;ContentRef nativeMetadata=null;
            if("AIC_MODULE".equals(identity.get("kind"))){module=acceptedModules.get(Json.text(identity.get("module_id")));require(module!=null,"Actual independently accepted dependency module missing");}
            else{nativeMetadata=acquired(ContentRef.read(lock.get("native_metadata_ref")),originals);Set<ContentRef> refs=new LinkedHashSet<>();
                for(Object raw:Json.array(lock.getOrDefault("native_declaration_refs",List.of()))){ContentRef pin=ContentRef.read(raw);require(refs.add(pin),"Duplicate independently approved native declaration");acquired(pin,originals);}
                Set<ContentRef> actual=new LinkedHashSet<>();for(Object raw:Json.array(store.readJson(nativeMetadata).get("symbols")))actual.add(ContentRef.read(Json.object(raw).get("native_declaration_ref")));
                require(refs.equals(actual),"Actual native declaration population differs from immutable lock pins");}
            List<R8ModuleResolver.ProfileBinding> profiles=new ArrayList<>();for(Object raw:Json.array(lock.get("profiles"))){Map<String,Object> row=Json.object(raw),profile=Json.object(row.get("profile"));ContentRef reference=ContentRef.read(row.get("content_ref"));
                ContentRef actual=profileContent(profile,reference);originals.put(reference,actual);profiles.add(new R8ModuleResolver.ProfileBinding(profile,actual));}
            result.add(new R8ModuleResolver.Registration(graph,declaration.id(),selection.key(),selection.retained(),provenance,license,source,module,nativeMetadata,profiles,
                    new R8ModuleResolver.OriginalBindings(declaredLock,originals,lock)));
        }
        return new R8SemanticDomains.Registrations(result,List.of(),List.of(),List.of(),List.of());
    }

    private ContentRef acquired(ContentRef declared,Map<ContentRef,ContentRef> originals){
        ContentRef actual=inputs.get(declared.artifactId());require(actual!=null&&sameContent(declared,actual)&&proofs.containsKey(actual.artifactId()),"Approved dependency original input unavailable: "+declared.artifactId());
        store.verifyPresent(actual);actualAcquisition(actual,proofs.get(actual.artifactId()));originals.put(declared,actual);return actual;
    }
    private ContentRef profileContent(Map<String,Object> profile,ContentRef declared){
        require(profile.get("sha256").equals(declared.sha256()),"Exact approved profile descriptor digest differs from its original file");
        if(profile.get("id").equals(grant.authorizationId())){require(sameExtent(declared,authorization),"Original authorization profile differs");return authorization;}
        String selectedId=profile.get("id").equals(grant.target().id)?"target-profile":profile.get("id").equals("DP09-ABI-"+grant.target().id)?"native-target-abi":null;
        if(selectedId!=null){List<Ref> matches=providerSources.stream().filter(r->selectedId.equals(r.artifactId())).toList();require(matches.size()==1,"Actual exact selected target/ABI provider content unavailable");
            Ref reference=matches.get(0);require(declared.present()&&declared.sha256().equals(reference.sha256())&&declared.sizeBytes()==reference.sizeBytes(),"Approved profile differs from actual selected target/ABI provider content");return register(reference,true);}
        ContentRef input=inputs.get(declared.artifactId());if(input!=null){require(sameContent(declared,input),"Approved profile actual input identity differs");return input;}
        List<ContentRef> matches=store.references().stream().filter(ContentRef::present).filter(x->sameExtent(declared,x)).toList();
        require(matches.size()==1,"Actual approved profile content unavailable or ambiguous: "+profile.get("id"));return matches.get(0);
    }
    private static boolean sameContent(ContentRef original,ContentRef actual){return original.artifactId().equals(actual.artifactId())&&sameExtent(original,actual);}
    private static boolean sameExtent(ContentRef a,ContentRef b){return a.present()&&b.present()&&a.sha256().equals(b.sha256())&&a.sizeBytes()==b.sizeBytes();}

    void verifySelectedLock(ContentRef actual,List<R8ModuleResolver.Registration> all){
        store.verifyPresent(actual);LinkedHashSet<ContentRef> exact=new LinkedHashSet<>();for(var selected:all)exact.add(selected.originals()==null?selected.lock():selected.originals().declaredLock());
        if(exact.size()==1&&sameExtent(exact.iterator().next(),actual))return;
        Map<String,Object> registry=store.readJson(actual);require(registry.keySet().equals(Set.of("kind","locks"))&&"DependencyLockRegistry".equals(registry.get("kind")),"Selected dependency lock is not the exact complete edge registry");
        List<ContentRef> declared=Json.array(registry.get("locks")).stream().map(ContentRef::read).toList();require(declared.size()==exact.size()&&new LinkedHashSet<>(declared).equals(exact),"Selected dependency lock population differs from actual used independently approved edges");
    }
    private ContentRef register(Ref ref,boolean metadata){for(ContentRef prior:store.references())if(prior.artifactId().equals(ref.artifactId())){require(store.guardRef(prior).equals(ref),"Protected dependency reference conflict");store.verifyPresent(prior);return prior;}return store.registerGuarded(ref,metadata,null);}
    private static Ref source(Map<String,Object> provider,String id){List<Ref> matches=Json.array(provider.get("source_evidence_refs")).stream().map(Ref::read).filter(r->id.equals(r.artifactId())).toList();require(matches.size()==1,"Actual protected dependency approval source not found: "+id);return matches.get(0);}
    private static void require(boolean condition,String reason){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
