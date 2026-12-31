package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeCompilerMaterial.*;
import aic.R8NativeHelperPlans.FunctionEntry;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/** Construct actual compiler-side caller/adapter sources from the admitted runtime installation. */
final class R8InstalledPrivateSources {
    record Site(ContentRef provider,ContentRef resource,ContentRef effect,ContentRef guard,Adapter adapter){
        Site{for(Object item:List.of(provider,resource,effect,guard))Objects.requireNonNull(item);}
    }
    record Reaper(ContentRef provider,AdapterFrame frame,R8NativeActorReaperThunk.Provider runtime){
        Reaper{Objects.requireNonNull(provider);Objects.requireNonNull(frame);Objects.requireNonNull(runtime);}
    }
    /** Actual target-private frame emitters and adapter selections. No source JSON is accepted from the caller. */
    interface Installed {
        Frames frames();
        R8NativeModuleLifecycleLowering.Environment lifecycle();
        List<R8NativeCompilerPreflight.Outgoing> outgoing(R8LegalIR.Result legal);
        Site local(Expected expected,boolean selectedStartup);
        Site external(R8NativeExternalIncomingMaterial.Expected expected);
        Site importedActor(R8LegalIR.Operation operation,R8NativeExternalCallbacks.Candidate candidate);
        Reaper reaper(R8ModuleResolver.ResolvedGraph resolved);
    }
    private final R8EvidenceStore store;
    private final Installation installation;
    private final R8SemanticValidation.Accepted accepted;
    private final R8ServiceDomain services;
    private final Installed installed;
    private final Supplier<String> ids;
    private final R8SymbolJson.Checkpoint check;
    private final Set<R8GuardChannel.Ref> pinned;

    R8InstalledPrivateSources(R8EvidenceStore store,Installation installation,R8SemanticValidation.Accepted accepted,
                              R8ServiceDomain services,Installed actual,Supplier<String> ids,R8SymbolJson.Checkpoint check){
        this.store=Objects.requireNonNull(store);this.installation=Objects.requireNonNull(installation);this.accepted=Objects.requireNonNull(accepted);
        this.services=Objects.requireNonNull(services);installed=Objects.requireNonNull(actual);this.ids=Objects.requireNonNull(ids);this.check=Objects.requireNonNull(check);
        require(installation.grant().target()==accepted.graph().target()&&installation.resolved().resolution().modules().stream().anyMatch(m->m.graph()==accepted.graph()),"Actual installed private transport graph differs");
        store.requireGuardProviderProfile(installation.stack().providerProfile());
        pinned=Set.copyOf(Json.array(store.readJson(installation.stack().providerProfile()).get("source_evidence_refs")).stream().map(R8GuardChannel.Ref::read).toList());
        selectedProvider(installation.installedReceiptProvider());
    }

    Sources privateSources(R8LegalIR.Result legal,Map<String,FunctionEntry> entries,List<R8NativeExternalIncomingMaterial.Peer> peers){
        require(legal.graph()==accepted.graph(),"Actual native caller source differs from accepted legalization");
        Frames frames=Objects.requireNonNull(installed.frames());
        require(installation.installedReceiptProvider().equals(frames.installedProvider()),"Actual installed frame receipt provider differs");
        var expected=R8NativeCompilerMaterial.expected(accepted,legal,installation.resolved(),entries,services,check);
        String startup=startup(expected);
        Map<IncomingKey,TransportSource> incoming=new LinkedHashMap<>();
        for(Expected entry:expected.values()){
            check.check();IncomingKey key=entry.key();boolean selectedStartup=key.kind()==R8NativeCompilerPreflight.IncomingKind.STARTUP&&key.function().equals(startup);
            Site site=Objects.requireNonNull(installed.local(entry,selectedStartup));validate(site);
            require(switch(key.kind()){
                case STARTUP -> selectedStartup?site.adapter() instanceof StartupAdapter:site.adapter()==null;
                case NATIVE_EXPORT_WRAPPER -> site.adapter() instanceof ExportAdapter;
                case ACTOR_CALLBACK -> site.adapter() instanceof ActorAdapter;
                default -> site.adapter()==null;
            },"Actual installed adapter selection differs from native declaration");
            Map<String,Object> document=source(site,key.kind().name(),key.site(),accepted.typedRef(),entry.entry().ref());
            document.put("actual_guard_binding_ref",installation.guard().wire());
            if(entry.operation()!=null)document.put("actual_source",entry.operation().source().wire());
            if(entry.service()!=null)document.put("actual_service_binding_ref",entry.service().ref().wire());
            if(entry.lifecycle()!=null){document.put("actual_lifecycle_occurrence",entry.lifecycle().wire());document.put("actual_lifecycle_plan_ref",installation.resolved().initPlan().wire());}
            if(selectedStartup)document.put("intent_plan_ref",installation.intent().intentPlan().wire());
            if(site.adapter()!=null)frame(document,site.adapter().frame());
            if(site.adapter() instanceof ExportAdapter export){
                present(export.placement(),export.conversion(),export.failureContract());
                document.put("actual_native_placement_ref",export.placement().wire());document.put("native_conversion_ref",export.conversion().wire());document.put("native_failure_contract_ref",export.failureContract().wire());
            }
            incoming.put(key,transport(site,document));
        }
        Map<R8NativeExternalIncomingMaterial.Key,TransportSource> external=new LinkedHashMap<>();
        for(var entry:R8NativeExternalIncomingMaterial.expected(store,legal,installation.resolved(),entries,peers,check).values()){
            check.check();Site site=Objects.requireNonNull(installed.external(entry));validate(site);
            require(site.adapter()==null,"Owning external incoming callback cannot have a caller adapter");
            var key=entry.key();Map<String,Object> document=source(site,key.kind().name(),key.operation(),entry.peer().accepted().typedRef(),entry.target().ref());
            document.put("actual_source",entry.operation().source().wire());document.put("actual_import_id",key.importId());document.put("actual_dependency_resolution_ref",entry.dependency().evidence().wire());document.put("actual_resolved_graph_ref",installation.resolved().graphRef().wire());
            if(entry.service()!=null)document.put("actual_service_binding_ref",entry.service().ref().wire());
            external.put(key,transport(site,document));
        }
        boolean needReaper=startup!=null&&R8NativeActorReaperThunk.required(installation.resolved());
        ReaperSource reaper=null;
        if(needReaper){
            Reaper actual=Objects.requireNonNull(installed.reaper(installation.resolved()));selectedProvider(actual.provider());
            Map<String,Object> doc=new LinkedHashMap<>(Json.obj("kind","NATIVE_RUNTIME_REAPER_SOURCE","state","COMPILE_PLAN","installed_provider_ref",actual.provider().wire(),"resolved_graph_ref",installation.resolved().graphRef().wire(),"runtime_profile_ref",installation.runtime().wire(),"actual_guard_binding_ref",installation.guard().wire(),"runtime_start","NOT_RUN"));
            frame(doc,actual.frame());reaper=new ReaperSource(actual.provider(),retain(doc),actual.frame(),actual.runtime());
        }
        return new Sources(frames,installed.outgoing(legal),incoming,installed.lifecycle(),reaper,peers,external);
    }

    ExternalSources externalSources(R8LegalIR.Result legal,Map<String,R8NativeExternalCallbacks.Population> callbacks){
        require(legal.graph()==accepted.graph(),"Actual native callback caller source differs");
        Map<ExternalActorKey,ExternalActorSource> actors=new LinkedHashMap<>();
        for(var operation:legal.operations()){
            check.check();var population=callbacks.get(operation.id());if(population==null)continue;
            var source=R8NativeExternalIncomingMaterial.source(new R8NativeExternalIncomingMaterial.Peer(accepted,legal,services),operation);
            require(source!=null,"Actual linked callback operation is absent from legalized caller");
            var verified=R8NativeExternalCallbacks.verify(store,installation.resolved(),accepted,operation,source.kind(),source.signature(),population,check);
            if(source.kind()!=R8NativeCompilerPreflight.IncomingKind.ACTOR_CALLBACK)continue;
            for(var candidate:verified.values()){
                Site site=Objects.requireNonNull(installed.importedActor(operation,candidate));validate(site);
                require(site.adapter() instanceof ActorAdapter,"Actual imported actor requires its installed caller-native thunk");ActorAdapter adapter=(ActorAdapter)site.adapter();
                Map<String,Object> doc=new LinkedHashMap<>(Json.obj("kind","NATIVE_IMPORTED_ACTOR_SOURCE","state","COMPILE_PLAN","installed_provider_ref",site.provider().wire(),"actual_source_operation",operation.source().wire(),"actual_import_id",candidate.importId(),"actual_dependency_resolution_ref",candidate.resolution().wire(),"actual_linkage_ref",candidate.actualLinkage().wire(),"function_entry_ref",candidate.call().entry().ref().wire(),"runtime_profile_ref",installation.runtime().wire(),"actual_guard_binding_ref",installation.guard().wire(),"runtime_start","NOT_RUN"));
                frame(doc,adapter.frame());actors.put(new ExternalActorKey(operation.id(),candidate.importId()),new ExternalActorSource(site.provider(),retain(doc),adapter));
            }
        }
        return new ExternalSources(callbacks,actors);
    }

    private String startup(Map<IncomingKey,Expected> expected){
        if(installation.intent().emittedKind()!=R8Product.ArtifactKind.EXE||installation.resolved().resolution().root().graph()!=accepted.graph())return null;
        List<String> declared=expected.keySet().stream().filter(k->k.kind()==R8NativeCompilerPreflight.IncomingKind.STARTUP).map(IncomingKey::function).toList();
        if(installation.entry()!=null){require(declared.contains(installation.entry().functionId()),"Actual selected startup not declared");return installation.entry().functionId();}
        require(declared.size()==1,"Actual executable startup requires one declared or explicitly selected entry");return declared.get(0);
    }
    private Map<String,Object> source(Site site,String kind,String id,ContentRef typed,ContentRef entry){
        present(typed,entry);
        return new LinkedHashMap<>(Json.obj("kind","NATIVE_INSTALLED_PRIVATE_TRANSPORT_SOURCE","state","COMPILE_PLAN","installed_provider_ref",site.provider().wire(),"typed_ir_ref",typed.wire(),"source_kind",kind,"site_id",id,"function_entry_ref",entry.wire(),"resource_ref",site.resource().wire(),"effect_ref",site.effect().wire(),"guard_ref",site.guard().wire(),"runtime_profile_ref",installation.runtime().wire(),"runtime_admission","NOT_RUN"));
    }
    private void frame(Map<String,Object> doc,AdapterFrame frame){present(frame.physicalSignature(),frame.cleanup(),frame.continuation());doc.put("physical_signature_ref",frame.physicalSignature().wire());doc.put("cleanup_ref",frame.cleanup().wire());doc.put("continuation_ref",frame.continuation().wire());doc.put("frame_pointer_required",frame.framePointer());}
    private TransportSource transport(Site site,Map<String,Object> document){return new TransportSource(site.provider(),retain(document),site.resource(),site.effect(),site.guard(),site.adapter());}
    private ContentRef retain(Map<String,Object> document){check.check();return store.putBytes(ids.get(),"application/json",Json.canonicalBytes(document,installation.grant().profile().cap("per_file_bytes"),Math.toIntExact(installation.grant().profile().cap("parse_depth")),check::check));}
    private void selectedProvider(ContentRef source){present(source);require(pinned.contains(store.guardRef(source)),"Actual selected private transport provider outside installed guard source population");}
    private void validate(Site site){selectedProvider(site.provider());present(site.resource(),site.effect(),site.guard());}
    private void present(ContentRef... refs){for(ContentRef ref:refs){check.check();store.verifyPresent(ref);}}
    private static void require(boolean value,String detail){if(!value)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
