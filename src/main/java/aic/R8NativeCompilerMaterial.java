package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeCompilerPreflight.IncomingKind;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeFunctionTransport.Candidate;
import aic.R8NativeFunctionTransport.PreparedCall;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.Compiled;
import aic.R8NativeHelperPlans.FunctionCall;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeProtectedCalls.*;
import aic.R8NativeSelector.Admission;
import aic.R8Product.ArtifactKind;
import aic.R8TypedCore.*;
import aic.R8SymbolCodec.RecordValue;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Supplier;

/** Product-owned normal D09/12/15 compiler registration from actual guarded target/source installation. */
final class R8NativeCompilerMaterial implements R8NativeProtectedCalls.Material {
    record RootSource(ContentRef installedProvider,ContentRef loaderContract,R8NativeSectionProducer.SymbolSpec resolver,
                      R8NativeSymbolAddress.Binding tlsIndex,long liveMask,R8NativeRuntimeRoot.Authority authority){
        RootSource{Objects.requireNonNull(installedProvider);Objects.requireNonNull(loaderContract);Objects.requireNonNull(authority);require(liveMask!=0,"Actual native root live mask unavailable");}
    }
    record EntryChoice(String functionId,ContentRef actualSelection){EntryChoice{Objects.requireNonNull(functionId);Objects.requireNonNull(actualSelection);}}
    record Installation(R8Policy.Grant grant,ContentRef authorization,ContentRef guard,ContentRef target,ContentRef abi,
                        Map<String,Object> abiProfile,ContentRef runtime,R8NativeStackProfilePublisher.Source stack,
                        RootSource root,ContentRef installedReceiptProvider,R8NativeCompilation.Intent intent,R8ModuleResolver.ResolvedGraph resolved,EntryChoice entry){
        Installation{for(Object p:List.of(grant,authorization,guard,target,abi,runtime,stack,root,installedReceiptProvider,intent,resolved))Objects.requireNonNull(p);abiProfile=Map.copyOf(abiProfile);}
    }
    record IncomingKey(IncomingKind kind,String site,String function){IncomingKey{Objects.requireNonNull(kind);Objects.requireNonNull(site);Objects.requireNonNull(function);}}
    record AdapterFrame(ContentRef physicalSignature,ContentRef cleanup,ContentRef continuation,boolean framePointer){
        AdapterFrame{for(ContentRef p:List.of(physicalSignature,cleanup,continuation))Objects.requireNonNull(p);}
    }
    sealed interface Adapter permits StartupAdapter,ExportAdapter,ActorAdapter {AdapterFrame frame();}
    record StartupAdapter(AdapterFrame frame,boolean environmentDeclared,R8NativeStartupEntry.Provider runtime)implements Adapter{StartupAdapter{Objects.requireNonNull(frame);Objects.requireNonNull(runtime);}}
    record ActorAdapter(AdapterFrame frame,R8NativeActorWorkerThunk.Provider runtime)implements Adapter{ActorAdapter{Objects.requireNonNull(frame);Objects.requireNonNull(runtime);}}
    record ExportAdapter(AdapterFrame frame,ContentRef conversion,ContentRef placement,ContentRef failureContract,R8AbiClassifier.Plan abi,
                         List<R8AbiLayout.Plan> inputConversions,R8AbiLayout.Plan resultConversion,List<R8NativePublicWrapper.ResultCase> resultCases,
                         R8NativePublicWrapper.CursorBinding cursor,R8NativePublicWrapper.Provider runtime)implements Adapter{
        ExportAdapter{for(Object p:List.of(frame,conversion,placement,failureContract,abi,runtime))Objects.requireNonNull(p);inputConversions=List.copyOf(inputConversions);resultCases=List.copyOf(resultCases);}
    }
    record TransportSource(ContentRef installedProvider,ContentRef actualTransport,ContentRef resource,ContentRef effect,ContentRef guard,Adapter adapter){
        TransportSource{for(ContentRef p:List.of(installedProvider,actualTransport,resource,effect,guard))Objects.requireNonNull(p);}
    }
    record ReaperSource(ContentRef installedProvider,ContentRef actualTransport,AdapterFrame frame,R8NativeActorReaperThunk.Provider runtime){
        ReaperSource{for(Object p:List.of(installedProvider,actualTransport,frame,runtime))Objects.requireNonNull(p);}
    }
    record ExternalActorKey(String operation,String importId){ExternalActorKey{Objects.requireNonNull(operation);Objects.requireNonNull(importId);}}
    record ExternalActorSource(ContentRef installedProvider,ContentRef actualTransport,ActorAdapter adapter){ExternalActorSource{for(Object p:List.of(installedProvider,actualTransport,adapter))Objects.requireNonNull(p);}}
    /** Actual installed target native frame/evidence producers. Compile registration is owned here; physical proof remains with these providers. */
    interface Frames {
        ContentRef installedProvider();
        ReceiptMaterial receipts();
        void registerReceiptEndpoint(R8NativePrivateReceiptStartup actual,ContentRef compileRegistration);
        void registerOwningExternalCallback(FunctionCall actual,ContentRef owningCompileRegistration);
        void registerOwningExternalSemanticCall(FunctionCall actual,ContentRef owningCompileRegistration);
        void registerOwningExternalLifecycle(FunctionCall actual,ContentRef owningCompileRegistration);
        /** Fixed frame storage kinds installed for this entry. The product reads the live caller receipt itself. */
        Map<R8NativePrivateReceipts.Role,R8NativePrivateReceipts.EntryRegion> entryRegions(FunctionEntry entry);
        Calling call(R8WordBuilder b,NativeContext caller,Root root,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,Admission admission,Label refused);
        HelperEntering helperEntry(R8WordBuilder b,NativeContext received,Root root,R8LegalIR.Operation operation,Compiled plan,Label refused);
        HelperCalling helperCall(R8WordBuilder b,NativeContext caller,Root root,R8LegalIR.Operation operation,Compiled plan,Label refused);
        Reg observeHelper(R8WordBuilder b,NativeContext caller,R8LegalIR.Operation operation,Compiled plan,HelperCalling actual,Reg status,Label unavailable);
        Reg releaseHelper(R8WordBuilder b,NativeContext caller,R8LegalIR.Operation operation,Compiled plan,HelperCalling actual,Reg observation,Label unavailable);
    }
    record Sources(Frames frames,List<R8NativeCompilerPreflight.Outgoing> outgoing,Map<IncomingKey,TransportSource> incoming,
                   R8NativeModuleLifecycleLowering.Environment lifecycle,ReaperSource reaper,List<R8NativeExternalIncomingMaterial.Peer> peers,Map<R8NativeExternalIncomingMaterial.Key,TransportSource> incomingExternal){
        Sources{Objects.requireNonNull(frames);Objects.requireNonNull(lifecycle);outgoing=List.copyOf(outgoing);incoming=Map.copyOf(incoming);peers=List.copyOf(peers);incomingExternal=Map.copyOf(incomingExternal);}
    }
    record ExternalSources(Map<String,R8NativeExternalCallbacks.Population> callbacks,Map<ExternalActorKey,ExternalActorSource> actorSources){
        ExternalSources{callbacks=Map.copyOf(callbacks);actorSources=Map.copyOf(actorSources);}
    }
    record OwningCallback(Graph caller,R8LegalIR.Operation operation,String importId,R8NativePlanProducer.Call plan,ContentRef registration){}
    record Expected(IncomingKey key,FunctionEntry entry,R8LegalIR.Operation operation,R8ModuleLifecycle.Entry lifecycle,Decl export,R8ServiceDomain.Binding service){}
    private record Registered(Expected expected,TransportSource source,R8NativeCompilerPreflight.Incoming incoming){}
    private final Installation installation;private final R8NativeCompilerPreflight preflight;private final R8NativeCompilerPreflight.Context context;private final R8NativePlanProducer producer;
    private final Sources sources;private final Map<String,FunctionEntry> entries;private final Map<IncomingKey,Registered> incoming;private final R8NativeRuntimeRoot.Endpoint endpoint;private final Supplier<String> ids;
    private final List<R8NativeCompilerPreflight.ExternalIncoming> incomingExternal;private final Map<R8LegalIR.Operation,Map<String,R8NativeExternalCallbacks.Candidate>> externalCallbacks=new IdentityHashMap<>();private ExternalSources externalSources;private Map<String,FunctionCall> externalLifecycle;private Map<FunctionCall,R8NativePrivateLinkage.Pair> privateLinks;
    private final Set<R8GuardChannel.Ref> pinned;private final boolean primary;private final EntryChoice selectedEntry;private R8NativePrivateReceiptStartup receiptStartup;private R8NativeStartupEntry.Selection startup;

    /** Product owns the single registry before legalization and every helper/function entry uses its exact retained identity. */
    static R8NativePlanProducer producer(R8EvidenceStore store,R8SemanticValidation.Accepted accepted,R8NativeSectionProducer sections,R8Budget.Profile budget,ContentRef resourceProfile,Installation actual,String prefix,R8SymbolJson.Checkpoint check){
        check.check();require(actual.grant().target()==accepted.graph().target()&&actual.grant().profile()==budget,"Actual target compiler installation/budget differs");
        for(ContentRef ref:List.of(resourceProfile,actual.authorization(),actual.guard(),actual.target(),actual.abi(),actual.runtime(),accepted.typedRef(),accepted.reportRef()))store.verifyPresent(ref);
        require(actual.authorization().sha256().equals(actual.grant().authorizationDigest())&&store.identity().taskId().equals(actual.grant().taskId())&&store.identity().revision()==actual.grant().revision(),"Actual initial compiler authorization identity differs");store.requireGuardedAdmission(actual.guard(),actual.authorization(),resourceProfile);
        store.requireGuardProviderProfile(actual.stack().providerProfile());Set<R8GuardChannel.Ref> pinned=pin(store,actual.stack().providerProfile());verifyPinned(store,pinned,actual.root().installedProvider());verifyPinned(store,pinned,actual.root().loaderContract());verifyPinned(store,pinned,actual.installedReceiptProvider());
        Map<String,Object> root=store.readJson(actual.root().installedProvider());same(root,"target_id",accepted.graph().target().id);same(root,"abi_profile_sha256",actual.abi().sha256());same(root,"runtime_profile_sha256",actual.runtime().sha256());same(root,"loader_contract_sha256",actual.root().loaderContract().sha256());same(root,"runtime_context_bytes","112");same(root,"live_mask",Long.toUnsignedString(actual.root().liveMask()));var resolver=actual.root().resolver();same(root,"resolver_native_name",resolver==null?null:resolver.name());
        if(resolver!=null){for(ContentRef ref:List.of(resolver.source(),resolver.signature(),resolver.dependency()))store.verifyPresent(ref);same(root,"resolver_signature_sha256",resolver.signature().sha256());same(root,"resolver_dependency_sha256",resolver.dependency().sha256());}
        if(actual.root().tlsIndex()!=null){store.verifyPresent(actual.root().tlsIndex().evidence());require(resolver!=null&&actual.root().tlsIndex().parents().stream().anyMatch(p->p.sha256().equals(resolver.source().sha256()))&&actual.root().tlsIndex().parents().stream().anyMatch(p->p.sha256().equals(actual.root().loaderContract().sha256())),"Actual module TLS index address is not bound to the installed loader/dependency");}
        Map<String,Object> receipt=store.readJson(actual.installedReceiptProvider());same(receipt,"target_id",accepted.graph().target().id);same(receipt,"runtime_profile_sha256",actual.runtime().sha256());same(receipt,"installed_root_provider_sha256",actual.root().installedProvider().sha256());same(receipt,"adopted_private_receipt_sha256",Archive.sha256(R8Product.current().asset("DP15_PrivateCallReceiptSupplement.json")));
        require(actual.resolved().resolution().modules().stream().anyMatch(m->m.graph()==accepted.graph())&&actual.intent().readyForAuthorization(),"Actual admitted resolved compilation graph/intent differs");
        return new R8NativePlanProducer(store,accepted,sections,budget,actual.abiProfile(),actual.abi(),actual.runtime(),actual.resolved(),actual.intent().emittedKind()==ArtifactKind.EXE,prefix,check);
    }
    static R8NativeCompilerMaterial bind(R8EvidenceStore store,R8SemanticValidation.Accepted accepted,R8LegalIR.Result legal,R8ServiceDomain services,
                                         R8NativeSectionProducer sections,R8NativePlanProducer producer,Map<String,FunctionEntry> actual,
                                         ContentRef resource,ContentRef resourceLedger,Installation installation,Sources sources,String prefix,Supplier<String> ids,R8SymbolJson.Checkpoint check){
        return new R8NativeCompilerMaterial(store,accepted,legal,services,sections,producer,actual,resource,resourceLedger,installation,sources,prefix,ids,check);
    }
    private R8NativeCompilerMaterial(R8EvidenceStore store,R8SemanticValidation.Accepted accepted,R8LegalIR.Result legal,R8ServiceDomain services,
                                     R8NativeSectionProducer sections,R8NativePlanProducer producer,Map<String,FunctionEntry> actual,ContentRef resource,ContentRef resourceLedger,
                                     Installation installation,Sources sources,String prefix,Supplier<String> ids,R8SymbolJson.Checkpoint check){
        this.installation=installation;this.sources=sources;this.producer=producer;this.entries=Map.copyOf(actual);this.ids=ids;
        require(legal.graph()==accepted.graph()&&actual.keySet().equals(accepted.graph().functions().keySet())&&producer.sections()==sections&&producer.runtimeProfile().equals(installation.runtime())&&sources.frames().installedProvider().equals(installation.installedReceiptProvider()),"Actual compiler material and runtime provider source differ");
        context=new R8NativeCompilerPreflight.Context(store,installation.grant(),accepted,legal,installation.authorization(),installation.guard(),resource,resourceLedger,installation.target(),installation.abi(),installation.abiProfile(),installation.runtime(),sections,prefix+"-preflight",check);
        pinned=pin(store,installation.stack().providerProfile());primary=installation.resolved().resolution().root().graph()==accepted.graph();selectedEntry=selectStartupChoice();
        var stack=R8NativeStackProfilePublisher.publish(context,installation.stack(),prefix+"-actual-stack");Map<IncomingKey,Expected> expected=expected(context.accepted(),context.legal(),installation.resolved(),entries,services,context.checkpoint());require(sources.incoming().keySet().equals(expected.keySet()),"Actual native incoming transport source population differs from accepted module/callback declarations");
        Map<IncomingKey,Registered> registered=new LinkedHashMap<>();for(Expected entry:expected.values()){check.check();Registered selected=register(entry,Objects.requireNonNull(sources.incoming().get(entry.key())));registered.put(entry.key(),selected);}incoming=Map.copyOf(registered);
        incomingExternal=R8NativeExternalIncomingMaterial.build(context,installation.resolved(),entries,sources.peers(),sources.incomingExternal(),pinned,ids);
        preflight=new R8NativeCompilerPreflight(context,stack.input(),stack.authority(),sources.outgoing(),installation.resolved(),List.of(),List.of(),registered.values().stream().map(Registered::incoming).toList(),incomingExternal);
        boolean needsReaper=primary&&installation.intent().emittedKind()==ArtifactKind.EXE&&R8NativeActorReaperThunk.required(installation.resolved());require((sources.reaper()!=null)==needsReaper,"Actual sole runtime reaper installation differs from complete executable graph");
        String rootId="native-runtime-root-"+digest(legal.graph().target().id+"/"+legal.graph().moduleId());ContentRef rootPlan=retain("runtime-root-registration",Json.obj("kind","NATIVE_RUNTIME_ROOT_TLS_COMPILE_PLAN","state","COMPILE_PLAN","module_id",legal.graph().moduleId(),"target_profile",legal.target(),"abi_profile",installation.abiProfile(),"runtime_profile_ref",installation.runtime().wire(),"installed_root_provider_ref",installation.root().installedProvider().wire(),"loader_contract_ref",installation.root().loaderContract().wire(),"runtime_interface_sha256",Archive.sha256(R8Product.current().asset("DP15_RuntimeInterface.jsonl")),"runtime_context_bytes","112","actual_worker_tls_lookup","NOT_RUN"));
        var root=installation.root();endpoint=R8NativeRuntimeRoot.register(store,sections,legal.graph().target(),legal.graph().moduleId(),rootId,rootPlan,installation.runtime(),root.loaderContract(),root.resolver(),root.tlsIndex(),installation.grant().profile(),prefix+"-root",root.liveMask(),check);
    }
    R8NativeProtectedCalls calls(){return new R8NativeProtectedCalls(producer,endpoint,installation.root().authority(),this,ids,context.checkpoint());}
    void bindExternalSources(R8ServiceDomain services,ExternalSources actual,Map<String,FunctionCall> lifecycle,Map<FunctionCall,R8NativePrivateLinkage.Pair> links){require(externalSources==null,"Actual resolved external transport bound more than once");externalSources=Objects.requireNonNull(actual);externalLifecycle=Map.copyOf(lifecycle);privateLinks=Map.copyOf(links);prepareExternalCallbacks(services);preflight.closeExternalRegistration();}
    @Override public R8NativePrivateLinkage.Pair externalPrivateLink(FunctionCall call){return privateLinks.get(call);}
    private static Set<R8GuardChannel.Ref> pin(R8EvidenceStore store,ContentRef profile){store.requireGuardProviderProfile(profile);return Set.copyOf(Json.array(store.readJson(profile).get("source_evidence_refs")).stream().map(R8GuardChannel.Ref::read).toList());}
    private static void verifyPinned(R8EvidenceStore store,Set<R8GuardChannel.Ref> pinned,ContentRef ref){store.verifyPresent(ref);require(pinned.contains(store.guardRef(ref)),"Native runtime transport source is outside the actual guarded installed provider population");}
    private EntryChoice selectStartupChoice(){
        if(!primary||installation.intent().emittedKind()!=ArtifactKind.EXE)return null;EntryChoice choice=installation.entry();List<String> declared=entrypoints();
        if(choice==null){require(declared.size()==1&&entries.containsKey(declared.get(0)),"Actual requested executable has no unique declared or explicitly selected entrypoint");String function=declared.get(0);ContentRef selection=retain("sole-entrypoint-selection",Json.obj("kind","NATIVE_EXECUTABLE_ENTRY_SELECTION","state","COMPILE_PLAN","basis","SOLE_DECLARED_ENTRYPOINT","intent_plan_ref",installation.intent().intentPlan().wire(),"request_envelope_ref",installation.intent().requestEnvelope().wire(),"resolved_graph_ref",installation.resolved().graphRef().wire(),"authorization_ref",installation.authorization().wire(),"function_id",function,"function_entry_ref",entries.get(function).ref().wire()));return new EntryChoice(function,selection);}
        context.store().verifyPresent(choice.actualSelection());Map<String,Object> proof=context.store().readJson(choice.actualSelection());require("NATIVE_EXECUTABLE_ENTRY_SELECTION".equals(proof.get("kind"))&&installation.intent().intentPlan().wire().equals(proof.get("intent_plan_ref"))&&installation.intent().requestEnvelope().wire().equals(proof.get("request_envelope_ref"))&&installation.resolved().graphRef().wire().equals(proof.get("resolved_graph_ref"))&&installation.authorization().wire().equals(proof.get("authorization_ref"))&&choice.functionId().equals(proof.get("function_id"))&&entries.containsKey(choice.functionId())&&declared.contains(choice.functionId()),"Actual selected executable source differs from owner-admitted entrypoint");return choice;
    }
    private List<String> entrypoints(){return R8TypedCore.seq(context.legal().graph().module().field("entrypoints")).stream().map(value->R8TypedCore.text(R8TypedCore.record(value),"id")).toList();}
    private void prepareExternalCallbacks(R8ServiceDomain services){
        var caller=new R8NativeExternalIncomingMaterial.Peer(context.accepted(),context.legal(),services);Set<String> expected=new HashSet<>();Set<ExternalActorKey> actors=new HashSet<>();
        for(var operation:context.legal().operations()){
            context.checkpoint().check();var source=R8NativeExternalIncomingMaterial.source(caller,operation);if(source==null)continue;var imported=R8NativeExternalCallbacks.expected(installation.resolved(),context.legal().graph(),source.signature(),context.checkpoint());if(imported.isEmpty())continue;
            expected.add(operation.id());Map<String,R8NativeExternalCallbacks.Candidate> verified=R8NativeExternalCallbacks.verify(context.store(),installation.resolved(),context.accepted(),operation,source.kind(),source.signature(),externalSources.callbacks().get(operation.id()),context.checkpoint());externalCallbacks.put(operation,verified);if(source.kind()==IncomingKind.ACTOR_CALLBACK)for(String id:verified.keySet())actors.add(new ExternalActorKey(operation.id(),id));
        }
        require(externalSources.callbacks().keySet().equals(expected)&&externalSources.actorSources().keySet().equals(actors),"Actual complete imported callback/actor thunk source population differs from resolved D10 calls");
    }
    static Map<IncomingKey,Expected> expected(R8SemanticValidation.Accepted accepted,R8LegalIR.Result legal,R8ModuleResolver.ResolvedGraph resolved,Map<String,FunctionEntry> entries,R8ServiceDomain services,R8SymbolJson.Checkpoint check){
        var graph=legal.graph();require(graph==accepted.graph(),"Actual incoming legalization belongs to another accepted graph");Map<IncomingKey,Expected> selected=new LinkedHashMap<>();
        for(Decl export:graph.exports().values()){var symbol=R8TypedCore.record(export.syntax().field("symbol"));if(R8TypedCore.text(symbol,"kind").equals("FUNCTION"))addExpected(selected,entries,IncomingKind.NATIVE_EXPORT_WRAPPER,export.id(),R8TypedCore.text(symbol,"id"),null,null,export,null);}
        for(var row:R8TypedCore.seq(graph.module().field("entrypoints"))){String id=R8TypedCore.text(R8TypedCore.record(row),"id");addExpected(selected,entries,IncomingKind.STARTUP,id,id,null,null,null,null);}
        for(var list:List.of(resolved.lifecycle().init(),resolved.lifecycle().fini()))for(var e:list)if(e.module().graph()==graph)addExpected(selected,entries,e.phase()==R8ModuleLifecycle.Phase.INIT?IncomingKind.INITIALIZER:IncomingKind.FINALIZER,e.occurrenceId(),e.function().id(),null,e,null,null);
        for(R8LegalIR.Operation operation:legal.operations()){
            check.check();if(operation.node()==null)continue;String service=R8ServiceRegistry.selected(operation.node()),signature;IncomingKind kind;R8ServiceDomain.Binding binding=null;
            if("thread.spawn".equals(service)||"task.spawn".equals(service)||"once.run".equals(service)){
                binding=services.binding(accepted,operation.source().function(),operation.node().id());require(service.equals(binding.serviceId())&&!binding.argumentTypes().isEmpty()&&binding.argumentTypes().get(0).kind()==TypeKind.FUNCTION_REF,"Actual callback operand signature unavailable");signature=binding.argumentTypes().get(0).field("signature");kind="once.run".equals(service)?IncomingKind.ONCE_CALLBACK:IncomingKind.ACTOR_CALLBACK;
            }else if(operation.opcode().equals("cleanup.register")){var raw=R8SymbolCodec.content(operation.node().attributes().field("signature"));signature=raw instanceof RecordValue ref?R8TypedCore.text(ref,"id"):R8TypedCore.text(raw);kind=IncomingKind.CLEANUP_CALLBACK;}
            else continue;
            require(graph.signatures().containsKey(signature),"Actual typed callback signature absent");List<FunctionEntry> targets=entries.values().stream().filter(e->e.function().signature().id().equals(signature)).sorted(Comparator.comparing(e->e.function().id())).toList();
            require(!targets.isEmpty()||!R8NativeExternalCallbacks.expected(resolved,graph,graph.signatures().get(signature),check).isEmpty(),"Actual local or imported callback function population unavailable: "+operation.id());for(FunctionEntry entry:targets)addExpected(selected,entries,kind,operation.id(),entry.function().id(),operation,null,null,binding);
        }
        return selected;
    }
    private static void addExpected(Map<IncomingKey,Expected> selected,Map<String,FunctionEntry> entries,IncomingKind kind,String site,String function,R8LegalIR.Operation op,R8ModuleLifecycle.Entry lifecycle,Decl export,R8ServiceDomain.Binding service){
        IncomingKey key=new IncomingKey(kind,site,function);FunctionEntry entry=Objects.requireNonNull(entries.get(function),"Actual accepted incoming function entry missing");require(selected.putIfAbsent(key,new Expected(key,entry,op,lifecycle,export,service))==null,"Duplicate exact native incoming source occurrence");
    }
    private Registered register(Expected entry,TransportSource source){
        verifyPinned(context.store(),pinned,source.installedProvider());for(ContentRef ref:List.of(source.actualTransport(),source.resource(),source.effect(),source.guard(),entry.entry().ref()))context.store().verifyPresent(ref);
        IncomingKey key=entry.key();boolean selectedStartup=key.kind()==IncomingKind.STARTUP&&selectedEntry!=null&&selectedEntry.functionId().equals(key.function());
        require(switch(key.kind()){case STARTUP->selectedStartup?source.adapter() instanceof StartupAdapter:source.adapter()==null;case NATIVE_EXPORT_WRAPPER->source.adapter() instanceof ExportAdapter;case ACTOR_CALLBACK->source.adapter() instanceof ActorAdapter;default->source.adapter()==null;},"Actual incoming native adapter material differs from selected source "+key);
        Map<String,Object> actual=context.store().readJson(source.actualTransport());same(actual,"state","COMPILE_PLAN");same(actual,"installed_provider_ref",source.installedProvider().wire());same(actual,"typed_ir_ref",context.accepted().typedRef().wire());same(actual,"source_kind",key.kind().name());same(actual,"site_id",key.site());same(actual,"function_entry_ref",entry.entry().ref().wire());same(actual,"resource_ref",source.resource().wire());same(actual,"effect_ref",source.effect().wire());same(actual,"guard_ref",source.guard().wire());same(actual,"actual_guard_binding_ref",context.guard().wire());same(actual,"runtime_profile_ref",installation.runtime().wire());
        if(entry.service()!=null){context.store().verifyPresent(entry.service().ref());same(actual,"actual_service_binding_ref",entry.service().ref().wire());}
        if(entry.lifecycle()!=null){same(actual,"actual_lifecycle_occurrence",entry.lifecycle().wire());same(actual,"actual_lifecycle_plan_ref",installation.resolved().initPlan().wire());}
        if(entry.operation()!=null)same(actual,"actual_source",entry.operation().source().wire());
        if(source.adapter()!=null){AdapterFrame frame=source.adapter().frame();for(ContentRef ref:List.of(frame.physicalSignature(),frame.cleanup(),frame.continuation()))context.store().verifyPresent(ref);same(actual,"physical_signature_ref",frame.physicalSignature().wire());same(actual,"cleanup_ref",frame.cleanup().wire());same(actual,"continuation_ref",frame.continuation().wire());same(actual,"frame_pointer_required",frame.framePointer());}
        if(selectedStartup)same(actual,"intent_plan_ref",installation.intent().intentPlan().wire());
        ContentRef transport=retain("incoming-transport-binding",Json.obj("kind","NATIVE_REGISTERED_INCOMING_TRANSPORT_PLAN","state","COMPILE_PLAN","source_kind",key.kind().name(),"site_id",key.site(),"function_id",key.function(),"typed_ir_ref",context.accepted().typedRef().wire(),"function_entry_ref",entry.entry().ref().wire(),"actual_native_transport_source_ref",source.actualTransport().wire(),"installed_provider_ref",source.installedProvider().wire(),"actual_guard_binding_ref",context.guard().wire(),"actual_resource_profile_ref",context.resourceProfile().wire(),"actual_resource_ledger_ref",context.resourceLedger().wire(),"resource_ref",source.resource().wire(),"effect_ref",source.effect().wire(),"guard_ref",source.guard().wire(),"runtime_profile_ref",installation.runtime().wire(),"runtime_admission","NOT_RUN"));
        Map<String,Object> proof=new LinkedHashMap<>(Json.obj("schema","AIC.NativeRegisteredIncoming/1","state","COMPILE_PLAN","kind",key.kind().name(),"site_id",key.site(),"function_id",key.function(),"typed_ir_ref",context.accepted().typedRef().wire(),"function_entry_ref",entry.entry().ref().wire(),"signature_sha256",R8ForeignBinding.signatureHash(entry.entry().function().signature(),context.checkpoint()),"actual_transport_binding_ref",transport.wire(),"resource_ref",source.resource().wire(),"effect_ref",source.effect().wire(),"guard_ref",source.guard().wire()));
        if(entry.operation()!=null)proof.put("actual_source",entry.operation().source().wire());if(entry.service()!=null)proof.put("actual_service_binding_ref",entry.service().ref().wire());if(entry.lifecycle()!=null){proof.put("actual_lifecycle_occurrence",entry.lifecycle().wire());proof.put("actual_lifecycle_plan_ref",installation.resolved().initPlan().wire());}if(entry.export()!=null)proof.put("actual_export_declaration",R8ForeignBinding.wire(entry.export().syntax()));if(selectedStartup)proof.put("actual_entry_selection_ref",selectedEntry.actualSelection().wire());
        ContentRef sourceBinding=retain("incoming-source-binding",proof);var registered=new R8NativeCompilerPreflight.Incoming(key.kind(),key.site(),key.function(),sourceBinding,transport,source.resource(),source.effect(),source.guard());return new Registered(entry,source,registered);
    }
    private Registered selected(IncomingKey key){Registered result=incoming.get(key);if(result==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual native incoming source not registered: "+key);return result;}
    private R8NativePlanProducer.Call call(Registered registered){
        List<R8NativePlanProducer.Call> candidates=producer.callsFor(registered.expected().entry()).stream().filter(call->call.actual().authority().siteId().equals(registered.expected().key().site())&&incomingSource(call.actual(),registered)).toList();require(candidates.size()==1,"Actual immutable registered incoming CallPlan differs");return candidates.get(0);
    }
    private boolean incomingSource(FunctionCall call,Registered registered){
        if(call.authority().source().equals(registered.incoming().sourceBinding()))return true;
        var lifecycle=registered.expected().lifecycle();
        if(lifecycle==null)return false;
        context.store().verifyPresent(call.authority().source());return lifecycle.wire().equals(context.store().readJson(call.authority().source()));
    }
    static String startupMachineId(Graph graph,String entry){return "native-startup-body-"+digest(graph.target().id+"/"+graph.moduleId()+"/"+entry);}
    static String exportMachineId(Graph graph,String export){return "native-export-body-"+digest(graph.target().id+"/"+graph.moduleId()+"/"+export);}
    @Override public R8NativeCompilerPreflight compilerPreflight(){return preflight;}
    @Override public ReceiptMaterial receipts(){return Objects.requireNonNull(sources.frames().receipts());}
    @Override public void registerReceiptStartup(R8NativePrivateReceiptStartup actual){
        require(receiptStartup==null&&actual.endpoint().target()==context.legal().graph().target()&&actual.endpoint().profile().equals(installation.runtime())&&actual.endpoint().loaderContract().equals(installation.root().loaderContract()),"Actual private receipt startup endpoint belongs to another native runtime");
        ContentRef registration=retain("private-receipt-endpoint",Json.obj("kind","NATIVE_PRIVATE_CALL_COMPANION_TLS_COMPILE_PLAN","state","COMPILE_PLAN","module_id",context.legal().graph().moduleId(),"target_profile",context.legal().target(),"runtime_profile_ref",installation.runtime().wire(),"installed_receipt_provider_ref",installation.installedReceiptProvider().wire(),"root_contract_ref",endpoint.rootContract().wire(),"companion_contract_ref",actual.endpoint().rootContract().wire(),"companion_address_symbol",actual.endpoint().storage().addressSymbol(),"companion_template_symbol",actual.endpoint().storage().templateSymbol(),"adopted_private_receipt_sha256",Archive.sha256(R8Product.current().asset("DP15_PrivateCallReceiptSupplement.json")),"runtime_initialization","NOT_RUN"));
        sources.frames().registerReceiptEndpoint(actual,registration);receiptStartup=actual;
    }
    List<OwningCallback> publishOwningCallbacks(){List<OwningCallback> result=new ArrayList<>();for(var external:incomingExternal){var incoming=external.incoming();FunctionEntry entry=Objects.requireNonNull(entries.get(incoming.functionId()));List<R8NativePlanProducer.Call> registered=producer.callsFor(entry).stream().filter(x->x.actual().authority().source().equals(incoming.sourceBinding())).toList();require(registered.size()==1,"Actual owning imported callback plan not registered in local callee");var plan=registered.get(0);FunctionCall call=plan.actual();ContentRef registration=producer.owningCallbackRegistration(call);sources.frames().registerOwningExternalCallback(call,registration);result.add(new OwningCallback(external.caller().graph(),external.operation(),external.importId(),plan,registration));}return List.copyOf(result);}
    R8NativePlanProducer.Call owningLifecycle(R8ModuleLifecycle.Entry occurrence){require(occurrence.module().graph()==context.legal().graph(),"Actual lifecycle owning graph differs");IncomingKind kind=occurrence.phase()==R8ModuleLifecycle.Phase.INIT?IncomingKind.INITIALIZER:IncomingKind.FINALIZER;return call(selected(new IncomingKey(kind,occurrence.occurrenceId(),occurrence.function().id())));}
    void publishOwningSemantic(FunctionCall actual,ContentRef registration){sources.frames().registerOwningExternalSemanticCall(actual,registration);}
    void publishOwningLifecycle(FunctionCall actual,ContentRef registration){sources.frames().registerOwningExternalLifecycle(actual,registration);}
    @Override public R8NativeStartupEntry.Selection startupSelection(){
        require(receiptStartup!=null,"Actual guarded compiler root and receipt companion registration required");if(startup!=null)return startup;
        if(!primary||installation.intent().emittedKind()!=ArtifactKind.EXE)return startup=new R8NativeStartupEntry.Selection(installation.intent(),primary,null,null);
        var graph=context.legal().graph();Registered registration=selected(new IncomingKey(IncomingKind.STARTUP,selectedEntry.functionId(),selectedEntry.functionId()));var call=call(registration);StartupAdapter adapter=(StartupAdapter)registration.source().adapter();AdapterFrame frame=adapter.frame();Map<String,Object> physical=context.store().readJson(frame.physicalSignature());same(physical,"kind","NATIVE_EXECUTABLE_STARTUP_SIGNATURE");same(physical,"target",graph.target().id);same(physical,"abi_id","DP09-ABI-"+graph.target().id);same(physical,"arguments",adapter.environmentDeclared()?List.of("I32","NATIVE_POINTER64","NATIVE_POINTER64"):List.of("I32","NATIVE_POINTER64"));same(physical,"result","I32");String machine=startupMachineId(graph,registration.expected().key().function()),id="startup-symbol-"+digest(machine);var actual=preflight.adapter(machine,"STARTUP",frame.physicalSignature(),registration.incoming().transportBinding(),frame.cleanup(),frame.continuation(),frame.framePointer());
        String nativeName=graph.target()==R8Product.Target.T_MX||graph.target()==R8Product.Target.T_MA?"_main":"main";var spec=new R8NativeSectionProducer.SymbolSpec(id,nativeName,"GLOBAL","DEFAULT","FUNCTION",registration.incoming().sourceBinding(),ContentRef.notCreated("Generated executable C main"),frame.physicalSignature(),true,Json.obj("native_executable_main",true),installation.abiProfile());
        var function=new R8NativeSelector.FunctionBinding(frame.physicalSignature(),installation.abiProfile(),actual.frameRequirements(),producer.sections().sectionId("CODE","ORDINARY"),machine,actual.frame().outgoingBytes());
        var binding=new R8NativeStartupEntry.Binding(machine,call,function,spec,actual.frame(),registration.incoming().sourceBinding(),frame.physicalSignature(),adapter.environmentDeclared(),actual.frame().stackBound());return startup=new R8NativeStartupEntry.Selection(installation.intent(),primary,binding,adapter.runtime());
    }
    @Override public List<R8NativeActorWorkerThunk.TargetCall> actorWorkerCandidates(R8LegalIR.Operation operation){
        List<R8NativeActorWorkerThunk.TargetCall> result=new ArrayList<>();incoming.values().stream().filter(r->r.expected().key().kind()==IncomingKind.ACTOR_CALLBACK&&r.expected().operation()==operation).sorted(Comparator.comparing(r->r.expected().entry().function().id())).forEach(r->result.add(new R8NativeActorWorkerThunk.TargetCall(call(r),null)));
        externalCallbacks.getOrDefault(operation,Map.of()).values().stream().sorted(Comparator.comparing(R8NativeExternalCallbacks.Candidate::importId)).forEach(c->result.add(new R8NativeActorWorkerThunk.TargetCall(null,c)));return List.copyOf(result);
    }
    @Override public R8NativeExternalCallbacks.Candidate externalCallback(FunctionCall actual){
        R8NativeExternalCallbacks.Candidate candidate=null;for(var population:externalCallbacks.values())for(var c:population.values())if(c.call()==actual){require(candidate==null,"Actual imported callback CallPlan has ambiguous source identity");candidate=c;}return candidate;
    }
    @Override public R8NativeActorWorkerThunk.Material actorWorker(R8LegalIR.Operation operation,R8NativeActorServices.Kind kind,R8NativeActorWorkerThunk.TargetCall actual){
        ActorAdapter adapter;ContentRef calleeTransport,callerTransport;String machine=R8NativeActorWorkerThunk.machineId(context.legal().graph(),operation,kind,actual);
        if(actual.local()!=null){Registered registration=selected(new IncomingKey(IncomingKind.ACTOR_CALLBACK,operation.id(),actual.actual().entry().function().id()));require(registration.expected().operation()==operation&&call(registration)==actual.local(),"Actual actor native body source differs");adapter=(ActorAdapter)registration.source().adapter();calleeTransport=registration.incoming().transportBinding();callerTransport=calleeTransport;}
        else{
            var candidate=actual.external();require(externalCallbacks.getOrDefault(operation,Map.of()).get(candidate.importId())==candidate,"Actual imported actor thunk belongs to another source");var source=Objects.requireNonNull(externalSources.actorSources().get(new ExternalActorKey(operation.id(),candidate.importId())));verifyPinned(context.store(),pinned,source.installedProvider());adapter=source.adapter();AdapterFrame frame=adapter.frame();for(ContentRef ref:List.of(source.actualTransport(),frame.physicalSignature(),frame.cleanup(),frame.continuation()))context.store().verifyPresent(ref);
            Map<String,Object> proof=context.store().readJson(source.actualTransport());same(proof,"state","COMPILE_PLAN");same(proof,"installed_provider_ref",source.installedProvider().wire());same(proof,"actual_source_operation",operation.source().wire());same(proof,"actual_import_id",candidate.importId());same(proof,"actual_dependency_resolution_ref",candidate.resolution().wire());same(proof,"actual_linkage_ref",candidate.actualLinkage().wire());same(proof,"function_entry_ref",actual.actual().entry().ref().wire());same(proof,"runtime_profile_ref",installation.runtime().wire());same(proof,"actual_guard_binding_ref",context.guard().wire());same(proof,"physical_signature_ref",frame.physicalSignature().wire());same(proof,"cleanup_ref",frame.cleanup().wire());same(proof,"continuation_ref",frame.continuation().wire());same(proof,"frame_pointer_required",frame.framePointer());
            calleeTransport=ContentRef.read(context.store().readJson(actual.actual().authority().source()).get("actual_transport_binding_ref"));context.store().verifyPresent(calleeTransport);callerTransport=retain("imported-actor-thunk",Json.obj("kind","NATIVE_IMPORTED_ACTOR_THUNK_PLAN","state","COMPILE_PLAN","source",operation.source().wire(),"physical_signature_ref",frame.physicalSignature().wire(),"actual_native_transport_source_ref",source.actualTransport().wire(),"actual_dependency_resolution_ref",candidate.resolution().wire(),"actual_linkage_ref",candidate.actualLinkage().wire(),"actual_owning_registration_ref",candidate.owningRegistration().wire(),"call_plan_ref",actual.actual().ref().wire(),"actual_callee_transport_ref",calleeTransport.wire()));
        }
        AdapterFrame frame=adapter.frame();var body=preflight.adapter(machine,"ACTOR_CALLBACK",frame.physicalSignature(),callerTransport,frame.cleanup(),frame.continuation(),frame.framePointer());return new R8NativeActorWorkerThunk.Material(calleeTransport,frame.physicalSignature(),body.frameRequirements(),body.frame(),body.frame().stackBound(),adapter.runtime());
    }
    @Override public R8NativeActorReaperThunk.Material runtimeReaper(R8ModuleResolver.ResolvedGraph graph){
        require(primary&&graph==installation.resolved()&&sources.reaper()!=null&&R8NativeActorReaperThunk.required(graph),"Actual generated sole reaper source differs");ReaperSource reaper=sources.reaper();verifyPinned(context.store(),pinned,reaper.installedProvider());AdapterFrame frame=reaper.frame();for(ContentRef ref:List.of(reaper.actualTransport(),frame.physicalSignature(),frame.cleanup(),frame.continuation()))context.store().verifyPresent(ref);
        Map<String,Object> source=context.store().readJson(reaper.actualTransport());same(source,"state","COMPILE_PLAN");same(source,"installed_provider_ref",reaper.installedProvider().wire());same(source,"resolved_graph_ref",graph.graphRef().wire());same(source,"runtime_profile_ref",installation.runtime().wire());same(source,"actual_guard_binding_ref",context.guard().wire());same(source,"physical_signature_ref",frame.physicalSignature().wire());same(source,"cleanup_ref",frame.cleanup().wire());same(source,"continuation_ref",frame.continuation().wire());same(source,"frame_pointer_required",frame.framePointer());
        ContentRef plan=retain("runtime-reaper",Json.obj("kind","NATIVE_ACTOR_REAPER_PLAN","state","COMPILE_PLAN","target",context.legal().graph().target().id,"resolved_graph_ref",graph.graphRef().wire(),"runtime_profile_ref",installation.runtime().wire(),"installed_provider_ref",reaper.installedProvider().wire(),"actual_native_transport_source_ref",reaper.actualTransport().wire(),"runtime_start","NOT_RUN"));var body=preflight.adapter(R8NativeActorReaperThunk.machineId(graph),"RUNTIME_REAPER",frame.physicalSignature(),plan,frame.cleanup(),frame.continuation(),frame.framePointer());return new R8NativeActorReaperThunk.Material(plan,frame.physicalSignature(),body.frameRequirements(),body.frame(),body.frame().stackBound(),reaper.runtime());
    }
    @Override public PublicEntry publicEntry(Decl declaration,FunctionEntry entry,R8NativePlanProducer.Call actual){
        Registered registration=selected(new IncomingKey(IncomingKind.NATIVE_EXPORT_WRAPPER,declaration.id(),entry.function().id()));require(registration.expected().entry()==entry&&registration.expected().export()==declaration&&call(registration)==actual,"Actual public native wrapper belongs to another declaration/callsite");ExportAdapter adapter=(ExportAdapter)registration.source().adapter();AdapterFrame frame=adapter.frame();var graph=context.legal().graph();String machine=exportMachineId(graph,declaration.id()),symbol="native-export-symbol-"+digest(machine),name=R8TypedCore.text(declaration.syntax(),"name"),visibility=R8TypedCore.text(declaration.syntax(),"visibility"),linkage=R8TypedCore.text(R8TypedCore.record(entry.function().syntax().field("attributes")),"linkage").equals("WEAK")?"WEAK":"GLOBAL";
        for(ContentRef ref:List.of(adapter.conversion(),adapter.placement(),adapter.failureContract()))context.store().verifyPresent(ref);require(adapter.abi().target()==graph.target()&&R8NativeForeignService.nativePlacement(adapter.abi()).equals(context.store().readJson(adapter.placement())),"Actual public native placement differs");
        Map<String,Object> source=context.store().readJson(registration.source().actualTransport());same(source,"actual_native_placement_ref",adapter.placement().wire());same(source,"native_conversion_ref",adapter.conversion().wire());same(source,"native_failure_contract_ref",adapter.failureContract().wire());
        var body=preflight.adapter(machine,"NATIVE_EXPORT_WRAPPER",frame.physicalSignature(),registration.incoming().transportBinding(),frame.cleanup(),frame.continuation(),frame.framePointer());String nativeName=graph.target()==R8Product.Target.T_MX||graph.target()==R8Product.Target.T_MA?"_"+name:name;
        var spec=new R8NativeSectionProducer.SymbolSpec(symbol,nativeName,linkage,visibility,"FUNCTION",registration.incoming().sourceBinding(),ContentRef.notCreated("Generated local native export adapter"),frame.physicalSignature(),true,Json.obj("native_export_wrapper",true,"logical_function_id",entry.function().id()),installation.abiProfile());var function=new R8NativeSelector.FunctionBinding(frame.physicalSignature(),installation.abiProfile(),body.frameRequirements(),producer.sections().codeSection(spec),machine,body.frame().outgoingBytes());
        var binding=new R8NativePublicWrapper.Binding(declaration.id(),machine,spec,function,body.frame(),registration.incoming().sourceBinding(),adapter.conversion(),adapter.placement(),adapter.failureContract(),adapter.abi(),adapter.inputConversions(),adapter.resultConversion(),adapter.resultCases(),adapter.cursor(),actual,body.frame().stackBound());return new PublicEntry(binding,adapter.runtime());
    }
    R8NativeCompilation.LifecycleInputs lifecycleInputs(){
        var graph=installation.resolved();Map<String,FunctionCall> calls=new LinkedHashMap<>();Set<String> external=new LinkedHashSet<>();
        boolean all=primary&&installation.intent().emittedKind()==ArtifactKind.EXE;for(var list:List.of(graph.lifecycle().init(),graph.lifecycle().fini()))for(var e:list){if(e.module().graph()==context.legal().graph()){
            IncomingKey key=new IncomingKey(e.phase()==R8ModuleLifecycle.Phase.INIT?IncomingKind.INITIALIZER:IncomingKind.FINALIZER,e.occurrenceId(),e.function().id());calls.put(e.occurrenceId(),call(selected(key)).actual());
        }else if(all){external.add(e.occurrenceId());FunctionCall actual=Objects.requireNonNull(externalLifecycle.get(e.occurrenceId()),"Actual resolved dependency lifecycle CallPlan absent");require(actual.entry().graph()==e.module().graph()&&actual.entry().function()==e.function()&&actual.authority().siteId().equals(e.occurrenceId()),"Actual dependency lifecycle CallPlan belongs to another declaration");calls.put(e.occurrenceId(),actual);}}
        require(externalLifecycle.keySet().equals(external),"Actual external lifecycle callable population differs from resolved requested scope");return new R8NativeCompilation.LifecycleInputs(graph,calls,sources.lifecycle());
    }
    @Override public Entering entry(R8WordBuilder b,NativeContext received,Root root,FunctionEntry entry,Label refused){
        require(entries.get(entry.function().id())==entry&&receiptStartup!=null,"Actual entered native FunctionEntry/receipt directory belongs to another producer");
        var handle=receiptStartup.current(b,root,refused);
        var actual=R8NativePrivateReceipts.readEntering(b,handle,received,entry,Map.copyOf(sources.frames().entryRegions(entry)),refused);
        return new Entering(actual.frames(),actual.ticket(),actual.planAddress(),actual.functionIndex());
    }
    @Override public Calling call(R8WordBuilder b,NativeContext caller,Root root,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,Admission admission,Label refused){require(admission.operation()==operation,"Actual private invocation belongs to another source admission");return sources.frames().call(b,caller,root,operation,selected,prepared,admission,refused);}
    @Override public HelperEntering helperEntry(R8WordBuilder b,NativeContext received,Root root,R8LegalIR.Operation operation,Compiled plan,Label refused){producer.registeredHelper(plan);return sources.frames().helperEntry(b,received,root,operation,plan,refused);}
    @Override public HelperCalling helperCall(R8WordBuilder b,NativeContext caller,Root root,R8LegalIR.Operation operation,Compiled plan,Label refused){producer.registeredHelper(plan);return sources.frames().helperCall(b,caller,root,operation,plan,refused);}
    @Override public Reg observeHelper(R8WordBuilder b,NativeContext caller,R8LegalIR.Operation operation,Compiled plan,HelperCalling actual,Reg status,Label unavailable){return sources.frames().observeHelper(b,caller,operation,plan,actual,status,unavailable);}
    @Override public Reg releaseHelper(R8WordBuilder b,NativeContext caller,R8LegalIR.Operation operation,Compiled plan,HelperCalling actual,Reg observation,Label unavailable){return sources.frames().releaseHelper(b,caller,operation,plan,actual,observation,unavailable);}
    private ContentRef retain(String role,Object document){context.checkpoint().check();return context.store().putBytes(ids.get()+"-"+role,"application/json",Json.canonicalBytes(document,installation.grant().profile().cap("per_file_bytes"),Math.toIntExact(installation.grant().profile().cap("parse_depth")),context.checkpoint()::check));}
    private static String digest(String value){return Archive.sha256(value.getBytes(StandardCharsets.UTF_8));}
    private static void same(Map<String,Object> actual,String key,Object expected){require(Objects.equals(actual.get(key),expected),"Actual installed native transport source differs: "+key);}
    private static void require(boolean evidence,String detail){if(!evidence)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
