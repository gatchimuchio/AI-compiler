package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeCompilerMaterial.*;
import aic.R8NativeFunctionTransport.Environment;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.*;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Function;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

/** Compose the ordinary native compiler with the admitted product-owned target sources. */
final class R8InstalledNativePlatform implements R8NativeCompilation.Platform, R8InstalledPrivateSources.Installed {
    private final R8EvidenceStore store;
    private final Installation installation;
    private final R8SemanticValidation.Accepted accepted;
    private final R8SemanticDomains domains;
    private final R8LogicalLayout.Layouts layouts;
    private final ContentRef resources;
    private final R8InstalledPrivateFrames frames;
    private final R8InstalledPrivateSources sources;
    private final Supplier<String> ids;
    private R8InstalledModuleLifecycle lifecycle;
    private R8NativePlanProducer.Registry registry;
    private R8NativePlanProducer producer;
    private R8NativeHelperPlans plans;
    private R8NativeActorLowering actors;
    private R8NativeActorLowering.Catalog catalog;
    private ContentRef retainedSiteCatalog,runtimeStartup;
    private R8LegalIR.Result legal;
    private R8InstalledNativeOperations operations;
    private final Map<ContentRef,ContentRef> servicePlans=new LinkedHashMap<>();
    private final Map<ContentRef,R8LinuxStreamServiceIssuer> streamServices=new LinkedHashMap<>();
    private final Map<ContentRef,R8WindowsIdentityServiceIssuer> windowsIdentityServices=new LinkedHashMap<>();

    R8InstalledNativePlatform(R8EvidenceStore store,Installation installation,R8SemanticValidation.Accepted accepted,
                              R8SemanticDomains domains,ContentRef resources,String prefix){
        this.store=store;this.installation=installation;this.accepted=accepted;this.domains=domains;this.resources=resources;
        var local=domains.resolved();var resolved=installation.resolved();
        var module=resolved.resolution().modules().stream().filter(actual->actual.graph()==accepted.graph()).toList();
        require(module.size()==1&&local.resolution().root().graph()==accepted.graph()
                &&module.get(0).key().equals(local.resolution().root().key())
                &&(resolved.resolution().root().graph()==accepted.graph()?local==resolved:module.get(0).validation().equals(accepted.reportRef())),
                "Resolved module acceptance differs from installed platform");
        this.layouts=domains.aggregate().layouts(accepted);
        store.verifyPresent(resources);
        frames=new R8InstalledPrivateFrames(installation,store);
        AtomicLong sequence=new AtomicLong();
        ids=()->prefix+"-source-"+sequence.getAndIncrement();
        sources=new R8InstalledPrivateSources(store,installation,accepted,domains.services(),this,ids,store::checkpointGuarded);
    }

    private static AicException missing(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    private static void require(boolean condition,String detail){if(!condition)throw missing(detail);}
    private void sameLegal(R8LegalIR.Result actual){require(legal==actual,"Installed operation belongs to another legalization");}
    @Override public Installation compilerInstallation(){return installation;}
    @Override public NestedAuthority nestedPlans(R8NativePlanProducer.Registry actual){
        require(registry==null,"Native plan registry already selected");store.verifyPresent(actual.proof());registry=actual;
        return request->List.of();
    }
    @Override public void registerSemanticSites(ContentRef ref,R8NativeActorLowering.Catalog actual){
        require(catalog==null&&actual.resolved()==installation.resolved(),"Installed semantic site catalog differs");
        store.verifyPresent(ref);require(store.readJson(ref).equals(actual.wire()),"Retained semantic site catalog differs");catalog=actual;retainedSiteCatalog=ref;
    }
    @Override public Sources privateSources(R8LegalIR.Result actual,R8NativeActorLowering actors,R8NativeHelperPlans plans,
            Map<String,FunctionEntry> entries,R8NativePlanProducer.Registry registry,R8NativePlanProducer producer,List<R8NativeExternalIncomingMaterial.Peer> peers){
        require(legal==null&&actual.graph()==accepted.graph()&&registry==this.registry&&actors.catalog()==catalog,"Installed native operation population differs");
        legal=actual;this.actors=actors;this.producer=producer;this.plans=plans;operations=new R8InstalledNativeOperations(actual,actors,registry,layouts,producer.sections());
        lifecycle=new R8InstalledModuleLifecycle(store,installation,frames,producer,plans,ids);
        return sources.privateSources(actual,entries,peers);
    }
    @Override public void registerPrivateCalls(R8NativeProtectedCalls calls){lifecycle.bindCalls(calls);}
    @Override public ExternalSources externalPrivateSources(R8LegalIR.Result actual,Map<String,R8NativeExternalCallbacks.Population> callbacks,
            List<R8NativeResolvedCompilation.SemanticCall> calls,Map<FunctionCall,R8NativePrivateLinkage.Pair> links,Map<String,FunctionCall> lifecycle){
        sameLegal(actual);return sources.externalSources(actual,callbacks);
    }
    @Override public void registerActorTerminalSources(R8ModuleResolver.ResolvedGraph actual,R8NativeExternalIncomingMaterial.Peer peer,List<R8NativeActorWorkerThunk.Binding> bindings){
        require(actual==installation.resolved()&&peer.legal()==legal,"Actor terminal population differs from installed source");
        for(var binding:bindings)require(binding.sourceGraph()==accepted.graph(),"Actor terminal source belongs to another module");
    }
    @Override public void installActorTerminalCatalog(R8NativeActorTerminalCatalog actual){store.verifyPresent(actual.proof());}
    /** Immutable compiler/guard transfer of the actual module's accepted legal
     * population. The supervisor must derive its own admitted runtime rows and
     * physical observation from these retained sources. */
    synchronized ContentRef runtimeStartupSource(List<ContentRef> globalPlans){
        require(legal!=null&&catalog!=null&&registry!=null&&retainedSiteCatalog!=null,"Actual native runtime startup compile source unavailable");
        if(runtimeStartup!=null){store.verifyPresent(runtimeStartup);return runtimeStartup;}
        var resolved=installation.resolved();var module=resolved.resolution().modules().stream().filter(m->m.graph()==legal.graph()).findFirst().orElseThrow(()->missing("Actual resolved native startup module unavailable"));
        List<ContentRef> parents=List.of(accepted.typedRef(),accepted.reportRef(),legal.ref(),legal.layoutMap(),legal.helperMap(),legal.sourceMap(),legal.chargeMap(),retainedSiteCatalog,registry.proof(),resolved.graphRef(),installation.runtime(),installation.target(),installation.abi(),installation.guard(),installation.authorization(),resources,installation.root().loaderContract(),installation.root().installedProvider(),installation.installedReceiptProvider(),installation.stack().actualTargetPage(),installation.stack().installedTargetRuntime());
        for(ContentRef parent:parents)store.verifyPresent(parent);
        var globals=new java.util.LinkedHashSet<String>();for(ContentRef global:globalPlans){store.verifyPresent(global);var actualGlobal=store.readJson(global);require("NATIVE_GLOBAL_PLAN".equals(actualGlobal.get("kind"))&&globals.add(Json.text(actualGlobal.get("global_id"))),"Actual emitted native global startup source differs");}require(globals.equals(legal.graph().globals().keySet()),"Actual emitted global startup population differs");
        var serviceRows=catalog.serviceEntries().stream().filter(site->site.legal()==legal).map(site->{
            var operation=site.operation();
            var selected=operation.helpers().stream().filter(servicePlans::containsKey).toList();
            require(selected.size()==1,"Actual emitted native service plan unavailable: "+operation.id());
            ContentRef helper=selected.get(0),plan=servicePlans.get(helper);
            return Json.obj("numeric_id",Long.toString(site.numericId()),"operation_id",operation.id(),"source",operation.source().wire(),"service_id",R8ServiceRegistry.selected(operation.node()),"exact_attributes_ref",operation.attributes().wire(),"source_helper_ref",helper.wire(),"native_service_plan_ref",plan.wire());
        }).toList();
        require(serviceRows.size()==servicePlans.size(),"Actual emitted native service plan population differs from module sites");
        var profile=installation.grant().profile();runtimeStartup=store.putBytes(ids.get(),"application/json",Json.canonicalBytes(Json.obj("kind","NATIVE_RUNTIME_STARTUP_COMPILE_SOURCE","state","COMPILE_PLAN","module_key",module.key().wire(),"typed_ir_ref",accepted.typedRef().wire(),"validation_ref",accepted.reportRef().wire(),"legal_ir_ref",legal.ref().wire(),"layout_map_ref",legal.layoutMap().wire(),"helper_map_ref",legal.helperMap().wire(),"source_map_ref",legal.sourceMap().wire(),"charge_map_ref",legal.chargeMap().wire(),"semantic_site_catalog_ref",retainedSiteCatalog.wire(),"native_registry_ref",registry.proof().wire(),"resolved_graph_ref",resolved.graphRef().wire(),"runtime_profile_ref",installation.runtime().wire(),"target_profile_ref",installation.target().wire(),"abi_profile_ref",installation.abi().wire(),"guard_ref",installation.guard().wire(),"authorization_ref",installation.authorization().wire(),"resource_profile_ref",resources.wire(),"actual_loader_contract_ref",installation.root().loaderContract().wire(),"actual_root_provider_ref",installation.root().installedProvider().wire(),"actual_receipt_provider_ref",installation.installedReceiptProvider().wire(),"actual_target_page_ref",installation.stack().actualTargetPage().wire(),"actual_installed_target_runtime_ref",installation.stack().installedTargetRuntime().wire(),"static_global_refs",globalPlans.stream().map(ContentRef::wire).toList(),"service_registry_sha256",Archive.sha256(R8Product.current().asset(R8ServiceRegistry.ASSET)),"service_sites",serviceRows,"runtime_registration","NOT_RUN"),profile.cap("per_file_bytes"),Math.toIntExact(profile.cap("parse_depth")),store::checkpointGuarded));return runtimeStartup;
    }
    @Override public Environment functionEnvironment(R8LegalIR.Result actual,R8NativeActorLowering actors,R8NativeHelperPlans plans,Map<String,FunctionEntry> entries){
        sameLegal(actual);require(actors==this.actors,"Native function actor authority differs");return null;
    }
    @Override public R8NativeActorServices.CheckpointAuthority taskCheckpoint(R8LegalIR.Operation op){return R8NativeActorServices.installedCheckpoint(actors,op);}
    @Override public R8NativeArenaDispatch.RuntimeBinding arena(R8WordBuilder b,NativeContext c,R8LegalIR.Operation op,R8NativeManagedLowering.Environment m,Label unknown){return operations.arena(b,c,op,m,unknown);}
    @Override public R8NativeOrdinaryDispatch.Binding ordinary(R8WordBuilder b,NativeContext c,R8LegalIR.Operation op,R8NativeManagedLowering.Environment m,Label unknown){return operations.ordinary(b,c,op,m,unknown);}
    @Override public R8NativeAddressLowering.Binding address(R8WordBuilder b,NativeContext c,R8LegalIR.Operation op,R8NativeManagedLowering.Environment m,Label unknown){return operations.address(b,c,op,m,unknown);}
    @Override public R8NativeSsaCarrier.Authority aggregateValueAuthority(R8LegalIR.Operation op,R8NativeManagedLowering.Environment m){return operations.aggregateValueAuthority(op,m);}
    @Override public R8NativeCompilation.AtomicMachine atomic(R8WordBuilder b,NativeContext c,R8LegalIR.Operation op,R8AtomicDomain.Binding binding,List<Slot> args,Slot result,Label unknown){return operations.atomic(b,c,op,binding,args,result,unknown);}
    @Override public ContentRef cleanupProvider(R8LegalIR.Operation op,Function function){throw missing("Installed cleanup callback provider unavailable");}
    @Override public R8NativeCleanupLowering.Runtime cleanupRuntime(R8LegalIR.Operation op,R8NativeCleanupLowering.BoundProvider accepted){throw missing("Installed cleanup callback runtime unavailable");}
    @Override public R8NativeLandingPadLowering.Binding landingPad(R8WordBuilder b,NativeContext c,R8LegalIR.Operation op,R8NativeManagedLowering.Environment m,Label unknown){throw missing("Installed landing-pad observation unavailable");}
    @Override public R8NativeUnsafeLowering.Binding unsafe(R8WordBuilder b,NativeContext c,R8LegalIR.Operation op,R8NativeManagedLowering.Environment m,List<Slot> args,Label unknown){throw missing("Installed raw pointer custody unavailable");}
    @Override public R8NativeTaggedAtomic.Binding taggedAtomic(R8WordBuilder b,NativeContext c,R8LegalIR.Operation op,R8AtomicDomain.Binding binding,List<Slot> args,Slot result,Label unknown){return operations.taggedAtomic(b,c,op,binding,args,result,unknown);}
    @Override public R8NativeTaggedAtomic.FenceBinding nativeFence(R8WordBuilder b,NativeContext c,R8LegalIR.Operation op,R8AtomicDomain.Binding binding,List<Slot> args,Slot result,Label unknown){return operations.nativeFence(b,c,op,binding,args,result,unknown);}
    @Override public R8NativeCompilation.ServiceInputs serviceInputs(R8NativeServiceConstruction.Context source){
        require(legal!=null&&source.accepted()==accepted&&source.store()==store&&source.grant().equals(installation.grant())&&legal.operations().contains(source.operation()),"Actual selected native service occurrence differs");
        if(R8WindowsIdentityServiceIssuer.supports(source)){
            R8WindowsIdentityServiceIssuer actual=new R8WindowsIdentityServiceIssuer(source,installation,actors.catalog().site(source.operation()),ids);
            require(windowsIdentityServices.putIfAbsent(source.helper().ref(),actual)==null,"Repeated Windows identity service occurrence");return actual.inputs();
        }
        if(R8LinuxStreamServiceIssuer.supportsWindowsFiles(source)){
            R8LinuxStreamServiceIssuer actual=R8LinuxStreamServiceIssuer.windowsFiles(source,installation,actors.catalog().site(source.operation()),ids);
            require(streamServices.putIfAbsent(source.helper().ref(),actual)==null,"Repeated Windows file or stream service occurrence");return actual.inputs();
        }
        if(R8LinuxStreamServiceIssuer.supportsMacFiles(source)){
            R8LinuxStreamServiceIssuer actual=R8LinuxStreamServiceIssuer.macFiles(source,installation,actors.catalog().site(source.operation()),ids);
            require(streamServices.putIfAbsent(source.helper().ref(),actual)==null,"Repeated macOS file or stream service occurrence");return actual.inputs();
        }
        if(!R8LinuxStreamServiceIssuer.supports(source))throw missing("Installed service endpoint unavailable: "+source.operation().opcode());
        R8LinuxStreamServiceIssuer actual=new R8LinuxStreamServiceIssuer(source,installation,actors.catalog().site(source.operation()),ids);require(streamServices.putIfAbsent(source.helper().ref(),actual)==null,"Repeated native stream service occurrence");return actual.inputs();
    }
    @Override public List<R8NativeSelector.FunctionBody> serviceBodies(){
        var bodyPlans=new java.util.LinkedHashSet<ContentRef>(streamServices.keySet());
        int uniqueBodyPlans=bodyPlans.size();
        bodyPlans.addAll(windowsIdentityServices.keySet());
        require(bodyPlans.size()==uniqueBodyPlans+windowsIdentityServices.size(),"Multiple installed native service issuers claim one helper");
        require(bodyPlans.equals(servicePlans.keySet()),"Actual native service plans and generated callback bodies differ");
        var result=new java.util.ArrayList<R8NativeSelector.FunctionBody>(streamServices.size()+windowsIdentityServices.size());
        streamServices.values().forEach(issuer->result.add(issuer.body()));windowsIdentityServices.values().forEach(issuer->result.add(issuer.body()));
        return List.copyOf(result);
    }
    @Override public synchronized void registerServicePlan(Compiled helper,ContentRef ref){
        require(legal!=null&&runtimeStartup==null&&legal.operations().stream().anyMatch(op->op.helpers().contains(helper.ref())),"Actual native service helper does not belong to installed legal module");
        store.verifyPresent(helper.ref());store.verifyPresent(ref);
        var plan=store.readJson(ref);
        require("AIC.NativeServicePlan/1".equals(plan.get("schema"))&&helper.id().equals(plan.get("helper_id"))&&helper.args().ref().wire().equals(plan.get("argument_layout_ref"))&&helper.result().ref().wire().equals(plan.get("result_layout_ref")),"Actual native service plan does not bind emitted helper");
        require(servicePlans.putIfAbsent(helper.ref(),ref)==null,"Duplicate actual native service plan registration");
    }
    @Override public void symbolicConstant(R8WordBuilder b,NativeContext c,R8LegalIR.Operation op,R8LogicalValue.Value v,Slot result,Label invalid){throw missing("Installed symbolic address source unavailable");}
    @Override public Reg additionalAtomic(R8WordBuilder b,NativeContext c,R8LegalIR.Operation op,Compiled plan,R8AtomicDomain.Binding binding,List<Slot> args,Slot result,Label unknown){throw missing("Installed additional atomic representation unavailable");}
    @Override public void nested(R8WordBuilder b,NativeContext c,R8LegalIR.Operation op,Compiled child,List<Reg> operands,List<Reg> results){throw missing("Installed nested native helper transport unavailable");}
    @Override public void registerModuleLifecycle(R8NativeModuleLifecycleLowering.BoundPlan plan){require(plan.resolved==installation.resolved(),"Installed lifecycle plan differs");lifecycle.bindPlan(plan);}
    @Override public void registerInlineControlPlan(Compiled helper,ContentRef ref){store.verifyPresent(ref);}
    @Override public Frames frames(){return frames;}
    @Override public R8NativeModuleLifecycleLowering.Environment lifecycle(){return lifecycle;}
    @Override public List<R8NativeCompilerPreflight.Outgoing> outgoing(R8LegalIR.Result actual){
        sameLegal(actual);
        require(producer!=null&&plans!=null,"Actual native ABI planning sources unavailable");
        var result=new java.util.ArrayList<R8NativeCompilerPreflight.Outgoing>();
        for(R8LegalIR.Operation operation:actual.operations()){
            if(!operation.opcode().equals("call.foreign"))continue;
            require(operation.node()!=null,"Actual foreign call source node unavailable");
            var foreign=domains.abi().foreignBinding(accepted,operation.source().function(),operation.node().id());
            var imports=installation.resolved().resolution().imports().stream()
                    .filter(item->item.owner()==accepted.graph()&&item.declaration().id().equals(foreign.request().imported().id())).toList();
            require(imports.size()==1,"Actual foreign call dependency resolution differs");
            if(imports.get(0).dependency().identityKind().equals("OS_SERVICE"))continue;
            var placementPlan=domains.foreign().nativePlan(foreign);
            require(placementPlan.target()==accepted.graph().target(),"Actual foreign ABI placement target differs");
            require(operation.helpers().size()==1,"Actual foreign adapter helper population differs");
            var helper=plans.compiled(operation.helpers().get(0));
            ContentRef placement=producer.nativePlacement(placementPlan);
            ContentRef binding=store.putBytes(ids.get(),"application/json",Json.canonicalBytes(Json.obj(
                    "schema","AIC.NativeBodyOutgoingBinding/1","body_id",helper.id(),"operation_id",operation.id(),
                    "typed_ir_ref",accepted.typedRef().wire(),"actual_native_placement_ref",placement.wire()),
                    installation.grant().profile().cap("per_file_bytes"),Math.toIntExact(installation.grant().profile().cap("parse_depth")),store::checkpointGuarded));
            result.add(new R8NativeCompilerPreflight.Outgoing(helper.id(),operation.id(),placementPlan,placement,binding));
        }
        return List.copyOf(result);
    }
    private R8InstalledPrivateSources.Site site(){return new R8InstalledPrivateSources.Site(installation.installedReceiptProvider(),resources,installation.resolved().effectPlan(),installation.guard(),null);}
    @Override public R8InstalledPrivateSources.Site local(Expected expected,boolean selectedStartup){
        require(expected.entry().graph()==accepted.graph(),"Local private entry belongs to another module");
        Adapter adapter=null;
        if(selectedStartup)adapter=R8InstalledNativeStartup.create(store,installation,expected,frames,ids);
        else if(expected.key().kind()==R8NativeCompilerPreflight.IncomingKind.NATIVE_EXPORT_WRAPPER)
            adapter=R8InstalledPublicExport.adapter(store,installation,expected,frames,resources,ids);
        else if(expected.key().kind()==R8NativeCompilerPreflight.IncomingKind.ACTOR_CALLBACK)
            throw missing("Installed native actor adapter unavailable");
        return new R8InstalledPrivateSources.Site(installation.installedReceiptProvider(),resources,installation.resolved().effectPlan(),installation.guard(),adapter);
    }
    @Override public R8InstalledPrivateSources.Site external(R8NativeExternalIncomingMaterial.Expected expected){return site();}
    @Override public R8InstalledPrivateSources.Site importedActor(R8LegalIR.Operation op,R8NativeExternalCallbacks.Candidate candidate){throw missing("Installed imported actor adapter unavailable");}
    @Override public R8InstalledPrivateSources.Reaper reaper(R8ModuleResolver.ResolvedGraph actual){throw missing("Installed native reaper adapter unavailable");}
}
