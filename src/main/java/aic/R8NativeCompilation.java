package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeGuardLowering.StepSlot;
import aic.R8NativeHelperPlans.Compiled;
import aic.R8NativeHelperPlans.FunctionCall;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeSelector.*;
import aic.R8NativeValueLowering.Registers;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Function;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;

/** Actual common D12 compilation authority shared by the normal source and private helper paths. */
final class R8NativeCompilation implements R8Lowering.NativeAuthority {
    /** Exact admitted emission intent shared by direct compile and request-driven run. */
    interface Intent {
        R8Product.ArtifactKind emittedKind();
        ContentRef intentPlan();
        ContentRef requestEnvelope();
        boolean readyForAuthorization();
    }
    record AtomicMachine(R8NativeAtomicLowering.Binding geometry,R8NativeAtomicWitness trace,Reg fenceSuccessor){AtomicMachine{Objects.requireNonNull(geometry);Objects.requireNonNull(trace);}}
    record LifecycleInputs(R8ModuleResolver.ResolvedGraph resolution,Map<String,R8NativeHelperPlans.FunctionCall> calls,R8NativeModuleLifecycleLowering.Environment environment){LifecycleInputs{Objects.requireNonNull(resolution);calls=Map.copyOf(calls);Objects.requireNonNull(environment);}}
    /** The platform supplies actual registered native services; AICompiler owns the service plan and ordered value-bank construction. */
    record ServiceInputs(R8Policy.Grant grant,ContentRef authorization,ContentRef guard,ContentRef runtimeProfile,R8NativeServiceConstruction.InstalledRegistration registration,R8NativeServiceConstruction.Authority authority){
        ServiceInputs{for(Object actual:List.of(grant,authorization,guard,runtimeProfile,registration,authority))Objects.requireNonNull(actual);}
    }
    /** DP15 supplies actual protected platform regions, immutable symbols and native external endpoints. */
    interface Platform {
        R8NativeCompilerMaterial.Installation compilerInstallation();
        R8NativeHelperPlans.NestedAuthority nestedPlans(R8NativePlanProducer.Registry actual);
        void registerSemanticSites(ContentRef catalog,R8NativeActorLowering.Catalog actual);
        /** Actual installed native transport sources. Product owns preselection, immutable registry and root body construction. */
        R8NativeCompilerMaterial.Sources privateSources(R8LegalIR.Result legal,R8NativeActorLowering actors,R8NativeHelperPlans plans,Map<String,FunctionEntry> entries,R8NativePlanProducer.Registry actual,R8NativePlanProducer producer,List<R8NativeExternalIncomingMaterial.Peer> resolvedPeers);
        void registerPrivateCalls(R8NativeProtectedCalls calls);
        /** Bind actual caller-side loader/linkage sources after all owning bodies and CallPlans exist. */
        R8NativeCompilerMaterial.ExternalSources externalPrivateSources(R8LegalIR.Result legal,Map<String,R8NativeExternalCallbacks.Population> callbacks,List<R8NativeResolvedCompilation.SemanticCall> calls,Map<FunctionCall,R8NativePrivateLinkage.Pair> internalLinks,Map<String,FunctionCall> lifecycle);
        /** Receive exact emitted actor source registrations from the owning module preselection, prior to complete resolved terminal catalog construction. */
        void registerActorTerminalSources(R8ModuleResolver.ResolvedGraph resolved,R8NativeExternalIncomingMaterial.Peer peer,List<R8NativeActorWorkerThunk.Binding> bindings);
        void installActorTerminalCatalog(R8NativeActorTerminalCatalog actual);
        R8NativeFunctionTransport.Environment functionEnvironment(R8LegalIR.Result legal,R8NativeActorLowering actors,R8NativeHelperPlans plans,Map<String,FunctionEntry> entries);
        R8NativeActorServices.CheckpointAuthority taskCheckpoint(R8LegalIR.Operation operation);
        R8NativeArenaDispatch.RuntimeBinding arena(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,R8NativeManagedLowering.Environment managed,Label unknown);
        ContentRef cleanupProvider(R8LegalIR.Operation operation,Function function);
        R8NativeCleanupLowering.Runtime cleanupRuntime(R8LegalIR.Operation operation,R8NativeCleanupLowering.BoundProvider accepted);
        R8NativeLandingPadLowering.Binding landingPad(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,R8NativeManagedLowering.Environment managed,Label unknown);
        R8NativeSsaCarrier.Authority aggregateValueAuthority(R8LegalIR.Operation operation,R8NativeManagedLowering.Environment managed);
        R8NativeOrdinaryDispatch.Binding ordinary(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,R8NativeManagedLowering.Environment managed,Label unknown);
        R8NativeAddressLowering.Binding address(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,R8NativeManagedLowering.Environment managed,Label unknown);
        R8NativeUnsafeLowering.Binding unsafe(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,R8NativeManagedLowering.Environment managed,List<Slot> operands,Label unknown);
        AtomicMachine atomic(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,R8AtomicDomain.Binding accepted,List<Slot> operands,Slot result,Label unknown);
        R8NativeTaggedAtomic.Binding taggedAtomic(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,R8AtomicDomain.Binding accepted,List<Slot> operands,Slot result,Label unknown);
        R8NativeTaggedAtomic.FenceBinding nativeFence(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,R8AtomicDomain.Binding accepted,List<Slot> operands,Slot result,Label unknown);
        ServiceInputs serviceInputs(R8NativeServiceConstruction.Context source);
        default List<FunctionBody> serviceBodies(){return List.of();}
        void registerServicePlan(Compiled helper,ContentRef actualPlan);
        void symbolicConstant(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,R8LogicalValue.Value value,Slot result,Label invalid);
        /** Only an independently admitted additional nominal atomic representation may select a physical specialized body. */
        Reg additionalAtomic(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Compiled plan,R8AtomicDomain.Binding accepted,List<Slot> operands,Slot result,Label unknown);
        void nested(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Compiled child,List<Reg> operands,List<Reg> results);
        void registerModuleLifecycle(R8NativeModuleLifecycleLowering.BoundPlan plan);
        void registerInlineControlPlan(Compiled compiled,ContentRef actual);
    }
    private final R8EvidenceStore store;private final R8SemanticValidation.Accepted accepted;private final R8LogicalLayout.Layouts layouts;
    private final R8AtomicDomain atomicDomain;private final R8ServiceDomain serviceDomain;private final R8AbiDomain abiDomain;private final R8ForeignAuthority foreignAuthority;
    private final R8Budget.Profile budget;private final Platform platform;private final String prefix;private final R8SymbolJson.Checkpoint checkpoint;
    private final R8NativeSectionProducer sectionProducer;private final ContentRef resourceProfile,resourceLedger;
    private final R8NativeCompilerMaterial.Installation installation;private final R8NativePlanProducer producer;
    private final R8NativeHelperPlans.RegistryBinding registry;private final R8NativeHelperPlans plans;private final AtomicLong ids=new AtomicLong();
    private R8NativeActorLowering actors;private R8NativeFunctionTransport functionOps;private R8NativeProtectedCalls protectedCalls;private R8NativeCompilerMaterial compilerMaterial;private R8LegalIR.Result actualLegal;private Map<String,FunctionEntry> functionEntries;private final Map<String,ContentRef> inlineControlPlans=new LinkedHashMap<>();
    R8NativeCompilation(R8EvidenceStore store,R8SemanticValidation.Accepted accepted,R8LogicalLayout.Layouts layouts,R8AtomicDomain atomicDomain,R8ServiceDomain serviceDomain,R8AbiDomain abiDomain,R8ForeignAuthority foreignAuthority,R8Budget.Profile budget,Platform platform,R8NativeSectionProducer sections,ContentRef resourceProfile,ContentRef resourceLedger,String prefix,R8SymbolJson.Checkpoint checkpoint){
        this.store=Objects.requireNonNull(store);this.accepted=Objects.requireNonNull(accepted);this.layouts=Objects.requireNonNull(layouts);this.atomicDomain=Objects.requireNonNull(atomicDomain);this.serviceDomain=Objects.requireNonNull(serviceDomain);this.abiDomain=Objects.requireNonNull(abiDomain);this.foreignAuthority=Objects.requireNonNull(foreignAuthority);this.budget=Objects.requireNonNull(budget);this.platform=Objects.requireNonNull(platform);this.prefix=prefix;this.checkpoint=checkpoint;
        sectionProducer=Objects.requireNonNull(sections);this.resourceProfile=Objects.requireNonNull(resourceProfile);this.resourceLedger=Objects.requireNonNull(resourceLedger);store.verifyPresent(resourceProfile);store.verifyPresent(resourceLedger);
        installation=Objects.requireNonNull(platform.compilerInstallation());producer=R8NativeCompilerMaterial.producer(store,accepted,sections,budget,resourceProfile,installation,prefix+"-native-plans",checkpoint);
        registry=producer.registry().types();plans=new R8NativeHelperPlans(store,accepted,layouts,budget,registry,platform.nestedPlans(producer.registry()),prefix+"-helper-plans",checkpoint);
    }
    private AicException defect(String message){return new AicException("E_LOWERING",message);}
    private String id(String label){return prefix+"-"+label+"-"+ids.getAndIncrement();}
    R8NativeSectionProducer sectionsProducer(){return sectionProducer;}
    @Override public R8LegalIR.HelperAuthority plans(){return plans;}
    @Override public void prepareStatic(R8AggregateDomain.StaticData data,R8ConstantData.ConstantPool constants){sectionProducer.prepareGlobals(installation.resolved(),data,requiresExternalLifecycle());sectionProducer.prepareImports(installation.resolved());sectionProducer.prepareConstantImports(constants);}
    @Override public Boundary functions(R8LegalIR.Result legal,R8LoweringPasses.Prepared prepared){
        if(installation.resolved().resolution().modules().size()!=1)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Complete resolved native module preparation required before machine selection");
        return R8NativeResolvedCompilation.prepare(store,List.of(new R8NativeResolvedCompilation.Unit(this,legal,prepared)),checkpoint).get(accepted.graph());
    }
    void prepareEntries(R8LegalIR.Result legal,R8LoweringPasses.Prepared prepared,R8NativeActorLowering.Catalog catalog,ContentRef siteCatalog){
        if(actualLegal!=null||prepared.legal()!=legal||legal.graph()!=accepted.graph())throw defect("Exact single accepted legalization required");actualLegal=legal;
        if(catalog.resolved()!=installation.resolved()||catalog.legalizations().stream().noneMatch(actual->actual==legal))throw defect("Actual native semantic-site catalog differs from resolved module preparation");store.verifyPresent(siteCatalog);if(!store.readJson(siteCatalog).equals(catalog.wire()))throw defect("Actual retained shared native semantic-site catalog differs");actors=new R8NativeActorLowering(catalog);platform.registerSemanticSites(siteCatalog,catalog);
        var functionRegistry=producer.registry().functions();Map<String,FunctionEntry> entries=new LinkedHashMap<>();for(Function function:accepted.graph().functions().values())entries.put(function.id(),plans.functionEntry(legal,function,functionRegistry));
        functionEntries=Map.copyOf(entries);
    }
    R8NativeExternalIncomingMaterial.Peer peer(){return new R8NativeExternalIncomingMaterial.Peer(accepted,Objects.requireNonNull(actualLegal),serviceDomain);}
    R8ModuleResolver.ResolvedGraph resolvedGraph(){return installation.resolved();}
    Map<String,FunctionEntry> entries(){return Objects.requireNonNull(functionEntries);}
    R8Budget.Profile budgetProfile(){return budget;}
    String resolvedArtifactId(String purpose){return id(purpose);}
    boolean requiresExternalLifecycle(){return installation.intent().emittedKind()==R8Product.ArtifactKind.EXE;}
    void prepareOwned(List<R8NativeExternalIncomingMaterial.Peer> peers){
        if(compilerMaterial!=null||actualLegal==null)throw defect("Actual all-module entry registration must precede one owning plan pass");var source=Objects.requireNonNull(platform.privateSources(actualLegal,actors,plans,functionEntries,producer.registry(),producer,peers));
        if(source.peers().size()!=peers.size()||source.peers().stream().anyMatch(p->peers.stream().noneMatch(expected->expected.accepted()==p.accepted()&&expected.legal()==p.legal()&&expected.services()==p.services())))throw defect("Actual owning native transport peer sources differ from product all-module preparation");
        compilerMaterial=R8NativeCompilerMaterial.bind(store,accepted,actualLegal,serviceDomain,sectionProducer,producer,functionEntries,resourceProfile,resourceLedger,installation,source,prefix+"-compiler-material",()->id("private-material"),checkpoint);producer.prepareOwned(actualLegal,plans,functionEntries,compilerMaterial.compilerPreflight());
    }
    R8NativeCompilerMaterial material(){return Objects.requireNonNull(compilerMaterial);}
    ContentRef registryProof(){return producer.registry().proof();}
    R8NativePlanProducer.Call ownSemanticCall(FunctionEntry callee,R8NativeHelperPlans.CallAuthority authority){if(entries().get(callee.function().id())!=callee)throw defect("Actual immutable semantic CallPlan belongs to another owning module");return producer.call(plans.functionCall(callee,authority));}
    ContentRef publishOwningSemantic(R8TypedCore.Graph caller,R8LegalIR.Operation source,R8ModuleResolver.Import dependency,R8NativePlanProducer.Call plan){
        var actual=plan.actual();if(dependency.owner()!=caller||dependency.module().graph()!=accepted.graph()||dependency.function()!=actual.entry().function()||!actual.authority().siteId().equals(source.id())||producer.call(actual)!=plan)throw defect("Actual owning semantic call declaration differs from resolved module source");ContentRef registration=store.putBytes(id("owning-external-semantic-call"),"application/json",Json.canonicalBytes(Json.obj("kind","NATIVE_OWNING_SEMANTIC_CALL_PLAN","state","COMPILE_PLAN","resolved_graph_ref",installation.resolved().graphRef().wire(),"owner_module_id",accepted.graph().moduleId(),"actual_source",source.source().wire(),"actual_import_id",dependency.declaration().id(),"actual_dependency_resolution_ref",dependency.evidence().wire(),"function_entry_ref",actual.entry().ref().wire(),"call_plan_ref",actual.ref().wire(),"actual_source_binding_ref",actual.authority().source().wire(),"immutable_plan_bytes_ref",actual.planBytes().wire(),"actual_private_code_symbol_id",plan.callee().symbolId(),"actual_immutable_plan_symbol_id",plan.symbolId(),"actual_plan_symbol_registration_ref",plan.proof().wire(),"actual_body_declaration_ref",plan.callee().declaration().wire(),"runtime_pointer_registration","NOT_RUN"),budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),checkpoint::check));material().publishOwningSemantic(actual,registration);return registration;
    }
    ContentRef publishOwningLifecycle(R8ModuleLifecycle.Entry occurrence,R8NativePlanProducer.Call plan){
        var call=plan.actual();if(occurrence.module().graph()!=accepted.graph()||occurrence.function()!=call.entry().function()||!occurrence.occurrenceId().equals(call.authority().siteId())||producer.call(call)!=plan)throw defect("Actual dependency lifecycle native CallPlan differs");ContentRef registration=store.putBytes(id("owning-external-lifecycle"),"application/json",Json.canonicalBytes(Json.obj("kind","NATIVE_OWNING_LIFECYCLE_CALL_PLAN","state","COMPILE_PLAN","resolved_graph_ref",installation.resolved().graphRef().wire(),"actual_lifecycle_occurrence",occurrence.wire(),"function_entry_ref",call.entry().ref().wire(),"call_plan_ref",call.ref().wire(),"immutable_plan_bytes_ref",call.planBytes().wire(),"actual_private_code_symbol_id",plan.callee().symbolId(),"actual_immutable_plan_symbol_id",plan.symbolId(),"actual_owning_code_definition_ref",plan.callee().nativeSymbol().source().wire(),"actual_owning_plan_definition_ref",plan.nativePlanSymbol().source().wire()),budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),checkpoint::check));material().publishOwningLifecycle(call,registration);return registration;
    }
    Boundary bindExternal(List<R8NativeCompilerMaterial.OwningCallback> callbacks,List<R8NativeResolvedCompilation.SemanticCall> semantic,Map<String,R8NativeResolvedCompilation.LifecycleCall> lifecycle){
        if(protectedCalls!=null||compilerMaterial==null)throw defect("Actual owning native preselection must precede one resolved caller freeze");Map<FunctionCall,R8NativePrivateLinkage.Pair> links=new LinkedHashMap<>();Map<String,List<R8NativeExternalCallbacks.Candidate>> callbackGroups=new LinkedHashMap<>();var resolved=installation.resolved();
        for(var owning:callbacks){var dependency=resolved.resolution().imports().stream().filter(d->d.owner()==accepted.graph()&&d.declaration().id().equals(owning.importId())&&d.module()!=null&&d.module().graph()==owning.plan().actual().entry().graph()&&d.function()==owning.plan().actual().entry().function()).findFirst().orElseThrow(()->defect("Actual caller registered callback import differs"));var pair=R8NativePrivateLinkage.bind(store,budget,resolved,accepted.graph(),sectionProducer,owning.plan(),owning.registration(),dependency,null,()->id("internal-callback-link"),checkpoint);putLink(links,pair);callbackGroups.computeIfAbsent(owning.operation().id(),k->new ArrayList<>()).add(new R8NativeExternalCallbacks.Candidate(dependency.declaration().id(),owning.plan().actual(),pair.code(),pair.plan(),dependency.evidence(),owning.registration(),pair.proof()));}
        Map<String,R8NativeExternalCallbacks.Population> populations=new LinkedHashMap<>();for(var entry:callbackGroups.entrySet()){List<R8NativeExternalCallbacks.Candidate> actual=entry.getValue().stream().sorted(java.util.Comparator.comparing(R8NativeExternalCallbacks.Candidate::importId)).toList();var first=actual.get(0).call();Map<String,Object> source=store.readJson(first.authority().source());ContentRef closed=store.putBytes(id("closed-callback-population"),"application/json",Json.canonicalBytes(Json.obj("schema","AIC.NativeExternalCallbackPopulation/1","state","CLOSED","kind",source.get("kind"),"operation_id",entry.getKey(),"typed_ir_ref",accepted.typedRef().wire(),"resolved_graph_ref",resolved.graphRef().wire(),"signature_sha256",R8ForeignBinding.signatureHash(first.entry().function().signature(),checkpoint),"exact_candidate_bindings",actual.stream().map(x->Json.obj("import_id",x.importId(),"actual_resolution_ref",x.resolution().wire(),"call_plan_ref",x.call().ref().wire(),"actual_owning_registration_ref",x.owningRegistration().wire(),"actual_linkage_ref",x.actualLinkage().wire(),"actual_code_address_binding_ref",x.codeAddress().evidence().wire(),"actual_plan_address_binding_ref",x.planAddress().evidence().wire())).toList()),budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),checkpoint::check));populations.put(entry.getKey(),new R8NativeExternalCallbacks.Population(closed,actual));}
        for(var source:semantic){var pair=R8NativePrivateLinkage.bind(store,budget,resolved,accepted.graph(),sectionProducer,source.plan(),source.owningRegistration(),source.dependency(),null,()->id("internal-semantic-link"),checkpoint);putLink(links,pair);}
        Map<String,FunctionCall> lifecycleCalls=new LinkedHashMap<>();for(var source:lifecycle.values()){var pair=R8NativePrivateLinkage.bind(store,budget,resolved,accepted.graph(),sectionProducer,source.plan(),source.owningRegistration(),null,source.occurrence(),()->id("internal-lifecycle-link"),checkpoint);putLink(links,pair);lifecycleCalls.put(source.occurrence().occurrenceId(),source.plan().actual());}
        var external=Objects.requireNonNull(platform.externalPrivateSources(actualLegal,Map.copyOf(populations),semantic,Map.copyOf(links),Map.copyOf(lifecycleCalls)));if(!external.callbacks().keySet().equals(populations.keySet())||populations.entrySet().stream().anyMatch(e->external.callbacks().get(e.getKey())!=e.getValue()))throw defect("Actual caller callback source population is not the product's resolved native linkage");compilerMaterial.bindExternalSources(serviceDomain,external,lifecycleCalls,links);protectedCalls=compilerMaterial.calls();protectedCalls.preselect(actualLegal,plans,functionEntries,registry);platform.registerPrivateCalls(protectedCalls);
        platform.registerActorTerminalSources(installation.resolved(),peer(),protectedCalls.terminalSources(actualLegal));
        functionOps=new R8NativeFunctionTransport(accepted.graph(),layouts,functionEntries,protectedCalls,platform.functionEnvironment(actualLegal,actors,plans,functionEntries),this::exitCleanup,this::allocateVariadicPack,this::managed,()->id("private-call"),checkpoint);return new SourceBoundary();
    }
    private void putLink(Map<FunctionCall,R8NativePrivateLinkage.Pair> links,R8NativePrivateLinkage.Pair pair){if(links.putIfAbsent(pair.owning().actual(),pair)!=null)throw defect("Actual private external CallPlan linkage is duplicated");}
    List<R8NativeActorWorkerThunk.Binding> terminalSources(){return Objects.requireNonNull(protectedCalls).terminalSources(actualLegal);}
    void installTerminalCatalog(R8NativeActorTerminalCatalog actual){protectedCalls.terminalCatalog(actual);platform.installActorTerminalCatalog(actual);}
    private R8NativeCleanupLowering.Runtime cleanupRuntime(R8LegalIR.Operation operation,Function function){var bound=R8NativeCleanupLowering.bind(store,accepted,function,operation.node(),platform.cleanupProvider(operation,function));var runtime=Objects.requireNonNull(platform.cleanupRuntime(operation,bound));if(runtime.provider()!=bound)throw defect("Actual cleanup provider binding differs");return runtime;}
    private R8NativeCleanupLowering.ExitResult exitCleanup(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,R8CallRuntime.Cause cause,List<String> policies,Label unknown){
        var env=managed(b,context,unknown);var request=new R8NativeCleanupLowering.ExitRequest(env,function,operation.node(),cause,policies);
        if(R8NativeCleanupLowering.supportsInstalledExit(function))return R8NativeCleanupLowering.emitInstalledExit(b,request,actors,operation,unknown);
        var bound=R8NativeCleanupLowering.bindExit(store,accepted,function,operation.node(),platform.cleanupProvider(operation,function));
        var runtime=Objects.requireNonNull(platform.cleanupRuntime(operation,bound));if(runtime.provider()!=bound)throw defect("Actual exit cleanup provider binding differs");return R8NativeCleanupLowering.emitExit(b,runtime,protectedCalls,request,unknown);
    }
    private void allocateVariadicPack(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,R8NativeFunctionTransport.VariadicPack pack,Label blocked,Label unknown){var env=managed(b,context,unknown);var arena=platform.arena(b,context,operation,env,unknown);R8NativeArenaDispatch.allocateVariadicPack(b,operation.node(),pack.elements().stream().map(Slot::managed).toList(),pack.pack().managed(),arena,blocked,unknown);}
    private R8NativeManagedLowering.Environment managed(R8WordBuilder b,NativeContext ctx,Label invalid){
        var actual=actors.scope(b,ctx,invalid);return new R8NativeManagedLowering.Environment(accepted.graph(),layouts,registry.typeIndices(),ctx,actual.actor(),actual.scope());
    }
    private record AtomicPiece(Reg register,int offset,int width){}
    private List<AtomicPiece> atomicPieces(Slot slot,boolean oldField){
        if(slot==null)return List.of();long base=0;
        if(oldField)base=layouts.get(slot.type().id()).slots().stream().filter(p->p.id().equals("old")).findFirst().orElseThrow(()->defect("Actual CAS old layout field absent")).offset().longValueExact();
        List<AtomicPiece> pieces=new ArrayList<>();for(int i=0;i<slot.pieces().size();i++){
            var piece=slot.pieces().get(i);if(oldField&&(piece.path().isEmpty()||!piece.path().get(0).id().equals("old")))continue;
            if(!List.of("RAW_BITS","TYPED_COMPONENT","LOGICAL_BOOL").contains(piece.representation()))return List.of();
            pieces.add(new AtomicPiece(slot.registers().get(i),Math.toIntExact(Math.multiplyExact(Math.subtractExact(piece.byteOffset(),base),8)),piece.bitWidth()));
        }return List.copyOf(pieces);
    }
    private static BigInteger bitMask(int width){return BigInteger.ONE.shiftLeft(width).subtract(BigInteger.ONE);}
    private static boolean completeAtomicPieces(List<AtomicPiece> pieces,int width){
        BigInteger seen=BigInteger.ZERO;for(AtomicPiece piece:pieces){if(piece.offset()<0||piece.width()<1||piece.offset()+piece.width()>width)return false;BigInteger mask=bitMask(piece.width()).shiftLeft(piece.offset());if(seen.and(mask).signum()!=0)return false;seen=seen.or(mask);}return seen.equals(bitMask(width));
    }
    private boolean packedAtomic(R8AtomicDomain.Request request,List<Slot> operands,Slot result){
        if(request.fence())return true;if(request.width().signum()<=0||request.width().compareTo(BigInteger.valueOf(128))>0||!R8NativeManagedLowering.bitOnly(accepted.graph(),request.type(),new HashSet<>()))return false;
        int width=request.width().intValueExact();if(width%8!=0)return false;
        if(request.cas()&&!completeAtomicPieces(atomicPieces(operands.get(1),false),width))return false;
        if(request.writes()&&!completeAtomicPieces(atomicPieces(operands.get(request.cas()?2:1),false),width))return false;
        return !request.reads()||completeAtomicPieces(atomicPieces(result,request.cas()),width);
    }
    private R8NativeAtomicLowering.WordBits bits(R8WordBuilder b,Slot slot,int width){
        List<AtomicPiece> pieces=atomicPieces(slot,false);if(!completeAtomicPieces(pieces,width))throw defect("Actual atomic nominal carrier has incomplete bit geometry");
        Reg low=b.literal(0),high=width>64?b.literal(0):null;for(AtomicPiece piece:pieces){
            int consumed=0;while(consumed<piece.width()){
                int offset=piece.offset()+consumed,shift=offset%64,count=Math.min(piece.width()-consumed,64-shift);
                Reg part=consumed==0?piece.register():b.binary("LSHR",piece.register(),b.literal(consumed));
                if(count<64)part=b.binary("AND",part,b.literal(bitMask(count)));if(shift!=0)part=b.binary("SHL",part,b.literal(shift));
                Reg target=offset<64?low:high;b.move(target,b.binary("OR",target,part));consumed+=count;
            }
        }return new R8NativeAtomicLowering.WordBits(low,high,width);
    }
    private void unpackAtomic(R8WordBuilder b,List<AtomicPiece> pieces,R8NativeAtomicLowering.WordBits value){
        if(!completeAtomicPieces(pieces,value.width()))throw defect("Actual atomic result bit geometry differs");
        for(AtomicPiece piece:pieces){Reg output=b.literal(0);int consumed=0;while(consumed<piece.width()){
            int offset=piece.offset()+consumed,shift=offset%64,count=Math.min(piece.width()-consumed,64-shift);
            Reg part=offset<64?value.low():value.high();if(shift!=0)part=b.binary("LSHR",part,b.literal(shift));if(count<64)part=b.binary("AND",part,b.literal(bitMask(count)));if(consumed!=0)part=b.binary("SHL",part,b.literal(consumed));b.move(output,b.binary("OR",output,part));consumed+=count;
        }b.move(piece.register(),output);}
    }
    private Reg managedAtomic(R8WordBuilder b,NativeContext ctx,R8LegalIR.Operation operation,R8AtomicDomain.Binding acceptedBinding,List<Slot> operands,Slot result,Label unknown){
        var request=acceptedBinding.request();AtomicMachine machine=platform.atomic(b,ctx,operation,acceptedBinding,operands,result,unknown);var geometry=machine.geometry();
        if(!ctx.equals(geometry.context())||!request.order().name().equals(geometry.order())||!Objects.equals(request.failureOrder()==null?null:request.failureOrder().name(),geometry.failureOrder()))throw defect("Native atomic machine binding violates accepted capability/order");
        var actor=actors.scope(b,ctx,unknown);R8NativeGuardLowering.equal(b,geometry.actor(),actor.actor(),unknown);R8NativeGuardLowering.equal(b,geometry.scope(),actor.scope(),unknown);
        R8NativeGuardLowering.constant(b,machine.trace().reservation().sourceSite(),actors.catalog().site(operation),unknown);R8NativeGuardLowering.equal(b,machine.trace().reservation().actorGeneration(),actor.generation(),unknown);
        if(request.fence()){
            if(result==null||result.registers().size()!=1||machine.fenceSuccessor()==null)throw defect("Actual fence successor token binding missing");
            R8NativeAtomicLowering.emit(b,request.operation(),geometry,null,null,null,machine.trace());R8NativeGuardLowering.nonzero(b,machine.fenceSuccessor(),unknown);b.move(result.registers().get(0),machine.fenceSuccessor());return b.literal(0);
        }
        int width=request.width().intValueExact();if(width!=geometry.width()||request.alignment().longValueExact()!=geometry.alignment())throw defect("Native atomic width/alignment differs from accepted plan");
        R8NativeGuardLowering.constant(b,geometry.referenceTypeIndex(),registry.type(request.referenceType().id()),unknown);R8NativeGuardLowering.constant(b,geometry.pointeeTypeIndex(),registry.type(request.type().id()),unknown);
        Reg descriptor=operands.get(0).registers().get(0);R8NativeAtomicLowering.WordBits expected=request.cas()?bits(b,operands.get(1),width):null;
        R8NativeAtomicLowering.WordBits input=request.writes()?bits(b,operands.get(request.cas()?2:1),width):null;
        var outcome=R8NativeAtomicLowering.emit(b,request.operation(),geometry,descriptor,input,expected,machine.trace());
        return atomicResult(b,request,result,outcome);
    }
    private Reg taggedAtomic(R8WordBuilder b,NativeContext ctx,R8LegalIR.Operation operation,R8AtomicDomain.Binding acceptedBinding,List<Slot> operands,Slot result,Label unknown){
        var request=acceptedBinding.request();var machine=platform.taggedAtomic(b,ctx,operation,acceptedBinding,operands,result,unknown);var actor=actors.scope(b,ctx,unknown);
        R8NativeGuardLowering.constant(b,machine.storage().sourceSite(),actors.catalog().site(operation),unknown);R8NativeGuardLowering.equal(b,machine.storage().actorGeneration(),actor.generation(),unknown);R8NativeGuardLowering.equal(b,machine.storage().actorId(),actor.actor(),unknown);
        int width=request.width().intValueExact();Reg descriptor=operands.get(0).registers().get(0);
        var expected=request.cas()?bits(b,operands.get(1),width):null;var input=request.writes()?bits(b,operands.get(request.cas()?2:1),width):null;
        return atomicResult(b,request,result,R8NativeTaggedAtomic.emit(b,acceptedBinding,machine,descriptor,input,expected,unknown));
    }
    private Reg nativeFence(R8WordBuilder b,NativeContext ctx,R8LegalIR.Operation operation,R8AtomicDomain.Binding acceptedBinding,List<Slot> operands,Slot result,Label unknown){
        if(operands.size()!=1||operands.get(0).registers().size()!=1||result==null||result.registers().size()!=1)throw defect("Exact native fence effect-token geometry differs");
        var machine=platform.nativeFence(b,ctx,operation,acceptedBinding,operands,result,unknown);var actor=actors.scope(b,ctx,unknown);
        R8NativeGuardLowering.constant(b,machine.sourceSite(),actors.catalog().site(operation),unknown);R8NativeGuardLowering.equal(b,machine.actorGeneration(),actor.generation(),unknown);R8NativeGuardLowering.equal(b,machine.actorId(),actor.actor(),unknown);
        b.move(result.registers().get(0),R8NativeTaggedAtomic.fence(b,acceptedBinding,machine,operands.get(0).registers().get(0),unknown));return b.literal(0);
    }
    private Reg atomicResult(R8WordBuilder b,R8AtomicDomain.Request request,Slot result,R8NativeAtomicLowering.Result outcome){
        if(request.reads()){
            if(result==null||outcome.old()==null)throw defect("Actual atomic observed return bits absent");
            if(request.cas()){
                Reg success=null;for(int i=0;i<result.pieces().size();i++){
                    var path=result.pieces().get(i).path();if(path.isEmpty())throw defect("CAS result lacks exact typed component");if(path.get(0).id().equals("old"))continue;if(path.get(0).id().equals("success")&&path.size()==1&&success==null)success=result.registers().get(i);else throw defect("Unexpected CAS result field");
                }
                if(success==null||outcome.succeeded()==null)throw defect("Actual CAS success field unavailable");unpackAtomic(b,atomicPieces(result,true),outcome.old());b.move(success,outcome.succeeded());
            }else unpackAtomic(b,atomicPieces(result,false),outcome.old());
        }else if(result!=null)throw defect("Void atomic store has an unexpected result");
        return b.literal(0);
    }
    private final class SourceBoundary implements Boundary {
        @Override public FunctionBinding function(Function function){return functionOps.binding(function);}
        @Override public void enter(R8WordBuilder b,Function function,Registers values,NativeContext ctx,Label refused,Label unknown){
            functionOps.enter(b,function,values,ctx,refused,unknown);
            var plan=sectionProducer.staticImportInitialization();
            if(!plan.entries().isEmpty()){
                var root=protectedCalls.root(b,ctx.context(),unknown);
                R8NativeStaticImportInitialization.emit(b,root,plan,accepted.graph(),()->id("static-import"),refused,unknown);
            }
        }
        @Override public StepSlot step(R8WordBuilder b,NativeContext ctx,R8LegalIR.Operation operation,Label invalid){return actors.step(b,ctx,operation,invalid);}
        @Override public Reg cooperativeCheckpoint(R8WordBuilder b,NativeContext ctx,Admission admission,Label unknown){return R8NativeActorServices.cooperativeCheckpoint(b,ctx,actualLegal,admission,protectedCalls.cooperativeCheckpointAllowed(b),actors,Objects.requireNonNull(platform.taskCheckpoint(admission.operation())),unknown);}
        @Override public Reg observation(R8WordBuilder b,NativeContext ctx,Admission admission,String outcome,String diagnostic,Reg lane,Label invalid){return actors.observation(b,ctx,admission,outcome,diagnostic,lane,invalid);}
        @Override public void verifyHelperTrap(R8WordBuilder b,NativeContext ctx,Admission admission,Label invalid){actors.verifyHelperTrap(b,ctx,admission,invalid);}
        @Override public Reg observedFailureExit(R8WordBuilder b,NativeContext ctx,Admission admission,R8CallRuntime.Cause cause,Label invalid){return functionOps.observedFailureExit(b,ctx,admission,cause,invalid);}
        @Override public Reg observedCancellationExit(R8WordBuilder b,NativeContext ctx,Admission admission,Reg actualStopIntent,Reg blockedSourceObservation,Label unknown){return functionOps.observedCancellationExit(b,ctx,admission,actualStopIntent,blockedSourceObservation,unknown);}
        @Override public void verifyCallTerminal(R8WordBuilder b,NativeContext ctx,Admission admission,int status,Reg observation,Label invalid){actors.verifyCallTerminal(b,ctx,admission,status,observation,invalid);}
        @Override public void leave(R8WordBuilder b,Function function,NativeContext ctx,Slot result,Admission admission,Continuation continuation,Label invalid){functionOps.leave(b,function,ctx,result,admission,continuation,invalid);}
        @Override public void finalizeFrame(R8WordBuilder b,NativeContext ctx,int status,Label unknown){functionOps.finalizeFrame(b,ctx,status,unknown);}
        @Override public void symbolicConstant(R8WordBuilder b,NativeContext ctx,R8LegalIR.Operation operation,R8LogicalValue.Value value,Slot result,Label invalid){
            if(R8NativeValueLowering.emitBoundRawAddresses(b,result,value,sectionProducer::supportsDefinedAddress,
                    sectionProducer::definedAddress,()->id("defined-symbol-address-fixup"),invalid))return;
            if(java.util.Set.of(R8Product.Target.T_LX,R8Product.Target.T_LA,R8Product.Target.T_LR).contains(accepted.graph().target())&&R8NativeImmutableConstantLowering.supports(result,value,sectionProducer::supportsDefinedAddress)){
                var module=installation.resolved().resolution().modules().stream().filter(candidate->candidate.graph()==accepted.graph()).findFirst().orElseThrow(()->defect("Actual immutable constant module is unavailable"));
                R8NativeImmutableConstantLowering.emit(b,R8NativeCompilation.this.managed(b,ctx,invalid),module.key(),result,value,sectionProducer::supportsDefinedAddress,sectionProducer::definedAddress,()->id("defined-symbol-address-fixup"),invalid);return;
            }
            platform.symbolicConstant(b,ctx,operation,value,result,invalid);
        }
        @Override public void runtime(R8WordBuilder b,NativeContext ctx,R8LegalIR.Operation operation,Registers values,Admission admission,Continuation continuation,Label invalid){
            if(!operation.route().equals("RUNTIME")){functionOps.runtime(b,ctx,operation,values,admission,continuation,invalid);return;}
            if(operation.helpers().size()!=1||operation.node()==null)throw defect("Exact generated runtime helper occurrence required");Compiled plan=plans.compiled(operation.helpers().get(0));
            var invocation=protectedCalls.invocation(b,plan,invalid);if(invocation.compiled()!=plan)throw defect("Actual runtime call plan/target mismatch");
            var node=operation.node();Slot result=node.resultType()==null?null:values.value(node.id());
            R8NativeCallFrames.helper(b,accepted.graph(),ctx,operation,actors.catalog().site(operation),protectedCalls,invocation,values.operands(node),result,continuation,invalid,()->id("helper-call"));
        }
        @Override public void control(R8WordBuilder b,NativeContext ctx,Function function,R8LegalIR.Operation operation,Registers values,Admission admission,Continuation continuation,Label invalid){
            if(!operation.route().equals("RUNTIME")||operation.helpers().size()!=1)throw defect("Exact selected private control plan required");Compiled plan=plans.compiled(operation.helpers().get(0));if(!plan.algorithm().equals(operation.algorithm()))throw defect("Selected control algorithm differs");
            var doc=Json.obj("kind","NativeInlineControlPlan/1","typed_ir_ref",accepted.typedRef().wire(),"operation_id",operation.id(),"source",operation.source().wire(),"helper_ref",plan.ref().wire(),"helper_plan_bytes_ref",plan.planBytes().wire(),"guard_ref",plan.guard().wire(),"function_entry_ref",functionEntries.get(function.id()).ref().wire(),"control_edges",operation.edges(),"original_charge_ids",operation.charges().stream().map(R8LegalIR.Charge::id).toList());
            ContentRef bound=store.putBytes(id("inline-control-plan"),"application/json",Json.canonicalBytes(doc,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),checkpoint::check));if(inlineControlPlans.putIfAbsent(operation.id(),bound)!=null)throw defect("Repeated original inline control construction");platform.registerInlineControlPlan(plan,bound);
            functionOps.control(b,ctx,function,operation,plan,values,admission,continuation,invalid);
        }
        @Override public List<Reg> stageManagedPhi(R8WordBuilder b,NativeContext ctx,Slot source,Slot destination,R8LegalIR.Operation operation,R8NativeAggregateValueLowering.PhiOwners owners,Label invalid){
            var env=R8NativeCompilation.this.managed(b,ctx,invalid);R8NativeAggregateValueLowering.preflightPhi(b,operation.node(),source.managed(),env,platform.aggregateValueAuthority(operation,env),owners,invalid);return R8NativeValueLowering.snapshotActive(b,accepted.graph(),source,invalid);
        }
        @Override public void publishManagedPhi(R8WordBuilder b,NativeContext ctx,List<PendingPhi> actual,Label invalid){
            // The protected scope and descriptor identities are unchanged by same-frame SSA transfer. Every selected Phi input was checked and staged before any destination write.
            for(PendingPhi phi:actual){b.source(List.of(phi.operation().id()),List.of());R8NativeValueLowering.copy(b,phi.destination().registers(),phi.staged());}
        }
        @Override public R8NativeManagedLowering.Environment managed(R8WordBuilder b,NativeContext ctx,Function function,Label invalid){return R8NativeCompilation.this.managed(b,ctx,invalid).withOrdinaryLoans(functionOps.ordinaryEntryRows(b)).withDynamicLoans(functionOps.dynamicEntryRows(b)).withDynamicReadFrame(functionOps.dynamicReadRegistry(b));}
        @Override public Reg denied(R8WordBuilder b,NativeContext ctx,boolean gateClosed){return actors.denied(b,ctx,gateClosed);}
        @Override public Reg holdGateDenial(R8WordBuilder b,NativeContext ctx,Reg originalStatus,Label unknown){return functionOps.holdGateDenial(b,ctx,originalStatus,unknown);}
    }
    private final class HelperBoundary implements R8NativeHelperBody.Environment {
        private final Map<R8WordBuilder,R8NativeServiceConstruction> publishedServices=new java.util.IdentityHashMap<>();
        @Override public R8NativeHelperBody.Binding binding(R8LegalIR.Operation operation,Compiled compiled){var actual=protectedCalls.helperBinding(compiled);if(!actual.function().signature().equals(compiled.signature())||!actual.function().abi().equals(registry.targetAbi()))throw defect("Actual generated helper frame signature/ABI differs from its immutable call plan");return actual;}
        @Override public R8NativeValueFrame.Regions admit(R8WordBuilder b,NativeContext ctx,R8LegalIR.Operation operation,Compiled compiled,Label refused){return protectedCalls.admitHelper(b,ctx,operation,compiled,actors.catalog().site(operation),refused);}
        @Override public R8NativeHelperBody.BodyRoute route(R8LegalIR.Operation operation,Compiled compiled){
            var node=operation.node();var numeric=accepted.numeric().stream().filter(n->n.node().node()==node&&Objects.equals(n.function(),operation.source().function())).findFirst().orElse(null);
            if(R8NativeValueLowering.numeric(numeric))return R8NativeHelperBody.BodyRoute.NUMERIC;
            if(R8NativeManagedLowering.supports(accepted.graph(),node,compiled.args().slots().stream().map(R8NativeHelperPlans.SlotShape::type).toList()))return R8NativeHelperBody.BodyRoute.MANAGED;
            return R8NativeHelperBody.BodyRoute.TYPED_BOUNDARY;
        }
        @Override public R8NativeManagedLowering.Environment managed(R8WordBuilder b,NativeContext ctx,R8LegalIR.Operation operation,Label unknown){var actual=Objects.requireNonNull(functionEntries.get(operation.source().function()));return R8NativeCompilation.this.managed(b,ctx,unknown).withRetainedOrdinaryLoans(actual).withRetainedDynamicLoans(actual).withRetainedDynamicReadFrame(actual);}
        @Override public Reg boundary(R8WordBuilder b,NativeContext ctx,R8LegalIR.Operation operation,Compiled compiled,List<Slot> operands,Slot result,Label unknown){
            var node=operation.node();var types=operands.stream().map(Slot::type).toList();if(R8NativeCleanupLowering.supports(node)){
                var function=accepted.graph().functions().get(operation.source().function());var env=managed(b,ctx,operation,unknown);return R8NativeCleanupLowering.emit(b,cleanupRuntime(operation,function),protectedCalls,new R8NativeCleanupLowering.Request(env,function,node,operands,result),unknown);
            }if(node.opId().equals("exception.landing_pad")){
                if(operands.size()!=1||result==null)throw defect("Actual landing pad requires exact typed exception payload");var env=managed(b,ctx,operation,unknown);var binding=platform.landingPad(b,ctx,operation,env,unknown);if(binding.sourceSite()!=actors.catalog().site(operation))throw defect("Actual landing-pad semantic site differs");
                return R8NativeLandingPadLowering.emit(b,env,accepted.graph().functions().get(operation.source().function()),operation,operands.get(0),result,binding);
            }if(R8NativeAggregateValueLowering.supports(accepted.graph(),node,types)){
                var env=managed(b,ctx,operation,unknown);return R8NativeAggregateValueLowering.emit(b,node,operands.stream().map(Slot::managed).toList(),result==null?null:result.managed(),env,platform.aggregateValueAuthority(operation,env));
            }if(R8NativeArenaDispatch.supports(accepted.graph(),node,types)){
                var env=managed(b,ctx,operation,unknown);var binding=platform.arena(b,ctx,operation,env,unknown);if(!Objects.equals(binding.managed().dynamicFrameLoans(),env.dynamicFrameLoans())||!Objects.equals(binding.managed().frameLoans(),env.frameLoans())||!Objects.equals(binding.managed().dynamicReadFrame(),env.dynamicReadFrame()))throw defect("Actual arena binding omits current frame loan provenance");return R8NativeArenaDispatch.emit(b,node,operands.stream().map(Slot::managed).toList(),result==null?null:result.managed(),binding,actors.catalog().site(operation),unknown);
            }
            Function function=accepted.graph().functions().get(operation.source().function());if(R8NativeAddressLowering.supports(accepted.graph(),function,node,types)){
                var env=managed(b,ctx,operation,unknown);var binding=platform.address(b,ctx,operation,env,unknown);var current=actors.scope(b,ctx,unknown);
                R8NativeGuardLowering.equal(b,binding.actorGeneration(),current.generation(),unknown);R8NativeGuardLowering.constant(b,binding.sourceSite(),actors.catalog().site(operation),unknown);
                if(binding.ordinary()!=null){if(!Objects.equals(binding.ordinary().frameLoans(),env.frameLoans())||!Objects.equals(binding.ordinary().managed().dynamicFrameLoans(),env.dynamicFrameLoans())||!Objects.equals(binding.ordinary().managed().dynamicReadFrame(),env.dynamicReadFrame()))throw defect("Actual address binding omits the current frame loan population");R8NativeGuardLowering.equal(b,binding.ordinary().actorGeneration(),current.generation(),unknown);R8NativeGuardLowering.constant(b,binding.ordinary().sourceSite(),actors.catalog().site(operation),unknown);}
                return R8NativeAddressLowering.emit(b,accepted.graph(),function,node,operands.stream().map(Slot::managed).toList(),result==null?null:result.managed(),binding,unknown);
            }
            if(R8NativeOrdinaryDispatch.supports(accepted.graph(),node,types)){
                var env=managed(b,ctx,operation,unknown);var binding=platform.ordinary(b,ctx,operation,env,unknown);var current=actors.scope(b,ctx,unknown);
                if(!Objects.equals(binding.frameLoans(),env.frameLoans())||!Objects.equals(binding.managed().dynamicFrameLoans(),env.dynamicFrameLoans())||!Objects.equals(binding.managed().dynamicReadFrame(),env.dynamicReadFrame()))throw defect("Actual ordinary binding omits the current frame loan population");
                R8NativeGuardLowering.equal(b,binding.actorGeneration(),current.generation(),unknown);R8NativeGuardLowering.constant(b,binding.sourceSite(),actors.catalog().site(operation),unknown);
                return R8NativeOrdinaryDispatch.emit(b,node,operands.stream().map(Slot::managed).toList(),result==null?null:result.managed(),binding,actors.catalog().site(operation),unknown);
            }
            if(R8NativeUnsafeLowering.supports(accepted.graph(),node,types)){
                var env=managed(b,ctx,operation,unknown);var binding=platform.unsafe(b,ctx,operation,env,operands,unknown);var current=actors.scope(b,ctx,unknown);
                if(!ctx.equals(binding.context()))throw defect("Actual raw binding context differs");
                R8NativeGuardLowering.equal(b,binding.actor(),current.actor(),unknown);R8NativeGuardLowering.equal(b,binding.actorGeneration(),current.generation(),unknown);R8NativeGuardLowering.equal(b,binding.scope(),current.scope(),unknown);
                R8NativeGuardLowering.constant(b,binding.sourceSite(),actors.catalog().site(operation),unknown);R8NativeGuardLowering.constant(b,binding.capabilityType(),registry.type(types.get(types.size()-1).id()),unknown);
                return R8NativeUnsafeLowering.emit(b,accepted.graph(),node,operands.stream().map(Slot::managed).toList(),result==null?null:result.managed(),binding,unknown);
            }
            if(R8AtomicDomain.supports(node.opId())){
                var actual=atomicDomain.binding(accepted.graph(),accepted.graph().functions().get(operation.source().function()),node);
                if(actual.managed()&&packedAtomic(actual.request(),operands,result))return managedAtomic(b,ctx,operation,actual,operands,result,unknown);
                if(!actual.managed()&&actual.request().fence())return nativeFence(b,ctx,operation,actual,operands,result,unknown);
                if(!actual.managed()&&!actual.request().fence()&&Objects.equals(actual.route().carrierBits(),64)&&List.of(BigInteger.valueOf(8),BigInteger.valueOf(16),BigInteger.valueOf(32)).contains(actual.request().width())&&packedAtomic(actual.request(),operands,result))return taggedAtomic(b,ctx,operation,actual,operands,result,unknown);
                if(!actual.route().baseline()&&actual.route().additionalProof()!=null&&actual.route().additionalProof().present())return platform.additionalAtomic(b,ctx,operation,compiled,actual,operands,result,unknown);
                throw defect("Accepted baseline atomic capability lacks an actual selected native lowering: "+operation.opcode()+"/"+actual.route().id());
            }
            String service=R8ServiceRegistry.selected(node);
            if(service!=null&&!R8ServiceRegistry.managedVector(node)){
                var actual=serviceDomain.binding(accepted,operation.source().function(),node.id());if(!actual.serviceId().equals(service))throw defect("Actual typed service route differs");
                var foreign=service.equals("call.foreign")?new R8NativeServiceLowering.ForeignBoundary(abiDomain.foreignBinding(accepted,operation.source().function(),node.id()),foreignAuthority):null;
                var installed=platform.compilerInstallation();var source=new R8NativeServiceConstruction.Context(store,installed.grant(),accepted,operation,actual,compiled,layouts,registry,sectionProducer,installed.authorization(),resourceProfile,resourceLedger,installed.guard(),installed.runtime(),id("service-construction"),checkpoint);
                ServiceInputs inputs=Objects.requireNonNull(platform.serviceInputs(source));if(!budget.numericLimits().equals(inputs.grant().profile().numericLimits())||!budget.aggregateLimits().equals(inputs.grant().profile().aggregateLimits())||!source.grant().equals(inputs.grant())||!source.authorization().equals(inputs.authorization())||!source.guard().equals(inputs.guard())||!source.runtimeProfile().equals(inputs.runtimeProfile()))throw defect("Actual native service grant or resource limits differ from admitted compiler profile");
                var construction=new R8NativeServiceConstruction(source,inputs.registration(),inputs.authority());
                var bound=R8NativeServiceLowering.construct(store,budget,id("service-plan"),actual,accepted.graph().target(),compiled,registry,layouts,construction,foreign);platform.registerServicePlan(compiled,bound.reference());
                if(publishedServices.putIfAbsent(b,construction)!=null)throw defect("Actual native helper has more than one terminal publication occurrence");
                var bank=construction.values(b,bound,operands,result);if(!bank.result().equals(result==null?List.of():result.registers()))throw defect("Native service result register population differs");var actor=actors.scope(b,ctx,unknown);var env=managed(b,ctx,operation,unknown);var arena=(R8NativeExternalRegionLowering.supportsService(service)||R8NativeMemoryService.supportsService(service))?platform.arena(b,ctx,operation,env,unknown).runtime():null;return R8NativeServiceLowering.emit(b,ctx,actor,env,arena,operands,bound,bank,actors.activeAdmission(b,ctx,operation,unknown),plans,protectedCalls);
            }
            throw defect("Accepted mandatory runtime operation lacks a product-owned typed lowering: "+operation.opcode()+"/"+types.stream().map(aic.R8TypedCore.Type::id).toList());
        }
        @Override public void afterBoundaryPublication(R8WordBuilder b,NativeContext ctx,R8LegalIR.Operation operation,Compiled compiled,R8NativeValueFrame.FrameAccess frame,List<Slot> result,Label unknown){
            var terminal=publishedServices.remove(b);if(terminal!=null)terminal.published(b,ctx,frame,result,unknown);
        }
        @Override public void trap(R8WordBuilder b,NativeContext ctx,R8LegalIR.Operation operation,Compiled compiled,String diagnostic,Reg lane){
            Label unknown=b.label("helper-trap-evidence-unknown"),proved=b.label("helper-trap-evidence-closed");actors.helperTrap(b,ctx,operation,diagnostic,lane,unknown);b.jump(proved);b.mark(unknown);b.status(2);b.mark(proved);
        }
        @Override public void nested(R8WordBuilder b,NativeContext ctx,R8LegalIR.Operation operation,Compiled child,List<Reg> operands,List<Reg> results){platform.nested(b,ctx,operation,child,operands,results);}
    }
    @Override public List<FunctionBody> helpers(R8LegalIR.Result legal,R8LoweringPasses.Prepared prepared){
        if(legal!=actualLegal||prepared.legal()!=legal)throw defect("Actual common helper route lacks matching source legalization");List<FunctionBody> result=new ArrayList<>();HelperBoundary environment=new HelperBoundary();LifecycleInputs lifecycle=null;R8NativeModuleLifecycleLowering.BoundPlan modulePlan=null;
        for(R8LegalIR.Operation op:legal.operations())if(op.route().equals("RUNTIME")){
            checkpoint.check();if(op.node()==null){
                if(!List.of("module.init","module.fini").contains(op.opcode())||op.helpers().size()!=1)throw defect("Actual runtime metadata has no adopted lifecycle route");
                if(lifecycle==null){lifecycle=compilerMaterial.lifecycleInputs();modulePlan=R8NativeModuleLifecycleLowering.bind(store,lifecycle.resolution(),legal,lifecycle.calls(),checkpoint);platform.registerModuleLifecycle(modulePlan);}
                Compiled helper=plans.compiled(op.helpers().get(0));FunctionBody body=R8NativeModuleLifecycleLowering.select(legal,accepted,op,modulePlan,lifecycle.environment(),protectedCalls,checkpoint);if(!body.function().id().equals(helper.id())||!body.function().signatureRef().equals(helper.signature())||!body.function().abiProfile().equals(registry.targetAbi()))throw defect("Actual module lifecycle body differs from selected helper plan");result.add(body);continue;
            }if(op.node().terminator()){if(!inlineControlPlans.containsKey(op.id()))throw defect("Actual original runtime control plan has no product-owned inline body");continue;}
            for(ContentRef ref:op.helpers())result.add(R8NativeHelperBody.select(legal,accepted,op,plans.compiled(ref),environment,checkpoint));
        }
        result.addAll(platform.serviceBodies());
        if(sectionProducer.staticImportLoaderRequired())result.add(R8NativeWindowsStaticInitializer.select(legal,sectionProducer,
                compilerMaterial.compilerPreflight(),accepted.typedRef(),()->id("static-import-loader"),checkpoint));
        result.addAll(protectedCalls.publicWrappers(legal,functionEntries));
        result.addAll(protectedCalls.actorWorkerBodies(legal));
        if(protectedCalls.startupRequired()&&lifecycle==null){
            lifecycle=compilerMaterial.lifecycleInputs();modulePlan=R8NativeModuleLifecycleLowering.bind(store,lifecycle.resolution(),legal,lifecycle.calls(),checkpoint);platform.registerModuleLifecycle(modulePlan);
        }
        if(protectedCalls.startupRequired())result.addAll(protectedCalls.startupBodies(legal,modulePlan,lifecycle.environment()));
        return List.copyOf(result);
    }
    @Override public R8Lowering.Sections sections(R8LegalIR.Result legal,R8AggregateDomain.StaticData data,List<FunctionBody> functions){return sectionProducer.sections(legal,data,functions);}
    @Override public R8Lowering.FrameRequirements frame(FunctionBody body){return sectionProducer.frame(body);}
}
