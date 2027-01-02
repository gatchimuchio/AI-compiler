package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.Compiled;
import aic.R8NativeHelperPlans.SlotShape;
import aic.R8NativeServiceLowering.*;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Type;

import java.util.*;
import static aic.R8NativeServiceLowering.*;

/** Compiler-owned native service material producer for an exact accepted source occurrence. */
final class R8NativeServiceConstruction implements Construction {
    record Context(R8EvidenceStore store,R8Policy.Grant grant,R8SemanticValidation.Accepted accepted,R8LegalIR.Operation operation,
                   R8ServiceDomain.Binding binding,Compiled helper,R8LogicalLayout.Layouts layouts,R8NativeHelperPlans.RegistryBinding registry,R8NativeSectionProducer sections,
                   ContentRef authorization,ContentRef resourceProfile,ContentRef resourceLedger,ContentRef guard,ContentRef runtimeProfile,
                   String prefix,R8SymbolJson.Checkpoint checkpoint){
        Context{for(Object o:List.of(store,grant,accepted,operation,binding,helper,layouts,registry,sections,authorization,resourceProfile,resourceLedger,guard,runtimeProfile,prefix,checkpoint))Objects.requireNonNull(o);}
    }
    enum SymbolRole { RESULT_ASSEMBLER, ENDPOINT_ADAPTER }
    /** The helper key must already resolve to this actual typed native symbol in the normal compiler call registry. */
    record RegisteredSymbol(SymbolRole role,String helperKey,R8NativeSectionProducer.SymbolSpec symbol,ContentRef definition,ContentRef registration,R8NativeServiceAdapterCall.Source transport){
        RegisteredSymbol{Objects.requireNonNull(role);nonempty(helperKey);Objects.requireNonNull(symbol);Objects.requireNonNull(definition);Objects.requireNonNull(registration);Objects.requireNonNull(transport);}
    }
    record EndpointRegistration(Map<String,Object> endpoint,ContentRef registration,RegisteredSymbol adapter,R8NativeStandardEndpointCall.Source directEndpoint){
        EndpointRegistration{endpoint=Map.copyOf(endpoint);Objects.requireNonNull(registration);require(adapter==null||directEndpoint==null,"Actual endpoint has ambiguous private adapter and direct call route");}
        EndpointRegistration(Map<String,Object> endpoint,ContentRef registration,RegisteredSymbol adapter){this(endpoint,registration,adapter,null);}
    }
    @FunctionalInterface interface NativeFactory<P,R> {R bind(P actualProvider,Map<String,R8NativeStandardEndpointCall.Registered> admittedDirectEndpoints);}
    /** Factory is supplied by the installed native provider for this service. A typed bound provider is created by the existing lowering validator. */
    record RuntimeBinding<P,R>(Class<P> providerType,Class<R> runtimeType,ContentRef actualRegistration,NativeFactory<P,R> factory){
        RuntimeBinding{Objects.requireNonNull(providerType);Objects.requireNonNull(runtimeType);Objects.requireNonNull(actualRegistration);Objects.requireNonNull(factory);}
        Object instantiate(Object provider,Map<String,R8NativeStandardEndpointCall.Registered> admittedDirectEndpoints){return runtimeType.cast(Objects.requireNonNull(factory.bind(providerType.cast(provider),Map.copyOf(admittedDirectEndpoints))));}
    }
    record Registration(ContentRef provider,ContentRef actualSelection,ContentRef reservation,ContentRef actualObservationPlan,
                        ContentRef actualContinuationPlan,ContentRef actualResultPlan,RegisteredSymbol resultAssembler,
                        R8NativeServiceResultAssembler.Source productAssembler,List<EndpointRegistration> endpoints,RuntimeBinding<?,?> runtime){
        Registration{for(Object value:List.of(provider,actualSelection,reservation,actualObservationPlan,actualContinuationPlan,actualResultPlan,runtime))Objects.requireNonNull(value);require((resultAssembler==null)!=(productAssembler==null),"Select exactly one actual native provider adapter or product-owned typed result assembler");endpoints=List.copyOf(endpoints);}
        Registration(ContentRef provider,ContentRef actualSelection,ContentRef reservation,ContentRef actualObservationPlan,ContentRef actualContinuationPlan,ContentRef actualResultPlan,RegisteredSymbol resultAssembler,List<EndpointRegistration> endpoints,RuntimeBinding<?,?> runtime){this(provider,actualSelection,reservation,actualObservationPlan,actualContinuationPlan,actualResultPlan,resultAssembler,null,endpoints,runtime);}
    }
    @FunctionalInterface interface TerminalObserverBinding {R8NativeServiceResultAssembler.Source bind(R8NativeServiceTerminalGeometry.Prepared prepared);}
    record InstalledTerminalObserver(ContentRef adoptedCountSpecialization,TerminalObserverBinding actual){InstalledTerminalObserver{Objects.requireNonNull(actual);}}
    /** Physically installed provider materials only. AICompiler creates the per-occurrence compile-plan registration. */
    record InstalledRegistration(ContentRef provider,ContentRef reservation,ContentRef actualObservationPlan,ContentRef actualContinuationPlan,
                                 ContentRef actualResultPlan,RegisteredSymbol resultAssembler,R8NativeServiceResultAssembler.Source productAssembler,
                                 List<EndpointRegistration> endpoints,RuntimeBinding<?,?> runtime,InstalledTerminalObserver terminalObserver){
        InstalledRegistration{for(Object value:List.of(provider,reservation,actualObservationPlan,actualContinuationPlan,actualResultPlan,runtime))Objects.requireNonNull(value);require((resultAssembler!=null?1:0)+(productAssembler!=null?1:0)+(terminalObserver!=null?1:0)==1,"Actual installed result provider selection unavailable or ambiguous");endpoints=List.copyOf(endpoints);}
        InstalledRegistration(ContentRef provider,ContentRef reservation,ContentRef actualObservationPlan,ContentRef actualContinuationPlan,ContentRef actualResultPlan,RegisteredSymbol resultAssembler,R8NativeServiceResultAssembler.Source productAssembler,List<EndpointRegistration> endpoints,RuntimeBinding<?,?> runtime){this(provider,reservation,actualObservationPlan,actualContinuationPlan,actualResultPlan,resultAssembler,productAssembler,endpoints,runtime,null);}
    }
    /** Installed real compiler registry and protected provider authority. These checks must independently resolve the actual definition, not accept a worker claim. */
    interface Authority {
        void verifyProvider(Context context,SelectedRecipe recipe,Registration selected);
        void verifySymbol(Context context,SelectedRecipe recipe,RegisteredSymbol symbol);
        void verifyEndpoint(Context context,SelectedRecipe recipe,EndpointRegistration selected);
        void verifyRuntime(Context context,SelectedRecipe recipe,RuntimeBinding<?,?> registration,Object actualProvider,Object actualRuntime);
        default void registeredAdapter(Context context,RegisteredSymbol symbol,R8NativeServiceAdapterCall.Registered actual){}
        default void beforeTerminalReservation(R8WordBuilder b,Context context,R8NativeGuardLowering.NativeContext caller,R8NativeFrameAdmission.Root root,R8NativeSelector.Admission original,R8NativeServiceTerminalReceipt.Snapshot source,List<Reg> orderedOperands,R8MachineIR.Label unavailable){}
    }
    private enum Family {SYNC,SCALAR,IDENTITY,VECTOR,COUNTED,TLS,REGION,STREAM,TIME,ACTOR,MEMORY,OBSERVED,FOREIGN}
    private record Shape(Family family,List<String> orderedRoles,String primaryRole,int resultCount){Shape{orderedRoles=List.copyOf(orderedRoles);}}
    /** slot is actual helper argument occurrence index, piece=-1 projects its complete logical value. */
    private record Source(int slot,int piece){}
    private final Context c;
    private Registration actual;
    private final InstalledRegistration installed;
    private final Authority authority;
    private final R8Budget.Profile budget;
    private final Map<String,EndpointRegistration> endpoints=new LinkedHashMap<>();
    private final Map<String,R8NativeServiceAdapterCall.Registered> adapterCalls=new LinkedHashMap<>();
    private final Map<String,R8NativeStandardEndpointCall.Registered> directEndpoints=new LinkedHashMap<>();
    private R8NativeServiceResultAssembler.Plan productAssembler;
    private SelectedRecipe selected;
    private Shape shape;
    private Map<String,Source> sources;
    private Map<String,String> roleIds;
    private PlanMaterials materials;
    private long ordinal;

    R8NativeServiceConstruction(Context context,Registration actual,Authority authority){
        this(context,Objects.requireNonNull(actual),null,authority);
    }
    R8NativeServiceConstruction(Context context,InstalledRegistration installed,Authority authority){
        this(context,null,Objects.requireNonNull(installed),authority);
    }
    private R8NativeServiceConstruction(Context context,Registration actual,InstalledRegistration installed,Authority authority){
        c=Objects.requireNonNull(context);this.actual=actual;this.installed=installed;this.authority=Objects.requireNonNull(authority);budget=c.grant().profile();
        require(c.accepted().graph()==c.binding().context().graph()&&c.layouts().graph()==c.accepted().graph()&&c.accepted().graph().target()==c.grant().target()&&c.operation().node()==c.binding().context().node().node()
                &&Objects.equals(c.operation().source().function(),c.binding().context().function().id())&&c.operation().helpers().contains(c.helper().ref())&&"RUNTIME".equals(c.operation().route()),"Actual native service construction does not bind accepted typed source/helper");
        verifyActualSource();
        for(EndpointRegistration endpoint:actual==null?installed.endpoints():actual.endpoints())require(endpoints.putIfAbsent(text(endpoint.endpoint(),"endpoint_id"),endpoint)==null,"Duplicate actual native endpoint registration");
    }
    private void verifyActualSource(){
        check();c.store().requireGuardedAdmission(c.guard(),c.authorization(),c.resourceProfile());require(c.grant().authorizationDigest().equals(c.authorization().sha256()),"Actual native service authorization differs");
        for(ContentRef ref:List.of(c.authorization(),c.guard(),c.resourceProfile(),c.resourceLedger(),c.runtimeProfile(),c.accepted().typedRef(),c.registry().registryRef(),c.binding().ref(),c.helper().ref(),c.helper().signature(),c.helper().guard(),c.helper().resource(),c.helper().planBytes(),c.helper().args().ref(),c.helper().result().ref(),c.operation().attributes(),c.operation().algorithm(),c.operation().effectOrder()))present(ref);
        require(c.binding().document().equals(c.store().readJson(c.binding().ref()))&&Arrays.equals(c.helper().bytes(),c.store().readVerified(c.helper().planBytes())),"Actual service binding/helper immutable content differs");
        Map<String,Object> signature=c.store().readJson(c.helper().signature()),guard=c.store().readJson(c.helper().guard());
        require(c.operation().id().equals(signature.get("operation_id"))&&c.accepted().typedRef().wire().equals(signature.get("accepted_typed_ir"))&&c.operation().source().wire().equals(signature.get("source"))&&c.registry().registryRef().wire().equals(signature.get("protected_registry_ref"))&&c.registry().targetAbi().equals(signature.get("target_abi"))&&c.helper().args().ref().wire().equals(signature.get("args_layout_ref"))&&c.helper().result().ref().wire().equals(signature.get("result_layout_ref"))&&c.operation().id().equals(guard.get("operation_id"))&&c.accepted().typedRef().wire().equals(guard.get("typed_ir_ref")),"Actual service helper source/argument/guard frame identity differs");
        for(ContentRef ref:c.binding().parents())present(ref);
        require(c.helper().result().slots().size()==1&&c.helper().result().slots().get(0).type().equals(c.binding().resultType()),"Actual native service result frame does not match accepted EffectOutcome");
    }

    @Override public synchronized PlanMaterials materials(SelectedRecipe recipe,R8ServiceDomain.Binding binding,Compiled helper){
        require(materials==null&&selected==null&&binding==c.binding()&&helper==c.helper()&&recipe.target()==c.grant().target()&&recipe.serviceId().equals(binding.serviceId()),"Exact native service occurrence preselection is required once");
        selected=recipe;if(actual==null)actual=publishSelection(installed);verifySelectedRecipe(recipe);verifyProvider();shape=shape();sources=bindSources(shape);roleIds=names(shape,sources);
        for(EndpointRegistration endpoint:actual.endpoints())if(endpoint.directEndpoint()!=null){String endpointId=text(endpoint.endpoint(),"endpoint_id");directEndpoints.put(endpointId,R8NativeStandardEndpointCall.register(c,recipe,endpoint.endpoint(),endpoint.directEndpoint(),id("native-direct-endpoint")));}
        List<String> input=shape.orderedRoles().stream().map(roleIds::get).toList(),output=new ArrayList<>();for(int i=0;i<shape.resultCount();i++)output.add("transition-result-"+i);
        List<String> selectedEndpoints=actual.endpoints().stream().map(e->text(e.endpoint(),"endpoint_id")).toList();
        ContentRef transition=switch(shape.family()){
            case SYNC->R8NativeServiceLowering.syncKernel(c.store(),budget,id("transition-kernel"),recipe,TRANSITION_STEP,actual.provider(),roleIds,output,selectedEndpoints);
            case SCALAR->R8NativeServiceLowering.scalarKernel(c.store(),budget,id("transition-kernel"),recipe,TRANSITION_STEP,actual.provider(),roleIds,output);
            case IDENTITY->R8NativeServiceLowering.identityKernel(c.store(),budget,id("transition-kernel"),recipe,TRANSITION_STEP,actual.provider(),roleIds,output,selectedEndpoints);
            case VECTOR->R8NativeServiceLowering.vectorKernel(c.store(),budget,id("transition-kernel"),recipe,TRANSITION_STEP,actual.provider(),roleIds,output);
            default->R8NativeServiceLowering.selectedKernel(c.store(),budget,id("transition-kernel"),kernelKind(shape.family()),recipe,TRANSITION_STEP,actual.provider(),roleIds,output,selectedEndpoints);
        };
        if(shape.family()==Family.SCALAR||shape.family()==Family.VECTOR)require(selectedEndpoints.isEmpty(),"Managed external memory boundary cannot add an unselected direct native endpoint");
        ContentRef resource=retain("resource-plan",base("NATIVE_SERVICE_RESOURCE_PLAN",Json.obj("actual_helper_resource_ref",helper.resource().wire(),"actual_resource_profile_ref",c.resourceProfile().wire(),"actual_resource_ledger_ref",c.resourceLedger().wire(),"actual_provider_reservation_plan_ref",actual.reservation().wire(),"actual_service_resource_profile",binding.document().get("resource"),"immutable_argument_frame_ref",helper.args().ref().wire(),"immutable_result_frame_ref",helper.result().ref().wire(),"endpoint_bounds",actual.endpoints().stream().map(e->Json.obj("endpoint_id",e.endpoint().get("endpoint_id"),"max_native_starts",e.endpoint().get("max_native_starts"),"finite_resource_bound_ref",e.endpoint().get("finite_resource_bound_ref"))).toList(),"runtime_reservation","NOT_RUN")));
        ContentRef guard=retain("guard-plan",base("NATIVE_SERVICE_GUARD_PLAN",Json.obj("actual_guard_binding_ref",c.guard().wire(),"actual_authorization_ref",c.authorization().wire(),"accepted_guard_plan_ref",helper.guard().wire(),"actual_guard_obligations",c.operation().guards(),"actual_service_authorization_profile",binding.document().get("authorization"),"actual_capability_kind",binding.document().get("capability_kind"),"actual_rights_class",binding.document().get("rights_class"),"scope_policy",binding.document().get("scope_policy"),"owner_policy",binding.document().get("owner_policy"),"lifetime_policy",binding.document().get("lifetime_policy"),"runtime_guard","NOT_RUN")));
        ContentRef observation=retain("observation-plan",base("NATIVE_SERVICE_OBSERVATION_PLAN",Json.obj("actual_provider_observer_plan_ref",actual.actualObservationPlan().wire(),"actual_service_observability_profile",binding.document().get("observability"),"actual_source_effect_order_ref",c.operation().effectOrder().wire(),"transition_result_ids",output,"outcome_observations",List.of("COMPLETED","KNOWN_ERROR","PARTIAL","NOT_STARTED","UNKNOWN"),"runtime_observation","NOT_RUN")));
        ContentRef continuation=retain("continuation-plan",base("NATIVE_SERVICE_CONTINUATION_PLAN",Json.obj("actual_provider_continuation_plan_ref",actual.actualContinuationPlan().wire(),"actual_provider_result_plan_ref",actual.actualResultPlan().wire(),"actual_observation_plan_ref",observation.wire(),"effect_order_profile",binding.document().get("effect_order"),"idempotency_profile",binding.document().get("idempotency"),"effect_domain",binding.d(),"result_type",binding.resultType().id(),"complete_type",binding.t(),"error_type",binding.e(),"partial_type",binding.p(),"runtime_continuation","NOT_RUN")));
        ContentRef transitionBound=retain("transition-bound",base("NATIVE_SERVICE_TRANSITION_BOUND",Json.obj("actual_kernel_ref",transition.wire(),"actual_provider_ref",actual.provider().wire(),"actual_runtime_registration_ref",actual.runtime().actualRegistration().wire(),"actual_resource_plan_ref",resource.wire(),"actual_guard_plan_ref",guard.wire(),"argument_occurrences",shape.orderedRoles().stream().map(role->sourceWire(role,sources.get(role))).toList(),"transition_result_ids",output,"endpoint_registration_refs",actual.endpoints().stream().map(e->e.registration().wire()).toList(),"actual_direct_endpoint_call_refs",directEndpoints.values().stream().map(e->e.reference().wire()).toList(),"runtime_transition","NOT_RUN")));
        List<String> typed=typedIds();ContentRef resultAssembler,assemblerDefinition,adapterTransport;
        if(actual.productAssembler()!=null){
            productAssembler=R8NativeServiceResultAssembler.construct(c,recipe,actual.productAssembler(),output,typed,id("product-result-assembly"));resultAssembler=productAssembler.reference();assemblerDefinition=productAssembler.reference();adapterTransport=ContentRef.notCreated("Product-owned typed result assembled directly in the accepted native helper body");
        }else{R8NativeServiceAdapterCall.Registered assembler=registerAdapter(actual.resultAssembler(),SymbolRole.RESULT_ASSEMBLER,output,typed);resultAssembler=actual.resultAssembler().registration();assemblerDefinition=actual.resultAssembler().definition();adapterTransport=assembler.publication();}
        for(EndpointRegistration endpoint:actual.endpoints())if(endpoint.adapter()!=null){RegisteredSymbol adapter=endpoint.adapter();present(adapter.transport().actualTransportContract());Map<String,Object> transport=c.store().readJson(adapter.transport().actualTransportContract());registerAdapter(adapter,SymbolRole.ENDPOINT_ADAPTER,Json.array(transport.get("argument_value_ids")).stream().map(Json::text).toList(),Json.array(transport.get("result_value_ids")).stream().map(Json::text).toList());}
        ContentRef resultBound=retain("result-bound",base("NATIVE_SERVICE_RESULT_BOUND",Json.obj("actual_assembler_registration_ref",assemblerRegistration().wire(),"actual_assembler_definition_ref",assemblerDefinition.wire(),"actual_registered_adapter_transport_ref",adapterTransport.wire(),"actual_result_plan_ref",actual.actualResultPlan().wire(),"actual_transition_bound_ref",transitionBound.wire(),"actual_observation_plan_ref",observation.wire(),"actual_continuation_plan_ref",continuation.wire(),"actual_result_layout_ref",helper.result().ref().wire(),"transition_result_ids",output,"result_ids",typed,"runtime_assembly","NOT_RUN")));
        boolean foreign=shape.family()==Family.FOREIGN;
        materials=new PlanMaterials(transition,transitionBound,input,output,resultAssembler,resultBound,resource,guard,observation,continuation,foreign?actual.endpoints().stream().map(EndpointRegistration::endpoint).toList():List.of());return materials;
    }
    private Registration publishSelection(InstalledRegistration physical){
        R8NativeServiceResultAssembler.Source product=physical.productAssembler();
        if(physical.terminalObserver()!=null){
            var terminal=R8NativeServiceTerminalGeometry.compile(c,selected,physical.terminalObserver().adoptedCountSpecialization(),id("terminal-transport-layout"));
            product=Objects.requireNonNull(physical.terminalObserver().actual().bind(terminal));product.authority().verifyRegistration(c,selected,product);
        }
        require(product!=null&&product.authority() instanceof R8NativeServiceTerminalTransport,"Actual adopted protected terminal observer unavailable from installed service provider");
        ContentRef assembler=product.registration();
        for(ContentRef ref:List.of(physical.provider(),physical.reservation(),physical.actualObservationPlan(),physical.actualContinuationPlan(),physical.actualResultPlan(),physical.runtime().actualRegistration(),assembler))present(ref);
        for(EndpointRegistration endpoint:physical.endpoints())present(endpoint.registration());
        ContentRef actual=retain("selected-native-service-construction",Json.obj("schema","AIC.NativeServiceConstructionAdmission/1","state","COMPILE_PLAN","service_id",selected.serviceId(),"target",selected.target().id,"operation_id",c.operation().id(),"selected_route_ref",selected.recipeRef().wire(),"service_binding_ref",c.binding().ref().wire(),"helper_ref",c.helper().ref().wire(),"actual_provider_ref",physical.provider().wire(),"actual_reservation_plan_ref",physical.reservation().wire(),"actual_observation_plan_ref",physical.actualObservationPlan().wire(),"actual_continuation_plan_ref",physical.actualContinuationPlan().wire(),"actual_result_plan_ref",physical.actualResultPlan().wire(),"actual_runtime_registration_ref",physical.runtime().actualRegistration().wire(),"actual_result_assembler_registration_ref",assembler.wire(),"endpoint_registration_refs",physical.endpoints().stream().map(e->e.registration().wire()).toList()));
        return new Registration(physical.provider(),actual,physical.reservation(),physical.actualObservationPlan(),physical.actualContinuationPlan(),physical.actualResultPlan(),null,product,physical.endpoints(),physical.runtime());
    }
    private void verifySelectedRecipe(SelectedRecipe recipe){
        byte[] bindingBytes=R8Product.current().exactRowAsset("DP15_FinalStandardServicePlanBindings.jsonl","id",recipe.serviceId()+"@"+recipe.target().id);
        Map<String,Object> binding=Json.object(Json.parse(bindingBytes));byte[] recipeBytes=R8Product.current().exactRowAsset("DP15_FinalStandardServicePlanBindingsRecipes.jsonl","service_id",recipe.serviceId());Map<String,Object> template=Json.object(Json.parse(recipeBytes));
        require(recipe.serviceId().equals(binding.get("service_id"))&&recipe.target().id.equals(binding.get("target"))&&recipe.route().equals(binding.get("route_kind"))&&recipe.route().equals(template.get("route_kind"))&&recipe.orderedSteps().equals(Json.array(template.get("ordered_template_steps")))&&recipe.orderedSteps().equals(Json.array(binding.get("ordered_plan_steps"))),"Actual selected native service recipe differs from adopted rows");
        List<Map<String,Object>> expectedGroups=new ArrayList<>();for(Object raw:Json.array(binding.get("native_endpoint_refs"))){Map<String,Object> endpoint=Json.object(raw),group=Json.object(endpoint.get("group_ref"));require("DP15_FinalStandardServicePlanBindingsEndpoints.jsonl".equals(group.get("path")),"Unexpected native endpoint registry scope");byte[] exact=R8Product.current().exactRowAsset(text(group,"path"),"id",text(group,"id"));require(Archive.sha256(exact).equals(group.get("sha256_no_lf")),"Frozen endpoint group digest differs");Map<String,Object> row=new LinkedHashMap<>(endpoint);row.put("verified_group",Json.object(Json.parse(exact)));expectedGroups.add(Map.copyOf(row));}
        require(expectedGroups.equals(recipe.allowedEndpointRows()),"Actual native endpoint allowed-template population differs");
        List<Map<String,Object>> admitted;
        if(recipe.serviceId().equals("call.foreign")){present(recipe.recipeRef());require(Arrays.equals(c.store().readVerified(recipe.recipeRef()),recipeBytes),"Exact explicit foreign recipe differs");admitted=actual.endpoints().stream().map(EndpointRegistration::endpoint).toList();require(admitted.size()==1,"Actual registered foreign boundary endpoint unavailable");}
        else{var standard=R8StandardServiceRoute.verify(c.store(),budget,c.binding(),recipe.target());require(standard.reference().equals(recipe.recipeRef()),"Actual standard native route descriptor differs");admitted=Json.array(standard.document().get("selected_endpoints")).stream().map(Json::object).toList();}
        require(admitted.equals(actual.endpoints().stream().map(EndpointRegistration::endpoint).toList()),"Actual selected native endpoint registrations differ from bound service route");
        for(EndpointRegistration endpoint:actual.endpoints())verifyEndpointRegistration(endpoint);
    }
    private void verifyProvider(){
        for(ContentRef ref:List.of(actual.provider(),actual.actualSelection(),actual.reservation(),actual.actualObservationPlan(),actual.actualContinuationPlan(),actual.actualResultPlan(),actual.runtime().actualRegistration(),assemblerRegistration()))present(ref);
        Map<String,Object> provider=c.store().readJson(actual.provider()),proof=c.store().readJson(actual.actualSelection()),runtime=c.store().readJson(actual.runtime().actualRegistration());
        require("AIC.NativeServiceConstructionAdmission/1".equals(proof.get("schema"))&&"COMPILE_PLAN".equals(proof.get("state"))&&selected.serviceId().equals(proof.get("service_id"))&&selected.target().id.equals(proof.get("target"))&&c.operation().id().equals(proof.get("operation_id"))&&selected.recipeRef().wire().equals(proof.get("selected_route_ref"))
                &&c.binding().ref().wire().equals(proof.get("service_binding_ref"))&&c.helper().ref().wire().equals(proof.get("helper_ref"))&&actual.provider().wire().equals(proof.get("actual_provider_ref"))&&actual.reservation().wire().equals(proof.get("actual_reservation_plan_ref"))&&actual.actualObservationPlan().wire().equals(proof.get("actual_observation_plan_ref"))&&actual.actualContinuationPlan().wire().equals(proof.get("actual_continuation_plan_ref"))&&actual.actualResultPlan().wire().equals(proof.get("actual_result_plan_ref"))&&actual.runtime().actualRegistration().wire().equals(proof.get("actual_runtime_registration_ref"))&&assemblerRegistration().wire().equals(proof.get("actual_result_assembler_registration_ref"))&&actual.endpoints().stream().map(e->e.registration().wire()).toList().equals(proof.get("endpoint_registration_refs")),"Actual guarded native service construction registration differs");
        if(actual.productAssembler()!=null){Map<String,Object> observer=c.store().readJson(actual.productAssembler().registration());require(actual.provider().wire().equals(observer.get("actual_provider_ref"))&&actual.actualObservationPlan().wire().equals(observer.get("actual_observation_plan_ref"))&&actual.actualContinuationPlan().wire().equals(observer.get("actual_continuation_plan_ref"))&&actual.actualResultPlan().wire().equals(observer.get("actual_result_plan_ref")),"Actual product result observer does not bind selected provider's terminal/continuation contract");}
        require("AIC.NativeServiceRuntimeRegistration/1".equals(runtime.get("schema"))&&"REGISTERED".equals(runtime.get("state"))&&selected.serviceId().equals(runtime.get("service_id"))&&selected.target().id.equals(runtime.get("target"))&&actual.provider().wire().equals(runtime.get("provider_ref"))&&selected.recipeRef().wire().equals(runtime.get("selected_route_ref"))&&c.binding().ref().wire().equals(runtime.get("service_binding_ref"))&&c.runtimeProfile().wire().equals(runtime.get("runtime_profile_ref"))&&c.guard().wire().equals(runtime.get("guard_binding_ref"))&&c.authorization().wire().equals(runtime.get("authorization_ref")),"Actual installed native service runtime registration differs");
        require(selected.target().id.equals(provider.get("target")),"Actual typed native service provider target differs");authority.verifyProvider(c,selected,actual);
    }

    private Shape shape(){
        String service=selected.serviceId();List<String> roles;int count;String primary="capability";
        if(R8NativeSyncLowering.supportsService(service)){
            roles=switch(service){case "mutex.lock"->List.of("resource","deadline","effect");case "condition.wait"->List.of("resource","related","deadline","effect");case "semaphore.acquire"->List.of("resource","count","deadline","effect");case "semaphore.release","semaphore.create"->List.of("resource","count","effect");case "once.run"->List.of("resource","initializer","effect");default->List.of("resource","effect");};return new Shape(Family.SYNC,roles,"resource",service.endsWith(".create")?4:3);
        }
        if(R8NativeBoundaryScalar.supports(service)){
            Type scalar=c.accepted().graph().type(c.binding().argumentTypes().get(0).referentTypeId());int pieces=(R8NativeBoundaryScalar.width(scalar)+63)/64;
            roles=new ArrayList<>(List.of("pointer","capability","token"));if(R8NativeBoundaryScalar.writes(service))for(int i=0;i<pieces;i++)roles.add("input"+i);return new Shape(Family.SCALAR,roles,primary,4+(R8NativeBoundaryScalar.writes(service)?0:pieces));
        }
        if(R8NativeIdentityLowering.supportsService(service))return new Shape(Family.IDENTITY,service.equals("thread.current")?List.of("capability","effect"):List.of("argument","capability","effect"),primary,service.equals("thread.current")?8:9);
        if(R8NativeExternalVector.supports(service)){
            var attrs=c.operation().node().attributes();require("EXTERNAL".equals(R8TypedCore.text(attrs,"boundary_mode")),"Actual native external-vector service must select external boundary");
            boolean writes=R8NativeExternalVector.writes(service),masked=R8NativeExternalVector.masked(service),merge=!writes&&masked&&"merge".equals(R8TypedCore.text(attrs,"inactive_policy"));Type vector=writes?c.binding().argumentTypes().get(1):c.accepted().graph().type(c.binding().t()),lane=c.accepted().graph().type(vector.elementTypeId());
            int lanes=c.layouts().get(vector.id()).repeat().count().intValueExact(),words=(R8NativeBoundaryScalar.width(lane)+63)/64;roles=new ArrayList<>(List.of("base"));if(writes)roles.add("value");if(masked)roles.add("mask");if(merge)roles.add("merge");roles.addAll(List.of("capability","effect"));return new Shape(Family.VECTOR,roles,primary,Math.addExact(4,writes?0:Math.multiplyExact(lanes,words)));
        }
        if(R8NativeCountedService.supports(service))return new Shape(Family.COUNTED,service.equals("os.random.bytes")?List.of("capability","length","effect"):service.equals("io.console.write")?List.of("capability","buffer","effect"):List.of("capability","buffer","length","effect"),primary,7);
        if(R8NativeTlsLowering.supportsService(service))return new Shape(Family.TLS,switch(service){case "tls.address"->List.of("thread","effect");case "tls.load"->List.of("reference","effect");case "tls.store"->List.of("reference","value","effect");default->throw unavailable("Unknown exact TLS kernel role");},null,Math.addExact(3,payloadCount(c.binding().t(),List.of("outcome","COMPLETED"))));
        if(R8NativeExternalRegionLowering.supportsService(service))return new Shape(Family.REGION,service.equals("extern.region.register")?List.of("raw","size","alignment","capability","effect"):List.of("base","capability","effect"),primary,4);
        if(R8NativeStreamControl.supports(service))return new Shape(Family.STREAM,service.equals("io.stream.seek")?List.of("handle","offset","origin","effect"):List.of("handle","effect"),"handle",9);
        if(R8NativeTimeEnvironmentLowering.supportsService(service))return new Shape(Family.TIME,List.of("capability",service.equals("os.time.now")?"clock":"name","effect"),primary,Math.addExact(3,payloadCount(c.binding().t(),List.of("outcome","COMPLETED"))));
        if(R8NativeActorServices.supportsService(service)){
            if(service.endsWith(".spawn")){require(!c.binding().argumentTypes().isEmpty(),"Actual actor entry argument unavailable");roles=new ArrayList<>(List.of("entry"));for(int i=1;i<c.binding().argumentTypes().size();i++)roles.add("arg"+(i-1));roles.addAll(List.of("capability","effect"));}
            else{roles=switch(service){case "thread.join","task.await"->List.of("handle","deadline","effect");case "thread.detach"->List.of("handle","effect");case "task.cancel"->List.of("handle","reason","effect");default->throw unavailable("Unknown selected actor service");};primary="handle";}
            int terminal=Set.of("thread.join","task.await").contains(service)?payloadCount(c.binding().p(),List.of("outcome","PARTIAL","observed")):0;
            return new Shape(Family.ACTOR,roles,primary,Math.addExact(6,terminal));
        }
        if(R8NativeMemoryService.supportsService(service))return new Shape(Family.MEMORY,service.equals("memory.allocate")?List.of("size","alignment","capability","effect"):List.of("base","capability","effect"),primary,4);
        count=Math.addExact(3,Math.addExact(payloadCount(c.binding().t(),List.of("outcome","COMPLETED")),payloadCount(c.binding().p(),List.of("outcome","PARTIAL","observed"))));
        if(R8NativeFileBroker.supports(service)||R8NativeProcessBroker.supportsService(service)||R8NativeNetworkBroker.supportsService(service)||R8NativeProcessInfoLowering.supportsService(service)){
            roles=switch(service){case "io.file.open"->List.of("root","path","mode","effect");case "io.file.delete","file.identity.observe"->List.of("root","path","effect");case "os.process.spawn"->List.of("capability","program","launch_context","effect");case "os.process.wait"->List.of("capability","deadline","effect");case "process.handle.close"->List.of("capability","effect");case "os.network.request"->List.of("capability","endpoint","request","effect");case "os.process.info"->List.of("capability","selector","effect");default->throw unavailable("Unknown selected observed service");};return new Shape(Family.OBSERVED,roles,roles.get(0),count);
        }
        if(R8NativeForeignService.supportsService(service)){roles=new ArrayList<>();for(int i=0;i<c.binding().argumentTypes().size();i++)roles.add("arg"+i);roles.addAll(List.of("effect","capability"));return new Shape(Family.FOREIGN,roles,primary,count);}
        throw unavailable("Actual adopted service lacks registered typed transition kernel: "+service);
    }

    private int payloadCount(String type,List<String> path){
        if(type.equals("void")||type.equals("NONE"))return 0;var frame=c.helper().result().slots().get(0);String current=frame.type().id();long base=0;
        for(String id:path){var slot=c.layouts().get(current).slots().stream().filter(s->id.equals(s.id())).findFirst().orElseThrow(()->unavailable("Actual EffectOutcome payload path unavailable"));current=slot.typeId();base=Math.addExact(base,slot.offset().longValueExact());}
        require(type.equals(current),"Actual selected EffectOutcome payload type differs");int count=0;for(var piece:frame.pieces())if(piece.piece().path().size()>=path.size()&&piece.piece().path().subList(0,path.size()).stream().map(R8LegalIR.PathStep::id).toList().equals(path)){require(piece.piece().byteOffset()>=base,"Actual service outcome piece before payload origin");count++;}return count;
    }
    private Map<String,Source> bindSources(Shape selectedShape){
        List<String> operandRoles=Json.array(c.binding().context().node().row().get("operand_validation")).stream().map(Json::object).map(row->text(row,"role")).toList();
        List<SlotShape> actualSlots=c.helper().args().slots();Map<String,List<Integer>> byRole=new LinkedHashMap<>();
        for(int i=0;i<actualSlots.size();i++){SlotShape slot=actualSlots.get(i);require(slot.operandRole()>=0&&slot.operandRole()<operandRoles.size(),"Actual helper operand occurrence outside typed validator role population");List<Integer> indexes=byRole.computeIfAbsent(operandRoles.get(slot.operandRole()),key->new ArrayList<>());require(slot.occurrence()==indexes.size(),"Actual helper operand occurrence ordering differs");indexes.add(i);}
        boolean generic=c.operation().opcode().equals("service.call");int genericArg=0;Map<String,Source> result=new LinkedHashMap<>();Set<Integer> full=new HashSet<>();Map<Integer,Set<Integer>> parts=new HashMap<>();
        for(String role:selectedShape.orderedRoles()){
            String source;int occurrence=0,piece=-1;
            if(generic){if(role.equals(selectedShape.primaryRole()))source="capability";else if(role.equals("effect")||role.equals("token"))source="effect";else{source="args";occurrence=genericArg++;}}
            else if(selectedShape.family()==Family.SCALAR&&role.startsWith("input")){source="v";piece=Integer.parseInt(role.substring(5));}
            else if((selectedShape.family()==Family.ACTOR||selectedShape.family()==Family.FOREIGN)&&role.startsWith("arg")){source="args";occurrence=Integer.parseInt(role.substring(3));}
            else source=directRole(selectedShape,role,byRole);
            List<Integer> values=byRole.get(source);require(values!=null&&occurrence<values.size(),"Actual typed source role/occurrence unavailable: "+role);int index=values.get(occurrence);SlotShape frame=actualSlots.get(index);
            if(piece<0)require(full.add(index)&&!parts.containsKey(index),"Actual service operand occurrence bound more than once");
            else require(!full.contains(index)&&piece<frame.pieces().size()&&parts.computeIfAbsent(index,k->new HashSet<>()).add(piece),"Actual scalar store operand piece bound more than once or absent");
            result.put(role,new Source(index,piece));
        }
        for(var item:parts.entrySet())require(item.getValue().size()==actualSlots.get(item.getKey()).pieces().size(),"Actual scalar service input pieces incomplete");
        Set<Integer> used=new HashSet<>(full);used.addAll(parts.keySet());require(used.size()==actualSlots.size(),"Actual typed service input population is not completely bound");return Map.copyOf(result);
    }
    private String directRole(Shape shape,String role,Map<String,List<Integer>> byRole){
        if(role.equals("resource"))return c.binding().request().capabilityRole();
        if(role.equals("related"))return "mutex";
        if(role.equals("count")&&byRole.containsKey("initial_count"))return "initial_count";
        if(role.equals("pointer"))return byRole.containsKey("p")?"p":"addr";
        if(role.equals("token"))return "effect";
        if(role.equals("capability")&&!byRole.containsKey(role))return c.binding().request().capabilityRole();
        if(role.equals("handle")&&!byRole.containsKey(role))return byRole.containsKey("stream")?"stream":byRole.containsKey("thread")?"thread":"task";
        if(role.equals("buffer")&&byRole.containsKey("data"))return "data";
        if(role.equals("length")&&byRole.containsKey("max_length"))return "max_length";
        if(role.equals("alignment")&&byRole.containsKey("align"))return "align";
        if(role.equals("path")&&byRole.containsKey("path_identity"))return "path_identity";
        if(role.equals("launch_context"))return "args_environment";
        return role;
    }
    private Map<String,String> names(Shape shape,Map<String,Source> sources){Map<String,String> result=new LinkedHashMap<>();for(String role:shape.orderedRoles()){Source src=sources.get(role);result.put(role,"source-"+src.slot()+(src.piece()<0?"":"-piece-"+src.piece()));}return Map.copyOf(result);}
    private Map<String,Object> sourceWire(String role,Source source){SlotShape slot=c.helper().args().slots().get(source.slot());return Json.obj("role",role,"value_ref",roleIds.get(role),"actual_slot",slot.wire(),"selected_piece",source.piece()<0?null:slot.pieces().get(source.piece()).wire());}
    private List<String> typedIds(){List<String> ids=new ArrayList<>(List.of(RESULT_STATUS));int pieces=c.helper().result().slots().get(0).pieces().size();for(int i=0;i<pieces;i++)ids.add("typed-result-"+i);return List.copyOf(ids);}
    private static String kernelKind(Family family){return switch(family){case COUNTED->"NativeCountedServiceKernel/1";case TLS->"NativeTlsKernel/1";case REGION->"NativeExternalRegionKernel/1";case STREAM->"NativeStreamControlKernel/1";case TIME->"NativeTimeEnvironmentKernel/1";case ACTOR->"NativeActorServiceKernel/1";case MEMORY->"NativeMemoryServiceKernel/1";case OBSERVED->"NativeObservedServiceKernel/1";case FOREIGN->"NativeForeignServiceKernel/1";default->throw unavailable("Unselected typed service kernel family");};}

    /** Create real virtual-register slots from the accepted helper frame's logical operand occurrences and actual destination. */
    ValueBank values(R8WordBuilder b,BoundPlan plan,List<Slot> operands,Slot result){
        require(materials!=null&&plan.selection()==selected&&b.target()==selected.target()&&plan.plan().get("helper_id").equals(c.helper().id()),"Actual service register bank belongs to another plan");
        List<SlotShape> args=c.helper().args().slots();require(operands.size()==args.size(),"Actual service input register population differs from helper frame");
        for(int i=0;i<args.size();i++)verifySlot(args.get(i),operands.get(i));require(result!=null,"Actual typed service result destination unavailable");verifySlot(c.helper().result().slots().get(0),result);
        Map<String,List<Reg>> slots=new LinkedHashMap<>();Map<String,OriginalOperand> originals=new LinkedHashMap<>();for(String role:shape.orderedRoles()){Source source=sources.get(role);OriginalOperand original=new OriginalOperand(source.slot(),source.piece(),operands.get(source.slot()));slots.put(roleIds.get(role),original.registers());originals.put(roleIds.get(role),original);}
        for(String id:materials.transitionResultIds())slots.put(id,List.of(b.fresh(id)));
        for(String id:typedIds())slots.put(id,List.of(b.fresh(id)));
        List<Reg> words=new ArrayList<>();for(int i=0;i<result.registers().size();i++)words.add(slots.get("typed-result-"+i).get(0));
        return new ValueBank(slots,Map.of(OUTCOME_ID,new Outcome(slots.get(RESULT_STATUS).get(0),words)),result.registers(),originals);
    }
    private static void verifySlot(SlotShape shape,Slot actual){require(shape.logical().equals(actual.id())&&shape.type().equals(actual.type())&&shape.pieces().stream().map(s->s.piece()).toList().equals(actual.pieces())&&actual.registers().size()==shape.pieces().size(),"Actual native service value register binding differs from accepted helper slot");}

    @Override public void verifyKernel(SelectedRecipe recipe,Map<String,Object> step,ContentRef kernel){
        ready(recipe);require(RESULT_STEP.equals(step.get("step_id"))&&materials.resultBound().wire().equals(step.get("bound_ref"))&&materials.transitionResultIds().equals(step.get("argument_value_refs"))&&typedIds().equals(step.get("result_value_refs")),"Actual service result kernel step differs");present(kernel);Map<String,Object> doc=c.store().readJson(kernel);
        require("NativeServiceResultKernel/1".equals(doc.get("kind"))&&recipe.serviceId().equals(doc.get("service_id"))&&recipe.target().id.equals(doc.get("target"))&&recipe.recipeRef().wire().equals(doc.get("selected_recipe_ref"))&&c.binding().ref().wire().equals(doc.get("service_binding_ref"))&&materials.transitionKernel().wire().equals(doc.get("transition_kernel_ref"))&&materials.resultAssembler().wire().equals(doc.get("actual_assembler_ref"))&&materials.resultBound().wire().equals(doc.get("actual_bound_ref"))&&c.helper().result().ref().wire().equals(doc.get("result_layout_ref"))&&materials.observabilityPlan().wire().equals(doc.get("observation_plan_ref"))&&materials.continuationPlan().wire().equals(doc.get("continuation_plan_ref")),"Actual native service result assembler plan lineage differs");
        if(productAssembler!=null){present(productAssembler.reference());actual.productAssembler().authority().verifyRegistration(c,recipe,actual.productAssembler());}
        else verifySymbol(actual.resultAssembler(),SymbolRole.RESULT_ASSEMBLER,materials.transitionResultIds().size(),typedIds().size());
    }
    @Override public String kernelSymbol(SelectedRecipe recipe,Map<String,Object> step){verifyKernel(recipe,step,ContentRef.read(step.get("kernel_ref")));require(actual.resultAssembler()!=null,"Product-owned typed result assembly does not require an external symbol");return actual.resultAssembler().helperKey();}
    @Override public R8NativeServiceTerminalReceipt.Snapshot captureTerminalSource(R8WordBuilder b,NativeContext caller,SelectedRecipe recipe,R8NativeProtectedCalls protectedCalls,R8NativeSelector.Admission original,ValueBank values,List<Slot> operands,R8MachineIR.Label unavailable){
        ready(recipe);require(productAssembler!=null&&productAssembler.source().authority() instanceof R8NativeServiceTerminalTransport,"Actual native service terminal observer unavailable before action");
        Reg token=originalEffectToken(values,operands);var root=protectedCalls.root(b,caller.context(),unavailable);
        var snapshot=R8NativeServiceTerminalReceipt.capture(b,caller,root,original,token,c.registry().type(c.binding().tokenType().id()),unavailable);
        List<Reg> ordered=shape.orderedRoles().stream().flatMap(role->values.original(roleIds.get(role),operands).registers().stream()).toList();authority.beforeTerminalReservation(b,c,caller,root,original,snapshot,ordered,unavailable);
        return productAssembler.source().authority().reserve(b,caller,root,R8NativeActorLowering.currentIdentity(b,caller,unavailable),snapshot,unavailable);
    }
    void published(R8WordBuilder b,NativeContext caller,R8NativeValueFrame.FrameAccess frame,List<Slot> result,R8MachineIR.Label unresolved){
        require(productAssembler!=null&&productAssembler.source().authority() instanceof R8NativeServiceTerminalTransport,"Actual terminal result publication route unavailable");
        productAssembler.source().authority().published(b,caller,frame,result,unresolved);
    }
    @Override public void emitRegisteredKernel(R8WordBuilder b,NativeContext caller,SelectedRecipe recipe,Map<String,Object> step,R8NativeProtectedCalls protectedCalls,R8NativeSelector.Admission original,R8NativeServiceTerminalReceipt.Snapshot terminalSource,ValueBank values,List<Slot> operands,List<Reg> input,List<Reg> output,R8MachineIR.Label unresolved){
        if(productAssembler!=null){
            verifyKernel(recipe,step,ContentRef.read(step.get("kernel_ref")));
            R8NativeServiceResultAssembler.VectorInputs vector=R8NativeExternalVector.supports(recipe.serviceId())?new R8NativeServiceResultAssembler.VectorInputs(optionalOriginal("mask",values,operands),optionalOriginal("merge",values,operands)):null;
            R8NativeServiceResultAssembler.emit(b,caller,protectedCalls,original,productAssembler,originalEffectToken(values,operands),Objects.requireNonNull(terminalSource),vector,input,output,unresolved);return;
        }
        String key=kernelSymbol(recipe,step);R8NativeServiceAdapterCall.Registered adapter=adapterCalls.get(key);require(adapter!=null&&adapter.inputIds().equals(step.get("argument_value_refs"))&&adapter.outputIds().equals(step.get("result_value_refs")),"Actual registered native result assembler transport unavailable");R8NativeServiceAdapterCall.emit(b,caller,protectedCalls,original,adapter,input,output,unresolved);
    }
    private Reg originalEffectToken(ValueBank values,List<Slot> operands){
        String effectRole=roleIds.get(roleIds.containsKey("effect")?"effect":"token");OriginalOperand token=values.original(effectRole,operands);
        require(token.piece()==-1&&token.actual().type().equals(c.binding().tokenType())&&token.registers().size()==1,"Actual original effect token source occurrence differs");return token.registers().get(0);
    }
    private Slot optionalOriginal(String role,ValueBank values,List<Slot> operands){
        String id=roleIds.get(role);if(id==null)return null;
        OriginalOperand original=values.original(id,operands);require(original.piece()==-1,"Actual original vector operand role must bind full occurrence");return original.actual();
    }
    @Override public void verifyObservation(SelectedRecipe recipe,Map<String,Object> step){ready(recipe);require(RETURN_STEP.equals(step.get("step_id"))&&OUTCOME_ID.equals(step.get("typed_outcome_id"))&&materials.continuationPlan().wire().equals(step.get("continuation_evidence_ref")),"Actual service observation/continuation selection differs");present(materials.continuationPlan());present(materials.observabilityPlan());present(actual.actualObservationPlan());present(actual.actualContinuationPlan());}
    @Override public void verifyEndpoint(SelectedRecipe recipe,Map<String,Object> endpoint,Map<String,Object> step){
        ready(recipe);EndpointRegistration actual=endpoints.get(text(endpoint,"endpoint_id"));require(actual!=null&&actual.endpoint().equals(endpoint)&&(TRANSITION_STEP.equals(step.get("step_id"))||"NATIVE_ENDPOINT".equals(step.get("kind"))&&endpoint.get("endpoint_id").equals(step.get("endpoint_id"))),"Actual native service endpoint outside selected transition");verifyEndpointRegistration(actual);
    }
    @Override public String endpointAdapterSymbol(SelectedRecipe recipe,Map<String,Object> endpoint,Map<String,Object> step){
        verifyEndpoint(recipe,endpoint,step);EndpointRegistration actual=endpoints.get(text(endpoint,"endpoint_id"));require(actual.adapter()!=null,"Actual registered endpoint adapter symbol unavailable");verifySymbol(actual.adapter(),SymbolRole.ENDPOINT_ADAPTER,Json.array(step.get("argument_value_refs")).size(),Json.array(step.get("result_value_refs")).size());return actual.adapter().helperKey();
    }
    @Override public void emitRegisteredEndpoint(R8WordBuilder b,NativeContext caller,SelectedRecipe recipe,Map<String,Object> endpoint,Map<String,Object> step,R8NativeProtectedCalls protectedCalls,R8NativeSelector.Admission original,List<Reg> input,List<Reg> output,R8MachineIR.Label unresolved){
        verifyEndpoint(recipe,endpoint,step);String endpointId=text(endpoint,"endpoint_id");EndpointRegistration selectedEndpoint=endpoints.get(endpointId);
        if(selectedEndpoint.directEndpoint()!=null){
            R8NativeStandardEndpointCall.Registered direct=directEndpoints.get(endpointId);require(direct!=null&&direct.source()==selectedEndpoint.directEndpoint(),"Actual direct native endpoint call source unavailable");
            R8NativeStandardEndpointCall.Observed observed=R8NativeStandardEndpointCall.emit(b,caller,direct,original,input,unresolved);
            if(direct.returns()==null)require(output.isEmpty()&&observed.rawResult()==null,"Void native endpoint produced a typed result binding");
            else{require(output.size()==1&&observed.rawResult()!=null,"Scalar native endpoint result binding differs");b.move(output.get(0),observed.rawResult());}
            return;
        }
        String key=endpointAdapterSymbol(recipe,endpoint,step);R8NativeServiceAdapterCall.Registered adapter=adapterCalls.get(key);require(adapter!=null&&adapter.inputIds().equals(step.get("argument_value_refs"))&&adapter.outputIds().equals(step.get("result_value_refs")),"Actual registered endpoint adapter transport unavailable");R8NativeServiceAdapterCall.emit(b,caller,protectedCalls,original,adapter,input,output,unresolved);
    }
    private R8NativeServiceAdapterCall.Registered registerAdapter(RegisteredSymbol symbol,SymbolRole role,List<String> input,List<String> output){
        verifySymbol(symbol,role,input.size(),output.size());require(!adapterCalls.containsKey(symbol.helperKey()),"Duplicate native service adapter helper key");R8NativeServiceAdapterCall.Registered actual=R8NativeServiceAdapterCall.register(c,symbol,symbol.transport(),input,output,id("native-adapter"));adapterCalls.put(symbol.helperKey(),actual);authority.registeredAdapter(c,symbol,actual);return actual;
    }
    private void verifyEndpointRegistration(EndpointRegistration endpoint){
        R8Schema.ofAsset("DP12_FinalNativeServicePlan.schema.json").validate("NativeEndpoint",endpoint.endpoint());present(endpoint.registration());Map<String,Object> proof=c.store().readJson(endpoint.registration());
        require("AIC.NativeServiceEndpointRegistration/1".equals(proof.get("schema"))&&"REGISTERED".equals(proof.get("state"))&&selected.recipeRef().wire().equals(proof.get("selected_route_ref"))&&c.binding().ref().wire().equals(proof.get("service_binding_ref"))&&actual.provider().wire().equals(proof.get("actual_provider_ref"))&&endpoint.endpoint().equals(proof.get("actual_endpoint")),"Actual native endpoint registration lineage differs");
        for(Object raw:endpoint.endpoint().values())if(raw instanceof Map<?,?> map&&map.containsKey("availability"))present(ContentRef.read(raw));
        if(endpoint.adapter()!=null){require(endpoint.adapter().role()==SymbolRole.ENDPOINT_ADAPTER&&endpoint.adapter().registration().wire().equals(proof.get("actual_adapter_registration_ref")),"Actual endpoint adapter registration differs");authority.verifySymbol(c,selected,endpoint.adapter());}
        if(endpoint.directEndpoint()!=null){present(endpoint.directEndpoint().actualRegistration());require(endpoint.directEndpoint().actualRegistration().wire().equals(proof.get("actual_direct_endpoint_registration_ref")),"Actual native direct endpoint registration differs");}
        authority.verifyEndpoint(c,selected,endpoint);
    }
    private void verifySymbol(RegisteredSymbol symbol,SymbolRole role,int inputWords,int outputWords){
        require(symbol.role()==role&&symbol.symbol().kind().equals("FUNCTION")&&symbol.symbol().signature().present(),"Actual native service source symbol lacks typed function signature");for(ContentRef ref:List.of(symbol.definition(),symbol.registration(),symbol.symbol().source(),symbol.symbol().signature()))present(ref);if(symbol.symbol().dependency().present())present(symbol.symbol().dependency());
        Map<String,Object> proof=c.store().readJson(symbol.registration());require("AIC.NativeRegisteredServiceSymbol/1".equals(proof.get("schema"))&&"REGISTERED".equals(proof.get("state"))&&role.name().equals(proof.get("role"))&&selected.recipeRef().wire().equals(proof.get("selected_route_ref"))&&c.binding().ref().wire().equals(proof.get("service_binding_ref"))&&c.helper().ref().wire().equals(proof.get("helper_ref"))&&symbol.helperKey().equals(proof.get("helper_key"))&&symbol.symbol().id().equals(proof.get("symbol_id"))&&symbol.symbol().name().equals(proof.get("native_name"))&&symbol.symbol().signature().wire().equals(proof.get("signature_ref"))&&symbol.definition().wire().equals(proof.get("actual_definition_ref"))&&Integer.toString(inputWords).equals(proof.get("input_words"))&&Integer.toString(outputWords).equals(proof.get("output_words")),"Actual typed native service helper symbol/shape differs");authority.verifySymbol(c,selected,symbol);
    }
    private <P,R> R runtime(SelectedRecipe recipe,Map<String,Object> step,P provider,ContentRef providerRef,Class<P> p,Class<R> r){
        ready(recipe);require(TRANSITION_STEP.equals(step.get("step_id"))&&materials.transitionKernel().wire().equals(step.get("kernel_ref"))&&materials.transitionBound().wire().equals(step.get("bound_ref"))&&actual.provider().equals(providerRef)&&actual.runtime().providerType()==p&&actual.runtime().runtimeType()==r,"Actual typed service runtime does not bind selected transition/provider");present(actual.runtime().actualRegistration());Object runtime=actual.runtime().instantiate(provider,directEndpoints);authority.verifyRuntime(c,recipe,actual.runtime(),provider,runtime);return r.cast(runtime);
    }
    @Override public R8NativeSyncLowering.Runtime syncRuntime(SelectedRecipe s,Map<String,Object> step,R8NativeSyncLowering.BoundProvider p){var r=runtime(s,step,p,p.descriptor,R8NativeSyncLowering.BoundProvider.class,R8NativeSyncLowering.Runtime.class);require(r.provider()==p,"Actual synchronization runtime provider differs");return r;}
    @Override public R8NativeBoundaryScalar.Runtime scalarRuntime(SelectedRecipe s,Map<String,Object> step,R8NativeBoundaryScalar.BoundProvider p){var r=runtime(s,step,p,p.descriptor,R8NativeBoundaryScalar.BoundProvider.class,R8NativeBoundaryScalar.Runtime.class);require(r.provider()==p,"Actual scalar runtime provider differs");return r;}
    @Override public R8NativeIdentityLowering.Runtime identityRuntime(SelectedRecipe s,Map<String,Object> step,R8NativeIdentityLowering.BoundProvider p){var r=runtime(s,step,p,p.provider,R8NativeIdentityLowering.BoundProvider.class,R8NativeIdentityLowering.Runtime.class);require(r.provider()==p,"Actual identity runtime provider differs");return r;}
    @Override public R8NativeExternalVector.Runtime vectorRuntime(SelectedRecipe s,Map<String,Object> step,R8NativeExternalVector.BoundProvider p){var r=runtime(s,step,p,p.provider,R8NativeExternalVector.BoundProvider.class,R8NativeExternalVector.Runtime.class);require(r.provider()==p,"Actual vector runtime provider differs");return r;}
    @Override public R8NativeCountedService.Runtime countedRuntime(SelectedRecipe s,Map<String,Object> step,R8NativeCountedService.BoundProvider p){var r=runtime(s,step,p,p.provider,R8NativeCountedService.BoundProvider.class,R8NativeCountedService.Runtime.class);require(r.provider()==p,"Actual counted runtime provider differs");return r;}
    @Override public R8NativeTlsLowering.Runtime tlsRuntime(SelectedRecipe s,Map<String,Object> step,R8NativeTlsLowering.BoundProvider p){var r=runtime(s,step,p,p.provider,R8NativeTlsLowering.BoundProvider.class,R8NativeTlsLowering.Runtime.class);require(r.provider()==p,"Actual TLS runtime provider differs");return r;}
    @Override public R8NativeTimeEnvironmentLowering.Runtime timeEnvironmentRuntime(SelectedRecipe s,Map<String,Object> step,R8NativeTimeEnvironmentLowering.BoundProvider p){var r=runtime(s,step,p,p.provider,R8NativeTimeEnvironmentLowering.BoundProvider.class,R8NativeTimeEnvironmentLowering.Runtime.class);require(r.provider()==p,"Actual time/environment runtime provider differs");return r;}
    @Override public R8NativeActorServices.Runtime actorRuntime(SelectedRecipe s,Map<String,Object> step,R8NativeActorServices.BoundProvider p){var r=runtime(s,step,p,p.actual,R8NativeActorServices.BoundProvider.class,R8NativeActorServices.Runtime.class);require(r.provider()==p,"Actual actor runtime provider differs");return r;}
    @Override public R8NativeStreamControl.Runtime streamRuntime(SelectedRecipe s,Map<String,Object> step,R8NativeStreamControl.BoundProvider p){var r=runtime(s,step,p,p.reference,R8NativeStreamControl.BoundProvider.class,R8NativeStreamControl.Runtime.class);require(r.provider()==p,"Actual stream runtime provider differs");return r;}
    @Override public R8NativeMemoryService.Runtime memoryRuntime(SelectedRecipe s,Map<String,Object> step,R8NativeMemoryService.BoundProvider p){var r=runtime(s,step,p,p.provider,R8NativeMemoryService.BoundProvider.class,R8NativeMemoryService.Runtime.class);require(r.provider()==p,"Actual memory runtime provider differs");return r;}
    @Override public R8NativeFileBroker.Runtime fileRuntime(SelectedRecipe s,Map<String,Object> step,R8NativeFileBroker.BoundProvider p){var r=runtime(s,step,p,p.reference,R8NativeFileBroker.BoundProvider.class,R8NativeFileBroker.Runtime.class);require(r.provider()==p,"Actual file runtime provider differs");return r;}
    @Override public R8NativeProcessBroker.Runtime processRuntime(SelectedRecipe s,Map<String,Object> step,R8NativeProcessBroker.BoundProvider p){var r=runtime(s,step,p,p.reference,R8NativeProcessBroker.BoundProvider.class,R8NativeProcessBroker.Runtime.class);require(r.provider()==p,"Actual process runtime provider differs");return r;}
    @Override public R8NativeProcessInfoLowering.Runtime processInfoRuntime(SelectedRecipe s,Map<String,Object> step,R8NativeProcessInfoLowering.BoundProvider p){var r=runtime(s,step,p,p.provider,R8NativeProcessInfoLowering.BoundProvider.class,R8NativeProcessInfoLowering.Runtime.class);require(r.provider()==p,"Actual process-info runtime provider differs");return r;}
    @Override public R8NativeNetworkBroker.Runtime networkRuntime(SelectedRecipe s,Map<String,Object> step,R8NativeNetworkBroker.BoundProvider p){var r=runtime(s,step,p,p.reference,R8NativeNetworkBroker.BoundProvider.class,R8NativeNetworkBroker.Runtime.class);require(r.provider()==p,"Actual network runtime provider differs");return r;}
    @Override public R8NativeForeignService.Runtime foreignRuntime(SelectedRecipe s,Map<String,Object> step,R8NativeForeignService.BoundProvider p){var r=runtime(s,step,p,p.reference,R8NativeForeignService.BoundProvider.class,R8NativeForeignService.Runtime.class);require(r.provider()==p,"Actual foreign runtime provider differs");return r;}
    @Override public R8NativeExternalRegionLowering.Runtime regionRuntime(SelectedRecipe s,Map<String,Object> step,R8NativeExternalRegionLowering.BoundProvider p){var r=runtime(s,step,p,p.provider,R8NativeExternalRegionLowering.BoundProvider.class,R8NativeExternalRegionLowering.Runtime.class);require(r.provider()==p,"Actual external region runtime provider differs");return r;}

    private Map<String,Object> base(String kind,Map<String,Object> fields){Map<String,Object> result=new LinkedHashMap<>(fields);result.put("kind",kind);result.put("state","COMPILE_PLAN");result.put("service_binding_ref",c.binding().ref().wire());result.put("selected_route_ref",selected.recipeRef().wire());result.put("actual_source",c.operation().source().wire());result.put("operation_id",c.operation().id());result.put("typed_ir_ref",c.accepted().typedRef().wire());result.put("helper_ref",c.helper().ref().wire());return result;}
    private void ready(SelectedRecipe recipe){check();require(recipe==selected&&materials!=null,"Actual native service plan registration unavailable");}
    private ContentRef assemblerRegistration(){return actual.productAssembler()==null?actual.resultAssembler().registration():actual.productAssembler().registration();}
    private ContentRef retain(String kind,Map<String,Object> value){check();return c.store().putBytes(id(kind),"application/json",Json.canonicalBytes(value,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),c.checkpoint()::check));}
    private String id(String kind){return c.prefix()+"-"+kind+"-"+(ordinal++);}
    private void check(){c.checkpoint().check();c.store().checkpointGuarded();}
    private void present(ContentRef ref){require(ref!=null&&ref.present(),"Actual native service construction evidence unavailable");c.store().verifyPresent(ref);}
    private static String text(Map<String,Object> row,String key){return Json.text(row.get(key));}
    private static void nonempty(String s){require(s!=null&&!s.isBlank(),"Actual native helper identity unavailable");}
    private static AicException unavailable(String text){return new AicException("E_ENFORCEMENT_UNAVAILABLE",text);}
    private static void require(boolean condition,String text){if(!condition)throw unavailable(text);}
}
