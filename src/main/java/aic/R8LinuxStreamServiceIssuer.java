package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.*;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeServiceConstruction.*;
import aic.R8NativeServiceLowering.SelectedRecipe;
import aic.R8NativeServiceTerminalGeometry.*;
import aic.R8NativeServiceTerminalRegistry.*;
import aic.R8NativeServiceTerminalReceipt.Snapshot;
import aic.R8NativeValueFrame.FrameAccess;
import aic.R8NativeValueLowering.Slot;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Installed Linux controller-owned seek endpoint, issued only from the ordinary
 * accepted service occurrence. Callback results are controller observations. */
final class R8LinuxStreamServiceIssuer implements R8NativeServiceConstruction.Authority,R8NativeServiceAdapterCall.Authority,R8NativeServiceTerminalTransport.Physical {
    static final List<String> INPUT=List.of("handle","offset","origin","effect","phase","ticket","event","tag","frame","bitmap");
    static final List<String> OPEN_INPUT=List.of("root","path_encoding","path_descriptor","path_length","mode","effect","phase","ticket","event","tag","frame","bitmap");
    static final long RESERVE=1,DISPATCH=2,CLAIM=3,PUBLISH=4,START=5,CONFIRM=6,FINISH=7,SETTLE=8,ZERO=9,REJECT=10,UNKNOWN=11,RELEASE_INTENT=12,RELEASE_OBSERVED=13,RETIRE=14;
    static final List<String> IDENTITY_INPUT=List.of("root","path_encoding","path_descriptor","path_length","effect","phase","ticket","event","tag","frame","bitmap");
    static final List<String> DELETE_INPUT=List.of("root","path_encoding","path_descriptor","path_length","claim_observation_descriptor","claim_observation_length","claim_root_descriptor","claim_root_length","claim_digest_descriptor","claim_digest_length","effect","phase","ticket","event","tag","frame","bitmap");
    static final List<String> CLOSE_INPUT=List.of("handle","effect","phase","ticket","event","tag","frame","bitmap");
    static final List<String> COUNTED_INPUT=List.of("handle","buffer","length","effect","pin","pin_observation","phase","ticket","event","tag","frame","bitmap","chunk_offset","chunk_bytes","dispatch_ordinal","confirmed","disposition","native_code","observed_count","actual_count");
    static List<String> inputWords(String service){return switch(service){case "io.file.open"->OPEN_INPUT;case "file.identity.observe"->IDENTITY_INPUT;case "io.file.delete"->DELETE_INPUT;case "io.handle.close","io.stream.flush"->CLOSE_INPUT;case "io.stream.read","io.stream.write","io.console.read","io.console.write"->COUNTED_INPUT;default->INPUT;};}
    static final List<String> OUTPUT=List.of("ticket_id","ticket_generation","provider_admission","reservation_receipt","retention_ticket","handle_generation","serialized","seekable","cursor","pending_address","pending_extent","pending_count","pending_charge","max_chunk","max_dispatches","disposition","position_known","position","origin_base_known","origin_base","native_code","observation","start_status","cursor_committed","terminal_completion","terminal_observation","error_code","flush_state","delivered_known","delivered","close_state","settlement_verified","consumer_claim","projection_capture","publication_intent","publication","root_identity","namespace_guard","root_policy","rights_evidence","root_handle","root_generation","root_scope","root_lifetime","file_type_index","token_domain","token_sequence","token_predecessor","path_limit","component_limit","path_address","path_length","path_extent","parent_identity","path_evidence","exists","regular_file","target_identity","target_generation","target_guard","start_evidence","resolve_observation","file_identity","file_generation","created","truncated","handle_issued","handle_descriptor","opened_handle","opened_generation","opened_scope","opened_lifetime","registration_evidence",
            "counted_address","counted_extent","counted_requested","counted_pin_observation","counted_allocation","counted_generation","counted_offset","counted_pin","counted_charge","counted_scratch_address","counted_scratch_capacity","counted_scratch_extent","counted_scratch_charge","counted_status","counted_outcome","counted_disposition","counted_observed_count","counted_count","counted_confirmation","counted_payload_kind","release_allocation","release_generation","release_address","release_scope","release_scope_identity","release_lifetime","release_charge","release_contract","release_backing_receipt","release_exclusive","identity_active","identity_lease","identity_generation","identity_row","identity_expiry","identity_charge","identity_evidence","claim_observation_descriptor","claim_observation_address","claim_observation_length","claim_observation_extent","claim_observation_evidence","claim_root_descriptor","claim_root_address","claim_root_length","claim_root_extent","claim_root_evidence","claim_digest_descriptor","claim_digest_address","claim_digest_length","claim_digest_extent","claim_digest_evidence","removed","retirement_evidence","delete_refusal_tag","delete_refusal_cause");
    private final Context c;
    private final R8NativeCompilerMaterial.Installation installation;
    private final long sourceSite;
    private final Supplier<String> ids;
    private final ContentRef recipe,provider,reservation,observation,continuation,result,endpointRegistry,runtimeRegistration;
    private final RegisteredSymbol callback;
    private final R8NativeSelector.FunctionBody body;
    private final List<EndpointRegistration> endpoints;
    private final RuntimeBinding<?,?> runtime;
    private final boolean fileOpen,identityObserve,fileDelete,fileRoute,close,flush,counted,reading;
    private final Map<R8WordBuilder,Emission> emissions=new IdentityHashMap<>();
    private R8NativeServiceAdapterCall.Registered registered;
    private Provider pinned;
    private Prepared prepared;
    private ContentRef observer;

    private record Emission(NativeContext caller,Root root,R8NativeSelector.Admission original,Snapshot source,List<Reg> input,Map<String,Reg> admission,Ticket ticket,R8NativeCountedPin.Held pin){}
    static boolean supports(Context source){return Set.of("io.stream.seek","io.file.open","io.file.delete","io.handle.close","io.stream.read","io.stream.write","io.console.read","io.console.write","io.stream.flush","file.identity.observe").contains(source.binding().serviceId())&&source.grant().host()==R8Product.Host.LINUX&&Set.of(R8Product.Target.T_LX,R8Product.Target.T_LA,R8Product.Target.T_LR).contains(source.grant().target());}
    private final boolean windowsHost;
    private final boolean macHost;
    private final boolean windowsIdentity;
    static R8LinuxStreamServiceIssuer windowsIdentity(Context source,R8NativeCompilerMaterial.Installation installation,long sourceSite,Supplier<String> ids){
        require(R8WindowsIdentityServiceIssuer.supports(source),"Actual Windows identity-only rooted service route differs");
        return new R8LinuxStreamServiceIssuer(source,installation,sourceSite,ids,true,false,true);
    }
    static boolean supportsWindowsFiles(Context source){
        return source.grant().host()==R8Product.Host.WINDOWS
                &&Set.of(R8Product.Target.T_WX,R8Product.Target.T_WA).contains(source.grant().target())
                &&Set.of("io.file.open","io.file.delete","io.handle.close","io.stream.read","io.stream.write","io.console.read","io.console.write","io.stream.seek","io.stream.flush").contains(source.binding().serviceId());
    }
    static R8LinuxStreamServiceIssuer windowsFiles(Context source,R8NativeCompilerMaterial.Installation installation,long sourceSite,Supplier<String> ids){
        require(supportsWindowsFiles(source),"Actual Windows rooted file or stream service route differs");
        return new R8LinuxStreamServiceIssuer(source,installation,sourceSite,ids,true,false,false);
    }
    static boolean supportsMacFiles(Context source){
        return source.grant().host()==R8Product.Host.MACOS
                &&Set.of(R8Product.Target.T_MX,R8Product.Target.T_MA).contains(source.grant().target())
                &&Set.of("io.file.open","io.file.delete","file.identity.observe","io.handle.close","io.stream.read","io.stream.write","io.console.read","io.console.write","io.stream.seek","io.stream.flush").contains(source.binding().serviceId());
    }
    static R8LinuxStreamServiceIssuer macFiles(Context source,R8NativeCompilerMaterial.Installation installation,long sourceSite,Supplier<String> ids){
        require(supportsMacFiles(source),"Actual Darwin rooted file or stream service route differs");
        return new R8LinuxStreamServiceIssuer(source,installation,sourceSite,ids,false,true,false);
    }
    R8LinuxStreamServiceIssuer(Context c,R8NativeCompilerMaterial.Installation installation,long sourceSite,Supplier<String> ids){
        this(c,installation,sourceSite,ids,false,false,false);
    }
    private R8LinuxStreamServiceIssuer(Context c,R8NativeCompilerMaterial.Installation installation,long sourceSite,Supplier<String> ids,boolean windowsHost,boolean macHost,boolean windowsIdentity){
        this.windowsHost=windowsHost;this.macHost=macHost;this.windowsIdentity=windowsIdentity;this.c=c;this.installation=installation;this.sourceSite=sourceSite;this.ids=ids;fileOpen=c.binding().serviceId().equals("io.file.open");identityObserve=c.binding().serviceId().equals("file.identity.observe");fileDelete=c.binding().serviceId().equals("io.file.delete");fileRoute=fileOpen||identityObserve||fileDelete;close=c.binding().serviceId().equals("io.handle.close");flush=c.binding().serviceId().equals("io.stream.flush");counted=Set.of("io.stream.read","io.stream.write","io.console.read","io.console.write").contains(c.binding().serviceId());reading=Set.of("io.stream.read","io.console.read").contains(c.binding().serviceId());boolean supported=windowsIdentity?R8WindowsIdentityServiceIssuer.supports(c):windowsHost?supportsWindowsFiles(c):macHost?supportsMacFiles(c):supports(c);require(supported&&sourceSite>0&&installation.grant().equals(c.grant()),"Actual controller-owned service route unavailable");
        List<String> nativeEndpointSymbols=(windowsHost||macHost)?nativeEndpointSymbols(c):List.of();
        String endpoint=(windowsHost||macHost)?nativeEndpointSymbols.get(0):fileDelete?"unlinkat":fileRoute?"openat2":close?"close":flush?"write":counted?reading?"read":"write":"lseek";
        var selected=R8StandardServiceRoute.verify(c.store(),c.grant().profile(),c.binding(),c.grant().target());recipe=selected.reference();var actualEndpoints=Json.array(selected.document().get("selected_endpoints")).stream().map(Json::object).toList();Set<String> actualEndpointSymbols=actualEndpoints.stream().map(row->Json.text(row.get("native_symbol_or_protocol_id"))).collect(java.util.stream.Collectors.toCollection(LinkedHashSet::new));boolean endpointRoute=fileRoute?!actualEndpoints.isEmpty()&&actualEndpoints.stream().allMatch(row->"APPROVED_GUARD_PROTOCOL".equals(row.get("kind"))):actualEndpointSymbols.equals(windowsHost||macHost?new LinkedHashSet<>(nativeEndpointSymbols):close?Set.of("close","write","__errno_location"):Set.of(endpoint,"__errno_location"));require(endpointRoute,"Actual native service endpoint route differs");
        for(ContentRef source:List.of(installation.root().installedProvider(),installation.root().loaderContract(),installation.stack().providerProfile(),installation.stack().installedTargetRuntime(),c.helper().ref(),recipe,c.resourceLedger(),c.authorization(),c.guard(),c.runtimeProfile()))c.store().verifyPresent(source);
        String hostPrefix=windowsHost?"windows":macHost?"darwin":"linux";var input=inputWords(c.binding().serviceId());var argumentFrame=c.helper().terminalWordFrame(hostPrefix+"-service-callback-arguments",input);var resultFrame=c.helper().terminalWordFrame(hostPrefix+"-service-callback-result",OUTPUT);
        String digest=Archive.sha256((c.accepted().graph().moduleId()+"/"+c.operation().id()+"/"+c.helper().ref().sha256()+"/"+c.grant().target().id).getBytes(StandardCharsets.UTF_8));String symbol=R8LinuxServiceCallback.SYMBOL_ID_PREFIX+digest,nativeName=R8LinuxServiceCallback.SYMBOL_PREFIX+digest,machine=hostPrefix+"-service-callback-body-"+digest;
        ContentRef signature=retain("NATIVE_LINUX_SERVICE_CALLBACK_SIGNATURE",Json.obj("schema","AIC.NativeServiceAdapterSignature/1","accepted_typed_ir",c.accepted().typedRef().wire(),"actual_source",c.operation().source().wire(),"target_abi",installation.abiProfile(),"private_abi","DP09-PRIVATE-CALL","arguments",List.of("context","immutable_plan","argument_frame","result_frame"),"result","I32","argument_layout_ref",argumentFrame.ref().wire(),"result_layout_ref",resultFrame.ref().wire()));
        ContentRef definition=retain("ACTUAL_LINUX_NATIVE_SERVICE_CALLBACK_BODY",Json.obj("symbol_id",symbol,"native_name",nativeName,"machine_body_id",machine,"signature_ref",signature.wire(),"actual_provider_installation_ref",installation.root().installedProvider().wire(),"actual_loader_contract_ref",installation.root().loaderContract().wire(),"guarded_callback_required",true,"unobserved_execution_status","UNKNOWN"));
        var spec=new R8NativeSectionProducer.SymbolSpec(symbol,nativeName,"LOCAL","HIDDEN","FUNCTION",definition,ContentRef.notCreated("Actual controller callback is a defined product body"),signature,true,Json.obj("native_service_callback",true,"actual_controller_trap_required",true),installation.abiProfile());
        ContentRef callable=retain("NATIVE_LINUX_SERVICE_CALLBACK_REGISTRATION",Json.obj("schema","AIC.NativeRegisteredServiceSymbol/1","state","REGISTERED","role","ENDPOINT_ADAPTER","selected_route_ref",recipe.wire(),"service_binding_ref",c.binding().ref().wire(),"helper_ref",c.helper().ref().wire(),"helper_key",machine,"symbol_id",symbol,"native_name",nativeName,"signature_ref",signature.wire(),"actual_definition_ref",definition.wire(),"input_words",Integer.toString(input.size()),"output_words",Integer.toString(OUTPUT.size())));
        int extent=R8NativeHelperPlans.PLAN_BYTES;byte[] exact=ByteBuffer.allocate(extent).order(ByteOrder.LITTLE_ENDIAN).putInt(1).putInt(extent).putLong(c.helper().opcodeOrdinal()).put(hash(signature)).put(hash(argumentFrame.ref())).put(hash(resultFrame.ref())).put(hash(c.helper().guard())).putLong(argumentFrame.totalBytes()).putLong(resultFrame.totalBytes()).array();ContentRef immutable=c.store().putBytes(ids.get(),"application/octet-stream",exact);
        ContentRef transport=retain("NATIVE_LINUX_SERVICE_CALLBACK_TRANSPORT",Json.obj("schema","AIC.NativeServiceAdapterTransport/1","state","REGISTERED","private_abi","DP09-PRIVATE-CALL","target",c.grant().target().id,"service_binding_ref",c.binding().ref().wire(),"source_helper_ref",c.helper().ref().wire(),"callable_registration_ref",callable.wire(),"immutable_plan_ref",immutable.wire(),"argument_layout_ref",argumentFrame.ref().wire(),"result_layout_ref",resultFrame.ref().wire(),"guard_plan_ref",c.helper().guard().wire(),"runtime_profile_ref",c.runtimeProfile().wire(),"argument_value_ids",input,"result_value_ids",OUTPUT,"live_mask",Long.toUnsignedString(installation.root().liveMask())));
        var adapterSource=new R8NativeServiceAdapterCall.Source(transport,immutable,argumentFrame,resultFrame,c.helper().guard(),installation.root().liveMask(),this);callback=new RegisteredSymbol(SymbolRole.ENDPOINT_ADAPTER,machine,spec,definition,callable,adapterSource);
        // This actual generated fallback is reached only if the mandatory controller
        // trap is absent; no OS effect or successful callback result can originate here.
        var stack=c.store().readJson(installation.stack().installedTargetRuntime());var frame=new R8NativeSectionProducer.FrameAuthority(installation.stack().installedTargetRuntime(),definition,definition,R8Budget.unsigned(stack.get("entry_modulus")),R8Budget.unsigned(stack.get("entry_residue")),R8Budget.unsigned(stack.get("stack_bound_bytes")),R8Budget.unsigned(stack.get("page_size_bytes")),0,16,null,false);
        String section=c.sections().sectionId("CODE","ORDINARY");Label ret=new Label(machine+"-return",section,null);Reg status=R8NativePrivateCalls.status(c.grant().target());var b=new R8WordBuilder(c.grant().target(),machine,section,List.of(c.operation().id()),null,status,ret,null,null,c.checkpoint());b.status(2);b.mark(ret);b.terminate();var emitted=b.finish();body=new R8NativeSelector.FunctionBody(new MachineFunction(machine,signature,installation.abiProfile(),definition,emitted.blocks()),0,0,emitted.fixups(),Map.of(),machine+"-entry",ret.labelId());c.sections().registerBody(null,machine,spec,frame);
        endpointRegistry=retain("NATIVE_LINUX_STREAM_ENDPOINT_REGISTRY",Json.obj("selected_endpoints",actualEndpoints,"callbacks",List.of(Json.obj("callback_symbol_id",symbol,"callback_symbol_name",nativeName,"actual_callback_registration_ref",callable.wire(),"actual_transport_ref",transport.wire(),"immutable_plan_ref",immutable.wire(),"argument_layout_ref",argumentFrame.ref().wire(),"result_layout_ref",resultFrame.ref().wire()))));
        reservation=retain("NATIVE_LINUX_STREAM_RESERVATION_PLAN",Json.obj("actual_resource_profile_ref",c.resourceProfile().wire(),"actual_resource_ledger_ref",c.resourceLedger().wire(),"actual_guard_ref",c.guard().wire(),"terminal_contract_sha256",Archive.sha256(R8Product.current().asset(R8NativeServiceTerminalGeometry.ASSET)),"no_external_action_before_actual_ticket",true));
        observation=retain("NATIVE_LINUX_STREAM_OBSERVATION_PLAN",windowsHost?Json.obj("actual_endpoint_registry_ref",endpointRegistry.wire(),"immutable_transport_ref",transport.wire(),"actual_os_endpoint",endpoint,"actual_status_domains",List.of("NTSTATUS","WINDOWS_LAST_ERROR"),"actual_last_error_endpoint","GetLastError","controller_produces_actual_observations",true):macHost?Json.obj("actual_endpoint_registry_ref",endpointRegistry.wire(),"immutable_transport_ref",transport.wire(),"actual_os_endpoint",endpoint,"actual_status_domains",List.of("DARWIN_ERRNO"),"actual_errno_endpoint","__error","controller_produces_actual_observations",true):Json.obj("actual_endpoint_registry_ref",endpointRegistry.wire(),"immutable_transport_ref",transport.wire(),"actual_os_endpoint",endpoint,"actual_errno_endpoint","__errno_location","controller_produces_actual_observations",true));
        continuation=retain("NATIVE_LINUX_STREAM_CONTINUATION_PLAN",Json.obj("actual_effect_order_ref",c.operation().effectOrder().wire(),"actual_effect_token_type",c.binding().tokenType().id(),"actual_guard_ref",c.guard().wire(),"observed_terminal_required",true));
        result=retain("NATIVE_LINUX_STREAM_RESULT_PLAN",Json.obj("actual_result_frame_ref",c.helper().result().ref().wire(),"result_type",c.binding().resultType().id(),"normal_type",c.binding().t(),"error_type",c.binding().e(),"partial_type",c.binding().p(),"actual_observer_plan_ref",observation.wire()));
        if(fileRoute){
            ContentRef openPolicy=retain("NATIVE_LINUX_ROOTED_FILE_POLICY_PLAN",Json.obj("actual_authorization_ref",c.authorization().wire(),"actual_guard_ref",c.guard().wire(),"actual_resource_profile_ref",c.resourceProfile().wire(),"actual_binding_ref",c.binding().ref().wire(),"rooted_namespace","CONTROLLER_OWNED_EXCLUSIVE_ROOT","path_resolution",windowsHost?"NTCREATEFILE_ROOTDIRECTORY_SINGLE_COMPONENT_NO_REPARSE_NO_VOLUME_TRANSITION":macHost?"OPENAT_COMPONENT_WALK_NOFOLLOW":"OPENAT2_BENEATH_NO_LINKS_NO_XDEV","mode_alternatives",windowsIdentity?List.of("OBSERVE_EXISTING"):List.of("OPEN_EXISTING_R","OPEN_EXISTING_W","OPEN_EXISTING_RW","CREATE_NEW_RW","APPEND_EXISTING","TRUNCATE_EXISTING_W"),"result_type",c.binding().t(),"runtime_observation","NOT_RUN"));
            ContentRef issuedHandle=windowsIdentity?null:retain("NATIVE_LINUX_FILE_HANDLE_ISSUANCE_PLAN",Json.obj("actual_runtime_profile_ref",c.runtimeProfile().wire(),"actual_result_plan_ref",result.wire(),"actual_open_policy_ref",openPolicy.wire(),"native_custody",windowsHost?"ACTUAL_CONTROLLER_WINDOWS_HANDLE":"ACTUAL_CONTROLLER_FD","registration","CAPABILITY_PAYLOAD_AND_DESCRIPTOR","before_start_reservation",true,"runtime_observation","NOT_RUN"));
            ContentRef identityPlan=retain("NATIVE_LINUX_FILE_IDENTITY_LEASE_PLAN",Json.obj("actual_runtime_profile_ref",c.runtimeProfile().wire(),"actual_root_policy_ref",openPolicy.wire(),"lease_custody",windowsHost?windowsIdentity?"ACTUAL_CONTROLLER_HELD_IDENTITY_ONLY_HANDLES":"ACTUAL_CONTROLLER_HELD_WINDOWS_FILE_IDENTITY":macHost?"ACTUAL_CONTROLLER_HELD_NOFOLLOW_FD_CHAIN":"ACTUAL_CONTROLLER_HELD_O_PATH_FD","claim_fields",List.of("observation_id","authorized_root_id","expected_identity_sha256"),"actual_expiry_and_owner_bound",true,"runtime_observation","NOT_RUN"));
            if(windowsIdentity)issuedHandle=identityPlan;
            provider=retain("NativeFileBrokerProvider/1",Json.obj("binding_sha256",c.binding().ref().sha256(),"broker_endpoints",actualEndpoints,"actual_guard_ref",c.guard().wire(),"broker_artifact_ref",callback.definition().wire(),"broker_abi_ref",signature.wire(),"root_policy_ref",openPolicy.wire(),"path_confinement_ref",openPolicy.wire(),"namespace_exclusion_ref",openPolicy.wire(),"exact_rights_policy_ref",openPolicy.wire(),"reservation_plan_ref",reservation.wire(),"token_plan_ref",continuation.wire(),"actual_identity_observer_ref",observation.wire(),"terminal_observer_ref",result.wire(),"broker_transition_observer_ref",transport.wire(),"open_mode_plan_ref",openPolicy.wire(),"issued_handle_registry_ref",issuedHandle.wire(),"identity_registry_ref",identityPlan.wire(),"identity_lease_plan_ref",identityPlan.wire()));
        }else if(counted){
            ContentRef pin=retain("NATIVE_LINUX_COUNTED_PIN_PLAN",Json.obj("actual_guard_ref",c.guard().wire(),"actual_reservation_plan_ref",reservation.wire(),"actual_buffer_type",c.binding().argumentTypes().get(1).id(),"actual_direction",reading?"RECEIVE":"SEND","actual_pin_precedes_callback",true,"actual_pin_release_requires_terminal",true));
            ContentRef chunk=retain("NATIVE_LINUX_COUNTED_CHUNK_PLAN",Json.obj("actual_resource_profile_ref",c.resourceProfile().wire(),"actual_endpoint_registry_ref",endpointRegistry.wire(),"actual_dispatch_limit","1","bounded_by_actual_requested_length",true,"no_repeat_unknown",true));
            provider=retain("NativeCountedServiceProvider/1",Json.obj("native_endpoints",actualEndpoints,"actual_guard_ref",c.guard().wire(),"handle_affinity_ref",observation.wire(),"buffer_preflight_ref",pin.wire(),"count_status_observer_ref",observation.wire(),"prefix_observer_ref",pin.wire(),"finite_chunk_plan_ref",chunk.wire(),"reservation_plan_ref",reservation.wire(),"token_plan_ref",continuation.wire(),"terminal_observer_ref",result.wire(),"actual_provider_installation_ref",installation.root().installedProvider().wire()));
        }else provider=retain("NativeStreamControlProvider/1",Json.obj("native_endpoints",actualEndpoints,"actual_guard_ref",c.guard().wire(),"owning_generation_ref",observation.wire(),"serialized_cursor_ref",observation.wire(),"pending_buffer_ref",reservation.wire(),"reservation_plan_ref",reservation.wire(),"token_plan_ref",continuation.wire(),"endpoint_observer_ref",endpointRegistry.wire(),"retirement_observer_ref",continuation.wire(),"terminal_observer_ref",result.wire(),"actual_provider_installation_ref",installation.root().installedProvider().wire()));
        List<EndpointRegistration> rows=new ArrayList<>();for(var actualEndpoint:actualEndpoints){boolean adapter=fileRoute?rows.isEmpty():endpoint.equals(actualEndpoint.get("native_symbol_or_protocol_id"));ContentRef registration=retain("NATIVE_LINUX_SERVICE_ENDPOINT_REGISTRATION",Json.obj("schema","AIC.NativeServiceEndpointRegistration/1","state","REGISTERED","actual_provider_ref",provider.wire(),"actual_endpoint",actualEndpoint,"actual_adapter_registration_ref",adapter?callable.wire():null,"actual_controller_owned",true));rows.add(new EndpointRegistration(actualEndpoint,registration,adapter?callback:null));}endpoints=List.copyOf(rows);
        runtimeRegistration=retain("NATIVE_LINUX_SERVICE_RUNTIME_REGISTRATION",Json.obj("schema","AIC.NativeServiceRuntimeRegistration/1","state","REGISTERED","provider_ref",provider.wire(),"runtime_profile_ref",c.runtimeProfile().wire(),"guard_binding_ref",c.guard().wire(),"authorization_ref",c.authorization().wire()));
        if(fileRoute)runtime=new RuntimeBinding<>(R8NativeFileBroker.BoundProvider.class,R8NativeFileBroker.Runtime.class,runtimeRegistration,(bound,direct)->{require(direct.isEmpty(),"Linux rooted file open uses the controller callback");return new FileRuntime(bound);});
        else if(counted)runtime=new RuntimeBinding<>(R8NativeCountedService.BoundProvider.class,R8NativeCountedService.Runtime.class,runtimeRegistration,(bound,direct)->{require(direct.isEmpty(),"Linux counted stream uses the controller callback");return new CountedRuntime(bound);});
        else runtime=new RuntimeBinding<>(R8NativeStreamControl.BoundProvider.class,R8NativeStreamControl.Runtime.class,runtimeRegistration,(bound,direct)->{require(direct.isEmpty(),"Linux owned seek uses the controller callback");return new SeekRuntime(bound);});
    }
    R8NativeCompilation.ServiceInputs inputs(){var registration=new InstalledRegistration(provider,reservation,observation,continuation,result,null,null,endpoints,runtime,new InstalledTerminalObserver(null,this::terminal));return new R8NativeCompilation.ServiceInputs(c.grant(),c.authorization(),c.guard(),c.runtimeProfile(),registration,this);}
    R8NativeSelector.FunctionBody body(){return body;}
    private R8NativeServiceResultAssembler.Source terminal(Prepared actual){require(prepared==null&&actual.context()==c&&actual.recipe().recipeRef().equals(recipe),"Actual terminal observer selection differs");prepared=actual;
        ContentRef countUnit=counted&&prepared.countSpecialization()!=null?prepared.countSpecialization():ContentRef.notCreated("No additional adopted count specialization");
        pinned=new Provider(installation.root().installedProvider(),Map.of("service_binding_ref",c.binding().ref(),"selected_recipe_ref",recipe,"helper_signature_ref",c.helper().signature(),"guard_binding_ref",c.guard(),"target_profile_ref",installation.target(),"runtime_profile_ref",c.runtimeProfile(),"provider_artifact_ref",callback.definition(),"adopted_count_unit_ref",countUnit,"typed_projection_registry_ref",prepared.reference(),"endpoint_registry_ref",endpointRegistry));
        observer=retain("NATIVE_LINUX_STREAM_TERMINAL_OBSERVER",Json.obj("schema","AIC.NativeServiceTerminalObserverRegistration/1","state","REGISTERED","source_helper_ref",c.helper().ref().wire(),"guard_binding_ref",c.guard().wire(),"runtime_profile_ref",c.runtimeProfile().wire(),"completion_encoding",counted?"STATUS_AND_EFFECT_TAG":"EFFECT_VALUE_TAG","payload_layout",fileRoute?"DIRECT":close?"STREAM_CLOSE":flush?"STREAM_FLUSH":counted?reading?"COUNTED_READ":"COUNTED_WRITE":"STREAM_SEEK","actual_provider_ref",provider.wire(),"actual_observation_plan_ref",observation.wire(),"actual_continuation_plan_ref",continuation.wire(),"actual_result_plan_ref",result.wire(),"terminal_layout_ref",prepared.reference().wire(),"adopted_transport_sha256",Archive.sha256(R8Product.current().asset(R8NativeServiceTerminalGeometry.ASSET)),"terminal_provider_identity",pinned.wire()));return R8NativeServiceTerminalTransport.bind(prepared,observer,pinned,this);
    }
    private ContentRef retain(String kind,Map<String,Object> fields){Map<String,Object> row=new LinkedHashMap<>(fields);row.put("kind",windowsHost?kind.replace("LINUX","WINDOWS"):macHost?kind.replace("LINUX","DARWIN"):kind);row.putIfAbsent("state","COMPILE_PLAN");row.put("service_id",c.binding().serviceId());row.put("target",c.grant().target().id);row.put("selected_route_ref",recipe.wire());row.put("service_binding_ref",c.binding().ref().wire());row.put("source_helper_ref",c.helper().ref().wire());row.put("helper_ref",c.helper().ref().wire());return c.store().putBytes(ids.get(),"application/json",Json.canonicalBytes(row,c.grant().profile().cap("per_file_bytes"),Math.toIntExact(c.grant().profile().cap("parse_depth")),c.checkpoint()::check));}

    private static List<String> nativeEndpointSymbols(Context source){
        String id=source.binding().serviceId()+"@"+source.grant().target().id;
        Map<String,Object> row=Json.object(Json.parse(R8Product.current().exactRowAsset("DP15_FinalStandardServicePlanBindings.jsonl","id",id)));
        List<Map<String,Object>> endpoints=Json.array(row.get("native_endpoint_refs")).stream().map(Json::object).toList();
        require(!endpoints.isEmpty(),"Adopted Windows service endpoint list is unavailable: "+id);
        List<String> symbols=endpoints.stream().map(endpoint->Json.text(endpoint.get("symbol"))).toList();
        require(new LinkedHashSet<>(symbols).size()==symbols.size(),"Adopted native service endpoint list repeats a symbol: "+id);
        return symbols;
    }
    private static byte[] hash(ContentRef ref){return HexFormat.of().parseHex(ref.sha256());}
    private static void require(boolean ok,String detail){if(!ok)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    @Override public void verifyProvider(Context context,SelectedRecipe selected,Registration actual){require(context==c&&selected.recipeRef().equals(recipe)&&actual.provider().equals(provider)&&actual.reservation().equals(reservation)&&actual.actualObservationPlan().equals(observation)&&actual.actualContinuationPlan().equals(continuation)&&actual.actualResultPlan().equals(result)&&actual.endpoints().equals(endpoints)&&actual.runtime()==runtime,"Actual installed seek provider selection differs");}
    @Override public void verifySymbol(Context context,SelectedRecipe recipe,RegisteredSymbol symbol){require(context==c&&recipe.recipeRef().equals(this.recipe)&&symbol==callback,"Actual installed Linux callback symbol differs");}
    @Override public void verifyEndpoint(Context context,SelectedRecipe recipe,EndpointRegistration selected){require(context==c&&recipe.recipeRef().equals(this.recipe)&&endpoints.contains(selected),"Actual Linux seek endpoint is not installed");}
    @Override public void verifyRuntime(Context context,SelectedRecipe recipe,RuntimeBinding<?,?> registration,Object bound,Object actualRuntime){require(context==c&&recipe.recipeRef().equals(this.recipe)&&registration==runtime&&(fileRoute?actualRuntime instanceof FileRuntime file&&file.provider()==bound:counted?actualRuntime instanceof CountedRuntime count&&count.provider()==bound:actualRuntime instanceof SeekRuntime seek&&seek.provider()==bound),"Actual Linux service runtime differs");}
    @Override public void registeredAdapter(Context context,RegisteredSymbol symbol,R8NativeServiceAdapterCall.Registered actual){require(context==c&&symbol==callback&&registered==null,"Actual Linux callback was already registered or foreign");registered=actual;}
    @Override public void verifyInstallation(Context context,RegisteredSymbol actual,R8NativeServiceAdapterCall.Source source){require(context==c&&actual==callback&&source==callback.transport(),"Actual Linux callback transport differs");}
    @Override public void verifyInstallation(Prepared source,ContentRef registration,Provider provider){require(source==prepared&&registration.equals(observer)&&provider==pinned,"Actual compiled Linux terminal observer differs");c.store().verifyPresent(callback.registration());c.store().verifyPresent(callback.transport().actualTransportContract());}

    @Override public void beforeTerminalReservation(R8WordBuilder b,Context context,NativeContext caller,Root root,R8NativeSelector.Admission original,Snapshot snapshot,List<Reg> operands,Label unavailable){
        require(context==c&&original.operation()==c.operation()&&registered!=null&&operands.size()==(fileOpen?6:identityObserve?5:fileDelete?11:close||flush?2:4)&&!emissions.containsKey(b),"Actual accepted service callback occurrence differs");List<Reg> input=List.copyOf(operands);
        if(counted){
            var type=c.binding().argumentTypes().get(1);boolean immutableConsoleWrite="io.console.write".equals(c.binding().serviceId())&&type.kind()==R8TypedCore.TypeKind.BYTES;
            require(type.kind()==R8TypedCore.TypeKind.REFERENCE||immutableConsoleWrite,"Actual counted stream requires an approved byte range or immutable console output");
            var environment=new R8NativeManagedLowering.Environment(c.accepted().graph(),c.layouts(),c.registry().typeIndices(),caller,snapshot.ownerActor(),snapshot.ownerScope());
            var buffer=new R8NativeManagedLowering.ValueShape(type,List.of(new R8NativeManagedLowering.Piece(input.get(1),0,64)));
            Label refused=b.label("counted-pin-refused"),unknown=b.label("counted-pin-or-ticket-unknown"),ready=b.label("counted-pin-ticket-known");
            var held=R8NativeCountedPin.acquire(b,environment,buffer,input.get(2),snapshot.sourceSite(),reading,refused,unknown);
            List<Reg> withPin=new ArrayList<>(input);withPin.add(held.lease());withPin.add(held.observation());input=List.copyOf(withPin);
            Map<String,Reg> actual=invoke(b,caller,root,original,snapshot.sourceSite(),request(b,input,RESERVE,null,null,null,null,null),unknown);
            Ticket ticket=ticket(b,actual,unknown);emissions.put(b,new Emission(caller,root,original,snapshot,input,actual,ticket,held));b.jump(ready);
            b.mark(refused);b.jump(unavailable);b.mark(unknown);R8NativeCountedPin.holdUnknown(b,held,unavailable);b.jump(unavailable);b.mark(ready);
        }else{
            Map<String,Reg> actual=invoke(b,caller,root,original,snapshot.sourceSite(),request(b,input,RESERVE,null,null,null,null,null),unavailable);
            Ticket ticket=ticket(b,actual,unavailable);emissions.put(b,new Emission(caller,root,original,snapshot,input,actual,ticket,null));
        }
    }
    private static Ticket ticket(R8WordBuilder b,Map<String,Reg> actual,Label unavailable){
        Ticket ticket=new Ticket(word(actual,"ticket_id"),word(actual,"ticket_generation"),word(actual,"provider_admission"),word(actual,"reservation_receipt"),word(actual,"retention_ticket"));
        for(Reg id:List.of(ticket.id(),ticket.generation(),ticket.providerAdmission(),ticket.reservationReceipt(),ticket.retentionTicket()))nonzero(b,id,unavailable);return ticket;
    }
    private Map<String,Reg> invoke(R8WordBuilder b,NativeContext caller,Root root,R8NativeSelector.Admission original,Reg site,List<Reg> input,Label unknown){
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("linux-seek-callback-backing-unavailable"),ready=b.label("linux-seek-callback-backing-observed");acquire(b,gate);var view=R8LinuxServiceRuntimeRoot.lookup(b,root,pinned,site,c.grant().profile().cap("record_count"),bad);var frames=view.adapterFrames(registered.source().arguments().initBitmapBytes(),registered.source().result().initBitmapBytes());R8NativeGuardLowering.release(b,gate);b.jump(ready);b.mark(bad);R8NativeGuardLowering.release(b,gate);b.jump(unknown);b.mark(ready);
        List<Reg> actual=R8NativeServiceAdapterCall.emitController(b,caller,root,original,registered,frames,input,unknown);require(actual.size()==OUTPUT.size(),"Actual Linux seek callback response shape differs");Map<String,Reg> words=new LinkedHashMap<>();for(int i=0;i<OUTPUT.size();i++)words.put(OUTPUT.get(i),actual.get(i));return words;
    }
    private Emission emission(R8WordBuilder b){Emission e=emissions.get(b);require(e!=null,"Actual seek terminal source emission unavailable");return e;}
    private List<Reg> request(R8WordBuilder b,List<Reg> original,long phase,Reg ticket,Reg event,Reg tag,Reg frame,Reg bitmap){
        List<Reg> input=new ArrayList<>(original);input.add(b.literal(phase));
        for(Reg value:new Reg[]{ticket,event,tag,frame,bitmap})input.add(value==null?b.literal(0):value);
        if(counted)for(int i=0;i<8;i++)input.add(b.literal(0));
        return List.copyOf(input);
    }
    private Map<String,Reg> invoke(R8WordBuilder b,long phase,Reg event,Reg tag,Reg frame,Reg bitmap,Label unknown){var e=emission(b);return invoke(b,e.caller(),e.root(),e.original(),e.source().sourceSite(),request(b,e.input(),phase,e.ticket().id(),event,tag,frame,bitmap),unknown);}
    private static Reg word(Map<String,Reg> value,String name){Reg actual=value.get(name);require(actual!=null,"Actual callback response word unavailable: "+name);return actual;}
    private R8LinuxServiceRuntimeRoot.View view(R8WordBuilder b,Root root,Label unknown){return R8LinuxServiceRuntimeRoot.lookup(b,root,pinned,emission(b).source().sourceSite(),c.grant().profile().cap("record_count"),unknown);}
    @Override public Ticket reserve(R8WordBuilder b,NativeContext caller,Root root,Prepared source,Provider provider,R8NativeActorLowering.IdentityCurrent current,Snapshot snapshot,Label unavailable){var actual=emission(b);require(source==prepared&&provider==pinned&&actual.source()==snapshot,"Actual controller admission ticket lineage differs");return actual.ticket();}
    @Override public Region rootBackingLocked(R8WordBuilder b,Root root,Label unknown){return view(b,root,unknown).region(R8LinuxServiceRuntimeRoot.Role.DIRECTORY);}
    @Override public RuntimeProvider resolveProviderLocked(R8WordBuilder b,Root root,Prepared source,Provider provider,Reg site,Label unknown){equal(b,site,b.literal(sourceSite),unknown);return view(b,root,unknown).provider();}
    @Override public void verifyDirectoryLocked(R8WordBuilder b,Root root,Fields directory,Label unknown){var installed=view(b,root,unknown);equal(b,directory.get("directory_identity"),installed.directoryIdentity(),unknown);equal(b,directory.get("directory_generation"),installed.directoryGeneration(),unknown);equal(b,directory.get("root_publication_receipt_id"),installed.publication(),unknown);}
    @Override public void verifyTableLocked(R8WordBuilder b,Root root,String role,Extent table,Label unknown){var v=view(b,root,unknown);switch(role){case "PROVIDER_TABLE"->{equal(b,table.identity(),v.providerTableIdentity(),unknown);equal(b,table.generation(),v.providerTableGeneration(),unknown);equal(b,table.capacity(),v.providerCapacity(),unknown);}case "TICKET_TABLE"->{equal(b,table.identity(),v.ticketTableIdentity(),unknown);equal(b,table.generation(),v.ticketTableGeneration(),unknown);equal(b,table.capacity(),v.ticketCapacity(),unknown);}case "RECEIPT_TABLE"->{equal(b,table.identity(),v.receiptTableIdentity(),unknown);equal(b,table.generation(),v.receiptTableGeneration(),unknown);equal(b,table.capacity(),v.receiptCapacity(),unknown);}default->throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual stream terminal table role unavailable");}}
    private static Reg field(R8WordBuilder b,Reg row,String kind,String name){return loadWord(b,row,R8NativeServiceTerminalGeometry.layout(kind).offset(name));}
    private Reg providerRow(R8WordBuilder b,Root root,R8LinuxServiceRuntimeRoot.View v,Label unknown){var r=v.region(R8LinuxServiceRuntimeRoot.Role.PROVIDER_TABLE);Reg key=v.provider().registration();return unique(b,r.address(),v.providerCapacity(),R8NativeServiceTerminalGeometry.layout("provider_row").stride(),key,unknown);}
    private Reg ticketRow(R8WordBuilder b,Root root,Label unknown){var v=view(b,root,unknown);Reg provider=providerRow(b,root,v,unknown);Reg used=field(b,provider,"provider_row","ticket_used");atMost(b,used,v.ticketCapacity(),unknown);return unique(b,v.region(R8LinuxServiceRuntimeRoot.Role.TICKET_TABLE).address(),used,R8NativeServiceTerminalGeometry.layout("ticket_row").stride(),emission(b).ticket().id(),unknown);}
    private static Reg unique(R8WordBuilder b,Reg base,Reg used,long stride,Reg identity,Label unknown){Reg cursor=b.literal(0),selected=b.literal(0);Label loop=b.label("controller-service-row-scan"),next=b.label("controller-service-row-next"),done=b.label("controller-service-row-selected");b.mark(loop);b.branchZero(ult(b,cursor,used),done);Reg row=checkedAdd(b,base,checkedMultiply(b,cursor,stride,unknown),unknown);b.pointer(row,"HEAP");b.branchZero(eq(b,loadWord(b,row,0),identity),next);constant(b,selected,0,unknown);b.move(selected,row);b.mark(next);b.move(cursor,checkedAdd(b,cursor,b.literal(1),unknown));b.jump(loop);b.mark(done);pointer(b,selected,8,unknown);b.pointer(selected,"HEAP");return selected;}
    @Override public Region backingLocked(R8WordBuilder b,Root root,String role,Reg receipt,Label unknown){
        var v=view(b,root,unknown);
        if(Set.of("PROVIDER_ROOT","PROVIDER_TABLE","TICKET_TABLE","RECEIPT_TABLE").contains(role)){Region actual=v.region(R8LinuxServiceRuntimeRoot.Role.valueOf(role));equal(b,receipt,actual.receipt(),unknown);return actual;}
        int ordinal=switch(role){case "CONTROL_FRAME"->1;case "CONTROL_BITMAP"->2;case "EVIDENCE_FRAME"->3;case "EVIDENCE_BITMAP"->4;case "CARRIER_FRAME"->5;case "CARRIER_BITMAP"->6;case "OBSERVER_ARGS"->7;case "OBSERVER_ARGS_BITMAP"->8;case "OBSERVER_RESULT"->9;case "OBSERVER_RESULT_BITMAP"->10;default->throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual stream terminal role unavailable: "+role);};
        var layout=R8NativeServiceTerminalGeometry.layout("ticket_row");var roleLayout=R8NativeServiceTerminalGeometry.layout("role_backing");Reg tuple=checkedAdd(b,ticketRow(b,root,unknown),b.literal(Math.addExact(layout.bytes(),Math.multiplyExact(ordinal-1L,roleLayout.stride()))),unknown);b.pointer(tuple,"HEAP");constant(b,field(b,tuple,"role_backing","role_code"),ordinal,unknown);constant(b,field(b,tuple,"role_backing","present"),1,unknown);equal(b,field(b,tuple,"role_backing","backing_receipt_id"),receipt,unknown);constant(b,field(b,tuple,"role_backing","space_code"),1,unknown);
        Reg allocationId=field(b,tuple,"role_backing","allocation_id"),offset=field(b,tuple,"role_backing","subrange_offset"),allocation=lookup(b,table(b,root.directory(),"AllocationHeader",unknown),allocationId,unknown);Reg address=checkedAdd(b,R8NativeGuardLowering.field(b,allocation,"AllocationHeader","physical_base"),offset,unknown);
        return new Region(receipt,allocationId,field(b,tuple,"role_backing","allocation_generation"),address,offset,field(b,tuple,"role_backing","extent_bytes"),field(b,tuple,"role_backing","charge_id"),field(b,tuple,"role_backing","owner_actor"),field(b,tuple,"role_backing","owner_scope"),field(b,tuple,"role_backing","scope_identity"),field(b,tuple,"role_backing","lifetime_id"),field(b,tuple,"role_backing","required_rights"),R8NativeGuardLowering.field(b,allocation,"AllocationHeader","region_contract_id"),"HEAP","FUNCTION_FRAME");
    }
    private Reg receiptFor(R8WordBuilder b,Root root,Ticket ticket,String role,Label unknown){var v=view(b,root,unknown);Reg provider=providerRow(b,root,v,unknown),used=field(b,provider,"provider_row","receipt_used");atMost(b,used,v.receiptCapacity(),unknown);Reg cursor=b.literal(0),selected=b.literal(0),base=v.region(R8LinuxServiceRuntimeRoot.Role.RECEIPT_TABLE).address();long stride=R8NativeServiceTerminalGeometry.layout("receipt_binding_row").stride(),code=R8NativeServiceTerminalGeometry.receiptRole(role);Label loop=b.label("controller-service-receipt-scan"),next=b.label("controller-service-receipt-next"),done=b.label("controller-service-receipt-observed");b.mark(loop);b.branchZero(ult(b,cursor,used),done);Reg row=checkedAdd(b,base,checkedMultiply(b,cursor,stride,unknown),unknown);b.pointer(row,"HEAP");b.branchZero(and(b,eq(b,field(b,row,"receipt_binding_row","ticket_id"),ticket.id()),eq(b,field(b,row,"receipt_binding_row","role_code"),b.literal(code))),next);equal(b,field(b,row,"receipt_binding_row","record_generation"),ticket.generation(),unknown);constant(b,selected,0,unknown);b.move(selected,loadWord(b,row,0));nonzero(b,field(b,row,"receipt_binding_row","controller_registry_entry_id"),unknown);b.mark(next);b.move(cursor,checkedAdd(b,cursor,b.literal(1),unknown));b.jump(loop);b.mark(done);nonzero(b,selected,unknown);return selected;}
    @Override public Reg providerAdmissionReceiptLocked(R8WordBuilder b,Root root,Ticket ticket,Label unknown){return receiptFor(b,root,ticket,"PROVIDER_ADMISSION",unknown);}
    @Override public Reg eventIdentityReceiptLocked(R8WordBuilder b,Root root,Ticket ticket,Reg actualEvent,Label unknown){return receiptFor(b,root,ticket,"EVENT_IDENTITY_PUBLICATION",unknown);}
    @Override public void verifyOriginLocked(R8WordBuilder b,Root root,Prepared source,Provider provider,RuntimeProvider actualProvider,Ticket ticket,String role,Receipt row,Label unknown){nonzero(b,row.get("controller_registry_entry_id"),unknown);nonzero(b,row.get("actual_capture_source_receipt_id"),unknown);nonzero(b,row.get("actual_observation_identity"),unknown);}
    @Override public void verifyDiagnosticLocked(R8WordBuilder b,Root root,Prepared source,Provider provider,Ticket ticket,Fields evidence,Label unknown){Reg present=evidence.get("native_error_code_present");atMost(b,present,b.literal(1),unknown);Label absent=b.label("native-seek-no-diagnostic"),done=b.label("native-seek-diagnostic-readback");b.branchZero(present,absent);equal(b,evidence.get("native_diagnostic_receipt_id"),receiptFor(b,root,ticket,"NATIVE_DIAGNOSTIC",unknown),unknown);b.jump(done);b.mark(absent);constant(b,evidence.get("native_diagnostic_receipt_id"),0,unknown);b.mark(done);}
    @Override public void verifyCountLocked(R8WordBuilder b,Root root,Prepared source,Provider provider,Ticket ticket,Fields evidence,Label unknown){constant(b,evidence.get("count_unit_code"),source.countUnit().code(),unknown);}
    @Override public void verifyTypedValueLocked(R8WordBuilder b,Root root,Prepared source,Provider provider,Ticket ticket,String role,Slot actual,Reg receipt,Label unknown){
        equal(b,receipt,receiptFor(b,root,ticket,"TYPED_RESULT",unknown),unknown);
        if(!Set.of("OUTER_ERROR","INNER_COUNTED_ERROR").contains(role))return;
        var env=new R8NativeManagedLowering.Environment(c.accepted().graph(),c.layouts(),c.registry().typeIndices(),emission(b).caller(),root.actor(),emission(b).source().ownerScope());
        var string=c.accepted().graph().type("string");require(string!=null&&string.kind()==R8TypedCore.TypeKind.STRING,"Actual ServiceError string type unavailable");
        List<Reg> codeWords=new ArrayList<>(),nativeWords=new ArrayList<>();Reg category=null,presence=null;
        for(int i=0;i<actual.pieces().size();i++){var path=actual.pieces().get(i).path();Reg value=actual.registers().get(i);require(!path.isEmpty(),"Actual ServiceError path unavailable");switch(path.get(0).id()){
            case "category"->category=value;
            case "code"->codeWords.add(value);
            case "native_code"->{if(path.get(1).kind().equals("VARIANT_TAG"))presence=value;else nativeWords.add(value);}
            default->throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual ServiceError piece outside registered structure");
        }}
        require(category!=null&&presence!=null&&codeWords.size()==2&&nativeWords.size()==2,"Actual ServiceError pieces differ");
        var codeValue=new R8NativeManagedLowering.ValueShape(string,List.of(new R8NativeManagedLowering.Piece(codeWords.get(0),0,64),new R8NativeManagedLowering.Piece(codeWords.get(1),64,64)));var code=R8NativeManagedLowering.immutable(b,codeValue,env,root.directory(),unknown);R8NativeManagedLowering.validateUtf8(b,code,unknown);
        var categoryType=R8Product.current().linesAsset("DP07_ResultTypeRegistry.jsonl").stream().filter(row->"FailureCategory".equals(row.get("id"))).findFirst().orElseThrow();Reg matched=b.literal(0);
        for(var error:R8Product.current().linesAsset("DP10_FinalServiceErrorRegistry.jsonl"))if(Json.array(error.get("permitted_service_ids")).contains(c.binding().serviceId())){
            byte[] utf=Json.text(error.get("code")).getBytes(StandardCharsets.UTF_8);String name=Json.text(error.get("category"));long tag=R8Budget.unsigned(Json.array(Json.object(categoryType.get("definition_template")).get("alternatives")).stream().map(Json::object).filter(row->name.equals(row.get("id"))).findFirst().orElseThrow().get("tag_value"));
            Label next=b.label("service-error-code-candidate-next");b.branchZero(and(b,eq(b,category,b.literal(tag)),eq(b,code.length(),b.literal(utf.length))),next);Reg same=b.literal(1);for(int j=0;j<utf.length;j++)b.move(same,and(b,same,eq(b,loadByte(b,code.address(),j),b.literal(Byte.toUnsignedInt(utf[j])))));b.move(matched,binary(b,"OR",matched,same));b.mark(next);
        }
        constant(b,matched,1,unknown);atMost(b,presence,b.literal(1),unknown);Label absent=b.label("actual-service-native-code-absent"),done=b.label("actual-service-native-code-checked");b.branchZero(presence,absent);
        var nativeValue=new R8NativeManagedLowering.ValueShape(string,List.of(new R8NativeManagedLowering.Piece(nativeWords.get(0),0,64),new R8NativeManagedLowering.Piece(nativeWords.get(1),64,64)));var nativeText=R8NativeManagedLowering.immutable(b,nativeValue,env,root.directory(),unknown);R8NativeManagedLowering.validateUtf8(b,nativeText,unknown);nonzero(b,nativeText.length(),unknown);atMost(b,nativeText.length(),b.literal(10),unknown);Reg index=b.literal(0);Label scan=b.label("actual-service-errno-text"),checked=b.label("actual-service-errno-text-checked");b.mark(scan);b.branchZero(ult(b,index,nativeText.length()),checked);Reg digit=loadByte(b,add(b,nativeText.address(),index),0);atMost(b,b.literal('0'),digit,unknown);atMost(b,digit,b.literal('9'),unknown);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(checked);b.jump(done);b.mark(absent);for(Reg word:nativeWords)constant(b,word,0,unknown);b.mark(done);
    }
    @Override public void verifyCarrierLocked(R8WordBuilder b,Root root,Prepared source,Provider provider,Ticket ticket,Projection projection,Fields evidence,Region frame,Region bitmap,Label unknown){R8NativeServiceTerminalRegistry.verifyAdmittedRegionLocked(b,root,frame,b.literal(projection.frame().totalBytes()),projection.frame().alignment(),unknown);R8NativeServiceTerminalRegistry.verifyAdmittedRegionLocked(b,root,bitmap,b.literal(projection.frame().initBitmapBytes()),1,unknown);}
    @Override public void verifyObserverFramesLocked(R8WordBuilder b,Root root,Prepared source,Provider provider,Ticket ticket,Locked actual,Label unknown){for(int ordinal=7;ordinal<=10;ordinal++){var tuple=R8NativeServiceTerminalRegistry.role(b,actual,ordinal,unknown);Reg present=tuple.get("present");atMost(b,present,b.literal(1),unknown);Label absent=b.label("controller-observer-not-assigned"),done=b.label("controller-observer-release-observed");b.branchZero(present,absent);constant(b,tuple.get("release_state"),2,unknown);nonzero(b,tuple.get("release_observed_receipt_id"),unknown);b.jump(done);b.mark(absent);constant(b,tuple.get("release_state"),4,unknown);b.mark(done);}}
    @Override public R8NativeServiceTerminalTransport.Claim claimAndCapture(R8WordBuilder b,NativeContext caller,Root root,Prepared source,Provider provider,Ticket ticket,Reg tag,Reg event,Slot assembled,Label unknown){
        var shape=c.helper().result();Reg gate=directoryLock(b,root.directory());Label bad=b.label("linux-seek-capture-backing-invalid"),ready=b.label("linux-seek-capture-backing-ready");
        acquire(b,gate);var v=view(b,root,bad);Region frame=v.region(R8LinuxServiceRuntimeRoot.Role.CAPTURE_FRAME),bitmap=v.region(R8LinuxServiceRuntimeRoot.Role.CAPTURE_BITMAP);
        R8NativeServiceTerminalRegistry.verifyAdmittedRegionLocked(b,root,frame,b.literal(shape.totalBytes()),shape.alignment(),bad);
        R8NativeServiceTerminalRegistry.verifyAdmittedRegionLocked(b,root,bitmap,b.literal(shape.initBitmapBytes()),1,bad);R8NativeServiceTerminalRegistry.disjoint(b,frame,bitmap,bad);
        R8NativeGuardLowering.release(b,gate);b.jump(ready);b.mark(bad);R8NativeGuardLowering.release(b,gate);b.jump(unknown);b.mark(ready);
        FrameAccess capture=R8NativeValueFrame.initializeFrame(b,shape,frame.address(),bitmap.address(),root.instance(),"HEAP","HEAP",unknown);
        R8NativeValueFrame.storeFrame(b,c.accepted().graph(),capture,List.of(assembled),unknown);
        var actual=invoke(b,CLAIM,event,tag,capture.base(),capture.bitmap(),unknown);
        for(String name:List.of("consumer_claim","projection_capture","publication_intent"))nonzero(b,word(actual,name),unknown);
        return new R8NativeServiceTerminalTransport.Claim(word(actual,"consumer_claim"),word(actual,"projection_capture"),word(actual,"publication_intent"));
    }
    @Override public Reg publish(R8WordBuilder b,NativeContext caller,Root root,Prepared source,Provider provider,Ticket ticket,R8NativeServiceTerminalTransport.Claim claim,FrameAccess published,List<Slot> actual,Label unknown){return word(invoke(b,PUBLISH,claim.identity(),claim.projectionCapture(),published.base(),published.bitmap(),unknown),"publication");}
    @Override public void retire(R8WordBuilder b,NativeContext caller,Root root,Prepared source,Provider provider,Ticket ticket,Label unknown){
        var shapes=new ArrayList<>(List.of(source.control(),source.control(),source.evidence(),source.evidence(),source.normal().frame(),source.normal().frame()));
        if(counted||fileOpen||fileDelete)shapes.addAll(List.of(source.partial().frame(),source.partial().frame()));
        for(int ordinal=shapes.size();ordinal>=1;ordinal--){
            var material=invoke(b,RELEASE_INTENT,null,b.literal(ordinal),null,null,unknown);
            var shape=shapes.get(ordinal-1);boolean bitmap=ordinal%2==0;long extent=bitmap?shape.initBitmapBytes():shape.totalBytes(),align=bitmap?1:shape.alignment();
            Reg address=word(material,"release_address");b.pointer(address,"HEAP");
            var region=new R8NativeFrameAdmission.Region("HEAP","FUNCTION_FRAME",address,word(material,"release_allocation"),word(material,"release_generation"),word(material,"release_scope"),word(material,"release_scope_identity"),word(material,"release_lifetime"),word(material,"release_charge"),word(material,"release_contract"),word(material,"release_backing_receipt"));
            var backing=new R8NativePrivateReceipts.RoleBacking(bitmap?R8NativePrivateReceipts.Role.RESULT_BITMAP:R8NativePrivateReceipts.Role.RESULT_FRAME,region,extent,align,b.literal(3),word(material,"release_exclusive"));
            Reg released=R8NativePrivateFrameStorage.releaseSemanticRole(b,caller,root,backing,unknown);
            constant(b,word(invoke(b,RELEASE_OBSERVED,released,b.literal(ordinal),null,null,unknown),"settlement_verified"),1,unknown);
        }
        Reg receipt=word(invoke(b,RETIRE,null,null,null,null,unknown),"settlement_verified");nonzero(b,receipt,unknown);
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("service-retirement-readback-invalid"),done=b.label("service-retirement-readback-completed");acquire(b,gate);
        Reg row=ticketRow(b,root,bad);
        constant(b,field(b,row,"ticket_row","phase"),R8NativeServiceTerminalGeometry.phase("RETIRED"),bad);
        equal(b,receipt,field(b,row,"ticket_row","ticket_retirement_receipt_id"),bad);
        equal(b,receipt,receiptFor(b,root,ticket,"TICKET_RETIREMENT",bad),bad);
        R8NativeGuardLowering.release(b,gate);b.jump(done);b.mark(bad);R8NativeGuardLowering.release(b,gate);b.jump(unknown);b.mark(done);
    }

    // The selected endpoint is dispatched only through the controller transaction
    // above. Generic unguarded adapter admissions cannot create provider receipts.
    @Override public R8NativeServiceAdapterCall.Reservation reserve(R8WordBuilder b,NativeContext caller,Root root,R8NativeServiceAdapterCall.Registered actual,R8NativeSelector.Admission original,Reg plan,Label unknown){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Linux seek uses controller-admitted transport frames");}
    @Override public R8NativeServiceAdapterCall.Start start(R8WordBuilder b,NativeContext caller,Root root,R8NativeServiceAdapterCall.Registered actual,R8NativeServiceAdapterCall.Reservation reservation,FrameAccess args,FrameAccess result,Label unknown){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Linux seek controller owns actual effect start");}
    @Override public R8NativeServiceAdapterCall.Returned observe(R8WordBuilder b,NativeContext caller,Root root,R8NativeServiceAdapterCall.Registered actual,R8NativeServiceAdapterCall.Reservation reservation,R8NativeServiceAdapterCall.Start start,Reg status,Label unknown){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Linux seek controller owns actual effect observation");}
    @Override public R8NativeServiceAdapterCall.Release release(R8WordBuilder b,NativeContext caller,Root root,R8NativeServiceAdapterCall.Registered actual,R8NativeServiceAdapterCall.Reservation reservation,R8NativeServiceAdapterCall.Returned observed,Label unknown){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Linux seek controller owns actual transport retirement");}

    private final class FileRuntime implements R8NativeFileBroker.Runtime {
        private final R8NativeFileBroker.BoundProvider provider;
        private final Map<R8WordBuilder,Map<String,Reg>> started=new IdentityHashMap<>(),completed=new IdentityHashMap<>();
        FileRuntime(R8NativeFileBroker.BoundProvider provider){this.provider=provider;}
        @Override public R8NativeFileBroker.BoundProvider provider(){return provider;}
        @Override public R8NativeFileBroker.Admission admit(R8WordBuilder b,R8NativeFileBroker.Request request,R8NativeActorLowering.IdentityCurrent actor,Label denied,Label unknown){
            var e=emission(b);var words=e.admission();
            equal(b,request.root().single(),e.input().get(0),unknown);Reg mode=fileOpen?request.mode().single():b.literal(0);if(fileOpen)equal(b,mode,e.input().get(4),unknown);equal(b,request.token().single(),e.input().get(fileOpen?5:fileDelete?10:4),unknown);
            if(fileDelete)b.branchZero(eq(b,word(words,"delete_refusal_tag"),b.literal(0)),denied);
            return new R8NativeFileBroker.Admission(actor.runtimeInstance(),actor.runLedgerIdentity(),actor.ledgerGeneration(),actor.authority(),actor.actorId(),actor.actorGeneration(),actor.actorScope(),e.source().sourceSite(),actor.occurrenceSequence(),actor.admissionOrdinal(),request.root().single(),word(words,"root_handle"),word(words,"root_generation"),word(words,"root_scope"),word(words,"root_lifetime"),word(words,"root_identity"),request.token().single(),word(words,"token_domain"),word(words,"token_sequence"),word(words,"token_predecessor"),e.ticket().providerAdmission(),e.ticket().reservationReceipt(),word(words,"namespace_guard"),word(words,"root_policy"),word(words,"path_limit"),word(words,"component_limit"),mode,word(words,"file_type_index"),word(words,"rights_evidence"));
        }
        @Override public void authorize(R8WordBuilder b,R8NativeFileBroker.Request request,R8NativeFileBroker.Admission admission,R8NativeFileBroker.Path path,Label denied,Label unavailable,Label unknown){
            var e=emission(b);var words=e.admission();
            equal(b,path.encoding(),e.input().get(1),denied);equal(b,path.descriptor(),e.input().get(2),denied);equal(b,path.length(),e.input().get(3),denied);
            equal(b,path.address(),word(words,"path_address"),unknown);equal(b,path.length(),word(words,"path_length"),unknown);atMost(b,path.length(),word(words,"path_extent"),unknown);
        }
        @Override public R8NativeFileBroker.Start start(R8WordBuilder b,R8NativeFileBroker.Request request,R8NativeFileBroker.Admission admission,R8NativeFileBroker.Path path){
            Label unknown=b.label("linux-file-start-unknown"),done=b.label("linux-file-start-observed");Map<String,Reg> words=invoke(b,START,null,null,null,null,unknown);started.put(b,words);
            Reg disposition=b.fresh(),evidence=b.fresh();b.move(disposition,word(words,"disposition"));b.move(evidence,word(words,"start_evidence"));b.jump(done);b.mark(unknown);b.literal(disposition,4);b.literal(evidence,0);b.mark(done);
            return new R8NativeFileBroker.Start(disposition,evidence);
        }
        @Override public R8NativeFileBroker.Resolved resolve(R8WordBuilder b,R8NativeFileBroker.Request request,R8NativeFileBroker.Admission admission,R8NativeFileBroker.Path path,R8NativeFileBroker.Start start){
            var words=Objects.requireNonNull(started.get(b));
            return new R8NativeFileBroker.Resolved(word(words,"disposition"),word(words,"native_code"),word(words,"resolve_observation"),start.evidence(),admission.rootIdentity(),admission.rootGeneration(),admission.namespaceGuard(),word(words,"parent_identity"),word(words,"path_address"),word(words,"path_length"),word(words,"path_extent"),word(words,"path_evidence"),word(words,"exists"),word(words,"regular_file"),word(words,"target_identity"),word(words,"target_generation"),word(words,"target_guard"),b.literal(1),b.literal(1));
        }
        @Override public R8NativeFileBroker.Opened openOnce(R8WordBuilder b,R8NativeFileBroker.Request request,R8NativeFileBroker.Admission admission,R8NativeFileBroker.Path path,R8NativeFileBroker.Resolved actual) {
            Label unknown=b.label("linux-file-open-unknown"),done=b.label("linux-file-open-observed");var actualWords=invoke(b,DISPATCH,null,null,null,null,unknown);Map<String,Reg> words=new LinkedHashMap<>();
            for(String name:OUTPUT){Reg value=b.fresh();b.move(value,word(actualWords,name));words.put(name,value);}
            completed.put(b,words);b.jump(done);b.mark(unknown);for(var word:words.entrySet())b.literal(word.getValue(),word.getKey().equals("disposition")?4:0);b.mark(done);
            Reg disposition=word(words,"disposition");
            return new R8NativeFileBroker.Opened(disposition,word(words,"native_code"),word(words,"observation"),word(words,"root_identity"),word(words,"parent_identity"),word(words,"namespace_guard"),admission.mode(),word(words,"file_identity"),word(words,"file_generation"),word(words,"created"),word(words,"truncated"),word(words,"handle_issued"),word(words,"handle_descriptor"),word(words,"opened_handle"),word(words,"opened_generation"),word(words,"opened_scope"),word(words,"opened_lifetime"),word(words,"file_type_index"),word(words,"rights_evidence"),word(words,"registration_evidence"));
        }
        @Override public R8NativeFileBroker.Terminal finish(R8WordBuilder b,R8NativeFileBroker.Request request,R8NativeFileBroker.Admission admission,R8NativeFileBroker.Start start,R8NativeFileBroker.Resolved actual,Reg disposition,Reg nativeCode,Reg observation,List<Reg> normal,List<Reg> partial){
            var words=completed.get(b);
            return words==null?unresolved(b):new R8NativeFileBroker.Terminal(word(words,"terminal_completion"),word(words,"terminal_observation"),word(words,"error_code"));
        }
        private R8NativeFileBroker.Terminal unresolved(R8WordBuilder b){return new R8NativeFileBroker.Terminal(b.literal(4),b.literal(0),b.literal(0));}
        @Override public R8NativeFileBroker.Terminal rejected(R8WordBuilder b,R8NativeFileBroker.Request request,R8NativeFileBroker.Admission a,R8NativeFileBroker.Failure failure,Reg cause,boolean started){
            if(!(fileOpen||fileDelete||identityObserve))return unresolved(b);
            return rejectTagged(b,cause,b.literal(R8NativeFileBroker.serviceFailureTag(failure)),started);
        }
        private R8NativeFileBroker.Terminal rejectTagged(R8WordBuilder b,Reg cause,Reg tag,boolean started){
            Label unknown=b.label("linux-rooted-file-rejection-unknown"),done=b.label("linux-rooted-file-rejection-observed");
            nonzero(b,cause,unknown);nonzero(b,tag,unknown);Map<String,Reg> words=invoke(b,REJECT,cause,tag,b.literal(started?1:0),null,unknown);
            Reg completion=b.fresh(),observation=b.fresh(),error=b.fresh();b.move(completion,word(words,"terminal_completion"));b.move(observation,word(words,"terminal_observation"));b.move(error,word(words,"error_code"));b.jump(done);
            b.mark(unknown);b.literal(completion,4);b.literal(observation,0);b.literal(error,0);b.mark(done);return new R8NativeFileBroker.Terminal(completion,observation,error);
        }
        @Override public R8NativeFileBroker.Terminal unavailable(R8WordBuilder b,R8NativeFileBroker.Request request,R8NativeFileBroker.Admission a){
            if(!fileDelete)return unresolved(b);var words=Objects.requireNonNull(started.get(b));return rejectTagged(b,word(words,"delete_refusal_cause"),word(words,"delete_refusal_tag"),false);
        }
        @Override public R8NativeFileBroker.Terminal deniedBefore(R8WordBuilder b,R8NativeFileBroker.Request request){
            if(!fileDelete)return unresolved(b);var words=emission(b).admission();return rejectTagged(b,word(words,"delete_refusal_cause"),word(words,"delete_refusal_tag"),false);
        }
        @Override public R8NativeFileBroker.Terminal unknownBefore(R8WordBuilder b,R8NativeFileBroker.Request request){return unresolved(b);}
        @Override public R8NativeFileBroker.Terminal unknown(R8WordBuilder b,R8NativeFileBroker.Request request,R8NativeFileBroker.Admission a){return unresolved(b);}
        @Override public R8NativeFileBroker.HeldIdentity hold(R8WordBuilder b,R8NativeFileBroker.Request request,R8NativeFileBroker.Admission a,R8NativeFileBroker.Path path,R8NativeFileBroker.Resolved actual,Label denied,Label unknown){
            require(fileDelete,"Selected rooted service has no held identity endpoint");Map<String,Reg> words=emission(b).admission();constant(b,word(words,"identity_active"),1,denied);R8NativeFileBroker.Bytes observation=claim(words,"observation"),root=claim(words,"root"),digest=claim(words,"digest");
            return new R8NativeFileBroker.HeldIdentity(word(words,"identity_lease"),word(words,"identity_generation"),word(words,"identity_row"),a.run(),a.generation(),a.authority(),a.actor(),a.actorGeneration(),a.scope(),actual.rootIdentity(),actual.parentIdentity(),actual.targetIdentity(),actual.targetGeneration(),actual.namespaceGuard(),b.literal(1),word(words,"identity_expiry"),word(words,"identity_charge"),observation.address(),observation.length(),observation.extent(),root.address(),root.length(),root.extent(),digest.address(),digest.length(),digest.extent(),word(words,"identity_evidence"));
        }
        @Override public R8NativeFileBroker.Deleted deleteOnce(R8WordBuilder b,R8NativeFileBroker.Request request,R8NativeFileBroker.Admission a,R8NativeFileBroker.Path path,R8NativeFileBroker.Resolved actual,R8NativeFileBroker.HeldIdentity identity){
            require(fileDelete,"Selected rooted service has no delete endpoint");Label unresolved=b.label("linux-file-delete-unknown"),done=b.label("linux-file-delete-observed");Map<String,Reg> response=invoke(b,DISPATCH,null,null,null,null,unresolved);Map<String,Reg> words=new LinkedHashMap<>();for(String name:OUTPUT){Reg value=b.fresh();b.move(value,word(response,name));words.put(name,value);}completed.put(b,words);b.jump(done);b.mark(unresolved);for(var word:words.entrySet())b.literal(word.getValue(),word.getKey().equals("disposition")?4:0);b.mark(done);
            return new R8NativeFileBroker.Deleted(word(words,"disposition"),word(words,"native_code"),word(words,"observation"),word(words,"root_identity"),word(words,"parent_identity"),word(words,"namespace_guard"),word(words,"file_identity"),word(words,"file_generation"),word(words,"identity_lease"),word(words,"identity_generation"),word(words,"removed"),word(words,"retirement_evidence"));
        }
        @Override public R8NativeFileBroker.Observed observeOnce(R8WordBuilder b,R8NativeFileBroker.Request request,R8NativeFileBroker.Admission a,R8NativeFileBroker.Path path,R8NativeFileBroker.Resolved actual){
            require(identityObserve,"Selected rooted service has no identity observation endpoint");Label unknown=b.label("linux-file-identity-unknown"),done=b.label("linux-file-identity-observed");
            var response=invoke(b,DISPATCH,null,null,null,null,unknown);Map<String,Reg> words=new LinkedHashMap<>();for(String name:OUTPUT){Reg value=b.fresh();b.move(value,word(response,name));words.put(name,value);}
            completed.put(b,words);b.jump(done);b.mark(unknown);for(var word:words.entrySet())b.literal(word.getValue(),word.getKey().equals("disposition")?4:0);b.mark(done);
            R8NativeFileBroker.Bytes observation=claim(words,"observation"),rootId=claim(words,"root"),digest=claim(words,"digest");
            var held=new R8NativeFileBroker.HeldIdentity(word(words,"identity_lease"),word(words,"identity_generation"),word(words,"identity_row"),a.run(),a.generation(),a.authority(),a.actor(),a.actorGeneration(),a.scope(),actual.rootIdentity(),actual.parentIdentity(),actual.targetIdentity(),actual.targetGeneration(),actual.namespaceGuard(),b.literal(1),word(words,"identity_expiry"),word(words,"identity_charge"),observation.address(),observation.length(),observation.extent(),rootId.address(),rootId.length(),rootId.extent(),digest.address(),digest.length(),digest.extent(),word(words,"identity_evidence"));
            return new R8NativeFileBroker.Observed(word(words,"disposition"),word(words,"native_code"),word(words,"observation"),held,observation,rootId,digest);
        }
        private R8NativeFileBroker.Bytes claim(Map<String,Reg> words,String role){String prefix="claim_"+role+"_";return new R8NativeFileBroker.Bytes(word(words,prefix+"descriptor"),word(words,prefix+"length"),word(words,prefix+"address"),word(words,prefix+"extent"),word(words,prefix+"evidence"));}

    }

    private final class CountedRuntime implements R8NativeCountedService.Runtime {
        private final R8NativeCountedService.BoundProvider provider;
        private record Dispatch(Reg offset,Reg bytes,Reg ordinal){}
        private record Finished(Reg confirmed,Reg disposition,Reg nativeCode,Reg dispatches){}
        private final Map<R8WordBuilder,Dispatch> dispatched=new IdentityHashMap<>();
        private final Map<R8WordBuilder,Finished> finished=new IdentityHashMap<>();
        private final List<String> results=List.of("start_status","observation","native_code","terminal_observation","settlement_verified",
                "counted_status","counted_outcome","counted_disposition","counted_observed_count","counted_count","counted_confirmation","counted_payload_kind");
        CountedRuntime(R8NativeCountedService.BoundProvider provider){this.provider=provider;}
        @Override public R8NativeCountedService.BoundProvider provider(){return provider;}
        @Override public R8NativeCountedService.Admission admit(R8WordBuilder b,R8NativeCountedService.Request request,Label denied,Label unknown){
            var e=emission(b);var words=e.admission();var pin=Objects.requireNonNull(e.pin());Reg requested=word(words,"counted_requested");
            equal(b,request.capability().single(),e.input().get(0),unknown);equal(b,request.buffer().single(),e.input().get(1),unknown);
            if(request.length()!=null)equal(b,request.length().single(),requested,unknown);equal(b,requested,e.input().get(2),unknown);equal(b,request.token().single(),e.input().get(3),unknown);
            List<Reg> nativePin=List.of(pin.address(),pin.extent(),pin.observation(),pin.allocationId(),pin.generation(),pin.offset(),pin.lease(),pin.charge());
            List<String> actualFields=List.of("counted_address","counted_extent","counted_pin_observation","counted_allocation","counted_generation","counted_offset","counted_pin","counted_charge");
            for(int i=0;i<actualFields.size();i++)equal(b,nativePin.get(i),word(words,actualFields.get(i)),unknown);
            equal(b,word(words,"max_chunk"),requested,unknown);constant(b,word(words,"max_dispatches"),1,unknown);
            Reg scratchBase=word(words,"counted_scratch_address"),scratchExtent=word(words,"counted_scratch_extent"),scratchCharge=word(words,"counted_scratch_charge"),scratchCapacity=word(words,"counted_scratch_capacity");
            if(reading){
                Reg gate=directoryLock(b,e.root().directory());Label bad=b.label("counted-cell-scratch-unknown"),ready=b.label("counted-cell-scratch-observed");
                acquire(b,gate);var actual=view(b,e.root(),bad).region(R8LinuxServiceRuntimeRoot.Role.COUNTED_CELL_SCRATCH);
                equal(b,scratchBase,actual.address(),bad);equal(b,scratchExtent,actual.extent(),bad);equal(b,scratchCharge,actual.charge(),bad);
                equal(b,checkedMultiply(b,scratchCapacity,8,bad),scratchExtent,bad);R8NativeServiceTerminalRegistry.verifyAdmittedRegionLocked(b,e.root(),actual,scratchExtent,8,bad);
                R8NativeGuardLowering.release(b,gate);b.jump(ready);b.mark(bad);R8NativeGuardLowering.release(b,gate);b.jump(unknown);b.mark(ready);
            }
            var scratch=new R8NativeRaceLowering.Region(scratchBase,scratchCapacity,scratchExtent,scratchCharge);
            return new R8NativeCountedService.Admission(pin.address(),pin.extent(),requested,word(words,"max_chunk"),word(words,"max_dispatches"),e.root().actor(),request.environment().scope(),
                    request.capability().single(),request.token().single(),e.ticket().id(),pin.observation(),pin.allocationId(),pin.generation(),pin.offset(),pin.lease(),pin.charge(),scratch);
        }
        private Map<String,Reg> call(R8WordBuilder b,long phase,Reg offset,Reg extent,Reg ordinal,Reg confirmed,Reg disposition,Reg nativeCode,Reg observedCount,Reg actualCount){
            var e=emission(b);List<Reg> input=new ArrayList<>(e.input());input.add(b.literal(phase));input.add(e.ticket().id());for(int i=0;i<4;i++)input.add(b.literal(0));
            for(Reg value:new Reg[]{offset,extent,ordinal,confirmed,disposition,nativeCode,observedCount,actualCount})input.add(value==null?b.literal(0):value);
            require(input.size()==COUNTED_INPUT.size(),"Actual counted Linux callback request geometry differs");
            Label failed=b.label("counted-controller-observation-unavailable"),done=b.label("counted-controller-observation-joined");
            Map<String,Reg> selected=new LinkedHashMap<>();for(String name:results)selected.put(name,b.fresh("controller-counted-"+name));
            var actual=invoke(b,e.caller(),e.root(),e.original(),e.source().sourceSite(),input,failed);
            for(String name:results)b.move(selected.get(name),word(actual,name));b.jump(done);b.mark(failed);
            for(String name:results)b.literal(selected.get(name),switch(name){case "start_status","counted_status","counted_confirmation","settlement_verified"->2;case "counted_disposition"->4;default->0;});
            b.mark(done);return selected;
        }
        private R8NativeCountedService.Terminal terminal(R8WordBuilder b,Map<String,Reg> actual){
            return new R8NativeCountedService.Terminal(word(actual,"counted_status"),word(actual,"counted_outcome"),word(actual,"terminal_observation"),word(actual,"counted_count"),b.literal(0),b.literal(0),word(actual,"counted_payload_kind"));
        }
        @Override public R8NativeCountedService.Terminal zero(R8WordBuilder b,R8NativeCountedService.Request request,R8NativeCountedService.Admission admission){
            return terminal(b,call(b,ZERO,null,null,null,null,null,null,null,null));
        }
        @Override public Reg start(R8WordBuilder b,R8NativeCountedService.Request request,R8NativeCountedService.Admission admission){
            return word(call(b,START,null,null,null,null,null,null,null,null),"start_status");
        }
        @Override public R8NativeCountedService.Chunk chunk(R8WordBuilder b,R8NativeCountedService.Request request,R8NativeCountedService.Admission admission,Reg offset,Reg bytes,Reg dispatchOrdinal){
            dispatched.put(b,new Dispatch(offset,bytes,dispatchOrdinal));
            var actual=call(b,DISPATCH,offset,bytes,dispatchOrdinal,offset,null,null,null,null);
            return new R8NativeCountedService.Chunk(word(actual,"counted_disposition"),word(actual,"counted_observed_count"),word(actual,"counted_count"),word(actual,"native_code"),word(actual,"observation"));
        }
        @Override public Reg confirm(R8WordBuilder b,R8NativeCountedService.Request request,R8NativeCountedService.Admission admission,R8NativeCountedService.Chunk chunk,Reg prior,Reg total){
            var dispatch=Objects.requireNonNull(dispatched.get(b));var actual=call(b,CONFIRM,prior,dispatch.bytes(),dispatch.ordinal(),total,chunk.disposition(),chunk.nativeCode(),chunk.observedCount(),chunk.actualCount());
            return word(actual,"counted_confirmation");
        }
        @Override public R8NativeCountedService.Terminal finish(R8WordBuilder b,R8NativeCountedService.Request request,R8NativeCountedService.Admission admission,Reg confirmed,Reg disposition,Reg nativeCode,Reg dispatches){
            finished.put(b,new Finished(confirmed,disposition,nativeCode,dispatches));
            return terminal(b,call(b,FINISH,null,null,dispatches,confirmed,disposition,nativeCode,null,null));
        }
        @Override public Reg settleVerified(R8WordBuilder b,R8NativeCountedService.Request request,R8NativeCountedService.Admission admission,R8NativeCountedService.Terminal actual){
            var state=Objects.requireNonNull(finished.get(b));return settle(b,actual,state);
        }
        private Reg settle(R8WordBuilder b,R8NativeCountedService.Terminal actual,Finished state){
            Reg status=b.fresh("counted-pin-release-settlement");Label unknown=b.label("counted-pin-terminal-unknown"),done=b.label("counted-pin-settlement-joined");
            constant(b,actual.status(),0,unknown);nonzero(b,actual.observation(),unknown);var pin=Objects.requireNonNull(emission(b).pin());
            R8NativeCountedPin.releaseKnown(b,pin,actual.observation(),unknown);
            var committed=call(b,SETTLE,null,null,state.dispatches(),state.confirmed(),state.disposition(),state.nativeCode(),null,null);
            b.move(status,word(committed,"settlement_verified"));b.jump(done);
            b.mark(unknown);b.literal(status,2);R8NativeCountedPin.holdUnknown(b,pin,done);b.mark(done);return status;
        }
        @Override public R8NativeCountedService.Terminal reject(R8WordBuilder b,R8NativeCountedService.Request request,boolean unknown){
            if(unknown)return unresolved(b,b.literal(0),b.literal(0));
            Reg zero=b.literal(0);var actual=terminal(b,call(b,REJECT,null,null,null,null,null,null,null,null));
            Reg settled=settle(b,actual,new Finished(zero,zero,zero,zero));
            Label done=b.label("counted-refusal-result");
            Reg status=b.fresh();b.move(status,actual.status());b.branchZero(settled,done);b.literal(status,2);b.mark(done);
            return new R8NativeCountedService.Terminal(status,actual.outcome(),actual.observation(),actual.resultCount(),actual.resultDescriptor(),actual.resultLength(),actual.payloadKind());
        }
        @Override public R8NativeCountedService.Terminal unknown(R8WordBuilder b,R8NativeCountedService.Request request,R8NativeCountedService.Admission admission,Reg confirmed,Reg dispatches){
            return unresolved(b,confirmed,dispatches);
        }
        private R8NativeCountedService.Terminal unresolved(R8WordBuilder b,Reg confirmed,Reg dispatches){
            var actual=terminal(b,call(b,UNKNOWN,null,null,dispatches,confirmed,null,null,null,null));
            Label held=b.label("counted-unknown-pin-custody");R8NativeCountedPin.holdUnknown(b,Objects.requireNonNull(emission(b).pin()),held);b.mark(held);
            return new R8NativeCountedService.Terminal(b.literal(2),actual.outcome(),actual.observation(),confirmed,b.literal(0),b.literal(0),b.literal(0));
        }
    }

    private final class SeekRuntime implements R8NativeStreamControl.Runtime {
        private final R8NativeStreamControl.BoundProvider provider;
        private final Map<R8WordBuilder,Map<String,Reg>> observed=new IdentityHashMap<>();
        SeekRuntime(R8NativeStreamControl.BoundProvider provider){this.provider=provider;}
        @Override public R8NativeStreamControl.BoundProvider provider(){return provider;}
        @Override public R8NativeStreamControl.Admission admit(R8WordBuilder b,R8NativeStreamControl.Request request,Label denied,Label unknown){var e=emission(b);var words=e.admission();equal(b,request.handle().single(),e.input().get(0),unknown);equal(b,request.effect().single(),e.input().get(close||flush?1:3),unknown);return new R8NativeStreamControl.Admission(request.handle().single(),word(words,"handle_generation"),e.root().actor(),request.environment().scope(),request.effect().single(),e.ticket().id(),word(words,"serialized"),word(words,"seekable"),word(words,"cursor"),word(words,"pending_address"),word(words,"pending_extent"),word(words,"pending_count"),word(words,"pending_charge"),word(words,"max_chunk"),word(words,"max_dispatches"));}
        @Override public Reg start(R8WordBuilder b,R8NativeStreamControl.Request request,R8NativeStreamControl.Admission admission){Label unknown=b.label("linux-seek-controller-start-unknown"),done=b.label("linux-seek-controller-start-observed");var response=invoke(b,DISPATCH,null,null,null,null,unknown);observed.put(b,response);Reg status=b.fresh("actual-controller-start-status");b.move(status,word(response,"start_status"));b.jump(done);b.mark(unknown);b.literal(status,2);b.mark(done);return status;}
        private Reg fact(R8WordBuilder b,String key){return word(Objects.requireNonNull(observed.get(b)),key);}
        @Override public R8NativeStreamControl.Seek seekOnce(R8WordBuilder b,R8NativeStreamControl.Request request,R8NativeStreamControl.Admission admission,Reg displacement,Reg origin){return new R8NativeStreamControl.Seek(fact(b,"disposition"),fact(b,"position_known"),fact(b,"position"),fact(b,"origin_base_known"),fact(b,"origin_base"),fact(b,"native_code"),fact(b,"observation"));}
        @Override public Reg commitCursor(R8WordBuilder b,R8NativeStreamControl.Request request,R8NativeStreamControl.Admission admission,R8NativeStreamControl.Seek actual){return fact(b,"cursor_committed");}
        @Override public R8NativeStreamControl.Drain drainChunk(R8WordBuilder b,R8NativeStreamControl.Request request,R8NativeStreamControl.Admission admission,Reg queueOffset,Reg count,Reg ordinal){require(close||flush,"Selected seek service has no drain endpoint");return new R8NativeStreamControl.Drain(b.literal(2),b.literal(0),b.literal(0),b.literal(0),b.literal(0));}
        @Override public Reg commitPrefix(R8WordBuilder b,R8NativeStreamControl.Request request,R8NativeStreamControl.Admission admission,R8NativeStreamControl.Drain actual,Reg prior,Reg confirmed){require(close||flush,"Selected seek service has no drain endpoint");return b.literal(2);}
        @Override public R8NativeStreamControl.Close closeOnce(R8WordBuilder b,R8NativeStreamControl.Request request,R8NativeStreamControl.Admission admission){require(close,"Selected seek service has no close endpoint");return new R8NativeStreamControl.Close(fact(b,"disposition"),fact(b,"close_state"),fact(b,"native_code"),fact(b,"observation"));}
        @Override public Reg commitClose(R8WordBuilder b,R8NativeStreamControl.Request request,R8NativeStreamControl.Admission admission,R8NativeStreamControl.Close actual){require(close,"Selected seek service has no close endpoint");return fact(b,"cursor_committed");}
        @Override public R8NativeStreamControl.Terminal finish(R8WordBuilder b,R8NativeStreamControl.Request request,R8NativeStreamControl.Admission admission,Reg disposition,Reg nativeCode,Reg positionKnown,Reg position,Reg flushState,Reg deliveredKnown,Reg delivered,Reg closeState,Reg endpointStarts){return new R8NativeStreamControl.Terminal(fact(b,"terminal_completion"),fact(b,"terminal_observation"),fact(b,"error_code"),fact(b,"position_known"),fact(b,"position"),fact(b,"flush_state"),fact(b,"delivered_known"),fact(b,"delivered"),fact(b,"close_state"));}
        @Override public Reg settleVerified(R8WordBuilder b,R8NativeStreamControl.Request request,R8NativeStreamControl.Admission admission,R8NativeStreamControl.Terminal actual){return fact(b,"settlement_verified");}
        private R8NativeStreamControl.Terminal unavailable(R8WordBuilder b,Reg observation){Reg zero=b.literal(0);return new R8NativeStreamControl.Terminal(b.literal(2),observation,zero,zero,zero,zero,zero,zero,zero);}
        @Override public R8NativeStreamControl.Terminal reject(R8WordBuilder b,R8NativeStreamControl.Request request,boolean unknown){return unavailable(b,b.literal(0));}
        @Override public R8NativeStreamControl.Terminal unknown(R8WordBuilder b,R8NativeStreamControl.Request request,R8NativeStreamControl.Admission admission,Reg positionKnown,Reg position,Reg delivered,Reg closeState,Reg endpointStarts){return unavailable(b,b.literal(0));}
    }
}
