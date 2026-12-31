package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeHelperPlans.CallAuthority;
import aic.R8NativeHelperPlans.Compiled;
import aic.R8NativeHelperPlans.FunctionCall;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativePlanProducer.AdditionalCall;
import aic.R8NativePlanProducer.BodySource;
import aic.R8NativeSectionProducer.FrameAuthority;
import aic.R8Product.Target;
import aic.R8TypedCore.*;
import aic.R8SymbolCodec.RecordValue;
import aic.R8SymbolCodec.Value;

import java.util.*;

/** Compiler-owned DP09/12/15 preselection from actual accepted typed and legalized occurrences. */
final class R8NativeCompilerPreflight implements R8NativePlanProducer.PreflightSource {
    record Context(R8EvidenceStore store,R8Policy.Grant grant,R8SemanticValidation.Accepted accepted,R8LegalIR.Result legal,
                   ContentRef authorization,ContentRef guard,ContentRef resourceProfile,ContentRef resourceLedger,
                   ContentRef actualTarget,ContentRef actualAbi,Map<String,Object> abiProfile,ContentRef actualRuntime,
                   R8NativeSectionProducer sections,String prefix,R8SymbolJson.Checkpoint checkpoint){
        Context{for(Object value:List.of(store,grant,accepted,legal,authorization,guard,resourceProfile,resourceLedger,actualTarget,actualAbi,actualRuntime,sections,prefix,checkpoint))Objects.requireNonNull(value);abiProfile=Map.copyOf(abiProfile);}
    }
    /** Already approved selected target/SDK stack geometry, including the independently registered physical probe when applicable. */
    record StackInput(ContentRef profile,ContentRef approval,ContentRef actualPageEvidence,Probe probe){
        StackInput{Objects.requireNonNull(profile);Objects.requireNonNull(approval);Objects.requireNonNull(actualPageEvidence);}
    }
    record Probe(ContentRef contract,R8NativeSectionProducer.SymbolSpec symbol){Probe{Objects.requireNonNull(contract);Objects.requireNonNull(symbol);}}
    @FunctionalInterface interface StackAuthority {void verify(Context context,StackInput actual);}
    /** An already constructed native placement for a real direct native boundary in a specific machine body. */
    record Outgoing(String bodyId,String sourceOperation,R8AbiClassifier.Plan plan,ContentRef placement,ContentRef actualBinding){
        Outgoing{Objects.requireNonNull(bodyId);Objects.requireNonNull(sourceOperation);Objects.requireNonNull(plan);Objects.requireNonNull(placement);Objects.requireNonNull(actualBinding);}
    }
    /** External compiled private target, tied to the independently resolved D10 module/import. */
    record External(String operationId,String importId,FunctionCall call,ContentRef actualResolution){
        External{Objects.requireNonNull(operationId);Objects.requireNonNull(call);Objects.requireNonNull(actualResolution);}
    }
    /** Exact closed external-candidate component for an indirect call. Empty is allowed only when proved. */
    record IndirectPopulation(String operationId,ContentRef actualClosedSet,List<External> candidates){
        IndirectPopulation{Objects.requireNonNull(operationId);Objects.requireNonNull(actualClosedSet);candidates=List.copyOf(candidates);}
    }
    enum IncomingKind { NATIVE_EXPORT_WRAPPER, STARTUP, INITIALIZER, FINALIZER, CLEANUP_CALLBACK, ACTOR_CALLBACK, ONCE_CALLBACK }
    /** Registered incoming caller has actual compiler declaration and ABI/transport binding, not a fabricated entry receipt. */
    record Incoming(IncomingKind kind,String siteId,String functionId,ContentRef sourceBinding,ContentRef transportBinding,
                    ContentRef resource,ContentRef effect,ContentRef guard){
        Incoming{Objects.requireNonNull(kind);Objects.requireNonNull(siteId);Objects.requireNonNull(functionId);for(ContentRef ref:List.of(sourceBinding,transportBinding,resource,effect,guard))Objects.requireNonNull(ref);}
    }
    /** The owning callee's actual incoming callback from an independently resolved, accepted caller module. */
    record ExternalIncoming(Incoming incoming,R8SemanticValidation.Accepted caller,R8LegalIR.Result callerLegal,R8LegalIR.Operation operation,
                            R8TypedCore.Signature signature,String importId,ContentRef actualResolution){
        ExternalIncoming{for(Object p:List.of(incoming,caller,callerLegal,operation,signature,importId,actualResolution))Objects.requireNonNull(p);}
    }
    private record Stack(long bound,long page,long modulus,long residue,boolean framePointer,R8NativeFrameLowering.ProbeBinding probe){}
    private record OutgoingBound(long bytes,long alignment,List<ContentRef> actualPlacements){}
    private record BodyPlans(ContentRef cleanup,ContentRef continuation,boolean framePointer){}
    private record CallKey(String operation,String target,String kind,String resolution){}

    private final Context c;
    private final R8EvidenceStore store;
    private final Graph graph;
    private final R8Budget.Profile budget;
    private final Target target;
    private final StackInput stackInput;
    private final StackAuthority stackAuthority;
    private final R8ModuleResolver.ResolvedGraph resolved;
    private final List<Incoming> incoming;
    private final List<ExternalIncoming> externalIncoming;
    private final Map<String,List<Outgoing>> outgoing=new LinkedHashMap<>();
    private final Map<String,List<External>> imported=new LinkedHashMap<>();
    private final Map<String,IndirectPopulation> indirect=new LinkedHashMap<>();
    private final Map<String,R8LegalIR.Operation> operations=new LinkedHashMap<>();
    private final Map<String,R8OpcodeValidator.BoundFunction> bound=new LinkedHashMap<>();
    private final Map<String,BodyPlans> bodyPlans=new LinkedHashMap<>();
    private final Map<String,BodySource> bodySources=new LinkedHashMap<>();
    private final Map<String,ContentRef> contractRefs=new LinkedHashMap<>();
    private final Map<CallKey,CallAuthority> callAuthorities=new LinkedHashMap<>();
    private boolean externalRegistrationClosed;
    private final List<Map<String,Object>> actualGuards;
    private final ContentRef acceptedSourceMap,flowWitness,moduleVersion;
    private Stack stack;
    private long ordinal;
    private boolean additionalIssued;

    R8NativeCompilerPreflight(Context context,StackInput stackInput,StackAuthority stackAuthority,List<Outgoing> placements,
                              R8ModuleResolver.ResolvedGraph resolved,List<External> imported,List<IndirectPopulation> indirect,List<Incoming> incoming){
        this(context,stackInput,stackAuthority,placements,resolved,imported,indirect,incoming,List.of());
    }
    R8NativeCompilerPreflight(Context context,StackInput stackInput,StackAuthority stackAuthority,List<Outgoing> placements,
                              R8ModuleResolver.ResolvedGraph resolved,List<External> imported,List<IndirectPopulation> indirect,List<Incoming> incoming,List<ExternalIncoming> externalIncoming){
        c=context;store=c.store();graph=c.accepted().graph();target=graph.target();budget=c.grant().profile();this.stackInput=stackInput;this.stackAuthority=stackAuthority;this.resolved=resolved;this.incoming=List.copyOf(incoming);
        this.externalIncoming=List.copyOf(externalIncoming);
        require(c.legal().graph()==graph&&c.grant().target()==target&&store.identity().taskId().equals(c.grant().taskId())&&store.identity().revision()==c.grant().revision(),"Actual compiler preselection graph/grant differs");
        for(ContentRef ref:List.of(c.authorization(),c.guard(),c.resourceProfile(),c.resourceLedger(),c.actualTarget(),c.actualAbi(),c.actualRuntime(),c.accepted().typedRef(),c.accepted().reportRef(),c.legal().ref(),c.legal().sourceMap(),c.legal().chargeMap(),c.legal().helperMap(),c.legal().layoutMap()))present(ref);
        require(c.authorization().sha256().equals(c.grant().authorizationDigest()),"Exact compiler preselection authorization differs");store.requireGuardedAdmission(c.guard(),c.authorization(),c.resourceProfile());
        R8RequestScope.validateProfile(store,c.legal().target(),R8RequestScope.ProfileKind.TARGET,c.actualTarget(),c.grant());
        require(("DP09-ABI-"+target.id).equals(c.abiProfile().get("id"))&&c.actualAbi().sha256().equals(c.abiProfile().get("sha256"))&&Arrays.equals(store.readVerified(c.actualAbi()),R8Product.current().exactRowAsset("DP09_FinalWireABIBindings.jsonl","id","DP09-ABI-"+target.id)),"Actual selected wire ABI profile differs");
        Map<String,Object> typed=store.readJson(c.accepted().typedRef()),report=store.readJson(c.accepted().reportRef());
        require("PASS".equals(report.get("status"))&&c.accepted().semanticHash().equals(typed.get("semantic_hash"))&&c.accepted().typedRef().wire().equals(report.get("typed_ir_ref")),"Actual accepted D05 receipt differs");
        require(c.legal().target().equals(typed.get("target_profile"))&&c.legal().semantic().equals(typed.get("semantic_profile")),"Actual legalized target/semantic identity differs");
        acceptedSourceMap=ContentRef.read(typed.get("source_map"));present(acceptedSourceMap);actualGuards=Json.array(typed.get("guard_obligations")).stream().map(Json::object).toList();
        List<Map<String,Object>> tables=Json.array(report.get("tables")).stream().map(Json::object).filter(row->"AIC.R8.FlowWitness/1".equals(row.get("identity"))).toList();
        require(tables.size()==1,"Actual accepted D05 flow witness unavailable");flowWitness=ContentRef.read(tables.get(0).get("content"));present(flowWitness);Map<String,Object> flow=store.readJson(flowWitness);
        require("AIC.R8.FlowWitness/1".equals(flow.get("schema"))&&graph.moduleId().equals(flow.get("module_id")),"Actual D05 flow witness belongs to another graph");
        for(var function:c.accepted().bound().functions())require(bound.putIfAbsent(function.function().id(),function)==null,"Duplicate accepted D05 function binding");
        require(bound.keySet().equals(graph.functions().keySet()),"Actual bound function population differs");
        for(var op:c.legal().operations())require(operations.putIfAbsent(op.id(),op)==null,"Duplicate actual legal operation identity");
        for(Outgoing placement:placements){check();require(operations.containsKey(placement.sourceOperation()),"Native outgoing placement source unavailable");verifyPlacement(placement);List<Outgoing> body=outgoing.computeIfAbsent(placement.bodyId(),key->new ArrayList<>());require(body.stream().noneMatch(p->p.sourceOperation().equals(placement.sourceOperation())&&p.actualBinding().equals(placement.actualBinding())),"Duplicate actual native outgoing placement");body.add(placement);}
        if(resolved!=null){require(resolved.resolution().modules().stream().anyMatch(module->module.graph()==graph),"Actual selected compilation graph absent from resolved D10 population");for(ContentRef ref:List.of(resolved.graphRef(),resolved.nativeLinkPlan(),resolved.effectPlan(),resolved.initPlan()))present(ref);}
        for(External entry:imported)registerImported(entry);
        for(IndirectPopulation entry:indirect)registerIndirect(entry);
        moduleVersion=retain("module-version",Json.obj("kind","NATIVE_COMPILE_MODULE_IDENTITY","module_id",graph.moduleId(),"module_version",moduleVersion(graph),"semantic_hash",c.accepted().semanticHash(),"typed_ir_ref",c.accepted().typedRef().wire(),"target_profile",c.legal().target(),"abi_profile",c.abiProfile(),"module_graph_ref",resolved==null?ContentRef.notCreated("No resolved external module graph").wire():resolved.graphRef().wire(),"runtime_registration","NOT_RUN"));
    }

    /** Bind actual cross-module plans constructed by the owning callee helper-plan producer before the caller prepass. */
    synchronized void registerImported(External entry){
        require(!externalRegistrationClosed&&operations.containsKey(entry.operationId()),"Actual imported call registration must precede resolved caller freeze");
        List<External> group=imported.computeIfAbsent(entry.operationId(),key->new ArrayList<>());
        require(group.isEmpty(),"Duplicate exact imported private target registration");group.add(entry);
    }
    synchronized void registerIndirect(IndirectPopulation entry){
        require(!externalRegistrationClosed&&operations.containsKey(entry.operationId())&&indirect.putIfAbsent(entry.operationId(),entry)==null,"Invalid or duplicate exact indirect target registration before resolved caller freeze");
    }
    synchronized void closeExternalRegistration(){require(!externalRegistrationClosed&&additionalIssued,"Actual owning registration must precede external freeze");externalRegistrationClosed=true;}

    private Stack stack(){
        if(stack!=null)return stack;
        require(stackInput!=null&&stackAuthority!=null,"Actual approved target stack/page/probe profile unavailable");
        present(stackInput.profile());present(stackInput.approval());present(stackInput.actualPageEvidence());stackAuthority.verify(c,stackInput);
        Map<String,Object> p=store.readJson(stackInput.profile());require("AIC.NativeCompilerStackProfile/1".equals(p.get("schema"))&&"ADMITTED".equals(p.get("state"))&&c.legal().target().equals(p.get("target_profile"))&&c.abiProfile().equals(p.get("abi_profile"))
                &&c.resourceProfile().wire().equals(p.get("resource_profile_ref"))&&c.guard().wire().equals(p.get("guard_binding_ref"))&&c.actualRuntime().wire().equals(p.get("runtime_profile_ref"))
                &&stackInput.approval().wire().equals(p.get("actual_approval_ref"))&&stackInput.actualPageEvidence().wire().equals(p.get("actual_page_evidence_ref")),"Actual approved stack profile target/resource/guard/SDK differs");
        long limit=number(p,"stack_bound_bytes"),page=number(p,"page_size_bytes"),mod=number(p,"entry_modulus"),res=number(p,"entry_residue");
        long nativeResidue=x86()?8:0;require(limit>0&&limit<=budget.compilationNativeCap("native_memory")&&power(page)&&power(mod)&&mod>=16&&res<mod&&res%16==nativeResidue,"Actual stack/page/entry alignment differs from selected native ABI/resource allowance");
        require(number(p,"native_stack_depth")==budget.compilationNativeCap("native_stack_depth"),"Actual stack profile logical depth differs from approved resource cap");
        Map<String,Object> pageProof=store.readJson(stackInput.actualPageEvidence());require(c.legal().target().equals(pageProof.get("target_profile"))&&Long.toString(page).equals(pageProof.get("page_size_bytes")),"Actual selected target page-size observation differs");
        String pointerPolicy=Json.text(p.get("frame_pointer_policy"));require(Set.of("REQUIRED","WHEN_NEEDED").contains(pointerPolicy),"Actual native frame-pointer policy unavailable");
        R8NativeFrameLowering.ProbeBinding probe=null;
        if(stackInput.probe()!=null){
            require(windows(),"Windows native stack probe cannot be used on another target");Probe actual=stackInput.probe();present(actual.contract());var symbol=actual.symbol();present(symbol.source());present(symbol.signature());present(symbol.dependency());
            String relocation=target==Target.T_WX?"IMAGE_REL_AMD64_REL32":"IMAGE_REL_ARM64_BRANCH26";Map<String,Object> proof=store.readJson(actual.contract());
            require("AIC.NativeStackProbeBinding/1".equals(proof.get("schema"))&&target.id.equals(proof.get("target_id"))&&c.abiProfile().equals(proof.get("abi_profile"))&&symbol.id().equals(proof.get("symbol_id"))&&"__chkstk".equals(symbol.name())&&"FUNCTION".equals(symbol.kind())&&symbol.signature().wire().equals(proof.get("signature_ref"))&&symbol.dependency().wire().equals(proof.get("dependency_ref"))&&relocation.equals(proof.get("relocation_kind"))&&actual.contract().wire().equals(p.get("probe_contract_ref")),"Actual typed SDK stack-probe dependency differs");
            c.sections().registerRuntimeRootDependency(symbol,false);probe=new R8NativeFrameLowering.ProbeBinding(actual.contract().artifactId(),symbol.id(),relocation);
        }else{
            require(p.get("probe_contract_ref")==null||ContentRef.read(p.get("probe_contract_ref")).availability()==R8EvidenceStore.Availability.NOT_CREATED,"Declared native stack probe contract lacks actual dependency");
        }
        stack=new Stack(limit,page,mod,res,pointerPolicy.equals("REQUIRED"),probe);return stack;
    }

    @Override public synchronized BodySource body(FunctionEntry entry){
        check();require(entry.graph()==graph&&graph.functions().get(entry.function().id())==entry.function(),"Actual private FunctionEntry graph differs");verifyEntry(entry);
        BodySource cached=bodySources.get(entry.function().id());if(cached!=null)return cached;
        Function function=entry.function();BodyPlans plans=bodyPlans(function);OutgoingBound demand=outgoing(entry.function().id());
        ContentRef source=entry.ref();ContentRef frame=retain("private-body-plan",Json.obj("kind","NATIVE_PRIVATE_BODY_REQUIREMENTS","state","COMPILE_PLAN","body_id",function.id(),"function_entry_ref",source.wire(),"signature_ref",entry.signature().wire(),"args_layout_ref",entry.args().ref().wire(),"completion_layout_ref",entry.result().ref().wire(),"typed_ir_ref",c.accepted().typedRef().wire(),"legal_ir_ref",c.legal().ref().wire(),"actual_source_map_ref",acceptedSourceMap.wire(),"module_version_ref",moduleVersion.wire(),"actual_argument_storage_bytes",Long.toString(entry.args().totalBytes()),"actual_completion_storage_bytes",Long.toString(entry.result().totalBytes()),"actual_source_operations",operations.values().stream().filter(op->function.id().equals(op.source().function())).map(R8LegalIR.Operation::id).toList(),"requirements",requirementsWire(function.id(),plans,demand),"runtime_frame_admission","NOT_RUN"));
        BodySource made=bodySource(function.id(),frame,plans,demand);bodySources.put(function.id(),made);return made;
    }
    @Override public synchronized BodySource helper(R8LegalIR.Operation operation,Compiled actual){
        check();require(operations.get(operation.id())==operation&&operation.helpers().contains(actual.ref())&&operation.route().equals("RUNTIME")&&operation.algorithm().equals(actual.algorithm()),"Actual specialized helper does not belong to accepted legal operation");
        BodySource cached=bodySources.get(actual.id());if(cached!=null)return cached;
        for(ContentRef ref:List.of(actual.ref(),actual.signature(),actual.guard(),actual.algorithm(),actual.resource(),actual.planBytes(),actual.args().ref(),actual.result().ref()))present(ref);
        require(Arrays.equals(actual.bytes(),store.readVerified(actual.planBytes())),"Actual immutable helper plan bytes differ");Map<String,Object> helperSignature=store.readJson(actual.signature()),helperGuard=store.readJson(actual.guard());
        require(operation.id().equals(helperSignature.get("operation_id"))&&c.accepted().typedRef().wire().equals(helperSignature.get("accepted_typed_ir"))&&c.abiProfile().equals(helperSignature.get("target_abi"))&&operation.id().equals(helperGuard.get("operation_id"))&&c.accepted().typedRef().wire().equals(helperGuard.get("typed_ir_ref")),"Actual specialized helper signature/guard occurrence differs");
        // No source-level lexical cleanup scope is invented inside a generated helper. Its protected frame/result obligations are the exact specialized plan.
        ContentRef cleanup=retain("helper-cleanup",Json.obj("kind","NATIVE_HELPER_FRAME_CLEANUP_PLAN","state","COMPILE_PLAN","helper_ref",actual.ref().wire(),"helper_guard_ref",actual.guard().wire(),"actual_source",operation.source().wire(),"nested_helper_refs",actual.nested().stream().map(h->h.ref().wire()).toList(),"ownership_requirements",operation.guards(),"runtime_release","NOT_RUN"));
        ContentRef continuation=retain("helper-continuation",Json.obj("kind","NATIVE_HELPER_CONTINUATION_PLAN","state","COMPILE_PLAN","helper_ref",actual.ref().wire(),"actual_result_layout_ref",actual.result().ref().wire(),"actual_algorithm_ref",actual.algorithm().wire(),"status_policy","TYPED_HELPER_STATUS_RETURN","native_effect_observation","NOT_RUN","source_order_ref",operation.effectOrder().wire()));
        BodyPlans plans=new BodyPlans(cleanup,continuation,false);OutgoingBound demand=outgoing(actual.id());ContentRef frame=retain("helper-body-plan",Json.obj("kind","NATIVE_HELPER_BODY_REQUIREMENTS","state","COMPILE_PLAN","body_id",actual.id(),"helper_ref",actual.ref().wire(),"signature_ref",actual.signature().wire(),"actual_source",operation.source().wire(),"typed_ir_ref",c.accepted().typedRef().wire(),"legal_ir_ref",c.legal().ref().wire(),"actual_argument_storage_bytes",Long.toString(actual.args().totalBytes()),"actual_result_storage_bytes",Long.toString(actual.result().totalBytes()),"requirements",requirementsWire(actual.id(),plans,demand),"runtime_frame_admission","NOT_RUN"));
        BodySource made=bodySource(actual.id(),frame,plans,demand);bodySources.put(actual.id(),made);return made;
    }
    /** Native entry adapters use the same admitted stack and exact actual native outgoing placement population.
     * Their physical entry is the separately admitted native signature rather than the private four-pointer ABI. */
    synchronized BodySource adapter(String id,String role,ContentRef physicalSignature,ContentRef transportBinding,ContentRef cleanup,ContentRef continuation,boolean framePointer){
        check();require(Set.of("STARTUP","NATIVE_EXPORT_WRAPPER","ACTOR_CALLBACK","RUNTIME_REAPER","STATIC_IMPORT_INITIALIZER").contains(role)&&!bodySources.containsKey(id),"Actual generated native entry adapter role/body registration differs");for(ContentRef ref:List.of(physicalSignature,transportBinding,cleanup,continuation))present(ref);
        BodyPlans actualPlans=new BodyPlans(cleanup,continuation,framePointer);OutgoingBound demand=outgoing(id);Stack s=stack();require(s.modulus()>=Math.max(16,demand.alignment()),"Actual native adapter entry stack profile lacks required outgoing alignment");
        ContentRef frame=retain("native-adapter-body",Json.obj("kind","NATIVE_ENTRY_ADAPTER_BODY_REQUIREMENTS","state","COMPILE_PLAN","body_id",id,"adapter_role",role,"physical_signature_ref",physicalSignature.wire(),"actual_transport_binding_ref",transportBinding.wire(),"typed_ir_ref",c.accepted().typedRef().wire(),"legal_ir_ref",c.legal().ref().wire(),"requirements",requirementsWire(id,actualPlans,demand),"runtime_frame_admission","NOT_RUN"));
        ContentRef entry=retain("native-adapter-frame-entry",Json.obj("kind","NATIVE_ADAPTER_FRAME_ENTRY_BOUNDARY_PLAN","state","COMPILE_PLAN","body_id",id,"adapter_role",role,"physical_signature_ref",physicalSignature.wire(),"actual_transport_binding_ref",transportBinding.wire(),"target_profile",c.legal().target(),"abi_profile",c.abiProfile(),"actual_stack_profile_ref",stackInput.profile().wire(),"actual_stack_approval_ref",stackInput.approval().wire(),"actual_entry_modulus",Long.toString(s.modulus()),"actual_entry_residue",Long.toString(s.residue()),"actual_guard_binding_ref",c.guard().wire(),"frame_requirements_ref",frame.wire(),"runtime_entry_observation","NOT_RUN"));
        BodySource made=new BodySource(frame,new FrameAuthority(entry,cleanup,continuation,s.modulus(),s.residue(),s.bound(),s.page(),demand.bytes(),demand.alignment(),s.probe(),s.framePointer()||framePointer));bodySources.put(id,made);return made;
    }
    private BodySource bodySource(String id,ContentRef frame,BodyPlans plans,OutgoingBound demand){
        Stack s=stack();require(s.modulus()>=Math.max(16,demand.alignment()),"Actual entry stack profile lacks required outgoing alignment");
        ContentRef entry=retain("frame-entry",Json.obj("kind","NATIVE_FRAME_ENTRY_BOUNDARY_PLAN","state","COMPILE_PLAN","body_id",id,"target_profile",c.legal().target(),"abi_profile",c.abiProfile(),"actual_stack_profile_ref",stackInput.profile().wire(),"actual_stack_approval_ref",stackInput.approval().wire(),"actual_entry_modulus",Long.toString(s.modulus()),"actual_entry_residue",Long.toString(s.residue()),"private_argument_registers",R8AbiEvidence.privateEntry(target).pointers(),"private_status_register",R8AbiEvidence.privateEntry(target).statusRegister(),"actual_guard_binding_ref",c.guard().wire(),"frame_requirements_ref",frame.wire(),"runtime_entry_observation","NOT_RUN"));
        return new BodySource(frame,new FrameAuthority(entry,plans.cleanup(),plans.continuation(),s.modulus(),s.residue(),s.bound(),s.page(),demand.bytes(),demand.alignment(),s.probe(),s.framePointer()||plans.framePointer()));
    }
    private Map<String,Object> requirementsWire(String body,BodyPlans plans,OutgoingBound demand){
        Stack s=stack();require(demand.bytes()<=s.bound()&&s.modulus()>=Math.max(16,demand.alignment()),"Actual outgoing area exceeds approved native stack bounds/alignment");
        return Json.obj("body_id",body,"stack_profile_ref",stackInput.profile().wire(),"stack_bound_bytes",Long.toString(s.bound()),"page_size_bytes",Long.toString(s.page()),"entry_modulus",Long.toString(s.modulus()),"entry_residue",Long.toString(s.residue()),"outgoing_bytes",Long.toString(demand.bytes()),"outgoing_alignment",Long.toString(demand.alignment()),"actual_native_placement_refs",wire(demand.actualPlacements()),"cleanup_ref",plans.cleanup().wire(),"continuation_ref",plans.continuation().wire(),"frame_pointer",s.framePointer()||plans.framePointer(),"actual_resource_profile_ref",c.resourceProfile().wire(),"actual_resource_ledger_ref",c.resourceLedger().wire(),"actual_probe_contract_ref",stackInput.probe()==null?ContentRef.notCreated("No native probe helper selected").wire():stackInput.probe().contract().wire());
    }
    private OutgoingBound outgoing(String body){
        long bytes=R8NativePrivateCalls.homeBytes(target),align=16;List<ContentRef> refs=new ArrayList<>();
        for(Outgoing actual:outgoing.getOrDefault(body,List.of())){
            bytes=Math.max(bytes,actual.plan().stackBytes().longValueExact());align=Math.max(align,actual.plan().stackAlignment().longValueExact());refs.add(actual.placement());refs.add(actual.actualBinding());
        }
        return new OutgoingBound(align(bytes,8),align,List.copyOf(refs));
    }
    private void verifyPlacement(Outgoing actual){
        present(actual.placement());present(actual.actualBinding());require(actual.plan().target()==target&&R8NativeForeignService.nativePlacement(actual.plan()).equals(store.readJson(actual.placement())),"Actual private body native outgoing ABI placement differs");
        Map<String,Object> evidence=store.readJson(actual.actualBinding());require("AIC.NativeBodyOutgoingBinding/1".equals(evidence.get("schema"))&&actual.bodyId().equals(evidence.get("body_id"))&&actual.sourceOperation().equals(evidence.get("operation_id"))&&c.accepted().typedRef().wire().equals(evidence.get("typed_ir_ref"))&&actual.placement().wire().equals(evidence.get("actual_native_placement_ref")),"Actual direct native body placement lacks exact source binding");
    }

    private BodyPlans bodyPlans(Function function){
        BodyPlans prior=bodyPlans.get(function.id());if(prior!=null)return prior;
        RecordValue attrs=R8TypedCore.record(function.syntax().field("attributes")),unwind=R8TypedCore.record(function.signature().syntax().field("unwind_policy"));
        List<RecordValue> policies=R8TypedCore.records(attrs,"cleanup_policies"),handlers=R8TypedCore.records(attrs,"handler_scopes");List<Map<String,Object>> cleanupOps=new ArrayList<>(),terminalOps=new ArrayList<>();
        for(Node n:function.nodes().values()){
            if(n.opId().startsWith("cleanup."))cleanupOps.add(Json.obj("node_id",n.id(),"op_id",n.opId(),"block_id",n.blockId(),"syntax",R8NumericDomain.wireValue(n.syntax()),"actual_guards",guards(function.id(),n.id())));
            if(n.terminator())terminalOps.add(Json.obj("node_id",n.id(),"op_id",n.opId(),"block_id",n.blockId(),"syntax",R8NumericDomain.wireValue(n.syntax()),"actual_edges",edges(function,n)));
        }
        ContentRef cleanup=retain("function-cleanup",Json.obj("kind","NATIVE_FUNCTION_CLEANUP_PLAN","state","COMPILE_PLAN","function_id",function.id(),"typed_ir_ref",c.accepted().typedRef().wire(),"actual_flow_ref",flowWitness.wire(),"cleanup_policy_declarations",policies.stream().map(R8NumericDomain::wireValue).toList(),"handler_scope_declarations",handlers.stream().map(R8NumericDomain::wireValue).toList(),"cleanup_operations",cleanupOps,"actual_terminal_paths",terminalOps,"cleanup_order","MATCHED_ARMED_ENTRIES_LIFO_ON_ACTUAL_EXIT","dp09_contract_ref",contract("DP09-CLEANUP-OWNERSHIP").wire(),"runtime_cleanup","NOT_RUN"));
        ContentRef continuation=retain("function-continuation",Json.obj("kind","NATIVE_FUNCTION_CONTINUATION_PLAN","state","COMPILE_PLAN","function_id",function.id(),"signature_id",function.signature().id(),"typed_ir_ref",c.accepted().typedRef().wire(),"actual_entry_block",function.entry(),"actual_terminators",terminalOps,"actual_unwind_policy",R8NumericDomain.wireValue(unwind),"actual_cleanup_plan_ref",cleanup.wire(),"dp09_contract_ref",contract("DP09-CALL-RESULTS").wire(),"runtime_continuation","NOT_RUN"));
        boolean stableFrame=!policies.isEmpty()||!handlers.isEmpty()||!cleanupOps.isEmpty()||!R8TypedCore.set(unwind,"escaping_exception_types").isEmpty();
        BodyPlans actual=new BodyPlans(cleanup,continuation,stableFrame);bodyPlans.put(function.id(),actual);return actual;
    }

    @Override public synchronized CallAuthority local(R8LegalIR.Operation operation,FunctionEntry callee,R8AbiEvidence.CalleeKind kind){
        require(callee.graph()==graph&&graph.functions().get(callee.function().id())==callee.function(),"Local CallAuthority cannot bind an external function entry");
        Node node=actualCall(operation);RecordValue ref=R8TypedCore.record(node.operands().get(0));String selector=R8TypedCore.text(ref,"kind");
        if(kind==R8AbiEvidence.CalleeKind.AIC_DIRECT)require(selector.equals("FUNCTION")&&callee.function().id().equals(R8TypedCore.text(ref,"id")),"Actual direct private callee differs");
        else require(kind==R8AbiEvidence.CalleeKind.AIC_INDIRECT&&selector.equals("VALUE"),"Actual local indirect callee selector differs");
        return callAuthority(operation,callee,kind,null);
    }
    /** Same compiler-side callsite producer for an independently resolved cross-module target. */
    CallAuthority externalAuthority(R8LegalIR.Operation operation,FunctionEntry callee,R8AbiEvidence.CalleeKind kind,ContentRef resolution){
        require(callee.graph()!=graph&&callee.graph().target()==target&&(kind==R8AbiEvidence.CalleeKind.AIC_IMPORT||kind==R8AbiEvidence.CalleeKind.AIC_INDIRECT),"Actual external private call target differs");present(resolution);return callAuthority(operation,callee,kind,resolution);
    }
    private synchronized CallAuthority callAuthority(R8LegalIR.Operation operation,FunctionEntry callee,R8AbiEvidence.CalleeKind kind,ContentRef resolution){
        Node node=actualCall(operation);Function caller=graph.functions().get(operation.source().function());Signature signature=calledSignature(node);
        verifyEntry(callee);require(R8ForeignBinding.signatureHash(signature,c.checkpoint()).equals(R8ForeignBinding.signatureHash(callee.function().signature(),c.checkpoint())),"Actual private call/callee signature hash differs");
        CallKey key=new CallKey(operation.id(),callee.ref().sha256(),kind.name(),resolution==null?"LOCAL":resolution.sha256());CallAuthority prior=callAuthorities.get(key);if(prior!=null)return prior;
        BodyPlans callerPlans=bodyPlans(caller);List<Value> args=R8TypedCore.seq(node.operands().get(1));R8CoreControl.validateArguments(signature,args,caller.values(),node);
        List<ContentRef> owners=new ArrayList<>();for(int i=0;i<args.size();i++){
            Value actual=args.get(i);RecordValue value=R8TypedCore.record(actual);require("VALUE".equals(R8TypedCore.text(value,"kind")),"Private call argument lacks actual typed SSA source");String id=R8TypedCore.text(value,"id");ValueDef def=caller.value(id);require(def!=null,"Actual private call argument value unavailable");
            ParamSpec param=i<signature.parameters().size()?signature.parameters().get(i):null;List<R8LegalIR.Piece> pieces=c.legal().value(caller.id(),id);for(var piece:pieces)present(piece.ownership());
            owners.add(retain("argument-transfer",Json.obj("kind","NATIVE_PRIVATE_CALL_ARGUMENT_PLAN","state","COMPILE_PLAN","operation_id",operation.id(),"actual_source",operation.source().wire(),"typed_ir_ref",c.accepted().typedRef().wire(),"argument_ordinal",Integer.toString(i),"actual_value_id",id,"actual_type_id",def.type().id(),"signature_parameter_id",param==null?null:param.id(),"pass_mode",param==null?"DECLARED_VARIADIC":param.passMode(),"actual_borrow_policy",param==null?null:R8NumericDomain.wireValue(param.borrowPolicy()),"actual_ownership_piece_refs",pieces.stream().map(p->p.ownership().wire()).toList(),"actual_flow_ref",flowWitness.wire(),"actual_guards",guards(caller.id(),node.id()),"runtime_transfer","NOT_RUN")));
        }
        ContentRef source=retain("call-source",Json.obj("kind","NATIVE_PRIVATE_CALL_SOURCE_PLAN","state","COMPILE_PLAN","operation_id",operation.id(),"actual_source",operation.source().wire(),"actual_legal_ir_ref",c.legal().ref().wire(),"actual_source_map_ref",acceptedSourceMap.wire(),"actual_attributes_ref",operation.attributes().wire(),"typed_ir_ref",c.accepted().typedRef().wire(),"signature_id",signature.id(),"signature_sha256",R8ForeignBinding.signatureHash(signature,c.checkpoint())));
        ContentRef calleeIdentity=retain("callee-identity",Json.obj("kind","NATIVE_PRIVATE_CALLEE_IDENTITY","state","COMPILE_PLAN","operation_id",operation.id(),"callee_kind",kind.name(),"callee_module_id",callee.graph().moduleId(),"callee_function_id",callee.function().id(),"callee_function_entry_ref",callee.ref().wire(),"callee_registry_ref",callee.registry().registryRef().wire(),"signature_ref",callee.signature().wire(),"actual_dependency_resolution_ref",resolution==null?ContentRef.notCreated("Local private definition").wire():resolution.wire(),"runtime_callable_validation","NOT_RUN"));
        ContentRef calleeVersion=callee.graph()==graph?moduleVersion:retain("external-module-version",Json.obj("kind","NATIVE_COMPILE_EXTERNAL_MODULE_IDENTITY","module_id",callee.graph().moduleId(),"module_version",moduleVersion(callee.graph()),"function_entry_ref",callee.ref().wire(),"actual_dependency_resolution_ref",resolution.wire(),"runtime_registration","NOT_RUN"));
        ContentRef success,error=null;
        if(node.opId().equals("invoke")){
            Edge normal=caller.edges().get(R8TypedCore.text(node.attributes(),"success_edge")),failure=caller.edges().get(R8TypedCore.text(node.attributes(),"error_edge"));
            require(normal!=null&&failure!=null&&normal.sourceBlock().equals(node.blockId())&&failure.sourceBlock().equals(node.blockId())&&"INVOKE_SUCCESS".equals(normal.role())&&"INVOKE_ERROR".equals(failure.role()),"Actual invoke success/error edge identity differs");
            success=continuation(operation,"INVOKE_SUCCESS",edge(normal));error=continuation(operation,"INVOKE_ERROR",edge(failure));
        }else{
            Block block=caller.blocks().get(node.blockId());int i=block.instructions().indexOf(node);require(i>=0,"Ordinary call site is not an actual instruction");Node next=i+1<block.instructions().size()?block.instructions().get(i+1):block.terminator();
            success=continuation(operation,"AFTER_CALL",Json.obj("function_id",caller.id(),"block_id",block.id(),"next_node_id",next.id(),"next_node_ordinal",Integer.toString(next.ordinal())));
            if(!R8TypedCore.set(unwind(signature),"escaping_exception_types").isEmpty())error=continuation(operation,"TYPED_EXCEPTION_PROPAGATION",Json.obj("caller_function_id",caller.id(),"actual_caller_unwind_policy",R8NumericDomain.wireValue(unwind(caller.signature()))));
        }
        ContentRef unwind=retain("call-unwind",Json.obj("kind","NATIVE_PRIVATE_CALL_UNWIND_PLAN","state","COMPILE_PLAN","operation_id",operation.id(),"actual_caller_unwind_policy",R8NumericDomain.wireValue(unwind(caller.signature())),"actual_callee_unwind_policy",R8NumericDomain.wireValue(unwind(signature)),"actual_caller_cleanup_plan_ref",callerPlans.cleanup().wire(),"actual_success_ref",success.wire(),"actual_error_ref",error==null?ContentRef.notCreated("No separate typed error continuation").wire():error.wire(),"dp09_contract_ref",contract("DP09-CALL-RESULTS").wire(),"runtime_unwind","NOT_RUN"));
        ContentRef effect=retain("call-effect",Json.obj("kind","NATIVE_PRIVATE_CALL_EFFECT_PLAN","state","COMPILE_PLAN","operation_id",operation.id(),"source_order_ref",operation.effectOrder().wire(),"actual_flow_ref",flowWitness.wire(),"signature_effects",signature.effects().stream().sorted().toList(),"accepted_caller_effects",c.accepted().flow().functionEffects().getOrDefault(caller.id(),Set.of()).stream().sorted().toList(),"runtime_effect_observation","NOT_RUN"));
        ContentRef resource=retain("call-resource",Json.obj("kind","NATIVE_PRIVATE_CALL_RESOURCE_PLAN","state","COMPILE_PLAN","operation_id",operation.id(),"actual_resource_profile_ref",c.resourceProfile().wire(),"actual_resource_ledger_ref",c.resourceLedger().wire(),"actual_charge_sites",operation.charges().stream().map(R8LegalIR.Charge::wire).toList(),"native_stack_depth",Long.toString(budget.compilationNativeCap("native_stack_depth")),"dp09_contract_ref",contract("DP09-RECURSION-TAILCALL").wire(),"runtime_reservation","NOT_RUN"));
        ContentRef guard=retain("call-guard",Json.obj("kind","NATIVE_PRIVATE_CALL_GUARD_PLAN","state","COMPILE_PLAN","operation_id",operation.id(),"actual_guard_binding_ref",c.guard().wire(),"actual_guard_obligations",guards(caller.id(),node.id()),"actual_callee_identity_ref",calleeIdentity.wire(),"actual_resource_plan_ref",resource.wire(),"runtime_guard_observation","NOT_RUN"));
        CallAuthority actual=new CallAuthority(operation.id(),kind,source,calleeIdentity,calleeVersion,resource,effect,owners,List.of(callerPlans.cleanup()),success,error,unwind,guard,variadic(signature));callAuthorities.put(key,actual);return actual;
    }

    @Override public List<FunctionCall> external(R8LegalIR.Operation operation,Signature signature){
        require(externalRegistrationClosed,"Actual complete external registration not frozen");Node node=actualCall(operation);require(calledSignature(node)==signature,"Actual external call expected signature differs");RecordValue callee=R8TypedCore.record(node.operands().get(0));String kind=R8TypedCore.text(callee,"kind");
        String declarationId=R8TypedCore.text(callee,"id");
        if(kind.equals("IMPORT")||kind.equals("FUNCTION")&&!graph.functions().containsKey(declarationId)&&R8ForeignBinding.internalImport(graph.imports(),graph.dependencies(),declarationId)){
            List<External> entries=imported.getOrDefault(operation.id(),List.of());require(entries.size()==1&&resolved!=null,"Actual imported private definition registration unavailable");External actual=entries.get(0);String importId=R8TypedCore.text(callee,"id");require(importId.equals(actual.importId()),"Actual imported private call declaration differs");
            verifyExternal(actual,operation,signature,R8AbiEvidence.CalleeKind.AIC_IMPORT);return List.of(actual.call());
        }
        require(kind.equals("VALUE"),"External call population is not an indirect private call");IndirectPopulation actual=indirect.get(operation.id());require(actual!=null,"Actual closed indirect external target population unavailable");present(actual.actualClosedSet());Map<String,Object> proof=store.readJson(actual.actualClosedSet());
        require("AIC.NativeIndirectExternalPopulation/1".equals(proof.get("schema"))&&"CLOSED".equals(proof.get("state"))&&operation.id().equals(proof.get("operation_id"))&&c.accepted().typedRef().wire().equals(proof.get("typed_ir_ref"))&&R8ForeignBinding.signatureHash(signature,c.checkpoint()).equals(proof.get("signature_sha256"))&&actual.candidates().stream().map(e->e.call().entry().ref().wire()).toList().equals(proof.get("exact_external_entry_refs"))&&actual.candidates().stream().map(e->e.call().ref().wire()).toList().equals(proof.get("exact_external_call_refs"))&&actual.candidates().stream().map(e->e.actualResolution().wire()).toList().equals(proof.get("exact_dependency_resolution_refs")),"Actual indirect external population proof differs");
        Set<ContentRef> unique=new HashSet<>();for(External candidate:actual.candidates()){require(unique.add(candidate.call().ref()),"Duplicate actual external indirect candidate");verifyExternal(candidate,operation,signature,R8AbiEvidence.CalleeKind.AIC_INDIRECT);}
        return actual.candidates().stream().map(External::call).toList();
    }
    private void verifyExternal(External registered,R8LegalIR.Operation operation,Signature signature,R8AbiEvidence.CalleeKind kind){
        require(resolved!=null&&registered.operationId().equals(operation.id()),"Actual external call lacks resolved D10 graph");FunctionCall call=registered.call();FunctionEntry entry=call.entry();CallAuthority authority=call.authority();
        require(entry.graph()!=graph&&entry.graph().target()==target&&authority.siteId().equals(operation.id())&&authority.calleeKind()==kind&&R8ForeignBinding.signatureHash(signature,c.checkpoint()).equals(R8ForeignBinding.signatureHash(entry.function().signature(),c.checkpoint())),"Actual external private definition/signature differs");
        List<R8ModuleResolver.Import> matches=resolved.resolution().imports().stream().filter(i->i.owner()==graph&&i.module()!=null&&i.module().graph()==entry.graph()&&i.function()==entry.function()&&Objects.equals(registered.importId(),i.declaration().id())&&i.evidence().equals(registered.actualResolution())).toList();
        require(matches.size()==1,"Actual external private call does not resolve independently admitted D10 module/function/import");
        present(registered.actualResolution());present(call.ref());present(call.callsite());present(call.planBytes());require(Arrays.equals(call.bytes(),store.readVerified(call.planBytes())),"Actual external immutable private call plan bytes differ");
        Map<String,Object> calleeProof=store.readJson(authority.calleeIdentity());require(registered.actualResolution().wire().equals(calleeProof.get("actual_dependency_resolution_ref"))&&entry.ref().wire().equals(calleeProof.get("callee_function_entry_ref")),"External CallAuthority lacks actual D10 resolution binding");
    }

    @Override public synchronized List<AdditionalCall> additional(R8LegalIR.Result legal,R8NativeHelperPlans plans,Map<String,FunctionEntry> entries){
        require(!additionalIssued&&legal==c.legal()&&entries.keySet().equals(graph.functions().keySet()),"Actual additional caller preselection occurs once for complete accepted entries");additionalIssued=true;
        Set<String> required=new LinkedHashSet<>();for(Decl export:graph.exports().values())if("FUNCTION".equals(R8TypedCore.text(R8TypedCore.record(export.syntax().field("symbol")),"kind")))required.add("NATIVE_EXPORT_WRAPPER/"+export.id());
        RecordValue metadata=R8TypedCore.record(graph.module().field("metadata"));Map<String,R8ModuleLifecycle.Entry> lifecycle=lifecycle(metadata);
        for(R8ModuleLifecycle.Entry entry:lifecycle.values())required.add((entry.phase()==R8ModuleLifecycle.Phase.INIT?"INITIALIZER/":"FINALIZER/")+entry.occurrenceId());
        for(Value raw:R8TypedCore.seq(graph.module().field("entrypoints")))required.add("STARTUP/"+R8TypedCore.text(R8TypedCore.record(raw),"id"));
        Map<String,List<Incoming>> provided=new LinkedHashMap<>();for(Incoming actual:incoming)provided.computeIfAbsent(actual.kind().name()+"/"+actual.siteId(),k->new ArrayList<>()).add(actual);
        for(String key:required)require(provided.getOrDefault(key,List.of()).size()==1,"Actual exact declared incoming private entry registration unavailable: "+key);
        List<AdditionalCall> output=new ArrayList<>();Set<String> unique=new HashSet<>();for(Incoming actual:incoming){
            check();FunctionEntry entry=entries.get(actual.functionId());require(entry!=null&&unique.add(actual.kind().name()+"/"+actual.siteId()+"/"+actual.functionId()),"Additional actual incoming call site/entry missing or duplicated");verifyEntry(entry);verifyIncomingSource(actual,entry,lifecycle);
            R8AbiEvidence.CalleeKind kind=actual.kind()==IncomingKind.NATIVE_EXPORT_WRAPPER?R8AbiEvidence.CalleeKind.NATIVE_EXPORT_WRAPPER:R8AbiEvidence.CalleeKind.AIC_DIRECT;
            ContentRef source=actual.sourceBinding();if(actual.kind()==IncomingKind.INITIALIZER||actual.kind()==IncomingKind.FINALIZER)source=retain("lifecycle-occurrence-source",lifecycle.get(actual.siteId()).wire());
            output.add(registeredIncoming(actual,entry,kind,source,null));
        }
        for(ExternalIncoming external:externalIncoming){check();Incoming actual=external.incoming();FunctionEntry entry=entries.get(actual.functionId());require(entry!=null&&unique.add(external.caller().graph().moduleId()+"/"+actual.kind().name()+"/"+actual.siteId()+"/"+actual.functionId()+"/"+external.importId()),"Actual incoming external callback source missing or duplicated");verifyEntry(entry);verifyExternalIncoming(external,entry);output.add(registeredIncoming(actual,entry,R8AbiEvidence.CalleeKind.AIC_IMPORT,actual.sourceBinding(),external.actualResolution()));}
        return List.copyOf(output);
    }
    private AdditionalCall registeredIncoming(Incoming actual,FunctionEntry entry,R8AbiEvidence.CalleeKind kind,ContentRef source,ContentRef resolution){
        BodyPlans plansBody=bodyPlans(entry.function());List<ContentRef> owners=new ArrayList<>();for(ParamSpec parameter:entry.function().signature().parameters())owners.add(retain("entry-argument",Json.obj("kind","NATIVE_REGISTERED_INCOMING_ARGUMENT_PLAN","state","COMPILE_PLAN","incoming_binding_ref",actual.sourceBinding().wire(),"actual_transport_binding_ref",actual.transportBinding().wire(),"signature_parameter_id",parameter.id(),"type_id",parameter.type().id(),"pass_mode",parameter.passMode(),"borrow_policy",R8NumericDomain.wireValue(parameter.borrowPolicy()),"runtime_transfer","NOT_RUN")));
        Map<String,Object> identity=new LinkedHashMap<>(Json.obj("kind","NATIVE_PRIVATE_CALLEE_IDENTITY","state","COMPILE_PLAN","operation_id",actual.siteId(),"callee_kind",actual.kind().name(),"callee_module_id",graph.moduleId(),"callee_function_id",entry.function().id(),"callee_function_entry_ref",entry.ref().wire(),"callee_registry_ref",entry.registry().registryRef().wire(),"actual_incoming_source_binding_ref",actual.sourceBinding().wire(),"runtime_callable_validation","NOT_RUN"));if(resolution!=null)identity.put("actual_dependency_resolution_ref",resolution.wire());ContentRef callee=retain("registered-incoming-callee",identity);
        ContentRef success=retain("registered-incoming-return",Json.obj("kind","NATIVE_REGISTERED_INCOMING_CONTINUATION","state","COMPILE_PLAN","incoming_binding_ref",actual.sourceBinding().wire(),"actual_transport_binding_ref",actual.transportBinding().wire(),"completion_layout_ref",entry.result().ref().wire(),"runtime_result_observation","NOT_RUN"));
        ContentRef error=R8TypedCore.set(unwind(entry.function().signature()),"escaping_exception_types").isEmpty()?null:retain("registered-incoming-error",Json.obj("kind","NATIVE_REGISTERED_INCOMING_ERROR_CONTINUATION","state","COMPILE_PLAN","incoming_binding_ref",actual.sourceBinding().wire(),"actual_transport_binding_ref",actual.transportBinding().wire(),"actual_unwind_policy",R8NumericDomain.wireValue(unwind(entry.function().signature())),"runtime_error_observation","NOT_RUN"));
        return new AdditionalCall(entry,new CallAuthority(actual.siteId(),kind,source,callee,moduleVersion,actual.resource(),actual.effect(),owners,List.of(plansBody.cleanup()),success,error,plansBody.continuation(),actual.guard(),variadic(entry.function().signature())));
    }
    private void verifyExternalIncoming(ExternalIncoming external,FunctionEntry entry){
        Incoming incoming=external.incoming();Graph caller=external.caller().graph();var legal=external.callerLegal();var op=external.operation();require(resolved!=null&&caller!=graph&&legal.graph()==caller&&caller.target()==target&&resolved.resolution().modules().stream().anyMatch(m->m.graph()==caller)&&legal.operations().stream().anyMatch(x->x==op)&&op.node()!=null&&incoming.siteId().equals(op.id())&&caller.signatures().get(external.signature().id())==external.signature()&&R8ForeignBinding.signatureHash(external.signature(),c.checkpoint()).equals(R8ForeignBinding.signatureHash(entry.function().signature(),c.checkpoint())),"Actual incoming external callback graph/source/signature differs");
        String service=R8ServiceRegistry.selected(op.node());require(switch(incoming.kind()){case ACTOR_CALLBACK->"thread.spawn".equals(service)||"task.spawn".equals(service);case ONCE_CALLBACK->"once.run".equals(service);case CLEANUP_CALLBACK->op.opcode().equals("cleanup.register");default->false;},"Actual D10 external callback source kind differs");
        List<R8ModuleResolver.Import> matches=resolved.resolution().imports().stream().filter(i->i.owner()==caller&&i.module()!=null&&i.module().graph()==graph&&i.function()==entry.function()&&i.declaration().id().equals(external.importId())&&i.evidence().equals(external.actualResolution())).toList();require(matches.size()==1,"Actual external incoming callback not in resolved D10 import population");
        for(ContentRef ref:List.of(external.caller().typedRef(),external.caller().reportRef(),legal.ref(),legal.sourceMap(),external.actualResolution(),incoming.sourceBinding(),incoming.transportBinding(),incoming.resource(),incoming.effect(),incoming.guard()))present(ref);
        Map<String,Object> proof=store.readJson(incoming.sourceBinding());require("AIC.NativeRegisteredIncoming/1".equals(proof.get("schema"))&&"COMPILE_PLAN".equals(proof.get("state"))&&incoming.kind().name().equals(proof.get("kind"))&&op.id().equals(proof.get("site_id"))&&entry.function().id().equals(proof.get("function_id"))&&external.caller().typedRef().wire().equals(proof.get("typed_ir_ref"))&&entry.ref().wire().equals(proof.get("function_entry_ref"))&&R8ForeignBinding.signatureHash(entry.function().signature(),c.checkpoint()).equals(proof.get("signature_sha256"))&&incoming.transportBinding().wire().equals(proof.get("actual_transport_binding_ref"))&&incoming.resource().wire().equals(proof.get("resource_ref"))&&incoming.effect().wire().equals(proof.get("effect_ref"))&&incoming.guard().wire().equals(proof.get("guard_ref"))&&op.source().wire().equals(proof.get("actual_source"))&&external.importId().equals(proof.get("actual_import_id"))&&external.actualResolution().wire().equals(proof.get("actual_dependency_resolution_ref"))&&resolved.graphRef().wire().equals(proof.get("actual_resolved_graph_ref")),"Actual external incoming source registration differs from resolved caller and target");
    }
    private Map<String,R8ModuleLifecycle.Entry> lifecycle(RecordValue metadata){
        List<RecordValue> initializers=R8TypedCore.records(metadata,"initializers"),finalizers=R8TypedCore.records(metadata,"finalizers");
        if(resolved==null){require(initializers.isEmpty()&&finalizers.isEmpty(),"Actual independently resolved D10 lifecycle plan unavailable");return Map.of();}
        var plan=resolved.lifecycle();require(plan.resolution()==resolved.resolution()&&plan.wire().equals(store.readJson(resolved.initPlan())),"Actual retained D10 lifecycle occurrence plan differs");
        Map<String,R8ModuleLifecycle.Entry> result=new LinkedHashMap<>();
        for(var list:List.of(plan.init(),plan.fini()))for(R8ModuleLifecycle.Entry entry:list)if(entry.module().graph()==graph)require(result.putIfAbsent(entry.occurrenceId(),entry)==null,"Duplicate retained D10 local lifecycle occurrence");
        Set<String> declared=new HashSet<>();for(RecordValue row:initializers)declared.add("INIT/"+R8TypedCore.text(row,"id"));for(RecordValue row:finalizers)declared.add("FINI/"+R8TypedCore.text(row,"id"));
        require(declared.equals(result.values().stream().map(e->e.phase().name()+"/"+e.declarationId()).collect(java.util.stream.Collectors.toSet())),"Actual resolved D10 local lifecycle declaration population differs");return result;
    }
    private void verifyIncomingSource(Incoming incoming,FunctionEntry entry,Map<String,R8ModuleLifecycle.Entry> lifecycle){
        for(ContentRef ref:List.of(incoming.sourceBinding(),incoming.transportBinding(),incoming.resource(),incoming.effect(),incoming.guard()))present(ref);
        Map<String,Object> proof=store.readJson(incoming.sourceBinding());require("AIC.NativeRegisteredIncoming/1".equals(proof.get("schema"))&&"COMPILE_PLAN".equals(proof.get("state"))&&incoming.kind().name().equals(proof.get("kind"))&&incoming.siteId().equals(proof.get("site_id"))&&incoming.functionId().equals(proof.get("function_id"))&&c.accepted().typedRef().wire().equals(proof.get("typed_ir_ref"))&&entry.ref().wire().equals(proof.get("function_entry_ref"))&&R8ForeignBinding.signatureHash(entry.function().signature(),c.checkpoint()).equals(proof.get("signature_sha256"))&&incoming.transportBinding().wire().equals(proof.get("actual_transport_binding_ref"))&&incoming.resource().wire().equals(proof.get("resource_ref"))&&incoming.effect().wire().equals(proof.get("effect_ref"))&&incoming.guard().wire().equals(proof.get("guard_ref")),"Actual additional caller registration differs from typed scope");
        if(incoming.kind()==IncomingKind.NATIVE_EXPORT_WRAPPER){Decl export=graph.exports().get(incoming.siteId());require(export!=null,"Actual registered native wrapper export unavailable");RecordValue ref=R8TypedCore.record(export.syntax().field("symbol"));require("FUNCTION".equals(R8TypedCore.text(ref,"kind"))&&incoming.functionId().equals(R8TypedCore.text(ref,"id")),"Actual registered native wrapper export target differs");}
        else if(incoming.kind()==IncomingKind.INITIALIZER||incoming.kind()==IncomingKind.FINALIZER){
            R8ModuleLifecycle.Entry occurrence=lifecycle.get(incoming.siteId());R8ModuleLifecycle.Phase phase=incoming.kind()==IncomingKind.INITIALIZER?R8ModuleLifecycle.Phase.INIT:R8ModuleLifecycle.Phase.FINI;
            require(occurrence!=null&&occurrence.phase()==phase&&occurrence.function()==entry.function()&&occurrence.wire().equals(proof.get("actual_lifecycle_occurrence"))&&resolved.initPlan().wire().equals(proof.get("actual_lifecycle_plan_ref")),"Actual module lifecycle incoming occurrence/declaration registration differs");
            require(incoming.effect().equals(resolved.effectPlan())||occurrence.effectPlan().equals(store.readJson(incoming.effect())),"Actual module lifecycle incoming effect plan differs from resolved D10 contract");
        }
        else if(incoming.kind()==IncomingKind.STARTUP)require(incoming.siteId().equals(incoming.functionId())&&R8TypedCore.seq(graph.module().field("entrypoints")).stream().anyMatch(row->incoming.functionId().equals(R8TypedCore.text(R8TypedCore.record(row),"id"))),"Actual startup registration differs from declared entrypoint");
        else{
            R8LegalIR.Operation operation=operations.get(incoming.siteId());require(operation!=null,"Actual callback incoming source operation unavailable");String opcode=operation.opcode();
            require(operation.node()!=null&&operation.source().wire().equals(proof.get("actual_source")),"Actual callback registration lacks exact legalized source occurrence");
            boolean match=switch(incoming.kind()){case CLEANUP_CALLBACK->Set.of("cleanup.register","cleanup.execute").contains(opcode);case ACTOR_CALLBACK->{String service=R8ServiceRegistry.selected(operation.node());yield "task.spawn".equals(service)||"thread.spawn".equals(service);}case ONCE_CALLBACK->"once.run".equals(R8ServiceRegistry.selected(operation.node()));default->false;};require(match,"Actual registered callback kind differs from accepted source operation");
        }
    }

    private ContentRef continuation(R8LegalIR.Operation operation,String kind,Map<String,Object> target){return retain("call-continuation",Json.obj("kind","NATIVE_PRIVATE_CALL_CONTINUATION_PLAN","state","COMPILE_PLAN","operation_id",operation.id(),"continuation_kind",kind,"actual_target",target,"typed_ir_ref",c.accepted().typedRef().wire(),"actual_source_order_ref",operation.effectOrder().wire(),"runtime_continuation","NOT_RUN"));}
    private Node actualCall(R8LegalIR.Operation operation){check();require(operations.get(operation.id())==operation&&Set.of("call.direct","call.indirect","invoke").contains(operation.opcode()),"Actual private call source occurrence unavailable");Function caller=graph.functions().get(operation.source().function());Node node=operation.node();require(caller!=null&&node!=null&&caller.node(node.id())==node&&node.id().equals(operation.source().original()),"Actual private call typed source identity differs");present(operation.attributes());present(operation.effectOrder());return node;}
    private Signature calledSignature(Node node){Value raw=R8SymbolCodec.content(node.attributes().field(node.opId().equals("call.indirect")?"expected_signature":"signature"));String id=raw instanceof RecordValue ref?R8TypedCore.text(ref,"id"):R8TypedCore.text(raw);Signature signature=graph.signatures().get(id);require(signature!=null,"Actual accepted exact private call signature unavailable");return signature;}
    private void verifyEntry(FunctionEntry entry){for(ContentRef ref:List.of(entry.ref(),entry.signature(),entry.registry().registryRef(),entry.args().ref(),entry.result().ref()))present(ref);Map<String,Object> proof=store.readJson(entry.ref());require("AIC.PrivateFunctionEntry/1".equals(proof.get("schema"))&&entry.function().id().equals(proof.get("function_id"))&&entry.signature().wire().equals(proof.get("signature_ref"))&&entry.args().ref().wire().equals(proof.get("args_layout_ref"))&&entry.result().ref().wire().equals(proof.get("result_layout_ref")),"Actual immutable private entry description differs");}
    private ContentRef variadic(Signature signature){RecordValue policy=R8TypedCore.record(signature.syntax().field("variadic_policy"));if("FIXED".equals(R8TypedCore.text(policy,"kind")))return null;RecordValue selected=R8TypedCore.record(policy.field("callee_binding"));String kind=R8TypedCore.text(selected,"kind");require(!"IMPORT_ONLY".equals(kind),"Private variadic call lacks exact callee pack binding");RecordValue profile=R8TypedCore.record(selected.field(kind.equals("TYPED_PACK")?"binding_plan_ref":"cursor_plan_ref"));String digest=R8TypedCore.text(profile,"sha256"),id=R8TypedCore.text(profile,"id"),version=R8TypedCore.text(profile,"version");List<ContentRef> candidates=new ArrayList<>();for(ContentRef ref:store.references())if(ref.present()&&ref.sha256().equals(digest)&&"application/json".equals(ref.mediaType())){Map<String,Object> value=store.readJson(ref);if(id.equals(value.get("id"))&&version.equals(value.get("version")))candidates.add(ref);}require(candidates.size()==1,"Actual exact declared private variadic binding profile unavailable or ambiguous");return candidates.get(0);}
    private List<Map<String,Object>> guards(String function,String node){List<Map<String,Object>> rows=actualGuards.stream().filter(row->{Map<String,Object> e=Json.object(row.get("node"));return graph.moduleId().equals(e.get("module_id"))&&node.equals(e.get("id"))&&function.equals(known(e.get("function_id")));}).toList();for(Map<String,Object> row:rows)present(ContentRef.read(row.get("contract_ref")));return rows;}
    private List<Map<String,Object>> edges(Function function,Node node){return function.edges().values().stream().filter(edge->edge.sourceBlock().equals(node.blockId())).map(R8NativeCompilerPreflight::edge).toList();}
    private static Map<String,Object> edge(Edge e){return Json.obj("edge_id",e.id(),"source_block",e.sourceBlock(),"target_block",e.targetBlock(),"role",e.role(),"payload_kind",e.payloadKind().name(),"payload_type",e.payloadType()==null?null:e.payloadType().id());}
    private ContentRef contract(String id){return contractRefs.computeIfAbsent(id,key->store.putBytes(c.prefix()+"-dp09-contract-"+(ordinal++),"application/json",R8Product.current().exactRowAsset("DP09_FinalCallFrameUnwindContract.jsonl","id",key)));}
    private static RecordValue unwind(Signature s){return R8TypedCore.record(s.syntax().field("unwind_policy"));}
    private static String moduleVersion(Graph g){return R8TypedCore.text(R8TypedCore.record(g.module().field("metadata")),"module_version");}
    private static Object known(Object raw){Map<String,Object> value=Json.object(raw);return "KNOWN".equals(value.get("state"))?value.get("value"):null;}
    private ContentRef retain(String role,Map<String,Object> document){check();return store.putBytes(c.prefix()+"-"+role+"-"+(ordinal++),"application/json",Json.canonicalBytes(document,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),c.checkpoint()::check));}
    private static List<Map<String,Object>> wire(List<ContentRef> refs){return refs.stream().map(ContentRef::wire).toList();}
    private static long number(Map<String,Object> row,String key){return R8Budget.unsigned(row.get(key));}
    private static boolean power(long n){return n>0&&(n&(n-1))==0;}
    private static long align(long value,long alignment){return Math.addExact(value,alignment-1)&-alignment;}
    private boolean windows(){return target==Target.T_WX||target==Target.T_WA;}private boolean x86(){return target==Target.T_LX||target==Target.T_WX||target==Target.T_MX;}
    private void check(){c.checkpoint().check();store.checkpointGuarded();}
    private void present(ContentRef ref){if(ref==null||!ref.present())throw blocked("Actual native compiler preflight evidence unavailable");store.verifyPresent(ref);}
    private static void require(boolean ok,String detail){if(!ok)throw blocked(detail);}
    private static AicException blocked(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
