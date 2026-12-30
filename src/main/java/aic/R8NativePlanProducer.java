package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8MachineIR.Symbol;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.Compiled;
import aic.R8NativeHelperPlans.CallAuthority;
import aic.R8NativeHelperPlans.FunctionCall;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeSectionProducer.DataEntity;
import aic.R8NativeSectionProducer.DataSpec;
import aic.R8NativeSectionProducer.FrameAuthority;
import aic.R8NativeSectionProducer.SymbolSpec;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/** Register the real private body and immutable call-plan bytes before actual placement. */
final class R8NativePlanProducer {
    private static final ContentRef NONE=ContentRef.notCreated("No external native dependency");
    record Registry(R8NativeHelperPlans.RegistryBinding types,R8NativeHelperPlans.FunctionRegistry functions,ContentRef proof){}
    record Body(String machineId,String symbolId,R8NativeSelector.FunctionBinding binding,ContentRef declaration,FrameAuthority frame,SymbolSpec nativeSymbol){}
    record Call(FunctionCall actual,Body callee,R8NativeSymbolAddress.Binding address,String symbolId,ContentRef proof,SymbolSpec nativePlanSymbol){}
    record Helper(Compiled actual,Body body,R8NativeSymbolAddress.Binding address,String symbolId,ContentRef proof){}
    record BodySource(ContentRef frameRequirements,FrameAuthority frame){BodySource{Objects.requireNonNull(frameRequirements);Objects.requireNonNull(frame);}}
    /** Other approved incoming calls (startup, cleanup, module lifecycle or native export adapter) are explicitly registered. */
    record AdditionalCall(FunctionEntry entry,CallAuthority authority){AdditionalCall{Objects.requireNonNull(entry);Objects.requireNonNull(authority);}}
    interface PreflightSource {
        BodySource body(FunctionEntry entry);
        BodySource helper(R8LegalIR.Operation operation,Compiled actual);
        CallAuthority local(R8LegalIR.Operation operation,FunctionEntry target,R8AbiEvidence.CalleeKind kind);
        /** Exact already-resolved cross-module CallPlans. An imported native address is not an AIC body identity. */
        List<FunctionCall> external(R8LegalIR.Operation operation,R8TypedCore.Signature signature);
        List<AdditionalCall> additional(R8LegalIR.Result legal,R8NativeHelperPlans plans,Map<String,FunctionEntry> entries);
    }
    private final R8EvidenceStore store;private final R8SemanticValidation.Accepted accepted;private final R8NativeSectionProducer sections;
    private final R8Budget.Profile budget;private final Map<String,Object> abi;private final ContentRef abiRef,runtimeProfile;
    private final String prefix;private final R8SymbolJson.Checkpoint check;private final Target target;
    private final R8ModuleResolver.ResolvedGraph resolved;private final boolean externalLifecycle;
    private final Registry registry;private final Map<String,Body> bodies=new LinkedHashMap<>();
    private record ExternalSite(R8TypedCore.Signature signature,R8AbiEvidence.CalleeKind kind){}
    private final Map<ContentRef,Call> calls=new LinkedHashMap<>();private final Map<ContentRef,Helper> helpers=new LinkedHashMap<>();private final Map<String,List<Call>> sourceCalls=new LinkedHashMap<>();private final Map<String,List<FunctionCall>> externalCalls=new LinkedHashMap<>();private final Map<R8LegalIR.Operation,ExternalSite> externalSites=new LinkedHashMap<>();private boolean ownedPrepared,callerRegistryFrozen;private long ordinal;
    private final Map<ContentRef,ContentRef> owningCallbacks=new LinkedHashMap<>();
    R8NativePlanProducer(R8EvidenceStore store,R8SemanticValidation.Accepted accepted,R8NativeSectionProducer sections,
                         R8Budget.Profile budget,Map<String,Object> abi,ContentRef abiRef,ContentRef runtimeProfile,String prefix,R8SymbolJson.Checkpoint check){
        this(store,accepted,sections,budget,abi,abiRef,runtimeProfile,null,false,prefix,check);
    }
    R8NativePlanProducer(R8EvidenceStore store,R8SemanticValidation.Accepted accepted,R8NativeSectionProducer sections,
                         R8Budget.Profile budget,Map<String,Object> abi,ContentRef abiRef,ContentRef runtimeProfile,R8ModuleResolver.ResolvedGraph resolved,String prefix,R8SymbolJson.Checkpoint check){
        this(store,accepted,sections,budget,abi,abiRef,runtimeProfile,resolved,false,prefix,check);
    }
    R8NativePlanProducer(R8EvidenceStore store,R8SemanticValidation.Accepted accepted,R8NativeSectionProducer sections,
                         R8Budget.Profile budget,Map<String,Object> abi,ContentRef abiRef,ContentRef runtimeProfile,R8ModuleResolver.ResolvedGraph resolved,boolean externalLifecycle,String prefix,R8SymbolJson.Checkpoint check){
        this.store=Objects.requireNonNull(store);this.accepted=Objects.requireNonNull(accepted);this.sections=Objects.requireNonNull(sections);this.budget=Objects.requireNonNull(budget);this.abi=Map.copyOf(abi);this.abiRef=abiRef;this.runtimeProfile=runtimeProfile;this.prefix=prefix;this.check=Objects.requireNonNull(check);target=accepted.graph().target();
        this.resolved=resolved;this.externalLifecycle=externalLifecycle;
        present(accepted.typedRef());present(abiRef);present(runtimeProfile);
        require(abi.get("sha256").equals(abiRef.sha256())&&("DP09-ABI-"+target.id).equals(abi.get("id")),"Actual native ABI registry profile differs");
        registry=buildRegistry();
    }
    private Registry buildRegistry(){
        Map<String,Long> opcodes=indices(R8Product.current().opcodeIds().stream().sorted().toList(),0),types,functions,importCodes;ContentRef resolvedProof;
        if(resolved==null){types=indices(accepted.graph().types().keySet().stream().sorted().toList(),1);functions=indices(accepted.graph().functions().keySet().stream().sorted().toList(),1);importCodes=Map.of();resolvedProof=ContentRef.notCreated("Standalone single-module registry");}
        else{var population=R8NativeResolvedIndices.build(store,resolved,accepted.graph(),budget,id("resolved-native-registry"),check);types=population.local().types();functions=population.local().functions();importCodes=population.local().importCodes();resolvedProof=population.proof();}
        ContentRef actual=evidence("native-registry",Json.obj("kind","NATIVE_COMPILED_IDENTITY_REGISTRY","state","COMPILE_PLAN","typed_ir_ref",accepted.typedRef().wire(),"runtime_profile_ref",runtimeProfile.wire(),"target_abi",abi,"target_abi_ref",abiRef.wire(),"resolved_protected_population_ref",resolvedProof.wire(),"opcode_ordinals",decimal(opcodes),"type_indices",decimal(types),"function_indices",decimal(functions),"import_code_indices",decimal(importCodes),"packet_kinds",Json.obj("NORMAL_RESULT","1","TYPED_EXCEPTION","2"),"runtime_registration","NOT_RUN"));
        return new Registry(new R8NativeHelperPlans.RegistryBinding(opcodes,types,abi,actual),new R8NativeHelperPlans.FunctionRegistry(functions,importCodes,1,2,actual),actual);
    }
    private static Map<String,Long> indices(List<String> identities,long first){
        Map<String,Long> out=new LinkedHashMap<>();long next=first;for(String id:identities)require(out.putIfAbsent(id,next++)==null,"Duplicate exact native registry identity");return out;
    }
    private static Map<String,Object> decimal(Map<String,Long> values){Map<String,Object> out=new LinkedHashMap<>();values.forEach((key,value)->out.put(key,Long.toString(value)));return out;}
    Registry registry(){return registry;}
    R8ModuleResolver.ResolvedGraph resolvedGraph(){return resolved;}
    R8Budget.Profile budget(){return budget;}
    R8EvidenceStore store(){return store;}
    R8NativeSectionProducer sections(){return sections;}
    ContentRef runtimeProfile(){return runtimeProfile;}
    ContentRef nativePlacement(R8AbiClassifier.Plan plan){
        require(plan.target()==target,"Actual public native placement plan belongs to another selected target");
        return evidence("native-abi-placement",R8NativeForeignService.nativePlacement(plan));
    }
    private static void require(boolean value,String text){if(!value)throw new AicException("E_LOWERING",text);}
    private static AicException unavailable(String text){return new AicException("E_ENFORCEMENT_UNAVAILABLE",text);}
    private void present(ContentRef ref){if(ref==null||!ref.present())throw unavailable("Actual native plan/provider evidence required");store.verifyPresent(ref);}
    private String id(String kind){return prefix+"-"+kind+"-"+ordinal++;}
    private static String sha(String value){return Archive.sha256(value.getBytes(StandardCharsets.UTF_8));}
    private ContentRef evidence(String role,Object doc){check.check();return store.putBytes(id(role),"application/json",Json.canonicalBytes(doc,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));}
    private byte[] runtimeDigest(){return java.util.HexFormat.of().parseHex(runtimeProfile.sha256());}
    private R8ModuleResolver.ModuleKey owningModule(){return resolved.resolution().modules().stream().filter(m->m.graph()==accepted.graph()).findFirst().orElseThrow(()->unavailable("Actual native owning module absent")).key();}
    private List<ContentRef> importReasons(String function){if(resolved==null||function==null)return List.of();return resolved.resolution().imports().stream().filter(i->i.owner()!=accepted.graph()&&i.module()!=null&&i.module().graph()==accepted.graph()&&i.function()!=null&&i.function().id().equals(function)).map(R8ModuleResolver.Import::evidence).distinct().sorted(java.util.Comparator.comparing(ContentRef::artifactId)).toList();}
    private List<String> lifecycleReasons(String function){if(resolved==null||!externalLifecycle||resolved.resolution().root().graph()==accepted.graph()||function==null)return List.of();return java.util.stream.Stream.concat(resolved.lifecycle().init().stream(),resolved.lifecycle().fini().stream()).filter(e->e.module().graph()==accepted.graph()&&e.function().id().equals(function)).map(R8ModuleLifecycle.Entry::occurrenceId).sorted().toList();}
    private String symbolScope(boolean exportedInternal){return exportedInternal?sha(owningModule().toString()):accepted.graph().moduleId();}
    private ContentRef internalDefinition(String symbol,String name,String kind,ContentRef source,ContentRef signature,List<ContentRef> imports,List<String> lifecycle){
        require(resolved!=null&&(!imports.isEmpty()||!lifecycle.isEmpty()),"Actual resolved private symbol has no cross-object reason");for(ContentRef ref:imports)present(ref);return evidence("private-internal-definition",Json.obj("kind","NATIVE_PRIVATE_INTERNAL_DEFINITION","state","COMPILE_PLAN","resolved_graph_ref",resolved.graphRef().wire(),"owner_module",owningModule().wire(),"symbol_id",symbol,"native_name",name,"symbol_kind",kind,"actual_declaration_ref",source.wire(),"actual_signature_ref",signature.wire(),"actual_import_resolution_refs",imports.stream().map(ContentRef::wire).toList(),"actual_lifecycle_occurrences",lifecycle,"binding","GLOBAL","visibility","HIDDEN","declared_public_export",false));
    }
    private Body body(String machineId,String logicalId,ContentRef signature,ContentRef source,ContentRef framePlan,FrameAuthority frame){
        check.check();present(signature);present(source);present(framePlan);Body prior=bodies.get(machineId);
        if(prior!=null){require(prior.binding().signature().equals(signature)&&prior.declaration().equals(source)&&prior.binding().frameRequirements().equals(framePlan)&&prior.frame().equals(frame),"Repeated actual private body has differing frame/signature plan");return prior;}
        List<ContentRef> imports=importReasons(logicalId);List<String> lifecycle=lifecycleReasons(logicalId);boolean internal=!imports.isEmpty()||!lifecycle.isEmpty();String symbol="native-private-"+sha(target.id+"/"+symbolScope(internal)+"/"+machineId),nativeName="aic_private_"+sha(symbol),bodyPrefix="native-body-"+sha(symbol);
        String section=sections.sectionId("CODE","ORDINARY");
        ContentRef nativeSource=internal?internalDefinition(symbol,nativeName,"FUNCTION",source,signature,imports,lifecycle):source;SymbolSpec spec=new SymbolSpec(symbol,nativeName,internal?"GLOBAL":"LOCAL",internal?"HIDDEN":"DEFAULT","FUNCTION",nativeSource,NONE,signature,true,internal?Json.obj("private_abi",true,"native_private_internal",true):Json.obj("private_abi",true),abi);
        sections.registerBody(logicalId,machineId,spec,frame);
        Body actual=new Body(machineId,symbol,new R8NativeSelector.FunctionBinding(signature,abi,framePlan,section,bodyPrefix,frame.outgoingBytes()),source,frame,spec);
        bodies.put(machineId,actual);return actual;
    }
    Body function(FunctionEntry entry,ContentRef framePlan,FrameAuthority frame){
        require(entry.graph()==accepted.graph()&&entry.registry().equals(registry.functions()),"Actual private FunctionEntry belongs to another runtime identity registry");
        return body(entry.function().id(),entry.function().id(),entry.signature(),entry.ref(),framePlan,frame);
    }
    R8NativeFunctionTransport.EntryBinding entry(FunctionEntry actual,long liveMask,R8NativeValueFrame.FunctionAdmission admission){
        Body selected=bodies.get(actual.function().id());if(selected==null)throw unavailable("Actual private function body has no admitted frame source");
        require(selected.binding().signature().equals(actual.signature())&&actual.registry().equals(registry.functions()),"Actual FunctionEntry does not bind selected body registry");
        return new R8NativeFunctionTransport.EntryBinding(selected.binding(),runtimeDigest(),liveMask,admission);
    }
    Helper helper(Compiled actual,ContentRef framePlan,FrameAuthority frame){
        check.check();Helper prior=helpers.get(actual.ref());if(prior!=null){require(prior.actual()==actual,"Conflicting actual generated helper plan");return prior;}
        present(actual.ref());present(actual.planBytes());present(actual.signature());present(actual.guard());
        require(java.util.Arrays.equals(actual.bytes(),store.readVerified(actual.planBytes()))&&actual.bytes().length==R8NativeHelperPlans.PLAN_BYTES,"Actual immutable HelperPlan bytes differ from compiled plan");
        Body body=body(actual.id(),null,actual.signature(),actual.ref(),framePlan,frame);
        PlanData data=planData(actual.planBytes(),actual.ref(),"HELPER_PLAN");
        Helper result=new Helper(actual,body,data.address(),data.symbol(),data.proof());helpers.put(actual.ref(),result);return result;
    }
    R8NativeHelperBody.Binding helperBinding(Compiled actual,long liveMask,long scratchBound){
        Helper selected=helpers.get(actual.ref());if(selected==null||selected.actual()!=actual)throw unavailable("Actual helper is not registered as a generated machine body and immutable plan");
        return new R8NativeHelperBody.Binding(selected.body().binding(),runtimeDigest(),liveMask,scratchBound);
    }
    Call call(FunctionCall actual){
        check.check();Call prior=calls.get(actual.ref());if(prior!=null){require(prior.actual()==actual,"Conflicting actual private CallPlan");return prior;}
        require(!callerRegistryFrozen,"Private CallPlan was not included in the complete preselection caller registry");
        require(actual.entry().graph()==accepted.graph()&&actual.entry().registry().equals(registry.functions()),"Private call targets outside actual registered module need exact native module entry admission");
        Body callee=bodies.get(actual.entry().function().id());if(callee==null)throw unavailable("Actual private CallPlan target body registration unavailable");
        present(actual.ref());present(actual.callsite());present(actual.planBytes());require(actual.planBytes().sizeBytes()==R8NativeHelperPlans.CALL_PLAN_BYTES&&java.util.Arrays.equals(store.readVerified(actual.planBytes()),actual.bytes()),"Actual immutable CallPlan bytes differ");
        Map<String,Object> calleeIdentity=store.readJson(actual.authority().calleeIdentity());Object rawResolution=calleeIdentity.get("actual_dependency_resolution_ref");ContentRef resolution=rawResolution==null?NONE:ContentRef.read(rawResolution);List<ContentRef> imports=resolution.present()?List.of(resolution):List.of();List<String> lifecycle=lifecycleReasons(actual.entry().function().id()).stream().filter(id->id.equals(actual.authority().siteId())).toList();PlanData data=planData(actual.planBytes(),actual.ref(),"FUNCTION_CALL_PLAN",imports,lifecycle);
        Call result=new Call(actual,callee,data.address(),data.symbol(),data.proof(),data.nativeSymbol());calls.put(actual.ref(),result);return result;
    }
    /** Populate the actual finite local caller registry before emitting any callee entry. */
    void prepareOwned(R8LegalIR.Result legal,R8NativeHelperPlans plans,Map<String,FunctionEntry> entries,PreflightSource source){
        require(!ownedPrepared&&!callerRegistryFrozen&&legal.graph()==accepted.graph()&&entries.keySet().equals(accepted.graph().functions().keySet()),"Exact one-time actual owning private caller prepass required");
        for(var entry:entries.values()){BodySource body=Objects.requireNonNull(source.body(entry));function(entry,body.frameRequirements(),body.frame());}
        for(var operation:legal.operations()){
            check.check();if(!List.of("call.direct","call.indirect","invoke").contains(operation.opcode()))continue;
            var node=operation.node();var callee=R8TypedCore.record(node.operands().get(0));String kind=R8TypedCore.text(callee,"kind");
            var expected=R8SymbolCodec.content(node.attributes().field(operation.opcode().equals("call.indirect")?"expected_signature":"signature"));
            String signatureId=expected instanceof R8SymbolCodec.RecordValue ref?R8TypedCore.text(ref,"id"):R8TypedCore.text(expected);
            var signature=accepted.graph().signatures().get(signatureId);if(signature==null)throw unavailable("Actual private call signature unavailable");
            List<FunctionEntry> targets;
            R8AbiEvidence.CalleeKind mode;
            switch(kind){
                case "FUNCTION"->{
                    String id=R8TypedCore.text(callee,"id");FunctionEntry target=entries.get(id);
                    if(target!=null){targets=List.of(target);mode=R8AbiEvidence.CalleeKind.AIC_DIRECT;}
                    else if(R8ForeignBinding.internalImport(accepted.graph().imports(),accepted.graph().dependencies(),id)){
                        targets=List.of();mode=R8AbiEvidence.CalleeKind.AIC_IMPORT;
                    }else throw unavailable("Actual direct function entry or declared AIC module import unavailable");
                }
                case "VALUE"->{targets=entries.values().stream().filter(entry->entry.function().signature().id().equals(signature.id())).sorted(java.util.Comparator.comparing(entry->entry.function().id())).toList();mode=R8AbiEvidence.CalleeKind.AIC_INDIRECT;}
                case "IMPORT"->{targets=List.of();mode=R8AbiEvidence.CalleeKind.AIC_IMPORT;}
                default->throw unavailable("Unknown actual private callee kind");
            }
            List<Call> planned=new ArrayList<>();for(FunctionEntry target:targets){
                require(R8ForeignBinding.signatureHash(signature,check).equals(R8ForeignBinding.signatureHash(target.function().signature(),check)),"Actual preselected private target signature differs");
                CallAuthority authority=Objects.requireNonNull(source.local(operation,target,mode));require(authority.siteId().equals(operation.id())&&authority.calleeKind()==mode,"Actual private prepass source occurrence or callee authority differs");
                planned.add(call(plans.functionCall(target,authority)));
            }
            sourceCalls.put(operation.id(),List.copyOf(planned));
            if(mode!=R8AbiEvidence.CalleeKind.AIC_DIRECT)externalSites.put(operation,new ExternalSite(signature,mode));
        }
        for(AdditionalCall additional:source.additional(legal,plans,entries)){
            check.check();require(entries.get(additional.entry().function().id())==additional.entry(),"Actual registered incoming call uses another FunctionEntry registry");
            call(plans.functionCall(additional.entry(),additional.authority()));
        }
        for(var operation:legal.operations())if(operation.route().equals("RUNTIME")&&(operation.node()==null||!operation.node().terminator()))for(ContentRef ref:operation.helpers()){
            check.check();Compiled actual=plans.compiled(ref);BodySource sourceBody=Objects.requireNonNull(source.helper(operation,actual));helper(actual,sourceBody.frameRequirements(),sourceBody.frame());
        }
        ownedPrepared=true;
    }
    void bindExternal(PreflightSource source){
        require(ownedPrepared&&!callerRegistryFrozen,"Actual owning plans must precede one-time resolved external caller binding");for(var site:externalSites.entrySet()){
            check.check();var operation=site.getKey();var signature=site.getValue().signature();var mode=site.getValue().kind();List<FunctionCall> admitted=List.copyOf(source.external(operation,signature));
            if(mode==R8AbiEvidence.CalleeKind.AIC_IMPORT&&admitted.size()!=1)throw unavailable("Actual exact imported private definition unavailable");for(FunctionCall target:admitted){require(target.entry().graph()!=accepted.graph()&&target.entry().graph().target()==this.target&&target.authority().siteId().equals(operation.id())&&target.authority().calleeKind()==mode&&R8ForeignBinding.signatureHash(signature,check).equals(R8ForeignBinding.signatureHash(target.entry().function().signature(),check)),"Actual resolved cross-module private callsite differs");present(target.ref());present(target.planBytes());present(target.callsite());}externalCalls.put(operation.id(),admitted);
        }
        callerRegistryFrozen=true;
    }
    List<Call> sourceCalls(R8LegalIR.Operation operation){
        require(callerRegistryFrozen,"Actual immutable private caller registry has not been frozen");return sourceCalls.getOrDefault(operation.id(),List.of());
    }
    List<FunctionCall> externalCalls(R8LegalIR.Operation operation){
        require(callerRegistryFrozen,"Actual immutable private caller registry has not been frozen");return externalCalls.getOrDefault(operation.id(),List.of());
    }
    Helper registeredHelper(Compiled actual){Helper value=helpers.get(actual.ref());if(value==null||value.actual()!=actual)throw unavailable("Actual specialized helper was absent from preselected machine bodies");return value;}
    R8NativeFunctionTransport.Candidate candidate(Call actual){
        require(calls.get(actual.actual().ref())==actual,"Actual immutable private call occurrence is not registered");
        return new R8NativeFunctionTransport.Candidate(actual.actual(),target(actual.callee()),actual.address());
    }
    R8NativeCallFrames.Invocation invocation(R8WordBuilder b,Compiled actual,Label invalid,Supplier<String> ids){
        Helper selected=helpers.get(actual.ref());if(selected==null||selected.actual()!=actual)throw unavailable("Actual generated helper invocation has no registered body/plan");
        Reg address=b.fresh("immutable-helper-plan");R8NativeSymbolAddress.emitPrivate(b,address,selected.address(),ids,invalid);
        return new R8NativeCallFrames.Invocation(target(selected.body()),address,actual);
    }
    private R8NativePrivateCalls.CallTarget target(Body actual){
        require(bodies.get(actual.machineId())==actual,"Actual direct private call target not registered");String relocation=switch(target){case T_LX->"R_X86_64_PLT32";case T_MX->"X86_64_RELOC_BRANCH";case T_WX->"IMAGE_REL_AMD64_REL32";case T_LA->"R_AARCH64_CALL26";case T_MA->"ARM64_RELOC_BRANCH26";case T_WA->"IMAGE_REL_ARM64_BRANCH26";case T_LR->"R_RISCV_CALL";};
        return new R8NativePrivateCalls.CallTarget(new Symbol(actual.symbolId(),id("private-call-relocation")),relocation);
    }
    private record PlanData(String symbol,R8NativeSymbolAddress.Binding address,ContentRef proof,SymbolSpec nativeSymbol){}
    private PlanData planData(ContentRef bytes,ContentRef declaration,String kind){
        return planData(bytes,declaration,kind,List.of(),List.of());
    }
    private PlanData planData(ContentRef bytes,ContentRef declaration,String kind,List<ContentRef> imports,List<String> lifecycle){
        present(bytes);present(declaration);boolean internal=!imports.isEmpty()||!lifecycle.isEmpty();String symbol="native-immutable-"+sha(target.id+"/"+symbolScope(internal)+"/"+declaration.artifactId()),section=sections.sectionId("RODATA","ORDINARY"),nativeName="aic_immutable_"+sha(symbol);
        ContentRef pre=evidence("preplacement-symbol",Json.obj("kind","NATIVE_PREPLACEMENT_SYMBOL_PLAN","symbol_id",symbol,"definition","LOCAL_DEFINITION","section_id",section,"declaration_ref",declaration.wire(),"actual_payload_ref",bytes.wire(),"payload_extent",Long.toString(bytes.sizeBytes()),"payload_alignment","8","source_kind",kind,"actual_coordinate","PENDING_PLACEMENT"));
        ContentRef nativeSource=internal?internalDefinition(symbol,nativeName,"OBJECT",pre,declaration,imports,lifecycle):pre;SymbolSpec spec=new SymbolSpec(symbol,nativeName,internal?"GLOBAL":"LOCAL",internal?"HIDDEN":"DEFAULT","OBJECT",nativeSource,NONE,internal?declaration:NONE,true,internal?Json.obj("immutable_native_plan",kind,"preplacement_ref",pre.wire(),"native_private_internal",true):Json.obj("immutable_native_plan",kind,"preplacement_ref",pre.wire()),abi);
        sections.registerData(new DataSpec(section,"RODATA","ORDINARY",8,bytes.sizeBytes(),bytes,null,pre,List.of(new DataEntity(spec,0,bytes.sizeBytes(),8)),List.of(),Map.of(),Map.of(),List.of()));
        R8NativeSymbolAddress.Request request=new R8NativeSymbolAddress.Request(target,accepted.graph().moduleId(),declaration.artifactId(),symbol,R8NativeSymbolAddress.Route.DIRECT_LOCAL,"STATIC",BigInteger.ZERO);
        ContentRef proof=evidence("native-plan-address",Json.obj("kind","NativeSymbolAddressBinding","request",request.wire(),"declaration_ref",declaration.wire(),"symbol_plan_ref",pre.wire(),"linkage_authority_ref",registry.proof().wire(),"resolution","LOCAL_DEFINITION"));
        R8NativeSymbolAddress.Binding address=R8NativeSymbolAddress.bind(store,request,actual->{require(actual.equals(request),"Actual immutable plan address request changed");return proof;});
        return new PlanData(symbol,address,proof,spec);
    }
    /** All admitted candidate addresses are immutable compiler-owned data, selected by actual pointer equality before dereferencing. */
    List<Call> callsFor(FunctionEntry entry){
        return calls.values().stream().filter(call->call.actual().entry()==entry).toList();
    }
    /** Actual owning callee registration for the loader's authorized external callback pointer slots. */
    ContentRef owningCallbackRegistration(FunctionCall actual){
        require(ownedPrepared&&resolved!=null&&actual.authority().calleeKind()==R8AbiEvidence.CalleeKind.AIC_IMPORT&&calls.get(actual.ref())!=null,"Actual resolved owning callback registration required");Call registered=call(actual);ContentRef cached=owningCallbacks.get(actual.ref());if(cached!=null)return cached;
        Map<String,Object> source=store.readJson(actual.authority().source());require("AIC.NativeRegisteredIncoming/1".equals(source.get("schema"))&&Set.of("ACTOR_CALLBACK","ONCE_CALLBACK","CLEANUP_CALLBACK").contains(source.get("kind"))&&resolved.graphRef().wire().equals(source.get("actual_resolved_graph_ref")),"Actual owned external callback source differs");
        ContentRef evidence=evidence("owning-external-callback-registration",Json.obj("kind","NATIVE_OWNING_CALLBACK_CALL_PLAN","state","COMPILE_PLAN","resolved_graph_ref",resolved.graphRef().wire(),"owner_module_id",accepted.graph().moduleId(),"function_entry_ref",actual.entry().ref().wire(),"call_plan_ref",actual.ref().wire(),"actual_source_binding_ref",actual.authority().source().wire(),"immutable_plan_bytes_ref",actual.planBytes().wire(),"protected_registry_ref",registry.proof().wire(),"actual_private_code_symbol_id",registered.callee().symbolId(),"actual_immutable_plan_symbol_id",registered.symbolId(),"actual_plan_symbol_registration_ref",registered.proof().wire(),"actual_body_declaration_ref",registered.callee().declaration().wire(),"runtime_pointer_registration","NOT_RUN"));owningCallbacks.put(actual.ref(),evidence);return evidence;
    }
}
