package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeCompilerPreflight.IncomingKind;
import aic.R8NativeHelperPlans.FunctionCall;
import aic.R8TypedCore.*;
import java.util.*;

/** Exact independently resolved external callback transport shared by actor, once and cleanup sources. */
final class R8NativeExternalCallbacks {
    private R8NativeExternalCallbacks(){}
    record Candidate(String importId,FunctionCall call,R8NativeSymbolAddress.Binding codeAddress,R8NativeSymbolAddress.Binding planAddress,
                     ContentRef resolution,ContentRef owningRegistration,ContentRef actualLinkage){
        Candidate{for(Object p:List.of(importId,call,codeAddress,planAddress,resolution,owningRegistration,actualLinkage))Objects.requireNonNull(p);}
    }
    record Population(ContentRef actualClosedSet,List<Candidate> candidates){Population{Objects.requireNonNull(actualClosedSet);candidates=List.copyOf(candidates);}}
    static List<R8ModuleResolver.Import> expected(R8ModuleResolver.ResolvedGraph actual,Graph caller,Signature signature,R8SymbolJson.Checkpoint check){
        String hash=R8ForeignBinding.signatureHash(signature,check);return actual.resolution().imports().stream().filter(i->i.owner()==caller&&i.module()!=null&&i.function()!=null&&i.module().graph()!=caller&&i.module().graph().target()==caller.target()&&hash.equals(R8ForeignBinding.signatureHash(i.function().signature(),check))).sorted(Comparator.comparing(i->i.declaration().id())).toList();
    }
    static Map<String,Candidate> verify(R8EvidenceStore store,R8ModuleResolver.ResolvedGraph actual,R8SemanticValidation.Accepted caller,R8LegalIR.Operation operation,
                                        IncomingKind kind,Signature signature,Population population,R8SymbolJson.Checkpoint check){
        List<R8ModuleResolver.Import> expected=expected(actual,caller.graph(),signature,check);if(expected.isEmpty()){require(population==null||population.candidates().isEmpty(),"Unexpected external callback candidate population");return Map.of();}
        require(population!=null,"Actual closed D10 external callback population unavailable for "+operation.id());store.verifyPresent(population.actualClosedSet());Map<String,Object> closed=store.readJson(population.actualClosedSet());
        same(closed,"schema","AIC.NativeExternalCallbackPopulation/1");same(closed,"state","CLOSED");same(closed,"kind",kind.name());same(closed,"operation_id",operation.id());same(closed,"typed_ir_ref",caller.typedRef().wire());same(closed,"resolved_graph_ref",actual.graphRef().wire());same(closed,"signature_sha256",R8ForeignBinding.signatureHash(signature,check));
        List<Candidate> ordered=population.candidates().stream().sorted(Comparator.comparing(Candidate::importId)).toList();require(ordered.stream().map(Candidate::importId).toList().equals(expected.stream().map(i->i.declaration().id()).toList()),"Actual external callback population differs from exact matching resolved AIC imports");Map<String,Candidate> registered=new LinkedHashMap<>();
        for(int i=0;i<expected.size();i++){
            check.check();Candidate candidate=ordered.get(i);R8ModuleResolver.Import dependency=expected.get(i);verifyCandidate(store,actual,caller,operation,kind,signature,dependency,candidate,check);require(registered.putIfAbsent(candidate.importId(),candidate)==null,"Duplicate exact admitted external callback import");
        }
        same(closed,"exact_candidate_bindings",ordered.stream().map(x->Json.obj("import_id",x.importId(),"actual_resolution_ref",x.resolution().wire(),"call_plan_ref",x.call().ref().wire(),"actual_owning_registration_ref",x.owningRegistration().wire(),"actual_linkage_ref",x.actualLinkage().wire(),"actual_code_address_binding_ref",x.codeAddress().evidence().wire(),"actual_plan_address_binding_ref",x.planAddress().evidence().wire())).toList());return Collections.unmodifiableMap(registered);
    }
    private static void verifyCandidate(R8EvidenceStore store,R8ModuleResolver.ResolvedGraph actual,R8SemanticValidation.Accepted caller,R8LegalIR.Operation operation,IncomingKind kind,Signature signature,R8ModuleResolver.Import dependency,Candidate selected,R8SymbolJson.Checkpoint check){
        var call=selected.call();var entry=call.entry();require(dependency.module().graph()==entry.graph()&&dependency.function()==entry.function()&&dependency.evidence().equals(selected.resolution())&&dependency.declaration().id().equals(selected.importId())&&call.authority().calleeKind()==R8AbiEvidence.CalleeKind.AIC_IMPORT&&call.authority().siteId().equals(operation.id())&&R8ForeignBinding.signatureHash(signature,check).equals(R8ForeignBinding.signatureHash(entry.function().signature(),check)),"Actual external callback does not select its independently admitted resolved import");
        for(ContentRef ref:List.of(selected.resolution(),selected.owningRegistration(),selected.actualLinkage(),call.ref(),call.callsite(),call.planBytes(),call.authority().source(),call.authority().calleeIdentity(),entry.ref(),selected.codeAddress().evidence(),selected.planAddress().evidence()))store.verifyPresent(ref);
        require(Arrays.equals(call.bytes(),store.readVerified(call.planBytes())),"Actual owning external immutable callback CallPlan bytes differ");
        Map<String,Object> source=store.readJson(call.authority().source());same(source,"schema","AIC.NativeRegisteredIncoming/1");same(source,"state","COMPILE_PLAN");same(source,"kind",kind.name());same(source,"typed_ir_ref",caller.typedRef().wire());same(source,"actual_source",operation.source().wire());same(source,"actual_import_id",selected.importId());same(source,"actual_dependency_resolution_ref",selected.resolution().wire());same(source,"actual_resolved_graph_ref",actual.graphRef().wire());same(source,"function_entry_ref",entry.ref().wire());
        Map<String,Object> owning=store.readJson(selected.owningRegistration());same(owning,"kind","NATIVE_OWNING_CALLBACK_CALL_PLAN");same(owning,"state","COMPILE_PLAN");same(owning,"resolved_graph_ref",actual.graphRef().wire());same(owning,"owner_module_id",entry.graph().moduleId());same(owning,"function_entry_ref",entry.ref().wire());same(owning,"call_plan_ref",call.ref().wire());same(owning,"actual_source_binding_ref",call.authority().source().wire());same(owning,"immutable_plan_bytes_ref",call.planBytes().wire());
        Map<String,Object> linkage=store.readJson(selected.actualLinkage());same(linkage,"kind","NATIVE_RESOLVED_CALLBACK_ENTRY_BINDING");same(linkage,"state","COMPILE_PLAN");same(linkage,"resolved_graph_ref",actual.graphRef().wire());same(linkage,"operation_id",operation.id());same(linkage,"actual_resolution_ref",selected.resolution().wire());same(linkage,"actual_owning_registration_ref",selected.owningRegistration().wire());same(linkage,"actual_code_pointer_slot_symbol_id",selected.codeAddress().request().objectSymbolId());same(linkage,"actual_plan_pointer_slot_symbol_id",selected.planAddress().request().objectSymbolId());
        // The exact same-image generated internal symbols or an independently admitted loader slot bind each address.
        boolean internal="SAME_RESOLVED_IMAGE".equals(linkage.get("scope"));address(store,caller.graph(),selected.codeAddress(),"CODE",selected.actualLinkage(),selected.resolution(),internal);address(store,caller.graph(),selected.planAddress(),"STATIC",selected.actualLinkage(),selected.resolution(),internal);
        require(!selected.codeAddress().request().objectSymbolId().equals(selected.planAddress().request().objectSymbolId()),"Actual external code and immutable CallPlan pointer slots alias");
    }
    private static void address(R8EvidenceStore store,Graph caller,R8NativeSymbolAddress.Binding address,String space,ContentRef linkage,ContentRef resolution,boolean internal){
        var request=address.request();require(request.target()==caller.target()&&request.moduleId().equals(caller.moduleId())&&request.route()==(internal?R8NativeSymbolAddress.Route.DIRECT_LOCAL:R8NativeSymbolAddress.Route.IMPORT_INDIRECT)&&request.addressSpace().equals(space)&&request.addend().signum()==0&&address.parents().contains(linkage)&&address.parents().contains(resolution),"Actual external callback pointer lacks exact independently resolved native linkage authority");store.verifyPresent(address.evidence());if(internal){Map<String,Object> proof=store.readJson(address.evidence());same(proof,"resolution","NONPREEMPTIBLE_DEFINITION");}
    }
    private static void same(Map<String,Object> actual,String field,Object expected){require(Objects.equals(actual.get(field),expected),"Actual D10 external callback evidence differs: "+field);}
    private static void require(boolean condition,String message){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
