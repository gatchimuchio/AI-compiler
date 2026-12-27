package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8SymbolCodec.RecordValue;
import aic.R8TypedCore.*;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Resolved native foreign-call declaration. An IR import or symbol name alone grants no effect authority. */
final class R8ForeignBinding {
    static final String SCHEMA="DP09_FinalForeignBinding.schema.json";
    record Request(Graph graph,Function function,Node node,Decl imported,Decl dependency,Signature signature,
                   Map<String,Object> signatureRef,Map<String,Object> abiProfile,Map<String,Object> expectedSymbol,
                   Map<String,Object> targetProfile,Map<String,Object> conversionProfile,Type effectToken,Type capability){
        Request{signatureRef=Map.copyOf(signatureRef);abiProfile=Map.copyOf(abiProfile);expectedSymbol=Map.copyOf(expectedSymbol);targetProfile=Map.copyOf(targetProfile);conversionProfile=Map.copyOf(conversionProfile);}
    }
    record Actual(ContentRef binding,ContentRef nativeDeclaration,ContentRef dependencyArtifact,List<ContentRef> admissionEvidence){
        Actual{Objects.requireNonNull(binding);Objects.requireNonNull(nativeDeclaration);Objects.requireNonNull(dependencyArtifact);admissionEvidence=List.copyOf(admissionEvidence);}
    }
    /** Trusted DI10/15 resolver supplies actual selected authorized binding and independently
     * resolved ABI layouts/conversions. These checks must consume the real registration, grant,
     * dependency provenance and approved native boundary, not attest caller-supplied claims. */
    interface Authority {
        Actual resolve(Request request);
        ContentRef profile(Request request,Actual actual,Map<String,Object> profile);
        void verifyBoundary(Request request,Actual actual,Map<String,Object> binding);
        void verifyTypeLayout(Request request,Actual actual,ParamSpec parameter,Type logical,Map<String,Object> binding);
    }
    static final class Verified {
        private final Request request;private final Actual actual;private final Map<String,Object> document;
        private final List<ContentRef> evidence;
        private Verified(Request request,Actual actual,Map<String,Object> document,List<ContentRef> evidence){this.request=request;this.actual=actual;this.document=Map.copyOf(document);this.evidence=List.copyOf(evidence);}
        Request request(){return request;}ContentRef ref(){return actual.binding();}Map<String,Object> document(){return document;}List<ContentRef> evidence(){return evidence;}
        String resultType(){Type result=request.signature().resultType();return result==null||result.isVoid()?"void":result.id();}
        String partialType(){Object value=optional(document.get("partial_type_id"));return value==null?"NONE":Json.text(value);}
        String effectDomain(){return Json.text(document.get("effect_domain_id"));}
    }
    private final R8EvidenceStore store;private final Authority authority;private final R8SymbolJson.Checkpoint checkpoint;
    R8ForeignBinding(R8EvidenceStore store,Authority authority,R8SymbolJson.Checkpoint checkpoint){this.store=Objects.requireNonNull(store);this.authority=authority;this.checkpoint=Objects.requireNonNull(checkpoint);}
    static AicException invalid(String message){return new AicException("E_ABI",message);}
    private static AicException unavailable(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    static Map<String,Object> wire(RecordValue value){return Json.object(R8NumericDomain.wireValue(value));}
    static String digest(Object value,R8SymbolJson.Checkpoint checkpoint){
        R8Budget.Profile profile=R8Budget.Profile.reference();
        return Archive.sha256(Json.canonicalBytes(value,profile.cap("per_file_bytes"),Math.toIntExact(profile.cap("parse_depth")),checkpoint::check));
    }
    static String signatureHash(Signature signature,R8SymbolJson.Checkpoint checkpoint){return digest(wire(signature.syntax()),checkpoint);}
    static Map<String,Object> signatureRef(Signature signature,R8SymbolJson.Checkpoint checkpoint){return Json.obj("id",signature.id(),"version","1","sha256",signatureHash(signature,checkpoint));}
    static Object optional(Object raw){
        Map<String,Object> option=Json.object(raw);return "SOME".equals(option.get("kind"))?option.get("value"):null;
    }
    private static void exact(Object expected,Object actual,String message){if(!Objects.equals(expected,actual))throw invalid(message);}
    private static List<Map<String,Object>> rows(Object value){return Json.array(value).stream().map(Json::object).toList();}
    static boolean internalImport(Map<String,Decl> imports,Map<String,Decl> dependencies,String id){
        Decl imported=imports.get(id);if(imported==null||imported.signature()==null||!R8TypedCore.text(imported.syntax(),"kind").equals("FUNCTION")
                ||!imported.signature().abi().equals("DP09-PRIVATE-CALL")||!R8TypedCore.set(imported.syntax(),"effects").equals(imported.signature().effects()))return false;
        Decl dependency=dependencies.get(R8TypedCore.text(imported.syntax(),"dependency_id"));
        return dependency!=null&&R8TypedCore.text(R8TypedCore.record(dependency.syntax().field("identity")),"kind").equals("AIC_MODULE");
    }
    static Signature internalSignature(Graph graph,String id){
        Function local=graph.functions().get(id);
        if(local!=null)return local.signature().abi().equals("DP09-PRIVATE-CALL")?local.signature():null;
        return internalImport(graph.imports(),graph.dependencies(),id)?graph.imports().get(id).signature():null;
    }
    static void checkSignatureRef(Signature signature,Object raw,R8SymbolJson.Checkpoint checkpoint){
        if(raw instanceof String id){exact(signature.id(),id,"Declared signature ID differs");return;}
        exact(signatureRef(signature,checkpoint),raw,"Exact versioned canonical SignatureRef differs");
    }
    static Request request(Graph graph,Function function,Node node,R8SymbolJson.Checkpoint checkpoint){
        if(!node.opId().equals("call.foreign"))throw invalid("Exact foreign call node required");
        Map<String,Object> attrs=wire(node.attributes());
        String importId=R8TypedCore.text(R8TypedCore.record(node.operands().get(0)),"id");
        Decl imported=graph.imports().get(importId);
        if(imported==null||imported.signature()==null||!Set.of("FUNCTION","SERVICE").contains(R8TypedCore.text(imported.syntax(),"kind")))
            throw invalid("ForeignImportId does not resolve exact callable import");
        Signature signature=imported.signature();checkSignatureRef(signature,attrs.get("signature"),checkpoint);
        exact(signature.effects(),R8TypedCore.set(imported.syntax(),"effects"),"Foreign import declared effect set differs from signature");
        String dependencyId=R8TypedCore.text(imported.syntax(),"dependency_id");exact(dependencyId,attrs.get("dependency_ref"),"Foreign import dependency identity differs");
        Decl dependency=graph.dependencies().get(dependencyId);if(dependency==null)throw invalid("Foreign dependency absent");
        Map<String,Object> dependencyBody=wire(dependency.syntax()),identity=Json.object(dependencyBody.get("identity"));
        if(!Set.of("NATIVE_ARTIFACT","OS_SERVICE").contains(identity.get("kind")))throw invalid("AIC module dependency cannot enter native call boundary");
        Map<String,Object> abi=Json.object(attrs.get("abi")),target=Json.object(identity.get("target_profile_ref"));
        exact(dependencyBody.get("abi_profile"),abi,"Foreign call ABI profile differs from exact dependency");
        exact(graph.target().id,target.get("id"),"Foreign dependency target profile differs");
        if(R8TypedCore.text(imported.syntax(),"kind").equals("FUNCTION"))
            exact(signature.abi(),abi.get("id"),"Foreign function signature ABI differs from selected native profile");
        else if(!"AIC.service.logical.1".equals(signature.abi()))throw invalid("Foreign service import lacks admitted logical service ABI");
        String symbolName=R8TypedCore.text(imported.syntax(),"name");
        Map<String,Object> exactImportSignature=wire(R8TypedCore.record(imported.syntax().field("signature")));
        List<Map<String,Object>> matching=rows(identity.get("expected_symbols")).stream()
                .filter(row->symbolName.equals(row.get("name"))&&exactImportSignature.equals(row.get("signature_or_type"))).toList();
        if(matching.size()!=1)throw invalid("Foreign expected symbol/version/signature absent or ambiguous");
        Map<String,Object> expected=matching.get(0);
        Object conversion=optional(expected.get("abi_conversion_ref"));if(conversion==null)throw invalid("Native call lacks declared ABI conversion plan");
        Type token=operand(function,node,2),capability=operand(function,node,3);
        if(token.kind()!=TypeKind.EFFECT_TOKEN||capability.kind()!=TypeKind.CAPABILITY_HANDLE||!"FOREIGN".equals(capability.field("kind_id")))
            throw invalid("Foreign call requires exact input effect token and FOREIGN capability");
        return new Request(graph,function,node,imported,dependency,signature,signatureRef(signature,checkpoint),abi,expected,target,Json.object(conversion),token,capability);
    }
    private static Type operand(Function function,Node node,int slot){
        String id=R8TypedCore.text(R8TypedCore.record(node.operands().get(slot)),"id");ValueDef value=function.value(id);
        if(value==null)throw invalid("Foreign operation operand lacks exact SSA definition");return value.type();
    }
    Verified resolve(Request request){
        checkpoint.check();if(authority==null)throw unavailable("Actual authorized foreign registration and native declaration resolver unavailable");
        Actual actual=authority.resolve(request);if(actual==null||actual.admissionEvidence().isEmpty())throw unavailable("Actual native boundary admission observation unavailable");
        LinkedHashSet<ContentRef> evidence=new LinkedHashSet<>();for(ContentRef item:actual.admissionEvidence())addPresent(evidence,item);
        addPresent(evidence,actual.nativeDeclaration());addPresent(evidence,actual.dependencyArtifact());store.verifyPresent(actual.binding());
        Map<String,Object> binding=store.readJson(actual.binding());R8Schema.ofAsset(SCHEMA).validate("ForeignBinding",binding);
        exact(request.graph().moduleId(),binding.get("module_id"),"Foreign binding module differs");
        exact(request.imported().id(),binding.get("foreign_import_id"),"Foreign binding import differs");
        exact(request.dependency().id(),binding.get("dependency_id"),"Foreign binding dependency differs");
        exact(digest(wire(R8TypedCore.record(request.dependency().syntax().field("identity"))),checkpoint),binding.get("dependency_identity_hash"),"Foreign binding dependency identity hash differs");
        exact(request.expectedSymbol().get("name"),binding.get("expected_symbol_name"),"Native expected symbol name differs");
        exact(request.expectedSymbol().get("symbol_version"),binding.get("expected_symbol_version"),"Native expected symbol version differs");
        exact(request.signature().id(),binding.get("signature_id"),"Foreign binding signature identity differs");
        exact(request.signatureRef().get("sha256"),binding.get("signature_hash"),"Foreign binding signature hash differs");
        exact(request.abiProfile(),binding.get("abi_profile_ref"),"Foreign binding ABI profile differs");
        exact(request.targetProfile(),binding.get("target_profile_ref"),"Foreign binding target profile differs");
        exact(request.conversionProfile(),binding.get("abi_conversion_ref"),"Foreign binding explicit ABI conversion differs");
        exact(actual.nativeDeclaration().sha256(),binding.get("native_declaration_hash"),"Actual native declaration hash differs");
        exact(request.effectToken().field("effect_domain"),binding.get("effect_domain_id"),"Foreign result/effect domain differs from exact input token");
        Map<String,Object> identity=wire(R8TypedCore.record(request.dependency().syntax().field("identity")));
        needContent(wire(R8TypedCore.record(request.dependency().syntax().field("content_ref"))),List.of(actual.dependencyArtifact()),"Foreign dependency content");
        for(String field:List.of("provenance_ref","dependency_lock_ref","license_ref"))
            needContent(Json.object(identity.get(field)),actual.admissionEvidence(),field);
        Map<List<String>,ContentRef> profileEvidence=new LinkedHashMap<>();collectProfiles(request,actual,binding,profileEvidence,evidence);
        collectProfiles(request,actual,identity,profileEvidence,evidence);
        List<Map<String,Object>> arguments=rows(binding.get("arguments"));
        if(arguments.size()!=request.signature().parameters().size())throw invalid("Foreign binding ordered fixed argument population differs");
        for(int i=0;i<arguments.size();i++){
            checkpoint.check();ParamSpec parameter=request.signature().parameters().get(i);Map<String,Object> item=arguments.get(i);
            exact(parameter.id(),item.get("parameter_id"),"Foreign binding parameter order differs");
            Map<String,Object> type=Json.object(item.get("binding"));exact(parameter.passMode(),type.get("pass_mode"),"Foreign binding argument transfer mode differs");
            layout(request,actual,parameter,parameter.type(),type);
        }
        Object returned=optional(binding.get("result"));Type result=request.signature().resultType();boolean absent=result==null||result.isVoid();
        if(absent!=(returned==null))throw invalid("Foreign binding result presence differs from signature");
        if(!absent)layout(request,actual,null,result,Json.object(returned));
        RecordValue variadic=R8TypedCore.record(request.signature().syntax().field("variadic_policy"));
        if("FIXED".equals(R8TypedCore.text(variadic,"kind"))!=(optional(binding.get("variadic_binding_plan"))==null))
            throw invalid("Foreign binding variadic plan presence differs");
        Object partial=optional(binding.get("partial_type_id"));
        if(partial!=null){
            Type type=request.graph().type(Json.text(partial));if(type==null||type.isVoid())throw invalid("Foreign partial result has no exact declared nonvoid type");
        }
        bridge(request,binding);
        authority.verifyBoundary(request,actual,binding);
        return new Verified(request,actual,binding,List.copyOf(evidence));
    }
    private void layout(Request request,Actual actual,ParamSpec parameter,Type logical,Map<String,Object> binding){
        exact(logical.id(),binding.get("logical_type_id"),"Native layout binding logical TypeId differs");
        authority.verifyTypeLayout(request,actual,parameter,logical,binding);
    }
    private void addPresent(Set<ContentRef> evidence,ContentRef item){
        if(item==null||!item.present())throw unavailable("Actual required native binding evidence unavailable");
        store.verifyPresent(item);evidence.add(item);
    }
    private static void needContent(Map<String,Object> expected,List<ContentRef> actual,String role){
        if(actual.stream().noneMatch(ref->ref.present()&&ref.sha256().equals(expected.get("sha256"))&&
                Long.toString(ref.sizeBytes()).equals(expected.get("size_bytes"))&&ref.mediaType().equals(expected.get("media_type"))))
            throw unavailable("Actual "+role+" bytes differ or are unavailable");
    }
    static void verifyEvidenceParents(Map<String,Object> binding,List<ContentRef> parents){
        Set<String> required=new LinkedHashSet<>();required.add(Json.text(binding.get("native_declaration_hash")));
        profileDigests(binding,required);
        Set<String> actual=new LinkedHashSet<>();for(ContentRef parent:parents)if(parent.present())actual.add(parent.sha256());
        if(!actual.containsAll(required))throw new AicException("E_ARTIFACT_CONFLICT","Foreign binding lacks exact native declaration or resolved profile occurrence");
    }
    private static void profileDigests(Object value,Set<String> digests){
        if(value instanceof Map<?,?>){
            Map<String,Object> map=Json.object(value);
            if(map.keySet().equals(Set.of("id","version","sha256"))){digests.add(Json.text(map.get("sha256")));return;}
            for(Object child:map.values())profileDigests(child,digests);
        }else if(value instanceof List<?> list)for(Object child:list)profileDigests(child,digests);
    }
    private void collectProfiles(Request request,Actual actual,Object value,Map<List<String>,ContentRef> resolved,Set<ContentRef> evidence){
        checkpoint.check();
        if(value instanceof Map<?,?>){
            Map<String,Object> map=Json.object(value);
            if(map.keySet().equals(Set.of("id","version","sha256"))){
                List<String> key=List.of(Json.text(map.get("id")),Json.text(map.get("version")),Json.text(map.get("sha256")));
                ContentRef occurrence=resolved.get(key);
                if(occurrence==null){
                    occurrence=authority.profile(request,actual,map);addPresent(evidence,occurrence);
                    exact(key.get(2),occurrence.sha256(),"Actual native binding profile content digest differs");resolved.put(key,occurrence);
                }
                return;
            }
            for(Object child:map.values())collectProfiles(request,actual,child,resolved,evidence);
        }else if(value instanceof List<?> list)for(Object child:list)collectProfiles(request,actual,child,resolved,evidence);
    }
    private void bridge(Request request,Map<String,Object> binding){
        RecordValue policy=R8TypedCore.record(request.signature().syntax().field("unwind_policy"));
        RecordValue foreign=R8TypedCore.record(policy.field("foreign_unwind"));
        Object mapped=optional(binding.get("bridge"));
        if(R8TypedCore.text(foreign,"kind").equals("FORBID")){
            if(mapped!=null)throw invalid("Foreign unwind FORBID has an unexpected bridge");return;
        }
        if(mapped==null)throw invalid("ADOPTED_BRIDGE requires declared actual bridge");
        Map<String,Object> bridge=Json.object(mapped);exact(wire(R8TypedCore.record(foreign.field("bridge_ref"))),bridge.get("bridge_ref"),"Foreign bridge identity/profile differs");
        Type result=request.signature().resultType();
        if(result==null||result.kind()!=TypeKind.VARIANT||!result.id().equals(bridge.get("result_variant_type_id")))throw invalid("Foreign bridge result is not exact declared variant");
        String wrapperId=Json.text(bridge.get("native_wrapper_dependency_id"));Decl wrapper=request.graph().dependencies().get(wrapperId);
        if(wrapper==null)throw invalid("Foreign bridge native wrapper dependency absent");
        Map<String,Object> identity=wire(R8TypedCore.record(wrapper.syntax().field("identity")));
        if(!"NATIVE_ARTIFACT".equals(identity.get("kind")))throw invalid("Foreign bridge wrapper must be native artifact");
        List<Map<String,Object>> symbols=rows(identity.get("expected_symbols")).stream().filter(s->bridge.get("native_wrapper_symbol").equals(s.get("name"))).toList();
        if(symbols.size()!=1)throw invalid("Foreign bridge wrapper symbol absent or ambiguous");
        Map<String,Object> wrapperSignature=Json.object(symbols.get(0).get("signature_or_type"));
        if(!"FUNCTION".equals(wrapperSignature.get("kind")))throw invalid("Foreign bridge wrapper symbol not a function");
        exact(digest(wrapperSignature.get("signature"),checkpoint),bridge.get("native_wrapper_signature_hash"),"Foreign bridge wrapper signature hash differs");
        Set<String> admitted=R8TypedCore.set(foreign,"mapped_exception_types"),observedExceptions=new LinkedHashSet<>();
        Set<BigInteger> tags=new LinkedHashSet<>();int normal=0,errors=0;
        RecordValue returnError=R8TypedCore.record(policy.field("return_error"));
        for(Map<String,Object> mapping:rows(bridge.get("mapped_cases"))){
            checkpoint.check();
            BigInteger tag;try{tag=new BigInteger(Json.text(mapping.get("tag")));}catch(NumberFormatException failure){throw invalid("Invalid foreign bridge variant tag");}
            if(!tags.add(tag))throw invalid("Duplicate foreign bridge mapped tag");
            Component component=result.components().stream().filter(c->tag.equals(c.tag())).findFirst().orElseThrow(()->invalid("Foreign bridge mapping refers to undeclared variant alternative"));
            Object payload=optional(mapping.get("payload_type_id"));exact(component.typeId(),payload,"Foreign bridge mapping payload TypeId differs");
            switch(Json.text(mapping.get("cause"))){
                case "NORMAL"->normal++;
                case "RETURN_ERROR"->{errors++;if(R8TypedCore.text(returnError,"kind").equals("NONE")||!R8TypedCore.text(returnError,"payload_type").equals(payload))throw invalid("Foreign bridge maps unapproved ReturnError");}
                case "MAPPED_EXCEPTION"->{if(!(payload instanceof String type)||!admitted.contains(type)||!observedExceptions.add(type))throw invalid("Foreign bridge maps unapproved or repeated exception type");}
                default->throw invalid("Unknown foreign bridge mapped cause");
            }
        }
        if(normal!=1||errors>1||!observedExceptions.equals(admitted))throw invalid("Foreign bridge mandatory mapped cause population differs");
    }
}
