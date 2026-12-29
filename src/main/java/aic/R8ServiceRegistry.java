package aic;

import aic.R8TypedCore.*;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Frozen D10 service and nominal capability table, shared by static and runtime consumers. */
final class R8ServiceRegistry {
    static final String ASSET="DP10_FinalServiceRegistry.jsonl",CAPABILITIES="DP10_FinalCapabilityRegistry.jsonl";
    record Capability(String typeId,String kind,String rightsClass,Set<String> rights){Capability{rights=Set.copyOf(rights);}}
    private static final class Catalog {
        final Map<String,Map<String,Object>> rows;
        final Map<String,Capability> capabilities;
        final Map<String,Map<String,Object>> families;
        final Map<String,Map<String,Object>> producerSignatures;
        final Map<String,Object> openedFile;
        Catalog(){
            R8Product product=R8Product.current();Map<String,Map<String,Object>> serviceRows=new LinkedHashMap<>();
            for(Map<String,Object> row:product.linesAsset(ASSET)){
                String id=Json.text(row.get("service_id"));
                if(serviceRows.putIfAbsent(id,Collections.unmodifiableMap(row))!=null)throw defect("Duplicate exact service registry identity "+id);
            }
            if(serviceRows.size()!=59||!"DISPATCHER".equals(serviceRows.get("service.call").get("entry_kind")))throw defect("Frozen D10 service population differs");
            rows=Collections.unmodifiableMap(serviceRows);
            Map<String,Capability> caps=new LinkedHashMap<>();
            for(Map<String,Object> row:product.linesAsset(CAPABILITIES)){
                String kind=Json.text(row.get("kind_id"));Set<String> all=strings(row.get("rights"));
                Set<String> classes=new LinkedHashSet<>();
                for(Object raw:Json.array(row.get("rights_classes"))){
                    Map<String,Object> cls=Json.object(raw);String classId=Json.text(cls.get("class_id"));Set<String> rights=strings(cls.get("rights"));
                    Map<String,Object> declaration=Json.object(cls.get("type_decl")),definition=Json.object(declaration.get("definition"));String type=Json.text(declaration.get("id"));
                    if(!classes.add(classId)||rights.isEmpty()||!all.containsAll(rights)||!"capability_handle".equals(declaration.get("kind"))||
                       !kind.equals(definition.get("kind_id"))||!classId.equals(definition.get("rights_class"))||
                       caps.putIfAbsent(type,new Capability(type,kind,classId,rights))!=null)throw defect("Frozen capability class identity/rights differ");
                }
            }
            capabilities=Collections.unmodifiableMap(caps);
            Map<String,Map<String,Object>> helpers=new LinkedHashMap<>();
            for(Map<String,Object> row:product.linesAsset("DP07_ResultTypeRegistry.jsonl"))
                if(helpers.putIfAbsent(Json.text(row.get("id")),row)!=null)throw defect("Duplicate result-family identity");
            families=Collections.unmodifiableMap(helpers);
            Map<String,Map<String,Object>> producer=new LinkedHashMap<>();
            for(Map<String,Object> row:rows.values())if("REGISTERED_GENERIC_PRODUCER".equals(row.get("entry_kind"))){
                for(Object raw:Json.array(row.get("logical_inputs"))){
                    Map<String,Object> item=Json.object(raw);if(!(item.get("signature_ref") instanceof Map<?,?>))continue;
                    String id=Json.text(Json.object(item.get("signature_ref")).get("id"));
                    if(producer.putIfAbsent(Json.text(row.get("service_id"))+"/"+id,item)!=null)throw defect("Duplicate exact registered producer signature");
                }
            }
            producerSignatures=Collections.unmodifiableMap(producer);
            List<Map<String,Object>> file=product.linesAsset("DP10_FinalOpenedFileResult.jsonl");
            if(file.size()!=1||Json.array(file.get(0).get("modes")).size()!=6)throw defect("Adopted OpenedFile mode population differs");
            openedFile=Collections.unmodifiableMap(file.get(0));
        }
    }
    private static final class Holder{static final Catalog CATALOG=new Catalog();}
    private R8ServiceRegistry(){}
    private static AicException defect(String text){return new AicException("E_PROFILE_UNKNOWN",text);}
    static Map<String,Map<String,Object>> rows(){return Holder.CATALOG.rows;}
    static Map<String,Object> row(String id){
        Map<String,Object> row=rows().get(id);if(row==null)throw new AicException("E_CAPABILITY_UNSUPPORTED","Unknown adopted ServiceId "+id);return row;
    }
    static String selected(Node node){
        String id=node.opId();
        if(id.equals("service.call")){
            id=R8TypedCore.text(R8TypedCore.record(node.operands().get(0)),"id");
            if(id.equals("service.call"))throw new AicException("E_TYPE","Generic dispatcher cannot dispatch itself");
            Map<String,Object> selected=row(id);
            if("DEDICATED_EXTERNAL_BOUNDARY".equals(selected.get("entry_kind"))||id.equals("call.foreign"))throw new AicException("E_TYPE","Pinned native boundary requires its adopted opcode");
        }
        return rows().containsKey(id)?id:null;
    }
    static boolean managedVector(Node node){
        return Set.of("vector.load","vector.store","vector.masked_load","vector.masked_store").contains(node.opId())&&
                "MANAGED".equals(R8TypedCore.text(node.attributes(),"boundary_mode"));
    }
    static Capability capability(Type type){
        if(type==null||type.kind()!=TypeKind.CAPABILITY_HANDLE)throw new AicException("E_TYPE","Exact nominal capability TypeDecl required");
        Capability actual=Holder.CATALOG.capabilities.get(type.id());
        if(actual==null||!actual.kind().equals(type.field("kind_id"))||!actual.rightsClass().equals(type.field("rights_class")))
            throw new AicException("E_TYPE","Capability TypeId or exact rights class is unregistered");
        return actual;
    }
    static Capability capabilityClass(String kind,String rightsClass){
        return Holder.CATALOG.capabilities.values().stream().filter(c->c.kind().equals(kind)&&c.rightsClass().equals(rightsClass)).findFirst()
                .orElseThrow(()->new AicException("E_TYPE","Unknown registered capability rights class"));
    }
    static Map<String,Object> producerSignature(String service,String signatureId){return Holder.CATALOG.producerSignatures.get(service+"/"+signatureId);}
    /** Exact adopted nominal handle template, using the actual typed argument identity and canonical signature bytes. */
    static Map<String,Object> producerSignature(String service,String signatureId,List<Type> arguments){
        Map<String,Object> frozen=producerSignature(service,signatureId);if(frozen!=null)return frozen;
        if(!"owner.recipient".equals(service)||arguments.size()!=1)return null;Type argument=arguments.get(0);
        String selected=switch(argument.kind()){case THREAD->"NATIVE_THREAD_HANDLE";case TASK->"MANAGED_TASK_HANDLE";default->null;};if(selected==null)return null;
        Map<String,Object> adopted=row(service);Map<String,Object> template=null,base=null;
        for(Object item:Json.array(adopted.get("logical_inputs"))){Map<String,Object> entry=Json.object(item);if(selected.equals(entry.get("case")))template=entry;else if(entry.get("signature_identity_value") instanceof List<?> list&&list.size()==6&&"APPROVED_SCOPE".equals(list.get(2)))base=entry;}
        if(template==null||base==null)throw defect("Exact owner recipient nominal signature template is unavailable");
        List<Object> identity=Json.array(template.get("signature_identity_template"));if(identity.size()!=6||!List.of("AIC.R8.ServiceSignature/1",service,selected).equals(identity.subList(0,3))||!List.of("exact "+argument.kind().wire()+" TypeRef").equals(identity.get(3))||!"SYNC".equals(identity.get(5)))throw defect("Owner recipient signature template identity differs");
        String result=Json.text(identity.get(4));List<Object> actualIdentity=List.of(identity.get(0),service,selected,List.of(argument.id()),result,identity.get(5));
        byte[] canonical=Json.canonicalBytes(actualIdentity,1_048_576);String id="r8.svc.sig."+Archive.sha256(Arrays.copyOf(canonical,canonical.length-1));if(!id.equals(signatureId))return null;
        if(!"BORROW".equals(template.get("pass_mode")))throw defect("Owner recipient handle template must be nonconsuming BORROW");
        Map<String,Object> policy=Json.object(template.get("borrow_policy"));if(!"READ".equals(policy.get("kind"))||!"CALL_ONLY".equals(policy.get("lifetime"))||!"FORBID".equals(policy.get("escape")))throw defect("Owner recipient handle template lifetime/rights differs");
        Map<String,Object> signature=new LinkedHashMap<>(Json.object(base.get("signature")));signature.put("id",id);signature.put("params",List.of(Json.obj("id","arg0","type",argument.id(),"pass_mode",template.get("pass_mode"),"borrow_policy",policy)));signature.put("result_type",Json.obj("kind","SOME","value",result));
        R8Schema.ofAsset("AIC_1_0.strict.candidate.schema.json").validate("Signature",signature);String digest=Archive.sha256(Json.canonicalBytes(signature,1_048_576));
        return Json.obj("case",selected,"signature_identity_value",actualIdentity,"signature",signature,"signature_ref",Json.obj("id",id,"version","1","sha256",digest),"identity_bytes_rule","ID hash canonical value without final LF; exact immutable signature artifact hash standalone canonical with final LF.");
    }

    static Map<String,Object> openedFile(){return Holder.CATALOG.openedFile;}
    static Set<String> strings(Object value){return Set.copyOf(Json.array(value).stream().map(Json::text).toList());}
    static String fixedResult(String expression){
        if(expression.equals("NONE")||expression.equals("void")||expression.startsWith("r8.h.")||
           Set.of("bool","bytes","string","u64","u8","i32","i64","u32","u16","i8","i16","f32","f64","u128","i128").contains(expression))return expression;
        Map<String,Object> family=Holder.CATALOG.families.get(expression);
        if(family!=null&&family.get("parameters") instanceof List<?> parameters&&parameters.isEmpty())return R8ResultTypes.helperId(expression,List.of());
        return null;
    }
    static Map<String,Object> resultParameters(Map<String,Object> row,boolean externalVector){
        Map<String,Object> rule=Json.object(row.get("result_binding"));
        if(externalVector)rule=Json.object(rule.get("EXTERNAL"));
        if(rule.get("parameters") instanceof Map<?,?>)return Json.object(rule.get("parameters"));
        if(rule.containsKey("T")&&rule.containsKey("E")&&rule.containsKey("P"))return Json.obj("T",rule.get("T"),"E",rule.get("E"),"P",rule.get("P"),"D","INPUT_EFFECT_TOKEN_DOMAIN");
        throw defect("Exact service result parameter rule unavailable");
    }
}
