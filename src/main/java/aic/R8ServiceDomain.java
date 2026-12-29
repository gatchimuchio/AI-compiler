package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8ResultTypes.BoundaryBinding;
import aic.R8ResultTypes.Context;
import aic.R8SemanticValidation.Check;
import aic.R8SemanticValidation.DomainArtifact;
import aic.R8SymbolCodec.Value;
import aic.R8TypedCore.*;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Actual registered service and effect closure binding before typed IR acceptance. */
final class R8ServiceDomain implements R8SemanticValidation.DomainVerifier,R8ResultTypes.BoundaryResolver {
    static final String SCHEMA="DP10_FinalServiceArtifacts.schema.json";
    private static final Set<String> EFFECTS=Set.of("READ","WRITE","ALLOCATE","RELEASE","NETWORK","SUBPROCESS","TIME","RANDOM","THREAD","SYNC","FOREIGN");
    record Request(Context context,String serviceId,Map<String,Object> row,List<Type> arguments,String capabilityRole,Type authorityType,Type tokenType,
                   Map<String,Object> requestedSignature){
        Request{arguments=List.copyOf(arguments);row=Collections.unmodifiableMap(new LinkedHashMap<>(row));requestedSignature=Map.copyOf(requestedSignature);}
    }
    record Actual(ContentRef binding,ContentRef signature,List<ContentRef> evidence){
        Actual{Objects.requireNonNull(binding);Objects.requireNonNull(signature);evidence=List.copyOf(evidence);}
    }
    /** Approved immutable service, profile, scope, signature and conditional-effect plan selection
     * by the protected controller. The IR metadata is only the selection request. */
    interface Authority {
        Actual resolve(Request request);
        void verify(Request request,Actual actual,Map<String,Object> binding,Map<String,Object> signature);
    }
    static final class Binding {
        private final Request request;private final Map<String,Object> document,signature;private final String t,e,p,d;
        private final Type result;private final ContentRef ref;private final List<ContentRef> parents;private final Set<String> effects;
        private Binding(Request request,Map<String,Object> document,Map<String,Object> signature,String t,String e,String p,String d,
                        Type result,ContentRef ref,List<ContentRef> parents,Set<String> effects){
            this.request=request;this.document=Map.copyOf(document);this.signature=Map.copyOf(signature);this.t=t;this.e=e;this.p=p;this.d=d;
            this.result=result;this.ref=ref;this.parents=List.copyOf(parents);this.effects=Set.copyOf(effects);
        }
        Request request(){return request;}String serviceId(){return request.serviceId();}Map<String,Object> row(){return request.row();}
        Context context(){return request.context();}List<Type> argumentTypes(){return request.arguments();}Map<String,Object> signature(){return signature;}
        Type authorityType(){return request.authorityType();}Type tokenType(){return request.tokenType();}
        String t(){return t;}String e(){return e;}String p(){return p;}String d(){return d;}Type resultType(){return result;}
        ContentRef ref(){return ref;}List<ContentRef> parents(){return parents;}Map<String,Object> document(){return document;}Set<String> effects(){return effects;}
    }
    interface ModuleAuthority {
        Check declarations(Graph graph,R8OpcodeValidator.BoundGraph bound,R8FormatCodec.Structural source,Map<String,Object> target,
                           ContentRef resource,R8Budget budget,R8SymbolJson.Checkpoint checkpoint);
    }
    private final R8EvidenceStore store;private final String prefix;private final Authority authority;private final ModuleAuthority modules;
    private final R8SemanticValidation.DomainVerifier remaining;private final R8ResultTypes.BoundaryResolver remainingResults;
    private final Map<List<String>,Binding> bindings=new LinkedHashMap<>();private final Map<String,ContentRef> contracts=new LinkedHashMap<>();
    R8ServiceDomain(R8EvidenceStore store,String prefix,Authority authority,ModuleAuthority modules,
                    R8SemanticValidation.DomainVerifier remaining,R8ResultTypes.BoundaryResolver remainingResults){
        this.store=Objects.requireNonNull(store);this.prefix=Objects.requireNonNull(prefix);this.authority=authority;this.modules=modules;
        this.remaining=remaining;this.remainingResults=remainingResults;
    }
    private static AicException invalid(String message){return new AicException("E_TYPE",message);}
    private static AicException blocked(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private static void require(boolean condition,String message){if(!condition)throw invalid(message);}
    private static void exact(Object expected,Object actual,String message){require(Objects.equals(expected,actual),message);}
    private static Type one(Context c,String role){
        List<Type> list=c.operandTypes().get(role);require(list!=null&&list.size()==1,"Expected exact service role "+role);return list.get(0);
    }
    private static String identity(Object raw){
        if(raw instanceof String id)return id;Map<String,Object> map=Json.object(raw);
        if(map.get("id") instanceof String id)return id;
        if(map.get("value")!=null)return identity(map.get("value"));
        throw invalid("Exact service metadata identity unavailable");
    }
    private static List<Map<String,Object>> rows(Object value){return Json.array(value).stream().map(Json::object).toList();}
    private static String specialRight(Map<String,Object> scope){return Json.text(scope.getOrDefault("right",scope.get("rights_class")));}
    private static boolean capabilityKind(String expected,String actual){return expected.equals(actual)||expected.equals("FILE_OR_STREAM")&&Set.of("FILE","STREAM").contains(actual);}
    private static Request request(Context c,String service){
        Node n=c.node().node();Map<String,Object> row=R8ServiceRegistry.row(service);
        Map<String,Object> scope=Json.object(row.get("required_capability_scope"));String expectedKind=Json.text(scope.get("kind"));
        boolean generic=n.opId().equals("service.call");Type token=one(c,"effect");require(token.kind()==TypeKind.EFFECT_TOKEN,"Actual service input must be exact effect token");
        String primary=null;Type capability=null;
        if(generic){primary="capability";capability=one(c,primary);}
        else for(Map<String,Object> role:rows(row.get("logical_inputs"))){
            if(!(role.get("role") instanceof String name)||name.equals("effect"))continue;
            String expression=String.valueOf(role.get("exact_type"));
            if(!expression.contains("capability_handle")&&!("DEDICATED_EXTERNAL_BOUNDARY".equals(row.get("entry_kind"))&&name.equals("cap")))continue;
            List<Type> values=c.operandTypes().getOrDefault(name,List.of());
            if(values.size()!=1||values.get(0).kind()!=TypeKind.CAPABILITY_HANDLE)continue;
            R8ServiceRegistry.Capability actual=R8ServiceRegistry.capability(values.get(0));
            if(capabilityKind(expectedKind,actual.kind())){
                if(primary!=null)throw invalid("Ambiguous primary service capability");primary=name;capability=values.get(0);
            }
        }
        if(capability==null&&!Set.of("LIVE_THREAD_OWNER","LIVE_TASK_OWNER","CURRENT_NATIVE_THREAD_DECLARATION","CURRENT_NATIVE_THREAD_TLS_REF").contains(expectedKind))
            throw invalid("Required exact capability operand unavailable");
        if(capability!=null)validateCapability(c,row,capability);
        List<Type> arguments=new ArrayList<>();
        if(generic)arguments.addAll(c.operandTypes().getOrDefault("args",List.of()));
        else for(var role:c.operandTypes().entrySet())if(!role.getKey().equals("effect")&&!role.getKey().equals(primary))arguments.addAll(role.getValue());
        Map<String,Object> signature=Map.of();Object declared=c.attributes().get("signature");
        if(declared instanceof Map<?,?> map){
            if("SOME".equals(map.get("kind")))declared=map.get("value");
            if(declared instanceof Map<?,?> profile&&profile.containsKey("sha256"))signature=Json.object(declared);
        }
        return new Request(c,service,row,arguments,primary,capability,token,signature);
    }
    private static void validateCapability(Context c,Map<String,Object> row,Type type){
        R8ServiceRegistry.Capability actual=R8ServiceRegistry.capability(type);
        Map<String,Object> scope=Json.object(row.get("required_capability_scope"));String expected=Json.text(scope.get("kind")),right=specialRight(scope);
        require(capabilityKind(expected,actual.kind()),"Actual service capability kind differs");
        if(scope.get("exact_type_ref") instanceof String exactType)require(type.id().equals(exactType),"Actual producer capability TypeId differs");
        if(right.equals("WRITE_OR_APPEND"))require(actual.rights().contains("WRITE")||actual.rights().contains("APPEND"),"Stream requires write or append right");
        else if(right.equals("WAIT_AND_ACTUAL_MUTEX_OWNER_LOCK_UNLOCK")){
            require(actual.rights().contains("WAIT"),"Condition requires WAIT right");
            List<Type> args=c.operandTypes().getOrDefault("args",List.of());
            if(c.node().node().opId().equals("service.call")&&args.isEmpty())throw invalid("Condition wait requires exact mutex argument");
            Type mutex=c.node().node().opId().equals("service.call")?args.get(0):one(c,"mutex");
            R8ServiceRegistry.Capability other=R8ServiceRegistry.capability(mutex);
            require(other.kind().equals("MUTEX")&&other.rights().containsAll(Set.of("LOCK","UNLOCK")),"Condition wait requires actual mutex lock/unlock rights");
        }else if(!right.equals("MODE_SPECIFIC_FROM_OPEN_POLICY"))require(actual.rights().contains(right),"Actual service capability lacks required "+right);
        if(Boolean.TRUE.equals(c.attributes().get("volatile"))&&scope.get("additional_right") instanceof String additional)
            require(actual.rights().contains(additional),"Volatile vector capability lacks additional exact right");
    }
    private static void exactByteReference(Type type,boolean write){
        require(type.kind()==TypeKind.REFERENCE&&"u8".equals(type.referentTypeId())&&(!write||"RW".equals(type.field("rights"))),
                "Exact typed byte range and required rights differ");
    }
    private static void validateGenericDirectInputs(Request request){
        List<Map<String,Object>> roles=rows(request.row().get("logical_inputs"));
        List<Map<String,Object>> ordinary=new ArrayList<>();boolean primary=false;
        for(Map<String,Object> role:roles){
            String name=Json.text(role.get("role")),expression=String.valueOf(role.get("exact_type"));
            if(name.equals("effect"))continue;
            if("TYPED_ID_REF".equals(role.get("source")))throw invalid("Generic service cannot supply a dedicated identity operand: "+name);
            if(!primary&&expression.contains("capability_handle")){primary=true;continue;}
            ordinary.add(role);
        }
        require(primary,"Generic service requires its actual capability role");
        List<Type> supplied=request.arguments();int cursor=0;
        for(int i=0;i<ordinary.size();i++){
            Map<String,Object> role=ordinary.get(i);String name=Json.text(role.get("role")),card=Json.text(Json.object(role.get("cardinality")).get("kind"));
            int later=0;for(int j=i+1;j<ordinary.size();j++)if("ONE".equals(Json.object(ordinary.get(j).get("cardinality")).get("kind")))later++;
            int count=card.equals("ONE")?1:supplied.size()-cursor-later;
            require(count>=0&&cursor+count<=supplied.size()&&(card.equals("ONE")||card.equals("LIST")||card.equals("OPTION")&&count<=1),"Generic direct service operand count differs: "+name);
            List<Type> values=supplied.subList(cursor,cursor+count);cursor+=count;
            validateRoleTypes(role,values);
            if(name.equals("entry")||name.equals("initializer"))require(values.size()==1&&values.get(0).kind()==TypeKind.FUNCTION_REF,"Exact function reference required for "+name);
        }
        require(cursor==supplied.size(),"Generic service has unbound direct logical arguments");
    }
    private static void validateRoleTypes(Map<String,Object> role,List<Type> values){
        String name=Json.text(role.get("role")),expression=String.valueOf(role.getOrDefault("exact_type",""));
        Object nominal=role.get("nominal_type_ref");
        if(nominal==null&&expression.startsWith("r8.h."))nominal=expression;
        if(nominal instanceof String expected)require(values.size()==1&&expected.equals(values.get(0).id()),"Exact nominal service input "+name+" differs");
        if(expression.startsWith("u64 ")||expression.equals("u64"))require(values.size()==1&&values.get(0).id().equals("u64"),"Exact u64 service input "+name);
        else if(expression.startsWith("i64 "))require(values.size()==1&&values.get(0).id().equals("i64"),"Exact i64 service input "+name);
        else if(expression.startsWith("string "))require(values.size()==1&&values.get(0).kind()==TypeKind.STRING,"Exact string service input "+name);
        else if(expression.equals("request bytes"))require(values.size()==1&&values.get(0).kind()==TypeKind.BYTES,"Exact bytes request required");
    }
    private static void validateInputs(Request request){
        Context c=request.context();String service=request.serviceId();boolean generic=c.node().node().opId().equals("service.call");
        if(!generic){
            for(Map<String,Object> role:rows(request.row().get("logical_inputs"))){
                if(!(role.get("role") instanceof String name))continue;
                validateRoleTypes(role,c.operandTypes().getOrDefault(name,List.of()));
            }
            if(Set.of("thread.spawn","task.spawn").contains(service)){
                Type entry=one(c,"entry");require(entry.kind()==TypeKind.FUNCTION_REF,"Actor entry requires exact typed function reference");
                Signature signature=c.graph().signatures().get(entry.field("signature"));
                require(signature!=null&&"DP09-PRIVATE-CALL".equals(signature.abi()),"Actor entry signature lacks exact private AIC declaration");
                R8CoreControl.validateArguments(signature,R8TypedCore.seq(c.node().node().operands().get(1)),c.function().values(),c.node().node());
            }
            if(Set.of("io.stream.read","io.stream.write","io.console.read").contains(service))
                exactByteReference(one(c,"buffer"),!service.equals("io.stream.write"));
            if(service.equals("io.console.write")){
                Type data=one(c,"data");if(data.kind()!=TypeKind.BYTES)exactByteReference(data,false);
            }
        }else{
            List<Type> args=request.arguments();
            if("DIRECT_SERVICE".equals(request.row().get("entry_kind")))validateGenericDirectInputs(request);
            switch(service){
                case "memory.allocate"->require(args.size()==2&&args.stream().allMatch(t->t.id().equals("u64")),"memory.allocate requires exact u64 size and alignment");
                case "memory.release"->{
                    require(args.size()==1,"memory.release requires one owned base reference");exactByteReference(args.get(0),true);
                    require("OWNER".equals(args.get(0).field("ownership")),"memory.release requires exact owner");
                }
                case "sync.once.create","sync.once.destroy","sync.condition.destroy","sync.semaphore.destroy","process.handle.close","thread.current"->require(args.isEmpty(),"Registered service has no ordinary arguments");
                case "file.identity.observe"->require(args.size()==1&&args.get(0).id().equals(R8ResultTypes.helperId("PathBytes",List.of())),"file.identity.observe exact PathBytes required");
                case "io.stream.read","io.stream.write","io.console.read"->{
                    require(args.size()==2&&args.get(1).id().equals("u64"),"Generic stream service extent differs");exactByteReference(args.get(0),!service.equals("io.stream.write"));
                }
                case "io.console.write"->{require(args.size()==1,"Generic console write argument differs");if(args.get(0).kind()!=TypeKind.BYTES)exactByteReference(args.get(0),false);}
                default->{/* Exact registered generic SignatureRef below resolves all remaining types. */}
            }
        }
    }
    private static void validateMetadata(Request request){
        Context c=request.context();Map<String,Object> attrs=c.attributes(),row=request.row(),metadata=Json.object(row.get("metadata"));
        if(attrs.get("service_id")!=null)exact(request.serviceId(),identity(attrs.get("service_id")),"Actual service selector differs from frozen opcode");
        if(attrs.get("capability") instanceof Map<?,?> raw&&raw.containsKey("required_rights_class")){
            Map<String,Object> cap=Json.object(raw);R8ServiceRegistry.Capability current=R8ServiceRegistry.capability(request.authorityType());
            exact(current.kind(),cap.get("kind_id"),"CapabilityKindRef kind differs");
            exact(request.serviceId(),cap.get("service_id"),"CapabilityKindRef service differs");
            R8ServiceRegistry.Capability needed=R8ServiceRegistry.capabilityClass(current.kind(),Json.text(cap.get("required_rights_class")));
            require(current.rights().containsAll(needed.rights()),"CapabilityKindRef exceeds exact operand rights");
        }
        Object budget=attrs.getOrDefault("declared_limit",attrs.get("budget_ref"));
        if(budget instanceof Map<?,?> raw){
            Map<String,Object> selected=Json.object(raw);exact(request.serviceId(),selected.get("service_id"),"ResourceBudgetRef service differs");
            if(metadata.get("resource_formula_id")!=null)exact(metadata.get("resource_formula_id"),selected.get("operation_bound_formula_ref"),"ResourceBudgetRef formula differs");
            if(metadata.get("applicable_fields") instanceof List<?> list){
                List<Object> actual=Json.array(selected.get("applicable_fields"));
                require(actual.equals(list)&&actual.size()==new LinkedHashSet<>(actual).size(),"ResourceBudgetRef ordered applicable field population differs");
            }
        }
        Object order=attrs.getOrDefault("effect_order",attrs.get("order"));
        if(order instanceof Map<?,?> raw){
            Map<String,Object> selected=Json.object(raw);exact(request.tokenType().field("effect_domain"),selected.get("effect_domain_id"),"EffectOrderRef domain differs");
            List<Map<String,Object>> roles=rows(c.node().row().get("operand_validation"));
            int tokenSlot=-1;for(int i=0;i<roles.size();i++)if("effect".equals(roles.get(i).get("role")))tokenSlot=i;
            exact(Integer.toString(tokenSlot),selected.get("linear_input_slot"),"EffectOrderRef token operand slot differs");
            if(metadata.get("token_successor_rule_id")!=null)exact(metadata.get("token_successor_rule_id"),selected.get("successor_rule"),"EffectOrderRef successor rule differs");
            if(metadata.get("sync_rule_id")!=null)exact(metadata.get("sync_rule_id"),selected.get("sync_kind"),"EffectOrderRef synchronization rule differs");
        }
    }
    private static String signatureResult(Map<String,Object> signature){
        Object type=R8ForeignBinding.optional(signature.get("result_type"));return type==null?"void":Json.text(type);
    }
    private static void validateSignature(Request request,Map<String,Object> signature,ContentRef actual){
        R8Schema.ofAsset("AIC_1_0.strict.candidate.schema.json").validate("Signature",signature);
        Map<String,Object> reference=Json.obj("id",signature.get("id"),"version","1","sha256",actual.sha256());
        if(!request.requestedSignature().isEmpty())exact(request.requestedSignature(),reference,"Actual Service SignatureRef differs");
        if("REGISTERED_GENERIC_PRODUCER".equals(request.row().get("entry_kind"))){
            Map<String,Object> frozen=R8ServiceRegistry.producerSignature(request.serviceId(),Json.text(signature.get("id")),request.arguments());
            require(frozen!=null&&reference.equals(frozen.get("signature_ref"))&&signature.equals(frozen.get("signature")),"Exact adopted producer signature differs");
        }
        if(!request.serviceId().equals("call.foreign")){
            exact("AIC.service.logical.1",signature.get("abi"),"Service signature ABI differs from exact logical dispatcher");
            exact("SERVICE_DISPATCH",signature.get("calling_convention"),"Service signature convention differs");
        }
        List<Map<String,Object>> params=rows(signature.get("params"));List<Type> arguments=request.arguments();
        require(arguments.size()>=params.size(),"Service signature omits required fixed arguments");
        for(int i=0;i<params.size();i++){
            Map<String,Object> parameter=params.get(i);Type type=arguments.get(i);
            exact(type.id(),parameter.get("type"),"Service argument nominal TypeId differs");
            String mode=Json.text(parameter.get("pass_mode"));
            if(mode.equals("COPY"))require(type.copyable(),"Service COPY would duplicate a linear value");
            if(mode.equals("MOVE"))require(type.movable(),"Service MOVE type is not movable");
        }
        Map<String,Object> variadic=Json.object(signature.get("variadic_policy"));
        int extra=arguments.size()-params.size();String kind=Json.text(variadic.get("kind"));
        if(kind.equals("FIXED"))require(extra==0,"Fixed service signature has extra arguments");
        else{
            Object max=R8ForeignBinding.optional(variadic.get("max_extra_args"));
            if(max!=null)require(new BigInteger(Json.text(max)).compareTo(BigInteger.valueOf(extra))>=0,"Service variadic argument bound exceeded");
            Set<String> allowed=R8ServiceRegistry.strings(variadic.get("extra_types"));
            for(int i=params.size();i<arguments.size();i++)require(allowed.contains(arguments.get(i).id()),"Service variadic argument TypeId is not registered");
        }
    }
    private static void verifyOpenedFile(Graph graph,String id){
        Type result=graph.type(id);require(result!=null&&result.kind()==TypeKind.VARIANT,"OpenedFile result requires exact declared variant");
        List<Map<String,Object>> modes=rows(R8ServiceRegistry.openedFile().get("modes"));List<String> argumentIds=new ArrayList<>();
        require(result.components().size()==modes.size(),"OpenedFile exact six mode alternatives required");
        for(int i=0;i<modes.size();i++){
            Map<String,Object> mode=modes.get(i);Component component=result.components().get(i);
            require(component.id().equals(mode.get("mode"))&&component.tag()!=null&&component.tag().toString().equals(mode.get("tag_value")),"OpenedFile mode tag/identity differs");
            R8ServiceRegistry.Capability file=R8ServiceRegistry.capability(graph.type(component.typeId()));
            require(file.kind().equals("FILE")&&file.rights().containsAll(R8ServiceRegistry.strings(mode.get("minimum_file_rights")))&&
                    R8ServiceRegistry.strings(mode.get("maximum_file_rights")).containsAll(file.rights()),"OpenedFile file rights class differs from actual mode");
            argumentIds.add(component.typeId());
        }
        exact(R8ResultTypes.helperId("OpenedFile",argumentIds),id,"OpenedFile nominal helper identity differs");
    }
    private static Type firstActor(Context c){
        return c.operandTypes().values().stream().flatMap(List::stream).filter(t->t.kind()==TypeKind.TASK||t.kind()==TypeKind.THREAD).findFirst()
                .orElseThrow(()->invalid("Exact task/thread owner TypeId unavailable"));
    }
    private static Type firstEntry(Context c){
        return c.operandTypes().values().stream().flatMap(List::stream).filter(t->t.kind()==TypeKind.FUNCTION_REF).findFirst()
                .orElseThrow(()->invalid("Exact actor entry TypeId unavailable"));
    }
    private static Type boundType(Context c,String name){
        Type bound=c.node().types().get(name);
        if(bound==null&&name.equals("T")){
            if(c.attributes().get("type") instanceof String id)bound=c.graph().type(id);
            if(bound==null)for(String role:List.of("p","addr","base","raw")){
                List<Type> values=c.operandTypes().getOrDefault(role,List.of());if(values.size()!=1)continue;
                Type source=values.get(0);if(source.kind()==TypeKind.REFERENCE||source.kind()==TypeKind.RAW_PTR){bound=c.graph().type(source.referentTypeId());break;}
            }
        }
        if(bound==null)throw invalid("Exact service type variable "+name+" is unresolved");return bound;
    }
    private static Type vector(Context c,String normal){
        Type result=c.node().node().opId().endsWith("load")?c.graph().type(normal):one(c,"value");
        require(result!=null&&result.kind()==TypeKind.VECTOR,"External vector exact value type required");
        Type base=one(c,"base");require(base.kind()==TypeKind.REFERENCE&&Set.of(result.id(),result.elementTypeId()).contains(base.referentTypeId()),"External vector exact base referent differs");
        BigInteger lanes=c.node().dimensions().get("L");if(lanes!=null)exact(lanes.toString(),result.field("lane_count"),"External vector lane count differs");
        return result;
    }
    private static String tlsType(Context c){
        if(c.node().node().opId().equals("tls.address")){
            String id=R8TypedCore.text(R8TypedCore.record(c.node().node().operands().get(0)),"id");Decl global=c.graph().globals().get(id);
            require(global!=null&&"TLS".equals(R8TypedCore.text(global.syntax(),"storage")),"Actual TLS declaration absent");return global.type().id();
        }
        return one(c,"reference").referentTypeId();
    }
    private static void verifyResultExpression(Request request,String expression,String actual,String normal,Map<String,Object> signature){
        Context c=request.context();String fixed=R8ServiceRegistry.fixedResult(expression);Graph graph=c.graph();
        if(fixed!=null){exact(fixed,actual,"Service fixed result TypeId differs");return;}
        Type type=graph.type(actual);
        if(expression.startsWith("OpenedFile<")){verifyOpenedFile(graph,actual);return;}
        if(expression.startsWith("capability_handle<")){
            R8ServiceRegistry.Capability capability=R8ServiceRegistry.capability(type);
            String kind=expression.substring("capability_handle<".length(),expression.indexOf(','));
            exact(kind,capability.kind(),"Service result capability kind differs");
            if(kind.equals("PROCESS"))require(capability.rights().containsAll(Set.of("WAIT","CLOSE")),"Process result lacks exact wait/close rights");
            return;
        }
        if(expression.startsWith("reference<")){
            require(type!=null&&type.kind()==TypeKind.REFERENCE,"Service result exact reference type required");
            String pointed=expression.contains("BYTE_REGION")?"u8":expression.contains("EXACT_TLS_SLOT_TYPE")?tlsType(c):boundType(c,"T").id();
            exact(pointed,type.referentTypeId(),"Service result referent differs");
            if(expression.contains("BYTE_REGION"))require("OWNER".equals(type.field("ownership"))&&"RW".equals(type.field("rights")),"Managed byte allocation result requires exact writable owner");
            return;
        }
        if(expression.equals("T")){exact(boundType(c,"T").id(),actual,"Exact bound service value type differs");return;}
        if(expression.equals("EXACT_TLS_SLOT_TYPE")){exact(tlsType(c),actual,"Exact TLS result type differs");return;}
        if(expression.equals("vector<T,L>")){
            exact(vector(c,normal).id(),actual,"External vector result type differs");return;
        }
        if(expression.equals("VectorLoadPartial<T,L>")||expression.equals("VectorStorePartial<L>")){
            Type vector=vector(c,normal);String lanes=vector.field("lane_count");
            String expected=expression.startsWith("VectorLoad")?R8ResultTypes.helperId("VectorLoadPartial",List.of(vector.elementTypeId(),lanes)):
                    R8ResultTypes.helperId("VectorStorePartial",List.of(lanes));exact(expected,actual,"Vector partial result nominal identity differs");return;
        }
        if(expression.equals("thread<SIGNATURE_RESULT>")||expression.equals("task<SIGNATURE_RESULT>")){
            Signature entry=graph.signatures().get(firstEntry(c).field("signature"));require(entry!=null,"Actor entry signature unavailable");
            TypeKind kind=expression.startsWith("thread")?TypeKind.THREAD:TypeKind.TASK;
            require(type!=null&&type.kind()==kind&&type.field("result_type").equals(entry.resultType()==null?"void":entry.resultType().id()),"Actor result handle nominal type differs");return;
        }
        if(Set.of("JoinOutcome<R>","AwaitOutcome<R>","ActorTerminalValue<R>").contains(expression)){
            String family=expression.substring(0,expression.indexOf('<'));
            exact(R8ResultTypes.helperId(family,List.of(firstActor(c).field("result_type"))),actual,"Actor outcome nominal family differs");return;
        }
        if(expression.startsWith("SIGNATURE_RESULT_OR_VOID")||expression.equals("SERVICE_SIGNATURE_RESULT_OR_VOID")){
            exact(signatureResult(signature),actual,"Service result differs from actual registered signature");return;
        }
        if(Set.of("DECLARED_PARTIAL_TYPE","SERVICE_PARTIAL_TYPE").contains(expression)){
            require(actual.equals("NONE")||type!=null&&!type.isVoid(),"Partial result must be absent or exact declared type");return;
        }
        throw new AicException("E_PROFILE_UNKNOWN","Unresolved adopted service result binding "+expression);
    }
    private Binding bind(Context context){
        String service=R8ServiceRegistry.selected(context.node().node());
        if(service==null||R8ServiceRegistry.managedVector(context.node().node()))throw invalid("No actual external service binding is required");
        List<String> key=List.of(context.function().id(),context.node().node().id());
        Binding prior=bindings.get(key);
        if(prior!=null){if(prior.context().graph()!=context.graph()||prior.context().node()!=context.node())throw invalid("Service binding belongs to another graph or original node");return prior;}
        Request request=request(context,service);validateInputs(request);validateMetadata(request);
        if(authority==null)throw blocked("Actual authorized D10 registry/profile/scope resolver unavailable");
        Actual actual=authority.resolve(request);
        if(actual==null||actual.evidence().isEmpty())throw blocked("Actual service registration and admission evidence unavailable");
        store.verifyPresent(actual.binding());store.verifyPresent(actual.signature());
        Set<ContentRef> parents=new LinkedHashSet<>(actual.evidence());parents.add(actual.signature());for(ContentRef ref:parents)store.verifyPresent(ref);
        Map<String,Object> document=store.readJson(actual.binding()),signature=store.readJson(actual.signature());
        R8Schema.ofAsset(SCHEMA).validate("ServiceBinding",document);
        exact(R8ForeignBinding.digest(signature,store::checkpointGuarded),actual.signature().sha256(),"Service signature must have exact canonical declaration bytes");
        validateSignature(request,signature,actual.signature());
        exact(service,document.get("service_id"),"Actual service binding selector differs");
        exact(context.graph().target().id,document.get("target"),"Service binding target differs");
        exact(Archive.sha256(R8Product.current().asset(R8ServiceRegistry.ASSET)),Json.object(document.get("registry")).get("sha256"),"Service binding registry digest differs");
        exact(Json.obj("id",signature.get("id"),"version","1","sha256",actual.signature().sha256()),document.get("signature"),"Service binding SignatureRef differs");
        exact(request.arguments().stream().map(Type::id).toList(),document.get("argument_type_ids"),"Service binding actual ordered arguments differ");
        String d=request.tokenType().field("effect_domain");exact(d,document.get("effect_domain"),"Service binding effect domain differs from actual input token");
        if(request.authorityType()!=null){
            R8ServiceRegistry.Capability capability=R8ServiceRegistry.capability(request.authorityType());
            exact(capability.kind(),document.get("capability_kind"),"Service binding primary capability kind differs");
            exact(capability.rightsClass(),document.get("rights_class"),"Service binding exact operand rights class differs");
        }else{
            Map<String,Object> scope=Json.object(request.row().get("required_capability_scope"));
            exact(scope.get("kind"),document.get("capability_kind"),"Special actor/TLS owner policy differs");
            exact(specialRight(scope),document.get("rights_class"),"Special owner right differs");
        }
        Map<String,Object> normal=Json.object(document.get("normal_type"));String normalKind=Json.text(normal.get("kind"));
        String t=switch(normalKind){case "KNOWN"->Json.text(normal.get("value"));case "NONE"->"void";default->throw blocked("Actual service result type unresolved");};
        String e=Json.text(document.get("error_type")),p=Json.text(document.get("partial_type"));
        exact(signatureResult(signature),t,"Actual service signature result differs from binding");
        Map<String,Object> resultRule=R8ServiceRegistry.resultParameters(request.row(),service.startsWith("vector."));
        verifyResultExpression(request,Json.text(resultRule.get("T")),t,t,signature);
        verifyResultExpression(request,Json.text(resultRule.get("E")),e,t,signature);
        verifyResultExpression(request,Json.text(resultRule.get("P")),p,t,signature);
        for(String id:List.of(t,e,p))if(!id.equals("void")&&!id.equals("NONE"))
            require(context.graph().type(id)!=null,"Actual service result component TypeId undeclared: "+id);
        String resultId=R8ResultTypes.helperId("EffectOutcome",List.of(t,e,p,d));Type result=context.graph().type(resultId);
        require(result!=null&&result.equals(context.node().node().resultType()),"Actual approved service outcome nominal TypeId differs");
        exact(resultId,document.get("result_type"),"ServiceBinding result identity differs");
        Set<String> effects=R8ServiceRegistry.strings(document.get("effect_set"));
        Set<String> base=R8ServiceRegistry.strings(Json.object(request.row().get("canonical_effect_contract")).get("admission_base"));
        require(EFFECTS.containsAll(effects)&&effects.containsAll(base)&&effects.containsAll(R8ServiceRegistry.strings(signature.get("effects"))),"Actual service effect plan omits mandatory/declared effects");
        if(context.attributes().get("effect_kind") instanceof String effect)require(effects.contains(effect),"Generic service effect kind is outside actual plan");
        authority.verify(request,actual,document,signature);
        parents.remove(actual.binding());verifyEvidenceParents(document,List.copyOf(parents));
        Binding resultBinding=new Binding(request,document,signature,t,e,p,d,result,actual.binding(),List.copyOf(parents),effects);
        bindings.put(key,resultBinding);return resultBinding;
    }
    static void verifyEvidenceParents(Map<String,Object> body,List<ContentRef> parents){
        Set<String> required=new LinkedHashSet<>();profileDigests(body,required);
        Set<String> actual=new LinkedHashSet<>();for(ContentRef ref:parents)if(ref.present())actual.add(ref.sha256());
        if(!actual.containsAll(required))throw new AicException("E_ARTIFACT_CONFLICT","Actual service binding lacks exact registry/signature/profile/scope evidence");
    }
    private static void profileDigests(Object value,Set<String> digests){
        if(value instanceof Map<?,?>){
            Map<String,Object> map=Json.object(value);
            if(map.keySet().equals(Set.of("id","version","sha256"))){digests.add(Json.text(map.get("sha256")));return;}
            for(Object child:map.values())profileDigests(child,digests);
        }else if(value instanceof List<?> list)for(Object child:list)profileDigests(child,digests);
    }
    static String bindingIdentity(String module,String function,String node,String service){return module+"/"+function+"/"+node+"/"+service;}
    static String verifyBindingIdentity(Graph graph,String identity,String service){
        for(Function function:graph.functions().values())for(Node node:function.nodes().values()){
            if(bindingIdentity(graph.moduleId(),function.id(),node.id(),service).equals(identity)&&service.equals(R8ServiceRegistry.selected(node))&&!R8ServiceRegistry.managedVector(node))return identity;
        }
        throw invalid("Actual service binding identity does not resolve original typed node");
    }
    Binding binding(R8SemanticValidation.Accepted accepted,String function,String node){
        Binding actual=bindings.get(List.of(function,node));
        if(actual==null||actual.context().graph()!=accepted.graph())throw blocked("Actual accepted service binding unavailable");
        return actual;
    }
    private ContentRef contract(String service){
        ContentRef ref=contracts.get(service);
        if(ref==null){
            ref=store.putBytes(prefix+"-service-contract-"+contracts.size(),"application/json",R8Product.current().exactRowAsset(R8ServiceRegistry.ASSET,"service_id",service));
            contracts.put(service,ref);
        }
        return ref;
    }
    private static Map<String,Object> guard(Context context,ContentRef contract,String kind,String failure){
        Node node=context.node().node();return Json.obj("node",R8SemanticValidation.entity(context.graph().moduleId(),context.function().id(),node.blockId(),
                node.phi()?"PHI":node.terminator()?"TERMINATOR":"INSTRUCTION",node.id()),"validator_id",context.node().validatorId(),"transition_id",context.node().transitionId(),
                "guard_id","G.service."+kind,"contract_ref",contract.wire(),"domain",kind,"precedes","BEFORE_EXTERNAL_START","failure_class",failure);
    }
    private final Set<List<String>> guardsEmitted=new LinkedHashSet<>();
    private List<Map<String,Object>> guards(Context context,Binding actual){
        if(!guardsEmitted.add(List.of(context.function().id(),context.node().node().id())))return List.of();
        ContentRef contract=contract(actual.serviceId());
        return List.of(guard(context,contract,"EFFECT","BLOCKED_OR_DENIED"),guard(context,contract,"RESOURCE","LIMIT_OR_TIMEOUT"));
    }
    @Override public Check verify(Graph graph,Function function,R8OpcodeValidator.BoundNode node,R8OpcodeValidator.DomainRequirement requirement,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();List<Map<String,Object>> guards=new ArrayList<>();String service=R8ServiceRegistry.selected(node.node());
        if(service!=null&&!R8ServiceRegistry.managedVector(node.node())){
            Context context=R8ResultTypes.context(graph,function,null,node);
            try{guards.addAll(guards(context,bind(context)));}
            catch(AicException failure){throw R8TypedCore.error(failure.code(),"SERVICE_DOMAIN",node.node(),node.node().syntax(),failure.getMessage());}
        }
        if(requirement.owners().contains("DP11")){
            if(remaining==null)throw blocked("Actual synchronization/actor static domain unavailable");
            Check other=remaining.verify(graph,function,node,requirement,checkpoint);
            if(other==null||!other.artifacts().isEmpty())throw blocked("Actual synchronization guard occurrence unavailable");
            guards.addAll(other.guards());return new Check(guards,List.of(),other.failure());
        }
        if(requirement.owners().contains("DP10")&&service==null&&!Set.of("function.declare","module.import","module.export","module.init","module.fini").contains(node.node().opId()))
            throw invalid("Unbound adopted D10 operation");
        return new Check(guards);
    }
    @Override public Check verifyConstant(Graph graph,ConstantGraph constant,R8OpcodeValidator.BoundNode node,R8OpcodeValidator.DomainRequirement requirement,R8SymbolJson.Checkpoint checkpoint){
        if(R8ServiceRegistry.selected(node.node())!=null||requirement.owners().contains("DP10"))throw R8TypedCore.error("E_TYPE","IMPURE_SERVICE_CONSTANT",node.node(),node.node().syntax(),"Service/runtime effects prohibited in pure constant DAG");
        if(remaining==null)throw blocked("Actual remaining constant-domain verifier unavailable");
        return remaining.verifyConstant(graph,constant,node,requirement,checkpoint);
    }
    @Override public Check verifyDeclarations(Graph graph,R8OpcodeValidator.BoundGraph bound,List<R8NumericDomain.Binding> numeric,
                                               R8FormatCodec.Structural candidate,Map<String,Object> target,ContentRef resource,R8Budget budget,R8SymbolJson.Checkpoint checkpoint){
        List<Map<String,Object>> guards=new ArrayList<>();List<DomainArtifact> artifacts=new ArrayList<>();
        if(modules==null)throw blocked("Actual module/dependency/lifecycle declaration resolver unavailable");
        Check module=modules.declarations(graph,bound,candidate,target,resource,budget,checkpoint);
        if(module==null)throw blocked("Actual resolved module graph unavailable");
        guards.addAll(module.guards());artifacts.addAll(module.artifacts());
        if(module.failure()!=null)return new Check(guards,artifacts,module.failure());
        if(artifacts.stream().filter(a->a.kind().equals("MODULE_GRAPH")).count()!=1)throw blocked("Actual exact resolved module graph occurrence absent");
        List<DomainArtifact> serviceArtifacts=new ArrayList<>();
        for(var function:bound.functions())for(var node:function.nodes()){
            checkpoint.check();String service=R8ServiceRegistry.selected(node.node());
            if(service==null||R8ServiceRegistry.managedVector(node.node()))continue;
            Context context=R8ResultTypes.context(graph,function.function(),null,node);Binding actual=bind(context);
            guards.addAll(guards(context,actual));
            String id=bindingIdentity(graph.moduleId(),function.function().id(),node.node().id(),service);
            serviceArtifacts.add(new DomainArtifact("SERVICE_BINDING",id,actual.ref(),actual.parents()));
        }
        serviceArtifacts.sort(java.util.Comparator.comparing(DomainArtifact::identity));artifacts.addAll(serviceArtifacts);
        if(remaining==null)throw blocked("Actual concurrency declaration verifier unavailable");
        Check other=remaining.verifyDeclarations(graph,bound,numeric,candidate,target,resource,budget,checkpoint);
        if(other==null)throw blocked("Actual remaining declaration check unavailable");
        guards.addAll(other.guards());artifacts.addAll(other.artifacts());return new Check(guards,artifacts,other.failure());
    }
    @Override public Check verifyFlow(Graph graph,R8OpcodeValidator.BoundGraph bound,R8SymbolJson.Checkpoint checkpoint){
        if(remaining==null)throw blocked("Actual concurrency flow proof unavailable");
        return remaining.verifyFlow(graph,bound,checkpoint);
    }
    @Override public Set<String> effectClosure(Graph graph,Function function,R8OpcodeValidator.BoundNode node,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();Binding actual=bindings.get(List.of(function.id(),node.node().id()));
        if(actual==null||actual.context().graph()!=graph||actual.context().node()!=node)throw blocked("Actual registered conditional effect scope unavailable");
        return actual.effects();
    }
    @Override public BoundaryBinding resolve(Context actual,String kind,Map<String,Object> rule){
        if(kind.equals("EffectOutcome")&&R8ServiceRegistry.selected(actual.node().node())!=null&&!R8ServiceRegistry.managedVector(actual.node().node())){
            Binding binding=bind(actual);return new BoundaryBinding(binding.resultType().id(),Map.of("T",binding.t(),"E",binding.e(),"P",binding.p(),"D",binding.d()),binding.ref().artifactId());
        }
        if(remainingResults==null)throw blocked("Actual remaining result boundary authority unavailable");
        return remainingResults.resolve(actual,kind,rule);
    }
}
