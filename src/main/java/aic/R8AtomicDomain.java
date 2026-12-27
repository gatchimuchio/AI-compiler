package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8TypedCore.*;
import java.math.BigInteger;
import java.util.*;

/** DP11 exact type/order/progress/capability route admission before any atomic access. */
final class R8AtomicDomain {
    private static final String MATRIX="DP11_FinalAtomicMatrix.jsonl",ROUTES="DP12_FinalAtomicDomainRoutes.jsonl",CONSTRUCTION="DP12_FinalAtomicMIRConstruction.jsonl";
    private static final Set<String> OPS=Set.of("atomic.load","atomic.store","atomic.exchange","atomic.cas.strong","atomic.cas.weak","atomic.fetch_add","atomic.fetch_sub","atomic.fetch_and","atomic.fetch_or","atomic.fetch_xor","atomic.fence");
    static final String MANAGED="DP12-ATOMIC-MANAGED-GATE";
    enum Order { RELAXED,ACQUIRE,RELEASE,ACQ_REL,SEQ_CST }
    enum Progress { WAIT_FREE,LOCK_FREE,BLOCKING }
    enum Requirement { REQUIRE_WAIT_FREE,REQUIRE_LOCK_FREE,ALLOW_BLOCKING }
    enum Implementation { MANAGED_HELPER,NATIVE_SEQUENCE }
    record Route(String id,String operation,R8Product.Target target,String typeId,BigInteger width,Order order,Order failureOrder,
                 String managedConstruction,String nativeConstruction,String nativeCondition,Integer carrierBits,Map<String,Object> row,ContentRef additionalProof){
        Route{row=Collections.unmodifiableMap(new LinkedHashMap<>(row));}
        boolean baseline(){return additionalProof==null;}
    }
    record Request(Graph graph,Function function,R8OpcodeValidator.BoundNode node,String operation,Type referenceType,Type type,Type tokenType,
                   R8LogicalLayout.Layout layout,BigInteger width,BigInteger alignment,Order order,Order failureOrder,Requirement requirement,
                   Implementation implementation,Progress actualProgress,Map<String,Object> capability,Map<String,Object> targetProfile,
                   Map<String,Object> typeLayoutProfile,List<String> features,String selectedPlanId){
        Request{capability=Map.copyOf(capability);targetProfile=Map.copyOf(targetProfile);typeLayoutProfile=typeLayoutProfile==null?null:Map.copyOf(typeLayoutProfile);features=List.copyOf(features);}
        boolean fence(){return operation.equals("atomic.fence");}boolean cas(){return operation.equals("atomic.cas.strong")||operation.equals("atomic.cas.weak");}
        boolean reads(){return !fence()&&!operation.equals("atomic.store");}boolean writes(){return !fence()&&!operation.equals("atomic.load");}
    }
    /** Optional independently admitted selected native carrier/barrier plan; never inferred from opcode, profile, or timing. */
    record NativeProof(String planId,String constructionId,Progress progress,String routeId,Integer physicalCarrierBits,ContentRef evidence){
        NativeProof{Objects.requireNonNull(progress);present(evidence);}
    }
    record RouteProof(String id,String operation,R8Product.Target target,String typeId,BigInteger width,Order order,Order failureOrder,
                      String managedConstruction,String nativeConstruction,String nativeCondition,Integer carrierBits,ContentRef evidence){RouteProof{present(evidence);}}
    interface Authority {
        ContentRef targetProfile(Graph graph,Map<String,Object> requested);
        ContentRef typeLayout(Graph graph,Type type,R8LogicalLayout.Layout layout,Map<String,Object> requested);
        default RouteProof additional(Request request){throw unavailable("Additional atomic representation/provenance/indivisibility capability unavailable");}
        default NativeProof nativeSequence(Request request,Route route){throw unavailable("Actual tagged-carrier or fence capability/progress/relations proof unavailable");}
    }
    static final class Binding {
        private final Request request;private final Route route;private final NativeProof nativeProof;private final ContentRef selection,matrix,routeRef,target,layout;
        private final List<ContentRef> parents;private final List<Map<String,Object>> guards;
        private Binding(Request request,Route route,NativeProof nativeProof,ContentRef selection,ContentRef matrix,ContentRef routeRef,ContentRef target,ContentRef layout,List<ContentRef> parents,List<Map<String,Object>> guards){this.request=request;this.route=route;this.nativeProof=nativeProof;this.selection=selection;this.matrix=matrix;this.routeRef=routeRef;this.target=target;this.layout=layout;this.parents=List.copyOf(parents);this.guards=List.copyOf(guards);}
        Request request(){return request;}Route route(){return route;}NativeProof nativeProof(){return nativeProof;}ContentRef selectionRef(){return selection;}ContentRef matrixRef(){return matrix;}ContentRef routeRef(){return routeRef;}ContentRef targetRef(){return target;}ContentRef layoutRef(){return layout;}List<ContentRef> parents(){return parents;}List<Map<String,Object>> guards(){return guards;}
        boolean managed(){return request.implementation()==Implementation.MANAGED_HELPER;}
    }
    private record MatrixRow(String operation,List<String> types,List<Order> orders,Map<Order,List<Order>> failures,Map<String,Object> row){}
    private static final class Registry {
        final Map<String,MatrixRow> matrices=new LinkedHashMap<>();final Map<String,Route> routes=new LinkedHashMap<>();
        Registry(){
            R8Product product=R8Product.current();for(Map<String,Object> row:product.linesAsset(MATRIX)){
                String op=Json.text(row.get("op_id"));List<String> types=Json.array(row.get("types")).stream().map(Json::text).toList();List<Order> orders=Json.array(row.get("ordering")).stream().map(v->Order.valueOf(Json.text(v))).toList();Map<Order,List<Order>> failures=new EnumMap<>(Order.class);
                if(row.get("cas_failure_by_success")!=null)for(var e:Json.object(row.get("cas_failure_by_success")).entrySet())failures.put(Order.valueOf(e.getKey()),Json.array(e.getValue()).stream().map(v->Order.valueOf(Json.text(v))).toList());
                if(matrices.putIfAbsent(op,new MatrixRow(op,types,orders,Map.copyOf(failures),row))!=null)throw defect("Duplicate frozen atomic row");
            }
            if(!matrices.keySet().equals(OPS))throw defect("Frozen atomic opcode population differs");Set<String> expected=new LinkedHashSet<>();
            for(MatrixRow row:matrices.values())for(R8Product.Target target:R8Product.Target.values()){
                List<String> types=row.operation().equals("atomic.fence")?List.of("FENCE"):row.types();int count=0;for(String type:types)for(Order order:row.orders()){
                    if(row.failures().isEmpty()){expected.add(key(row.operation(),target,type,order,null));count++;}
                    else for(Order failure:row.failures().get(order)){expected.add(key(row.operation(),target,type,order,failure));count++;}
                }
                if(count!=Integer.parseInt(row.row().get("per_target_scalar_order_cases").toString()))throw defect("Frozen atomic matrix per-target case population differs");
            }
            for(Map<String,Object> row:product.linesAsset(ROUTES)){
                String op=Json.text(row.get("op_id")),id=Json.text(row.get("id"));R8Product.Target target=R8Product.Target.from(Json.text(row.get("target")));String type=row.get("type")==null?null:Json.text(row.get("type"));BigInteger width=row.get("width_bits")==null?null:new BigInteger(row.get("width_bits").toString());Order order=Order.valueOf(Json.text(row.get("order"))),failure=row.get("failure_order")==null?null:Order.valueOf(Json.text(row.get("failure_order")));Integer carrier=row.get("native_physical_carrier_bits")==null?null:Integer.valueOf(row.get("native_physical_carrier_bits").toString());
                if(!id.equals(key(op,target,type==null?"FENCE":type,order,failure))||!Objects.equals(width,type==null?null:baselineWidth(type))||!MANAGED.equals(row.get("managed_construction")))throw defect("Frozen atomic route cell identity/width/managed construction differs");
                Route route=new Route(id,op,target,type,width,order,failure,Json.text(row.get("managed_construction")),Json.text(row.get("native_construction")),Json.text(row.get("native_condition")),carrier,row,null);if(routes.putIfAbsent(id,route)!=null)throw defect("Duplicate frozen atomic route cell");
            }
            if(expected.size()!=4417||!expected.equals(routes.keySet()))throw defect("Frozen atomic conditional route population differs");
        }
    }
    private static final class Holder {static final Registry REGISTRY=new Registry();}
    static boolean supports(String opcode){return OPS.contains(opcode);}
    private final R8EvidenceStore store;private final String prefix;private final Authority authority;private final R8Budget.Profile profile;
    private final Map<Graph,Map<List<String>,Binding>> bindings=new IdentityHashMap<>();private final Map<Graph,R8LogicalLayout.Layouts> layouts=new IdentityHashMap<>();private final Map<List<String>,ContentRef> refs=new LinkedHashMap<>();private final Set<Binding> emitted=Collections.newSetFromMap(new IdentityHashMap<>());private int next;
    R8AtomicDomain(R8EvidenceStore store,String prefix,R8Budget.Profile profile,Authority authority){this.store=Objects.requireNonNull(store);this.prefix=prefix;this.profile=Objects.requireNonNull(profile);this.authority=authority;}
    static String key(String operation,R8Product.Target target,String type,Order order,Order failure){return operation+"@"+target.id+":"+type+":"+order.name()+":"+(failure==null?"NONE":failure.name());}
    private static BigInteger baselineWidth(String id){return BigInteger.valueOf(id.equals("bool")?8:Integer.parseInt(id.substring(1)));}
    private ContentRef source(String asset,String field,String value){List<String> key=List.of(asset,field,value);ContentRef cached=refs.get(key);if(cached!=null)return cached;ContentRef ref=store.putBytes(prefix+"-atomic-source-"+refs.size(),"application/json",R8Product.current().exactRowAsset(asset,field,value));refs.put(key,ref);return ref;}
    private R8LogicalLayout.Layout layout(Graph graph,Type type,R8SymbolJson.Checkpoint checkpoint){return layouts.computeIfAbsent(graph,g->R8LogicalLayout.compute(g,null,checkpoint)).get(type.id());}
    Binding binding(Graph graph,Function function,Node node){Binding binding=bindings.getOrDefault(graph,Map.of()).get(List.of(function.id(),node.id()));if(binding==null||binding.request().node().node()!=node)throw unavailable("Actual admitted atomic route binding unavailable");return binding;}
    R8SemanticValidation.Check verify(Graph graph,Function function,R8OpcodeValidator.BoundNode bound,R8OpcodeValidator.DomainRequirement requirement,R8SymbolJson.Checkpoint checkpoint){
        if(!requirement.opId().equals(bound.node().opId())||!requirement.nodeId().equals(bound.node().id()))throw defect("Actual atomic domain requirement differs");Binding actual=bind(graph,function,bound,checkpoint);return new R8SemanticValidation.Check(emitted.add(actual)?actual.guards():List.of());
    }
    Binding bind(Graph graph,Function function,R8OpcodeValidator.BoundNode bound,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();Node node=bound.node();if(!supports(node.opId())||graph.functions().get(function.id())!=function||function.node(node.id())!=node)throw defect("Actual atomic node identity differs");Map<List<String>,Binding> bySite=bindings.computeIfAbsent(graph,g->new LinkedHashMap<>());List<String> site=List.of(function.id(),node.id());Binding previous=bySite.get(site);if(previous!=null)return previous;
        Request request=request(graph,function,bound,checkpoint);if(authority==null)throw unavailable("Actual registered atomic target/type-layout authority unavailable");
        ContentRef target=profileEvidence(request.targetProfile(),authority.targetProfile(graph,request.targetProfile()));ContentRef layoutRef=request.fence()?null:profileEvidence(request.typeLayoutProfile(),authority.typeLayout(graph,request.type(),request.layout(),request.typeLayoutProfile()));
        List<ContentRef> proofParents=new ArrayList<>();MatrixRow matrix=Holder.REGISTRY.matrices.get(request.operation());Route route=Holder.REGISTRY.routes.get(key(request.operation(),graph.target(),request.fence()?"FENCE":request.type().id(),request.order(),request.failureOrder()));
        if(route==null){if(request.fence()||matrix.types().contains(request.type().id()))throw defect("Mandatory exact atomic conditional route missing");RouteProof approved=authority.additional(request);if(approved==null)throw unavailable("Additional actual atomic representation route unavailable");validateAdditional(request,approved);proofParents.addAll(verifyAdditionalEvidence(request,approved));route=new Route(approved.id(),approved.operation(),approved.target(),approved.typeId(),approved.width(),approved.order(),approved.failureOrder(),approved.managedConstruction(),approved.nativeConstruction(),approved.nativeCondition(),approved.carrierBits(),Json.obj("id",approved.id(),"approved_profile",approved.evidence().wire()),approved.evidence());}
        NativeProof nativeProof=null;
        if(request.implementation()==Implementation.MANAGED_HELPER){
            require(request.node().node(),request.requirement()==Requirement.ALLOW_BLOCKING&&request.actualProgress()==Progress.BLOCKING,"Managed gate is explicitly BLOCKING and cannot satisfy stronger progress");require(request.node().node(),route.managedConstruction().equals(request.selectedPlanId()),"Managed atomic helper selection differs from exact adopted route");
            require(request.node().node(),R8Product.current().target(graph.target()).requiredFeatures().containsAll(request.features()),"Managed atomic reference declares unknown or nonbaseline ISA features");
        }else{
            if(!request.fence()&&route.nativeCondition().contains("NO_CURRENT_ADOPTED_TAGGED_CARRIER"))throw unavailable("No adopted exact tagged native carrier for selected logical width; no implicit blocking fallback");
            nativeProof=authority.nativeSequence(request,route);if(nativeProof==null)throw unavailable("Actual native atomic capability/relations proof unavailable");proofParents.addAll(verifyNativeEvidence(request,route,nativeProof));
            require(node,request.selectedPlanId().equals(nativeProof.planId())&&route.nativeConstruction().equals(nativeProof.constructionId())&&route.id().equals(nativeProof.routeId())&&request.actualProgress()==nativeProof.progress()&&Objects.equals(route.carrierBits(),nativeProof.physicalCarrierBits()),"Actual selected native plan does not match exact conditional route/progress/carrier");
        }
        ContentRef matrixRef=source(MATRIX,"op_id",request.operation()),routeRef=route.baseline()?source(ROUTES,"id",route.id()):route.additionalProof();ContentRef construction=source(CONSTRUCTION,"id",request.implementation()==Implementation.MANAGED_HELPER?route.managedConstruction():route.nativeConstruction());
        LinkedHashSet<ContentRef> parents=new LinkedHashSet<>(List.of(matrixRef,routeRef,construction,target));if(layoutRef!=null)parents.add(layoutRef);if(nativeProof!=null)parents.add(nativeProof.evidence());parents.addAll(proofParents);
        Map<String,Object> body=Json.obj("kind","AtomicRouteSelection","module_id",graph.moduleId(),"function_id",function.id(),"block_id",node.blockId(),"node_id",node.id(),"op_id",node.opId(),"validator_id",bound.validatorId(),"transition_id",bound.transitionId(),"target_profile",request.targetProfile(),"target_evidence",target.wire(),"type_id",request.type()==null?null:request.type().id(),"type_layout_profile",request.typeLayoutProfile(),"type_layout_evidence",layoutRef==null?null:layoutRef.wire(),"width_bits",request.width()==null?null:request.width().toString(),"alignment_bytes",request.alignment()==null?null:request.alignment().toString(),"order",request.order().name(),"failure_order",request.failureOrder()==null?null:request.failureOrder().name(),"required_progress",request.requirement().name(),"implementation",request.implementation().name(),"declared_progress",request.actualProgress().name(),"declared_capability",request.capability(),"route_id",route.id(),"matrix_ref",matrixRef.wire(),"route_ref",routeRef.wire(),"construction_ref",construction.wire(),"native_proof",nativeProof==null?null:nativeProof.evidence().wire());
        ContentRef selection=store.putBytes(prefix+"-atomic-selection-"+(next++),"application/json",Json.canonicalBytes(body,profile.cap("per_file_bytes"),Math.toIntExact(profile.cap("parse_depth")),checkpoint::check));
        List<Map<String,Object>> guards=guards(request,selection);Binding result=new Binding(request,route,nativeProof,selection,matrixRef,routeRef,target,layoutRef,List.copyOf(parents),guards);bySite.put(site,result);return result;
    }
    private Request request(Graph graph,Function function,R8OpcodeValidator.BoundNode bound,R8SymbolJson.Checkpoint checkpoint){
        Node node=bound.node();String op=node.opId();boolean fence=op.equals("atomic.fence"),cas=op.startsWith("atomic.cas.");Map<String,Object> attrs=Json.object(R8NumericDomain.wireValue(node.attributes()));Map<String,Object> cap=Json.object(attrs.get(fence?"atomic_capability_and_fallback":"atomic_capability"));
        MatrixRow matrix=Holder.REGISTRY.matrices.get(op);Order order=Order.valueOf(Json.text(attrs.get(cas?"success_order":"ordering"))),failure=cas?Order.valueOf(Json.text(attrs.get("failure_order"))):null;
        require(node,matrix.orders().contains(order)&&(!cas||matrix.failures().get(order).contains(failure)),"Exact atomic order or CAS failure order is illegal");
        Implementation impl=Implementation.valueOf(Json.text(cap.get("implementation_kind")));Progress progress=Progress.valueOf(Json.text(cap.get("actual_progress")));Requirement requirement=fence?(progress==Progress.WAIT_FREE?Requirement.REQUIRE_WAIT_FREE:progress==Progress.LOCK_FREE?Requirement.REQUIRE_LOCK_FREE:Requirement.ALLOW_BLOCKING):Requirement.valueOf(Json.text(attrs.get("fallback_policy")));
        require(node,satisfies(requirement,progress),"Declared actual progress cannot satisfy required LockFreeRequirement");Map<String,Object> target=Json.object(cap.get("target_profile_ref"));profileKey(target);require(node,target.get("id").equals(graph.target().id)&&target.get("version").equals(R8Product.current().target(graph.target()).version()),"Exact selected atomic target profile differs");
        List<String> features=Json.array(cap.get("ISA_features")).stream().map(Json::text).toList();require(node,new LinkedHashSet<>(features).size()==features.size(),"Duplicate ISA feature in atomic capability");String plan=Json.text(cap.get("lowering_or_helper_ref"));
        Type reference=null,type=null,token=null;R8LogicalLayout.Layout layout=null;BigInteger width=null,alignment=null;Map<String,Object> typeProfile=null;
        if(fence){
            require(node,cap.keySet().equals(Set.of("target_profile_ref","ordering","ISA_features","implementation_kind","lowering_or_helper_ref","actual_progress"))&&order.name().equals(cap.get("ordering")),"Exact AtomicFenceCapabilityRef order/shape differs");token=operand(function,bound,"effect");require(node,token.kind()==TypeKind.EFFECT_TOKEN&&token.equals(node.resultType()),"Fence must consume and return exact effect-token domain without location/type");
        }else{
            require(node,cap.keySet().equals(Set.of("target_profile_ref","op_id","type_layout_ref","width_bits","alignment_bytes","ISA_features","implementation_kind","lowering_or_helper_ref","actual_progress"))&&op.equals(cap.get("op_id")),"Exact AtomicCapabilityRef operation/shape differs");
            reference=operand(function,bound,"reference");String typeId=Json.text(attrs.get("type"));type=graph.type(typeId);require(node,type!=null&&!type.isVoid()&&reference.kind()==TypeKind.REFERENCE&&reference.referentTypeId().equals(typeId)&&"ATOMIC".equals(reference.field("access_mode"))&&!"SHARED_SYNC".equals(reference.field("ownership")),"Atomic access requires exact qualified ATOMIC reference to declared pointee, not share control");
            require(node,op.equals("atomic.load")||"RW".equals(reference.field("rights")),"Potential atomic write requires exact write rights");require(node,type.copyable()&&!type.linear(),"No atomic transfer of protected linear ownership");if(op.startsWith("atomic.fetch_"))require(node,type.kind()==TypeKind.INT&&matrix.types().contains(typeId),"Atomic fetch operations require exact adopted integer pointee");
            layout=layout(graph,type,checkpoint);require(node,Set.of(R8LogicalLayout.Storage.STORABLE,R8LogicalLayout.Storage.MANAGED_STORABLE).contains(layout.storage())&&layout.size().signum()>0,"Atomic location requires finite initialized representation-safe storage");width=positive(attrs.get("width"),node);alignment=positive(attrs.get("alignment"),node);
            require(node,width.equals(layout.size().multiply(BigInteger.valueOf(8)))&&alignment.and(alignment.subtract(BigInteger.ONE)).signum()==0&&alignment.compareTo(layout.alignment())>=0&&width.toString().equals(cap.get("width_bits"))&&alignment.toString().equals(cap.get("alignment_bytes")),"Atomic exact logical layout/width/alignment capability mismatch");typeProfile=Json.object(cap.get("type_layout_ref"));profileKey(typeProfile);
            if(cas){sameType(node,type,operand(function,bound,"expected"));sameType(node,type,operand(function,bound,"desired"));Type result=node.resultType();require(node,result!=null&&result.id().equals(R8ResultTypes.helperId("AtomicCASResult",List.of(type.id()))),"Exact nominal AtomicCASResult TypeId differs");}
            else if(op.equals("atomic.store")){sameType(node,type,operand(function,bound,"value"));require(node,node.resultType()==null||node.resultType().isVoid(),"Atomic store has no SSA result");}
            else {if(!op.equals("atomic.load"))sameType(node,type,operand(function,bound,"value"));sameType(node,type,node.resultType());}
        }
        return new Request(graph,function,bound,op,reference,type,token,layout,width,alignment,order,failure,requirement,impl,progress,cap,target,typeProfile,features,plan);
    }
    /** The typed adapter's proof fields must also match the independently retained record bytes. */
    private List<ContentRef> verifyAdditionalEvidence(Request r,RouteProof approved){
        store.verifyPresent(approved.evidence());Map<String,Object> actual=store.readJson(approved.evidence());
        Map<String,Object> expected=Json.obj("kind","AdditionalAtomicRouteProof","route_id",approved.id(),"op_id",r.operation(),"target_profile",r.targetProfile(),"type_id",r.type().id(),"type_layout_profile",r.typeLayoutProfile(),"width_bits",r.width().toString(),"alignment_bytes",r.alignment().toString(),"order",r.order().name(),"failure_order",r.failureOrder()==null?null:r.failureOrder().name(),"managed_construction",approved.managedConstruction(),"native_construction",approved.nativeConstruction(),"native_condition",approved.nativeCondition(),"physical_carrier_bits",approved.carrierBits()==null?null:Integer.toString(approved.carrierBits()),"implementation",r.implementation().name(),"actual_progress",r.actualProgress().name(),"required_progress",r.requirement().name(),"selected_plan_id",r.selectedPlanId());
        exactFields(r.node().node(),actual,expected);List<ContentRef> refs=new ArrayList<>();for(String field:List.of("representation_ref","provenance_ref","indivisibility_ref","progress_ref"))refs.add(actualProof(actual,field));return List.copyOf(refs);
    }
    private List<ContentRef> verifyNativeEvidence(Request r,Route route,NativeProof proof){
        store.verifyPresent(proof.evidence());Map<String,Object> actual=store.readJson(proof.evidence());Map<String,Object> expected=Json.obj("kind",r.fence()?"AtomicFencePlan":"NativeCarrierPlan","plan_id",proof.planId(),"construction_id",proof.constructionId(),"route_id",route.id(),"target_profile",r.targetProfile(),"op_id",r.operation(),"type_id",r.type()==null?null:r.type().id(),"type_layout_profile",r.typeLayoutProfile(),"width_bits",r.width()==null?null:r.width().toString(),"alignment_bytes",r.alignment()==null?null:r.alignment().toString(),"order",r.order().name(),"failure_order",r.failureOrder()==null?null:r.failureOrder().name(),"actual_progress",r.actualProgress().name(),"required_progress",r.requirement().name(),"ISA_features",r.features(),"physical_carrier_bits",proof.physicalCarrierBits()==null?null:Integer.toString(proof.physicalCarrierBits()));
        exactFields(r.node().node(),actual,expected);List<ContentRef> refs=new ArrayList<>();for(String field:List.of("selected_forms_ref","guard_ref","progress_ref","relation_ref"))refs.add(actualProof(actual,field));if(!r.fence())for(String field:List.of("carrier_geometry_ref","participant_lifetime_ref","tag_event_directory_ref"))refs.add(actualProof(actual,field));
        if(r.order()==Order.SEQ_CST||r.failureOrder()==Order.SEQ_CST)refs.add(actualProof(actual,"common_sc_ref"));return List.copyOf(refs);
    }
    private ContentRef actualProof(Map<String,Object> document,String field){Object raw=document.get(field);if(raw==null)throw unavailable("Actual atomic proof parent missing: "+field);ContentRef ref=ContentRef.read(raw);present(ref);store.verifyPresent(ref);return ref;}
    private static void exactFields(Node node,Map<String,Object> actual,Map<String,Object> expected){for(var field:expected.entrySet())require(node,actual.containsKey(field.getKey())&&Objects.equals(field.getValue(),actual.get(field.getKey())),"Actual atomic proof field differs: "+field.getKey());}
    private static void validateAdditional(Request request,RouteProof approved){
        Node node=request.node().node();require(node,approved.operation().equals(request.operation())&&approved.target()==request.graph().target()&&approved.typeId().equals(request.type().id())&&approved.width().equals(request.width())&&approved.order()==request.order()&&approved.failureOrder()==request.failureOrder(),"Additional exact nominal atomic case differs");
        String nativeId=switch(request.graph().target()){case T_LX,T_WX,T_MX->"DP12-ATOMIC-NATIVE-X86";case T_LA,T_WA,T_MA->"DP12-ATOMIC-NATIVE-A64";case T_LR->"DP12-ATOMIC-NATIVE-RV";};
        require(node,MANAGED.equals(approved.managedConstruction())&&nativeId.equals(approved.nativeConstruction()),"Additional atomic capability lacks existing indivisible selected helper/construction");
    }
    private static boolean satisfies(Requirement required,Progress actual){return switch(required){case ALLOW_BLOCKING->true;case REQUIRE_LOCK_FREE->actual!=Progress.BLOCKING;case REQUIRE_WAIT_FREE->actual==Progress.WAIT_FREE;};}
    private static Type operand(Function function,R8OpcodeValidator.BoundNode bound,String role){
        Node node=bound.node();List<Object> roles=Json.array(bound.row().get("operand_validation"));for(int i=0;i<roles.size();i++)if(role.equals(Json.object(roles.get(i)).get("role"))){var ref=R8TypedCore.record(node.operands().get(i));require(node,"VALUE".equals(R8TypedCore.text(ref,"kind")),"Exact atomic ValueRef required");ValueDef definition=function.value(R8TypedCore.text(ref,"id"));require(node,definition!=null,"Exact atomic value definition unavailable");return definition.type();}throw fault(node,"Exact atomic operand role unavailable: "+role);
    }
    private static void sameType(Node node,Type expected,Type actual){require(node,expected!=null&&actual!=null&&expected.equals(actual),"Exact atomic operand/result TypeRef differs");}
    private static BigInteger positive(Object value,Node node){String text=Json.text(value);require(node,text.matches("[1-9][0-9]*"),"Canonical positive atomic geometry required");return new BigInteger(text);}
    private static void profileKey(Map<String,Object> ref){if(!ref.keySet().equals(Set.of("id","version","sha256"))||Json.text(ref.get("id")).isBlank()||Json.text(ref.get("version")).isBlank()||!Json.text(ref.get("sha256")).matches("[0-9a-f]{64}"))throw defect("Exact atomic profile reference malformed");}
    private ContentRef profileEvidence(Map<String,Object> declared,ContentRef ref){present(ref);profileKey(declared);if(!ref.sha256().equals(declared.get("sha256")))throw defect("Actual atomic profile/layout evidence digest differs");store.verifyPresent(ref);return ref;}
    private static List<Map<String,Object>> guards(Request r,ContentRef selection){
        List<String> domains=r.fence()?List.of("EFFECT","RESOURCE","CONCURRENCY"):List.of("LIFETIME","BOUNDS","OWNERSHIP","CONCURRENCY","RESOURCE");List<Map<String,Object>> guards=new ArrayList<>();Node n=r.node().node();
        for(String domain:domains){String before=r.fence()?"BEFORE_SEMANTIC_OPERATION":"BEFORE_MANAGED_EFFECT",failure=domain.equals("RESOURCE")?"LIMIT_OR_TIMEOUT":domain.equals("EFFECT")?"BLOCKED_OR_DENIED":"TYPED_TRAP";
            guards.add(Json.obj("node",R8SemanticValidation.entity(r.graph().moduleId(),r.function().id(),n.blockId(),n.terminator()?"TERMINATOR":"INSTRUCTION",n.id()),"validator_id",r.node().validatorId(),"transition_id",r.node().transitionId(),"guard_id","G.atomic."+domain,"contract_ref",selection.wire(),"domain",domain,"precedes",before,"failure_class",failure));
        }return List.copyOf(guards);
    }
    private static void require(Node node,boolean state,String reason){if(!state)throw fault(node,reason);}
    private static R8TypedCore.Fault fault(Node node,String reason){return R8TypedCore.error("E_TYPE","ATOMIC_DOMAIN",node,node.syntax(),reason);}
    private static AicException defect(String reason){return new AicException("E_PROFILE_UNKNOWN",reason);}
    static AicException unavailable(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void present(ContentRef evidence){if(evidence==null||!evidence.present())throw unavailable("Actual atomic route evidence unavailable");}
}
