package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8TypedCore.*;
import java.util.*;

/** D10 actual approved dependency registration is the source of D09 foreign/physical-layout authority. */
final class R8ForeignAuthority implements R8ForeignBinding.Authority,R8AbiLayout.BindingAuthority {
    record Scope(String effectId,String serviceId,String executeOperationId,String resourceId){
        Scope{R8ModuleResolver.nonempty(effectId);R8ModuleResolver.nonempty(serviceId);R8ModuleResolver.nonempty(executeOperationId);}
        Map<String,Object> wire(){return Json.obj("effect_id",effectId,"service_id",serviceId,"execute_operation_id",executeOperationId,"resource_id",resourceId);}
    }
    /** Native call slot or explicitly registered logical service adapter slot; never reinterpret an AIC descriptor as native bytes. */
    record Slot(String parameterId,String logicalTypeId,String passMode,R8AbiLayout.Binding nativeBinding,
                String serviceTypeIdentity,Map<String,Object> serviceLayoutProfile,Map<String,Object> serviceConversionProfile){
        Slot{
            R8ModuleResolver.nonempty(parameterId);R8ModuleResolver.nonempty(logicalTypeId);require(Set.of("COPY","MOVE","BORROW","SHARE_SYNC").contains(passMode),"Invalid exact foreign pass mode");
            if(nativeBinding!=null){require(nativeBinding.logicalTypeId().equals(logicalTypeId)&&serviceTypeIdentity==null&&serviceLayoutProfile==null&&serviceConversionProfile==null,"Native layout slot and logical service adapter are distinct");}
            else{R8ModuleResolver.nonempty(serviceTypeIdentity);serviceLayoutProfile=Map.copyOf(serviceLayoutProfile);serviceConversionProfile=Map.copyOf(serviceConversionProfile);R8ModuleResolver.profileKey(serviceLayoutProfile);R8ModuleResolver.profileKey(serviceConversionProfile);}
        }
        Map<String,Object> wire(){return Json.obj("parameter_id",parameterId,"logical_type_id",logicalTypeId,"pass_mode",passMode,"native_declaration_ref",nativeBinding==null?null:nativeBinding.declarationRef().wire(),"native_compiler_ref",nativeBinding==null?null:nativeBinding.compilerIdentityRef().wire(),"native_conversion_ref",nativeBinding==null?null:nativeBinding.conversionRef().wire(),"service_type_identity",serviceTypeIdentity,"service_layout_profile",serviceLayoutProfile,"service_conversion_profile",serviceConversionProfile);}
    }
    record Registration(Graph graph,String importId,Map<String,Object> contractProfile,Map<String,Object> semanticProfile,ContentRef semanticEvidence,
                        Map<String,Object> compilerProfile,List<Slot> fixed,Slot result,List<Slot> extras,
                        Map<String,Object> variadicProfile,Map<String,Object> bridge,String partialTypeId,Map<String,Object> rightsProfile,
                        Map<String,Object> resourceProfile,Map<String,Object> ownershipProfile,Map<String,Object> observationProfile,
                        Map<String,Object> authorizationProfile,Scope scope){
        Registration{
            Objects.requireNonNull(graph);R8ModuleResolver.nonempty(importId);contractProfile=profile(contractProfile);semanticProfile=profile(semanticProfile);R8ModuleResolver.present(semanticEvidence);compilerProfile=profile(compilerProfile);fixed=List.copyOf(fixed);extras=List.copyOf(extras);
            variadicProfile=variadicProfile==null?null:profile(variadicProfile);bridge=bridge==null?null:Map.copyOf(bridge);rightsProfile=profile(rightsProfile);resourceProfile=profile(resourceProfile);ownershipProfile=profile(ownershipProfile);observationProfile=profile(observationProfile);authorizationProfile=profile(authorizationProfile);Objects.requireNonNull(scope);
        }
    }
    /** Layout-only explicit binding is still tied to a pinned dependency conversion contract. */
    record LayoutGrant(Graph graph,String dependencyId,Map<String,Object> contractProfile,R8AbiLayout.Binding binding){
        LayoutGrant{Objects.requireNonNull(graph);R8ModuleResolver.nonempty(dependencyId);contractProfile=profile(contractProfile);Objects.requireNonNull(binding);}
    }
    private record TypeProof(Slot slot,Map<String,Object> wire,R8AbiLayout.Plan plan){}
    private static final class Active {
        final R8ForeignBinding.Request request;final Registration registration;final R8ModuleResolver.Import selected;final Map<List<String>,ContentRef> generated=new LinkedHashMap<>();final List<TypeProof> arguments=new ArrayList<>();TypeProof result;R8ForeignBinding.Actual actual;R8AbiClassifier.Plan callPlan;
        Active(R8ForeignBinding.Request request,Registration registered,R8ModuleResolver.Import selected){this.request=request;registration=registered;this.selected=selected;}
    }
    private final R8EvidenceStore store;private final R8ModuleResolver modules;private final R8Policy.Grant grant;private final R8SymbolJson.Checkpoint checkpoint;private final String prefix;
    private final Map<Graph,Map<String,Registration>> registry=new IdentityHashMap<>();private final List<LayoutGrant> externalLayouts;private final Map<R8ForeignBinding.Request,Active> states=new IdentityHashMap<>();private final Map<Graph,Map<String,R8LogicalLayout.Layouts>> logical=new IdentityHashMap<>();private int next;
    R8ForeignAuthority(R8EvidenceStore store,R8ModuleResolver modules,List<Registration> registrations,List<LayoutGrant> externalLayouts,String prefix,R8SymbolJson.Checkpoint checkpoint){
        this.store=Objects.requireNonNull(store);this.modules=Objects.requireNonNull(modules);grant=modules.grant();this.prefix=prefix;this.checkpoint=checkpoint;this.externalLayouts=List.copyOf(externalLayouts);
        for(Registration registered:registrations)if(registry.computeIfAbsent(registered.graph(),g->new LinkedHashMap<>()).putIfAbsent(registered.importId(),registered)!=null)throw invalid("Duplicate per-import foreign boundary registration");
    }
    /** Exact independent approved ABI conversion declaration preimage. Not generated as authority from the IR. */
    static Map<String,Object> contractDocument(R8ForeignBinding.Request request,Registration r,ContentRef nativeDeclaration){
        return Json.obj("kind","ForeignBoundaryRegistration","module_id",request.graph().moduleId(),"import_id",request.imported().id(),"dependency_id",request.dependency().id(),"signature_ref",request.signatureRef(),"expected_symbol",withoutConversion(request.expectedSymbol()),"native_declaration_ref",nativeDeclaration.wire(),"target_profile",request.targetProfile(),"abi_profile",request.abiProfile(),"semantic_profile",r.semanticProfile(),"native_compiler_identity",r.compilerProfile(),"fixed",r.fixed().stream().map(Slot::wire).toList(),"result",r.result()==null?null:r.result().wire(),"extra_types",r.extras().stream().map(Slot::wire).toList(),"variadic_binding_plan",r.variadicProfile(),"bridge",r.bridge(),"partial_type_id",r.partialTypeId(),"effect_domain_id",request.effectToken().field("effect_domain"),"capability_rights_ref",r.rightsProfile(),"resource_budget_ref",r.resourceProfile(),"ownership_plan_ref",r.ownershipProfile(),"native_effect_observation_ref",r.observationProfile(),"authorization_ref",r.authorizationProfile(),"scope",r.scope().wire());
    }
    private static Map<String,Object> withoutConversion(Map<String,Object> symbol){Map<String,Object> result=new LinkedHashMap<>(symbol);result.remove("abi_conversion_ref");return Collections.unmodifiableMap(result);}
    @Override public R8ForeignBinding.Actual resolve(R8ForeignBinding.Request request){
        checkpoint.check();Active prior=states.get(request);if(prior!=null&&prior.actual!=null)return prior.actual;
        Registration registered=registry.getOrDefault(request.graph(),Map.of()).get(request.imported().id());if(registered==null)throw unavailable("Exact approved foreign ABI conversion/guard registration unavailable");
        R8ModuleResolver.Import selected=modules.resolveImport(request.graph(),request.imported());require(selected.nativeSymbol()!=null&&selected.dependency().declaration()==request.dependency(),"Actual native symbol registration differs");exact(request.expectedSymbol(),selected.expected(),"Selected native expected symbol");
        exact(request.conversionProfile(),registered.contractProfile(),"Actual pinned foreign conversion profile");ContentRef contract=modules.profile(selected.dependency(),registered.contractProfile());ContentRef nativeDeclaration=selected.nativeSymbol().declaration();
        exact(contractDocument(request,registered,nativeDeclaration),store.readJson(contract),"Approved foreign boundary registration fields");
        verifyRegistration(request,registered,selected);Active active=new Active(request,registered,selected);states.put(request,active);
        try{
            R8LogicalLayout.Layouts layouts=layouts(request,registered,active);List<Object> fixed=new ArrayList<>();
            for(int index=0;index<request.signature().parameters().size();index++){
                checkpoint.check();ParamSpec parameter=request.signature().parameters().get(index);Slot slot=registered.fixed().get(index);TypeProof proof=typeProof(active,slot,parameter.type(),layouts);active.arguments.add(proof);fixed.add(Json.obj("parameter_id",parameter.id(),"binding",proof.wire()));
            }
            Type result=request.signature().resultType();if(result!=null&&!result.isVoid())active.result=typeProof(active,registered.result(),result,layouts);
            active.callPlan=callPlan(active,layouts);
            Map<String,Object> body=Json.obj("kind","DP09_FOREIGN_BINDING","module_id",request.graph().moduleId(),"foreign_import_id",request.imported().id(),"dependency_id",request.dependency().id(),"dependency_identity_hash",R8ForeignBinding.digest(R8ForeignBinding.wire(R8TypedCore.record(request.dependency().syntax().field("identity"))),checkpoint),"expected_symbol_name",request.expectedSymbol().get("name"),"expected_symbol_version",request.expectedSymbol().get("symbol_version"),"signature_id",request.signature().id(),"signature_hash",request.signatureRef().get("sha256"),"abi_profile_ref",request.abiProfile(),"target_profile_ref",request.targetProfile(),"abi_conversion_ref",request.conversionProfile(),"native_declaration_hash",nativeDeclaration.sha256(),"native_compiler_identity",registered.compilerProfile(),"arguments",fixed,"result",option(active.result==null?null:active.result.wire()),"variadic_binding_plan",option(registered.variadicProfile()),"bridge",option(registered.bridge()),"partial_type_id",option(registered.partialTypeId()),"effect_domain_id",request.effectToken().field("effect_domain"),"capability_rights_ref",registered.rightsProfile(),"resource_budget_ref",registered.resourceProfile(),"ownership_plan_ref",registered.ownershipProfile(),"native_effect_observation_ref",registered.observationProfile(),"authorization_ref",registered.authorizationProfile());
            ContentRef binding=store.putJson(id("foreign-binding"),R8ForeignBinding.SCHEMA,"ForeignBinding",body);LinkedHashSet<ContentRef> evidence=new LinkedHashSet<>(selected.dependency().evidence());evidence.addAll(active.generated.values());evidence.add(selected.evidence());evidence.add(nativeDeclaration);evidence.add(contract);evidence.add(registered.semanticEvidence());
            active.actual=new R8ForeignBinding.Actual(binding,nativeDeclaration,selected.dependency().artifact(),List.copyOf(evidence));return active.actual;
        }catch(RuntimeException failure){states.remove(request);throw failure;}
    }
    private void verifyRegistration(R8ForeignBinding.Request request,Registration r,R8ModuleResolver.Import selected){
        R8ModuleResolver.Dependency dep=selected.dependency();exact(request.graph(),r.graph(),"Actual foreign registered graph");require(r.fixed().size()==request.signature().parameters().size(),"Exact foreign fixed slot population differs");boolean service=dep.identityKind().equals("OS_SERVICE");
        for(int i=0;i<r.fixed().size();i++){ParamSpec parameter=request.signature().parameters().get(i);Slot slot=r.fixed().get(i);exact(parameter.id(),slot.parameterId(),"Fixed native parameter order");exact(parameter.type().id(),slot.logicalTypeId(),"Fixed native logical TypeId");exact(parameter.passMode(),slot.passMode(),"Fixed native pass/borrow mode");require(service==(slot.nativeBinding()==null),"Logical service/native physical slot boundary differs");}
        Type result=request.signature().resultType();boolean absent=result==null||result.isVoid();require(absent==(r.result()==null),"Exact native result slot presence differs");if(!absent){exact(result.id(),r.result().logicalTypeId(),"Exact native result TypeId");require(service==(r.result().nativeBinding()==null),"Logical service/native result boundary differs");validatePass(result,r.result().passMode());}
        Set<String> extraTypes=new HashSet<>();for(Slot extra:r.extras()){require(extraTypes.add(extra.logicalTypeId())&&extra.nativeBinding()!=null&&!service,"Ambiguous or non-native extra argument declaration");}
        String variadic=R8TypedCore.text(R8TypedCore.record(request.signature().syntax().field("variadic_policy")),"kind");require(variadic.equals("FIXED")== (r.variadicProfile()==null),"Foreign variadic registration differs from declared policy");if(service)require(variadic.equals("FIXED")&&r.extras().isEmpty(),"Registered logical service signature cannot implicitly acquire C varargs");
        R8RequestScope.validateProfile(store,r.semanticProfile(),R8RequestScope.ProfileKind.SEMANTIC,r.semanticEvidence(),grant);exact(dep.identity().get("authorization_ref"),r.authorizationProfile(),"Foreign declaration authorization scope");exact(modules.authorization(),modules.profile(dep,r.authorizationProfile()),"Foreign authorization evidence");
        for(Map<String,Object> profile:List.of(r.compilerProfile(),r.rightsProfile(),r.resourceProfile(),r.ownershipProfile(),r.observationProfile()))modules.profile(dep,profile);if(r.variadicProfile()!=null)modules.profile(dep,r.variadicProfile());
        require(approvedForeignCapability(request.capability()),"Exact FOREIGN capability lacks registered CALL_PINNED_SYMBOL right");
        // Declaration validation only checks an already adopted scope; physical start requires EXECUTE and actual ledger separately.
        boolean declared=grant.effectPermits().stream().anyMatch(p->matches(p,r.scope()));if(!declared)throw new AicException("E_PERMISSION","Selected foreign boundary has no approved exact effect/resource scope");
        if(r.bridge()!=null){Map<String,Object> bridge=r.bridge();Decl wrapper=request.graph().dependencies().get(Json.text(bridge.get("native_wrapper_dependency_id")));require(wrapper!=null,"Exact foreign bridge wrapper dependency unavailable");R8ModuleResolver.Dependency admitted=modules.resolve(request.graph(),wrapper);require(admitted.identityKind().equals("NATIVE_ARTIFACT"),"Foreign bridge wrapper is not approved native artifact");}
    }
    private static boolean matches(R8Policy.EffectPermit permit,Scope scope){return permit.effectId().equals(scope.effectId())&&permit.serviceId().equals(scope.serviceId())&&permit.operationIds().contains(scope.executeOperationId())&&(scope.resourceId()==null?permit.resourceIds().isEmpty():permit.resourceIds().contains(scope.resourceId()));}
    private static boolean approvedForeignCapability(Type cap){
        if(cap.kind()!=TypeKind.CAPABILITY_HANDLE||!"FOREIGN".equals(cap.field("kind_id")))return false;
        for(Map<String,Object> row:R8Product.current().linesAsset("DP10_FinalCapabilityRegistry.jsonl"))if("FOREIGN".equals(row.get("kind_id")))for(Object raw:Json.array(row.get("rights_classes"))){Map<String,Object> clazz=Json.object(raw);if(cap.id().equals(Json.object(clazz.get("type_decl")).get("id")))return Json.array(clazz.get("rights")).contains("CALL_PINNED_SYMBOL");}return false;
    }
    private static void validatePass(Type type,String pass){if(pass.equals("COPY"))require(type.copyable(),"Native result COPY would duplicate protected ownership");else if(pass.equals("MOVE"))require(type.movable(),"Native result MOVE cannot transfer selected type");else require(type.kind()==TypeKind.REFERENCE||type.kind()==TypeKind.CAPABILITY_HANDLE,"Native borrowed/shared result requires exact protected reference/handle type");}
    private R8LogicalLayout.Layouts layouts(R8ForeignBinding.Request request,Registration registration,Active active){
        String key=Json.text(registration.semanticProfile().get("sha256"))+":"+Json.text(request.targetProfile().get("sha256"));Map<String,R8LogicalLayout.Layouts> byProfile=logical.computeIfAbsent(request.graph(),g->new LinkedHashMap<>());R8LogicalLayout.Layouts layouts=byProfile.get(key);
        if(layouts==null){layouts=R8LogicalLayout.compute(request.graph(),null,checkpoint);layouts.retainAll(store,registration.semanticProfile(),request.targetProfile(),grant.profile(),id("foreign-logical-layout"));byProfile.put(key,layouts);}
        for(R8LogicalLayout.Layout layout:layouts.logical())if(layout.storage()!=R8LogicalLayout.Storage.UNSIZED){ContentRef ref=layouts.reference(layout.typeId());registerGenerated(active,R8ModuleResolver.profileRef("logical-"+layout.typeId(),"1",ref),ref);}
        return layouts;
    }
    private TypeProof typeProof(Active active,Slot slot,Type type,R8LogicalLayout.Layouts layouts){
        exact(type.id(),slot.logicalTypeId(),"Exact selected native slot TypeId");R8ModuleResolver.Dependency dep=active.selected.dependency();ContentRef logicalRef=layouts.reference(type.id());Map<String,Object> logicalProfile=R8ModuleResolver.profileRef("logical-"+type.id(),"1",logicalRef);registerGenerated(active,logicalProfile,logicalRef);
        R8AbiLayout.Plan plan=null;String nativeIdentity;Map<String,Object> nativeProfile,conversion;
        if(slot.nativeBinding()!=null){
            R8AbiLayout.Binding binding=slot.nativeBinding();verifyApprovedTypeSources(dep,binding);exact(modules.profile(dep,active.registration.compilerProfile()),binding.compilerIdentityRef(),"Native declaration compiler identity");
            plan=R8AbiLayout.admit(active.request.graph(),type,layouts.get(type.id()),binding,store,this,grant.profile(),id("native-slot"),checkpoint);nativeIdentity=plan.nativeType().identity();nativeProfile=R8ModuleResolver.profileRef("native-"+nativeIdentity,"1",plan.evidence());registerGenerated(active,nativeProfile,plan.evidence());conversion=modules.approvedProfile(dep,binding.conversionRef());
        }else {
            nativeIdentity=slot.serviceTypeIdentity();nativeProfile=slot.serviceLayoutProfile();conversion=slot.serviceConversionProfile();ContentRef serviceLayout=modules.profile(dep,nativeProfile),serviceConversion=modules.profile(dep,conversion);
            Map<String,Object> observed=store.readJson(serviceLayout);exact("LogicalServiceSlotBinding",observed.get("kind"),"Actual registered logical service slot adapter");exact(active.selected.nativeSymbol().name(),observed.get("service_id"),"Actual logical service slot ServiceId");exact(active.request.signatureRef(),observed.get("signature_ref"),"Actual scoped logical service signature");exact(type.id(),observed.get("logical_type_id"),"Actual registered service slot TypeId");exact(slot.parameterId(),observed.get("parameter_id"),"Actual service slot parameter identity");exact(nativeIdentity,observed.get("native_type_identity"),"Actual standard service typed carrier identity");exact(conversion,observed.get("conversion_ref"),"Actual service conversion plan");store.verifyPresent(serviceConversion);
            Map<String,Object> producer=Json.object(Json.parse(R8Product.current().exactRowAsset("DP10_FinalServiceRegistry.jsonl","service_id",active.selected.nativeSymbol().name())));require(producer.get("service_id").equals(active.selected.nativeSymbol().name()),"Closed standard service registry selection differs");String standardId=active.selected.nativeSymbol().name()+"@"+active.request.graph().target().id;byte[] standard=R8Product.current().exactRowAsset("DP15_FinalStandardServicePlanBindings.jsonl","id",standardId);exact(standardId,observed.get("standard_plan_id"),"Exact standard service plan ID");exact(Archive.sha256(standard),observed.get("standard_plan_sha256"),"Exact adopted standard service plan source");
        }
        Map<String,Object> wire=Json.obj("logical_type_id",type.id(),"logical_layout_ref",logicalProfile,"native_type_identity",nativeIdentity,"native_layout_ref",nativeProfile,"conversion_plan_ref",conversion,"pass_mode",slot.passMode());return new TypeProof(slot,wire,plan);
    }
    private void registerGenerated(Active active,Map<String,Object> profile,ContentRef ref){List<String> key=R8ModuleResolver.profileKey(profile);ContentRef prior=active.generated.putIfAbsent(key,ref);if(prior!=null&&!prior.equals(ref))throw invalid("Foreign generated profile identity collision");}
    private R8AbiClassifier.Plan callPlan(Active active,R8LogicalLayout.Layouts layouts){
        if(active.selected.dependency().identityKind().equals("OS_SERVICE"))return null;
        List<R8AbiClassifier.Argument> arguments=new ArrayList<>();for(TypeProof proof:active.arguments)arguments.add(R8AbiClassifier.argument(proof.slot().parameterId(),proof.plan()));
        R8ForeignBinding.Request request=active.request;List<R8SymbolCodec.Value> actual=R8TypedCore.seq(request.node().operands().get(1));int fixed=request.signature().parameters().size();require(actual.size()>=fixed,"Foreign call lacks exact fixed argument population");
        String variadic=R8TypedCore.text(R8TypedCore.record(request.signature().syntax().field("variadic_policy")),"kind");
        if(actual.size()>fixed&&variadic.equals("FIXED"))throw invalid("Fixed native signature has extra call operands");
        if(actual.size()>fixed&&variadic.equals("TYPED_VARIADIC"))throw unavailable("Typed variadic native bridge requires independently admitted pack adapter; no implicit C varargs substitution");
        for(int i=fixed;i<actual.size();i++){
            checkpoint.check();String valueId=R8TypedCore.text(R8TypedCore.record(actual.get(i)),"id");ValueDef value=request.function().value(valueId);require(value!=null,"Exact foreign extra argument ValueId unavailable");Slot slot=active.registration.extras().stream().filter(s->s.logicalTypeId().equals(value.type().id())).findFirst().orElseThrow(()->unavailable("Actual approved promoted native extra TypeRef unavailable"));TypeProof proof=typeProof(active,slot,value.type(),layouts);arguments.add(R8AbiClassifier.argument("vararg-"+(i-fixed),proof.plan()));
        }
        R8AbiClassifier.Argument result=active.result==null?null:R8AbiClassifier.argument(active.result.slot().parameterId(),active.result.plan());return R8AbiClassifier.plan(request.graph().target(),arguments,result,fixed,variadic.equals("C_ABI_VARIADIC"),checkpoint);
    }
    @Override public ContentRef profile(R8ForeignBinding.Request request,R8ForeignBinding.Actual actual,Map<String,Object> expected){
        Active state=active(request,actual);ContentRef generated=state.generated.get(R8ModuleResolver.profileKey(expected));if(generated!=null){store.verifyPresent(generated);return generated;}return modules.profile(state.selected.dependency(),expected);
    }
    @Override public void verifyBoundary(R8ForeignBinding.Request request,R8ForeignBinding.Actual actual,Map<String,Object> binding){
        Active state=active(request,actual);R8ModuleResolver.Import current=modules.resolveImport(request.graph(),request.imported());require(current==state.selected,"Actual foreign import registration changed");verifyRegistration(request,state.registration,state.selected);store.verifyPresent(actual.binding());exact(store.readJson(actual.binding()),binding,"Actual retained foreign boundary record");
    }
    @Override public void verifyTypeLayout(R8ForeignBinding.Request request,R8ForeignBinding.Actual actual,ParamSpec parameter,Type logicalType,Map<String,Object> binding){
        Active state=active(request,actual);TypeProof proof=parameter==null?state.result:state.arguments.stream().filter(p->p.slot().parameterId().equals(parameter.id())).findFirst().orElse(null);require(proof!=null&&proof.slot().logicalTypeId().equals(logicalType.id()),"Actual selected native type-layout proof unavailable");exact(proof.wire(),binding,"Actual exact native type-layout projection");
        if(proof.plan()!=null){require(proof.plan().graph()==request.graph()&&proof.plan().logicalType()==logicalType,"Privately issued native layout plan graph/type differs");store.verifyPresent(proof.plan().evidence());}
        else modules.profile(state.selected.dependency(),proof.slot().serviceLayoutProfile());
    }
    private Active active(R8ForeignBinding.Request request,R8ForeignBinding.Actual actual){Active state=states.get(request);if(state==null||state.actual!=actual)throw unavailable("Actual protected foreign registration occurrence unavailable");return state;}
    /** Current native ABI allocation proof for lowering or link preparation; logical services use their separately registered standard plan. */
    R8AbiClassifier.Plan nativePlan(R8ForeignBinding.Verified verified){
        Active state=states.get(verified.request());if(state==null||state.actual==null||!state.actual.binding().equals(verified.ref()))throw unavailable("Actual verified foreign binding unavailable");if(state.callPlan==null)throw unavailable("Logical registered service uses exact ServiceTable/native service adapter instead of generic foreign classification");return state.callPlan;
    }
    /** Actual effect-start authorization is separate from declaration/compile-only admission. */
    R8Policy.EffectPermit authorizeExecution(R8ForeignBinding.Verified verified,String actualExecuteOperation){
        Active state=states.get(verified.request());if(state==null||state.actual==null||!state.actual.binding().equals(verified.ref()))throw unavailable("Actual verified foreign binding unavailable before effect start");Scope scope=state.registration.scope();exact(scope.executeOperationId(),actualExecuteOperation,"Actual foreign execution operation scope");modules.resolveImport(verified.request().graph(),verified.request().imported());return grant.requireEffect(scope.effectId(),scope.serviceId(),actualExecuteOperation,scope.resourceId());
    }
    @Override public void verify(Graph graph,Type type,R8LogicalLayout.Layout logical,R8AbiLayout.NativeType nativeType,R8AbiLayout.Binding binding){
        checkpoint.check();R8ModuleResolver.Dependency approved=null;
        for(Active state:states.values())if(state.request.graph()==graph&&registeredBinding(state.registration,binding)){approved=state.selected.dependency();break;}
        if(approved==null){for(LayoutGrant registered:externalLayouts)if(registered.graph()==graph&&registered.binding().equals(binding)){
            Decl dependency=graph.dependencies().get(registered.dependencyId());require(dependency!=null,"External layout registration lacks exact dependency declaration");R8ModuleResolver.Dependency selected=modules.resolve(graph,dependency);ContentRef contract=modules.profile(selected,registered.contractProfile());
            Map<String,Object> expected=Json.obj("kind","ExternAbiLayoutRegistration","module_id",graph.moduleId(),"logical_type_id",type.id(),"native_declaration_ref",binding.declarationRef().wire(),"compiler_identity_ref",binding.compilerIdentityRef().wire(),"conversion_ref",binding.conversionRef().wire());exact(expected,store.readJson(contract),"Approved independent external layout registration");approved=selected;break;
        }}
        if(approved==null)throw unavailable("Actual independently approved native declaration/conversion binding unavailable");verifyApprovedTypeSources(approved,binding);
        Map<String,Object> nativeSource=store.readJson(binding.declarationRef());exact("NativeAbiLayoutDeclaration",nativeSource.get("kind"),"Independent native ABI declaration observation");exact(approved.identity().get("target_profile_ref"),nativeSource.get("target_profile"),"Native declaration selected target");exact(binding.compilerIdentityRef().wire(),nativeSource.get("compiler_identity_ref"),"Native compiler observation identity");exact(nativeType.wire(),nativeSource.get("native_type"),"Observed native layout fields, offsets, bit allocation and padding");
        Map<String,Object> conversion=store.readJson(binding.conversionRef());exact("NativeTypeConversion",conversion.get("kind"),"Exact approved native conversion descriptor");exact(type.id(),conversion.get("logical_type_id"),"Native conversion logical TypeId");exact(R8ForeignBinding.wire(type.syntax()),conversion.get("logical_type"),"Native conversion exact logical type declaration");exact(nativeType.identity(),conversion.get("native_type_identity"),"Native conversion selected physical type identity");exact(mapping(binding.mapping()),conversion.get("mapping"),"Approved exact recursive native conversion mapping");
        require(logical.typeId().equals(type.id())&&logical.mode().equals("logical"),"Logical layout must remain separate from external ABI declaration");
    }
    private boolean registeredBinding(Registration registration,R8AbiLayout.Binding wanted){
        if(registration.result()!=null&&wanted.equals(registration.result().nativeBinding()))return true;return registration.fixed().stream().anyMatch(s->wanted.equals(s.nativeBinding()))||registration.extras().stream().anyMatch(s->wanted.equals(s.nativeBinding()));
    }
    private void verifyApprovedTypeSources(R8ModuleResolver.Dependency dependency,R8AbiLayout.Binding binding){
        store.verifyPresent(binding.declarationRef());store.verifyPresent(binding.compilerIdentityRef());store.verifyPresent(binding.conversionRef());modules.approvedProfile(dependency,binding.compilerIdentityRef());modules.approvedProfile(dependency,binding.conversionRef());
    }
    static Map<String,Object> mapping(R8AbiLayout.Mapping value){
        List<Object> children=new ArrayList<>();for(R8AbiLayout.FieldMap m:value.children())children.add(Json.obj("logical_id",m.logicalId(),"mapped",mapping(m.mapped())));return Json.obj("logical_type_id",value.logicalTypeId(),"native_path",value.nativePath(),"conversion",value.conversion().name(),"children",children,"boundary_contract",value.boundaryContract()==null?null:value.boundaryContract().wire());
    }
    private String id(String suffix){return prefix+"-"+(next++)+"-"+suffix;}
    private static Map<String,Object> profile(Map<String,Object> value){R8ModuleResolver.profileKey(value);return Map.copyOf(value);}
    private static Map<String,Object> option(Object value){return value==null?Json.obj("kind","NONE"):Json.obj("kind","SOME","value",value);}
    private static void exact(Object a,Object b,String reason){R8ModuleResolver.exact(a,b,reason);}
    private static void require(boolean condition,String reason){R8ModuleResolver.require(condition,reason);}
    private static AicException invalid(String reason){return R8ModuleResolver.invalid(reason);}
    private static AicException unavailable(String reason){return R8ModuleResolver.unavailable(reason);}
}
