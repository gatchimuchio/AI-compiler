package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8MachineIR.Symbol;
import aic.R8NativeActorLowering.IdentityCurrent;
import aic.R8NativeHelperPlans.Compiled;
import aic.R8NativeHelperPlans.SlotShape;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeValueLowering.Slot;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Explicit DP09 foreign boundary; typed private transport, exact approved ABI adapter and independently observed D20 result. */
final class R8NativeForeignService {
    private static final String SERVICE="call.foreign";
    private R8NativeForeignService(){}
    static boolean supportsService(String id){return SERVICE.equals(id);}
    private static void same(Object expected,Object actual,String label){if(!Objects.equals(expected,actual))throw invalid(label+" differs");}

    static final class BoundProvider {
        final R8NativeServiceLowering.SelectedRecipe recipe;final R8ServiceDomain.Binding binding;
        final ContentRef reference;final R8ForeignBinding.Verified foreign;final R8AbiClassifier.Plan nativePlan;
        final String adapterSymbol,relocation;final ContentRef adapterPlan,argumentFrame,resultFrame;final List<Map<String,Object>> mapped;
        private BoundProvider(R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef reference,R8ForeignBinding.Verified foreign,
                              R8AbiClassifier.Plan nativePlan,String adapterSymbol,String relocation,ContentRef adapterPlan,ContentRef argumentFrame,ContentRef resultFrame,List<Map<String,Object>> mapped){
            this.recipe=recipe;this.binding=binding;this.reference=reference;this.foreign=foreign;this.nativePlan=nativePlan;this.adapterSymbol=adapterSymbol;this.relocation=relocation;
            this.adapterPlan=adapterPlan;this.argumentFrame=argumentFrame;this.resultFrame=resultFrame;this.mapped=List.copyOf(mapped);
        }
    }
    private static ContentRef present(R8EvidenceStore store,Map<String,Object> proof,String key){ContentRef ref=ContentRef.read(proof.get(key));store.verifyPresent(ref);return ref;}
    private static Object placementPiece(R8AbiClassifier.Piece piece){
        return Json.obj("param_id",piece.paramId(),"type_id",piece.typeId(),"native_layout_ref",piece.nativeLayoutRef().wire(),"byte_offset",piece.byteOffset().toString(),
            "bit_offset",piece.bitOffset().toString(),"bit_width",piece.bitWidth().toString(),"abi_class",piece.abiClass().name(),"location",piece.location().wire(),"extension",piece.extension().name());
    }
    private static Object cursor(R8AbiClassifier.Cursor c){return Json.obj("gp",Integer.toString(c.gp()),"fp",Integer.toString(c.fp()),"ordinal",Integer.toString(c.ordinal()),"stack_end",c.stackEnd().toString(),"imaginary_bytes",c.imaginaryBytes().toString(),"rv_variadic_stack",c.rvVariadicStack());}
    /** Immutable description of the actual privately issued native classification, including extensions and duplicate/hidden placements. */
    static Map<String,Object> nativePlacement(R8AbiClassifier.Plan plan){
        return Json.obj("kind","ForeignNativePlacement/2","target",plan.target().id,"abi_hash",plan.abiHash(),"fixed_count",Integer.toString(plan.fixedCount()),"variadic",plan.variadic(),
            "arguments",plan.arguments().stream().map(p->Json.obj("parameter_id",p.argument().paramId(),"type_id",p.argument().typeId(),"layout_ref",p.argument().nativeLayoutRef().wire(),"indirect",p.indirect(),"pieces",p.pieces().stream().map(R8NativeForeignService::placementPiece).toList())).toList(),
            "returns",plan.returns().stream().map(R8NativeForeignService::placementPiece).toList(),"hidden_return",plan.hiddenReturn()==null?null:placementPiece(plan.hiddenReturn()),
            "copies",plan.copies().stream().map(c->Json.obj("parameter_id",c.paramId(),"extent",c.extent().toString(),"alignment",c.alignment().toString(),"return_buffer",c.returnBuffer())).toList(),
            "stack_bytes",plan.stackBytes().toString(),"stack_alignment",plan.stackAlignment().toString(),"home_bytes",plan.homeBytes().toString(),
            "entry_stack_bias",plan.entryStackBias().toString(),"sysv_al",Integer.toString(plan.sysvAl()),"named",cursor(plan.named()),"final",cursor(plan.finalCursor()));
    }
    static BoundProvider bind(R8EvidenceStore store,R8Budget.Profile budget,R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,
                              ContentRef provider,R8ForeignBinding.Verified foreign,R8ForeignAuthority authority){
        Objects.requireNonNull(foreign,"Actual accepted DP09 foreign binding required");Objects.requireNonNull(authority,"Actual approved DP09 foreign authority required");
        if(!supportsService(recipe.serviceId())||!SERVICE.equals(binding.serviceId())||!"EXPLICIT_FOREIGN_BINDING".equals(recipe.route()))throw invalid("Exact explicit foreign binding required");
        var request=foreign.request();var context=binding.context();
        if(request.graph()!=context.graph()||request.function()!=context.function()||request.node()!=context.node().node()||request.graph().target()!=recipe.target())throw invalid("Foreign accepted binding belongs to another source occurrence");
        same(binding.t(),foreign.resultType(),"Foreign logical result");same(binding.p(),foreign.partialType(),"Foreign partial type");same(binding.d(),foreign.effectDomain(),"Foreign token domain");
        same(R8ResultTypes.helperId("ForeignError",List.of()),binding.e(),"Foreign error type");same(binding.authorityType(),request.capability(),"Foreign authority TypeId");same(binding.tokenType(),request.effectToken(),"Foreign linear token");
        store.verifyPresent(provider);store.verifyPresent(foreign.ref());store.verifyPresent(binding.ref());store.verifyPresent(recipe.recipeRef());
        same(foreign.document(),store.readJson(foreign.ref()),"Retained accepted foreign contract");
        for(ContentRef ref:foreign.evidence())store.verifyPresent(ref);R8ForeignBinding.verifyEvidenceParents(foreign.document(),foreign.evidence());
        same(Archive.sha256(R8Product.current().exactRowAsset("DP15_FinalStandardServicePlanBindingsRecipes.jsonl","service_id",SERVICE)),recipe.recipeRef().sha256(),"Exact adopted explicit foreign recipe");
        Map<String,Object> proof=store.readJson(provider);same("NativeForeignServiceProvider/1",proof.get("kind"),"Foreign native provider kind");same(recipe.target().id,proof.get("target"),"Foreign target");same(recipe.recipeRef().wire(),proof.get("recipe_ref"),"Foreign recipe ref");
        same(foreign.ref().wire(),proof.get("foreign_binding_ref"),"Actual accepted DP09 binding ref");same(binding.ref().wire(),proof.get("service_binding_ref"),"Actual D10 binding ref");
        same(request.imported().id(),proof.get("foreign_import_id"),"Registered import");same(request.signatureRef(),proof.get("signature_ref"),"Registered signature");same(request.conversionProfile(),proof.get("abi_conversion_ref"),"Exact conversion authority");same(request.abiProfile(),proof.get("abi_profile_ref"),"Target ABI");
        for(String key:List.of("guard_binding_ref","resource_admission_ref","capability_scope_ref","effect_token_plan_ref","actual_executable_binding_ref","adapter_artifact_ref","abi_move_schedule_ref","native_return_observer_ref","no_unwind_escape_ref","ownership_transfer_plan_ref","callback_plan_ref","cleanup_plan_ref","settlement_plan_ref","provider_artifact_ref"))present(store,proof,key);
        var identity=R8ForeignBinding.wire(R8TypedCore.record(request.dependency().syntax().field("identity")));
        boolean logical="OS_SERVICE".equals(identity.get("kind"));R8AbiClassifier.Plan plan=null;
        same(logical?"REGISTERED_LOGICAL_SERVICE_ADAPTER":"NATIVE_ABI_ADAPTER",proof.get("adapter_kind"),"Foreign physical/logical boundary");
        if(logical){
            ContentRef ref=present(store,proof,"logical_service_plan_ref");Map<String,Object> service=store.readJson(ref);
            same(request.expectedSymbol().get("name"),service.get("service_id"),"Exact registered logical service adapter");
            same(request.signatureRef(),service.get("signature_ref"),"Logical service adapter signature");
        }else{
            plan=authority.nativePlan(foreign);if(plan.target()!=recipe.target()||plan.arguments().size()!=binding.argumentTypes().size())throw invalid("Exact approved native classifier population differs");
            for(int i=0;i<plan.arguments().size();i++)same(binding.argumentTypes().get(i).id(),plan.arguments().get(i).argument().typeId(),"Exact native classifier ordered operand");
            ContentRef actual=present(store,proof,"native_abi_placement_ref");same(nativePlacement(plan),store.readJson(actual),"Actual selected ABI classifier and register/stack move plan");
            for(var place:plan.arguments())store.verifyPresent(place.argument().nativeLayoutRef());
            for(var piece:plan.returns())store.verifyPresent(piece.nativeLayoutRef());
            if(plan.hiddenReturn()!=null)store.verifyPresent(plan.hiddenReturn().nativeLayoutRef());
        }
        Object rawBridge=R8ForeignBinding.optional(foreign.document().get("bridge"));List<Map<String,Object>> mapped=List.of();
        if(rawBridge==null){same("FORBID",proof.get("unwind_mode"),"Forbidden foreign unwind");same(request.expectedSymbol().get("name"),proof.get("actual_native_symbol"),"Exact registered foreign symbol");same(request.dependency().id(),proof.get("actual_native_dependency_id"),"Exact registered foreign dependency");same(request.signatureRef().get("sha256"),proof.get("actual_native_signature_hash"),"Exact registered foreign signature");}
        else{
            Map<String,Object> bridge=Json.object(rawBridge);same("ADOPTED_BRIDGE",proof.get("unwind_mode"),"Exact adopted foreign exception mapping");
            same(bridge.get("bridge_ref"),proof.get("bridge_ref"),"Foreign bridge identity");same(bridge.get("native_wrapper_symbol"),proof.get("actual_native_symbol"),"Exact approved native wrapper");
            same(bridge.get("native_wrapper_dependency_id"),proof.get("actual_native_dependency_id"),"Exact approved wrapper dependency");
            same(bridge.get("native_wrapper_signature_hash"),proof.get("actual_native_signature_hash"),"Exact approved wrapper signature");
            mapped=Json.array(bridge.get("mapped_cases")).stream().map(Json::object).toList();present(store,proof,"native_exception_capture_release_ref");present(store,proof,"wrapper_native_declaration_ref");present(store,proof,"wrapper_native_abi_placement_ref");present(store,proof,"wrapper_native_move_schedule_ref");
        }
        String adapter=Json.text(proof.get("private_adapter_symbol")),relocation=Json.text(proof.get("private_adapter_relocation"));
        if(adapter.isBlank()||adapter.equals(proof.get("actual_native_symbol"))||relocation.isBlank())throw invalid("Private ABI adapter must be the exact separate registered carrier");
        ContentRef adapterPlan=present(store,proof,"adapter_plan_bytes_ref"),argumentFrame=present(store,proof,"adapter_argument_frame_ref"),resultFrame=present(store,proof,"adapter_result_frame_ref");
        return new BoundProvider(recipe,binding,provider,foreign,plan,adapter,relocation,adapterPlan,argumentFrame,resultFrame,mapped);
    }

    record Request(Environment environment,List<Slot> arguments,ValueShape capability,ValueShape token,ValueShape normal,ValueShape partial){
        Request{for(Object value:List.of(environment,capability,token))Objects.requireNonNull(value);arguments=List.copyOf(arguments);}
    }
    record Capability(Reg descriptor,Reg handle,Reg generation,Reg holder,Reg holderScope,Reg scope,Reg lifetime,Reg owner){}
    record Token(Reg descriptor,Reg domain,Reg sequence,Reg predecessor,Reg owner,Reg scope){}
    record Admission(Reg runtimeInstance,Reg run,Reg ledgerGeneration,Reg authority,Reg processScope,Reg actor,Reg generation,Reg scope,
                     Reg occurrence,Reg ordinal,Reg capabilityHandle,Reg capabilityGeneration,Reg token,Reg reservation,Reg authorization,Reg lease,Reg guard,
                     Reg symbolIdentity,Reg dependencyIdentity,Reg signatureIdentity,Reg conversionIdentity,Reg workerBinding){}
    /** Ownership/share/borrow staging and exact conversion/backing reservation are protected before any external effect. */
    record Prepared(R8NativeCallFrames.Invocation invocation,Reg planIdentity,Reg argumentTransferPlan,Reg cleanupPlan,Reg nativeStackReservation,
                    Reg conversionReservation,Reg callbackReservation,Reg resultReservation,Reg admissionProof,Reg actualEntryBinding){}
    /** Armed start intent, not evidence that the native callee executed. status 0 armed, 1 proved unstarted, other unknown. */
    record Start(Reg status,Reg lease,Reg intent,Reg observation){}
    /** Adapter return is independent from actual external effect and typed result. */
    record Receipt(Reg completion,Reg lease,Reg intent,Reg nativeStarts,Reg observedAdapterStatus,Reg observation,Reg eventSequence,Reg frameWritten,
                   Reg errorPresent,Reg errorTag,Reg continuationClosed,Reg successorToken,Reg startProof,Reg unstartedProof,Reg noEscapeProof,
                   Reg ownershipProof,Reg cleanupProof,Reg bridgeCause,List<Reg> bridgeTag,Reg mappedPayloadType,Reg exceptionCapture,Reg exceptionRelease,Reg externalEffectProof){Receipt{bridgeTag=List.copyOf(bridgeTag);}}
    record Terminal(Reg completion,Reg observation,Reg errorCode){}
    record Result(Reg completion,Reg observation,Reg errorCode,List<Reg> normal,List<Reg> partial){Result{normal=List.copyOf(normal);partial=List.copyOf(partial);}}

    interface Runtime {
        BoundProvider provider();
        Admission admit(R8WordBuilder b,Request request,IdentityCurrent current,Capability capability,Token token,Label denied,Label unknown);
        Prepared prepare(R8WordBuilder b,Request request,Admission admission,Label denied,Label unknown);
        /** Authentic current registered import/bridge, actual immutable plan pointer and protected actor/guard/ABI backing before entry. */
        void verifyEntry(R8WordBuilder b,Request request,Admission admission,Prepared prepared,Label denied,Label unknown);
        Start arm(R8WordBuilder b,Request request,Admission admission,Prepared prepared);
        /** Independently read actual D20 effect and D09 boundary observation, including native starts, ownership, typed returns, mapped capture/release and cleanup. */
        Receipt observe(R8WordBuilder b,Request request,Admission admission,Prepared prepared,Start start,R8NativeCallFrames.Staging frames,Reg adapterStatus);
        /** Exact registered transfer modes and cleanup transactions; retain observed returns and token only after actual boundary effects. */
        Terminal settle(R8WordBuilder b,Request request,Admission admission,Prepared prepared,Receipt actual,Slot actualResult);
        Terminal deniedBefore(R8WordBuilder b,Request request);
        Terminal notStarted(R8WordBuilder b,Request request,Admission admission);
        Reg unknownBefore(R8WordBuilder b,Request request);
        Reg unknown(R8WordBuilder b,Request request,Admission admission,Reg adapterDispatched,Reg actualObservation);
    }

    private static Capability capability(R8WordBuilder b,Request request,Reg directory,Label rejected,Label unknown){
        var env=request.environment();Reg id=request.capability().single(),d=valueDescriptor(b,directory,id,"capability_handle",env.index(b,request.capability().type()),rejected),p=fixedPayload(b,directory,d,"CAPABILITY_PAYLOAD",unknown);
        String h="DescriptorHeader",c="CapabilityPayload";Capability result=new Capability(id,field(b,p,c,"handle"),field(b,p,c,"generation"),field(b,d,h,"owner_actor_id"),field(b,d,h,"scope_id"),field(b,p,c,"scope"),field(b,p,c,"lifetime"),field(b,p,c,"owner_actor"));
        for(Reg value:List.of(result.handle(),result.generation(),result.holder(),result.holderScope(),result.scope(),result.lifetime(),result.owner()))nonzero(b,value,unknown);
        return result;
    }
    private static Token token(R8WordBuilder b,Request request,Reg directory,Label rejected,Label unknown){
        var env=request.environment();Reg id=request.token().single(),d=valueDescriptor(b,directory,id,"effect_token",env.index(b,request.token().type()),rejected),p=fixedPayload(b,directory,d,"EFFECT_TOKEN_PAYLOAD",unknown);
        String h="DescriptorHeader",t="EffectTokenPayload";Token actual=new Token(id,field(b,p,t,"domain"),field(b,p,t,"sequence"),field(b,p,t,"predecessor"),field(b,d,h,"owner_actor_id"),field(b,d,h,"scope_id"));
        nonzero(b,actual.domain(),unknown);equal(b,actual.owner(),env.actor(),rejected);equal(b,actual.scope(),env.scope(),rejected);return actual;
    }
    private static void checkAdmission(R8WordBuilder b,Request request,IdentityCurrent current,Capability capability,Token token,Admission actual,Label unknown){
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.processScope(),current.actorId(),current.actorGeneration(),current.actorScope(),current.occurrenceSequence(),current.admissionOrdinal(),capability.handle(),capability.generation(),token.descriptor(),current.workerAdmission());
        List<Reg> found=List.of(actual.runtimeInstance(),actual.run(),actual.ledgerGeneration(),actual.authority(),actual.processScope(),actual.actor(),actual.generation(),actual.scope(),actual.occurrence(),actual.ordinal(),actual.capabilityHandle(),actual.capabilityGeneration(),actual.token(),actual.workerBinding());
        for(int i=0;i<expected.size();i++)equal(b,expected.get(i),found.get(i),unknown);
        equal(b,actual.actor(),request.environment().actor(),unknown);equal(b,actual.scope(),request.environment().scope(),unknown);
        for(Reg reg:List.of(actual.reservation(),actual.authorization(),actual.lease(),actual.guard(),actual.symbolIdentity(),actual.dependencyIdentity(),actual.signatureIdentity(),actual.conversionIdentity()))nonzero(b,reg,unknown);
    }

    private static List<Slot> actualArguments(Request request,Compiled compiled,BoundProvider provider){
        // The source role population is independently the approved exact operand order:
        // role 1 is the explicit argument list, role 2 its linear effect token, role 3 its FOREIGN capability.
        List<Slot> result=new ArrayList<>();boolean token=false,capability=false;int index=0;
        for(SlotShape shape:compiled.args().slots()){
            if(shape.operandRole()==1){
                if(token||capability||shape.occurrence()!=index||index>=request.arguments().size())throw invalid("Foreign argument frame reorder or omitted actual operand");
                Slot slot=request.arguments().get(index++);same(shape.logical(),slot.id(),"Foreign argument source identity");
                result.add(R8NativeValueFrame.rebind(slot,shape.logical(),shape.type(),shape.pieces().stream().map(p->p.piece()).toList()));
            }else if(shape.operandRole()==2){
                if(token||capability||index!=request.arguments().size()||shape.occurrence()!=0)throw invalid("Foreign token frame source role differs");
                token=true;result.add(sourceSlot(shape,request.token()));
            }else if(shape.operandRole()==3){
                if(!token||capability||shape.occurrence()!=0)throw invalid("Foreign capability frame source role differs");
                capability=true;result.add(sourceSlot(shape,request.capability()));
            }else throw invalid("Source import identity is metadata, never an arbitrary native pointer operand");
        }
        if(index!=request.arguments().size()||!capability||!token)throw invalid("Exact foreign adapter input frame population differs");
        return List.copyOf(result);
    }
    private static Slot sourceSlot(SlotShape shape,ValueShape source){
        same(shape.type(),source.type(),"Foreign protected source type");
        if(shape.pieces().size()!=source.pieces().size())throw invalid("Foreign protected source word count differs");
        List<Reg> regs=new ArrayList<>();
        for(int i=0;i<shape.pieces().size();i++){
            var expected=shape.pieces().get(i).piece();Piece piece=source.pieces().get(i);
            if(Math.multiplyExact(expected.byteOffset(),8)!=piece.bitOffset()||expected.bitWidth()!=piece.bitWidth()||!expected.path().equals(piece.path()))throw invalid("Foreign protected source transport geometry differs");
            regs.add(piece.register());
        }
        return new Slot(shape.logical(),shape.type(),shape.pieces().stream().map(p->p.piece()).toList(),regs);
    }
    private static void checkPrepared(R8WordBuilder b,Request request,BoundProvider provider,Prepared prepared,Label unknown){
        Objects.requireNonNull(prepared);var invocation=prepared.invocation();Compiled compiled=invocation.compiled();
        same(provider.adapterPlan,compiled.planBytes(),"Actual sealed foreign adapter private plan");
        same(provider.argumentFrame,compiled.args().ref(),"Exact foreign adapter argument frame");
        same(provider.resultFrame,compiled.result().ref(),"Exact foreign adapter result frame");
        if(compiled.args().packet()!=null||compiled.result().packet()!=null||compiled.result().slots().size()!=1||compiled.result().slots().get(0).type()!=provider.binding.resultType())throw invalid("Foreign ABI adapter must use exact typed EffectOutcome carrier");
        var entry=invocation.target();
        if(!(entry.entry() instanceof Symbol symbol)||!provider.adapterSymbol.equals(symbol.symbolId())||!provider.relocation.equals(entry.relocationKind()))throw invalid("Foreign boundary must use exact admitted private adapter symbol, not a raw native address");
        for(Reg value:List.of(prepared.planIdentity(),prepared.argumentTransferPlan(),prepared.cleanupPlan(),prepared.nativeStackReservation(),prepared.conversionReservation(),prepared.callbackReservation(),prepared.resultReservation(),prepared.admissionProof(),prepared.actualEntryBinding()))nonzero(b,value,unknown);
        pointer(b,invocation.immutablePlan(),8,unknown);
    }
    private static boolean prefix(List<R8LegalIR.PathStep> path,List<String> ids){return path.size()>=ids.size()&&java.util.stream.IntStream.range(0,ids.size()).allMatch(i->path.get(i).id().equals(ids.get(i)));}
    private static Reg one(ValueShape shape,List<String> ids,String terminalKind,int width){
        List<Reg> found=shape.pieces().stream().filter(p->p.bitWidth()==width&&prefix(p.path(),ids)&&p.path().size()==ids.size()+(terminalKind==null?0:1)&&
            (terminalKind==null||p.path().get(ids.size()).kind().equals(terminalKind))).map(Piece::register).toList();
        if(found.size()!=1)throw invalid("Exact typed foreign return field geometry differs: "+ids+"/"+terminalKind);
        return found.get(0);
    }
    private static Reg tag(ValueShape shape,String... ids){return one(shape,List.of(ids),"VARIANT_TAG",8);}
    private static List<String> append(List<String> ids,String item){var result=new ArrayList<>(ids);result.add(item);return List.copyOf(result);}
    private static long baseOffset(Environment env,ValueShape root,List<String> ids){
        long offset=0;String type=root.type().id();
        for(String id:ids){var slot=env.layouts().get(type).slots().stream().filter(s->s.id().equals(id)).findFirst().orElseThrow(()->invalid("Foreign output carrier payload path absent: "+id));
            offset=Math.addExact(offset,Math.multiplyExact(slot.offset().longValueExact(),8));type=slot.typeId();}
        return offset;
    }
    private static void project(R8WordBuilder b,Environment env,ValueShape source,List<String> ids,ValueShape destination){
        if(destination==null)return;long base=baseOffset(env,source,ids);
        var selected=source.pieces().stream().filter(p->prefix(p.path(),ids)).toList();
        if(selected.size()!=destination.pieces().size())throw invalid("Foreign payload projected piece count differs");
        for(int i=0;i<selected.size();i++){Piece from=selected.get(i),to=destination.pieces().get(i);
            if(from.bitOffset()-base!=to.bitOffset()||from.bitWidth()!=to.bitWidth()||!from.path().subList(ids.size(),from.path().size()).equals(to.path()))throw invalid("Foreign return payload geometry differs");
            b.move(to.register(),from.register());}
    }
    private static void checkReceipt(R8WordBuilder b,Admission a,Start start,Reg adapterStatus,Receipt receipt,Label unknown){
        equal(b,receipt.lease(),a.lease(),unknown);equal(b,receipt.intent(),start.intent(),unknown);equal(b,receipt.observedAdapterStatus(),adapterStatus,unknown);
        nonzero(b,receipt.observation(),unknown);nonzero(b,receipt.eventSequence(),unknown);
        atMost(b,receipt.completion(),b.literal(4),unknown);atMost(b,receipt.nativeStarts(),b.literal(1),unknown);
        atMost(b,receipt.frameWritten(),b.literal(1),unknown);atMost(b,receipt.errorPresent(),b.literal(1),unknown);atMost(b,receipt.continuationClosed(),b.literal(1),unknown);
        atMost(b,receipt.errorTag(),b.literal(7),unknown);Label errorPresent=b.label("foreign-receipt-error-present");b.branchZero(eq(b,receipt.errorPresent(),b.literal(0)),errorPresent);constant(b,receipt.errorTag(),0,unknown);b.mark(errorPresent);
        Label known=b.label("foreign-effect-known");b.branchZero(eq(b,receipt.completion(),b.literal(4)),known);b.jump(unknown);b.mark(known);
        Label started=b.label("foreign-effect-started"),done=b.label("foreign-effect-receipt");
        b.branchZero(eq(b,receipt.completion(),b.literal(3)),started);
        constant(b,receipt.nativeStarts(),0,unknown);nonzero(b,receipt.unstartedProof(),unknown);constant(b,receipt.errorPresent(),1,unknown);
        b.jump(done);
        b.mark(started);constant(b,receipt.nativeStarts(),1,unknown);nonzero(b,receipt.startProof(),unknown);
        constant(b,receipt.frameWritten(),1,unknown);constant(b,adapterStatus,0,unknown);
        nonzero(b,receipt.noEscapeProof(),unknown);nonzero(b,receipt.externalEffectProof(),unknown);
        b.mark(done);nonzero(b,receipt.ownershipProof(),unknown);nonzero(b,receipt.cleanupProof(),unknown);
        Label available=b.label("foreign-continuation-available"),checked=b.label("foreign-continuation-checked");
        b.branchZero(receipt.continuationClosed(),available);constant(b,receipt.successorToken(),0,unknown);b.jump(checked);
        b.mark(available);nonzero(b,receipt.successorToken(),unknown);b.mark(checked);
    }
    private static void checkBridge(R8WordBuilder b,Request request,BoundProvider provider,Receipt receipt,ValueShape frame,Label unknown){
        if(provider.mapped.isEmpty()){
            constant(b,receipt.bridgeCause(),0,unknown);constant(b,receipt.exceptionCapture(),0,unknown);constant(b,receipt.exceptionRelease(),0,unknown);return;
        }
        if(request.normal()==null||request.normal().type().kind()!=R8TypedCore.TypeKind.VARIANT)throw invalid("Exact mapped bridge logical variant absent");
        var variant=request.normal().type();int width=request.environment().graph().type(variant.field("tag_type")).width();
        List<Piece> tags=frame.pieces().stream().filter(p->prefix(p.path(),List.of("outcome","COMPLETED"))&&p.path().size()==3&&p.path().get(2).kind().equals("VARIANT_TAG")).sorted(java.util.Comparator.comparingLong(Piece::bitOffset)).toList();
        if(tags.size()!=receipt.bridgeTag().size()||tags.stream().mapToInt(Piece::bitWidth).sum()!=width)throw invalid("Exact observed bridge tag words differ");for(int i=0;i<tags.size();i++)equal(b,tags.get(i).register(),receipt.bridgeTag().get(i),unknown);
        Label done=b.label("foreign-adopted-bridge-case");
        for(var mapped:provider.mapped){
            BigInteger bits=new BigInteger(Json.text(mapped.get("tag"))).and(BigInteger.ONE.shiftLeft(width).subtract(BigInteger.ONE));Label next=b.label("foreign-mapped-case-next");
            Reg matches=b.literal(1);int bit=0;for(Piece tagPart:tags){BigInteger mask=BigInteger.ONE.shiftLeft(tagPart.bitWidth()).subtract(BigInteger.ONE);matches=and(b,matches,eq(b,tagPart.register(),b.literal(bits.shiftRight(bit).and(mask))));bit+=tagPart.bitWidth();}b.branchZero(matches,next);
            String cause=Json.text(mapped.get("cause"));int code=switch(cause){case "NORMAL"->0;case "RETURN_ERROR"->1;case "MAPPED_EXCEPTION"->2;default->throw invalid("Foreign bridge mapped cause differs");};
            constant(b,receipt.bridgeCause(),code,unknown);Object payload=R8ForeignBinding.optional(mapped.get("payload_type_id"));
            if(payload==null)constant(b,receipt.mappedPayloadType(),0,unknown);
            else equal(b,receipt.mappedPayloadType(),request.environment().index(b,request.environment().graph().type(Json.text(payload))),unknown);
            if(code==2){nonzero(b,receipt.exceptionCapture(),unknown);nonzero(b,receipt.exceptionRelease(),unknown);}
            else{constant(b,receipt.exceptionCapture(),0,unknown);constant(b,receipt.exceptionRelease(),0,unknown);}
            b.jump(done);b.mark(next);
        }
        b.jump(unknown);b.mark(done);
    }
    private static void checkObservation(R8WordBuilder b,ValueShape frame,List<String> path,Receipt receipt,Label unknown){
        equal(b,one(frame,append(path,"event_sequence"),null,64),receipt.eventSequence(),unknown);
    }
    private static void checkFrame(R8WordBuilder b,Request request,BoundProvider provider,Receipt receipt,Slot result,Label unknown){
        ValueShape frame=result.managed();equal(b,tag(frame,"outcome"),receipt.completion(),unknown);
        equal(b,tag(frame,"continuation"),receipt.continuationClosed(),unknown);
        Label continuationChecked=b.label("foreign-carrier-continuation-checked");b.branchZero(eq(b,receipt.continuationClosed(),b.literal(0)),continuationChecked);
        equal(b,one(frame,List.of("continuation","AVAILABLE"),null,64),receipt.successorToken(),unknown);b.mark(continuationChecked);
        Label completed=b.label("foreign-carrier-completed"),partial=b.label("foreign-carrier-partial"),notStarted=b.label("foreign-carrier-not-started"),done=b.label("foreign-carrier-confirmed");
        b.branchZero(receipt.completion(),completed);
        Label noncompleted=b.label("foreign-carrier-noncompleted");b.jump(noncompleted);
        // Only an independently observed tag zero follows completed.
        b.mark(completed);constant(b,receipt.errorPresent(),0,unknown);
        checkBridge(b,request,provider,receipt,frame,unknown);project(b,request.environment(),frame,List.of("outcome","COMPLETED"),request.normal());b.jump(done);
        b.mark(noncompleted);b.branchZero(eq(b,receipt.completion(),b.literal(1)),partial);
        constant(b,receipt.errorPresent(),1,unknown);equal(b,tag(frame,"outcome","KNOWN_ERROR","error"),receipt.errorTag(),unknown);
        checkObservation(b,frame,List.of("outcome","KNOWN_ERROR","observation"),receipt,unknown);b.jump(done);
        b.mark(partial);b.branchZero(eq(b,receipt.completion(),b.literal(2)),notStarted);
        if(request.partial()==null)b.jump(unknown);
        else {
            Reg present=tag(frame,"outcome","PARTIAL","error");equal(b,present,receipt.errorPresent(),unknown);
            Label absent=b.label("foreign-partial-error-absent");b.branchZero(present,absent);equal(b,tag(frame,"outcome","PARTIAL","error","SOME"),receipt.errorTag(),unknown);b.mark(absent);
            checkObservation(b,frame,List.of("outcome","PARTIAL","observation"),receipt,unknown);project(b,request.environment(),frame,List.of("outcome","PARTIAL","observed"),request.partial());b.jump(done);
        }
        b.mark(notStarted);constant(b,receipt.completion(),3,unknown);constant(b,receipt.errorPresent(),1,unknown);
        equal(b,tag(frame,"outcome","NOT_STARTED"),receipt.errorTag(),unknown);b.jump(done);b.mark(done);
    }

    private static List<Reg> words(ValueShape shape){return shape==null?List.of():shape.pieces().stream().map(Piece::register).toList();}
    private static boolean absent(String type){return "NONE".equals(type)||"void".equals(type);}
    private static void checkRequest(BoundProvider provider,Request request,R8WordBuilder b){
        var foreign=provider.foreign.request();var binding=provider.binding;
        if(provider.recipe.target()!=b.target()||foreign.graph()!=request.environment().graph())throw invalid("Foreign runtime source graph/target differs");
        same(binding.authorityType(),request.capability().type(),"Foreign input capability");same(binding.tokenType(),request.token().type(),"Foreign input token");
        if(request.arguments().size()!=binding.argumentTypes().size())throw invalid("Foreign exact argument count differs");
        List<R8SymbolCodec.Value> source=R8TypedCore.seq(foreign.node().operands().get(1));
        for(int index=0;index<source.size();index++){
            Slot actual=request.arguments().get(index);String id=R8TypedCore.text(R8TypedCore.record(source.get(index)),"id");
            same(binding.argumentTypes().get(index),actual.type(),"Foreign actual ordered argument TypeId");
            same(new R8LegalIR.LogicalId(foreign.function().id(),"VALUE",id),actual.id(),"Foreign actual ordered source value");
        }
        if(absent(binding.t())){if(request.normal()!=null&&!request.normal().type().isVoid())throw invalid("Void foreign completion cannot carry a value");}
        else if(request.normal()==null||!binding.t().equals(request.normal().type().id()))throw invalid("Exact logical foreign return type differs");
        if(absent(binding.p())){if(request.partial()!=null&&!request.partial().type().isVoid())throw invalid("Foreign partial is not admitted");}
        else if(request.partial()==null||!binding.p().equals(request.partial().type().id()))throw invalid("Exact declared foreign partial type differs");
    }
    private static final class Flow {
        final R8WordBuilder b;final Runtime runtime;final Request request;
        final Label deniedBefore,preUnknown,denied,unknown,done;final Reg completion,observation,error,adapterDispatched,actualObservation;final List<Reg> normal,partial;
        Admission admission;
        Flow(R8WordBuilder b,Runtime runtime,Request request){
            this.b=b;this.runtime=runtime;this.request=request;
            deniedBefore=b.label("foreign-denied-before-admission");preUnknown=b.label("foreign-pre-admission-unknown");
            denied=b.label("foreign-proved-unstarted");unknown=b.label("foreign-actual-effect-unknown");done=b.label("foreign-result");
            completion=b.fresh("foreign-effect-tag");observation=b.fresh("foreign-effect-observation");error=b.fresh("foreign-error-tag");
            adapterDispatched=b.fresh("foreign-private-adapter-dispatched");actualObservation=b.fresh("foreign-actual-observation");
            normal=words(request.normal());partial=words(request.partial());for(Reg value:List.of(completion,observation,error,adapterDispatched,actualObservation))b.literal(value,0);clear();
        }
        void clear(){for(Reg reg:normal)b.literal(reg,0);for(Reg reg:partial)b.literal(reg,0);}
        void publish(Terminal value,Label invalid){
            atMost(b,value.completion(),b.literal(4),invalid);nonzero(b,value.observation(),invalid);atMost(b,value.errorCode(),b.literal(7),invalid);
            b.move(completion,value.completion());b.move(observation,value.observation());b.move(error,value.errorCode());b.jump(done);
        }
        void settle(Prepared prepared,Receipt actual,Slot result){
            Terminal value=runtime.settle(b,request,admission,prepared,actual,result);
            equal(b,value.completion(),actual.completion(),unknown);equal(b,value.errorCode(),actual.errorTag(),unknown);publish(value,unknown);
        }
        Result finish(){
            b.mark(denied);Terminal stopped=runtime.notStarted(b,request,admission);clear();constant(b,stopped.completion(),3,unknown);publish(stopped,unknown);
            b.mark(deniedBefore);Terminal rejected=runtime.deniedBefore(b,request);clear();constant(b,rejected.completion(),3,preUnknown);publish(rejected,preUnknown);
            b.mark(preUnknown);clear();b.literal(completion,4);b.literal(error,0);b.move(observation,runtime.unknownBefore(b,request));b.jump(done);
            b.mark(unknown);clear();b.literal(completion,4);b.literal(error,0);b.move(observation,runtime.unknown(b,request,admission,adapterDispatched,actualObservation));b.jump(done);
            b.mark(done);return new Result(completion,observation,error,normal,partial);
        }
    }
    static Result emit(R8WordBuilder b,Runtime runtime,Request request){
        BoundProvider provider=Objects.requireNonNull(runtime.provider());checkRequest(provider,request,b);
        Flow f=new Flow(b,runtime,request);Environment env=request.environment();
        IdentityCurrent current=R8NativeActorLowering.currentIdentity(b,env.context(),f.preUnknown);
        Reg directory=directory(b,env.context(),f.preUnknown),gate=directoryLock(b,directory);acquire(b,gate);
        Label deniedLocked=b.label("foreign-input-denied"),unknownLocked=b.label("foreign-input-unresolved"),resolved=b.label("foreign-input-resolved");
        Capability capability=capability(b,request,directory,deniedLocked,unknownLocked);Token token=token(b,request,directory,deniedLocked,unknownLocked);
        release(b,gate);b.jump(resolved);b.mark(deniedLocked);release(b,gate);b.jump(f.deniedBefore);b.mark(unknownLocked);release(b,gate);b.jump(f.preUnknown);b.mark(resolved);
        Admission admission=runtime.admit(b,request,current,capability,token,f.deniedBefore,f.preUnknown);f.admission=admission;
        checkAdmission(b,request,current,capability,token,admission,f.unknown);
        Prepared prepared=runtime.prepare(b,request,admission,f.denied,f.unknown);checkPrepared(b,request,provider,prepared,f.unknown);
        runtime.verifyEntry(b,request,admission,prepared,f.denied,f.unknown);
        var invocation=prepared.invocation();List<Slot> arguments=actualArguments(request,invocation.compiled(),provider);
        R8NativeCallFrames.Staging frames=R8NativeCallFrames.stage(b,env.graph(),env.context(),invocation.compiled().args(),invocation.compiled().result(),arguments,f.denied);
        Start start=runtime.arm(b,request,admission,prepared);b.move(f.actualObservation,start.observation());
        nonzero(b,start.observation(),f.unknown);equal(b,start.lease(),admission.lease(),f.unknown);
        Label armed=b.label("foreign-start-intent-armed");b.branchZero(start.status(),armed);b.branchZero(eq(b,start.status(),b.literal(1)),f.unknown);b.jump(f.denied);
        b.mark(armed);nonzero(b,start.intent(),f.unknown);
        // Exactly one typed private adapter dispatch. The native callee and all transitive effects are observed independently.
        b.literal(f.adapterDispatched,1);
        Reg observedStatus=R8NativePrivateCalls.emit(b,invocation.target(),new R8NativePrivateCalls.Pointers(env.context().context(),invocation.immutablePlan(),frames.arguments().base(),frames.result().base()),()->b.label("foreign-adapter-call-fixup").labelId());
        Receipt actual=runtime.observe(b,request,admission,prepared,start,frames,observedStatus);
        b.move(f.actualObservation,actual.observation());checkReceipt(b,admission,start,observedStatus,actual,f.unknown);
        Label noTypedFrame=b.label("foreign-no-typed-return-frame");b.branchZero(actual.frameWritten(),noTypedFrame);
        var returned=R8NativeValueFrame.bindFrame(b,invocation.compiled().result(),frames.result().base(),frames.instance(),"STACK","STACK",f.unknown);
        equal(b,returned.bitmap(),frames.result().bitmap(),f.unknown);R8NativeValueFrame.disjoint(b,frames.arguments(),returned,f.unknown);
        Slot result=R8NativeValueFrame.loadFrame(b,env.graph(),returned,f.unknown).get(0);
        checkFrame(b,request,provider,actual,result,f.unknown);f.settle(prepared,actual,result);
        b.mark(noTypedFrame);constant(b,actual.completion(),3,f.unknown);nonzero(b,actual.unstartedProof(),f.unknown);f.settle(prepared,actual,null);
        return f.finish();
    }
}
