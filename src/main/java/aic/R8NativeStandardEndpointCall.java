package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.*;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeServiceConstruction.Context;
import aic.R8NativeServiceLowering.SelectedRecipe;
import aic.R8Product.Target;

import java.math.BigInteger;
import java.util.*;
import static aic.R8NativeGuardLowering.*;

/** Direct, already-authorized fixed standard endpoint calls. Host effects and error observation remain actual provider responsibilities. */
final class R8NativeStandardEndpointCall {
    record Source(R8NativeSectionProducer.SymbolSpec symbol,R8AbiClassifier.Plan abi,ContentRef exactPlacement,
                  ContentRef actualRegistration,ContentRef outgoingAreaBinding,Authority authority){
        Source{for(Object value:List.of(symbol,abi,exactPlacement,actualRegistration,outgoingAreaBinding,authority))Objects.requireNonNull(value);}
        Source(R8NativeSectionProducer.SymbolSpec symbol,R8AbiClassifier.Plan abi,ContentRef exactPlacement,
               ContentRef actualRegistration,Authority authority){
            this(symbol,abi,exactPlacement,actualRegistration,ContentRef.notCreated("No exact caller outgoing-area binding supplied"),authority);
        }
    }
    record Carrier(String name,int bits,R8AbiClassifier.Extension extension,R8AbiClassifier.Stack stack){
        Carrier{Objects.requireNonNull(extension);require(bits>0&&bits<=64,"Actual endpoint scalar carrier width differs");require((name!=null)!=(stack!=null),"Actual endpoint carrier must select one register or stack location");}
        Carrier(String name,int bits,R8AbiClassifier.Extension extension){this(name,bits,extension,null);}
    }
    record Registered(Context context,SelectedRecipe recipe,Map<String,Object> endpoint,Source source,List<Carrier> arguments,Carrier returns,long maximumStarts,ContentRef reference){
        Registered{endpoint=Map.copyOf(endpoint);arguments=List.copyOf(arguments);Objects.requireNonNull(context);Objects.requireNonNull(recipe);Objects.requireNonNull(source);Objects.requireNonNull(reference);}
    }
    record Permit(Reg status,Reg reservation,Reg nativeStart,Reg ordinal,Reg actor,Reg actorGeneration,Reg worker,Reg workerGeneration,Reg sourceSite,Reg admissionOrdinal){
        Permit{for(Reg r:List.of(status,reservation,nativeStart,ordinal,actor,actorGeneration,worker,workerGeneration,sourceSite,admissionOrdinal))Objects.requireNonNull(r);}
    }
    record Observed(Reg status,Reg reservation,Reg nativeStart,Reg ordinal,Reg observation,Reg nativeError,Reg rawResult){
        Observed{for(Reg r:List.of(status,reservation,nativeStart,ordinal,observation,nativeError))Objects.requireNonNull(r);}
    }
    interface Authority {
        void verifyRegistration(Context context,SelectedRecipe recipe,Map<String,Object> endpoint,Source source);
        /** Verify the complete caller-frame outgoing area for this exact placement, including mandatory home/shadow space. */
        void verifyCallArea(Context context,SelectedRecipe recipe,Map<String,Object> endpoint,Source source,BigInteger requiredBytes);
        /** Actual finite physical start reservation, exact pointer/argument conversion/ownership and previously admitted service scope. */
        Permit admit(R8WordBuilder b,NativeContext context,Registered endpoint,R8NativeSelector.Admission original,List<Reg> arguments,Label unresolved);
        /** Immediately capture native error/return observation under same actual protected lease, with no retry. */
        Observed observe(R8WordBuilder b,NativeContext context,Registered endpoint,Permit started,Reg raw,Label unresolved);
    }
    private R8NativeStandardEndpointCall(){}

    static Registered register(Context c,SelectedRecipe recipe,Map<String,Object> endpoint,Source actual,String artifact){
        c.checkpoint().check();c.store().checkpointGuarded();R8Schema.ofAsset("DP12_FinalNativeServicePlan.schema.json").validate("NativeEndpoint",endpoint);
        require("APPROVED_NATIVE_API".equals(endpoint.get("kind"))&&!recipe.serviceId().equals("call.foreign"),"Only an exact adopted native standard endpoint may select this direct fixed ABI route");
        var selected=R8StandardServiceRoute.verify(c.store(),c.grant().profile(),c.binding(),recipe.target());require(selected.reference().equals(recipe.recipeRef())&&Json.array(selected.document().get("selected_endpoints")).contains(endpoint),"Actual native endpoint absent from selected standard service route");
        var symbol=actual.symbol();for(ContentRef ref:List.of(symbol.source(),symbol.signature(),symbol.dependency(),actual.exactPlacement(),actual.actualRegistration()))present(c,ref);
        require(symbol.kind().equals("FUNCTION")&&Set.of("IMPORT","GLOBAL","WEAK").contains(symbol.binding())&&symbol.dependency().wire().equals(endpoint.get("library_dependency_ref"))&&symbol.signature().sha256().equals(endpoint.get("native_signature_hash"))&&Objects.equals(symbol.abiProfile(),endpoint.get("abi_profile")),"Actual native endpoint provider symbol/signature/library/ABI differs");
        Map<String,Object> proof=c.store().readJson(actual.actualRegistration());require("AIC.NativeStandardEndpointRegistration/1".equals(proof.get("schema"))&&"REGISTERED".equals(proof.get("state"))&&recipe.recipeRef().wire().equals(proof.get("selected_route_ref"))&&c.binding().ref().wire().equals(proof.get("service_binding_ref"))&&c.helper().ref().wire().equals(proof.get("source_helper_ref"))&&endpoint.equals(proof.get("actual_endpoint"))&&symbol.id().equals(proof.get("actual_symbol_id"))&&symbol.name().equals(proof.get("actual_native_name"))&&symbol.signature().wire().equals(proof.get("native_signature_ref"))&&actual.exactPlacement().wire().equals(proof.get("actual_native_placement_ref"))&&c.guard().wire().equals(proof.get("guard_binding_ref")),"Actual installed standard endpoint registration differs from selected provider scope");
        actual.authority().verifyRegistration(c,recipe,endpoint,actual);
        R8AbiClassifier.Plan abi=actual.abi();require(abi.target()==recipe.target()&&!abi.variadic()&&abi.hiddenReturn()==null&&abi.copies().isEmpty()&&abi.stackBytes().compareTo(abi.homeBytes())>=0&&abi.homeBytes().equals(BigInteger.valueOf(R8NativePrivateCalls.homeBytes(recipe.target())))&&abi.stackAlignment().compareTo(BigInteger.valueOf(16))<=0&&R8NativeForeignService.nativePlacement(abi).equals(c.store().readJson(actual.exactPlacement())),"Actual direct native endpoint requires an admitted fixed ABI with exact preallocated call area");
        if(abi.stackBytes().signum()>0){
            present(c,actual.outgoingAreaBinding());Map<String,Object> outgoing=c.store().readJson(actual.outgoingAreaBinding());
            require("AIC.NativeBodyOutgoingBinding/1".equals(outgoing.get("schema"))
                    &&c.operation().id().equals(outgoing.get("operation_id"))
                    &&c.accepted().typedRef().wire().equals(outgoing.get("typed_ir_ref"))
                    &&actual.exactPlacement().wire().equals(outgoing.get("actual_native_placement_ref"))
                    &&outgoing.get("body_id") instanceof String bodyId&&!bodyId.isBlank(),
                    "Actual native endpoint outgoing-area binding is not tied to its exact source and ABI placement");
            actual.authority().verifyCallArea(c,recipe,endpoint,actual,abi.stackBytes());
        }
        List<Carrier> args=new ArrayList<>();Set<String> used=new HashSet<>();Set<BigInteger> stackOffsets=new HashSet<>();for(var placement:abi.arguments()){
            require(!placement.indirect()&&placement.pieces().size()==1,"Unadmitted multi-piece native endpoint argument");Carrier carrier=carrier(abi.target(),placement.pieces().get(0));
            if(carrier.stack()!=null){BigInteger offset=carrier.stack().offsetBytes(),end=offset.add(carrier.stack().sizeBytes());require(offset.compareTo(abi.homeBytes())>=0&&end.compareTo(abi.stackBytes())<=0,"Actual native endpoint stack argument lies outside its exact ABI outgoing area");require(stackOffsets.add(offset),"Duplicate native endpoint stack argument location");}
            else require(used.add(carrier.name()),"Duplicate physical native endpoint argument register");args.add(carrier);
        }
        require(abi.returns().size()<=1,"Unadmitted multi-piece native endpoint result");Carrier returns=abi.returns().isEmpty()?null:carrier(abi.target(),abi.returns().get(0));require(returns==null||returns.stack()==null,"Actual native endpoint return value cannot use an outgoing stack location");long starts=R8Budget.unsigned(endpoint.get("max_native_starts"));require(starts>0,"Actual native endpoint has no authorized starts");
        c.sections().registerRuntimeRootDependency(symbol,false);
        ContentRef ref=c.store().putBytes(artifact,"application/json",Json.canonicalBytes(Json.obj("kind","NATIVE_STANDARD_ENDPOINT_CALL_PLAN","state","COMPILE_PLAN","selected_route_ref",recipe.recipeRef().wire(),"service_binding_ref",c.binding().ref().wire(),"source_helper_ref",c.helper().ref().wire(),"actual_endpoint",endpoint,"actual_registration_ref",actual.actualRegistration().wire(),"actual_native_placement_ref",actual.exactPlacement().wire(),"actual_outgoing_area_binding_ref",actual.outgoingAreaBinding().present()?actual.outgoingAreaBinding().wire():null,"native_symbol_id",symbol.id(),"runtime_start","NOT_RUN"),c.grant().profile().cap("per_file_bytes"),Math.toIntExact(c.grant().profile().cap("parse_depth")),c.checkpoint()::check));
        return new Registered(c,recipe,endpoint,actual,args,returns,starts,ref);
    }
    /** Called by the installed typed endpoint provider after conversion to the exact native scalar arguments. */
    static Observed emit(R8WordBuilder b,NativeContext ctx,Registered endpoint,R8NativeSelector.Admission original,List<Reg> actualArguments,Label unresolved){
        require(b.target()==endpoint.recipe().target()&&original.operation()==endpoint.context().operation()&&actualArguments.size()==endpoint.arguments().size(),"Actual native endpoint execution source or argument population differs");
        var current=R8NativeActorLowering.currentIdentity(b,ctx,unresolved);equal(b,current.admissionOrdinal(),original.ordinal(),unresolved);
        Permit permit=Objects.requireNonNull(endpoint.source().authority().admit(b,ctx,endpoint,original,actualArguments,unresolved));
        constant(b,permit.status(),0,unresolved);nonzero(b,permit.reservation(),unresolved);nonzero(b,permit.nativeStart(),unresolved);nonzero(b,permit.ordinal(),unresolved);atMost(b,permit.ordinal(),b.literal(endpoint.maximumStarts()),unresolved);equal(b,permit.actor(),current.actorId(),unresolved);equal(b,permit.actorGeneration(),current.actorGeneration(),unresolved);equal(b,permit.worker(),current.workerId(),unresolved);equal(b,permit.workerGeneration(),current.workerGeneration(),unresolved);equal(b,permit.sourceSite(),original.slot().semanticSite(),unresolved);equal(b,permit.admissionOrdinal(),original.ordinal(),unresolved);
        List<Reg> staged=new ArrayList<>(),physical=new ArrayList<>();for(int i=0;i<actualArguments.size();i++){
            Reg value=actualArguments.get(i);require(value.register().widthBits()==64&&!R8MirForms.vectorRegister(value.register()),"Actual native scalar endpoint argument must be an admitted exact word");Carrier carrier=endpoint.arguments().get(i);staged.add(adapt(b,value,carrier));
        }
        for(int i=0;i<staged.size();i++){
            Carrier carrier=endpoint.arguments().get(i);if(carrier.stack()!=null){require(b.target()==Target.T_WX&&carrier.stack().base().equals("CALL_SP")&&carrier.stack().offsetBytes().compareTo(endpoint.source().abi().homeBytes())>=0&&carrier.stack().alignmentBytes().compareTo(BigInteger.valueOf(8))>=0&&carrier.stack().sizeBytes().compareTo(BigInteger.valueOf(8))>=0,"Actual stack endpoint argument differs from the admitted Windows x64 call area");Reg stackPointer=gp("rsp");b.pointer(stackPointer,"STACK");b.storeWord(stackPointer,carrier.stack().offsetBytes().longValueExact(),staged.get(i));}else{Reg register=gp(carrier.name());b.move(register,staged.get(i));physical.add(register);}
        }
        call(b,endpoint,physical);
        Reg raw=null;if(endpoint.returns()!=null){raw=b.fresh("actual-native-endpoint-return");b.move(raw,adapt(b,gp(endpoint.returns().name()),endpoint.returns()));}
        Observed observed=Objects.requireNonNull(endpoint.source().authority().observe(b,ctx,endpoint,permit,raw,unresolved));equal(b,observed.reservation(),permit.reservation(),unresolved);equal(b,observed.nativeStart(),permit.nativeStart(),unresolved);equal(b,observed.ordinal(),permit.ordinal(),unresolved);nonzero(b,observed.observation(),unresolved);require((raw==null)==(observed.rawResult()==null),"Actual native endpoint return presence differs");if(raw!=null)equal(b,raw,observed.rawResult(),unresolved);return observed;
    }
    private static Carrier carrier(Target target,R8AbiClassifier.Piece piece){
        require(piece.abiClass()==R8AbiClassifier.AbiClass.INTEGER&&piece.byteOffset().signum()==0&&piece.bitOffset().signum()==0,"Actual native endpoint piece is outside scalar integer route");
        if(piece.location() instanceof R8AbiClassifier.Stack stack){require(target==Target.T_WX&&stack.base().equals("CALL_SP")&&stack.sizeBytes().compareTo(BigInteger.valueOf(8))>=0&&stack.alignmentBytes().compareTo(BigInteger.valueOf(8))>=0&&piece.bitWidth().compareTo(BigInteger.valueOf(64))<=0,"Actual native endpoint stack piece is outside the adopted Windows x64 scalar call area");return new Carrier(null,piece.bitWidth().intValueExact(),piece.extension(),stack);}
        require(piece.location() instanceof R8AbiClassifier.Register,"Actual native endpoint piece is outside fixed scalar register route");var location=(R8AbiClassifier.Register)piece.location();
        require(location.bank()==R8AbiClassifier.Bank.GP&&location.bitLow().signum()==0&&location.widthBits().compareTo(piece.bitWidth())>=0&&location.widthBits().compareTo(BigInteger.valueOf(64))<=0&&piece.extension()!=R8AbiClassifier.Extension.NAN_BOX_F32,"Actual native endpoint scalar register piece layout differs");String name=location.registerId();if(target==Target.T_LR&&name.matches("a[0-7]"))name="x"+(10+Integer.parseInt(name.substring(1)));
        return new Carrier(name,piece.bitWidth().intValueExact(),piece.extension(),null);
    }
    private static Reg gp(String name){return new Reg(R8MirForms.physical(name,64,"GPR"));}
    private static Reg adapt(R8WordBuilder b,Reg raw,Carrier carrier){
        int bits=carrier.bits();Reg value=bits==64?raw:and(b,raw,b.literal(BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE)));return switch(carrier.extension()){
            case NONE,ZERO_EXTEND_32->value;
            case SIGN_EXTEND_32->signed(b,value,bits);
            case SIGN_EXTEND_32_TO_64->signed(b,value,bits);
            case ZERO_EXTEND_32_SIGN_EXTEND_64->signed(b,value,32);
            case NAN_BOX_F32->throw unavailable("Floating-point carrier is outside selected scalar GP endpoint route");
        };
    }
    private static Reg signed(R8WordBuilder b,Reg value,int bits){if(bits==64)return value;Reg shift=b.literal(64-bits);return binary(b,"ASHR",binary(b,"SHL",value,shift),shift);}
    private static void call(R8WordBuilder b,Registered endpoint,List<Reg> physical){
        Target t=b.target();String kind=switch(t){case T_LX->"R_X86_64_PLT32";case T_LA->"R_AARCH64_CALL26";case T_LR->"R_RISCV_CALL_PLT";case T_WX->"IMAGE_REL_AMD64_REL32";case T_WA->"IMAGE_REL_ARM64_BRANCH26";case T_MX->"X86_64_RELOC_BRANCH";case T_MA->"ARM64_RELOC_BRANCH26";};
        Symbol symbol=new Symbol(endpoint.source().symbol().id(),b.label("standard-native-endpoint-relocation").labelId());String form,role,anchor,callId,pair=null;
        if(t==Target.T_LR){form="auipc";role="address_high";anchor="PAIRED_ANCHOR";pair=b.label("native-endpoint-call-pair").labelId();Reg link=gp("x1");callId=b.directWithUses(form,Map.of("rd",link,role,symbol),List.of());b.directWithUses("jalr",Map.of("rd",link,"rs1",link,"imm12",new Imm(BigInteger.ZERO,12,"SIGNED")),physical);}
        else if(t==Target.T_LX||t==Target.T_WX||t==Target.T_MX){form="call.rel32/rel32";role="target";anchor="NEXT_INSTRUCTION";callId=b.directWithUses(form,Map.of(role,symbol),physical);}
        else{form="bl";role="pc_target";anchor="INSTRUCTION_START";callId=b.directWithUses(form,Map.of(role,symbol),physical);}
        b.fixup(new Fixup(symbol.relocIntentId(),Json.obj("kind","INSTRUCTION","mir_id",callId,"opcode_id",form,"operand_role",role),kind,symbol.symbolId(),BigInteger.ZERO,anchor,pair,false));
    }
    private static void present(Context c,ContentRef ref){require(ref!=null&&ref.present(),"Actual installed native endpoint proof unavailable");c.store().verifyPresent(ref);}
    private static AicException unavailable(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    private static void require(boolean condition,String detail){if(!condition)throw unavailable(detail);}
}
