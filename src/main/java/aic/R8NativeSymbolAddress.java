package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.*;
import aic.R8Product.Target;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.*;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Typed symbolic machine-address construction. Logical references stay protected descriptors. */
final class R8NativeSymbolAddress {
    private R8NativeSymbolAddress(){}
    enum Route { DIRECT_LOCAL, IMPORT_INDIRECT, IMPORT_DIRECT, GOT_DEFINITION, RESOLVED_MODULE_DIRECT, RESOLVED_MODULE_GOT, RESOLVED_MODULE_FUNCTION, ABSOLUTE_DIRECT, DATA_ABSOLUTE }
    record Request(Target target,String moduleId,String logicalSymbolId,String objectSymbolId,Route route,String addressSpace,BigInteger addend){
        Request{Objects.requireNonNull(target);identity(moduleId);identity(logicalSymbolId);identity(objectSymbolId);Objects.requireNonNull(route);if(!Set.of("STATIC","CODE","REGISTERED_EXTERN").contains(addressSpace))throw invalid("Exact symbol address space required");Objects.requireNonNull(addend);if(addend.compareTo(BigInteger.ONE.shiftLeft(63).negate())<0||addend.compareTo(BigInteger.ONE.shiftLeft(63).subtract(BigInteger.ONE))>0)throw invalid("Symbolic addend outside admitted signed64");}
        Map<String,Object> wire(){return Json.obj("target",target.id,"module_id",moduleId,"logical_symbol_id",logicalSymbolId,"object_symbol_id",objectSymbolId,"route",route.name(),"address_space",addressSpace,"logical_addend",addend.toString());}
    }
    /** Actual module/link/generated-object identity authority, run-local and independent of user symbol spelling. */
    interface Authority {ContentRef admit(Request request);}
    static final class Binding {
        private final Request request;private final ContentRef evidence;private final List<ContentRef> parents;
        private Binding(Request request,ContentRef evidence,List<ContentRef> parents){this.request=request;this.evidence=evidence;this.parents=List.copyOf(parents);}
        Request request(){return request;}ContentRef evidence(){return evidence;}List<ContentRef> parents(){return parents;}
    }
    record Emission(List<String> fixupIds,String pairAnchor){Emission{fixupIds=List.copyOf(fixupIds);}}
    static Binding bind(R8EvidenceStore store,Request request,Authority authority){
        Objects.requireNonNull(store);Objects.requireNonNull(request);Objects.requireNonNull(authority);ContentRef actual=authority.admit(request);present(store,actual);Map<String,Object> proof=store.readJson(actual);
        if(!"NativeSymbolAddressBinding".equals(proof.get("kind"))||!request.wire().equals(proof.get("request")))throw invalid("Actual protected native symbol/address binding differs");
        List<ContentRef> parents=new ArrayList<>();for(String key:List.of("declaration_ref","symbol_plan_ref","linkage_authority_ref")){ContentRef ref=ContentRef.read(proof.get(key));present(store,ref);parents.add(ref);}
        String placement=Json.text(proof.get("resolution"));switch(request.route()){
            case DIRECT_LOCAL->{if(!Set.of("LOCAL_DEFINITION","NONPREEMPTIBLE_DEFINITION").contains(placement))throw invalid("Direct symbol address lacks actual nonpreemptible definition authority");}
            case IMPORT_DIRECT->{
                if(!"STATIC_NATIVE_DEFINITION".equals(placement)
                        ||!request.objectSymbolId().equals(proof.get("relocation_symbol_id")))throw invalid("Direct native import is outside the admitted static route");
                ContentRef planRef=ContentRef.read(proof.get("import_slot_ref")),logicalRef=ContentRef.read(proof.get("logical_import_resolution_ref"));
                present(store,planRef);present(store,logicalRef);
                Map<String,Object> plan=store.readJson(planRef),primary=store.readJson(parents.get(0)),logical=store.readJson(logicalRef),
                        dependency=store.readJson(parents.get(2));
                ContentRef lockRef=ContentRef.read(dependency.get("lock_ref"));present(store,lockRef);
                Map<String,Object> lock=store.readJson(lockRef),nativeSymbol=Json.object(primary.get("native_symbol"));
                ContentRef metadataRef=ContentRef.read(dependency.get("native_metadata_ref"));present(store,metadataRef);
                Map<String,Object> metadata=store.readJson(metadataRef),acquisition=Json.object(dependency.get("actual_acquisition"));
                boolean windows=Set.of(Target.T_WX,Target.T_WA).contains(request.target());
                boolean elf=Set.of(Target.T_LX,Target.T_LA,Target.T_LR).contains(request.target());
                if(!(windows||elf&&Set.of("HIDDEN","PROTECTED").contains(plan.get("native_visibility")))
                        ||!Set.of("FUNCTION","DATA").contains(plan.get("import_kind"))
                        ||!planRef.equals(parents.get(1))||!"NATIVE_STATIC_IMPORT_ADDRESS_PLAN".equals(plan.get("kind"))
                        ||!"COMPILE_PLAN".equals(plan.get("state"))||!request.target().id.equals(plan.get("target"))
                        ||!request.objectSymbolId().equals(plan.get("symbol_id"))||!parents.get(0).wire().equals(plan.get("import_resolution_ref"))
                        ||!parents.get(2).wire().equals(plan.get("dependency_ref"))||!"ResolvedImport".equals(primary.get("kind"))
                        ||!"ResolvedImport".equals(logical.get("kind"))||!request.moduleId().equals(logical.get("owner_module"))
                        ||!request.logicalSymbolId().equals(logical.get("import_id"))||!Objects.equals(primary.get("native_symbol"),logical.get("native_symbol"))
                        ||!Objects.equals(primary.get("expected_symbol"),logical.get("expected_symbol"))
                        ||!Objects.equals(Json.object(primary.get("expected_symbol")).get("visibility"),plan.get("native_visibility"))
                        ||!parents.get(2).wire().equals(primary.get("dependency_resolution"))||!parents.get(2).wire().equals(logical.get("dependency_resolution"))
                        ||!Objects.equals(nativeSymbol.get("native_name"),plan.get("native_symbol_name"))
                        ||!Objects.equals(nativeSymbol.get("declaration_ref"),plan.get("native_declaration_ref"))
                        ||!("FUNCTION".equals(plan.get("import_kind"))?"CODE":"STATIC").equals(request.addressSpace())
                        ||!"DependencyResolution".equals(dependency.get("kind"))||!"DependencyLock".equals(lock.get("kind"))
                        ||!"STATIC".equals(lock.get("dependency_kind"))||!"NATIVE_ARTIFACT".equals(Json.object(lock.get("identity")).get("kind"))
                        ||!"NativeDependencyMetadata".equals(metadata.get("kind"))||!metadataRef.wire().equals(lock.get("native_metadata_ref"))
                        ||!Objects.equals(metadata.get("artifact_ref"),acquisition.get("content_ref"))
                        ||!Objects.equals(metadata.get("artifact_ref"),lock.get("content_ref")))
                    throw invalid("Actual static import binding or locked artifact differs");
                parents.add(planRef);parents.add(logicalRef);parents.add(lockRef);parents.add(metadataRef);
            }
            case IMPORT_INDIRECT->{
                boolean got="LINKER_IMPORT_GOT".equals(placement),coff="REGISTERED_IMPORT_POINTER_SLOT".equals(placement);
                if((!got&&!coff)||!request.objectSymbolId().equals(proof.get("relocation_symbol_id")))throw invalid("Native import address lacks exact registered pointer-slot authority");
                ContentRef slot=ContentRef.read(proof.get("import_slot_ref")),logical=ContentRef.read(proof.get("logical_import_resolution_ref"));present(store,slot);present(store,logical);
                Map<String,Object> plan=store.readJson(slot),primary=store.readJson(parents.get(0)),alias=store.readJson(logical);
                Map<String,Object> nativeSymbol=Json.object(primary.get("native_symbol"));String nativeName=Json.text(nativeSymbol.get("native_name"));
                boolean targetPlan=coff?Set.of(Target.T_WX,Target.T_WA).contains(request.target())&&"NATIVE_COFF_IMPORT_POINTER_SLOT".equals(plan.get("kind"))
                        &&Objects.equals(plan.get("slot_name"),"__imp_"+nativeName)
                        &&("FUNCTION".equals(plan.getOrDefault("import_kind","DATA"))?"CODE":"STATIC").equals(request.addressSpace())
                        :Set.of(Target.T_LX,Target.T_LA,Target.T_LR,Target.T_MX,Target.T_MA).contains(request.target())&&"NATIVE_IMPORT_GOT_PLAN".equals(plan.get("kind"))
                        &&nativeName.equals(plan.get("native_symbol_name"));
                if(!targetPlan||!slot.equals(parents.get(1))||!"COMPILE_PLAN".equals(plan.get("state"))
                        ||!request.target().id.equals(plan.get("target"))||!request.objectSymbolId().equals(plan.get("symbol_id"))
                        ||!parents.get(0).wire().equals(plan.get("import_resolution_ref"))||!parents.get(2).wire().equals(plan.get("dependency_ref"))
                        ||!"ResolvedImport".equals(primary.get("kind"))||!"ResolvedImport".equals(alias.get("kind"))
                        ||!request.moduleId().equals(alias.get("owner_module"))||!request.logicalSymbolId().equals(alias.get("import_id"))
                        ||!Objects.equals(primary.get("native_symbol"),alias.get("native_symbol"))||!Objects.equals(primary.get("expected_symbol"),alias.get("expected_symbol"))
                        ||!parents.get(2).wire().equals(alias.get("dependency_resolution"))||!parents.get(2).wire().equals(primary.get("dependency_resolution"))
                        ||!Objects.equals(nativeSymbol.get("declaration_ref"),plan.get("native_declaration_ref"))
                        ||coff&&!nativeName.equals(plan.get("native_export_name")))throw invalid("Actual native import pointer-slot authority differs");
                parents.add(slot);parents.add(logical);
            }
            case GOT_DEFINITION->{
                if(!Set.of(Target.T_LX,Target.T_LA,Target.T_LR,Target.T_MX,Target.T_MA).contains(request.target())||!"LINKER_GOT_DEFINITION".equals(placement))throw invalid("GOT definition route outside admitted target");
                Map<String,Object> plan=store.readJson(parents.get(1)),declaration=store.readJson(parents.get(0)),link=store.readJson(parents.get(2));
                if(!"NATIVE_GLOBAL_ADDRESS_PLAN".equals(plan.get("kind"))||!request.target().id.equals(plan.get("target"))||!request.route().name().equals(plan.get("route"))
                        ||!request.objectSymbolId().equals(plan.get("symbol_id"))||!"DEFAULT".equals(plan.get("visibility"))||!Set.of("GLOBAL","WEAK").contains(plan.get("binding"))
                        ||!parents.get(0).wire().equals(plan.get("declaration_ref"))||!"NATIVE_GLOBAL_DECLARATION".equals(declaration.get("kind"))
                        ||!"NativeLinkDeclarationPlan".equals(link.get("kind")))throw invalid("Actual GOT definition plan or declaration differs");
                ContentRef graphRef=ContentRef.read(declaration.get("resolved_graph_ref"));present(store,graphRef);Map<String,Object> graph=store.readJson(graphRef),row=Json.object(declaration.get("d10_symbol"));
                Map<String,Object> name=Json.object(row.get("external_name"));String logical=Json.text(name.get("value"));String nativeName=request.target()==Target.T_MX||request.target()==Target.T_MA?"_"+logical:logical;
                if(!"ResolvedModuleGraph".equals(graph.get("kind"))||!request.target().id.equals(graph.get("target"))||!parents.get(2).wire().equals(graph.get("native_link_plan"))
                        ||!Json.array(graph.get("symbol_table")).contains(row)||!request.moduleId().equals(row.get("module_id"))||!request.logicalSymbolId().equals(row.get("internal_id"))
                        ||!"KNOWN".equals(name.get("kind"))||!nativeName.equals(plan.get("native_name"))||!Objects.equals(row.get("linkage"),plan.get("binding"))
                        ||!"DEFAULT".equals(row.get("visibility")))throw invalid("Actual GOT definition does not bind the resolved global symbol");
                parents.add(graphRef);
            }
            case RESOLVED_MODULE_FUNCTION->{
                Map<String,Object> declaration=store.readJson(parents.get(0)),plan=store.readJson(parents.get(1)),link=store.readJson(parents.get(2));
                if(!"RESOLVED_AIC_FUNCTION_DEFINITION".equals(placement)||!"CODE".equals(request.addressSpace())
                        ||!"ResolvedImport".equals(declaration.get("kind"))||!request.moduleId().equals(declaration.get("owner_module"))
                        ||!request.logicalSymbolId().equals(declaration.get("import_id"))
                        ||!"NATIVE_RESOLVED_AIC_FUNCTION_REFERENCE".equals(plan.get("kind"))||!"COMPILE_PLAN".equals(plan.get("state"))
                        ||!request.target().id.equals(plan.get("target"))||!request.objectSymbolId().equals(plan.get("symbol_id"))
                        ||!"NativeLinkDeclarationPlan".equals(link.get("kind")))throw invalid("Actual resolved module code address plan differs");
                ContentRef graphRef=ContentRef.read(plan.get("resolved_graph_ref")),definition=ContentRef.read(plan.get("owner_definition_ref")),
                        signature=ContentRef.read(plan.get("owner_signature_ref"));
                for(ContentRef ref:List.of(graphRef,definition,signature))present(store,ref);
                Map<String,Object> graph=store.readJson(graphRef),owner=store.readJson(definition);
                if(!"ResolvedModuleGraph".equals(graph.get("kind"))||!request.target().id.equals(graph.get("target"))
                        ||!parents.get(2).wire().equals(graph.get("native_link_plan"))||!Objects.equals(declaration.get("actual_module"),plan.get("owner_module"))
                        ||!Objects.equals(declaration.get("actual_function"),plan.get("owner_function_id")))
                    throw invalid("Actual resolved module code ownership differs");
                List<Map<String,Object>> matches=Json.array(plan.get("actual_imports")).stream().map(Json::object)
                        .filter(i->request.logicalSymbolId().equals(i.get("import_id"))&&parents.get(0).wire().equals(i.get("resolution_ref"))).toList();
                if(matches.size()!=1||!Objects.equals(declaration.get("dependency_resolution"),matches.get(0).get("dependency_ref"))
                        ||!Objects.equals(plan.get("owner_function_id"),matches.get(0).get("function_id")))
                    throw invalid("Actual resolved module code import occurrence differs");
                boolean local=Boolean.TRUE.equals(plan.get("same_object"));
                if(local!=Objects.equals(plan.get("caller_module"),plan.get("owner_module")))
                    throw invalid("Actual resolved module code placement differs");
                if(local){
                    if(!"AIC.PrivateFunctionEntry/1".equals(owner.get("schema"))||!plan.get("owner_function_id").equals(owner.get("function_id")))
                        throw invalid("Actual local function entry differs");
                }else if(!"NATIVE_PRIVATE_INTERNAL_DEFINITION".equals(owner.get("kind"))||!graphRef.wire().equals(owner.get("resolved_graph_ref"))
                        ||!Objects.equals(plan.get("owner_module"),owner.get("owner_module"))||!Objects.equals(plan.get("owner_symbol_id"),owner.get("symbol_id"))
                        ||!signature.wire().equals(owner.get("actual_signature_ref"))
                        ||!Json.array(owner.get("actual_import_resolution_refs")).contains(parents.get(0).wire()))
                    throw invalid("Actual nonpreemptible function definition differs");
                parents.add(graphRef);parents.add(definition);parents.add(signature);
            }
            case RESOLVED_MODULE_DIRECT,RESOLVED_MODULE_GOT->{
                boolean direct=request.route()==Route.RESOLVED_MODULE_DIRECT;
                boolean windows=Set.of(Target.T_WX,Target.T_WA).contains(request.target());
                if(direct!=windows||!"RESOLVED_AIC_DATA_DEFINITION".equals(placement))throw invalid("Resolved module address target route differs");
                Map<String,Object> declaration=store.readJson(parents.get(0)),plan=store.readJson(parents.get(1)),link=store.readJson(parents.get(2));
                if(!"ResolvedImport".equals(declaration.get("kind"))||!request.moduleId().equals(declaration.get("owner_module"))
                        ||!request.logicalSymbolId().equals(declaration.get("import_id"))||!"NATIVE_RESOLVED_AIC_DATA_REFERENCE".equals(plan.get("kind"))
                        ||!"COMPILE_PLAN".equals(plan.get("state"))||!request.target().id.equals(plan.get("target"))
                        ||!request.objectSymbolId().equals(plan.get("symbol_id"))||!"NativeLinkDeclarationPlan".equals(link.get("kind")))
                    throw invalid("Actual resolved module data address plan differs");
                ContentRef graphRef=ContentRef.read(plan.get("resolved_graph_ref")),definitionRef=ContentRef.read(plan.get("owner_definition_ref")),
                        signature=ContentRef.read(plan.get("owner_signature_ref"));
                for(ContentRef ref:List.of(graphRef,definitionRef,signature))present(store,ref);
                Map<String,Object> graph=store.readJson(graphRef),definition=store.readJson(definitionRef);
                if(!"ResolvedModuleGraph".equals(graph.get("kind"))||!request.target().id.equals(graph.get("target"))
                        ||!parents.get(2).wire().equals(graph.get("native_link_plan"))
                        ||!Set.of("NATIVE_GLOBAL_DECLARATION","NATIVE_GLOBAL_EXPORT_DECLARATION").contains(definition.get("kind"))
                        ||!graphRef.wire().equals(definition.get("resolved_graph_ref")))
                    throw invalid("Actual resolved module data definition authority differs");
                List<Map<String,Object>> matches=Json.array(plan.get("actual_imports")).stream().map(Json::object)
                        .filter(i->request.logicalSymbolId().equals(i.get("import_id"))&&parents.get(0).wire().equals(i.get("resolution_ref"))).toList();
                if(matches.size()!=1||!Objects.equals(declaration.get("actual_module"),plan.get("owner_module"))
                        ||declaration.get("actual_global")==null||!Objects.equals(declaration.get("dependency_resolution"),matches.get(0).get("dependency_ref")))
                    throw invalid("Actual resolved module data import occurrence differs");
                ContentRef export=ContentRef.read(matches.get(0).get("owner_export_declaration_ref"));present(store,export);
                Map<String,Object> exportPlan=store.readJson(export),row=Json.object(exportPlan.get("d10_symbol"));
                if(!"NATIVE_GLOBAL_EXPORT_DECLARATION".equals(exportPlan.get("kind"))||!graphRef.wire().equals(exportPlan.get("resolved_graph_ref"))
                        ||!Objects.equals(exportPlan.get("module"),plan.get("owner_module"))
                        ||!Objects.equals(row.get("internal_id"),matches.get(0).get("owner_export_id")))
                    throw invalid("Actual resolved module data export differs");
                parents.add(graphRef);parents.add(definitionRef);parents.add(signature);parents.add(export);
            }
            case ABSOLUTE_DIRECT->{if(!"AUTHORIZED_ABSOLUTE_CODE_RELOCATION".equals(placement)||!Set.of(Target.T_LX,Target.T_WX).contains(request.target()))throw invalid("Absolute instruction address outside adopted exact route");}
            case DATA_ABSOLUTE->{if(!"AUTHORIZED_TYPED_STATIC_RELOCATION".equals(placement))throw invalid("Static address lacks actual typed data relocation authority");}
        }
        return new Binding(request,actual,parents);
    }
    private static void present(R8EvidenceStore store,ContentRef ref){if(ref==null||!ref.present())throw invalid("Actual symbol evidence unavailable");store.verifyPresent(ref);}
    private static boolean indirect(Request request){return request.route()==Route.IMPORT_INDIRECT||request.route()==Route.GOT_DEFINITION||request.route()==Route.RESOLVED_MODULE_GOT;}
    /** Native private pointer for already established protected code/static/foreign binding. */
    static Emission emitPrivate(R8WordBuilder b,Reg destination,Binding binding,Supplier<String> ids,Label invalid){Emission actual=emit(b,destination,binding,ids,invalid);b.pointer(destination,binding.request().addressSpace());return actual;}
    /** Address-valued source constants only. A raw pointer grants no managed region authority. */
    static Emission emitRawPointer(R8WordBuilder b,Slot destination,R8LogicalValue.SymbolicAddress value,Binding binding,Supplier<String> ids,Label invalid){
        Request request=binding.request();if(value.type().kind()!=TypeKind.RAW_PTR||destination.type().kind()!=TypeKind.RAW_PTR||!value.type().equals(destination.type())||destination.registers().size()!=1||!value.moduleId().equals(request.moduleId())||!value.symbolId().equals(request.logicalSymbolId())||!value.addend().equals(request.addend()))throw invalid("Exact accepted raw symbolic address constant differs");
        return emit(b,destination.registers().get(0),binding,ids,invalid);
    }
    private static Emission emit(R8WordBuilder b,Reg destination,Binding binding,Supplier<String> ids,Label invalid){
        Objects.requireNonNull(binding);Objects.requireNonNull(ids);Request request=binding.request();if(request.target()!=b.target()||destination.register().widthBits()!=64||R8MirForms.vectorRegister(destination.register())||request.route()==Route.DATA_ABSOLUTE)throw invalid("Exact selected symbol address instruction target/word differs");
        List<String> fixups=new ArrayList<>();Reg base=b.fresh("symbol-address");String pair=null;String isa=R8MirForms.isa(request.target());
        if(isa.equals("x86_64"))emitX86(b,base,request,ids,fixups);else if(isa.equals("aarch64"))pair=emitA64(b,base,request,ids,fixups);else pair=emitRv(b,base,request,ids,fixups);
        Reg finalWord=base;if(request.addend().signum()!=0){Reg magnitude=b.literal(request.addend().abs());finalWord=request.addend().signum()>0?checkedAdd(b,base,magnitude,invalid):checkedSubtract(b,base,magnitude,invalid);}b.move(destination,finalWord);return new Emission(fixups,pair);
    }
    private static void emitX86(R8WordBuilder b,Reg base,Request request,Supplier<String> ids,List<String> fixes){
        Target target=request.target();String symbol=request.objectSymbolId(),id=ids.get();if(request.route()==Route.ABSOLUTE_DIRECT){String relocation=target==Target.T_LX?"R_X86_64_64":"IMAGE_REL_AMD64_ADDR64";fix(b,"mov.imm/64/opcode_reg",Map.of("dest",base,"value",new Symbol(symbol,id)),"value",relocation,symbol,id,"ABSOLUTE",null,BigInteger.ZERO,fixes);return;}
        boolean imported=indirect(request);String form=imported?"mov.r_rm/64/RM":"lea/64",role=imported?"src":"addr",relocation=switch(target){case T_LX->imported?"R_X86_64_GOTPCREL":"R_X86_64_PC32";case T_MX->imported?"X86_64_RELOC_GOT_LOAD":"X86_64_RELOC_SIGNED";case T_WX->"IMAGE_REL_AMD64_REL32";default->throw invalid("Actual x64 target differs");};
        Mem memory=new Mem(null,null,1,BigInteger.ZERO,64,imported?8:1,imported?"STATIC":request.addressSpace(),"RIP_REL");fix(b,form,Map.of("dest",base,role,memory),role,relocation,symbol,id,"NEXT_INSTRUCTION",null,BigInteger.ZERO,fixes);
    }
    private static String emitA64(R8WordBuilder b,Reg base,Request request,Supplier<String> ids,List<String> fixes){
        if(request.route()==Route.ABSOLUTE_DIRECT)throw invalid("A64 address requires exact page+lo12 pair");boolean imported=indirect(request);String symbol=request.objectSymbolId(),pair=ids.get(),hi=ids.get(),lo=ids.get();String high,low;switch(request.target()){
            case T_LA->{high=imported?"R_AARCH64_ADR_GOT_PAGE":"R_AARCH64_ADR_PREL_PG_HI21";low=imported?"R_AARCH64_LD64_GOT_LO12_NC":"R_AARCH64_ADD_ABS_LO12_NC";}
            case T_WA->{high="IMAGE_REL_ARM64_PAGEBASE_REL21";low=imported?"IMAGE_REL_ARM64_PAGEOFFSET_12L":"IMAGE_REL_ARM64_PAGEOFFSET_12A";}
            case T_MA->{high=imported?"ARM64_RELOC_GOT_LOAD_PAGE21":"ARM64_RELOC_PAGE21";low=imported?"ARM64_RELOC_GOT_LOAD_PAGEOFF12":"ARM64_RELOC_PAGEOFF12";}
            default->throw invalid("Actual A64 target differs");
        }
        fix(b,"adrp",Map.of("pc_target",new Symbol(symbol,hi),"rd",base),"pc_target",high,symbol,hi,"INSTRUCTION_START",pair,BigInteger.ZERO,fixes);
        if(imported)fix(b,"ldr.8.unsignedoff",Map.of("address",new Mem(base.register(),null,1,BigInteger.ZERO,64,8,"STATIC","BASE_ONLY"),"rt",base),"address",low,symbol,lo,"INSTRUCTION_START",pair,BigInteger.ZERO,fixes);
        else fix(b,"add.imm",Map.of("sf",u(1,1),"sh",u(0,1),"imm12",new Symbol(symbol,lo),"rn",base,"rd",base),"imm12",low,symbol,lo,"INSTRUCTION_START",pair,BigInteger.ZERO,fixes);return pair;
    }
    private static String emitRv(R8WordBuilder b,Reg base,Request request,Supplier<String> ids,List<String> fixes){
        if(request.target()!=Target.T_LR||request.route()==Route.ABSOLUTE_DIRECT)throw invalid("RV64 address requires exact protected PC-relative pair");boolean imported=indirect(request);Label anchor=b.label("address-hi-anchor");b.mark(anchor);String group=anchor.labelId(),symbol=request.objectSymbolId(),hi=ids.get(),lo=ids.get();
        fix(b,"auipc",Map.of("rd",base,"address_high",new Symbol(symbol,hi)),"address_high",imported?"R_RISCV_GOT_HI20":"R_RISCV_PCREL_HI20",symbol,hi,"PAIRED_ANCHOR",group,BigInteger.ZERO,fixes);
        if(imported)fix(b,"ld",Map.of("rd",base,"address",new Mem(base.register(),null,1,BigInteger.ZERO,64,8,"STATIC","BASE_ONLY")),"address","R_RISCV_PCREL_LO12_I",anchor.labelId(),lo,"PAIRED_ANCHOR",group,BigInteger.ZERO,fixes);
        else fix(b,"addi",Map.of("rd",base,"rs1",base,"imm12",new Symbol(anchor.labelId(),lo)),"imm12","R_RISCV_PCREL_LO12_I",anchor.labelId(),lo,"PAIRED_ANCHOR",group,BigInteger.ZERO,fixes);return group;
    }
    private static void fix(R8WordBuilder b,String form,Map<String,Operand> roles,String role,String relocation,String symbol,String id,String anchor,String pair,BigInteger addend,List<String> out){
        Map<String,Object> row=relocation(b.target(),relocation);if(!Json.array(row.get("form_operand_binding")).contains(form))throw invalid("Actual registered address relocation does not admit exact selected form "+relocation+"/"+form);
        String instruction=b.directWithUses(form,roles,List.of());b.fixup(new Fixup(id,Json.obj("kind","INSTRUCTION","mir_id",instruction,"opcode_id",form,"operand_role",role),relocation,symbol,addend,anchor,pair,false));out.add(id);
    }
    private static final class RelocationRegistry {
        static final Map<List<String>,Map<String,Object>> rows=load();private static Map<List<String>,Map<String,Object>> load(){Map<List<String>,Map<String,Object>> out=new LinkedHashMap<>();for(Map<String,Object> row:R8Product.current().linesAsset("DP13_FinalRelocationRegistry.jsonl")){List<String> key=List.of(Json.text(row.get("target")),Json.text(row.get("name")));if(out.putIfAbsent(key,row)!=null)throw invalid("Duplicate exact symbolic relocation binding");}if(out.size()!=100)throw invalid("Exact relocation registry population differs");return Map.copyOf(out);}
    }
    private static Map<String,Object> relocation(Target target,String code){Map<String,Object> row=RelocationRegistry.rows.get(List.of(target.id,code));if(row==null)throw invalid("Actual relocation registry binding unavailable "+target.id+"/"+code);return row;}
    static Fixup dataFixup(Binding binding,String sectionId,String fieldId,String role,String fixupId){
        Request request=binding.request();if(request.route()!=Route.DATA_ABSOLUTE)throw invalid("Actual typed data relocation authority required");String kind=switch(request.target()){case T_LX->"R_X86_64_64";case T_LA->"R_AARCH64_ABS64";case T_LR->"R_RISCV_64";case T_WX->"IMAGE_REL_AMD64_ADDR64";case T_WA->"IMAGE_REL_ARM64_ADDR64";case T_MX->"X86_64_RELOC_UNSIGNED";case T_MA->"ARM64_RELOC_UNSIGNED";};
        if(Json.array(relocation(request.target(),kind).get("metadata_producer_binding")).isEmpty())throw invalid("Required exact static address relocation producer absent");return new Fixup(fixupId,Json.obj("kind","DATA","section_id",sectionId,"data_field_id",fieldId,"field_role",role),kind,request.objectSymbolId(),request.addend(),"ABSOLUTE",null,false);
    }
    /** Read a provisioned function_ref by exact protected descriptor and current module generation.
     * The expected numeric indices come from the admitted function/type registries, never a machine address. */
    static void emitFunctionRef(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Slot destination,Reg descriptorId,long typeIndex,long codeIdentity,Reg moduleGeneration,Label invalid){
        requireFunctionShape(operation,destination);if(typeIndex<0||codeIdentity<=0)throw invalid("Missing actual function/type registry identity");nonzero(b,descriptorId,invalid);nonzero(b,moduleGeneration,invalid);
        Reg root=directory(b,context,invalid),lock=directoryLock(b,root);Label bad=b.label("function-address-invalid"),ready=b.label("function-address-ready");acquire(b,lock);
        Reg descriptor=valueDescriptor(b,root,descriptorId,"function_ref",b.literal(typeIndex),bad);Reg payload=fixedPayload(b,root,descriptor,"FUNCTION_REF_PAYLOAD",bad);equal(b,field(b,payload,"FunctionRefPayload","code_identity"),b.literal(codeIdentity),bad);equal(b,field(b,payload,"FunctionRefPayload","module_generation"),moduleGeneration,bad);
        release(b,lock);b.jump(ready);b.mark(bad);release(b,lock);b.jump(invalid);b.mark(ready);b.move(destination.registers().get(0),descriptorId);
    }
    static void emitFunctionRef(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Slot destination,Reg descriptorId,long typeIndex,R8NativeHelperPlans.FunctionRegistry registry,Reg moduleGeneration,Label invalid){
        requireFunctionShape(operation,destination);emitFunctionRef(b,context,operation,destination,descriptorId,typeIndex,registry.codeIndex(R8TypedCore.text(operation.node().attributes(),"function_id")),moduleGeneration,invalid);
    }
    /** Resolve the unique preprovisioned descriptor when the immutable plan contains its code identity rather than descriptor ID. */
    static void lookupFunctionRef(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Slot destination,long typeIndex,long codeIdentity,Reg moduleGeneration,Label invalid){
        requireFunctionShape(operation,destination);lookupFunctionDescriptor(b,context,destination,typeIndex,codeIdentity,moduleGeneration,invalid);
    }
    static void lookupFunctionRef(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Slot destination,long typeIndex,R8NativeHelperPlans.FunctionRegistry registry,Reg moduleGeneration,Label invalid){
        requireFunctionShape(operation,destination);lookupFunctionDescriptor(b,context,destination,typeIndex,registry.codeIndex(R8TypedCore.text(operation.node().attributes(),"function_id")),moduleGeneration,invalid);
    }
    static void emitSymbolicFunctionConstant(R8WordBuilder b,NativeContext context,Slot destination,R8LogicalValue.SymbolicAddress value,Binding binding,long typeIndex,R8NativeHelperPlans.FunctionRegistry registry,Reg moduleGeneration,Label invalid){
        Request request=binding.request();if(request.target()!=b.target()||value.type().kind()!=TypeKind.FUNCTION_REF||!value.type().equals(destination.type())||destination.registers().size()!=1||value.addend().signum()!=0||request.addend().signum()!=0||!value.moduleId().equals(request.moduleId())||!value.symbolId().equals(request.logicalSymbolId()))throw invalid("Exact accepted symbolic function reference differs");lookupFunctionDescriptor(b,context,destination,typeIndex,registry.codeIndex(value.symbolId()),moduleGeneration,invalid);
    }
    private static void lookupFunctionDescriptor(R8WordBuilder b,NativeContext context,Slot destination,long typeIndex,long codeIdentity,Reg moduleGeneration,Label invalid){
        if(typeIndex<0||codeIdentity<=0)throw invalid("Missing actual function/type registry identity");nonzero(b,moduleGeneration,invalid);Reg root=directory(b,context,invalid),lock=directoryLock(b,root),result=b.literal(0),index=b.literal(0);
        Label bad=b.label("function-lookup-invalid"),loop=b.label("function-lookup-scan"),next=b.label("function-lookup-next"),match=b.label("function-lookup-match"),done=b.label("function-lookup-complete"),ready=b.label("function-lookup-ready");acquire(b,lock);R8NativeGuardLowering.Table descriptors=table(b,root,"DescriptorHeader",bad);
        b.mark(loop);b.branchZero(ult(b,index,descriptors.used()),done);Reg descriptor=row(b,descriptors,index,bad);Reg candidate=eq(b,field(b,descriptor,"DescriptorHeader","value_kind"),b.literal(R8NativeSidecars.enumCode("TYPE_KIND_CODE","function_ref")));candidate=and(b,candidate,eq(b,field(b,descriptor,"DescriptorHeader","state"),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"))));candidate=and(b,candidate,eq(b,field(b,descriptor,"DescriptorHeader","type_registry_index"),b.literal(typeIndex)));
        b.branchZero(candidate,next);Reg payload=fixedPayload(b,root,descriptor,"FUNCTION_REF_PAYLOAD",bad),matches=and(b,eq(b,field(b,payload,"FunctionRefPayload","code_identity"),b.literal(codeIdentity)),eq(b,field(b,payload,"FunctionRefPayload","module_generation"),moduleGeneration));b.branchZero(matches,next);b.jump(match);
        b.mark(match);constant(b,result,0,bad);Reg id=field(b,descriptor,"DescriptorHeader","descriptor_id");nonzero(b,id,bad);b.move(result,id);b.jump(next);
        b.mark(next);b.move(index,checkedAdd(b,index,b.literal(1),bad));b.jump(loop);b.mark(done);nonzero(b,result,bad);release(b,lock);b.jump(ready);b.mark(bad);release(b,lock);b.jump(invalid);b.mark(ready);b.move(destination.registers().get(0),result);
    }
    private static void requireFunctionShape(R8LegalIR.Operation op,Slot result){
        if(op.node()==null||!op.opcode().equals("function.address")||result.type().kind()!=TypeKind.FUNCTION_REF||result.registers().size()!=1||!result.type().equals(op.node().resultType())||!result.type().field("signature").equals(R8TypedCore.text(op.node().attributes(),"signature"))||!result.type().field("abi").equals(R8TypedCore.text(op.node().attributes(),"abi")))throw invalid("Exact accepted function.address signature/ABI/result differs");
    }
    /** A symbolic registered-reference constant is the already admitted nonowning descriptor, not the native address. */
    static void emitReferenceConstant(R8WordBuilder b,NativeContext context,Slot destination,R8LogicalValue.SymbolicAddress value,Binding binding,Reg descriptorId,long typeIndex,Reg allocationId,Reg generation,Reg symbolOffset,Label invalid){
        Request request=binding.request();if(request.target()!=b.target()||value.type().kind()!=TypeKind.REFERENCE||!value.type().equals(destination.type())||!value.type().field("ownership").equals("NONOWNING")||destination.registers().size()!=1||!value.moduleId().equals(request.moduleId())||!value.symbolId().equals(request.logicalSymbolId())||!value.addend().equals(request.addend())||typeIndex<0)throw invalid("Exact admitted registered symbolic reference differs");
        nonzero(b,descriptorId,invalid);nonzero(b,allocationId,invalid);nonzero(b,generation,invalid);Reg offset=symbolOffset;if(value.addend().signum()!=0){Reg magnitude=b.literal(value.addend().abs());offset=value.addend().signum()>0?checkedAdd(b,symbolOffset,magnitude,invalid):checkedSubtract(b,symbolOffset,magnitude,invalid);}
        Reg root=directory(b,context,invalid),lock=directoryLock(b,root);Label bad=b.label("symbolic-reference-invalid"),ready=b.label("symbolic-reference-ready");acquire(b,lock);R8NativeGuardLowering.Reference actual=reference(b,root,descriptorId,b.literal(typeIndex),bad);equal(b,actual.allocationId(),allocationId,bad);equal(b,actual.generation(),generation,bad);equal(b,actual.offset(),offset,bad);release(b,lock);b.jump(ready);b.mark(bad);release(b,lock);b.jump(invalid);b.mark(ready);b.move(destination.registers().get(0),descriptorId);
    }
    private static Imm u(long value,int bits){return new Imm(BigInteger.valueOf(value),bits,"UNSIGNED");}
    private static void identity(String value){if(value==null||value.isBlank())throw invalid("Actual symbolic identity required");}
}
