package aic;

import aic.R8EvidenceStore.ContentRef;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;

/** Actual typed machine instructions shared by lowering, allocation, placement and encoding. */
final class R8MachineIR {
    static final String SCHEMA="DP12_MirContract.candidate.schema.json";
    private R8MachineIR(){}
    private static void require(boolean condition,String message){if(!condition)throw new AicException("E_SCHEMA",message);}
    private static void id(String value){require(value!=null&&!value.isBlank(),"Actual machine identity required");}
    private static Map<String,Object> optional(Object value){return value==null?R8StageJournal.na("No selected machine operand reference"):R8StageJournal.known(value);}
    record Register(String kind,String name,String registerClass,int widthBits){
        Register{require(Set.of("VIRTUAL","PHYSICAL").contains(kind)&&widthBits>0,"Exact machine register kind/width required");id(name);id(registerClass);}
        Map<String,Object> wire(){return Json.obj("kind",kind,"name",name,"register_class",registerClass,"width_bits",Integer.toString(widthBits));}
        boolean physical(){return kind.equals("PHYSICAL");}
        Register view(int width){return new Register(kind,name,registerClass,width);}
    }
    sealed interface Operand permits Reg,Imm,Mem,Label,Symbol {Map<String,Object> wire();}
    record Reg(Register register) implements Operand{
        Reg{Objects.requireNonNull(register);}
        public Map<String,Object> wire(){return Json.obj("kind","REGISTER","register",register.wire());}
    }
    record Imm(BigInteger value,int widthBits,String signedness) implements Operand{
        Imm{Objects.requireNonNull(value);require(widthBits>0&&Set.of("SIGNED","UNSIGNED","BIT_PATTERN").contains(signedness),"Exact machine immediate width and signedness required");}
        public Map<String,Object> wire(){return Json.obj("kind","IMMEDIATE","value",value.toString(),"width_bits",Integer.toString(widthBits),"signedness",signedness);}
    }
    record Mem(Register base,Register index,int scale,BigInteger displacement,int widthBits,int alignmentBytes,String addressSpace,String mode) implements Operand{
        Mem{Objects.requireNonNull(displacement);require(Set.of(1,2,4,8).contains(scale)&&widthBits>0&&alignmentBytes>0&&(alignmentBytes&(alignmentBytes-1))==0,"Exact machine memory width/alignment/scale required");require(Set.of("STACK","STATIC","HEAP","TLS","REGISTERED_EXTERN","USER_REGION","CODE").contains(addressSpace),"Unregistered machine address space");id(mode);}
        public Map<String,Object> wire(){return Json.obj("kind","MEMORY","base",optional(base==null?null:base.wire()),"index",optional(index==null?null:index.wire()),"scale",Integer.toString(scale),"displacement",displacement.toString(),"width_bits",Integer.toString(widthBits),"alignment_bytes",Integer.toString(alignmentBytes),"address_space",addressSpace,"mode",mode);}
    }
    record Label(String labelId,String sectionId,String relocIntentId) implements Operand{
        Label{id(labelId);id(sectionId);if(relocIntentId!=null)id(relocIntentId);}
        public Map<String,Object> wire(){return Json.obj("kind","LABEL","label_id",labelId,"section_id",sectionId,"reloc",optional(relocIntentId));}
    }
    record Symbol(String symbolId,String relocIntentId) implements Operand{
        Symbol{id(symbolId);id(relocIntentId);}
        public Map<String,Object> wire(){return Json.obj("kind","SYMBOL","symbol_id",symbolId,"reloc_intent_id",relocIntentId);}
    }
    record Effect(String kind,String target){
        Effect{require(Set.of("REGISTER_CLOBBER","FLAGS_READ","FLAGS_WRITE","MEMORY_READ","MEMORY_WRITE","CONTROL_FLOW","CALL","RETURN","BARRIER","TRAP","RUNTIME_EFFECT").contains(kind),"Unregistered machine implicit effect");id(target);}
        Map<String,Object> wire(){return Json.obj("kind",kind,"target",target);}
    }
    record Instruction(String id,String mnemonic,String opcodeId,List<Operand> operands,List<String> features,List<Register> defs,List<Register> uses,
                       List<Effect> implicitEffects,List<String> sourceIds,List<String> chargeSiteIds){
        Instruction{R8MachineIR.id(id);R8MachineIR.id(mnemonic);R8MachineIR.id(opcodeId);operands=List.copyOf(operands);features=List.copyOf(features);defs=List.copyOf(defs);uses=List.copyOf(uses);implicitEffects=List.copyOf(implicitEffects);sourceIds=List.copyOf(sourceIds);chargeSiteIds=List.copyOf(chargeSiteIds);}
        Map<String,Object> wire(){return Json.obj("id",id,"mnemonic",mnemonic,"opcode_id",opcodeId,"operands",operands.stream().map(Operand::wire).toList(),"features",features,"defs",defs.stream().map(Register::wire).toList(),"uses",uses.stream().map(Register::wire).toList(),"implicit_effects",implicitEffects.stream().map(Effect::wire).toList(),"source_ids",sourceIds,"charge_site_ids",chargeSiteIds);}
        Instruction registers(Function<Register,Register> replacement){
            List<Operand> actual=new ArrayList<>();for(Operand op:operands){
                if(op instanceof Reg r)actual.add(new Reg(replacement.apply(r.register())));
                else if(op instanceof Mem m)actual.add(new Mem(m.base()==null?null:replacement.apply(m.base()),m.index()==null?null:replacement.apply(m.index()),m.scale(),m.displacement(),m.widthBits(),m.alignmentBytes(),m.addressSpace(),m.mode()));
                else actual.add(op);
            }return new Instruction(id,mnemonic,opcodeId,actual,features,defs.stream().map(replacement).toList(),uses.stream().map(replacement).toList(),implicitEffects,sourceIds,chargeSiteIds);
        }
    }
    record Block(String id,String sectionId,List<String> labels,List<String> incomingEdges,List<String> successorEdges,List<Instruction> instructions){
        Block{R8MachineIR.id(id);R8MachineIR.id(sectionId);labels=List.copyOf(labels);incomingEdges=List.copyOf(incomingEdges);successorEdges=List.copyOf(successorEdges);instructions=List.copyOf(instructions);}
        Map<String,Object> wire(){return Json.obj("id",id,"section_id",sectionId,"labels",labels,"incoming_edges",incomingEdges,"successor_edges",successorEdges,"instructions",instructions.stream().map(Instruction::wire).toList());}
        Block withInstructions(List<Instruction> actual){return new Block(id,sectionId,labels,incomingEdges,successorEdges,actual);}
    }
    record MachineFunction(String id,ContentRef signatureRef,Map<String,Object> abiProfile,ContentRef frameRef,List<Block> blocks){
        MachineFunction{R8MachineIR.id(id);Objects.requireNonNull(signatureRef);abiProfile=Map.copyOf(abiProfile);Objects.requireNonNull(frameRef);blocks=List.copyOf(blocks);}
        Map<String,Object> wire(){return Json.obj("id",id,"signature_ref",signatureRef.wire(),"abi_profile",abiProfile,"frame_ref",frameRef.wire(),"blocks",blocks.stream().map(Block::wire).toList());}
        MachineFunction withBlocks(ContentRef actualFrame,List<Block> actual){return new MachineFunction(id,signatureRef,abiProfile,actualFrame,actual);}
    }
    record Fixup(String id,Map<String,Object> origin,String kind,String targetSymbolId,BigInteger logicalAddend,String pcAnchorKind,String pairGroup,boolean relaxationAllowed){
        Fixup{R8MachineIR.id(id);origin=Map.copyOf(origin);R8MachineIR.id(kind);R8MachineIR.id(targetSymbolId);Objects.requireNonNull(logicalAddend);R8MachineIR.id(pcAnchorKind);}
        Map<String,Object> wire(){return Json.obj("id",id,"origin",origin,"kind",kind,"target_symbol_id",targetSymbolId,"logical_addend",logicalAddend.toString(),"pc_anchor_kind",pcAnchorKind,"pair_group",optional(pairGroup),"relaxation_allowed",relaxationAllowed);}
    }
    record Module(Map<String,Object> targetProfile,ContentRef sourceRef,Map<String,Object> semanticProfile,String stage,List<ContentRef> sections,List<MachineFunction> functions,
                  List<ContentRef> globals,List<ContentRef> imports,List<ContentRef> exceptionFrames,ContentRef sourceMap,List<Map<String,Object>> relocationIntents,List<ContentRef> passRecords,List<Fixup> symbolicFixups){
        Module{targetProfile=Map.copyOf(targetProfile);Objects.requireNonNull(sourceRef);semanticProfile=Map.copyOf(semanticProfile);require(Set.of("VIRTUAL","PHYSICAL","PLACED_READY").contains(stage),"Unknown actual MIR stage");sections=List.copyOf(sections);functions=List.copyOf(functions);globals=List.copyOf(globals);imports=List.copyOf(imports);exceptionFrames=List.copyOf(exceptionFrames);Objects.requireNonNull(sourceMap);relocationIntents=List.copyOf(relocationIntents);passRecords=List.copyOf(passRecords);symbolicFixups=List.copyOf(symbolicFixups);require(stage.equals("PLACED_READY")||relocationIntents.isEmpty(),"Physical relocation offset cannot precede placement");}
        Map<String,Object> wire(){return Json.obj("schema","AIC.MIR/1","target_profile",targetProfile,"source_ref",sourceRef.wire(),"semantic_profile",semanticProfile,"stage",stage,"sections",wires(sections),"functions",functions.stream().map(MachineFunction::wire).toList(),"globals",wires(globals),"imports",wires(imports),"exception_frames",wires(exceptionFrames),"sourcemap",sourceMap.wire(),"relocation_intents",relocationIntents,"pass_records",wires(passRecords),"symbolic_fixups",symbolicFixups.stream().map(Fixup::wire).toList());}
        Module next(String actualStage,List<MachineFunction> actualFunctions,List<Map<String,Object>> actualIntents,List<ContentRef> actualPasses,ContentRef actualSourceMap){return new Module(targetProfile,sourceRef,semanticProfile,actualStage,sections,actualFunctions,globals,imports,exceptionFrames,actualSourceMap,actualIntents,actualPasses,symbolicFixups);}
    }
    private static List<Map<String,Object>> wires(List<ContentRef> refs){return refs.stream().map(ContentRef::wire).toList();}
    static ContentRef retain(R8EvidenceStore store,String id,Module actual){return store.putJson(id,SCHEMA,"MIRModule",actual.wire());}
}
