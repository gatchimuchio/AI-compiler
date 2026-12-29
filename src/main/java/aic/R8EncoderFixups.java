package aic;

import aic.R8MachineIR.*;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** DP13 admission of actual placed local and unresolved fixup sources before any machine-byte publication. */
final class R8EncoderFixups {
    private static final BigInteger ZERO=BigInteger.ZERO,ONE=BigInteger.ONE,WORD_MASK=ONE.shiftLeft(32).subtract(ONE);
    private R8EncoderFixups(){}

    record InstructionInput(R8BranchPlacement.LocalBinding local,R8BranchPlacement.LocalBinding pairedLocalOwner,
                            BigInteger unresolvedMask,Map<String,String> relocatedRoles,BigInteger localMask){
        InstructionInput{Objects.requireNonNull(unresolvedMask);Objects.requireNonNull(localMask);relocatedRoles=Collections.unmodifiableMap(new LinkedHashMap<>(relocatedRoles));}
        InstructionInput(R8BranchPlacement.LocalBinding local,R8BranchPlacement.LocalBinding pairedLocalOwner,BigInteger unresolvedMask,Map<String,String> relocatedRoles){this(local,pairedLocalOwner,unresolvedMask,relocatedRoles,ZERO);}
    }
    record LocalPlan(String id,String sectionId,long offset,int spanBytes,List<String> instructionIds,R8BranchPlacement.LocalBinding binding){
        LocalPlan{instructionIds=List.copyOf(instructionIds);Objects.requireNonNull(binding);}
    }
    record DataPatch(String intentId,String sectionId,long offset,int spanBytes,BigInteger mask){DataPatch{Objects.requireNonNull(mask);}}
    record Plan(Map<String,InstructionInput> instructions,List<LocalPlan> localPlans,List<DataPatch> dataPatches){
        Plan{instructions=Collections.unmodifiableMap(new LinkedHashMap<>(instructions));localPlans=List.copyOf(localPlans);dataPatches=List.copyOf(dataPatches);}
    }
    private record Origin(Instruction instruction,String functionId,Block block){}
    private record Located(Origin origin,R8BranchPlacement.Site site){Instruction instruction(){return origin.instruction();}}
    private record Coordinate(String section,long offset){}
    private static final class Input {
        R8BranchPlacement.LocalBinding local,paired;
        BigInteger localMask=ZERO,unresolved=ZERO;
        final Map<String,String> roles=new LinkedHashMap<>();
        InstructionInput freeze(){return new InstructionInput(local,paired,unresolved,roles,localMask);}
    }

    static Plan analyze(Target target,R8MachineIR.Module mir,R8BranchPlacement.Result placement,R8SymbolJson.Checkpoint checkpoint){
        Objects.requireNonNull(target);Objects.requireNonNull(mir);Objects.requireNonNull(placement);Objects.requireNonNull(checkpoint);
        if(!"PLACED_READY".equals(mir.stage())||!target.id.equals(mir.targetProfile().get("id"))||!R8Product.current().target(target).version().equals(mir.targetProfile().get("version"))||!mir.functions().equals(placement.functions()))throw encodeBad("Actual encode-ready MIR, target or placement functions differ");
        Map<String,Origin> original=origins(placement.originalFunctions(),checkpoint),actual=origins(mir.functions(),checkpoint);
        Map<String,Located> located=new LinkedHashMap<>();Map<Coordinate,Located> coordinates=new LinkedHashMap<>();Map<String,Input> inputs=new LinkedHashMap<>();
        for(var entry:actual.entrySet()){
            checkpoint.check();String id=entry.getKey();Origin source=entry.getValue();var site=placement.instructionSites().get(id);
            if(site==null||!source.block().sectionId().equals(site.sectionId())||site.offset()<0||site.length()!=R8BranchPlacement.shape(target,source.instruction()).size())throw encodeBad("Actual selected instruction placement geometry differs: "+id);
            Located member=new Located(source,site);located.put(id,member);if(coordinates.putIfAbsent(new Coordinate(site.sectionId(),site.offset()),member)!=null)throw encodeBad("Duplicate actual instruction start");inputs.put(id,new Input());
        }
        if(!located.keySet().equals(placement.instructionSites().keySet()))throw encodeBad("Actual instruction placement population differs");
        Map<String,Fixup> fixups=originalFixups(target,mir.symbolicFixups(),original,placement.dataFields(),checkpoint);
        Set<String> resolved=new LinkedHashSet<>();for(var binding:placement.localBindings())if(binding.resolvedSymbolicFixupId()!=null&&!resolved.add(binding.resolvedSymbolicFixupId()))throw bad("Duplicate actual resolved symbolic fixup identity");
        List<Map<String,Object>> normalized=R8BranchPlacement.normalizeAgain(target,placement,mir.symbolicFixups(),resolved,checkpoint);
        if(!normalized.equals(mir.relocationIntents()))throw bad("MIR unresolved relocation intents differ from actual adopted normalization");
        validateSpecialPairs(fixups,located,checkpoint);

        List<LocalPlan> locals=localPlans(target,placement,located,coordinates,inputs,fixups,original,checkpoint);
        Map<String,Map<String,Object>> registry=registry(target);Set<String> consumed=new LinkedHashSet<>(resolved);List<DataPatch> data=new ArrayList<>();
        for(Map<String,Object> row:normalized){
            checkpoint.check();String id=Json.text(row.get("id"));Fixup fix=fixups.get(id);if(fix==null||!consumed.add(id))throw bad("Actual unresolved relocation is orphaned or repeated: "+id);
            Map<String,Object> registered=registry.get(fix.kind());if(registered==null||!fix.kind().equals(row.get("kind")))throw bad("Actual unresolved relocation kind differs");
            String geometry=Json.text(Json.object(registered.get("geometry")).get("field_kind"));
            if("DATA".equals(fix.origin().get("kind")))data.add(dataPatch(placement,fix,row));
            else instructionPatch(target,fix,row,geometry,located,coordinates,inputs);
        }
        if(!consumed.equals(fixups.keySet()))throw bad("Actual symbolic fixup was neither resolved nor retained");
        Map<String,InstructionInput> frozen=new LinkedHashMap<>();for(var entry:inputs.entrySet())frozen.put(entry.getKey(),entry.getValue().freeze());return new Plan(frozen,locals,data);
    }

    private static Map<String,Origin> origins(List<MachineFunction> functions,R8SymbolJson.Checkpoint checkpoint){
        Map<String,Origin> result=new LinkedHashMap<>();Set<String> functionIds=new HashSet<>(),blockIds=new HashSet<>();
        for(MachineFunction function:functions){if(!functionIds.add(function.id()))throw encodeBad("Duplicate actual machine function");for(Block block:function.blocks()){
            if(!blockIds.add(block.id()))throw encodeBad("Duplicate actual machine block");for(Instruction i:block.instructions()){
                checkpoint.check();if(result.putIfAbsent(i.id(),new Origin(i,function.id(),block))!=null)throw encodeBad("Duplicate actual machine instruction identity: "+i.id());
            }
        }}return result;
    }
    private static Map<String,Map<String,Object>> registry(Target target){
        List<Map<String,Object>> rows=R8Product.current().linesAsset("DP13_FinalRelocationRegistry.jsonl");if(rows.size()!=100)throw bad("Exact relocation registry population differs");
        Map<String,Map<String,Object>> result=new LinkedHashMap<>();for(var row:rows)if(target.id.equals(row.get("target"))&&result.putIfAbsent(Json.text(row.get("name")),row)!=null)throw bad("Duplicate target relocation name");return result;
    }

    private static Map<String,Fixup> originalFixups(Target target,List<Fixup> fixes,Map<String,Origin> original,Map<String,R8BranchPlacement.DataField> data,R8SymbolJson.Checkpoint checkpoint){
        Map<String,Fixup> result=new LinkedHashMap<>();Set<List<String>> instructionRoles=new HashSet<>();
        for(Fixup fix:fixes){checkpoint.check();if(result.putIfAbsent(fix.id(),fix)!=null)throw bad("Actual symbolic fixup identity repeated");Map<String,Object> origin=fix.origin();
            if("INSTRUCTION".equals(origin.get("kind"))){
                if(!origin.keySet().equals(Set.of("kind","mir_id","opcode_id","operand_role")))throw bad("Actual symbolic instruction origin fields differ");
                String id=Json.text(origin.get("mir_id")),role=Json.text(origin.get("operand_role"));Origin source=original.get(id);
                if(source==null||!source.instruction().opcodeId().equals(origin.get("opcode_id"))||!instructionRoles.add(List.of(id,role)))throw bad("Actual original instruction or fixup role differs: "+fix.id());
                requireSymbolicOperand(fix,R8MirForms.roles(target,source.instruction()).get(role));
            }else if("DATA".equals(origin.get("kind"))){
                if(!origin.keySet().equals(Set.of("kind","section_id","data_field_id","field_role")))throw bad("Actual symbolic data origin fields differ");
                var field=data.get(Json.text(origin.get("data_field_id")));if(field==null||!field.sectionId().equals(origin.get("section_id")))throw bad("Actual original typed data field unavailable");
            }else throw bad("Unknown actual original symbolic fixup kind");
        }
        for(Origin owner:original.values())for(var role:R8MirForms.roles(target,owner.instruction()).entrySet()){
            checkpoint.check();String id=role.getValue() instanceof Symbol symbol?symbol.relocIntentId():role.getValue() instanceof Label label?label.relocIntentId():null;if(id==null)continue;
            Fixup fix=result.get(id);if(fix==null||!"INSTRUCTION".equals(fix.origin().get("kind"))||!owner.instruction().id().equals(fix.origin().get("mir_id"))||!role.getKey().equals(fix.origin().get("operand_role")))throw bad("Orphan actual original symbolic operand: "+id);
        }
        return result;
    }
    private static void requireSymbolicOperand(Fixup fix,Operand operand){
        if(operand instanceof Symbol s){if(!fix.id().equals(s.relocIntentId())||!fix.targetSymbolId().equals(s.symbolId()))throw bad("Symbolic fixup source symbol differs");}
        else if(operand instanceof Label l){if(!fix.id().equals(l.relocIntentId())||!fix.targetSymbolId().equals(l.labelId()))throw bad("Symbolic fixup source label differs");}
        else if(operand instanceof Mem m){if(m.displacement().signum()!=0)throw bad("Symbolic memory displacement must be a zero placeholder");}
        else if(operand instanceof Imm imm){if(imm.value().signum()!=0)throw bad("Symbolic immediate must be a zero placeholder");}
        else throw bad("Symbolic relocation role has no admitted value field: "+fix.id());
    }

    private static List<LocalPlan> localPlans(Target target,R8BranchPlacement.Result placement,Map<String,Located> located,Map<Coordinate,Located> coordinates,
                                              Map<String,Input> inputs,Map<String,Fixup> fixes,Map<String,Origin> original,R8SymbolJson.Checkpoint checkpoint){
        Map<String,String> veneerOwner=new LinkedHashMap<>();for(var binding:placement.localBindings())for(String veneer:binding.veneerIds())if(veneerOwner.putIfAbsent(veneer,binding.instructionId())!=null)throw bad("Actual veneer has multiple source instructions");
        Set<String> planIds=new HashSet<>();List<LocalPlan> result=new ArrayList<>();String isa=R8MirForms.isa(target);
        for(var binding:placement.localBindings()){
            checkpoint.check();Located member=located.get(binding.instructionId());if(member==null)throw bad("Actual local source instruction absent");Instruction instruction=member.instruction();var from=member.site();var landing=placement.labelSites().get(binding.targetLabelId());Input input=inputs.get(instruction.id());
            if(input.local!=null||input.paired!=null||landing==null||!instruction.opcodeId().equals(binding.selectedFormId())||!from.sectionId().equals(binding.sectionId())||!landing.sectionId().equals(binding.sectionId())||from.offset()!=binding.fromOffset()||landing.offset()!=binding.targetOffset())throw bad("Actual local selected form, membership or placement differs");
            long anchor=isa.equals("x86_64")?Math.addExact(from.offset(),from.length()):from.offset(),delta=Math.subtractExact(landing.offset(),anchor);if(delta!=binding.byteDelta())throw bad("Actual local displacement uses a different PC anchor");
            input.local=binding;List<String> members=new ArrayList<>();members.add(instruction.id());int span=from.length();Map<String,Operand> roles=R8MirForms.roles(target,instruction);
            if(isa.equals("riscv64")&&instruction.opcodeId().equals("auipc")){
                if(binding.veneerIds().size()!=1||from.length()!=4)throw bad("Actual promoted RV local pair requires its exact second instruction");
                Located second=coordinates.get(new Coordinate(from.sectionId(),Math.addExact(from.offset(),4)));if(second==null||!second.instruction().id().equals(binding.veneerIds().get(0)))throw bad("Actual promoted RV local pair placement differs");
                pairRegisters(target,member,second);var following=R8MirForms.roles(target,second.instruction());if(!(roles.get("address_high") instanceof Imm high)||!(following.get("imm12") instanceof Imm low))throw bad("Actual promoted RV local immediate roles differ");
                BigInteger d=BigInteger.valueOf(delta),upper=d.add(BigInteger.valueOf(2048)).shiftRight(12),lower=d.subtract(upper.shiftLeft(12));if(delta%4!=0||!fitsSigned(upper,20)||!fitsSigned(lower,12)||!upper.equals(high.value())||!lower.equals(low.value()))throw bad("Actual promoted RV local pair calculation differs");
                Input paired=inputs.get(second.instruction().id());if(paired.local!=null||paired.paired!=null)throw bad("Actual promoted RV local pair consumed twice");paired.paired=binding;
                input.localMask=roleMask(target,instruction,"address_high");paired.localMask=roleMask(target,second.instruction(),"imm12");members.add(second.instruction().id());span=8;
            }else{
                String role=null;for(var e:roles.entrySet())if(e.getValue() instanceof Label label&&label.relocIntentId()==null){if(role!=null||!label.labelId().equals(binding.targetLabelId())||!label.sectionId().equals(binding.sectionId()))throw bad("Actual local source label role differs");role=e.getKey();}
                if(role==null)throw bad("Actual local selected instruction lacks its target role");input.localMask=roleMask(target,instruction,role);if(input.localMask.signum()==0)throw bad("Actual local instruction has no admitted destination field");
            }
            String id=binding.resolvedSymbolicFixupId();if(id!=null){
                Fixup fix=fixes.get(id);if(fix==null||!"INSTRUCTION".equals(fix.origin().get("kind"))||!fix.targetSymbolId().equals(binding.targetLabelId()))throw bad("Actual resolved local symbolic origin differs");
                String originalId=Json.text(fix.origin().get("mir_id")),role=Json.text(fix.origin().get("operand_role"));Origin origin=original.get(originalId);
                if(origin==null||!lineage(instruction.id(),originalId,veneerOwner)||!(R8MirForms.roles(target,origin.instruction()).get(role) instanceof Label label)||!R8BranchPlacement.localOrdinary(target,fix,origin.instruction(),role,label))throw bad("Actual resolved symbolic source is not its original eligible local label");
            }else{
                id="local-"+Archive.sha256(("DP13-local:"+instruction.id()).getBytes(StandardCharsets.UTF_8));if(fixes.containsKey(id))throw bad("Generated local fixup identity overlaps an original symbolic identity");
            }
            if(!planIds.add(id))throw bad("Actual local fixup identity repeated");result.add(new LocalPlan(id,from.sectionId(),from.offset(),span,members,binding));
        }
        for(Located member:located.values())for(Operand operand:R8MirForms.roles(target,member.instruction()).values())if(operand instanceof Label label&&label.relocIntentId()==null&&inputs.get(member.instruction().id()).local==null)throw bad("Actual local operand was not bound to a local placement plan");
        return List.copyOf(result);
    }
    private static boolean lineage(String id,String origin,Map<String,String> owners){Set<String> seen=new HashSet<>();while(id!=null&&seen.add(id)){if(id.equals(origin))return true;id=owners.get(id);}return false;}
    private static boolean fitsSigned(BigInteger value,int bits){return value.compareTo(ONE.shiftLeft(bits-1).negate())>=0&&value.compareTo(ONE.shiftLeft(bits-1).subtract(ONE))<=0;}
    private static void pairRegisters(Target target,Located first,Located second){
        if(target!=Target.T_LR||!first.instruction().opcodeId().equals("auipc")||!second.instruction().opcodeId().equals("jalr")||first.site().length()!=4||second.site().length()!=4||!first.site().sectionId().equals(second.site().sectionId())||Math.addExact(first.site().offset(),4)!=second.site().offset()||!first.origin().functionId().equals(second.origin().functionId())||!first.origin().block().id().equals(second.origin().block().id())||Collections.disjoint(first.instruction().sourceIds(),second.instruction().sourceIds()))throw bad("Actual RV AUIPC/JALR pair membership differs");
        var a=R8MirForms.roles(target,first.instruction());var b=R8MirForms.roles(target,second.instruction());if(!(a.get("rd") instanceof Reg rd)||!(b.get("rs1") instanceof Reg base)||!R8MirForms.alias("riscv64",rd.register()).equals(R8MirForms.alias("riscv64",base.register())))throw bad("Actual RV pair base register differs");
    }

    /** Exact bit destination of a selected role, excluding all register and opcode bits from patch admission. */
    private static BigInteger roleMask(Target target,Instruction instruction,String role){
        R8MirForms.Form form=R8MirForms.form(target,instruction.opcodeId());Operand operand=R8MirForms.roles(target,instruction).get(role);if(operand==null||operand instanceof Reg)throw bad("Actual selected patch role is not an address/immediate field");
        Map<String,Object> definition=form.roles().stream().filter(r->role.equals(r.get("role"))).findFirst().orElseThrow(()->bad("Actual selected patch role unavailable"));
        if(form.x86()){
            R8BranchPlacement.Shape shape=R8BranchPlacement.shape(target,instruction);int offset,width;
            if(form.specialized()){
                if(form.roles().size()!=1||!Set.of("SYMBOL","LABEL_OR_SYMBOL").contains(definition.get("machine_operand"))||shape.relativeBytes()==0)throw bad("Actual specialized x86 patch role differs");offset=shape.relativeOffset();width=shape.relativeBytes();
            }else{
                Map<String,Object> pack=Json.object(form.variant().get("packing"));
                if(operand instanceof Mem mem){if(!mem.mode().equals("RIP_REL")||pack.get("modrm")==null||!role.equals(Json.object(pack.get("modrm")).get("rm_role"))||shape.displacementBytes()!=4)throw bad("Actual x86 memory patch must be its RIP-relative displacement");offset=shape.displacementOffset();width=shape.displacementBytes();}
                else if(pack.get("relative_field")!=null&&"LABEL_OR_SYMBOL".equals(definition.get("machine_operand"))){offset=shape.relativeOffset();width=shape.relativeBytes();}
                else if(pack.get("immediate_field")!=null&&role.equals(Json.object(pack.get("immediate_field")).get("role"))){offset=shape.immediateOffset();width=shape.immediateBytes();}
                else throw bad("Actual x86 patch role has no selected encoded field");
            }
            if(offset<0||width<=0||Math.addExact(offset,width)>shape.size())throw bad("Actual x86 selected field geometry differs");return bits(offset*8,width*8);
        }
        Map<String,Object> word=Json.object(form.payload().get("word")),fields=Json.object(word.get("fields"));BigInteger mask=ZERO;
        for(Object raw:Json.array(definition.get("source_fields"))){String name=Json.text(raw);if(operand instanceof Mem&&Set.of("rn","rs1").contains(name))continue;
            Map<String,Object> field=Json.object(fields.get(name));int lsb=number(field.get("lsb")),width=number(field.get("width"));if(lsb<0||width<=0||Math.addExact(lsb,width)>32)throw bad("Adopted word patch field geometry differs");BigInteger part=bits(lsb,width);if(mask.and(part).signum()!=0)throw bad("Adopted word patch role fields overlap");mask=mask.or(part);
        }
        BigInteger variable=hex(Json.text(word.get("variable_mask"))),fixed=hex(Json.text(word.get("fixed_mask")));if(mask.signum()==0||mask.andNot(variable).signum()!=0||mask.and(fixed).signum()!=0)throw bad("Actual word patch touches nonvariable opcode bits");return mask;
    }

    private static DataPatch dataPatch(R8BranchPlacement.Result placement,Fixup fix,Map<String,Object> row){
        var field=placement.dataFields().get(Json.text(fix.origin().get("data_field_id")));long offset=field.offset();int span=Math.toIntExact((field.widthBits()+7L)/8);
        Long prefix=placement.initialSectionBytes().get(field.sectionId());if(prefix==null||Math.addExact(offset,span)>prefix||!field.sectionId().equals(row.get("section_id"))||offset!=longNumber(row.get("offset")))throw bad("Actual typed data fixup is outside the materialized section prefix");
        BigInteger mask=patchMask(row,offset,span);if(mask.signum()==0||mask.bitCount()!=field.widthBits())throw bad("Actual typed data relocation field width differs");
        return new DataPatch(fix.id(),field.sectionId(),offset,span,mask);
    }
    private static void instructionPatch(Target target,Fixup fix,Map<String,Object> row,String geometry,Map<String,Located> located,Map<Coordinate,Located> coordinates,Map<String,Input> inputs){
        String sourceId=Json.text(fix.origin().get("mir_id")),role=Json.text(fix.origin().get("operand_role"));Located first=located.get(sourceId);
        if(first==null||!first.instruction().opcodeId().equals(fix.origin().get("opcode_id"))||!first.site().sectionId().equals(row.get("section_id")))throw bad("Actual unresolved instruction source placement differs");
        Map<String,Operand> roles=R8MirForms.roles(target,first.instruction());requireSymbolicOperand(fix,roles.get(role));if(R8MirForms.isa(target).equals("x86_64"))validateX86Relocation(target,fix,row,geometry,first,role,roles);
        if("RV_CALL_PAIR".equals(geometry)){
            Located second=coordinates.get(new Coordinate(first.site().sectionId(),Math.addExact(first.site().offset(),4)));if(second==null)throw bad("Actual RV unresolved CALL pair lacks its second instruction");pairRegisters(target,first,second);
            if(!(R8MirForms.roles(target,second.instruction()).get("imm12") instanceof Imm low)||low.value().signum()!=0)throw bad("Actual RV unresolved CALL low field must be its zero placeholder");
            BigInteger compound=patchMask(row,first.site().offset(),8),highMask=compound.and(WORD_MASK),lowMask=compound.shiftRight(32);
            if(!highMask.equals(roleMask(target,first.instruction(),role))||!lowMask.equals(roleMask(target,second.instruction(),"imm12")))throw bad("Actual RV unresolved CALL pair patch fields differ");
            assign(inputs.get(sourceId),role,fix.kind(),highMask);assign(inputs.get(second.instruction().id()),"imm12",fix.kind(),lowMask);
        }else{
            BigInteger mask=patchMask(row,first.site().offset(),first.site().length());
            if("ANNOTATION_ZERO_PATCH".equals(geometry)){if(mask.signum()!=0)throw bad("Actual zero-patch annotation carries a bit mask");}
            else if(!mask.equals(roleMask(target,first.instruction(),role)))throw bad("Actual relocation mask differs from the selected operand field: "+fix.id());
            assign(inputs.get(sourceId),role,fix.kind(),mask);
        }
    }
    private static void validateX86Relocation(Target target,Fixup fix,Map<String,Object> row,String geometry,Located first,String role,Map<String,Operand> roles){
        if("ANNOTATION_ZERO_PATCH".equals(geometry))return;String kind=fix.kind();Instruction instruction=first.instruction();var shape=R8BranchPlacement.shape(target,instruction);var form=R8MirForms.form(target,instruction.opcodeId());Operand operand=roles.get(role);
        boolean absolute=Set.of("R_X86_64_64","R_X86_64_32","R_X86_64_32S","IMAGE_REL_AMD64_ADDR64").contains(kind);
        if(absolute){if(operand instanceof Mem||shape.immediateBytes()==0)throw bad("Actual x86 absolute relocation needs its immediate address field");}
        else if(!form.specialized()&&!(operand instanceof Mem)&&!(shape.relativeBytes()>0&&(operand instanceof Symbol||operand instanceof Label)))throw bad("Actual x86 PC-relative relocation needs a RIP-relative memory or control-transfer target field");
        if(kind.startsWith("IMAGE_REL_AMD64_REL32")||kind.startsWith("X86_64_RELOC_SIGNED")){
            long tail=Math.subtractExact(Math.addExact(first.site().offset(),first.site().length()),Math.addExact(longNumber(row.get("offset")),4));
            if(kind.startsWith("IMAGE_REL_AMD64_REL32")){String suffix=kind.substring("IMAGE_REL_AMD64_REL32".length());int expected=suffix.isEmpty()?0:Integer.parseInt(suffix.substring(1));if(tail!=expected)throw bad("Actual COFF relocation suffix does not match selected instruction tail");}
            else if(!Set.of(0L,1L,2L,4L).contains(tail))throw bad("Actual Mach-O signed relocation tail is outside the adopted domain");
        }
        if(kind.equals("R_X86_64_GOTPC32_TLSDESC")){
            if(!instruction.opcodeId().equals("lea/64")||!(roles.get("dest") instanceof Reg destination)||!R8MirForms.alias("x86_64",destination.register()).equals("rax")||first.site().length()!=7||longNumber(row.get("offset"))!=first.site().offset()+3||fix.logicalAddend().signum()!=0||fix.pairGroup()==null)throw bad("Actual x86 TLS descriptor LEA is not the adopted RAX form");
        }
    }
    private static void validateSpecialPairs(Map<String,Fixup> fixes,Map<String,Located> located,R8SymbolJson.Checkpoint checkpoint){
        Map<String,List<Fixup>> groups=new LinkedHashMap<>();for(Fixup fix:fixes.values())if(fix.pairGroup()!=null)groups.computeIfAbsent(fix.pairGroup(),ignored->new ArrayList<>()).add(fix);
        for(Fixup fix:fixes.values()){
            checkpoint.check();String kind=fix.kind();boolean gd=kind.equals("R_X86_64_TLSGD"),descriptor=kind.equals("R_X86_64_GOTPC32_TLSDESC");
            boolean gdCall=kind.equals("R_X86_64_PLT32")&&"tls.gd.call.lp64".equals(fix.origin().get("opcode_id")),descriptorCall=kind.equals("R_X86_64_TLSDESC_CALL");
            if(gd||descriptor||gdCall||descriptorCall){
                if(fix.pairGroup()==null)throw bad("Actual TLS transition requires an exact pair identity");List<Fixup> pair=groups.get(fix.pairGroup());
                if(pair.size()!=2)throw bad("Actual TLS transition pair population differs");Fixup other=pair.get(0).id().equals(fix.id())?pair.get(1):pair.get(0);
                if(gd&&(!other.kind().equals("R_X86_64_PLT32")||!"tls.gd.call.lp64".equals(other.origin().get("opcode_id")))||descriptor&&!other.kind().equals("R_X86_64_TLSDESC_CALL")||gdCall&&!other.kind().equals("R_X86_64_TLSGD")||descriptorCall&&!other.kind().equals("R_X86_64_GOTPC32_TLSDESC"))throw bad("Actual TLS transition pair kinds differ");
                Fixup head=gd||descriptor?fix:other,tail=gd||descriptor?other:fix;Located a=located.get(head.origin().get("mir_id")),b=located.get(tail.origin().get("mir_id"));
                if(a==null||b==null||!a.site().sectionId().equals(b.site().sectionId())||Math.addExact(a.site().offset(),a.site().length())!=b.site().offset()||!a.origin().functionId().equals(b.origin().functionId())||Collections.disjoint(a.instruction().sourceIds(),b.instruction().sourceIds())||(descriptor||descriptorCall)&&head.logicalAddend().signum()!=0||tail.logicalAddend().signum()!=0)throw bad("Actual TLS transition source, adjacency or logical addend differs");
                if((descriptor||descriptorCall)&&!head.targetSymbolId().equals(tail.targetSymbolId()))throw bad("Actual TLS descriptor pair symbol differs");
            }
            if(kind.endsWith("SUBTRACTOR")){
                if(fix.pairGroup()==null)throw bad("Actual Mach subtractor lacks its exact unsigned peer");List<Fixup> pair=groups.get(fix.pairGroup());
                if(pair.size()!=2)throw bad("Actual Mach subtractor pair population differs");Fixup other=pair.get(0).id().equals(fix.id())?pair.get(1):pair.get(0);
                if(!other.kind().equals(kind.substring(0,kind.length()-"SUBTRACTOR".length())+"UNSIGNED")||!"DATA".equals(fix.origin().get("kind"))||!"DATA".equals(other.origin().get("kind"))||!fix.origin().get("data_field_id").equals(other.origin().get("data_field_id")))throw bad("Actual Mach subtractor pair typed field differs");
            }
        }
    }
    private static void assign(Input input,String role,String kind,BigInteger mask){
        if(input==null||input.roles.putIfAbsent(role,kind)!=null||input.localMask.and(mask).signum()!=0||input.unresolved.and(mask).signum()!=0)throw bad("Actual instruction patch overlaps another local or unresolved role");input.unresolved=input.unresolved.or(mask);
    }
    private static BigInteger patchMask(Map<String,Object> row,long sourceOffset,int span){
        long fieldOffset=Math.subtractExact(longNumber(row.get("offset")),sourceOffset);if(fieldOffset<0||fieldOffset>=span)throw bad("Actual relocation field offset lies outside its patch container");BigInteger result=ZERO;
        for(Object raw:Json.array(row.get("bitfield"))){Map<String,Object> slice=Json.object(raw);int byteOffset=number(slice.get("byte_offset")),bitOffset=number(slice.get("bit_offset")),width=number(slice.get("width")),value=number(slice.get("value_lsb"));
            if(byteOffset<0||bitOffset<0||bitOffset>=8||width<=0||value<0)throw bad("Actual normalized relocation slice geometry differs");int first=Math.toIntExact(Math.addExact(Math.multiplyExact(Math.addExact(fieldOffset,byteOffset),8),bitOffset));
            if(Math.addExact(first,width)>Math.multiplyExact(span,8))throw bad("Actual relocation slice exceeds its patch container");BigInteger part=bits(first,width);if(part.and(result).signum()!=0)throw bad("Actual relocation intent contains overlapping slices");result=result.or(part);
        }
        if(result.bitCount()!=number(row.get("width")))throw bad("Actual normalized relocation width differs from its bit slices");return result;
    }

    private static int number(Object value){return new BigInteger(Objects.requireNonNull(value).toString()).intValueExact();}
    private static long longNumber(Object value){return new BigInteger(Objects.requireNonNull(value).toString()).longValueExact();}
    private static BigInteger hex(String value){return new BigInteger(value.startsWith("0x")?value.substring(2):value,16);}
    private static BigInteger bits(int lsb,int width){return ONE.shiftLeft(width).subtract(ONE).shiftLeft(lsb);}

    private static AicException bad(String detail){return new AicException("E_RELOCATION",detail);}
    private static AicException encodeBad(String detail){return new AicException("E_ENCODE",detail);}
}
