package aic;

import aic.R8MachineIR.*;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.util.*;
import java.util.function.Supplier;

/** Actual machine-form geometry, monotone local branch placement and typed unresolved fixups. */
final class R8BranchPlacement {
    record DataField(String sectionId,long offset,int widthBits,int alignmentBytes,String signedness){DataField{if(sectionId==null||offset<0||widthBits<=0||alignmentBytes<=0||Integer.bitCount(alignmentBytes)!=1||!Set.of("SIGNED","UNSIGNED","BIT_PATTERN").contains(signedness))throw bad("Invalid actual typed data field");}}
    record DataLabel(String sectionId,long offset,String dataFieldId){DataLabel{if(sectionId==null||sectionId.isBlank()||offset<0||dataFieldId==null||dataFieldId.isBlank())throw bad("Invalid actual typed data label");}}
    record Shape(int size,int displacementOffset,int displacementBytes,int immediateOffset,int immediateBytes,int relativeOffset,int relativeBytes){ }
    record Site(String sectionId,long offset,int length){ }
    record LabelSite(String sectionId,long offset,String blockId){ }
    record LocalBinding(String instructionId,String selectedFormId,String targetLabelId,String sectionId,long fromOffset,long targetOffset,long byteDelta,int promotionRank,List<String> sourceEdgeIds,List<String> veneerIds,String resolvedSymbolicFixupId){LocalBinding{sourceEdgeIds=List.copyOf(sourceEdgeIds);veneerIds=List.copyOf(veneerIds);}}
    record Result(List<MachineFunction> functions,Map<String,Long> sectionBytes,Map<String,Site> instructionSites,Map<String,LabelSite> labelSites,List<LocalBinding> localBindings,List<Map<String,Object>> relocationIntents,int promotionIterations,
                  List<MachineFunction> originalFunctions,List<Fixup> symbolicFixups,Map<String,Long> initialSectionBytes,Map<String,DataField> dataFields,Map<String,DataLabel> dataLabels,List<String> generatedVeneerIds,long objectByteLimit){
        Result{functions=List.copyOf(functions);sectionBytes=Collections.unmodifiableMap(new LinkedHashMap<>(sectionBytes));instructionSites=Collections.unmodifiableMap(new LinkedHashMap<>(instructionSites));labelSites=Collections.unmodifiableMap(new LinkedHashMap<>(labelSites));localBindings=List.copyOf(localBindings);relocationIntents=List.copyOf(relocationIntents);
            originalFunctions=List.copyOf(originalFunctions);symbolicFixups=List.copyOf(symbolicFixups);initialSectionBytes=Collections.unmodifiableMap(new LinkedHashMap<>(initialSectionBytes));dataFields=Collections.unmodifiableMap(new LinkedHashMap<>(dataFields));dataLabels=Collections.unmodifiableMap(new LinkedHashMap<>(dataLabels));generatedVeneerIds=List.copyOf(generatedVeneerIds);}
    }
    private record Layout(Map<String,Long> sectionBytes,Map<String,Site> sites,Map<String,LabelSite> labels,Map<String,Block> owners){ }
    private record LongRv(String firstId,String secondId,Label target,Register rd,Register temporary){ }
    private static final BigInteger ONE=BigInteger.ONE;
    static Shape shape(Target target,Instruction instruction){
        R8MirForms.Form f=R8MirForms.form(target,instruction.opcodeId());Map<String,Operand> roles=R8MirForms.roles(target,instruction);
        for(Operand operand:instruction.operands()){
            if(operand instanceof Reg r)R8MirForms.physicalCode(f.isa(),r.register());else if(operand instanceof Mem m){if(m.base()!=null)R8MirForms.physicalCode(f.isa(),m.base());if(m.index()!=null)R8MirForms.physicalCode(f.isa(),m.index());}
        }
        if(!f.x86())return new Shape(4,-1,0,-1,0,-1,0);
        if(f.specialized()){
            Map<String,Object> specialized=Json.object(f.payload().get("specialized_form"));int size=specialized.get("size_bytes")!=null?number(specialized.get("size_bytes")):number(Json.object(specialized.get("fixed_example")).get("size_bytes"));
            if(specialized.get("field")!=null){Map<String,Object> field=Json.object(specialized.get("field"));return new Shape(size,-1,0,-1,0,number(field.get("offset")),number(field.get("width")));}return new Shape(size,-1,0,-1,0,-1,0);
        }
        Map<String,Object> pack=Json.object(f.variant().get("packing"));boolean rex=Boolean.TRUE.equals(pack.get("rex_w"));
        for(Operand operand:instruction.operands()){
            if(operand instanceof Reg x){Register r=x.register();int code=R8MirForms.physicalCode(f.isa(),r);String n=r.name().toLowerCase(Locale.ROOT);if(Set.of("ah","bh","ch","dh").contains(n))throw bad("Explicit legacy high byte excluded from exact form");rex|=code>=8||!R8MirForms.vectorRegister(r)&&r.widthBits()==8&&code>=4;}
            if(operand instanceof Mem m){if(m.base()!=null)rex|=R8MirForms.physicalCode(f.isa(),m.base())>=8;if(m.index()!=null)rex|=R8MirForms.physicalCode(f.isa(),m.index())>=8;}
        }
        int size=Json.array(pack.get("legacy_prefix_bytes")).size()+Json.array(pack.get("opcode_bytes")).size()+(rex?1:0);int dispAt=-1,dispBytes=0,immAt=-1,immBytes=0,relAt=-1,relBytes=0;
        if(pack.get("modrm")!=null){
            Map<String,Object> modrm=Json.object(pack.get("modrm"));size++;Operand rm=roles.get(Json.text(modrm.get("rm_role")));
            if(rm instanceof Mem m){
                if(m.mode().equals("RIP_REL")){if(m.base()!=null||m.index()!=null||m.scale()!=1||!fitsSigned(m.displacement(),32))throw bad("Invalid exact RIP-relative address form");dispBytes=4;}
                else{if(m.base()==null||m.index()==null&&m.scale()!=1||!fitsSigned(m.displacement(),32))throw bad("Exact x86 base-index/displacement address required");int base=R8MirForms.physicalCode(f.isa(),m.base());if(m.index()!=null&&R8MirForms.physicalCode(f.isa(),m.index())==4)throw bad("RSP cannot be x86 index");if((base&7)==4||m.index()!=null)size++;dispBytes=m.displacement().signum()==0&&(base&7)!=5?0:fitsSigned(m.displacement(),8)?1:4;}
                if(dispBytes!=0){dispAt=size;size+=dispBytes;}
            }else if(!(rm instanceof Reg))throw bad("Exact ModRM r/m operand unavailable");
        }
        if(pack.get("immediate_field")!=null){Map<String,Object> immediate=Json.object(pack.get("immediate_field"));immAt=size;immBytes=number(immediate.get("encoded_bits"))/8;size+=immBytes;}
        if(pack.get("relative_field")!=null){Map<String,Object> relative=Json.object(pack.get("relative_field"));relAt=size;relBytes=number(relative.get("width_bits"))/8;size+=relBytes;}
        if(size<1||size>15)throw bad("Selected x86 instruction length outside architectural bound");return new Shape(size,dispAt,dispBytes,immAt,immBytes,relAt,relBytes);
    }
    static Result place(Target target,List<MachineFunction> functions,List<Fixup> fixups,Map<String,Long> initialSectionBytes,Map<String,DataField> dataFields,long objectByteLimit,Supplier<String> ids,R8SymbolJson.Checkpoint checkpoint){
        return place(target,functions,fixups,initialSectionBytes,dataFields,Map.of(),objectByteLimit,ids,checkpoint);
    }
    static Result place(Target target,List<MachineFunction> functions,List<Fixup> fixups,Map<String,Long> initialSectionBytes,Map<String,DataField> dataFields,Map<String,DataLabel> dataLabels,long objectByteLimit,Supplier<String> ids,R8SymbolJson.Checkpoint checkpoint){
        if(objectByteLimit<=0)throw bad("Actual object size limit required");List<MachineFunction> working=new ArrayList<>();Map<String,Integer> ranks=new LinkedHashMap<>();Map<String,LongRv> longRv=new LinkedHashMap<>();Map<String,List<String>> veneerIds=new LinkedHashMap<>();Map<String,String> resolved=new LinkedHashMap<>();List<String> generated=new ArrayList<>();String isa=R8MirForms.isa(target);
        Map<String,Fixup> byFix=new LinkedHashMap<>();for(Fixup fix:fixups)if(byFix.putIfAbsent(fix.id(),fix)!=null)throw bad("Duplicate symbolic fixup identity");Layout initialLayout=layout(target,functions,initialSectionBytes,dataFields,dataLabels,objectByteLimit,checkpoint);
        // A short local x86 branch is an initial candidate only; promotion never shrinks it later.
        for(MachineFunction fn:functions){List<Block> blocks=new ArrayList<>();for(Block block:fn.blocks()){List<Instruction> body=new ArrayList<>();for(Instruction i:block.instructions()){
            String form=i.opcodeId();Map<String,Operand> roles=R8MirForms.roles(target,i);boolean locallyResolved=false;
            for(Operand value:roles.values()){
                if(value instanceof Label label&&dataLabels.containsKey(label.labelId())||value instanceof Symbol symbol&&dataLabels.containsKey(symbol.symbolId()))validateDataTarget(target,i,value,dataFields,dataLabels);
                else if(literalForm(form)&&(value instanceof Label label&&(label.sectionId().equals(block.sectionId())||initialLayout.labels().containsKey(label.labelId()))||value instanceof Symbol symbol&&initialLayout.labels().containsKey(symbol.symbolId())))throw bad("Actual internal literal target must be a typed data label");
            }
            for(var operand:new ArrayList<>(roles.entrySet()))if(operand.getValue() instanceof Label label&&label.relocIntentId()!=null&&label.sectionId().equals(block.sectionId())&&initialLayout.labels().containsKey(label.labelId())){
                Fixup fix=byFix.get(label.relocIntentId());if(fix!=null&&localOrdinary(target,fix,i,operand.getKey(),label)){roles.put(operand.getKey(),new Label(label.labelId(),label.sectionId(),null));resolved.put(i.id(),fix.id());locallyResolved=true;}
            }
            if(isa.equals("x86_64")&&roles.get("target") instanceof Label label&&label.relocIntentId()==null&&label.sectionId().equals(block.sectionId())){
                if(form.equals("jmp.rel32/rel32"))form="jmp.rel8/rel8";if(form.equals("jcc.rel32/rel32"))form="jcc.rel8/rel8";
            }body.add(form.equals(i.opcodeId())&&!locallyResolved?i:replace(target,i,form,roles));}blocks.add(block.withInstructions(body));}working.add(fn.withBlocks(fn.frameRef(),blocks));}
        int iterations=0;Layout layout;
        while(true){checkpoint.check();layout=layout(target,working,initialSectionBytes,dataFields,dataLabels,objectByteLimit,checkpoint);boolean promoted=false;List<MachineFunction> next=new ArrayList<>();
            for(MachineFunction fn:working){List<Block> blocks=new ArrayList<>();for(int bi=0;bi<fn.blocks().size();bi++){
                Block block=fn.blocks().get(bi);List<Instruction> body=new ArrayList<>();for(Instruction i:block.instructions()){
                    checkpoint.check();Map<String,Operand> roles=R8MirForms.roles(target,i);Label label=label(roles);if(label==null||label.relocIntentId()!=null||!label.sectionId().equals(block.sectionId())){body.add(i);continue;}
                    LabelSite landing=requiredLabel(layout,label);Site from=layout.sites().get(i.id());long delta=landing.offset()-from.offset();String form=i.opcodeId();int rank=ranks.getOrDefault(i.id(),0);
                    if(isa.equals("x86_64")&&form.endsWith("/rel8")&&!fitsSigned(BigInteger.valueOf(delta-from.length()),8)){
                        String longer=form.startsWith("jmp")?"jmp.rel32/rel32":"jcc.rel32/rel32";body.add(replace(target,i,longer,roles));ranks.put(i.id(),rank+1);promoted=true;continue;
                    }
                    if(isa.equals("aarch64")&&a64Conditional(form)&&!fitsA64Conditional(form,delta)){
                        Label fallthrough=fallthrough(fn,bi,i,block);Map<String,Operand> inverse=new LinkedHashMap<>(roles);inverse.put("pc_target",fallthrough);String inverseForm=invertA64(form,inverse);
                        body.add(replace(target,i,inverseForm,inverse));String id=ids.get();generated.add(id);body.add(R8MirForms.direct(target,"b",Map.of("pc_target",label),id,i.sourceIds(),List.of()));ranks.put(i.id(),rank+1);veneerIds.put(i.id(),List.of(id));if(resolved.containsKey(i.id()))resolved.put(id,resolved.remove(i.id()));promoted=true;continue;
                    }
                    if(isa.equals("riscv64")&&rvConditional(form)&&!fitsScaled(delta,13,2)){
                        Label fallthrough=fallthrough(fn,bi,i,block);Map<String,Operand> inverse=new LinkedHashMap<>(roles);inverse.put("pc_target",fallthrough);body.add(replace(target,i,invertRv(form),inverse));String id=ids.get();generated.add(id);body.add(R8MirForms.direct(target,"jal",Map.of("rd",new Reg(R8MirForms.physical("x0",64,"GPR")),"pc_target",label),id,i.sourceIds(),List.of()));ranks.put(i.id(),rank+1);veneerIds.put(i.id(),List.of(id));if(resolved.containsKey(i.id()))resolved.put(id,resolved.remove(i.id()));promoted=true;continue;
                    }
                    if(isa.equals("riscv64")&&form.equals("jal")&&!fitsScaled(delta,21,2)){
                        Register scratch=R8MirForms.physical("x5",64,"GPR");requireVeneerScratch(fn,block,i,scratch);Register rd=((Reg)roles.get("rd")).register();String second=ids.get();generated.add(second);LongRv pair=new LongRv(i.id(),second,label,rd,scratch);longRv.put(i.id(),pair);
                        body.add(auipc(target,i,scratch,0));body.add(jalr(target,i,second,rd,scratch,0));ranks.put(i.id(),rank+1);veneerIds.put(i.id(),List.of(second));promoted=true;continue;
                    }
                    body.add(i);
                }blocks.add(block.withInstructions(body));}next.add(fn.withBlocks(fn.frameRef(),blocks));}
            if(!promoted)break;working=next;iterations=Math.addExact(iterations,1);if(iterations>Math.multiplyExact(3,Math.max(1,layout.sites().size())))throw bad("Monotone branch promotion bound exceeded");
        }
        working=materializeRv(target,working,longRv,layout);layout=layout(target,working,initialSectionBytes,dataFields,dataLabels,objectByteLimit,checkpoint);
        List<LocalBinding> local=localBindings(target,working,layout,ranks,veneerIds,longRv,resolved,checkpoint);List<Map<String,Object>> intents=fixups(target,working,fixups,layout,dataFields,new LinkedHashSet<>(resolved.values()),checkpoint);
        return new Result(working,layout.sectionBytes(),layout.sites(),layout.labels(),local,intents,iterations,functions,fixups,initialSectionBytes,dataFields,dataLabels,generated,objectByteLimit);
    }
    /** DP13 re-observes final coordinates and uses the same adopted registry normalization as the actual placement producer. */
    static List<Map<String,Object>> normalizeAgain(Target target,Result placed,List<Fixup> symbolic,Set<String> resolved,R8SymbolJson.Checkpoint checkpoint){
        if(!placed.symbolicFixups().equals(symbolic))throw new AicException("E_RELOCATION","Placed symbolic fixup origin population differs from actual producer");
        Iterator<String> generated=placed.generatedVeneerIds().iterator();Result actual=place(target,placed.originalFunctions(),symbolic,placed.initialSectionBytes(),placed.dataFields(),placed.dataLabels(),placed.objectByteLimit(),()->{if(!generated.hasNext())throw new AicException("E_ENCODE","Actual promoted veneer identity absent");return generated.next();},checkpoint);
        if(generated.hasNext()||!actual.functions().equals(placed.functions())||!actual.sectionBytes().equals(placed.sectionBytes())||!actual.instructionSites().equals(placed.instructionSites())||!actual.labelSites().equals(placed.labelSites())||!actual.localBindings().equals(placed.localBindings())||actual.promotionIterations()!=placed.promotionIterations())throw new AicException("E_ENCODE","Actual placement geometry or promoted source changed before encoding");
        Set<String> localFixups=new LinkedHashSet<>();for(LocalBinding binding:actual.localBindings())if(binding.resolvedSymbolicFixupId()!=null&&!localFixups.add(binding.resolvedSymbolicFixupId()))throw new AicException("E_RELOCATION","Actual resolved symbolic fixup repeated");
        if(!localFixups.equals(resolved)||!actual.relocationIntents().equals(placed.relocationIntents()))throw new AicException("E_RELOCATION","Actual relocation normalization or resolved source population changed before encoding");
        return actual.relocationIntents();
    }
    private static Layout layout(Target target,List<MachineFunction> functions,Map<String,Long> initial,Map<String,DataField> fields,Map<String,DataLabel> dataLabels,long bound,R8SymbolJson.Checkpoint checkpoint){
        Map<String,Long> section=new LinkedHashMap<>(initial);for(var e:section.entrySet())if(e.getValue()==null||e.getValue()<0)throw bad("Invalid fixed section prefix size: "+e.getKey());Map<String,Site> sites=new LinkedHashMap<>();Map<String,LabelSite> labels=new LinkedHashMap<>();Map<String,Block> owners=new LinkedHashMap<>();boolean word=!R8MirForms.isa(target).equals("x86_64");
        for(var entry:dataLabels.entrySet()){
            checkpoint.check();DataLabel label=entry.getValue();DataField field=fields.get(label.dataFieldId());Long prefix=section.get(label.sectionId());
            if(entry.getKey()==null||entry.getKey().isBlank()||field==null||prefix==null||!field.sectionId().equals(label.sectionId())||field.offset()!=label.offset()||label.offset()%field.alignmentBytes()!=0||Math.addExact(label.offset(),(field.widthBits()+7L)/8)>prefix)throw bad("Actual data label does not denote a typed prefix field");
            labels.put(entry.getKey(),new LabelSite(label.sectionId(),label.offset(),null));
        }
        for(MachineFunction function:functions)for(Block block:function.blocks()){
            checkpoint.check();long offset=section.getOrDefault(block.sectionId(),0L);if(word&&offset%4!=0)throw bad("Actual A64/RV instruction section prefix is not four-byte aligned");
            for(String label:block.labels())if(labels.putIfAbsent(label,new LabelSite(block.sectionId(),offset,block.id()))!=null)throw bad("Duplicate actual placed label "+label);
            for(Instruction i:block.instructions()){checkpoint.check();int length=shape(target,i).size();if(sites.putIfAbsent(i.id(),new Site(block.sectionId(),offset,length))!=null)throw bad("Duplicate actual machine instruction identity");owners.put(i.id(),block);offset=Math.addExact(offset,length);if(offset>bound)throw bad("Actual machine section exceeds admitted size limit");}
            section.put(block.sectionId(),offset);
        }long total=0;for(long count:section.values()){total=Math.addExact(total,count);if(total>bound)throw bad("Placed machine section bytes exceed admitted object limit");}return new Layout(section,sites,labels,owners);
    }
    private static Instruction replace(Target target,Instruction from,String form,Map<String,Operand> roles){return R8MirForms.direct(target,form,roles,from.id(),from.sourceIds(),from.chargeSiteIds());}
    private static boolean literalForm(String form){return form.startsWith("ldr.literal.")||form.equals("ldrsw.literal");}
    private static void validateDataTarget(Target target,Instruction instruction,Operand operand,Map<String,DataField> fields,Map<String,DataLabel> labels){
        String id=operand instanceof Label l?l.labelId():((Symbol)operand).symbolId();DataLabel label=labels.get(id);DataField field=fields.get(label.dataFieldId());String form=instruction.opcodeId();
        if(operand instanceof Label l&&!l.sectionId().equals(label.sectionId()))throw bad("Actual data target section differs");
        if(instruction.implicitEffects().stream().anyMatch(e->Set.of("CONTROL_FLOW","CALL","RETURN").contains(e.kind()))||form.startsWith("jmp.")||form.startsWith("jcc.")||form.startsWith("call.")||form.equals("jal")||form.equals("jalr")||form.equals("b")||form.equals("bl")||a64Conditional(form)||rvConditional(form))throw bad("Control flow cannot target a typed data label");
        if(operand instanceof Label l&&l.relocIntentId()==null&&(!R8MirForms.isa(target).equals("aarch64")||!form.equals("adr")&&!literalForm(form)))throw bad("Local data address requires exact admitted ADR or literal form");
        if(literalForm(form)){
            int bytes=switch(form){case "ldr.literal.4","ldr.literal.s","ldrsw.literal"->4;case "ldr.literal.8","ldr.literal.d"->8;case "ldr.literal.q"->16;default->throw bad("Exact A64 literal load form required");};
            if(field==null||field.widthBits()!=bytes*8||label.offset()%4!=0)throw bad("Actual literal field extent or address alignment differs");
        }
    }
    static boolean localOrdinary(Target target,Fixup fix,Instruction instruction,String role,Label label){
        if(fix.pairGroup()!=null||fix.relaxationAllowed()||fix.logicalAddend().signum()!=0||!fix.targetSymbolId().equals(label.labelId())||!"INSTRUCTION".equals(fix.origin().get("kind"))||!instruction.id().equals(fix.origin().get("mir_id"))||!instruction.opcodeId().equals(fix.origin().get("opcode_id"))||!role.equals(fix.origin().get("operand_role")))return false;
        boolean ordinary=Set.of("R_X86_64_PC32","IMAGE_REL_AMD64_REL32","X86_64_RELOC_BRANCH","R_AARCH64_CONDBR19","R_AARCH64_TSTBR14","R_AARCH64_JUMP26","R_AARCH64_CALL26","R_AARCH64_ADR_PREL_LO21","R_AARCH64_LD_PREL_LO19","IMAGE_REL_ARM64_BRANCH26","IMAGE_REL_ARM64_BRANCH19","IMAGE_REL_ARM64_BRANCH14","IMAGE_REL_ARM64_REL21","ARM64_RELOC_BRANCH26","R_RISCV_BRANCH","R_RISCV_JAL").contains(fix.kind());
        if(!ordinary)return false;for(Map<String,Object> row:R8Product.current().linesAsset("DP13_FinalRelocationRegistry.jsonl"))if(target.id.equals(row.get("target"))&&fix.kind().equals(row.get("name")))return Json.array(row.get("form_operand_binding")).contains(instruction.opcodeId());return false;
    }
    private static Label label(Map<String,Operand> roles){for(Operand value:roles.values())if(value instanceof Label label)return label;return null;}
    private static LabelSite requiredLabel(Layout layout,Label label){LabelSite result=layout.labels().get(label.labelId());if(result==null||!result.sectionId().equals(label.sectionId()))throw bad("Missing or mismatched actual local label "+label.labelId());return result;}
    private static Label fallthrough(MachineFunction fn,int blockIndex,Instruction instruction,Block block){
        if(blockIndex+1>=fn.blocks().size()||block.instructions().isEmpty()||!block.instructions().get(block.instructions().size()-1).id().equals(instruction.id()))throw bad("Condition promotion needs exact adjacent machine CFG fallthrough");Block next=fn.blocks().get(blockIndex+1);
        if(!block.sectionId().equals(next.sectionId())||next.labels().isEmpty()||Collections.disjoint(block.successorEdges(),next.incomingEdges()))throw bad("Actual conditional successor/fallthrough differs");return new Label(next.labels().get(0),next.sectionId(),null);
    }
    private static boolean a64Conditional(String form){return Set.of("b.cond","cbz","cbnz","tbz","tbnz").contains(form);}
    private static boolean rvConditional(String form){return Set.of("beq","bne","blt","bge","bltu","bgeu").contains(form);}
    private static boolean fitsA64Conditional(String form,long delta){return fitsScaled(delta,form.startsWith("tb")?16:21,4);}
    private static boolean fitsScaled(long delta,int signedBits,int alignment){return delta%alignment==0&&fitsSigned(BigInteger.valueOf(delta),signedBits);}
    private static boolean fitsSigned(BigInteger value,int bits){return value.compareTo(ONE.shiftLeft(bits-1).negate())>=0&&value.compareTo(ONE.shiftLeft(bits-1).subtract(ONE))<=0;}
    private static String invertA64(String form,Map<String,Operand> roles){return switch(form){case "cbz"->"cbnz";case "cbnz"->"cbz";case "tbz"->"tbnz";case "tbnz"->"tbz";case "b.cond"->{Imm c=(Imm)roles.get("cond");int condition=c.value().intValueExact();if(condition<0||condition>13)throw bad("Exact invertible A64 condition required");roles.put("cond",new Imm(BigInteger.valueOf(condition^1),4,"UNSIGNED"));yield form;}default->throw bad("A64 conditional promotion unavailable");};}
    private static String invertRv(String form){return switch(form){case "beq"->"bne";case "bne"->"beq";case "blt"->"bge";case "bge"->"blt";case "bltu"->"bgeu";case "bgeu"->"bltu";default->throw bad("RV conditional promotion unavailable");};}
    private static Instruction auipc(Target target,Instruction origin,Register temp,long hi){return R8MirForms.direct(target,"auipc",Map.of("rd",new Reg(temp),"address_high",new Imm(BigInteger.valueOf(hi),20,"SIGNED")),origin.id(),origin.sourceIds(),origin.chargeSiteIds());}
    private static Instruction jalr(Target target,Instruction origin,String id,Register rd,Register temp,long low){return R8MirForms.direct(target,"jalr",Map.of("rd",new Reg(rd),"rs1",new Reg(temp),"imm12",new Imm(BigInteger.valueOf(low),12,"SIGNED")),id,origin.sourceIds(),List.of());}
    private static void requireVeneerScratch(MachineFunction fn,Block branch,Instruction at,Register register){
        String alias=R8MirForms.alias("riscv64",register);Map<String,Block> targets=new LinkedHashMap<>();Map<String,Boolean> in=new LinkedHashMap<>();for(Block b:fn.blocks()){for(String edge:b.incomingEdges())targets.put(edge,b);in.put(b.id(),false);}boolean changed;
        do{changed=false;for(Block b:fn.blocks()){boolean live=false;for(String edge:b.successorEdges()){Block target=targets.get(edge);if(target!=null)live|=in.get(target.id());}List<Instruction> instructions=new ArrayList<>(b.instructions());Collections.reverse(instructions);for(Instruction i:instructions){if(hasAlias(i.defs(),alias))live=false;if(hasAlias(i.uses(),alias))live=true;}if(live!=in.get(b.id())){in.put(b.id(),live);changed=true;}}}while(changed);
        boolean live=false;for(String edge:branch.successorEdges()){Block target=targets.get(edge);if(target!=null)live|=in.get(target.id());}List<Instruction> reverse=new ArrayList<>(branch.instructions());Collections.reverse(reverse);
        for(Instruction i:reverse){if(i.id().equals(at.id())){if(live||hasAlias(i.uses(),alias))throw bad("RV long branch requires unoccupied adopted t0 veneer scratch");return;}if(hasAlias(i.defs(),alias))live=false;if(hasAlias(i.uses(),alias))live=true;}throw bad("Actual RV veneer source instruction absent");
    }
    private static boolean hasAlias(List<Register> registers,String alias){return registers.stream().anyMatch(r->R8MirForms.alias("riscv64",r).equals(alias));}
    private static List<MachineFunction> materializeRv(Target target,List<MachineFunction> functions,Map<String,LongRv> pairs,Layout layout){
        if(pairs.isEmpty())return functions;List<MachineFunction> out=new ArrayList<>();Map<String,Instruction> replacement=new LinkedHashMap<>();Map<String,Instruction> all=new LinkedHashMap<>();for(MachineFunction f:functions)for(Block b:f.blocks())for(Instruction i:b.instructions())all.put(i.id(),i);
        for(LongRv pair:pairs.values()){
            long start=layout.sites().get(pair.firstId()).offset(),to=requiredLabel(layout,pair.target()).offset(),delta=to-start,high=Math.floorDiv(Math.addExact(delta,2048),4096),low=delta-high*4096;
            if(delta%4!=0||!fitsSigned(BigInteger.valueOf(high),20)||!fitsSigned(BigInteger.valueOf(low),12))throw bad("RV exact AUIPC/JALR local reconstruction out of range");Instruction first=all.get(pair.firstId());replacement.put(pair.firstId(),auipc(target,first,pair.temporary(),high));replacement.put(pair.secondId(),jalr(target,first,pair.secondId(),pair.rd(),pair.temporary(),low));
        }
        for(MachineFunction fn:functions){List<Block> blocks=new ArrayList<>();for(Block b:fn.blocks())blocks.add(b.withInstructions(b.instructions().stream().map(i->replacement.getOrDefault(i.id(),i)).toList()));out.add(fn.withBlocks(fn.frameRef(),blocks));}return out;
    }
    private static List<LocalBinding> localBindings(Target target,List<MachineFunction> functions,Layout layout,Map<String,Integer> ranks,Map<String,List<String>> veneers,Map<String,LongRv> longRv,Map<String,String> resolved,R8SymbolJson.Checkpoint checkpoint){
        List<LocalBinding> result=new ArrayList<>();String isa=R8MirForms.isa(target);Map<String,Block> blocks=new LinkedHashMap<>();for(MachineFunction fn:functions)for(Block b:fn.blocks())blocks.put(b.id(),b);
        for(MachineFunction fn:functions)for(Block b:fn.blocks())for(Instruction i:b.instructions()){
            checkpoint.check();Label label=label(R8MirForms.roles(target,i));LongRv pair=longRv.get(i.id());if(pair!=null)label=pair.target();if(label==null||label.relocIntentId()!=null)continue;
            if(!label.sectionId().equals(b.sectionId()))throw bad("Cross-section label needs actual symbolic relocation plan: "+label.labelId());LabelSite site=requiredLabel(layout,label);Site from=layout.sites().get(i.id());long delta=site.offset()-from.offset();String form=i.opcodeId();boolean legal;
            if(site.blockId()==null&&(!isa.equals("aarch64")||!form.equals("adr")&&!literalForm(form))||literalForm(form)&&site.blockId()!=null)throw bad("Actual local data/control target kind differs from selected form");
            if(isa.equals("x86_64")){delta-=from.length();legal=fitsSigned(BigInteger.valueOf(delta),form.endsWith("/rel8")?8:32);}
            else if(isa.equals("aarch64")){if(form.equals("adrp"))throw bad("Page-relative local label requires actual admitted page placement or relocation");legal=a64Conditional(form)?fitsA64Conditional(form,delta):form.equals("b")||form.equals("bl")?fitsScaled(delta,28,4):form.startsWith("ldr.literal")||form.equals("ldrsw.literal")?fitsScaled(delta,21,4):form.equals("adr")&&fitsSigned(BigInteger.valueOf(delta),21);}
            else legal=pair!=null?delta%4==0:rvConditional(form)?fitsScaled(delta,13,4):form.equals("jal")&&fitsScaled(delta,21,4);
            if(!legal)throw bad("Actual selected local branch/literal displacement out of exact range: "+i.id());Block landing=site.blockId()==null?null:blocks.get(site.blockId());List<String> edges=landing==null?List.of():b.successorEdges().stream().filter(landing.incomingEdges()::contains).toList();result.add(new LocalBinding(i.id(),form,label.labelId(),b.sectionId(),from.offset(),site.offset(),delta,ranks.getOrDefault(i.id(),0),edges,veneers.getOrDefault(i.id(),List.of()),resolved.get(i.id())));
        }return List.copyOf(result);
    }
    private record Range(String signedness,BigInteger min,BigInteger max,int alignment){ }
    private static List<Map<String,Object>> fixups(Target target,List<MachineFunction> functions,List<Fixup> symbolic,Layout layout,Map<String,DataField> fields,Set<String> resolved,R8SymbolJson.Checkpoint checkpoint){
        List<Map<String,Object>> rows=R8Product.current().linesAsset("DP13_FinalRelocationRegistry.jsonl");if(rows.size()!=100)throw bad("Exact relocation registry population differs");Map<String,Map<String,Object>> registry=new LinkedHashMap<>();for(Map<String,Object> row:rows)if(target.id.equals(row.get("target"))&&registry.putIfAbsent(Json.text(row.get("name")),row)!=null)throw bad("Duplicate target relocation name");
        Map<String,Instruction> instructions=new LinkedHashMap<>();Map<String,Fixup> fixes=new LinkedHashMap<>();for(Fixup f:symbolic)if(fixes.putIfAbsent(f.id(),f)!=null)throw bad("Duplicate symbolic fixup identity");
        for(MachineFunction fn:functions)for(Block b:fn.blocks())for(Instruction i:b.instructions()){
            instructions.put(i.id(),i);for(var operand:R8MirForms.roles(target,i).entrySet()){
                String id=operand.getValue() instanceof Symbol s?s.relocIntentId():operand.getValue() instanceof Label l?l.relocIntentId():null;if(id==null)continue;Fixup fix=fixes.get(id);
                if(fix==null||!"INSTRUCTION".equals(fix.origin().get("kind"))||!i.id().equals(fix.origin().get("mir_id"))||!operand.getKey().equals(fix.origin().get("operand_role")))throw bad("Orphan or mismatched actual machine symbolic operand: "+id);
            }
        }
        Map<String,String> pairedAnchors=validateAddressPairs(target,symbolic,instructions,layout,checkpoint);
        List<Map<String,Object>> output=new ArrayList<>();for(Fixup fix:symbolic){
            if(resolved.contains(fix.id()))continue;
            checkpoint.check();Map<String,Object> row=registry.get(fix.kind());if(row==null||fix.relaxationAllowed()&&target==Target.T_LR)throw bad("Unregistered or forbidden actual relocation selection: "+fix.kind());Map<String,Object> geometry=Json.object(row.get("geometry"));String kind=Json.text(geometry.get("field_kind"));
            if(Set.of("DISABLED_RECOGNIZED_MARKER","WRITER_RECORD_EXPANSION_ONLY","OUTSIDE_GENERIC_ARM64").contains(kind))throw bad("Relocation is outside selected MIR patch domain: "+fix.kind());
            boolean code="INSTRUCTION".equals(fix.origin().get("kind"));DataField data=null;Instruction i=null;String section;long offset;int containerBytes,fieldOffset=0;Map<String,Operand> roles=Map.of();String role=null,anchorId=null;
            if(code){
                String mirId=Json.text(fix.origin().get("mir_id"));i=instructions.get(mirId);if(i==null||!i.opcodeId().equals(fix.origin().get("opcode_id")))throw bad("Actual fixup source opcode or identity differs: "+fix.id());
                if(!Json.array(row.get("form_operand_binding")).contains(i.opcodeId()))throw bad("Relocation does not admit actual selected form: "+fix.kind()+"/"+i.opcodeId());
                roles=R8MirForms.roles(target,i);role=Json.text(fix.origin().get("operand_role"));Operand operand=roles.get(role);if(operand==null)throw bad("Actual relocation role absent: "+role);
                if(operand instanceof Symbol s&&(!s.relocIntentId().equals(fix.id())||!s.symbolId().equals(fix.targetSymbolId()))||operand instanceof Label l&&(!Objects.equals(l.relocIntentId(),fix.id())||!l.labelId().equals(fix.targetSymbolId())))throw bad("Actual fixup symbol/label identity differs");
                Site site=layout.sites().get(mirId);section=site.sectionId();offset=site.offset();containerBytes=site.length();anchorId=i.id();Shape shape=shape(target,i);
                if(R8MirForms.isa(target).equals("x86_64")&&!"ANNOTATION_ZERO_PATCH".equals(kind)){
                    if(operand instanceof Mem m){if(!m.mode().equals("RIP_REL")||shape.displacementBytes()!=4)throw bad("Exact x86 relocatable memory role must use RIP_REL");fieldOffset=shape.displacementOffset();}
                    else if(shape.relativeBytes()>0)fieldOffset=shape.relativeOffset();else if(shape.immediateBytes()>0)fieldOffset=shape.immediateOffset();else throw bad("Actual x86 relocation has no selected patch field");
                }
                if(kind.equals("RV_CALL_PAIR")){validateRvPair(i,fix,instructions,layout);containerBytes=8;}
                if(kind.equals("ANNOTATION_ZERO_PATCH"))validateMarker(i,fix,symbolic,layout,roles);
            }else if("DATA".equals(fix.origin().get("kind"))){
                data=fields.get(Json.text(fix.origin().get("data_field_id")));if(data==null||!data.sectionId().equals(fix.origin().get("section_id"))||Json.array(row.get("metadata_producer_binding")).isEmpty())throw bad("Actual typed data relocation producer unavailable: "+fix.id());
                section=data.sectionId();offset=data.offset();containerBytes=(data.widthBits()+7)/8;if(offset%data.alignmentBytes()!=0)throw bad("Actual data relocation field alignment differs");
            }else throw bad("Unknown actual relocation origin");
            if(offset<0||!layout.sectionBytes().containsKey(section)||Math.addExact(offset,containerBytes)>layout.sectionBytes().get(section))throw bad("Actual relocation field outside placed section extent");
            List<Object> sourceSlices;if(geometry.get("slices_by_width")!=null){if(data==null)throw bad("Variable-width relocation requires actual typed data geometry");sourceSlices=Json.array(Json.object(geometry.get("slices_by_width")).get(Integer.toString(data.widthBits())));}else sourceSlices=Json.array(geometry.get("slices"));
            List<Map<String,Object>> wireSlices=new ArrayList<>();int width=0;for(Object raw:sourceSlices){Map<String,Object> s=Json.object(raw);int wordByte=number(s.get("instruction_or_field_byte_offset")),lsb=number(s.get("destination_bit_lsb")),n=number(s.get("width")),valueBit=number(s.get("value_lsb"));
                if(wordByte<0||lsb<0||n<1||valueBit<0||((long)wordByte+fieldOffset)*8+lsb+n>(long)containerBytes*8)throw bad("Registry relocation bitfield exceeds actual patch container");
                wireSlices.add(Json.obj("byte_offset",Integer.toString(wordByte+lsb/8),"bit_offset",Integer.toString(lsb%8),"width",Integer.toString(n),"value_lsb",Integer.toString(valueBit)));width=Math.addExact(width,n);
            }
            if(data!=null&&width!=data.widthBits())throw bad("Actual typed data field width differs from registry patch width");
            Range range=range(fix,geometry,row,width,i,roles,data);String anchor=fix.pcAnchorKind();String registryAnchor=Json.text(geometry.get("pc_anchor"));
            if(!anchor.equals(registryAnchor)&&!(code&&R8MirForms.isa(target).equals("x86_64")&&Set.of("FIELD_SITE","NEXT_INSTRUCTION").contains(anchor)&&Set.of("FIELD_SITE","NEXT_INSTRUCTION").contains(registryAnchor))&&!(registryAnchor.equals("FIELD_SITE_OR_ABSOLUTE")&&Set.of("FIELD_SITE","ABSOLUTE").contains(anchor)))throw bad("Relocation PC anchor differs from exact target/source contract");
            long bias=anchor.equals("NEXT_INSTRUCTION")?containerBytes-fieldOffset:anchor.equals("INSTRUCTION_START")?-fieldOffset:0;
            if(anchor.equals("PAIRED_ANCHOR")&&(fix.pairGroup()==null||!pairedAnchors.containsKey(fix.pairGroup())))throw bad("Required actual paired relocation anchor unavailable");
            if(kind.equals("ANNOTATION_ZERO_PATCH")&&(fix.logicalAddend().signum()!=0||width!=0))throw bad("Zero-patch annotation cannot carry patch/addend");
            output.add(Json.obj("id",fix.id(),"kind",fix.kind(),"target_symbol_id",fix.targetSymbolId(),"section_id",section,"offset",Long.toString(offset+fieldOffset),"bitfield",wireSlices,"width",Integer.toString(width),"signedness",range.signedness(),"addend",fix.logicalAddend().toString(),"pc_anchor",Json.obj("kind",anchor,"anchor_id",option(anchor.equals("PAIRED_ANCHOR")?pairedAnchors.get(fix.pairGroup()):anchorId),"bias",Long.toString(bias)),"range",Json.obj("min",range.min().toString(),"max",range.max().toString()),"alignment",Integer.toString(range.alignment()),"pair_group",option(fix.pairGroup()),"relaxation_allowed",fix.relaxationAllowed()));
        }
        verifyNoPatchOverlap(output);return List.copyOf(output);
    }
    private static final Set<String> RV_HIGH=Set.of("R_RISCV_PCREL_HI20","R_RISCV_GOT_HI20","R_RISCV_TLS_GD_HI20");
    private static final Set<String> RV_LOW=Set.of("R_RISCV_PCREL_LO12_I","R_RISCV_PCREL_LO12_S");
    private static Set<String> a64Lows(String high){return switch(high){
        case "R_AARCH64_ADR_PREL_PG_HI21"->Set.of("R_AARCH64_ADD_ABS_LO12_NC","R_AARCH64_LDST8_ABS_LO12_NC","R_AARCH64_LDST16_ABS_LO12_NC","R_AARCH64_LDST32_ABS_LO12_NC","R_AARCH64_LDST64_ABS_LO12_NC","R_AARCH64_LDST128_ABS_LO12_NC");
        case "R_AARCH64_ADR_GOT_PAGE"->Set.of("R_AARCH64_LD64_GOT_LO12_NC");case "R_AARCH64_TLSGD_ADR_PAGE21"->Set.of("R_AARCH64_TLSGD_ADD_LO12_NC");
        case "IMAGE_REL_ARM64_PAGEBASE_REL21"->Set.of("IMAGE_REL_ARM64_PAGEOFFSET_12A","IMAGE_REL_ARM64_PAGEOFFSET_12L");case "ARM64_RELOC_PAGE21"->Set.of("ARM64_RELOC_PAGEOFF12");case "ARM64_RELOC_GOT_LOAD_PAGE21"->Set.of("ARM64_RELOC_GOT_LOAD_PAGEOFF12");case "ARM64_RELOC_TLVP_LOAD_PAGE21"->Set.of("ARM64_RELOC_TLVP_LOAD_PAGEOFF12");default->Set.of();};}
    private static Map<String,String> validateAddressPairs(Target target,List<Fixup> fixups,Map<String,Instruction> instructions,Layout layout,R8SymbolJson.Checkpoint checkpoint){
        Map<String,List<Fixup>> groups=new LinkedHashMap<>();Map<String,String> anchors=new LinkedHashMap<>();for(Fixup fix:fixups){if(fix.pairGroup()!=null)groups.computeIfAbsent(fix.pairGroup(),k->new ArrayList<>()).add(fix);if((RV_HIGH.contains(fix.kind())||RV_LOW.contains(fix.kind())||!a64Lows(fix.kind()).isEmpty())&&fix.pairGroup()==null)throw bad("Selected symbolic page/high/low relocation lacks actual paired source group");}
        for(var item:groups.entrySet()){
            checkpoint.check();List<Fixup> members=item.getValue();List<Fixup> calls=members.stream().filter(f->Set.of("R_RISCV_CALL","R_RISCV_CALL_PLT").contains(f.kind())).toList();if(!calls.isEmpty()){
                if(calls.size()!=1||members.size()!=1)throw bad("RV CALL compound relocation group must have one exact pair intent");anchors.put(item.getKey(),Json.text(calls.get(0).origin().get("mir_id")));continue;
            }
            List<Fixup> high=members.stream().filter(f->RV_HIGH.contains(f.kind())||!a64Lows(f.kind()).isEmpty()).toList(),rvLow=members.stream().filter(f->RV_LOW.contains(f.kind())).toList();if(high.isEmpty()&&rvLow.isEmpty())continue;if(high.size()!=1)throw bad("Ambiguous or missing actual high relocation in paired address group");Fixup first=high.get(0);Instruction firstInstruction=instructions.get(Json.text(first.origin().get("mir_id")));Site firstSite=firstInstruction==null?null:layout.sites().get(firstInstruction.id());if(firstSite==null)throw bad("Actual paired high instruction unavailable");
            boolean rv=RV_HIGH.contains(first.kind());List<Fixup> lows=rv?rvLow:members.stream().filter(f->a64Lows(first.kind()).contains(f.kind())).toList();if(lows.isEmpty())throw bad("Actual selected page/high relocation missing its low producer");String anchorLabel=null;
            for(Fixup low:lows){
                checkpoint.check();Instruction second=instructions.get(Json.text(low.origin().get("mir_id")));Site secondSite=second==null?null:layout.sites().get(second.id());if(secondSite==null||!secondSite.sectionId().equals(firstSite.sectionId())||secondSite.offset()<=firstSite.offset())throw bad("Actual paired relocation instruction/section/order differs");
                if(rv){LabelSite anchor=layout.labels().get(low.targetSymbolId());if(anchor==null||!anchor.sectionId().equals(firstSite.sectionId())||anchor.offset()!=firstSite.offset()||low.logicalAddend().signum()!=0||anchorLabel!=null&&!anchorLabel.equals(low.targetSymbolId()))throw bad("RV low relocation must reference actual selected AUIPC anchor label");anchorLabel=low.targetSymbolId();}
                else if(!first.targetSymbolId().equals(low.targetSymbolId())||!first.logicalAddend().equals(low.logicalAddend()))throw bad("A64 paired high/low relocation target or logical addend differs");
                validatePairDataflow(target,firstInstruction,second,firstSite,secondSite,instructions,layout,checkpoint);
            }
            if(rv)anchors.put(item.getKey(),anchorLabel);
        }
        return anchors;
    }
    /** The actual high value may pass through typed allocator spill/reload instructions, but it
     * must still reach the selected low address base. Do not assume equality from pair IDs. */
    private static void validatePairDataflow(Target target,Instruction high,Instruction low,Site highSite,Site lowSite,Map<String,Instruction> instructions,Layout layout,R8SymbolJson.Checkpoint checkpoint){
        String isa=R8MirForms.isa(target);Map<String,Operand> highRoles=R8MirForms.roles(target,high),lowRoles=R8MirForms.roles(target,low);if(!(highRoles.get("rd") instanceof Reg output))throw bad("Paired address high producer lacks exact destination register");
        Register base=lowRoles.get("address") instanceof Mem memory?memory.base():lowRoles.get("rn") instanceof Reg rn?rn.register():lowRoles.get("rs1") instanceof Reg rs?rs.register():null;
        if(base==null||Collections.disjoint(high.sourceIds(),low.sourceIds()))throw bad("Paired address low producer lacks exact base/source association");Set<String> available=new LinkedHashSet<>();available.add(R8MirForms.alias(isa,output.register()));Map<BigInteger,Boolean> saved=new LinkedHashMap<>();Map<String,BigInteger> stack=new LinkedHashMap<>(),constants=new LinkedHashMap<>();String sp=isa.equals("aarch64")?"sp":"x2";stack.put(sp,BigInteger.ZERO);if(isa.equals("riscv64"))constants.put("x0",BigInteger.ZERO);
        List<Map.Entry<String,Site>> between=layout.sites().entrySet().stream().filter(e->e.getValue().sectionId().equals(highSite.sectionId())&&e.getValue().offset()>highSite.offset()&&e.getValue().offset()<lowSite.offset()).sorted(Comparator.comparingLong(e->e.getValue().offset())).toList();
        for(var entry:between){
            checkpoint.check();Instruction i=instructions.get(entry.getKey());if(i.implicitEffects().stream().anyMatch(e->Set.of("CALL","RETURN","CONTROL_FLOW","RUNTIME_EFFECT","TRAP").contains(e.kind())))throw bad("Control/effect intervenes in actual paired address value flow");Map<String,Operand> roles=R8MirForms.roles(target,i);Reg rd=roles.get("rd") instanceof Reg r?r:null,rs1=roles.get("rs1") instanceof Reg r?r:null,rs2=roles.get("rs2") instanceof Reg r?r:null,rn=roles.get("rn") instanceof Reg r?r:null,rm=roles.get("rm") instanceof Reg r?r:null,rt=roles.get("rt") instanceof Reg r?r:null;
            String destination=rd==null?null:R8MirForms.alias(isa,rd.register());String source=null,form=i.opcodeId();BigInteger newStack=null,newConstant=null;
            if(isa.equals("aarch64")&&Set.of("add.imm","sub.imm").contains(form)&&rn!=null&&roles.get("imm12") instanceof Imm imm&&roles.get("sf") instanceof Imm sf&&sf.value().equals(ONE)){
                String from=R8MirForms.alias(isa,rn.register());BigInteger amount=imm.value();if(roles.get("sh") instanceof Imm sh&&sh.value().equals(ONE))amount=amount.shiftLeft(12);if(stack.containsKey(from))newStack=form.startsWith("sub")?stack.get(from).subtract(amount):stack.get(from).add(amount);if(amount.signum()==0)source=from;
            }else if(isa.equals("aarch64")&&form.equals("orr.shiftreg")&&rn!=null&&rm!=null&&R8MirForms.alias(isa,rn.register()).equals("xzr")&&zero(roles,"imm6")&&zero(roles,"shift")&&zero(roles,"invert"))source=R8MirForms.alias(isa,rm.register());
            else if(isa.equals("riscv64")&&form.equals("addi")&&rs1!=null&&roles.get("imm12") instanceof Imm imm){String from=R8MirForms.alias(isa,rs1.register());if(stack.containsKey(from))newStack=stack.get(from).add(imm.value());if(constants.containsKey(from))newConstant=constants.get(from).add(imm.value());if(imm.value().signum()==0)source=from;}
            else if(isa.equals("riscv64")&&form.equals("slli")&&rs1!=null&&roles.get("shamt") instanceof Imm shift&&constants.containsKey(R8MirForms.alias(isa,rs1.register())))newConstant=constants.get(R8MirForms.alias(isa,rs1.register())).shiftLeft(shift.value().intValueExact()).and(ONE.shiftLeft(64).subtract(ONE));
            else if(isa.equals("riscv64")&&form.equals("add")&&rs1!=null&&rs2!=null){String a=R8MirForms.alias(isa,rs1.register()),b=R8MirForms.alias(isa,rs2.register());if(stack.containsKey(a)&&constants.containsKey(b))newStack=stack.get(a).add(constants.get(b));else if(stack.containsKey(b)&&constants.containsKey(a))newStack=stack.get(b).add(constants.get(a));}
            boolean carries=source!=null&&available.contains(source);if(source!=null&&newStack==null)newStack=stack.get(source);if(source!=null&&newConstant==null)newConstant=constants.get(source);
            if(roles.get("address") instanceof Mem memory){
                if(!memory.addressSpace().equals("STACK")||memory.index()!=null||memory.base()==null||memory.widthBits()!=64||!stack.containsKey(R8MirForms.alias(isa,memory.base())))throw bad("Unproved intervening memory effect in paired address value flow");BigInteger offset=stack.get(R8MirForms.alias(isa,memory.base())).add(memory.displacement());boolean store=form.equals("sd")||form.equals("str.8.unsignedoff")||form.equals("str.8.unscaled"),load=form.equals("ld")||form.equals("ldr.8.unsignedoff")||form.equals("ldr.8.unscaled");
                if(store){Reg value=isa.equals("riscv64")?rs2:rt;if(value==null)throw bad("Paired address spill store source unavailable");boolean valueKnown=available.contains(R8MirForms.alias(isa,value.register()));saved.entrySet().removeIf(e->e.getKey().compareTo(offset.add(BigInteger.valueOf(8)))<0&&e.getKey().add(BigInteger.valueOf(8)).compareTo(offset)>0);saved.put(offset,valueKnown);}
                else if(load){Reg value=isa.equals("riscv64")?rd:rt;if(value==null)throw bad("Paired address spill reload destination unavailable");destination=R8MirForms.alias(isa,value.register());carries=Boolean.TRUE.equals(saved.get(offset));}else throw bad("Unadmitted machine memory operation between paired address forms");
            }
            for(Register definition:i.defs()){String alias=R8MirForms.alias(isa,definition);if(alias.equals(sp))throw bad("Frame stack changes between paired address forms");available.remove(alias);stack.remove(alias);constants.remove(alias);}
            if(destination!=null){if(carries)available.add(destination);if(newStack!=null)stack.put(destination,newStack);if(newConstant!=null)constants.put(destination,newConstant);}
        }
        if(!available.contains(R8MirForms.alias(isa,base)))throw bad("Actual low relocation does not consume its selected high address value");
    }
    private static boolean zero(Map<String,Operand> roles,String key){return roles.get(key) instanceof Imm value&&value.value().signum()==0;}
    private record Patch(String section,long first,long last,String kind,String pair){ }
    private static void verifyNoPatchOverlap(List<Map<String,Object>> rows){
        List<Patch> patches=new ArrayList<>();for(Map<String,Object> row:rows){long origin=Long.parseLong(Json.text(row.get("offset")));Map<String,Object> pair=Json.object(row.get("pair_group"));String id="KNOWN".equals(pair.get("state"))?Json.text(pair.get("value")):null;
            for(Object raw:Json.array(row.get("bitfield"))){Map<String,Object> slice=Json.object(raw);long first=Math.addExact(Math.multiplyExact(Math.addExact(origin,Long.parseLong(Json.text(slice.get("byte_offset")))),8),Long.parseLong(Json.text(slice.get("bit_offset"))));long last=Math.addExact(first,Long.parseLong(Json.text(slice.get("width"))));patches.add(new Patch(Json.text(row.get("section_id")),first,last,Json.text(row.get("kind")),id));}
        }
        patches.sort(Comparator.comparing(Patch::section).thenComparingLong(Patch::first));for(int n=0;n<patches.size();n++){Patch a=patches.get(n);for(int m=n+1;m<patches.size();m++){Patch b=patches.get(m);if(!a.section().equals(b.section())||b.first()>=a.last())break;boolean pair=a.pair()!=null&&a.pair().equals(b.pair())&&a.first()==b.first()&&a.last()==b.last()&&(a.kind().endsWith("SUBTRACTOR")&&b.kind().endsWith("UNSIGNED")||b.kind().endsWith("SUBTRACTOR")&&a.kind().endsWith("UNSIGNED"));if(!pair)throw bad("Unadmitted overlapping relocation patch slices in "+a.section());}}
    }
    private static Range range(Fixup fix,Map<String,Object> geometry,Map<String,Object> row,int width,Instruction i,Map<String,Operand> roles,DataField data){
        String name=fix.kind(),kind=Json.text(geometry.get("field_kind")),rule=Json.text(geometry.get("encoded_value_rule")).toLowerCase(Locale.ROOT);if(width==0)return new Range("BIT_PATTERN",BigInteger.ZERO,BigInteger.ZERO,1);
        int alignment=data==null?1:data.alignmentBytes();boolean signed;
        if(kind.equals("A64_WORD")){
            if(rule.contains("low12")||name.contains("LO12")||name.contains("PAGEOFF")||name.contains("PAGEOFFSET")){
                for(Operand operand:roles.values())if(operand instanceof Mem m)alignment=Math.max(alignment,m.widthBits()/8);return new Range("UNSIGNED",BigInteger.ZERO,BigInteger.valueOf(4095),alignment);
            }
            int scale=1;if(rule.contains("page")||name.contains("PAGE21")||name.contains("PAGEBASE")||name.contains("PG_HI21")||name.contains("GOT_PAGE"))scale=4096;
            else if(name.contains("BRANCH")||name.contains("BR19")||name.contains("BR14")||name.contains("JUMP26")||name.contains("CALL26")||name.contains("LD_PREL_LO19"))scale=4;
            return signedRange(width,scale,Math.max(alignment,scale));
        }
        if(kind.equals("RV_B_WORD"))return signedRange(13,1,4);
        if(kind.equals("RV_J_WORD"))return signedRange(21,1,4);
        if(kind.equals("RV_CALL_PAIR"))return new Range("SIGNED",BigInteger.valueOf(-2147485696L),BigInteger.valueOf(2147481599L),4);
        if(kind.equals("RV_U_WORD"))return signedRange(20,1,1);
        if(kind.equals("RV_I_WORD")||kind.equals("RV_S_WORD"))return signedRange(12,1,1);
        String anchor=fix.pcAnchorKind(),lower=Json.text(row.get("range_and_alignment")).toLowerCase(Locale.ROOT);
        signed=Set.of("FIELD_SITE","NEXT_INSTRUCTION","INSTRUCTION_START","PAIRED_ANCHOR").contains(anchor)||lower.contains("signed")&&!lower.contains("unsigned")||name.endsWith("32S");
        if(data!=null){boolean requested=data.signedness().equals("SIGNED");boolean ambiguous=lower.contains("signed/unsigned")||lower.contains("specified abi")||kind.contains("MACH");if(!ambiguous&&requested!=signed)throw bad("Actual data field signedness differs from exact relocation contract");if(ambiguous)signed=requested;}
        if(kind.equals("MACH_A64_DATA_FIELD")&&width==32&&fix.pairGroup()==null)throw bad("Generic Mach ARM64 ordinary 32-bit absolute pointer is unadmitted");
        if(kind.equals("MACH_A64_GOT_DATA_FIELD")&&(fix.logicalAddend().signum()!=0||width==32&&!anchor.equals("FIELD_SITE")||width==64&&!anchor.equals("ABSOLUTE")))throw bad("Exact Mach GOT pointer geometry/addend differs");
        return signed?signedRange(width,1,alignment):new Range("UNSIGNED",BigInteger.ZERO,ONE.shiftLeft(width).subtract(ONE),alignment);
    }
    private static Range signedRange(int bits,int scale,int alignment){BigInteger factor=BigInteger.valueOf(scale),half=ONE.shiftLeft(bits-1);return new Range("SIGNED",half.negate().multiply(factor),half.subtract(ONE).multiply(factor),alignment);}
    private static void validateRvPair(Instruction instruction,Fixup fix,Map<String,Instruction> instructions,Layout layout){
        if(!instruction.opcodeId().equals("auipc")||fix.pairGroup()==null)throw bad("Actual RV call relocation requires paired AUIPC/JALR");
        Site first=layout.sites().get(instruction.id());Instruction second=null;for(var e:layout.sites().entrySet())if(e.getValue().sectionId().equals(first.sectionId())&&e.getValue().offset()==first.offset()+4){second=instructions.get(e.getKey());break;}
        if(second==null||!second.opcodeId().equals("jalr"))throw bad("Actual RV call pair not adjacent");Map<String,Operand> a=R8MirForms.roles(Target.T_LR,instruction),b=R8MirForms.roles(Target.T_LR,second);if(!(a.get("rd") instanceof Reg firstRd)||!(b.get("rs1") instanceof Reg secondBase)||!R8MirForms.alias("riscv64",firstRd.register()).equals(R8MirForms.alias("riscv64",secondBase.register())))throw bad("Actual RV call pair register identity differs");
    }
    private static void validateMarker(Instruction instruction,Fixup fix,List<Fixup> symbolic,Layout layout,Map<String,Operand> roles){
        if(!fix.kind().equals("R_X86_64_TLSDESC_CALL")||fix.pairGroup()==null||!instruction.opcodeId().equals("call.indirect/rm64")||layout.sites().get(instruction.id()).length()!=2)throw bad("Exact x86 TLS descriptor call marker form/pair differs");
        if(roles.values().stream().noneMatch(o->o instanceof Mem m&&m.base()!=null&&R8MirForms.alias("x86_64",m.base()).equals("rax")&&m.index()==null&&m.displacement().signum()==0))throw bad("Exact FF10 TLS descriptor call requires [RAX]");
        List<Fixup> peers=symbolic.stream().filter(f->!f.id().equals(fix.id())&&fix.pairGroup().equals(f.pairGroup())&&fix.targetSymbolId().equals(f.targetSymbolId())&&f.kind().equals("R_X86_64_GOTPC32_TLSDESC")).toList();if(peers.size()!=1)throw bad("Exact TLS descriptor call marker source pair unavailable");
        Site earlier=layout.sites().get(Json.text(peers.get(0).origin().get("mir_id"))),call=layout.sites().get(instruction.id());if(earlier==null||!earlier.sectionId().equals(call.sectionId())||earlier.offset()>=call.offset())throw bad("Actual TLS descriptor pair order differs");
    }
    private static Map<String,Object> option(String id){return id==null?R8StageJournal.na("No applicable relocation anchor or pair"):R8StageJournal.known(id);}
    private static int number(Object value){return new BigInteger(Objects.requireNonNull(value).toString()).intValueExact();}
    private static AicException bad(String detail){return new AicException("E_CAPABILITY_UNSUPPORTED",detail);}
}
