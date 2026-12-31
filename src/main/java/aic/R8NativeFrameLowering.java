package aic;

import aic.R8AbiFramePlan.Event;
import aic.R8AbiFramePlan.Plan;
import aic.R8AbiFramePlan.Slot;
import aic.R8MachineIR.*;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

/** Physical frame construction from the admitted DP09 stack event sequence. */
final class R8NativeFrameLowering {
    private R8NativeFrameLowering(){}
    record ProbeBinding(String helperRef,String symbolId,String relocationKind){ProbeBinding{Objects.requireNonNull(helperRef);Objects.requireNonNull(symbolId);Objects.requireNonNull(relocationKind);}}
    record EventBinding(String templateId,String group,String lastInstructionId,List<String> orderedInstructionIds){EventBinding{orderedInstructionIds=List.copyOf(orderedInstructionIds);}}
    record Emission(List<Instruction> prologue,Map<String,List<Instruction>> epilogues,List<EventBinding> events,List<Fixup> fixups){
        Emission{prologue=List.copyOf(prologue);Map<String,List<Instruction>> copy=new LinkedHashMap<>();epilogues.forEach((k,v)->copy.put(k,List.copyOf(v)));epilogues=Collections.unmodifiableMap(copy);events=List.copyOf(events);fixups=List.copyOf(fixups);}
    }
    record Applied(MachineFunction function,Emission emission){}
    static Emission emit(Plan plan,ProbeBinding probe,Supplier<String> ids,R8SymbolJson.Checkpoint checkpoint){
        Emitter e=new Emitter(plan,probe,ids,checkpoint);List<Instruction> prologue=e.sequence(plan.prologue());Map<String,List<Instruction>> epilogues=new LinkedHashMap<>();for(var exit:plan.epilogues())epilogues.put(exit.entryLabel(),e.sequence(exit.events()));return new Emission(prologue,epilogues,e.bindings,e.fixups);
    }
    /** A separate function entry prevents a body backedge from executing the prologue twice. */
    static Applied apply(MachineFunction allocated,Plan plan,ProbeBinding probe,Supplier<String> ids,R8SymbolJson.Checkpoint checkpoint,String bodyEntry){
        if(!allocated.id().equals(plan.request().functionId())||allocated.blocks().isEmpty())throw invalid("Physical function/frame identity differs");
        allocated=bindFrameExtents(allocated,plan,checkpoint);
        Emission emission=emit(plan,probe,ids,checkpoint);String begin=plan.request().beginLabel(),end=plan.request().endLabel();if(begin.equals(bodyEntry)||end.equals(bodyEntry))throw invalid("Frame and body entry/exit labels must be distinct");
        List<Block> body=new ArrayList<>();Block entry=null;Map<String,Block> exits=new LinkedHashMap<>();for(Block block:allocated.blocks()){
            checkpoint.check();if(block.labels().contains(begin)||block.labels().contains(end))throw invalid("Reserved frame boundary label already used by body");
            if(block.labels().contains(bodyEntry)){if(entry!=null)throw invalid("Duplicate body entry label");entry=block;}
            String selected=null;for(String label:block.labels())if(emission.epilogues().containsKey(label)){if(selected!=null)throw invalid("Multiple return event sets in one block");selected=label;}
            if(selected!=null){if(!block.successorEdges().isEmpty()||exits.putIfAbsent(selected,block)!=null)throw invalid("Actual physical epilogue site has a successor or duplicate label");List<Instruction> instructions=new ArrayList<>(block.instructions());instructions.addAll(emission.epilogues().get(selected));body.add(block.withInstructions(instructions));}else body.add(block);
        }
        if(entry==null||body.isEmpty()||!body.get(0).id().equals(entry.id())||!List.copyOf(exits.keySet()).equals(List.copyOf(emission.epilogues().keySet())))throw invalid("Actual entry/return label occurrence/order differs from frame plan");
        String entryEdge=ids.get();Block physicalEntry=body.get(0);List<String> incoming=new ArrayList<>(physicalEntry.incomingEdges());incoming.add(entryEdge);body.set(0,new Block(physicalEntry.id(),physicalEntry.sectionId(),physicalEntry.labels(),incoming,physicalEntry.successorEdges(),physicalEntry.instructions()));
        List<Block> blocks=new ArrayList<>();blocks.add(new Block(ids.get(),entry.sectionId(),List.of(begin),List.of(),List.of(entryEdge),emission.prologue()));blocks.addAll(body);
        blocks.add(new Block(ids.get(),entry.sectionId(),List.of(end),List.of(),List.of(),List.of()));return new Applied(allocated.withBlocks(allocated.frameRef(),blocks),emission);
    }
    /** Bind only the exact compiler-owned late literal sequence. Allocation/spills may
     * insert physical instructions between parts, so keep every actual register operand,
     * definition, use, source and instruction ID; replace the validated immediate alone. */
    private static MachineFunction bindFrameExtents(MachineFunction function,Plan plan,R8SymbolJson.Checkpoint check){
        var pattern=java.util.regex.Pattern.compile("^(.+-frame-extent-[0-9]+-part-)([0-9]+)$");
        Map<String,Integer> parts=new LinkedHashMap<>();
        Reg dummy=new Reg(new Register("VIRTUAL","frame-extent-binding", "GPR",64));
        var counter=new java.util.concurrent.atomic.AtomicInteger();
        List<Instruction> zero=R8MirForms.expand(plan.request().target(),"LITERAL",Map.of("d",dummy,"value",new Imm(BigInteger.ZERO,64,"BIT_PATTERN")),()->"frame-zero-"+counter.getAndIncrement(),List.of(),List.of());
        List<Instruction> actual=R8MirForms.expand(plan.request().target(),"LITERAL",Map.of("d",dummy,"value",new Imm(BigInteger.valueOf(plan.nativeBytes()),64,"BIT_PATTERN")),()->"frame-value-"+counter.getAndIncrement(),List.of(),List.of());
        if(zero.size()!=actual.size())throw invalid("Native frame extent literal population differs");
        List<Block> blocks=new ArrayList<>();
        for(Block block:function.blocks()){
            List<Instruction> instructions=new ArrayList<>();
            for(Instruction instruction:block.instructions()){
                check.check();var marker=pattern.matcher(instruction.id());
                if(!marker.matches()){instructions.add(instruction);continue;}
                String key=marker.group(1);int part=Integer.parseInt(marker.group(2));
                if(part!=parts.getOrDefault(key,0)||part>=zero.size())throw invalid("Incomplete or reordered native frame extent literal");
                Instruction before=zero.get(part),after=actual.get(part);
                if(!instruction.opcodeId().equals(before.opcodeId())||!before.opcodeId().equals(after.opcodeId())||instruction.operands().size()!=before.operands().size()||before.operands().size()!=after.operands().size())throw invalid("Actual frame extent literal opcode differs");
                List<Operand> operands=new ArrayList<>();
                for(int i=0;i<instruction.operands().size();i++){
                    Operand selected=instruction.operands().get(i),original=before.operands().get(i),bound=after.operands().get(i);
                    if(original instanceof Imm){if(!original.equals(selected)||!(bound instanceof Imm))throw invalid("Actual frame extent literal placeholder differs");operands.add(bound);}
                    else{if(!(original instanceof Reg)||!(selected instanceof Reg)||!(bound instanceof Reg))throw invalid("Actual frame extent literal physical operand differs");operands.add(selected);}
                }
                instructions.add(new Instruction(instruction.id(),instruction.mnemonic(),instruction.opcodeId(),operands,instruction.features(),instruction.defs(),instruction.uses(),instruction.implicitEffects(),instruction.sourceIds(),instruction.chargeSiteIds()));
                parts.put(key,part+1);
            }
            blocks.add(block.withInstructions(instructions));
        }
        for(int count:parts.values())if(count!=zero.size())throw invalid("Native frame extent literal was not fully retained");
        return function.withBlocks(function.frameRef(),blocks);
    }
    private static AicException invalid(String reason){return new AicException("E_ARTIFACT_CONFLICT",reason);}
    private static AicException blocked(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static Imm unsigned(long value,int width){return new Imm(BigInteger.valueOf(value),width,"UNSIGNED");}
    private static Imm signed(long value,int width){return new Imm(BigInteger.valueOf(value),width,"SIGNED");}
    private static Reg reg(String name,int width,String bank){return new Reg(R8MirForms.physical(name,width,bank));}
    private static Reg gp(String name){return reg(name,64,"GPR");}
    private static String rvName(String name){if(name.equals("sp"))return "x2";if(name.equals("ra"))return "x1";if(name.matches("s[0-9]+")){int n=Integer.parseInt(name.substring(1));return "x"+(n<2?8+n:16+n);}if(name.matches("fs[0-9]+")){int n=Integer.parseInt(name.substring(2));return "f"+(n<2?8+n:16+n);}return name;}
    private static final class Emitter {
        final Plan plan;final Target target;final String isa;final Supplier<String> ids;final R8SymbolJson.Checkpoint checkpoint;final ProbeBinding probe;final List<String> source;final Reg sp,tmp,aux;final List<EventBinding> bindings=new ArrayList<>();final List<Fixup> fixups=new ArrayList<>();List<Instruction> actual;
        boolean helperSizeRegisterLive,linkSaved;long helperSize;
        Emitter(Plan plan,ProbeBinding probe,Supplier<String> ids,R8SymbolJson.Checkpoint checkpoint){this.plan=Objects.requireNonNull(plan);this.probe=probe;this.ids=Objects.requireNonNull(ids);this.checkpoint=Objects.requireNonNull(checkpoint);target=plan.request().target();isa=R8MirForms.isa(target);source=List.of(plan.request().sourceSiteId());sp=gp(x86()?"rsp":a64()?"sp":"x2");tmp=gp(x86()?"r10":a64()?"x16":"x5");aux=gp(x86()?"r11":a64()?"x17":"x6");if(plan.probe().kind()==R8AbiFramePlan.ProbeKind.NATIVE_HELPER){if(probe==null||!probe.helperRef().equals(plan.probe().helperRef()))throw blocked("Actual exact native stack probe symbol/admission unavailable");}else if(probe!=null)throw invalid("Unexpected native probe helper binding");}
        boolean x86(){return isa.equals("x86_64");}boolean a64(){return isa.equals("aarch64");}
        Instruction direct(String form,Map<String,Operand> roles){Instruction result=R8MirForms.direct(target,form,roles,ids.get(),source,List.of());actual.add(result);return result;}
        void word(String macro,Map<String,Operand> roles){actual.addAll(R8MirForms.expand(target,macro,roles,ids,source,List.of()));}
        void literal(Reg destination,long value){word("LITERAL",Map.of("d",destination,"value",new Imm(BigInteger.valueOf(value).and(R8NativeNumerics.MASK64),64,"BIT_PATTERN")));}
        void move(Reg destination,Reg value){if(destination.equals(value))return;if(a64()&&(value.equals(sp)||destination.equals(sp)))a64Adjust(destination,value,0,false);else word("MOVE",Map.of("d",destination,"a",value));}
        Mem mem(Reg base,long offset,int width,int align){return new Mem(base.register(),null,1,BigInteger.valueOf(offset),width,align,"STACK",offset==0?"BASE_ONLY":"DISPLACEMENT");}
        void a64Adjust(Reg dst,Reg from,long amount,boolean subtract){boolean pages=amount>4095;if(amount<0||pages&&(amount%4096!=0||amount/4096>4095))throw invalid("Frame event requires nonrepresentable A64 immediate");direct(subtract?"sub.imm":"add.imm",Map.of("sf",unsigned(1,1),"sh",unsigned(pages?1:0,1),"imm12",unsigned(pages?amount/4096:amount,12),"rn",from,"rd",dst));}
        void rvAdjust(Reg dst,Reg from,long amount){if(amount<-2048||amount>2047)throw invalid("Frame event requires nonrepresentable RV64 immediate");direct("addi",Map.of("rd",dst,"rs1",from,"imm12",signed(amount,12)));}
        void adjust(Event event){long delta=Math.subtractExact(event.spAfter(),event.spBefore());
            if(x86()&&event.kind()==R8AbiFramePlan.EventKind.RESTORE_SP&&event.cfaBefore().register().equals("rbp")&&event.cfaAfter().register().equals("rsp")){
                long offset=Math.addExact(Math.subtractExact(event.spAfter(),plan.entryCfa().offset()),event.cfaBefore().offset());
                direct("lea/64",Map.of("dest",sp,"addr",mem(gp("rbp"),offset,64,8)));return;
            }
            if(!x86()&&event.kind()==R8AbiFramePlan.EventKind.RESTORE_SP&&!event.cfaBefore().register().equals(plan.stackRegister())&&event.cfaAfter().equals(event.cfaBefore())){
                long offset=Math.addExact(Math.subtractExact(event.spAfter(),plan.entryCfa().offset()),event.cfaBefore().offset());
                Reg fp=savedRegister(event.cfaBefore().register(),64);
                if(a64())a64Adjust(sp,fp,Math.abs(offset),offset<0);else rvAdjust(sp,fp,offset);
                return;
            }
            if(delta==0)throw invalid("Empty SP event");if(x86()){
                if(helperSizeRegisterLive&&delta<0){if(Math.negateExact(delta)!=helperSize)throw invalid("Native x64 probe size differs from planned SP adjustment");direct("sub.regmem/64/MR",Map.of("left",sp,"right",gp("rax")));helperSizeRegisterLive=false;return;}
                long amount=Math.abs(delta);if(amount>Integer.MAX_VALUE)throw blocked("Actual x64 frame extent exceeds admitted fixed immediate form");direct((delta>0?"add":"sub")+".imm/64/"+(amount<=127?"sx8":"full"),Map.of("left",sp,"right",signed(amount,amount<=127?8:32)));
            }else if(a64())a64Adjust(sp,sp,Math.abs(delta),delta<0);else rvAdjust(sp,sp,delta);}
        long offset(Event event,Slot slot){return Math.subtractExact(Math.subtractExact(slot.offset(),plan.nativeBytes()),event.spBefore());}
        Reg address(long offset){if(a64()){long remaining=Math.abs(offset);Reg from=sp;if(remaining==0){a64Adjust(tmp,sp,0,false);return tmp;}while(remaining>0){long amount=remaining>=4096?Math.min(4095,remaining/4096)*4096:remaining;a64Adjust(tmp,from,amount,offset<0);remaining-=amount;from=tmp;}return tmp;}if(!x86()){literal(tmp,offset);word("ADD",Map.of("d",tmp,"a",sp,"b",tmp));return tmp;}throw invalid("x64 frame displacement outside signed32");}
        Mem savedAddress(Event event,Slot slot,int width){long at=offset(event,slot);int bytes=width/8,align=Math.toIntExact(slot.alignment());if(at<0)throw invalid("Saved register slot not yet allocated");boolean fits=x86()?at<=Integer.MAX_VALUE:a64()?at%bytes==0&&at/bytes<=4095:at<=2047;return fits?mem(sp,at,width,align):mem(address(at),0,width,align);}
        Reg savedRegister(String name,int width){if(x86())return reg(name,width,name.startsWith("xmm")?"XMM":"GPR");if(a64())return reg(name,width,name.startsWith("v")?"FPR":"GPR");String actual=rvName(name);return reg(actual,width,actual.startsWith("f")?"FPR":"GPR");}
        void saveRestore(Event event,boolean load){String name=event.register();Slot slot=plan.slot(event.slotId());if(!name.equals(slot.register()))throw invalid("Frame event register/slot mismatch");
            if(x86()&&event.spAfter()!=event.spBefore()){if(!load||event.spAfter()-event.spBefore()!=8)throw invalid("Unexpected x64 restore event");direct("pushpop.gpr64/pop",Map.of("value",gp(name)));return;}
            if(name.equals("mxcsr")||name.equals("x87cw")||name.equals("fpcr"))throw blocked("Exact adopted FP-control save/restore form absent for a mutating native frame");
            if(name.equals("fcsr")){Mem address=savedAddress(event,slot,32);Reg z=gp("x0"),p=aux;if(load){direct("lw",Map.of("rd",p,"address",address));direct("fcsr.csr",Map.of("rd",z,"rs1_or_zimm",p,"csr",unsigned(3,12),"csr_funct3",unsigned(1,3)));}else{direct("fcsr.csr",Map.of("rd",p,"rs1_or_zimm",z,"csr",unsigned(3,12),"csr_funct3",unsigned(2,3)));direct("sw",Map.of("address",address,"rs2",p));}return;}
            int bits=Math.toIntExact(slot.size()*8);Reg value=savedRegister(name,bits);Mem address=savedAddress(event,slot,bits);
            if(x86()){String form=name.startsWith("xmm")?(load?"sse2.movdqu.load/128/RM":"sse2.movdqu.store/128/MR"):(load?"mov.r_rm/64/RM":"mov.r_rm/64/MR");direct(form,load?Map.of("dest",value,"src",address):Map.of("dest",address,"src",value));}
            else if(a64()){String suffix=name.startsWith("v")?"d":"8";direct((load?"ldr.":"str.")+suffix+".unsignedoff",Map.of("address",address,"rt",value));}
            else{String form=name.startsWith("fs")?(load?"fld":"fsd"):(load?"ld":"sd");direct(form,load?Map.of("rd",value,"address",address):Map.of("address",address,"rs2",value));}
        }
        void pair(Event a,Event c){if(!a64()||!a.instructionGroup().equals(c.instructionGroup())||a.kind()!=c.kind()||a.spBefore()!=c.spBefore())throw invalid("Invalid paired frame event");Slot first=plan.slot(a.slotId()),second=plan.slot(c.slotId());Slot low=first.offset()<second.offset()?first:second,high=low==first?second:first;if(!low.register().equals("x29")||!high.register().equals("x30")||high.offset()!=low.offset()+8)throw invalid("Paired A64 frame slots differ");long at=offset(a,low);if(at<0||at>504||at%8!=0)throw blocked("Paired A64 frame save outside adopted immediate extent");boolean load=a.kind()==R8AbiFramePlan.EventKind.RESTORE_REG;direct(load?"ldp.x.offset":"stp.x.offset",Map.of("address",mem(sp,at,128,16),"rt",gp("x29"),"rt2",gp("x30")));if(!load)linkSaved=true;}
        void setFp(Event event){Reg fp=savedRegister(event.register(),64);if(x86()){move(fp,sp);return;}long at=offset(event,plan.slot(event.slotId()));if(a64())a64Adjust(fp,sp,at,false);else rvAdjust(fp,sp,at);}
        void probe(Event event){if(event.probeEntryOffset()==null)throw invalid("Missing exact stack probe displacement");long displacement=Math.subtractExact(event.probeEntryOffset(),event.spBefore());if(displacement>=0)throw invalid("Probe must reach lower stack address");
            if(plan.probe().kind()==R8AbiFramePlan.ProbeKind.PAGE_TOUCH){Reg base=sp;long at=displacement;if(x86()){if(at<Integer.MIN_VALUE)throw blocked("Actual x64 page probe outside signed32 extent");direct("mov.r_rm/64/RM",Map.of("dest",aux,"src",mem(base,at,64,8)));}
                else if(a64()){if(at<-256){base=address(at);at=0;}direct(at<0?"ldr.8.unscaled":"ldr.8.unsignedoff",Map.of("address",mem(base,at,64,8),"rt",aux));}
                else{if(at<-2048){base=address(at);at=0;}direct("ld",Map.of("rd",aux,"address",mem(base,at,64,8)));}return;}
            if(plan.probe().kind()!=R8AbiFramePlan.ProbeKind.NATIVE_HELPER||probe==null)throw invalid("Actual native probe plan/binding differs");String form,role,anchor,reloc;long bytes=Math.negateExact(displacement);Reg size;
            if(target==Target.T_WX){size=gp("rax");literal(size,bytes);form="call.rel32/rel32";role="target";anchor="NEXT_INSTRUCTION";reloc="IMAGE_REL_AMD64_REL32";helperSize=bytes;helperSizeRegisterLive=true;}
            else if(target==Target.T_WA){if(!linkSaved||bytes%16!=0)throw blocked("ARM64 native stack probe requires saved LR and exact aligned extent");size=gp("x15");literal(size,bytes/16);form="bl";role="pc_target";anchor="INSTRUCTION_START";reloc="IMAGE_REL_ARM64_BRANCH26";}
            else throw invalid("Native stack probe helper outside adopted Windows targets");if(!reloc.equals(probe.relocationKind()))throw invalid("Actual stack probe relocation differs from selected target");String fixup=ids.get();Instruction call=direct(form,Map.of(role,new Symbol(probe.symbolId(),fixup)));List<Register> uses=new ArrayList<>(call.uses());uses.add(size.register());actual.set(actual.size()-1,new Instruction(call.id(),call.mnemonic(),call.opcodeId(),call.operands(),call.features(),call.defs(),uses,call.implicitEffects(),call.sourceIds(),call.chargeSiteIds()));fixups.add(new Fixup(fixup,Json.obj("kind","INSTRUCTION","mir_id",call.id(),"opcode_id",form,"operand_role",role),reloc,probe.symbolId(),BigInteger.ZERO,anchor,null,false));
        }
        void ret(){if(x86())direct("ret/near",Map.of());else if(a64())direct("ret",Map.of("rn",gp("x30")));else direct("jalr",Map.of("rd",gp("x0"),"rs1",gp("x1"),"imm12",signed(0,12)));}
        void one(Event event){switch(event.kind()){
            case PUSH_SAVE->{if(!x86()||event.spBefore()-event.spAfter()!=8)throw invalid("Invalid planned push save");direct("pushpop.gpr64/push",Map.of("value",gp(event.register())));}
            case ADJUST_SP,RESTORE_SP->adjust(event);
            case STORE_SAVE->saveRestore(event,false);
            case RESTORE_REG->saveRestore(event,true);
            case SET_FP->setFp(event);
            case PROBE->probe(event);
            case RETURN->ret();
            case NO_STATE_CHANGE->direct(x86()?"nop/fixed":"nop",Map.of());
        }}
        List<Instruction> sequence(List<Event> events){actual=new ArrayList<>();helperSizeRegisterLive=false;for(int i=0;i<events.size();i++){
                checkpoint.check();Event first=events.get(i);int start=actual.size();Event second=i+1<events.size()&&events.get(i+1).instructionGroup().equals(first.instructionGroup())?events.get(i+1):null;
                if(second!=null){pair(first,second);i++;}else one(first);if(actual.size()==start)throw invalid("Frame event has no actual selected instruction");List<String> instructions=actual.subList(start,actual.size()).stream().map(Instruction::id).toList();String last=instructions.get(instructions.size()-1);bindings.add(new EventBinding(first.id(),first.instructionGroup(),last,instructions));if(second!=null)bindings.add(new EventBinding(second.id(),second.instructionGroup(),last,instructions));
            }if(helperSizeRegisterLive)throw invalid("Native x64 probe size not consumed by planned SP adjustment");return List.copyOf(actual);}
    }
}
