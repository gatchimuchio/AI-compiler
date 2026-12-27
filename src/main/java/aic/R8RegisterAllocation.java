package aic;

import aic.R8MachineIR.*;
import aic.R8Product.Target;
import aic.R8EvidenceStore.ContentRef;
import java.math.BigInteger;
import java.util.*;
import java.util.function.Supplier;

/** Deterministic whole-alias liveness, allocation and bounded typed spill insertion. */
final class R8RegisterAllocation {
    record FrameBinding(R8AbiFramePlan.Plan plan,ContentRef ref){FrameBinding{Objects.requireNonNull(plan);if(ref==null||!ref.present())throw bad("Actual physical frame plan evidence required");}}
    interface FrameAuthority {FrameBinding plan(MachineFunction function,List<R8AbiFramePlan.SlotDemand> spills,List<String> usedNonvolatile,R8SymbolJson.Checkpoint checkpoint);}
    record Binding(String virtualId,Register physical,String spillSlotId,Set<String> liveInstructionIds,List<String> reloadAndStoreIds){
        Binding{liveInstructionIds=Collections.unmodifiableSet(new LinkedHashSet<>(liveInstructionIds));reloadAndStoreIds=List.copyOf(reloadAndStoreIds);}
    }
    record Result(MachineFunction function,List<Binding> bindings,Map<String,Set<String>> liveIn,Map<String,Set<String>> liveOut,FrameBinding frame){Result{bindings=List.copyOf(bindings);}}
    private record Pool(List<String> gpr,List<String> fp,List<String> scratch,List<String> fpScratch,Set<String> nonvolatile,String stack){ }
    private record Live(Map<String,Set<String>> in,Map<String,Set<String>> out,Map<String,Set<String>> before,Map<String,Set<String>> after,Map<String,Register> virtuals,Map<String,Set<String>> interference,Map<String,Set<String>> points){ }
    private record Scratch(Map<String,Register> forVirtual,Register addressTemp){ }
    static Result allocate(Target target,MachineFunction function,FrameAuthority authority,Supplier<String> ids,R8SymbolJson.Checkpoint checkpoint){
        Objects.requireNonNull(authority);Objects.requireNonNull(ids);Objects.requireNonNull(checkpoint);String isa=R8MirForms.isa(target);Pool pool=pool(target);Live l=live(isa,function,checkpoint);
        List<String> order=new ArrayList<>(l.virtuals().keySet());order.sort(Comparator.<String>comparingInt(v->-l.interference().getOrDefault(v,Set.of()).size()).thenComparing(v->v));
        Map<String,Register> assigned=new LinkedHashMap<>();Map<String,String> spills=new LinkedHashMap<>();List<R8AbiFramePlan.SlotDemand> demands=new ArrayList<>();Set<String> saved=new LinkedHashSet<>();
        for(String key:order){checkpoint.check();Register virtual=l.virtuals().get(key);boolean fp=R8MirForms.vectorRegister(virtual);Set<String> forbidden=new LinkedHashSet<>();for(String other:l.interference().getOrDefault(key,Set.of())){if(other.startsWith("v:")){Register actual=assigned.get(other);if(actual!=null)forbidden.add(R8MirForms.alias(isa,actual));}else forbidden.add(other);}
            List<String> candidates=fp?pool.fp():pool.gpr();List<String> reserved=fp?pool.fpScratch():pool.scratch();String selected=candidates.stream().filter(name->!reserved.contains(name)&&!forbidden.contains(name)).findFirst().orElse(null);
            if(selected!=null){Register physical=R8MirForms.physical(selected,virtual.widthBits(),virtual.registerClass());assigned.put(key,physical);if(pool.nonvolatile().contains(selected))saved.add(selected);}
            else{String slot=ids.get();long bytes=spillBytes(isa,virtual);spills.put(key,slot);demands.add(new R8AbiFramePlan.SlotDemand(slot,R8AbiFramePlan.SlotKind.SPILL,bytes,bytes,null,key.substring(2)));}
        }
        Map<String,Scratch> scratches=new LinkedHashMap<>();for(Block block:function.blocks())for(Instruction instruction:block.instructions()){
            checkpoint.check();for(Register register:instruction.defs())if(register.physical()&&pool.nonvolatile().contains(R8MirForms.alias(isa,register)))saved.add(R8MirForms.alias(isa,register));
            Set<String> relevant=keys(isa,instruction);Set<String> forbidden=new LinkedHashSet<>();for(String key:union(l.before().get(instruction.id()),l.after().get(instruction.id()))){Register r=assigned.get(key);if(r!=null)forbidden.add(R8MirForms.alias(isa,r));else if(!key.startsWith("v:"))forbidden.add(key);}
            for(String key:relevant){Register r=assigned.get(key);if(r!=null)forbidden.add(R8MirForms.alias(isa,r));else if(!key.startsWith("v:"))forbidden.add(key);}
            Map<String,Register> actual=new LinkedHashMap<>();for(String key:relevant)if(spills.containsKey(key)){
                Register declared=l.virtuals().get(key),scratch=choose(isa,declared,pool,forbidden);
                if(scratch==null)throw bad("Finite spill operand assignment unavailable at actual machine instruction "+instruction.id());
                String unit=R8MirForms.alias(isa,scratch);forbidden.add(unit);actual.put(key,scratch);if(pool.nonvolatile().contains(unit))saved.add(unit);
            }
            if(!actual.isEmpty()){Register address=choose(isa,R8MirForms.virtual("spill-address",64,"GPR"),pool,forbidden);if(address!=null&&pool.nonvolatile().contains(R8MirForms.alias(isa,address)))saved.add(R8MirForms.alias(isa,address));scratches.put(instruction.id(),new Scratch(Collections.unmodifiableMap(new LinkedHashMap<>(actual)),address));}
        }
        List<String> frameSaved=saved.stream().map(name->frameRegister(isa,name)).toList();FrameBinding frame=authority.plan(function,List.copyOf(demands),frameSaved,checkpoint);verifyFrame(target,function,frame,demands,new LinkedHashSet<>(frameSaved));
        List<Block> result=new ArrayList<>();Map<String,List<String>> spillInstructions=new LinkedHashMap<>();
        for(Block block:function.blocks()){
            List<Instruction> concrete=new ArrayList<>();for(Instruction instruction:block.instructions()){
                checkpoint.check();Scratch scratch=scratches.get(instruction.id());Map<String,Register> local=scratch==null?Map.of():scratch.forVirtual();Set<String> read=readKeys(isa,instruction,l.virtuals()),write=keys(isa,instruction.defs());
                if(scratch!=null)for(var item:local.entrySet())if(read.contains(item.getKey()))addSpill(target,frame.plan(),spills.get(item.getKey()),item.getValue(),scratch.addressTemp(),true,instruction,ids,concrete,spillInstructions,item.getKey());
                Instruction physical=instruction.registers(reg->{if(reg.physical())return reg;String key=R8MirForms.alias(isa,reg);Register physicalRegister=assigned.get(key);if(physicalRegister==null)physicalRegister=local.get(key);if(physicalRegister==null)throw bad("Virtual register has no assigned location: "+key);return physicalRegister.view(reg.widthBits());});
                // Re-derive form data to reject incorrect physical classes and preserve exact registered effect fields.
                R8MirForms.direct(target,physical.opcodeId(),R8MirForms.roles(target,physical),physical.id(),physical.sourceIds(),physical.chargeSiteIds());
                concrete.add(physical);
                if(scratch!=null)for(var item:local.entrySet())if(write.contains(item.getKey()))addSpill(target,frame.plan(),spills.get(item.getKey()),item.getValue(),scratch.addressTemp(),false,instruction,ids,concrete,spillInstructions,item.getKey());
            }result.add(block.withInstructions(concrete));
        }
        List<Binding> bindings=new ArrayList<>();for(String key:order)bindings.add(new Binding(key.substring(2),assigned.get(key),spills.get(key),l.points().getOrDefault(key,Set.of()),spillInstructions.getOrDefault(key,List.of())));
        return new Result(function.withBlocks(frame.ref(),result),bindings,immutable(l.in()),immutable(l.out()),frame);
    }
    private static Register choose(String isa,Register wanted,Pool pool,Set<String> forbidden){
        boolean fp=R8MirForms.vectorRegister(wanted);List<String> candidates=new ArrayList<>(fp?pool.fpScratch():pool.scratch());for(String reg:fp?pool.fp():pool.gpr())if(!candidates.contains(reg))candidates.add(reg);
        for(String name:candidates)if(!forbidden.contains(name))return R8MirForms.physical(name,wanted.widthBits(),wanted.registerClass());return null;
    }
    private static void verifyFrame(Target target,MachineFunction input,FrameBinding frame,List<R8AbiFramePlan.SlotDemand> requests,Set<String> saved){
        var r=frame.plan().request();if(r.target()!=target||!r.functionId().equals(input.id())||!new HashSet<>(r.usedNonvolatileRegisters()).containsAll(saved))throw bad("Actual spill frame target/function/nonvolatile scope differs");
        for(var demand:requests){R8AbiFramePlan.Slot slot=frame.plan().slot(demand.id());if(slot.kind()!=R8AbiFramePlan.SlotKind.SPILL||slot.size()!=demand.size()||slot.alignment()!=demand.alignment()||slot.offset()%slot.alignment()!=0||!slot.base().equals("FRAME_SP"))throw bad("Actual spill slot geometry differs: "+demand.id());}
    }
    private static Live live(String isa,MachineFunction function,R8SymbolJson.Checkpoint checkpoint){
        Map<String,Block> blocks=new LinkedHashMap<>();Map<String,String> edgeTargets=new LinkedHashMap<>();Map<String,Register> virtuals=new LinkedHashMap<>();Set<String> instructionIds=new HashSet<>();
        for(Block block:function.blocks()){
            if(blocks.putIfAbsent(block.id(),block)!=null)throw bad("Duplicate actual machine block identity");
            for(String edge:block.incomingEdges())if(edgeTargets.putIfAbsent(edge,block.id())!=null)throw bad("Ambiguous machine incoming edge "+edge);
            for(Instruction instruction:block.instructions()){if(!instructionIds.add(instruction.id()))throw bad("Duplicate actual machine instruction identity");for(Register register:registers(instruction))if(!register.physical()){
                    String key=R8MirForms.alias(isa,register);Register previous=virtuals.get(key);if(previous!=null&&!previous.registerClass().equals(register.registerClass()))throw bad("Virtual alias changes register class: "+key);
                    if(previous==null||previous.widthBits()<register.widthBits())virtuals.put(key,register);
                }}
        }
        Map<String,List<String>> successors=new LinkedHashMap<>();Set<String> outgoing=new HashSet<>();for(Block block:function.blocks()){
            List<String> actual=new ArrayList<>();for(String edge:block.successorEdges()){String target=edgeTargets.get(edge);if(target==null||!outgoing.add(edge))throw bad("Unbound or duplicate actual machine successor edge "+edge);actual.add(target);}successors.put(block.id(),actual);
        }
        if(!outgoing.equals(edgeTargets.keySet()))throw bad("Actual machine CFG edge population differs");
        Map<String,Set<String>> in=new LinkedHashMap<>(),out=new LinkedHashMap<>(),use=new LinkedHashMap<>(),def=new LinkedHashMap<>();
        for(Block block:function.blocks()){
            Set<String> u=new LinkedHashSet<>(),d=new LinkedHashSet<>();for(Instruction instruction:block.instructions()){
                Set<String> reads=readKeys(isa,instruction,virtuals);reads.removeAll(d);u.addAll(reads);d.addAll(keys(isa,instruction.defs()));
            }in.put(block.id(),new LinkedHashSet<>());out.put(block.id(),new LinkedHashSet<>());use.put(block.id(),u);def.put(block.id(),d);
        }
        List<Block> reverse=new ArrayList<>(function.blocks());Collections.reverse(reverse);boolean changed;
        do{changed=false;for(Block block:reverse){checkpoint.check();Set<String> next=new LinkedHashSet<>();for(String succ:successors.get(block.id()))next.addAll(in.get(succ));Set<String> before=new LinkedHashSet<>(next);before.removeAll(def.get(block.id()));before.addAll(use.get(block.id()));if(!before.equals(in.get(block.id()))||!next.equals(out.get(block.id()))){in.put(block.id(),before);out.put(block.id(),next);changed=true;}}}while(changed);
        Map<String,Set<String>> before=new LinkedHashMap<>(),after=new LinkedHashMap<>(),interference=new LinkedHashMap<>(),points=new LinkedHashMap<>();
        for(Block block:function.blocks()){
            Set<String> living=new LinkedHashSet<>(out.get(block.id()));List<Instruction> instructions=new ArrayList<>(block.instructions());Collections.reverse(instructions);
            for(Instruction instruction:instructions){checkpoint.check();Set<String> reads=readKeys(isa,instruction,virtuals),writes=keys(isa,instruction.defs());after.put(instruction.id(),new LinkedHashSet<>(living));
                for(String defined:writes)for(String other:living)interfere(interference,defined,other);
                Set<String> simultaneous=union(reads,writes);for(String a:simultaneous)for(String b:simultaneous)interfere(interference,a,b);
                living.removeAll(writes);living.addAll(reads);before.put(instruction.id(),new LinkedHashSet<>(living));for(String a:living)for(String b:living)interfere(interference,a,b);Set<String> present=union(living,after.get(instruction.id()));present.addAll(simultaneous);for(String key:present)if(virtuals.containsKey(key))points.computeIfAbsent(key,k->new LinkedHashSet<>()).add(instruction.id());
            }
        }
        return new Live(in,out,before,after,virtuals,interference,points);
    }
    private static Set<String> readKeys(String isa,Instruction instruction,Map<String,Register> virtuals){
        Set<String> read=keys(isa,instruction.uses());if(isa.equals("x86_64"))for(Register register:instruction.defs())if(!register.physical()){
            String key=R8MirForms.alias(isa,register);Register widest=virtuals.get(key);if(widest!=null&&register.widthBits()<widest.widthBits()&&(register.widthBits()<32||R8MirForms.vectorRegister(register)))read.add(key);
        }return read;
    }
    private static List<Register> registers(Instruction instruction){List<Register> registers=new ArrayList<>(instruction.uses());registers.addAll(instruction.defs());for(Operand op:instruction.operands()){
        if(op instanceof Reg r)registers.add(r.register());else if(op instanceof Mem mem){if(mem.base()!=null)registers.add(mem.base());if(mem.index()!=null)registers.add(mem.index());}
    }return registers;}
    private static Set<String> keys(String isa,Instruction instruction){return keys(isa,registers(instruction));}
    private static Set<String> keys(String isa,List<Register> registers){Set<String> keys=new LinkedHashSet<>();for(Register register:registers)if(!R8MirForms.hardZero(isa,register))keys.add(R8MirForms.alias(isa,register));return keys;}
    private static Set<String> union(Set<String> first,Set<String> second){Set<String> out=new LinkedHashSet<>(first);out.addAll(second);return out;}
    private static void interfere(Map<String,Set<String>> graph,String a,String b){if(a.equals(b))return;if(a.startsWith("v:"))graph.computeIfAbsent(a,k->new LinkedHashSet<>()).add(b);if(b.startsWith("v:"))graph.computeIfAbsent(b,k->new LinkedHashSet<>()).add(a);}
    private static Map<String,Set<String>> immutable(Map<String,Set<String>> source){Map<String,Set<String>> out=new LinkedHashMap<>();source.forEach((k,v)->out.put(k,Collections.unmodifiableSet(new LinkedHashSet<>(v))));return Collections.unmodifiableMap(out);}
    private static String frameRegister(String isa,String name){if(!isa.equals("riscv64"))return name;if(name.equals("x8"))return "s0";if(name.equals("x9"))return "s1";if(name.matches("x(1[89]|2[0-7])"))return "s"+(Integer.parseInt(name.substring(1))-16);if(name.equals("x1"))return "ra";if(name.equals("f8"))return "fs0";if(name.equals("f9"))return "fs1";if(name.matches("f(1[89]|2[0-7])"))return "fs"+(Integer.parseInt(name.substring(1))-16);return name;}
    private static long spillBytes(String isa,Register register){
        int width=register.widthBits();if(!R8MirForms.vectorRegister(register)){if(isa.equals("riscv64"))return 8;if(isa.equals("aarch64"))return width<=32?4:8;if(Set.of(8,16,32,64).contains(width))return width/8;}
        else if(Set.of(32,64,128).contains(width)&&(!isa.equals("riscv64")||width<=64))return width/8;
        throw bad("No exact spill representation for register class/width "+register.registerClass()+"/"+width);
    }
    private static void addSpill(Target target,R8AbiFramePlan.Plan frame,String slotId,Register register,Register addressScratch,boolean load,Instruction source,Supplier<String> ids,List<Instruction> into,Map<String,List<String>> mapped,String virtual){
        String isa=R8MirForms.isa(target);R8AbiFramePlan.Slot slot=frame.slot(slotId);int bytes=Math.toIntExact(slot.size()),bits=bytes*8;Register stack=R8MirForms.physical(isa.equals("x86_64")?"rsp":isa.equals("aarch64")?"sp":"x2",64,"GPR");Register base=stack;
        long displacement=slot.offset();boolean fits=isa.equals("x86_64")?displacement<=Integer.MAX_VALUE:isa.equals("aarch64")?displacement%bytes==0&&displacement/bytes<=4095:displacement<=2047;
        List<Instruction> actual=new ArrayList<>();if(!fits){
            if(addressScratch==null)throw bad("Exact large spill offset requires admitted address scratch");base=addressScratch.view(64);Reg destination=new Reg(base),sp=new Reg(stack);
            if(isa.equals("aarch64")){
                long remaining=displacement;Reg from=sp;
                while(remaining>0){boolean pages=remaining>=4096;long immediate=pages?Math.min(4095,remaining>>>12):Math.min(4095,remaining);if(immediate<=0)throw bad("Invalid A64 spill address displacement");actual.add(R8MirForms.direct(target,"add.imm",Map.of("sf",new Imm(BigInteger.ONE,1,"UNSIGNED"),"sh",new Imm(pages?BigInteger.ONE:BigInteger.ZERO,1,"UNSIGNED"),"imm12",new Imm(BigInteger.valueOf(immediate),12,"UNSIGNED"),"rn",from,"rd",destination),ids.get(),source.sourceIds(),List.of()));remaining-=pages?immediate<<12:immediate;from=destination;}
            }else if(isa.equals("riscv64")){
                actual.addAll(R8MirForms.expand(target,"LITERAL",Map.of("d",destination,"value",new Imm(BigInteger.valueOf(displacement),64,"BIT_PATTERN")),ids,source.sourceIds(),List.of()));actual.addAll(R8MirForms.expand(target,"ADD",Map.of("d",destination,"a",sp,"b",destination),ids,source.sourceIds(),List.of()));
            }else throw bad("Exact x86 frame displacement exceeds signed32 geometry");displacement=0;
        }
        Reg value=new Reg(register.view(bits));Mem address=new Mem(base,null,1,BigInteger.valueOf(displacement),bits,Math.toIntExact(slot.alignment()),"STACK",displacement==0?"BASE_ONLY":"DISPLACEMENT");boolean fp=R8MirForms.vectorRegister(register);String form;Map<String,Operand> operands;
        if(isa.equals("x86_64")){
            if(fp){form=bits==128?(load?"sse2.movdqu.load/128/RM":"sse2.movdqu.store/128/MR"):(bits==32?"sse.mov.f32":"sse.mov.f64")+(load?"/load":"/store");}
            else form="mov.r_rm/"+bits+(load?"/RM":"/MR");operands=load?Map.of("dest",value,"src",address):Map.of("dest",address,"src",value);
        }else if(isa.equals("aarch64")){
            String suffix=fp?(bits==32?"s":bits==64?"d":"q"):Integer.toString(bytes);form=(load?"ldr.":"str.")+suffix+".unsignedoff";operands=Map.of("address",address,"rt",value);
        }else{
            form=fp?(bits==32?(load?"flw":"fsw"):(load?"fld":"fsd")):(load?"ld":"sd");operands=load?Map.of("rd",value,"address",address):Map.of("address",address,"rs2",value);
        }
        actual.add(R8MirForms.direct(target,form,operands,ids.get(),source.sourceIds(),List.of()));into.addAll(actual);List<String> observations=mapped.computeIfAbsent(virtual,k->new ArrayList<>());for(Instruction ins:actual)observations.add(ins.id());
    }
    private static Pool pool(Target target){
        String isa=R8MirForms.isa(target);
        if(isa.equals("x86_64")){
            List<String> gpr=List.of("rax","rcx","rdx","rbx","rsi","rdi","r8","r9","r12","r13","r14","r15");List<String> scratch=List.of("r10","r11","rax","rcx","rdx","r8","r9");Set<String> saved=new LinkedHashSet<>(List.of("rbx","rbp","r12","r13","r14","r15"));if(target==Target.T_WX){saved.addAll(List.of("rsi","rdi"));saved.addAll(numbered("xmm",6,15));}
            return new Pool(gpr,numbered("xmm",0,15),scratch,List.of("xmm4","xmm5","xmm3","xmm2"),saved,"rsp");
        }
        if(isa.equals("aarch64")){
            List<String> gpr=new ArrayList<>(numbered("x",0,15));gpr.addAll(numbered("x",19,28));Set<String> saved=new LinkedHashSet<>(numbered("x",19,29));saved.addAll(numbered("v",8,15));
            return new Pool(gpr,numbered("v",0,31),List.of("x16","x17","x9","x10","x11","x12","x13","x14","x15"),List.of("v28","v29","v30","v31"),saved,"sp");
        }
        List<String> gpr=numbered("x",9,27);Set<String> saved=new LinkedHashSet<>(List.of("x8","x9","f8","f9"));saved.addAll(numbered("x",18,27));saved.addAll(numbered("f",18,27));return new Pool(gpr,numbered("f",0,31),List.of("x5","x6","x7","x28","x29","x30","x31"),List.of("f28","f29","f30","f31"),saved,"x2");
    }
    private static List<String> numbered(String prefix,int first,int last){List<String> names=new ArrayList<>();for(int i=first;i<=last;i++)names.add(prefix+i);return names;}
    private static AicException bad(String detail){return new AicException("E_CAPABILITY_UNSUPPORTED",detail);}
}
