package aic;

import aic.R8MachineIR.*;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.util.*;
import java.util.function.Supplier;

/** Typed factory for the adopted target-form registry and its WordMIR expansions. */
final class R8MirForms {
    private static final String FORMS="DP13_FinalFormRegistry.jsonl", WORDS="DP13_FinalWordMIRBindings.jsonl";
    record Form(String isa,String base,String id,List<String> targets,List<String> features,List<Map<String,Object>> roles,Map<String,Object> payload,Map<String,Object> variant) {
        Form { targets=List.copyOf(targets);features=List.copyOf(features);roles=List.copyOf(roles); }
        boolean x86(){return isa.equals("x86_64");}
        boolean specialized(){return payload.containsKey("specialized_form");}
    }
    private static final class Registry {
        final Map<String,Form> variants=new LinkedHashMap<>();
        final Set<String> macros=new LinkedHashSet<>();
        Registry(){
            List<Map<String,Object>> rows=R8Product.current().linesAsset(FORMS);
            if(rows.size()!=314)throw bad("Frozen form population differs");
            for(Map<String,Object> row:rows){
                String isa=Json.text(row.get("isa")),base=Json.text(row.get("encoding_id"));List<String> targets=texts(row.get("legal_targets"));Map<String,Object> payload=Json.object(row.get("payload"));
                if(payload.containsKey("typed_variants")){
                    for(Map<String,Object> variant:objects(payload.get("typed_variants"))){String id=Json.text(variant.get("mir_opcode_id"));add(new Form(isa,base,id,targets,texts(payload.get("feature_requirements")),objects(variant.get("ordered_operands")),payload,variant));}
                }else{
                    String id=Json.text(payload.get("mir_opcode_id"));List<String> required=payload.containsKey("feature_required")?texts(payload.get("feature_required")):List.of("x86-64-v1");
                    List<Map<String,Object>> roles=objects(payload.get("ordered_operands")).stream().filter(r->!"DERIVED_NO_OPERAND".equals(r.get("machine_operand"))).toList();
                    add(new Form(isa,base,id,targets,required,roles,payload,Map.of()));
                }
            }
            for(Map<String,Object> row:R8Product.current().linesAsset(WORDS)){String id=Json.text(row.get("id"));if(!macros.add(id))throw bad("Duplicate WordMIR binding");for(Map<String,Object> step:objects(row.get("selected_machine_steps")))if(!variants.containsKey(Json.text(row.get("isa"))+"/"+Json.text(step.get("form"))))throw bad("WordMIR binding form missing: "+id);}
            if(macros.size()!=60)throw bad("Frozen WordMIR population differs");
        }
        private void add(Form form){if(variants.putIfAbsent(form.isa()+"/"+form.id(),form)!=null)throw bad("Duplicate exact typed machine form: "+form.id());}
    }
    private static final class Holder { static final Registry VALUE=new Registry(); }
    static String isa(Target t){return switch(t){case T_LX,T_WX,T_MX->"x86_64";case T_LA,T_WA,T_MA->"aarch64";case T_LR->"riscv64";};}
    static Form form(Target target,String id){Form f=Holder.VALUE.variants.get(isa(target)+"/"+id);if(f==null||!f.targets().contains(target.id))throw bad("Exact machine form unavailable on target: "+id+"@"+target.id);return f;}
    static Map<String,Operand> roles(Target target,Instruction instruction){
        Form form=form(target,instruction.opcodeId());if(form.roles().size()!=instruction.operands().size())throw bad("Exact machine operand population differs: "+instruction.opcodeId());
        Map<String,Operand> out=new LinkedHashMap<>();for(int i=0;i<form.roles().size();i++)out.put(Json.text(form.roles().get(i).get("role")),instruction.operands().get(i));return out;
    }
    static Instruction direct(Target target,String id,Map<String,Operand> operands,String instructionId,List<String> sources,List<String> charges){
        Form f=form(target,id);Set<String> expected=new LinkedHashSet<>();for(Map<String,Object> role:f.roles())expected.add(Json.text(role.get("role")));
        if(!expected.equals(operands.keySet()))throw bad("Exact machine operand roles differ for "+id+": expected "+expected+" actual "+operands.keySet());
        List<Operand> ordered=new ArrayList<>();Set<Register> defs=new LinkedHashSet<>(),uses=new LinkedHashSet<>();Set<Effect> effects=new LinkedHashSet<>();
        for(Map<String,Object> role:f.roles()){
            Operand value=Objects.requireNonNull(operands.get(Json.text(role.get("role"))));validateOperand(f,role,value,operands);ordered.add(value);
            boolean read=false,write=false;
            if(f.x86()&&!f.specialized()){
                String access=Json.text(role.get("access"));read=Set.of("READ","READ_WRITE","RMW","ADDRESS_ONLY").contains(access);write=Set.of("WRITE","READ_WRITE","RMW").contains(access);
                if(value instanceof Mem&&access.equals("ADDRESS_ONLY")){addressUses((Mem)value,uses);continue;}
            }else if(f.specialized()){
                read=value instanceof Mem;write=value instanceof Reg;
            }else{
                List<String> fields=texts(role.get("source_fields"));read=fields.stream().anyMatch(texts(f.payload().get("reads"))::contains);write=fields.stream().anyMatch(texts(f.payload().get("writes"))::contains);
                if(value instanceof Mem){read=memoryRead(f);write=memoryWrite(f);}
            }
            if(value instanceof Reg operand){if(read)uses.add(operand.register());if(write&&!hardZero(f.isa(),operand.register()))defs.add(operand.register());}
            if(value instanceof Mem memory){addressUses(memory,uses);if(read)effects.add(new Effect("MEMORY_READ",memory.addressSpace()));if(write)effects.add(new Effect("MEMORY_WRITE",memory.addressSpace()));}
        }
        if(f.x86())x86Effects(target,f,defs,uses,effects);else wordEffects(target,f,operands,defs,uses,effects);
        return new Instruction(instructionId,f.base(),f.id(),ordered,f.features(),List.copyOf(defs),List.copyOf(uses),List.copyOf(effects),sources,charges);
    }
    private static void validateOperand(Form f,Map<String,Object> role,Operand value,Map<String,Operand> all){
        String shape=Json.text(role.get("machine_operand"));boolean matches=switch(shape){
            case "REGISTER"->value instanceof Reg;case "MEMORY"->value instanceof Mem;case "REGISTER_OR_MEMORY"->value instanceof Reg||value instanceof Mem;
            case "IMMEDIATE"->value instanceof Imm||value instanceof Symbol&&f.x86()&&f.variant().containsKey("packing")&&Json.object(f.variant().get("packing")).get("immediate_field") instanceof Map<?,?> field&&Objects.equals(field.get("role"),role.get("role"));case "IMMEDIATE_OR_SYMBOL"->value instanceof Imm||value instanceof Symbol;case "REGISTER_OR_IMMEDIATE"->value instanceof Reg||value instanceof Imm;
            case "LABEL_OR_SYMBOL"->value instanceof Label||value instanceof Symbol;case "SYMBOL"->value instanceof Symbol;default->false;};
        if(!matches)throw bad("Operand shape differs for "+f.id()+"/"+role.get("role"));
        if(value instanceof Mem m){if(m.widthBits()<1||m.alignmentBytes()<1||Integer.bitCount(m.alignmentBytes())!=1||!Set.of(1,2,4,8).contains(m.scale()))throw bad("Invalid memory geometry");if(!f.x86()&&(m.index()!=null||m.scale()!=1||m.base()==null))throw bad("Exact word ISA memory form requires single base");if(m.base()!=null&&m.base().widthBits()!=64||m.index()!=null&&m.index().widthBits()!=64)throw bad("Exact machine address register must be word64");if(m.base()!=null&&m.base().physical()){physicalCode(f.isa(),m.base());if(vectorRegister(m.base())||f.isa().equals("aarch64")&&alias(f.isa(),m.base()).equals("xzr"))throw bad("Actual base register invalid for memory address");}if(m.index()!=null&&m.index().physical()){physicalCode(f.isa(),m.index());if(vectorRegister(m.index())||f.x86()&&alias(f.isa(),m.index()).equals("rsp"))throw bad("Actual index register invalid for memory address");}validateMemory(f,m,all);}
        if(value instanceof Imm i)validateImmediate(f,role,i,all);
        if(value instanceof Reg register&&register.register().physical()){physicalCode(f.isa(),register.register());if(f.x86()&&Set.of("ah","bh","ch","dh").contains(register.register().name().toLowerCase(Locale.ROOT)))throw bad("Explicit high-byte aliases are outside adopted typed forms");}
        if(f.x86()&&!f.specialized()){
            Object width=role.get("width_bits");if(width instanceof Number||width instanceof String&&width.toString().matches("[0-9]+")){int n=Integer.parseInt(width.toString());if(value instanceof Reg r&&r.register().widthBits()!=n||value instanceof Mem m&&m.widthBits()!=n)throw bad("Exact machine operand width differs: "+f.id()+"/"+role.get("role"));}
            String kind=Json.text(role.get("kind"));if(value instanceof Reg r){if(kind.startsWith("XMM")!=vectorRegister(r.register()))throw bad("Exact x86 register class differs: "+f.id());if(role.get("fixed_register")!=null&&(!r.register().kind().equals("PHYSICAL")||!alias(f.isa(),r.register()).equals(alias(f.isa(),physical(Json.text(role.get("fixed_register")),8,"GPR")))))throw bad("Exact x86 fixed register differs");}
            if(role.get("constant")!=null&&value instanceof Imm i&&!i.value().equals(new BigInteger(role.get("constant").toString())))throw bad("Exact machine immediate differs");
        }else if(!f.specialized()&&value instanceof Reg r){
            String conversion=Json.text(role.get("conversion"));int expected=registerWidth(conversion,all);if(expected>0&&r.register().widthBits()!=expected)throw bad("Exact machine register width differs: "+f.id()+"/"+role.get("role"));
            boolean vector=conversion.contains("FPR")||conversion.startsWith("VREG")||conversion.startsWith("V0..");if(vector!=vectorRegister(r.register()))throw bad("Exact machine register class differs: "+f.id()+"/"+role.get("role"));
            if(r.register().physical()&&f.isa().equals("aarch64")){String actual=alias(f.isa(),r.register());if(actual.equals("sp")&&!conversion.contains("SP(")||actual.equals("xzr")&&!conversion.contains("ZR"))throw bad("Exact A64 SP/ZR role differs: "+f.id()+"/"+role.get("role"));}
        }
    }
    private static void validateImmediate(Form f,Map<String,Object> role,Imm i,Map<String,Operand> all){
        BigInteger value=i.value();int width=i.widthBits();if(width>128||i.signedness().equals("SIGNED")&&!fitsSigned(value,width)||!i.signedness().equals("SIGNED")&&(value.signum()<0||value.bitLength()>width))throw bad("Machine immediate outside declared bit representation");
        if(f.x86()&&!f.specialized()){
            if("CC".equals(role.get("kind"))&&(value.signum()<0||value.compareTo(BigInteger.valueOf(15))>0))throw bad("Exact x86 condition selector outside range");
            Map<String,Object> packing=Json.object(f.variant().get("packing"));if(packing.get("immediate_field")!=null){Map<String,Object> field=Json.object(packing.get("immediate_field"));if(Objects.equals(field.get("role"),role.get("role"))){int n=Integer.parseInt(field.get("encoded_bits").toString()),semantic=Integer.parseInt(field.get("semantic_width_bits").toString());BigInteger mask=BigInteger.ONE.shiftLeft(n).subtract(BigInteger.ONE),targetMask=BigInteger.ONE.shiftLeft(semantic).subtract(BigInteger.ONE),actual=value.and(mask);if("SIGN_EXTEND".equals(field.get("extension"))&&actual.testBit(n-1))actual=actual.subtract(BigInteger.ONE.shiftLeft(n));if(!actual.and(targetMask).equals(value.and(targetMask))||value.bitLength()>semantic)throw bad("Exact x86 immediate extension would change operand bits");}}
            return;
        }
        if(f.specialized())return;String conversion=Json.text(role.get("conversion")),name=Json.text(role.get("role"));
        if(conversion.startsWith("signed12")&&!fitsSigned(value,12))throw bad("Exact signed12 immediate out of range");
        if(conversion.contains("upper20")&&!fitsSigned(value,20)&&!(value.signum()>=0&&value.bitLength()<=20&&name.equals("address_high")))throw bad("Exact upper20 immediate out of range");
        if(conversion.contains("width selector")||conversion.startsWith("size[0]")||conversion.startsWith("bit22")||conversion.startsWith("explicit bit0/1")||name.equals("invert")||name.equals("sh"))if(value.signum()<0||value.bitLength()>1)throw bad("Exact one-bit architecture selector out of range");
        if(conversion.contains("0..13")&&(value.signum()<0||value.compareTo(BigInteger.valueOf(13))>0))throw bad("Exact A64 condition code out of range");
        if(conversion.contains("3 invalid")&&(value.signum()<0||value.compareTo(BigInteger.TWO)>0))throw bad("Unadmitted shift selector");
        if(conversion.contains("<width")||conversion.contains("0..width-1")){int operandWidth=all.containsKey("sf")&&bit(all,"sf")?64:32;if(value.signum()<0||value.compareTo(BigInteger.valueOf(operandWidth))>=0)throw bad("Immediate beyond exact operand width");}
        if(conversion.contains("halfword index")){int count=all.containsKey("sf")&&bit(all,"sf")?4:2;if(value.signum()<0||value.compareTo(BigInteger.valueOf(count))>=0)throw bad("Halfword index outside selected A64 width");}
        if(conversion.contains("unsigned16")&&value.bitLength()>16||conversion.contains("unsigned 12-bit")&&value.bitLength()>12||conversion.contains("unsigned shamt 0..31")&&value.bitLength()>5||conversion.contains("unsigned shamt 0..63")&&value.bitLength()>6||conversion.contains("single integer0..63")&&value.bitLength()>6)throw bad("Selected architecture immediate exceeds field width");
        if(conversion.contains("rounding code")&&!(value.compareTo(BigInteger.ZERO)>=0&&value.compareTo(BigInteger.valueOf(4))<=0||value.equals(BigInteger.valueOf(7))))throw bad("Unadmitted RV rounding code");
    }
    private static boolean fitsSigned(BigInteger value,int bits){BigInteger bound=BigInteger.ONE.shiftLeft(bits-1);return value.compareTo(bound.negate())>=0&&value.compareTo(bound)<0;}
    private static void validateMemory(Form f,Mem m,Map<String,Operand> roles){
        if(f.x86())return;BigInteger disp=m.displacement();String base=f.base();
        if(f.isa().equals("aarch64")){
            if(base.endsWith(".unsignedoff")){String[] fields=base.split("\\.");int bytes=switch(fields[1]){case "s"->4;case "d"->8;case "q"->16;default->Integer.parseInt(fields[1]);};if(m.widthBits()!=bytes*8||disp.signum()<0||disp.mod(BigInteger.valueOf(bytes)).signum()!=0||disp.divide(BigInteger.valueOf(bytes)).bitLength()>12)throw bad("Exact A64 unsigned scaled memory field differs");}
            else if(base.endsWith(".unscaled")){String[] fields=base.split("\\.");int bytes=Integer.parseInt(fields[1]);if(m.widthBits()!=bytes*8||!fitsSigned(disp,9))throw bad("Exact A64 unscaled memory field differs");}
            else if(base.startsWith("ldp.")||base.startsWith("stp.")){int scale=base.contains(".x.")?8:16;if(disp.mod(BigInteger.valueOf(scale)).signum()!=0||!fitsSigned(disp.divide(BigInteger.valueOf(scale)),7))throw bad("Exact A64 paired displacement differs");}
            else if(roles.containsKey("width64")){int bytes=bit(roles,"width64")?8:4;if(disp.signum()!=0||m.widthBits()!=8*bytes||m.alignmentBytes()<bytes)throw bad("Actual A64 atomic memory width/alignment differs");}
        }else if(base.startsWith("lr.")||base.startsWith("sc.")||base.startsWith("amo")){int bytes=base.endsWith(".w")?4:8;if(disp.signum()!=0||m.widthBits()!=bytes*8||m.alignmentBytes()<bytes)throw bad("Actual RV atomic base/width/alignment differs");}
        else if(!fitsSigned(disp,12))throw bad("Exact RV memory signed12 displacement differs");
    }
    private static int registerWidth(String conversion,Map<String,Operand> operands){
        if(conversion.contains("sf?64:32"))return bit(operands,"sf")?64:32;
        if(conversion.contains("width64?64:32"))return bit(operands,"width64")?64:32;
        if(conversion.contains("bit_index<32"))return imm(operands,"bit_index").value().compareTo(BigInteger.valueOf(32))<0?32:64;
        if(conversion.contains("S/D view"))return bit(operands,"ftype")?64:32;
        if(conversion.contains("GPR32")||conversion.startsWith("W0")||conversion.contains("FPR32")||conversion.contains("VREG_S")||conversion.endsWith(" S; no SP"))return 32;
        if(conversion.contains("VREG_Q")||conversion.endsWith(" Q; no SP"))return 128;
        if(conversion.contains("GPR64")||conversion.startsWith("X0")||conversion.contains("FPR64")||conversion.contains("VREG_D")||conversion.endsWith(" D; no SP"))return 64;
        return 0;
    }
    private static boolean memoryRead(Form f){return texts(f.payload().get("effects")).stream().anyMatch(e->Set.of("memory_read","read_memory","read_atomic_memory","read_modify_write","atomic_memory").contains(e));}
    private static boolean memoryWrite(Form f){return texts(f.payload().get("effects")).stream().anyMatch(e->Set.of("write_memory","write_atomic_memory","read_modify_write","conditional_store","conditional_atomic_store","atomic_memory").contains(e));}
    private static void addressUses(Mem memory,Set<Register> uses){if(memory.base()!=null)uses.add(memory.base());if(memory.index()!=null)uses.add(memory.index());}
    static Register physical(String name,int width,String registerClass){return new Register("PHYSICAL",name.toLowerCase(Locale.ROOT),registerClass,width);}
    static Register virtual(String name,int width,String registerClass){return new Register("VIRTUAL",name,registerClass,width);}
    static boolean vectorRegister(Register r){return !r.registerClass().equals("GPR");}
    static boolean hardZero(String isa,Register r){return r.kind().equals("PHYSICAL")&&(isa.equals("aarch64")&&alias(isa,r).equals("xzr")||isa.equals("riscv64")&&alias(isa,r).equals("x0"));}
    static String alias(String isa,Register register){
        if(register.kind().equals("VIRTUAL"))return "v:"+register.name();String name=register.name().toLowerCase(Locale.ROOT);
        if(isa.equals("x86_64")){
            for(String[] group:new String[][]{{"rax","eax","ax","al","ah"},{"rbx","ebx","bx","bl","bh"},{"rcx","ecx","cx","cl","ch"},{"rdx","edx","dx","dl","dh"},{"rsi","esi","si","sil"},{"rdi","edi","di","dil"},{"rbp","ebp","bp","bpl"},{"rsp","esp","sp","spl"}})if(Arrays.asList(group).contains(name))return group[0];
            if(name.matches("r(?:[89]|1[0-5])[dwb]?"))return name.replaceFirst("[dwb]$","");if(name.matches("[xyz]mm[0-9]+"))return "xmm"+name.replaceFirst("^[xyz]mm","");return name;
        }
        if(isa.equals("aarch64")){if(name.equals("wzr"))return "xzr";if(name.equals("wsp"))return "sp";if(name.matches("w[0-9]+"))return "x"+name.substring(1);if(name.matches("[bhsdqv][0-9]+"))return "v"+name.substring(1);return name;}
        if(isa.equals("riscv64")){
            if(name.matches("a[0-7]"))return "x"+(10+Integer.parseInt(name.substring(1)));if(name.matches("fa[0-7]"))return "f"+(10+Integer.parseInt(name.substring(2)));
            if(name.matches("t[0-6]")){int n=Integer.parseInt(name.substring(1));return "x"+(n<3?5+n:25+n);}if(name.matches("ft(?:[0-9]|1[01])")){int n=Integer.parseInt(name.substring(2));return "f"+(n<8?n:n+20);}
            if(name.matches("s(?:[0-9]|1[01])")){int n=Integer.parseInt(name.substring(1));return "x"+(n<2?8+n:16+n);}if(name.matches("fs(?:[0-9]|1[01])")){int n=Integer.parseInt(name.substring(2));return "f"+(n<2?8+n:16+n);}
            return switch(name){case "zero"->"x0";case "ra"->"x1";case "sp"->"x2";case "gp"->"x3";case "tp"->"x4";case "fp"->"x8";default->name;};
        }return name;
    }
    static int physicalCode(String isa,Register register){
        if(!register.physical())throw bad("Actual physical register required");String name=alias(isa,register);
        if(isa.equals("x86_64")){
            List<String> gpr=List.of("rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15");int id=gpr.indexOf(name);if(id>=0&&!vectorRegister(register))return id;if(name.matches("xmm(?:[0-9]|1[0-5])")&&vectorRegister(register))return Integer.parseInt(name.substring(3));
        }else if(isa.equals("aarch64")){
            if(!vectorRegister(register)&&(name.equals("sp")||name.equals("xzr")))return 31;if(name.matches("x(?:[0-9]|[12][0-9]|30)")&&!vectorRegister(register)||name.matches("v(?:[0-9]|[12][0-9]|3[01])")&&vectorRegister(register))return Integer.parseInt(name.substring(1));
        }else if(name.matches("[xf](?:[0-9]|[12][0-9]|3[01])")&&(name.startsWith("f")==vectorRegister(register)))return Integer.parseInt(name.substring(1));
        throw bad("Unregistered physical register alias or class: "+register.name()+"/"+register.registerClass());
    }
    private static Register view(String isa,Register r,int width){
        if(r.kind().equals("VIRTUAL"))return virtual(r.name(),width,r.registerClass());String name=alias(isa,r);
        if(isa.equals("aarch64")&&width==32&&!vectorRegister(r)){if(name.equals("sp"))name="wsp";else if(name.equals("xzr"))name="wzr";else if(name.startsWith("x"))name="w"+name.substring(1);}
        return physical(name,width,r.registerClass());
    }
    private static void x86Effects(Target target,Form f,Set<Register> defs,Set<Register> uses,Set<Effect> effects){
        String base=f.base(),prefix=base.split("\\.")[0];
        if(Set.of("adc","sbb","setcc","cmovcc","jcc").contains(prefix))effects.add(new Effect("FLAGS_READ","RFLAGS"));
        if(Set.of("add","adc","sub","sbb","cmp","and","or","xor","test","neg","mul","imul","div","idiv","rol","ror","shl","shr","sar").contains(prefix)||Set.of("atomic.cmpxchg","atomic.xadd","sse.ucomiss","sse.ucomisd","linux.tls.add_tp_rax.fs0").contains(base))effects.add(new Effect("FLAGS_WRITE","RFLAGS"));
        if(Set.of("shl","shr","sar","rol","ror").contains(prefix))effects.add(new Effect("FLAGS_READ","RFLAGS"));
        for(Map<String,Object> implicit:objects(f.variant().getOrDefault("implicit_register_effects",List.of()))){for(var entry:implicit.entrySet()){if(!Set.of("read","write","read_write").contains(entry.getKey()))continue;String rule=entry.getValue().toString();for(String token:rule.split("[^A-Z0-9]+")){Register reg=implicitX86Register(token);if(reg==null)continue;if(!entry.getKey().equals("write"))uses.add(reg);if(!entry.getKey().equals("read"))defs.add(reg);}}}
        if(base.startsWith("call.")||base.equals("tls.gd.call.lp64")){callClobbers(target,defs,effects);uses.add(physical("rsp",64,"GPR"));defs.add(physical("rsp",64,"GPR"));effects.add(new Effect("MEMORY_WRITE","STACK"));effects.add(new Effect("CALL","ABI"));}
        if(base.equals("ret")){uses.add(physical("rsp",64,"GPR"));defs.add(physical("rsp",64,"GPR"));effects.add(new Effect("MEMORY_READ","STACK"));effects.add(new Effect("RETURN","ABI"));}
        if(prefix.equals("jmp")||prefix.equals("jcc"))effects.add(new Effect("CONTROL_FLOW","PC"));
        if(base.equals("pushpop.gpr64")){uses.add(physical("rsp",64,"GPR"));defs.add(physical("rsp",64,"GPR"));effects.add(new Effect(f.id().contains("push")?"MEMORY_WRITE":"MEMORY_READ","STACK"));}
        if(prefix.equals("fence")||base.startsWith("atomic.")||base.equals("cpuid"))effects.add(new Effect("BARRIER",base));
        if(base.startsWith("sse.")&&!base.startsWith("sse.mov")){effects.add(new Effect("FLAGS_READ","MXCSR"));effects.add(new Effect("FLAGS_WRITE","MXCSR"));}
        if(base.equals("tls.gd.lea.lp64"))defs.add(physical("rdi",64,"GPR"));if(base.equals("tls.gd.call.lp64")){uses.add(physical("rdi",64,"GPR"));defs.add(physical("rax",64,"GPR"));}
        if(base.equals("linux.tls.add_tp_rax.fs0")){uses.add(physical("rax",64,"GPR"));defs.add(physical("rax",64,"GPR"));effects.add(new Effect("MEMORY_READ","TLS"));}
        if(base.equals("windows.tls.teb_vector.gs58"))effects.add(new Effect("MEMORY_READ","TLS"));
    }
    private static Register implicitX86Register(String token){return switch(token){case "AL","AH","CL"->physical(token,8,"GPR");case "AX","BX","CX","DX"->physical(token,16,"GPR");case "EAX","EBX","ECX","EDX"->physical(token,32,"GPR");case "RAX","RBX","RCX","RDX","RSP"->physical(token,64,"GPR");default->null;};}
    private static void wordEffects(Target target,Form f,Map<String,Operand> operands,Set<Register> defs,Set<Register> uses,Set<Effect> effects){
        List<String> reads=texts(f.payload().get("reads")),writes=texts(f.payload().get("writes"));String flags=f.isa().equals("aarch64")?"NZCV":"FCSR";
        if(reads.stream().anyMatch(s->s.equalsIgnoreCase(flags)))effects.add(new Effect("FLAGS_READ",flags));if(writes.stream().anyMatch(s->s.equalsIgnoreCase(flags)))effects.add(new Effect("FLAGS_WRITE",flags));
        for(String e:texts(f.payload().get("effects"))){String low=e.toLowerCase(Locale.ROOT);
            if(low.equals("write_flags"))effects.add(new Effect("FLAGS_WRITE",flags));
            if(low.contains("floating")||low.startsWith("fp_")){effects.add(new Effect("FLAGS_READ",f.isa().equals("aarch64")?"FPCR":"FCSR"));effects.add(new Effect("FLAGS_WRITE",f.isa().equals("aarch64")?"FPSR":"FCSR"));}
            if(low.contains("control_flow"))effects.add(new Effect("CONTROL_FLOW","PC"));
            if(low.contains("barrier")||low.contains("fence")||low.contains("reservation")||low.contains("exclusive")||Set.of("acquire","release","atomic_memory","read_modify_write").contains(low))effects.add(new Effect("BARRIER",e));
        }
        if(f.isa().equals("aarch64")){
            if(Set.of("csinc","csel","csinv","csneg","b.cond").contains(f.base()))effects.add(new Effect("FLAGS_READ","NZCV"));
            if(f.base().equals("bl")||f.base().equals("blr")){defs.add(physical("x30",64,"GPR"));callClobbers(target,defs,effects);effects.add(new Effect("CALL","ABI"));}
            if(f.base().equals("ret"))effects.add(new Effect("RETURN","ABI"));
        }else if(Set.of("jal","jalr").contains(f.base())&&operands.get("rd") instanceof Reg r&&r.register().kind().equals("PHYSICAL")&&alias(f.isa(),r.register()).equals("x1")){
            callClobbers(target,defs,effects);effects.add(new Effect("CALL","ABI"));
        }
    }
    private static void callClobbers(Target target,Set<Register> defs,Set<Effect> effects){
        String isa=isa(target);List<String> caller;int fpEnd;String fp;
        if(isa.equals("x86_64")){caller=target==Target.T_WX?List.of("rax","rcx","rdx","r8","r9","r10","r11"):List.of("rax","rcx","rdx","rsi","rdi","r8","r9","r10","r11");fpEnd=target==Target.T_WX?6:16;fp="xmm";effects.add(new Effect("REGISTER_CLOBBER","RFLAGS"));}
        else if(isa.equals("aarch64")){caller=new ArrayList<>();for(int i=0;i<=17;i++)caller.add("x"+i);caller.add("x30");fpEnd=32;fp="v";effects.add(new Effect("REGISTER_CLOBBER","NZCV"));}
        else{caller=new ArrayList<>();caller.add("x1");for(int i:new int[]{5,6,7,10,11,12,13,14,15,16,17,28,29,30,31})caller.add("x"+i);fpEnd=32;fp="f";}
        for(String r:caller)defs.add(physical(r,64,"GPR"));for(int i=0;i<fpEnd;i++){if(isa.equals("riscv64")&&(i==8||i==9||i>=18&&i<=27))continue;defs.add(physical(fp+i,isa.equals("riscv64")?64:128,isa.equals("x86_64")?"XMM":isa.equals("aarch64")?"VREG":"FPR"));}
    }
    private static Imm imm(Map<String,Operand> operands,String key){Operand v=operands.get(key);if(!(v instanceof Imm i))throw bad("Exact immediate operand required: "+key);return i;}
    private static boolean bit(Map<String,Operand> operands,String key){BigInteger value=imm(operands,key).value();if(value.equals(BigInteger.ZERO))return false;if(value.equals(BigInteger.ONE))return true;throw bad("Exact single-bit selector required: "+key);}
    private static Imm u(long value,int width){return new Imm(BigInteger.valueOf(value),width,"UNSIGNED");}
    private static Imm signed(long value,int width){return new Imm(BigInteger.valueOf(value),width,"SIGNED");}
    private static Reg reg(Map<String,Operand> operands,String key){Operand v=operands.get(key);if(!(v instanceof Reg r))throw bad("Exact register operand required: "+key);return r;}
    private static final class Expansion {
        final Target target;final Supplier<String> ids;final List<String> sources,charges;final List<Instruction> instructions=new ArrayList<>();
        Expansion(Target target,Supplier<String> ids,List<String> sources,List<String> charges){this.target=target;this.ids=ids;this.sources=sources;this.charges=charges;}
        void emit(String form,Map<String,Operand> roles){instructions.add(direct(target,form,roles,ids.get(),sources,instructions.isEmpty()?charges:List.of()));}
        Reg temp(int width){return new Reg(virtual(ids.get(),width,"GPR"));}
    }
    static List<Instruction> expand(Target target,String primitive,Map<String,Operand> operands,Supplier<String> ids,List<String> sources,List<String> charges){
        String isa=isa(target);if(!Holder.VALUE.macros.contains(primitive+"/"+isa))throw bad("Unknown adopted WordMIR primitive: "+primitive);
        Set<String> keys=switch(primitive){case "MOVE"->Set.of("d","a");case "LITERAL"->Set.of("d","value");case "BRANCH_ZERO"->Set.of("a","label");case "BRANCH"->Set.of("label");case "LOAD_BYTE","LOAD_WORD"->Set.of("d","address");case "STORE_BYTE","STORE_WORD"->Set.of("address","a");default->Set.of("d","a","b");};
        if(!keys.equals(operands.keySet()))throw bad("Exact WordMIR operand set differs: "+primitive);
        for(String name:List.of("d","a","b"))if(operands.containsKey(name)){Register r=reg(operands,name).register();if(vectorRegister(r)||r.widthBits()!=64)throw bad("WordMIR register must be exact GPR64: "+name);}
        if(operands.containsKey("label")&&!(operands.get("label") instanceof Label))throw bad("WordMIR local branch requires label identity");
        if(operands.containsKey("address")){if(!(operands.get("address") instanceof Mem memory)||memory.widthBits()!=(primitive.endsWith("BYTE")?8:64))throw bad("Exact WordMIR memory width differs");}
        Expansion e=new Expansion(target,Objects.requireNonNull(ids),List.copyOf(sources),List.copyOf(charges));
        switch(isa){case "x86_64"->expandX86(e,primitive,operands);case "aarch64"->expandA64(e,primitive,operands);case "riscv64"->expandRv(e,primitive,operands);default->throw bad("Unknown WordMIR ISA");}
        return List.copyOf(e.instructions);
    }
    private static BigInteger literal(Map<String,Operand> args){BigInteger bits=imm(args,"value").value();if(bits.signum()<0||bits.bitLength()>64)throw bad("Literal needs exact unsigned64 bits");return bits;}
    private static void expandX86(Expansion e,String op,Map<String,Operand> args){
        Reg d=(Reg)args.get("d"),a=(Reg)args.get("a"),b=(Reg)args.get("b");Operand label=args.get("label"),memory=args.get("address");
        switch(op){
            case "ADD","SUB","AND","OR","XOR","MULLO","SHL","LSHR","ASHR"->{
                boolean shift=Set.of("SHL","LSHR","ASHR").contains(op);Reg output=d;
                if(shift&&d.register().kind().equals("PHYSICAL")&&alias("x86_64",d.register()).equals("rcx"))output=e.temp(64);
                if(alias("x86_64",output.register()).equals(alias("x86_64",b.register()))&&!alias("x86_64",a.register()).equals(alias("x86_64",b.register()))){Reg saved=e.temp(64);e.emit("mov.r_rm/64/MR",Map.of("dest",saved,"src",b));b=saved;}
                e.emit("mov.r_rm/64/MR",Map.of("dest",output,"src",a));
                if(shift){e.emit("mov.r_rm/64/MR",Map.of("dest",new Reg(physical("rcx",64,"GPR")),"src",b));String base=op.equals("SHL")?"shl":op.equals("LSHR")?"shr":"sar";e.emit(base+"/64/cl",Map.of("value",output,"count",new Reg(physical("cl",8,"GPR"))));}
                else if(op.equals("MULLO"))e.emit("imul.r_rm/64",Map.of("dest_lhs",output,"src_rhs",b));
                else e.emit(op.toLowerCase(Locale.ROOT)+".regmem/64/MR",Map.of("left",output,"right",b));
                if(output!=d)e.emit("mov.r_rm/64/MR",Map.of("dest",d,"src",output));
            }
            case "ULT","SLT","EQ"->{Reg tmp=e.temp(8);e.emit("cmp.regmem/64/MR",Map.of("left",a,"right",b));e.emit("setcc/byte",Map.of("dest",tmp,"condition",u(op.equals("ULT")?2:op.equals("SLT")?12:4,4)));e.emit("movzx.b/8->64",Map.of("dest",d,"src",tmp));}
            case "MOVE"->e.emit("mov.r_rm/64/MR",Map.of("dest",d,"src",a));
            case "LITERAL"->e.emit("mov.imm/64/opcode_reg",Map.of("dest",d,"value",new Imm(literal(args),64,"BIT_PATTERN")));
            case "BRANCH_ZERO"->{e.emit("test/64/reg",Map.of("left",a,"right",a));e.emit("jcc.rel32/rel32",Map.of("target",label,"condition",u(4,4)));}
            case "BRANCH"->e.emit("jmp.rel32/rel32",Map.of("target",label));
            case "LOAD_BYTE"->e.emit("movzx.b/8->64",Map.of("dest",d,"src",memory));
            case "LOAD_WORD"->e.emit("mov.r_rm/64/RM",Map.of("dest",d,"src",memory));
            case "STORE_BYTE"->e.emit("mov.r_rm/8/MR",Map.of("dest",memory,"src",new Reg(view("x86_64",a.register(),8))));
            case "STORE_WORD"->e.emit("mov.r_rm/64/MR",Map.of("dest",memory,"src",a));
            default->throw bad("No adopted x86 WordMIR expansion: "+op);
        }
    }
    private static void expandA64(Expansion e,String op,Map<String,Operand> args){
        Reg d=(Reg)args.get("d"),a=(Reg)args.get("a"),b=(Reg)args.get("b"),zero=new Reg(physical("xzr",64,"GPR"));Imm one=u(1,1),nil=u(0,1);Operand label=args.get("label"),mem=args.get("address");
        switch(op){
            case "ADD","SUB"->e.emit(op.toLowerCase(Locale.ROOT)+".shiftreg",Map.of("sf",one,"shift",u(0,2),"rm",b,"imm6",u(0,6),"rn",a,"rd",d));
            case "AND","OR","XOR","MOVE"->{String base=op.equals("AND")?"and":op.equals("XOR")?"eor":"orr";e.emit(base+".shiftreg",Map.of("sf",one,"shift",u(0,2),"rm",op.equals("MOVE")?a:b,"imm6",u(0,6),"rn",op.equals("MOVE")?zero:a,"rd",d,"invert",nil));}
            case "SHL","LSHR","ASHR"->e.emit(op.equals("SHL")?"lslv":op.equals("LSHR")?"lsrv":"asrv",Map.of("sf",one,"rm",b,"rn",a,"rd",d));
            case "ULT","SLT","EQ"->{e.emit("subs.shiftreg",Map.of("sf",one,"shift",u(0,2),"rm",b,"imm6",u(0,6),"rn",a,"rd",zero));e.emit("csinc",Map.of("sf",one,"rm",zero,"cond",u(op.equals("ULT")?2:op.equals("SLT")?10:1,4),"rn",zero,"rd",d));}
            case "MULLO"->e.emit("madd",Map.of("sf",one,"rm",b,"ra",zero,"rn",a,"rd",d));
            case "LITERAL"->{BigInteger bits=literal(args);for(int i=0;i<4;i++)e.emit(i==0?"movz":"movk",Map.of("sf",one,"hw",u(i,2),"imm16",new Imm(bits.shiftRight(16*i).and(BigInteger.valueOf(65535)),16,"UNSIGNED"),"rd",d));}
            case "BRANCH_ZERO"->e.emit("cbz",Map.of("sf",one,"pc_target",label,"rt",a));
            case "BRANCH"->e.emit("b",Map.of("pc_target",label));
            case "LOAD_BYTE"->e.emit("ldr.1.unsignedoff",Map.of("address",mem,"rt",new Reg(view("aarch64",d.register(),32))));
            case "LOAD_WORD"->e.emit("ldr.8.unsignedoff",Map.of("address",mem,"rt",d));
            case "STORE_BYTE"->e.emit("str.1.unsignedoff",Map.of("address",mem,"rt",new Reg(view("aarch64",a.register(),32))));
            case "STORE_WORD"->e.emit("str.8.unsignedoff",Map.of("address",mem,"rt",a));
            default->throw bad("No adopted A64 WordMIR expansion: "+op);
        }
    }
    private static void expandRv(Expansion e,String op,Map<String,Operand> args){
        Reg d=(Reg)args.get("d"),a=(Reg)args.get("a"),b=(Reg)args.get("b"),zero=new Reg(physical("x0",64,"GPR"));Operand label=args.get("label"),mem=args.get("address");
        switch(op){
            case "ADD","SUB","AND","OR","XOR","SHL","LSHR","ASHR","ULT","SLT","MULLO"->{String base=switch(op){case "SHL"->"sll";case "LSHR"->"srl";case "ASHR"->"sra";case "ULT"->"sltu";case "MULLO"->"mul";default->op.toLowerCase(Locale.ROOT);};e.emit(base,Map.of("rd",d,"rs1",a,"rs2",b));}
            case "EQ"->{Reg tmp=e.temp(64);e.emit("xor",Map.of("rd",tmp,"rs1",a,"rs2",b));e.emit("sltiu",Map.of("rd",d,"rs1",tmp,"imm12",signed(1,12)));}
            case "MOVE"->e.emit("addi",Map.of("rd",d,"rs1",a,"imm12",signed(0,12)));
            case "LITERAL"->{BigInteger bits=literal(args);e.emit("addi",Map.of("rd",d,"rs1",zero,"imm12",signed(0,12)));for(int i=7;i>=0;i--){e.emit("slli",Map.of("rd",d,"rs1",d,"shamt",u(8,6)));e.emit("addi",Map.of("rd",d,"rs1",d,"imm12",signed(bits.shiftRight(8*i).and(BigInteger.valueOf(255)).longValueExact(),12)));}}
            case "BRANCH_ZERO"->e.emit("beq",Map.of("rs1",a,"rs2",zero,"pc_target",label));
            case "BRANCH"->e.emit("jal",Map.of("rd",zero,"pc_target",label));
            case "LOAD_BYTE"->e.emit("lbu",Map.of("rd",d,"address",mem));
            case "LOAD_WORD"->e.emit("ld",Map.of("rd",d,"address",mem));
            case "STORE_BYTE"->e.emit("sb",Map.of("address",mem,"rs2",a));
            case "STORE_WORD"->e.emit("sd",Map.of("address",mem,"rs2",a));
            default->throw bad("No adopted RV64 WordMIR expansion: "+op);
        }
    }
    private static List<Map<String,Object>> objects(Object value){if(value==null)return List.of();return Json.array(value).stream().map(Json::object).toList();}
    private static List<String> texts(Object value){if(value==null)return List.of();return Json.array(value).stream().map(Json::text).toList();}
    private static AicException bad(String reason){return new AicException("E_CAPABILITY_UNSUPPORTED",reason);}
}
