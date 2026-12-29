package aic;

import aic.R8MachineIR.Imm;
import aic.R8MachineIR.Instruction;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Mem;
import aic.R8MachineIR.Operand;
import aic.R8MachineIR.Reg;
import aic.R8MachineIR.Register;
import aic.R8MachineIR.Symbol;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Packs the adopted typed A64 and RV64GC machine forms directly into little-endian words. */
final class R8WordEncoder {
    private static final BigInteger ZERO=BigInteger.ZERO, ONE=BigInteger.ONE, WORD_MASK=ONE.shiftLeft(32).subtract(ONE);
    private static final Set<String> RV_BRANCH=Set.of("beq","bne","blt","bge","bltu","bgeu");
    private static final Set<String> RV_CALL=Set.of("R_RISCV_CALL","R_RISCV_CALL_PLT");
    private static final Set<String> A64_BASELINE=Set.of("A64","FP","AdvSIMD"),RV_BASELINE=Set.of("RV64I","M","A","F","D","C","Zicsr","Zifencei");
    private static final Set<String> NATIVE_ADMISSION=Set.of("EL0_FP_ACCESS","U_MODE_FP_ACCESS");
    private R8WordEncoder(){}

    record Encoded(byte[] pristine,byte[] bytes,BigInteger localMask,Set<String> nativeAdmissionObligations){
        Encoded{pristine=pristine.clone();bytes=bytes.clone();Objects.requireNonNull(localMask);nativeAdmissionObligations=Set.copyOf(nativeAdmissionObligations);
            if(pristine.length!=4||bytes.length!=4||localMask.signum()<0||localMask.bitLength()>32||!NATIVE_ADMISSION.containsAll(nativeAdmissionObligations))throw invalid("Exact word encoding geometry or native admission obligations differ");}
        @Override public byte[] pristine(){return pristine.clone();}
        @Override public byte[] bytes(){return bytes.clone();}
    }
    private record Field(int lsb,int width,BigInteger mask){}
    private record Word(BigInteger base,BigInteger fixed,Map<String,Field> fields){}
    private record Bitmask(int n,int rotation,int size){}
    private record Baseline(Set<String> features,Set<String> forms){Baseline{features=Set.copyOf(features);forms=Set.copyOf(forms);}}
    private static final class Baselines {
        static final Map<Target,Baseline> TARGETS=load();
        private static Map<Target,Baseline> load(){
            Map<Target,Baseline> result=new EnumMap<>(Target.class);R8Product product=R8Product.current();
            var rows=product.linesAsset("DP13_FinalTargetProfileBindings.jsonl");require(rows.size()==Target.values().length,"Frozen target encoder profile population differs");
            for(var row:rows){Target target=Target.from(Json.text(row.get("target")));String isa=R8MirForms.isa(target);if(isa.equals("x86_64"))continue;
                var profile=product.target(target);Set<String> required=Set.copyOf(texts(row.get("features_required"))),forms=Set.copyOf(texts(row.get("forms")));
                require(isa.equals(profile.architecture())&&profile.version().equals(row.get("profile_version"))&&"R8-DP01-profile-contract/1".equals(profile.version())&&Objects.equals(profile.definition().get("isa_baseline"),row.get("isa_baseline")),"Exact adopted word ISA target profile differs");
                require("little".equals(row.get("endianness"))&&required.equals(profile.requiredFeatures())&&required.equals(isa.equals("aarch64")?A64_BASELINE:RV_BASELINE)&&forms.size()==integer(row.get("form_count")),"Exact adopted word target baseline or form population differs");
                if(isa.equals("riscv64"))require(target==Target.T_LR&&"RISC-V LP64D".equals(profile.abi())&&"RV64GC, LP64D, RISC-V ISA 20240411.".equals(row.get("isa_baseline")),"Exact adopted RV64GC profile required for A 2.1 and FLEN64 aliases");
                require(result.putIfAbsent(target,new Baseline(required,forms))==null,"Duplicate word target profile");
            }
            require(result.size()==4,"Exact word target population differs");return Map.copyOf(result);
        }
    }
    /** CPU/OS execution permission is a native admission obligation, not an object-encoding observation. */
    private static Set<String> featureAdmission(Target target,R8MirForms.Form form){
        Baseline profile=Baselines.TARGETS.get(target);require(profile!=null&&profile.forms().contains(form.id()),"Word form absent from actual adopted target baseline");Set<String> obligations=new LinkedHashSet<>();boolean a64=form.isa().equals("aarch64");
        for(String feature:form.features()){
            Set<String> required;
            if(a64)required=switch(feature){
                case "A64"->Set.of("A64");case "FEAT_FP","FP"->Set.of("FP");case "AdvSIMD","FEAT_AdvSIMD"->Set.of("AdvSIMD");
                case "EL0_FP_ACCESS"->{obligations.add(feature);yield Set.of("FP");}
                default->throw invalid("Unadmitted A64 feature label "+feature);
            };else required=switch(feature){
                case "RV64I"->Set.of("RV64I");case "RV64M","M"->Set.of("M");
                case "RV64A","A","Zaamo","Zalrsc","Zaamo/Zalrsc profile"->Set.of("A");
                case "RV64F","F"->Set.of("F");case "RV64D","D","F/D profile","FLEN64 profile"->Set.of("F","D");
                case "RV64Zicsr","Zicsr"->Set.of("Zicsr");case "C"->Set.of("C");case "Zifencei"->Set.of("Zifencei");
                case "U_MODE_FP_ACCESS"->{obligations.add(feature);yield Set.of("F");}
                default->throw invalid("Unadmitted RV64 feature label "+feature);
            };
            require(profile.features().containsAll(required),"Selected form requires a feature outside the adopted target baseline: "+feature);
        }
        return Set.copyOf(obligations);
    }
    private static final class Relocations {
        static final Map<String,Map<String,Object>> ROWS=load();
        private static Map<String,Map<String,Object>> load(){
            Map<String,Map<String,Object>> rows=new LinkedHashMap<>();var population=R8Product.current().linesAsset("DP13_FinalRelocationRegistry.jsonl");
            require(population.size()==100,"Frozen relocation registry population differs");
            for(var row:population){String key=Json.text(row.get("target"))+"/"+Json.text(row.get("name"));require(rows.putIfAbsent(key,row)==null,"Duplicate target relocation identity");}
            return Map.copyOf(rows);
        }
    }
    static Encoded encode(Target target,Instruction instruction,R8BranchPlacement.Site site,R8BranchPlacement.LocalBinding local,
                          R8BranchPlacement.LocalBinding pairedLocalOwner,BigInteger unresolvedMask,Map<String,String> relocatedRoles){
        Objects.requireNonNull(target);Objects.requireNonNull(instruction);Objects.requireNonNull(site);Objects.requireNonNull(unresolvedMask);Objects.requireNonNull(relocatedRoles);
        require(site.length()==4&&site.offset()>=0&&site.offset()%4==0,"Unaligned or nonword placed instruction");
        require(unresolvedMask.signum()>=0&&unresolvedMask.bitLength()<=32,"Invalid unresolved word mask");
        require(local==null||pairedLocalOwner==null,"Two local owners for the same word");
        var form=R8MirForms.form(target,instruction.opcodeId());boolean a64=form.isa().equals("aarch64");require(a64||form.isa().equals("riscv64"),"Exact A64/RV64 word form required");
        Map<String,Operand> roles=R8MirForms.roles(target,instruction);validatePhysical(target,form,instruction,roles);Set<String> nativeObligations=featureAdmission(target,form);
        Word word=word(form);if(!a64)require(word.fixed().and(BigInteger.valueOf(3)).equals(BigInteger.valueOf(3))&&word.base().and(BigInteger.valueOf(3)).equals(BigInteger.valueOf(3)),"Non-32-bit RV word outside adopted domain");
        Map<String,BigInteger> values=new LinkedHashMap<>();Set<String> seenRelocated=new LinkedHashSet<>();BigInteger localMask=ZERO,actualUnresolved=ZERO;
        if(local!=null)validateLocal(site,instruction,local);
        if(pairedLocalOwner!=null)validatePair(site,instruction,pairedLocalOwner);
        validateConstraints(form,roles);
        for(Object raw:Json.array(form.payload().get("ordered_operands"))){
            Map<String,Object> role=Json.object(raw);String key=Json.text(role.get("role")),shape=Json.text(role.get("machine_operand"));List<String> fields=texts(role.get("source_fields"));
            for(String field:fields)require(word.fields().containsKey(field),"Unknown exact word field "+field);
            if(shape.equals("DERIVED_NO_OPERAND")){
                require(a64&&key.equals("N")&&fields.equals(List.of("N"))&&!roles.containsKey(key),"Unsupported derived word field");
                put(values,"N",unsigned(immediate(roles,"sf"),1));continue;
            }
            Operand operand=Objects.requireNonNull(roles.get(key),"Missing actual selected role");String relocated=relocatedRoles.get(key);
            if(relocated!=null){
                require(!relocated.isBlank()&&seenRelocated.add(key),"Invalid duplicate relocated word role");
                List<String> patch=relocationFields(form,key,fields,operand,relocated);
                BigInteger mask=fieldMask(word,patch);require(registryRelocationMask(target,form,relocated).equals(mask),"Relocation geometry differs from typed word role "+key);
                require(actualUnresolved.and(mask).signum()==0,"Overlapping unresolved word fields");actualUnresolved=actualUnresolved.or(mask);
                if(operand instanceof Mem m){require(m.displacement().signum()==0,"Relocatable memory offset must be zero before writer");memory(form,roles,fields,m,values);}
                else if(operand instanceof Imm imm){require(imm.value().signum()==0,"Relocatable immediate must be zero before writer");for(String field:patch)put(values,field,ZERO);}
                else if(operand instanceof Label label){require(label.relocIntentId()!=null,"Resolved local label cannot be unresolved");for(String field:patch)put(values,field,ZERO);}
                else if(operand instanceof Symbol){for(String field:patch)put(values,field,ZERO);}
                else throw invalid("Invalid actual relocatable word operand");
                if(a64&&form.id().equals("add.imm"))require(immediate(roles,"sh").signum()==0,"Relocatable A64 low12 ADD requires unshifted field");
                continue;
            }
            if(operand instanceof Label label){
                require(key.equals("pc_target")&&local!=null&&label.relocIntentId()==null&&label.sectionId().equals(site.sectionId())&&label.labelId().equals(local.targetLabelId()),"Actual placed local word target differs");
                pc(form,fields,BigInteger.valueOf(local.byteDelta()),values);localMask=localMask.or(fieldMask(word,fields));continue;
            }
            if(operand instanceof Symbol)throw invalid("Unresolved symbol without exact relocation role");
            if(operand instanceof Mem m){memory(form,roles,fields,m,values);continue;}
            if(operand instanceof Reg r){
                require(fields.size()==1,"Register must populate one typed word field");put(values,fields.get(0),BigInteger.valueOf(R8MirForms.physicalCode(form.isa(),r.register())));continue;
            }
            if(!(operand instanceof Imm imm))throw invalid("Unexpected actual word operand kind");
            if(!a64&&key.equals("address_high")&&local!=null){
                require(form.id().equals("auipc")&&fields.equals(List.of("imm20"))&&local.veneerIds().size()==1,"Actual local RV high producer differs");
                BigInteger high=highPart(BigInteger.valueOf(local.byteDelta()));require(imm.value().equals(high),"Materialized RV local high differs from placed delta");
                put(values,"imm20",signed(high,20));localMask=localMask.or(fieldMask(word,fields));continue;
            }
            if(!a64&&key.equals("imm12")&&pairedLocalOwner!=null){
                BigInteger delta=BigInteger.valueOf(pairedLocalOwner.byteDelta()),high=highPart(delta),low=delta.subtract(high.shiftLeft(12));
                require(imm.value().equals(low),"Materialized RV local low differs from placed delta");put(values,"imm12",signed(low,12));localMask=localMask.or(fieldMask(word,fields));continue;
            }
            immediateFields(form,roles,key,fields,imm,word,values);
        }
        require(relocatedRoles.keySet().equals(seenRelocated)&&actualUnresolved.equals(unresolvedMask),"Exact unresolved word role/bit population differs");
        require((local!=null||pairedLocalOwner!=null)==(localMask.signum()!=0),"Actual local word binding was not consumed");
        require(localMask.and(unresolvedMask).signum()==0,"Local and unresolved field overlap");
        require(values.keySet().equals(word.fields().keySet()),"Missing or unexplained word field");
        BigInteger packed=word.base();
        for(var entry:word.fields().entrySet()){
            Field field=entry.getValue();BigInteger value=unsigned(values.get(entry.getKey()),field.width());packed=packed.or(value.shiftLeft(field.lsb()));
        }
        require(packed.bitLength()<=32&&packed.and(word.fixed()).equals(word.base())&&packed.and(unresolvedMask).signum()==0,"Exact packed fixed bits or unresolved placeholders differ");
        BigInteger pristine=packed.and(WORD_MASK.xor(localMask));require(packed.xor(pristine).and(WORD_MASK.xor(localMask)).signum()==0,"Local patch changed nonpatch bits");
        return new Encoded(littleEndian(pristine),littleEndian(packed),localMask,nativeObligations);
    }
    private static void validatePhysical(Target target,R8MirForms.Form form,Instruction instruction,Map<String,Operand> roles){
        for(Register r:instruction.defs())require(r.physical(),"Virtual definition at word encoding");for(Register r:instruction.uses())require(r.physical(),"Virtual use at word encoding");
        for(Operand op:roles.values()){
            if(op instanceof Reg r){Register register=r.register();R8MirForms.physicalCode(form.isa(),register);
                if(R8MirForms.vectorRegister(register))require(form.isa().equals("aarch64")?Set.of("FPR","VREG").contains(register.registerClass()):register.registerClass().equals("FPR"),"Exact word FP/SIMD register class required");
            }
            if(op instanceof Mem m){require(m.base()!=null&&m.index()==null&&m.scale()==1,"Exact word memory base geometry required");R8MirForms.physicalCode(form.isa(),m.base());}
        }
        Instruction required=R8MirForms.direct(target,form.id(),roles,instruction.id(),instruction.sourceIds(),instruction.chargeSiteIds());
        require(required.features().equals(instruction.features())&&regKeys(form.isa(),instruction.defs()).containsAll(regKeys(form.isa(),required.defs()))&&regKeys(form.isa(),instruction.uses()).containsAll(regKeys(form.isa(),required.uses()))&&instruction.implicitEffects().containsAll(required.implicitEffects()),"Actual word form feature, clobber or effect obligation differs");
    }
    private static Set<String> regKeys(String isa,List<Register> registers){Set<String> result=new LinkedHashSet<>();for(Register r:registers)result.add(R8MirForms.alias(isa,r)+"/"+r.registerClass()+"/"+r.widthBits());return result;}
    private static Word word(R8MirForms.Form form){
        var row=Json.object(form.payload().get("word"));BigInteger base=hex(row.get("base")),fixed=hex(row.get("fixed_mask")),variable=hex(row.get("variable_mask"));
        require(fixed.and(variable).signum()==0&&fixed.or(variable).equals(WORD_MASK)&&base.and(variable).signum()==0,"Exact word fixed and variable masks differ");
        Map<String,Field> fields=new LinkedHashMap<>();BigInteger seen=ZERO;
        for(var entry:Json.object(row.get("fields")).entrySet()){
            Map<String,Object> raw=Json.object(entry.getValue());int lsb=integer(raw.get("lsb")),width=integer(raw.get("width"));
            require(lsb>=0&&width>0&&width<=32&&lsb<=32-width,"Invalid word field geometry");BigInteger mask=mask(width).shiftLeft(lsb);
            require(mask.and(seen.or(fixed)).signum()==0,"Overlapping word fields");seen=seen.or(mask);fields.put(entry.getKey(),new Field(lsb,width,mask));
        }
        require(seen.equals(variable),"Exact word variable field population differs");return new Word(base,fixed,fields);
    }
    private static List<String> relocationFields(R8MirForms.Form form,String role,List<String> fields,Operand operand,String kind){
        if(role.equals("pc_target")){require(operand instanceof Label||operand instanceof Symbol,"Exact PC target relocation operand required");return fields;}
        if(role.equals("address_high")){require(operand instanceof Symbol,"Exact high-field symbolic operand required");return fields;}
        if(role.equals("imm12")){
            require(operand instanceof Symbol||operand instanceof Imm&&form.id().equals("jalr")&&RV_CALL.contains(kind),"Exact low-field symbolic operand required");return fields;
        }
        if(role.equals("address")){
            require(operand instanceof Mem,"Exact relocatable memory role required");String base=form.isa().equals("aarch64")?"rn":"rs1";List<String> patch=fields.stream().filter(f->!f.equals(base)).toList();
            require(fields.contains(base)&&!patch.isEmpty(),"Relocation cannot patch memory base register");return patch;
        }
        throw invalid("Unexpected relocatable word role "+role);
    }
    private static BigInteger registryRelocationMask(Target target,R8MirForms.Form form,String kind){
        Map<String,Object> row=Relocations.ROWS.get(target.id+"/"+kind);require(row!=null&&Json.array(row.get("form_operand_binding")).contains(form.id()),"Relocation does not admit this actual word form");
        var geometry=Json.object(row.get("geometry"));String fieldKind=Json.text(geometry.get("field_kind"));boolean compound=fieldKind.equals("RV_CALL_PAIR");
        require(form.isa().equals("aarch64")?fieldKind.equals("A64_WORD"):Set.of("RV_B_WORD","RV_J_WORD","RV_U_WORD","RV_I_WORD","RV_S_WORD","RV_CALL_PAIR").contains(fieldKind),"Unadmitted word relocation geometry");
        int wordOffset=compound&&form.id().equals("jalr")?4:0;BigInteger result=ZERO;
        for(Object raw:Json.array(geometry.get("slices"))){var slice=Json.object(raw);int offset=integer(slice.get("instruction_or_field_byte_offset"));
            require(offset==0||compound&&offset==4,"Unexpected relocation word offset");if(offset!=wordOffset)continue;
            int lsb=integer(slice.get("destination_bit_lsb")),width=integer(slice.get("width"));require(lsb>=0&&width>0&&width<=32&&lsb<=32-width,"Relocation field outside word");BigInteger field=mask(width).shiftLeft(lsb);require(result.and(field).signum()==0,"Overlapping relocation slices");result=result.or(field);
        }
        require(result.signum()!=0,"Relocation did not select actual word bits");return result;
    }
    private static void validateLocal(R8BranchPlacement.Site site,Instruction instruction,R8BranchPlacement.LocalBinding binding){
        require(binding.instructionId().equals(instruction.id())&&binding.selectedFormId().equals(instruction.opcodeId())&&binding.sectionId().equals(site.sectionId())&&binding.fromOffset()==site.offset()&&binding.targetOffset()>=0,"Stale local word binding");
        require(BigInteger.valueOf(binding.targetOffset()).subtract(BigInteger.valueOf(binding.fromOffset())).equals(BigInteger.valueOf(binding.byteDelta())),"Actual local byte displacement differs");
    }
    private static void validatePair(R8BranchPlacement.Site site,Instruction instruction,R8BranchPlacement.LocalBinding owner){
        require(instruction.opcodeId().equals("jalr")&&owner.selectedFormId().equals("auipc")&&owner.veneerIds().equals(List.of(instruction.id()))&&owner.sectionId().equals(site.sectionId())&&owner.fromOffset()>=0&&owner.fromOffset()%4==0&&owner.targetOffset()>=0,"Invalid local RV paired instruction binding");
        require(BigInteger.valueOf(owner.fromOffset()).add(BigInteger.valueOf(4)).equals(BigInteger.valueOf(site.offset()))&&BigInteger.valueOf(owner.targetOffset()).subtract(BigInteger.valueOf(owner.fromOffset())).equals(BigInteger.valueOf(owner.byteDelta())),"Invalid local RV paired placement");
    }
    private static BigInteger highPart(BigInteger delta){
        require(delta.and(BigInteger.valueOf(3)).signum()==0,"Unaligned local RV pair");BigInteger high=delta.add(BigInteger.valueOf(2048)).shiftRight(12);signed(high,20);signed(delta.subtract(high.shiftLeft(12)),12);return high;
    }
    private static void pc(R8MirForms.Form form,List<String> fields,BigInteger delta,Map<String,BigInteger> values){
        if(form.isa().equals("aarch64")){
            require(!form.id().equals("adrp"),"Page-relative local address requires actual page placement");
            if(fields.equals(List.of("immlo","immhi"))){require(form.id().equals("adr"),"Exact ADR byte displacement required");BigInteger bits=signed(delta,21);put(values,"immlo",bits.and(mask(2)));put(values,"immhi",bits.shiftRight(2));return;}
            require(fields.size()==1,"Unexpected A64 local PC field shape");int bits=switch(fields.get(0)){case "imm26"->26;case "imm19"->19;case "imm14"->14;default->throw invalid("Unknown A64 local PC field");};
            require(delta.and(BigInteger.valueOf(3)).signum()==0,"Unaligned A64 local branch or literal target");put(values,fields.get(0),signed(delta.shiftRight(2),bits));return;
        }
        require(delta.and(BigInteger.valueOf(3)).signum()==0,"Unaligned RV64 internal word target");
        if(RV_BRANCH.contains(form.id())){BigInteger bits=signed(delta,13);put(values,"imm12",bits.shiftRight(12));put(values,"imm10_5",bits.shiftRight(5).and(mask(6)));put(values,"imm4_1",bits.shiftRight(1).and(mask(4)));put(values,"imm11",bits.shiftRight(11).and(ONE));}
        else if(form.id().equals("jal")){BigInteger bits=signed(delta,21);put(values,"imm20",bits.shiftRight(20));put(values,"imm10_1",bits.shiftRight(1).and(mask(10)));put(values,"imm11",bits.shiftRight(11).and(ONE));put(values,"imm19_12",bits.shiftRight(12).and(mask(8)));}
        else throw invalid("Unadmitted RV local PC form");
    }
    private static void immediateFields(R8MirForms.Form form,Map<String,Operand> roles,String key,List<String> fields,Imm immediate,Word word,Map<String,BigInteger> values){
        BigInteger value=immediate.value();boolean a64=form.isa().equals("aarch64");
        if(a64&&key.equals("logical_bitmask")){
            int width=immediate(roles,"sf").signum()==0?32:64;BigInteger wanted=value.signum()<0?signed(value,width):unsigned(value,width);Bitmask selected=logicalBitmask(wanted,width);
            put(values,"N",BigInteger.valueOf(selected.n()));put(values,"immr",BigInteger.valueOf(selected.rotation()));put(values,"imms",BigInteger.valueOf(selected.size()));return;
        }
        if(a64&&key.equals("bit_index")){BigInteger bits=unsigned(value,6);put(values,"b5",bits.shiftRight(5));put(values,"b40",bits.and(mask(5)));return;}
        require(fields.size()==1,"Unexpected actual immediate field population");String field=fields.get(0);int width=word.fields().get(field).width();
        BigInteger bits;
        if(!a64&&key.equals("imm12"))bits=signed(value,12);
        else if(!a64&&key.equals("address_high")){if(form.id().equals("auipc")||value.signum()<0)bits=signed(value,20);else bits=unsigned(value,20);}
        else bits=unsigned(value,width);
        put(values,field,bits);
    }
    /** The design selects the lexicographically first exact logical-mask tuple. */
    private static Bitmask logicalBitmask(BigInteger wanted,int width){
        for(int n=0;n<=1;n++)for(int rotation=0;rotation<64;rotation++)for(int size=0;size<64;size++){
            if(width==32&&n!=0)continue;int code=(n<<6)|((~size)&63);if(code<2)continue;int len=31-Integer.numberOfLeadingZeros(code),element=1<<len;if(element>width)continue;
            int s=size&(element-1),r=rotation&(element-1);if(s==element-1)continue;BigInteger run=mask(s+1),rotated=run.shiftRight(r).or(run.shiftLeft(element-r)).and(mask(element)),replicated=ZERO;
            for(int offset=0;offset<width;offset+=element)replicated=replicated.or(rotated.shiftLeft(offset));if(replicated.equals(wanted))return new Bitmask(n,rotation,size);
        }
        throw invalid("Unrepresentable A64 logical bitmask");
    }
    private static void memory(R8MirForms.Form form,Map<String,Operand> roles,List<String> fields,Mem m,Map<String,BigInteger> values){
        boolean a64=form.isa().equals("aarch64");require(m.base()!=null&&m.base().widthBits()==64&&!R8MirForms.vectorRegister(m.base())&&m.index()==null&&m.scale()==1,"Exact word memory geometry required");
        require(m.mode().equals("DISPLACEMENT")||m.mode().equals("BASE_ONLY")&&m.displacement().signum()==0,"Unadmitted word addressing mode");
        String base=a64?"rn":"rs1";require(fields.contains(base),"Actual selected memory base field absent");put(values,base,BigInteger.valueOf(R8MirForms.physicalCode(form.isa(),m.base())));
        String id=form.id();BigInteger displacement=m.displacement();
        if(a64){
            if(fields.equals(List.of("rn"))){int width=immediate(roles,"width64").signum()==0?32:64;require(m.widthBits()==width&&m.alignmentBytes()>=width/8&&displacement.signum()==0,"Exact A64 acquire/release or exclusive memory geometry required");return;}
            if(fields.contains("imm7")){require(m.widthBits()==128&&displacement.mod(BigInteger.valueOf(8)).signum()==0,"Exact A64 X pair memory width/scale differs");put(values,"imm7",signed(displacement.divide(BigInteger.valueOf(8)),7));return;}
            int accessBytes=switch(id.split("\\.")[1]){case "s"->4;case "d"->8;case "q"->16;case "1"->1;case "2"->2;case "4"->4;case "8"->8;default->throw invalid("Unadmitted A64 memory form");};
            require(m.widthBits()==accessBytes*8,"Exact A64 memory transfer width differs");
            if(fields.contains("imm12")){BigInteger scale=BigInteger.valueOf(accessBytes);require(displacement.signum()>=0&&displacement.mod(scale).signum()==0,"Invalid A64 scaled displacement");put(values,"imm12",unsigned(displacement.divide(scale),12));}
            else if(fields.contains("imm9"))put(values,"imm9",signed(displacement,9));else throw invalid("Unadmitted A64 memory displacement field");
            return;
        }
        if(fields.equals(List.of("rs1"))){int width=id.endsWith(".w")?32:64;require(m.widthBits()==width&&m.alignmentBytes()>=width/8&&displacement.signum()==0,"Exact RV atomic memory geometry required");return;}
        int width=switch(id){case "lb","lbu","sb"->8;case "lh","lhu","sh"->16;case "lw","lwu","sw","flw","fsw"->32;case "ld","sd","fld","fsd"->64;default->throw invalid("Unadmitted RV memory transfer form");};
        require(m.widthBits()==width&&m.alignmentBytes()>=width/8,"Exact RV memory transfer width/alignment differs");BigInteger bits=signed(displacement,12);
        if(fields.contains("imm12"))put(values,"imm12",bits);else{require(fields.contains("imm_hi7")&&fields.contains("imm_lo5"),"Unexpected RV store displacement field");put(values,"imm_hi7",bits.shiftRight(5));put(values,"imm_lo5",bits.and(mask(5)));}
    }
    private static void validateConstraints(R8MirForms.Form form,Map<String,Operand> roles){
        String id=form.id();if(form.isa().equals("aarch64")){
            if(id.equals("ldp.x.offset"))require(register(form,roles,"rt")!=register(form,roles,"rt2"),"A64 LDP destinations must differ");
            if(Set.of("stxr","stlxr").contains(id)){int status=register(form,roles,"rs"),data=register(form,roles,"rt");Mem address=(Mem)roles.get("address");int base=R8MirForms.physicalCode(form.isa(),address.base());require(status!=31&&status!=data&&(base==31||status!=base),"A64 exclusive store status aliases an unadmitted source");}
            if(roles.containsKey("cond"))require(immediate(roles,"cond").signum()>=0&&immediate(roles,"cond").compareTo(BigInteger.valueOf(13))<=0,"Unadmitted A64 condition selector");
            return;
        }
        if(Set.of("sc.w","sc.d").contains(id))require(register(form,roles,"rd")!=0,"RV exclusive store live status cannot be discarded");
        if(roles.containsKey("rs2_type"))unsigned(immediate(roles,"rs2_type"),2);
        if(roles.containsKey("rm")){
            BigInteger mode=immediate(roles,"rm");require(mode.signum()>=0&&(mode.compareTo(BigInteger.valueOf(4))<=0||mode.equals(BigInteger.valueOf(7))),"Unadmitted RV rounding selector");
            if(id.equals("fcvt.d.s")||id.equals("fcvt.d.int")&&immediate(roles,"rs2_type").compareTo(BigInteger.ONE)<=0)require(mode.signum()==0,"Exact RV widening operation requires canonical rounding selector zero");
        }
        if(id.equals("fcsr.csr")){
            BigInteger csr=immediate(roles,"csr"),funct=immediate(roles,"csr_funct3");require(csr.compareTo(ONE)>=0&&csr.compareTo(BigInteger.valueOf(3))<=0,"Unadmitted RV floating CSR address");
            int f=unsigned(funct,3).intValueExact();Operand value=roles.get("rs1_or_zimm");
            if(f>=1&&f<=3)require(value instanceof Reg,"RV CSR register form requires typed GPR");else if(f>=5&&f<=7){require(value instanceof Imm,"RV CSR immediate form requires unsigned five-bit operand");unsigned(((Imm)value).value(),5);}else throw invalid("Unadmitted RV floating CSR funct3");
        }
    }
    private static int register(R8MirForms.Form form,Map<String,Operand> roles,String name){Operand op=roles.get(name);if(!(op instanceof Reg r))throw invalid("Exact physical register role required "+name);return R8MirForms.physicalCode(form.isa(),r.register());}
    private static BigInteger immediate(Map<String,Operand> roles,String name){Operand op=roles.get(name);if(!(op instanceof Imm i))throw invalid("Exact immediate role required "+name);return i.value();}
    private static BigInteger fieldMask(Word word,List<String> fields){BigInteger result=ZERO;for(String name:fields){Field field=word.fields().get(name);require(field!=null&&result.and(field.mask()).signum()==0,"Malformed word field grouping");result=result.or(field.mask());}require(result.signum()!=0,"Empty patch field grouping");return result;}
    private static void put(Map<String,BigInteger> values,String key,BigInteger value){require(values.putIfAbsent(key,value)==null,"Duplicate word field "+key);}
    private static BigInteger mask(int bits){return ONE.shiftLeft(bits).subtract(ONE);}
    private static BigInteger unsigned(BigInteger value,int width){require(value!=null&&value.signum()>=0&&value.bitLength()<=width,"Unsigned word field outside range");return value;}
    private static BigInteger signed(BigInteger value,int width){BigInteger bound=ONE.shiftLeft(width-1);require(value.compareTo(bound.negate())>=0&&value.compareTo(bound)<0,"Signed word field outside range");return value.and(mask(width));}
    private static BigInteger hex(Object value){String text=Json.text(value);require(text.matches("0x[0-9a-fA-F]{8}"),"Exact 32-bit mask hexadecimal required");return new BigInteger(text.substring(2),16);}
    private static int integer(Object value){return Integer.parseInt(value.toString());}
    private static List<String> texts(Object value){return Json.array(value).stream().map(Json::text).toList();}
    private static byte[] littleEndian(BigInteger word){long value=word.longValueExact();return new byte[]{(byte)value,(byte)(value>>>8),(byte)(value>>>16),(byte)(value>>>24)};}
    private static void require(boolean condition,String message){if(!condition)throw invalid(message);}
    private static AicException invalid(String message){return new AicException("E_ENCODE",message);}
}
