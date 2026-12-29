package aic;

import aic.R8AbiFramePlan.Cfa;
import aic.R8AbiFramePlan.Event;
import aic.R8AbiFramePlan.Slot;
import aic.R8AbiFramePlan.SlotKind;
import aic.R8FrameMetadata.Function;
import aic.R8FrameMetadata.PlacedEvent;
import aic.R8MachineIR.Instruction;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** The adopted .eh_frame CIE/FDE format from exact physical frame events. */
final class R8DwarfFrame {
    private R8DwarfFrame(){ }
    record Field(int offset,String role,String kind,BigInteger addend,String pcAnchor,String pairGroup){
        Field{
            require(offset>=0&&Set.of("FUNCTION","PERSONALITY","LANGUAGE","FIELD_ANCHOR").contains(role)
                    &&kind!=null&&addend!=null&&pcAnchor!=null,"Invalid native DWARF relocation field");
        }
    }
    record Encoded(byte[] frame,byte[] language,List<Field> fields){
        Encoded{frame=frame.clone();language=language==null?null:language.clone();fields=List.copyOf(fields);}
        @Override public byte[] frame(){return frame.clone();}
        @Override public byte[] language(){return language==null?null:language.clone();}
    }

    static Encoded encode(Function function,R8SymbolJson.Checkpoint check){
        return encode(function,check,Integer.MAX_VALUE,Integer.MAX_VALUE);
    }
    static Encoded encode(Function function,R8SymbolJson.Checkpoint check,long maximumFrameBytes,long maximumLanguageBytes){
        Objects.requireNonNull(check);check.check();Objects.requireNonNull(function);
        require(maximumFrameBytes>=0&&maximumLanguageBytes>=0,"Invalid guarded native DWARF capacity");
        Target target=function.target();boolean mach=target==Target.T_MX||target==Target.T_MA;
        require(mach?function.plan().unwind()==R8AbiFramePlan.UnwindKind.MACH_DWARF_CFI:
                function.plan().unwind()==R8AbiFramePlan.UnwindKind.ELF_DWARF_CFI,"Native frame is not a selected DWARF target");
        if(function.size()>Integer.MAX_VALUE)throw unavailable("Actual native DWARF frame exceeds signed32 extent; exact fragment producer required");
        validatePhysical(function,check);
        int ra=returnRegister(target),sp=stackRegister(target);
        Cfa entry=function.plan().entryCfa();
        require(register(target,entry.register())==sp&&entry.offset()==(x86(target)?8:0),"Actual DWARF entry CFA differs from ABI");
        Map<Integer,Slot> saved=new LinkedHashMap<>();
        for(Slot slot:function.plan().slots())if(slot.kind()==SlotKind.SAVED_REGISTER){
            check.check();int reg=register(target,slot.register());
            require(reg!=sp&&(!x86(target)||reg!=ra)&&slot.base().equals("FRAME_SP")&&slot.size()==8
                    &&slot.offset()>=0&&slot.size()<=function.plan().nativeBytes()-slot.offset()
                    &&slot.offset()%slot.alignment()==0&&saved.putIfAbsent(reg,slot)==null,
                    "Actual DWARF saved-register slot geometry differs from ABI");
        }
        Writer out=new Writer(maximumFrameBytes);List<Field> fields=new ArrayList<>();boolean handler=function.handler()!=null;
        if(handler&&function.handler().languageBytes()>maximumLanguageBytes)throw capacity("Native DWARF language table exceeds guarded capacity");
        int cie=out.position();out.u32(0);out.u32(0);out.b(1);
        out.ntbs(handler?"zPLR":"zR");out.uleb(1);out.sleb(-8);out.b(ra);
        if(handler){
            out.uleb(7);out.b(mach?0x9b:0x1b);
            int personality=out.position();out.u32(0);
            fields.add(new Field(personality,"PERSONALITY",mach?(target==Target.T_MX?"X86_64_RELOC_GOT":"ARM64_RELOC_POINTER_TO_GOT"):
                    elfKind(target),BigInteger.ZERO,"FIELD_SITE",null));
            out.b(0x1b);out.b(0x1b);
        }else{out.uleb(1);out.b(0x1b);}
        defCfa(out,target,entry);
        if(x86(target))save(out,ra,-8);else same(out,ra);
        for(int reg:saved.keySet())if(reg!=ra)same(out,reg);
        out.align();int fde=out.position();out.u32(0);out.u32(fde+4L-cie);
        address(out,fields,function,"FUNCTION");out.u32(function.size());
        if(handler){out.uleb(4);address(out,fields,function,"LANGUAGE");}else out.uleb(0);

        Program program=new Program(out,function,saved,check);
        program.prologue();program.epilogues();out.align();
        byte[] frame=out.bytes();length(frame,cie,fde);length(frame,fde,frame.length);
        return new Encoded(frame,handler?function.handler().languageData():null,fields);
    }

    private static void address(Writer out,List<Field> fields,Function function,String role){
        int offset=out.position();out.u32(0);Target target=function.target();
        if(target==Target.T_MX||target==Target.T_MA){
            String prefix=target==Target.T_MX?"X86_64_RELOC_":"ARM64_RELOC_";
            String pair="dwarf-"+Archive.sha256((function.id()+":"+offset).getBytes(StandardCharsets.UTF_8));
            fields.add(new Field(offset,"FIELD_ANCHOR",prefix+"SUBTRACTOR",BigInteger.ZERO,"ABSOLUTE",pair));
            fields.add(new Field(offset,role,prefix+"UNSIGNED",BigInteger.ZERO,"ABSOLUTE",pair));
        }else fields.add(new Field(offset,role,elfKind(target),BigInteger.ZERO,"FIELD_SITE",null));
    }

    /** Reuse the physical producer rather than infer register transitions from mnemonics. */
    private static void validatePhysical(Function function,R8SymbolJson.Checkpoint check){
        List<PlacedEvent> events=new ArrayList<>(function.prologue());
        require(function.epilogues().size()==function.plan().epilogues().size(),"Actual DWARF epilogue population differs from frame plan");
        for(int i=0;i<function.epilogues().size();i++){
            var actual=function.epilogues().get(i);var expected=function.plan().epilogues().get(i);
            require(actual.label().equals(expected.entryLabel()),"Actual DWARF epilogue identity differs from frame plan");
            events.addAll(actual.events());
        }
        Map<String,Instruction> actualInstructions=new LinkedHashMap<>();Map<String,PlacedEvent> actualEvents=new LinkedHashMap<>();
        for(PlacedEvent placed:events){
            check.check();Event event=placed.event();
            require(placed.end()<=function.size()&&actualEvents.putIfAbsent(event.id(),placed)==null,"Actual DWARF event extent/identity differs");
            for(Instruction instruction:placed.instructions()){
                Instruction prior=actualInstructions.putIfAbsent(instruction.id(),instruction);
                require(prior==null||prior.equals(instruction),"Actual shared frame instruction identity differs");
            }
        }
        var ids=actualInstructions.keySet().iterator();
        var replay=R8NativeFrameLowering.emit(function.plan(),null,()->{
            require(ids.hasNext(),"Actual frame lacks selected producer instruction");return ids.next();
        },check);
        require(!ids.hasNext()&&replay.fixups().isEmpty(),"Actual DWARF frame instruction or native helper population differs");
        Map<String,Instruction> expectedInstructions=new LinkedHashMap<>();
        for(Instruction i:replay.prologue())expectedInstructions.put(i.id(),i);
        for(var exit:replay.epilogues().values())for(Instruction i:exit)expectedInstructions.put(i.id(),i);
        require(expectedInstructions.equals(actualInstructions)&&replay.events().size()==actualEvents.size(),
                "Actual placed DWARF frame instructions differ from physical producer");
        for(var binding:replay.events()){
            check.check();PlacedEvent actual=actualEvents.remove(binding.templateId());
            require(actual!=null&&actual.event().instructionGroup().equals(binding.group())
                    &&actual.instructions().stream().map(Instruction::id).toList().equals(binding.orderedInstructionIds()),
                    "Actual DWARF frame event membership differs from physical producer");
        }
        require(actualEvents.isEmpty(),"Actual native DWARF events were not completely consumed");
    }

    private static final class Program {
        final Writer out;final Function function;final Map<Integer,Slot> slots;final R8SymbolJson.Checkpoint check;
        final Target target;final Cfa entry;final long frameBytes;final Set<Integer> saved=new LinkedHashSet<>();
        long pc,stack;Cfa cfa;Cfa body;
        Program(Writer out,Function function,Map<Integer,Slot> slots,R8SymbolJson.Checkpoint check){
            this.out=out;this.function=function;this.slots=slots;this.check=check;target=function.target();
            entry=function.plan().entryCfa();cfa=entry;frameBytes=function.plan().nativeBytes();
        }
        void prologue(){
            sequence(function.prologue(),function.plan().prologue(),0,true);
            require(stack==-frameBytes&&saved.equals(slots.keySet()),"Actual DWARF prologue did not establish full saved state");
            body=cfa;
        }
        void epilogues(){
            List<R8FrameMetadata.Exit> exits=function.epilogues().stream().sorted(Comparator.comparingLong(R8FrameMetadata.Exit::offset)).toList();
            Map<String,List<Event>> expected=new LinkedHashMap<>();
            for(var exit:function.plan().epilogues())require(expected.putIfAbsent(exit.entryLabel(),exit.events())==null,"Duplicate planned native epilogue");
            for(var exit:exits){
                check.check();require(exit.offset()>=pc,"Actual native DWARF epilogues overlap");advance(exit.offset());out.b(0x0a);
                stack=-frameBytes;cfa=body;saved.clear();saved.addAll(slots.keySet());
                sequence(exit.events(),expected.remove(exit.label()),exit.offset(),false);
                require(stack==0&&cfa.equals(entry)&&saved.isEmpty()&&exit.events().get(exit.events().size()-1).event().kind()==R8AbiFramePlan.EventKind.RETURN,
                        "Actual DWARF epilogue did not restore exact entry state");
                out.b(0x0b); // Balanced CFI state for any later body intervals.
                cfa=body;stack=-frameBytes;saved.addAll(slots.keySet());
            }
            require(expected.isEmpty(),"Actual native DWARF epilogue identity missing");
        }
        void sequence(List<PlacedEvent> actual,List<Event> expected,long start,boolean prologue){
            require(expected!=null&&actual.size()==expected.size(),"Actual DWARF event sequence differs from plan");
            PlacedEvent prior=null;long end=start;
            for(int i=0;i<actual.size();i++){
                check.check();PlacedEvent placed=actual.get(i);Event event=placed.event();require(event.equals(expected.get(i)),"Actual DWARF frame event differs from plan");
                boolean shared=prior!=null&&prior.event().instructionGroup().equals(event.instructionGroup())
                        &&prior.offset()==placed.offset()&&prior.end()==placed.end()&&prior.instructions().equals(placed.instructions());
                require(shared||placed.offset()==end,"Unaccounted instruction interval in actual native frame sequence");
                require(placed.end()<=function.size()&&(!shared||event.kind()==prior.event().kind()),"Actual shared DWARF frame event geometry differs");
                advance(placed.end());apply(event,prologue);prior=placed;end=placed.end();
            }
        }
        void advance(long next){
            long delta=next-pc;require(delta>=0&&next<=function.size(),"Actual DWARF rule PC is outside function interval");
            if(delta==0)return;
            if(delta<=63)out.b(0x40|(int)delta);
            else if(delta<=0xff){out.b(0x02);out.b((int)delta);}
            else if(delta<=0xffff){out.b(0x03);out.u16((int)delta);}
            else{out.b(0x04);out.u32(delta);}
            pc=next;
        }
        void apply(Event event,boolean prologue){
            require(event.spBefore()==stack&&event.cfaBefore().equals(cfa)&&event.spAfter()<=0&&event.spAfter()>=-frameBytes,
                    "Actual DWARF frame state is discontinuous");
            long next=event.spAfter();Cfa after=event.cfaAfter();
            switch(event.kind()){
                case PUSH_SAVE,STORE_SAVE->{
                    require(prologue,"Native save event outside actual prologue");
                    Slot slot=slot(event);int reg=register(target,event.register());long location=slot.offset()-frameBytes;
                    if(event.kind()==R8AbiFramePlan.EventKind.PUSH_SAVE)require(x86(target)&&stack-next==8&&location==next,"Actual DWARF push save location differs");
                    else require(next==stack&&location>=stack,"Actual DWARF saved slot is not yet allocated");
                    require(saved.add(reg),"Actual DWARF register saved more than once");save(out,reg,location-entry.offset());
                }
                case RESTORE_REG->{
                    require(!prologue,"Native restore event in actual prologue");Slot slot=slot(event);int reg=register(target,event.register());
                    long location=slot.offset()-frameBytes;require(saved.remove(reg)&&location>=stack,"Actual DWARF restored register lacks live saved slot");
                    require(next==stack||x86(target)&&next-stack==8&&location==stack,"Actual DWARF register restore SP geometry differs");restore(out,reg);
                }
                case SET_FP->{
                    require(prologue&&next==stack&&register(target,after.register())==frameRegister(target)
                            &&saved.contains(frameRegister(target)),"Actual DWARF frame pointer was not preserved before setup");
                    long coordinate=x86(target)?stack:function.plan().slot(event.slotId()).offset()-frameBytes;
                    require(after.offset()==entry.offset()-coordinate,"Actual DWARF stable frame base differs");
                }
                case ADJUST_SP->require(prologue&&next<stack,"Actual DWARF prologue SP adjustment differs");
                case RESTORE_SP->require(!prologue&&(next>stack||next==stack&&register(target,cfa.register())==frameRegister(target)),"Actual DWARF epilogue SP restore differs");
                case PROBE,NO_STATE_CHANGE,RETURN->require(stack==next&&after.equals(cfa),"Nonchanging native frame event changed DWARF state");
            }
            if(register(target,after.register())==stackRegister(target))require(after.offset()==entry.offset()-next,"Actual SP-relative CFA no longer names entry CFA");
            else require(register(target,after.register())==frameRegister(target)&&saved.contains(frameRegister(target)),"Actual CFA uses an unavailable stable frame register");
            if(!after.equals(cfa))defCfa(out,target,after);
            stack=next;cfa=after;
        }
        Slot slot(Event event){
            int reg=register(target,event.register());Slot slot=slots.get(reg);
            require(slot!=null&&slot.id().equals(event.slotId())&&slot.register().equals(event.register()),"Actual DWARF save/restore slot identity differs");return slot;
        }
    }

    private static void defCfa(Writer out,Target target,Cfa cfa){
        int reg=register(target,cfa.register());long offset=cfa.offset();
        if(offset>=0){out.b(0x0c);out.uleb(reg);out.uleb(offset);}
        else{require(offset%8==0,"Unrepresentable DWARF signed CFA displacement");out.b(0x12);out.uleb(reg);out.sleb(offset/-8);}
    }
    private static void same(Writer out,int reg){out.b(0x08);out.uleb(reg);}
    private static void save(Writer out,int reg,long location){
        if(location%8!=0)throw unavailable("Actual nonmultiple native saved-register offset requires admitted DWARF expression consumer");
        long factor=location/-8;
        if(factor>=0){if(reg<64)out.b(0x80|reg);else{out.b(0x05);out.uleb(reg);}out.uleb(factor);}
        else{out.b(0x11);out.uleb(reg);out.sleb(factor);}
    }
    private static void restore(Writer out,int reg){if(reg<64)out.b(0xc0|reg);else{out.b(0x06);out.uleb(reg);}}
    private static boolean x86(Target target){return target==Target.T_LX||target==Target.T_MX;}
    private static int stackRegister(Target target){return x86(target)?7:target==Target.T_LR?2:31;}
    private static int frameRegister(Target target){return x86(target)?6:target==Target.T_LR?8:29;}
    private static int returnRegister(Target target){return x86(target)?16:target==Target.T_LR?1:30;}
    private static String elfKind(Target target){return switch(target){
        case T_LX->"R_X86_64_PC32";case T_LA->"R_AARCH64_PREL32";case T_LR->"R_RISCV_32_PCREL";
        default->throw R8FrameMetadata.invalid("Unselected ELF DWARF target");};}
    private static int register(Target target,String name){
        if(name==null)throw R8FrameMetadata.invalid("Missing actual native DWARF register identity");
        if(x86(target)){
            int reg=List.of("rax","rdx","rcx","rbx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15").indexOf(name);
            if(reg>=0)return reg;
        }else if(target==Target.T_LR){
            if(name.equals("sp"))return 2;if(name.equals("ra"))return 1;
            if(name.matches("x([0-9]|[12][0-9]|3[01])"))return Integer.parseInt(name.substring(1));
            if(name.matches("f([0-9]|[12][0-9]|3[01])"))return 32+Integer.parseInt(name.substring(1));
            if(name.matches("(s|fs)([0-9]|1[01])")){boolean floating=name.startsWith("fs");int n=Integer.parseInt(name.substring(floating?2:1));return (floating?32:0)+(n<2?8+n:16+n);}
        }else{
            if(name.equals("sp"))return 31;
            if(name.matches("x([0-9]|[12][0-9]|30)"))return Integer.parseInt(name.substring(1));
            if(name.matches("v([0-9]|[12][0-9]|3[01])"))return 64+Integer.parseInt(name.substring(1));
        }
        throw unavailable("No adopted native DWARF register/recovery rule for "+name);
    }
    private static void require(boolean condition,String detail){R8FrameMetadata.require(condition,detail);}
    private static AicException unavailable(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static AicException capacity(String reason){return new AicException("E_LIMIT",reason);}
    private static void length(byte[] bytes,int start,int end){long length=end-start-4L;require(length>0&&length<0xfffffff0L,"Invalid DWARF32 record length");for(int i=0;i<4;i++)bytes[start+i]=(byte)(length>>>(8*i));}
    private static final class Writer {
        final int maximum;byte[] data;int size;
        Writer(long maximum){this.maximum=(int)Math.min(Integer.MAX_VALUE,maximum);data=new byte[Math.min(32,this.maximum)];}
        int position(){return size;}
        void b(int value){
            if(size==maximum)throw capacity("Actual DWARF frame exceeds guarded capacity");
            if(size==data.length)data=Arrays.copyOf(data,(int)Math.min(maximum,Math.max(size+1L,size*2L)));
            data[size++]=(byte)value;
        }
        void u16(int value){b(value);b(value>>>8);}
        void u32(long value){require(value>=0&&value<=0xffff_ffffL,"DWARF32 field outside actual representable range");for(int i=0;i<4;i++)b((int)(value>>>(8*i)));}
        void uleb(long value){require(value>=0,"Negative DWARF ULEB128 value");do{int part=(int)(value&0x7f);value>>>=7;b(part|(value==0?0:0x80));}while(value!=0);}
        void sleb(long value){boolean done;do{int part=(int)(value&0x7f);value>>=7;done=value==0&&(part&0x40)==0||value==-1&&(part&0x40)!=0;b(part|(done?0:0x80));}while(!done);}
        void ntbs(String value){for(byte valueByte:value.getBytes(StandardCharsets.US_ASCII))b(valueByte);b(0);}
        void align(){while(position()%8!=0)b(0);}
        byte[] bytes(){return Arrays.copyOf(data,size);}
    }
}
