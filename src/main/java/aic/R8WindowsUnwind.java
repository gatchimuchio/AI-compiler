package aic;

import aic.R8AbiFramePlan.Event;
import aic.R8AbiFramePlan.EventKind;
import aic.R8AbiFramePlan.Slot;
import aic.R8FrameMetadata.Exit;
import aic.R8FrameMetadata.Function;
import aic.R8FrameMetadata.PlacedEvent;
import aic.R8FrameMetadata.WindowsField;
import aic.R8FrameMetadata.WindowsFragment;
import aic.R8MachineIR.Imm;
import aic.R8MachineIR.Instruction;
import aic.R8MachineIR.Mem;
import aic.R8MachineIR.Operand;
import aic.R8MachineIR.Reg;
import aic.R8MachineIR.Register;
import aic.R8MachineIR.Symbol;
import aic.R8Product.Target;
import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Windows ABI unwind descriptions derived from actual placed physical frame events. */
final class R8WindowsUnwind {
    private static final int ARM64_MAX_FUNCTION=0xffffc,ARM64_MAX_WORDS=255,ARM64_MAX_SCOPES=65535;
    private static final int END=0xe4,END_C=0xe5,NOP=0xe3;
    private static final Map<String,Integer> X64_NONVOL=Map.of("rbx",3,"rbp",5,"rsi",6,"rdi",7,"r12",12,"r13",13,"r14",14,"r15",15);
    private R8WindowsUnwind(){}
    private record Step(long offset,long length,List<Event> events,List<Instruction> instructions){
        long end(){return add(offset,length);}
        Event first(){return events.get(0);}
    }
    private record Epilogue(long offset,long end,List<Step> steps){}
    private record ArmEpilogue(long offset,long end,byte[] codes){}
    private record Interval(long start,long end){}
    private record ArmCodes(byte[] stream,List<Long> offsets,List<Integer> indices,long cut){}
    private static final class Limits {
        private long xdata,pdata;
        Limits(long xdata,long pdata){require(xdata>=0&&pdata>=0&&xdata<=Integer.MAX_VALUE&&pdata<=Integer.MAX_VALUE,"Invalid Windows metadata reservation");this.xdata=xdata;this.pdata=pdata;}
        void reserve(long x,long p){
            if(x<=0||p<=0||x>xdata||p>pdata)throw new AicException("E_LIMIT","Actual Windows unwind metadata exceeds reserved section bytes");
            xdata-=x;pdata-=p;
        }
    }

    static List<WindowsFragment> windows(Function function,R8SymbolJson.Checkpoint check,long maximumXdataBytes,long maximumPdataBytes){
        Limits limits=new Limits(maximumXdataBytes,maximumPdataBytes);
        require(function.target()==Target.T_WX||function.target()==Target.T_WA,"Windows frame target differs");
        require(function.size()>0&&function.size()<=0xffffffffL&&function.plan().request().target()==function.target(),"Actual Windows frame extent or profile differs");
        List<Step> prologue=placed(function,function.prologue(),function.plan().prologue(),0,check);
        long prologueEnd=prologue.isEmpty()?0:prologue.get(prologue.size()-1).end();
        List<Epilogue> epilogues=new ArrayList<>();
        Map<String,List<Event>> templates=new LinkedHashMap<>();
        for(var template:function.plan().epilogues())require(templates.putIfAbsent(template.entryLabel(),template.events())==null,"Duplicate planned return label");
        for(Exit exit:function.epilogues()){
            check.check();
            List<Event> template=templates.remove(exit.label());require(template!=null&&exit.offset()>=prologueEnd,"Epilogue differs from exact frame plan");
            List<Step> steps=placed(function,exit.events(),template,exit.offset(),check);
            require(!steps.isEmpty()&&steps.get(steps.size()-1).first().kind()==EventKind.RETURN,"Physical epilogue has no exact return");
            epilogues.add(new Epilogue(exit.offset(),steps.get(steps.size()-1).end(),steps));
        }
        require(templates.isEmpty(),"Actual return path lacks placed unwind events");
        epilogues.sort(Comparator.comparingLong(Epilogue::offset));
        long end=prologueEnd;for(Epilogue epilogue:epilogues){check.check();require(epilogue.offset()>=end,"Overlapping physical prologue or epilogue intervals");end=epilogue.end();}
        byte[] language=function.handler()==null?null:function.handler().languageData();
        return function.target()==Target.T_WX?List.of(x64(function,prologue,epilogues,prologueEnd,language,limits,check)):arm64(function,prologue,epilogues,prologueEnd,language,limits,check);
    }

    /** Match complete physical instruction groups, including one STP/LDP shared by FP and LR events. */
    private static List<Step> placed(Function fn,List<PlacedEvent> actual,List<Event> expected,long start,R8SymbolJson.Checkpoint check){
        require(actual.size()==expected.size(),"Placed frame event population differs");
        List<Step> steps=new ArrayList<>();long next=start;
        for(int i=0;i<actual.size();i++){
            check.check();PlacedEvent first=actual.get(i);Event event=expected.get(i);
            require(first.event().equals(event)&&first.offset()==next&&first.length()>0&&!first.instructions().isEmpty(),"Actual frame event coordinate, identity, or instruction population differs");
            List<Event> grouped=new ArrayList<>();grouped.add(event);
            if(i+1<actual.size()&&expected.get(i+1).instructionGroup().equals(event.instructionGroup())){
                PlacedEvent second=actual.get(++i);Event secondTemplate=expected.get(i);
                require(second.event().equals(secondTemplate)&&second.offset()==first.offset()&&second.length()==first.length()&&second.instructions().equals(first.instructions()),"Actual paired save/restore has divergent physical geometry");
                grouped.add(secondTemplate);
            }
            long size=0;for(Instruction instruction:first.instructions()){
                check.check();size=add(size,R8BranchPlacement.shape(fn.target(),instruction).size());
            }
            require(size==first.length(),"Actual frame instruction lengths differ from finalized placement");
            next=add(first.offset(),first.length());require(next<=fn.size(),"Placed frame instruction escapes function");
            steps.add(new Step(first.offset(),first.length(),List.copyOf(grouped),first.instructions()));
        }
        return List.copyOf(steps);
    }

    private static WindowsFragment x64(Function fn,List<Step> prologue,List<Epilogue> epilogues,long prologueEnd,byte[] language,Limits limits,R8SymbolJson.Checkpoint check){
        if(prologueEnd>255)throw blocked("Windows x64 physical prologue exceeds 255-byte version-1 unwind domain");
        List<byte[]> groups=new ArrayList<>();long pendingProbe=0;int frameRegister=0,frameOffset=0;
        for(Step step:prologue){
            check.check();Event e=step.first();require(step.events().size()==1,"x64 has no physical paired frame event");
            ByteArrayOutputStream slot=new ByteArrayOutputStream();long pc=step.end();
            switch(e.kind()){
                case PUSH_SAVE->{
                    Instruction i=one(step,"pushpop.gpr64/push");require(e.spBefore()-e.spAfter()==8&&register(fn.target(),i,"value",e.register(),64),"Actual PUSH_NONVOL differs");
                    Slot saved=saveSlot(fn,e);require(saved.size()==8&&saved.offset()==add(fn.plan().nativeBytes(),e.spAfter()),"Pushed register is not actual planned saved location");
                    x64Code(slot,pc,0,nonvolatile(e.register()));
                }
                case ADJUST_SP->{
                    long count=e.spBefore()-e.spAfter();require(count>0&&count%8==0,"Actual x64 allocation has invalid size");
                    x64Adjust(fn,step,false,pendingProbe);pendingProbe=0;
                    if(count<=128)x64Code(slot,pc,2,Math.toIntExact((count-8)/8));
                    else if(count/8<=65535){x64Code(slot,pc,1,0);le(slot,count/8,2);}
                    else {require(count<=0xffffffffL,"x64 ALLOC_LARGE operand exceeds u32");x64Code(slot,pc,1,1);le(slot,count,4);}
                }
                case STORE_SAVE->{
                    Slot saved=saveSlot(fn,e);x64MemSave(fn,step,false,saved);
                    require(e.spBefore()==-fn.plan().nativeBytes(),"x64 saved register offset must use complete fixed SP");
                    long offset=saved.offset();boolean xmm=e.register().startsWith("xmm");int reg=xmm?xmm(e.register()):nonvolatile(e.register()),scale=xmm?16:8;
                    require(offset%scale==0,"x64 saved register unwind offset is unaligned");
                    if(offset/scale<=65535){x64Code(slot,pc,xmm?8:4,reg);le(slot,offset/scale,2);}
                    else{x64Code(slot,pc,xmm?9:5,reg);le(slot,offset,4);}
                }
                case SET_FP->{
                    Instruction i=one(step,"mov.r_rm/64/MR");require(frameRegister==0&&register(fn.target(),i,"dest",e.register(),64)&&register(fn.target(),i,"src","rsp",64)&&e.spBefore()==e.spAfter()&&e.cfaAfter().register().equals(e.register())&&e.cfaAfter().offset()==8-e.spBefore(),"Actual x64 frame-pointer setup differs");
                    frameRegister=nonvolatile(e.register());long fpFromBody=add(e.spBefore(),fn.plan().nativeBytes());
                    require(fpFromBody>=0&&fpFromBody<=240&&fpFromBody%16==0,"x64 frame register offset outside version-1 unwind domain");frameOffset=Math.toIntExact(fpFromBody/16);
                    require(fn.plan().slots().stream().anyMatch(s->e.register().equals(s.register())&&s.kind()==R8AbiFramePlan.SlotKind.SAVED_REGISTER),"x64 frame pointer lacks preserved incoming value");
                    x64Code(slot,pc,3,0);
                }
                case PROBE->{require(pendingProbe==0,"Nested x64 stack-probe preparation");pendingProbe=x64Probe(fn,step);}
                case NO_STATE_CHANGE->{one(step,"nop/fixed");require(e.spBefore()==e.spAfter()&&e.cfaBefore().equals(e.cfaAfter()),"x64 no-state event changes frame state");}
                default->throw invalid("Unexpected actual x64 prologue kind: "+e.kind());
            }
            groups.add(slot.toByteArray());
        }
        require(pendingProbe==0,"x64 stack probe has no matching actual allocation");
        for(Epilogue epilogue:epilogues){
            boolean restoringStack=false,returned=false;
            for(Step step:epilogue.steps()){
                check.check();Event e=step.first();require(step.events().size()==1&&!returned,"Invalid x64 return sequence");
                switch(e.kind()){
                    case RESTORE_REG->{
                        Slot saved=saveSlot(fn,e);
                        if(e.spAfter()!=e.spBefore()){
                            Instruction i=one(step,"pushpop.gpr64/pop");nonvolatile(e.register());
                            require(e.spAfter()-e.spBefore()==8&&saved.offset()==add(fn.plan().nativeBytes(),e.spBefore())&&register(fn.target(),i,"value",e.register(),64),"Actual x64 epilogue POP differs");
                            restoringStack=true;
                        }else{
                            require(!restoringStack,"x64 load restore inside recognized stack/pop/RET epilogue");x64MemSave(fn,step,true,saved);
                        }
                    }
                    case RESTORE_SP->{require(!restoringStack,"Multiple x64 SP changes inside recognized epilogue");x64Adjust(fn,step,true,0);restoringStack=true;}
                    case RETURN->{one(step,"ret/near");require(e.spBefore()==0&&e.spAfter()==0&&e.cfaAfter().equals(fn.plan().entryCfa()),"x64 return has non-entry frame state");returned=true;}
                    default->throw invalid("Unadmitted actual x64 epilogue operation "+e.kind());
                }
            }
            require(returned,"x64 epilogue lacks native RET");
        }
        ByteArrayOutputStream codes=new ByteArrayOutputStream();for(int j=groups.size()-1;j>=0;j--)codes.writeBytes(groups.get(j));
        int count=codes.size()/2;if(count>255)throw blocked("Windows x64 unwind code slots exceed version-1 native domain");
        boolean handler=language!=null;long languageSize=handler?fragmentLanguageSize(language,0,fn.size(),check):0;
        long xdataSize=4L+2L*count+2L*(count&1)+(handler?4+languageSize:0);limits.reserve(xdataSize,12);
        ByteArrayOutputStream xdata=new ByteArrayOutputStream(Math.toIntExact(xdataSize));
        xdata.write(1|((handler?3:0)<<3));xdata.write((int)prologueEnd);xdata.write(count);xdata.write(frameRegister|frameOffset<<4);xdata.writeBytes(codes.toByteArray());
        if((count&1)!=0)le(xdata,0,2);
        List<WindowsField> fields=new ArrayList<>();if(handler)handler(language,languageSize,xdata,fields,0,fn.size(),0);
        require(xdata.size()==xdataSize,"Actual x64 unwind byte extent differs from reserved geometry");
        List<WindowsField> pdata=List.of(new WindowsField(0,"FUNCTION_OFFSET",0,0),new WindowsField(4,"FUNCTION_OFFSET",fn.size(),0),new WindowsField(8,"XDATA_FRAGMENT",0,0));
        return new WindowsFragment(0,fn.size(),xdata.toByteArray(),new byte[12],List.copyOf(fields),pdata);
    }

    private static void x64Adjust(Function fn,Step step,boolean restore,long probe){
        Event e=step.first();long delta=e.spAfter()-e.spBefore();boolean anchored=restore&&e.cfaBefore().register().equals("rbp")&&e.cfaAfter().register().equals("rsp");
        require(restore?delta>0||anchored&&delta==0:delta<0,"x64 actual SP adjustment direction differs");
        Instruction i=single(step);long amount=Math.abs(delta);
        if(!restore&&probe!=0){
            require(probe==amount&&i.opcodeId().equals("sub.regmem/64/MR")&&register(fn.target(),i,"left","rsp",64)&&register(fn.target(),i,"right","rax",64),"Actual __chkstk size not consumed by matching SUB RSP,RAX");
        }else if(anchored){
            require(i.opcodeId().equals("lea/64")&&register(fn.target(),i,"dest","rsp",64),"Actual x64 frame-anchored epilogue lacks LEA RSP");
            long displacement=e.spAfter()-(8-e.cfaBefore().offset());memory(fn.target(),i,"addr","rbp",displacement,64);
        }else{
            String opcode=(restore?"add":"sub")+".imm/64/"+(amount<=127?"sx8":"full");require(i.opcodeId().equals(opcode)&&register(fn.target(),i,"left","rsp",64)&&immediate(fn.target(),i,"right")==amount,"x64 actual immediate SP adjustment differs");
        }
        require(e.cfaAfter().register().equals("rsp")&&e.cfaAfter().offset()==8-e.spAfter(),"x64 actual allocation/restore CFA differs");
    }
    private static long x64Probe(Function fn,Step step){
        Event e=step.first();require(fn.plan().probe().kind()==R8AbiFramePlan.ProbeKind.NATIVE_HELPER&&e.probeEntryOffset()!=null&&e.spBefore()==e.spAfter()&&e.cfaBefore().equals(e.cfaAfter())&&step.instructions().size()==2,"Actual x64 probe is outside selected helper contract");
        long count=e.spBefore()-e.probeEntryOffset();Instruction literal=step.instructions().get(0),call=step.instructions().get(1);
        require(count>0&&literal.opcodeId().equals("mov.imm/64/opcode_reg")&&register(fn.target(),literal,"dest","rax",64)&&immediate(fn.target(),literal,"value")==count&&call.opcodeId().equals("call.rel32/rel32")&&role(fn.target(),call,"target") instanceof Symbol&&uses(call,"rax",64),"Actual x64 helper probe coordinate or size materialization differs");
        return count;
    }
    private static void x64MemSave(Function fn,Step step,boolean restore,Slot slot){
        Event e=step.first();boolean xmm=e.register().startsWith("xmm");int width=xmm?128:64;
        if(xmm)xmm(e.register());else nonvolatile(e.register());
        String opcode=xmm?(restore?"sse2.movdqu.load/128/RM":"sse2.movdqu.store/128/MR"):(restore?"mov.r_rm/64/RM":"mov.r_rm/64/MR");
        Instruction i=one(step,opcode);require(slot.size()==width/8&&e.spBefore()==e.spAfter()&&register(fn.target(),i,restore?"dest":"src",e.register(),width),"Actual x64 save/restore register width differs");
        memory(fn.target(),i,restore?"src":"dest","rsp",savedOffset(fn,e,slot),width);
    }
    private static void x64Code(ByteArrayOutputStream bytes,long pc,int op,int info){require(pc>0&&pc<=255&&info>=0&&info<=15,"x64 unwind code PC or OpInfo outside field");bytes.write((int)pc);bytes.write(op|info<<4);}
    private static int nonvolatile(String name){Integer value=X64_NONVOL.get(name);if(value==null)throw invalid("Unadmitted x64 nonvolatile register "+name);return value;}
    private static int xmm(String name){require(name.matches("xmm([6-9]|1[0-5])"),"Unadmitted Windows preserved XMM register");return Integer.parseInt(name.substring(3));}

    private static List<WindowsFragment> arm64(Function fn,List<Step> prologue,List<Epilogue> epilogues,long prologueEnd,byte[] language,Limits limits,R8SymbolJson.Checkpoint check){
        require(fn.size()%4==0&&fn.offset()%4==0,"ARM64 actual function range must be instruction aligned");
        List<byte[]> reverseGroups=new ArrayList<>();boolean linkSaved=false;
        for(Step step:prologue){
            check.check();Event e=step.first();if(e.kind()==EventKind.PROBE)require(linkSaved,"ARM64 probe helper may not overwrite unsaved LR");
            reverseGroups.add(armStep(fn,step,false));if(e.kind()==EventKind.STORE_SAVE&&step.events().stream().anyMatch(v->"x30".equals(v.register())))linkSaved=true;
        }
        ByteArrayOutputStream reverse=new ByteArrayOutputStream();for(int j=reverseGroups.size()-1;j>=0;j--)reverse.writeBytes(reverseGroups.get(j));reverse.write(END);byte[] parent=reverse.toByteArray();
        if(parent.length>ARM64_MAX_WORDS*4)throw blocked("ARM64 parent prologue code stream exceeds full xdata domain");
        List<ArmEpilogue> actual=new ArrayList<>();List<Interval> intervals=new ArrayList<>();
        if(prologueEnd!=0)intervals.add(new Interval(0,prologueEnd));
        for(Epilogue epilogue:epilogues){
            check.check();ByteArrayOutputStream codes=new ByteArrayOutputStream();for(Step step:epilogue.steps()){check.check();codes.writeBytes(armStep(fn,step,true));}
            byte[] bytes=codes.toByteArray();require(bytes.length>0&&(bytes[bytes.length-1]&255)==END,"ARM64 actual epilogue code stream lacks matching return");
            actual.add(new ArmEpilogue(epilogue.offset(),epilogue.end(),bytes));intervals.add(new Interval(epilogue.offset(),epilogue.end()));
        }
        if(language!=null)protectedIntervals(language,fn.size(),intervals,check);
        intervals.sort(Comparator.comparingLong(Interval::start));
        List<WindowsFragment> fragments=new ArrayList<>();long start=0;
        while(start<fn.size()){
            check.check();long end=cut(start,Math.min(fn.size(),add(start,ARM64_MAX_FUNCTION)),intervals,check);ArmCodes codes;
            while(true){
                check.check();codes=armCodes(parent,actual,start,end,check);if(codes.cut()<0)break;end=cut(start,codes.cut(),intervals,check);
            }
            int index=fragments.size();fragments.add(armFragment(start,end,codes,index,language,limits,check));start=end;
        }
        return List.copyOf(fragments);
    }
    /** A boundary may not split an unwind-changing interval or a protected site/landing relationship. */
    private static long cut(long start,long proposed,List<Interval> intervals,R8SymbolJson.Checkpoint check){
        require(proposed%4==0,"Unaligned ARM64 fragment boundary");long end=proposed;
        boolean moved;do{
            moved=false;for(Interval interval:intervals){check.check();if(interval.start()>=end)break;
                if(interval.start()<end&&end<interval.end()){end=interval.start();moved=true;break;}
            }
        }while(moved);
        if(end<=start)throw blocked("ARM64 function needs a different actual fragment boundary or protected landing stub");
        return end;
    }
    private static void protectedIntervals(byte[] table,long functionSize,List<Interval> intervals,R8SymbolJson.Checkpoint check){
        // The producer validated AICNEH1. Coordinates are read here to avoid splitting sites or landing stubs.
        require(table.length>=64&&u32(table,28)==0&&u32(table,24)==functionSize&&u32(table,32)==functionSize,"Handler full-function coordinates differ");
        long count=u32(table,36);require(count<=(table.length-64)/32,"Handler site population exceeds table extent");
        for(int i=0;i<count;i++){
            check.check();int p=64+i*32;long from=u32(table,p),to=u32(table,p+4),landing=u32(table,p+8);
            require(from%4==0&&to%4==0&&landing%4==0&&from<to&&to<=functionSize&&landing<=functionSize-4,"Handler site or actual landing has invalid ARM64 geometry");
            intervals.add(new Interval(Math.min(from,landing),Math.max(to,landing+4)));
        }
    }
    private static ArmCodes armCodes(byte[] prologue,List<ArmEpilogue> epilogues,long start,long end,R8SymbolJson.Checkpoint check){
        ByteArrayOutputStream stream=new ByteArrayOutputStream();if(start!=0)stream.write(END_C);stream.writeBytes(prologue);
        if(stream.size()>ARM64_MAX_WORDS*4)throw blocked("ARM64 phantom prologue exceeds full xdata domain");
        Map<String,Integer> identical=new LinkedHashMap<>();List<Long> offsets=new ArrayList<>();List<Integer> indices=new ArrayList<>();
        for(ArmEpilogue epilogue:epilogues){
            check.check();if(epilogue.offset()<start)continue;if(epilogue.offset()>=end)break;
            require(epilogue.end()<=end,"ARM64 fragment cuts actual epilogue");
            if(offsets.size()==ARM64_MAX_SCOPES)return new ArmCodes(null,List.of(),List.of(),epilogue.offset());
            String key=HexFormat.of().formatHex(epilogue.codes());Integer index=identical.get(key);
            if(index==null){
                if(epilogue.codes().length>ARM64_MAX_WORDS*4-stream.size())return new ArmCodes(null,List.of(),List.of(),epilogue.offset());
                index=stream.size();stream.writeBytes(epilogue.codes());identical.put(key,index);
            }
            require(index>=0&&index<=1023,"ARM64 explicit epilogue code index overflows");
            offsets.add(epilogue.offset()-start);indices.add(index);
        }
        while(stream.size()%4!=0)stream.write(NOP);
        return new ArmCodes(stream.toByteArray(),List.copyOf(offsets),List.copyOf(indices),-1);
    }
    private static WindowsFragment armFragment(long start,long end,ArmCodes codes,int index,byte[] language,Limits limits,R8SymbolJson.Checkpoint check){
        long length=end-start;require(length>0&&length<=ARM64_MAX_FUNCTION&&length%4==0,"ARM64 fragment size outside full unwind domain");
        int words=codes.stream().length/4,scopes=codes.offsets().size();boolean packed=start!=0&&scopes==0,extension=scopes>31||words>31,hasHandler=language!=null;
        require(words>0&&words<=ARM64_MAX_WORDS&&scopes<=ARM64_MAX_SCOPES,"ARM64 full unwind stream or scope overflow");
        long languageSize=hasHandler?fragmentLanguageSize(language,start,length,check):0;
        long xdataSize=4L+(extension?4:0)+4L*scopes+4L*words+(hasHandler?4+languageSize:0);limits.reserve(xdataSize,8);
        long header=length/4|(hasHandler?1L<<20:0)|(packed?1L<<21:0);
        if(!extension)header|=(long)scopes<<22|(long)words<<27;
        ByteArrayOutputStream xdata=new ByteArrayOutputStream(Math.toIntExact(xdataSize));le(xdata,header,4);
        if(extension)le(xdata,scopes|(long)words<<16,4);
        for(int i=0;i<scopes;i++){
            long offset=codes.offsets().get(i);require(offset>=0&&offset<length&&offset%4==0,"ARM64 scope offset outside actual fragment");
            le(xdata,offset/4|(long)codes.indices().get(i)<<22,4);
        }
        xdata.writeBytes(codes.stream());List<WindowsField> fields=new ArrayList<>();
        if(hasHandler)handler(language,languageSize,xdata,fields,start,length,index);
        require(xdata.size()==xdataSize,"Actual ARM64 unwind byte extent differs from reserved geometry");
        List<WindowsField> pdata=List.of(new WindowsField(0,"FUNCTION_OFFSET",start,index),new WindowsField(4,"XDATA_FRAGMENT",0,index));
        return new WindowsFragment(start,length,xdata.toByteArray(),new byte[8],List.copyOf(fields),pdata);
    }
    private static byte[] armStep(Function fn,Step step,boolean restore){
        Event e=step.first();require(step.offset()%4==0&&step.length()==4L*step.instructions().size(),"ARM64 frame instruction geometry differs");
        ByteArrayOutputStream code=new ByteArrayOutputStream();
        switch(e.kind()){
            case ADJUST_SP,RESTORE_SP->{
                require(step.events().size()==1&&restore==(e.kind()==EventKind.RESTORE_SP),"Wrong ARM64 allocation direction/event");
                Instruction i=single(step);long amount=restore?e.spAfter()-e.spBefore():e.spBefore()-e.spAfter();
                if(restore&&e.cfaBefore().register().equals("x29")&&register(fn.target(),i,"rn","x29",64)){
                    long offset=-add(e.spAfter(),e.cfaBefore().offset());require(offset>=0&&offset%8==0&&offset/8<=255&&e.cfaAfter().equals(e.cfaBefore()),"Actual ARM64 stable-frame restoration offset is outside add_fp unwind domain");
                    require(i.opcodeId().equals(offset==0?"add.imm":"sub.imm")&&armImmediate(fn.target(),i,"sp","x29")==offset,"Actual ARM64 stable-frame SP restoration differs");
                    if(offset==0)code.write(0xe1);else{code.write(0xe2);code.write((int)(offset/8));}
                }else{
                    require(amount>0&&i.opcodeId().equals(restore?"add.imm":"sub.imm")&&armImmediate(fn.target(),i,"sp","sp")==amount,"Actual ARM64 SP adjustment differs");
                    armAlloc(code,amount);
                }
            }
            case STORE_SAVE,RESTORE_REG->{
                require(restore==(e.kind()==EventKind.RESTORE_REG),"Wrong ARM64 save/restore phase");
                byte[] op=armSave(fn,step,restore);int prep=step.instructions().size()-1;
                if(!restore)code.writeBytes(op);
                for(int i=0;i<prep;i++)code.write(NOP);
                if(restore)code.writeBytes(op);
            }
            case SET_FP->{
                require(!restore&&step.events().size()==1&&e.register().equals("x29")&&e.spBefore()==e.spAfter(),"Wrong ARM64 stable FP event");
                Slot slot=saveSlot(fn,e);long offset=savedOffset(fn,e,slot);Instruction i=one(step,"add.imm");
                require(armImmediate(fn.target(),i,"x29","sp")==offset&&e.cfaAfter().register().equals("x29")&&e.cfaAfter().offset()==-(e.spBefore()+offset),"Actual ARM64 FP setup differs from frame location");
                if(offset==0)code.write(0xe1);else{require(offset>0&&offset%8==0&&offset/8<=255,"ARM64 add_fp immediate outside unwind domain");code.write(0xe2);code.write((int)(offset/8));}
            }
            case PROBE->{
                require(!restore&&step.events().size()==1,"Wrong ARM64 probe event");armProbe(fn,step);
                for(int i=0;i<step.instructions().size();i++)code.write(NOP);
            }
            case NO_STATE_CHANGE->{require(step.events().size()==1&&e.spBefore()==e.spAfter()&&e.cfaBefore().equals(e.cfaAfter()),"ARM64 no-state change differs");one(step,"nop");code.write(NOP);}
            case RETURN->{require(restore&&step.events().size()==1&&e.spBefore()==0&&e.spAfter()==0&&e.cfaAfter().equals(fn.plan().entryCfa()),"ARM64 native return frame state differs");Instruction i=one(step,"ret");require(register(fn.target(),i,"rn","x30",64),"ARM64 return does not use actual LR");code.write(END);}
            default->throw invalid("Unexpected actual ARM64 frame event "+e.kind());
        }
        return code.toByteArray();
    }
    private static byte[] armSave(Function fn,Step step,boolean restore){
        Event first=step.first();Slot firstSlot=saveSlot(fn,first);long offset=savedOffset(fn,first,firstSlot);Instruction i=step.instructions().get(step.instructions().size()-1);
        require(offset>=0&&offset%8==0&&firstSlot.size()==8&&first.spBefore()==first.spAfter(),"ARM64 saved location outside adopted nonpreindex unwind encoding");
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();
        if(step.events().size()==2){
            Event second=step.events().get(1);Slot secondSlot=saveSlot(fn,second);Slot low=firstSlot.offset()<secondSlot.offset()?firstSlot:secondSlot,high=low==firstSlot?secondSlot:firstSlot;
            long lowOffset=savedOffset(fn,first,low);
            require(low.register().equals("x29")&&high.register().equals("x30")&&high.offset()==low.offset()+8&&lowOffset>=0&&lowOffset<=504&&lowOffset%8==0&&second.kind()==first.kind()&&second.spBefore()==first.spBefore()&&second.spAfter()==first.spAfter()&&secondSlot.size()==8,"Actual ARM64 paired saved register geometry differs");
            require(i.opcodeId().equals(restore?"ldp.x.offset":"stp.x.offset")&&register(fn.target(),i,"rt","x29",64)&&register(fn.target(),i,"rt2","x30",64),"Actual ARM64 FP/LR pair instruction differs");
            armAddress(fn,step,i,lowOffset,128);bytes.write(0x40|(int)(lowOffset/8));return bytes.toByteArray();
        }
        require(step.events().size()==1&&offset<=504,"Unadmitted ARM64 save/restore event multiplicity or offset");String reg=first.register();boolean vector=reg.matches("v(8|9|1[0-5])");
        require(vector||reg.matches("x(19|2[0-8])"),"Unadmitted ARM64 nonvolatile save register outside actual FP/LR pair");
        String opcode=(restore?"ldr.":"str.")+(vector?"d":"8")+".unsignedoff";
        require(i.opcodeId().equals(opcode)&&register(fn.target(),i,"rt",reg,64),"Actual ARM64 scalar save/restore register differs");armAddress(fn,step,i,offset,64);
        int x=Integer.parseInt(reg.substring(1))-(vector?8:19),op=vector?0xdc:0xd0,z=(int)(offset/8);
        bytes.write(op|(x>>2));bytes.write((x&3)<<6|z);return bytes.toByteArray();
    }
    private static void armAddress(Function fn,Step step,Instruction save,long offset,int width){
        // Address-only instructions do not change the frame; they must compute the exact slot before the actual memory effect.
        long base=0;String reg="sp";int last=step.instructions().size()-1;
        for(int j=0;j<last;j++){
            Instruction i=step.instructions().get(j);require(i.opcodeId().equals("add.imm")||i.opcodeId().equals("sub.imm"),"Non-address action hidden in ARM64 save event");
            long delta=armImmediate(fn.target(),i,"x16",reg);base=add(base,i.opcodeId().equals("sub.imm")?-delta:delta);reg="x16";
        }
        memory(fn.target(),save,"address",reg,offset-base,width);
    }
    private static void armProbe(Function fn,Step step){
        Event e=step.first();require(fn.plan().probe().kind()==R8AbiFramePlan.ProbeKind.NATIVE_HELPER&&e.probeEntryOffset()!=null&&e.spBefore()==e.spAfter()&&e.cfaBefore().equals(e.cfaAfter())&&step.instructions().size()==5,"Actual ARM64 helper probe boundary differs");
        long count=e.spBefore()-e.probeEntryOffset();require(count>0&&count%16==0,"Actual ARM64 probe size is not 16-byte units");
        long value=0;for(int j=0;j<4;j++){
            Instruction i=step.instructions().get(j);require(i.opcodeId().equals(j==0?"movz":"movk")&&register(fn.target(),i,"rd","x15",64)&&immediate(fn.target(),i,"sf")==1&&immediate(fn.target(),i,"hw")==j,"Actual ARM64 __chkstk size materialization differs");
            long part=immediate(fn.target(),i,"imm16");require(part>=0&&part<=65535,"ARM64 probe literal part exceeds imm16");value|=part<<(j*16);
        }
        Instruction call=step.instructions().get(4);require(value==count/16&&call.opcodeId().equals("bl")&&role(fn.target(),call,"pc_target") instanceof Symbol&&uses(call,"x15",64),"Actual ARM64 helper call/size contract differs");
    }
    private static long armImmediate(Target target,Instruction i,String dst,String src){
        require(register(target,i,"rd",dst,64)&&register(target,i,"rn",src,64)&&immediate(target,i,"sf")==1,"Actual ARM64 address/SP register differs");
        long immediate=immediate(target,i,"imm12"),shift=immediate(target,i,"sh");
        require(immediate>=0&&immediate<=4095&&(shift==0||shift==1),"Actual ARM64 adjustment immediate differs");return immediate<<(shift==0?0:12);
    }
    private static void armAlloc(ByteArrayOutputStream out,long bytes){
        require(bytes>0&&bytes%16==0,"ARM64 allocation is not whole 16-byte units");long n=bytes/16;
        if(n<=31)out.write((int)n);
        else if(n<=2047){out.write(0xc0|(int)(n>>8));out.write((int)n);}
        else {require(n<=0xffffff,"ARM64 allocation exceeds alloc_l domain");out.write(0xe0);out.write((int)(n>>16));out.write((int)(n>>8));out.write((int)n);}
    }
    private static long fragmentLanguageSize(byte[] language,long offset,long size,R8SymbolJson.Checkpoint check){
        long sites=u32(language,36),actions=u32(language,40),end=add(offset,size),selected=0;
        require(64L+32L*sites+24L*actions==language.length,"Actual validated language table extent differs");
        for(int j=0;j<sites;j++){
            check.check();int at=64+j*32;long from=u32(language,at),to=u32(language,at+4),landing=u32(language,at+8);
            if(to<=offset||from>=end)continue;
            require(from>=offset&&to<=end&&landing>=offset&&landing<end,"Actual native fragment splits handler site or landing");selected++;
        }
        return 64L+32L*selected+24L*actions;
    }
    private static void handler(byte[] language,long languageSize,ByteArrayOutputStream out,List<WindowsField> fields,long offset,long size,int fragment){
        require(out.size()%4==0,"Windows handler RVA has invalid xdata alignment");
        fields.add(new WindowsField(out.size(),"HANDLER",0,fragment));le(out,0,4);
        byte[] fragmentBytes=R8FrameMetadata.fragmentLanguage(language,offset,size);require(fragmentBytes.length==languageSize,"Actual handler fragment bytes differ from reservation");
        out.writeBytes(fragmentBytes);
    }
    private static Slot saveSlot(Function fn,Event event){
        require(event.slotId()!=null&&event.register()!=null,"Actual frame event lacks saved register/slot");
        Slot slot=fn.plan().slot(event.slotId());
        require(slot.kind()==R8AbiFramePlan.SlotKind.SAVED_REGISTER&&event.register().equals(slot.register())&&slot.base().equals("FRAME_SP"),"Physical frame event does not address its actual preserved slot");
        return slot;
    }
    private static long savedOffset(Function fn,Event event,Slot slot){return Math.subtractExact(Math.subtractExact(slot.offset(),fn.plan().nativeBytes()),event.spBefore());}
    private static Instruction single(Step step){require(step.instructions().size()==1,"Actual frame event must be one instruction");return step.instructions().get(0);}
    private static Instruction one(Step step,String opcode){Instruction i=single(step);require(i.opcodeId().equals(opcode),"Actual frame event opcode differs: "+i.opcodeId());return i;}
    private static Operand role(Target target,Instruction i,String role){Operand value=R8MirForms.roles(target,i).get(role);require(value!=null,"Actual physical frame instruction lacks role "+role);return value;}
    private static boolean register(Target target,Instruction i,String role,String name,int width){Operand value=role(target,i,role);return value instanceof Reg r&&physical(r.register(),name,width);}
    private static boolean physical(Register r,String name,int width){return r!=null&&r.physical()&&r.name().equals(name)&&r.widthBits()==width;}
    private static boolean uses(Instruction i,String name,int width){return i.uses().stream().anyMatch(r->physical(r,name,width));}
    private static long immediate(Target target,Instruction i,String role){Operand value=role(target,i,role);require(value instanceof Imm,"Actual frame operand is not immediate");return ((Imm)value).value().longValueExact();}
    private static void memory(Target target,Instruction i,String role,String base,long displacement,int width){
        Operand value=role(target,i,role);require(value instanceof Mem,"Actual frame operand is not memory");Mem m=(Mem)value;
        require(physical(m.base(),base,64)&&m.index()==null&&m.scale()==1&&m.displacement().longValueExact()==displacement&&m.widthBits()==width&&m.addressSpace().equals("STACK")&&Set.of("BASE_ONLY","DISPLACEMENT").contains(m.mode()),"Actual frame memory location differs");
    }
    private static long u32(byte[] bytes,int offset){require(offset>=0&&offset<=bytes.length-4,"Handler field outside actual table");long n=0;for(int j=0;j<4;j++)n|=(long)(bytes[offset+j]&255)<<(8*j);return n;}
    private static void le(ByteArrayOutputStream out,long n,int width){require(width>0&&width<=4&&n>=0&&n<(1L<<(width*8)),"Windows unwind native field overflows");for(int j=0;j<width;j++)out.write((int)(n>>>(8*j)));}
    private static long add(long left,long right){try{return Math.addExact(left,right);}catch(ArithmeticException e){throw invalid("Windows native frame extent overflows");}}
    private static void require(boolean yes,String detail){if(!yes)throw invalid(detail);}
    private static AicException invalid(String message){return R8ObjectModel.invalid(message);}
    private static AicException blocked(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
