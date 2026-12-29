package aic;

import aic.R8Product.Target;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Independent native metadata decoder over parsed COFF sections, symbols and relocations. */
final class R8CoffNativeMetadata {
    private static final long COMDAT=0x1000,DATA=0xc0000040L,RODATA=0x40000040L,CODE=0x60000020L;
    private static final Set<Integer> X64_NONVOL=Set.of(3,5,6,7,12,13,14,15);
    private static final byte[] LANGUAGE_MAGIC={'A','I','C','N','E','H','1',0};
    record Section(int index,String name,long size,long alignment,long flags,int selection,int association,byte[] raw){}
    record Symbol(int index,String name,long value,int section,int type,int storage,String auxKind,long functionSize){}
    record Reloc(long offset,int symbolIndex,int code,BigInteger encoded){}
    private record Coordinate(int section,long offset){}
    private record Runtime(Section pdata,long pdataOffset,Symbol begin,Symbol end,Section code,Symbol xdata){}
    private record Language(long whole,long offset,long length,long id,long ordinal,byte[] actions){}
    private record Scope(long start,long end){}
    private record Effect(String kind,int register,long value){}
    private record ArmOp(String kind,int register,long value,int bytes){}
    private record ArmSequence(List<ArmOp> ops,int start,int end,int chain,int chainOps){}
    private record Chain(Symbol begin,Symbol end,Symbol xdata){}
    private record Unwind(Runtime runtime,long length,int frameReg,int frameOffset,long stack,
                          List<Effect> effects,byte[] prologue,int chainOffset,boolean secondary,Language language,Chain chain){}
    private R8CoffNativeMetadata(){}

    static boolean observes(String name){return sectionName(name,".text")||sectionName(name,".pdata")||sectionName(name,".xdata")||name.startsWith(".tls$AIC")||name.startsWith(".CRT$");}
    static void validate(Target target,List<Section> sections,Map<Integer,Symbol> symbols,Map<Integer,List<Reloc>> relocations,R8SymbolJson.Checkpoint check){
        Decoder d=new Decoder(target,sections,symbols,relocations,check);d.read();
    }
    private static final class Decoder {
        final Target target;final Map<Integer,Section> sections=new LinkedHashMap<>();final Map<Integer,Symbol> symbols;
        final Map<Integer,List<Reloc>> allRelocs;final Map<Integer,Map<Long,Reloc>> pending=new LinkedHashMap<>();
        final Map<Integer,List<Symbol>> sectionSymbols=new HashMap<>();
        final R8SymbolJson.Checkpoint check;final int rva;
        Decoder(Target target,List<Section> sections,Map<Integer,Symbol> symbols,Map<Integer,List<Reloc>> relocs,R8SymbolJson.Checkpoint check){
            this.target=target;this.symbols=symbols;this.allRelocs=relocs;this.check=check;rva=target==Target.T_WX?3:2;
            for(Symbol symbol:symbols.values())if(symbol.section()>0)sectionSymbols.computeIfAbsent(symbol.section(),unused->new ArrayList<>()).add(symbol);
            for(Section section:sections){check.check();this.sections.put(section.index(),section);
                if(sectionName(section.name(),".pdata")||sectionName(section.name(),".xdata")||section.name().startsWith(".CRT$")){
                    Map<Long,Reloc> fields=new LinkedHashMap<>();for(Reloc relocation:relocs.getOrDefault(section.index(),List.of()))require(fields.putIfAbsent(relocation.offset(),relocation)==null,"Multiple native metadata relocations at one field");
                    pending.put(section.index(),fields);
                }
            }
        }
        void read(){
            List<Runtime> runtime=new ArrayList<>();Map<Coordinate,Runtime> nativeRecords=new LinkedHashMap<>();
            Set<Integer> xdataSections=new HashSet<>();for(Section section:sections.values()){
                check.check();if(sectionName(section.name(),".pdata"))readPdata(section,runtime,nativeRecords);
                else if(sectionName(section.name(),".xdata")){materialized(section,4);xdataSections.add(section.index());}
                else if(section.name().startsWith(".tls$AIC"))readTls(section);
                else if(section.name().startsWith(".CRT$"))readCrt(section);
            }
            Map<Integer,List<Runtime>> byXdata=new LinkedHashMap<>();for(Runtime item:runtime)byXdata.computeIfAbsent(item.xdata().section(),unused->new ArrayList<>()).add(item);
            require(xdataSections.equals(byXdata.keySet()),"Native unwind section lacks a matching runtime function table");
            List<Unwind> records=new ArrayList<>();for(var item:byXdata.entrySet()){
                check.check();Section section=sections.get(item.getKey());List<Runtime> ranges=item.getValue();ranges.sort(Comparator.comparingLong(row->row.xdata().value()));
                long start=0;for(int i=0;i<ranges.size();i++){
                    check.check();Runtime row=ranges.get(i);long end=i+1<ranges.size()?ranges.get(i+1).xdata().value():section.size();
                    require(row.xdata().value()==start&&end>start&&end<=section.size()&&end%4==0,"Native xdata records overlap, have gaps, or escape actual section");
                    Slice data=new Slice(section.raw(),start,end-start);
                    records.add(target==Target.T_WX?x64(row,section,data):arm64(row,section,data));start=end;
                }
            }
            for(Map<Long,Reloc> fields:pending.values())require(fields.isEmpty(),"Unaccounted relocation in native Windows metadata");
            records.sort(Comparator.comparingInt((Unwind u)->u.runtime().code().index()).thenComparingLong(u->u.runtime().begin().value()));
            validateFamilies(records);
        }
        void readPdata(Section section,List<Runtime> output,Map<Coordinate,Runtime> records){
            materialized(section,4);int stride=target==Target.T_WX?12:8;require(section.size()>0&&section.size()%stride==0,"Actual pdata entry extent differs");
            Map<Integer,Long> previous=new HashMap<>();
            for(long p=0;p<section.size();p+=stride){
                check.check();Symbol begin=pointer(section,p,rva),end=target==Target.T_WX?pointer(section,p+4,rva):null,xdata=pointer(section,p+stride-4,rva);
                Section code=definedCode(begin,false,false);if(target==Target.T_WX)require(begin.type()==0x20||begin.type()==0,"x64 runtime function begin is not actual code symbol");
                require(begin.value()<code.size()&&(target==Target.T_WX||begin.value()%4==0),"Runtime function begin lies outside code or is unaligned");
                if(end!=null)require(definedCode(end,false,true)==code&&end.value()>begin.value(),"x64 runtime function end is not in the same actual code section");
                Section unwind=sections.get(xdata.section());
                require(xdata.type()==0&&xdata.storage()==3&&!xdata.auxKind().equals("SECTION")&&unwind!=null&&sectionName(unwind.name(),".xdata")&&xdata.value()%4==0&&xdata.value()<unwind.size(),"Runtime function xdata target is not exact local unwind symbol");
                requireAssociation(section,code);requireAssociation(unwind,code);
                Long prior=previous.put(code.index(),begin.value());require(prior==null||begin.value()>prior,"Runtime function records not ordered by actual code coordinate");
                Runtime row=new Runtime(section,p,begin,end,code,xdata);require(records.putIfAbsent(new Coordinate(unwind.index(),xdata.value()),row)==null,"Native runtime entries share unadmitted xdata record");output.add(row);
            }
        }
        private void requireAssociation(Section metadata,Section code){
            if((code.flags()&COMDAT)!=0)require(metadata.selection()==5&&metadata.association()==code.index(),"Native unwind contribution lacks actual function COMDAT parent");
            else require(metadata.selection()==0,"Native unwind contribution has unrelated COMDAT group");
        }
        private Section definedCode(Symbol symbol,boolean function,boolean allowEnd){
            Section section=sections.get(symbol.section());require(section!=null&&sectionName(section.name(),".text")&&section.raw()!=null&&symbol.value()>=0&&symbol.value()<=section.size()&&(allowEnd||symbol.value()<section.size())&&!symbol.auxKind().equals("SECTION")&&(!function||symbol.type()==0x20),"Native metadata pointer does not target actual executable code");return section;
        }
        private Symbol pointer(Section section,long offset,int code){
            Map<Long,Reloc> fields=pending.get(section.index());Reloc reloc=fields==null?null:fields.remove(offset);
            require(reloc!=null&&reloc.code()==code&&reloc.encoded().signum()==0,"Missing exact native metadata pointer relocation or nonzero implicit field");
            Symbol symbol=symbols.get(reloc.symbolIndex());require(symbol!=null,"Native metadata pointer does not reference an actual primary symbol");return symbol;
        }
        private void readTls(Section section){
            require(section.raw()!=null&&section.raw().length==section.size()&&section.alignment()>=1&&(section.flags()&~(0x00f00000L|COMDAT|0x01000000L))==DATA,"Native TLS template lacks actual initialized bytes or permissions");
            for(Reloc reloc:allRelocs.getOrDefault(section.index(),List.of())){
                check.check();require(symbols.containsKey(reloc.symbolIndex()),"TLS initialized template has an invalid native pointer reference");
            }
            for(Symbol symbol:sectionSymbols.getOrDefault(section.index(),List.of())){
                check.check();require(symbol.value()<=section.size()&&symbol.type()==0&&!symbol.name().equals("_tls_used")&&!symbol.name().equals("__tls_index"),"TLS contribution claims unrelated CRT directory/index or executable symbol");
            }
        }
        private void readCrt(Section section){
            materialized(section,8);require(section.size()%8==0&&section.name().startsWith(".CRT$X")&&section.name().length()>6,"Unregistered native initializer/termination contribution geometry");
            int address64=target==Target.T_WX?1:14;for(long p=0;p<section.size();p+=8){
                check.check();Symbol callback=pointer(section,p,address64);
                require(callback.type()==0x20,"Native initializer does not reference a function primary");
                if(callback.section()>0)definedCode(callback,true,false);
                else require(callback.section()==0&&callback.value()==0&&callback.storage()==2,"Native initializer has invalid imported callback type");
            }
        }
        private void materialized(Section section,long alignment){
            require(section.raw()!=null&&section.raw().length==section.size()&&section.alignment()>=alignment&&(section.flags()&~(0x00f00000L|COMDAT|0x01000000L))==RODATA,"Native metadata materialization, alignment or permissions differ");
        }
        private Language language(Runtime row,Section section,Slice data,int offset,long fragmentSize,List<Scope> epilogues,long prologueBytes){
            require(offset%4==0&&offset<=data.length()-4,"Native handler RVA alignment or extent differs");
            Symbol handler=pointer(section,data.base()+offset,rva);definedCode(handler,true,false);
            return readLanguage(data,offset+4,fragmentSize,epilogues,prologueBytes,target==Target.T_WA,check);
        }
        private Unwind x64(Runtime row,Section section,Slice data){
            require(data.length()>=4,"Truncated x64 UNWIND_INFO");int info=data.u8(0),flags=info>>>3,prologue=data.u8(1),count=data.u8(2),fp=data.u8(3),frameReg=fp&15,frameOffset=fp>>>4;
            long length=row.end().value()-row.begin().value();
            require((info&7)==1&&Set.of(0,3,4).contains(flags)&&prologue<=length&&(frameReg==0?frameOffset==0:X64_NONVOL.contains(frameReg)),"x64 unwind header version, flags, prologue or frame register differs");
            int slotEnd=4+2*count,padded=slotEnd+2*(count&1);require(padded<=data.length(),"Truncated x64 unwind code slots");
            Map<Integer,Effect> effects=new LinkedHashMap<>();Set<Integer> savedGpr=new HashSet<>(),savedXmm=new HashSet<>();int previous=prologue+1,fpCount=0;long stack=0;
            for(int p=4;p<slotEnd;){
                check.check();int pc=data.u8(p),opinfo=data.u8(p+1),op=opinfo&15,reg=opinfo>>>4;p+=2;
                require(pc>0&&pc<previous&&pc<=prologue,"x64 unwind CodeOffset is not a descending actual prologue coordinate");previous=pc;Effect effect;
                switch(op){
                    case 0->{require(X64_NONVOL.contains(reg)&&savedGpr.add(reg),"Invalid or duplicate x64 PUSH_NONVOL");effect=new Effect("PUSH",reg,8);stack=add(stack,8);}
                    case 1->{require(reg==0||reg==1,"Invalid x64 ALLOC_LARGE OpInfo");int bytes=reg==0?2:4;require(p<=slotEnd-bytes,"Truncated x64 ALLOC_LARGE operand");long n=data.u(p,bytes)*(reg==0?8:1);p+=bytes;
                        require(n>128&&n%8==0&&(reg==0?n/8<=65535:n/8>65535),"Noncanonical x64 ALLOC_LARGE extent");effect=new Effect("ALLOC",0,n);stack=add(stack,n);}
                    case 2->{long n=8L+8L*reg;effect=new Effect("ALLOC",0,n);stack=add(stack,n);}
                    case 3->{require(reg==0&&frameReg!=0&&++fpCount==1,"x64 SET_FPREG lacks actual unique frame register");effect=new Effect("FP",frameReg,frameOffset*16L);}
                    case 4,5,8,9->{boolean xmm=op>=8,far=op==5||op==9;int bytes=far?4:2,scale=xmm?16:8;require(p<=slotEnd-bytes,"Truncated x64 save operand");
                        long offset=data.u(p,bytes)*(far?1:scale);p+=bytes;
                        require(offset%scale==0&&(!far||offset/scale>65535)&&(xmm?reg>=6&&reg<=15&&savedXmm.add(reg):X64_NONVOL.contains(reg)&&savedGpr.add(reg)),"Invalid x64 saved register, offset or repeated save");
                        effect=new Effect(xmm?"XMM":"GPR",reg,offset);}
                    default->throw invalid("Unadmitted x64 UWOP native operation "+op);
                }
                if(flags==4)require(effect.kind().equals("GPR"),"Chained x64 secondary unwind may only add actual nonvolatile saves");effects.put(pc,effect);
            }
            if((count&1)!=0)require(data.u(slotEnd,2)==0,"Nonzero x64 unwind slot padding");
            require(flags==4?fpCount==0:(frameReg==0?fpCount==0:fpCount==1),"x64 frame-pointer header has no matching native code");
            if(flags!=4&&frameReg!=0)require(savedGpr.contains(frameReg)&&frameOffset*16L<=stack,"x64 actual frame register is not preserved or exceeds fixed allocation");
            if(flags!=4)for(Effect effect:effects.values())if(effect.kind().equals("GPR")||effect.kind().equals("XMM"))require(effect.value()<=stack-(effect.kind().equals("XMM")?16:8),"x64 saved register escapes fixed stack frame");
            x64Prologue(row,prologue,effects,stack);
            Language language=null;Chain chain=null;
            if(flags==3)language=language(row,section,data,padded,length,List.of(),prologue);
            else if(flags==4){
                require(data.length()==padded+12,"x64 chained runtime function exact trailing extent differs");
                chain=new Chain(pointer(section,data.base()+padded,rva),pointer(section,data.base()+padded+4,rva),pointer(section,data.base()+padded+8,rva));
            }else require(data.length()==padded,"Unreferenced trailing x64 unwind data");
            return new Unwind(row,length,frameReg,frameOffset,stack,List.copyOf(effects.values()),null,-1,flags==4,language,chain);
        }
        /** Decode the actual selected physical x64 prologue encodings independently of MIR and writer. */
        private void x64Prologue(Runtime row,int prologue,Map<Integer,Effect> expected,long fixedStack){
            Slice code=new Slice(row.code().raw(),row.begin().value(),prologue);int pc=0,probeStage=0;long probeSize=0,allocated=0;
            Map<Integer,Effect> remaining=new HashMap<>(expected);
            while(pc<prologue){
                check.check();int start=pc;boolean f3=code.u8(pc)==0xf3;if(f3)pc++;
                int rex=0;if((code.u8(pc)&0xf0)==0x40)rex=code.u8(pc++);
                int opcode=code.u8(pc++);Effect effect=null;
                if(!f3&&(opcode&0xf8)==0x50&&(rex==0||rex==0x41)){
                    int reg=(opcode&7)|((rex&1)<<3);effect=new Effect("PUSH",reg,8);
                }else if(!f3&&rex==0x48&&opcode==0xb8){
                    require(probeStage==0,"Unexpected repeated x64 probe literal");probeSize=code.u(pc,8);pc+=8;
                    require(probeSize>0,"Invalid x64 actual stack probe size");probeStage=1;
                }else if(!f3&&rex==0&&opcode==0xe8){
                    require(probeStage==1,"x64 prologue CALL lacks actual probe literal");
                    probeTarget(row.code(),row.begin().value()+pc,target==Target.T_WX?4:3);pc+=4;probeStage=2;
                }else if(!f3&&rex==0x48&&(opcode==0x81||opcode==0x83)&&code.u8(pc)==0xec){
                    pc++;long n=opcode==0x83?code.u8(pc):code.u(pc,4);pc+=opcode==0x83?1:4;
                    require(probeStage==0&&n>0&&(opcode==0x83?n<=127:n<=Integer.MAX_VALUE),"Invalid x64 fixed SP subtraction");effect=new Effect("ALLOC",0,n);
                }else if(!f3&&rex==0x48&&opcode==0x29&&code.u8(pc)==0xc4){
                    pc++;require(probeStage==2,"x64 register SP subtraction lacks matching native probe");effect=new Effect("ALLOC",0,probeSize);probeStage=0;
                }else if(!f3&&(rex&0xfa)==0x48&&opcode==0x89&&(code.u8(pc)&0xc0)==0xc0){
                    int modrm=code.u8(pc++),src=((modrm>>>3)&7)|((rex&4)<<1),dst=(modrm&7)|((rex&1)<<3);
                    require(src==4&&X64_NONVOL.contains(dst),"Unexpected register move in x64 prologue");effect=new Effect("FP",dst,0);
                }else if(!f3&&(rex&0xfa)==0x48&&(opcode==0x89||opcode==0x8d)){
                    int modrm=code.u8(pc++),reg=((modrm>>>3)&7)|((rex&4)<<1);Memory mem=x64StackMemory(code,pc,modrm,rex);pc=mem.end();
                    effect=new Effect(opcode==0x8d?"FP":"GPR",reg,mem.offset());
                }else if(f3&&(rex==0||rex==0x44)&&opcode==0x0f&&code.u8(pc++)==0x7f){
                    int modrm=code.u8(pc++),reg=((modrm>>>3)&7)|((rex&4)<<1);Memory mem=x64StackMemory(code,pc,modrm,rex);pc=mem.end();effect=new Effect("XMM",reg,mem.offset());
                }else require(!f3&&rex==0&&opcode==0x90,"Unadmitted actual x64 prologue instruction at "+start);
                require(pc>start&&pc<=prologue,"Actual x64 prologue instruction escapes SizeOfProlog");
                require(java.util.Objects.equals(remaining.remove(pc),effect),"x64 physical instruction end/effect differs from native unwind slot");
                if(effect!=null){
                    if(effect.kind().equals("ALLOC")||effect.kind().equals("PUSH"))allocated=add(allocated,effect.value());
                    else require(allocated==fixedStack,"x64 saved register of frame-anchor operation does not use complete fixed SP");
                }
            }
            require(pc==prologue&&remaining.isEmpty()&&probeStage==0&&allocated==fixedStack,"Actual x64 prologue population, allocation or probe state differs");
        }
        private record Memory(int end,long offset){}
        private Memory x64StackMemory(Slice code,int pc,int modrm,int rex){
            int mod=modrm>>>6;require(mod<3&&(modrm&7)==4&&(rex&3)==0&&code.u8(pc++)==0x24,"x64 unwind save/frame pointer is not exact RSP displacement");
            long displacement=0;if(mod==1)displacement=(byte)code.u8(pc++);else if(mod==2){displacement=(int)code.u(pc,4);pc+=4;}
            require(displacement>=0,"x64 unwind save has negative stack displacement");return new Memory(pc,displacement);
        }
        private void probeTarget(Section section,long offset,int code){
            Reloc selected=null;for(Reloc relocation:allRelocs.getOrDefault(section.index(),List.of()))if(relocation.offset()==offset&&relocation.code()==code){
                require(selected==null,"Duplicate native stack probe relocation");selected=relocation;
            }
            require(selected!=null&&selected.encoded().signum()==0,"Actual stack probe does not have exact helper relocation");
            Symbol helper=symbols.get(selected.symbolIndex());require(helper!=null&&helper.name().equals("__chkstk")&&helper.type()==0x20,"Actual stack probe targets a different native function");
        }
        private Unwind arm64(Runtime row,Section section,Slice data){
            require(data.length()>=4,"Truncated ARM64 full xdata header");long header=data.u(0,4),length=(header&0x3ffff)*4;
            boolean hasHandler=(header&(1<<20))!=0,packed=(header&(1<<21))!=0;int scopes=(int)(header>>>22&31),words=(int)(header>>>27&31),position=4;
            require(length>0&&row.begin().value()<=row.code().size()-length&&(header>>>18&3)==0,"Invalid ARM64 full xdata FunctionLength or Version");
            if(scopes==0&&words==0){
                long ext=data.u(position,4);position+=4;scopes=(int)(ext&65535);words=(int)(ext>>>16&255);
                require((ext>>>24)==0&&(scopes>31||words>31),"Noncanonical ARM64 extended scope/code count");
            }
            require(words>0&&words<=255,"ARM64 unwind stream has invalid word population");
            int explicit=packed?0:scopes;require(explicit<=(data.length()-position)/4,"Truncated ARM64 epilogue scope array");
            List<Long> epilogueOffsets=new ArrayList<>();List<Integer> epilogueIndices=new ArrayList<>();
            long previous=-1;for(int i=0;i<explicit;i++){
                check.check();long scope=data.u(position,4);position+=4;long offset=(scope&0x3ffff)*4;int index=(int)(scope>>>22);
                require((scope&0x003c0000)==0&&offset>previous&&offset<length&&index<words*4,"Invalid ARM64 epilogue scope offset, reserved bits, or code index");previous=offset;
                epilogueOffsets.add(offset);epilogueIndices.add(index);
            }
            require(position<=data.length()-words*4,"Truncated ARM64 unwind code stream");
            byte[] stream=data.copy(position,words*4);position+=words*4;int[] owners=new int[stream.length];Arrays.fill(owners,-1);
            ArmSequence prologue=armSequence(stream,0,owners,true);
            boolean secondary=prologue.chain()>=0;require(!packed||secondary&&scopes==0&&prologue.chain()==0,"ARM64 packed epilogue is admitted only for exact body-only secondary fragment");
            require(!secondary||row.begin().type()==0,"ARM64 secondary phantom prologue targets a real local fragment symbol");
            require(secondary||row.begin().type()==0x20,"ARM64 primary frame does not start at actual function primary");
            List<ArmOp> actualPrologue=secondary?prologue.ops().subList(0,prologue.chainOps()):prologue.ops();
            List<Effect> secondarySaves=new ArrayList<>();long stack=0;
            for(ArmOp op:actualPrologue){
                check.check();if(op.kind().equals("ALLOC"))stack=add(stack,op.value());
                if(secondary){
                    require(Set.of("GPR","GPR_PAIR","FP","FP_PAIR","FPLR","NOP").contains(op.kind()),"ARM64 secondary shrink-wrap prologue may not change fixed SP or FP");
                    if(!op.kind().equals("NOP"))secondarySaves.add(new Effect(op.kind(),op.register(),op.value()));
                }
            }
            long prologueBytes=4L*actualPrologue.size();require(prologueBytes<=length,"ARM64 prologue exceeds native function fragment");
            armPhysical(row,0,actualPrologue,false);
            ArmState state=armState(prologue.ops());
            List<Scope> epilogues=new ArrayList<>();long last=prologueBytes;
            for(int i=0;i<explicit;i++){
                check.check();long start=epilogueOffsets.get(i);ArmSequence epilogue=armSequence(stream,epilogueIndices.get(i),owners,false);
                require(epilogue.chain()<0,"ARM64 explicit epilogue carries invalid END_C");long end=add(start,4L*(epilogue.ops().size()+1));
                require(start>=last&&end<=length,"ARM64 physical epilogue overlaps frame interval or escapes function fragment");last=end;
                armPhysical(row,start,epilogue.ops(),true);armRestore(state,epilogue.ops());epilogues.add(new Scope(start,end));
            }
            int usedEnd=0;for(int i=0;i<owners.length;i++)if(owners[i]>=0)usedEnd=i+1;
            require(owners.length-usedEnd<=3,"ARM64 unwind stream has unreferenced trailing code words");
            for(int i=0;i<owners.length;i++)require(i<usedEnd?owners[i]>=0:(stream[i]&255)==0xe3,"ARM64 unwind stream has unreferenced interior bytes or non-NOP padding");
            Language language=hasHandler?language(row,section,data,position,length,epilogues,prologueBytes):null;
            if(!hasHandler)require(position==data.length(),"Unreferenced trailing ARM64 xdata");
            byte[] nativePrologue=Arrays.copyOfRange(stream,0,prologue.end());
            return new Unwind(row,length,0,0,stack,List.copyOf(secondarySaves),nativePrologue,prologue.chain(),secondary,language,null);
        }
        /** Parse all physical unwind op bytes, retaining exact boundaries for permitted suffix sharing. */
        private ArmSequence armSequence(byte[] stream,int start,int[] owners,boolean prologue){
            require(start>=0&&start<stream.length,"ARM64 code index outside actual unwind stream");
            List<ArmOp> ops=new ArrayList<>();int p=start,chain=-1,chainOps=-1;
            while(p<stream.length){
                check.check();int at=p,opcode=stream[p++]&255;ArmOp op=null;
                if(opcode==0xe4){mark(owners,at,p);return new ArmSequence(List.copyOf(ops),start,p,chain,chainOps);}
                if(opcode==0xe5){require(prologue&&chain<0,"Invalid ARM64 END_C sequence");chain=at;chainOps=ops.size();mark(owners,at,p);continue;}
                if(opcode>=1&&opcode<=0x1f)op=new ArmOp("ALLOC",0,16L*opcode,1);
                else if(opcode>=0x40&&opcode<=0x7f)op=new ArmOp("FPLR",29,8L*(opcode&63),1);
                else if(opcode>=0xc0&&opcode<=0xc7){
                    require(p<stream.length,"Truncated ARM64 alloc_m");int n=(opcode&7)<<8|(stream[p++]&255);require(n>31,"Noncanonical ARM64 alloc_m");op=new ArmOp("ALLOC",0,16L*n,2);
                }else if(opcode>=0xc8&&opcode<=0xcb||opcode>=0xd0&&opcode<=0xd3||opcode>=0xd8&&opcode<=0xd9||opcode>=0xdc&&opcode<=0xdd){
                    require(p<stream.length,"Truncated ARM64 saved register code");int b=stream[p++]&255,x=(opcode&3)*4+(b>>>6),z=b&63;
                    String kind=opcode<0xd0?"GPR_PAIR":opcode<0xd8?"GPR":opcode<0xdc?"FP_PAIR":"FP";
                    boolean floating=kind.startsWith("FP");require(x<=(floating?(kind.endsWith("PAIR")?6:7):(kind.endsWith("PAIR")?8:11)),"ARM64 unwind saved register number outside native range");
                    op=new ArmOp(kind,(floating?8:19)+x,8L*z,2);
                }else if(opcode==0xe0){
                    require(p<=stream.length-3,"Truncated ARM64 alloc_l");int n=(stream[p]&255)<<16|(stream[p+1]&255)<<8|(stream[p+2]&255);p+=3;require(n>2047,"Noncanonical ARM64 alloc_l");op=new ArmOp("ALLOC",0,16L*n,4);
                }else if(opcode==0xe1)op=new ArmOp("SET_FP",29,0,1);
                else if(opcode==0xe2){require(p<stream.length,"Truncated ARM64 add_fp");int z=stream[p++]&255;require(z>0,"Noncanonical ARM64 add_fp");op=new ArmOp("SET_FP",29,8L*z,2);}
                else if(opcode==0xe3)op=new ArmOp("NOP",0,0,1);
                else throw invalid("Unadmitted ARM64 full xdata opcode "+opcode);
                mark(owners,at,p);ops.add(op);
            }
            throw invalid("Unterminated ARM64 unwind sequence");
        }
        private void mark(int[] owners,int start,int end){
            for(int i=start;i<end;i++){require(owners[i]<0||owners[i]==start,"ARM64 epilogue code index enters another opcode operand");owners[i]=start;}
        }
        private void armPhysical(Runtime row,long relative,List<ArmOp> instructions,boolean epilogue){
            long extent=4L*(instructions.size()+(epilogue?1:0));require(relative>=0&&relative<=row.code().size()-row.begin().value()-extent,"ARM64 unwind code operations escape actual code");
            Slice code=new Slice(row.code().raw(),row.begin().value()+relative,extent);
            long probeSize=0,probeAllocation=0;int probePart=0;boolean probeCall=false,linkSaved=false;
            for(int j=0;j<instructions.size();j++){
                check.check();ArmOp op=instructions.get(epilogue?j:instructions.size()-1-j);long word=code.u(4*j,4);
                switch(op.kind()){
                    case "ALLOC"->{
                        require(armImmediate(word,!epilogue,31,31)==op.value(),"ARM64 SP change differs from actual alloc unwind operation");
                        if(probeCall)probeAllocation=add(probeAllocation,op.value());
                    }
                    case "FPLR"->{armPair(word,epilogue,false,29,30,op.value());if(!epilogue)linkSaved=true;}
                    case "GPR_PAIR"->armPair(word,epilogue,false,op.register(),op.register()+1,op.value());
                    case "FP_PAIR"->armPair(word,epilogue,true,op.register(),op.register()+1,op.value());
                    case "GPR"->{armScalar(word,epilogue,false,op.register(),op.value());if(!epilogue&&op.register()==30)linkSaved=true;}
                    case "FP"->armScalar(word,epilogue,true,op.register(),op.value());
                    case "SET_FP"->require(armImmediate(word,epilogue&&op.value()!=0,epilogue?31:29,epilogue?29:31)==op.value(),"ARM64 actual frame-anchor setup/restore differs");
                    case "NOP"->{
                        if(word==0xd503201fL)require(probePart==0||probeCall,"Native probe literal materialization is interrupted");
                        else{
                            require(!epilogue,"ARM64 epilogue unwind NOP does not cover actual NOP");
                            if((word&0xff800000L)==(probePart==0?0xd2800000L:0xf2800000L)&&probePart<4&&(word&31)==15&&(word>>>21&3)==probePart){
                                require(!probeCall,"Repeated ARM64 native probe materialization");probeSize|=(word>>>5&65535)<<(16*probePart++);
                            }else{
                                require(probePart==4&&!probeCall&&probeSize>0&&linkSaved&&(word&0xfc000000L)==0x94000000L,"Unexpected actual ARM64 no-frame-effect prologue instruction or unsaved LR at stack probe");
                                probeTarget(row.code(),row.begin().value()+relative+4L*j,3);probeCall=true;
                            }
                        }
                    }
                    default->throw invalid("Unrecognized decoded ARM64 frame operation");
                }
            }
            if(epilogue)require(code.u(4*instructions.size(),4)==0xd65f03c0L,"ARM64 explicit unwind epilogue does not end at RET LR");
            require(probePart==0||probeCall&&probeSize<=Long.MAX_VALUE/16&&probeAllocation==probeSize*16,"ARM64 actual probe/allocation extent differs");
        }
        private long armImmediate(long word,boolean subtract,int rd,int rn){
            require((word&0xff800000L)==(subtract?0xd1000000L:0x91000000L)&&(word&31)==rd&&(word>>>5&31)==rn,"ARM64 actual SP/FP instruction form differs");
            return (word>>>10&4095)<<((word>>>22&1)==0?0:12);
        }
        private void armPair(long word,boolean load,boolean floating,int rt,int rt2,long offset){
            long base=floating?(load?0x6d400000L:0x6d000000L):(load?0xa9400000L:0xa9000000L);
            int imm=(int)(word>>>15&127);if((imm&64)!=0)imm-=128;
            require((word&0xffc00000L)==base&&(word&31)==rt&&(word>>>10&31)==rt2&&(word>>>5&31)==31&&8L*imm==offset,"ARM64 actual saved register pair differs from unwind code");
        }
        private void armScalar(long word,boolean load,boolean floating,int register,long offset){
            long base=floating?(load?0xfd400000L:0xfd000000L):(load?0xf9400000L:0xf9000000L);
            require((word&0xffc00000L)==base&&(word&31)==register&&(word>>>5&31)==31&&8L*(word>>>10&4095)==offset,"ARM64 actual saved register/stack offset differs from unwind code");
        }
        private static final class ArmState {
            long sp;Long fp;final Map<Integer,Long> saves=new HashMap<>();
            ArmState copy(){ArmState result=new ArmState();result.sp=sp;result.fp=fp;result.saves.putAll(saves);return result;}
            void save(int reg,long offset){
                long address=add(sp,offset);require(address>=sp&&address<=-8&&!saves.containsValue(address)&&saves.putIfAbsent(reg,address)==null,"ARM64 unwind register save lies outside fixed allocation or is duplicated");
            }
            void restore(int reg,long offset){
                Long actual=saves.remove(reg);require(actual!=null&&actual==add(sp,offset)&&actual>=sp,"ARM64 epilogue does not restore actual saved register location");if(reg==29)fp=null;
            }
            void raise(long next){
                require(next>=sp&&next<=0,"ARM64 epilogue SP restoration escapes entry frame");
                for(long address:saves.values())require(address>=next,"ARM64 epilogue releases a live callee-save slot");sp=next;
            }
        }
        private ArmState armState(List<ArmOp> reverse){
            ArmState state=new ArmState();
            for(int j=reverse.size()-1;j>=0;j--){
                check.check();ArmOp op=reverse.get(j);
                switch(op.kind()){
                    case "ALLOC"->state.sp=add(state.sp,-op.value());
                    case "FPLR"->{state.save(29,op.value());state.save(30,op.value()+8);}
                    case "GPR"->state.save(op.register(),op.value());
                    case "GPR_PAIR"->{state.save(op.register(),op.value());state.save(op.register()+1,op.value()+8);}
                    case "FP"->state.save(64+op.register(),op.value());
                    case "FP_PAIR"->{state.save(64+op.register(),op.value());state.save(65+op.register(),op.value()+8);}
                    case "SET_FP"->{require(state.fp==null&&state.saves.containsKey(29),"ARM64 frame anchor was not actually preserved");state.fp=add(state.sp,op.value());require(state.fp>=state.sp&&state.fp<=0,"ARM64 frame anchor outside actual fixed stack");}
                    case "NOP"->{ }
                    default->throw invalid("Invalid ARM64 unwind prologue operation");
                }
            }
            return state;
        }
        private void armRestore(ArmState original,List<ArmOp> operations){
            ArmState state=original.copy();
            for(ArmOp op:operations){
                check.check();switch(op.kind()){
                    case "ALLOC"->state.raise(add(state.sp,op.value()));
                    case "FPLR"->{state.restore(29,op.value());state.restore(30,op.value()+8);}
                    case "GPR"->state.restore(op.register(),op.value());
                    case "GPR_PAIR"->{state.restore(op.register(),op.value());state.restore(op.register()+1,op.value()+8);}
                    case "FP"->state.restore(64+op.register(),op.value());
                    case "FP_PAIR"->{state.restore(64+op.register(),op.value());state.restore(65+op.register(),op.value()+8);}
                    case "SET_FP"->{require(state.fp!=null,"ARM64 epilogue lacks live frame anchor");state.raise(add(state.fp,-op.value()));}
                    case "NOP"->{ }
                    default->throw invalid("Invalid ARM64 unwind epilogue operation");
                }
            }
            require(state.sp==0&&state.saves.isEmpty(),"ARM64 physical epilogue does not recover entry SP and all saved registers");
        }
        private void validateFamilies(List<Unwind> records){
            int previousSection=-1;long previousEnd=0;
            Map<Coordinate,Unwind> byXdata=new HashMap<>();
            for(Unwind record:records){
                check.check();Runtime row=record.runtime();long end=add(row.begin().value(),record.length());
                if(previousSection==row.code().index())require(row.begin().value()>=previousEnd,"Native runtime function code intervals overlap");
                previousSection=row.code().index();previousEnd=end;byXdata.put(new Coordinate(row.xdata().section(),row.xdata().value()),record);
            }
            if(target==Target.T_WX){
                Map<Coordinate,Long> functionLengths=new HashMap<>();
                for(Unwind record:records){
                    check.check();Runtime row=record.runtime();if(record.chain()==null){
                        require(row.begin().type()==0x20,"x64 primary unwind does not target a function symbol");
                        Coordinate key=new Coordinate(row.xdata().section(),row.xdata().value());functionLengths.merge(key,record.length(),R8CoffNativeMetadata::add);
                    }else {
                        Set<Coordinate> visited=new HashSet<>();Unwind current=record;
                        while(current.chain()!=null){
                            check.check();Chain c=current.chain();Coordinate key=new Coordinate(c.xdata().section(),c.xdata().value());Unwind parent=byXdata.get(key);
                            require(visited.add(key)&&parent!=null&&parent.runtime().begin().index()==c.begin().index()&&parent.runtime().end().index()==c.end().index()&&parent.runtime().xdata().index()==c.xdata().index(),"x64 chained runtime-function target is dangling, cyclic, or differs");
                            require(current.frameReg()==parent.frameReg()&&current.frameOffset()==parent.frameOffset(),"x64 chained frame allocation/FP differs");current=parent;
                        }
                        for(Effect effect:record.effects())require(effect.kind().equals("GPR")&&effect.value()<=current.stack()-8,"x64 chained save escapes actual parent fixed allocation");
                        Coordinate key=new Coordinate(current.runtime().xdata().section(),current.runtime().xdata().value());functionLengths.merge(key,record.length(),R8CoffNativeMetadata::add);
                    }
                }
                for(var item:functionLengths.entrySet()){
                    check.check();Unwind primary=byXdata.get(item.getKey());long length=item.getValue(),aux=primary.runtime().begin().functionSize();
                    require(aux<0||aux==length,"x64 complete actual chained function extent differs from function auxiliary");
                    if(primary.language()!=null)require(primary.language().whole()==length&&primary.language().offset()==0,"x64 owned language data does not bind the actual primary/chained function extent");
                }
            }else{
                List<Unwind> family=new ArrayList<>();
                for(Unwind record:records){
                    check.check();if(!record.secondary()){
                        if(!family.isEmpty())armFamily(family);
                        family=new ArrayList<>();
                    }else require(!family.isEmpty(),"ARM64 phantom prologue has no parent runtime entry");
                    family.add(record);
                }
                if(!family.isEmpty())armFamily(family);
            }
        }
        private void armFamily(List<Unwind> fragments){
            Unwind primary=fragments.get(0);Runtime first=primary.runtime();require(!primary.secondary(),"ARM64 frame family lacks actual primary");
            long total=0;for(Unwind fragment:fragments){
                check.check();Runtime row=fragment.runtime();require(row.code().index()==first.code().index()&&row.begin().value()==first.begin().value()+total,"ARM64 phantom prologue family has noncontiguous code extent");
                if(fragment.secondary()){
                    byte[] child=fragment.prologue();int chain=fragment.chainOffset();require(chain>=0&&chain<child.length&&(child[chain]&255)==0xe5&&Arrays.equals(child,chain+1,child.length,primary.prologue(),0,primary.prologue().length),"ARM64 secondary phantom prologue differs from actual parent");
                    for(Effect save:fragment.effects())require(save.value()<=primary.stack()-(save.kind().endsWith("PAIR")||save.kind().equals("FPLR")?16:8),"ARM64 secondary shrink-wrapped save escapes parent fixed allocation");
                }
                total=add(total,fragment.length());
            }
            if(first.begin().functionSize()>=0)require(first.begin().functionSize()==total,"ARM64 fragment family extent differs from function auxiliary");
            long offset=0;Language original=primary.language();
            for(Unwind fragment:fragments){
                check.check();Language actual=fragment.language();require((actual==null)==(original==null),"ARM64 handler presence differs across actual native fragments");
                if(actual!=null)require(actual.whole()==total&&actual.offset()==offset&&actual.length()==fragment.length()&&actual.id()==original.id()&&actual.ordinal()==original.ordinal()&&Arrays.equals(actual.actions(),original.actions()),"ARM64 per-fragment owned language table identity, actions or native extent differs");
                offset=add(offset,fragment.length());
            }
        }
    }
    private static Language readLanguage(Slice record,int start,long fragmentSize,List<Scope> epilogues,long prologue,boolean arm,R8SymbolJson.Checkpoint check){
        require(start%4==0&&start<=record.length()-64,"Truncated native AIC language table");
        Slice data=new Slice(record.bytes(),record.base()+start,record.length()-start);
        require(Arrays.equals(data.copy(0,8),LANGUAGE_MAGIC)&&data.u(8,4)==1&&data.u(12,4)==64&&data.u(16,4)==data.length()&&data.u(20,4)==0&&data.u(44,4)==0,"Actual AICNEH1 magic/version/header/table extent/reserved fields differ");
        long whole=data.u(24,4),offset=data.u(28,4),length=data.u(32,4),siteCount=data.u(36,4),actionCount=data.u(40,4),function=data.u(48,8),ordinal=data.u(56,8);
        require(whole>0&&length==fragmentSize&&offset<=whole-length&&function!=0&&ordinal!=0&&64+32*siteCount+24*actionCount==data.length(),"Native owned handler identity, fragment extent or table population differs");
        if(arm)require(whole%4==0&&offset%4==0&&length%4==0,"ARM64 owned handler table coordinates unaligned");
        long previous=0;for(int j=0;j<siteCount;j++){
            check.check();int p=64+j*32;long from=data.u(p,4),to=data.u(p+4,4),landing=data.u(p+8,4),action=data.u(p+12,4),scope=data.u(p+16,8);
            require(from>=previous&&from>=prologue&&from<to&&to<=length&&landing<length&&action<actionCount&&scope!=0&&data.u(p+24,4)==0&&data.u(p+28,4)==0,"Native owned handler site coordinate, action, scope or flags differ");
            if(arm)require(from%4==0&&to%4==0&&landing%4==0,"ARM64 protected range/landing is unaligned");
            for(Scope epilogue:epilogues)require(to<=epilogue.start()||from>=epilogue.end(),"Native protected call range overlaps an actual epilogue");
            previous=to;
        }
        int actions=Math.toIntExact(64+32*siteCount);for(int j=0;j<actionCount;j++){
            check.check();int p=actions+j*24;long kind=data.u(p,4),mapping=data.u(p+8,8),payload=data.u(p+16,8);
            require(kind<=2&&data.u(p+4,4)==0&&(kind==1?mapping!=0&&payload!=0:mapping==0&&payload==0),"Native owned handler action kind, registration or flags differ");
        }
        return new Language(whole,offset,length,function,ordinal,data.copy(actions,data.length()-actions));
    }
    private static final class Slice {
        private final byte[] bytes;private final int base,length;
        Slice(byte[] bytes,long base,long length){require(bytes!=null&&base>=0&&length>=0&&base<=bytes.length&&length<=bytes.length-base,"Native metadata slice escapes actual bytes");this.bytes=bytes;this.base=Math.toIntExact(base);this.length=Math.toIntExact(length);}
        int base(){return base;}int length(){return length;}byte[] bytes(){return bytes;}
        int u8(int offset){return (int)u(offset,1);}
        long u(int offset,int width){require(offset>=0&&width>0&&width<=8&&offset<=length-width,"Truncated native metadata field");long value=0;for(int i=0;i<width;i++)value|=(long)(bytes[base+offset+i]&255)<<(8*i);return value;}
        byte[] copy(int offset,int count){require(offset>=0&&count>=0&&offset<=length-count,"Native metadata byte range escapes record");return Arrays.copyOfRange(bytes,base+offset,base+offset+count);}
    }
    private static boolean sectionName(String name,String base){return name.equals(base)||name.startsWith(base+"$")&&name.length()>base.length()+1;}
    private static long add(long a,long b){try{return Math.addExact(a,b);}catch(ArithmeticException e){throw invalid("Native metadata coordinate overflow");}}
    private static void require(boolean condition,String detail){if(!condition)throw invalid(detail);}
    private static AicException invalid(String detail){return R8ObjectModel.invalid(detail);}
}
