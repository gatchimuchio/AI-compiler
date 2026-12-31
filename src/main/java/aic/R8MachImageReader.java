package aic;

import aic.R8Product.Target;
import java.util.*;
import static aic.R8NativeImageReader.*;

/** Mach-O64 linked image, actual dyld metadata and locked legacy dependency decoding. */
final class R8MachImageReader {
    private R8MachImageReader(){ }
    private record Segment(String name,Region region,int maximum,long flags){}
    private record Section(String segment,String name,long address,long size,long file,long flags,int align){}
    private record Data(long file,long size){}
    private record Import(int ordinal,boolean weak,String name,long addend){}
    private record Legacy(Data rebase,Data bind,Data weak,Data lazy,Data export){}
    private record Node(long offset,String name,boolean exit){}
    static void read(Bytes in,Observation o){
        in.range(0,32);boolean x86=o.target==Target.T_MX;require(in.u32(0)==0xfeedfacfL&&in.u32(4)==(x86?0x01000007L:0x0100000cL)&&in.u32(8)==(x86?3:0),"Mach-O linked image CPU/subtype or endian differs");
        long type=in.u32(12),ncmds=in.u32(16),commandBytes=in.u32(20),flags=in.u32(24);require(type==(o.executable()?2:6)&&in.u32(28)==0&&(flags&0x20000)==0,"Mach-O artifact kind, reserved field or executable stack policy differs");
        if(o.executable()&&!o.dependency)require((flags&0x200000)!=0,"Generated Mach-O executable lacks PIE");in.range(32,commandBytes);require(ncmds<=commandBytes/8,"Mach-O load command count exceeds actual extent");
        List<Segment> segments=new ArrayList<>();List<Section> sections=new ArrayList<>();List<String> paths=new ArrayList<>();List<Object> dependencyRows=new ArrayList<>();List<Data> linkedit=new ArrayList<>();
        Data chained=null,trie=null,signature=null;Legacy legacy=null;Long main=null;String loader=null,install=null;boolean platform=false;long minos=0,sdk=0;long end=32+commandBytes;
        for(long at=32,i=0;i<ncmds;i++){
            in.step();in.range(at,8);long cmd=in.u32(at),size=in.u32(at+4);require(size>=8&&size%8==0&&size<=end-at,"Invalid Mach-O load command size");
            if(cmd==25){
                require(size>=72,"Truncated Mach-O segment command");String name=in.fixed(at+8,16);long va=in.u64(at+24),mem=in.u64(at+32),file=in.u64(at+40),raw=in.u64(at+48);int max=integer(in.u32(at+56)),initial=integer(in.u32(at+60));long count=in.u32(at+64),segflags=in.u32(at+68);
                require((max&~7)==0&&(initial&~max)==0&&size==72+80*count&&raw<=mem,"Mach-O segment permissions or extent differs");int permissions=convertPermissions(initial);Region region=new Region(name,va,mem,file,raw,permissions);segments.add(new Segment(name,region,max,segflags));
                Set<String> names=new HashSet<>();for(long j=0;j<count;j++){
                    in.step();long p=at+72+j*80;String sect=in.fixed(p,16),seg=in.fixed(p+16,16);long address=in.u64(p+32),extent=in.u64(p+40),offset=in.u32(p+48),align=in.u32(p+52),reloff=in.u32(p+56),relcount=in.u32(p+60),sflags=in.u32(p+64);int kind=(int)(sflags&255);
                    require(seg.equals(name)&&names.add(sect)&&align<63&&region.has(address,extent)&&address%(1L<<align)==0&&reloff==0&&relcount==0,"Mach-O linked section geometry or surviving object relocation differs");
                    if(Set.of(1,12,18).contains(kind))require(offset==0,"Mach-O zero-fill section has actual file offset");else if(extent>0)require(region.material(address,extent)&&region.fileAt(address)==offset,"Mach-O material section does not match actual segment file mapping");
                    sections.add(new Section(seg,sect,address,extent,offset,sflags,integer(align)));
                }
            }else if(cmd==0x32){require(!platform&&size>=24&&in.u32(at+8)==1&&size==24+8*in.u32(at+20),"Mach-O build-version platform command differs");platform=true;minos=in.u32(at+12);sdk=in.u32(at+16);}
            else if(cmd==0x24){require(o.dependency&&!platform&&size==16,"Legacy macOS version command only allowed in locked dependency");platform=true;minos=in.u32(at+8);sdk=in.u32(at+12);}
            else if(cmd==0x80000028L){require(main==null&&size==24,"Invalid duplicate Mach-O LC_MAIN");main=in.u64(at+8);o.loader.put("stack_size",num(in.u64(at+16)));}
            else if(cmd==0xc||cmd==0x80000018L||cmd==0x8000001fL||cmd==0x80000023L||cmd==0x20||cmd==0xd){
                require(size>=24,"Truncated Mach-O dylib load command");String name=commandString(in,at,size,in.u32(at+8),24);long timestamp=in.u32(at+12),current=in.u32(at+16),compatible=in.u32(at+20);
                require(!name.isEmpty(),"Empty Mach-O library install name");if(cmd==0xd){require(install==null,"Duplicate Mach-O dylib ID");install=name;}else{o.dependencies.add(name);dependencyRows.add(Json.obj("ordinal",num(o.dependencies.size()),"name",name,"command",num(cmd),"timestamp",num(timestamp),"current_version",num(current),"compatibility_version",num(compatible)));}
            }else if(cmd==0xe){require(loader==null&&size>=16,"Invalid duplicate Mach-O dylinker command");loader=commandString(in,at,size,in.u32(at+8),12);}
            else if(cmd==0x8000001cL){require(size>=16,"Truncated Mach-O rpath command");paths.add(commandString(in,at,size,in.u32(at+8),12));}
            else if(cmd==0x80000034L||cmd==0x80000033L||cmd==0x1d||cmd==0x26||cmd==0x29){
                require(size==16,"Invalid Mach-O LINKEDIT data command size");Data data=new Data(in.u32(at+8),in.u32(at+12));in.range(data.file(),data.size());linkedit.add(data);
                if(cmd==0x80000034L){require(chained==null,"Duplicate Mach-O chained fixups");chained=data;}else if(cmd==0x80000033L){require(trie==null,"Duplicate Mach-O export trie");trie=data;}else if(cmd==0x1d){require(signature==null,"Duplicate Mach-O code signature");signature=data;}else o.loader.put("linkedit_"+cmd,Json.obj("file_offset",num(data.file()),"bytes",num(data.size())));
            }else if(cmd==0x22||cmd==0x80000022L){
                require(legacy==null&&size==48,"Invalid duplicate Mach-O dyld info command");List<Data> streams=new ArrayList<>();for(int j=0;j<5;j++){Data row=new Data(in.u32(at+8+j*8L),in.u32(at+12+j*8L));in.range(row.file(),row.size());streams.add(row);if(row.size()>0)linkedit.add(row);}legacy=new Legacy(streams.get(0),streams.get(1),streams.get(2),streams.get(3),streams.get(4));
            }else if(cmd==2){require(size==24,"Invalid Mach-O LC_SYMTAB");Data symbols=new Data(in.u32(at+8),mul(in.u32(at+12),16)),strings=new Data(in.u32(at+16),in.u32(at+20));in.range(symbols.file(),symbols.size());in.range(strings.file(),strings.size());linkedit.add(symbols);linkedit.add(strings);o.loader.put("symbol_table",Json.obj("symbols_file_offset",num(symbols.file()),"symbol_bytes",num(symbols.size()),"strings_file_offset",num(strings.file()),"string_bytes",num(strings.size())));}
            else if(cmd==11){require(size==80,"Invalid Mach-O LC_DYSYMTAB size");for(int j=0;j<6;j++)in.u32(at+8+j*4L);for(int j=0;j<6;j++){long off=in.u32(at+32+j*8L),count=in.u32(at+36+j*8L);if(count!=0){long unit=new long[]{8,56,4,4,8,8}[j];Data data=new Data(off,mul(count,unit));in.range(data.file(),data.size());linkedit.add(data);}}}
            else if(cmd==0x1b)require(size==24,"Invalid Mach-O UUID command");
            else if(cmd==0x2a)require(size==16,"Invalid Mach-O source-version command");
            else if(cmd==0x1c||cmd==0xf||cmd==0x27||cmd==0x80000027L||cmd==0x21||cmd==0x2c)throw unsupported("Unadopted Mach-O loader/environment/encryption command "+cmd);
            else throw unsupported("Unadopted Mach-O linked load command "+cmd);
            at+=size;if(i==ncmds-1)require(at==end,"Mach-O load command extent differs from declared count");
        }
        require(platform&&minos>0&&minos<=0x000f0500L&&(!o.dependency?minos==0x000f0500L&&sdk==0x000f0500L:true),"Mach-O macOS platform floor/SDK identity differs");
        require(!segments.isEmpty(),"Mach-O has no actual mapped segments");long page=x86?4096:16384;List<Region> regions=segments.stream().map(Segment::region).toList();Mapping map=new Mapping(regions,in,page);for(Region r:regions)o.region(r);
        Segment text=segment(segments,"__TEXT"),le=segment(segments,"__LINKEDIT");require(text.region().exec()&&text.region().raw()>0&&text.region().file()==0&&text.region().raw()>=end,"Mach-O header is not in actual executable __TEXT");long base=text.region().va();
        for(Data data:linkedit)if(data.size()>0)require(data.file()>=le.region().file()&&data.size()<=le.region().raw()-(data.file()-le.region().file()),"Mach-O LINKEDIT command payload outside actual __LINKEDIT segment");
        if(o.executable()){require(main!=null&&loader!=null&&install==null,"Mach-O executable entry/dylinker contract differs");long file=add(text.region().file(),main);require(file>=text.region().file()&&file-text.region().file()<text.region().raw(),"Mach-O LC_MAIN file offset outside __TEXT");o.entry=add(base,main);map.execute(o.entry);}
        else require(install!=null&&main==null,"Mach-O dylib ID/entry contract differs");
        o.format="MACHO64";o.loader.put("minimum_os",num(minos));o.loader.put("sdk_version",num(sdk));o.loader.put("install_name",install);o.loader.put("dylinker",loader);o.loader.put("rpaths",paths);o.loader.put("dependency_commands",dependencyRows);o.policy.put("pie",(flags&0x200000)!=0);o.policy.put("header_flags",num(flags));
        boolean activeLegacy=legacy!=null&&(legacy.rebase().size()+legacy.bind().size()+legacy.weak().size()+legacy.lazy().size()>0);require(chained==null||!activeLegacy,"Mach-O contradictory fixup streams");Sites sites=new Sites();
        if(chained!=null&&chained.size()>0)readChains(in,o,map,segments,base,chained,sites);else if(activeLegacy){require(o.dependency,"Generated Mach-O uses unexpected legacy fixup stream");readLegacy(in,o,map,segments,legacy,sites);}
        if(!o.dependency)require(chained!=null,"Generated Mach-O lacks selected chained-fixup command");o.policy.put("fixup_format",chained!=null?"CHAINED":activeLegacy?"LEGACY":"NONE");
        if(trie!=null&&trie.size()>0)readTrie(in,o,map,base,trie);else if(legacy!=null&&legacy.export().size()>0){require(o.dependency,"Generated Mach-O uses legacy export trie command");readTrie(in,o,map,base,legacy.export());}
        require(o.dependency||trie!=null,"Selected Mach-O output lacks export trie command");
        if(signature!=null&&signature.size()>0){readSignature(in,o,signature);}else o.signing.put("native_signature_present",false);
        readSections(in,o,map,sections,base,sites);
    }
    private static int convertPermissions(int mach){return (mach&1)<<2|(mach&2)|(mach&4)>>>2;}
    private static String commandString(Bytes in,long at,long size,long offset,long minimum){require(offset>=minimum&&offset<size,"Mach-O load-command string offset differs");return in.string(at+offset,at+size);}
    private static Segment segment(List<Segment> segments,String name){List<Segment> matches=segments.stream().filter(s->s.name().equals(name)).toList();require(matches.size()==1,"Missing/duplicate actual Mach-O segment "+name);return matches.get(0);}
    private static String ordinal(Observation o,int ordinal){if(ordinal>0){require(ordinal<=o.dependencies.size(),"Mach-O dylib ordinal outside load command population");return o.dependencies.get(ordinal-1);}return switch(ordinal){case 0->"SELF";case -1->"MAIN_EXECUTABLE";case -2->"FLAT_LOOKUP";case -3->"WEAK_LOOKUP";default->throw bad("Unadopted Mach-O special dylib ordinal");};}
    private static void patch(Segment segment,long address,long width){Region r=segment.region();boolean writable=r.write()||segment.name().equals("__DATA_CONST")&&(segment.flags()&0x10)!=0&&(segment.maximum()&2)!=0;require(r.has(address,width)&&writable&&!r.exec(),"Mach-O fixup not in actual loader-writable data segment");}
    private static void readChains(Bytes in,Observation o,Mapping map,List<Segment> segments,long base,Data data,Sites sites){
        require(data.size()>=28,"Truncated Mach-O chained fixups header");long at=data.file(),end=at+data.size();require(in.u32(at)==0&&in.u32(at+24)==0,"Unknown chained-fixup version or compressed symbols");
        long starts=in.u32(at+4),imports=in.u32(at+8),strings=in.u32(at+12),count=in.u32(at+16),format=in.u32(at+20);long stride=switch((int)format){case 1->4;case 2->8;case 3->16;default->throw unsupported("Unadopted Mach-O chained import format");};
        require(starts>=28&&starts<data.size()&&imports>=28&&imports<=data.size()&&strings>=imports&&strings<=data.size()&&mul(count,stride)<=strings-imports,"Mach-O chained header offsets/counts overlap or exceed blob");List<Import> imported=new ArrayList<>();
        for(long i=0;i<count;i++){
            in.step();long p=at+imports+i*stride;int ord;boolean weak;long name,addend=0;
            if(format==3){long word=in.bits64(p);int raw=(int)(word&0xffff);ord=raw>=0xfff1?(short)raw:raw;weak=(word&0x10000)!=0;require((word&0xfffe0000L)==0,"Mach-O chained import64 reserved bits differ");name=word>>>32;addend=in.bits64(p+8);}
            else{long word=in.u32(p);int raw=(int)(word&255);ord=raw>=0xf1?(byte)raw:raw;weak=(word&256)!=0;name=word>>>9;if(format==2)addend=(int)in.u32(p+4);}
            require(name<data.size()-strings,"Mach-O chained import name offset outside symbol pool");String symbol=in.string(at+strings+name,end);require(!symbol.isEmpty(),"Empty Mach-O chained import name");String provider=ordinal(o,ord);imported.add(new Import(ord,weak,symbol,addend));
            o.imports.add(Json.obj("index",num(i),"name",symbol,"ordinal",Integer.toString(ord),"provider",provider,"weak",weak,"addend",Long.toString(addend)));
        }
        long start=at+starts;require(start+4<=end,"Truncated Mach-O starts_in_image");long n=in.u32(start);require(n==segments.size()&&4+n*4<=end-start,"Mach-O chain segment count differs from actual segment commands");
        Sites startRanges=new Sites();startRanges.add(start,4+n*4);long importStart=at+imports,stringsStart=at+strings;
        for(int i=0;i<n;i++){
            in.step();long offset=in.u32(start+4+i*4L);if(offset==0)continue;long p=add(start,offset);require(p>=start+4+n*4&&p<=end-22,"Mach-O starts_in_segment offset outside starts table");long size=in.u32(p);require(size>=22&&size%2==0&&size<=end-p&&(p+size<=importStart||p>=stringsStart&&count==0),"Mach-O chain segment starts extent overlaps import/name data");startRanges.add(p,size);
            int page=in.u16(p+4),pointer=in.u16(p+6);long segmentOffset=in.u64(p+8),max=in.u32(p+16);int pages=in.u16(p+20);Segment segment=segments.get(i);Region r=segment.region();
            require((page==4096||page==16384)&&(pointer==2||pointer==6)&&max==0&&r.va()>=base&&segmentOffset==r.va()-base&&pages<=(r.mem()+page-1)/page&&22+2L*pages<=size,"Invalid Mach-O generic64 segment/page starts geometry");
            int total=integer((size-22)/2);for(int j=0;j<pages;j++){
                int first=in.u16(p+22+j*2L);if(first==0xffff)continue;long pageAddress=add(r.va(),j*(long)page);
                if((first&0x8000)==0)chain(in,o,map,segment,base,pageAddress,page,first,pointer,imported,sites);
                else{int index=first&0x7fff;require(index>=pages&&index<total,"Mach-O MULTI chain start index outside overflow list");for(;;index++){in.step();require(index<total,"Mach-O MULTI chain lacks LAST marker");int entry=in.u16(p+22+index*2L);chain(in,o,map,segment,base,pageAddress,page,entry&0x7fff,pointer,imported,sites);if((entry&0x8000)!=0)break;}}
            }
        }
    }
    private static void chain(Bytes in,Observation o,Mapping map,Segment segment,long base,long pageAddress,int page,int first,int format,List<Import> imports,Sites sites){
        require(first%4==0&&first<=page-8,"Mach-O chain start outside actual page");long address=add(pageAddress,first),pageEnd=add(pageAddress,page);
        for(;;){
            in.step();require(address<=pageEnd-8&&segment.region().material(address,8),"Mach-O chain crossed page or materialized segment");patch(segment,address,8);sites.add(address,8);long word=in.bits64(map.file(address,8)),next=(word>>>51)&0xfff;
            if(word<0){long index=word&0xffffff,addend=(word>>>24)&255;require(index<imports.size()&&(word&0x0007ffff00000000L)==0,"Mach-O chained bind ordinal or reserved bits differ");Import bind=imports.get(integer(index));long combined=add(bind.addend(),addend);
                o.relocations.add(Json.obj("table","CHAINED_BIND","address",num(address),"width","8","import_index",num(index),"name",bind.name(),"provider",ordinal(o,bind.ordinal()),"addend",Long.toString(combined),"weak",bind.weak()));
            }else{long low=word&0x0000000fffffffffL,high=(word>>>36)&255;require((word&0x0007f00000000000L)==0,"Mach-O chained rebase reserved bits differ");long target=format==2?low:add(base,low);map.region(target,1);o.relocations.add(Json.obj("table","CHAINED_REBASE","address",num(address),"width","8","pointer_format",num(format),"target",num(target),"high8",num(high)));}
            if(next==0)break;address=add(address,next*4);
        }
    }
    private static void readTrie(Bytes in,Observation o,Mapping map,long base,Data data){
        Deque<Node> pending=new ArrayDeque<>();pending.push(new Node(0,"",false));Set<String> names=new HashSet<>();Set<Long> active=new HashSet<>();long end=data.file()+data.size();
        while(!pending.isEmpty()){
            in.step();Node node=pending.pop();if(node.exit()){require(active.remove(node.offset()),"Mach-O export trie traversal state differs");continue;}require(node.offset()>=0&&node.offset()<data.size()&&active.add(node.offset()),"Mach-O export trie has cyclic or exterior node");
            pending.push(new Node(node.offset(),"",true));Cursor c=in.cursor(data.file()+node.offset(),end);long length=c.uleb();c.need(length);long terminalEnd=c.pos+length;
            if(length!=0){require(!node.name().isEmpty()&&names.add(node.name()),"Duplicate or empty Mach-O export name");Cursor t=in.cursor(c.pos,terminalEnd);long flags=t.uleb();int kind=(int)(flags&3);require(kind<=2&&(flags&~0x1fL)==0,"Unknown Mach-O export terminal flags");Map<String,Object> row=new LinkedHashMap<>(Json.obj("name",node.name(),"kind",num(kind),"flags",num(flags),"weak",(flags&4)!=0));
                if((flags&8)!=0){require(kind==0&&(flags&16)==0,"Invalid Mach-O reexport flags");int ord=integer(t.uleb());require(ord>0,"Mach-O reexport needs exact dylib ordinal");String imported=t.string();row.put("provider_ordinal",num(ord));row.put("provider",ordinal(o,ord));row.put("import_name",imported.isEmpty()?node.name():imported);}
                else{long value=t.uleb(),address=kind==2?value:add(base,value);row.put("address",num(address));if(kind!=2)map.region(address,1);if((flags&16)!=0){require(kind==0,"Mach-O stub/resolver export kind differs");long resolver=add(base,t.uleb());map.execute(address);map.execute(resolver);row.put("resolver",num(resolver));}}
                require(t.pos==terminalEnd,"Mach-O export terminal contains unconsumed bytes");o.exports.add(row);
            }
            c.pos=terminalEnd;int children=c.u8();Set<String> edges=new HashSet<>();for(int j=0;j<children;j++){String edge=c.string();long offset=c.uleb();long nameLength=(long)node.name().length()+edge.length();require(!edge.isEmpty()&&edges.add(edge)&&offset<data.size()&&nameLength<=data.size(),"Invalid Mach-O export trie edge");in.consume(nameLength);pending.push(new Node(offset,node.name()+edge,false));}
        }
    }
    private static void readSignature(Bytes in,Observation o,Data signature){
        require(signature.file()%16==0&&signature.size()>=12,"Invalid Mach-O embedded signature extent");long start=signature.file(),magic=be32(in,start),length=be32(in,start+4),count=be32(in,start+8);require(magic==0xfade0cc0L&&length>=12+8*count&&length<=signature.size(),"Unsupported Mach-O code-signature superblob structure");Sites ranges=new Sites();ranges.add(start,12+8*count);List<Object> blobs=new ArrayList<>();
        for(long i=0;i<count;i++){in.step();long type=be32(in,start+12+i*8),offset=be32(in,start+16+i*8);require(offset<=length-8,"Mach-O code-signature blob index differs");long at=start+offset,m=be32(in,at),size=be32(in,at+4);require(size>=8&&size<=length-offset,"Mach-O code-signature blob extent differs");ranges.add(at,size);blobs.add(Json.obj("type",num(type),"magic",num(m),"bytes",num(size),"sha256",in.hash(at,size)));}
        o.signing.put("native_signature_present",true);o.signing.put("file_offset",num(start));o.signing.put("bytes",num(signature.size()));o.signing.put("blobs",blobs);o.signing.put("verification_required",true);
    }
    private static long be32(Bytes in,long at){return Integer.toUnsignedLong(Integer.reverseBytes((int)in.u32(at)));}
    private static void readSections(Bytes in,Observation o,Mapping map,List<Section> sections,long base,Sites sites){
        List<Section> templates=sections.stream().filter(s->(s.flags()&255)==17||(s.flags()&255)==18).sorted(Comparator.comparingLong(Section::address)).toList();
        long templateBase=templates.isEmpty()?0:templates.get(0).address();Section eh=sections.stream().filter(s->s.name().equals("__eh_frame")).findFirst().orElse(null);
        Map<Long,Map<String,Object>> fixups=new HashMap<>();for(Object item:o.relocations){Map<String,Object> row=Json.object(item);if(row.get("address") instanceof String at)fixups.put(Long.parseUnsignedLong(at),row);}
        for(Section section:sections){
            in.step();int kind=(int)(section.flags()&255);long size=section.size();
            if(kind==17||kind==18||kind==19){require(kind!=19||size%24==0&&section.align()>=3,"Mach-O TLV descriptor extent differs");Map<String,Object> fact=Json.obj("kind",num(kind),"section",section.name(),"address",num(section.address()),"bytes",num(size),"alignment",num(1L<<section.align()));
                if(kind==19){List<Object> descriptors=new ArrayList<>();require(!templates.isEmpty()||size==0,"Mach-O TLV descriptor lacks actual initialized/zero template sections");for(long i=0;i<size;i+=24){in.step();long va=section.address()+i,thunk=map.word(va),key=map.word(va+8),offset=map.word(va+16);Map<String,Object> bind=fixups.get(va);
                        require(key==0&&!fixups.containsKey(va+8)&&!fixups.containsKey(va+16)&&offset>=0,"Mach-O TLV initial key/template offset is not loader-independent data");
                        if(bind!=null){require("__tlv_bootstrap".equals(bind.get("name")),"Mach-O TLV descriptor thunk does not bind exact native bootstrap symbol");}
                        else{require(o.dependency&&thunk!=0,"Generated Mach-O TLV descriptor lacks exact bootstrap binding");map.execute(thunk);}
                        long template=add(templateBase,offset);require(templates.stream().anyMatch(s->template>=s.address()&&template-s.address()<s.size()),"Mach-O TLV descriptor template offset lies outside actual TLS sections");
                        descriptors.add(Json.obj("address",num(va),"thunk_word",num(thunk),"thunk_fixup",bind,"initial_key",num(key),"template_offset",num(offset),"template_address",num(template),"provider_proof_required",bind==null));}fact.put("descriptors",descriptors);}
                o.tls.add(fact);}
            if(kind==9||kind==10||kind==21){require(size%8==0,"Mach-O initializer pointer array extent differs");List<Object> words=new ArrayList<>();for(long i=0;i<size;i+=8){in.step();long va=section.address()+i,word=map.word(va);Map<String,Object> fix=fixups.get(va);
                    if(fix==null){require(word!=0,"Mach-O initializer array contains empty unbound pointer");map.execute(word);}else if(fix.get("target") instanceof String target)map.execute(Long.parseUnsignedLong(target));else if(fix.get("original_word") instanceof String original)map.execute(Long.parseUnsignedLong(original));
                    words.add(Json.obj("address",num(va),"raw_word",num(word),"fixup",fix));}o.loader.put(section.segment()+","+section.name(),Json.obj("address",num(section.address()),"bytes",num(size),"pointers",words));}
            if(kind==22){require(size%4==0,"Mach-O initializer-offset array extent differs");List<String> targets=new ArrayList<>();for(long i=0;i<size;i+=4){in.step();long va=add(base,in.u32(map.file(section.address()+i,4)));map.execute(va);targets.add(num(va));}o.loader.put(section.segment()+","+section.name(),Json.obj("address",num(section.address()),"bytes",num(size),"initializer_offsets_resolved",targets));}
            if(section.name().equals("__eh_frame"))o.unwind.add(Json.obj("kind","DWARF_EH_FRAME","section",section.name(),"address",num(section.address()),"bytes",num(size),"fdes",R8LinkedUnwindReader.dwarfSection(in,map,o.target,section.address(),size,null)));
            if(section.name().equals("__unwind_info"))readCompactInfo(in,map,o,section,eh,base);
        }
    }
    private record CompactIndex(long code,long page,long lsda){}
    private record CompactEntry(long code,long encoding){}
    private static void readCompactInfo(Bytes in,Mapping map,Observation o,Section s,Section eh,long base){
        require(s.size()>=28&&in.u32(s.file())==1,"Mach-O compact unwind final header differs");long at=s.file(),common=in.u32(at+4),commonCount=in.u32(at+8),personality=in.u32(at+12),personalityCount=in.u32(at+16),index=in.u32(at+20),count=in.u32(at+24);
        require(common<=s.size()&&commonCount<=256&&commonCount*4<=s.size()-common&&personality<=s.size()&&personalityCount<=3&&personalityCount*4<=s.size()-personality&&index<=s.size()&&count>=1&&count*12<=s.size()-index,"Mach-O compact unwind final index exceeds actual section");
        List<Long> encodings=new ArrayList<>(),personalities=new ArrayList<>();for(long i=0;i<commonCount;i++)encodings.add(in.u32(at+common+i*4));for(long i=0;i<personalityCount;i++){long address=add(base,in.u32(at+personality+i*4));map.file(address,1);personalities.add(address);}
        List<CompactIndex> indices=new ArrayList<>();long previous=-1;Set<Long> pageOffsets=new HashSet<>();
        for(long i=0;i<count;i++){in.step();long p=at+index+i*12,code=in.u32(p),page=in.u32(p+4),lsda=in.u32(p+8);require(code>previous&&page<=s.size()&&lsda<=s.size(),"Mach-O compact unwind index order/extent differs");previous=code;if(i<count-1){map.execute(add(base,code));require(page>0&&page<=s.size()-8&&pageOffsets.add(page)&&Set.of(2L,3L).contains(in.u32(at+page)),"Mach-O compact unwind second-level page kind or identity differs");}else require(page==0,"Mach-O compact unwind index sentinel has a second-level page");indices.add(new CompactIndex(code,page,lsda));}
        List<Object> pages=new ArrayList<>();
        for(int i=0;i<indices.size()-1;i++){
            in.step();CompactIndex first=indices.get(i),next=indices.get(i+1);long page=first.page(),kind=in.u32(at+page),entriesAt=in.u16(at+page+4),entries=in.u16(at+page+6);require(entries>0&&entriesAt>=(kind==2?8:12)&&entriesAt<=s.size()-page,"Mach-O compact second-level entry array geometry differs");List<CompactEntry> decoded=new ArrayList<>();
            if(kind==2){require(entries*8<=s.size()-page-entriesAt,"Mach-O regular unwind-page entries exceed section");for(long j=0;j<entries;j++){long p=at+page+entriesAt+j*8;decoded.add(new CompactEntry(in.u32(p),in.u32(p+4)));}}
            else{require(page<=s.size()-12&&entries*4<=s.size()-page-entriesAt,"Mach-O compressed unwind-page header/entries exceed section");long localAt=in.u16(at+page+8),localCount=in.u16(at+page+10);require(localAt>=12&&localAt<=s.size()-page&&localCount*4<=s.size()-page-localAt&&commonCount+localCount<=256,"Mach-O compressed unwind encoding array geometry differs");
                require(entriesAt+entries*4<=localAt||localAt+localCount*4<=entriesAt,"Mach-O compressed entry and encoding arrays overlap");for(long j=0;j<entries;j++){long word=in.u32(at+page+entriesAt+j*4),code=add(first.code(),word&0xffffff),encodingIndex=word>>>24;require(encodingIndex<commonCount+localCount,"Mach-O compressed unwind encoding index outside actual arrays");long encoding=encodingIndex<commonCount?encodings.get(integer(encodingIndex)):in.u32(at+page+localAt+(encodingIndex-commonCount)*4);decoded.add(new CompactEntry(code,encoding));}}
            require(decoded.get(0).code()==first.code()&&next.lsda()>=first.lsda()&&(next.lsda()-first.lsda())%8==0,"Mach-O compact index and first entry/LSDA extent differ");Map<Long,Long> lsdas=new LinkedHashMap<>();long prior=-1;
            for(long p=first.lsda();p<next.lsda();p+=8){in.step();require(p>0&&p<=s.size()-8,"Mach-O compact LSDA index extends outside section");long function=in.u32(at+p),language=in.u32(at+p+4);require(function>=first.code()&&function<next.code()&&function>prior&&lsdas.putIfAbsent(function,add(base,language))==null,"Mach-O compact LSDA index ordering differs");prior=function;}
            List<Object> actual=new ArrayList<>();prior=-1;for(int j=0;j<decoded.size();j++){
                in.step();CompactEntry entry=decoded.get(j);long stop=j+1<decoded.size()?decoded.get(j+1).code():next.code();require(entry.code()>prior&&entry.code()>=first.code()&&stop>entry.code()&&stop<=next.code(),"Mach-O compact unwind function offset/range differs");prior=entry.code();map.execute(add(base,entry.code()));
                long encoding=entry.encoding();int persona=(int)(encoding>>>28)&3;boolean hasLsda=(encoding&0x40000000L)!=0;Long lsda=lsdas.remove(entry.code());require(persona<=personalities.size()&&hasLsda==(lsda!=null),"Mach-O compact unwind personality/LSDA index differs from encoding");
                Map<String,Object> detail=compactEncoding(in,map,o,eh,base,entry.code(),stop-entry.code(),encoding);detail.put("personality_address",persona==0?null:num(personalities.get(persona-1)));if(lsda!=null)detail.put("language",R8LinkedUnwindReader.language(in,map,o.target,lsda,-1));actual.add(detail);
            }
            require(lsdas.isEmpty(),"Mach-O compact LSDA index lacks actual unwind function entry");pages.add(Json.obj("function_offset",num(first.code()),"page_offset",num(page),"lsda_index_offset",num(first.lsda()),"page_kind",num(kind),"entries",actual));
        }
        o.unwind.add(Json.obj("kind","COMPACT_UNWIND_INFO","address",num(s.address()),"bytes",num(s.size()),"personalities",personalities.stream().map(R8NativeImageReader::num).toList(),"index",pages,"sentinel",num(indices.get(indices.size()-1).code())));
    }
    private static Map<String,Object> compactEncoding(Bytes in,Mapping map,Observation o,Section eh,long base,long code,long extent,long encoding){
        long bits=encoding&0xffffff,mode=(encoding>>>24)&15;boolean x86=o.target==Target.T_MX,fragment=(encoding&0x80000000L)!=0;Map<String,Object> result=Json.obj("function_offset",num(code),"bytes",num(extent),"encoding",num(encoding),"mode",num(mode),"non_start_fragment",fragment);
        if(mode==(x86?4:3)){require(eh!=null&&bits<eh.size(),"Mach-O compact DWARF fallback offset outside actual EH frame section");long fde=add(eh.address(),bits);result.put("dwarf",R8LinkedUnwindReader.dwarfFde(in,map,o.target,fde,fragment?null:add(base,code)));}
        else if(mode==0){require(bits==0,"Mach-O undefined compact-unwind mode has nonzero recipe bits");result.put("frame_rule","NONE");}
        else if(x86&&mode==1){require((bits&0x8000)==0,"Mach-O x64 RBP-frame reserved bit differs");List<String> regs=new ArrayList<>();Set<Long> seen=new HashSet<>();for(int i=0;i<5;i++){long reg=(bits>>>(i*3))&7;require(reg<=6&&(reg==0||seen.add(reg)),"Mach-O x64 compact frame has invalid/duplicate saved register");regs.add(num(reg));}result.put("frame_rule","RBP_FRAME");result.put("stack_offset",num(((bits>>>16)&255)*8));result.put("saved_register_codes",regs);}
        else if(x86&&(mode==2||mode==3)){long stack=(bits>>>16)&255,adjust=(bits>>>13)&7,n=(bits>>>10)&7,permutation=bits&1023;require(n<=6,"Mach-O x64 compact frameless register population exceeds ABI");long possibilities=1;for(int j=0;j<n;j++)possibilities*=6-j;require(permutation<possibilities,"Mach-O x64 compact register permutation exceeds actual population");
            result.put("frame_rule",mode==2?"FRAMELESS_IMMEDIATE":"FRAMELESS_INDIRECT");result.put("stack_field",num(stack));result.put("stack_adjust",num(adjust*8));result.put("register_count",num(n));result.put("register_permutation",num(permutation));if(mode==3){require(stack+4<=extent,"Mach-O x64 compact indirect stack field outside actual function interval");result.put("stack_immediate",num(in.u32(map.file(add(add(base,code),stack),4))));}}
        else if(!x86&&(mode==2||mode==4)){long pairMask=bits&0x000f1f;require(mode==4?(bits&~0x000f1fL)==0:(bits&~0xfff000L)==0,"Unknown Mach-O ARM64 compact unwind register or stack bits");result.put("frame_rule",mode==4?"FP_FRAME":"FRAMELESS");if(mode==4)result.put("preserved_pair_mask",num(pairMask));else result.put("stack_bytes",num((bits>>>12)*16));}
        else throw unsupported("Unadopted native compact unwind recipe mode "+mode);return result;
    }
    private static void readLegacy(Bytes in,Observation o,Mapping map,List<Segment> segments,Legacy legacy,Sites sites){
        // Legacy streams are admitted only for explicitly locked dependencies, not generated output.
        legacyRebase(in,o,map,segments,legacy.rebase(),sites);Set<Long> rebased=Set.copyOf(sites.ranges.keySet());legacyBind(in,o,map,segments,legacy.bind(),sites,"BIND",Set.of());legacyBind(in,o,map,segments,legacy.weak(),sites,"WEAK_BIND",Set.of());legacyBind(in,o,map,segments,legacy.lazy(),sites,"LAZY_BIND",rebased);
    }
    private static void legacyRebase(Bytes in,Observation o,Mapping map,List<Segment> segments,Data data,Sites sites){
        if(data.size()==0)return;Cursor c=in.cursor(data.file(),data.file()+data.size());int type=0,seg=-1;long offset=0;boolean done=false;
        while(c.pos<c.end){in.step();int code=c.u8(),op=code&0xf0,imm=code&15;if(op==0){require(imm==0,"Invalid Mach-O legacy rebase DONE");done=true;break;}
            switch(op){case 0x10->type=imm;case 0x20->{seg=imm;offset=c.uleb();}case 0x30->offset=add(offset,c.uleb());case 0x40->offset=add(offset,imm*8L);
                case 0x50,0x60,0x70,0x80->{long count=op==0x50?imm:op==0x70?1:c.uleb();long skip=op==0x70||op==0x80?c.uleb():0;for(long j=0;j<count;j++){in.step();long address=legacyAddress(segments,seg,offset,type,sites);long original=map.word(address);map.region(original,1);o.relocations.add(Json.obj("table","LEGACY_REBASE","address",num(address),"width","8","original_word",num(original)));offset=add(offset,add(8,skip));}}
                default->throw unsupported("Unadopted Mach-O legacy rebase opcode");}}
        require(done&&c.end-c.pos<=15,"Mach-O legacy rebase stream lacks canonical DONE/padding");while(c.pos<c.end)require(c.u8()==0,"Mach-O legacy rebase nonzero padding");
    }
    private static void legacyBind(Bytes in,Observation o,Mapping map,List<Segment> segments,Data data,Sites sites,String table,Set<Long> earlierRebases){
        if(data.size()==0)return;Cursor c=in.cursor(data.file(),data.file()+data.size());boolean weak=table.equals("WEAK_BIND"),lazy=table.equals("LAZY_BIND"),done=false;int type=1,seg=-1,ord=weak?-3:Integer.MIN_VALUE,flags=0;long offset=0,addend=0;String symbol=null;boolean emitted=false;Set<Long> lazySites=new HashSet<>();
        while(c.pos<c.end){in.step();int code=c.u8(),op=code&0xf0,imm=code&15;
            if(op==0){require(imm==0,"Invalid Mach-O legacy bind DONE");if(!lazy){done=true;break;}if(!emitted){while(c.pos<c.end)require(c.u8()==0,"Invalid Mach-O lazy-bind padding");done=true;break;}done=true;type=1;seg=-1;ord=Integer.MIN_VALUE;flags=0;offset=0;addend=0;symbol=null;emitted=false;continue;}
            done=false;if(lazy)require(Set.of(0x10,0x20,0x30,0x40,0x60,0x70,0x90).contains(op),"Unadopted Mach-O lazy bind opcode");
            switch(op){
                case 0x10,0x20,0x30->{require(!weak,"Mach-O weak stream changed dylib ordinal");ord=op==0x10?imm:op==0x20?integer(c.uleb()):imm==0?0:imm-16;ordinal(o,ord);}
                case 0x40->{flags=imm;require((flags&~9)==0&&(weak||(flags&8)==0),"Invalid Mach-O legacy bind symbol flags");symbol=c.string();require(!symbol.isEmpty(),"Empty Mach-O legacy bind symbol");if((flags&8)!=0)o.imports.add(Json.obj("name",symbol,"kind","NON_WEAK_DEFINITION"));}
                case 0x50->type=imm;case 0x60->addend=c.sleb();case 0x70->{seg=imm;offset=c.uleb();}case 0x80->offset=add(offset,c.uleb());
                case 0x90,0xa0,0xb0,0xc0->{long count=op==0xc0?c.uleb():1,skip=op==0xa0||op==0xc0?c.uleb():op==0xb0?imm*8L:0;require(symbol!=null&&ord!=Integer.MIN_VALUE,"Mach-O legacy binding lacks actual symbol/ordinal state");String provider=ordinal(o,ord);
                    for(long j=0;j<count;j++){in.step();long address=legacyAddress(segments,seg,offset,type,null);boolean afterRebase=lazy&&earlierRebases.contains(address);if(afterRebase)require(lazySites.add(address),"Repeated Mach-O lazy bind after initial rebase");else sites.add(address,8);o.imports.add(Json.obj("name",symbol,"ordinal",Integer.toString(ord),"provider",provider,"weak",(flags&1)!=0));o.relocations.add(Json.obj("table",table,"address",num(address),"width","8","name",symbol,"provider",provider,"addend",Long.toString(addend),"weak",(flags&1)!=0,"after_initial_rebase",afterRebase));offset=add(offset,add(8,skip));emitted=true;}}
                default->throw unsupported("Unadopted Mach-O legacy bind opcode");
            }
        }
        require(done&&c.end-c.pos<=15,"Mach-O legacy bind stream lacks DONE");while(c.pos<c.end)require(c.u8()==0,"Mach-O legacy bind nonzero padding");
    }
    private static long legacyAddress(List<Segment> segments,int seg,long offset,int type,Sites sites){require(type==1&&seg>=0&&seg<segments.size()&&offset>=0,"Mach-O legacy fixup lacks admitted pointer/segment");Segment segment=segments.get(seg);long address=add(segment.region().va(),offset);patch(segment,address,8);require(segment.region().material(address,8),"Mach-O legacy fixup site not file-backed");if(sites!=null)sites.add(address,8);return address;}
}
