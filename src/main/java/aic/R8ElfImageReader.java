package aic;

import aic.R8Product.Target;
import java.util.*;
import static aic.R8NativeImageReader.*;

/** ELF64 native image metadata, independent of section/relocation producer plans. */
final class R8ElfImageReader {
    private R8ElfImageReader(){ }
    private record Ph(long type,int flags,long file,long va,long raw,long mem,long alignment){}
    private record Sh(long type,long flags,long address,long file,long size,long link,long info,long align,long entsize,long name){}
    private record Sym(String name,int binding,int type,int visibility,int section,long value,long size,String version,boolean versionHidden){}
    static void read(Bytes in,Observation o){
        in.range(0,64);require(in.u32(0)==0x464c457fL&&in.u8(4)==2&&in.u8(5)==1&&in.u8(6)==1&&Set.of(0,3).contains(in.u8(7)),"Unexpected ELF64 linked image identity");
        int type=in.u16(16),machine=in.u16(18),expected=switch(o.target){case T_LX->62;case T_LA->183;case T_LR->243;default->0;};long flags=in.u32(48),entry=in.u64(24);
        require(machine==expected&&in.u32(20)==1&&in.u16(52)==64&&in.u16(54)==56&&flags==(o.target==Target.T_LR?5:0),"ELF native architecture/ABI/header differs");
        require(o.executable()?type==2||type==3:type==3,"ELF linked image artifact type differs");
        long phoff=in.u64(32),shoff=in.u64(40),phnum=in.u16(56);List<Sh> sh=sections(in,shoff,in.u16(58),in.u16(60));
        if(phnum==65535){require(!sh.isEmpty(),"ELF PN_XNUM lacks section0");phnum=sh.get(0).info();}require(phnum>0,"ELF linked image has no program headers");in.range(phoff,mul(phnum,56));
        List<Ph> ph=new ArrayList<>();List<Region> loads=new ArrayList<>();long page=4096;Map<Long,Ph> special=new HashMap<>();
        for(long i=0;i<phnum;i++){
            in.step();long at=phoff+56*i,kind=in.u32(at);int pflags=integer(in.u32(at+4));long file=in.u64(at+8),va=in.u64(at+16),raw=in.u64(at+32),mem=in.u64(at+40),align=in.u64(at+48);
            require((pflags&~7)==0&&(align<=1||power(align)),"ELF program header flags or alignment differs");in.range(file,raw);add(va,mem);Ph p=new Ph(kind,pflags,file,va,raw,mem,align);ph.add(p);
            if(kind==1){require(raw<=mem&&(align<=1||file%align==va%align),"ELF PT_LOAD file/address/extent alignment differs");loads.add(new Region("PT_LOAD:"+i,va,mem,file,raw,pflags));if(align>page)page=align;}
            else if(kind==2||kind==3||kind==7||kind==0x6474e550L||kind==0x6474e551L||kind==0x6474e552L)require(special.putIfAbsent(kind,p)==null,"Duplicate ELF singleton program header");
        }
        require(!loads.isEmpty(),"ELF image lacks mapped load segments");Mapping map=new Mapping(loads,in,page);for(Region r:loads)o.region(r);o.format="ELF64";
        o.loader.put("elf_type",num(type));o.loader.put("machine",num(machine));o.loader.put("abi_flags",num(flags));o.loader.put("declared_page_alignment",num(page));
        if(o.executable()){map.execute(entry);o.entry=entry;}else if(entry!=0){map.execute(entry);o.loader.put("shared_nonzero_entry",num(entry));}
        Ph interp=special.get(3L);String interpreter=null;
        if(interp!=null){require(interp.raw()>1&&interp.raw()==interp.mem()&&map.file(interp.va(),interp.raw())==interp.file(),"ELF PT_INTERP extent differs from mapped bytes");interpreter=in.string(interp.file(),interp.file()+interp.raw());require(!interpreter.isEmpty()&&interpreter.getBytes(java.nio.charset.StandardCharsets.UTF_8).length+1==interp.raw(),"ELF interpreter path geometry differs");}
        if(!o.dependency)require(o.executable()?interp!=null:interp==null,"ELF interpreter presence differs from selected artifact policy");o.loader.put("interpreter",interpreter);o.policy.put("pie",o.executable()&&type==3);
        Ph stack=special.get(0x6474e551L),relro=special.get(0x6474e552L);require(stack!=null&&(stack.flags()&1)==0,"ELF executable stack or absent stack permission declaration");o.policy.put("executable_stack",false);
        if(relro!=null){require(relro.mem()>0&&relro.raw()<=relro.mem()&&map.region(relro.va(),relro.mem()).write(),"ELF RELRO range is not in writable-at-relocation mapped data");o.loader.put("relro",Json.obj("address",num(relro.va()),"bytes",num(relro.mem())));}else o.loader.put("relro",null);
        if(!o.dependency)require(relro!=null,"Selected ELF image lacks RELRO");
        Ph tls=special.get(7L);if(tls!=null){require(tls.mem()>=tls.raw()&&tls.mem()>0&&(tls.alignment()<=1||tls.va()%tls.alignment()==tls.file()%tls.alignment()),"ELF PT_TLS template geometry differs");if(tls.raw()>0)require(map.file(tls.va(),tls.raw())==tls.file(),"ELF PT_TLS initialized range differs from load mapping");map.region(tls.va(),tls.mem());o.tls.add(Json.obj("template_address",num(tls.va()),"file_offset",num(tls.file()),"initialized_bytes",num(tls.raw()),"memory_bytes",num(tls.mem()),"alignment",num(tls.alignment())));}
        for(Sh section:sh){if((section.flags()&2)!=0&&section.size()>0&&section.type()!=8){require(map.file(section.address(),section.size())==section.file(),"ELF allocated section does not match file-backed load range");}}
        Ph dynamic=special.get(2L);require(dynamic!=null&&dynamic.raw()>0&&dynamic.raw()%16==0&&dynamic.raw()<=dynamic.mem()&&map.file(dynamic.va(),dynamic.raw())==dynamic.file(),"ELF actual linked dynamic section absent or malformed");
        Dynamics d=new Dynamics(in,map,dynamic);readDynamic(in,map,o,d,sh,tls);
        Ph eh=special.get(0x6474e550L);Set<Long> indexed=eh==null?Set.of():readUnwindHeader(in,map,o,eh);
        if(!sh.isEmpty()){long strings=in.u16(62);if(strings==0xffff)strings=sh.get(0).link();if(strings!=0){require(strings<sh.size()&&sh.get(integer(strings)).type()==3,"ELF section-name table identity differs");Sh names=sh.get(integer(strings));
                for(Sh section:sh){require(section.name()<names.size(),"ELF section name index outside actual string table");String name=in.string(names.file()+section.name(),names.file()+names.size());if(name.equals(".eh_frame")&&section.size()>0)o.unwind.addAll(R8LinkedUnwindReader.dwarfSection(in,map,o.target,section.address(),section.size(),indexed));}}}
        o.signing.put("native_signature_present",false);
    }
    private static List<Sh> sections(Bytes in,long off,int entry,int count){
        if(off==0){require(count==0,"ELF absent section table declares section count");return List.of();}
        require(entry==64,"ELF section header entry size differs");in.range(off,64);long n=count==0?in.u64(off+32):count;require(n>0,"Empty extended ELF section table");in.range(off,mul(n,64));List<Sh> rows=new ArrayList<>();
        for(long i=0;i<n;i++){
            in.step();long at=off+i*64;Sh s=new Sh(in.u32(at+4),in.u64(at+8),in.u64(at+16),in.u64(at+24),in.u64(at+32),in.u32(at+40),in.u32(at+44),in.u64(at+48),in.u64(at+56),in.u32(at));
            require(s.align()<=1||power(s.align()),"ELF section alignment differs");if(i!=0&&s.type()!=8)in.range(s.file(),s.size());rows.add(s);
        }
        require(rows.get(0).type()==0,"ELF section0 is not SHT_NULL");return rows;
    }
    private static final class Dynamics {
        final Bytes in;final Mapping map;final Map<Long,Long> tags=new LinkedHashMap<>();final List<Long> needed=new ArrayList<>();long strFile,strSize;
        Dynamics(Bytes in,Mapping map,Ph dynamic){this.in=in;this.map=map;boolean done=false;
            for(long p=dynamic.file();p<dynamic.file()+dynamic.raw();p+=16){in.step();long tag=in.bits64(p),value=in.bits64(p+8);
                if(tag==0){done=true;require(value==0,"ELF DT_NULL has nonzero value");continue;}require(!done,"ELF nonzero dynamic entry after DT_NULL");
                if(tag==1)needed.add(value);else require(tags.putIfAbsent(tag,value)==null,"Duplicate ELF dynamic singleton tag");}
            require(done,"ELF dynamic table lacks DT_NULL");strSize=get(10);require(strSize>0,"ELF dynamic string table missing size");strFile=map.file(get(5),strSize);require(in.u8(strFile)==0,"ELF dynamic string table missing initial zero");
        }
        boolean has(long tag){return tags.containsKey(tag);}long get(long tag){Long n=tags.get(tag);require(n!=null&&n>=0,"Required ELF dynamic extent/tag absent: "+tag);return n;}
        long opt(long tag){return has(tag)?get(tag):0;}
        String string(long offset){require(offset>=0&&offset<strSize,"ELF name offset outside actual dynamic string table");return in.string(strFile+offset,strFile+strSize);}
        void triplet(long a,long b,long c){require(has(a)==has(b)&&has(b)==has(c),"Incomplete ELF dynamic metadata tag triplet");}
    }
    private static void readDynamic(Bytes in,Mapping map,Observation o,Dynamics d,List<Sh> sections,Ph tls){
        Set<String> deps=new LinkedHashSet<>();for(long needed:d.needed){String name=d.string(needed);require(!name.isEmpty()&&deps.add(name),"Repeated or empty ELF DT_NEEDED");o.dependencies.add(name);}
        String soname=d.has(14)?d.string(d.get(14)):null;if(!o.executable()&&!o.dependency)require(soname!=null&&!soname.isEmpty(),"Selected ELF shared image lacks SONAME");
        o.loader.put("soname",soname);o.loader.put("rpath",d.has(15)?d.string(d.get(15)):null);o.loader.put("runpath",d.has(29)?d.string(d.get(29)):null);
        for(long tag:new long[]{0x6ffffefaL,0x6ffffefbL,0x6ffffefcL,0x7ffffffdL,0x7fffffffL})if(d.has(tag))throw unsupported("ELF dynamic audit/filter/configuration tag outside selected loader policy");
        o.loader.put("dynamic_tags",d.tags.entrySet().stream().map(e->Json.obj("tag",num(e.getKey()),"value",num(e.getValue()))).toList());
        require(!d.has(22)&&(d.opt(30)&4)==0,"ELF text relocations are outside selected mapped W^X policy");boolean now=d.has(24)||(d.opt(30)&8)!=0||(d.opt(0x6ffffffbL)&1)!=0;
        if(!o.dependency)require(now,"Selected ELF image lacks immediate binding");o.policy.put("bind_now",now);
        require(d.get(11)==24,"ELF dynamic symbol record size differs");long symva=d.get(6),count=symbolCount(in,map,d,sections,symva);long symfile=map.file(symva,mul(count,24));
        Map<Integer,String> versions=versions(in,map,d,o);List<Sym> symbols=new ArrayList<>();long versym=d.has(0x6ffffff0L)?map.file(d.get(0x6ffffff0L),mul(count,2)):-1;
        for(long i=0;i<count;i++){
            in.step();long at=symfile+i*24;String name=d.string(in.u32(at));int info=in.u8(at+4),binding=info>>>4,type=info&15,visibility=in.u8(at+5)&3,section=in.u16(at+6);long value=section==0xfff1?in.bits64(at+8):in.u64(at+8),size=in.u64(at+16);int version=versym<0?0:in.u16(versym+i*2);String ver=versions.get(version&0x7fff);
            require((version&0x7fff)<2||ver!=null,"ELF dynamic symbol version index lacks actual version definition/need");Sym sym=new Sym(name,binding,type,visibility,section,value,size,ver,(version&0x8000)!=0);symbols.add(sym);
            if(i==0){require(name.isEmpty()&&binding==0&&type==0&&section==0&&value==0&&size==0,"ELF dynamic symbol zero differs");continue;}
            if(binding!=1&&binding!=2&&binding!=10||name.isEmpty())continue;
            Map<String,Object> row=Json.obj("name",name,"index",num(i),"binding",num(binding),"type",num(type),"visibility",num(visibility),"section_index",num(section),"version",ver,"version_index",num(version&0x7fff),"version_hidden",sym.versionHidden(),"value",num(value),"size",num(size));
            if(section==0)o.imports.add(row);
            else if(visibility==0||visibility==3){
                if(type==6){require(tls!=null&&value<=tls.mem()&&size<=tls.mem()-value,"ELF defined TLS symbol outside actual template");}
                else if(section!=0xfff1){require(size<=Long.MAX_VALUE&&map.region(value,Math.max(1,size))!=null,"ELF export outside actual mapped image");if(type==2||type==10)map.execute(value);}
                if(type==10&&!o.dependency)throw unsupported("Generated ELF indirect resolver export lacks approved loader policy");o.exports.add(row);
            }
        }
        d.triplet(7,8,9);d.triplet(23,2,20);d.triplet(17,18,19);d.triplet(35,36,37);require(!d.has(17),"ELF REL loader format is outside selected RELA/RELR contracts");
        Sites sites=new Sites();Map<Long,Map<String,Object>> registry=new HashMap<>();for(Map<String,Object> row:R8Product.current().linesAsset("DP15_FinalDynamicRelocationBindings.jsonl"))if(o.target.id.equals(row.get("target")))registry.put(Long.parseLong(row.get("dynamic_code").toString()),row);
        if(d.has(7)){require(d.get(9)==24,"ELF RELA entry size differs");rela(in,map,o,d.get(7),d.get(8),symbols,registry,sites,"RELA");}
        if(d.has(23)){require(d.get(20)==7,"ELF PLT relocation type is not RELA");rela(in,map,o,d.get(23),d.get(2),symbols,registry,sites,"PLT_RELA");}
        if(d.has(36)){require(o.dependency&&d.get(37)==8,"Generated ELF output unexpectedly uses packed relative relocations");relr(in,map,o,d.get(36),d.get(35),sites);}o.policy.put("packed_relative_relocations",d.has(36));
        for(long tag:new long[]{12,13})if(d.has(tag)&&d.get(tag)!=0){map.execute(d.get(tag));o.loader.put(tag==12?"init":"fini",num(d.get(tag)));}
        for(long[] pair:new long[][]{{25,27},{26,28},{32,33}}){require(d.has(pair[0])==d.has(pair[1]),"ELF initialization array lacks extent");if(d.has(pair[0])){
                require(pair[0]!=32||o.executable(),"ELF shared image has preinit array");long va=d.get(pair[0]),size=d.get(pair[1]);require(size%8==0,"ELF callback array extent differs");if(size>0)map.file(va,size);List<String> words=new ArrayList<>();for(long i=0;i<size;i+=8){in.step();long value=map.word(va+i);if(value!=0&&!sites.ranges.containsKey(va+i))map.execute(value);words.add(num(value));}o.loader.put("array_"+pair[0],Json.obj("address",num(va),"bytes",num(size),"raw_words",words));}}
    }
    private static long symbolCount(Bytes in,Mapping map,Dynamics d,List<Sh> sections,long symva){
        long count=-1;
        for(Sh s:sections)if(s.type()==11){require(s.address()==symva&&s.entsize()==24&&s.size()%24==0&&count<0,"ELF dynamic symbol section differs from actual tags");count=s.size()/24;}
        if(d.has(4)){long base=map.file(d.get(4),8),buckets=in.u32(base),chains=in.u32(base+4);require(buckets>0&&chains>0,"Invalid ELF SysV hash counts");long file=map.file(d.get(4),8+4*(buckets+chains));for(long i=0;i<buckets+chains;i++){in.step();require(in.u32(file+8+i*4)<chains,"ELF SysV hash symbol index outside chain population");}require(count<0||count==chains,"ELF SysV hash and symbol section count differ");count=chains;}
        if(d.has(0x6ffffef5L)){
            long va=d.get(0x6ffffef5L),base=map.file(va,16),buckets=in.u32(base),first=in.u32(base+4),bloom=in.u32(base+8);require(buckets>0&&bloom>0&&power(bloom),"Invalid ELF GNU hash geometry");long bucketVa=add(va,16+8*bloom),chainsVa=add(bucketVa,4*buckets),bucketAt=map.file(bucketVa,4*buckets),maximum=first;
            for(long i=0;i<buckets;i++){in.step();long symbol=in.u32(bucketAt+i*4);if(symbol==0)continue;require(symbol>=first&&(count<0||symbol<count),"ELF GNU hash bucket starts outside symbol population");long index=symbol;
                for(;;index++){in.step();require(count<0||index<count,"ELF GNU hash chain exceeds known symbol count");long word=in.u32(map.file(add(chainsVa,mul(index-first,4)),4));maximum=Math.max(maximum,index+1);if((word&1)!=0)break;}}
            require(count<0||maximum<=count,"ELF GNU hash symbol population differs");if(count<0)count=maximum;
        }
        require(count>0,"ELF dynamic symbol count lacks independent section/hash evidence");return count;
    }
    private static Map<Integer,String> versions(Bytes in,Mapping map,Dynamics d,Observation o){
        Map<Integer,String> versions=new HashMap<>();require(d.has(0x6ffffffcL)==d.has(0x6ffffffdL)&&d.has(0x6ffffffeL)==d.has(0x6fffffffL),"ELF version metadata has incomplete pointer/count");
        List<Object> needs=new ArrayList<>(),defs=new ArrayList<>();
        if(d.has(0x6ffffffeL)){long entry=d.get(0x6ffffffeL),count=d.get(0x6fffffffL);for(long i=0;i<count;i++){
                in.step();long at=map.file(entry,16);require(in.u16(at)==1,"Unadopted ELF version need revision");int n=in.u16(at+2);String provider=d.string(in.u32(at+4));require(o.dependencies.contains(provider)&&n>0,"ELF version needs unknown dependency");long aux=add(entry,in.u32(at+8)),next=in.u32(at+12);
                for(int j=0;j<n;j++){long a=map.file(aux,16);int index=in.u16(a+6)&0x7fff;String name=d.string(in.u32(a+8));require(index>=2&&versions.putIfAbsent(index,name)==null,"Duplicate ELF version index");needs.add(Json.obj("provider",provider,"name",name,"index",num(index)));long step=in.u32(a+12);require(j==n-1?step==0:step>=16,"Invalid ELF version need auxiliary chain");aux=add(aux,step);}
                require(i==count-1?next==0:next>=16,"Invalid ELF version need linked chain");entry=add(entry,next);
            }}
        if(d.has(0x6ffffffcL)){long entry=d.get(0x6ffffffcL),count=d.get(0x6ffffffdL);for(long i=0;i<count;i++){
                in.step();long at=map.file(entry,20);require(in.u16(at)==1,"Unadopted ELF version definition revision");int index=in.u16(at+4)&0x7fff,n=in.u16(at+6);long aux=add(entry,in.u32(at+12)),next=in.u32(at+16);require(n>0,"ELF version definition lacks name");
                List<String> names=new ArrayList<>();for(int j=0;j<n;j++){long a=map.file(aux,8);names.add(d.string(in.u32(a)));long step=in.u32(a+4);require(j==n-1?step==0:step>=8,"Invalid ELF version definition auxiliary chain");aux=add(aux,step);}
                require(index>0&&versions.putIfAbsent(index,names.get(0))==null,"Duplicate ELF version definition index");defs.add(Json.obj("index",num(index),"names",names));require(i==count-1?next==0:next>=20,"Invalid ELF version definition linked chain");entry=add(entry,next);
            }}
        o.loader.put("version_needs",needs);o.loader.put("version_definitions",defs);return versions;
    }
    private static void rela(Bytes in,Mapping map,Observation o,long va,long size,List<Sym> symbols,Map<Long,Map<String,Object>> registry,Sites sites,String table){
        require(size%24==0,"ELF RELA table extent differs");if(size==0)return;long base=map.file(va,size);
        for(long offset=0;offset<size;offset+=24){
            in.step();long at=base+offset,address=in.u64(at),info=in.bits64(at+8),symbol=info>>>32,type=info&0xffff_ffffL,addend=in.bits64(at+16);Map<String,Object> row=registry.get(type);
            require(row!=null&&symbol<symbols.size(),"ELF unknown dynamic relocation or symbol index");String name=(String)row.get("name"),field=(String)row.get("field");
            if(field.equals("none")){require(symbol==0,"ELF no-op relocation carries unexpected symbol");continue;}
            if((name.endsWith("RELATIVE")||name.endsWith("RELATIVE64"))&&!name.endsWith("IRELATIVE"))require(symbol==0,"ELF relative relocation requires symbol zero");
            if(!o.dependency&&(name.endsWith("COPY")||name.endsWith("IRELATIVE")))throw unsupported("Generated ELF dynamic copy/resolver relocation outside selected loader policy");
            long width=switch(field){case "word32"->4;case "word64"->8;case "two consecutive word64"->16;case "symbol extent"->symbols.get(integer(symbol)).size();default->throw bad("Unknown adopted ELF dynamic field geometry");};
            require(width>0,"ELF dynamic relocation has empty target extent");map.patch(address,width);sites.add(address,width);
            o.relocations.add(Json.obj("table",table,"address",num(address),"width",num(width),"type",name,"code",num(type),"symbol_index",num(symbol),"symbol",symbols.get(integer(symbol)).name(),"addend",Long.toString(addend)));
        }
    }
    private static void relr(Bytes in,Mapping map,Observation o,long va,long size,Sites sites){
        require(size%8==0,"ELF RELR table geometry differs");if(size==0)return;long base=map.file(va,size),next=-1;
        for(long i=0;i<size;i+=8){in.step();long word=in.bits64(base+i);if((word&1)==0){require(word>=0&&word%8==0,"Invalid ELF RELR direct address");emitRelr(map,o,sites,word);next=add(word,8);}
            else{require(next>=0,"ELF RELR bitmap precedes explicit address");for(int b=0;b<63;b++)if(((word>>>(b+1))&1)!=0){in.step();emitRelr(map,o,sites,add(next,b*8L));}next=add(next,504);}}
    }
    private static void emitRelr(Mapping map,Observation o,Sites sites,long address){map.patch(address,8);sites.add(address,8);o.relocations.add(Json.obj("table","RELR","address",num(address),"width","8","type","RELATIVE","original_word",num(map.word(address))));}
    private static Set<Long> readUnwindHeader(Bytes in,Mapping map,Observation o,Ph eh){
        require(eh.raw()>=4&&map.file(eh.va(),eh.raw())==eh.file(),"ELF EH frame header outside actual file mapping");Cursor c=in.cursor(eh.file(),eh.file()+eh.raw());require(c.u8()==1,"Unsupported ELF EH frame header version");int pointerEncoding=c.u8(),countEncoding=c.u8(),tableEncoding=c.u8();
        long frame=ehValue(c,pointerEncoding,eh.va(),eh.file()),count=ehValue(c,countEncoding,eh.va(),eh.file());map.file(frame,4);require(count>=0,"Negative ELF EH table count");long previous=-1;List<Object> entries=new ArrayList<>();Set<Long> fdes=new HashSet<>();
        for(long i=0;i<count;i++){in.step();long code=ehValue(c,tableEncoding,eh.va(),eh.file()),fde=ehValue(c,tableEncoding,eh.va(),eh.file());map.execute(code);require(code>previous&&fde>=frame&&fdes.add(fde),"ELF native FDE index is not ordered or refers outside frame data");previous=code;long at=map.file(fde,8),back=in.u32(at+4);require(back>0&&back<=fde+4-frame,"Invalid ELF FDE CIE backreference");entries.add(R8LinkedUnwindReader.dwarfFde(in,map,o.target,fde,code));}
        while(c.pos<c.end)require(c.u8()==0,"Unexpected ELF EH frame header trailing bytes");o.unwind.add(Json.obj("kind","PT_GNU_EH_FRAME","address",num(eh.va()),"frame_address",num(frame),"entries",entries));return fdes;
    }
    private static long ehValue(Cursor c,int encoding,long base,long file){
        require(encoding!=255&&(encoding&0x80)==0,"Unadopted ELF EH header pointer encoding");long field=base+c.pos-file;int form=encoding&15;long value=switch(form){case 0->c.u64();case 1->c.uleb();case 2->c.u16();case 3->c.u32();case 4->c.u64();case 9->c.sleb();case 10->(short)c.u16();case 11->(int)c.u32();case 12->c.bits64();default->throw bad("Unknown ELF EH header scalar encoding");};
        return switch(encoding&0x70){case 0->value;case 0x10->add(field,value);case 0x30->add(base,value);default->throw bad("Unadopted ELF EH header pointer basis");};
    }
}
