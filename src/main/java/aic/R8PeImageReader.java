package aic;

import aic.R8Product.Target;
import java.util.*;
import static aic.R8NativeImageReader.*;

/** PE32+ linked image reader using independently parsed RVA, directory and section geometry. */
final class R8PeImageReader {
    private R8PeImageReader(){ }
    private record Directory(long address,long size){boolean present(){return size!=0;}}
    static void read(Bytes in,Observation o){
        in.range(0,64);require(in.u16(0)==0x5a4d,"PE image lacks DOS MZ header");long pe=in.u32(0x3c);in.range(pe,24);require(pe>=64&&in.u32(pe)==0x4550,"Invalid PE signature offset");long coff=pe+4;int machine=in.u16(coff),count=in.u16(coff+2),optionalSize=in.u16(coff+16),characteristics=in.u16(coff+18);
        require(machine==(o.target==Target.T_WX?0x8664:0xaa64)&&count>0&&(characteristics&2)!=0&&((characteristics&0x2000)!=0)==!o.executable(),"PE32+ architecture or executable/DLL identity differs");
        long opt=coff+20;in.range(opt,optionalSize);require(optionalSize>=112&&in.u16(opt)==0x20b,"Invalid PE32+ optional header");long entry=in.u32(opt+16),base=in.u64(opt+24),sectionAlign=in.u32(opt+32),fileAlign=in.u32(opt+36),imageSize=in.u32(opt+56),headers=in.u32(opt+60);int subsystem=in.u16(opt+68),dllFlags=in.u16(opt+70);long dircount=in.u32(opt+108);
        require(base%65536==0&&power(sectionAlign)&&power(fileAlign)&&sectionAlign>=fileAlign&&(sectionAlign<4096?sectionAlign==fileAlign:fileAlign>=512&&fileAlign<=65536)&&imageSize>0&&imageSize%sectionAlign==0&&headers>0&&headers%fileAlign==0&&headers<=imageSize&&dircount<=(optionalSize-112)/8,"PE mapped image or directory geometry differs");
        require((dllFlags&0x40)!=0&&(dllFlags&0x100)!=0,"PE image lacks DYNAMIC_BASE or NX_COMPAT");long table=opt+optionalSize;in.range(table,mul(count,40));require(table+40L*count<=headers,"PE section table extends past mapped headers");in.range(0,headers);
        List<Region> regions=new ArrayList<>();regions.add(new Region("HEADERS",0,headers,0,headers,4));Sites fileRanges=new Sites();fileRanges.add(0,headers);long last=round(headers,sectionAlign);List<Object> sectionFacts=new ArrayList<>();
        for(int i=0;i<count;i++){
            in.step();long p=table+i*40L;String name=in.fixed(p,8);long virtual=in.u32(p+8),rva=in.u32(p+12),raw=in.u32(p+16),file=in.u32(p+20),flags=in.u32(p+36);long mem=Math.max(virtual,raw);
            require(!name.isEmpty()&&rva%sectionAlign==0&&rva>=last&&mem<=imageSize-rva&&in.u32(p+24)==0&&in.u32(p+28)==0&&in.u16(p+32)==0&&in.u16(p+34)==0,"PE linked section RVA/extent or surviving COFF reloc differs");
            if(raw>0){require(file%fileAlign==0&&raw%fileAlign==0,"PE raw section file alignment differs");in.range(file,raw);fileRanges.add(file,raw);}else require(file==0,"PE zero-fill section has unexpected raw file offset");
            int permissions=(flags&0x40000000L)!=0?4:0;if((flags&0x80000000L)!=0)permissions|=2;if((flags&0x20000000L)!=0)permissions|=1;
            Region r=new Region(name,rva,mem,file,raw,permissions);regions.add(r);last=round(add(rva,mem),sectionAlign);sectionFacts.add(Json.obj("name",name,"rva",num(rva),"virtual_size",num(virtual),"raw_size",num(raw),"flags",num(flags)));
        }
        require(last<=imageSize,"PE section mapping exceeds SizeOfImage");Mapping map=new Mapping(regions,in,Math.max(4096,sectionAlign));for(Region r:regions)o.region(r);o.format="PE32PLUS";
        if(o.executable()){require(entry!=0,"PE executable lacks entry RVA");map.execute(entry);o.entry=entry;}else if(entry!=0){map.execute(entry);o.loader.put("dll_entry_rva",num(entry));}
        o.loader.put("image_base",num(base));o.loader.put("section_alignment",num(sectionAlign));o.loader.put("file_alignment",num(fileAlign));o.loader.put("size_of_image",num(imageSize));o.loader.put("subsystem",num(subsystem));o.loader.put("sections",sectionFacts);o.policy.put("dynamic_base",true);o.policy.put("nx_compat",true);o.policy.put("dll_characteristics",num(dllFlags));
        Map<Integer,Directory> dirs=new HashMap<>();List<Object> directoryFacts=new ArrayList<>();for(int i=0;i<dircount;i++){
            in.step();long address=in.u32(opt+112+i*8L),size=in.u32(opt+116+i*8L);require((address==0)==(size==0),"Incomplete PE directory address/size");Directory d=new Directory(address,size);dirs.put(i,d);if(d.present()){
                require(i<16,"Unknown nonempty PE data directory");if(i==4)in.range(address,size);else map.file(address,size);directoryFacts.add(Json.obj("index",num(i),"address",num(address),"bytes",num(size),"file_coordinate",i==4));}
        }
        o.loader.put("directories",directoryFacts);Directory export=directory(dirs,0),imports=directory(dirs,1),exceptions=directory(dirs,3),security=directory(dirs,4),rebase=directory(dirs,5),tls=directory(dirs,9),loadConfig=directory(dirs,10),delay=directory(dirs,13),clr=directory(dirs,14);
        require(!clr.present(),"Managed CLR metadata is outside native PE32+ profile");if(delay.present())throw unsupported("PE delay-import directory requires separately admitted delayed loader protocol");
        if(imports.present())readImports(in,map,o,imports);if(export.present())readExports(in,map,o,export);if(rebase.present())readRebase(in,map,o,rebase);else if((characteristics&1)!=0&&!o.dependency)throw bad("PE generated image declares relocations stripped under DYNAMIC_BASE");
        if(exceptions.present())readExceptions(in,map,o,exceptions);if(tls.present())readTls(in,map,o,tls,base);if(loadConfig.present())readLoadConfig(in,map,o,loadConfig,base,dllFlags);else require((dllFlags&0x4000)==0,"PE CFG flag lacks load-config directory");
        if(security.present()){require(fileRanges.ranges.floorEntry(security.address())==null||fileRanges.ranges.floorEntry(security.address()).getValue()<=security.address(),"PE signature overlaps loaded file range");fileRanges.add(security.address(),security.size());readSecurity(in,o,security);}else o.signing.put("native_signature_present",false);
    }
    private static Directory directory(Map<Integer,Directory> all,int id){return all.getOrDefault(id,new Directory(0,0));}
    private static long rva(long va,long base){require(va>=base&&va-base<=0xffff_ffffL,"PE VA lies outside actual image-base RVA domain");return va-base;}
    private static void readImports(Bytes in,Mapping map,Observation o,Directory d){
        require(d.size()>=20,"Truncated PE import directory");long end=d.address()+d.size();Set<String> seen=new HashSet<>();boolean terminated=false;
        for(long descriptor=d.address();descriptor<=end-20;descriptor+=20){
            in.step();long at=map.file(descriptor,20),oft=in.u32(at),timestamp=in.u32(at+4),forwarder=in.u32(at+8),name=in.u32(at+12),iat=in.u32(at+16);
            if((oft|timestamp|forwarder|name|iat)==0){terminated=true;break;}require(name!=0&&iat!=0,"Incomplete PE import descriptor");String provider=map.string(name);require(!provider.isEmpty()&&seen.add(provider.toLowerCase(Locale.ROOT)),"Empty or repeated PE import DLL name");o.dependencies.add(provider);
            long names=oft==0?iat:oft;require(names%8==0&&iat%8==0,"PE import INT/IAT alignment differs");long count=0;
            for(;;count++){
                in.step();long source=add(names,mul(count,8)),target=add(iat,mul(count,8));long value=in.bits64(map.file(source,8));map.file(target,8);require(!map.region(target,8).exec(),"PE import address table lies in executable region");if(value==0){require(map.word(target)==0,"PE IAT terminator differs from import-name table");break;}
                String symbol=null;Long ordinal=null;Integer hint=null;if(value<0){require((value&0x7fff_ffff_ffff_0000L)==0,"PE import ordinal field has nonzero reserved bits");ordinal=value&0xffff;}
                else{require(value<=0xffff_ffffL,"PE import name RVA exceeds 32-bit field");hint=in.u16(map.file(value,2));symbol=map.string(value+2);require(!symbol.isEmpty(),"Empty PE import name");}
                o.imports.add(Json.obj("provider",provider,"name",symbol,"ordinal",ordinal==null?null:num(ordinal),"hint",hint==null?null:num(hint),"iat_rva",num(target),"int_rva",num(source),"timestamp",num(timestamp),"forwarder_chain",num(forwarder),"iat_fallback",oft==0));
            }
        }
        require(terminated,"PE import descriptor list lacks bounded zero terminator");
    }
    private static void readExports(Bytes in,Mapping map,Observation o,Directory d){
        require(d.size()>=40,"Truncated PE export directory");long at=map.file(d.address(),40),nameRva=in.u32(at+12),ordinalBase=in.u32(at+16),functions=in.u32(at+20),names=in.u32(at+24),eat=in.u32(at+28),nameArray=in.u32(at+32),ordinalArray=in.u32(at+36);
        require(functions>0&&nameRva!=0&&eat!=0&&(names==0||nameArray!=0&&ordinalArray!=0)&&ordinalBase+functions<=0x1_0000_0000L,"Invalid PE export table counts/fields");String library=map.string(nameRva);require(!library.isEmpty(),"Empty PE export library name");o.loader.put("export_library",library);
        long funcs=map.file(eat,mul(functions,4)),nameFile=names==0?0:map.file(nameArray,mul(names,4)),ordFile=names==0?0:map.file(ordinalArray,mul(names,2));Map<Long,List<String>> byIndex=new HashMap<>();Set<String> seen=new HashSet<>();String previous=null;
        for(long i=0;i<names;i++){in.step();long index=in.u16(ordFile+2*i);String name=map.string(in.u32(nameFile+4*i));require(index<functions&&!name.isEmpty()&&seen.add(name)&&(previous==null||previous.compareTo(name)<0),"PE name/ordinal export table order or index differs");previous=name;byIndex.computeIfAbsent(index,ignored->new ArrayList<>()).add(name);}
        for(long i=0;i<functions;i++){
            in.step();long address=in.u32(funcs+i*4);if(address==0){require(!byIndex.containsKey(i),"Named PE export resolves to empty EAT slot");continue;}String forward=null,kind;
            if(address>=d.address()&&address<d.address()+d.size()){long file=map.file(address,1),end=file+(d.address()+d.size()-address);forward=in.string(file,end);require(!forward.isEmpty()&&forward.contains("."),"Invalid PE export forwarder identity");kind="FORWARDER";}
            else{Region r=map.region(address,1);kind=r.exec()?"CODE":"DATA";}
            List<String> ids=byIndex.get(i);if(ids==null)o.exports.add(Json.obj("name",null,"ordinal",num(ordinalBase+i),"rva",num(address),"kind",kind,"forwarder",forward));else for(String id:ids)o.exports.add(Json.obj("name",id,"ordinal",num(ordinalBase+i),"rva",num(address),"kind",kind,"forwarder",forward));
        }
    }
    private static void readRebase(Bytes in,Mapping map,Observation o,Directory d){
        Sites sites=new Sites();long cursor=d.address(),end=d.address()+d.size(),previous=-1;
        while(cursor<end){in.step();require(end-cursor>=8,"Truncated PE base relocation block");long at=map.file(cursor,8),page=in.u32(at),size=in.u32(at+4);require(page%4096==0&&page>previous&&size>=8&&size%4==0&&size<=end-cursor,"Invalid PE base relocation page/block extent");previous=page;long file=map.file(cursor,size);
            for(long p=8;p<size;p+=2){int word=in.u16(file+p),type=word>>>12,offset=word&0xfff;if(type==0){require(offset==0||o.dependency,"Unexpected nonzero PE ABSOLUTE padding offset");continue;}require(type==10,"Unadopted PE base relocation type");long address=add(page,offset);Region r=map.region(address,8);if(!o.dependency)require(!r.exec(),"Generated PE rebase patches executable bytes");sites.add(address,8);o.relocations.add(Json.obj("table","BASE_RELOCATION","type","DIR64","rva",num(address),"width","8","original_word",num(map.word(address)),"section",r.id()));}
            cursor+=size;}
    }
    private static void readTls(Bytes in,Mapping map,Observation o,Directory d,long base){
        require(d.size()==40,"PE32+ TLS directory size differs");long p=map.file(d.address(),40),start=in.u64(p),end=in.u64(p+8),index=in.u64(p+16),callbacks=in.u64(p+24),zero=in.u32(p+32),flags=in.u32(p+36);
        require(end>=start&&(start==0)==(end==0)&&index!=0,"PE TLS template or loader index geometry differs");long bytes=end-start;if(bytes>0)map.file(rva(start,base),bytes);long indexRva=rva(index,base);map.patch(indexRva,4);List<String> entries=new ArrayList<>();
        if(callbacks!=0){long at=rva(callbacks,base);require(at%8==0,"PE TLS callback table is unaligned");for(long i=0;;i++){in.step();long word=in.u64(map.file(add(at,mul(i,8)),8));if(word==0)break;long address=rva(word,base);map.execute(address);entries.add(num(address));}}
        o.tls.add(Json.obj("template_start_va",num(start),"template_bytes",num(bytes),"zero_fill",num(zero),"index_rva",num(indexRva),"callbacks",entries,"characteristics",num(flags)));
    }
    private static void readLoadConfig(Bytes in,Mapping map,Observation o,Directory d,long base,int dllFlags){
        require(d.size()>=4,"Truncated PE load-config directory");long at=map.file(d.address(),d.size()),size=in.u32(at);require(size>=4&&size<=d.size(),"PE load-config declared size differs from directory");Map<String,Object> facts=new LinkedHashMap<>();facts.put("size",num(size));
        if(size>=96){long cookie=in.u64(at+88);if(cookie!=0){long address=rva(cookie,base);map.region(address,8);facts.put("security_cookie_rva",num(address));}}
        if(size>=148){long check=in.u64(at+112),dispatch=in.u64(at+120),table=in.u64(at+128),count=in.u64(at+136),flags=in.u32(at+144);facts.put("guard_flags",num(flags));facts.put("guard_function_count",num(count));
            for(long pointer:new long[]{check,dispatch})if(pointer!=0)map.file(rva(pointer,base),8);
            require((table==0)==(count==0),"PE CFG function table address/count differs");if(count>0){long width=4+((flags>>>28)&15),file=map.file(rva(table,base),mul(count,width));long previous=-1;for(long i=0;i<count;i++){in.step();long address=in.u32(file+i*width);require(address>previous,"PE CFG address table order differs");map.execute(address);previous=address;}}
            if((dllFlags&0x4000)!=0)require((flags&0x100)!=0&&check!=0,"PE CFG image lacks actual guard check metadata");
        }else require((dllFlags&0x4000)==0,"PE CFG flag lacks complete load-config guard fields");o.loader.put("load_config",facts);
    }
    private static void readSecurity(Bytes in,Observation o,Directory d){
        require(d.address()%8==0&&d.size()%8==0,"PE certificate table alignment differs");long p=d.address(),end=p+d.size();List<Object> records=new ArrayList<>();
        while(p<end){in.step();require(end-p>=8,"Truncated WIN_CERTIFICATE record");long length=in.u32(p);int revision=in.u16(p+4),kind=in.u16(p+6);require(length>=8&&length<=end-p&&Set.of(0x100,0x200).contains(revision)&&kind==2,"Invalid PE native certificate record");records.add(Json.obj("file_offset",num(p),"bytes",num(length),"revision",num(revision),"certificate_type",num(kind),"sha256",in.hash(p,length)));long next=round(p+length,8);require(next<=end,"PE certificate padding exceeds directory");for(long i=p+length;i<next;i++)require(in.u8(i)==0,"PE certificate padding is nonzero");p=next;}
        o.signing.put("native_signature_present",true);o.signing.put("verification_required",true);o.signing.put("certificates",records);
    }
    private static void readExceptions(Bytes in,Mapping map,Observation o,Directory d){
        boolean x64=o.target==Target.T_WX;int stride=x64?12:8;require(d.size()%stride==0,"PE exception runtime function directory extent differs");long previous=-1;Set<Long> visited=new HashSet<>();
        for(long offset=0;offset<d.size();offset+=stride){
            in.step();long p=map.file(d.address()+offset,stride),begin=in.u32(p);long extent,unwind;
            if(x64){long end=in.u32(p+4);unwind=in.u32(p+8);require(end>begin&&unwind%4==0,"Invalid PE x64 runtime function geometry");extent=end-begin;readX64Unwind(in,map,unwind,visited);}
            else{unwind=in.u32(p+4);int flag=(int)(unwind&3);require(begin%4==0&&flag!=3,"Invalid PE ARM64 runtime function flag/alignment");if(flag!=0){extent=((unwind>>>2)&0x7ff)*4;require(extent>0,"PE ARM64 packed runtime function has empty interval");}
                else extent=readArmUnwind(in,map,unwind);}
            require(extent>0&&begin>=previous&&map.region(begin,extent).exec(),"PE runtime function intervals overlap or exceed executable mapping");map.execute(begin);previous=add(begin,extent);o.unwind.add(Json.obj("kind",x64?"X64_RUNTIME_FUNCTION":"ARM64_RUNTIME_FUNCTION","begin_rva",num(begin),"bytes",num(extent),"unwind_data",num(unwind)));
        }
    }
    private static void readX64Unwind(Bytes in,Mapping map,long address,Set<Long> visited){
        Set<Long> chain=new HashSet<>();while(!visited.contains(address)){
            in.step();require(address%4==0&&chain.add(address),"Cyclic or unaligned PE x64 chained unwind record");long at=map.file(address,4);int head=in.u8(at),version=head&7,flags=head>>>3,prologue=in.u8(at+1),count=in.u8(at+2),frame=in.u8(at+3);
            require((version==1||version==2)&&Set.of(0,1,2,3,4).contains(flags),"Invalid PE x64 unwind version or flag combination");require((frame&15)!=0||(frame>>>4)==0,"Invalid PE x64 frame register/offset encoding");long bytes=4+round(count*2L,4),file=map.file(address,bytes);int previous=256;
            for(int i=0;i<count;){in.step();int pc=in.u8(file+4+i*2L),word=in.u8(file+5+i*2L),op=word&15,info=word>>>4;require(pc<=previous&&pc<=prologue||version==2&&op==6,"Invalid PE x64 unwind code order");previous=pc;int slots=switch(op){case 0,2,3,10->1;case 1->info==0?2:info==1?3:0;case 4,8->2;case 5,9->3;case 6->version==2?1:0;default->0;};require(slots>0&&slots<=count-i,"Unsupported/truncated PE x64 unwind operation");i+=slots;}
            long tail=address+bytes;if((flags&4)!=0){long p=map.file(tail,12),begin=in.u32(p),end=in.u32(p+4),next=in.u32(p+8);require(end>begin&&map.region(begin,end-begin).exec(),"Invalid PE x64 chained unwind interval");address=next;continue;}
            else if((flags&3)!=0){long handler=in.u32(map.file(tail,4));map.execute(handler);}break;
        }visited.addAll(chain);
    }
    private static long readArmUnwind(Bytes in,Mapping map,long address){
        require(address%4==0,"PE ARM64 xdata address unaligned");long at=map.file(address,4),header=in.u32(at),extent=(header&0x3ffff)*4;int version=(int)((header>>>18)&3),x=(int)((header>>>20)&1),e=(int)((header>>>21)&1),epilogs=(int)((header>>>22)&31),words=(int)((header>>>27)&31);long bytes=4;
        require(extent>0&&version==0,"Invalid PE ARM64 xdata function extent/version");if(epilogs==0&&words==0){long extension=in.u32(map.file(address+4,4));epilogs=(int)(extension&0xffff);words=(int)((extension>>>16)&255);require((extension>>>24)==0,"PE ARM64 xdata extension reserved bits differ");bytes+=4;}
        require(words>0,"PE ARM64 xdata unwind codes absent");if(e==0){if(epilogs>0){long scopes=map.file(address+bytes,epilogs*4L);long previous=-1;for(int i=0;i<epilogs;i++){long scope=in.u32(scopes+i*4L),start=scope&0x3ffff,code=scope>>>22;require((scope&0x003c0000L)==0&&start*4<extent&&start>previous&&code<words*4L,"Invalid PE ARM64 epilogue scope record");previous=start;}bytes+=epilogs*4L;}}else require(epilogs<words*4L,"PE ARM64 packed epilogue code index exceeds unwind stream");
        map.file(address+bytes,words*4L);bytes+=words*4L;if(x!=0)map.execute(in.u32(map.file(address+bytes,4)));return extent;
    }
}
