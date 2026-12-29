package aic;

import aic.R8Product.Target;
import java.util.*;
import static aic.R8NativeImageReader.*;

/** Native linked DWARF and owned exception-table decoding; no producer plan is an oracle. */
final class R8LinkedUnwindReader {
    private R8LinkedUnwindReader(){ }
    private record Pointer(long address,boolean indirect){}
    private record Cie(long address,long codeAlign,long dataAlign,int ra,int pointerEncoding,int lsdaEncoding,boolean augmented,Pointer personality,List<Object> initialRules){}
    static Map<String,Object> dwarfFde(Bytes in,Mapping map,Target target,long address,Long expectedStart){
        long at=map.file(address,8),length=in.u32(at),back=in.u32(at+4);require(length>=4&&length<0xfffffff0L&&back>0&&back<=address+4,"Invalid native DWARF32 FDE record geometry");
        long cieAddress=address+4-back;require(cieAddress<address,"Native FDE CIE backreference is not backwards");Cie cie=cie(in,map,target,cieAddress);
        long file=map.file(address,length+4);Cursor c=in.cursor(file+8,file+4+length);
        Pointer start=pointer(c,cie.pointerEncoding(),map,address,file,0);require(!start.indirect()&&start.address()>0,"Native FDE initial location is not direct executable address");
        long extent=scalar(c,cie.pointerEncoding()&15);require(extent>0&&(expectedStart==null||start.address()==expectedStart)&&map.region(start.address(),extent).exec()&&map.region(start.address(),extent).material(start.address(),extent),"Native FDE executable function range differs from index or mapping");
        map.execute(start.address());if(target==Target.T_LA||target==Target.T_MA)require((start.address()|extent)%4==0,"AArch64 FDE function interval not instruction aligned");
        Pointer language=null;
        if(cie.augmented()){
            long bytes=c.uleb();c.need(bytes);long end=c.pos+bytes;Cursor aug=in.cursor(c.pos,end);
            if(cie.lsdaEncoding()!=255&&bytes>0)language=pointer(aug,cie.lsdaEncoding(),map,address,file,start.address());
            require(aug.pos==end,"Native FDE augmentation lacks exact consumed extent");c.pos=end;
        }
        if(language!=null){require(!language.indirect(),"Native FDE LSDA indirection is outside selected direct table contract");if(language.address()!=0)map.file(language.address(),1);}
        List<Object> rules=program(in,map,target,c,address,file,cie.codeAlign(),cie.dataAlign(),start.address(),extent,cie.pointerEncoding());
        Map<String,Object> actual=Json.obj("kind","LINKED_DWARF_FDE","fde",num(address),"cie",num(cieAddress),"record_bytes",num(length+4),"function",num(start.address()),"bytes",num(extent),"code_alignment",num(cie.codeAlign()),"data_alignment",Long.toString(cie.dataAlign()),"return_register",num(cie.ra()),"pointer_encoding",num(cie.pointerEncoding()),"personality",cie.personality()==null?null:pointerWire(cie.personality()),"lsda",language==null?null:pointerWire(language),"initial_rules",cie.initialRules(),"rules",rules);
        if(language!=null&&language.address()!=0)actual.put("language_table",language(in,map,target,language.address(),extent));return actual;
    }
    private static Cie cie(Bytes in,Mapping map,Target target,long address){
        long file=map.file(address,8),length=in.u32(file);require(length>=4&&length<0xfffffff0L&&in.u32(file+4)==0,"Native DWARF CIE identifier/length differs");map.file(address,length+4);Cursor c=in.cursor(file+8,file+4+length);
        int version=c.u8();require(Set.of(1,3,4).contains(version),"Unadopted linked DWARF CIE version");String augmentation=c.string();
        if(version==4)require(c.u8()==8&&c.u8()==0,"Native DWARF CIE address/segment selector geometry differs");
        if(augmentation.equals("eh"))throw unsupported("Unadopted obsolete native DWARF eh augmentation");
        long codeAlign=c.uleb(),dataAlign=c.sleb();int ra=version==1?c.u8():integer(c.uleb());require(codeAlign>0&&codeAlign<=16&&dataAlign!=0&&dataAlign>=-64&&dataAlign<=64&&ra==returnRegister(target),"Native DWARF code/data alignment or RA register differs from target");
        int encoding=0,lsda=255;Pointer personality=null;boolean augmented=augmentation.startsWith("z");
        if(augmented){
            long bytes=c.uleb();c.need(bytes);long end=c.pos+bytes;Cursor aug=in.cursor(c.pos,end);Set<Character> seen=new HashSet<>();
            for(int i=1;i<augmentation.length();i++){
                char feature=augmentation.charAt(i);require(seen.add(feature),"Duplicate native DWARF CIE augmentation feature");switch(feature){
                    case 'R'->{encoding=aug.u8();require((encoding&0x80)==0&&encoding!=255,"Unadopted FDE start pointer encoding");}
                    case 'L'->lsda=aug.u8();
                    case 'P'->{int p=aug.u8();personality=pointer(aug,p,map,address,file,0);if(personality.address()!=0){if(personality.indirect())map.file(personality.address(),8);else map.execute(personality.address());}}
                    case 'S'->{ /* signal-frame courtesy marker; no augmentation bytes */ }
                    default->throw unsupported("Unknown linked DWARF CIE augmentation field "+feature);
                }
            }
            require(aug.pos==end,"Native CIE augmentation length differs from actual features");c.pos=end;
        }else require(augmentation.isEmpty(),"Unadopted unbounded linked DWARF CIE augmentation");
        List<Object> rules=program(in,map,target,c,address,file,codeAlign,dataAlign,0,0,encoding);
        return new Cie(address,codeAlign,dataAlign,ra,encoding,lsda,augmented,personality,rules);
    }
    static List<Map<String,Object>> dwarfSection(Bytes in,Mapping map,Target target,long address,long size,Set<Long> indexed){
        List<Map<String,Object>> frames=new ArrayList<>();long file=size==0?0:map.file(address,size),p=0;Set<Long> cies=new HashSet<>();
        while(p<size){in.step();require(size-p>=4,"Truncated linked DWARF CFI record");long length=in.u32(file+p);if(length==0){p+=4;while(p<size){require(in.u8(file+p)==0,"Nonzero bytes after linked DWARF zero terminator");p++;}break;}
            require(length>=4&&length<0xfffffff0L&&length<=size-p-4,"Linked DWARF32 record extent differs");long record=address+p,id=in.u32(file+p+4);
            if(id==0){cie(in,map,target,record);cies.add(record);}else{require(id<=record+4-address&&cies.contains(record+4-id),"Linked FDE does not reference a preceding actual CIE in section");if(indexed==null||!indexed.contains(record))frames.add(dwarfFde(in,map,target,record,null));}
            p+=length+4;
        }
        return frames;
    }
    static Map<String,Object> language(Bytes in,Mapping map,Target target,long address,long expectedFragment){
        Region r=map.ordered.stream().filter(candidate->candidate.material(address,8)).findFirst().orElse(null);if(r==null)return Json.obj("kind","FOREIGN_LANGUAGE_DATA_UNAVAILABLE","address",num(address),"provider_proof_required",true);
        long magicFile=r.fileAt(address);boolean owned=Arrays.equals(Arrays.copyOfRange(in.bytes,integer(magicFile),integer(magicFile+8)),new byte[]{'A','I','C','N','E','H','1',0});
        if(!owned)return Json.obj("kind","FOREIGN_LANGUAGE_TABLE","address",num(address),"provider_proof_required",true);
        require(!r.write()&&address%(target==Target.T_WX||target==Target.T_WA?4:8)==0,"Linked owned exception table alignment or mutability differs");
        long file=map.file(address,64);require(in.u32(file+8)==1&&in.u32(file+12)==64&&in.u32(file+20)==0&&in.u32(file+44)==0,"Linked owned exception table version/flags differ");
        long size=in.u32(file+16),function=in.u32(file+24),fragmentOffset=in.u32(file+28),fragment=in.u32(file+32),sites=in.u32(file+36),actions=in.u32(file+40),functionId=in.bits64(file+48),ordinal=in.bits64(file+56);
        require(function>0&&fragment>0&&fragmentOffset<=function&&fragment<=function-fragmentOffset&&(expectedFragment<0||fragment==expectedFragment)&&functionId!=0&&ordinal!=0&&size==64+32*sites+24*actions,"Linked owned exception table actual function/fragment identity or extent differs");map.file(address,size);
        List<Object> siteRows=new ArrayList<>(),actionRows=new ArrayList<>();long previous=0,p=file+64;
        for(long i=0;i<sites;i++,p+=32){in.step();long begin=in.u32(p),end=in.u32(p+4),landing=in.u32(p+8),action=in.u32(p+12),scope=in.bits64(p+16);require(begin>=previous&&end>begin&&end<=fragment&&landing<fragment&&action<actions&&scope!=0&&in.u32(p+24)==0&&in.u32(p+28)==0,"Linked owned exception protected range/landing/action/scope differs");
            if(target==Target.T_LA||target==Target.T_WA||target==Target.T_MA)require((begin|end|landing)%4==0,"Linked AArch64 exception location not instruction aligned");previous=end;siteRows.add(Json.obj("start",num(begin),"end",num(end),"landing",num(landing),"action",num(action),"scope",num(scope)));}
        for(long i=0;i<actions;i++,p+=24){in.step();long kind=in.u32(p),mapping=in.bits64(p+8),type=in.bits64(p+16);require(kind<=2&&in.u32(p+4)==0&&(kind==1?mapping!=0&&type!=0:mapping==0&&type==0),"Linked owned exception action/mapping/payload differs");actionRows.add(Json.obj("kind",num(kind),"mapping",num(mapping),"payload_type",num(type)));}
        require(p==file+size,"Linked owned exception table bytes not completely consumed");return Json.obj("kind","AICNEH1","address",num(address),"bytes",num(size),"function_bytes",num(function),"fragment_offset",num(fragmentOffset),"fragment_bytes",num(fragment),"function_id",num(functionId),"plan_ordinal",num(ordinal),"sites",siteRows,"actions",actionRows,"sha256",in.hash(file,size));
    }
    private static Pointer pointer(Cursor c,int encoding,Mapping map,long record,long file,long function){
        require(encoding!=255,"Omitted native DWARF pointer accessed");int application=encoding&0x70,form=encoding&15;
        if(application==0x50){long va=record+c.pos-file,aligned=round(va,8);c.need(aligned-va);c.pos+=aligned-va;}
        long field=record+c.pos-file,value=scalar(c,form);if(value==0)return new Pointer(0,(encoding&0x80)!=0);
        long result=switch(application){case 0,0x50->value;case 0x10->add(field,value);case 0x40->{require(function>0,"DWARF function-relative pointer lacks actual function base");yield add(function,value);}
            case 0x20,0x30->throw unsupported("Native DWARF pointer lacks independently established text/data-relative base");default->throw unsupported("Unknown native DWARF pointer application");};
        require(result>=0,"Native DWARF pointer wraps actual mapped address domain");return new Pointer(result,(encoding&0x80)!=0);
    }
    private static Map<String,Object> pointerWire(Pointer p){return Json.obj("address",num(p.address()),"indirect",p.indirect());}
    private static long scalar(Cursor c,int form){return switch(form){case 0,4->c.u64();case 1->c.uleb();case 2->c.u16();case 3->c.u32();case 8,12->c.bits64();case 9->c.sleb();case 10->(short)c.u16();case 11->(int)c.u32();default->throw unsupported("Unknown native DWARF scalar encoding");};}
    private static int returnRegister(Target target){return switch(target){case T_LX,T_MX->16;case T_LA,T_MA->30;case T_LR->1;default->throw bad("Native DWARF target differs");};}
    private static int register(Target target,long reg){long maximum=switch(target){case T_LX,T_MX->127;case T_LA,T_MA->255;case T_LR->8191;default->0;};require(reg<=maximum,"Native DWARF register column outside selected architecture domain");return integer(reg);}
    private static List<Object> program(Bytes in,Mapping map,Target target,Cursor c,long record,long file,long codeAlign,long dataAlign,long start,long extent,int pointerEncoding){
        List<Object> rows=new ArrayList<>();long pc=0;int depth=0;
        while(c.pos<c.end){
            in.step();long offset=c.pos-file;int op=c.u8(),family=op&0xc0;long advance=0;List<Object> operands=new ArrayList<>();
            if(family==0x40){advance=mul(op&63,codeAlign);require(advance>0,"DWARF compact advance is zero");}
            else if(family==0x80){operands.add(num(register(target,op&63)));operands.add(Long.toString(Math.multiplyExact(c.uleb(),dataAlign)));}
            else if(family==0xc0)operands.add(num(register(target,op&63)));
            else switch(op){
                case 0->{continue;}
                case 1->{Pointer p=pointer(c,pointerEncoding,map,record,file,start);require(!p.indirect()&&p.address()>=start&&p.address()-start>=pc,"DWARF set_loc points backwards or outside direct range");advance=p.address()-start-pc;}
                case 2->advance=mul(c.u8(),codeAlign);case 3->advance=mul(c.u16(),codeAlign);case 4->advance=mul(c.u32(),codeAlign);
                case 5,20->{operands.add(num(register(target,c.uleb())));operands.add(Long.toString(Math.multiplyExact(c.uleb(),dataAlign)));}
                case 6,7,8,13->operands.add(num(register(target,c.uleb())));
                case 9->{operands.add(num(register(target,c.uleb())));operands.add(num(register(target,c.uleb())));}
                case 10->{require(depth<1024,"Native CFI remembered-state depth exceeds structural bound");depth++;}
                case 11->{require(depth>0,"Unbalanced linked native CFI restore_state");depth--;}
                case 12->{operands.add(num(register(target,c.uleb())));operands.add(num(c.uleb()));}
                case 14,0x2e->operands.add(num(c.uleb()));
                case 15->operands.add(expression(in,c));
                case 16,22->{operands.add(num(register(target,c.uleb())));operands.add(expression(in,c));}
                case 17,18,21->{operands.add(num(register(target,c.uleb())));operands.add(Long.toString(Math.multiplyExact(c.sleb(),dataAlign)));}
                case 19->operands.add(Long.toString(Math.multiplyExact(c.sleb(),dataAlign)));
                case 0x2f->{operands.add(num(register(target,c.uleb())));operands.add(Long.toString(Math.negateExact(Math.multiplyExact(c.uleb(),dataAlign))));}
                default->throw unsupported("Unadopted linked native CFI operation "+op);
            }
            require(advance<=extent-pc,"Native DWARF CFI PC exceeds actual function range");pc+=advance;rows.add(Json.obj("byte_offset",num(offset),"opcode",num(op),"pc_offset",num(pc),"operands",operands));
        }
        require(depth==0,"Linked native DWARF remember/restore state not balanced");return rows;
    }
    /** Check exact bounded DWARF expression operand grammar without evaluating foreign unwind code. */
    private static Map<String,Object> expression(Bytes in,Cursor outer){
        long length=outer.uleb();outer.need(length);long begin=outer.pos,end=begin+length;Cursor c=in.cursor(begin,end);Set<Long> boundaries=new HashSet<>();List<Long> branches=new ArrayList<>();
        while(c.pos<end){in.step();boundaries.add(c.pos);int op=c.u8();if(op>=0x30&&op<=0x6f)continue;if(op>=0x70&&op<=0x8f){c.sleb();continue;}
            switch(op){
                case 0x03,0x0e,0x0f->c.bits64();case 0x08,0x09,0x15,0x94,0x95->c.u8();case 0x0a,0x0b,0x98->c.u16();case 0x0c,0x0d,0x99->c.u32();case 0x10,0x23,0x90,0x93,0xa1,0xa2->c.uleb();case 0x11,0x91->c.sleb();
                case 0x28,0x2f->{int delta=(short)c.u16();branches.add(add(c.pos,delta));}
                case 0x92->{c.uleb();c.sleb();}case 0x9d->{c.uleb();c.uleb();}
                case 0x9e,0xa3->{long n=c.uleb();c.need(n);c.pos+=n;}
                case 0x06,0x12,0x13,0x14,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20,0x21,0x22,0x24,0x25,0x26,0x27,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x96,0x97,0x9b,0x9c,0x9f->{ }
                default->throw unsupported("Unadopted native DWARF expression operation "+op);
            }
        }
        boundaries.add(end);for(long branch:branches)require(boundaries.contains(branch),"Native DWARF expression branch does not identify an instruction boundary");outer.pos=end;return Json.obj("bytes",num(length),"sha256",in.hash(begin,length),"consumer_expression_proof_required",true);
    }
}
