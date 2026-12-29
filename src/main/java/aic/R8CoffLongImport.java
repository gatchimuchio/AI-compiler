package aic;

import aic.R8Product.Target;
import aic.R8SymbolJson.Checkpoint;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Bounded observation of conventional COFF import-object .idata descriptors and thunk records. */
final class R8CoffLongImport {
    private R8CoffLongImport() {}
    private record Section(int index,String name,int offset,int size,int relocations,int count){}
    private record Symbol(int index,String name,int section,long value,int storage){}
    private record Fix(int offset,Symbol target,int type){}
    private record ImportObject(long header,String name,byte[] bytes,List<Section> sections,Map<Integer,Symbol> symbols){}
    private record Descriptor(String symbol,String dll,long memberHeader){}
    private record ImportName(String name,Integer ordinal,int hint){}
    record Binding(String dll,String descriptor,long descriptorMember,long importMember,String pointerSymbol,String publicSymbol,
                   String importName,Integer ordinal,int hint) {
        List<String> indexedNames(){return publicSymbol==null?List.of(pointerSymbol):List.of(pointerSymbol,publicSymbol);}
        Map<String,Object> wire(){return Json.obj("dll",dll,"descriptor_symbol",descriptor,"descriptor_header_offset",descriptorMember,"member_header_offset",importMember,
                "pointer_symbol",pointerSymbol,"public_symbol",publicSymbol,"imported_name",importName,"ordinal",ordinal,"hint",hint,"eligible_symbols",indexedNames());}
    }
    static List<Binding> observe(Target target,byte[] archive,Map<String,Object> observed,Checkpoint check){
        require(target==Target.T_WX||target==Target.T_WA,"Long COFF import reader requires Windows target");
        List<ImportObject> objects=new ArrayList<>();Map<String,Descriptor> descriptors=new LinkedHashMap<>();
        for(java.lang.Object raw:Json.array(observed.get("members"))){
            check.check();Map<String,java.lang.Object> member=Json.object(raw);if(!"OBJECT".equals(member.get("member_kind")))continue;
            long offset=number(member.get("stored_payload_offset")),size=number(member.get("stored_payload_size"));require(offset>=0&&size>=0&&offset<=archive.length-size,"Long import archive member extent invalid");
            byte[] bytes=Arrays.copyOfRange(archive,(int)offset,(int)(offset+size));ImportObject object=parse(target,number(member.get("header_offset")),Json.text(member.get("name")),bytes,check);
            if(object.sections().stream().anyMatch(s->s.name().equals(".idata$4")||s.name().equals(".idata$5")))objects.add(object);
            for(Section section:object.sections())if(section.name().equals(".idata$2")){
                Symbol key=null;
                for(Symbol symbol:object.symbols().values())if(symbol.section()==section.index()&&symbol.value()==0&&symbol.storage()==2&&symbol.name().startsWith("__IMPORT_DESCRIPTOR_")){
                    require(key==null,"Ambiguous actual long import descriptor key");key=symbol;
                }
                if(key==null)continue; // Ordinary native .idata contribution, no fabricated import identity.
                require(section.size()==20&&section.offset()>0,"Long-form COFF import descriptor record extent differs");
                List<Fix> fixes=fixes(object,section);Fix name=fixAt(fixes,12),intFix=fixAt(fixes,0),iatFix=fixAt(fixes,16);require(fixes.size()==3&&intFix!=null&&name!=null&&iatFix!=null,"Long import descriptor missing exact thunk/name RVA fixups");
                int rva=target==Target.T_WX?3:2;for(Fix fix:fixes)require(fix.type()==rva,"Long import descriptor has non-RVA relocation");
                require(thunkTarget(object,intFix.target(),".idata$4")&&thunkTarget(object,iatFix.target(),".idata$5"),"Long import descriptor thunk targets do not identify actual INT/IAT sections");
                require(object.sections().stream().anyMatch(s->s.index()==name.target().section()&&s.name().equals(".idata$6")),"Long import descriptor DLL name target not actual .idata$6");
                String dll=dataString(object,name.target(),u32(object.bytes(),section.offset()+12),0);safeDll(dll);
                require(u32(object.bytes(),section.offset()+4)==0&&u32(object.bytes(),section.offset()+8)==0,"Long import descriptor has unadmitted timestamp/forwarder chain");
                Descriptor descriptor=new Descriptor(key.name(),dll,object.header());Descriptor prior=descriptors.putIfAbsent(key.name(),descriptor);
                require(prior==null||prior.dll().equals(dll),"Actual long-form import descriptor key maps to multiple DLLs");
            }
        }
        List<Binding> result=new ArrayList<>();Set<String> identities=new HashSet<>();
        Map<Long,Set<String>> indexed=new HashMap<>();for(java.lang.Object raw:Json.array(observed.get("primary_index"))){Map<String,java.lang.Object> row=Json.object(raw);indexed.computeIfAbsent(number(row.get("member_header_offset")),k->new HashSet<>()).add(Json.text(row.get("symbol")));}
        for(ImportObject object:objects){check.check();List<Symbol> descriptorRefs=object.symbols().values().stream().filter(s->s.section()==0&&s.name().startsWith("__IMPORT_DESCRIPTOR_")).toList();
            if(descriptorRefs.isEmpty())continue;
            List<Symbol> pointers=object.symbols().values().stream().filter(s->s.storage()==2&&s.section()>0&&s.name().startsWith("__imp_")&&section(object,s.section()).name().equals(".idata$5")).toList();
            if(pointers.isEmpty())continue;
            require(descriptorRefs.size()==1,"Actual long import thunk has ambiguous descriptor dependency");Descriptor descriptor=descriptors.get(descriptorRefs.get(0).name());require(descriptor!=null,"Long import thunk references missing actual DLL descriptor member");
            for(Symbol pointer:pointers){
                check.check();Section iat=section(object,pointer.section());require(pointer.value()%8==0&&pointer.value()<=iat.size()-8,"Long import pointer not a complete aligned IAT entry");
                List<Section> ints=object.sections().stream().filter(s->s.name().equals(".idata$4")&&s.size()==iat.size()).toList();require(ints.size()==1,"Ambiguous actual long-import INT association");
                ImportName a=entry(target,object,iat,(int)pointer.value()),b=entry(target,object,ints.get(0),(int)pointer.value());require(a.equals(b),"Long import INT/IAT encodings differ");
                String publicName=pointer.name().substring("__imp_".length());boolean definition=object.symbols().values().stream().anyMatch(s->s.name().equals(publicName)&&s.storage()==2&&s.section()>0);
                Set<String> names=indexed.getOrDefault(object.header(),Set.of());require(names.contains(pointer.name()),"Long import pointer is absent from actual native archive index");
                if(definition)require(names.contains(publicName),"Actual public long import thunk is absent from archive index");
                Binding actual=new Binding(descriptor.dll(),descriptor.symbol(),descriptor.memberHeader(),object.header(),pointer.name(),definition?publicName:null,a.name(),a.ordinal(),a.hint());
                require(identities.add(object.header()+"/"+pointer.index()),"Duplicate actual long-form import pointer binding");result.add(actual);
            }
        }
        return List.copyOf(result);
    }
    private static ImportName entry(Target target,ImportObject object,Section section,int slot){
        require(section.offset()>0,"Long import thunk does not have materialized source bytes");
        List<Fix> records=fixes(object,section);Fix fix=fixAt(records,slot);long bits=u64(object.bytes(),section.offset()+slot);
        if((bits&Long.MIN_VALUE)!=0){require(fix==null&&(bits&0x7fff_ffff_ffff_0000L)==0&&(bits&65535)!=0,"Malformed long-form ordinal import entry");return new ImportName(null,(int)(bits&65535),0);}
        require(fix!=null&&fix.type()==(target==Target.T_WX?3:2)&&bits>=0&&bits<=0xffffffffL&&fix.target().section()>0,"Long import name thunk lacks actual RVA fixup");
        Section data=section(object,fix.target().section());require(data.name().equals(".idata$6")&&data.offset()>0,"Long import name thunk points to wrong section");long relative=fix.target().value()+bits;
        require(relative>=0&&relative<=data.size()-3,"Long import hint/name target exceeds actual .idata$6");int pos=data.offset()+(int)relative;
        int hint=u16(object.bytes(),pos);String name=string(object.bytes(),pos+2,data.offset()+data.size());require(!name.isBlank(),"Long import name is empty");return new ImportName(name,null,hint);
    }
    private static ImportObject parse(Target target,long header,String name,byte[] bytes,Checkpoint check){
        range(bytes,0,20);int machine=target==Target.T_WX?0x8664:0xaa64;boolean big=u16(bytes,0)==0&&u16(bytes,2)==65535&&u16(bytes,4)==2;
        int head=big?56:20,stride=big?20:18;range(bytes,0,head);require(u16(bytes,big?6:0)==machine,"Long COFF import object target differs");
        if(big)require(Arrays.equals(Arrays.copyOfRange(bytes,12,28),HexFormat.of().parseHex("c7a1bad1eebaa94baf20faf66aa4dcb8")),"Long COFF import BigObj class differs");
        else require(u16(bytes,16)==0,"Long COFF import object optional image header present");
        long count=big?u32(bytes,44):u16(bytes,2),table=u32(bytes,big?48:8),symbolCount=u32(bytes,big?52:12);
        require(count>0&&count<=(bytes.length-head)/40,"Long COFF import section table extent invalid");
        int strings=0,stringEnd=0;if(symbolCount>0){require(table>=head+40*count&&table<=bytes.length-4&&symbolCount<=(bytes.length-table-4)/stride,"Long import primary symbol extent invalid");strings=(int)(table+symbolCount*stride);long size=u32(bytes,strings);require(size>=4&&size<=bytes.length-strings,"Long import symbol-string extent invalid");stringEnd=strings+(int)size;}
        List<Section> sections=new ArrayList<>();for(int i=0;i<count;i++){
            check.check();int p=head+40*i;String section=inline(bytes,p,8);if(section.startsWith("/")){long index=decimal(section.substring(1));require(strings>0&&index>=4&&index<stringEnd-strings,"Long import section name offset invalid");section=string(bytes,strings+(int)index,stringEnd);}
            int size=integer(u32(bytes,p+16)),offset=integer(u32(bytes,p+20)),relocs=integer(u32(bytes,p+24)),entries=u16(bytes,p+32);long flags=u32(bytes,p+36);
            if(offset!=0)range(bytes,offset,size);if(entries!=0){if((flags&0x01000000L)!=0){require(!section.startsWith(".idata$"),"Overflow COFF relocation count is outside exact long-import metadata profile");}
                else range(bytes,relocs,10L*entries);}
            sections.add(new Section(i+1,section,offset,size,relocs,entries));
        }
        Map<Integer,Symbol> symbols=new LinkedHashMap<>();for(long i=0;i<symbolCount;){check.check();int p=(int)(table+i*stride);String symbol;
            if(u32(bytes,p)==0){long index=u32(bytes,p+4);require(index>=4&&index<stringEnd-strings,"Long import symbol-name offset invalid");symbol=string(bytes,strings+(int)index,stringEnd);}else symbol=inline(bytes,p,8);
            int section=big?(int)u32(bytes,p+12):(short)u16(bytes,p+12),storage=bytes[p+(big?18:16)]&255,aux=bytes[p+(big?19:17)]&255;require(section>=-2&&section<=count&&aux<symbolCount-i,"Long import native symbol/auxiliary extent invalid");
            symbols.put((int)i,new Symbol((int)i,symbol,section,u32(bytes,p+8),storage));i+=1+aux;
        }
        return new ImportObject(header,name,bytes,List.copyOf(sections),symbols);
    }
    private static List<Fix> fixes(ImportObject object,Section section){List<Fix> fixes=new ArrayList<>();for(int i=0;i<section.count();i++){
        int p=section.relocations()+10*i,offset=integer(u32(object.bytes(),p)),index=integer(u32(object.bytes(),p+4)),type=u16(object.bytes(),p+8);Symbol symbol=object.symbols().get(index);
        require(symbol!=null&&offset<=section.size()-4,"Long import reloc references nonprimary symbol or exterior field");fixes.add(new Fix(offset,symbol,type));}return fixes;}
    private static Fix fixAt(List<Fix> fixes,int where){Fix actual=null;for(Fix fix:fixes)if(fix.offset()==where){require(actual==null,"Duplicate long import relocation field");actual=fix;}return actual;}
    private static Section section(ImportObject object,int index){require(index>0&&index<=object.sections().size(),"Long import section ordinal outside actual object");return object.sections().get(index-1);}
    private static boolean thunkTarget(ImportObject object,Symbol symbol,String expected){return symbol.section()>0?section(object,symbol.section()).name().equals(expected):symbol.section()==0&&symbol.name().equals(expected);}
    private static String dataString(ImportObject object,Symbol target,long addend,int prefix){Section section=section(object,target.section());long at=target.value()+addend+prefix;require(section.offset()>0&&at>=0&&at<section.size(),"Long import string field outside actual data section");return string(object.bytes(),section.offset()+(int)at,section.offset()+section.size());}
    private static String inline(byte[] bytes,int start,int size){int end=start;while(end<start+size&&bytes[end]!=0)end++;return decode(bytes,start,end-start);}
    private static String string(byte[] bytes,int start,int end){require(start>=0&&start<end&&end<=bytes.length,"Long import string offset invalid");int cursor=start;while(cursor<end&&bytes[cursor]!=0)cursor++;require(cursor<end&&cursor>start,"Long import string lacks bounded terminator");return decode(bytes,start,cursor-start);}
    private static String decode(byte[] bytes,int start,int size){try{return StandardCharsets.UTF_8.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT).onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes,start,size)).toString();}catch(java.nio.charset.CharacterCodingException e){throw invalid("Long import string is not valid UTF-8");}}
    private static void safeDll(String dll){require(!dll.isBlank()&&!dll.contains("/")&&!dll.contains("\\")&&!dll.contains(":")&&dll.codePoints().noneMatch(Character::isISOControl),"Invalid actual DLL basename in long import descriptor");}
    private static int u16(byte[] bytes,int p){range(bytes,p,2);return (bytes[p]&255)|((bytes[p+1]&255)<<8);}
    private static long u32(byte[] bytes,int p){range(bytes,p,4);return Integer.toUnsignedLong(u16(bytes,p)|(u16(bytes,p+2)<<16));}
    private static long u64(byte[] bytes,int p){range(bytes,p,8);return u32(bytes,p)|(u32(bytes,p+4)<<32);}
    private static void range(byte[] bytes,long offset,long size){require(offset>=0&&size>=0&&offset<=bytes.length-size,"Long-form COFF import field outside object extent");}
    private static int integer(long value){require(value>=0&&value<=Integer.MAX_VALUE,"Long import field exceeds addressable extent");return (int)value;}
    private static long decimal(String text){require(text.matches("[0-9]+"),"Malformed actual COFF long-name decimal offset");try{return Long.parseLong(text);}catch(NumberFormatException e){throw invalid("Long import name-offset overflow");}}
    private static long number(java.lang.Object raw){return new java.math.BigInteger(java.util.Objects.requireNonNull(raw).toString()).longValueExact();}
    private static void require(boolean condition,String detail){if(!condition)throw invalid(detail);}
    private static AicException invalid(String detail){return new AicException("E_LINK",detail);}
}
