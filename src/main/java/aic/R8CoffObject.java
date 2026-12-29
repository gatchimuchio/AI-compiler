package aic;

import aic.R8ObjectModel.Group;
import aic.R8ObjectModel.Plan;
import aic.R8ObjectModel.Range;
import aic.R8ObjectModel.Relocation;
import aic.R8ObjectModel.Section;
import aic.R8ObjectModel.Symbol;
import aic.R8ObjectModel.Written;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Direct Microsoft COFF relocatable object and separate structural readback. */
final class R8CoffObject {
    private static final int SECTION_HEADER=40,RELOCATION_BYTES=10,STANDARD_LIMIT=0xfeff;
    private static final long U32=0xffffffffL, COMDAT=0x1000L,OVERFLOW=0x01000000L,ALIGN_MASK=0x00f00000L;
    private static final long CODE=0x60000020L,RODATA=0x40000040L,DATA=0xc0000040L,BSS=0xc0000080L;
    private static final byte[] BIG_CLASS=HexFormat.of().parseHex("c7a1bad1eebaa94baf20faf66aa4dcb8");
    private static final Map<String,Integer> SELECTIONS=Map.of("NODUPLICATES",1,"ANY",2,"SAME_SIZE",3,"EXACT_MATCH",4,"ASSOCIATIVE",5,"LARGEST",6);
    private static final Map<String,Integer> WEAK_SEARCH=Map.of("NOLIBRARY",1,"LIBRARY",2,"ALIAS",3);
    private static final Set<String> WORD_BRANCH=Set.of("IMAGE_REL_ARM64_BRANCH26","IMAGE_REL_ARM64_BRANCH19","IMAGE_REL_ARM64_BRANCH14");
    private static final BigInteger ONE=BigInteger.ONE,ZERO=BigInteger.ZERO;
    private R8CoffObject(){}
    private record Geometry(int width,int span,BigInteger mask,List<Slice> slices){}
    private record Slice(int bit,int width,int valueBit){}
    private record Patch(Relocation relocation,int code,int symbolIndex,BigInteger encoded,Geometry geometry){}
    private record Primary(String id,String name,long value,int section,int type,int storage,String auxKind,int auxCount,
                           long size,int sectionAuxIndex,int selection,String fallback,int weakSearch,String fileName){}
    private record ResolvedPrimary(Primary value,int index,long nextFunction,int fallbackIndex){}
    private record SectionLayout(Section section,int index,long flags,long rawOffset,long relocationOffset,List<Patch> patches,byte[] raw,long checksum,int selection,int association){}
    private record Layout(boolean big,int stride,long symbolOffset,long symbolCount,long stringOffset,long fileSize,List<SectionLayout> sections,List<ResolvedPrimary> symbols,Map<String,Integer> sectionIndices,Map<String,Integer> symbolIndices,Strings strings){}
    private static final class Strings {
        private final Map<String,Long> offsets=new LinkedHashMap<>();private long length=4;
        void collect(String name){byte[] bytes=nameBytes(name);if(bytes.length<=8||offsets.containsKey(name))return;offsets.put(name,length);length=add(length,add(bytes.length,1));u32(length,"COFF string table size");}
        long offset(String name){Long value=offsets.get(name);require(value!=null,"Missing COFF string table entry");return value;}
        void write(byte[] bytes,long base){put(bytes,base,4,length);for(var entry:offsets.entrySet())copy(bytes,add(base,entry.getValue()),nameBytes(entry.getKey()));}
    }
    private static final class Registry {
        static final Map<Target,Map<Integer,Map<String,Object>>> CODES=load();
        private static Map<Target,Map<Integer,Map<String,Object>>> load(){Map<Target,Map<Integer,Map<String,Object>>> all=new LinkedHashMap<>();all.put(Target.T_WX,new LinkedHashMap<>());all.put(Target.T_WA,new LinkedHashMap<>());
            var rows=R8Product.current().linesAsset("DP13_FinalRelocationRegistry.jsonl");require(rows.size()==100,"Frozen relocation population differs");
            for(var row:rows){Target target=Target.from(Json.text(row.get("target")));var map=all.get(target);if(map==null)continue;require("COFF".equals(row.get("format"))&&map.putIfAbsent(integer(row.get("code")),row)==null,"Duplicate or foreign COFF relocation code");}
            return Map.copyOf(all);
        }
    }
    static Written write(Plan plan,R8SymbolJson.Checkpoint check){
        Target target=plan.target();machine(target);Layout layout=layout(plan,check);byte[] bytes=new byte[bounded(layout.fileSize(),plan.maximumBytes(),"COFF artifact size")];
        check.check();writeHeader(bytes,target,layout);for(SectionLayout section:layout.sections()){
            check.check();writeSection(bytes,layout,section);if(section.raw()!=null&&section.raw().length!=0)copy(bytes,section.rawOffset(),section.raw());
            long offset=section.relocationOffset();if(section.patches().size()>=65535){put(bytes,offset,4,add(section.patches().size(),1));offset=add(offset,RELOCATION_BYTES);}
            for(Patch patch:section.patches()){check.check();put(bytes,offset,4,patch.relocation().offset());put(bytes,offset+4,4,patch.symbolIndex());put(bytes,offset+8,2,patch.code());offset+=RELOCATION_BYTES;}
        }
        for(ResolvedPrimary symbol:layout.symbols()){check.check();writeSymbol(bytes,layout,symbol);}
        layout.strings().write(bytes,layout.stringOffset());
        Map<String,Range> file=new LinkedHashMap<>(),virtual=new LinkedHashMap<>();List<Map<String,Object>> sections=new ArrayList<>(),symbols=new ArrayList<>(),relocs=new ArrayList<>(),nativeRelocs=new ArrayList<>();
        for(SectionLayout s:layout.sections()){
            check.check();file.put(s.section().id(),new Range(s.rawOffset(),s.raw()==null?0:s.raw().length));virtual.put(s.section().id(),new Range(0,s.section().logicalSize()));
            sections.add(sectionMap(s.index(),s.section().name(),s.section().logicalSize(),s.rawOffset(),s.raw()==null?0:s.raw().length,s.relocationOffset(),s.flags(),s.section().alignment(),s.checksum(),s.selection(),s.association(),s.patches().size(),s.raw()==null?null:sha(s.raw())));
            long recordOffset=s.relocationOffset()+(s.patches().size()>=65535?RELOCATION_BYTES:0);
            for(Patch patch:s.patches()){
                check.check();Map<String,Object> record=relocationMap(s.index(),patch.relocation().offset(),patch.symbolIndex(),patch.code(),patch.relocation().kind(),patch.encoded());relocs.add(record);
                Map<String,Object> nativeRecord=Json.obj("record_offset",n(recordOffset),"section_id",s.section().id(),"VirtualAddress",n(patch.relocation().offset()),"SymbolTableIndex",n(patch.symbolIndex()),"Type",n(patch.code()));
                nativeRelocs.add(Json.obj("intent_id",patch.relocation().id(),"records",List.of(nativeRecord),"logical_addend",patch.relocation().addend().toString(),"implicit_encoded_value",patch.encoded().toString(),"pc_anchor",patch.relocation().pcAnchor(),"calculation",patch.relocation().row().get("calculation"),"field_mask",patch.geometry().mask().toString(),"field_span_bytes",n(patch.geometry().span())));recordOffset+=RELOCATION_BYTES;
            }
        }
        for(ResolvedPrimary symbol:layout.symbols())symbols.add(symbolMap(symbol.index(),symbol.value().name(),symbol.value().value(),symbol.value().section(),symbol.value().type(),symbol.value().storage(),symbol.value().auxCount(),expectedAux(symbol,layout)));
        Map<String,Object> observation=observation(target,layout.big(),layout.fileSize(),layout.symbolOffset(),layout.symbolCount(),layout.strings().length,sections,symbols,relocs);
        return new Written(bytes,observation,layout.sectionIndices(),layout.symbolIndices(),file,virtual,nativeRelocs);
    }
    private static Layout layout(Plan plan,R8SymbolJson.Checkpoint check){
        List<Section> orderedSections=orderedSections(plan.sections());int count=orderedSections.size();require(count>0,"COFF requires actual section population");boolean big=count>STANDARD_LIMIT;if(big&&!plan.bigObjVerified())throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual target BigObj linker acceptance is unverified");
        int stride=big?20:18,header=big?56:20;long cursor=add(header,multiply(count,SECTION_HEADER));bounded(cursor,plan.maximumBytes(),"COFF section table");
        Map<String,Integer> sectionIndices=new LinkedHashMap<>();Map<String,Section> sectionById=new LinkedHashMap<>();
        for(Section section:orderedSections){check.check();require(sectionIndices.putIfAbsent(section.id(),sectionIndices.size()+1)==null,"Duplicate COFF section identity");sectionById.put(section.id(),section);sectionFlags(section);u32(section.logicalSize(),"COFF logical section extent");if(!section.zeroFill())require(section.logicalSize()<=plan.maximumBytes(),"COFF materialized section exceeds object bound");}
        List<ResolvedPrimary> symbols=primarySymbols(plan,orderedSections,sectionIndices,sectionById,check);Map<String,Integer> symbolIndices=new LinkedHashMap<>();long symbolCount=0;
        for(ResolvedPrimary symbol:symbols){check.check();Primary p=symbol.value();if(p.id()!=null)require(symbolIndices.putIfAbsent(p.id(),symbol.index())==null,"Duplicate COFF primary symbol identity");if(p.auxKind().equals("SECTION"))require(symbolIndices.putIfAbsent(orderedSections.get(p.section()-1).id(),symbol.index())==null,"Duplicate COFF structural section identity");symbolCount=add(symbolCount,1+p.auxCount());}
        u32(symbolCount,"COFF primary plus auxiliary count");Strings strings=new Strings();for(Section section:orderedSections)strings.collect(section.name());for(ResolvedPrimary symbol:symbols)strings.collect(symbol.value().name());
        for(Section section:orderedSections)if(nameBytes(section.name()).length>8)require(strings.offset(section.name())<=9_999_999L,"COFF long section name offset exceeds seven digits");
        Map<String,List<Relocation>> bySection=new LinkedHashMap<>();for(Section section:orderedSections)bySection.put(section.id(),new ArrayList<>());
        validatePagePairs(plan,check);Set<String> relocationIds=new HashSet<>();for(Relocation reloc:plan.relocations()){
            check.check();require(relocationIds.add(reloc.id())&&bySection.containsKey(reloc.sectionId())&&symbolIndices.containsKey(reloc.targetId()),"COFF relocation missing section, primary or unique intent");bySection.get(reloc.sectionId()).add(reloc);
        }
        List<SectionLayout> sections=new ArrayList<>();for(Section section:orderedSections){
            check.check();int index=sectionIndices.get(section.id());byte[] raw=section.raw();List<Relocation> relocs=bySection.get(section.id());require(raw!=null||relocs.isEmpty(),"COFF zero-fill cannot contain physical relocation fields");
            relocs.sort(Comparator.comparingLong(Relocation::offset).thenComparingInt(Relocation::pairOrder).thenComparing(Relocation::id));List<Patch> patches=new ArrayList<>();Map<Long,Integer> patchBits=new HashMap<>();
            for(Relocation relocation:relocs){check.check();Patch patch=patch(plan.target(),relocation,raw,symbolIndices.get(relocation.targetId()));checkOverlap(patchBits,relocation.offset(),patch.geometry());apply(raw,relocation.offset(),patch.geometry(),patch.encoded());patches.add(patch);}
            long rawOffset=0;if(raw!=null&&raw.length!=0){cursor=align(cursor,4);rawOffset=cursor;cursor=add(cursor,raw.length);}
            Group group=section.group();int selection=group==null?0:selection(group.selection()),association=group!=null&&selection==5?sectionIndices.get(group.parentSectionId()):index;
            long flags=sectionFlags(section)|(group==null?0:COMDAT)|(patches.size()>=65535?OVERFLOW:0);sections.add(new SectionLayout(section,index,flags,rawOffset,0,List.copyOf(patches),raw,crc(raw,check),selection,association));
        }
        List<SectionLayout> finalized=new ArrayList<>();for(SectionLayout section:sections){check.check();long relocationOffset=0;if(!section.patches().isEmpty()){
            cursor=align(cursor,4);relocationOffset=cursor;long records=add(section.patches().size(),section.patches().size()>=65535?1:0);u32(records,"COFF extended relocation record count");cursor=add(cursor,multiply(records,RELOCATION_BYTES));}
            finalized.add(new SectionLayout(section.section(),section.index(),section.flags(),section.rawOffset(),relocationOffset,section.patches(),section.raw(),section.checksum(),section.selection(),section.association()));
        }
        cursor=align(cursor,4);long symbolOffset=cursor,stringOffset=add(cursor,multiply(symbolCount,stride)),size=add(stringOffset,strings.length);u32(symbolOffset,"COFF symbol table position");bounded(size,plan.maximumBytes(),"COFF artifact size");
        return new Layout(big,stride,symbolOffset,symbolCount,stringOffset,size,List.copyOf(finalized),symbols,Map.copyOf(sectionIndices),Map.copyOf(symbolIndices),strings);
    }
    private static List<Section> orderedSections(List<Section> input){
        Map<String,Section> byId=new LinkedHashMap<>();for(Section section:input)require(byId.putIfAbsent(section.id(),section)==null,"Duplicate COFF section identity");
        List<Section> result=new ArrayList<>();Set<String> emitted=new HashSet<>();for(Section section:input){List<Section> chain=new ArrayList<>();Set<String> active=new HashSet<>();Section next=section;
            while(!emitted.contains(next.id())){require(active.add(next.id()),"COFF associative COMDAT cycle");chain.add(next);Group group=next.group();if(group==null||group.parentSectionId()==null)break;next=byId.get(group.parentSectionId());require(next!=null&&next.group()!=null,"Missing associative COFF parent");}
            for(int i=chain.size()-1;i>=0;i--){Section item=chain.get(i);if(emitted.add(item.id()))result.add(item);}
        }return List.copyOf(result);
    }
    private static List<ResolvedPrimary> primarySymbols(Plan plan,List<Section> orderedSections,Map<String,Integer> indices,Map<String,Section> bySection,R8SymbolJson.Checkpoint check){
        Map<String,Symbol> byId=new LinkedHashMap<>();Map<String,Symbol> sectionSymbols=new LinkedHashMap<>();Set<String> selected=new HashSet<>();
        for(Symbol symbol:plan.symbols()){
            check.check();require(byId.putIfAbsent(symbol.id(),symbol)==null,"Duplicate logical COFF symbol ID");nameBytes(symbol.name());
            if(symbol.kind().equals("SECTION")){require("SECTION".equals(symbol.definition())&&bySection.containsKey(symbol.sectionId())&&"LOCAL".equals(symbol.binding())&&symbol.offset()==0&&symbol.name().equals(bySection.get(symbol.sectionId()).name()),"Supplied COFF section symbol differs from structural section");require(sectionSymbols.putIfAbsent(symbol.sectionId(),symbol)==null,"Duplicate structural section symbol");}
        }
        List<Primary> ordered=new ArrayList<>();for(Section section:orderedSections){
            check.check();int index=indices.get(section.id());Group group=section.group();int code=group==null?0:selection(group.selection()),association=index;
            if(group!=null){
                require(group.keySymbolId()!=null&&byId.containsKey(group.keySymbolId()),"COFF COMDAT missing exact key symbol");
                if(code==5){Integer parent=indices.get(group.parentSectionId());require(parent!=null&&parent<index&&bySection.get(group.parentSectionId()).group()!=null,"COFF associative COMDAT parent must precede child and be COMDAT");association=parent;}
                else require(group.parentSectionId()==null,"Nonassociative COMDAT has parent");
            }
            Symbol supplied=sectionSymbols.get(section.id());if(supplied!=null)selected.add(supplied.id());
            ordered.add(new Primary(supplied==null?null:supplied.id(),section.name(),0,index,0,3,"SECTION",1,section.logicalSize(),association,code,null,0,null));
            if(group!=null){Symbol key=byId.get(group.keySymbolId());require(key!=null&&!key.kind().equals("SECTION")&&"SECTION".equals(key.definition())&&section.id().equals(key.sectionId())&&selected.add(key.id()),"COFF group key is not an actual unique symbol in its section");ordered.add(primary(key,indices,bySection,plan));}
        }
        for(Symbol symbol:plan.symbols())if(selected.add(symbol.id())){check.check();ordered.add(primary(symbol,indices,bySection,plan));}
        Map<String,Integer> actualIndices=new LinkedHashMap<>();List<Integer> offsets=new ArrayList<>();long cursor=0;for(Primary p:ordered){check.check();int offset=bounded(cursor,Integer.MAX_VALUE,"COFF primary index");offsets.add(offset);if(p.id()!=null)actualIndices.put(p.id(),offset);cursor=add(cursor,1+p.auxCount());}
        long[] successors=new long[ordered.size()];long nextDefined=0;for(int i=ordered.size()-1;i>=0;i--){successors[i]=nextDefined;Primary p=ordered.get(i);if(p.type()==0x20&&p.section()>0)nextDefined=offsets.get(i);}
        List<ResolvedPrimary> resolved=new ArrayList<>();for(int i=0;i<ordered.size();i++){
            check.check();Primary p=ordered.get(i);long next=0;int fallback=0;
            if(p.auxKind().equals("FUNCTION"))next=successors[i];
            if(p.auxKind().equals("WEAK")){require(actualIndices.containsKey(p.fallback())&&!Objects.equals(p.id(),p.fallback()),"COFF weak fallback is missing or self-referential");Symbol fallbackSymbol=byId.get(p.fallback());require(fallbackSymbol!=null&&!Set.of("SECTION","FILE").contains(fallbackSymbol.kind())&&(p.type()==0x20)==fallbackSymbol.kind().equals("FUNCTION"),"COFF weak fallback native type differs");fallback=actualIndices.get(p.fallback());Set<String> chain=new HashSet<>();String from=p.id();while(from!=null){require(chain.add(from),"COFF weak external fallback cycle");Symbol candidate=byId.get(from);require(candidate!=null,"COFF weak fallback is dangling");from=candidate.weakFallbackSymbolId();}}
            resolved.add(new ResolvedPrimary(p,offsets.get(i),next,fallback));
        }
        return List.copyOf(resolved);
    }
    private static Primary primary(Symbol symbol,Map<String,Integer> indices,Map<String,Section> bySection,Plan plan){
        require(Set.of("LOCAL","GLOBAL","WEAK","IMPORT").contains(symbol.binding())&&Set.of("FUNCTION","OBJECT","TLS","FILE","NOTYPE").contains(symbol.kind()),"Unadmitted COFF primary symbol kind or binding");
        String name=symbol.name(),def=symbol.definition(),aux="NONE",fallback=null,fileName=null;int section=0,type=symbol.kind().equals("FUNCTION")?0x20:0,storage=symbol.binding().equals("LOCAL")?3:2,auxCount=0,weakSearch=0;long value=0,size=symbol.size();
        boolean weak="WEAK".equals(symbol.binding()),file=symbol.kind().equals("FILE");require(symbol.size()>=0&&(symbol.offset()>=0||def.equals("ABSOLUTE")),"Negative COFF symbol offset/extent");
        if(file){
            require(symbol.binding().equals("LOCAL")&&name.equals(".file")&&symbol.sectionId()==null&&symbol.offset()==0&&symbol.weakFallbackSymbolId()==null,"Exact typed COFF file symbol required");
            fileName=Json.text(symbol.attributes().get("file_name"));byte[] fileBytes=nameBytes(fileName);require(!fileName.contains("/")&&!fileName.contains("\\")&&!fileName.contains(":"),"COFF file evidence cannot expose private paths");
            int stride=plan.sections().size()>STANDARD_LIMIT?20:18;auxCount=(fileBytes.length+1+stride-1)/stride;require(auxCount>0&&auxCount<=255,"COFF file auxiliary count exceeds u8");aux="FILE";section=-2;storage=103;
        }else switch(def){
            case "SECTION"->{require(symbol.sectionId()!=null&&indices.containsKey(symbol.sectionId()),"COFF symbol missing actual section");section=indices.get(symbol.sectionId());Section backing=bySection.get(symbol.sectionId());value=symbol.offset();require(value<=backing.logicalSize()&&symbol.size()<=backing.logicalSize()-value,"COFF symbol outside logical section extent");require(!symbol.binding().equals("IMPORT"),"Imported symbol cannot claim local definition");if(weak)require(backing.group()!=null&&symbol.weakFallbackSymbolId()==null,"Weak definition requires adopted COMDAT");}
            case "ABSOLUTE"->{require(symbol.sectionId()==null&&!weak&&!symbol.binding().equals("IMPORT"),"Invalid COFF absolute symbol");section=-1;require(symbol.absoluteValue().bitLength()<=32,"COFF absolute symbol exceeds native u32");value=symbol.absoluteValue().longValueExact();}
            case "UNDEFINED"->{require(symbol.sectionId()==null&&symbol.offset()==0&&symbol.size()==0&&!symbol.binding().equals("LOCAL"),"Undefined COFF symbol has local extent or value");if(weak){storage=105;aux="WEAK";auxCount=1;fallback=symbol.weakFallbackSymbolId();Integer code=WEAK_SEARCH.get(symbol.weakSearch());require(fallback!=null&&code!=null,"Exact COFF weak fallback/search required");weakSearch=code;}}
            case "COMMON"->{require(symbol.sectionId()==null&&symbol.offset()==0&&symbol.size()>0&&symbol.binding().equals("GLOBAL")&&type==0,"Invalid typed COFF common symbol");value=symbol.size();}
            default->throw invalid("Unadmitted COFF symbol definition "+def);
        }
        if(!aux.equals("WEAK"))require(symbol.weakFallbackSymbolId()==null&&symbol.weakSearch()==null,"Unexpected COFF weak auxiliary material");
        Object functionAux=symbol.attributes().get("function_aux");if(functionAux!=null){require(functionAux instanceof Boolean,"Typed function auxiliary selector required");if(Boolean.TRUE.equals(functionAux)){require(type==0x20&&section>0&&storage==2&&aux.equals("NONE"),"Function auxiliary requires defined ordinary external function");u32(size,"COFF function byte extent");aux="FUNCTION";auxCount=1;}}
        u32(value,"COFF symbol value");return new Primary(symbol.id(),name,value,section,type,storage,aux,auxCount,size,0,0,fallback,weakSearch,fileName);
    }
    private static long sectionFlags(Section section){
        String name=section.name();nameBytes(name);long flags;
        if(sectionName(name,".text")){flags=CODE;require(section.kind().equals("CODE"),"COFF text kind differs");}
        else if(sectionName(name,".rdata")){flags=RODATA;require(Set.of("RODATA","METADATA","EXCEPTION").contains(section.kind()),"COFF read-only section kind differs");}
        else if(sectionName(name,".data")){flags=DATA;require(section.kind().equals("DATA"),"COFF data kind differs");}
        else if(sectionName(name,".bss")){flags=BSS;require(section.kind().equals("BSS"),"COFF BSS kind differs");}
        else if(sectionName(name,".pdata")||sectionName(name,".xdata")){flags=RODATA;require(Set.of("UNWIND","EXCEPTION").contains(section.kind()),"COFF native unwind section kind differs");}
        else if(name.startsWith(".tls$AIC")){flags=DATA;require(section.kind().equals("TLS_DATA")&&!section.zeroFill(),"COFF TLS requires actual initialized template bytes including deterministic zeros");}
        else if(name.startsWith(".CRT$")&&name.length()>5){flags=RODATA;require(Set.of("INIT_ARRAY","FINI_ARRAY").contains(section.kind()),"COFF registered constructor/destructor contribution kind differs");}
        else throw invalid("Unadmitted COFF section name "+name);
        Set<String> expected=flags==CODE?Set.of("READ","EXECUTE"):flags==RODATA?Set.of("READ"):Set.of("READ","WRITE");require(section.permissions().equals(expected)&&section.zeroFill()==(flags==BSS),"COFF section permissions or zero-fill policy differs");
        long alignment=section.alignment();require(alignment>0&&alignment<=8192&&(alignment&(alignment-1))==0,"Unadmitted COFF alignment");return flags|((long)(Long.numberOfTrailingZeros(alignment)+1)<<20);
    }
    private static boolean sectionName(String name,String base){return name.equals(base)||name.startsWith(base+"$")&&name.length()>base.length()+1;}
    private static int selection(String value){Integer code=SELECTIONS.get(value);require(code!=null,"Unadmitted COFF COMDAT selection");return code;}
    private static void writeHeader(byte[] output,Target target,Layout layout){
        if(layout.big()){
            put(output,0,2,0);put(output,2,2,65535);put(output,4,2,2);put(output,6,2,machine(target));copy(output,12,BIG_CLASS);put(output,44,4,layout.sections().size());put(output,48,4,layout.symbolOffset());put(output,52,4,layout.symbolCount());
        }else{put(output,0,2,machine(target));put(output,2,2,layout.sections().size());put(output,8,4,layout.symbolOffset());put(output,12,4,layout.symbolCount());}
    }
    private static void writeSection(byte[] output,Layout layout,SectionLayout s){
        long base=add(layout.big()?56:20,multiply(s.index()-1,SECTION_HEADER));byte[] name=nameBytes(s.section().name());
        if(name.length<=8)copy(output,base,name);else copy(output,base,("/"+layout.strings().offset(s.section().name())).getBytes(StandardCharsets.US_ASCII));
        put(output,base+16,4,s.section().logicalSize());put(output,base+20,4,s.rawOffset());put(output,base+24,4,s.relocationOffset());put(output,base+32,2,Math.min(s.patches().size(),65535));put(output,base+36,4,s.flags());
    }
    private static void writeSymbol(byte[] output,Layout layout,ResolvedPrimary row){
        Primary symbol=row.value();int stride=layout.stride();long base=add(layout.symbolOffset(),multiply(row.index(),stride));byte[] name=nameBytes(symbol.name());if(name.length<=8)copy(output,base,name);else put(output,base+4,4,layout.strings().offset(symbol.name()));
        put(output,base+8,4,symbol.value());int sectionBytes=layout.big()?4:2;put(output,base+12,sectionBytes,symbol.section()<0?symbol.section()&(layout.big()?U32:65535L):symbol.section());put(output,base+12+sectionBytes,2,symbol.type());put(output,base+14+sectionBytes,1,symbol.storage());put(output,base+15+sectionBytes,1,symbol.auxCount());
        long aux=add(base,stride);switch(symbol.auxKind()){
            case "NONE"->{}case "SECTION"->{SectionLayout section=layout.sections().get(symbol.section()-1);put(output,aux,4,symbol.size());put(output,aux+4,2,Math.min(section.patches().size(),65535));put(output,aux+8,4,section.checksum());put(output,aux+12,2,symbol.sectionAuxIndex()&65535);put(output,aux+14,1,symbol.selection());if(layout.big())put(output,aux+16,2,symbol.sectionAuxIndex()>>>16);}
            case "FUNCTION"->{put(output,aux+4,4,symbol.size());put(output,aux+12,4,row.nextFunction());}
            case "WEAK"->{put(output,aux,4,row.fallbackIndex());put(output,aux+4,4,symbol.weakSearch());}
            case "FILE"->copy(output,aux,nameBytes(symbol.fileName()));default->throw invalid("Unknown COFF auxiliary record");
        }
    }
    private static Patch patch(Target target,Relocation relocation,byte[] raw,int symbolIndex){
        Map<String,Object> row=relocation.row();int code=integer(row.get("code"));Map<String,Object> actual=Registry.CODES.get(target).get(code);
        require(actual!=null&&relocation.kind().equals(actual.get("name"))&&target.id.equals(row.get("target"))&&row.get("geometry").equals(actual.get("geometry")),"Exact adopted COFF relocation row differs");
        Geometry geometry=geometry(actual);require(relocation.width()==geometry.width()&&relocation.mask().equals(geometry.mask())&&relocation.offset()<=raw.length-geometry.span(),"COFF relocation field geometry differs");
        BigInteger before=little(raw,relocation.offset(),geometry.span());require(before.and(geometry.mask()).signum()==0,"COFF implicit relocation field was not pristine zero");
        String kind=relocation.kind();BigInteger addend=relocation.addend(),encoded=addend;long bias=anchorBias(relocation);
        String fieldKind=Json.text(Json.object(actual.get("geometry")).get("field_kind"));
        if(fieldKind.equals("A64_WORD")){
            require(target==Target.T_WA&&relocation.offset()%4==0,"Unaligned ARM64 relocation instruction");int scale=armForm(target,actual,relocation.form(),before);
            require(relocation.pcAnchor().equals("INSTRUCTION_START")&&bias==0,"ARM64 instruction relocation has wrong PC anchor");
            if(WORD_BRANCH.contains(kind))encoded=exactQuotient(addend,4);
            else if(kind.equals("IMAGE_REL_ARM64_PAGEBASE_REL21")){
                // The COFF input imm21 carries byte A. The linker computes Page(S+A)-Page(P),
                // then divides the result by 4096 for the relocated ADRP instruction.
                encoded=addend;
            }else if(kind.equals("IMAGE_REL_ARM64_PAGEOFFSET_12A")||kind.equals("IMAGE_REL_ARM64_PAGEOFFSET_12L")){
                BigInteger low=addend.and(mask(12));encoded=exactQuotient(low,scale);
            }else require(kind.equals("IMAGE_REL_ARM64_REL21"),"Unadmitted ARM64 word relocation");
        }else{
            require(fieldKind.equals("WHOLE_LE_FIELD"),"Non-COFF relocation field kind");
            if(target==Target.T_WX&&code>=4&&code<=9){int nativeBias=code; // REL32 code4, REL32_n code4+n
                require(Set.of("NEXT_INSTRUCTION","FIELD_SITE").contains(relocation.pcAnchor()),"Wrong AMD64 relative PC anchor");
                if(relocation.pcAnchor().equals("NEXT_INSTRUCTION"))require(bias==nativeBias,"AMD64 REL32 suffix differs from actual next-PC distance");else require(bias==0,"Invalid AMD64 field-site bias");
                encoded=addend.add(BigInteger.valueOf(nativeBias-bias));
            }else if(kind.equals("IMAGE_REL_ARM64_REL32")){
                require(relocation.pcAnchor().equals("FIELD_SITE")&&bias==0,"ARM64 REL32 exact catalog field anchor required"); // native catalog supplies P+4 once
            }else require(relocation.pcAnchor().equals(Json.text(Json.object(actual.get("geometry")).get("pc_anchor")))&&bias==0,"COFF data relocation anchor differs from selected native kind");
        }
        // ADDR64 includes a signed mathematical A in a native 64-bit implicit word.
        // Preserve its two's-complement bits; the linker and image reader own final address S+A.
        if(Set.of("IMAGE_REL_AMD64_ADDR64","IMAGE_REL_ARM64_ADDR64").contains(kind)&&encoded.signum()<0){
            require(geometry.width()==64&&fits(encoded,64,true),"COFF ADDR64 signed implicit addend outside s64");
            encoded=encoded.add(ONE.shiftLeft(64));
        }
        require(fits(encoded,geometry.width(),signed(actual)),"COFF implicit addend outside exact native field range");
        return new Patch(relocation,code,symbolIndex,encoded,geometry);
    }
    private static void validatePagePairs(Plan plan,R8SymbolJson.Checkpoint check){
        if(plan.target()!=Target.T_WA)return;
        Map<String,List<Relocation>> groups=new LinkedHashMap<>();
        for(Relocation reloc:plan.relocations()){
            check.check();if(reloc.pairGroup()!=null)groups.computeIfAbsent(reloc.pairGroup(),k->new ArrayList<>()).add(reloc);
            require(!reloc.kind().equals("IMAGE_REL_ARM64_PAGEBASE_REL21")||reloc.pairGroup()!=null,"COFF ADRP lacks its actual page-address pair group");
        }
        for(List<Relocation> members:groups.values()){
            check.check();List<Relocation> high=members.stream().filter(r->r.kind().equals("IMAGE_REL_ARM64_PAGEBASE_REL21")).toList();
            List<Relocation> low=members.stream().filter(r->Set.of("IMAGE_REL_ARM64_PAGEOFFSET_12A","IMAGE_REL_ARM64_PAGEOFFSET_12L").contains(r.kind())).toList();
            if(high.isEmpty())continue;require(high.size()==1&&!low.isEmpty(),"COFF page-address pair group differs");Relocation first=high.get(0);
            for(Relocation last:low){check.check();require(first.sectionId().equals(last.sectionId())&&last.offset()>first.offset()&&first.targetId().equals(last.targetId())&&first.addend().equals(last.addend()),"COFF page-address pair source, target, or logical addend differs");}
        }
    }
    private static long anchorBias(Relocation reloc){return new BigInteger(Json.text(Json.object(reloc.intent().get("pc_anchor")).get("bias"))).longValueExact();}
    private static BigInteger exactQuotient(BigInteger value,long divisor){BigInteger[] qr=value.divideAndRemainder(BigInteger.valueOf(divisor));require(qr[1].signum()==0,"COFF scaled implicit addend cannot be represented exactly");return qr[0];}
    private static Geometry geometry(Map<String,Object> registry){
        var row=Json.object(registry.get("geometry"));String kind=Json.text(row.get("field_kind"));require(Set.of("A64_WORD","WHOLE_LE_FIELD").contains(kind),"Unadmitted COFF relocation geometry");
        BigInteger destination=ZERO,logical=ZERO;List<Slice> slices=new ArrayList<>();int width=0;
        for(Object value:Json.array(row.get("slices"))){Map<String,Object> s=Json.object(value);int bit=Math.addExact(Math.multiplyExact(integer(s.get("instruction_or_field_byte_offset")),8),integer(s.get("destination_bit_lsb"))),bits=integer(s.get("width")),v=integer(s.get("value_lsb"));
            require(bit>=0&&bits>0&&bits<=64&&bit<=64-bits&&v>=0&&v<=64-bits,"Invalid COFF relocation registry field span");BigInteger dest=mask(bits).shiftLeft(bit),src=mask(bits).shiftLeft(v);require(destination.and(dest).signum()==0&&logical.and(src).signum()==0,"Overlapping COFF relocation registry slices");destination=destination.or(dest);logical=logical.or(src);width+=bits;slices.add(new Slice(bit,bits,v));
        }
        require(width>0&&logical.equals(mask(width)),"COFF relocation logical field is incomplete");int span=kind.equals("A64_WORD")?4:(destination.bitLength()+7)/8;require(destination.bitLength()<=span*8,"COFF relocation outside physical span");return new Geometry(width,span,destination,List.copyOf(slices));
    }
    private static boolean signed(Map<String,Object> row){return Json.text(row.get("range_and_alignment")).startsWith("signed");}
    /** Validate the actual nonpatch word against the adopted instruction forms and derive exact load/store scale. */
    private static int armForm(Target target,Map<String,Object> row,String selected,BigInteger word){
        List<Object> allowed=Json.array(row.get("form_operand_binding"));Set<Integer> scales=new LinkedHashSet<>();for(Object item:allowed){String id=Json.text(item);if(selected!=null&&!selected.equals(id))continue;
            var form=R8MirForms.form(target,id);var w=Json.object(form.payload().get("word"));BigInteger base=hex(w.get("base")),fixed=hex(w.get("fixed_mask"));if(!word.and(fixed).equals(base))continue;
            if(id.equals("add.imm")&&word.testBit(22))continue;int scale=1;
            if(id.endsWith(".unsignedoff")){scale=switch(id.split("\\.")[1]){case "1"->1;case "2"->2;case "4","s"->4;case "8","d"->8;case "q"->16;default->throw invalid("Unadmitted ARM64 relocated load/store scale");};}
            scales.add(scale);
        }
        require(scales.size()==1,"Actual COFF ARM64 relocation word does not determine adopted form/scale");return scales.iterator().next();
    }
    private static void checkOverlap(Map<Long,Integer> occupied,long offset,Geometry geometry){
        for(Slice slice:geometry.slices())for(int n=0;n<slice.width();n++){
            int bit=slice.bit()+n;long at=add(offset,bit/8);int mask=1<<(bit%8),prior=occupied.getOrDefault(at,0);require((prior&mask)==0,"Overlapping COFF relocation patch fields");occupied.put(at,prior|mask);
        }
    }
    private static void apply(byte[] raw,long offset,Geometry geometry,BigInteger encoded){
        BigInteger before=little(raw,offset,geometry.span()),target=before,bits=encoded.and(mask(geometry.width()));
        for(Slice s:geometry.slices())target=target.or(bits.shiftRight(s.valueBit()).and(mask(s.width())).shiftLeft(s.bit()));
        require(before.xor(target).andNot(geometry.mask()).signum()==0,"COFF patch altered nonpatch bits");
        for(int i=0;i<geometry.span();i++)raw[Math.toIntExact(offset)+i]=target.shiftRight(i*8).byteValue();
    }
    private static BigInteger extract(byte[] raw,long offset,Geometry geometry,boolean signed){
        BigInteger physical=little(raw,offset,geometry.span()),value=ZERO;
        for(Slice s:geometry.slices())value=value.or(physical.shiftRight(s.bit()).and(mask(s.width())).shiftLeft(s.valueBit()));
        return signed&&value.testBit(geometry.width()-1)?value.subtract(ONE.shiftLeft(geometry.width())):value;
    }
    private static Map<String,Object> expectedAux(ResolvedPrimary row,Layout layout){Primary p=row.value();return switch(p.auxKind()){
        case "NONE"->Json.obj("kind","NONE");
        case "SECTION"->{SectionLayout s=layout.sections().get(p.section()-1);yield Json.obj("kind","SECTION","length",n(p.size()),"relocation_count",n(Math.min(s.patches().size(),65535)),"checksum",n(s.checksum()),"association",n(p.sectionAuxIndex()),"selection",n(p.selection()));}
        case "FUNCTION"->Json.obj("kind","FUNCTION","size",n(p.size()),"next_function",n(row.nextFunction()));
        case "WEAK"->Json.obj("kind","WEAK","fallback_index",n(row.fallbackIndex()),"search",n(p.weakSearch()));
        case "FILE"->Json.obj("kind","FILE","name",p.fileName());default->throw invalid("Unknown COFF auxiliary kind");
    };}
    private static Map<String,Object> observation(Target target,boolean big,long bytes,long symbolOffset,long symbolCount,long strings,List<Map<String,Object>> sections,List<Map<String,Object>> symbols,List<Map<String,Object>> relocations){
        return Json.obj("format","COFF","target",target.id,"machine",n(machine(target)),"header_kind",big?"BIGOBJ":"STANDARD","byte_length",n(bytes),"symbol_table_offset",n(symbolOffset),"symbol_entry_count",n(symbolCount),"string_table_size",n(strings),"sections",sections,"symbols",symbols,"relocations",relocations);
    }
    private static Map<String,Object> sectionMap(int index,String name,long size,long rawOffset,long rawSize,long relocOffset,long flags,long alignment,long crc,int selection,int association,long count,String digest){
        return Json.obj("index",n(index),"name",name,"logical_size",n(size),"raw_offset",n(rawOffset),"raw_size",n(rawSize),"relocation_offset",n(relocOffset),"relocation_count",n(count),"flags",n(flags),"alignment",n(alignment),"checksum",n(crc),"selection",n(selection),"association",n(association),"raw_sha256",digest==null?"ZERO_FILL":digest);
    }
    private static Map<String,Object> symbolMap(int index,String name,long value,int section,int type,int storage,int auxCount,Map<String,Object> aux){
        return Json.obj("index",n(index),"name",name,"value",n(value),"section_number",n(section),"type",n(type),"storage_class",n(storage),"aux_count",n(auxCount),"aux",aux);
    }
    private static Map<String,Object> relocationMap(int section,long offset,int symbol,int code,String kind,BigInteger implicit){
        return Json.obj("section_index",n(section),"offset",n(offset),"symbol_index",n(symbol),"type",n(code),"kind",kind,"implicit_encoded_value",implicit.toString());
    }
    private record ReadSection(int index,String name,long size,long rawOffset,long rawSize,long relocationOffset,long flags,long alignment,long relocationCount,long physicalCount,byte[] raw,long crc,int selection,int association){
        ReadSection withAux(int selection,int association){return new ReadSection(index,name,size,rawOffset,rawSize,relocationOffset,flags,alignment,relocationCount,physicalCount,raw,crc,selection,association);}
    }
    private record ReadSymbol(int index,String name,long value,int section,int type,int storage,int auxCount,String auxKind,Map<String,Object> aux,int fallback,long next){}
    /** Independent parser of actual COFF header, payload, primary and auxiliary symbol records and relocation fields. */
    static Map<String,Object> read(Target target,byte[] bytes,long maximumBytes,R8SymbolJson.Checkpoint check){
        machine(target);Objects.requireNonNull(bytes);bounded(bytes.length,maximumBytes,"COFF observed artifact size");require(bytes.length>=20,"Truncated COFF header");
        Reader reader=new Reader(bytes,check);boolean big=reader.u(0,2)==0&&reader.u(2,2)==65535;int header=big?56:20,stride=big?20:18;
        reader.range(0,header);long count,symbolOffset,symbolCount;
        if(big){
            require(reader.u(4,2)==2&&reader.u(6,2)==machine(target)&&reader.u(8,4)==0&&Arrays.equals(reader.copy(12,16),BIG_CLASS),"Invalid BigObj signature/version/class/machine");reader.zero(28,16);count=reader.u(44,4);symbolOffset=reader.u(48,4);symbolCount=reader.u(52,4);require(count>STANDARD_LIMIT&&count<=Integer.MAX_VALUE,"Invalid BigObj section count");
        }else{
            require(reader.u(0,2)==machine(target)&&reader.u(4,4)==0&&reader.u(16,2)==0&&reader.u(18,2)==0,"Invalid standard COFF header");count=reader.u(2,2);symbolOffset=reader.u(8,4);symbolCount=reader.u(12,4);require(count<=STANDARD_LIMIT,"Standard COFF section count exceeds native limit");
        }
        require(count>0&&symbolCount>0&&symbolOffset%4==0,"Invalid COFF section/symbol population or alignment");long headerEnd=add(header,multiply(count,SECTION_HEADER)),stringOffset=add(symbolOffset,multiply(symbolCount,stride));
        reader.range(0,headerEnd);require(symbolOffset>=headerEnd,"COFF symbol table overlaps header");reader.range(stringOffset,4);long stringSize=reader.u(stringOffset,4);require(stringSize>=4&&add(stringOffset,stringSize)==bytes.length,"COFF string table extent or hidden trailing bytes differ");
        Map<Long,String> names=reader.strings(stringOffset,stringSize,check);List<ReadSection> sections=new ArrayList<>();long last=headerEnd;
        for(int i=0;i<count;i++){
            check.check();long p=add(header,multiply(i,SECTION_HEADER));String name=reader.sectionName(p,names);require(reader.u(p+8,4)==0&&reader.u(p+12,4)==0&&reader.u(p+28,4)==0&&reader.u(p+34,2)==0,"COFF object contains unsupported virtual/line fields");
            long size=reader.u(p+16,4),rawOffset=reader.u(p+20,4),relocOffset=reader.u(p+24,4),number=reader.u(p+32,2),flags=reader.u(p+36,4);long alignment=observedAlignment(flags);boolean zeroFill=observeSectionKind(name,flags);
            byte[] raw=null;long rawSize=0;if(zeroFill)require(rawOffset==0,"COFF zero-fill section has physical payload");else{
                if(size==0){require(rawOffset==0,"Empty COFF section has unexpected file pointer");raw=new byte[0];}
                else{require(rawOffset>=last&&rawOffset%4==0&&add(rawOffset,size)<=symbolOffset,"COFF raw section extent/order differs");reader.zero(last,rawOffset-last);raw=reader.copy(rawOffset,size);last=add(rawOffset,size);rawSize=size;}
            }
            boolean overflow=(flags&OVERFLOW)!=0;long physical=number,actual=number;
            if(overflow){require(number==65535&&relocOffset>=headerEnd&&relocOffset%4==0,"Invalid extended COFF relocation count");reader.range(relocOffset,RELOCATION_BYTES);physical=reader.u(relocOffset,4);require(physical>=65536&&reader.u(relocOffset+4,4)==0&&reader.u(relocOffset+8,2)==0,"Invalid COFF relocation overflow pseudo-entry");actual=physical-1;}
            else require(number!=65535,"Ambiguous unflagged COFF relocation overflow count");
            require((actual==0)==(relocOffset==0)&&(!zeroFill||actual==0),"COFF relocation pointer or logical zero-fill mismatch");
            sections.add(new ReadSection(i+1,name,size,rawOffset,rawSize,relocOffset,flags,alignment,actual,physical,raw,crc(raw,check),0,0));
        }
        // Raw payload order and relocation-table order are independent and both must precede symbols.
        for(ReadSection s:sections){check.check();if(s.physicalCount()!=0){require(s.relocationOffset()>=last&&s.relocationOffset()%4==0,"COFF relocation table overlaps earlier payload");long end=add(s.relocationOffset(),multiply(s.physicalCount(),RELOCATION_BYTES));require(end<=symbolOffset,"COFF relocation table overlaps symbols");reader.zero(last,s.relocationOffset()-last);last=end;}}
        require(symbolOffset>=last,"COFF symbol table overlaps earlier records");reader.zero(last,symbolOffset-last);
        List<ReadSymbol> parsed=new ArrayList<>();Map<Integer,ReadSymbol> byIndex=new LinkedHashMap<>();Map<Integer,ReadSymbol> structural=new HashMap<>();long index=0;
        while(index<symbolCount){
            check.check();long p=add(symbolOffset,multiply(index,stride));String name=reader.symbolName(p,names);long value=reader.u(p+8,4);long rawSection=reader.u(p+12,big?4:2);int section;
            if(big){require(rawSection<=0x7fffffffL||rawSection==U32||rawSection==U32-1,"Unknown BigObj symbol section number");section=(int)rawSection;}else section=rawSection==65535?-1:rawSection==65534?-2:Math.toIntExact(rawSection);
            int type=Math.toIntExact(reader.u(p+(big?16:14),2)),storage=Math.toIntExact(reader.u(p+(big?18:16),1)),auxCount=Math.toIntExact(reader.u(p+stride-1,1));require(index+1+auxCount<=symbolCount&&section<=count&&section>=-2&&Set.of(0,0x20).contains(type)&&Set.of(2,3,103,105).contains(storage),"Invalid actual COFF primary symbol fields");
            long aux=add(p,stride);String kind="NONE";Map<String,Object> fields=Json.obj("kind","NONE");int fallback=0;long next=0;
            if(storage==103){require(section==-2&&name.equals(".file")&&value==0&&type==0&&auxCount!=0,"Invalid COFF file symbol");String fileName=reader.paddedName(aux,multiply(auxCount,stride));require(nameBytes(fileName).length<multiply(auxCount,stride),"Unterminated COFF file auxiliary name");require(!fileName.contains("/")&&!fileName.contains("\\")&&!fileName.contains(":"),"Invalid COFF file auxiliary name");kind="FILE";fields=Json.obj("kind",kind,"name",fileName);}
            else if(storage==105){require(section==0&&value==0&&auxCount==1,"Invalid COFF weak external");fallback=bounded(reader.u(aux,4),Integer.MAX_VALUE,"COFF weak symbol index");int search=Math.toIntExact(reader.u(aux+4,4));require(Set.of(1,2,3).contains(search),"Unadmitted COFF weak search kind");reader.zero(aux+8,stride-8);kind="WEAK";fields=Json.obj("kind",kind,"fallback_index",n(fallback),"search",n(search));}
            else if(section>0&&storage==3&&type==0&&value==0&&name.equals(sections.get(section-1).name())&&auxCount==1){
                ReadSection s=sections.get(section-1);long length=reader.u(aux,4),relocations=reader.u(aux+4,2),crc=reader.u(aux+8,4);require(length==s.size()&&relocations==Math.min(s.relocationCount(),65535)&&reader.u(aux+6,2)==0&&crc==s.crc()&&reader.u(aux+15,1)==0,"Actual COFF section auxiliary geometry/checksum differs");
                int association=Math.toIntExact(reader.u(aux+12,2)|(big?reader.u(aux+16,2)<<16:0));if(!big)require(reader.u(aux+16,2)==0,"Standard COFF section auxiliary high number must be zero");else reader.zero(aux+18,2);
                int selection=Math.toIntExact(reader.u(aux+14,1));boolean grouped=(s.flags()&COMDAT)!=0;require(grouped?selection>=1&&selection<=6:selection==0,"COFF COMDAT flag/selection differs");
                if(selection==5)require(association>0&&association<section&&(sections.get(association-1).flags()&COMDAT)!=0,"COFF associated section parent/order differs");else require(association==section,"COFF nonassociative section index differs");
                sections.set(section-1,s.withAux(selection,association));kind="SECTION";fields=Json.obj("kind",kind,"length",n(length),"relocation_count",n(relocations),"checksum",n(crc),"association",n(association),"selection",n(selection));
            }else if(auxCount!=0){require(section>0&&storage==2&&type==0x20&&auxCount==1&&reader.u(aux,4)==0&&reader.u(aux+8,4)==0,"Invalid ordinary COFF function auxiliary");long size=reader.u(aux+4,4);next=reader.u(aux+12,4);reader.zero(aux+16,stride-16);require(value<=sections.get(section-1).size()&&size<=sections.get(section-1).size()-value,"COFF function auxiliary extent escapes section");kind="FUNCTION";fields=Json.obj("kind",kind,"size",n(size),"next_function",n(next));}
            if(section>0)require(storage==2||storage==3||storage==105,"Unexpected COFF defined storage class");
            if(section>0)require(value<=sections.get(section-1).size(),"COFF primary symbol value escapes section");
            if(section==0&&storage!=105)require(storage==2&&(value==0||type==0),"Invalid undefined/common COFF symbol");if(section==-2)require(storage==103,"Unadmitted COFF debug symbol");
            ReadSymbol symbol=new ReadSymbol(Math.toIntExact(index),name,value,section,type,storage,auxCount,kind,fields,fallback,next);
            parsed.add(symbol);require(byIndex.putIfAbsent(symbol.index(),symbol)==null,"Duplicate COFF primary index");if(kind.equals("SECTION"))require(structural.putIfAbsent(section,symbol)==null,"Duplicate actual COFF section auxiliaries");index=add(index,1+auxCount);
        }
        require(index==symbolCount&&structural.size()==count,"COFF primary/auxiliary or complete structural section population differs");
        Set<String> expectedNames=new LinkedHashSet<>();for(ReadSection section:sections)if(nameBytes(section.name()).length>8)expectedNames.add(section.name());for(ReadSymbol symbol:parsed)if(nameBytes(symbol.name()).length>8)expectedNames.add(symbol.name());
        require(List.copyOf(expectedNames).equals(List.copyOf(names.values())),"COFF string table first-occurrence order or exact population differs");
        long nextFunction=0;for(int i=parsed.size()-1;i>=0;i--){ReadSymbol symbol=parsed.get(i);check.check();
            if(symbol.auxKind().equals("FUNCTION"))require(symbol.next()==nextFunction,"COFF next-function auxiliary is not actual next primary");
            if(symbol.type()==0x20&&symbol.section()>0)nextFunction=symbol.index();
            if(symbol.auxKind().equals("WEAK")){Set<Integer> chain=new HashSet<>();ReadSymbol current=symbol;
                while(current.auxKind().equals("WEAK")){require(chain.add(current.index()),"COFF weak external cycle");ReadSymbol fallback=byIndex.get(current.fallback());require(fallback!=null&&!Set.of("FILE","SECTION").contains(fallback.auxKind())&&fallback.type()==current.type(),"COFF weak fallback is absent, auxiliary or incompatible");current=fallback;}}
        }
        for(ReadSection section:sections){check.check();ReadSymbol structuralSymbol=structural.get(section.index());
            if(section.selection()!=0){ReadSymbol key=byIndex.get(structuralSymbol.index()+2);require(key!=null&&key.section()==section.index()&&!key.auxKind().equals("SECTION")&&(key.storage()==2||key.storage()==3),"COFF COMDAT first key primary differs");}
        }
        for(ReadSymbol symbol:parsed)if(symbol.section()>0)require(symbol.index()>=structural.get(symbol.section()).index(),"COFF structural section symbol is not first among its symbols");
        List<Map<String,Object>> sectionRows=new ArrayList<>(),symbolRows=new ArrayList<>(),relocs=new ArrayList<>();for(ReadSymbol symbol:parsed)symbolRows.add(symbolMap(symbol.index(),symbol.name(),symbol.value(),symbol.section(),symbol.type(),symbol.storage(),symbol.auxCount(),symbol.aux()));
        Map<Integer,List<R8CoffNativeMetadata.Reloc>> metadataRelocations=new LinkedHashMap<>();
        for(ReadSection section:sections){
            check.check();sectionRows.add(sectionMap(section.index(),section.name(),section.size(),section.rawOffset(),section.rawSize(),section.relocationOffset(),section.flags(),section.alignment(),section.crc(),section.selection(),section.association(),section.relocationCount(),section.raw()==null?null:sha(section.raw())));
            long p=section.relocationOffset();if(section.physicalCount()!=section.relocationCount())p+=RELOCATION_BYTES;long previous=-1;Map<Long,Integer> occupied=new HashMap<>();
            for(long j=0;j<section.relocationCount();j++){
                check.check();long offset=reader.u(p,4);long rawSymbol=reader.u(p+4,4);int symbol=bounded(rawSymbol,Integer.MAX_VALUE,"COFF relocation primary index"),code=Math.toIntExact(reader.u(p+8,2));p+=RELOCATION_BYTES;
                Map<String,Object> row=Registry.CODES.get(target).get(code);require(row!=null&&byIndex.containsKey(symbol)&&offset>=previous,"Unknown COFF relocation type, auxiliary target or noncanonical order");previous=offset;
                Geometry geometry=geometry(row);require(section.raw()!=null&&offset<=section.raw().length-geometry.span(),"Observed COFF relocation patch outside raw section");checkOverlap(occupied,offset,geometry);
                String kind=Json.text(row.get("name"));if(Json.object(row.get("geometry")).get("field_kind").equals("A64_WORD")){require(offset%4==0,"Unaligned actual ARM64 relocation word");int scale=armForm(target,row,null,little(section.raw(),offset,geometry.span()));if(kind.equals("IMAGE_REL_ARM64_PAGEOFFSET_12L"))require(extract(section.raw(),offset,geometry,false).multiply(BigInteger.valueOf(scale)).bitLength()<=12,"COFF ARM64 scaled page offset outside page");}
                BigInteger encoded=extract(section.raw(),offset,geometry,signed(row));relocs.add(relocationMap(section.index(),offset,symbol,code,kind,encoded));
                if(R8CoffNativeMetadata.observes(section.name()))metadataRelocations.computeIfAbsent(section.index(),unused->new ArrayList<>()).add(new R8CoffNativeMetadata.Reloc(offset,symbol,code,encoded));
            }
        }
        List<R8CoffNativeMetadata.Section> metadataSections=new ArrayList<>();for(ReadSection section:sections)metadataSections.add(new R8CoffNativeMetadata.Section(section.index(),section.name(),section.size(),section.alignment(),section.flags(),section.selection(),section.association(),section.raw()));
        Map<Integer,R8CoffNativeMetadata.Symbol> metadataSymbols=new LinkedHashMap<>();for(ReadSymbol symbol:parsed)metadataSymbols.put(symbol.index(),new R8CoffNativeMetadata.Symbol(symbol.index(),symbol.name(),symbol.value(),symbol.section(),symbol.type(),symbol.storage(),symbol.auxKind(),symbol.auxKind().equals("FUNCTION")?Long.parseLong(Json.text(symbol.aux().get("size"))):-1));
        R8CoffNativeMetadata.validate(target,metadataSections,metadataSymbols,metadataRelocations,check);
        return observation(target,big,bytes.length,symbolOffset,symbolCount,stringSize,sectionRows,symbolRows,relocs);
    }
    private static long observedAlignment(long flags){int field=(int)((flags&ALIGN_MASK)>>>20);require(field>=1&&field<=14,"Unadmitted actual COFF alignment flag");return 1L<<(field-1);}
    private static boolean observeSectionKind(String name,long flags){
        long base=flags&~(ALIGN_MASK|COMDAT|OVERFLOW);boolean zero=false;
        if(sectionName(name,".text"))require(base==CODE,"Actual COFF code flags differ");
        else if(sectionName(name,".rdata")||sectionName(name,".pdata")||sectionName(name,".xdata")||name.startsWith(".CRT$")&&name.length()>5)require(base==RODATA,"Actual COFF read-only flags differ");
        else if(sectionName(name,".data"))require(base==DATA,"Actual COFF data flags differ");
        else if(sectionName(name,".bss")){require(base==BSS,"Actual COFF BSS flags differ");zero=true;}
        else if(name.startsWith(".tls$AIC"))require(base==DATA,"Actual COFF TLS initialized template flags differ");
        else throw invalid("Unadmitted actual COFF section name "+name);return zero;
    }
    private static final class Reader {
        final byte[] bytes;final R8SymbolJson.Checkpoint check;Reader(byte[] bytes,R8SymbolJson.Checkpoint check){this.bytes=bytes;this.check=check;}
        void range(long offset,long extent){require(offset>=0&&extent>=0&&offset<=bytes.length&&extent<=bytes.length-offset,"Malformed COFF byte extent");}
        long u(long offset,int width){range(offset,width);long result=0;for(int i=0;i<width;i++)result|=(long)(bytes[(int)offset+i]&255)<<(8*i);return result;}
        byte[] copy(long offset,long extent){range(offset,extent);return Arrays.copyOfRange(bytes,(int)offset,(int)(offset+extent));}
        void zero(long offset,long extent){range(offset,extent);for(long i=offset;i<offset+extent;i++){if((i&65535)==0)check.check();require(bytes[(int)i]==0,"Nonzero COFF reserved or deterministic padding bytes");}}
        String paddedName(long offset,long width){range(offset,width);long length=0;while(length<width&&bytes[(int)(offset+length)]!=0)length++;if(length<width)zero(offset+length,width-length);return decode(copy(offset,length));}
        Map<Long,String> strings(long base,long size,R8SymbolJson.Checkpoint check){Map<Long,String> names=new LinkedHashMap<>();Set<String> distinct=new HashSet<>();long p=4;while(p<size){check.check();long from=p;while(p<size&&bytes[(int)(base+p)]!=0){if((p&65535)==0)check.check();p++;}require(p<size,"Unterminated COFF string table entry");String value=decode(copy(base+from,p-from));require(distinct.add(value),"COFF string table duplicate entry");names.put(from,value);p++;}return names;}
        String sectionName(long p,Map<Long,String> names){String text=paddedName(p,8);if(!text.startsWith("/"))return text;require(text.matches("/[0-9]{1,7}"),"Invalid COFF long section name reference");String actual=names.get(Long.parseLong(text.substring(1)));require(actual!=null&&nameBytes(actual).length>8,"COFF long section name does not reference exact table entry");return actual;}
        String symbolName(long p,Map<Long,String> names){if(u(p,4)!=0)return paddedName(p,8);String actual=names.get(u(p+4,4));require(actual!=null&&nameBytes(actual).length>8,"COFF long symbol name does not reference exact table entry");return actual;}
    }
    private static int machine(Target target){return switch(target){case T_WX->0x8664;case T_WA->0xaa64;default->throw invalid("COFF requires selected Windows AMD64 or ARM64 target");};}
    private static void put(byte[] target,long offset,int width,long value){require(offset>=0&&width>0&&width<=4&&offset<=target.length-width&&value>=0&&(width==4?value<=U32:value<(1L<<(width*8))),"COFF native unsigned field exceeds width or file extent");for(int i=0;i<width;i++)target[(int)offset+i]=(byte)(value>>>(8*i));}
    private static void copy(byte[] target,long offset,byte[] value){require(offset>=0&&offset<=target.length-value.length,"COFF native payload exceeds file extent");System.arraycopy(value,0,target,(int)offset,value.length);}
    private static BigInteger little(byte[] source,long offset,int width){require(offset>=0&&width>0&&offset<=source.length-width,"COFF actual patch container exceeds raw extent");byte[] be=new byte[width];for(int i=0;i<width;i++)be[width-1-i]=source[(int)offset+i];return new BigInteger(1,be);}
    private static BigInteger mask(int width){return ONE.shiftLeft(width).subtract(ONE);}
    private static boolean fits(BigInteger value,int width,boolean signed){if(!signed)return value.signum()>=0&&value.bitLength()<=width;BigInteger bound=ONE.shiftLeft(width-1);return value.compareTo(bound.negate())>=0&&value.compareTo(bound)<0;}
    private static BigInteger hex(Object value){String text=Json.text(value);require(text.matches("0x[0-9a-fA-F]{8}"),"Invalid frozen word mask");return new BigInteger(text.substring(2),16);}
    private static long add(long a,long b){try{return Math.addExact(a,b);}catch(ArithmeticException failure){throw invalid("COFF byte extent addition overflow");}}
    private static long multiply(long a,long b){try{return Math.multiplyExact(a,b);}catch(ArithmeticException failure){throw invalid("COFF byte extent multiplication overflow");}}
    private static long align(long value,long alignment){return add(value,alignment-1)&-alignment;}
    private static int bounded(long value,long maximum,String subject){if(value<0||value>maximum||value>Integer.MAX_VALUE)throw new AicException("E_LIMIT",subject+" exceeds actual materialization bound");return (int)value;}
    private static void u32(long value,String subject){require(value>=0&&value<=U32,subject+" exceeds native u32");}
    private static int integer(Object value){return Integer.parseInt(value.toString());}
    private static String n(long value){return Long.toString(value);}
    private static byte[] nameBytes(String value){require(value!=null&&!value.isEmpty()&&!value.contains("\u0000")&&value.codePoints().noneMatch(Character::isISOControl),"Invalid COFF native name");
        try{ByteBuffer encoded=StandardCharsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(value));byte[] bytes=new byte[encoded.remaining()];encoded.get(bytes);return bytes;}catch(CharacterCodingException failure){throw invalid("COFF native name is not exact UTF-8");}}
    private static String decode(byte[] bytes){try{String name=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();nameBytes(name);return name;}catch(CharacterCodingException failure){throw invalid("Observed COFF name is not valid UTF-8");}}
    private static long crc(byte[] bytes,R8SymbolJson.Checkpoint check){if(bytes==null)return 0;int checksum=0;for(int j=0;j<bytes.length;j++){if((j&65535)==0)check.check();checksum^=bytes[j]&255;for(int i=0;i<8;i++)checksum=(checksum>>>1)^((checksum&1)!=0?0xedb88320:0);}return Integer.toUnsignedLong(checksum);}
    private static String sha(byte[] bytes){try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));}catch(NoSuchAlgorithmException failure){throw new IllegalStateException(failure);}}
    private static void require(boolean condition,String detail){if(!condition)throw invalid(detail);}
    private static AicException invalid(String detail){return R8ObjectModel.invalid(detail);}
}
