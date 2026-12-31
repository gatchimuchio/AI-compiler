package aic;

import aic.R8ObjectModel.*;
import aic.R8Product.Target;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Direct little-endian MH_OBJECT production and independent native structural admission. */
final class R8MachO64Object {
    private static final long MAGIC=0xfeedfacfL,SDK=0x000f0500L,SUBSECTIONS=0x2000;
    private static final int HEADER=32,SEGMENT=72,SECTION=80,BUILD=24,SYMTAB=24,DYSYMTAB=80,NLIST=16,RELOC=8;
    private static final BigInteger ONE=BigInteger.ONE,ZERO=BigInteger.ZERO;
    private R8MachO64Object(){}

    private record NativeSection(String segment,String name,long flags){boolean zero(){return (flags&255)==1||(flags&255)==18;}}
    private static final List<NativeSection> CATALOG=List.of(
        new NativeSection("__TEXT","__text",0x80000400L),new NativeSection("__TEXT","__const",0),new NativeSection("__DATA","__data",0),new NativeSection("__DATA","__bss",1),
        new NativeSection("__DATA","__thread_data",17),new NativeSection("__DATA","__thread_bss",18),new NativeSection("__DATA","__thread_vars",19),new NativeSection("__DATA","__thread_init",21),
        new NativeSection("__DATA","__mod_init_func",9),new NativeSection("__DATA","__mod_term_func",10),new NativeSection("__TEXT","__eh_frame",0x6800000bL),
        new NativeSection("__LD","__compact_unwind",0),new NativeSection("__TEXT","__gcc_except_tab",0));
    private static boolean weakDataSection(String segment,String name){
        return ("__DATA".equals(segment)||"__TEXT".equals(segment))&&name!=null&&name.matches("__aicw[0-9a-f]{10}");
    }
    private static boolean weakCodeSection(String segment,String name){
        return "__TEXT".equals(segment)&&name!=null&&name.matches("__aicf[0-9a-f]{10}");
    }
    private static boolean weakTlvSection(String segment,String name){
        return "__DATA".equals(segment)&&name!=null&&name.matches("__aict[0-9a-f]{10}");
    }
    private static boolean weakTlvTemplate(String segment,String name){
        return "__DATA".equals(segment)&&name!=null&&name.matches("__aicv[0-9a-f]{10}");
    }
    private static NativeSection catalog(String segment,String name){
        if(weakCodeSection(segment,name))return new NativeSection(segment,name,0x80000400L);
        if(weakDataSection(segment,name))return new NativeSection(segment,name,0);
        if(weakTlvSection(segment,name))return new NativeSection(segment,name,19);
        if(weakTlvTemplate(segment,name))return new NativeSection(segment,name,17);
        return CATALOG.stream().filter(s->s.segment().equals(segment)&&s.name().equals(name)).findFirst().orElseThrow(()->unsupported("Unadopted Mach-O section identity "+segment+","+name));
    }
    private static final class SectionLayout {
        final Section section;final int ordinal,align;final long flags,address,size;final byte[] raw;long offset,reloff;final List<PhysicalRelocation> relocations=new ArrayList<>();
        SectionLayout(Section section,int ordinal,int align,long flags,long address){this.section=section;this.ordinal=ordinal;this.align=align;this.flags=flags;this.address=address;this.size=section.logicalSize();this.raw=section.raw();}
    }
    private record SymbolLayout(Symbol symbol,int index,int strx,int type,int sect,int desc,long value){}
    private record PhysicalRelocation(String intentId,long address,int symbolnum,boolean pcrel,int length,boolean external,int type,BigInteger implicit,String symbolnumKind){}
    private record SymbolGroups(List<SymbolLayout> symbols,Map<String,Integer> indices,int locals,int external,int undefined,byte[] strings){}
    private record Layout(List<SectionLayout> sections,Map<String,SectionLayout> byId,long commands,long fileoff,long filesize,long vmsize,long symoff,long stroff,long size,SymbolGroups symbols){}

    static Written write(Plan plan,R8SymbolJson.Checkpoint check){
        target(plan.target());Objects.requireNonNull(check);if(!plan.sdkVerified())throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual adopted macOS 15.5 SDK identity is unavailable");
        Layout layout;try{layout=layout(plan,check);}catch(ArithmeticException overflow){throw bad("Mach-O actual logical or physical layout extent overflow");}byte[] bytes=new byte[allocation(layout.size(),plan.maximumBytes())];ByteBuffer out=buffer(bytes);
        header(out,plan.target(),plan.machSubsections(),layout);commands(out,layout);
        Map<String,Integer> sectionIndices=new LinkedHashMap<>();Map<String,Range> fileRanges=new LinkedHashMap<>(),virtualRanges=new LinkedHashMap<>();Map<String,List<Map<String,Object>>> nativeRecords=new LinkedHashMap<>();Map<String,Map<String,Object>> fieldProofs=new LinkedHashMap<>();
        List<Map<String,Object>> sections=new ArrayList<>(),relocations=new ArrayList<>(),symbols=new ArrayList<>();
        for(SectionLayout section:layout.sections()){
            check.check();sectionIndices.put(section.section.id(),section.ordinal);virtualRanges.put(section.section.id(),new Range(section.address,section.size));
            if(section.raw!=null){fileRanges.put(section.section.id(),new Range(section.offset,section.size));System.arraycopy(section.raw,0,bytes,integer(section.offset),section.raw.length);}
            sections.add(sectionObservation(section.ordinal,section.section.segment(),section.section.name(),section.address,section.size,section.offset,section.align,section.reloff,section.relocations.size(),section.flags,section.raw));
            for(int i=0;i<section.relocations.size();i++){
                PhysicalRelocation record=section.relocations.get(i);long position=plus(section.reloff,(long)i*RELOC);out.putInt(integer(position),(int)record.address());out.putInt(integer(position+4),relocWord(record));
                Map<String,Object> observed=relocationObservation(section.ordinal,position,record.address(),record.symbolnum(),record.pcrel(),record.length(),record.external(),record.type(),section.raw);relocations.add(observed);
                nativeRecords.computeIfAbsent(record.intentId(),ignored->new ArrayList<>()).add(Json.obj("record_offset",num(position),"section_id",section.section.id(),"r_address",num(record.address()),"r_symbolnum",num(record.symbolnum()),"r_pcrel",record.pcrel(),"r_length",num(record.length()),"r_extern",record.external(),"r_type",num(record.type()),"symbolnum_kind",record.symbolnumKind()));
                fieldProofs.put(record.intentId(),Json.obj("implicit_value",record.implicit().toString(),"implicit_field_sha256",observed.get("field_sha256")));
            }
        }
        for(SymbolLayout symbol:layout.symbols().symbols()){
            check.check();int at=integer(layout.symoff()+(long)symbol.index()*NLIST);out.putInt(at,symbol.strx());out.put(at+4,(byte)symbol.type());out.put(at+5,(byte)symbol.sect());out.putShort(at+6,(short)symbol.desc());out.putLong(at+8,symbol.value());
            symbols.add(symbolObservation(symbol.index(),symbol.strx(),symbol.symbol().name(),symbol.type(),symbol.sect(),symbol.desc(),symbol.value()));
        }
        byte[] strtab=layout.symbols().strings();System.arraycopy(strtab,0,bytes,integer(layout.stroff()),strtab.length);
        Map<String,Object> observed=observation(plan.target(),plan.machSubsections(),layout.commands(),layout.vmsize(),layout.fileoff(),layout.filesize(),layout.symoff(),layout.stroff(),strtab,layout.symbols().locals(),layout.symbols().external(),layout.symbols().undefined(),sections,symbols,relocations,bytes.length);
        List<Map<String,Object>> nativeRelocations=new ArrayList<>();nativeRecords.forEach((id,records)->nativeRelocations.add(Json.obj("intent_id",id,"records",List.copyOf(records),"actual_field",fieldProofs.get(id))));
        return new Written(bytes,observed,sectionIndices,layout.symbols().indices(),fileRanges,virtualRanges,nativeRelocations);
    }

    private static Layout layout(Plan plan,R8SymbolJson.Checkpoint check){
        List<Section> ordered=new ArrayList<>();for(Section section:plan.sections())if(!section.zeroFill())ordered.add(section);for(Section section:plan.sections())if(section.zeroFill())ordered.add(section);
        if(ordered.size()>255)throw unsupported("Mach-O section ordinal capacity requires an admitted coalescing plan");
        long commands=plus(200,(long)SECTION*ordered.size()),address=0,materialized=0,maximumAlignment=8;List<SectionLayout> sections=new ArrayList<>();Map<String,SectionLayout> byId=new LinkedHashMap<>();Set<List<String>> names=new HashSet<>();
        Map<String,Symbol> declared=new LinkedHashMap<>();for(Symbol symbol:plan.symbols())if(declared.putIfAbsent(symbol.id(),symbol)!=null)throw bad("Duplicate actual Mach-O symbol id");
        for(Section section:ordered){
            check.check();if(section.logicalSize()<0||section.alignment()<=0||Long.bitCount(section.alignment())!=1||!names.add(List.of(section.segment(),section.name())))throw bad("Invalid or duplicate actual Mach-O section");
            long flags=sectionFlags(plan,section,declared);if(section.zeroFill()!=((flags&255)==1||(flags&255)==18)||!section.zeroFill()&&section.raw().length!=section.logicalSize())throw bad("Mach-O section payload/type geometry differs");
            address=align(address,section.alignment());int exponent=Long.numberOfTrailingZeros(section.alignment());SectionLayout member=new SectionLayout(section,sections.size()+1,exponent,flags,address);
            if(byId.putIfAbsent(section.id(),member)!=null)throw bad("Duplicate actual Mach-O section id");sections.add(member);address=plus(address,section.logicalSize());
            if(!section.zeroFill()){materialized=address;maximumAlignment=Math.max(maximumAlignment,section.alignment());}
        }
        long fileoff=align(plus(HEADER,commands),maximumAlignment);u32(fileoff,"segment file offset");long end=plus(fileoff,materialized);allocation(end,plan.maximumBytes());
        for(SectionLayout section:sections)if(section.raw!=null){section.offset=plus(fileoff,section.address);u32(section.offset,"section offset");}
        SymbolGroups symbols=symbols(plan,byId,check);Map<String,List<Atom>> atoms=atoms(plan,byId,declared,check);relocations(plan,byId,symbols.indices(),atoms,check);
        long cursor=align(end,8);for(SectionLayout section:sections)if(!section.relocations.isEmpty()){section.reloff=cursor;u32(cursor,"section relocation offset");u32(section.relocations.size(),"section relocation count");cursor=plus(cursor,(long)section.relocations.size()*RELOC);}
        long symoff=align(cursor,8),stroff=plus(symoff,(long)symbols.symbols().size()*NLIST),size=plus(stroff,symbols.strings().length);u32(symoff,"symbol table offset");u32(stroff,"string table offset");u32(symbols.strings().length,"string table size");allocation(size,plan.maximumBytes());
        return new Layout(List.copyOf(sections),byId,commands,fileoff,materialized,address,symoff,stroff,size,symbols);
    }

    private static long sectionFlags(Plan plan,Section section,Map<String,Symbol> symbols){
        NativeSection nativeSection=catalog(section.segment(),section.name());long flags=nativeSection.flags();boolean tlv=weakTlvSection(section.segment(),section.name()),exec=section.name().equals("__text")||weakCodeSection(section.segment(),section.name()),mutable=Set.of("DATA","BSS","TLS_DATA","TLS_BSS").contains(section.kind())&&!section.name().equals("__thread_vars")&&!tlv;
        Set<String> kinds=tlv||weakTlvTemplate(section.segment(),section.name())?Set.of("TLS_DATA"):weakCodeSection(section.segment(),section.name())?Set.of("CODE"):weakDataSection(section.segment(),section.name())
                ?Set.of(section.segment().equals("__TEXT")?"RODATA":"DATA"):switch(section.name()){
            case "__text"->Set.of("CODE");case "__const"->Set.of("RODATA","METADATA");case "__data"->Set.of("DATA","METADATA");case "__bss"->Set.of("BSS");case "__thread_data"->Set.of("TLS_DATA");case "__thread_bss"->Set.of("TLS_BSS");
            case "__thread_vars"->Set.of("METADATA","DATA","TLS_DATA");case "__thread_init"->Set.of("INIT_ARRAY","METADATA");case "__mod_init_func"->Set.of("INIT_ARRAY");case "__mod_term_func"->Set.of("FINI_ARRAY");case "__eh_frame","__compact_unwind"->Set.of("UNWIND");case "__gcc_except_tab"->Set.of("EXCEPTION");default->throw unsupported("Unadopted Mach-O semantic section");};
        if(!kinds.contains(section.kind())||!section.permissions().contains("READ")||section.permissions().contains("EXECUTE")!=exec||section.permissions().contains("WRITE")&&!section.segment().equals("__DATA")||mutable&&!section.permissions().contains("WRITE"))throw bad("Mach-O native section name and actual kind/permissions differ");
        if(section.group()!=null){
            Group group=section.group();Symbol key=symbols.get(group.keySymbolId());
            if(group.parentSectionId()!=null||key==null||!section.id().equals(key.sectionId())||!"WEAK".equals(key.binding())||!Set.of("EXACT_MATCH","EQUIVALENT","COALESCED").contains(group.selection())||nativeSection.zero()||(tlv?(!key.kind().equals("TLS")||section.logicalSize()!=24):(flags&255)!=0||metadataAtomSection(section.name())))throw unsupported("Mach-O group requires an exact equivalent weak symbol and native atom plan");
            long count=plan.sections().stream().filter(s->s.group()!=null&&s.group().id().equals(group.id())).count();if(count!=1)throw unsupported("Mach-O cannot infer cross-section all-or-none atom coalescing");if(!tlv)flags|=11;
        }
        if(weakDataSection(section.segment(),section.name())&&(section.group()==null||!Set.of("DATA","RODATA").contains(section.kind())))
            throw unsupported("Mach-O weak data section requires an exact single-atom group");
        if(weakCodeSection(section.segment(),section.name())&&section.group()==null)throw unsupported("Mach-O weak code section requires an exact single-atom group");
        if(tlv&&section.group()==null||weakTlvTemplate(section.segment(),section.name())&&section.group()!=null)throw unsupported("Mach-O weak TLV descriptor/template group placement differs");
        Object asserted=section.attributes().get("mach_flags");if(asserted!=null&&unsignedValue(asserted)!=flags)throw bad("Actual asserted Mach-O section flags differ from typed mapping");return flags;
    }

    private static final class Strings {
        private final ByteArrayOutputStream bytes=new ByteArrayOutputStream();private final Map<String,Integer> offsets=new LinkedHashMap<>();private final long maximum;
        Strings(long maximum){this.maximum=maximum;bytes.write(0);}
        int add(String value){
            if(value.isEmpty())return 0;Integer existing=offsets.get(value);if(existing!=null)return existing;name(value);byte[] encoded=value.getBytes(StandardCharsets.UTF_8);
            int index=bytes.size();allocation(plus(index,encoded.length+1L),maximum);bytes.writeBytes(encoded);bytes.write(0);offsets.put(value,index);return index;
        }
        byte[] finish(){int size=allocation(align(bytes.size(),8),maximum);return Arrays.copyOf(bytes.toByteArray(),size);}
    }
    private static SymbolGroups symbols(Plan plan,Map<String,SectionLayout> sections,R8SymbolJson.Checkpoint check){
        List<Symbol> local=new ArrayList<>(),external=new ArrayList<>(),undefined=new ArrayList<>();
        for(Symbol symbol:plan.symbols()){
            check.check();if(symbol.definition().equals("UNDEFINED")||symbol.definition().equals("COMMON"))undefined.add(symbol);else if(symbol.binding().equals("LOCAL"))local.add(symbol);else external.add(symbol);
        }
        Comparator<Symbol> order=(a,b)->{int result=Arrays.compareUnsigned(a.name().getBytes(StandardCharsets.UTF_8),b.name().getBytes(StandardCharsets.UTF_8));return result==0?a.id().compareTo(b.id()):result;};external.sort(order);undefined.sort(order);
        List<Symbol> ordered=new ArrayList<>(local);ordered.addAll(external);ordered.addAll(undefined);if(ordered.size()>0x01000000)throw unsupported("Mach-O nlist symbol index exceeds relocation symbolnum domain");
        Strings strings=new Strings(plan.maximumBytes());Map<String,Integer> indices=new LinkedHashMap<>();List<SymbolLayout> layouts=new ArrayList<>();
        for(Symbol symbol:ordered){
            check.check();int index=layouts.size(),type,ordinal=0,desc=0;long value=0;boolean weak=symbol.binding().equals("WEAK"),extern=!symbol.binding().equals("LOCAL"),hidden=symbol.visibility().equals("HIDDEN");
            if(symbol.visibility().equals("PROTECTED")||symbol.visibility().equals("INTERNAL")&&extern||symbol.weakFallbackSymbolId()!=null)throw unsupported("Mach-O cannot infer another format's symbol visibility or weak fallback");
            switch(symbol.definition()){
                case "SECTION"->{SectionLayout section=sections.get(symbol.sectionId());if(section==null)throw bad("Mach-O defined symbol section absent");ordinal=section.ordinal;value=plus(section.address,symbol.offset());type=extern?(hidden?31:15):14;
                    if(weak){boolean tlv=weakTlvSection(section.section.segment(),section.section.name())&&(section.flags&255)==19&&symbol.kind().equals("TLS");if(hidden||!tlv&&(section.flags&255)!=11||section.section.group()==null||!plan.machSubsections()&&!symbol.id().equals(section.section.group().keySymbolId()))throw unsupported("Mach-O weak definition requires exact external coalesced atom proof");desc=128;}}
                case "ABSOLUTE"->{if(weak||hidden&&extern)throw unsupported("Unadopted Mach-O absolute weak/private-external symbol");type=extern?3:2;value=symbol.absoluteValue().longValue();}
                case "UNDEFINED"->{if(!extern||hidden)throw unsupported("Mach-O undefined local/private-external symbol unadopted");type=1;if(weak)desc=64;}
                case "COMMON"->{if(!symbol.binding().equals("GLOBAL")||hidden||symbol.kind().equals("FUNCTION")||symbol.kind().equals("TLS"))throw unsupported("Unadopted Mach-O tentative common definition");int exponent=Long.numberOfTrailingZeros(symbol.alignment());if(exponent>15)throw unsupported("Mach-O common alignment encoding outside 4-bit exponent");type=1;value=symbol.size();desc=exponent<<8;}
                default->throw bad("Unknown actual Mach-O nlist definition");
            }
            if(symbol.kind().equals("FILE"))throw unsupported("Mach-O direct nlist does not encode an arbitrary FILE/STAB record");
            indices.put(symbol.id(),index);layouts.add(new SymbolLayout(symbol,index,strings.add(symbol.name()),type,ordinal,desc,value));
        }
        return new SymbolGroups(List.copyOf(layouts),indices,local.size(),external.size(),undefined.size(),strings.finish());
    }

    private record Atom(long offset,long size,String symbolId){long end(){return plus(offset,size);}}
    private static Map<String,List<Atom>> atoms(Plan plan,Map<String,SectionLayout> sections,Map<String,Symbol> symbols,R8SymbolJson.Checkpoint check){
        Map<String,List<Atom>> result=new LinkedHashMap<>();
        for(SectionLayout section:sections.values()){
            check.check();if(!plan.machSubsections()&&section.section.group()==null)continue;
            if(metadataAtomSection(section.section.name())){specializedAtoms(plan,section,symbols,check);continue;}
            Object raw=section.section.attributes().get("atoms");
            if(raw==null&&weakCodeSection(section.section.segment(),section.section.name())&&!plan.machSubsections()&&section.section.group()!=null)
                raw=List.of(Json.obj("offset","0","size",Long.toString(section.size),"symbol_id",section.section.group().keySymbolId()));
            if(raw==null&&section.size==0)raw=List.of();if(raw==null)throw unsupported("Mach-O subsection or coalesced group lacks actual typed atom partition");List<Atom> actual=new ArrayList<>();long cursor=0;
            for(Object item:Json.array(raw)){
                Map<String,Object> atom=Json.object(item);if(!atom.keySet().equals(Set.of("offset","size","symbol_id")))throw bad("Actual Mach-O atom plan fields differ");long offset=R8Budget.unsigned(atom.get("offset")),size=R8Budget.unsigned(atom.get("size"));String id=Json.text(atom.get("symbol_id"));Symbol symbol=symbols.get(id);
                if(size<=0||offset!=cursor||size>section.size-offset||symbol==null||!symbol.definition().equals("SECTION")||!section.section.id().equals(symbol.sectionId())||symbol.offset()!=offset||symbol.size()>size)throw bad("Actual Mach-O retained atom boundary differs from section and nlist symbol");actual.add(new Atom(offset,size,id));cursor=plus(offset,size);
            }
            if(cursor!=section.size)throw bad("Actual Mach-O atom partition does not cover exact logical section");Set<Long> starts=new HashSet<>();for(Atom atom:actual)starts.add(atom.offset());starts.add(section.size);
            for(Symbol symbol:symbols.values())if(section.section.id().equals(symbol.sectionId())&&!starts.contains(symbol.offset())
                    &&!(weakCodeSection(section.section.segment(),section.section.name())&&!plan.machSubsections()&&symbol.binding().equals("LOCAL")))
                throw unsupported("Mach-O symbol would introduce an unproven independent boundary inside an atom");
            if(section.section.group()!=null){
                String key=section.section.group().keySymbolId();if(actual.stream().noneMatch(atom->atom.symbolId().equals(key)))throw bad("Actual Mach-O weak group key does not identify a retained atom");
                if(!plan.machSubsections()&&(actual.size()!=1||!actual.get(0).symbolId().equals(key)||actual.get(0).offset()!=0||actual.get(0).size()!=section.size))throw unsupported("Mach-O flag0 coalescing requires one exact whole-section weak-key atom");
            }
            result.put(section.section.id(),List.copyOf(actual));
        }
        return result;
    }
    private static boolean metadataAtomSection(String name){return Set.of("__eh_frame","__gcc_except_tab","__compact_unwind","__thread_vars","__thread_init","__mod_init_func","__mod_term_func").contains(name)||weakTlvSection("__DATA",name);}
    /** Specialized native section atoms follow their record grammar and exact symbol dependencies. */
    private static void specializedAtoms(Plan plan,SectionLayout section,Map<String,Symbol> symbols,R8SymbolJson.Checkpoint check){
        boolean weakTlv=weakTlvSection(section.section.segment(),section.section.name());
        if(section.raw==null||section.section.group()!=null&&!weakTlv)throw unsupported("Mach-O specialized metadata atoms require exact materialized native records");
        String name=section.section.name();Map<Long,Long> records=new LinkedHashMap<>();Map<String,Long> fieldAnchors=new HashMap<>();
        if(weakTlv){Group group=section.section.group();Symbol key=group==null?null:symbols.get(group.keySymbolId());
            if(key==null||key.offset()!=0||key.size()!=24||section.size!=24||!key.binding().equals("WEAK"))throw unsupported("Mach-O weak TLV requires one exact descriptor key");}
        if(name.equals("__eh_frame")){
            for(Relocation fix:plan.relocations())if(fix.sectionId().equals(section.section.id())&&fix.kind().endsWith("SUBTRACTOR")){
                check.check();Symbol anchor=symbols.get(fix.targetId());if(anchor==null||!section.section.id().equals(anchor.sectionId())||!anchor.binding().equals("LOCAL")||anchor.offset()!=fix.offset()||anchor.size()!=0||fix.width()!=32||fix.pairGroup()==null||fieldAnchors.putIfAbsent(anchor.id(),anchor.offset())!=null)throw reloc("Native Mach-O CFI atom anchor does not bind exact local relocation field");
            }
        }
        MetadataCursor cursor=new MetadataCursor(section.raw,0,section.raw.length);
        while(cursor.position<cursor.limit){
            check.check();long start=cursor.position,length;
            if(name.equals("__eh_frame")){long body=cursor.u32();metadata(body>=4&&body<0xfffffff0L,"Invalid CFI atom record extent");length=4+body;}
            else if(name.equals("__gcc_except_tab")){metadata(cursor.limit-start>=64,"Truncated Mach-O language atom header");cursor.position+=16;length=cursor.u32();metadata(length>=64,"Invalid language atom record extent");}
            else length=weakTlv?24:switch(name){case "__compact_unwind"->32;case "__thread_vars"->24;default->8;};
            metadata(start%8==0&&length%8==0&&length<=cursor.limit-start,"Invalid specialized Mach-O atom interval");records.put(start,length);cursor.position=integer(start+length);
        }
        for(Symbol symbol:symbols.values())if(section.section.id().equals(symbol.sectionId())){
            check.check();Long length=records.get(symbol.offset());
            boolean retainedField=fieldAnchors.containsKey(symbol.id());
            boolean boundary=length!=null&&symbol.size()<=length||symbol.offset()==section.size&&symbol.size()==0;
            if(symbol.binding().equals("WEAK")&&!(weakTlv&&symbol.id().equals(section.section.group().keySymbolId()))||!retainedField&&!boundary)throw unsupported("Mach-O specialized metadata symbol is neither an actual native record boundary nor retained CFI field anchor");
        }
    }
    private static Atom atom(Map<String,List<Atom>> atoms,SectionLayout section,long offset,long size){
        List<Atom> rows=atoms.get(section.section.id());if(rows==null)throw unsupported("Actual Mach-O section atom proof unavailable");
        for(Atom atom:rows)if(offset>=atom.offset()&&offset<atom.end()&&size<=atom.end()-offset)return atom;throw reloc("Actual Mach-O relocation crosses an atom boundary or target interval");
    }
    private static void relocations(Plan plan,Map<String,SectionLayout> sections,Map<String,Integer> symbols,Map<String,List<Atom>> atoms,R8SymbolJson.Checkpoint check){
        Map<String,Map<Long,List<Relocation>>> groups=new LinkedHashMap<>();Map<String,List<Relocation>> pairs=new LinkedHashMap<>();
        for(Relocation fix:plan.relocations()){
            check.check();groups.computeIfAbsent(fix.sectionId(),ignored->new TreeMap<>(Comparator.reverseOrder())).computeIfAbsent(fix.offset(),ignored->new ArrayList<>()).add(fix);
            if(fix.pairGroup()!=null)pairs.computeIfAbsent(fix.pairGroup(),ignored->new ArrayList<>()).add(fix);
        }
        for(SectionLayout section:sections.values()){
            long boundary=section.size;for(var entry:groups.getOrDefault(section.section.id(),Map.of()).entrySet()){
                check.check();List<Relocation> at=entry.getValue();long offset=entry.getKey();if(section.raw==null||offset<0||offset>Integer.MAX_VALUE)throw reloc("Mach-O relocation source is not an actual materialized signed32 field");
                int span=at.get(0).patchSpan();if(span<=0||offset>boundary-span)throw reloc("Mach-O relocation field overlaps another field or lies beyond section");boundary=offset;if(atoms.containsKey(section.section.id()))atom(atoms,section,offset,span);
                List<PhysicalRelocation> records;
                if(at.size()==1){Relocation fix=at.get(0);if(fix.kind().endsWith("SUBTRACTOR"))throw reloc("Mach-O subtractor lacks exact unsigned peer");records=singleRelocation(plan,fix,section,sections,symbols,atoms);}
                else if(at.size()==2)records=difference(plan,at,pairs,section,symbols);
                else throw reloc("Mach-O relocation field has an unadmitted pair population");section.relocations.addAll(records);
            }
        }
    }
    private static List<PhysicalRelocation> difference(Plan plan,List<Relocation> at,Map<String,List<Relocation>> pairs,SectionLayout section,Map<String,Integer> symbols){
        Relocation minus=at.get(0).kind().endsWith("SUBTRACTOR")?at.get(0):at.get(1),plus=minus==at.get(0)?at.get(1):at.get(0);String prefix=plan.target()==Target.T_MX?"X86_64_RELOC_":"ARM64_RELOC_";
        if(!minus.kind().equals(prefix+"SUBTRACTOR")||!plus.kind().equals(prefix+"UNSIGNED")||minus.pairGroup()==null||!minus.pairGroup().equals(plus.pairGroup())||pairs.get(minus.pairGroup()).size()!=2||minus.pairOrder()>=plus.pairOrder()||minus.width()!=plus.width()||!minus.mask().equals(plus.mask())||!minus.pcAnchor().equals("ABSOLUTE")||!plus.pcAnchor().equals("ABSOLUTE"))throw reloc("Exact Mach-O subtractor/unsigned field pair differs");
        Integer minuend=symbols.get(plus.targetId()),subtrahend=symbols.get(minus.targetId());if(minuend==null||subtrahend==null)throw reloc("Mach-O difference pair requires actual retained symbol indices");
        requireWhole(plus);int length=length(plus.width());BigInteger implicit=plus.addend().subtract(minus.addend());signed(implicit,plus.width());patch(section,plus,implicit);
        return List.of(new PhysicalRelocation(minus.id(),minus.offset(),subtrahend,false,length,true,relocCode(minus),implicit,"EXTERN_SYMBOL_INDEX"),new PhysicalRelocation(plus.id(),plus.offset(),minuend,false,length,true,relocCode(plus),implicit,"EXTERN_SYMBOL_INDEX"));
    }
    private static List<PhysicalRelocation> singleRelocation(Plan plan,Relocation fix,SectionLayout source,Map<String,SectionLayout> sections,Map<String,Integer> symbols,Map<String,List<Atom>> atoms){
        Integer index=symbols.get(fix.targetId());boolean external=index!=null;SectionLayout target=external?null:sections.get(fix.targetId());String kind=fix.kind();boolean x86=plan.target()==Target.T_MX;
        if(!external&&target==null)throw reloc("Actual Mach-O target identity absent");if(!external&&!plan.machSubsections())throw unsupported("Mach-O section-index relocation lacks global subsection-atom proof");int symbolnum=external?index:target.ordinal,code=relocCode(fix);boolean pcrel=false;int length;BigInteger implicit=ZERO;String symbolnumKind=external?"EXTERN_SYMBOL_INDEX":"LOCAL_SECTION_ORDINAL";
        List<PhysicalRelocation> output=new ArrayList<>();
        if(kind.equals(x86?"X86_64_RELOC_UNSIGNED":"ARM64_RELOC_UNSIGNED")){
            requireWhole(fix);if(!fix.pcAnchor().equals("ABSOLUTE")||!x86&&fix.width()!=64)throw reloc("Actual ordinary Mach-O absolute field width or anchor differs");length=length(fix.width());
            implicit=external?fix.addend():sectionAddress(fix,source,target,atoms);wordValue(implicit,fix.width());
        }else if(x86){
            if(!Set.of(1,2,3,4,6,7,8,9).contains(code)||fix.width()!=32)throw unsupported("Unadopted Mach-O x86-64 relocation role "+kind);requireWhole(fix);pcrel=true;length=2;
            long bias=anchorBias(fix);long tail;if("NEXT_INSTRUCTION".equals(fix.pcAnchor())){tail=bias-4;if(!Set.of(0L,1L,2L,4L).contains(tail))throw reloc("Actual Mach-O x86-64 instruction tail differs from adopted domain");}
            else if("FIELD_SITE".equals(fix.pcAnchor())&&bias==0)tail=-4;else throw reloc("Actual Mach-O x86-64 PC anchor differs");
            boolean signedFamily=code==1||code==6||code==7||code==8;
            if(external){if(signedFamily)code=1;implicit=fix.addend().subtract(BigInteger.valueOf(tail));}
            else{
                if(!signedFamily||tail<0)throw unsupported("Mach-O section-index PC-relative form lacks exact adopted atom binding");
                BigInteger targetAddress=sectionAddress(fix,source,target,atoms),origin=BigInteger.valueOf(source.address).add(BigInteger.valueOf(fix.offset())).add(BigInteger.valueOf(4+tail));implicit=targetAddress.subtract(origin);
                code=switch((int)tail){case 0->1;case 1->6;case 2->7;case 4->8;default->throw reloc("Actual Mach-O section-index signed tail differs");};
            }
            signed(implicit,32);
        }else if(code==7){
            if(!external||fix.addend().signum()!=0)throw reloc("Actual ARM64 GOT pointer requires zero logical addend and symbol index");requireWhole(fix);length=length(fix.width());pcrel=fix.width()==32;
            if(pcrel?!fix.pcAnchor().equals("FIELD_SITE"):!fix.pcAnchor().equals("ABSOLUTE"))throw reloc("Actual ARM64 GOT pointer width and PC anchor differ");
        }else{
            if(!external||!Set.of(2,3,4,5,6,8,9).contains(code))throw unsupported("Unadopted Mach-O ARM64 instruction relocation or unproven section-index form "+kind);
            if(!fix.pcAnchor().equals("INSTRUCTION_START")||anchorBias(fix)!=0||fix.offset()%4!=0)throw reloc("Actual ARM64 Mach-O relocation instruction anchor differs");
            length=2;pcrel=Set.of(2,3,5,8).contains(code);BigInteger expected=BigInteger.valueOf(code==2?0x03ffffffL:code==3||code==5||code==8?0x60ffffe0L:0x003ffc00L);
            if(!fix.mask().equals(expected))throw reloc("Actual ARM64 Mach-O field does not match its admitted instruction bits");
            validateWordForm(code,unsignedField(source.raw,integer(fix.offset()),4),fix.form());
            if(code==2&&fix.addend().remainder(BigInteger.valueOf(4)).signum()!=0)throw reloc("Actual ARM64 branch logical addend is not word aligned");
            if(fix.addend().signum()!=0){
                if(code!=2&&code!=3&&code!=4)throw reloc("ARM64 Mach-O GOT/TLVP forms require zero logical addend");signed(fix.addend(),24);
                output.add(new PhysicalRelocation(fix.id(),fix.offset(),fix.addend().and(ONE.shiftLeft(24).subtract(ONE)).intValueExact(),false,2,false,10,ZERO,"ADDEND_SIGNED24"));
            }
        }
        patch(source,fix,implicit);output.add(new PhysicalRelocation(fix.id(),fix.offset(),symbolnum,pcrel,length,external,code,implicit,symbolnumKind));return List.copyOf(output);
    }
    private static BigInteger sectionAddress(Relocation fix,SectionLayout source,SectionLayout target,Map<String,List<Atom>> atoms){
        if(target==null||(source.flags&255)!=0||(target.flags&255)!=0&&(target.flags&255)!=1)throw unsupported("Mach-O section-index reference is outside ordinary proven section atom semantics");
        if(fix.addend().signum()<0||fix.addend().bitLength()>63)throw reloc("Actual Mach-O section-index target offset is outside logical range");long targetOffset=fix.addend().longValueExact();atom(atoms,source,fix.offset(),fix.patchSpan());atom(atoms,target,targetOffset,1);return BigInteger.valueOf(target.address).add(fix.addend());
    }
    private static long anchorBias(Relocation fix){return new BigInteger(Json.text(Json.object(fix.intent().get("pc_anchor")).get("bias"))).longValueExact();}
    private static int relocCode(Relocation fix){return new BigInteger(fix.row().get("code").toString()).intValueExact();}
    private static void requireWhole(Relocation fix){if(fix.width()!=32&&fix.width()!=64||!fix.mask().equals(ONE.shiftLeft(fix.width()).subtract(ONE)))throw reloc("Actual Mach-O complete data/address field geometry differs");}
    private static int length(int bits){if(bits==32)return 2;if(bits==64)return 3;throw reloc("Actual Mach-O relocation field length is outside 32/64-bit domain");}
    private static void signed(BigInteger value,int bits){BigInteger half=ONE.shiftLeft(bits-1);if(value.compareTo(half.negate())<0||value.compareTo(half.subtract(ONE))>0)throw reloc("Mach-O signed implicit field value exceeds its exact width");}
    private static void wordValue(BigInteger value,int bits){if(value.signum()<0)signed(value,bits);else if(value.bitLength()>bits)throw reloc("Mach-O implicit address field exceeds its exact width");}
    private static BigInteger unsignedField(byte[] raw,int offset,int span){BigInteger result=ZERO;for(int i=0;i<span;i++)result=result.or(BigInteger.valueOf(Byte.toUnsignedInt(raw[offset+i])).shiftLeft(i*8));return result;}
    private static void patch(SectionLayout source,Relocation fix,BigInteger implicit){
        int at=integer(fix.offset()),span=fix.patchSpan();BigInteger previous=unsignedField(source.raw,at,span);if(previous.and(fix.mask()).signum()!=0)throw reloc("Actual Mach-O unresolved field is not a zero placeholder");
        BigInteger value=previous.or(implicit.and(fix.mask()));for(int i=0;i<span;i++)source.raw[at+i]=value.shiftRight(i*8).byteValue();
    }

    private static int cpu(Target target){return target==Target.T_MX?0x01000007:0x0100000c;}
    private static int subtype(Target target){return target==Target.T_MX?3:0;}
    private static void header(ByteBuffer out,Target target,boolean subsections,Layout layout){
        out.putInt((int)MAGIC).putInt(cpu(target)).putInt(subtype(target)).putInt(1).putInt(4).putInt(integer(layout.commands())).putInt(subsections?(int)SUBSECTIONS:0).putInt(0);
    }
    private static void commands(ByteBuffer out,Layout layout){
        out.putInt(25).putInt(SEGMENT+SECTION*layout.sections().size());fixedName(out,"");out.putLong(0).putLong(layout.vmsize()).putLong(layout.fileoff()).putLong(layout.filesize()).putInt(7).putInt(7).putInt(layout.sections().size()).putInt(0);
        for(SectionLayout section:layout.sections()){
            fixedName(out,section.section.name());fixedName(out,section.section.segment());out.putLong(section.address).putLong(section.size).putInt((int)section.offset).putInt(section.align).putInt((int)section.reloff).putInt(section.relocations.size()).putInt((int)section.flags).putInt(0).putInt(0).putInt(0);
        }
        out.putInt(50).putInt(BUILD).putInt(1).putInt((int)SDK).putInt((int)SDK).putInt(0);
        SymbolGroups symbols=layout.symbols();out.putInt(2).putInt(SYMTAB).putInt((int)layout.symoff()).putInt(symbols.symbols().size()).putInt((int)layout.stroff()).putInt(symbols.strings().length);
        out.putInt(11).putInt(DYSYMTAB).putInt(0).putInt(symbols.locals()).putInt(symbols.locals()).putInt(symbols.external()).putInt(symbols.locals()+symbols.external()).putInt(symbols.undefined());for(int i=0;i<12;i++)out.putInt(0);
        if(out.position()!=HEADER+layout.commands())throw bad("Actual Mach-O command layout differs");
    }
    private static void fixedName(ByteBuffer out,String value){
        byte[] bytes=value.getBytes(StandardCharsets.UTF_8);if(bytes.length>16||value.indexOf(0)>=0)throw bad("Actual Mach-O native section/segment name outside 16 bytes");out.put(bytes);for(int i=bytes.length;i<16;i++)out.put((byte)0);
    }
    private static int relocWord(PhysicalRelocation record){
        if(record.symbolnum()<0||record.symbolnum()>0xffffff||record.length()<0||record.length()>3||record.type()<0||record.type()>15)throw reloc("Actual Mach-O packed relocation field geometry differs");
        return record.symbolnum()|(record.pcrel()?1<<24:0)|(record.length()<<25)|(record.external()?1<<27:0)|(record.type()<<28);
    }
    private static Map<String,Object> sectionObservation(int ordinal,String segment,String name,long address,long size,long offset,int alignment,long reloff,int relocations,long flags,byte[] raw){
        return Json.obj("ordinal",num(ordinal),"segment",segment,"name",name,"address",num(address),"size",num(size),"offset",num(offset),"alignment_exponent",num(alignment),"reloff",num(reloff),"nreloc",num(relocations),"flags",num(flags),"payload_kind",raw==null?"ZERO_FILL":"RAW_BYTES","payload_sha256",raw==null?null:Archive.sha256(raw));
    }
    private static Map<String,Object> symbolObservation(int index,int strx,String name,int type,int sect,int desc,long value){
        return Json.obj("index",num(index),"n_strx",num(strx),"name",name,"n_type",num(type),"n_sect",num(sect),"n_desc",num(desc),"n_value",num(value));
    }
    private static Map<String,Object> relocationObservation(int section,long position,long address,int symbolnum,boolean pcrel,int length,boolean external,int type,byte[] raw){
        int start=integer(address),end=Math.addExact(start,1<<length);if(raw==null||end>raw.length)throw reloc("Actual Mach-O relocation field lies outside raw section");
        return Json.obj("section_ordinal",num(section),"record_offset",num(position),"r_address",num(address),"r_symbolnum",num(symbolnum),"r_pcrel",pcrel,"r_length",num(length),"r_extern",external,"r_type",num(type),"field_sha256",Archive.sha256(Arrays.copyOfRange(raw,start,end)));
    }
    private static Map<String,Object> observation(Target target,boolean subsections,long commands,long vmsize,long fileoff,long filesize,long symoff,long stroff,byte[] strings,int locals,int external,int undefined,List<Map<String,Object>> sections,List<Map<String,Object>> symbols,List<Map<String,Object>> relocations,long fileBytes){
        Map<String,Object> head=Json.obj("magic",num(MAGIC),"cputype",num(cpu(target)),"cpusubtype",num(subtype(target)),"filetype","1","ncmds","4","sizeofcmds",num(commands),"flags",num(subsections?SUBSECTIONS:0),"reserved","0");
        Map<String,Object> segment=Json.obj("vmaddr","0","vmsize",num(vmsize),"fileoff",num(fileoff),"filesize",num(filesize),"maxprot","7","initprot","7","nsects",num(sections.size()),"flags","0");
        Map<String,Object> build=Json.obj("platform","1","minos",num(SDK),"sdk",num(SDK),"ntools","0");
        Map<String,Object> symtab=Json.obj("symoff",num(symoff),"nsyms",num(symbols.size()),"stroff",num(stroff),"strsize",num(strings.length),"string_sha256",Archive.sha256(strings));
        Map<String,Object> dysymtab=Json.obj("ilocalsym","0","nlocalsym",num(locals),"iextdefsym",num(locals),"nextdefsym",num(external),"iundefsym",num(locals+external),"nundefsym",num(undefined));
        return Json.obj("format","MACHO64","target",target.id,"byte_order","LE","file_bytes",num(fileBytes),"header",head,"segment",segment,"build_version",build,"symtab",symtab,"dysymtab",dysymtab,"sections",sections,"symbols",symbols,"relocations",relocations);
    }

    private record ReadSection(int ordinal,String segment,String name,long address,long size,long offset,int align,long reloff,long count,long flags,byte[] raw){boolean zero(){return (flags&255)==1||(flags&255)==18;}}
    private record ReadRelocation(long position,long address,int symbolnum,boolean pcrel,int length,boolean external,int type){}
    private record ReadSymbol(int index,String name,int type,int section,int desc,long value){boolean defined(){return (type&14)==14;}}
    private static final class Reader {
        final byte[] bytes;final ByteBuffer input;final R8SymbolJson.Checkpoint check;
        Reader(byte[] bytes,R8SymbolJson.Checkpoint check){this.bytes=Objects.requireNonNull(bytes);this.input=buffer(bytes);this.check=Objects.requireNonNull(check);}
        void range(long offset,long size){if(offset<0||size<0||offset>bytes.length||size>bytes.length-offset)throw bad("Mach-O native record extends outside the actual file");}
        long u32(long offset){range(offset,4);return Integer.toUnsignedLong(input.getInt(integer(offset)));}
        int u8(long offset){range(offset,1);return Byte.toUnsignedInt(input.get(integer(offset)));}
        int u16(long offset){range(offset,2);return Short.toUnsignedInt(input.getShort(integer(offset)));}
        long bits64(long offset){range(offset,8);return input.getLong(integer(offset));}
        long extent64(long offset){long value=bits64(offset);if(value<0)throw bad("Mach-O object extent exceeds supported exact address domain");return value;}
        byte[] raw(long offset,long size){range(offset,size);return Arrays.copyOfRange(bytes,integer(offset),integer(offset+size));}
        void zero(long offset,long size){range(offset,size);for(long i=0;i<size;i++){if((i&4095)==0)check.check();if(bytes[integer(offset+i)]!=0)throw bad("Mach-O native padding or reserved bytes are nonzero");}}
        void expect(long offset,long value){if(u32(offset)!=value)throw bad("Mach-O native command/header field differs at offset "+offset);}
        String fixedName(long offset){byte[] bytes=raw(offset,16);int end=0;while(end<bytes.length&&bytes[end]!=0)end++;for(int i=end;i<bytes.length;i++)if(bytes[i]!=0)throw bad("Mach-O fixed name has nonzero padding");return decode(bytes,0,end);}
    }

    static Map<String,Object> read(Target target,byte[] bytes,long maximumBytes,R8SymbolJson.Checkpoint check){
        target(target);allocation(bytes.length,maximumBytes);try{return readObject(target,new Reader(bytes,check));}
        catch(ArithmeticException|IndexOutOfBoundsException malformed){throw bad("Malformed Mach-O native size, offset or range");}
    }
    private static Map<String,Object> readObject(Target target,Reader in){
        in.range(0,HEADER);in.expect(0,MAGIC);in.expect(4,cpu(target));in.expect(8,subtype(target));in.expect(12,1);in.expect(16,4);in.expect(28,0);
        long commands=in.u32(20),flags=in.u32(24);if(flags!=0&&flags!=SUBSECTIONS)throw bad("Unadopted Mach-O object header flags");boolean subsections=flags==SUBSECTIONS;
        long commandEnd=plus(HEADER,commands);in.range(HEADER,commands);long segment=HEADER;in.expect(segment,25);long segsize=in.u32(segment+4);in.zero(segment+8,16);
        if(in.extent64(segment+24)!=0)throw bad("Mach-O object has an image segment address");long vmsize=in.extent64(segment+32),fileoff=in.extent64(segment+40),filesize=in.extent64(segment+48);in.expect(segment+56,7);in.expect(segment+60,7);int count=integer(in.u32(segment+64));in.expect(segment+68,0);
        if(count>255||segsize!=SEGMENT+(long)SECTION*count||commands!=200L+(long)SECTION*count)throw bad("Actual Mach-O section count or command extent differs");
        List<ReadSection> sections=readSections(in,segment+SEGMENT,count,subsections,commandEnd,fileoff,filesize,vmsize);long build=plus(segment,segsize);in.expect(build,50);in.expect(build+4,BUILD);in.expect(build+8,1);in.expect(build+12,SDK);in.expect(build+16,SDK);in.expect(build+20,0);
        long sym=build+BUILD;in.expect(sym,2);in.expect(sym+4,SYMTAB);long symoff=in.u32(sym+8),nsyms=in.u32(sym+12),stroff=in.u32(sym+16),strsize=in.u32(sym+20);if(nsyms>0x01000000)throw bad("Mach-O native symbol count exceeds relocation index domain");
        long dyn=sym+SYMTAB;in.expect(dyn,11);in.expect(dyn+4,DYSYMTAB);in.expect(dyn+8,0);int locals=integer(in.u32(dyn+12)),external=integer(in.u32(dyn+20)),undefined=integer(in.u32(dyn+28));
        if((long)locals+external+undefined!=nsyms||locals<0||external<0||undefined<0)throw bad("Mach-O dynamic symbol ranges do not cover nlist");in.expect(dyn+16,locals);in.expect(dyn+24,(long)locals+external);in.zero(dyn+32,48);if(dyn+DYSYMTAB!=commandEnd)throw bad("Mach-O native command end differs");
        long cursor=align(plus(fileoff,filesize),8);in.zero(plus(fileoff,filesize),cursor-plus(fileoff,filesize));
        List<Map<String,Object>> sectionRows=new ArrayList<>();for(ReadSection section:sections){
            in.check.check();sectionRows.add(sectionObservation(section.ordinal(),section.segment(),section.name(),section.address(),section.size(),section.offset(),section.align(),section.reloff(),integer(section.count()),section.flags(),section.raw()));
            if(section.count()==0){if(section.reloff()!=0)throw bad("Mach-O absent relocation table has nonzero file offset");}
            else{if(section.zero()||section.reloff()!=cursor)throw bad("Mach-O relocation table placement differs");long size=Math.multiplyExact(section.count(),RELOC);in.range(cursor,size);cursor=plus(cursor,size);}
        }
        long expectedSym=align(cursor,8);in.zero(cursor,expectedSym-cursor);if(symoff!=expectedSym||stroff!=plus(symoff,Math.multiplyExact(nsyms,NLIST))||strsize==0||strsize%8!=0||plus(stroff,strsize)!=in.bytes.length)throw bad("Mach-O native symbol/string table coordinates differ");
        in.range(symoff,Math.multiplyExact(nsyms,NLIST));byte[] strings=in.raw(stroff,strsize);List<ReadSymbol> symbols=new ArrayList<>();List<Map<String,Object>> symbolRows=readSymbols(in,sections,symoff,integer(nsyms),locals,external,undefined,strings,subsections,symbols);
        List<Map<String,Object>> relocationRows=new ArrayList<>();Map<Integer,Map<Long,List<ReadRelocation>>> metadataRelocations=new HashMap<>();
        for(ReadSection section:sections)if(section.count()!=0){
            Map<Long,List<ReadRelocation>> fields=metadataAtomSection(section.name())?new HashMap<>():null;
            readRelocations(target,in,section,sections,integer(nsyms),relocationRows,fields,subsections);if(fields!=null)metadataRelocations.put(section.ordinal(),fields);
        }
        validateMetadata(target,sections,symbols,metadataRelocations,in.check);
        return observation(target,subsections,commands,vmsize,fileoff,filesize,symoff,stroff,strings,locals,external,undefined,sectionRows,symbolRows,relocationRows,in.bytes.length);
    }

    private static List<ReadSection> readSections(Reader in,long table,int count,boolean subsections,long commandEnd,long fileoff,long filesize,long vmsize){
        List<ReadSection> result=new ArrayList<>();Set<List<String>> names=new HashSet<>();long cursor=0,materialized=0,maximumAlignment=8;boolean zeroSeen=false;
        for(int i=0;i<count;i++){
            in.check.check();long at=table+(long)i*SECTION;String name=in.fixedName(at),segment=in.fixedName(at+16);if(!names.add(List.of(segment,name)))throw bad("Duplicate native Mach-O section name");NativeSection known=catalog(segment,name);
            long address=in.extent64(at+32),size=in.extent64(at+40),offset=in.u32(at+48);int exponent=integer(in.u32(at+52));if(exponent<0||exponent>=63)throw bad("Mach-O native section alignment exponent differs");long alignment=1L<<exponent;
            long reloff=in.u32(at+56),relocs=in.u32(at+60),flags=in.u32(at+64);in.zero(at+68,12);
            if(flags!=known.flags()&&!((known.flags()&255)==0&&!metadataAtomSection(name)&&flags==(known.flags()|11)))throw unsupported("Unadopted Mach-O native section flags");
            if(weakDataSection(segment,name)&&flags!=11)throw bad("Mach-O weak data section lacks coalesced type");
            if(weakCodeSection(segment,name)&&flags!=0x8000040bL)throw bad("Mach-O weak code section lacks coalesced instruction flags");
            boolean zero=(flags&255)==1||(flags&255)==18;
            cursor=align(cursor,alignment);if(address!=cursor)throw bad("Mach-O native logical section coordinates are not canonical");cursor=plus(cursor,size);byte[] raw=null;
            if(zero){zeroSeen=true;if(offset!=0||reloff!=0||relocs!=0)throw bad("Mach-O zero-fill section carries physical file storage or relocations");}
            else{
                if(zeroSeen||offset!=plus(fileoff,address))throw bad("Mach-O materialized section order or file coordinate differs");in.zero(plus(fileoff,materialized),address-materialized);raw=in.raw(offset,size);materialized=cursor;maximumAlignment=Math.max(maximumAlignment,alignment);
            }
            result.add(new ReadSection(i+1,segment,name,address,size,offset,exponent,reloff,relocs,flags,raw));
        }
        if(vmsize!=cursor||filesize!=materialized||fileoff!=align(commandEnd,maximumAlignment))throw bad("Mach-O segment logical extent or materialized size differs");in.zero(commandEnd,fileoff-commandEnd);in.range(fileoff,filesize);return List.copyOf(result);
    }

    private static String decode(byte[] bytes,int offset,int size){
        try{return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes,offset,size)).toString();}
        catch(CharacterCodingException invalid){throw bad("Mach-O native string is not exact UTF-8");}
    }
    private static String stringAt(byte[] strings,int index){
        if(index<0||index>=strings.length||index>0&&strings[index-1]!=0)throw bad("Mach-O nlist name index does not start a native string");int end=index;while(end<strings.length&&strings[end]!=0)end++;if(end==strings.length)throw bad("Mach-O native string lacks its terminator");
        String name=decode(strings,index,end-index);if(name.isEmpty()&&index!=0)throw bad("Mach-O nlist refers into native string padding");if(!name.isEmpty())name(name);return name;
    }
    private static List<Map<String,Object>> readSymbols(Reader in,List<ReadSection> sections,long symoff,int count,int locals,int external,int undefined,byte[] strings,boolean subsections,List<ReadSymbol> symbols){
        if(strings.length==0||strings[0]!=0)throw bad("Mach-O native string table lacks initial zero");Strings canonical=new Strings(strings.length);List<Map<String,Object>> result=new ArrayList<>();Set<String> externalNames=new HashSet<>();Map<Integer,List<Long>> weakSections=new HashMap<>();byte[] previous=null;
        for(int i=0;i<count;i++){
            in.check.check();long at=symoff+(long)i*NLIST;int strx=integer(in.u32(at)),type=in.u8(at+4),sect=in.u8(at+5),desc=in.u16(at+6);long value=in.bits64(at+8);String name=stringAt(strings,strx);if(canonical.add(name)!=strx)throw bad("Mach-O canonical nlist string offset differs");
            boolean local=i<locals,undef=i>=locals+external;if(i==locals||i==locals+external)previous=null;
            if(!local){byte[] encoded=name.getBytes(StandardCharsets.UTF_8);if(name.isEmpty()||!externalNames.add(name)||previous!=null&&Arrays.compareUnsigned(previous,encoded)>0)throw bad("Mach-O native external symbol ordering/name differs");previous=encoded;}
            if(undef){
                if(type!=1||sect!=0||value==0&&desc!=0&&desc!=64||value!=0&&(value<0||(desc&~0x0f00)!=0))throw bad("Mach-O native undefined/common symbol encoding differs");
            }else if(type==2||type==3){if(type!=(local?2:3)||sect!=0||desc!=0)throw bad("Mach-O native absolute symbol encoding differs");}
            else{
                if(local?type!=14:!Set.of(15,31).contains(type))throw bad("Mach-O native symbol group and n_type differ");
                if(sect==0||sect>sections.size())throw bad("Mach-O native n_sect is outside actual section population");ReadSection section=sections.get(sect-1);
                if(value<section.address()||value>plus(section.address(),section.size()))throw bad("Mach-O native defined symbol value lies outside section");
                boolean tlv=weakTlvSection(section.segment(),section.name())&&(section.flags()&255)==19&&section.size()==24&&value==section.address();
                if(desc!=0&&(desc!=128||type!=15||!tlv&&((section.flags()&255)!=11||metadataAtomSection(section.name()))))throw bad("Mach-O native weak definition encoding differs");if(desc==128)weakSections.computeIfAbsent(sect,ignored->new ArrayList<>()).add(value);
            }
            result.add(symbolObservation(i,strx,name,type,sect,desc,value));
            symbols.add(new ReadSymbol(i,name,type,sect,desc,value));
        }
        for(ReadSection section:sections)if((section.flags()&255)==11&&(catalog(section.segment(),section.name()).flags()&255)==0){
            List<Long> keys=weakSections.get(section.ordinal());if(keys==null||keys.isEmpty())throw bad("Mach-O coalesced section has no actual weak definition");
            if(!subsections){
                if(section.size()==0||keys.size()!=1||keys.get(0)!=section.address())throw bad("Mach-O flag0 coalesced section lacks one whole-section weak key");
                for(ReadSymbol symbol:symbols)if(symbol.defined()&&symbol.section()==section.ordinal()&&symbol.value()!=section.address()&&symbol.value()!=section.address()+section.size()
                        &&!(weakCodeSection(section.segment(),section.name())&&symbol.type()==14))throw bad("Mach-O flag0 coalesced symbol introduces an unproven independent atom boundary");
            }
        }
        for(ReadSection section:sections)if(weakTlvSection(section.segment(),section.name())){
            List<Long> keys=weakSections.get(section.ordinal());
            if(section.size()!=24||keys==null||keys.size()!=1||keys.get(0)!=section.address())throw bad("Mach-O weak TLV section lacks its exact descriptor key");
            for(ReadSymbol symbol:symbols)if(symbol.defined()&&symbol.section()==section.ordinal()&&symbol.type()!=14&&symbol.desc()!=128)
                throw bad("Mach-O weak TLV descriptor has an independent public symbol");
        }else if(weakTlvTemplate(section.segment(),section.name())){
            for(ReadSymbol symbol:symbols)if(symbol.defined()&&symbol.section()==section.ordinal()&&symbol.type()!=14)
                throw bad("Mach-O weak TLV initializer has an independently visible symbol");
        }
        if(!Arrays.equals(canonical.finish(),strings))throw bad("Mach-O native string table bytes or deterministic padding differ");return List.copyOf(result);
    }

    private static ReadRelocation readRelocation(Reader in,long position){
        long address=in.u32(position);if(address>Integer.MAX_VALUE)throw reloc("Mach-O non-scattered relocation r_address is negative");long word=in.u32(position+4);return new ReadRelocation(position,address,(int)(word&0xffffff),(word&(1L<<24))!=0,(int)((word>>>25)&3),(word&(1L<<27))!=0,(int)((word>>>28)&15));
    }
    private static void readRelocations(Target target,Reader in,ReadSection section,List<ReadSection> sections,int symbolCount,List<Map<String,Object>> observation,Map<Long,List<ReadRelocation>> fields,boolean subsections){
        boolean x86=target==Target.T_MX;int subtractor=x86?5:1;long boundary=section.size();int count=integer(section.count());
        for(int i=0;i<count;){
            in.check.check();ReadRelocation first=readRelocation(in,section.reloff()+(long)i*RELOC);int span=1<<first.length();if(first.address()>boundary-span)throw reloc("Mach-O native relocation field overlaps another field or exceeds section");boundary=first.address();
            boolean difference=first.type()==subtractor,addend=!x86&&first.type()==10;
            if(!first.external()&&!addend&&!subsections)throw reloc("Mach-O flag0 object has section-index relocation without global atom proof");
            if(difference||addend){
                if(i+1>=count)throw reloc("Mach-O native paired relocation is truncated");ReadRelocation second=readRelocation(in,section.reloff()+(long)(i+1)*RELOC);
                if(first.address()!=second.address()||first.length()!=second.length())throw reloc("Mach-O native paired relocation field geometry differs");
                if(difference){if(second.type()!=0||!first.external()||!second.external()||first.pcrel()||second.pcrel()||!Set.of(2,3).contains(first.length()))throw reloc("Mach-O native subtractor/unsigned order or flags differ");}
                else if(!Set.of(2,3,4).contains(second.type())||first.external()||first.pcrel()||first.length()!=2||first.symbolnum()==0||!second.external())throw reloc("Mach-O native ARM64 ADDEND pair is malformed");
                validateRecord(target,first,section,sections,symbolCount,difference,addend);validateRecord(target,second,section,sections,symbolCount,difference,false);
                observation.add(relocationObservation(section.ordinal(),first.position(),first.address(),first.symbolnum(),first.pcrel(),first.length(),first.external(),first.type(),section.raw()));observation.add(relocationObservation(section.ordinal(),second.position(),second.address(),second.symbolnum(),second.pcrel(),second.length(),second.external(),second.type(),section.raw()));if(fields!=null)fields.put(first.address(),List.of(first,second));i+=2;
            }else{
                validateRecord(target,first,section,sections,symbolCount,false,false);observation.add(relocationObservation(section.ordinal(),first.position(),first.address(),first.symbolnum(),first.pcrel(),first.length(),first.external(),first.type(),section.raw()));if(fields!=null)fields.put(first.address(),List.of(first));i++;
            }
        }
    }
    private static void validateRecord(Target target,ReadRelocation record,ReadSection source,List<ReadSection> sections,int symbols,boolean difference,boolean addend){
        boolean x86=target==Target.T_MX;int type=record.type(),length=record.length(),span=1<<length;long address=record.address();
        if(source.raw()==null||address>source.size()-span)throw reloc("Mach-O native relocation field lies outside materialized section");
        if(addend){if(type!=10||record.external()||record.pcrel()||length!=2||record.symbolnum()==0)throw reloc("Mach-O native ADDEND annotation differs");return;}
        ReadSection targetSection=null;if(record.external()){if(record.symbolnum()>=symbols)throw reloc("Mach-O native relocation symbol index exceeds nlist");}
        else{if(record.symbolnum()==0||record.symbolnum()>sections.size())throw reloc("Mach-O native relocation section ordinal exceeds section table");targetSection=sections.get(record.symbolnum()-1);}
        BigInteger field=unsignedField(source.raw(),integer(address),span);
        if(x86){
            boolean data=type==0||type==5;if(type<0||type>9||record.pcrel()==data||data&&!Set.of(2,3).contains(length)||!data&&length!=2||type==5&&!difference)throw reloc("Mach-O native x86-64 relocation type/width/PC-relative flag differs");
            if(targetSection!=null){
                if(type==0){if(!inSection(field,targetSection))throw reloc("Mach-O native local absolute relocation target coordinate differs");}
                else if(Set.of(1,2,6,7,8).contains(type)){int tail=switch(type){case 6->1;case 7->2;case 8->4;default->0;};BigInteger effective=BigInteger.valueOf(source.address()).add(BigInteger.valueOf(address+4+tail)).add(signedValue(field,32));if(!inSection(effective,targetSection))throw reloc("Mach-O native local signed relocation target coordinate differs");}
                else throw unsupported("Unadopted Mach-O native section-index x86 relocation");
            }
        }else{
            if(!Set.of(0,1,2,3,4,5,6,7,8,9).contains(type))throw unsupported("Unadopted Mach-O native ARM64 relocation kind");
            if(type==0||type==1){if(record.pcrel()||!Set.of(2,3).contains(length)||type==1&&!difference||!difference&&length!=3)throw reloc("Mach-O native ARM64 absolute or difference geometry differs");if(targetSection!=null&&!inSection(field,targetSection))throw reloc("Mach-O native ARM64 local absolute coordinate differs");}
            else if(type==7){if(!record.external()||length!=2&&length!=3||record.pcrel()!=(length==2)||field.signum()!=0)throw reloc("Mach-O native ARM64 GOT pointer geometry differs");}
            else{
                boolean pc=Set.of(2,3,5,8).contains(type);if(length!=2||record.pcrel()!=pc||address%4!=0)throw reloc("Mach-O native ARM64 instruction relocation geometry differs");BigInteger mask=BigInteger.valueOf(type==2?0x03ffffffL:type==3||type==5||type==8?0x60ffffe0L:0x003ffc00L);validateWordForm(type,field,null);
                if(record.external()){if(field.and(mask).signum()!=0)throw reloc("Mach-O native ARM64 external relocation has a competing inline addend");}
                else if(type==2){BigInteger effective=BigInteger.valueOf(source.address()).add(BigInteger.valueOf(address)).add(signedValue(field.and(mask),26).shiftLeft(2));if(!inSection(effective,targetSection))throw reloc("Mach-O native ARM64 local branch coordinate differs");}
                else throw unsupported("Mach-O native ARM64 section-index page relation lacks exact atom proof");
            }
        }
    }

    /** Native metadata is parsed from the actual section bytes and nlist/relocation records. */
    private record Language(long functionBytes,long fragmentOffset,long fragmentBytes){}
    private record Cie(Integer personality,Set<Integer> initialRegisters){}
    private record Fde(int function,long bytes,Integer personality,Integer language){}
    private static void validateMetadata(Target target,List<ReadSection> sections,List<ReadSymbol> symbols,Map<Integer,Map<Long,List<ReadRelocation>>> relocs,R8SymbolJson.Checkpoint check){
        Map<Long,Language> languages=new LinkedHashMap<>();ReadSection languageSection=null;
        for(ReadSection section:sections)if(section.name().equals("__gcc_except_tab")){
            languageSection=section;languages.putAll(readLanguages(target,section,check));nativeRecordSymbols(section,symbols,languages.keySet(),0,Set.of(),check);
            metadata(relocs.getOrDefault(section.ordinal(),Map.of()).isEmpty(),"Unexpected relocation in owned Mach-O language table");
        }
        Map<Integer,Fde> fdes=new LinkedHashMap<>();Set<Long> languageUses=new HashSet<>();
        for(ReadSection section:sections)if(section.name().equals("__eh_frame"))
            readFrames(target,section,sections,symbols,relocs.getOrDefault(section.ordinal(),Map.of()),languageSection,languages,languageUses,fdes,check);
        metadata(languageUses.equals(languages.keySet()),"Mach-O language tables lack exact FDE association");
        for(ReadSection section:sections){
            check.check();Map<Long,List<ReadRelocation>> fields=relocs.getOrDefault(section.ordinal(),Map.of());
            if(weakTlvSection(section.segment(),section.name())){readTlv(section,sections,symbols,fields,check);continue;}
            switch(section.name()){
                case "__compact_unwind"->readCompact(target,section,sections,symbols,fields,fdes,check);
                case "__thread_vars"->readTlv(section,sections,symbols,fields,check);
                case "__thread_init","__mod_init_func","__mod_term_func"->readFunctionPointers(target,section,sections,symbols,fields,check);
                default->{ }
            }
        }
    }
    private static Map<Long,Language> readLanguages(Target target,ReadSection section,R8SymbolJson.Checkpoint check){
        metadata(section.align()>=3&&section.raw()!=null,"Mach-O native language table alignment differs");Map<Long,Language> result=new LinkedHashMap<>();
        MetadataCursor c=new MetadataCursor(section.raw(),0,section.raw().length);
        while(c.position<c.limit){
            check.check();int start=c.position;metadata(start%8==0&&c.limit-start>=64,"Truncated or unaligned AICNEH1 table");
            for(byte expected:new byte[]{'A','I','C','N','E','H','1',0})metadata(c.u8()==expected,"Incorrect AICNEH1 language magic");
            metadata(c.u32()==1&&c.u32()==64,"Unknown AICNEH1 version or header extent");
            long length=c.u32();metadata(c.u32()==0,"AICNEH1 flags must be zero");long function=c.u32(),offset=c.u32(),fragment=c.u32(),sites=c.u32(),actions=c.u32();
            metadata(c.u32()==0&&c.bits64()!=0&&c.bits64()!=0&&function>0&&fragment>0&&offset<=function&&fragment<=function-offset
                    &&length==64+sites*32+actions*24&&length<=c.limit-start,"AICNEH1 actual identity or extent differs");
            long previous=0;
            for(long i=0;i<sites;i++){
                check.check();long begin=c.u32(),end=c.u32(),landing=c.u32(),action=c.u32(),scope=c.bits64();
                metadata(begin>=previous&&end>begin&&end<=fragment&&landing<fragment&&action<actions&&scope!=0&&c.u32()==0&&c.u32()==0,
                        "Invalid AICNEH1 protected interval, landing, scope or action");
                if(target==Target.T_MA)metadata(((begin|end|landing)&3)==0,"A64 language site is not instruction aligned");previous=end;
            }
            for(long i=0;i<actions;i++){
                check.check();long kind=c.u32();metadata(c.u32()==0&&kind<=2,"Invalid AICNEH1 native action kind/flags");long mapping=c.bits64(),type=c.bits64();
                metadata(kind==1?mapping!=0&&type!=0:mapping==0&&type==0,"Invalid AICNEH1 mapping or payload registration");
            }
            metadata(c.position==start+length,"AICNEH1 decoded table extent differs");result.put((long)start,new Language(function,offset,fragment));
        }
        return result;
    }
    private static void readFrames(Target target,ReadSection section,List<ReadSection> sections,List<ReadSymbol> symbols,Map<Long,List<ReadRelocation>> fields,
                                   ReadSection languageSection,Map<Long,Language> languages,Set<Long> languageUses,Map<Integer,Fde> fdes,R8SymbolJson.Checkpoint check){
        metadata(section.align()>=3&&section.raw()!=null,"Mach-O native CFI section alignment differs");boolean x86=target==Target.T_MX;
        int ra=x86?16:30,sp=x86?7:31;Map<Integer,Cie> cies=new LinkedHashMap<>();Set<Integer> cieUses=new HashSet<>(),anchorUses=new HashSet<>();Set<Long> recordStarts=new HashSet<>();
        Set<Long> usedFields=new HashSet<>();long previousEnd=-1;
        for(int pos=0;pos<section.raw().length;){
            check.check();recordStarts.add((long)pos);MetadataCursor header=new MetadataCursor(section.raw(),pos,section.raw().length);
            metadata(pos%8==0&&header.limit-pos>=8,"Unaligned or truncated Mach-O CFI record");long length=header.u32();
            metadata(length>=4&&length<0xfffffff0L&&length<=header.limit-pos-4&&(length+4)%8==0,"Invalid native CFI32 record length");
            int next=integer(pos+4+length);long pointer=header.u32();MetadataCursor c=new MetadataCursor(section.raw(),pos+8,next);
            if(pointer==0){
                metadata(c.u8()==1,"Unsupported Mach-O CIE version");String aug=c.ntbs();boolean handler=aug.equals("zPLR");
                metadata(handler||aug.equals("zR"),"Unsupported Mach-O CIE augmentation");
                metadata(c.uleb()==1&&c.sleb()==-8&&c.u8()==ra&&c.uleb()==(handler?7:1),"Mach-O CIE code/data alignment or RA rule differs");
                Integer personality=null;
                if(handler){
                    metadata(c.u8()==0x9b,"Darwin native personality must use indirect pcrel sdata4");long field=c.position;
                    ReadRelocation fix=single(fields,usedFields,field);metadataReloc(fix.type()==(x86?4:7)&&fix.external()&&fix.pcrel()&&fix.length()==2&&c.u32()==(x86?4:0),"Darwin CIE personality GOT field differs");
                    ReadSymbol symbol=symbols.get(fix.symbolnum());metadataReloc(symbol.type()==31&&symbol.desc()==0,"Darwin native personality must be a defined private-external symbol");
                    executable(target,symbol,sections,1);personality=symbol.index();metadata(c.u8()==0x1b,"Unsupported Darwin LSDA encoding");
                }
                metadata(c.u8()==0x1b,"Unsupported Mach-O FDE pointer encoding");
                metadata(c.u8()==0x0c&&c.uleb()==sp&&c.uleb()==(x86?8:0),"Mach-O CIE initial CFA differs from target ABI");
                if(x86)metadata(c.u8()==(0x80|ra)&&c.uleb()==1,"Mach-O x64 CIE initial return address must be CFA-8");
                else metadata(c.u8()==0x08&&c.uleb()==ra,"Mach-O A64 CIE initial return address must be same_value x30");
                Set<Integer> initial=new LinkedHashSet<>();initial.add(ra);
                while(c.position<c.limit){int op=c.u8();if(op==0){c.padding();break;}metadata(op==8,"Unexpected CIE initial register rule");int reg=integer(c.uleb());metadata(preserved(target,reg)&&initial.add(reg),"Invalid or repeated CIE preserved-register rule");}
                cies.put(pos,new Cie(personality,Set.copyOf(initial)));
            }else{
                metadata(pointer<=pos+4L,"Mach-O FDE CIE backreference exceeds preceding interval");int cieAt=integer(pos+4L-pointer);Cie cie=cies.get(cieAt);
                metadata(cie!=null,"Mach-O FDE does not reference an actual preceding CIE");cieUses.add(cieAt);
                ReadSymbol function=differenceField(target,section,c,fields,usedFields,symbols,anchorUses);long extent=c.u32();
                metadata(extent>0&&extent<=Integer.MAX_VALUE,"Mach-O FDE function extent outside signed32");executable(target,function,sections,extent);
                metadata(function.value()>=previousEnd,"Mach-O FDE ranges are not ordered and disjoint");previousEnd=plus(function.value(),extent);
                boolean handler=cie.personality()!=null;metadata(c.uleb()==(handler?4:0),"Mach-O FDE augmentation length differs from CIE");Integer language=null;
                if(handler){
                    ReadSymbol lsda=differenceField(target,section,c,fields,usedFields,symbols,anchorUses);
                    metadataReloc(languageSection!=null&&lsda.defined()&&lsda.section()==languageSection.ordinal(),"Mach-O FDE language pointer does not target native LSDA section");
                    long offset=lsda.value()-languageSection.address();Language table=languages.get(offset);
                    metadataReloc(table!=null&&table.functionBytes()==extent&&table.fragmentOffset()==0&&table.fragmentBytes()==extent&&languageUses.add(offset),"Mach-O FDE language table extent or custody differs");language=lsda.index();
                }
                cfiProgram(target,c,extent,cie.initialRegisters(),check);
                metadata(fdes.putIfAbsent(function.index(),new Fde(function.index(),extent,cie.personality(),language))==null,"Duplicate Mach-O native frame function association");
            }
            pos=next;
        }
        metadata(cieUses.equals(cies.keySet()),"Mach-O native CIE has no actual FDE consumer");metadataReloc(usedFields.equals(fields.keySet()),"Unexpected Mach-O relocation in native CFI metadata");nativeRecordSymbols(section,symbols,recordStarts,0,anchorUses,check);
    }
    private static ReadSymbol differenceField(Target target,ReadSection section,MetadataCursor c,Map<Long,List<ReadRelocation>> fields,Set<Long> used,List<ReadSymbol> symbols,Set<Integer> anchors){
        long field=c.position;List<ReadRelocation> pair=fields.get(field);
        metadataReloc(pair!=null&&pair.size()==2&&used.add(field)&&c.u32()==0,"Darwin CFI field lacks exact zero-addend difference pair");
        ReadRelocation minus=pair.get(0),plus=pair.get(1);
        metadataReloc(minus.type()==(target==Target.T_MX?5:1)&&plus.type()==0&&minus.length()==2&&plus.length()==2&&minus.external()&&plus.external()&&!minus.pcrel()&&!plus.pcrel(),"Darwin CFI subtractor/unsigned relocation geometry differs");
        ReadSymbol anchor=symbols.get(minus.symbolnum()),value=symbols.get(plus.symbolnum());
        metadataReloc(anchor.type()==14&&anchor.section()==section.ordinal()&&anchor.value()==section.address()+field&&anchors.add(anchor.index())&&value.defined(),"Darwin CFI field anchor or defined target differs from actual native symbol");
        long displacement=value.value()-anchor.value();metadataReloc(displacement>=Integer.MIN_VALUE&&displacement<=Integer.MAX_VALUE,"Darwin CFI object displacement exceeds signed32");return value;
    }
    private static boolean preserved(Target target,int reg){return target==Target.T_MX?Set.of(3,6,12,13,14,15).contains(reg):reg>=19&&reg<=30||reg>=72&&reg<=79;}
    private record CfiState(int cfaRegister,long cfaOffset,Set<Integer> changed){}
    private static void cfiProgram(Target target,MetadataCursor c,long extent,Set<Integer> initial,R8SymbolJson.Checkpoint check){
        boolean x86=target==Target.T_MX;long pc=0,entryOffset=x86?8:0,cfaOffset=entryOffset;int sp=x86?7:31,fp=x86?6:29,cfaReg=sp;
        Set<Integer> changed=new HashSet<>();Deque<CfiState> remembered=new ArrayDeque<>();
        while(c.position<c.limit){
            check.check();int op=c.u8(),family=op&0xc0;long advance=0;
            if(op==0){c.padding();break;}
            if(family==0x40)advance=op&63;
            else if(family==0x80){int reg=op&63;metadata(initial.contains(reg),"CFI save register lacks CIE rule");long save=c.uleb();factor(save);if(x86&&reg==16&&save==1)changed.remove(reg);else changed.add(reg);}
            else if(family==0xc0){int reg=op&63;metadata(initial.contains(reg),"CFI restore register lacks CIE rule");changed.remove(reg);}
            else switch(op){
                case 2->{advance=c.u8();metadata(advance>=64,"Nonminimal CFI advance_loc1");}
                case 3->{advance=c.u16();metadata(advance>255,"Nonminimal CFI advance_loc2");}
                case 4->{advance=c.u32();metadata(advance>65535,"Nonminimal CFI advance_loc4");}
                case 5->{int reg=integer(c.uleb());metadata(reg>=64&&initial.contains(reg),"CFI extended save register differs");factor(c.uleb());changed.add(reg);}
                case 6->{int reg=integer(c.uleb());metadata(reg>=64&&initial.contains(reg),"CFI extended restore register differs");changed.remove(reg);}
                case 8->{int reg=integer(c.uleb());metadata(initial.contains(reg),"CFI same_value register lacks CIE binding");if(x86&&reg==16)changed.add(reg);else changed.remove(reg);}
                case 9->{int reg=integer(c.uleb());metadata(initial.contains(reg),"CFI register rule target lacks CIE binding");int source=integer(c.uleb());metadata(source>=0&&(x86?source<=16:source<=31||source>=64&&source<=95),"CFI register rule source differs from ABI");changed.add(reg);}
                case 10->{metadata(remembered.size()<1024,"CFI remember_state depth exceeds admitted limit");remembered.push(new CfiState(cfaReg,cfaOffset,Set.copyOf(changed)));}
                case 11->{metadata(!remembered.isEmpty()&&cfaReg==sp&&cfaOffset==entryOffset&&changed.isEmpty(),"CFI epilogue did not restore exact CIE entry state");CfiState prior=remembered.pop();cfaReg=prior.cfaRegister();cfaOffset=prior.cfaOffset();changed.clear();changed.addAll(prior.changed());}
                case 12->{cfaReg=integer(c.uleb());cfaOffset=c.uleb();}
                case 13->cfaReg=integer(c.uleb());
                case 14->cfaOffset=c.uleb();
                case 17->{int reg=integer(c.uleb());metadata(initial.contains(reg),"Signed CFI saved register lacks CIE binding");factor(c.sleb());changed.add(reg);}
                case 18->{cfaReg=integer(c.uleb());cfaOffset=factor(c.sleb());}
                case 19->cfaOffset=factor(c.sleb());
                default->throw bad("Unadmitted or unproven Mach-O CFI opcode");
            }
            metadata(cfaReg==sp||cfaReg==fp,"CFI CFA register is not actual stack/frame register");
            metadata(family!=0x40||advance>0,"CFI compact advance may not be zero");metadata(advance<=extent-pc,"Mach-O CFI PC exceeds actual function range");pc+=advance;
        }
        metadata(remembered.isEmpty(),"Unbalanced native CFI remembered-state stack");
    }
    private static long factor(long value){return Math.multiplyExact(value,-8);}
    private static ReadRelocation single(Map<Long,List<ReadRelocation>> fields,Set<Long> used,long at){
        List<ReadRelocation> records=fields.get(at);metadataReloc(records!=null&&records.size()==1&&used.add(at),"Native metadata pointer lacks exact singular relocation");return records.get(0);
    }
    private static ReadSymbol absolutePointer(MetadataCursor c,Map<Long,List<ReadRelocation>> fields,Set<Long> used,List<ReadSymbol> symbols){
        long at=c.position;ReadRelocation fix=single(fields,used,at);metadataReloc(fix.type()==0&&fix.external()&&!fix.pcrel()&&fix.length()==3&&c.bits64()==0,"Native metadata requires UNSIGNED8 symbol-bound zero-addend pointer");return symbols.get(fix.symbolnum());
    }
    private static void executable(Target target,ReadSymbol symbol,List<ReadSection> sections,long extent){
        metadataReloc(symbol.defined()&&symbol.section()>0,"Native metadata target must be a defined executable symbol");ReadSection code=sections.get(symbol.section()-1);
        long offset=symbol.value()-code.address();metadataReloc((code.name().equals("__text")||weakCodeSection(code.segment(),code.name()))&&offset>=0&&extent>0&&extent<=code.size()-offset,"Mach-O native metadata target is outside actual executable interval");
        if(target==Target.T_MA)metadataReloc(offset%4==0&&(extent==1||extent%4==0),"Mach-O native A64 executable target is not instruction aligned");
    }
    private static void readTlv(ReadSection section,List<ReadSection> sections,List<ReadSymbol> symbols,Map<Long,List<ReadRelocation>> fields,R8SymbolJson.Checkpoint check){
        metadata(section.align()>=3&&section.size()%24==0&&section.raw()!=null,"Native Mach-O TLV descriptor geometry differs");Set<Long> used=new HashSet<>(),descriptors=new HashSet<>();
        nativeRecordSymbols(section,symbols,Set.of(),24,Set.of(),check);
        for(ReadSymbol symbol:symbols)if(symbol.defined()&&symbol.section()==section.ordinal()&&!symbol.name().isEmpty())descriptors.add(symbol.value()-section.address());
        MetadataCursor c=new MetadataCursor(section.raw(),0,section.raw().length);
        while(c.position<c.limit){
            check.check();metadata(descriptors.contains((long)c.position),"Actual TLV descriptor lacks retained ABI symbol");
            ReadSymbol thunk=absolutePointer(c,fields,used,symbols);metadataReloc(thunk.name().equals("__tlv_bootstrap")&&thunk.type()==1&&thunk.value()==0&&thunk.desc()==0,"Mach-O TLV descriptor thunk must bind exact native import");
            metadata(c.bits64()==0,"Mach-O TLV descriptor runtime key must begin zero");ReadSymbol template=absolutePointer(c,fields,used,symbols);
            metadataReloc(template.defined()&&template.section()>0,"Mach-O TLV descriptor lacks defined template symbol");
            ReadSection data=sections.get(template.section()-1);
            metadataReloc(Set.of("__thread_data","__thread_bss").contains(data.name())||weakTlvTemplate(data.segment(),data.name()),"Mach-O TLV descriptor lacks exact template symbol");
            if(weakTlvSection(section.segment(),section.name()))metadataReloc(weakTlvTemplate(data.segment(),data.name())&&template.type()==14&&template.value()==data.address(),"Mach-O weak TLV requires a unique local template root");
        }
        metadataReloc(used.equals(fields.keySet()),"Unexpected Mach-O TLV descriptor relocation");
    }
    private static void readFunctionPointers(Target target,ReadSection section,List<ReadSection> sections,List<ReadSymbol> symbols,Map<Long,List<ReadRelocation>> fields,R8SymbolJson.Checkpoint check){
        metadata(section.align()>=3&&section.size()%8==0&&section.raw()!=null,"Mach-O initializer pointer array geometry differs");Set<Long> used=new HashSet<>();MetadataCursor c=new MetadataCursor(section.raw(),0,section.raw().length);
        nativeRecordSymbols(section,symbols,Set.of(),8,Set.of(),check);
        while(c.position<c.limit){check.check();executable(target,absolutePointer(c,fields,used,symbols),sections,1);}metadataReloc(used.equals(fields.keySet()),"Unexpected Mach-O initializer pointer relocation");
    }
    private static void readCompact(Target target,ReadSection section,List<ReadSection> sections,List<ReadSymbol> symbols,Map<Long,List<ReadRelocation>> fields,Map<Integer,Fde> fdes,R8SymbolJson.Checkpoint check){
        metadata(section.align()>=3&&section.size()%32==0&&section.raw()!=null,"Mach-O compact unwind entry geometry differs");Set<Long> used=new HashSet<>();Set<Integer> functions=new HashSet<>();MetadataCursor c=new MetadataCursor(section.raw(),0,section.raw().length);
        nativeRecordSymbols(section,symbols,Set.of(),32,Set.of(),check);
        long mode=target==Target.T_MX?0x04000000L:0x03000000L;
        while(c.position<c.limit){
            check.check();ReadSymbol function=absolutePointer(c,fields,used,symbols);long extent=c.u32(),encoding=c.u32();Fde actual=fdes.get(function.index());
            metadata(actual!=null&&functions.add(function.index())&&extent==actual.bytes(),"Mach-O optional compact unwind entry lacks exact actual FDE interval");executable(target,function,sections,extent);
            boolean handler=actual.personality()!=null;
            if(encoding!=(mode|(handler?0x40000000L:0)))throw unsupported("Mach-O optional compact unwind requires exact adopted DWARF fallback; native compact bitfield producer unavailable");
            if(handler){metadataReloc(absolutePointer(c,fields,used,symbols).index()==actual.personality()&&absolutePointer(c,fields,used,symbols).index()==actual.language(),"Mach-O compact unwind personality/LSDA differs from actual FDE");}
            else metadata(c.bits64()==0&&c.bits64()==0,"Ordinary Mach-O compact frame has unexpected handler fields");
        }
        metadataReloc(used.equals(fields.keySet()),"Unexpected Mach-O optional compact unwind relocation");
    }
    private static void nativeRecordSymbols(ReadSection section,List<ReadSymbol> symbols,Set<Long> starts,long stride,Set<Integer> anchors,R8SymbolJson.Checkpoint check){
        for(ReadSymbol symbol:symbols)if(symbol.defined()&&symbol.section()==section.ordinal()){
            check.check();long offset=symbol.value()-section.address();boolean boundary=offset==section.size()||(stride>0?offset%stride==0:starts.contains(offset));
            metadata(boundary||anchors.contains(symbol.index()),"Mach-O specialized metadata symbol has no native record boundary or exact CFI field-anchor binding");
        }
    }
    private static void metadata(boolean condition,String detail){if(!condition)throw bad(detail);}
    private static void metadataReloc(boolean condition,String detail){if(!condition)throw reloc(detail);}
    private static final class MetadataCursor {
        final byte[] bytes;final int limit;int position;
        MetadataCursor(byte[] bytes,int position,int limit){this.bytes=bytes;this.position=position;this.limit=limit;metadata(position>=0&&limit>=position&&limit<=bytes.length,"Native metadata cursor outside actual bytes");}
        int u8(){metadata(position<limit,"Truncated Mach-O native metadata field");return Byte.toUnsignedInt(bytes[position++]);}
        int u16(){return u8()|u8()<<8;}
        long u32(){return Integer.toUnsignedLong(u16()|u16()<<16);}
        long bits64(){return u32()|u32()<<32;}
        String ntbs(){StringBuilder text=new StringBuilder();int ch;while((ch=u8())!=0){metadata(ch<128&&text.length()<8,"Invalid native CIE augmentation text");text.append((char)ch);}return text.toString();}
        long uleb(){long result=0;for(int shift=0;shift<63;shift+=7){int value=u8();result|=(long)(value&127)<<shift;if((value&128)==0){metadata(shift==0||value!=0,"Nonminimal native CFI ULEB128");return result;}}throw bad("Native CFI ULEB128 exceeds admitted domain");}
        long sleb(){long result=0;int previous=0;for(int shift=0;shift<63;shift+=7){int value=u8();result|=(long)(value&127)<<shift;if((value&128)==0){metadata(shift==0||!(value==0&&(previous&64)==0||value==127&&(previous&64)!=0),"Nonminimal native CFI SLEB128");return (value&64)==0?result:result|(-1L<<(shift+7));}previous=value;}throw bad("Native CFI SLEB128 exceeds admitted domain");}
        void padding(){while(position<limit)metadata(u8()==0,"Native CFI record contains nonzero bytes after padding");}
    }
    private record WordTemplate(String form,BigInteger fixed,BigInteger base){}
    private static final class ArmWordTemplates {
        static final Map<Integer,List<WordTemplate>> VALUE=load();
        private static Map<Integer,List<WordTemplate>> load(){
            Map<Integer,List<WordTemplate>> result=new LinkedHashMap<>();for(Map<String,Object> row:R8Product.current().linesAsset("DP13_FinalRelocationRegistry.jsonl"))if(Target.T_MA.id.equals(row.get("target"))&&"A64_WORD".equals(Json.object(row.get("geometry")).get("field_kind"))){
                List<WordTemplate> templates=new ArrayList<>();for(Object raw:Json.array(row.get("form_operand_binding"))){String name=Json.text(raw);var form=R8MirForms.form(Target.T_MA,name);Map<String,Object> geometry=Json.object(form.payload().get("word"));BigInteger fixed=hex(Json.text(geometry.get("fixed_mask")));templates.add(new WordTemplate(name,fixed,hex(Json.text(geometry.get("base"))).and(fixed)));}
                if(result.putIfAbsent(Integer.parseInt(row.get("code").toString()),List.copyOf(templates))!=null)throw bad("Duplicate adopted Mach-O ARM64 word relocation type");
            }return Collections.unmodifiableMap(result);
        }
    }
    private static void validateWordForm(int type,BigInteger word,String selected){
        List<WordTemplate> templates=ArmWordTemplates.VALUE.get(type);if(templates==null)throw unsupported("Unadopted Mach-O ARM64 relocation type");
        for(WordTemplate template:templates)if((selected==null||selected.equals(template.form()))&&word.and(template.fixed()).equals(template.base())&&(!template.form().equals("add.imm")||word.testBit(31)&&!word.testBit(22)))return;
        throw reloc("Actual Mach-O ARM64 relocation word does not match its admitted form");
    }
    private static BigInteger hex(String value){return new BigInteger(value.startsWith("0x")?value.substring(2):value,16);}
    private static boolean inSection(BigInteger value,ReadSection section){BigInteger begin=BigInteger.valueOf(section.address());return value.compareTo(begin)>=0&&value.compareTo(begin.add(BigInteger.valueOf(section.size())))<0;}
    private static BigInteger signedValue(BigInteger value,int bits){return value.testBit(bits-1)?value.subtract(ONE.shiftLeft(bits)):value;}
    private static void name(String value){R8ObjectModel.name(value);}

    private static void target(Target target){if(target!=Target.T_MX&&target!=Target.T_MA)throw unsupported("Actual Mach-O target required");}
    private static ByteBuffer buffer(byte[] bytes){return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);}
    private static long plus(long a,long b){return Math.addExact(a,b);}
    private static long align(long value,long alignment){return Math.addExact(value,alignment-1)&-alignment;}
    private static int integer(long value){return Math.toIntExact(value);}
    private static void u32(long value,String field){if(value<0||value>0xffffffffL)throw bad("Mach-O "+field+" outside u32");}
    private static int allocation(long bytes,long maximum){if(bytes<0||bytes>maximum||bytes>Integer.MAX_VALUE)throw new AicException("E_LIMIT","Mach-O actual file extent exceeds admitted byte budget");return (int)bytes;}
    private static String num(long n){return Long.toUnsignedString(n);}
    private static long unsignedValue(Object value){String s=value.toString();return new BigInteger(s.startsWith("0x")?s.substring(2):s,s.startsWith("0x")?16:10).longValueExact();}
    private static AicException bad(String detail){return new AicException("E_OBJECT",detail);}
    private static AicException reloc(String detail){return new AicException("E_RELOCATION",detail);}
    private static AicException unsupported(String detail){return new AicException("E_CAPABILITY_UNSUPPORTED",detail);}
}
