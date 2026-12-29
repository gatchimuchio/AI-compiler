package aic;

import aic.R8Product.Target;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** The immutable D14 typed format plan shared by the three distinct native writers. */
final class R8ObjectModel {
    private R8ObjectModel(){ }
    static final Set<String> SECTION_KINDS=Set.of("CODE","RODATA","DATA","BSS","TLS_DATA","TLS_BSS","INIT_ARRAY","FINI_ARRAY","UNWIND","EXCEPTION","DEBUG","NOTE","ATTRIBUTES","METADATA");
    static final Set<String> PERMISSIONS=Set.of("READ","WRITE","EXECUTE");
    static final Set<String> SYMBOL_KINDS=Set.of("FUNCTION","OBJECT","TLS","SECTION","FILE","NOTYPE");
    static final Set<String> BINDINGS=Set.of("LOCAL","GLOBAL","WEAK","IMPORT");
    static final Set<String> VISIBILITIES=Set.of("DEFAULT","HIDDEN","PROTECTED","INTERNAL");
    static final Set<String> DEFINITIONS=Set.of("SECTION","ABSOLUTE","UNDEFINED","COMMON");
    static AicException invalid(String detail){return new AicException("E_OBJECT",detail);}
    static void require(boolean condition,String detail){if(!condition)throw invalid(detail);}
    static void id(String value){require(value!=null&&!value.isBlank(),"Actual object identity is missing");}
    static void name(String value){
        id(value);require(!value.contains("\u0000")&&StandardCharsets.UTF_8.newEncoder().canEncode(value),"Object native name is not valid UTF-8");
        require(value.codePoints().noneMatch(Character::isISOControl),"Object native name contains control characters");
    }
    static void alignment(long value){require(value>0&&(value&(value-1))==0,"Invalid object alignment");}

    record Range(long offset,long size){
        Range{require(offset>=0&&size>=0&&offset<=Long.MAX_VALUE-size,"Invalid object extent");}
        long end(){return offset+size;}
        Map<String,Object> wire(){return Json.obj("offset",Long.toString(offset),"size",Long.toString(size));}
    }
    record Group(String id,String selection,String keySymbolId,String parentSectionId){
        Group{R8ObjectModel.id(id);R8ObjectModel.id(selection);if(keySymbolId!=null)R8ObjectModel.id(keySymbolId);if(parentSectionId!=null)R8ObjectModel.id(parentSectionId);}
    }
    record Section(String id,String name,String segment,String kind,long alignment,long logicalSize,byte[] raw,
                   Set<String> permissions,Group group,Map<String,Object> attributes){
        Section{
            R8ObjectModel.id(id);R8ObjectModel.name(name);if(segment!=null&&!segment.isEmpty())R8ObjectModel.name(segment);
            require(SECTION_KINDS.contains(kind),"Unregistered semantic section kind: "+kind);R8ObjectModel.alignment(alignment);
            require(logicalSize>=0&&(raw==null||raw.length==logicalSize),"Logical section extent differs from actual payload");
            require(raw!=null||Set.of("BSS","TLS_BSS").contains(kind),"Zero-fill is not an admitted semantic section kind");
            raw=raw==null?null:raw.clone();permissions=Set.copyOf(permissions);
            require(PERMISSIONS.containsAll(permissions)&&!(permissions.contains("WRITE")&&permissions.contains("EXECUTE")),"Unregistered or writable executable section permissions");
            require(!kind.equals("CODE")||permissions.contains("EXECUTE"),"Code section is not executable");
            require(!permissions.contains("EXECUTE")||kind.equals("CODE"),"Executable permissions on a non-code section");
            attributes=freezeMap(attributes);
        }
        boolean zeroFill(){return raw==null;}
        @Override public byte[] raw(){return raw==null?null:raw.clone();}
    }
    record Symbol(String id,String name,String binding,String visibility,String kind,String definition,String sectionId,
                  long offset,long size,long alignment,String weakFallbackSymbolId,String weakSearch,Map<String,Object> attributes){
        Symbol{
            R8ObjectModel.id(id);R8ObjectModel.name(name);R8ObjectModel.alignment(alignment);
            require(BINDINGS.contains(binding)&&VISIBILITIES.contains(visibility)&&SYMBOL_KINDS.contains(kind)&&DEFINITIONS.contains(definition),"Unregistered symbol binding/visibility/type/definition");
            require(size>=0&&(!definition.equals("SECTION")||sectionId!=null&&offset>=0),"Invalid defined symbol extent or section");
            require(definition.equals("SECTION")||sectionId==null,"Non-section symbol carries a section identity");
            require(!definition.equals("UNDEFINED")||offset==0&&size==0,"Undefined symbol has a fabricated value or size");
            require(!definition.equals("COMMON")||offset==0&&size>0&&!binding.equals("LOCAL"),"Invalid explicitly tentative common symbol");
            require(!binding.equals("IMPORT")||definition.equals("UNDEFINED"),"Import symbol is unexpectedly defined");
            require((weakFallbackSymbolId==null)==(weakSearch==null)&& (weakFallbackSymbolId==null||binding.equals("WEAK")&&definition.equals("UNDEFINED")),"Invalid weak symbol fallback contract");
            attributes=freezeMap(attributes);
            if(definition.equals("ABSOLUTE")&&attributes.containsKey("absolute_value")){
                BigInteger absolute=new BigInteger(Json.text(attributes.get("absolute_value")));
                require(absolute.signum()>=0&&absolute.bitLength()<=64&&absolute.longValue()==offset,"Explicit absolute symbol value differs from its encoded 64-bit pattern");
            }
        }
        BigInteger absoluteValue(){require(definition.equals("ABSOLUTE"),"Symbol is not absolute");return new BigInteger(Long.toUnsignedString(offset));}
    }
    record Relocation(String id,String sectionId,long offset,String kind,String targetId,BigInteger addend,int width,
                      BigInteger mask,String pcAnchor,String pairGroup,int pairOrder,String form,Map<String,Object> row,Map<String,Object> intent){
        Relocation{
            R8ObjectModel.id(id);R8ObjectModel.id(sectionId);R8ObjectModel.id(kind);R8ObjectModel.id(targetId);R8ObjectModel.id(pcAnchor);R8ObjectModel.id(form);
            Objects.requireNonNull(addend);Objects.requireNonNull(mask);require(offset>=0&&width>=0&&width<=128&&mask.signum()>=0&&mask.bitLength()<=128&&mask.bitCount()==width,"Invalid normalized relocation field geometry");
            require(width!=0||kind.equals("R_X86_64_TLSDESC_CALL"),"Unknown zero-patch annotation");
            require(pairOrder>=0&&(pairGroup!=null||pairOrder==0),"Relocation pair order has no group");
            row=freezeMap(row);intent=freezeMap(intent);
            require(kind.equals(row.get("name"))&&id.equals(intent.get("id"))&&sectionId.equals(intent.get("section_id"))&&targetId.equals(intent.get("target_symbol_id"))&&kind.equals(intent.get("kind")),"Relocation plan differs from actual adopted row or immutable intent");
            require(offset==R8Budget.unsigned(intent.get("offset"))&&width==R8Budget.unsigned(intent.get("width"))&&addend.equals(new BigInteger(Json.text(intent.get("addend"))))&&pcAnchor.equals(Json.object(intent.get("pc_anchor")).get("kind")),"Relocation intent coordinate or addend changed");
        }
        int patchSpan(){return width==0?2:(mask.bitLength()+7)/8;}
    }
    record Plan(Target target,Map<String,Object> targetProfile,List<Section> sections,List<Symbol> symbols,List<Relocation> relocations,
                long maximumBytes,boolean sdkVerified,boolean machSubsections,boolean bigObjVerified){
        Plan{
            Objects.requireNonNull(target);targetProfile=freezeMap(targetProfile);sections=List.copyOf(sections);symbols=List.copyOf(symbols);relocations=List.copyOf(relocations);
            require(target.id.equals(targetProfile.get("id"))&&R8Product.current().target(target).version().equals(targetProfile.get("version")),"Object target profile differs from immutable encoder profile");
            require(maximumBytes>0&&maximumBytes<=Integer.MAX_VALUE,"Invalid object file materialization bound");
            Map<String,Section> sectionIds=new LinkedHashMap<>();long rawBytes=0;
            for(Section section:sections){
                require(sectionIds.putIfAbsent(section.id(),section)==null,"Duplicate actual object section identity");
                if(!section.zeroFill()){require(section.logicalSize()<=maximumBytes-rawBytes,"Section payload population exceeds object bound");rawBytes+=section.logicalSize();}
            }
            Map<String,Symbol> symbolIds=new LinkedHashMap<>();Map<String,Symbol> externalNames=new LinkedHashMap<>();
            for(Symbol symbol:symbols){
                require(symbolIds.putIfAbsent(symbol.id(),symbol)==null&&!sectionIds.containsKey(symbol.id()),"Duplicate or ambiguous actual symbol identity");
                if(!symbol.binding().equals("LOCAL")){
                    Symbol prior=externalNames.putIfAbsent(symbol.name(),symbol);
                    if(prior!=null){
                        Section current=symbol.sectionId()==null?null:sectionIds.get(symbol.sectionId()),earlier=prior.sectionId()==null?null:sectionIds.get(prior.sectionId());
                        boolean alternatives=current!=null&&earlier!=null&&(symbol.binding().equals("WEAK")&&prior.binding().equals("WEAK")||current.group()!=null&&earlier.group()!=null);
                        require(alternatives,"Duplicate native external symbol without explicit weak or group semantics: "+symbol.name());
                    }
                }
                if(symbol.definition().equals("SECTION")){
                    Section section=sectionIds.get(symbol.sectionId());require(section!=null&&symbol.offset()<=section.logicalSize()&&symbol.size()<=section.logicalSize()-symbol.offset()&&symbol.offset()%symbol.alignment()==0,"Actual symbol lies outside declared section");
                    require(!symbol.kind().equals("TLS")||Set.of("TLS_DATA","TLS_BSS").contains(section.kind()),"TLS symbol lacks a typed TLS section");
                }
            }
            for(Symbol symbol:symbols)if(symbol.weakFallbackSymbolId()!=null){
                require(symbolIds.containsKey(symbol.weakFallbackSymbolId())&&!symbol.id().equals(symbol.weakFallbackSymbolId()),"Weak external fallback identity is absent");
                Set<String> chain=new LinkedHashSet<>();Symbol next=symbol;
                while(next.weakFallbackSymbolId()!=null){require(chain.add(next.id()),"Weak external fallback cycle");next=symbolIds.get(next.weakFallbackSymbolId());require(next!=null,"Weak fallback target absent");}
            }
            for(Section section:sections)if(section.group()!=null){
                Group group=section.group();require(group.keySymbolId()==null||symbolIds.containsKey(group.keySymbolId()),"Object section group key symbol absent");
                require(group.parentSectionId()==null||sectionIds.containsKey(group.parentSectionId())&&!section.id().equals(group.parentSectionId()),"Object section association absent or cyclic");
                Set<String> chain=new LinkedHashSet<>();Section next=section;
                while(next.group()!=null&&next.group().parentSectionId()!=null){require(chain.add(next.id()),"Object section association cycle");next=sectionIds.get(next.group().parentSectionId());require(next!=null,"Object group parent absent");}
            }
            Set<String> relocIds=new LinkedHashSet<>();
            for(Relocation relocation:relocations){
                require(relocIds.add(relocation.id())&&target.id.equals(relocation.row().get("target")),"Duplicate or foreign-target relocation");
                Section section=sectionIds.get(relocation.sectionId());require(section!=null&&!section.zeroFill()&&relocation.offset()<=section.logicalSize()-relocation.patchSpan(),"Relocation patch is outside actual materialized source section");
                require(symbolIds.containsKey(relocation.targetId())||sectionIds.containsKey(relocation.targetId()),"Relocation target identity absent from frozen object plan");
            }
        }
    }
    record Written(byte[] bytes,Map<String,Object> expectedObservation,Map<String,Integer> sectionIndices,Map<String,Integer> symbolIndices,
                   Map<String,Range> fileRanges,Map<String,Range> virtualRanges,List<Map<String,Object>> nativeRelocations){
        Written{
            Objects.requireNonNull(bytes);bytes=bytes.clone();expectedObservation=freezeMap(expectedObservation);sectionIndices=ordered(sectionIndices);symbolIndices=ordered(symbolIndices);
            fileRanges=ordered(fileRanges);virtualRanges=ordered(virtualRanges);nativeRelocations=nativeRelocations.stream().map(R8ObjectModel::freezeMap).toList();
        }
        @Override public byte[] bytes(){return bytes.clone();}
    }
    private static <K,V> Map<K,V> ordered(Map<K,V> map){return Collections.unmodifiableMap(new LinkedHashMap<>(map));}
    static Map<String,Object> freezeMap(Map<String,Object> map){
        Objects.requireNonNull(map);Map<String,Object> result=new LinkedHashMap<>();map.forEach((key,value)->result.put(key,freeze(value)));return Collections.unmodifiableMap(result);
    }
    private static Object freeze(Object value){
        if(value instanceof Map<?,?> map)return freezeMap(Json.object(map));
        if(value instanceof List<?> list){List<Object> result=new ArrayList<>();list.forEach(item->result.add(freeze(item)));return Collections.unmodifiableList(result);}
        if(value==null||value instanceof String||value instanceof Boolean||value instanceof Number)return value;
        throw invalid("Object evidence includes an unsupported mutable value");
    }
}
