package aic;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** The closed, pinned DP04 descriptor table shared by both wire forms. */
final class R8CodecRegistry {
    static final String DESCRIPTORS="DP04_CodecDefinitionTable.jsonl";
    static final String CANONICAL_SCHEMA="AIC_1_0.strict.candidate.schema.json";
    static final String COMPACT_SCHEMA="AIC_K_1_0_candidate_1.strict.candidate.schema.json";

    sealed interface Descriptor permits Ref,Primitive,EnumValue,Constant,FormatConstant,RecordDef,ListDef,Slots,Union {String id();}
    record Ref(String id,String definition) implements Descriptor {}
    record Primitive(String id,String kind,Map<String,Object> schema) implements Descriptor {Primitive{schema=Map.copyOf(schema);}}
    record EnumValue(String id,List<String> values) implements Descriptor {EnumValue{values=List.copyOf(values);}}
    record Constant(String id,String value) implements Descriptor {}
    record FormatConstant(String id,String canonical,String compact) implements Descriptor {
        String forFormat(R8Product.Format format){return format==R8Product.Format.CANONICAL?canonical:compact;}
    }
    record Field(String name,Descriptor codec) {}
    record RecordDef(String id,List<Field> fields) implements Descriptor {RecordDef{fields=List.copyOf(fields);}}
    record ListDef(String id,Descriptor item,int min,Integer max,boolean unique) implements Descriptor {}
    record Slots(String id,List<Descriptor> slots) implements Descriptor {Slots{slots=List.copyOf(slots);}}
    record Union(String id,List<Descriptor> alternatives) implements Descriptor {Union{alternatives=List.copyOf(alternatives);}}
    record Dispatch(String field,int slot,Map<String,Integer> branches,boolean width,boolean tokenKind){Dispatch{branches=Map.copyOf(branches);}}

    record OperandSlot(String role,int slot,Descriptor codec) {}
    record AttributeSlot(String name,int slot,Descriptor codec) {}
    record Operation(String opId,String capabilityId,String recordKind,String definitionId,boolean wireOpcode,String declarationBinding,List<OperandSlot> operands,List<AttributeSlot> attributes){
        Operation{operands=List.copyOf(operands);attributes=List.copyOf(attributes);}
    }
    private final Map<String,Descriptor> definitions;
    private final Map<String,Operation> operations;
    private final Map<String,Dispatch> dispatches;
    private static final class Holder {static final R8CodecRegistry INSTANCE=new R8CodecRegistry();}
    static R8CodecRegistry current(){return Holder.INSTANCE;}
    private R8CodecRegistry(){
        R8Product product=R8Product.current();Map<String,Descriptor> defs=new TreeMap<>();
        for(Map<String,Object> row:product.linesAsset(DESCRIPTORS)){
            String id=text(row,"definition_id");if(defs.putIfAbsent(id,compile(id,Json.object(row.get("descriptor"))))!=null)throw contract("Duplicate descriptor "+id);
        }
        if(defs.size()!=469)throw contract("Adopted descriptor population differs");definitions=Collections.unmodifiableMap(defs);
        Map<String,Dispatch> unionMap=new TreeMap<>();for(Descriptor d:definitions.values()){checkReferences(d);compileDispatches(d,unionMap);}dispatches=Collections.unmodifiableMap(unionMap);
        for(R8Product.Format format:R8Product.Format.values()){
            String asset=format==R8Product.Format.CANONICAL?CANONICAL_SCHEMA:COMPACT_SCHEMA;
            Map<String,Object> actual=Json.object(Json.object(Json.parse(product.asset(asset))).get("$defs"));Map<String,Object> projected=new TreeMap<>();
            for(Descriptor d:definitions.values())projected.put(d.id(),schema(d,format));
            if(!actual.equals(projected))throw contract("Pinned schema differs from descriptor projection: "+asset);
        }
        Map<String,Operation> ops=new TreeMap<>();
        Map<String,Map<String,Object>> card=new TreeMap<>();for(Map<String,Object> row:product.linesAsset("DP04_CardProjection.design.jsonl"))if(card.putIfAbsent(text(row,"op_id"),row)!=null)throw contract("Duplicate card operation");
        for(Map<String,Object> row:product.linesAsset("DP04_OpcodeSlots.jsonl")){
            Operation op=operationRow(row,card.get(text(row,"op_id")));if(ops.putIfAbsent(op.opId(),op)!=null)throw contract("Duplicate operation slot row "+op.opId());
            if(op.wireOpcode())verifyOperationRecord(op);
        }
        if(ops.size()!=349||!product.opcodeIds().equals(ops.keySet())||!ops.keySet().equals(card.keySet()))throw contract("Adopted operation slot population differs");operations=Collections.unmodifiableMap(ops);
    }
    Map<String,Descriptor> definitions(){return definitions;} Map<String,Operation> operations(){return operations;}
    Descriptor definition(String id){Descriptor d=definitions.get(id);if(d==null)throw contract("Unknown closed descriptor "+id);return d;}
    Descriptor resolve(Descriptor d){Set<String> seen=new HashSet<>();while(d instanceof Ref ref){if(!seen.add(ref.definition()))throw contract("Cyclic descriptor alias "+ref.definition());d=definition(ref.definition());}return d;}
    Dispatch dispatch(Union union){Dispatch d=dispatches.get(union.id());if(d==null)throw contract("Union lacks exact dispatch "+union.id());return d;}
    Operation operation(String id){Operation op=operations.get(id);if(op==null)throw new AicException("E_SCHEMA","Unknown operation spelling: "+id);return op;}
    private static AicException contract(String message){return new AicException("E_PROFILE_UNKNOWN",message);}
    private static String text(Map<String,Object> row,String name){return Json.text(row.get(name));}
    private static int integer(Object value){if(!(value instanceof BigDecimal n))throw contract("Descriptor bound is not an exact integer");try{return n.intValueExact();}catch(ArithmeticException e){throw contract("Descriptor bound is outside supported range");}}
    private Operation operationRow(Map<String,Object> row,Map<String,Object> card){
        String op=text(row,"op_id"),cap=text(row,"capability_id"),kind=text(row,"record_kind");
        if(card==null||!cap.equals(card.get("capability_id"))||!kind.equals(card.get("record_kind")))throw contract("Operation card/slot identity differs "+op);
        boolean wire=Boolean.TRUE.equals(row.get("wire_opcode_surface_eligible"));
        if(!wire){
            String surface=text(card,"surface"),definition=surface.equals("LifecyclePlan")?"Metadata":surface;
            definition(definition);String binding=card.get("declaration_codec_binding") instanceof String s?s:surface;
            return new Operation(op,cap,kind,definition,false,binding,List.of(),List.of());
        }
        List<OperandSlot> operands=new ArrayList<>();for(Object raw:Json.array(row.get("operand_slots"))){
            Map<String,Object> slot=Json.object(raw);int position=integer(slot.get("slot"));if(position!=operands.size())throw contract("Noncontiguous operand slots "+op);
            operands.add(new OperandSlot(text(slot,"role"),position,compile("slot/"+op+"/operand/"+position,Json.object(slot.get("codec")))));
        }
        List<AttributeSlot> attrs=new ArrayList<>();for(Object raw:Json.array(row.get("attribute_slots"))){
            Map<String,Object> slot=Json.object(raw);int position=integer(slot.get("slot"));if(position!=attrs.size())throw contract("Noncontiguous attribute slots "+op);
            attrs.add(new AttributeSlot(text(slot,"name"),position,compile("slot/"+op+"/attr/"+position,Json.object(slot.get("descriptor")))));
        }
        return new Operation(op,cap,kind,text(row,"definition_ref"),true,"",operands,attrs);
    }
    private static Descriptor compile(String id,Map<String,Object> row){
        return switch(text(row,"kind")){
            case "ref" -> new Ref(id,text(row,"id"));
            case "primitive" -> {
                Map<String,Object> schema=Json.object(row.get("schema"));String type=text(schema,"type");
                if(!Set.of("string","boolean").contains(type))throw contract("Unknown primitive "+id);yield new Primitive(id,type,schema);
            }
            case "enum" -> new EnumValue(id,Json.array(row.get("values")).stream().map(Json::text).toList());
            case "constant" -> new Constant(id,text(row,"value"));
            case "format_constant" -> new FormatConstant(id,text(row,"canonical"),text(row,"compact"));
            case "record" -> compileRecord(id,row);
            case "list" -> {
                int min=integer(row.get("min"));Integer max=row.get("max")==null?null:integer(row.get("max"));
                if(min<0||max!=null&&max<min||!(row.get("unique") instanceof Boolean))throw contract("Invalid list descriptor "+id);
                yield new ListDef(id,compile(id+"/*",Json.object(row.get("item"))),min,max,Boolean.TRUE.equals(row.get("unique")));
            }
            case "ordered_slots" -> new Slots(id,compileChildren(id,Json.array(row.get("slots")),"/"));
            case "union" -> {
                List<Descriptor> alternatives=compileChildren(id,Json.array(row.get("variants")),"/#");
                if(alternatives.isEmpty())throw contract("Empty union descriptor "+id);yield new Union(id,alternatives);
            }
            default -> throw contract("Unknown descriptor kind in "+id);
        };
    }
    private static RecordDef compileRecord(String id,Map<String,Object> row){
        List<Field> fields=new ArrayList<>();Set<String> names=new HashSet<>();
        for(Object item:Json.array(row.get("fields"))){Map<String,Object> field=Json.object(item);String name=text(field,"name");
            if(!names.add(name))throw contract("Duplicate descriptor field "+id+"/"+name);fields.add(new Field(name,compile(id+"/"+name,Json.object(field.get("codec")))));}
        return new RecordDef(id,fields);
    }
    private static List<Descriptor> compileChildren(String id,List<Object> values,String separator){
        List<Descriptor> out=new ArrayList<>();for(Object value:values)out.add(compile(id+separator+out.size(),Json.object(value)));return out;
    }
    private void checkReferences(Descriptor d){
        if(d instanceof Ref r){definition(r.definition());return;}
        if(d instanceof RecordDef r)for(Field f:r.fields())checkReferences(f.codec());
        else if(d instanceof ListDef l)checkReferences(l.item());
        else if(d instanceof Slots s)for(Descriptor item:s.slots())checkReferences(item);
        else if(d instanceof Union u)for(Descriptor item:u.alternatives())checkReferences(item);
    }
    private void compileDispatches(Descriptor d,Map<String,Dispatch> out){
        if(d instanceof RecordDef r)for(Field f:r.fields())compileDispatches(f.codec(),out);
        else if(d instanceof ListDef l)compileDispatches(l.item(),out);
        else if(d instanceof Slots s)for(Descriptor item:s.slots())compileDispatches(item,out);
        else if(d instanceof Union u){
            if(out.putIfAbsent(u.id(),makeDispatch(u))!=null)throw contract("Duplicate union identity "+u.id());
            for(Descriptor branch:u.alternatives())compileDispatches(branch,out);
        }
    }
    private Dispatch makeDispatch(Union union){
        List<Descriptor> choices=union.alternatives().stream().map(this::resolve).toList();
        if(choices.stream().allMatch(d->d instanceof Primitive)){
            if(choices.stream().map(Descriptor::id).collect(java.util.stream.Collectors.toSet()).equals(Set.of("SDec","Bool"))&&choices.size()==2){
                Map<String,Integer> tokens=new LinkedHashMap<>();for(int i=0;i<choices.size();i++)tokens.put(choices.get(i).id().equals("Bool")?"BOOLEAN":"STRING",i);
                return new Dispatch("",-1,tokens,false,true);
            }
            Map<String,Integer> widths=new LinkedHashMap<>();for(int i=0;i<choices.size();i++){
                String width=switch(choices.get(i).id()){case "F32Bits"->"8";case "F64Bits"->"16";default->throw contract("Unknown untagged union "+union.id());};
                if(widths.putIfAbsent(width,i)!=null)throw contract("Ambiguous floating width union "+union.id());
            }return new Dispatch("",-1,widths,true,false);
        }
        if(!(choices.get(0) instanceof RecordDef first)||choices.stream().anyMatch(d->!(d instanceof RecordDef)))throw contract("Unresolved discriminant "+union.id());
        for(int slot=0;slot<first.fields().size();slot++){
            Field f=first.fields().get(slot);if(!(f.codec() instanceof Constant))continue;
            Map<String,Integer> tags=new LinkedHashMap<>();boolean distinct=true;
            for(int i=0;i<choices.size();i++){
                RecordDef rec=(RecordDef)choices.get(i);
                if(slot>=rec.fields().size()){distinct=false;break;}
                Field other=rec.fields().get(slot);
                if(!other.name().equals(f.name())||!(other.codec() instanceof Constant c)||tags.putIfAbsent(c.value(),i)!=null){distinct=false;break;}
            }
            if(distinct)return new Dispatch(f.name(),slot,tags,false,false);
        }throw contract("Union branches lack exact named/positional discriminator "+union.id());
    }
    private void verifyOperationRecord(Operation op){
        Descriptor d=resolve(definition(op.definitionId()));if(!(d instanceof RecordDef rec))throw contract("Opcode lacks record definition "+op.opId());
        boolean spelling=false;
        for(Field f:rec.fields()){
            if(f.name().equals("op")&&f.codec() instanceof Constant c)spelling=op.opId().equals(c.value());
            if(f.name().equals("operands")){
                if(!(f.codec() instanceof Slots s)||s.slots().size()!=op.operands().size())throw contract("Operand codec mismatch "+op.opId());
                for(OperandSlot slot:op.operands())if(!schema(s.slots().get(slot.slot()),R8Product.Format.CANONICAL).equals(schema(slot.codec(),R8Product.Format.CANONICAL)))throw contract("Operand slot differs "+op.opId()+"/"+slot.role());
            }
            if(f.name().equals("attrs")){
                if(!(f.codec() instanceof RecordDef attrs)||attrs.fields().size()!=op.attributes().size())throw contract("Attribute codec mismatch "+op.opId());
                for(AttributeSlot slot:op.attributes()){
                    Field field=attrs.fields().get(slot.slot());if(!field.name().equals(slot.name())||!schema(field.codec(),R8Product.Format.CANONICAL).equals(schema(slot.codec(),R8Product.Format.CANONICAL)))throw contract("Attribute slot differs "+op.opId()+"/"+slot.name());
                }
            }
        }if(!spelling)throw contract("Opcode record discriminator differs "+op.opId());
    }
    private static Object n(int count){return BigDecimal.valueOf(count);}
    static Map<String,Object> schema(Descriptor d,R8Product.Format format){
        if(d instanceof Ref ref)return Json.obj("$ref","#/$defs/"+ref.definition());
        if(d instanceof Primitive p)return p.schema();
        if(d instanceof EnumValue e)return Json.obj("enum",e.values());
        if(d instanceof Constant c)return Json.obj("const",c.value());
        if(d instanceof FormatConstant c)return Json.obj("const",c.forFormat(format));
        if(d instanceof RecordDef r){
            if(format==R8Product.Format.COMPACT)return exactArray(r.fields().stream().map(Field::codec).toList(),format);
            Map<String,Object> properties=new LinkedHashMap<>();for(Field f:r.fields())properties.put(f.name(),schema(f.codec(),format));
            return Json.obj("type","object","properties",properties,"required",List.copyOf(properties.keySet()),"additionalProperties",false);
        }
        if(d instanceof Slots s)return exactArray(s.slots(),format);
        if(d instanceof ListDef l){
            Map<String,Object> result=Json.obj("type","array","items",schema(l.item(),format),"minItems",n(l.min()));
            if(l.max()!=null)result.put("maxItems",n(l.max()));if(l.unique())result.put("uniqueItems",true);return result;
        }
        if(d instanceof Union u)return Json.obj("oneOf",u.alternatives().stream().map(x->schema(x,format)).toList());
        throw contract("Unknown descriptor projection");
    }
    private static Map<String,Object> exactArray(List<Descriptor> values,R8Product.Format format){
        Map<String,Object> result=Json.obj("type","array","minItems",n(values.size()),"maxItems",n(values.size()),"items",false);
        if(!values.isEmpty())result.put("prefixItems",values.stream().map(v->schema(v,format)).toList());return result;
    }
}
