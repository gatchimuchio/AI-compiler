package aic;

import aic.R8SymbolCodec.*;
import aic.R8SymbolJson.Checkpoint;
import aic.R8TypedCore.*;
import static aic.R8TypedCore.*;
import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Actual nominal type declaration resolution and by-value cycle/lifecycle checks. */
final class R8CoreTypes {
    private R8CoreTypes(){}
    private record Declared(String id,TypeKind kind,RecordValue syntax,RecordValue definition,List<Component> components){}
    private static final Set<String> BUILTINS=Set.of("void","bool","i8","i16","i32","i64","i128","u8","u16","u32","u64","u128","f32","f64");
    private static final Set<TypeKind> BY_VALUE=Set.of(TypeKind.VECTOR,TypeKind.ARRAY,TypeKind.RECORD,TypeKind.TUPLE,TypeKind.UNION,TypeKind.VARIANT);
    static Map<String,Type> build(RecordValue module,Checkpoint checkpoint){
        return build(records(module,"types"),checkpoint);
    }
    static Map<String,Type> build(List<RecordValue> typeDeclarations,Checkpoint checkpoint){
        Map<String,Declared> declarations=new LinkedHashMap<>();
        for(RecordValue syntax:typeDeclarations){
            checkpoint.check();String id=text(syntax,"id");TypeKind kind=TypeKind.from(text(syntax,"kind"));RecordValue definition=record(syntax.field("definition"));
            Declared d=new Declared(id,kind,syntax,definition,components(kind,definition));Declared previous=declarations.putIfAbsent(id,d);
            if(previous!=null)throw new R8TypedCore.Fault("E_TYPE","DUPLICATE_TYPE_ID","Duplicate exact TypeId "+id,syntax.field("id").span(),previous.syntax().field("id").span(),null);
            checkBuiltin(d);
        }
        Map<String,Set<String>> dependencies=new LinkedHashMap<>();Map<String,List<String>> reverse=new HashMap<>();
        for(Declared d:declarations.values()){
            checkpoint.check();validate(d,declarations);
            Set<String> children=new LinkedHashSet<>();if(BY_VALUE.contains(d.kind()))for(Component c:d.components())if(c.typeId()!=null)children.add(c.typeId());
            dependencies.put(d.id(),children);for(String child:children)reverse.computeIfAbsent(child,k->new ArrayList<>()).add(d.id());
        }
        ArrayDeque<String> ready=new ArrayDeque<>();dependencies.forEach((id,children)->{if(children.isEmpty())ready.add(id);});
        Map<String,Type> resolved=new HashMap<>();while(!ready.isEmpty()){
            checkpoint.check();String id=ready.removeFirst();Declared d=declarations.get(id);resolved.put(id,lifecycle(d,resolved));
            for(String user:reverse.getOrDefault(id,List.of()))if(dependencies.get(user).remove(id)&&dependencies.get(user).isEmpty())ready.addLast(user);
        }
        if(resolved.size()!=declarations.size())for(Declared d:declarations.values())if(!resolved.containsKey(d.id()))throw error("E_TYPE","BY_VALUE_TYPE_CYCLE",d.syntax(),"Unsized by-value type cycle at "+d.id());
        Map<String,Type> out=new LinkedHashMap<>();for(String id:declarations.keySet())out.put(id,resolved.get(id));return ordered(out);
    }
    private static void checkBuiltin(Declared d){
        String expected=switch(d.kind()){
            case VOID->"void";case BOOL->"bool";case INT->(bool(d.definition(),"signed")?"i":"u")+text(d.definition(),"width");case FLOAT->"f"+text(d.definition(),"bits");default->null;
        };
        if(expected!=null&&!expected.equals(d.id())||expected==null&&BUILTINS.contains(d.id()))throw error("E_TYPE","BUILTIN_TYPE_IDENTITY",d.syntax(),"Reserved builtin name/definition differs for "+d.id());
        if(d.id().startsWith("r8.h.")&&!d.id().matches("r8\\.h\\.[0-9a-f]{64}"))throw error("E_TYPE","HELPER_TYPE_IDENTITY",d.syntax().field("id"),"Malformed nominal helper TypeId");
    }
    private static List<Component> components(TypeKind kind,RecordValue d){
        if(kind==TypeKind.VECTOR||kind==TypeKind.ARRAY||kind==TypeKind.DYNAMIC_ARRAY)return List.of(new Component("element",text(d,kind==TypeKind.VECTOR?"lane_type":"element_type"),null));
        String list=switch(kind){case RECORD->"fields";case TUPLE->"elements";case UNION->"members";case VARIANT->"alternatives";default->null;};
        if(list==null)return List.of();List<Component> out=new ArrayList<>();Set<String> ids=new HashSet<>();Set<BigInteger> tags=new HashSet<>();
        for(RecordValue item:records(d,list)){
            String field=kind==TypeKind.TUPLE?"position_id":"id",id=text(item,field);
            if(!ids.add(id))throw error("E_TYPE","DUPLICATE_COMPONENT_ID",item.field(field),"Duplicate component identity "+id);
            Value payload=kind==TypeKind.VARIANT?option(item.field("payload_type")):item.field("type");
            BigInteger tag=kind==TypeKind.VARIANT?decimal(item.field("tag_value"),39):null;
            // Unsigned 128-bit tags are legal, so check the exact declared domain below.
            if(tag!=null&&!tags.add(tag))throw error("E_TYPE","DUPLICATE_VARIANT_TAG",item.field("tag_value"),"Duplicate variant tag");
            out.add(new Component(id,payload==null?null:text(payload),tag));
        }return List.copyOf(out);
    }
    private static Declared reference(Map<String,Declared> declarations,Value ref,boolean allowVoid){
        Declared child=declarations.get(text(ref));if(child==null||!allowVoid&&child.kind()==TypeKind.VOID)throw error("E_TYPE","UNKNOWN_OR_VOID_TYPE",ref,"Absent or inappropriate TypeId "+text(ref));return child;
    }
    private static void validate(Declared d,Map<String,Declared> declarations){
        RecordValue def=d.definition();
        switch(d.kind()){
            case VECTOR->{Declared lane=reference(declarations,def.field("lane_type"),false);if(!Set.of(TypeKind.BOOL,TypeKind.INT,TypeKind.FLOAT).contains(lane.kind()))throw error("E_TYPE","INVALID_VECTOR_LANE",def.field("lane_type"),"Vector lane is not a scalar builtin");}
            case ARRAY->{reference(declarations,def.field("element_type"),false);unsigned(def.field("length"),64);}
            case DYNAMIC_ARRAY->reference(declarations,def.field("element_type"),false);
            case RECORD,TUPLE,UNION,VARIANT->{
                validateLayout(record(def.field("layout")));for(Component c:d.components())if(c.typeId()!=null){Declared child=declarations.get(c.typeId());if(child==null||child.kind()==TypeKind.VOID)throw error("E_TYPE","INVALID_COMPONENT_TYPE",def,"Unknown/void component "+c.id()+" type "+c.typeId());}
                if(d.kind()==TypeKind.VARIANT){Declared tag=reference(declarations,def.field("tag_type"),false);if(tag.kind()!=TypeKind.INT)throw error("E_TYPE","VARIANT_TAG_TYPE",def.field("tag_type"),"Variant tag type must be exact integer TypeId");
                    for(RecordValue alt:records(def,"alternatives"))integerFor(alt.field("tag_value"),Integer.parseInt(text(tag.definition(),"width")),bool(tag.definition(),"signed"));}
            }
            case REFERENCE->{
                reference(declarations,def.field("referent_type"),false);String owner=text(def,"ownership"),rights=text(def,"rights");
                if(owner.equals("BORROW_READ")&&!rights.equals("RO")||owner.equals("BORROW_WRITE")&&!rights.equals("RW"))throw error("E_TYPE","REFERENCE_QUALIFIER",def,"Borrow rights differ from declared lease");
            }
            case RAW_PTR->reference(declarations,def.field("referent_type"),true);
            case TASK,THREAD->reference(declarations,def.field("result_type"),true);
            case CAPABILITY_HANDLE->validateCapability(def,d.id());
            default->{ }
        }
    }
    static BigInteger decimal(Value value,int maxDigits){String s=text(value);int digits=s.startsWith("-")?s.length()-1:s.length();if(digits>maxDigits)throw error("E_TYPE","INTEGER_RANGE",value,"Decimal value is outside the bounded mathematical domain");return new BigInteger(s);}
    static BigInteger integerFor(Value value,int width,boolean signed){
        BigInteger n=decimal(value,39);BigInteger min=signed?BigInteger.ONE.shiftLeft(width-1).negate():BigInteger.ZERO;
        BigInteger max=BigInteger.ONE.shiftLeft(signed?width-1:width).subtract(BigInteger.ONE);
        if(n.compareTo(min)<0||n.compareTo(max)>0)throw error("E_TYPE","INTEGER_RANGE",value,"Exact integer literal exceeds declared width and sign");return n;
    }
    static BigInteger unsigned(Value value,int width){return integerFor(value,width,false);}
    static void alignment(Value v){BigInteger n=unsigned(v,64);if(n.signum()==0||n.bitCount()!=1)throw error("E_TYPE","INVALID_ALIGNMENT",v,"Alignment must be a positive power of two");}
    private static void validateLayout(RecordValue layout){for(String field:List.of("pack","align_override")){Value value=option(layout.field(field));if(value!=null)alignment(value);}}
    private static final class CapabilitiesHolder {
        static final Map<String,Map<String,String>> KINDS=capabilities();
        private static Map<String,Map<String,String>> capabilities(){Map<String,Map<String,String>> out=new HashMap<>();for(Map<String,Object> row:R8Product.current().linesAsset("DP10_FinalCapabilityRegistry.jsonl")){
            String kind=Json.text(row.get("kind_id"));Map<String,String> classes=new HashMap<>();for(Object raw:Json.array(row.get("rights_classes"))){Map<String,Object> c=Json.object(raw);classes.put(Json.text(c.get("class_id")),Json.text(Json.object(c.get("type_decl")).get("id")));}out.put(kind,Map.copyOf(classes));
        }return Map.copyOf(out);}
    }
    private static final class KnownHelpers {
        static final Map<String,Map<String,Object>> DECLARATIONS=load();
        private static Map<String,Map<String,Object>> load(){
            R8Product product=R8Product.current();Map<String,Map<String,Object>> out=new HashMap<>();
            for(String asset:List.of("DP10_ServiceInputConcreteTypeDecls.jsonl","DP10_ProcessInfoConcreteTypeDecls.jsonl"))for(Map<String,Object> row:product.linesAsset(asset))add(out,Json.object(row.get("type_decl")));
            for(Map<String,Object> row:product.linesAsset("DP10_FinalCapabilityRegistry.jsonl"))for(Object raw:Json.array(row.get("rights_classes")))add(out,Json.object(Json.object(raw).get("type_decl")));
            for(Map<String,Object> row:product.linesAsset("DP10_FinalOpenedFileResult.jsonl"))add(out,Json.object(Json.object(row.get("concrete_full_mode_policy_example")).get("type_decl")));
            return Map.copyOf(out);
        }
        private static void add(Map<String,Map<String,Object>> out,Map<String,Object> decl){String id=Json.text(decl.get("id"));Map<String,Object> old=out.putIfAbsent(id,decl);if(old!=null&&!old.equals(decl))throw new AicException("E_PROFILE_UNKNOWN","Frozen concrete helper declarations conflict: "+id);}
    }
    private static Object named(Value raw){Value v=R8SymbolCodec.content(raw);if(v instanceof ScalarValue s)return s.kind()==ScalarKind.BOOLEAN?s.bool():s.text();if(v instanceof SequenceValue s)return s.values().stream().map(R8CoreTypes::named).toList();
        if(v instanceof RecordValue record){Map<String,Object> out=new LinkedHashMap<>();for(FieldValue f:record.fields())out.put(f.name(),named(f.value()));return out;}
        throw new IllegalStateException("Unreachable descriptor value");
    }
    private static NominalState nominal(Declared d){
        if(!d.id().startsWith("r8.h."))return NominalState.ORDINARY;Map<String,Object> known=KnownHelpers.DECLARATIONS.get(d.id());if(known==null)return NominalState.REQUIRES_FAMILY_BINDING;
        if(!known.equals(named(d.syntax())))throw error("E_TYPE","HELPER_DECLARATION_SHAPE",d.syntax(),"Known exact nominal helper TypeId has a differing declaration");return NominalState.EXACT_CONCRETE_HELPER;
    }
    private static void validateCapability(RecordValue def,String typeId){
        String kind=text(def,"kind_id"),rights=text(def,"rights_class");String helper=CapabilitiesHolder.KINDS.getOrDefault(kind,Map.of()).get(rights);
        if(helper==null)throw error("E_TYPE","CAPABILITY_KIND_RIGHTS",def,"Unknown exact handle kind or closed rights class");
        if(typeId.startsWith("r8.h.")&&!typeId.equals(helper))throw error("E_TYPE","HELPER_TYPE_IDENTITY",def,"Capability helper identity differs from frozen nominal declaration");
    }
    private static Type lifecycle(Declared d,Map<String,Type> resolved){
        boolean copy=true,move=true,compare=true,linear=false;
        switch(d.kind()){
            case VOID->{copy=false;move=false;compare=false;}
            case RAW_PTR->compare=false;
            case DYNAMIC_ARRAY,TASK,THREAD,CAPABILITY_HANDLE,EFFECT_TOKEN->{copy=false;compare=false;linear=true;}
            case REFERENCE->{String owner=text(d.definition(),"ownership");copy=owner.equals("NONOWNING")&&text(d.definition(),"rights").equals("RO");linear=!copy;}
            case ARRAY,VECTOR,RECORD,TUPLE,UNION,VARIANT->{for(Component c:d.components())if(c.typeId()!=null){Type child=resolved.get(c.typeId());copy&=child.copyable();move&=child.movable();compare&=child.comparable();linear|=child.linear();}}
            default->{ }
        }
        return new Type(d.id(),d.kind(),d.syntax(),d.definition(),d.components(),copy,move,compare,linear,nominal(d));
    }
    private record LiteralWork(Type type,RecordValue literal){}
    static void validateLiteral(Type type,RecordValue literal,Map<String,Type> types,Checkpoint checkpoint){
        ArrayDeque<LiteralWork> pending=new ArrayDeque<>();pending.push(new LiteralWork(type,literal));
        while(!pending.isEmpty()){
            checkpoint.check();LiteralWork w=pending.pop();Type t=w.type();RecordValue l=w.literal();String kind=text(l,"kind");Value value=l.field("value");
            String expected=switch(t.kind()){case BOOL->"BOOL";case INT->"INT";case FLOAT->"F"+t.width();case VECTOR->"VECTOR";case ARRAY->"ARRAY";case RECORD->"RECORD";case TUPLE->"TUPLE";case UNION->"UNION";case VARIANT->"VARIANT";case BYTES->"BYTES";case STRING->"STRING";default->null;};
            if(!kind.equals(expected))throw error("E_TYPE","LITERAL_TYPE_MISMATCH",l,"Literal kind differs from exact declared TypeId "+t.id());
            if(t.kind()==TypeKind.INT){integerFor(value,t.width(),t.signed());continue;}
            if(t.kind()==TypeKind.ARRAY||t.kind()==TypeKind.VECTOR){
                List<Value> values=seq(value);BigInteger n=t.kind()==TypeKind.VECTOR?new BigInteger(t.field("lane_count")):unsigned(t.definition().field("length"),64);
                if(!n.equals(BigInteger.valueOf(values.size())))throw error("E_TYPE","LITERAL_CARDINALITY",value,"Literal component count differs from declared type");
                for(int i=values.size()-1;i>=0;i--)pending.push(new LiteralWork(types.get(t.elementTypeId()),record(values.get(i))));continue;
            }
            if(t.kind()==TypeKind.RECORD||t.kind()==TypeKind.TUPLE){
                List<Value> values=seq(value);if(values.size()!=t.components().size())throw error("E_TYPE","LITERAL_CARDINALITY",value,"Literal ordered component count differs");
                for(int i=values.size()-1;i>=0;i--)pending.push(new LiteralWork(types.get(t.components().get(i).typeId()),record(values.get(i))));continue;
            }
            if(t.kind()==TypeKind.UNION||t.kind()==TypeKind.VARIANT){
                RecordValue tagged=record(value);Component selected=null;Value payload;
                if(t.kind()==TypeKind.UNION){String member=text(tagged,"member");for(Component c:t.components())if(c.id().equals(member))selected=c;payload=tagged.field("payload");}
                else{Type tagType=types.get(t.field("tag_type"));BigInteger tag=integerFor(tagged.field("tag"),tagType.width(),tagType.signed());for(Component c:t.components())if(tag.equals(c.tag()))selected=c;payload=option(tagged.field("payload"));}
                if(selected==null||(selected.typeId()==null)!=(payload==null))throw error("E_TYPE","LITERAL_TAG_PAYLOAD",tagged,"Literal active alternative/payload differs from declaration");
                if(payload!=null)pending.push(new LiteralWork(types.get(selected.typeId()),record(payload)));
            }
        }
    }
}
