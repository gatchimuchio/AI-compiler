package aic;

import aic.R8LogicalValue.Bytes;
import aic.R8LogicalValue.Numeric;
import aic.R8LogicalValue.Sequence;
import aic.R8LogicalValue.Text;
import aic.R8LogicalValue.Union;
import aic.R8LogicalValue.Value;
import aic.R8LogicalValue.Variant;
import aic.R8LogicalValue.Protected;
import aic.R8TypedCore.Component;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import aic.R8NumericValue.Scalar;
import aic.R8NumericValue.ScalarType;
import aic.R8NumericValue.Trap;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import static aic.R8LogicalValue.*;

/** D07 exact logical aggregate, bytes and UTF-8 transitions; ownership actions are separately planned. */
final class R8AggregateMath {
    private R8AggregateMath(){}
    enum SelectorKind { FIELD,POSITION }
    record Selector(SelectorKind kind,String id){
        Selector{Objects.requireNonNull(kind);require(id!=null&&!id.isEmpty(),"Exact component selector identity");}
    }
    enum Absent { INSTANCE }
    private record Rule(Set<String> attributes,int arity){}
    private static final class Registry {
        final Map<String,Rule> rules;
        Registry(){
            Map<String,Map<String,Object>> normal=new TreeMap<>();
            R8Product product=R8Product.current();
            for(Map<String,Object> row:product.linesAsset("OpcodeSchema.normalized.jsonl"))normal.put(text(row,"op_id"),row);
            Map<String,Rule> actual=new TreeMap<>();
            int total=0;
            for(Map<String,Object> row:product.linesAsset("DP07_FinalOperationRows.jsonl")){
                total++;String op=text(row,"op_id");
                if(op.startsWith("constant.")||op.startsWith("global.")||op.startsWith("layout."))continue;
                Map<String,Object> source=normal.get(op);if(source==null)throw invalid("Missing exact DP07 operation source "+op);
                Set<String> attrs=new TreeSet<>();
                for(Object a:Json.array(source.get("required_attrs")))attrs.add(text(Json.object(a),"name"));
                if(actual.putIfAbsent(op,new Rule(Set.copyOf(attrs),Json.array(source.get("operand_roles")).size()))!=null)
                    throw invalid("Duplicate DP07 operation "+op);
            }
            if(total!=68||actual.size()!=56)throw invalid("Adopted aggregate operation population differs");
            rules=Collections.unmodifiableMap(actual);
        }
    }
    private static final class Holder{static final Registry REGISTRY=new Registry();}
    static Set<String> opcodes(){return Holder.REGISTRY.rules.keySet();}
    static boolean supports(String opcode){return Holder.REGISTRY.rules.containsKey(opcode);}
    private static Rule rule(String opcode){Rule r=Holder.REGISTRY.rules.get(opcode);if(r==null)throw new AicException("E_CAPABILITY_UNSUPPORTED","Unknown DP07 aggregate operation "+opcode);return r;}

    /** Operands are exact Type declarations or explicitly typed structural selectors/absent optional slots.
     * Ordered list roles are flattened at the typed caller, with no implicit insertion. */
    static void validate(Graph graph,String opcode,List<?> operands,Type result,Map<String,Object> attrs){
        Objects.requireNonNull(graph);Objects.requireNonNull(operands);Objects.requireNonNull(attrs);
        Rule rule=rule(opcode);require(rule.attributes().equals(attrs.keySet()),"Exact DP07 attributes differ");
        boolean list=Set.of("array.construct","record.construct","tuple.construct","bytes.construct","string.from_codepoints","dynamic_array.new").contains(opcode);
        require(list||operands.size()==rule.arity(),"Exact DP07 operand slot count differs");
        for(Object operand:operands)if(operand instanceof Type t)actual(graph,t);
        if(result!=null)actual(graph,result);
        if(opcode.startsWith("dynamic_array.")){validateDynamic(graph,opcode,operands,result,attrs);return;}
        if(opcode.startsWith("bytes.")||opcode.startsWith("string.")){validateTextual(opcode,operands,result,attrs);return;}
        if(opcode.equals("value.copy")||opcode.equals("value.move")){
            Type input=operandType(operands,0);sameType(input,result,"Exact value copy/move result");
            require(opcode.equals("value.copy")?input.copyable():input.movable(),"Value lifecycle prohibits selected transfer");return;
        }
        TypeKind kind=TypeKind.from(opcode.substring(0,opcode.indexOf('.')));
        String action=opcode.substring(opcode.indexOf('.')+1);
        if(action.equals("construct")){
            requireKind(result,kind);
            switch(kind){
                case ARRAY -> {
                    BigInteger length=new BigInteger(result.field("length"));
                    require(length.equals(BigInteger.valueOf(operands.size())),"Exact fixed array element count");
                    Type element=type(graph,result.elementTypeId());for(int i=0;i<operands.size();i++)sameType(element,operandType(operands,i),"Array element type");
                }
                case RECORD,TUPLE -> {
                    require(result.components().size()==operands.size(),"Exact aggregate constructor component count");
                    for(int i=0;i<operands.size();i++)sameType(type(graph,result.components().get(i).typeId()),operandType(operands,i),"Ordered constructor component type");
                }
                case UNION -> sameType(type(graph,member(result,attribute(attrs,"member")).typeId()),operandType(operands,0),"Exact union member type");
                case VARIANT -> checkVariantPayload(graph,result,tag(attrs),operands.get(0));
                default -> throw invalid("Invalid aggregate constructor kind");
            }
            return;
        }
        Type source=operandType(operands,0);requireKind(source,kind);
        switch(action){
            case "eq" -> {
                sameType(source,operandType(operands,1),"Exact same named aggregate for equality");
                require(source.comparable(),"Aggregate type is not comparable");
                scalarType(result,"bool");
            }
            case "active" -> {
                if(kind==TypeKind.UNION)scalarType(result,"u64");
                else if(kind==TypeKind.VARIANT)sameType(type(graph,source.field("tag_type")),result,"Exact variant tag type");
                else throw invalid("Active inspection requires a union or variant");
            }
            case "extract","insert" -> {
                boolean extraction=action.equals("extract");
                Component c=null;Type selected;
                switch(kind){
                    case ARRAY -> {scalarType(operandType(operands,1),"u64");selected=type(graph,source.elementTypeId());}
                    case RECORD,TUPLE -> {
                        Selector s=selector(operands,1,kind==TypeKind.RECORD?SelectorKind.FIELD:SelectorKind.POSITION);
                        c=member(source,s.id());selected=type(graph,c.typeId());
                    }
                    case UNION -> {c=member(source,attribute(attrs,"member"));selected=type(graph,c.typeId());}
                    case VARIANT -> {c=alternative(source,tag(attrs));selected=c.typeId()==null?null:type(graph,c.typeId());}
                    default -> throw invalid("Unknown selected aggregate type");
                }
                if(extraction){
                    String transfer=attribute(attrs,"transfer");require(Set.of("COPY","MOVE").contains(transfer),"Exact extract transfer");
                    if(selected==null){require(result==null&&transfer.equals("COPY"),"No-payload variant extraction has no result and COPY");}
                    else{
                        sameType(selected,result,"Exact selected extract type");
                        require(transfer.equals("COPY")?selected.copyable():selected.movable(),"Selected type lifecycle forbids extraction");
                    }
                }else{
                    sameType(source,result,"Functional insertion exact original type");
                    Object replacement=operands.get(operands.size()-1);
                    if(selected==null)require(replacement==Absent.INSTANCE,"No-payload variant requires explicit NONE");
                    else require(replacement instanceof Type&&selected.equals(replacement),"Exact replacement type differs");
                    if(kind==TypeKind.ARRAY&&new BigInteger(source.field("length")).compareTo(BigInteger.ONE)>0)
                        require(type(graph,source.elementTypeId()).copyable(),"Functional insert cannot copy retained linear elements");
                    if(kind==TypeKind.RECORD||kind==TypeKind.TUPLE){
                        String selectedId=Objects.requireNonNull(c).id();
                        for(Component retained:source.components())if(!retained.id().equals(selectedId))
                            require(type(graph,retained.typeId()).copyable(),"Functional insert cannot copy retained owner components");
                    }
                }
            }
            default -> throw invalid("Unrecognized DP07 aggregate operation");
        }
    }

    private static void validateTextual(String opcode,List<?> operands,Type result,Map<String,Object> attrs){
        String family=opcode.substring(0,opcode.indexOf('.')),action=opcode.substring(opcode.indexOf('.')+1);
        String main=family.equals("bytes")?"bytes":"string";
        switch(opcode){
            case "bytes.construct" -> {for(int i=0;i<operands.size();i++)scalarType(operandType(operands,i),"u8");requireKind(result,TypeKind.BYTES);}
            case "string.from_codepoints" -> {for(int i=0;i<operands.size();i++)scalarType(operandType(operands,i),"u32");requireKind(result,TypeKind.STRING);}
            case "string.from_bytes","string.utf8_refresh","string.from_c_bytes" -> {
                requireKind(operandType(operands,0),TypeKind.BYTES);requireKind(result,TypeKind.STRING);
                if(opcode.equals("string.from_c_bytes"))require(Set.of("reject_extra","allow_bounded_extra").contains(attribute(attrs,"trailing_policy")),"Exact bounded C-string trailing policy");
            }
            case "string.to_bytes","string.to_c_bytes" -> {requireKind(operandType(operands,0),TypeKind.STRING);requireKind(result,TypeKind.BYTES);}
            default -> {
                Type t=operandType(operands,0);requireKind(t,TypeKind.from(main));
                switch(action){
                    case "compare","eq" -> {sameType(t,operandType(operands,1),"Exact textual operand type");scalarType(result,action.equals("eq")?"bool":"i32");}
                    case "concat" -> {sameType(t,operandType(operands,1),"Exact textual concatenation type");sameType(t,result,"Exact concatenation result");}
                    case "length","byte_length","codepoint_length" -> scalarType(result,"u64");
                    case "index","byte_index","codepoint_index" -> {scalarType(operandType(operands,1),"u64");scalarType(result,action.equals("codepoint_index")?"u32":"u8");}
                    case "insert","insert_codepoint" -> {
                        scalarType(operandType(operands,1),"u64");scalarType(operandType(operands,2),action.equals("insert")?"u8":"u32");
                        sameType(t,result,"Exact textual replacement type");
                    }
                    case "slice","slice_codepoints" -> {
                        scalarType(operandType(operands,1),"u64");scalarType(operandType(operands,2),"u64");sameType(t,result,"Exact textual slice type");
                    }
                    default -> throw invalid("Unknown bytes/string operation");
                }
            }
        }
    }
    private static void checkVariantPayload(Graph graph,Type variant,BigInteger tag,Object operand){
        Component c=alternative(variant,tag);
        if(c.typeId()==null)require(operand==Absent.INSTANCE,"Exact no-payload variant NONE");
        else require(operand instanceof Type&&type(graph,c.typeId()).equals(operand),"Exact declared variant payload type");
    }
    private static Type operandType(List<?> operands,int index){
        if(!(operands.get(index) instanceof Type type))throw invalid("Actual operand role requires a resolved TypeDecl");return type;
    }
    private static Selector selector(List<?> operands,int index,SelectorKind kind){
        if(!(operands.get(index) instanceof Selector s)||s.kind()!=kind)throw invalid("Exact structural selector role differs");return s;
    }
    private static void sameType(Type expected,Type actual,String reason){require(expected!=null&&expected.equals(actual),reason);}
    private static void requireKind(Type t,TypeKind kind){require(t!=null&&t.kind()==kind,"Exact "+kind+" TypeDecl required");}
    private static void scalarType(Type type,String id){require(type!=null&&type.id().equals(id),"Exact scalar "+id+" TypeRef required");}
    private static String text(Map<String,Object> row,String key){return Json.text(row.get(key));}
    private static String attribute(Map<String,Object> attrs,String key){Object value=attrs.get(key);if(!(value instanceof String s))throw invalid("Missing exact attribute "+key);return s;}
    private static BigInteger tag(Map<String,Object> attrs){
        String s=attribute(attrs,"tag");require(s.length()<=40&&s.matches("0|-?[1-9][0-9]*"),"Canonical signed variant tag in the admitted integer width required");return new BigInteger(s);
    }
    /** Actual pure transition. Bounds/UTF-8/active-tag failures are typed semantic traps.
     * The caller performs exactly one original semantic step and actual resource reservation. */
    static Value evaluate(Graph graph,String opcode,List<?> operands,Type result,Map<String,Object> attrs,
                          long maximumValueBytes,R8SymbolJson.Checkpoint checkpoint){
        return evaluate(graph,opcode,operands,result,attrs,maximumValueBytes,checkpoint,null);
    }
    static Value evaluate(Graph graph,String opcode,List<?> operands,Type result,Map<String,Object> attrs,
                          long maximumValueBytes,R8SymbolJson.Checkpoint checkpoint,R8LogicalValue.IdentityAuthority identityAuthority){
        Objects.requireNonNull(checkpoint).check();
        List<Object> types=new ArrayList<>();
        for(Object item:operands){
            if(item instanceof Value value){actual(graph,value.type());types.add(value.type());}
            else if(item instanceof Selector||item==Absent.INSTANCE)types.add(item);
            else throw invalid("Unresolved actual DP07 operand");
        }
        validate(graph,opcode,types,result,attrs);
        if(opcode.startsWith("dynamic_array.")||opcode.equals("value.move")||
                opcode.endsWith(".extract")&&"MOVE".equals(attrs.get("transfer")))
            throw unavailable("Actual D08 ownership/dynamic-array transition required");
        if(!opcode.endsWith(".eq")){
            for(Object item:operands)if(item instanceof Value value){
                if(!value.type().copyable()||requiresRuntimeIdentity(value,checkpoint))
                    throw unavailable("Actual protected liveness and ownership transition required");
            }
            if(result!=null&&!result.copyable())throw unavailable("Actual linear aggregate construction/transfer required");
        }
        if(opcode.equals("value.copy"))return value(operands,0);
        if(opcode.startsWith("bytes."))return bytesOperation(graph,opcode,operands,result,maximumValueBytes,checkpoint);
        if(opcode.startsWith("string."))return stringOperation(graph,opcode,operands,result,attrs,maximumValueBytes,checkpoint);
        String action=opcode.substring(opcode.indexOf('.')+1);
        if(action.equals("eq"))return bool(graph,result,equal(value(operands,0),value(operands,1),identityAuthority,checkpoint));
        if(action.equals("construct"))return switch(result.kind()){
            case ARRAY,RECORD,TUPLE->sequence(graph,result,values(operands));
            case UNION->union(graph,result,attribute(attrs,"member"),value(operands,0));
            case VARIANT->variant(graph,result,tag(attrs),optional(operands.get(0)));
            default->throw invalid("Unknown aggregate constructor");
        };
        Value source=value(operands,0);
        if(action.equals("active")){
            if(source instanceof Union u)return integer(graph,result,BigInteger.valueOf(componentIndex(u.type(),u.member())));
            if(source instanceof Variant v)return integer(graph,result,v.tag());
            throw invalid("Invalid active aggregate");
        }
        if(action.equals("extract")){
            if(source instanceof Sequence seq)return seq.values().get(sequenceIndex(seq,operands));
            if(source instanceof Union u){
                if(!u.member().equals(attribute(attrs,"member")))throw trap("INACTIVE_MEMBER_OR_INVALID_TAG","Selected union member is inactive");
                return u.payload();
            }
            if(source instanceof Variant v){
                if(!v.tag().equals(tag(attrs)))throw trap("INACTIVE_MEMBER_OR_INVALID_TAG","Selected variant tag is inactive");
                return v.payload();
            }
        }
        if(action.equals("insert")){
            if(source instanceof Sequence seq){
                int index=sequenceIndex(seq,operands);List<Value> out=new ArrayList<>(seq.values());out.set(index,value(operands,2));
                return sequence(graph,result,out);
            }
            if(source instanceof Union)return union(graph,result,attribute(attrs,"member"),value(operands,1));
            if(source instanceof Variant)return variant(graph,result,tag(attrs),optional(operands.get(1)));
        }
        throw invalid("Unimplemented pure DP07 aggregate transition");
    }
    private static int sequenceIndex(Sequence source,List<?> operands){
        return switch(source.type().kind()){
            case ARRAY -> index(unsigned(value(operands,1)),source.values().size(),"INDEX_RANGE");
            case RECORD -> componentIndex(source.type(),selector(operands,1,SelectorKind.FIELD).id());
            case TUPLE -> componentIndex(source.type(),selector(operands,1,SelectorKind.POSITION).id());
            default -> throw invalid("Unrecognized aggregate sequence");
        };
    }
    private static List<Value> values(List<?> operands){
        List<Value> out=new ArrayList<>();for(Object operand:operands){if(!(operand instanceof Value value))throw invalid("Exact value list operand required");out.add(value);}return List.copyOf(out);
    }
    private static Value value(List<?> operands,int i){
        if(!(operands.get(i) instanceof Value value))throw invalid("Exact logical value operand required");return value;
    }
    private static Value optional(Object value){
        if(value==Absent.INSTANCE)return null;if(value instanceof Value v)return v;throw invalid("Exact SOME/NONE value operand required");
    }
    private static Scalar scalar(Value value){
        if(value instanceof Numeric n&&n.value() instanceof Scalar s)return s;throw invalid("Exact scalar value required");
    }
    private static BigInteger unsigned(Value value){
        Scalar s=scalar(value);require(s.type().id().equals("u64"),"Exact u64 extent/index operand required");return s.unsigned();
    }
    private static Numeric integer(Graph graph,Type type,BigInteger value){
        return numeric(graph,type,Scalar.fromInteger(ScalarType.of(type.id()),value));
    }
    private static Numeric bool(Graph graph,Type type,boolean value){return numeric(graph,type,Scalar.bool(value));}
    private static Bytes octets(Value value){if(value instanceof Bytes b)return b;throw invalid("Exact bytes logical value required");}
    private static Text unicode(Value value){if(value instanceof Text t)return t;throw invalid("Exact string logical value required");}
    private static int index(BigInteger index,int length,String reason){
        if(index.signum()<0||index.compareTo(BigInteger.valueOf(length))>=0)throw trap(reason,"Actual logical index is out of range");
        return index.intValueExact();
    }
    private record Range(int start,int end){int length(){return end-start;}}
    private static Range range(BigInteger start,BigInteger length,int extent,String reason){
        BigInteger end=BigInteger.valueOf(extent);
        if(start.signum()<0||length.signum()<0||start.compareTo(end)>0||length.compareTo(end.subtract(start))>0)
            throw trap(reason,"Actual logical slice range is out of bounds");
        return new Range(start.intValueExact(),start.add(length).intValueExact());
    }
    private static int boundedBytes(BigInteger bytes,long cap,String semanticTrap){
        if(!isU64(bytes))throw trap(semanticTrap,"Logical byte extent overflows u64");
        if(cap<0||bytes.compareTo(BigInteger.valueOf(cap))>0||bytes.compareTo(BigInteger.valueOf(Integer.MAX_VALUE-8L))>0)
            throw new AicException("E_LIMIT","Actual aggregate byte allowance or host representable extent exceeded");
        return bytes.intValueExact();
    }
    private static int boundedBytes(long bytes,long cap,String semanticTrap){return boundedBytes(BigInteger.valueOf(bytes),cap,semanticTrap);}
    private static Trap trap(String kind,String reason){return new Trap(kind,reason);}

    private static Value bytesOperation(Graph graph,String opcode,List<?> operands,Type result,long cap,R8SymbolJson.Checkpoint checkpoint){
        String reason="BYTE_RANGE_OR_SIZE_LIMIT";
        if(opcode.equals("bytes.construct")){
            int count=boundedBytes(operands.size(),cap,reason);byte[] content=new byte[count];
            for(int i=0;i<count;i++){checkpoint.check();content[i]=(byte)scalar(value(operands,i)).unsigned().intValueExact();}
            return bytes(result,content);
        }
        Bytes a=octets(value(operands,0));
        switch(opcode){
            case "bytes.length": return integer(graph,result,BigInteger.valueOf(a.byteLength()));
            case "bytes.index": return integer(graph,result,BigInteger.valueOf(a.unsignedByte(index(unsigned(value(operands,1)),a.byteLength(),reason))));
            case "bytes.compare","bytes.eq": {
                Bytes b=octets(value(operands,1));int comparison=compareBytes(a,b,checkpoint);
                return opcode.equals("bytes.eq")?bool(graph,result,comparison==0):integer(graph,result,BigInteger.valueOf(comparison));
            }
            case "bytes.concat": {
                Bytes b=octets(value(operands,1));
                int size=boundedBytes((long)a.byteLength()+b.byteLength(),cap,reason);
                return bytes(result,concat(a.bytes(),b.bytes(),size,checkpoint));
            }
            case "bytes.insert": {
                int at=index(unsigned(value(operands,1)),a.byteLength(),reason);
                boundedBytes(a.byteLength(),cap,reason);byte[] exact=a.bytes();
                exact[at]=(byte)scalar(value(operands,2)).unsigned().intValueExact();return bytes(result,exact);
            }
            case "bytes.slice": {
                Range r=range(unsigned(value(operands,1)),unsigned(value(operands,2)),a.byteLength(),reason);
                boundedBytes(r.length(),cap,reason);byte[] exact=a.bytes();
                return bytes(result,Arrays.copyOfRange(exact,r.start(),r.end()));
            }
            default: throw invalid("Unknown exact bytes operation");
        }
    }
    private static int compareBytes(Bytes a,Bytes b,R8SymbolJson.Checkpoint checkpoint){
        int limit=Math.min(a.byteLength(),b.byteLength());
        for(int j=0;j<limit;j++){checkpoint.check();int compare=Integer.compare(a.unsignedByte(j),b.unsignedByte(j));if(compare!=0)return compare;}
        return Integer.compare(a.byteLength(),b.byteLength());
    }
    private static byte[] concat(byte[] a,byte[] b,int size,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();byte[] exact=Arrays.copyOf(a,size);System.arraycopy(b,0,exact,a.length,b.length);checkpoint.check();return exact;
    }
    private static Value stringOperation(Graph graph,String opcode,List<?> operands,Type result,Map<String,Object> attrs,
                                         long cap,R8SymbolJson.Checkpoint checkpoint){
        String reason="INDEX_OR_SIZE_LIMIT";
        switch(opcode){
            case "string.from_codepoints": {
                long total=0;
                for(int i=0;i<operands.size();i++){checkpoint.check();total=Math.addExact(total,scalarWidth(codepoint(value(operands,i))));}
                int size=boundedBytes(total,cap,reason);byte[] exact=new byte[size];int offset=0;
                for(int i=0;i<operands.size();i++){
                    checkpoint.check();byte[] encoded=encodeScalar(codepoint(value(operands,i)));
                    System.arraycopy(encoded,0,exact,offset,encoded.length);offset+=encoded.length;
                }
                return R8LogicalValue.text(result,exact,checkpoint);
            }
            case "string.from_bytes","string.utf8_refresh": {
                Bytes source=octets(value(operands,0));boundedBytes(source.byteLength(),cap,reason);
                return R8LogicalValue.text(result,source.bytes(),checkpoint);
            }
            case "string.from_c_bytes": {
                Bytes source=octets(value(operands,0));int end=0;
                while(end<source.byteLength()&&source.unsignedByte(end)!=0){checkpoint.check();end++;}
                if(end==source.byteLength())throw trap("EMBEDDED_OR_MISSING_NUL","No NUL terminator in actual bounded C bytes");
                if(attribute(attrs,"trailing_policy").equals("reject_extra")&&end!=source.byteLength()-1)
                    throw trap("EMBEDDED_OR_MISSING_NUL","Trailing bytes after actual C terminator forbidden");
                boundedBytes(end,cap,reason);return R8LogicalValue.text(result,Arrays.copyOf(source.bytes(),end),checkpoint);
            }
        }
        Text a=unicode(value(operands,0));
        return switch(opcode){
            case "string.byte_length" -> integer(graph,result,BigInteger.valueOf(a.byteLength()));
            case "string.codepoint_length" -> integer(graph,result,BigInteger.valueOf(a.scalarLength()));
            case "string.byte_index" -> integer(graph,result,BigInteger.valueOf(a.unsignedByte(index(unsigned(value(operands,1)),a.byteLength(),reason))));
            case "string.codepoint_index" -> {
                int j=index(unsigned(value(operands,1)),a.scalarLength(),reason);
                yield integer(graph,result,BigInteger.valueOf(a.scalarAtByte(a.offsetOfScalar(j,checkpoint))));
            }
            case "string.compare","string.eq" -> {
                Text b=unicode(value(operands,1));int compared=compareText(a,b,checkpoint);
                yield opcode.equals("string.eq")?bool(graph,result,compared==0):integer(graph,result,BigInteger.valueOf(compared));
            }
            case "string.concat" -> {
                Text b=unicode(value(operands,1));int size=boundedBytes((long)a.byteLength()+b.byteLength(),cap,reason);
                yield R8LogicalValue.text(result,concat(a.bytes(),b.bytes(),size,checkpoint),checkpoint);
            }
            case "string.insert_codepoint" -> {
                int j=index(unsigned(value(operands,1)),a.scalarLength(),reason);int start=a.offsetOfScalar(j,checkpoint);
                int end=start+scalarWidth(a.scalarAtByte(start));byte[] replacement=encodeScalar(codepoint(value(operands,2)));
                int size=boundedBytes((long)a.byteLength()-(end-start)+replacement.length,cap,reason);
                byte[] old=a.bytes(),exact=new byte[size];System.arraycopy(old,0,exact,0,start);
                System.arraycopy(replacement,0,exact,start,replacement.length);
                System.arraycopy(old,end,exact,start+replacement.length,old.length-end);checkpoint.check();
                yield R8LogicalValue.text(result,exact,checkpoint);
            }
            case "string.slice_codepoints" -> {
                Range r=range(unsigned(value(operands,1)),unsigned(value(operands,2)),a.scalarLength(),reason);
                int start=a.offsetOfScalar(r.start(),checkpoint),end=a.offsetOfScalar(r.end(),checkpoint);
                boundedBytes(end-start,cap,reason);yield R8LogicalValue.text(result,Arrays.copyOfRange(a.bytes(),start,end),checkpoint);
            }
            case "string.to_bytes" -> {
                boundedBytes(a.byteLength(),cap,reason);yield bytes(result,a.bytes());
            }
            case "string.to_c_bytes" -> {
                for(int i=0;i<a.byteLength();i++){checkpoint.check();if(a.unsignedByte(i)==0)throw trap("EMBEDDED_OR_MISSING_NUL","Embedded U+0000 cannot be implicitly passed to C string");}
                int size=boundedBytes((long)a.byteLength()+1,cap,reason);yield bytes(result,Arrays.copyOf(a.bytes(),size));
            }
            default -> throw invalid("Unknown exact string operation");
        };
    }
    private static int compareText(Text a,Text b,R8SymbolJson.Checkpoint checkpoint){
        int i=0,j=0;
        while(i<a.byteLength()&&j<b.byteLength()){
            checkpoint.check();int ac=a.scalarAtByte(i),bc=b.scalarAtByte(j);int compare=Integer.compare(ac,bc);
            if(compare!=0)return compare;i+=scalarWidth(ac);j+=scalarWidth(bc);
        }
        return Integer.compare(a.byteLength()-i,b.byteLength()-j);
    }
    private static int codepoint(Value value){
        Scalar s=scalar(value);require(s.type().id().equals("u32"),"Exact Unicode codepoint operand u32");
        BigInteger cp=s.unsigned();if(cp.compareTo(BigInteger.valueOf(0x10ffff))>0)throw trap("INVALID_UTF8_OR_SCALAR","Unicode scalar exceeds U+10FFFF");
        int actual=cp.intValueExact();scalarWidth(actual);return actual;
    }

    private static void validateDynamic(Graph graph,String opcode,List<?> operands,Type result,Map<String,Object> attrs){
        boolean create=opcode.equals("dynamic_array.new");
        Type array=create?result:operandType(operands,0);requireKind(array,TypeKind.DYNAMIC_ARRAY);
        Type element=type(graph,array.elementTypeId());require(!element.isVoid(),"Dynamic array element must be nonvoid");
        if(create){
            require(!operands.isEmpty(),"Dynamic array capacity operand required");scalarType(operandType(operands,0),"u64");
            for(int i=1;i<operands.size();i++)sameType(element,operandType(operands,i),"Dynamic initial element type");
            return;
        }
        switch(opcode){
            case "dynamic_array.length","dynamic_array.capacity" -> scalarType(result,"u64");
            case "dynamic_array.get" -> {
                scalarType(operandType(operands,1),"u64");sameType(element,result,"Exact dynamic element type");
                require(element.copyable(),"Dynamic-array get requires copyable element");
            }
            case "dynamic_array.borrow_element" -> {
                scalarType(operandType(operands,1),"u64");requireKind(result,TypeKind.REFERENCE);
                require(result.referentTypeId().equals(element.id()),"Exact dynamic borrow referent");
                String mode=attribute(attrs,"borrow_kind");
                require(Set.of("read","write").contains(mode),"Exact dynamic borrow kind");
                require((mode.equals("read")?"BORROW_READ":"BORROW_WRITE").equals(result.field("ownership"))
                        &&(mode.equals("read")?"RO":"RW").equals(result.field("rights")),"Exact scoped dynamic borrow rights and qualifier");
            }
            case "dynamic_array.set" -> {
                scalarType(operandType(operands,1),"u64");sameType(element,operandType(operands,2),"Exact dynamic replacement type");
                sameType(array,result,"Exact returned array owner type");
            }
            case "dynamic_array.push" -> {
                sameType(element,operandType(operands,1),"Exact pushed element type");sameType(array,result,"Exact returned array owner type");
            }
            case "dynamic_array.resize" -> {
                scalarType(operandType(operands,1),"u64");Object fill=operands.get(2);
                require(fill==Absent.INSTANCE||fill instanceof Type&&element.equals(fill),"Exact optional dynamic resize fill type");
                sameType(array,result,"Exact returned array owner type");
            }
            case "dynamic_array.pop" -> {
                Type helper=new R8ResultTypes(graph,null,()->{}).instantiate("DynamicPopResult",List.of(element.id()));
                sameType(helper,result,"Exact nominal dynamic pop result");
                require(helper.kind()==TypeKind.TUPLE&&helper.components().size()==2
                        &&array.id().equals(member(helper,"array").typeId())&&element.id().equals(member(helper,"value").typeId()),
                        "Exact dynamic pop owner/value members");
            }
            default -> throw invalid("Unknown exact dynamic array operation");
        }
    }

    enum DynamicKind { NEW,LENGTH,CAPACITY,GET,BORROW_ELEMENT,SET,PUSH,POP,RESIZE }
    enum Retirement { NONE,MANAGED_ONLY_OR_EXPLICIT_MOVE_OUT,EXPLICIT_POP_MOVE }
    record ElementRange(BigInteger start,BigInteger end,boolean descending){
        ElementRange{require(isU64(start)&&isU64(end)&&start.compareTo(end)<=0,"Exact logical element interval");}
        BigInteger count(){return end.subtract(start);}
    }
    /** Actual logical size and required reservation/retirement inputs. This plan
     * contains no new descriptor or owner, and performs no memory mutation. */
    static final class DynamicPlan {
        private final DynamicKind kind;
        private final Type arrayType,elementType,resultType;
        private final Protected original;
        private final BigInteger length,capacity,newLength,newCapacity,oldBackingBytes,newBackingBytes;
        private final BigInteger stride,index;
        private final ElementRange initialize,retire;
        private final List<Value> initial;
        private final Value fillOrReplacement;
        private final String borrowKind;
        private final Retirement retirement;
        private final boolean consumeOriginal,replaceBacking;
        private DynamicPlan(DynamicKind kind,Type arrayType,Type elementType,Type resultType,Protected original,
                BigInteger length,BigInteger capacity,BigInteger newLength,BigInteger newCapacity,BigInteger oldBackingBytes,
                BigInteger newBackingBytes,BigInteger stride,BigInteger index,ElementRange initialize,ElementRange retire,
                List<Value> initial,Value fillOrReplacement,String borrowKind,Retirement retirement,boolean consumeOriginal,boolean replaceBacking){
            this.kind=kind;this.arrayType=arrayType;this.elementType=elementType;this.resultType=resultType;this.original=original;
            this.length=length;this.capacity=capacity;this.newLength=newLength;this.newCapacity=newCapacity;this.oldBackingBytes=oldBackingBytes;
            this.newBackingBytes=newBackingBytes;this.stride=stride;this.index=index;this.initialize=initialize;this.retire=retire;
            this.initial=List.copyOf(initial);this.fillOrReplacement=fillOrReplacement;this.borrowKind=borrowKind;this.retirement=retirement;
            this.consumeOriginal=consumeOriginal;this.replaceBacking=replaceBacking;
        }
        DynamicKind kind(){return kind;} Type arrayType(){return arrayType;} Type elementType(){return elementType;} Type resultType(){return resultType;}
        Protected original(){return original;}BigInteger oldLength(){return length;} BigInteger oldCapacity(){return capacity;}
        BigInteger newLength(){return newLength;} BigInteger newCapacity(){return newCapacity;}
        BigInteger oldBackingBytes(){return oldBackingBytes;} BigInteger newBackingBytes(){return newBackingBytes;}
        BigInteger stride(){return stride;} BigInteger index(){return index;}
        ElementRange initialize(){return initialize;} ElementRange retire(){return retire;}
        List<Value> initial(){return initial;} Value fillOrReplacement(){return fillOrReplacement;} String borrowKind(){return borrowKind;}
        Retirement retirement(){return retirement;} boolean consumeOriginal(){return consumeOriginal;} boolean replaceBacking(){return replaceBacking;}
        BigInteger simultaneousBackingBytes(){return replaceBacking?oldBackingBytes.add(newBackingBytes):oldBackingBytes.max(newBackingBytes);}
        boolean zeroStride(){return stride.signum()==0;}
    }
    static DynamicPlan planDynamic(Graph graph,R8LogicalLayout.Layouts layouts,String opcode,List<?> operands,Type result,
                                   Map<String,Object> attrs,IdentityAuthority authority,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();
        List<Object> types=new ArrayList<>();for(Object item:operands)types.add(item instanceof Value value?value.type():item);
        validate(graph,opcode,types,result,attrs);
        DynamicKind kind=switch(opcode){
            case "dynamic_array.new"->DynamicKind.NEW;case "dynamic_array.length"->DynamicKind.LENGTH;
            case "dynamic_array.capacity"->DynamicKind.CAPACITY;case "dynamic_array.get"->DynamicKind.GET;
            case "dynamic_array.borrow_element"->DynamicKind.BORROW_ELEMENT;case "dynamic_array.set"->DynamicKind.SET;
            case "dynamic_array.push"->DynamicKind.PUSH;case "dynamic_array.pop"->DynamicKind.POP;
            case "dynamic_array.resize"->DynamicKind.RESIZE;default->throw invalid("Not a dynamic array operation");};
        Type array=kind==DynamicKind.NEW?result:value(operands,0).type(),element=type(graph,array.elementTypeId());
        R8LogicalLayout.Layout layout=layouts.get(element.id());
        require(Set.of(R8LogicalLayout.Storage.STORABLE,R8LogicalLayout.Storage.MANAGED_STORABLE).contains(layout.storage()),
                "Dynamic-array backing cannot contain SSA-only/unsized declared elements");
        BigInteger stride=layout.stride();require(isU64(stride),"Exact dynamic element stride");
        Protected original=null;BigInteger length=BigInteger.ZERO,capacity=BigInteger.ZERO;
        if(kind!=DynamicKind.NEW){
            Value actual=value(operands,0);if(!(actual instanceof Protected p)||authority==null)
                throw unavailable("Actual live unique dynamic-array descriptor authority required");
            authority.verifyCurrent(p.type(),p.identity());original=p;length=p.identity().length();capacity=p.identity().capacity();
            require(isU64(length)&&isU64(capacity)&&length.compareTo(capacity)<=0,"Actual dynamic-array metadata differs");
        }
        BigInteger newLength=length,newCapacity=capacity,index=null;
        ElementRange init=null,retire=null;List<Value> initial=List.of();Value replacement=null;String borrow=null;
        Retirement retirement=Retirement.NONE;
        boolean consume=false,replace=false;
        switch(kind){
            case NEW -> {
                newCapacity=unsigned(value(operands,0));initial=values(operands.subList(1,operands.size()));
                newLength=BigInteger.valueOf(initial.size());
                if(newLength.compareTo(newCapacity)>0)throw trap("INDEX_RANGE_OR_EMPTY","Initial element count exceeds requested capacity");
                init=new ElementRange(BigInteger.ZERO,newLength,false);replace=true; // even cap=0 needs an actual new owner
            }
            case LENGTH,CAPACITY -> { }
            case GET,BORROW_ELEMENT,SET -> {
                index=dynamicIndex(unsigned(value(operands,1)),length);
                if(kind==DynamicKind.BORROW_ELEMENT)borrow=attribute(attrs,"borrow_kind");
                if(kind==DynamicKind.SET){
                    replacement=value(operands,2);consume=true;
                    retire=new ElementRange(index,index.add(BigInteger.ONE),false);init=retire;
                    retirement=Retirement.MANAGED_ONLY_OR_EXPLICIT_MOVE_OUT;
                }
            }
            case PUSH -> {
                replacement=value(operands,1);newLength=length.add(BigInteger.ONE);
                if(!isU64(newLength))throw trap("SIZE_OVERFLOW","Dynamic push length overflows u64");
                newCapacity=capacity.max(newLength);consume=true;replace=newCapacity.compareTo(capacity)>0;
                init=new ElementRange(length,newLength,false);
            }
            case POP -> {
                if(length.signum()==0)throw trap("INDEX_RANGE_OR_EMPTY","Dynamic pop of empty array");
                newLength=length.subtract(BigInteger.ONE);index=newLength;consume=true;
                retire=new ElementRange(newLength,length,true);retirement=Retirement.EXPLICIT_POP_MOVE;
            }
            case RESIZE -> {
                newLength=unsigned(value(operands,1));replacement=optional(operands.get(2));consume=true;
                int change=newLength.compareTo(length);
                if((change>0)!=(replacement!=null))throw trap("INVALID_DESCRIPTOR","Exact growth fill SOME / nongrowth NONE required");
                newCapacity=capacity.max(newLength);replace=newCapacity.compareTo(capacity)>0;
                if(change>0){
                    BigInteger delta=newLength.subtract(length);
                    if(!element.copyable()&&delta.compareTo(BigInteger.ONE)>0)
                        throw trap("RESOURCE_OR_MEMORY_GUARD","Linear dynamic fill cannot duplicate one owner into multiple elements");
                    init=new ElementRange(length,newLength,false);
                }else if(change<0){
                    retire=new ElementRange(newLength,length,true);retirement=Retirement.MANAGED_ONLY_OR_EXPLICIT_MOVE_OUT;
                }
            }
        }
        BigInteger oldBytes=backingBytes(capacity,stride),newBytes=backingBytes(newCapacity,stride);
        return new DynamicPlan(kind,array,element,result,original,length,capacity,newLength,newCapacity,oldBytes,newBytes,stride,index,init,retire,
                initial,replacement,borrow,retirement,consume,replace);
    }
    private static BigInteger dynamicIndex(BigInteger index,BigInteger length){
        if(index.compareTo(length)>=0)throw trap("INDEX_RANGE_OR_EMPTY","Actual dynamic-array index exceeds initialized length");return index;
    }
    private static BigInteger backingBytes(BigInteger capacity,BigInteger stride){
        BigInteger bytes=capacity.multiply(stride);if(!isU64(bytes))throw trap("SIZE_OVERFLOW","Checked dynamic capacity*stride overflows u64");return bytes;
    }
    enum ActualOutcome { COMPLETED,TRAP,REJECTED,BLOCKED,UNKNOWN }
    record DynamicObservation(DynamicPlan plan,ActualOutcome outcome,Value result,R8EvidenceStore.ContentRef evidence){
        DynamicObservation{Objects.requireNonNull(plan);Objects.requireNonNull(outcome);Objects.requireNonNull(evidence);}
    }
    /** Installed D08 producer verifies actual reservation, unique owner/generation,
     * current element init/borrow state, designated linear inputs/atomic commit,
     * cleanup reservation and physical retirement evidence. No implementation is invented here. */
    interface DynamicEvidenceAuthority extends IdentityAuthority {void verify(DynamicPlan plan,DynamicObservation observation);}
    static DynamicObservation projectDynamicOutcome(DynamicPlan plan,DynamicObservation observed,DynamicEvidenceAuthority authority,
                                                    R8SymbolJson.Checkpoint checkpoint){
        require(plan!=null&&observed!=null&&observed.plan()==plan&&observed.evidence().present(),"Actual dynamic transition evidence differs");
        if(authority==null)throw unavailable("Actual dynamic-array ownership/resource transition authority unavailable");
        authority.verify(plan,observed);
        if(observed.outcome()!=ActualOutcome.COMPLETED){
            require(observed.result()==null,"Failed/unknown dynamic transition cannot publish an owner or value");
            return observed;
        }
        Value result=observed.result();require(result!=null&&result.type().equals(plan.resultType()),"Actual dynamic result TypeId differs");
        verifyIdentities(result,authority,checkpoint);
        switch(plan.kind()){
            case NEW,PUSH,SET,RESIZE -> verifyArraySuccessor(plan,result);
            case POP -> {
                if(!(result instanceof Sequence seq)||seq.values().size()!=2)throw invalid("Exact actual dynamic pop tuple carrier required");
                verifyArraySuccessor(plan,seq.values().get(0));
                sameType(plan.elementType(),seq.values().get(1).type(),"Actual moved pop value type");
            }
            case LENGTH,CAPACITY -> {
                BigInteger expected=plan.kind()==DynamicKind.LENGTH?plan.oldLength():plan.oldCapacity();
                require(unsigned(result).equals(expected),"Actual dynamic descriptor observation differs");
            }
            case BORROW_ELEMENT -> {
                if(!(result instanceof Protected reference))throw invalid("Actual dynamic scoped reference descriptor required");
                Protected original=plan.original();
                require(reference.identity().runId().equals(original.identity().runId())
                        &&Objects.equals(reference.identity().allocationIdentity(),original.identity().allocationIdentity())
                        &&reference.identity().generation().equals(original.identity().generation()),"Borrowed element allocation/generation differs");
                BigInteger base=original.identity().byteOffset()==null?BigInteger.ZERO:original.identity().byteOffset();
                require(reference.identity().byteOffset().equals(base.add(plan.index().multiply(plan.stride()))),"Borrowed element exact checked byte offset differs");
                // Actual authority additionally verifies the exact zero-stride logical index, scoped lease and rights.
            }
            case GET -> require(result.type().equals(plan.elementType())&&result.type().copyable(),"Exact copyable dynamic element read");
        }
        return observed;
    }
    private static void verifyArraySuccessor(DynamicPlan plan,Value observed){
        if(!(observed instanceof Protected value)||!value.type().equals(plan.arrayType()))throw invalid("Actual returned dynamic owner descriptor unavailable");
        ProtectedIdentity identity=value.identity();
        require(plan.newLength().equals(identity.length())&&plan.newCapacity().equals(identity.capacity()),"Actual dynamic successor length/capacity differs");
        if(plan.original()!=null){
            ProtectedIdentity original=plan.original().identity();
            require(original.runId().equals(identity.runId())&&original.actorIdentity().equals(identity.actorIdentity()),"Actual dynamic owner actor/run changed without authority");
            boolean sameBacking=Objects.equals(original.allocationIdentity(),identity.allocationIdentity())&&original.generation().equals(identity.generation());
            require(sameBacking!=plan.replaceBacking(),"Actual dynamic backing generation transition differs");
        }
    }

    enum OwnershipKind { CONSTRUCT,FUNCTIONAL_INSERT,EXTRACT_COPY,EXTRACT_MOVE,COPY,MOVE,ACTIVE_INSPECTION,EQUALITY }
    enum PathKind { WHOLE,ARRAY_INDEX,FIELD,POSITION,MEMBER,TAG }
    record SelectedPath(PathKind kind,String identity,BigInteger ordinalOrTag){
        SelectedPath{Objects.requireNonNull(kind);}
    }
    /** Exact source-semantic ownership intent; no moved flag or owner is fabricated by a Java value. */
    static final class OwnershipPlan {
        private final Graph graph;private final String opcode;private final OwnershipKind kind;
        private final List<Object> operands;private final Type result;
        private final Map<String,Object> attributes;private final SelectedPath selected;
        private final List<Integer> designatedConsumingSlots;
        private OwnershipPlan(Graph graph,String opcode,OwnershipKind kind,List<Object> operands,Type result,
                Map<String,Object> attrs,SelectedPath selected,List<Integer> designatedConsumingSlots){
            this.graph=graph;this.opcode=opcode;this.kind=kind;this.operands=List.copyOf(operands);
            this.result=result;attributes=Map.copyOf(attrs);this.selected=selected;
            this.designatedConsumingSlots=List.copyOf(designatedConsumingSlots);
        }
        Graph graph(){return graph;}String opcode(){return opcode;}OwnershipKind kind(){return kind;}
        List<Object> operands(){return operands;}Type resultType(){return result;}Map<String,Object> attributes(){return attributes;}
        SelectedPath selected(){return selected;}List<Integer> designatedConsumingSlots(){return designatedConsumingSlots;}
        boolean consumesSelectedPath(){return kind==OwnershipKind.EXTRACT_MOVE;}
        boolean consumesWholeSource(){return kind==OwnershipKind.MOVE;}
        boolean retainsOriginalAggregate(){return kind==OwnershipKind.FUNCTIONAL_INSERT;}
    }
    static OwnershipPlan planOwnership(Graph graph,String opcode,List<?> operands,Type result,Map<String,Object> attrs,
                                       R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();List<Object> types=new ArrayList<>(),actual=new ArrayList<>();
        for(Object operand:operands){actual.add(operand);types.add(operand instanceof Value v?v.type():operand);}
        validate(graph,opcode,types,result,attrs);
        if(opcode.startsWith("dynamic_array.")||opcode.startsWith("bytes.")||opcode.startsWith("string."))
            throw invalid("Selected operation belongs to a different value/backing plan");
        OwnershipKind kind;
        if(opcode.equals("value.copy"))kind=OwnershipKind.COPY;
        else if(opcode.equals("value.move"))kind=OwnershipKind.MOVE;
        else if(opcode.endsWith(".construct"))kind=OwnershipKind.CONSTRUCT;
        else if(opcode.endsWith(".insert"))kind=OwnershipKind.FUNCTIONAL_INSERT;
        else if(opcode.endsWith(".extract"))kind=attribute(attrs,"transfer").equals("MOVE")?OwnershipKind.EXTRACT_MOVE:OwnershipKind.EXTRACT_COPY;
        else if(opcode.endsWith(".active"))kind=OwnershipKind.ACTIVE_INSPECTION;
        else if(opcode.endsWith(".eq"))kind=OwnershipKind.EQUALITY;
        else throw invalid("Unknown ownership transition rule");
        SelectedPath path=new SelectedPath(PathKind.WHOLE,null,null);
        if(kind==OwnershipKind.EXTRACT_COPY||kind==OwnershipKind.EXTRACT_MOVE||kind==OwnershipKind.FUNCTIONAL_INSERT){
            Value source=value(operands,0);
            path=switch(source.type().kind()){
                case ARRAY->{
                    BigInteger index=unsigned(value(operands,1));
                    if(index.compareTo(new BigInteger(source.type().field("length")))>=0)throw trap("INDEX_RANGE","Actual selected array index exceeds declaration");
                    yield new SelectedPath(PathKind.ARRAY_INDEX,null,index);
                }
                case RECORD->new SelectedPath(PathKind.FIELD,selector(operands,1,SelectorKind.FIELD).id(),null);
                case TUPLE->new SelectedPath(PathKind.POSITION,selector(operands,1,SelectorKind.POSITION).id(),null);
                case UNION->new SelectedPath(PathKind.MEMBER,attribute(attrs,"member"),null);
                case VARIANT->new SelectedPath(PathKind.TAG,null,tag(attrs));
                default->throw invalid("No exact aggregate selected path");
            };
        }
        List<Integer> consuming=new ArrayList<>();
        if(kind==OwnershipKind.MOVE)consuming.add(0);
        else if(kind==OwnershipKind.CONSTRUCT){
            for(int i=0;i<actual.size();i++)if(actual.get(i) instanceof Value v&&!v.type().copyable())consuming.add(i);
        }else if(kind==OwnershipKind.FUNCTIONAL_INSERT&&actual.get(actual.size()-1) instanceof Value replacement&&!replacement.type().copyable())
            consuming.add(actual.size()-1);
        return new OwnershipPlan(graph,opcode,kind,actual,result,attrs,path,consuming);
    }
    record OwnershipObservation(OwnershipPlan plan,ActualOutcome outcome,Value result,R8EvidenceStore.ContentRef evidence){
        OwnershipObservation{Objects.requireNonNull(plan);Objects.requireNonNull(outcome);Objects.requireNonNull(evidence);}
    }
    interface OwnershipEvidenceAuthority extends IdentityAuthority {
        /** Verifies actual whole/selected-path liveness and live active metadata;
         * exact designated preceding move results and consuming use; protected
         * cleanup/borrow reservations; atomic selected/source transfer and retained siblings.
         * For active inspection only the actual active identity, not payload, is needed. */
        void verify(OwnershipPlan plan,OwnershipObservation observed);
    }
    static OwnershipObservation projectOwnershipOutcome(OwnershipPlan plan,OwnershipObservation observed,
                               OwnershipEvidenceAuthority authority,R8SymbolJson.Checkpoint checkpoint){
        require(plan!=null&&observed!=null&&observed.plan()==plan&&observed.evidence().present(),"Actual ownership transition evidence differs");
        if(authority==null)throw unavailable("Actual aggregate ownership/path authority unavailable");
        authority.verify(plan,observed);
        if(observed.outcome()!=ActualOutcome.COMPLETED){require(observed.result()==null,"Failed ownership transition cannot publish a result");return observed;}
        Value value=observed.result();
        if(plan.resultType()==null)require(value==null,"No-payload extraction must not mint a result");
        else{
            require(value!=null&&value.type().equals(plan.resultType()),"Actual ownership result TypeId differs");
            verifyIdentities(value,authority,checkpoint);
        }
        return observed;
    }
    private static void verifyIdentities(Value value,IdentityAuthority authority,R8SymbolJson.Checkpoint checkpoint){
        java.util.ArrayDeque<Value> pending=new java.util.ArrayDeque<>();pending.add(value);
        while(!pending.isEmpty()){
            checkpoint.check();Value actual=pending.removeLast();
            if(actual instanceof Protected p)authority.verifyCurrent(p.type(),p.identity());
            else if(actual instanceof SymbolicAddress)throw unavailable("No unresolved symbolic address may become a runtime protected value");
            else if(actual instanceof Sequence s)pending.addAll(s.values());
            else if(actual instanceof Union u)pending.add(u.payload());
            else if(actual instanceof Variant v&&v.payload()!=null)pending.add(v.payload());
        }
    }
}
