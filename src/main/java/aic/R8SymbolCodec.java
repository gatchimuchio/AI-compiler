package aic;

import aic.R8CodecRegistry.*;
import aic.R8SymbolJson.*;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/** Exact descriptor-indexed symbol syntax. Semantic validation is a later consumer. */
final class R8SymbolCodec {
    private R8SymbolCodec(){}
    record Limits(long perFileBytes,int parseDepth,long records,long identifiers,long modules,long functions,long blocks,long nodes,long constants,long types){
        Limits{
            if(perFileBytes<0||perFileBytes>16777216||parseDepth<0||parseDepth>128||records<0||records>262144||identifiers<0||identifiers>262144||modules<0||modules>128||functions<0||functions>4096||blocks<0||blocks>65536||nodes<0||nodes>1048576||constants<0||constants>262144||types<0||types>65536)
                throw new IllegalArgumentException("Descriptor limits exceed adopted resource profile");
        }
        static Limits from(R8Budget.Profile p){return new Limits(p.cap("per_file_bytes"),Math.toIntExact(p.cap("parse_depth")),p.cap("record_count"),p.cap("max_identifiers"),p.cap("max_modules"),p.cap("max_functions"),p.cap("max_blocks"),p.cap("max_nodes"),p.cap("max_constants"),p.cap("max_types"));}
    }
    record Counts(long records,long identifiers,long modules,long functions,long blocks,long nodes,long constants,long types){}
    enum ScalarKind {STRING,BOOLEAN,FORMAT}
    sealed interface Value permits RecordValue,SequenceValue,ScalarValue,VariantValue,RefValue {String definition();Span span();}
    record FieldValue(String name,Value value,Span rawKey){}
    record RecordValue(String definition,List<FieldValue> fields,Span span) implements Value{
        RecordValue{fields=List.copyOf(fields);}
        Value field(String name){for(FieldValue f:fields)if(f.name().equals(name))return f.value();return null;}
    }
    record SequenceValue(String definition,List<Value> values,boolean orderedSlots,Span span) implements Value{SequenceValue{values=List.copyOf(values);}}
    record ScalarValue(String definition,ScalarKind kind,String text,boolean bool,String compactSpelling,Span span) implements Value{}
    record VariantValue(String definition,int branch,Value value,Span span) implements Value{}
    record RefValue(String definition,Value value,Span span) implements Value{}
    record Declaration(String definition,String identityField,String id,List<Object> logicalPath,Span span){Declaration{logicalPath=List.copyOf(logicalPath);}}
    record Occurrence(List<Object> logicalPath,List<Object> rawPath,List<Object> canonicalPath,String definition,Span rawValue,Span rawKey){
        Occurrence{logicalPath=List.copyOf(logicalPath);rawPath=List.copyOf(rawPath);canonicalPath=List.copyOf(canonicalPath);}
    }
    static final class Decoded {
        private final Value root;private final R8Product.Format format;private final Counts counts;private final Node rawRoot;
        private final List<Declaration> declarations;private final Checkpoint checkpoint;
        private Decoded(Value root,R8Product.Format format,Counts counts,Node rawRoot,List<Declaration> declarations,Checkpoint checkpoint){this.root=root;this.format=format;this.counts=counts;this.rawRoot=rawRoot;this.declarations=List.copyOf(declarations);this.checkpoint=checkpoint;}
        Value root(){return root;}R8Product.Format format(){return format;}Counts counts(){return counts;}Node rawRoot(){return rawRoot;}List<Declaration> declarations(){return declarations;}
    }
    static Decoded decode(Node raw,R8Product.Format format,Limits limits,Checkpoint checkpoint){return decode(raw,format,null,limits,checkpoint);}
    static Decoded decode(Node raw,R8Product.Format format,String semanticVersion,Limits limits,Checkpoint checkpoint){
        Objects.requireNonNull(raw);Objects.requireNonNull(format);Objects.requireNonNull(limits);Objects.requireNonNull(checkpoint);
        checkpoint.check();Decoder decoder=new Decoder(format,semanticVersion,limits,checkpoint);
        Value root=decoder.read(decoder.registry.definition("Root"),raw,List.of());
        checkpoint.check();return new Decoded(root,format,decoder.counts(),raw,decoder.declarations,checkpoint);
    }
    /** The adopted canonical literal codec is also used by independently acquired typed inputs. */
    static Value decodeLiteral(Node raw,String semanticVersion,Limits limits,Checkpoint checkpoint){
        return decodeCanonicalDefinition("LiteralValue",raw,semanticVersion,limits,checkpoint);
    }
    /** Independently fixed declarative signatures and types use the very same
     * canonical D04 descriptor rules as the complete symbol reader. */
    static Value decodeCanonicalDefinition(String name,Node raw,String semanticVersion,Limits limits,Checkpoint checkpoint){
        Objects.requireNonNull(raw);Objects.requireNonNull(limits);Objects.requireNonNull(checkpoint);checkpoint.check();
        Decoder decoder=new Decoder(R8Product.Format.CANONICAL,semanticVersion,limits,checkpoint);
        Value result=decoder.read(decoder.registry.definition(name),raw,List.of());checkpoint.check();return result;
    }
    static Value content(Value v){while(v instanceof VariantValue||v instanceof RefValue){if(v instanceof VariantValue branch)v=branch.value();else v=((RefValue)v).value();}return v;}
    static String string(Value v){v=content(v);if(!(v instanceof ScalarValue s)||s.kind()==ScalarKind.BOOLEAN)throw new IllegalArgumentException("Expected typed text syntax value");return s.text();}
    private static Fault fault(String reason,Span span,String message){return new Fault("E_SCHEMA",reason,span,null,message);}
    private static Fault limit(String name,Span span){return new Fault("E_LIMIT",name,span,null,"Descriptor resource cap reached before creating "+name);}
    private static List<Object> append(List<Object> path,Object step){List<Object> next=new ArrayList<>(path);next.add(step);return List.copyOf(next);}
    private static final class Decoder {
        final R8CodecRegistry registry=R8CodecRegistry.current();final R8Product.Format format;final String semanticVersion;final Limits limits;final Checkpoint checkpoint;
        final List<Declaration> declarations=new ArrayList<>();final Map<String,Pattern> patterns=new HashMap<>();
        long records,identifiers,modules,functions,blocks,nodes,constants,types;
        Decoder(R8Product.Format format,String semanticVersion,Limits limits,Checkpoint checkpoint){this.format=format;this.semanticVersion=semanticVersion;this.limits=limits;this.checkpoint=checkpoint;}
        Counts counts(){return new Counts(records,identifiers,modules,functions,blocks,nodes,constants,types);}
        Value read(Descriptor d,Node raw,List<Object> path){
            checkpoint.check();
            if(d instanceof Ref ref)return new RefValue(ref.definition(),read(registry.definition(ref.definition()),raw,path),raw.span());
            if(d instanceof Union union)return readUnion(union,raw,path);
            if(d instanceof RecordDef record)return readRecord(record,raw,path);
            if(d instanceof ListDef list)return readList(list,raw,path);
            if(d instanceof Slots slots)return readSlots(slots,raw,path);
            if(d instanceof Primitive p)return readPrimitive(p,raw);
            if(d instanceof EnumValue e){String actual=readText(raw,"INVALID_ENUM");if(!e.values().contains(actual))throw fault("INVALID_ENUM",raw.span(),"Unknown enum value for "+d.id());return scalar(d,actual,raw);}
            if(d instanceof Constant c){String actual=readText(raw,"INVALID_ENUM");if(!c.value().equals(actual))throw fault("INVALID_ENUM",raw.span(),"Unexpected discriminator for "+d.id());return scalar(d,actual,raw);}
            if(d instanceof FormatConstant c){String actual=readText(raw,"FORMAT_VERSION_MISMATCH");if(!c.forFormat(format).equals(actual))throw fault("FORMAT_VERSION_MISMATCH",raw.span(),"Root marker differs from selected format profile");return new ScalarValue(d.id(),ScalarKind.FORMAT,c.canonical(),false,c.compact(),raw.span());}
            throw new IllegalStateException("Unreachable closed descriptor alternative");
        }
        private static String readText(Node raw,String reason){if(!(raw instanceof Str s))throw fault(reason,raw.span(),"Expected exact string token");return s.value();}
        private static ScalarValue scalar(Descriptor d,String text,Node raw){return new ScalarValue(d.id(),ScalarKind.STRING,text,false,"",raw.span());}
        private static long take(long count,long cap,String metric,Span span){if(count>=cap)throw limit(metric,span);return count+1;}
        private String reserveRecord(RecordDef d,Span span){
            String id=d.id();records=take(records,limits.records(),"record_count",span);
            if(id.equals("Module"))modules=take(modules,limits.modules(),"max_modules",span);
            if(id.equals("Function"))functions=take(functions,limits.functions(),"max_functions",span);
            if(id.equals("Block"))blocks=take(blocks,limits.blocks(),"max_blocks",span);
            if(id.equals("Constant"))constants=take(constants,limits.constants(),"max_constants",span);
            if(id.startsWith("TypeDecl_")&&!id.contains("/"))types=take(types,limits.types(),"max_types",span);
            if(id.startsWith("Op_")&&!id.contains("/")||id.equals("Phi"))nodes=take(nodes,limits.nodes(),"max_nodes",span);
            String field=identityField(id);if(field!=null)identifiers=take(identifiers,limits.identifiers(),"max_identifiers",span);return field;
        }
        private RecordValue readRecord(RecordDef d,Node raw,List<Object> path){
            List<Field> expected=d.fields();String identity=reserveRecord(d,raw.span());List<FieldValue> fields=new ArrayList<>(expected.size());
            if(format==R8Product.Format.CANONICAL){
                if(!(raw instanceof Obj object))throw fault(d.id().equals("Root")?"FORMAT_VERSION_MISMATCH":"WRONG_ARITY",raw.span(),"Expected named record "+d.id());
                Set<String> names=new HashSet<>();for(Field f:expected)names.add(f.name());Map<String,Member> members=new LinkedHashMap<>();
                for(Member member:object.members()){
                    if(!names.contains(member.name()))throw fault("UNKNOWN_FIELD",member.keySpan(),"Unknown field in "+d.id()+": "+member.name());
                    Member prior=members.putIfAbsent(member.name(),member);if(prior!=null)throw new Fault("E_SCHEMA","DUPLICATE_KEY",member.keySpan(),prior.keySpan(),"Duplicate decoded record field");
                }
                for(Field field:expected){Member member=members.get(field.name());if(member==null)throw fault("REQUIRED_FIELD_MISSING",closing(raw.span()),"Missing required field "+d.id()+"/"+field.name());
                    Value value=read(field.codec(),member.value(),append(path,field.name()));checkSemanticVersion(d,field,value);fields.add(new FieldValue(field.name(),value,member.keySpan()));}
            }else{
                Arr array=array(raw,d.id().equals("Root")?"FORMAT_VERSION_MISMATCH":"WRONG_ARITY",d.id());checkArity(array,expected.size(),d.id());
                for(int i=0;i<expected.size();i++){Field field=expected.get(i);Value value=read(field.codec(),array.values().get(i),append(path,field.name()));checkSemanticVersion(d,field,value);fields.add(new FieldValue(field.name(),value,null));}
            }
            RecordValue record=new RecordValue(d.id(),fields,raw.span());
            if(identity!=null){Value value=record.field(identity);if(value==null)throw new IllegalStateException("Declaration identity absent from closed descriptor");declarations.add(new Declaration(d.id(),identity,string(value),append(path,identity),value.span()));}
            if(d.id().equals("ByteSequence"))validateBytes(record,"length","base64",false);
            if(d.id().equals("Utf8Sequence"))validateBytes(record,"byte_length","utf8_base64",true);
            return record;
        }
        private void checkSemanticVersion(RecordDef record,Field field,Value value){if(semanticVersion!=null&&record.id().equals("Root")&&field.name().equals("semantic_version")&&!semanticVersion.equals(string(value)))throw fault("FORMAT_VERSION_MISMATCH",value.span(),"Semantic version differs from admitted profile");}
        private static Span closing(Span s){int offset=Math.max(s.startByte(),s.endByte()-1);return new Span(offset,offset);}
        private static Arr array(Node raw,String reason,String id){if(!(raw instanceof Arr a))throw fault(reason,raw.span(),"Expected array for "+id);return a;}
        private static void checkArity(Arr array,int length,String id){
            int count=array.values().size();if(count!=length)throw fault("WRONG_ARITY",count>length?array.values().get(length).span():closing(array.span()),"Exact positional arity differs for "+id);
        }
        private static String identityField(String id){
            if(id.startsWith("TypeDecl_")&&!id.contains("/")||id.startsWith("Op_")&&!id.contains("/"))return "id";
            return switch(id){
                case "Module","Constant","Global","Import","Function","Block","Phi","Parameter","Edge","Export","Dependency","FieldDecl","MemberDecl","AlternativeDecl","Signature","SignatureParam","FunctionAttributes/handler_scopes/*","FunctionAttributes/cleanup_policies/*","Metadata/initializers/*","Metadata/finalizers/*","Metadata/annotations/*" -> "id";
                case "PositionDecl" -> "position_id";default -> null;
            };
        }
        private VariantValue readUnion(Union union,Node raw,List<Object> path){
            Dispatch dispatch=registry.dispatch(union);String key;Span precise;
            if(dispatch.tokenKind()){
                if(raw instanceof Str)key="STRING";else if(raw instanceof Bool)key="BOOLEAN";else throw fault("NON_CANONICAL_LITERAL",raw.span(),"Typed case requires an exact signed decimal string or Boolean token");precise=raw.span();
            }else if(dispatch.width()){
                key=Integer.toString(readText(raw,"NON_CANONICAL_LITERAL").length());precise=raw.span();
            }else if(format==R8Product.Format.CANONICAL){
                if(!(raw instanceof Obj object))throw fault("WRONG_ARITY",raw.span(),"Expected tagged record "+union.id());
                Member tag=object.member(dispatch.field());if(tag==null)throw fault("REQUIRED_FIELD_MISSING",closing(raw.span()),"Missing discriminator "+dispatch.field());
                key=readText(tag.value(),"INVALID_ENUM");precise=tag.value().span();
            }else{
                Arr array=array(raw,"WRONG_ARITY",union.id());if(dispatch.slot()>=array.values().size())throw fault("WRONG_ARITY",closing(raw.span()),"Missing positional discriminator "+union.id());
                Node tag=array.values().get(dispatch.slot());key=readText(tag,"INVALID_ENUM");precise=tag.span();
            }
            Integer branch=dispatch.branches().get(key);
            if(branch==null){String reason=dispatch.width()?"NON_CANONICAL_LITERAL":union.id().equals("TypeDecl")?"UNKNOWN_TYPE_KIND":dispatch.field().equals("op")&&!registry.operations().containsKey(key)?"UNKNOWN_OP":"INVALID_ENUM";
                throw fault(reason,precise,"Value is outside the selected closed union "+union.id());}
            Value value=read(union.alternatives().get(branch),raw,path);return new VariantValue(union.id(),branch,value,raw.span());
        }
        private SequenceValue readSlots(Slots slots,Node raw,List<Object> path){
            Arr array=array(raw,"WRONG_ARITY",slots.id());checkArity(array,slots.slots().size(),slots.id());List<Value> values=new ArrayList<>(slots.slots().size());
            for(int i=0;i<slots.slots().size();i++)values.add(read(slots.slots().get(i),array.values().get(i),append(path,i)));
            return new SequenceValue(slots.id(),values,true,raw.span());
        }
        private SequenceValue readList(ListDef list,Node raw,List<Object> path){
            Arr array=array(raw,"WRONG_ARITY",list.id());int count=array.values().size();
            if(count<list.min()||list.max()!=null&&count>list.max())throw fault("WRONG_ARITY",count<list.min()?closing(raw.span()):array.values().get(list.max()).span(),"List cardinality differs for "+list.id());
            List<Value> values=new ArrayList<>();Map<Object,Span> seen=list.unique()?new HashMap<>():null;
            for(int i=0;i<count;i++){
                Value value=read(list.item(),array.values().get(i),append(path,i));if(seen!=null){Object key=structural(value);Span previous=seen.putIfAbsent(key,value.span());if(previous!=null)throw new Fault("E_SCHEMA","INVALID_ENUM",value.span(),previous,"Duplicate decoded unique-list value in "+list.id());}
                values.add(value);
            }return new SequenceValue(list.id(),values,false,raw.span());
        }
        private ScalarValue readPrimitive(Primitive p,Node raw){
            if(p.kind().equals("boolean")){
                if(!(raw instanceof Bool b))throw fault("NON_CANONICAL_LITERAL",raw.span(),"Bool requires JSON true or false");
                return new ScalarValue(p.id(),ScalarKind.BOOLEAN,"",b.value(),"",raw.span());
            }
            String text=readText(raw,"NON_CANONICAL_LITERAL");
            if(p.id().equals("Base64"))base64Length(text,raw.span());
            else{
                Object regex=p.schema().get("pattern");
                if(regex instanceof String pattern&&!patterns.computeIfAbsent(p.id(),key->Pattern.compile(pattern)).matcher(text).matches())throw fault("NON_CANONICAL_LITERAL",raw.span(),"Invalid exact "+p.id()+" literal");
                if(p.id().equals("Text")&&(text.isEmpty()||text.indexOf(0)>=0))throw fault("NON_CANONICAL_LITERAL",raw.span(),"Text must be nonempty and NUL-free");
            }return scalar(p,text,raw);
        }
        private void validateBytes(RecordValue record,String extentField,String bytesField,boolean utf8){
            Value encoded=record.field(bytesField),extent=record.field(extentField);String base64=string(encoded);int decodedLength=base64Length(base64,encoded.span());
            if(!Integer.toString(decodedLength).equals(string(extent)))throw fault("BASE64_LENGTH",extent.span(),"Declared byte length differs from exact decoded base64 length");
            if(decodedLength>limits.perFileBytes())throw limit("per_file_bytes",encoded.span());
            checkpoint.check();byte[] bytes=Base64.getDecoder().decode(base64);
            if(bytes.length!=decodedLength||!Base64.getEncoder().encodeToString(bytes).equals(base64))throw fault("PAD_BITS",encoded.span(),"Noncanonical padded base64");
            if(utf8)try{java.nio.charset.StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes));}
            catch(java.nio.charset.CharacterCodingException e){throw fault("UTF8_MALFORMED",encoded.span(),"Encoded string bytes are not strict scalar UTF-8");}
            checkpoint.check();
        }
        private int base64Length(String encoded,Span span){
            int n=encoded.length();if((n&3)!=0)throw fault("NON_CANONICAL_LITERAL",span,"Padded standard base64 requires complete quanta");
            if(n==0)return 0;int pad=encoded.charAt(n-1)=='='?encoded.charAt(n-2)=='='?2:1:0;
            for(int i=0;i<n-pad;i++){
                if((i&8191)==0)checkpoint.check();if(base64Digit(encoded.charAt(i))<0)throw fault("NON_CANONICAL_LITERAL",span,"Invalid standard base64 alphabet or padding");
            }
            int last=base64Digit(encoded.charAt(n-pad-1));
            if(pad==2&&(last&15)!=0||pad==1&&(last&3)!=0)throw fault("PAD_BITS",span,"Nonzero unused base64 pad bits");
            return Math.subtractExact(Math.multiplyExact(n/4,3),pad);
        }
        private static int base64Digit(char c){if(c>='A'&&c<='Z')return c-'A';if(c>='a'&&c<='z')return c-'a'+26;if(c>='0'&&c<='9')return c-'0'+52;if(c=='+')return 62;if(c=='/')return 63;return -1;}
    }
    private static Object structural(Value value){
        Value v=content(value);
        if(v instanceof ScalarValue s)return s.kind()==ScalarKind.BOOLEAN?s.bool():s.text();
        if(v instanceof SequenceValue sequence)return sequence.values().stream().map(R8SymbolCodec::structural).toList();
        if(v instanceof RecordValue record){Map<String,Object> out=new LinkedHashMap<>();for(FieldValue f:record.fields())out.put(f.name(),structural(f.value()));return out;}
        throw new IllegalStateException("Unreachable syntax value");
    }
    static Node project(Decoded decoded,R8Product.Format target){return project(decoded,target,decoded.checkpoint);}
    static Node project(Decoded decoded,R8Product.Format target,Checkpoint checkpoint){
        Objects.requireNonNull(decoded);Objects.requireNonNull(target);Objects.requireNonNull(checkpoint);return projectValue(decoded.root(),target,checkpoint);
    }
    private static Node projectValue(Value source,R8Product.Format target,Checkpoint checkpoint){
        checkpoint.check();Value v=content(source);
        if(v instanceof ScalarValue scalar){
            if(scalar.kind()==ScalarKind.BOOLEAN)return new Bool(scalar.bool(),scalar.span());
            String text=scalar.kind()==ScalarKind.FORMAT&&target==R8Product.Format.COMPACT?scalar.compactSpelling():scalar.text();return new Str(text,scalar.span());
        }
        if(v instanceof SequenceValue sequence){List<Node> out=new ArrayList<>();for(Value item:sequence.values())out.add(projectValue(item,target,checkpoint));return new Arr(out,sequence.span());}
        if(v instanceof RecordValue record){
            if(target==R8Product.Format.COMPACT){List<Node> out=new ArrayList<>();for(FieldValue field:record.fields())out.add(projectValue(field.value(),target,checkpoint));return new Arr(out,record.span());}
            List<Member> out=new ArrayList<>();for(FieldValue field:record.fields()){
                // Projected names may have no raw key token; Occurrence.rawKey records that absence.
                Span key=field.rawKey()==null?field.value().span():field.rawKey();out.add(new Member(field.name(),key,projectValue(field.value(),target,checkpoint)));
            }return new Obj(out,record.span());
        }throw new IllegalStateException("Unreachable syntax projection");
    }
    static List<Occurrence> occurrences(Decoded decoded,R8Product.Format target){return occurrences(decoded,target,decoded.checkpoint);}
    static List<Occurrence> occurrences(Decoded decoded,R8Product.Format target,Checkpoint checkpoint){
        Objects.requireNonNull(decoded);Objects.requireNonNull(target);Objects.requireNonNull(checkpoint);
        List<Occurrence> out=new ArrayList<>();walk(decoded.root(),decoded.format(),target,List.of(),List.of(),List.of(),null,out,checkpoint);return List.copyOf(out);
    }
    private static void walk(Value source,R8Product.Format input,R8Product.Format target,List<Object> logical,List<Object> raw,List<Object> projected,Span rawKey,List<Occurrence> out,Checkpoint checkpoint){
        checkpoint.check();Value v=content(source);out.add(new Occurrence(logical,raw,projected,v.definition(),v.span(),rawKey));
        if(v instanceof RecordValue record)for(int i=0;i<record.fields().size();i++){
            FieldValue field=record.fields().get(i);Object rawStep=input==R8Product.Format.CANONICAL?field.name():i,projectedStep=target==R8Product.Format.CANONICAL?field.name():i;
            walk(field.value(),input,target,append(logical,field.name()),append(raw,rawStep),append(projected,projectedStep),field.rawKey(),out,checkpoint);
        }
        else if(v instanceof SequenceValue sequence)for(int i=0;i<sequence.values().size();i++)walk(sequence.values().get(i),input,target,append(logical,i),append(raw,i),append(projected,i),null,out,checkpoint);
    }
}
