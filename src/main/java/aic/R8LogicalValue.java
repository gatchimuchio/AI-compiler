package aic;

import aic.R8NumericValue.Flag;
import aic.R8NumericValue.Scalar;
import aic.R8NumericValue.ScalarType;
import aic.R8NumericValue.Vector;
import aic.R8NumericValue.VectorType;
import aic.R8TypedCore.Component;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/** Immutable D07 logical values. Storage identity and ownership are observed by the actual protected runtime. */
final class R8LogicalValue {
    private R8LogicalValue(){}
    static final BigInteger U64_MAX=BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    sealed interface Value permits Numeric,Sequence,Union,Variant,Bytes,Text,NullReference,RawPointer,SymbolicAddress,Protected {
        Type type();
    }
    record Numeric(Type type,R8NumericValue.Value value) implements Value {
        Numeric{
            require(type!=null&&value!=null&&type.id().equals(value.type().id()),"Numeric logical value exact TypeId");
            if(value instanceof Scalar s){
                TypeKind kind=switch(s.type().kind()){case BOOL->TypeKind.BOOL;case INT->TypeKind.INT;case FLOAT->TypeKind.FLOAT;};
                require(type.kind()==kind,"Numeric scalar TypeKind mismatch");
            }else if(value instanceof Vector v){
                require(type.kind()==TypeKind.VECTOR&&type.elementTypeId().equals(v.type().laneType().id())
                        &&Integer.toString(v.type().laneCount()).equals(type.field("lane_count")),"Exact vector declaration mismatch");
            }
        }
    }
    record Sequence(Type type,List<Value> values) implements Value {
        Sequence{
            Objects.requireNonNull(type);values=List.copyOf(values);
            if(type.kind()==TypeKind.ARRAY){
                require(new BigInteger(type.field("length")).equals(BigInteger.valueOf(values.size())),"Exact array element count mismatch");
                for(Value value:values)require(type.elementTypeId().equals(value.type().id()),"Exact array element TypeId mismatch");
            }else if(type.kind()==TypeKind.RECORD||type.kind()==TypeKind.TUPLE){
                require(type.components().size()==values.size(),"Exact aggregate component count mismatch");
                for(int j=0;j<values.size();j++)require(type.components().get(j).typeId().equals(values.get(j).type().id()),"Exact aggregate component TypeId mismatch");
            }else throw invalid("Sequence value requires an array, record or tuple declaration");
        }
    }
    record Union(Type type,String member,Value payload) implements Value {
        Union{
            require(type!=null&&type.kind()==TypeKind.UNION&&payload!=null,"Exact active union payload required");
            Component component=R8LogicalValue.member(type,member);
            require(component.typeId().equals(payload.type().id()),"Active union member TypeId mismatch");
        }
    }
    record Variant(Type type,BigInteger tag,Value payload) implements Value {
        Variant{
            require(type!=null&&type.kind()==TypeKind.VARIANT&&tag!=null,"Exact active variant tag required");
            Component component=alternative(type,tag);
            require(component.typeId()==null?payload==null:payload!=null&&component.typeId().equals(payload.type().id()),
                    "Active variant payload declaration mismatch");
        }
    }
    /** Logical octets do not mint a runtime descriptor or backing allocation. */
    static final class Bytes implements Value {
        private final Type type;private final byte[] content;
        private Bytes(Type type,byte[] content){this.type=type;this.content=content.clone();}
        public Type type(){return type;} byte[] bytes(){return content.clone();} int byteLength(){return content.length;}
        int unsignedByte(int index){return content[index]&255;}
        @Override public boolean equals(Object other){return other instanceof Bytes b&&type.equals(b.type)&&Arrays.equals(content,b.content);}
        @Override public int hashCode(){return 31*type.hashCode()+Arrays.hashCode(content);}
    }
    /** Raw shortest UTF-8 bytes retained exactly. No locale, normalization or BOM stripping. */
    static final class Text implements Value {
        private final Type type;private final byte[] content;private final int scalars;
        private Text(Type type,byte[] ownedContent,int scalars){this.type=type;this.content=ownedContent;this.scalars=scalars;}
        public Type type(){return type;} byte[] bytes(){return content.clone();}
        int byteLength(){return content.length;} int scalarLength(){return scalars;}
        int unsignedByte(int index){return content[index]&255;}
        int offsetOfScalar(int index,R8SymbolJson.Checkpoint checkpoint){
            require(index>=0&&index<=scalars,"Invalid logical scalar boundary");
            int byteOffset=0;
            for(int i=0;i<index;i++){checkpoint.check();byteOffset+=decodeAt(content,byteOffset).width();}
            return byteOffset;
        }
        int scalarAtByte(int offset){return decodeAt(content,offset).codepoint();}
        @Override public boolean equals(Object other){return other instanceof Text t&&type.equals(t.type)&&Arrays.equals(content,t.content);}
        @Override public int hashCode(){return 31*type.hashCode()+Arrays.hashCode(content);}
    }
    record NullReference(Type type) implements Value {
        NullReference{
            require(type!=null&&type.kind()==TypeKind.REFERENCE&&R8TypedCore.bool(type.definition(),"nullable"),"Null requires exact declared nullable reference");
        }
    }
    /** Raw pointer bits remain untrusted bits. They carry no region right or descriptor. */
    record RawPointer(Type type,BigInteger bits) implements Value {
        RawPointer{require(type!=null&&type.kind()==TypeKind.RAW_PTR&&isU64(bits),"Raw pointer exact 64-bit pattern");}
    }
    enum SymbolKind { GLOBAL,FUNCTION,IMPORT }
    /** Compile-side typed unresolved relocation. It cannot become a protected runtime reference. */
    record SymbolicAddress(Type type,String moduleId,SymbolKind symbolKind,String symbolId,BigInteger addend) implements Value {
        SymbolicAddress{
            require(type!=null&&Set.of(TypeKind.REFERENCE,TypeKind.RAW_PTR,TypeKind.FUNCTION_REF).contains(type.kind())
                    &&nonempty(moduleId)&&symbolKind!=null&&nonempty(symbolId)&&addend!=null,"Exact symbolic address declaration");
        }
    }
    /**
     * Actual protected descriptor witness. IDs, generations and actor/scope come
     * from D08/D10/D11. No value constructor issues a descriptor or transfers ownership.
     * The trusted runtime verifies liveness and the declared qualifier on every use.
     */
    record ProtectedIdentity(String runId,BigInteger descriptorId,String objectIdentity,BigInteger generation,
                             String allocationIdentity,BigInteger byteOffset,String actorIdentity,
                             BigInteger length,BigInteger capacity,R8EvidenceStore.ContentRef evidence){
        ProtectedIdentity{
            require(nonempty(runId)&&isU64(descriptorId)&&descriptorId.signum()>0&&nonempty(objectIdentity)&&isU64(generation)
                    &&generation.signum()>0&&nonempty(actorIdentity)&&evidence!=null&&evidence.present(),"Actual protected descriptor identity unavailable");
            if(byteOffset!=null)require(isU64(byteOffset),"Actual logical reference offset must fit u64");
            if(length!=null||capacity!=null)require(isU64(length)&&isU64(capacity)&&length.compareTo(capacity)<=0,"Actual dynamic-array length/capacity invalid");
        }
    }
    interface IdentityAuthority {void verifyCurrent(Type type,ProtectedIdentity identity);}
    static final class Protected implements Value {
        private final Type type;private final ProtectedIdentity identity;
        private Protected(Type type,ProtectedIdentity identity){this.type=type;this.identity=identity;}
        public Type type(){return type;} ProtectedIdentity identity(){return identity;}
    }

    static Numeric numeric(Graph graph,Type type,R8NumericValue.Value value){
        actual(graph,type);return new Numeric(type,value);
    }
    static Sequence sequence(Graph graph,Type type,List<Value> values){
        actual(graph,type);for(Value value:values)actual(graph,value.type());return new Sequence(type,values);
    }
    static Union union(Graph graph,Type type,String member,Value payload){
        actual(graph,type);actual(graph,payload.type());return new Union(type,member,payload);
    }
    static Variant variant(Graph graph,Type type,BigInteger tag,Value payload){
        actual(graph,type);if(payload!=null)actual(graph,payload.type());return new Variant(type,tag,payload);
    }
    static Bytes bytes(Type type,byte[] content){
        require(type!=null&&type.kind()==TypeKind.BYTES&&content!=null,"Exact bytes logical type");return new Bytes(type,content);
    }
    static Text text(Type type,byte[] content){return text(type,content,()->{});}
    static Text text(Type type,byte[] content,R8SymbolJson.Checkpoint checkpoint){
        require(type!=null&&type.kind()==TypeKind.STRING&&content!=null,"Exact string logical type");
        byte[] exact=content.clone();int count=0;
        for(int offset=0;offset<exact.length;){checkpoint.check();offset+=decodeAt(exact,offset).width();count++;}
        return new Text(type,exact,count);
    }
    static NullReference nullReference(Type type){return new NullReference(type);}
    static RawPointer rawPointer(Type type,BigInteger bits){return new RawPointer(type,bits);}
    static Protected protectedValue(Type type,ProtectedIdentity identity,IdentityAuthority authority){
        require(type!=null&&identity!=null&&Set.of(TypeKind.REFERENCE,TypeKind.FUNCTION_REF,TypeKind.DYNAMIC_ARRAY,
                TypeKind.TASK,TypeKind.THREAD,TypeKind.CAPABILITY_HANDLE,TypeKind.EFFECT_TOKEN).contains(type.kind()),
                "Type has no trusted protected value representation");
        if(authority==null)throw unavailable("Actual protected value identity authority unavailable");
        if(type.kind()==TypeKind.REFERENCE)require(nonempty(identity.allocationIdentity())&&identity.byteOffset()!=null,"Actual reference region and offset required");
        if(type.kind()==TypeKind.DYNAMIC_ARRAY)require(nonempty(identity.allocationIdentity())&&identity.length()!=null&&identity.capacity()!=null,
                "Actual dynamic-array owner and length/capacity required");
        else require(identity.length()==null&&identity.capacity()==null,"Dynamic-array extents must not alias another protected kind");
        authority.verifyCurrent(type,identity);return new Protected(type,identity);
    }

    static Component member(Type type,String id){
        Component found=null;for(Component c:type.components())if(c.id().equals(id)){
            if(found!=null)throw invalid("Ambiguous declared component identity");found=c;
        }
        if(found==null)throw invalid("Unknown declared component identity "+id);return found;
    }
    static Component alternative(Type type,BigInteger tag){
        Component found=null;for(Component c:type.components())if(tag.equals(c.tag())){
            if(found!=null)throw invalid("Ambiguous declared variant tag");found=c;
        }
        if(found==null)throw invalid("Unknown declared variant tag "+tag);return found;
    }
    static int componentIndex(Type type,String id){
        for(int i=0;i<type.components().size();i++)if(type.components().get(i).id().equals(id))return i;
        throw invalid("Unknown declared field/position "+id);
    }
    static Type type(Graph graph,String id){
        Type type=graph.types().get(id);if(type==null)throw invalid("Unresolved exact logical TypeId "+id);return type;
    }
    static void actual(Graph graph,Type type){
        require(type!=null&&type.equals(graph.types().get(type.id())),"Logical value TypeDecl differs from actual typed module");
    }
    static boolean isU64(BigInteger n){return n!=null&&n.signum()>=0&&n.compareTo(U64_MAX)<=0;}
    private static boolean nonempty(String s){return s!=null&&!s.isBlank();}
    static AicException invalid(String message){return new AicException("E_TYPE",message);}
    static AicException unavailable(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    static void require(boolean state,String message){if(!state)throw invalid(message);}
    record DecodedScalar(int codepoint,int width){}
    /** Strict shortest UTF-8, including NUL and U+FEFF as ordinary scalars. */
    static DecodedScalar decodeAt(byte[] bytes,int offset){
        if(offset<0||offset>=bytes.length)throw utf8("Truncated UTF-8 scalar");
        int a=bytes[offset]&255;
        if(a<=0x7f)return new DecodedScalar(a,1);
        int width;
        if(a>=0xc2&&a<=0xdf)width=2;
        else if(a>=0xe0&&a<=0xef)width=3;
        else if(a>=0xf0&&a<=0xf4)width=4;
        else throw utf8("Invalid UTF-8 leading octet");
        if(bytes.length-offset<width)throw utf8("Truncated UTF-8 scalar");
        int b=bytes[offset+1]&255;
        if(b<0x80||b>0xbf||a==0xe0&&b<0xa0||a==0xed&&b>0x9f||a==0xf0&&b<0x90||a==0xf4&&b>0x8f)
            throw utf8("Invalid UTF-8 continuation or scalar range");
        int cp=a&(width==2?31:width==3?15:7);
        for(int j=1;j<width;j++){
            int octet=bytes[offset+j]&255;
            if(octet<0x80||octet>0xbf)throw utf8("Invalid UTF-8 continuation");
            cp=(cp<<6)|(octet&63);
        }
        return new DecodedScalar(cp,width);
    }
    static int scalarWidth(int cp){
        if(cp<0||cp>0x10ffff||cp>=0xd800&&cp<=0xdfff)throw utf8("Invalid Unicode scalar value");
        return cp<=0x7f?1:cp<=0x7ff?2:cp<=0xffff?3:4;
    }
    static byte[] encodeScalar(int cp){
        int n=scalarWidth(cp);byte[] bytes=new byte[n];
        switch(n){
            case 1 -> bytes[0]=(byte)cp;
            case 2 -> {bytes[0]=(byte)(0xc0|(cp>>>6));bytes[1]=(byte)(0x80|(cp&63));}
            case 3 -> {bytes[0]=(byte)(0xe0|(cp>>>12));bytes[1]=(byte)(0x80|((cp>>>6)&63));bytes[2]=(byte)(0x80|(cp&63));}
            case 4 -> {bytes[0]=(byte)(0xf0|(cp>>>18));bytes[1]=(byte)(0x80|((cp>>>12)&63));bytes[2]=(byte)(0x80|((cp>>>6)&63));bytes[3]=(byte)(0x80|(cp&63));}
            default -> throw new AssertionError("Unreachable UTF-8 width");
        }
        return bytes;
    }
    private static R8NumericValue.Trap utf8(String reason){return new R8NumericValue.Trap("INVALID_UTF8_OR_SCALAR",reason);}

    /** A copyable compile-side value has no protected identity requiring actual runtime liveness. */
    static boolean requiresRuntimeIdentity(Value root,R8SymbolJson.Checkpoint checkpoint){
        ArrayDeque<Value> pending=new ArrayDeque<>();pending.add(root);
        while(!pending.isEmpty()){
            checkpoint.check();Value value=pending.removeLast();
            if(value instanceof Protected)return true;
            if(value instanceof Sequence sequence)pending.addAll(sequence.values());
            else if(value instanceof Union union)pending.add(union.payload());
            else if(value instanceof Variant variant&&variant.payload()!=null)pending.add(variant.payload());
        }
        return false;
    }

    private record Pair(Value left,Value right){}
    /** Logical equality follows the same scalar FP rule, never raw FP bits or padded storage. */
    static boolean equal(Value left,Value right,IdentityAuthority authority,R8SymbolJson.Checkpoint checkpoint){
        require(left!=null&&right!=null&&left.type().equals(right.type())&&left.type().comparable(),"Exact comparable named TypeId required");
        ArrayDeque<Pair> pending=new ArrayDeque<>();pending.add(new Pair(left,right));
        verifyComparableIdentity(left,authority,checkpoint);verifyComparableIdentity(right,authority,checkpoint);
        while(!pending.isEmpty()){
            checkpoint.check();Pair p=pending.removeLast();Value a=p.left(),b=p.right();
            require(a.type().equals(b.type())&&a.type().comparable(),"Noncomparable logical component");
            if(a instanceof Numeric x&&b instanceof Numeric y){
                if(x.value() instanceof Scalar sx&&y.value() instanceof Scalar sy){if(!scalarEqual(sx,sy))return false;}
                else if(x.value() instanceof Vector vx&&y.value() instanceof Vector vy){
                    for(int j=0;j<vx.lanes().size();j++){checkpoint.check();if(!scalarEqual(vx.lanes().get(j),vy.lanes().get(j)))return false;}
                }else throw invalid("Exact numeric aggregate value shape differs");
            }else if(a instanceof Sequence x&&b instanceof Sequence y){
                for(int j=x.values().size()-1;j>=0;j--)pending.add(new Pair(x.values().get(j),y.values().get(j)));
            }else if(a instanceof Union x&&b instanceof Union y){
                if(!x.member().equals(y.member()))return false;pending.add(new Pair(x.payload(),y.payload()));
            }else if(a instanceof Variant x&&b instanceof Variant y){
                if(!x.tag().equals(y.tag()))return false;if(x.payload()!=null)pending.add(new Pair(x.payload(),y.payload()));
            }else if(a instanceof Bytes x&&b instanceof Bytes y){
                if(x.byteLength()!=y.byteLength())return false;
                for(int j=0;j<x.byteLength();j++){checkpoint.check();if(x.unsignedByte(j)!=y.unsignedByte(j))return false;}
            }else if(a instanceof Text x&&b instanceof Text y){
                if(x.byteLength()!=y.byteLength())return false;
                for(int j=0;j<x.byteLength();j++){checkpoint.check();if(x.unsignedByte(j)!=y.unsignedByte(j))return false;}
            }else if(a instanceof NullReference&&b instanceof NullReference){
                // Both are exact typed null.
            }else if(a instanceof NullReference&&b instanceof Protected||a instanceof Protected&&b instanceof NullReference)return false;
            else if(a instanceof Protected x&&b instanceof Protected y){
                ProtectedIdentity ai=x.identity(),bi=y.identity();
                if(x.type().kind()==TypeKind.REFERENCE){
                    if(!ai.runId().equals(bi.runId())||!ai.allocationIdentity().equals(bi.allocationIdentity())
                            ||!ai.generation().equals(bi.generation())||!ai.byteOffset().equals(bi.byteOffset()))return false;
                }else if(x.type().kind()==TypeKind.FUNCTION_REF){
                    if(!ai.runId().equals(bi.runId())||!ai.objectIdentity().equals(bi.objectIdentity())||!ai.generation().equals(bi.generation()))return false;
                }else throw invalid("Protected value has no generic equality");
            }else if(a instanceof SymbolicAddress||b instanceof SymbolicAddress)throw unavailable("Unresolved symbolic address has no actual runtime identity for equality");
            else throw invalid("Unsupported exact logical equality shape");
        }
        return true;
    }
    private static void verifyComparableIdentity(Value value,IdentityAuthority authority,R8SymbolJson.Checkpoint checkpoint){
        ArrayDeque<Value> pending=new ArrayDeque<>();pending.add(value);
        while(!pending.isEmpty()){
            checkpoint.check();Value current=pending.removeLast();
            require(current.type().comparable(),"Noncomparable logical component");
            if(current instanceof Protected p){
                if(authority==null)throw unavailable("Actual reference/function liveness must be verified before equality");
                authority.verifyCurrent(p.type(),p.identity());
            }else if(current instanceof Sequence s)pending.addAll(s.values());
            else if(current instanceof Union u)pending.add(u.payload());
            else if(current instanceof Variant v&&v.payload()!=null)pending.add(v.payload());
        }
    }
    private static boolean scalarEqual(Scalar a,Scalar b){
        require(a.type().equals(b.type()),"Exact scalar equality TypeId");
        if(a.type().kind()!=R8NumericValue.Kind.FLOAT)return a.bits().equals(b.bits());
        return ((Scalar)R8FloatingMath.evaluate("fp.cmp",List.of(a,b),ScalarType.of("bool"),
                java.util.Map.of("predicate","oeq","nan_signal","quiet")).value()).booleanValue();
    }
    /** Materialize the exact DP07 nominal flag helper, including all independent lane flags. */
    static Value fromNumericResult(Graph graph,Type declared,R8NumericValue.Result numeric){
        return fromNumericResult(graph,declared,numeric,()->{});
    }
    static Value fromNumericResult(Graph graph,Type declared,R8NumericValue.Result numeric,R8SymbolJson.Checkpoint checkpoint){
        actual(graph,declared);checkpoint.check();
        if(!numeric.flagged())return numeric(graph,declared,numeric.value());
        R8ResultTypes families=new R8ResultTypes(graph,null,checkpoint);
        boolean vector=numeric.value() instanceof Vector;
        List<String> args;
        String outerFamily,flagsFamily;
        List<String> flagArgs;
        if(vector){
            Vector v=(Vector)numeric.value();String count=Integer.toString(v.type().laneCount());
            args=List.of(v.type().laneType().id(),count);outerFamily="VectorFPFlagResult";
            flagArgs=List.of(count);flagsFamily="VectorFPFlags";
            require(numeric.laneFlags().size()==v.type().laneCount(),"Exact vector flag lane count differs");
        }else{
            args=List.of(numeric.value().type().id());outerFamily="FPFlagResult";
            flagArgs=List.of();flagsFamily="FPFlags";
            require(numeric.laneFlags().isEmpty(),"Scalar/reduction flag result cannot contain lane flags");
        }
        Type outer=families.instantiate(outerFamily,args),flagsType=families.instantiate(flagsFamily,flagArgs);
        require(outer.equals(declared)&&outer.kind()==TypeKind.TUPLE,"Exact nominal FP helper result differs from declaration");
        require(outer.components().size()==2&&outer.components().get(0).id().equals("value")&&outer.components().get(1).id().equals("flags")
                &&outer.components().get(1).typeId().equals(flagsType.id()),"Exact FP helper member identities");
        Numeric value=numeric(graph,type(graph,outer.components().get(0).typeId()),numeric.value());
        List<Value> fields=new ArrayList<>();
        Flag[] order=Flag.values();require(flagsType.components().size()==order.length,"Exact flag helper record field count");
        for(int i=0;i<order.length;i++){
            checkpoint.check();Flag flag=order[i];Component c=flagsType.components().get(i);
            require(c.id().equals(flag.wire()),"Exact flag field order differs");
            Type member=type(graph,c.typeId());
            if(vector){
                R8NumericValue.TypeSpec spec=R8NumericValue.type(graph,member);
                if(!(spec instanceof VectorType vectorType)||vectorType.laneType().kind()!=R8NumericValue.Kind.BOOL
                        ||vectorType.laneCount()!=numeric.laneFlags().size())throw invalid("Exact boolean vector flag field differs");
                List<Scalar> lanes=new ArrayList<>();
                for(Set<Flag> local:numeric.laneFlags())lanes.add(Scalar.bool(local.contains(flag)));
                fields.add(numeric(graph,member,new Vector(vectorType,lanes)));
            }else fields.add(numeric(graph,member,Scalar.bool(numeric.flags().contains(flag))));
        }
        return sequence(graph,outer,List.of(value,sequence(graph,flagsType,fields)));
    }
}
