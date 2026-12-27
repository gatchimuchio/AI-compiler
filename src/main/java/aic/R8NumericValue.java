package aic;

import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Exact immutable D06 bit values, independent of host floating-point arithmetic. */
final class R8NumericValue {
    private R8NumericValue(){}
    enum Kind { BOOL,INT,FLOAT }
    sealed interface TypeSpec permits ScalarType,VectorType {String id();}
    record ScalarType(String id,Kind kind,int width,boolean signed) implements TypeSpec {
        ScalarType{
            Objects.requireNonNull(kind);
            boolean valid=switch(kind){
                case BOOL->"bool".equals(id)&&width==1&&!signed;
                case INT->Set.of(8,16,32,64,128).contains(width)&&((signed?"i":"u")+width).equals(id);
                case FLOAT->(width==32||width==64)&&("f"+width).equals(id)&&!signed;
            };
            if(!valid)throw new AicException("E_TYPE","Invalid exact numeric scalar TypeId");
        }
        static ScalarType of(String id){
            if("bool".equals(id))return new ScalarType(id,Kind.BOOL,1,false);
            if(id!=null&&id.matches("[iu](8|16|32|64|128)"))return new ScalarType(id,Kind.INT,Integer.parseInt(id.substring(1)),id.startsWith("i"));
            if("f32".equals(id)||"f64".equals(id))return new ScalarType(id,Kind.FLOAT,Integer.parseInt(id.substring(1)),false);
            throw new AicException("E_TYPE","Unknown exact numeric scalar TypeId");
        }
        BigInteger modulus(){return BigInteger.ONE.shiftLeft(width);}
        BigInteger mask(){return modulus().subtract(BigInteger.ONE);}
        BigInteger min(){if(kind!=Kind.INT)throw new IllegalStateException("Integer type required");return signed?BigInteger.ONE.shiftLeft(width-1).negate():BigInteger.ZERO;}
        BigInteger max(){if(kind!=Kind.INT)throw new IllegalStateException("Integer type required");return signed?BigInteger.ONE.shiftLeft(width-1).subtract(BigInteger.ONE):mask();}
    }
    record VectorType(String id,ScalarType laneType,int laneCount) implements TypeSpec {
        VectorType{if(id==null||id.isBlank()||!Set.of(2,4,8,16).contains(laneCount))throw new AicException("E_TYPE","Invalid exact vector TypeId or count");Objects.requireNonNull(laneType);}
    }
    sealed interface Value permits Scalar,Vector {TypeSpec type();}
    record Scalar(ScalarType type,BigInteger bits) implements Value {
        Scalar{Objects.requireNonNull(type);Objects.requireNonNull(bits);if(bits.signum()<0||bits.bitLength()>type.width())throw new AicException("E_TYPE","Scalar bit pattern outside exact width");}
        static Scalar bits(ScalarType type,BigInteger bits){return new Scalar(type,bits);}
        static Scalar fromInteger(ScalarType type,BigInteger mathematical){if(type.kind()!=Kind.INT)throw new AicException("E_TYPE","Integer result type required");return new Scalar(type,mathematical.and(type.mask()));}
        static Scalar bool(boolean value){return new Scalar(ScalarType.of("bool"),value?BigInteger.ONE:BigInteger.ZERO);}
        BigInteger unsigned(){return bits;}
        BigInteger integerValue(){if(type.kind()!=Kind.INT)throw new AicException("E_TYPE","Integer operand required");return type.signed()&&bits.testBit(type.width()-1)?bits.subtract(type.modulus()):bits;}
        boolean booleanValue(){if(type.kind()!=Kind.BOOL)throw new AicException("E_TYPE","Boolean operand required");return bits.signum()!=0;}
    }
    record Vector(VectorType type,List<Scalar> lanes) implements Value {
        Vector{Objects.requireNonNull(type);lanes=List.copyOf(lanes);if(lanes.size()!=type.laneCount()||lanes.stream().anyMatch(x->!type.laneType().equals(x.type())))throw new AicException("E_TYPE","Exact vector lane type or count differs");}
    }
    enum Flag {
        INVALID("invalid"),DIVIDE_BY_ZERO("divide_by_zero"),OVERFLOW("overflow"),UNDERFLOW("underflow"),INEXACT("inexact");
        private final String wire;Flag(String wire){this.wire=wire;}String wire(){return wire;}
    }
    record Result(Value value,Set<Flag> flags,boolean flagged,List<Set<Flag>> laneFlags){
        Result{Objects.requireNonNull(value);flags=Set.copyOf(flags);laneFlags=laneFlags.stream().map(Set::copyOf).toList();
            if(flagged&&value instanceof Vector v&&v.type().laneCount()!=laneFlags.size()||!laneFlags.isEmpty()&&(!flagged||!(value instanceof Vector)))throw new AicException("E_TYPE","Exact lane flag population differs");
            if(!laneFlags.isEmpty()){java.util.EnumSet<Flag> combined=java.util.EnumSet.noneOf(Flag.class);laneFlags.forEach(combined::addAll);if(!flags.equals(combined))throw new AicException("E_TYPE","FP lane flag union differs from actual lane flags");}}
        Result(Value value,Set<Flag> flags,boolean flagged){this(value,flags,flagged,List.of());}
        static Result plain(Value value){return new Result(value,Set.of(),false);}
        static Result vectorFlagged(Vector value,List<Set<Flag>> laneFlags){java.util.EnumSet<Flag> combined=java.util.EnumSet.noneOf(Flag.class);laneFlags.forEach(combined::addAll);return new Result(value,combined,true,laneFlags);}
    }
    static final class Trap extends RuntimeException {
        private final String kind;private final int lane;
        Trap(String kind,String message){this(kind,message,-1);}
        Trap(String kind,String message,int lane){super(message);if(kind==null||kind.isBlank()||lane< -1)throw new IllegalArgumentException("Invalid semantic trap");this.kind=kind;this.lane=lane;}
        String kind(){return kind;}int lane(){return lane;}Trap atLane(int index){return new Trap(kind,getMessage(),index);}
    }
    static TypeSpec type(R8TypedCore.Graph graph,R8TypedCore.Type type){
        if(type.kind()==R8TypedCore.TypeKind.VECTOR){R8TypedCore.Type lane=graph.types().get(type.elementTypeId());if(lane==null)throw new AicException("E_TYPE","Vector lane type unresolved");return new VectorType(type.id(),ScalarType.of(lane.id()),Integer.parseInt(type.field("lane_count")));}
        return ScalarType.of(type.id());
    }
    static String attr(Map<String,Object> attributes,String name){Object value=attributes.get(name);if(!(value instanceof String text))throw new AicException("E_TYPE","Exact required numeric attribute missing: "+name);return text;}
}
