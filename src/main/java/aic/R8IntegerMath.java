package aic;

import aic.R8NumericValue.Kind;
import aic.R8NumericValue.Result;
import aic.R8NumericValue.Scalar;
import aic.R8NumericValue.ScalarType;
import aic.R8NumericValue.Trap;
import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** DP06 exact scalar integer, Boolean and bit-preserving conversion transitions. */
final class R8IntegerMath {
    private R8IntegerMath(){}
    private static final Set<String> OPCODES=Set.of(
            "bitcast","bool.and","bool.eq","bool.ne","bool.not","bool.or","bool.xor","bool_to_int",
            "int.abs","int.add","int.and","int.ashr","int.cmp.eq","int.cmp.ge","int.cmp.gt","int.cmp.le","int.cmp.lt","int.cmp.ne",
            "int.div","int.lshr","int.mul","int.neg","int.not","int.or","int.rem","int.rotl","int.rotr","int.shl","int.sub","int.xor",
            "int_convert_checked","int_convert_wrap","int_nonzero","int_to_bool_checked","saturate","select","sign_extend","trunc_checked","trunc_wrap","zero_extend");
    private static final Set<String> MODES=Set.of("checked","wrap","sat");
    private static final Set<String> COUNTS=Set.of("trap","mask");
    static Set<String> opcodes(){return OPCODES;}
    static boolean supports(String op){return OPCODES.contains(op);}

    static Result evaluate(String opcode,List<Scalar> operands,ScalarType result,Map<String,Object> attrs){
        Objects.requireNonNull(operands);validate(opcode,operands.stream().map(Scalar::type).toList(),result,attrs);
        Scalar a=operands.get(0),b=operands.size()>=2?operands.get(1):null;
        Scalar value=switch(opcode){
            case "select"->select(a,b,operands.get(2));
            case "bitcast"->bitcast(a,result);
            case "bool.and","bool.eq","bool.ne","bool.not","bool.or","bool.xor"->booleanOperation(opcode,a,b);
            case "bool_to_int","int_nonzero","int_to_bool_checked"->booleanConversion(opcode,a,result);
            case "int.abs","int.add","int.div","int.mul","int.neg","int.rem","int.sub"->arithmetic(opcode,a,b,result,mode(attrs));
            case "int.and","int.or","int.xor","int.not"->bitOperation(opcode,a,b,result);
            case "int.cmp.eq","int.cmp.ge","int.cmp.gt","int.cmp.le","int.cmp.lt","int.cmp.ne"->compare(opcode,a,b);
            case "int.ashr","int.lshr","int.shl"->shift(opcode,a,b,result,countMode(attrs));
            case "int.rotl","int.rotr"->rotate(opcode,a,b,result);
            case "int_convert_checked","int_convert_wrap","saturate","sign_extend","trunc_checked","trunc_wrap","zero_extend"->convert(opcode,a,result);
            default->throw new IllegalStateException("Unreachable closed numeric dispatch");
        };return Result.plain(value);
    }
    /** Static scalar domain checks; no mathematical operand is evaluated here. */
    static void validate(String opcode,List<ScalarType> operands,ScalarType result,Map<String,Object> attrs){
        Objects.requireNonNull(opcode);Objects.requireNonNull(operands);Objects.requireNonNull(result);Objects.requireNonNull(attrs);
        if(!supports(opcode))throw new AicException("E_CAPABILITY_UNSUPPORTED","Unknown scalar integer/Boolean opcode "+opcode);
        exactType(result);for(ScalarType operand:operands)exactType(Objects.requireNonNull(operand));
        int arity=switch(opcode){
            case "select"->3;
            case "bitcast","bool.not","bool_to_int","int.abs","int.neg","int.not","int_convert_checked","int_convert_wrap","int_nonzero","int_to_bool_checked","saturate","sign_extend","trunc_checked","trunc_wrap","zero_extend"->1;
            default->2;
        };
        if(operands.size()!=arity)throw new AicException("E_SCHEMA","Exact operand arity differs for "+opcode);
        Set<String> expectedAttrs=switch(opcode){
            case "int.abs","int.add","int.div","int.mul","int.neg","int.rem","int.sub"->Set.of("mode");
            case "int.ashr","int.lshr","int.shl"->Set.of("count_mode");
            default->Set.of();
        };
        if(!attrs.keySet().equals(expectedAttrs))throw new AicException("E_SCHEMA","Exact attribute population differs for "+opcode);
        if(expectedAttrs.contains("mode"))mode(attrs);if(expectedAttrs.contains("count_mode"))countMode(attrs);
        ScalarType a=operands.get(0),b=arity>=2?operands.get(1):null;
        validateTypes(opcode,a,b,arity==3?operands.get(2):null,result);
    }
    private static void exactType(ScalarType type){if(!ScalarType.of(type.id()).equals(type))throw typeError("Unregistered or inconsistent scalar TypeId "+type.id());}
    private static AicException typeError(String message){return new AicException("E_TYPE",message);}
    private static void requireKind(ScalarType type,Kind kind){if(type.kind()!=kind)throw typeError("Expected exact "+kind+" scalar, received "+type.id());}
    private static void sameType(ScalarType a,ScalarType b){if(!a.equals(b))throw typeError("Exact scalar TypeIds differ: "+a.id()+" and "+b.id());}
    private static String mode(Map<String,Object> attrs){String mode=R8NumericValue.attr(attrs,"mode");if(!MODES.contains(mode))throw new AicException("E_SCHEMA","Unknown explicit integer overflow mode");return mode;}
    private static String countMode(Map<String,Object> attrs){String mode=R8NumericValue.attr(attrs,"count_mode");if(!COUNTS.contains(mode))throw new AicException("E_SCHEMA","Unknown explicit shift count mode");return mode;}
    private static void validateTypes(String op,ScalarType a,ScalarType b,ScalarType c,ScalarType result){
        switch(op){
            case "select"->{requireKind(a,Kind.BOOL);sameType(b,c);sameType(result,b);}
            case "bitcast"->{if(a.kind()==Kind.BOOL||result.kind()==Kind.BOOL||a.width()!=result.width())throw typeError("bitcast requires explicitly declared Int or FP of the same bit width");}
            case "bool.and","bool.eq","bool.ne","bool.not","bool.or","bool.xor"->{requireKind(a,Kind.BOOL);requireKind(result,Kind.BOOL);if(b!=null)sameType(a,b);}
            case "bool_to_int"->{requireKind(a,Kind.BOOL);requireKind(result,Kind.INT);}
            case "int_nonzero","int_to_bool_checked"->{requireKind(a,Kind.INT);requireKind(result,Kind.BOOL);}
            case "int.abs","int.add","int.div","int.mul","int.neg","int.rem","int.sub","int.and","int.or","int.xor","int.not"->{requireKind(a,Kind.INT);sameType(result,a);if(b!=null)sameType(a,b);}
            case "int.cmp.eq","int.cmp.ge","int.cmp.gt","int.cmp.le","int.cmp.lt","int.cmp.ne"->{requireKind(a,Kind.INT);sameType(a,b);requireKind(result,Kind.BOOL);}
            case "int.ashr","int.lshr","int.shl","int.rotl","int.rotr"->{requireKind(a,Kind.INT);requireKind(b,Kind.INT);sameType(result,a);}
            case "zero_extend","sign_extend"->{requireKind(a,Kind.INT);requireKind(result,Kind.INT);requireWider(a,result);}
            case "trunc_checked","trunc_wrap"->{requireKind(a,Kind.INT);requireKind(result,Kind.INT);requireNarrower(a,result);}
            case "int_convert_checked","int_convert_wrap"->{requireKind(a,Kind.INT);requireKind(result,Kind.INT);requireNonNarrowDistinct(a,result);}
            case "saturate"->{requireKind(a,Kind.INT);requireKind(result,Kind.INT);}
            default->throw new IllegalStateException("Unreachable scalar type dispatch");
        }
    }
    private static Scalar select(Scalar condition,Scalar yes,Scalar no){
        return condition.booleanValue()?yes:no;
    }
    private static Scalar bitcast(Scalar source,ScalarType result){
        return Scalar.bits(result,source.unsigned());
    }
    private static Scalar booleanOperation(String op,Scalar a,Scalar b){
        boolean left=a.booleanValue(),right=b!=null&&b.booleanValue();
        return Scalar.bool(switch(op){
            case "bool.and"->left&right;case "bool.eq"->left==right;case "bool.ne"->left!=right;
            case "bool.not"->!left;case "bool.or"->left|right;case "bool.xor"->left^right;
            default->throw new IllegalStateException("Unreachable Boolean transition");
        });
    }
    private static Scalar booleanConversion(String op,Scalar source,ScalarType result){
        if(op.equals("bool_to_int")){
            return Scalar.fromInteger(result,source.booleanValue()?BigInteger.ONE:BigInteger.ZERO);
        }
        BigInteger value=source.integerValue();
        if(op.equals("int_to_bool_checked")&&!value.equals(BigInteger.ZERO)&&!value.equals(BigInteger.ONE))
            throw new Trap("CONVERSION_OUT_OF_RANGE","Checked Int-to-bool requires mathematical zero or one");
        return Scalar.bool(value.signum()!=0);
    }
    private static Scalar arithmetic(String op,Scalar a,Scalar b,ScalarType result,String mode){
        BigInteger left=a.integerValue(),right=b==null?null:b.integerValue();
        if(op.equals("int.div")||op.equals("int.rem")){
            if(right.signum()==0)throw new Trap("DIVIDE_BY_ZERO","Exact integer divisor is zero");
            // BigInteger quotient is truncation toward zero, with no target-width intermediate.
            BigInteger quotient=left.divide(right);
            if(op.equals("int.rem"))return Scalar.fromInteger(result,left.subtract(quotient.multiply(right)));
            return applyMode(result,quotient,mode,"CHECKED_QUOTIENT_OVERFLOW");
        }
        BigInteger mathematical=switch(op){
            case "int.abs"->left.abs();case "int.neg"->left.negate();case "int.add"->left.add(right);
            case "int.sub"->left.subtract(right);case "int.mul"->left.multiply(right);
            default->throw new IllegalStateException("Unreachable integer arithmetic transition");
        };
        return applyMode(result,mathematical,mode,"INTEGER_OVERFLOW");
    }
    private static Scalar applyMode(ScalarType type,BigInteger mathematical,String mode,String overflow){
        return switch(mode){
            case "checked"->{if(!fits(type,mathematical))throw new Trap(overflow,"Exact mathematical result is outside "+type.id());yield Scalar.fromInteger(type,mathematical);}
            case "wrap"->Scalar.fromInteger(type,mathematical);
            case "sat"->Scalar.fromInteger(type,clamp(type,mathematical));
            default->throw new IllegalStateException("Unreachable checked overflow mode");
        };
    }
    private static boolean fits(ScalarType type,BigInteger value){return value.compareTo(type.min())>=0&&value.compareTo(type.max())<=0;}
    private static BigInteger clamp(ScalarType type,BigInteger value){return value.max(type.min()).min(type.max());}
    private static Scalar bitOperation(String op,Scalar a,Scalar b,ScalarType result){
        BigInteger left=a.unsigned(),right=b==null?null:b.unsigned();
        BigInteger bits=switch(op){
            case "int.and"->left.and(right);case "int.or"->left.or(right);case "int.xor"->left.xor(right);
            case "int.not"->left.xor(result.mask());default->throw new IllegalStateException("Unreachable bitwise transition");
        };return Scalar.bits(result,bits);
    }
    private static Scalar compare(String op,Scalar a,Scalar b){
        int order=a.integerValue().compareTo(b.integerValue());
        return Scalar.bool(switch(op){
            case "int.cmp.eq"->order==0;case "int.cmp.ne"->order!=0;
            case "int.cmp.lt"->order<0;case "int.cmp.le"->order<=0;
            case "int.cmp.gt"->order>0;case "int.cmp.ge"->order>=0;
            default->throw new IllegalStateException("Unreachable integer comparison");
        });
    }
    private static int shiftCount(Scalar count,int width,boolean trapOutOfRange){
        BigInteger mathematical=count.integerValue(),limit=BigInteger.valueOf(width);
        if(mathematical.signum()<0)throw new Trap("NEGATIVE_COUNT","Shift or rotate count is mathematically negative");
        if(trapOutOfRange&&mathematical.compareTo(limit)>=0)throw new Trap("SHIFT_COUNT_OUT_OF_RANGE","Shift count is at least the declared bit width");
        return mathematical.mod(limit).intValueExact();
    }
    private static Scalar shift(String op,Scalar value,Scalar count,ScalarType result,String mode){
        int k=shiftCount(count,result.width(),mode.equals("trap"));
        BigInteger bits=value.unsigned();
        if(k==0)return value;
        return switch(op){
            case "int.shl"->Scalar.bits(result,bits.shiftLeft(k).and(result.mask()));
            case "int.lshr"->Scalar.bits(result,bits.shiftRight(k));
            // Arithmetic shift uses raw sign bit N-1 even when the declared source is unsigned.
            case "int.ashr"->{BigInteger signed=bits.testBit(result.width()-1)?bits.subtract(result.modulus()):bits;yield Scalar.fromInteger(result,signed.shiftRight(k));}
            default->throw new IllegalStateException("Unreachable shift transition");
        };
    }
    private static Scalar rotate(String op,Scalar value,Scalar count,ScalarType result){
        int width=result.width(),k=shiftCount(count,width,false);
        if(k==0)return value;
        BigInteger bits=value.unsigned();BigInteger rotated=op.equals("int.rotl")?
                bits.shiftLeft(k).or(bits.shiftRight(width-k)):
                bits.shiftRight(k).or(bits.shiftLeft(width-k));
        return Scalar.bits(result,rotated.and(result.mask()));
    }
    private static Scalar convert(String op,Scalar source,ScalarType result){
        ScalarType from=source.type();
        BigInteger mathematical=source.integerValue();
        return switch(op){
            case "zero_extend"->Scalar.bits(result,source.unsigned());
            case "sign_extend"->{
                BigInteger bits=source.unsigned();
                // Extend raw bit N-1, independent of the source TypeId's signedness.
                BigInteger extended=bits.testBit(from.width()-1)?bits.subtract(from.modulus()):bits;
                yield Scalar.fromInteger(result,extended);
            }
            case "trunc_checked","int_convert_checked"->checkedConversion(result,mathematical);
            case "trunc_wrap","int_convert_wrap"->Scalar.fromInteger(result,mathematical);
            case "saturate"->Scalar.fromInteger(result,clamp(result,mathematical));
            default->throw new IllegalStateException("Unreachable exact integer conversion");
        };
    }
    private static Scalar checkedConversion(ScalarType result,BigInteger value){
        if(!fits(result,value))throw new Trap("CONVERSION_OUT_OF_RANGE","Exact mathematical source value is outside conversion target "+result.id());
        return Scalar.fromInteger(result,value);
    }
    private static void requireWider(ScalarType from,ScalarType result){if(result.width()<=from.width())throw typeError("Extension requires a strictly wider target Int TypeId");}
    private static void requireNarrower(ScalarType from,ScalarType result){if(result.width()>=from.width())throw typeError("Truncation requires a strictly narrower target Int TypeId");}
    private static void requireNonNarrowDistinct(ScalarType from,ScalarType result){
        if(result.width()<from.width()||result.equals(from))throw typeError("int_convert requires a distinct equal-width or wider Int TypeId");
    }
}
