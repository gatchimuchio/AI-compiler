package aic;

import java.math.BigInteger;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static aic.R8NumericValue.*;

/** R8 binary32/64 arithmetic using raw encodings and bounded exact integer operations. */
final class R8FloatingMath {
    private R8FloatingMath(){}
    private static final BigInteger ZERO=BigInteger.ZERO,ONE=BigInteger.ONE;
    private enum Rounding {
        NEAREST_EVEN,TOWARD_ZERO,UP,DOWN;
        static Rounding read(Map<String,Object> attrs){
            return switch(attr(attrs,"round")){
                case "roundTiesToEven"->NEAREST_EVEN;
                case "towardZero"->TOWARD_ZERO;
                case "towardPositive"->UP;
                case "towardNegative"->DOWN;
                default->throw invalid("Unknown FP rounding mode");
            };
        }
        boolean increment(boolean negative,BigInteger q,int half){
            return switch(this){
                case NEAREST_EVEN->half>0||half==0&&q.testBit(0);
                case TOWARD_ZERO->false;
                case UP->!negative;
                case DOWN->negative;
            };
        }
    }
    private enum Classify { ZERO,FINITE,INFINITY,QNAN,SNAN }
    private enum Format {
        F32(32,24,8,127,-126,127),F64(64,53,11,1023,-1022,1023);
        final int width,precision,bias,emin,emax,qmin,maxField;
        final BigInteger hidden,signMask,fractionMask,infinity,canonicalNaN,maxFinite;
        Format(int width,int precision,int exponentBits,int bias,int emin,int emax){
            this.width=width;this.precision=precision;this.bias=bias;this.emin=emin;this.emax=emax;
            qmin=emin-(precision-1);maxField=(1<<exponentBits)-1;
            hidden=ONE.shiftLeft(precision-1);signMask=ONE.shiftLeft(width-1);
            fractionMask=hidden.subtract(ONE);infinity=BigInteger.valueOf(maxField).shiftLeft(precision-1);
            canonicalNaN=infinity.or(hidden.shiftRight(1));maxFinite=infinity.subtract(ONE);
        }
        static Format width(int width){
            return switch(width){case 32->F32;case 64->F64;default->throw invalid("Unsupported FP width");};
        }
        BigInteger signed(BigInteger magnitude,boolean negative){return negative?magnitude.or(signMask):magnitude;}
        Number decode(BigInteger raw){
            if(raw==null||raw.signum()<0||raw.bitLength()>width)throw invalid("Invalid raw FP encoding");
            boolean sign=raw.testBit(width-1);BigInteger fraction=raw.and(fractionMask);
            int exponent=raw.shiftRight(precision-1).intValue()&maxField;
            if(exponent==maxField){
                Classify kind=fraction.signum()==0?Classify.INFINITY:fraction.testBit(precision-2)?Classify.QNAN:Classify.SNAN;
                return new Number(this,raw,sign,kind,ZERO,0);
            }
            if(exponent==0)return new Number(this,raw,sign,fraction.signum()==0?Classify.ZERO:Classify.FINITE,fraction,qmin);
            return new Number(this,raw,sign,Classify.FINITE,hidden.add(fraction),exponent-bias-(precision-1));
        }
    }
    private record Number(Format format,BigInteger raw,boolean negative,Classify kind,BigInteger significand,int exponent){
        boolean nan(){return kind==Classify.QNAN||kind==Classify.SNAN;}
        boolean snan(){return kind==Classify.SNAN;}
        boolean zero(){return kind==Classify.ZERO;}
        boolean infinite(){return kind==Classify.INFINITY;}
        Number flipped(){return format.decode(raw.xor(format.signMask));}
        Exact exact(){return new Exact(negative,significand,ONE,exponent);}
    }
    /** The sign remains independent even when the exact magnitude is zero. */
    private record Exact(boolean negative,BigInteger numerator,BigInteger denominator,int exponent){
        Exact {
            if(numerator.signum()<0||denominator.signum()<=0||numerator.bitLength()>8192||denominator.bitLength()>8192)
                throw invalid("Exact FP rational outside proven magnitude domain");
        }
        boolean zero(){return numerator.signum()==0;}
    }
    private record Grid(BigInteger significand,int exponent,boolean inexact){}
    private record BitsResult(BigInteger bits,boolean invalid,boolean divideByZero,boolean overflow,boolean underflow,boolean inexact){}
    private static AicException invalid(String reason){return new AicException("E_SCHEMA",reason);}
    private static BitsResult plain(BigInteger bits){return new BitsResult(bits,false,false,false,false,false);}
    private static BitsResult nan(Format format,boolean invalid){return new BitsResult(format.canonicalNaN,invalid,false,false,false,false);}
    private static BitsResult infinity(Format format,boolean negative){return plain(format.signed(format.infinity,negative));}
    private static BitsResult zero(Format format,boolean negative){return plain(format.signed(ZERO,negative));}
    private static boolean anyNan(Number... args){for(Number a:args)if(a.nan())return true;return false;}
    private static boolean anySignaling(Number... args){for(Number a:args)if(a.snan())return true;return false;}

    private static int compareDyadic(BigInteger a,int ae,BigInteger b,int be){
        if(ae>=be)return a.shiftLeft(ae-be).compareTo(b);
        return a.compareTo(b.shiftLeft(be-ae));
    }
    private static int floorLog2(Exact x){
        int d=x.numerator.bitLength()-x.denominator.bitLength();
        int order=d>=0?x.numerator.compareTo(x.denominator.shiftLeft(d)):x.numerator.shiftLeft(-d).compareTo(x.denominator);
        return x.exponent+d-(order<0?1:0);
    }
    private static Grid roundGrid(Exact x,int grid,Rounding rounding){
        int shift=x.exponent-grid;
        BigInteger n=shift>=0?x.numerator.shiftLeft(shift):x.numerator;
        BigInteger d=shift<0?x.denominator.shiftLeft(-shift):x.denominator;
        BigInteger[] qr=n.divideAndRemainder(d);
        BigInteger q=qr[0],r=qr[1];
        boolean inexact=r.signum()!=0;
        if(inexact&&rounding.increment(x.negative,q,r.shiftLeft(1).compareTo(d)))q=q.add(ONE);
        return new Grid(q,grid,inexact);
    }
    private static BigInteger encode(Format format,boolean negative,Grid grid){
        BigInteger n=grid.significand;int g=grid.exponent;
        if(n.signum()==0)return format.signed(ZERO,negative);
        if(n.compareTo(format.hidden)<0){
            if(g!=format.qmin)throw invalid("Subnormal outside exact destination grid");
            return format.signed(n,negative);
        }
        if(n.bitLength()>format.precision){
            if(!n.equals(ONE.shiftLeft(format.precision)))throw invalid("Invalid significand carry");
            n=n.shiftRight(1);g++;
        }
        int field=g+format.precision-1+format.bias;
        if(field<=0||field>=format.maxField)throw invalid("Rounded exponent outside finite destination");
        return format.signed(BigInteger.valueOf(field).shiftLeft(format.precision-1).or(n.subtract(format.hidden)),negative);
    }
    private static BitsResult rounded(Format format,Exact x,Rounding mode){
        if(x.zero())return zero(format,x.negative);
        int k=floorLog2(x),unboundedGrid=k-(format.precision-1);
        Grid unbounded=roundGrid(x,unboundedGrid,mode);
        BigInteger maxSignificand=ONE.shiftLeft(format.precision).subtract(ONE);
        if(compareDyadic(unbounded.significand,unbounded.exponent,maxSignificand,format.emax-(format.precision-1))>0){
            boolean toInfinity=mode==Rounding.NEAREST_EVEN||mode==Rounding.UP&&!x.negative||mode==Rounding.DOWN&&x.negative;
            BigInteger result=format.signed(toInfinity?format.infinity:format.maxFinite,x.negative);
            return new BitsResult(result,false,false,true,false,true);
        }
        Grid destination=roundGrid(x,Math.max(unboundedGrid,format.qmin),mode);
        // Test tininess on the unbounded p-bit round, and round the destination
        // directly from x (even when the rounded destination becomes normal).
        boolean tiny=unbounded.significand.signum()!=0&&compareDyadic(unbounded.significand,unbounded.exponent,ONE,format.emin)<0;
        return new BitsResult(encode(format,x.negative,destination),false,false,false,tiny&&destination.inexact,destination.inexact);
    }
    private static Exact dyadicSum(Exact a,Exact b,Rounding mode){
        int e=Math.min(a.exponent,b.exponent);
        BigInteger av=a.numerator.shiftLeft(a.exponent-e),bv=b.numerator.shiftLeft(b.exponent-e);
        if(a.negative)av=av.negate();if(b.negative)bv=bv.negate();
        BigInteger sum=av.add(bv);
        boolean sign=sum.signum()<0;
        if(sum.signum()==0)sign=a.zero()&&b.zero()&&a.negative==b.negative?a.negative:mode==Rounding.DOWN;
        return new Exact(sign,sum.abs(),ONE,e);
    }
    private static Exact dyadicProduct(Number a,Number b){
        return new Exact(a.negative!=b.negative,a.significand.multiply(b.significand),ONE,a.exponent+b.exponent);
    }

    private static BitsResult add(Number a,Number b,Rounding mode){
        Format f=a.format;
        if(anyNan(a,b))return nan(f,anySignaling(a,b));
        if(a.infinite()&&b.infinite()&&a.negative!=b.negative)return nan(f,true);
        if(a.infinite())return infinity(f,a.negative);
        if(b.infinite())return infinity(f,b.negative);
        return rounded(f,dyadicSum(a.exact(),b.exact(),mode),mode);
    }
    private static BitsResult multiply(Number a,Number b,Rounding mode){
        Format f=a.format;boolean negative=a.negative!=b.negative;
        if(anyNan(a,b))return nan(f,anySignaling(a,b));
        if(a.infinite()&&b.zero()||a.zero()&&b.infinite())return nan(f,true);
        if(a.infinite()||b.infinite())return infinity(f,negative);
        if(a.zero()||b.zero())return zero(f,negative);
        return rounded(f,dyadicProduct(a,b),mode);
    }
    private static BitsResult divide(Number a,Number b,Rounding mode){
        Format f=a.format;boolean negative=a.negative!=b.negative;
        if(anyNan(a,b))return nan(f,anySignaling(a,b));
        if(a.zero()&&b.zero()||a.infinite()&&b.infinite())return nan(f,true);
        if(a.infinite())return infinity(f,negative);
        if(b.zero())return new BitsResult(f.signed(f.infinity,negative),false,true,false,false,false);
        if(b.infinite()||a.zero())return zero(f,negative);
        return rounded(f,new Exact(negative,a.significand,b.significand,a.exponent-b.exponent),mode);
    }
    private static BitsResult fma(Number a,Number b,Number c,Rounding mode){
        Format f=a.format;boolean productSign=a.negative!=b.negative;
        boolean invalidProduct=a.infinite()&&b.zero()||a.zero()&&b.infinite();
        boolean infiniteProduct=!anyNan(a,b)&&(a.infinite()||b.infinite())&&!invalidProduct;
        if(anySignaling(a,b,c)||invalidProduct||infiniteProduct&&c.infinite()&&c.negative!=productSign)return nan(f,true);
        if(anyNan(a,b,c))return nan(f,false);
        if(infiniteProduct)return infinity(f,productSign);
        if(c.infinite())return infinity(f,c.negative);
        return rounded(f,dyadicSum(dyadicProduct(a,b),c.exact(),mode),mode);
    }

    private static BitsResult sqrt(Number a,Rounding mode){
        Format f=a.format;
        if(a.nan())return nan(f,a.snan());
        if(a.zero())return plain(a.raw);
        if(a.negative)return nan(f,true);
        if(a.infinite())return plain(a.raw);
        Exact x=a.exact();
        int k=Math.floorDiv(floorLog2(x),2),g=k-(f.precision-1),shift=x.exponent-2*g;
        BigInteger n=shift>=0?x.numerator.shiftLeft(shift):x.numerator;
        BigInteger d=shift<0?x.denominator.shiftLeft(-shift):x.denominator;
        // floor(sqrt(N/D)) equals floor(sqrt(floor(N/D))) for nonnegative N/D.
        BigInteger q=n.divide(d).sqrt();
        boolean inexact=!q.multiply(q).multiply(d).equals(n);
        if(inexact){
            BigInteger twiceMidpoint=q.shiftLeft(1).add(ONE);
            int order=n.shiftLeft(2).compareTo(d.multiply(twiceMidpoint.multiply(twiceMidpoint)));
            if(mode.increment(false,q,order))q=q.add(ONE);
        }
        return new BitsResult(encode(f,false,new Grid(q,g,inexact)),false,false,false,false,inexact);
    }

    /** Exact mathematical comparison of non-NaNs, with both signed zeros equal. */
    private static int compare(Number a,Number b){
        if(a.zero()&&b.zero())return 0;
        if(a.negative!=b.negative)return a.negative?-1:1;
        int order;
        if(a.infinite())order=b.infinite()?0:1;
        else if(b.infinite())order=-1;
        else order=compareDyadic(a.significand,a.exponent,b.significand,b.exponent);
        return a.negative?-order:order;
    }
    private static BitsResult minmax(Number a,Number b,boolean maximum){
        if(anyNan(a,b))return nan(a.format,anySignaling(a,b));
        int order=compare(a,b);
        if(order==0&&a.zero()&&b.zero())return zero(a.format,maximum?a.negative&&b.negative:a.negative||b.negative);
        return plain((maximum?order>=0:order<=0)?a.raw:b.raw);
    }
    private static BitsResult comparePredicate(Number a,Number b,String predicate,String nanSignal){
        boolean unordered=anyNan(a,b);
        int order=unordered?0:compare(a,b);
        boolean less=!unordered&&order<0,equal=!unordered&&order==0,greater=!unordered&&order>0;
        boolean result=switch(predicate){
            case "oeq"->equal;case "one"->less||greater;case "olt"->less;case "ole"->less||equal;case "ogt"->greater;case "oge"->greater||equal;
            case "ueq"->unordered||equal;case "une"->unordered||less||greater;case "ult"->unordered||less;case "ule"->unordered||less||equal;
            case "ugt"->unordered||greater;case "uge"->unordered||greater||equal;case "ord"->!unordered;case "uno"->unordered;
            default->throw invalid("Unknown FP comparison predicate");
        };
        boolean invalid=switch(nanSignal){case "quiet"->anySignaling(a,b);case "signaling"->unordered;default->throw invalid("Unknown FP comparison signal policy");};
        return new BitsResult(result?ONE:ZERO,invalid,false,false,false,false);
    }

    private static BitsResult convert(Number source,Format target,Rounding mode){
        if(source.format==target)throw invalid("FP convert requires different source and target formats");
        if(source.nan())return nan(target,source.snan());
        if(source.infinite())return infinity(target,source.negative);
        if(source.zero())return zero(target,source.negative);
        return rounded(target,source.exact(),mode);
    }
    private static BitsResult intToFloat(BigInteger source,Format target,Rounding mode){
        return rounded(target,new Exact(source.signum()<0,source.abs(),ONE,0),mode);
    }
    private static BitsResult floatToInt(Number source,ScalarType target,Rounding round,String mode){
        BigInteger min=target.min(),max=target.max();
        BigInteger value;String failure=null;boolean inexact=false;
        if(source.nan()){value=ZERO;failure="NaN";}
        else if(source.infinite()){value=source.negative?min:max;failure="Infinity";}
        else if(source.zero())value=ZERO;
        else {
            Grid grid=roundGrid(source.exact(),0,round);
            value=source.negative?grid.significand.negate():grid.significand;
            inexact=grid.inexact;
            if(value.compareTo(min)<0){value=min;failure="RoundedRange";}
            else if(value.compareTo(max)>0){value=max;failure="RoundedRange";}
        }
        if(!Set.of("checked","sat").contains(mode))throw invalid("Unknown FP conversion mode");
        if(failure!=null&&mode.equals("checked"))throw new Trap("CONVERSION_OUT_OF_RANGE",failure);
        return new BitsResult(value.mod(target.modulus()),failure!=null,false,false,false,failure==null&&inexact);
    }

    private static void attrs(Map<String,Object> attrs,String... keys){
        if(!attrs.keySet().equals(Set.of(keys)))throw invalid("FP attributes differ from opcode contract");
    }
    private static void arity(List<?> args,int n){if(args.size()!=n)throw invalid("FP operand arity mismatch");}
    private static Format floatFormat(ScalarType type){
        if(type.kind()!=Kind.FLOAT)throw invalid("FP operand or result type required");
        return Format.width(type.width());
    }
    private static void same(ScalarType expected,ScalarType actual){
        if(!expected.equals(actual))throw invalid("FP operand/result type mismatch");
    }
    private static Number decode(Scalar arg){return floatFormat(arg.type()).decode(arg.bits());}
    private static Result result(BitsResult raw,ScalarType target,boolean flagged){
        EnumSet<Flag> flags=EnumSet.noneOf(Flag.class);
        if(raw.invalid)flags.add(Flag.INVALID);
        if(raw.divideByZero)flags.add(Flag.DIVIDE_BY_ZERO);
        if(raw.overflow)flags.add(Flag.OVERFLOW);
        if(raw.underflow)flags.add(Flag.UNDERFLOW);
        if(raw.inexact)flags.add(Flag.INEXACT);
        return new Result(Scalar.bits(target,raw.bits),flags,flagged);
    }

    private static final Set<String> PREDICATES=Set.of("oeq","one","olt","ole","ogt","oge","ueq","une","ult","ule","ugt","uge","ord","uno");
    private static final Set<String> BASE_OPS=Set.of("float_to_int","int_to_float","fp.abs","fp.add","fp.cmp","fp.convert","fp.div","fp.fma","fp.max","fp.min","fp.mul","fp.neg","fp.sqrt","fp.sub");
    static Set<String> opcodes(){java.util.Set<String> all=new java.util.LinkedHashSet<>();for(String op:BASE_OPS){all.add(op);all.add(op+".flags");}return Set.copyOf(all);}
    private static String baseOpcode(String opcode){
        if(opcode==null)throw invalid("Missing FP opcode");
        String base=opcode.endsWith(".flags")?opcode.substring(0,opcode.length()-6):opcode;
        if(!BASE_OPS.contains(base))throw invalid("Unknown adopted scalar FP opcode "+opcode);
        return base;
    }

    /** Validates only the canonical operation signature and explicit attributes, with no values or traps. */
    static void validate(String opcode,List<ScalarType> operands,ScalarType target,Map<String,Object> attributes){
        String op=baseOpcode(opcode);
        switch(op){
            case "int_to_float" -> {
                attrs(attributes,"round");arity(operands,1);
                if(operands.get(0).kind()!=Kind.INT)throw invalid("Integer source required");
                floatFormat(target);Rounding.read(attributes);
            }
            case "float_to_int" -> {
                attrs(attributes,"round","mode");arity(operands,1);
                if(target.kind()!=Kind.INT)throw invalid("Integer result required");
                floatFormat(operands.get(0));Rounding.read(attributes);
                if(!Set.of("checked","sat").contains(attr(attributes,"mode")))throw invalid("Unknown FP conversion mode");
            }
            case "fp.convert" -> {
                attrs(attributes,"round");arity(operands,1);
                if(floatFormat(operands.get(0))==floatFormat(target))throw invalid("FP convert requires different source and target formats");
                Rounding.read(attributes);
            }
            case "fp.abs","fp.neg","fp.sqrt" -> {
                arity(operands,1);same(operands.get(0),target);floatFormat(target);
                if(op.equals("fp.sqrt")){attrs(attributes,"round");Rounding.read(attributes);}
                else attrs(attributes);
            }
            case "fp.min","fp.max","fp.cmp" -> {
                arity(operands,2);ScalarType a=operands.get(0);same(a,operands.get(1));floatFormat(a);
                if(op.equals("fp.cmp")){
                    attrs(attributes,"predicate","nan_signal");same(ScalarType.of("bool"),target);
                    if(!PREDICATES.contains(attr(attributes,"predicate")))throw invalid("Unknown FP comparison predicate");
                    if(!Set.of("quiet","signaling").contains(attr(attributes,"nan_signal")))throw invalid("Unknown FP comparison signal policy");
                }else {attrs(attributes);same(a,target);}
            }
            case "fp.add","fp.sub","fp.mul","fp.div","fp.fma" -> {
                attrs(attributes,"round");arity(operands,op.equals("fp.fma")?3:2);
                floatFormat(target);for(ScalarType arg:operands)same(target,arg);
                Rounding.read(attributes);
            }
            default->throw invalid("Unknown adopted scalar FP opcode "+opcode);
        }
    }

    /** Covers each of the 28 distinct scalar binding rows. */
    static Result evaluate(String opcode,List<Scalar> operands,ScalarType target,Map<String,Object> attributes){
        validate(opcode,operands.stream().map(Scalar::type).toList(),target,attributes);
        boolean flagged=opcode.endsWith(".flags");
        String op=baseOpcode(opcode);
        BitsResult raw;
        switch(op){
            case "int_to_float" -> raw=intToFloat(operands.get(0).integerValue(),floatFormat(target),Rounding.read(attributes));
            case "float_to_int" -> raw=floatToInt(decode(operands.get(0)),target,Rounding.read(attributes),attr(attributes,"mode"));
            case "fp.convert" -> raw=convert(decode(operands.get(0)),floatFormat(target),Rounding.read(attributes));
            case "fp.abs","fp.neg" -> {
                Number a=decode(operands.get(0));
                raw=plain(op.equals("fp.abs")?a.raw.andNot(a.format.signMask):a.raw.xor(a.format.signMask));
            }
            case "fp.sqrt" -> raw=sqrt(decode(operands.get(0)),Rounding.read(attributes));
            case "fp.min","fp.max","fp.cmp" -> {
                Number left=decode(operands.get(0)),right=decode(operands.get(1));
                raw=op.equals("fp.cmp")?comparePredicate(left,right,attr(attributes,"predicate"),attr(attributes,"nan_signal"))
                        :minmax(left,right,op.equals("fp.max"));
            }
            case "fp.add","fp.sub","fp.mul","fp.div","fp.fma" -> {
                Number a=decode(operands.get(0)),b=decode(operands.get(1));Rounding rounding=Rounding.read(attributes);
                raw=switch(op){
                    case "fp.add"->add(a,b,rounding);
                    case "fp.sub"->add(a,b.flipped(),rounding);
                    case "fp.mul"->multiply(a,b,rounding);
                    case "fp.div"->divide(a,b,rounding);
                    case "fp.fma"->fma(a,b,decode(operands.get(2)),rounding);
                    default->throw invalid("Unknown adopted arithmetic opcode");
                };
            }
            default->throw invalid("Unknown adopted scalar FP opcode "+opcode);
        }
        return result(raw,target,flagged);
    }

    /** Ordered quiet equality for FP elements of aggregate values. */
    static boolean orderedEqual(int width,BigInteger first,BigInteger second){
        Format f=Format.width(width);Number a=f.decode(first),b=f.decode(second);
        return !anyNan(a,b)&&compare(a,b)==0;
    }
}
