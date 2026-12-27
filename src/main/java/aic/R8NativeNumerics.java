package aic;

import aic.R8NumericValue.ScalarType;
import aic.R8NumericValue.TypeSpec;
import aic.R8NumericValue.VectorType;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Bounded native word construction. Registers carry raw logical bits. */
final class R8NativeNumerics {
    static final BigInteger ONE=BigInteger.ONE,ZERO=BigInteger.ZERO,MASK32=ONE.shiftLeft(32).subtract(ONE),MASK64=ONE.shiftLeft(64).subtract(ONE);
    private R8NativeNumerics(){}
    record Operand(TypeSpec type,List<Reg> words){
        Operand{Objects.requireNonNull(type);words=List.copyOf(words);int expected=type instanceof ScalarType s?pieces(s):((VectorType)type).laneCount()*pieces(((VectorType)type).laneType());if(words.size()!=expected)throw new AicException("E_TYPE","Exact native numeric word population differs");}
        ScalarType scalar(){return (ScalarType)type;}
    }
    record Output(List<Reg> words,List<Reg> flags){Output{words=List.copyOf(words);flags=List.copyOf(flags);}static Output plain(List<Reg> words){return new Output(words,List.of());}}
    static int pieces(ScalarType type){return (type.width()+63)/64;}
    static boolean supports(String opcode){return R8IntegerMath.supports(opcode)||R8FloatingMath.opcodes().contains(opcode)||R8VectorMath.supports(opcode)&&!List.of("vector.load","vector.store","vector.masked_load","vector.masked_store").contains(opcode);}
    static Output emit(R8WordBuilder b,String opcode,List<Operand> operands,TypeSpec result,Map<String,Object> attrs,Reg lane){
        if(opcode.startsWith("vector."))return R8NativeVector.emit(b,opcode,operands,result,attrs);
        if(R8FloatingMath.opcodes().contains(opcode))return R8NativeFloat.emit(b,opcode,operands,(ScalarType)result,attrs,lane,null);
        R8IntegerMath.validate(opcode,operands.stream().map(Operand::scalar).toList(),(ScalarType)result,attrs);
        return integer(new Words(b,lane),opcode,operands,(ScalarType)result,attrs);
    }
    /** Shared primitive operations preserve zero/one truth and 32-bit limb bounds. */
    static class Words {
        final R8WordBuilder b;final Reg lane;final Reg zero,one,mask32;
        Words(R8WordBuilder b,Reg lane){this.b=b;this.lane=lane;zero=lit(0);one=lit(1);mask32=lit(MASK32);}
        Reg lit(long v){return lit(BigInteger.valueOf(v));}Reg lit(BigInteger v){return b.literal(v.and(MASK64));}
        Reg op(String op,Reg a,Reg c){return b.binary(op,a,c);}Reg add(Reg a,Reg c){return op("ADD",a,c);}Reg sub(Reg a,Reg c){return op("SUB",a,c);}Reg and(Reg a,Reg c){return op("AND",a,c);}Reg or(Reg a,Reg c){return op("OR",a,c);}Reg xor(Reg a,Reg c){return op("XOR",a,c);}
        Reg shl(Reg a,Reg n){return op("SHL",a,n);}Reg shr(Reg a,Reg n){return op("LSHR",a,n);}Reg shl(Reg a,int n){return n==0?a:shl(a,lit(n));}Reg shr(Reg a,int n){return n==0?a:shr(a,lit(n));}
        Reg eq(Reg a,Reg c){return op("EQ",a,c);}Reg lt(Reg a,Reg c){return op("ULT",a,c);}Reg slt(Reg a,Reg c){return op("SLT",a,c);}Reg not(Reg a){return xor(a,one);}Reg nz(Reg a){return not(eq(a,zero));}
        Reg choose(Reg cond,Reg yes,Reg no){Reg mask=sub(zero,cond);return or(and(yes,mask),and(no,xor(mask,lit(MASK64))));}
        Reg copy(Reg value){Reg result=b.fresh("word");b.move(result,value);return result;}
        void trapIf(Reg failed,String code){Label ok=b.label("numeric-ok");b.branchZero(failed,ok);b.trap(code,lane);b.mark(ok);}
        Reg[] array(int n){Reg[] values=new Reg[n];for(int i=0;i<n;i++)values[i]=copy(zero);return values;}
        Reg get(Reg[] a,int i){return i<a.length?a[i]:zero;}
        Reg any(Reg[] a){Reg r=zero;for(Reg part:a)r=or(r,part);return nz(r);}
        Reg[] constant(BigInteger value,int n){Reg[] out=new Reg[n];for(int i=0;i<n;i++)out[i]=lit(value.shiftRight(32*i).and(MASK32));return out;}
        Reg[] unpack(Operand operand,int n){Reg[] out=new Reg[n];int count=(operand.scalar().width()+31)/32;for(int i=0;i<n;i++)out[i]=i>=count?copy(zero):copy(and(shr(operand.words().get(i/2),(i%2)*32),mask32));int last=count-1;if(last<n&&operand.scalar().width()%32!=0)b.move(out[last],and(out[last],lit(ONE.shiftLeft(operand.scalar().width()%32).subtract(ONE))));return out;}
        List<Reg> pack(Reg[] a,ScalarType type){List<Reg> words=new ArrayList<>();for(int i=0;i<pieces(type);i++){Reg v=or(get(a,2*i),shl(get(a,2*i+1),32));int bits=Math.min(64,type.width()-64*i);words.add(bits==64?v:and(v,lit(ONE.shiftLeft(bits).subtract(ONE))));}return words;}
        Reg[] select(Reg cond,Reg[] a,Reg[] c,int n){Reg[] out=new Reg[n];for(int i=0;i<n;i++)out[i]=choose(cond,get(a,i),get(c,i));return out;}
        Reg[] addMag(Reg[] a,Reg[] c,int n){Reg carry=zero;Reg[] out=new Reg[n];for(int i=0;i<n;i++){Reg t=add(add(get(a,i),get(c,i)),carry);out[i]=and(t,mask32);carry=shr(t,32);}return out;}
        Reg[] subMag(Reg[] a,Reg[] c,int n){Reg borrow=zero;Reg[] out=new Reg[n];for(int i=0;i<n;i++){Reg sub=add(get(c,i),borrow);out[i]=and(sub(get(a,i),sub),mask32);borrow=lt(get(a,i),sub);}return out;}
        Reg lessMag(Reg[] a,Reg[] c){Reg less=zero;for(int i=0;i<Math.max(a.length,c.length);i++)less=choose(eq(get(a,i),get(c,i)),less,lt(get(a,i),get(c,i)));return less;}
        Reg equalMag(Reg[] a,Reg[] c){Reg bits=zero;for(int i=0;i<Math.max(a.length,c.length);i++)bits=or(bits,xor(get(a,i),get(c,i)));return eq(bits,zero);}
        Reg bit(Reg[] a,int i){return and(shr(get(a,i/32),i%32),one);}
        Reg bit(Reg[] a,Reg index){Reg limb=shr(index,5),shift=and(index,lit(31)),value=zero;for(int i=0;i<a.length;i++)value=or(value,choose(eq(limb,lit(i)),a[i],zero));return and(shr(value,shift),one);}
        void setBit(Reg[] a,Reg index,Reg value){Reg limb=shr(index,5),bits=shl(value,and(index,lit(31)));for(int i=0;i<a.length;i++)b.move(a[i],or(a[i],choose(eq(limb,lit(i)),bits,zero)));}
        void assign(Reg[] target,Reg[] value){Reg[] staged=Arrays.stream(value).map(this::copy).toArray(Reg[]::new);for(int i=0;i<target.length;i++)b.move(target[i],get(staged,i));}
        Reg[] negate(Reg[] mag,int n){return subMag(constant(ZERO,n),mag,n);}
        Reg[] signedBits(Reg[] mag,Reg sign,int n){return select(sign,negate(mag,n),mag,n);}
        Signed signed(Operand operand,int n){int width=operand.scalar().width();Reg[] raw=unpack(operand,n);Reg sign=operand.scalar().signed()?bit(raw,width-1):zero;Reg[] neg=negate(raw,n);if(width%32!=0)neg[(width-1)/32]=and(neg[(width-1)/32],lit(ONE.shiftLeft(width%32).subtract(ONE)));for(int i=(width+31)/32;i<n;i++)neg[i]=zero;return new Signed(select(sign,neg,raw,n),sign);}
        Signed normalized(Reg[] mag,Reg sign){return new Signed(mag,and(sign,any(mag)));}
        Signed sum(Signed a,Signed c,int n){Reg same=eq(a.sign,c.sign),less=lessMag(a.mag,c.mag);Reg[] diff=select(less,subMag(c.mag,a.mag,n),subMag(a.mag,c.mag,n),n);return normalized(select(same,addMag(a.mag,c.mag,n),diff,n),choose(same,a.sign,choose(less,c.sign,a.sign)));}
        Reg[] multiply(Reg[] a,Reg[] c){Reg[] out=array(a.length+c.length);for(int i=0;i<a.length;i++){Reg carry=zero;for(int j=0;j<c.length;j++){int k=i+j;Reg t=add(add(op("MULLO",a[i],c[j]),out[k]),carry);b.move(out[k],and(t,mask32));carry=shr(t,32);}for(int k=i+c.length;k<out.length;k++){Reg t=add(out[k],carry);b.move(out[k],and(t,mask32));carry=shr(t,32);}}return out;}
        record Division(Reg[] quotient,Reg[] remainder){}
        Division divide(Reg[] numerator,Reg[] divisor,int width){Reg[] quotient=array((width+31)/32),remainder=array((width+32)/32);Reg index=copy(lit(width));Label loop=b.label("division-loop"),done=b.label("division-done");b.mark(loop);b.branchZero(index,done);b.move(index,sub(index,one));Reg carry=bit(numerator,index);for(int j=0;j<remainder.length;j++){Reg next=shr(remainder[j],31);b.move(remainder[j],and(or(shl(remainder[j],1),carry),mask32));carry=next;}Reg use=not(lessMag(remainder,divisor));assign(remainder,select(use,subMag(remainder,divisor,remainder.length),remainder,remainder.length));setBit(quotient,index,use);b.jump(loop);b.mark(done);return new Division(quotient,remainder);}
        Reg fits(Signed value,ScalarType target){int n=Math.max(value.mag.length,(target.width()+31)/32);Reg[] positive=constant(target.max(),n),negative=constant(target.min().negate(),n);return not(lessMag(select(value.sign,negative,positive,n),value.mag));}
        List<Reg> convert(Signed value,ScalarType type,String mode,String trap){int n=(type.width()+31)/32;Reg fit=fits(value,type);if(mode.equals("checked"))trapIf(not(fit),trap);Reg[] raw=signedBits(value.mag,value.sign,n);if(mode.equals("sat")){Reg[] bound=select(value.sign,constant(type.min().and(type.mask()),n),constant(type.max(),n),n);raw=select(fit,raw,bound,n);}return pack(raw,type);}
    }
    record Signed(Reg[] mag,Reg sign){}
    private static Output integer(Words w,String op,List<Operand> operands,ScalarType target,Map<String,Object> attrs){
        Operand a=operands.get(0),c=operands.size()>1?operands.get(1):null;Reg x=a.words().get(0),y=c==null?w.zero:c.words().get(0);int width=a.scalar().width(),n=(width+31)/32;
        if(op.equals("select")){List<Reg> out=new ArrayList<>();for(int i=0;i<c.words().size();i++)out.add(w.choose(x,c.words().get(i),operands.get(2).words().get(i)));return Output.plain(out);}
        if(op.equals("bitcast"))return Output.plain(a.words());
        if(op.startsWith("bool.")){Reg t=switch(op){case "bool.and"->w.and(x,y);case "bool.or"->w.or(x,y);case "bool.xor","bool.ne"->w.xor(x,y);case "bool.eq"->w.eq(x,y);case "bool.not"->w.not(x);default->throw invalid(op);};return Output.plain(List.of(t));}
        if(op.equals("bool_to_int"))return Output.plain(w.pack(new Reg[]{x},target));
        Reg[] raw=w.unpack(a,n);
        if(op.equals("int_nonzero")||op.equals("int_to_bool_checked")){if(op.endsWith("checked")){Reg acceptable=w.or(w.equalMag(raw,w.constant(ZERO,n)),w.equalMag(raw,w.constant(ONE,n)));w.trapIf(w.not(acceptable),"CONVERSION_OUT_OF_RANGE");}return Output.plain(List.of(w.any(raw)));}
        if(List.of("int.and","int.or","int.xor","int.not").contains(op)){Reg[] out=new Reg[n],rhs=c==null?null:w.unpack(c,n);for(int i=0;i<n;i++)out[i]=switch(op){case "int.and"->w.and(raw[i],rhs[i]);case "int.or"->w.or(raw[i],rhs[i]);case "int.xor"->w.xor(raw[i],rhs[i]);default->w.xor(raw[i],w.mask32);};return Output.plain(w.pack(out,target));}
        if(List.of("int.shl","int.lshr","int.ashr","int.rotl","int.rotr").contains(op))return Output.plain(shift(w,op,a,c,target,attrs));
        Signed left=w.signed(a,n),right=c==null?null:w.signed(c,(c.scalar().width()+31)/32);
        if(op.startsWith("int.cmp.")){Reg equal=w.equalMag(raw,w.unpack(c,n)),less=w.choose(w.xor(left.sign,right.sign),left.sign,w.choose(left.sign,w.lessMag(right.mag,left.mag),w.lessMag(left.mag,right.mag)));Reg result=switch(op){case "int.cmp.eq"->equal;case "int.cmp.ne"->w.not(equal);case "int.cmp.lt"->less;case "int.cmp.le"->w.or(less,equal);case "int.cmp.gt"->w.not(w.or(less,equal));case "int.cmp.ge"->w.not(less);default->throw invalid(op);};return Output.plain(List.of(result));}
        if(op.equals("zero_extend"))return Output.plain(w.pack(raw,target));
        if(op.equals("sign_extend")){Reg sign=w.bit(raw,width-1);Reg[] neg=w.negate(raw,n);if(width%32!=0)neg[n-1]=w.and(neg[n-1],w.lit(ONE.shiftLeft(width%32).subtract(ONE)));return Output.plain(w.convert(new Signed(w.select(sign,neg,raw,n),sign),target,"wrap","CONVERSION_OUT_OF_RANGE"));}
        if(List.of("int_convert_checked","int_convert_wrap","trunc_checked","trunc_wrap","saturate").contains(op))return Output.plain(w.convert(left,target,op.endsWith("checked")?"checked":op.equals("saturate")?"sat":"wrap","CONVERSION_OUT_OF_RANGE"));
        String mode=R8NumericValue.attr(attrs,"mode");Signed result;String trap="INTEGER_OVERFLOW";
        switch(op){
            case "int.add"->result=w.sum(left,right,n+1);
            case "int.sub"->result=w.sum(left,w.normalized(right.mag,w.not(right.sign)),n+1);
            case "int.neg"->result=w.normalized(left.mag,w.not(left.sign));
            case "int.abs"->result=new Signed(left.mag,w.zero);
            case "int.mul"->result=w.normalized(w.multiply(left.mag,right.mag),w.xor(left.sign,right.sign));
            case "int.div","int.rem"->{w.trapIf(w.not(w.any(right.mag)),"DIVIDE_BY_ZERO");Words.Division d=w.divide(left.mag,right.mag,width);if(op.equals("int.div")){result=w.normalized(d.quotient(),w.xor(left.sign,right.sign));trap="CHECKED_QUOTIENT_OVERFLOW";}else{result=w.normalized(d.remainder(),left.sign);mode="wrap";}}
            default->throw invalid(op);
        }
        return Output.plain(w.convert(result,target,mode,trap));
    }
    private static List<Reg> shift(Words w,String op,Operand source,Operand count,ScalarType target,Map<String,Object> attrs){
        int width=target.width(),n=(width+31)/32;Signed c=w.signed(count,(count.scalar().width()+31)/32);w.trapIf(c.sign,"NEGATIVE_COUNT");if("trap".equals(attrs.get("count_mode")))w.trapIf(w.not(w.lessMag(c.mag,w.constant(BigInteger.valueOf(width),c.mag.length))),"SHIFT_COUNT_OUT_OF_RANGE");
        Reg k=w.and(c.mag[0],w.lit(width-1));Reg[] input=w.unpack(source,n),out=w.array(n);Reg index=w.copy(w.zero),limit=w.lit(width),sign=w.bit(input,width-1);Label loop=w.b.label("shift-loop"),done=w.b.label("shift-done");w.b.mark(loop);w.b.branchZero(w.lt(index,limit),done);
        boolean left=op.equals("int.shl")||op.equals("int.rotl"),rotate=op.startsWith("int.rot");Reg sourceIndex=left?w.sub(index,k):w.add(index,k),bit;
        if(rotate)bit=w.bit(input,w.and(sourceIndex,w.lit(width-1)));else{Reg inRange=left?w.not(w.lt(index,k)):w.lt(sourceIndex,limit);Reg safe=w.choose(inRange,sourceIndex,w.zero);bit=w.choose(inRange,w.bit(input,safe),op.equals("int.ashr")?sign:w.zero);}
        w.setBit(out,index,bit);w.b.move(index,w.add(index,w.one));w.b.jump(loop);w.b.mark(done);return w.pack(out,target);
    }
    static AicException invalid(String opcode){return new AicException("E_CAPABILITY_UNSUPPORTED","No exact native numeric lowering for "+opcode);}
}
