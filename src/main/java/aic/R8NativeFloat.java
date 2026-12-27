package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeNumerics.Operand;
import aic.R8NativeNumerics.Output;
import aic.R8NativeNumerics.Words;
import aic.R8NativeNumerics.Signed;
import aic.R8NumericValue.ScalarType;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import static aic.R8NativeNumerics.ONE;
import static aic.R8NativeNumerics.ZERO;
import static aic.R8NativeNumerics.MASK32;

/** Native exact binary32/64 software arithmetic on 256 bounded 32-bit limbs. */
final class R8NativeFloat {
    private static final int LIMBS=256,ARRAY_BYTES=2048;
    private R8NativeFloat(){}
    record Workspace(R8WordBuilder.Scratch scratch){
        static Workspace reserve(R8WordBuilder b){return new Workspace(b.scratch(16L*ARRAY_BYTES,8));}
    }
    private record Format(int width,int precision,int bias,int emin,int emax,int maxField){
        static Format of(int width){return width==32?new Format(32,24,127,-126,127,255):new Format(64,53,1023,-1022,1023,2047);}
        int fractionBits(){return precision-1;}int qmin(){return emin-fractionBits();}
        BigInteger hidden(){return ONE.shiftLeft(fractionBits());}BigInteger fractionMask(){return hidden().subtract(ONE);}
        BigInteger signMask(){return ONE.shiftLeft(width-1);}BigInteger infinity(){return BigInteger.valueOf(maxField).shiftLeft(fractionBits());}
        BigInteger nan(){return infinity().or(hidden().shiftRight(1));}BigInteger maxFinite(){return infinity().subtract(ONE);}
    }
    private record Decoded(Format f,Reg raw,Reg sign,Reg sig,Reg exponent,Reg zero,Reg inf,Reg nan,Reg snan){}
    private record Big(Reg base){}
    private record Exact(Reg sign,Big num,Big den,Reg exponent){}
    private record Rounded(Big q,Reg inexact){}
    static boolean needsWorkspace(String opcode){String op=opcode.endsWith(".flags")?opcode.substring(0,opcode.length()-6):opcode;return !List.of("fp.abs","fp.neg","fp.min","fp.max","fp.cmp").contains(op);}
    static Output emit(R8WordBuilder b,String opcode,List<Operand> operands,ScalarType target,Map<String,Object> attrs,Reg lane,Workspace workspace){
        R8FloatingMath.validate(opcode,operands.stream().map(Operand::scalar).toList(),target,attrs);
        boolean flagged=opcode.endsWith(".flags");String op=flagged?opcode.substring(0,opcode.length()-6):opcode;
        Engine e=new Engine(b,lane,workspace==null&&needsWorkspace(opcode)?Workspace.reserve(b):workspace,target,flagged);return e.emit(op,operands,attrs);
    }
    private static final class Engine extends Words {
        final Big[] arrays=new Big[16];final ScalarType target;final boolean flagged;final Reg[] result,flags;final Label done;
        Engine(R8WordBuilder b,Reg lane,Workspace work,ScalarType target,boolean flagged){super(b,lane);this.target=target;this.flagged=flagged;if(work!=null)for(int i=0;i<16;i++)arrays[i]=new Big(add(work.scratch().base(),lit((long)i*ARRAY_BYTES)));result=array(R8NativeNumerics.pieces(target));flags=array(5);done=b.label("fp-result");}
        Reg at(Big a,Reg index){return add(a.base,shl(index,3));}
        Reg load(Big a,Reg index){return b.loadWord(at(a,index),0);}
        Reg load(Big a,int index){return b.loadWord(a.base,index*8L);}
        void store(Big a,Reg index,Reg value){b.storeWord(at(a,index),0,value);}
        void store(Big a,int index,Reg value){b.storeWord(a.base,index*8L,value);}
        @FunctionalInterface interface Body{void run(Reg i);}
        void ascending(Reg limit,String hint,Body body){Reg index=copy(zero);Label loop=b.label(hint),end=b.label(hint+"-end");b.mark(loop);b.branchZero(lt(index,limit),end);body.run(index);b.move(index,add(index,one));b.jump(loop);b.mark(end);}
        void descending(Reg limit,String hint,Body body){Reg index=copy(limit);Label loop=b.label(hint),end=b.label(hint+"-end");b.mark(loop);b.branchZero(index,end);b.move(index,sub(index,one));body.run(index);b.jump(loop);b.mark(end);}
        void clear(Big a){ascending(lit(LIMBS),"clear-limbs",i->store(a,i,zero));}
        void copyBig(Big dest,Big source){ascending(lit(LIMBS),"copy-limbs",i->store(dest,i,load(source,i)));}
        void fromWords(Big dest,Reg... limbs){clear(dest);for(int i=0;i<limbs.length;i++)store(dest,i,limbs[i]);}
        void fromWord(Big dest,Reg value){fromWords(dest,and(value,mask32),shr(value,32));}
        Reg lowWord(Big a){return or(load(a,0),shl(load(a,1),32));}
        Reg bitLength(Big a){Reg result=copy(zero),index=copy(lit(LIMBS));Label scan=b.label("bitlen-scan"),end=b.label("bitlen-end"),found=b.label("bitlen-found");b.mark(scan);b.branchZero(index,end);b.move(index,sub(index,one));Reg value=load(a,index);b.branchZero(eq(value,zero),found);b.jump(scan);b.mark(found);Reg word=copy(value),count=copy(zero);Label bits=b.label("bitlen-bits"),finish=b.label("bitlen-bits-end");b.mark(bits);b.branchZero(word,finish);b.move(word,shr(word,1));b.move(count,add(count,one));b.jump(bits);b.mark(finish);b.move(result,add(shl(index,5),count));b.mark(end);return result;}
        Reg any(Big a){return nz(bitLength(a));}
        Reg less(Big a,Big c){Reg r=copy(zero),index=copy(lit(LIMBS));Label loop=b.label("compare-limbs"),different=b.label("compare-different"),end=b.label("compare-end");b.mark(loop);b.branchZero(index,end);b.move(index,sub(index,one));Reg x=load(a,index),y=load(c,index);b.branchZero(eq(x,y),different);b.jump(loop);b.mark(different);b.move(r,lt(x,y));b.mark(end);return r;}
        Reg equal(Big a,Big c){return not(or(less(a,c),less(c,a)));}
        void addBig(Big dest,Big a,Big c){Reg carry=copy(zero);ascending(lit(LIMBS),"sum-limbs",i->{Reg t=add(add(load(a,i),load(c,i)),carry);store(dest,i,and(t,mask32));b.move(carry,shr(t,32));});}
        void subBig(Big dest,Big a,Big c){Reg borrow=copy(zero);ascending(lit(LIMBS),"subtract-limbs",i->{Reg x=load(a,i),y=add(load(c,i),borrow);store(dest,i,and(sub(x,y),mask32));b.move(borrow,lt(x,y));});}
        void increment(Big a){Reg carry=copy(one);ascending(lit(LIMBS),"increment-limbs",i->{Reg t=add(load(a,i),carry);store(a,i,and(t,mask32));b.move(carry,shr(t,32));});}
        Reg bit(Big a,Reg index){return and(shr(load(a,shr(index,5)),and(index,lit(31))),one);}
        void setBit(Big a,Reg index){Reg i=shr(index,5);store(a,i,or(load(a,i),shl(one,and(index,lit(31)))));}
        Reg shiftOne(Big a,Reg incoming){Reg carry=copy(incoming);ascending(lit(LIMBS),"shift-one",i->{Reg x=load(a,i),next=shr(x,31);store(a,i,and(or(shl(x,1),carry),mask32));b.move(carry,next);});return carry;}
        /** Distinct source and destination, zero-filled. Every computed source index is guarded. */
        void shiftLeft(Big dest,Big source,Reg count){
            Reg words=shr(count,5),bits=and(count,lit(31));ascending(lit(LIMBS),"shift-limbs",i->{Reg value=copy(zero);Label end=b.label("shift-empty"),doneLow=b.label("shift-low");b.branchZero(not(lt(i,words)),end);Reg j=sub(i,words);b.move(value,and(shl(load(source,j),bits),mask32));b.branchZero(and(nz(j),nz(bits)),doneLow);Reg lower=load(source,sub(j,one));b.move(value,or(value,shr(lower,sub(lit(32),bits))));b.mark(doneLow);b.mark(end);store(dest,i,value);});
        }
        void divide(Big q,Big rem,Big numerator,Big denominator){clear(q);clear(rem);Reg count=bitLength(numerator);descending(count,"restoring-divide",i->{Reg carry=shiftOne(rem,bit(numerator,i)),take=or(carry,not(less(rem,denominator)));Label next=b.label("quotient-no-bit");b.branchZero(take,next);subBig(rem,rem,denominator);setBit(q,i);b.mark(next);});}
        void square(Big dest,Reg value){Reg[] pieces={and(value,mask32),shr(value,32)};fromWords(dest,multiply(pieces,pieces));}
        void product(Big dest,Reg a,Reg c){Reg[] left={and(a,mask32),shr(a,32)},right={and(c,mask32),shr(c,32)};fromWords(dest,multiply(left,right));}
        Reg signed(Format f,Reg bits,Reg sign){return or(bits,choose(sign,lit(f.signMask()),zero));}
        Decoded decode(Operand operand){Format f=Format.of(operand.scalar().width());Reg raw=operand.words().get(0),sign=and(shr(raw,f.width-1),one),fraction=and(raw,lit(f.fractionMask())),field=and(shr(raw,f.fractionBits()),lit(f.maxField));Reg special=eq(field,lit(f.maxField)),subnormal=eq(field,zero),empty=eq(fraction,zero);Reg nan=and(special,not(empty));return new Decoded(f,raw,sign,or(fraction,choose(or(subnormal,special),zero,lit(f.hidden()))),choose(subnormal,lit(f.qmin()),sub(field,lit(f.bias+f.fractionBits()))),and(subnormal,empty),and(special,empty),nan,and(nan,eq(and(fraction,lit(f.hidden().shiftRight(1))),zero)));}
        Reg minSigned(Reg a,Reg c){return choose(slt(a,c),a,c);}Reg maxSigned(Reg a,Reg c){return choose(slt(a,c),c,a);}
        Reg roundIncrement(String mode,Reg sign,Reg nonzero,Reg above,Reg tie,Reg parity){Reg increment=switch(mode){case "roundTiesToEven"->or(above,and(tie,parity));case "towardZero"->zero;case "towardPositive"->not(sign);case "towardNegative"->sign;default->throw new AicException("E_SCHEMA","Unknown rounding mode");};return and(nonzero,increment);}
        Reg floorLog2(Exact x){
            Reg d=sub(bitLength(x.num),bitLength(x.den)),smaller=copy(zero);Big shifted=arrays[10];Label nonnegative=b.label("log-ratio-positive"),end=b.label("log-ratio-end");
            b.branchZero(slt(d,zero),nonnegative);shiftLeft(shifted,x.num,sub(zero,d));b.move(smaller,less(shifted,x.den));b.jump(end);b.mark(nonnegative);shiftLeft(shifted,x.den,d);b.move(smaller,less(x.num,shifted));b.mark(end);return sub(add(x.exponent,d),smaller);
        }
        /** Round directly on the original exact rational, without double rounding. */
        Rounded roundGrid(Exact x,Reg grid,String mode){
            Big n=arrays[6],d=arrays[7],q=arrays[8],r=arrays[9],twice=arrays[11];Reg shift=sub(x.exponent,grid);Label positive=b.label("grid-positive"),prepared=b.label("grid-prepared");b.branchZero(slt(shift,zero),positive);copyBig(n,x.num);shiftLeft(d,x.den,sub(zero,shift));b.jump(prepared);b.mark(positive);shiftLeft(n,x.num,shift);copyBig(d,x.den);b.mark(prepared);
            divide(q,r,n,d);Reg inexact=any(r);copyBig(twice,r);Reg carry=shiftOne(twice,zero),above=or(carry,less(d,twice)),tie=and(not(carry),equal(twice,d));Reg advance=roundIncrement(mode,x.sign,inexact,above,tie,and(load(q,0),one));Label finish=b.label("grid-round-end");b.branchZero(advance,finish);increment(q);b.mark(finish);return new Rounded(q,inexact);
        }
        Reg encode(Format f,Reg negative,Reg significand,Reg grid){
            Reg carry=lt(lit(f.hidden().shiftLeft(1).subtract(ONE)),significand),s=choose(carry,shr(significand,1),significand),g=add(grid,carry);Reg normal=not(lt(s,lit(f.hidden())));Reg field=add(g,lit(f.fractionBits()+f.bias));Reg magnitude=choose(normal,or(shl(field,f.fractionBits()),and(s,lit(f.fractionMask()))),s);return signed(f,magnitude,negative);
        }
        void finish(Reg[] words,Reg invalid,Reg divideZero,Reg overflow,Reg underflow,Reg inexact){assign(result,words);Reg[] actual={invalid,divideZero,overflow,underflow,inexact};assign(flags,actual);b.jump(done);}
        void finish(Reg word,Reg invalid,Reg divideZero,Reg overflow,Reg underflow,Reg inexact){finish(new Reg[]{word},invalid,divideZero,overflow,underflow,inexact);}
        void plain(Reg word){finish(word,zero,zero,zero,zero,zero);}
        void nan(Format f,Reg invalid){finish(lit(f.nan()),invalid,zero,zero,zero,zero);}
        void when(Reg condition,Runnable body){Label next=b.label("fp-next");b.branchZero(condition,next);body.run();b.mark(next);}
        void rounded(Format f,Exact x,String mode){
            when(not(any(x.num)),()->plain(signed(f,zero,x.sign)));Reg k=floorLog2(x),grid=sub(k,lit(f.fractionBits()));Rounded first=roundGrid(x,grid,mode);Reg top=add(grid,sub(bitLength(first.q),one));
            when(slt(lit(f.emax),top),()->{Reg infinity=switch(mode){case "roundTiesToEven"->one;case "towardPositive"->not(x.sign);case "towardNegative"->x.sign;default->zero;};finish(signed(f,choose(infinity,lit(f.infinity()),lit(f.maxFinite())),x.sign),zero,zero,one,zero,one);});
            Reg tiny=slt(top,lit(f.emin)),destination=maxSigned(grid,lit(f.qmin()));Rounded second=roundGrid(x,destination,mode);finish(encode(f,x.sign,lowWord(second.q),destination),zero,zero,zero,and(tiny,second.inexact),second.inexact);
        }
        Exact exact(Decoded a){fromWord(arrays[0],a.sig);fromWord(arrays[5],one);return new Exact(a.sign,arrays[0],arrays[5],a.exponent);}
        Exact sum(Big a,Reg ae,Reg as,Big c,Reg ce,Reg cs,String mode){Reg exponent=minSigned(ae,ce);Big aa=arrays[3],cc=arrays[4],out=arrays[2];shiftLeft(aa,a,sub(ae,exponent));shiftLeft(cc,c,sub(ce,exponent));Reg same=eq(as,cs),negative=copy(zero);Label opposite=b.label("dyadic-opposite"),aSmaller=b.label("dyadic-a-smaller"),end=b.label("dyadic-end");b.branchZero(same,opposite);addBig(out,aa,cc);b.move(negative,as);b.jump(end);b.mark(opposite);b.branchZero(not(less(aa,cc)),aSmaller);subBig(out,aa,cc);b.move(negative,as);b.jump(end);b.mark(aSmaller);subBig(out,cc,aa);b.move(negative,cs);b.mark(end);
            Reg zeroSign=choose(and(and(not(any(a)),not(any(c))),same),as,mode.equals("towardNegative")?one:zero);fromWord(arrays[5],one);return new Exact(choose(any(out),negative,zeroSign),out,arrays[5],exponent);}
        Reg rawLess(Decoded a,Decoded c){Reg am=and(a.raw,lit(a.f.signMask().subtract(ONE))),cm=and(c.raw,lit(c.f.signMask().subtract(ONE)));return and(not(and(a.zero,c.zero)),choose(xor(a.sign,c.sign),a.sign,choose(a.sign,lt(cm,am),lt(am,cm))));}
        Reg rawEqual(Decoded a,Decoded c){return or(eq(a.raw,c.raw),and(a.zero,c.zero));}
        void compare(Decoded a,Decoded c,String predicate,String signal){Reg unordered=or(a.nan,c.nan),ordered=not(unordered),less=and(ordered,rawLess(a,c)),eq=and(ordered,rawEqual(a,c)),greater=and(ordered,not(or(less,eq)));Reg v=switch(predicate){case "oeq"->eq;case "one"->or(less,greater);case "olt"->less;case "ole"->or(less,eq);case "ogt"->greater;case "oge"->or(greater,eq);case "ueq"->or(unordered,eq);case "une"->or(unordered,or(less,greater));case "ult"->or(unordered,less);case "ule"->or(unordered,or(less,eq));case "ugt"->or(unordered,greater);case "uge"->or(unordered,or(greater,eq));case "ord"->ordered;case "uno"->unordered;default->throw new AicException("E_SCHEMA","Unknown comparison predicate");};finish(v,signal.equals("quiet")?or(a.snan,c.snan):unordered,zero,zero,zero,zero);}
        void sqrt(Decoded a,String mode){
            Format f=a.f;when(a.nan,()->nan(f,a.snan));when(a.zero,()->plain(a.raw));when(a.sign,()->nan(f,one));when(a.inf,()->plain(a.raw));
            Exact x=exact(a);Reg k=op("ASHR",floorLog2(x),one),g=sub(k,lit(f.fractionBits())),shift=sub(x.exponent,shl(g,1));Reg nShift=maxSigned(shift,zero),dShift=maxSigned(sub(zero,shift),zero);Big n=arrays[6],square=arrays[12],scaled=arrays[13],fourN=arrays[14];shiftLeft(n,x.num,nShift);
            Reg q=copy(zero);descending(lit(f.precision+1),"sqrt-candidate",i->{Reg candidate=or(q,shl(one,i));square(square,candidate);shiftLeft(scaled,square,dShift);b.move(q,choose(not(less(n,scaled)),candidate,q));});
            square(square,q);shiftLeft(scaled,square,dShift);Reg inexact=not(equal(n,scaled));shiftLeft(fourN,n,lit(2));Reg midpoint=add(shl(q,1),one);square(square,midpoint);shiftLeft(scaled,square,dShift);Reg advance=roundIncrement(mode,zero,inexact,less(scaled,fourN),equal(scaled,fourN),and(q,one));finish(encode(f,zero,add(q,advance),g),zero,zero,zero,zero,inexact);
        }
        void intToFloat(Operand source,String mode){Signed s=signed(source,(source.scalar().width()+31)/32);fromWords(arrays[0],s.mag());fromWord(arrays[5],one);rounded(Format.of(target.width()),new Exact(s.sign(),arrays[0],arrays[5],zero),mode);}
        void floatToInt(Decoded a,String round,String mode){
            int count=(target.width()+31)/32;Reg[] min=constant(target.min().and(target.mask()),count),max=constant(target.max(),count),nil=constant(ZERO,count);
            when(a.nan,()->{if(mode.equals("checked"))trapIf(one,"CONVERSION_OUT_OF_RANGE");finish(pack(nil,target).toArray(Reg[]::new),one,zero,zero,zero,zero);});
            when(a.inf,()->{if(mode.equals("checked"))trapIf(one,"CONVERSION_OUT_OF_RANGE");finish(pack(select(a.sign,min,max,count),target).toArray(Reg[]::new),one,zero,zero,zero,zero);});
            when(a.zero,()->finish(pack(nil,target).toArray(Reg[]::new),zero,zero,zero,zero,zero));
            Exact x=exact(a);Rounded r=roundGrid(x,zero,round);Big bound=arrays[13];Reg[] limit=select(a.sign,constant(target.min().negate(),count),max,count);fromWords(bound,limit);Reg fit=not(less(bound,r.q));if(mode.equals("checked"))trapIf(not(fit),"CONVERSION_OUT_OF_RANGE");Reg[] magnitude=new Reg[count];for(int i=0;i<count;i++)magnitude[i]=load(r.q,i);Reg[] raw=signedBits(magnitude,a.sign,count);raw=select(fit,raw,select(a.sign,min,max,count),count);finish(pack(raw,target).toArray(Reg[]::new),not(fit),zero,zero,zero,and(fit,r.inexact));
        }
        Output emit(String opcode,List<Operand> args,Map<String,Object> attrs){
            String round=(String)attrs.get("round");if(opcode.equals("int_to_float")){intToFloat(args.get(0),round);return output();}
            Decoded a=decode(args.get(0));Format f=a.f;Reg sign=a.sign;
            if(opcode.equals("float_to_int")){floatToInt(a,round,(String)attrs.get("mode"));return output();}
            if(opcode.equals("fp.abs")||opcode.equals("fp.neg")){plain(opcode.equals("fp.abs")?and(a.raw,lit(f.signMask().subtract(ONE))):xor(a.raw,lit(f.signMask())));return output();}
            if(opcode.equals("fp.convert")){Format dest=Format.of(target.width());when(a.nan,()->nan(dest,a.snan));when(a.inf,()->plain(signed(dest,lit(dest.infinity()),sign)));when(a.zero,()->plain(signed(dest,zero,sign)));rounded(dest,exact(a),round);return output();}
            if(opcode.equals("fp.sqrt")){sqrt(a,round);return output();}
            Decoded c=decode(args.get(1));if(opcode.equals("fp.sub"))c=decode(new Operand(args.get(1).type(),List.of(xor(c.raw,lit(f.signMask())))));final Decoded rhs=c;
            Reg nan=or(a.nan,c.nan),snan=or(a.snan,c.snan),productSign=xor(a.sign,c.sign);
            if(opcode.equals("fp.cmp")){compare(a,c,(String)attrs.get("predicate"),(String)attrs.get("nan_signal"));return output();}
            if(opcode.equals("fp.fma")){
                Decoded z=decode(args.get(2));Reg invalidProduct=or(and(a.inf,c.zero),and(a.zero,c.inf)),infiniteProduct=and(not(nan),and(or(a.inf,c.inf),not(invalidProduct)));Reg invalid=or(or(snan,z.snan),or(invalidProduct,and(and(infiniteProduct,z.inf),xor(z.sign,productSign))));
                when(invalid,()->nan(f,one));when(or(nan,z.nan),()->nan(f,zero));when(infiniteProduct,()->plain(signed(f,lit(f.infinity()),productSign)));when(z.inf,()->plain(z.raw));product(arrays[0],a.sig,c.sig);fromWord(arrays[1],z.sig);rounded(f,sum(arrays[0],add(a.exponent,c.exponent),productSign,arrays[1],z.exponent,z.sign,round),round);return output();
            }
            when(nan,()->nan(f,snan));
            if(opcode.equals("fp.min")||opcode.equals("fp.max")){boolean max=opcode.equals("fp.max");when(and(a.zero,c.zero),()->plain(signed(f,zero,max?and(a.sign,rhs.sign):or(a.sign,rhs.sign))));Reg less=rawLess(a,c);plain(max?choose(less,c.raw,a.raw):choose(less,a.raw,c.raw));return output();}
            if(opcode.equals("fp.add")||opcode.equals("fp.sub")){when(and(and(a.inf,c.inf),xor(a.sign,c.sign)),()->nan(f,one));when(a.inf,()->plain(a.raw));when(c.inf,()->plain(rhs.raw));fromWord(arrays[0],a.sig);fromWord(arrays[1],c.sig);rounded(f,sum(arrays[0],a.exponent,a.sign,arrays[1],c.exponent,c.sign,round),round);return output();}
            if(opcode.equals("fp.mul")){when(or(and(a.inf,c.zero),and(a.zero,c.inf)),()->nan(f,one));when(or(a.inf,c.inf),()->plain(signed(f,lit(f.infinity()),productSign)));when(or(a.zero,c.zero),()->plain(signed(f,zero,productSign)));product(arrays[0],a.sig,c.sig);fromWord(arrays[5],one);rounded(f,new Exact(productSign,arrays[0],arrays[5],add(a.exponent,c.exponent)),round);return output();}
            if(opcode.equals("fp.div")){when(or(and(a.zero,c.zero),and(a.inf,c.inf)),()->nan(f,one));when(a.inf,()->plain(signed(f,lit(f.infinity()),productSign)));when(c.zero,()->finish(signed(f,lit(f.infinity()),productSign),zero,one,zero,zero,zero));when(or(c.inf,a.zero),()->plain(signed(f,zero,productSign)));fromWord(arrays[0],a.sig);fromWord(arrays[5],c.sig);rounded(f,new Exact(productSign,arrays[0],arrays[5],sub(a.exponent,c.exponent)),round);return output();}
            throw R8NativeNumerics.invalid(opcode);
        }
        private Output output(){b.mark(done);return new Output(List.of(result),flagged?List.of(flags):List.of());}
    }
}
