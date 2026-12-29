package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8AbiLayout.NativeType;
import aic.R8AbiLayout.Kind;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.util.*;
import static aic.R8AbiLayout.*;

/** DP09 target-specific native ABI classification and allocation. */
final class R8AbiClassifier {
    enum AbiClass { INTEGER,SSE,SSEUP,FP,SIMD,MEMORY,INDIRECT,PRIVATE_FRAME,DUPLICATE,HIDDEN_RETURN }
    enum Bank { GP,FP,SIMD,SPECIAL }
    enum Extension { NONE,SIGN_EXTEND_32,ZERO_EXTEND_32,SIGN_EXTEND_32_TO_64,ZERO_EXTEND_32_SIGN_EXTEND_64,NAN_BOX_F32 }
    sealed interface Location permits Register,Stack {Map<String,Object> wire();}
    record Register(Bank bank,String registerId,BigInteger bitLow,BigInteger widthBits) implements Location {
        Register{Objects.requireNonNull(bank);nonempty(registerId);u64(bitLow);u64(widthBits);require(widthBits.signum()>0,"Empty register placement");}
        public Map<String,Object> wire(){return Json.obj("kind","REGISTER","bank",bank.name(),"register_id",registerId,"bit_low",bitLow.toString(),"width_bits",widthBits.toString());}
    }
    record Stack(String base,BigInteger offsetBytes,BigInteger sizeBytes,BigInteger alignmentBytes) implements Location {
        Stack{require(base.equals("CALL_SP"),"Caller-side ABI stack allocation uses CALL_SP");u64(offsetBytes);u64(sizeBytes);power(alignmentBytes);require(offsetBytes.mod(alignmentBytes).signum()==0,"Misaligned actual stack slot");}
        public Map<String,Object> wire(){return Json.obj("kind","STACK","base",base,"offset_bytes",offsetBytes.toString(),"size_bytes",sizeBytes.toString(),"alignment_bytes",alignmentBytes.toString());}
    }
    record Argument(String paramId,String typeId,NativeType nativeType,ContentRef nativeLayoutRef){
        Argument{nonempty(paramId);nonempty(typeId);Objects.requireNonNull(nativeType);if(nativeLayoutRef==null||!nativeLayoutRef.present()||!nativeLayoutRef.equals(nativeType.planEvidence()))throw unavailable("Privately issued exact native layout plan evidence required");}
    }
    static Argument argument(String paramId,R8AbiLayout.Plan plan){Objects.requireNonNull(plan);return new Argument(paramId,plan.logicalType().id(),plan.nativeType(),plan.evidence());}
    record Chunk(AbiClass abiClass,BigInteger byteOffset,BigInteger bitWidth,Extension extension){
        Chunk{Objects.requireNonNull(abiClass);u64(byteOffset);u64(bitWidth);Objects.requireNonNull(extension);}
    }
    record Classification(List<Chunk> chunks,boolean memory,boolean indirect,boolean homogeneous,boolean floatingPreferred){
        Classification{chunks=List.copyOf(chunks);if(memory&&indirect)throw invalid("Indirection and by-value stack memory are distinct ABI classes");}
        int gpCount(){return (int)chunks.stream().filter(c->c.abiClass()==AbiClass.INTEGER||c.abiClass()==AbiClass.INDIRECT).count();}
        int fpCount(){return (int)chunks.stream().filter(c->Set.of(AbiClass.SSE,AbiClass.FP,AbiClass.SIMD).contains(c.abiClass())).count();}
    }
    record Piece(String paramId,String typeId,ContentRef nativeLayoutRef,BigInteger byteOffset,BigInteger bitOffset,BigInteger bitWidth,
                 AbiClass abiClass,Location location,Extension extension){
        Piece{nonempty(paramId);nonempty(typeId);Objects.requireNonNull(nativeLayoutRef);u64(byteOffset);u64(bitOffset);u64(bitWidth);Objects.requireNonNull(abiClass);Objects.requireNonNull(location);Objects.requireNonNull(extension);}
        Map<String,Object> wire(){return Json.obj("param_id",paramId,"type_id",typeId,"native_layout_ref",Json.obj("kind","SOME","value",nativeLayoutRef.artifactId()),"byte_offset",byteOffset.toString(),"bit_offset",bitOffset.toString(),"bit_width",bitWidth.toString(),"class",abiClass.name(),"location",location.wire());}
    }
    record Placement(Argument argument,Classification classification,List<Piece> pieces,boolean indirect){Placement{pieces=List.copyOf(pieces);}}
    record Copy(String paramId,BigInteger extent,BigInteger alignment,boolean returnBuffer){Copy{nonempty(paramId);u64(extent);power(alignment);}}
    record Cursor(int gp,int fp,int ordinal,BigInteger stackEnd,BigInteger imaginaryBytes,boolean rvVariadicStack){}
    record Plan(Target target,String abiHash,List<Placement> arguments,List<Piece> returns,Piece hiddenReturn,List<Copy> copies,
                Cursor named,Cursor finalCursor,BigInteger stackBytes,BigInteger stackAlignment,BigInteger homeBytes,BigInteger entryStackBias,int sysvAl,int fixedCount,boolean variadic){
        Plan{arguments=List.copyOf(arguments);returns=List.copyOf(returns);copies=List.copyOf(copies);require(fixedCount>=0&&fixedCount<=arguments.size()&&(variadic||fixedCount==arguments.size()),"Exact native placement fixed/variadic provenance differs");}
    }
    private static AicException unavailable(String m){return new AicException("E_ENFORCEMENT_UNAVAILABLE",m);}
    private static final BigInteger B16=number(16),B32=number(32),B64=number(64);
    private static final String[] SYSV_GP={"rdi","rsi","rdx","rcx","r8","r9"},SYSV_RETURN={"rax","rdx"},WIN_GP={"rcx","rdx","r8","r9"};
    private static final class Registry {
        final Map<Target,String> hashes=new EnumMap<>(Target.class);
        Registry(){R8Product p=R8Product.current();List<Map<String,Object>> rows=p.linesAsset("DP09_FinalABIClassification.jsonl");require(rows.size()==8,"Exact ABI classification record population differs");
            for(Target target:Target.values())hashes.put(target,Archive.sha256(p.exactRowAsset("DP09_FinalABIClassification.jsonl","id","DP09-ABI-"+target.id)));
            Set<String> matrix=new HashSet<>();for(Map<String,Object> row:p.linesAsset("DP09_FinalABITypeMatrix.jsonl"))require(matrix.add(Json.text(row.get("id"))),"Duplicate ABI type row");require(matrix.size()==140,"Exact ABI type matrix population differs");for(Target t:Target.values())for(R8TypedCore.TypeKind kind:R8TypedCore.TypeKind.values())require(matrix.contains(t.id+"/"+kind.wire()),"Missing exact ABI type matrix cell");
            require(p.linesAsset("DP09_FinalWireABIBindings.jsonl").size()==9,"Exact ABI wire binding population differs");
        }
    }
    private static final class Holder{static final Registry REGISTRY=new Registry();}
    private static Chunk chunk(AbiClass c,BigInteger offset,BigInteger bytes,Extension extension){return new Chunk(c,offset,bytes.multiply(EIGHT),extension);}
    private static Classification direct(List<Chunk> chunks){return new Classification(chunks,false,false,false,false);}
    private static Classification memory(){return new Classification(List.of(),true,false,false,false);}
    private static Classification indirect(){return new Classification(List.of(chunk(AbiClass.INDIRECT,ZERO,EIGHT,Extension.NONE)),false,true,false,false);}
    private static Classification integerWords(NativeType t,Extension scalarExtension){
        if(t.size().signum()==0)return direct(List.of());if(t.size().compareTo(B16)>0)return indirect();List<Chunk> parts=new ArrayList<>();
        for(BigInteger pos=ZERO;pos.compareTo(t.size())<0;pos=pos.add(EIGHT))parts.add(chunk(AbiClass.INTEGER,pos,t.size().subtract(pos).min(EIGHT),pos.signum()==0?scalarExtension:Extension.NONE));return direct(parts);
    }
    private static boolean integer(NativeType t){return Set.of(Kind.INTEGER,Kind.BOOL,Kind.POINTER).contains(t.kind());}
    private static Extension appleExtension(NativeType t){return integer(t)&&t.size().compareTo(number(4))<0?(t.signed()?Extension.SIGN_EXTEND_32:Extension.ZERO_EXTEND_32):Extension.NONE;}
    private static Extension rvExtension(NativeType t){if(!integer(t)||t.size().compareTo(number(4))>0)return Extension.NONE;return t.signed()||t.size().equals(number(4))?Extension.SIGN_EXTEND_32_TO_64:Extension.ZERO_EXTEND_32_SIGN_EXTEND_64;}
    static Classification classify(Target target,NativeType type,boolean named,boolean variadicSignature){return classify(target,type,named,variadicSignature,false,()->{});}
    private static Classification classify(Target target,NativeType t,boolean named,boolean variadic,boolean result,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();require(t.target()==target,"Native physical shape selected for different ABI");if(t.kind()==Kind.VOID||t.size().signum()==0)return direct(List.of());
        return switch(target){case T_LX,T_MX->sysv(target,t,named,result,checkpoint);case T_WX->winX(t,result);case T_LA,T_MA,T_WA->arm(target,t,variadic,result,named,checkpoint);case T_LR->rv(t,named||result,checkpoint);};
    }
    private enum EightClass { NONE,INTEGER,SSE,SSEUP,MEMORY }
    private static Classification sysv(Target target,NativeType t,boolean named,boolean result,R8SymbolJson.Checkpoint checkpoint){
        if(t.size().compareTo(B64)>0)return memory();int count=t.size().add(number(7)).divide(EIGHT).intValueExact();EightClass[] parts=new EightClass[count];Arrays.fill(parts,EightClass.NONE);
        if(!sysvVisit(target,t,ZERO,parts,checkpoint))return memory();
        if(Arrays.asList(parts).contains(EightClass.MEMORY))return memory();
        if(count>2){if(parts[0]!=EightClass.SSE)return memory();for(int i=1;i<count;i++)if(parts[i]!=EightClass.SSEUP)return memory();}
        List<Chunk> chunks=new ArrayList<>();for(int i=0;i<count;i++){
            EightClass c=parts[i];if(c==EightClass.NONE)continue;if(c==EightClass.SSEUP&&(i==0||parts[i-1]!=EightClass.SSE&&parts[i-1]!=EightClass.SSEUP)){c=EightClass.SSE;parts[i]=c;}
            AbiClass ac=AbiClass.valueOf(c.name());BigInteger pos=number(i*8L);Extension extension=target==Target.T_MX&&i==0&&(named||result)?appleExtension(t):Extension.NONE;
            chunks.add(chunk(ac,pos,t.size().subtract(pos).min(EIGHT),extension));
        }return direct(chunks);
    }
    private static boolean sysvVisit(Target target,NativeType t,BigInteger offset,EightClass[] parts,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();if(t.size().signum()==0)return true;if(offset.mod(t.alignment()).signum()!=0)return false;
        return switch(t.kind()){
            case VOID->true;
            case BOOL,INTEGER,POINTER->{mark(parts,offset,t.size(),EightClass.INTEGER);yield true;}
            case FLOAT->{mark(parts,offset,t.size(),EightClass.SSE);yield true;}
            case VECTOR->{
                BigInteger size=t.size();if(target==Target.T_MX&&size.compareTo(EIGHT)<0||target==Target.T_MX&&size.equals(EIGHT)&&t.element().kind()==Kind.INTEGER&&t.element().bits()==64){mark(parts,offset,size,EightClass.INTEGER);yield true;}
                if(target==Target.T_MX&&size.equals(EIGHT)&&t.element().kind()==Kind.FLOAT&&t.element().bits()==64)yield false;
                mark(parts,offset,size.min(EIGHT),EightClass.SSE);if(size.compareTo(EIGHT)>0)mark(parts,offset.add(EIGHT),size.subtract(EIGHT),EightClass.SSEUP);yield true;
            }
            case ARRAY->{boolean valid=true;if(t.element().size().signum()!=0)for(BigInteger i=ZERO;i.compareTo(t.count())<0;i=i.add(ONE))if(!sysvVisit(target,t.element(),add(offset,mul(i,t.element().stride())),parts,checkpoint)){valid=false;break;}yield valid;}
            case STRUCT,UNION->{boolean valid=true;for(R8AbiLayout.Member member:t.members()){
                BigInteger at=add(offset,member.offset());if(member.bitWidth()!=null){if(member.bitWidth()!=0){BigInteger first=at.add(number(member.bitLow()/8)),length=number((member.bitLow()%8+member.bitWidth()+7)/8);if(at.mod(member.type().alignment()).signum()!=0){valid=false;break;}mark(parts,first,length,EightClass.INTEGER);}}
                else if(!sysvVisit(target,member.type(),at,parts,checkpoint)){valid=false;break;}
            }yield valid;}
        };
    }
    private static void mark(EightClass[] parts,BigInteger offset,BigInteger size,EightClass kind){if(size.signum()==0)return;int from=offset.divide(EIGHT).intValueExact(),last=offset.add(size).subtract(ONE).divide(EIGHT).intValueExact();require(from>=0&&last<parts.length,"Native eightbyte outside declared extent");for(int i=from;i<=last;i++)parts[i]=merge(parts[i],kind);}
    private static EightClass merge(EightClass a,EightClass b){if(a==b||b==EightClass.NONE)return a;if(a==EightClass.NONE)return b;if(a==EightClass.MEMORY||b==EightClass.MEMORY)return EightClass.MEMORY;if(a==EightClass.INTEGER||b==EightClass.INTEGER)return EightClass.INTEGER;return EightClass.SSE;}
    private static Classification winX(NativeType t,boolean result){
        if(t.kind()==Kind.FLOAT)return direct(List.of(chunk(AbiClass.FP,ZERO,t.size(),Extension.NONE)));
        if(t.kind()==Kind.VECTOR&&t.size().equals(B16))return result?direct(List.of(chunk(AbiClass.SIMD,ZERO,t.size(),Extension.NONE))):indirect();
        if(t.kind()!=Kind.ARRAY&&Set.of(ONE,number(2),number(4),EIGHT).contains(t.size()))return integerWords(t,Extension.NONE);return indirect();
    }
    private record Leaf(BigInteger offset,NativeType type){}
    private static String homogeneousKey(NativeType t){return t.kind()==Kind.FLOAT?"FLOAT"+t.bits():t.kind()==Kind.VECTOR?"VECTOR"+t.size():null;}
    /** Recursively collect addressable HFA/HVA base members. A union's alternatives overlap,
     * so identical offsets merge and are never counted twice. */
    private static List<Leaf> homogeneous(NativeType type,R8SymbolJson.Checkpoint checkpoint){
        List<Leaf> leaves=homogeneousAt(type,ZERO,checkpoint);if(leaves==null||leaves.isEmpty()||leaves.size()>4)return null;
        TreeMap<BigInteger,Leaf> distinct=new TreeMap<>();String key=homogeneousKey(leaves.get(0).type());BigInteger width=leaves.get(0).type().size();
        for(Leaf leaf:leaves){if(!Objects.equals(key,homogeneousKey(leaf.type())))return null;Leaf old=distinct.putIfAbsent(leaf.offset(),leaf);if(old!=null&&!Objects.equals(homogeneousKey(old.type()),homogeneousKey(leaf.type())))return null;}
        if(distinct.isEmpty()||distinct.size()>4||!type.size().equals(mul(width,number(distinct.size()))))return null;
        int i=0;for(BigInteger offset:distinct.keySet())if(!offset.equals(mul(width,number(i++))))return null;return List.copyOf(distinct.values());
    }
    private static List<Leaf> homogeneousAt(NativeType t,BigInteger offset,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();if(homogeneousKey(t)!=null)return List.of(new Leaf(offset,t));if(t.size().signum()==0)return List.of();if(!t.aggregate())return null;
        List<Leaf> result=new ArrayList<>();
        if(t.kind()==Kind.ARRAY){if(t.count().compareTo(number(4))>0)return null;for(BigInteger i=ZERO;i.compareTo(t.count())<0;i=i.add(ONE)){List<Leaf> child=homogeneousAt(t.element(),add(offset,mul(i,t.element().stride())),checkpoint);if(child==null)return null;result.addAll(child);if(result.size()>4)return null;}}
        else if(t.kind()==Kind.STRUCT){for(R8AbiLayout.Member member:t.members()){if(member.bitWidth()!=null)return null;List<Leaf> child=homogeneousAt(member.type(),add(offset,member.offset()),checkpoint);if(child==null)return null;result.addAll(child);if(result.size()>4)return null;}}
        else {
            TreeMap<BigInteger,Leaf> unified=new TreeMap<>();for(R8AbiLayout.Member member:t.members()){
                if(member.bitWidth()!=null)return null;List<Leaf> child=homogeneousAt(member.type(),add(offset,member.offset()),checkpoint);if(child==null)return null;
                for(Leaf leaf:child){Leaf old=unified.putIfAbsent(leaf.offset(),leaf);if(old!=null&&!Objects.equals(homogeneousKey(old.type()),homogeneousKey(leaf.type())))return null;}if(unified.size()>4)return null;
            }result.addAll(unified.values());
        }
        return result;
    }
    private static Classification arm(Target target,NativeType t,boolean variadic,boolean result,boolean named,R8SymbolJson.Checkpoint checkpoint){
        if(target==Target.T_WA&&variadic&&!result)return integerWords(t,Extension.NONE);
        if(t.kind()==Kind.FLOAT||t.kind()==Kind.VECTOR)return direct(List.of(chunk(t.kind()==Kind.FLOAT?AbiClass.FP:AbiClass.SIMD,ZERO,t.size(),Extension.NONE)));
        if(t.aggregate()){
            List<Leaf> leaves=homogeneous(t,checkpoint);if(leaves!=null){List<Chunk> chunks=leaves.stream().map(l->chunk(l.type().kind()==Kind.FLOAT?AbiClass.FP:AbiClass.SIMD,l.offset(),l.type().size(),Extension.NONE)).toList();return new Classification(chunks,false,false,true,false);}
        }
        return integerWords(t,target==Target.T_MA&&(named||result)?appleExtension(t):Extension.NONE);
    }
    private static List<Leaf> rvFlatten(NativeType t,BigInteger offset,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();if(t.size().signum()==0)return List.of();if(t.kind()==Kind.FLOAT||integer(t)&&t.size().compareTo(EIGHT)<=0)return List.of(new Leaf(offset,t));
        if(t.kind()!=Kind.STRUCT&&t.kind()!=Kind.ARRAY)return null;List<Leaf> result=new ArrayList<>();
        if(t.kind()==Kind.STRUCT){for(R8AbiLayout.Member member:t.members()){if(member.bitWidth()!=null)return null;List<Leaf> child=rvFlatten(member.type(),add(offset,member.offset()),checkpoint);if(child==null)return null;result.addAll(child);if(result.size()>2)return null;}}
        else{if(t.element().size().signum()==0)return List.of();if(t.count().compareTo(number(2))>0)return null;for(BigInteger i=ZERO;i.compareTo(t.count())<0;i=i.add(ONE)){List<Leaf> child=rvFlatten(t.element(),add(offset,mul(i,t.element().stride())),checkpoint);if(child==null)return null;result.addAll(child);if(result.size()>2)return null;}}
        return result;
    }
    private static Classification rv(NativeType t,boolean named,R8SymbolJson.Checkpoint checkpoint){
        if(named&&t.kind()==Kind.FLOAT)return new Classification(List.of(chunk(AbiClass.FP,ZERO,t.size(),t.bits()==32?Extension.NAN_BOX_F32:Extension.NONE)),false,false,false,true);
        if(named&&t.kind()==Kind.STRUCT){List<Leaf> leaves=rvFlatten(t,ZERO,checkpoint);if(leaves!=null&&!leaves.isEmpty()){
            long floats=leaves.stream().filter(l->l.type().kind()==Kind.FLOAT).count();if(floats>0&&leaves.size()-floats<=1){
                List<Chunk> chunks=new ArrayList<>();for(Leaf leaf:leaves){NativeType child=leaf.type();boolean floating=child.kind()==Kind.FLOAT;Extension extension=floating&&child.bits()==32?Extension.NAN_BOX_F32:Extension.NONE;chunks.add(chunk(floating?AbiClass.FP:AbiClass.INTEGER,leaf.offset(),child.size(),extension));}
                return new Classification(chunks,false,false,false,true);
            }
        }}return integerWords(t,rvExtension(t));
    }
    private static final class Allocator {
        final Target target;final BigInteger home;final BigInteger entryBias;int gp,fp,ordinal;BigInteger stack,imaginary=ZERO,stackAlign=B16;boolean rvVarStack;
        final List<Placement> arguments=new ArrayList<>();final List<Copy> copies=new ArrayList<>();
        Allocator(Target target){this.target=target;home=target==Target.T_WX?B32:ZERO;entryBias=Set.of(Target.T_LX,Target.T_MX,Target.T_WX).contains(target)?EIGHT:ZERO;stack=home;}
        Cursor cursor(){return new Cursor(gp,fp,ordinal,stack,imaginary,rvVarStack);}
        Stack reserve(BigInteger dataSize,BigInteger alignment,BigInteger rounded){require(dataSize.compareTo(rounded)<=0,"ABI stack argument extent not covered");stack=alignUp(stack,alignment);BigInteger offset=stack;stack=add(stack,rounded);stackAlign=stackAlign.max(alignment);return new Stack("CALL_SP",offset,rounded,alignment);}
        Placement stackArg(Argument arg,Classification classification,boolean packed,boolean anonymous){
            NativeType nativeType=arg.nativeType();BigInteger size=classification.indirect()?EIGHT:nativeType.size(),align=classification.indirect()?EIGHT:nativeType.alignment();
            if(!packed){align=align.max(EIGHT);if(target==Target.T_WX)align=EIGHT;}
            BigInteger rounded=packed?size:alignUp(size,EIGHT);Extension extension=target==Target.T_MX?appleExtension(nativeType):target==Target.T_LR?rvExtension(nativeType):Extension.NONE;
            if(extension!=Extension.NONE)rounded=rounded.max(EIGHT);
            Stack location=reserve(size,align,rounded);AbiClass c=classification.indirect()?AbiClass.INDIRECT:AbiClass.MEMORY;
            return new Placement(arg,classification,List.of(piece(arg,ZERO,size.multiply(EIGHT),c,location,extension)),classification.indirect());
        }
        void addCopy(Argument a,boolean returned){BigInteger alignment=a.nativeType().alignment();if(target==Target.T_WX&&a.nativeType().kind()==Kind.VECTOR)alignment=alignment.max(B16);copies.add(new Copy(a.paramId(),a.nativeType().size(),alignment,returned));}
    }
    private static Piece piece(Argument argument,BigInteger offset,BigInteger bits,AbiClass kind,Location placement,Extension extension){return new Piece(argument.paramId(),argument.typeId(),argument.nativeLayoutRef(),offset,ZERO,bits,kind,placement,extension);}
    private static BigInteger physicalBits(Chunk chunk){return switch(chunk.extension()){case SIGN_EXTEND_32,ZERO_EXTEND_32->chunk.bitWidth().max(B32);case SIGN_EXTEND_32_TO_64,ZERO_EXTEND_32_SIGN_EXTEND_64,NAN_BOX_F32->B64;default->chunk.bitWidth();};}
    private static Piece reg(Argument a,Chunk c,Bank bank,String register,BigInteger bitLow){return piece(a,c.byteOffset(),c.bitWidth(),c.abiClass(),new Register(bank,register,bitLow,physicalBits(c)),c.extension());}
    static Plan plan(Target target,List<Argument> supplied,Argument result,int fixedCount,boolean variadic,R8SymbolJson.Checkpoint checkpoint){
        Objects.requireNonNull(target);List<Argument> args=List.copyOf(supplied);require(fixedCount>=0&&fixedCount<=args.size()&&(variadic||fixedCount==args.size()),"Exact fixed/variadic argument prefix differs");
        Set<String> ids=new HashSet<>();for(int i=0;i<args.size();i++){
            checkpoint.check();Argument a=args.get(i);require(ids.add(a.paramId())&&a.nativeType().target()==target&&a.nativeType().kind()!=Kind.VOID,"Duplicate argument or wrong exact native ABI shape");
            require(a.nativeType().kind()!=Kind.ARRAY||target==Target.T_WX,"Native array parameter requires explicit pointer or by-value struct carrier");
            if(variadic&&i>=fixedCount){NativeType type=a.nativeType();require(type.kind()!=Kind.BOOL&&!(type.kind()==Kind.INTEGER&&type.bits()<32)&&!(type.kind()==Kind.FLOAT&&type.bits()==32),"C anonymous argument must already have explicit adopted promotion");}
        }
        Allocator allocator=new Allocator(target);List<Piece> returns=new ArrayList<>();Piece hidden=null;
        if(result!=null){require(result.nativeType().target()==target&&result.nativeType().kind()!=Kind.ARRAY,"Native array result requires explicit by-value struct or pointer carrier");Classification resultClass=classify(target,result.nativeType(),true,variadic,true,checkpoint);
            if(resultClass.memory()||resultClass.indirect()){
                String register=switch(target){case T_LX,T_MX->"rdi";case T_WX->"rcx";case T_LR->"a0";case T_LA,T_MA,T_WA->"x8";};
                hidden=piece(result,ZERO,B64,AbiClass.HIDDEN_RETURN,new Register(Bank.GP,register,ZERO,B64),Extension.NONE);allocator.addCopy(result,true);
                if(Set.of(Target.T_LX,Target.T_MX,Target.T_LR).contains(target))allocator.gp=1;else if(target==Target.T_WX){allocator.gp=1;allocator.ordinal=1;}
                if(Set.of(Target.T_LX,Target.T_MX,Target.T_WX).contains(target))returns.add(piece(result,ZERO,B64,AbiClass.HIDDEN_RETURN,new Register(Bank.GP,"rax",ZERO,B64),Extension.NONE));
            }else returns.addAll(returnPieces(target,result,resultClass));
        }
        Cursor named=null;
        for(int i=0;i<args.size();i++){
            checkpoint.check();if(i==fixedCount)named=allocator.cursor();Argument argument=args.get(i);boolean known=i<fixedCount;Classification c=classify(target,argument.nativeType(),known,variadic,false,checkpoint);
            Placement placed=switch(target){case T_LX,T_MX->allocateSysv(allocator,argument,c);case T_WX->allocateWinX(allocator,argument,c,variadic);case T_LA,T_MA,T_WA->allocateArm(allocator,argument,c,known,variadic);case T_LR->allocateRv(allocator,argument,c,known);};
            allocator.arguments.add(placed);if(placed.indirect())allocator.addCopy(argument,false);
        }
        if(named==null)named=allocator.cursor();Cursor terminal=allocator.cursor();int al=variadic&&Set.of(Target.T_LX,Target.T_MX).contains(target)?terminal.fp():0;
        return new Plan(target,Holder.REGISTRY.hashes.get(target),allocator.arguments,returns,hidden,allocator.copies,named,terminal,alignUp(allocator.stack,allocator.stackAlign),allocator.stackAlign,allocator.home,allocator.entryBias,al,fixedCount,variadic);
    }
    private static List<Piece> returnPieces(Target target,Argument result,Classification c){
        List<Piece> resultPieces=new ArrayList<>();int gp=0,fp=0;String previousSse=null;
        for(Chunk chunk:c.chunks()){
            AbiClass cls=chunk.abiClass();Piece placement;
            if(target==Target.T_LX||target==Target.T_MX){
                if(cls==AbiClass.INTEGER){require(gp<SYSV_RETURN.length,"Native return uses unavailable integer register");placement=reg(result,chunk,Bank.GP,SYSV_RETURN[gp++],ZERO);}
                else if(cls==AbiClass.SSE){require(fp<2,"Native return uses unavailable SIMD register");previousSse="xmm"+fp++;placement=reg(result,chunk,Bank.SIMD,previousSse,ZERO);}
                else{require(cls==AbiClass.SSEUP&&previousSse!=null,"Orphan native SSEUP return");placement=reg(result,chunk,Bank.SIMD,previousSse,B64);}
            }else if(target==Target.T_WX){placement=reg(result,chunk,cls==AbiClass.INTEGER?Bank.GP:cls==AbiClass.SIMD?Bank.SIMD:Bank.FP,cls==AbiClass.INTEGER?"rax":"xmm0",ZERO);}
            else if(target==Target.T_LR){if(cls==AbiClass.FP){require(fp<2,"RV return FP bank overflow");placement=reg(result,chunk,Bank.FP,"fa"+fp++,ZERO);}else{require(gp<2,"RV return integer bank overflow");placement=reg(result,chunk,Bank.GP,"a"+gp++,ZERO);}}
            else {if(cls==AbiClass.FP||cls==AbiClass.SIMD){require(fp<4,"AArch64 return SIMD bank overflow");placement=reg(result,chunk,cls==AbiClass.SIMD?Bank.SIMD:Bank.FP,"v"+fp++,ZERO);}else {require(gp<2,"AArch64 return GP bank overflow");placement=reg(result,chunk,Bank.GP,"x"+gp++,ZERO);}}
            resultPieces.add(placement);
        }
        return resultPieces;
    }
    private static Placement allocateSysv(Allocator a,Argument arg,Classification c){
        a.ordinal++;if(c.chunks().isEmpty()&&!c.memory())return new Placement(arg,c,List.of(),false);
        if(c.memory()||a.gp+c.gpCount()>6||a.fp+c.fpCount()>8)return a.stackArg(arg,c,false,false);
        List<Piece> pieces=new ArrayList<>();String previousSse=null;
        for(Chunk chunk:c.chunks()){
            if(chunk.abiClass()==AbiClass.INTEGER)pieces.add(reg(arg,chunk,Bank.GP,SYSV_GP[a.gp++],ZERO));
            else if(chunk.abiClass()==AbiClass.SSE){previousSse="xmm"+a.fp++;pieces.add(reg(arg,chunk,Bank.SIMD,previousSse,ZERO));}
            else{require(chunk.abiClass()==AbiClass.SSEUP&&previousSse!=null,"Orphan native SSEUP argument");pieces.add(reg(arg,chunk,Bank.SIMD,previousSse,chunk.byteOffset().mod(B16).multiply(EIGHT)));}
        }
        return new Placement(arg,c,pieces,false);
    }
    private static Placement allocateWinX(Allocator a,Argument arg,Classification c,boolean variadic){
        if(c.chunks().isEmpty())return new Placement(arg,c,List.of(),false);int position=a.ordinal++;if(position>=4)return a.stackArg(arg,c,false,false);
        Chunk chunk=c.chunks().get(0);List<Piece> pieces=new ArrayList<>();boolean fp=chunk.abiClass()==AbiClass.FP;
        if(fp){pieces.add(reg(arg,chunk,Bank.FP,"xmm"+position,ZERO));a.fp=Math.max(a.fp,position+1);if(variadic){Chunk duplicate=new Chunk(AbiClass.DUPLICATE,chunk.byteOffset(),chunk.bitWidth(),chunk.extension());pieces.add(reg(arg,duplicate,Bank.GP,WIN_GP[position],ZERO));a.gp=Math.max(a.gp,position+1);}}
        else{pieces.add(reg(arg,chunk,Bank.GP,WIN_GP[position],ZERO));a.gp=Math.max(a.gp,position+1);}
        return new Placement(arg,c,pieces,c.indirect());
    }
    private static Placement allocateArm(Allocator a,Argument arg,Classification c,boolean named,boolean variadic){
        if(c.chunks().isEmpty())return new Placement(arg,c,List.of(),false);a.ordinal++;
        if(a.target==Target.T_WA&&variadic)return allocateWinArmVariadic(a,arg,c);
        if(a.target==Target.T_MA&&!named)return a.stackArg(arg,c,false,true);
        int floats=c.fpCount(),words=c.gpCount();boolean packed=a.target==Target.T_MA;
        if(floats!=0){
            require(words==0,"AArch64 native argument cannot combine independent HFA and GP banks");if(a.fp+floats>8){a.fp=8;return a.stackArg(arg,c,packed,!named);}
            List<Piece> placements=new ArrayList<>();for(Chunk chunk:c.chunks())placements.add(reg(arg,chunk,chunk.abiClass()==AbiClass.SIMD?Bank.SIMD:Bank.FP,"v"+a.fp++,ZERO));return new Placement(arg,c,placements,false);
        }
        boolean odd128=a.target==Target.T_MA&&arg.nativeType().kind()==Kind.INTEGER&&arg.nativeType().bits()==128;
        if(!c.indirect()&&arg.nativeType().alignment().compareTo(B16)>=0&&!odd128&&a.gp%2!=0)a.gp++;
        if(a.gp+words>8){a.gp=8;return a.stackArg(arg,c,packed,!named);}
        List<Piece> placements=new ArrayList<>();for(Chunk chunk:c.chunks())placements.add(reg(arg,chunk,Bank.GP,"x"+a.gp++,ZERO));return new Placement(arg,c,placements,c.indirect());
    }
    /** Windows ARM64 variadic entire signature occupies one conceptual integer byte area. */
    private static Placement allocateWinArmVariadic(Allocator a,Argument arg,Classification c){
        NativeType t=arg.nativeType();BigInteger width=c.indirect()?EIGHT:t.size(),alignment=c.indirect()?EIGHT:t.alignment().max(EIGHT),rounded=alignUp(width,EIGHT);
        BigInteger start=alignUp(a.imaginary,alignment);a.imaginary=add(start,rounded);List<Piece> pieces=new ArrayList<>();
        for(Chunk chunk:c.chunks()){
            BigInteger at=add(start,chunk.byteOffset());if(at.compareTo(B64)<0){int slot=at.divide(EIGHT).intValueExact();pieces.add(reg(arg,chunk,Bank.GP,"x"+slot,at.mod(EIGHT).multiply(EIGHT)));}
            else {BigInteger stackOffset=at.subtract(B64);Stack location=new Stack("CALL_SP",stackOffset,EIGHT,EIGHT);pieces.add(piece(arg,chunk.byteOffset(),chunk.bitWidth(),c.indirect()?AbiClass.INDIRECT:AbiClass.MEMORY,location,Extension.NONE));}
        }
        a.gp=Math.min(8,a.imaginary.divide(EIGHT).min(number(8)).intValueExact());a.stack=a.imaginary.subtract(B64).max(ZERO);return new Placement(arg,c,pieces,c.indirect());
    }
    private static Placement allocateRv(Allocator a,Argument arg,Classification proposed,boolean named){
        if(proposed.chunks().isEmpty())return new Placement(arg,proposed,List.of(),false);a.ordinal++;Classification c=proposed;NativeType type=arg.nativeType();
        if(c.floatingPreferred()){
            if(a.gp+c.gpCount()<=8&&a.fp+c.fpCount()<=8){List<Piece> pieces=new ArrayList<>();for(Chunk chunk:c.chunks()){
                if(chunk.abiClass()==AbiClass.FP)pieces.add(reg(arg,chunk,Bank.FP,"fa"+a.fp++,ZERO));else pieces.add(reg(arg,chunk,Bank.GP,"a"+a.gp++,ZERO));}
                return new Placement(arg,c,pieces,false);}
            c=integerWords(type,rvExtension(type));
        }
        if(!named&&a.rvVarStack)return a.stackArg(arg,c,false,true);
        boolean evenPair=!named&&!c.indirect()&&type.alignment().compareTo(B16)>=0&&type.size().compareTo(B16)<=0&&type.size().compareTo(EIGHT)>0;
        if(evenPair&&a.gp%2!=0)a.gp++;
        if(a.gp>=8||evenPair&&a.gp+2>8){if(!named)a.rvVarStack=true;a.gp=8;return a.stackArg(arg,c,false,!named);}
        List<Piece> pieces=new ArrayList<>();
        for(Chunk chunk:c.chunks()){
            if(a.gp<8)pieces.add(reg(arg,chunk,Bank.GP,"a"+a.gp++,ZERO));
            else {
                BigInteger bytes=chunk.bitWidth().add(number(7)).divide(EIGHT);BigInteger alignment=type.alignment().max(EIGHT).min(B16);
                Stack location=a.reserve(bytes,alignment,alignUp(bytes,EIGHT));pieces.add(piece(arg,chunk.byteOffset(),chunk.bitWidth(),AbiClass.MEMORY,location,chunk.extension()));if(!named)a.rvVarStack=true;
            }
        }
        return new Placement(arg,c,pieces,c.indirect());
    }
}
