package aic;

import aic.R8AbiLayout.Conversion;
import aic.R8AbiLayout.ConversionStep;
import aic.R8AbiLayout.Mapping;
import aic.R8AbiLayout.NativeType;
import aic.R8EvidenceStore.ContentRef;
import aic.R8LegalIR.PathStep;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Native image to exact active typed tail values, before the existing typed-pack/private-frame construction. */
final class R8NativeCursorDecode {
    private R8NativeCursorDecode(){}
    record UnionChoice(Reg ordinal,ContentRef caseContract,Reg observation){}
    record BridgeValue(ValueShape actual,ContentRef conversionContract,Reg observation){}
    static final class Decoded {
        private final FunctionEntry entry;private final R8NativeCursorEntry.Saved saved;private final List<Slot> slots;private boolean packed;
        private Decoded(FunctionEntry entry,R8NativeCursorEntry.Saved saved,List<Slot> slots){this.entry=entry;this.saved=saved;this.slots=List.copyOf(slots);}
        FunctionEntry entry(){return entry;}R8NativeCursorEntry.Saved saved(){return saved;}List<Slot> slots(){return slots;}
        void claimPack(){if(packed)throw invalid("Native cursor typed pack already staged");packed=true;}
    }
    interface BoundaryAuthority {
        /** The admitted external union discriminator protocol supplies actual member identity, even where native bytes alone do not. */
        UnionChoice unionChoice(R8WordBuilder b,R8NativeCursorEntry.Image image,R8AbiLayout.Plan plan,Type union,List<PathStep> path,ContentRef contract,Label denied,Label unknown);
        /** Physical pointer, buffer, callback and handle translations must use their selected native conversion authority. */
        BridgeValue bridge(R8WordBuilder b,R8NativeCursorEntry.Image image,R8AbiLayout.Plan plan,ConversionStep step,List<PathStep> path,long nativeBitOffset,long nativeBitWidth,Label unknown);
    }
    private record Group(Type type,List<PathStep> path,List<Integer> indices){Group{path=List.copyOf(path);indices=List.copyOf(indices);}}
    private record GroupKey(Type type,List<PathStep> path){GroupKey{path=List.copyOf(path);}}
    private record Projection(ConversionStep step,long logicalOffset,long nativeBitOffset){}
    private static AicException invalid(String detail){return new AicException("E_ABI_MISMATCH",detail);}
    private static long exact(BigInteger n){try{return n.longValueExact();}catch(ArithmeticException e){throw new AicException("E_RESOURCE_LIMIT","Native cursor conversion extent exceeds exact machine bound");}}
    private static String token(PathStep step){return switch(step.kind()){
        case "ARRAY","VECTOR"->step.index();case "VARIANT_TAG"->"tag";case "RECORD_FIELD","TUPLE_POSITION","UNION_MEMBER","VARIANT_PAYLOAD"->step.id();default->throw invalid("Native conversion logical path is not a leaf/member");
    };}
    private static Type descend(Graph graph,Type parent,PathStep step){return switch(step.kind()){
        case "ARRAY","VECTOR"->graph.type(parent.elementTypeId());case "VARIANT_TAG"->graph.type(parent.field("tag_type"));
        case "RECORD_FIELD","TUPLE_POSITION","UNION_MEMBER","VARIANT_PAYLOAD"->graph.type(parent.components().stream().filter(c->c.id().equals(step.id())).findFirst().orElseThrow(()->invalid("Exact native conversion logical member absent")).typeId());
        default->throw invalid("Unexpected native conversion owner path");
    };}
    private static Type owner(Graph graph,Type root,List<PathStep> path){Type type=root;for(PathStep step:path)type=descend(graph,type,step);return type;}
    private static Mapping mapping(R8AbiLayout.Plan plan,List<PathStep> path){
        Mapping result=plan.binding().mapping();for(PathStep step:path){String key=token(step);Mapping child=null;for(var field:result.children())if(field.logicalId().equals(key)||(step.kind().equals("ARRAY")||step.kind().equals("VECTOR"))&&field.logicalId().equals("$element")){
            if(child!=null)throw invalid("Ambiguous exact native conversion field");child=field.mapped();
        }if(child==null)throw invalid("Exact native conversion field mapping absent");result=child;}return result;
    }
    private static Projection projection(R8AbiLayout.Plan plan,Group group){
        Projection result=null;
        for(ConversionStep step:plan.steps()){
            if(!step.logicalTypeId().equals(group.type().id())||step.logicalPath().size()!=group.path().size())continue;
            BigInteger logical=step.logicalOffset(),nativeBits=step.nativeBitOffset();int repeat=0;boolean match=true;
            for(int i=0;i<group.path().size();i++){
                PathStep actual=group.path().get(i);String element=step.logicalPath().get(i);
                if(element.equals("$element")&&List.of("ARRAY","VECTOR").contains(actual.kind())){
                    if(repeat>=step.repeats().size()){match=false;break;}
                    var counted=step.repeats().get(repeat++);BigInteger index=new BigInteger(actual.index());if(index.signum()<0||index.compareTo(counted.count())>=0){match=false;break;}
                    logical=logical.add(counted.logicalStride().multiply(index));nativeBits=nativeBits.add(counted.nativeStride().multiply(index).multiply(BigInteger.valueOf(8)));
                }else if(!element.equals(token(actual))){match=false;break;}
            }
            if(match&&repeat==step.repeats().size()){
                if(result!=null)throw invalid("Multiple native conversions for one exact active logical path");result=new Projection(step,exact(logical),exact(nativeBits));
            }
        }
        if(result==null)throw invalid("Missing exact native conversion for typed logical leaf");return result;
    }
    private static NativeType nativeLeaf(R8AbiLayout.Plan plan,ConversionStep step){
        NativeType selected=plan.nativeType();for(String key:step.nativePath()){
            if(selected.kind()==R8AbiLayout.Kind.ARRAY||selected.kind()==R8AbiLayout.Kind.VECTOR){if(!key.equals("$element")){BigInteger index=new BigInteger(key);if(index.signum()<0||index.compareTo(selected.count())>=0)throw invalid("Exact native array member index differs");}selected=selected.element();}
            else{selected=selected.members().stream().filter(member->member.id().equals(key)).findFirst().orElseThrow(()->invalid("Exact native member absent")).type();}
        }return selected;
    }
    private static List<Group> groups(Slot slot){
        Map<GroupKey,List<Integer>> positions=new LinkedHashMap<>();for(int i=0;i<slot.pieces().size();i++){var piece=slot.pieces().get(i);positions.computeIfAbsent(new GroupKey(piece.type(),piece.path()),key->new ArrayList<>()).add(i);}
        return positions.entrySet().stream().map(entry->new Group(entry.getKey().type(),entry.getKey().path(),entry.getValue())).toList();
    }
    private static boolean selector(Group group,String kind){return !group.path().isEmpty()&&group.path().get(group.path().size()-1).kind().equals(kind);}
    private static Reg active(R8WordBuilder b,Graph graph,Slot slot,Group group,Label unknown){
        List<PathStep> path=group.path();if(selector(group,"UNION_ACTIVE_IDENTITY")||selector(group,"VARIANT_TAG"))path=path.subList(0,path.size()-1);
        return R8NativeSharedBoundary.activePath(b,graph,slot,path,owner(graph,slot.type(),path));
    }
    private static void variantTag(R8WordBuilder b,Graph graph,Slot slot,Group group,Label denied){
        Type variant=owner(graph,slot.type(),group.path().subList(0,group.path().size()-1));if(variant.kind()!=TypeKind.VARIANT)throw invalid("Native conversion variant selector owner differs");
        int width=group.type().width();if(group.indices().size()!=(width+63)/64)throw invalid("Native conversion variant tag width differs");Reg allowed=b.literal(0);
        for(var alt:variant.components()){
            BigInteger bits=alt.tag().and(BigInteger.ONE.shiftLeft(width).subtract(BigInteger.ONE));Reg match=b.literal(1);
            for(int i=0;i<group.indices().size();i++)match=and(b,match,eq(b,slot.registers().get(group.indices().get(i)),b.literal(bits.shiftRight(i*64).and(R8NativeNumerics.MASK64))));
            b.move(allowed,binary(b,"OR",allowed,match));
        }nonzero(b,allowed,denied);
    }
    /** Copy exact bit chunks without reading past the declared native field. Integer range checks precede destination publication. */
    private static void primitive(R8WordBuilder b,R8NativeCursorEntry.Image image,R8AbiLayout.Plan plan,Slot slot,Group group,Projection projection,Label denied){
        ConversionStep step=projection.step();Type type=group.type();long offset=projection.nativeBitOffset(),width=exact(step.nativeBitWidth());int targetWidth=type.kind()==TypeKind.BOOL?8:type.width();
        if(width<=0||width>128||targetWidth<=0||targetWidth>128||Math.addExact(offset,width)>Math.multiplyExact(image.bytes(),8))throw invalid("Native scalar bit conversion extent differs");
        NativeType raw=nativeLeaf(plan,step);Reg sign=b.literal(0);
        switch(step.conversion()){
            case EXACT_BITS,FLOAT_BITS->{if(width!=targetWidth)throw invalid("Exact native bit width differs from logical scalar");}
            case BOOL_01->{if(type.kind()!=TypeKind.BOOL)throw invalid("Native bool conversion target differs");paddingBits(b,image.base(),offset,1,width,b.literal(0),denied);}
            case CHECKED_INTEGER->{
                if(type.kind()!=TypeKind.INT||raw.kind()!=R8AbiLayout.Kind.INTEGER)throw invalid("Exact checked integer representations required");
                if(raw.signed())sign=R8NativeCursorEntry.bit(b,image.base(),Math.addExact(offset,width-1));
                if(!type.signed())constant(b,sign,0,denied);int retained=targetWidth-(type.signed()?1:0);
                paddingBits(b,image.base(),offset,retained,width,sign,denied);
            }
            default->throw invalid("Unadmitted native primitive conversion");
        }
        int logicalBits=0;for(int index:group.indices()){
            var piece=slot.pieces().get(index);Reg word=b.fresh();b.literal(word,0);
            if(piece.byteOffset()!=Math.addExact(projection.logicalOffset(),logicalBits/8)||piece.bitWidth()!=Math.min(targetWidth-logicalBits,64))throw invalid("Exact logical scalar piece geometry differs from ABI conversion");
            int copied=(int)Math.min(piece.bitWidth(),Math.max(0,width-logicalBits));
            if(copied!=0)b.move(word,R8NativeCursorEntry.bits(b,image.base(),Math.addExact(offset,logicalBits),copied));
            if(copied<piece.bitWidth()){
                BigInteger extendMask=BigInteger.ONE.shiftLeft(piece.bitWidth()).subtract(BigInteger.ONE).xor(BigInteger.ONE.shiftLeft(copied).subtract(BigInteger.ONE));
                b.move(word,binary(b,"OR",word,binary(b,"MULLO",sign,b.literal(extendMask))));
            }b.move(slot.registers().get(index),word);logicalBits+=piece.bitWidth();
        }if(logicalBits!=targetWidth)throw invalid("Incomplete logical native scalar conversion");
    }
    private static void paddingBits(R8WordBuilder b,Reg base,long offset,long first,long width,Reg sign,Label denied){
        for(long i=first;i<width;){int count=(int)Math.min(64,width-i);BigInteger mask=BigInteger.ONE.shiftLeft(count).subtract(BigInteger.ONE);Reg actual=R8NativeCursorEntry.bits(b,base,Math.addExact(offset,i),count);
            equal(b,actual,binary(b,"MULLO",sign,b.literal(mask)),denied);i+=count;}
    }
    private static void copyBridge(R8WordBuilder b,Slot slot,Group group,Projection projection,BridgeValue actual,Label unknown){
        if(!Objects.equals(projection.step().contract(),actual.conversionContract())||actual.actual().type()!=group.type()||actual.actual().pieces().size()!=group.indices().size())throw invalid("Exact native semantic bridge carrier differs");
        nonzero(b,actual.observation(),unknown);
        for(int i=0;i<group.indices().size();i++){
            int index=group.indices().get(i);var piece=slot.pieces().get(index);var supplied=actual.actual().pieces().get(i);
            long relative=Math.multiplyExact(Math.subtractExact(piece.byteOffset(),projection.logicalOffset()),8);
            if(supplied.bitOffset()!=relative||supplied.bitWidth()!=piece.bitWidth()||!supplied.path().isEmpty())throw invalid("Exact native semantic leaf word geometry differs");
            b.move(slot.registers().get(index),supplied.register());
        }
    }
    /** Construct fresh staged typed tail slots. Semantic bridge operations begin only after complete scalar/case validation. */
    static Decoded decode(R8WordBuilder b,Environment env,FunctionEntry entry,R8NativeCursorEntry.Saved saved,List<R8NativeCursorEntry.Image> images,List<R8AbiLayout.Plan> bindings,BoundaryAuthority authority,Label denied,Label unknown){
        if(images.size()!=bindings.size()||images.size()!=saved.plan().tail().size()||entry.graph()!=env.graph()||env.graph()!=saved.plan().graph()||entry.function().signature()!=saved.plan().signature())throw invalid("Actual native cursor entry/image/conversion population differs");List<Slot> slots=new ArrayList<>();
        saved.claimImages(images);
        for(int i=0;i<images.size();i++){
            var image=images.get(i);var plan=bindings.get(i);var argument=image.argument().placement().argument();
            if(image.saved()!=saved||image.argument()!=saved.plan().tail().get(i)||image.argument().ordinal()!=i||plan.graph()!=env.graph()||!argument.typeId().equals(plan.logicalType().id())||!argument.nativeLayoutRef().equals(plan.evidence())||image.bytes()!=exact(plan.nativeType().size()))throw invalid("Exact admitted cursor argument conversion evidence differs");
            var logical=new R8LegalIR.LogicalId(entry.function().id(),"NATIVE_CURSOR_VARIADIC",saved.plan().id()+"/"+i);
            var pieces=entry.transportPieces(logical,plan.logicalType());List<Reg> regs=new ArrayList<>();for(int j=0;j<pieces.size();j++)regs.add(b.literal(0));Slot slot=new Slot(logical,plan.logicalType(),pieces,regs);slots.add(slot);
            for(Group group:groups(slot)){
                if(selector(group,"UNION_ACTIVE_IDENTITY")){
                    if(group.indices().size()!=1||authority==null)throw invalid("Actual union member admission required for native conversion");
                    Label inactive=b.label("native-cursor-union-inactive");b.branchZero(active(b,env.graph(),slot,group,denied),inactive);
                    List<PathStep> path=group.path().subList(0,group.path().size()-1);Mapping mapping=mapping(plan,path);if(mapping.conversion()!=Conversion.UNION||mapping.boundaryContract()==null)throw invalid("Exact native union case contract unavailable");
                    UnionChoice choice=Objects.requireNonNull(authority.unionChoice(b,image,plan,group.type(),path,mapping.boundaryContract(),denied,unknown));if(!mapping.boundaryContract().equals(choice.caseContract()))throw invalid("Actual union case observation belongs to another conversion");
                    nonzero(b,choice.observation(),unknown);nonzero(b,choice.ordinal(),denied);atMost(b,choice.ordinal(),b.literal(group.type().components().size()),denied);b.move(slot.registers().get(group.indices().get(0)),choice.ordinal());b.mark(inactive);continue;
                }
                Projection projection=projection(plan,group);if(projection.step().semanticOnly())continue;Label inactive=b.label("native-cursor-primitive-inactive");b.branchZero(active(b,env.graph(),slot,group,denied),inactive);
                primitive(b,image,plan,slot,group,projection,denied);if(selector(group,"VARIANT_TAG"))variantTag(b,env.graph(),slot,group,denied);b.mark(inactive);
            }
        }
        // Actual region/handle/callable conversions retain their own admitted scope, lifetime and observation evidence.
        for(int i=0;i<slots.size();i++){
            Slot slot=slots.get(i);var image=images.get(i);var plan=bindings.get(i);
            for(Group group:groups(slot)){
                if(selector(group,"UNION_ACTIVE_IDENTITY"))continue;Projection projection=projection(plan,group);if(!projection.step().semanticOnly())continue;
                Label inactive=b.label("native-cursor-bridge-inactive");b.branchZero(active(b,env.graph(),slot,group,unknown),inactive);
                if(authority==null||projection.step().contract()==null)throw invalid("Actual native semantic bridge unavailable");long bits=exact(projection.step().nativeBitWidth());
                if(Math.addExact(projection.nativeBitOffset(),bits)>Math.multiplyExact(image.bytes(),8))throw invalid("Native semantic bridge outside exact admitted image");
                BridgeValue value=Objects.requireNonNull(authority.bridge(b,image,plan,projection.step(),group.path(),projection.nativeBitOffset(),bits,unknown));copyBridge(b,slot,group,projection,value,unknown);b.mark(inactive);
            }
            R8NativeValueLowering.copy(b,slot.registers(),R8NativeValueLowering.snapshotActive(b,env.graph(),slot,unknown));
        }return new Decoded(entry,saved,slots);
    }
}
