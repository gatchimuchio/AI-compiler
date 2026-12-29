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
    static final class PreparedTail {
        private final FunctionEntry entry;private final R8NativeCursorEntry.Saved saved;private final List<R8NativeCursorEntry.Image> images;private final List<R8AbiLayout.Plan> bindings;private final List<Slot> slots;private boolean finished;
        private PreparedTail(FunctionEntry entry,R8NativeCursorEntry.Saved saved,List<R8NativeCursorEntry.Image> images,List<R8AbiLayout.Plan> bindings,List<Slot> slots){this.entry=entry;this.saved=saved;this.images=List.copyOf(images);this.bindings=List.copyOf(bindings);this.slots=List.copyOf(slots);}
    }
    static final class PreparedFixed {
        private final FunctionEntry entry;private final R8NativeAbiTransfer.Arguments incoming;private final List<R8AbiLayout.Plan> bindings;private final List<Slot> slots;private final boolean complete;private boolean finished;
        private PreparedFixed(FunctionEntry entry,R8NativeAbiTransfer.Arguments incoming,List<R8AbiLayout.Plan> bindings,List<Slot> slots,boolean complete){this.entry=entry;this.incoming=incoming;this.bindings=List.copyOf(bindings);this.slots=List.copyOf(slots);this.complete=complete;}
    }
    interface BoundaryAuthority {
        /** The admitted external union discriminator protocol supplies actual member identity, even where native bytes alone do not. */
        UnionChoice unionChoice(R8WordBuilder b,R8NativeCursorEntry.Image image,R8AbiLayout.Plan plan,Type union,List<PathStep> path,ContentRef contract,Label denied,Label unknown);
        /** Physical pointer, buffer, callback and handle translations must use their selected native conversion authority. */
        BridgeValue bridge(R8WordBuilder b,R8NativeCursorEntry.Image image,R8AbiLayout.Plan plan,ConversionStep step,List<PathStep> path,long nativeBitOffset,long nativeBitWidth,Label unknown);
    }
    record NativeBridge(Reg base,long bytes,long bitOffset,String space,ContentRef contract,Reg observation){
        NativeBridge{Objects.requireNonNull(base);Objects.requireNonNull(contract);Objects.requireNonNull(observation);if(bytes<0||bitOffset<0||!List.of("STACK","HEAP","REGISTERED_EXTERN").contains(space))throw invalid("Actual native output bridge extent or address space differs");}
    }
    interface FixedBoundaryAuthority {
        UnionChoice unionChoice(R8WordBuilder b,R8NativeAbiTransfer.Image image,R8AbiLayout.Plan plan,Type union,List<PathStep> path,ContentRef contract,Label denied,Label unknown);
        BridgeValue decodeBridge(R8WordBuilder b,R8NativeAbiTransfer.Image image,R8AbiLayout.Plan plan,ConversionStep step,List<PathStep> path,long nativeBitOffset,long nativeBitWidth,Label unknown);
        UnionChoice encodeUnion(R8WordBuilder b,R8AbiLayout.Plan plan,Type union,List<PathStep> path,Reg selected,ContentRef contract,Label denied,Label unknown);
        NativeBridge encodeBridge(R8WordBuilder b,R8AbiLayout.Plan plan,ConversionStep step,List<PathStep> path,ValueShape value,Label denied,Label unknown);
    }
    @FunctionalInterface private interface ReadUnion {UnionChoice select(Type type,List<PathStep> path,ContentRef contract);}
    @FunctionalInterface private interface ReadBridge {BridgeValue select(ConversionStep step,List<PathStep> path,long offset,long width);}
    private record ReadImage(Reg base,long bytes,ReadUnion union,ReadBridge bridge){}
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
    private static void primitive(R8WordBuilder b,ReadImage image,R8AbiLayout.Plan plan,Slot slot,Group group,Projection projection,Label denied){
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
    private static void readPrimitiveGroups(R8WordBuilder b,Graph graph,ReadImage image,R8AbiLayout.Plan plan,Slot slot,Label denied,Label unknown){
        for(Group group:groups(slot)){
            if(selector(group,"UNION_ACTIVE_IDENTITY")){
                if(group.indices().size()!=1||image.union()==null)throw invalid("Actual union member admission required for native conversion");
                Label inactive=b.label("native-image-union-inactive");b.branchZero(active(b,graph,slot,group,denied),inactive);
                List<PathStep> path=group.path().subList(0,group.path().size()-1);Mapping mapped=mapping(plan,path);if(mapped.conversion()!=Conversion.UNION||mapped.boundaryContract()==null)throw invalid("Exact native union case contract unavailable");
                UnionChoice choice=Objects.requireNonNull(image.union().select(group.type(),path,mapped.boundaryContract()));if(!mapped.boundaryContract().equals(choice.caseContract()))throw invalid("Actual union case observation belongs to another conversion");
                nonzero(b,choice.observation(),unknown);nonzero(b,choice.ordinal(),denied);atMost(b,choice.ordinal(),b.literal(group.type().components().size()),denied);b.move(slot.registers().get(group.indices().get(0)),choice.ordinal());b.mark(inactive);continue;
            }
            Projection projection=projection(plan,group);if(projection.step().semanticOnly())continue;Label inactive=b.label("native-image-primitive-inactive");b.branchZero(active(b,graph,slot,group,denied),inactive);
            primitive(b,image,plan,slot,group,projection,denied);if(selector(group,"VARIANT_TAG"))variantTag(b,graph,slot,group,denied);b.mark(inactive);
        }
    }
    private static void readSemanticGroups(R8WordBuilder b,Graph graph,ReadImage image,R8AbiLayout.Plan plan,Slot slot,Label unknown){
        for(Group group:groups(slot)){
            if(selector(group,"UNION_ACTIVE_IDENTITY"))continue;Projection projection=projection(plan,group);if(!projection.step().semanticOnly())continue;
            Label inactive=b.label("native-image-bridge-inactive");b.branchZero(active(b,graph,slot,group,unknown),inactive);
            if(image.bridge()==null||projection.step().contract()==null)throw invalid("Actual native semantic bridge unavailable");long bits=exact(projection.step().nativeBitWidth());
            if(Math.addExact(projection.nativeBitOffset(),bits)>Math.multiplyExact(image.bytes(),8))throw invalid("Native semantic bridge outside exact admitted image");
            BridgeValue value=Objects.requireNonNull(image.bridge().select(projection.step(),group.path(),projection.nativeBitOffset(),bits));copyBridge(b,slot,group,projection,value,unknown);b.mark(inactive);
        }
        R8NativeValueLowering.copy(b,slot.registers(),R8NativeValueLowering.snapshotActive(b,graph,slot,unknown));
    }
    private static ReadImage cursorImage(R8WordBuilder b,R8NativeCursorEntry.Image image,R8AbiLayout.Plan plan,BoundaryAuthority authority,Label denied,Label unknown){
        return new ReadImage(image.base(),image.bytes(),authority==null?null:(type,path,contract)->authority.unionChoice(b,image,plan,type,path,contract,denied,unknown),
                authority==null?null:(step,path,offset,width)->authority.bridge(b,image,plan,step,path,offset,width,unknown));
    }
    /** Construct fresh staged typed tail slots. Semantic bridge operations begin only after complete scalar/case validation. */
    static Decoded decode(R8WordBuilder b,Environment env,FunctionEntry entry,R8NativeCursorEntry.Saved saved,List<R8NativeCursorEntry.Image> images,List<R8AbiLayout.Plan> bindings,BoundaryAuthority authority,Label denied,Label unknown){
        return finishCursor(b,prepareCursor(b,env,entry,saved,images,bindings,authority,denied,unknown),authority,denied,unknown);
    }
    static PreparedTail prepareCursor(R8WordBuilder b,Environment env,FunctionEntry entry,R8NativeCursorEntry.Saved saved,List<R8NativeCursorEntry.Image> images,List<R8AbiLayout.Plan> bindings,BoundaryAuthority authority,Label denied,Label unknown){
        if(images.size()!=bindings.size()||images.size()!=saved.plan().tail().size()||entry.graph()!=env.graph()||env.graph()!=saved.plan().graph()||entry.function().signature()!=saved.plan().signature())throw invalid("Actual native cursor entry/image/conversion population differs");List<Slot> slots=new ArrayList<>();
        saved.claimImages(images);
        for(int i=0;i<images.size();i++){
            var image=images.get(i);var plan=bindings.get(i);var argument=image.argument().placement().argument();
            if(image.saved()!=saved||image.argument()!=saved.plan().tail().get(i)||image.argument().ordinal()!=i||plan.graph()!=env.graph()||!argument.typeId().equals(plan.logicalType().id())||!argument.nativeLayoutRef().equals(plan.evidence())||image.bytes()!=exact(plan.nativeType().size()))throw invalid("Exact admitted cursor argument conversion evidence differs");
            var logical=new R8LegalIR.LogicalId(entry.function().id(),"NATIVE_CURSOR_VARIADIC",saved.plan().id()+"/"+i);
            var pieces=entry.transportPieces(logical,plan.logicalType());List<Reg> regs=new ArrayList<>();for(int j=0;j<pieces.size();j++)regs.add(b.literal(0));Slot slot=new Slot(logical,plan.logicalType(),pieces,regs);slots.add(slot);
            readPrimitiveGroups(b,env.graph(),cursorImage(b,image,plan,authority,denied,unknown),plan,slot,denied,unknown);
        }
        return new PreparedTail(entry,saved,images,bindings,slots);
    }
    static Decoded finishCursor(R8WordBuilder b,PreparedTail prepared,BoundaryAuthority authority,Label denied,Label unknown){
        if(prepared.finished)throw invalid("Actual native cursor semantic conversion already performed");prepared.finished=true;
        // Actual region/handle/callable conversions retain their own admitted scope, lifetime and observation evidence.
        for(int i=0;i<prepared.slots.size();i++){
            Slot slot=prepared.slots.get(i);var image=prepared.images.get(i);var plan=prepared.bindings.get(i);
            readSemanticGroups(b,prepared.entry.graph(),cursorImage(b,image,plan,authority,denied,unknown),plan,slot,unknown);
        }return new Decoded(prepared.entry,prepared.saved,prepared.slots);
    }
    private static ReadImage fixedImage(R8WordBuilder b,R8NativeAbiTransfer.Image image,R8AbiLayout.Plan plan,FixedBoundaryAuthority authority,Label denied,Label unknown){
        return new ReadImage(image.bytes(),image.extent(),authority==null?null:(type,path,contract)->authority.unionChoice(b,image,plan,type,path,contract,denied,unknown),
                authority==null?null:(step,path,offset,width)->authority.decodeBridge(b,image,plan,step,path,offset,width,unknown));
    }
    /** Decode fixed native argument images directly into the actual private FunctionEntry parameter slot population. */
    static List<Slot> decodeFixed(R8WordBuilder b,FunctionEntry entry,R8NativeAbiTransfer.Arguments incoming,List<R8AbiLayout.Plan> bindings,FixedBoundaryAuthority authority,Label denied,Label unknown){
        if(incoming.plan().variadic())throw invalid("Native variadic arguments require the selected cursor adapter");return finishFixed(b,preparePrefix(b,entry,incoming,bindings,authority,true,denied,unknown),authority,denied,unknown);
    }
    static PreparedFixed prepareCursorPrefix(R8WordBuilder b,FunctionEntry entry,R8AbiVariadic.CursorPlan cursor,R8NativeAbiTransfer.Arguments incoming,List<R8AbiLayout.Plan> bindings,FixedBoundaryAuthority authority,Label denied,Label unknown){
        if(incoming.plan()!=cursor.caller()||entry.function().signature()!=cursor.signature()||incoming.images().size()!=cursor.fixedCount())throw invalid("Actual cursor fixed-prefix classifier or entry differs");
        return preparePrefix(b,entry,incoming,bindings,authority,false,denied,unknown);
    }
    private static PreparedFixed preparePrefix(R8WordBuilder b,FunctionEntry entry,R8NativeAbiTransfer.Arguments incoming,List<R8AbiLayout.Plan> bindings,FixedBoundaryAuthority authority,boolean complete,Label denied,Label unknown){
        var images=incoming.images();var parameters=entry.function().signature().parameters();Graph graph=entry.graph();
        if(images.size()!=bindings.size()||images.size()!=parameters.size()||images.size()>entry.args().slots().size()||complete&&images.size()!=entry.args().slots().size())throw invalid("Actual fixed native/private argument population differs");
        List<Slot> slots=new ArrayList<>();for(var shape:entry.args().slots().subList(0,images.size())){var pieces=shape.pieces().stream().map(piece->piece.piece()).toList();List<Reg> registers=new ArrayList<>();for(var ignored:pieces)registers.add(b.literal(0));slots.add(new Slot(shape.logical(),shape.type(),pieces,registers));}
        for(int i=0;i<images.size();i++){
            var image=images.get(i);var layout=bindings.get(i);Slot actual=slots.get(i);var parameter=parameters.get(i);
            if(layout.graph()!=graph||layout.logicalType()!=actual.type()||parameter.type()!=actual.type()||!parameter.id().equals(image.paramId())||!image.typeId().equals(actual.type().id())||!image.layout().equals(layout.evidence())||image.extent()!=exact(layout.nativeType().size()))throw invalid("Actual fixed native parameter conversion evidence differs");
            readPrimitiveGroups(b,graph,fixedImage(b,image,layout,authority,denied,unknown),layout,actual,denied,unknown);
        }
        return new PreparedFixed(entry,incoming,bindings,slots,complete);
    }
    static List<Slot> finishFixed(R8WordBuilder b,PreparedFixed prepared,FixedBoundaryAuthority authority,Label denied,Label unknown){
        if(prepared.finished)throw invalid("Actual native fixed-prefix semantic conversion already performed");prepared.finished=true;Graph graph=prepared.entry.graph();
        for(int i=0;i<prepared.slots.size();i++){var plan=prepared.bindings.get(i);readSemanticGroups(b,graph,fixedImage(b,prepared.incoming.images().get(i),plan,authority,denied,unknown),plan,prepared.slots.get(i),unknown);}
        if(prepared.complete)R8NativeValueFrame.validateRegisters(b,graph,prepared.entry.args(),prepared.slots,unknown);return prepared.slots;
    }
    private static void scalarGeometry(R8WordBuilder b,Slot slot,Group group,Projection projection,int logicalWidth,Label denied){
        int position=0;for(int index:group.indices()){
            var piece=slot.pieces().get(index);int width=Math.min(logicalWidth-position,64);
            if(width<=0||piece.byteOffset()!=Math.addExact(projection.logicalOffset(),position/8)||piece.bitWidth()!=width)throw invalid("Actual output scalar piece geometry differs");
            if(width<64){Reg word=slot.registers().get(index);equal(b,word,and(b,word,b.literal(BigInteger.ONE.shiftLeft(width).subtract(BigInteger.ONE))),denied);}position+=width;
        }if(position!=logicalWidth)throw invalid("Incomplete actual output scalar word population");
    }
    private static Reg logicalBit(R8WordBuilder b,Slot slot,Group group,int bit){
        int piece=bit/64,offset=bit%64;if(bit<0||piece>=group.indices().size())throw invalid("Logical output bit outside exact selected word population");
        Reg word=slot.registers().get(group.indices().get(piece));return and(b,binary(b,"LSHR",word,b.literal(offset)),b.literal(1));
    }
    private static void encodePrimitive(R8WordBuilder b,Reg image,long bytes,R8AbiLayout.Plan plan,Slot slot,Group group,Projection projection,Label denied){
        ConversionStep step=projection.step();Type type=group.type();int logicalWidth=type.kind()==TypeKind.BOOL?8:type.width();long width=exact(step.nativeBitWidth()),offset=projection.nativeBitOffset();
        if(width<=0||width>128||logicalWidth<=0||logicalWidth>128||offset<0||Math.addExact(offset,width)>Math.multiplyExact(bytes,8))throw invalid("Native output scalar bit extent differs");
        scalarGeometry(b,slot,group,projection,logicalWidth,denied);Reg sign=b.literal(0);NativeType raw=nativeLeaf(plan,step);
        switch(step.conversion()){
            case EXACT_BITS,FLOAT_BITS->{if(width!=logicalWidth)throw invalid("Exact output bit width differs from logical scalar");}
            case BOOL_01->{if(type.kind()!=TypeKind.BOOL||group.indices().size()!=1)throw invalid("Native output bool conversion target differs");atMost(b,slot.registers().get(group.indices().get(0)),b.literal(1),denied);}
            case CHECKED_INTEGER->{
                if(type.kind()!=TypeKind.INT||raw.kind()!=R8AbiLayout.Kind.INTEGER)throw invalid("Exact checked output integer representations required");
                if(type.signed())sign=logicalBit(b,slot,group,logicalWidth-1);if(!raw.signed())constant(b,sign,0,denied);
                int retained=Math.toIntExact(width)-(raw.signed()?1:0);
                for(int bit=retained;bit<logicalWidth;bit++)equal(b,logicalBit(b,slot,group,bit),sign,denied);
            }
            default->throw invalid("Unadmitted primitive native output conversion");
        }
        for(int bit=0;bit<width;bit++){
            Reg value=bit<logicalWidth?logicalBit(b,slot,group,bit):sign;
            R8NativeAbiTransfer.writeBit(b,image,Math.addExact(offset,bit),value);
        }
    }
    private static ValueShape leaf(Slot slot,Group group,Projection projection){
        List<R8NativeManagedLowering.Piece> words=new ArrayList<>();for(int index:group.indices()){
            var piece=slot.pieces().get(index);long bitOffset=Math.multiplyExact(Math.subtractExact(piece.byteOffset(),projection.logicalOffset()),8);if(bitOffset<0)throw invalid("Native output bridge logical leaf escapes its carrier");
            words.add(new R8NativeManagedLowering.Piece(slot.registers().get(index),bitOffset,piece.bitWidth(),List.of()));
        }return new ValueShape(group.type(),words);
    }
    /** Encode an actual typed boundary result. Padding is zero; only active logical values and admitted semantic bridges contribute bits. */
    static R8NativeAbiTransfer.Image encodeFixed(R8WordBuilder b,FunctionEntry entry,String parameterId,R8AbiLayout.Plan plan,Slot supplied,FixedBoundaryAuthority authority,Label denied,Label unknown){
        if(plan==null){if(supplied!=null)throw invalid("Void native result carries unexpected logical payload");return null;}
        Graph graph=entry.graph();if(supplied==null||plan.graph()!=graph||plan.logicalType()!=supplied.type())throw invalid("Actual native result logical type or conversion plan differs");
        Slot shaped=R8NativeValueFrame.rebind(supplied,supplied.id(),supplied.type(),entry.transportPieces(supplied.id(),supplied.type()));
        Slot slot=new Slot(shaped.id(),shaped.type(),shaped.pieces(),R8NativeValueLowering.snapshotActive(b,graph,shaped,denied));
        long size=exact(plan.nativeType().size()),alignment=exact(plan.nativeType().alignment());Reg image=size==0?b.literal(0):R8NativeCallFrames.alignedScratch(b,size,alignment,denied);
        if(size!=0)R8NativeAbiTransfer.zero(b,image,size);
        for(Group group:groups(slot)){
            Label inactive=b.label("native-result-inactive");b.branchZero(active(b,graph,slot,group,denied),inactive);
            if(selector(group,"UNION_ACTIVE_IDENTITY")){
                if(group.indices().size()!=1||authority==null)throw invalid("Actual native result union discriminator authority unavailable");
                List<PathStep> path=group.path().subList(0,group.path().size()-1);Mapping mapping=mapping(plan,path);if(mapping.conversion()!=Conversion.UNION||mapping.boundaryContract()==null)throw invalid("Exact native result union case contract unavailable");
                Reg selected=slot.registers().get(group.indices().get(0));nonzero(b,selected,denied);atMost(b,selected,b.literal(group.type().components().size()),denied);
            }else{
                Projection projected=projection(plan,group);if(!projected.step().semanticOnly())encodePrimitive(b,image,size,plan,slot,group,projected,denied);
            }
            b.mark(inactive);
        }
        // Actual semantic bridges may perform external ownership/callback work. Complete primitive validation first.
        for(Group group:groups(slot)){
            if(selector(group,"UNION_ACTIVE_IDENTITY")){
                Label inactive=b.label("native-result-union-observation-inactive");b.branchZero(active(b,graph,slot,group,unknown),inactive);
                List<PathStep> path=group.path().subList(0,group.path().size()-1);Mapping mapping=mapping(plan,path);Reg selected=slot.registers().get(group.indices().get(0));
                UnionChoice actual=Objects.requireNonNull(authority.encodeUnion(b,plan,group.type(),path,selected,mapping.boundaryContract(),denied,unknown));
                if(!mapping.boundaryContract().equals(actual.caseContract()))throw invalid("Native output union observation belongs to another conversion");equal(b,actual.ordinal(),selected,unknown);nonzero(b,actual.observation(),unknown);b.mark(inactive);continue;
            }
            Projection projection=projection(plan,group);if(!projection.step().semanticOnly())continue;
            Label inactive=b.label("native-result-bridge-inactive");b.branchZero(active(b,graph,slot,group,unknown),inactive);
            if(authority==null||projection.step().contract()==null)throw invalid("Actual native result semantic bridge unavailable");long bits=exact(projection.step().nativeBitWidth());
            if(Math.addExact(projection.nativeBitOffset(),bits)>Math.multiplyExact(size,8))throw invalid("Native result semantic bridge escapes exact image");
            NativeBridge bridge=Objects.requireNonNull(authority.encodeBridge(b,plan,projection.step(),group.path(),leaf(slot,group,projection),denied,unknown));
            if(!projection.step().contract().equals(bridge.contract())||Math.addExact(bridge.bitOffset(),bits)>Math.multiplyExact(bridge.bytes(),8))throw invalid("Actual native semantic output bridge contract or extent differs");
            nonzero(b,bridge.observation(),unknown);if(bits!=0){pointer(b,bridge.base(),1,unknown);b.pointer(bridge.base(),bridge.space());R8NativeAbiTransfer.gather(b,bridge.base(),bridge.bitOffset(),image,projection.nativeBitOffset(),bits);}b.mark(inactive);
        }
        return new R8NativeAbiTransfer.Image(parameterId,slot.type().id(),plan.evidence(),image,size);
    }
}
