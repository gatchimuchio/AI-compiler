package aic;

import aic.R8LogicalLayout.Layout;
import aic.R8LogicalLayout.Layouts;
import aic.R8LogicalLayout.Slot;
import aic.R8LogicalValue.Value;
import aic.R8MemoryState.CellValue;
import aic.R8MemoryState.PathKind;
import aic.R8MemoryState.PathStep;
import aic.R8TypedCore.Component;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** D08 logical storage bytes and independently verified typed path sidecars. */
final class R8MemoryValues {
    private R8MemoryValues() {}
    private static final BigInteger ZERO=BigInteger.ZERO,ONE=BigInteger.ONE;
    record DescriptorData(BigInteger id,BigInteger length,BigInteger capacity) {
        DescriptorData {
            if(!R8LogicalValue.isU64(id)||!R8LogicalValue.isU64(length)||!R8LogicalValue.isU64(capacity))
                throw fault("Descriptor member outside u64");
        }
        static DescriptorData empty(){return new DescriptorData(ZERO,ZERO,ZERO);}
    }
    /** The same actual protected registry that owns region generations and immutable views. */
    interface DescriptorAuthority {
        DescriptorData describe(Value value);
        void verify(Value value,DescriptorData actual);
        Value resolve(Type type,DescriptorData actual);
    }
    /** Trusted pre-consumption reservation, inclusive of scratch and path metadata. */
    @FunctionalInterface interface Capacity {
        void admit(BigInteger physicalBytes,BigInteger logicalCells,BigInteger pathSteps);
    }
    record Image(byte[] bytes,List<CellValue> cells) {
        Image {bytes=bytes.clone();cells=List.copyOf(cells);}
        @Override public byte[] bytes(){return bytes.clone();}
    }
    private record Position(Type type,BigInteger offset,List<PathStep> path) {}
    private static final class Meter {
        final Capacity capacity;final BigInteger bytes;BigInteger nodes=ZERO,paths=ZERO;
        Meter(Capacity capacity,BigInteger bytes){this.capacity=Objects.requireNonNull(capacity);this.bytes=bytes;capacity.admit(bytes,ZERO,ZERO);}
        void next(Position position){
            BigInteger n=nodes.add(ONE),p=paths.add(BigInteger.valueOf(position.path().size()));
            capacity.admit(bytes,n,p);nodes=n;paths=p;
        }
    }
    static Image encode(Graph graph,Layouts layouts,Value value,DescriptorAuthority authority,Capacity capacity,R8SymbolJson.Checkpoint checkpoint){
        requireLayout(graph,layouts,value.type());Layout layout=storable(layouts,value.type());
        Meter meter=new Meter(capacity,layout.size());byte[] bytes=new byte[extent(layout.size())];List<CellValue> cells=new ArrayList<>();
        ArrayDeque<EncodeFrame> stack=new ArrayDeque<>();stack.push(new EncodeFrame(new Position(value.type(),ZERO,List.of()),value));
        while(!stack.isEmpty()){
            checkpoint.check();EncodeFrame frame=stack.peek();Position p=frame.position;Value current=frame.value;Layout l=storable(layouts,p.type());
            if(!frame.started){
                R8LogicalValue.actual(graph,current.type());if(!p.type().equals(current.type()))throw fault("Typed storage component does not match exact TypeId");
                meter.next(p);cells.add(new CellValue(p.type(),p.path(),p.offset(),l.size(),current));frame.started=true;
                if(current instanceof R8LogicalValue.Numeric numeric){writeNumeric(bytes,p.offset(),l,numeric.value());stack.pop();continue;}
                if(current instanceof R8LogicalValue.RawPointer raw){write(bytes,p.offset(),8,raw.bits());stack.pop();continue;}
                if(descriptorKind(p.type())){writeDescriptor(bytes,p.offset(),p.type(),current,authority);stack.pop();continue;}
                if(current instanceof R8LogicalValue.Variant variant){writeTag(graph,bytes,p.offset(),l,variant.tag());}
            }
            if(hasChild(current,frame.index))meter.capacity.admit(meter.bytes,meter.nodes.add(ONE),meter.paths.add(BigInteger.valueOf(p.path().size()+1L)));
            Child child=encodeChild(graph,layouts,p,l,current,frame.index++);
            if(child==null){stack.pop();continue;}stack.push(new EncodeFrame(child.position(),child.value()));
        }
        return new Image(bytes,cells);
    }
    private static final class EncodeFrame {
        final Position position;final Value value;boolean started;int index;
        EncodeFrame(Position position,Value value){this.position=position;this.value=value;}
    }
    private record Child(Position position,Value value) {}
    private static boolean hasChild(Value value,int i){return value instanceof R8LogicalValue.Sequence seq?i<seq.values().size():value instanceof R8LogicalValue.Union?i==0:value instanceof R8LogicalValue.Variant variant&&i==0&&variant.payload()!=null;}
    private static Child encodeChild(Graph graph,Layouts layouts,Position p,Layout l,Value value,int i){
        if(value instanceof R8LogicalValue.Sequence seq){
            if(i>=seq.values().size())return null;
            Position child=component(graph,p,l,i);return new Child(child,seq.values().get(i));
        }
        if(value instanceof R8LogicalValue.Union union){
            if(i>0)return null;return new Child(member(graph,p,l,union.member()),union.payload());
        }
        if(value instanceof R8LogicalValue.Variant variant){
            if(i>0||variant.payload()==null)return null;return new Child(alternative(graph,p,l,variant.tag()),variant.payload());
        }
        throw fault("Value is not a defined storable logical representation: "+p.type().id());
    }
    /** Read only after actual extent, initialization and owner/lease guard admission.
     * Cells have offsets and paths relative to the guarded selected root. */
    static Value decode(Graph graph,Layouts layouts,Type type,byte[] exact,List<CellValue> actualCells,DescriptorAuthority authority,Capacity capacity,R8SymbolJson.Checkpoint checkpoint){
        requireLayout(graph,layouts,type);Layout l=storable(layouts,type);
        if(exact.length!=extent(l.size()))throw fault("Exact typed storage extent differs");
        Meter meter=new Meter(capacity,l.size());BigInteger observedPaths=ZERO;for(CellValue cell:actualCells){checkpoint.check();observedPaths=observedPaths.add(BigInteger.valueOf(cell.path().size()));}
        capacity.admit(l.size(),BigInteger.valueOf(actualCells.size()),observedPaths);Map<List<PathStep>,CellValue> sidecars=new HashMap<>();
        for(CellValue cell:actualCells){checkpoint.check();
            if(cell.relativeOffset().signum()<0||cell.length().signum()<0||cell.relativeOffset().add(cell.length()).compareTo(l.size())>0||sidecars.putIfAbsent(cell.path(),cell)!=null)
                throw fault("Invalid or duplicate actual typed cell witness");
        }
        return readValue(graph,layouts,new Position(type,ZERO,List.of()),exact,sidecars,authority,meter,checkpoint,false);
    }
    static Image encodePlain(Graph graph,Layouts layouts,Value value,Capacity capacity,R8SymbolJson.Checkpoint checkpoint){
        plain(value.type());return encode(graph,layouts,value,null,capacity,checkpoint);
    }
    static Value decodePlain(Graph graph,Layouts layouts,Type type,byte[] exact,Capacity capacity,R8SymbolJson.Checkpoint checkpoint){
        plain(type);return decode(graph,layouts,type,exact,List.of(),null,capacity,checkpoint);
    }
    private static void plain(Type type){
        if(type.kind()!=TypeKind.BOOL&&type.kind()!=TypeKind.INT&&type.kind()!=TypeKind.FLOAT&&type.kind()!=TypeKind.VECTOR&&type.kind()!=TypeKind.RAW_PTR)
            throw fault("Byte-only boundary cannot synthesize protected or aggregate typed authority");
    }
    /** Exact D07 typed ZERO rules, even for a zero-byte selected logical path. */
    static boolean zeroEligible(Graph graph,Type type,R8SymbolJson.Checkpoint checkpoint){
        R8LogicalValue.actual(graph,type);ArrayDeque<Type> pending=new ArrayDeque<>();java.util.Set<String> visited=new java.util.HashSet<>();pending.push(type);
        while(!pending.isEmpty()){
            checkpoint.check();Type t=pending.pop();if(!visited.add(t.id()))continue;
            switch(t.kind()){
                case BOOL,INT,FLOAT,VECTOR,RAW_PTR,BYTES,STRING -> { }
                case REFERENCE -> {if(!R8TypedCore.bool(t.definition(),"nullable"))return false;}
                case ARRAY -> {if(new BigInteger(t.field("length")).signum()!=0)pending.push(graph.types().get(t.elementTypeId()));}
                case RECORD,TUPLE -> {for(Component c:t.components())pending.push(graph.types().get(c.typeId()));}
                case VARIANT -> {
                    Component tag=t.components().stream().filter(c->ZERO.equals(c.tag())).findFirst().orElse(null);if(tag==null)return false;
                    if(tag.typeId()!=null)pending.push(graph.types().get(tag.typeId()));
                }
                default -> {return false;}
            }
        }return true;
    }
    static Value zero(Graph graph,Layouts layouts,Type type,Capacity capacity,R8SymbolJson.Checkpoint checkpoint){
        requireLayout(graph,layouts,type);if(!zeroEligible(graph,type,checkpoint))throw fault("Exact type has no typed ZERO value");
        BigInteger bytes=storable(layouts,type).size();Meter meter=new Meter(capacity,bytes);
        return readValue(graph,layouts,new Position(type,ZERO,List.of()),null,Map.of(),null,meter,checkpoint,true);
    }
    private static final class DecodeFrame {
        final Position position;boolean started;int next,count;String member;BigInteger tag;List<Value> children;
        DecodeFrame(Position p){position=p;}
    }
    private static Value readValue(Graph graph,Layouts layouts,Position root,byte[] bytes,Map<List<PathStep>,CellValue> cells,DescriptorAuthority authority,Meter meter,R8SymbolJson.Checkpoint checkpoint,boolean zero){
        ArrayDeque<DecodeFrame> stack=new ArrayDeque<>();stack.push(new DecodeFrame(root));Value result=null;
        while(!stack.isEmpty()){
            checkpoint.check();DecodeFrame frame=stack.peek();Position p=frame.position;Type type=p.type();Layout l=storable(layouts,type);
            if(!frame.started){
                frame.started=true;meter.next(p);CellValue cell=cells.get(p.path());
                if(cell!=null&&(!type.equals(cell.type())||!p.offset().equals(cell.relativeOffset())||!l.size().equals(cell.length())||!type.equals(cell.value().type())))throw fault("Actual typed cell path, extent or type does not match layout");
                if(isNumeric(type))result=readNumeric(graph,type,l,p.offset(),bytes);
                else if(type.kind()==TypeKind.RAW_PTR)result=R8LogicalValue.rawPointer(type,read(bytes,p.offset(),8));
                else if(descriptorKind(type))result=zero?zeroDescriptor(type,checkpoint):readDescriptor(type,p.offset(),bytes,cell,authority);
                else{
                    frame.children=new ArrayList<>();
                    switch(type.kind()){
                        case ARRAY -> frame.count=extent(l.repeat().count());
                        case RECORD,TUPLE -> frame.count=type.components().size();
                        case UNION -> {
                            if(cell==null||!(cell.value() instanceof R8LogicalValue.Union u))throw fault("Union has no independently valid active member sidecar");
                            frame.member=u.member();frame.count=1;
                        }
                        case VARIANT -> {
                            frame.tag=readTag(graph,bytes,p.offset(),l);if(!zero&&(cell==null||!(cell.value() instanceof R8LogicalValue.Variant v)||!v.tag().equals(frame.tag)))throw fault("Variant tag lacks matching actual typed active representation");
                            frame.count=R8LogicalValue.alternative(type,frame.tag).typeId()==null?0:1;
                        }
                        default -> throw fault("Exact type has no managed typed storage representation");
                    }
                    // Each selected logical child (including zero-size cells) requires its own admitted materialization.
                    meter.capacity.admit(meter.bytes,meter.nodes.add(BigInteger.valueOf(frame.count)),meter.paths.add(BigInteger.valueOf((long)p.path().size()+1).multiply(BigInteger.valueOf(frame.count))));
                    continue;
                }
                stack.pop();if(!stack.isEmpty())stack.peek().children.add(result);continue;
            }
            if(frame.next<frame.count){
                int i=frame.next++;Position child=switch(type.kind()){
                    case ARRAY,RECORD,TUPLE -> component(graph,p,l,i);
                    case UNION -> member(graph,p,l,frame.member);
                    case VARIANT -> alternative(graph,p,l,frame.tag);
                    default -> throw fault("Invalid typed child traversal");
                };stack.push(new DecodeFrame(child));continue;
            }
            result=switch(type.kind()){
                case ARRAY,RECORD,TUPLE -> R8LogicalValue.sequence(graph,type,frame.children);
                case UNION -> R8LogicalValue.union(graph,type,frame.member,frame.children.get(0));
                case VARIANT -> R8LogicalValue.variant(graph,type,frame.tag,frame.children.isEmpty()?null:frame.children.get(0));
                default -> throw fault("Invalid aggregate storage reconstruction");
            };
            stack.pop();if(!stack.isEmpty())stack.peek().children.add(result);
        }
        return Objects.requireNonNull(result);
    }
    private static boolean isNumeric(Type type){return switch(type.kind()){case BOOL,INT,FLOAT,VECTOR->true;default->false;};}
    private static boolean descriptorKind(Type type){return switch(type.kind()){case BYTES,STRING,REFERENCE,DYNAMIC_ARRAY,FUNCTION_REF->true;default->false;};}
    private static Value zeroDescriptor(Type type,R8SymbolJson.Checkpoint checkpoint){
        return switch(type.kind()){
            case BYTES -> R8LogicalValue.bytes(type,new byte[0]);
            case STRING -> R8LogicalValue.text(type,new byte[0],checkpoint);
            case REFERENCE -> R8LogicalValue.nullReference(type);
            default -> throw fault("Typed ZERO cannot mint a live descriptor or owner");
        };
    }
    private static void writeDescriptor(byte[] bytes,BigInteger offset,Type type,Value value,DescriptorAuthority authority){
        if(value instanceof R8LogicalValue.SymbolicAddress)throw fault("Unresolved symbolic address is not an actual runtime descriptor");
        DescriptorData data=empty(value)?DescriptorData.empty():requireAuthority(authority).describe(value);
        checkDescriptor(type,value,data);if(!empty(value))authority.verify(value,data);
        write(bytes,offset,8,data.id());if(type.kind()==TypeKind.BYTES||type.kind()==TypeKind.STRING||type.kind()==TypeKind.DYNAMIC_ARRAY)write(bytes,offset.add(BigInteger.valueOf(8)),8,data.length());
        if(type.kind()==TypeKind.DYNAMIC_ARRAY)write(bytes,offset.add(BigInteger.valueOf(16)),8,data.capacity());
    }
    private static Value readDescriptor(Type type,BigInteger offset,byte[] bytes,CellValue cell,DescriptorAuthority authority){
        if(cell==null)throw fault("Descriptor bytes do not establish actual typed representation or authority");
        BigInteger length=ZERO,capacity=ZERO;TypeKind kind=type.kind();
        if(kind==TypeKind.BYTES||kind==TypeKind.STRING||kind==TypeKind.DYNAMIC_ARRAY)length=read(bytes,offset.add(BigInteger.valueOf(8)),8);
        if(kind==TypeKind.DYNAMIC_ARRAY)capacity=read(bytes,offset.add(BigInteger.valueOf(16)),8);
        DescriptorData data=new DescriptorData(read(bytes,offset,8),length,capacity);Value witness=cell.value();checkDescriptor(type,witness,data);
        if(data.id().signum()==0)return witness;
        DescriptorAuthority actual=requireAuthority(authority);actual.verify(witness,data);Value resolved=actual.resolve(type,data);checkDescriptor(type,resolved,data);actual.verify(resolved,data);
        if(witness instanceof R8LogicalValue.Protected p&&resolved instanceof R8LogicalValue.Protected q){if(!p.identity().equals(q.identity()))throw fault("Actual protected descriptor identity changed");}
        else if(!witness.equals(resolved))throw fault("Actual immutable descriptor content changed");
        return resolved;
    }
    private static boolean empty(Value value){return value instanceof R8LogicalValue.NullReference||value instanceof R8LogicalValue.Bytes b&&b.byteLength()==0||value instanceof R8LogicalValue.Text t&&t.byteLength()==0;}
    private static DescriptorAuthority requireAuthority(DescriptorAuthority a){if(a==null)throw R8LogicalValue.unavailable("Actual protected descriptor registry required");return a;}
    private static void checkDescriptor(Type type,Value value,DescriptorData data){
        if(value==null||data==null||!type.equals(value.type()))throw fault("Actual descriptor TypeId differs");
        if(empty(value)){if(!DescriptorData.empty().equals(data))throw fault("Empty/null descriptor has nonzero carrier bits");return;}
        if(data.id().signum()<=0)throw fault("Nonempty or owned descriptor requires a nonzero registered ID");
        if(value instanceof R8LogicalValue.Bytes||value instanceof R8LogicalValue.Text){
            int size=value instanceof R8LogicalValue.Bytes b?b.byteLength():((R8LogicalValue.Text)value).byteLength();
            if(!data.length().equals(BigInteger.valueOf(size))||data.capacity().signum()!=0)throw fault("Immutable backing length differs");return;
        }
        if(!(value instanceof R8LogicalValue.Protected p)||!data.id().equals(p.identity().descriptorId()))throw fault("Actual protected descriptor ID differs");
        if(type.kind()==TypeKind.DYNAMIC_ARRAY){if(!data.length().equals(p.identity().length())||!data.capacity().equals(p.identity().capacity())||data.length().compareTo(data.capacity())>0)throw fault("Actual dynamic array descriptor extent differs");}
        else if(data.length().signum()!=0||data.capacity().signum()!=0)throw fault("Unexpected descriptor extent");
    }
    private static void writeNumeric(byte[] bytes,BigInteger offset,Layout l,R8NumericValue.Value value){
        if(value instanceof R8NumericValue.Scalar n){write(bytes,offset,width(n.type()),n.bits());return;}
        R8NumericValue.Vector vector=(R8NumericValue.Vector)value;for(int i=0;i<vector.lanes().size();i++){
            R8NumericValue.Scalar lane=vector.lanes().get(i);write(bytes,offset.add(l.repeat().stride().multiply(BigInteger.valueOf(i))),width(lane.type()),lane.bits());
        }
    }
    private static Value readNumeric(Graph graph,Type type,Layout l,BigInteger offset,byte[] bytes){
        R8NumericValue.TypeSpec spec=R8NumericValue.type(graph,type);
        if(spec instanceof R8NumericValue.ScalarType s)return R8LogicalValue.numeric(graph,type,R8NumericValue.Scalar.bits(s,read(bytes,offset,width(s))));
        R8NumericValue.VectorType v=(R8NumericValue.VectorType)spec;List<R8NumericValue.Scalar> lanes=new ArrayList<>();
        for(int i=0;i<v.laneCount();i++)lanes.add(R8NumericValue.Scalar.bits(v.laneType(),read(bytes,offset.add(l.repeat().stride().multiply(BigInteger.valueOf(i))),width(v.laneType()))));
        return R8LogicalValue.numeric(graph,type,new R8NumericValue.Vector(v,lanes));
    }
    private static int width(R8NumericValue.ScalarType type){return type.kind()==R8NumericValue.Kind.BOOL?1:type.width()/8;}
    private static void writeTag(Graph graph,byte[] bytes,BigInteger offset,Layout l,BigInteger tag){Type t=graph.types().get(l.variant().tagType());write(bytes,offset.add(l.variant().tagOffset()),t.width()/8,tag.and(ONE.shiftLeft(t.width()).subtract(ONE)));}
    private static BigInteger readTag(Graph graph,byte[] bytes,BigInteger offset,Layout l){Type t=graph.types().get(l.variant().tagType());R8NumericValue.ScalarType s=R8NumericValue.ScalarType.of(t.id());return R8NumericValue.Scalar.bits(s,read(bytes,offset.add(l.variant().tagOffset()),width(s))).integerValue();}
    private static Position component(Graph graph,Position parent,Layout l,int index){
        Type type=parent.type();if(type.kind()==TypeKind.ARRAY){BigInteger i=BigInteger.valueOf(index);return child(parent,graph.types().get(type.elementTypeId()),l.repeat().stride().multiply(i),new PathStep(PathKind.INDEX,null,i));}
        Component c=type.components().get(index);return child(parent,graph.types().get(c.typeId()),slot(l,c.id()).offset(),new PathStep(type.kind()==TypeKind.RECORD?PathKind.FIELD:PathKind.POSITION,c.id(),null));
    }
    private static Position member(Graph graph,Position p,Layout l,String id){Component c=R8LogicalValue.member(p.type(),id);return child(p,graph.types().get(c.typeId()),slot(l,id).offset(),new PathStep(PathKind.MEMBER,id,null));}
    private static Position alternative(Graph graph,Position p,Layout l,BigInteger tag){Component c=R8LogicalValue.alternative(p.type(),tag);return child(p,graph.types().get(c.typeId()),slot(l,c.id()).offset(),new PathStep(PathKind.VARIANT_TAG,null,tag));}
    private static Slot slot(Layout l,String id){return l.slots().stream().filter(s->s.id().equals(id)).findFirst().orElseThrow(()->fault("Missing exact typed layout slot"));}
    private static Position child(Position p,Type t,BigInteger offset,PathStep step){List<PathStep> path=new ArrayList<>(p.path());path.add(step);return new Position(t,p.offset().add(offset),List.copyOf(path));}
    private static BigInteger read(byte[] bytes,BigInteger offset,int width){
        if(bytes==null)return ZERO;int i=extent(offset);if(i>bytes.length-width)throw fault("Read beyond exact typed storage extent");BigInteger value=ZERO;
        for(int j=width-1;j>=0;j--)value=value.shiftLeft(8).or(BigInteger.valueOf(bytes[i+j]&255));return value;
    }
    private static void write(byte[] bytes,BigInteger offset,int width,BigInteger value){int i=extent(offset);if(i>bytes.length-width||value.signum()<0||value.bitLength()>width*8)throw fault("Write beyond exact typed storage extent or bit width");for(int j=0;j<width;j++)bytes[i+j]=value.shiftRight(j*8).byteValue();}
    private static Layout storable(Layouts layouts,Type type){Layout l=layouts.get(type.id());if(l.storage()!=R8LogicalLayout.Storage.STORABLE&&l.storage()!=R8LogicalLayout.Storage.MANAGED_STORABLE)throw fault("Exact type is not storable");return l;}
    private static int extent(BigInteger size){try{return size.intValueExact();}catch(ArithmeticException e){throw new AicException("E_LIMIT","Actual managed materialization exceeds Java array/index representation");}}
    private static void requireLayout(Graph graph,Layouts layouts,Type type){if(layouts.graph()!=graph)throw fault("Layout belongs to another typed graph");R8LogicalValue.actual(graph,type);}
    private static AicException fault(String message){return new AicException("E_TYPE",message);}
}
