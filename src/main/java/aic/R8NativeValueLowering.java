package aic;

import aic.R8MachineIR.Reg;
import aic.R8TypedCore.*;
import aic.R8SymbolCodec.RecordValue;
import aic.R8SymbolCodec.Value;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Predicate;
import java.util.function.Supplier;

/** Maps legal source pieces to actual typed registers and numerical/managed lowering bodies. */
final class R8NativeValueLowering {
    private R8NativeValueLowering(){}
    record Slot(R8LegalIR.LogicalId id,Type type,List<R8LegalIR.Piece> pieces,List<Reg> registers){
        Slot{pieces=List.copyOf(pieces);registers=List.copyOf(registers);if(pieces.size()!=registers.size())throw defect("Exact piece register population differs");}
        R8NativeManagedLowering.ValueShape managed(){
            List<R8NativeManagedLowering.Piece> actual=new ArrayList<>();for(int i=0;i<pieces.size();i++){var piece=pieces.get(i);actual.add(new R8NativeManagedLowering.Piece(registers.get(i),Math.multiplyExact(piece.byteOffset(),8),piece.bitWidth(),piece.path()));}
            return new R8NativeManagedLowering.ValueShape(type,actual);
        }
    }
    static final class Registers {
        private final Function function;private final R8LegalIR.Result legal;
        private final Map<R8LegalIR.LogicalId,Slot> slots=new LinkedHashMap<>();
        Registers(R8WordBuilder builder,R8LegalIR.Result legal,Function function){
            this.function=Objects.requireNonNull(function);this.legal=Objects.requireNonNull(legal);
            for(ValueDef value:function.values().values())create(builder,new R8LegalIR.LogicalId(function.id(),"VALUE",value.id()),value.type());
            for(Edge edge:function.edges().values())if(edge.payloadKind()!=PayloadKind.NONE)create(builder,new R8LegalIR.LogicalId(function.id(),"EDGE_PAYLOAD",edge.id()),edge.payloadType());
        }
        private void create(R8WordBuilder builder,R8LegalIR.LogicalId id,Type type){
            List<R8LegalIR.Piece> pieces=legal.values().get(id);if(pieces==null)throw defect("Actual logical register binding absent: "+id);
            List<Reg> regs=new ArrayList<>();for(var piece:pieces)regs.add(new Reg(new aic.R8MachineIR.Register("VIRTUAL",piece.id(),"GPR",64)));slots.put(id,new Slot(id,type,pieces,regs));
        }
        Slot value(String id){return get("VALUE",id);}
        Slot payload(String id){return get("EDGE_PAYLOAD",id);}
        Slot get(String kind,String id){Slot value=slots.get(new R8LegalIR.LogicalId(function.id(),kind,id));if(value==null)throw defect("Resolved machine value absent: "+kind+"/"+id);return value;}
        void aliasValue(String destinationId,String sourceId){
            Slot destination=value(destinationId),source=value(sourceId);if(!destination.type().id().equals(source.type().id())||!destination.type().copyable()||destination.type().linear()||destination.pieces().size()!=source.pieces().size())throw defect("Strict optimized alias type/lifetime differs");
            for(int i=0;i<destination.pieces().size();i++){var to=destination.pieces().get(i);var from=source.pieces().get(i);if(!to.type().id().equals(from.type().id())||to.byteOffset()!=from.byteOffset()||to.bitWidth()!=from.bitWidth()||!to.path().equals(from.path()))throw defect("Strict optimized alias piece geometry differs");}
            slots.put(destination.id(),new Slot(destination.id(),destination.type(),destination.pieces(),source.registers()));
        }
        Slot reference(RecordValue ref){String kind=R8TypedCore.text(ref,"kind");return get(kind,R8TypedCore.text(ref,ref.field("id")!=null?"id":"edge_id"));}
        List<Slot> operands(Node node){List<Slot> result=new ArrayList<>();for(Value v:node.operands())collect(v,result);return List.copyOf(result);}
        private void collect(Value v,List<Slot> all){Value actual=R8SymbolCodec.content(v);if(actual instanceof R8SymbolCodec.SequenceValue seq){for(Value child:seq.values())collect(child,all);}
            else if(actual instanceof RecordValue record){Value kindField=record.field("kind");String kind=kindField==null?"":R8TypedCore.text(kindField);if(kind.equals("VALUE")||kind.equals("EDGE_PAYLOAD"))all.add(reference(record));else for(var field:record.fields())collect(field.value(),all);}}
        Map<R8LegalIR.LogicalId,Slot> all(){return Map.copyOf(slots);}
    }
    static boolean numeric(R8NumericDomain.Binding binding){return binding!=null&&!binding.memory()&&!binding.genericSelect()&&R8NativeNumerics.supports(binding.node().node().opId());}
    static void emitNumeric(R8WordBuilder b,R8NumericDomain.Binding binding,Registers regs){
        if(!numeric(binding))throw defect("Actual numeric machine route does not match binding");Node node=binding.node().node();List<R8NativeNumerics.Operand> operands=new ArrayList<>();
        for(var role:binding.operands())for(int i=0;i<role.valueIds().size();i++){
            Slot value=regs.value(role.valueIds().get(i));Type type=role.types().get(i);if(!type.id().equals(value.type().id()))throw defect("Numeric input type differs from accepted binding");
            operands.add(new R8NativeNumerics.Operand(R8NumericValue.type(binding.graph(),type),value.registers()));
        }
        Slot destination=regs.value(node.id());R8NativeNumerics.Output output=R8NativeNumerics.emit(b,node.opId(),operands,binding.result(),binding.attributes(),null);
        if(!binding.flagged()){
            if(!output.flags().isEmpty()||destination.registers().size()!=output.words().size())throw defect("Exact native numeric result population differs");copy(b,destination.registers(),output.words());return;
        }
        List<Reg> values=new ArrayList<>();Map<String,List<Reg>> flags=new LinkedHashMap<>();
        for(R8NumericValue.Flag f:R8NumericValue.Flag.values())flags.put(f.wire(),new ArrayList<>());
        for(int i=0;i<destination.pieces().size();i++){
            var piece=destination.pieces().get(i);var path=piece.path();if(path.isEmpty())throw defect("Flagged numeric result missing tuple component path");
            Reg register=destination.registers().get(i);String component=path.get(0).id();if(component.equals("value"))values.add(register);
            else if(component.equals("flags")&&path.size()>=2&&flags.containsKey(path.get(1).id()))flags.get(path.get(1).id()).add(register);
            else throw defect("Unexpected flagged result typed field: "+component);
        }
        copy(b,values,output.words());int laneCount=binding.result() instanceof R8NumericValue.VectorType vector?vector.laneCount():1;
        if(output.flags().size()!=laneCount*5)throw defect("Exact native FP lane flag population differs");
        int field=0;for(List<Reg> dest:flags.values()){
            if(dest.size()!=laneCount)throw defect("Exact FP flag field lane count differs");for(int lane=0;lane<laneCount;lane++)b.move(dest.get(lane),output.flags().get(lane*5+field));field++;
        }
    }
    static void emitManaged(R8WordBuilder b,Node node,Registers regs,R8NativeManagedLowering.Environment environment){
        List<R8NativeManagedLowering.ValueShape> operands=regs.operands(node).stream().map(Slot::managed).toList();
        R8NativeManagedLowering.ValueShape result=node.resultType()==null?null:regs.value(node.id()).managed();R8NativeManagedLowering.emit(b,node,operands,result,environment);
    }
    static void copy(R8WordBuilder b,List<Reg> destination,List<Reg> source){if(destination.size()!=source.size())throw defect("Actual native copy piece count differs");for(int i=0;i<source.size();i++)b.move(destination.get(i),source.get(i));}
    /** Stage the complete selected edge before publishing any Phi result. */
    static List<Reg> snapshot(R8WordBuilder b,Slot value){List<Reg> staged=new ArrayList<>();for(Reg src:value.registers()){Reg copy=b.fresh("phi-stage");b.move(copy,src);staged.add(copy);}return List.copyOf(staged);}
    /** Active aggregate payloads are staged only after the owning discriminants are validated. */
    static List<Reg> snapshotActive(R8WordBuilder b,Graph graph,Slot value,R8MachineIR.Label invalid){
        List<Reg> staged=new ArrayList<>();for(int i=0;i<value.pieces().size();i++)staged.add(b.literal(0));
        for(int i=0;i<value.pieces().size();i++){
            var piece=value.pieces().get(i);var path=piece.path();R8MachineIR.Label skipped=b.label("inactive-piece");Type owner=value.type();List<R8LegalIR.PathStep> prefix=new ArrayList<>();
            for(var step:path){
                switch(step.kind()){
                    case "UNION_MEMBER"->{Reg active=unionSelector(b,value,prefix,owner,invalid);int member=memberOrdinal(owner,step.id());b.branchZero(b.binary("EQ",active,b.literal(member)),skipped);owner=graph.type(owner.components().get(member-1).typeId());}
                    case "VARIANT_PAYLOAD"->{List<Reg> tags=variantSelector(b,graph,value,prefix,owner,invalid);Component selected=owner.components().get(memberOrdinal(owner,step.id())-1);b.branchZero(equalBits(b,tags,selected.tag(),graph.type(owner.field("tag_type")).width()),skipped);owner=graph.type(selected.typeId());}
                    case "UNION_ACTIVE_IDENTITY"->unionSelector(b,value,prefix,owner,invalid);
                    case "VARIANT_TAG"->variantSelector(b,graph,value,prefix,owner,invalid);
                    case "ARRAY","VECTOR"->owner=graph.type(owner.elementTypeId());
                    case "RECORD_FIELD","TUPLE_POSITION"->owner=graph.type(owner.components().get(memberOrdinal(owner,step.id())-1).typeId());
                    default->throw defect("Unknown exact legal component path: "+step.kind());
                }
                prefix.add(step);
            }
            b.move(staged.get(i),value.registers().get(i));b.mark(skipped);
        }
        return List.copyOf(staged);
    }
    private static int memberOrdinal(Type type,String id){for(int i=0;i<type.components().size();i++)if(type.components().get(i).id().equals(id))return i+1;throw defect("Actual typed member identity absent: "+id);}
    private static List<Reg> selectors(Slot slot,List<R8LegalIR.PathStep> prefix,String kind){
        List<Reg> found=new ArrayList<>();for(int i=0;i<slot.pieces().size();i++){
            var p=slot.pieces().get(i).path();if(p.size()==prefix.size()+1&&p.subList(0,prefix.size()).equals(prefix)&&p.get(prefix.size()).kind().equals(kind))found.add(slot.registers().get(i));
        }return List.copyOf(found);
    }
    private static Reg unionSelector(R8WordBuilder b,Slot slot,List<R8LegalIR.PathStep> prefix,Type owner,R8MachineIR.Label invalid){
        List<Reg> actual=selectors(slot,prefix,"UNION_ACTIVE_IDENTITY");if(owner.kind()!=TypeKind.UNION||actual.size()!=1)throw defect("Exact protected union selector unavailable");
        Reg value=actual.get(0);R8NativeGuardLowering.nonzero(b,value,invalid);R8NativeGuardLowering.atMost(b,value,b.literal(owner.components().size()),invalid);return value;
    }
    private static List<Reg> variantSelector(R8WordBuilder b,Graph graph,Slot slot,List<R8LegalIR.PathStep> prefix,Type owner,R8MachineIR.Label invalid){
        if(owner.kind()!=TypeKind.VARIANT)throw defect("Exact variant owner required");int width=graph.type(owner.field("tag_type")).width();List<Reg> actual=selectors(slot,prefix,"VARIANT_TAG");
        Reg allowed=b.literal(0);for(Component alt:owner.components())allowed=b.binary("OR",allowed,equalBits(b,actual,alt.tag(),width));R8NativeGuardLowering.nonzero(b,allowed,invalid);return actual;
    }
    private static Reg equalBits(R8WordBuilder b,List<Reg> actual,BigInteger expected,int width){
        if(actual.size()!=(width+63)/64)throw defect("Exact discriminant width differs");BigInteger bits=expected.and(BigInteger.ONE.shiftLeft(width).subtract(BigInteger.ONE));Reg match=b.literal(1);
        for(int i=0;i<actual.size();i++)match=b.binary("AND",match,b.binary("EQ",actual.get(i),b.literal(bits.shiftRight(i*64).and(R8NativeNumerics.MASK64))));return match;
    }
    /** Compile-time pure constant values retain exact bits. Symbolic and protected constants are bound by the static-data/runtime producer. */
    static boolean emitConstant(R8WordBuilder b,Slot destination,R8LogicalValue.Value constant){
        if(!constant.type().id().equals(destination.type().id()))throw defect("Constant TypeId differs from accepted operation");List<BigInteger> words=new ArrayList<>();
        for(var piece:destination.pieces()){
            Object word=constantPart(constant,piece,destination.pieces());if(!(word instanceof BigInteger bits))return false;words.add(bits);
        }
        for(int i=0;i<words.size();i++)b.literal(destination.registers().get(i),words.get(i));return true;
    }
    /** Bind every active symbolic leaf before emitting any part of an aggregate constant. */
    static boolean emitBoundRawAddresses(R8WordBuilder b,Slot destination,R8LogicalValue.Value constant,
                                         Predicate<R8LogicalValue.SymbolicAddress> supports,
                                         java.util.function.Function<R8LogicalValue.SymbolicAddress,R8NativeSymbolAddress.Binding> bind,
                                         Supplier<String> ids,R8MachineIR.Label invalid){
        if(!constant.type().id().equals(destination.type().id()))throw defect("Constant TypeId differs from accepted operation");
        List<Object> parts=new ArrayList<>();
        for(var piece:destination.pieces()){
            Object part=constantPart(constant,piece,destination.pieces());
            if(part instanceof R8LogicalValue.SymbolicAddress address){
                if(address.type().kind()!=TypeKind.RAW_PTR||!piece.type().equals(address.type())||piece.bitWidth()!=64||!supports.test(address))return false;
                parts.add(address);
            }else if(part instanceof BigInteger)parts.add(part);
            else return false;
        }
        List<R8NativeSymbolAddress.Binding> bindings=new ArrayList<>();
        for(Object part:parts)bindings.add(part instanceof R8LogicalValue.SymbolicAddress address?bind.apply(address):null);
        for(int i=0;i<parts.size();i++){
            Object part=parts.get(i);Reg register=destination.registers().get(i);
            if(part instanceof BigInteger word)b.literal(register,word);
            else{
                var piece=destination.pieces().get(i);
                var address=(R8LogicalValue.SymbolicAddress)part;
                Slot word=new Slot(destination.id(),address.type(),List.of(piece),List.of(register));
                R8NativeSymbolAddress.emitRawPointer(b,word,address,bindings.get(i),ids,invalid);
            }
        }
        return true;
    }
    static Object constantPart(R8LogicalValue.Value constant,R8LegalIR.Piece piece,List<R8LegalIR.Piece> all){
        Object value=constant;
        for(var step:piece.path()){
            switch(step.kind()){
                case "ARRAY"->{if(!(value instanceof R8LogicalValue.Sequence sequence))throw defect("Exact constant array path differs");value=sequence.values().get(Integer.parseInt(step.index()));}
                case "VECTOR"->{if(!(value instanceof R8LogicalValue.Numeric vector)||!(vector.value() instanceof R8NumericValue.Vector lanes))throw defect("Exact constant vector path differs");value=lanes.lanes().get(Integer.parseInt(step.index()));}
                case "RECORD_FIELD","TUPLE_POSITION"->{if(!(value instanceof R8LogicalValue.Sequence sequence))throw defect("Exact constant component path differs");value=sequence.values().get(memberOrdinal(sequence.type(),step.id())-1);}
                case "UNION_ACTIVE_IDENTITY"->{if(!(value instanceof R8LogicalValue.Union union))throw defect("Exact constant union sidecar differs");value=BigInteger.valueOf(memberOrdinal(union.type(),union.member()));}
                case "UNION_MEMBER"->{if(!(value instanceof R8LogicalValue.Union union))throw defect("Exact constant union path differs");if(!union.member().equals(step.id()))return BigInteger.ZERO;value=union.payload();}
                case "VARIANT_TAG"->{if(!(value instanceof R8LogicalValue.Variant variant))throw defect("Exact constant variant tag differs");value=variant.tag();}
                case "VARIANT_PAYLOAD"->{if(!(value instanceof R8LogicalValue.Variant variant))throw defect("Exact constant variant path differs");if(!variant.tag().equals(new BigInteger(step.activeTag())))return BigInteger.ZERO;value=variant.payload();}
                default->throw defect("Unregistered constant component path "+step.kind());
            }
        }
        if(value instanceof R8LogicalValue.SymbolicAddress)return value;
        if(value instanceof R8LogicalValue.Bytes bytes)return bytes.byteLength()==0?BigInteger.ZERO:bytes;
        if(value instanceof R8LogicalValue.Text string)return string.byteLength()==0?BigInteger.ZERO:string;
        BigInteger bits;
        if(value instanceof BigInteger number)bits=number;
        else if(value instanceof R8NumericValue.Scalar scalar)bits=scalar.bits();
        else if(value instanceof R8LogicalValue.Numeric numeric&&numeric.value() instanceof R8NumericValue.Scalar scalar)bits=scalar.bits();
        else if(value instanceof R8LogicalValue.NullReference)bits=BigInteger.ZERO;
        else if(value instanceof R8LogicalValue.RawPointer raw)bits=raw.bits();
        else return null;
        long first=all.stream().filter(p->p.path().equals(piece.path())&&p.type().id().equals(piece.type().id())).mapToLong(R8LegalIR.Piece::byteOffset).min().orElseThrow();
        return bits.shiftRight(Math.toIntExact(Math.multiplyExact(piece.byteOffset()-first,8))).and(BigInteger.ONE.shiftLeft(piece.bitWidth()).subtract(BigInteger.ONE));
    }
    private static AicException defect(String message){return new AicException("E_LOWERING",message);}
}
