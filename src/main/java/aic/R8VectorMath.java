package aic;

import aic.R8NumericValue.Flag;
import aic.R8NumericValue.Kind;
import aic.R8NumericValue.Result;
import aic.R8NumericValue.Scalar;
import aic.R8NumericValue.ScalarType;
import aic.R8NumericValue.Trap;
import aic.R8NumericValue.TypeSpec;
import aic.R8NumericValue.Value;
import aic.R8NumericValue.Vector;
import aic.R8NumericValue.VectorType;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/** D06 exact logical vector operations. Scalar evaluation is shared with the scalar reference path. */
final class R8VectorMath {
    private R8VectorMath(){}
    private enum OperationKind { STRUCTURE,LANE,REDUCE,MEMORY }
    private record Rule(OperationKind kind,String scalar,boolean floating,boolean flagged,Set<String> attributes,int roles){}
    private static final class Registry {
        final Map<String,Rule> rows;
        Registry(){
            TreeMap<String,Map<String,Object>> floating=new TreeMap<>();
            R8Product product=R8Product.current();
            for(Map<String,Object> row:product.linesAsset("DP06_R8FloatingOpcodeBindings.jsonl"))
                if(floating.putIfAbsent(text(row,"op_id"),row)!=null)throw mismatch("Duplicate FP binding");
            TreeMap<String,Rule> exact=new TreeMap<>();
            for(Map<String,Object> row:product.linesAsset("DP06_FinalNumericOpcodeBindings.jsonl")){
                String op=text(row,"op_id");if(!op.startsWith("vector."))continue;
                Map<String,Object> contract=Json.object(row.get("result_contract"));
                String kind=text(contract,"kind"),scalar=null;
                boolean fp=false,flagged=false;
                OperationKind selected=switch(kind){
                    case "VECTOR_STRUCTURE" -> OperationKind.STRUCTURE;
                    case "VECTOR_LANE" -> OperationKind.LANE;
                    case "VECTOR_REDUCE" -> OperationKind.REDUCE;
                    case "VECTOR_MEMORY" -> OperationKind.MEMORY;
                    case "FP_EXACT" -> {
                        Map<String,Object> binding=floating.get(op);if(binding==null)throw mismatch("Missing exact vector FP rule "+op);
                        fp=true;flagged=Boolean.TRUE.equals(binding.get("flagged"));
                        scalar=text(binding,"scalar_rule_op")+(flagged?".flags":"");
                        yield switch(text(binding,"group")){case "LANE"->OperationKind.LANE;case "REDUCE"->OperationKind.REDUCE;
                            default->throw mismatch("Unknown vector FP group");};
                    }
                    default -> throw mismatch("Unexpected vector semantic binding "+op);
                };
                if(selected==OperationKind.LANE||selected==OperationKind.REDUCE){
                    if(!fp)scalar=text(contract,"scalar_binding");
                    if(!product.opcodeIds().contains(scalar)&&!Set.of("int.min","int.max").contains(scalar))
                        throw mismatch("Missing exact scalar operation "+scalar);
                }
                Set<String> attributes=new TreeSet<>();
                for(Object item:Json.array(row.get("required_attrs")))attributes.add(text(Json.object(item),"name"));
                int count=Json.array(row.get("operand_roles")).size();
                if(exact.putIfAbsent(op,new Rule(selected,scalar,fp,flagged,Set.copyOf(attributes),count))!=null)
                    throw mismatch("Duplicate vector semantic rule");
            }
            if(exact.size()!=102)throw mismatch("Adopted vector catalogue population differs");
            rows=Collections.unmodifiableMap(exact);
        }
    }
    private static final class Holder {static final Registry INSTANCE=new Registry();}
    private static Rule rule(String opcode){
        Rule rule=Holder.INSTANCE.rows.get(opcode);
        if(rule==null)throw new AicException("E_CAPABILITY_UNSUPPORTED","Unregistered D06 vector opcode "+opcode);
        return rule;
    }
    static Set<String> opcodes(){return Holder.INSTANCE.rows.keySet();}
    static boolean supports(String opcode){return Holder.INSTANCE.rows.containsKey(opcode);}
    record NativeRule(String kind,String scalar,boolean floating,boolean flagged){}
    static NativeRule nativeRule(String opcode){Rule rule=rule(opcode);return new NativeRule(rule.kind().name(),rule.scalar(),rule.floating(),rule.flagged());}

    /** The caller charges one source-semantic step before entering this evaluator.
     * Lane expansion, including a trapping lane, is not a new source operation. */
    static Result evaluate(String opcode,List<Value> operands,TypeSpec result,Map<String,Object> attrs,R8SymbolJson.Checkpoint checkpoint){
        Objects.requireNonNull(operands);Objects.requireNonNull(result);Objects.requireNonNull(attrs);Objects.requireNonNull(checkpoint).check();
        Rule rule=rule(opcode);
        validate(opcode,operands.stream().map(Value::type).toList(),result,attrs);
        return switch(rule.kind()){
            case STRUCTURE -> structure(opcode,operands,result,attrs,checkpoint);
            case LANE -> lanes(rule,operands,vectorType(result),attrs,checkpoint);
            case REDUCE -> reduce(rule,operands,scalarType(result),attrs,checkpoint);
            case MEMORY -> throw new AssertionError("Memory plan is separate from pure vector evaluation");
        };
    }
    private static Result structure(String opcode,List<Value> operands,TypeSpec result,Map<String,Object> attrs,R8SymbolJson.Checkpoint checkpoint){
        switch(opcode){
            case "vector.construct": {
                VectorType type=vectorType(result);require(operands.size()==type.laneCount(),"Construct lane count differs");
                List<Scalar> lanes=new ArrayList<>();
                for(Value value:operands){checkpoint.check();Scalar lane=scalar(value);same(type.laneType(),lane.type(),"Construct lane type");lanes.add(lane);}
                return Result.plain(new Vector(type,lanes));
            }
            case "vector.splat": {
                VectorType type=vectorType(result);Scalar lane=scalar(operands.get(0));
                same(type.laneType(),lane.type(),"Splat lane type");
                return Result.plain(new Vector(type,Collections.nCopies(type.laneCount(),lane)));
            }
            case "vector.extract": {
                Vector source=vector(operands.get(0));ScalarType type=scalarType(result);
                same(source.type().laneType(),type,"Extract result lane type");
                int index=index(scalar(operands.get(1)),source.type().laneCount());
                return Result.plain(source.lanes().get(index));
            }
            case "vector.insert": {
                Vector source=vector(operands.get(0));VectorType type=vectorType(result);Scalar value=scalar(operands.get(2));
                same(source.type(),type,"Insert result vector type");same(type.laneType(),value.type(),"Insert lane type");
                int index=index(scalar(operands.get(1)),type.laneCount());
                List<Scalar> lanes=new ArrayList<>(source.lanes());lanes.set(index,value);
                return Result.plain(new Vector(type,lanes));
            }
            case "vector.select": {
                VectorType type=vectorType(result);Vector mask=vector(operands.get(0)),a=vector(operands.get(1)),b=vector(operands.get(2));
                checkMask(mask,type.laneCount());same(type,a.type(),"Select true vector type");same(type,b.type(),"Select false vector type");
                List<Scalar> lanes=new ArrayList<>();
                for(int j=0;j<type.laneCount();j++){checkpoint.check();lanes.add(mask.lanes().get(j).booleanValue()?a.lanes().get(j):b.lanes().get(j));}
                return Result.plain(new Vector(type,lanes));
            }
            case "vector.shuffle": {
                VectorType type=vectorType(result);Vector a=vector(operands.get(0)),b=vector(operands.get(1));
                same(a.type(),b.type(),"Shuffle input vector type");same(a.type().laneType(),type.laneType(),"Shuffle result lane type");
                int sourceL=a.type().laneCount();
                List<Integer> mapping=indices(attrs.get("mapping"),type.laneCount(),sourceL*2,false);
                List<Scalar> lanes=new ArrayList<>();
                for(int j:mapping){checkpoint.check();lanes.add(j<sourceL?a.lanes().get(j):b.lanes().get(j-sourceL));}
                return Result.plain(new Vector(type,lanes));
            }
            default: throw mismatch("Unimplemented registered structural vector operation "+opcode);
        }
    }
    private static Result lanes(Rule rule,List<Value> operands,VectorType result,Map<String,Object> attrs,R8SymbolJson.Checkpoint checkpoint){
        List<Vector> vectors=new ArrayList<>();
        for(Value operand:operands)vectors.add(vector(operand));
        List<Scalar> values=new ArrayList<>();
        List<Set<Flag>> flags=new ArrayList<>();
        for(int lane=0;lane<result.laneCount();lane++){
            checkpoint.check();List<Scalar> arguments=new ArrayList<>();
            for(Vector vector:vectors)arguments.add(vector.lanes().get(lane));
            try{
                Result actual=scalarStep(rule,arguments,result.laneType(),attrs);
                Scalar value=scalar(actual.value());
                same(result.laneType(),value.type(),"Actual scalar result lane type");
                require(actual.flagged()==rule.flagged(),"Scalar flag projection differs from adopted vector form");
                values.add(value);
                if(rule.flagged())flags.add(Set.copyOf(actual.flags()));
            }catch(Trap trap){throw trap.atLane(lane);}
        }
        Vector complete=new Vector(result,values);
        return rule.flagged()?Result.vectorFlagged(complete,flags):Result.plain(complete);
    }

    private static Result reduce(Rule rule,List<Value> operands,ScalarType result,Map<String,Object> attrs,R8SymbolJson.Checkpoint checkpoint){
        Vector vector=vector(operands.get(0));
        List<Integer> order=indices(attrs.get("lane_order"),vector.type().laneCount(),vector.type().laneCount(),true);
        Map<String,Object> scalarAttrs=new LinkedHashMap<>(attrs);scalarAttrs.remove("lane_order");
        Scalar accumulator=vector.lanes().get(order.get(0));
        EnumSet<Flag> flags=EnumSet.noneOf(Flag.class);
        for(int i=1;i<order.size();i++){
            checkpoint.check();int lane=order.get(i);
            Scalar next=vector.lanes().get(lane);
            try{
                if(Set.of("int.min","int.max").contains(rule.scalar())){
                    int compare=accumulator.integerValue().compareTo(next.integerValue());
                    if(rule.scalar().equals("int.min")?compare>0:compare<0)accumulator=next;
                }else{
                    Result actual=scalarStep(rule,List.of(accumulator,next),result,scalarAttrs);
                    same(result,actual.value().type(),"Fold scalar result type");
                    require(actual.flagged()==rule.flagged(),"Fold scalar flag projection differs");
                    accumulator=scalar(actual.value());
                    if(rule.flagged())flags.addAll(actual.flags());
                }
            }catch(Trap trap){throw trap.atLane(lane);}
        }
        return rule.flagged()?new Result(accumulator,flags,true):Result.plain(accumulator);
    }

    private static Result scalarStep(Rule rule,List<Scalar> values,ScalarType result,Map<String,Object> attrs){
        return rule.floating()?R8FloatingMath.evaluate(rule.scalar(),values,result,attrs):
                R8IntegerMath.evaluate(rule.scalar(),values,result,attrs);
    }

    /** Static D05 validation only. No scalar evaluation, dynamic index lookup or trap. */
    static void validate(String opcode,List<TypeSpec> operands,TypeSpec result,Map<String,Object> attrs){
        Objects.requireNonNull(operands);Objects.requireNonNull(result);Objects.requireNonNull(attrs);
        Rule rule=rule(opcode);
        if(rule.kind()==OperationKind.MEMORY)throw new AicException("E_SCHEMA","Vector memory requires the separate typed boundary validator");
        require(attrs.keySet().equals(rule.attributes()),"Exact vector attributes differ: "+opcode);
        if(!opcode.equals("vector.construct"))require(operands.size()==rule.roles(),"Exact vector operand role count differs");
        switch(rule.kind()){
            case STRUCTURE -> validateStructure(opcode,operands,result,attrs);
            case LANE -> {
                VectorType out=vectorType(result);
                List<ScalarType> types=new ArrayList<>();
                for(TypeSpec operand:operands){
                    VectorType vector=vectorType(operand);
                    require(vector.laneCount()==out.laneCount(),"Lanewise operand count differs");
                    types.add(vector.laneType());
                }
                validateScalar(rule,types,out.laneType(),attrs);
            }
            case REDUCE -> {
                VectorType vector=vectorType(operands.get(0));ScalarType out=scalarType(result);
                same(vector.laneType(),out,"Reduction exact scalar result type");
                indices(attrs.get("lane_order"),vector.laneCount(),vector.laneCount(),true);
                Map<String,Object> scalarAttrs=new LinkedHashMap<>(attrs);scalarAttrs.remove("lane_order");
                if(Set.of("int.min","int.max").contains(rule.scalar())){
                    require(out.kind()==Kind.INT&&scalarAttrs.isEmpty(),"Internal integer min/max fold requires exact integer lanes");
                }else validateScalar(rule,List.of(out,out),out,scalarAttrs);
            }
            case MEMORY -> throw new AssertionError("Typed vector boundary is separate");
        }
    }
    private static void validateScalar(Rule rule,List<ScalarType> operands,ScalarType result,Map<String,Object> attrs){
        if(rule.floating())R8FloatingMath.validate(rule.scalar(),operands,result,attrs);
        else R8IntegerMath.validate(rule.scalar(),operands,result,attrs);
    }
    private static void validateStructure(String opcode,List<TypeSpec> operands,TypeSpec result,Map<String,Object> attrs){
        switch(opcode){
            case "vector.construct" -> {
                VectorType out=vectorType(result);require(operands.size()==out.laneCount(),"Construct lane count differs");
                for(TypeSpec lane:operands)same(out.laneType(),scalarType(lane),"Construct lane type");
            }
            case "vector.splat" -> same(vectorType(result).laneType(),scalarType(operands.get(0)),"Splat lane type");
            case "vector.extract" -> {
                VectorType source=vectorType(operands.get(0));same(source.laneType(),scalarType(result),"Extract result lane type");
                validateIndex(scalarType(operands.get(1)));
            }
            case "vector.insert" -> {
                VectorType source=vectorType(operands.get(0));same(source,vectorType(result),"Insert result vector type");
                validateIndex(scalarType(operands.get(1)));same(source.laneType(),scalarType(operands.get(2)),"Insert lane type");
            }
            case "vector.select" -> {
                VectorType out=vectorType(result);checkMask(vectorType(operands.get(0)),out.laneCount());
                same(out,vectorType(operands.get(1)),"Select true vector type");same(out,vectorType(operands.get(2)),"Select false vector type");
            }
            case "vector.shuffle" -> {
                VectorType out=vectorType(result),a=vectorType(operands.get(0)),b=vectorType(operands.get(1));
                same(a,b,"Shuffle input vector type");same(a.laneType(),out.laneType(),"Shuffle result lane type");
                indices(attrs.get("mapping"),out.laneCount(),a.laneCount()*2,false);
            }
            default -> throw mismatch("Unregistered vector structural rule");
        }
    }
    private static void validateIndex(ScalarType type){
        require(type.kind()==Kind.INT&&type.width()==64&&!type.signed(),"Vector index requires exact unsigned u64 domain");
    }
    private static int index(Scalar value,int lanes){
        validateIndex(value.type());
        BigInteger index=value.unsigned();
        if(index.compareTo(BigInteger.valueOf(lanes))>=0)throw new Trap("INDEX_RANGE","Actual logical vector index is outside lane count");
        return index.intValueExact();
    }
    private static List<Integer> indices(Object raw,int count,int bound,boolean unique){
        if(!(raw instanceof List<?> values)||values.size()!=count)throw mismatch("Exact vector index-list count differs");
        List<Integer> result=new ArrayList<>();Set<Integer> seen=new TreeSet<>();
        for(Object item:values){
            if(!(item instanceof String s)||s.length()>Integer.toString(bound-1).length()||!s.matches("0|[1-9][0-9]*"))
                throw mismatch("Vector index must be canonical unsigned decimal in the admitted range");
            int i=Integer.parseInt(s);
            if(i>=bound)throw mismatch("Static vector index exceeds admitted lane range");
            if(unique&&!seen.add(i))throw mismatch("Reduction lane order is not a full permutation");
            result.add(i);
        }
        return List.copyOf(result);
    }
    private static void checkMask(Vector mask,int count){checkMask(mask.type(),count);}
    private static void checkMask(VectorType mask,int count){
        require(mask.laneType().kind()==Kind.BOOL&&mask.laneCount()==count,"Exact boolean vector mask type differs");
    }
    private static Scalar scalar(Value value){if(value instanceof Scalar s)return s;throw mismatch("Expected scalar logical value");}
    private static Vector vector(Value value){if(value instanceof Vector v)return v;throw mismatch("Expected vector logical value");}
    private static ScalarType scalarType(TypeSpec type){if(type instanceof ScalarType s)return s;throw mismatch("Expected scalar result type");}
    private static VectorType vectorType(TypeSpec type){if(type instanceof VectorType v)return v;throw mismatch("Expected vector result type");}
    private static String text(Map<String,Object> row,String key){return Json.text(row.get(key));}
    private static AicException mismatch(String reason){return new AicException("E_TYPE",reason);}
    private static void require(boolean condition,String reason){if(!condition)throw mismatch(reason);}
    private static void same(Object expected,Object actual,String reason){require(Objects.equals(expected,actual),reason);}

    enum BoundaryMode { MANAGED,EXTERNAL }
    enum Access { LOAD,STORE }
    enum InactivePolicy { NONE,MERGE,ZERO }
    enum Endian { LE,BE }
    /** Layout identity is bound independently by DP07/DP08/DP09. */
    record LaneLayout(BigInteger valueBytes,BigInteger strideBytes,BigInteger naturalAlignment,Endian endian){
        LaneLayout{
            Objects.requireNonNull(valueBytes);Objects.requireNonNull(strideBytes);Objects.requireNonNull(naturalAlignment);Objects.requireNonNull(endian);
            require(valueBytes.signum()>0&&strideBytes.compareTo(valueBytes)>=0&&powerOfTwo(naturalAlignment)
                    &&strideBytes.mod(naturalAlignment).signum()==0,"Exact lane layout size/stride/alignment");
        }
        static LaneLayout managed(ScalarType lane){
            BigInteger size=BigInteger.valueOf(lane.kind()==Kind.BOOL?1:lane.width()/8);
            BigInteger alignment=lane.kind()==Kind.INT?size.min(BigInteger.valueOf(16)):size;
            return new LaneLayout(size,size,alignment,Endian.LE);
        }
    }
    /** IDs are actual resolved operands and boundary scope, not an authority receipt. */
    record BoundarySelection(String boundaryId,String capabilityValueId,String tokenValueId,String effectDomainId){
        BoundarySelection{
            require(nonempty(boundaryId)&&nonempty(capabilityValueId)&&nonempty(tokenValueId)&&nonempty(effectDomainId),
                    "Exact external boundary/capability/token/domain identities");
        }
    }
    record LaneAccess(int lane,BigInteger relativeOffset,Scalar storeValue){
        LaneAccess{require(lane>=0&&relativeOffset!=null&&relativeOffset.signum()>=0,"Invalid active lane coordinate");}
        boolean offsetFitsU64(){return relativeOffset.bitLength()<=64;}
    }
    /** This plan performs no memory operation. Only active lanes have relative
     * offsets; no inactive lane address/range/alignment calculation exists. */
    static final class MemoryPlan {
        private final String opcode;
        private final Access access;
        private final BoundaryMode mode;
        private final VectorType vectorType;
        private final LaneLayout layout;
        private final BigInteger baseAlignment;
        private final boolean volatileAccess;
        private final BoundarySelection boundary;
        private final InactivePolicy inactive;
        private final List<Boolean> active;
        private final List<LaneAccess> accesses;
        private final Vector merge;
        private MemoryPlan(String opcode,Access access,BoundaryMode mode,VectorType vectorType,LaneLayout layout,
                BigInteger baseAlignment,boolean volatileAccess,BoundarySelection boundary,InactivePolicy inactive,
                List<Boolean> active,List<LaneAccess> accesses,Vector merge){
            this.opcode=opcode;this.access=access;this.mode=mode;this.vectorType=vectorType;this.layout=layout;
            this.baseAlignment=baseAlignment;this.volatileAccess=volatileAccess;this.boundary=boundary;this.inactive=inactive;
            this.active=List.copyOf(active);this.accesses=List.copyOf(accesses);this.merge=merge;
        }
        String opcode(){return opcode;} Access access(){return access;} BoundaryMode mode(){return mode;}
        VectorType vectorType(){return vectorType;} LaneLayout layout(){return layout;}
        BigInteger baseAlignment(){return baseAlignment;} boolean volatileAccess(){return volatileAccess;}
        BoundarySelection boundary(){return boundary;} InactivePolicy inactivePolicy(){return inactive;}
        List<Boolean> active(){return active;} List<LaneAccess> accesses(){return accesses;}
        boolean hasActive(){return !accesses.isEmpty();}
        BigInteger maximumActiveTransferBytes(){return layout.valueBytes().multiply(BigInteger.valueOf(accesses.size()));}
        /** External uses one logical action, with actual dispatch count observed independently. */
        int maximumLaneDispatches(){return mode==BoundaryMode.EXTERNAL?accesses.size():0;}
        private Scalar inactiveValue(int lane){
            require(access==Access.LOAD&&!active.get(lane),"Inactive load value requires an inactive lane");
            return switch(inactive){
                case MERGE -> merge.lanes().get(lane);
                case ZERO -> Scalar.bits(vectorType.laneType(),BigInteger.ZERO);
                case NONE -> throw mismatch("Unmasked load cannot contain inactive lanes");
            };
        }
    }
    static MemoryPlan planMemory(String opcode,VectorType vectorType,Vector mask,Vector merge,Vector storeValue,
            LaneLayout layout,Map<String,Object> attrs,BoundarySelection external,R8SymbolJson.Checkpoint checkpoint){
        Objects.requireNonNull(vectorType);Objects.requireNonNull(layout);Objects.requireNonNull(attrs);checkpoint.check();
        Rule rule=rule(opcode);require(rule.kind()==OperationKind.MEMORY&&attrs.keySet().equals(rule.attributes()),"Exact vector memory opcode/attrs");
        Access access=switch(opcode){case "vector.load","vector.masked_load"->Access.LOAD;
            case "vector.store","vector.masked_store"->Access.STORE;default->throw mismatch("Unknown vector memory row");};
        boolean masked=opcode.equals("vector.masked_load")||opcode.equals("vector.masked_store");
        require(masked==(mask!=null),"Exact declared vector mask operand presence");
        if(masked)checkMask(mask,vectorType.laneCount());
        require((access==Access.STORE)==(storeValue!=null),"Exact store vector operand presence");
        if(storeValue!=null)same(vectorType,storeValue.type(),"Exact store vector type");
        InactivePolicy policy=InactivePolicy.NONE;
        if(opcode.equals("vector.masked_load")){
            policy=switch(text(attrs,"inactive_policy")){case "merge"->InactivePolicy.MERGE;case "zero"->InactivePolicy.ZERO;
                default->throw mismatch("Unknown inactive load policy");};
        }
        require((policy==InactivePolicy.MERGE)==(merge!=null),"Exact inactive merge operand presence");
        if(merge!=null)same(vectorType,merge.type(),"Exact merge vector type");
        BigInteger alignment=positiveDecimal(attrs.get("alignment"));
        require(powerOfTwo(alignment),"Vector base access alignment must be a positive power of two");
        BoundaryMode mode;
        try{mode=BoundaryMode.valueOf(text(attrs,"boundary_mode"));}catch(IllegalArgumentException invalid){throw mismatch("Unknown vector boundary mode");}
        require(attrs.get("volatile") instanceof Boolean,"Explicit vector volatile attribute required");
        boolean volatileAccess=Boolean.TRUE.equals(attrs.get("volatile"));
        Map<String,Object> boundaryRef=Json.object(attrs.get("boundary_ref"));
        if(mode==BoundaryMode.MANAGED){
            require(external==null&&!volatileAccess&&boundaryRef.equals(Map.of("kind","NONE")),"Managed vector modes require NONE boundary/cap/effect and nonvolatile");
            same(LaneLayout.managed(vectorType.laneType()),layout,"Exact managed DP07 scalar layout");
        }else{
            require(external!=null&&boundaryRef.equals(Map.of("kind","SOME","value",external.boundaryId())),
                    "External vector boundary mode requires exact SOME boundary/cap/effect");
            BigInteger minimumBytes=LaneLayout.managed(vectorType.laneType()).valueBytes();
            same(minimumBytes,layout.valueBytes(),"Actual boundary lane value width");
        }
        List<Boolean> active=new ArrayList<>();
        List<LaneAccess> accesses=new ArrayList<>();
        for(int lane=0;lane<vectorType.laneCount();lane++){
            checkpoint.check();boolean selected=!masked||mask.lanes().get(lane).booleanValue();active.add(selected);
            if(selected)accesses.add(new LaneAccess(lane,layout.strideBytes().multiply(BigInteger.valueOf(lane)),
                    storeValue==null?null:storeValue.lanes().get(lane)));
        }
        return new MemoryPlan(opcode,access,mode,vectorType,layout,alignment,volatileAccess,external,policy,active,accesses,merge);
    }
    private static boolean powerOfTwo(BigInteger value){return value.signum()>0&&value.and(value.subtract(BigInteger.ONE)).signum()==0;}
    private static BigInteger positiveDecimal(Object value){
        if(!(value instanceof String s)||!s.matches("[1-9][0-9]*"))throw mismatch("Expected canonical positive decimal");
        return new BigInteger(s);
    }
    private static boolean nonempty(String value){return value!=null&&!value.isBlank();}
    enum LaneState { INACTIVE,NOT_STARTED,COMPLETE,PARTIAL,UNKNOWN }
    enum StartState { NO,YES,UNKNOWN }
    enum GuardState { READY,NO_ACTIVE,KNOWN_FAILURE,HARD_STOP,RACE_TRAP,UNKNOWN }
    enum OutcomeKind { COMPLETED,KNOWN_ERROR,PARTIAL,NOT_STARTED,UNKNOWN,TRAP,BLOCKED,REJECTED }
    enum ForeignError { UNAVAILABLE,INVALID_REGION,PERMISSION,EXTENT,ALIGNMENT,RESOURCE,NATIVE_ERROR,INTERRUPTED }
    enum TokenTransfer { ORIGINAL_AVAILABLE,SUCCESSOR_AVAILABLE,CLOSED,UNCHANGED }
    record LaneObservation(int lane,LaneState state,StartState start,BigInteger actualBytes,Scalar observedValue,
                           R8EvidenceStore.ContentRef evidence){
        LaneObservation{Objects.requireNonNull(state);Objects.requireNonNull(start);Objects.requireNonNull(evidence);}
    }
    /** Guard state is an actual witnessed result, never a feasibility boolean. */
    record VectorPreflight(GuardState state,List<Integer> validatedActiveLanes,boolean baseAlignmentObserved,
                           boolean leaseHeldThroughAccess,boolean resultCarrierReserved,R8EvidenceStore.ContentRef evidence){
        VectorPreflight{Objects.requireNonNull(state);validatedActiveLanes=List.copyOf(validatedActiveLanes);Objects.requireNonNull(evidence);}
    }
    record TokenReceipt(TokenTransfer transfer,String domain,String inputIdentity,String outputIdentity,R8EvidenceStore.ContentRef evidence){
        TokenReceipt{Objects.requireNonNull(transfer);Objects.requireNonNull(evidence);}
    }
    record MemoryObservation(MemoryPlan plan,VectorPreflight preflight,List<LaneObservation> lanes,
                             OutcomeKind outcome,ForeignError error,TokenReceipt token,R8EvidenceStore.ContentRef effectEvidence){
        MemoryObservation{Objects.requireNonNull(plan);Objects.requireNonNull(preflight);lanes=List.copyOf(lanes);
            Objects.requireNonNull(outcome);Objects.requireNonNull(effectEvidence);}
    }
    /** Installed only at the actual D08/D10 observed guard/actor/token boundary.
     * Verify actual run/profile/region/generation/start ordering, resource holds,
     * all active guards and lifetime of the lease, each exact lane receipt and
     * actual terminal disposition. This method does not perform a memory access. */
    interface MemoryEvidenceAuthority {void verify(MemoryPlan plan,MemoryObservation observation);}
    /** Projection for the downstream exact DP07 carrier. UNKNOWN contains no
     * executable partial vector. The actual observed lane evidence remains D19. */
    record MemoryOutcome(OutcomeKind kind,Vector completedValue,List<LaneObservation> partial,
                         ForeignError error,TokenReceipt token,R8EvidenceStore.ContentRef evidence){
        MemoryOutcome{partial=List.copyOf(partial);}
    }
    static MemoryOutcome projectMemoryOutcome(MemoryPlan plan,MemoryObservation observation,MemoryEvidenceAuthority authority){
        Objects.requireNonNull(plan);Objects.requireNonNull(observation);
        if(authority==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual vector memory observation authority unavailable");
        require(observation.plan()==plan,"Actual memory observation belongs to another plan");
        require(observation.effectEvidence().present()&&observation.preflight().evidence().present(),"Actual vector memory evidence unavailable");
        authority.verify(plan,observation);
        VectorPreflight preflight=observation.preflight();
        List<Integer> activeLanes=plan.accesses().stream().map(LaneAccess::lane).toList();
        if(preflight.state()==GuardState.READY){
            require(plan.hasActive()&&preflight.validatedActiveLanes().equals(activeLanes)&&preflight.baseAlignmentObserved()
                    &&preflight.leaseHeldThroughAccess(),"All active lane preflight/held lease must precede access");
            require(plan.accesses().stream().allMatch(LaneAccess::offsetFitsU64),"Actual guarded lane relative offset overflow");
        }else if(preflight.state()==GuardState.NO_ACTIVE){
            require(!plan.hasActive()&&preflight.validatedActiveLanes().isEmpty()&&!preflight.baseAlignmentObserved()
                    &&!preflight.leaseHeldThroughAccess(),"All-inactive access cannot check base or memory");
        }
        require(observation.lanes().size()==plan.vectorType().laneCount(),"Actual vector lane evidence population differs");
        boolean interrupted=false,anyStarted=false,anyUnknown=false,anyProgress=false,allComplete=true;
        for(int lane=0;lane<observation.lanes().size();lane++){
            LaneObservation actual=observation.lanes().get(lane);same(lane,actual.lane(),"Actual observed lane order");
            if(!plan.active().get(lane)){
                require(actual.state()==LaneState.INACTIVE&&actual.start()==StartState.NO&&actual.actualBytes()==null&&actual.observedValue()==null,
                        "Inactive lane has actual access, bytes or observed value");
                continue;
            }
            require(actual.state()!=LaneState.INACTIVE&&actual.evidence().present(),"Active lane lacks actual state/evidence");
            BigInteger bytes=actual.actualBytes();
            if(bytes!=null)require(bytes.signum()>=0&&bytes.compareTo(plan.layout().valueBytes())<=0,"Actual lane byte count outside exact transfer extent");
            if(interrupted)require(actual.state()==LaneState.NOT_STARTED&&actual.start()==StartState.NO,"No dispatch after first interrupted active lane");
            switch(actual.state()){
                case NOT_STARTED -> {
                    require(actual.start()==StartState.NO&&bytes==null&&actual.observedValue()==null,"Unstarted lane cannot have actual bytes/value");
                    interrupted=true;allComplete=false;
                }
                case COMPLETE -> {
                    require(actual.start()==StartState.YES&&plan.layout().valueBytes().equals(bytes),"Complete actual lane requires exact observed full bytes");
                    if(plan.access()==Access.LOAD){
                        require(actual.observedValue()!=null,"Complete load lane lacks actual observed scalar");
                        same(plan.vectorType().laneType(),actual.observedValue().type(),"Actual complete loaded scalar type");
                    }else require(actual.observedValue()==null,"Store lane cannot fabricate a loaded scalar");
                    anyStarted=true;anyProgress=true;
                }
                case PARTIAL -> {
                    require(actual.start()==StartState.YES&&actual.observedValue()==null,"Partial lane needs observed start and no full scalar");
                    if(bytes!=null)require(bytes.compareTo(plan.layout().valueBytes())<0,"A partial lane cannot report a full transfer");
                    anyStarted=true;anyProgress|=bytes==null||bytes.signum()>0;interrupted=true;allComplete=false;
                }
                case UNKNOWN -> {
                    require(actual.start()!=StartState.NO&&actual.observedValue()==null,"Unknown lane state needs unresolved start/effect and no scalar");
                    anyStarted=true;anyUnknown=true;interrupted=true;allComplete=false;
                }
                case INACTIVE -> throw mismatch("Unexpected inactive active-lane observation");
            }
        }
        OutcomeKind outcome=observation.outcome();
        if(anyUnknown&&outcome!=OutcomeKind.UNKNOWN)throw mismatch("Unresolved active lane commitment cannot produce a known outcome");
        if(anyStarted&&preflight.state()!=GuardState.READY&&outcome!=OutcomeKind.UNKNOWN)
            throw mismatch("Started lane without actual all-active preflight can only preserve unknown/violation evidence");
        if(plan.mode()==BoundaryMode.MANAGED){
            require(observation.token()==null&&observation.error()==null,"Managed vector operation has no external effect token/error carrier");
            require(Set.of(OutcomeKind.COMPLETED,OutcomeKind.TRAP,OutcomeKind.BLOCKED,OutcomeKind.REJECTED,OutcomeKind.UNKNOWN).contains(outcome),
                    "Ordinary vector access cannot publish a partial/foreign result");
        }else{
            validateToken(plan,observation,anyStarted);
            if(Set.of(OutcomeKind.COMPLETED,OutcomeKind.KNOWN_ERROR,OutcomeKind.PARTIAL,OutcomeKind.NOT_STARTED).contains(outcome))
                require(preflight.resultCarrierReserved(),"Known external result requires pre-reserved exact result carrier");
        }
        Vector value=null;List<LaneObservation> partial=List.of();
        switch(outcome){
            case COMPLETED -> {
                require(allComplete&&!anyUnknown&&observation.error()==null&&
                        (plan.hasActive()?preflight.state()==GuardState.READY:preflight.state()==GuardState.NO_ACTIVE),
                        "Completed vector operation lacks exact complete active lane/guard evidence");
                if(plan.access()==Access.LOAD){
                    List<Scalar> lanes=new ArrayList<>();
                    for(int lane=0;lane<plan.vectorType().laneCount();lane++)lanes.add(plan.active().get(lane)?
                            observation.lanes().get(lane).observedValue():plan.inactiveValue(lane));
                    value=new Vector(plan.vectorType(),lanes);
                }
            }
            case NOT_STARTED -> {
                require(plan.mode()==BoundaryMode.EXTERNAL&&plan.hasActive()&&!anyStarted&&observation.error()!=null,
                        "Typed NOT_STARTED requires proven no-dispatch active external failure");
                require(preflight.state()==GuardState.KNOWN_FAILURE||preflight.state()==GuardState.READY,"Typed prestart foreign error requires admitted actual guard");
                if(preflight.state()==GuardState.KNOWN_FAILURE)
                    require(Set.of(ForeignError.EXTENT,ForeignError.ALIGNMENT,ForeignError.INVALID_REGION).contains(observation.error()),
                            "Known prestart active-lane guard maps only to exact extent/alignment/region error");
                require(observation.error()!=ForeignError.PERMISSION&&observation.error()!=ForeignError.RESOURCE,
                        "Hard authority/resource refusal is not a typed provider outcome");
            }
            case KNOWN_ERROR -> require(plan.mode()==BoundaryMode.EXTERNAL&&anyStarted&&!anyUnknown&&observation.error()!=null
                            &&(!anyProgress||allComplete),
                    "Known foreign error needs an exact known effect; a known incomplete progress prefix requires the partial carrier");
            case PARTIAL -> {
                require(plan.mode()==BoundaryMode.EXTERNAL&&anyStarted&&!anyUnknown&&anyProgress&&!allComplete,
                        "Partial vector carrier requires actual known partial progress");
                partial=observation.lanes();
            }
            case UNKNOWN -> {
                require(observation.error()==null,"Unresolved commitment cannot manufacture ForeignError or executable progress");
            }
            case TRAP,BLOCKED,REJECTED -> {
                require(!anyStarted&&observation.error()==null,"Hard prestart refusal/trap cannot hide actual partial effects");
                if(outcome==OutcomeKind.TRAP)require(preflight.state()==GuardState.RACE_TRAP||plan.mode()==BoundaryMode.MANAGED
                        &&preflight.state()==GuardState.KNOWN_FAILURE,"Actual race/managed prestart trap evidence differs");
                else require(preflight.state()==GuardState.HARD_STOP,"Hard authority/resource stop evidence differs");
            }
        }
        return new MemoryOutcome(outcome,value,partial,observation.error(),observation.token(),observation.effectEvidence());
    }
    private static void validateToken(MemoryPlan plan,MemoryObservation observation,boolean anyStarted){
        TokenReceipt actual=observation.token();
        require(actual!=null&&actual.evidence().present(),"Actual external token transition evidence required");
        same(plan.boundary().effectDomainId(),actual.domain(),"External continuation effect domain");
        same(plan.boundary().tokenValueId(),actual.inputIdentity(),"Actual original external token identity");
        switch(observation.outcome()){
            case COMPLETED,NOT_STARTED -> {
                if(!anyStarted)require(actual.transfer()==TokenTransfer.ORIGINAL_AVAILABLE&&Objects.equals(actual.inputIdentity(),actual.outputIdentity()),
                        "No-effect external completion must move the original exact AVAILABLE token once");
                else successorOrClosed(actual);
            }
            case KNOWN_ERROR,PARTIAL -> successorOrClosed(actual);
            case UNKNOWN -> require(actual.transfer()==TokenTransfer.CLOSED&&actual.outputIdentity()==null,"Unknown commitment freezes continuation CLOSED");
            case TRAP,BLOCKED,REJECTED -> require(actual.transfer()==TokenTransfer.UNCHANGED&&actual.outputIdentity()==null,
                    "Hard prestart stop must preserve original unconsumed token");
        }
    }
    private static void successorOrClosed(TokenReceipt token){
        if(token.transfer()==TokenTransfer.CLOSED){require(token.outputIdentity()==null,"Closed continuation has no token");return;}
        require(token.transfer()==TokenTransfer.SUCCESSOR_AVAILABLE&&nonempty(token.outputIdentity())&&!Objects.equals(token.inputIdentity(),token.outputIdentity()),
                "Known started effect continuation requires actual distinct live successor or proven CLOSED");
    }
}
