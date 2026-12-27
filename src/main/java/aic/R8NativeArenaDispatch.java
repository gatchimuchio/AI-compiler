package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.*;
import java.math.BigInteger;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/** Accepted allocation/reference operations connected directly to the generated native arena body. */
final class R8NativeArenaDispatch {
    interface Observation {
        void allocation(R8WordBuilder builder,Node node,R8NativeArenaAllocator.Allocation actual,Label unknown);
        void retirement(R8WordBuilder builder,Node node,R8NativeArenaAllocator.Retirement actual,Label unknown);
        void derived(R8WordBuilder builder,Node node,Reg original,Reg derived,Label unknown);
    }
    /** Actual provider backing/table growth producer; a bound success admits a repeat of an unstarted allocation attempt only.
     * Result codes: 0 established new capacity, 1 LIMIT, 2 EXHAUSTED, 3 known UNAVAILABLE, 4 UNKNOWN, 5 BLOCKED. */
    interface Growth {
        Reg grow(R8WordBuilder builder,R8NativeArenaAllocator.Runtime runtime,Node original,Label unknown);
    }
    record RuntimeBinding(R8NativeArenaAllocator.Runtime runtime,Environment managed,Observation observation,Growth growth){
        RuntimeBinding {
            Objects.requireNonNull(runtime);Objects.requireNonNull(managed);Objects.requireNonNull(observation);
            if(!runtime.context().equals(managed.context())||!runtime.actor().equals(managed.actor())||!runtime.scope().equals(managed.scope()))
                throw invalid("Actual arena actor/context does not match accepted managed context");
        }
    }
    private R8NativeArenaDispatch(){}
    static boolean supports(Node node,List<Type> operands){
        if(Set.of("alloc","free","ref.offset","ref.index","ref.addr.field").contains(node.opId()))return true;
        return node.opId().equals("ref.subobject")&&!operands.isEmpty()&&!"SHARED_SYNC".equals(operands.get(0).field("ownership"));
    }
    static Reg emit(R8WordBuilder b,Node node,List<ValueShape> operands,ValueShape result,RuntimeBinding actual,Label unknown){
        if(!supports(node,operands.stream().map(ValueShape::type).toList()))throw invalid("Native arena operation instance requires a different exact domain");
        return switch(node.opId()){
            case "alloc"->allocation(b,node,operands,result,actual,unknown);
            case "free"->retirement(b,node,operands,actual,unknown);
            default->derive(b,node,operands,result,actual,unknown);
        };
    }
    private static AicException invalid(String reason){return R8NativeGuardLowering.invalid(reason);}
    private static String attr(Node n,String key){return R8TypedCore.text(n.attributes(),key);}
    private static Type member(Graph graph,Type variant,String id){
        Component c=variant.components().stream().filter(m->m.id().equals(id)).findFirst().orElseThrow(()->invalid("Exact adopted result alternative absent"));
        return c.typeId()==null?null:graph.types().get(c.typeId());
    }
    private static BigInteger tag(Type type,String id){return type.components().stream().filter(c->c.id().equals(id)).map(Component::tag).findFirst().orElseThrow(()->invalid("Exact adopted allocation tag absent"));}
    private static void emitTag(R8WordBuilder b,ValueShape shape,List<String> activeParents,BigInteger value){
        boolean present=false;
        for(Piece p:shape.pieces()){
            List<R8LegalIR.PathStep> path=p.path();if(path.size()!=activeParents.size()+1)continue;
            boolean match=true;for(int i=0;i<activeParents.size();i++)if(!path.get(i).kind().equals("VARIANT_PAYLOAD")||!path.get(i).id().equals(activeParents.get(i)))match=false;
            if(!match||!path.get(path.size()-1).kind().equals("VARIANT_TAG"))continue;
            // Adopted ErrorResult and AllocError both use one u8 tag, at their exact planned offset.
            if(p.bitWidth()!=8)throw invalid("Unexpected allocation-result tag width");
            b.literal(p.register(),value);present=true;
        }
        if(!present)throw invalid("Actual tag piece absent from allocation-result frame");
    }
    private static void allocatedResult(R8WordBuilder b,ValueShape result,boolean errorResult,Reg descriptor,Graph graph){
        if(!errorResult){b.move(result.single(),descriptor);return;}
        emitTag(b,result,List.of(),tag(result.type(),"OK"));
        int count=0;for(Piece p:result.pieces())if(p.path().size()==1&&p.path().get(0).kind().equals("VARIANT_PAYLOAD")&&p.path().get(0).id().equals("OK")){
            if(p.bitWidth()!=64)throw invalid("Exact owner-reference result piece differs");b.move(p.register(),descriptor);count++;
        }if(count!=1)throw invalid("Exact allocation OK reference payload absent");
    }
    private static void allocationError(R8WordBuilder b,ValueShape result,boolean typed,String error,String trap,Graph graph,Reg status,Label done){
        if(!typed){b.trap(trap,null);return;}
        emitTag(b,result,List.of(),tag(result.type(),"ERROR"));
        Type errorType=member(graph,result.type(),"ERROR");
        emitTag(b,result,List.of("ERROR"),tag(errorType,error));b.literal(status,0);b.jump(done);
    }
    private static boolean rawZero(Graph graph,Type type){
        return switch(type.kind()){
            case BOOL,INT,FLOAT,VOID->true;
            case ARRAY,VECTOR->rawZero(graph,graph.types().get(type.elementTypeId()));
            case RECORD,TUPLE->type.components().stream().allMatch(c->rawZero(graph,graph.types().get(c.typeId())));
            default->false;
        };
    }
    private static Reg allocation(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,RuntimeBinding binding,Label unknown){
        Graph graph=binding.managed().graph();boolean typed=attr(node,"failure_mode").equals("RETURN_ERROR");
        Type reference=typed?member(graph,result.type(),"OK"):result.type(),pointee=graph.types().get(attr(node,"type"));
        if(reference==null||reference.kind()!=TypeKind.REFERENCE||pointee==null||!reference.referentTypeId().equals(pointee.id())||
                !reference.field("ownership").equals("OWNER")||values.size()!=2)throw invalid("Actual accepted allocation input/result shape differs");
        var layout=binding.managed().layouts().get(pointee.id());
        R8NativeArenaAllocator.Request request=new R8NativeArenaAllocator.Request(attr(node,"kind"),
                binding.managed().index(b,reference),binding.managed().index(b,pointee),values.get(0).single(),values.get(1).single(),
                layout.alignment().longValueExact(),layout.size().longValueExact(),R8TypedCore.bool(node.attributes(),"zero_init"),rawZero(graph,pointee));
        Label attempt=b.label("alloc-attempt"),growth=b.label("alloc-capacity-growth"),badAlignment=b.label("alloc-bad-align"),overflow=b.label("alloc-size-overflow"),done=b.label("alloc-return");
        Reg status=b.fresh();b.mark(attempt);
        R8NativeArenaAllocator.Allocation actual=R8NativeArenaAllocator.allocate(b,binding.runtime(),request,growth,badAlignment,overflow,unknown);
        binding.observation().allocation(b,node,actual,unknown);allocatedResult(b,result,typed,actual.descriptorId(),graph);
        b.literal(status,0);b.jump(done);
        b.mark(badAlignment);allocationError(b,result,typed,"ALIGNMENT","REFERENCE_ALIGNMENT_FAILURE",graph,status,done);
        b.mark(overflow);allocationError(b,result,typed,"SIZE_OVERFLOW","SIZE_OVERFLOW",graph,status,done);
        b.mark(growth);
        if(binding.growth()==null){b.literal(status,3);b.jump(done);}
        else {
            Reg reply=binding.growth().grow(b,binding.runtime(),node,unknown);
            b.branchZero(reply,attempt);
            Label exhausted=b.label("alloc-provider-exhausted"),unavailable=b.label("alloc-provider-unavailable"),blocked=b.label("alloc-provider-blocked"),unresolved=b.label("alloc-provider-unknown");
            b.branchZero(R8NativeGuardLowering.eq(b,reply,b.literal(1)),exhausted);allocationError(b,result,typed,"LIMIT","RESOURCE_LIMIT",graph,status,done);
            b.mark(exhausted);b.branchZero(R8NativeGuardLowering.eq(b,reply,b.literal(2)),unavailable);allocationError(b,result,typed,"EXHAUSTED","ALLOCATOR_ERROR",graph,status,done);
            b.mark(unavailable);b.branchZero(R8NativeGuardLowering.eq(b,reply,b.literal(3)),blocked);allocationError(b,result,typed,"UNAVAILABLE","ALLOCATOR_ERROR",graph,status,done);
            b.mark(blocked);b.branchZero(R8NativeGuardLowering.eq(b,reply,b.literal(5)),unresolved);b.literal(status,3);b.jump(done);
            b.mark(unresolved);b.jump(unknown);
        }
        b.mark(done);return status;
    }
    private static void growth(R8WordBuilder b,Node node,RuntimeBinding binding,Label attempt,Label unknown){
        if(binding.growth()==null){b.status(3);return;}
        Reg reply=binding.growth().grow(b,binding.runtime(),node,unknown);b.branchZero(reply,attempt);
        Label exhausted=b.label("metadata-provider-exhausted"),blocked=b.label("metadata-provider-blocked"),unresolved=b.label("metadata-provider-unknown");
        b.branchZero(R8NativeGuardLowering.eq(b,reply,b.literal(1)),exhausted);b.trap("RESOURCE_LIMIT",null);
        b.mark(exhausted);b.branchZero(R8NativeGuardLowering.eq(b,reply,b.literal(2)),blocked);b.status(3);
        b.mark(blocked);b.branchZero(R8NativeGuardLowering.eq(b,reply,b.literal(3)),unresolved);b.status(3);
        b.mark(unresolved);b.branchZero(R8NativeGuardLowering.eq(b,reply,b.literal(5)),unknown);b.status(3);
    }
    private static Reg retirement(R8WordBuilder b,Node node,List<ValueShape> values,RuntimeBinding binding,Label unknown){
        if(values.size()!=1||values.get(0).type().kind()!=TypeKind.REFERENCE||!"OWNER".equals(values.get(0).type().field("ownership")))throw invalid("Accepted whole owner free required");
        ValueShape ref=values.get(0);Label attempt=b.label("free-attempt"),grow=b.label("free-capacity-growth"),stale=b.label("free-stale-reference"),doubleFree=b.label("free-double"),nonbase=b.label("free-non-base"),
                owner=b.label("free-not-owner"),borrow=b.label("free-active-borrow"),done=b.label("free-complete");
        b.mark(attempt);
        Reg descriptor=ref.single();
        Label notNull=b.label("free-non-null");b.branchZero(R8NativeGuardLowering.eq(b,descriptor,b.literal(0)),notNull);b.trap("NULL_REFERENCE",null);b.mark(notNull);
        R8NativeArenaAllocator.Retirement actual=R8NativeArenaAllocator.free(b,binding.runtime(),descriptor,binding.managed().index(b,ref.type()),grow,stale,doubleFree,nonbase,owner,borrow,unknown,unknown);
        binding.observation().retirement(b,node,actual,unknown);b.jump(done);
        b.mark(grow);growth(b,node,binding,attempt,unknown);
        b.mark(stale);b.trap("STALE_REFERENCE",null);b.mark(doubleFree);b.trap("DOUBLE_FREE",null);b.mark(nonbase);b.trap("INVALID_ALLOCATION",null);
        b.mark(owner);b.trap("REFERENCE_OWNERSHIP_FAILURE",null);b.mark(borrow);b.trap("REFERENCE_BORROW_CONFLICT",null);
        b.mark(done);return b.literal(0);
    }
    private static Reg derive(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,RuntimeBinding binding,Label unknown){
        Type source=values.get(0).type(),target=result.type();Graph graph=binding.managed().graph();
        if(source.kind()!=TypeKind.REFERENCE||target.kind()!=TypeKind.REFERENCE)throw invalid("Exact derived reference operands/result required");
        R8NativeArenaAllocator.DeriveKind kind=switch(node.opId()){
            case "ref.offset"->R8NativeArenaAllocator.DeriveKind.OFFSET;case "ref.index"->R8NativeArenaAllocator.DeriveKind.INDEX;
            case "ref.subobject"->R8NativeArenaAllocator.DeriveKind.SUBOBJECT;case "ref.addr.field"->R8NativeArenaAllocator.DeriveKind.FIELD;
            default->throw invalid("Unsupported exact derivation");
        };
        long rights=switch(target.field("rights")){case "RO"->1;case "RW"->3;default->throw invalid("Invalid target checked-reference rights");};
        Type sourcePointee=graph.types().get(source.referentTypeId()),targetPointee=graph.types().get(target.referentTypeId());
        Reg amount=kind==R8NativeArenaAllocator.DeriveKind.FIELD?null:values.get(1).single(),count=kind==R8NativeArenaAllocator.DeriveKind.SUBOBJECT?values.get(2).single():null;
        String field=kind==R8NativeArenaAllocator.DeriveKind.FIELD?attr(node,"field_id"):null;
        long stride=binding.managed().layouts().get(sourcePointee.id()).stride().longValueExact();
        R8NativeArenaAllocator.DeriveRequest request=new R8NativeArenaAllocator.DeriveRequest(kind,values.get(0).single(),
                binding.managed().index(b,source),binding.managed().index(b,sourcePointee),binding.managed().index(b,target),binding.managed().index(b,targetPointee),
                rights,amount,count,null,field,stride);
        Label attempt=b.label("derive-attempt"),grow=b.label("derive-capacity-growth"),range=b.label("derive-range"),overflow=b.label("derive-overflow"),stale=b.label("derive-stale"),nonnull=b.label("derive-nonnull"),done=b.label("derive-complete");
        b.mark(attempt);b.branchZero(R8NativeGuardLowering.eq(b,values.get(0).single(),b.literal(0)),nonnull);b.trap("NULL_REFERENCE",null);b.mark(nonnull);
        Reg actual=R8NativeArenaAllocator.derive(b,binding.runtime(),request,grow,range,overflow,stale,unknown);
        binding.observation().derived(b,node,values.get(0).single(),actual,unknown);b.move(result.single(),actual);b.jump(done);
        b.mark(grow);growth(b,node,binding,attempt,unknown);
        b.mark(range);b.trap(switch(kind){case FIELD->"STALE_OR_OUT_OF_BOUNDS_REFERENCE";case INDEX->"INDEX_RANGE";default->"MEMORY_RANGE_FAILURE";},null);
        b.mark(overflow);b.trap(kind==R8NativeArenaAllocator.DeriveKind.FIELD?"STALE_OR_OUT_OF_BOUNDS_REFERENCE":"OFFSET_OVERFLOW",null);
        b.mark(stale);b.trap(kind==R8NativeArenaAllocator.DeriveKind.FIELD?"STALE_OR_OUT_OF_BOUNDS_REFERENCE":"STALE_REFERENCE",null);
        b.mark(done);return b.literal(0);
    }
}
