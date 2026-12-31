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
        void preflight(R8WordBuilder b,Node node,int maximumReceipts,Label unavailable,Label unknown);
        void finished(R8WordBuilder b,Node node,Label unknown);
        void allocation(R8WordBuilder builder,Node node,R8NativeArenaAllocator.Allocation actual,Label unknown);
        void retirement(R8WordBuilder builder,Node node,R8NativeArenaAllocator.Retirement actual,Label unknown);
        void derived(R8WordBuilder builder,Node node,Reg original,Reg derived,Label unknown);
        void leaseTransition(R8WordBuilder builder,Node node,R8NativeArenaAllocator.LeaseTransition actual,Label unknown);
        void dynamicOwnerTransition(R8WordBuilder builder,Node node,R8NativeDynamicLowering.OwnerTransition actual,Label unknown);
    }
    /** Actual provider backing/table growth producer; a bound success admits a repeat of an unstarted allocation attempt only.
     * Result codes: 0 established new capacity, 1 LIMIT, 2 EXHAUSTED, 3 known UNAVAILABLE, 4 UNKNOWN, 5 BLOCKED. */
    interface Growth {
        Reg grow(R8WordBuilder builder,R8NativeArenaAllocator.Runtime runtime,Node original,Label unknown);
    }
    /** Actual actor, nominal recipient and D11 synchronization producer. Direct owner start is retained under the unchanged gates. */
    interface OwnershipAuthority {
        R8NativeDirectOwnerTransfer.Reservation prepareOwnerTransfer(R8WordBuilder builder,R8NativeArenaAllocator.Runtime runtime,
                                                              Node node,ValueShape source,ValueShape recipient,long sourceSite,Label unavailable,Label unknown);
        R8NativeDirectOwnerTransfer.Started ownerTransferStarted(R8WordBuilder builder,Node node,R8NativeDirectOwnerTransfer.Reservation reservation,Label notStarted,Label unknown);
        R8NativeDirectOwnerTransfer.Completed ownerTransferred(R8WordBuilder builder,Node node,R8NativeDirectOwnerTransfer.Reservation reservation,R8NativeDirectOwnerTransfer.Outcome actual,Label unknown);
        R8NativeDirectOwnerTransfer.NotStarted ownerTransferNotStarted(R8WordBuilder builder,Node node,R8NativeDirectOwnerTransfer.Reservation reservation,Label unknown);
        void ownerTransferUnresolved(R8WordBuilder builder,Node node,R8NativeDirectOwnerTransfer.Reservation reservation);
        R8NativeArenaAllocator.ShareGrant prepareShare(R8WordBuilder builder,R8NativeArenaAllocator.Runtime runtime,Node node,
                                                      ValueShape source,ValueShape capability,ValueShape result,Label unavailable,Label unknown);
        void shareCommitted(R8WordBuilder builder,Node node,R8NativeArenaAllocator.ShareGrant grant,R8NativeArenaAllocator.ShareTransition actual,Label unknown);
        void shareNotStarted(R8WordBuilder builder,Node node,R8NativeArenaAllocator.ShareGrant grant,Label unknown);
        R8NativeArenaAllocator.SharedUseGrant prepareSharedUse(R8WordBuilder builder,R8NativeArenaAllocator.Runtime runtime,Node node,List<ValueShape> values,
                                                               ValueShape result,Label unavailable,Label unknown);
        void sharedViewCommitted(R8WordBuilder builder,Node node,R8NativeArenaAllocator.SharedUseGrant grant,R8NativeArenaAllocator.SharedViewTransition actual,Label unknown);
        void sharedViewNotStarted(R8WordBuilder builder,Node node,R8NativeArenaAllocator.SharedUseGrant grant,Label unknown);
        R8NativeArenaAllocator.SharedRetirementGrant prepareSharedRelease(R8WordBuilder builder,R8NativeArenaAllocator.Runtime runtime,Node node,
                                                                          ValueShape control,Label unavailable,Label unknown);
        void sharedReleaseCommitted(R8WordBuilder builder,Node node,R8NativeArenaAllocator.SharedRetirementGrant grant,R8NativeArenaAllocator.ShareRetirement actual,Label unknown);
        void sharedReleaseNotStarted(R8WordBuilder builder,Node node,R8NativeArenaAllocator.SharedRetirementGrant grant,Label unknown);
    }
    /** Actual charged scratch and observation authority for a same-actor nonfailing managed retirement forest. */
    interface RetirementAuthority {
        R8NativeContainedRetirement.Reservation prepare(R8WordBuilder builder,R8NativeArenaAllocator.Runtime runtime,Node node,List<ValueShape> operands,Label unavailable,Label unknown);
        void committed(R8WordBuilder builder,Node node,R8NativeContainedRetirement.Reservation reservation,Reg count,R8NativeDynamicLowering.OwnerTransition actual,Label unknown);
        void notStarted(R8WordBuilder builder,Node node,R8NativeContainedRetirement.Reservation reservation,Label unknown);
        void unresolved(R8WordBuilder builder,Node node,R8NativeContainedRetirement.Reservation reservation,Label unknown);
    }
    record RuntimeBinding(R8NativeArenaAllocator.Runtime runtime,Environment managed,Observation observation,Growth growth,OwnershipAuthority ownership,RetirementAuthority retirement,R8NativeAggregateMemory.DynamicAuthority dynamicCarriers,R8NativeDynamicRace.Authority dynamicRace){
        RuntimeBinding(R8NativeArenaAllocator.Runtime runtime,Environment managed,Observation observation,Growth growth){this(runtime,managed,observation,growth,null,null,null,null);}
        RuntimeBinding(R8NativeArenaAllocator.Runtime runtime,Environment managed,Observation observation,Growth growth,OwnershipAuthority ownership){this(runtime,managed,observation,growth,ownership,null,null,null);}
        RuntimeBinding(R8NativeArenaAllocator.Runtime runtime,Environment managed,Observation observation,Growth growth,OwnershipAuthority ownership,RetirementAuthority retirement){this(runtime,managed,observation,growth,ownership,retirement,null,null);}
        RuntimeBinding(R8NativeArenaAllocator.Runtime runtime,Environment managed,Observation observation,Growth growth,OwnershipAuthority ownership,RetirementAuthority retirement,R8NativeAggregateMemory.DynamicAuthority dynamicCarriers){this(runtime,managed,observation,growth,ownership,retirement,dynamicCarriers,null);}
        RuntimeBinding {
            Objects.requireNonNull(runtime);Objects.requireNonNull(managed);Objects.requireNonNull(observation);
            if(!runtime.context().equals(managed.context())||!runtime.actor().equals(managed.actor())||!runtime.scope().equals(managed.scope()))
                throw invalid("Actual arena actor/context does not match accepted managed context");
        }
    }
    private R8NativeArenaDispatch(){}
    private static final Set<String> IMMUTABLE=Set.of("bytes.construct","bytes.concat","bytes.insert","bytes.slice",
            "string.from_codepoints","string.concat","string.slice_codepoints","string.insert_codepoint","string.to_c_bytes",
            "string.from_c_bytes","string.from_bytes","string.to_bytes","string.utf8_refresh");
    static boolean supports(Node node,List<Type> operands){
        if(IMMUTABLE.contains(node.opId()))return true;
        if(Set.of("alloc","free","ref.offset","ref.index","ref.addr.field","ref.subobject","ref.borrow.read","ref.borrow.write","ref.owner.transfer","ref.share.sync").contains(node.opId()))return true;
        return node.opId().equals("ref.borrow.release")&&!operands.isEmpty()&&Set.of("BORROW_READ","BORROW_WRITE","SHARED_SYNC").contains(operands.get(0).field("ownership"));
    }
    static boolean supports(Graph graph,Node node,List<Type> operands){
        return supports(node,operands)||R8NativeDynamicLowering.supports(graph,node,operands);
    }
    static Reg emit(R8WordBuilder b,Node node,List<ValueShape> operands,ValueShape result,RuntimeBinding actual,long sourceSite,Label unknown){
        if(!supports(actual.managed().graph(),node,operands.stream().map(ValueShape::type).toList()))throw invalid("Native arena operation instance requires a different exact domain");
        Label unavailable=b.label("source-memory-evidence-capacity"),done=b.label("source-memory-evidence-finished");Reg status=b.fresh();
        actual.observation().preflight(b,node,node.opId().startsWith("dynamic_array.")?3:1,unavailable,unknown);
        Reg observed;
        if(IMMUTABLE.contains(node.opId()))observed=immutable(b,node,operands,result,actual,unknown);
        else if(node.opId().equals("dynamic_array.get"))observed=R8NativeDynamicRace.get(b,node,operands,result,actual,sourceSite,unknown);
        else if(R8NativeDynamicLowering.supports(actual.managed().graph(),node,operands.stream().map(ValueShape::type).toList()))
            observed=dynamic(b,node,operands,result,actual,sourceSite,unknown);
        else observed=switch(node.opId()){
            case "alloc"->allocation(b,node,operands,result,actual,unknown);
            case "free"->retirement(b,node,operands,actual,unknown);
            case "ref.borrow.read","ref.borrow.write"->lease(b,node,operands,result,actual,unknown);
            case "ref.borrow.release"->operands.get(0).type().field("ownership").equals("SHARED_SYNC")?sharedRelease(b,node,operands.get(0),actual,unknown):lease(b,node,operands,result,actual,unknown);
            case "ref.owner.transfer"->ownerTransfer(b,node,operands,result,actual,sourceSite,unknown);
            case "ref.share.sync"->share(b,node,operands,result,actual,unknown);
            default->Set.of("ATOMIC","MUTEX_PROTECTED").contains(operands.get(0).type().field("access_mode"))?
                    sharedUse(b,node,operands,result,actual,unknown):derive(b,node,operands,result,actual,unknown);
        };
        actual.observation().finished(b,node,unknown);b.move(status,observed);b.jump(done);
        b.mark(unavailable);b.literal(status,3);b.mark(done);return status;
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
    private static Reg allocation(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,RuntimeBinding binding,Label unknown){
        Graph graph=binding.managed().graph();boolean typed=attr(node,"failure_mode").equals("RETURN_ERROR");
        Type reference=typed?member(graph,result.type(),"OK"):result.type(),pointee=graph.types().get(attr(node,"type"));
        if(reference==null||reference.kind()!=TypeKind.REFERENCE||pointee==null||!reference.referentTypeId().equals(pointee.id())||
                !reference.field("ownership").equals("OWNER")||values.size()!=2)throw invalid("Actual accepted allocation input/result shape differs");
        var layout=binding.managed().layouts().get(pointee.id());
        boolean zeroInit=R8TypedCore.bool(node.attributes(),"zero_init");
        var zero=zeroInit||pointee.kind()==TypeKind.VECTOR?R8NativeCellLowering.zeroPlan(binding.managed(),pointee):null;
        R8NativeArenaAllocator.Request request=new R8NativeArenaAllocator.Request(attr(node,"kind"),
                binding.managed().index(b,reference),binding.managed().index(b,pointee),values.get(0).single(),values.get(1).single(),
                layout.alignment().longValueExact(),layout.size().longValueExact(),zeroInit,false,zero,zero==null?null:binding.managed());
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
    private static Reg immutable(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,RuntimeBinding binding,Label unknown){
        if(result.type().kind()!=TypeKind.BYTES&&result.type().kind()!=TypeKind.STRING)throw invalid("Exact immutable result required");
        Label attempt=b.label("immutable-attempt"),grow=b.label("immutable-growth"),range=b.label("immutable-range"),
                utf=b.label("immutable-utf8"),nul=b.label("immutable-nul"),bad=b.label("immutable-invalid"),
                empty=b.label("immutable-empty-result"),done=b.label("immutable-result");
        b.mark(attempt);
        R8NativeArenaAllocator.Runtime runtime=binding.runtime();
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(8),unknown);
        Reg directory=R8NativeGuardLowering.directory(b,runtime.context(),unknown),gate=R8NativeGuardLowering.directoryLock(b,directory);
        R8NativeGuardLowering.acquire(b,gate);
        var views=new java.util.ArrayList<R8NativeManagedLowering.ImmutableView>();
        var scalars=new java.util.ArrayList<Reg>();
        for(ValueShape v:values){
            if(v.type().kind()==TypeKind.BYTES||v.type().kind()==TypeKind.STRING)
                views.add(R8NativeManagedLowering.immutable(b,v,binding.managed(),directory,bad));
            else scalars.add(v.single());
        }
        boolean bytes=node.opId().startsWith("bytes."),toBytes=node.opId().equals("string.to_bytes");
        boolean cBytes=Set.of("string.to_c_bytes","string.from_c_bytes").contains(node.opId());
        var body=R8NativeImmutableLowering.measure(b,node,views,scalars,range,toBytes?bad:utf,nul);
        b.branchZero(body.length(),empty);
        R8NativeArenaAllocator.Allocation actual=R8NativeArenaAllocator.immutableLocked(b,runtime,directory,body,
                binding.managed().index(b,result.type()),result.type().kind().wire(),ids,grow,range,bad);
        R8NativeGuardLowering.release(b,gate);
        binding.observation().allocation(b,node,actual,unknown);
        b.move(result.word(0,64),actual.descriptorId());b.move(result.word(8,64),actual.size());b.jump(done);
        b.mark(empty);R8NativeGuardLowering.release(b,gate);b.literal(result.word(0,64),0);b.literal(result.word(8,64),0);b.jump(done);
        b.mark(grow);R8NativeGuardLowering.release(b,gate);growth(b,node,binding,attempt,unknown);
        b.mark(range);R8NativeGuardLowering.release(b,gate);b.trap(bytes?"BYTE_RANGE_OR_SIZE_LIMIT":toBytes?"RESOURCE_LIMIT":"INDEX_OR_SIZE_LIMIT",null);
        if(!bytes&&!toBytes){b.mark(utf);R8NativeGuardLowering.release(b,gate);b.trap("INVALID_UTF8_OR_SCALAR",null);}
        if(cBytes){b.mark(nul);R8NativeGuardLowering.release(b,gate);b.trap("EMBEDDED_OR_MISSING_NUL",null);}
        b.mark(bad);R8NativeGuardLowering.release(b,gate);b.jump(unknown);
        b.mark(done);return b.literal(0);
    }
    /** A private typed variadic pack uses the same charged managed arena and exact typed aggregate publication. */
    static void allocateVariadicPack(R8WordBuilder b,Node call,List<ValueShape> elements,ValueShape result,RuntimeBinding binding,Label blocked,Label unknown){
        if(!Set.of("call.direct","call.indirect","invoke").contains(call.opId())||result.type().kind()!=TypeKind.DYNAMIC_ARRAY)throw invalid("Exact private variadic dynamic pack required");
        Type element=binding.managed().graph().type(result.type().elementTypeId());if(element==null||element.kind()!=TypeKind.VARIANT||!R8NativeAggregateDynamic.supports(binding.managed().graph(),element)||elements.stream().anyMatch(v->!v.type().equals(element)))throw invalid("Variadic pack requires exact storable tagged elements");
        var layout=binding.managed().layouts().get(element.id());var runtime=binding.runtime();
        binding.observation().preflight(b,call,1,blocked,unknown);
        Label attempt=b.label("variadic-pack-attempt"),grow=b.label("variadic-pack-growth"),denied=b.label("variadic-pack-denied"),invalid=b.label("variadic-pack-unknown"),done=b.label("variadic-pack-materialized");
        Reg length=b.literal(elements.size());b.mark(attempt);Reg identities=R8NativeGuardLowering.checkedAdd(b,b.literal(8),R8NativeAggregateDynamic.reservePopulation(b,binding.managed().graph(),element,length,blocked),blocked);
        var reserved=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,identities,unknown);Reg directory=R8NativeGuardLowering.directory(b,runtime.context(),unknown),gate=R8NativeGuardLowering.directoryLock(b,directory);R8NativeGuardLowering.acquire(b,gate);
        var carriers=new R8NativeAggregateMemory.DynamicBinding(binding.dynamicCarriers(),call,denied);
        var actual=R8NativeArenaAllocator.aggregateDynamicNewLocked(b,runtime,directory,binding.managed().index(b,result.type()),length,length,layout.stride().longValueExact(),layout.alignment().longValueExact(),layout.size().longValueExact(),binding.managed().index(b,element),elements,binding.managed(),reserved,carriers,grow,denied,denied,invalid);
        R8NativeGuardLowering.release(b,gate);binding.observation().allocation(b,call,actual,unknown);b.move(result.word(0,64),actual.descriptorId());b.move(result.word(8,64),length);b.move(result.word(16,64),length);b.jump(done);
        b.mark(grow);R8NativeGuardLowering.release(b,gate);if(binding.growth()==null)b.jump(blocked);else{Reg response=binding.growth().grow(b,runtime,call,unknown);b.branchZero(response,attempt);Reg known=b.literal(0);for(int code:List.of(1,2,3,5))known=b.binary("OR",known,R8NativeGuardLowering.eq(b,response,b.literal(code)));b.branchZero(known,unknown);b.jump(blocked);}
        b.mark(denied);R8NativeGuardLowering.release(b,gate);b.jump(blocked);b.mark(invalid);R8NativeGuardLowering.release(b,gate);b.jump(unknown);b.mark(done);binding.observation().finished(b,call,unknown);
    }
    private static Reg dynamic(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,RuntimeBinding binding,long sourceSite,Label unknown){
        Label attempt=b.label("array-attempt"),grow=b.label("array-backing-growth"),range=b.label("array-index-range"),
                overflow=b.label("array-size-overflow"),conflict=b.label("array-lease-conflict"),
                bad=b.label("array-invalid-descriptor"),badInput=b.label("array-invalid-input"),done=b.label("array-result"),
                cleanupBlocked=b.label("array-managed-cleanup-unavailable"),reserveOverflow=b.label("array-reserved-size-overflow"),
                retirementUnavailable=b.label("array-retirement-scratch-unavailable"),carrierBlocked=b.label("array-carrier-scope-unavailable"),
                raceUnavailable=b.label("array-race-provider-unavailable"),raceLockedUnavailable=b.label("array-race-locked-unavailable"),raceConflict=b.label("array-race-conflict");
        Reg status=b.fresh();b.literal(status,0);
        b.mark(attempt);var runtime=binding.runtime();boolean create=node.opId().equals("dynamic_array.new"),
                mutate=Set.of("dynamic_array.set","dynamic_array.pop").contains(node.opId()),lengthChange=Set.of("dynamic_array.push","dynamic_array.resize").contains(node.opId()),
                borrow=node.opId().equals("dynamic_array.borrow_element");
        Type element=binding.managed().graph().type((create?result.type():values.get(0).type()).elementTypeId());
        boolean protectedElement=R8NativeManagedLowering.supportsProtectedLeaf(element);
        boolean aggregateElement=R8NativeAggregateDynamic.supports(binding.managed().graph(),element);
        var carriers=new R8NativeAggregateMemory.DynamicBinding(binding.dynamicCarriers(),node,carrierBlocked);
        boolean retirementSelected=(protectedElement||aggregateElement)&&element.linear()&&binding.retirement()!=null&&
                (node.opId().equals("dynamic_array.set")||node.opId().equals("dynamic_array.resize")&&values.size()==2);
        var elementLayout=binding.managed().layouts().get(element.id());
        long elementStride=elementLayout.stride().longValueExact(),elementSize=protectedElement||aggregateElement?elementLayout.size().longValueExact():elementStride;
        if((mutate||lengthChange)&&elementStride!=0&&binding.dynamicRace()==null){b.literal(status,3);return status;}
        R8NativeDynamicRace.Writer writer=mutate||lengthChange?new R8NativeDynamicRace.Writer(b,binding,node,sourceSite,elementStride,elementSize,raceUnavailable,unknown):null;
        Reg count=b.fresh();b.literal(count,create?8:mutate?1:lengthChange?9:10);
        if(protectedElement&&create)b.move(count,R8NativeGuardLowering.checkedAdd(b,count,R8NativeGuardLowering.checkedMultiply(b,values.get(0).single(),2,reserveOverflow),reserveOverflow));
        if(protectedElement&&lengthChange){
            Reg requested=node.opId().equals("dynamic_array.push")?R8NativeGuardLowering.checkedAdd(b,values.get(0).word(8,64),b.literal(1),reserveOverflow):values.get(1).single();
            Label reserveReady=b.label("array-identity-reserve-ready");b.branchZero(R8NativeGuardLowering.ult(b,values.get(0).word(16,64),requested),reserveReady);
            b.move(count,R8NativeGuardLowering.checkedAdd(b,count,R8NativeGuardLowering.checkedMultiply(b,requested,2,reserveOverflow),reserveOverflow));b.mark(reserveReady);
        }
        if(aggregateElement&&create)b.move(count,R8NativeGuardLowering.checkedAdd(b,count,R8NativeAggregateDynamic.reservePopulation(b,binding.managed().graph(),element,b.literal(values.size()-1),reserveOverflow),reserveOverflow));
        if(aggregateElement&&node.opId().equals("dynamic_array.set")){
            b.literal(count,3);b.move(count,R8NativeGuardLowering.checkedAdd(b,count,R8NativeAggregateDynamic.reservePopulation(b,binding.managed().graph(),element,b.literal(1),reserveOverflow),reserveOverflow));
        }
        if(aggregateElement&&lengthChange){
            Reg oldLength=values.get(0).word(8,64),requested=node.opId().equals("dynamic_array.push")?R8NativeGuardLowering.checkedAdd(b,oldLength,b.literal(1),reserveOverflow):values.get(1).single();
            Reg population=b.fresh();b.literal(population,0);Label noGrowth=b.label("aggregate-array-growth-reserve-ready"),within=b.label("aggregate-array-growth-in-place");
            b.branchZero(R8NativeGuardLowering.ult(b,oldLength,requested),noGrowth);
            b.branchZero(R8NativeGuardLowering.ult(b,values.get(0).word(16,64),requested),within);
            b.move(population,requested);b.jump(noGrowth);b.mark(within);b.move(population,R8NativeGuardLowering.checkedSubtract(b,requested,oldLength,reserveOverflow));b.mark(noGrowth);
            b.move(count,R8NativeGuardLowering.checkedAdd(b,count,R8NativeAggregateDynamic.reservePopulation(b,binding.managed().graph(),element,population,reserveOverflow),reserveOverflow));
        }
        var ids=create||mutate||lengthChange||borrow?R8NativeArenaAllocator.reserveIdentityRange(b,runtime,count,unknown):null;
        var reservation=retirementSelected?binding.retirement().prepare(b,runtime,node,values,retirementUnavailable,unknown):null;
        R8NativeArenaAllocator.IdentityRange retirementIds=null;
        if(retirementSelected){
            Reg identityCount=b.fresh();b.move(identityCount,reservation.owners().capacity());Label haveIds=b.label("array-retirement-identity-capacity");
            b.branchZero(R8NativeGuardLowering.eq(b,identityCount,b.literal(0)),haveIds);b.literal(identityCount,1);
            b.mark(haveIds);retirementIds=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,identityCount,unknown);
        }
        Reg directory=R8NativeGuardLowering.directory(b,runtime.context(),unknown),gate=R8NativeGuardLowering.directoryLock(b,directory);
        R8NativeGuardLowering.acquire(b,gate);
        if(writer!=null)writer.prepare(b,directory,values,raceLockedUnavailable,range,overflow,conflict,raceConflict,bad);
        var retirement=retirementSelected?R8NativeContainedRetirement.begin(b,runtime,directory,reservation,retirementIds,grow,bad):null;
        if(create){
            Reg capacity=values.get(0).single(),length=b.literal(values.size()-1);
            R8NativeGuardLowering.atMost(b,length,capacity,range);
            var layout=binding.managed().layouts().get(result.type().elementTypeId());
            var actual=aggregateElement?R8NativeArenaAllocator.aggregateDynamicNewLocked(b,runtime,directory,binding.managed().index(b,result.type()),length,capacity,
                    layout.stride().longValueExact(),layout.alignment().longValueExact(),layout.size().longValueExact(),binding.managed().index(b,element),
                    values.subList(1,values.size()),binding.managed(),ids,carriers,grow,overflow,conflict,bad):
                    protectedElement?R8NativeArenaAllocator.protectedDynamicNewLocked(b,runtime,directory,binding.managed().index(b,result.type()),length,capacity,
                    layout.stride().longValueExact(),layout.alignment().longValueExact(),layout.size().longValueExact(),binding.managed().index(b,element),
                    values.subList(1,values.size()),binding.managed(),ids,grow,overflow,conflict,bad):
                    R8NativeArenaAllocator.dynamicNewLocked(b,runtime,directory,binding.managed().index(b,result.type()),length,capacity,
                    layout.stride().longValueExact(),layout.alignment().longValueExact(),values.subList(1,values.size()),ids,grow,overflow,bad);
            R8NativeGuardLowering.release(b,gate);binding.observation().allocation(b,node,actual,unknown);
            b.move(result.word(0,64),actual.descriptorId());b.move(result.word(8,64),length);b.move(result.word(16,64),capacity);
        }else if(borrow){
            ValueShape input=values.get(0);var view=R8NativeDynamicLowering.view(b,input,binding.managed(),directory,bad);
            var layout=elementLayout;
            if(protectedElement||aggregateElement)R8NativeManagedLowering.guardStoredOwner(b,directory,input.word(0,64),b.literal(0),conflict,bad);
            var actual=R8NativeArenaAllocator.borrowElementLocked(b,runtime,directory,view,values.get(1).single(),binding.managed().index(b,result.type()),
                    binding.managed().index(b,element),layout.stride().longValueExact(),layout.size().longValueExact(),attr(node,"borrow_kind").equals("write"),
                    protectedElement||aggregateElement,aggregateElement,ids,grow,range,conflict,bad);
            R8NativeGuardLowering.release(b,gate);binding.observation().leaseTransition(b,node,actual,unknown);b.move(result.single(),actual.descriptorId());
        }else if(lengthChange){
            var plan=R8NativeDynamicLowering.lengthPlan(b,node,values,binding.managed(),directory,overflow,badInput,bad);R8NativeDynamicLowering.requireOwner(b,plan.source(),conflict);
            Label inPlace=b.label("array-capacity-sufficient"),published=b.label("array-length-publication");
            Reg relocated=b.fresh();b.literal(relocated,0);var actual=new R8NativeDynamicLowering.OwnerTransition(b.fresh(),b.fresh(),b.fresh(),b.fresh(),b.fresh(),b.fresh(),b.fresh(),b.fresh(),b.fresh());
            R8NativeArenaAllocator.DynamicRelocation relocation=null;
            b.branchZero(R8NativeGuardLowering.ult(b,plan.source().capacity(),plan.newLength()),inPlace);
            if(plan.fill()==null)b.jump(badInput);
            else{
                var layout=binding.managed().layouts().get(result.type().elementTypeId());
                relocation=R8NativeArenaAllocator.dynamicRelocateLocked(b,runtime,directory,plan.source(),binding.managed().index(b,result.type()),
                        plan.newLength(),layout.stride().longValueExact(),layout.alignment().longValueExact(),plan.fill(),binding.managed(),ids,carriers,writer,grow,overflow,conflict,bad);
                copyOwnerTransition(b,actual,relocation.owner());b.literal(relocated,1);
                b.move(result.word(0,64),relocation.replacement().descriptorId());b.move(result.word(8,64),plan.newLength());b.move(result.word(16,64),plan.newLength());
                b.jump(published);
            }
            b.mark(inPlace);
            var renewed=aggregateElement?R8NativeAggregateDynamic.renewLength(b,plan,values.get(0),result,binding.managed(),runtime,directory,ids,retirement,carriers,writer,grow,overflow,conflict,cleanupBlocked,bad):
                    protectedElement?R8NativeProtectedDynamicLowering.renewLength(b,plan,values.get(0),result,binding.managed(),runtime,directory,ids.next(b,bad),retirement,writer,grow,conflict,cleanupBlocked,bad):
                    R8NativeDynamicLowering.renewLength(b,plan,values.get(0),result,binding.managed(),runtime,directory,ids.next(b,bad),writer,grow,conflict,bad);
            copyOwnerTransition(b,actual,renewed);b.mark(published);
            var race=writer.complete(b,directory,actual,bad);
            R8NativeGuardLowering.release(b,gate);
            writer.observed(b,race,unknown);
            if(relocation!=null){Label notRelocated=b.label("array-no-relocation-observation");b.branchZero(relocated,notRelocated);
                binding.observation().allocation(b,node,relocation.replacement(),unknown);binding.observation().retirement(b,node,relocation.retired(),unknown);b.mark(notRelocated);}
            if(retirementSelected)binding.retirement().committed(b,node,reservation,retirement.count(),actual,unknown);
            binding.observation().dynamicOwnerTransition(b,node,actual,unknown);
        }else if(mutate){
            var actual=aggregateElement?R8NativeAggregateDynamic.mutate(b,node,values,result,binding.managed(),runtime,directory,ids,retirement,carriers,writer,grow,range,overflow,conflict,cleanupBlocked,bad):
                    protectedElement?R8NativeProtectedDynamicLowering.mutate(b,node,values,result,binding.managed(),runtime,directory,ids.next(b,bad),retirement,writer,grow,range,conflict,cleanupBlocked,bad):
                    R8NativeDynamicLowering.mutate(b,node,values,result,binding.managed(),runtime,directory,ids.next(b,bad),writer,grow,range,conflict,bad);
            var race=writer.complete(b,directory,actual,bad);
            R8NativeGuardLowering.release(b,gate);
            writer.observed(b,race,unknown);
            if(retirementSelected)binding.retirement().committed(b,node,reservation,retirement.count(),actual,unknown);
            binding.observation().dynamicOwnerTransition(b,node,actual,unknown);
        }else{
            if(aggregateElement)R8NativeAggregateDynamic.get(b,values.get(0),values.get(1).single(),result,binding.managed(),directory,carriers,range,conflict,bad);
            else if(protectedElement)R8NativeProtectedDynamicLowering.get(b,values.get(0),values.get(1).single(),result,binding.managed(),directory,range,conflict,bad);
            else R8NativeDynamicLowering.get(b,values.get(0),values.get(1).single(),result,binding.managed(),directory,range,conflict,bad);
            R8NativeGuardLowering.release(b,gate);
        }
        b.jump(done);
        b.mark(grow);closeDynamicUnstarted(b,writer,gate,bad,unknown);if(retirementSelected)binding.retirement().notStarted(b,node,reservation,unknown);growth(b,node,binding,attempt,unknown);
        b.mark(range);closeDynamicUnstarted(b,writer,gate,bad,unknown);if(retirementSelected)binding.retirement().notStarted(b,node,reservation,unknown);b.trap("INDEX_RANGE_OR_EMPTY",null);
        b.mark(overflow);closeDynamicUnstarted(b,writer,gate,bad,unknown);if(retirementSelected)binding.retirement().notStarted(b,node,reservation,unknown);b.trap("SIZE_OVERFLOW",null);
        b.mark(conflict);closeDynamicUnstarted(b,writer,gate,bad,unknown);if(retirementSelected)binding.retirement().notStarted(b,node,reservation,unknown);b.trap("REFERENCE_RIGHTS_FAILURE",null);
        if(writer!=null&&elementStride!=0){
            b.mark(raceConflict);closeDynamicUnstarted(b,writer,gate,bad,unknown);if(retirementSelected)binding.retirement().notStarted(b,node,reservation,unknown);b.trap("RACE_GUARD_FAILURE",null);
            b.mark(raceLockedUnavailable);closeDynamicUnstarted(b,writer,gate,bad,unknown);if(retirementSelected)binding.retirement().notStarted(b,node,reservation,unknown);b.literal(status,3);b.jump(done);
            b.mark(raceUnavailable);b.literal(status,3);b.jump(done);
        }
        if((protectedElement||aggregateElement)&&(mutate||lengthChange)){b.mark(cleanupBlocked);closeDynamicUnstarted(b,writer,gate,bad,unknown);if(retirementSelected)binding.retirement().notStarted(b,node,reservation,unknown);b.literal(status,3);b.jump(done);}
        if(aggregateElement&&R8NativeAggregateMemory.requiresDynamicCarrier(binding.managed().graph(),element)){b.mark(carrierBlocked);closeDynamicUnstarted(b,writer,gate,bad,unknown);if(retirementSelected)binding.retirement().notStarted(b,node,reservation,unknown);b.literal(status,3);b.jump(done);}
        if((protectedElement&&(create||lengthChange))||aggregateElement&&(create||lengthChange||node.opId().equals("dynamic_array.set"))){b.mark(reserveOverflow);b.trap("SIZE_OVERFLOW",null);}
        if(lengthChange){b.mark(badInput);closeDynamicUnstarted(b,writer,gate,bad,unknown);if(retirementSelected)binding.retirement().notStarted(b,node,reservation,unknown);b.trap("INVALID_DESCRIPTOR",null);}
        b.mark(bad);if(writer!=null)writer.hold(b,directory);R8NativeGuardLowering.release(b,gate);if(writer!=null)writer.unresolved(b,unknown);if(retirementSelected)binding.retirement().unresolved(b,node,reservation,unknown);b.jump(unknown);
        if(retirementSelected){b.mark(retirementUnavailable);b.literal(status,3);b.jump(done);}
        b.mark(done);return status;
    }
    private static void closeDynamicUnstarted(R8WordBuilder b,R8NativeDynamicRace.Writer writer,Reg gate,Label unresolved,Label unknown){
        if(writer!=null)writer.beforeRefusal(b,unresolved);R8NativeGuardLowering.release(b,gate);if(writer!=null)writer.refused(b,unknown);
    }
    private static void copyOwnerTransition(R8WordBuilder b,R8NativeDynamicLowering.OwnerTransition target,R8NativeDynamicLowering.OwnerTransition actual){
        List<Reg> to=List.of(target.original(),target.successor(),target.oldAllocation(),target.oldGeneration(),target.newAllocation(),target.newGeneration(),target.oldLength(),target.newLength(),target.capacity());
        List<Reg> from=List.of(actual.original(),actual.successor(),actual.oldAllocation(),actual.oldGeneration(),actual.newAllocation(),actual.newGeneration(),actual.oldLength(),actual.newLength(),actual.capacity());
        for(int i=0;i<to.size();i++)b.move(to.get(i),from.get(i));
    }
    private static Reg lease(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,RuntimeBinding binding,Label unknown){
        ValueShape source=values.get(0);
        Label attempt=b.label("lease-attempt"),growth=b.label("lease-growth"),rights=b.label("lease-rights"),lifetime=b.label("lease-lifetime"),
                conflict=b.label("lease-conflict"),done=b.label("lease-result");
        boolean release=node.opId().equals("ref.borrow.release");
        boolean write=release?source.type().field("ownership").equals("BORROW_WRITE"):node.opId().equals("ref.borrow.write");
        b.mark(attempt);Reg original=source.single(),sourceType=binding.managed().index(b,source.type());
        R8NativeArenaAllocator.LeaseTransition actual;
        if(release)actual=R8NativeArenaAllocator.releaseBorrow(b,binding.runtime(),original,sourceType,write,rights,conflict,unknown);
        else{
            actual=R8NativeArenaAllocator.borrow(b,binding.runtime(),original,sourceType,binding.managed().index(b,result.type()),
                    attr(node,"extent"),write,growth,rights,lifetime,conflict,unknown);
            b.move(result.single(),actual.descriptorId());
        }
        binding.observation().leaseTransition(b,node,actual,unknown);b.jump(done);
        if(!release){b.mark(growth);growth(b,node,binding,attempt,unknown);}
        b.mark(rights);b.trap(release?"INVALID_TOKEN":"REFERENCE_RIGHTS_FAILURE",null);
        if(!release){b.mark(lifetime);b.trap("REFERENCE_LIFETIME_FAILURE",null);}
        b.mark(conflict);b.trap("REFERENCE_BORROW_CONFLICT",null);
        b.mark(done);return b.literal(0);
    }
    private static Reg ownerTransfer(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,RuntimeBinding binding,long sourceSite,Label unknown){
        if(values.size()!=2||result==null||!values.get(0).type().equals(result.type())||!"OWNER".equals(result.type().field("ownership")))throw invalid("Exact whole owner transfer operands required");
        if(binding.ownership()==null)return b.literal(3);
        Label attempt=b.label("owner-handoff-attempt"),unavailable=b.label("owner-handoff-authority-unavailable"),capacity=b.label("owner-handoff-capacity"),
                denied=b.label("owner-handoff-denied"),stale=b.label("owner-handoff-stale"),conflict=b.label("owner-handoff-borrow-conflict"),
                complex=b.label("owner-handoff-forest-unavailable"),unresolved=b.label("owner-handoff-unresolved"),unavailableOutside=b.label("owner-handoff-reservation-unavailable"),
                unresolvedOutside=b.label("owner-handoff-reservation-unresolved"),done=b.label("owner-handoff-result");
        Reg status=b.fresh();b.mark(attempt);
        var reservation=binding.ownership().prepareOwnerTransfer(b,binding.runtime(),node,values.get(0),values.get(1),sourceSite,unavailable,unknown);var grant=reservation.grant();
        Reg descriptor=values.get(0).single(),type=binding.managed().index(b,result.type());
        R8NativeDirectOwnerTransfer.verify(b,binding.runtime(),sourceSite,descriptor,type,reservation,unresolvedOutside,unresolvedOutside);
        if(R8NativeStorageCustody.needsAtomicGate(binding.managed().graph(),result.type())&&reservation.atomicGate()==null)b.jump(unavailableOutside);
        if(reservation.atomicGate()!=null)R8NativeGuardLowering.pointer(b,reservation.atomicGate(),4,unresolvedOutside);
        Reg identityCount=grant.forest()==null?b.literal(11):grant.forest().owners().capacity();
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,binding.runtime(),identityCount,unresolvedOutside);
        Reg directory=R8NativeGuardLowering.directory(b,binding.runtime().context(),unresolvedOutside),gate=R8NativeGuardLowering.directoryLock(b,directory);
        if(reservation.atomicGate()!=null)R8NativeGuardLowering.acquire(b,reservation.atomicGate());
        R8NativeGuardLowering.acquire(b,gate);
        R8NativeDirectOwnerTransfer.Begin begin=(notStarted,failed)->R8NativeDirectOwnerTransfer.verifyStart(b,binding.runtime(),sourceSite,descriptor,type,reservation,
                binding.ownership().ownerTransferStarted(b,node,reservation,notStarted,failed),failed);
        var actual=R8NativeArenaAllocator.transferOwnerLocked(b,binding.runtime(),directory,descriptor,type,binding.managed(),values.get(1),reservation,sourceSite,ids,begin,capacity,denied,stale,conflict,complex,unresolved);
        releaseOwnerGates(b,gate,reservation.atomicGate());
        R8NativeDirectOwnerTransfer.verifyCompletion(b,binding.runtime(),sourceSite,descriptor,type,reservation,actual,binding.ownership().ownerTransferred(b,node,reservation,actual,unresolvedOutside),unresolvedOutside);
        b.move(result.single(),actual.handoff().descriptor());b.literal(status,0);b.jump(done);
        b.mark(capacity);releaseOwnerGates(b,gate,reservation.atomicGate());ownerNotStarted(b,binding,node,sourceSite,descriptor,type,reservation,unresolvedOutside);growth(b,node,binding,attempt,unknown);
        b.mark(denied);releaseOwnerGates(b,gate,reservation.atomicGate());ownerNotStarted(b,binding,node,sourceSite,descriptor,type,reservation,unresolvedOutside);b.trap("REFERENCE_OWNERSHIP_FAILURE",null);
        b.mark(stale);releaseOwnerGates(b,gate,reservation.atomicGate());ownerNotStarted(b,binding,node,sourceSite,descriptor,type,reservation,unresolvedOutside);b.trap("STALE_REFERENCE",null);
        b.mark(conflict);releaseOwnerGates(b,gate,reservation.atomicGate());ownerNotStarted(b,binding,node,sourceSite,descriptor,type,reservation,unresolvedOutside);b.trap("REFERENCE_BORROW_CONFLICT",null);
        b.mark(complex);releaseOwnerGates(b,gate,reservation.atomicGate());b.jump(unavailableOutside);
        b.mark(unresolved);releaseOwnerGates(b,gate,reservation.atomicGate());b.mark(unresolvedOutside);binding.ownership().ownerTransferUnresolved(b,node,reservation);b.jump(unknown);
        b.mark(unavailableOutside);ownerNotStarted(b,binding,node,sourceSite,descriptor,type,reservation,unresolvedOutside);b.literal(status,3);b.jump(done);
        b.mark(unavailable);b.literal(status,3);b.mark(done);return status;
    }
    private static void releaseOwnerGates(R8WordBuilder b,Reg directoryGate,Reg atomicGate){
        R8NativeGuardLowering.release(b,directoryGate);if(atomicGate!=null)R8NativeGuardLowering.release(b,atomicGate);
    }
    private static void ownerNotStarted(R8WordBuilder b,RuntimeBinding binding,Node node,long sourceSite,Reg descriptor,Reg type,R8NativeDirectOwnerTransfer.Reservation reservation,Label unknown){
        R8NativeDirectOwnerTransfer.verifyNotStarted(b,binding.runtime(),sourceSite,descriptor,type,reservation,binding.ownership().ownerTransferNotStarted(b,node,reservation,unknown),unknown);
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
    private static R8NativeArenaAllocator.DeriveRequest deriveRequest(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,RuntimeBinding binding){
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
        return new R8NativeArenaAllocator.DeriveRequest(kind,values.get(0).single(),
                binding.managed().index(b,source),binding.managed().index(b,sourcePointee),binding.managed().index(b,target),binding.managed().index(b,targetPointee),
                rights,amount,count,null,field,stride);
    }
    private static Reg derive(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,RuntimeBinding binding,Label unknown){
        R8NativeArenaAllocator.DeriveRequest request=deriveRequest(b,node,values,result,binding);var kind=request.kind();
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
    private static void releaseSharedGates(R8WordBuilder b,Reg directoryGate,Reg atomicGate){
        R8NativeGuardLowering.release(b,directoryGate);R8NativeGuardLowering.release(b,atomicGate);
    }
    private static Reg share(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,RuntimeBinding binding,Label unknown){
        if(binding.ownership()==null)return b.literal(3);
        if(values.size()!=2||!values.get(0).type().field("ownership").equals("OWNER")||!result.type().field("ownership").equals("SHARED_SYNC"))throw invalid("Exact accepted owner and shared control required");
        ValueShape source=values.get(0),capability=values.get(1);Type pointee=binding.managed().graph().types().get(source.type().referentTypeId());
        long rights=result.type().field("rights").equals("RO")?1:3;
        Label attempt=b.label("share-attempt"),unavailable=b.label("share-authority-unavailable"),grow=b.label("share-growth"),denied=b.label("share-owner-denied"),
                conflict=b.label("share-borrow-conflict"),invalid=b.label("share-evidence-unresolved"),done=b.label("share-result");
        Reg status=b.fresh();b.mark(attempt);
        var grant=binding.ownership().prepareShare(b,binding.runtime(),node,source,capability,result,unavailable,unknown);
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,binding.runtime(),b.literal(13),unknown);
        Reg directory=R8NativeGuardLowering.directory(b,binding.runtime().context(),unknown),gate=R8NativeGuardLowering.directoryLock(b,directory),atomicGate=grant.atomicGate();
        R8NativeGuardLowering.pointer(b,atomicGate,4,unknown);R8NativeGuardLowering.acquire(b,atomicGate);R8NativeGuardLowering.acquire(b,gate);
        var actual=R8NativeArenaAllocator.shareLocked(b,binding.runtime(),directory,source.single(),binding.managed().index(b,source.type()),binding.managed().index(b,result.type()),
                binding.managed().index(b,pointee),capability.single(),binding.managed().index(b,capability.type()),attr(node,"mode"),rights,grant,ids,grow,denied,conflict,invalid);
        releaseSharedGates(b,gate,atomicGate);binding.ownership().shareCommitted(b,node,grant,actual,unknown);b.move(result.single(),actual.descriptorId());b.literal(status,0);b.jump(done);
        b.mark(grow);releaseSharedGates(b,gate,atomicGate);binding.ownership().shareNotStarted(b,node,grant,unknown);growth(b,node,binding,attempt,unknown);
        b.mark(denied);releaseSharedGates(b,gate,atomicGate);binding.ownership().shareNotStarted(b,node,grant,unknown);b.trap("REFERENCE_OWNERSHIP_FAILURE",null);
        b.mark(conflict);releaseSharedGates(b,gate,atomicGate);binding.ownership().shareNotStarted(b,node,grant,unknown);b.trap("REFERENCE_BORROW_CONFLICT",null);
        b.mark(invalid);releaseSharedGates(b,gate,atomicGate);b.jump(unknown);b.mark(unavailable);b.literal(status,3);b.mark(done);return status;
    }
    private static Reg sharedUse(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,RuntimeBinding binding,Label unknown){
        if(binding.ownership()==null)return b.literal(3);R8NativeArenaAllocator.DeriveRequest request=deriveRequest(b,node,values,result,binding);var kind=request.kind();
        Label attempt=b.label("shared-view-attempt"),unavailable=b.label("shared-view-unavailable"),grow=b.label("shared-view-growth"),denied=b.label("shared-view-authority"),
                stale=b.label("shared-view-stale"),bounds=b.label("shared-view-bounds"),overflow=b.label("shared-view-overflow"),invalid=b.label("shared-view-unknown"),nonnull=b.label("shared-view-nonnull"),done=b.label("shared-view-result");
        Reg status=b.fresh();b.mark(attempt);b.branchZero(R8NativeGuardLowering.eq(b,request.descriptorId(),b.literal(0)),nonnull);b.trap("NULL_REFERENCE",null);b.mark(nonnull);
        var grant=binding.ownership().prepareSharedUse(b,binding.runtime(),node,values,result,unavailable,unknown);
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,binding.runtime(),b.literal(15),unknown);
        Reg directory=R8NativeGuardLowering.directory(b,binding.runtime().context(),unknown),gate=R8NativeGuardLowering.directoryLock(b,directory),atomicGate=grant.atomicGate();
        R8NativeGuardLowering.pointer(b,atomicGate,4,unknown);R8NativeGuardLowering.acquire(b,atomicGate);R8NativeGuardLowering.acquire(b,gate);
        var actual=R8NativeArenaAllocator.sharedViewLocked(b,binding.runtime(),directory,request,grant,ids,
                values.get(0).type().field("ownership").equals("SHARED_SYNC"),result.type().field("access_mode"),grow,denied,stale,bounds,overflow,invalid);
        releaseSharedGates(b,gate,atomicGate);binding.ownership().sharedViewCommitted(b,node,grant,actual,unknown);b.move(result.single(),actual.descriptorId());b.literal(status,0);b.jump(done);
        b.mark(grow);releaseSharedGates(b,gate,atomicGate);binding.ownership().sharedViewNotStarted(b,node,grant,unknown);growth(b,node,binding,attempt,unknown);
        b.mark(denied);releaseSharedGates(b,gate,atomicGate);binding.ownership().sharedViewNotStarted(b,node,grant,unknown);b.literal(status,3);b.jump(done);
        b.mark(stale);releaseSharedGates(b,gate,atomicGate);binding.ownership().sharedViewNotStarted(b,node,grant,unknown);b.trap(kind==R8NativeArenaAllocator.DeriveKind.FIELD?"STALE_OR_OUT_OF_BOUNDS_REFERENCE":"STALE_REFERENCE",null);
        b.mark(bounds);releaseSharedGates(b,gate,atomicGate);binding.ownership().sharedViewNotStarted(b,node,grant,unknown);
        b.trap(switch(kind){case FIELD->"STALE_OR_OUT_OF_BOUNDS_REFERENCE";case INDEX->"INDEX_RANGE";default->"MEMORY_RANGE_FAILURE";},null);
        b.mark(overflow);releaseSharedGates(b,gate,atomicGate);binding.ownership().sharedViewNotStarted(b,node,grant,unknown);b.trap(kind==R8NativeArenaAllocator.DeriveKind.FIELD?"STALE_OR_OUT_OF_BOUNDS_REFERENCE":"OFFSET_OVERFLOW",null);
        b.mark(invalid);releaseSharedGates(b,gate,atomicGate);b.jump(unknown);b.mark(unavailable);b.literal(status,3);b.mark(done);return status;
    }
    private static Reg sharedRelease(R8WordBuilder b,Node node,ValueShape control,RuntimeBinding binding,Label unknown){
        if(binding.ownership()==null)return b.literal(3);
        Label attempt=b.label("shared-retirement-attempt"),unavailable=b.label("shared-retirement-unavailable"),grow=b.label("shared-retirement-growth"),token=b.label("shared-retirement-token"),
                busy=b.label("shared-retirement-busy"),hb=b.label("shared-retirement-missing-hb"),route=b.label("shared-retirement-route-unavailable"),invalid=b.label("shared-retirement-unresolved"),done=b.label("shared-retirement-result");
        Reg status=b.fresh();b.mark(attempt);
        var grant=binding.ownership().prepareSharedRelease(b,binding.runtime(),node,control,unavailable,unknown);
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,binding.runtime(),b.literal(2),unknown);
        Reg directory=R8NativeGuardLowering.directory(b,binding.runtime().context(),unknown),gate=R8NativeGuardLowering.directoryLock(b,directory),atomicGate=grant.atomicGate();
        R8NativeGuardLowering.pointer(b,atomicGate,4,unknown);R8NativeGuardLowering.acquire(b,atomicGate);R8NativeGuardLowering.acquire(b,gate);
        var actual=R8NativeArenaAllocator.sharedReleaseLocked(b,binding.runtime(),directory,control.single(),binding.managed().index(b,control.type()),grant,ids,grow,token,busy,hb,route,invalid);
        releaseSharedGates(b,gate,atomicGate);binding.ownership().sharedReleaseCommitted(b,node,grant,actual,unknown);b.literal(status,0);b.jump(done);
        b.mark(grow);releaseSharedGates(b,gate,atomicGate);binding.ownership().sharedReleaseNotStarted(b,node,grant,unknown);growth(b,node,binding,attempt,unknown);
        b.mark(token);releaseSharedGates(b,gate,atomicGate);binding.ownership().sharedReleaseNotStarted(b,node,grant,unknown);b.trap("INVALID_TOKEN",null);
        b.mark(busy);releaseSharedGates(b,gate,atomicGate);binding.ownership().sharedReleaseNotStarted(b,node,grant,unknown);b.trap("REFERENCE_BORROW_CONFLICT",null);
        b.mark(hb);releaseSharedGates(b,gate,atomicGate);binding.ownership().sharedReleaseNotStarted(b,node,grant,unknown);b.trap("RACE_GUARD_FAILURE",null);
        b.mark(route);releaseSharedGates(b,gate,atomicGate);binding.ownership().sharedReleaseNotStarted(b,node,grant,unknown);b.literal(status,3);b.jump(done);
        b.mark(invalid);releaseSharedGates(b,gate,atomicGate);b.jump(unknown);b.mark(unavailable);b.literal(status,3);b.mark(done);return status;
    }
}
