package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeClockLowering.Prepared;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.MutationBinding;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Normal typed ordinary COPY access, with actual runtime admission and transaction publication. */
final class R8NativeOrdinaryDispatch {
    record Occurrence(Reg eventId,Reg actorGeneration,Reg sourceSite,Reg reservationId,Reg observationId,Prepared clock){
        Occurrence{Objects.requireNonNull(eventId);Objects.requireNonNull(actorGeneration);Objects.requireNonNull(sourceSite);Objects.requireNonNull(reservationId);Objects.requireNonNull(observationId);}
    }
    interface Authority {
        /** Actual exclusively reserved race scratch, obtained before acquiring the directory gate. */
        R8NativeRaceLowering.Staging stage(R8WordBuilder b,Runtime runtime,Node node,Label unavailable,Label invalid);
        /** Protected per-access authority (actual worker/TLS, live shared scope/held mutex, admitted region/pin); no provider call under gate. */
        void admitAccess(R8WordBuilder b,Runtime runtime,Reg directory,Node node,R8NativeMemoryTransaction.AccessPlan access,Label denied,Label invalid);
        /** Actual protected source occurrence; prepublish private clock storage but do not advance the actor clock. */
        Occurrence prepare(R8WordBuilder b,Runtime runtime,Reg directory,Node node,boolean nonempty,Label unavailable,Label invalid);
        /** Retain actual observed effect before normal continuation. No external provider call while a metadata gate is held. */
        void committed(R8WordBuilder b,Runtime runtime,Node node,Occurrence actual,R8NativeRaceLowering.Prepared race,Label unknown);
        /** Retain actual unstarted occurrence / unused staged private metadata without guessed refund. */
        void notStarted(R8WordBuilder b,Runtime runtime,Node node,Occurrence actual,Label unknown);
    }
    record Binding(Runtime runtime,Environment managed,Reg actorGeneration,Reg sourceSite,Authority authority,R8NativeArenaDispatch.Growth growth){
        Binding{
            Objects.requireNonNull(runtime);Objects.requireNonNull(managed);Objects.requireNonNull(actorGeneration);Objects.requireNonNull(sourceSite);Objects.requireNonNull(authority);
            if(!runtime.context().equals(managed.context())||!runtime.actor().equals(managed.actor())||!runtime.scope().equals(managed.scope()))
                throw invalid("Actual ordinary memory authority does not match managed actor/context");
        }
    }
    private R8NativeOrdinaryDispatch(){}
    static boolean supports(Graph graph,Node node,List<Type> operands){
        if(R8NativeByteDispatch.supports(node,operands))return true;
        boolean read=node.opId().equals("load"),write=node.opId().equals("store");if(!read&&!write)return false;
        if(operands.size()!=(read?1:2)||operands.get(0).kind()!=TypeKind.REFERENCE)return false;
        Type reference=operands.get(0),pointee=graph.types().get(reference.referentTypeId());
        if(pointee==null||!pointee.copyable()||"SHARED_SYNC".equals(reference.field("ownership"))||"ATOMIC".equals(reference.field("access_mode")))return false;
        if(read&&!"COPY".equals(R8TypedCore.text(node.attributes(),"transfer")))return false;
        return plain(graph,pointee,new HashSet<>());
    }
    private static boolean plain(Graph graph,Type type,Set<String> active){
        if(!active.add(type.id()))throw invalid("Cyclic by-value typed memory representation");
        boolean answer=switch(type.kind()){
            case BOOL,INT,FLOAT->true;
            case ARRAY,VECTOR->plain(graph,graph.types().get(type.elementTypeId()),active);
            case RECORD,TUPLE->type.components().stream().allMatch(c->plain(graph,graph.types().get(c.typeId()),active));
            default->false;
        };active.remove(type.id());return answer;
    }
    static Reg emit(R8WordBuilder b,Node node,List<ValueShape> operands,ValueShape result,Binding binding,Label unknown){
        if(R8NativeByteDispatch.supports(node,operands.stream().map(ValueShape::type).toList()))return R8NativeByteDispatch.emit(b,node,operands,result,binding,unknown);
        Environment env=binding.managed();boolean read=node.opId().equals("load"),write=!read;
        if(!supports(env.graph(),node,operands.stream().map(ValueShape::type).toList()))throw invalid("Exact ordinary typed COPY/store route unavailable for operation domain");
        ValueShape ref=operands.get(0),value=read?result:operands.get(1);Type referent=env.graph().types().get(ref.type().referentTypeId());
        if(value==null||!referent.equals(value.type()))throw invalid("Actual ordinary typed reference/value geometry differs");
        long size=env.layouts().get(referent.id()).size().longValueExact(),alignment=env.layouts().get(referent.id()).alignment().longValueExact();
        Label attempt=b.label("ordinary-attempt"),capacity=b.label("ordinary-capacity"),lockedCapacity=b.label("ordinary-locked-capacity"),postCapacity=b.label("ordinary-staged-capacity"),
                invalidLocked=b.label("ordinary-invalid-locked"),invalidStaged=b.label("ordinary-invalid-staged"),refDenied=b.label("ordinary-reference-denied"),ownerDenied=b.label("ordinary-owner-denied"),
                initDenied=b.label("ordinary-uninitialized"),conflict=b.label("ordinary-race"),nonnull=b.label("ordinary-nonnull"),done=b.label("ordinary-result");
        Reg status=b.fresh();b.mark(attempt);
        b.branchZero(eq(b,ref.single(),b.literal(0)),nonnull);b.trap("NULL_REFERENCE",null);b.mark(nonnull);
        R8NativeRaceLowering.Staging stage=size==0?null:binding.authority().stage(b,binding.runtime(),node,capacity,unknown);
        var ids=size==0?null:R8NativeRaceLowering.reserve(b,binding.runtime(),stage,unknown);
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);
        boolean rawScalarCopy=read&&Set.of(TypeKind.INT,TypeKind.FLOAT).contains(referent.kind());
        var access=R8NativeMemoryTransaction.ordinaryPreflight(b,directory,ref.single(),env.index(b,ref.type()),env.index(b,referent),env.actor(),env.scope(),b.literal(size),alignment,read,write,rawScalarCopy,refDenied,ownerDenied,initDenied,invalidLocked);
        binding.authority().admitAccess(b,binding.runtime(),directory,node,access,ownerDenied,invalidLocked);
        Occurrence occurrence=binding.authority().prepare(b,binding.runtime(),directory,node,size!=0,lockedCapacity,invalidLocked);
        if((size!=0)!=(occurrence.clock()!=null))throw invalid("Exact nonempty ordinary occurrence clock required");
        equal(b,occurrence.actorGeneration(),binding.actorGeneration(),invalidStaged);equal(b,occurrence.sourceSite(),binding.sourceSite(),invalidStaged);
        nonzero(b,occurrence.reservationId(),invalidStaged);nonzero(b,occurrence.observationId(),invalidStaged);
        R8NativeRaceLowering.Prepared race=null;
        if(size!=0){
            nonzero(b,occurrence.eventId(),invalidStaged);nonzero(b,occurrence.actorGeneration(),invalidStaged);
            equal(b,occurrence.eventId(),occurrence.clock().eventId(),invalidStaged);
            equal(b,occurrence.clock().actorId(),env.actor(),invalidStaged);equal(b,occurrence.clock().actorGeneration(),binding.actorGeneration(),invalidStaged);
            racePreflight(b,directory,access.reference(),b.literal(size),occurrence.clock().clockId(),write,conflict,invalidStaged);
            race=R8NativeRaceLowering.prepare(b,binding.runtime(),directory,access.reference(),b.literal(size),access.access().address(),occurrence.actorGeneration(),occurrence.clock().clockId(),occurrence.eventId(),occurrence.observationId(),write,stage,ids,postCapacity,invalidStaged);
        }else constant(b,occurrence.eventId(),0,invalidStaged);
        MutationBinding mutation=new MutationBinding(directory,access,occurrence.reservationId(),occurrence.observationId(),List.of(),List.of());
        if(read)R8NativeManagedLowering.emitPlainLoad(b,env,result,mutation,invalidStaged);else R8NativeManagedLowering.emitPlainStore(b,env,value,mutation,invalidStaged);
        if(size!=0){R8NativeRaceLowering.commit(b,race);R8NativeClockLowering.commit(b,occurrence.clock());}
        release(b,gate);binding.authority().committed(b,binding.runtime(),node,occurrence,race,unknown);b.literal(status,0);b.jump(done);
        b.mark(refDenied);release(b,gate);b.trap("STALE_OR_OUT_OF_BOUNDS_REFERENCE",null);
        b.mark(ownerDenied);release(b,gate);b.trap("REFERENCE_OWNERSHIP_FAILURE",null);
        b.mark(initDenied);release(b,gate);b.trap("UNINITIALIZED_MEMORY",null);
        if(size!=0){b.mark(conflict);release(b,gate);binding.authority().notStarted(b,binding.runtime(),node,occurrence,unknown);b.trap("RACE_GUARD_FAILURE",null);}
        b.mark(invalidLocked);release(b,gate);b.jump(unknown);
        b.mark(invalidStaged);release(b,gate);binding.authority().notStarted(b,binding.runtime(),node,occurrence,unknown);b.jump(unknown);
        if(size!=0){b.mark(postCapacity);release(b,gate);binding.authority().notStarted(b,binding.runtime(),node,occurrence,unknown);b.jump(capacity);}
        b.mark(lockedCapacity);release(b,gate);b.jump(capacity);
        b.mark(capacity);
        if(binding.growth()==null){b.literal(status,3);b.jump(done);}
        else {
            Reg reply=binding.growth().grow(b,binding.runtime(),node,unknown);b.branchZero(reply,attempt);
            Label limit=b.label("ordinary-growth-limit"),blocked=b.label("ordinary-growth-blocked");
            b.branchZero(not(b,eq(b,reply,b.literal(1))),limit);
            Reg knownBlocked=binary(b,"OR",eq(b,reply,b.literal(2)),binary(b,"OR",eq(b,reply,b.literal(3)),eq(b,reply,b.literal(5))));
            b.branchZero(knownBlocked,unknown);b.jump(blocked);
            b.mark(limit);b.trap("RESOURCE_LIMIT",null);b.mark(blocked);b.literal(status,3);b.jump(done);
        }
        b.mark(done);return status;
    }
}
