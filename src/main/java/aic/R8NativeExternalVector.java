package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** External vector memory: all active preflight, one logical start, ascending actual lane effects. */
final class R8NativeExternalVector {
    private static final Set<String> SERVICES=Set.of("vector.load","vector.store","vector.masked_load","vector.masked_store");
    static boolean supports(String service){return SERVICES.contains(service);}
    static boolean writes(String service){return service.endsWith("store");}
    static boolean masked(String service){return service.contains("masked");}
    static final class BoundProvider {
        final R8NativeServiceLowering.SelectedRecipe recipe;final R8ServiceDomain.Binding binding;final ContentRef provider;
        final Type vector,lane,base;final int count,width,words;final long stride,alignment;final BigInteger baseAlignment;final boolean volatileAccess,merge;final List<Integer> pieces;
        BoundProvider(R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef provider,Type vector,Type lane,Type base,int count,int width,long stride,long alignment,BigInteger baseAlignment,boolean volatileAccess,boolean merge,List<Integer> pieces){
            this.recipe=recipe;this.binding=binding;this.provider=provider;this.vector=vector;this.lane=lane;this.base=base;this.count=count;this.width=width;this.words=(width+63)/64;this.stride=stride;this.alignment=alignment;this.baseAlignment=baseAlignment;this.volatileAccess=volatileAccess;this.merge=merge;this.pieces=List.copyOf(pieces);
        }
    }
    static BoundProvider bind(R8EvidenceStore store,R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef provider,R8LogicalLayout.Layouts layouts){
        if(!supports(recipe.serviceId())||!recipe.route().equals("BOUNDARY_MODE_DISPATCH")||!binding.serviceId().equals(recipe.serviceId()))throw invalid("Exact adopted external vector service required");
        var context=binding.context();var graph=context.graph();var attrs=context.node().node().attributes();
        if(!"EXTERNAL".equals(R8TypedCore.text(attrs,"boundary_mode")))throw invalid("Native external vector kernel cannot substitute managed memory");
        Type base=binding.argumentTypes().get(0),vector=writes(recipe.serviceId())?binding.argumentTypes().get(1):graph.type(binding.t());Type lane=graph.type(vector.elementTypeId());
        if(base.kind()!=TypeKind.REFERENCE||vector.kind()!=TypeKind.VECTOR||!Set.of(vector.id(),lane.id()).contains(base.referentTypeId()))throw invalid("Exact external vector base and lane types differ");
        var repeat=layouts.get(vector.id()).repeat();int count=repeat.count().intValueExact(),width=R8NativeBoundaryScalar.width(lane);long stride=repeat.stride().longValueExact(),alignment=layouts.get(lane.id()).alignment().longValueExact();
        if(count<=0||stride<width/8||alignment<=0)throw invalid("Exact external vector lane geometry differs");
        BigInteger baseAlignment=new BigInteger(R8TypedCore.text(attrs,"alignment"));if(baseAlignment.signum()<=0||baseAlignment.bitLength()>64||baseAlignment.and(baseAlignment.subtract(BigInteger.ONE)).signum()!=0)throw invalid("Exact external vector base alignment differs");
        boolean volatileAccess=R8TypedCore.bool(attrs,"volatile"),merge=!writes(recipe.serviceId())&&masked(recipe.serviceId())&&"merge".equals(R8TypedCore.text(attrs,"inactive_policy"));
        store.verifyPresent(provider);var proof=store.readJson(provider);
        if(!"NativeExternalVectorProvider/1".equals(proof.get("kind"))||!recipe.serviceId().equals(proof.get("service_id"))||!recipe.target().id.equals(proof.get("target"))||!recipe.recipeRef().wire().equals(proof.get("selected_route_ref"))||!vector.id().equals(proof.get("vector_type"))||!lane.id().equals(proof.get("lane_type"))||!Integer.toString(count).equals(proof.get("lane_count"))||!Long.toString(stride).equals(proof.get("stride_bytes"))||!Long.toString(alignment).equals(proof.get("lane_alignment"))||!baseAlignment.toString().equals(proof.get("base_alignment"))||!Objects.equals(volatileAccess,proof.get("volatile")))throw invalid("Actual external vector provider geometry differs");
        List<Integer> pieces=Json.array(proof.get("ordered_piece_widths")).stream().map(x->Integer.valueOf(Json.text(x))).toList();List<Integer> ordinary=width==128?List.of(64,64):List.of(width);
        if(!pieces.equals(ordinary)&&!(width==128&&pieces.equals(List.of(128))&&recipe.target()!=R8Product.Target.T_LR))throw invalid("No actual approved external vector lane representation");
        for(String field:List.of("actual_guard_ref","registered_region_policy_ref","ordered_lane_access_ref","reservation_plan_ref","result_carrier_ref","lane_observer_ref","terminal_observer_ref","token_plan_ref"))store.verifyPresent(ContentRef.read(proof.get(field)));
        return new BoundProvider(recipe,binding,provider,vector,lane,base,count,width,stride,alignment,baseAlignment,volatileAccess,merge,pieces);
    }
    record Request(Environment environment,ValueShape base,ValueShape value,ValueShape mask,ValueShape merge,ValueShape capability,ValueShape token){Request{for(Object field:List.of(environment,base,capability,token))Objects.requireNonNull(field);}}
    record EmptyRequest(Environment environment,ValueShape capability,ValueShape token,List<Reg> active){EmptyRequest{active=List.copyOf(active);}}
    record Admission(Reg address,Reg allocationId,Reg allocationGeneration,Reg regionIdentity,Reg pinObservation,Reg reservation,Reg actor,Reg scope,Reg capability,Reg token){Admission{for(Reg field:List.of(address,allocationId,allocationGeneration,regionIdentity,pinObservation,reservation,actor,scope,capability,token))Objects.requireNonNull(field);}}
    record Terminal(Reg status,Reg outcome,Reg observation,Reg completed){Terminal{for(Reg field:List.of(status,outcome,observation,completed))Objects.requireNonNull(field);}}
    record Result(Reg status,Reg outcome,Reg observation,Reg completed,List<Reg> words){Result{words=List.copyOf(words);}}
    interface Runtime {
        BoundProvider provider();
        Terminal noActive(R8WordBuilder b,EmptyRequest actual);
        Admission admit(R8WordBuilder b,Request request,List<Reg> active,Reg activeCount,Reg transferBytes,Label denied,Label unknown);
        /** Commit complete active-lane preflight and actual token start; zero STARTED, one NOT_STARTED, other UNKNOWN. */
        Reg start(R8WordBuilder b,Request request,Admission admission,List<Reg> active,List<Reg> addresses);
        /** Observe the actual authorized lane start immediately before its first physical access. */
        Reg beforeLane(R8WordBuilder b,Request request,Admission admission,int lane,Reg address);
        Reg piece(R8WordBuilder b,Request request,Admission admission,int lane,int piece,int width,List<Reg> actualBits);
        /** Zero COMPLETE, one known non-completion (stop subsequent lanes), other UNKNOWN. */
        Reg laneCompleted(R8WordBuilder b,Request request,Admission admission,int lane,List<Reg> actualBits);
        Reg invalidBoolean(R8WordBuilder b,Request request,Admission admission,int lane,Reg bits);
        Terminal finish(R8WordBuilder b,Request request,Admission admission,Reg allActiveCompleted);
        Terminal rejected(R8WordBuilder b,Request request,Reg failedLane,boolean unresolved);
        Terminal unknown(R8WordBuilder b,Request request,Admission admission);
    }
    private R8NativeExternalVector(){}
    private static List<Reg> lane(ValueShape value,BoundProvider provider,int lane){List<Reg> words=new ArrayList<>();long offset=Math.multiplyExact(provider.stride,lane);for(int word=0;word<provider.words;word++)words.add(value.word(offset+word*8L,provider.width>64?64:provider.width));return words;}
    private static void copy(R8WordBuilder b,Reg status,Reg outcome,Reg observation,Reg completed,Terminal actual){b.move(status,actual.status());b.move(outcome,actual.outcome());b.move(observation,actual.observation());b.move(completed,actual.completed());}
    static Result emit(R8WordBuilder b,Runtime runtime,Request request){
        BoundProvider p=Objects.requireNonNull(runtime.provider());String service=p.recipe.serviceId();boolean writing=writes(service),masked=masked(service);Environment env=request.environment();
        if(p.recipe.target()!=b.target()||!request.base().type().equals(p.base)||writing!=(request.value()!=null)||masked!=(request.mask()!=null)||p.merge!=(request.merge()!=null)||writing&&!request.value().type().equals(p.vector)||p.merge&&!request.merge().type().equals(p.vector))throw invalid("Actual external vector typed operands differ");
        if(masked&&(request.mask().type().kind()!=TypeKind.VECTOR||!request.mask().type().elementTypeId().equals("bool")||env.layouts().get(request.mask().type().id()).repeat().count().intValueExact()!=p.count))throw invalid("Exact external vector mask lane geometry differs");
        Label empty=b.label("external-vector-no-active"),denied=b.label("external-vector-prestart-denied"),preUnknown=b.label("external-vector-prestart-unknown"),lockedDenied=b.label("external-vector-locked-denied"),lockedUnknown=b.label("external-vector-locked-unknown"),unknown=b.label("external-vector-started-unknown"),stopped=b.label("external-vector-stop-lanes"),finished=b.label("external-vector-finished"),done=b.label("external-vector-result");
        Reg status=b.fresh("vector-status"),outcome=b.fresh("vector-outcome"),observation=b.fresh("vector-observation"),completed=b.fresh("vector-completed"),count=b.fresh("active-lane-count"),failedLane=b.fresh("failed-active-lane"),full=b.fresh("all-active-completed");b.literal(count,0);b.literal(failedLane,0);b.literal(full,0);
        List<Reg> active=new ArrayList<>(),addresses=new ArrayList<>(),output=new ArrayList<>(),retained=new ArrayList<>();
        for(int i=0;i<p.count;i++){
            Reg on=masked?request.mask().word(i,8):b.literal(1);atMost(b,on,b.literal(1),preUnknown);active.add(on);Label nextMask=b.label("external-first-active-lane");b.branchZero(and(b,on,eq(b,count,b.literal(0))),nextMask);b.literal(failedLane,i);b.mark(nextMask);b.move(count,add(b,count,on));Reg address=b.fresh("external-lane-address");b.literal(address,0);addresses.add(address);
            if(!writing){List<Reg> merge=p.merge?lane(request.merge(),p,i):List.of();for(int w=0;w<p.words;w++){Reg data=b.fresh("external-lane-value"),result=b.fresh("external-lane-output");if(p.merge)b.move(data,merge.get(w));else b.literal(data,0);b.literal(result,0);retained.add(data);output.add(result);}}
        }
        b.branchZero(count,empty);Reg total=checkedMultiply(b,count,p.width/8,denied);Admission a=runtime.admit(b,request,active,count,total,denied,preUnknown);
        equal(b,a.actor(),env.actor(),denied);equal(b,a.scope(),env.scope(),denied);equal(b,a.capability(),request.capability().single(),denied);equal(b,a.token(),request.token().single(),denied);nonzero(b,a.pinObservation(),denied);nonzero(b,a.reservation(),denied);nonzero(b,a.regionIdentity(),denied);
        Reg directory=directory(b,env.context(),preUnknown),gate=directoryLock(b,directory);acquire(b,gate);Reference ref=reference(b,directory,request.base().single(),env.index(b,p.base),lockedDenied,lockedUnknown);Reg allocation=ref.allocation();
        expectedField(b,allocation,"AllocationHeader","kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","EXTERN_REGION"),lockedUnknown);equal(b,ref.allocationId(),a.allocationId(),lockedUnknown);equal(b,ref.generation(),a.allocationGeneration(),lockedUnknown);equal(b,field(b,allocation,"AllocationHeader","region_contract_id"),a.regionIdentity(),lockedUnknown);nonzero(b,field(b,allocation,"AllocationHeader","pin_count"),lockedUnknown);
        Reg physical=field(b,allocation,"AllocationHeader","physical_base");equal(b,a.address(),checkedAdd(b,physical,ref.offset(),lockedUnknown),lockedUnknown);constant(b,and(b,a.address(),b.literal(p.baseAlignment.subtract(BigInteger.ONE))),0,lockedDenied);
        for(int i=0;i<p.count;i++){
            Label next=b.label("external-inactive-lane");b.branchZero(active.get(i),next);b.literal(failedLane,i);Reg offset=checkedAdd(b,ref.offset(),b.literal(BigInteger.valueOf(p.stride).multiply(BigInteger.valueOf(i))),lockedDenied),end=checkedAdd(b,offset,b.literal(p.width/8),lockedDenied);
            atMost(b,ref.lower(),offset,lockedDenied);atMost(b,end,ref.upper(),lockedDenied);Reg address=checkedAdd(b,physical,offset,lockedDenied);checkedAdd(b,address,b.literal(p.width/8),lockedDenied);aligned(b,address,p.alignment,lockedDenied);
            Reference bounded=new Reference(ref.descriptor(),allocation,ref.payload(),ref.allocationId(),ref.generation(),offset,ref.lower(),ref.upper(),ref.rights(),ref.leaseId(),ref.life());Access access=access(b,directory,bounded,env.actor(),env.scope(),b.literal(p.width/8),p.alignment,writing,false,lockedDenied);equal(b,access.address(),address,lockedUnknown);b.move(addresses.get(i),address);
            if(writing&&p.lane.kind()==TypeKind.BOOL)atMost(b,lane(request.value(),p,i).get(0),b.literal(1),lockedDenied);b.mark(next);
        }
        release(b,gate);Reg start=runtime.start(b,request,a,active,addresses);Label started=b.label("external-vector-started");b.branchZero(start,started);b.branchZero(eq(b,start,b.literal(1)),unknown);b.jump(denied);b.mark(started);
        Reg wideScratch=p.pieces.equals(List.of(128))?b.scratch(16,16).base():null;
        for(int i=0;i<p.count;i++){
            Label next=b.label("external-vector-next-lane"),dispatch=b.label("external-vector-dispatch-lane");b.branchZero(active.get(i),next);b.literal(failedLane,i);Reg begin=runtime.beforeLane(b,request,a,i,addresses.get(i));b.branchZero(begin,dispatch);b.branchZero(eq(b,begin,b.literal(1)),unknown);b.jump(stopped);b.mark(dispatch);physicalFence(b);
            List<Reg> input=writing?lane(request.value(),p,i):List.of(),actual=new ArrayList<>();int displacement=0;
            for(int piece=0;piece<p.pieces.size();piece++){
                int width=p.pieces.get(piece);Reg address=displacement==0?addresses.get(i):add(b,addresses.get(i),b.literal(displacement));List<Reg> words;
                if(width==128)words=R8NativeBoundaryScalar.wide(b,writing,address,"REGISTERED_EXTERN",Math.toIntExact(Math.min(16,p.alignment)),input,wideScratch);
                else if(writing){Reg value=input.get(piece);R8NativeBoundaryScalar.store(b,address,width,"REGISTERED_EXTERN",value);words=List.of(value);}else words=List.of(R8NativeBoundaryScalar.load(b,address,width,"REGISTERED_EXTERN"));
                physicalFence(b);actual.addAll(words);constant(b,runtime.piece(b,request,a,i,piece,width,words),0,unknown);displacement+=width/8;
            }
            if(p.volatileAccess)physicalFence(b);
            if(!writing&&p.lane.kind()==TypeKind.BOOL){Label canonical=b.label("external-vector-bool-valid");b.branchZero(ult(b,b.literal(1),actual.get(0)),canonical);constant(b,runtime.invalidBoolean(b,request,a,i,actual.get(0)),0,unknown);b.jump(stopped);b.mark(canonical);}
            Reg laneEnd=runtime.laneCompleted(b,request,a,i,actual);Label completeLane=b.label("external-vector-lane-known");b.branchZero(laneEnd,completeLane);b.branchZero(eq(b,laneEnd,b.literal(1)),unknown);b.jump(stopped);b.mark(completeLane);
            if(!writing)for(int w=0;w<p.words;w++)b.move(retained.get(i*p.words+w),actual.get(w));b.mark(next);
        }
        b.literal(full,1);b.jump(finished);b.mark(stopped);b.literal(full,0);b.mark(finished);copy(b,status,outcome,observation,completed,runtime.finish(b,request,a,full));atMost(b,completed,full,unknown);atMost(b,status,b.literal(3),unknown);Label incomplete=b.label("external-vector-incomplete-result");b.branchZero(completed,incomplete);constant(b,status,0,unknown);nonzero(b,observation,unknown);for(int i=0;i<output.size();i++)b.move(output.get(i),retained.get(i));b.mark(incomplete);b.jump(done);
        b.mark(unknown);copy(b,status,outcome,observation,completed,runtime.unknown(b,request,a));b.literal(status,2);b.literal(completed,0);b.jump(done);
        b.mark(lockedDenied);release(b,gate);b.jump(denied);b.mark(lockedUnknown);release(b,gate);b.jump(preUnknown);
        b.mark(denied);copy(b,status,outcome,observation,completed,runtime.rejected(b,request,failedLane,false));b.literal(completed,0);b.jump(done);
        b.mark(preUnknown);copy(b,status,outcome,observation,completed,runtime.rejected(b,request,failedLane,true));b.literal(status,2);b.literal(completed,0);b.jump(done);
        b.mark(empty);copy(b,status,outcome,observation,completed,runtime.noActive(b,new EmptyRequest(env,request.capability(),request.token(),active)));atMost(b,completed,b.literal(1),preUnknown);atMost(b,status,b.literal(3),preUnknown);Label noPayload=b.label("external-vector-empty-no-payload");b.branchZero(completed,noPayload);constant(b,status,0,preUnknown);nonzero(b,observation,preUnknown);for(int i=0;i<output.size();i++)b.move(output.get(i),retained.get(i));b.mark(noPayload);b.jump(done);
        b.mark(done);return new Result(status,outcome,observation,completed,output);
    }
}
