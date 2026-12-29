package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.TypeKind;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Bounded confirmed-prefix stream and entropy transitions using exact admitted native endpoints. */
final class R8NativeCountedService {
    private static final Set<String> SERVICES=Set.of("io.stream.read","io.stream.write","io.console.read","io.console.write","os.random.bytes");
    static boolean supports(String service){return SERVICES.contains(service);}
    static boolean read(String service){return service.endsWith(".read");}
    static boolean random(String service){return service.equals("os.random.bytes");}
    static boolean write(String service){return service.endsWith(".write");}
    static final class BoundProvider {
        final R8NativeServiceLowering.SelectedRecipe recipe;final R8ServiceDomain.Binding binding;final ContentRef provider;final List<Map<String,Object>> endpoints;
        BoundProvider(R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef provider,List<Map<String,Object>> endpoints){this.recipe=recipe;this.binding=binding;this.provider=provider;this.endpoints=List.copyOf(endpoints);}
    }
    static BoundProvider bind(R8EvidenceStore store,R8Budget.Profile budget,R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef provider){
        if(!supports(recipe.serviceId())||!binding.serviceId().equals(recipe.serviceId())||!Set.of("OWNED_STREAM_ROUTE","TARGET_NATIVE").contains(recipe.route()))throw invalid("Exact adopted counted service route required");
        store.verifyPresent(provider);var selected=R8StandardServiceRoute.verify(store,budget,binding,recipe.target());if(!selected.reference().equals(recipe.recipeRef()))throw invalid("Counted service selected descriptor differs");
        var proof=store.readJson(provider);if(!"NativeCountedServiceProvider/1".equals(proof.get("kind"))||!recipe.serviceId().equals(proof.get("service_id"))||!recipe.target().id.equals(proof.get("target"))||!recipe.recipeRef().wire().equals(proof.get("selected_route_ref")))throw invalid("Actual counted provider service identity differs");
        var endpoints=Json.array(selected.document().get("selected_endpoints")).stream().map(Json::object).toList();if(endpoints.isEmpty()||!endpoints.equals(proof.get("native_endpoints")))throw invalid("Exact actual counted service endpoint bindings required");
        for(String field:List.of("actual_guard_ref","handle_affinity_ref","buffer_preflight_ref","count_status_observer_ref","prefix_observer_ref","finite_chunk_plan_ref","reservation_plan_ref","token_plan_ref","terminal_observer_ref"))store.verifyPresent(ContentRef.read(proof.get(field)));
        return new BoundProvider(recipe,binding,provider,endpoints);
    }
    record Request(Environment environment,ValueShape capability,ValueShape token,ValueShape buffer,ValueShape length){Request{for(Object value:List.of(environment,capability,token))Objects.requireNonNull(value);}}
    /** Actual previously reserved and pinned input or private receive/result backing. */
    record Admission(Reg address,Reg extent,Reg requested,Reg maxChunk,Reg maxDispatches,Reg actor,Reg scope,Reg capability,Reg token,Reg reservation,
                     Reg pinObservation,Reg allocationId,Reg allocationGeneration,Reg allocationOffset,Reg pinLease,Reg backingCharge,
                     R8NativeRaceLowering.Region cellScratch){Admission{for(Reg value:List.of(address,extent,requested,maxChunk,maxDispatches,actor,scope,capability,token,reservation,pinObservation,allocationId,allocationGeneration,allocationOffset,pinLease,backingCharge))Objects.requireNonNull(value);}}
    /** Native or owning-broker response: 0 progress, 1 EOF, 2 temporary, 3 known failure, 4 unknown. Count is usable only with observedCount=1. */
    record Chunk(Reg disposition,Reg observedCount,Reg actualCount,Reg nativeCode,Reg observation){Chunk{for(Reg value:List.of(disposition,observedCount,actualCount,nativeCode,observation))Objects.requireNonNull(value);}}
    /** Actual normal/partial/error/unknown terminal, with confirmed count and optional actual immutable entropy prefix. */
    record Terminal(Reg status,Reg outcome,Reg observation,Reg resultCount,Reg resultDescriptor,Reg resultLength,Reg payloadKind){Terminal{for(Reg value:List.of(status,outcome,observation,resultCount,resultDescriptor,resultLength,payloadKind))Objects.requireNonNull(value);}}
    record Result(Reg status,Reg outcome,Reg observation,Reg count,Reg descriptor,Reg length,Reg payloadKind){}
    interface Runtime {
        BoundProvider provider();
        Admission admit(R8WordBuilder b,Request request,Label denied,Label unknown);
        Terminal zero(R8WordBuilder b,Request request,Admission admission);
        /** Zero actual started, one actual not started, other unknown. */
        Reg start(R8WordBuilder b,Request request,Admission admission);
        /** Actual one physical send/receive/entropy endpoint; prior dispatches are never repeated on uncertainty; the actual per-endpoint start ledger is independent of this dispatch ordinal. */
        Chunk chunk(R8WordBuilder b,Request request,Admission admission,Reg offset,Reg bytes,Reg dispatchOrdinal);
        /** Retain actual native status/count and owning cursor, buffer and D11 race transition for this exact prefix. The admitted exclusive pin remains held until terminal settlement. */
        Reg confirm(R8WordBuilder b,Request request,Admission admission,Chunk chunk,Reg prior,Reg total);
        Terminal finish(R8WordBuilder b,Request request,Admission admission,Reg confirmed,Reg disposition,Reg nativeCode,Reg dispatches);
        Reg settleVerified(R8WordBuilder b,Request request,Admission admission,Terminal actual);
        Terminal reject(R8WordBuilder b,Request request,boolean unknown);
        Terminal unknown(R8WordBuilder b,Request request,Admission admission,Reg confirmed,Reg dispatches);
    }
    private R8NativeCountedService(){}
    private record Receive(Reference reference,Access access){}
    private static Receive receiveAccess(R8WordBuilder b,Environment env,Request request,Admission a,Reg dir,Reg count,Label fail){
        Reference ref=reference(b,dir,request.buffer().single(),env.index(b,request.buffer().type()),fail);equal(b,ref.allocationId(),a.allocationId(),fail);equal(b,ref.generation(),a.allocationGeneration(),fail);equal(b,ref.offset(),a.allocationOffset(),fail);
        Reg allocation=ref.allocation();constant(b,and(b,ref.rights(),b.literal(3)),3,fail);nonzero(b,field(b,allocation,"AllocationHeader","pin_count"),fail);Reg lease=lookup(b,table(b,dir,"LeaseRecord",fail),a.pinLease(),fail);
        expectedField(b,lease,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),fail);expectedField(b,lease,"LeaseRecord","access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"),fail);nonzero(b,field(b,lease,"LeaseRecord","pin_count"),fail);
        equal(b,field(b,lease,"LeaseRecord","allocation_id"),ref.allocationId(),fail);equal(b,field(b,lease,"LeaseRecord","generation"),ref.generation(),fail);equal(b,field(b,lease,"LeaseRecord","holder_scope"),env.scope(),fail);
        Reg end=checkedAdd(b,ref.offset(),count,fail);atMost(b,ref.lower(),ref.offset(),fail);atMost(b,end,ref.upper(),fail);atMost(b,field(b,lease,"LeaseRecord","lower"),ref.offset(),fail);atMost(b,end,field(b,lease,"LeaseRecord","upper"),fail);
        Reg address=checkedAdd(b,field(b,allocation,"AllocationHeader","physical_base"),ref.offset(),fail);equal(b,address,a.address(),fail);Reg map=lookup(b,table(b,dir,"InitMapRecord",fail),field(b,allocation,"AllocationHeader","init_bitmap_ref"),fail);
        return new Receive(ref,new Access(address,ref.offset(),count,allocation,map));
    }
    private static void disjoint(R8WordBuilder b,Reg base,Reg extent,Reg other,Reg bytes,Label invalid){Reg end=checkedAdd(b,base,extent,invalid),limit=checkedAdd(b,other,bytes,invalid);require(b,binary(b,"OR",not(b,ult(b,base,limit)),not(b,ult(b,other,end))),invalid);}
    private static void scratch(R8WordBuilder b,Reg directory,Receive receive,R8NativeRaceLowering.Region scratch,Label fail){
        pointer(b,scratch.base(),8,fail);nonzero(b,scratch.chargeId(),fail);equal(b,scratch.extent(),checkedMultiply(b,scratch.capacity(),8,fail),fail);disjoint(b,scratch.base(),scratch.extent(),receive.access().address(),receive.access().size(),fail);
        for(String record:List.of("AllocationHeader","SliceDescriptor","TypedCellRecord","TypeLayoutRecord")){Table actual=table(b,directory,record,fail);disjoint(b,scratch.base(),scratch.extent(),actual.base(),actual.extent(),fail);}
    }
    private static Access pinnedRead(R8WordBuilder b,Environment env,ValueShape buffer,Admission a,Reg dir,Label fail){
        Reference ref=reference(b,dir,buffer.single(),env.index(b,buffer.type()),fail);equal(b,ref.allocationId(),a.allocationId(),fail);equal(b,ref.generation(),a.allocationGeneration(),fail);equal(b,ref.offset(),a.allocationOffset(),fail);
        Reg lease=lookup(b,table(b,dir,"LeaseRecord",fail),a.pinLease(),fail);expectedField(b,lease,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),fail);expectedField(b,lease,"LeaseRecord","access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"),fail);nonzero(b,field(b,lease,"LeaseRecord","pin_count"),fail);
        equal(b,field(b,lease,"LeaseRecord","allocation_id"),ref.allocationId(),fail);equal(b,field(b,lease,"LeaseRecord","generation"),ref.generation(),fail);equal(b,field(b,lease,"LeaseRecord","holder_scope"),env.scope(),fail);constant(b,and(b,ref.rights(),b.literal(1)),1,fail);
        Reg end=checkedAdd(b,ref.offset(),a.requested(),fail);atMost(b,end,ref.upper(),fail);atMost(b,field(b,lease,"LeaseRecord","lower"),ref.offset(),fail);atMost(b,end,field(b,lease,"LeaseRecord","upper"),fail);
        Reg address=checkedAdd(b,field(b,ref.allocation(),"AllocationHeader","physical_base"),ref.offset(),fail);equal(b,address,a.address(),fail);Reg map=lookup(b,table(b,dir,"InitMapRecord",fail),field(b,ref.allocation(),"AllocationHeader","init_bitmap_ref"),fail);return new Access(address,ref.offset(),a.requested(),ref.allocation(),map);
    }
    private static void preflightBuffer(R8WordBuilder b,BoundProvider p,Request request,Admission a,Reg dir,Label fail){
        Environment env=request.environment();String service=p.recipe.serviceId();nonzero(b,a.reservation(),fail);equal(b,a.actor(),env.actor(),fail);equal(b,a.scope(),env.scope(),fail);equal(b,a.capability(),request.capability().single(),fail);equal(b,a.token(),request.token().single(),fail);
        if(request.length()!=null)equal(b,a.requested(),request.length().single(),fail);atMost(b,a.requested(),a.extent(),fail);
        if(service.equals("io.console.write")){ValueShape buffer=request.buffer();if(buffer.type().kind()==TypeKind.BYTES)equal(b,a.requested(),buffer.word(8,64),fail);else{Reference full=reference(b,dir,buffer.single(),env.index(b,buffer.type()),fail);equal(b,a.requested(),checkedSubtract(b,full.upper(),full.offset(),fail),fail);}}
        Label empty=b.label("counted-empty-buffer");b.branchZero(a.requested(),empty);nonzero(b,a.maxChunk(),fail);nonzero(b,a.maxDispatches(),fail);pointer(b,a.address(),1,fail);checkedAdd(b,a.address(),a.extent(),fail);nonzero(b,a.pinObservation(),fail);nonzero(b,a.backingCharge(),fail);
        if(read(service)){
            Receive receive=receiveAccess(b,env,request,a,dir,a.requested(),fail);var plan=new R8NativeMemoryTransaction.AccessPlan(receive.reference(),receive.access(),b.literal(0),b.literal(0),false,true);
            R8NativeMemoryTransaction.bitmapPlan(b,dir,receive.access(),fail);scratch(b,dir,receive,Objects.requireNonNull(a.cellScratch()),fail);R8NativeMemoryTransaction.prepareRawCells(b,dir,plan,a.cellScratch(),fail,fail,fail);
        }else if(write(service)){
            ValueShape buffer=request.buffer();if(buffer.type().kind()==TypeKind.BYTES){var view=R8NativeManagedLowering.immutable(b,buffer,env,dir,fail);equal(b,view.address(),a.address(),fail);atMost(b,a.requested(),view.length(),fail);if(service.equals("io.console.write"))equal(b,a.requested(),view.length(),fail);}
            else initialized(b,dir,pinnedRead(b,env,buffer,a,dir,fail),fail);
        }else if(request.buffer()!=null)throw invalid("Random service has no caller byte buffer");
        b.mark(empty);
    }
    private static void applyReceivePrefix(R8WordBuilder b,Request request,Admission a,Reg directory,Reg prior,Reg count,Label fail){
        Receive source=receiveAccess(b,request.environment(),request,a,directory,a.requested(),fail);Reference ref=source.reference();Reg offset=checkedAdd(b,ref.offset(),prior,fail),address=checkedAdd(b,source.access().address(),prior,fail);
        Reference prefix=new Reference(ref.descriptor(),ref.allocation(),ref.payload(),ref.allocationId(),ref.generation(),offset,ref.lower(),ref.upper(),ref.rights(),ref.leaseId(),ref.life());Access access=new Access(address,offset,count,ref.allocation(),source.access().initMap());
        var plan=new R8NativeMemoryTransaction.AccessPlan(prefix,access,b.literal(0),b.literal(0),false,true);var cells=R8NativeMemoryTransaction.prepareRawCells(b,directory,plan,Objects.requireNonNull(a.cellScratch()),fail,fail,fail);var bitmap=R8NativeMemoryTransaction.bitmapPlan(b,directory,access,fail);
        R8NativeMemoryTransaction.markBytes(b,bitmap,true);R8NativeMemoryTransaction.invalidateRawCells(b,cells);
    }
    private static void verifyEntropy(R8WordBuilder b,Request request,Admission a,Reg directory,Reg descriptor,Reg length,Reg payload,Reg count,Reg status,Label fail){
        atMost(b,payload,b.literal(2),fail);Label noBytes=b.label("entropy-no-payload"),partial=b.label("entropy-partial-prefix"),done=b.label("entropy-payload-checked");b.branchZero(payload,noBytes);constant(b,status,0,fail);equal(b,length,count,fail);
        b.branchZero(eq(b,payload,b.literal(1)),partial);equal(b,count,a.requested(),fail);b.mark(partial);
        var env=request.environment();var bytes=env.graph().type("bytes");if(bytes==null)throw invalid("Exact immutable entropy result type missing");var value=new ValueShape(bytes,List.of(new R8NativeManagedLowering.Piece(descriptor,0,64),new R8NativeManagedLowering.Piece(length,64,64)));
        var actual=R8NativeManagedLowering.immutable(b,value,env,directory,fail);equal(b,actual.length(),count,fail);Reg index=b.fresh("entropy-confirmed-byte");b.literal(index,0);Label scan=b.label("entropy-confirmed-compare");b.mark(scan);b.branchZero(ult(b,index,count),done);equal(b,loadByte(b,add(b,actual.address(),index),0),loadByte(b,add(b,a.address(),index),0),fail);b.move(index,add(b,index,b.literal(1)));b.jump(scan);
        b.mark(noBytes);constant(b,descriptor,0,fail);constant(b,length,0,fail);b.mark(done);
    }
    static Result emit(R8WordBuilder b,Runtime runtime,Request request){
        BoundProvider provider=Objects.requireNonNull(runtime.provider());String service=provider.recipe.serviceId();if(!supports(service)||provider.recipe.target()!=b.target()||!Objects.equals(request.capability().type(),provider.binding.authorityType())||!request.token().type().equals(provider.binding.tokenType()))throw invalid("Actual counted service typed source differs");
        boolean reading=read(service),entropy=random(service);if((request.buffer()!=null)==entropy||request.length()==null&&!service.equals("io.console.write"))throw invalid("Exact counted service input shape differs");
        Label denied=b.label("counted-not-started"),preUnknown=b.label("counted-prestart-unknown"),zero=b.label("counted-zero-length"),lockedDenied=b.label("counted-locked-denied"),lockedUnknown=b.label("counted-locked-unknown"),unknown=b.label("counted-effect-unknown"),loop=b.label("counted-next-chunk"),finished=b.label("counted-finish"),done=b.label("counted-result");
        Reg status=b.fresh("counted-status"),outcome=b.fresh("counted-outcome"),observation=b.fresh("counted-observation"),resultCount=b.fresh("counted-result-count"),descriptor=b.fresh("counted-bytes-descriptor"),length=b.fresh("counted-bytes-length"),payload=b.fresh("counted-payload-kind"),confirmed=b.fresh("confirmed-prefix"),starts=b.fresh("counted-dispatches"),disposition=b.fresh("counted-terminal-kind"),nativeCode=b.fresh("counted-native-code");
        for(Reg value:List.of(confirmed,starts,disposition,nativeCode,descriptor,length,payload))b.literal(value,0);
        Admission a=runtime.admit(b,request,denied,preUnknown);Reg dir=directory(b,request.environment().context(),preUnknown),gate=directoryLock(b,dir);acquire(b,gate);preflightBuffer(b,provider,request,a,dir,lockedDenied);release(b,gate);b.branchZero(a.requested(),zero);
        Reg start=runtime.start(b,request,a);Label started=b.label("counted-started");b.branchZero(start,started);b.branchZero(eq(b,start,b.literal(1)),unknown);b.jump(denied);b.mark(started);
        b.mark(loop);Reg remaining=checkedSubtract(b,a.requested(),confirmed,unknown);b.branchZero(remaining,finished);Label capacity=b.label("counted-dispatch-capacity"),chunkReady=b.label("counted-chunk-size"),bounded=b.label("counted-chunk-bounded");b.branchZero(ult(b,starts,a.maxDispatches()),capacity);
        Reg chunkLength=b.fresh("counted-chunk-length");b.move(chunkLength,a.maxChunk());b.branchZero(ult(b,remaining,a.maxChunk()),chunkReady);b.move(chunkLength,remaining);b.mark(chunkReady);nonzero(b,chunkLength,unknown);b.move(starts,checkedAdd(b,starts,b.literal(1),unknown));
        Chunk actual=runtime.chunk(b,request,a,confirmed,chunkLength,starts);atMost(b,actual.disposition(),b.literal(4),unknown);nonzero(b,actual.observation(),unknown);constant(b,actual.observedCount(),1,unknown);atMost(b,actual.actualCount(),chunkLength,unknown);b.branchZero(not(b,eq(b,actual.disposition(),b.literal(4))),unknown);
        Reg newTotal=checkedAdd(b,confirmed,actual.actualCount(),unknown);atMost(b,newTotal,a.requested(),unknown);
        if(reading){Label noBytes=b.label("counted-no-received-prefix"),applied=b.label("counted-receive-prefix-applied");b.branchZero(actual.actualCount(),noBytes);acquire(b,gate);applyReceivePrefix(b,request,a,dir,confirmed,actual.actualCount(),lockedUnknown);release(b,gate);b.jump(applied);b.mark(noBytes);b.mark(applied);}
        constant(b,runtime.confirm(b,request,a,actual,confirmed,newTotal),0,unknown);b.move(confirmed,newTotal);b.move(disposition,actual.disposition());b.move(nativeCode,actual.nativeCode());
        b.branchZero(eq(b,actual.disposition(),b.literal(0)),finished);b.branchZero(actual.actualCount(),finished);if(!entropy)b.branchZero(eq(b,actual.actualCount(),chunkLength),finished);b.jump(loop);
        b.mark(capacity);b.literal(disposition,5);b.jump(finished);b.mark(finished);Terminal actualTerminal=runtime.finish(b,request,a,confirmed,disposition,nativeCode,starts);copy(b,status,outcome,observation,resultCount,descriptor,length,payload,actualTerminal);equal(b,resultCount,confirmed,unknown);atMost(b,status,b.literal(3),unknown);
        if(entropy){acquire(b,gate);verifyEntropy(b,request,a,dir,descriptor,length,payload,resultCount,status,lockedUnknown);release(b,gate);}else{constant(b,descriptor,0,unknown);constant(b,length,0,unknown);constant(b,payload,0,unknown);}constant(b,runtime.settleVerified(b,request,a,actualTerminal),0,unknown);b.jump(done);
        b.mark(lockedUnknown);release(b,gate);b.jump(unknown);b.mark(unknown);copy(b,status,outcome,observation,resultCount,descriptor,length,payload,runtime.unknown(b,request,a,confirmed,starts));b.literal(status,2);b.literal(descriptor,0);b.literal(length,0);b.literal(payload,0);b.jump(done);
        b.mark(lockedDenied);release(b,gate);b.jump(denied);b.mark(denied);copy(b,status,outcome,observation,resultCount,descriptor,length,payload,runtime.reject(b,request,false));b.literal(descriptor,0);b.literal(length,0);b.literal(payload,0);b.jump(done);
        b.mark(preUnknown);copy(b,status,outcome,observation,resultCount,descriptor,length,payload,runtime.reject(b,request,true));b.literal(status,2);b.literal(descriptor,0);b.literal(length,0);b.literal(payload,0);b.jump(done);
        b.mark(zero);copy(b,status,outcome,observation,resultCount,descriptor,length,payload,runtime.zero(b,request,a));constant(b,resultCount,0,preUnknown);constant(b,length,0,preUnknown);constant(b,descriptor,0,preUnknown);atMost(b,payload,b.literal(entropy?1:0),preUnknown);b.jump(done);
        b.mark(done);return new Result(status,outcome,observation,resultCount,descriptor,length,payload);
    }
    private static void copy(R8WordBuilder b,Reg status,Reg outcome,Reg observation,Reg count,Reg descriptor,Reg length,Reg payload,Terminal actual){b.move(status,actual.status());b.move(outcome,actual.outcome());b.move(observation,actual.observation());b.move(count,actual.resultCount());b.move(descriptor,actual.resultDescriptor());b.move(length,actual.resultLength());b.move(payload,actual.payloadKind());}
}
