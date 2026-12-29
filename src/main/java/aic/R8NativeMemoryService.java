package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** D10 managed-memory services using the actual D08 arena transaction and D20 backing provider. */
final class R8NativeMemoryService {
    private R8NativeMemoryService(){}
    static boolean supportsService(String service){return "memory.allocate".equals(service)||"memory.release".equals(service);}
    static final class BoundProvider {
        final R8NativeServiceLowering.SelectedRecipe recipe;
        final R8ServiceDomain.Binding binding;
        final ContentRef provider;
        final List<Map<String,Object>> endpoints;
        final Type reference;
        private BoundProvider(R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef provider,List<Map<String,Object>> endpoints,Type reference){
            this.recipe=recipe;this.binding=binding;this.provider=provider;this.endpoints=List.copyOf(endpoints);this.reference=reference;
        }
    }
    static BoundProvider bind(R8EvidenceStore store,R8Budget.Profile budget,R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef provider){
        String service=recipe.serviceId();boolean allocate=service.equals("memory.allocate");
        if(!supportsService(service)||!service.equals(binding.serviceId())||!recipe.route().equals("TARGET_NATIVE"))throw invalid("Exact managed-memory service route required");
        store.verifyPresent(provider);store.verifyPresent(binding.ref());
        var selected=R8StandardServiceRoute.verify(store,budget,binding,recipe.target());
        if(!selected.reference().equals(recipe.recipeRef()))throw invalid("Exact selected managed-memory route differs");
        var capability=R8ServiceRegistry.capability(binding.authorityType());String right=allocate?"ALLOCATE":"RELEASE";
        if(!capability.kind().equals("MANAGED_MEMORY")||!capability.rights().contains(right))throw invalid("Exact managed-memory capability right required");
        Type reference=allocate?binding.context().graph().type(binding.t()):binding.argumentTypes().get(0);
        if(reference.kind()!=TypeKind.REFERENCE||!reference.referentTypeId().equals("u8")||!reference.field("ownership").equals("OWNER"))
            throw invalid("Exact managed byte owner required");
        var proof=store.readJson(provider);var endpoints=Json.array(selected.document().get("selected_endpoints")).stream().map(Json::object).toList();
        if(!"NativeMemoryServiceProvider/1".equals(proof.get("kind"))||!service.equals(proof.get("service_id"))||
                !recipe.target().id.equals(proof.get("target"))||!recipe.recipeRef().wire().equals(proof.get("selected_route_ref"))||
                !binding.ref().sha256().equals(proof.get("service_binding_sha256"))||!reference.id().equals(proof.get("reference_type"))||
                !right.equals(proof.get("required_right"))||!endpoints.equals(proof.get("native_endpoints")))throw invalid("Managed-memory provider selection differs");
        for(String field:List.of("actual_guard_ref","arena_backing_plan_ref","resource_reservation_ref","token_predecessor_ref",
                "start_observer_ref","terminal_observer_ref","physical_backing_observer_ref","settlement_plan_ref"))store.verifyPresent(ContentRef.read(proof.get(field)));
        return new BoundProvider(recipe,binding,provider,endpoints,reference);
    }
    record Request(Environment environment,R8NativeArenaAllocator.Runtime arena,ValueShape base,ValueShape size,ValueShape alignment,ValueShape capability,ValueShape effect){
        Request{
            for(Object value:List.of(environment,arena,capability,effect))Objects.requireNonNull(value);
            if(!environment.context().equals(arena.context())||!environment.actor().equals(arena.actor())||!environment.scope().equals(arena.scope()))
                throw invalid("Exact managed-memory runtime actor and scope required");
        }
    }
    record Capability(Reg descriptor,Reg handle,Reg generation,Reg holder,Reg holderScope,Reg resourceScope,Reg owner,Reg lifetime){}
    record Token(Reg descriptor,Reg sequence,Reg domain,Reg predecessor,Reg owner,Reg scope){}
    /** Provider binds every authority input and actual resource reservation before the directory transaction. */
    record Admission(Capability capability,Token token,Reg reservation,Reg authorization,Reg actor,Reg ownerScope,Reg lifetime,
                     Reg sourceDescriptor,Reg sourceAllocation,Reg sourceGeneration,Reg requestedSize,Reg requestedAlignment){
        Admission{for(Object value:List.of(capability,token,reservation,authorization,actor,ownerScope,lifetime,sourceDescriptor,sourceAllocation,sourceGeneration,requestedSize,requestedAlignment))Objects.requireNonNull(value);}
    }
    /** Actual D08 registered allocation identity, not an inferred native endpoint result. */
    record Region(Reg descriptor,Reg allocation,Reg generation,Reg address,Reg size,Reg actor,Reg ownerScope,Reg lifetime,Reg arena,Reg charge){}
    record Terminal(Reg completion,Reg observation,Reg errorCode){}
    record Result(Reg completion,Reg observation,Reg errorCode,Reg referenceDescriptor){}
    interface Runtime {
        BoundProvider provider();
        Admission admit(R8WordBuilder b,Request request,Label denied,Label unknown);
        /** Actual admitted backing extension/metadata growth; zero only on confirmed new availability.
         * This is internal resource preparation, before the source allocation/retirement starts. */
        Reg grow(R8WordBuilder b,Request request,Admission admission);
        /** Emit exact protected STARTED and token consumption under the directory lock, after the entire D08
         * transition has been prepared. No external endpoint or fallible action follows a successful start here.
         * Jump to unresolved before D08 publication on any uncertain start observation. */
        Reg startLocked(R8WordBuilder b,Request request,Admission admission,Reg directory,Region region,Label unresolved);
        /** Actual terminal/resource settlement outside the gate with the precise committed region identity. */
        Terminal complete(R8WordBuilder b,Request request,Admission admission,Region actual,Reg startObservation);
        Terminal notStarted(R8WordBuilder b,Request request,Admission admission,String reason);
        Terminal rejected(R8WordBuilder b,Request request,boolean unknown);
        Terminal unresolved(R8WordBuilder b,Request request,Admission admission,Reg startObservation);
    }
    private static void checkAdmission(R8WordBuilder b,Request request,Admission a,boolean allocate,Label fail){
        Environment env=request.environment();
        equal(b,a.actor(),env.actor(),fail);equal(b,a.ownerScope(),env.scope(),fail);
        nonzero(b,a.lifetime(),fail);nonzero(b,a.reservation(),fail);nonzero(b,a.authorization(),fail);
        equal(b,a.capability().descriptor(),request.capability().single(),fail);equal(b,a.token().descriptor(),request.effect().single(),fail);
        if(allocate){
            equal(b,a.requestedSize(),request.size().single(),fail);equal(b,a.requestedAlignment(),request.alignment().single(),fail);
            for(Reg r:List.of(a.sourceDescriptor(),a.sourceAllocation(),a.sourceGeneration()))constant(b,r,0,fail);
        }else{
            equal(b,a.sourceDescriptor(),request.base().single(),fail);nonzero(b,a.sourceAllocation(),fail);nonzero(b,a.sourceGeneration(),fail);
        }
    }
    private static void authorityLocked(R8WordBuilder b,Request request,Admission a,Reg directory,Label fail){
        Environment env=request.environment();Capability c=a.capability();Token t=a.token();
        Reg capability=valueDescriptor(b,directory,c.descriptor(),"capability_handle",env.index(b,request.capability().type()),fail);
        equal(b,field(b,capability,"DescriptorHeader","owner_actor_id"),c.holder(),fail);equal(b,field(b,capability,"DescriptorHeader","scope_id"),c.holderScope(),fail);
        equal(b,c.holder(),env.actor(),fail);equal(b,c.holderScope(),env.scope(),fail);
        Reg cp=fixedPayload(b,directory,capability,"CAPABILITY_PAYLOAD",fail);
        for(var item:Map.of("handle",c.handle(),"scope",c.resourceScope(),"generation",c.generation(),"owner_actor",c.owner(),"lifetime",c.lifetime()).entrySet()){
            nonzero(b,item.getValue(),fail);equal(b,field(b,cp,"CapabilityPayload",item.getKey()),item.getValue(),fail);
        }
        Reg token=valueDescriptor(b,directory,t.descriptor(),"effect_token",env.index(b,request.effect().type()),fail);
        equal(b,field(b,token,"DescriptorHeader","owner_actor_id"),t.owner(),fail);equal(b,field(b,token,"DescriptorHeader","scope_id"),t.scope(),fail);
        equal(b,t.owner(),env.actor(),fail);equal(b,t.scope(),env.scope(),fail);nonzero(b,t.domain(),fail);
        Reg tp=fixedPayload(b,directory,token,"EFFECT_TOKEN_PAYLOAD",fail);
        equal(b,field(b,tp,"EffectTokenPayload","sequence"),t.sequence(),fail);equal(b,field(b,tp,"EffectTokenPayload","domain"),t.domain(),fail);
        equal(b,field(b,tp,"EffectTokenPayload","predecessor"),t.predecessor(),fail);
        Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",fail),a.ownerScope(),fail);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),a.actor(),fail);equal(b,field(b,owner,"OwnerScopeRecord","lifetime_id"),a.lifetime(),fail);
    }
    private static Region allocationRegion(R8WordBuilder b,Admission a,R8NativeArenaAllocator.Allocation actual){
        return new Region(actual.descriptorId(),actual.allocationId(),b.literal(1),actual.address(),actual.size(),a.actor(),a.ownerScope(),a.lifetime(),actual.arenaId(),actual.arenaCharge());
    }
    private static Region retirementRegion(R8WordBuilder b,Request request,Admission a,Reg directory,R8NativeArenaAllocator.Retirement actual,Label fail){
        var ref=reference(b,directory,a.sourceDescriptor(),request.environment().index(b,request.base().type()),fail);
        equal(b,ref.allocationId(),a.sourceAllocation(),fail);equal(b,ref.generation(),a.sourceGeneration(),fail);
        equal(b,actual.allocationId(),ref.allocationId(),fail);equal(b,actual.generation(),ref.generation(),fail);
        equal(b,ref.life(),a.lifetime(),fail);Reg row=ref.allocation();
        Reg size=field(b,row,"AllocationHeader","size_bytes"),address=field(b,row,"AllocationHeader","physical_base");
        equal(b,a.requestedSize(),size,fail);equal(b,a.requestedAlignment(),field(b,row,"AllocationHeader","alignment_bytes"),fail);
        return new Region(a.sourceDescriptor(),actual.allocationId(),actual.generation(),address,size,a.actor(),a.ownerScope(),a.lifetime(),actual.arenaId(),actual.arenaCharge());
    }
    private static void verifyCommitted(R8WordBuilder b,Request request,Type referenceType,Region actual,boolean allocate,Reg directory,Label fail){
        Reg d=lookup(b,table(b,directory,"DescriptorHeader",fail),actual.descriptor(),fail);
        expectedField(b,d,"DescriptorHeader","state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE",allocate?"LIVE":"INVALIDATED"),fail);
        Reg row=lookup(b,table(b,directory,"AllocationHeader",fail),actual.allocation(),fail);
        expectedField(b,row,"AllocationHeader","state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE",allocate?"LIVE":"RETIRED"),fail);
        for(var item:Map.of("generation",actual.generation(),"physical_base",actual.address(),"size_bytes",actual.size(),
                "owner_actor_id",actual.actor(),"scope_id",actual.ownerScope(),"lifetime_id",actual.lifetime(),
                "region_contract_id",actual.arena(),"charge_id",actual.charge()).entrySet())equal(b,field(b,row,"AllocationHeader",item.getKey()),item.getValue(),fail);
        if(allocate){
            var ref=reference(b,directory,actual.descriptor(),request.environment().index(b,referenceType),fail);
            equal(b,ref.allocationId(),actual.allocation(),fail);equal(b,ref.generation(),actual.generation(),fail);
            constant(b,ref.offset(),0,fail);constant(b,ref.lower(),0,fail);equal(b,ref.upper(),actual.size(),fail);constant(b,ref.rights(),3,fail);
        }
    }
    private static void copy(R8WordBuilder b,Reg completion,Reg observation,Reg error,Terminal terminal){
        b.move(completion,terminal.completion());b.move(observation,terminal.observation());b.move(error,terminal.errorCode());
    }
    private static void preserve(R8WordBuilder b,Region target,Region source){
        var to=List.of(target.descriptor(),target.allocation(),target.generation(),target.address(),target.size(),target.actor(),target.ownerScope(),target.lifetime(),target.arena(),target.charge());
        var from=List.of(source.descriptor(),source.allocation(),source.generation(),source.address(),source.size(),source.actor(),source.ownerScope(),source.lifetime(),source.arena(),source.charge());
        for(int i=0;i<to.size();i++)b.move(to.get(i),from.get(i));
    }
    private static Region regionRegisters(R8WordBuilder b){
        return new Region(b.fresh(),b.fresh(),b.fresh(),b.fresh(),b.fresh(),b.fresh(),b.fresh(),b.fresh(),b.fresh(),b.fresh());
    }
    private static void reject(R8WordBuilder b,Runtime runtime,Request request,Admission admission,String reason,Reg completion,Reg observation,Reg error,Label unknown,Label done){
        copy(b,completion,observation,error,runtime.notStarted(b,request,admission,reason));
        require(b,binary(b,"OR",eq(b,completion,b.literal(1)),eq(b,completion,b.literal(3))),unknown);
        nonzero(b,observation,unknown);b.jump(done);
    }
    static Result emit(R8WordBuilder b,Runtime runtime,Request request,String service){
        BoundProvider p=Objects.requireNonNull(runtime.provider());boolean allocate=service.equals("memory.allocate");
        if(!supportsService(service)||!p.recipe.serviceId().equals(service)||p.recipe.target()!=b.target()||
                !p.binding.authorityType().equals(request.capability().type())||!p.binding.tokenType().equals(request.effect().type()))throw invalid("Actual managed-memory service source differs");
        if(allocate?(request.base()!=null||request.size()==null||request.alignment()==null||!request.size().type().id().equals("u64")||!request.alignment().type().id().equals("u64")):
                (request.base()==null||!p.reference.equals(request.base().type())||request.size()!=null||request.alignment()!=null))throw invalid("Exact managed-memory input form required");
        Label denied=b.label("memory-service-denied"),preUnknown=b.label("memory-service-unadmitted-unknown"),unknown=b.label("memory-service-unknown"),
                attempt=b.label("memory-service-prepare"),growth=b.label("memory-service-backing-growth"),alignment=b.label("memory-service-alignment"),
                overflow=b.label("memory-service-overflow"),stale=b.label("memory-service-stale"),nonbase=b.label("memory-service-nonbase"),
                owner=b.label("memory-service-owner-conflict"),borrow=b.label("memory-service-borrow-conflict"),done=b.label("memory-service-result");
        Reg completion=b.fresh(),observation=b.fresh(),error=b.fresh(),descriptor=b.fresh(),start=b.fresh();
        b.literal(descriptor,0);b.literal(start,0);
        Admission a=runtime.admit(b,request,denied,preUnknown);checkAdmission(b,request,a,allocate,unknown);
        Region region=regionRegisters(b);b.mark(attempt);
        if(allocate){
            Type byteType=request.environment().graph().type("u8");
            var plan=new R8NativeArenaAllocator.Request("HEAP",request.environment().index(b,p.reference),request.environment().index(b,byteType),
                    request.size().single(),request.alignment().single(),1,1,false,false);
            var result=R8NativeArenaAllocator.allocate(b,request.arena(),plan,growth,alignment,overflow,unknown,(builder,directory,prepared,invalid)->{
                authorityLocked(builder,request,a,directory,invalid);Region staged=allocationRegion(builder,a,prepared);
                equal(builder,staged.size(),a.requestedSize(),invalid);preserve(builder,region,staged);
                builder.move(start,runtime.startLocked(builder,request,a,directory,staged,invalid));nonzero(builder,start,invalid);
            });
            equal(b,result.descriptorId(),region.descriptor(),unknown);equal(b,result.allocationId(),region.allocation(),unknown);
        }else{
            var result=R8NativeArenaAllocator.free(b,request.arena(),request.base().single(),request.environment().index(b,p.reference),
                    growth,stale,stale,nonbase,owner,borrow,unknown,unknown,(builder,directory,prepared,invalid)->{
                        authorityLocked(builder,request,a,directory,invalid);Region staged=retirementRegion(builder,request,a,directory,prepared,invalid);
                        preserve(builder,region,staged);builder.move(start,runtime.startLocked(builder,request,a,directory,staged,invalid));nonzero(builder,start,invalid);
                    });
            equal(b,result.allocationId(),region.allocation(),unknown);equal(b,result.generation(),region.generation(),unknown);
        }
        Reg directory=directory(b,request.environment().context(),unknown),gate=directoryLock(b,directory);
        Label lockedUnknown=b.label("memory-service-committed-evidence-unknown");acquire(b,gate);
        verifyCommitted(b,request,p.reference,region,allocate,directory,lockedUnknown);release(b,gate);
        copy(b,completion,observation,error,runtime.complete(b,request,a,region,start));
        constant(b,completion,0,unknown);nonzero(b,observation,unknown);constant(b,error,0,unknown);
        if(allocate)b.move(descriptor,region.descriptor());b.jump(done);
        b.mark(lockedUnknown);release(b,gate);b.jump(unknown);
        b.mark(growth);
        Reg grew=runtime.grow(b,request,a);b.branchZero(grew,attempt);
        Label unavailable=b.label("memory-backing-unavailable"),blocked=b.label("memory-backing-blocked"),unresolved=b.label("memory-backing-unknown");
        b.branchZero(eq(b,grew,b.literal(1)),unavailable);reject(b,runtime,request,a,"RESOURCE.LIMIT",completion,observation,error,unknown,done);
        b.mark(unavailable);b.branchZero(binary(b,"OR",eq(b,grew,b.literal(2)),eq(b,grew,b.literal(3))),blocked);
        reject(b,runtime,request,a,"NATIVE.UNCLASSIFIED",completion,observation,error,unknown,done);
        b.mark(blocked);b.branchZero(eq(b,grew,b.literal(5)),unresolved);reject(b,runtime,request,a,"UNSUPPORTED.PROFILE",completion,observation,error,unknown,done);
        b.mark(unresolved);b.jump(unknown);
        if(allocate){
            b.mark(alignment);reject(b,runtime,request,a,"ADMISSION.INVALID_INPUT",completion,observation,error,unknown,done);
            b.mark(overflow);reject(b,runtime,request,a,"RESOURCE.LIMIT",completion,observation,error,unknown,done);
        }else{
            b.mark(stale);reject(b,runtime,request,a,"INVALIDATED.HANDLE_OR_GENERATION",completion,observation,error,unknown,done);
            b.mark(nonbase);reject(b,runtime,request,a,"ADMISSION.INVALID_INPUT",completion,observation,error,unknown,done);
            b.mark(owner);reject(b,runtime,request,a,"ADMISSION.PERMISSION",completion,observation,error,unknown,done);
            b.mark(borrow);reject(b,runtime,request,a,"ADMISSION.PERMISSION",completion,observation,error,unknown,done);
        }
        b.mark(unknown);copy(b,completion,observation,error,runtime.unresolved(b,request,a,start));b.literal(completion,2);b.literal(descriptor,0);b.jump(done);
        b.mark(denied);copy(b,completion,observation,error,runtime.rejected(b,request,false));
        require(b,binary(b,"OR",eq(b,completion,b.literal(1)),eq(b,completion,b.literal(3))),preUnknown);nonzero(b,observation,preUnknown);b.jump(done);
        b.mark(preUnknown);copy(b,completion,observation,error,runtime.rejected(b,request,true));b.literal(completion,2);b.literal(descriptor,0);
        b.mark(done);return new Result(completion,observation,error,descriptor);
    }
}
