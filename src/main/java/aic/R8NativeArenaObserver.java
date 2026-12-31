package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.*;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.Environment;
import aic.R8TypedCore.Node;
import java.util.List;
import static aic.R8NativeGuardLowering.*;

/** Generated source-site-bound readback of committed managed arena operations. */
final class R8NativeArenaObserver implements R8NativeArenaDispatch.Observation {
    private final Runtime runtime;
    private final Environment managed;
    private final R8NativeActorLowering actors;
    private final R8LegalIR.Operation operation;
    private R8NativeOperationEvents.MemoryRun reservation;
    R8NativeArenaObserver(Runtime runtime,Environment managed,R8NativeActorLowering actors,R8LegalIR.Operation operation){
        this.runtime=runtime;this.managed=managed;this.actors=actors;this.operation=operation;
    }
    @Override public void preflight(R8WordBuilder b,Node node,int maximumReceipts,Label unavailable,Label unknown){
        if(reservation!=null||operation.node()!=node)throw invalid("Actual arena evidence reservation differs from source occurrence");
        var admitted=actors.activeAdmission(b,runtime.context(),operation,unknown);var current=R8NativeActorLowering.currentIdentity(b,runtime.context(),unknown);
        equal(b,current.admissionOrdinal(),admitted.ordinal(),unknown);var roots=R8NativeOperationEvents.roots(b,runtime.context(),unknown);
        reservation=R8NativeOperationEvents.reserveMemory(b,runtime,roots,current,admitted.slot().semanticSite(),maximumReceipts,unavailable,unknown);
    }
    @Override public void finished(R8WordBuilder b,Node node,Label unknown){check(node);R8NativeOperationEvents.finishMemory(b,reservation,unknown);}
    private void check(Node node){if(reservation==null||operation.node()!=node)throw invalid("Actual managed arena observation has no prior source reservation");}
    @FunctionalInterface private interface Readback {List<Reg> read(Reg directory,Label bad);}
    private void retain(R8WordBuilder b,Node node,long kind,Readback readback,Label unknown){
        check(node);var current=R8NativeActorLowering.currentIdentity(b,runtime.context(),unknown);
        equal(b,current.actorId(),reservation.current().actorId(),unknown);equal(b,current.actorGeneration(),reservation.current().actorGeneration(),unknown);equal(b,current.occurrenceSequence(),reservation.current().occurrenceSequence(),unknown);equal(b,current.admissionOrdinal(),reservation.current().admissionOrdinal(),unknown);
        Reg directory=directory(b,runtime.context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);
        Label bad=b.label("arena-observation-invalid"),done=b.label("arena-observation-retained");Reg row=R8NativeOperationEvents.memoryRow(b,reservation,bad);
        List<Reg> observed=readback.read(directory,bad);R8NativeOperationEvents.publishMemory(b,reservation,row,kind,observed,bad);release(b,gate);b.jump(done);
        b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);
    }
    @Override public void allocation(R8WordBuilder b,Node node,Allocation actual,Label unknown){
        retain(b,node,R8NativeOperationEvents.ALLOC,(directory,bad)->{
            String a="AllocationHeader",d="DescriptorHeader";Reg alloc=lookup(b,table(b,directory,a,bad),actual.allocationId(),bad),descriptor=lookup(b,table(b,directory,d,bad),actual.descriptorId(),bad);
            expectedField(b,alloc,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),bad);expectedField(b,descriptor,d,"state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),bad);
            equal(b,field(b,alloc,a,"physical_base"),actual.address(),bad);equal(b,field(b,alloc,a,"size_bytes"),actual.size(),bad);equal(b,field(b,alloc,a,"region_contract_id"),actual.arenaId(),bad);equal(b,field(b,alloc,a,"charge_id"),actual.arenaCharge(),bad);
            equal(b,field(b,alloc,a,"owner_actor_id"),runtime.actor(),bad);equal(b,field(b,alloc,a,"scope_id"),runtime.scope(),bad);equal(b,field(b,descriptor,d,"owner_actor_id"),runtime.actor(),bad);equal(b,field(b,descriptor,d,"scope_id"),runtime.scope(),bad);
            Reg generation=field(b,alloc,a,"generation");nonzero(b,generation,bad);
            Reg kind=field(b,descriptor,d,"value_kind"),type=field(b,descriptor,d,"type_registry_index");Label reference=b.label("observed-reference-allocation"),dynamic=b.label("observed-dynamic-allocation"),checked=b.label("observed-allocation-descriptor-checked");
            b.branchZero(eq(b,kind,b.literal(R8NativeSidecars.enumCode("TYPE_KIND_CODE","reference"))),reference);
            Reference ref=R8NativeGuardLowering.reference(b,directory,actual.descriptorId(),type,bad);equal(b,ref.allocationId(),actual.allocationId(),bad);equal(b,ref.generation(),generation,bad);b.jump(checked);
            b.mark(reference);b.branchZero(eq(b,kind,b.literal(R8NativeSidecars.enumCode("TYPE_KIND_CODE","dynamic_array"))),dynamic);
            Reg dyn=fixedPayload(b,directory,descriptor,"DYNAMIC_ARRAY_PAYLOAD",bad);equal(b,field(b,dyn,"DynamicArrayPayload","allocation_id"),actual.allocationId(),bad);equal(b,field(b,dyn,"DynamicArrayPayload","generation"),generation,bad);b.jump(checked);
            b.mark(dynamic);Reg imm=fixedPayload(b,directory,descriptor,"IMMUTABLE_VIEW_PAYLOAD",bad);require(b,binary(b,"OR",eq(b,kind,b.literal(R8NativeSidecars.enumCode("TYPE_KIND_CODE","bytes"))),eq(b,kind,b.literal(R8NativeSidecars.enumCode("TYPE_KIND_CODE","string")))),bad);
            equal(b,field(b,imm,"ImmutableViewPayload","allocation_id"),actual.allocationId(),bad);equal(b,field(b,imm,"ImmutableViewPayload","generation"),generation,bad);b.mark(checked);
            return List.of(actual.descriptorId(),actual.allocationId(),generation,actual.address(),actual.size(),actual.arenaId(),actual.arenaCharge(),field(b,alloc,a,"charged_extent_bytes"),field(b,alloc,a,"lifetime_id"),type);
        },unknown);
    }
    @Override public void retirement(R8WordBuilder b,Node node,Retirement actual,Label unknown){
        retain(b,node,R8NativeOperationEvents.FREE,(directory,bad)->{
            String a="AllocationHeader";Reg alloc=lookup(b,table(b,directory,a,bad),actual.allocationId(),bad);
            expectedField(b,alloc,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED"),bad);equal(b,field(b,alloc,a,"generation"),actual.generation(),bad);equal(b,field(b,alloc,a,"region_contract_id"),actual.arenaId(),bad);equal(b,field(b,alloc,a,"charge_id"),actual.arenaCharge(),bad);
            equal(b,checkedSubtract(b,actual.upper(),actual.lower(),bad),field(b,alloc,a,"charged_extent_bytes"),bad);
            return List.of(actual.allocationId(),actual.generation(),actual.arenaId(),actual.lower(),actual.upper(),actual.arenaCharge(),field(b,alloc,a,"physical_base"),field(b,alloc,a,"lifetime_id"));
        },unknown);
    }
    @Override public void derived(R8WordBuilder b,Node node,Reg original,Reg derived,Label unknown){
        retain(b,node,R8NativeOperationEvents.DERIVE,(directory,bad)->{
            String d="DescriptorHeader";Reg row=lookup(b,table(b,directory,d,bad),derived,bad),prior=lookup(b,table(b,directory,d,bad),original,bad);
            Reference source=R8NativeGuardLowering.reference(b,directory,original,field(b,prior,d,"type_registry_index"),bad),result=R8NativeGuardLowering.reference(b,directory,derived,field(b,row,d,"type_registry_index"),bad);
            equal(b,result.allocationId(),source.allocationId(),bad);equal(b,result.generation(),source.generation(),bad);equal(b,result.life(),source.life(),bad);atMost(b,source.lower(),result.lower(),bad);atMost(b,result.upper(),source.upper(),bad);
            return List.of(original,derived,result.allocationId(),result.generation(),result.lower(),result.upper(),result.offset(),result.life(),result.rights());
        },unknown);
    }
    @Override public void leaseTransition(R8WordBuilder b,Node node,LeaseTransition actual,Label unknown){
        retain(b,node,R8NativeOperationEvents.LEASE,(directory,bad)->{
            String l="LeaseRecord";Reg lease=lookup(b,table(b,directory,l,bad),actual.leaseId(),bad);
            expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE",actual.released()?"RELEASED":"ACTIVE"),bad);
            for(var pair:List.of(java.util.Map.entry("allocation_id",actual.allocationId()),java.util.Map.entry("generation",actual.generation()),java.util.Map.entry("holder_scope",actual.holderScope()),java.util.Map.entry("lower",actual.lower()),java.util.Map.entry("upper",actual.upper()),java.util.Map.entry("access",actual.access())))equal(b,field(b,lease,l,pair.getKey()),pair.getValue(),bad);
            return List.of(actual.descriptorId(),actual.leaseId(),actual.allocationId(),actual.generation(),actual.holderScope(),actual.lower(),actual.upper(),actual.access(),b.literal(actual.released()?1:0));
        },unknown);
    }
    @Override public void dynamicOwnerTransition(R8WordBuilder b,Node node,R8NativeDynamicLowering.OwnerTransition actual,Label unknown){
        retain(b,node,R8NativeOperationEvents.DYNAMIC,(directory,bad)->{
            String d="DescriptorHeader";Reg descriptor=lookup(b,table(b,directory,d,bad),actual.successor(),bad),prior=lookup(b,table(b,directory,d,bad),actual.original(),bad);
            expectedField(b,descriptor,d,"state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),bad);expectedField(b,prior,d,"state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED"),bad);
            Reg payload=fixedPayload(b,directory,descriptor,"DYNAMIC_ARRAY_PAYLOAD",bad);
            equal(b,field(b,payload,"DynamicArrayPayload","allocation_id"),actual.newAllocation(),bad);equal(b,field(b,payload,"DynamicArrayPayload","generation"),actual.newGeneration(),bad);equal(b,field(b,payload,"DynamicArrayPayload","length"),actual.newLength(),bad);equal(b,field(b,payload,"DynamicArrayPayload","capacity"),actual.capacity(),bad);
            return List.of(actual.original(),actual.successor(),actual.oldAllocation(),actual.oldGeneration(),actual.newAllocation(),actual.newGeneration(),actual.oldLength(),actual.newLength(),actual.capacity());
        },unknown);
    }
}
