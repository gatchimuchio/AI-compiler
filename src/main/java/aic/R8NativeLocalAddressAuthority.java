package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorLowering.IdentityCurrent;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeAddressLowering.*;
import aic.R8NativeGuardLowering.Reference;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.*;
import java.util.*;
import java.nio.charset.StandardCharsets;
import static aic.R8NativeGuardLowering.*;

/** Source allocation observation lookup for ref.addr.local. No unregistered native pointer is accepted. */
final class R8NativeLocalAddressAuthority implements R8NativeAddressLowering.Authority {
    private final Runtime runtime;
    private final Environment managed;
    private final R8LegalIR.Result legal;
    private final R8NativeActorLowering actors;
    private final R8LegalIR.Operation operation;
    private R8NativeOperationEvents.MemoryRun receipt;

    R8NativeLocalAddressAuthority(Runtime runtime,Environment managed,R8LegalIR.Result legal,R8NativeActorLowering actors,R8LegalIR.Operation operation){
        this.runtime=runtime;this.managed=managed;this.legal=legal;this.actors=actors;this.operation=operation;
        if(!operation.opcode().equals("ref.addr.local")||managed.graph()!=legal.graph())throw invalid("Actual local address source differs");
    }
    private void source(Runtime actual,Node node){if(!runtime.equals(actual)||operation.node()!=node)throw invalid("Actual local address observation differs from admitted operation");}
    @Override public void begin(R8WordBuilder b,Runtime actual,Node node,Label unavailable,Label unknown){
        source(actual,node);var active=actors.activeAdmission(b,runtime.context(),operation,unknown);var current=R8NativeActorLowering.currentIdentity(b,runtime.context(),unknown);
        equal(b,current.admissionOrdinal(),active.ordinal(),unknown);receipt=R8NativeOperationEvents.reserveMemory(b,runtime,R8NativeOperationEvents.roots(b,runtime.context(),unknown),current,active.slot().semanticSite(),1,unavailable,unknown);
    }

    /** Select one exact immutable D08 identity row by its namespace, declaring parents and byte-for-byte name. */
    private static Reg identity(R8WordBuilder b,Reg directory,String namespace,String name,Reg module,Reg function,Reg block,Label unavailable,Label invalid){
        byte[] bytes=name.getBytes(StandardCharsets.US_ASCII);if(bytes.length==0||!name.equals(new String(bytes,StandardCharsets.US_ASCII)))throw invalid("Exact local declaration name encoding differs");
        String k="IdentityRecord";Table identities=table(b,directory,k,invalid);Reg index=b.fresh(),found=b.fresh();b.literal(index,0);b.literal(found,0);
        Label scan=b.label("local-identity-scan"),next=b.label("local-identity-next"),done=b.label("local-identity-selected");
        b.mark(scan);b.branchZero(ult(b,index,identities.used()),done);Reg row=row(b,identities,index,invalid);
        b.branchZero(eq(b,field(b,row,k,"namespace_kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE",namespace))),next);
        if(module!=null)b.branchZero(eq(b,field(b,row,k,"module_index"),module),next);
        if(function!=null)b.branchZero(eq(b,field(b,row,k,"function_index"),function),next);
        if(block!=null)b.branchZero(eq(b,field(b,row,k,"block_index"),block),next);
        b.branchZero(eq(b,field(b,row,k,"byte_count"),b.literal(bytes.length)),next);
        Table exact=slice(b,directory,field(b,row,k,"exact_ascii_bytes"),"BYTE",invalid);equal(b,exact.used(),b.literal(bytes.length),invalid);
        for(int i=0;i<bytes.length;i++)b.branchZero(eq(b,loadByte(b,exact.base(),i),b.literal(bytes[i]&255)),next);
        constant(b,found,0,invalid);b.move(found,field(b,row,k,"identity_index"));b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);
        nonzero(b,found,unavailable);return found;
    }

    @Override public Local local(R8WordBuilder b,Runtime actual,Reg directory,IdentityCurrent current,Function function,Node stackAllocation,Label unavailable,Label denied,Label invalid){
        source(actual,operation.node());if(receipt==null||function!=legal.graph().functions().get(operation.source().function())||stackAllocation==null||!stackAllocation.opId().equals("alloc"))throw invalid("Actual local allocation declaration differs");
        var source=legal.operations().stream().filter(candidate->candidate.node()==stackAllocation&&Objects.equals(candidate.source().function(),function.id())).findFirst().orElseThrow(()->invalid("Original local allocation site is absent from the actual catalog"));
        Reg allocationSite=b.literal(actors.catalog().site(source));var roots=receipt.roots();Reg used=loadWord(b,roots.guard(),160);atMost(b,used,roots.memoryCapacity(),invalid);
        // Same actual frame, actor generation, worker identity, declaration site and earlier admitted source sequence.
        // Recursion and a later reuse of the same frame slot cannot authorize a stale owner scope.
        Reg index=b.fresh(),found=b.fresh(),sequence=b.fresh();for(Reg r:List.of(index,found,sequence))b.literal(r,0);
        Label scan=b.label("local-allocation-receipt-scan"),next=b.label("local-allocation-receipt-next"),done=b.label("local-allocation-receipt-selected");
        b.mark(scan);b.branchZero(ult(b,index,used),done);Reg row=checkedAdd(b,roots.memoryBase(),checkedMultiply(b,index,R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES,invalid),invalid);
        b.branchZero(eq(b,loadWord(b,row,80),b.literal(R8NativeOperationEvents.KNOWN)),next);b.branchZero(eq(b,loadWord(b,row,72),b.literal(R8NativeOperationEvents.ALLOC)),next);
        for(var pair:List.of(Map.entry(16L,current.runtimeInstance()),Map.entry(24L,current.ledgerGeneration()),Map.entry(32L,allocationSite),Map.entry(40L,current.actorId()),Map.entry(48L,current.actorGeneration()),Map.entry(104L,current.actorScope()),Map.entry(112L,current.frameSlot()),Map.entry(120L,current.frameDepth()),Map.entry(128L,current.workerId()),Map.entry(136L,current.workerGeneration())))b.branchZero(eq(b,loadWord(b,row,pair.getKey()),pair.getValue()),next);
        Reg candidate=loadWord(b,row,56);b.branchZero(ult(b,candidate,current.occurrenceSequence()),next);b.branchZero(ult(b,loadWord(b,row,64),current.admissionOrdinal()),next);
        nonzero(b,candidate,invalid);constant(b,eq(b,candidate,sequence),0,invalid);b.branchZero(ult(b,sequence,candidate),next);b.move(found,row);b.move(sequence,candidate);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,found,unavailable);
        equal(b,loadWord(b,found,88),roots.charge(),invalid);Reg observed=loadWord(b,found,96);nonzero(b,observed,invalid);
        int p=R8NativeOperationEvents.MEMORY_PAYLOAD;Reg descriptor=loadWord(b,found,p),allocationId=loadWord(b,found,p+8),generation=loadWord(b,found,p+16),address=loadWord(b,found,p+24),extent=loadWord(b,found,p+32),arenaId=loadWord(b,found,p+40),charge=loadWord(b,found,p+48),lifetime=loadWord(b,found,p+64),type=loadWord(b,found,p+72);
        String a="AllocationHeader";Reg allocation=lookup(b,table(b,directory,a,invalid),allocationId,denied);
        expectedField(b,allocation,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),denied);expectedField(b,allocation,a,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","STACK"),denied);
        equal(b,field(b,allocation,a,"scope_id"),current.actorScope(),denied);equal(b,field(b,allocation,a,"owner_actor_id"),current.actorId(),denied);equal(b,field(b,allocation,a,"generation"),generation,denied);equal(b,field(b,allocation,a,"physical_base"),address,invalid);equal(b,field(b,allocation,a,"size_bytes"),extent,invalid);equal(b,field(b,allocation,a,"region_contract_id"),arenaId,invalid);equal(b,field(b,allocation,a,"charge_id"),charge,invalid);equal(b,field(b,allocation,a,"lifetime_id"),lifetime,invalid);
        R8NativeArenaAllocator.verifyManagedArenaLocked(b,runtime,allocation,denied,invalid);Reference ref=reference(b,directory,descriptor,type,denied,invalid);equal(b,ref.allocationId(),allocationId,denied);equal(b,ref.generation(),generation,denied);
        Reg moduleId=identity(b,directory,"MODULE",legal.graph().moduleId(),null,null,null,unavailable,invalid),functionId=identity(b,directory,"FUNCTION",function.id(),moduleId,null,null,unavailable,invalid),blockId=identity(b,directory,"BLOCK",stackAllocation.blockId(),moduleId,functionId,null,unavailable,invalid),declaration=identity(b,directory,"INSTRUCTION",stackAllocation.id(),moduleId,functionId,blockId,unavailable,invalid);
        // Authority is the actual allocation observation of the same source declaration and admitted current frame, not an arbitrary user address.
        Admission admission=new Admission(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.actorId(),current.actorGeneration(),current.actorScope(),receipt.site(),current.occurrenceSequence(),current.admissionOrdinal(),observed);
        return new Local(admission,moduleId,functionId,blockId,declaration,current.frameDepth(),current.frameSlot(),current.actorScope(),descriptor,allocationId,generation,extent,lifetime,allocationSite,observed);
    }

    @Override public void projected(R8WordBuilder b,Runtime actual,Node node,Projection projection,Label unknown){
        source(actual,node);Reg directory=directory(b,runtime.context(),unknown),gate=directoryLock(b,directory);Label bad=b.label("local-address-observation-invalid"),done=b.label("local-address-observed");acquire(b,gate);
        Reg row=R8NativeOperationEvents.memoryRow(b,receipt,bad);Reference ref=reference(b,directory,projection.descriptorId(),managed.index(b,node.resultType()),bad);
        equal(b,ref.allocationId(),projection.allocationId(),bad);equal(b,ref.generation(),projection.generation(),bad);equal(b,ref.offset(),projection.offset(),bad);equal(b,ref.lower(),projection.lower(),bad);equal(b,ref.upper(),projection.upper(),bad);equal(b,ref.rights(),projection.rights(),bad);equal(b,ref.life(),projection.lifetime(),bad);equal(b,projection.registrationEvidence(),projection.authorizationEvidence(),bad);
        R8NativeOperationEvents.publishMemory(b,receipt,row,R8NativeOperationEvents.ADDRESS,List.of(projection.descriptorId(),projection.sourceIdentity(),projection.allocationId(),projection.generation(),projection.offset(),projection.lower(),projection.upper(),projection.rights(),projection.lifetime(),projection.registrationEvidence()),bad);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);
    }
    @Override public void refused(R8WordBuilder b,Runtime actual,Node node,Label unknown){close(b,actual,node,false,unknown);}
    @Override public void unresolved(R8WordBuilder b,Runtime actual,Node node,Label unknown){close(b,actual,node,true,unknown);}
    private void close(R8WordBuilder b,Runtime actual,Node node,boolean uncertain,Label unknown){source(actual,node);Reg directory=directory(b,runtime.context(),unknown),gate=directoryLock(b,directory);Label bad=b.label("local-address-close-invalid"),done=b.label("local-address-close-observed");acquire(b,gate);
        if(uncertain)R8NativeOperationEvents.unknownMemory(b,receipt,bad);else R8NativeOperationEvents.finishMemory(b,receipt,bad);release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);}
    @Override public Global global(R8WordBuilder b,Runtime runtime,Reg directory,IdentityCurrent current,Graph graph,Decl declaration,Label unavailable,Label denied,Label invalid){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual global declaration storage registration required");}
    @Override public External external(R8WordBuilder b,Runtime runtime,Reg directory,IdentityCurrent current,Reg descriptorId,Type reference,Label unavailable,Label denied,Label invalid){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual external region admission required");}
    @Override public void globalValue(R8WordBuilder b,Runtime runtime,Reg directory,IdentityCurrent current,Decl declaration,Reference storage,boolean read,ValueShape written,Label unavailable,Label denied,Label invalid){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual registered global storage authority required");}
}
