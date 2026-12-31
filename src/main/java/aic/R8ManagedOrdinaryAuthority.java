package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeArenaAllocator.MetadataBacking;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeOrdinaryDispatch.*;
import aic.R8NativeGuardLowering.Reference;
import aic.R8NativeMemoryTransaction.AccessPlan;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.Type;
import java.util.List;
import static aic.R8NativeGuardLowering.*;

/** Ordinary plain managed load/store authority. Actual arena, lease, clock and race records are protected native state. */
final class R8ManagedOrdinaryAuthority implements R8NativeOrdinaryDispatch.Authority {
    private final Runtime runtime;
    private final R8NativeActorLowering actors;
    private final R8LegalIR.Operation operation;
    private R8NativeOperationEvents.MemoryRun receipt;
    private IdentityRange clockIdentities;
    private MetadataBacking scratch;
    private Reg returnIdentity;
    private AccessPlan access;

    R8ManagedOrdinaryAuthority(Runtime runtime,R8NativeActorLowering actors,R8LegalIR.Operation operation){
        this.runtime=runtime;this.actors=actors;this.operation=operation;
    }
    private void source(Runtime actual,Node node){if(!runtime.equals(actual)||operation.node()!=node)throw invalid("Actual managed ordinary authority differs from admitted operation");}
    private static AicException unavailable(String route){return new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual independent native authority is unavailable: "+route);}

    @Override public void begin(R8WordBuilder b,Runtime actual,Node node,Label unavailable,Label unknown){
        source(actual,node);var admitted=actors.activeAdmission(b,runtime.context(),operation,unknown);var current=R8NativeActorLowering.currentIdentity(b,runtime.context(),unknown);
        equal(b,current.admissionOrdinal(),admitted.ordinal(),unknown);var roots=R8NativeOperationEvents.roots(b,runtime.context(),unknown);
        receipt=R8NativeOperationEvents.reserveMemory(b,runtime,roots,current,admitted.slot().semanticSite(),1,unavailable,unknown);
        clockIdentities=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(4),unknown);
    }

    @Override public R8NativeRaceLowering.Staging stage(R8WordBuilder b,Runtime actual,Node node,Label unavailable,Label unknown){
        source(actual,node);if(receipt==null)throw invalid("Actual ordinary scratch needs a source receipt");
        IdentityRange ids=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(2),unknown);Reg scratchInterval=ids.next(b,unknown);returnIdentity=ids.next(b,unknown);
        Reg directory=directory(b,runtime.context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);
        Label capacity=b.label("ordinary-scratch-no-capacity"),bad=b.label("ordinary-scratch-selection-invalid"),ready=b.label("ordinary-scratch-selected");
        Table intervals=table(b,directory,"RaceIntervalRecord",bad),slices=table(b,directory,"SliceDescriptor",bad),cells=table(b,directory,"TypedCellRecord",bad);
        // The staged interval image covers the actual destination capacity. Slice scratch covers the old and new
        // slice populations, plus two native words for every possible typed cell action. ceil(cells/5) 80-byte rows.
        Reg intervalCount=intervals.capacity(),cellCount=b.fresh();b.move(cellCount,cells.capacity());
        atMost(b,cellCount,b.literal(0xffff_fffbL),bad);Reg cellScratch=binary(b,"LSHR",binary(b,"MULLO",add(b,cellCount,b.literal(4)),b.literal(0xcccc_cccdL)),b.literal(34));
        Reg sliceCount=checkedAdd(b,checkedMultiply(b,slices.capacity(),2,bad),cellScratch,bad),intervalBytes=checkedMultiply(b,intervalCount,72,bad),sliceBytes=checkedMultiply(b,sliceCount,80,bad);
        Reg total=checkedAdd(b,intervalBytes,sliceBytes,bad);
        scratch=R8NativeArenaAllocator.prepareMetadataBacking(b,runtime,directory,total,scratchInterval,capacity,bad);
        R8NativeArenaAllocator.commitMetadataBacking(b,scratch);
        Reg sliceBase=checkedAdd(b,scratch.address(),intervalBytes,bad);
        var intervalRegion=region(b,scratch.address(),intervalCount,intervalBytes,scratch.charge());var sliceRegion=region(b,sliceBase,sliceCount,sliceBytes,scratch.charge());
        release(b,gate);b.jump(ready);
        b.mark(capacity);R8NativeOperationEvents.finishMemory(b,receipt,bad);release(b,gate);b.jump(unavailable);
        b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
        return new R8NativeRaceLowering.Staging(intervalRegion,sliceRegion);
    }
    private static R8NativeRaceLowering.Region region(R8WordBuilder b,Reg base,Reg count,Reg bytes,Reg charge){
        Reg actualBase=b.fresh(),actualCharge=b.fresh();Label empty=b.label("ordinary-empty-scratch"),done=b.label("ordinary-scratch-region");
        b.branchZero(count,empty);b.move(actualBase,base);b.move(actualCharge,charge);b.jump(done);b.mark(empty);b.literal(actualBase,0);b.literal(actualCharge,0);b.mark(done);
        return new R8NativeRaceLowering.Region(actualBase,count,bytes,actualCharge);
    }

    @Override public void admitAccess(R8WordBuilder b,Runtime actual,Reg directory,Node node,AccessPlan selected,Label denied,Label invalid){
        source(actual,node);access=selected;Reference ref=selected.reference();String a="AllocationHeader",d="DescriptorHeader",l="LeaseRecord";
        Reg allocation=ref.allocation(),kind=field(b,allocation,a,"kind");
        var current=R8NativeActorLowering.currentIdentity(b,runtime.context(),invalid);equal(b,current.actorId(),receipt.current().actorId(),invalid);equal(b,current.actorGeneration(),receipt.current().actorGeneration(),invalid);equal(b,current.actorScope(),runtime.scope(),invalid);
        Label managed=b.label("ordinary-managed-storage"),all=b.label("ordinary-storage-admitted");b.branchZero(eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","STATIC"))),managed);
        expectedField(b,allocation,a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),denied);equal(b,field(b,allocation,a,"owner_actor_id"),runtime.actor(),denied);
        Reg moduleScope=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),field(b,allocation,a,"scope_id"),invalid);expectedField(b,moduleScope,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","MODULE"),denied);equal(b,field(b,moduleScope,"OwnerScopeRecord","actor_id"),runtime.actor(),denied);equal(b,field(b,moduleScope,"OwnerScopeRecord","lifetime_id"),ref.life(),invalid);nonzero(b,field(b,allocation,a,"region_contract_id"),invalid);
        constant(b,ref.leaseId(),0,denied);if(ref.registeredPath()==null){equal(b,field(b,ref.descriptor(),d,"owner_actor_id"),runtime.actor(),denied);equal(b,field(b,ref.descriptor(),d,"scope_id"),runtime.scope(),denied);}b.jump(all);b.mark(managed);
        if(ref.registeredPath()!=null)b.jump(invalid);else{
        require(b,binary(b,"OR",eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP"))),eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","STACK")))),denied);
        expectedField(b,allocation,a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),denied);
        R8NativeArenaAllocator.verifyManagedArenaLocked(b,runtime,allocation,denied,invalid);
        equal(b,field(b,ref.descriptor(),d,"owner_actor_id"),runtime.actor(),denied);equal(b,field(b,ref.descriptor(),d,"scope_id"),runtime.scope(),denied);
        Label owner=b.label("ordinary-actual-owner"),done=b.label("ordinary-lease-observed");b.branchZero(ref.leaseId(),owner);
        Reg lease=lookup(b,table(b,directory,l,invalid),ref.leaseId(),denied);
        expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);constant(b,field(b,lease,l,"shared_scope"),0,denied);
        equal(b,field(b,lease,l,"allocation_id"),ref.allocationId(),denied);equal(b,field(b,lease,l,"generation"),ref.generation(),denied);equal(b,field(b,lease,l,"holder_scope"),runtime.scope(),denied);
        atMost(b,field(b,lease,l,"lower"),selected.access().offset(),denied);atMost(b,checkedAdd(b,selected.access().offset(),selected.access().size(),invalid),field(b,lease,l,"upper"),denied);
        Reg mode=field(b,lease,l,"access");if(selected.write())constant(b,mode,R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"),denied);else require(b,binary(b,"OR",eq(b,mode,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"))),eq(b,mode,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE")))),denied);
        b.jump(done);b.mark(owner);equal(b,field(b,allocation,a,"owner_actor_id"),runtime.actor(),denied);equal(b,field(b,allocation,a,"scope_id"),runtime.scope(),denied);b.mark(done);}
        b.mark(all);
    }

    @Override public Occurrence prepare(R8WordBuilder b,Runtime actual,Reg directory,Node node,boolean nonempty,Label unavailable,Label invalid){
        source(actual,node);if(receipt==null||access==null)throw invalid("Actual ordinary access was not admitted");
        Reg row=R8NativeOperationEvents.memoryRow(b,receipt,invalid),event=nonempty?loadWord(b,row,0):b.literal(0),reservation=loadWord(b,row,8),observation=loadWord(b,row,96);
        R8NativeClockLowering.Prepared clock=nonempty?R8NativeOperationEvents.prepareOrdinaryClock(b,runtime,receipt,directory,event,clockIdentities,unavailable,invalid):null;
        return new Occurrence(event,receipt.current().actorGeneration(),receipt.site(),reservation,observation,clock);
    }

    @Override public void committing(R8WordBuilder b,Runtime actual,Reg directory,Node node,Occurrence occurrence,R8NativeRaceLowering.Prepared race,Label unknown){
        source(actual,node);Reg row=R8NativeOperationEvents.memoryRow(b,receipt,unknown);
        equal(b,loadWord(b,row,8),occurrence.reservationId(),unknown);equal(b,loadWord(b,row,96),occurrence.observationId(),unknown);
        Reg retiredBase=b.literal(0),retiredCount=b.literal(0),scratchBase=b.fresh(),scratchBytes=b.fresh(),clock=b.literal(0);b.literal(scratchBase,0);b.literal(scratchBytes,0);
        if(occurrence.clock()!=null){
            if(race==null||!race.committed)throw invalid("Actual race state was not committed before ordinary observation");
            R8NativeClockLowering.verifyCommitted(b,directory,occurrence.clock(),unknown);equal(b,field(b,race.intervals.descriptor(),"TableDescriptor","used_count"),race.intervalUsed,unknown);
            clock=occurrence.clock().clockId();retiredBase=race.retirements().base();retiredCount=race.retirements().count();
            // Retired reader slice receipts stay in their owned scratch until an independent drainer has retained them.
            Label noRetirements=b.label("ordinary-no-retained-scratch");b.branchZero(retiredCount,noRetirements);b.move(scratchBase,scratch.address());b.move(scratchBytes,scratch.bytes());b.mark(noRetirements);
        }
        Reg allocation=lookup(b,table(b,directory,"AllocationHeader",unknown),access.reference().allocationId(),unknown);equal(b,field(b,allocation,"AllocationHeader","generation"),access.reference().generation(),unknown);expectedField(b,allocation,"AllocationHeader","state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),unknown);
        Reg mode=b.literal((access.read()?1:0)+(access.write()?2:0));
        R8NativeOperationEvents.publishMemory(b,receipt,row,R8NativeOperationEvents.ORDINARY,List.of(access.reference().allocationId(),access.reference().generation(),access.access().offset(),access.access().size(),mode,clock,retiredBase,retiredCount,scratchBase,scratchBytes),unknown);
    }

    private void returnScratch(R8WordBuilder b,Reg directory,Label unknown){
        if(scratch==null)return;Label noScratch=b.label("ordinary-no-scratch-to-return");b.branchZero(scratch.bytes(),noScratch);
        R8NativeArenaAllocator.releaseMetadataBackingLocked(b,runtime,directory,scratch,returnIdentity,unknown,unknown);b.mark(noScratch);
    }
    @Override public void committed(R8WordBuilder b,Runtime actual,Node node,Occurrence occurrence,R8NativeRaceLowering.Prepared race,Label unknown){
        source(actual,node);if(scratch==null)return;Label done=b.label("ordinary-scratch-completed");
        if(race!=null){Label release=b.label("ordinary-scratch-no-retirements");b.branchZero(race.retirements().count(),release);b.jump(done);b.mark(release);}
        Reg directory=directory(b,runtime.context(),unknown),gate=directoryLock(b,directory);Label bad=b.label("ordinary-scratch-retirement-unresolved");acquire(b,gate);
        returnScratch(b,directory,bad);release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);
    }
    @Override public void preEffectRefused(R8WordBuilder b,Runtime actual,Node node,Label unknown){
        source(actual,node);Reg directory=directory(b,runtime.context(),unknown),gate=directoryLock(b,directory);Label bad=b.label("ordinary-refused-scratch-unresolved"),done=b.label("ordinary-source-not-started");acquire(b,gate);
        returnScratch(b,directory,bad);R8NativeOperationEvents.finishMemory(b,receipt,bad);release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);
    }
    @Override public void notStarted(R8WordBuilder b,Runtime actual,Node node,Occurrence occurrence,Label unknown){preEffectRefused(b,actual,node,unknown);}
    @Override public void unresolved(R8WordBuilder b,Runtime actual,Node node,Label unknown){
        source(actual,node);Reg directory=directory(b,runtime.context(),unknown),gate=directoryLock(b,directory);Label bad=b.label("ordinary-unknown-evidence-unresolved"),done=b.label("ordinary-held-unknown");acquire(b,gate);R8NativeOperationEvents.unknownMemory(b,receipt,bad);release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);
    }

    // The generated managed path does not manufacture foreign, global or cross-scope carrier authorizations.
    @Override public R8NativeAddressLowering.Global globalMove(R8WordBuilder b,Runtime runtime,Reg directory,Node node,AccessPlan access,Label unavailable,Label denied,Label invalid){throw unavailable("registered global move");}
    @Override public R8NativeStorageCustody.Grant storageCustody(R8WordBuilder b,R8NativeStorageCustody.Context context,List<R8NativeOwnerForest.Root> roots,Label capacity,Label unavailable,Label denied,Label invalid){throw unavailable("registered storage custody");}
    @Override public R8NativeStorageCustody.GateGrant storageAtomicGate(R8WordBuilder b,Runtime runtime,Node node,Label unavailable,Label invalid){throw unavailable("registered storage atomic gate");}
    @Override public R8NativeProjectedDynamicRead.Ports projectedDynamicRead(R8WordBuilder b,Runtime runtime,Node node,Label unavailable,Label invalid){throw unavailable("projected dynamic read");}
    @Override public R8NativeProjectedDynamicRead.Grant projectedReadLocked(R8WordBuilder b,Runtime runtime,Node node,Reg directory,AccessPlan access,Occurrence occurrence,R8NativeDynamicLoanEntry.EntryLoan source,R8NativeBorrowedElementStore.Element selected,Label unavailable,Label denied,Label invalid){throw unavailable("borrowed dynamic element read");}
    @Override public R8NativeBorrowedOrdinaryStorage.Grant ordinaryBorrowedStorageLocked(R8WordBuilder b,Runtime runtime,Node node,Reg directory,AccessPlan access,Occurrence occurrence,Type referent,R8NativeOrdinaryLoanEntry.EntryRows rows,R8NativeOrdinaryLoanEntry.EntryLoan source,Label unavailable,Label denied,Label invalid){throw unavailable("borrowed qualified storage");}
    @Override public R8NativeBorrowedElementStore.Grant borrowedElementStoreLocked(R8WordBuilder b,Runtime runtime,Node node,Reg directory,AccessPlan access,Occurrence occurrence,Type referent,Label unavailable,Label denied,Label invalid){throw unavailable("borrowed dynamic element storage");}
    @Override public R8NativeStorageCustody.SharedLeafGrant storageSharedLeaf(R8WordBuilder b,R8NativeStorageCustody.Context context,R8NativeStorageCustody.Grant custody,R8NativeStorageCustody.Leaf leaf,Label unavailable,Label denied,Label invalid){throw unavailable("shared leaf custody");}
    @Override public R8NativeRawStorageCustody.Grant storageRawLeaf(R8WordBuilder b,R8NativeStorageCustody.Context context,R8NativeStorageCustody.Grant custody,R8NativeStorageCustody.Leaf leaf,Label unavailable,Label denied,Label invalid){throw unavailable("raw leaf custody");}
    @Override public R8NativeOrdinaryStorageView.Grant storageViewLeaf(R8WordBuilder b,R8NativeStorageCustody.Context context,R8NativeStorageCustody.Grant custody,R8NativeStorageCustody.Leaf leaf,Label unavailable,Label denied,Label invalid){throw unavailable("qualified reference leaf custody");}
    @Override public R8NativeOrdinaryLoanEntry.Retained retainedOrdinaryFrameLocked(R8WordBuilder b,Runtime runtime,R8NativeHelperPlans.FunctionEntry expected,Label unavailable,Label invalid){throw unavailable("retained ordinary loan frame");}
    @Override public R8NativeDynamicLoanEntry.Retained retainedDynamicFrameLocked(R8WordBuilder b,Runtime runtime,R8NativeHelperPlans.FunctionEntry expected,Label unavailable,Label invalid){throw unavailable("retained dynamic loan frame");}
    @Override public R8NativeDynamicReadLoans.Binding retainedDynamicReadRegistryLocked(R8WordBuilder b,Runtime runtime,R8NativeHelperPlans.FunctionEntry expected,Label unavailable,Label invalid){throw unavailable("retained dynamic read registry");}
    @Override public R8NativeStorageCustody.Start storageCustodyStarted(R8WordBuilder b,R8NativeStorageCustody.Context context,R8NativeStorageCustody.Grant grant,Reg outerStart,Label unknown){throw unavailable("registered custody START");}
    @Override public RawStorageGrant rawStorage(R8WordBuilder b,Runtime runtime,Reg directory,Node node,AccessPlan access,Type leaf,List<StoragePathStep> suffix,Reg lower,Reg bits,boolean read,boolean move,Label unavailable,Label denied,Label invalid){throw unavailable("raw carrier storage");}
    @Override public FunctionStorageGrant functionStorage(R8WordBuilder b,Runtime runtime,Reg directory,Node node,AccessPlan access,Type leaf,List<StoragePathStep> suffix,Reg lower,Reg descriptor,boolean read,boolean move,Label unavailable,Label denied,Label invalid){throw unavailable("function carrier storage");}
    @Override public ReferenceStorageGrant qualifiedReferenceStorage(R8WordBuilder b,Runtime runtime,Reg directory,Node node,AccessPlan access,Type leaf,List<StoragePathStep> suffix,Reg lower,Reg descriptor,boolean read,boolean move,Label unavailable,Label denied,Label invalid){throw unavailable("qualified reference storage");}
    @Override public void committedAllocation(R8WordBuilder b,Runtime runtime,Node node,Occurrence occurrence,R8NativeRaceLowering.Prepared race,R8NativeArenaAllocator.Allocation allocation,Label unknown){throw unavailable("allocated immutable ordinary result");}
}
