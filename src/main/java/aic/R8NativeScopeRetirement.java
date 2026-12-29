package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.RetirementShadow;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeGuardLowering.Reference;
import aic.R8NativeGuardLowering.Table;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeRaceLowering.Region;
import aic.R8TypedCore.TypeKind;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Actual scope-ending logical retirement. Physical thread/frame release is a separately observed provider obligation. */
final class R8NativeScopeRetirement {
    private static final String A="AllocationHeader",D="DescriptorHeader",O="OwnerScopeRecord",L="LeaseRecord";
    private static final int MODE=0,ROW=8,ID=16,GENERATION=24,TYPE=32,STRIDE=40;
    private static final long STORAGE=1,ALIAS=2;
    /** Actual quiescence, cleanup, ownership settlement and terminal observation of the selected scope. Neither addresses nor SSA values authorize closure. */
    record Closure(Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg actor,Reg actorGeneration,Reg scope,Reg scopeIdentity,Reg lifetime,
                   Reg worker,Reg workerGeneration,Reg frameDepth,Reg frameSlot,Reg occurrenceOrdinal,
                   Reg terminalEvidence,Reg quiescenceEvidence,Reg cleanupEvidence,Reg ownershipEvidence,Reg authorization){
        Closure{for(Reg value:List.of(runtimeInstance,runLedger,ledgerGeneration,authority,actor,actorGeneration,scope,scopeIdentity,lifetime,worker,workerGeneration,frameDepth,frameSlot,occurrenceOrdinal,terminalEvidence,quiescenceEvidence,cleanupEvidence,ownershipEvidence,authorization))Objects.requireNonNull(value);}
    }
    record Reservation(Region worklist,Region intervalShadow,Reg reservation){Reservation{Objects.requireNonNull(worklist);Objects.requireNonNull(reservation);}}
    static final class Prepared {
        private final Runtime runtime;private final Closure closure;private final Reservation reservation;private final RetirementShadow shadow;
        private final Reg count,storageCount,aliasCount;private final boolean stack;
        private Prepared(Runtime runtime,Closure closure,Reservation reservation,RetirementShadow shadow,Reg count,Reg storageCount,Reg aliasCount,boolean stack){
            this.runtime=runtime;this.closure=closure;this.reservation=reservation;this.shadow=shadow;this.count=count;this.storageCount=storageCount;this.aliasCount=aliasCount;this.stack=stack;
        }
        Reg reservation(){return reservation.reservation();} Reg scope(){return closure.scope();} Reg lifetime(){return closure.lifetime();}
        Reg storageCount(){return storageCount;} Reg aliasCount(){return aliasCount;}
    }
    record Retired(Reg scope,Reg lifetime,Reg storageCount,Reg aliasCount,Reg reservation,Reg terminalEvidence){}
    enum Refusal { CAPACITY,CONFLICT,START_NOT_ADMITTED }
    record Start(Reg status,Reg evidence){}
    /** A charge-covered private observation row. The final publication must not require a new check or allocation. */
    record PreparedReceipt(Reg identity,Reg row){}
    interface Observer {
        /** Actual pre-reserved protected start; 0 STARTED, 1 proven NOT_STARTED, 2 UNKNOWN. No native/provider call under either gate. */
        Start startLocked(R8WordBuilder b,Prepared actual,Label unknown);
        PreparedReceipt prepareReceiptLocked(R8WordBuilder b,Prepared actual,Retired retired,Reg startEvidence,Label unknown);
        void commitReceiptLocked(R8WordBuilder b,PreparedReceipt actual);
        /** Retain known no-start evidence outside both gates. */
        Reg refused(R8WordBuilder b,Closure closure,Reservation reservation,Refusal refusal,Reg startObservation);
        /** Hold closure/ownership/backing authority on unknown observation. */
        Reg unresolved(R8WordBuilder b,Closure closure,Reservation reservation);
    }
    record Outcome(Reg status,Reg observation,Reg storageCount,Reg aliasCount){}
    private record Committed(Retired actual,Reg receipt){}
    @FunctionalInterface private interface ScopePreparation {Prepared prepare(R8WordBuilder b,Reg directory,Label growth,Label conflict,Label invalid);}

    private R8NativeScopeRetirement(){}
    private static Reg code(R8WordBuilder b,String kind,String member){return b.literal(R8NativeSidecars.enumCode(kind,member));}
    private static Reg at(R8WordBuilder b,Prepared prepared,Reg index){return add(b,prepared.reservation.worklist().base(),binary(b,"MULLO",index,b.literal(STRIDE)));}
    private static void common(R8WordBuilder b,Runtime rt,Reg directory,Closure grant,boolean frame,Label conflict,Label invalid){
        var actual=R8NativeActorLowering.closingIdentity(b,rt.context(),frame,invalid);
        List<Reg> supplied=List.of(grant.runtimeInstance(),grant.runLedger(),grant.ledgerGeneration(),grant.authority(),grant.worker(),grant.workerGeneration(),grant.frameDepth(),grant.frameSlot(),grant.occurrenceOrdinal());
        List<Reg> observed=List.of(actual.runtimeInstance(),actual.runLedger(),actual.ledgerGeneration(),actual.authority(),actual.worker(),actual.workerGeneration(),actual.frameDepth(),actual.frameSlot(),actual.occurrenceOrdinal());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),observed.get(i),conflict);
        for(Reg evidence:List.of(grant.terminalEvidence(),grant.quiescenceEvidence(),grant.cleanupEvidence(),grant.ownershipEvidence(),grant.authorization()))nonzero(b,evidence,conflict);
        equal(b,grant.actor(),rt.actor(),conflict);equal(b,grant.scope(),rt.scope(),conflict);
        if(frame){equal(b,grant.actor(),actual.actor(),conflict);equal(b,grant.actorGeneration(),actual.actorGeneration(),conflict);equal(b,grant.scope(),actual.actorScope(),conflict);}
        else{var nativeActor=R8NativeActorLowering.nativeActorIdentity(b,rt.context(),grant.actor(),grant.actorGeneration(),invalid);
            equal(b,grant.scope(),actual.workerScope(),conflict);equal(b,grant.lifetime(),actual.workerLifetime(),conflict);equal(b,nativeActor.scope(),grant.scope(),conflict);equal(b,nativeActor.ownerWorker(),grant.worker(),conflict);equal(b,nativeActor.ownerWorkerGeneration(),grant.workerGeneration(),conflict);}
        Reg scope=lookup(b,table(b,directory,O,invalid),grant.scope(),conflict);equal(b,field(b,scope,O,"actor_id"),rt.actor(),conflict);
        expectedField(b,scope,O,"scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND",frame?"FUNCTION_FRAME":"THREAD"),conflict);
        equal(b,field(b,scope,O,"scope_identity"),grant.scopeIdentity(),conflict);equal(b,field(b,scope,O,"lifetime_id"),grant.lifetime(),conflict);nonzero(b,grant.lifetime(),invalid);
    }
    private static Prepared begin(R8WordBuilder b,Runtime rt,Reg directory,Closure closure,Reservation reservation,boolean stack,Label growth,Label invalid){
        Region rows=reservation.worklist();equal(b,rows.extent(),checkedMultiply(b,rows.capacity(),STRIDE,invalid),invalid);nonzero(b,reservation.reservation(),invalid);
        List<Region> staging=new ArrayList<>(List.of(rows));if(stack)staging.add(Objects.requireNonNull(reservation.intervalShadow()));
        R8NativeContainedRetirement.validateScratch(b,rt,directory,staging,invalid);
        RetirementShadow shadow=stack?R8NativeArenaAllocator.prepareRetirementShadow(b,directory,reservation.intervalShadow(),growth,invalid):null;
        Reg count=b.fresh(),storageCount=b.fresh(),aliasCount=b.fresh();for(Reg reg:List.of(count,storageCount,aliasCount))b.literal(reg,0);
        return new Prepared(rt,closure,reservation,shadow,count,storageCount,aliasCount,stack);
    }
    private static void append(R8WordBuilder b,Prepared prepared,long mode,Reg row,Reg id,Reg generation,Reg type,Label growth){
        require(b,ult(b,prepared.count,prepared.reservation.worklist().capacity()),growth);Reg out=at(b,prepared,prepared.count);
        b.storeWord(out,MODE,b.literal(mode));b.storeWord(out,ROW,row);b.storeWord(out,ID,id);b.storeWord(out,GENERATION,generation);b.storeWord(out,TYPE,type);
        b.move(prepared.count,add(b,prepared.count,b.literal(1)));Reg total=mode==STORAGE?prepared.storageCount:prepared.aliasCount;b.move(total,add(b,total,b.literal(1)));
    }
    /** Ordinary or caller-loan lease closure is separately authorized; an unresolved shared control may never be silently discarded. */
    private static void noOwnedLeases(R8WordBuilder b,Reg directory,Closure grant,Label conflict,Label invalid){
        Table leases=table(b,directory,L,invalid);Reg i=b.fresh();b.literal(i,0);Label scan=b.label("scope-close-owned-leases"),next=b.label("scope-close-other-lease"),done=b.label("scope-close-owned-leases-clear");
        b.mark(scan);b.branchZero(ult(b,i,leases.used()),done);Reg lease=row(b,leases,i,invalid);b.branchZero(eq(b,field(b,lease,L,"holder_scope"),grant.scope()),next);
        Reg state=field(b,lease,L,"state");constant(b,eq(b,state,code(b,"ENUM_LEASE_STATE","UNKNOWN")),0,invalid);equal(b,state,code(b,"ENUM_LEASE_STATE","RELEASED"),conflict);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static void nonownerType(R8WordBuilder b,Environment env,Reg type,Label denied){
        Reg matched=b.literal(0);for(var declared:env.graph().types().values())if(declared.kind()==TypeKind.REFERENCE&&"NONOWNING".equals(declared.field("ownership"))&&env.nativeTypeIndices().containsKey(declared.id()))
            matched=binary(b,"OR",matched,eq(b,type,env.index(b,declared)));nonzero(b,matched,denied);
    }
    private static void stageAliases(R8WordBuilder b,Runtime rt,Environment env,Reg directory,Prepared prepared,boolean stack,Label growth,Label conflict,Label invalid){
        Table descriptors=table(b,directory,D,invalid),types=table(b,directory,"TypeLayoutRecord",invalid);Reg i=b.fresh();b.literal(i,0);
        Label scan=b.label("scope-close-aliases"),next=b.label("scope-close-other-alias"),done=b.label("scope-close-aliases-ready"),reference=b.label("scope-close-reference");
        b.mark(scan);b.branchZero(ult(b,i,descriptors.used()),done);Reg descriptor=row(b,descriptors,i,invalid);b.branchZero(eq(b,field(b,descriptor,D,"scope_id"),prepared.scope()),next);
        Reg state=field(b,descriptor,D,"state");constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalid);b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","LIVE")),next);
        equal(b,field(b,descriptor,D,"owner_actor_id"),rt.actor(),conflict);Reg type=field(b,descriptor,D,"type_registry_index"),id=field(b,descriptor,D,"descriptor_id");
        b.branchZero(not(b,eq(b,field(b,descriptor,D,"value_kind"),code(b,"TYPE_KIND_CODE","reference"))),reference);
        // Explicit cleanup/return has to consume every linear non-reference carrier; copyable immutable carriers may remain in shared backing.
        Reg layout=lookup(b,types,type,invalid);constant(b,and(b,field(b,layout,"TypeLayoutRecord","lifecycle_flags"),b.literal(128)),0,conflict);b.jump(next);
        b.mark(reference);Reference ref=reference(b,directory,id,type,conflict,invalid);
        if(stack){Reg retires=and(b,eq(b,field(b,ref.allocation(),A,"scope_id"),prepared.scope()),eq(b,field(b,ref.allocation(),A,"kind"),code(b,"ENUM_ALLOCATION_KIND","STACK")));
            Label outside=b.label("scope-close-reference-elsewhere");b.branchZero(retires,outside);b.jump(next);b.mark(outside);}
        nonownerType(b,env,type,conflict);R8NativeArenaAllocator.stageScopedAliasLocked(b,rt,directory,ref,id,conflict,invalid);
        append(b,prepared,ALIAS,descriptor,id,ref.generation(),type,growth);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    /** Directory and the applicable atomic gate are held. Reserve interval identities before acquiring either gate. */
    static Prepared prepareFrameLocked(R8WordBuilder b,Runtime rt,Environment env,Reg directory,Closure closure,Reservation reservation,IdentityRange identities,
                                       Label growth,Label conflict,Label invalid){
        common(b,rt,directory,closure,true,conflict,invalid);equal(b,env.actor(),rt.actor(),conflict);equal(b,env.scope(),rt.scope(),conflict);
        Prepared prepared=begin(b,rt,directory,closure,reservation,true,growth,invalid);noOwnedLeases(b,directory,closure,conflict,invalid);
        Table allocations=table(b,directory,A,invalid);Reg i=b.fresh();b.literal(i,0);Label scan=b.label("frame-retirement-inventory"),next=b.label("frame-retirement-other"),done=b.label("frame-retirement-staged");
        b.mark(scan);b.branchZero(ult(b,i,allocations.used()),done);Reg allocation=row(b,allocations,i,invalid);
        b.branchZero(eq(b,field(b,allocation,A,"scope_id"),closure.scope()),next);Reg state=field(b,allocation,A,"state");Label live=b.label("frame-retirement-live");
        b.branchZero(eq(b,state,code(b,"ENUM_ALLOC_STATE","RETIRED")),live);b.jump(next);b.mark(live);equal(b,state,code(b,"ENUM_ALLOC_STATE","LIVE"),invalid);
        R8NativeArenaAllocator.stageScopedStorageLocked(b,rt,directory,allocation,true,closure.lifetime(),prepared.shadow,identities.next(b,invalid),growth,conflict,invalid);
        append(b,prepared,STORAGE,allocation,field(b,allocation,A,"allocation_id"),field(b,allocation,A,"generation"),b.literal(0),growth);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);stageAliases(b,rt,env,directory,prepared,true,growth,conflict,invalid);return prepared;
    }
    /** Exact previously initialized TLS registration from the actual worker's reverse-completed fini plan. Only logical storage retirement. */
    static Prepared prepareTlsSlotLocked(R8WordBuilder b,Runtime rt,Reg directory,Closure closure,Reservation reservation,R8NativeTlsLowering.Worker worker,
                                         R8NativeTlsLowering.Slot slot,Reg actualFiniEvidence,Label growth,Label conflict,Label invalid){
        common(b,rt,directory,closure,false,conflict,invalid);var actual=R8NativeActorLowering.closingIdentity(b,rt.context(),false,invalid);
        List<Reg> supplied=List.of(worker.runLedger(),worker.ledgerGeneration(),worker.authority(),worker.workerId(),worker.workerGeneration(),worker.workerScope(),worker.lifetime(),worker.nativeIdentity(),worker.nativeActor(),worker.nativeActorGeneration());
        List<Reg> expected=List.of(closure.runLedger(),closure.ledgerGeneration(),closure.authority(),closure.worker(),closure.workerGeneration(),closure.scope(),closure.lifetime(),actual.nativeIdentity(),closure.actor(),closure.actorGeneration());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),conflict);
        for(Reg evidence:List.of(worker.lifecycleEvidence(),worker.currentObservation(),actualFiniEvidence,slot.registrationEvidence(),slot.initializedEvidence(),slot.moduleEvidence(),slot.accessEvidence()))nonzero(b,evidence,conflict);
        equal(b,slot.ownerScope(),closure.scope(),conflict);equal(b,slot.workerId(),closure.worker(),conflict);equal(b,slot.workerGeneration(),closure.workerGeneration(),conflict);equal(b,slot.lifetime(),closure.lifetime(),conflict);
        Reg allocation=lookup(b,table(b,directory,A,invalid),slot.allocationId(),conflict);equal(b,field(b,allocation,A,"generation"),slot.generation(),conflict);equal(b,field(b,allocation,A,"physical_base"),slot.physicalAddress(),conflict);
        equal(b,field(b,allocation,A,"size_bytes"),slot.extent(),conflict);equal(b,field(b,allocation,A,"rights_mask"),slot.rights(),conflict);
        String c="TypedCellRecord";Reg cell=lookup(b,table(b,directory,c,invalid),slot.rootCellId(),invalid);
        equal(b,field(b,cell,c,"allocation_id"),slot.allocationId(),invalid);equal(b,field(b,cell,c,"generation"),slot.generation(),invalid);equal(b,field(b,cell,c,"type_index"),slot.rootType(),invalid);equal(b,field(b,cell,c,"path_slice"),slot.rootPath(),invalid);
        constant(b,field(b,cell,c,"lower"),0,invalid);equal(b,field(b,cell,c,"upper"),slot.extent(),invalid);constant(b,slice(b,directory,slot.rootPath(),"PATH_STEP",invalid).used(),0,invalid);
        nonzero(b,sharedListContains(b,directory,field(b,allocation,A,"cell_table_ref"),slot.rootCellId(),invalid),invalid);
        Reg module=lookup(b,table(b,directory,"IdentityRecord",invalid),slot.moduleIdentity(),invalid),generation=lookup(b,table(b,directory,"IdentityRecord",invalid),slot.moduleGeneration(),invalid),global=lookup(b,table(b,directory,"IdentityRecord",invalid),slot.globalIdentity(),invalid);
        expectedField(b,module,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","MODULE"),invalid);expectedField(b,generation,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","MODULE_GENERATION"),invalid);expectedField(b,global,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","GLOBAL"),invalid);
        equal(b,field(b,generation,"IdentityRecord","module_index"),slot.moduleIdentity(),invalid);equal(b,field(b,global,"IdentityRecord","module_index"),slot.moduleIdentity(),invalid);
        Prepared prepared=begin(b,rt,directory,closure,reservation,false,growth,invalid);R8NativeArenaAllocator.stageScopedStorageLocked(b,rt,directory,allocation,false,closure.lifetime(),null,null,growth,conflict,invalid);
        append(b,prepared,STORAGE,allocation,slot.allocationId(),slot.generation(),slot.rootType(),growth);return prepared;
    }
    /** End the actual worker scope only after every TLS slot and owned lease is already retired. */
    static Prepared prepareWorkerAliasesLocked(R8WordBuilder b,Runtime rt,Environment env,Reg directory,Closure closure,Reservation reservation,
                                               Label growth,Label conflict,Label invalid){
        common(b,rt,directory,closure,false,conflict,invalid);Prepared prepared=begin(b,rt,directory,closure,reservation,false,growth,invalid);noOwnedLeases(b,directory,closure,conflict,invalid);
        Table allocations=table(b,directory,A,invalid);Reg i=b.fresh();b.literal(i,0);Label scan=b.label("worker-retirement-storage"),next=b.label("worker-retirement-storage-other"),done=b.label("worker-retirement-storage-clear");
        b.mark(scan);b.branchZero(ult(b,i,allocations.used()),done);Reg allocation=row(b,allocations,i,invalid);b.branchZero(eq(b,field(b,allocation,A,"scope_id"),closure.scope()),next);
        Reg state=field(b,allocation,A,"state");constant(b,eq(b,state,code(b,"ENUM_ALLOC_STATE","UNKNOWN")),0,invalid);equal(b,state,code(b,"ENUM_ALLOC_STATE","RETIRED"),conflict);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);stageAliases(b,rt,env,directory,prepared,false,growth,conflict,invalid);return prepared;
    }
    /** Exact already-admitted ordinary borrower disposal for a frame exit: no generation change or physical deallocation. */
    static R8NativeArenaAllocator.BorrowRetirement prepareFrameBorrowLocked(R8WordBuilder b,Runtime rt,Reg directory,Closure closure,
                                                                          Reg descriptorId,Reg typeIndex,Reg access,Reg leaseAuthorization,Label conflict,Label invalid){
        common(b,rt,directory,closure,true,conflict,invalid);nonzero(b,leaseAuthorization,conflict);
        return R8NativeArenaAllocator.prepareBorrowReleaseLocked(b,rt,directory,descriptorId,typeIndex,access,conflict,conflict,invalid);
    }
    static void commitFrameBorrowLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeArenaAllocator.BorrowRetirement prepared,Label unknown){
        Reference ref=prepared.reference();Label failed=b.label("scope-borrow-unresolved"),done=b.label("scope-borrow-retired");
        R8NativeArenaAllocator.commitBorrowReleaseLocked(b,rt,directory,ref.allocation(),ref.allocationId(),ref.generation(),prepared.lease(),prepared.leaseId(),failed);b.jump(done);
        b.mark(failed);setField(b,prepared.lease(),L,"state",code(b,"ENUM_LEASE_STATE","UNKNOWN"));setField(b,ref.descriptor(),D,"state",code(b,"ENUM_VALUE_STATE","UNKNOWN"));setField(b,ref.allocation(),A,"state",code(b,"ENUM_ALLOC_STATE","UNKNOWN"));b.jump(unknown);b.mark(done);
    }
    /** An actual retained call lease may have no remaining live descriptor after a scoped MOVE. */
    static R8NativeArenaAllocator.LeaseOnlyRetirement prepareFrameLeaseLocked(R8WordBuilder b,Runtime rt,Reg directory,Closure closure,
                                                                            Reg allocation,Reg generation,Reg lease,Reg access,Reg authorization,Label denied,Label invalid){
        common(b,rt,directory,closure,true,denied,invalid);nonzero(b,authorization,denied);
        return R8NativeArenaAllocator.prepareBorrowLeaseOnlyLocked(b,rt,directory,allocation,generation,lease,access,denied,invalid);
    }
    static void commitFrameLeaseLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeArenaAllocator.LeaseOnlyRetirement prepared,Label unknown){
        Label failed=b.label("scope-lease-only-unresolved"),done=b.label("scope-lease-only-retired");
        R8NativeArenaAllocator.commitBorrowReleaseLocked(b,rt,directory,prepared.allocation(),prepared.allocationId(),prepared.generation(),prepared.lease(),prepared.leaseId(),failed);
        b.jump(done);b.mark(failed);setField(b,prepared.lease(),L,"state",code(b,"ENUM_LEASE_STATE","UNKNOWN"));
        setField(b,prepared.allocation(),A,"state",code(b,"ENUM_ALLOC_STATE","UNKNOWN"));b.jump(unknown);b.mark(done);
    }
    static void verifyFrameClosureLocked(R8WordBuilder b,Runtime rt,Reg directory,Closure closure,Label denied,Label invalid){
        common(b,rt,directory,closure,true,denied,invalid);
    }
    /** Actual prepared worklist publishes under unchanged gates. Failure freezes exactly the staged rows and never publishes free backing. */
    private static Committed commitLocked(R8WordBuilder b,Runtime rt,Reg directory,Prepared prepared,Reg actualStart,Observer observer,Label unknown){
        if(prepared.runtime!=rt)throw invalid("Scope retirement prepared by another runtime");nonzero(b,actualStart,unknown);
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("scope-retirement-publish"),alias=b.label("scope-retirement-publish-alias"),next=b.label("scope-retirement-publish-next"),done=b.label("scope-retirement-published"),failed=b.label("scope-retirement-publication-unresolved");
        Reg freeCount=null,freeBytes=null;if(prepared.shadow!=null){freeCount=field(b,prepared.shadow.descriptor(),"TableDescriptor","used_count");freeBytes=checkedMultiply(b,freeCount,prepared.shadow.original().stride(),failed);atMost(b,freeCount,prepared.shadow.original().capacity(),failed);atMost(b,freeBytes,prepared.shadow.original().extent(),failed);}
        b.mark(scan);b.branchZero(ult(b,i,prepared.count),done);Reg item=at(b,prepared,i),mode=loadWord(b,item,MODE),target=loadWord(b,item,ROW),id=loadWord(b,item,ID),generation=loadWord(b,item,GENERATION);
        b.branchZero(eq(b,mode,b.literal(STORAGE)),alias);equal(b,field(b,target,A,"allocation_id"),id,failed);equal(b,field(b,target,A,"generation"),generation,failed);R8NativeArenaAllocator.commitScopedStorageLocked(b,rt,directory,target,prepared.stack,failed);b.jump(next);
        b.mark(alias);equal(b,mode,b.literal(ALIAS),failed);equal(b,field(b,target,D,"descriptor_id"),id,failed);R8NativeArenaAllocator.commitScopedAliasLocked(b,rt,directory,id,loadWord(b,item,TYPE),failed);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
        Retired retired=new Retired(prepared.scope(),prepared.lifetime(),prepared.storageCount(),prepared.aliasCount(),prepared.reservation(),prepared.closure.terminalEvidence());
        PreparedReceipt receipt=Objects.requireNonNull(observer.prepareReceiptLocked(b,prepared,retired,actualStart,failed));nonzero(b,receipt.identity(),failed);pointer(b,receipt.row(),8,failed);
        if(prepared.shadow!=null)R8NativeArenaAllocator.publishRetirementShadow(b,prepared.shadow,freeCount,freeBytes);
        observer.commitReceiptLocked(b,receipt);
        Label success=b.label("scope-retirement-complete");b.jump(success);b.mark(failed);b.literal(i,0);Label freeze=b.label("scope-retirement-freeze"),freezeAlias=b.label("scope-retirement-freeze-alias"),advance=b.label("scope-retirement-freeze-next"),frozen=b.label("scope-retirement-frozen");
        b.mark(freeze);b.branchZero(ult(b,i,prepared.count),frozen);Reg frozenItem=at(b,prepared,i),frozenRow=loadWord(b,frozenItem,ROW);b.branchZero(eq(b,loadWord(b,frozenItem,MODE),b.literal(STORAGE)),freezeAlias);
        setField(b,frozenRow,A,"state",code(b,"ENUM_ALLOC_STATE","UNKNOWN"));b.jump(advance);b.mark(freezeAlias);setField(b,frozenRow,D,"state",code(b,"ENUM_VALUE_STATE","UNKNOWN"));b.mark(advance);b.move(i,add(b,i,b.literal(1)));b.jump(freeze);b.mark(frozen);b.jump(unknown);b.mark(success);
        return new Committed(retired,receipt.identity());
    }
    /** Actual full frame closure after the selected result/exception escape and owner/loan settlement. */
    static Outcome frame(R8WordBuilder b,Runtime rt,Environment env,Closure closure,Reservation reservation,IdentityRange identities,Reg atomicGate,Observer observer,Label invalid){
        return finish(b,rt,closure,reservation,atomicGate,observer,(builder,directory,growth,conflict,bad)->prepareFrameLocked(builder,rt,env,directory,closure,reservation,identities,growth,conflict,bad),invalid);
    }
    static Outcome tlsSlot(R8WordBuilder b,Runtime rt,Closure closure,Reservation reservation,R8NativeTlsLowering.Worker worker,R8NativeTlsLowering.Slot slot,Reg finiEvidence,
                           Reg atomicGate,Observer observer,Label invalid){
        return finish(b,rt,closure,reservation,atomicGate,observer,(builder,directory,growth,conflict,bad)->prepareTlsSlotLocked(builder,rt,directory,closure,reservation,worker,slot,finiEvidence,growth,conflict,bad),invalid);
    }
    static Outcome worker(R8WordBuilder b,Runtime rt,Environment env,Closure closure,Reservation reservation,Reg atomicGate,Observer observer,Label invalid){
        return finish(b,rt,closure,reservation,atomicGate,observer,(builder,directory,growth,conflict,bad)->prepareWorkerAliasesLocked(builder,rt,env,directory,closure,reservation,growth,conflict,bad),invalid);
    }
    /** All inputs and scratch are already authorized. No external operation may be emitted while either metadata gate is owned. */
    private static Outcome finish(R8WordBuilder b,Runtime rt,Closure closure,Reservation reservation,Reg atomicGate,Observer observer,ScopePreparation preparation,Label invalid){
        Objects.requireNonNull(observer);pointer(b,atomicGate,4,invalid);
        Reg directory=directory(b,rt.context(),invalid),directoryGate=directoryLock(b,directory);constant(b,eq(b,atomicGate,directoryGate),0,invalid);
        Reg status=b.fresh(),observation=b.fresh(),storage=b.fresh(),aliases=b.fresh();for(Reg value:List.of(status,observation,storage,aliases))b.literal(value,0);
        Label capacity=b.label("scope-retirement-capacity"),conflict=b.label("scope-retirement-conflict"),lockedUnknown=b.label("scope-retirement-unknown"),refusedStart=b.label("scope-retirement-refused-start"),started=b.label("scope-retirement-started"),unknown=b.label("scope-retirement-evidence-unresolved"),done=b.label("scope-retirement-finished");
        acquire(b,atomicGate);acquire(b,directoryGate);Prepared prepared=preparation.prepare(b,directory,capacity,conflict,lockedUnknown);
        Start start=Objects.requireNonNull(observer.startLocked(b,prepared,lockedUnknown));b.branchZero(start.status(),started);b.branchZero(eq(b,start.status(),b.literal(1)),lockedUnknown);b.jump(refusedStart);
        b.mark(started);nonzero(b,start.evidence(),lockedUnknown);Committed actual=commitLocked(b,rt,directory,prepared,start.evidence(),observer,lockedUnknown);
        release(b,directoryGate);release(b,atomicGate);b.move(observation,actual.receipt());b.move(storage,actual.actual().storageCount());b.move(aliases,actual.actual().aliasCount());b.jump(done);
        b.mark(capacity);release(b,directoryGate);release(b,atomicGate);b.move(observation,observer.refused(b,closure,reservation,Refusal.CAPACITY,b.literal(0)));nonzero(b,observation,unknown);b.literal(status,3);b.jump(done);
        b.mark(conflict);release(b,directoryGate);release(b,atomicGate);b.move(observation,observer.refused(b,closure,reservation,Refusal.CONFLICT,b.literal(0)));nonzero(b,observation,unknown);b.literal(status,3);b.jump(done);
        b.mark(refusedStart);nonzero(b,start.evidence(),lockedUnknown);release(b,directoryGate);release(b,atomicGate);b.move(observation,observer.refused(b,closure,reservation,Refusal.START_NOT_ADMITTED,start.evidence()));nonzero(b,observation,unknown);b.literal(status,3);b.jump(done);
        b.mark(lockedUnknown);release(b,directoryGate);release(b,atomicGate);b.jump(unknown);
        b.mark(unknown);b.move(observation,observer.unresolved(b,closure,reservation));b.literal(status,2);b.jump(done);
        b.mark(done);return new Outcome(status,observation,storage,aliases);
    }
}
