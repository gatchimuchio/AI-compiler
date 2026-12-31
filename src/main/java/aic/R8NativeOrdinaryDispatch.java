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

/** Normal typed ordinary access with actual runtime admission and transaction publication. */
final class R8NativeOrdinaryDispatch {
    record Occurrence(Reg eventId,Reg actorGeneration,Reg sourceSite,Reg reservationId,Reg observationId,Prepared clock){
        Occurrence{Objects.requireNonNull(eventId);Objects.requireNonNull(actorGeneration);Objects.requireNonNull(sourceSite);Objects.requireNonNull(reservationId);Objects.requireNonNull(observationId);}
    }
    record StoragePathStep(Reg kind,Reg low,Reg high,Reg tagType){}
    /** Actual carrier grant, bound to the same admitted ordinary access and precise logical subpath. */
    record StorageGrant(Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg actor,Reg actorGeneration,Reg scope,Reg sourceSite,Reg occurrence,Reg admissionOrdinal,
                        Reg allocation,Reg allocationGeneration,Reg lower,Reg upper,Reg lifetime,Reg basePathId,Reg basePathGeneration,Reg typeIndex,Reg bits,Reg read,Reg move,List<StoragePathStep> path,Reg evidence){StorageGrant{path=List.copyOf(path);}}
    /** Raw carriers may contain unproved address bits. An optional exact pin is retained separately, never reconstructed from bits. */
    record RawStorageGrant(StorageGrant storage,Reg targetProfile,Reg unsafeScope,Reg scopeAuthority,Reg proofId,Reg proofGeneration,Reg proofAuthority,Reg pinLease,Reg pinHolderScope){}
    record FunctionStorageGrant(StorageGrant storage,Reg codeIdentity,Reg moduleIdentity,Reg moduleGeneration,Reg functionIdentity,Reg signatureIdentity,Reg abiIdentity,Reg codeEvidence,Reg moduleLiveness){}
    record ReferenceStorageGrant(StorageGrant storage,R8NativeSsaCarrier.Authority carrierAuthority){}
    interface Authority {
        /** Reserve the original source receipt before selecting any transaction scratch or entering the memory gate. */
        default void begin(R8WordBuilder b,Runtime runtime,Node node,Label unavailable,Label unknown){}
        default void preEffectRefused(R8WordBuilder b,Runtime runtime,Node node,Label unknown){}
        default void unresolved(R8WordBuilder b,Runtime runtime,Node node,Label unknown){}
        /** Actual exclusively reserved race scratch, obtained before acquiring the directory gate. */
        R8NativeRaceLowering.Staging stage(R8WordBuilder b,Runtime runtime,Node node,Label unavailable,Label invalid);
        /** Protected per-access authority (actual worker/TLS, live shared scope/held mutex, admitted region/pin); no provider call under gate. */
        void admitAccess(R8WordBuilder b,Runtime runtime,Reg directory,Node node,R8NativeMemoryTransaction.AccessPlan access,Label denied,Label invalid);
        /** Select the actual mutable global registration for the projected storage descriptor, with current per-access admission. */
        R8NativeAddressLowering.Global globalMove(R8WordBuilder b,Runtime runtime,Reg directory,Node node,R8NativeMemoryTransaction.AccessPlan access,Label unavailable,Label denied,Label invalid);
        /** Actual storage-specific boundary permission, grouped forest workspace and reserved identities. */
        R8NativeStorageCustody.Grant storageCustody(R8WordBuilder b,R8NativeStorageCustody.Context context,List<R8NativeOwnerForest.Root> roots,
                                                   Label capacity,Label unavailable,Label denied,Label invalid);
        R8NativeStorageCustody.GateGrant storageAtomicGate(R8WordBuilder b,Runtime runtime,Node node,Label unavailable,Label invalid);
        R8NativeProjectedDynamicRead.Ports projectedDynamicRead(R8WordBuilder b,Runtime runtime,Node node,Label unavailable,Label invalid);
        R8NativeProjectedDynamicRead.Grant projectedReadLocked(R8WordBuilder b,Runtime runtime,Node node,Reg directory,R8NativeMemoryTransaction.AccessPlan access,Occurrence occurrence,R8NativeDynamicLoanEntry.EntryLoan source,
                                                               R8NativeBorrowedElementStore.Element selected,Label unavailable,Label denied,Label invalid);
        R8NativeBorrowedOrdinaryStorage.Grant ordinaryBorrowedStorageLocked(R8WordBuilder b,Runtime runtime,Node node,Reg directory,R8NativeMemoryTransaction.AccessPlan access,Occurrence occurrence,Type referent,
                                                                           R8NativeOrdinaryLoanEntry.EntryRows rows,R8NativeOrdinaryLoanEntry.EntryLoan source,Label unavailable,Label denied,Label invalid);
        R8NativeBorrowedElementStore.Grant borrowedElementStoreLocked(R8WordBuilder b,Runtime runtime,Node node,Reg directory,R8NativeMemoryTransaction.AccessPlan access,Occurrence occurrence,Type referent,
                                                                     Label unavailable,Label denied,Label invalid);
        R8NativeStorageCustody.SharedLeafGrant storageSharedLeaf(R8WordBuilder b,R8NativeStorageCustody.Context context,R8NativeStorageCustody.Grant custody,R8NativeStorageCustody.Leaf leaf,Label unavailable,Label denied,Label invalid);
        R8NativeRawStorageCustody.Grant storageRawLeaf(R8WordBuilder b,R8NativeStorageCustody.Context context,R8NativeStorageCustody.Grant custody,R8NativeStorageCustody.Leaf leaf,Label unavailable,Label denied,Label invalid);
        R8NativeOrdinaryStorageView.Grant storageViewLeaf(R8WordBuilder b,R8NativeStorageCustody.Context context,R8NativeStorageCustody.Grant custody,R8NativeStorageCustody.Leaf leaf,Label unavailable,Label denied,Label invalid);
        /** Actual captured current private-frame receipt registry. Protected lookup only; helper-local registers are independently reconstructed. */
        R8NativeOrdinaryLoanEntry.Retained retainedOrdinaryFrameLocked(R8WordBuilder b,Runtime runtime,R8NativeHelperPlans.FunctionEntry expected,Label unavailable,Label invalid);
        R8NativeDynamicLoanEntry.Retained retainedDynamicFrameLocked(R8WordBuilder b,Runtime runtime,R8NativeHelperPlans.FunctionEntry expected,Label unavailable,Label invalid);
        R8NativeDynamicReadLoans.Binding retainedDynamicReadRegistryLocked(R8WordBuilder b,Runtime runtime,R8NativeHelperPlans.FunctionEntry expected,Label unavailable,Label invalid);
        R8NativeStorageCustody.Start storageCustodyStarted(R8WordBuilder b,R8NativeStorageCustody.Context context,R8NativeStorageCustody.Grant grant,Reg outerStart,Label unknown);
        /** Actual protected raw storage scope/escape policy, selected before effects and checked under the directory gate. */
        RawStorageGrant rawStorage(R8WordBuilder b,Runtime runtime,Reg directory,Node node,R8NativeMemoryTransaction.AccessPlan access,Type leaf,List<StoragePathStep> suffix,Reg lower,Reg bits,boolean read,boolean move,Label unavailable,Label denied,Label invalid);
        /** Actual current function/ABI/signature/module registry proof; raw descriptor bits alone confer no callable authority. */
        FunctionStorageGrant functionStorage(R8WordBuilder b,Runtime runtime,Reg directory,Node node,R8NativeMemoryTransaction.AccessPlan access,Type leaf,List<StoragePathStep> suffix,Reg lower,Reg descriptor,boolean read,boolean move,Label unavailable,Label denied,Label invalid);
        /** Actual destination lifetime/lease scope and the separate qualified reference carrier authority. */
        ReferenceStorageGrant qualifiedReferenceStorage(R8WordBuilder b,Runtime runtime,Reg directory,Node node,R8NativeMemoryTransaction.AccessPlan access,Type leaf,List<StoragePathStep> suffix,Reg lower,Reg descriptor,boolean read,boolean move,Label unavailable,Label denied,Label invalid);
        /** Actual protected source occurrence; prepublish private clock storage but do not advance the actor clock. */
        Occurrence prepare(R8WordBuilder b,Runtime runtime,Reg directory,Node node,boolean nonempty,Label unavailable,Label invalid);
        /** Publish the actual already committed event while the original memory gate still protects it. */
        default void committing(R8WordBuilder b,Runtime runtime,Reg directory,Node node,Occurrence actual,R8NativeRaceLowering.Prepared race,Label unknown){}
        /** Retain actual observed effect before normal continuation. No external provider call while a metadata gate is held. */
        void committed(R8WordBuilder b,Runtime runtime,Node node,Occurrence actual,R8NativeRaceLowering.Prepared race,Label unknown);
        void committedAllocation(R8WordBuilder b,Runtime runtime,Node node,Occurrence actual,R8NativeRaceLowering.Prepared race,R8NativeArenaAllocator.Allocation allocation,Label unknown);
        /** Retain actual unstarted occurrence / unused staged private metadata without guessed refund. */
        void notStarted(R8WordBuilder b,Runtime runtime,Node node,Occurrence actual,Label unknown);
    }
    record FrameLoans(R8NativeOrdinaryLoanEntry.EntryRows actual,R8NativeHelperPlans.FunctionEntry retainedEntry){
        FrameLoans{if(actual!=null&&retainedEntry!=null)throw invalid("Direct captured rows and protected helper lookup are distinct routes");}
    }
    record Binding(Runtime runtime,Environment managed,Reg actorGeneration,Reg sourceSite,Authority authority,R8NativeArenaDispatch.Growth growth,FrameLoans frameLoans){
        Binding(Runtime runtime,Environment managed,Reg actorGeneration,Reg sourceSite,Authority authority,R8NativeArenaDispatch.Growth growth){
            this(runtime,managed,actorGeneration,sourceSite,authority,growth,managed.frameLoans());
        }
        Binding{
            Objects.requireNonNull(runtime);Objects.requireNonNull(managed);Objects.requireNonNull(actorGeneration);Objects.requireNonNull(sourceSite);Objects.requireNonNull(authority);
            if(!runtime.context().equals(managed.context())||!runtime.actor().equals(managed.actor())||!runtime.scope().equals(managed.scope()))
                throw invalid("Actual ordinary memory authority does not match managed actor/context");
        }
        Binding withOrdinaryLoans(R8NativeOrdinaryLoanEntry.EntryRows rows){return new Binding(runtime,managed,actorGeneration,sourceSite,authority,growth,new FrameLoans(rows,null));}
    }
    private R8NativeOrdinaryDispatch(){}
    static boolean supports(Graph graph,Node node,List<Type> operands){
        if(R8NativeVectorMemoryDispatch.supports(graph,node,operands))return true;
        if(R8NativeByteDispatch.supports(node,operands))return true;
        boolean read=node.opId().equals("load"),write=node.opId().equals("store");if(!read&&!write)return false;
        if(operands.size()!=(read?1:2)||operands.get(0).kind()!=TypeKind.REFERENCE)return false;
        Type reference=operands.get(0),pointee=graph.types().get(reference.referentTypeId());
        if(pointee==null||"SHARED_SYNC".equals(reference.field("ownership"))||"ATOMIC".equals(reference.field("access_mode")))return false;
        boolean protectedLeaf=R8NativeManagedLowering.supportsProtectedLeaf(pointee),aggregate=R8NativeAggregateMemory.supports(graph,pointee);
        if(read&&"MOVE".equals(R8TypedCore.text(node.attributes(),"transfer")))
            return (protectedLeaf||aggregate||plain(graph,pointee,new HashSet<>()))&&pointee.movable()&&
                    Set.of("OWNER","NONOWNING").contains(reference.field("ownership"))&&"RW".equals(reference.field("rights"));
        if(read&&!"COPY".equals(R8TypedCore.text(node.attributes(),"transfer")))return false;
        if(protectedLeaf||aggregate)return read?pointee.copyable():pointee.copyable()||pointee.linear()&&pointee.movable();
        return pointee.copyable()&&plain(graph,pointee,new HashSet<>());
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
    static boolean supportsGlobal(Graph graph,Type type,boolean read){
        if(R8NativeManagedLowering.supportsProtectedLeaf(type)||R8NativeAggregateMemory.supports(graph,type))return read?type.copyable():type.copyable()||type.linear()&&type.movable();
        return type.copyable()&&plain(graph,type,new HashSet<>());
    }
    static boolean supportsPlain(Graph graph,Type type){return type.copyable()&&plain(graph,type,new HashSet<>());}
    @FunctionalInterface interface RegisteredGlobal {Reference resolve(R8WordBuilder b,Reg directory,Label unavailable,Label denied,Label invalid);}
    static Reg emitGlobal(R8WordBuilder b,Node node,ValueShape value,Type type,boolean read,Binding binding,RegisteredGlobal selected,Label unknown){
        if(!supportsGlobal(binding.managed().graph(),type,read)||value==null||!value.type().equals(type))throw invalid("Exact global typed memory operation required");
        return emitTyped(b,node,null,value,type,read,false,binding,selected,unknown);
    }
    static Reg emit(R8WordBuilder b,Node node,List<ValueShape> operands,ValueShape result,Binding binding,long sourceSite,Label unknown){
        if(R8NativeVectorMemoryDispatch.supports(binding.managed().graph(),node,operands.stream().map(ValueShape::type).toList()))return R8NativeVectorMemoryDispatch.emit(b,node,operands,result,binding,unknown);
        if(R8NativeByteDispatch.supports(node,operands.stream().map(ValueShape::type).toList()))return R8NativeByteDispatch.emit(b,node,operands,result,binding,unknown);
        Environment env=binding.managed();boolean read=node.opId().equals("load"),move=read&&"MOVE".equals(R8TypedCore.text(node.attributes(),"transfer"));
        if(!supports(env.graph(),node,operands.stream().map(ValueShape::type).toList()))throw invalid("Exact ordinary typed COPY/store route unavailable for operation domain");
        ValueShape ref=operands.get(0),value=read?result:operands.get(1);Type referent=env.graph().types().get(ref.type().referentTypeId());
        if(value==null||!referent.equals(value.type()))throw invalid("Actual ordinary typed reference/value geometry differs");
        if(read&&!move&&R8NativeProjectedDynamicRead.needs(binding,ref.type(),referent))
            return R8NativeProjectedDynamicRead.emit(b,node,ref,value,binding,sourceSite,()->emitTyped(b,node,ref,value,referent,true,false,binding,null,unknown),unknown);
        return emitTyped(b,node,ref,value,referent,read,move,binding,null,unknown);
    }
    private static Reg emitTyped(R8WordBuilder b,Node node,ValueShape ref,ValueShape value,Type referent,boolean read,boolean move,
                                 Binding binding,RegisteredGlobal registered,Label unknown){
        Environment env=binding.managed();boolean write=!read||move;
        boolean projectedGlobalMove=move&&ref!=null&&"NONOWNING".equals(ref.type().field("ownership"));
        boolean scopedShared=R8NativeStorageCustody.needsAtomicGate(env.graph(),referent),qualifiedCopy=referent.copyable()&&R8NativeAggregateMemory.scopeBound(env.graph(),referent);
        boolean projectedGlobalStore=ref!=null&&"NONOWNING".equals(ref.type().field("ownership"))&&(!read&&referent.linear()||qualifiedCopy&&!move);
        boolean borrowedCopyStore=!read&&qualifiedCopy&&ref!=null&&Set.of("BORROW_WRITE","NONOWNING").contains(ref.type().field("ownership"));
        boolean custodyOperation=(referent.linear()&&write||qualifiedCopy)&&(registered!=null||projectedGlobalMove||projectedGlobalStore)||borrowedCopyStore;
        boolean protectedLeaf=R8NativeManagedLowering.supportsProtectedLeaf(referent),aggregate=R8NativeAggregateMemory.supports(env.graph(),referent),
                plainRead=read&&!protectedLeaf&&!aggregate,plainMove=move&&!protectedLeaf&&!aggregate,plainStore=!read&&!protectedLeaf&&!aggregate,aggregateStore=aggregate&&!read;
        long size=env.layouts().get(referent.id()).size().longValueExact(),alignment=env.layouts().get(referent.id()).alignment().longValueExact();
        Label attempt=b.label("ordinary-attempt"),capacity=b.label("ordinary-capacity"),lockedCapacity=b.label("ordinary-locked-capacity"),postCapacity=b.label("ordinary-staged-capacity"),unavailable=b.label("ordinary-registered-storage-unavailable"),
                invalidLocked=b.label("ordinary-invalid-locked"),invalidStaged=b.label("ordinary-invalid-staged"),refDenied=b.label("ordinary-reference-denied"),ownerDenied=b.label("ordinary-owner-denied"),
                initDenied=b.label("ordinary-uninitialized"),postInit=b.label("ordinary-staged-uninitialized"),postUnavailable=b.label("ordinary-storage-authority-unavailable"),postLimit=b.label("ordinary-storage-limit"),conflict=b.label("ordinary-race"),postOwner=b.label("ordinary-staged-owner"),nonnull=b.label("ordinary-nonnull"),done=b.label("ordinary-result"),beforeGateUnavailable=b.label("ordinary-custody-gate-unavailable"),custodyUnknown=b.label("ordinary-custody-started-unknown");
        Reg status=b.fresh();Label beginUnavailable=b.label("ordinary-source-evidence-unavailable"),committedEvidenceUnknown=b.label("ordinary-committed-evidence-unknown");b.mark(attempt);
        if(registered==null){b.branchZero(eq(b,ref.single(),b.literal(0)),nonnull);b.trap("NULL_REFERENCE",null);b.mark(nonnull);}
        binding.authority().begin(b,binding.runtime(),node,beginUnavailable,unknown);
        R8NativeRaceLowering.Staging stage=size==0&&!plainMove&&!plainStore&&!(aggregate&&write)?null:binding.authority().stage(b,binding.runtime(),node,capacity,unknown);
        var ids=size==0&&!aggregateStore?null:aggregateStore?R8NativeRaceLowering.reserveAggregate(b,binding.runtime(),stage,unknown):R8NativeRaceLowering.reserve(b,binding.runtime(),stage,unknown);
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory),atomicGate=custodyOperation&&scopedShared?R8NativeStorageCustody.atomicGate(b,binding,node,beforeGateUnavailable,unknown):null;
        if(atomicGate!=null){constant(b,eq(b,atomicGate,gate),0,unknown);acquire(b,atomicGate);}acquire(b,gate);
        boolean typedCellRequired=(!plainRead&&!aggregate)||move||!read||size==0||custodyOperation;
        R8NativeMemoryTransaction.AccessPlan access;
        if(registered==null)access=R8NativeMemoryTransaction.ordinaryPreflight(b,directory,ref.single(),env.index(b,ref.type()),env.index(b,referent),env.actor(),env.scope(),b.literal(size),alignment,read,write,plainRead||aggregate,typedCellRequired,move,projectedGlobalMove,refDenied,ownerDenied,initDenied,invalidLocked);
        else access=R8NativeMemoryTransaction.registeredGlobalPreflight(b,directory,registered.resolve(b,directory,unavailable,ownerDenied,invalidLocked),env.index(b,referent),env.actor(),env.scope(),b.literal(size),alignment,read,write,plainRead||aggregate,typedCellRequired,refDenied,ownerDenied,initDenied,invalidLocked);
        if(!read&&referent.linear())constant(b,access.reference().leaseId(),0,ownerDenied);
        binding.authority().admitAccess(b,binding.runtime(),directory,node,access,ownerDenied,invalidLocked);
        if(projectedGlobalMove){
            var selected=binding.authority().globalMove(b,binding.runtime(),directory,node,access,unavailable,ownerDenied,invalidLocked);
            R8NativeAddressLowering.admitGlobalMove(b,directory,binding,access,selected,ownerDenied,invalidLocked);
        }
        if(projectedGlobalStore){
            Reg kind=field(b,access.reference().allocation(),"AllocationHeader","kind");Label local=b.label("ordinary-linear-local-storage");
            Reg registeredKind=binary(b,"OR",eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","STATIC"))),eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","TLS"))));
            b.branchZero(and(b,registeredKind,eq(b,access.reference().leaseId(),b.literal(0))),local);
            var selected=binding.authority().globalMove(b,binding.runtime(),directory,node,access,unavailable,ownerDenied,invalidLocked);
            R8NativeAddressLowering.admitGlobalMove(b,directory,binding,access,selected,ownerDenied,invalidLocked);b.mark(local);
        }
        if(plainRead)R8NativeMemoryTransaction.initializedPlainPieces(b,directory,access,env,value,initDenied,invalidLocked);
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
            if(!aggregateStore)race=R8NativeRaceLowering.prepare(b,binding.runtime(),directory,access.reference(),b.literal(size),access.access().address(),occurrence.actorGeneration(),occurrence.clock().clockId(),occurrence.eventId(),occurrence.observationId(),write,stage,ids,postCapacity,invalidStaged);
        }else constant(b,occurrence.eventId(),0,invalidStaged);
        MutationBinding mutation=new MutationBinding(directory,access,occurrence.reservationId(),occurrence.observationId(),List.of(),List.of());
        R8NativeStorageCustody.Context custodyContext=null;
        if(custodyOperation){
            var current=R8NativeActorLowering.currentIdentity(b,env.context(),invalidStaged);Reg generation=b.fresh();b.move(generation,current.actorGeneration());
            Label local=b.label("ordinary-custody-not-tls");b.branchZero(eq(b,field(b,access.reference().allocation(),"AllocationHeader","kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","TLS"))),local);
            b.move(generation,current.workerGeneration());b.mark(local);
            custodyContext=R8NativeStorageCustody.bind(b,binding,directory,node,access,generation,atomicGate,read,occurrence.reservationId(),occurrence.observationId(),referent,occurrence,borrowedCopyStore,postUnavailable,postOwner,invalidStaged);
        }
        if(aggregate){
            ValueShape actual=custodyOperation&&!read?R8NativeStorageCustody.copyValue(b,value):value;
            var prepared=custodyOperation?R8NativeAggregateMemory.prepareCustodyValues(b,custodyContext,actual,read,move,postUnavailable,postLimit,postOwner,postInit,invalidStaged):
                    R8NativeAggregateMemory.prepareValues(b,env,directory,access,actual,read,move,binding,node,postUnavailable,postLimit,postOwner,postInit,invalidStaged);
            var custody=custodyOperation?R8NativeStorageCustody.prepareAggregate(b,custodyContext,prepared,postCapacity,postUnavailable,postOwner,invalidStaged):null;
            if(aggregateStore){
                var combined=R8NativeRaceLowering.prepareAggregateStore(b,binding.runtime(),directory,access.reference(),b.literal(size),access.access().address(),occurrence.actorGeneration(),size!=0?occurrence.clock().clockId():b.literal(0),occurrence.eventId(),occurrence.observationId(),stage,ids,size!=0,prepared,postCapacity,invalidStaged);
                race=combined.race();var cells=R8NativeAggregateMemory.prepareStore(b,directory,prepared,race.remainingSliceScratch(b,invalidStaged),postCapacity,postOwner,invalidStaged);
                if(custodyOperation){var metadata=R8NativeStorageCustody.preflightMetadata(b,custody,race,postCapacity,invalidStaged);Reg start=R8NativeStorageCustody.start(b,custody,b.literal(0),custodyUnknown);commitPrefix(b,race,occurrence,size);R8NativeStorageCustody.commit(b,custody,race,metadata,start,custodyUnknown);R8NativeAggregateMemory.applyStore(b,cells,combined.result(),directory,custodyUnknown);}
                else R8NativeAggregateMemory.applyStore(b,cells,combined.result());
            }else if(move){
                R8NativeRaceLowering.Region scratch=size!=0?race.remainingSliceScratch(b,invalidStaged):new R8NativeRaceLowering.Region(stage.slices().base(),binary(b,"LSHR",stage.slices().extent(),b.literal(3)),stage.slices().extent(),stage.slices().chargeId());
                var cells=R8NativeAggregateMemory.prepareMove(b,directory,prepared,scratch,postCapacity,postOwner,invalidStaged);
                if(custodyOperation){var metadata=R8NativeStorageCustody.preflightMetadata(b,custody,race,postCapacity,invalidStaged);Reg start=R8NativeStorageCustody.start(b,custody,b.literal(0),custodyUnknown);commitPrefix(b,race,occurrence,size);R8NativeStorageCustody.commit(b,custody,race,metadata,start,custodyUnknown);}
                R8NativeAggregateMemory.applyMove(b,cells);
            }else if(custodyOperation){var metadata=R8NativeStorageCustody.preflightMetadata(b,custody,race,postCapacity,invalidStaged);Reg start=R8NativeStorageCustody.start(b,custody,b.literal(0),custodyUnknown);commitPrefix(b,race,occurrence,size);R8NativeStorageCustody.commit(b,custody,race,metadata,start,custodyUnknown);}
        }else if(protectedLeaf){
            if(custodyOperation){
                if(read){var plan=R8NativeStorageCustody.prepareLeafLoad(b,custodyContext,value,mutation,postCapacity,postUnavailable,postOwner,invalidStaged);var metadata=R8NativeStorageCustody.preflightMetadata(b,plan.custody(),race,postCapacity,invalidStaged);Reg start=R8NativeStorageCustody.start(b,plan.custody(),b.literal(0),custodyUnknown);commitPrefix(b,race,occurrence,size);R8NativeStorageCustody.commit(b,plan.custody(),race,metadata,start,custodyUnknown);R8NativeManagedLowering.commitProtected(b,plan.transaction());}
                else{var plan=R8NativeStorageCustody.prepareLeafStore(b,custodyContext,value,mutation,postCapacity,postUnavailable,postOwner,invalidStaged);var metadata=R8NativeStorageCustody.preflightMetadata(b,plan.custody(),race,postCapacity,invalidStaged);Reg start=R8NativeStorageCustody.start(b,plan.custody(),b.literal(0),custodyUnknown);commitPrefix(b,race,occurrence,size);R8NativeStorageCustody.commit(b,plan.custody(),race,metadata,start,custodyUnknown);R8NativeManagedLowering.commitProtected(b,plan.transaction());}
            }else if(read)R8NativeManagedLowering.emitProtectedLoad(b,env,value,mutation,move,postOwner,invalidStaged);
            else R8NativeManagedLowering.emitProtectedStore(b,env,value,mutation,postOwner,invalidStaged);
        }else if(plainMove){
            R8NativeRaceLowering.Region scratch=size!=0?race.remainingSliceScratch(b,invalidStaged):new R8NativeRaceLowering.Region(stage.slices().base(),
                    binary(b,"LSHR",stage.slices().extent(),b.literal(3)),stage.slices().extent(),stage.slices().chargeId());
            var cells=R8NativeMemoryTransaction.preparePlainMoveCells(b,directory,access,scratch,postCapacity,postOwner,invalidStaged);
            var bitmap=R8NativeMemoryTransaction.bitmapPlan(b,directory,access.access(),invalidStaged);
            R8NativeMemoryTransaction.applyPlainMove(b,access,value,bitmap,cells);
        }else if(read)R8NativeManagedLowering.emitPlainLoad(b,env,value,mutation,invalidStaged);
        else {
            R8NativeRaceLowering.Region scratch=size!=0?race.remainingSliceScratch(b,invalidStaged):new R8NativeRaceLowering.Region(stage.slices().base(),
                    binary(b,"LSHR",stage.slices().extent(),b.literal(3)),stage.slices().extent(),stage.slices().chargeId());
            var cells=R8NativeMemoryTransaction.preparePlainStoreCells(b,directory,access,env,referent,scratch,postCapacity,postOwner,invalidStaged);
            R8NativeManagedLowering.emitPlainStore(b,env,value,mutation,invalidStaged);R8NativeMemoryTransaction.applyPlainStoreCells(b,cells);
        }
        if(!custodyOperation)commitPrefix(b,race,occurrence,size);
        binding.authority().committing(b,binding.runtime(),directory,node,occurrence,race,committedEvidenceUnknown);
        R8NativeStorageCustody.release(b,gate,atomicGate);binding.authority().committed(b,binding.runtime(),node,occurrence,race,unknown);b.literal(status,0);b.jump(done);
        b.mark(refDenied);R8NativeStorageCustody.release(b,gate,atomicGate);binding.authority().preEffectRefused(b,binding.runtime(),node,unknown);b.trap("STALE_OR_OUT_OF_BOUNDS_REFERENCE",null);
        b.mark(ownerDenied);R8NativeStorageCustody.release(b,gate,atomicGate);binding.authority().preEffectRefused(b,binding.runtime(),node,unknown);b.trap("REFERENCE_OWNERSHIP_FAILURE",null);
        b.mark(initDenied);R8NativeStorageCustody.release(b,gate,atomicGate);binding.authority().preEffectRefused(b,binding.runtime(),node,unknown);b.trap("UNINITIALIZED_MEMORY",null);
        if(protectedLeaf||plainMove||plainStore||aggregate){b.mark(postOwner);R8NativeStorageCustody.release(b,gate,atomicGate);binding.authority().notStarted(b,binding.runtime(),node,occurrence,unknown);b.trap("REFERENCE_OWNERSHIP_FAILURE",null);}
        if(aggregate||custodyOperation){b.mark(postUnavailable);R8NativeStorageCustody.release(b,gate,atomicGate);binding.authority().notStarted(b,binding.runtime(),node,occurrence,unknown);b.literal(status,3);b.jump(done);}
        if(aggregate){b.mark(postInit);R8NativeStorageCustody.release(b,gate,atomicGate);binding.authority().notStarted(b,binding.runtime(),node,occurrence,unknown);b.trap("UNINITIALIZED_MEMORY",null);
            b.mark(postLimit);R8NativeStorageCustody.release(b,gate,atomicGate);binding.authority().notStarted(b,binding.runtime(),node,occurrence,unknown);b.trap("RESOURCE_LIMIT",null);}
        if(size!=0){b.mark(conflict);R8NativeStorageCustody.release(b,gate,atomicGate);binding.authority().notStarted(b,binding.runtime(),node,occurrence,unknown);b.trap("RACE_GUARD_FAILURE",null);}
        b.mark(invalidLocked);R8NativeStorageCustody.release(b,gate,atomicGate);binding.authority().unresolved(b,binding.runtime(),node,unknown);b.jump(unknown);
        b.mark(invalidStaged);R8NativeStorageCustody.release(b,gate,atomicGate);binding.authority().unresolved(b,binding.runtime(),node,unknown);b.jump(unknown);
        b.mark(committedEvidenceUnknown);R8NativeStorageCustody.release(b,gate,atomicGate);binding.authority().unresolved(b,binding.runtime(),node,unknown);b.jump(unknown);
        if(custodyOperation){b.mark(custodyUnknown);R8NativeStorageCustody.release(b,gate,atomicGate);binding.authority().unresolved(b,binding.runtime(),node,unknown);b.jump(unknown);}
        if(size!=0||plainMove||plainStore||aggregate&&write){b.mark(postCapacity);R8NativeStorageCustody.release(b,gate,atomicGate);binding.authority().notStarted(b,binding.runtime(),node,occurrence,unknown);b.jump(capacity);}
        b.mark(lockedCapacity);R8NativeStorageCustody.release(b,gate,atomicGate);binding.authority().preEffectRefused(b,binding.runtime(),node,unknown);b.jump(capacity);
        if(registered!=null||projectedGlobalMove||projectedGlobalStore){b.mark(unavailable);R8NativeStorageCustody.release(b,gate,atomicGate);binding.authority().preEffectRefused(b,binding.runtime(),node,unknown);b.literal(status,3);b.jump(done);}
        if(atomicGate!=null){b.mark(beforeGateUnavailable);binding.authority().preEffectRefused(b,binding.runtime(),node,unknown);b.literal(status,3);b.jump(done);}
        b.mark(beginUnavailable);b.literal(status,3);b.jump(done);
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
    private static void commitPrefix(R8WordBuilder b,R8NativeRaceLowering.Prepared race,Occurrence occurrence,long size){
        if(race!=null)R8NativeRaceLowering.commit(b,race);if(size!=0)R8NativeClockLowering.commit(b,occurrence.clock());
    }
}
