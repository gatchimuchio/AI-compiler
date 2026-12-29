package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.OwnerGrant;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeArenaAllocator.SharedTransportGrant;
import aic.R8NativeGuardLowering.Table;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeMemoryTransaction.AccessPlan;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.HashSet;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Grouped custody transfer for a typed store or destructive load of registered module/worker storage. */
final class R8NativeStorageCustody {
    record Scope(Reg actor,Reg generation,Reg scope,Reg lifetime,Reg kind,Reg identity){}
    record Context(R8NativeOrdinaryDispatch.Binding binding,Reg directory,Node node,AccessPlan access,
                   R8NativeActorLowering.IdentityCurrent current,Scope source,Scope recipient,Environment sourceEnvironment,Reg crossScope,Reg atomicGate,Reg memoryReservation,Reg memoryObservation,Reg borrowedElement,R8NativeBorrowedElementStore.Grant borrowedProof,Reg borrowedOrdinary,List<R8NativeBorrowedOrdinaryStorage.Grant> ordinaryBorrowedProofs){Context{ordinaryBorrowedProofs=List.copyOf(ordinaryBorrowedProofs);}}
    record Grant(R8NativeAddressLowering.Admission admission,Reg allocation,Reg generation,Reg lower,Reg upper,Reg lifetime,
                 Reg cell,Reg path,Reg pathGeneration,Reg sourceScope,Reg recipientScope,Reg memoryReservation,Reg memoryObservation,Reg evidence,OwnerGrant owner,IdentityRange identities,NestedMaterial shares){}
    record GateGrant(R8NativeAddressLowering.Admission admission,Reg gate,Reg evidence){}
    record ReceiptBinding(Reg custodyEvidence,Reg memoryReservation,Reg memoryObservation){}
    record SharedLeafGrant(R8NativeOrdinaryDispatch.StorageGrant storage,SharedTransportGrant pending,IdentityRange identities,ReceiptBinding binding,Reg evidence){}
    record NestedGrant(R8NativeActorOwnerTransport.CellMaterial material,ReceiptBinding binding){}
    interface NestedAuthority {NestedGrant material(R8WordBuilder b,R8NativeOwnerForest.ExternalCell cell,Type type,boolean retained,Label unknown);}
    record NestedMaterial(R8NativeRaceLowering.Region receipts,NestedAuthority authority){NestedMaterial{Objects.requireNonNull(receipts);Objects.requireNonNull(authority);}}
    record Start(R8NativeAddressLowering.Admission admission,ReceiptBinding binding,Reg outerStart,Reg boundaryObservation){}
    record SharedLeaf(Leaf leaf,ValueShape original,Reg active,SharedLeafGrant grant,Reg predicted,Reg sourceCell,boolean control){}
    record Prepared(Context context,Grant grant,Runtime source,List<R8NativeOwnerForest.Root> roots,R8NativeScopedForestShares.Pending scoped,List<SharedLeaf> shared,List<R8NativeOrdinaryStorageView.Prepared> ordinary,R8NativeArenaAllocator.OrdinaryGroupProof ordinaryGroup,List<Reg> expected){Prepared{roots=List.copyOf(roots);shared=List.copyOf(shared);ordinary=List.copyOf(ordinary);expected=List.copyOf(expected);}}
    record LeafStore(Prepared custody,R8NativeManagedLowering.ProtectedTransaction transaction){}
    record LeafLoad(Prepared custody,R8NativeManagedLowering.ProtectedTransaction transaction){}
    record Leaf(ValueShape value,Reg active,Reg cell,Reg descriptor,Reg owner,long offset,List<R8NativeOrdinaryDispatch.StoragePathStep> path){Leaf{path=List.copyOf(path);}}
    private R8NativeStorageCustody(){}
    static boolean qualifiedShared(Type type){return type.kind()==TypeKind.REFERENCE&&Set.of("NONOWNING","SHARED_SYNC").contains(type.field("ownership"))&&Set.of("ATOMIC","MUTEX_PROTECTED").contains(type.field("access_mode"));}
    static boolean needsAtomicGate(Graph graph,Type type){return needsAtomicGate(graph,type,new HashSet<>());}
    private static boolean needsAtomicGate(Graph graph,Type type,Set<String> seen){
        if(!seen.add(type.id()))return false;if(qualifiedShared(type))return true;
        return switch(type.kind()){
            case REFERENCE->"OWNER".equals(type.field("ownership"))&&needsAtomicGate(graph,graph.type(type.referentTypeId()),seen);
            case DYNAMIC_ARRAY,ARRAY,VECTOR->needsAtomicGate(graph,graph.type(type.elementTypeId()),seen);
            case RECORD,TUPLE,UNION,VARIANT->type.components().stream().anyMatch(c->c.typeId()!=null&&needsAtomicGate(graph,graph.type(c.typeId()),seen));
            default->false;
        };
    }
    private static void verifyAdmission(R8WordBuilder b,R8NativeActorLowering.IdentityCurrent current,Reg sourceSite,R8NativeAddressLowering.Admission admission,Label unavailable,Label invalid){
        List<Reg> found=List.of(admission.runtimeInstance(),admission.runLedger(),admission.ledgerGeneration(),admission.authority(),admission.actor(),admission.actorGeneration(),admission.scope(),admission.sourceSite(),admission.occurrenceSequence(),admission.admissionOrdinal());
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.actorId(),current.actorGeneration(),current.actorScope(),sourceSite,current.occurrenceSequence(),current.admissionOrdinal());
        for(int i=0;i<found.size();i++)equal(b,found.get(i),expected.get(i),invalid);nonzero(b,admission.authorizationEvidence(),unavailable);
    }
    static void verifyReceipt(R8WordBuilder b,Context context,Grant grant,ReceiptBinding material,Label invalid){
        equal(b,material.custodyEvidence(),grant.evidence(),invalid);equal(b,material.memoryReservation(),context.memoryReservation(),invalid);equal(b,material.memoryObservation(),context.memoryObservation(),invalid);
    }
    static void verifyLeafStorage(R8WordBuilder b,Context c,Leaf leaf,R8NativeOrdinaryDispatch.StorageGrant proof,Reg bits,Label unavailable,Label invalid){
        var current=c.current();var ref=c.access().reference();Table base=referencePath(b,c.directory(),ref,invalid);
        Reg type=c.sourceEnvironment().index(b,leaf.value().type()),lower=checkedAdd(b,ref.offset(),b.literal(leaf.offset()),invalid),upper=checkedAdd(b,lower,b.literal(c.sourceEnvironment().layouts().get(leaf.value().type().id()).size()),invalid);
        List<Reg> found=List.of(proof.runtimeInstance(),proof.runLedger(),proof.ledgerGeneration(),proof.authority(),proof.actor(),proof.actorGeneration(),proof.scope(),proof.sourceSite(),proof.occurrence(),proof.admissionOrdinal(),proof.allocation(),proof.allocationGeneration(),proof.lower(),proof.upper(),proof.lifetime(),proof.basePathId(),proof.basePathGeneration(),proof.typeIndex(),proof.bits());
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.actorId(),current.actorGeneration(),current.actorScope(),c.binding().sourceSite(),current.occurrenceSequence(),current.admissionOrdinal(),ref.allocationId(),ref.generation(),lower,upper,ref.life(),field(b,base.descriptor(),"SliceDescriptor","slice_id"),field(b,base.descriptor(),"SliceDescriptor","generation"),type,bits);
        for(int i=0;i<found.size();i++)equal(b,found.get(i),expected.get(i),invalid);constant(b,proof.read(),c.access().read()?1:0,invalid);constant(b,proof.move(),c.access().read()&&c.access().write()?1:0,invalid);
        if(proof.path().size()!=leaf.path().size())throw invalid("Exact storage leaf path required");
        for(int i=0;i<proof.path().size();i++){var a=proof.path().get(i);var p=leaf.path().get(i);for(int j=0;j<4;j++)equal(b,List.of(a.kind(),a.low(),a.high(),a.tagType()).get(j),List.of(p.kind(),p.low(),p.high(),p.tagType()).get(j),invalid);}nonzero(b,proof.evidence(),unavailable);
    }
    private static R8NativeScopedForestShares.Material nested(Context context,Grant grant){
        if(grant.shares()==null)return null;NestedMaterial material=grant.shares();
        return new R8NativeScopedForestShares.Material(material.receipts(),(b,cell,type,retained,unknown)->{
            NestedGrant actual=material.authority().material(b,cell,type,retained,unknown);verifyReceipt(b,context,grant,actual.binding(),unknown);return actual.material();
        });
    }
    private static OwnerGrant nestedScope(Context context,Grant grant){
        OwnerGrant original=grant.owner();var forest=original.forest();var material=forest.linearMaterial();var raw=forest.rawMaterial();if(material==null&&raw==null)return original;
        var originalGroup=material==null?null:material.group();var group=originalGroup==null?null:new R8NativeNestedBorrowGroup.Material(originalGroup.rows(),originalGroup.freeScratch(),(b,cell,type,owner,retained,observation,unavailable,unknown)->{
            var actual=originalGroup.authority().material(b,cell,type,owner,retained,observation,unavailable,unknown);Label independent=b.label("storage-forest-ordinary-group-independent");b.branchZero(actual.group(),independent);verifyReceipt(b,context,grant,Objects.requireNonNull(actual.cell().storageBinding()),unknown);b.mark(independent);return actual;
        });
        var bound=material==null?null:new R8NativeNestedLinearViews.Material(material.receipts(),(b,cell,type,owner,retained,unknown)->{
            var actual=material.authority().material(b,cell,type,owner,retained,unknown);verifyReceipt(b,context,grant,Objects.requireNonNull(actual.storageBinding()),unknown);return actual;
        },group);
        var rawBound=raw==null?null:new R8NativeContainedRawCustody.Material(raw.receipts(),(b,cell,type,owner,retained,observation,unknown)->{
            var actual=raw.authority().material(b,cell,type,owner,retained,observation,unknown);verifyReceipt(b,context,grant,Objects.requireNonNull(actual.storageBinding()),unknown);return actual;
        });
        return new OwnerGrant(original.runDescriptor(),original.runLength(),original.scopeDescriptor(),original.scopeLength(),original.scopeKindTag(),original.recipientGeneration(),original.recipientActor(),original.recipientActorGeneration(),original.recipientScope(),original.recipientScopeKind(),original.recipientScopeIdentity(),original.recipientLifetime(),original.sourceActorGeneration(),original.sourceClock(),original.recipientClock(),original.handoffEvent(),original.boundaryIdentity(),original.authorityEvidence(),
                new R8NativeOwnerForest.Reservation(forest.owners(),forest.aliases(),forest.rewrites(),forest.permissions(),forest.permissionCount(),forest.nonowners(),forest.movingNonowners(),bound,forest.linearRebind(),rawBound,forest.rawPlan()));
    }
    static Reg atomicGate(R8WordBuilder b,R8NativeOrdinaryDispatch.Binding binding,Node node,Label unavailable,Label invalid){
        GateGrant grant=binding.authority().storageAtomicGate(b,binding.runtime(),node,unavailable,invalid);
        var current=R8NativeActorLowering.currentIdentity(b,binding.managed().context(),invalid);
        equal(b,current.actorId(),binding.runtime().actor(),invalid);equal(b,current.actorGeneration(),binding.actorGeneration(),invalid);equal(b,current.actorScope(),binding.runtime().scope(),invalid);
        verifyAdmission(b,current,binding.sourceSite(),grant.admission(),unavailable,invalid);nonzero(b,grant.evidence(),unavailable);pointer(b,grant.gate(),4,invalid);return grant.gate();
    }
    static void release(R8WordBuilder b,Reg directoryGate,Reg atomicGate){R8NativeGuardLowering.release(b,directoryGate);if(atomicGate!=null)R8NativeGuardLowering.release(b,atomicGate);}

    private static Scope scope(R8WordBuilder b,Reg directory,Reg actor,Reg generation,Reg id,Label invalid){
        nonzero(b,generation,invalid);Reg row=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),id,invalid);
        equal(b,field(b,row,"OwnerScopeRecord","actor_id"),actor,invalid);
        Reg life=field(b,row,"OwnerScopeRecord","lifetime_id"),identity=field(b,row,"OwnerScopeRecord","scope_identity");nonzero(b,life,invalid);nonzero(b,identity,invalid);
        lookup(b,table(b,directory,"IdentityRecord",invalid),identity,invalid);
        return new Scope(actor,generation,id,life,field(b,row,"OwnerScopeRecord","scope_kind"),identity);
    }
    static Context bind(R8WordBuilder b,R8NativeOrdinaryDispatch.Binding binding,Reg directory,Node node,AccessPlan access,Reg storageActorGeneration,Reg atomicGate,boolean read,Reg memoryReservation,Reg memoryObservation,Label denied,Label invalid){
        return bind(b,binding,directory,node,access,storageActorGeneration,atomicGate,read,memoryReservation,memoryObservation,null,null,false,denied,denied,invalid);
    }
    static Context bind(R8WordBuilder b,R8NativeOrdinaryDispatch.Binding binding,Reg directory,Node node,AccessPlan access,Reg storageActorGeneration,Reg atomicGate,boolean read,Reg memoryReservation,Reg memoryObservation,
                        aic.R8TypedCore.Type referent,R8NativeOrdinaryDispatch.Occurrence occurrence,boolean allowBorrowedCopyStore,Label unavailable,Label denied,Label invalid){
        if(read!=access.read()||!read&&!access.write())throw invalid("Exact typed storage access custody required");
        nonzero(b,memoryReservation,invalid);nonzero(b,memoryObservation,invalid);
        Environment env=binding.managed();var current=R8NativeActorLowering.currentIdentity(b,env.context(),invalid);
        equal(b,current.actorId(),env.actor(),invalid);equal(b,current.actorScope(),env.scope(),invalid);equal(b,current.actorGeneration(),binding.actorGeneration(),invalid);
        Reg allocation=access.reference().allocation(),actor=field(b,allocation,"AllocationHeader","owner_actor_id"),owner=field(b,allocation,"AllocationHeader","scope_id");
        Reg borrowedElement=b.literal(0),borrowedOrdinary=b.literal(0),ownerGeneration=b.fresh();b.move(ownerGeneration,storageActorGeneration);R8NativeBorrowedElementStore.Grant borrowedProof=null;
        List<R8NativeBorrowedOrdinaryStorage.Grant> ordinaryProofs=new ArrayList<>();
        if(allowBorrowedCopyStore){
            Label ordinary=b.label("storage-custody-no-cross-owner-loan"),dynamic=b.label("storage-custody-dynamic-write-source");
            Reg crossOwner=not(b,and(b,eq(b,actor,current.actorId()),eq(b,owner,current.actorScope())));
            b.branchZero(and(b,crossOwner,not(b,eq(b,access.reference().leaseId(),b.literal(0)))),ordinary);
            var ordinaryRows=R8NativeBorrowedOrdinaryStorage.rows(b,binding,directory,unavailable,invalid);
            if(ordinaryRows!=null)for(var source:ordinaryRows.loans())if(source.passMode().equals("BORROW")){
                Label other=b.label("storage-custody-other-ordinary-borrow");b.branchZero(source.hasLease(),other);
                b.branchZero(R8NativeOrdinaryStorageView.ancestor(b,directory,access.reference(),source.lease(),invalid),other);constant(b,borrowedOrdinary,0,invalid);
                var proof=Objects.requireNonNull(binding.authority().ordinaryBorrowedStorageLocked(b,binding.runtime(),node,directory,access,Objects.requireNonNull(occurrence),Objects.requireNonNull(referent),ordinaryRows,source,unavailable,denied,invalid));
                R8NativeBorrowedOrdinaryStorage.verifyGrantLocked(b,binding,directory,access,referent,occurrence,ordinaryRows,source,proof,unavailable,denied,invalid);
                ordinaryProofs.add(proof);b.move(ownerGeneration,proof.storageActorGeneration());b.literal(borrowedOrdinary,1);b.mark(other);
            }
            b.branchZero(borrowedOrdinary,dynamic);b.jump(ordinary);b.mark(dynamic);
            Reg heap=eq(b,field(b,allocation,"AllocationHeader","kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP")));b.branchZero(heap,ordinary);
            borrowedProof=Objects.requireNonNull(binding.authority().borrowedElementStoreLocked(b,binding.runtime(),node,directory,access,Objects.requireNonNull(occurrence),Objects.requireNonNull(referent),unavailable,denied,invalid));
            R8NativeBorrowedElementStore.verifyLocked(b,binding,directory,access,referent,occurrence,borrowedProof,unavailable,denied,invalid);
            b.move(ownerGeneration,borrowedProof.storageActorGeneration());b.literal(borrowedElement,1);b.mark(ordinary);
        }
        Scope frame=scope(b,directory,current.actorId(),current.actorGeneration(),current.actorScope(),invalid),storage=scope(b,directory,actor,ownerGeneration,owner,invalid);
        equal(b,storage.lifetime(),access.reference().life(),invalid);
        Reg cross=not(b,and(b,eq(b,frame.actor(),storage.actor()),eq(b,frame.scope(),storage.scope())));
        Label local=b.label("storage-custody-same-scope"),thread=b.label("storage-custody-thread"),registered=b.label("storage-custody-registered");
        b.branchZero(cross,local);b.branchZero(not(b,binary(b,"OR",borrowedElement,borrowedOrdinary)),local);Reg kind=field(b,allocation,"AllocationHeader","kind");
        b.branchZero(eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","STATIC"))),thread);
        constant(b,storage.kind(),R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","MODULE"),denied);equal(b,storage.actor(),frame.actor(),denied);equal(b,storage.generation(),frame.generation(),denied);b.jump(registered);
        b.mark(thread);constant(b,kind,R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","TLS"),denied);
        constant(b,storage.kind(),R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","THREAD"),denied);equal(b,storage.scope(),current.workerScope(),denied);equal(b,storage.lifetime(),current.workerLifetime(),denied);
        var nativeActor=R8NativeActorLowering.nativeActorIdentity(b,env.context(),storage.actor(),storage.generation(),invalid);
        equal(b,nativeActor.scope(),storage.scope(),invalid);equal(b,nativeActor.ownerWorker(),current.workerId(),invalid);equal(b,nativeActor.ownerWorkerGeneration(),current.workerGeneration(),invalid);b.mark(registered);
        if(access.write()){
            expectedField(b,allocation,"AllocationHeader","shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),denied);constant(b,access.reference().leaseId(),0,denied);
            constant(b,access.reference().rights(),3,denied);constant(b,field(b,allocation,"AllocationHeader","pin_count"),0,denied);
            R8NativeMemoryTransaction.noActiveGlobalLeases(b,directory,access.reference(),denied,invalid);
        }b.mark(local);
        Scope source=read?storage:frame,recipient=read?frame:storage;
        Environment sourceEnvironment=new Environment(env.graph(),env.layouts(),env.nativeTypeIndices(),env.context(),source.actor(),source.scope());
        return new Context(binding,directory,node,access,current,source,recipient,sourceEnvironment,cross,atomicGate,memoryReservation,memoryObservation,borrowedElement,borrowedProof,borrowedOrdinary,ordinaryProofs);
    }
    static ValueShape copyValue(R8WordBuilder b,ValueShape input){
        List<Piece> copies=new ArrayList<>();Reg active=null;
        for(Piece piece:input.pieces()){
            Reg register=b.fresh();b.move(register,piece.register());copies.add(new Piece(register,piece.bitOffset(),piece.bitWidth(),piece.path()));
            if(piece.register().equals(input.activeIdentity()))active=register;
        }
        if(active==null&&input.activeIdentity()!=null){active=b.fresh();b.move(active,input.activeIdentity());}
        return new ValueShape(input.type(),copies,active);
    }
    private static void admission(R8WordBuilder b,Context c,Grant actual,Label unavailable,Label denied,Label invalid){
        var current=c.current();var admission=actual.admission();var ref=c.access().reference();
        List<Reg> found=List.of(admission.runtimeInstance(),admission.runLedger(),admission.ledgerGeneration(),admission.authority(),admission.actor(),admission.actorGeneration(),admission.scope(),admission.sourceSite(),admission.occurrenceSequence(),admission.admissionOrdinal());
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.actorId(),current.actorGeneration(),current.actorScope(),c.binding().sourceSite(),current.occurrenceSequence(),current.admissionOrdinal());
        for(int i=0;i<found.size();i++)equal(b,found.get(i),expected.get(i),invalid);nonzero(b,admission.authorizationEvidence(),unavailable);nonzero(b,actual.evidence(),unavailable);
        Table path=referencePath(b,c.directory(),ref,invalid);
        List<Reg> observed=List.of(actual.allocation(),actual.generation(),actual.lower(),actual.upper(),actual.lifetime(),actual.cell(),actual.path(),actual.pathGeneration(),actual.sourceScope(),actual.recipientScope(),actual.memoryReservation(),actual.memoryObservation());
        List<Reg> bound=List.of(ref.allocationId(),ref.generation(),ref.offset(),checkedAdd(b,ref.offset(),c.access().access().size(),invalid),ref.life(),field(b,c.access().cell(),"TypedCellRecord","cell_id"),field(b,path.descriptor(),"SliceDescriptor","slice_id"),field(b,path.descriptor(),"SliceDescriptor","generation"),c.source().scope(),c.recipient().scope(),c.memoryReservation(),c.memoryObservation());
        for(int i=0;i<observed.size();i++)equal(b,observed.get(i),bound.get(i),invalid);
        OwnerGrant owner=Objects.requireNonNull(actual.owner());if(owner.forest()==null)throw invalid("Actual storage custody forest reservation required");
        for(var pair:List.of(List.of(owner.sourceActorGeneration(),c.source().generation()),List.of(owner.recipientActor(),c.recipient().actor()),List.of(owner.recipientActorGeneration(),c.recipient().generation()),List.of(owner.recipientScope(),c.recipient().scope()),List.of(owner.recipientScopeKind(),c.recipient().kind()),List.of(owner.recipientScopeIdentity(),c.recipient().identity()),List.of(owner.recipientLifetime(),c.recipient().lifetime())))equal(b,pair.get(0),pair.get(1),denied);
        nonzero(b,owner.authorityEvidence(),unavailable);lookup(b,table(b,c.directory(),"IdentityRecord",invalid),owner.boundaryIdentity(),invalid);
        Label sameActor=b.label("storage-custody-same-actor");b.branchZero(not(b,eq(b,c.source().actor(),c.recipient().actor())),sameActor);
        nonzero(b,owner.handoffEvent(),unavailable);clockHasActor(b,c.directory(),owner.sourceClock(),c.source(),denied,invalid);clockHasActor(b,c.directory(),owner.recipientClock(),c.recipient(),denied,invalid);
        clockBefore(b,c.directory(),owner.sourceClock(),owner.recipientClock(),denied,invalid);b.mark(sameActor);
    }
    private static void clockHasActor(R8WordBuilder b,Reg directory,Reg id,Scope scope,Label denied,Label invalid){
        Reg clock=lookup(b,table(b,directory,"ClockRecord",invalid),id,invalid);Table entries=slice(b,directory,field(b,clock,"ClockRecord","clock_entries"),"CLOCK_ENTRY",invalid);
        equal(b,entries.used(),field(b,clock,"ClockRecord","entry_count"),invalid);Reg i=b.fresh(),found=b.fresh();b.literal(i,0);b.literal(found,0);
        Label loop=b.label("storage-custody-clock-entries"),next=b.label("storage-custody-next-entry"),done=b.label("storage-custody-clock-ready");b.mark(loop);b.branchZero(ult(b,i,entries.used()),done);Reg row=row(b,entries,i,invalid);
        b.branchZero(and(b,eq(b,field(b,row,"ClockEntryRecord","actor_id"),scope.actor()),eq(b,field(b,row,"ClockEntryRecord","actor_generation"),scope.generation())),next);
        nonzero(b,field(b,row,"ClockEntryRecord","tick"),denied);constant(b,found,0,invalid);b.literal(found,1);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);nonzero(b,found,denied);
    }
    private static boolean ownerLeaf(Leaf leaf){var t=leaf.value().type();return t.kind()==TypeKind.DYNAMIC_ARRAY||t.kind()==TypeKind.REFERENCE&&"OWNER".equals(t.field("ownership"));}
    record StorageAdmission(Context context,Grant grant) implements R8NativeSharedTransport.ScopeAdmission {
        @Override public void verify(R8WordBuilder b,Runtime source,Reg directory,SharedTransportGrant pending,Label denied,Label unknown){
            Context c=context;var current=R8NativeActorLowering.currentIdentity(b,source.context(),unknown);
            verifyAdmission(b,current,c.binding().sourceSite(),grant.admission(),unknown,unknown);
            equal(b,source.actor(),c.source().actor(),denied);equal(b,source.scope(),c.source().scope(),denied);equal(b,pending.sourceUse().atomicGate(),c.atomicGate(),unknown);
            List<Reg> found=List.of(pending.sourceUse().actorGeneration(),pending.recipientActor(),pending.recipientActorGeneration(),pending.recipientScope(),pending.recipientScopeKind(),pending.recipientScopeIdentity(),pending.recipientLifetime(),pending.boundaryIdentity(),pending.authorityEvidence());
            List<Reg> expected=List.of(c.source().generation(),c.recipient().actor(),c.recipient().generation(),c.recipient().scope(),c.recipient().kind(),c.recipient().identity(),c.recipient().lifetime(),grant.owner().boundaryIdentity(),grant.owner().authorityEvidence());
            for(int i=0;i<found.size();i++)equal(b,found.get(i),expected.get(i),denied);
            Label interactor=b.label("storage-shared-interactor-hb"),ready=b.label("storage-shared-scope-admitted");b.branchZero(eq(b,c.source().actor(),c.recipient().actor()),interactor);
            equal(b,c.source().generation(),c.recipient().generation(),denied);for(Reg absent:List.of(pending.sourceClock(),pending.recipientClock(),pending.handoffEvent()))constant(b,absent,0,unknown);b.jump(ready);
            b.mark(interactor);equal(b,pending.handoffEvent(),grant.owner().handoffEvent(),denied);equal(b,pending.sourceClock(),grant.owner().sourceClock(),denied);equal(b,pending.recipientClock(),grant.owner().recipientClock(),denied);
            nonzero(b,pending.handoffEvent(),denied);clockHasActor(b,directory,pending.sourceClock(),c.source(),denied,unknown);clockHasActor(b,directory,pending.recipientClock(),c.recipient(),denied,unknown);
            clockBefore(b,directory,pending.sourceClock(),pending.recipientClock(),denied,unknown);b.mark(ready);
            expectedField(b,lookup(b,table(b,directory,"IdentityRecord",unknown),pending.boundaryIdentity(),unknown),"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT"),unknown);
        }
    }
    private static SharedLeaf stageShared(R8WordBuilder b,Context c,Runtime source,Leaf leaf,Grant grant,StorageAdmission admitted,Label capacity,Label unavailable,Label denied,Label invalid){
        ValueShape original=copyValue(b,leaf.value());boolean control="SHARED_SYNC".equals(leaf.value().type().field("ownership"));
        Reg active=and(b,leaf.active(),not(b,eq(b,leaf.descriptor(),b.literal(0))));Label inactive=b.label("storage-custody-shared-inactive");
        Reg predicted=b.fresh();b.literal(predicted,0);b.branchZero(active,inactive);
        if(control&&!(c.access().write()&&leaf.value().type().linear()))b.jump(denied);
        SharedLeafGrant actual=c.binding().authority().storageSharedLeaf(b,c,grant,leaf,unavailable,denied,invalid);verifyReceipt(b,c,grant,actual.binding(),invalid);
        verifyLeafStorage(b,c,leaf,actual.storage(),original.single(),unavailable,invalid);nonzero(b,actual.evidence(),unavailable);equal(b,actual.pending().sourceDescriptor(),original.single(),invalid);
        Reg sourceCell=c.access().read()?leaf.cell():b.literal(0);
        R8NativeArenaAllocator.stageSharedRegisteredLocked(b,source,c.directory(),c.sourceEnvironment(),original,actual.pending(),admitted,sourceCell,denied,denied,invalid);
        if(control){
            b.move(predicted,R8NativeArenaAllocator.reservedSharedControlDescriptor(b,actual.identities(),capacity,invalid));}
        else{
            b.move(predicted,R8NativeArenaAllocator.reservedSharedViewDescriptor(b,actual.identities(),capacity,invalid));}
        b.move(leaf.value().single(),predicted);b.move(leaf.descriptor(),predicted);if(original.type().linear())b.move(leaf.owner(),c.recipient().scope());b.mark(inactive);
        return new SharedLeaf(leaf,original,active,actual,predicted,sourceCell,control);
    }
    private static Prepared prepare(R8WordBuilder b,Context c,List<Leaf> leaves,Label capacity,Label unavailable,Label denied,Label invalid){
        Label same=b.label("storage-custody-no-rebind");b.branchZero(c.crossScope(),same);
        List<R8NativeOwnerForest.Root> roots=new ArrayList<>();List<Leaf> owners=new ArrayList<>(),qualified=new ArrayList<>(),raw=new ArrayList<>(),ordinaryViews=new ArrayList<>();
        for(Leaf leaf:leaves){
            if(ownerLeaf(leaf)){
                Reg original=b.fresh();b.move(original,leaf.descriptor());Reg active=and(b,leaf.active(),not(b,eq(b,original,b.literal(0))));Label skip=b.label("storage-custody-inactive-owner");
                Reg cell=c.access().read()?b.fresh():null;if(cell!=null)b.literal(cell,0);b.branchZero(active,skip);
                if(leaf.value().type().kind()==TypeKind.REFERENCE){
                    Reference ref=reference(b,c.directory(),leaf.descriptor(),c.sourceEnvironment().index(b,leaf.value().type()),denied,invalid);
                    // Registered module/TLS custody may outlive the creating stack frame.
                    expectedField(b,ref.allocation(),"AllocationHeader","kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP"),denied);
                }
                if(cell!=null)b.move(cell,field(b,leaf.cell(),"TypedCellRecord","cell_id"));b.mark(skip);
                boolean dynamic=leaf.value().type().kind()==TypeKind.DYNAMIC_ARRAY;
                roots.add(new R8NativeOwnerForest.Root(original,c.sourceEnvironment().index(b,leaf.value().type()),active,cell,dynamic?leaf.value().word(8,64):null,dynamic?leaf.value().word(16,64):null,dynamic?c.sourceEnvironment().index(b,c.sourceEnvironment().graph().type(leaf.value().type().elementTypeId())):null));owners.add(leaf);
            }else if(qualifiedShared(leaf.value().type())){
                if(c.atomicGate()==null)constant(b,leaf.active(),0,unavailable);else qualified.add(leaf);
            }else if(leaf.value().type().kind()==TypeKind.RAW_PTR)raw.add(leaf);
            else if(leaf.value().type().kind()==TypeKind.REFERENCE){
                if("ORDINARY".equals(leaf.value().type().field("access_mode")))ordinaryViews.add(leaf);else constant(b,leaf.active(),0,unavailable);
            }
        }
        Grant grant=c.binding().authority().storageCustody(b,c,roots,capacity,unavailable,denied,invalid);admission(b,c,grant,unavailable,denied,invalid);
        for(Leaf leaf:raw){Label inactive=b.label("raw-storage-custody-inactive");b.branchZero(leaf.active(),inactive);
            var actual=c.binding().authority().storageRawLeaf(b,c,grant,leaf,unavailable,denied,invalid);R8NativeRawStorageCustody.verify(b,c,grant,leaf,actual,unavailable,denied,invalid);b.mark(inactive);}
        Runtime runtime=c.binding().runtime(),source=new Runtime(runtime.context(),runtime.arenaDirectory(),c.source().actor(),c.source().scope());
        StorageAdmission admitted=new StorageAdmission(c,grant);List<SharedLeaf> shared=new ArrayList<>();List<R8NativeOrdinaryStorageView.Prepared> ordinary=new ArrayList<>();
        for(Leaf leaf:qualified)shared.add(stageShared(b,c,source,leaf,grant,admitted,capacity,unavailable,denied,invalid));
        List<R8NativeOrdinaryStorageView.Candidate> candidates=new ArrayList<>();
        for(Leaf leaf:ordinaryViews)if("NONOWNING".equals(leaf.value().type().field("ownership")))candidates.add(R8NativeOrdinaryStorageView.admit(b,c,grant,leaf,unavailable,denied,invalid));
        for(Leaf leaf:ordinaryViews)if(!"NONOWNING".equals(leaf.value().type().field("ownership")))candidates.add(R8NativeOrdinaryStorageView.admit(b,c,grant,leaf,unavailable,denied,invalid));
        List<R8NativeScopedForestShares.ActiveRange> excluded=new ArrayList<>();var forestRange=new R8NativeScopedForestShares.ActiveRange(b.literal(1),grant.identities());
        for(SharedLeaf leaf:shared){var range=new R8NativeScopedForestShares.ActiveRange(leaf.active(),leaf.grant().identities());
            R8NativeScopedForestShares.disjoint(b,range,forestRange,invalid);for(var earlier:excluded)R8NativeScopedForestShares.disjoint(b,range,earlier,invalid);excluded.add(range);}
        List<R8NativeScopedForestShares.ActiveRange> separate=List.copyOf(excluded);
        for(var leaf:candidates){var range=new R8NativeScopedForestShares.ActiveRange(leaf.active(),leaf.grant().identities());
            R8NativeScopedForestShares.disjoint(b,range,forestRange,invalid);for(var earlier:excluded)R8NativeScopedForestShares.disjoint(b,range,earlier,invalid);excluded.add(range);}
        OwnerGrant owner=nestedScope(c,grant);var nested=nested(c,grant);
        R8NativeScopedForestShares.Pending scoped=!roots.isEmpty()&&!candidates.isEmpty()?
                R8NativeScopedForestShares.stageRegisteredLocked(b,c.sourceEnvironment(),source,c.directory(),roots,owner,grant.identities(),c.atomicGate(),nested,admitted,excluded,capacity,denied,unavailable,invalid):
                R8NativeScopedForestShares.stageLocked(b,c.sourceEnvironment(),source,c.directory(),roots,owner,grant.identities(),c.atomicGate(),nested,admitted,excluded,capacity,denied,unavailable,invalid);
        R8NativeArenaAllocator.OrdinaryGroupProof ordinaryGroup=null;
        if(R8NativeNestedBorrowGroup.combined(scoped.ordinaryGroup())){
            List<R8NativeNestedBorrowGroup.FixedSource> selections=new ArrayList<>();for(int i=0;i<candidates.size();i++)selections.add(R8NativeOrdinaryStorageView.mixedSelection(b,c,grant,candidates.get(i),i,denied,invalid));
            R8NativeScopedForestShares.completeRegisteredGroups(b,scoped,selections,separate,capacity,denied,unavailable,invalid);
            for(int i=0;i<candidates.size();i++)ordinary.add(R8NativeOrdinaryStorageView.stageMixed(b,c,source,candidates.get(i),selections.get(i),capacity,denied,invalid));
        }else{
            ordinaryGroup=R8NativeArenaAllocator.stageOrdinaryGroupLocked(b,source,c.directory(),c.sourceEnvironment(),candidates.stream().map(R8NativeOrdinaryStorageView.Candidate::member).toList(),capacity,denied,invalid);
            for(var candidate:candidates)ordinary.add(R8NativeOrdinaryStorageView.stage(b,c,source,candidate,ordinaryGroup,capacity,denied,invalid));
        }
        List<Reg> expected=scoped.replacements();
        for(int i=0;i<owners.size();i++){Leaf leaf=owners.get(i);Label inactive=b.label("storage-custody-inactive-replacement");b.branchZero(roots.get(i).active(),inactive);
            b.move(leaf.value().word(0,64),expected.get(i));b.move(leaf.descriptor(),expected.get(i));b.move(leaf.owner(),c.recipient().scope());b.mark(inactive);}
        b.mark(same);return new Prepared(c,grant,source,roots,scoped,shared,ordinary,ordinaryGroup,expected);
    }
    static Prepared prepareAggregate(R8WordBuilder b,Context context,R8NativeAggregateMemory.Values values,Label capacity,Label unavailable,Label denied,Label invalid){
        Prepared result=prepare(b,context,R8NativeAggregateMemory.custodyLeaves(values),capacity,unavailable,denied,invalid);
        R8NativeAggregateMemory.rebindAggregateOwners(b,values,context.crossScope(),context.recipient().scope());return result;
    }
    static LeafStore prepareLeafStore(R8WordBuilder b,Context context,ValueShape input,R8NativeManagedLowering.MutationBinding mutation,Label capacity,Label unavailable,Label denied,Label invalid){
        Environment env=context.sourceEnvironment();ValueShape value=copyValue(b,input);
        var original=R8NativeManagedLowering.preflightProtectedStore(b,env,value,mutation,denied,invalid);Reg descriptor=b.fresh(),owner=b.fresh();b.move(descriptor,original.id());b.move(owner,original.ownerScope());
        Prepared custody=prepare(b,context,List.of(new Leaf(value,b.literal(1),mutation.access().cell(),descriptor,owner,0,List.of())),capacity,unavailable,denied,invalid);
        var transaction=R8NativeManagedLowering.prepareProtectedStoreValidated(b,env,value,mutation,new R8NativeManagedLowering.ProtectedValue(descriptor,owner),denied,invalid);
        return new LeafStore(custody,transaction);
    }
    static LeafLoad prepareLeafLoad(R8WordBuilder b,Context context,ValueShape result,R8NativeManagedLowering.MutationBinding mutation,Label capacity,Label unavailable,Label denied,Label invalid){
        var transaction=R8NativeManagedLowering.prepareProtectedLoad(b,context.sourceEnvironment(),result,mutation,context.access().write(),denied,invalid);
        return new LeafLoad(prepareObservedLeafLoad(b,context,result,mutation,capacity,unavailable,denied,invalid),transaction);
    }
    /** The caller has already observed and preflighted the exact original protected leaf. */
    static Prepared prepareObservedLeafLoad(R8WordBuilder b,Context context,ValueShape result,R8NativeManagedLowering.MutationBinding mutation,Label capacity,Label unavailable,Label denied,Label invalid){
        Reg descriptor=b.fresh(),owner=b.fresh();b.move(descriptor,result.word(0,64));b.move(owner,field(b,mutation.access().cell(),"TypedCellRecord","owner_scope"));
        return prepare(b,context,List.of(new Leaf(result,b.literal(1),mutation.access().cell(),descriptor,owner,0,List.of())),capacity,unavailable,denied,invalid);
    }
    static Reg start(R8WordBuilder b,Prepared prepared,Reg outerStart,Label unknown){
        if(prepared==null)return b.literal(0);Context c=prepared.context();Label done=b.label("storage-custody-start-ready");Reg evidence=b.fresh();b.literal(evidence,0);b.branchZero(c.crossScope(),done);
        Start start=c.binding().authority().storageCustodyStarted(b,c,prepared.grant(),outerStart,unknown);verifyAdmission(b,c.current(),c.binding().sourceSite(),start.admission(),unknown,unknown);
        verifyReceipt(b,c,prepared.grant(),start.binding(),unknown);equal(b,start.outerStart(),outerStart,unknown);nonzero(b,start.boundaryObservation(),unknown);
        b.move(evidence,start.boundaryObservation());b.mark(done);return evidence;
    }
    static void commit(R8WordBuilder b,Prepared prepared,Reg boundaryObservation,Label unknown){
        if(prepared==null)return;Context c=prepared.context();Label done=b.label("storage-custody-complete");b.branchZero(c.crossScope(),done);nonzero(b,boundaryObservation,unknown);
        var group=prepared.scoped().ordinaryGroup();boolean mixed=R8NativeNestedBorrowGroup.combined(group);
        Label hold=b.label("storage-mixed-group-unresolved");Label failed=mixed?hold:unknown;R8NativeScopedForestShares.GroupPublication grouped=null;
        if(mixed){
            grouped=R8NativeScopedForestShares.publishGroupsLocked(b,prepared.scoped(),boundaryObservation,prepared.ordinary().stream().map(R8NativeOrdinaryStorageView.Prepared::member).toList(),false,failed);
            for(var view:prepared.ordinary())R8NativeOrdinaryStorageView.publishMixedIndependent(b,c,prepared.source(),view,failed);
        }else{
            for(var view:prepared.ordinary())R8NativeOrdinaryStorageView.publish(b,c,prepared.source(),view,prepared.ordinaryGroup(),failed);
            R8NativeArenaAllocator.retireOrdinaryGroupedDependentsLocked(b,prepared.source(),c.directory(),c.sourceEnvironment(),prepared.ordinaryGroup(),failed);
        }
        StorageAdmission admitted=new StorageAdmission(c,prepared.grant());
        for(SharedLeaf leaf:prepared.shared()){
            Label inactive=b.label("storage-custody-publish-inactive-view");b.branchZero(leaf.active(),inactive);
            var actual=R8NativeArenaAllocator.sharedRegisteredLocked(b,prepared.source(),c.directory(),c.sourceEnvironment(),leaf.original(),leaf.grant().pending(),admitted,leaf.sourceCell(),leaf.grant().identities(),failed,failed,failed,failed);
            equal(b,actual.descriptorId(),leaf.predicted(),failed);b.mark(inactive);
        }
        OwnerGrant exact=mixed?R8NativeScopedForestShares.publishRemainingLocked(b,prepared.scoped(),grouped,boundaryObservation,failed):R8NativeScopedForestShares.publishLocked(b,prepared.scoped(),boundaryObservation,failed);
        publishForest(b,prepared,exact,failed);
        if(mixed){R8NativeNestedBorrowGroup.verifyPublishedPopulation(b,c.directory(),group,boundaryObservation,failed);b.jump(done);b.mark(hold);R8NativeNestedBorrowGroup.hold(b,c.directory(),group,unknown);b.jump(unknown);}
        else b.jump(done);
        b.mark(done);
    }
    private static void publishForest(R8WordBuilder b,Prepared prepared,OwnerGrant grant,Label unknown){
        var exact=R8NativeOwnerForest.stageLocked(b,prepared.context().sourceEnvironment(),prepared.source(),prepared.context().directory(),prepared.roots(),grant,prepared.grant().identities(),unknown,unknown,unknown,unknown,unknown);
        for(int i=0;i<prepared.expected().size();i++)equal(b,exact.replacements().get(i),prepared.expected().get(i),unknown);
        R8NativeOwnerForest.commitLocked(b,exact);
    }
}
