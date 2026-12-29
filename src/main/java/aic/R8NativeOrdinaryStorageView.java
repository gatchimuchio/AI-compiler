package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.ValueShape;
import java.util.List;
import static aic.R8NativeGuardLowering.*;

/** Exact ordinary nonowner/borrow storage successor under a registered storage custody admission. */
final class R8NativeOrdinaryStorageView {
    record Grant(R8NativeOrdinaryDispatch.StorageGrant storage,R8NativeStorageCustody.ReceiptBinding binding,
                 Reg descriptor,Reg allocation,Reg generation,Reg referenceLifetime,Reg sourceLease,Reg sourceActor,Reg sourceGeneration,Reg sourceScope,Reg sourceLifetime,
                 Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,Reg recipientLease,
                 Reg scopeEvidence,Reg lifetimeEvidence,Reg leaseEvidence,IdentityRange identities){}
    record Prepared(Reg active,ValueShape original,Grant grant,Reg sourceCell,Reg predicted){}
    private R8NativeOrdinaryStorageView(){}
    static Prepared stage(R8WordBuilder b,R8NativeStorageCustody.Context context,R8NativeStorageCustody.Grant custody,Runtime runtime,R8NativeStorageCustody.Leaf leaf,
                          Label capacity,Label unavailable,Label denied,Label invalid){
        ValueShape original=R8NativeStorageCustody.copyValue(b,leaf.value());Reg active=and(b,leaf.active(),not(b,eq(b,original.single(),b.literal(0)))),predicted=b.fresh();b.literal(predicted,0);
        Label inactive=b.label("ordinary-storage-view-inactive");b.branchZero(active,inactive);
        Grant actual=context.binding().authority().storageViewLeaf(b,context,custody,leaf,unavailable,denied,invalid);
        R8NativeStorageCustody.verifyReceipt(b,context,custody,actual.binding(),invalid);R8NativeStorageCustody.verifyLeafStorage(b,context,leaf,actual.storage(),original.single(),unavailable,invalid);
        var env=context.sourceEnvironment();var type=original.type();Reference ref=reference(b,context.directory(),original.single(),env.index(b,type),denied,invalid);
        List<Reg> found=List.of(actual.descriptor(),actual.allocation(),actual.generation(),actual.referenceLifetime(),actual.sourceLease(),actual.sourceActor(),actual.sourceGeneration(),actual.sourceScope(),actual.sourceLifetime(),actual.recipientActor(),actual.recipientGeneration(),actual.recipientScope(),actual.recipientLifetime());
        List<Reg> expected=List.of(original.single(),ref.allocationId(),ref.generation(),ref.life(),ref.leaseId(),context.source().actor(),context.source().generation(),context.source().scope(),context.source().lifetime(),context.recipient().actor(),context.recipient().generation(),context.recipient().scope(),context.recipient().lifetime());
        for(int i=0;i<found.size();i++)equal(b,found.get(i),expected.get(i),invalid);
        nonzero(b,actual.scopeEvidence(),unavailable);nonzero(b,actual.lifetimeEvidence(),unavailable);nonzero(b,actual.leaseEvidence(),unavailable);
        if(type.linear()&&!context.access().write())b.jump(denied);
        Reg sourceCell=context.access().read()?leaf.cell():b.literal(0);
        b.move(predicted,R8NativeArenaAllocator.stageOrdinaryRegisteredLocked(b,runtime,context.directory(),env,original,actual.recipientActor(),actual.recipientScope(),actual.recipientLease(),sourceCell,actual.identities(),capacity,denied,invalid));
        b.move(leaf.value().single(),predicted);b.move(leaf.descriptor(),predicted);if(type.linear())b.move(leaf.owner(),context.recipient().scope());b.mark(inactive);
        return new Prepared(active,original,actual,sourceCell,predicted);
    }
    static void publish(R8WordBuilder b,R8NativeStorageCustody.Context context,Runtime runtime,Prepared prepared,Label unknown){
        Label inactive=b.label("ordinary-storage-view-publish-inactive");b.branchZero(prepared.active(),inactive);Grant grant=prepared.grant();
        Reg actual=R8NativeArenaAllocator.publishOrdinaryRegisteredLocked(b,runtime,context.directory(),context.sourceEnvironment(),prepared.original(),grant.recipientActor(),grant.recipientScope(),grant.recipientLease(),prepared.sourceCell(),grant.identities(),unknown);
        equal(b,actual,prepared.predicted(),unknown);b.mark(inactive);
    }
}
