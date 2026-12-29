package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.Environment;
import java.util.List;
import static aic.R8NativeGuardLowering.*;

/** Compose metadata publishers of an admitted scoped owner forest with the actual fixed leaf prefix. */
final class R8NativeScopedMetadataPrefix {
    private R8NativeScopedMetadataPrefix(){}

    static R8NativeActorMetadataPrefix.State begin(R8WordBuilder b,Runtime runtime,Reg directory,
                                                   R8NativeActorMetadataPrefix.Material material,
                                                   R8NativeScopedForestShares.Pending forest,R8NativeActorMetadataPrefix.Snapshot prior,
                                                   Label grow,Label unknown){
        if(forest!=null&&material!=null){
            var reservation=forest.grant().forest();
            for(var other:List.of(reservation.owners(),reservation.aliases(),reservation.rewrites(),reservation.permissions()))
                R8NativeActorMetadataPrefix.excludeScratch(b,material,other,unknown);
            if(forest.material()!=null)R8NativeActorMetadataPrefix.excludeScratch(b,material,forest.material().receipts(),unknown);
            if(reservation.rawMaterial()!=null)R8NativeActorMetadataPrefix.excludeScratch(b,material,reservation.rawMaterial().receipts(),unknown);
            if(reservation.linearMaterial()!=null){
                R8NativeActorMetadataPrefix.excludeScratch(b,material,reservation.linearMaterial().receipts(),unknown);
                var group=reservation.linearMaterial().group();
                if(group!=null){
                    R8NativeActorMetadataPrefix.excludeScratch(b,material,group.rows(),unknown);
                    R8NativeActorMetadataPrefix.excludeScratch(b,material,group.freeScratch(),unknown);
                }
            }
        }
        return R8NativeActorMetadataPrefix.begin(b,runtime,directory,material,prior,grow,unknown);
    }

    static void groups(R8WordBuilder b,Environment env,Runtime runtime,Reg directory,R8NativeActorMetadataPrefix.State state,
                       R8NativeScopedForestShares.Pending forest,Label grow,Label unknown){
        if(forest==null)return;
        for(boolean controls:List.of(false,true))R8NativeNestedBorrowGroup.previewMembers(b,env,directory,forest.ordinaryGroup(),controls,
                member->R8NativeActorMetadataPrefix.preview(b,state,runtime,directory,member.value().type(),member.value().single(),
                        env.index(b,member.value().type()),member.actor(),member.scope(),member.lease(),member.identities(),grow,unknown),unknown);
    }

    static void fixedGroups(R8WordBuilder b,Environment env,Runtime runtime,Reg directory,R8NativeActorMetadataPrefix.State state,
                            List<R8NativeFixedBorrowGroup.Path> fixed,Label grow,Label unknown){
        for(boolean controls:List.of(false,true))for(var path:fixed)if(R8NativeFixedBorrowGroup.control(path.type())==controls){
            Label skip=b.label("scoped-prefix-fixed-group-inactive");b.branchZero(path.receipt().group(),skip);
            var member=path.member();
            R8NativeActorMetadataPrefix.preview(b,state,runtime,directory,path.type(),path.source(),env.index(b,path.type()),
                    member.actor(),member.scope(),member.lease(),member.identities(),grow,unknown);b.mark(skip);
        }
    }

    static final class Nested implements R8NativeScopedForestShares.ReceiptReobserve {
        private final R8WordBuilder b;
        private final R8NativeScopedForestShares.Pending forest;
        private final R8NativeActorMetadataPrefix.State state;
        private final R8NativeSharedBoundary.FrameBatch topShared;
        private final R8NativeDynamicLoan.Held dynamic;
        private final Reg copyCursor,linearCursor,priorCell;
        private final Label grow,unknown;
        private R8NativeActorMetadataPrefix.Snapshot verified;
        Nested(R8WordBuilder b,R8NativeScopedForestShares.Pending forest,R8NativeActorMetadataPrefix.State state,Label grow,Label unknown){
            this(b,forest,state,null,null,grow,unknown);
        }
        Nested(R8WordBuilder b,R8NativeScopedForestShares.Pending forest,R8NativeActorMetadataPrefix.State state,R8NativeSharedBoundary.FrameBatch topShared,Label grow,Label unknown){
            this(b,forest,state,topShared,null,grow,unknown);
        }
        Nested(R8WordBuilder b,R8NativeScopedForestShares.Pending forest,R8NativeActorMetadataPrefix.State state,R8NativeSharedBoundary.FrameBatch topShared,R8NativeDynamicLoan.Held dynamic,Label grow,Label unknown){
            this.b=b;this.forest=forest;this.state=state;this.topShared=topShared;this.dynamic=dynamic;this.grow=grow;this.unknown=unknown;
            this.copyCursor=b.literal(0);this.linearCursor=b.literal(0);this.priorCell=b.literal(0);
        }
        @Override public void visit(R8NativeOwnerForest.ExternalCell cell){
            var source=forest.source();var env=forest.env();var actor=forest.grant().recipientActor();var scope=forest.grant().recipientScope();var directory=forest.directory();
            Label linear=b.label("scoped-prefix-nested-linear"),ordinary=b.label("scoped-prefix-nested-ordinary"),done=b.label("scoped-prefix-nested-done");
            Reg grouped=R8NativeNestedBorrowGroup.retainedCell(b,forest.ordinaryGroup(),cell.cellId(),unknown);
            if(dynamic!=null)for(var loan:dynamic.leaves()){
                Label inactive=b.label("private-frame-nested-dynamic-independent");b.branchZero(loan.receipt().active(),inactive);
                var view=loan.candidate().view();Reg same=and(b,eq(b,view.allocationId(),cell.allocationId()),eq(b,view.generation(),cell.generation()));
                constant(b,and(b,same,not(b,eq(b,grouped,b.literal(0)))),0,grow);b.mark(inactive);
            }
            b.branchZero(eq(b,grouped,b.literal(0)),done);
            b.branchZero(eq(b,cell.role(),b.literal(R8NativeOwnerForest.COPY_VIEW)),linear);
            R8NativeActorOwnerTransport.typedCell(b,env,cell,(type,value)->{
                if(forest.material()==null){b.jump(unknown);return;}
                if(topShared!=null)R8NativeSharedBoundary.distinctStoredSharedSource(b,topShared,cell.sourceDescriptor(),b.literal(0),grow);
                require(b,ult(b,copyCursor,forest.cells()),unknown);
                IdentityRange range=R8NativeActorOwnerTransport.previewRange(b,forest.material().receipts(),copyCursor,cell,unknown);
                require(b,ult(b,priorCell,cell.cellId()),unknown);b.move(priorCell,cell.cellId());
                R8NativeActorMetadataPrefix.preview(b,state,source,directory,type,value.single(),cell.typeIndex(),actor,scope,cell.sourceLease(),range,grow,unknown);
                b.move(copyCursor,checkedAdd(b,copyCursor,b.literal(1),unknown));
            },ordinary);b.jump(done);b.mark(ordinary);b.jump(done);
            b.mark(linear);R8NativeNestedLinearViews.typedCell(b,env,cell,(type,value)->{
                var material=forest.grant().forest().linearMaterial();if(material==null){b.jump(unknown);return;}
                if(topShared!=null&&!"ORDINARY".equals(type.field("access_mode")))R8NativeSharedBoundary.distinctStoredSharedSource(b,topShared,cell.sourceDescriptor(),b.literal(1),grow);
                require(b,ult(b,linearCursor,forest.linearCells()),unknown);var actual=R8NativeNestedLinearViews.previewRange(b,material,linearCursor,cell,unknown);
                require(b,ult(b,priorCell,cell.cellId()),unknown);b.move(priorCell,cell.cellId());
                R8NativeActorMetadataPrefix.preview(b,state,source,directory,type,value.single(),cell.typeIndex(),actor,scope,actual.recipientLease(),actual.identities(),grow,unknown);
                b.move(linearCursor,checkedAdd(b,linearCursor,b.literal(1),unknown));
            },unknown);b.mark(done);
        }
        @Override public void finish(){
            equal(b,copyCursor,forest.cells(),unknown);equal(b,linearCursor,forest.linearCells(),unknown);
            verified=R8NativeActorMetadataPrefix.finish(b,state,unknown);
        }
        R8NativeActorMetadataPrefix.Snapshot verified(){return verified;}
    }

    /** Pre-start and actual boundary use the same independently rediscovered owner population and receipt order. */
    static R8NativeActorMetadataPrefix.Snapshot finishBeforeStart(R8WordBuilder b,R8NativeActorMetadataPrefix.State state,
                                                                  R8NativeScopedForestShares.Pending forest,Label grow,Label unknown){
        return finishBeforeStart(b,state,forest,null,grow,unknown);
    }
    static R8NativeActorMetadataPrefix.Snapshot finishBeforeStart(R8WordBuilder b,R8NativeActorMetadataPrefix.State state,
                                                                  R8NativeScopedForestShares.Pending forest,R8NativeSharedBoundary.FrameBatch topShared,Label grow,Label unknown){
        if(forest==null)return R8NativeActorMetadataPrefix.finish(b,state,unknown);
        return finishBeforeStart(b,state,forest,topShared,null,grow,unknown);
    }
    static R8NativeActorMetadataPrefix.Snapshot finishBeforeStart(R8WordBuilder b,R8NativeActorMetadataPrefix.State state,
                                                                  R8NativeScopedForestShares.Pending forest,R8NativeSharedBoundary.FrameBatch topShared,R8NativeDynamicLoan.Held dynamic,Label grow,Label unknown){
        if(forest==null)return R8NativeActorMetadataPrefix.finish(b,state,unknown);
        Nested nested=new Nested(b,forest,state,topShared,dynamic,grow,unknown);
        var actual=R8NativeOwnerForest.visitExternalPlanLocked(b,forest.env(),forest.source(),forest.directory(),forest.roots(),forest.grant(),
                forest.identities(),forest.topInputs(),forest.topAuthority(),nested::visit,grow,unknown,unknown,unknown,unknown);
        equal(b,actual.owners(),forest.owners(),unknown);equal(b,actual.successors(),forest.successors(),unknown);
        R8NativeOwnerForest.compareTopAliases(b,forest.topAliases(),actual.topAliases(),unknown);
        nested.finish();return nested.verified();
    }
    static void capacity(R8WordBuilder b,Reg directory,R8NativeScopedForestShares.Pending forest,R8NativeActorMetadataPrefix.Snapshot prefix,
                         Reg fixedDescriptors,Reg newLeases,Label grow,Label unknown){
        Reg descriptors=fixedDescriptors;
        if(forest!=null){
            Reg groups=forest.ordinaryGroup()==null?b.literal(0):forest.ordinaryGroup().storedCount();
            descriptors=checkedAdd(b,descriptors,checkedAdd(b,forest.successors(),checkedAdd(b,groups,checkedAdd(b,forest.cells(),forest.linearCells(),unknown),unknown),unknown),unknown);
        }
        var headers=table(b,directory,"DescriptorHeader",unknown);atMost(b,checkedAdd(b,headers.used(),descriptors,unknown),headers.capacity(),grow);
        var leases=table(b,directory,"LeaseRecord",unknown);atMost(b,checkedAdd(b,leases.used(),newLeases,unknown),leases.capacity(),grow);
        if(prefix!=null){
            var slices=table(b,directory,"SliceDescriptor",unknown);atMost(b,checkedAdd(b,slices.used(),prefix.slices(),unknown),slices.capacity(),grow);
            var logical=table(b,directory,"LogicalViewRecord",unknown);atMost(b,checkedAdd(b,logical.used(),prefix.logicalViews(),unknown),logical.capacity(),grow);
        }
    }
}
