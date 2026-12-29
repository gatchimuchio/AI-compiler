package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeArenaAllocator.OrdinaryGroupClaim;
import aic.R8NativeArenaAllocator.OrdinaryGroupMember;
import aic.R8NativeArenaAllocator.OrdinaryGroupProof;
import aic.R8NativeManagedLowering.ValueShape;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Exact ordinary nonowner/borrow storage successor under a registered storage custody admission. */
final class R8NativeOrdinaryStorageView {
    /** Actual selected captured call loan policy, bound to the same memory reservation and destination. */
    record LoanEscape(R8NativeStorageCustody.ReceiptBinding binding,Reg entryTicket,Reg frameReceipt,Reg captureEvidence,Reg parameterOrdinal,Reg pieceOrdinal,
                      Reg originalReceipt,Reg sourceLease,Reg selectedLease,Reg sourceType,Reg sourceScope,Reg sourceScopeLifetime,Reg referenceLifetime,
                      Reg recipientScope,Reg recipientLifetime,Reg destinationProfile,Reg destinationEvidence,Reg nestedReadRootLease,Reg nestedReadGroup){
        LoanEscape(R8NativeStorageCustody.ReceiptBinding binding,Reg entryTicket,Reg frameReceipt,Reg captureEvidence,Reg parameterOrdinal,Reg pieceOrdinal,
                   Reg originalReceipt,Reg sourceLease,Reg selectedLease,Reg sourceType,Reg sourceScope,Reg sourceScopeLifetime,Reg referenceLifetime,
                   Reg recipientScope,Reg recipientLifetime,Reg destinationProfile,Reg destinationEvidence){
            this(binding,entryTicket,frameReceipt,captureEvidence,parameterOrdinal,pieceOrdinal,originalReceipt,sourceLease,selectedLease,sourceType,sourceScope,sourceScopeLifetime,referenceLifetime,recipientScope,recipientLifetime,destinationProfile,destinationEvidence,null,null);
        }
    }
    record Grant(R8NativeOrdinaryDispatch.StorageGrant storage,R8NativeStorageCustody.ReceiptBinding binding,
                 Reg descriptor,Reg allocation,Reg generation,Reg referenceLifetime,Reg sourceLease,Reg sourceActor,Reg sourceGeneration,Reg sourceScope,Reg sourceLifetime,
                 Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,Reg recipientLease,
                 Reg scopeEvidence,Reg lifetimeEvidence,Reg leaseEvidence,IdentityRange identities,LoanEscape loanEscape,OrdinaryGroupClaim group){
        Grant(R8NativeOrdinaryDispatch.StorageGrant storage,R8NativeStorageCustody.ReceiptBinding binding,
              Reg descriptor,Reg allocation,Reg generation,Reg referenceLifetime,Reg sourceLease,Reg sourceActor,Reg sourceGeneration,Reg sourceScope,Reg sourceLifetime,
              Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,Reg recipientLease,
              Reg scopeEvidence,Reg lifetimeEvidence,Reg leaseEvidence,IdentityRange identities,LoanEscape loanEscape){
            this(storage,binding,descriptor,allocation,generation,referenceLifetime,sourceLease,sourceActor,sourceGeneration,sourceScope,sourceLifetime,recipientActor,
                    recipientGeneration,recipientScope,recipientLifetime,recipientLease,scopeEvidence,lifetimeEvidence,leaseEvidence,identities,loanEscape,null);
        }
        Grant(R8NativeOrdinaryDispatch.StorageGrant storage,R8NativeStorageCustody.ReceiptBinding binding,
              Reg descriptor,Reg allocation,Reg generation,Reg referenceLifetime,Reg sourceLease,Reg sourceActor,Reg sourceGeneration,Reg sourceScope,Reg sourceLifetime,
              Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,Reg recipientLease,
              Reg scopeEvidence,Reg lifetimeEvidence,Reg leaseEvidence,IdentityRange identities){
            this(storage,binding,descriptor,allocation,generation,referenceLifetime,sourceLease,sourceActor,sourceGeneration,sourceScope,sourceLifetime,recipientActor,
                    recipientGeneration,recipientScope,recipientLifetime,recipientLease,scopeEvidence,lifetimeEvidence,leaseEvidence,identities,null,null);
        }
    }
    record Candidate(R8NativeStorageCustody.Leaf leaf,Reg active,ValueShape original,Grant grant,Reg sourceCell,OrdinaryGroupMember member){}
    record Prepared(Reg active,ValueShape original,Grant grant,Reg sourceCell,Reg predicted,OrdinaryGroupMember member,R8NativeFixedBorrowGroup.Path mixed){
        Prepared(Reg active,ValueShape original,Grant grant,Reg sourceCell,Reg predicted,OrdinaryGroupMember member){this(active,original,grant,sourceCell,predicted,member,null);}
    }
    private R8NativeOrdinaryStorageView(){}
    private static void verifyLoanEscape(R8WordBuilder b,R8NativeStorageCustody.Context context,R8NativeStorageCustody.Grant custody,Grant actual,
                                         Reference reference,Label unavailable,Label denied,Label invalid){
        if(context.access().read())return;
        var env=context.binding().managed();Reg directory=context.directory();Reg found=b.fresh();b.literal(found,0);
        Label done=b.label("ordinary-storage-loan-policy-done"),noSelected=b.label("ordinary-storage-no-call-loan");
        b.branchZero(refScopeIsFrame(b,context),noSelected);b.branchZero(reference.leaseId(),noSelected);
        var readFrame=env.dynamicReadFrame();R8NativeDynamicReadLoans.Origin origin=null;
        if(readFrame!=null){
            var registry=readFrame.actual()==null?Objects.requireNonNull(context.binding().authority().retainedDynamicReadRegistryLocked(b,context.binding().runtime(),readFrame.retainedEntry(),unavailable,invalid)):readFrame.actual();
            origin=R8NativeDynamicReadLoans.originLocked(b,env,directory,registry,reference,invalid);
        }
        var bound=context.binding().frameLoans();R8NativeOrdinaryLoanEntry.EntryRows entered=null;
        if(bound==null)b.jump(unavailable);
        else if(bound.retainedEntry()==null)entered=bound.actual();
        else if(R8NativeOrdinaryLoanEntry.needsCapture(bound.retainedEntry())){
            var retained=Objects.requireNonNull(context.binding().authority().retainedOrdinaryFrameLocked(b,context.binding().runtime(),bound.retainedEntry(),unavailable,invalid));
            entered=R8NativeOrdinaryLoanEntry.verifyRetained(b,env,bound.retainedEntry(),retained,directory,invalid);
        }
        if(entered!=null){
            equal(b,entered.scope(),context.source().scope(),invalid);equal(b,entered.lifetime(),context.source().lifetime(),invalid);
            nonzero(b,entered.frameReceipt(),invalid);nonzero(b,entered.captureEvidence(),invalid);
            for(var saved:entered.loans())if(saved.passMode().equals("BORROW")){
                Label other=b.label("ordinary-storage-other-entry-loan");b.branchZero(saved.hasLease(),other);
                Reg direct=ancestor(b,directory,reference,saved.lease(),invalid),nested=b.literal(0);
                if(origin!=null)b.move(nested,and(b,origin.present(),and(b,eq(b,origin.sourceKind(),b.literal(1)),eq(b,origin.arrayLease(),saved.lease()))));
                b.branchZero(binary(b,"OR",direct,nested),other);constant(b,and(b,direct,nested),0,invalid);constant(b,found,0,invalid);b.literal(found,1);
                var destination=saved.allowedStorageDestination();var proof=actual.loanEscape();
                if(destination==null)b.jump(denied);
                else if(proof==null)b.jump(unavailable);
                else{
                    R8NativeStorageCustody.verifyReceipt(b,context,custody,proof.binding(),invalid);
                    List<Reg> supplied=List.of(proof.entryTicket(),proof.frameReceipt(),proof.captureEvidence(),proof.parameterOrdinal(),proof.pieceOrdinal(),proof.originalReceipt(),proof.sourceLease(),proof.selectedLease(),
                            proof.sourceType(),proof.sourceScope(),proof.sourceScopeLifetime(),proof.referenceLifetime(),proof.recipientScope(),proof.recipientLifetime());
                    List<Reg> expected=List.of(entered.ticket(),entered.frameReceipt(),entered.captureEvidence(),b.literal(saved.ordinal()),b.literal(saved.piece()),saved.originalReceipt(),saved.lease(),reference.leaseId(),
                            saved.typeIndex(),context.source().scope(),context.source().lifetime(),reference.life(),context.recipient().scope(),context.recipient().lifetime());
                    for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),denied);
                    Label directSource=b.label("ordinary-storage-direct-ordinary-source"),sourceReady=b.label("ordinary-storage-ordinary-source-proven");b.branchZero(nested,directSource);
                    if(origin==null||proof.nestedReadRootLease()==null||proof.nestedReadGroup()==null)b.jump(unavailable);
                    else{
                        List<Reg> captured=List.of(origin.ticket(),origin.frameReceipt(),origin.captureEvidence(),origin.parameter(),origin.piece(),origin.originalReceipt(),origin.rootLease(),origin.group());
                        List<Reg> required=List.of(entered.ticket(),entered.frameReceipt(),entered.captureEvidence(),b.literal(saved.ordinal()),b.literal(saved.piece()),saved.originalReceipt(),proof.nestedReadRootLease(),proof.nestedReadGroup());
                        for(int i=0;i<captured.size();i++)equal(b,captured.get(i),required.get(i),denied);nonzero(b,actual.recipientLease(),unavailable);constant(b,ancestorLease(b,directory,reference,actual.recipientLease(),origin.rootLease(),invalid),0,denied);
                    }
                    b.jump(sourceReady);b.mark(directSource);
                    equal(b,saved.allocation(),reference.allocationId(),denied);equal(b,saved.generation(),reference.generation(),denied);
                    if(proof.nestedReadRootLease()!=null)constant(b,proof.nestedReadRootLease(),0,denied);if(proof.nestedReadGroup()!=null)constant(b,proof.nestedReadGroup(),0,denied);b.mark(sourceReady);
                    R8NativeSharedTransport.exactProfile(b,directory,proof.destinationProfile(),destination,invalid);nonzero(b,proof.destinationEvidence(),unavailable);
                }
                b.mark(other);
            }
        }
        var dynamicBound=env.dynamicFrameLoans();R8NativeDynamicLoanEntry.EntryRows dynamicRows=null;
        if(dynamicBound==null)b.jump(unavailable);
        else if(dynamicBound.retainedEntry()==null)dynamicRows=dynamicBound.actual();
        else if(R8NativeDynamicLoanEntry.needsCapture(dynamicBound.retainedEntry())){
            var retained=Objects.requireNonNull(context.binding().authority().retainedDynamicFrameLocked(b,context.binding().runtime(),dynamicBound.retainedEntry(),unavailable,invalid));
            dynamicRows=R8NativeDynamicLoanEntry.verifyRetained(b,env,dynamicBound.retainedEntry(),retained,directory,invalid);
        }
        if(dynamicRows!=null){
            equal(b,dynamicRows.scope(),context.source().scope(),invalid);equal(b,dynamicRows.lifetime(),context.source().lifetime(),invalid);
            nonzero(b,dynamicRows.frameReceipt(),invalid);nonzero(b,dynamicRows.captureEvidence(),invalid);
            for(var saved:dynamicRows.loans()){
                Label other=b.label("ordinary-storage-other-dynamic-entry-loan");b.branchZero(saved.active(),other);
                Reg direct=ancestor(b,directory,reference,saved.lease(),invalid),nested=b.literal(0);
                if(origin!=null)b.move(nested,and(b,origin.present(),and(b,eq(b,origin.sourceKind(),b.literal(0)),eq(b,origin.arrayLease(),saved.lease()))));
                b.branchZero(binary(b,"OR",direct,nested),other);constant(b,and(b,direct,nested),0,invalid);constant(b,found,0,invalid);b.literal(found,1);
                var destination=saved.allowedDestination();var proof=actual.loanEscape();
                if(destination==null)b.jump(denied);
                else if(proof==null)b.jump(unavailable);
                else{
                    R8NativeStorageCustody.verifyReceipt(b,context,custody,proof.binding(),invalid);
                    List<Reg> supplied=List.of(proof.entryTicket(),proof.frameReceipt(),proof.captureEvidence(),proof.parameterOrdinal(),proof.pieceOrdinal(),proof.originalReceipt(),proof.sourceLease(),proof.selectedLease(),proof.sourceType(),proof.sourceScope(),proof.sourceScopeLifetime(),proof.referenceLifetime(),proof.recipientScope(),proof.recipientLifetime());
                    List<Reg> expected=List.of(dynamicRows.ticket(),dynamicRows.frameReceipt(),dynamicRows.captureEvidence(),b.literal(saved.ordinal()),b.literal(saved.piece()),saved.originalReceipt(),saved.lease(),reference.leaseId(),saved.typeIndex(),context.source().scope(),context.source().lifetime(),reference.life(),context.recipient().scope(),context.recipient().lifetime());
                    for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),denied);
                    R8NativeSharedTransport.exactProfile(b,directory,proof.destinationProfile(),destination,invalid);nonzero(b,proof.destinationEvidence(),unavailable);
                    Reg recipientLease=actual.recipientLease();nonzero(b,recipientLease,unavailable);
                    Label directSource=b.label("ordinary-storage-direct-array-element"),sourceReady=b.label("ordinary-storage-dynamic-source-proven");
                    b.branchZero(nested,directSource);
                    if(origin==null||proof.nestedReadRootLease()==null||proof.nestedReadGroup()==null)b.jump(unavailable);
                    else{
                        List<Reg> captured=List.of(origin.ticket(),origin.frameReceipt(),origin.captureEvidence(),origin.parameter(),origin.piece(),origin.originalReceipt(),origin.rootLease(),origin.group());
                        List<Reg> required=List.of(dynamicRows.ticket(),dynamicRows.frameReceipt(),dynamicRows.captureEvidence(),b.literal(saved.ordinal()),b.literal(saved.piece()),saved.originalReceipt(),proof.nestedReadRootLease(),proof.nestedReadGroup());
                        for(int i=0;i<captured.size();i++)equal(b,captured.get(i),required.get(i),denied);
                        constant(b,ancestorLease(b,directory,reference,recipientLease,origin.rootLease(),invalid),0,denied);
                    }
                    b.jump(sourceReady);b.mark(directSource);
                    equal(b,saved.allocation(),reference.allocationId(),denied);equal(b,saved.generation(),reference.generation(),denied);equal(b,saved.sourceLifetime(),reference.life(),denied);
                    if(proof.nestedReadRootLease()!=null)constant(b,proof.nestedReadRootLease(),0,denied);if(proof.nestedReadGroup()!=null)constant(b,proof.nestedReadGroup(),0,denied);
                    constant(b,ancestorLease(b,directory,reference,recipientLease,saved.lease(),invalid),0,denied);
                    b.mark(sourceReady);
                }b.mark(other);
            }
        }
        if(origin!=null){Label noOrigin=b.label("ordinary-storage-no-nested-origin");b.branchZero(origin.present(),noOrigin);constant(b,found,1,denied);b.mark(noOrigin);}
        b.branchZero(found,noSelected);b.jump(done);b.mark(noSelected);
        if(actual.loanEscape()!=null){constant(b,actual.loanEscape().originalReceipt(),0,denied);constant(b,actual.loanEscape().sourceLease(),0,denied);if(actual.loanEscape().nestedReadRootLease()!=null)constant(b,actual.loanEscape().nestedReadRootLease(),0,denied);if(actual.loanEscape().nestedReadGroup()!=null)constant(b,actual.loanEscape().nestedReadGroup(),0,denied);}b.mark(done);
    }
    private static Reg refScopeIsFrame(R8WordBuilder b,R8NativeStorageCustody.Context context){return eq(b,context.source().kind(),b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME")));}
    /** Exact ordinary ancestry; never classify a derived child as an unrelated local lease. */
    static Reg ancestor(R8WordBuilder b,Reg directory,Reference reference,Reg wanted,Label invalid){
        return ancestorLease(b,directory,reference,reference.leaseId(),wanted,invalid);
    }
    private static Reg ancestorLease(R8WordBuilder b,Reg directory,Reference reference,Reg first,Reg wanted,Label invalid){
        String l="LeaseRecord";Table leases=table(b,directory,l,invalid);Reg current=b.fresh(),visited=b.fresh(),found=b.fresh();
        b.move(current,first);b.literal(visited,0);b.literal(found,0);Label scan=b.label("ordinary-storage-ancestor"),match=b.label("ordinary-storage-entry-ancestor"),done=b.label("ordinary-storage-ancestry-proven");
        b.mark(scan);b.branchZero(current,done);require(b,ult(b,visited,leases.used()),invalid);Reg lease=lookup(b,leases,current,invalid);
        equal(b,field(b,lease,l,"allocation_id"),reference.allocationId(),invalid);equal(b,field(b,lease,l,"generation"),reference.generation(),invalid);
        expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),invalid);
        b.branchZero(not(b,eq(b,current,wanted)),match);b.move(current,field(b,lease,l,"parent_lease"));b.move(visited,add(b,visited,b.literal(1)));b.jump(scan);
        b.mark(match);b.literal(found,1);b.mark(done);return found;
    }
    static Candidate admit(R8WordBuilder b,R8NativeStorageCustody.Context context,R8NativeStorageCustody.Grant custody,R8NativeStorageCustody.Leaf leaf,
                           Label unavailable,Label denied,Label invalid){
        ValueShape original=R8NativeStorageCustody.copyValue(b,leaf.value());Reg active=and(b,leaf.active(),not(b,eq(b,original.single(),b.literal(0))));Reg sourceCell=context.access().read()?leaf.cell():b.literal(0);
        Label inactive=b.label("ordinary-storage-view-inactive");b.branchZero(active,inactive);
        Grant actual=context.binding().authority().storageViewLeaf(b,context,custody,leaf,unavailable,denied,invalid);
        R8NativeStorageCustody.verifyReceipt(b,context,custody,actual.binding(),invalid);R8NativeStorageCustody.verifyLeafStorage(b,context,leaf,actual.storage(),original.single(),unavailable,invalid);
        var env=context.sourceEnvironment();var type=original.type();Reference ref=reference(b,context.directory(),original.single(),env.index(b,type),denied,invalid);
        List<Reg> found=List.of(actual.descriptor(),actual.allocation(),actual.generation(),actual.referenceLifetime(),actual.sourceLease(),actual.sourceActor(),actual.sourceGeneration(),actual.sourceScope(),actual.sourceLifetime(),actual.recipientActor(),actual.recipientGeneration(),actual.recipientScope(),actual.recipientLifetime());
        List<Reg> expected=List.of(original.single(),ref.allocationId(),ref.generation(),ref.life(),ref.leaseId(),context.source().actor(),context.source().generation(),context.source().scope(),context.source().lifetime(),context.recipient().actor(),context.recipient().generation(),context.recipient().scope(),context.recipient().lifetime());
        for(int i=0;i<found.size();i++)equal(b,found.get(i),expected.get(i),invalid);
        nonzero(b,actual.scopeEvidence(),unavailable);nonzero(b,actual.lifetimeEvidence(),unavailable);nonzero(b,actual.leaseEvidence(),unavailable);
        verifyLoanEscape(b,context,custody,actual,ref,unavailable,denied,invalid);
        if(type.linear()&&!context.access().write())b.jump(denied);
        if(context.access().read()&&!context.access().write()&&actual.group()!=null)constant(b,actual.group().group(),0,denied);
        b.mark(inactive);return new Candidate(leaf,active,original,actual,sourceCell,new OrdinaryGroupMember(active,original,actual.recipientActor(),actual.recipientScope(),actual.recipientLease(),sourceCell,actual.identities(),actual.group()));
    }
    static R8NativeNestedBorrowGroup.FixedSource mixedSelection(R8WordBuilder b,R8NativeStorageCustody.Context context,R8NativeStorageCustody.Grant custody,Candidate candidate,int ordinal,Label denied,Label invalid){
        Grant actual=candidate.grant();OrdinaryGroupClaim claim=actual.group();var receipt=R8NativeFixedBorrowGroup.empty(b);Reg predicted=b.fresh(),target=b.fresh();b.literal(predicted,0);b.literal(target,0);
        Label inactive=b.label("registered-mixed-selection-independent");b.branchZero(candidate.active(),inactive);
        if(claim!=null){
            b.branchZero(claim.group(),inactive);equal(b,claim.lease(),actual.sourceLease(),denied);equal(b,claim.lease(),actual.recipientLease(),denied);
            for(Reg proof:List.of(claim.control(),claim.populationEvidence(),claim.destinationEvidence()))nonzero(b,proof,invalid);
            b.move(receipt.group(),claim.group());b.move(receipt.sourceControl(),claim.control());b.move(receipt.lease(),claim.lease());b.move(receipt.populationEvidence(),claim.populationEvidence());b.move(receipt.destinationEvidence(),claim.destinationEvidence());
        }
        b.mark(inactive);var path=new R8NativeFixedBorrowGroup.Path(candidate.original().type(),candidate.original().single(),actual.allocation(),actual.generation(),target,candidate.member(),receipt,predicted);
        return new R8NativeNestedBorrowGroup.FixedSource(path,ordinal,0,custody.admission().occurrenceSequence(),actual.sourceGeneration(),actual.sourceLifetime(),actual.recipientGeneration(),actual.recipientLifetime(),custody.owner().authorityEvidence(),actual.lifetimeEvidence(),actual.leaseEvidence(),custody.memoryReservation());
    }
    static Prepared stageMixed(R8WordBuilder b,R8NativeStorageCustody.Context context,Runtime runtime,Candidate candidate,R8NativeNestedBorrowGroup.FixedSource selection,Label capacity,Label denied,Label invalid){
        var path=selection.path();Reg predicted=path.predicted();Label inactive=b.label("registered-mixed-stage-inactive"),grouped=b.label("registered-mixed-stage-ready");b.branchZero(candidate.active(),inactive);
        b.branchZero(not(b,R8NativeFixedBorrowGroup.selected(b,path.receipt())),grouped);
        b.move(predicted,R8NativeArenaAllocator.stageOrdinaryRegisteredLocked(b,runtime,context.directory(),context.sourceEnvironment(),candidate.original(),candidate.member().actor(),candidate.member().scope(),candidate.member().lease(),candidate.sourceCell(),candidate.member().identities(),capacity,denied,invalid));
        b.mark(grouped);nonzero(b,predicted,invalid);var leaf=candidate.leaf();b.move(leaf.value().single(),predicted);b.move(leaf.descriptor(),predicted);if(candidate.original().type().linear())b.move(leaf.owner(),context.recipient().scope());b.mark(inactive);
        return new Prepared(candidate.active(),candidate.original(),candidate.grant(),candidate.sourceCell(),predicted,candidate.member(),path);
    }
    static void publishMixedIndependent(R8WordBuilder b,R8NativeStorageCustody.Context context,Runtime runtime,Prepared prepared,Label unknown){
        Label inactive=b.label("registered-mixed-publish-inactive");b.branchZero(prepared.active(),inactive);
        Label independent=b.label("registered-mixed-publish-independent");b.branchZero(prepared.mixed().receipt().group(),independent);equal(b,prepared.predicted(),prepared.mixed().target(),unknown);b.jump(inactive);
        b.mark(independent);Reg actual=R8NativeArenaAllocator.publishOrdinaryRegisteredLocked(b,runtime,context.directory(),context.sourceEnvironment(),prepared.original(),prepared.member().actor(),prepared.member().scope(),prepared.member().lease(),prepared.sourceCell(),prepared.member().identities(),unknown);
        equal(b,actual,prepared.predicted(),unknown);b.mark(inactive);
    }
    static Prepared stage(R8WordBuilder b,R8NativeStorageCustody.Context context,Runtime runtime,Candidate candidate,OrdinaryGroupProof group,Label capacity,Label denied,Label invalid){
        Reg predicted=b.fresh();b.literal(predicted,0);Label inactive=b.label("ordinary-storage-view-stage-inactive");b.branchZero(candidate.active(),inactive);
        b.move(predicted,R8NativeArenaAllocator.stageOrdinaryGroupedLocked(b,runtime,context.directory(),context.sourceEnvironment(),group,candidate.member(),capacity,denied,invalid));
        var leaf=candidate.leaf();b.move(leaf.value().single(),predicted);b.move(leaf.descriptor(),predicted);if(candidate.original().type().linear())b.move(leaf.owner(),context.recipient().scope());b.mark(inactive);
        return new Prepared(candidate.active(),candidate.original(),candidate.grant(),candidate.sourceCell(),predicted,candidate.member());
    }
    static void publish(R8WordBuilder b,R8NativeStorageCustody.Context context,Runtime runtime,Prepared prepared,OrdinaryGroupProof group,Label unknown){
        Label inactive=b.label("ordinary-storage-view-publish-inactive");b.branchZero(prepared.active(),inactive);Grant grant=prepared.grant();
        Reg actual=R8NativeArenaAllocator.publishOrdinaryGroupedLocked(b,runtime,context.directory(),context.sourceEnvironment(),group,prepared.member(),unknown);
        equal(b,actual,prepared.predicted(),unknown);b.mark(inactive);
    }
}
