package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorOwnerTransport.CellMaterial;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.OwnerGrant;
import aic.R8NativeArenaAllocator.OrdinaryGroupMember;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeOwnerForest.ExternalCell;
import aic.R8NativeRaceLowering.Region;
import aic.R8TypedCore.Type;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;
import static aic.R8NativeActorOwnerTransport.*;

/** Product-owned rebinding of stored qualified shared views at an admitted same-actor scope boundary. */
final class R8NativeScopedForestShares {
    private R8NativeScopedForestShares(){}
    interface CellAuthority {CellMaterial material(R8WordBuilder b,ExternalCell cell,Type type,boolean retained,Label unknown);}
    record Material(Region receipts,CellAuthority authority){Material{Objects.requireNonNull(receipts);Objects.requireNonNull(authority);}}
    /** A reserved identity range may belong to an inactive logical branch. Its registers are used only if active. */
    record ActiveRange(Reg active,IdentityRange identities){ActiveRange{Objects.requireNonNull(active);Objects.requireNonNull(identities);}}
    static void disjoint(R8WordBuilder b,ActiveRange first,ActiveRange second,Label invalid){
        Label done=b.label("scoped-identity-ranges-disjoint");atMost(b,first.active(),b.literal(1),invalid);atMost(b,second.active(),b.literal(1),invalid);
        b.branchZero(and(b,first.active(),second.active()),done);IdentityRange a=first.identities(),c=second.identities();
        nonzero(b,a.cursor(),invalid);nonzero(b,c.cursor(),invalid);atMost(b,a.cursor(),a.end(),invalid);atMost(b,c.cursor(),c.end(),invalid);
        b.branchZero(ult(b,a.cursor(),a.end()),done);b.branchZero(ult(b,c.cursor(),c.end()),done);
        constant(b,and(b,ult(b,a.cursor(),c.end()),ult(b,c.cursor(),a.end())),0,invalid);b.mark(done);
    }
    /** All roots/descendants have been independently discovered; no successor has been published. */
    record Pending(Environment env,Runtime source,Reg directory,List<R8NativeOwnerForest.Root> roots,OwnerGrant grant,IdentityRange identities,
                   Reg atomicGate,Material material,R8NativeSharedTransport.ScopeAdmission admission,Reg owners,Reg cells,Reg linearCells,List<Reg> replacements,Reg successors,
                   List<R8NativeOwnerForest.TopAlias> topInputs,R8NativeOwnerForest.TopAliasAuthority topAuthority,List<R8NativeOwnerForest.TopAliasResult> topAliases,R8NativeNestedBorrowGroup.Plan ordinaryGroup){Pending{roots=List.copyOf(roots);replacements=List.copyOf(replacements);topInputs=List.copyOf(topInputs);topAliases=List.copyOf(topAliases);}}
    /** A later independent root reservation must exclude every retained nested and moving-owner range. */
    static void disjointAfterStage(R8WordBuilder b,Pending pending,ActiveRange candidate,Label invalid){
        Label inactive=b.label("scoped-forest-late-range-inactive");b.branchZero(candidate.active(),inactive);disjoint(b,new ActiveRange(b.literal(1),pending.identities()),candidate,invalid);
        if(pending.material()!=null)distinctRange(b,pending.material().receipts(),pending.cells(),pending.identities(),candidate.identities(),invalid);else constant(b,pending.cells(),0,invalid);
        R8NativeNestedLinearViews.disjointRange(b,pending.grant().forest().linearMaterial(),pending.linearCells(),candidate.identities(),invalid);R8NativeNestedBorrowGroup.disjointRange(b,pending.ordinaryGroup(),candidate.identities(),invalid);b.mark(inactive);
    }
    private static void binding(R8WordBuilder b,Runtime source,OwnerGrant owner,Reg atomic,ExternalCell cell,CellMaterial material,Label unknown){
        var grant=material.grant();equal(b,grant.sourceDescriptor(),cell.sourceDescriptor(),unknown);equal(b,grant.sourceType(),cell.typeIndex(),unknown);equal(b,grant.targetType(),cell.typeIndex(),unknown);
        equal(b,grant.sourceUse().atomicGate(),atomic,unknown);equal(b,grant.sourceUse().actorGeneration(),owner.sourceActorGeneration(),unknown);
        equal(b,grant.recipientActor(),owner.recipientActor(),unknown);equal(b,grant.recipientActorGeneration(),owner.recipientActorGeneration(),unknown);equal(b,grant.recipientScope(),owner.recipientScope(),unknown);
        equal(b,grant.recipientScopeKind(),owner.recipientScopeKind(),unknown);equal(b,grant.recipientScopeIdentity(),owner.recipientScopeIdentity(),unknown);equal(b,grant.recipientLifetime(),owner.recipientLifetime(),unknown);
        equal(b,grant.boundaryIdentity(),owner.boundaryIdentity(),unknown);equal(b,grant.authorityEvidence(),owner.authorityEvidence(),unknown);nonzero(b,material.evidence(),unknown);
        Label interactor=b.label("scoped-forest-interactor-proof"),done=b.label("scoped-forest-scope-proof");b.branchZero(eq(b,source.actor(),owner.recipientActor()),interactor);
        for(Reg unused:List.of(grant.handoffEvent(),grant.sourceClock(),grant.recipientClock()))constant(b,unused,0,unknown);b.jump(done);
        b.mark(interactor);equal(b,grant.handoffEvent(),owner.handoffEvent(),unknown);equal(b,grant.sourceClock(),owner.sourceClock(),unknown);equal(b,grant.recipientClock(),owner.recipientClock(),unknown);nonzero(b,grant.handoffEvent(),unknown);b.mark(done);
    }
    /** Must run before any view/owner mutation and under atomic-domain gate then directory gate. */
    static Pending stageLocked(R8WordBuilder b,Environment env,Runtime source,Reg directory,List<R8NativeOwnerForest.Root> roots,OwnerGrant grant,IdentityRange identities,
                               Reg atomicGate,Material material,R8NativeSharedTransport.ScopeAdmission admission,Label grow,Label denied,Label unavailable,Label invalid){
        return stageLocked(b,env,source,directory,roots,grant,identities,atomicGate,material,admission,List.of(),grow,denied,unavailable,invalid);
    }
    static Pending stageLocked(R8WordBuilder b,Environment env,Runtime source,Reg directory,List<R8NativeOwnerForest.Root> roots,OwnerGrant grant,IdentityRange identities,
                               Reg atomicGate,Material material,R8NativeSharedTransport.ScopeAdmission admission,List<ActiveRange> excluded,Label grow,Label denied,Label unavailable,Label invalid){
        return stageLocked(b,env,source,directory,roots,grant,identities,atomicGate,material,admission,excluded,false,grow,denied,unavailable,invalid);
    }
    static Pending stageLocked(R8WordBuilder b,Environment env,Runtime source,Reg directory,List<R8NativeOwnerForest.Root> roots,OwnerGrant grant,IdentityRange identities,
                               Reg atomicGate,Material material,R8NativeSharedTransport.ScopeAdmission admission,List<ActiveRange> excluded,boolean explicitOwnerTransfer,Label grow,Label denied,Label unavailable,Label invalid){
        return stageLocked(b,env,source,directory,roots,grant,identities,atomicGate,material,admission,excluded,explicitOwnerTransfer,List.of(),null,grow,denied,unavailable,invalid);
    }
    static Pending stageLocked(R8WordBuilder b,Environment env,Runtime source,Reg directory,List<R8NativeOwnerForest.Root> roots,OwnerGrant original,IdentityRange identities,
                               Reg atomicGate,Material material,R8NativeSharedTransport.ScopeAdmission admission,List<ActiveRange> excluded,boolean explicitOwnerTransfer,List<R8NativeOwnerForest.TopAlias> topInputs,R8NativeOwnerForest.TopAliasAuthority topAuthority,Label grow,Label denied,Label unavailable,Label invalid){
        return stageLocked(b,env,source,directory,roots,original,identities,atomicGate,material,admission,excluded,explicitOwnerTransfer,topInputs,topAuthority,Combined.NONE,grow,denied,unavailable,invalid);
    }
    static Pending stageTerminalLocked(R8WordBuilder b,Environment env,Runtime source,Reg directory,List<R8NativeOwnerForest.Root> roots,OwnerGrant original,IdentityRange identities,
                               Reg atomicGate,Material material,R8NativeSharedTransport.ScopeAdmission admission,List<R8NativeOwnerForest.TopAlias> topInputs,R8NativeOwnerForest.TopAliasAuthority topAuthority,Label grow,Label denied,Label unavailable,Label invalid){
        return stageLocked(b,env,source,directory,roots,original,identities,atomicGate,material,admission,List.of(),false,topInputs,topAuthority,Combined.TERMINAL,grow,denied,unavailable,invalid);
    }
    private enum Combined { NONE,TERMINAL,PRIVATE_CALL,PRIVATE_RETURN,REGISTERED }
    static Pending stagePrivateLocked(R8WordBuilder b,Environment env,Runtime source,Reg directory,List<R8NativeOwnerForest.Root> roots,OwnerGrant original,IdentityRange identities,
                                      Reg atomicGate,Material material,R8NativeSharedTransport.ScopeAdmission admission,List<ActiveRange> excluded,
                                      List<R8NativeOwnerForest.TopAlias> topInputs,R8NativeOwnerForest.TopAliasAuthority topAuthority,boolean returning,Label grow,Label denied,Label unavailable,Label invalid){
        return stageLocked(b,env,source,directory,roots,original,identities,atomicGate,material,admission,excluded,false,topInputs,topAuthority,returning?Combined.PRIVATE_RETURN:Combined.PRIVATE_CALL,grow,denied,unavailable,invalid);
    }
    static Pending stageRegisteredLocked(R8WordBuilder b,Environment env,Runtime source,Reg directory,List<R8NativeOwnerForest.Root> roots,OwnerGrant original,IdentityRange identities,
                                         Reg atomicGate,Material material,R8NativeSharedTransport.ScopeAdmission admission,List<ActiveRange> excluded,Label grow,Label denied,Label unavailable,Label invalid){
        return stageLocked(b,env,source,directory,roots,original,identities,atomicGate,material,admission,excluded,false,List.of(),null,Combined.REGISTERED,grow,denied,unavailable,invalid);
    }
    private static Pending stageLocked(R8WordBuilder b,Environment env,Runtime source,Reg directory,List<R8NativeOwnerForest.Root> roots,OwnerGrant original,IdentityRange identities,
                               Reg atomicGate,Material material,R8NativeSharedTransport.ScopeAdmission admission,List<ActiveRange> excluded,boolean explicitOwnerTransfer,List<R8NativeOwnerForest.TopAlias> topInputs,R8NativeOwnerForest.TopAliasAuthority topAuthority,Combined combined,Label grow,Label denied,Label unavailable,Label invalid){
        if(atomicGate!=null)pointer(b,atomicGate,4,invalid);
        OwnerGrant grant=R8NativeContainedRawCustody.prepare(b,directory,original,material==null?null:material.receipts(),invalid);
        equal(b,source.actor(),env.actor(),invalid);equal(b,source.scope(),env.scope(),invalid);R8NativeOwnerForest.boundaryScope(b,source,directory,grant,explicitOwnerTransfer,denied,invalid);
        if(material!=null)R8NativeOwnerForest.externalScratchGeometry(b,directory,grant.forest(),material.receipts(),CELL_STRIDE,invalid);
        R8NativeNestedLinearViews.geometry(b,directory,grant,material==null?null:material.receipts(),invalid);
        var groupMaterial=R8NativeNestedBorrowGroup.material(grant);Region groupCopied=material==null?null:material.receipts();
        var ordinaryGroup=switch(combined){
            case NONE->R8NativeNestedBorrowGroup.begin(b,source,directory,grant,groupMaterial,groupCopied,invalid);
            case TERMINAL->R8NativeNestedBorrowGroup.beginTerminal(b,source,directory,grant,groupMaterial,groupCopied,invalid);
            case PRIVATE_CALL,PRIVATE_RETURN->R8NativeNestedBorrowGroup.beginPrivate(b,source,directory,grant,groupMaterial,groupCopied,combined==Combined.PRIVATE_RETURN,invalid);
            case REGISTERED->R8NativeNestedBorrowGroup.beginRegistered(b,source,directory,grant,groupMaterial,groupCopied,invalid);
        };
        Reg cells=b.fresh(),linearCells=b.fresh();b.literal(cells,0);b.literal(linearCells,0);
        var discovered=R8NativeOwnerForest.visitExternalPlanLocked(b,env,source,directory,roots,grant,identities,topInputs,topAuthority,cell->{
            Label linear=b.label("scoped-forest-linear-external"),ordinary=b.label("scoped-forest-ordinary-external"),done=b.label("scoped-forest-external-preflight-done");
            b.branchZero(not(b,R8NativeNestedBorrowGroup.collect(b,env,source,grant,ordinaryGroup,cell,grow,unavailable,invalid)),done);
            b.branchZero(eq(b,cell.role(),b.literal(R8NativeOwnerForest.COPY_VIEW)),linear);
            typedCell(b,env,cell,(type,value)->{
                if(material==null||admission==null||atomicGate==null){b.jump(unavailable);return;}
                Reg row=receipt(b,material.receipts(),cells,grow);CellMaterial actual=Objects.requireNonNull(material.authority().material(b,cell,type,false,invalid));binding(b,source,grant,atomicGate,cell,actual,invalid);
                R8NativeArenaAllocator.reservedSharedViewDescriptor(b,actual.identities(),grow,invalid);
                distinctRange(b,material.receipts(),cells,identities,actual.identities(),invalid);
                ActiveRange nested=new ActiveRange(b.literal(1),actual.identities());for(ActiveRange range:excluded)disjoint(b,nested,range,invalid);
                R8NativeNestedLinearViews.disjointRange(b,grant.forest().linearMaterial(),linearCells,actual.identities(),invalid);
                R8NativeArenaAllocator.stageSharedRegisteredLocked(b,source,directory,env,value,actual.grant(),admission,lookup(b,table(b,directory,"TypedCellRecord",invalid),cell.cellId(),invalid),denied,denied,invalid);
                List<Reg> values=fields(cell,actual);for(int i=0;i<values.size();i++)b.storeWord(row,8L*i,values.get(i));for(int i=values.size();i<CELL_WORDS;i++)b.storeWord(row,8L*i,b.literal(0));
                b.move(cells,add(b,cells,b.literal(1)));
            },ordinary);b.jump(done);b.mark(ordinary);R8NativeOwnerForest.validateExternalNonownerLocked(b,source,directory,grant,cell,unavailable,denied,invalid);b.jump(done);
            b.mark(linear);R8NativeNestedLinearViews.typedCell(b,env,cell,(type,value)->R8NativeNestedLinearViews.stage(b,env,source,directory,grant,atomicGate,cell,type,value,admission,false,linearCells,material==null?null:material.receipts(),cells,identities,excluded,grow,denied,unavailable,invalid),invalid);b.mark(done);
        },grow,denied,denied,unavailable,invalid);
        if(!R8NativeNestedBorrowGroup.combined(ordinaryGroup)){
            R8NativeNestedBorrowGroup.disjointTop(b,directory,ordinaryGroup,topInputs,denied,invalid);var groupProof=R8NativeNestedBorrowGroup.verifyPopulation(b,env,source,directory,ordinaryGroup,identities,material==null?null:material.receipts(),cells,grant.forest().linearMaterial(),linearCells,excluded,null,unavailable,denied,invalid);R8NativeArenaAllocator.stageNestedBorrowGroupLocked(b,source,directory,env,groupProof,grow,denied,invalid);
        }
        Reg totalViews=checkedAdd(b,cells,linearCells,invalid),groupViews=ordinaryGroup==null?b.literal(0):ordinaryGroup.count();var descriptors=table(b,directory,"DescriptorHeader",invalid);atMost(b,checkedAdd(b,checkedAdd(b,descriptors.used(),discovered.successors(),invalid),checkedAdd(b,totalViews,groupViews,invalid),invalid),descriptors.capacity(),grow);
        if(combined==Combined.NONE){var slices=table(b,directory,"SliceDescriptor",invalid);atMost(b,checkedAdd(b,slices.used(),checkedAdd(b,checkedMultiply(b,totalViews,5,invalid),checkedMultiply(b,groupViews,2,invalid),invalid),invalid),slices.capacity(),grow); }
        return new Pending(env,source,directory,roots,grant,identities,atomicGate,material,admission,discovered.owners(),cells,linearCells,discovered.replacements(),discovered.successors(),topInputs,topAuthority,discovered.topAliases(),ordinaryGroup);
    }
    /** After the actual top-level terminal reference selections, reconcile the one complete fixed + stored ordinary group. */
    static void completeTerminalGroups(R8WordBuilder b,Pending pending,List<R8NativeNestedBorrowGroup.FixedSource> fixed,List<ActiveRange> excluded,Label grow,Label denied,Label unavailable,Label invalid){
        var group=pending.ordinaryGroup();if(!R8NativeNestedBorrowGroup.combined(group))throw invalid("Actual combined terminal ordinary material required");
        R8NativeNestedBorrowGroup.appendFixedTerminal(b,pending.env(),pending.source(),pending.directory(),pending.grant(),group,fixed,grow,denied,invalid);
        completeGroupPrefix(b,pending,excluded,fixed.stream().map(f->f.path().member()).toList(),grow,denied,unavailable,invalid);
    }
    static void completePrivateGroups(R8WordBuilder b,Pending pending,R8NativeFixedBorrowGroup.Range range,List<R8NativeNestedBorrowGroup.FixedSource> fixed,Label grow,Label denied,Label unavailable,Label invalid){
        var group=pending.ordinaryGroup();if(!R8NativeNestedBorrowGroup.combined(group))throw invalid("Actual combined private frame material required");
        var grant=pending.grant();R8NativeScopedForestShares.disjoint(b,new ActiveRange(b.literal(1),pending.identities()),new ActiveRange(b.literal(1),range.actual()),invalid);
        R8NativeNestedBorrowGroup.disjointStoredRange(b,group,range.actual(),invalid);
        R8NativeNestedBorrowGroup.appendFixedPrivate(b,pending.env(),pending.source(),pending.directory(),grant,group,range,fixed,grow,denied,invalid);
        completeGroupPrefix(b,pending,List.of(),List.of(),grow,denied,unavailable,invalid);
    }
    static void completeRegisteredGroups(R8WordBuilder b,Pending pending,List<R8NativeNestedBorrowGroup.FixedSource> fixed,List<ActiveRange> separateRanges,
                                         Label grow,Label denied,Label unavailable,Label invalid){
        var group=pending.ordinaryGroup();if(!R8NativeNestedBorrowGroup.combined(group))throw invalid("Actual combined registered storage material required");
        for(var selection:fixed){
            var member=selection.path().member();Label inactive=b.label("registered-combined-range-inactive");b.branchZero(member.active(),inactive);
            R8NativeNestedBorrowGroup.disjointStoredRange(b,group,member.identities(),invalid);b.mark(inactive);
        }
        R8NativeNestedBorrowGroup.appendRegistered(b,pending.env(),pending.source(),pending.directory(),pending.grant(),group,fixed,grow,denied,invalid);
        completeGroupPrefix(b,pending,separateRanges,fixed.stream().map(f->f.path().member()).toList(),grow,denied,unavailable,invalid);
    }
    private static void completeGroupPrefix(R8WordBuilder b,Pending pending,List<ActiveRange> excluded,List<OrdinaryGroupMember> trailing,
                                            Label grow,Label denied,Label unavailable,Label invalid){
        var group=pending.ordinaryGroup();var grant=pending.grant();var material=pending.material();
        var proof=R8NativeNestedBorrowGroup.verifyPopulation(b,pending.env(),pending.source(),pending.directory(),group,pending.identities(),material==null?null:material.receipts(),pending.cells(),grant.forest().linearMaterial(),pending.linearCells(),excluded,null,unavailable,denied,invalid);
        R8NativeArenaAllocator.stageNestedBorrowGroupLocked(b,pending.source(),pending.directory(),pending.env(),proof,false,trailing,grow,denied,invalid);R8NativeNestedBorrowGroup.bindFixedPredictions(b,group,denied,invalid);
    }
    record GroupPublication(OwnerGrant grant,OwnerGrant externalGrant){}
    /** Once an actual boundary observation exists, create each staged view. Every failure now holds UNKNOWN. */
    static OwnerGrant publishLocked(R8WordBuilder b,Pending pending,Reg actualBoundaryObservation,Label unknown){
        GroupPublication grouped=publishGroupsLocked(b,pending,actualBoundaryObservation,List.of(),false,unknown);
        return publishRemainingLocked(b,pending,grouped,actualBoundaryObservation,unknown);
    }
    /** Group publication first, followed by the independently simulated ordinary metadata prefix. */
    interface ReceiptReobserve{void visit(R8NativeOwnerForest.ExternalCell cell);void finish();}
    static GroupPublication publishGroupsLocked(R8WordBuilder b,Pending pending,Reg actualBoundaryObservation,List<OrdinaryGroupMember> trailingOrdinary,boolean terminal,Label unknown){
        return publishGroupsLocked(b,pending,actualBoundaryObservation,trailingOrdinary,terminal,null,unknown);
    }
    static GroupPublication publishGroupsLocked(R8WordBuilder b,Pending pending,Reg actualBoundaryObservation,List<OrdinaryGroupMember> trailingOrdinary,boolean terminal,ReceiptReobserve receipt,Label unknown){
        nonzero(b,actualBoundaryObservation,unknown);var env=pending.env();var source=pending.source();var directory=pending.directory();var material=pending.material();OwnerGrant grant=R8NativeContainedRawCustody.observe(b,directory,pending.grant(),pending.grant(),actualBoundaryObservation,material==null?null:material.receipts(),unknown);
        if(material==null&&grant.forest().linearMaterial()==null&&!terminal&&receipt==null)return new GroupPublication(grant,grant);
        if(material!=null)R8NativeOwnerForest.externalScratchGeometry(b,directory,grant.forest(),material.receipts(),CELL_STRIDE,unknown);
        R8NativeNestedLinearViews.geometry(b,directory,grant,material==null?null:material.receipts(),unknown);
        var group=pending.ordinaryGroup();var actualGroup=R8NativeNestedBorrowGroup.material(grant);R8NativeNestedBorrowGroup.sameMaterial(b,R8NativeNestedBorrowGroup.material(pending.grant()),actualGroup,unknown);
        OwnerGrant externalGrant=grant;
        if((terminal||receipt!=null)&&group==null){
            var reobserved=R8NativeOwnerForest.visitExternalPlanLocked(b,env,source,directory,pending.roots(),grant,pending.identities(),pending.topInputs(),pending.topAuthority(),cell->{if(receipt!=null)receipt.visit(cell);},unknown,unknown,unknown,unknown,unknown);
            equal(b,reobserved.owners(),pending.owners(),unknown);equal(b,reobserved.successors(),pending.successors(),unknown);R8NativeOwnerForest.compareTopAliases(b,pending.topAliases(),reobserved.topAliases(),unknown);
            if(receipt!=null)receipt.finish();if(terminal)selectMovingTerminalTop(b,pending);
        }
        if(group!=null){
            R8NativeNestedBorrowGroup.geometry(b,source,directory,grant,actualGroup,material==null?null:material.receipts(),unknown);
            var reobserved=R8NativeOwnerForest.visitExternalPlanLocked(b,env,source,directory,pending.roots(),grant,pending.identities(),pending.topInputs(),pending.topAuthority(),cell->{R8NativeNestedBorrowGroup.observe(b,env,source,grant,group,actualGroup,cell,actualBoundaryObservation,unknown);if(receipt!=null)receipt.visit(cell);},unknown,unknown,unknown,unknown,unknown);
            equal(b,reobserved.owners(),pending.owners(),unknown);equal(b,reobserved.successors(),pending.successors(),unknown);R8NativeOwnerForest.compareTopAliases(b,pending.topAliases(),reobserved.topAliases(),unknown);
            if(receipt!=null)receipt.finish();if(terminal)selectMovingTerminalTop(b,pending);
            if(R8NativeNestedBorrowGroup.combined(group))R8NativeNestedBorrowGroup.observeFixed(b,env,source,directory,grant,group,actualBoundaryObservation,unknown);
            var proof=R8NativeNestedBorrowGroup.verifyPopulation(b,env,source,directory,group,pending.identities(),material==null?null:material.receipts(),pending.cells(),grant.forest().linearMaterial(),pending.linearCells(),List.of(),actualBoundaryObservation,unknown,unknown,unknown);
            R8NativeArenaAllocator.stageNestedBorrowGroupLocked(b,source,directory,env,proof,true,trailingOrdinary,unknown,unknown,unknown);
            R8NativeArenaAllocator.publishNestedBorrowGroupLocked(b,source,directory,env,proof,grant,actualBoundaryObservation,unknown);R8NativeNestedBorrowGroup.bindFixedPublished(b,group,actualBoundaryObservation,unknown);
            externalGrant=withReceipts(grant,grant.forest().nonowners(),R8NativeNestedBorrowGroup.retained(group,actualBoundaryObservation,null));
        }
        return new GroupPublication(grant,externalGrant);
    }
    /** The original top occurrence has already been reobserved. Retain only the actual moving-owner candidates in the later owner rewrite. */
    private static void selectMovingTerminalTop(R8WordBuilder b,Pending pending){
        for(var actual:pending.topAliases())b.move(actual.alias().active(),actual.moving());
    }
    /** Remaining nested synchronized/linear witnesses consume their own protected reservations after the group prefix. */
    static OwnerGrant publishRemainingLocked(R8WordBuilder b,Pending pending,GroupPublication grouped,Reg actualBoundaryObservation,Label unknown){
        nonzero(b,actualBoundaryObservation,unknown);var env=pending.env();var source=pending.source();var directory=pending.directory();var material=pending.material();var group=pending.ordinaryGroup();OwnerGrant grant=grouped.grant(),externalGrant=grouped.externalGrant();
        if(material==null&&grant.forest().linearMaterial()==null)return grant;Reg cursor=b.fresh(),linearCursor=b.fresh();b.literal(cursor,0);b.literal(linearCursor,0);
        var discovered=R8NativeOwnerForest.visitExternalPlanLocked(b,env,source,directory,pending.roots(),externalGrant,pending.identities(),pending.topInputs(),pending.topAuthority(),group!=null,cell->{
            Label linear=b.label("scoped-forest-publish-linear"),ordinary=b.label("scoped-forest-external-skip-ordinary"),done=b.label("scoped-forest-publish-cell-ready");
            b.branchZero(eq(b,cell.role(),b.literal(R8NativeOwnerForest.COPY_VIEW)),linear);typedCell(b,env,cell,(type,value)->{
                if(material==null||pending.admission()==null||pending.atomicGate()==null){b.jump(unknown);return;}
                require(b,ult(b,cursor,pending.cells()),unknown);Reg row=receipt(b,material.receipts(),cursor,unknown);
                CellMaterial actual=Objects.requireNonNull(material.authority().material(b,cell,type,true,unknown));binding(b,source,grant,pending.atomicGate(),cell,actual,unknown);
                List<Reg> values=fields(cell,actual);for(int i=0;i<values.size();i++)equal(b,loadWord(b,row,8L*i),values.get(i),unknown);
                var published=R8NativeArenaAllocator.sharedRegisteredLocked(b,source,directory,env,value,actual.grant(),pending.admission(),lookup(b,table(b,directory,"TypedCellRecord",unknown),cell.cellId(),unknown),actual.identities(),unknown,unknown,unknown,unknown);
                equal(b,published.allocationId(),cell.allocationId(),unknown);equal(b,published.generation(),cell.generation(),unknown);nonzero(b,published.descriptorId(),unknown);nonzero(b,published.leaseId(),unknown);
                b.storeWord(row,TARGET,published.descriptorId());b.storeWord(row,LEASE,published.leaseId());b.storeWord(row,EVENT,actualBoundaryObservation);b.move(cursor,add(b,cursor,b.literal(1)));
            },ordinary);b.jump(done);b.mark(ordinary);R8NativeOwnerForest.validateExternalNonownerLocked(b,source,directory,grant,cell,unknown,unknown,unknown);b.jump(done);
            b.mark(linear);R8NativeNestedLinearViews.typedCell(b,env,cell,(type,value)->R8NativeNestedLinearViews.publish(b,env,source,directory,grant,pending.atomicGate(),cell,type,value,pending.admission(),null,linearCursor,pending.linearCells(),actualBoundaryObservation,unknown),unknown);b.mark(done);
        },unknown,unknown,unknown,unknown,unknown);
        equal(b,cursor,pending.cells(),unknown);equal(b,linearCursor,pending.linearCells(),unknown);equal(b,discovered.owners(),pending.owners(),unknown);
        if(discovered.replacements().size()!=pending.replacements().size())throw invalid("Scoped owner root population differs after observation");
        for(int i=0;i<discovered.replacements().size();i++)equal(b,discovered.replacements().get(i),pending.replacements().get(i),unknown);
        R8NativeOwnerForest.compareTopAliases(b,pending.topAliases(),discovered.topAliases(),unknown);
        return withReceipts(grant,combinedCopyReceipts(env,grant,material==null?null:material.receipts(),pending.cells(),source,actualBoundaryObservation),R8NativeNestedBorrowGroup.retained(group,actualBoundaryObservation,R8NativeNestedLinearViews.retained(grant.forest().linearMaterial(),pending.linearCells(),actualBoundaryObservation)));
    }
}
