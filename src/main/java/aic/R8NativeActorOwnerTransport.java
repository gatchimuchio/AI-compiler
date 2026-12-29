package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.OwnerGrant;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeArenaAllocator.SharedTransportGrant;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeOwnerForest.ExternalCell;
import aic.R8NativeRaceLowering.Region;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.util.Comparator;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** One gated actor's grouped owner MOVE, including actual stored external shared views. */
final class R8NativeActorOwnerTransport {
    private R8NativeActorOwnerTransport(){}
    static final int CELL_WORDS=24,CELL_STRIDE=CELL_WORDS*8,TARGET=21*8,LEASE=22*8,EVENT=23*8;
    /** All material and identity ranges are reserved before native worker creation. */
    record Reservation(Runtime runtime,OwnerGrant pending,IdentityRange identities,Reg atomicGate,Region cellReceipts,Reg spawnReservation,Reg evidence){}
    record CellMaterial(SharedTransportGrant grant,IdentityRange identities,Reg evidence){}
    interface Authority {
        Reservation reserveOwnerArguments(R8WordBuilder b,R8NativeActorServices.Spawn spawn,List<R8NativeOwnerBoundary.Plan> plans,List<R8NativeOwnerForest.TopAlias> topAliases,int fixedGroupMaximum,Label denied,Label unknown);
        /** Resolve reserved material for this exact actual cell; neither call may publish a view or owner. */
        CellMaterial forestSharedCell(R8WordBuilder b,R8NativeActorServices.Spawn spawn,Reservation reservation,ExternalCell cell,Type type,boolean retained,Label unknown);
        /** Bind the same reserved owner grant and permission rows to the actual committed parent start event. */
        OwnerGrant startedOwnerArguments(R8WordBuilder b,R8NativeActorServices.Spawn spawn,Reservation reservation,Reg event,Reg clock,Label unknown);
    }
    record Pending(List<R8NativeOwnerBoundary.Plan> plans,Reservation reservation,OwnerGrant preparedGrant,Reg cells,Reg linearCells,Reg successors,Reg ownersCount,
                   List<R8NativeOwnerForest.TopAlias> topInputs,R8NativeOwnerForest.TopAliasAuthority topAuthority,List<R8NativeOwnerForest.TopAliasResult> topAliases,R8NativeNestedBorrowGroup.Plan ordinaryGroup){Pending{plans=List.copyOf(plans);topInputs=List.copyOf(topInputs);topAliases=List.copyOf(topAliases);}}
    record StartObservation(OwnerGrant grant,R8NativeNestedBorrowGroup.Proof groupProof){}
    record Publication(Pending pending,R8NativeOwnerForest.Prepared forest,List<Slot> arguments){Publication{arguments=List.copyOf(arguments);}}
    private static void binding(R8WordBuilder b,Environment env,R8NativeActorServices.Spawn spawn,Reservation reservation,OwnerGrant grant,Label unknown){
        Runtime rt=reservation.runtime();if(!Objects.equals(rt.context(),env.context()))throw invalid("Actual actor owner runtime context differs");
        equal(b,rt.actor(),env.actor(),unknown);equal(b,rt.scope(),env.scope(),unknown);equal(b,rt.actor(),spawn.admission().actor(),unknown);equal(b,rt.scope(),spawn.admission().actorScope(),unknown);
        equal(b,grant.sourceActorGeneration(),spawn.admission().actorGeneration(),unknown);equal(b,grant.recipientActor(),spawn.actorId(),unknown);equal(b,grant.recipientActorGeneration(),spawn.actorGeneration(),unknown);
        equal(b,grant.recipientScope(),spawn.actorScope(),unknown);equal(b,grant.recipientLifetime(),spawn.actorLifetime(),unknown);equal(b,reservation.spawnReservation(),spawn.resourceReservation(),unknown);
        nonzero(b,reservation.evidence(),unknown);nonzero(b,grant.authorityEvidence(),unknown);pointer(b,reservation.atomicGate(),4,unknown);Objects.requireNonNull(grant.forest());
    }
    static Reg receipt(R8WordBuilder b,Region receipts,Reg index,Label unknown){
        require(b,ult(b,index,receipts.capacity()),unknown);return checkedAdd(b,receipts.base(),checkedMultiply(b,index,CELL_STRIDE,unknown),unknown);
    }
    private static Reg receipt(R8WordBuilder b,Reservation reserved,Reg index,Label unknown){return receipt(b,reserved.cellReceipts(),index,unknown);}
    static Reg previewCellId(R8WordBuilder b,Region receipts,Reg index,Label unknown){return loadWord(b,receipt(b,receipts,index,unknown),0);}
    static R8NativeActorMetadataPrefix.Stored previewStored(R8WordBuilder b,Reg directory,Region receipts,Reg index,Label unknown){
        Reg row=receipt(b,receipts,index,unknown);var cell=R8NativeActorMetadataPrefix.currentCell(b,directory,loadWord(b,row,0),loadWord(b,row,8),loadWord(b,row,16),b.literal(R8NativeOwnerForest.COPY_VIEW),unknown);
        return new R8NativeActorMetadataPrefix.Stored(cell,cell.sourceLease(),previewRange(b,receipts,index,cell,unknown));
    }
    /** Actual ordered staged shared-copy reservation, reused only for the physical metadata prefix simulation. */
    static IdentityRange previewRange(R8WordBuilder b,Region receipts,Reg index,ExternalCell cell,Label unknown){
        Reg row=receipt(b,receipts,index,unknown);List<Reg> expected=List.of(cell.cellId(),cell.sourceDescriptor(),cell.typeIndex(),cell.allocationId(),cell.generation(),cell.sourceLease());
        for(int i=0;i<expected.size();i++)equal(b,loadWord(b,row,i*8L),expected.get(i),unknown);
        List<Reg> path=List.of(cell.containerAllocation(),cell.containerGeneration(),cell.pathSlice(),cell.lower(),cell.upper());for(int i=0;i<path.size();i++)equal(b,loadWord(b,row,(16L+i)*8),path.get(i),unknown);
        return new IdentityRange(loadWord(b,row,13*8L),loadWord(b,row,14*8L));
    }
    static List<Reg> fields(ExternalCell cell,CellMaterial material){
        var g=material.grant();var s=g.sourceUse();return List.of(cell.cellId(),cell.sourceDescriptor(),cell.typeIndex(),cell.allocationId(),cell.generation(),cell.sourceLease(),
            s.sharedScopeId(),s.syncBindingId(),s.authorityEvidence(),g.recipientScopeIdentity(),g.recipientScopeKind(),g.boundaryIdentity(),g.authorityEvidence(),material.identities().cursor(),material.identities().end(),material.evidence(),
            cell.containerAllocation(),cell.containerGeneration(),cell.pathSlice(),cell.lower(),cell.upper());
    }
    static void distinctRange(R8WordBuilder b,Region receipts,Reg count,IdentityRange owners,IdentityRange cell,Label unknown){
        require(b,ult(b,cell.cursor(),cell.end()),unknown);constant(b,and(b,ult(b,cell.cursor(),owners.end()),ult(b,owners.cursor(),cell.end())),0,unknown);
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("forest-shared-identity-range-scan"),done=b.label("forest-shared-identity-ranges-distinct");
        b.mark(scan);b.branchZero(ult(b,i,count),done);Reg row=receipt(b,receipts,i,unknown),first=loadWord(b,row,13*8),end=loadWord(b,row,14*8);
        require(b,ult(b,first,end),unknown);constant(b,and(b,ult(b,cell.cursor(),end),ult(b,first,cell.end())),0,unknown);
        b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static void materialBinding(R8WordBuilder b,R8NativeActorServices.Spawn spawn,Reservation reserved,ExternalCell cell,CellMaterial material,Label unknown){
        var g=material.grant();equal(b,g.sourceDescriptor(),cell.sourceDescriptor(),unknown);equal(b,g.sourceType(),cell.typeIndex(),unknown);equal(b,g.targetType(),cell.typeIndex(),unknown);
        equal(b,g.recipientActor(),spawn.actorId(),unknown);equal(b,g.recipientActorGeneration(),spawn.actorGeneration(),unknown);equal(b,g.recipientScope(),spawn.actorScope(),unknown);equal(b,g.recipientLifetime(),spawn.actorLifetime(),unknown);
        equal(b,g.sourceUse().atomicGate(),reserved.atomicGate(),unknown);equal(b,g.sourceUse().actorGeneration(),spawn.admission().actorGeneration(),unknown);nonzero(b,material.evidence(),unknown);
        if(g.sourceUse().initial()!=null)throw invalid("Stored shared transport must retain the admitted existing location");
        for(Reg absent:List.of(g.sourceClock(),g.recipientClock(),g.handoffEvent()))constant(b,absent,0,unknown);
    }
    interface TypedCellAction {void apply(Type type,ValueShape source);}
    static List<Type> sharedTypes(Environment env){return env.graph().types().values().stream().filter(t->t.kind()==TypeKind.REFERENCE&&t.field("ownership").equals("NONOWNING")&&Set.of("ATOMIC","MUTEX_PROTECTED").contains(t.field("access_mode"))).sorted(Comparator.comparing(Type::id)).toList();}
    static void typedCell(R8WordBuilder b,Environment env,ExternalCell cell,TypedCellAction action,Label denied){
        Label done=b.label("actor-forest-shared-type-ready");
        for(Type type:sharedTypes(env)){
            Label next=b.label("actor-forest-shared-type-next");b.branchZero(eq(b,cell.typeIndex(),env.index(b,type)),next);
            action.apply(type,new ValueShape(type,List.of(new Piece(cell.sourceDescriptor(),0,64,List.of()))));b.jump(done);b.mark(next);
        }
        b.jump(denied);b.mark(done);
    }
    static Pending stage(R8WordBuilder b,Environment env,R8NativeActorServices.Spawn spawn,Authority authority,List<R8NativeOwnerBoundary.Plan> plans,Label denied,Label unknown){
        return stage(b,env,spawn,authority,plans,List.of(),null,0,denied,unknown);
    }
    private static List<R8NativeOwnerForest.TopAlias> ownerAliases(R8WordBuilder b,Reg directory,List<R8NativeOwnerForest.TopAlias> raw,Label denied,Label unknown){
        List<R8NativeOwnerForest.TopAlias> selected=new ArrayList<>();
        for(var alias:raw){
            // Active lease blocks backing owner transfer. Its SSA path belongs to the independent ordinary loan group.
            Reg active=b.fresh();b.literal(active,0);Label inactive=b.label("actor-owner-alias-leased");b.branchZero(alias.active(),inactive);
            Reference source=reference(b,directory,alias.descriptor(),alias.typeIndex(),denied,unknown);b.move(active,eq(b,source.leaseId(),b.literal(0)));b.mark(inactive);
            selected.add(new R8NativeOwnerForest.TopAlias(alias.ordinal(),alias.piece(),alias.path(),alias.mode(),alias.sourceOccurrence(),active,alias.descriptor(),alias.typeIndex()));
        }
        return List.copyOf(selected);
    }
    static Pending stage(R8WordBuilder b,Environment env,R8NativeActorServices.Spawn spawn,Authority authority,List<R8NativeOwnerBoundary.Plan> plans,List<R8NativeOwnerForest.TopAlias> tops,R8NativeOwnerForest.TopAliasAuthority topAuthority,int fixedGroupMaximum,Label denied,Label unknown){
        if(plans.isEmpty())return null;
        Reservation reserved=Objects.requireNonNull(authority.reserveOwnerArguments(b,spawn,plans,tops,fixedGroupMaximum,denied,unknown));OwnerGrant original=reserved.pending();binding(b,env,spawn,reserved,original,unknown);
        for(Reg absent:List.of(original.handoffEvent(),original.sourceClock(),original.recipientClock()))constant(b,absent,0,unknown);
        Runtime rt=reserved.runtime();Reg directory=directory(b,rt.context(),unknown),gate=directoryLock(b,directory),count=b.fresh(),linearCount=b.fresh();b.literal(count,0);b.literal(linearCount,0);
        Label refused=b.label("actor-owner-preflight-denied"),invalid=b.label("actor-owner-preflight-unknown"),done=b.label("actor-owner-preflight-ready");
        acquire(b,reserved.atomicGate());acquire(b,gate);
        OwnerGrant grant=R8NativeContainedRawCustody.prepare(b,directory,original,reserved.cellReceipts(),invalid);
        R8NativeOwnerForest.boundaryScope(b,rt,directory,grant,refused,invalid);
        R8NativeOwnerForest.externalScratchGeometry(b,directory,grant.forest(),reserved.cellReceipts(),CELL_STRIDE,invalid);
        R8NativeNestedLinearViews.geometry(b,directory,grant,reserved.cellReceipts(),invalid);
        var ordinaryGroup=R8NativeNestedBorrowGroup.begin(b,rt,directory,grant,R8NativeNestedBorrowGroup.material(grant),reserved.cellReceipts(),fixedGroupMaximum>0,invalid);
        var selectedTops=ownerAliases(b,directory,tops,refused,invalid);
        var discovered=R8NativeOwnerForest.visitExternalPlanLocked(b,env,rt,directory,R8NativeOwnerBoundary.roots(plans),grant,reserved.identities(),selectedTops,topAuthority,cell->{
            Label linear=b.label("actor-forest-stored-linear"),ordinary=b.label("actor-forest-stored-ordinary"),ready=b.label("actor-forest-stored-preflight-ready");
            b.branchZero(not(b,R8NativeNestedBorrowGroup.collect(b,env,rt,grant,ordinaryGroup,cell,refused,refused,invalid)),ready);
            b.branchZero(eq(b,cell.role(),b.literal(R8NativeOwnerForest.COPY_VIEW)),linear);typedCell(b,env,cell,(type,source)->{
            Reg row=receipt(b,reserved,count,refused);CellMaterial actual=Objects.requireNonNull(authority.forestSharedCell(b,spawn,reserved,cell,type,false,invalid));materialBinding(b,spawn,reserved,cell,actual,invalid);
            R8NativeArenaAllocator.reservedSharedViewDescriptor(b,actual.identities(),refused,invalid);
            distinctRange(b,reserved.cellReceipts(),count,reserved.identities(),actual.identities(),invalid);
            R8NativeNestedLinearViews.disjointRange(b,grant.forest().linearMaterial(),linearCount,actual.identities(),invalid);
            R8NativeArenaAllocator.stageSharedSpawnLocked(b,rt,directory,env,source,type,actual.grant(),refused,refused,invalid);
            List<Reg> values=fields(cell,actual);for(int i=0;i<values.size();i++)b.storeWord(row,8L*i,values.get(i));for(int i=values.size();i<CELL_WORDS;i++)b.storeWord(row,8L*i,b.literal(0));
            b.move(count,add(b,count,b.literal(1)));
            },ordinary);b.jump(ready);b.mark(ordinary);R8NativeOwnerForest.validateExternalNonownerLocked(b,rt,directory,grant,cell,refused,refused,invalid);b.jump(ready);
            b.mark(linear);R8NativeNestedLinearViews.typedCell(b,env,cell,(type,source)->R8NativeNestedLinearViews.stage(b,env,rt,directory,grant,reserved.atomicGate(),cell,type,source,null,true,linearCount,reserved.cellReceipts(),count,reserved.identities(),List.of(),refused,refused,refused,invalid),invalid);b.mark(ready);
        },refused,refused,refused,refused,invalid);
        if(!R8NativeNestedBorrowGroup.combined(ordinaryGroup)){
            R8NativeNestedBorrowGroup.disjointTop(b,directory,ordinaryGroup,selectedTops,refused,invalid);
            var groupProof=R8NativeNestedBorrowGroup.verifyPopulation(b,env,rt,directory,ordinaryGroup,reserved.identities(),reserved.cellReceipts(),count,grant.forest().linearMaterial(),linearCount,List.of(),null,refused,refused,invalid);
            R8NativeArenaAllocator.stageNestedBorrowGroupLocked(b,rt,directory,env,groupProof,refused,refused,invalid);
        }
        Reg totalViews=checkedAdd(b,count,linearCount,invalid),groupViews=ordinaryGroup==null?b.literal(0):ordinaryGroup.count();var descriptorTable=table(b,directory,"DescriptorHeader",invalid);atMost(b,checkedAdd(b,checkedAdd(b,descriptorTable.used(),discovered.successors(),invalid),checkedAdd(b,totalViews,groupViews,invalid),invalid),descriptorTable.capacity(),refused);
        // Aggregate slice and logical-view capacity is checked by the exact common actor allocation prefix.
        release(b,gate);release(b,reserved.atomicGate());b.jump(done);
        b.mark(refused);release(b,gate);release(b,reserved.atomicGate());b.jump(denied);
        b.mark(invalid);release(b,gate);release(b,reserved.atomicGate());b.jump(unknown);b.mark(done);
        return new Pending(plans,reserved,grant,count,linearCount,discovered.successors(),discovered.owners(),selectedTops,topAuthority,discovered.topAliases(),ordinaryGroup);
    }
    static void stageCombinedLocked(R8WordBuilder b,Environment env,Runtime rt,Reg directory,Pending pending,
                                     R8NativeFixedBorrowGroup.Range range,List<R8NativeNestedBorrowGroup.FixedSource> fixed,Reg atomicGate,Label denied,Label unknown){
        var group=pending.ordinaryGroup();if(!R8NativeNestedBorrowGroup.combined(group))throw invalid("Actual mixed actor group reservation required");
        var reservation=pending.reservation();equal(b,atomicGate,reservation.atomicGate(),unknown);equal(b,rt.arenaDirectory(),reservation.runtime().arenaDirectory(),unknown);
        var grant=pending.preparedGrant();R8NativeNestedBorrowGroup.appendFixed(b,env,rt,directory,grant,group,range,fixed,denied,denied,unknown);
        var proof=R8NativeNestedBorrowGroup.verifyPopulation(b,env,rt,directory,group,reservation.identities(),reservation.cellReceipts(),pending.cells(),grant.forest().linearMaterial(),pending.linearCells(),List.of(),null,denied,denied,unknown);
        R8NativeArenaAllocator.stageNestedBorrowGroupLocked(b,rt,directory,env,proof,denied,denied,unknown);R8NativeNestedBorrowGroup.bindFixedPredictions(b,group,denied,unknown);
    }
    private static void sameRegion(R8WordBuilder b,Region before,Region after,Label unknown){
        equal(b,before.base(),after.base(),unknown);equal(b,before.capacity(),after.capacity(),unknown);equal(b,before.extent(),after.extent(),unknown);equal(b,before.chargeId(),after.chargeId(),unknown);
    }
    static OwnerGrant withReceipts(OwnerGrant g,R8NativeOwnerForest.NonownerRebindAuthority nonowners){
        return withReceipts(g,nonowners,g.forest().linearRebind());
    }
    static OwnerGrant withReceipts(OwnerGrant g,R8NativeOwnerForest.NonownerRebindAuthority nonowners,R8NativeOwnerForest.LinearRebindAuthority linear){
        var f=g.forest();return new OwnerGrant(g.runDescriptor(),g.runLength(),g.scopeDescriptor(),g.scopeLength(),g.scopeKindTag(),g.recipientGeneration(),g.recipientActor(),g.recipientActorGeneration(),
            g.recipientScope(),g.recipientScopeKind(),g.recipientScopeIdentity(),g.recipientLifetime(),g.sourceActorGeneration(),g.sourceClock(),g.recipientClock(),g.handoffEvent(),g.boundaryIdentity(),g.authorityEvidence(),
            new R8NativeOwnerForest.Reservation(f.owners(),f.aliases(),f.rewrites(),f.permissions(),f.permissionCount(),nonowners,f.movingNonowners(),f.linearMaterial(),linear,f.rawMaterial(),f.rawPlan()));
    }
    static R8NativeOwnerForest.NonownerRebindGrant lookupReceipt(R8WordBuilder b,Region receipts,Reg count,Runtime rt,OwnerGrant g,Reg observation,Reg cell,Reg descriptor,Reg type,Label unavailable,Label unknown){
        Reg i=b.fresh(),found=b.fresh();b.literal(i,0);b.literal(found,0);Label scan=b.label("actor-owner-share-receipt-scan"),next=b.label("actor-owner-share-receipt-next"),done=b.label("actor-owner-share-receipt-ready");
        b.mark(scan);b.branchZero(ult(b,i,count),done);Reg row=receipt(b,receipts,i,unknown);b.branchZero(eq(b,loadWord(b,row,0),cell),next);
        constant(b,found,0,unknown);b.move(found,row);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,found,unavailable);
        equal(b,loadWord(b,found,8),descriptor,unknown);equal(b,loadWord(b,found,16),type,unknown);Reg target=loadWord(b,found,TARGET),lease=loadWord(b,found,LEASE),evidence=loadWord(b,found,EVENT);nonzero(b,target,unknown);nonzero(b,lease,unknown);equal(b,evidence,observation,unknown);nonzero(b,evidence,unknown);
        return new R8NativeOwnerForest.NonownerRebindGrant(cell,descriptor,target,type,rt.actor(),rt.scope(),loadWord(b,found,40),g.recipientActor(),g.recipientActorGeneration(),g.recipientScope(),lease,g.handoffEvent(),loadWord(b,found,96),evidence);
    }
    static R8NativeOwnerForest.NonownerRebindAuthority combinedCopyReceipts(Environment env,OwnerGrant original,Region receipts,Reg count,Runtime source,Reg observation){
        return (b,directory,cell,descriptor,type,grant,unavailable,invalid)->{
            Reg qualified=b.fresh();b.literal(qualified,0);for(Type shared:sharedTypes(env))b.move(qualified,binary(b,"OR",qualified,eq(b,type,env.index(b,shared))));
            List<Reg> result=new java.util.ArrayList<>();for(int i=0;i<11;i++)result.add(b.fresh());Label ordinary=b.label("forest-copy-receipt-ordinary"),ready=b.label("forest-copy-receipt-ready");
            b.branchZero(qualified,ordinary);if(receipts==null)b.jump(unavailable);else copyReceipt(b,result,lookupReceipt(b,receipts,count,source,grant,observation,cell,descriptor,type,unavailable,invalid));b.jump(ready);
            b.mark(ordinary);var fallback=original.forest().nonowners();if(fallback==null)b.jump(unavailable);else{
                var actual=Objects.requireNonNull(fallback.lookup(b,directory,cell,descriptor,type,original,unavailable,invalid));equal(b,actual.cell(),cell,invalid);equal(b,actual.sourceDescriptor(),descriptor,invalid);equal(b,actual.typeIndex(),type,invalid);copyReceipt(b,result,actual);
            }b.mark(ready);
            return new R8NativeOwnerForest.NonownerRebindGrant(cell,descriptor,result.get(0),type,result.get(1),result.get(2),result.get(3),result.get(4),result.get(5),result.get(6),result.get(7),result.get(8),result.get(9),result.get(10));
        };
    }
    private static void copyReceipt(R8WordBuilder b,List<Reg> result,R8NativeOwnerForest.NonownerRebindGrant actual){
        List<Reg> values=List.of(actual.targetDescriptor(),actual.sourceActor(),actual.sourceScope(),actual.sourceLease(),actual.recipientActor(),actual.recipientActorGeneration(),actual.recipientScope(),actual.recipientLease(),actual.handoffEvent(),actual.authorityEvidence(),actual.leaseEvidence());
        for(int i=0;i<values.size();i++)b.move(result.get(i),values.get(i));
    }
    private static OwnerGrant observeStartLocked(R8WordBuilder b,Environment env,R8NativeActorServices.Spawn spawn,R8NativeActorServices.Runtime authority,Pending pending,R8NativeActorServices.StartProof start,Reg directory,Reg event,Reg clock,Label unknown){
        Reservation reservation=pending.reservation();OwnerGrant before=reservation.pending(),observed=Objects.requireNonNull(authority.startedOwnerArguments(b,spawn,reservation,event,clock,unknown));binding(b,env,spawn,reservation,observed,unknown);
        equal(b,observed.handoffEvent(),event,unknown);equal(b,observed.sourceClock(),clock,unknown);constant(b,observed.recipientClock(),0,unknown);
        for(var pair:List.of(List.of(before.recipientScopeKind(),observed.recipientScopeKind()),List.of(before.recipientScopeIdentity(),observed.recipientScopeIdentity()),List.of(before.authorityEvidence(),observed.authorityEvidence()),List.of(before.boundaryIdentity(),observed.boundaryIdentity()),List.of(before.forest().permissionCount(),observed.forest().permissionCount())))equal(b,pair.get(0),pair.get(1),unknown);
        var f=before.forest();var actual=observed.forest();sameRegion(b,f.owners(),actual.owners(),unknown);sameRegion(b,f.aliases(),actual.aliases(),unknown);sameRegion(b,f.rewrites(),actual.rewrites(),unknown);sameRegion(b,f.permissions(),actual.permissions(),unknown);
        if((f.linearMaterial()==null)!=(actual.linearMaterial()==null))throw invalid("Nested linear reservation population changed at actor start");
        if(f.linearMaterial()!=null)sameRegion(b,f.linearMaterial().receipts(),actual.linearMaterial().receipts(),unknown);
        R8NativeNestedBorrowGroup.sameMaterial(b,R8NativeNestedBorrowGroup.material(before),R8NativeNestedBorrowGroup.material(observed),unknown);
        Runtime rt=reservation.runtime();start.verifyOwner(b,rt,directory,observed,unknown);OwnerGrant grant=R8NativeContainedRawCustody.observe(b,directory,observed,pending.preparedGrant(),event,reservation.cellReceipts(),unknown);
        R8NativeOwnerForest.externalScratchGeometry(b,directory,actual,reservation.cellReceipts(),CELL_STRIDE,unknown);R8NativeNestedLinearViews.geometry(b,directory,grant,reservation.cellReceipts(),unknown);return grant;
    }
    /** Rediscover the full external cell population before the common START prefix's first publication. */
    static StartObservation previewMetadataLocked(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,R8NativeActorServices.Runtime authority,Pending pending,
                              R8NativeActorLoanTransport.Pending references,Runtime runtime,Reg directory,R8NativeActorMetadataPrefix.State state,R8NativeActorServices.StartProof start,Reg event,Reg clock,Label grow,Label unknown){
        if(pending==null)return null;Environment env=request.environment();var reservation=pending.reservation();Runtime rt=reservation.runtime();
        OwnerGrant grant=start==null?pending.preparedGrant():observeStartLocked(b,env,spawn,authority,pending,start,directory,event,clock,unknown);
        var group=pending.ordinaryGroup();var actualGroup=R8NativeNestedBorrowGroup.material(grant);
        if(group!=null){R8NativeNestedBorrowGroup.geometry(b,rt,directory,grant,actualGroup,reservation.cellReceipts(),unknown);
            for(boolean controls:List.of(false,true))R8NativeNestedBorrowGroup.previewMembers(b,env,directory,group,controls,member->R8NativeActorMetadataPrefix.preview(b,state,runtime,directory,member.value().type(),member.value().single(),env.index(b,member.value().type()),member.actor(),member.scope(),member.lease(),member.identities(),grow,unknown),unknown);
        }
        Reg cursor=b.literal(0),linearCursor=b.literal(0),previous=b.literal(0);var discovered=R8NativeOwnerForest.visitExternalPlanLocked(b,env,rt,directory,R8NativeOwnerBoundary.roots(pending.plans()),grant,reservation.identities(),pending.topInputs(),pending.topAuthority(),cell->{
            Reg selected=start==null?not(b,eq(b,R8NativeNestedBorrowGroup.retainedCell(b,group,cell.cellId(),unknown),b.literal(0))):R8NativeNestedBorrowGroup.observe(b,env,rt,grant,group,actualGroup,cell,event,unknown);
            Label linear=b.label("spawn-prefix-nested-linear"),ordinary=b.label("spawn-prefix-nested-ordinary"),ready=b.label("spawn-prefix-nested-ready");b.branchZero(not(b,selected),ready);
            b.branchZero(eq(b,cell.role(),b.literal(R8NativeOwnerForest.COPY_VIEW)),linear);typedCell(b,env,cell,(type,source)->{
                require(b,ult(b,cursor,pending.cells()),unknown);IdentityRange range=previewRange(b,reservation.cellReceipts(),cursor,cell,unknown);
                if(start!=null){Reg row=receipt(b,reservation,cursor,unknown);CellMaterial material=Objects.requireNonNull(authority.forestSharedCell(b,spawn,reservation,cell,type,true,unknown));materialBinding(b,spawn,reservation,cell,material,unknown);List<Reg> fields=fields(cell,material);for(int i=0;i<fields.size();i++)equal(b,loadWord(b,row,8L*i),fields.get(i),unknown);
                    start.verify(b,rt,directory,material.grant(),unknown);R8NativeArenaAllocator.stageSharedSpawnLocked(b,rt,directory,env,source,type,material.grant(),unknown,unknown,unknown);}
                require(b,ult(b,previous,cell.cellId()),unknown);b.move(previous,cell.cellId());R8NativeActorMetadataPrefix.preview(b,state,runtime,directory,type,source.single(),cell.typeIndex(),spawn.actorId(),spawn.actorScope(),cell.sourceLease(),range,grow,unknown);b.move(cursor,checkedAdd(b,cursor,b.literal(1),unknown));
            },ordinary);b.jump(ready);b.mark(ordinary);R8NativeOwnerForest.validateExternalNonownerLocked(b,rt,directory,grant,cell,unknown,unknown,unknown);b.jump(ready);
            b.mark(linear);R8NativeNestedLinearViews.typedCell(b,env,cell,(type,source)->{
                require(b,ult(b,linearCursor,pending.linearCells()),unknown);var material=grant.forest().linearMaterial();if(material==null){b.jump(unknown);return;}
                var exact=start==null?R8NativeNestedLinearViews.previewRange(b,material,linearCursor,cell,unknown):R8NativeNestedLinearViews.reobserveSpawnMetadataLocked(b,env,rt,directory,grant,reservation.atomicGate(),cell,type,source,linearCursor,start,unknown);
                require(b,ult(b,previous,cell.cellId()),unknown);b.move(previous,cell.cellId());R8NativeActorMetadataPrefix.preview(b,state,runtime,directory,type,source.single(),cell.typeIndex(),spawn.actorId(),spawn.actorScope(),exact.recipientLease(),exact.identities(),grow,unknown);b.move(linearCursor,checkedAdd(b,linearCursor,b.literal(1),unknown));
            },unknown);b.mark(ready);
        },grow,grow,grow,grow,unknown);
        equal(b,cursor,pending.cells(),unknown);equal(b,linearCursor,pending.linearCells(),unknown);equal(b,discovered.owners(),pending.ownersCount(),unknown);equal(b,discovered.successors(),pending.successors(),unknown);R8NativeOwnerForest.compareTopAliases(b,pending.topAliases(),discovered.topAliases(),unknown);
        R8NativeNestedBorrowGroup.Proof proof=null;
        if(start!=null&&group!=null){
            if(R8NativeNestedBorrowGroup.combined(group)){
                if(references==null||references.mixed()!=group)throw invalid("Actual mixed actor reference reservation missing at START");
                equal(b,references.reservation().atomicGate(),reservation.atomicGate(),unknown);
                R8NativeActorLoanTransport.reobserveGroupLocked(b,request,spawn,authority,references,directory,start,event,clock,unknown);
                R8NativeNestedBorrowGroup.observeFixed(b,env,rt,directory,grant,group,event,unknown);
            }
            proof=R8NativeNestedBorrowGroup.verifyPopulation(b,env,rt,directory,group,reservation.identities(),reservation.cellReceipts(),pending.cells(),grant.forest().linearMaterial(),pending.linearCells(),List.of(),event,unknown,unknown,unknown);
            R8NativeArenaAllocator.stageNestedBorrowGroupLocked(b,rt,directory,env,proof,true,unknown,unknown,unknown);
        }
        return new StartObservation(grant,proof);
    }
    static Publication commitLocked(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,R8NativeActorServices.Runtime authority,Pending pending,
                              StartObservation observed,R8NativeActorServices.StartProof start,Reg event,List<Slot> handed,Reg directory,Label failed){
        if(pending==null)return null;if(observed==null)throw invalid("Actual gated actor owner observation required");Environment env=request.environment();Reservation reservation=pending.reservation();Runtime rt=reservation.runtime();OwnerGrant grant=observed.grant(),externalGrant=grant;var group=pending.ordinaryGroup();var actual=grant.forest();Reg cursor=b.literal(0),linearCursor=b.literal(0);
        if(group!=null){
            R8NativeArenaAllocator.publishNestedBorrowGroupLocked(b,rt,directory,env,Objects.requireNonNull(observed.groupProof()),grant,event,failed);
            R8NativeNestedBorrowGroup.bindFixedPublished(b,group,event,failed);
            externalGrant=withReceipts(grant,grant.forest().nonowners(),R8NativeNestedBorrowGroup.retained(group,event,null));
        }
        var discovered=R8NativeOwnerForest.visitExternalPlanLocked(b,env,rt,directory,R8NativeOwnerBoundary.roots(pending.plans()),externalGrant,reservation.identities(),pending.topInputs(),pending.topAuthority(),group!=null,cell->{
            Label linear=b.label("actor-forest-publish-linear"),ordinary=b.label("actor-forest-publish-ordinary"),ready=b.label("actor-forest-publish-cell-ready");
            b.branchZero(eq(b,cell.role(),b.literal(R8NativeOwnerForest.COPY_VIEW)),linear);typedCell(b,env,cell,(type,source)->{
            require(b,ult(b,cursor,pending.cells()),failed);Reg row=receipt(b,reservation,cursor,failed);CellMaterial material=Objects.requireNonNull(authority.forestSharedCell(b,spawn,reservation,cell,type,true,failed));materialBinding(b,spawn,reservation,cell,material,failed);
            List<Reg> fields=fields(cell,material);for(int i=0;i<fields.size();i++)equal(b,loadWord(b,row,8L*i),fields.get(i),failed);
            var share=R8NativeArenaAllocator.sharedSpawnLocked(b,rt,directory,env,source,type,material.grant(),start,material.identities(),failed,failed,failed,failed);
            equal(b,share.allocationId(),cell.allocationId(),failed);equal(b,share.generation(),cell.generation(),failed);nonzero(b,share.descriptorId(),failed);nonzero(b,share.leaseId(),failed);
            b.storeWord(row,TARGET,share.descriptorId());b.storeWord(row,LEASE,share.leaseId());b.storeWord(row,EVENT,event);b.move(cursor,add(b,cursor,b.literal(1)));
            },ordinary);b.jump(ready);b.mark(ordinary);R8NativeOwnerForest.validateExternalNonownerLocked(b,rt,directory,grant,cell,failed,failed,failed);b.jump(ready);
            b.mark(linear);R8NativeNestedLinearViews.typedCell(b,env,cell,(type,source)->R8NativeNestedLinearViews.publish(b,env,rt,directory,grant,reservation.atomicGate(),cell,type,source,null,start,linearCursor,pending.linearCells(),event,failed),failed);b.mark(ready);
        },failed,failed,failed,failed,failed);equal(b,cursor,pending.cells(),failed);equal(b,linearCursor,pending.linearCells(),failed);equal(b,discovered.owners(),pending.ownersCount(),failed);equal(b,discovered.successors(),pending.successors(),failed);R8NativeOwnerForest.compareTopAliases(b,pending.topAliases(),discovered.topAliases(),failed);
        OwnerGrant exact=withReceipts(grant,combinedCopyReceipts(env,grant,reservation.cellReceipts(),pending.cells(),rt,event),R8NativeNestedBorrowGroup.retained(group,event,R8NativeNestedLinearViews.retained(actual.linearMaterial(),pending.linearCells(),event)));
        var forest=R8NativeOwnerForest.stageLocked(b,env,rt,directory,R8NativeOwnerBoundary.roots(pending.plans()),exact,reservation.identities(),false,pending.topInputs(),pending.topAuthority(),failed,failed,failed,failed,failed);
        R8NativeOwnerForest.compareTopAliases(b,pending.topAliases(),forest.topAliases(),failed);equal(b,forest.observation().owners(),pending.ownersCount(),failed);
        List<Slot> arguments=R8NativeOwnerBoundary.replace(b,env.graph(),pending.plans(),handed,forest,failed);arguments=R8NativeOwnerForest.replaceTop(b,env,arguments,forest.topAliases(),failed);R8NativeOwnerForest.commitLocked(b,forest);
        R8NativeNestedBorrowGroup.verifyPublishedPopulation(b,directory,group,event,failed);
        return new Publication(pending,forest,arguments);
    }
}
