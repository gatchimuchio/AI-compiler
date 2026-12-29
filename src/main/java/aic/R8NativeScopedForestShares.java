package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorOwnerTransport.CellMaterial;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.OwnerGrant;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeOwnerForest.ExternalCell;
import aic.R8NativeOwnerForest.NonownerRebindGrant;
import aic.R8NativeRaceLowering.Region;
import aic.R8TypedCore.Type;
import java.util.ArrayList;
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
                   Reg atomicGate,Material material,R8NativeSharedTransport.ScopeAdmission admission,Reg owners,Reg cells,List<Reg> replacements){Pending{roots=List.copyOf(roots);replacements=List.copyOf(replacements);}}
    private static void binding(R8WordBuilder b,Runtime source,OwnerGrant owner,Reg atomic,ExternalCell cell,CellMaterial material,Label unknown){
        var grant=material.grant();equal(b,grant.sourceDescriptor(),cell.sourceDescriptor(),unknown);equal(b,grant.sourceType(),cell.typeIndex(),unknown);equal(b,grant.targetType(),cell.typeIndex(),unknown);
        equal(b,grant.sourceUse().atomicGate(),atomic,unknown);equal(b,grant.sourceUse().actorGeneration(),owner.sourceActorGeneration(),unknown);equal(b,grant.recipientActor(),source.actor(),unknown);
        equal(b,grant.recipientActor(),owner.recipientActor(),unknown);equal(b,grant.recipientActorGeneration(),owner.recipientActorGeneration(),unknown);equal(b,grant.recipientScope(),owner.recipientScope(),unknown);
        equal(b,grant.recipientScopeKind(),owner.recipientScopeKind(),unknown);equal(b,grant.recipientScopeIdentity(),owner.recipientScopeIdentity(),unknown);equal(b,grant.recipientLifetime(),owner.recipientLifetime(),unknown);
        equal(b,grant.boundaryIdentity(),owner.boundaryIdentity(),unknown);equal(b,grant.authorityEvidence(),owner.authorityEvidence(),unknown);nonzero(b,material.evidence(),unknown);
        for(Reg unused:List.of(grant.handoffEvent(),grant.sourceClock(),grant.recipientClock()))constant(b,unused,0,unknown);
    }
    /** Must run before any view/owner mutation and under atomic-domain gate then directory gate. */
    static Pending stageLocked(R8WordBuilder b,Environment env,Runtime source,Reg directory,List<R8NativeOwnerForest.Root> roots,OwnerGrant grant,IdentityRange identities,
                               Reg atomicGate,Material material,R8NativeSharedTransport.ScopeAdmission admission,Label grow,Label denied,Label unavailable,Label invalid){
        return stageLocked(b,env,source,directory,roots,grant,identities,atomicGate,material,admission,List.of(),grow,denied,unavailable,invalid);
    }
    static Pending stageLocked(R8WordBuilder b,Environment env,Runtime source,Reg directory,List<R8NativeOwnerForest.Root> roots,OwnerGrant grant,IdentityRange identities,
                               Reg atomicGate,Material material,R8NativeSharedTransport.ScopeAdmission admission,List<ActiveRange> excluded,Label grow,Label denied,Label unavailable,Label invalid){
        equal(b,source.actor(),grant.recipientActor(),denied);equal(b,grant.sourceActorGeneration(),grant.recipientActorGeneration(),denied);pointer(b,atomicGate,4,invalid);
        equal(b,source.actor(),env.actor(),invalid);equal(b,source.scope(),env.scope(),invalid);R8NativeOwnerForest.boundaryScope(b,source,directory,grant,denied,invalid);
        if(material!=null)R8NativeOwnerForest.externalScratchGeometry(b,directory,grant.forest(),material.receipts(),CELL_STRIDE,invalid);
        Reg cells=b.fresh();b.literal(cells,0);
        var discovered=R8NativeOwnerForest.visitExternalPlanLocked(b,source,directory,roots,grant,identities,cell->{
            Label ordinary=b.label("scoped-forest-ordinary-external"),done=b.label("scoped-forest-external-preflight-done");
            typedCell(b,env,cell,(type,value)->{
                if(material==null||admission==null){b.jump(unavailable);return;}
                Reg row=receipt(b,material.receipts(),cells,grow);CellMaterial actual=Objects.requireNonNull(material.authority().material(b,cell,type,false,invalid));binding(b,source,grant,atomicGate,cell,actual,invalid);
                R8NativeArenaAllocator.reservedSharedViewDescriptor(b,actual.identities(),grow,invalid);
                distinctRange(b,material.receipts(),cells,identities,actual.identities(),invalid);
                ActiveRange nested=new ActiveRange(b.literal(1),actual.identities());for(ActiveRange range:excluded)disjoint(b,nested,range,invalid);
                R8NativeArenaAllocator.stageSharedScopedLocked(b,source,directory,env,value,type,actual.grant(),admission,denied,denied,invalid);
                List<Reg> values=fields(cell,actual);for(int i=0;i<values.size();i++)b.storeWord(row,8L*i,values.get(i));for(int i=values.size();i<CELL_WORDS;i++)b.storeWord(row,8L*i,b.literal(0));
                b.move(cells,add(b,cells,b.literal(1)));
            },ordinary);b.jump(done);b.mark(ordinary);R8NativeOwnerForest.validateExternalNonownerLocked(b,source,directory,grant,cell,unavailable,denied,invalid);b.mark(done);
        },grow,denied,denied,unavailable,invalid);
        var descriptors=table(b,directory,"DescriptorHeader",invalid);atMost(b,checkedAdd(b,checkedAdd(b,descriptors.used(),discovered.successors(),invalid),cells,invalid),descriptors.capacity(),grow);
        var slices=table(b,directory,"SliceDescriptor",invalid);atMost(b,checkedAdd(b,slices.used(),checkedMultiply(b,cells,5,invalid),invalid),slices.capacity(),grow);
        return new Pending(env,source,directory,roots,grant,identities,atomicGate,material,admission,discovered.owners(),cells,discovered.replacements());
    }
    /** Once an actual local boundary observation exists, create each staged view. Every failure now holds UNKNOWN. */
    static OwnerGrant publishLocked(R8WordBuilder b,Pending pending,Reg actualBoundaryObservation,Label unknown){
        nonzero(b,actualBoundaryObservation,unknown);if(pending.material()==null)return pending.grant();
        var env=pending.env();var source=pending.source();var directory=pending.directory();var grant=pending.grant();var material=pending.material();Reg cursor=b.fresh();b.literal(cursor,0);
        R8NativeOwnerForest.externalScratchGeometry(b,directory,grant.forest(),material.receipts(),CELL_STRIDE,unknown);
        var discovered=R8NativeOwnerForest.visitExternalPlanLocked(b,source,directory,pending.roots(),grant,pending.identities(),cell->{
            Label ordinary=b.label("scoped-forest-external-skip-ordinary");typedCell(b,env,cell,(type,value)->{
                require(b,ult(b,cursor,pending.cells()),unknown);Reg row=receipt(b,material.receipts(),cursor,unknown);
                CellMaterial actual=Objects.requireNonNull(material.authority().material(b,cell,type,true,unknown));binding(b,source,grant,pending.atomicGate(),cell,actual,unknown);
                List<Reg> values=fields(cell,actual);for(int i=0;i<values.size();i++)equal(b,loadWord(b,row,8L*i),values.get(i),unknown);
                if(pending.admission()==null){b.jump(unknown);return;}
                var published=R8NativeArenaAllocator.sharedScopedLocked(b,source,directory,env,value,type,actual.grant(),pending.admission(),actual.identities(),unknown,unknown,unknown,unknown);
                equal(b,published.allocationId(),cell.allocationId(),unknown);equal(b,published.generation(),cell.generation(),unknown);nonzero(b,published.descriptorId(),unknown);nonzero(b,published.leaseId(),unknown);
                b.storeWord(row,TARGET,published.descriptorId());b.storeWord(row,LEASE,published.leaseId());b.storeWord(row,EVENT,actualBoundaryObservation);b.move(cursor,add(b,cursor,b.literal(1)));
            },ordinary);b.mark(ordinary);
        },unknown,unknown,unknown,unknown,unknown);
        equal(b,cursor,pending.cells(),unknown);equal(b,discovered.owners(),pending.owners(),unknown);
        if(discovered.replacements().size()!=pending.replacements().size())throw invalid("Scoped owner root population differs after observation");
        for(int i=0;i<discovered.replacements().size();i++)equal(b,discovered.replacements().get(i),pending.replacements().get(i),unknown);
        return withReceipts(grant,(builder,dir,cell,descriptor,type,owner,unavailable,invalid)->{
            Reg shared=builder.literal(0);for(Type qualified:sharedTypes(env))builder.move(shared,binary(builder,"OR",shared,eq(builder,type,env.index(builder,qualified))));
            List<Reg> merged=new ArrayList<>();for(int i=0;i<11;i++)merged.add(builder.fresh());Label ordinary=builder.label("scoped-forest-rebind-ordinary"),done=builder.label("scoped-forest-rebind-ready");
            builder.branchZero(shared,ordinary);NonownerRebindGrant actual=lookupReceipt(builder,material.receipts(),pending.cells(),source,owner,actualBoundaryObservation,cell,descriptor,type,unavailable,invalid);assign(builder,merged,actual);builder.jump(done);
            builder.mark(ordinary);var fallback=grant.forest().nonowners();if(fallback==null)builder.jump(unavailable);else{
                NonownerRebindGrant ordinaryGrant=Objects.requireNonNull(fallback.lookup(builder,dir,cell,descriptor,type,grant,unavailable,invalid));
                equal(builder,ordinaryGrant.cell(),cell,invalid);equal(builder,ordinaryGrant.sourceDescriptor(),descriptor,invalid);equal(builder,ordinaryGrant.typeIndex(),type,invalid);assign(builder,merged,ordinaryGrant);
            }builder.mark(done);
            return new NonownerRebindGrant(cell,descriptor,merged.get(0),type,merged.get(1),merged.get(2),merged.get(3),merged.get(4),merged.get(5),merged.get(6),merged.get(7),merged.get(8),merged.get(9),merged.get(10));
        });
    }
    private static void assign(R8WordBuilder b,List<Reg> words,NonownerRebindGrant actual){
        List<Reg> values=List.of(actual.targetDescriptor(),actual.sourceActor(),actual.sourceScope(),actual.sourceLease(),actual.recipientActor(),actual.recipientActorGeneration(),actual.recipientScope(),actual.recipientLease(),actual.handoffEvent(),actual.authorityEvidence(),actual.leaseEvidence());
        for(int i=0;i<values.size();i++)b.move(words.get(i),values.get(i));
    }
}
