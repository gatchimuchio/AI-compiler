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
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Independently discovered linear stored references whose referent is outside a moving owner forest. */
final class R8NativeNestedLinearViews {
    private static final int MATERIAL_WORDS=43,PREDICTED=43*8,TARGET=44*8,LEASE=45*8,PATH=46*8,VIEW=47*8,OBSERVATION=48*8,HANDOFF=49*8;
    static final int STRIDE=50*8;
    private static final int FIRST=30*8,END=31*8;
    record Grant(ExternalCell cell,Reg sourceActor,Reg sourceScope,Reg sourceGeneration,Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,
                 Reg boundaryIdentity,Reg authorityEvidence,Reg scopeEvidence,Reg lifetimeEvidence,Reg leaseEvidence,Reg recipientLease,IdentityRange identities,Reg evidence,
                 SharedTransportGrant shared,R8NativeStorageCustody.ReceiptBinding storageBinding){}
    interface Authority {Grant material(R8WordBuilder b,ExternalCell cell,Type type,OwnerGrant owner,boolean retained,Label unknown);}
    record Material(Region receipts,Authority authority,R8NativeNestedBorrowGroup.Material group){
        Material{Objects.requireNonNull(receipts);Objects.requireNonNull(authority);}
        Material(Region receipts,Authority authority){this(receipts,authority,null);}
    }
    interface TypedAction {void apply(Type type,ValueShape value);}
    private R8NativeNestedLinearViews(){}
    static void typedCell(R8WordBuilder b,Environment env,ExternalCell cell,TypedAction action,Label denied){
        Label done=b.label("nested-linear-type-ready");
        for(Type type:env.graph().types().values())if(type.kind()==TypeKind.REFERENCE&&type.linear()&&!"OWNER".equals(type.field("ownership"))&&env.nativeTypeIndices().containsKey(type.id())){
            Label next=b.label("nested-linear-type-next");b.branchZero(eq(b,cell.typeIndex(),env.index(b,type)),next);
            action.apply(type,new ValueShape(type,List.of(new Piece(cell.sourceDescriptor(),0,64,List.of()))));b.jump(done);b.mark(next);
        }b.jump(denied);b.mark(done);
    }
    private static List<Reg> snapshot(ExternalCell cell){return List.of(cell.cellId(),cell.sourceDescriptor(),cell.typeIndex(),cell.allocationId(),cell.generation(),cell.sourceLease(),cell.containerAllocation(),cell.containerGeneration(),cell.pathSlice(),cell.lower(),cell.upper(),cell.role(),cell.referenceOffset(),cell.referenceLower(),cell.referenceUpper(),cell.rights(),cell.lifetime());}
    private static boolean shared(Type type){return Set.of("ATOMIC","MUTEX_PROTECTED").contains(type.field("access_mode"));}
    private static boolean control(Type type){return "SHARED_SYNC".equals(type.field("ownership"));}
    private static Reg row(R8WordBuilder b,Material material,Reg index,Label invalid){require(b,ult(b,index,material.receipts().capacity()),invalid);return checkedAdd(b,material.receipts().base(),checkedMultiply(b,index,STRIDE,invalid),invalid);}
    static void geometry(R8WordBuilder b,Reg directory,OwnerGrant owner,Region copied,Label invalid){
        Material material=owner.forest().linearMaterial();if(material==null)return;
        R8NativeOwnerForest.externalScratchGeometry(b,directory,owner.forest(),material.receipts(),STRIDE,invalid);
        if(copied!=null){Region linear=material.receipts();Label done=b.label("nested-linear-receipt-scratch-disjoint");b.branchZero(copied.extent(),done);b.branchZero(linear.extent(),done);
            constant(b,and(b,ult(b,linear.base(),checkedAdd(b,copied.base(),copied.extent(),invalid)),ult(b,copied.base(),checkedAdd(b,linear.base(),linear.extent(),invalid))),0,invalid);b.mark(done);}
    }
    private static List<Reg> fields(R8WordBuilder b,ExternalCell cell,Grant actual,Type type){
        List<Reg> fields=new ArrayList<>(snapshot(cell));fields.addAll(List.of(actual.sourceActor(),actual.sourceScope(),actual.sourceGeneration(),actual.recipientActor(),actual.recipientGeneration(),actual.recipientScope(),actual.recipientLifetime(),actual.boundaryIdentity(),actual.authorityEvidence(),actual.scopeEvidence(),actual.lifetimeEvidence(),actual.leaseEvidence(),actual.recipientLease(),actual.identities().cursor(),actual.identities().end(),actual.evidence()));
        if(shared(type)){var g=actual.shared();var use=g.sourceUse();fields.addAll(List.of(use.atomicGate(),use.actorGeneration(),use.sharedScopeId(),use.syncBindingId(),use.authorityEvidence(),g.sourceClock(),g.recipientClock(),g.handoffEvent(),g.recipientScopeKind(),g.recipientScopeIdentity()));}
        else for(int i=0;i<10;i++)fields.add(b.literal(0));
        if(fields.size()!=MATERIAL_WORDS)throw invalid("Nested linear receipt field population differs");return fields;
    }
    private static void binding(R8WordBuilder b,Runtime source,OwnerGrant owner,Reg atomic,ExternalCell cell,Type type,Grant actual,boolean spawn,Label invalid){
        List<Reg> old=snapshot(cell),echo=snapshot(actual.cell());for(int i=0;i<old.size();i++)equal(b,old.get(i),echo.get(i),invalid);
        List<Reg> found=List.of(actual.sourceActor(),actual.sourceScope(),actual.sourceGeneration(),actual.recipientActor(),actual.recipientGeneration(),actual.recipientScope(),actual.recipientLifetime(),actual.boundaryIdentity(),actual.authorityEvidence());
        List<Reg> expected=List.of(source.actor(),source.scope(),owner.sourceActorGeneration(),owner.recipientActor(),owner.recipientActorGeneration(),owner.recipientScope(),owner.recipientLifetime(),owner.boundaryIdentity(),owner.authorityEvidence());
        for(int i=0;i<found.size();i++)equal(b,found.get(i),expected.get(i),invalid);for(Reg evidence:List.of(actual.scopeEvidence(),actual.lifetimeEvidence(),actual.leaseEvidence(),actual.evidence()))nonzero(b,evidence,invalid);
        if(shared(type)){
            if(atomic==null||actual.shared()==null)throw invalid("Exact shared linear material and atomic gate required");var g=actual.shared();var use=g.sourceUse();
            equal(b,g.sourceDescriptor(),cell.sourceDescriptor(),invalid);equal(b,g.sourceType(),cell.typeIndex(),invalid);equal(b,g.targetType(),cell.typeIndex(),invalid);equal(b,actual.recipientLease(),cell.sourceLease(),invalid);
            List<Reg> values=List.of(use.atomicGate(),use.actorGeneration(),g.recipientActor(),g.recipientActorGeneration(),g.recipientScope(),g.recipientScopeKind(),g.recipientScopeIdentity(),g.recipientLifetime(),g.boundaryIdentity(),g.authorityEvidence());
            List<Reg> bindings=List.of(atomic,owner.sourceActorGeneration(),owner.recipientActor(),owner.recipientActorGeneration(),owner.recipientScope(),owner.recipientScopeKind(),owner.recipientScopeIdentity(),owner.recipientLifetime(),owner.boundaryIdentity(),owner.authorityEvidence());
            for(int i=0;i<values.size();i++)equal(b,values.get(i),bindings.get(i),invalid);
            if(use.initial()!=null)throw invalid("Nested linear handoff retains existing atomic locations");if(spawn)for(Reg absent:List.of(g.sourceClock(),g.recipientClock(),g.handoffEvent()))constant(b,absent,0,invalid);
        }else if(actual.shared()!=null)throw invalid("Ordinary linear reference cannot acquire shared authority");
    }
    static Reg previewCellId(R8WordBuilder b,Material material,Reg index,Label unknown){return loadWord(b,row(b,material,index,unknown),0);}
    static R8NativeActorMetadataPrefix.Stored previewStored(R8WordBuilder b,Reg directory,Material material,Reg index,Label unknown){
        Reg row=row(b,material,index,unknown);var cell=R8NativeActorMetadataPrefix.currentCell(b,directory,loadWord(b,row,0),loadWord(b,row,8),loadWord(b,row,16),loadWord(b,row,11*8L),unknown);var actual=previewRange(b,material,index,cell,unknown);
        return new R8NativeActorMetadataPrefix.Stored(cell,actual.recipientLease(),actual.identities());
    }
    /** Actual ordered staged linear receipt, reused only for the physical metadata prefix simulation. */
    record Preview(IdentityRange identities,Reg recipientLease){}
    static Preview previewRange(R8WordBuilder b,Material material,Reg index,ExternalCell cell,Label unknown){
        Reg receipt=row(b,material,index,unknown);List<Reg> expected=snapshot(cell);
        for(int i=0;i<expected.size();i++)equal(b,loadWord(b,receipt,i*8L),expected.get(i),unknown);
        return new Preview(new IdentityRange(loadWord(b,receipt,FIRST),loadWord(b,receipt,END)),loadWord(b,receipt,29*8L));
    }
    /** Independently confirm the actual gated START material before any of the common prefix publishers can mutate it. */
    static Preview reobserveSpawnMetadataLocked(R8WordBuilder b,Environment env,Runtime source,Reg directory,OwnerGrant owner,Reg atomic,ExternalCell cell,Type type,ValueShape value,
                                                Reg index,R8NativeActorServices.StartProof start,Label unknown){
        Material material=owner.forest().linearMaterial();if(material==null){b.jump(unknown);return new Preview(new IdentityRange(b.literal(0),b.literal(0)),b.literal(0));}
        Preview exact=previewRange(b,material,index,cell,unknown);Grant actual=Objects.requireNonNull(material.authority().material(b,cell,type,owner,true,unknown));binding(b,source,owner,atomic,cell,type,actual,true,unknown);
        Reg receipt=row(b,material,index,unknown);List<Reg> observed=fields(b,cell,actual,type);for(int i=0;i<observed.size();i++)equal(b,loadWord(b,receipt,8L*i),observed.get(i),unknown);
        Reg storedCell=lookup(b,table(b,directory,"TypedCellRecord",unknown),cell.cellId(),unknown);
        if(shared(type)){
            start.verify(b,source,directory,actual.shared(),unknown);
            if(control(type))R8NativeArenaAllocator.stageSharedSpawnControlMoveLocked(b,source,directory,env,value,type,actual.shared(),storedCell,unknown,unknown,unknown);
            else R8NativeArenaAllocator.stageSharedSpawnViewMoveLocked(b,source,directory,env,value,type,actual.shared(),storedCell,unknown,unknown,unknown);
        }else R8NativeArenaAllocator.stageOrdinaryRegisteredLocked(b,source,directory,env,value,actual.recipientActor(),actual.recipientScope(),actual.recipientLease(),storedCell,actual.identities(),unknown,unknown,unknown);
        return exact;
    }
    static void disjointRange(R8WordBuilder b,Material material,Reg count,IdentityRange candidate,Label invalid){
        if(material==null)return;Reg i=b.fresh();b.literal(i,0);Label scan=b.label("nested-linear-range-scan"),done=b.label("nested-linear-ranges-clear");b.mark(scan);b.branchZero(ult(b,i,count),done);
        Reg row=row(b,material,i,invalid);IdentityRange earlier=new IdentityRange(loadWord(b,row,FIRST),loadWord(b,row,END));
        R8NativeScopedForestShares.disjoint(b,new R8NativeScopedForestShares.ActiveRange(b.literal(1),candidate),new R8NativeScopedForestShares.ActiveRange(b.literal(1),earlier),invalid);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    static void stage(R8WordBuilder b,Environment env,Runtime source,Reg directory,OwnerGrant owner,Reg atomic,ExternalCell cell,Type type,ValueShape value,
                      R8NativeSharedTransport.ScopeAdmission scoped,boolean spawn,Reg count,Region copied,Reg copiedCount,
                      IdentityRange forest,List<R8NativeScopedForestShares.ActiveRange> excluded,Label grow,Label denied,Label unavailable,Label invalid){
        Material material=owner.forest().linearMaterial();if(material==null||shared(type)&&atomic==null){b.jump(unavailable);return;}
        Reg receipt=row(b,material,count,grow);Grant actual=Objects.requireNonNull(material.authority().material(b,cell,type,owner,false,invalid));binding(b,source,owner,atomic,cell,type,actual,spawn,invalid);
        var candidate=new R8NativeScopedForestShares.ActiveRange(b.literal(1),actual.identities());R8NativeScopedForestShares.disjoint(b,candidate,new R8NativeScopedForestShares.ActiveRange(b.literal(1),forest),invalid);
        for(var range:excluded)R8NativeScopedForestShares.disjoint(b,candidate,range,invalid);disjointRange(b,material,count,actual.identities(),invalid);
        if(copied!=null)R8NativeActorOwnerTransport.distinctRange(b,copied,copiedCount,forest,actual.identities(),invalid);
        Reg storedCell=lookup(b,table(b,directory,"TypedCellRecord",invalid),cell.cellId(),invalid),predicted;
        if(shared(type)){
            if(atomic==null){b.jump(unavailable);return;}
            if(spawn){
                if(control(type))R8NativeArenaAllocator.stageSharedSpawnControlMoveLocked(b,source,directory,env,value,type,actual.shared(),storedCell,denied,denied,invalid);
                else R8NativeArenaAllocator.stageSharedSpawnViewMoveLocked(b,source,directory,env,value,type,actual.shared(),storedCell,denied,denied,invalid);
            }else{
                if(scoped==null){b.jump(unavailable);return;}
                R8NativeArenaAllocator.stageSharedRegisteredLocked(b,source,directory,env,value,actual.shared(),scoped,storedCell,denied,denied,invalid);
            }
            predicted=control(type)?R8NativeArenaAllocator.reservedSharedControlDescriptor(b,actual.identities(),grow,invalid):R8NativeArenaAllocator.reservedSharedViewDescriptor(b,actual.identities(),grow,invalid);
        }else predicted=R8NativeArenaAllocator.stageOrdinaryRegisteredLocked(b,source,directory,env,value,actual.recipientActor(),actual.recipientScope(),actual.recipientLease(),storedCell,actual.identities(),grow,denied,invalid);
        List<Reg> fields=fields(b,cell,actual,type);for(int i=0;i<fields.size();i++)b.storeWord(receipt,8L*i,fields.get(i));b.storeWord(receipt,PREDICTED,predicted);
        for(int offset=TARGET;offset<STRIDE;offset+=8)b.storeWord(receipt,offset,b.literal(0));b.move(count,add(b,count,b.literal(1)));
    }
    static void publish(R8WordBuilder b,Environment env,Runtime source,Reg directory,OwnerGrant owner,Reg atomic,ExternalCell cell,Type type,ValueShape value,
                        R8NativeSharedTransport.ScopeAdmission scoped,R8NativeActorServices.StartProof start,Reg cursor,Reg count,Reg observation,Label unknown){
        Material material=owner.forest().linearMaterial();if(material==null||shared(type)&&(atomic==null||start==null&&scoped==null)){b.jump(unknown);return;}require(b,ult(b,cursor,count),unknown);Reg receipt=row(b,material,cursor,unknown);
        Grant actual=Objects.requireNonNull(material.authority().material(b,cell,type,owner,true,unknown));binding(b,source,owner,atomic,cell,type,actual,start!=null,unknown);
        List<Reg> fields=fields(b,cell,actual,type);for(int i=0;i<fields.size();i++)equal(b,loadWord(b,receipt,8L*i),fields.get(i),unknown);
        Reg storedCell=lookup(b,table(b,directory,"TypedCellRecord",unknown),cell.cellId(),unknown),target;
        if(shared(type)){
            R8NativeArenaAllocator.SharedViewTransition published;
            if(start!=null){
                if(control(type))published=R8NativeArenaAllocator.sharedSpawnControlMoveLocked(b,source,directory,env,value,type,actual.shared(),start,storedCell,actual.identities(),unknown,unknown,unknown,unknown);
                else published=R8NativeArenaAllocator.sharedSpawnViewMoveLocked(b,source,directory,env,value,type,actual.shared(),start,storedCell,actual.identities(),unknown,unknown,unknown,unknown);
            }else published=R8NativeArenaAllocator.sharedRegisteredLocked(b,source,directory,env,value,actual.shared(),Objects.requireNonNull(scoped),storedCell,actual.identities(),unknown,unknown,unknown,unknown);
            if(control(type)?!published.controlMove():!published.viewMove())throw invalid("Exact nested shared linear movement receipt required");target=published.descriptorId();
        }else target=R8NativeArenaAllocator.publishOrdinaryRegisteredLocked(b,source,directory,env,value,actual.recipientActor(),actual.recipientScope(),actual.recipientLease(),storedCell,actual.identities(),unknown);
        equal(b,target,loadWord(b,receipt,PREDICTED),unknown);nonzero(b,observation,unknown);
        Reference successor=reference(b,directory,target,cell.typeIndex(),unknown,unknown);equal(b,successor.leaseId(),actual.recipientLease(),unknown);
        Reg old=lookup(b,table(b,directory,"DescriptorHeader",unknown),cell.sourceDescriptor(),unknown);expectedField(b,old,"DescriptorHeader","state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED"),unknown);
        b.storeWord(receipt,TARGET,target);b.storeWord(receipt,LEASE,successor.leaseId());b.storeWord(receipt,PATH,field(b,successor.payload(),"ReferencePayload","reference_identity"));b.storeWord(receipt,VIEW,field(b,successor.payload(),"ReferencePayload","logical_view_id"));
        b.storeWord(receipt,OBSERVATION,observation);b.storeWord(receipt,HANDOFF,owner.handoffEvent());b.move(cursor,add(b,cursor,b.literal(1)));
    }
    static R8NativeOwnerForest.LinearRebindAuthority retained(Material material,Reg count,Reg observation){
        if(material==null)return null;
        return (b,directory,cell,source,type,owner,unavailable,invalid)->{
            Reg i=b.fresh(),found=b.fresh();b.literal(i,0);b.literal(found,0);Label scan=b.label("nested-linear-receipt-scan"),next=b.label("nested-linear-receipt-next"),done=b.label("nested-linear-receipt-ready");
            b.mark(scan);b.branchZero(ult(b,i,count),done);Reg row=row(b,material,i,invalid);b.branchZero(eq(b,loadWord(b,row,0),cell),next);constant(b,found,0,invalid);b.move(found,row);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,found,unavailable);
            equal(b,loadWord(b,found,8),source,invalid);equal(b,loadWord(b,found,16),type,invalid);equal(b,loadWord(b,found,OBSERVATION),observation,invalid);nonzero(b,observation,invalid);
            return new R8NativeOwnerForest.LinearReceipt(cell,source,type,loadWord(b,found,6*8),loadWord(b,found,7*8),loadWord(b,found,8*8),loadWord(b,found,9*8),loadWord(b,found,10*8),
                    loadWord(b,found,3*8),loadWord(b,found,4*8),loadWord(b,found,5*8),loadWord(b,found,12*8),loadWord(b,found,13*8),loadWord(b,found,14*8),loadWord(b,found,15*8),loadWord(b,found,16*8),
                    loadWord(b,found,17*8),loadWord(b,found,18*8),loadWord(b,found,20*8),loadWord(b,found,21*8),loadWord(b,found,22*8),loadWord(b,found,23*8),
                    loadWord(b,found,TARGET),loadWord(b,found,LEASE),loadWord(b,found,PATH),loadWord(b,found,VIEW),loadWord(b,found,HANDOFF),loadWord(b,found,25*8),observation);
        };
    }
}
