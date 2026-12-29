package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.OwnerGrant;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeRaceLowering.Region;
import aic.R8NativeRawStorageCustody.Permission;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Raw cells in a moving owner forest carry bits without creating address authority. */
final class R8NativeContainedRawCustody {
    private static final int WORDS=39,OBSERVATION=WORDS*8,STRIDE=(WORDS+1)*8;
    record RawCell(Reg cell,Reg type,Reg allocation,Reg generation,Reg path,Reg lower,Reg upper,Reg bits){
        List<Reg> words(){return List.of(cell,type,allocation,generation,path,lower,upper,bits);}
    }
    record Grant(RawCell cell,Reg addressSpace,Reg boundaryIdentity,Reg authorityEvidence,Reg evidence,Permission source,Permission recipient,
                 R8NativeStorageCustody.ReceiptBinding storageBinding,Reg observedBoundary){}
    interface Authority {Grant material(R8WordBuilder b,RawCell cell,Type type,OwnerGrant owner,boolean retained,Reg observation,Label unknown);}
    record Material(Region receipts,Authority authority){Material{Objects.requireNonNull(receipts);Objects.requireNonNull(authority);}}
    static final class Plan {
        private final Material material;private final Reg count,observation;
        private Plan(Material material,Reg count,Reg observation){this.material=material;this.count=count;this.observation=observation;}
        Material material(){return material;}Reg count(){return count;}Reg observation(){return observation;}
    }
    private R8NativeContainedRawCustody(){}
    private static void disjoint(R8WordBuilder b,Region first,Region second,Label unknown){
        if(second==null)return;Label done=b.label("contained-raw-scratch-disjoint");b.branchZero(first.extent(),done);b.branchZero(second.extent(),done);
        Reg firstEnd=checkedAdd(b,first.base(),first.extent(),unknown),secondEnd=checkedAdd(b,second.base(),second.extent(),unknown);constant(b,and(b,ult(b,first.base(),secondEnd),ult(b,second.base(),firstEnd)),0,unknown);b.mark(done);
    }
    private static void geometry(R8WordBuilder b,Reg directory,R8NativeOwnerForest.Reservation forest,Material material,Region copied,Label unknown){
        R8NativeOwnerForest.externalScratchGeometry(b,directory,forest,material.receipts(),STRIDE,unknown);disjoint(b,material.receipts(),copied,unknown);
        if(forest.linearMaterial()!=null)disjoint(b,material.receipts(),forest.linearMaterial().receipts(),unknown);
    }
    private static OwnerGrant withPlan(OwnerGrant original,Plan plan){var f=original.forest();return new OwnerGrant(original.runDescriptor(),original.runLength(),original.scopeDescriptor(),original.scopeLength(),original.scopeKindTag(),original.recipientGeneration(),original.recipientActor(),original.recipientActorGeneration(),original.recipientScope(),original.recipientScopeKind(),original.recipientScopeIdentity(),original.recipientLifetime(),original.sourceActorGeneration(),original.sourceClock(),original.recipientClock(),original.handoffEvent(),original.boundaryIdentity(),original.authorityEvidence(),new R8NativeOwnerForest.Reservation(f.owners(),f.aliases(),f.rewrites(),f.permissions(),f.permissionCount(),f.nonowners(),f.movingNonowners(),f.linearMaterial(),f.linearRebind(),f.rawMaterial(),plan));}
    static OwnerGrant prepare(R8WordBuilder b,Reg directory,OwnerGrant grant,Region copied,Label unknown){
        var forest=grant.forest();if(forest.rawPlan()!=null)throw invalid("Raw contained preflight plan must be created by product");Material material=forest.rawMaterial();if(material==null)return grant;geometry(b,directory,forest,material,copied,unknown);return withPlan(grant,new Plan(material,b.literal(0),null));
    }
    static OwnerGrant observe(R8WordBuilder b,Reg directory,OwnerGrant actual,OwnerGrant prepared,Reg boundaryObservation,Region copied,Label unknown){
        nonzero(b,boundaryObservation,unknown);Plan plan=prepared.forest().rawPlan();Material material=actual.forest().rawMaterial();
        if(plan==null){if(material!=null||actual.forest().rawPlan()!=null)throw invalid("Unprepared raw contained material at actual boundary");return actual;}
        if(material==null)throw invalid("Prepared contained raw material missing from observed grant");if(actual.forest().rawPlan()!=null&&actual.forest().rawPlan()!=plan)throw invalid("Actual raw plan not original product reservation");
        Region before=plan.material().receipts(),after=material.receipts();equal(b,before.base(),after.base(),unknown);equal(b,before.extent(),after.extent(),unknown);equal(b,before.capacity(),after.capacity(),unknown);equal(b,before.chargeId(),after.chargeId(),unknown);
        geometry(b,directory,actual.forest(),material,copied,unknown);return withPlan(actual,new Plan(material,plan.count(),boundaryObservation));
    }
    private static Reg receipt(R8WordBuilder b,Material material,Reg index,Label capacity,Label unknown){Region r=material.receipts();require(b,ult(b,index,r.capacity()),capacity);return checkedAdd(b,r.base(),checkedMultiply(b,index,STRIDE,unknown),unknown);}
    private static List<Reg> permission(Permission p){return List.of(p.actor(),p.generation(),p.scope(),p.lifetime(),p.profile(),p.unsafeScope(),p.scopeAuthority(),p.proof(),p.proofGeneration(),p.proofAuthority(),p.pinLease(),p.pinHolderScope());}
    private static List<Reg> words(R8WordBuilder b,Grant grant){List<Reg> words=new ArrayList<>(grant.cell().words());words.addAll(permission(grant.source()));words.addAll(permission(grant.recipient()));words.addAll(List.of(grant.addressSpace(),grant.boundaryIdentity(),grant.authorityEvidence(),grant.evidence()));
        var storage=grant.storageBinding();if(storage==null)for(int i=0;i<3;i++)words.add(b.literal(0));else words.addAll(List.of(storage.custodyEvidence(),storage.memoryReservation(),storage.memoryObservation()));if(words.size()!=WORDS)throw invalid("Exact contained raw receipt geometry differs");return List.copyOf(words);}
    private static R8NativeStorageCustody.Scope scope(R8WordBuilder b,Reg directory,Reg actor,Reg generation,Reg id,Label unknown){
        Reg row=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),id,unknown);equal(b,field(b,row,"OwnerScopeRecord","actor_id"),actor,unknown);Reg life=field(b,row,"OwnerScopeRecord","lifetime_id");nonzero(b,life,unknown);return new R8NativeStorageCustody.Scope(actor,generation,id,life,field(b,row,"OwnerScopeRecord","scope_kind"),field(b,row,"OwnerScopeRecord","scope_identity"));
    }
    private static void addressSpace(R8WordBuilder b,Reg directory,Reg id,Type type,Label denied,Label unknown){
        Reg row=lookup(b,table(b,directory,"IdentityRecord",unknown),id,unknown),kind=field(b,row,"IdentityRecord","namespace_kind");require(b,binary(b,"OR",eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","PROFILE"))),eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT")))),denied);
        byte[] expected=type.field("address_space").getBytes(StandardCharsets.US_ASCII);constant(b,field(b,row,"IdentityRecord","byte_count"),expected.length,denied);Table bytes=slice(b,directory,field(b,row,"IdentityRecord","exact_ascii_bytes"),"BYTE",unknown);constant(b,bytes.used(),expected.length,unknown);for(int i=0;i<expected.length;i++)constant(b,loadByte(b,bytes.base(),i),expected[i]&255,denied);
    }
    private static void material(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant owner,RawCell cell,Type type,Reg cursor,Label capacity,Label denied,Label unavailable,Label unknown){
        Plan plan=owner.forest().rawPlan();if(plan==null){b.jump(unavailable);return;}
        boolean retained=plan.observation()!=null;Reg row=receipt(b,plan.material(),cursor,capacity,unknown);Grant actual=Objects.requireNonNull(plan.material().authority().material(b,cell,type,owner,retained,retained?plan.observation():b.literal(0),unknown));
        List<Reg> given=actual.cell().words(),expected=cell.words();for(int i=0;i<given.size();i++)equal(b,given.get(i),expected.get(i),unknown);
        equal(b,actual.boundaryIdentity(),owner.boundaryIdentity(),unknown);equal(b,actual.authorityEvidence(),owner.authorityEvidence(),unknown);nonzero(b,actual.evidence(),unavailable);addressSpace(b,directory,actual.addressSpace(),type,denied,unknown);
        var from=scope(b,directory,rt.actor(),owner.sourceActorGeneration(),rt.scope(),unknown);var to=scope(b,directory,owner.recipientActor(),owner.recipientActorGeneration(),owner.recipientScope(),unknown);
        equal(b,to.lifetime(),owner.recipientLifetime(),unknown);equal(b,to.kind(),owner.recipientScopeKind(),unknown);equal(b,to.identity(),owner.recipientScopeIdentity(),unknown);
        R8NativeRawStorageCustody.scope(b,directory,from,actual.source(),unavailable,unknown);R8NativeRawStorageCustody.scope(b,directory,to,actual.recipient(),unavailable,unknown);equal(b,actual.source().profile(),actual.recipient().profile(),denied);
        R8NativeRawStorageCustody.sourceProof(b,directory,actual.source(),cell.bits(),denied,unknown);R8NativeRawStorageCustody.noProof(b,actual.recipient(),denied);
        List<Reg> words=words(b,actual);if(retained){require(b,ult(b,cursor,plan.count()),unknown);for(int i=0;i<words.size();i++)equal(b,loadWord(b,row,8L*i),words.get(i),unknown);equal(b,actual.observedBoundary(),plan.observation(),unknown);Reg prior=loadWord(b,row,OBSERVATION);require(b,binary(b,"OR",eq(b,prior,b.literal(0)),eq(b,prior,plan.observation())),unknown);b.storeWord(row,OBSERVATION,plan.observation());}
        else{constant(b,actual.observedBoundary(),0,unknown);for(int i=0;i<words.size();i++)b.storeWord(row,8L*i,words.get(i));b.storeWord(row,OBSERVATION,b.literal(0));}
        b.move(cursor,add(b,cursor,b.literal(1)));
    }
    static void cell(R8WordBuilder b,Environment env,Runtime rt,Reg directory,OwnerGrant owner,RawCell cell,Reg cursor,Label capacity,Label denied,Label unavailable,Label unknown){
        Label done=b.label("contained-raw-custody-ready");
        for(Type type:env.graph().types().values())if(type.kind()==TypeKind.RAW_PTR&&env.nativeTypeIndices().containsKey(type.id())){Label next=b.label("contained-raw-type-next");b.branchZero(eq(b,cell.type(),env.index(b,type)),next);b.branchZero(not(b,eq(b,rt.scope(),owner.recipientScope())),done);material(b,rt,directory,owner,cell,type,cursor,capacity,denied,unavailable,unknown);b.jump(done);b.mark(next);}
        b.jump(unknown);b.mark(done);
    }
    static void finish(R8WordBuilder b,OwnerGrant owner,Reg cursor,Label unknown){Plan plan=owner.forest().rawPlan();if(plan==null)constant(b,cursor,0,unknown);else if(plan.observation()==null)b.move(plan.count(),cursor);else equal(b,cursor,plan.count(),unknown);}
}
