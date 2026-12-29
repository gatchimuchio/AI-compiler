package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Type;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Owner roots and ordinary reference paths sharing one actual admitted private frame boundary. */
final class R8NativePrivateMixedOwner {
    private R8NativePrivateMixedOwner(){}
    record Top(int ordinal,int piece,List<R8LegalIR.PathStep> path,String mode,Type type,Reg source,Reg present){
        Top{path=List.copyOf(path);}
    }
    record Material(R8NativeFunctionTransport.OwnerFrame frame,List<R8NativeOwnerBoundary.Plan> owners,boolean returning,aic.R8TypedCore.Graph recipientGraph){
        Material{Objects.requireNonNull(frame);Objects.requireNonNull(recipientGraph);owners=List.copyOf(owners);if(owners.isEmpty())throw invalid("Actual mixed private owner roots required");}
    }
    record Staged(Material material,R8NativeScopedForestShares.Pending scoped){}
    record Published(R8NativeOwnerForest.Prepared forest,List<Slot> arguments){Published{arguments=List.copyOf(arguments);}}

    static Staged stage(R8WordBuilder b,Environment env,Runtime rt,Reg directory,Reg atomicGate,R8NativeCallBorrow.Frame boundary,
                        R8NativeFixedBorrowGroup.Range range,Material material,List<Top> tops,Label denied,Label unknown){
        var owner=material.frame();var grant=owner.grant();var current=R8NativeActorLowering.currentIdentity(b,env.context(),unknown);
        if(!rt.context().equals(owner.runtime().context()))throw invalid("Actual mixed owner runtime differs");
        equal(b,rt.actor(),owner.runtime().actor(),unknown);equal(b,rt.scope(),owner.runtime().scope(),unknown);equal(b,rt.arenaDirectory(),owner.runtime().arenaDirectory(),unknown);
        equal(b,atomicGate,owner.atomicGate(),unknown);equal(b,owner.ticket(),boundary.ticket(),denied);
        List<Reg> supplied=List.of(grant.recipientActor(),grant.sourceActorGeneration(),grant.recipientActorGeneration(),grant.recipientScope(),grant.recipientScopeIdentity(),grant.recipientLifetime(),grant.boundaryIdentity(),grant.authorityEvidence());
        List<Reg> expected=List.of(env.actor(),current.actorGeneration(),current.actorGeneration(),boundary.recipientScope(),boundary.recipientScopeIdentity(),boundary.recipientLifetime(),boundary.boundaryIdentity(),boundary.authorityEvidence());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),denied);
        expectedField(b,lookup(b,table(b,directory,"OwnerScopeRecord",unknown),grant.recipientScope(),unknown),"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);
        nonzero(b,grant.handoffEvent(),unknown);require(b,not(b,eq(b,env.scope(),grant.recipientScope())),denied);
        List<R8NativeOwnerForest.TopAlias> aliases=new ArrayList<>();
        for(Top top:tops){
            Reg selected=b.fresh(),occurrence=b.fresh();b.literal(selected,0);b.literal(occurrence,0);
            Label inactive=b.label("private-mixed-top-ordinary-inactive");b.branchZero(top.present(),inactive);
            Reference ref=reference(b,directory,top.source(),env.index(b,top.type()),denied,unknown);
            b.branchZero(eq(b,ref.leaseId(),b.literal(0)),inactive);b.literal(selected,1);
            b.move(occurrence,owner.observer().topOccurrenceLocked(b,owner.ticket(),top,denied,unknown));nonzero(b,occurrence,unknown);b.mark(inactive);
            aliases.add(new R8NativeOwnerForest.TopAlias(top.ordinal(),top.piece(),top.path(),top.mode(),occurrence,selected,top.source(),env.index(b,top.type())));
        }
        var scope=new R8NativeSharedTransport.FrameAdmission(boundary.occurrence(),owner.ticket(),grant.recipientScope(),grant.recipientScopeIdentity(),grant.recipientLifetime(),grant.boundaryIdentity(),grant.authorityEvidence());
        R8NativeScopedForestShares.disjoint(b,new R8NativeScopedForestShares.ActiveRange(b.literal(1),owner.identities()),new R8NativeScopedForestShares.ActiveRange(b.literal(1),range.actual()),unknown);
        var pending=R8NativeScopedForestShares.stagePrivateLocked(b,env,rt,directory,R8NativeOwnerBoundary.roots(material.owners()),grant,owner.identities(),atomicGate,owner.sharedCells(),scope,
                List.of(new R8NativeScopedForestShares.ActiveRange(b.literal(1),range.actual())),aliases,owner.topAuthority(),material.returning(),denied,denied,denied,unknown);
        return new Staged(material,pending);
    }
    static R8NativeOwnerForest.TopAliasResult alias(Staged staged,int ordinal,int piece){
        if(staged==null)return null;
        for(var actual:staged.scoped().topAliases())if(actual.alias().ordinal()==ordinal&&actual.alias().piece()==piece)return actual;
        return null;
    }
    static boolean combined(Staged staged){return staged!=null&&R8NativeNestedBorrowGroup.combined(staged.scoped().ordinaryGroup());}
    static void complete(R8WordBuilder b,Staged staged,R8NativeFixedBorrowGroup.Range range,List<R8NativeNestedBorrowGroup.FixedSource> fixed,Label denied,Label unknown){
        if(combined(staged))R8NativeScopedForestShares.completePrivateGroups(b,staged.scoped(),range,fixed,denied,denied,denied,unknown);
    }
    static R8NativeCallBorrow.Start startArguments(R8WordBuilder b,Staged staged,R8NativeCallBorrow.Frame boundary,R8NativeCallBorrow.Reservation reservation,List<R8NativeCallBorrow.LoanReceipt> loans,Reg count,Label unknown){
        var owner=staged.material().frame();return Objects.requireNonNull(owner.observer().startCombinedArgumentsLocked(b,staged.scoped(),boundary,reservation,loans,count,unknown));
    }
    static R8NativeCallBorrow.Start startReturn(R8WordBuilder b,Staged staged,R8NativeCallBorrow.Frame boundary,R8NativeCallBorrow.CopyReturnReservation reservation,
                                                R8NativeCallBorrow.CopyReturnPlan plan,List<R8NativeCallBorrow.CopyReturnReceipt> copies,Reg count,Label unknown){
        var owner=staged.material().frame();return Objects.requireNonNull(owner.observer().startCombinedReturnLocked(b,staged.scoped(),boundary,reservation,plan,copies,count,unknown));
    }
    static R8NativeScopedForestShares.GroupPublication publishGroups(R8WordBuilder b,Staged staged,Reg observation,R8NativeScopedForestShares.ReceiptReobserve receipts,Label unknown){
        if(staged==null)return null;equal(b,observation,staged.material().frame().grant().handoffEvent(),unknown);
        return R8NativeScopedForestShares.publishGroupsLocked(b,staged.scoped(),observation,List.of(),true,receipts,unknown);
    }
    static Published publishOwners(R8WordBuilder b,Staged staged,R8NativeScopedForestShares.GroupPublication grouped,List<Slot> values,Reg observation,Label unknown){
        if(staged==null)return null;var pending=staged.scoped();
        var grant=R8NativeScopedForestShares.publishRemainingLocked(b,pending,grouped,observation,unknown);
        var actual=R8NativeOwnerForest.stageLocked(b,pending.env(),pending.source(),pending.directory(),pending.roots(),grant,pending.identities(),false,pending.topInputs(),pending.topAuthority(),unknown,unknown,unknown,unknown,unknown);
        equal(b,actual.observation().owners(),pending.owners(),unknown);R8NativeOwnerForest.compareTopAliases(b,pending.topAliases(),actual.topAliases(),unknown);
        List<Slot> arguments=R8NativeOwnerBoundary.replace(b,staged.material().recipientGraph(),staged.material().owners(),values,actual,unknown);
        R8NativeOwnerForest.commitLocked(b,actual);R8NativeNestedBorrowGroup.verifyPublishedPopulation(b,pending.directory(),pending.ordinaryGroup(),observation,unknown);
        return new Published(actual,arguments);
    }
    static Reg topReplacement(R8WordBuilder b,Published published,R8NativeOwnerForest.TopAliasResult staged,Label unknown){
        if(published==null||staged==null)throw invalid("Actual private moving alias publication required");
        for(var actual:published.forest().topAliases())if(actual.alias()==staged.alias()){
            constant(b,actual.moving(),1,unknown);equal(b,staged.replacement(),actual.replacement(),unknown);nonzero(b,actual.replacement(),unknown);return actual.replacement();
        }
        throw invalid("Actual private moving alias path differs");
    }
    static R8NativeFunctionTransport.OwnerFrameResult finish(R8WordBuilder b,Staged staged,Published published,Reg observation,Label unknown){
        if(staged==null)return null;var owner=staged.material().frame();
        Reg receipt=owner.observer().committed(b,published.forest(),observation,owner.ticket(),unknown);nonzero(b,receipt,unknown);
        return new R8NativeFunctionTransport.OwnerFrameResult(published.forest().observation(),published.forest().replacements(),receipt);
    }
    static void refused(R8WordBuilder b,Material material,Label unknown){
        if(material!=null){var owner=material.frame();nonzero(b,owner.observer().notStarted(b,owner.ticket(),unknown),unknown);}
    }
    static void unresolved(R8WordBuilder b,Material material){
        if(material!=null){var owner=material.frame();owner.observer().unresolved(b,owner.ticket());}
    }
    static void hold(R8WordBuilder b,Staged staged,Reg directory,Label unknown){
        if(staged!=null)R8NativeNestedBorrowGroup.hold(b,directory,staged.scoped().ordinaryGroup(),unknown);
    }
}
