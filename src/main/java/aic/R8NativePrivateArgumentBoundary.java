package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Graph;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** All private argument publishers share one protected admission, observation and directory gate. */
final class R8NativePrivateArgumentBoundary {
    private R8NativePrivateArgumentBoundary(){}
    record Material(R8NativeFunctionTransport.SharedFrame shared,List<R8NativeSharedBoundary.Plan> shares,
                    R8NativeFunctionTransport.DynamicLoanFrame dynamic,List<R8NativeDynamicLoan.Plan> dynamics,
                    R8NativeFunctionTransport.CarrierFrame carrier,List<R8NativePrivateCarrierTransfer.Plan> carriers,
                    Graph recipient,Reg preparation,R8NativePrivateMixedOwner.Material owners){
        Material{shares=List.copyOf(shares);dynamics=List.copyOf(dynamics);carriers=List.copyOf(carriers);Objects.requireNonNull(recipient);}
    }
    record Reserved(Material material,R8NativeSharedBoundary.FrameBatch shared,List<Slot> original){
        Reserved{original=List.copyOf(original);}
    }
    record Held(Reserved reserved,R8NativeDynamicLoan.Held dynamic,R8NativePrivateCarrierTransfer.Combined carrier){}
    record Published(List<Slot> arguments,R8NativeSharedBoundary.FrameResults shared,R8NativeDynamicLoan.Result dynamic,R8NativeFunctionTransport.CarrierFrameResult carrier){
        Published{arguments=List.copyOf(arguments);}
    }

    private static void verify(R8WordBuilder b,R8NativeCallBorrow.Frame common,R8NativeSharedTransport.FrameAdmission actual,Label unknown){
        if(common.occurrence()!=actual.occurrence())throw invalid("Actual whole private frame occurrence differs");
        List<Reg> expected=List.of(common.ticket(),common.recipientScope(),common.recipientScopeIdentity(),common.recipientLifetime(),common.boundaryIdentity(),common.authorityEvidence());
        List<Reg> observed=List.of(actual.frameTicket(),actual.recipientScope(),actual.recipientScopeIdentity(),actual.recipientLifetime(),actual.boundaryIdentity(),actual.authorityEvidence());
        for(int i=0;i<expected.size();i++)equal(b,expected.get(i),observed.get(i),unknown);
    }
    static Reserved reserve(R8WordBuilder b,Environment env,R8NativeCallBorrow.Frame common,Material material,List<Slot> original,Label denied,Label unknown){
        if(material==null)return null;nonzero(b,material.preparation(),unknown);
        R8NativeSharedBoundary.FrameBatch shared=null;
        if(material.shared()!=null){
            var frame=material.shared();verify(b,common,frame.admission(),unknown);
            shared=R8NativeSharedBoundary.reserveFrame(b,env,frame.admission(),material.shares(),frame.authority(),denied,denied,unknown);
        }
        if(material.carrier()!=null){
            verify(b,common,material.carrier().admission(),unknown);equal(b,common.ticket(),material.carrier().ticket(),unknown);
        }
        return new Reserved(material,shared,original);
    }
    static Reg monitor(Reserved reserved){return reserved==null||reserved.material().carrier()==null?null:reserved.material().carrier().monitorGate();}

    static Held stage(R8WordBuilder b,Environment env,R8NativeCallBorrow.Frame frame,Runtime rt,Reg directory,Reg atomic,Reserved reserved,Label denied,Label unknown){
        if(reserved==null)return null;var material=reserved.material();
        R8NativeDynamicLoan.Held dynamic=null;
        if(material.dynamic()!=null){
            var source=material.dynamic();if(source.frame().occurrence()!=frame.occurrence())throw invalid("Actual common dynamic argument occurrence differs");
            equal(b,source.frame().ticket(),frame.ticket(),unknown);equal(b,source.frame().recipientScope(),frame.recipientScope(),unknown);
            equal(b,source.frame().recipientScopeIdentity(),frame.recipientScopeIdentity(),unknown);equal(b,source.frame().recipientLifetime(),frame.recipientLifetime(),unknown);
            equal(b,source.frame().boundaryIdentity(),frame.boundaryIdentity(),unknown);equal(b,source.frame().authorityEvidence(),frame.authorityEvidence(),unknown);
            dynamic=R8NativeDynamicLoan.stageHeld(b,env,rt,directory,atomic,frame,source.reservation(),reserved.original(),material.dynamics(),denied,unknown);
        }
        var carrier=carrierStage(b,env,frame,directory,reserved,denied,unknown);
        return new Held(reserved,dynamic,carrier);
    }
    private static R8NativePrivateCarrierTransfer.Combined carrierStage(R8WordBuilder b,Environment env,R8NativeCallBorrow.Frame frame,Reg directory,Reserved reserved,Label denied,Label unknown){
        var c=reserved.material().carrier();
        return c==null?null:R8NativePrivateCarrierTransfer.stageCombinedLocked(b,env,frame.occurrence().operation().node(),directory,reserved.material().carriers(),c.admission(),c.material(),c.loanMaterial(),denied,denied,denied,unknown);
    }
    static List<R8NativeScopedForestShares.ActiveRange> ranges(R8WordBuilder b,Held held){
        if(held==null)return List.of();List<R8NativeScopedForestShares.ActiveRange> all=new ArrayList<>(R8NativeSharedBoundary.ranges(held.reserved().shared()));
        if(held.dynamic()!=null)all.add(new R8NativeScopedForestShares.ActiveRange(b.literal(1),held.dynamic().identities()));
        var c=held.reserved().material().carrier();
        if(c!=null){
            if(c.material().identities()!=null)all.add(new R8NativeScopedForestShares.ActiveRange(b.literal(1),c.material().identities()));
            if(c.loanMaterial()!=null&&c.loanMaterial().identities()!=null)all.add(new R8NativeScopedForestShares.ActiveRange(b.literal(1),c.loanMaterial().identities()));
        }
        return List.copyOf(all);
    }
    static void exclude(R8WordBuilder b,Held held,IdentityRange ordinary,R8NativeScopedForestShares.Pending owner,Label unknown){
        var ranges=ranges(b,held);var ordinaryRange=new R8NativeScopedForestShares.ActiveRange(b.literal(1),ordinary);
        for(int i=0;i<ranges.size();i++){
            R8NativeScopedForestShares.disjoint(b,ranges.get(i),ordinaryRange,unknown);
            if(owner!=null)R8NativeScopedForestShares.disjointAfterStage(b,owner,ranges.get(i),unknown);
            for(int j=0;j<i;j++)R8NativeScopedForestShares.disjoint(b,ranges.get(i),ranges.get(j),unknown);
        }
    }
    static Reg extraDescriptors(R8WordBuilder b,Held held,Label unknown){
        if(held==null)return b.literal(0);Reg count=R8NativeSharedBoundary.activeDescriptorCount(b,held.reserved().shared());
        if(held.dynamic()!=null)count=checkedAdd(b,count,held.dynamic().activeCount(),unknown);
        if(held.carrier()!=null)count=checkedAdd(b,count,checkedAdd(b,held.carrier().moved(),held.carrier().borrowed(),unknown),unknown);
        return count;
    }
    static Reg extraLeases(R8WordBuilder b,Held held){return held==null||held.dynamic()==null?b.literal(0):held.dynamic().activeCount();}
    static void preview(R8WordBuilder b,Environment env,R8NativeCallBorrow.Frame frame,Held held,Runtime rt,Reg directory,Reg atomic,
                        R8NativeActorMetadataPrefix.State state,Reg actualStart,Label grow,Label unknown){
        if(held==null)return;boolean observing=actualStart!=null;var material=held.reserved().material();
        if(held.dynamic()!=null)R8NativeDynamicLoan.prefixHeld(b,state,held.dynamic(),observing,grow,unknown);
        if(held.reserved().shared()!=null){
            var shared=material.shared();
            if(observing)R8NativeSharedBoundary.reobserveFrameLocked(b,env,shared.admission(),held.reserved().shared(),shared.authority(),rt,directory,atomic,state,actualStart,unknown);
            else R8NativeSharedBoundary.stageFrameLocked(b,env,shared.admission(),held.reserved().shared(),rt,directory,atomic,state,grow,grow,unknown);
        }
        if(observing&&held.carrier()!=null)compareCarrier(b,held.carrier(),carrierStage(b,env,frame,directory,held.reserved(),unknown,unknown),unknown);
    }
    private static void compareCarrier(R8WordBuilder b,R8NativePrivateCarrierTransfer.Combined first,R8NativePrivateCarrierTransfer.Combined observed,Label unknown){
        equal(b,first.moved(),observed.moved(),unknown);equal(b,first.borrowed(),observed.borrowed(),unknown);
        var a=first.receipts();var c=observed.receipts();if(a.size()!=c.size())throw invalid("Actual complete private carrier receipt population differs");
        for(int i=0;i<a.size();i++){
            var x=a.get(i);var y=c.get(i);if(x.ordinal()!=y.ordinal()||!x.path().equals(y.path())||!x.mode().equals(y.mode()))throw invalid("Actual private carrier occurrence differs");
            List<Reg> left=List.of(x.active(),x.sourceDescriptor(),x.recipientDescriptor(),x.registryEvidence(),x.sourceLifetime(),x.lifetimeEvidence(),x.loanEvidence());
            List<Reg> right=List.of(y.active(),y.sourceDescriptor(),y.recipientDescriptor(),y.registryEvidence(),y.sourceLifetime(),y.lifetimeEvidence(),y.loanEvidence());
            for(int j=0;j<left.size();j++)equal(b,left.get(j),right.get(j),unknown);
            if((x.raw()==null)!=(y.raw()==null))throw invalid("Actual scoped raw carrier receipt changed");
            if(x.raw()!=null){var before=x.raw().words();var after=y.raw().words();for(int j=0;j<before.size();j++)equal(b,before.get(j),after.get(j),unknown);}
        }
        var loans=first.loanReceipts();var actual=observed.loanReceipts();if(loans.size()!=actual.size())throw invalid("Actual private capability loan population differs");
        for(int i=0;i<loans.size();i++){
            var x=loans.get(i);var y=actual.get(i);List<Reg> left=List.of(x.active(),x.source(),x.recipient(),x.owner(),x.type(),x.actor(),x.actorGeneration(),x.sourceScope(),x.sourceLifetime(),x.recipientActor(),x.recipientGeneration(),x.recipientScope(),x.recipientLifetime(),x.handle(),x.generation(),x.resourceScope(),x.resourceLifetime(),x.ownerActor(),x.ownerScope(),x.kind(),x.rights(),x.ticket(),x.authority(),x.registration(),x.reservation());
            List<Reg> right=List.of(y.active(),y.source(),y.recipient(),y.owner(),y.type(),y.actor(),y.actorGeneration(),y.sourceScope(),y.sourceLifetime(),y.recipientActor(),y.recipientGeneration(),y.recipientScope(),y.recipientLifetime(),y.handle(),y.generation(),y.resourceScope(),y.resourceLifetime(),y.ownerActor(),y.ownerScope(),y.kind(),y.rights(),y.ticket(),y.authority(),y.registration(),y.reservation());
            for(int j=0;j<left.size();j++)equal(b,left.get(j),right.get(j),unknown);
        }
    }
    static Published publishViews(R8WordBuilder b,Environment env,Held held,Runtime rt,Reg directory,Reg atomic,List<Slot> latest,Reg actualStart,Label unknown){
        if(held==null)return new Published(latest,null,null,null);var material=held.reserved().material();
        R8NativeDynamicLoan.Result dynamic=null;R8NativeSharedBoundary.FrameResults shared=null;
        if(held.dynamic()!=null){dynamic=R8NativeDynamicLoan.publishHeld(b,held.dynamic(),latest,actualStart,unknown);latest=dynamic.arguments();}
        if(held.reserved().shared()!=null){
            var f=material.shared();shared=R8NativeSharedBoundary.commitFrameLocked(b,env,f.admission(),held.reserved().shared(),f.authority(),rt,directory,atomic,actualStart,unknown);
            List<Slot> values=new ArrayList<>(latest);
            for(int i=0;i<material.shares().size();i++){
                var plan=material.shares().get(i);int ordinal=plan.ordinal();Slot current=values.get(ordinal),original=held.reserved().original().get(ordinal);
                Slot observed=R8NativeSharedBoundary.replace(b,material.recipient(),plan,original,shared.replacements().get(i),unknown);
                List<Reg> pieces=new ArrayList<>(current.registers());
                for(var leaf:plan.leaves())for(int j=0;j<current.pieces().size();j++)if(current.pieces().get(j).path().equals(leaf.path())&&current.pieces().get(j).type().id().equals(leaf.type().id()))pieces.set(j,observed.registers().get(j));
                values.set(ordinal,new Slot(current.id(),current.type(),current.pieces(),pieces));
            }latest=values;
        }
        return new Published(latest,shared,dynamic,null);
    }
    static Published publishCarrier(R8WordBuilder b,Environment env,R8NativeCallBorrow.Frame frame,Held held,Reg directory,Published previous,Reg actualStart,Label unknown){
        if(held==null||held.carrier()==null)return previous;
        var staged=carrierStage(b,env,frame,directory,held.reserved(),unknown,unknown);compareCarrier(b,held.carrier(),staged,unknown);
        equal(b,R8NativePrivateCarrierTransfer.commitCombinedLocked(b,directory,staged,actualStart,unknown),actualStart,unknown);
        var args=R8NativePrivateCarrierTransfer.replaceCombined(b,held.reserved().material().recipient(),previous.arguments(),staged,unknown);
        var carrier=held.reserved().material().carrier();Reg receipt=carrier.observer().committedLocked(b,staged,actualStart,carrier.ticket(),unknown);nonzero(b,receipt,unknown);
        return new Published(args,previous.shared(),previous.dynamic(),new R8NativeFunctionTransport.CarrierFrameResult(staged.receipts(),staged.loanReceipts(),staged.moved(),staged.borrowed(),receipt));
    }
    static void hold(R8WordBuilder b,Held held,Reg directory,Reg start,Label unknown){
        if(held==null)return;
        if(held.dynamic()!=null)R8NativeDynamicLoan.holdHeld(b,held.dynamic(),unknown);
        if(held.reserved().shared()!=null)for(var pending:held.reserved().shared().pending())R8NativeSharedTransport.holdFrameLocked(b,directory,pending,unknown);
    }
}
