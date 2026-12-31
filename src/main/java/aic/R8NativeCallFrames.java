package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.Compiled;
import aic.R8NativeHelperPlans.FrameShape;
import aic.R8NativeValueFrame.FrameAccess;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Graph;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Direct private helper invocation using actual protected staging frames. */
final class R8NativeCallFrames {
    private R8NativeCallFrames(){}
    record Invocation(R8NativePrivateCalls.CallTarget target,Reg immutablePlan,Compiled compiled){
        Invocation{Objects.requireNonNull(target);Objects.requireNonNull(immutablePlan);Objects.requireNonNull(compiled);}
    }
    record Staging(FrameAccess arguments,FrameAccess result,Reg instance){}
    static Reg alignedScratch(R8WordBuilder b,long bytes,long alignment,Label fail){
        if(bytes<=0||alignment<=0||(alignment&(alignment-1))!=0)throw invalid("Invalid exact private staging frame geometry");
        var storage=b.scratch(Math.addExact(bytes,alignment-1),8);Reg address=and(b,checkedAdd(b,storage.base(),b.literal(alignment-1),fail),b.literal(-alignment));
        b.pointer(address,"STACK");Reg end=checkedAdd(b,address,b.literal(bytes),fail);atMost(b,end,checkedAdd(b,storage.base(),b.literal(storage.bytes()),fail),fail);return address;
    }
    static FrameAccess initialize(R8WordBuilder b,FrameShape shape,Reg instance,Label fail){
        Reg address=alignedScratch(b,shape.totalBytes(),shape.alignment(),fail);
        Reg bitmap=shape.initBitmapBytes()==0?b.literal(0):alignedScratch(b,shape.initBitmapBytes(),1,fail);
        return R8NativeValueFrame.initializeFrame(b,shape,address,bitmap,instance,"STACK","STACK",fail);
    }
    static Staging stage(R8WordBuilder b,Graph graph,NativeContext context,FrameShape arguments,FrameShape result,List<Slot> input,Label invalid){
        Staging staged=reserve(b,graph,context,arguments,result,input,invalid);R8NativeValueFrame.storeFrame(b,graph,staged.arguments(),input,invalid);return staged;
    }
    static Staging reserve(R8WordBuilder b,Graph graph,NativeContext context,FrameShape arguments,FrameShape result,List<Slot> input,Label invalid){
        Reg instance=b.loadWord(context.context(),48);nonzero(b,instance,invalid);FrameAccess args=initialize(b,arguments,instance,invalid),out=initialize(b,result,instance,invalid);
        R8NativeValueFrame.disjoint(b,args,out,invalid);R8NativeValueFrame.validateRegisters(b,graph,arguments,input,invalid);return new Staging(args,out,instance);
    }
    static void helper(R8WordBuilder b,Graph graph,NativeContext context,R8LegalIR.Operation operation,long site,R8NativeProtectedCalls authority,Invocation invocation,List<Slot> operands,Slot result,R8NativeSelector.Continuation continuation,Label invalid,Supplier<String> ids){
        Compiled plan=invocation.compiled();var reservation=authority.reserveHelper(b,context,operation,plan,site,invocation.immutablePlan(),operands,invalid);var frames=reservation.frames();
        Reg observed=R8NativePrivateCalls.emit(b,invocation.target(),new R8NativePrivateCalls.Pointers(context.context(),invocation.immutablePlan(),frames.arguments().base(),frames.result().base()),ids);
        Label completed=b.label("helper-completed"),trapped=b.label("helper-trapped"),unknown=b.label("helper-unknown"),blocked=b.label("helper-blocked");
        R8NativePrivateCalls.dispatchStatus(b,observed,new R8NativePrivateCalls.StatusEdges(completed,trapped,unknown,blocked));
        b.mark(trapped);Reg trap=authority.observeHelper(b,context,reservation,observed,1,invalid);authority.releaseHelper(b,context,operation,plan,reservation,trap,invalid);continuation.observedHelperTrap();
        b.mark(unknown);authority.observeHelper(b,context,reservation,observed,2,invalid);continuation.terminal(2,"UNKNOWN",null,null);
        b.mark(blocked);Reg denied=authority.observeHelper(b,context,reservation,observed,3,invalid);authority.releaseHelper(b,context,operation,plan,reservation,denied,invalid);continuation.observedHelperBlocked();
        b.mark(completed);
        FrameAccess returned=R8NativeValueFrame.bindFrame(b,plan.result(),frames.result().base(),frames.instance(),frames.result().frameSpace(),frames.result().bitmapSpace(),invalid);
        equal(b,returned.bitmap(),frames.result().bitmap(),invalid);R8NativeValueFrame.disjoint(b,frames.arguments(),returned,invalid);
        R8NativeValueFrame.loadFrame(b,graph,returned,result==null?List.of():List.of(result),invalid);
        Reg observation=authority.observeHelper(b,context,reservation,observed,0,invalid);
        authority.releaseHelper(b,context,operation,plan,reservation,observation,invalid);
    }
}
