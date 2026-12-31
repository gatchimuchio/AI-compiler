package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeFunctionTransport.Candidate;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativePrivateFrameStorage.CallIdentity;
import aic.R8NativePrivateReceipts.Handle;
import aic.R8NativeSelector.Admission;
import java.util.List;
import static aic.R8NativeGuardLowering.*;

/** Bind the ordinary call's retained source, selected immutable plans and actual worker
 * stack before its packet storage or depth reservation can be consumed. */
final class R8NativeSemanticReceiptAdmission {
    private R8NativeSemanticReceiptAdmission(){}
    record Facts(Reg sourceObservation,Reg stackGrant,Reg parentTicket,Reg module,Reg generation,
                 Reg cleanup,Reg continuation,R8NativeActorLowering.IdentityCurrent source,Reg site){}
    static Facts observe(R8WordBuilder b,NativeContext caller,Root root,Handle handle,R8LegalIR.Operation op,Candidate selected,
                         R8NativePlanProducer.Call compiled,Reg plan,Admission admission,CallIdentity ids,Label refused){
        if(compiled.actual()!=selected.plan()||admission.operation()!=op||!selected.plan().authority().siteId().equals(op.id()))
            throw new AicException("E_ARTIFACT_CONFLICT","Actual installed private call differs from selected source and immutable CallPlan");
        if(selected.plan().authority().variadicBinding()!=null)
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual managed variadic receipt material unavailable");
        R8NativeFrameAdmission.verifyRoot(b,caller,root,refused);
        var source=R8NativeActorLowering.currentIdentity(b,caller,refused);
        equal(b,source.workerId(),root.worker(),refused);equal(b,source.workerGeneration(),root.workerGeneration(),refused);
        equal(b,source.actorId(),root.actor(),refused);equal(b,source.actorGeneration(),root.actorGeneration(),refused);
        equal(b,source.admissionOrdinal(),admission.ordinal(),refused);
        equal(b,source.occurrenceSequence(),admission.slot().eventSequence(),refused);
        Reg occurrence=R8NativeActorLowering.privateFrameOccurrence(b,caller,source.frameDepth(),refused);
        equal(b,occurrence,admission.slot().occurrenceRecord(),refused);
        equal(b,field(b,occurrence,"StepOccurrenceRecord","slot_id"),source.frameSlot(),refused);
        Reg site=admission.slot().semanticSite();
        equal(b,field(b,occurrence,"StepOccurrenceRecord","semantic_site"),site,refused);
        var frameRows=R8NativeActorLowering.privateFrameRows(b,caller,refused);
        Reg depthRow=frameRows.depthRow();String depth="FrameDepthRecord";
        Reg held=field(b,depthRow,depth,"unknown_hold"),reserved=field(b,depthRow,depth,"reserved_depth");
        Reg current=field(b,depthRow,depth,"current_depth");equal(b,current,source.frameDepth(),refused);
        Reg used=checkedAdd(b,checkedAdd(b,current,reserved,refused),held,refused);
        require(b,ult(b,used,field(b,depthRow,depth,"limit")),refused);
        require(b,ult(b,checkedAdd(b,current,reserved,refused),frameRows.occurrenceCapacity()),refused);
        Reg parent=R8NativePrivateReceipts.semanticParentTicket(b,handle,caller,refused);
        long required=compiled.callee().frame().stackBound();
        var stack=R8NativeRuntimeRoot.admitStack(b,root,required,refused);
        var runtime=new R8NativeArenaAllocator.Runtime(caller,R8NativeOperationGuardRoot.validatedArenaDirectory(b,caller,refused),root.actor(),source.actorScope());
        var events=R8NativeOperationEvents.reserveMemory(b,runtime,R8NativeOperationEvents.roots(b,caller,refused),source,site,3,refused,refused);
        Reg gate=directoryLock(b,root.directory());
        Label bad=b.label("private-semantic-admission-unresolved"),ready=b.label("private-semantic-admission-observed");
        acquire(b,gate);
        Reg module=R8NativePrivateFrameStorage.identity(b,root.directory(),"MODULE",selected.plan().entry().graph().moduleId(),null,bad);
        Reg function=R8NativePrivateFrameStorage.identity(b,root.directory(),"FUNCTION",selected.plan().entry().function().id(),module,bad);
        nonzero(b,function,bad);
        Reg generation=moduleGeneration(b,root.directory(),module,bad);
        var registry=R8NativeImmutableFramePlans.bind(b,events,compiled,ids.ticket(),ids.resourceReservation(),plan,bad);
        Reg event=R8NativeOperationEvents.memoryRow(b,events,bad);
        Reg observation=loadWord(b,event,0);nonzero(b,observation,bad);
        var actualFacts=List.of(ids.ticket(),ids.resourceReservation(),plan,stack.grantId(),stack.observation(),stack.pointer(),stack.lower(),stack.extent(),stack.required(),parent);
        R8NativeOperationEvents.publishMemory(b,events,event,R8NativeOperationEvents.PRIVATE_CALL_ADMISSION,actualFacts,bad);
        constant(b,loadWord(b,event,72),R8NativeOperationEvents.PRIVATE_CALL_ADMISSION,bad);
        constant(b,loadWord(b,event,80),R8NativeOperationEvents.KNOWN,bad);equal(b,loadWord(b,event,0),observation,bad);
        for(int i=0;i<actualFacts.size();i++)equal(b,loadWord(b,event,R8NativeOperationEvents.MEMORY_PAYLOAD+8L*i),actualFacts.get(i),bad);
        R8NativeOperationEvents.finishMemory(b,events,bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(refused);b.mark(ready);
        return new Facts(observation,stack.grantId(),parent,module,generation,registry.cleanup(),registry.continuation(),source,site);
    }

    /** Static resolved module must have one exact installed generation; a replacement or
     * ambiguous generation cannot be selected by guessing an index. */
    private static Reg moduleGeneration(R8WordBuilder b,Reg directory,Reg module,Label unknown){
        String kind="IdentityRecord";
        Table table=table(b,directory,kind,unknown);
        Reg cursor=b.literal(0),found=b.literal(0);
        Label loop=b.label("private-module-generation-scan"),next=b.label("private-module-generation-next"),done=b.label("private-module-generation-selected");
        b.mark(loop);b.branchZero(ult(b,cursor,table.used()),done);
        Reg row=row(b,table,cursor,unknown);
        b.branchZero(eq(b,field(b,row,kind,"namespace_kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","MODULE_GENERATION"))),next);
        b.branchZero(eq(b,field(b,row,kind,"module_index"),module),next);
        constant(b,found,0,unknown);b.move(found,field(b,row,kind,"identity_index"));
        b.mark(next);b.move(cursor,checkedAdd(b,cursor,b.literal(1),unknown));b.jump(loop);b.mark(done);
        nonzero(b,found,unknown);return found;
    }
}
