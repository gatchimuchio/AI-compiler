package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativePrivateFrameStorage.CallIdentity;
import aic.R8NativePrivateReceipts.SourceKind;
import java.util.List;
import static aic.R8NativeGuardLowering.*;

/** Root native boundary admission. Its source is a typed protected runtime event, never a semantic step. */
final class R8NativeAdapterReceiptAdmission {
    private R8NativeAdapterReceiptAdmission(){}
    record Facts(Reg observation,Reg authority,Reg stackGrant,Reg module,Reg generation,Reg cleanup,Reg continuation){}

    private static long eventKind(SourceKind source){
        return switch(source){
            case ADMITTED_STARTUP_ENTRY->100;
            case ADMITTED_NATIVE_EXPORT->110;
            case ADMITTED_MODULE_LIFECYCLE->30;
            default->throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual root native adapter source unavailable: "+source);
        };
    }

    /** Before storage is touched, retain the precise native source, stack grant and immutable selected call. */
    static Facts observe(R8WordBuilder b,NativeContext context,Root root,R8NativePlanProducer.Call call,
                         Reg plan,SourceKind kind,long lifecyclePhase,Reg sourceObservation,CallIdentity ids,Label refused){
        if(call.actual().authority().variadicBinding()!=null)
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Managed variadic native adapter receipt unavailable");
        var expected=call.actual().authority().calleeKind();
        if(!(kind==SourceKind.ADMITTED_STARTUP_ENTRY&&expected==R8AbiEvidence.CalleeKind.AIC_DIRECT
                ||kind==SourceKind.ADMITTED_NATIVE_EXPORT&&expected==R8AbiEvidence.CalleeKind.NATIVE_EXPORT_WRAPPER
                ||kind==SourceKind.ADMITTED_MODULE_LIFECYCLE&&expected==R8AbiEvidence.CalleeKind.AIC_DIRECT))
            throw new AicException("E_ARTIFACT_CONFLICT","Actual selected native adapter and CallPlan kind differ");
        R8NativeFrameAdmission.verifyRoot(b,context,root,refused);nonzero(b,sourceObservation,refused);pointer(b,plan,8,refused);
        var rows=R8NativeActorLowering.privateFrameRows(b,context,refused);
        Reg d=rows.depthRow();String depth="FrameDepthRecord";
        constant(b,field(b,d,depth,"current_depth"),0,refused);constant(b,field(b,d,depth,"reserved_depth"),0,refused);
        constant(b,field(b,d,depth,"unknown_hold"),0,refused);nonzero(b,field(b,d,depth,"limit"),refused);nonzero(b,rows.occurrenceCapacity(),refused);
        var stack=R8NativeRuntimeRoot.admitStack(b,root,call.callee().frame().stackBound(),refused);
        var runtime=new R8NativeArenaAllocator.Runtime(context,R8NativeOperationGuardRoot.validatedArenaDirectory(b,context,refused),root.actor(),rows.activeScope());
        var events=R8NativeOperationEvents.reserveAdapterMemory(b,runtime,R8NativeOperationEvents.roots(b,context,refused),root,sourceObservation,3,refused,refused);
        Reg gate=directoryLock(b,root.directory());Label failed=b.label("private-adapter-admission-unresolved"),ready=b.label("private-adapter-admission-ready");acquire(b,gate);
        Reg source=verifiedSourceLocked(b,root,events.roots(),sourceObservation,eventKind(kind),rows.activeScope(),failed);
        switch(kind){
            case ADMITTED_STARTUP_ENTRY->{
                equal(b,loadWord(b,source,32),root.observation(),failed);equal(b,payload(b,source,0),root.observation(),failed);
                equal(b,payload(b,source,1),plan,failed);equal(b,payload(b,source,2),stack.grantId(),failed);
                equal(b,payload(b,source,3),stack.observation(),failed);equal(b,payload(b,source,5),stack.required(),failed);
                constant(b,payload(b,source,9),call.actual().entry().functionIndex(),failed);
            }
            case ADMITTED_NATIVE_EXPORT->{
                equal(b,loadWord(b,source,32),root.observation(),failed);equal(b,payload(b,source,0),plan,failed);
                equal(b,payload(b,source,1),stack.grantId(),failed);equal(b,payload(b,source,2),stack.observation(),failed);
                constant(b,payload(b,source,7),call.actual().entry().functionIndex(),failed);
            }
            case ADMITTED_MODULE_LIFECYCLE->{
                nonzero(b,payload(b,source,0),failed);nonzero(b,payload(b,source,1),failed);nonzero(b,payload(b,source,8),failed);
                equal(b,loadWord(b,source,32),payload(b,source,0),failed);equal(b,payload(b,source,3),plan,failed);
                String occurrence=call.actual().authority().siteId();
                if(!occurrence.matches("init-[0-9a-f]{64}")||lifecyclePhase<1||lifecyclePhase>2)
                    throw new AicException("E_ARTIFACT_CONFLICT","Actual lifecycle site identity or phase differs");
                byte[] digest=java.util.HexFormat.of().parseHex(occurrence.substring(5));
                for(int i=0;i<4;i++)constant(b,payload(b,source,4+i),word(digest,8*i),failed);
                constant(b,payload(b,source,9),lifecyclePhase,failed);
            }
            default->throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual root adapter source unavailable");
        }
        Reg module=R8NativePrivateFrameStorage.identity(b,root.directory(),"MODULE",call.actual().entry().graph().moduleId(),null,failed);
        Reg function=R8NativePrivateFrameStorage.identity(b,root.directory(),"FUNCTION",call.actual().entry().function().id(),module,failed);
        nonzero(b,function,failed);Reg generation=R8NativeSemanticReceiptAdmission.moduleGeneration(b,root.directory(),module,failed);
        var plans=R8NativeImmutableFramePlans.bind(b,events,call,ids.ticket(),ids.resourceReservation(),plan,failed);
        Reg event=R8NativeOperationEvents.memoryRow(b,events,failed),site=loadWord(b,event,0),authority=loadWord(b,event,8);
        nonzero(b,site,failed);nonzero(b,authority,failed);
        List<Reg> payload=List.of(ids.ticket(),ids.resourceReservation(),plan,stack.grantId(),stack.observation(),stack.pointer(),stack.lower(),stack.extent(),stack.required(),b.literal(R8NativePrivateReceipts.sourceCode(kind)));
        R8NativeOperationEvents.publishMemory(b,events,event,R8NativeOperationEvents.PRIVATE_ADAPTER_ADMISSION,payload,failed);
        constant(b,loadWord(b,event,80),R8NativeOperationEvents.KNOWN,failed);
        for(int i=0;i<payload.size();i++)equal(b,loadWord(b,event,R8NativeOperationEvents.MEMORY_PAYLOAD+8L*i),payload.get(i),failed);
        R8NativeOperationEvents.finishMemory(b,events,failed);release(b,gate);b.jump(ready);b.mark(failed);release(b,gate);b.jump(refused);b.mark(ready);
        return new Facts(site,authority,stack.grantId(),module,generation,plans.cleanup(),plans.continuation());
    }

    private static Reg payload(R8WordBuilder b,Reg row,int index){return loadWord(b,row,R8NativeOperationEvents.MEMORY_PAYLOAD+8L*index);}
    private static Reg verifiedSourceLocked(R8WordBuilder b,Root root,R8NativeOperationEvents.Roots roots,Reg observation,long kind,Reg scope,Label bad){
        Reg used=loadWord(b,roots.guard(),160),cursor=b.literal(0),count=b.literal(0),found=b.literal(0);atMost(b,used,roots.memoryCapacity(),bad);
        Label scan=b.label("private-adapter-source-scan"),next=b.label("private-adapter-source-next"),done=b.label("private-adapter-source-found");
        b.mark(scan);b.branchZero(ult(b,cursor,used),done);Reg event=checkedAdd(b,roots.memoryBase(),checkedMultiply(b,cursor,R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES,bad),bad);
        b.branchZero(eq(b,loadWord(b,event,0),observation),next);
        constant(b,loadWord(b,event,72),kind,bad);constant(b,loadWord(b,event,80),R8NativeOperationEvents.KNOWN,bad);
        equal(b,loadWord(b,event,16),root.instance(),bad);equal(b,loadWord(b,event,24),root.generation(),bad);
        equal(b,loadWord(b,event,40),root.actor(),bad);equal(b,loadWord(b,event,48),root.actorGeneration(),bad);
        equal(b,loadWord(b,event,88),roots.charge(),bad);equal(b,loadWord(b,event,104),scope,bad);
        for(long offset:List.of(56L,64L,112L,120L))constant(b,loadWord(b,event,offset),0,bad);
        equal(b,loadWord(b,event,128),root.worker(),bad);equal(b,loadWord(b,event,136),root.workerGeneration(),bad);
        nonzero(b,loadWord(b,event,8),bad);nonzero(b,loadWord(b,event,32),bad);nonzero(b,loadWord(b,event,96),bad);
        b.move(found,event);b.move(count,add(b,count,b.literal(1)));b.mark(next);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(scan);b.mark(done);
        constant(b,count,1,bad);nonzero(b,found,bad);return found;
    }
    /** Reobserve the typed source claim and exact common adapter admission event under the existing gate. */
    static Reg verifiedAdmissionLocked(R8WordBuilder b,Root root,NativeContext context,SourceKind kind,Reg sourceObservation,
                                        Reg site,Reg ticket,Reg resource,Reg scope,Label bad){
        var roots=R8NativeOperationEvents.roots(b,context,bad);
        Reg original=verifiedSourceLocked(b,root,roots,sourceObservation,eventKind(kind),scope,bad);
        Reg row=verifiedSourceLocked(b,root,roots,site,R8NativeOperationEvents.PRIVATE_ADAPTER_ADMISSION,scope,bad);
        equal(b,loadWord(b,row,32),sourceObservation,bad);equal(b,loadWord(b,row,R8NativeOperationEvents.MEMORY_PAYLOAD),ticket,bad);
        equal(b,loadWord(b,row,R8NativeOperationEvents.MEMORY_PAYLOAD+8),resource,bad);
        equal(b,loadWord(b,row,R8NativeOperationEvents.MEMORY_PAYLOAD+16),context.plan(),bad);
        constant(b,loadWord(b,row,R8NativeOperationEvents.MEMORY_PAYLOAD+72),R8NativePrivateReceipts.sourceCode(kind),bad);
        switch(kind){
            case ADMITTED_STARTUP_ENTRY->{equal(b,payload(b,original,1),context.plan(),bad);equal(b,payload(b,original,2),payload(b,row,3),bad);equal(b,payload(b,original,3),payload(b,row,4),bad);}
            case ADMITTED_NATIVE_EXPORT->{equal(b,payload(b,original,0),context.plan(),bad);equal(b,payload(b,original,1),payload(b,row,3),bad);equal(b,payload(b,original,2),payload(b,row,4),bad);}
            case ADMITTED_MODULE_LIFECYCLE->equal(b,payload(b,original,3),context.plan(),bad);
            default->throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual root adapter source unavailable");
        }
        return row;
    }
}
