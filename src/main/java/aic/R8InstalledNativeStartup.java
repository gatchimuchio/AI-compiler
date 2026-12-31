package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeCompilerMaterial.AdapterFrame;
import aic.R8NativeCompilerMaterial.Expected;
import aic.R8NativeCompilerMaterial.Installation;
import aic.R8NativeCompilerMaterial.StartupAdapter;
import aic.R8NativeFrameAdmission.FrameTicket;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.PacketChoice;
import aic.R8NativeRuntimeRoot.Endpoint;
import aic.R8NativeRuntimeRoot.NativeGrant;
import aic.R8NativeRuntimeRoot.SlotGrant;
import aic.R8NativeRuntimeRoot.WorkerSlot;
import aic.R8NativeStartupEntry.*;
import aic.R8NativeValueFrame.EntryFrames;
import aic.R8NativeValueFrame.PacketHeader;
import aic.R8NativeValueLowering.Slot;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Installed guarded startup producer for an explicitly declared native executable entry. */
final class R8InstalledNativeStartup implements Provider {
    private static final long STARTUP_ADMISSION=100, STARTUP_INPUT=101, STATIC_READY=104, EXIT_INTENT=105, LOGICAL_CLOSE=106;
    private final R8NativeRuntimeTablesBootstrap.StartupSource rootSource;
    private final R8InstalledPrivateFrames frames;
    private final Installation installation;
    private final R8NativeLifecycleRegistry.Authority lifecycle=new R8InstalledLifecycleRegistry();

    private R8InstalledNativeStartup(Installation installation,R8InstalledPrivateFrames frames){
        this.installation=installation;this.frames=frames;
        if(!(installation.root().authority() instanceof R8NativeRuntimeTablesBootstrap.StartupSource source))throw missing("Actual installed guarded startup root producer unavailable");
        rootSource=source;
    }
    static StartupAdapter create(R8EvidenceStore store,Installation installation,Expected expected,R8InstalledPrivateFrames frames,Supplier<String> ids){
        var entry=expected.entry();var signature=entry.function().signature();
        if(signature.parameters().size()!=entry.args().slots().size()||signature.parameters().stream().anyMatch(p->!"COPY".equals(p.passMode()))
                ||!R8NativeStartupBank.valueOnly(entry.args())||!R8NativeStartupBank.valueOnly(entry.result()))
            throw missing("Actual startup managed/non-copy value transport requires protected custody");
        var result=signature.resultType();
        var kind=entry.graph().target().id;
        if(installation.resolved().resolution().modules().stream().flatMap(module->module.graph().globals().values().stream()).anyMatch(global->
                !List.of("T-LX","T-LA").contains(kind)||!R8LinuxGlobalStorage.supportsDeclaration(global)))
            throw missing("Actual protected general static and TLS startup registration provider unavailable");
        for(ContentRef ref:List.of(entry.ref(),entry.signature(),installation.intent().intentPlan(),installation.guard(),installation.runtime(),installation.resolved().initPlan(),installation.installedReceiptProvider()))store.verifyPresent(ref);
        ContentRef physical=retain(store,installation,ids,Json.obj("kind","NATIVE_EXECUTABLE_STARTUP_SIGNATURE","state","COMPILE_PLAN","target",kind,
                "abi_id","DP09-ABI-"+kind,"arguments",List.of("I32","NATIVE_POINTER64"),"result","I32","actual_entry_ref",entry.ref().wire(),"actual_guard_ref",installation.guard().wire()));
        ContentRef cleanup=retain(store,installation,ids,Json.obj("kind","NATIVE_EXECUTABLE_STARTUP_CLEANUP","state","COMPILE_PLAN","actual_lifecycle_plan_ref",installation.resolved().initPlan().wire(),
                "actual_entry_ref",entry.ref().wire(),"actual_receipt_provider_ref",installation.installedReceiptProvider().wire(),"unknown_policy","HELD_NO_RETRY","native_observation","NOT_RUN"));
        ContentRef continuation=retain(store,installation,ids,Json.obj("kind","NATIVE_EXECUTABLE_STARTUP_CONTINUATION","state","COMPILE_PLAN","actual_entry_ref",entry.ref().wire(),"physical_signature_ref",physical.wire(),
                "actual_intent_plan_ref",installation.intent().intentPlan().wire(),"exit_conversion",result==null||result.isVoid()?"VOID_NORMAL_RETURN_ZERO":signedExit(result)?"SIGNED_I32_BITS":"PROTECTED_TYPED_RESULT_WITH_NORMAL_NATIVE_STATUS","args_layout_ref",entry.args().ref().wire(),"result_layout_ref",entry.result().ref().wire(),"actual_cleanup_ref",cleanup.wire(),"native_observation","NOT_RUN"));
        return new StartupAdapter(new AdapterFrame(physical,cleanup,continuation,false),false,new R8InstalledNativeStartup(installation,frames));
    }
    private static boolean signedExit(R8TypedCore.Type type){
        return type!=null&&type.kind()==R8TypedCore.TypeKind.INT&&type.width()==32&&type.signed();
    }
    private static ContentRef retain(R8EvidenceStore store,Installation installation,Supplier<String> ids,Map<String,Object> value){
        return store.putBytes(ids.get(),"application/json",Json.canonicalBytes(value,installation.grant().profile().cap("per_file_bytes"),Math.toIntExact(installation.grant().profile().cap("parse_depth")),store::checkpointGuarded));
    }
    private static AicException missing(String text){return new AicException("E_ENFORCEMENT_UNAVAILABLE",text);}
    @Override public NativeGrant admit(R8WordBuilder b,Endpoint endpoint,Label refused){return rootSource.admit(b,endpoint,refused);}
    @Override public SlotGrant observe(R8WordBuilder b,Endpoint endpoint,NativeGrant grant,Reg slot,Label refused){return rootSource.observe(b,endpoint,grant,slot,refused);}
    @Override public Root actualRoot(R8WordBuilder b,Endpoint endpoint,NativeGrant grant,SlotGrant slot,Label refused){return rootSource.actualRoot(b,endpoint,grant,slot,refused);}
    @Override public R8NativeRuntimeTablesBootstrap.StartupMaterial initialization(R8WordBuilder b,Endpoint endpoint,WorkerSlot admitted,Label refused){
        return rootSource.initialization(b,endpoint,admitted,refused);
    }
    private static NativeContext context(R8WordBuilder b,Root root){Reg zero=b.literal(0);return new NativeContext(root.context(),zero,zero,zero);}
    private static Reg event(R8WordBuilder b,Root root,Reg source,long kind,List<Reg> facts,Label refused,Label unknown){
        NativeContext context=context(b,root);R8NativeFrameAdmission.verifyRoot(b,context,root,refused);
        var scope=R8NativeActorLowering.privateFrameRows(b,context,refused);constant(b,field(b,scope.depthRow(),"FrameDepthRecord","current_depth"),0,refused);
        var runtime=new R8NativeArenaAllocator.Runtime(context,R8NativeOperationGuardRoot.validatedArenaDirectory(b,context,refused),root.actor(),scope.activeScope());
        var roots=R8NativeOperationEvents.roots(b,context,refused);var reserved=R8NativeOperationEvents.reserveAdapterMemory(b,runtime,roots,root,source,1,refused,unknown);
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("startup-event-unresolved"),ready=b.label("startup-event-observed");acquire(b,gate);
        Reg row=R8NativeOperationEvents.memoryRow(b,reserved,bad),id=loadWord(b,row,0);nonzero(b,id,bad);
        R8NativeOperationEvents.publishMemory(b,reserved,row,kind,facts,bad);
        constant(b,loadWord(b,row,72),kind,bad);constant(b,loadWord(b,row,80),R8NativeOperationEvents.KNOWN,bad);for(int i=0;i<facts.size();i++)equal(b,loadWord(b,row,R8NativeOperationEvents.MEMORY_PAYLOAD+8L*i),facts.get(i),bad);
        R8NativeOperationEvents.finishMemory(b,reserved,bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);return id;
    }
    @Override public MainAdmission admitMain(R8WordBuilder b,Binding binding,Root root,NativeInput input,Reg expectedArgc,Reg plan,Label refused,Label unknown){
        R8NativeFrameAdmission.verifyRoot(b,context(b,root),root,refused);
        equal(b,input.argc(),expectedArgc,refused);pointer(b,input.argv(),8,refused);constant(b,input.environment(),0,refused);
        var stack=R8NativeRuntimeRoot.admitStack(b,root,binding.call().callee().frame().stackBound(),refused);
        Reg actual=event(b,root,root.observation(),STARTUP_ADMISSION,List.of(root.observation(),plan,stack.grantId(),stack.observation(),stack.pointer(),stack.required(),input.argc(),input.argv(),expectedArgc,bindingEntry(b,binding)),refused,unknown);
        var entry=binding.call().actual().entry();
        var bank=root.startupInput();
        if(bank==null)throw missing("Actual loader input bank coordinates unavailable");
        Reg inputObservation=actual;
        if(entry.args().slots().isEmpty()){
            for(Reg coordinate:List.of(bank.frame(),bank.extent(),bank.bitmap(),bank.bitmapExtent(),bank.observation()))constant(b,coordinate,0,refused);
        }else{
            bindInput(b,root,entry,refused);nonzero(b,bank.observation(),refused);
            inputObservation=event(b,root,actual,STARTUP_INPUT,List.of(actual,bank.frame(),bank.extent(),bank.bitmap(),bank.bitmapExtent(),bank.observation()),refused,unknown);
        }
        var capture=R8NativeStartupResult.reserve(b,root,actual,entry,refused,unknown);
        return new MainAdmission(actual,stack.grantId(),bank.frame(),inputObservation,capture);
    }
    private static Reg bindingEntry(R8WordBuilder b,Binding binding){return b.literal(binding.call().actual().entry().functionIndex());}
    @Override public Reg initializeStatic(R8WordBuilder b,Binding binding,Root root,MainAdmission admitted,Label unknown){
        // Factory admits this concrete route only for a resolved graph without static/TLS declarations.
        var count=installation.resolved().resolution().modules().size();
        return event(b,root,admitted.startupObservation(),STATIC_READY,List.of(admitted.startupObservation(),root.observation(),b.literal(count),b.literal(0)),unknown,unknown);
    }
    @Override public R8NativeLifecycleRegistry.Authority lifecycleAuthority(){return lifecycle;}
    @Override public List<Slot> decodeArguments(R8WordBuilder b,Binding binding,Root root,MainAdmission admitted,NativeInput input,Label unknown){
        var entry=binding.call().actual().entry();nonzero(b,admitted.inputObservation(),unknown);
        if(entry.args().slots().isEmpty()){constant(b,admitted.actualInputBank(),0,unknown);return List.of();}
        equal(b,admitted.actualInputBank(),root.startupInput().frame(),unknown);
        var bound=bindInput(b,root,entry,unknown);
        var decoded=R8NativeValueFrame.loadFrame(b,entry.graph(),bound,unknown);
        R8NativeValueFrame.validateCanonicalInactiveRegisters(b,entry.graph(),entry.args(),decoded,unknown);return decoded;
    }
    private static R8NativeValueFrame.FrameAccess bindInput(R8WordBuilder b,Root root,R8NativeHelperPlans.FunctionEntry entry,Label refused){
        var bank=root.startupInput();var shape=entry.args();
        constant(b,bank.extent(),shape.totalBytes(),refused);constant(b,bank.bitmapExtent(),shape.initBitmapBytes(),refused);
        var bound=R8NativeValueFrame.bindFrame(b,shape,bank.frame(),root.instance(),"HEAP","HEAP",refused);
        equal(b,bound.bitmap(),bank.bitmap(),refused);return bound;
    }
    @Override public Prepared prepareEntry(R8WordBuilder b,Binding binding,Root root,MainAdmission admitted,Reg plan,List<Slot> decoded,Label unknown){
        var prepared=frames.prepareAdapter(b,root,binding.call(),plan,R8NativePrivateReceipts.SourceKind.ADMITTED_STARTUP_ENTRY,admitted.startupObservation(),unknown,unknown);
        return new Prepared(prepared.frames(),prepared.ticket(),decoded);
    }
    @Override public Started transferEntryArguments(R8WordBuilder b,Binding binding,Root root,MainAdmission admitted,Prepared actual,Reg plan,EntryFrames staged,
                                                   R8NativeCallBorrow.ArgumentReceipt receipt,Label unknown){
        FrameTicket started=frames.startAdapter(b,new NativeContext(root.context(),plan,actual.frames().arguments().address(),actual.frames().result().address()),actual.ticket(),receipt,unknown);
        return new Started(actual.arguments(),started.startObservation(),started.argumentsObservation());
    }
    @Override public Primary observeEntry(R8WordBuilder b,Binding binding,Root root,MainAdmission admitted,Prepared actual,Cause cause,Reg physicalStatus,PacketChoice choice,PacketHeader packet,Slot payload,Label unknown){
        if(cause!=Cause.NORMAL_RETURN||packet==null||choice==null)return unresolved(b);
        constant(b,physicalStatus,0,unknown);constant(b,packet.origin(),0,unknown);
        Reg terminal=frames.observeAdapterReturn(b,root,actual.ticket(),physicalStatus,unknown);
        Reg observation=frames.finishAdapter(b,root,actual.ticket(),packet.origin(),terminal,unknown);
        Reg exit=b.literal(0);
        if(payload!=null&&signedExit(payload.type())){
            if(payload.registers().size()!=1)throw missing("Actual checked signed i32 startup exit packet differs");
            b.move(exit,and(b,payload.registers().get(0),b.literal(0xffffffffL)));
        }
        Reg typed=R8NativeStartupResult.capture(b,root,admitted.startupObservation(),admitted.resultCapture(),binding.call().actual().entry(),
                actual.ticket(),observation,choice,packet,payload,exit,unknown);
        Reg intent=event(b,root,admitted.startupObservation(),EXIT_INTENT,List.of(admitted.startupObservation(),actual.ticket().ticket(),observation,exit,packet.kind(),packet.typeIndex(),packet.origin(),typed),unknown,unknown);
        return new Primary(observation,intent);
    }
    private static Primary unresolved(R8WordBuilder b){Reg absent=b.literal(0);return new Primary(absent,absent);}
    @Override public Primary observeInitializationFailure(R8WordBuilder b,Binding binding,Root root,MainAdmission admitted,Reg actualStatus,Label unknown){return unresolved(b);}
    @Override public Primary observeReaperStartFailure(R8WordBuilder b,Binding binding,Root root,MainAdmission admitted,R8NativeActorReaperThunk.Running actual,Label unknown){return unresolved(b);}
    private static Reg observedExit(R8WordBuilder b,Root root,MainAdmission admitted,Primary primary,Label unknown){
        var roots=R8NativeOperationEvents.roots(b,context(b,root),unknown);
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("startup-exit-intent-invalid"),ready=b.label("startup-exit-intent-observed");acquire(b,gate);
        Reg used=loadWord(b,roots.guard(),160),cursor=b.literal(0),found=b.literal(0);atMost(b,used,roots.memoryCapacity(),bad);
        Reg exit=b.literal(0);Label scan=b.label("startup-exit-intent-scan"),next=b.label("startup-exit-intent-next"),done=b.label("startup-exit-intent-found");
        b.mark(scan);b.branchZero(ult(b,cursor,used),done);
        Reg row=checkedAdd(b,roots.memoryBase(),checkedMultiply(b,cursor,R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES,bad),bad);b.pointer(row,"HEAP");
        b.branchZero(eq(b,loadWord(b,row,0),primary.exitIntent()),next);constant(b,found,0,bad);b.move(found,row);
        constant(b,loadWord(b,row,72),EXIT_INTENT,bad);constant(b,loadWord(b,row,80),R8NativeOperationEvents.KNOWN,bad);
        equal(b,loadWord(b,row,16),root.instance(),bad);equal(b,loadWord(b,row,24),root.generation(),bad);
        equal(b,loadWord(b,row,40),root.actor(),bad);equal(b,loadWord(b,row,48),root.actorGeneration(),bad);equal(b,loadWord(b,row,128),root.worker(),bad);equal(b,loadWord(b,row,136),root.workerGeneration(),bad);
        equal(b,loadWord(b,row,R8NativeOperationEvents.MEMORY_PAYLOAD),admitted.startupObservation(),bad);
        equal(b,loadWord(b,row,R8NativeOperationEvents.MEMORY_PAYLOAD+16),primary.observation(),bad);b.move(exit,loadWord(b,row,R8NativeOperationEvents.MEMORY_PAYLOAD+24));atMost(b,exit,b.literal(0xffffffffL),bad);nonzero(b,loadWord(b,row,R8NativeOperationEvents.MEMORY_PAYLOAD+56),bad);
        b.mark(next);b.move(cursor,checkedAdd(b,cursor,b.literal(1),bad));b.jump(scan);b.mark(done);nonzero(b,found,bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);return exit;
    }
    @Override public Finished finishKnown(R8WordBuilder b,Binding binding,Root root,MainAdmission admitted,Primary primary,Cause cause,Reg finalizationStatus,Reg reaperClosure,Label unknown){
        if(cause!=Cause.NORMAL_RETURN){Reg zero=b.literal(0);return new Finished(zero,zero,b.literal(2),zero);}
        constant(b,finalizationStatus,0,unknown);constant(b,reaperClosure,0,unknown);Reg exit=observedExit(b,root,admitted,primary,unknown);
        var scope=R8NativeActorLowering.privateFrameRows(b,context(b,root),unknown);
        for(String counter:List.of("current_depth","reserved_depth","unknown_hold"))constant(b,field(b,scope.depthRow(),"FrameDepthRecord",counter),0,unknown);
        Reg observed=event(b,root,admitted.startupObservation(),LOGICAL_CLOSE,List.of(primary.observation(),primary.exitIntent(),exit,finalizationStatus,reaperClosure,scope.activeScope()),unknown,unknown);
        // The subsequent protected detach checks every receipt before clearing the runtime root.
        return new Finished(exit,observed,b.literal(0),observed);
    }
    @Override public void terminate(R8WordBuilder b,Binding binding,String cause,Reg status){
        // No approved direct native stop endpoint is available at these pre-root and unresolved
        // boundaries. The generated caller remains in its guard-held path, never returning a
        // normal exit or claiming that the independent watchdog acknowledged a stop.
        b.move(R8NativePrivateCalls.status(b.target()),status);
    }
    @Override public void unexpectedTerminalReturn(R8WordBuilder b,Binding binding){b.literal(R8NativePrivateCalls.status(b.target()),2);}
}
