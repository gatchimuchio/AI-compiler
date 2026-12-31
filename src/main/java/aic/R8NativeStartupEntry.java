package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.*;
import aic.R8NativeFrameAdmission.Frames;
import aic.R8NativeFrameAdmission.FrameTicket;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeValueFrame.EntryFrames;
import aic.R8NativeValueLowering.Slot;
import aic.R8Product.ArtifactKind;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Product-generated native C main for the exact selected executable entry and its admitted runtime startup. */
final class R8NativeStartupEntry {
    private R8NativeStartupEntry(){}
    record Binding(String machineId,R8NativePlanProducer.Call call,R8NativeSelector.FunctionBinding function,R8NativeSectionProducer.SymbolSpec symbol,
                   R8NativeSectionProducer.FrameAuthority frame,ContentRef selection,ContentRef physicalSignature,boolean environmentDeclared,long scratchBound){
        Binding{Objects.requireNonNull(call);Objects.requireNonNull(function);Objects.requireNonNull(symbol);Objects.requireNonNull(frame);Objects.requireNonNull(selection);Objects.requireNonNull(physicalSignature);}
    }
    /** Actual request-selected artifact/module/entry, including the explicit absence of startup on a library or dependency object. */
    record Selection(R8NativeCompilation.Intent intent,boolean primaryModule,Binding binding,Provider provider){
        Selection{Objects.requireNonNull(intent);boolean selected=intent.emittedKind()==ArtifactKind.EXE&&primaryModule;if(selected!=(binding!=null&&provider!=null))throw unavailable("Actual executable startup selection differs");if(!selected&&(binding!=null||provider!=null))throw unavailable("Unexpected startup body for non-entry module");}
        boolean selected(){return intent.emittedKind()==ArtifactKind.EXE&&primaryModule;}
    }
    record NativeInput(Reg argc,Reg argv,Reg environment){}
    record MainAdmission(Reg startupObservation,Reg physicalStackGrant,Reg actualInputBank,Reg inputObservation,R8NativeStartupResult.Capture resultCapture){}
    record Prepared(Frames frames,FrameTicket ticket,List<Slot> arguments){Prepared{Objects.requireNonNull(frames);Objects.requireNonNull(ticket);arguments=List.copyOf(arguments);}}
    record Started(List<Slot> arguments,Reg start,Reg committed){Started{arguments=List.copyOf(arguments);Objects.requireNonNull(start);Objects.requireNonNull(committed);}}
    enum Cause {NORMAL_RETURN,RETURN_ERROR,TYPED_EXCEPTION,TRAP,CALLEE_REFUSED,INITIALIZATION_FAILED}
    /** Actual retained typed user/initialization disposition and process exit-intent evidence. */
    record Primary(Reg observation,Reg exitIntent){}
    record Finished(Reg exitCode,Reg observation,Reg logicalRetirementStatus,Reg logicalRetirementObservation){}
    interface Provider extends R8NativeRuntimeTablesBootstrap.StartupSource {
        MainAdmission admitMain(R8WordBuilder b,Binding binding,Root root,NativeInput input,Reg expectedArgc,Reg plan,Label refused,Label unknown);
        Reg initializeStatic(R8WordBuilder b,Binding binding,Root root,MainAdmission admitted,Label unknown);
        R8NativeLifecycleRegistry.Authority lifecycleAuthority();
        List<Slot> decodeArguments(R8WordBuilder b,Binding binding,Root root,MainAdmission admitted,NativeInput input,Label unknown);
        Prepared prepareEntry(R8WordBuilder b,Binding binding,Root root,MainAdmission admitted,Reg plan,List<Slot> decoded,Label unknown);
        Started transferEntryArguments(R8WordBuilder b,Binding binding,Root root,MainAdmission admitted,Prepared actual,Reg plan,EntryFrames frames,
                                       R8NativeCallBorrow.ArgumentReceipt receipt,Label unknown);
        Primary observeEntry(R8WordBuilder b,Binding binding,Root root,MainAdmission admitted,Prepared actual,Cause cause,Reg physicalStatus,
                             R8NativeHelperPlans.PacketChoice choice,R8NativeValueFrame.PacketHeader packet,Slot payload,Label unknown);
        Primary observeInitializationFailure(R8WordBuilder b,Binding binding,Root root,MainAdmission admitted,Reg actualStatus,Label unknown);
        Primary observeReaperStartFailure(R8WordBuilder b,Binding binding,Root root,MainAdmission admitted,R8NativeActorReaperThunk.Running actual,Label unknown);
        /** Actual logical closure evidence. The root and receipt directory stay live until the product detaches/clears the worker cells. */
        Finished finishKnown(R8WordBuilder b,Binding binding,Root root,MainAdmission admitted,Primary primary,Cause cause,Reg finalizationStatus,Reg reaperClosure,Label unknown);
        void terminate(R8WordBuilder b,Binding binding,String cause,Reg status);
        void unexpectedTerminalReturn(R8WordBuilder b,Binding binding);
    }
    private static AicException unavailable(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    private static void require(boolean condition,String detail){if(!condition)throw unavailable(detail);}
    private static void scratchBase(R8WordBuilder b,Reg scratch,long offset){
        String isa=R8MirForms.isa(b.target());Reg sp=new Reg(new Register("PHYSICAL",isa.equals("x86_64")?"rsp":isa.equals("aarch64")?"sp":"x2","GPR",64));
        if(isa.equals("aarch64"))b.direct("add.imm",Map.of("sf",new Imm(BigInteger.ONE,1,"UNSIGNED"),"sh",new Imm(BigInteger.ZERO,1,"UNSIGNED"),"imm12",new Imm(BigInteger.ZERO,12,"UNSIGNED"),"rn",sp,"rd",scratch));else b.move(scratch,sp);
        b.pointer(scratch,"STACK");if(offset!=0)b.binary("ADD",scratch,scratch,b.literal(offset));
    }
    /** C main's argc, argv and optionally declared environment use the first integer-class ABI locations on these seven targets. */
    private static NativeInput capture(R8WordBuilder b,Binding binding){
        List<Reg> incoming=R8NativePrivateCalls.arguments(b.target());Reg argc=b.fresh("native-main-argc"),argv=b.fresh("native-main-argv"),environment=b.literal(0);
        b.move(argc,incoming.get(0));b.move(argv,incoming.get(1));if(binding.environmentDeclared())b.move(environment,incoming.get(2));b.move(argc,b.binary("AND",argc,b.literal(0xffffffffL)));
        return new NativeInput(argc,argv,environment);
    }
    static R8NativeSelector.FunctionBody select(R8LegalIR.Result legal,R8NativePlanProducer producer,R8NativeProtectedCalls calls,Selection selected,
                                               R8NativeModuleLifecycleLowering.BoundPlan lifecycle,R8NativeModuleLifecycleLowering.Environment lifecycleEnvironment,
                                               R8NativeActorReaperThunk.Binding reaper,Supplier<String> ids,R8SymbolJson.Checkpoint check){
        check.check();require(selected.selected()&&selected.intent().readyForAuthorization(),"Actual selected executable startup intent unavailable");
        Binding binding=selected.binding();Provider provider=selected.provider();var store=producer.store();var sections=producer.sections();var graph=legal.graph();var function=binding.call().actual().entry();
        store.verifyPresent(selected.intent().intentPlan());store.verifyPresent(selected.intent().requestEnvelope());store.verifyPresent(binding.selection());store.verifyPresent(binding.physicalSignature());
        calls.verifyRegisteredCallback(binding.call().actual(),"STARTUP");
        require(binding.selection().equals(binding.call().actual().authority().source()),"Actual startup selected source differs from retained incoming CallPlan");
        require(function.graph()==graph&&R8TypedCore.seq(graph.module().field("entrypoints")).stream().anyMatch(raw->function.function().id().equals(R8TypedCore.text(R8TypedCore.record(raw),"id"))),"Selected native startup entry differs from accepted module");
        require(lifecycle!=null&&lifecycleEnvironment!=null&&lifecycle.graph==graph&&lifecycle.resolved.resolution().root().graph()==graph&&lifecycle.calls.size()==lifecycle.rows.size(),"Executable requires actual complete resolved lifecycle graph");
        var frame=binding.function();var symbol=binding.symbol();String main=graph.target()==Target.T_MX||graph.target()==Target.T_MA?"_main":"main";
        require(binding.machineId()!=null&&!binding.machineId().equals(function.function().id())&&symbol.name().equals(main)&&symbol.kind().equals("FUNCTION")&&symbol.binding().equals("GLOBAL")&&symbol.signature().equals(frame.signature())&&frame.signature().equals(binding.physicalSignature()),"Exact C main startup body identity differs");
        require(frame.section().equals(sections.sectionId("CODE","ORDINARY"))&&frame.outgoingBytes()==binding.frame().outgoingBytes()&&binding.scratchBound()>=0,"Invalid actual native startup frame proof");
        require(("DP09-ABI-"+graph.target().id).equals(frame.abi().get("id")),"Actual native startup target ABI differs");
        store.verifyPresent(frame.frameRequirements());store.verifyPresent(frame.signature());store.verifyPresent(symbol.source());
        String source=legal.operations().stream().filter(op->op.opcode().equals("function.declare")&&function.function().id().equals(op.source().function())).findFirst().orElseThrow(()->unavailable("Actual startup declaration source missing")).id();
        String prefix=frame.bodyId();Label epilogue=new Label(prefix+"-return",frame.section(),null),refused=new Label(prefix+"-startup-refused",frame.section(),null),unknown=new Label(prefix+"-startup-unresolved",frame.section(),null),guardStop=new Label(prefix+"-startup-stop-returned",frame.section(),null);
        Reg scratch=new Reg(new Register("VIRTUAL",prefix+"-scratch-base","GPR",64)),returnReg=R8NativePrivateCalls.status(graph.target());
        R8WordBuilder b=new R8WordBuilder(graph.target(),prefix,frame.section(),List.of(source),scratch,returnReg,epilogue,null,null,check);
        long scratchOffset=Math.addExact(Math.max(frame.outgoingBytes(),R8NativePrivateCalls.homeBytes(b.target())),15)&-16L;scratchBase(b,scratch,scratchOffset);
        NativeInput nativeInput=capture(b,binding);atMost(b,nativeInput.argc(),b.literal(Integer.MAX_VALUE),refused);pointer(b,nativeInput.argv(),8,refused);
        var selectedRoot=calls.startupRootAdmission(b,provider,refused);
        Reg expectedArgc=R8NativeLoaderRoot.startupArgc(b,selectedRoot.slot().nativeGrant(),refused);
        equal(b,nativeInput.argc(),expectedArgc,refused);
        Root root=calls.initializeStartupRoot(b,selectedRoot,unknown);
        Reg plan=b.fresh("startup-private-call-plan");R8NativeSymbolAddress.emitPrivate(b,plan,binding.call().address(),ids,unknown);
        MainAdmission admitted=Objects.requireNonNull(provider.admitMain(b,binding,root,nativeInput,expectedArgc,plan,refused,unknown));
        for(Reg proof:List.of(admitted.startupObservation(),admitted.physicalStackGrant(),admitted.inputObservation()))nonzero(b,proof,unknown);
        if(function.args().slots().isEmpty())constant(b,admitted.actualInputBank(),0,unknown);else nonzero(b,admitted.actualInputBank(),unknown);
        Reg absent=b.literal(0);NativeContext context=new NativeContext(root.context(),absent,absent,absent);
        R8NativeStaticImportInitialization.emit(b,root,sections.staticImportInitialization(),legal.graph(),ids,refused,unknown);
        Reg staticReady=Objects.requireNonNull(provider.initializeStatic(b,binding,root,admitted,unknown));nonzero(b,staticReady,unknown);
        var instance=R8NativeLifecycleRegistry.initialize(b,context,root,lifecycle,provider.lifecycleAuthority(),unknown,unknown);
        require((reaper!=null)==R8NativeActorReaperThunk.required(lifecycle.resolved),"Actual complete root graph reaper registration differs");
        R8NativeActorReaperThunk.Running reaperRunning=reaper==null?null:R8NativeActorReaperThunk.start(b,reaper,root,admitted.startupObservation(),ids,unknown);
        if(reaperRunning!=null){Label ready=b.label("startup-reaper-ready");b.branchZero(reaperRunning.launch().status(),ready);Primary failure=Objects.requireNonNull(provider.observeReaperStartFailure(b,binding,root,admitted,reaperRunning,unknown));finish(b,binding,provider,calls,root,admitted,context,lifecycle,lifecycleEnvironment,instance,reaperRunning,failure,Cause.INITIALIZATION_FAILED,ids,epilogue,unknown);b.mark(ready);}
        Reg init=R8NativeModuleLifecycleLowering.runStartup(b,lifecycleEnvironment,calls,context,lifecycle,instance,true,ids,unknown);
        Label entered=b.label("startup-initialization-completed");b.branchZero(init,entered);atMost(b,init,b.literal(3),unknown);R8NativeGuardLowering.require(b,not(b,eq(b,init,b.literal(2))),unknown);
        Primary failed=Objects.requireNonNull(provider.observeInitializationFailure(b,binding,root,admitted,init,unknown));
        finish(b,binding,provider,calls,root,admitted,context,lifecycle,lifecycleEnvironment,instance,reaperRunning,failed,Cause.INITIALIZATION_FAILED,ids,epilogue,unknown);
        Label callBegin=b.label("startup-private-call-before"),callEnd=b.label("startup-private-call-after");
        b.mark(entered);executeEntry(b,binding,provider,calls,root,admitted,nativeInput,plan,context,lifecycle,lifecycleEnvironment,instance,reaperRunning,ids,epilogue,unknown,callBegin,callEnd);
        b.mark(refused);provider.terminate(b,binding,"STARTUP_PRECHECK_REFUSED",b.literal(3));b.jump(guardStop);
        b.mark(unknown);provider.terminate(b,binding,"STARTUP_OR_FINALIZATION_UNRESOLVED",b.literal(2));b.jump(guardStop);
        b.mark(guardStop);provider.unexpectedTerminalReturn(b,binding);Label held=b.label("startup-guard-stop-pending");b.jump(held);b.mark(held);b.jump(held);
        b.mark(epilogue);b.terminate();R8WordBuilder.Output output=b.finish();long actualScratch=Math.max(16,output.scratchBytes());
        if(Math.addExact(scratchOffset,actualScratch)>binding.scratchBound())throw new AicException("E_LIMIT","Actual generated native main exceeds admitted frame bound");
        sections.registerBody(null,binding.machineId(),symbol,binding.frame());
        if(graph.target()==Target.T_LX||graph.target()==Target.T_LA){
            registerCallMarker(sections,binding,callBegin,"aic_startup_before_private_call","BEFORE");
            registerCallMarker(sections,binding,callEnd,"aic_startup_after_private_call","AFTER");
        }
        return new R8NativeSelector.FunctionBody(new MachineFunction(binding.machineId(),frame.signature(),frame.abi(),frame.frameRequirements(),output.blocks()),actualScratch,scratchOffset,output.fixups(),Map.of(),prefix+"-entry",epilogue.labelId());
    }
    private static void registerCallMarker(R8NativeSectionProducer sections,Binding binding,Label label,String name,String phase){
        var call=binding.call();var attributes=Json.obj("native_startup_call_marker",phase,"actual_startup_entry_ref",call.actual().entry().ref().wire(),"actual_startup_call_plan_ref",call.actual().ref().wire(),"actual_startup_callee_symbol_id",call.callee().symbolId(),"actual_startup_main_symbol_id",binding.symbol().id());
        sections.registerLabel(label.labelId(),new R8NativeSectionProducer.SymbolSpec(label.labelId(),name,"LOCAL","DEFAULT","NOTYPE",binding.selection(),ContentRef.notCreated("Generated startup call marker"),binding.physicalSignature(),true,attributes,binding.symbol().abiProfile()));
    }
    private static void executeEntry(R8WordBuilder b,Binding binding,Provider provider,R8NativeProtectedCalls calls,Root root,MainAdmission admitted,NativeInput input,Reg plan,NativeContext context,
                                     R8NativeModuleLifecycleLowering.BoundPlan lifecycle,R8NativeModuleLifecycleLowering.Environment environment,R8NativeModuleLifecycleLowering.Instance instance,
                                     R8NativeActorReaperThunk.Running reaperRunning,Supplier<String> ids,Label epilogue,Label unknown,Label callBegin,Label callEnd){
        var function=binding.call().actual().entry();var graph=function.graph();
        List<Slot> decoded=List.copyOf(provider.decodeArguments(b,binding,root,admitted,input,unknown));R8NativeValueFrame.validateRegisters(b,graph,function.args(),decoded,unknown);
        Prepared prepared=Objects.requireNonNull(provider.prepareEntry(b,binding,root,admitted,plan,decoded,unknown));R8NativeValueFrame.validateRegisters(b,graph,function.args(),prepared.arguments(),unknown);
        for(int i=0;i<decoded.size();i++)R8NativeFunctionTransport.preservePacket(b,graph,decoded.get(i),prepared.arguments().get(i),unknown);
        var reservation=calls.reserveAdapter(b,context,root,binding.call().actual(),prepared.frames(),prepared.ticket(),plan,R8NativePrivateReceipts.SourceKind.ADMITTED_STARTUP_ENTRY,admitted.startupObservation(),prepared.arguments(),unknown);
        Label held=b.label("startup-private-call-held"),normal=b.label("startup-private-call-return"),trap=b.label("startup-private-call-trap"),refused=b.label("startup-private-call-refused"),interrupted=b.label("startup-private-call-unknown");
        EntryFrames frames=reservation.frames();Started started=Objects.requireNonNull(provider.transferEntryArguments(b,binding,root,admitted,prepared,plan,frames,calls.argumentReceipt(b,context,reservation,held),held));
        R8NativeValueFrame.validateRegisters(b,graph,function.args(),started.arguments(),held);for(int i=0;i<decoded.size();i++)R8NativeFunctionTransport.preserveBits(b,graph,decoded.get(i),started.arguments().get(i),held);
        calls.verifyAdapterArguments(b,reservation,started.start(),started.committed(),held);R8NativeValueFrame.storeFrame(b,graph,frames.arguments(),started.arguments(),held);
        calls.argumentPacketReady(b,context,reservation,started.arguments(),graph,held);calls.invocationIntent(b,context,reservation,held);
        var candidate=calls.startupTarget(binding.call());
        b.mark(callBegin);
        Reg status=R8NativePrivateCalls.emit(b,candidate,new R8NativePrivateCalls.Pointers(root.context(),plan,frames.arguments().base(),frames.result().base()),ids);
        b.mark(callEnd);
        R8NativePrivateCalls.dispatchStatus(b,status,new R8NativePrivateCalls.StatusEdges(normal,trap,interrupted,refused));
        b.mark(trap);calls.beginFailedReturn(b,context,reservation,status,1,held);
        completeEntry(b,binding,provider,calls,root,admitted,prepared,reservation,context,lifecycle,environment,instance,reaperRunning,Cause.TRAP,status,1,null,null,null,ids,epilogue,held,unknown);
        b.mark(refused);calls.beginFailedReturn(b,context,reservation,status,3,held);
        completeEntry(b,binding,provider,calls,root,admitted,prepared,reservation,context,lifecycle,environment,instance,reaperRunning,Cause.CALLEE_REFUSED,status,3,null,null,null,ids,epilogue,held,unknown);
        b.mark(interrupted);calls.beginFailedReturn(b,context,reservation,status,2,held);b.jump(unknown);
        b.mark(normal);calls.claimReturned(b,context,reservation,status,0,held);
        var result=R8NativeValueFrame.bindFrame(b,function.result(),frames.result().base(),frames.instance(),frames.result().frameSpace(),frames.result().bitmapSpace(),held);
        equal(b,result.bitmap(),frames.result().bitmap(),held);R8NativeValueFrame.disjoint(b,frames.arguments(),result,held);var packet=R8NativeValueFrame.readPacketHeader(b,result,held);calls.verifyClaimedPacket(b,reservation,packet.origin(),held);
        for(var choice:function.result().packet().choices()){
            Label next=b.label("startup-other-private-result");b.branchZero(and(b,eq(b,packet.kind(),b.literal(choice.code())),eq(b,packet.typeIndex(),b.literal(choice.typeIndex()))),next);
            Slot value=R8NativeValueFrame.loadPacketChoice(b,graph,result,packet,choice,held);
            if(choice.exception())completeEntry(b,binding,provider,calls,root,admitted,prepared,reservation,context,lifecycle,environment,instance,reaperRunning,Cause.TYPED_EXCEPTION,status,0,choice,packet,value,ids,epilogue,held,unknown);
            else{
                Reg error=returnError(b,function,value);
                if(error!=null){Label ordinary=b.label("startup-private-normal-result");b.branchZero(error,ordinary);
                    completeEntry(b,binding,provider,calls,root,admitted,prepared,reservation,context,lifecycle,environment,instance,reaperRunning,Cause.RETURN_ERROR,status,0,choice,packet,value,ids,epilogue,held,unknown);b.mark(ordinary);}
                completeEntry(b,binding,provider,calls,root,admitted,prepared,reservation,context,lifecycle,environment,instance,reaperRunning,Cause.NORMAL_RETURN,status,0,choice,packet,value,ids,epilogue,held,unknown);
            }
            b.mark(next);
        }
        b.jump(held);b.mark(held);calls.holdAdapter(b,context,reservation,unknown);b.jump(unknown);
    }
    private static Reg returnError(R8WordBuilder b,R8NativeHelperPlans.FunctionEntry function,Slot value){
        var unwind=R8TypedCore.record(function.function().signature().syntax().field("unwind_policy"));var policy=R8TypedCore.record(unwind.field("return_error"));
        if(!"TYPED_RESULT_VARIANT".equals(R8TypedCore.text(policy,"kind")))return null;
        require(value!=null&&value.type().kind()==R8TypedCore.TypeKind.VARIANT,"Actual declared startup ReturnError variant missing");
        int width=function.graph().type(value.type().field("tag_type")).width();long offset=function.layouts().get(value.type().id()).variant().tagOffset().longValueExact();BigInteger tag=new BigInteger(R8TypedCore.text(policy,"error_tag")).mod(BigInteger.ONE.shiftLeft(width));Reg match=b.literal(1);int bits=0;
        for(int i=0;i<value.pieces().size();i++){
            var piece=value.pieces().get(i);if(piece.path().size()!=1||!piece.path().get(0).kind().equals("VARIANT_TAG"))continue;
            int shift=Math.toIntExact(Math.multiplyExact(Math.subtractExact(piece.byteOffset(),offset),8));BigInteger expected=tag.shiftRight(shift).and(BigInteger.ONE.shiftLeft(piece.bitWidth()).subtract(BigInteger.ONE));match=and(b,match,eq(b,value.registers().get(i),b.literal(expected)));bits+=piece.bitWidth();
        }
        require(bits==width,"Actual startup result tag geometry differs");return match;
    }
    private static void completeEntry(R8WordBuilder b,Binding binding,Provider provider,R8NativeProtectedCalls calls,Root root,MainAdmission admitted,Prepared prepared,
                                      R8NativeProtectedCalls.Reservation reservation,NativeContext context,R8NativeModuleLifecycleLowering.BoundPlan lifecycle,
                                      R8NativeModuleLifecycleLowering.Environment environment,R8NativeModuleLifecycleLowering.Instance instance,R8NativeActorReaperThunk.Running reaperRunning,Cause cause,Reg status,int classification,
                                      R8NativeHelperPlans.PacketChoice choice,R8NativeValueFrame.PacketHeader packet,Slot payload,Supplier<String> ids,
                                      Label epilogue,Label held,Label unknown){
        Primary primary=Objects.requireNonNull(provider.observeEntry(b,binding,root,admitted,prepared,cause,status,choice,packet,payload,held));
        nonzero(b,primary.observation(),held);nonzero(b,primary.exitIntent(),held);
        if(classification==0)calls.settleReturned(b,context,reservation,primary.observation(),held);
        else calls.failedReturn(b,context,reservation,primary.observation(),classification,held);
        finish(b,binding,provider,calls,root,admitted,context,lifecycle,environment,instance,reaperRunning,primary,cause,ids,epilogue,unknown);
    }
    private static void finish(R8WordBuilder b,Binding binding,Provider provider,R8NativeProtectedCalls calls,Root root,MainAdmission admitted,NativeContext context,
                               R8NativeModuleLifecycleLowering.BoundPlan lifecycle,R8NativeModuleLifecycleLowering.Environment environment,
                               R8NativeModuleLifecycleLowering.Instance instance,R8NativeActorReaperThunk.Running reaperRunning,Primary primary,Cause cause,Supplier<String> ids,Label epilogue,Label unknown){
        nonzero(b,primary.observation(),unknown);nonzero(b,primary.exitIntent(),unknown);
        Reg fini=R8NativeModuleLifecycleLowering.runStartup(b,environment,calls,context,lifecycle,instance,false,ids,unknown);atMost(b,fini,b.literal(3),unknown);R8NativeGuardLowering.require(b,not(b,eq(b,fini,b.literal(2))),unknown);
        Reg reaperClosure=reaperRunning==null?b.literal(0):R8NativeActorReaperThunk.stop(b,reaperRunning,root,primary.observation(),fini,unknown);
        Finished actual=Objects.requireNonNull(provider.finishKnown(b,binding,root,admitted,primary,cause,fini,reaperClosure,unknown));nonzero(b,actual.observation(),unknown);atMost(b,actual.exitCode(),b.literal(0xffffffffL),unknown);
        constant(b,actual.logicalRetirementStatus(),0,unknown);nonzero(b,actual.logicalRetirementObservation(),unknown);
        calls.closeStartupRoot(b,root,actual.logicalRetirementStatus(),actual.logicalRetirementObservation(),unknown);
        // C int return: RV64 requires canonical sign extension of the 32-bit result.
        Reg nativeCode=actual.exitCode();if(b.target()==Target.T_LR)nativeCode=b.binary("ASHR",b.binary("SHL",nativeCode,b.literal(32)),b.literal(32));
        b.move(R8NativePrivateCalls.status(b.target()),nativeCode);b.jump(epilogue);
    }
}
