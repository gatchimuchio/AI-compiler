package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.*;
import aic.R8NativeFrameAdmission.Root;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** One product-owned reaper for the actual executable runtime and shared actor registry. */
final class R8NativeActorReaperThunk {
    private R8NativeActorReaperThunk(){}
    record Material(ContentRef nativeReaperPlan,ContentRef physicalSignature,ContentRef frameRequirements,R8NativeSectionProducer.FrameAuthority frame,long scratchBound,Provider provider){
        Material{for(Object p:List.of(nativeReaperPlan,physicalSignature,frameRequirements,frame,provider))Objects.requireNonNull(p);require(scratchBound>=0,"Actual reaper body scratch bound unavailable");}
    }
    record Binding(String machineId,String source,R8NativeSelector.FunctionBinding function,R8NativeSymbolAddress.Binding address,ContentRef registration,Material material){}
    record Reservation(Reg reservation,Reg actor,Reg actorGeneration,Reg worker,Reg workerGeneration,Reg envelope,Reg physicalStackGrant,Reg guardedStart){
        Reservation{for(Reg r:List.of(reservation,actor,actorGeneration,worker,workerGeneration,envelope,physicalStackGrant,guardedStart))Objects.requireNonNull(r);}
    }
    record Launch(Reg status,Reg reservation,Reg worker,Reg workerGeneration,Reg actor,Reg actorGeneration,Reg nativeIdentity,Reg nativeHandle,
                  Reg actualThunk,Reg actualEnvelope,Reg startObservation,Reg readyObservation){
        Launch{for(Reg r:List.of(status,reservation,worker,workerGeneration,actor,actorGeneration,nativeIdentity,nativeHandle,actualThunk,actualEnvelope,startObservation,readyObservation))Objects.requireNonNull(r);}
    }
    record Running(Binding binding,Reservation reservation,Launch launch,Reg knownUnstartedClosure){}
    record Startup(Reg workerAdmission,Reg actualThunk,Reg envelope,Reg actor,Reg actorGeneration,Reg worker,Reg workerGeneration,Reg physicalStackGrant,Reg observation){
        Startup{for(Reg r:List.of(workerAdmission,actualThunk,envelope,actor,actorGeneration,worker,workerGeneration,physicalStackGrant,observation))Objects.requireNonNull(r);}
    }
    record Stopped(Reg status,Reg nativeIdentity,Reg nativeHandle,Reg worker,Reg workerGeneration,Reg shutdownRequest,Reg shutdownObservation,
                   Reg actualNativeReturn,Reg physicalTlsRelease,Reg handleClosure,Reg resourceRetirement,Reg observation){
        Stopped{for(Reg r:List.of(status,nativeIdentity,nativeHandle,worker,workerGeneration,shutdownRequest,shutdownObservation,actualNativeReturn,physicalTlsRelease,handleClosure,resourceRetirement,observation))Objects.requireNonNull(r);}
    }
    record WorkerFinished(Reg status,Reg retirement,Reg observation){WorkerFinished{for(Reg r:List.of(status,retirement,observation))Objects.requireNonNull(r);}}
    interface Provider extends R8NativeRuntimeTablesBootstrap.StartupSource {
        /** Actual process/actor/controller budgets, worker stack and envelope reserved before sole native reaper start. */
        Reservation reserve(R8WordBuilder b,Binding binding,Root parent,Reg guardedStartup,Label unknown);
        /** Exactly one actual guarded native thread start and admission, with independently observed reaper-ready state. */
        Launch launch(R8WordBuilder b,Binding binding,Root parent,Reservation admitted,Reg actualThunk,Label unknown);
        /** Only actual proved-unstarted launch may release its unused worker and backing reservation. */
        Reg releaseUnstarted(R8WordBuilder b,Binding binding,Root parent,Reservation admitted,Launch refused,Label unknown);
        Startup admit(R8WordBuilder b,Binding binding,Reg opaque,Label unknown);
        R8NativeActorWorkerThunk.Work reaperWork(R8WordBuilder b,Binding binding,Root root,Startup admitted,Label unknown);
        /** Actual closure after queue/population quiescence; no runtime root retirement before the product clears its TLS cells. */
        WorkerFinished finishWorker(R8WordBuilder b,Binding binding,Root root,Startup admitted,Reg shutdownObservation,Label unknown);
        /** Close actor admissions and dispose actual remaining obligations before requesting the reaper's one-shot shutdown. */
        Reg requestShutdown(R8WordBuilder b,Binding binding,Root parent,Running running,Reg primary,Reg finalizationStatus,Label unknown);
        /** Sole supervisor wait/close of the reaper's own physical thread, after product-observed return-ready. */
        Stopped observeShutdown(R8WordBuilder b,Binding binding,Root parent,Running running,Reg actualRequest,Label unknown);
        void stop(R8WordBuilder b,Binding binding,Reg status);
        void unexpectedStopReturn(R8WordBuilder b,Binding binding);
    }
    private static void require(boolean actual,String message){if(!actual)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    static boolean required(R8ModuleResolver.ResolvedGraph resolved){
        for(var module:resolved.resolution().modules())for(var function:module.graph().functions().values())for(var block:function.blocks().values())for(var node:block.instructions())if("thread.spawn".equals(R8ServiceRegistry.selected(node)))return true;return false;
    }
    static String machineId(R8ModuleResolver.ResolvedGraph graph){return "native-reaper-body-"+digest(graph);}
    private static String digest(R8ModuleResolver.ResolvedGraph graph){var root=graph.resolution().root().graph();return Archive.sha256((root.target().id+"/"+root.moduleId()+"/"+graph.graphRef().sha256()).getBytes(StandardCharsets.UTF_8));}
    static Binding register(R8NativePlanProducer producer,R8LegalIR.Result legal,R8NativeModuleLifecycleLowering.BoundPlan lifecycle,R8NativeStartupEntry.Selection startup,Material material,Supplier<String> ids,R8SymbolJson.Checkpoint check){
        check.check();var graph=legal.graph();Target target=graph.target();require(startup.selected()&&lifecycle.resolved.resolution().root().graph()==graph&&required(lifecycle.resolved),"Actual reaper root executable/actor population differs");
        for(ContentRef ref:List.of(material.nativeReaperPlan(),material.physicalSignature(),material.frameRequirements(),material.frame().entryProof(),material.frame().cleanup(),material.frame().continuation(),lifecycle.resolved.graphRef()))producer.store().verifyPresent(ref);
        Map<String,Object> plan=producer.store().readJson(material.nativeReaperPlan());require("NATIVE_ACTOR_REAPER_PLAN".equals(plan.get("kind"))&&lifecycle.resolved.graphRef().wire().equals(plan.get("resolved_graph_ref"))&&producer.runtimeProfile().wire().equals(plan.get("runtime_profile_ref"))&&target.id.equals(plan.get("target")),"Actual installed reaper plan does not bind this resolved runtime graph");
        Map<String,Object> signature=producer.store().readJson(material.physicalSignature());String result=target==Target.T_WX||target==Target.T_WA?"U32":"NATIVE_POINTER64";
        require("NATIVE_ACTOR_REAPER_SIGNATURE".equals(signature.get("kind"))&&target.id.equals(signature.get("target"))&&"NATIVE_POINTER64".equals(signature.get("argument"))&&result.equals(signature.get("result"))&&("DP09-ABI-"+target.id).equals(signature.get("abi_id")),"Actual physical reaper native start signature differs");
        String digest=digest(lifecycle.resolved),machine=machineId(lifecycle.resolved),symbol="native-reaper-entry-"+digest;
        String source=legal.operations().stream().filter(op->op.opcode().equals("function.declare")&&startup.binding().call().actual().entry().function().id().equals(op.source().function())).findFirst().orElseThrow(()->new AicException("E_LOWERING","Actual reaper executable source unavailable")).id();
        ContentRef registration=retain(producer,ids.get(),Json.obj("kind","NATIVE_SOLE_REAPER_THUNK_PLAN","state","COMPILE_PLAN","resolved_graph_ref",lifecycle.resolved.graphRef().wire(),"native_reaper_plan_ref",material.nativeReaperPlan().wire(),"native_signature_ref",material.physicalSignature().wire(),"actual_frame_requirements_ref",material.frameRequirements().wire(),"source",source,"symbol_id",symbol,"body_id",machine,"target",target.id,"runtime_start","NOT_RUN"),check);
        var abi=producer.registry().types().targetAbi();var function=new R8NativeSelector.FunctionBinding(material.physicalSignature(),abi,material.frameRequirements(),producer.sections().sectionId("CODE","ORDINARY"),machine,material.frame().outgoingBytes());
        var spec=new R8NativeSectionProducer.SymbolSpec(symbol,"aic_reaper_"+digest,"LOCAL","DEFAULT","FUNCTION",registration,ContentRef.notCreated("Generated local runtime reaper"),material.physicalSignature(),true,Json.obj("native_actor_reaper",true),abi);producer.sections().registerBody(null,machine,spec,material.frame());
        var req=new R8NativeSymbolAddress.Request(target,graph.moduleId(),machine,symbol,R8NativeSymbolAddress.Route.DIRECT_LOCAL,"CODE",BigInteger.ZERO);ContentRef proof=retain(producer,ids.get(),Json.obj("kind","NativeSymbolAddressBinding","request",req.wire(),"resolution","LOCAL_DEFINITION","declaration_ref",registration.wire(),"symbol_plan_ref",registration.wire(),"linkage_authority_ref",material.nativeReaperPlan().wire()),check);
        return new Binding(machine,source,function,R8NativeSymbolAddress.bind(producer.store(),req,ignored->proof),registration,material);
    }
    private static ContentRef retain(R8NativePlanProducer producer,String id,Object document,R8SymbolJson.Checkpoint check){return producer.store().putBytes(id,"application/json",Json.canonicalBytes(document,producer.budget().cap("per_file_bytes"),Math.toIntExact(producer.budget().cap("parse_depth")),check::check));}
    static Running start(R8WordBuilder b,Binding binding,Root parent,Reg startup,Supplier<String> ids,Label unknown){
        Provider provider=binding.material().provider();Reservation admitted=Objects.requireNonNull(provider.reserve(b,binding,parent,startup,unknown));for(Reg proof:List.of(admitted.reservation(),admitted.actor(),admitted.actorGeneration(),admitted.worker(),admitted.workerGeneration(),admitted.envelope(),admitted.physicalStackGrant(),admitted.guardedStart()))nonzero(b,proof,unknown);
        R8NativeGuardLowering.require(b,not(b,eq(b,admitted.worker(),parent.worker())),unknown);Reg address=b.fresh("runtime-reaper-code");R8NativeSymbolAddress.emitPrivate(b,address,binding.address(),ids,unknown);
        Launch actual=Objects.requireNonNull(provider.launch(b,binding,parent,admitted,address,unknown));atMost(b,actual.status(),b.literal(1),unknown);equal(b,actual.reservation(),admitted.reservation(),unknown);nonzero(b,actual.startObservation(),unknown);Reg unstarted=b.literal(0);Label known=b.label("runtime-reaper-ready"),complete=b.label("runtime-reaper-start-observed");b.branchZero(actual.status(),known);
        constant(b,actual.nativeIdentity(),0,unknown);constant(b,actual.nativeHandle(),0,unknown);constant(b,actual.readyObservation(),0,unknown);Reg released=Objects.requireNonNull(provider.releaseUnstarted(b,binding,parent,admitted,actual,unknown));nonzero(b,released,unknown);b.move(unstarted,released);b.jump(complete);
        b.mark(known);equal(b,actual.worker(),admitted.worker(),unknown);equal(b,actual.workerGeneration(),admitted.workerGeneration(),unknown);equal(b,actual.actor(),admitted.actor(),unknown);equal(b,actual.actorGeneration(),admitted.actorGeneration(),unknown);equal(b,actual.actualThunk(),address,unknown);equal(b,actual.actualEnvelope(),admitted.envelope(),unknown);for(Reg proof:List.of(actual.nativeIdentity(),actual.nativeHandle(),actual.readyObservation()))nonzero(b,proof,unknown);b.mark(complete);return new Running(binding,admitted,actual,unstarted);
    }
    static Reg stop(R8WordBuilder b,Running running,Root parent,Reg primary,Reg finalization,Label unknown){
        Binding binding=running.binding();Provider provider=binding.material().provider();Reg observed=b.fresh("runtime-reaper-known-closure");Label launched=b.label("runtime-reaper-started-shutdown"),complete=b.label("runtime-reaper-closure-observed");b.branchZero(running.launch().status(),launched);constant(b,running.launch().status(),1,unknown);nonzero(b,running.knownUnstartedClosure(),unknown);b.move(observed,running.knownUnstartedClosure());b.jump(complete);b.mark(launched);
        Reg request=Objects.requireNonNull(provider.requestShutdown(b,binding,parent,running,primary,finalization,unknown));nonzero(b,request,unknown);
        Stopped actual=Objects.requireNonNull(provider.observeShutdown(b,binding,parent,running,request,unknown));constant(b,actual.status(),0,unknown);equal(b,actual.nativeIdentity(),running.launch().nativeIdentity(),unknown);equal(b,actual.nativeHandle(),running.launch().nativeHandle(),unknown);equal(b,actual.worker(),running.launch().worker(),unknown);equal(b,actual.workerGeneration(),running.launch().workerGeneration(),unknown);equal(b,actual.shutdownRequest(),request,unknown);
        for(Reg proof:List.of(actual.shutdownObservation(),actual.actualNativeReturn(),actual.physicalTlsRelease(),actual.handleClosure(),actual.resourceRetirement(),actual.observation()))nonzero(b,proof,unknown);b.move(observed,actual.observation());b.mark(complete);return observed;
    }
    static R8NativeSelector.FunctionBody select(Binding binding,R8NativeProtectedCalls calls,Supplier<String> ids,R8SymbolJson.Checkpoint check){
        var function=binding.function();Target target=binding.address().request().target();String prefix=function.bodyId();Provider provider=binding.material().provider();Label epilogue=new Label(prefix+"-return",function.section(),null),unknown=new Label(prefix+"-unknown",function.section(),null),stopReturned=new Label(prefix+"-stop-returned",function.section(),null);
        Reg scratch=new Reg(new Register("VIRTUAL",prefix+"-scratch-base","GPR",64)),returnReg=R8NativePrivateCalls.status(target);R8WordBuilder b=new R8WordBuilder(target,prefix,function.section(),List.of(binding.source()),scratch,returnReg,epilogue,null,null,check);
        long scratchOffset=Math.addExact(Math.max(function.outgoingBytes(),R8NativePrivateCalls.homeBytes(target)),15)&-16L;R8NativeActorWorkerThunk.scratchBase(b,scratch,scratchOffset);Reg opaque=b.fresh("reaper-native-argument");b.move(opaque,R8NativePrivateCalls.arguments(target).get(0));pointer(b,opaque,8,unknown);
        Startup actual=Objects.requireNonNull(provider.admit(b,binding,opaque,unknown));equal(b,actual.envelope(),opaque,unknown);for(Reg proof:List.of(actual.workerAdmission(),actual.actor(),actual.actorGeneration(),actual.worker(),actual.workerGeneration(),actual.physicalStackGrant(),actual.observation()))nonzero(b,proof,unknown);Reg address=b.fresh("reaper-actual-entry");R8NativeSymbolAddress.emitPrivate(b,address,binding.address(),ids,unknown);equal(b,actual.actualThunk(),address,unknown);
        Root root=calls.initializeAttachedWorkerRoot(b,provider,actual.workerAdmission(),unknown);equal(b,root.actor(),actual.actor(),unknown);equal(b,root.actorGeneration(),actual.actorGeneration(),unknown);equal(b,root.worker(),actual.worker(),unknown);equal(b,root.workerGeneration(),actual.workerGeneration(),unknown);
        var work=Objects.requireNonNull(provider.reaperWork(b,binding,root,actual,unknown));require(work.request().originalAdmission()==null,"Reaper may not impersonate a user join source occurrence");equal(b,work.request().environment().context().context(),root.context(),unknown);Reg ready=R8NativeActorServices.reaperReady(b,work.runtime(),work.request(),root,actual.observation(),unknown);nonzero(b,ready,unknown);
        Label loop=b.label("runtime-reaper-iterate"),closed=b.label("runtime-reaper-known-stop");b.mark(loop);var result=R8NativeActorServices.reapOne(b,work.runtime(),work.request(),calls);constant(b,result.result().completion(),0,unknown);nonzero(b,result.result().observation(),unknown);b.branchZero(result.retirement(),loop);b.jump(closed);
        b.mark(closed);WorkerFinished finished=Objects.requireNonNull(provider.finishWorker(b,binding,root,actual,result.retirement(),unknown));constant(b,finished.status(),0,unknown);nonzero(b,finished.retirement(),unknown);nonzero(b,finished.observation(),unknown);calls.closeStartupRoot(b,root,finished.status(),finished.retirement(),unknown);b.move(returnReg,b.literal(0));b.jump(epilogue);
        b.mark(unknown);provider.stop(b,binding,b.literal(2));b.jump(stopReturned);b.mark(stopReturned);provider.unexpectedStopReturn(b,binding);Label held=b.label("runtime-reaper-guard-stop-pending");b.jump(held);b.mark(held);b.jump(held);
        b.mark(epilogue);b.terminate();var output=b.finish();long actualScratch=Math.max(16,output.scratchBytes());require(Math.addExact(scratchOffset,actualScratch)<=binding.material().scratchBound(),"Actual generated reaper body exceeds admitted stack scratch frame");return new R8NativeSelector.FunctionBody(new MachineFunction(binding.machineId(),function.signature(),function.abi(),function.frameRequirements(),output.blocks()),actualScratch,scratchOffset,output.fixups(),Map.of(),prefix+"-entry",epilogue.labelId());
    }
}
