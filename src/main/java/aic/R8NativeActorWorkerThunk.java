package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.*;
import aic.R8NativeActorServices.Kind;
import aic.R8NativeFrameAdmission.Root;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** AIC-owned physical thread start / admitted task dispatch thunk for an exact registered callback CallPlan. */
final class R8NativeActorWorkerThunk {
    private static final ContentRef NONE=ContentRef.notCreated("Generated local actor thunk has no external symbol dependency");
    private R8NativeActorWorkerThunk(){}
    record Material(ContentRef transportBinding,ContentRef physicalSignature,ContentRef frameRequirements,
                    R8NativeSectionProducer.FrameAuthority frame,long scratchBound,Provider provider){
        Material{for(Object p:List.of(transportBinding,physicalSignature,frameRequirements,frame,provider))Objects.requireNonNull(p);require(scratchBound>=0,"Actual actor thunk scratch bound unavailable");}
    }
    record Binding(R8LegalIR.Operation operation,Kind kind,R8NativePlanProducer.Call call,String machineId,
                   R8NativeSelector.FunctionBinding function,R8NativeSymbolAddress.Binding address,R8NativeSymbolAddress.Binding calleeAddress,ContentRef registration,Material material){
        Binding{for(Object p:List.of(operation,kind,call,machineId,function,address,calleeAddress,registration,material))Objects.requireNonNull(p);}
    }
    /** Independently observed immutable entry-plan and exact descriptor identities, before the external worker action. */
    record Observed(R8NativeActorResultTransport.FunctionGrant function,Reg candidateIndex,Reg calleeCode,Reg entryPlan,Reg argsEnvelope,Reg resourceReservation,
                    Reg child,Reg childGeneration,Reg selectedObservation){
        Observed{for(Object p:List.of(function,candidateIndex,calleeCode,entryPlan,argsEnvelope,resourceReservation,child,childGeneration,selectedObservation))Objects.requireNonNull(p);}
    }
    /** Only the product-emitted relocation here supplies the actual native callback address. */
    record Dispatch(Reg functionIndex,Reg thunk,Reg callPlan,Reg entryPlan,Reg moduleGeneration,Reg selectionObservation){
        Dispatch{for(Reg r:List.of(functionIndex,thunk,callPlan,entryPlan,moduleGeneration,selectionObservation))Objects.requireNonNull(r);}
    }
    record Admission(Reg opaqueEnvelope,Reg workerAdmission,Reg physicalStackGrant,Reg entryPlan,Reg callPlan,Reg thunkAddress,
                     Reg argsEnvelope,Reg moduleGeneration,Reg selectedObservation,Reg nativeInputObservation){
        Admission{for(Reg r:List.of(opaqueEnvelope,workerAdmission,physicalStackGrant,entryPlan,callPlan,thunkAddress,argsEnvelope,moduleGeneration,selectedObservation,nativeInputObservation))Objects.requireNonNull(r);}
    }
    record Invocation(Binding binding,Admission admitted){}
    record Work(R8NativeActorServices.InternalRuntime runtime,R8NativeActorServices.Request request){Work{Objects.requireNonNull(runtime);Objects.requireNonNull(request);}}
    record Finished(Reg knownStatus,Reg observation,Reg logicalWorkerRetirement,Reg retirementObservation){
        Finished{for(Reg r:List.of(knownStatus,observation,logicalWorkerRetirement,retirementObservation))Objects.requireNonNull(r);}
    }
    interface Provider extends R8NativeRuntimeTablesBootstrap.StartupSource {
        /** Actual guarded physical/thread or managed scheduler admission for the opaque native start argument. */
        Admission admit(R8WordBuilder b,Binding binding,Reg nativeArgument,Label refused,Label unknown);
        /** Build the actual child-local request from protected envelope/worker sources. No caller-bank registers. */
        Work work(R8WordBuilder b,Binding binding,Root root,Admission actual,Label unknown);
        /** Observe the actual known worker terminal publication. A task returns to its admitted scheduler, never retires its OS thread. */
        Finished finishKnown(R8WordBuilder b,Binding binding,Root root,Admission admitted,R8NativeActorServices.Result result,Label unknown);
        void stop(R8WordBuilder b,Binding binding,String cause,Reg observation);
        void unexpectedStopReturn(R8WordBuilder b,Binding binding);
    }
    static String machineId(R8LegalIR.Operation operation,Kind kind,R8NativeHelperPlans.FunctionEntry entry){return "native-worker-body-"+digest(operation,kind,entry);}
    private static String digest(R8LegalIR.Operation operation,Kind kind,R8NativeHelperPlans.FunctionEntry entry){return Archive.sha256((entry.graph().target().id+"/"+entry.graph().moduleId()+"/"+operation.id()+"/"+entry.function().id()+"/"+kind.name()).getBytes(StandardCharsets.UTF_8));}
    static Binding register(R8NativePlanProducer producer,R8LegalIR.Operation operation,Kind kind,R8NativePlanProducer.Call call,Material material,
                            Supplier<String> ids,R8SymbolJson.Checkpoint check){
        check.check();var store=producer.store();var entry=call.actual().entry();var graph=entry.graph();Target target=graph.target();String service=kind==Kind.THREAD?"thread.spawn":"task.spawn";
        require(service.equals(R8ServiceRegistry.selected(operation.node()))&&operation.id().equals(call.actual().authority().siteId()),"Actor worker thunk has another exact source operation");
        for(ContentRef ref:List.of(call.actual().ref(),call.actual().authority().source(),material.transportBinding(),material.physicalSignature(),material.frameRequirements(),material.frame().entryProof(),material.frame().cleanup(),material.frame().continuation()))store.verifyPresent(ref);
        Map<String,Object> incoming=store.readJson(call.actual().authority().source());require("ACTOR_CALLBACK".equals(incoming.get("kind"))&&material.transportBinding().wire().equals(incoming.get("actual_transport_binding_ref")),"Actor thunk transport does not bind actual preselected source");
        Map<String,Object> physical=store.readJson(material.physicalSignature());String nativeResult=windows(target)?"U32":"NATIVE_POINTER64";
        require("NATIVE_ACTOR_WORKER_SIGNATURE".equals(physical.get("kind"))&&target.id.equals(physical.get("target"))&&kind.name().equals(physical.get("actor_kind"))&&"NATIVE_POINTER64".equals(physical.get("argument"))&&nativeResult.equals(physical.get("result"))&&("DP09-ABI-"+target.id).equals(physical.get("abi_id")),"Actual target actor thunk physical signature differs from adopted start/scheduler ABI");
        String digest=digest(operation,kind,entry);
        String machine=machineId(operation,kind,entry),symbol="native-worker-entry-"+digest,section=producer.sections().sectionId("CODE","ORDINARY");
        ContentRef registration=retain(producer,ids.get(),Json.obj("kind","NATIVE_ACTOR_WORKER_THUNK_PLAN","state","COMPILE_PLAN","target",target.id,"actor_kind",kind.name(),"source_operation",operation.id(),"source",operation.source().wire(),"selected_entry_ref",entry.ref().wire(),"call_plan_ref",call.actual().ref().wire(),"actual_transport_binding_ref",material.transportBinding().wire(),"physical_signature_ref",material.physicalSignature().wire(),"frame_requirements_ref",material.frameRequirements().wire(),"symbol_id",symbol,"machine_body_id",machine,"runtime_start","NOT_RUN"),check);
        var abi=producer.registry().types().targetAbi();var function=new R8NativeSelector.FunctionBinding(material.physicalSignature(),abi,material.frameRequirements(),section,machine,material.frame().outgoingBytes());
        var actualSymbol=new R8NativeSectionProducer.SymbolSpec(symbol,"aic_worker_"+digest,"LOCAL","DEFAULT","FUNCTION",registration,NONE,material.physicalSignature(),true,Json.obj("native_actor_worker_thunk",kind.name(),"source_operation",operation.id(),"private_call_ref",call.actual().ref().wire()),abi);
        producer.sections().registerBody(null,machine,actualSymbol,material.frame());
        var addressRequest=new R8NativeSymbolAddress.Request(target,graph.moduleId(),machine,symbol,R8NativeSymbolAddress.Route.DIRECT_LOCAL,"CODE",BigInteger.ZERO);
        ContentRef addressProof=retain(producer,ids.get(),Json.obj("kind","NativeSymbolAddressBinding","request",addressRequest.wire(),"resolution","LOCAL_DEFINITION","declaration_ref",registration.wire(),"symbol_plan_ref",registration.wire(),"linkage_authority_ref",material.transportBinding().wire()),check);
        var address=R8NativeSymbolAddress.bind(store,addressRequest,request->addressProof);
        var calleeRequest=new R8NativeSymbolAddress.Request(target,graph.moduleId(),call.callee().machineId(),call.callee().symbolId(),R8NativeSymbolAddress.Route.DIRECT_LOCAL,"CODE",BigInteger.ZERO);
        ContentRef calleeProof=retain(producer,ids.get(),Json.obj("kind","NativeSymbolAddressBinding","request",calleeRequest.wire(),"resolution","LOCAL_DEFINITION","declaration_ref",call.callee().declaration().wire(),"symbol_plan_ref",call.proof().wire(),"linkage_authority_ref",material.transportBinding().wire()),check);
        var calleeAddress=R8NativeSymbolAddress.bind(store,calleeRequest,request->calleeProof);return new Binding(operation,kind,call,machine,function,address,calleeAddress,registration,material);
    }
    private static void exactIdentity(R8WordBuilder b,Reg directory,Reg id,String namespace,String text,Label unknown){
        Table identities=table(b,directory,"IdentityRecord",unknown);Reg identity=lookup(b,identities,id,unknown);expectedField(b,identity,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE",namespace),unknown);
        byte[] bytes=text.getBytes(StandardCharsets.US_ASCII);constant(b,field(b,identity,"IdentityRecord","byte_count"),bytes.length,unknown);Table value=slice(b,directory,field(b,identity,"IdentityRecord","exact_ascii_bytes"),"BYTE",unknown);constant(b,value.used(),bytes.length,unknown);for(int i=0;i<bytes.length;i++)constant(b,loadByte(b,value.base(),i),bytes[i]&255,unknown);
    }
    /** Select among the complete exact immutable source registry, before native creation or queue mutation. */
    static Dispatch selectDispatch(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,List<Binding> bindings,Observed actual,Label denied,Label unknown){
        require(!bindings.isEmpty()&&request.originalAdmission()!=null,"Actual source callback registration population required");
        equal(b,actual.entryPlan(),spawn.entryPlan(),unknown);equal(b,actual.argsEnvelope(),spawn.argsEnvelope(),unknown);equal(b,actual.resourceReservation(),spawn.resourceReservation(),unknown);equal(b,actual.child(),spawn.actorId(),unknown);equal(b,actual.childGeneration(),spawn.actorGeneration(),unknown);nonzero(b,actual.selectedObservation(),unknown);nonzero(b,actual.calleeCode(),unknown);
        Reg directory=directory(b,request.environment().context(),unknown),gate=directoryLock(b,directory),selectedThunk=b.fresh("selected-worker-thunk"),selectedCall=b.fresh("selected-worker-call-plan");Label invalid=b.label("actor-worker-selection-unresolved"),absent=b.label("actor-worker-selection-absent"),ready=b.label("actor-worker-selection-ready");
        acquire(b,gate);R8NativeActorResultTransport.function(b,request.environment(),directory,request.entry(),actual.function(),invalid);
        for(Binding binding:bindings){
            var entry=binding.call().actual().entry();require(binding.operation()==request.originalAdmission().operation(),"Actor worker candidate belongs to another source operation");Label next=b.label("actor-worker-other-candidate");b.branchZero(eq(b,actual.candidateIndex(),b.literal(entry.functionIndex())),next);
            exactIdentity(b,directory,actual.function().module(),"MODULE",entry.graph().moduleId(),invalid);exactIdentity(b,directory,actual.function().function(),"FUNCTION",entry.function().id(),invalid);
            Reg callee=b.fresh("selected-worker-callee-code");R8NativeSymbolAddress.emitPrivate(b,callee,binding.calleeAddress(),()->b.label("actor-worker-callee-relocation").labelId(),invalid);equal(b,callee,actual.calleeCode(),invalid);
            R8NativeSymbolAddress.emitPrivate(b,selectedThunk,binding.address(),()->b.label("actor-worker-start-relocation").labelId(),invalid);R8NativeSymbolAddress.emitPrivate(b,selectedCall,binding.call().address(),()->b.label("actor-worker-call-plan-relocation").labelId(),invalid);b.jump(ready);b.mark(next);
        }
        b.jump(absent);b.mark(invalid);release(b,gate);b.jump(unknown);b.mark(absent);release(b,gate);b.jump(denied);b.mark(ready);release(b,gate);
        b.pointer(selectedThunk,"CODE");b.pointer(selectedCall,"STATIC");return new Dispatch(actual.candidateIndex(),selectedThunk,selectedCall,actual.entryPlan(),actual.function().moduleGeneration(),actual.selectedObservation());
    }
    private static ContentRef retain(R8NativePlanProducer producer,String id,Object document,R8SymbolJson.Checkpoint check){return producer.store().putBytes(id,"application/json",Json.canonicalBytes(document,producer.budget().cap("per_file_bytes"),Math.toIntExact(producer.budget().cap("parse_depth")),check::check));}
    private static boolean windows(Target target){return target==Target.T_WX||target==Target.T_WA;}
    private static void require(boolean actual,String text){if(!actual)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",text);}
    static void scratchBase(R8WordBuilder b,Reg scratch,long offset){
        String isa=R8MirForms.isa(b.target());Reg sp=new Reg(new Register("PHYSICAL",isa.equals("x86_64")?"rsp":isa.equals("aarch64")?"sp":"x2","GPR",64));
        if(isa.equals("aarch64"))b.direct("add.imm",Map.of("sf",new Imm(BigInteger.ONE,1,"UNSIGNED"),"sh",new Imm(BigInteger.ZERO,1,"UNSIGNED"),"imm12",new Imm(BigInteger.ZERO,12,"UNSIGNED"),"rn",sp,"rd",scratch));else b.move(scratch,sp);
        b.pointer(scratch,"STACK");if(offset!=0)b.binary("ADD",scratch,scratch,b.literal(offset));
    }
    static R8NativeSelector.FunctionBody select(Binding binding,R8NativeProtectedCalls calls,Supplier<String> ids,R8SymbolJson.Checkpoint check){
        check.check();Provider provider=binding.material().provider();var function=binding.function();Target target=binding.call().actual().entry().graph().target();String prefix=function.bodyId();
        Label epilogue=new Label(prefix+"-return",function.section(),null),refused=new Label(prefix+"-refused",function.section(),null),unknown=new Label(prefix+"-unknown",function.section(),null),stopReturned=new Label(prefix+"-unexpected-stop-return",function.section(),null);
        Reg scratch=new Reg(new Register("VIRTUAL",prefix+"-scratch-base","GPR",64)),returnReg=R8NativePrivateCalls.status(target);
        R8WordBuilder b=new R8WordBuilder(target,prefix,function.section(),List.of(binding.operation().id()),scratch,returnReg,epilogue,null,null,check);
        long scratchOffset=Math.addExact(Math.max(function.outgoingBytes(),R8NativePrivateCalls.homeBytes(target)),15)&-16L;scratchBase(b,scratch,scratchOffset);
        Reg nativeArgument=b.fresh("actor-native-start-argument");b.move(nativeArgument,R8NativePrivateCalls.arguments(target).get(0));pointer(b,nativeArgument,8,refused);
        Admission actual=Objects.requireNonNull(provider.admit(b,binding,nativeArgument,refused,unknown));equal(b,actual.opaqueEnvelope(),nativeArgument,refused);
        for(Reg proof:List.of(actual.workerAdmission(),actual.physicalStackGrant(),actual.entryPlan(),actual.argsEnvelope(),actual.moduleGeneration(),actual.selectedObservation(),actual.nativeInputObservation()))nonzero(b,proof,unknown);
        Reg actualThunk=b.fresh("actor-actual-thunk-address"),actualPlan=b.fresh("actor-actual-call-plan");R8NativeSymbolAddress.emitPrivate(b,actualThunk,binding.address(),ids,unknown);R8NativeSymbolAddress.emitPrivate(b,actualPlan,binding.call().address(),ids,unknown);equal(b,actual.thunkAddress(),actualThunk,unknown);equal(b,actual.callPlan(),actualPlan,unknown);
        Root root=binding.kind()==Kind.THREAD?calls.initializeAttachedWorkerRoot(b,provider,actual.workerAdmission(),unknown):calls.existingReceiptWorkerRoot(b,unknown);
        Work work=Objects.requireNonNull(provider.work(b,binding,root,actual,unknown));var request=work.request();require(request.originalAdmission()==null&&request.environment().graph()==binding.call().actual().entry().graph()&&request.terminalLayout().equals(binding.call().actual().entry().result()),"Actual worker thunk may only use its registered child-local inputs and terminal layout");equal(b,request.environment().context().context(),root.context(),unknown);
        R8NativeActorServices.Result result=R8NativeActorServices.executeWorker(b,work.runtime(),request,binding.kind(),calls,new Invocation(binding,actual));constant(b,result.completion(),0,unknown);nonzero(b,result.observation(),unknown);
        Finished finished=Objects.requireNonNull(provider.finishKnown(b,binding,root,actual,result,unknown));constant(b,finished.knownStatus(),0,unknown);nonzero(b,finished.observation(),unknown);
        if(binding.kind()==Kind.THREAD)calls.closeStartupRoot(b,root,finished.logicalWorkerRetirement(),finished.retirementObservation(),unknown);
        else{constant(b,finished.logicalWorkerRetirement(),0,unknown);constant(b,finished.retirementObservation(),0,unknown);Root current=calls.existingReceiptWorkerRoot(b,unknown);equal(b,current.context(),root.context(),unknown);equal(b,current.worker(),root.worker(),unknown);equal(b,current.workerGeneration(),root.workerGeneration(),unknown);}
        b.move(returnReg,b.literal(0));b.jump(epilogue);
        b.mark(refused);provider.stop(b,binding,"ACTOR_WORKER_ADMISSION_REFUSED",b.literal(3));b.jump(stopReturned);
        b.mark(unknown);provider.stop(b,binding,"ACTOR_WORKER_UNRESOLVED",b.literal(2));b.jump(stopReturned);
        b.mark(stopReturned);provider.unexpectedStopReturn(b,binding);Label held=b.label("actor-worker-guard-stop-pending");b.jump(held);b.mark(held);b.jump(held);
        b.mark(epilogue);b.terminate();var output=b.finish();long actualScratch=Math.max(16,output.scratchBytes());require(Math.addExact(scratchOffset,actualScratch)<=binding.material().scratchBound(),"Actual generated actor start body exceeds its independently admitted scratch frame");
        MachineFunction machine=new MachineFunction(binding.machineId(),function.signature(),function.abi(),function.frameRequirements(),output.blocks());return new R8NativeSelector.FunctionBody(machine,actualScratch,scratchOffset,output.fixups(),Map.of(),prefix+"-entry",epilogue.labelId());
    }
}
