package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8ModuleLifecycle.Entry;
import aic.R8ModuleLifecycle.Phase;
import aic.R8NativeCompilerMaterial.Installation;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.FunctionCall;
import aic.R8NativeModuleLifecycleLowering.*;
import aic.R8NativeOperationEvents.MemoryRun;
import aic.R8NativePrivateReceipts.SourceKind;
import aic.R8NativeValueFrame.PacketHeader;
import aic.R8NativeValueLowering.Slot;
import java.util.*;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Actual admitted root lifecycle invocation and observation producer. Lifecycle metadata
 * runs at root depth with independently retained nonsemantic source evidence. */
final class R8InstalledModuleLifecycle implements Environment {
    private static final long ADMISSION=30,START=31,TERMINAL=32,QUIESCENCE=33,UNRESOLVED=34,DEPENDENCIES=35,UNSTARTED=36;
    private static final long NOT_STARTED=0,STARTED=1,COMPLETED=2,FAILED=3,UNKNOWN=4;
    private static final long R_PHASE=32,R_STATE=48,R_START=56,R_TERMINAL=64,R_START_SEQUENCE=72,R_TERMINAL_SEQUENCE=80;
    private final R8EvidenceStore store;
    private final Installation installation;
    private final R8InstalledPrivateFrames frames;
    private final R8NativePlanProducer producer;
    private final R8NativeHelperPlans plans;
    private final Supplier<String> ids;
    private final Map<Invocation,Attempt> attempts=new IdentityHashMap<>();
    private R8NativeProtectedCalls calls;
    private BoundPlan plan;

    private record Attempt(Root root,Entry entry,MemoryRun events,Reg row,Reg source){}
    R8InstalledModuleLifecycle(R8EvidenceStore store,Installation installation,R8InstalledPrivateFrames frames,
                               R8NativePlanProducer producer,R8NativeHelperPlans plans,Supplier<String> ids){
        this.store=store;this.installation=installation;this.frames=frames;this.producer=producer;this.plans=plans;this.ids=ids;
    }
    private static AicException unavailable(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    private static void requireActual(boolean condition,String detail){if(!condition)throw unavailable(detail);}
    void bindCalls(R8NativeProtectedCalls actual){requireActual(calls==null,"Lifecycle private calls already bound");calls=Objects.requireNonNull(actual);}
    void bindPlan(BoundPlan actual){
        requireActual(plan==null&&actual.resolved==installation.resolved(),"Lifecycle graph already bound or differs from installed resolution");
        store.verifyPresent(actual.resolved.initPlan());store.verifyPresent(actual.resolved.effectPlan());plan=actual;
    }
    private void checkPlan(BoundPlan actual){requireActual(actual==plan&&calls!=null,"Actual installed lifecycle graph unavailable");}

    @Override public BodyBinding body(R8LegalIR.Operation metadata,BoundPlan actual){
        checkPlan(actual);requireActual(metadata.helpers().size()==1,"Exact lifecycle machine body unavailable");
        var helper=producer.registeredHelper(plans.compiled(metadata.helpers().get(0)));
        return new BodyBinding(helper.body().binding(),helper.body().frame().stackBound());
    }
    @Override public Instance admit(R8WordBuilder b,NativeContext context,R8LegalIR.Operation metadata,BoundPlan actual,Label blocked,Label unknown){
        checkPlan(actual);
        Root root=calls.root(b,context.context(),blocked);
        return R8InstalledLifecycleRegistry.lookupInstance(b,context,root,actual,unknown);
    }
    private static void verifyInstance(R8WordBuilder b,NativeContext context,Root root,Instance instance,Label unknown){
        R8NativeFrameAdmission.verifyRoot(b,context,root,unknown);
        equal(b,root.instance(),instance.runtimeInstance(),unknown);equal(b,root.run(),instance.runLedger(),unknown);
        equal(b,root.generation(),instance.ledgerGeneration(),unknown);equal(b,root.authority(),instance.authority(),unknown);
        equal(b,root.actor(),instance.actor(),unknown);equal(b,root.actorGeneration(),instance.actorGeneration(),unknown);
        var current=R8NativeActorLowering.privateFrameRows(b,context,unknown);
        equal(b,current.activeScope(),instance.actorScope(),unknown);
        for(Reg id:List.of(instance.identity(),instance.generation(),instance.instanceEvidence(),instance.authorization()))nonzero(b,id,unknown);
        pointer(b,instance.registry(),8,unknown);
        equal(b,loadWord(b,instance.registry(),56),instance.identity(),unknown);
        equal(b,loadWord(b,instance.registry(),64),instance.generation(),unknown);
    }
    private MemoryRun reserve(R8WordBuilder b,NativeContext context,Root root,Instance instance,int count,Label refused,Label unknown){
        verifyInstance(b,context,root,instance,unknown);
        var memory=new R8NativeArenaAllocator.Runtime(context,R8NativeOperationGuardRoot.validatedArenaDirectory(b,context,unknown),root.actor(),instance.actorScope());
        return R8NativeOperationEvents.reserveAdapterMemory(b,memory,R8NativeOperationEvents.roots(b,context,unknown),root,instance.identity(),count,refused,unknown);
    }
    private static Reg publish(R8WordBuilder b,MemoryRun events,long kind,List<Reg> payload,Label unknown){
        Reg row=R8NativeOperationEvents.memoryRow(b,events,unknown),identity=loadWord(b,row,0);nonzero(b,identity,unknown);
        R8NativeOperationEvents.publishMemory(b,events,row,kind,payload,unknown);
        constant(b,loadWord(b,row,80),R8NativeOperationEvents.KNOWN,unknown);equal(b,loadWord(b,row,0),identity,unknown);
        return identity;
    }
    private long ordinal(Entry entry){
        List<Entry> all=new ArrayList<>(plan.resolved.lifecycle().init());all.addAll(plan.resolved.lifecycle().fini());
        int index=all.indexOf(entry);requireActual(index>=0,"Actual lifecycle occurrence is outside the installed graph");return index;
    }
    private Reg row(R8WordBuilder b,Instance instance,Entry entry,Label unknown){
        long index=ordinal(entry);pointer(b,instance.rows(),8,unknown);
        Reg extent=checkedMultiply(b,b.literal(index+1),R8NativeModuleLifecycleLowering.ROW_BYTES,unknown);
        atMost(b,extent,instance.rowsExtent(),unknown);
        Reg row=checkedAdd(b,instance.rows(),b.literal(index*R8NativeModuleLifecycleLowering.ROW_BYTES),unknown);
        byte[] digest=HexFormat.of().parseHex(entry.occurrenceId().substring(5));
        for(int i=0;i<4;i++)constant(b,loadWord(b,row,8L*i),word(digest,8*i),unknown);
        constant(b,loadWord(b,row,R_PHASE),entry.phase()==Phase.INIT?1:2,unknown);
        return row;
    }
    @Override public void dependencies(R8WordBuilder b,NativeContext context,BoundPlan actual,Instance instance,Label blocked,Label unknown){
        checkPlan(actual);
        // Native external constructors require their separately observed dependency gate. The
        // resolved graph itself proves the absence of that population for an internal program.
        if(!actual.resolved.lifecycle().externalDependencyGates().isEmpty()){
            b.jump(blocked);return;
        }
        Root root=calls.root(b,context.context(),blocked);
        MemoryRun events=reserve(b,context,root,instance,1,blocked,unknown);
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("lifecycle-dependency-admission-unresolved"),ready=b.label("lifecycle-dependencies-observed");
        acquire(b,gate);verifyInstance(b,context,root,instance,bad);
        for(var module:actual.resolved.resolution().modules())
            nonzero(b,R8NativePrivateFrameStorage.identity(b,root.directory(),"MODULE",module.graph().moduleId(),null,bad),bad);
        byte[] digest=HexFormat.of().parseHex(actual.resolved.graphRef().sha256());
        List<Reg> facts=new ArrayList<>(List.of(instance.identity(),instance.generation(),instance.instanceEvidence(),b.literal(actual.resolved.resolution().modules().size())));
        for(int i=0;i<4;i++)facts.add(b.literal(word(digest,8*i)));
        publish(b,events,DEPENDENCIES,facts,bad);R8NativeOperationEvents.finishMemory(b,events,bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    @Override public Invocation prepare(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,FunctionCall call,int rowIndex,List<Reg> predecessors,Quiescence quiet,Label blocked,Label unknown){
        requireActual(ordinal(entry)==rowIndex&&plan.calls.get(entry.occurrenceId())==call,"Exact lifecycle callable occurrence differs");
        if(!call.entry().function().signature().parameters().isEmpty()||call.authority().variadicBinding()!=null)
            throw unavailable("Actual typed lifecycle argument bank unavailable");
        if(call.entry().graph()!=plan.graph)
            throw unavailable("Actual imported lifecycle physical backing source unavailable");
        Root root=calls.root(b,context.context(),blocked);verifyInstance(b,context,root,instance,unknown);
        var selected=producer.call(call);Reg immutable=b.fresh("lifecycle-selected-call-plan");
        R8NativeSymbolAddress.emitPrivate(b,immutable,selected.address(),ids,blocked);
        MemoryRun events=reserve(b,context,root,instance,4,blocked,unknown);
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("lifecycle-source-admission-unresolved"),ready=b.label("lifecycle-source-admitted");
        acquire(b,gate);Reg row=row(b,instance,entry,bad);constant(b,loadWord(b,row,R_STATE),NOT_STARTED,bad);
        constant(b,loadWord(b,row,R_START),0,bad);constant(b,loadWord(b,row,R_TERMINAL),0,bad);
        if(entry.phase()==Phase.FINI){Objects.requireNonNull(quiet);equal(b,quiet.identity(),instance.identity(),bad);equal(b,quiet.generation(),instance.generation(),bad);nonzero(b,quiet.evidence(),bad);}
        byte[] occurrence=HexFormat.of().parseHex(entry.occurrenceId().substring(5));
        List<Reg> payload=new ArrayList<>(List.of(instance.identity(),instance.generation(),b.literal(rowIndex),immutable));
        for(int i=0;i<4;i++)payload.add(b.literal(word(occurrence,8*i)));
        payload.add(instance.instanceEvidence());payload.add(entry.phase()==Phase.INIT?b.literal(1):b.literal(2));
        Reg source=publish(b,events,ADMISSION,payload,bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
        var backing=frames.prepareAdapter(b,root,selected,immutable,SourceKind.ADMITTED_MODULE_LIFECYCLE,source,blocked,unknown);
        Invocation invocation=new Invocation(producer.candidate(selected).target(),immutable,b.literal(call.bytes().length),List.of(),
                b.literal(call.entry().functionIndex()),instance.identity(),instance.generation(),b.literal(rowIndex),instance.actor(),instance.actorGeneration(),
                instance.actorScope(),source,source,backing.frames(),backing.ticket());
        attempts.put(invocation,new Attempt(root,entry,events,row,source));return invocation;
    }
    private Attempt attempt(Invocation invocation,Entry entry){
        Attempt actual=attempts.get(invocation);requireActual(actual!=null&&actual.entry()==entry,"Actual lifecycle invocation reservation unavailable");return actual;
    }
    @Override public Quiescence quiescence(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,Reg prefix,Reg sequence,List<Reg> completedProofs,Label unknown){
        Root root=calls.root(b,context.context(),unknown);MemoryRun events=reserve(b,context,root,instance,1,unknown,unknown);
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("lifecycle-finalization-quiescence-unresolved"),done=b.label("lifecycle-finalization-quiescence-observed");
        acquire(b,gate);verifyInstance(b,context,root,instance,bad);R8NativeActorLowering.verifyRootOnlyQuiescence(b,context,bad);
        atMost(b,prefix,b.literal(plan.initCount),bad);equal(b,loadWord(b,instance.registry(),144),sequence,bad);
        Reg observation=publish(b,events,QUIESCENCE,List.of(instance.identity(),instance.generation(),prefix,sequence,b.literal(ordinal(entry)),root.worker(),root.workerGeneration(),root.actor(),root.actorGeneration()),bad);
        R8NativeOperationEvents.finishMemory(b,events,bad);release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);
        return new Quiescence(instance.identity(),instance.generation(),prefix,sequence,observation);
    }
    @Override public Start startLocked(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,Invocation invocation,R8NativeCallFrames.Staging staged,Reg sequence){
        Attempt actual=attempt(invocation,entry);Reg status=b.literal(2),observed=b.literal(0);
        Label bad=b.label("lifecycle-start-unresolved"),done=b.label("lifecycle-start-observation");
        // The registry gate is already held by the consumer. This dedicated event row was
        // reserved for this worker before acquiring it; no new allocation or nested lock.
        constant(b,loadWord(b,actual.row(),R_STATE),NOT_STARTED,bad);
        constant(b,loadWord(b,actual.row(),R_START),0,bad);constant(b,loadWord(b,actual.row(),R_TERMINAL),0,bad);
        equal(b,loadWord(b,instance.registry(),144),sequence,bad);nonzero(b,actual.source(),bad);
        equal(b,staged.arguments().base(),invocation.frames().arguments().address(),bad);
        equal(b,staged.result().base(),invocation.frames().result().address(),bad);
        Reg proof=publish(b,actual.events(),START,List.of(instance.identity(),instance.generation(),invocation.rowIndex(),invocation.ticket().ticket(),
                invocation.ticket().reservation(),actual.source(),sequence,invocation.immutablePlan()),bad);
        b.move(observed,proof);b.literal(status,0);b.jump(done);b.mark(bad);b.mark(done);return new Start(status,observed);
    }
    @Override public ArgumentsStarted transferArguments(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,Invocation invocation,Start start,
            R8NativeCallFrames.Staging staged,R8NativeCallBorrow.ArgumentReceipt receipt,Label unknown){
        attempt(invocation,entry);constant(b,start.status(),0,unknown);nonzero(b,start.observation(),unknown);
        NativeContext adapter=new NativeContext(context.context(),invocation.immutablePlan(),staged.arguments().base(),staged.result().base());
        var ticket=frames.startAdapter(b,adapter,invocation.ticket(),receipt,unknown);
        return new ArgumentsStarted(invocation.arguments(),ticket.startObservation(),ticket.argumentsObservation());
    }
    @Override public Receipt terminal(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,Invocation invocation,Start start,
                                      Reg nativeStatus,Cause cause,PacketHeader packet,Slot value){
        Attempt actual=attempt(invocation,entry);Reg state=b.literal(UNKNOWN),observation=b.literal(0),reconciliation=b.literal(0);
        Label bad=b.label("lifecycle-terminal-unresolved"),done=b.label("lifecycle-terminal-observed");
        if(packet==null){b.jump(bad);}else{
            constant(b,nativeStatus,0,bad);Reg callee=frames.observeAdapterReturn(b,actual.root(),invocation.ticket(),nativeStatus,bad);
            Reg settled=frames.finishAdapter(b,actual.root(),invocation.ticket(),packet.origin(),callee,bad);
            Reg gate=directoryLock(b,actual.root().directory());Label locked=b.label("lifecycle-terminal-event-unresolved"),ready=b.label("lifecycle-terminal-event-retained");
            acquire(b,gate);
            constant(b,loadWord(b,actual.row(),R_STATE),STARTED,locked);equal(b,loadWord(b,actual.row(),R_START),start.observation(),locked);
            constant(b,loadWord(b,actual.row(),R_TERMINAL),0,locked);
            Reg retained=publish(b,actual.events(),TERMINAL,List.of(invocation.rowIndex(),invocation.ticket().ticket(),start.observation(),nativeStatus,packet.kind(),packet.typeIndex(),
                    packet.origin(),callee,settled,b.literal(cause.ordinal()+1)),locked);
            release(b,gate);b.jump(ready);b.mark(locked);release(b,gate);b.jump(bad);b.mark(ready);
            b.literal(state,cause==Cause.NORMAL?COMPLETED:FAILED);b.move(observation,retained);b.move(reconciliation,settled);b.jump(done);
        }
        b.mark(bad);b.mark(done);return new Receipt(state,observation,reconciliation);
    }
    private Reg outcome(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,Invocation invocation,long kind,boolean skipped,boolean duplicate){
        Reg result=b.literal(0);Label bad=b.label("lifecycle-source-outcome-unresolved"),done=b.label("lifecycle-source-outcome-observed");
        Attempt prepared=invocation==null?null:attempt(invocation,entry);
        Root root=prepared==null?calls.root(b,context.context(),bad):prepared.root();
        MemoryRun events=prepared==null?reserve(b,context,root,instance,1,bad,bad):prepared.events();
        Reg gate=directoryLock(b,root.directory());Label locked=b.label("lifecycle-source-outcome-locked-unresolved"),ready=b.label("lifecycle-source-outcome-retained");
        acquire(b,gate);Reg row=row(b,instance,entry,locked),state=loadWord(b,row,R_STATE),start=loadWord(b,row,R_START),terminal=loadWord(b,row,R_TERMINAL);
        if(kind==UNSTARTED){
            if(!duplicate){constant(b,state,NOT_STARTED,locked);constant(b,start,0,locked);constant(b,terminal,0,locked);}
            else require(b,not(b,eq(b,state,b.literal(NOT_STARTED))),locked);
        }
        Reg observed=publish(b,events,kind,List.of(instance.identity(),instance.generation(),b.literal(ordinal(entry)),state,start,terminal,
                prepared==null?b.literal(0):invocation.ticket().ticket(),prepared==null?b.literal(0):prepared.source(),b.literal(skipped?1:0),b.literal(duplicate?1:0)),locked);
        if(prepared==null||kind==UNRESOLVED)R8NativeOperationEvents.finishMemory(b,events,locked);
        release(b,gate);b.jump(ready);b.mark(locked);release(b,gate);b.jump(bad);b.mark(ready);b.move(result,observed);b.jump(done);
        b.mark(bad);b.mark(done);return result;
    }
    @Override public Reg notStarted(R8WordBuilder b,NativeContext c,Instance instance,Entry entry,Invocation invocation,boolean skipped){return outcome(b,c,instance,entry,invocation,UNSTARTED,skipped,false);}
    @Override public Reg cancelDuplicate(R8WordBuilder b,NativeContext c,Instance instance,Entry entry,Invocation invocation){return outcome(b,c,instance,entry,invocation,UNSTARTED,false,true);}
    @Override public Reg settleUnstarted(R8WordBuilder b,NativeContext c,Instance instance,Entry entry,Invocation invocation,Start actual){
        return outcome(b,c,instance,entry,invocation,UNSTARTED,false,false);
    }
    @Override public Reg unresolved(R8WordBuilder b,NativeContext c,Instance instance,Entry entry,Invocation invocation){return outcome(b,c,instance,entry,invocation,UNRESOLVED,false,false);}
    @Override public void finishEvidence(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,Invocation invocation,Label unknown){
        Attempt actual=attempt(invocation,entry);Reg gate=directoryLock(b,actual.root().directory());Label bad=b.label("lifecycle-evidence-close-unresolved"),done=b.label("lifecycle-evidence-closed");acquire(b,gate);
        R8NativeOperationEvents.finishMemory(b,actual.events(),bad);release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);
    }
}
