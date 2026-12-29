package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Native worker TLS exit, in the reverse of the actual completed-initialization inventory. */
final class R8NativeTlsLifecycle {
    private R8NativeTlsLifecycle(){}

    /** Actual protected worker history. 0 initialized, 1 known initialization failure, other status unresolved. */
    record Entry(R8NativeTlsLowering.Worker worker,Reg registry,Reg plan,Reg declared,Reg capacity,Reg completed,Reg reservation,
                 Reg status,Reg failedOrdinal,Reg primary,Reg failureKind,Reg evidence){}
    /** Actual no-user-entry terminal observation. Task cleanup cannot authorize the hosting worker's retirement. */
    record FailedEntry(Reg registry,Reg plan,Reg worker,Reg generation,Reg completed,Reg primary,Reg callbackNotStarted,
                       R8NativeActorServices.TerminalProof terminal){}
    record Exit(Entry entry,R8NativeArenaAllocator.Runtime arena,R8NativeManagedLowering.Environment environment,
                Reg atomicGate,Reg claim,Reg preparation){}
    record SlotClaim(Reg ordinal,Reg claim,Reg evidence,R8NativeTlsLowering.Slot slot){}
    /** Actual cleanup invocation receipt. 0 known completed, 1 known not started, 2 unknown, 3 known failure. */
    record Fini(Reg status,Reg claim,Reg ordinal,Reg allocation,Reg generation,Reg initialized,Reg terminal,Reg evidence){}
    record Retirement(R8NativeScopeRetirement.Closure closure,R8NativeScopeRetirement.Reservation reservation,
                      R8NativeScopeRetirement.Observer observer){}
    record Settled(Reg ordinal,Reg claim,Reg remaining,Reg retirement,Reg evidence){}
    record Finished(Reg claim,Reg registry,Reg plan,Reg worker,Reg generation,Reg completed,Reg primary,Reg terminal,Reg scopeRetirement,Reg evidence){}
    record Result(Reg status,Reg evidence){}

    interface Runtime {
        /** Actual DI15 initialization/reuse: exact selected stable order and actual completed prefix, including known failed ordinal. */
        Entry initializedEntry(R8WordBuilder b,R8NativeActorServices.WorkerIdentity worker,R8NativeActorServices.WorkerEntry entry,
                               R8NativeActorServices.Kind kind,Label unavailableOrUnknown);
        /** Actual typed entry failure/cleanup for a callback positively known not started; preserves the original initialization cause. */
        FailedEntry failedEntry(R8WordBuilder b,R8NativeActorServices.WorkerIdentity worker,R8NativeActorServices.WorkerEntry admitted,
                                Entry actual,R8NativeActorServices.Kind kind,Label unavailableOrUnknown);
        /** Actual one-time admitted appropriate exit, full history and cleanup/ownership reservations. */
        Exit claimExit(R8WordBuilder b,Entry entry,R8NativeActorServices.TerminalProof terminal,Label unavailableOrUnknown);
        /** Claim from protected actual history at the supplied reverse ordinal. No fini action or new registration here. */
        SlotClaim claimNext(R8WordBuilder b,Exit exit,Reg ordinal,Label unavailableOrUnknown);
        /** Execute the exact typed cleanup/fini once, outside monitor/directory/atomic gates. */
        Fini fini(R8WordBuilder b,Exit exit,SlotClaim slot,R8NativeActorServices.TerminalProof terminal);
        Retirement slotRetirement(R8WordBuilder b,Exit exit,SlotClaim slot,Fini actual,Label unavailableOrUnknown);
        /** Protected completed-history advancement, only once after exact scope retirement. */
        Settled settleSlot(R8WordBuilder b,Exit exit,SlotClaim slot,Fini actual,R8NativeScopeRetirement.Outcome retired,Label unavailableOrUnknown);
        /** Requires the actual history to be exhausted, no pending fini, all required ownership and loans settled. */
        Retirement workerRetirement(R8WordBuilder b,Exit exit,R8NativeActorServices.TerminalProof terminal,Label unavailableOrUnknown);
        Finished completeExit(R8WordBuilder b,Exit exit,R8NativeScopeRetirement.Outcome retired,Label unavailableOrUnknown);
        /** Preserve actual partial progress and refusal/unknown cause. No re-execution, physical release or synthesized completion. */
        Reg holdExit(R8WordBuilder b,Entry entry,R8NativeActorServices.TerminalProof terminal,Reg remaining,Reg causeStatus,Reg evidence);
    }

    static Entry initialize(R8WordBuilder b,Runtime runtime,R8NativeActorServices.Request request,
                            R8NativeActorServices.WorkerIdentity identity,R8NativeActorServices.WorkerEntry admitted,
                            R8NativeActorServices.Kind kind,Label invalid){
        Entry entry=Objects.requireNonNull(runtime.initializedEntry(b,identity,admitted,kind,invalid));
        var worker=entry.worker();var current=R8NativeActorLowering.closingIdentity(b,request.environment().context(),false,invalid);
        var admission=identity.admission();
        List<Reg> actual=List.of(worker.runLedger(),worker.ledgerGeneration(),worker.authority(),worker.workerId(),worker.workerGeneration(),
                worker.workerScope(),worker.lifetime(),worker.nativeIdentity());
        List<Reg> expected=List.of(current.runLedger(),current.ledgerGeneration(),current.authority(),current.worker(),current.workerGeneration(),
                current.workerScope(),current.workerLifetime(),current.nativeIdentity());
        for(int i=0;i<actual.size();i++)equal(b,actual.get(i),expected.get(i),invalid);
        equal(b,worker.workerId(),identity.workerId(),invalid);equal(b,worker.workerGeneration(),identity.workerGeneration(),invalid);
        equal(b,worker.nativeIdentity(),identity.nativeIdentity(),invalid);equal(b,worker.nativeActorGeneration(),current.workerGeneration(),invalid);equal(b,current.actor(),admission.actor(),invalid);
        equal(b,current.actorGeneration(),admission.actorGeneration(),invalid);equal(b,current.actorScope(),admission.actorScope(),invalid);
        var nativeActor=R8NativeActorLowering.nativeActorIdentity(b,request.environment().context(),worker.nativeActor(),worker.nativeActorGeneration(),invalid);
        equal(b,nativeActor.scope(),worker.workerScope(),invalid);equal(b,nativeActor.ownerWorker(),worker.workerId(),invalid);
        equal(b,nativeActor.ownerWorkerGeneration(),worker.workerGeneration(),invalid);
        equal(b,nativeActor.lifecycleEvidence(),worker.lifecycleEvidence(),invalid);
        if(kind==R8NativeActorServices.Kind.THREAD){
            equal(b,worker.nativeActor(),current.actor(),invalid);equal(b,worker.nativeActorGeneration(),current.actorGeneration(),invalid);
            equal(b,worker.workerScope(),current.actorScope(),invalid);equal(b,worker.lifetime(),identity.actorLifetime(),invalid);
        }
        for(Reg proof:List.of(worker.nativeActor(),worker.nativeActorGeneration(),worker.lifecycleEvidence(),worker.currentObservation(),
                entry.registry(),entry.plan(),entry.reservation(),entry.evidence()))nonzero(b,proof,invalid);
        return entry;
    }

    /** Also required by the independent actual main-worker bootstrap/exit consumer. */
    static void validatePopulation(R8WordBuilder b,Entry entry,Label invalid){
        atMost(b,entry.completed(),entry.declared(),invalid);atMost(b,entry.declared(),entry.capacity(),invalid);
        Label failed=b.label("tls-initialization-known-failure"),done=b.label("tls-initialization-history-confirmed");
        b.branchZero(eq(b,entry.status(),b.literal(0)),failed);
        equal(b,entry.completed(),entry.declared(),invalid);constant(b,entry.failedOrdinal(),0,invalid);
        constant(b,entry.primary(),0,invalid);constant(b,entry.failureKind(),0,invalid);b.jump(done);
        b.mark(failed);constant(b,entry.status(),1,invalid);require(b,ult(b,entry.completed(),entry.declared()),invalid);
        equal(b,entry.failedOrdinal(),entry.completed(),invalid);nonzero(b,entry.primary(),invalid);nonzero(b,entry.failureKind(),invalid);
        b.mark(done);
    }

    static R8NativeActorServices.TerminalProof initializationFailure(R8WordBuilder b,Runtime runtime,R8NativeActorServices.WorkerIdentity worker,
                                R8NativeActorServices.WorkerEntry admitted,Entry entry,R8NativeActorServices.Kind kind,Label invalid){
        constant(b,entry.status(),1,invalid);validatePopulation(b,entry,invalid);
        FailedEntry failed=Objects.requireNonNull(runtime.failedEntry(b,worker,admitted,entry,kind,invalid));
        equal(b,failed.registry(),entry.registry(),invalid);equal(b,failed.plan(),entry.plan(),invalid);
        equal(b,failed.worker(),entry.worker().workerId(),invalid);equal(b,failed.generation(),entry.worker().workerGeneration(),invalid);
        equal(b,failed.completed(),entry.completed(),invalid);equal(b,failed.primary(),entry.primary(),invalid);nonzero(b,failed.callbackNotStarted(),invalid);
        var terminal=failed.terminal();equal(b,terminal.kind(),entry.failureKind(),invalid);nonzero(b,terminal.proof(),invalid);
        return terminal;
    }

    private static void bindClosure(R8WordBuilder b,Exit exit,R8NativeScopeRetirement.Closure closure,Reg terminal,Label invalid){
        var worker=exit.entry().worker();
        equal(b,closure.worker(),worker.workerId(),invalid);equal(b,closure.workerGeneration(),worker.workerGeneration(),invalid);
        equal(b,closure.scope(),worker.workerScope(),invalid);equal(b,closure.lifetime(),worker.lifetime(),invalid);
        equal(b,closure.actor(),worker.nativeActor(),invalid);equal(b,closure.actorGeneration(),worker.nativeActorGeneration(),invalid);
        equal(b,closure.terminalEvidence(),terminal,invalid);
    }

    /** Product-owned sequencing; actual selected physical TLS registration and release remain DI15 provider obligations. */
    static Result finish(R8WordBuilder b,Runtime runtime,Entry entry,R8NativeActorServices.TerminalProof terminal){
        Reg remaining=b.fresh("tls-lifecycle-remaining"),status=b.fresh("tls-lifecycle-status"),cause=b.fresh("tls-lifecycle-cause"),observation=b.fresh("tls-lifecycle-observation");
        b.move(remaining,entry.completed());b.literal(status,2);b.literal(cause,2);b.move(observation,terminal.proof());
        Label unresolved=b.label("worker-tls-exit-unresolved"),done=b.label("worker-tls-exit-done"),loop=b.label("worker-tls-reverse-next"),
                finalScope=b.label("worker-tls-all-completed-retired");
        validatePopulation(b,entry,unresolved);
        Label knownExit=b.label("worker-tls-known-exit");
        b.branchZero(entry.status(),knownExit);equal(b,entry.failureKind(),terminal.kind(),unresolved);b.mark(knownExit);
        Exit exit=Objects.requireNonNull(runtime.claimExit(b,entry,terminal,unresolved));
        if(exit.entry()!=entry||!exit.arena().context().equals(exit.environment().context()))throw invalid("Actual selected TLS exit binding differs");
        var worker=entry.worker();
        for(Reg proof:List.of(exit.claim(),exit.preparation(),terminal.proof(),terminal.cleanup()))nonzero(b,proof,unresolved);
        equal(b,exit.arena().actor(),worker.nativeActor(),unresolved);equal(b,exit.arena().scope(),worker.workerScope(),unresolved);
        equal(b,exit.environment().actor(),exit.arena().actor(),unresolved);equal(b,exit.environment().scope(),exit.arena().scope(),unresolved);
        b.mark(loop);b.branchZero(remaining,finalScope);Reg ordinal=sub(b,remaining,b.literal(1));
        SlotClaim next=Objects.requireNonNull(runtime.claimNext(b,exit,ordinal,unresolved));equal(b,next.ordinal(),ordinal,unresolved);
        nonzero(b,next.claim(),unresolved);nonzero(b,next.evidence(),unresolved);b.move(observation,next.evidence());
        var slot=next.slot();equal(b,slot.workerId(),worker.workerId(),unresolved);equal(b,slot.workerGeneration(),worker.workerGeneration(),unresolved);
        equal(b,slot.ownerScope(),worker.workerScope(),unresolved);equal(b,slot.lifetime(),worker.lifetime(),unresolved);
        for(Reg proof:List.of(slot.allocationId(),slot.generation(),slot.registrationEvidence(),slot.initializedEvidence(),slot.moduleEvidence()))nonzero(b,proof,unresolved);
        Fini actual=Objects.requireNonNull(runtime.fini(b,exit,next,terminal));
        nonzero(b,actual.evidence(),unresolved);b.move(observation,actual.evidence());
        equal(b,actual.claim(),next.claim(),unresolved);equal(b,actual.ordinal(),ordinal,unresolved);
        equal(b,actual.allocation(),slot.allocationId(),unresolved);equal(b,actual.generation(),slot.generation(),unresolved);
        equal(b,actual.initialized(),slot.initializedEvidence(),unresolved);equal(b,actual.terminal(),terminal.proof(),unresolved);
        atMost(b,actual.status(),b.literal(3),unresolved);b.move(cause,actual.status());constant(b,actual.status(),0,unresolved);b.literal(cause,2);
        Retirement action=Objects.requireNonNull(runtime.slotRetirement(b,exit,next,actual,unresolved));
        bindClosure(b,exit,action.closure(),terminal.proof(),unresolved);equal(b,action.closure().cleanupEvidence(),actual.evidence(),unresolved);
        var retired=R8NativeScopeRetirement.tlsSlot(b,exit.arena(),action.closure(),action.reservation(),worker,slot,actual.evidence(),exit.atomicGate(),action.observer(),unresolved);
        nonzero(b,retired.observation(),unresolved);b.move(observation,retired.observation());b.move(cause,retired.status());constant(b,retired.status(),0,unresolved);
        b.literal(cause,2);constant(b,retired.storageCount(),1,unresolved);constant(b,retired.aliasCount(),0,unresolved);
        Settled completed=Objects.requireNonNull(runtime.settleSlot(b,exit,next,actual,retired,unresolved));
        equal(b,completed.ordinal(),ordinal,unresolved);equal(b,completed.claim(),next.claim(),unresolved);equal(b,completed.remaining(),ordinal,unresolved);
        equal(b,completed.retirement(),retired.observation(),unresolved);nonzero(b,completed.evidence(),unresolved);
        b.move(observation,completed.evidence());b.move(remaining,ordinal);b.jump(loop);
        b.mark(finalScope);
        Retirement scope=Objects.requireNonNull(runtime.workerRetirement(b,exit,terminal,unresolved));
        bindClosure(b,exit,scope.closure(),terminal.proof(),unresolved);
        var closed=R8NativeScopeRetirement.worker(b,exit.arena(),exit.environment(),scope.closure(),scope.reservation(),exit.atomicGate(),scope.observer(),unresolved);
        nonzero(b,closed.observation(),unresolved);b.move(observation,closed.observation());b.move(cause,closed.status());constant(b,closed.status(),0,unresolved);
        b.literal(cause,2);constant(b,closed.storageCount(),0,unresolved);
        Finished actualExit=Objects.requireNonNull(runtime.completeExit(b,exit,closed,unresolved));
        equal(b,actualExit.claim(),exit.claim(),unresolved);equal(b,actualExit.registry(),entry.registry(),unresolved);equal(b,actualExit.plan(),entry.plan(),unresolved);
        equal(b,actualExit.worker(),worker.workerId(),unresolved);equal(b,actualExit.generation(),worker.workerGeneration(),unresolved);
        equal(b,actualExit.completed(),entry.completed(),unresolved);equal(b,actualExit.primary(),entry.primary(),unresolved);
        equal(b,actualExit.terminal(),terminal.proof(),unresolved);equal(b,actualExit.scopeRetirement(),closed.observation(),unresolved);
        nonzero(b,actualExit.evidence(),unresolved);b.move(observation,actualExit.evidence());b.literal(status,0);b.jump(done);
        b.mark(unresolved);b.move(observation,runtime.holdExit(b,entry,terminal,remaining,cause,observation));b.jump(done);
        b.mark(done);return new Result(status,observation);
    }
}
