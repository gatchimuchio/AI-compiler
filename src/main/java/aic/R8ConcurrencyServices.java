package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8LogicalValue.Value;
import aic.R8LogicalValue.Protected;
import aic.R8ManagedMeter.Step;
import aic.R8MemoryState.Scope;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Type;
import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Concrete service logical handler dispatch for adopted D11 actor, TLS and synchronization operations. */
final class R8ConcurrencyServices implements R8ServiceRuntime.Provider {
    record Result(R8ServiceValues.Kind kind,Value value,R8MemoryOwnership.CallParcel parcel,ContentRef actual,BigInteger count){Result{Objects.requireNonNull(kind);Objects.requireNonNull(actual);}}
    record Recipient(String kind,String identity,long generation,ContentRef actual){Recipient{if(!Set.of("CALL_FRAME","NATIVE_THREAD","MANAGED_TASK","EFFECT_ACTOR").contains(kind)||identity==null||identity.isBlank()||generation<=0||actual==null||!actual.present())throw defect("Actual approved owner recipient identity required");}}
    interface Authority {
        R8ServiceRuntime.Admission prepare(Step step,Scope scope,R8ServiceRuntime.Plan plan);
        ContentRef start(R8ServiceRuntime.Invocation invocation);
        R8ActorRuntime.SpawnRequest spawn(R8ServiceRuntime.Invocation invocation,R8ActorRuntime.Kind kind);
        R8CallRuntime.Target initializer(R8ServiceRuntime.Invocation invocation);
        R8CallRuntime.Completion executeInitializer(R8ServiceRuntime.Invocation invocation,R8SyncRuntime.OnceTicket ticket);
        R8MemoryOwnership.Slot exactStoreMove(R8ServiceRuntime.Invocation invocation,Value value);
        Recipient recipient(R8ServiceRuntime.Invocation invocation);
        R8ServiceRuntime.Observed finish(R8ServiceRuntime.Invocation invocation,Result actual);
        R8ServiceRuntime.Observed failed(R8ServiceRuntime.Invocation invocation,Throwable failure);
        ContentRef proveUnstarted(Step step,Scope scope,R8ServiceRuntime.Plan plan,R8ServiceRuntime.Admission admission,Throwable actual);
        void verify(R8ServiceRuntime.Invocation invocation,R8ServiceRuntime.Observed actual);
    }
    private final R8EvidenceStore store;private final R8ActorRuntime actors;private final R8SyncRuntime sync;private final R8TlsRuntime tls;private final Authority authority;private final R8ServiceRuntime.Provider downstream;private final R8SymbolJson.Checkpoint checkpoint;
    R8ConcurrencyServices(R8EvidenceStore store,R8ActorRuntime actors,R8SyncRuntime sync,R8TlsRuntime tls,Authority authority,R8ServiceRuntime.Provider downstream,R8SymbolJson.Checkpoint checkpoint){this.store=Objects.requireNonNull(store);this.actors=Objects.requireNonNull(actors);this.sync=Objects.requireNonNull(sync);this.tls=Objects.requireNonNull(tls);this.authority=Objects.requireNonNull(authority);this.downstream=downstream;this.checkpoint=Objects.requireNonNull(checkpoint);}
    private static AicException defect(String why){return new AicException("E_MEMORY",why);}
    private ContentRef proof(ContentRef actual){if(actual==null||!actual.present())throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual guarded concurrency observation unavailable");store.verifyPresent(actual);return actual;}
    private static boolean owned(R8ServiceRuntime.Plan plan){return Set.of(R8ServiceRuntime.Route.ACTOR,R8ServiceRuntime.Route.SYNC,R8ServiceRuntime.Route.TLS,R8ServiceRuntime.Route.THREAD_IDENTITY,R8ServiceRuntime.Route.OWNER_RECIPIENT).contains(plan.route());}
    private R8ServiceRuntime.Provider next(){if(downstream==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual selected external/managed service provider unavailable");return downstream;}
    @Override public R8ServiceRuntime.Admission prepare(Step step,Scope scope,R8ServiceRuntime.Plan plan,byte[] outgoing,ContentRef bufferPreflight){if(!owned(plan))return next().prepare(step,scope,plan,outgoing,bufferPreflight);if(outgoing!=null)throw defect("Concurrency service cannot carry a stream byte payload");R8ServiceRuntime.Admission actual=authority.prepare(step,scope,plan);if(actual==null)throw defect("Exact concurrency admission unavailable");proof(actual.authority());return actual;}
    private static Protected p(Value value){if(!(value instanceof Protected actual))throw defect("Actual actor/TLS reference required");return actual;}
    private static R8CapabilityRuntime.Use use(R8ServiceRuntime.Invocation invocation,String kind){R8CapabilityRuntime.Use result=null;for(var use:invocation.uses())if(use.snapshot().rights().kind().equals(kind)){if(result!=null)throw defect("Ambiguous actual synchronization control use");result=use;}if(result==null)throw defect("Required actual synchronization capability use missing: "+kind);return result;}
    private static String issueSlot(R8ServiceRuntime.Invocation invocation){if(invocation.admission().issues().size()!=1)throw defect("Exact one pre-reserved synchronization result handle required");return invocation.admission().issues().get(0).slot();}
    private static Value alt(R8ServiceRuntime.Plan plan,String alternative,Value payload){return R8ServiceValues.alternative(plan.shape().graph(),plan.shape().complete(),alternative,payload);}
    private static Result completed(Value value,ContentRef actual){return new Result(R8ServiceValues.Kind.COMPLETED,value,null,actual,null);}
    private R8SyncRuntime.Deadline deadline(R8ServiceRuntime.Invocation invocation){return sync.deadline(invocation.step(),invocation.scope(),invocation.plan().one("deadline"));}
    @Override public R8ServiceRuntime.Observed invoke(R8ServiceRuntime.Invocation invocation,R8ServiceRuntime.StartReporter reporter){
        R8ServiceRuntime.Plan plan=invocation.plan();if(!owned(plan))return next().invoke(invocation,reporter);checkpoint.check();Result result;
        try{if(plan.serviceId().equals("thread.spawn")||plan.serviceId().equals("task.spawn")){R8ActorRuntime.Kind kind=plan.serviceId().equals("thread.spawn")?R8ActorRuntime.Kind.THREAD:R8ActorRuntime.Kind.TASK;var observed=actors.spawn(authority.spawn(invocation,kind),reporter);result=new Result(observed.state()==R8ActorRuntime.BirthState.STARTED?R8ServiceValues.Kind.COMPLETED:observed.state()==R8ActorRuntime.BirthState.PROVED_UNSTARTED?R8ServiceValues.Kind.NOT_STARTED:R8ServiceValues.Kind.UNKNOWN,observed.handle(),null,observed.evidence(),null);}
            else {reporter.observed(proof(authority.start(invocation)));result=switch(plan.route()){case ACTOR->actor(invocation);case SYNC->synchronization(invocation);case TLS->tls(invocation);case THREAD_IDENTITY->{var actual=tls.currentIdentityObserved(invocation.step(),invocation.scope(),plan.shape().graph(),plan.shape().complete());yield completed(actual.value(),actual.evidence());}case OWNER_RECIPIENT->recipient(invocation);default->throw defect("Unresolved concurrency dispatch route");};}
            proof(result.actual());R8ServiceRuntime.Observed observed=authority.finish(invocation,result);if(observed==null||observed.payload().kind()!=result.kind()||result.value()!=null&&!Objects.equals(observed.payload().value(),result.value()))throw defect("Actual concurrency terminal changed logical result or disposition");return observed;
        } catch(RuntimeException failure){R8ServiceRuntime.Observed actual=authority.failed(invocation,failure);if(actual==null)throw failure;return actual;}
    }
    private Result actor(R8ServiceRuntime.Invocation invocation){Step step=invocation.step();Scope scope=invocation.scope();var plan=invocation.plan();String id=plan.serviceId();
        if(id.equals("thread.detach"))return completed(null,actors.detach(step,scope,p(plan.one("thread"))));
        if(id.equals("task.cancel")){var actual=actors.cancel(step,scope,p(plan.one("task")));return new Result(actual.state()==R8ActorRuntime.CancelState.UNKNOWN?R8ServiceValues.Kind.UNKNOWN:R8ServiceValues.Kind.COMPLETED,actual.state()==R8ActorRuntime.CancelState.UNKNOWN?null:alt(plan,actual.state().name(),null),null,actual.actual(),null);}
        R8ActorRuntime.Kind kind=id.equals("thread.join")?R8ActorRuntime.Kind.THREAD:R8ActorRuntime.Kind.TASK;String terminalAlternative=kind==R8ActorRuntime.Kind.THREAD?"JOINED":"READY";Type terminalType=R8ServiceValues.component(plan.shape().graph(),plan.shape().complete(),terminalAlternative);var actual=actors.join(step,scope,p(plan.one(kind==R8ActorRuntime.Kind.THREAD?"thread":"task")),kind,deadline(invocation),plan.shape().graph(),terminalType);if(actual.state()==R8ActorRuntime.WaitState.UNKNOWN)return new Result(R8ServiceValues.Kind.UNKNOWN,null,null,actual.evidence(),null);
        if(actual.state()==R8ActorRuntime.WaitState.TIMEOUT)return completed(alt(plan,"TIMEOUT",null),actual.evidence());return new Result(R8ServiceValues.Kind.COMPLETED,alt(plan,kind==R8ActorRuntime.Kind.THREAD?"JOINED":"READY",actual.value()),actual.parcel(),actual.evidence(),null);
    }
    private Result synchronization(R8ServiceRuntime.Invocation invocation){Step step=invocation.step();Scope scope=invocation.scope();R8ServiceRuntime.Plan plan=invocation.plan();String id=plan.serviceId();Graph graph=plan.shape().graph();R8SyncRuntime.Outcome actual;
        switch(id){
            case "mutex.create","condition.create","semaphore.create","sync.once.create"->{R8SyncRuntime.Kind kind=switch(id){case "mutex.create"->R8SyncRuntime.Kind.MUTEX;case "condition.create"->R8SyncRuntime.Kind.CONDITION;case "semaphore.create"->R8SyncRuntime.Kind.SEMAPHORE;default->R8SyncRuntime.Kind.ONCE;};BigInteger initial=kind==R8SyncRuntime.Kind.SEMAPHORE?R8ServiceValues.unsigned(plan.one("initial_count")):BigInteger.ZERO;Protected created=sync.create(invocation,kind,initial,issueSlot(invocation));return completed(created,created.identity().evidence());}
            case "mutex.lock"->{actual=sync.lockMutex(step,scope,use(invocation,"MUTEX"),deadline(invocation));return completed(alt(plan,actual.status()==R8SyncRuntime.Status.ACQUIRED?"ACQUIRED":"TIMEOUT",null),actual.evidence());}
            case "mutex.unlock"->{actual=sync.unlockMutex(step,scope,use(invocation,"MUTEX"));return completed(null,actual.evidence());}
            case "condition.wait"->{actual=sync.conditionWait(step,scope,use(invocation,"CONDITION"),use(invocation,"MUTEX"),deadline(invocation));if(actual.status()==R8SyncRuntime.Status.UNKNOWN)return new Result(R8ServiceValues.Kind.UNKNOWN,null,null,actual.evidence(),null);if(!actual.mutexHeld())throw defect("Known condition wait return lacks actual mutex reacquisition");Type t=plan.shape().complete();String wake=actual.wake()==R8SyncRuntime.Wake.NOTIFIED?"WOKE":actual.wake().name();Value value=R8ServiceValues.record(graph,t,Map.of("wake_reason",R8ServiceValues.alternative(graph,R8ServiceValues.component(graph,t,"wake_reason"),wake,null),"mutex_owner",R8ServiceValues.alternative(graph,R8ServiceValues.component(graph,t,"mutex_owner"),"HELD_BY_ACTOR",null)));return completed(value,actual.evidence());}
            case "condition.notify_one","condition.notify_all"->{actual=sync.notifyCondition(step,scope,use(invocation,"CONDITION"),id.endsWith("all"));return new Result(R8ServiceValues.Kind.COMPLETED,null,null,actual.evidence(),actual.count());}
            case "semaphore.acquire"->{actual=sync.acquireSemaphore(step,scope,use(invocation,"SEMAPHORE"),R8ServiceValues.unsigned(plan.one("count")),deadline(invocation));return completed(alt(plan,actual.status()==R8SyncRuntime.Status.ACQUIRED?"ACQUIRED":"TIMEOUT",null),actual.evidence());}
            case "semaphore.release"->{actual=sync.releaseSemaphore(step,scope,use(invocation,"SEMAPHORE"),R8ServiceValues.unsigned(plan.one("count")));return new Result(R8ServiceValues.Kind.COMPLETED,null,null,actual.evidence(),actual.count());}
            case "once.run"->{var started=sync.beginOnce(step,scope,use(invocation,"ONCE"),authority.initializer(invocation));actual=started.ticket()==null?started.outcome():sync.completeOnce(step,scope,started.ticket(),authority.executeInitializer(invocation,started.ticket()));return new Result(actual.status()==R8SyncRuntime.Status.UNKNOWN?R8ServiceValues.Kind.UNKNOWN:R8ServiceValues.Kind.COMPLETED,actual.status()==R8SyncRuntime.Status.UNKNOWN?null:alt(plan,actual.status().name(),null),null,actual.evidence(),null);}
            case "mutex.destroy","sync.condition.destroy","sync.semaphore.destroy","sync.once.destroy"->{R8SyncRuntime.Kind kind=switch(id){case "mutex.destroy"->R8SyncRuntime.Kind.MUTEX;case "sync.condition.destroy"->R8SyncRuntime.Kind.CONDITION;case "sync.semaphore.destroy"->R8SyncRuntime.Kind.SEMAPHORE;default->R8SyncRuntime.Kind.ONCE;};actual=sync.destroy(step,scope,use(invocation,kind.name()),kind);return completed(null,actual.evidence());}
            default->throw defect("Unresolved adopted synchronization service: "+id);
        }
    }
    private Result tls(R8ServiceRuntime.Invocation invocation){Step step=invocation.step();Scope scope=invocation.scope();var plan=invocation.plan();String id=plan.serviceId();R8TlsRuntime.Access actual;
        if(id.equals("tls.address")){var raw=R8TypedCore.record(plan.binding().context().node().node().operands().get(0));String global=R8TypedCore.text(raw,"id");actual=tls.address(step,scope,plan.shape().graph(),global,plan.one("thread"),plan.shape().complete());}
        else if(id.equals("tls.load"))actual=tls.load(step,scope,p(plan.one("reference")),plan.shape().complete());
        else if(id.equals("tls.store")){Value value=plan.one("value");actual=tls.store(step,scope,p(plan.one("reference")),value,value.type().copyable()?null:authority.exactStoreMove(invocation,value));}
        else throw defect("Exact TLS service required");return completed(actual.value(),actual.evidence());
    }
    private Result recipient(R8ServiceRuntime.Invocation invocation){Recipient actual=authority.recipient(invocation);proof(actual.actual());var plan=invocation.plan();Graph graph=plan.shape().graph();Type t=plan.shape().complete();Value value=R8ServiceValues.record(graph,t,Map.of("run_id",R8ServiceValues.text(R8ServiceValues.component(graph,t,"run_id"),store.identity().runId(),checkpoint),"scope_kind",R8ServiceValues.alternative(graph,R8ServiceValues.component(graph,t,"scope_kind"),actual.kind(),null),"scope_id",R8ServiceValues.text(R8ServiceValues.component(graph,t,"scope_id"),actual.identity(),checkpoint),"generation",R8ServiceValues.integer(graph,R8ServiceValues.component(graph,t,"generation"),BigInteger.valueOf(actual.generation()))));return completed(value,actual.actual());}
    @Override public R8ServiceRuntime.Observed provedUnstarted(R8ServiceRuntime.Invocation invocation,R8EffectRuntime.BrokerEvent actual){if(!owned(invocation.plan()))return next().provedUnstarted(invocation,actual);return authority.finish(invocation,new Result(R8ServiceValues.Kind.NOT_STARTED,null,null,proof(actual.observation()),null));}
    @Override public ContentRef managedStart(R8ServiceRuntime.Invocation invocation){return next().managedStart(invocation);}
    @Override public R8ServiceRuntime.Observed managedTerminal(R8ServiceRuntime.Invocation invocation,Value result,ContentRef actualMemoryTransition){return next().managedTerminal(invocation,result,actualMemoryTransition);}
    @Override public R8ServiceRuntime.Observed managedFailure(R8ServiceRuntime.Invocation invocation,Throwable actual){return next().managedFailure(invocation,actual);}
    @Override public ContentRef proveUnstarted(Step step,Scope scope,R8ServiceRuntime.Plan plan,R8ServiceRuntime.Admission admission,Throwable actual){return owned(plan)?proof(authority.proveUnstarted(step,scope,plan,admission,actual)):next().proveUnstarted(step,scope,plan,admission,actual);}
    @Override public void verifyObserved(R8ServiceRuntime.Invocation invocation,R8ServiceRuntime.Observed actual){if(owned(invocation.plan()))authority.verify(invocation,actual);else next().verifyObserved(invocation,actual);}
}
