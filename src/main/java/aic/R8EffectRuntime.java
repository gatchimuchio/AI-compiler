package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8LogicalValue.Protected;
import aic.R8LogicalValue.ProtectedIdentity;
import aic.R8ManagedMeter.Actor;
import aic.R8ManagedMeter.Step;
import aic.R8MemoryState.Scope;
import aic.R8MemoryState.ProtectedIssue;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.*;

/** Linear run/actor effect chains, bound to an actual original operation and guarded broker. */
final class R8EffectRuntime implements R8LogicalValue.IdentityAuthority {
    private static final String SCHEMA="DP10_FinalServiceArtifacts.schema.json";
    private static final String PROTOCOL="DP20_RevisedProviderProtocol.schema.json";
    enum State { LIVE,IN_FLIGHT,RETIRED,CLOSED,UNKNOWN }
    enum Start { NOT_STARTED,STARTED,UNKNOWN }
    enum Kind { NOT_STARTED,COMPLETED,KNOWN_ERROR,PARTIAL,UNKNOWN }
    enum Continuation { ORIGINAL,SUCCESSOR,CLOSED }
    record TokenSnapshot(String runId,Scope scope,String domain,long descriptorId,long sequence,String predecessorEvent,State state,ContentRef observation) {
        Map<String,Object> wire(R8EvidenceStore.RunIdentity run){return Json.obj("run",run.wire(),"actor_id",Long.toString(scope.actor().actorId()),
                "actor_generation",Long.toString(scope.actor().generation()),"domain",domain,"token_id","token-"+descriptorId,"sequence",Long.toString(sequence));}
    }
    private static final class Token {
        final Type type;final Scope scope;final long sequence;final String predecessor;final ProtectedIdentity identity;Protected value;State state=State.LIVE;
        Token(Type type,Scope scope,long sequence,String predecessor,ProtectedIdentity identity){this.type=type;this.scope=scope;this.sequence=sequence;this.predecessor=predecessor;this.identity=identity;}
        long id(){return identity.descriptorId().longValueExact();}
        TokenSnapshot snapshot(){return new TokenSnapshot(identity.runId(),scope,type.field("effect_domain"),id(),sequence,predecessor,state,identity.evidence());}
    }
    record Request(Step step,Scope scope,Protected token,String operationId,String effectId,String serviceId,
                   Map<String,Object> serviceBindingProfile,ContentRef serviceBinding,ContentRef inputValues,
                   ContentRef authorityEvidence,List<R8CapabilityRuntime.Use> capabilities) {
        Request {Objects.requireNonNull(step);Objects.requireNonNull(scope);Objects.requireNonNull(token);text(operationId);text(effectId);text(serviceId);
            serviceBindingProfile=Map.copyOf(serviceBindingProfile);Objects.requireNonNull(serviceBinding);Objects.requireNonNull(inputValues);
            Objects.requireNonNull(authorityEvidence);capabilities=List.copyOf(capabilities);}
        static Request fromBinding(Step step,Scope scope,Protected token,String operationId,String effectId,R8ServiceDomain.Binding binding,
                                   ContentRef inputValues,ContentRef authorityEvidence,List<R8CapabilityRuntime.Use> uses){
            Objects.requireNonNull(binding);ContentRef ref=binding.ref();return new Request(step,scope,token,operationId,effectId,binding.serviceId(),
                    Json.obj("id",ref.artifactId(),"version","1","sha256",ref.sha256()),ref,inputValues,authorityEvidence,uses);
        }
    }
    record CapabilitySettlement(R8CapabilityRuntime.Use use,R8CapabilityRuntime.Disposition disposition,String actualNativeState,ContentRef observation) {
        CapabilitySettlement{Objects.requireNonNull(use);Objects.requireNonNull(disposition);Objects.requireNonNull(observation);}
    }
    record Terminal(Start start,Kind kind,ContentRef actualResult,Map<String,Object> nativeDiagnostic,ContentRef actualEffects,
                    ContentRef actualResource,ContentRef observation,List<CapabilitySettlement> capabilities) {
        Terminal {Objects.requireNonNull(start);Objects.requireNonNull(kind);Objects.requireNonNull(actualResult);nativeDiagnostic=Map.copyOf(nativeDiagnostic);
            Objects.requireNonNull(actualEffects);Objects.requireNonNull(actualResource);Objects.requireNonNull(observation);capabilities=List.copyOf(capabilities);}
    }
    record Outcome(Start start,Kind kind,Continuation continuation,Protected token,ContentRef observation,ContentRef actualResource,ContentRef actualEffects) {}
    record Decision(Continuation continuation,ContentRef proof){Decision{Objects.requireNonNull(continuation);Objects.requireNonNull(proof);}}
    /** Only actual product-owned authority may validate entry, actor scope, semantic branch and independent broker receipts. */
    interface Authority {
        ContentRef authorizeEntry(Actor actor,R8ManagedMeter.Site entry,Scope scope,Type tokenType,ContentRef actualAuthorization);
        ContentRef authorizeUse(Request request,TokenSnapshot token);
        ContentRef confirmDedicatedStart(Request request,TokenSnapshot token,ContentRef actualStart);
        Decision decide(Request request,TokenSnapshot input,Terminal actual,ContentRef settlement);
        ContentRef proveUnstarted(Request request,Throwable knownLocalFailure);
        ContentRef observeUnknown(Request request,Throwable failure,ContentRef latestActualEvidence);
        ContentRef authorizeChild(Request request,Scope child,Type tokenType,ContentRef actualHandoffPlan);
        ContentRef confirmChild(Request request,Scope child,Type tokenType,ContentRef admission,ContentRef actualBirth);
        ContentRef proveChildUnused(Request request,Scope child,Type tokenType,ContentRef admission,ContentRef actualUnused);
        ContentRef confirmScopeEnd(TokenSnapshot token,ContentRef actualClosure);
    }
    record BrokerLease(ContentRef actionPlan,ContentRef lease,ContentRef reservation,String leaseId,ContentRef receipt) {}
    record BrokerEvent(R8GuardChannel.Effect effect,BrokerLease lease,ContentRef observation,ContentRef receipt) {}
    interface BrokerSession {
        BrokerLease reserve(Request request,ContentRef actionPlan,long deadline);
        BrokerEvent start(Request request,BrokerLease lease,long deadline);
        BrokerEvent report(Request request,BrokerLease lease,ContentRef actualEvent,R8GuardChannel.Effect expected,long deadline);
        BrokerEvent settle(Request request,BrokerLease lease,ContentRef settlementProof,long deadline);
    }
    /** Actual same-JAR private guard transport. Non-ACK receipts are preserved before classification. */
    static final class WorkerBrokerSession implements BrokerSession {
        private final R8GuardWorker.Session worker;private final R8EvidenceStore store;
        WorkerBrokerSession(R8GuardWorker.Session worker,R8EvidenceStore store){this.worker=Objects.requireNonNull(worker);this.store=Objects.requireNonNull(store);}
        @Override public BrokerLease reserve(Request request,ContentRef actionPlan,long deadline){
            var reply=worker.requestEffect(R8GuardChannel.Command.RESERVE_ACTION,Json.obj("action_plan_ref",guard(actionPlan)),deadline);
            ContentRef receipt=receipt(reply);
            if(reply.outcome()!=R8GuardChannel.Outcome.ACKNOWLEDGED)throw blocked("Actual guard effect reservation ended "+reply.outcome());
            ContentRef lease=register(reply.body().get("lease_ref"),"EffectLease"),reservation=register(reply.body().get("reservation_ref"),null);
            return lease(request,actionPlan,lease,reservation,receipt);
        }
        @Override public BrokerEvent start(Request request,BrokerLease lease,long deadline){
            var reply=worker.requestEffect(R8GuardChannel.Command.START_ACTION,Json.obj("lease_ref",guard(lease.lease()),"action_plan_ref",guard(lease.actionPlan())),deadline);
            ContentRef receipt=receipt(reply),nextLease,observation;
            if(reply.outcome()==R8GuardChannel.Outcome.ACKNOWLEDGED){
                nextLease=register(reply.body().get("lease_ref"),"EffectLease");observation=register(reply.body().get("start_or_intent_observation_ref"),null);
            }else{
                List<Object> proofRefs=Json.array(reply.body().get("evidence_refs")),leaseRefs=Json.array(reply.body().get("retained_lease_refs"));
                if(!"NO_EFFECT".equals(reply.body().get("effects_state"))||proofRefs.size()!=1||leaseRefs.size()!=1)
                    throw blocked("Actual guard start outcome or receipt unknown");
                nextLease=register(leaseRefs.get(0),"EffectLease");observation=register(proofRefs.get(0),null);
            }
            BrokerLease actual=lease(request,lease.actionPlan(),nextLease,lease.reservation(),receipt);
            R8GuardChannel.Effect effect=effect(request,actual,observation);
            if(reply.outcome()!=R8GuardChannel.Outcome.ACKNOWLEDGED&&effect!=R8GuardChannel.Effect.PROVED_UNSTARTED)
                throw denied("Guard no-effect response lacks actual proved-unstarted observation");
            // The failed START command does not introduce a new protocol lease-ref alias.
            // The original registered lease remains valid for its one known-unused settlement.
            return new BrokerEvent(effect,reply.outcome()==R8GuardChannel.Outcome.ACKNOWLEDGED?actual:
                    new BrokerLease(lease.actionPlan(),lease.lease(),lease.reservation(),lease.leaseId(),receipt),observation,receipt);
        }
        @Override public BrokerEvent report(Request request,BrokerLease lease,ContentRef actualEvent,R8GuardChannel.Effect expected,long deadline){
            var reply=worker.requestEffect(R8GuardChannel.Command.REPORT_EFFECT,Json.obj("lease_ref",guard(lease.lease()),"effect_event_ref",guard(actualEvent),"observed_kind",expected.name()),deadline);
            ContentRef receipt=receipt(reply);
            if(reply.outcome()!=R8GuardChannel.Outcome.ACKNOWLEDGED)throw blocked("Actual guard effect observation unavailable");
            ContentRef observation=register(reply.body().get("actual_observation_ref"),null);
            R8GuardChannel.Effect effect=effect(request,lease,observation);
            if(effect!=expected)throw denied("Actual verified effect kind differs");
            return new BrokerEvent(effect,lease,observation,receipt);
        }
        @Override public BrokerEvent settle(Request request,BrokerLease lease,ContentRef settlementProof,long deadline){
            var reply=worker.requestEffect(R8GuardChannel.Command.SETTLE_ACTION,Json.obj("lease_ref",guard(lease.lease()),"settlement_evidence_ref",guard(settlementProof)),deadline);
            ContentRef receipt=receipt(reply);
            if(reply.outcome()!=R8GuardChannel.Outcome.ACKNOWLEDGED)throw blocked("Actual guard settlement acknowledgement unavailable");
            ContentRef observation=register(reply.body().get("settlement_ref"),null);Map<String,Object> row=store.readJson(observation);
            sameScope(request,lease,row);
            Map<String,Object> terminal=Json.object(row.get("terminal_effect")),unused=Json.object(row.get("unused_reservation_proved"));
            boolean known="SETTLED".equals(row.get("state"))&&!Boolean.TRUE.equals(row.get("unknown"))&&"KNOWN".equals(terminal.get("state"))
                    &&"KNOWN".equals(unused.get("state"))&&Boolean.TRUE.equals(unused.get("value"));
            R8GuardChannel.Effect effect=known?R8GuardChannel.Effect.valueOf(Json.text(terminal.get("value"))):R8GuardChannel.Effect.UNKNOWN;
            return new BrokerEvent(effect,lease,observation,receipt);
        }
        private BrokerLease lease(Request request,ContentRef plan,ContentRef ref,ContentRef reservation,ContentRef receipt){
            Map<String,Object> row=store.readJson(ref);R8Schema.ofAsset(PROTOCOL).validate("EffectLease",row);
            if(!guard(plan).equals(row.get("action_plan_ref"))||!guard(reservation).equals(row.get("reservation_ref"))
                    ||!request.operationId().equals(row.get("operation_id"))||!Long.toString(request.scope().actor().actorId()).equals(row.get("actor_id")))
                throw denied("Actual lease metadata differs from original action/reservation/actor");
            return new BrokerLease(plan,ref,reservation,Json.text(row.get("lease_id")),receipt);
        }
        private R8GuardChannel.Effect effect(Request request,BrokerLease lease,ContentRef observation){
            Map<String,Object> row=store.readJson(observation);sameScope(request,lease,row);
            if(!store.identity().runId().equals(row.get("run_id"))||!lease.actionPlan().artifactId().equals(row.get("action_id")))throw denied("Actual effect observation differs from run/action");
            return R8GuardChannel.Effect.valueOf(Json.text(row.get("effect")));
        }
        private static void sameScope(Request request,BrokerLease lease,Map<String,Object> row){
            if(!lease.leaseId().equals(row.get("lease_id"))||!request.operationId().equals(row.get("operation_id"))
                    ||!Long.toString(request.scope().actor().actorId()).equals(row.get("actor_id")))throw denied("Actual effect observation differs from lease/operation/actor");
        }
        private ContentRef receipt(R8GuardChannel.Response response){
            if(!"KNOWN".equals(response.receipt().get("state")))throw blocked("Actual authenticated effect command receipt unavailable");
            return register(response.receipt().get("value"),null);
        }
        private Map<String,Object> guard(ContentRef ref){store.verifyPresent(ref);return store.guardRef(ref).wire();}
        private ContentRef register(Object value,String definition){
            R8GuardChannel.Ref actual=R8GuardChannel.Ref.read(value);
            for(ContentRef retained:store.references())if(retained.present()&&retained.artifactId().equals(actual.artifactId())){
                if(!store.guardRef(retained).equals(actual))throw denied("Conflicting immutable guard occurrence");
                store.verifyPresent(retained);return retained;
            }
            return store.registerGuarded(actual,true,definition==null?null:new R8EvidenceStore.TypedSchema(PROTOCOL,definition));
        }
    }
    static final class Transaction {
        private final R8EffectRuntime owner;private final Request request;private final Token input;private final ProtectedIssue successor;
        private final ContentRef authorization;private final TokenSnapshot before;
        private BrokerSession broker;private volatile BrokerLease lease;private volatile BrokerEvent latest;private volatile boolean started,finished;
        private ContentRef dedicatedStart;
        private final List<ChildIssue> children=new ArrayList<>();
        private Transaction(R8EffectRuntime owner,Request request,Token input,ProtectedIssue successor,ContentRef authorization){
            this.owner=owner;this.request=request;this.input=input;this.successor=successor;this.authorization=authorization;this.before=input.snapshot();
        }
        Request request(){return request;}TokenSnapshot input(){return before;}ContentRef authorization(){return authorization;}
        BrokerLease lease(){return lease;}BrokerEvent latest(){return latest;}boolean started(){return started;}
    }
    static final class ChildIssue {
        private final R8EffectRuntime owner;private final Transaction parent;private final Scope child;private final ProtectedIssue issue;private final ContentRef admission;
        private boolean settled;
        private ChildIssue(R8EffectRuntime owner,Transaction parent,Scope child,ProtectedIssue issue,ContentRef admission){this.owner=owner;this.parent=parent;this.child=child;this.issue=issue;this.admission=admission;}
    }
    /** One protected, pre-reserved internal semantic fence transition. */
    static final class InternalPermit {
        private final R8EffectRuntime owner;private final Step step;private final Scope scope;private final Token input;private final TokenSnapshot before;
        private final ProtectedIssue successor;private final ContentRef selection,admission;private final String order;
        private ContentRef transition;private boolean finished;
        private InternalPermit(R8EffectRuntime owner,Step step,Scope scope,Token input,ProtectedIssue successor,ContentRef selection,ContentRef admission,String order){
            this.owner=owner;this.step=step;this.scope=scope;this.input=input;before=input.snapshot();this.successor=successor;this.selection=selection;this.admission=admission;this.order=order;
        }
        ContentRef admissionEvidence(){return admission;}
        ContentRef transitionEvidence(){if(transition==null)throw blocked("Actual terminal internal fence evidence unavailable");return transition;}
    }
    private final Graph graph;private final R8MemoryState memory;private final R8CapabilityRuntime capabilities;private final R8EvidenceStore store;
    private final R8Policy.Grant grant;private final Authority authority;private final Map<Long,Token> tokens=new LinkedHashMap<>();
    private final Map<String,Token> chains=new LinkedHashMap<>();private final Map<Long,ProtectedIdentity> pending=new HashMap<>();
    private final Map<String,Long> occurrences=new HashMap<>();
    private final List<ContentRef> internalTransitions=new ArrayList<>();
    R8EffectRuntime(Graph graph,R8MemoryState memory,R8CapabilityRuntime capabilities,R8EvidenceStore store,R8Policy.Grant grant,Authority authority){
        this.graph=Objects.requireNonNull(graph);this.memory=Objects.requireNonNull(memory);this.capabilities=Objects.requireNonNull(capabilities);
        this.store=Objects.requireNonNull(store);this.grant=Objects.requireNonNull(grant);this.authority=Objects.requireNonNull(authority);
        if(graph.target()!=grant.target()||!store.identity().taskId().equals(grant.taskId())||store.identity().revision()!=grant.revision())throw invalid("Effect runtime grant/run mismatch");
    }
    synchronized Protected issueEntry(Actor actor,R8ManagedMeter.Site site,Scope scope,Type tokenType,ContentRef actualAuthorization){
        requireTokenType(tokenType);grant.require(R8Policy.Action.EXECUTE);proof(actualAuthorization);
        if(!actor.equals(scope.actor()))throw invalid("Actual entry actor differs");
        String key=chain(scope,tokenType);if(chains.containsKey(key))throw denied("Actor/domain already has a protected effect chain");
        ContentRef actual=proof(authority.authorizeEntry(actor,site,scope,tokenType,actualAuthorization));
        ProtectedIssue issue=memory.reserveEntryProtectedIdentity(actor,site,scope,tokenType);
        return publish(issue,scope,0,null,actual).value;
    }
    synchronized TokenSnapshot snapshot(Protected token){return token(token,true).snapshot();}
    synchronized List<ContentRef> internalTransitions(){return List.copyOf(internalTransitions);}
    synchronized InternalPermit beginInternal(Step step,Scope scope,Protected actualToken,String operation,ContentRef selection){
        grant.require(R8Policy.Action.EXECUTE);Token input=token(actualToken,true);proof(selection);
        if(!"atomic.fence".equals(operation)||step==null||scope==null||!step.actor.equals(scope.actor())||!input.scope.equals(scope)||!step.site.module().equals(graph.moduleId()))throw denied("Internal fence source actor, site or domain differs");
        var function=graph.functions().get(step.site.function());var node=function==null?null:function.nodes().get(step.site.node());
        Map<String,Object> binding=store.readJson(selection);
        if(node==null||!operation.equals(node.opId())||!input.type.equals(node.resultType())||!"AtomicRouteSelection".equals(binding.get("kind"))||!operation.equals(binding.get("op_id"))||!step.site.module().equals(binding.get("module_id"))||!step.site.function().equals(binding.get("function_id"))||!step.site.block().equals(binding.get("block_id"))||!step.site.node().equals(binding.get("node_id"))||!grant.target().id.equals(Json.object(binding.get("target_profile")).get("id")))throw denied("Internal fence lacks exact accepted static selection");
        String order=R8TypedCore.text(node.attributes(),"ordering");if(!order.equals(binding.get("order"))||!Set.of("ACQUIRE","RELEASE","ACQ_REL","SEQ_CST").contains(order))throw denied("Internal fence order differs from adopted static selection");
        String key=chain(scope,input.type);Long previous=occurrences.get(key);if(previous!=null&&previous>=step.admissionOrdinal)throw denied("Original internal effect occurrence already used");
        Map<String,Object> data=Json.obj("kind","InternalFenceAdmission","run",store.identity().wire(),"step",Long.toString(step.admissionOrdinal),"site",fenceSite(step),"actor",Long.toString(scope.actor().actorId()),"generation",Long.toString(scope.actor().generation()),"input_token",input.snapshot().wire(store.identity()),"selection",selection.wire(),"order",order);
        ContentRef admission=store.putBytes("internal-fence-admission-"+step.admissionOrdinal,"application/json",Json.canonicalBytes(data,grant.profile().cap("per_file_bytes")));
        ProtectedIssue successor=memory.reserveProtectedIdentity(step,scope,input.type,false);occurrences.put(key,step.admissionOrdinal);
        InternalPermit permit=new InternalPermit(this,step,scope,input,successor,selection,admission,order);input.state=State.IN_FLIGHT;return permit;
    }
    private static String fenceSite(Step step){var site=step.site;return site.module()+"/"+site.function()+"/"+site.block()+"/"+site.node()+(site.edge()==null?"":"/"+site.edge());}
    private void active(InternalPermit permit){if(permit==null||permit.owner!=this||permit.finished||permit.input.state!=State.IN_FLIGHT)throw invalid("Missing or settled internal fence reservation");}
    private String transitionId(InternalPermit p){return "internal-fence-transition-"+p.step.admissionOrdinal;}
    private ContentRef retainInternal(InternalPermit p,String state,ContentRef observed,Object event,Protected output){
        Map<String,Object> data=Json.obj("kind","InternalFenceTransition","run",store.identity().wire(),"site",fenceSite(p.step),"step",Long.toString(p.step.admissionOrdinal),"order",p.order,
                "admission",p.admission.wire(),"selection",p.selection.wire(),"state",state,"input_token",p.before.wire(store.identity()),"token_out",output==null?none("Chain closed"):known(token(output,true).snapshot().wire(store.identity())),
                "predecessor_event",p.before.predecessorEvent()==null?none("Authorized chain entry"):known(p.before.predecessorEvent()),"actual_event",event,"actual_evidence",observed.wire());
        ContentRef actual=store.putBytes(transitionId(p),"application/json",Json.canonicalBytes(data,grant.profile().cap("per_file_bytes")));internalTransitions.add(actual);return actual;
    }
    synchronized Protected completeInternal(InternalPermit p,R8ConcurrencyLedger.Event event){
        active(p);Objects.requireNonNull(event);ContentRef observed=proof(event.evidence());Map<String,Object> actual=event.wire(store.identity());
        if(event.step()!=p.step||!p.scope.actor().equals(event.actor())||event.kind()!=R8ConcurrencyLedger.SemanticEvent.FENCE||!"atomic.fence".equals(event.operation())||event.order()==null||!p.order.equals(event.order().name())||!"KNOWN".equals(actual.get("observation"))||!fenceSite(p.step).equals(actual.get("site")))throw denied("Actual fence event does not settle the exact original internal permit");
        Token next=null;
        try{
            next=publish(p.successor,p.scope,Math.addExact(p.input.sequence,1),transitionId(p),observed);
            p.input.state=State.RETIRED;memory.retireDelegatedIdentity(p.input.value,this,observed);
            p.transition=retainInternal(p,"SUCCESSOR",observed,actual,next.value);p.finished=true;return next.value;
        }catch(RuntimeException|OutOfMemoryError failure){p.input.state=State.UNKNOWN;if(next!=null)next.state=State.UNKNOWN;p.finished=true;if(!p.successor.settled())memory.unknownProtectedIssue(p.successor,observed.artifactId());throw failure;}
    }
    synchronized void abandonInternal(InternalPermit p,ContentRef actualUnstarted){
        active(p);proof(actualUnstarted);memory.cancelProtectedIssue(p.successor,actualUnstarted);p.input.state=State.LIVE;p.finished=true;
        try{p.transition=retainInternal(p,"ORIGINAL",actualUnstarted,null,p.input.value);}catch(RuntimeException|OutOfMemoryError failure){p.input.state=State.UNKNOWN;throw failure;}
    }
    synchronized void unknownInternal(InternalPermit p,ContentRef actualUnknown){
        if(p!=null&&p.owner==this&&p.finished&&p.input.state==State.UNKNOWN)return;
        active(p);proof(actualUnknown);p.input.state=State.UNKNOWN;p.finished=true;if(!p.successor.settled())memory.unknownProtectedIssue(p.successor,actualUnknown.artifactId());
        p.transition=retainInternal(p,"CLOSED",actualUnknown,null,null);
    }
    synchronized Transaction begin(Request request){
        grant.require(R8Policy.Action.EXECUTE);Token input=token(request.token(),true);requireRequest(request,input);
        ContentRef actual=proof(authority.authorizeUse(request,input.snapshot()));
        String chain=chain(request.scope(),input.type);
        Long previous=occurrences.get(chain);
        if(previous!=null&&previous>=request.step().admissionOrdinal)throw denied("Original semantic effect occurrence already used");
        occurrences.put(chain,request.step().admissionOrdinal);
        ProtectedIssue successor;
        try{successor=memory.reserveProtectedIdentity(request.step(),request.scope(),input.type,false);}
        catch(RuntimeException failure){if(previous==null)occurrences.remove(chain);else occurrences.put(chain,previous);throw failure;}
        Transaction tx=new Transaction(this,request,input,successor,actual);input.state=State.IN_FLIGHT;return tx;
    }
    /** The existing guarded boundary owns the physical action; this receipt binds its actual start to the linear chain. */
    synchronized void observeDedicatedStart(Transaction tx,ContentRef actualStart){
        active(tx);if(tx.broker!=null||tx.lease!=null||tx.latest!=null||tx.started||tx.dedicatedStart!=null)throw denied("Duplicate or incompatible dedicated boundary start");
        proof(actualStart);ContentRef observed=proof(authority.confirmDedicatedStart(tx.request,tx.before,actualStart));tx.dedicatedStart=observed;tx.started=true;
    }
    private void requireRequest(Request r,Token input){
        if(!r.step().actor.equals(r.scope().actor())||!input.scope.equals(r.scope()))throw denied("Effect token actor/lifetime differs from original operation");
        Map<String,Object> row=R8ServiceRegistry.row(r.serviceId());if("DISPATCHER".equals(row.get("entry_kind")))throw invalid("Dispatcher must select exact service");
        proof(r.serviceBinding());proof(r.inputValues());proof(r.authorityEvidence());Map<String,Object> binding=store.readJson(r.serviceBinding());
        R8Schema.ofAsset(SCHEMA).validate("ServiceBinding",binding);
        if(!r.serviceId().equals(binding.get("service_id"))||!graph.target().id.equals(binding.get("target"))
                ||!input.type.field("effect_domain").equals(binding.get("effect_domain"))
                ||!grant.authorizationDigest().equals(Json.object(binding.get("authorization")).get("sha256"))
                ||!r.serviceBinding().artifactId().equals(r.serviceBindingProfile().get("id"))||!r.serviceBinding().sha256().equals(r.serviceBindingProfile().get("sha256")))
            throw denied("Actual service binding/profile/authorization or token domain differs");
        Set<R8CapabilityRuntime.Use> distinct=new HashSet<>();
        for(var use:r.capabilities()){
            if(!distinct.add(use)||!capabilities.pending(use)||use.step()!=r.step()||!use.request().serviceId().equals(r.serviceId())
                    ||!use.request().effectId().equals(r.effectId())||!use.request().operationId().equals(r.operationId()))throw denied("Actual capability use is foreign or duplicate");
        }
        grant.requireEffectIds(r.operationId(),Set.of(r.effectId()));
    }
    private Token publish(ProtectedIssue issue,Scope scope,long sequence,String predecessor,ContentRef observed){
        long id=issue.id();ProtectedIdentity identity=new ProtectedIdentity(store.identity().runId(),BigInteger.valueOf(id),"token-"+id,
                BigInteger.valueOf(scope.actor().generation()),null,null,Long.toString(scope.actor().actorId()),null,null,observed);
        Token next=new Token(issue.type(),scope,sequence,predecessor,identity);pending.put(id,identity);
        try{next.value=memory.publishProtectedIdentity(issue,identity,this,observed);tokens.put(id,next);chains.put(chain(scope,issue.type()),next);return next;}
        finally{pending.remove(id);}
    }
    BrokerLease reserve(Transaction tx,BrokerSession session,ContentRef actionPlan,long deadline){synchronized(tx){
        active(tx);if(tx.broker!=null||tx.lease!=null)throw invalid("Effect transaction already reserved");
        proof(actionPlan);Map<String,Object> actual=store.readJson(actionPlan);R8Schema.ofAsset(PROTOCOL).validate("ActionPlan",actual);
        if(!tx.request.operationId().equals(actual.get("operation_id"))||!Long.toString(tx.request.scope().actor().actorId()).equals(actual.get("actor_id"))
                ||!store.identity().runId().equals(Json.object(actual.get("identity")).get("run_id")))throw denied("Actual guard action differs from original semantic occurrence");
        tx.broker=Objects.requireNonNull(session);
        BrokerLease lease=session.reserve(tx.request,actionPlan,deadline);
        if(!actionPlan.equals(lease.actionPlan()))throw denied("Actual broker reserved a different action plan");
        proof(lease.lease());proof(lease.reservation());proof(lease.receipt());tx.lease=lease;return lease;
    }}
    BrokerEvent start(Transaction tx,long deadline){synchronized(tx){
        active(tx);if(tx.lease==null||tx.latest!=null)throw invalid("Actual reserved one-use effect lease required");
        BrokerEvent event=verified(tx,tx.broker.start(tx.request,tx.lease,deadline));
        if(!Set.of(R8GuardChannel.Effect.START_INTENT,R8GuardChannel.Effect.START_OBSERVED,R8GuardChannel.Effect.PROVED_UNSTARTED,R8GuardChannel.Effect.UNKNOWN).contains(event.effect()))
            throw denied("Actual effect start receipt has invalid state");
        tx.started=event.effect()==R8GuardChannel.Effect.START_OBSERVED;return event;
    }}
    BrokerEvent report(Transaction tx,ContentRef actualEvent,R8GuardChannel.Effect expected,long deadline){synchronized(tx){
        active(tx);if(tx.latest==null||terminal(tx.latest.effect()))throw invalid("Actual nonterminal broker start required");
        proof(actualEvent);BrokerEvent event=verified(tx,tx.broker.report(tx.request,tx.lease,actualEvent,expected,deadline));
        if(event.effect()!=expected)throw denied("Actual effect report state differs");
        if(event.effect()==R8GuardChannel.Effect.START_OBSERVED)tx.started=true;
        if((event.effect()==R8GuardChannel.Effect.COMPLETED||event.effect()==R8GuardChannel.Effect.PARTIAL)&&!tx.started)
            throw denied("Known external completion lacks actual start observation");
        return event;
    }}
    Outcome finish(Transaction tx,Terminal actual,ContentRef settlementProof,long deadline){synchronized(tx){
        active(tx);proof(settlementProof);
        if(tx.latest==null||!terminal(tx.latest.effect()))throw invalid("Actual terminal broker observation required");
        requireTerminal(tx,actual,tx.latest.effect());BrokerEvent settled=verified(tx,tx.broker.settle(tx.request,tx.lease,settlementProof,deadline));
        if(settled.effect()==R8GuardChannel.Effect.UNKNOWN)return closeUnknown(tx,actual.observation(),settled.observation());
        requireTerminal(tx,actual,settled.effect());
        Terminal retained=new Terminal(actual.start(),actual.kind(),actual.actualResult(),actual.nativeDiagnostic(),actual.actualEffects(),settled.observation(),actual.observation(),actual.capabilities());
        return finalizeActual(tx,retained,settled.observation(),tx.lease.reservation());
    }}
    /** Dedicated boundary already owns the physical lease, or trusted virtual/recorded service uses no actual external dispatch. */
    synchronized Outcome finishObserved(Transaction tx,Terminal actual,ContentRef actualSettlement){
        active(tx);if(tx.broker!=null||tx.lease!=null)throw invalid("Cannot settle the same external ledger through a second route");
        proof(actualSettlement);
        if(actual.start()==Start.STARTED&&(!tx.started||tx.dedicatedStart==null)||actual.start()==Start.NOT_STARTED&&tx.started)throw denied("Dedicated terminal contradicts its actual start proof");
        return finalizeActual(tx,actual,actualSettlement,actual.actualResource());
    }
    synchronized Outcome abortBeforeStart(Transaction tx,Throwable failure){
        active(tx);if(tx.started||tx.latest!=null&&tx.latest.effect()!=R8GuardChannel.Effect.PROVED_UNSTARTED)throw invalid("Known prestart abort lacks no-effect proof");
        ContentRef actual=proof(authority.proveUnstarted(tx.request,failure));
        Terminal result=new Terminal(Start.NOT_STARTED,Kind.NOT_STARTED,ContentRef.notCreated("No admitted service result"),
                none("No native dispatch"),actual,actual,actual,tx.request.capabilities().stream()
                .map(u->new CapabilitySettlement(u,R8CapabilityRuntime.Disposition.PROVED_UNSTARTED,null,actual)).toList());
        if(tx.lease!=null)throw blocked("Actual guard lease must be settled through its own known-unused receipt");
        return finalizeActual(tx,result,actual,actual);
    }
    synchronized Outcome unknown(Transaction tx,Throwable failure){
        active(tx);ContentRef latest=tx.latest==null?(tx.dedicatedStart==null?tx.authorization:tx.dedicatedStart):tx.latest.observation();
        ContentRef observed=proof(authority.observeUnknown(tx.request,failure,latest));
        return closeUnknown(tx,observed,latest);
    }
    private synchronized Outcome closeUnknown(Transaction tx,ContentRef observation,ContentRef resource){
        Terminal unknown=new Terminal(tx.started?Start.STARTED:tx.latest!=null&&tx.latest.effect()==R8GuardChannel.Effect.PROVED_UNSTARTED?Start.NOT_STARTED:Start.UNKNOWN,Kind.UNKNOWN,ContentRef.notCreated("Unresolved actual effect result"),
                unknownValue("Native terminal diagnostic unavailable"),observation,resource,observation,
                tx.request.capabilities().stream().filter(capabilities::pending).map(u->new CapabilitySettlement(u,R8CapabilityRuntime.Disposition.UNKNOWN,null,observation)).toList());
        freeze(tx,observation);
        ContentRef event=retainObservation(tx,unknown,Continuation.CLOSED,null,tx.lease==null?resource:tx.lease.reservation());
        return new Outcome(unknown.start(),Kind.UNKNOWN,Continuation.CLOSED,null,event,resource,observation);
    }
    private void freeze(Transaction tx,ContentRef observation){
        tx.input.state=State.UNKNOWN;tx.finished=true;
        for(var use:tx.request.capabilities())if(capabilities.pending(use))capabilities.unknownUse(use,observation);
        for(ChildIssue child:tx.children)if(!child.settled){memory.unknownProtectedIssue(child.issue,observation.artifactId());child.settled=true;}
        memory.unknownProtectedIssue(tx.successor,observation.artifactId());
    }
    private synchronized Outcome finalizeActual(Transaction tx,Terminal actual,ContentRef settlement,ContentRef reservation){
        checkTerminal(actual);proof(settlement);proof(reservation);
        if(actual.kind()==Kind.UNKNOWN)return closeUnknown(tx,actual.observation(),actual.actualResource());
        if(tx.children.stream().anyMatch(child->!child.settled))throw blocked("Child effect chain issuance or unused reservation unresolved");
        Decision decision=Objects.requireNonNull(authority.decide(tx.request,tx.before,actual,settlement));proof(decision.proof());
        Continuation continuation=decision.continuation();
        if(actual.start()==Start.NOT_STARTED&&continuation==Continuation.SUCCESSOR||actual.start()==Start.STARTED&&continuation==Continuation.ORIGINAL)
            throw denied("Effect continuation contradicts independently observed dispatch state");
        Set<R8CapabilityRuntime.Use> expected=new HashSet<>(tx.request.capabilities()),seen=new HashSet<>();
        for(CapabilitySettlement cap:actual.capabilities()){
            if(!expected.contains(cap.use())||!seen.add(cap.use())||!capabilities.pending(cap.use()))throw invalid("Actual capability settlement population differs");
            proof(cap.observation());
            if(actual.start()==Start.NOT_STARTED&&cap.disposition()!=R8CapabilityRuntime.Disposition.PROVED_UNSTARTED)throw denied("Unstarted operation cannot claim capability mutation");
        }
        if(!seen.equals(expected))throw invalid("Missing actual capability settlement");
        Protected result=null;Token next=null;boolean successorSettled=false;
        try{
            for(CapabilitySettlement cap:actual.capabilities())capabilities.settle(cap.use(),cap.disposition(),cap.actualNativeState(),cap.observation());
            if(continuation==Continuation.SUCCESSOR){
                long nextSequence=Math.addExact(tx.input.sequence,1);
                next=publish(tx.successor,tx.input.scope,nextSequence,eventId(tx),decision.proof());successorSettled=true;result=next.value;
                tx.input.state=State.RETIRED;memory.retireDelegatedIdentity(tx.input.value,this,decision.proof());
            }else{
                memory.cancelProtectedIssue(tx.successor,decision.proof());successorSettled=true;
                if(continuation==Continuation.ORIGINAL){tx.input.state=State.LIVE;result=tx.input.value;}
                else{tx.input.state=State.CLOSED;memory.retireDelegatedIdentity(tx.input.value,this,decision.proof());}
            }
            ContentRef event=retainObservation(tx,actual,continuation,result,reservation);tx.finished=true;
            return new Outcome(actual.start(),actual.kind(),continuation,result,event,actual.actualResource(),actual.actualEffects());
        }catch(RuntimeException|OutOfMemoryError failure){
            tx.input.state=State.UNKNOWN;if(next!=null)next.state=State.UNKNOWN;tx.finished=true;
            if(!successorSettled)memory.unknownProtectedIssue(tx.successor,decision.proof().artifactId());
            for(var use:tx.request.capabilities())if(capabilities.pending(use))capabilities.unknownUse(use,actual.observation());
            throw failure;
        }
    }
    private void checkTerminal(Terminal actual){
        Objects.requireNonNull(actual);proof(actual.observation());proof(actual.actualEffects());proof(actual.actualResource());
        if(actual.actualResult().present())proof(actual.actualResult());
        if(actual.kind()!=Kind.UNKNOWN&&actual.start()==Start.UNKNOWN
                ||actual.kind()==Kind.NOT_STARTED&&actual.start()!=Start.NOT_STARTED||actual.kind()==Kind.PARTIAL&&actual.start()!=Start.STARTED)
            throw denied("Actual service terminal start/outcome combination differs");
    }
    private void requireTerminal(Transaction tx,Terminal actual,R8GuardChannel.Effect observed){
        checkTerminal(actual);
        boolean matches=switch(observed){
            case COMPLETED->tx.started&&actual.start()==Start.STARTED&&(actual.kind()==Kind.COMPLETED||actual.kind()==Kind.KNOWN_ERROR);
            case PARTIAL->tx.started&&actual.start()==Start.STARTED&&actual.kind()==Kind.PARTIAL;
            case PROVED_UNSTARTED->!tx.started&&actual.start()==Start.NOT_STARTED&&(actual.kind()==Kind.NOT_STARTED||actual.kind()==Kind.COMPLETED);
            case UNKNOWN->actual.kind()==Kind.UNKNOWN;
            default->false;
        };
        if(!matches)throw denied("Actual terminal broker state and typed result disagree");
    }
    private static boolean terminal(R8GuardChannel.Effect effect){return Set.of(R8GuardChannel.Effect.COMPLETED,R8GuardChannel.Effect.PARTIAL,R8GuardChannel.Effect.PROVED_UNSTARTED,R8GuardChannel.Effect.UNKNOWN).contains(effect);}
    private BrokerEvent verified(Transaction tx,BrokerEvent event){
        if(!tx.lease.leaseId().equals(event.lease().leaseId())||!tx.lease.actionPlan().equals(event.lease().actionPlan())
                ||!tx.lease.reservation().equals(event.lease().reservation()))throw denied("Actual broker event foreign to active reservation");
        proof(event.observation());proof(event.receipt());proof(event.lease().lease());tx.lease=event.lease();tx.latest=event;return event;
    }
    private static String eventId(Transaction tx){return "service-observation-"+tx.request.step().admissionOrdinal;}
    private ContentRef retainObservation(Transaction tx,Terminal actual,Continuation continuation,Protected out,ContentRef reservation){
        Request r=tx.request;Map<String,Object> payload=Json.obj("kind","ServiceObservation","run",store.identity().wire(),
                "actor_id",Long.toString(r.scope().actor().actorId()),"actor_generation",Long.toString(r.scope().actor().generation()),
                "site",R8ServiceDomain.bindingIdentity(r.step().site.module(),r.step().site.function(),r.step().site.node(),r.serviceId()),"effect_id",r.effectId(),"service_binding",r.serviceBindingProfile(),"input_token",tx.before.wire(store.identity()),
                "input_values",r.inputValues().wire(),"authority_evidence",tx.authorization.wire(),"reservation_evidence",reservation.wire(),
                "start",actual.start().name(),"outcome",actual.kind().name(),"actual_result",actual.actualResult().wire(),"native_diagnostic",actual.nativeDiagnostic(),
                "actual_effects",actual.actualEffects().wire(),"actual_resource",actual.actualResource().wire(),"continuation",continuation.name(),
                "token_out",out==null?none("Effect continuation closed"):known(token(out,true).snapshot().wire(store.identity())),
                "predecessor_event",tx.before.predecessorEvent()==null?none("Authorized chain entry"):known(tx.before.predecessorEvent()),"observation_evidence",actual.observation().wire());
        return store.putJson(eventId(tx),SCHEMA,"ServiceObservation",payload);
    }
    /** Reserve child token metadata on the original parent Step before any physical child admission. */
    synchronized ChildIssue reserveChild(Transaction tx,Scope child,Type tokenType,ContentRef actualHandoffPlan){
        active(tx);if(tx.latest!=null||tx.started)throw invalid("Child token must be reserved before actor dispatch");
        requireTokenType(tokenType);proof(actualHandoffPlan);
        if(child.actor().equals(tx.request.scope().actor())||chains.containsKey(chain(child,tokenType)))throw denied("Child chain identity must be distinct and unissued");
        ContentRef actual=proof(authority.authorizeChild(tx.request,child,tokenType,actualHandoffPlan));
        if(tx.children.stream().anyMatch(c->chain(c.child,c.issue.type()).equals(chain(child,tokenType))))throw denied("Child chain already reserved by this occurrence");
        ChildIssue issue=new ChildIssue(this,tx,child,memory.reserveHandoffProtectedIdentity(tx.request.step(),child,tokenType,actual),actual);tx.children.add(issue);return issue;
    }
    synchronized Protected publishChild(ChildIssue child,ContentRef actualBirth){
        requireChild(child);proof(actualBirth);if(!child.parent.started)throw denied("Actual admitted actor start required before child token issuance");
        ContentRef observed=proof(authority.confirmChild(child.parent.request,child.child,child.issue.type(),child.admission,actualBirth));
        if(chains.containsKey(chain(child.child,child.issue.type())))throw denied("Child chain identity already issued");
        try{Protected value=publish(child.issue,child.child,0,observed.artifactId(),observed).value;child.settled=true;return value;}
        catch(RuntimeException|OutOfMemoryError failure){child.settled=true;throw failure;}
    }
    synchronized void cancelChild(ChildIssue child,ContentRef actualUnstarted){
        requireChild(child);proof(actualUnstarted);
        ContentRef actual=proof(authority.proveChildUnused(child.parent.request,child.child,child.issue.type(),child.admission,actualUnstarted));
        memory.cancelProtectedIssue(child.issue,actual);child.settled=true;
    }
    synchronized void unknownChild(ChildIssue child,ContentRef actualUnknown){requireChild(child);proof(actualUnknown);memory.unknownProtectedIssue(child.issue,actualUnknown.artifactId());child.settled=true;}
    private void requireChild(ChildIssue c){if(c==null||c.owner!=this||c.settled)throw invalid("Missing pending child chain issuance");}
    synchronized void closeScope(Protected token,ContentRef actualClosure){
        Token t=token(token,true);proof(actualClosure);ContentRef observed=proof(authority.confirmScopeEnd(t.snapshot(),actualClosure));t.state=State.CLOSED;
        try{memory.retireDelegatedIdentity(t.value,this,observed);}catch(RuntimeException failure){t.state=State.UNKNOWN;throw failure;}
    }
    @Override public synchronized void verifyCurrent(Type type,ProtectedIdentity identity){
        if(identity==null||!identity.runId().equals(store.identity().runId()))throw denied("Foreign protected token");
        long id=identity.descriptorId().longValueExact();if(identity.equals(pending.get(id)))return;
        Token t=tokens.get(id);if(t==null||t.type!=type||!t.identity.equals(identity)||t.state!=State.LIVE||chains.get(chain(t.scope,type))!=t)
            throw denied("Effect token is stale, spent or closed");
    }
    private Token token(Protected actual,boolean live){
        if(actual==null)throw denied("Exact effect token required");long id=actual.identity().descriptorId().longValueExact();
        Token t=tokens.get(id);if(t==null||t.value!=actual||t.type!=actual.type())throw denied("Foreign protected token");
        if(live)verifyCurrent(t.type,t.identity);return t;
    }
    private void requireTokenType(Type type){if(type==null||graph.type(type.id())!=type||type.kind()!=TypeKind.EFFECT_TOKEN)throw invalid("Exact admitted effect token TypeId required");}
    private static String chain(Scope scope,Type type){return scope.actor().actorId()+"/"+scope.actor().generation()+"/"+type.field("effect_domain");}
    private synchronized void active(Transaction tx){if(tx==null||tx.owner!=this||tx.finished||tx.input.state!=State.IN_FLIGHT)throw invalid("Missing or settled actual effect transaction");}
    private ContentRef proof(ContentRef ref){if(ref==null||!ref.present())throw blocked("Actual effect evidence unavailable");store.verifyPresent(ref);return ref;}
    private static Map<String,Object> known(Object value){return Json.obj("kind","KNOWN","value",value);}
    private static Map<String,Object> none(String reason){return Json.obj("kind","NONE","reason",reason);}
    private static Map<String,Object> unknownValue(String reason){return Json.obj("kind","UNKNOWN","reason",reason);}
    private static void text(String s){if(s==null||s.isBlank())throw invalid("Missing actual effect identity");}
    private static AicException invalid(String s){return new AicException("E_SCHEMA",s);}
    private static AicException denied(String s){return new AicException("E_PERMISSION",s);}
    private static AicException blocked(String s){return new AicException("E_ENFORCEMENT_UNAVAILABLE",s);}
}
