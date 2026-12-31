package aic;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import static aic.R8EffectBroker.*;
import static aic.R8ModelTransport.*;
import aic.R8EvidenceStore.ContentRef;

/** Real counted-model action broker. The protected compiler actor owns HTTP and credential access. */
final class R8ModelBrokerProvider implements R8EffectBroker.Provider {
    record NetworkAllowance(String dispatchId,long out,long in,int bodyCap,ContentRef endpointRef) {
        NetworkAllowance {
            if(dispatchId==null||dispatchId.isBlank()||out<0||in<0||bodyCap<=0||bodyCap>in||endpointRef==null||!endpointRef.present()) throw invalid("Invalid approved dispatch allowance");
        }
    }
    record LogicalSpec(String invocationId,RequestBytes request,Price price,String guardIdentity,
                       NetworkAllowance count,NetworkAllowance generation,List<RootNeed> roots) {
        LogicalSpec {
            if(invocationId==null||invocationId.isBlank()||guardIdentity==null||guardIdentity.isBlank())throw invalid("Missing actual logical binding");
            Objects.requireNonNull(request);Objects.requireNonNull(price);Objects.requireNonNull(count);Objects.requireNonNull(generation);roots=List.copyOf(roots);if(count.dispatchId().equals(generation.dispatchId()))throw invalid("Distinct actual physical dispatch IDs required");
        }
    }
    record DispatchSpec(String parentLeaseId,Purpose purpose,String dispatchId,NetworkSession network,List<RootNeed> roots) {
        DispatchSpec {
            Objects.requireNonNull(parentLeaseId);Objects.requireNonNull(purpose);Objects.requireNonNull(dispatchId);Objects.requireNonNull(network);roots=List.copyOf(roots);
        }
    }
    /**
     * Approved product-side metadata resolver and actual measured process bridge. It must independently
     * verify retained action-plan refs, grants, provider qualification and private actor admission.
     * A metadata assertion, caller boolean or HTTP body length cannot supply network proof.
     */
    interface Authority {
        LogicalSpec resolveLogical(Plan plan,R8Policy.Grant grant,long deadline);
        DispatchSpec resolveDispatch(Plan plan,R8Policy.Grant grant,long deadline);
        void checkPreflight(Plan plan,LogicalSpec spec,long deadline);
        StartedDispatch startMeasured(Lease lease,LogicalSpec logical,DispatchSpec dispatch,long deadline);
        ContentRef retainRaw(String dispatchId,byte[] bytes);
        ContentRef retainAdapterContent(String dispatchId,byte[] bytes);
        R8GuardChannel.Ref retainActualObservation(Observation observation,Map<String,Object> terminalEvidence);
        void verifyActualObservation(R8GuardChannel.Ref ref,Observation observation);
        /** Returns an independently correlated actual charge, or null if settlement remains unavailable. */
        BigDecimal settledCharge(Lease lease,R8GuardChannel.Ref settlementRef,DispatchResult transport,Price price);
        void verifySettlementRef(Lease lease,R8GuardChannel.Ref settlementRef);
        void closeAdmissions(String reason);
    }
    interface StartedDispatch {
        Instant actualStart();
        DispatchResult finish();
        void stop();
    }
    static final class ProvedUnstarted extends RuntimeException {
        private ProvedUnstarted(){super("Actual worker proved no HTTP handoff");}
    }
    /** Actual same-process measured actor entry. A separate supervisor must call this through its guarded bridge. */
    static StartedDispatch startInMeasuredActor(LogicalSpec logical,DispatchSpec dispatch,SecretAccess secrets,long deadline){
        Credential credential;
        try {credential=Credential.acquire(secrets);}catch(RuntimeException unstarted){throw new ProvedUnstarted();}
        try {
            InFlight active=R8ModelTransport.start(logical.request(),dispatch.purpose(),dispatch.network(),credential,deadline);
            return new StartedDispatch(){
                public Instant actualStart(){return active.actualStart();}
                public DispatchResult finish(){return active.finish();}
                public void stop(){active.stop();}
            };
        }catch(RuntimeException failure){credential.close();throw new ProvedUnstarted();}
    }
    record Terminal(Purpose purpose,String dispatchId,DispatchResult transport,CountResult count,GenerationResult generation,
                    ContentRef raw,ContentRef adapter,R8GuardChannel.Ref observationRef,R8GuardChannel.Effect effect) {}
    record Attempt(String invocationId,LogicalSpec spec,Terminal count,Terminal generation,boolean generationReleasedUnsent) {}

    private static final class Logical {
        final Plan plan;final LogicalSpec spec;final R8Policy.Action permission;final Map<String,Long> bounds;
        Lease lease;CounterSlice countSlice,generationSlice;Physical count,generation;boolean generationReleased;
        Observation start,terminal;R8GuardChannel.Ref terminalRef;BigDecimal knownCharge;
        Logical(Plan plan,LogicalSpec spec,R8Policy.Action permission,Map<String,Long> bounds){
            this.plan=plan;this.spec=spec;this.permission=permission;this.bounds=bounds;
        }
    }
    private static final class Physical {
        final Plan plan;final Logical parent;final DispatchSpec spec;final CounterSlice slice;
        Lease lease;volatile StartedDispatch active;Observation start,terminal;volatile Terminal record;BigDecimal knownCharge;BigDecimal unsettledBound;
        boolean starting,finishing;volatile boolean lateStopUnestablished;
        Physical(Plan plan,Logical parent,DispatchSpec spec,CounterSlice slice){this.plan=plan;this.parent=parent;this.spec=spec;this.slice=slice;}
    }
    private final Authority authority;
    private final R8EffectBroker.Provider other;
    private final Map<R8GuardChannel.Ref,Logical> logicalPlans=new LinkedHashMap<>();
    private final Map<String,Logical> logicalLeases=new LinkedHashMap<>();
    private final Map<R8GuardChannel.Ref,Physical> physicalPlans=new LinkedHashMap<>();
    private final Map<String,Physical> physicalLeases=new ConcurrentHashMap<>();
    private R8EffectBroker broker;
    private volatile boolean closed;

    R8ModelBrokerProvider(Authority authority,R8EffectBroker.Provider other){this.authority=Objects.requireNonNull(authority);this.other=other;}
    @Override public synchronized void attachBroker(R8EffectBroker actual){if(broker!=null)throw invalid("Logical model broker already attached");broker=Objects.requireNonNull(actual);if(other!=null)other.attachBroker(actual);}
    private static AicException invalid(String reason){return new AicException("E_MODEL_CONFIG",reason);}
    private static void same(Object a,Object b,String label){if(!Objects.equals(a,b))throw invalid("Actual "+label+" differs");}
    private void requireOpen(){if(closed||broker==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual measured model broker unavailable");}
    private static boolean logical(Operation op){return Set.of(Operation.MODEL_INTAKE,Operation.MODEL_GENERATE,Operation.MODEL_EDIT,Operation.MODEL_REPAIR).contains(op);}
    private static R8Policy.Action permission(Operation op){return R8Policy.Action.valueOf(op.name());}
    private R8EffectBroker.Provider delegate(){if(other==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Approved non-model effect provider unavailable");return other;}
    private static long add(long a,long b){try{return Math.addExact(a,b);}catch(ArithmeticException overflow){throw new AicException("E_LIMIT","Model reservation arithmetic overflow");}}
    private static EndpointNeed endpoint(Logical l,Purpose purpose){return new EndpointNeed(PROVIDER,R8ModelTransport.endpoint(purpose),l.spec.request().qualification().modelProfile());}
    private static NetworkAllowance allowance(Logical l,Purpose purpose){return purpose==Purpose.COUNT_INPUT_TOKENS?l.spec.count():l.spec.generation();}
    private static Map<String,Long> physicalBounds(Logical l,Purpose p){
        NetworkAllowance a=allowance(l,p);Map<String,Long> m=new LinkedHashMap<>();
        m.put("model_physical_requests",1L);m.put("network_request_count",1L);m.put("network_out_bytes",a.out());m.put("network_in_bytes",a.in());
        if(p==Purpose.INVOKE_MODEL){m.put("model_input_tokens",l.spec.request().inputAllowance());m.put("model_output_tokens",l.spec.request().outputAllowance());}
        return Map.copyOf(m);
    }
    private static BigDecimal physicalCost(Logical l,Purpose p){return l.spec.price().limit(p,l.spec.request().inputAllowance(),l.spec.request().outputAllowance());}

    @Override public synchronized ReservationPlan prepare(Plan plan,R8Policy.Grant grant,long deadline){
        if(!logical(plan.operation())&&plan.operation()!=Operation.MODEL_DISPATCH)return delegate().prepare(plan,grant,deadline);
        requireOpen();
        if(logical(plan.operation())){
            LogicalSpec s=authority.resolveLogical(plan,grant,deadline);authority.checkPreflight(plan,s,deadline);
            same(plan.identity(),Json.object(s.request().identity().get("identity")),"logical run");same(plan.attemptId(),s.request().identity().get("attempt_id"),"logical attempt");
            same(plan.operationId(),s.request().identity().get("operation_id"),"logical operation");
            R8Policy.Action phase=permission(plan.operation());grant.require(phase);s.price().current(Instant.now());
            for(Purpose p:Purpose.values())grant.requireEndpoint(phase,PROVIDER,R8ModelTransport.endpoint(p),s.request().qualification().modelProfile());
            if(s.count().out()<s.request().bodyBytes(Purpose.COUNT_INPUT_TOKENS)||s.generation().out()<s.request().bodyBytes(Purpose.INVOKE_MODEL))
                throw new AicException("E_LIMIT","Exact bodies exceed both-dispatch reservation");
            Map<String,Long> bounds=Map.of("model_logical_attempts",1L,"model_physical_requests",2L,"network_request_count",2L,
                    "network_out_bytes",add(s.count().out(),s.generation().out()),"network_in_bytes",add(s.count().in(),s.generation().in()),
                    "model_input_tokens",s.request().inputAllowance(),"model_output_tokens",s.request().outputAllowance());
            Logical l=new Logical(plan,s,phase,bounds);
            if(logicalPlans.putIfAbsent(plan.ref(),l)!=null)throw invalid("Repeated logical attempt plan");
            BigDecimal maximum=physicalCost(l,Purpose.COUNT_INPUT_TOKENS).add(physicalCost(l,Purpose.INVOKE_MODEL));
            return new ReservationPlan(s.guardIdentity(),phase,endpoint(l,Purpose.INVOKE_MODEL),s.roots(),bounds,maximum,List.of(),Map.of(),null,null);
        }
        DispatchSpec d=authority.resolveDispatch(plan,grant,deadline);Logical l=logicalLeases.get(d.parentLeaseId());
        if(l==null||l.terminal!=null)throw invalid("No active admitted logical model lease");
        same(l.plan.identity(),plan.identity(),"physical run");same(l.plan.attemptId(),plan.attemptId(),"physical attempt");same(l.plan.actorId(),plan.actorId(),"physical actor");
        grant.requireEndpoint(l.permission,PROVIDER,R8ModelTransport.endpoint(d.purpose()),l.spec.request().qualification().modelProfile());l.spec.price().current(Instant.now());
        NetworkScope actor=d.network().scope();NetworkAllowance a=allowance(l,d.purpose());
        same(Json.text(plan.identity().get("run_id")),actor.runId(),"physical network run");same(plan.attemptId(),actor.attemptId(),"network attempt");
        same(plan.operationId(),actor.operationId(),"network operation");same(plan.actorId(),actor.actorId(),"network actor");
        same(l.spec.guardIdentity(),actor.guardIdentity(),"network guard");same(d.dispatchId(),actor.dispatchId(),"physical dispatch ID");
        same(a.dispatchId(),d.dispatchId(),"preassigned physical dispatch ID");same(d.purpose(),actor.purpose(),"physical dispatch purpose");same(a.out(),actor.networkOutBound(),"outbound reservation");
        same(a.in(),actor.networkInBound(),"inbound reservation");same(a.bodyCap(),actor.responseBodyCap(),"response body cap");
        if(d.purpose()==Purpose.COUNT_INPUT_TOKENS){
            if(l.count!=null||l.countSlice!=null)throw invalid("Count dispatch already attempted");
            l.countSlice=broker.modelDispatchSlice(l.lease,endpoint(l,Purpose.COUNT_INPUT_TOKENS),physicalBounds(l,Purpose.COUNT_INPUT_TOKENS),physicalCost(l,Purpose.COUNT_INPUT_TOKENS));
            l.generationSlice=broker.modelDispatchSlice(l.lease,endpoint(l,Purpose.INVOKE_MODEL),physicalBounds(l,Purpose.INVOKE_MODEL),physicalCost(l,Purpose.INVOKE_MODEL));
        }else if(l.generation!=null||l.generationReleased||l.count==null||l.count.record==null
                ||l.count.record.count()==null||l.count.record.count().state()!=CountState.OBSERVED_VALID
                ||broker.actualObservation(l.count.terminal.observationId())==null)throw invalid("Generation lacks prior accepted valid actual count");
        CounterSlice slice=d.purpose()==Purpose.COUNT_INPUT_TOKENS?l.countSlice:l.generationSlice;
        Physical p=new Physical(plan,l,d,slice);
        if(physicalPlans.putIfAbsent(plan.ref(),p)!=null)throw invalid("Repeated physical dispatch plan");
        if(d.purpose()==Purpose.COUNT_INPUT_TOKENS)l.count=p;else l.generation=p;
        return new ReservationPlan(l.spec.guardIdentity(),l.permission,endpoint(l,d.purpose()),d.roots(),slice.bounds(),slice.costBound(),List.of(),Map.of(),slice,null);
    }

    @Override public Observation start(Lease lease,ReservationPlan reservation,long deadline){
        if(!logical(lease.plan.operation())&&lease.plan.operation()!=Operation.MODEL_DISPATCH)return delegate().start(lease,reservation,deadline);
        Physical p;
        synchronized(this){
            requireOpen();
            if(logical(lease.plan.operation())){
                Logical l=Objects.requireNonNull(logicalPlans.get(lease.plan.ref()));if(l.lease!=null)throw invalid("Duplicate logical activation");
                l.lease=lease;logicalLeases.put(lease.id,l);
                // Actual semantic attempt admission consumes the single logical slot; no HTTP start is inferred.
                l.start=observation(lease,0,R8GuardChannel.Effect.START_OBSERVED,Map.of("model_logical_attempts",1L));return l.start;
            }
            p=Objects.requireNonNull(physicalPlans.get(lease.plan.ref()));if(p.lease!=null||p.starting)throw invalid("Duplicate physical activation");
            p.lease=lease;p.starting=true;physicalLeases.put(lease.id,p);
        }
        // startMeasured may throw after loss of proof. The outer broker then retains UNKNOWN; it cannot assume no send.
        StartedDispatch actual;
        try{actual=authority.startMeasured(lease,p.parent.spec,p.spec,deadline);}
        catch(ProvedUnstarted proof){
            synchronized(this){
                if(p.spec.purpose()==Purpose.COUNT_INPUT_TOKENS)releaseGeneration(p.parent);
                p.starting=false;
                p.terminal=observation(lease,0,R8GuardChannel.Effect.PROVED_UNSTARTED,Map.of());
                DispatchResult notStarted=new DispatchResult(p.spec.purpose(),p.spec.dispatchId(),TransportState.NOT_STARTED,null,null,null,null,0,0,null,false,false,false,null,"Actual worker proved no HTTP handoff");
                CountResult c=p.spec.purpose()==Purpose.COUNT_INPUT_TOKENS?new CountResult(CountState.NOT_RUN,null,null,"Actual count dispatch did not start"):null;
                ContentRef missing=ContentRef.notCreated("Actual physical dispatch proved unstarted");
                R8GuardChannel.Ref receipt=authority.retainActualObservation(p.terminal,terminalEvidence(notStarted,missing,missing,false));
                p.record=new Terminal(p.spec.purpose(),p.spec.dispatchId(),notStarted,c,null,missing,missing,receipt,R8GuardChannel.Effect.PROVED_UNSTARTED);
                return p.terminal;
            }
        }
        synchronized(this){
            if(actual==null||actual.actualStart()==null)throw invalid("Actual measured HTTP start receipt unavailable");
            p.active=actual;p.starting=false;
            p.start=observation(lease,0,R8GuardChannel.Effect.START_OBSERVED,Map.of("model_physical_requests",1L,"network_request_count",1L));
        }
        if(closed)try{actual.stop();}catch(RuntimeException unavailable){p.lateStopUnestablished=true;}
        return p.start;
    }
    private static Observation observation(Lease lease,long sequence,R8GuardChannel.Effect effect,Map<String,Long> counters){
        return new Observation(lease.id+"-model-observation-"+sequence,Json.text(lease.plan.identity().get("run_id")),lease.plan.operationId(),
                lease.plan.ref().artifactId(),lease.id,lease.plan.actorId(),lease.reservation.guardIdentity(),sequence,effect,counters,Map.of(),Map.of(),List.of(),null);
    }

    /** Completes actual physical transport once, retains raw bytes before envelope parsing, and returns a reportable receipt. */
    Terminal finishPhysical(String leaseId,R8SymbolJson.Checkpoint checkpoint){
        Physical p;
        synchronized(this){p=Objects.requireNonNull(physicalLeases.get(leaseId));if(p.active==null||p.finishing||p.record!=null)throw invalid("No outstanding actual physical transport");p.finishing=true;}
        DispatchResult result=p.active.finish();same(p.spec.dispatchId(),result.dispatchId(),"terminal dispatch");
        same(p.spec.purpose(),result.purpose(),"terminal dispatch purpose");same(p.active.actualStart(),result.startedAt(),"terminal dispatch start");
        ContentRef raw=result.safeRaw()==null?ContentRef.notCreated("No safe actual response bytes"):authority.retainRaw(result.dispatchId(),result.safeRaw());
        if(result.safeRaw()!=null&&(!raw.present()||raw.sizeBytes()!=result.safeRaw().length||!raw.sha256().equals(Archive.sha256(result.safeRaw()))))
            throw invalid("Actual response retention differs");
        CountResult count=null;GenerationResult generation=null;ContentRef adapter=ContentRef.notCreated("No supported complete assistant content");
        if(p.spec.purpose()==Purpose.COUNT_INPUT_TOKENS)count=inputCount(result,p.parent.spec.request().inputAllowance(),checkpoint);
        else {
            generation=R8ModelTransport.generation(result,p.parent.spec.request(),p.parent.count.record.count(),p.parent.spec.price(),checkpoint);
            if(generation.adapterContent()!=null){
                adapter=authority.retainAdapterContent(result.dispatchId(),generation.adapterContent());
                if(!adapter.present()||adapter.sizeBytes()!=generation.adapterContent().length||!adapter.sha256().equals(Archive.sha256(generation.adapterContent())))
                    throw invalid("Actual adapter content retention differs");
            }
        }
        synchronized(this){
            if(count!=null&&count.state()!=CountState.OBSERVED_VALID)releaseGeneration(p.parent);
            Map<String,Long> counters=new LinkedHashMap<>(p.start.actualCounters());
            NetworkObservation network=result.network();
            if(network!=null){
                if(network.physicalStarts()!=null){counters.put("model_physical_requests",Math.max(1,network.physicalStarts()));counters.put("network_request_count",Math.max(1,network.physicalStarts()));}
                if(network.networkOutBytes()!=null)counters.put("network_out_bytes",network.networkOutBytes());
                if(network.networkInBytes()!=null)counters.put("network_in_bytes",network.networkInBytes());
            }
            if(generation!=null){if(generation.inputTokens()!=null)counters.put("model_input_tokens",generation.inputTokens());if(generation.outputTokens()!=null)counters.put("model_output_tokens",generation.outputTokens());}
            boolean allCounters=counters.keySet().containsAll(p.slice.bounds().keySet());
            boolean knownTerminal=network!=null&&network.complete()&&network.quiescent()&&allCounters&&!p.lateStopUnestablished;
            R8GuardChannel.Effect effect=knownTerminal?(result.fullyObserved()?R8GuardChannel.Effect.COMPLETED:R8GuardChannel.Effect.PARTIAL):R8GuardChannel.Effect.UNKNOWN;
            p.terminal=observation(p.lease,1,effect,counters);
            Map<String,Object> evidence=terminalEvidence(result,raw,adapter,p.lateStopUnestablished);
            R8GuardChannel.Ref observationRef=authority.retainActualObservation(p.terminal,evidence);
            p.record=new Terminal(result.purpose(),result.dispatchId(),result,count,generation,raw,adapter,observationRef,effect);
            p.finishing=false;return p.record;
        }
    }
    private static Map<String,Object> terminalEvidence(DispatchResult result,ContentRef raw,ContentRef adapter,boolean lateStop){
        NetworkObservation network=result.network();Map<String,Object> details=network==null?null:Json.obj("run_id",network.runId(),"operation_id",network.operationId(),"actor_id",network.actorId(),"dispatch_id",network.dispatchId(),
                "physical_starts",network.physicalStarts()==null?null:Long.toString(network.physicalStarts()),"out_bytes",network.networkOutBytes()==null?null:Long.toString(network.networkOutBytes()),"in_bytes",network.networkInBytes()==null?null:Long.toString(network.networkInBytes()),
                "complete",network.complete(),"quiescent",network.quiescent(),"violation",network.violation(),"evidence_ref",network.evidence().wire());
        return Json.obj("raw_ref",raw.wire(),"adapter_content_ref",adapter.wire(),"dispatch_id",result.dispatchId(),"purpose",result.purpose().name(),"transport_state",result.state().name(),
                "actual_start",result.startedAt()==null?null:result.startedAt().toString(),"actual_completed",result.completedAt()==null?null:result.completedAt().toString(),"http_status",result.httpStatus(),"provider_request_id",result.providerRequestId(),
                "body_bytes_handed",Long.toString(result.bodyBytesHanded()),"body_bytes_received",Long.toString(result.bodyBytesReceived()),"full_body",result.fullBody(),"secret_detected",result.secretDetected(),"known_limit",result.knownLimit(),"network",details,"late_protective_stop_unestablished",lateStop,"diagnostic",result.diagnostic());
    }
    @Override public R8GuardChannel.Ref observeModel(Lease lease,long deadline){
        if(!logical(lease.plan.operation())&&lease.plan.operation()!=Operation.MODEL_DISPATCH)return delegate().observeModel(lease,deadline);
        if(deadline-System.nanoTime()<=0)throw new AicException("E_DEADLINE","Actual model observation deadline expired");
        if(logical(lease.plan.operation()))return finishLogical(lease.id);
        Physical p=Objects.requireNonNull(physicalLeases.get(lease.id));
        if(p.record!=null)return p.record.observationRef();return finishPhysical(lease.id,()->{if(deadline-System.nanoTime()<=0)throw new AicException("E_DEADLINE","Actual model terminal parsing deadline expired");}).observationRef();
    }
    private void releaseGeneration(Logical l){
        if(l.generation!=null)throw invalid("Generation already transferred before failed count");
        if(!l.generationReleased){broker.releaseProvenUnsentModelSlice(l.generationSlice);l.generationReleased=true;}
    }

    /** Logical completion must follow accepted physical terminal observations; actual charges remain independent. */
    synchronized R8GuardChannel.Ref finishLogical(String leaseId){
        Logical l=Objects.requireNonNull(logicalLeases.get(leaseId));if(l.terminal!=null||l.count==null||l.count.record==null)throw invalid("Logical attempt has no accepted count terminal");
        if(broker.actualObservation(l.count.terminal.observationId())==null)throw invalid("Count receipt not accepted into actual broker ledger");
        if(l.generation==null&&!l.generationReleased)releaseGeneration(l);
        if(l.generation!=null&&(l.generation.record==null||broker.actualObservation(l.generation.terminal.observationId())==null))throw invalid("Generation receipt not accepted into actual broker ledger");
        Map<String,Long> counters=new LinkedHashMap<>();l.bounds.keySet().forEach(k->counters.put(k,0L));counters.put("model_logical_attempts",1L);
        for(Physical p:new Physical[]{l.count,l.generation})if(p!=null)p.terminal.actualCounters().forEach((k,n)->counters.merge(k,n,R8ModelBrokerProvider::add));
        boolean unknown=l.count.record.effect()==R8GuardChannel.Effect.UNKNOWN||l.generation!=null&&l.generation.record.effect()==R8GuardChannel.Effect.UNKNOWN;
        R8GuardChannel.Effect state=unknown?R8GuardChannel.Effect.UNKNOWN:R8GuardChannel.Effect.COMPLETED;
        l.terminal=observation(l.lease,1,state,counters);l.terminalRef=authority.retainActualObservation(l.terminal,Json.obj("invocation_id",l.spec.invocationId(),"count_observation_ref",l.count.record.observationRef().wire(),
                "generation_observation_ref",l.generation==null?na("Generation proved untransferred"):known(l.generation.record.observationRef().wire()),"generation_released_unsent",l.generationReleased));
        return l.terminalRef;
    }

    synchronized Attempt attempt(String logicalLeaseId){
        Logical l=Objects.requireNonNull(logicalLeases.get(logicalLeaseId));
        return new Attempt(l.spec.invocationId(),l.spec,l.count==null?null:l.count.record,l.generation==null?null:l.generation.record,l.generationReleased);
    }

    @Override public synchronized Observation observe(Lease lease,R8GuardChannel.Ref eventRef,R8GuardChannel.Effect expected){
        if(!logical(lease.plan.operation())&&lease.plan.operation()!=Operation.MODEL_DISPATCH)return delegate().observe(lease,eventRef,expected);
        Observation observed;R8GuardChannel.Ref actual;
        if(logical(lease.plan.operation())){Logical l=Objects.requireNonNull(logicalLeases.get(lease.id));observed=l.terminal;actual=l.terminalRef;}
        else {Physical p=Objects.requireNonNull(physicalLeases.get(lease.id));observed=p.terminal;actual=p.record==null?null:p.record.observationRef();}
        if(observed==null||actual==null||!actual.equals(eventRef)||observed.effect()!=expected)throw invalid("Actual correlated terminal observation unavailable");
        authority.verifyActualObservation(eventRef,observed);return observed;
    }

    @Override public synchronized SettlementObservation finalizeSettlement(Lease lease,R8GuardChannel.Ref settlementRef){
        if(!logical(lease.plan.operation())&&lease.plan.operation()!=Operation.MODEL_DISPATCH)return delegate().finalizeSettlement(lease,settlementRef);
        authority.verifySettlementRef(lease,settlementRef);Observation terminal;BigDecimal actual;ModelBillBound bound=null;
        if(logical(lease.plan.operation())){
            Logical l=Objects.requireNonNull(logicalLeases.get(lease.id));terminal=l.terminal;
            actual=l.count!=null&&l.count.knownCharge!=null&&(l.generation==null||l.generation.knownCharge!=null)
                    ?l.count.knownCharge.add(l.generation==null?BigDecimal.ZERO:l.generation.knownCharge):null;l.knownCharge=actual;
            if(actual==null&&l.count!=null&&terminal!=null&&terminal.effect()!=R8GuardChannel.Effect.UNKNOWN){
                BigDecimal known=BigDecimal.ZERO,held=BigDecimal.ZERO;
                for(Physical p:new Physical[]{l.count,l.generation})if(p!=null){
                    if(p.knownCharge!=null)known=known.add(p.knownCharge);
                    else if(p.unsettledBound!=null)held=held.add(p.unsettledBound);
                    else throw invalid("Physical billing settlement lacks independently bounded evidence");
                }
                if(held.signum()>0)bound=new ModelBillBound(known,held);
            }
        }else{
            Physical p=Objects.requireNonNull(physicalLeases.get(lease.id));terminal=p.terminal;
            actual=p.terminal.effect()==R8GuardChannel.Effect.PROVED_UNSTARTED||p.spec.purpose()==Purpose.COUNT_INPUT_TOKENS&&p.parent.spec.price().countUncharged()
                    ?BigDecimal.ZERO:authority.settledCharge(lease,settlementRef,p.record.transport(),p.parent.spec.price());p.knownCharge=actual;
            if(actual==null&&terminal!=null&&Set.of(R8GuardChannel.Effect.COMPLETED,R8GuardChannel.Effect.PARTIAL).contains(terminal.effect())
                    &&p.record.transport().network()!=null&&p.record.transport().network().complete()&&p.record.transport().network().quiescent()
                    &&!p.record.transport().knownLimit()){
                BigDecimal ceiling=p.slice.costBound();
                if(ceiling.signum()==0){p.knownCharge=BigDecimal.ZERO;actual=BigDecimal.ZERO;}
                else {p.unsettledBound=ceiling;bound=new ModelBillBound(BigDecimal.ZERO,ceiling);}
            }
        }
        if(terminal==null)throw invalid("No actual terminal settlement reference");
        return new SettlementObservation(lease.id+"-model-settlement",Json.text(lease.plan.identity().get("run_id")),lease.plan.operationId(),
                lease.plan.ref().artifactId(),lease.id,lease.plan.actorId(),lease.reservation.guardIdentity(),terminal.observationId(),
                actual==null&&bound==null?R8GuardChannel.Effect.UNKNOWN:terminal.effect(),actual!=null||bound!=null,actual,bound);
    }

    @Override public R8GuardChannel.Ref observeNativeProcess(Lease lease,String phase,long deadline){return delegate().observeNativeProcess(lease,phase,deadline);}
    @Override public void closeAdmissions(String reason){
        List<StartedDispatch> active;
        // Protective stop never waits on the provider monitor held by a broker callback.
        closed=true;
        active=physicalLeases.values().stream().filter(p->p.active!=null&&p.record==null).map(p->p.active).toList();
        RuntimeException failed=null;
        for(StartedDispatch dispatch:active)try{dispatch.stop();}catch(RuntimeException failure){if(failed==null)failed=failure;}
        try{authority.closeAdmissions(reason);}catch(RuntimeException failure){if(failed==null)failed=failure;}
        if(other!=null)try{other.closeAdmissions(reason);}catch(RuntimeException failure){if(failed==null)failed=failure;}
        if(failed!=null)throw failed;
    }
}
