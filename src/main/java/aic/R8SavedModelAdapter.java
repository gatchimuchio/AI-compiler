package aic;

import aic.R8EvidenceStore.ContentRef;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.*;
import static aic.R8EffectBroker.*;
import static aic.R8ModelTransport.*;

/** Saved response reads are distinct guarded logical attempts without any real model dispatch. */
final class R8SavedModelAdapter implements R8EffectBroker.Provider {
    record Spec(String invocationId,String dispatchId,ContentRef prepared,ContentRef request,ContentRef source,ContentRef provenance,
                ContentRef descriptor,ContentRef dispatchContract,ContentRef guard,ContentRef authorization,ContentRef resources,ContentRef scope,
                Map<String,Object> identity,Map<String,Object> model,String guardIdentity,List<RootNeed> roots,long inputBound) {
        Spec {
            identity=Map.copyOf(identity);model=Map.copyOf(model);roots=List.copyOf(roots);
            if(!Set.of("REPLAY","FIXTURE").contains(model.get("origin_kind"))||inputBound<0)throw invalid("Invalid saved-response admission");
        }
        boolean fixture(){return "FIXTURE".equals(model.get("origin_kind"));}
    }
    record Read(Instant started,Instant completed,ContentRef source,ContentRef adapter,String outcome,long bytes,boolean complete) {}
    interface Authority {
        /** Independently validates stored provenance, profiles/rule and current grant, with fixture restricted to the approved isolated quality seam. */
        Spec resolve(Plan plan,R8Policy.Grant grant,long deadline);
        void verifyProvenance(Spec spec,long deadline);
        Read readMeasured(Lease lease,Spec spec,long deadline);
        R8GuardChannel.Ref retain(Observation actual,Read read);
        void verify(R8GuardChannel.Ref ref,Observation actual);
        void verifySettlement(Lease lease,R8GuardChannel.Ref ref);
        void closeAdmissions(String reason);
    }
    private static final class Pending{
        final Spec spec;Lease lease;Read read;Observation terminal;R8GuardChannel.Ref receipt;
        Pending(Spec spec){this.spec=spec;}
    }
    private final Authority authority;private final Map<R8GuardChannel.Ref,Pending> plans=new LinkedHashMap<>();private final Map<String,Pending> leases=new LinkedHashMap<>();
    R8SavedModelAdapter(Authority authority){this.authority=Objects.requireNonNull(authority);}
    private static AicException invalid(String reason){return new AicException("E_MODEL_CONFIG",reason);}
    private static void same(Object a,Object b){if(!Objects.equals(a,b))throw invalid("Saved-response binding differs");}
    /** Actual worker-side saved byte reading. No synthetic response or remote fallback. */
    static Read readInMeasuredActor(R8EvidenceStore store,Spec s,long admittedPid,long deadline){
        if(ProcessHandle.current().pid()!=admittedPid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual saved-response reader is not the admitted compiler actor");
        store.requireGuardedAdmission(s.guard(),s.authorization(),s.resources());
        for(ContentRef r:List.of(s.prepared(),s.request(),s.source(),s.provenance(),s.descriptor(),s.dispatchContract(),s.scope()))store.verifyPresent(r);
        Map<String,Object> prepared=store.readJson(s.prepared()),request=store.readJson(s.request()),descriptor=store.readJson(s.descriptor());
        R8Schema.ofAsset(SCHEMA).validate("PreparedPrompt",prepared);R8Schema.ofAsset(SCHEMA).validate("ModelRequest",request);R8Schema.ofAsset(SCHEMA).validate("AdapterDescriptor",descriptor);
        same(s.identity(),prepared.get("identity"));same(s.model(),prepared.get("model"));same(s.model(),request.get("model"));
        same(s.model().get("origin_kind"),descriptor.get("origin_kind"));same("REGISTERED",descriptor.get("availability"));
        same(s.source(),ContentRef.read(s.model().get("source_response_ref")));same(s.provenance(),ContentRef.read(s.model().get("source_provenance_ref")));
        if(s.source().sizeBytes()>s.inputBound())throw new AicException("E_LIMIT","Saved bytes exceed reservation");
        store.checkpointGuarded();if(deadline-System.nanoTime()<=0)throw new AicException("E_DEADLINE","Saved response deadline reached");
        Instant started=Instant.now();byte[] source=store.readVerified(s.source());long bytes=source.length;ContentRef adapter=ContentRef.notCreated("No complete saved assistant content");String outcome;
        if(s.fixture()){
            adapter=store.putBytes(s.invocationId()+"-fixture-content","text/plain; charset=utf-8",source);outcome="COMPLETE";
        }else{
            Map<String,Object> original=Json.object(Json.parse(source));R8Schema.ofAsset(SCHEMA).validate("RawResponse",original);outcome=Json.text(original.get("outcome"));
            ContentRef originalAdapter=ContentRef.read(original.get("adapter_content_ref"));
            if("COMPLETE".equals(outcome)&&originalAdapter.present()){
                store.verifyPresent(originalAdapter);if(originalAdapter.sizeBytes()>s.inputBound()-bytes)throw new AicException("E_LIMIT","Saved assistant bytes exceed reservation");
                byte[] exact=store.readVerified(originalAdapter);bytes=Math.addExact(bytes,exact.length);
                adapter=store.putBytes(s.invocationId()+"-replay-content","text/plain; charset=utf-8",exact);
            }
        }
        store.checkpointGuarded();if(deadline-System.nanoTime()<=0)throw new AicException("E_DEADLINE","Saved response deadline reached");
        return new Read(started,Instant.now(),s.source(),adapter,outcome,bytes,true);
    }
    @Override public synchronized ReservationPlan prepare(Plan plan,R8Policy.Grant grant,long deadline){
        if(!Set.of(Operation.MODEL_INTAKE,Operation.MODEL_GENERATE,Operation.MODEL_EDIT,Operation.MODEL_REPAIR).contains(plan.operation()))throw invalid("Saved model adapter cannot activate this action");
        R8Policy.Action permission=R8Policy.Action.valueOf(plan.operation().name());grant.require(permission);Spec s=authority.resolve(plan,grant,deadline);authority.verifyProvenance(s,deadline);
        same(plan.identity(),s.identity().get("identity"));same(plan.attemptId(),s.identity().get("attempt_id"));same(plan.operationId(),s.identity().get("operation_id"));
        if(plans.putIfAbsent(plan.ref(),new Pending(s))!=null)throw invalid("Saved model attempt already admitted");
        return new ReservationPlan(s.guardIdentity(),permission,null,s.roots(),Map.of("model_logical_attempts",1L,"aggregate_input_bytes",s.inputBound()),BigDecimal.ZERO,List.of(),Map.of(),null,null);
    }
    @Override public Observation start(Lease lease,ReservationPlan reservation,long deadline){
        Pending p;
        synchronized(this){p=Objects.requireNonNull(plans.get(lease.plan.ref()));if(p.lease!=null)throw invalid("Saved model already activated");p.lease=lease;leases.put(lease.id,p);}
        Read actual=authority.readMeasured(lease,p.spec,deadline);
        if(actual==null||actual.started()==null)throw invalid("Actual saved read start unavailable");
        same(p.spec.source(),actual.source());synchronized(this){p.read=actual;}
        return observation(lease,0,R8GuardChannel.Effect.START_OBSERVED,Map.of("model_logical_attempts",1L));
    }
    private static Observation observation(Lease lease,long sequence,R8GuardChannel.Effect state,Map<String,Long> counters){
        return new Observation(lease.id+"-saved-model-"+sequence,Json.text(lease.plan.identity().get("run_id")),lease.plan.operationId(),lease.plan.ref().artifactId(),lease.id,
                lease.plan.actorId(),lease.reservation.guardIdentity(),sequence,state,counters,Map.of(),Map.of(),List.of(),null);
    }
    synchronized R8GuardChannel.Ref finish(String leaseId){
        Pending p=Objects.requireNonNull(leases.get(leaseId));if(p.read==null||p.terminal!=null)throw invalid("Saved read terminal unavailable");
        p.terminal=observation(p.lease,1,p.read.complete()?R8GuardChannel.Effect.COMPLETED:R8GuardChannel.Effect.UNKNOWN,Map.of("model_logical_attempts",1L,"aggregate_input_bytes",p.read.bytes()));
        p.receipt=authority.retain(p.terminal,p.read);return p.receipt;
    }
    @Override public synchronized Observation observe(Lease lease,R8GuardChannel.Ref eventRef,R8GuardChannel.Effect expected){
        Pending p=Objects.requireNonNull(leases.get(lease.id));same(p.receipt,eventRef);same(p.terminal.effect(),expected);authority.verify(eventRef,p.terminal);return p.terminal;
    }
    @Override public synchronized SettlementObservation finalizeSettlement(Lease lease,R8GuardChannel.Ref ref){
        Pending p=Objects.requireNonNull(leases.get(lease.id));authority.verifySettlement(lease,ref);
        if(p.terminal==null||!p.read.complete())throw invalid("Actual saved terminal unavailable");
        return new SettlementObservation(lease.id+"-saved-settlement",Json.text(lease.plan.identity().get("run_id")),lease.plan.operationId(),lease.plan.ref().artifactId(),lease.id,
                lease.plan.actorId(),lease.reservation.guardIdentity(),p.terminal.observationId(),p.terminal.effect(),true,BigDecimal.ZERO);
    }
    @Override public void closeAdmissions(String reason){authority.closeAdmissions(reason);}

    static ContentRef preflight(R8EvidenceStore store,Spec s,Lease lease,ContentRef reservation,Instant authorized){
        for(ContentRef ref:List.of(s.prepared(),s.request(),s.source(),s.provenance(),s.descriptor(),s.dispatchContract(),s.guard(),s.authorization(),s.resources(),s.scope(),reservation))store.verifyPresent(ref);
        store.requireGuardedAdmission(s.guard(),s.authorization(),s.resources());
        same(lease.plan.identity(),s.identity().get("identity"));same(lease.plan.attemptId(),s.identity().get("attempt_id"));
        same(lease.reservation.counters(),Map.of("model_logical_attempts",1L,"aggregate_input_bytes",s.inputBound()));
        if(lease.reservation.endpoint()!=null||lease.reservation.maximumCost().signum()!=0)throw invalid("Saved attempt cannot reserve real provider effects");
        Map<String,Object> request=store.readJson(s.request());R8Schema.ofAsset(SCHEMA).validate("ModelRequest",request);
        Map<String,Object> record=Json.obj("schema","AIC.ModelProviderPreflight/1","identity",s.identity(),"model",s.model(),"model_profile",request.get("model_profile"),
                "prepared_prompt_ref",s.prepared().wire(),"settings_ref",s.model().get("configuration_ref"),"authorization_ref",s.authorization().wire(),"resource_profile_ref",s.resources().wire(),
                "provider_capability_snapshot_ref",s.descriptor().wire(),"price_snapshot",na("No remote tariff"),"credential_available",na("No external credential"),
                "required_dispatch_count","1","input_tokens_reserved","0","output_tokens_reserved","0","network_request_slots_reserved","0","maximum_charge_usd",na("No provider charge"),
                "run_remaining_usd",na("No provider charge"),"quality_cohort_remaining_usd",na("No provider charge"),"budget_reservation_ref",reservation.wire(),"checked_at",known(authorized.toString()),
                "state","READY","diagnostics",List.of(),"scope_binding_ref",s.scope().wire(),"guard_binding_ref",s.guard().wire(),"dispatch_contract_ref",s.dispatchContract().wire());
        return store.putJson(s.invocationId()+"-saved-preflight",SCHEMA,"ProviderPreflight",record);
    }
    record Published(ContentRef invocation,ContentRef rawResponse,ContentRef adapter,ContentRef usage,ContentRef actualModelObservation) {}
    synchronized Published publish(R8EvidenceStore store,String leaseId,ContentRef preflight,ContentRef reservation,ContentRef ledger,Instant authorized,List<Map<String,Object>> diagnostics){
        Pending p=Objects.requireNonNull(leases.get(leaseId));Spec s=p.spec;Read r=p.read;
        if(r==null||p.terminal==null)throw invalid("Actual saved terminal unavailable");
        for(ContentRef ref:List.of(preflight,reservation,ledger,s.request(),s.prepared(),s.source(),s.provenance(),s.scope()))store.verifyPresent(ref);
        if(r.adapter().present())store.verifyPresent(r.adapter());
        String state=!r.complete()?"UNKNOWN":"COMPLETE".equals(r.outcome())?"PASS":"FAIL";
        Object completed=r.completed()==null?unknown("Actual read completion unavailable"):known(r.completed().toString());
        ContentRef absent=ContentRef.notCreated("No external HTTP effect");
        Map<String,Object> dispatch=Json.obj("dispatch_id",s.dispatchId(),"sequence","0","transport",s.fixture()?"FIXTURE_READ":"REPLAY_READ","purpose",s.fixture()?"READ_FIXTURE":"READ_REPLAY",
                "state",r.complete()?"COMPLETED":"UNKNOWN","provider_request_id",na("No external request"),"endpoint_ref",absent.wire(),"started_at",known(r.started().toString()),"completed_observed_at",completed,
                "request_bytes",known("0"),"response_bytes",known(Long.toString(r.bytes())),"resource_ledger_ref",ledger.wire(),"request_body_ref",absent.wire(),"response_body_ref",r.source().wire(),"transport_status",na("No HTTP"));
        Map<String,Object> inv=Json.obj("schema","AIC.ModelInvocation/2","identity",s.identity(),"model",s.model(),"invocation_id",s.invocationId(),"request_ref",s.request().wire(),"prepared_prompt_ref",s.prepared().wire(),
                "authorization_ref",s.authorization().wire(),"resource_profile_ref",s.resources().wire(),"budget_reservation_ref",reservation.wire(),"resource_ledger_ref",ledger.wire(),"authorized_at",known(authorized.toString()),
                "start_observed_at",known(r.started().toString()),"completed_observed_at",completed,"state",state,"physical_dispatches",List.of(dispatch),"diagnostics",diagnostics,
                "provider_preflight_ref",preflight.wire(),"count_observation_ref",absent.wire(),"scope_binding_ref",s.scope().wire());
        ContentRef invocation=store.putJson(s.invocationId()+"-saved-invocation",SCHEMA,"Invocation",inv);
        Map<String,Object> usage=Json.obj("logical_attempts",known("1"),"physical_http_starts",known("0"),"transport_other_starts",known("1"),"input_tokens",na("No model token consumption"),"output_tokens",na("No model token consumption"),
                "request_bytes",known("0"),"response_bytes",known(Long.toString(r.bytes())),"wall_ms",r.completed()==null?unknown("Read duration unavailable"):known(Long.toString(Math.max(0,java.time.Duration.between(r.started(),r.completed()).toMillis()))),
                "cost",na("No current provider charge"),"resource_ledger_ref",ledger.wire(),"price_snapshot",na("No remote provider"),"category_observations",List.of(),"calculated_cost",na("No remote provider"),
                "reservation_upper_bound",na("No remote provider"),"billing_evidence_ref",absent.wire(),"settlement_state","NOT_APPLICABLE");
        Map<String,Object> observed=Json.obj("schema","AIC.ActualModelObservation/1","identity",s.identity(),"invocation_id",s.invocationId(),"observed_provider_id",na("Saved read"),"observed_model_id",na("Saved read"),"observed_revision",na("Saved read"),
                "compatibility_state","NOT_APPLICABLE","source_response_ref",r.source().wire(),"qualification_ref",s.provenance().wire());
        ContentRef usageRef=store.putJson(s.invocationId()+"-saved-usage",SCHEMA,"Usage",usage),observation=store.putJson(s.invocationId()+"-saved-actual-model",SCHEMA,"ActualModelObservation",observed);
        Map<String,Object> raw=Json.obj("schema","AIC.RawModelResponse/2","identity",s.identity(),"model",s.model(),"invocation_id",s.invocationId(),"invocation_ref",invocation.wire(),
                "provider_response_id",na("No real transport"),"provider_request_id",na("No real transport"),"finish_state",na("Saved response"),"http_status",na("No HTTP"),"received_observed_at",completed,
                "outcome",r.complete()?r.outcome():"UNKNOWN","wire_response_ref",r.source().wire(),"adapter_content_ref",r.adapter().wire(),"usage",usage,"diagnostics",diagnostics,"actual_model_observation",observed);
        ContentRef response=store.putJson(s.invocationId()+"-saved-raw-response",SCHEMA,"RawResponse",raw);return new Published(invocation,response,r.adapter(),usageRef,observation);
    }
}
