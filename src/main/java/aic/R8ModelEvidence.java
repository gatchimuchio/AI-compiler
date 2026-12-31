package aic;

import aic.R8EvidenceStore.ContentRef;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.*;
import static aic.R8ModelTransport.*;
import static aic.R8ModelBrokerProvider.*;

/** Immutable D03/19 model artifacts assembled from actual admitted and observed transport records. */
final class R8ModelEvidence {
    private R8ModelEvidence(){}
    record Admission(ContentRef guard,ContentRef reservation,Instant authorizedAt,BigDecimal runRemaining,BigDecimal cohortRemaining) {
        Admission {Objects.requireNonNull(guard);Objects.requireNonNull(reservation);Objects.requireNonNull(authorizedAt);Objects.requireNonNull(runRemaining);}
    }
    record Preflight(LogicalSpec spec,Admission admission,BigDecimal upper,ContentRef ref) {}
    record Billing(BigDecimal settledCharge,ContentRef actualBillEvidence,boolean unknown) {
        Billing {Objects.requireNonNull(actualBillEvidence);if(settledCharge!=null&&(settledCharge.signum()<0||!actualBillEvidence.present()||unknown))throw invalid("Actual settled charge proof unavailable");}
        static Billing unsettled(){return new Billing(null,ContentRef.notCreated("Actual settled provider charge unavailable"),false);}
    }
    record Published(ContentRef preflight,ContentRef countObservation,ContentRef invocation,ContentRef rawResponse,ContentRef adapterContent,
                     ContentRef usage,ContentRef actualModelObservation,ContentRef countRequest,ContentRef countResponse,
                     ContentRef generationRequest,ContentRef generationResponse,String invocationState,Outcome outcome) {}
    private static AicException invalid(String r){return new AicException("E_ARTIFACT_CONFLICT",r);}
    private static void same(Object a,Object b,String r){if(!Objects.equals(a,b))throw invalid(r);}
    private static void verify(R8EvidenceStore store,ContentRef... refs){for(ContentRef r:refs)store.verifyPresent(r);}
    private static ContentRef absent(String r){return ContentRef.notCreated(r);}
    private static Object count(Long n,String reason){return n==null?unknown(reason):known(Long.toString(n));}
    private static Object time(Instant t,String reason){return t==null?unknown(reason):known(t.toString());}
    private static Object txt(String t,String reason){return t==null||t.isBlank()?unknown(reason):known(t);}
    private static Object cost(BigDecimal actual,ContentRef price){return actual==null?unknown("Actual charge unavailable"):known(Json.obj("currency","USD","value",outward(actual).toPlainString(),"price_snapshot_ref",price.wire()));}
    private static String prefix(RequestBytes request){return "model-"+Json.text(request.identity().get("attempt_id"))+"-"+Json.text(request.identity().get("operation_id"));}
    private static String dec(long n){return Long.toString(n);}
    static Preflight ready(R8EvidenceStore store,LogicalSpec spec,Admission admission,R8EffectBroker.Lease actualLease){
        RequestBytes request=spec.request();
        verify(store,request.prepared(),request.settings(),request.authorizationRef(),request.resourceProfileRef(),request.scopeRef(),
                request.qualification().capabilitySnapshot(),request.qualification().dispatchContract(),spec.price().ref(),admission.guard(),admission.reservation(),
                spec.count().endpointRef(),spec.generation().endpointRef());
        store.requireGuardedAdmission(admission.guard(),request.authorizationRef(),request.resourceProfileRef());
        same(actualLease.plan.identity(),request.identity().get("identity"),"Model reservation run identity differs");
        same(actualLease.plan.attemptId(),request.identity().get("attempt_id"),"Model reservation attempt differs");
        same(actualLease.plan.operationId(),request.identity().get("operation_id"),"Model reservation operation differs");
        same(actualLease.reservation.guardIdentity(),spec.guardIdentity(),"Model guard identity differs");
        return ready(store,spec,admission,actualLease.reservation.counters(),actualLease.reservation.maximumCost());
    }

    /** Worker receives the independently retained reservation record, not an in-process lease object. */
    static Preflight readyFromGuard(R8EvidenceStore store,LogicalSpec spec,Admission admission,ContentRef leaseRef){
        RequestBytes request=spec.request();verify(store,leaseRef,admission.reservation(),admission.guard());
        Map<String,Object> lease=store.readJson(leaseRef),reservation=store.readJson(admission.reservation());
        R8Schema.ofAsset("DP20_RevisedProviderProtocol.schema.json").validate("EffectLease",lease);
        same("RESERVED",lease.get("state"),"Preflight lease not reserved");
        same(store.guardRef(admission.reservation()).wire(),lease.get("reservation_ref"),"Actual reservation differs");
        same(store.guardRef(admission.guard()).wire(),lease.get("binding_ref"),"Actual worker binding differs");
        same(request.identity().get("identity"),reservation.get("identity"),"Actual reservation run differs");
        same(request.identity().get("operation_id"),lease.get("operation_id"),"Actual model operation differs");
        same(request.identity().get("operation_id"),reservation.get("operation_id"),"Actual reserved operation differs");
        same(spec.guardIdentity(),reservation.get("guard_identity"),"Actual model guard differs");
        same(lease.get("lease_id"),reservation.get("lease_id"),"Actual lease identity differs");
        Map<String,Long> counters=new LinkedHashMap<>();Json.object(reservation.get("reserved_counters")).forEach((k,v)->counters.put(k,R8Budget.unsigned(v)));
        return ready(store,spec,admission,counters,new BigDecimal(Json.text(reservation.get("reserved_cost_usd"))));
    }
    private static Preflight ready(R8EvidenceStore store,LogicalSpec spec,Admission admission,Map<String,Long> held,BigDecimal upper){
        RequestBytes request=spec.request();
        verify(store,request.prepared(),request.settings(),request.authorizationRef(),request.resourceProfileRef(),request.scopeRef(),
                request.qualification().capabilitySnapshot(),request.qualification().dispatchContract(),spec.price().ref(),admission.guard(),admission.reservation(),spec.count().endpointRef(),spec.generation().endpointRef());
        store.requireGuardedAdmission(admission.guard(),request.authorizationRef(),request.resourceProfileRef());
        same(1L,held.get("model_logical_attempts"),"Logical reservation differs");same(2L,held.get("model_physical_requests"),"Physical reservation differs");
        same(2L,held.get("network_request_count"),"Network request reservation differs");
        same(request.inputAllowance(),held.get("model_input_tokens"),"Input reservation differs");same(request.outputAllowance(),held.get("model_output_tokens"),"Output reservation differs");
        BigDecimal exact=spec.price().limit(Purpose.COUNT_INPUT_TOKENS,request.inputAllowance(),request.outputAllowance())
                .add(spec.price().limit(Purpose.INVOKE_MODEL,request.inputAllowance(),request.outputAllowance()));
        if(upper.compareTo(exact)!=0||upper.compareTo(admission.runRemaining())>0||admission.cohortRemaining()!=null&&upper.compareTo(admission.cohortRemaining())>0)
            throw invalid("Actual price reservation differs from admitted charge ceiling");
        Map<String,Object> record=Json.obj("schema","AIC.ModelProviderPreflight/1","identity",request.identity(),"model",request.model(),
                "model_profile",request.qualification().modelProfile(),"prepared_prompt_ref",request.prepared().wire(),"settings_ref",request.settings().wire(),
                "authorization_ref",request.authorizationRef().wire(),"resource_profile_ref",request.resourceProfileRef().wire(),
                "provider_capability_snapshot_ref",request.qualification().capabilitySnapshot().wire(),"price_snapshot",known(spec.price().ref().wire()),
                "credential_available",known(true),"required_dispatch_count","2","input_tokens_reserved",dec(request.inputAllowance()),"output_tokens_reserved",dec(request.outputAllowance()),
                "network_request_slots_reserved","2","maximum_charge_usd",known(upper.toPlainString()),"run_remaining_usd",known(admission.runRemaining().toPlainString()),
                "quality_cohort_remaining_usd",admission.cohortRemaining()==null?na("No quality cohort admitted"):known(admission.cohortRemaining().toPlainString()),
                "budget_reservation_ref",admission.reservation().wire(),"checked_at",time(admission.authorizedAt(),"Preflight time unavailable"),"state","READY","diagnostics",List.of(),
                "scope_binding_ref",request.scopeRef().wire(),"guard_binding_ref",admission.guard().wire(),"dispatch_contract_ref",request.qualification().dispatchContract().wire());
        ContentRef ref=store.putJson(prefix(request)+"-provider-preflight",SCHEMA,"ProviderPreflight",record);
        return new Preflight(spec,admission,upper,ref);
    }

    static Published publish(R8EvidenceStore store,Preflight preflight,Attempt actual,ContentRef finalLedger,Billing billing,
                             Instant logicalStarted,Instant logicalCompleted,List<Map<String,Object>> diagnostics){
        LogicalSpec spec=preflight.spec();RequestBytes request=spec.request();
        same(spec,actual.spec(),"Actual preflight/attempt binding differs");same(spec.invocationId(),actual.invocationId(),"Invocation identity differs");
        verify(store,preflight.ref(),finalLedger);if(billing.actualBillEvidence().present())verify(store,billing.actualBillEvidence());
        Terminal counted=actual.count(),generated=actual.generation();
        if(counted!=null){same(spec.count().dispatchId(),counted.dispatchId(),"Count dispatch identity differs");if(counted.raw().present())verify(store,counted.raw());}
        if(generated!=null){same(spec.generation().dispatchId(),generated.dispatchId(),"Generation dispatch identity differs");if(generated.raw().present())verify(store,generated.raw());if(generated.adapter().present())verify(store,generated.adapter());}
        if(generated!=null&&(counted==null||counted.count()==null||counted.count().state()!=CountState.OBSERVED_VALID||actual.generationReleasedUnsent()))
            throw invalid("Generation lacks accepted actual input count");
        CountResult countResult=counted==null?null:counted.count();DispatchResult countTransport=counted==null?null:counted.transport();
        Map<String,Object> countWire=Json.obj("schema","AIC.ModelInputCountObservation/1","identity",request.identity(),"invocation_id",actual.invocationId(),
                "dispatch_id",spec.count().dispatchId(),"count_request_body_ref",request.bodyRef(Purpose.COUNT_INPUT_TOKENS).wire(),
                "generation_input_projection_ref",request.projectionRef().wire(),"response_ref",counted==null?absent("No actual count response").wire():counted.raw().wire(),
                "provider_request_id",countTransport==null?na("No count dispatch"):txt(countTransport.providerRequestId(),"Provider count correlation unavailable"),
                "input_tokens",countResult==null?na("No count dispatch"):countResult.exactTokens()==null?unknown("Actual provider token count unavailable"):known(countResult.exactTokens()),
                "state",countResult==null?"NOT_RUN":countResult.state().name(),"observed_at",countTransport==null?na("No count dispatch"):time(countTransport.completedAt(),"Actual count completion unavailable"));
        ContentRef countRef=store.putJson(prefix(request)+"-count-observation",SCHEMA,"CountObservation",countWire);
        List<Map<String,Object>> physical=List.of(physical(spec,Purpose.COUNT_INPUT_TOKENS,counted,false,finalLedger,0),
                physical(spec,Purpose.INVOKE_MODEL,generated,actual.generationReleasedUnsent(),finalLedger,1));
        GenerationResult result=generated==null?null:generated.generation();DispatchResult transport=generated==null?null:generated.transport();
        Outcome outcome=result==null?Outcome.NOT_CREATED:result.outcome();
        boolean uncertain=counted!=null&&counted.effect()==R8GuardChannel.Effect.UNKNOWN||generated!=null&&generated.effect()==R8GuardChannel.Effect.UNKNOWN;
        boolean knownResult=result!=null&&result.outcome()!=Outcome.UNKNOWN&&result.outcome()!=Outcome.TIMEOUT
                &&result.outcome()!=Outcome.TRANSPORT_FAILURE || result==null&&countResult!=null
                &&Set.of(CountState.INVALID,CountState.LIMIT_EXCEEDED).contains(countResult.state());
        String invocationState=logicalStarted==null?"NOT_RUN":uncertain&&!knownResult?"UNKNOWN":
                result!=null&&result.outcome()==Outcome.COMPLETE?"PASS":"FAIL";
        Map<String,Object> invocation=Json.obj("schema","AIC.ModelInvocation/2","identity",request.identity(),"model",request.model(),"invocation_id",actual.invocationId(),
                "request_ref",request.requestRef().wire(),"prepared_prompt_ref",request.prepared().wire(),"authorization_ref",request.authorizationRef().wire(),
                "resource_profile_ref",request.resourceProfileRef().wire(),"budget_reservation_ref",preflight.admission().reservation().wire(),"resource_ledger_ref",finalLedger.wire(),
                "authorized_at",time(preflight.admission().authorizedAt(),"Authorization time unavailable"),"start_observed_at",time(logicalStarted,"Logical start unavailable"),
                "completed_observed_at",time(logicalCompleted,"Logical completion unavailable"),"state",invocationState,"physical_dispatches",physical,"diagnostics",List.copyOf(diagnostics),
                "provider_preflight_ref",preflight.ref().wire(),"count_observation_ref",countRef.wire(),"scope_binding_ref",request.scopeRef().wire());
        ContentRef invocationRef=store.putJson(prefix(request)+"-invocation",SCHEMA,"Invocation",invocation);
        ContentRef raw=generated==null?absent("Generation was not sent"):generated.raw();
        ContentRef adapter=generated==null?absent("Generation was not sent"):generated.adapter();
        Map<String,Object> observed=Json.obj("schema","AIC.ActualModelObservation/1","identity",request.identity(),"invocation_id",actual.invocationId(),
                "observed_provider_id",transport!=null&&transport.fullyObserved()?known(PROVIDER):unknown("Actual provider response identity unavailable"),
                "observed_model_id",result==null?na("No generation response"):txt(result.observedModelId(),"Actual model identity unavailable"),
                "observed_revision",result==null?na("No generation response"):txt(result.observedRevision(),"Actual provider revision unavailable"),
                "compatibility_state",result==null?"NOT_APPLICABLE":result.compatibilityState(),"source_response_ref",raw.wire(),"qualification_ref",request.qualification().qualificationEvidence().wire());
        Map<String,Object> usage=usage(spec,preflight,actual,billing,finalLedger,logicalStarted,logicalCompleted);
        ContentRef observationRef=store.putJson(prefix(request)+"-actual-model-observation",SCHEMA,"ActualModelObservation",observed);
        ContentRef usageRef=store.putJson(prefix(request)+"-usage",SCHEMA,"Usage",usage);
        Map<String,Object> rawRecord=Json.obj("schema","AIC.RawModelResponse/2","identity",request.identity(),"model",request.model(),"invocation_id",actual.invocationId(),
                "invocation_ref",invocationRef.wire(),"provider_response_id",result==null?na("No generation response"):txt(result.providerResponseId(),"Actual provider response correlation unavailable"),
                "provider_request_id",transport==null?na("No generation dispatch"):txt(transport.providerRequestId(),"Actual provider request correlation unavailable"),
                "finish_state",result==null?na("No generation response"):txt(result.finishState(),"Actual provider finish state unavailable"),
                "http_status",transport==null?na("No generation dispatch"):count(transport.httpStatus()==null?null:transport.httpStatus().longValue(),"Actual HTTP status unavailable"),
                "received_observed_at",transport==null?na("No generation dispatch"):time(transport.completedAt(),"Actual completion unavailable"),"outcome",outcome.name(),
                "wire_response_ref",raw.wire(),"adapter_content_ref",adapter.wire(),"usage",usage,"diagnostics",List.copyOf(diagnostics),"actual_model_observation",observed);
        ContentRef response=store.putJson(prefix(request)+"-raw-response",SCHEMA,"RawResponse",rawRecord);
        return new Published(preflight.ref(),countRef,invocationRef,response,adapter,usageRef,observationRef,
                counted!=null&&counted.transport().started()?request.bodyRef(Purpose.COUNT_INPUT_TOKENS):absent("Count transport did not start"),
                counted==null?absent("No actual count wire response"):counted.raw(),
                generated!=null&&generated.transport().started()?request.bodyRef(Purpose.INVOKE_MODEL):absent("Generation transport did not start"),
                raw,invocationState,outcome);
    }

    /** Exact D19 producer/consumer role binding for the actual running MODEL_INVOKE occurrence. */
    static void bind(R8StageJournal journal,R8StageJournal.Operation operation,Preflight preflight,Published records,
                     ContentRef ledger,List<ContentRef> profiles){
        if(operation.stage()!=R8Product.Stage.MODEL_INVOKE)throw invalid("Model evidence requires actual MODEL_INVOKE");
        RequestBytes q=preflight.spec().request();
        bind(journal,operation,R8StageJournal.Role.RESOURCE_LEDGER,"MODEL_PREFLIGHT",records.preflight(),profiles,
                q.prepared(),q.settings(),preflight.admission().reservation(),q.qualification().capabilitySnapshot(),q.qualification().dispatchContract(),preflight.spec().price().ref());
        bind(journal,operation,R8StageJournal.Role.PROMPT,"DISPATCH.REQUEST_BYTES/count",records.countRequest(),profiles,q.prepared(),records.preflight(),q.projectionRef());
        bind(journal,operation,R8StageJournal.Role.RAW_RESPONSE,"DISPATCH.RESPONSE_BYTES/count",records.countResponse(),profiles,records.countRequest(),ledger);
        bind(journal,operation,R8StageJournal.Role.RESOURCE_LEDGER,"MODEL_COUNT_OBSERVATION",records.countObservation(),profiles,
                q.bodyRef(Purpose.COUNT_INPUT_TOKENS),q.projectionRef(),records.countResponse(),ledger);
        bind(journal,operation,R8StageJournal.Role.PROMPT,"DISPATCH.REQUEST_BYTES/generate",records.generationRequest(),profiles,q.prepared(),records.preflight(),records.countObservation(),q.projectionRef());
        bind(journal,operation,R8StageJournal.Role.RAW_RESPONSE,"DISPATCH.RESPONSE_BYTES/generate",records.generationResponse(),profiles,records.generationRequest(),ledger);
        bind(journal,operation,R8StageJournal.Role.RAW_RESPONSE,"WIRE_BYTES",records.generationResponse(),profiles,records.generationRequest(),ledger);
        bind(journal,operation,R8StageJournal.Role.RAW_RESPONSE,"ACTUAL_MODEL_OBSERVATION",records.actualModelObservation(),profiles,records.generationResponse(),q.qualification().qualificationEvidence());
        bind(journal,operation,R8StageJournal.Role.RESOURCE_LEDGER,"MODEL_USAGE",records.usage(),profiles,ledger,records.countObservation(),records.generationResponse(),preflight.spec().price().ref());
        bind(journal,operation,R8StageJournal.Role.RESOURCE_LEDGER,"MODEL_INVOCATION",records.invocation(),profiles,q.requestRef(),q.prepared(),records.preflight(),records.countObservation(),ledger);
        bind(journal,operation,R8StageJournal.Role.RAW_RESPONSE,"RAW_METADATA",records.rawResponse(),profiles,records.invocation(),records.usage(),records.actualModelObservation(),records.generationResponse(),records.adapterContent());
    }
    private static void bind(R8StageJournal journal,R8StageJournal.Operation operation,R8StageJournal.Role role,String slot,ContentRef actual,
                             List<ContentRef> profiles,ContentRef... parents){
        LinkedHashSet<ContentRef> present=new LinkedHashSet<>();
        for(ContentRef ref:parents)if(ref!=null&&ref.present()&&!ref.equals(actual))present.add(ref);
        journal.bind(operation,role,slot,actual,List.copyOf(present),profiles);
    }

    private static Map<String,Object> physical(LogicalSpec s,Purpose purpose,Terminal terminal,boolean released,ContentRef ledger,long sequence){
        NetworkAllowance allowance=purpose==Purpose.COUNT_INPUT_TOKENS?s.count():s.generation();
        DispatchResult actual=terminal==null?null:terminal.transport();
        String state=actual==null?(released?"RELEASED_UNSENT":"RESERVED"):actual.state()==TransportState.NOT_STARTED?"RELEASED_UNSENT":actual.knownLimit()?"LIMIT_REACHED":actual.state()==TransportState.UNKNOWN?"UNKNOWN":
                actual.httpStatus()!=null&&actual.httpStatus()>=400?"FAILED_KNOWN":"COMPLETED";
        return Json.obj("dispatch_id",allowance.dispatchId(),"sequence",dec(sequence),"transport","HTTP","purpose",purpose.name(),"state",state,
                "provider_request_id",actual==null?na("No actual HTTP start"):txt(actual.providerRequestId(),"Actual provider request correlation unavailable"),
                "endpoint_ref",allowance.endpointRef().wire(),"started_at",actual==null?na("No actual HTTP start"):time(actual.startedAt(),"Actual transport start unavailable"),
                "completed_observed_at",actual==null?na("No actual HTTP start"):time(actual.completedAt(),"Actual transport completion unavailable"),
                "request_bytes",actual==null?(released?known("0"):na("No actual HTTP observation")):count(actual.bodyBytesHanded(),"Actual request bytes unavailable"),
                "response_bytes",actual==null?(released?known("0"):na("No actual HTTP observation")):count(actual.bodyBytesReceived(),"Actual response bytes unavailable"),
                "resource_ledger_ref",ledger.wire(),"request_body_ref",s.request().bodyRef(purpose).wire(),"response_body_ref",terminal==null?absent("No actual wire response").wire():terminal.raw().wire(),
                "transport_status",actual==null?na("No actual HTTP start"):count(actual.httpStatus()==null?null:actual.httpStatus().longValue(),"Actual HTTP status unavailable"));
    }

    private static Map<String,Object> usage(LogicalSpec spec,Preflight preflight,Attempt attempt,Billing billing,ContentRef ledger,Instant started,Instant completed){
        List<Object> categories=new ArrayList<>();BigDecimal calculated=BigDecimal.ZERO;boolean exact=true;long starts=0,requestBytes=0,responseBytes=0;
        for(Terminal terminal:new Terminal[]{attempt.count(),attempt.generation()})if(terminal!=null){
            DispatchResult transport=terminal.transport();if(!transport.started())continue;starts++;
            requestBytes=Math.addExact(requestBytes,transport.bodyBytesHanded());responseBytes=Math.addExact(responseBytes,transport.bodyBytesReceived());
            for(Map<String,Object> category:spec.price().categories())if(Price.applies(category,terminal.purpose())){
                String id=Json.text(category.get("category_id"));Long tokens=terminal.generation()==null?null:terminal.generation().categoryTokens().get(id);
                Object value=tokens!=null?known(dec(tokens)):terminal.purpose()==Purpose.COUNT_INPUT_TOKENS&&spec.price().countUncharged()?na("Count dispatch proved uncharged"):unknown("Actual billed category tokens unavailable");
                categories.add(Json.obj("category_id",id,"dispatch_id",terminal.dispatchId(),"tokens",value,"source_ref",terminal.raw().wire()));
                if(tokens!=null)calculated=calculated.add(Price.rate(category).multiply(BigDecimal.valueOf(tokens)).movePointLeft(6));
                else if(!(terminal.purpose()==Purpose.COUNT_INPUT_TOKENS&&spec.price().countUncharged()))exact=false;
            }
        }
        GenerationResult g=attempt.generation()==null?null:attempt.generation().generation();
        boolean unknown=attempt.count()!=null&&attempt.count().effect()==R8GuardChannel.Effect.UNKNOWN||attempt.generation()!=null&&attempt.generation().effect()==R8GuardChannel.Effect.UNKNOWN;
        String settlement=billing.unknown()||unknown?"UNKNOWN":billing.settledCharge()!=null?"SETTLED":attempt.generation()==null&&attempt.generationReleasedUnsent()&&spec.price().countUncharged()?"KNOWN_UNCHARGED":"UNSETTLED";
        BigDecimal charge=billing.settledCharge()!=null?billing.settledCharge():"KNOWN_UNCHARGED".equals(settlement)?BigDecimal.ZERO:null;
        return Json.obj("logical_attempts",known(started==null?"0":"1"),"physical_http_starts",known(dec(starts)),"transport_other_starts",known("0"),
                "input_tokens",g==null?(attempt.generationReleasedUnsent()?known("0"):unknown("Actual input usage unavailable")):count(g.inputTokens(),"Actual input usage unavailable"),
                "output_tokens",g==null?(attempt.generationReleasedUnsent()?known("0"):unknown("Actual output usage unavailable")):count(g.outputTokens(),"Actual output usage unavailable"),
                "request_bytes",known(dec(requestBytes)),"response_bytes",known(dec(responseBytes)),
                "wall_ms",started!=null&&completed!=null?known(dec(Math.max(0,java.time.Duration.between(started,completed).toMillis()))):unknown("Actual logical duration unavailable"),
                "cost",cost(charge,spec.price().ref()),"resource_ledger_ref",ledger.wire(),"price_snapshot",known(spec.price().ref().wire()),"category_observations",categories,
                "calculated_cost",exact?cost(calculated,spec.price().ref()):unknown("Actual billed category data incomplete"),
                "reservation_upper_bound",cost(preflight.upper(),spec.price().ref()),"billing_evidence_ref",billing.actualBillEvidence().wire(),"settlement_state",settlement);
    }
}
