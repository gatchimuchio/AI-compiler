package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8EvidenceStore.RunIdentity;
import java.math.BigInteger;
import java.time.Instant;
import java.nio.file.Path;
import java.util.*;

/** D19 ordinary publication and independent resource failure gate. */
final class R8EvidenceManifest {
    private static final String D19="DP19_Evidence.draft.schema.json";
    private static final String RESOURCE="DP19_RevisedResourcePublication.schema.json";
    private static final String GUARD="DP20_RevisedGuardProtocol.schema.json";
    private static final String PUBLIC="DP18_PublicContracts.candidate.schema.json";
    private static final long MAX_GAP=500_000_000L,MAX_SWEEP=200_000_000L;
    private R8EvidenceManifest(){}
    enum Phase { COMPILE,NATIVE,RESULT_COMMIT }
    enum Decision { ALLOW_NORMAL_COMMIT,DENY_RESOURCE_LIMIT,DENY_EVIDENCE_UNKNOWN,DENY_PRESTART_BLOCKED }
    enum SegmentState { WITHIN_LIMIT,LIMIT_EXCEEDED,EVIDENCE_UNKNOWN,BLOCKED,NOT_APPLICABLE }

    /** Immutable validated operation plan. Exemption must carry actual no-start stage evidence. */
    record OperationScope(String operationId,Phase phase,boolean applicable,ContentRef scopeRef,
                          Set<String> requiredFields,Set<R8Product.Stage> requiredStages,Set<String> stageOperationIds) {
        OperationScope {
            nonempty(operationId);Objects.requireNonNull(phase);Objects.requireNonNull(scopeRef);
            requiredFields=Set.copyOf(requiredFields);requiredStages=Set.copyOf(requiredStages);stageOperationIds=Set.copyOf(stageOperationIds);
        }
    }
    record OperationObservation(String operationId,R8ExecutionGuard.Outcome actual,ContentRef guardRef,
                                ContentRef noStartStageRef,List<Map<String,Object>> diagnostics) {
        OperationObservation {
            nonempty(operationId);Objects.requireNonNull(guardRef);Objects.requireNonNull(noStartStageRef);
            diagnostics=List.copyOf(diagnostics);
        }
    }
    record GateRequest(R8Policy.Grant grant,R8Budget budget,List<OperationScope> scope,List<OperationObservation> observations,
                       R8StageJournal.JournalSnapshot journal,ContentRef resourceProfile,ContentRef protocol,ContentRef wholeEvidence,
                       R8ExecutionGuard.PublicationProof actualProof) {
        GateRequest {
            Objects.requireNonNull(grant);Objects.requireNonNull(budget);
            scope=List.copyOf(scope);observations=List.copyOf(observations);
            Objects.requireNonNull(journal);Objects.requireNonNull(resourceProfile);Objects.requireNonNull(protocol);Objects.requireNonNull(wholeEvidence);
        }
    }
    static final class Gate {
        private final R8EvidenceStore store,evidenceStore;private final GateSource source;private final RunIdentity identity;
        private final ContentRef ref,whole;private final Map<String,Object> wire;
        private final Decision decision;private final boolean violation;
        private final String failureStatus,grantDigest;private final R8ExecutionGuard.PublicationProof actualProof;
        private Gate(GateSource source,R8EvidenceStore evidenceStore,ContentRef ref,ContentRef whole,Map<String,Object> wire,Decision decision,
                     boolean violation,String failureStatus,String grantDigest,R8ExecutionGuard.PublicationProof proof){
            this.source=source;this.store=source.store();this.evidenceStore=evidenceStore;this.identity=store.identity();this.ref=ref;this.whole=whole;this.wire=Map.copyOf(wire);
            this.decision=decision;this.violation=violation;this.failureStatus=failureStatus;this.grantDigest=grantDigest;this.actualProof=proof;
        }
        ContentRef ref(){return ref;} ContentRef whole(){return whole;}
        Decision decision(){return decision;} boolean resourceViolationObserved(){return violation;}
        Map<String,Object> wire(){return wire;} String failureStatus(){return failureStatus;}
        void requireAllow(R8EvidenceStore actual){
            same(store,actual,"Gate evidence store");same(identity,actual.identity(),"Gate run");
            require(decision==Decision.ALLOW_NORMAL_COMMIT&&actualProof!=null&&evidenceStore==actual,"Normal resource publication denied");
            actualProof.requireEligible();actual.verifyPresent(ref);actual.verifyPresent(whole);
        }
    }
    /** Actual source occurrence, optionally reobserved with an independent retention reader. */
    private static final class GateSource {
        private final R8EvidenceStore store,restricted;
        private final R8EvidenceStore.Reader retentionReader;
        private final Set<ContentRef> ordinaryRefs,restrictedRefs;
        private boolean restrictedUsed;
        GateSource(R8EvidenceStore store,R8EvidenceStore.Reader retentionReader,R8EvidenceStore restricted){
            this.store=Objects.requireNonNull(store);this.retentionReader=retentionReader;this.restricted=restricted;
            ordinaryRefs=Set.copyOf(store.references());restrictedRefs=restricted==null?Set.of():Set.copyOf(restricted.references());
        }
        R8EvidenceStore store(){return store;}
        R8EvidenceStore.Reader retentionReader(){return retentionReader;}
        RunIdentity identity(){return store.identity();}
        private R8EvidenceStore route(ContentRef ref){
            boolean ordinary=ordinaryRefs.contains(ref),retained=restrictedRefs.contains(ref);
            require(ordinary!=retained,"Required evidence occurrence is absent or ambiguous across registered source namespaces");
            if(retained){restrictedUsed=true;return restricted;}
            return store;
        }
        Map<String,Object> readJson(ContentRef ref){
            R8EvidenceStore actual=route(ref);
            if(actual!=store)return actual.readJson(ref);
            if(retentionReader==null)return store.readJson(ref);
            return Json.object(Json.parse(store.readRetainedMetadata(ref,retentionReader)));
        }
        void verifyPresent(ContentRef ref){
            R8EvidenceStore actual=route(ref);
            if(actual!=store){actual.verifyPresent(ref);return;}
            if(retentionReader==null)store.verifyPresent(ref);
            else store.verifyRetainedOccurrence(ref,retentionReader);
        }
    }
    private record Segment(String id,Phase phase,boolean applicable,String start,SegmentState state,
                           ContentRef evidence,List<Map<String,Object>> diagnostics) {
        Map<String,Object> wire(){return Json.obj("operation_id",id,"phase",phase.name(),
                "applicability",applicable?"APPLICABLE":"NOT_APPLICABLE","start",start,"state",state.name(),
                "guard_evidence_ref",evidence.wire(),"diagnostics",diagnostics);}
    }
    private record CheckedGuard(boolean complete,boolean violation,boolean eligible) {}
    private static AicException invalid(String reason){return new AicException("E_SCHEMA",reason);}
    private static void require(boolean result,String reason){if(!result)throw invalid(reason);}
    private static void same(Object a,Object b,String reason){require(Objects.equals(a,b),reason);}
    private static void nonempty(String v){require(v!=null&&!v.isBlank(),"Missing exact evidence identity");}
    private static String text(Map<String,Object> m,String key){return Json.text(m.get(key));}
    private static long number(Object v){return R8Budget.unsigned(v);}
    private static Map<String,Object> known(Object v){return R8GuardChannel.known(v);}
    private static Map<String,Object> na(String why){return R8GuardChannel.na(why);}
    private static Map<String,Object> unknown(String why){return R8GuardChannel.unknown(why);}
    private static Object value(Object v){Map<String,Object> m=Json.object(v);return "KNOWN".equals(m.get("state"))?m.get("value"):null;}
    private static boolean knownBoolean(Object v,boolean expected){return Boolean.valueOf(expected).equals(value(v));}
    private static long knownLong(Object v){Object actual=value(v);return actual==null?-1:number(actual);}
    private static ContentRef absent(String why){return ContentRef.notCreated(why);}
    private static ContentRef ref(Object v){return ContentRef.read(v);}
    /** DP20 Ref conversion preserves all five actual descriptor fields. */
    static ContentRef guardRef(Object v){
        R8GuardChannel.Ref r=R8GuardChannel.Ref.read(v);
        Map<String,Object> present=new LinkedHashMap<>(r.wire());present.put("availability","PRESENT");return ContentRef.read(present);
    }
    private static ContentRef knownGuardRef(Object v){Object actual=value(v);return actual==null?null:guardRef(actual);}
    private static Map<String,Object> read(R8EvidenceStore store,ContentRef ref,String asset,String definition){
        require(ref!=null&&ref.present(),"Actual required metadata absent");
        Map<String,Object> m=store.readJson(ref);R8Schema.ofAsset(asset).validate(definition,m);return m;
    }
    private static void verify(R8EvidenceStore store,ContentRef ref){require(ref!=null&&ref.present(),"Actual required referenced content absent");store.verifyPresent(ref);}
    private static Map<String,Object> read(GateSource store,ContentRef ref,String asset,String definition){
        require(ref!=null&&ref.present(),"Actual required metadata absent");
        Map<String,Object> m=store.readJson(ref);R8Schema.ofAsset(asset).validate(definition,m);return m;
    }
    private static void verify(GateSource store,ContentRef ref){require(ref!=null&&ref.present(),"Actual required referenced content absent");store.verifyPresent(ref);}
    private static boolean knownRef(GateSource store,Object v){
        ContentRef r=knownGuardRef(v);if(r==null)return false;verify(store,r);return true;
    }
    private static List<ContentRef> contentRefs(Object v){return Json.array(v).stream().map(ContentRef::read).toList();}
    private static List<ContentRef> guardRefs(Object v){return Json.array(v).stream().map(R8EvidenceManifest::guardRef).toList();}
    private static List<Map<String,Object>> objects(Object v){return Json.array(v).stream().map(Json::object).toList();}
    private static List<String> strings(Object v){return Json.array(v).stream().map(Json::text).toList();}
    private static List<Object> wires(List<ContentRef> v){return v.stream().map(x->(Object)x.wire()).toList();}
    private static Map<String,Object> diag(String code,String message,ContentRef causal,String effects){
        return Json.obj("code",code,"category","RESOURCE","stage","RESULT_COMMIT","severity","ERROR",
                "source_span",na("Resource publication condition"),"semantic_node",na("Resource publication condition"),
                "profile",unknown("Actual profile diagnosis is recorded by the gate"),"expected",na("See exact resource profile and guard evidence"),
                "actual",known(Json.obj("kind","TEXT","value",message)),"native_code",na("No specific native exit asserted"),
                "message",message,"causal_ref",causal.wire(),"effects_state",effects,
                "recovery_condition",known("Reconcile actual retained evidence; no blind retry or ordinary publication"));
    }
    private static ContentRef missing(ContentRef original,String reason){
        if(!original.present())return original;
        return ContentRef.read(Json.obj("availability","MISSING","artifact_id",original.artifactId(),"reason",reason,
                "prior_sha256",known(original.sha256()),"prior_size_bytes",known(Long.toString(original.sizeBytes())),
                "prior_media_type",known(original.mediaType()),"last_location",known(original.location())));
    }
    private static void exactProfile(GateSource store,GateRequest request){
        same(request.grant().profile(),request.budget().profile(),"Actual grant/budget profile differs");
        Map<String,Object> bytes=store.readJson(request.resourceProfile());
        R8Budget.Profile observed=R8Budget.Profile.from(bytes),approved=request.grant().profile();
        same(approved.numericLimits(),observed.numericLimits(),"Actual resource limits differ");
        same(approved.aggregateLimits(),observed.aggregateLimits(),"Actual aggregate limit differs");
        for(String field:List.of("per_stage_wall","per_stage_cpu","per_stage_memory"))
            same(approved.stageLimits(field),observed.stageLimits(field),"Actual per-stage resource limits differ");
        same(approved.streamCap(),observed.streamCap(),"Actual stream cap differs");
        same(approved.streamSeekability(),observed.streamSeekability(),"Actual stream mode differs");
        require(approved.modelCost().compareTo(observed.modelCost())==0,"Actual cost limit differs");
        verify(store,request.protocol());
        byte[] protocol=R8Product.current().asset(GUARD);
        same(Archive.sha256(protocol),request.protocol().sha256(),"Actual guard protocol bytes differ from frozen design");
        same((long)protocol.length,request.protocol().sizeBytes(),"Actual guard protocol extent differs");
    }
    private record Ratio(BigInteger numerator,BigInteger denominator) implements Comparable<Ratio> {
        Ratio {
            require(numerator.signum()>=0&&denominator.signum()>0,"Invalid actual measured rational counter");
        }
        static Ratio from(Object v){Map<String,Object> r=Json.object(v);return new Ratio(new BigInteger(text(r,"numerator")),new BigInteger(text(r,"denominator")));}
        static Ratio knownRatio(Object v){Object actual=value(v);require(actual!=null,"Required measured CPU evidence unknown");return from(actual);}
        boolean exceeds(long bound){return numerator.compareTo(BigInteger.valueOf(bound).multiply(denominator))>0;}
        @Override public int compareTo(Ratio other){return numerator.multiply(other.denominator).compareTo(other.numerator.multiply(denominator));}
    }
    private static Map<String,R8ControlInventory.Definition> requiredControls(GateRequest request,OperationScope scope){
        R8ControlInventory inventory=R8ControlInventory.from(request.grant());
        inventory.requireScope(scope.requiredFields(),scope.requiredStages());
        Map<String,R8ControlInventory.Definition> required=new LinkedHashMap<>();
        for(R8ControlInventory.Definition d:inventory.definitions()){
            if(!scope.requiredFields().contains(d.field()))continue;
            if(d.scope().startsWith("STAGE:")&&!scope.requiredStages().contains(R8Product.Stage.valueOf(d.scope().substring(6))))continue;
            required.put(d.id(),d);
        }
        require(!required.isEmpty(),"Actual accepted control population empty");return required;
    }
    private static Map<String,Object> checkBinding(GateSource store,GateRequest request,OperationScope scope,
                                                    ContentRef bindingRef,ContentRef measurementRef){
        Map<String,Object> binding=read(store,bindingRef,GUARD,"GuardBinding");
        Map<String,Object> run=store.identity().wire();
        for(String k:List.of("task_id","request_revision","run_id"))same(run.get(k),binding.get(k),"Guard binding run identity differs");
        same(scope.operationId(),text(binding,"operation_id"),"Guard binding operation differs");
        same(request.resourceProfile().wire(),guardRef(binding.get("resource_profile_ref")).wire(),"Guard resource profile differs");
        same(request.grant().authorizationDigest(),guardRef(binding.get("authorization_ref")).sha256(),"Actual guard authorization differs");
        same(request.grant().expiry(),Instant.parse(text(binding,"expires_at")),"Guard authority expiry differs");
        require(Set.of("ARMED","START_OBSERVED","TERMINATING","QUIESCENT").contains(text(binding,"state")),"Actual guard control was not armed");
        same(measurementRef.wire(),knownGuardRef(binding.get("measurement_plan_ref")).wire(),"Guard measurement binding differs");
        for(String k:List.of("executable_ref","compiler_jar_ref","host_profile_ref","target_profile_ref","resource_profile_ref",
                "authorization_ref","owner_approval_ref","privilege_scope_ref"))verify(store,guardRef(binding.get(k)));
        for(String k:List.of("meter_map_ref","runtime_ref","guard_binary_ref")){
            ContentRef r=knownGuardRef(binding.get(k));if(r!=null)verify(store,r);
        }
        Map<String,R8ControlInventory.Definition> required=requiredControls(request,scope);
        List<String> ids=strings(binding.get("required_control_ids"));
        require(ids.size()==new HashSet<>(ids).size()&&required.keySet().equals(new HashSet<>(ids)),"Required control population differs from actual accepted scope");
        Set<String> observed=new HashSet<>();
        for(Map<String,Object> p:objects(binding.get("control_proofs"))){
            R8Schema.ofAsset(GUARD).validate("ControlProof",p);
            String id=text(p,"control_id");R8ControlInventory.Definition d=required.get(id);
            require(d!=null&&observed.add(id),"Missing or duplicate exact control");
            same(List.of(d.field()),strings(p.get("resource_fields")),"Control resource field differs");
            same(d.layer(),text(p,"layer"),"Control layer differs");same(scope.operationId(),text(p,"required_operation"),"Control operation differs");
            same(d.metric(),text(p,"metric_id"),"Control metric differs");same(d.scope(),text(p,"metric_scope"),"Control scope differs");
            same(d.limit(),number(p.get("limit")),"Control bound differs");same(d.unit(),text(p,"unit"),"Control unit differs");
            same(d.mode(),text(p,"mode"),"Control mode differs");same("ESTABLISHED",text(p,"proof_state"),"Actual control proof not established");
            require(value(p.get("actual_control_id"))!=null&&knownRef(store,p.get("configuration_readback_ref")),"Actual control identity/readback missing");
            List<ContentRef> proofRefs=guardRefs(p.get("proof_refs"));require(!proofRefs.isEmpty(),"Actual proof refs absent");for(ContentRef r:proofRefs)verify(store,r);
            if(d.mode().equals("OS_ENFORCED_MEASURED")){
                require(knownRef(store,p.get("domain_membership_ref"))&&knownRef(store,p.get("actual_os_control_ref"))
                        &&knownRef(store,p.get("stop_capability_ref")),"Actual host membership/control/stop evidence absent");
                same(measurementRef.wire(),knownGuardRef(p.get("measurement_plan_ref")).wire(),"Host control measurement differs");
            }
        }
        same(required.keySet(),observed,"Required applied control evidence incomplete");
        Map<String,Object> measurement=read(store,measurementRef,GUARD,"MeasurementPlan");
        same(run.get("run_id"),measurement.get("run_id"),"Actual measurement run differs");
        same(request.resourceProfile().wire(),guardRef(measurement.get("resource_profile_ref")).wire(),"Actual measured resource profile differs");
        same(binding.get("host_profile_ref"),measurement.get("host_profile_ref"),"Measured host profile differs");
        same("READY",measurement.get("state"),"Actual measurement plan not ready");
        for(String k:List.of("host_profile_ref","resource_profile_ref","guard_binary_ref","actual_host_control_ref","control_readback_ref",
                "cpu_metric_ref","rss_metric_ref","clock_ref","domain_scope_ref","membership_proof_ref","stop_capability_ref"))verify(store,guardRef(measurement.get(k)));
        Map<String,Object> armed=store.readJson(guardRef(measurement.get("actual_host_control_ref")));
        require(Boolean.FALSE.equals(armed.get("payloadReleased"))||Boolean.TRUE.equals(armed.get("suspended_before_resume")),
                "Actual initial pre-resume control observation absent");
        Object initial=armed.get("initialMeasurement");if(!(initial instanceof Map<?,?>))initial=armed.get("initial_measurement");
        if(!(initial instanceof Map<?,?>))initial=armed.get("initial_parent_sample");
        Map<String,Object> metric=Json.object(initial);
        require(!metric.isEmpty(),"Actual initial resource measurement absent");
        same(metric,store.readJson(guardRef(measurement.get("cpu_metric_ref"))),"Initial CPU source not actual armed observation");
        same(metric,store.readJson(guardRef(measurement.get("rss_metric_ref"))),"Initial RSS source not actual armed observation");
        require(metric.get("membershipBefore") instanceof Map<?,?>&&Objects.equals(metric.get("membershipBefore"),metric.get("membershipAfter")),
                "Actual pre-resume initial membership unstable");
        long initialStart=number(metric.get("sweepStartedNs")),initialEnd=number(metric.get("sweepCompletedNs"));
        require(initialEnd>=initialStart&&initialEnd-initialStart<=MAX_SWEEP,"Actual pre-resume initial measurement sweep incomplete");
        R8Schema.ofAsset(GUARD).validate("MonitorPolicy",measurement.get("policy"));return binding;
    }
    private static boolean checkEvents(GateSource store,Map<String,Object> observation,Map<String,Object> binding){
        Set<String> required=Set.of("VERIFY_IDENTITY","AUTHORIZE","CONTROL_READBACK","ARM","START_OBSERVED","TERM_OBSERVED");
        Set<String> actual=new HashSet<>();long previous=-1;
        for(Map<String,Object> e:objects(observation.get("events"))){
            R8Schema.ofAsset(GUARD).validate("AdmissionEvent",e);same(binding.get("binding_id"),e.get("binding_id"),"Admission event binding differs");
            long seq=number(e.get("event_seq"));if(seq<=previous)return false;previous=seq;
            List<ContentRef> refs=guardRefs(e.get("evidence_refs"));for(ContentRef r:refs)verify(store,r);
            if("PASS".equals(e.get("state"))&&!refs.isEmpty()&&value(e.get("observed_at"))!=null)actual.add(text(e,"event_kind"));
        }
        return actual.containsAll(required);
    }
    private record SampleCheck(boolean complete,boolean violation){}
    private static SampleCheck checkSamples(GateSource store,GateRequest request,Map<String,Object> binding,ContentRef plan,List<ContentRef> samples){
        boolean complete=!samples.isEmpty(),violation=false;long priorStart=-1,previousSeq=-1;
        Map<String,Ratio> cumulative=new HashMap<>();R8Budget.Profile profile=request.budget().profile();
        Set<ContentRef> distinct=new HashSet<>();
        for(ContentRef r:samples){
            if(!distinct.add(r)){complete=false;continue;}
            Map<String,Object>s=read(store,r,GUARD,"OSResourceSample");
            same(binding.get("binding_id"),s.get("binding_id"),"Sample binding differs");same(plan.wire(),guardRef(s.get("plan_ref")).wire(),"Sample measurement plan differs");
            long seq=number(s.get("sample_seq")),start=number(s.get("started_mono_ns")),end=knownLong(s.get("completed_mono_ns"));
            if(previousSeq>=0&&seq!=previousSeq+1||priorStart>=0&&(start<priorStart||start-priorStart>MAX_GAP))complete=false;
            previousSeq=seq;priorStart=start;complete&=end>=start&&end-start<=MAX_SWEEP&&"ACCEPTED".equals(s.get("sample_state"));
            ContentRef breach=knownGuardRef(s.get("known_violations_ref"));
            if(breach!=null){verify(store,breach);violation=true;}
            ContentRef before=knownGuardRef(s.get("membership_before_ref")),after=knownGuardRef(s.get("membership_after_ref"));
            if(before==null||after==null){complete=false;continue;}
            Map<String,Object> census=Json.object(store.readJson(before).get("members"));
            if(!census.equals(Json.object(store.readJson(after).get("members"))))complete=false;
            Map<String,Long> residents=new HashMap<>();Map<String,String> groupsByMember=new HashMap<>();Set<String> pids=new HashSet<>();
            for(Map<String,Object> m:objects(s.get("members"))){
                String id=text(m,"member_id"),pid=text(m,"process_id"),g=text(m,"group");
                long observed=knownLong(m.get("observed_mono_ns")),rss=knownLong(m.get("resident_bytes"));
                if(!pids.add(pid)||residents.putIfAbsent(id,rss)!=null||rss<0||observed<start||observed>end||!"KNOWN".equals(m.get("state")))complete=false;
                groupsByMember.put(id,g);Object member=census.get(pid);
                if(member instanceof Map<?,?> map){
                    if(!Objects.equals(map.get("group"),g)||!Objects.equals(String.valueOf(map.get("generation")),m.get("generation")))complete=false;
                }else if(!Objects.equals(member,g))complete=false;
                if(!knownRef(store,m.get("membership_ref")))complete=false;
                boolean residentSource=false;
                for(Map<String,Object> metric:objects(m.get("raw_metrics"))){
                    long n=knownLong(metric.get("raw_value")),at=knownLong(metric.get("observed_mono_ns"));
                    if(n<0)continue;
                    if(!knownRef(store,metric.get("source_ref"))||at<start||at>end)complete=false;
                    String metricName=text(metric,"name"),unit=text(metric,"raw_unit");
                    if(Set.of("WorkingSetSize","pti_resident_size","Rss").contains(metricName)){
                        long residentValue=unit.equals("bytes")?n:unit.equals("kB (1024 bytes)")?Math.multiplyExact(n,1024L):-1;
                        residentSource|=residentValue==rss;
                    }
                }
                if(!residentSource)complete=false;
            }
            if(!pids.equals(census.keySet()))complete=false;
            Set<String> seenGroups=new HashSet<>();String stageName=null;
            for(Map<String,Object> g:objects(s.get("groups"))){
                String name=text(g,"group"),stage=text(g,"stage_id");if(!seenGroups.add(name))complete=false;
                if(stageName==null)stageName=stage;else if(!stageName.equals(stage))complete=false;
                List<String> memberIds=strings(g.get("member_ids"));Set<String> expected=new HashSet<>();
                for(Map.Entry<String,String> member:groupsByMember.entrySet())if(name.equals("WHOLE_RUN")||name.equals(member.getValue()))expected.add(member.getKey());
                if(memberIds.size()!=new HashSet<>(memberIds).size()||!expected.equals(new HashSet<>(memberIds)))complete=false;
                long sum=0;for(String id:expected){long resident=residents.getOrDefault(id,-1L);if(resident<0)complete=false;else sum=Math.addExact(sum,resident);}
                long rss=knownLong(g.get("rss_sum_bytes")),wall=knownLong(g.get("wall_elapsed_ms"));
                if(rss!=sum||wall<0||!"COMPLETE".equals(g.get("status"))||!knownRef(store,g.get("raw_accounting_ref")))complete=false;
                boolean whole=name.equals("WHOLE_RUN"),compiler=name.equals("COMPILER");
                long cpuCap=whole?profile.aggregate("cpu_ms"):profile.cap(compiler?"compile_cpu_time":"native_cpu_time");
                long rssCap=whole?profile.aggregate("memory_bytes"):profile.cap(compiler?"compile_peak_memory":"native_memory");
                long wallCap=whole?profile.aggregate("wall_ms"):profile.cap(compiler?"compile_wall_time":"native_wall_time");
                same(cpuCap,number(g.get("cpu_limit_ms")),"Sample CPU cap differs");same(rssCap,number(g.get("rss_limit_bytes")),"Sample RSS cap differs");
                Ratio cpu=Ratio.knownRatio(g.get("cpu_total_ns"));Ratio old=cumulative.put(name,cpu);if(old!=null&&cpu.compareTo(old)<0)complete=false;
                violation|=cpu.exceeds(Math.multiplyExact(cpuCap,1_000_000L))||rss>rssCap||wall>wallCap;
                if(!"NOT_APPLICABLE".equals(stage)){
                    R8Product.Stage stageId=R8Product.Stage.valueOf(stage);
                    Ratio delta=Ratio.knownRatio(g.get("stage_cpu_delta_ns"));
                    if(name.equals(stageId==R8Product.Stage.EXECUTE?"NATIVE":"COMPILER"))
                        violation|=delta.exceeds(Math.multiplyExact(profile.stageCap("per_stage_cpu",stageId),1_000_000L))||rss>profile.stageCap("per_stage_memory",stageId);
                }else if(!"NOT_APPLICABLE".equals(Json.object(g.get("stage_cpu_delta_ns")).get("state")))complete=false;
            }
            if(!seenGroups.contains("WHOLE_RUN")||profile.numericLimits().containsKey("compile_cpu_time")&&!seenGroups.contains("COMPILER")
                    ||profile.numericLimits().containsKey("native_cpu_time")&&!seenGroups.contains("NATIVE"))complete=false;
        }
        return new SampleCheck(complete,violation);
    }
    private static SampleCheck checkStop(GateSource store,Map<String,Object> binding,ContentRef stop){
        Map<String,Object> s=read(store,stop,GUARD,"StopObservation");same(binding.get("binding_id"),s.get("binding_id"),"Stop binding differs");
        boolean complete="CONFIRMED".equals(s.get("quiescence_state"))&&!"UNKNOWN".equals(s.get("protocol_timing_state"));
        for(ContentRef r:guardRefs(s.get("member_stop_refs")))verify(store,r);
        complete&=!guardRefs(s.get("member_stop_refs")).isEmpty()&&knownRef(store,s.get("final_membership_ref"))
                &&knownRef(store,s.get("final_cpu_accounting_ref"))&&knownRef(store,s.get("effect_observation_ref"));
        long detected=knownLong(s.get("detected_mono_ns")),gate=knownLong(s.get("gate_closed_mono_ns")),requested=knownLong(s.get("stop_requested_mono_ns")),
                returned=knownLong(s.get("stop_returned_mono_ns")),quiet=knownLong(s.get("quiescence_mono_ns"));
        boolean timed=detected>=0&&requested>=detected&&gate>=0&&gate<=returned&&returned>=requested&&quiet>=returned;
        complete&=timed&&value(s.get("stop_request_result"))!=null;
        boolean violation="VIOLATION".equals(s.get("protocol_timing_state"))
                ||timed&&(requested-detected>100_000_000L||quiet-requested>5_000_000_000L);
        return new SampleCheck(complete,violation);
    }
    private static CheckedGuard checkGuard(GateSource store,GateRequest request,OperationScope scope,ContentRef evidence,
                                            R8ExecutionGuard.Outcome actual,boolean whole){
        Map<String,Object> raw=store.readJson(evidence),observation=null;
        ContentRef finalRef=evidence;
        if("AIC.ExecutionGuardObservation/2".equals(raw.get("schema"))){
            R8Schema.ofAsset(GUARD).validate("ExecutionGuardObservation",raw);observation=raw;
            finalRef=knownGuardRef(raw.get("final_resource_evidence_ref"));
            require(finalRef!=null,"Actual final resource observation absent");
        }
        Map<String,Object> f=read(store,finalRef,GUARD,"FinalResourceEvidence");
        ContentRef bindingRef=guardRef(f.get("binding_ref")),plan=guardRef(f.get("measurement_plan_ref"));
        Map<String,Object> binding=checkBinding(store,request,scope,bindingRef,plan);
        boolean violation=knownBoolean(f.get("resource_violation_observed"),true);
        boolean complete="COMPLETE".equals(f.get("required_evidence_state"))&&knownBoolean(f.get("payload_quiescent"),true)
                &&value(f.get("resource_violation_observed")) instanceof Boolean;
        if(observation!=null){
            same(bindingRef.wire(),guardRef(observation.get("binding_ref")).wire(),"Execution observation binding differs");
            complete&=checkEvents(store,observation,binding)&&!"UNKNOWN".equals(observation.get("result_state"))
                    &&knownRef(store,observation.get("remaining_members_ref"))&&value(observation.get("termination_observed_at"))!=null;
            verify(store,guardRef(observation.get("resource_ledger_ref")));
        }
        SampleCheck sampled=checkSamples(store,request,binding,plan,guardRefs(f.get("sample_refs")));
        complete&=sampled.complete();violation|=sampled.violation();
        complete&=knownRef(store,f.get("final_group_accounting_ref"))&&knownRef(store,f.get("actor_lifecycle_ref"))
                &&knownRef(store,f.get("managed_ledger_ref"));
        List<ContentRef> effects=guardRefs(f.get("isolation_effect_refs"));complete&=!effects.isEmpty();for(ContentRef r:effects)verify(store,r);
        ContentRef stop=knownGuardRef(f.get("stop_observation_ref"));
        if(stop!=null){SampleCheck checked=checkStop(store,binding,stop);complete&=checked.complete();violation|=checked.violation();}
        else if(violation||"UNKNOWN".equals(Json.object(f.get("stop_observation_ref")).get("state")))complete=false;
        if(actual!=null){
            same(scope.operationId(),actual.operationId(),"Actual provider outcome operation differs");
            same(store.identity().wire().get("run_id"),actual.runId(),"Actual provider outcome run differs");
            complete&=actual.started()&&actual.status()!=R8ExecutionGuard.Status.UNKNOWN&&actual.stop()!=null
                    &&actual.stop().complete()&&actual.stop().quiescent()&&!actual.samples().isEmpty();
            violation|=actual.status()==R8ExecutionGuard.Status.LIMIT_EXCEEDED||Boolean.TRUE.equals(actual.evidence().get("observed_resource_violation"));
        }
        if(whole){
            R8ExecutionGuard.PublicationProof proof=request.actualProof();
            R8ExecutionGuard.WholeRun actualWhole=proof==null?null:proof.wholeRun();
            complete&=actualWhole!=null&&actualWhole.complete()&&actualWhole.quiescent();
            if(actualWhole!=null){
                same(store.identity().wire().get("run_id"),actualWhole.runId(),"Actual whole-run identity differs");
                Map<String,Object> accounting=store.readJson(knownGuardRef(f.get("final_group_accounting_ref")));
                same(actualWhole.runId(),accounting.get("run_id"),"Final accounting run differs");
                same(actualWhole.cpuMs(),number(accounting.get("cpu_ms")),"Whole-run CPU evidence differs");
                same(actualWhole.peakRssBytes(),number(accounting.get("peak_rss_bytes")),"Whole-run RSS evidence differs");
                require(Boolean.TRUE.equals(accounting.get("complete"))&&Boolean.TRUE.equals(accounting.get("quiescent")),"Final accounting incomplete");
                violation|=actualWhole.violation()||actualWhole.cpuMs()>request.budget().profile().aggregate("cpu_ms")
                        ||actualWhole.peakRssBytes()>request.budget().profile().aggregate("memory_bytes");
            }
        }
        String status=text(f,"resource_result");
        if(violation&&!status.equals("FAIL")||!violation&&status.equals("FAIL"))complete=false;
        boolean eligible=complete&&!violation&&"PASS".equals(status)&&Boolean.TRUE.equals(f.get("normal_publication_eligible"));
        return new CheckedGuard(complete,violation,eligible);
    }
    private static boolean noStart(GateSource store,OperationScope scope,ContentRef proof){
        if(!proof.present())return false;
        Map<String,Object> stage=read(store,proof,D19,"StageRecord");
        same(store.identity().wire(),stage.get("identity"),"No-start evidence run differs");
        if(!scope.stageOperationIds().contains(text(stage,"operation_id"))&&!scope.operationId().equals(text(stage,"operation_id")))return false;
        return Set.of("NOT_RUN","NOT_APPLICABLE","BLOCKED","REJECTED","CONFLICT","UNSUPPORTED").contains(text(stage,"status"))
                &&value(stage.get("started_at"))==null;
    }
    private static ContentRef observedRef(GateSource store,ContentRef source){
        if(!source.present())return source;
        try{store.verifyPresent(source);return source;}catch(RuntimeException e){return missing(source,"Actual required evidence inaccessible or changed");}
    }
    private static boolean currentOutcome(GateSource store,OperationObservation observation){
        R8ExecutionGuard.Outcome actual=observation.actual();
        return actual!=null&&actual.runId().equals(store.identity().runId())&&actual.operationId().equals(observation.operationId());
    }
    private static boolean actualLimit(R8ExecutionGuard.Outcome actual){
        return actual.status()==R8ExecutionGuard.Status.LIMIT_EXCEEDED||Boolean.TRUE.equals(actual.evidence().get("observed_resource_violation"));
    }
    private static boolean currentBinding(GateSource store,GateRequest request,OperationScope scope,Map<String,Object> binding){
        Map<String,Object> run=store.identity().wire();
        for(String key:List.of("task_id","request_revision","run_id"))if(!Objects.equals(run.get(key),binding.get(key)))return false;
        return scope.operationId().equals(binding.get("operation_id"))&&request.resourceProfile().equals(guardRef(binding.get("resource_profile_ref")))
                &&request.grant().authorizationDigest().equals(guardRef(binding.get("authorization_ref")).sha256());
    }
    private static boolean observedGuardViolation(GateSource store,GateRequest request,OperationScope scope,ContentRef guard){
        if(!guard.present())return false;
        try{
            Map<String,Object> record=store.readJson(guard);
            if("AIC.ExecutionGuardObservation/2".equals(record.get("schema"))){
                R8Schema.ofAsset(GUARD).validate("ExecutionGuardObservation",record);
                ContentRef ref=knownGuardRef(record.get("final_resource_evidence_ref"));
                if(ref==null)return false;
                record=read(store,ref,GUARD,"FinalResourceEvidence");
            }else R8Schema.ofAsset(GUARD).validate("FinalResourceEvidence",record);
            Map<String,Object> binding=read(store,guardRef(record.get("binding_ref")),GUARD,"GuardBinding");
            return currentBinding(store,request,scope,binding)&&knownBoolean(record.get("resource_violation_observed"),true);
        }catch(RuntimeException unavailable){return false;}
    }
    private static Segment evaluateSegment(GateSource store,GateRequest request,OperationScope scope,OperationObservation observation){
        List<Map<String,Object>> diagnostics=new ArrayList<>();if(observation!=null)diagnostics.addAll(observation.diagnostics());
        ContentRef guard=observation==null?absent("No actual guard observation"):observedRef(store,observation.guardRef());
        R8ExecutionGuard.Outcome outcome=observation==null?null:observation.actual();
        boolean started=outcome!=null&&outcome.started();
        boolean sameOutcome=observation!=null&&currentOutcome(store,observation);
        boolean actualLimit=sameOutcome&&actualLimit(outcome)||observedGuardViolation(store,request,scope,guard);
        boolean scopeKnown=scope.scopeRef().present()&&observedRef(store,scope.scopeRef()).present();
        if(!scope.applicable()&&!started&&scopeKnown){
            try{if(observation!=null&&noStart(store,scope,observation.noStartStageRef()))
                return new Segment(scope.operationId(),scope.phase(),false,"NOT_STARTED",SegmentState.NOT_APPLICABLE,guard,diagnostics);}
            catch(RuntimeException ignored){/* missing no-start proof is unknown */}
        }
        if(scope.applicable()&&!started&&scopeKnown){
            boolean actualUnstarted=sameOutcome&&outcome.status()==R8ExecutionGuard.Status.BLOCKED;
            try{actualUnstarted|=observation!=null&&noStart(store,scope,observation.noStartStageRef());}
            catch(RuntimeException ignored){/* no inferred unstarted control */}
            if(actualUnstarted){
                diagnostics.add(diag("E_ENFORCEMENT_UNAVAILABLE","Required actual guard did not start",guard,"NO_EFFECT"));
                return new Segment(scope.operationId(),scope.phase(),true,"NOT_STARTED",SegmentState.BLOCKED,guard,diagnostics);
            }
        }
        if(started&&scopeKnown&&scope.applicable()&&outcome.runId().equals(store.identity().wire().get("run_id"))
                &&outcome.operationId().equals(scope.operationId())&&guard.present()){
            try{
                CheckedGuard checked=checkGuard(store,request,scope,guard,outcome,false);
                if(checked.complete()){
                    if(checked.violation()||actualLimit){
                        diagnostics.add(diag("E_LIMIT","Actual controlled operation resource limit observed",guard,"OBSERVED"));
                        return new Segment(scope.operationId(),scope.phase(),true,"STARTED",SegmentState.LIMIT_EXCEEDED,guard,diagnostics);
                    }
                    return new Segment(scope.operationId(),scope.phase(),true,"STARTED",SegmentState.WITHIN_LIMIT,guard,diagnostics);
                }
            }catch(RuntimeException e){diagnostics.add(diag("E_ENFORCEMENT_UNAVAILABLE","Actual guard proof is incomplete or inconsistent for "+scope.operationId(),guard,"UNKNOWN"));}
        }
        if(actualLimit)diagnostics.add(diag("E_LIMIT","Known actual cap breach retained with incomplete evidence",guard,"OBSERVED"));
        diagnostics.add(diag("E_ENFORCEMENT_UNAVAILABLE","Required actual guard observation or scope proof incomplete",guard,"UNKNOWN"));
        return new Segment(scope.operationId(),scope.phase(),true,started?"STARTED":"UNKNOWN",SegmentState.EVIDENCE_UNKNOWN,guard,diagnostics);
    }
    private static Phase actualPhase(OperationObservation o){
        return o.actual()!=null&&o.actual().domain()==R8ExecutionGuard.Domain.NATIVE?Phase.NATIVE:Phase.COMPILE;
    }
    private static boolean completeControlScope(Collection<OperationScope> scopes){
        Set<String> admitted=new HashSet<>();Set<R8Product.Stage> stages=EnumSet.noneOf(R8Product.Stage.class);
        for(OperationScope s:scopes)if(s.applicable()){admitted.addAll(s.requiredFields());stages.addAll(s.requiredStages());}
        Set<String> required=new HashSet<>(Set.of("id","version","approval_ref","allowed_ops","filesystem_roots","authorization_expiry",
                "aggregate_stage_budgets","process_tree_limit","child_count","compile_cpu_time","compile_peak_memory","compile_wall_time",
                "aggregate_input_bytes","per_file_bytes","stream_seekability_and_byte_cap","artifact_bytes","total_artifact_bytes",
                "filesystem_write_bytes","per_path_file_count","total_file_count","stdout_bytes","stderr_bytes","io_bytes","commit_start_deadline"));
        if(!Collections.disjoint(stages,Set.of(R8Product.Stage.PARSE_VALIDATE,R8Product.Stage.EDIT_CHECK,R8Product.Stage.LOWER,R8Product.Stage.ENCODE,R8Product.Stage.OBJECT_WRITE)))
            required.addAll(Set.of("record_count","parse_depth","max_identifiers","max_modules","max_functions","max_blocks","max_nodes","max_constants","max_types"));
        if(!Collections.disjoint(stages,Set.of(R8Product.Stage.MODEL_PREPARE,R8Product.Stage.MODEL_INVOKE,R8Product.Stage.EXTRACT)))
            required.addAll(Set.of("model_logical_attempts","model_physical_requests","model_input_tokens","model_output_tokens","model_wall_time",
                    "network_in_bytes","network_out_bytes","network_request_count","model_cost"));
        if(stages.contains(R8Product.Stage.EXECUTE))required.addAll(Set.of("native_cpu_time","native_memory","native_wall_time","native_steps",
                "native_heap","native_stack_depth","native_threads"));
        if(!stages.isEmpty())required.addAll(Set.of("per_stage_cpu","per_stage_memory","per_stage_wall"));
        return admitted.containsAll(required);
    }
    static Gate evaluate(R8EvidenceStore store,GateRequest request){
        return evaluate(store,request,null,null);
    }
    /** Restricted retention uses a separate authorized writer and optional independent source reader. */
    static Gate evaluate(R8EvidenceStore source,GateRequest request,R8EvidenceStore restricted,R8EvidenceStore.Reader retentionReader){
        Objects.requireNonNull(source);Objects.requireNonNull(request);
        if(restricted!=null)requireRestricted(source,restricted);
        GateSource store=new GateSource(source,retentionReader,restricted);
        Map<String,OperationScope> planned=new LinkedHashMap<>();Map<String,OperationObservation> observed=new LinkedHashMap<>();
        List<Map<String,Object>> diagnostics=new ArrayList<>();boolean gap=request.journal().poisoned(),violation=request.budget().limitViolated();
        boolean exactProfile=true;
        try{exactProfile(store,request);}catch(RuntimeException unavailable){
            exactProfile=false;gap=true;diagnostics.add(diag("E_ENFORCEMENT_UNAVAILABLE","Actual profile or protocol verification unavailable",observedRef(store,request.resourceProfile()),"UNKNOWN"));
        }
        if(!store.identity().equals(request.journal().identity())){
            gap=true;diagnostics.add(diag("E_SCHEMA","Actual stage graph run differs",absent("Matching stage graph unavailable"),"UNKNOWN"));
        }
        for(OperationScope s:request.scope()){
            if(planned.putIfAbsent(s.operationId(),s)!=null){gap=true;diagnostics.add(diag("E_SCHEMA","Duplicate required operation scope "+s.operationId(),observedRef(store,s.scopeRef()),"UNKNOWN"));}
        }
        for(OperationObservation o:request.observations()){
            if(observed.putIfAbsent(o.operationId(),o)!=null){gap=true;diagnostics.add(diag("E_SCHEMA","Duplicate actual operation observation "+o.operationId(),observedRef(store,o.guardRef()),"UNKNOWN"));}
            if(o.actual()!=null){
                if(currentOutcome(store,o))violation|=actualLimit(o.actual());else gap=true;
            }
        }
        Map<String,R8Product.Stage> stageIds=new HashMap<>();
        for(R8StageJournal.StageView stage:request.journal().stages()){
            String id=stage.operation().operationId();
            if(stageIds.putIfAbsent(id,stage.operation().stage())!=null){gap=true;continue;}
            if(!stage.latestStageRef().present())continue;
            try{
                Map<String,Object> record=read(store,stage.latestStageRef(),D19,"StageRecord");
                if(value(record.get("started_at"))!=null&&planned.values().stream().noneMatch(p->p.applicable()
                        &&p.stageOperationIds().contains(id)&&p.requiredStages().contains(stage.operation().stage())))gap=true;
                if(Set.of("READY","RUNNING").contains(stage.status().name())&&stage.operation().stage()!=R8Product.Stage.RESULT_COMMIT)gap=true;
            }catch(RuntimeException e){gap=true;}
        }
        for(OperationScope p:planned.values())for(String id:p.stageOperationIds())
            if(stageIds.get(id)==null||!p.requiredStages().contains(stageIds.get(id)))gap=true;
        if(!completeControlScope(planned.values())){
            gap=true;diagnostics.add(diag("E_ENFORCEMENT_UNAVAILABLE","Actual accepted run control field population is incomplete",request.resourceProfile(),"UNKNOWN"));
        }
        List<Segment> segments=new ArrayList<>();Set<String> requiredIds=new LinkedHashSet<>();
        for(OperationScope p:planned.values()){
            Segment s=evaluateSegment(store,request,p,observed.get(p.operationId()));
            segments.add(s);diagnostics.addAll(s.diagnostics());
            if(s.applicable())requiredIds.add(s.id());
            gap|=s.state()==SegmentState.EVIDENCE_UNKNOWN;violation|=s.state()==SegmentState.LIMIT_EXCEEDED;
            violation|=observedGuardViolation(store,request,p,s.evidence());
        }
        for(OperationObservation o:observed.values())if(!planned.containsKey(o.operationId())){
            ContentRef evidence=observedRef(store,o.guardRef());
            Map<String,Object>d=diag("E_SCHEMA","Actual operation absent from accepted scope "+o.operationId(),evidence,"UNKNOWN");
            segments.add(new Segment(o.operationId(),actualPhase(o),true,o.actual()!=null&&o.actual().started()?"STARTED":"UNKNOWN",
                    SegmentState.EVIDENCE_UNKNOWN,evidence,List.of(d)));diagnostics.add(d);requiredIds.add(o.operationId());gap=true;
        }
        boolean started=segments.stream().anyMatch(s->s.start().equals("STARTED"));
        boolean blocked=segments.stream().anyMatch(s->s.state()==SegmentState.BLOCKED);
        if(requiredIds.isEmpty()){
            gap=true;diagnostics.add(diag("E_ENFORCEMENT_UNAVAILABLE","Actual required resource operation population unavailable",absent("Accepted required scope unavailable"),"UNKNOWN"));
        }
        R8ExecutionGuard.PublicationProof proof=request.actualProof();
        if(proof!=null){
            if(!Objects.equals(store.identity().wire().get("run_id"),proof.runId())){gap=true;proof=null;}
            else{
                violation|=proof.status()==R8ExecutionGuard.Status.LIMIT_EXCEEDED||Boolean.TRUE.equals(proof.evidence().get("known_resource_violation"));
                Set<String> providerIds=new HashSet<>(proof.evidence().keySet());providerIds.remove("whole_run");providerIds.remove("known_resource_violation");
                Set<String> actualOutcomes=new HashSet<>();for(OperationObservation o:observed.values())if(currentOutcome(store,o))actualOutcomes.add(o.operationId());
                if(!providerIds.equals(actualOutcomes))gap=true;
            }
        }
        ContentRef whole=observedRef(store,request.wholeEvidence());boolean eligible=false;
        if(started){
            try{
                require(whole.present(),"Actual whole-run final resource evidence absent");
                Map<String,Object> f=read(store,whole,GUARD,"FinalResourceEvidence");
                Map<String,Object>b=read(store,guardRef(f.get("binding_ref")),GUARD,"GuardBinding");
                OperationScope p=planned.get(text(b,"operation_id"));require(p!=null&&p.applicable(),"Whole-run binding absent from required population");
                require(currentBinding(store,request,p,b),"Actual whole-run evidence identity differs");
                violation|=knownBoolean(f.get("resource_violation_observed"),true);
                CheckedGuard checked=checkGuard(store,request,p,whole,observed.containsKey(p.operationId())?observed.get(p.operationId()).actual():null,true);
                gap|=!checked.complete();violation|=checked.violation();eligible=checked.eligible();
            }catch(RuntimeException e){gap=true;diagnostics.add(diag("E_ENFORCEMENT_UNAVAILABLE","Actual required whole-run evidence incomplete",whole,"UNKNOWN"));}
            gap|=proof==null||proof.status()==R8ExecutionGuard.Status.UNKNOWN||!request.budget().evidenceComplete();
        }
        Decision decision;
        if(gap||started&&proof!=null&&!violation&&!blocked&&(!eligible||proof.status()!=R8ExecutionGuard.Status.COMPLETE))decision=Decision.DENY_EVIDENCE_UNKNOWN;
        else if(violation)decision=Decision.DENY_RESOURCE_LIMIT;
        else if(blocked||!started)decision=Decision.DENY_PRESTART_BLOCKED;
        else if(eligible&&proof!=null&&proof.status()==R8ExecutionGuard.Status.COMPLETE)decision=Decision.ALLOW_NORMAL_COMMIT;
        else decision=Decision.DENY_EVIDENCE_UNKNOWN;
        String failureStatus=switch(decision){
            case ALLOW_NORMAL_COMMIT->null;
            case DENY_PRESTART_BLOCKED->"BLOCKED";
            case DENY_EVIDENCE_UNKNOWN->"UNKNOWN";
            case DENY_RESOURCE_LIMIT->{
                List<Segment> exceeded=segments.stream().filter(s->s.state()==SegmentState.LIMIT_EXCEEDED).toList();
                if(!exceeded.isEmpty())yield exceeded.get(0).phase()==Phase.NATIVE?"FAILED_EXECUTION":"FAILED_BUILD";
                Set<String> phase=new HashSet<>();for(Segment s:segments)if(s.start().equals("STARTED"))phase.add(s.phase()==Phase.NATIVE?"FAILED_EXECUTION":"FAILED_BUILD");
                yield phase.size()==1?phase.iterator().next():null;
            }
        };
        if(decision==Decision.DENY_RESOURCE_LIMIT&&failureStatus==null){
            decision=Decision.DENY_EVIDENCE_UNKNOWN;failureStatus="UNKNOWN";
            diagnostics.add(diag("E_ENFORCEMENT_UNAVAILABLE","Observed limit retained but exact failing resource phase unavailable",whole,"UNKNOWN"));
        }
        ContentRef profile=observedRef(store,request.resourceProfile()),protocol=observedRef(store,request.protocol());
        if(decision==Decision.ALLOW_NORMAL_COMMIT&&(!profile.present()||!protocol.present()||store.restrictedUsed)){
            decision=Decision.DENY_EVIDENCE_UNKNOWN;failureStatus="UNKNOWN";
            diagnostics.add(diag("E_ENFORCEMENT_UNAVAILABLE","Required ordinary resource evidence is unavailable in its normal publication namespace",profile,"UNKNOWN"));
        }
        if(decision!=Decision.ALLOW_NORMAL_COMMIT&&diagnostics.isEmpty())
            diagnostics.add(diag(decision==Decision.DENY_RESOURCE_LIMIT?"E_LIMIT":"E_ENFORCEMENT_UNAVAILABLE","Resource publication gate denied",whole,started?"UNKNOWN":"NO_EFFECT"));
        if(violation&&diagnostics.stream().noneMatch(d->"E_LIMIT".equals(d.get("code"))))
            diagnostics.add(diag("E_LIMIT","Actual observed resource limit breach retained",whole,"OBSERVED"));
        Map<String,Object> body=Json.obj("schema","AIC.ResourcePublicationGate/1","identity",store.identity().wire(),
                "resource_profile_ref",profile.wire(),"host_guard_protocol_ref",protocol.wire(),
                "required_operation_ids",List.copyOf(requiredIds),"segments",segments.stream().map(Segment::wire).toList(),
                "whole_run_evidence_ref",whole.wire(),"resource_violation_observed",violation,"decision",decision.name(),
                "diagnostics",List.copyOf(diagnostics),"observed_at",known(Instant.now().toString()));
        R8EvidenceStore writer=decision==Decision.ALLOW_NORMAL_COMMIT?source:restricted;
        ContentRef gate=absent("Actual resource gate evidence could not be retained under an approved writer");
        if(writer!=null&&exactProfile&&profile.present()&&protocol.present()&&!requiredIds.isEmpty()){
            try{gate=writer.putJson("resource-publication-gate",RESOURCE,"Gate",body);}
            catch(RuntimeException retentionFailure){
                if(decision==Decision.ALLOW_NORMAL_COMMIT){
                    decision=Decision.DENY_EVIDENCE_UNKNOWN;failureStatus="UNKNOWN";
                    violation|=request.budget().limitViolated();
                    diagnostics.add(diag("E_ENFORCEMENT_UNAVAILABLE","Actual positive gate cannot be retained before ordinary publication",whole,"UNKNOWN"));
                    body.put("decision",decision.name());body.put("resource_violation_observed",violation);body.put("diagnostics",List.copyOf(diagnostics));
                    writer=restricted;
                    if(writer!=null)try{gate=writer.putJson("resource-publication-gate",RESOURCE,"Gate",body);}
                    catch(RuntimeException unavailable){/* actual denied status survives retention failure */}
                }
            }
        }
        if(decision==Decision.ALLOW_NORMAL_COMMIT)require(gate.present(),"Positive gate requires actual retained evidence");
        return new Gate(store,writer,gate,whole,body,decision,violation,failureStatus,request.grant().authorizationDigest(),proof);
    }
    record ManifestInputs(ContentRef request,ContentRef stagedResult,ContentRef origin,
                          List<ContentRef> builds,List<ContentRef> profiles,Path destination,ContentRef selectedRevision){
        ManifestInputs(ContentRef request,ContentRef stagedResult,ContentRef origin,List<ContentRef> builds,List<ContentRef> profiles,Path destination){this(request,stagedResult,origin,builds,profiles,destination,ContentRef.notCreated("No selected candidate revision"));}
        ManifestInputs{Objects.requireNonNull(request);Objects.requireNonNull(stagedResult);Objects.requireNonNull(origin);
            builds=List.copyOf(builds);profiles=List.copyOf(profiles);Objects.requireNonNull(destination);Objects.requireNonNull(selectedRevision);}
    }
    static final class PreparedManifest {
        private final R8EvidenceStore store;private final Gate gate;private final ContentRef manifest,stagedResult,origin,selectedRevision;
        private final R8PrivateStage.Prepared item;private final Path destination;
        private final R8StageJournal.Operation commit;private final R8StageJournal.JournalSnapshot prefix;
        private PreparedManifest(R8EvidenceStore store,Gate gate,ContentRef manifest,ManifestInputs input,
                                 R8PrivateStage.Prepared item,R8StageJournal.Operation commit,R8StageJournal.JournalSnapshot prefix){
            this.store=store;this.gate=gate;this.manifest=manifest;this.stagedResult=input.stagedResult();this.origin=input.origin();this.selectedRevision=input.selectedRevision();
            this.item=item;this.destination=input.destination();this.commit=commit;this.prefix=prefix;
        }
        ContentRef manifestRef(){return manifest;} ContentRef gateRef(){return gate.ref();}
        ContentRef stagedResultRef(){return stagedResult;} ContentRef originRef(){return origin;}
        R8PrivateStage.Prepared prepared(){return item;} R8PrivateStage stage(){return store.stage();}
        Path destination(){return destination;} R8StageJournal.JournalSnapshot prefix(){return prefix;}
        R8StageJournal.Operation commitOperation(){return commit;}
    }
    private static List<ContentRef> unique(List<ContentRef> refs){
        Set<ContentRef> seen=new LinkedHashSet<>();for(ContentRef r:refs){if(!seen.add(r))throw invalid("Duplicate manifest occurrence");}
        return List.copyOf(seen);
    }
    private static String occurrence(Map<String,Object> record){
        return text(record,"operation_id")+"\n"+Json.stringify(record.get("attempt_id"));
    }
    private static void sameRun(R8EvidenceStore store,Map<String,Object> record){
        same(store.identity().wire(),record.get("identity"),"Actual metadata belongs to another run");
    }
    private static void collectContentEdges(Object object,List<ContentRef> out){
        if(object instanceof Map<?,?> map){
            if(map.containsKey("availability")){out.add(ContentRef.read(object));return;}
            for(Object value:map.values())collectContentEdges(value,out);
        }else if(object instanceof List<?> list){for(Object value:list)collectContentEdges(value,out);}
    }
    private static boolean graphDefinition(R8EvidenceStore.TypedSchema type){
        if(type==null)return false;
        if(type.asset().equals("DP04_FinalSourceMap.schema.json")&&type.def().equals(R8EvidenceStore.TypedSchema.ROOT))return true;
        if(type.asset().equals("DP05_FinalValidationArtifacts.schema.json"))return Set.of("TypedIR","ValidationRecord").contains(type.def());
        if(Set.of("DP07_FinalLayoutArtifacts.schema.json","DP07_FinalLayoutArtifacts.r2.schema.json").contains(type.asset()))return Set.of("LayoutRecord","ConstantEvaluation","StaticDataPlan").contains(type.def());
        if(type.asset().equals("DP08_FinalMemoryArtifacts.schema.json"))return Set.of("MemoryState","MemoryTransition").contains(type.def());
        if(type.asset().equals(R8MachineIR.SCHEMA))return Set.of("MIRModule","EncoderOutput","BranchLayoutPlan").contains(type.def());
        if(type.asset().equals("DP13_FinalEncoderOutput.schema.json"))return Set.of("MachineByteSections",R8EvidenceStore.TypedSchema.ROOT).contains(type.def());
        if(type.asset().equals(R8AbiEvidence.SCHEMA))return Set.of("FrameRecord","CallPlan").contains(type.def());
        if(Set.of("DP14_FinalFormatRecords.schema.json","DP14_FinalFormatRecords.r3.schema.json").contains(type.asset()))return Set.of("FormatRecord","ArchiveManifest").contains(type.def());
        if(type.asset().equals(R8ServiceEvidence.ASSET))return Set.of("ServiceBinding","ModuleGraph","ServiceObservation","InitObservation").contains(type.def());
        if(type.asset().equals(R8ConcurrencyEvidence.ASSET))return type.def().equals("ConcurrencyWitness");
        if(type.asset().equals("DP17_FinalRevisionArtifacts.schema.json"))return type.def().equals("RevisionState");
        if(type.asset().equals(D19))return Set.of("ArtifactBinding","StageRecord","EventRecord","BuildRecord","CacheRecord",
                "ObservationRecord","ToolInvocation","Manifest").contains(type.def());
        return type.asset().equals(RESOURCE)&&type.def().equals("Gate")||type.asset().equals(PUBLIC)
                &&Set.of("CommandResponse","CompileResult","RunResult","RevalidationResult").contains(type.def());
    }
    private static void verifyGraph(R8EvidenceStore store,List<ContentRef> refs){
        Map<String,ContentRef> identities=new HashMap<>();Map<ContentRef,Set<ContentRef>> edges=new LinkedHashMap<>();
        for(ContentRef r:refs)if(r.present()){
            ContentRef previous=identities.putIfAbsent(r.artifactId(),r);
            require(previous==null||previous.equals(r),"Conflicting immutable artifact identity in manifest");
            verify(store,r);edges.putIfAbsent(r,new LinkedHashSet<>());
        }
        for(Map.Entry<ContentRef,Set<ContentRef>> node:edges.entrySet()){
            R8EvidenceStore.TypedSchema type=store.typedSchema(node.getKey());
            if(!graphDefinition(type))continue;
            Map<String,Object> body=store.readJson(node.getKey());type.validate(body);
            List<ContentRef> linked=new ArrayList<>();collectContentEdges(body,linked);
            for(ContentRef target:linked)if(target.present()){
                require(edges.containsKey(target)&&!target.equals(node.getKey()),"Actual metadata reference missing from manifest graph or self-referential");
                node.getValue().add(target);
            }
        }
        Map<ContentRef,Integer> indegree=new HashMap<>();for(ContentRef r:edges.keySet())indegree.put(r,0);
        for(Set<ContentRef> outgoing:edges.values())for(ContentRef r:outgoing)indegree.merge(r,1,Math::addExact);
        Deque<ContentRef> zero=new ArrayDeque<>();for(Map.Entry<ContentRef,Integer> e:indegree.entrySet())if(e.getValue()==0)zero.add(e.getKey());
        int seen=0;
        while(!zero.isEmpty()){
            ContentRef node=zero.removeFirst();seen++;
            for(ContentRef target:edges.get(node))if(indegree.merge(target,-1,Integer::sum)==0)zero.addLast(target);
        }
        same(edges.size(),seen,"Immutable manifest metadata graph contains a cycle");
    }
    private static List<ContentRef> validateJournal(R8EvidenceStore store,R8StageJournal.JournalSnapshot journal,
                                                       R8StageJournal.Operation commit,Gate gate,ContentRef origin){
        same(store.identity(),journal.identity(),"Journal manifest run differs");
        require(!journal.poisoned()&&journal.complete(),"Actual journal prefix incomplete");
        Set<R8Product.Stage> stages=EnumSet.noneOf(R8Product.Stage.class);
        Map<ContentRef,Map<String,Object>> stageByRef=new HashMap<>();
        for(ContentRef r:unique(journal.stageRefs())){
            Map<String,Object>s=read(store,r,D19,"StageRecord");sameRun(store,s);stageByRef.put(r,s);
            stages.add(R8Product.Stage.valueOf(text(s,"stage")));
        }
        same(EnumSet.allOf(R8Product.Stage.class),stages,"Manifest 14-stage population differs");
        R8StageJournal.StageView ready=journal.stages().stream().filter(x->x.operation().equals(commit)).findFirst()
                .orElseThrow(()->invalid("Actual RESULT_COMMIT occurrence missing"));
        same(R8StageJournal.Status.READY,ready.status(),"Actual commit prefix must end before marker start");
        same(R8Product.Stage.RESULT_COMMIT,commit.stage(),"Publication stage differs");
        long seq=1;Set<ContentRef> priorEvents=new HashSet<>();Set<ContentRef> allEvents=new HashSet<>(journal.eventRefs());
        for(ContentRef r:unique(journal.eventRefs())){
            Map<String,Object> event=read(store,r,D19,"EventRecord");sameRun(store,event);
            same(seq++,number(event.get("event_seq")),"Event prefix is not contiguous");
            Map<String,Object> stage=stageByRef.get(ref(event.get("stage_ref")));require(stage!=null,"Event refers outside actual prior stage prefix");
            same(occurrence(stage),occurrence(event),"Event stage occurrence differs");same(stage.get("stage"),event.get("stage"),"Event stage differs");
            ContentRef cause=ref(event.get("causal_ref"));
            if(allEvents.contains(cause))require(priorEvents.contains(cause),"Event refers to itself or future event");
            priorEvents.add(r);
        }
        Set<String> bindingIds=new HashSet<>();List<ContentRef> profiles=new ArrayList<>();int gates=0;
        Map<String,List<R8ServiceEvidence.Slot>> serviceSlots=new LinkedHashMap<>(),atomicSlots=new LinkedHashMap<>(),concurrencySlots=new LinkedHashMap<>();Map<String,ContentRef> typedIrByOperation=new LinkedHashMap<>();
        for(ContentRef r:unique(journal.bindingRefs())){
            Map<String,Object>b=read(store,r,D19,"ArtifactBinding");sameRun(store,b);
            require(bindingIds.add(occurrence(b)+"\n"+text(b,"role")+"\n"+text(b,"slot_id")),"Duplicate actual artifact binding");
            ContentRef producer=ref(b.get("producer_stage_ref"));Map<String,Object> s=stageByRef.get(producer);
            require(s!=null,"Artifact binding lacks prior actual producer snapshot");
            same(occurrence(s),occurrence(b),"Artifact producer occurrence differs");
            if(ref(b.get("content")).present())require(!Set.of("NOT_RUN","NOT_APPLICABLE").contains(text(s,"status")),"Actual artifact producer did not run");
            for(ContentRef p:contentRefs(b.get("profile_refs")))if(!profiles.contains(p))profiles.add(p);
            ContentRef actualContent=ref(b.get("content"));String role=text(b,"role"),slot=text(b,"slot_id"),definition=R8ServiceEvidence.definition(role,slot),operation=text(b,"operation_id");
            if(role.equals("IR")&&slot.equals("TYPED_IR")&&actualContent.present())typedIrByOperation.put(operation,actualContent);
            if(R8ConcurrencyEvidence.atomicSlot(role,slot)&&actualContent.present()){
                same("PARSE_VALIDATE",text(s,"stage"),"Actual atomic static selection stage differs");List<ContentRef> parents=contentRefs(b.get("parent_refs"));
                R8ConcurrencyEvidence.verifyAtomic(store.readJson(actualContent),parents,store::readVerified);
                atomicSlots.computeIfAbsent(operation,key->new ArrayList<>()).add(new R8ServiceEvidence.Slot(slot,actualContent,parents));
            }
            if(R8ConcurrencyEvidence.definition(role,slot)!=null&&actualContent.present()){
                List<ContentRef> parents=contentRefs(b.get("parent_refs"));Map<String,Object> witness=read(store,actualContent,R8ConcurrencyEvidence.ASSET,"ConcurrencyWitness");
                store.attachActualType(actualContent,new R8EvidenceStore.TypedSchema(R8ConcurrencyEvidence.ASSET,"ConcurrencyWitness"));
                R8ConcurrencyEvidence.typedParent(witness,parents,p->{R8EvidenceStore.TypedSchema type=store.typedSchema(p);return type!=null&&"DP05_FinalValidationArtifacts.schema.json".equals(type.asset())&&"TypedIR".equals(type.def());},store::readJson);
                require(Set.of("EXECUTE","VERIFY").contains(text(s,"stage")),"Actual concurrency witness producer stage differs");
                R8ConcurrencyEvidence.verify(witness,store.identity(),text(s,"stage"),parents,store::readVerified,store::checkpointGuarded);
                concurrencySlots.computeIfAbsent(operation,key->new ArrayList<>()).add(new R8ServiceEvidence.Slot(slot,actualContent,parents));
            }
            if(definition!=null&&actualContent.present()){
                List<ContentRef> parents=contentRefs(b.get("parent_refs"));Map<String,Object> body=read(store,actualContent,R8ServiceEvidence.ASSET,definition);
                store.attachActualType(actualContent,new R8EvidenceStore.TypedSchema(R8ServiceEvidence.ASSET,definition));
                serviceSlots.computeIfAbsent(operation,key->new ArrayList<>()).add(new R8ServiceEvidence.Slot(slot,actualContent,parents));
                if(definition.equals("ServiceBinding")||definition.equals("ModuleGraph")){
                    same("PARSE_VALIDATE",text(s,"stage"),"Actual D10 static producer stage");
                    if(definition.equals("ServiceBinding"))R8ServiceDomain.verifyEvidenceParents(body,parents);else R8ServiceEvidence.verifyModuleParents(body,parents);
                }else{
                    require(Set.of("EXECUTE","VERIFY").contains(text(s,"stage")),"Actual D10 runtime producer stage differs");
                    ContentRef typed=R8ServiceEvidence.selectedTypedParent(parents,p->{
                        R8EvidenceStore.TypedSchema type=store.typedSchema(p);
                        return type!=null&&"DP05_FinalValidationArtifacts.schema.json".equals(type.asset())&&"TypedIR".equals(type.def());
                    },store::readJson,definition,body);
                    if(definition.equals("ServiceObservation"))R8ServiceEvidence.verifyServiceObservation(body,store.identity(),typed,store.readJson(typed),parents,store::readJson);
                    else R8ServiceEvidence.verifyInitObservation(body,store.identity(),typed,store.readJson(typed),parents,store::readJson);
                }
            }
            if("RESOURCE_LEDGER".equals(b.get("role"))&&"PUBLICATION_GATE".equals(b.get("slot_id"))){
                gates++;same(commit.operationId(),text(b,"operation_id"),"Gate producer operation differs");
                same("READY",s.get("status"),"Gate producing stage not actual READY");
                same(gate.ref(),ref(b.get("content")),"Actual gate binding differs");
                require(contentRefs(b.get("parent_refs")).contains(origin),"Actual original provenance missing from gate");
            }
        }
        for(R8StageJournal.StageView stage:journal.stages())if(stage.status()==R8StageJournal.Status.PASS){
            String operation=stage.operation().operationId();List<R8ServiceEvidence.Slot> actual=serviceSlots.getOrDefault(operation,List.of());
            if(stage.operation().stage()==R8Product.Stage.PARSE_VALIDATE){
                ContentRef ir=typedIrByOperation.get(operation);verify(store,ir);R8ServiceEvidence.staticScope(ir,store.readJson(ir),actual,store::readJson);
                R8ConcurrencyEvidence.atomicStatic(store.readJson(ir),atomicSlots.getOrDefault(operation,List.of()),store::readVerified);
            }else if(Set.of(R8Product.Stage.EXECUTE,R8Product.Stage.VERIFY).contains(stage.operation().stage()))R8ServiceEvidence.verifyHistory(actual,store::readJson,p->{
                R8EvidenceStore.TypedSchema type=store.typedSchema(p);
                return type!=null&&"DP05_FinalValidationArtifacts.schema.json".equals(type.asset())&&"TypedIR".equals(type.def());
            },true);
            if(Set.of(R8Product.Stage.EXECUTE,R8Product.Stage.VERIFY).contains(stage.operation().stage())){
                List<R8ServiceEvidence.Slot> observations=concurrencySlots.getOrDefault(operation,List.of());
                if(observations.isEmpty())require(!R8ConcurrencyEvidence.requiredByAcceptedGraph(stage.inputRefs(),p->{R8EvidenceStore.TypedSchema type=store.typedSchema(p);return type!=null&&"DP05_FinalValidationArtifacts.schema.json".equals(type.asset())&&"TypedIR".equals(type.def());},p->R8ConcurrencyEvidence.stageRefs(stageByRef.get(p),stage.operation().attemptId()),store::readJson),"Accepted concurrency obligations lack actual witness");
                R8ConcurrencyEvidence.knownSlots(observations,store::readJson);
            }
        }
        same(1,gates,"Manifest must include one actual positive publication gate");
        return List.copyOf(profiles);
    }
    private static List<ContentRef> revisionParents(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation commit,String attemptId,boolean model,ContentRef request,ContentRef selectedRevision){
        String revisionAsset="DP17_FinalRevisionArtifacts.schema.json";
        verify(store,selectedRevision);Map<String,Object> revision=read(store,selectedRevision,revisionAsset,"RevisionState");
        same(store.identity().wire(),revision.get("identity"),"Selected revision run differs");same(attemptId,revision.get("attempt_id"),"Selected revision attempt differs");same("READY_FOR_AUTHORIZED_DOWNSTREAM",revision.get("actual_revision_state"),"Selected revision readiness differs");
        ContentRef original=ref(revision.get("original_request_ref")),envelopeRef=ref(revision.get("request_envelope_ref")),planRef=ref(revision.get("intent_plan_ref")),authority=ref(revision.get("authorization_ref"));
        ContentRef raw=ref(revision.get("candidate_raw_ref")),semantic=ref(revision.get("candidate_semantic_ref"));
        for(ContentRef r:List.of(original,envelopeRef,planRef,authority,raw,semantic))verify(store,r);
        require(request.equals(original)||request.equals(envelopeRef),"Selected revision belongs to another request");
        Map<String,Object> envelope=read(store,envelopeRef,R8RequestScope.REQUEST_SCHEMA,"RequestEnvelope"),plan=read(store,planRef,R8RequestScope.REQUEST_SCHEMA,"IntentPlan");
        same(original,ref(envelope.get("original_request")),"Selected revision original request differs");same(authority,ref(envelope.get("authorization")),"Selected revision original authority differs");
        same(envelopeRef,ref(plan.get("request_ref")),"Selected revision intention request differs");same(authority,ref(plan.get("authorization_ref")),"Selected revision intention authority differs");
        for(String field:List.of("format_profile","semantic_profile","target_profile"))same(envelope.get(field),revision.get(field+"_ref"),"Selected revision profile differs: "+field);
        var observed=new R8ModelAttemptRecord.Observed(store,journal,attemptId);observed.requirePass(R8Product.Stage.PARSE_VALIDATE);
        same(semantic,observed.presentSlot(R8Product.Stage.PARSE_VALIDATE,R8StageJournal.Role.VALIDATION,"SEMANTIC_REPORT"),"Actual selected validation receipt differs");
        Map<String,Object> validation=read(store,semantic,"DP05_FinalValidationArtifacts.schema.json","ValidationRecord");same("PASS",validation.get("status"),"Actual selected validation status differs");same(attemptId,validation.get("attempt_id"),"Actual selected validator attempt differs");same(store.identity().wire(),validation.get("identity"),"Actual selected validator run differs");same(raw,ref(validation.get("raw_ref")),"Actual selected raw candidate differs");
        ContentRef canonical=observed.presentSlot(R8Product.Stage.PARSE_VALIDATE,R8StageJournal.Role.SYMBOL,"CANONICAL_CANDIDATE"),typed=observed.presentSlot(R8Product.Stage.PARSE_VALIDATE,R8StageJournal.Role.IR,"TYPED_IR");
        same(canonical,ref(validation.get("canonical_ref")),"Actual selected canonical candidate differs");
        LinkedHashSet<ContentRef> parents=new LinkedHashSet<>(List.of(original,envelopeRef,planRef,authority,raw,semantic,canonical,typed));
        Set<ContentRef> ancestors=actualStageAncestors(store,journal,commit);
        var parse=observed.stage(R8Product.Stage.PARSE_VALIDATE);require(ancestors.contains(parse.latestStageRef())&&Json.array(revision.get("stages")).contains(store.readJson(parse.latestStageRef())),"Selected revision lacks actual terminal validation prerequisite");parents.add(parse.latestStageRef());
        boolean editing=Set.of("EDIT","REPAIR").contains(envelope.get("operation"));ContentRef observation=ref(revision.get("edit_observation_ref"));Map<String,Object> preservation=null;
        if(editing){
            observed.requirePass(R8Product.Stage.EDIT_CHECK);same("PASS",revision.get("structure_verdict"),"Selected revision preservation status differs");
            same(observation,observed.presentSlot(R8Product.Stage.EDIT_CHECK,R8StageJournal.Role.VALIDATION,"PRESERVATION_REPORT"),"Actual selected preservation report differs");
            preservation=read(store,observation,"DP17_EditContract.candidate.schema.json","EditObservation");
            same(store.identity().wire(),preservation.get("identity"),"Selected preservation run differs");same(attemptId,preservation.get("attempt_id"),"Selected preservation attempt differs");same("PASS",preservation.get("status"),"Actual selected preservation status differs");same(raw,ref(preservation.get("candidate_ref")),"Selected preservation candidate differs");
            same(ref(revision.get("original_base_raw_ref")),ref(preservation.get("base_ref")),"Selected preservation baseline differs");same(ref(revision.get("edit_contract_ref")),ref(preservation.get("contract_ref")),"Selected preservation authority differs");
            same(R8ModelAttemptRecord.taggedRef(envelope.get("base_symbol")),ref(preservation.get("base_ref")),"Selected original baseline differs");same(R8ModelAttemptRecord.taggedRef(envelope.get("edit_contract")),ref(preservation.get("contract_ref")),"Selected original edit authority differs");
            var edit=observed.stage(R8Product.Stage.EDIT_CHECK);require(ancestors.contains(edit.latestStageRef())&&Json.array(revision.get("stages")).contains(store.readJson(edit.latestStageRef())),"Selected revision lacks actual terminal preservation occurrence");
            parents.add(observation);parents.add(edit.latestStageRef());parents.add(observed.presentSlot(R8Product.Stage.EDIT_CHECK,R8StageJournal.Role.EDIT_DIFF,"FULL_SEMANTIC_DIFF"));
        }else require(observation.availability()==R8EvidenceStore.Availability.NOT_CREATED,"No-base revision unexpectedly contains preservation evidence");
        if(model){
            ContentRef generation=observed.presentSlot(editing?R8Product.Stage.EDIT_CHECK:R8Product.Stage.PARSE_VALIDATE,R8StageJournal.Role.RESULT,"ATTEMPT_GENERATION_RECORD");
            Map<String,Object> record=read(store,generation,R8ModelAttemptRecord.MODEL,"GenerationRecord");same("COMPLETE",record.get("status"),"Actual selected generation status differs");same(semantic,ref(record.get("validator_result_ref")),"Actual selected generation validation differs");
            parents.add(generation);parents.add(observed.presentSlot(R8Product.Stage.PARSE_VALIDATE,R8StageJournal.Role.VALIDATION,"MODEL_SCOPE_CONTAINMENT"));
        }else{
            require(editing&&preservation!=null,"Direct selected revision requires actual original-bound editing");
            for(R8Product.Stage stage:List.of(R8Product.Stage.MODEL_PREPARE,R8Product.Stage.MODEL_INVOKE,R8Product.Stage.EXTRACT)){
                var modelStage=observed.stage(stage);require(modelStage==null||modelStage.status()==R8StageJournal.Status.NOT_APPLICABLE||modelStage.status()==R8StageJournal.Status.NOT_RUN,"Direct selected revision has actual model work");
            }
            parents.addAll(directRevisionParents(store,journal,parse,plan,revision,preservation));
        }
        return List.copyOf(parents);
    }
    private static Set<ContentRef> actualStageAncestors(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation commit){
        Set<ContentRef> stageRefs=new HashSet<>(journal.snapshot().stageRefs()),visited=new HashSet<>();
        ArrayList<ContentRef> pending=new ArrayList<>(journal.view(commit).inputRefs());
        while(!pending.isEmpty()){
            ContentRef prerequisite=pending.remove(pending.size()-1);
            if(stageRefs.contains(prerequisite)&&visited.add(prerequisite))pending.addAll(contentRefs(read(store,prerequisite,D19,"StageRecord").get("input_refs")));
        }
        return visited;
    }
    private static List<ContentRef> directRevisionParents(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.StageView parse,
                       Map<String,Object> plan,Map<String,Object> revision,Map<String,Object> preservation){
        R8RequestScope.DirectSelection selected=R8RequestScope.directRevisionSelection(plan,revision,preservation,r->{verify(store,r);return store.readJson(r);});
        ContentRef request=ref(plan.get("request_ref")),authority=ref(plan.get("authorization_ref")),intent=ref(revision.get("intent_plan_ref"));
        ContentRef payload=selected.input().payload(),cause=selected.input().causalDiagnostic();
        require(parse.inputRefs().containsAll(List.of(request,authority,intent,payload))&&(!cause.present()||parse.inputRefs().contains(cause)),"Selected direct parse lacks exact original authorized input declaration");
        LinkedHashSet<ContentRef> parents=new LinkedHashSet<>(List.of(selected.graph(),selected.evidence(),payload));if(cause.present())parents.add(cause);
        Set<String> authorizedOperations=new HashSet<>();
        Map<String,R8StageJournal.StageView> authorizationStages=new HashMap<>();
        for(var stage:journal.snapshot().stages())if(stage.operation().stage()==R8Product.Stage.AUTHORIZATION&&stage.status()==R8StageJournal.Status.PASS&&parse.inputRefs().contains(stage.latestStageRef()))authorizationStages.put(stage.operation().id(),stage);
        int scopes=0,containment=0;
        for(ContentRef binding:journal.snapshot().bindingRefs()){
            Map<String,Object> record=read(store,binding,D19,"ArtifactBinding");String operation=text(record,"operation_id");
            if(operation.equals(parse.operation().id())&&"VALIDATION".equals(record.get("role"))&&"MODEL_SCOPE_CONTAINMENT".equals(record.get("slot_id"))){
                ContentRef absent=ref(record.get("content"));require(absent.availability()==R8EvidenceStore.Availability.NOT_CREATED&&absent.reason().startsWith("NOT_APPLICABLE:"),"Direct revision containment must be explicitly inapplicable");parents.add(binding);containment++;
            }
            if(!authorizationStages.containsKey(operation)||!"AUTHORIZATION".equals(record.get("role"))||!"ACCEPTED_GRANT".equals(record.get("slot_id"))||!authority.equals(ref(record.get("content"))))continue;
            List<ContentRef> bindingParents=contentRefs(record.get("parent_refs"));
            for(ContentRef scopeRef:bindingParents)if(("request-scope-"+operation).equals(scopeRef.artifactId())&&parse.inputRefs().contains(scopeRef)){
                Map<String,Object> scope=read(store,scopeRef,R8RequestScope.REQUEST_SCHEMA,"ScopeBindingRecord");R8RequestScope.verifyDirectScopeRecord(scope,plan,revision);
                ContentRef approval=ref(scope.get("authority_approval_ref")),guard=ref(Json.object(scope.get("guard_binding_ref")).get("value"));
                require(bindingParents.containsAll(List.of(request,intent,payload,approval,guard))&&(!cause.present()||bindingParents.contains(cause)),"Actual direct accepted authorization lacks exact input, approval and guard parents");
                require(authorizedOperations.add(operation),"Ambiguous direct authorization receipt");
                parents.addAll(List.of(scopeRef,approval,guard,binding,authorizationStages.get(operation).latestStageRef()));scopes++;
            }
        }
        same(1,scopes,"Selected direct revision requires one actual matching authorization scope");same(1,containment,"Direct revision must retain one actual nonapplicable containment binding");
        for(ContentRef parent:parents)verify(store,parent);return List.copyOf(parents);
    }
    private static boolean acceptedRevisionAttempt(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Attempt attempt){
        if(Set.of(R8StageJournal.AttemptKind.INTAKE,R8StageJournal.AttemptKind.VERIFY).contains(attempt.kind()))return false;
        var observed=new R8ModelAttemptRecord.Observed(store,journal,attempt.id());
        if(!observed.hasStage(R8Product.Stage.PARSE_VALIDATE,R8StageJournal.Status.PASS))return false;
        boolean edit=observed.hasStage(R8Product.Stage.EDIT_CHECK,R8StageJournal.Status.PASS);
        if(attempt.kind()==R8StageJournal.AttemptKind.DIRECT||attempt.kind()==R8StageJournal.AttemptKind.EDIT)return edit;
        return attempt.kind()!=R8StageJournal.AttemptKind.REPAIR||!ref(store.readJson(attempt.cause()).get("original_base_ref")).present()||edit;
    }
    /** The measured worker fixes the exact selected prebuild revision before its publication-only controller takes over. */
    static void pinSelectedRevision(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation commit,ContentRef request,ContentRef selectedRevision){
        if(journal.selectedRevisionBinding(commit)!=null)throw invalid("Worker revision selection already retained");
        List<R8StageJournal.Attempt> candidates=journal.selectedAttempts(commit).stream().filter(a->acceptedRevisionAttempt(store,journal,a)).toList();
        Set<String> explicit=candidates.stream().map(R8StageJournal.Attempt::id).collect(java.util.stream.Collectors.toSet());
        for(var path:journal.resultPathAttempts(commit))if(acceptedRevisionAttempt(store,journal,path)&&!explicit.contains(path.id()))throw invalid("Accepted result candidate lacks explicit worker attempt selection");
        require(candidates.size()<=1,"Ambiguous actual selected candidate revision for publication");
        List<ContentRef> parents=List.of();
        if(selectedRevision.present()){
            require(candidates.size()==1,"Selected revision lacks an actual selected accepted candidate occurrence");var candidate=candidates.get(0);
            parents=revisionParents(store,journal,commit,candidate.id(),candidate.kind()!=R8StageJournal.AttemptKind.DIRECT,request,selectedRevision);
        }else require(candidates.isEmpty(),"Actual selected model or direct edit candidate requires its immutable RevisionState");
        journal.retainSelectedRevision(commit,selectedRevision,parents);
    }
    private static void verifyPinnedRevision(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation commit,ManifestInputs input){
        R8StageJournal.ArtifactOutput proof=journal.selectedRevisionBinding(commit);
        if(proof==null){
            if(journal.publicationContinuation())throw invalid("Measured worker did not retain its exact revision selection before publication continuation");
            pinSelectedRevision(store,journal,commit,input.request(),input.selectedRevision());proof=journal.selectedRevisionBinding(commit);
        }
        if(input.selectedRevision().present()||proof.content().present())same(input.selectedRevision(),proof.content(),"Actual retained worker revision selection differs");
        else same(R8EvidenceStore.Availability.NOT_CREATED,proof.content().availability(),"Worker recorded no revision selection");
        if(proof.content().present()){
            Map<String,Object> revision=read(store,proof.content(),"DP17_FinalRevisionArtifacts.schema.json","RevisionState");
            String attempt=text(revision,"attempt_id");var observed=new R8ModelAttemptRecord.Observed(store,journal,attempt);
            boolean model=observed.hasStage(R8Product.Stage.MODEL_INVOKE,R8StageJournal.Status.PASS);
            same(revisionParents(store,journal,commit,attempt,model,input.request(),proof.content()),proof.parents(),"Worker selected revision provenance differs");
        }else require(proof.parents().isEmpty(),"Inapplicable worker revision selection has unexpected candidate parents");
    }
    static PreparedManifest prepare(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation commit,Gate gate,ManifestInputs input){
        gate.requireAllow(store);verify(store,input.request());verify(store,input.stagedResult());verify(store,input.origin());
        R8EvidenceStore.Origin origin=R8EvidenceStore.Origin.read(store.readJson(input.origin()));
        same(store.identity(),origin.identity(),"Original bundle run differs");same(store.bundleRoot(),origin.bundleRoot(),"Actual original bundle differs");
        same(store.rootIdentity(),origin.bundleRootIdentity(),"Actual original bundle identity differs");same(store.ownerIdentity(),origin.bundleOwner(),"Actual original bundle owner differs");
        same(gate.grantDigest,origin.commitGrantRef().sha256(),"Original accepted commit grant differs");verify(store,origin.commitGrantRef());
        Path target=input.destination();
        require(target.isAbsolute()&&target.equals(target.normalize())&&target.startsWith(origin.bundleRoot())&&!target.equals(origin.bundleRoot())
                &&target.startsWith(origin.commitRoot())&&!target.startsWith(store.stage().directory()),"Actual marker destination outside exact bundle or aliases staging");
        same(origin.bundleRoot().resolve(origin.commitMarkerRelative()).normalize(),target,"Actual original reserved public marker differs");
        same(origin.createRootIdentity(),R8FileIdentity.identity(origin.createRoot()),"Original create root identity changed");
        same(origin.commitRootIdentity(),R8FileIdentity.identity(origin.commitRoot()),"Original commit root identity changed");
        Map<String,Object> result=read(store,input.stagedResult(),PUBLIC,"CommandResponse");
        require(Set.of("compile","run","verify").contains(text(result,"command")),"Read-only response cannot be ordinary staged result");
        same("NOT_CREATED",Json.object(result.get("result_ref")).get("availability"),"Staged result contains premature ordinary publication");
        String failure=text(Json.object(result.get("scope")),"failure_class");
        require(!Set.of("RESOURCE_LIMIT_EXCEEDED","RESOURCE_EVIDENCE_UNKNOWN").contains(failure),"Denied resource result cannot become ordinary manifest");

        List<ContentRef> profileParents=new ArrayList<>(unique(input.profiles()));
        ContentRef exactProfile=ref(gate.wire().get("resource_profile_ref")),protocol=ref(gate.wire().get("host_guard_protocol_ref"));
        for(ContentRef p:List.of(exactProfile,protocol))if(!profileParents.contains(p))profileParents.add(p);
        verifyPinnedRevision(store,journal,commit,input);
        journal.bind(commit,R8StageJournal.Role.RESOURCE_LEDGER,"PUBLICATION_GATE",gate.ref(),
                List.of(input.origin(),gate.whole(),origin.commitGrantRef()),profileParents);
        same(gate.ref(),journal.authorizeCommitStart(commit),"Actual journal gate differs");
        R8StageJournal.JournalSnapshot prefix=journal.snapshot();
        for(ContentRef p:validateJournal(store,prefix,commit,gate,input.origin()))if(!profileParents.contains(p))profileParents.add(p);
        for(ContentRef p:profileParents)verify(store,p);
        List<ContentRef> builds=unique(input.builds());Set<ContentRef> actualBuilds=new HashSet<>();
        for(ContentRef r:store.references()){
            R8EvidenceStore.TypedSchema t=store.typedSchema(r);
            if(t!=null&&D19.equals(t.asset())&&"BuildRecord".equals(t.def())){
                Map<String,Object>b=read(store,r,D19,"BuildRecord");if(store.identity().wire().equals(b.get("identity")))actualBuilds.add(r);
            }
        }
        same(actualBuilds,new HashSet<>(builds),"Actual current BuildRecord population differs");
        LinkedHashSet<ContentRef> all=new LinkedHashSet<>(store.references());
        all.addAll(prefix.artifactRefs());all.addAll(prefix.stageRefs());all.addAll(prefix.eventRefs());all.addAll(prefix.bindingRefs());
        all.addAll(builds);all.addAll(profileParents);all.add(input.request());all.add(input.stagedResult());all.add(input.origin());
        all.add(gate.ref());all.add(gate.whole());
        List<ContentRef> artifacts=List.copyOf(all);verifyGraph(store,artifacts);
        Map<String,Object> manifest=Json.obj("schema","AIC.ResultManifest/2","identity",store.identity().wire(),
                "request_ref",input.request().wire(),"result_ref",input.stagedResult().wire(),"artifact_refs",wires(artifacts),
                "event_refs",wires(prefix.eventRefs()),"durability","PROCESS_ATOMIC","binding_refs",wires(prefix.bindingRefs()),
                "build_refs",wires(builds),"profile_refs",wires(profileParents),"stage_refs",wires(prefix.stageRefs()));
        ContentRef r=store.putJson("result-manifest",D19,"Manifest",manifest);verify(store,r);
        R8PrivateStage.Prepared actual=store.prepared(r);
        require(actual.path().startsWith(store.stage().directory()),"Final manifest preparation outside bounded controller metadata stage");
        store.stage().seal();
        return new PreparedManifest(store,gate,r,input,actual,commit,prefix);
    }
    /** Trusted local publisher. Remote guard uses the same private Prepared item in its exact CommitTicket. */
    static R8PrivateStage.Publication publish(PreparedManifest prepared,R8StageJournal journal){
        prepared.gate.requireAllow(prepared.store);
        same(prepared.gate.ref(),journal.authorizeCommitStart(prepared.commit),"Actual publication gate changed");
        same(prepared.prefix,journal.snapshot(),"Immutable publication prefix changed");
        return prepared.stage().publish(prepared.item,prepared.destination,prepared.gate.actualProof);
    }
    record ObservedPublication(boolean committed,ContentRef manifest,ContentRef observation,R8PrivateStage.Publication actual,
                               boolean postEvidenceComplete,String diagnostic,ContentRef selectedRevision,ContentRef preparedManifest) {}
    /** Record the actual publisher fact without requiring any subsequent file action. */
    static ObservedPublication observePublication(PreparedManifest prepared,R8PrivateStage.Publication actual){
        Objects.requireNonNull(actual);same(prepared.destination,actual.destination(),"Observed marker path differs");
        same(prepared.manifest.sha256(),actual.sha256(),"Observed commit digest differs");
        boolean committed=actual.state()==R8PrivateStage.PublicationState.COMMITTED;
        ContentRef published=absent("No actual ordinary publication observed");
        if(committed){
            // Actual no-replace success is immutable historical fact even if
            // the separate postpublication observation fails.
            prepared.stage().requireObservedPublication(prepared.item,actual);
            String relative=prepared.store.bundleRoot().relativize(actual.destination()).toString().replace((char)92,'/');
            published=ContentRef.present("committed-manifest",prepared.manifest.mediaType(),prepared.manifest.sizeBytes(),actual.sha256(),relative);
        }
        return new ObservedPublication(committed,published,absent("Actual separate commit observation not stored"),actual,false,actual.diagnostic(),prepared.selectedRevision,prepared.manifest);
    }
    /** Actual publisher effect has already occurred. This append never changes Manifest. */
    static ObservedPublication observeCommit(PreparedManifest prepared,R8PrivateStage.Publication actual,
                                             R8EvidenceStore postStore,R8StageJournal postJournal){
        ObservedPublication publisher=observePublication(prepared,actual);
        boolean committed=publisher.committed();ContentRef published=publisher.manifest();
        ContentRef observation=absent("Actual separate commit observation not stored");
        try{
            require(postStore!=null&&postJournal!=null,"Actual separate observation storage unavailable");
            same(prepared.store.identity(),postStore.identity(),"Postcommit run differs");same(prepared.store.bundleRoot(),postStore.bundleRoot(),"Postcommit bundle differs");
            require(prepared.store.stage()!=postStore.stage(),"Postcommit evidence requires separate append-only metadata stage");
            same(prepared.prefix,postJournal.snapshot(),"Postcommit immutable prefix differs");
            Map<String,Object> dto=Json.obj("identity",postStore.identity().wire(),"manifest_sha256",prepared.manifest.sha256(),
                    "commit_started_at",actual.startedAt()==null?(actual.state()==R8PrivateStage.PublicationState.CONFLICT?na("Actual marker operation proved unstarted"):unknown("Actual publication start unavailable")):known(actual.startedAt().toString()),
                    "commit_observed_at",committed?known(actual.observedAt().toString()):unknown("Ordinary commit success not observed"),
                    "deadline_exceeded_after_start",actual.startedAt()==null?(actual.state()==R8PrivateStage.PublicationState.CONFLICT?na("Actual marker operation proved unstarted"):unknown("Actual start deadline observation unavailable")):known(actual.deadlineExceeded()),
                    "durability","PROCESS_ATOMIC","observer","TRUSTED_PUBLICATION_OBSERVER_PID_"+ProcessHandle.current().pid());
            observation=postStore.putJson("commit-observation",D19,"CommitObservation",dto);
            if(committed)published=postStore.registerPublished(prepared.stage(),prepared.item,actual,"committed-manifest");
            if(actual.startedAt()!=null||committed){
                postJournal.startExternal(prepared.commit,observation,actual.startedAt(),prepared.gate.ref());
                if(committed){
                    postJournal.event(prepared.commit,R8StageJournal.EventKind.COMMIT_OBSERVED,observation);
                    List<R8StageJournal.ArtifactOutput> outputs=List.of(
                        new R8StageJournal.ArtifactOutput(R8StageJournal.Role.RESULT,"COMMITTED_MANIFEST",published,List.of(prepared.manifest),List.of()),
                        new R8StageJournal.ArtifactOutput(R8StageJournal.Role.RESULT,"POST_COMMIT_OBSERVATION",observation,List.of(published),List.of()));
                    postJournal.finishWithBindings(prepared.commit,R8StageJournal.Status.PASS,outputs,List.of(),prepared.gate.ref());
                }else{
                    R8StageJournal.Status terminal=actual.state()==R8PrivateStage.PublicationState.CONFLICT?R8StageJournal.Status.CONFLICT:
                            actual.state()==R8PrivateStage.PublicationState.UNKNOWN?R8StageJournal.Status.UNKNOWN:R8StageJournal.Status.FAIL;
                    postJournal.finish(prepared.commit,terminal,List.of(observation),List.of(commitDiagnostic(actual,observation,true)),prepared.gate.ref());
                }
            }else{
                R8StageJournal.Status terminal=actual.state()==R8PrivateStage.PublicationState.CONFLICT?R8StageJournal.Status.CONFLICT:
                        actual.state()==R8PrivateStage.PublicationState.UNKNOWN?R8StageJournal.Status.UNKNOWN:R8StageJournal.Status.FAIL;
                postJournal.refuse(prepared.commit,terminal,List.of(commitDiagnostic(actual,observation,false)),prepared.gate.ref());
            }
            return new ObservedPublication(committed,published,observation,actual,true,actual.diagnostic(),prepared.selectedRevision,prepared.manifest);
        }catch(RuntimeException e){
            return new ObservedPublication(committed,published,observation,actual,false,"Separate publication observation incomplete",prepared.selectedRevision,prepared.manifest);
        }
    }
    private static R8StageJournal.Diagnostic commitDiagnostic(R8PrivateStage.Publication actual,ContentRef ref,boolean started){
        String code=actual.diagnostic()==null?"E_RESULT_COMMIT":actual.diagnostic();
        return R8StageJournal.Diagnostic.simple(R8Product.Stage.RESULT_COMMIT,code,"PUBLICATION",R8StageJournal.Severity.ERROR,
                "Actual ordinary publication "+actual.state().name(),ref,
                actual.state()==R8PrivateStage.PublicationState.UNKNOWN?R8StageJournal.Effects.UNKNOWN:
                        started&&actual.state()!=R8PrivateStage.PublicationState.CONFLICT?R8StageJournal.Effects.OBSERVED:R8StageJournal.Effects.NO_EFFECT);
    }
    record FailureInputs(List<ContentRef> lastEvents,List<ContentRef> diagnostics,List<ContentRef> partialOutputs,
                         List<ContentRef> guardEvidence,ContentRef previousResult){
        FailureInputs{lastEvents=List.copyOf(lastEvents);diagnostics=List.copyOf(diagnostics);partialOutputs=List.copyOf(partialOutputs);
            guardEvidence=List.copyOf(guardEvidence);Objects.requireNonNull(previousResult);}
    }
    /** Separate restricted evidence, never an ordinary result marker. */
    static final class PreparedFailure {
        private final R8EvidenceStore restricted;private final ContentRef ref;private final String status;
        private PreparedFailure(R8EvidenceStore restricted,ContentRef ref,String status){this.restricted=restricted;this.ref=ref;this.status=status;}
        ContentRef privateEvidenceRef(){return ref;} R8PrivateStage.Prepared prepared(){return restricted.prepared(ref);}
        R8PrivateStage stage(){return restricted.stage();} String status(){return status;}
        ContentRef resultRef(){return absent("Resource gate denied ordinary result");}
    }
    private static void requireRestricted(R8EvidenceStore source,R8EvidenceStore restricted){
        same(source.identity(),restricted.identity(),"Restricted evidence run differs");
        require(source!=restricted&&!source.bundleRoot().equals(restricted.bundleRoot())&&source.stage()!=restricted.stage(),
                "Restricted failure evidence requires independent authorized namespace");
    }
    private static ContentRef retainFailureSource(Gate denied,R8EvidenceStore restricted){
        R8EvidenceStore source=denied.store;
        boolean reobserved=false;
        R8EvidenceStore.Reader reader=denied.source.retentionReader();
        if(reader!=null)try{
            reobserved=source.bundleRoot().equals(reader.bundleRoot())&&source.rootIdentity().equals(reader.rootIdentity())
                    &&source.ownerIdentity().equals(reader.ownerIdentity());
        }catch(RuntimeException unavailable){/* preserve actual historical registered identity */}
        Map<String,Object> provenance=Json.obj("identity",source.identity().wire(),"source_bundle_root",source.bundleRoot().toString(),
                "source_root_identity",source.rootIdentity(),"source_owner",source.ownerIdentity(),"independent_source_reobserved",reobserved,
                "restricted_bundle_root",restricted.bundleRoot().toString(),"restricted_root_identity",restricted.rootIdentity(),"restricted_owner",restricted.ownerIdentity());
        Map<String,Object> d=diag(denied.resourceViolationObserved()?"E_LIMIT":"E_ENFORCEMENT_UNAVAILABLE",
                "Restricted failure evidence source namespaces",denied.ref(),"UNKNOWN");
        d.put("severity","INFO");d.put("actual",known(Json.obj("kind","TEXT","value",Json.stringify(provenance))));
        try{return restricted.putJson("resource-failure-source-provenance",D19,"Diagnostic",d);}
        catch(RuntimeException unavailable){return absent("Actual independent failure source provenance retention unavailable");}
    }
    static PreparedFailure prepareFailure(R8EvidenceStore source,R8EvidenceStore restricted,Gate denied,FailureInputs input){
        same(source,denied.store,"Actual denied gate source");requireRestricted(source,restricted);
        require(denied.decision()!=Decision.ALLOW_NORMAL_COMMIT&&denied.failureStatus()!=null,"No actual denied resource gate");
        ContentRef gate=denied.ref();
        if(gate.present()){
            same(restricted,denied.evidenceStore,"Denied gate belongs to another restricted namespace");
            gate=observedRef(new GateSource(restricted,null,null),gate);
        }
        GateSource observed=new GateSource(source,denied.source.retentionReader(),restricted);
        List<ContentRef> diagnostics=new ArrayList<>(observedRefs(observed,input.diagnostics()));
        diagnostics.add(retainFailureSource(denied,restricted));
        Map<String,Object> body=Json.obj("schema","AIC.ResourceFailureEvidence/1","identity",source.identity().wire(),
                "gate_ref",gate.wire(),"status",denied.failureStatus(),"observed_resource_violation",denied.resourceViolationObserved(),
                "last_event_refs",wires(observedRefs(observed,input.lastEvents())),"diagnostic_refs",wires(diagnostics),
                "partial_output_refs",wires(observedRefs(observed,input.partialOutputs())),"guard_evidence_refs",wires(observedRefs(observed,input.guardEvidence())),
                "previous_result_ref",observedRef(observed,input.previousResult()).wire(),"result_ref",absent("Ordinary publication denied by actual resource gate").wire(),
                "observed_at",known(Instant.now().toString()));
        ContentRef ref=absent("Actual restricted failure evidence could not be retained");
        try{
            ContentRef actual=restricted.putJson("resource-failure-evidence",RESOURCE,"FailureEvidence",body);
            verify(restricted,actual);ref=actual;
        }catch(RuntimeException unavailable){/* status survives absent restricted retention */}
        return new PreparedFailure(restricted,ref,denied.failureStatus());
    }
    private static List<ContentRef> observedRefs(GateSource store,List<ContentRef> refs){
        return unique(refs).stream().map(r->observedRef(store,r)).toList();
    }
    record Reconciliation(boolean confirmed,ContentRef currentManifest,ContentRef observation,String reason){}
    /** Only an independent authorized reader may reconcile a previously unknown marker; never resend. */
    static Reconciliation reconcile(PreparedManifest prepared,R8PrivateStage.Publication prior,R8EvidenceStore.Reader reader,
                                    R8EvidenceStore observationStore){
        same(R8PrivateStage.PublicationState.UNKNOWN,prior.state(),"Only actual uncertain publication may reconcile here");
        same(prepared.destination,prior.destination(),"Prior reserved marker differs");same(prepared.manifest.sha256(),prior.sha256(),"Prior staged digest differs");
        same(prepared.store.bundleRoot(),reader.bundleRoot(),"Reconciliation must observe original reserved root");
        same(prepared.store.rootIdentity(),reader.rootIdentity(),"Reconciliation root identity differs");same(prepared.store.ownerIdentity(),reader.ownerIdentity(),"Reconciliation owner differs");
        String location=reader.bundleRoot().relativize(prepared.destination).toString().replace((char)92,'/');
        ContentRef expected=ContentRef.present("committed-manifest","application/json",prepared.manifest.sizeBytes(),prepared.manifest.sha256(),location);
        ContentRef current=absent("Actual matching public marker not observed");
        boolean confirmed=false;String reason;List<Map<String,Object>> diagnostics=new ArrayList<>();
        try{
            ContentRef observed=reader.observe(expected);
            if(observed.present()&&observed.equals(expected)){
                R8EvidenceReadback.Bundle b=R8EvidenceReadback.open(reader,expected,prepared.stagedResultRef());
                same(prepared.store.identity(),b.identity(),"Reconciled manifest run differs");
                confirmed=b.graphComplete()&&b.gate().accepted()&&b.originalLocation();
                if(confirmed)current=observed;
                reason=confirmed?"Exact reserved committed manifest and full graph observed":"Current marker graph or gate incomplete";
            }else reason="Exact reserved committed marker is absent or differs";
        }catch(RuntimeException e){reason="Actual reserved marker reconciliation incomplete";}
        if(!confirmed)diagnostics.add(diag("E_RESULT_COMMIT",reason,prepared.manifestRef(),"UNKNOWN"));
        Map<String,Object> body=Json.obj("schema","AIC.ObservationRecord/2","identity",observationStore.identity().wire(),
                "source_identity",prepared.store.identity().wire(),"source_manifest_ref",current.wire(),"kind","COMMIT_RECONCILIATION",
                "observed_at",known(Instant.now().toString()),"input_refs",List.of(prepared.manifestRef().wire()),
                "observed_refs",current.present()?List.of(current.wire()):List.of(),"diagnostics",diagnostics,
                "source_attempt_id",na("Commit reconciliation"),"provider_id",na("Commit reconciliation"),"invocation_id",na("Commit reconciliation"),
                "provider_request_id",na("Commit reconciliation"),"provider_response_id",na("Commit reconciliation"),
                "source_invocation_ref",absent("No model invocation used for commit reconciliation"));
        ContentRef observation=absent("Actual separate reconciliation record unavailable");
        try{observation=observationStore.putJson("commit-reconciliation",D19,"ObservationRecord",body);}
        catch(RuntimeException e){reason+="; separate evidence retention unavailable";}
        return new Reconciliation(confirmed,current,observation,reason);
    }
}
