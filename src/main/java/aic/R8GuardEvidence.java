package aic;

import aic.R8GuardChannel.Ref;
import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Consumer;

/** DP20 wire evidence construction. No modeled or feasibility-only fact is
 * promoted to an actual applied OS control or a successful observation. */
final class R8GuardEvidence {
    private static final String GUARD="DP20_RevisedGuardProtocol.schema.json";
    interface Retainer { Ref retain(String name,Object actual); }
    record BindingInputs(Ref executable,Ref compilerJar,Ref targetProfile,Ref ownerApproval,Ref privilegeScope,
                         Ref guardBinary,Ref hostIdentity,Ref isolation,Ref stopCapability,Ref privateRoot,Ref sessionScope,
                         Map<String,Object> meterMap,Map<String,Object> runtime,String actualOsBuild,String architecture,String attemptId){
        BindingInputs{
            for(Ref r:List.of(executable,compilerJar,targetProfile,ownerApproval,privilegeScope,guardBinary,
                    hostIdentity,isolation,stopCapability,privateRoot,sessionScope))Objects.requireNonNull(r);
            meterMap=Map.copyOf(meterMap);runtime=Map.copyOf(runtime);
            nonempty(actualOsBuild);nonempty(architecture);nonempty(attemptId);
        }
    }
    /** Actual compiler/managed/broker control observation supplied by its
     * trusted producer. Ref identities must already be registered by supervisor. */
    record ActualControl(String identity,Ref configuration,Ref membership,Ref hardBound,
                         Ref actualSource,List<Ref> proofs,String limitation){
        ActualControl{
            nonempty(identity);Objects.requireNonNull(configuration);Objects.requireNonNull(actualSource);
            proofs=List.copyOf(proofs);require(!proofs.isEmpty(),"Actual control proof references absent");
            nonempty(limitation);
        }
    }
    record ControlRequirement(String id,List<String> resourceFields,String layer,String operationId,
                              String metricId,String scope,long limit,String unit,String mode,String mechanism,
                              ActualControl actual){
        ControlRequirement{
            for(String v:List.of(id,layer,operationId,metricId,scope,unit,mode,mechanism))nonempty(v);
            resourceFields=List.copyOf(resourceFields);require(!resourceFields.isEmpty()&&limit>=0,"Control requirement missing fields or limit");
        }
    }
    private static AicException blocked(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean b,String reason){if(!b)throw blocked(reason);}
    private static void nonempty(String v){require(v!=null&&!v.isBlank(),"Missing actual identity");}
    private static Map<String,Object> known(Object x){return Json.obj("state","KNOWN","value",x instanceof Ref r?r.wire():x);}
    private static Map<String,Object> unknown(String why){return Json.obj("state","UNKNOWN","reason",why);}
    private static Map<String,Object> na(String why){return Json.obj("state","NOT_APPLICABLE","reason",why);}
    private static Map<String,Object> opt(Ref ref,String why){return ref==null?unknown(why):known(ref);}
    private static String dec(long number){require(number>=0,"Negative observed quantity");return Long.toString(number);}
    private static Map<String,Object> object(Object value){return value instanceof Map<?,?>?Json.object(value):Map.of();}
    private static long number(Object n){
        if(n==null)return -1;
        try{long value=Long.parseLong(n.toString());return value>=0?value:-1;}catch(NumberFormatException e){return -1;}
    }
    private static long number(Map<String,Object> m,String k){return number(m.get(k));}
    private static Map<String,Object> optionalNumber(Map<String,Object> m,String key){
        long n=number(m,key);return n<0?unknown("Actual "+key+" absent"):known(dec(n));
    }
    private static Ref typed(Retainer retain,String name,String schema,Map<String,Object> value){
        R8Schema.ofAsset(GUARD).validate(schema,value);return retain.retain(name,value);
    }
    private static Map<String,Object> wireProof(ControlRequirement r,String state,String actualId,Ref configuration,Ref membership,
                                                Ref hardBound,Ref source,Ref plan,Ref stop,List<Ref> refs,String limitation){
        return Json.obj("control_id",r.id(),"resource_fields",r.resourceFields(),"layer",r.layer(),"required_operation",r.operationId(),
                "metric_id",r.metricId(),"metric_scope",r.scope(),"limit",dec(r.limit()),"unit",r.unit(),
                "mode","ESTABLISHED".equals(state)?r.mode():"NOT_PROVEN","proof_state",state,"mechanism",r.mechanism(),
                "actual_control_id",actualId==null?unknown("Actual applied control absent"):known(actualId),
                "hard_bound_ref","OS_ENFORCED_MEASURED".equals(r.mode())?na("Measured OS resource control, not exact cumulative zero-overshoot bound"):opt(hardBound,"Actual hard bound absent"),
                "configuration_readback_ref",opt(configuration,"Actual control readback absent"),
                "domain_membership_ref",opt(membership,"Actual scope membership absent"),
                "proof_refs",refs.stream().map(Ref::wire).toList(),"limitation",limitation,
                "measurement_plan_ref",plan==null?na("Not an armed OS measurement proof"):known(plan),
                "actual_os_control_ref",source==null?na("No host control applicable"):known(source),
                "stop_capability_ref",stop==null?na("Not a host stop control"):known(stop));
    }
    static final class Admission implements R8GuardSupervisor.AdmissionControl{
        private final R8ExecutionGuard.Provider provider;
        private final R8Policy.Grant grant;
        private final R8GuardChannel.Scope scope;
        private final BindingInputs in;
        private final List<ControlRequirement> controls;
        private final Map<String,R8ControlInventory.Definition> inventory;
        private final Retainer retain;
        private final Consumer<String> stopAction;
        private final R8GuardWorkerOutputBudget streams;
        private Set<String> probed=Set.of();
        Admission(R8ExecutionGuard.Provider provider,R8Policy.Grant grant,R8GuardChannel.Scope scope,BindingInputs in,
                  List<ControlRequirement> controls,Retainer retain,Consumer<String> protectiveStop,R8GuardWorkerOutputBudget streams){
            this.provider=Objects.requireNonNull(provider);this.grant=Objects.requireNonNull(grant);this.scope=Objects.requireNonNull(scope);
            this.in=Objects.requireNonNull(in);this.controls=List.copyOf(controls);this.retain=Objects.requireNonNull(retain);
            this.stopAction=Objects.requireNonNull(protectiveStop);this.streams=streams;
            require(scope.authorization().sha256().equals(grant.authorizationDigest()),"Admission authorization differs");
            Map<String,R8ControlInventory.Definition> derived=new HashMap<>();
            for(R8ControlInventory.Definition d:R8ControlInventory.from(grant).definitions())derived.put(d.id(),d);
            inventory=Map.copyOf(derived);
            require(new HashSet<>(controls.stream().map(ControlRequirement::id).toList()).size()==controls.size(),
                    "Duplicate actual control requirement");
        }
        @Override public void requireStage(R8Product.Stage stage){
            String scope="STAGE:"+stage.name();
            require(controls.stream().filter(c->c.scope().equals(scope)&&probed.contains(c.id())).count()==3,
                    "Stage outside actual guard control admission: "+stage);
        }
        @Override public void beforeArm(){
            require(streams!=null,"Actual guarded worker stream reservation unavailable");streams.beforeArm();
        }
        @Override public void armFailed(){if(streams!=null)streams.armFailed();}
        @Override public void settleWorkerStreams(R8ExecutionGuard.Outcome outcome){
            require(streams!=null,"Actual guarded worker stream reservation unavailable");
            retain.retain("guard-worker-stream-settlement",streams.settle(outcome));
        }
        @Override public R8GuardSupervisor.Probe probe(R8ExecutionGuard.Spec spec,Set<String> requiredIds,long deadline){
            require(System.nanoTime()<deadline,"Control probe deadline expired");
            require(requiredIds.equals(Set.copyOf(controls.stream().map(ControlRequirement::id).toList())),
                    "Required control inventory differs from admitted operation scope");
            R8ExecutionGuard.Preflight p=provider.preflight(spec);
            require(p.ready()&&!p.evidence().isEmpty(),"Actual provider feasibility unavailable: "+p.reason());
            Ref raw=retain.retain("guard-capability-readback",Json.obj("provider_ready",p.ready(),"actual",p.evidence(),"reason",p.reason()));
            Set<String> available=new HashSet<>();List<Ref> refs=new ArrayList<>();
            for(ControlRequirement r:controls){
                if(!requiredIds.contains(r.id()))continue;
                validateRequirement(r,spec);
                boolean host="HOST".equals(r.layer())&&"OS_ENFORCED_MEASURED".equals(r.mode());
                if(host||r.actual()!=null){
                    available.add(r.id());
                    Map<String,Object> proof=wireProof(r,"BLOCKED",null,null,null,null,null,null,null,List.of(raw),
                            "Actual capability observed; control application requires the pre-resume ARM domain.");
                    refs.add(typed(retain,"guard-capability-provisional-control","ControlProof",proof));
                }
            }
            require(available.equals(requiredIds),"Required actual control capability or producer absent");
            probed=Set.copyOf(available);
            return new R8GuardSupervisor.Probe(in.hostIdentity(),available,refs,raw,in.isolation(),in.stopCapability());
        }
        @Override public R8GuardSupervisor.Armed arm(R8ExecutionGuard.Spec spec,R8ExecutionGuard.Pending pending,Map<String,Object> request,long deadline){
            require(System.nanoTime()<deadline&&!probed.isEmpty(),"ARM capability scope unavailable");
            Map<String,Object> raw=pending.evidence();
            require(Boolean.FALSE.equals(raw.get("payloadReleased"))||Boolean.TRUE.equals(raw.get("suspended_before_resume")),
                    "Actual pre-payload isolation state absent");
            Map<String,Object> readback=object(raw.get("cgroupReadback"));
            if(readback.isEmpty())readback=object(raw.get("rlimitReadback"));
            if(readback.isEmpty())readback=object(raw.get("actual_control_readback"));
            if(readback.isEmpty()&&!object(raw.get("leaf_job_readback")).isEmpty()
                    &&!object(raw.get("domain_job_readback")).isEmpty()&&!object(raw.get("parent_job_readback")).isEmpty())
                readback=Json.obj("parent",raw.get("parent_job_readback"),"domain",raw.get("domain_job_readback"),"leaf",raw.get("leaf_job_readback"));
            Map<String,Object> initial=object(raw.get("initialMeasurement"));
            if(initial.isEmpty())initial=object(raw.get("initial_measurement"));
            if(initial.isEmpty())initial=object(raw.get("initial_parent_sample"));
            require(!readback.isEmpty()&&!initial.isEmpty(),"Numeric applied control/initial actual measurement evidence absent");
            require(number(initial,"measuredCpuNs")>=0||number(initial,"cpu_100ns_ticks")>=0,"Actual initial cumulative CPU metric absent");
            Ref actual=retain.retain("guard-actual-armed-scope",raw);
            Ref configure=retain.retain("guard-configured-control-readback",readback);
            Ref metric=retain.retain("guard-initial-metric-readback",initial);
            String identity=domainIdentity(raw);
            Ref membership=retain.retain("guard-armed-membership",Json.obj("identity",identity,"actual",raw));
            Ref clock=retain.retain("guard-actual-clock",Json.obj("actual_initial_metric_ref",metric.wire(),
                    "provider_identity",identity,"observed_clock",initial));
            Map<String,Object> policy=Json.obj("sample_period_ms","250","maximum_accepted_gap_ms","500","maximum_sweep_ms","200",
                    "stop_request_within_ms","100","quiescence_confirmation_within_ms","5000");
            Map<String,Object> plan=Json.obj("schema","AIC.OSResourceMeasurementPlan/1","plan_id",spec.runId()+"-"+spec.operationId()+"-measurement",
                    "run_id",spec.runId(),"host_profile_ref",scope.hostProfile().wire(),"resource_profile_ref",scope.resourceProfile().wire(),
                    "guard_binary_ref",in.guardBinary().wire(),"actual_host_control_ref",actual.wire(),"control_readback_ref",configure.wire(),
                    "cpu_metric_ref",metric.wire(),"rss_metric_ref",metric.wire(),"clock_ref",clock.wire(),"domain_scope_ref",actual.wire(),
                    "membership_proof_ref",membership.wire(),"stop_capability_ref",in.stopCapability().wire(),"policy",policy,
                    "observer",identity,"state","READY");
            Ref measurement=typed(retain,"guard-measurement","MeasurementPlan",plan);
            List<Map<String,Object>> proofs=new ArrayList<>();
            for(ControlRequirement r:controls){
                if(!probed.contains(r.id()))continue;
                validateRequirement(r,spec);
                if("HOST".equals(r.layer())&&"OS_ENFORCED_MEASURED".equals(r.mode())){
                    require(hostMetricSupported(r,raw,initial)&&hostLimit(r,grant.profile()),
                            "Actual host metric/control/readback/limit insufficient for "+r.id());
                    proofs.add(wireProof(r,"ESTABLISHED",identity,configure,membership,null,actual,measurement,in.stopCapability(),
                            List.of(actual,configure,membership,metric),"Actual bounded host controls and measured cumulative CPU/resident bytes; no unsampled-peak claim."));
                }else{
                    ActualControl a=Objects.requireNonNull(r.actual(),"Actual compiler/managed/control proof required");
                    if(Set.of("DIRECT_HARD","DOMINATING_HARD_BOUND").contains(r.mode()))
                        require(a.hardBound()!=null,"Actual required hard bound proof absent");
                    proofs.add(wireProof(r,"ESTABLISHED",a.identity(),a.configuration(),a.membership(),a.hardBound(),
                            "HOST".equals(r.layer())?a.actualSource():null,null,null,a.proofs(),a.limitation()));
                }
                R8Schema.ofAsset(GUARD).validate("ControlProof",proofs.get(proofs.size()-1));
            }
            Map<String,Object> rid=scope.identity();
            Map<String,Object> binding=Json.obj("schema","AIC.GuardBinding/2","binding_id",spec.runId()+"-"+spec.operationId()+"-guard",
                    "run_id",spec.runId(),"task_id",rid.get("task_id"),"attempt_id",in.attemptId(),
                    "operation_id",spec.operationId(),"request_revision",rid.get("request_revision"),
                    "executable_ref",in.executable().wire(),"compiler_jar_ref",in.compilerJar().wire(),"host_profile_ref",scope.hostProfile().wire(),
                    "target_profile_ref",in.targetProfile().wire(),"resource_profile_ref",scope.resourceProfile().wire(),
                    "authorization_ref",scope.authorization().wire(),"owner_approval_ref",in.ownerApproval().wire(),
                    "privilege_scope_ref",in.privilegeScope().wire(),"meter_map_ref",in.meterMap(),"runtime_ref",in.runtime(),
                    "guard_binary_ref",known(in.guardBinary()),"actual_os_build",in.actualOsBuild(),"architecture",in.architecture(),
                    "required_control_ids",probed.stream().sorted().toList(),"control_proofs",proofs,"expires_at",grant.expiry().toString(),
                    "state","ARMED","admission_reason","Actual pre-resume configuration and scopes observed; payload not released",
                    "measurement_plan_ref",known(measurement));
            R8Schema.ofAsset(GUARD).validate("GuardBinding",binding);
            return new R8GuardSupervisor.Armed(binding,plan,in.privateRoot(),in.sessionScope());
        }
        private void validateRequirement(ControlRequirement r,R8ExecutionGuard.Spec spec){
            require(r.operationId().equals(spec.operationId()),"Control proof operation mismatch");
            R8ControlInventory.Definition definition=inventory.get(r.id());
            require(definition!=null&&r.resourceFields().equals(List.of(definition.field()))&&r.layer().equals(definition.layer())
                    &&r.metricId().equals(definition.metric())&&r.scope().equals(definition.scope())&&r.limit()==definition.limit()
                    &&r.unit().equals(definition.unit())&&r.mode().equals(definition.mode()),
                    "Control requirement outside exact adopted 52-field metric inventory");
        }
        @Override public void protectiveStop(String reason){stopAction.accept(reason);}
    }
    static String domainIdentity(Map<String,Object> raw){
        if(raw.get("invocation") instanceof String id&&!id.isBlank()&&raw.get("leaf") instanceof String path)return id+":"+path;
        if(number(raw,"pid")>0&&number(raw,"generation")>0)return raw.get("pid")+":"+raw.get("generation");
        if(raw.get("domain_identity") instanceof String id&&!id.isBlank()&&number(raw,"worker_pid")>0)return id;
        throw blocked("Actual armed domain identity absent");
    }
    private static boolean hostMetricSupported(ControlRequirement r,Map<String,Object> raw,Map<String,Object> initial){
        String metric=r.metricId();
        // Host readback is only evidence for the actually measured OS CPU/RSS
        // pair. Effect, logical and artifact constraints need their producers.
        if(metric.equals("cpu_total_ns"))return number(initial,"measuredCpuNs")>=0||number(initial,"cpu_100ns_ticks")>=0;
        if(metric.equals("rss_sum_bytes"))return initial.containsKey("parentMembers")
                ||initial.containsKey("residents")||initial.containsKey("residentBytes")||initial.containsKey("actors");
        return false;
    }
    private static boolean hostLimit(ControlRequirement r,R8Budget.Profile profile){
        String metric=r.metricId();
        boolean cpu=metric.equals("cpu_total_ns"),memory=metric.equals("rss_sum_bytes");
        if(!cpu&&!memory)return false;
        long limit;
        switch(r.scope()){
            case "WHOLE_RUN"->limit=profile.aggregate(cpu?"cpu_ms":"memory_bytes");
            case "COMPILER"->limit=profile.cap(cpu?"compile_cpu_time":"compile_peak_memory");
            case "NATIVE"->limit=profile.cap(cpu?"native_cpu_time":"native_memory");
            default->{
                if(!r.scope().startsWith("STAGE:"))return false;
                R8Product.Stage stage;
                try{stage=R8Product.Stage.valueOf(r.scope().substring("STAGE:".length()));}
                catch(IllegalArgumentException invalid){return false;}
                limit=profile.stageCap(cpu?"per_stage_cpu":"per_stage_memory",stage);
            }
        }
        if(cpu&&"ns".equals(r.unit()))limit=Math.multiplyExact(limit,1_000_000L);
        else if(cpu&&!"ms".equals(r.unit())||memory&&!"bytes".equals(r.unit()))return false;
        return r.limit()==limit;
    }
    record Final(Ref observationRef,Ref resourceRef,boolean eligible,boolean complete,String resourceResult,List<Ref> sampleRefs){
        Final{sampleRefs=List.copyOf(sampleRefs);}
    }
    private record Ratio(BigInteger numerator,BigInteger denominator){
        Ratio{
            require(numerator.signum()>=0&&denominator.signum()>0,"Invalid actual rational CPU observation");
            BigInteger divisor=numerator.gcd(denominator);numerator=numerator.divide(divisor);denominator=denominator.divide(divisor);
        }
        static Ratio of(long n){return n<0?null:new Ratio(BigInteger.valueOf(n),BigInteger.ONE);}
        Ratio add(Ratio other){return new Ratio(numerator.multiply(other.denominator).add(other.numerator.multiply(denominator)),denominator.multiply(other.denominator));}
        Ratio subtract(Ratio other){
            BigInteger value=numerator.multiply(other.denominator).subtract(other.numerator.multiply(denominator));
            return value.signum()<0?null:new Ratio(value,denominator.multiply(other.denominator));
        }
        Map<String,Object> wire(){return Json.obj("numerator",numerator.toString(),"denominator",denominator.toString());}
    }
    private static Ratio cpu(Map<String,Object> e,String group){
        if(e.containsKey("groupLiveCpuTicks")&&e.containsKey("groupRetiredCpuNs")){
            if(group.equals("WHOLE_RUN")){
                Ratio c=cpu(e,"COMPILER"),n=cpu(e,"NATIVE");return c==null||n==null?null:c.add(n);
            }
            long ticks=number(object(e.get("groupLiveCpuTicks")),group),retired=number(object(e.get("groupRetiredCpuNs")),group);
            long numer=number(e,"machNumer"),denom=number(e,"machDenom");
            if(ticks<0||retired<0||numer<=0||denom<=0)return null;
            return new Ratio(BigInteger.valueOf(ticks).multiply(BigInteger.valueOf(numer))
                    .add(BigInteger.valueOf(retired).multiply(BigInteger.valueOf(denom))),BigInteger.valueOf(denom));
        }
        if(group.equals("WHOLE_RUN")){
            long n=number(e,"wholeRunCpuNs");
            if(n<0&&number(e,"cpu_100ns_ticks")>=0)n=Math.multiplyExact(number(e,"cpu_100ns_ticks"),100L);
            return Ratio.of(n);
        }
        return Ratio.of(number(object(e.get("groupCpuNs")),group));
    }
    private static Map<String,Object> ratioValue(Ratio value,String why){return value==null?unknown(why):known(value.wire());}
    private static long millisUpper(long ns){return ns<0?-1:ns/1_000_000L+(ns%1_000_000L==0?0:1);}
    private static Map<String,Object> rawMetric(String name,long n,String unit,Ref raw,long at){
        return Json.obj("name",name,"raw_value",n<0?unknown("Raw metric absent"):known(dec(n)),"raw_unit",unit,
                "source_ref",known(raw),"observed_mono_ns",at<0?unknown("Member observation time absent"):known(dec(at)));
    }
    private record Member(String id,String group,long resident,Map<String,Object> wire){}
    private static List<Member> members(Map<String,Object> e,Ref raw,Ref membership,Map<String,Object> before){
        List<Member> result=new ArrayList<>();
        if(e.get("parentMembers") instanceof Map<?,?>){
            for(var entry:object(e.get("parentMembers")).entrySet()){
                Map<String,Object> x=object(entry.getValue());
                long at=number(x,"observedNs"),resident=number(x,"residentBytes");
                List<Map<String,Object>> metrics=new ArrayList<>();
                object(x.get("rawBytes")).forEach((k,v)->{
                    long n=number(v);
                    if(n>=0&&n%1024==0)metrics.add(rawMetric(k,n/1024,"kB (1024 bytes)",raw,at));
                });
                result.add(member(entry.getKey(),String.valueOf(x.getOrDefault("start","")),String.valueOf(x.getOrDefault("group","")),
                        at,resident,metrics,membership));
            }
        }else if(e.get("actors") instanceof Map<?,?>){
            for(Object value:object(e.get("actors")).values()){
                Map<String,Object> x=object(value);
                if(!"LIVE".equals(x.get("state")))continue;
                long at=number(x,"observedNs"),rss=number(x,"residentBytes");
                result.add(member(String.valueOf(x.get("pid")),String.valueOf(x.get("generation")),String.valueOf(x.get("group")),
                        at,rss,List.of(rawMetric("ri_user_time",number(x,"userTicks"),"Mach ticks",raw,at),
                                rawMetric("ri_system_time",number(x,"systemTicks"),"Mach ticks",raw,at),
                                rawMetric("pti_resident_size",rss,"bytes",raw,at)),membership));
            }
        }else if(e.get("residents") instanceof List<?> rows){
            for(Object value:rows){
                Map<String,Object> x=object(value);String pid=String.valueOf(x.get("pid"));
                Map<String,Object> m=object(before.get(pid));
                String generation=String.valueOf(x.getOrDefault("creation_ticks","")),group=String.valueOf(m.getOrDefault("group",""));
                long at=number(x,"observed_ns"),rss=number(x,"working_set_bytes");
                if(!generation.equals(String.valueOf(m.getOrDefault("generation",""))))generation="";
                result.add(member(pid,generation,group,at,rss,List.of(rawMetric("WorkingSetSize",rss,"bytes",raw,at)),membership));
            }
        }
        return result;
    }
    private static Member member(String pid,String generation,String group,long at,long rss,List<Map<String,Object>> metrics,Ref membership){
        require(!generation.isBlank()&&!generation.equals("null")&&Set.of("COMPILER","NATIVE").contains(group)
                &&at>=0&&rss>=0&&!metrics.isEmpty(),"Actual member identity/metric/group absent");
        String id=group+":"+pid+":"+generation;
        return new Member(id,group,rss,Json.obj("member_id",id,"process_id",pid,"generation",generation,"group",group,
                "observed_mono_ns",known(dec(at)),"resident_bytes",known(dec(rss)),"raw_metrics",metrics,
                "membership_ref",known(membership),"state","KNOWN"));
    }
    private record SampleResult(Ref typedRef,Ref rawRef,boolean accepted,boolean violation,long started,long completed){}
    private static SampleResult sample(Retainer retain,Map<String,Object> binding,Ref plan,R8Budget.Profile profile,
                                       R8GuardSupervisor.StageSample stage,long sequence){
        R8ExecutionGuard.Sample s=stage.sample();Map<String,Object> e=s.evidence();
        Ref raw=retain.retain("guard-raw-sample",Json.obj("operation_monotonic_ns",dec(s.monotonicNs()),
                "leaf_cpu_ms",dec(s.cpuMs()),"leaf_rss_bytes",dec(s.rssBytes()),"leaf_process_ids",s.processIds(),
                "provider_complete",s.complete(),"evidence",e));
        long began=number(e,"sweepStartedNs"),end=number(e,"sweepCompletedNs");
        boolean violation=Boolean.TRUE.equals(e.get("resource_violation"));
        if(began<0)return new SampleResult(null,raw,false,violation,began,end);
        Map<String,Object> before=object(e.get("membershipBefore")),after=object(e.get("membershipAfter"));
        boolean coherent=e.get("membershipBefore") instanceof Map<?,?>&&e.get("membershipAfter") instanceof Map<?,?>&&before.equals(after);
        Ref b=coherent?retain.retain("guard-membership-before",Json.obj("sample_ref",raw.wire(),"members",before)):null;
        Ref a=coherent?retain.retain("guard-membership-after",Json.obj("sample_ref",raw.wire(),"members",after)):null;
        List<Member> observed=List.of();
        boolean accepted=coherent&&s.complete()&&end>=began&&end-began<=200_000_000L&&e.get("resource_violation") instanceof Boolean;
        try{if(coherent)observed=members(e,raw,a,before);}
        catch(RuntimeException failure){accepted=false;}
        Set<String> ids=new HashSet<>();
        for(Member member:observed){
            String pid=Json.text(member.wire().get("process_id"));ids.add(pid);
            Object actualGroup=before.get(pid);
            if(actualGroup instanceof Map<?,?>){
                Map<String,Object> observedIdentity=object(actualGroup);
                accepted&=member.group().equals(observedIdentity.get("group"))
                        &&Objects.equals(member.wire().get("generation"),String.valueOf(observedIdentity.get("generation")));
            }else accepted&=member.group().equals(actualGroup);
            long observedAt=number(object(member.wire().get("observed_mono_ns")).get("value"));
            accepted&=observedAt>=began&&observedAt<=end;
        }
        accepted&=ids.equals(before.keySet())&&ids.size()==observed.size();
        List<Map<String,Object>> groups=new ArrayList<>();
        String stageId=stage.stageId()==null?"NOT_APPLICABLE":stage.stageId();
        if(stage.stageId()!=null)try{R8Product.Stage.valueOf(stage.stageId());}catch(IllegalArgumentException failure){accepted=false;}
        boolean memberComplete=accepted;
        List<Map<String,Object>> derivedViolations=new ArrayList<>();
        for(String g:List.of("COMPILER","NATIVE","WHOLE_RUN")){
            Ratio total=cpu(e,g),delta=null;
            Map<String,Object> deltaValue;
            if(stage.stageId()==null)deltaValue=na("Actual control interval without admitted product stage");
            else{
                Ratio baseline=stage.baselineSample()==null?null:cpu(stage.baselineSample().evidence(),g);
                if(baseline==null&&!e.containsKey("groupLiveCpuTicks")){
                    Long n=stage.baselineCpuNs().get(g);if(n!=null)baseline=Ratio.of(n);
                }
                if(total!=null&&baseline!=null)delta=total.subtract(baseline);
                deltaValue=ratioValue(delta,"Actual stage boundary baseline/CPU delta unavailable");
            }
            long rss=g.equals("WHOLE_RUN")?number(e,"wholeRunRssBytes"):number(object(e.get("groupRssBytes")),g);
            if(g.equals("WHOLE_RUN")&&rss<0)rss=number(e,"rss_bytes");
            long wall=g.equals("WHOLE_RUN")?number(e,"wholeRunWallNsUpper"):number(object(e.get("groupWallNsUpper")),g);
            List<Member> selected=observed.stream().filter(m->g.equals("WHOLE_RUN")||m.group().equals(g)).toList();
            long capCpu,capRss,wallLimit;
            try{
                capCpu=g.equals("WHOLE_RUN")?profile.aggregate("cpu_ms"):profile.cap(g.equals("COMPILER")?"compile_cpu_time":"native_cpu_time");
                capRss=g.equals("WHOLE_RUN")?profile.aggregate("memory_bytes"):profile.cap(g.equals("COMPILER")?"compile_peak_memory":"native_memory");
                wallLimit=g.equals("WHOLE_RUN")?profile.aggregate("wall_ms"):profile.cap(g.equals("COMPILER")?"compile_wall_time":"native_wall_time");
            }catch(AicException limitUnavailable){
                if(!g.equals("WHOLE_RUN")&&selected.isEmpty()&&total!=null&&total.numerator().signum()==0&&rss==0&&wall==0)continue;
                accepted=false;continue;
            }
            long sum=0;for(Member m:selected)sum=Math.addExact(sum,m.resident());
            boolean groupComplete=total!=null&&rss>=0&&wall>=0&&rss==sum&&(stage.stageId()==null||delta!=null)&&memberComplete;
            accepted&=groupComplete;
            if(total!=null&&total.numerator().compareTo(BigInteger.valueOf(capCpu).multiply(BigInteger.valueOf(1_000_000L))
                    .multiply(total.denominator()))>0)
                derivedViolations.add(Json.obj("group",g,"metric","cpu_total_ns","actual",total.wire(),"limit_ms",dec(capCpu)));
            if(rss>capRss)derivedViolations.add(Json.obj("group",g,"metric","rss_sum_bytes","actual",dec(rss),"limit_bytes",dec(capRss)));
            if(wall>Math.multiplyExact(wallLimit,1_000_000L))
                derivedViolations.add(Json.obj("group",g,"metric","wall_elapsed_ns","actualUpper",dec(wall),"limit_ms",dec(wallLimit)));
            groups.add(Json.obj("group",g,"stage_id",stageId,"cpu_total_ns",ratioValue(total,"Actual cumulative group CPU absent"),
                    "stage_cpu_delta_ns",deltaValue,"rss_sum_bytes",rss<0?unknown("Actual group resident sum absent"):known(dec(rss)),
                    "cpu_limit_ms",dec(capCpu),"rss_limit_bytes",dec(capRss),
                    "wall_elapsed_ms",wall<0?unknown("Actual group elapsed time absent"):known(dec(millisUpper(wall))),
                    "member_ids",selected.stream().map(Member::id).toList(),"raw_accounting_ref",known(raw),
                    "status",groupComplete?"COMPLETE":"INCOMPLETE"));
        }
        Ref knownViolation=violation?raw:null;
        if(!derivedViolations.isEmpty()){
            violation=true;
            knownViolation=retain.retain("guard-observed-metric-limit",Json.obj("actual_sample_ref",raw.wire(),"derived",derivedViolations));
        }
        Map<String,Object> dto=Json.obj("schema","AIC.OSResourceSample/1","binding_id",binding.get("binding_id"),"plan_ref",plan.wire(),
                "sample_seq",dec(sequence),"sample_kind","PERIODIC","started_mono_ns",dec(began),
                "completed_mono_ns",end<0?unknown("Actual sweep completion absent"):known(dec(end)),
                "membership_before_ref",opt(b,"Actual census before/after incomplete"),"membership_after_ref",opt(a,"Actual census before/after incomplete"),
                "members",observed.stream().map(Member::wire).toList(),"groups",groups,"sample_state",accepted?"ACCEPTED":"REJECTED_INCOMPLETE",
                "reason",accepted?"Actual coherent host census and group observations":"Actual sweep/group/timing/stage proof incomplete",
                "known_violations_ref",violation?known(knownViolation):e.containsKey("resource_violation")?na("No violation observed in this sample"):unknown("Actual violation observation absent"));
        return new SampleResult(typed(retain,"guard-os-resource-sample","OSResourceSample",dto),raw,accepted,violation,began,end);
    }
    private record TerminalStop(Ref raw,R8ExecutionGuard.Outcome outcome,long gate,long requested,long returned,long quietAt,
                                String utc,boolean quiet,long finalCpu,String actualResult){}
    private static long firstNumber(Map<String,Object> evidence,String... fields){
        for(String field:fields){long value=number(evidence,field);if(value>=0)return value;}return -1;
    }
    private static TerminalStop stop(Retainer retain,R8ExecutionGuard.Outcome outcome){
        R8ExecutionGuard.Stop s=outcome.stop();
        if(s==null)return new TerminalStop(null,outcome,-1,-1,-1,-1,null,false,-1,null);
        Map<String,Object> e=s.evidence();
        Ref raw=retain.retain("guard-actual-terminal",Json.obj("run_id",outcome.runId(),"operation_id",outcome.operationId(),
                "domain",outcome.domain().name(),"outcome",outcome.status().name(),"started",outcome.started(),
                "exit_code",outcome.exitCode(),"quiescent",s.quiescent(),"complete",s.complete(),"raw",e));
        long gate=firstNumber(e,"gateClosedMonoNs","gateClosedNs"),requested=firstNumber(e,"stopRequestedMonoNs","stopRequestedNs","stopRequestNs");
        long returned=firstNumber(e,"stopReturnedMonoNs","stopReturnedNs");
        long quiet=firstNumber(e,"quiescenceMonoNs","quiescenceObservedNs");
        long cpu=number(e,"finalMeasuredCpuNs");
        String utc=e.get("terminationObservedAtUtc") instanceof String v?v:null;
        String action=e.get("stopRequestResult") instanceof String v?v:null;
        if(action==null&&e.get("terminate_succeeded") instanceof Boolean v)action=v?"TERMINATE_JOB_OBSERVED":"TERMINATE_JOB_FAILED";
        return new TerminalStop(raw,outcome,gate,requested,returned,quiet,utc,s.complete()&&s.quiescent(),cpu,action);
    }
    private static Map<String,Object> numberValue(long n,String why){return n<0?unknown(why):known(dec(n));}
    private record StopEvidence(Ref ref,boolean complete,boolean violation,Map<String,Object> utcObserved,Ref membership){}
    private static StopEvidence stopEvidence(Retainer retain,Map<String,Object> binding,List<TerminalStop> stops,
                                             List<SampleResult> samples,Ref finalGroup,Ref effects,
                                             boolean explicit,boolean violation,boolean quiet,Map<String,Object> trap,
                                             String managedDenialOperation,long managedDetected){
        List<Ref> raw=stops.stream().map(TerminalStop::raw).filter(Objects::nonNull).toList();
        Ref membership=quiet?retain.retain("guard-final-membership",Json.obj("raw_terminal_refs",raw.stream().map(Ref::wire).toList(),
                "all_terminal_scopes_quiescent",true,"remaining_members",List.of())):null;
        String observedUtc=null;boolean utcKnown=true;
        for(TerminalStop t:stops){
            if(!t.quiet()||t.utc()==null){utcKnown=false;continue;}
            try{Instant at=Instant.parse(t.utc());if(observedUtc==null||at.isAfter(Instant.parse(observedUtc)))observedUtc=t.utc();}
            catch(RuntimeException e){utcKnown=false;}
        }
        Map<String,Object> utc=utcKnown&&observedUtc!=null?known(observedUtc):unknown("Actual terminal UTC observation unavailable");
        boolean abnormal=explicit||violation||stops.stream().anyMatch(t->t.outcome().status()!=R8ExecutionGuard.Status.COMPLETE);
        if(!abnormal)return new StopEvidence(null,quiet&&membership!=null&&utcKnown,false,utc,membership);
        // Select only causes that actual typed outcome/sample establishes.
        String cause=null;long detected=-1;Ref causeRef=null;
        SampleResult first=samples.stream().filter(SampleResult::violation).filter(v->v.completed()>=0)
                .min(java.util.Comparator.comparingLong(SampleResult::completed)).orElse(null);
        if(first!=null){cause="OBSERVED_LIMIT";detected=first.completed();causeRef=first.rawRef();}
        if("KNOWN".equals(trap.get("state"))&&(cause==null||managedDetected>=0&&managedDetected<detected)){
            Map<String,Object> nativeTrap=object(trap.get("value"));
            if("DENIED_RESOURCE_TRAP".equals(nativeTrap.get("state"))){cause="MANAGED_LIMIT";detected=managedDetected;causeRef=retain.retain("guard-actual-step-trap",nativeTrap);}
        }
        if(cause==null&&stops.stream().anyMatch(t->t.outcome().status()==R8ExecutionGuard.Status.TIMEOUT))cause="DEADLINE";
        if(cause==null&&stops.stream().anyMatch(t->t.outcome().status()==R8ExecutionGuard.Status.UNKNOWN))cause="EVIDENCE_MISSING";
        if(cause==null)return new StopEvidence(null,false,false,utc,membership);
        long gate=-1,request=-1,returned=-1,quietAt=-1;boolean timingKnown=true,actionsKnown=true;
        // Completed prior compiler scopes have their own earlier stop observations.
        // The managed trap's stop latency uses its actual native operation scope.
        List<TerminalStop> selected="MANAGED_LIMIT".equals(cause)?stops.stream().filter(t->t.outcome().operationId().equals(managedDenialOperation)).toList():stops;
        if(selected.isEmpty())timingKnown=false;
        for(TerminalStop t:selected){
            if(t.gate()<0||t.requested()<0||t.returned()<0||t.quietAt()<0)timingKnown=false;
            else{
                if(gate<0||t.gate()<gate)gate=t.gate();
                if(request<0||t.requested()<request)request=t.requested();
                returned=Math.max(returned,t.returned());quietAt=Math.max(quietAt,t.quietAt());
                if(t.gate()>t.returned()||t.requested()>t.returned()||t.returned()>t.quietAt())timingKnown=false;
            }
            actionsKnown&=t.actualResult()!=null;
        }
        String protocolTiming=timingKnown&&detected>=0&&request>=detected&&quietAt>=request
                ?request-detected<=100_000_000L&&quietAt-request<=5_000_000_000L?"WITHIN":"VIOLATION":"UNKNOWN";
        Map<String,Object> dto=Json.obj("schema","AIC.ResourceStopObservation/1","binding_id",binding.get("binding_id"),"first_cause",cause,
                "cause_ref",opt(causeRef,"Actual first cause reference absent"),"detected_mono_ns",numberValue(detected,"Actual detection time absent"),
                "gate_closed_mono_ns",numberValue(gate,"Actual gate close time absent"),"stop_requested_mono_ns",numberValue(request,"Actual stop request time absent"),
                "stop_returned_mono_ns",numberValue(returned,"Actual stop response time absent"),
                "stop_request_result",actionsKnown?known("Actual scope stop responses retained"):unknown("One or more actual stop responses unavailable"),
                "member_stop_refs",raw.stream().map(Ref::wire).toList(),"quiescence_state",quiet?"CONFIRMED":"UNKNOWN",
                "quiescence_mono_ns",numberValue(quietAt,"Actual quiescence time absent"),"final_membership_ref",opt(membership,"Final membership incomplete"),
                "final_cpu_accounting_ref",opt(finalGroup,"Final whole accounting incomplete"),"effect_observation_ref",opt(effects,"Actual effect state absent"),
                "protocol_timing_state",protocolTiming);
        Ref ref=typed(retain,"guard-resource-stop","StopObservation",dto);
        return new StopEvidence(ref,quiet&&timingKnown&&actionsKnown&&utcKnown&&!"UNKNOWN".equals(protocolTiming),
                "VIOLATION".equals(protocolTiming),utc,membership);
    }
    /** Complete provider-owned actual start/terminal registry. Sampled
     * membership or final empty membership alone cannot establish it. */
    static Ref actorLifecycleFromWhole(Retainer retain,R8ExecutionGuard.WholeRun whole){
        if(whole==null||!whole.complete()||!whole.quiescent()
                ||!Boolean.TRUE.equals(whole.evidence().get("actorLifecycleComplete")))return null;
        Object list=whole.evidence().get("actorLifecycle");
        if(!(list instanceof List<?> actors)||actors.isEmpty()||number(whole.evidence(),"physicalStarts")!=actors.size())return null;
        Set<String> identities=new HashSet<>();
        for(Object value:actors){
            Map<String,Object> m=object(value);
            String generation=String.valueOf(m.getOrDefault("generation",""));
            boolean terminal=Boolean.TRUE.equals(m.get("terminal"))&&m.containsKey("waitStatus")&&m.containsKey("waitUserNs")
                    &&m.containsKey("waitSystemNs")||Boolean.TRUE.equals(m.get("actual_handle_wait_completed"))
                    &&m.containsKey("exit_code")&&number(m,"exit_observed_ns")>=0;
            if(number(m,"pid")<=0||generation.isBlank()||generation.equals("0")||!terminal
                    ||!Set.of("COMPILER","NATIVE").contains(m.get("domain"))||!identities.add(m.get("pid")+":"+generation))return null;
        }
        return retain.retain("guard-actual-actor-lifecycle",Json.obj("run_id",whole.runId(),"physicalStarts",actors.size(),
                "actors",actors,"basis","Provider-owned complete actual process start/terminal registry"));
    }
    static Final finish(Retainer retain,Map<String,Object> binding,Ref bindingRef,Ref measurementRef,
                        R8Budget budget,R8EffectBroker broker,List<R8GuardSupervisor.StageSample> stageSamples,
                        List<R8ExecutionGuard.Outcome> outcomes,R8ExecutionGuard.PublicationProof wholeProof,
                        Ref workerTerminal,Ref managedLedger,Ref actorLifecycle,Ref commonActorLedger,
                        boolean commonActorComplete,boolean commonActorViolation,List<Map<String,Object>> admissionEvents,
                        Map<String,Object> firstTrapValue,boolean explicitlyStopped,boolean actualManagedDenial,
                        String managedDenialOperation,long managedDetected){
        R8Schema.ofAsset(GUARD).validate("GuardBinding",binding);
        require("ARMED".equals(binding.get("state"))&&wholeProof.runId().equals(binding.get("run_id"))
                &&known(measurementRef).equals(binding.get("measurement_plan_ref")),"Final evidence scope mismatch");
        IdentityHashMap<R8ExecutionGuard.Sample,R8GuardSupervisor.StageSample> associated=new IdentityHashMap<>();
        boolean complete=true,started=false,quiet=!outcomes.isEmpty(),violation=budget.limitViolated()||broker.knownViolation()||commonActorViolation||actualManagedDenial
                ||Boolean.TRUE.equals(wholeProof.evidence().get("known_resource_violation"));
        for(R8GuardSupervisor.StageSample item:stageSamples)
            if(associated.put(item.sample(),item)!=null)complete=false;
        List<R8GuardSupervisor.StageSample> selected=new ArrayList<>();
        List<Ref> unassociated=new ArrayList<>();
        List<TerminalStop> stops=new ArrayList<>();
        Set<String> operationIds=new HashSet<>();
        boolean nativeStarted=false;
        for(R8ExecutionGuard.Outcome outcome:outcomes){
            require(wholeProof.runId().equals(outcome.runId())&&operationIds.add(outcome.operationId()),"Duplicate or foreign terminal outcome");
            started|=outcome.started();nativeStarted|=outcome.started()&&outcome.domain()==R8ExecutionGuard.Domain.NATIVE;
            violation|=outcome.status()==R8ExecutionGuard.Status.LIMIT_EXCEEDED
                    ||Boolean.TRUE.equals(outcome.evidence().get("observed_resource_violation"));
            TerminalStop terminal=stop(retain,outcome);stops.add(terminal);
            quiet&=terminal.quiet();complete&=outcome.started()&&outcome.status()!=R8ExecutionGuard.Status.UNKNOWN&&terminal.quiet()&&terminal.finalCpu()>=0;
            long previous=-1;
            for(R8ExecutionGuard.Sample s:outcome.samples()){
                R8GuardSupervisor.StageSample association=associated.remove(s);
                if(association==null){
                    unassociated.add(retain.retain("guard-unassociated-actual-sample",Json.obj("operation_id",outcome.operationId(),
                            "monotonic_ns",dec(s.monotonicNs()),"raw",s.evidence())));complete=false;
                }else selected.add(association);
                long now=s.monotonicNs();
                if(previous>=0&&(now<=previous||now-previous>500_000_000L))complete=false;
                previous=now;
            }
            if(outcome.started()&&outcome.samples().isEmpty())complete=false;
        }
        // Unbound actual sample observations remain raw evidence, never a
        // fabricated product-stage association.
        for(R8GuardSupervisor.StageSample extra:associated.values()){
            unassociated.add(retain.retain("guard-unbound-actual-sample",Json.obj("raw",extra.sample().evidence())));
            complete=false;
        }
        selected.sort(java.util.Comparator.comparingLong(s->s.sample().monotonicNs()));
        List<SampleResult> samples=new ArrayList<>();List<Ref> sampleRefs=new ArrayList<>();
        long sequence=0;
        for(R8GuardSupervisor.StageSample observed:selected){
            try{
                SampleResult built=sample(retain,binding,measurementRef,budget.profile(),observed,++sequence);
                samples.add(built);if(built.typedRef()!=null)sampleRefs.add(built.typedRef());
                complete&=built.accepted();violation|=built.violation();
            }catch(RuntimeException incomplete){
                unassociated.add(retain.retain("guard-invalid-actual-sample",Json.obj("raw",observed.sample().evidence(),
                        "reason","Actual sample could not satisfy typed evidence contract")));
                complete=false;
            }
        }
        complete&=!sampleRefs.isEmpty();

        R8ExecutionGuard.WholeRun whole=wholeProof.wholeRun();
        Ref group=null;
        if(whole!=null){
            Ref actual=retain.retain("guard-final-whole-accounting",Json.obj("run_id",whole.runId(),"cpu_ms",dec(whole.cpuMs()),
                    "peak_rss_bytes",dec(whole.peakRssBytes()),"complete",whole.complete(),"quiescent",whole.quiescent(),
                    "violation",whole.violation(),"actual",whole.evidence()));
            if(whole.complete()&&whole.quiescent()&&whole.runId().equals(wholeProof.runId()))group=actual;
            violation|=whole.violation();
            quiet&=whole.quiescent();
        }else quiet=false;
        if(actorLifecycle==null&&!nativeStarted)actorLifecycle=actorLifecycleFromWhole(retain,whole);
        Ref actorEvidence=actorLifecycle==null&&commonActorLedger==null?null:retain.retain("guard-actor-lifecycle-bundle",
                Json.obj("provider_lifecycle_ref",opt(actorLifecycle,"Separate provider actor evidence unavailable"),
                        "common_run_actor_ledger_ref",opt(commonActorLedger,"Common actual actor ledger unavailable"),
                        "common_workload_actor_evidence_complete",commonActorComplete));
        complete&=group!=null&&quiet&&actorEvidence!=null&&commonActorLedger!=null&&commonActorComplete&&workerTerminal!=null&&managedLedger!=null
                &&budget.evidenceComplete()&&broker.allSettled()&&wholeProof.status()!=R8ExecutionGuard.Status.UNKNOWN;
        Ref effects=retain.retain("guard-actual-effect-ledger",broker.snapshot());
        Map<String,Object> trap=firstTrapValue==null?unknown("Actual trap observation unavailable"):Map.copyOf(firstTrapValue);
        if("KNOWN".equals(trap.get("state"))){
            try{
                Map<String,Object> actual=object(trap.get("value"));
                R8Schema.ofAsset(GUARD).validate("StepChargeEvent",actual);
                require(binding.get("binding_id").equals(actual.get("binding_id")),"Actual step trap from different binding");
                violation|="DENIED_RESOURCE_TRAP".equals(actual.get("state"));
                if("UNKNOWN".equals(object(actual.get("edge_id")).get("state")))complete=false;
            }catch(RuntimeException invalid){
                retain.retain("guard-unbound-actual-step-trap",trap);
                trap=unknown("Actual trap proof absent or from another binding");complete=false;
            }
        }else if(!Set.of("UNKNOWN","NOT_APPLICABLE").contains(trap.get("state"))){
            retain.retain("guard-invalid-step-trap",trap);
            trap=unknown("Trap evidence shape invalid");complete=false;
        }
        if(!nativeStarted&&"UNKNOWN".equals(trap.get("state")))trap=na("No actual native operation started");
        if(nativeStarted&&"UNKNOWN".equals(trap.get("state")))complete=false;
        StopEvidence stopped=stopEvidence(retain,binding,stops,samples,group,effects,explicitlyStopped,violation,quiet,trap,managedDenialOperation,managedDetected);
        complete&=stopped.complete();violation|=stopped.violation();

        long seq=-1;Set<String> kinds=new HashSet<>();
        List<Map<String,Object>> events=new ArrayList<>();
        for(Map<String,Object> ev:admissionEvents){
            R8Schema.ofAsset(GUARD).validate("AdmissionEvent",ev);
            long n=number(ev,"event_seq");
            if(!binding.get("binding_id").equals(ev.get("binding_id"))||n<=seq||n<0)complete=false;
            else seq=n;
            if("PASS".equals(ev.get("state"))&&!Json.array(ev.get("evidence_refs")).isEmpty())kinds.add(Json.text(ev.get("event_kind")));
            events.add(ev);
        }
        if(started&&!kinds.containsAll(Set.of("VERIFY_IDENTITY","AUTHORIZE","CONTROL_READBACK","ARM","START_OBSERVED","TERM_OBSERVED")))
            complete=false;
        String state=complete?"COMPLETE":started?"UNKNOWN":"INCOMPLETE";
        String resourceResult=complete?(violation?"FAIL":wholeProof.status()==R8ExecutionGuard.Status.COMPLETE&&!explicitlyStopped?"PASS":"BLOCKED")
                :started?"UNKNOWN":"BLOCKED";
        boolean eligible=complete&&!violation&&!explicitlyStopped&&quiet&&"PASS".equals(resourceResult);
        Ref ledger=retain.retain("guard-actual-resource-ledger",Json.obj("budget",budget.snapshot(),"effects_ref",effects.wire(),
                "managed_ledger",opt(managedLedger,"Actual managed ledger absent"),"worker_terminal",opt(workerTerminal,"Actual terminal payload absent"),
                "whole_accounting",opt(group,"Actual whole-run final accounting incomplete"),
                "raw_sample_refs",samples.stream().map(s->s.rawRef().wire()).toList(),
                "unassociated_sample_refs",unassociated.stream().map(Ref::wire).toList(),
                "terminal_refs",stops.stream().filter(t->t.raw()!=null).map(t->t.raw().wire()).toList()));
        Map<String,Object> resource=Json.obj("schema","AIC.FinalResourceEvidence/1","binding_ref",bindingRef.wire(),
                "measurement_plan_ref",measurementRef.wire(),"sample_refs",sampleRefs.stream().map(Ref::wire).toList(),
                "final_group_accounting_ref",opt(group,"Actual final whole-run group accounting incomplete"),
                "actor_lifecycle_ref",opt(actorEvidence,"Actual independent actor lifecycle evidence absent"),
                "managed_ledger_ref",opt(managedLedger,"Actual managed ledger absent"),
                "isolation_effect_refs",List.of(effects.wire()),
                "stop_observation_ref",stopped.ref()!=null?known(stopped.ref()):stopped.complete()?na("No abnormal resource stop required"):unknown("Actual resource stop proof incomplete"),
                "payload_quiescent",quiet?known(true):unknown("Actual complete payload quiescence absent"),
                "resource_violation_observed",violation?known(true):complete?known(false):unknown("Required physical/resource observation incomplete"),
                "required_evidence_state",state,"resource_result",resourceResult,"normal_publication_eligible",eligible,
                "reason",eligible?"Actual required resource observations complete":"Required resource or publication evidence/limits not satisfied");
        Ref finalRef=typed(retain,"guard-final-resource","FinalResourceEvidence",resource);
        String outcomeState=eligible?"COMPLETED":!started?"BLOCKED":!complete?"UNKNOWN"
                :outcomes.stream().anyMatch(o->o.status()==R8ExecutionGuard.Status.TIMEOUT)?"TIMEOUT"
                :"KNOWN".equals(trap.get("state"))?"TRAPPED":"FAILED";
        String utcRequest=null;
        for(TerminalStop t:stops)if(t.outcome().stop()!=null&&t.outcome().stop().evidence().get("stopRequestedAtUtc") instanceof String value)
            try{if(utcRequest==null||Instant.parse(value).isBefore(Instant.parse(utcRequest)))utcRequest=value;}catch(RuntimeException ignored){}
        Map<String,Object> observation=Json.obj("schema","AIC.ExecutionGuardObservation/2","binding_ref",bindingRef.wire(),
                "events",events,"first_trap",trap,"stage_ref",na("Whole-run terminal resource observation"),
                "resource_ledger_ref",ledger.wire(),"stop_requested_at",utcRequest!=null?known(utcRequest)
                        :stopped.ref()==null?na("No abnormal resource stop UTC observation required"):unknown("Actual stop UTC time unavailable"),
                "termination_observed_at",stopped.utcObserved(),"remaining_members_ref",opt(stopped.membership(),"Actual final member census missing"),
                "result_state",outcomeState,"final_resource_evidence_ref",known(finalRef));
        Ref observer=typed(retain,"guard-final-observation","ExecutionGuardObservation",observation);
        return new Final(observer,finalRef,eligible,complete,resourceResult,sampleRefs);
    }
    private R8GuardEvidence(){}
}
