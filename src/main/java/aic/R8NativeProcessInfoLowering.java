package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorLowering.IdentityCurrent;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Exact scoped process observation and raw-counter normalization for DP10. */
final class R8NativeProcessInfoLowering {
    private static final String ROUTES="DP10_ProcessInfoTargetBindings.jsonl";
    private static final String SELECTOR=R8ResultTypes.helperId("ProcessInfoSelector",List.of());
    private static final List<String> SELECTORS=List.of("IDENTITY","LIFECYCLE","CPU_TIME","RESIDENT_MEMORY");
    private static final int LIN_TICKS=1,WIN_FILETIME=2,MAC_TICKS=3,MAC_NS=4,MAC_TIMEVAL=5;
    private static final int LIN_RESIDENT_KIB=1,WIN_WORKING_SET=2,MAC_RESIDENT_BYTES=3;
    static boolean supportsService(String service){return "os.process.info".equals(service);}
    private R8NativeProcessInfoLowering(){}
    static final class BoundProvider {
        final R8NativeServiceLowering.SelectedRecipe recipe;
        final R8ServiceDomain.Binding binding;
        final ContentRef provider;
        final String targetRoute;
        final List<Map<String,Object>> endpoints;
        private BoundProvider(R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef provider,String targetRoute,List<Map<String,Object>> endpoints){
            this.recipe=recipe;this.binding=binding;this.provider=provider;this.targetRoute=targetRoute;this.endpoints=List.copyOf(endpoints);
        }
    }
    private static void same(Object left,Object right,String name){if(!Objects.equals(left,right))throw invalid(name+" differs");}
    static BoundProvider bind(R8EvidenceStore store,R8Budget.Profile budget,R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef provider){
        if(!supportsService(recipe.serviceId())||!recipe.serviceId().equals(binding.serviceId())||!"EXACT_PROCESS_INFO_BINDING".equals(recipe.route()))
            throw invalid("Exact registered process info route required");
        var chosen=R8StandardServiceRoute.verify(store,budget,binding,recipe.target());same(chosen.reference(),recipe.recipeRef(),"Exact selected process route");
        store.verifyPresent(provider);store.verifyPresent(binding.ref());
        var capability=R8ServiceRegistry.capability(binding.authorityType());same("PROCESS_INFO",capability.kind(),"Process capability kind");
        if(!capability.rights().contains("GET_ALLOWED_SELECTOR"))throw invalid("Exact process selector right required");
        same(SELECTOR,binding.argumentTypes().get(0).id(),"Exact ProcessInfoSelector TypeId");
        same(R8ResultTypes.helperId("ProcessInfoObservation",List.of()),binding.t(),"Exact process normal result");
        same(R8ResultTypes.helperId("ProcessInfoPartial",List.of()),binding.p(),"Exact process partial result");
        byte[] targetRow=R8Product.current().exactRowAsset(ROUTES,"target_id",recipe.target().id);
        var target=Json.object(Json.parse(targetRow));String route=Json.text(target.get("route"));
        String expected=recipe.target().id.startsWith("T-L")?"PROCESS-INFO-LINUX":recipe.target().id.startsWith("T-W")?"PROCESS-INFO-WINDOWS":"PROCESS-INFO-MACOS";
        same(expected,route,"Exact process OS route");byte[] methodsRow=R8Product.current().exactRowAsset(ROUTES,"id",route);
        var methods=Json.object(Json.parse(methodsRow));
        var proof=store.readJson(provider);same("NativeProcessInfoProvider/1",proof.get("kind"),"Provider kind");same(recipe.serviceId(),proof.get("service_id"),"Provider service");
        same(recipe.target().id,proof.get("target"),"Provider target");same(binding.ref().sha256(),proof.get("service_binding_sha256"),"Exact accepted binding");
        same(recipe.recipeRef().sha256(),proof.get("selected_route_sha256"),"Exact route descriptor");
        same(Archive.sha256(targetRow),proof.get("target_binding_sha256"),"Exact process target binding");
        same(Archive.sha256(methodsRow),proof.get("target_methods_sha256"),"Exact process target method contract");
        same(binding.t(),proof.get("complete_type_id"),"Process normal type");same(binding.p(),proof.get("partial_type_id"),"Process partial type");
        List<Map<String,Object>> endpoints=Json.array(chosen.document().get("selected_endpoints")).stream().map(Json::object).toList();
        same(endpoints,proof.get("native_endpoints"),"Exact selected endpoint population");
        Map<String,Object> selectorProfiles=Json.object(proof.get("selector_profiles"));same(java.util.Set.copyOf(SELECTORS),selectorProfiles.keySet(),"Exact selector profiles");
        for(String selector:SELECTORS){
            Map<String,Object> profile=Json.object(selectorProfiles.get(selector));same(methods.get(selector),profile.get("selected_method"),"Exact selector method");
            for(String ref:List.of("source_binding_ref","protected_identity_ref","native_status_layout_ref","raw_sample_observer_ref","bounded_observation_ref"))store.verifyPresent(ContentRef.read(profile.get(ref)));
        }
        for(String ref:List.of("actual_guard_ref","runtime_profile_ref","capability_scope_ref","process_identity_registry_ref","selector_rights_ref","effect_token_plan_ref","reservation_plan_ref","monotonic_window_ref","terminal_observer_ref","provider_artifact_ref"))store.verifyPresent(ContentRef.read(proof.get(ref)));
        return new BoundProvider(recipe,binding,provider,route,endpoints);
    }
    record Request(Environment environment,ValueShape capability,ValueShape selector,ValueShape effect,ValueShape normal,ValueShape partial){
        Request{for(Object value:List.of(environment,capability,selector,effect,normal,partial))Objects.requireNonNull(value);}
    }
    /** The protected process object witness is not a caller-supplied PID. Creation stamp is the selected OS native witness. */
    record Subject(Reg scope,Reg instance,Reg generation,Reg pid,Reg objectWitness,Reg creationStamp,Reg scopeEvidence){}
    record Admission(Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg actor,Reg actorGeneration,Reg actorScope,
                     Reg sequence,Reg admissionOrdinal,Reg capabilityDescriptor,Reg capabilityHandle,Reg capabilityGeneration,Reg capabilityScope,Reg capabilityLifetime,
                     Reg tokenDescriptor,Reg tokenSequence,Reg tokenDomain,Reg tokenPredecessor,Reg authorization,Reg reservation,
                     Subject subject,Reg selectedRightsMask,Reg actualSelector,Reg observer,Reg clockOrigin,Reg sourceProfile,Reg endpointBudget){}
    /** Only an observed start consumes the exact token; 0 started, 1 proved not started, other unknown. */
    record Start(Reg status,Reg evidence){}
    /** Source profile preflight covers the selected identity discipline, source size, actual units and bounded read capability.
     * sourceKind uses the exact selector/OS specific codes below. */
    record Source(Reg identity,Reg evidence,Reg sourceKind,Reg endpointMaximum,Reg unitNumerator,Reg unitDenominator,Reg includeHugetlb,Reg ownCounterEvidence){}
    /** 0 completed, 1 known source error, 2 known partial, 4 unresolved. Before and after identify the same retained process object.
     * A retained final receipt is usable only after the provider admits that exact identity and excludes child-accounting substitution. */
    record Sample(Reg disposition,Reg observation,Reg nativeCode,Reg sourceEvidence,Subject before,Subject after,Reg retainedFinal,
                  Reg clockOrigin,Reg beginNs,Reg endNs,Reg observer,Reg eventSequence,Reg dispatchCount){}
    /** 0 KNOWN (actual raw words), 1 UNAVAILABLE (exact reason tag), 2 UNKNOWN (no established reason).
     * secondary is usec for timeval, otherwise zero. */
    record Field(Reg state,Reg reason,Reg primary,Reg secondary,Reg evidence){}
    record Lifecycle(Sample sample,Field state){}
    record Cpu(Sample sample,Field user,Field system,Reg sourceKind,Reg unitNumerator,Reg unitDenominator){}
    record Resident(Sample sample,Field resident,Field hugetlb,Reg sourceKind,Reg includeHugetlb){}
    record Failure(Reg observation,Reg errorCode){}
    record Result(Reg completion,Reg observation,Reg errorCode,List<Reg> normal,List<Reg> partial){
        Result{normal=List.copyOf(normal);partial=List.copyOf(partial);}
    }
    interface Runtime {
        BoundProvider provider();
        Admission admit(R8WordBuilder b,Request request,IdentityCurrent current,Label denied,Label unknown);
        /** Actual preflight for this selected method, without commencing process sampling. */
        Source source(R8WordBuilder b,Request request,Admission admission,String selector,Label unavailable,Label unknown);
        Start start(R8WordBuilder b,Request request,Admission admission,Source source);
        /** Actual retained-object identity only, no other selector query or new process lookup. */
        Sample observeIdentity(R8WordBuilder b,Request request,Admission admission,Source source);
        Lifecycle observeLifecycle(R8WordBuilder b,Request request,Admission admission,Source source);
        Cpu observeCpu(R8WordBuilder b,Request request,Admission admission,Source source);
        Resident observeResident(R8WordBuilder b,Request request,Admission admission,Source source);
        /** Actual same-domain token settlement and D19 observation, including native source evidence and typed words. */
        Reg completed(R8WordBuilder b,Request request,Admission admission,Start start,Source source,Sample actual,List<Reg> normal);
        Failure partial(R8WordBuilder b,Request request,Admission admission,Start start,Source source,Sample actual,List<Reg> partial);
        Failure knownFailure(R8WordBuilder b,Request request,Admission admission,Start start,Source source,Sample actual);
        Reg notStarted(R8WordBuilder b,Request request,Admission admission);
        Reg deniedBefore(R8WordBuilder b,Request request);
        Reg unknownBefore(R8WordBuilder b,Request request);
        Reg unknown(R8WordBuilder b,Request request,Admission admission);
    }
    private record Terminal(Reg completion,Reg observation,Reg error,List<Reg> normal,List<Reg> partial,Label done){}
    private static boolean linux(BoundProvider provider){return provider.targetRoute.equals("PROCESS-INFO-LINUX");}
    private static boolean windows(BoundProvider provider){return provider.targetRoute.equals("PROCESS-INFO-WINDOWS");}
    private static void admission(R8WordBuilder b,Request request,Admission a,IdentityCurrent current,Label unknown){
        List<Reg> found=List.of(a.runtimeInstance(),a.runLedger(),a.ledgerGeneration(),a.authority(),a.actor(),a.actorGeneration(),a.actorScope(),a.sequence(),a.admissionOrdinal(),a.capabilityDescriptor(),a.tokenDescriptor(),a.actualSelector());
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.actorId(),current.actorGeneration(),current.actorScope(),current.occurrenceSequence(),current.admissionOrdinal(),request.capability().single(),request.effect().single(),request.selector().single());
        for(int i=0;i<found.size();i++)equal(b,found.get(i),expected.get(i),unknown);
        for(Reg value:List.of(a.capabilityHandle(),a.capabilityGeneration(),a.capabilityScope(),a.capabilityLifetime(),a.tokenDomain(),a.authorization(),a.reservation(),a.observer(),a.clockOrigin(),a.sourceProfile(),a.endpointBudget()))nonzero(b,value,unknown);
        Subject subject=a.subject();for(Reg value:List.of(subject.scope(),subject.instance(),subject.generation(),subject.pid(),subject.objectWitness(),subject.scopeEvidence()))nonzero(b,value,unknown);
        // creationStamp may legitimately be zero in the selected OS clock; it is matched to actual protected evidence below.
        equal(b,subject.scope(),a.capabilityScope(),unknown);
    }
    private static void checkInputs(R8WordBuilder b,Request request,Admission a,Reg directory,Label invalid,Label unknown){
        Environment env=request.environment();admission(b,request,a,R8NativeActorLowering.currentIdentity(b,env.context(),unknown),unknown);
        String h="DescriptorHeader",c="CapabilityPayload",t="EffectTokenPayload";
        Reg cap=valueDescriptor(b,directory,a.capabilityDescriptor(),"capability_handle",env.index(b,request.capability().type()),invalid);
        Reg cp=fixedPayload(b,directory,cap,"CAPABILITY_PAYLOAD",unknown);
        equal(b,field(b,cap,h,"owner_actor_id"),a.actor(),invalid);equal(b,field(b,cap,h,"scope_id"),a.actorScope(),invalid);equal(b,field(b,cp,c,"owner_actor"),a.actor(),invalid);
        for(var item:Map.of("handle",a.capabilityHandle(),"generation",a.capabilityGeneration(),"scope",a.capabilityScope(),"lifetime",a.capabilityLifetime()).entrySet())equal(b,field(b,cp,c,item.getKey()),item.getValue(),invalid);
        Reg token=valueDescriptor(b,directory,a.tokenDescriptor(),"effect_token",env.index(b,request.effect().type()),invalid);
        Reg tp=fixedPayload(b,directory,token,"EFFECT_TOKEN_PAYLOAD",unknown);
        equal(b,field(b,token,h,"owner_actor_id"),a.actor(),invalid);equal(b,field(b,token,h,"scope_id"),a.actorScope(),invalid);
        equal(b,field(b,tp,t,"sequence"),a.tokenSequence(),invalid);equal(b,field(b,tp,t,"domain"),a.tokenDomain(),invalid);equal(b,field(b,tp,t,"predecessor"),a.tokenPredecessor(),invalid);
    }
    private static void subject(R8WordBuilder b,Subject expected,Subject actual,Label unknown){
        List<Reg> left=List.of(expected.scope(),expected.instance(),expected.generation(),expected.pid(),expected.objectWitness(),expected.creationStamp());
        List<Reg> right=List.of(actual.scope(),actual.instance(),actual.generation(),actual.pid(),actual.objectWitness(),actual.creationStamp());
        for(int i=0;i<left.size();i++)equal(b,left.get(i),right.get(i),unknown);nonzero(b,actual.scopeEvidence(),unknown);
    }
    private static Source source(R8WordBuilder b,BoundProvider provider,Runtime runtime,Request request,Admission a,String selector,Label unavailable,Label unknown){
        Source s=runtime.source(b,request,a,selector,unavailable,unknown);equal(b,s.identity(),a.sourceProfile(),unknown);nonzero(b,s.evidence(),unknown);
        nonzero(b,s.endpointMaximum(),unavailable);atMost(b,s.endpointMaximum(),a.endpointBudget(),unavailable);
        if(selector.equals("CPU_TIME")){
            nonzero(b,s.ownCounterEvidence(),unavailable);nonzero(b,s.unitNumerator(),unavailable);nonzero(b,s.unitDenominator(),unavailable);
            if(linux(provider)){constant(b,s.sourceKind(),LIN_TICKS,unavailable);constant(b,s.unitNumerator(),1_000_000_000L,unavailable);}
            else if(windows(provider)){constant(b,s.sourceKind(),WIN_FILETIME,unavailable);constant(b,s.unitNumerator(),100,unavailable);constant(b,s.unitDenominator(),1,unavailable);}
            else {
                require(b,binary(b,"OR",eq(b,s.sourceKind(),b.literal(MAC_TICKS)),binary(b,"OR",eq(b,s.sourceKind(),b.literal(MAC_NS)),eq(b,s.sourceKind(),b.literal(MAC_TIMEVAL)))),unavailable);
                Label ticks=b.label("process-mach-ticks");b.branchZero(not(b,eq(b,s.sourceKind(),b.literal(MAC_TICKS))),ticks);
                constant(b,s.unitNumerator(),1,unavailable);constant(b,s.unitDenominator(),1,unavailable);b.mark(ticks);
            }
        }
        if(selector.equals("RESIDENT_MEMORY")){
            constant(b,s.sourceKind(),linux(provider)?LIN_RESIDENT_KIB:windows(provider)?WIN_WORKING_SET:MAC_RESIDENT_BYTES,unavailable);
            atMost(b,s.includeHugetlb(),b.literal(1),unavailable);if(!linux(provider))constant(b,s.includeHugetlb(),0,unavailable);
        }
        return s;
    }
    private static Start start(R8WordBuilder b,Runtime runtime,Request request,Admission a,Source source,Label unavailable,Label unknown){
        Start start=runtime.start(b,request,a,source);Label started=b.label("process-info-started");b.branchZero(start.status(),started);
        b.branchZero(eq(b,start.status(),b.literal(1)),unknown);b.jump(unavailable);b.mark(started);nonzero(b,start.evidence(),unknown);return start;
    }
    private static void sample(R8WordBuilder b,Runtime runtime,Request request,Admission a,Source source,Start start,Sample actual,Terminal terminal,Label unknown){
        require(b,ult(b,actual.disposition(),b.literal(3)),unknown);nonzero(b,actual.observation(),unknown);nonzero(b,actual.sourceEvidence(),unknown);
        subject(b,a.subject(),actual.before(),unknown);subject(b,a.subject(),actual.after(),unknown);
        equal(b,actual.clockOrigin(),a.clockOrigin(),unknown);equal(b,actual.observer(),a.observer(),unknown);equal(b,actual.eventSequence(),a.sequence(),unknown);
        atMost(b,actual.beginNs(),actual.endNs(),unknown);atMost(b,actual.dispatchCount(),source.endpointMaximum(),unknown);
        Label retained=b.label("process-info-retained-final"),sampled=b.label("process-info-observed-method");b.branchZero(actual.retainedFinal(),retained);
        b.jump(sampled);b.mark(retained);nonzero(b,actual.dispatchCount(),unknown);b.mark(sampled);
        Label normal=b.label("process-info-source-not-error");b.branchZero(eq(b,actual.disposition(),b.literal(1)),normal);
        Failure error=runtime.knownFailure(b,request,a,start,source,actual);nonzero(b,error.observation(),unknown);nonzero(b,error.errorCode(),unknown);
        b.move(terminal.observation(),error.observation());b.move(terminal.error(),error.errorCode());b.literal(terminal.completion(),1);b.jump(terminal.done());b.mark(normal);
    }
    private static void observedField(R8WordBuilder b,Field f,Label unknown){
        atMost(b,f.state(),b.literal(2),unknown);
        Label notKnown=b.label("process-field-not-known"),noReason=b.label("process-field-unknown"),done=b.label("process-field-evidence");
        b.branchZero(eq(b,f.state(),b.literal(0)),notKnown);nonzero(b,f.evidence(),unknown);b.jump(done);
        b.mark(notKnown);b.branchZero(eq(b,f.state(),b.literal(1)),noReason);atMost(b,f.reason(),b.literal(8),unknown);nonzero(b,f.evidence(),unknown);b.mark(noReason);b.mark(done);
    }
    private static void write(R8WordBuilder b,ValueShape shape,List<String> path,Reg... values){
        List<Piece> matches=shape.pieces().stream().filter(piece->piece.path().stream().map(s->s.kind().equals("VARIANT_TAG")?"@tag":s.id()).toList().equals(path)).toList();
        if(matches.size()!=values.length)throw invalid("Exact ProcessInfo logical field geometry differs "+path);
        for(int i=0;i<values.length;i++)b.move(matches.get(i).register(),values[i]);
    }
    private static List<String> children(String... parts){return List.of(parts);}
    private static void context(R8WordBuilder b,ValueShape shape,String selector,int tag,Sample s){
        write(b,shape,children("@tag"),b.literal(tag));Subject id=s.before();
        for(var item:Map.of("scope_id",id.scope(),"process_instance_id",id.instance(),"generation",id.generation(),"pid",id.pid()).entrySet())write(b,shape,children(selector,"context","identity",item.getKey()),item.getValue());
        for(var item:Map.of("clock_origin",s.clockOrigin(),"begin_ns",s.beginNs(),"end_ns",s.endNs(),"observer_id",s.observer(),"event_sequence",s.eventSequence()).entrySet())write(b,shape,children(selector,"context","observation",item.getKey()),item.getValue());
    }
    private static void complete(R8WordBuilder b,Runtime runtime,Request request,Admission a,Start start,Source source,Sample s,Terminal t,Label unknown){
        constant(b,s.disposition(),0,unknown);Reg observation=runtime.completed(b,request,a,start,source,s,t.normal());nonzero(b,observation,unknown);
        b.move(t.observation(),observation);b.literal(t.completion(),0);b.jump(t.done());
    }
    private static void partial(R8WordBuilder b,Runtime runtime,Request request,Admission a,Start start,Source source,Sample s,Terminal t,Label unknown){
        constant(b,s.disposition(),2,unknown);Failure f=runtime.partial(b,request,a,start,source,s,t.partial());nonzero(b,f.observation(),unknown);nonzero(b,f.errorCode(),unknown);
        b.move(t.observation(),f.observation());b.move(t.error(),f.errorCode());b.literal(t.completion(),2);b.jump(t.done());
    }
    private static void fieldTag(R8WordBuilder b,ValueShape shape,String selector,String member,Field f,Label unknown){
        write(b,shape,children(selector,member,"@tag"),f.state());Label missing=b.label("process-partial-unavailable");
        b.branchZero(eq(b,f.state(),b.literal(1)),missing);write(b,shape,children(selector,member,"UNAVAILABLE","@tag"),f.reason());b.mark(missing);
    }
    private static void identity(R8WordBuilder b,Runtime runtime,Request request,Admission a,Start start,Source source,Terminal t,Label unknown){
        Sample s=runtime.observeIdentity(b,request,a,source);sample(b,runtime,request,a,source,start,s,t,unknown);constant(b,s.disposition(),0,unknown);
        context(b,request.normal(),"IDENTITY",0,s);complete(b,runtime,request,a,start,source,s,t,unknown);
    }
    private static void lifecycle(R8WordBuilder b,Runtime runtime,Request request,Admission a,Start start,Source source,Terminal t,Label unknown){
        Lifecycle raw=runtime.observeLifecycle(b,request,a,source);Sample s=raw.sample();sample(b,runtime,request,a,source,start,s,t,unknown);Field f=raw.state();observedField(b,f,unknown);
        Label incomplete=b.label("process-lifecycle-partial"),done=b.label("process-partial-state-missing");b.branchZero(eq(b,s.disposition(),b.literal(0)),incomplete);
        constant(b,f.state(),0,unknown);atMost(b,f.primary(),b.literal(1),unknown);constant(b,f.secondary(),0,unknown);
        context(b,request.normal(),"LIFECYCLE",1,s);write(b,request.normal(),children("LIFECYCLE","state","@tag"),f.primary());complete(b,runtime,request,a,start,source,s,t,unknown);
        b.mark(incomplete);context(b,request.partial(),"LIFECYCLE",1,s);fieldTag(b,request.partial(),"LIFECYCLE","state",f,unknown);
        b.branchZero(eq(b,f.state(),b.literal(0)),done);atMost(b,f.primary(),b.literal(1),unknown);constant(b,f.secondary(),0,unknown);
        write(b,request.partial(),children("LIFECYCLE","state","KNOWN","@tag"),f.primary());b.mark(done);partial(b,runtime,request,a,start,source,s,t,unknown);
    }
    private record Rational(Reg low,Reg high,Reg denominator){}
    private static Reg[] limbs(R8NativeNumerics.Words w,Reg value){return new Reg[]{w.and(value,w.mask32),w.and(w.shr(value,32),w.mask32)};}
    private static Reg pair(R8NativeNumerics.Words w,Reg[] value,int offset){return w.or(w.get(value,offset),w.shl(w.get(value,offset+1),32));}
    private static Reg gcd(R8WordBuilder b,R8NativeNumerics.Words w,Reg x,Reg y){
        Reg first=w.copy(x),second=w.copy(y);Label loop=b.label("process-duration-gcd"),done=b.label("process-duration-gcd-complete");
        b.mark(loop);b.branchZero(second,done);Reg r=pair(w,w.divide(limbs(w,first),limbs(w,second),64).remainder(),0);
        b.move(first,second);b.move(second,r);b.jump(loop);b.mark(done);return first;
    }
    private static Rational rational(R8WordBuilder b,Reg[] raw,Reg factor,Reg divisor,Label unknown){
        nonzero(b,divisor,unknown);var w=new R8NativeNumerics.Words(b,null);Reg[] product=w.multiply(raw,limbs(w,factor));int width=product.length*32;
        Reg remainder=pair(w,w.divide(product,limbs(w,divisor),width).remainder(),0),common=gcd(b,w,divisor,remainder);
        var numerator=w.divide(product,limbs(w,common),width);constant(b,w.any(numerator.remainder()),0,unknown);
        for(int i=4;i<numerator.quotient().length;i++)constant(b,numerator.quotient()[i],0,unknown);
        var denominator=w.divide(limbs(w,divisor),limbs(w,common),64);constant(b,w.any(denominator.remainder()),0,unknown);
        return new Rational(pair(w,numerator.quotient(),0),pair(w,numerator.quotient(),2),pair(w,denominator.quotient(),0));
    }
    /** Raw counters share the actual source resolution. The TIMEVAL case normalizes seconds and microseconds
     * into one exact wide nanosecond count before reduction. */
    private static Reg[] rawCounter(R8WordBuilder b,Field f,Cpu raw,Label unknown){
        var w=new R8NativeNumerics.Words(b,null);Reg[] count=w.array(3);Label timeval=b.label("process-cpu-timeval"),done=b.label("process-cpu-raw-ready");
        b.branchZero(not(b,eq(b,raw.sourceKind(),b.literal(MAC_TIMEVAL))),timeval);
        constant(b,f.secondary(),0,unknown);w.assign(count,limbs(w,f.primary()));b.jump(done);
        b.mark(timeval);atMost(b,f.secondary(),b.literal(999_999),unknown);
        Reg[] seconds=w.multiply(limbs(w,f.primary()),w.constant(BigInteger.valueOf(1_000_000_000L),1));
        Reg[] micros=w.multiply(limbs(w,f.secondary()),w.constant(BigInteger.valueOf(1000),1));
        Reg[] nanos=w.addMag(seconds,micros,4);constant(b,nanos[3],0,unknown);w.assign(count,nanos);b.mark(done);return count;
    }
    private static void duration(R8WordBuilder b,ValueShape shape,String selector,String member,boolean partial,Rational r){
        List<String> base=partial?children(selector,member,"KNOWN"):children(selector,member);
        var n=new java.util.ArrayList<>(base);n.add("numerator");write(b,shape,n,r.low(),r.high());
        var d=new java.util.ArrayList<>(base);d.add("denominator");write(b,shape,d,r.denominator());
    }
    private static void cpu(R8WordBuilder b,Runtime runtime,Request request,Admission a,Start start,Source source,Terminal t,Label unknown){
        Cpu raw=runtime.observeCpu(b,request,a,source);Sample s=raw.sample();sample(b,runtime,request,a,source,start,s,t,unknown);
        equal(b,raw.sourceKind(),source.sourceKind(),unknown);equal(b,raw.unitNumerator(),source.unitNumerator(),unknown);equal(b,raw.unitDenominator(),source.unitDenominator(),unknown);
        Label live=b.label("process-cpu-live-observation"),receipt=b.label("process-cpu-source-observed");
        b.branchZero(eq(b,raw.sourceKind(),b.literal(MAC_TIMEVAL)),live);nonzero(b,s.retainedFinal(),unknown);b.jump(receipt);
        b.mark(live);constant(b,s.retainedFinal(),0,unknown);nonzero(b,s.dispatchCount(),unknown);b.mark(receipt);
        observedField(b,raw.user(),unknown);observedField(b,raw.system(),unknown);
        var w=new R8NativeNumerics.Words(b,null);Reg[] user=w.array(3),system=w.array(3);
        Label userMissing=b.label("process-cpu-user-missing"),systemMissing=b.label("process-cpu-system-missing");
        b.branchZero(eq(b,raw.user().state(),b.literal(0)),userMissing);w.assign(user,rawCounter(b,raw.user(),raw,unknown));b.mark(userMissing);
        b.branchZero(eq(b,raw.system().state(),b.literal(0)),systemMissing);w.assign(system,rawCounter(b,raw.system(),raw,unknown));b.mark(systemMissing);
        Reg both=and(b,eq(b,raw.user().state(),b.literal(0)),eq(b,raw.system().state(),b.literal(0))),factor=raw.unitNumerator(),divisor=raw.unitDenominator();
        Rational u=rational(b,user,factor,divisor,unknown),sy=rational(b,system,factor,divisor,unknown),total=rational(b,w.addMag(user,system,4),factor,divisor,unknown);
        Label incomplete=b.label("process-cpu-partial");b.branchZero(eq(b,s.disposition(),b.literal(0)),incomplete);constant(b,both,1,unknown);
        context(b,request.normal(),"CPU_TIME",2,s);duration(b,request.normal(),"CPU_TIME","user",false,u);duration(b,request.normal(),"CPU_TIME","system",false,sy);duration(b,request.normal(),"CPU_TIME","total",false,total);
        complete(b,runtime,request,a,start,source,s,t,unknown);
        b.mark(incomplete);context(b,request.partial(),"CPU_TIME",2,s);
        partialDuration(b,request.partial(),"user",raw.user(),u,unknown);partialDuration(b,request.partial(),"system",raw.system(),sy,unknown);
        Field totalState=combinedField(b,raw.user(),raw.system(),b.literal(0));partialDuration(b,request.partial(),"total",totalState,total,unknown);
        partial(b,runtime,request,a,start,source,s,t,unknown);
    }
    private static void partialDuration(R8WordBuilder b,ValueShape shape,String name,Field f,Rational value,Label unknown){
        fieldTag(b,shape,"CPU_TIME",name,f,unknown);Label missing=b.label("process-duration-not-known");b.branchZero(eq(b,f.state(),b.literal(0)),missing);
        duration(b,shape,"CPU_TIME",name,true,value);b.mark(missing);
    }
    private static Field combinedField(R8WordBuilder b,Field first,Field second,Reg primary){
        var w=new R8NativeNumerics.Words(b,null);Reg state=w.choose(ult(b,first.state(),second.state()),second.state(),first.state());
        Reg reason=w.choose(eq(b,first.state(),b.literal(1)),first.reason(),second.reason());
        return new Field(state,reason,primary,b.literal(0),first.evidence());
    }
    private static void resident(R8WordBuilder b,BoundProvider provider,Runtime runtime,Request request,Admission a,Start start,Source source,Terminal t,Label unknown){
        Resident raw=runtime.observeResident(b,request,a,source);Sample s=raw.sample();sample(b,runtime,request,a,source,start,s,t,unknown);
        constant(b,s.retainedFinal(),0,unknown);nonzero(b,s.dispatchCount(),unknown);
        equal(b,raw.sourceKind(),source.sourceKind(),unknown);equal(b,raw.includeHugetlb(),source.includeHugetlb(),unknown);observedField(b,raw.resident(),unknown);
        Field value=raw.resident();
        Reg state=b.fresh(),reason=b.fresh(),bytes=b.fresh();b.move(state,value.state());b.move(reason,value.reason());b.literal(bytes,0);
        Label noHuge=b.label("process-resident-no-separate-hugetlb"),combined=b.label("process-resident-fields");
        Reg huge=b.fresh();b.literal(huge,0);
        if(linux(provider)){
            b.branchZero(raw.includeHugetlb(),noHuge);observedField(b,raw.hugetlb(),unknown);Field joined=combinedField(b,value,raw.hugetlb(),bytes);
            b.move(state,joined.state());b.move(reason,joined.reason());b.move(huge,raw.hugetlb().primary());b.mark(noHuge);
        }
        b.branchZero(eq(b,state,b.literal(0)),combined);constant(b,value.secondary(),0,unknown);
        if(linux(provider)){
            Label noHugeCheck=b.label("process-resident-no-huge-counter");b.branchZero(raw.includeHugetlb(),noHugeCheck);constant(b,raw.hugetlb().secondary(),0,unknown);b.mark(noHugeCheck);
            b.move(bytes,checkedMultiply(b,checkedAdd(b,value.primary(),huge,unknown),1024,unknown));
        }else b.move(bytes,value.primary());
        b.mark(combined);
        Label incomplete=b.label("process-resident-partial");b.branchZero(eq(b,s.disposition(),b.literal(0)),incomplete);constant(b,state,0,unknown);
        context(b,request.normal(),"RESIDENT_MEMORY",3,s);write(b,request.normal(),children("RESIDENT_MEMORY","resident_bytes"),bytes);complete(b,runtime,request,a,start,source,s,t,unknown);
        b.mark(incomplete);context(b,request.partial(),"RESIDENT_MEMORY",3,s);fieldTag(b,request.partial(),"RESIDENT_MEMORY","resident_bytes",new Field(state,reason,bytes,b.literal(0),value.evidence()),unknown);
        Label missing=b.label("process-resident-no-exact-byte-count");b.branchZero(eq(b,state,b.literal(0)),missing);
        write(b,request.partial(),children("RESIDENT_MEMORY","resident_bytes","KNOWN"),bytes);b.mark(missing);partial(b,runtime,request,a,start,source,s,t,unknown);
    }
    static Result emit(R8WordBuilder b,Runtime runtime,Request request){
        BoundProvider p=Objects.requireNonNull(runtime.provider());Environment env=request.environment();
        if(p.recipe.target()!=b.target()||!p.binding.authorityType().equals(request.capability().type())||!p.binding.tokenType().equals(request.effect().type())||
                !SELECTOR.equals(request.selector().type().id())||!p.binding.t().equals(request.normal().type().id())||!p.binding.p().equals(request.partial().type().id()))
            throw invalid("Actual ProcessInfo nominal input/result differs");
        List<Reg> normal=request.normal().pieces().stream().map(Piece::register).toList(),partial=request.partial().pieces().stream().map(Piece::register).toList();
        Reg completion=b.fresh(),observation=b.fresh(),error=b.fresh();for(Reg r:normal)b.literal(r,0);for(Reg r:partial)b.literal(r,0);
        for(Reg r:List.of(completion,observation,error))b.literal(r,0);Terminal t=new Terminal(completion,observation,error,normal,partial,b.label("process-info-result"));
        Label denied=b.label("process-info-denied"),preUnknown=b.label("process-info-admission-unknown"),unavailable=b.label("process-info-not-started"),unknown=b.label("process-info-unknown"),
                lockedDenied=b.label("process-info-locked-denied"),lockedUnknown=b.label("process-info-locked-unknown");
        IdentityCurrent current=R8NativeActorLowering.currentIdentity(b,env.context(),preUnknown);
        equal(b,current.actorId(),env.actor(),preUnknown);equal(b,current.actorScope(),env.scope(),preUnknown);
        Reg selector=request.selector().single();atMost(b,selector,b.literal(3),denied);
        Admission a=runtime.admit(b,request,current,denied,preUnknown);admission(b,request,a,current,unknown);
        Reg selectedRight=and(b,a.selectedRightsMask(),binary(b,"SHL",b.literal(1),selector));nonzero(b,selectedRight,unavailable);
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);
        checkInputs(b,request,a,directory,lockedDenied,lockedUnknown);release(b,gate);
        for(int i=0;i<SELECTORS.size();i++){
            Label next=b.label("process-info-next-selector");b.branchZero(eq(b,selector,b.literal(i)),next);
            Source source=source(b,p,runtime,request,a,SELECTORS.get(i),unavailable,unknown);Start start=start(b,runtime,request,a,source,unavailable,unknown);
            switch(i){
                case 0->identity(b,runtime,request,a,start,source,t,unknown);
                case 1->lifecycle(b,runtime,request,a,start,source,t,unknown);
                case 2->cpu(b,runtime,request,a,start,source,t,unknown);
                case 3->resident(b,p,runtime,request,a,start,source,t,unknown);
                default->throw invalid("Unknown process selector");
            }
            b.jump(unknown);b.mark(next);
        }
        b.jump(unknown);b.mark(lockedDenied);release(b,gate);b.jump(unavailable);b.mark(lockedUnknown);release(b,gate);b.jump(unknown);
        b.mark(unavailable);b.move(observation,runtime.notStarted(b,request,a));nonzero(b,observation,unknown);b.literal(completion,3);b.jump(t.done());
        b.mark(denied);b.move(observation,runtime.deniedBefore(b,request));nonzero(b,observation,preUnknown);b.literal(completion,3);b.jump(t.done());
        b.mark(preUnknown);b.move(observation,runtime.unknownBefore(b,request));b.literal(completion,4);b.jump(t.done());
        b.mark(unknown);b.move(observation,runtime.unknown(b,request,a));b.literal(completion,4);b.literal(error,0);
        for(Reg r:normal)b.literal(r,0);for(Reg r:partial)b.literal(r,0);
        b.mark(t.done());return new Result(completion,observation,error,normal,partial);
    }
}
