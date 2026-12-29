package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorLowering.IdentityCurrent;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ImmutableView;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Exact native clock sample and approved environment-name lookup, with observed typed service settlement. */
final class R8NativeTimeEnvironmentLowering {
    private static final String CLOCK_SELECTOR="r8.h.fb2ba22b36d145a08f0a40716dbb9001be210510712fe1ed210a8c253264c34c";
    private static final long NANOSECONDS=1_000_000_000L,TICKS_PER_SECOND=10_000_000L,UNIX_FILETIME=116_444_736_000_000_000L;
    private static final long ERROR_ENVVAR_NOT_FOUND=203,MAX_DWORD=0xffff_ffffL;
    static boolean supportsService(String id){return Set.of("os.time.now","os.environment.get").contains(id);}
    private static boolean windows(R8Product.Target target){return target.id.startsWith("T-W");}
    private static void same(Object expected,Object actual,String label){if(!Objects.equals(expected,actual))throw invalid(label+" differs");}
    static final class BoundProvider {
        final R8NativeServiceLowering.SelectedRecipe selected;final R8ServiceDomain.Binding binding;final ContentRef provider;
        final long heapLimit;final long monotonicClock,utcClock;
        BoundProvider(R8NativeServiceLowering.SelectedRecipe selected,R8ServiceDomain.Binding binding,ContentRef provider,long heapLimit,long monotonicClock,long utcClock){this.selected=selected;this.binding=binding;this.provider=provider;this.heapLimit=heapLimit;this.monotonicClock=monotonicClock;this.utcClock=utcClock;}
    }
    static BoundProvider bind(R8EvidenceStore store,R8Budget.Profile budget,R8NativeServiceLowering.SelectedRecipe selected,R8ServiceDomain.Binding binding,ContentRef provider){
        String service=binding.serviceId();if(!supportsService(service)||!service.equals(selected.serviceId())||!"TARGET_NATIVE".equals(selected.route()))throw invalid("Exact selected time/environment recipe required");
        var route=R8StandardServiceRoute.verify(store,budget,binding,selected.target());same(route.reference(),selected.recipeRef(),"Actual standard route");store.verifyPresent(provider);store.verifyPresent(binding.ref());
        var proof=store.readJson(provider);same("NativeTimeEnvironmentProvider/1",proof.get("kind"),"Provider kind");same(service,proof.get("service_id"),"Provider service");same(selected.target().id,proof.get("target"),"Provider target");
        same(binding.ref().sha256(),proof.get("service_binding_sha256"),"Accepted service binding");same(route.reference().sha256(),proof.get("selected_route_sha256"),"Actual selected route");same(binding.t(),proof.get("complete_type_id"),"Complete result type");
        var endpoints=Json.array(route.document().get("selected_endpoints")).stream().map(Json::object).toList();same(endpoints,proof.get("native_endpoints"),"Actual immutable endpoint identities");
        Set<String> names=new java.util.LinkedHashSet<>();for(var endpoint:endpoints){same("APPROVED_NATIVE_API",endpoint.get("kind"),"Native endpoint kind");if(!names.add(Json.text(endpoint.get("native_symbol_or_protocol_id"))))throw invalid("Repeated native endpoint");}
        boolean win=windows(selected.target()),time=service.equals("os.time.now");
        String errno=selected.target().id.startsWith("T-M")?"__error":"__errno_location";
        Set<String> required=time?(win?Set.of("QueryPerformanceCounter","QueryPerformanceFrequency","GetSystemTimePreciseAsFileTime","GetLastError"):Set.of("clock_gettime",errno)):(win?Set.of("GetEnvironmentVariableW","SetLastError","GetLastError"):Set.of("getenv",errno));same(required,names,"Exact endpoint population");
        for(String field:List.of("actual_guard_ref","runtime_profile_ref","capability_scope_ref","native_layout_ref","effect_token_plan_ref","reservation_plan_ref","endpoint_observer_ref","terminal_observer_ref","provider_artifact_ref","typed_endpoint_abi_ref"))store.verifyPresent(ContentRef.read(proof.get(field)));
        long mono=0,utc=0;if(time){
            store.verifyPresent(ContentRef.read(proof.get("clock_origin_plan_ref")));store.verifyPresent(ContentRef.read(proof.get("clock_selector_header_ref")));
            if(!win){
                mono=Long.parseLong(Json.text(proof.get("clock_monotonic_id")));utc=Long.parseLong(Json.text(proof.get("clock_realtime_id")));
                if(mono==utc||mono<Integer.MIN_VALUE||mono>Integer.MAX_VALUE||utc<Integer.MIN_VALUE||utc>Integer.MAX_VALUE)throw invalid("Actual target clockid_t selectors differ");
                var layouts=Json.object(Json.parse(R8Product.current().exactRowAsset("DP15_FinalStandardServicePlanBindingsNativeLayouts.jsonl","id","STD-NATIVE-LAYOUT-"+selected.target().id)));
                Map<String,Object> timespec=Json.object(Json.object(layouts.get("physical_layouts")).get("timespec"));same("16",timespec.get("size").toString(),"timespec size");same("8",timespec.get("align").toString(),"timespec alignment");
                Map<String,Object> fields=Json.object(timespec.get("fields"));same("0",Json.array(fields.get("tv_sec")).get(0).toString(),"timespec seconds offset");same("s64",Json.array(fields.get("tv_sec")).get(1),"timespec seconds type");
                same("8",Json.array(fields.get("tv_nsec")).get(0).toString(),"timespec nanoseconds offset");same("s64",Json.array(fields.get("tv_nsec")).get(1),"timespec nanoseconds type");
            }else store.verifyPresent(ContentRef.read(proof.get("windows_clock_layout_ref")));
        }else for(String field:List.of("approved_environment_plan_ref","environment_stability_plan_ref","bounded_copy_plan_ref","immutable_result_plan_ref"))store.verifyPresent(ContentRef.read(proof.get(field)));
        return new BoundProvider(selected,binding,provider,budget.cap("native_heap"),mono,utc);
    }
    record Request(Environment environment,ValueShape capability,ValueShape argument,ValueShape token,ValueShape payload){
        Request{for(Object x:List.of(environment,capability,argument,token,payload))Objects.requireNonNull(x);}
    }
    record Admission(Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg actor,Reg actorGeneration,Reg scope,Reg sourceSite,Reg sequence,Reg admissionOrdinal,
                     Reg capabilityDescriptor,Reg capabilityHandle,Reg capabilityGeneration,Reg capabilityScope,Reg capabilityLifetime,Reg tokenDescriptor,Reg tokenSequence,Reg tokenDomain,Reg tokenPredecessor,
                     Reg authorization,Reg reservation,Reg endpointBudget){}
    record Origin(Reg identity,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg domain,Reg profile,Reg sourceKind,Reg frequency,Reg evidence){}
    record Start(Reg status,Reg evidence){}
    record PosixClock(Reg status,Reg errno,Reg selectedClock,Reg seconds,Reg nanoseconds,Reg observation,Reg errnoObservation){}
    record WindowsClock(Reg status,Reg nativeCode,Reg value,Reg observation,Reg lastErrorObservation){}
    record FileTime(Reg low,Reg high,Reg observation){}
    /** An actual exclusive guarded scratch extent, including charge and region authority evidence. */
    record Region(Reg base,Reg extent,Reg charge,Reg authority){}
    /** Snapshot/serialized-protected exact target environment scope and all worst-case result backing reserved before start. */
    record EnvScope(Reg environmentId,Reg generation,Reg approvedNameBase,Reg approvedNameLength,Reg approvedNameEvidence,Reg stableMode,Reg stabilityEvidence,
                    Reg maxBytes,Reg maxUnits,Region name,Region wideOutput,Region byteOutput,Reg immutableResultReservation){}
    record PosixEnv(Reg name,Reg pointer,Reg boundedExtent,Reg regionEvidence,Reg observation){}
    record WindowsEnv(Reg name,Reg output,Reg capacityUnits,Reg returned,Reg lastError,Reg resetObservation,Reg lastErrorObservation,Reg confirmedUnits,Reg observation){}
    /** Ordered primary endpoint sample IDs, each with its linked immediate native status observer evidence. */
    record NativeTrace(Reg first,Reg second,Reg dispatchCount){}
    record BytesResult(Reg descriptor,Reg length,Reg evidence){}
    enum Failure {INVALID_SELECTOR,INVALID_NAME,PERMISSION,CLOCK_UNAVAILABLE,CONVERSION_RANGE,NATIVE_FAILURE,RESOURCE_LIMIT,INVALID_UTF16}
    record KnownFailure(Reg observation,Reg errorCode){}
    record Result(Reg completion,Reg observation,Reg errorCode,List<Reg> payload){Result{payload=List.copyOf(payload);}}
    interface Runtime {
        BoundProvider provider();
        Admission admit(R8WordBuilder b,Request request,IdentityCurrent actual,Label denied,Label unknown);
        Origin origin(R8WordBuilder b,Request request,Admission admission,IdentityCurrent actual,Label unavailable,Label unknown);
        EnvScope environment(R8WordBuilder b,Request request,Admission admission,IdentityCurrent actual,Label unavailable,Label denied,Label unknown);
        /** Consume the exact live effect token and retain actual start before any endpoint dispatch. 0 started, 1 not started, otherwise unknown. */
        Start start(R8WordBuilder b,Request request,Admission admission);
        PosixClock clockGettime(R8WordBuilder b,Request request,Admission admission,Reg clockId);
        WindowsClock queryPerformanceFrequency(R8WordBuilder b,Request request,Admission admission);
        WindowsClock queryPerformanceCounter(R8WordBuilder b,Request request,Admission admission);
        FileTime systemTimePrecise(R8WordBuilder b,Request request,Admission admission);
        PosixEnv getenv(R8WordBuilder b,Request request,Admission admission,EnvScope scope,Reg nulTerminatedName);
        WindowsEnv getEnvironmentVariableW(R8WordBuilder b,Request request,Admission admission,EnvScope scope,Reg nulTerminatedName,Reg output,Reg capacityUnits);
        /** Confirm the same actual protected environment snapshot/serialization across all observations and bounded copy. */
        void environmentStable(R8WordBuilder b,Request request,Admission admission,EnvScope scope,Label unknown);
        /** Materialize actual immutable bytes using the already reserved result capacity; the kernel checks all bytes and descriptor ownership. */
        BytesResult retainBytes(R8WordBuilder b,Request request,Admission admission,EnvScope scope,Reg observedBase,Reg length,Label unknown);
        Reg completed(R8WordBuilder b,Request request,Admission admission,Reg startEvidence,NativeTrace actual,List<Reg> payload);
        KnownFailure knownFailure(R8WordBuilder b,Request request,Admission admission,Failure failure,Reg nativeCode,Reg cause);
        Reg notStarted(R8WordBuilder b,Request request,Admission admission);
        Reg deniedBefore(R8WordBuilder b,Request request);
        Reg unknownBefore(R8WordBuilder b,Request request);
        Reg unknown(R8WordBuilder b,Request request,Admission admission);
    }
    private record Terminal(Reg completion,Reg observation,Reg error,Label done,List<Reg> payload){}
    private record Pair(Reg seconds,Reg nanos){}
    private R8NativeTimeEnvironmentLowering(){}

    static Result emit(R8WordBuilder b,Runtime runtime,Request request){
        BoundProvider provider=runtime.provider();String service=provider.selected.serviceId();boolean time=service.equals("os.time.now");
        if(provider.selected.target()!=b.target()||!provider.binding.authorityType().equals(request.capability().type())||!provider.binding.tokenType().equals(request.token().type())||!provider.binding.t().equals(request.payload().type().id())||
                (time?!CLOCK_SELECTOR.equals(request.argument().type().id()):request.argument().type().kind()!=TypeKind.STRING))throw invalid("Exact time/environment admitted operands/result differ");
        List<Reg> words=request.payload().pieces().stream().map(Piece::register).toList();for(Reg word:words)b.literal(word,0);
        Reg status=b.fresh(),observation=b.fresh(),error=b.fresh();for(Reg r:List.of(status,observation,error))b.literal(r,0);Terminal terminal=new Terminal(status,observation,error,b.label("time-env-result"),words);
        Label deniedBefore=b.label("time-env-denied-before"),preUnknown=b.label("time-env-prestart-unknown"),unavailable=b.label("time-env-unavailable"),unknown=b.label("time-env-unknown"),permission=b.label("time-env-permission"),lockedPermission=b.label("time-env-locked-permission"),lockedUnknown=b.label("time-env-locked-unknown");
        Environment env=request.environment();IdentityCurrent current=R8NativeActorLowering.currentIdentity(b,env.context(),preUnknown);equal(b,current.actorId(),env.actor(),preUnknown);equal(b,current.actorScope(),env.scope(),preUnknown);
        Admission admission=runtime.admit(b,request,current,deniedBefore,preUnknown);checkAdmission(b,request,current,admission,unknown);
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);checkInputs(b,request,admission,directory,lockedPermission,lockedUnknown);release(b,gate);
        if(time)time(b,runtime,request,provider,admission,current,terminal,unavailable,unknown);else environment(b,runtime,request,provider,admission,current,terminal,unavailable,permission,unknown);
        b.mark(lockedPermission);release(b,gate);b.jump(permission);b.mark(lockedUnknown);release(b,gate);b.jump(unknown);
        b.mark(permission);known(b,runtime,request,admission,Failure.PERMISSION,b.literal(0),admission.authorization(),terminal,unknown);
        b.mark(unavailable);Reg blocked=runtime.notStarted(b,request,admission);nonzero(b,blocked,unknown);b.move(observation,blocked);b.literal(status,3);b.jump(terminal.done());
        b.mark(deniedBefore);Reg denied=runtime.deniedBefore(b,request);nonzero(b,denied,preUnknown);b.move(observation,denied);b.literal(status,3);b.jump(terminal.done());
        b.mark(preUnknown);b.move(observation,runtime.unknownBefore(b,request));b.literal(status,2);b.jump(terminal.done());
        b.mark(unknown);b.move(observation,runtime.unknown(b,request,admission));b.literal(status,2);b.jump(terminal.done());
        b.mark(terminal.done());return new Result(status,observation,error,words);
    }
    private static void checkAdmission(R8WordBuilder b,Request request,IdentityCurrent current,Admission actual,Label invalid){
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.actorId(),current.actorGeneration(),current.actorScope(),current.occurrenceSequence(),current.admissionOrdinal(),request.capability().single(),request.token().single());
        List<Reg> found=List.of(actual.runtimeInstance(),actual.runLedger(),actual.ledgerGeneration(),actual.authority(),actual.actor(),actual.actorGeneration(),actual.scope(),actual.sequence(),actual.admissionOrdinal(),actual.capabilityDescriptor(),actual.tokenDescriptor());
        for(int i=0;i<found.size();i++)equal(b,found.get(i),expected.get(i),invalid);for(Reg r:List.of(actual.sourceSite(),actual.capabilityHandle(),actual.capabilityGeneration(),actual.capabilityScope(),actual.capabilityLifetime(),actual.tokenDomain(),actual.authorization(),actual.reservation(),actual.endpointBudget()))nonzero(b,r,invalid);
    }
    private static void checkInputs(R8WordBuilder b,Request request,Admission actual,Reg directory,Label denied,Label invalid){
        IdentityCurrent current=R8NativeActorLowering.currentIdentity(b,request.environment().context(),invalid);checkAdmission(b,request,current,actual,invalid);Environment env=request.environment();
        String h="DescriptorHeader",c="CapabilityPayload",t="EffectTokenPayload";
        Reg cap=valueDescriptor(b,directory,actual.capabilityDescriptor(),"capability_handle",env.index(b,request.capability().type()),denied),cp=fixedPayload(b,directory,cap,"CAPABILITY_PAYLOAD",invalid);
        equal(b,field(b,cap,h,"owner_actor_id"),actual.actor(),denied);equal(b,field(b,cap,h,"scope_id"),actual.scope(),denied);equal(b,field(b,cp,c,"owner_actor"),actual.actor(),denied);
        equal(b,field(b,cp,c,"handle"),actual.capabilityHandle(),denied);equal(b,field(b,cp,c,"generation"),actual.capabilityGeneration(),denied);equal(b,field(b,cp,c,"scope"),actual.capabilityScope(),denied);equal(b,field(b,cp,c,"lifetime"),actual.capabilityLifetime(),denied);
        Reg token=valueDescriptor(b,directory,actual.tokenDescriptor(),"effect_token",env.index(b,request.token().type()),denied),tp=fixedPayload(b,directory,token,"EFFECT_TOKEN_PAYLOAD",invalid);
        equal(b,field(b,token,h,"owner_actor_id"),actual.actor(),denied);equal(b,field(b,token,h,"scope_id"),actual.scope(),denied);
        equal(b,field(b,tp,t,"sequence"),actual.tokenSequence(),denied);equal(b,field(b,tp,t,"domain"),actual.tokenDomain(),denied);equal(b,field(b,tp,t,"predecessor"),actual.tokenPredecessor(),denied);
    }
    private static Start begin(R8WordBuilder b,Runtime runtime,Request request,Admission admission,Label unavailable,Label unknown){
        Start start=runtime.start(b,request,admission);Label actual=b.label("time-env-started");b.branchZero(start.status(),actual);b.branchZero(eq(b,start.status(),b.literal(1)),unknown);b.jump(unavailable);b.mark(actual);nonzero(b,start.evidence(),unknown);return start;
    }
    private static void completed(R8WordBuilder b,Runtime runtime,Request request,Admission admission,Start start,NativeTrace actual,Terminal terminal,Label unknown){
        nonzero(b,actual.first(),unknown);Label two=b.label("time-env-two-dispatches"),ready=b.label("time-env-dispatch-trace");
        b.branchZero(eq(b,actual.dispatchCount(),b.literal(1)),two);constant(b,actual.second(),0,unknown);b.jump(ready);
        b.mark(two);constant(b,actual.dispatchCount(),2,unknown);nonzero(b,actual.second(),unknown);constant(b,eq(b,actual.first(),actual.second()),0,unknown);b.mark(ready);
        Reg observation=runtime.completed(b,request,admission,start.evidence(),actual,terminal.payload());nonzero(b,observation,unknown);
        b.move(terminal.observation(),observation);b.literal(terminal.completion(),0);b.jump(terminal.done());
    }
    private static void known(R8WordBuilder b,Runtime runtime,Request request,Admission admission,Failure failure,Reg nativeCode,Reg cause,Terminal terminal,Label unknown){
        nonzero(b,cause,unknown);KnownFailure actual=runtime.knownFailure(b,request,admission,failure,nativeCode,cause);nonzero(b,actual.observation(),unknown);nonzero(b,actual.errorCode(),unknown);
        b.move(terminal.observation(),actual.observation());b.move(terminal.error(),actual.errorCode());b.literal(terminal.completion(),1);b.jump(terminal.done());
    }
    private static void time(R8WordBuilder b,Runtime runtime,Request request,BoundProvider provider,Admission admission,IdentityCurrent current,Terminal terminal,Label unavailable,Label unknown){
        Reg selector=request.argument().single();Label invalidSelector=b.label("clock-selector-invalid"),utc=b.label("clock-utc");atMost(b,selector,b.literal(1),invalidSelector);b.branchZero(eq(b,selector,b.literal(0)),utc);
        Origin origin=runtime.origin(b,request,admission,current,unavailable,unknown);nonzero(b,origin.identity(),unknown);nonzero(b,origin.evidence(),unknown);
        equal(b,origin.runLedger(),current.runLedgerIdentity(),unknown);equal(b,origin.ledgerGeneration(),current.ledgerGeneration(),unknown);equal(b,origin.authority(),current.authority(),unknown);equal(b,origin.domain(),admission.tokenDomain(),unknown);nonzero(b,origin.profile(),unknown);
        boolean win=windows(provider.selected.target());constant(b,origin.sourceKind(),win?2:1,unknown);atMost(b,b.literal(win?3:2),admission.endpointBudget(),unavailable);
        if(win){nonzero(b,origin.frequency(),unknown);constant(b,binary(b,"LSHR",origin.frequency(),b.literal(63)),0,unknown);}else constant(b,origin.frequency(),0,unknown);
        Start monoStart=begin(b,runtime,request,admission,unavailable,unknown);Reg value;NativeTrace trace;
        if(win){
            WindowsClock frequency=runtime.queryPerformanceFrequency(b,request,admission);windowsSample(b,runtime,request,admission,frequency,terminal,unknown);
            Label badFrequency=b.label("clock-frequency-invalid"),converted=b.label("clock-qpc-converted");nonzero(b,frequency.value(),badFrequency);constant(b,binary(b,"LSHR",frequency.value(),b.literal(63)),0,badFrequency);equal(b,frequency.value(),origin.frequency(),unknown);
            WindowsClock tick=runtime.queryPerformanceCounter(b,request,admission);windowsSample(b,runtime,request,admission,tick,terminal,unknown);
            Label range=b.label("clock-qpc-range");constant(b,binary(b,"LSHR",tick.value(),b.literal(63)),0,range);value=scaledTicks(b,tick.value(),frequency.value(),range);trace=new NativeTrace(frequency.observation(),tick.observation(),b.literal(2));
            b.jump(converted);b.mark(range);known(b,runtime,request,admission,Failure.CONVERSION_RANGE,b.literal(0),tick.observation(),terminal,unknown);
            b.mark(badFrequency);known(b,runtime,request,admission,Failure.CLOCK_UNAVAILABLE,b.literal(0),frequency.observation(),terminal,unknown);b.mark(converted);
        }else{
            PosixClock sample=runtime.clockGettime(b,request,admission,b.literal(provider.monotonicClock));posixSample(b,runtime,request,admission,sample,provider.monotonicClock,terminal,unknown);
            Label range=b.label("clock-monotonic-range"),converted=b.label("clock-monotonic-converted");constant(b,binary(b,"LSHR",sample.seconds(),b.literal(63)),0,range);atMost(b,sample.nanoseconds(),b.literal(NANOSECONDS-1),range);
            value=checkedAdd(b,checkedMultiply(b,sample.seconds(),NANOSECONDS,range),sample.nanoseconds(),range);trace=new NativeTrace(sample.observation(),b.literal(0),b.literal(1));b.jump(converted);b.mark(range);known(b,runtime,request,admission,Failure.CONVERSION_RANGE,b.literal(0),sample.observation(),terminal,unknown);b.mark(converted);
        }
        timePayload(b,request.payload(),false,value,b.literal(0),origin.identity());completed(b,runtime,request,admission,monoStart,trace,terminal,unknown);
        b.mark(utc);atMost(b,b.literal(win?1:2),admission.endpointBudget(),unavailable);Start utcStart=begin(b,runtime,request,admission,unavailable,unknown);Pair actual;Reg utcEvidence;
        if(win){FileTime sample=runtime.systemTimePrecise(b,request,admission);nonzero(b,sample.observation(),unknown);atMost(b,sample.low(),b.literal(MAX_DWORD),unknown);atMost(b,sample.high(),b.literal(MAX_DWORD),unknown);
            Reg ticks=binary(b,"OR",sample.low(),binary(b,"SHL",sample.high(),b.literal(32)));actual=filetime(b,ticks);utcEvidence=sample.observation();
        }else{
            PosixClock sample=runtime.clockGettime(b,request,admission,b.literal(provider.utcClock));posixSample(b,runtime,request,admission,sample,provider.utcClock,terminal,unknown);
            Label range=b.label("clock-utc-nanos-invalid"),ok=b.label("clock-utc-nanos-valid");atMost(b,sample.nanoseconds(),b.literal(NANOSECONDS-1),range);actual=new Pair(sample.seconds(),sample.nanoseconds());utcEvidence=sample.observation();b.jump(ok);
            b.mark(range);known(b,runtime,request,admission,Failure.CONVERSION_RANGE,b.literal(0),sample.observation(),terminal,unknown);b.mark(ok);
        }
        timePayload(b,request.payload(),true,actual.seconds(),actual.nanos(),b.literal(0));completed(b,runtime,request,admission,utcStart,new NativeTrace(utcEvidence,b.literal(0),b.literal(1)),terminal,unknown);
        b.mark(invalidSelector);known(b,runtime,request,admission,Failure.INVALID_SELECTOR,b.literal(0),admission.authorization(),terminal,unknown);
    }
    private static void posixSample(R8WordBuilder b,Runtime runtime,Request request,Admission admission,PosixClock sample,long selected,Terminal terminal,Label unknown){
        constant(b,sample.selectedClock(),selected,unknown);nonzero(b,sample.observation(),unknown);Label success=b.label("clock_gettime-success");b.branchZero(sample.status(),success);
        require(b,binary(b,"OR",eq(b,sample.status(),b.literal(-1L)),eq(b,sample.status(),b.literal(MAX_DWORD))),unknown);nonzero(b,sample.errno(),unknown);nonzero(b,sample.errnoObservation(),unknown);constant(b,eq(b,sample.errnoObservation(),sample.observation()),0,unknown);
        known(b,runtime,request,admission,Failure.NATIVE_FAILURE,sample.errno(),sample.observation(),terminal,unknown);b.mark(success);
    }
    private static void windowsSample(R8WordBuilder b,Runtime runtime,Request request,Admission admission,WindowsClock sample,Terminal terminal,Label unknown){
        nonzero(b,sample.observation(),unknown);atMost(b,sample.status(),b.literal(MAX_DWORD),unknown);Label success=b.label("windows-clock-success");b.branchZero(eq(b,sample.status(),b.literal(0)),success);
        nonzero(b,sample.lastErrorObservation(),unknown);constant(b,eq(b,sample.lastErrorObservation(),sample.observation()),0,unknown);known(b,runtime,request,admission,Failure.NATIVE_FAILURE,sample.nativeCode(),sample.observation(),terminal,unknown);b.mark(success);
    }
    private static Reg[] limbs(R8NativeNumerics.Words w,Reg value){return new Reg[]{w.and(value,w.mask32),w.and(w.shr(value,32),w.mask32)};}
    private static Reg join(R8NativeNumerics.Words w,Reg[] words){return w.or(w.get(words,0),w.shl(w.get(words,1),32));}
    /** floor(unsigned ticks * 1e9 / positive frequency), via real wide limbs before range-checking the u64 result. */
    private static Reg scaledTicks(R8WordBuilder b,Reg ticks,Reg frequency,Label overflow){
        var w=new R8NativeNumerics.Words(b,null);Reg[] numerator=w.multiply(limbs(w,ticks),w.constant(BigInteger.valueOf(NANOSECONDS),1));
        var divided=w.divide(numerator,limbs(w,frequency),96);constant(b,divided.quotient()[2],0,overflow);return join(w,divided.quotient());
    }
    private static Pair filetime(R8WordBuilder b,Reg ticks){
        var w=new R8NativeNumerics.Words(b,null);Reg epoch=b.literal(UNIX_FILETIME),negative=ult(b,ticks,epoch),magnitude=w.choose(negative,sub(b,epoch,ticks),sub(b,ticks,epoch));
        var divided=w.divide(limbs(w,magnitude),w.constant(BigInteger.valueOf(TICKS_PER_SECOND),1),64);Reg q=join(w,divided.quotient()),r=join(w,divided.remainder());
        Reg nonzero=not(b,eq(b,r,b.literal(0))),negativeSeconds=sub(b,b.literal(0),add(b,q,nonzero));Reg negativeFraction=w.choose(nonzero,sub(b,b.literal(TICKS_PER_SECOND),r),b.literal(0));
        return new Pair(w.choose(negative,negativeSeconds,q),binary(b,"MULLO",w.choose(negative,negativeFraction,r),b.literal(100)));
    }
    private static void timePayload(R8WordBuilder b,ValueShape shape,boolean utc,Reg value,Reg nanos,Reg origin){
        String active=utc?"UTC_REALTIME":"MONOTONIC";for(Piece piece:shape.pieces()){
            List<R8LegalIR.PathStep> path=piece.path();if(path.size()==1&&path.get(0).kind().equals("VARIANT_TAG")){b.literal(piece.register(),utc?1:0);continue;}
            if(path.size()<2||!path.get(0).kind().equals("VARIANT_PAYLOAD")||!path.get(0).id().equals(active))continue;
            switch(path.get(1).id()){
                case "value","seconds"->b.move(piece.register(),value);
                case "nanoseconds"->b.move(piece.register(),nanos);
                case "origin"->b.move(piece.register(),origin);
                case "unit"->b.literal(piece.register(),0);
                default->throw invalid("Exact TimeObservation logical field differs");
            }
        }
    }
    private static void region(R8WordBuilder b,Region region,Label invalid){
        Label empty=b.label("env-region-empty"),done=b.label("env-region-ready");b.branchZero(region.extent(),empty);pointer(b,region.base(),1,invalid);nonzero(b,region.charge(),invalid);nonzero(b,region.authority(),invalid);checkedAdd(b,region.base(),region.extent(),invalid);b.jump(done);b.mark(empty);constant(b,region.base(),0,invalid);b.mark(done);
    }
    private static void disjoint(R8WordBuilder b,Reg a,Reg bytes,Reg c,Reg otherBytes,Label invalid){
        Reg end=checkedAdd(b,a,bytes,invalid),otherEnd=checkedAdd(b,c,otherBytes,invalid);
        constant(b,and(b,and(b,not(b,eq(b,bytes,b.literal(0))),not(b,eq(b,otherBytes,b.literal(0)))),and(b,ult(b,a,otherEnd),ult(b,c,end))),0,invalid);
    }
    private static void environment(R8WordBuilder b,Runtime runtime,Request request,BoundProvider provider,Admission admission,IdentityCurrent current,Terminal terminal,Label unavailable,Label permission,Label unknown){
        Environment env=request.environment();EnvScope scope=runtime.environment(b,request,admission,current,unavailable,permission,unknown);boolean win=windows(provider.selected.target());
        for(Reg actual:List.of(scope.environmentId(),scope.generation(),scope.approvedNameEvidence(),scope.stabilityEvidence(),scope.immutableResultReservation()))nonzero(b,actual,unknown);
        require(b,binary(b,"OR",eq(b,scope.stableMode(),b.literal(1)),eq(b,scope.stableMode(),b.literal(2))),unknown);atMost(b,scope.maxBytes(),b.literal(provider.heapLimit),unknown);
        region(b,scope.name(),unknown);region(b,scope.byteOutput(),unknown);atMost(b,scope.maxBytes(),scope.byteOutput().extent(),unknown);
        if(win){region(b,scope.wideOutput(),unknown);nonzero(b,scope.maxUnits(),unknown);atMost(b,scope.maxUnits(),b.literal(MAX_DWORD),unknown);atMost(b,checkedMultiply(b,scope.maxUnits(),2,unknown),scope.wideOutput().extent(),unknown);}
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);Label lockedBad=b.label("environment-locked-unknown"),lockedName=b.label("environment-name-invalid"),lockedPermission=b.label("environment-name-permission"),lockedLimit=b.label("environment-name-capacity");
        acquire(b,gate);checkInputs(b,request,admission,directory,lockedPermission,lockedBad);ImmutableView name=R8NativeManagedLowering.immutable(b,request.argument(),env,directory,lockedBad);R8NativeManagedLowering.validateUtf8(b,name,lockedBad);
        nonzero(b,name.length(),lockedName);equal(b,name.length(),scope.approvedNameLength(),lockedPermission);pointer(b,scope.approvedNameBase(),1,lockedBad);checkedAdd(b,scope.approvedNameBase(),name.length(),lockedBad);
        for(Region part:win?List.of(scope.name(),scope.wideOutput(),scope.byteOutput()):List.of(scope.name(),scope.byteOutput())){
            disjoint(b,part.base(),part.extent(),name.address(),name.length(),lockedBad);disjoint(b,part.base(),part.extent(),scope.approvedNameBase(),scope.approvedNameLength(),lockedBad);
        }
        disjoint(b,scope.name().base(),scope.name().extent(),scope.byteOutput().base(),scope.byteOutput().extent(),lockedBad);
        if(win){disjoint(b,scope.wideOutput().base(),scope.wideOutput().extent(),scope.name().base(),scope.name().extent(),lockedBad);disjoint(b,scope.wideOutput().base(),scope.wideOutput().extent(),scope.byteOutput().base(),scope.byteOutput().extent(),lockedBad);}
        Reg index=b.fresh();b.literal(index,0);Label nameScan=b.label("environment-name-scan"),nameReady=b.label("environment-name-checked");
        b.mark(nameScan);b.branchZero(ult(b,index,name.length()),nameReady);Reg octet=loadByte(b,add(b,name.address(),index),0);nonzero(b,octet,lockedName);constant(b,eq(b,octet,b.literal(61)),0,lockedName);equal(b,octet,loadByte(b,add(b,scope.approvedNameBase(),index),0),lockedPermission);b.move(index,add(b,index,b.literal(1)));b.jump(nameScan);b.mark(nameReady);
        if(win)nameUtf16(b,name,scope.name(),lockedLimit,lockedBad);else{
            atMost(b,checkedAdd(b,name.length(),b.literal(1),lockedLimit),scope.name().extent(),lockedLimit);copy(b,scope.name().base(),name.address(),name.length());b.storeByte(add(b,scope.name().base(),name.length()),0,b.literal(0));
        }
        release(b,gate);atMost(b,b.literal(win?6:1),admission.endpointBudget(),unavailable);
        Start start=begin(b,runtime,request,admission,unavailable,unknown);Reg present=b.fresh(),length=b.fresh(),cause=b.fresh();NativeTrace trace=new NativeTrace(b.fresh(),b.fresh(),b.fresh());
        for(Reg r:List.of(present,length,cause,trace.first(),trace.second(),trace.dispatchCount()))b.literal(r,0);
        Label decoded=b.label("environment-decoded"),resource=b.label("environment-output-limit"),badEncoding=b.label("environment-output-invalid"),nativeFailure=b.label("environment-native-failure");Reg nativeCode=b.fresh();b.literal(nativeCode,0);
        if(win)windowsEnvironment(b,runtime,request,admission,scope,present,length,cause,trace,nativeCode,decoded,resource,badEncoding,nativeFailure,unknown);
        else posixEnvironment(b,runtime,request,admission,scope,present,length,cause,trace,decoded,resource,unknown);
        b.mark(decoded);runtime.environmentStable(b,request,admission,scope,unknown);nonzero(b,cause,unknown);
        Reg descriptor=b.fresh();b.literal(descriptor,0);Label payloadReady=b.label("environment-payload-ready");b.branchZero(present,payloadReady);b.branchZero(length,payloadReady);
        BytesResult result=runtime.retainBytes(b,request,admission,scope,scope.byteOutput().base(),length,unknown);nonzero(b,result.evidence(),unknown);equal(b,result.length(),length,unknown);nonzero(b,result.descriptor(),unknown);
        Label retainUnknown=b.label("environment-retained-unknown");acquire(b,gate);Type bytes=env.graph().type("bytes");ImmutableView actual=R8NativeManagedLowering.immutable(b,new ValueShape(bytes,List.of(new Piece(result.descriptor(),0,64),new Piece(result.length(),64,64))),env,directory,retainUnknown);
        equal(b,actual.length(),length,retainUnknown);Reg header=valueDescriptor(b,directory,result.descriptor(),"bytes",env.index(b,bytes),retainUnknown);equal(b,field(b,header,"DescriptorHeader","owner_actor_id"),env.actor(),retainUnknown);equal(b,field(b,header,"DescriptorHeader","scope_id"),env.scope(),retainUnknown);
        compare(b,actual.address(),scope.byteOutput().base(),length,retainUnknown);release(b,gate);b.move(descriptor,result.descriptor());b.jump(payloadReady);
        b.mark(retainUnknown);release(b,gate);b.jump(unknown);b.mark(payloadReady);environmentPayload(b,request.payload(),env,present,descriptor,length);completed(b,runtime,request,admission,start,trace,terminal,unknown);
        b.mark(resource);runtime.environmentStable(b,request,admission,scope,unknown);known(b,runtime,request,admission,Failure.RESOURCE_LIMIT,b.literal(0),cause,terminal,unknown);
        if(win){b.mark(badEncoding);runtime.environmentStable(b,request,admission,scope,unknown);known(b,runtime,request,admission,Failure.INVALID_UTF16,b.literal(0),cause,terminal,unknown);b.mark(nativeFailure);runtime.environmentStable(b,request,admission,scope,unknown);known(b,runtime,request,admission,Failure.NATIVE_FAILURE,nativeCode,cause,terminal,unknown);}
        b.mark(lockedBad);release(b,gate);b.jump(unknown);b.mark(lockedPermission);release(b,gate);b.jump(permission);
        b.mark(lockedName);release(b,gate);known(b,runtime,request,admission,Failure.INVALID_NAME,b.literal(0),admission.authorization(),terminal,unknown);
        b.mark(lockedLimit);release(b,gate);known(b,runtime,request,admission,Failure.RESOURCE_LIMIT,b.literal(0),admission.reservation(),terminal,unknown);
    }
    private static void posixEnvironment(R8WordBuilder b,Runtime runtime,Request request,Admission admission,EnvScope scope,Reg present,Reg length,Reg cause,NativeTrace trace,Label decoded,Label resource,Label unknown){
        PosixEnv result=runtime.getenv(b,request,admission,scope,scope.name().base());equal(b,result.name(),scope.name().base(),unknown);nonzero(b,result.observation(),unknown);b.move(cause,result.observation());b.move(trace.first(),result.observation());b.literal(trace.dispatchCount(),1);
        b.branchZero(result.pointer(),decoded);nonzero(b,result.regionEvidence(),unknown);pointer(b,result.pointer(),1,unknown);nonzero(b,result.boundedExtent(),unknown);checkedAdd(b,result.pointer(),result.boundedExtent(),unknown);b.literal(present,1);
        Reg at=b.fresh();b.literal(at,0);Label scan=b.label("environment-posix-length"),found=b.label("environment-posix-terminator");
        b.mark(scan);require(b,ult(b,at,result.boundedExtent()),unknown);Reg value=loadByte(b,add(b,result.pointer(),at),0);b.branchZero(value,found);require(b,ult(b,at,scope.maxBytes()),resource);b.move(at,add(b,at,b.literal(1)));b.jump(scan);
        b.mark(found);b.move(length,at);disjoint(b,result.pointer(),checkedAdd(b,length,b.literal(1),unknown),scope.byteOutput().base(),scope.byteOutput().extent(),unknown);copy(b,scope.byteOutput().base(),result.pointer(),length);b.jump(decoded);
    }
    private static void windowsEnvironment(R8WordBuilder b,Runtime runtime,Request request,Admission admission,EnvScope scope,Reg present,Reg length,Reg cause,NativeTrace trace,Reg nativeCode,
                                           Label decoded,Label resource,Label encoding,Label nativeFailure,Label unknown){
        Reg zero=b.literal(0);WindowsEnv probe=runtime.getEnvironmentVariableW(b,request,admission,scope,scope.name().base(),zero,zero);verifyWindows(b,probe,scope.name().base(),zero,zero,unknown);constant(b,probe.confirmedUnits(),0,unknown);b.move(cause,probe.observation());b.move(trace.first(),probe.observation());b.literal(trace.dispatchCount(),1);b.move(nativeCode,probe.lastError());
        Label copy=b.label("environment-windows-copy"),empty=b.label("environment-windows-empty"),absent=b.label("environment-windows-absent"),nonempty=b.label("environment-windows-copied");
        b.branchZero(eq(b,probe.returned(),zero),copy);b.branchZero(eq(b,probe.lastError(),b.literal(ERROR_ENVVAR_NOT_FOUND)),empty);b.jump(absent);
        b.mark(empty);b.branchZero(eq(b,probe.lastError(),zero),nativeFailure);b.literal(present,1);b.jump(decoded);
        b.mark(absent);b.jump(decoded);b.mark(copy);atMost(b,probe.returned(),scope.maxUnits(),resource);
        WindowsEnv actual=runtime.getEnvironmentVariableW(b,request,admission,scope,scope.name().base(),scope.wideOutput().base(),probe.returned());verifyWindows(b,actual,scope.name().base(),scope.wideOutput().base(),probe.returned(),unknown);b.move(cause,actual.observation());b.move(trace.second(),actual.observation());b.literal(trace.dispatchCount(),2);b.move(nativeCode,actual.lastError());
        b.branchZero(eq(b,actual.returned(),zero),nonempty);
        // A one-unit probe (only terminator) followed by observed success is present empty.
        Label copyFailure=b.label("environment-windows-copy-failure");b.branchZero(eq(b,actual.lastError(),zero),copyFailure);constant(b,probe.returned(),1,unknown);atMost(b,actual.confirmedUnits(),b.literal(1),unknown);b.literal(present,1);b.jump(decoded);
        b.mark(copyFailure);constant(b,eq(b,actual.lastError(),b.literal(ERROR_ENVVAR_NOT_FOUND)),0,unknown);b.jump(nativeFailure);
        b.mark(nonempty);require(b,ult(b,actual.returned(),probe.returned()),unknown);equal(b,checkedAdd(b,actual.returned(),b.literal(1),unknown),probe.returned(),unknown);equal(b,actual.confirmedUnits(),probe.returned(),unknown);
        equal(b,unit(b,scope.wideOutput().base(),actual.returned()),zero,unknown);b.literal(present,1);
        b.move(length,utf16Measure(b,scope.wideOutput().base(),actual.returned(),scope.maxBytes(),resource,encoding));utf16Copy(b,scope.wideOutput().base(),actual.returned(),scope.byteOutput().base(),length,unknown);b.jump(decoded);
    }
    private static void verifyWindows(R8WordBuilder b,WindowsEnv result,Reg name,Reg output,Reg capacity,Label unknown){equal(b,result.name(),name,unknown);equal(b,result.output(),output,unknown);equal(b,result.capacityUnits(),capacity,unknown);nonzero(b,result.observation(),unknown);nonzero(b,result.resetObservation(),unknown);nonzero(b,result.lastErrorObservation(),unknown);constant(b,eq(b,result.resetObservation(),result.observation()),0,unknown);constant(b,eq(b,result.lastErrorObservation(),result.observation()),0,unknown);constant(b,eq(b,result.resetObservation(),result.lastErrorObservation()),0,unknown);atMost(b,result.returned(),b.literal(MAX_DWORD),unknown);atMost(b,result.lastError(),b.literal(MAX_DWORD),unknown);}
    private static void copy(R8WordBuilder b,Reg dst,Reg src,Reg length){Reg i=b.fresh();b.literal(i,0);Label scan=b.label("environment-copy"),done=b.label("environment-copy-done");b.mark(scan);b.branchZero(ult(b,i,length),done);b.storeByte(add(b,dst,i),0,loadByte(b,add(b,src,i),0));b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);}
    private static void compare(R8WordBuilder b,Reg left,Reg right,Reg length,Label invalid){Reg i=b.fresh();b.literal(i,0);Label scan=b.label("environment-immutable-compare"),done=b.label("environment-immutable-compared");b.mark(scan);b.branchZero(ult(b,i,length),done);equal(b,loadByte(b,add(b,left,i),0),loadByte(b,add(b,right,i),0),invalid);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);}
    private static void nameUtf16(R8WordBuilder b,ImmutableView input,Region output,Label limit,Label invalid){
        Reg units=b.fresh(),position=b.fresh();b.literal(units,0);b.literal(position,0);Label loop=b.label("environment-utf16-name"),supplementary=b.label("environment-utf16-name-pair"),advance=b.label("environment-utf16-name-next"),done=b.label("environment-utf16-name-ready");
        b.mark(loop);b.branchZero(ult(b,position,input.length()),done);var scalar=R8NativeManagedLowering.decode(b,input,position,invalid);b.branchZero(ult(b,scalar.value(),b.literal(0x10000)),supplementary);
        atMost(b,checkedMultiply(b,checkedAdd(b,units,b.literal(2),limit),2,limit),output.extent(),limit);storeUnit(b,output.base(),units,scalar.value());b.move(units,add(b,units,b.literal(1)));b.jump(advance);
        b.mark(supplementary);atMost(b,checkedMultiply(b,checkedAdd(b,units,b.literal(3),limit),2,limit),output.extent(),limit);
        Reg delta=sub(b,scalar.value(),b.literal(0x10000));storeUnit(b,output.base(),units,add(b,b.literal(0xd800),binary(b,"LSHR",delta,b.literal(10))));
        storeUnit(b,output.base(),add(b,units,b.literal(1)),add(b,b.literal(0xdc00),and(b,delta,b.literal(0x3ff))));b.move(units,add(b,units,b.literal(2)));
        b.mark(advance);b.move(position,checkedAdd(b,position,scalar.width(),invalid));b.jump(loop);b.mark(done);
        atMost(b,checkedMultiply(b,checkedAdd(b,units,b.literal(1),limit),2,limit),output.extent(),limit);storeUnit(b,output.base(),units,b.literal(0));
    }
    private static void storeUnit(R8WordBuilder b,Reg base,Reg index,Reg value){Reg at=add(b,base,binary(b,"SHL",index,b.literal(1)));b.storeByte(at,0,value);b.storeByte(at,1,binary(b,"LSHR",value,b.literal(8)));}
    private static Reg unit(R8WordBuilder b,Reg base,Reg index){Reg at=add(b,base,binary(b,"SHL",index,b.literal(1)));return binary(b,"OR",loadByte(b,at,0),binary(b,"SHL",loadByte(b,at,1),b.literal(8)));}
    private record Unicode(Reg scalar,Reg units){}
    private static Unicode utf16(R8WordBuilder b,Reg base,Reg i,Reg count,Label invalid){
        Reg first=unit(b,base,i),scalar=b.fresh(),units=b.fresh();b.move(scalar,first);b.literal(units,1);nonzero(b,first,invalid);
        Label single=b.label("environment-utf16-single"),done=b.label("environment-utf16-scalar");
        b.branchZero(and(b,not(b,ult(b,first,b.literal(0xd800))),ult(b,first,b.literal(0xdc00))),single);
        Reg next=add(b,i,b.literal(1));require(b,ult(b,next,count),invalid);Reg low=unit(b,base,next);atMost(b,b.literal(0xdc00),low,invalid);atMost(b,low,b.literal(0xdfff),invalid);
        b.move(scalar,add(b,b.literal(0x10000),add(b,binary(b,"SHL",sub(b,first,b.literal(0xd800)),b.literal(10)),sub(b,low,b.literal(0xdc00)))));b.literal(units,2);b.jump(done);
        b.mark(single);require(b,not(b,and(b,not(b,ult(b,first,b.literal(0xdc00))),ult(b,first,b.literal(0xe000)))),invalid);b.mark(done);return new Unicode(scalar,units);
    }
    private static Reg width(R8WordBuilder b,Reg scalar){Reg result=b.fresh();b.literal(result,4);Label three=b.label("environment-utf8-width-three"),two=b.label("environment-utf8-width-two"),done=b.label("environment-utf8-width");
        b.branchZero(ult(b,scalar,b.literal(0x10000)),done);b.literal(result,3);b.branchZero(ult(b,scalar,b.literal(0x800)),done);b.literal(result,2);b.branchZero(ult(b,scalar,b.literal(0x80)),done);b.literal(result,1);b.mark(done);return result;}
    private static Reg utf16Measure(R8WordBuilder b,Reg base,Reg count,Reg limit,Label overflow,Label invalid){
        Reg i=b.fresh(),length=b.fresh();b.literal(i,0);b.literal(length,0);Label loop=b.label("environment-utf8-measure"),done=b.label("environment-utf8-measured");
        b.mark(loop);b.branchZero(ult(b,i,count),done);Unicode scalar=utf16(b,base,i,count,invalid);b.move(length,checkedAdd(b,length,width(b,scalar.scalar()),overflow));atMost(b,length,limit,overflow);b.move(i,add(b,i,scalar.units()));b.jump(loop);b.mark(done);return length;
    }
    private static void utf16Copy(R8WordBuilder b,Reg source,Reg units,Reg destination,Reg length,Label invalid){
        Reg i=b.fresh(),out=b.fresh();b.literal(i,0);b.literal(out,0);Label loop=b.label("environment-utf8-encode"),done=b.label("environment-utf8-encoded");
        b.mark(loop);b.branchZero(ult(b,i,units),done);Unicode scalar=utf16(b,source,i,units,invalid);Reg n=width(b,scalar.scalar());atMost(b,n,checkedSubtract(b,length,out,invalid),invalid);
        writeUtf8(b,add(b,destination,out),scalar.scalar(),n);b.move(out,add(b,out,n));b.move(i,add(b,i,scalar.units()));b.jump(loop);b.mark(done);equal(b,out,length,invalid);
    }
    private static void writeUtf8(R8WordBuilder b,Reg at,Reg scalar,Reg width){
        Label two=b.label("env-utf8-two"),three=b.label("env-utf8-three"),four=b.label("env-utf8-four"),done=b.label("env-utf8-written");
        b.branchZero(eq(b,width,b.literal(1)),two);b.storeByte(at,0,scalar);b.jump(done);b.mark(two);
        b.branchZero(eq(b,width,b.literal(2)),three);b.storeByte(at,0,binary(b,"OR",b.literal(0xc0),binary(b,"LSHR",scalar,b.literal(6))));continuation(b,at,1,scalar,0);b.jump(done);b.mark(three);
        b.branchZero(eq(b,width,b.literal(3)),four);b.storeByte(at,0,binary(b,"OR",b.literal(0xe0),binary(b,"LSHR",scalar,b.literal(12))));continuation(b,at,1,scalar,6);continuation(b,at,2,scalar,0);b.jump(done);b.mark(four);
        b.storeByte(at,0,binary(b,"OR",b.literal(0xf0),binary(b,"LSHR",scalar,b.literal(18))));continuation(b,at,1,scalar,12);continuation(b,at,2,scalar,6);continuation(b,at,3,scalar,0);b.mark(done);
    }
    private static void continuation(R8WordBuilder b,Reg at,long position,Reg scalar,long shift){Reg part=shift==0?scalar:binary(b,"LSHR",scalar,b.literal(shift));b.storeByte(at,position,binary(b,"OR",b.literal(0x80),and(b,part,b.literal(0x3f))));}
    private static void environmentPayload(R8WordBuilder b,ValueShape shape,Environment env,Reg present,Reg descriptor,Reg length){
        long base=env.layouts().get(shape.type().id()).variant().payloadOffset().longValueExact()*8;
        for(Piece piece:shape.pieces()){
            List<R8LegalIR.PathStep> path=piece.path();if(path.size()==1&&path.get(0).kind().equals("VARIANT_TAG")){b.move(piece.register(),present);continue;}
            if(path.isEmpty()||!path.get(0).kind().equals("VARIANT_PAYLOAD")||!path.get(0).id().equals("PRESENT"))continue;
            if(piece.bitWidth()!=64)throw invalid("Exact EnvironmentValue bytes payload differs");
            if(piece.bitOffset()==base)b.move(piece.register(),descriptor);else if(piece.bitOffset()==base+64)b.move(piece.register(),length);else throw invalid("Unknown EnvironmentValue carrier piece");
        }
    }
}
