package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorLowering.IdentityCurrent;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.TypeKind;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Native typed process operations use the actual D20 supervisor; no user-supplied PID or direct native process endpoint. */
final class R8NativeProcessBroker {
    private static final Set<String> SERVICES=Set.of("os.process.spawn","os.process.wait","process.handle.close");
    private static final String PROGRAM="r8.h.15a40ed3651a2dd3e0506e3a7247d10de270aeb4caefd0f8fb662ee90803fa99";
    private static final String LAUNCH="r8.h.a4f1d494e44e1b7fbc3d0f7a4fc9f7ad267da2df407280ef0e2c73924f8fbb32";
    private static final String DEADLINE="r8.h.ca34bc0e5d3756f39bd6c196c396f1ad61b47d3ba721c67858893fc170dd20cd";
    private static final long MAX_U32=0xffff_ffffL;
    static boolean supportsService(String service){return SERVICES.contains(service);}
    static boolean supports(String service){return supportsService(service);}
    private static void same(Object expected,Object actual,String label){if(!Objects.equals(expected,actual))throw invalid(label+" differs");}
    private R8NativeProcessBroker(){}

    static final class BoundProvider {
        final R8NativeServiceLowering.SelectedRecipe recipe;final R8ServiceDomain.Binding binding;final ContentRef reference;final List<Map<String,Object>> endpoints;
        private BoundProvider(R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef reference,List<Map<String,Object>> endpoints){
            this.recipe=recipe;this.binding=binding;this.reference=reference;this.endpoints=List.copyOf(endpoints);
        }
    }
    static BoundProvider bind(R8EvidenceStore store,R8Budget.Profile budget,R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef provider){
        String service=binding.serviceId();if(!supportsService(service)||!service.equals(recipe.serviceId())||!"D20_BROKER".equals(recipe.route()))throw invalid("Exact D20 process route required");
        var selected=R8StandardServiceRoute.verify(store,budget,binding,recipe.target());same(selected.reference(),recipe.recipeRef(),"Process route");store.verifyPresent(provider);store.verifyPresent(binding.ref());
        var proof=store.readJson(provider);same("NativeProcessBrokerProvider/1",proof.get("kind"),"D20 process provider kind");same(service,proof.get("service_id"),"Process service");same(recipe.target().id,proof.get("target"),"Process target");same(binding.ref().sha256(),proof.get("service_binding_sha256"),"Process service binding");same(selected.reference().sha256(),proof.get("selected_route_sha256"),"Process route digest");
        same(Archive.sha256(R8Product.current().exactRowAsset("DP15_FinalStandardServicePlanBindingsContract.jsonl","id","STD-PROCESS")),proof.get("process_contract_sha256"),"Adopted process contract");
        same(Archive.sha256(R8Product.current().asset("DP20_RevisedProviderContract.jsonl")),proof.get("d20_provider_contract_sha256"),"Adopted D20 provider contract");
        var endpoints=Json.array(selected.document().get("selected_endpoints")).stream().map(Json::object).toList();same(endpoints,proof.get("guard_endpoints"),"Actual exact guarded endpoint population");
        if(endpoints.isEmpty()||endpoints.stream().anyMatch(e->!"APPROVED_GUARD_PROTOCOL".equals(e.get("kind"))))throw invalid("Process operation requires actual guarded protocol, never a native PID operation");
        for(String key:List.of("provider_profile_ref","provider_artifact_ref","guard_channel_ref","guard_binding_ref","run_identity_ref","reserve_action_plan_ref","one_dispatch_plan_ref","observer_generation_plan_ref","supervisor_registry_ref","process_membership_plan_ref","effect_token_plan_ref","actual_effect_observation_ref","settlement_plan_ref","typed_result_plan_ref"))store.verifyPresent(ContentRef.read(proof.get(key)));
        if(service.equals("os.process.spawn")){
            for(String key:List.of("executable_identity_plan_ref","frozen_launch_plan_ref","target_decoder_ref","prearmed_child_domain_ref","publication_reservation_ref"))store.verifyPresent(ContentRef.read(proof.get(key)));
        }else if(service.equals("os.process.wait")){
            for(String key:List.of("monotonic_deadline_plan_ref","exit_status_observer_ref","descendant_quiescence_observer_ref","sole_child_reaper_ref"))store.verifyPresent(ContentRef.read(proof.get(key)));
        }else for(String key:List.of("observer_close_plan_ref","retained_supervisor_custody_ref","sole_child_reaper_ref"))store.verifyPresent(ContentRef.read(proof.get(key)));
        return new BoundProvider(recipe,binding,provider,endpoints);
    }

    record Request(Environment environment,ValueShape capability,ValueShape program,ValueShape launchContext,
                   ValueShape deadline,ValueShape token,ValueShape normal,ValueShape partial){
        Request{for(Object value:List.of(environment,capability,token,partial))Objects.requireNonNull(value);}
    }
    record Capability(Reg descriptor,Reg handle,Reg generation,Reg holderActor,Reg holderScope,Reg capabilityScope,Reg lifetime,Reg ownerActor){}
    record Token(Reg descriptor,Reg sequence,Reg domain,Reg predecessor,Reg ownerActor,Reg scope){}
    /** Protected observed D20 actor identity and supervisor custody, independent of the user observer generation. */
    record Child(Reg actorId,Reg generation,Reg nativeIdentity,Reg membership,Reg supervisor,Reg supervisorGeneration,Reg registryProof,Reg reservation){}
    record Observer(Reg handle,Reg generation,Reg supervisor,Reg supervisorGeneration,Reg registration,Reg liveState,Child child){}
    /** Actual frozen launch bytes/plan and capacity reserved before START_ACTION. No shell, PATH or implicit environment. */
    record LaunchPlan(Reg plan,Reg imageRegistration,Reg verifiedImage,Reg verifiedDependencies,Reg argsEnvelope,Reg explicitEnvironment,
                      Reg approvedWorkingRoot,Reg decoder,Reg prearmedDomain,Reg observerPublication,Reg childReservation,
                      Reg childActor,Reg childGeneration,Reg supervisor,Reg supervisorGeneration,Reg frozenEvidence,
                      List<Reg> programWords,List<Reg> launchWords){
        LaunchPlan{programWords=List.copyOf(programWords);launchWords=List.copyOf(launchWords);}
    }
    /** Normalized actual monotonic deadline, separately accounting the earlier guard/authorization deadline. */
    record Deadline(Reg kind,Reg origin,Reg sampledAt,Reg userEnd,Reg guardEnd,Reg sampleEvidence,Reg normalizedEvidence){}
    record Admission(Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg processScope,Reg actor,Reg actorGeneration,Reg scope,
                     Reg occurrence,Reg ordinal,Reg capability,Reg capabilityGeneration,Reg token,Reg reservation,Reg authorization,Reg guardBinding,
                     Reg lease,Reg startOrdinal,Reg supervisor,Reg supervisorGeneration,Reg custodyProof){}
    /** Common exact authenticated protocol receipt facts. effectTag is the DP07 EffectValue tag. */
    record Receipt(Reg effectTag,Reg actualAction,Reg lease,Reg startOrdinal,Reg observation,Reg errorCode,Reg supervisor,Reg supervisorGeneration){}
    /** created/activated are ObservedState; no synthetic process handle for an uncertain or partial start. */
    record SpawnReceipt(Receipt actual,Reg plan,Reg created,Reg activated,Child child,Reg creationProof,Reg activationProof,Reg unstartedProof){}
    /** rootExit and descendants are independent ObservedState, status kind follows ExitStatus. */
    record WaitReceipt(Receipt actual,Child child,Reg observerHandle,Reg observerGeneration,Reg rootExit,Reg statusKind,Reg statusValue,
                       Reg exitProof,Reg descendants,Reg descendantProof,Reg timedOut,Reg guardStopped,Reg monotonicOrigin,Reg sampledAt,Reg deadlineProof){}
    /** Only the actual observer may close. Independent supervisor custody and active-process reservation persist. */
    record CloseReceipt(Receipt actual,Child child,Reg observerHandle,Reg observerGeneration,Reg closeState,Reg closeProof,Reg retainedCustodyProof){}
    record Published(Reg descriptor,Reg handle,Reg generation,Reg ownerActor,Reg ownerScope,Reg lifetime,Reg capabilityScope,Reg registration){}
    record Terminal(Reg completion,Reg observation,Reg errorCode){}
    record Result(Reg completion,Reg observation,Reg errorCode,List<Reg> normal,List<Reg> partial){Result{normal=List.copyOf(normal);partial=List.copyOf(partial);}}
    interface Runtime {
        BoundProvider provider();
        Admission admit(R8WordBuilder b,Request request,IdentityCurrent current,Capability capability,Token token,Label denied,Label unknown);
        /** Freeze the exact typed readonly launch argument values and actual admitted executable/dependency/guard identity before submission. */
        LaunchPlan prepareLaunch(R8WordBuilder b,Request request,Admission admission,Label denied,Label unknown);
        Observer resolveObserver(R8WordBuilder b,Request request,Admission admission,Capability capability,Label denied,Label unknown);
        Deadline normalizeDeadline(R8WordBuilder b,Request request,Admission admission,Observer observer,Label denied,Label unknown);
        /** All three calls represent a single actual D20 service dispatch, never automatic resend after unknown. */
        SpawnReceipt spawnOnce(R8WordBuilder b,Request request,Admission admission,LaunchPlan launch);
        WaitReceipt waitOnce(R8WordBuilder b,Request request,Admission admission,Observer observer,Deadline deadline);
        CloseReceipt closeOnce(R8WordBuilder b,Request request,Admission admission,Observer observer);
        /** Register and retain the actual child before any observer publication. Partial known creation retains custody and does not return a handle. */
        Reg retainChild(R8WordBuilder b,Request request,Admission admission,LaunchPlan launch,SpawnReceipt actual);
        Published publishObserver(R8WordBuilder b,Request request,Admission admission,LaunchPlan launch,SpawnReceipt actual);
        /** Preserve actual exit/descendant facts. Only authenticated quiescence may release active-process budget. Never consume observer. */
        Reg retainWait(R8WordBuilder b,Request request,Admission admission,Observer observer,WaitReceipt actual,boolean retireProcessReservation);
        /** Consume exact observer generation only after actual close, while retaining sole supervisor/reaper custody. */
        Reg retireObserver(R8WordBuilder b,Request request,Admission admission,Observer observer,CloseReceipt actual);
        Terminal settle(R8WordBuilder b,Request request,Admission admission,Receipt actual,Reg expectedTag,List<Reg> normal,List<Reg> partial);
        Terminal deniedBefore(R8WordBuilder b,Request request);Reg unknownBefore(R8WordBuilder b,Request request);
        Terminal notStarted(R8WordBuilder b,Request request,Admission admission);
        /** Hold all unresolved effect reservations, preserve already authenticated observations, prohibit repeat dispatch. */
        Reg unknown(R8WordBuilder b,Request request,Admission admission,Reg dispatched,Reg actualObservation);
    }

    private static Capability capability(R8WordBuilder b,Request request,Reg directory,Label denied,Label unknown){
        var env=request.environment();Reg id=request.capability().single(),d=valueDescriptor(b,directory,id,"capability_handle",env.index(b,request.capability().type()),denied);
        Reg payload=fixedPayload(b,directory,d,"CAPABILITY_PAYLOAD",unknown);String kind="CapabilityPayload",header="DescriptorHeader";
        Capability actual=new Capability(id,field(b,payload,kind,"handle"),field(b,payload,kind,"generation"),field(b,d,header,"owner_actor_id"),field(b,d,header,"scope_id"),field(b,payload,kind,"scope"),field(b,payload,kind,"lifetime"),field(b,payload,kind,"owner_actor"));
        for(Reg value:List.of(actual.handle(),actual.generation(),actual.holderActor(),actual.holderScope(),actual.capabilityScope(),actual.lifetime(),actual.ownerActor()))nonzero(b,value,unknown);
        return actual;
    }
    private static Token token(R8WordBuilder b,Request request,Reg directory,Label denied,Label unknown){
        var env=request.environment();Reg id=request.token().single(),d=valueDescriptor(b,directory,id,"effect_token",env.index(b,request.token().type()),denied);
        Reg payload=fixedPayload(b,directory,d,"EFFECT_TOKEN_PAYLOAD",unknown);String kind="EffectTokenPayload",header="DescriptorHeader";
        Token actual=new Token(id,field(b,payload,kind,"sequence"),field(b,payload,kind,"domain"),field(b,payload,kind,"predecessor"),field(b,d,header,"owner_actor_id"),field(b,d,header,"scope_id"));
        nonzero(b,actual.domain(),unknown);equal(b,actual.ownerActor(),env.actor(),denied);equal(b,actual.scope(),env.scope(),denied);return actual;
    }
    private static void checkAdmission(R8WordBuilder b,Request request,IdentityCurrent current,Capability capability,Token token,Admission actual,Label unknown){
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.processScope(),current.actorId(),current.actorGeneration(),current.actorScope(),current.occurrenceSequence(),current.admissionOrdinal(),capability.handle(),capability.generation(),token.descriptor());
        List<Reg> supplied=List.of(actual.runtimeInstance(),actual.runLedger(),actual.ledgerGeneration(),actual.authority(),actual.processScope(),actual.actor(),actual.actorGeneration(),actual.scope(),actual.occurrence(),actual.ordinal(),actual.capability(),actual.capabilityGeneration(),actual.token());
        for(int i=0;i<expected.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);
        equal(b,actual.actor(),request.environment().actor(),unknown);equal(b,actual.scope(),request.environment().scope(),unknown);
        for(Reg value:List.of(actual.reservation(),actual.authorization(),actual.guardBinding(),actual.lease(),actual.startOrdinal(),actual.supervisor(),actual.supervisorGeneration(),actual.custodyProof()))nonzero(b,value,unknown);
    }
    private static void receipt(R8WordBuilder b,Admission admission,Receipt actual,Label unknown){
        nonzero(b,actual.observation(),unknown);nonzero(b,actual.actualAction(),unknown);equal(b,actual.lease(),admission.lease(),unknown);
        equal(b,actual.startOrdinal(),admission.startOrdinal(),unknown);equal(b,actual.supervisor(),admission.supervisor(),unknown);equal(b,actual.supervisorGeneration(),admission.supervisorGeneration(),unknown);
        atMost(b,actual.effectTag(),b.literal(4),unknown);
    }
    private static void child(R8WordBuilder b,Admission admission,Child actual,Label unknown){
        for(Reg value:List.of(actual.actorId(),actual.generation(),actual.nativeIdentity(),actual.membership(),actual.registryProof(),actual.reservation()))nonzero(b,value,unknown);
        equal(b,actual.supervisor(),admission.supervisor(),unknown);equal(b,actual.supervisorGeneration(),admission.supervisorGeneration(),unknown);
    }
    private static void sameChild(R8WordBuilder b,Admission admission,Child admitted,Child actual,Label unknown){
        child(b,admission,actual,unknown);List<Reg> first=List.of(admitted.actorId(),admitted.generation(),admitted.nativeIdentity(),admitted.membership(),admitted.reservation(),admitted.supervisor(),admitted.supervisorGeneration());
        List<Reg> second=List.of(actual.actorId(),actual.generation(),actual.nativeIdentity(),actual.membership(),actual.reservation(),actual.supervisor(),actual.supervisorGeneration());
        for(int i=0;i<first.size();i++)equal(b,first.get(i),second.get(i),unknown);
    }
    private static void observer(R8WordBuilder b,Admission admission,Capability capability,Observer actual,Label unknown){
        equal(b,actual.handle(),capability.handle(),unknown);equal(b,actual.generation(),capability.generation(),unknown);
        equal(b,actual.supervisor(),admission.supervisor(),unknown);equal(b,actual.supervisorGeneration(),admission.supervisorGeneration(),unknown);
        constant(b,actual.liveState(),1,unknown);nonzero(b,actual.registration(),unknown);child(b,admission,actual.child(),unknown);
    }
    private static void words(R8WordBuilder b,ValueShape shape,List<Reg> frozen,Label unknown){
        if(frozen.size()!=shape.pieces().size())throw invalid("Frozen typed launch envelope geometry differs");
        for(int i=0;i<frozen.size();i++)equal(b,shape.pieces().get(i).register(),frozen.get(i),unknown);
    }
    private static List<Reg> words(ValueShape shape){return shape==null?List.of():shape.pieces().stream().map(Piece::register).toList();}
    private static Piece leaf(ValueShape shape,List<String> route,String terminalKind,int width){
        var matches=shape.pieces().stream().filter(piece->piece.path().size()==route.size()+(terminalKind==null?0:1)
            &&piece.bitWidth()==width&&java.util.stream.IntStream.range(0,route.size()).allMatch(i->piece.path().get(i).id().equals(route.get(i)))
            &&(terminalKind==null||piece.path().get(route.size()).kind().equals(terminalKind))).toList();
        if(matches.size()!=1)throw invalid("Exact typed process payload field differs: "+shape.type().id()+"/"+route+"/"+terminalKind);
        return matches.get(0);
    }
    private static List<String> path(String... route){return List.of(route);}
    private static List<String> append(List<String> route,String item){var copy=new java.util.ArrayList<>(route);copy.add(item);return List.copyOf(copy);}
    private static void tag(R8WordBuilder b,ValueShape shape,List<String> prefix,Reg value){b.move(leaf(shape,prefix,"VARIANT_TAG",8).register(),value);}
    private static void tag(R8WordBuilder b,ValueShape shape,List<String> prefix,long value){tag(b,shape,prefix,b.literal(value));}
    private static void setPiece(R8WordBuilder b,ValueShape shape,List<String> route,int width,Reg value){b.move(leaf(shape,route,null,width).register(),value);}
    private static void spawnPartial(R8WordBuilder b,ValueShape shape,Child child){
        tag(b,shape,path("actor_created"),1);tag(b,shape,path("actor_identity"),1);setPiece(b,shape,path("actor_identity","SOME"),64,child.actorId());
    }
    private static void exitPayload(R8WordBuilder b,ValueShape shape,boolean complete,WaitReceipt actual){
        List<String> prefix=complete?path("EXITED"):List.of();if(complete)tag(b,shape,List.of(),0);
        List<String> status=append(prefix,"status");tag(b,shape,status,actual.statusKind());
        Label code=b.label("process-exit-code"),done=b.label("process-exit-status-encoded");b.branchZero(actual.statusKind(),code);
        setPiece(b,shape,append(status,"SIGNAL"),32,actual.statusValue());b.jump(done);b.mark(code);setPiece(b,shape,append(status,"CODE"),32,actual.statusValue());b.mark(done);
        tag(b,shape,append(prefix,"descendants_quiesced"),actual.descendants());
    }
    private static void closePartial(R8WordBuilder b,ValueShape partial,Reg state){tag(b,partial,path("close_completed"),state);tag(b,partial,path("flush"),0);}

    private static Reg input(ValueShape shape,List<String> route,String terminalKind,int width){return leaf(shape,route,terminalKind,width).register();}
    private static Reg memberLength(ValueShape shape,String member){
        var pieces=shape.pieces().stream().filter(p->p.path().size()==1&&p.path().get(0).id().equals(member)&&p.bitWidth()==64).toList();
        if(pieces.size()!=2)throw invalid("Exact protected string/bytes shape required for "+member);
        return pieces.get(1).register();
    }
    private static void checkLaunch(R8WordBuilder b,Request request,Admission a,LaunchPlan launch,Label unavailable,Label unknown){
        for(Reg field:List.of(launch.plan(),launch.imageRegistration(),launch.verifiedImage(),launch.verifiedDependencies(),launch.argsEnvelope(),launch.explicitEnvironment(),launch.approvedWorkingRoot(),launch.decoder(),launch.prearmedDomain(),launch.observerPublication(),launch.childReservation(),launch.childActor(),launch.childGeneration(),launch.frozenEvidence()))nonzero(b,field,unknown);
        equal(b,launch.supervisor(),a.supervisor(),unknown);equal(b,launch.supervisorGeneration(),a.supervisorGeneration(),unknown);
        require(b,not(b,eq(b,launch.childActor(),a.actor())),unknown);
        nonzero(b,memberLength(request.program(),"registry_id"),unavailable);constant(b,memberLength(request.program(),"content_sha256"),32,unavailable);
        words(b,request.program(),launch.programWords(),unknown);words(b,request.launchContext(),launch.launchWords(),unknown);
    }
    private static void checkDeadline(R8WordBuilder b,Request request,Deadline deadline,Label denied,Label unknown){
        Reg tag=input(request.deadline(),List.of(),"VARIANT_TAG",8);
        equal(b,deadline.kind(),tag,unknown);atMost(b,tag,b.literal(2),denied);nonzero(b,deadline.origin(),unknown);
        nonzero(b,deadline.sampleEvidence(),unknown);nonzero(b,deadline.normalizedEvidence(),unknown);
        require(b,ult(b,deadline.sampledAt(),deadline.guardEnd()),denied);
        Label relative=b.label("process-deadline-relative"),absolute=b.label("process-deadline-absolute"),done=b.label("process-deadline-normalized");
        b.branchZero(tag,done);b.branchZero(eq(b,tag,b.literal(1)),absolute);b.jump(relative);
        b.mark(relative);equal(b,deadline.userEnd(),checkedAdd(b,deadline.sampledAt(),input(request.deadline(),path("RELATIVE_NANOSECONDS"),null,64),denied),unknown);b.jump(done);
        b.mark(absolute);equal(b,deadline.origin(),input(request.deadline(),path("MONOTONIC_ABSOLUTE","origin"),null,64),denied);
        constant(b,input(request.deadline(),path("MONOTONIC_ABSOLUTE","unit"),"VARIANT_TAG",8),0,denied);
        equal(b,deadline.userEnd(),input(request.deadline(),path("MONOTONIC_ABSOLUTE","value"),null,64),unknown);b.mark(done);
        Label notImmediate=b.label("process-not-immediate");b.branchZero(eq(b,tag,b.literal(0)),notImmediate);
        equal(b,deadline.userEnd(),deadline.sampledAt(),unknown);b.mark(notImmediate);
    }
    private static void checkPublished(R8WordBuilder b,Request request,Admission a,SpawnReceipt receipt,Published published,Label unknown){
        for(Reg value:List.of(published.descriptor(),published.handle(),published.generation(),published.ownerActor(),published.ownerScope(),published.lifetime(),published.capabilityScope(),published.registration()))nonzero(b,value,unknown);
        equal(b,published.ownerActor(),a.actor(),unknown);equal(b,published.ownerScope(),a.scope(),unknown);
        var env=request.environment();Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);
        Label bad=b.label("process-published-invalid"),ready=b.label("process-publication-resolved");
        Reg d=valueDescriptor(b,directory,published.descriptor(),"capability_handle",env.index(b,request.normal().type()),bad),p=fixedPayload(b,directory,d,"CAPABILITY_PAYLOAD",bad);
        String h="DescriptorHeader",c="CapabilityPayload";
        equal(b,field(b,d,h,"owner_actor_id"),published.ownerActor(),bad);equal(b,field(b,d,h,"scope_id"),published.ownerScope(),bad);
        equal(b,field(b,p,c,"handle"),published.handle(),bad);equal(b,field(b,p,c,"generation"),published.generation(),bad);
        equal(b,field(b,p,c,"owner_actor"),published.ownerActor(),bad);equal(b,field(b,p,c,"scope"),published.capabilityScope(),bad);
        equal(b,field(b,p,c,"lifetime"),published.lifetime(),bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }

    private static final class Flow {
        final R8WordBuilder b;final Runtime runtime;final Request request;final Label deniedBefore,preUnknown,denied,unknown,done;
        final Reg completion,observation,error,dispatches,actualObservation;final List<Reg> normal,partial;Admission a;
        Flow(R8WordBuilder b,Runtime runtime,Request request){
            this.b=b;this.runtime=runtime;this.request=request;
            deniedBefore=b.label("process-before-admission-denied");preUnknown=b.label("process-before-admission-unknown");denied=b.label("process-proved-unstarted");
            unknown=b.label("process-effect-unknown");done=b.label("process-terminal");
            completion=b.fresh("process-effect-tag");observation=b.fresh("process-effect-observation");error=b.fresh("process-service-error");
            dispatches=b.fresh("process-actual-dispatches");actualObservation=b.fresh("process-observed-action");normal=words(request.normal());partial=words(request.partial());
            for(Reg value:List.of(completion,observation,error,dispatches,actualObservation))b.literal(value,0);
            for(Reg word:normal)b.literal(word,0);for(Reg word:partial)b.literal(word,0);
        }
        void dispatch(){b.literal(dispatches,1);}
        void actual(Receipt actual){b.move(actualObservation,actual.observation());receipt(b,a,actual,unknown);Label known=b.label("process-actual-effect-known");b.branchZero(eq(b,actual.effectTag(),b.literal(4)),known);b.jump(unknown);b.mark(known);}
        void settle(Receipt actual,int tag){
            constant(b,actual.effectTag(),tag,unknown);if(tag==0)constant(b,actual.errorCode(),0,unknown);else nonzero(b,actual.errorCode(),unknown);
            Terminal terminal=runtime.settle(b,request,a,actual,b.literal(tag),normal,partial);
            constant(b,terminal.completion(),tag,unknown);nonzero(b,terminal.observation(),unknown);equal(b,terminal.errorCode(),actual.errorCode(),unknown);
            b.literal(completion,tag);b.move(error,terminal.errorCode());b.move(observation,terminal.observation());b.jump(done);
        }
        private void clearPayloads(){for(Reg word:normal)b.literal(word,0);for(Reg word:partial)b.literal(word,0);}
        Result finish(){
            b.mark(denied);Terminal stopped=runtime.notStarted(b,request,a);constant(b,stopped.completion(),3,unknown);nonzero(b,stopped.observation(),unknown);nonzero(b,stopped.errorCode(),unknown);
            b.literal(completion,3);b.move(observation,stopped.observation());b.move(error,stopped.errorCode());clearPayloads();b.jump(done);
            b.mark(deniedBefore);Terminal before=runtime.deniedBefore(b,request);constant(b,before.completion(),3,preUnknown);nonzero(b,before.observation(),preUnknown);nonzero(b,before.errorCode(),preUnknown);
            b.literal(completion,3);b.move(observation,before.observation());b.move(error,before.errorCode());clearPayloads();b.jump(done);
            b.mark(preUnknown);b.literal(completion,4);b.move(observation,runtime.unknownBefore(b,request));b.literal(error,0);clearPayloads();b.jump(done);
            b.mark(unknown);b.literal(completion,4);b.move(observation,runtime.unknown(b,request,a,dispatches,actualObservation));b.literal(error,0);clearPayloads();b.jump(done);
            b.mark(done);return new Result(completion,observation,error,normal,partial);
        }
    }

    private static void spawn(R8WordBuilder b,Runtime runtime,Request request,Flow f){
        Admission a=f.a;LaunchPlan launch=runtime.prepareLaunch(b,request,a,f.denied,f.unknown);checkLaunch(b,request,a,launch,f.denied,f.unknown);
        f.dispatch();SpawnReceipt actual=runtime.spawnOnce(b,request,a,launch);f.actual(actual.actual());
        equal(b,actual.plan(),launch.plan(),f.unknown);atMost(b,actual.created(),b.literal(2),f.unknown);atMost(b,actual.activated(),b.literal(2),f.unknown);
        Label created=b.label("process-child-creation-observed"),partial=b.label("process-child-partial-start"),notStarted=b.label("process-child-proved-not-started");
        b.branchZero(eq(b,actual.created(),b.literal(1)),notStarted);b.jump(created);
        b.mark(notStarted);constant(b,actual.created(),0,f.unknown);constant(b,actual.activated(),0,f.unknown);nonzero(b,actual.unstartedProof(),f.unknown);
        Label knownError=b.label("process-start-known-error");b.branchZero(eq(b,actual.actual().effectTag(),b.literal(3)),knownError);f.settle(actual.actual(),3);
        b.mark(knownError);f.settle(actual.actual(),1);
        b.mark(created);child(b,a,actual.child(),f.unknown);equal(b,actual.child().actorId(),launch.childActor(),f.unknown);equal(b,actual.child().generation(),launch.childGeneration(),f.unknown);
        equal(b,actual.child().reservation(),launch.childReservation(),f.unknown);nonzero(b,actual.creationProof(),f.unknown);
        // Confirm the protected membership/identity and custody before either observation or owner handle is published.
        nonzero(b,runtime.retainChild(b,request,a,launch,actual),f.unknown);
        b.branchZero(eq(b,actual.actual().effectTag(),b.literal(0)),partial);constant(b,actual.activated(),1,f.unknown);nonzero(b,actual.activationProof(),f.unknown);
        Published published=runtime.publishObserver(b,request,a,launch,actual);checkPublished(b,request,a,actual,published,f.unknown);
        b.move(request.normal().single(),published.descriptor());f.settle(actual.actual(),0);
        b.mark(partial);constant(b,actual.actual().effectTag(),2,f.unknown);require(b,not(b,eq(b,actual.activated(),b.literal(2))),f.unknown);
        Label notActivated=b.label("child-partial-not-activated");b.branchZero(actual.activated(),notActivated);nonzero(b,actual.activationProof(),f.unknown);b.mark(notActivated);
        spawnPartial(b,request.partial(),actual.child());f.settle(actual.actual(),2);
    }
    private static void waitProcess(R8WordBuilder b,Runtime runtime,Request request,BoundProvider provider,Flow f,Capability capability){
        Admission a=f.a;Observer registered=runtime.resolveObserver(b,request,a,capability,f.denied,f.unknown);observer(b,a,capability,registered,f.unknown);
        Deadline deadline=runtime.normalizeDeadline(b,request,a,registered,f.denied,f.unknown);checkDeadline(b,request,deadline,f.denied,f.unknown);
        f.dispatch();WaitReceipt actual=runtime.waitOnce(b,request,a,registered,deadline);f.actual(actual.actual());
        sameChild(b,a,registered.child(),actual.child(),f.unknown);equal(b,actual.observerHandle(),registered.handle(),f.unknown);equal(b,actual.observerGeneration(),registered.generation(),f.unknown);
        Label observedWait=b.label("process-wait-observation-started");b.branchZero(eq(b,actual.actual().effectTag(),b.literal(3)),observedWait);f.settle(actual.actual(),3);b.mark(observedWait);
        atMost(b,actual.rootExit(),b.literal(2),f.unknown);atMost(b,actual.descendants(),b.literal(2),f.unknown);atMost(b,actual.timedOut(),b.literal(1),f.unknown);atMost(b,actual.guardStopped(),b.literal(1),f.unknown);
        equal(b,actual.monotonicOrigin(),deadline.origin(),f.unknown);nonzero(b,actual.deadlineProof(),f.unknown);
        require(b,not(b,ult(b,actual.sampledAt(),deadline.sampledAt())),f.unknown);
        Label observedExit=b.label("process-root-exit-observed"),withoutExit=b.label("process-root-exit-absent"),nonTimeout=b.label("process-wait-no-user-timeout");
        b.branchZero(eq(b,actual.rootExit(),b.literal(1)),withoutExit);b.jump(observedExit);
        b.mark(withoutExit);constant(b,actual.rootExit(),0,f.unknown);constant(b,actual.descendants(),0,f.unknown);
        b.branchZero(actual.timedOut(),nonTimeout);constant(b,actual.guardStopped(),0,f.unknown);constant(b,actual.actual().effectTag(),0,f.unknown);
        require(b,ult(b,actual.sampledAt(),deadline.guardEnd()),f.unknown);require(b,not(b,ult(b,actual.sampledAt(),deadline.userEnd())),f.unknown);
        nonzero(b,runtime.retainWait(b,request,a,registered,actual,false),f.unknown);tag(b,request.normal(),List.of(),1);f.settle(actual.actual(),0);
        b.mark(nonTimeout);Label noStart=b.label("process-wait-proved-not-started");b.branchZero(eq(b,actual.actual().effectTag(),b.literal(1)),noStart);
        nonzero(b,runtime.retainWait(b,request,a,registered,actual,false),f.unknown);f.settle(actual.actual(),1);
        b.mark(noStart);f.settle(actual.actual(),3);
        b.mark(observedExit);constant(b,actual.timedOut(),0,f.unknown);nonzero(b,actual.exitProof(),f.unknown);
        atMost(b,actual.statusKind(),b.literal(1),f.unknown);atMost(b,actual.statusValue(),b.literal(MAX_U32),f.unknown);
        if(provider.recipe.target().id.startsWith("T-W"))constant(b,actual.statusKind(),0,f.unknown);
        else {Label code=b.label("process-exit-code");b.branchZero(actual.statusKind(),code);nonzero(b,actual.statusValue(),f.unknown);b.mark(code);}
        Label partial=b.label("process-descendants-not-quiescent");b.branchZero(eq(b,actual.descendants(),b.literal(1)),partial);
        constant(b,actual.guardStopped(),0,f.unknown);constant(b,actual.actual().effectTag(),0,f.unknown);nonzero(b,actual.descendantProof(),f.unknown);
        nonzero(b,runtime.retainWait(b,request,a,registered,actual,true),f.unknown);exitPayload(b,request.normal(),true,actual);f.settle(actual.actual(),0);
        b.mark(partial);constant(b,actual.actual().effectTag(),2,f.unknown);nonzero(b,actual.descendantProof(),f.unknown);
        nonzero(b,runtime.retainWait(b,request,a,registered,actual,false),f.unknown);exitPayload(b,request.partial(),false,actual);f.settle(actual.actual(),2);
    }
    private static void closeProcess(R8WordBuilder b,Runtime runtime,Request request,Flow f,Capability capability){
        Admission a=f.a;Observer registered=runtime.resolveObserver(b,request,a,capability,f.denied,f.unknown);observer(b,a,capability,registered,f.unknown);
        f.dispatch();CloseReceipt actual=runtime.closeOnce(b,request,a,registered);f.actual(actual.actual());
        sameChild(b,a,registered.child(),actual.child(),f.unknown);equal(b,actual.observerHandle(),registered.handle(),f.unknown);equal(b,actual.observerGeneration(),registered.generation(),f.unknown);
        atMost(b,actual.closeState(),b.literal(1),f.unknown);nonzero(b,actual.retainedCustodyProof(),f.unknown);nonzero(b,actual.closeProof(),f.unknown);
        Label closed=b.label("process-observer-closed"),notClosed=b.label("process-observer-not-closed"),partial=b.label("process-close-known-partial");
        b.branchZero(actual.closeState(),notClosed);b.jump(closed);
        b.mark(notClosed);Label notStarted=b.label("process-close-proved-unstarted");b.branchZero(eq(b,actual.actual().effectTag(),b.literal(1)),notStarted);f.settle(actual.actual(),1);
        b.mark(notStarted);f.settle(actual.actual(),3);
        b.mark(closed);nonzero(b,runtime.retireObserver(b,request,a,registered,actual),f.unknown);
        b.branchZero(eq(b,actual.actual().effectTag(),b.literal(0)),partial);f.settle(actual.actual(),0);
        b.mark(partial);closePartial(b,request.partial(),actual.closeState());f.settle(actual.actual(),2);
    }

    static Result emit(R8WordBuilder b,Runtime runtime,Request request){
        BoundProvider provider=Objects.requireNonNull(runtime.provider());String service=provider.recipe.serviceId();boolean spawn=service.equals("os.process.spawn"),wait=service.equals("os.process.wait"),close=service.equals("process.handle.close");
        if(!supportsService(service)||provider.recipe.target()!=b.target()||!provider.binding.authorityType().equals(request.capability().type())||!provider.binding.tokenType().equals(request.token().type())||!provider.binding.p().equals(request.partial().type().id()))throw invalid("Exact process typed binding differs");
        if(spawn!=(request.program()!=null&&request.launchContext()!=null)||!spawn&&(request.program()!=null||request.launchContext()!=null)||wait!=(request.deadline()!=null))throw invalid("Exact process input operand population differs");
        if(spawn&&(!PROGRAM.equals(request.program().type().id())||!LAUNCH.equals(request.launchContext().type().id()))||wait&&!DEADLINE.equals(request.deadline().type().id()))throw invalid("Exact nominal process input geometry required");
        if(close){if(request.normal()!=null&&!request.normal().type().isVoid())throw invalid("Process close completed payload must be void");}
        else if(request.normal()==null||!provider.binding.t().equals(request.normal().type().id())||spawn&&request.normal().type().kind()!=TypeKind.CAPABILITY_HANDLE)throw invalid("Actual process completed result type differs");
        Flow f=new Flow(b,runtime,request);Environment env=request.environment();IdentityCurrent current=R8NativeActorLowering.currentIdentity(b,env.context(),f.preUnknown);
        Reg directory=directory(b,env.context(),f.preUnknown),gate=directoryLock(b,directory);acquire(b,gate);
        Label deniedLocked=b.label("process-input-denied-locked"),unknownLocked=b.label("process-input-unknown-locked"),ready=b.label("process-input-resolved");
        Capability capability=capability(b,request,directory,deniedLocked,unknownLocked);Token token=token(b,request,directory,deniedLocked,unknownLocked);
        release(b,gate);b.jump(ready);b.mark(deniedLocked);release(b,gate);b.jump(f.deniedBefore);b.mark(unknownLocked);release(b,gate);b.jump(f.preUnknown);b.mark(ready);
        f.a=runtime.admit(b,request,current,capability,token,f.deniedBefore,f.preUnknown);
        checkAdmission(b,request,current,capability,token,f.a,f.unknown);
        if(spawn)spawn(b,runtime,request,f);else if(wait)waitProcess(b,runtime,request,provider,f,capability);else closeProcess(b,runtime,request,f,capability);
        return f.finish();
    }
}
