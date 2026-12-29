package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Exact D20 network request broker transition and verified observed response prefix. */
final class R8NativeNetworkBroker {
    static boolean supportsService(String id){return "os.network.request".equals(id);}
    static final class BoundProvider {
        final R8NativeServiceLowering.SelectedRecipe recipe;
        final R8ServiceDomain.Binding binding;
        final ContentRef reference;
        final List<Map<String,Object>> endpoints;
        final long outgoingLimit,incomingLimit;
        BoundProvider(R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef reference,List<Map<String,Object>> endpoints,long out,long in){
            this.recipe=recipe;this.binding=binding;this.reference=reference;this.endpoints=List.copyOf(endpoints);outgoingLimit=out;incomingLimit=in;
        }
    }
    static BoundProvider bind(R8EvidenceStore store,R8Budget.Profile budget,R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef provider){
        if(!supportsService(recipe.serviceId())||!recipe.serviceId().equals(binding.serviceId())||!recipe.route().equals("D20_BROKER"))throw invalid("Exact guarded network broker route required");
        var selected=R8StandardServiceRoute.verify(store,budget,binding,recipe.target());store.verifyPresent(provider);store.verifyPresent(binding.ref());var proof=store.readJson(provider);var endpoints=Json.array(selected.document().get("selected_endpoints")).stream().map(Json::object).toList();
        if(!selected.reference().equals(recipe.recipeRef())||!"NativeNetworkBrokerProvider/1".equals(proof.get("kind"))||!recipe.serviceId().equals(proof.get("service_id"))||!recipe.target().id.equals(proof.get("target"))||!recipe.recipeRef().wire().equals(proof.get("selected_route_ref"))||!binding.ref().sha256().equals(proof.get("service_binding_sha256"))||!endpoints.equals(proof.get("selected_endpoints")))throw invalid("Actual network broker provider lineage differs");
        for(String field:List.of("d20_guard_ref","network_authorization_ref","endpoint_registry_ref","transport_framing_ref","trust_and_address_plan_ref","reservation_plan_ref","token_plan_ref","single_dispatch_plan_ref","physical_start_observer_ref","prefix_observer_ref","public_status_observer_ref","immutable_retention_ref","terminal_observer_ref"))store.verifyPresent(ContentRef.read(proof.get(field)));
        return new BoundProvider(recipe,binding,provider,endpoints,budget.cap("network_out_bytes"),budget.cap("network_in_bytes"));
    }
    record Request(Environment environment,ValueShape capability,ValueShape endpoint,ValueShape bytes,ValueShape effect,ValueShape normal,ValueShape partial){
        Request{for(Object v:List.of(environment,capability,endpoint,bytes,effect,normal,partial))Objects.requireNonNull(v);}
    }
    record Scratch(Reg base,Reg extent,Reg reservation,Reg authority){}
    /** Concrete exact endpoint grant and pre-reservation, including held request bytes and bounded incoming/public status storage. */
    record Admission(Reg runtime,Reg run,Reg runGeneration,Reg authority,Reg actor,Reg actorGeneration,Reg scope,Reg occurrence,Reg admissionOrdinal,
                     Reg capability,Reg capabilityHandle,Reg capabilityGeneration,Reg capabilityScope,Reg capabilityLifetime,Reg token,Reg tokenSequence,Reg tokenDomain,Reg predecessor,Reg reservation,Reg authorization,
                     Reg endpointId,Reg endpointGeneration,Reg canonicalName,Reg nameLength,Reg endpointProof,Reg transportProof,Reg trustProof,
                     Reg requestAddress,Reg requestLength,Reg requestHold,Reg outgoingBound,Reg incomingBound,Reg requestStarts,Scratch receive,Scratch status){
        Admission{for(Object v:List.of(runtime,run,runGeneration,authority,actor,actorGeneration,scope,occurrence,admissionOrdinal,capability,capabilityHandle,capabilityGeneration,capabilityScope,capabilityLifetime,token,tokenSequence,tokenDomain,predecessor,reservation,authorization,endpointId,endpointGeneration,canonicalName,nameLength,endpointProof,transportProof,trustProof,requestAddress,requestLength,requestHold,outgoingBound,incomingBound,requestStarts,receive,status))Objects.requireNonNull(v);}
    }
    /** DP07 EffectValue branch with exact independent byte/endpoint observations; UNKNOWN never authorizes another dispatch. */
    record Reply(Reg branch,Reg observation,Reg errorCode,Reg endpointId,Reg endpointGeneration,Reg startsKnown,Reg starts,Reg startObservation,
                 Reg sentKnown,Reg sent,Reg receivedKnown,Reg received,Reg prefixEvidence,Reg responseDescriptor,Reg responseLength,
                 Reg statusPresent,Reg statusDescriptor,Reg statusLength,Reg statusEvidence,Reg terminalProof){
        Reply{for(Reg v:List.of(branch,observation,errorCode,endpointId,endpointGeneration,startsKnown,starts,startObservation,sentKnown,sent,receivedKnown,received,prefixEvidence,responseDescriptor,responseLength,statusPresent,statusDescriptor,statusLength,statusEvidence,terminalProof))Objects.requireNonNull(v);}
    }
    record Result(Reg completion,Reg observation,Reg errorCode,List<Reg> normal,List<Reg> partial){Result{normal=List.copyOf(normal);partial=List.copyOf(partial);}}
    record Terminal(Reg branch,Reg observation,Reg errorCode){}
    interface Runtime {
        BoundProvider provider();
        Admission admit(R8WordBuilder b,Request request,Label denied,Label unknown);
        /** One admitted broker operation; it alone owns physical socket/TLS start, ordered I/O and evidence. */
        Reply exchangeOnce(R8WordBuilder b,Request request,Admission admitted);
        /** Commit only exact independently checked counts, typed immutable packet and protected continuation. */
        Reg settleVerified(R8WordBuilder b,Request request,Admission admitted,Reply actual);
        Terminal reject(R8WordBuilder b,Request request,boolean unknown);
        Terminal unknown(R8WordBuilder b,Request request,Admission admitted);
    }
    private R8NativeNetworkBroker(){}

    private static void region(R8WordBuilder b,Scratch storage,Reg required,Label fail){
        nonzero(b,storage.reservation(),fail);nonzero(b,storage.authority(),fail);atMost(b,required,storage.extent(),fail);Label empty=b.label("network-empty-scratch");b.branchZero(storage.extent(),empty);pointer(b,storage.base(),1,fail);checkedAdd(b,storage.base(),storage.extent(),fail);b.mark(empty);
    }
    private static void disjoint(R8WordBuilder b,Reg a,Reg size,Reg other,Reg extent,Label fail){
        Label empty=b.label("network-empty-range");b.branchZero(size,empty);b.branchZero(extent,empty);Reg end=checkedAdd(b,a,size,fail),otherEnd=checkedAdd(b,other,extent,fail);require(b,binary(b,"OR",not(b,ult(b,a,otherEnd)),not(b,ult(b,other,end))),fail);b.mark(empty);
    }
    private static void exactBytes(R8WordBuilder b,Reg a,Reg other,Reg length,Label fail){
        Reg index=b.fresh("network-verified-byte");b.literal(index,0);Label loop=b.label("network-verify-prefix"),done=b.label("network-prefix-verified");b.mark(loop);b.branchZero(ult(b,index,length),done);equal(b,loadByte(b,add(b,a,index),0),loadByte(b,add(b,other,index),0),fail);b.move(index,add(b,index,b.literal(1)));b.jump(loop);b.mark(done);
    }
    private static ValueShape member(Environment env,ValueShape shape,String id){
        var field=env.layouts().get(shape.type().id()).slots().stream().filter(s->s.id().equals(id)).findFirst().orElseThrow(()->invalid("Exact network record field absent: "+id));long origin=Math.multiplyExact(field.offset().longValueExact(),8);var members=shape.pieces().stream().filter(p->!p.path().isEmpty()&&p.path().get(0).id().equals(id)).map(p->new Piece(p.register(),Math.subtractExact(p.bitOffset(),origin),p.bitWidth(),p.path().subList(1,p.path().size()))).toList();return new ValueShape(env.graph().type(field.typeId()),members);
    }
    private static ValueShape retained(Environment env,String type,Reg descriptor,Reg length){return new ValueShape(env.graph().type(type),List.of(new Piece(descriptor,0,64),new Piece(length,64,64)));}
    private static void response(R8WordBuilder b,Environment env,ValueShape shape,Reply actual){
        ValueShape bytes=member(env,shape,"received"),count=member(env,shape,"actual_len"),status=member(env,shape,"provider_status");b.move(bytes.word(0,64),actual.responseDescriptor());b.move(bytes.word(8,64),actual.responseLength());b.move(count.single(),actual.received());
        long begin=Math.multiplyExact(env.layouts().get(status.type().id()).variant().payloadOffset().longValueExact(),8);for(Piece piece:status.pieces()){
            var path=piece.path();if(path.size()==1&&path.get(0).kind().equals("VARIANT_TAG"))b.move(piece.register(),actual.statusPresent());else if(!path.isEmpty()&&path.get(0).kind().equals("VARIANT_PAYLOAD")&&path.get(0).id().equals("SOME")){if(piece.bitWidth()!=64)throw invalid("Exact network status string carrier differs");if(piece.bitOffset()==begin)b.move(piece.register(),actual.statusDescriptor());else if(piece.bitOffset()==begin+64)b.move(piece.register(),actual.statusLength());else throw invalid("Unexpected network status carrier offset");}
        }
    }
    private static List<Reg> registers(ValueShape shape){return shape.pieces().stream().map(Piece::register).toList();}
    private static void clear(R8WordBuilder b,Request request){for(Reg r:registers(request.normal()))b.literal(r,0);for(Reg r:registers(request.partial()))b.literal(r,0);}
    private static void terminal(R8WordBuilder b,Reg branch,Reg observation,Reg error,Terminal actual){b.move(branch,actual.branch());b.move(observation,actual.observation());b.move(error,actual.errorCode());}
    static Result emit(R8WordBuilder b,Runtime runtime,Request request){
        BoundProvider provider=Objects.requireNonNull(runtime.provider());Environment env=request.environment();if(b.target()!=provider.recipe.target()||!request.capability().type().equals(provider.binding.authorityType())||!request.effect().type().equals(provider.binding.tokenType())||!request.normal().type().id().equals(provider.binding.t())||!request.partial().type().id().equals(provider.binding.p()))throw invalid("Exact network request and result types required");
        Label denied=b.label("network-not-started"),preUnknown=b.label("network-admission-unknown"),lockedDenied=b.label("network-locked-denied"),unknown=b.label("network-effect-unknown"),lockedUnknown=b.label("network-locked-unknown"),validateResult=b.label("network-observed-payload"),settle=b.label("network-settle"),done=b.label("network-result");
        Reg branch=b.fresh("network-effect-branch"),observation=b.fresh("network-effect-observation"),error=b.fresh("network-error-code");clear(b,request);
        Admission a=runtime.admit(b,request,denied,preUnknown);var identity=R8NativeActorLowering.currentIdentity(b,env.context(),preUnknown);
        List<Reg> current=List.of(identity.runtimeInstance(),identity.runLedgerIdentity(),identity.ledgerGeneration(),identity.authority(),identity.actorId(),identity.actorGeneration(),identity.actorScope(),identity.occurrenceSequence(),identity.admissionOrdinal(),request.capability().single(),request.effect().single());List<Reg> actualIdentity=List.of(a.runtime(),a.run(),a.runGeneration(),a.authority(),a.actor(),a.actorGeneration(),a.scope(),a.occurrence(),a.admissionOrdinal(),a.capability(),a.token());for(int i=0;i<current.size();i++)equal(b,current.get(i),actualIdentity.get(i),preUnknown);
        equal(b,a.actor(),env.actor(),denied);equal(b,a.scope(),env.scope(),denied);for(Reg r:List.of(a.capabilityHandle(),a.capabilityGeneration(),a.capabilityScope(),a.capabilityLifetime(),a.tokenDomain(),a.reservation(),a.authorization(),a.endpointId(),a.endpointGeneration(),a.endpointProof(),a.transportProof(),a.trustProof(),a.requestHold()))nonzero(b,r,denied);
        constant(b,a.requestStarts(),1,denied);atMost(b,a.outgoingBound(),b.literal(provider.outgoingLimit),denied);atMost(b,a.incomingBound(),b.literal(provider.incomingLimit),denied);atMost(b,a.requestLength(),a.outgoingBound(),denied);region(b,a.receive(),a.incomingBound(),denied);region(b,a.status(),b.literal(0),denied);atMost(b,a.status().extent(),b.literal(provider.incomingLimit),denied);
        Reg directory=directory(b,env.context(),preUnknown),gate=directoryLock(b,directory);acquire(b,gate);
        Reg cap=valueDescriptor(b,directory,a.capability(),"capability_handle",env.index(b,request.capability().type()),lockedDenied),capPayload=fixedPayload(b,directory,cap,"CAPABILITY_PAYLOAD",lockedDenied);
        equal(b,field(b,cap,"DescriptorHeader","owner_actor_id"),a.actor(),lockedDenied);equal(b,field(b,cap,"DescriptorHeader","scope_id"),a.scope(),lockedDenied);equal(b,field(b,capPayload,"CapabilityPayload","handle"),a.capabilityHandle(),lockedDenied);equal(b,field(b,capPayload,"CapabilityPayload","generation"),a.capabilityGeneration(),lockedDenied);equal(b,field(b,capPayload,"CapabilityPayload","scope"),a.capabilityScope(),lockedDenied);equal(b,field(b,capPayload,"CapabilityPayload","lifetime"),a.capabilityLifetime(),lockedDenied);
        Reg token=valueDescriptor(b,directory,a.token(),"effect_token",env.index(b,request.effect().type()),lockedDenied),tokenPayload=fixedPayload(b,directory,token,"EFFECT_TOKEN_PAYLOAD",lockedDenied);equal(b,field(b,token,"DescriptorHeader","owner_actor_id"),a.actor(),lockedDenied);equal(b,field(b,token,"DescriptorHeader","scope_id"),a.scope(),lockedDenied);equal(b,field(b,tokenPayload,"EffectTokenPayload","domain"),a.tokenDomain(),lockedDenied);equal(b,field(b,tokenPayload,"EffectTokenPayload","sequence"),a.tokenSequence(),lockedDenied);equal(b,field(b,tokenPayload,"EffectTokenPayload","predecessor"),a.predecessor(),lockedDenied);
        ValueShape endpointName=member(env,request.endpoint(),"registry_id");var name=R8NativeManagedLowering.immutable(b,endpointName,env,directory,lockedDenied);var input=R8NativeManagedLowering.immutable(b,request.bytes(),env,directory,lockedDenied);equal(b,name.length(),a.nameLength(),lockedDenied);nonzero(b,name.length(),lockedDenied);pointer(b,a.canonicalName(),1,lockedDenied);checkedAdd(b,a.canonicalName(),a.nameLength(),lockedDenied);exactBytes(b,name.address(),a.canonicalName(),name.length(),lockedDenied);equal(b,input.length(),a.requestLength(),lockedDenied);equal(b,input.address(),a.requestAddress(),lockedDenied);
        disjoint(b,a.receive().base(),a.receive().extent(),input.address(),input.length(),lockedDenied);disjoint(b,a.status().base(),a.status().extent(),input.address(),input.length(),lockedDenied);disjoint(b,a.receive().base(),a.receive().extent(),name.address(),name.length(),lockedDenied);disjoint(b,a.status().base(),a.status().extent(),name.address(),name.length(),lockedDenied);disjoint(b,a.receive().base(),a.receive().extent(),a.status().base(),a.status().extent(),lockedDenied);release(b,gate);
        Reply actual=runtime.exchangeOnce(b,request,a);nonzero(b,actual.observation(),unknown);nonzero(b,actual.terminalProof(),unknown);atMost(b,actual.branch(),b.literal(4),unknown);equal(b,actual.endpointId(),a.endpointId(),unknown);equal(b,actual.endpointGeneration(),a.endpointGeneration(),unknown);b.branchZero(not(b,eq(b,actual.branch(),b.literal(4))),unknown);constant(b,actual.startsKnown(),1,unknown);atMost(b,actual.starts(),b.literal(1),unknown);
        Label noStart=b.label("network-confirmed-no-start"),started=b.label("network-confirmed-start");b.branchZero(actual.starts(),noStart);nonzero(b,actual.startObservation(),unknown);require(b,not(b,eq(b,actual.branch(),b.literal(3))),unknown);b.jump(started);b.mark(noStart);constant(b,actual.branch(),3,unknown);constant(b,actual.startObservation(),0,unknown);constant(b,actual.sent(),0,unknown);constant(b,actual.received(),0,unknown);b.mark(started);
        constant(b,actual.sentKnown(),1,unknown);constant(b,actual.receivedKnown(),1,unknown);atMost(b,actual.sent(),a.requestLength(),unknown);atMost(b,actual.received(),a.incomingBound(),unknown);
        Label nonCompleted=b.label("network-not-completed"),knownNoPayload=b.label("network-no-payload");b.branchZero(actual.branch(),validateResult);b.branchZero(eq(b,actual.branch(),b.literal(2)),nonCompleted);b.jump(validateResult);b.mark(nonCompleted);constant(b,actual.received(),0,unknown);b.jump(knownNoPayload);
        b.mark(validateResult);constant(b,actual.starts(),1,unknown);nonzero(b,actual.prefixEvidence(),unknown);equal(b,actual.responseLength(),actual.received(),unknown);atMost(b,actual.statusPresent(),b.literal(1),unknown);atMost(b,actual.statusLength(),a.status().extent(),unknown);acquire(b,gate);
        var confirmed=R8NativeManagedLowering.immutable(b,retained(env,"bytes",actual.responseDescriptor(),actual.responseLength()),env,directory,lockedUnknown);equal(b,confirmed.length(),actual.received(),lockedUnknown);exactBytes(b,confirmed.address(),a.receive().base(),actual.received(),lockedUnknown);
        Label absent=b.label("network-public-status-absent"),statusDone=b.label("network-public-status-verified");b.branchZero(actual.statusPresent(),absent);nonzero(b,actual.statusEvidence(),lockedUnknown);var publicStatus=R8NativeManagedLowering.immutable(b,retained(env,"string",actual.statusDescriptor(),actual.statusLength()),env,directory,lockedUnknown);exactBytes(b,publicStatus.address(),a.status().base(),actual.statusLength(),lockedUnknown);b.jump(statusDone);b.mark(absent);constant(b,actual.statusDescriptor(),0,lockedUnknown);constant(b,actual.statusLength(),0,lockedUnknown);b.mark(statusDone);release(b,gate);
        Label partial=b.label("network-partial-payload");b.branchZero(eq(b,actual.branch(),b.literal(0)),partial);equal(b,actual.sent(),a.requestLength(),unknown);response(b,env,request.normal(),actual);b.jump(settle);b.mark(partial);response(b,env,request.partial(),actual);b.jump(settle);
        b.mark(knownNoPayload);constant(b,actual.responseDescriptor(),0,unknown);constant(b,actual.responseLength(),0,unknown);constant(b,actual.statusPresent(),0,unknown);constant(b,actual.statusDescriptor(),0,unknown);constant(b,actual.statusLength(),0,unknown);b.mark(settle);constant(b,runtime.settleVerified(b,request,a,actual),0,unknown);b.move(branch,actual.branch());b.move(observation,actual.observation());b.move(error,actual.errorCode());b.jump(done);
        b.mark(lockedDenied);release(b,gate);b.jump(denied);b.mark(lockedUnknown);release(b,gate);b.jump(unknown);b.mark(denied);clear(b,request);Terminal rejected=runtime.reject(b,request,false);constant(b,rejected.branch(),3,preUnknown);nonzero(b,rejected.observation(),preUnknown);terminal(b,branch,observation,error,rejected);b.jump(done);
        b.mark(preUnknown);clear(b,request);Terminal unresolvedBefore=runtime.reject(b,request,true);b.literal(branch,4);b.move(observation,unresolvedBefore.observation());b.literal(error,0);b.jump(done);
        b.mark(unknown);clear(b,request);Terminal unresolved=runtime.unknown(b,request,a);b.literal(branch,4);b.move(observation,unresolved.observation());b.literal(error,0);b.jump(done);b.mark(done);return new Result(branch,observation,error,registers(request.normal()),registers(request.partial()));
    }
}
