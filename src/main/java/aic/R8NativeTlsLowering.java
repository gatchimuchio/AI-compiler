package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorLowering.IdentityCurrent;
import aic.R8NativeGuardLowering.Reference;
import aic.R8NativeGuardLowering.Table;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ImmutableView;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.Decl;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Exact current native-worker TLS slot selection and staged typed DP08 operation inside one DP10 effect. */
final class R8NativeTlsLowering {
    private static final String THREAD_IDENTITY="r8.h.3685b36f65457c7f2266407c40b614c5d209fdb61893be8261d769c567ae167b";
    static boolean supportsService(String service){return Set.of("tls.address","tls.load","tls.store").contains(service);}
    static final class BoundProvider {
        final R8NativeServiceLowering.SelectedRecipe selected;final R8ServiceDomain.Binding binding;final ContentRef provider;final byte[] run;
        BoundProvider(R8NativeServiceLowering.SelectedRecipe selected,R8ServiceDomain.Binding binding,ContentRef provider,byte[] run){this.selected=selected;this.binding=binding;this.provider=provider;this.run=run.clone();}
    }
    static BoundProvider bind(R8EvidenceStore store,R8Budget.Profile budget,R8NativeServiceLowering.SelectedRecipe selected,R8ServiceDomain.Binding binding,ContentRef provider){
        String service=binding.serviceId();if(!supportsService(service)||!selected.serviceId().equals(service))throw invalid("Exact accepted TLS service required");
        String route=service.equals("tls.address")?"DP15_TLS_RECIPE":"MANAGED_KERNEL";if(!route.equals(selected.route()))throw invalid("Exact adopted TLS route differs");
        var actual=R8StandardServiceRoute.verify(store,budget,binding,selected.target());same(actual.reference(),selected.recipeRef(),"Selected sealed TLS recipe");store.verifyPresent(provider);store.verifyPresent(binding.ref());
        Map<String,Object> proof=store.readJson(provider);same("NativeTlsProvider/1",proof.get("kind"),"TLS provider kind");same(service,proof.get("service_id"),"TLS service");
        same(selected.target().id,proof.get("target"),"TLS target");same(binding.ref().sha256(),proof.get("service_binding_sha256"),"Accepted TLS service binding");
        same(actual.reference().sha256(),proof.get("selected_route_sha256"),"Actual TLS route");same(binding.t(),proof.get("complete_type_id"),"Exact TLS complete result TypeId");
        for(String key:List.of("runtime_profile_ref","worker_registry_plan_ref","tls_lifecycle_plan_ref","tls_storage_registry_plan_ref","native_identity_plan_ref","guard_binding_ref","token_plan_ref","observer_plan_ref","provider_artifact_ref","typed_endpoint_abi_ref"))store.verifyPresent(ContentRef.read(proof.get(key)));
        byte[] run=store.identity().runId().getBytes(StandardCharsets.UTF_8);if(run.length==0)throw invalid("Actual TLS run identity absent");return new BoundProvider(selected,binding,provider,run);
    }
    private static void same(Object expected,Object actual,String label){if(!Objects.equals(expected,actual))throw invalid(label+" differs");}
    record Request(Environment environment,Node node,List<ValueShape> actualOperands,ValueShape payload){Request{Objects.requireNonNull(environment);Objects.requireNonNull(node);actualOperands=List.copyOf(actualOperands);}}
    record Token(Reg descriptor,Reg sequence,Reg domain,Reg predecessor){}
    record Admission(Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg actor,Reg actorGeneration,Reg actorScope,Reg sourceSite,
                     Reg occurrenceSequence,Reg admissionOrdinal,Reg authorization,Reg reservation,Reg memoryReservation,Reg memoryObservation,
                     Reg tokenId,Reg tokenSequence,Reg tokenDomain,Reg tokenPredecessor){}
    record Worker(Reg runLedger,Reg ledgerGeneration,Reg authority,Reg workerId,Reg workerGeneration,Reg workerScope,Reg lifetime,
                  Reg nativeIdentity,Reg nativeActor,Reg nativeActorGeneration,Reg lifecycleEvidence,Reg currentObservation){}
    record Slot(Reg moduleIdentity,Reg moduleGeneration,Reg globalIdentity,Reg allocationId,Reg generation,Reg ownerScope,Reg lifetime,
                Reg workerId,Reg workerGeneration,Reg extent,Reg rootCellId,Reg rootType,Reg rootPath,Reg physicalAddress,Reg rights,
                Reg registrationEvidence,Reg initializedEvidence,Reg moduleEvidence,Reg accessEvidence){}
    /** Independently admitted exact stored value/worker lifetime. The provider must retain the actual source and designated move admission. */
    record ValueLifetime(Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg actor,Reg actorGeneration,Reg executingScope,Reg sourceSite,
                         Reg reservation,Reg memoryObservation,Reg storageAllocation,Reg storageGeneration,Reg storageScope,Reg storageLifetime,
                         Reg lower,Reg upper,Reg typeIndex,Reg write,Reg designatedMove,Reg evidence){}
    record Start(Reg status,Reg evidence){}
    enum Failure {WRONG_THREAD,INVALID_SLOT_OR_REFERENCE,UNINITIALIZED,OWNERSHIP_OR_RIGHTS,RESOURCE_LIMIT}
    record KnownFailure(Reg observation,Reg errorCode){}
    interface Runtime {
        BoundProvider provider();
        /** Actual DP10 authorization and worst-case reservation, before acquiring any directory gate. No token consumption yet. */
        Admission admit(R8WordBuilder b,Request request,IdentityCurrent current,Reg originalToken,Label denied,Label unknown);
        Worker currentWorker(R8WordBuilder b,Request request,Admission admission,IdentityCurrent current,Label unavailable,Label unknown);
        R8NativeAddressLowering.Binding addressBinding(R8WordBuilder b,Request request,Admission admission,Label unavailable,Label unknown);
        /** Actual protected live TLS registration lookup by allocation/generation on this worker. No native call under gate. */
        Slot slot(R8WordBuilder b,Request request,Admission admission,IdentityCurrent current,Worker worker,Reg directory,Reference reference,Label unavailable,Label denied,Label unknown);
        /** Exact protected typed carrier and scope/worker lifetime admission, no user effect or storage mutation. */
        ValueLifetime valueLifetime(R8WordBuilder b,Request request,Admission admission,Worker worker,Slot slot,Reg directory,
                                    R8NativeMemoryTransaction.AccessPlan access,ValueShape actual,boolean write,Label unavailable,Label denied,Label unknown);
        /** Actual start record and exact token LIVE -> IN_FLIGHT in pre-reserved evidence; no outer gate/provider call. */
        Start start(R8WordBuilder b,Request request,Admission admission,Token token,Reg directory);
        /** Retain/settle actual completed memory or address observation; the provider issues the exact DP10 continuation. */
        Reg completed(R8WordBuilder b,Request request,Admission admission,Reg startEvidence,Reg memoryObservation,List<Reg> payload);
        KnownFailure knownFailure(R8WordBuilder b,Request request,Admission admission,Failure failure);
        Reg notStarted(R8WordBuilder b,Request request,Admission admission);
        Reg deniedBefore(R8WordBuilder b,Request request);
        Reg unknownBefore(R8WordBuilder b,Request request);
        Reg unknown(R8WordBuilder b,Request request,Admission admission);
        /** Existing authorized growth only: 0 known new capacity, 1 known limit, 2/3/5 known unavailable, otherwise unresolved. */
        Reg grow(R8WordBuilder b,Request request,Admission admission,R8NativeAddressLowering.Binding binding,Label unknown);
    }
    record Result(Reg completion,Reg observation,Reg errorCode,List<Reg> payload){Result{payload=List.copyOf(payload);}}
    private record Terminal(Reg completion,Reg observation,Reg errorCode,Label done,List<Reg> payload){}
    private R8NativeTlsLowering(){}

    static Result emit(R8WordBuilder b,Runtime runtime,Request request){
        BoundProvider provider=runtime.provider();String service=provider.selected.serviceId();boolean address=service.equals("tls.address"),write=service.equals("tls.store");
        if(!service.equals(request.node().opId())||provider.binding.request().context().node().node()!=request.node()||request.actualOperands().size()!=(write?3:2))throw invalid("Actual admitted TLS source operation differs");
        var env=request.environment();ValueShape token=request.actualOperands().get(request.actualOperands().size()-1),operand=request.actualOperands().get(0);
        if(!token.type().equals(provider.binding.tokenType())||!token.type().kind().equals(TypeKind.EFFECT_TOKEN))throw invalid("Exact TLS input effect token differs");
        if(address){if(!THREAD_IDENTITY.equals(operand.type().id())||request.payload()==null||!provider.binding.t().equals(request.payload().type().id())||request.payload().type().kind()!=TypeKind.REFERENCE)throw invalid("Exact TLS address source/result differs");}
        else if(operand.type().kind()!=TypeKind.REFERENCE||write&&(!operand.type().referentTypeId().equals(request.actualOperands().get(1).type().id())||request.payload()!=null)||
                !write&&(request.payload()==null||!operand.type().referentTypeId().equals(request.payload().type().id())||!provider.binding.t().equals(request.payload().type().id())))throw invalid("Exact TLS typed access carrier differs");
        List<Reg> words=request.payload()==null?List.of():request.payload().pieces().stream().map(Piece::register).toList();for(Reg word:words)b.literal(word,0);
        Reg completion=b.fresh(),observation=b.fresh(),error=b.fresh();for(Reg value:List.of(completion,observation,error))b.literal(value,0);
        Terminal terminal=new Terminal(completion,observation,error,b.label("tls-service-complete"),words);
        Label deniedBefore=b.label("tls-denied-before"),unknownBefore=b.label("tls-unknown-before"),unavailable=b.label("tls-unavailable"),unknown=b.label("tls-unknown");
        IdentityCurrent initial=R8NativeActorLowering.currentIdentity(b,env.context(),unknownBefore);equal(b,env.actor(),initial.actorId(),unknownBefore);equal(b,env.scope(),initial.actorScope(),unknownBefore);
        Admission admission=runtime.admit(b,request,initial,token.single(),deniedBefore,unknownBefore);checkAdmission(b,admission,initial,token.single(),unknown);
        if(!address&&!R8NativeOrdinaryDispatch.supportsGlobal(env.graph(),write?request.actualOperands().get(1).type():request.payload().type(),!write)){
            b.jump(unavailable);
        }else{
            Worker worker=runtime.currentWorker(b,request,admission,initial,unavailable,unknown);worker(b,initial,worker,unknown);
            var binding=runtime.addressBinding(b,request,admission,unavailable,unknown);
            if(!binding.managed().equals(env)||binding.runtime().context()!=env.context()&&!binding.runtime().context().equals(env.context()))throw invalid("Actual TLS native runtime context differs");
            equal(b,binding.actorGeneration(),admission.actorGeneration(),unknown);equal(b,binding.sourceSite(),admission.sourceSite(),unknown);
            if(address)address(b,runtime,request,provider,admission,initial,worker,binding,terminal,unavailable,unknown);
            else memory(b,runtime,request,admission,initial,worker,binding,write,terminal,unavailable,unknown);
        }
        b.mark(unavailable);Reg blocked=runtime.notStarted(b,request,admission);nonzero(b,blocked,unknown);b.move(observation,blocked);b.literal(completion,3);b.jump(terminal.done());
        b.mark(deniedBefore);Reg denied=runtime.deniedBefore(b,request);nonzero(b,denied,unknownBefore);b.move(observation,denied);b.literal(completion,3);b.jump(terminal.done());
        b.mark(unknownBefore);b.move(observation,runtime.unknownBefore(b,request));b.literal(completion,2);b.jump(terminal.done());
        b.mark(unknown);b.move(observation,runtime.unknown(b,request,admission));b.literal(completion,2);b.jump(terminal.done());
        b.mark(terminal.done());return new Result(completion,observation,error,words);
    }
    private static void checkAdmission(R8WordBuilder b,Admission a,IdentityCurrent current,Reg originalToken,Label invalid){
        List<Reg> actual=List.of(a.runtimeInstance(),a.runLedger(),a.ledgerGeneration(),a.authority(),a.actor(),a.actorGeneration(),a.actorScope(),a.occurrenceSequence(),a.admissionOrdinal(),a.tokenId());
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.actorId(),current.actorGeneration(),current.actorScope(),current.occurrenceSequence(),current.admissionOrdinal(),originalToken);
        for(int i=0;i<actual.size();i++)equal(b,actual.get(i),expected.get(i),invalid);
        for(Reg value:List.of(a.sourceSite(),a.authorization(),a.reservation(),a.memoryReservation(),a.memoryObservation(),a.tokenDomain()))nonzero(b,value,invalid);
    }
    private static void worker(R8WordBuilder b,IdentityCurrent current,Worker worker,Label invalid){
        List<Reg> actual=List.of(worker.runLedger(),worker.ledgerGeneration(),worker.authority(),worker.workerId(),worker.workerGeneration(),worker.workerScope(),worker.lifetime(),worker.nativeIdentity(),worker.nativeActorGeneration());
        List<Reg> expected=List.of(current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.workerId(),current.workerGeneration(),current.workerScope(),current.workerLifetime(),current.nativeThreadIdentity(),current.workerGeneration());
        for(int i=0;i<actual.size();i++)equal(b,actual.get(i),expected.get(i),invalid);for(Reg value:List.of(worker.nativeActor(),worker.lifecycleEvidence(),worker.currentObservation()))nonzero(b,value,invalid);
    }
    private static Token token(R8WordBuilder b,Request request,Admission admission,IdentityCurrent initial,Worker worker,Reg directory,Label denied,Label invalid){
        IdentityCurrent actual=R8NativeActorLowering.currentIdentity(b,request.environment().context(),invalid);checkAdmission(b,admission,actual,admission.tokenId(),invalid);worker(b,actual,worker,invalid);
        equal(b,actual.frameSlot(),initial.frameSlot(),invalid);equal(b,actual.frameDepth(),initial.frameDepth(),invalid);
        var nativeActor=R8NativeActorLowering.nativeActorIdentity(b,request.environment().context(),worker.nativeActor(),worker.nativeActorGeneration(),invalid);
        equal(b,nativeActor.scope(),worker.workerScope(),invalid);equal(b,nativeActor.ownerWorker(),worker.workerId(),invalid);equal(b,nativeActor.ownerWorkerGeneration(),worker.workerGeneration(),invalid);equal(b,nativeActor.lifecycleEvidence(),worker.lifecycleEvidence(),invalid);
        ValueShape value=request.actualOperands().get(request.actualOperands().size()-1);Reg id=value.single(),header=valueDescriptor(b,directory,id,"effect_token",request.environment().index(b,value.type()),denied),p=fixedPayload(b,directory,header,"EFFECT_TOKEN_PAYLOAD",invalid);String k="EffectTokenPayload";
        equal(b,field(b,header,"DescriptorHeader","owner_actor_id"),admission.actor(),denied);equal(b,field(b,header,"DescriptorHeader","scope_id"),admission.actorScope(),denied);
        Token token=new Token(id,field(b,p,k,"sequence"),field(b,p,k,"domain"),field(b,p,k,"predecessor"));equal(b,id,admission.tokenId(),invalid);
        equal(b,token.sequence(),admission.tokenSequence(),invalid);equal(b,token.domain(),admission.tokenDomain(),invalid);equal(b,token.predecessor(),admission.tokenPredecessor(),invalid);
        Reg domain=lookup(b,table(b,directory,"IdentityRecord",invalid),token.domain(),invalid);expectedField(b,domain,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","EFFECT_DOMAIN"),invalid);
        byte[] name=value.type().field("effect_domain").getBytes(StandardCharsets.US_ASCII);constant(b,field(b,domain,"IdentityRecord","byte_count"),name.length,invalid);
        Table domainName=slice(b,directory,field(b,domain,"IdentityRecord","exact_ascii_bytes"),"BYTE",invalid);constant(b,domainName.used(),name.length,invalid);
        for(int i=0;i<name.length;i++)constant(b,loadByte(b,domainName.base(),i),Byte.toUnsignedInt(name[i]),invalid);return token;
    }
    private static long offset(Environment env,Type type,String field){return env.layouts().get(type.id()).slots().stream().filter(s->s.id().equals(field)).findFirst().orElseThrow(()->invalid("Exact current-thread identity field layout absent")).offset().longValueExact();}
    private static ImmutableView text(R8WordBuilder b,Environment env,Reg directory,ValueShape claim,String field,Label invalid){long offset=offset(env,claim.type(),field);Type type=env.graph().type("string");return R8NativeManagedLowering.immutable(b,new ValueShape(type,List.of(new Piece(claim.word(offset,64),0,64),new Piece(claim.word(offset+8,64),64,64))),env,directory,invalid);}
    private static void threadClaim(R8WordBuilder b,BoundProvider provider,Request request,Worker worker,Reg directory,Label denied,Label invalid){
        Environment env=request.environment();ValueShape claim=request.actualOperands().get(0);ImmutableView run=text(b,env,directory,claim,"run_id",invalid),actor=text(b,env,directory,claim,"actor_id",invalid);
        constant(b,run.length(),provider.run.length,denied);for(int i=0;i<provider.run.length;i++)constant(b,loadByte(b,run.address(),i),Byte.toUnsignedInt(provider.run[i]),denied);
        equal(b,claim.word(offset(env,claim.type(),"generation"),64),worker.nativeActorGeneration(),denied);
        nonzero(b,actor.length(),denied);atMost(b,actor.length(),b.literal(20),denied);Reg first=loadByte(b,actor.address(),0);require(b,ult(b,b.literal(48),first),denied);atMost(b,first,b.literal(57),denied);
        Reg i=b.fresh(),number=b.fresh();b.literal(i,0);b.literal(number,0);Label scan=b.label("tls-native-actor-id"),done=b.label("tls-native-actor-id-checked");b.mark(scan);b.branchZero(ult(b,i,actor.length()),done);
        Reg digit=loadByte(b,add(b,actor.address(),i),0);atMost(b,b.literal(48),digit,denied);atMost(b,digit,b.literal(57),denied);
        b.move(number,checkedAdd(b,checkedMultiply(b,number,10,denied),sub(b,digit,b.literal(48)),denied));b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);equal(b,number,worker.nativeActor(),denied);
    }
    private static void complete(R8WordBuilder b,Runtime runtime,Request request,Admission admission,Start start,Reg memory,Terminal terminal,Label unknown){
        nonzero(b,start.evidence(),unknown);Reg observed=runtime.completed(b,request,admission,start.evidence(),memory,terminal.payload());nonzero(b,observed,unknown);
        b.move(terminal.observation(),observed);b.literal(terminal.completion(),0);b.jump(terminal.done());
    }
    private static void fail(R8WordBuilder b,Runtime runtime,Request request,Admission admission,Failure failure,Terminal terminal,Label unknown){
        KnownFailure actual=runtime.knownFailure(b,request,admission,failure);nonzero(b,actual.observation(),unknown);nonzero(b,actual.errorCode(),unknown);
        b.move(terminal.observation(),actual.observation());b.move(terminal.errorCode(),actual.errorCode());b.literal(terminal.completion(),1);b.jump(terminal.done());
    }
    private static void growth(R8WordBuilder b,Runtime runtime,Request request,Admission admission,R8NativeAddressLowering.Binding binding,Terminal terminal,Label attempt,Label unavailable,Label unknown){
        Reg reply=runtime.grow(b,request,admission,binding,unknown);b.branchZero(reply,attempt);Label limit=b.label("tls-capacity-limit");b.branchZero(not(b,eq(b,reply,b.literal(1))),limit);
        b.branchZero(binary(b,"OR",eq(b,reply,b.literal(2)),binary(b,"OR",eq(b,reply,b.literal(3)),eq(b,reply,b.literal(5)))),unknown);b.jump(unavailable);
        b.mark(limit);fail(b,runtime,request,admission,Failure.RESOURCE_LIMIT,terminal,unknown);
    }
    private static void address(R8WordBuilder b,Runtime runtime,Request request,BoundProvider provider,Admission admission,IdentityCurrent initial,Worker worker,
                                R8NativeAddressLowering.Binding binding,Terminal terminal,Label unavailable,Label unknown){
        Environment env=request.environment();String global=R8TypedCore.text(R8TypedCore.record(request.node().operands().get(0)),"id");Decl decl=env.graph().globals().get(global);
        if(decl==null||!"TLS".equals(R8TypedCore.text(decl.syntax(),"storage"))||!request.payload().type().referentTypeId().equals(decl.type().id()))throw invalid("Actual accepted TLS declaration/result differs");
        Label attempt=b.label("tls-address-attempt"),capacity=b.label("tls-address-capacity"),lockedUnavailable=b.label("tls-address-unavailable"),lockedUnknown=b.label("tls-address-unknown"),denied=b.label("tls-address-denied"),wrongThread=b.label("tls-address-wrong-thread"),
                startRefused=b.label("tls-address-start-refused"),started=b.label("tls-address-started");b.mark(attempt);
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,binding.runtime(),b.literal(4),unknown);Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);
        Token token=token(b,request,admission,initial,worker,directory,denied,lockedUnknown);threadClaim(b,provider,request,worker,directory,wrongThread,lockedUnknown);
        var selected=R8NativeAddressLowering.selectGlobal(b,directory,request.node(),decl,binding,lockedUnavailable,denied,lockedUnknown);Reference source=selected.reference();
        Reg rights=b.literal("RW".equals(request.payload().type().field("rights"))?3:1);equal(b,and(b,source.rights(),rights),rights,denied);
        var projection=R8NativeArenaAllocator.prepareAddressLocked(b,binding.runtime(),directory,source,referencePath(b,directory,source,lockedUnknown),env.index(b,request.payload().type()),rights,source.lower(),source.upper(),source.offset(),selected.view(),ids,capacity,lockedUnknown);
        Start start=runtime.start(b,request,admission,token,directory);b.branchZero(start.status(),started);b.branchZero(eq(b,start.status(),b.literal(1)),lockedUnknown);b.jump(startRefused);
        b.mark(started);nonzero(b,start.evidence(),lockedUnknown);R8NativeArenaAllocator.publishAddress(b,projection);release(b,gate);
        binding.authority().projected(b,binding.runtime(),request.node(),new R8NativeAddressLowering.Projection(projection.descriptor(),selected.identity(),source.allocationId(),source.generation(),source.offset(),source.lower(),source.upper(),rights,source.life(),selected.registration(),selected.authorization()),unknown);
        b.move(request.payload().single(),projection.descriptor());complete(b,runtime,request,admission,start,admission.memoryObservation(),terminal,unknown);
        b.mark(startRefused);release(b,gate);b.jump(unavailable);b.mark(lockedUnavailable);release(b,gate);b.jump(unavailable);
        b.mark(wrongThread);release(b,gate);fail(b,runtime,request,admission,Failure.WRONG_THREAD,terminal,unknown);
        b.mark(denied);release(b,gate);fail(b,runtime,request,admission,Failure.INVALID_SLOT_OR_REFERENCE,terminal,unknown);
        b.mark(lockedUnknown);release(b,gate);b.jump(unknown);
        b.mark(capacity);release(b,gate);growth(b,runtime,request,admission,binding,terminal,attempt,unavailable,unknown);
    }
    private static void verifySlot(R8WordBuilder b,Reg directory,Reference ref,Slot slot,Worker worker,Label denied,Label invalid){
        String a="AllocationHeader",cell="TypedCellRecord";expectedField(b,ref.allocation(),a,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","TLS"),denied);
        equal(b,slot.allocationId(),ref.allocationId(),denied);equal(b,slot.generation(),ref.generation(),denied);equal(b,slot.ownerScope(),worker.workerScope(),denied);
        equal(b,slot.workerId(),worker.workerId(),denied);equal(b,slot.workerGeneration(),worker.workerGeneration(),denied);equal(b,slot.lifetime(),worker.lifetime(),denied);equal(b,slot.lifetime(),ref.life(),denied);
        equal(b,field(b,ref.allocation(),a,"scope_id"),slot.ownerScope(),invalid);equal(b,field(b,ref.allocation(),a,"size_bytes"),slot.extent(),invalid);
        equal(b,field(b,ref.allocation(),a,"physical_base"),slot.physicalAddress(),invalid);equal(b,field(b,ref.allocation(),a,"rights_mask"),slot.rights(),invalid);
        Reg scope=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),slot.ownerScope(),invalid);expectedField(b,scope,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","THREAD"),invalid);equal(b,field(b,scope,"OwnerScopeRecord","actor_id"),worker.nativeActor(),invalid);
        equal(b,field(b,scope,"OwnerScopeRecord","lifetime_id"),slot.lifetime(),invalid);
        equal(b,field(b,ref.allocation(),a,"owner_actor_id"),worker.nativeActor(),invalid);
        Reg module=lookup(b,table(b,directory,"IdentityRecord",invalid),slot.moduleIdentity(),invalid),generation=lookup(b,table(b,directory,"IdentityRecord",invalid),slot.moduleGeneration(),invalid),global=lookup(b,table(b,directory,"IdentityRecord",invalid),slot.globalIdentity(),invalid);
        expectedField(b,module,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","MODULE"),invalid);expectedField(b,generation,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","MODULE_GENERATION"),invalid);expectedField(b,global,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","GLOBAL"),invalid);
        equal(b,field(b,generation,"IdentityRecord","module_index"),slot.moduleIdentity(),invalid);equal(b,field(b,global,"IdentityRecord","module_index"),slot.moduleIdentity(),invalid);
        constant(b,field(b,global,"IdentityRecord","function_index"),0,invalid);constant(b,field(b,global,"IdentityRecord","block_index"),0,invalid);
        for(Reg actual:List.of(slot.registrationEvidence(),slot.initializedEvidence(),slot.moduleEvidence(),slot.accessEvidence()))nonzero(b,actual,invalid);
        Reg root=lookup(b,table(b,directory,cell,invalid),slot.rootCellId(),invalid);equal(b,field(b,root,cell,"allocation_id"),slot.allocationId(),invalid);equal(b,field(b,root,cell,"generation"),slot.generation(),invalid);
        equal(b,field(b,root,cell,"type_index"),slot.rootType(),invalid);equal(b,field(b,root,cell,"path_slice"),slot.rootPath(),invalid);constant(b,field(b,root,cell,"lower"),0,invalid);equal(b,field(b,root,cell,"upper"),slot.extent(),invalid);
        require(b,not(b,eq(b,field(b,root,cell,"value_state"),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")))),invalid);
        Reg type=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),slot.rootType(),invalid);equal(b,field(b,type,"TypeLayoutRecord","size_bytes"),slot.extent(),invalid);
        Table path=slice(b,directory,slot.rootPath(),"PATH_STEP",invalid);constant(b,path.used(),0,invalid);
        Table cellIds=slice(b,directory,field(b,ref.allocation(),a,"cell_table_ref"),"ID_WORD",invalid);R8NativeAddressLowering.contains(b,cellIds,slot.rootCellId(),invalid);
        atMost(b,ref.upper(),slot.extent(),denied);
    }
    private static void lifetime(R8WordBuilder b,Runtime runtime,Request request,Admission admission,Worker worker,Slot slot,Reg directory,
                                 R8NativeMemoryTransaction.AccessPlan access,ValueShape value,boolean write,Label unavailable,Label denied,Label unknown){
        ValueLifetime actual=runtime.valueLifetime(b,request,admission,worker,slot,directory,access,value,write,unavailable,denied,unknown);
        if(actual==null)throw invalid("Actual protected TLS value lifetime admission unavailable");
        var expectedEnd=checkedAdd(b,access.reference().offset(),access.access().size(),unknown);
        List<Reg> supplied=List.of(actual.runtimeInstance(),actual.runLedger(),actual.ledgerGeneration(),actual.authority(),actual.actor(),actual.actorGeneration(),actual.executingScope(),actual.sourceSite(),actual.reservation(),actual.memoryObservation(),
                actual.storageAllocation(),actual.storageGeneration(),actual.storageScope(),actual.storageLifetime(),actual.lower(),actual.upper(),actual.typeIndex(),actual.write(),actual.designatedMove());
        List<Reg> observed=List.of(admission.runtimeInstance(),admission.runLedger(),admission.ledgerGeneration(),admission.authority(),admission.actor(),admission.actorGeneration(),admission.actorScope(),admission.sourceSite(),admission.memoryReservation(),admission.memoryObservation(),
                slot.allocationId(),slot.generation(),slot.ownerScope(),slot.lifetime(),access.reference().offset(),expectedEnd,request.environment().index(b,value.type()),b.literal(write?1:0),b.literal(write&&value.type().linear()?1:0));
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),observed.get(i),denied);nonzero(b,actual.evidence(),unavailable);
    }
    private static void memory(R8WordBuilder b,Runtime runtime,Request request,Admission admission,IdentityCurrent initial,Worker worker,
                               R8NativeAddressLowering.Binding binding,boolean write,Terminal terminal,Label unavailable,Label unknown){
        var ordinary=Objects.requireNonNull(binding.ordinary(),"Actual TLS ordinary memory admission required");Environment env=request.environment();
        if(!Objects.equals(ordinary.frameLoans(),env.frameLoans()))throw invalid("Actual TLS ordinary frame loan population differs from request");
        ValueShape source=request.actualOperands().get(0),value=write?request.actualOperands().get(1):request.payload();var layout=env.layouts().get(value.type().id());long size=layout.size().longValueExact(),alignment=layout.alignment().longValueExact();
        boolean leaf=R8NativeManagedLowering.supportsProtectedLeaf(value.type()),aggregate=R8NativeAggregateMemory.supports(env.graph(),value.type()),aggregateStore=aggregate&&write,plain=!leaf&&!aggregate;
        boolean linearStore=write&&value.type().linear(),shared=R8NativeStorageCustody.needsAtomicGate(env.graph(),value.type()),custodyOperation=linearStore||value.type().copyable()&&R8NativeAggregateMemory.scopeBound(env.graph(),value.type());
        if(!write&&!value.type().copyable()||write&&!value.type().copyable()&&(!value.type().linear()||!value.type().movable()))throw invalid("Exact TLS copy or designated linear store required");
        Label attempt=b.label("tls-memory-attempt"),outsideCapacity=b.label("tls-memory-stage-capacity"),lockedCapacity=b.label("tls-memory-capacity"),postCapacity=b.label("tls-memory-staged-capacity"),lockedUnavailable=b.label("tls-memory-unavailable"),lockedUnknown=b.label("tls-memory-unknown"),
                denied=b.label("tls-memory-denied"),uninit=b.label("tls-memory-uninitialized"),postDenied=b.label("tls-memory-staged-denied"),postUnknown=b.label("tls-memory-staged-unknown"),postUnavailable=b.label("tls-memory-value-unavailable"),postUninit=b.label("tls-memory-value-uninitialized"),postLimit=b.label("tls-memory-value-limit"),conflict=b.label("tls-memory-race"),startRefused=b.label("tls-memory-start-refused"),startUnknown=b.label("tls-memory-start-unknown"),started=b.label("tls-memory-started");
        b.mark(attempt);R8NativeRaceLowering.Staging stage=size!=0||write?ordinary.authority().stage(b,binding.runtime(),request.node(),outsideCapacity,unknown):null;
        var ids=aggregateStore?R8NativeRaceLowering.reserveAggregate(b,binding.runtime(),stage,unknown):size!=0?R8NativeRaceLowering.reserve(b,binding.runtime(),stage,unknown):null;
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory),atomicGate=custodyOperation&&shared?R8NativeStorageCustody.atomicGate(b,ordinary,request.node(),unavailable,unknown):null;
        if(atomicGate!=null){constant(b,eq(b,atomicGate,gate),0,unknown);acquire(b,atomicGate);}acquire(b,gate);Token token=token(b,request,admission,initial,worker,directory,denied,lockedUnknown);
        Reference ref=reference(b,directory,source.single(),env.index(b,source.type()),denied,lockedUnknown);
        Slot slot=runtime.slot(b,request,admission,initial,worker,directory,ref,lockedUnavailable,denied,lockedUnknown);verifySlot(b,directory,ref,slot,worker,denied,lockedUnknown);
        var access=R8NativeMemoryTransaction.ordinaryPreflight(b,directory,source.single(),env.index(b,source.type()),env.index(b,value.type()),env.actor(),env.scope(),b.literal(size),alignment,!write,write,plain&&!write||aggregate,leaf||write||size==0||custodyOperation,false,denied,denied,uninit,lockedUnknown);
        ordinary.authority().admitAccess(b,binding.runtime(),directory,request.node(),access,denied,lockedUnknown);
        if(!write&&plain)R8NativeMemoryTransaction.initializedPlainPieces(b,directory,access,env,value,uninit,lockedUnknown);
        var event=ordinary.authority().prepare(b,binding.runtime(),directory,request.node(),size!=0,lockedCapacity,lockedUnknown);
        if((size!=0)!=(event.clock()!=null))throw invalid("TLS memory event clock differs");
        equal(b,event.sourceSite(),admission.sourceSite(),postUnknown);equal(b,event.actorGeneration(),admission.actorGeneration(),postUnknown);equal(b,event.reservationId(),admission.memoryReservation(),postUnknown);equal(b,event.observationId(),admission.memoryObservation(),postUnknown);
        R8NativeRaceLowering.Prepared race=null;if(size!=0){
            equal(b,event.eventId(),event.clock().eventId(),postUnknown);equal(b,event.clock().actorId(),admission.actor(),postUnknown);equal(b,event.clock().actorGeneration(),admission.actorGeneration(),postUnknown);
            racePreflight(b,directory,access.reference(),b.literal(size),event.clock().clockId(),write,conflict,postUnknown);
            if(!aggregateStore)race=R8NativeRaceLowering.prepare(b,binding.runtime(),directory,access.reference(),b.literal(size),access.access().address(),event.actorGeneration(),event.clock().clockId(),event.eventId(),event.observationId(),write,stage,ids,postCapacity,postUnknown);
        }else constant(b,event.eventId(),0,postUnknown);
        R8NativeMemoryTransaction.PlainTransaction plainTransaction=null;R8NativeManagedLowering.ProtectedTransaction protectedTransaction=null;
        R8NativeAggregateMemory.Store store=null;R8NativeAggregateMemory.Publication publication=null;
        R8NativeStorageCustody.Prepared custody=null;
        R8NativeStorageCustody.Context storage=null;
        if(custodyOperation){
            // A designated MOVE commits ownership into the separately verified worker's actual TLS scope.
            if(write)lifetime(b,runtime,request,admission,worker,slot,directory,access,value,true,postUnavailable,postDenied,postUnknown);
            storage=R8NativeStorageCustody.bind(b,ordinary,directory,request.node(),access,worker.nativeActorGeneration(),atomicGate,!write,event.reservationId(),event.observationId(),postDenied,postUnknown);
        }
        if(aggregate){
            ValueShape carrier=custodyOperation&&write?R8NativeStorageCustody.copyValue(b,value):value;
            var prepared=custodyOperation?R8NativeAggregateMemory.prepareCustodyValues(b,storage,carrier,!write,false,postUnavailable,postLimit,postDenied,postUninit,postUnknown):
                    R8NativeAggregateMemory.prepareValues(b,env,directory,access,carrier,!write,false,ordinary,request.node(),postUnavailable,postLimit,postDenied,postUninit,postUnknown);
            if(custodyOperation){if(!write)lifetime(b,runtime,request,admission,worker,slot,directory,access,value,false,postUnavailable,postDenied,postUnknown);custody=R8NativeStorageCustody.prepareAggregate(b,storage,prepared,postCapacity,postUnavailable,postDenied,postUnknown);}
            else lifetime(b,runtime,request,admission,worker,slot,directory,access,value,write,postUnavailable,postDenied,postUnknown);
            if(aggregateStore){
                var combined=R8NativeRaceLowering.prepareAggregateStore(b,binding.runtime(),directory,access.reference(),b.literal(size),access.access().address(),event.actorGeneration(),size!=0?event.clock().clockId():b.literal(0),event.eventId(),event.observationId(),stage,ids,size!=0,prepared,postCapacity,postUnknown);
                race=combined.race();publication=combined.result();store=R8NativeAggregateMemory.prepareStore(b,directory,prepared,race.remainingSliceScratch(b,postUnknown),postCapacity,postDenied,postUnknown);
            }
        }else if(leaf){
            var mutation=new R8NativeManagedLowering.MutationBinding(directory,access,event.reservationId(),event.observationId(),List.of(),List.of());
            if(custodyOperation){
                if(write){var prepared=R8NativeStorageCustody.prepareLeafStore(b,storage,value,mutation,postCapacity,postUnavailable,postDenied,postUnknown);custody=prepared.custody();protectedTransaction=prepared.transaction();}
                else{protectedTransaction=R8NativeManagedLowering.prepareProtectedLoad(b,storage.sourceEnvironment(),value,mutation,false,postDenied,postUnknown);
                    lifetime(b,runtime,request,admission,worker,slot,directory,access,value,false,postUnavailable,postDenied,postUnknown);
                    custody=R8NativeStorageCustody.prepareObservedLeafLoad(b,storage,value,mutation,postCapacity,postUnavailable,postDenied,postUnknown);}
            }else{
                protectedTransaction=write?R8NativeManagedLowering.prepareProtectedStore(b,env,value,mutation,postDenied,postUnknown):R8NativeManagedLowering.prepareProtectedLoad(b,env,value,mutation,false,postDenied,postUnknown);
                lifetime(b,runtime,request,admission,worker,slot,directory,access,value,write,postUnavailable,postDenied,postUnknown);
            }
        }else{
            R8NativeRaceLowering.Region scratch=!write?null:size!=0?race.remainingSliceScratch(b,postUnknown):new R8NativeRaceLowering.Region(stage.slices().base(),binary(b,"LSHR",stage.slices().extent(),b.literal(3)),stage.slices().extent(),stage.slices().chargeId());
            plainTransaction=R8NativeMemoryTransaction.preparePlainTransaction(b,directory,access,env,value,event.reservationId(),event.observationId(),scratch,write,postCapacity,postDenied,postUnknown);
        }
        R8NativeActorMetadataPrefix.Snapshot metadata=custody==null?null:R8NativeStorageCustody.preflightMetadata(b,custody,race,postCapacity,postUnknown);
        Start start=runtime.start(b,request,admission,token,directory);b.branchZero(start.status(),started);b.branchZero(eq(b,start.status(),b.literal(1)),startUnknown);b.jump(startRefused);
        b.mark(started);nonzero(b,start.evidence(),startUnknown);
        if(custody!=null){Reg custodyStart=R8NativeStorageCustody.start(b,custody,start.evidence(),startUnknown);if(race!=null)R8NativeRaceLowering.commit(b,race);if(size!=0)R8NativeClockLowering.commit(b,event.clock());R8NativeStorageCustody.commit(b,custody,race,metadata,custodyStart,startUnknown);}
        if(aggregateStore){if(custody!=null)R8NativeAggregateMemory.applyStore(b,store,publication,directory,startUnknown);else R8NativeAggregateMemory.applyStore(b,store,publication);}else if(leaf)R8NativeManagedLowering.commitProtected(b,protectedTransaction);else if(plain)R8NativeMemoryTransaction.commitPlainTransaction(b,plainTransaction);
        if(custody==null){if(race!=null)R8NativeRaceLowering.commit(b,race);if(size!=0)R8NativeClockLowering.commit(b,event.clock());}R8NativeStorageCustody.release(b,gate,atomicGate);
        ordinary.authority().committed(b,binding.runtime(),request.node(),event,race,unknown);complete(b,runtime,request,admission,start,event.observationId(),terminal,unknown);
        b.mark(startRefused);R8NativeStorageCustody.release(b,gate,atomicGate);ordinary.authority().notStarted(b,binding.runtime(),request.node(),event,unknown);b.jump(unavailable);
        b.mark(startUnknown);R8NativeStorageCustody.release(b,gate,atomicGate);b.jump(unknown);
        b.mark(lockedUnavailable);R8NativeStorageCustody.release(b,gate,atomicGate);b.jump(unavailable);b.mark(denied);R8NativeStorageCustody.release(b,gate,atomicGate);fail(b,runtime,request,admission,Failure.INVALID_SLOT_OR_REFERENCE,terminal,unknown);
        b.mark(uninit);R8NativeStorageCustody.release(b,gate,atomicGate);fail(b,runtime,request,admission,Failure.UNINITIALIZED,terminal,unknown);
        b.mark(lockedUnknown);R8NativeStorageCustody.release(b,gate,atomicGate);b.jump(unknown);
        b.mark(postDenied);R8NativeStorageCustody.release(b,gate,atomicGate);ordinary.authority().notStarted(b,binding.runtime(),request.node(),event,unknown);fail(b,runtime,request,admission,Failure.OWNERSHIP_OR_RIGHTS,terminal,unknown);
        b.mark(postUnknown);R8NativeStorageCustody.release(b,gate,atomicGate);ordinary.authority().notStarted(b,binding.runtime(),request.node(),event,unknown);b.jump(unknown);
        if(leaf||aggregate){b.mark(postUnavailable);R8NativeStorageCustody.release(b,gate,atomicGate);ordinary.authority().notStarted(b,binding.runtime(),request.node(),event,unknown);b.jump(unavailable);}
        if(aggregate){b.mark(postUninit);R8NativeStorageCustody.release(b,gate,atomicGate);ordinary.authority().notStarted(b,binding.runtime(),request.node(),event,unknown);fail(b,runtime,request,admission,Failure.UNINITIALIZED,terminal,unknown);
            b.mark(postLimit);R8NativeStorageCustody.release(b,gate,atomicGate);ordinary.authority().notStarted(b,binding.runtime(),request.node(),event,unknown);fail(b,runtime,request,admission,Failure.RESOURCE_LIMIT,terminal,unknown);}
        if(size!=0){b.mark(conflict);R8NativeStorageCustody.release(b,gate,atomicGate);ordinary.authority().notStarted(b,binding.runtime(),request.node(),event,unknown);Reg observed=runtime.notStarted(b,request,admission);nonzero(b,observed,unknown);b.trap("RACE_GUARD_FAILURE",null);}
        if(size!=0||write){b.mark(postCapacity);R8NativeStorageCustody.release(b,gate,atomicGate);ordinary.authority().notStarted(b,binding.runtime(),request.node(),event,unknown);growth(b,runtime,request,admission,binding,terminal,attempt,unavailable,unknown);}
        b.mark(lockedCapacity);R8NativeStorageCustody.release(b,gate,atomicGate);growth(b,runtime,request,admission,binding,terminal,attempt,unavailable,unknown);
        if(size!=0||write){b.mark(outsideCapacity);growth(b,runtime,request,admission,binding,terminal,attempt,unavailable,unknown);}
    }
}
