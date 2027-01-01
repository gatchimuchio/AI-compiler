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
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Root-relative file broker transactions. All ordinary effects belong to the actual D20 broker. */
final class R8NativeFileBroker {
    private static final Set<String> SERVICES=Set.of("io.file.open","io.file.delete","file.identity.observe");
    private static final int COMPLETED=0,KNOWN_ERROR=1,PARTIAL=2,NOT_STARTED=3,UNKNOWN=4;
    private static final int OPEN_NEW=3,OPEN_TRUNCATE=5;
    static boolean supports(String service){return SERVICES.contains(service);}
    private static String helper(String id){return R8ResultTypes.helperId(id,List.of());}
    private static boolean windows(R8Product.Target target){return target.id.startsWith("T-W");}
    static final class BoundProvider {
        final R8NativeServiceLowering.SelectedRecipe selected;final R8ServiceDomain.Binding binding;final ContentRef reference;final long heapLimit;
        BoundProvider(R8NativeServiceLowering.SelectedRecipe selected,R8ServiceDomain.Binding binding,ContentRef reference,long heapLimit){this.selected=selected;this.binding=binding;this.reference=reference;this.heapLimit=heapLimit;}
    }
    static BoundProvider bind(R8EvidenceStore store,R8Budget.Profile budget,R8NativeServiceLowering.SelectedRecipe selected,R8ServiceDomain.Binding binding,ContentRef provider){
        if(!supports(selected.serviceId())||!selected.serviceId().equals(binding.serviceId())||!"D20_BROKER".equals(selected.route()))throw invalid("Exact D20 file broker route required");
        var route=R8StandardServiceRoute.verify(store,budget,binding,selected.target());store.verifyPresent(provider);Map<String,Object> proof=store.readJson(provider);
        if(!route.reference().equals(selected.recipeRef())||!"NativeFileBrokerProvider/1".equals(proof.get("kind"))||!selected.serviceId().equals(proof.get("service_id"))||!selected.target().id.equals(proof.get("target"))||!binding.ref().sha256().equals(proof.get("binding_sha256"))||!route.reference().wire().equals(proof.get("selected_route_ref")))throw invalid("Actual file broker binding differs");
        List<Map<String,Object>> endpoints=Json.array(route.document().get("selected_endpoints")).stream().map(Json::object).toList();
        if(endpoints.isEmpty()||!endpoints.equals(proof.get("broker_endpoints"))||endpoints.stream().anyMatch(e->!"APPROVED_GUARD_PROTOCOL".equals(e.get("kind"))))throw invalid("Actual D20 file broker protocol required");
        for(String field:List.of("actual_guard_ref","broker_artifact_ref","broker_abi_ref","root_policy_ref","path_confinement_ref","namespace_exclusion_ref","exact_rights_policy_ref","reservation_plan_ref","token_plan_ref","actual_identity_observer_ref","terminal_observer_ref","broker_transition_observer_ref"))store.verifyPresent(ContentRef.read(proof.get(field)));
        if(selected.serviceId().equals("io.file.open"))for(String field:List.of("open_mode_plan_ref","issued_handle_registry_ref"))store.verifyPresent(ContentRef.read(proof.get(field)));
        else for(String field:List.of("identity_registry_ref","identity_lease_plan_ref"))store.verifyPresent(ContentRef.read(proof.get(field)));
        return new BoundProvider(selected,binding,provider,budget.cap("native_heap"));
    }
    record Request(Environment environment,ValueShape root,ValueShape pathOrTarget,ValueShape mode,ValueShape token,ValueShape normal,ValueShape partial){}
    /** Exact live occurrence and protected grant; all bounds and proof identities stem from D20. */
    record Admission(Reg runtime,Reg run,Reg generation,Reg authority,Reg actor,Reg actorGeneration,Reg scope,Reg source,Reg occurrence,Reg ordinal,
                     Reg rootDescriptor,Reg rootHandle,Reg rootGeneration,Reg rootScope,Reg rootLifetime,Reg rootIdentity,Reg tokenDescriptor,Reg tokenDomain,Reg tokenSequence,Reg predecessor,
                     Reg authorization,Reg reservation,Reg namespaceGuard,Reg rootPolicy,Reg pathLengthLimit,Reg componentLimit,Reg mode,Reg fileTypeIndex,Reg rightsEvidence){}
    record Claim(ImmutableView observation,ImmutableView root,ImmutableView digest){}
    record Path(Reg encoding,Reg descriptor,Reg address,Reg length,Reg componentCount,Claim claim){}
    record Start(Reg disposition,Reg evidence){}
    /** Stable held exact root/parent/name under the namespace guard. Addresses are protected target-local wire slices, never controller pointers. */
    record Resolved(Reg disposition,Reg nativeCode,Reg observation,Reg actionStart,Reg rootIdentity,Reg rootGeneration,Reg namespaceGuard,Reg parentIdentity,
                    Reg pathAddress,Reg pathLength,Reg pathExtent,Reg pathEvidence,Reg exists,Reg regularFile,Reg targetIdentity,Reg targetGeneration,Reg targetGuard,Reg noReparse,Reg noReparent){}
    /** The held actual file identity registration and exact original claim bytes. */
    record HeldIdentity(Reg lease,Reg leaseGeneration,Reg row,Reg run,Reg runGeneration,Reg authority,Reg holderActor,Reg holderGeneration,Reg holderScope,Reg rootIdentity,Reg parentIdentity,Reg targetIdentity,Reg targetGeneration,
                        Reg namespaceGuard,Reg active,Reg expiryEvidence,Reg resourceCharge,Reg observationAddress,Reg observationLength,Reg observationExtent,Reg rootAddress,Reg rootLength,Reg rootExtent,Reg digestAddress,Reg digestLength,Reg digestExtent,Reg evidence){}
    /** Actual immutable claim materialization, in the same protected directory. */
    record Bytes(Reg descriptor,Reg length,Reg address,Reg extent,Reg evidence){}
    /** All status fields are actual broker observations; actual native handles are broker-owned and never exposed. */
    record Opened(Reg disposition,Reg nativeCode,Reg observation,Reg rootIdentity,Reg parentIdentity,Reg namespaceGuard,Reg mode,Reg fileIdentity,Reg fileGeneration,
                  Reg created,Reg truncated,Reg handleIssued,Reg descriptor,Reg handle,Reg handleGeneration,Reg handleScope,Reg handleLifetime,Reg handleTypeIndex,Reg rightsEvidence,Reg registrationEvidence){}
    record Deleted(Reg disposition,Reg nativeCode,Reg observation,Reg rootIdentity,Reg parentIdentity,Reg namespaceGuard,Reg fileIdentity,Reg fileGeneration,Reg lease,Reg leaseGeneration,Reg removed,Reg retirementEvidence){}
    record Observed(Reg disposition,Reg nativeCode,Reg observation,HeldIdentity actual,Bytes observationId,Bytes rootId,Bytes digest){}
    enum Failure{INVALID_PATH,INVALID_MODE,INVALID_IDENTITY,PERMISSION,RESOURCE_LIMIT,NOT_FOUND,ALREADY_EXISTS,UNSUPPORTED,IDENTITY_CHANGED,
        INVALID_INPUT,ACCESS_DENIED,TEMPORARY_UNAVAILABLE,IO_FAILURE,NATIVE_UNCLASSIFIED,INTERRUPTED}
    /** Stable private callback tags for registered rooted-file service errors. */
    static long serviceFailureTag(Failure failure){return switch(failure){
        case INVALID_PATH->1;case INVALID_MODE->2;case INVALID_IDENTITY->3;case PERMISSION->4;case RESOURCE_LIMIT->5;
        case NOT_FOUND->6;case ALREADY_EXISTS->7;case UNSUPPORTED->8;case IDENTITY_CHANGED->9;case INVALID_INPUT->10;
        case ACCESS_DENIED->11;case TEMPORARY_UNAVAILABLE->12;case IO_FAILURE->13;case NATIVE_UNCLASSIFIED->14;case INTERRUPTED->15;
    };}
    static String serviceFailureCode(long tag){return switch(Math.toIntExact(tag)){
        case 1->"IO.INVALID_PATH";case 2->"IO.UNSUPPORTED_MODE";case 3,9->"INVALIDATED.HANDLE_OR_GENERATION";
        case 4->"ADMISSION.PERMISSION";case 5->"RESOURCE.LIMIT";case 6->"IO.NOT_FOUND";case 7->"IO.ALREADY_EXISTS";
        case 8->"UNSUPPORTED.PROFILE";case 10->"ADMISSION.INVALID_INPUT";case 11->"IO.ACCESS_DENIED";
        case 12->"IO.TEMPORARY_UNAVAILABLE";case 13->"IO.FAILURE";case 14->"NATIVE.UNCLASSIFIED";
        case 15->"INTERRUPTED.ACTUAL_INTERRUPT";default->throw invalid("Unregistered rooted-file failure tag");
    };}
    /** DP07 EffectValue tag: COMPLETED 0, KNOWN_ERROR 1, PARTIAL 2, NOT_STARTED 3, UNKNOWN 4. */
    record Terminal(Reg completion,Reg observation,Reg errorCode){}
    record Result(Reg completion,Reg observation,Reg errorCode,List<Reg> normal,List<Reg> partial){Result{normal=List.copyOf(normal);partial=List.copyOf(partial);}}
    interface Runtime {
        BoundProvider provider();
        Admission admit(R8WordBuilder b,Request request,IdentityCurrent actor,Label denied,Label unknown);
        /** Verify exact root grant, mode policy, finite path and native action/handle/lease reservation before start. No external action. */
        void authorize(R8WordBuilder b,Request request,Admission admission,Path path,Label denied,Label unavailable,Label unknown);
        Start start(R8WordBuilder b,Request request,Admission admission,Path path);
        Resolved resolve(R8WordBuilder b,Request request,Admission admission,Path path,Start start);
        /** Verify actual registered claim, hold still-current lease and exact identity under the namespace guard before delete. */
        HeldIdentity hold(R8WordBuilder b,Request request,Admission admission,Path path,Resolved actual,Label denied,Label unknown);
        Opened openOnce(R8WordBuilder b,Request request,Admission admission,Path path,Resolved actual);
        Deleted deleteOnce(R8WordBuilder b,Request request,Admission admission,Path path,Resolved actual,HeldIdentity identity);
        Observed observeOnce(R8WordBuilder b,Request request,Admission admission,Path path,Resolved actual);
        /** Confirm actual root/parent/identity guard stability and exact native receipt sequence; retain the actual settlement. */
        Terminal finish(R8WordBuilder b,Request request,Admission admission,Start start,Resolved actual,Reg disposition,Reg nativeCode,Reg observation,List<Reg> normal,List<Reg> partial);
        Terminal rejected(R8WordBuilder b,Request request,Admission admission,Failure error,Reg cause,boolean started);
        Terminal unavailable(R8WordBuilder b,Request request,Admission admission);
        Terminal deniedBefore(R8WordBuilder b,Request request);
        Terminal unknownBefore(R8WordBuilder b,Request request);
        Terminal unknown(R8WordBuilder b,Request request,Admission admission);
    }
    private record Output(Reg completion,Reg observation,Reg error,Label done,List<Reg> normal,List<Reg> partial){}
    private R8NativeFileBroker(){}

    private static ValueShape fieldShape(Environment env,ValueShape parent,String field){
        var slot=env.layouts().get(parent.type().id()).slots().stream().filter(s->s.id().equals(field)).findFirst().orElseThrow(()->invalid("Exact file field absent: "+field));
        long base=Math.multiplyExact(slot.offset().longValueExact(),8);List<Piece> pieces=new ArrayList<>();
        for(Piece p:parent.pieces())if(!p.path().isEmpty()&&"FIELD".equals(p.path().get(0).kind())&&field.equals(p.path().get(0).id()))pieces.add(new Piece(p.register(),p.bitOffset()-base,p.bitWidth(),p.path().subList(1,p.path().size())));
        if(pieces.isEmpty())throw invalid("Exact native file field pieces absent: "+field);return new ValueShape(env.graph().type(slot.typeId()),pieces);
    }
    private static void validType(ValueShape value,String family){if(!helper(family).equals(value.type().id()))throw invalid("Exact file broker "+family+" required");}
    private static void checkTypes(BoundProvider provider,Request request){
        if(!request.root().type().equals(provider.binding.authorityType())||!request.token().type().equals(provider.binding.tokenType())||!request.normal().type().id().equals(provider.binding.t())||!request.partial().type().id().equals(provider.binding.p()))throw invalid("File broker exact bound types differ");
        String service=provider.selected.serviceId();validType(request.pathOrTarget(),service.equals("io.file.delete")?"PathTarget":"PathBytes");
        if(service.equals("io.file.open")){if(request.mode()==null)throw invalid("File open mode required");validType(request.mode(),"OpenMode");validType(request.partial(),"OpenPartial");}
        else if(request.mode()!=null)throw invalid("No mode on this file operation");
        if(service.equals("io.file.delete")){validType(request.normal(),"DeleteObservation");validType(request.partial(),"DeleteObservation");}
        if(service.equals("file.identity.observe"))validType(request.normal(),"ExpectedFileIdentity");
    }
    static Result emit(R8WordBuilder b,Runtime runtime,Request request){
        BoundProvider provider=runtime.provider();checkTypes(provider,request);if(provider.selected.target()!=b.target())throw invalid("File broker target differs");
        Environment env=request.environment();Reg completion=b.fresh(),observation=b.fresh(),error=b.fresh();List<Reg> normal=request.normal().pieces().stream().map(Piece::register).toList(),partial=request.partial().pieces().stream().map(Piece::register).toList();
        for(Reg reg:normal)b.literal(reg,0);for(Reg reg:partial)b.literal(reg,0);for(Reg reg:List.of(completion,observation,error))b.literal(reg,0);
        Output out=new Output(completion,observation,error,b.label("file-result"),normal,partial);
        Label deniedBefore=b.label("file-before-denied"),preUnknown=b.label("file-before-unknown"),denied=b.label("file-denied"),unavailable=b.label("file-unavailable"),unknown=b.label("file-unknown"),lockedUnknown=b.label("file-locked-unknown"),lockedDenied=b.label("file-locked-denied"),lockedPath=b.label("file-locked-path"),lockedLimit=b.label("file-locked-limit"),lockedIdentity=b.label("file-locked-identity"),badMode=b.label("file-bad-mode");
        IdentityCurrent actor=R8NativeActorLowering.currentIdentity(b,env.context(),preUnknown);equal(b,actor.actorId(),env.actor(),preUnknown);equal(b,actor.actorScope(),env.scope(),preUnknown);
        Admission a=runtime.admit(b,request,actor,deniedBefore,preUnknown);checkAdmission(b,request,actor,a,unknown);
        boolean open=provider.selected.serviceId().equals("io.file.open"),delete=provider.selected.serviceId().equals("io.file.delete");Reg mode=open?request.mode().single():b.literal(0);if(open){atMost(b,mode,b.literal(5),badMode);equal(b,mode,a.mode(),unknown);checkOpenPolicy(b,request,a,mode,unknown);}else constant(b,a.mode(),0,unknown);
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);checkInputs(b,request,a,directory,lockedDenied,lockedUnknown);
        ValueShape pathShape=delete?fieldShape(env,request.pathOrTarget(),"path"):request.pathOrTarget();validType(pathShape,"PathBytes");ValueShape encoded=fieldShape(env,pathShape,"encoding"),data=fieldShape(env,pathShape,"data");
        Reg encoding=encoded.single();constant(b,encoding,windows(b.target())?1:0,lockedPath);ImmutableView input=R8NativeManagedLowering.immutable(b,data,env,directory,lockedUnknown);
        nonzero(b,input.length(),lockedPath);atMost(b,input.length(),b.literal(provider.heapLimit),lockedLimit);atMost(b,input.length(),a.pathLengthLimit(),lockedLimit);
        Reg components=validatePath(b,input,windows(b.target()),a.componentLimit(),lockedPath,lockedLimit);Claim claim=null;
        if(delete){ValueShape identity=fieldShape(env,request.pathOrTarget(),"expected_file_identity");validType(identity,"ExpectedFileIdentity");claim=new Claim(view(b,env,directory,identity,"observation_id",lockedUnknown),view(b,env,directory,identity,"authorized_root_id",lockedUnknown),view(b,env,directory,identity,"expected_identity_sha256",lockedUnknown));nonzero(b,claim.observation().length(),lockedIdentity);nonzero(b,claim.root().length(),lockedIdentity);constant(b,claim.digest().length(),32,lockedIdentity);R8NativeManagedLowering.validateUtf8(b,claim.observation(),lockedIdentity);R8NativeManagedLowering.validateUtf8(b,claim.root(),lockedIdentity);}
        Path path=new Path(encoding,data.word(0,64),input.address(),input.length(),components,claim);release(b,gate);runtime.authorize(b,request,a,path,denied,unavailable,unknown);
        Start start=runtime.start(b,request,a,path);Label started=b.label("file-started");b.branchZero(start.disposition(),started);constant(b,start.disposition(),NOT_STARTED,unknown);b.jump(unavailable);b.mark(started);nonzero(b,start.evidence(),unknown);
        Resolved actual=runtime.resolve(b,request,a,path,start);nonzero(b,actual.observation(),unknown);equal(b,actual.actionStart(),start.evidence(),unknown);equal(b,actual.rootIdentity(),a.rootIdentity(),unknown);equal(b,actual.rootGeneration(),a.rootGeneration(),unknown);
        Label resolved=b.label("file-resolved");b.branchZero(actual.disposition(),resolved);constant(b,actual.disposition(),KNOWN_ERROR,unknown);finish(b,runtime,request,a,start,actual,b.literal(KNOWN_ERROR),actual.nativeCode(),actual.observation(),out,unknown);b.mark(resolved);
        verifyResolved(b,a,path,actual,unknown);Label exists=b.label("file-existing"),canAct=b.label("file-can-act");
        if(open){Label otherMode=b.label("file-existing-mode");b.branchZero(eq(b,mode,b.literal(OPEN_NEW)),otherMode);b.branchZero(actual.exists(),canAct);reject(b,runtime,request,a,Failure.ALREADY_EXISTS,actual.observation(),true,out,unknown);b.mark(otherMode);}
        b.branchZero(actual.exists(),exists);Label regular=b.label("file-target-regular");b.branchZero(not(b,eq(b,actual.regularFile(),b.literal(1))),regular);reject(b,runtime,request,a,Failure.INVALID_PATH,actual.observation(),true,out,unknown);b.mark(regular);nonzero(b,actual.targetIdentity(),unknown);nonzero(b,actual.targetGeneration(),unknown);nonzero(b,actual.targetGuard(),unknown);b.jump(canAct);
        b.mark(exists);if(open||delete)reject(b,runtime,request,a,Failure.NOT_FOUND,actual.observation(),true,out,unknown);else b.jump(canAct);b.mark(canAct);
        if(open)open(b,runtime,request,a,start,path,actual,directory,gate,mode,out,unknown);
        else if(delete)delete(b,runtime,request,a,start,path,actual,out,unknown);
        else observe(b,runtime,request,a,start,path,actual,directory,gate,out,unknown);
        b.mark(lockedUnknown);release(b,gate);b.jump(unknown);b.mark(lockedDenied);release(b,gate);b.jump(denied);
        b.mark(lockedPath);release(b,gate);reject(b,runtime,request,a,Failure.INVALID_PATH,a.authorization(),false,out,unknown);
        b.mark(lockedLimit);release(b,gate);reject(b,runtime,request,a,Failure.RESOURCE_LIMIT,a.reservation(),false,out,unknown);
        b.mark(lockedIdentity);release(b,gate);reject(b,runtime,request,a,Failure.INVALID_IDENTITY,a.authorization(),false,out,unknown);
        b.mark(badMode);reject(b,runtime,request,a,Failure.INVALID_MODE,a.authorization(),false,out,unknown);
        b.mark(denied);reject(b,runtime,request,a,Failure.PERMISSION,a.authorization(),false,out,unknown);
        b.mark(unavailable);terminal(b,runtime.unavailable(b,request,a),b.literal(NOT_STARTED),out,unknown);
        b.mark(deniedBefore);terminal(b,runtime.deniedBefore(b,request),b.literal(NOT_STARTED),out,preUnknown);
        b.mark(preUnknown);copyUnknown(b,runtime.unknownBefore(b,request),out);b.mark(unknown);copyUnknown(b,runtime.unknown(b,request,a),out);
        b.mark(out.done());return new Result(completion,observation,error,normal,partial);
    }
    private static ImmutableView view(R8WordBuilder b,Environment env,Reg directory,ValueShape value,String field,Label invalid){return R8NativeManagedLowering.immutable(b,fieldShape(env,value,field),env,directory,invalid);}
    private static void checkAdmission(R8WordBuilder b,Request request,IdentityCurrent actor,Admission a,Label unknown){
        List<Reg> expected=List.of(actor.runtimeInstance(),actor.runLedgerIdentity(),actor.ledgerGeneration(),actor.authority(),actor.actorId(),actor.actorGeneration(),actor.actorScope(),actor.occurrenceSequence(),actor.admissionOrdinal(),request.root().single(),request.token().single());
        List<Reg> found=List.of(a.runtime(),a.run(),a.generation(),a.authority(),a.actor(),a.actorGeneration(),a.scope(),a.occurrence(),a.ordinal(),a.rootDescriptor(),a.tokenDescriptor());for(int i=0;i<expected.size();i++)equal(b,found.get(i),expected.get(i),unknown);
        for(Reg r:List.of(a.source(),a.rootHandle(),a.rootGeneration(),a.rootScope(),a.rootLifetime(),a.rootIdentity(),a.tokenDomain(),a.authorization(),a.reservation(),a.namespaceGuard(),a.rootPolicy(),a.rightsEvidence(),a.pathLengthLimit(),a.componentLimit()))nonzero(b,r,unknown);
    }
    private static void checkInputs(R8WordBuilder b,Request request,Admission a,Reg directory,Label denied,Label unknown){
        Environment env=request.environment();IdentityCurrent current=R8NativeActorLowering.currentIdentity(b,env.context(),unknown);checkAdmission(b,request,current,a,unknown);
        String h="DescriptorHeader",c="CapabilityPayload",t="EffectTokenPayload";
        Reg root=valueDescriptor(b,directory,a.rootDescriptor(),"capability_handle",env.index(b,request.root().type()),denied),rp=fixedPayload(b,directory,root,"CAPABILITY_PAYLOAD",unknown);
        equal(b,field(b,root,h,"owner_actor_id"),a.actor(),denied);equal(b,field(b,root,h,"scope_id"),a.scope(),denied);equal(b,field(b,rp,c,"owner_actor"),a.actor(),denied);equal(b,field(b,rp,c,"handle"),a.rootHandle(),denied);equal(b,field(b,rp,c,"generation"),a.rootGeneration(),denied);equal(b,field(b,rp,c,"scope"),a.rootScope(),denied);equal(b,field(b,rp,c,"lifetime"),a.rootLifetime(),denied);
        Reg token=valueDescriptor(b,directory,a.tokenDescriptor(),"effect_token",env.index(b,request.token().type()),denied),tp=fixedPayload(b,directory,token,"EFFECT_TOKEN_PAYLOAD",unknown);
        equal(b,field(b,token,h,"owner_actor_id"),a.actor(),denied);equal(b,field(b,token,h,"scope_id"),a.scope(),denied);equal(b,field(b,tp,t,"domain"),a.tokenDomain(),denied);equal(b,field(b,tp,t,"sequence"),a.tokenSequence(),denied);equal(b,field(b,tp,t,"predecessor"),a.predecessor(),denied);
    }
    private static Reg validatePath(R8WordBuilder b,ImmutableView input,boolean win,Reg componentLimit,Label invalid,Label limit){
        long width=win?2:1;Reg step=b.literal(width),index=b.fresh(),begin=b.fresh(),count=b.fresh();for(Reg r:List.of(index,begin,count))b.literal(r,0);
        if(win)constant(b,and(b,input.length(),b.literal(1)),0,invalid);
        Label loop=b.label("file-path-component"),boundary=b.label("file-path-boundary"),done=b.label("file-path-done");
        b.mark(loop);b.branchZero(ult(b,index,input.length()),boundary);Reg ch=character(b,input.address(),index,win);nonzero(b,ch,invalid);
        Reg separator=eq(b,ch,b.literal('/'));if(win){separator=binary(b,"OR",separator,eq(b,ch,b.literal('\\')));for(char forbidden:new char[]{':','<','>','|','*','?'})constant(b,eq(b,ch,b.literal(forbidden)),0,invalid);}
        Label advance=b.label("file-path-next");b.branchZero(separator,advance);b.jump(boundary);b.mark(advance);b.move(index,add(b,index,step));b.jump(loop);
        b.mark(boundary);Reg length=checkedSubtract(b,index,begin,invalid);nonzero(b,length,invalid);Reg first=character(b,input.address(),begin,win);
        Label noDot=b.label("file-path-no-dot"),two=b.label("file-path-two");b.branchZero(eq(b,first,b.literal('.')),noDot);b.branchZero(eq(b,length,step),two);b.jump(invalid);b.mark(two);b.branchZero(eq(b,length,b.literal(2*width)),noDot);constant(b,eq(b,character(b,input.address(),add(b,begin,step),win),b.literal('.')),0,invalid);b.mark(noDot);
        if(win)windowsComponent(b,input.address(),begin,index,invalid);
        b.move(count,checkedAdd(b,count,b.literal(1),limit));atMost(b,count,componentLimit,limit);b.branchZero(ult(b,index,input.length()),done);b.move(index,add(b,index,step));b.move(begin,index);b.jump(loop);b.mark(done);return count;
    }
    private static Reg character(R8WordBuilder b,Reg address,Reg offset,boolean win){Reg at=add(b,address,offset),low=loadByte(b,at,0);return win?binary(b,"OR",low,binary(b,"SHL",loadByte(b,at,1),b.literal(8))):low;}
    private static Reg upper(R8WordBuilder b,Reg code){Reg result=b.fresh();b.move(result,code);Label dotless=b.label("file-device-nonascii"),done=b.label("file-device-upper");b.branchZero(and(b,not(b,ult(b,code,b.literal('a'))),ult(b,code,b.literal('z'+1))),dotless);b.move(result,sub(b,code,b.literal(32)));b.jump(done);b.mark(dotless);b.branchZero(eq(b,code,b.literal(0x131)),done);b.literal(result,'I');b.mark(done);return result;}
    private static Reg range(R8WordBuilder b,Reg value,long low,long high){return and(b,not(b,ult(b,value,b.literal(low))),not(b,ult(b,b.literal(high),value)));}
    private static Reg whitespace(R8WordBuilder b,Reg code){Reg result=b.literal(0);for(long[] r:new long[][]{{9,13},{0x1c,0x20},{0x1680,0x1680},{0x2000,0x2006},{0x2008,0x200a},{0x2028,0x2029},{0x205f,0x205f},{0x3000,0x3000}})result=binary(b,"OR",result,range(b,code,r[0],r[1]));return result;}
    private static void windowsComponent(R8WordBuilder b,Reg address,Reg begin,Reg end,Label invalid){
        Reg i=b.fresh(),baseEnd=b.fresh();b.move(i,begin);b.move(baseEnd,end);Label scan=b.label("file-device-base"),trim=b.label("file-device-trim"),dot=b.label("file-device-dot"),trimDone=b.label("file-device-trimmed");
        b.mark(scan);b.branchZero(ult(b,i,end),trim);b.branchZero(eq(b,character(b,address,i,true),b.literal('.')),dot);b.move(baseEnd,i);b.jump(trim);b.mark(dot);b.move(i,add(b,i,b.literal(2)));b.jump(scan);
        b.mark(trim);b.branchZero(ult(b,begin,baseEnd),trimDone);Reg last=sub(b,baseEnd,b.literal(2));b.branchZero(whitespace(b,character(b,address,last,true)),trimDone);b.move(baseEnd,last);b.jump(trim);b.mark(trimDone);
        Reg length=sub(b,baseEnd,begin);for(String reserved:List.of("CON","PRN","AUX","NUL","CONIN$","CONOUT$"))rejectDevice(b,address,begin,length,reserved,false,invalid);
        rejectDevice(b,address,begin,length,"COM",true,invalid);rejectDevice(b,address,begin,length,"LPT",true,invalid);
    }
    private static void rejectDevice(R8WordBuilder b,Reg address,Reg begin,Reg length,String prefix,boolean digit,Label invalid){
        Label other=b.label("file-device-other");b.branchZero(eq(b,length,b.literal(2*(prefix.length()+(digit?1:0)))),other);
        for(int n=0;n<prefix.length();n++)b.branchZero(eq(b,upper(b,character(b,address,add(b,begin,b.literal(2L*n)),true)),b.literal(prefix.charAt(n))),other);
        if(digit){Reg last=character(b,address,add(b,begin,b.literal(2L*prefix.length())),true);Reg match=range(b,last,'1','9');for(int marker:new int[]{0xb9,0xb2,0xb3})match=binary(b,"OR",match,eq(b,last,b.literal(marker)));b.branchZero(match,other);}b.jump(invalid);b.mark(other);
    }
    private static void verifyResolved(R8WordBuilder b,Admission a,Path path,Resolved actual,Label unknown){
        equal(b,actual.namespaceGuard(),a.namespaceGuard(),unknown);nonzero(b,actual.parentIdentity(),unknown);nonzero(b,actual.pathEvidence(),unknown);
        equal(b,actual.pathLength(),path.length(),unknown);atMost(b,actual.pathLength(),actual.pathExtent(),unknown);pointer(b,actual.pathAddress(),1,unknown);checkedAdd(b,actual.pathAddress(),actual.pathExtent(),unknown);compareBytes(b,path.address(),actual.pathAddress(),path.length(),unknown);
        atMost(b,actual.exists(),b.literal(1),unknown);atMost(b,actual.regularFile(),b.literal(1),unknown);constant(b,actual.noReparse(),1,unknown);constant(b,actual.noReparent(),1,unknown);
        Label existing=b.label("file-resolution-existing");b.branchZero(not(b,actual.exists()),existing);for(Reg r:List.of(actual.regularFile(),actual.targetIdentity(),actual.targetGeneration(),actual.targetGuard()))constant(b,r,0,unknown);b.mark(existing);
    }
    private static void terminal(R8WordBuilder b,Terminal actual,Reg expected,Output out,Label unknown){
        equal(b,actual.completion(),expected,unknown);nonzero(b,actual.observation(),unknown);Label hasError=b.label("file-terminal-error"),mayError=b.label("file-terminal-optional-error"),ready=b.label("file-terminal-ready");
        b.branchZero(eq(b,expected,b.literal(COMPLETED)),hasError);constant(b,actual.errorCode(),0,unknown);b.jump(ready);
        // EffectOutcome carries the typed ServiceError independently. A zero
        // native code is valid for a registered semantic rejection with no OS
        // call, so the outcome tag and protected terminal proof establish E.
        b.mark(hasError);b.branchZero(eq(b,expected,b.literal(PARTIAL)),mayError);b.jump(ready);b.mark(mayError);b.mark(ready);
        b.move(out.completion(),actual.completion());b.move(out.observation(),actual.observation());b.move(out.error(),actual.errorCode());b.jump(out.done());
    }
    private static void copyUnknown(R8WordBuilder b,Terminal actual,Output out){
        b.literal(out.completion(),UNKNOWN);b.move(out.observation(),actual.observation());b.literal(out.error(),0);b.jump(out.done());
    }
    private static void reject(R8WordBuilder b,Runtime runtime,Request request,Admission a,Failure error,Reg cause,boolean started,Output out,Label unknown){
        nonzero(b,cause,unknown);terminal(b,runtime.rejected(b,request,a,error,cause,started),b.literal(started?KNOWN_ERROR:NOT_STARTED),out,unknown);
    }
    private static void finish(R8WordBuilder b,Runtime runtime,Request request,Admission a,Start start,Resolved actual,Reg disposition,Reg nativeCode,Reg observation,Output out,Label unknown){
        nonzero(b,observation,unknown);atMost(b,disposition,b.literal(PARTIAL),unknown);
        terminal(b,runtime.finish(b,request,a,start,actual,disposition,nativeCode,observation,out.normal(),out.partial()),disposition,out,unknown);
    }
    private static void verifyAction(R8WordBuilder b,Resolved resolved,Reg root,Reg parent,Reg namespace,Reg observation,Label unknown){
        equal(b,root,resolved.rootIdentity(),unknown);equal(b,parent,resolved.parentIdentity(),unknown);equal(b,namespace,resolved.namespaceGuard(),unknown);nonzero(b,observation,unknown);constant(b,eq(b,observation,resolved.observation()),0,unknown);
    }
    private static void state(R8WordBuilder b,Environment env,ValueShape value,String field,Reg observed){ValueShape selected=fieldShape(env,value,field);validType(selected,"ObservedState");b.move(selected.single(),observed);}
    private static final List<String> OPEN_ORDER=List.of("OPEN_EXISTING_R","OPEN_EXISTING_W","OPEN_EXISTING_RW","CREATE_NEW_RW","APPEND_EXISTING","TRUNCATE_EXISTING_W");
    private static void checkOpenPolicy(R8WordBuilder b,Request request,Admission a,Reg mode,Label unknown){
        Environment env=request.environment();Type variant=request.normal().type();if(variant.components().size()!=OPEN_ORDER.size())throw invalid("Exact six OpenedFile alternatives required");
        // The preselected and approved capability type is checked before opening any native file.
        for(int i=0;i<OPEN_ORDER.size();i++){
            var alternative=variant.components().get(i);if(!OPEN_ORDER.get(i).equals(alternative.id())||alternative.tag()==null||alternative.tag().intValueExact()!=i)throw invalid("OpenedFile alternative differs from adopted open mode");
            Label next=b.label("file-open-policy-next");b.branchZero(eq(b,mode,b.literal(i)),next);equal(b,a.fileTypeIndex(),env.index(b,env.graph().type(alternative.typeId())),unknown);b.mark(next);
        }
    }
    private static void openIdentity(R8WordBuilder b,Reg mode,Resolved resolved,Opened actual,Label unknown){
        nonzero(b,actual.fileIdentity(),unknown);nonzero(b,actual.fileGeneration(),unknown);Label newFile=b.label("file-open-new-identity");b.branchZero(not(b,eq(b,mode,b.literal(OPEN_NEW))),newFile);equal(b,actual.fileIdentity(),resolved.targetIdentity(),unknown);equal(b,actual.fileGeneration(),resolved.targetGeneration(),unknown);b.mark(newFile);
    }
    private static void open(R8WordBuilder b,Runtime runtime,Request request,Admission a,Start start,Path path,Resolved resolved,Reg directory,Reg gate,Reg mode,Output out,Label unknown){
        Environment env=request.environment();
        Opened actual=runtime.openOnce(b,request,a,path,resolved);verifyAction(b,resolved,actual.rootIdentity(),actual.parentIdentity(),actual.namespaceGuard(),actual.observation(),unknown);equal(b,mode,actual.mode(),unknown);
        for(Reg status:List.of(actual.created(),actual.truncated(),actual.handleIssued()))atMost(b,status,b.literal(2),unknown);
        Label allowCreate=b.label("file-creation-mode"),allowTruncate=b.label("file-truncate-mode"),success=b.label("file-open-success"),partial=b.label("file-open-partial"),createdIdentity=b.label("file-created-identity");
        b.branchZero(not(b,eq(b,mode,b.literal(OPEN_NEW))),allowCreate);constant(b,actual.created(),0,unknown);b.mark(allowCreate);
        b.branchZero(not(b,eq(b,mode,b.literal(OPEN_TRUNCATE))),allowTruncate);constant(b,actual.truncated(),0,unknown);b.mark(allowTruncate);
        b.branchZero(actual.disposition(),success);b.branchZero(eq(b,actual.disposition(),b.literal(PARTIAL)),partial);
        // A known failure has no changed state or public capability. Partial must carry independently observed progress.
        constant(b,actual.descriptor(),0,unknown);require(b,binary(b,"OR",eq(b,actual.created(),b.literal(1)),binary(b,"OR",eq(b,actual.truncated(),b.literal(1)),eq(b,actual.handleIssued(),b.literal(1)))),unknown);
        openIdentity(b,mode,resolved,actual,unknown);state(b,env,request.partial(),"created",actual.created());state(b,env,request.partial(),"truncated",actual.truncated());state(b,env,request.partial(),"handle_issued",actual.handleIssued());
        finish(b,runtime,request,a,start,resolved,b.literal(PARTIAL),actual.nativeCode(),actual.observation(),out,unknown);
        b.mark(partial);constant(b,actual.disposition(),KNOWN_ERROR,unknown);for(Reg status:List.of(actual.created(),actual.truncated(),actual.handleIssued(),actual.descriptor()))constant(b,status,0,unknown);
        finish(b,runtime,request,a,start,resolved,b.literal(KNOWN_ERROR),actual.nativeCode(),actual.observation(),out,unknown);
        b.mark(success);constant(b,actual.created(),0,createdIdentity);constant(b,eq(b,mode,b.literal(OPEN_NEW)),0,unknown);Label checked=b.label("file-open-created-checked");b.jump(checked);
        b.mark(createdIdentity);constant(b,actual.created(),1,unknown);constant(b,eq(b,mode,b.literal(OPEN_NEW)),1,unknown);b.mark(checked);
        equal(b,actual.truncated(),eq(b,mode,b.literal(OPEN_TRUNCATE)),unknown);constant(b,actual.handleIssued(),1,unknown);
        openIdentity(b,mode,resolved,actual,unknown);for(Reg r:List.of(actual.descriptor(),actual.handle(),actual.handleGeneration(),actual.handleScope(),actual.handleLifetime(),actual.registrationEvidence()))nonzero(b,r,unknown);
        equal(b,actual.handleTypeIndex(),a.fileTypeIndex(),unknown);equal(b,actual.rightsEvidence(),a.rightsEvidence(),unknown);Label lockedUnknown=b.label("file-handle-registration-unknown"),verified=b.label("file-handle-registration-verified");
        acquire(b,gate);String h="DescriptorHeader",c="CapabilityPayload";Reg descriptor=valueDescriptor(b,directory,actual.descriptor(),"capability_handle",a.fileTypeIndex(),lockedUnknown),payload=fixedPayload(b,directory,descriptor,"CAPABILITY_PAYLOAD",lockedUnknown);
        equal(b,field(b,descriptor,h,"owner_actor_id"),a.actor(),lockedUnknown);equal(b,field(b,descriptor,h,"scope_id"),a.scope(),lockedUnknown);equal(b,field(b,payload,c,"owner_actor"),a.actor(),lockedUnknown);equal(b,field(b,payload,c,"handle"),actual.handle(),lockedUnknown);equal(b,field(b,payload,c,"generation"),actual.handleGeneration(),lockedUnknown);equal(b,field(b,payload,c,"scope"),actual.handleScope(),lockedUnknown);equal(b,field(b,payload,c,"lifetime"),actual.handleLifetime(),lockedUnknown);release(b,gate);b.jump(verified);
        b.mark(lockedUnknown);release(b,gate);b.jump(unknown);b.mark(verified);
        for(Piece piece:request.normal().pieces()){
            if(piece.path().size()==1&&"VARIANT_TAG".equals(piece.path().get(0).kind())){b.move(piece.register(),mode);continue;}
            if(piece.path().size()!=1||!"VARIANT_PAYLOAD".equals(piece.path().get(0).kind())||piece.bitWidth()!=64)throw invalid("Exact OpenedFile capability piece required");
            int i=OPEN_ORDER.indexOf(piece.path().get(0).id());if(i<0)throw invalid("Unknown OpenedFile alternative piece");Label inactive=b.label("file-open-inactive-payload");b.branchZero(eq(b,mode,b.literal(i)),inactive);b.move(piece.register(),actual.descriptor());b.mark(inactive);
        }
        finish(b,runtime,request,a,start,resolved,b.literal(COMPLETED),actual.nativeCode(),actual.observation(),out,unknown);
    }
    private static void identity(R8WordBuilder b,Admission a,Resolved resolved,HeldIdentity identity,Label unknown){
        for(Reg r:List.of(identity.lease(),identity.leaseGeneration(),identity.row(),identity.expiryEvidence(),identity.resourceCharge(),identity.evidence()))nonzero(b,r,unknown);
        constant(b,identity.active(),1,unknown);equal(b,identity.run(),a.run(),unknown);equal(b,identity.runGeneration(),a.generation(),unknown);equal(b,identity.authority(),a.authority(),unknown);equal(b,identity.holderActor(),a.actor(),unknown);equal(b,identity.holderGeneration(),a.actorGeneration(),unknown);equal(b,identity.holderScope(),a.scope(),unknown);equal(b,identity.rootIdentity(),resolved.rootIdentity(),unknown);equal(b,identity.parentIdentity(),resolved.parentIdentity(),unknown);equal(b,identity.targetIdentity(),resolved.targetIdentity(),unknown);equal(b,identity.targetGeneration(),resolved.targetGeneration(),unknown);equal(b,identity.namespaceGuard(),resolved.namespaceGuard(),unknown);
        nonzero(b,identity.observationLength(),unknown);nonzero(b,identity.rootLength(),unknown);constant(b,identity.digestLength(),32,unknown);atMost(b,identity.observationLength(),identity.observationExtent(),unknown);atMost(b,identity.rootLength(),identity.rootExtent(),unknown);atMost(b,identity.digestLength(),identity.digestExtent(),unknown);
    }
    private static void compareClaim(R8WordBuilder b,ImmutableView input,Reg observed,Reg length,Label invalid){equal(b,input.length(),length,invalid);pointer(b,observed,1,invalid);checkedAdd(b,observed,length,invalid);compareBytes(b,input.address(),observed,length,invalid);}
    private static void delete(R8WordBuilder b,Runtime runtime,Request request,Admission a,Start start,Path path,Resolved resolved,Output out,Label unknown){
        Label noIdentity=b.label("file-delete-identity-denied"),removed=b.label("file-delete-completed"),known=b.label("file-delete-known-error");
        HeldIdentity lease=runtime.hold(b,request,a,path,resolved,noIdentity,unknown);identity(b,a,resolved,lease,unknown);
        Claim claim=path.claim();compareClaim(b,claim.observation(),lease.observationAddress(),lease.observationLength(),noIdentity);compareClaim(b,claim.root(),lease.rootAddress(),lease.rootLength(),noIdentity);compareClaim(b,claim.digest(),lease.digestAddress(),lease.digestLength(),noIdentity);
        Deleted actual=runtime.deleteOnce(b,request,a,path,resolved,lease);verifyAction(b,resolved,actual.rootIdentity(),actual.parentIdentity(),actual.namespaceGuard(),actual.observation(),unknown);
        equal(b,actual.fileIdentity(),resolved.targetIdentity(),unknown);equal(b,actual.fileGeneration(),resolved.targetGeneration(),unknown);equal(b,actual.lease(),lease.lease(),unknown);equal(b,actual.leaseGeneration(),lease.leaseGeneration(),unknown);
        b.branchZero(actual.disposition(),removed);b.branchZero(eq(b,actual.disposition(),b.literal(PARTIAL)),known);
        constant(b,actual.removed(),1,unknown);nonzero(b,actual.retirementEvidence(),unknown);state(b,request.environment(),request.partial(),"removed",actual.removed());finish(b,runtime,request,a,start,resolved,b.literal(PARTIAL),actual.nativeCode(),actual.observation(),out,unknown);
        b.mark(known);constant(b,actual.disposition(),KNOWN_ERROR,unknown);constant(b,actual.removed(),0,unknown);finish(b,runtime,request,a,start,resolved,b.literal(KNOWN_ERROR),actual.nativeCode(),actual.observation(),out,unknown);
        b.mark(removed);constant(b,actual.removed(),1,unknown);nonzero(b,actual.retirementEvidence(),unknown);state(b,request.environment(),request.normal(),"removed",actual.removed());finish(b,runtime,request,a,start,resolved,b.literal(COMPLETED),actual.nativeCode(),actual.observation(),out,unknown);
        b.mark(noIdentity);reject(b,runtime,request,a,Failure.IDENTITY_CHANGED,resolved.observation(),true,out,unknown);
    }
    private static void observe(R8WordBuilder b,Runtime runtime,Request request,Admission a,Start start,Path path,Resolved resolved,Reg directory,Reg gate,Output out,Label unknown){
        Observed actual=runtime.observeOnce(b,request,a,path,resolved);nonzero(b,actual.observation(),unknown);constant(b,eq(b,actual.observation(),resolved.observation()),0,unknown);Label completed=b.label("file-identity-completed");b.branchZero(actual.disposition(),completed);constant(b,actual.disposition(),KNOWN_ERROR,unknown);
        finish(b,runtime,request,a,start,resolved,b.literal(KNOWN_ERROR),actual.nativeCode(),actual.observation(),out,unknown);b.mark(completed);HeldIdentity held=actual.actual();identity(b,a,resolved,held,unknown);
        Environment env=request.environment();Label lockedUnknown=b.label("file-identity-backing-unknown"),verified=b.label("file-identity-backing-verified");acquire(b,gate);
        retainClaim(b,env,directory,request.normal(),"observation_id",actual.observationId(),held.observationAddress(),held.observationLength(),lockedUnknown);
        retainClaim(b,env,directory,request.normal(),"authorized_root_id",actual.rootId(),held.rootAddress(),held.rootLength(),lockedUnknown);
        retainClaim(b,env,directory,request.normal(),"expected_identity_sha256",actual.digest(),held.digestAddress(),held.digestLength(),lockedUnknown);
        release(b,gate);b.jump(verified);b.mark(lockedUnknown);release(b,gate);b.jump(unknown);b.mark(verified);finish(b,runtime,request,a,start,resolved,b.literal(COMPLETED),actual.nativeCode(),actual.observation(),out,unknown);
    }
    private static void retainClaim(R8WordBuilder b,Environment env,Reg directory,ValueShape normal,String name,Bytes actual,Reg observed,Reg length,Label unknown){
        nonzero(b,actual.descriptor(),unknown);nonzero(b,actual.evidence(),unknown);equal(b,actual.length(),length,unknown);atMost(b,length,actual.extent(),unknown);
        ValueShape field=fieldShape(env,normal,name);ValueShape incoming=new ValueShape(field.type(),List.of(new Piece(actual.descriptor(),0,64),new Piece(actual.length(),64,64)));
        ImmutableView retained=R8NativeManagedLowering.immutable(b,incoming,env,directory,unknown);equal(b,retained.address(),actual.address(),unknown);compareClaim(b,retained,observed,length,unknown);
        if(field.type().kind()==R8TypedCore.TypeKind.STRING)R8NativeManagedLowering.validateUtf8(b,retained,unknown);
        Reg header=valueDescriptor(b,directory,actual.descriptor(),field.type().kind().wire(),env.index(b,field.type()),unknown);equal(b,field(b,header,"DescriptorHeader","owner_actor_id"),env.actor(),unknown);equal(b,field(b,header,"DescriptorHeader","scope_id"),env.scope(),unknown);
        b.move(field.word(0,64),actual.descriptor());b.move(field.word(8,64),actual.length());
    }
    private static void compareBytes(R8WordBuilder b,Reg left,Reg right,Reg length,Label invalid){
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("file-byte-identity"),done=b.label("file-byte-identity-complete");
        b.mark(loop);b.branchZero(ult(b,i,length),done);equal(b,loadByte(b,add(b,left,i),0),loadByte(b,add(b,right,i),0),invalid);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
}
