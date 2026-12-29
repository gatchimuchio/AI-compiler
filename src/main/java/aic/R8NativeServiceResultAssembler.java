package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeServiceConstruction.Context;
import aic.R8NativeServiceLowering.SelectedRecipe;
import aic.R8NativeSyncLowering.Outcome;
import aic.R8NativeValueLowering.Slot;

import java.util.*;
import static aic.R8NativeGuardLowering.*;

/** Product-owned DP07 EffectOutcome assembly from exact terminal native observations. No extra semantic step or effect. */
final class R8NativeServiceResultAssembler {
    enum Completion { EFFECT_VALUE_TAG, KERNEL_COMPLETION, STATUS_AND_EFFECT_TAG, SYNC_KERNEL, ACTOR_KERNEL }
    enum DetailField { CLOSE_FLUSH_PRESENT, READ_EOF, READ_TEMPORARY, INNER_ERROR_PRESENT, REGION_REGISTERED, REGION_RELEASED,REGION_ACCESS_PROGRESS,REGION_BYTES_PRESENT,REGION_BYTES,
        SYNC_MUTEX_OWNER,SYNC_WAKE_PRESENT,SYNC_WAKE_REASON,SYNC_NOTIFY_OCCURRED,SYNC_AWAKENED_COUNT_PRESENT,SYNC_AWAKENED_COUNT,
        ACTOR_CREATED,ACTOR_ID_PRESENT,ACTOR_IDENTITY,ACTOR_CREATED_HANDLE,ACTOR_TERMINAL_PACKET,ACTOR_CANCEL_STATE }
    private enum Layout { DIRECT, STREAM_SEEK, STREAM_FLUSH, STREAM_CLOSE, COUNTED_READ, COUNTED_WRITE, ENTROPY, SCALAR_REGION, VECTOR_REGION, IDENTITY, SYNC, ACTOR }
    record LaneFacts(Reg index,Reg observationReceipt,Reg active,Reg state,Reg countPresent,Reg actualBytes,Reg valuePresent,List<Reg> observedWords){
        LaneFacts{for(Reg field:List.of(index,observationReceipt,active,state,countPresent,actualBytes,valuePresent))Objects.requireNonNull(field);observedWords=List.copyOf(observedWords);}
    }
    record Detail(Map<DetailField,Reg> fields,List<Reg> innerErrorWords,List<LaneFacts> lanes){Detail{fields=Map.copyOf(fields);innerErrorWords=List.copyOf(innerErrorWords);lanes=List.copyOf(lanes);}}
    record VectorInputs(Slot mask,Slot merge){}
    private record VectorGeometry(String vectorType,String laneType,int lanes,int width,int words,boolean writing,boolean masked,boolean merge){}
    /** The actual protected provider supplies a read-only settlement witness, not an already assembled EffectOutcome. */
    record Source(ContentRef registration,Authority authority){Source{Objects.requireNonNull(registration);Objects.requireNonNull(authority);}}
    record Facts(Reg observation,Reg terminalReceipt,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg actor,Reg actorGeneration,Reg actorScope,
                 Reg worker,Reg workerGeneration,Reg sourceSite,Reg semanticSequence,Reg admissionOrdinal,Reg semanticOutcomeReservation,Reg semanticOutcomeSequence,
                 Reg effectEventId,Reg eventSequence,Reg started,Reg observedState,Reg progress,Reg countPresent,Reg actualCount,
                 Reg originalToken,Reg originalSequence,Reg originalPredecessor,Reg originalState,Reg domain,
                 Reg continuation,Reg continuationToken,Reg errorPresent,Reg nativeErrorCode,List<Reg> errorWords,Detail detail){
        Facts{for(Reg r:List.of(observation,terminalReceipt,runLedger,ledgerGeneration,authority,actor,actorGeneration,actorScope,worker,workerGeneration,sourceSite,semanticSequence,admissionOrdinal,semanticOutcomeReservation,semanticOutcomeSequence,effectEventId,eventSequence,started,observedState,progress,countPresent,actualCount,originalToken,originalSequence,originalPredecessor,originalState,domain,continuation,continuationToken,errorPresent,nativeErrorCode))Objects.requireNonNull(r);errorWords=List.copyOf(errorWords);Objects.requireNonNull(detail);}
    }
    interface Authority {
        void verifyRegistration(Context context,SelectedRecipe recipe,Source selected);
        R8NativeServiceTerminalReceipt.Snapshot reserve(R8WordBuilder b,NativeContext context,R8NativeFrameAdmission.Root root,R8NativeActorLowering.IdentityCurrent current,R8NativeServiceTerminalReceipt.Snapshot source,Label unavailable);
        /** Read the actual already-settled provider observation, including its independently recorded semantic reservation association.
         * The expected source snapshot is a lookup constraint, never the provider's terminal effect evidence. */
        Facts read(R8WordBuilder b,NativeContext context,R8NativeFrameAdmission.Root root,Plan selected,R8NativeActorLowering.IdentityCurrent current,
                   R8NativeServiceTerminalReceipt.Snapshot source,Reg transitionObservation,Reg originalToken,Reg actualOutcomeTag,Reg nativeErrorCode,Label unresolved);
        void preparePublication(R8WordBuilder b,NativeContext context,R8NativeFrameAdmission.Root root,Plan selected,Reg tag,Slot assembled,Label unresolved);
        void published(R8WordBuilder b,NativeContext context,R8NativeValueFrame.FrameAccess frame,List<Slot> actual,Label unresolved);
    }
    private enum ValueKind { OUTCOME_TAG, CONTINUATION_TAG, TOKEN, NORMAL, PARTIAL, ERROR, ERROR_OPTION, EVENT_SEQUENCE, OBSERVED_STATE, PROGRESS, COUNT_OPTION, COUNT,
        TRANSITION, DELIVERED_COUNT, CLOSE_FLUSH_OPTION,CLOSE_FLUSH_STATE,CLOSE_DELIVERED_OPTION,CLOSE_DELIVERED_COUNT,READ_EOF,READ_TEMPORARY,INNER_ERROR_OPTION,INNER_ERROR,REGION_REGISTERED,REGION_RELEASED,REGION_ACCESS_PROGRESS,REGION_COUNT_OPTION,REGION_COUNT,
        VECTOR_ACTIVE,VECTOR_STATE,VECTOR_COUNT_OPTION,VECTOR_COUNT,VECTOR_VALUE_OPTION,VECTOR_VALUE,
        SYNC_NORMAL_TAG,SYNC_MUTEX_OWNER,SYNC_WAKE_PRESENT,SYNC_WAKE_REASON,SYNC_NOTIFY_OCCURRED,SYNC_AWAKENED_COUNT_PRESENT,SYNC_AWAKENED_COUNT,
        ACTOR_NORMAL_TAG,ACTOR_TERMINAL_WORD,ACTOR_CREATED,ACTOR_ID_PRESENT,ACTOR_IDENTITY,ACTOR_CANCEL_STATE }
    private record PieceKey(String type,int width,String representation,List<R8LegalIR.PathStep> path,long offset){PieceKey{path=List.copyOf(path);}}
    private record Assignment(int destination,int branch,ValueKind kind,int index){}
    record Plan(Context context,SelectedRecipe recipe,Source source,Completion completion,Layout payloadLayout,VectorGeometry vector,boolean partialAdmitted,boolean partialTransport,boolean trailingDescriptor,
                List<String> transitionIds,List<String> resultIds,int normalCount,int partialCount,List<PieceKey> errorPieces,
                List<Assignment> assignments,ContentRef reference){
        Plan{transitionIds=List.copyOf(transitionIds);resultIds=List.copyOf(resultIds);errorPieces=List.copyOf(errorPieces);assignments=List.copyOf(assignments);}
    }
    private static final int ALL=-1,COMPLETED=0,KNOWN_ERROR=1,PARTIAL=2,NOT_STARTED=3,UNKNOWN=4;
    /** These three codes are a private product-side observation adapter contract, never an OS return-code inference. */
    private static final long ORIGINAL=1,SUCCESSOR=2,CLOSED=3;
    private R8NativeServiceResultAssembler(){}

    static Plan construct(Context c,SelectedRecipe selected,Source actual,List<String> transitionIds,List<String> resultIds,String artifact){
        c.checkpoint().check();c.store().checkpointGuarded();present(c,actual.registration());actual.authority().verifyRegistration(c,selected,actual);
        String service=selected.serviceId();Completion mode;Layout payload=Layout.DIRECT;
        if(R8NativeFileBroker.supports(service)||R8NativeProcessBroker.supportsService(service)||R8NativeNetworkBroker.supportsService(service)||R8NativeProcessInfoLowering.supportsService(service)||R8NativeForeignService.supportsService(service))mode=Completion.EFFECT_VALUE_TAG;
        else if(R8NativeTlsLowering.supportsService(service)||R8NativeTimeEnvironmentLowering.supportsService(service)||R8NativeMemoryService.supportsService(service)||R8NativeExternalRegionLowering.supportsService(service))mode=Completion.KERNEL_COMPLETION;
        else if(R8NativeStreamControl.supports(service)){mode=Completion.EFFECT_VALUE_TAG;payload=switch(service){case "io.stream.seek"->Layout.STREAM_SEEK;case "io.stream.flush"->Layout.STREAM_FLUSH;case "io.handle.close"->Layout.STREAM_CLOSE;default->throw unavailable("Unknown owning stream result layout");};}
        else if(R8NativeCountedService.supports(service)){mode=Completion.STATUS_AND_EFFECT_TAG;payload=R8NativeCountedService.random(service)?Layout.ENTROPY:R8NativeCountedService.read(service)?Layout.COUNTED_READ:Layout.COUNTED_WRITE;}
        else if(R8NativeBoundaryScalar.supports(service)){mode=Completion.STATUS_AND_EFFECT_TAG;payload=Layout.SCALAR_REGION;}
        else if(R8NativeExternalVector.supports(service)){mode=Completion.STATUS_AND_EFFECT_TAG;payload=Layout.VECTOR_REGION;}
        else if(R8NativeIdentityLowering.supportsService(service)){mode=Completion.KERNEL_COMPLETION;payload=Layout.IDENTITY;}
        else if(R8NativeSyncLowering.supportsService(service)){mode=Completion.SYNC_KERNEL;payload=Layout.SYNC;}
        else if(R8NativeActorServices.supportsService(service)){mode=Completion.ACTOR_KERNEL;payload=Layout.ACTOR;}
        else throw unavailable("Exact product-owned typed result conversion unavailable for selected service "+service);
        VectorGeometry vector=payload==Layout.VECTOR_REGION?vectorGeometry(c,service):null;
        Map<String,Object> registration=c.store().readJson(actual.registration());
        require("AIC.NativeServiceTerminalObserverRegistration/1".equals(registration.get("schema"))&&"REGISTERED".equals(registration.get("state"))&&service.equals(registration.get("service_id"))&&selected.target().id.equals(registration.get("target"))&&selected.recipeRef().wire().equals(registration.get("selected_route_ref"))&&c.binding().ref().wire().equals(registration.get("service_binding_ref"))&&c.helper().ref().wire().equals(registration.get("source_helper_ref"))&&c.guard().wire().equals(registration.get("guard_binding_ref"))&&c.runtimeProfile().wire().equals(registration.get("runtime_profile_ref"))&&mode.name().equals(registration.get("completion_encoding"))&&payload.name().equals(registration.get("payload_layout")),"Actual terminal observer registration differs from selected product native outcome material");
        var result=c.helper().result().slots().get(0);List<R8NativeHelperPlans.PieceShape> pieces=result.pieces();require(resultIds.size()==pieces.size()+1&&"typed-result-status".equals(resultIds.get(0)),"Actual product result register population differs");
        List<String> normalPath=List.of("outcome","COMPLETED"),partialPath=List.of("outcome","PARTIAL","observed"),knownErrorPath=List.of("outcome","KNOWN_ERROR","error");
        int normal=count(pieces,normalPath),partial=count(pieces,partialPath);boolean admitsPartial=!c.binding().p().equals("NONE");
        List<PieceKey> errorKeys=keys(c,result,knownErrorPath);require(!errorKeys.isEmpty(),"Actual typed error payload layout unavailable");
        Map<PieceKey,Integer> actorTerminal=new HashMap<>();
        if(payload==Layout.ACTOR&&actorJoin(service)){List<PieceKey> terminalKeys=keys(c,result,partialPath);for(int i=0;i<terminalKeys.size();i++)require(actorTerminal.put(terminalKeys.get(i),i)==null,"Duplicate actual actor terminal word geometry");}
        require(keys(c,result,List.of("outcome","NOT_STARTED")).equals(errorKeys),"Actual NOT_STARTED error payload differs from known typed E layout");
        if(admitsPartial)require(keys(c,result,List.of("outcome","PARTIAL","error","SOME")).equals(errorKeys),"Actual partial error payload differs from known typed E layout");
        boolean trailing=(R8NativeMemoryService.supportsService(service)||R8NativeExternalRegionLowering.supportsService(service))&&normal==0,partialTransport=mode!=Completion.KERNEL_COMPLETION&&(mode!=Completion.ACTOR_KERNEL||actorJoin(service))&&admitsPartial;
        if(vector!=null){require(admitsPartial&&normal==(vector.writing()?0:Math.multiplyExact(vector.lanes(),vector.words()))&&partial==Math.multiplyExact(vector.lanes(),vector.writing()?4:Math.addExact(5,vector.words())),"Actual external vector result lane population differs");require(vectorWire(vector).equals(registration.get("vector_geometry")),"Actual terminal observer external vector geometry differs");present(c,ContentRef.read(registration.get("lane_observation_plan_ref")));}
        if(payload==Layout.IDENTITY)require(normal==(service.equals("thread.current")?5:6),"Actual retained identity result field population differs");
        if(payload==Layout.SYNC){int expected=service.endsWith(".create")||Set.of("mutex.lock","semaphore.acquire","once.run").contains(service)?1:service.equals("condition.wait")?2:0;require(normal==expected&&admitsPartial,"Actual synchronized service typed result geometry differs");}
        if(payload==Layout.ACTOR){int expected=actorJoin(service)?Math.addExact(1,partial):service.equals("thread.detach")?0:1;require(admitsPartial&&normal==expected,"Actual actor typed result geometry differs");}
        int expectedTransition=switch(payload){case DIRECT->Math.addExact(3,Math.addExact(normal,Math.addExact(partialTransport?partial:0,trailing?1:0)));case STREAM_SEEK,STREAM_FLUSH,STREAM_CLOSE->9;case COUNTED_READ,COUNTED_WRITE,ENTROPY->7;case SCALAR_REGION,VECTOR_REGION->Math.addExact(4,normal);case IDENTITY->Math.addExact(3,normal);case SYNC->service.endsWith(".create")?4:3;case ACTOR->Math.addExact(6,actorJoin(service)?partial:0);};
        require(transitionIds.size()==expectedTransition,"Actual transition does not carry all exact selected normal/partial payload pieces");
        List<Assignment> assignments=new ArrayList<>();int nextNormal=0,nextPartial=0;int outcomeTags=0,continuationTags=0,tokens=0;
        for(int i=0;i<pieces.size();i++){
            var piece=pieces.get(i).piece();List<R8LegalIR.PathStep> path=piece.path();require(path.size()>=2,"Actual EffectOutcome result piece lacks exact typed path");String field=path.get(0).id();Assignment assignment;
            if(field.equals("continuation")){
                if(path.size()==2&&path.get(1).kind().equals("VARIANT_TAG")){require(piece.bitWidth()==8,"Continuation tag width differs");assignment=new Assignment(i,ALL,ValueKind.CONTINUATION_TAG,0);continuationTags++;}
                else{require(path.size()==2&&path.get(1).id().equals("AVAILABLE")&&piece.type().equals(c.binding().tokenType())&&piece.bitWidth()==64,"Actual typed continuation token piece differs");assignment=new Assignment(i,ALL,ValueKind.TOKEN,0);tokens++;}
            }else{
                require(field.equals("outcome"),"Actual result piece outside EffectOutcome contract");String member=path.get(1).id();
                if(path.size()==2&&path.get(1).kind().equals("VARIANT_TAG")){require(piece.bitWidth()==8,"EffectValue tag width differs");assignment=new Assignment(i,ALL,ValueKind.OUTCOME_TAG,0);outcomeTags++;}
                else assignment=switch(member){
                    case "COMPLETED"->payload(c,result,payload,vector,actorTerminal,piece,i,COMPLETED,normalPath,errorKeys,nextNormal++);
                    case "NOT_STARTED"->error(c,result,piece,List.of("outcome","NOT_STARTED"),errorKeys,i,NOT_STARTED);
                    case "UNKNOWN"->observation(piece,i,UNKNOWN,2);
                    case "KNOWN_ERROR"->{require(path.size()>2&&Set.of("error","observation").contains(path.get(2).id()),"Actual known-effect error missing field path");yield path.get(2).id().equals("error")?error(c,result,piece,knownErrorPath,errorKeys,i,KNOWN_ERROR):observation(piece,i,KNOWN_ERROR,3);}
                    case "PARTIAL"->{require(admitsPartial&&path.size()>2,"Actual partial result outside selected EffectOutcome layout");String part=path.get(2).id();if(part.equals("observed"))yield payload(c,result,payload,vector,actorTerminal,piece,i,PARTIAL,partialPath,errorKeys,nextPartial++);if(part.equals("observation"))yield observation(piece,i,PARTIAL,3);require(part.equals("error")&&path.size()>3,"Actual partial error option field differs");if(path.get(3).kind().equals("VARIANT_TAG")){require(path.size()==4&&piece.bitWidth()==8,"Actual partial error option tag differs");yield new Assignment(i,PARTIAL,ValueKind.ERROR_OPTION,0);}yield error(c,result,piece,List.of("outcome","PARTIAL","error","SOME"),errorKeys,i,PARTIAL);}
                    default->throw unavailable("Actual EffectOutcome alternative outside adopted contract: "+member);
                };
            }
            assignments.add(assignment);
        }
        require(nextNormal==normal&&nextPartial==partial&&outcomeTags==1&&continuationTags==1&&tokens==1,"Actual EffectOutcome source/result piece mapping incomplete");
        Map<String,Object> proof=Json.obj("kind","NATIVE_PRODUCT_SERVICE_RESULT_ASSEMBLY","state","COMPILE_PLAN","service_binding_ref",c.binding().ref().wire(),"selected_route_ref",selected.recipeRef().wire(),"typed_ir_ref",c.accepted().typedRef().wire(),"source_helper_ref",c.helper().ref().wire(),"actual_result_layout_ref",c.helper().result().ref().wire(),"actual_terminal_observer_registration_ref",actual.registration().wire(),
                "completion_encoding",mode.name(),"payload_layout",payload.name(),"vector_geometry",vector==null?"NOT_CREATED":vectorWire(vector),"continuation_codes",Json.obj("ORIGINAL","1","SUCCESSOR","2","CLOSED","3"),"argument_value_ids",transitionIds,"result_value_ids",resultIds,"normal_piece_count",Integer.toString(normal),"partial_piece_count",Integer.toString(partial),"partial_transport",partialTransport?"EXACT_TYPED_OBSERVED_PAYLOAD":admitsPartial?"KERNEL_HAS_NO_PARTIAL_COMPLETION_CODE":"NOT_APPLICABLE","assignments",assignments.stream().map(a->Json.obj("result_piece",Integer.toString(a.destination()),"branch",Integer.toString(a.branch()),"value_kind",a.kind().name(),"word_index",Integer.toString(a.index()))).toList(),"runtime_observation","NOT_RUN");
        ContentRef ref=c.store().putBytes(artifact,"application/json",Json.canonicalBytes(proof,c.grant().profile().cap("per_file_bytes"),Math.toIntExact(c.grant().profile().cap("parse_depth")),c.checkpoint()::check));
        return new Plan(c,selected,actual,mode,payload,vector,admitsPartial,partialTransport,trailing,transitionIds,resultIds,normal,partial,errorKeys,assignments,ref);
    }
    private static Assignment error(Context c,R8NativeHelperPlans.SlotShape slot,R8LegalIR.Piece piece,List<String> prefix,List<PieceKey> keys,int index,int branch){PieceKey key=key(c,slot,piece,prefix);int selected=keys.indexOf(key);require(selected>=0,"Actual service error payload piece not in canonical typed error layout");return new Assignment(index,branch,ValueKind.ERROR,selected);}
    private static Assignment payload(Context c,R8NativeHelperPlans.SlotShape slot,Layout layout,VectorGeometry vector,Map<PieceKey,Integer> actorTerminal,R8LegalIR.Piece piece,int index,int branch,List<String> prefix,List<PieceKey> errors,int ordinal){
        require(begins(piece,prefix),"Actual native service payload outside selected alternative");
        if(layout==Layout.DIRECT)return new Assignment(index,branch,branch==COMPLETED?ValueKind.NORMAL:ValueKind.PARTIAL,ordinal);
        List<R8LegalIR.PathStep> path=piece.path().subList(prefix.size(),piece.path().size());
        if(layout==Layout.VECTOR_REGION)return vectorPayload(c,slot,vector,piece,index,branch,prefix,path,ordinal);
        if(layout==Layout.IDENTITY)return identityPayload(c,piece,index,branch,prefix,path,ordinal);
        if(layout==Layout.SYNC)return syncPayload(c,piece,index,branch,prefix,path);
        if(layout==Layout.ACTOR)return actorPayload(c,slot,actorTerminal,piece,index,branch,prefix,path);
        if(layout==Layout.STREAM_SEEK){if(branch==PARTIAL)return observation(piece,index,branch,prefix.size());require(path.isEmpty()&&piece.bitWidth()==64&&piece.type().id().equals("u64"),"Actual seek position payload differs");return new Assignment(index,branch,ValueKind.TRANSITION,4);}
        if(layout==Layout.ENTROPY){PieceKey k=key(c,slot,piece,prefix);require(path.isEmpty()&&piece.type().kind()==R8TypedCore.TypeKind.BYTES&&piece.bitWidth()==64&&Set.of(0L,8L).contains(k.offset()),"Actual entropy byte descriptor/length payload differs");return new Assignment(index,branch,ValueKind.TRANSITION,k.offset()==0?4:5);}
        if(layout==Layout.SCALAR_REGION&&branch==COMPLETED)return new Assignment(index,branch,ValueKind.TRANSITION,Math.addExact(4,ordinal));
        require(!path.isEmpty(),"Actual complex service payload missing typed member path");String field=path.get(0).id();
        if(layout==Layout.SCALAR_REGION){
            return switch(field){case "region_registered"->{tag(path,1,piece);yield new Assignment(index,branch,ValueKind.REGION_REGISTERED,0);}case "region_released"->{tag(path,1,piece);yield new Assignment(index,branch,ValueKind.REGION_RELEASED,0);}case "access_progress"->{tag(path,1,piece);yield new Assignment(index,branch,ValueKind.REGION_ACCESS_PROGRESS,0);}case "actual_bytes"->{require(path.size()==2,"Actual region bytes option layout differs");if(path.get(1).kind().equals("VARIANT_TAG")){tag(path,1,piece);yield new Assignment(index,branch,ValueKind.REGION_COUNT_OPTION,0);}require(path.get(1).id().equals("SOME")&&piece.bitWidth()==64,"Actual region byte prefix differs");yield new Assignment(index,branch,ValueKind.REGION_COUNT,0);}default->throw unavailable("Unknown actual RegionEffectObservation field");};
        }
        if(layout==Layout.COUNTED_READ||layout==Layout.COUNTED_WRITE){
            return switch(field){
                case "actual"->{require(path.size()==1&&piece.bitWidth()==64,"Actual accepted byte count payload differs");yield new Assignment(index,branch,ValueKind.TRANSITION,3);}
                case "progress"->{tag(path,1,piece);yield new Assignment(index,branch,ValueKind.PROGRESS,0);}
                case "eof","temporary"->{require(layout==Layout.COUNTED_READ&&path.size()==1&&piece.bitWidth()==8&&piece.type().kind()==R8TypedCore.TypeKind.BOOL,"Actual read-state logical flag differs");yield new Assignment(index,branch,field.equals("eof")?ValueKind.READ_EOF:ValueKind.READ_TEMPORARY,0);}
                case "error"->{require(path.size()>=2,"Actual counted error option layout differs");if(path.get(1).kind().equals("VARIANT_TAG")){tag(path,1,piece);yield new Assignment(index,branch,ValueKind.INNER_ERROR_OPTION,0);}List<String> errorPrefix=new ArrayList<>(prefix);errorPrefix.addAll(List.of("error","SOME"));int k=errors.indexOf(key(c,slot,piece,errorPrefix));require(k>=0,"Actual counted result inner error differs from admitted E");yield new Assignment(index,branch,ValueKind.INNER_ERROR,k);}
                default->throw unavailable("Unknown actual counted result payload member");
            };
        }
        if(layout==Layout.STREAM_FLUSH)return flush(piece,path,index,branch,false);
        require(layout==Layout.STREAM_CLOSE,"Unexpected actual service payload layout");
        if(field.equals("close_completed")){tag(path,1,piece);return new Assignment(index,branch,ValueKind.TRANSITION,8);}
        require(field.equals("flush")&&path.size()>=2,"Actual close flush payload layout differs");if(path.get(1).kind().equals("VARIANT_TAG")){tag(path,1,piece);return new Assignment(index,branch,ValueKind.CLOSE_FLUSH_OPTION,0);}
        require(path.get(1).id().equals("SOME"),"Actual close flush option member differs");return flush(piece,path.subList(2,path.size()),index,branch,true);
    }
    private static VectorGeometry vectorGeometry(Context c,String service){
        var attributes=c.operation().node().attributes();require("EXTERNAL".equals(R8TypedCore.text(attributes,"boundary_mode")),"Selected observed vector boundary is not external");
        boolean writing=R8NativeExternalVector.writes(service),masked=R8NativeExternalVector.masked(service);
        var graph=c.accepted().graph();var vector=writing?c.binding().argumentTypes().get(1):graph.type(c.binding().t());
        require(vector.kind()==R8TypedCore.TypeKind.VECTOR,"Actual vector boundary shape differs");
        var lane=graph.type(vector.elementTypeId());int lanes=c.layouts().get(vector.id()).repeat().count().intValueExact(),width=R8NativeBoundaryScalar.width(lane);
        require(lanes>0,"Actual vector boundary requires positive lane count");
        return new VectorGeometry(vector.id(),lane.id(),lanes,width,(width+63)/64,writing,masked,!writing&&masked&&"merge".equals(R8TypedCore.text(attributes,"inactive_policy")));
    }
    private static Assignment identityPayload(Context c,R8LegalIR.Piece piece,int index,int branch,List<String> prefix,List<R8LegalIR.PathStep> path,int ordinal){
        if(branch==PARTIAL)return observation(piece,index,branch,prefix.size());
        boolean thread=c.binding().serviceId().equals("thread.current");String field=ordinal<2?"run_id":!thread&&ordinal==2?"scope_kind":ordinal<(thread?4:5)?(thread?"actor_id":"scope_id"):"generation";
        require(!path.isEmpty()&&path.get(0).id().equals(field),"Actual retained identity result order differs");
        if(field.equals("scope_kind"))tag(path,1,piece);
        else require(path.size()==1&&piece.bitWidth()==64&&(field.equals("generation")?piece.type().id().equals("u64"):piece.type().kind()==R8TypedCore.TypeKind.STRING),"Actual retained identity typed field differs");
        return new Assignment(index,branch,ValueKind.TRANSITION,Math.addExact(3,ordinal));
    }
    private static Assignment syncPayload(Context c,R8LegalIR.Piece piece,int index,int branch,List<String> prefix,List<R8LegalIR.PathStep> path){
        String service=c.binding().serviceId();
        if(branch==COMPLETED){
            if(service.endsWith(".create")){require(path.isEmpty()&&piece.type().kind()==R8TypedCore.TypeKind.CAPABILITY_HANDLE&&piece.bitWidth()==64,"Actual synchronization capability result differs");return new Assignment(index,branch,ValueKind.TRANSITION,3);}
            if(Set.of("mutex.lock","semaphore.acquire","once.run").contains(service)){tag(path,0,piece);return new Assignment(index,branch,ValueKind.SYNC_NORMAL_TAG,0);}
            require(service.equals("condition.wait")&&!path.isEmpty(),"Unexpected actual synchronization normal payload");tag(path,1,piece);
            return switch(path.get(0).id()){case "wake_reason"->new Assignment(index,branch,ValueKind.SYNC_NORMAL_TAG,0);case "mutex_owner"->new Assignment(index,branch,ValueKind.SYNC_MUTEX_OWNER,0);default->throw unavailable("Unknown actual WaitOutcome member");};
        }
        if(Set.of("mutex.lock","mutex.unlock").contains(service)){tag(path,0,piece);return new Assignment(index,branch,ValueKind.SYNC_MUTEX_OWNER,0);}
        if(service.equals("condition.wait")){
            require(!path.isEmpty(),"Actual partial wait payload absent");String member=path.get(0).id();
            if(member.equals("mutex_owner")){tag(path,1,piece);return new Assignment(index,branch,ValueKind.SYNC_MUTEX_OWNER,0);}
            require(member.equals("wake_reason")&&path.size()>=2,"Actual partial wake reason option differs");
            if(path.get(1).kind().equals("VARIANT_TAG")){tag(path,1,piece);return new Assignment(index,branch,ValueKind.SYNC_WAKE_PRESENT,0);}
            require(path.get(1).id().equals("SOME"),"Actual partial wake reason option member differs");tag(path,2,piece);return new Assignment(index,branch,ValueKind.SYNC_WAKE_REASON,0);
        }
        if(Set.of("condition.notify_one","condition.notify_all").contains(service)){
            require(!path.isEmpty(),"Actual partial notification payload absent");String member=path.get(0).id();if(member.equals("notify_occurred")){tag(path,1,piece);return new Assignment(index,branch,ValueKind.SYNC_NOTIFY_OCCURRED,0);}
            require(member.equals("awakened_count")&&path.size()==2,"Actual partial awakened-count option differs");
            if(path.get(1).kind().equals("VARIANT_TAG")){tag(path,1,piece);return new Assignment(index,branch,ValueKind.SYNC_AWAKENED_COUNT_PRESENT,0);}
            require(path.get(1).id().equals("SOME")&&piece.bitWidth()==64,"Actual protected awakened count differs");return new Assignment(index,branch,ValueKind.SYNC_AWAKENED_COUNT,0);
        }
        return observation(piece,index,branch,prefix.size());
    }
    private static boolean actorJoin(String service){return Set.of("thread.join","task.await").contains(service);}
    private static Assignment actorPayload(Context c,R8NativeHelperPlans.SlotShape slot,Map<PieceKey,Integer> actorTerminal,R8LegalIR.Piece piece,int index,int branch,List<String> prefix,List<R8LegalIR.PathStep> path){
        String service=c.binding().serviceId();
        if(actorJoin(service)){
            List<String> selected=prefix;
            if(branch==COMPLETED){
                require(!path.isEmpty(),"Actual join/await outcome discriminant absent");
                if(path.get(0).kind().equals("VARIANT_TAG")){tag(path,0,piece);return new Assignment(index,branch,ValueKind.ACTOR_NORMAL_TAG,0);}
                String member=service.equals("thread.join")?"JOINED":"READY";require(path.get(0).id().equals(member),"Actual actor terminal result outside admitted successful join/await alternative");
                selected=new ArrayList<>(prefix);selected.add(member);
            }
            Integer word=actorTerminal.get(key(c,slot,piece,selected));require(word!=null,"Actual transferred actor terminal value differs between complete and partial result layouts");
            return new Assignment(index,branch,ValueKind.ACTOR_TERMINAL_WORD,word);
        }
        if(service.endsWith(".spawn")){
            if(branch==COMPLETED){require(path.isEmpty()&&piece.bitWidth()==64&&piece.type().kind()==(service.equals("thread.spawn")?R8TypedCore.TypeKind.THREAD:R8TypedCore.TypeKind.TASK),"Actual created actor handle result differs");return new Assignment(index,branch,ValueKind.TRANSITION,4);}
            require(!path.isEmpty(),"Actual partial actor start observation absent");
            if(path.get(0).id().equals("actor_created")){tag(path,1,piece);return new Assignment(index,branch,ValueKind.ACTOR_CREATED,0);}
            require(path.get(0).id().equals("actor_identity")&&path.size()==2,"Actual actor start identity option differs");if(path.get(1).kind().equals("VARIANT_TAG")){tag(path,1,piece);return new Assignment(index,branch,ValueKind.ACTOR_ID_PRESENT,0);}
            require(path.get(1).id().equals("SOME")&&piece.bitWidth()==64,"Actual actor identity value differs");return new Assignment(index,branch,ValueKind.ACTOR_IDENTITY,0);
        }
        if(service.equals("task.cancel")){tag(path,0,piece);return new Assignment(index,branch,branch==COMPLETED?ValueKind.ACTOR_NORMAL_TAG:ValueKind.ACTOR_CANCEL_STATE,0);}
        require(service.equals("thread.detach")&&branch==PARTIAL,"Unexpected actual actor service payload");return observation(piece,index,branch,prefix.size());
    }
    private static Map<String,Object> vectorWire(VectorGeometry g){
        return Json.obj("vector_type",g.vectorType(),"lane_type",g.laneType(),"lane_count",Integer.toString(g.lanes()),"lane_bit_width",Integer.toString(g.width()),"lane_words",Integer.toString(g.words()),"write",g.writing(),"masked",g.masked(),"merge",g.merge());
    }
    private static int laneIndex(R8LegalIR.PathStep step,VectorGeometry g,String kind){
        require(step.kind().equals(kind),"Actual external vector lane path kind differs");int lane=Integer.parseInt(step.index());require(lane>=0&&lane<g.lanes(),"Actual external vector lane index outside adopted extent");return lane;
    }
    private static int laneWord(R8LegalIR.Piece piece,VectorGeometry g,long relative){
        require(piece.type().id().equals(g.laneType())&&piece.bitWidth()==Math.min(g.width(),64)&&relative>=0&&relative%8==0&&relative/8<g.words(),"Actual external vector scalar word geometry differs");return Math.toIntExact(relative/8);
    }
    private static Assignment vectorPayload(Context c,R8NativeHelperPlans.SlotShape slot,VectorGeometry g,R8LegalIR.Piece piece,int index,int branch,List<String> prefix,List<R8LegalIR.PathStep> path,int ordinal){
        require(g!=null,"Actual external vector geometry unavailable");
        if(branch==COMPLETED){
            require(!g.writing()&&path.size()==1,"Actual complete external vector payload shape differs");int lane=laneIndex(path.get(0),g,"VECTOR");
            long stride=c.layouts().get(g.vectorType()).repeat().stride().longValueExact(),relative=Math.subtractExact(key(c,slot,piece,prefix).offset(),Math.multiplyExact(stride,lane));
            int word=laneWord(piece,g,relative);int n=Math.addExact(Math.multiplyExact(lane,g.words()),word);require(n==ordinal,"Actual complete external vector kernel word order differs");return new Assignment(index,branch,ValueKind.TRANSITION,Math.addExact(4,n));
        }
        require(path.size()>=2,"Actual external vector partial payload lacks lane path");String member=path.get(0).id();int lane=laneIndex(path.get(1),g,member.equals("active")?"VECTOR":"ARRAY");
        switch(member){
            case "active"->{require(path.size()==2&&piece.bitWidth()==8&&piece.type().kind()==R8TypedCore.TypeKind.BOOL,"Actual external vector active flag geometry differs");return new Assignment(index,branch,ValueKind.VECTOR_ACTIVE,lane);}
            case "lane_state"->{tag(path,2,piece);return new Assignment(index,branch,ValueKind.VECTOR_STATE,lane);}
            case "actual_bytes"->{require(path.size()==3,"Actual external vector actual bytes option geometry differs");if(path.get(2).kind().equals("VARIANT_TAG")){tag(path,2,piece);return new Assignment(index,branch,ValueKind.VECTOR_COUNT_OPTION,lane);}require(path.get(2).id().equals("SOME")&&piece.bitWidth()==64,"Actual external vector lane byte count geometry differs");return new Assignment(index,branch,ValueKind.VECTOR_COUNT,lane);}
            case "observed_values"->{
                require(!g.writing()&&path.size()==3,"Actual external vector observed lane value geometry differs");
                if(path.get(2).kind().equals("VARIANT_TAG")){tag(path,2,piece);return new Assignment(index,branch,ValueKind.VECTOR_VALUE_OPTION,lane);}
                require(path.get(2).id().equals("SOME"),"Actual external vector observed scalar option differs");
                var field=c.layouts().get(c.binding().p()).slots().stream().filter(s->s.id().equals(member)).findFirst().orElseThrow(()->unavailable("Actual external vector observed-value field absent"));
                var array=c.layouts().get(field.typeId());var option=c.layouts().get(array.repeat().elementType());var some=option.slots().stream().filter(s->s.id().equals("SOME")).findFirst().orElseThrow(()->unavailable("Actual lane value option payload absent"));
                long base=Math.addExact(field.offset().longValueExact(),Math.addExact(Math.multiplyExact(lane,array.repeat().stride().longValueExact()),some.offset().longValueExact()));
                int word=laneWord(piece,g,Math.subtractExact(key(c,slot,piece,prefix).offset(),base));int n=Math.addExact(Math.multiplyExact(lane,g.words()),word);return new Assignment(index,branch,ValueKind.VECTOR_VALUE,n);
            }
            default->throw unavailable("Unknown actual external vector partial member "+member);
        }
    }
    private static void tag(List<R8LegalIR.PathStep> path,int index,R8LegalIR.Piece piece){require(path.size()==index+1&&path.get(index).kind().equals("VARIANT_TAG")&&piece.bitWidth()==8,"Actual native service discriminant layout differs");}
    private static Assignment flush(R8LegalIR.Piece piece,List<R8LegalIR.PathStep> path,int index,int branch,boolean optional){
        require(!path.isEmpty(),"Actual flush observation member absent");String member=path.get(0).id();if(member.equals("flush_completed")){tag(path,1,piece);return new Assignment(index,branch,optional?ValueKind.CLOSE_FLUSH_STATE:ValueKind.TRANSITION,5);}
        require(member.equals("delivered_count")&&path.size()==2,"Actual flush delivered-count option layout differs");if(path.get(1).kind().equals("VARIANT_TAG")){tag(path,1,piece);return new Assignment(index,branch,optional?ValueKind.CLOSE_DELIVERED_OPTION:ValueKind.TRANSITION,6);}
        require(path.get(1).id().equals("SOME")&&piece.bitWidth()==64,"Actual observed flush delivered-count payload differs");return new Assignment(index,branch,optional?ValueKind.CLOSE_DELIVERED_COUNT:ValueKind.DELIVERED_COUNT,7);
    }
    private static Assignment observation(R8LegalIR.Piece piece,int index,int branch,int begin){
        List<R8LegalIR.PathStep> path=piece.path();require(path.size()>begin,"Actual EffectObservation field path missing");String name=path.get(begin).id();
        ValueKind kind=switch(name){case "event_sequence"->{require(path.size()==begin+1&&piece.bitWidth()==64,"Actual event sequence piece differs");yield ValueKind.EVENT_SEQUENCE;}case "observed_state"->{require(path.size()==begin+2&&path.get(begin+1).kind().equals("VARIANT_TAG")&&piece.bitWidth()==8,"Actual observed-state tag differs");yield ValueKind.OBSERVED_STATE;}case "progress"->{require(path.size()==begin+2&&path.get(begin+1).kind().equals("VARIANT_TAG")&&piece.bitWidth()==8,"Actual effect progress tag differs");yield ValueKind.PROGRESS;}case "actual_count"->{require(path.size()==begin+2,"Actual count option layout differs");if(path.get(begin+1).kind().equals("VARIANT_TAG")){require(piece.bitWidth()==8,"Actual count option tag differs");yield ValueKind.COUNT_OPTION;}require(path.get(begin+1).id().equals("SOME")&&piece.bitWidth()==64,"Actual observed count piece differs");yield ValueKind.COUNT;}default->throw unavailable("Unknown actual EffectObservation field "+name);};
        return new Assignment(index,branch,kind,0);
    }
    private static boolean begins(R8LegalIR.Piece piece,List<String> prefix){return piece.path().size()>=prefix.size()&&piece.path().subList(0,prefix.size()).stream().map(R8LegalIR.PathStep::id).toList().equals(prefix);}
    private static int count(List<R8NativeHelperPlans.PieceShape> pieces,List<String> prefix){return Math.toIntExact(pieces.stream().filter(p->begins(p.piece(),prefix)).count());}
    private static List<PieceKey> keys(Context c,R8NativeHelperPlans.SlotShape slot,List<String> prefix){return slot.pieces().stream().map(R8NativeHelperPlans.PieceShape::piece).filter(p->begins(p,prefix)).map(p->key(c,slot,p,prefix)).toList();}
    private static PieceKey key(Context c,R8NativeHelperPlans.SlotShape root,R8LegalIR.Piece piece,List<String> prefix){
        require(begins(piece,prefix),"Actual typed payload piece prefix differs");String current=root.type().id();long base=0;
        for(String id:prefix){var next=c.layouts().get(current).slots().stream().filter(s->id.equals(s.id())).findFirst().orElseThrow(()->unavailable("Actual typed service result field layout unavailable: "+id));base=Math.addExact(base,next.offset().longValueExact());current=next.typeId();}
        long relative=Math.subtractExact(piece.byteOffset(),base);require(relative>=0,"Actual typed payload piece precedes its layout");return new PieceKey(piece.type().id(),piece.bitWidth(),piece.representation(),piece.path().subList(prefix.size(),piece.path().size()),relative);
    }
    private static Set<Outcome> syncNormal(String service){
        return switch(service){
            case "mutex.lock","semaphore.acquire"->Set.of(Outcome.ACQUIRED,Outcome.TIMEOUT);
            case "once.run"->Set.of(Outcome.INITIALIZED,Outcome.ALREADY_INITIALIZED,Outcome.INIT_FAILED);
            case "condition.wait"->Set.of(Outcome.WOKE,Outcome.TIMEOUT,Outcome.SPURIOUS);
            default->Set.of(Outcome.RETURNED);
        };
    }
    private static Set<Outcome> syncRejected(String service){
        if(service.endsWith(".create"))return Set.of();
        return switch(service){
            case "mutex.lock"->Set.of(Outcome.RECURSIVE_LOCK,Outcome.CLOSED);
            case "mutex.unlock","condition.wait"->Set.of(Outcome.NON_OWNER,Outcome.CLOSED);
            case "mutex.destroy","sync.condition.destroy","sync.once.destroy","sync.semaphore.destroy"->Set.of(Outcome.BUSY,Outcome.CLOSED);
            case "condition.notify_one","condition.notify_all"->Set.of(Outcome.CLOSED);
            case "once.run"->Set.of(Outcome.REENTRANT_ONCE,Outcome.CLOSED);
            case "semaphore.acquire","semaphore.release"->Set.of(Outcome.INVALID_COUNT,Outcome.CLOSED);
            default->throw unavailable("Actual synchronized service outcome population unavailable");
        };
    }
    private static Reg matchesSync(R8WordBuilder b,Reg actual,Set<Outcome> alternatives){
        Reg any=b.literal(0);for(Outcome candidate:alternatives.stream().sorted().toList())any=binary(b,"OR",any,eq(b,actual,b.literal(R8NativeSyncLowering.outcomeCode(candidate))));return any;
    }
    private static void selectSyncTag(R8WordBuilder b,Plan plan,Reg tag,List<Reg> transition,Label unresolved){
        Reg status=transition.get(0),kernelCode=transition.get(1);String service=plan.recipe().serviceId();
        Label ordinary=b.label("sync-terminal-ordinary"),rejection=b.label("sync-terminal-known-rejection"),interruption=b.label("sync-terminal-interruption"),partial=b.label("sync-terminal-partial"),done=b.label("sync-terminal-effect-tag");
        b.branchZero(status,ordinary); // Nonzero statuses never encode ordinary admitted synchronization outcomes.
        b.jump(interruption);b.mark(ordinary);Reg normal=matchesSync(b,kernelCode,syncNormal(service));b.branchZero(normal,rejection);b.literal(tag,COMPLETED);b.jump(done);b.mark(rejection);
        R8NativeGuardLowering.require(b,matchesSync(b,kernelCode,syncRejected(service)),unresolved);b.literal(tag,KNOWN_ERROR);b.jump(done);
        b.mark(interruption);constant(b,kernelCode,0,unresolved);Label notUnknown=b.label("sync-terminal-not-unknown");b.branchZero(eq(b,status,b.literal(2)),notUnknown);b.literal(tag,UNKNOWN);b.jump(done);b.mark(notUnknown);
        b.branchZero(eq(b,status,b.literal(3)),partial);b.literal(tag,NOT_STARTED);b.jump(done);b.mark(partial);constant(b,status,4,unresolved);b.literal(tag,PARTIAL);b.mark(done);
    }
    private static Reg syncNormalTag(R8WordBuilder b,Plan plan,Reg kernelCode){
        return switch(plan.recipe().serviceId()){
            case "mutex.lock","semaphore.acquire"->eq(b,kernelCode,b.literal(R8NativeSyncLowering.outcomeCode(Outcome.TIMEOUT)));
            case "condition.wait"->{Reg timeout=eq(b,kernelCode,b.literal(R8NativeSyncLowering.outcomeCode(Outcome.TIMEOUT))),spurious=eq(b,kernelCode,b.literal(R8NativeSyncLowering.outcomeCode(Outcome.SPURIOUS)));yield add(b,timeout,add(b,spurious,spurious));}
            case "once.run"->{Reg prior=eq(b,kernelCode,b.literal(R8NativeSyncLowering.outcomeCode(Outcome.ALREADY_INITIALIZED))),failed=eq(b,kernelCode,b.literal(R8NativeSyncLowering.outcomeCode(Outcome.INIT_FAILED)));yield add(b,prior,add(b,failed,failed));}
            default->throw unavailable("Unexpected synchronized service normal discriminant");
        };
    }
    private static Reg actorCode(R8WordBuilder b,Reg kernelCode,R8NativeActorServices.Outcome expected){
        return eq(b,kernelCode,b.literal(R8NativeActorServices.outcomeCode(expected)));
    }
    private static void selectActorTag(R8WordBuilder b,Plan plan,Reg tag,List<Reg> transition,Label unresolved){
        Reg completion=transition.get(0),kernelCode=transition.get(1);atMost(b,completion,b.literal(plan.partialTransport()?4:3),unresolved);
        Label abnormal=b.label("native-actor-terminal-abnormal"),unknown=b.label("native-actor-terminal-not-known-error"),notStarted=b.label("native-actor-terminal-not-unknown"),done=b.label("native-actor-terminal-effect-tag");
        b.branchZero(eq(b,completion,b.literal(0)),abnormal);
        Reg normal=switch(plan.recipe().serviceId()){
            case "thread.spawn","task.spawn"->actorCode(b,kernelCode,R8NativeActorServices.Outcome.SPAWNED);
            case "thread.join"->binary(b,"OR",actorCode(b,kernelCode,R8NativeActorServices.Outcome.JOINED),actorCode(b,kernelCode,R8NativeActorServices.Outcome.TIMEOUT));
            case "task.await"->binary(b,"OR",actorCode(b,kernelCode,R8NativeActorServices.Outcome.READY),actorCode(b,kernelCode,R8NativeActorServices.Outcome.TIMEOUT));
            case "thread.detach"->actorCode(b,kernelCode,R8NativeActorServices.Outcome.DETACHED);
            case "task.cancel"->binary(b,"OR",actorCode(b,kernelCode,R8NativeActorServices.Outcome.REQUESTED),binary(b,"OR",actorCode(b,kernelCode,R8NativeActorServices.Outcome.CANCELLED),actorCode(b,kernelCode,R8NativeActorServices.Outcome.ALREADY_TERMINAL)));
            default->throw unavailable("Actual actor terminal result code population unavailable");
        };
        R8NativeGuardLowering.require(b,normal,unresolved);b.literal(tag,COMPLETED);b.jump(done);b.mark(abnormal);
        constant(b,kernelCode,0,unresolved);b.branchZero(eq(b,completion,b.literal(1)),unknown);b.literal(tag,KNOWN_ERROR);b.jump(done);b.mark(unknown);
        b.branchZero(eq(b,completion,b.literal(2)),notStarted);b.literal(tag,UNKNOWN);b.jump(done);b.mark(notStarted);
        if(plan.partialTransport()){Label partial=b.label("native-actor-retirement-partial");b.branchZero(eq(b,completion,b.literal(3)),partial);b.literal(tag,NOT_STARTED);b.jump(done);b.mark(partial);constant(b,completion,4,unresolved);b.literal(tag,PARTIAL);}
        else{constant(b,completion,3,unresolved);b.literal(tag,NOT_STARTED);}
        b.mark(done);
    }
    private static Reg actorNormalTag(R8WordBuilder b,Plan plan,Reg kernelCode){
        if(actorJoin(plan.recipe().serviceId()))return actorCode(b,kernelCode,R8NativeActorServices.Outcome.TIMEOUT);
        require(plan.recipe().serviceId().equals("task.cancel"),"Actual actor result discriminant not admitted");
        Reg cancelled=actorCode(b,kernelCode,R8NativeActorServices.Outcome.CANCELLED),terminal=actorCode(b,kernelCode,R8NativeActorServices.Outcome.ALREADY_TERMINAL);return add(b,cancelled,add(b,terminal,terminal));
    }

    static void emit(R8WordBuilder b,NativeContext caller,R8NativeProtectedCalls protectedCalls,R8NativeSelector.Admission admission,Plan plan,Reg originalToken,R8NativeServiceTerminalReceipt.Snapshot originalSource,VectorInputs vectorInputs,List<Reg> transition,List<Reg> output,Label unresolved){
        Context c=plan.context();require(b.target()==plan.recipe().target()&&admission.operation()==c.operation()&&transition.size()==plan.transitionIds().size()&&output.size()==plan.resultIds().size(),"Actual product native result assembler source/target/register population differs");
        var root=protectedCalls.root(b,caller.context(),unresolved);var current=R8NativeActorLowering.currentIdentity(b,caller,unresolved);equal(b,current.admissionOrdinal(),admission.ordinal(),unresolved);equal(b,current.frameSlot(),field(b,admission.slot().occurrenceRecord(),"StepOccurrenceRecord","slot_id"),unresolved);
        Reg tag=b.fresh("service-effect-value-tag");if(plan.completion()==Completion.EFFECT_VALUE_TAG){atMost(b,transition.get(0),b.literal(UNKNOWN),unresolved);b.move(tag,transition.get(0));}
        else if(plan.completion()==Completion.SYNC_KERNEL)selectSyncTag(b,plan,tag,transition,unresolved);
        else if(plan.completion()==Completion.ACTOR_KERNEL)selectActorTag(b,plan,tag,transition,unresolved);
        else if(plan.completion()==Completion.KERNEL_COMPLETION){atMost(b,transition.get(0),b.literal(3),unresolved);Label known=b.label("service-result-completion-known"),selected=b.label("service-result-completion-selected");b.branchZero(eq(b,transition.get(0),b.literal(2)),known);b.literal(tag,UNKNOWN);b.jump(selected);b.mark(known);b.move(tag,transition.get(0));b.mark(selected);}
        else{Reg status=transition.get(0),outcome=transition.get(1);atMost(b,status,b.literal(3),unresolved);atMost(b,outcome,b.literal(UNKNOWN),unresolved);Label unsuccessful=b.label("service-transition-status-nonzero"),denied=b.label("service-transition-status-denied"),selected=b.label("service-transition-status-selected");b.branchZero(eq(b,status,b.literal(0)),unsuccessful);b.move(tag,outcome);b.jump(selected);b.mark(unsuccessful);b.branchZero(eq(b,status,b.literal(2)),denied);constant(b,outcome,UNKNOWN,unresolved);b.literal(tag,UNKNOWN);b.jump(selected);b.mark(denied);constant(b,status,3,unresolved);constant(b,outcome,NOT_STARTED,unresolved);b.literal(tag,NOT_STARTED);b.mark(selected);}
        if(!plan.partialTransport())R8NativeGuardLowering.require(b,not(b,eq(b,tag,b.literal(PARTIAL))),unresolved);
        boolean statusAndTag=plan.completion()==Completion.STATUS_AND_EFFECT_TAG||plan.completion()==Completion.SYNC_KERNEL,actor=plan.completion()==Completion.ACTOR_KERNEL;Reg observation=transition.get(statusAndTag||actor?2:1),rawError=statusAndTag?null:transition.get(actor?3:2);
        Facts facts=Objects.requireNonNull(plan.source().authority().read(b,caller,root,plan,current,Objects.requireNonNull(originalSource),observation,originalToken,tag,rawError,unresolved));
        R8NativeServiceTerminalReceipt.verify(b,caller,root,admission,originalSource,facts,unresolved);
        verifyFacts(b,root,current,admission,tag,observation,rawError,originalToken,facts,plan.errorPieces().size(),unresolved);verifyPayloadFacts(b,plan,tag,vectorInputs,transition,facts,unresolved);
        Reg continuationTag=verifyContinuation(b,caller,root,plan,facts,tag,unresolved);Reg errorPresent=facts.errorPresent();
        List<Reg> words=new ArrayList<>();for(int i=1;i<output.size();i++){Reg word=b.fresh("assembled-service-piece");b.literal(word,0);words.add(word);} // Only active typed storage receives values in a selected arm.
        for(Assignment assignment:plan.assignments())if(assignment.branch()==ALL){Reg value=switch(assignment.kind()){case OUTCOME_TAG->tag;case CONTINUATION_TAG->continuationTag;case TOKEN->facts.continuationToken();default->throw unavailable("Invalid common EffectOutcome assignment");};b.move(words.get(assignment.destination()),value);}
        Label done=b.label("product-service-result-assembled");
        for(int arm=0;arm<=UNKNOWN;arm++){
            if(arm==PARTIAL&&!plan.partialTransport())continue;Label next=b.label("product-service-next-outcome-"+arm);b.branchZero(eq(b,tag,b.literal(arm)),next);
            for(Assignment assignment:plan.assignments())if(assignment.branch()==arm){Reg value=switch(assignment.kind()){
                case NORMAL->transition.get(3+assignment.index());case PARTIAL->transition.get(3+plan.normalCount()+assignment.index());case ERROR->facts.errorWords().get(assignment.index());case ERROR_OPTION->errorPresent;case EVENT_SEQUENCE->facts.eventSequence();case OBSERVED_STATE->facts.observedState();case PROGRESS->facts.progress();case COUNT_OPTION->facts.countPresent();case COUNT->facts.actualCount();
                case TRANSITION,DELIVERED_COUNT,CLOSE_FLUSH_STATE,CLOSE_DELIVERED_OPTION,CLOSE_DELIVERED_COUNT->transition.get(assignment.index());case CLOSE_FLUSH_OPTION->detail(facts,DetailField.CLOSE_FLUSH_PRESENT);case READ_EOF->detail(facts,DetailField.READ_EOF);case READ_TEMPORARY->detail(facts,DetailField.READ_TEMPORARY);case INNER_ERROR_OPTION->detail(facts,DetailField.INNER_ERROR_PRESENT);case INNER_ERROR->facts.detail().innerErrorWords().get(assignment.index());case REGION_REGISTERED->detail(facts,DetailField.REGION_REGISTERED);case REGION_RELEASED->detail(facts,DetailField.REGION_RELEASED);
                case REGION_ACCESS_PROGRESS->detail(facts,DetailField.REGION_ACCESS_PROGRESS);case REGION_COUNT_OPTION->detail(facts,DetailField.REGION_BYTES_PRESENT);case REGION_COUNT->detail(facts,DetailField.REGION_BYTES);
                case VECTOR_ACTIVE->facts.detail().lanes().get(assignment.index()).active();case VECTOR_STATE->facts.detail().lanes().get(assignment.index()).state();case VECTOR_COUNT_OPTION->facts.detail().lanes().get(assignment.index()).countPresent();case VECTOR_COUNT->facts.detail().lanes().get(assignment.index()).actualBytes();case VECTOR_VALUE_OPTION->facts.detail().lanes().get(assignment.index()).valuePresent();case VECTOR_VALUE->facts.detail().lanes().get(assignment.index()/plan.vector().words()).observedWords().get(assignment.index()%plan.vector().words());
                case SYNC_NORMAL_TAG->syncNormalTag(b,plan,transition.get(1));case SYNC_MUTEX_OWNER->detail(facts,DetailField.SYNC_MUTEX_OWNER);case SYNC_WAKE_PRESENT->detail(facts,DetailField.SYNC_WAKE_PRESENT);case SYNC_WAKE_REASON->detail(facts,DetailField.SYNC_WAKE_REASON);case SYNC_NOTIFY_OCCURRED->detail(facts,DetailField.SYNC_NOTIFY_OCCURRED);case SYNC_AWAKENED_COUNT_PRESENT->detail(facts,DetailField.SYNC_AWAKENED_COUNT_PRESENT);case SYNC_AWAKENED_COUNT->detail(facts,DetailField.SYNC_AWAKENED_COUNT);
                case ACTOR_NORMAL_TAG->actorNormalTag(b,plan,transition.get(1));case ACTOR_TERMINAL_WORD->transition.get(6+assignment.index());case ACTOR_CREATED->detail(facts,DetailField.ACTOR_CREATED);case ACTOR_ID_PRESENT->detail(facts,DetailField.ACTOR_ID_PRESENT);case ACTOR_IDENTITY->detail(facts,DetailField.ACTOR_IDENTITY);case ACTOR_CANCEL_STATE->detail(facts,DetailField.ACTOR_CANCEL_STATE);default->throw unavailable("Unexpected typed EffectOutcome arm assignment");};
                if(arm==PARTIAL&&assignment.kind()==ValueKind.ERROR){Label absent=b.label("product-service-partial-no-error-"+assignment.destination());b.branchZero(errorPresent,absent);b.move(words.get(assignment.destination()),value);b.mark(absent);}
                else if(assignment.kind()==ValueKind.COUNT){Label absent=b.label("product-service-no-observed-count-"+assignment.destination());b.branchZero(facts.countPresent(),absent);b.move(words.get(assignment.destination()),value);b.mark(absent);}
                else if(assignment.kind()==ValueKind.REGION_COUNT){Label absent=b.label("product-service-no-observed-region-count-"+assignment.destination());b.branchZero(detail(facts,DetailField.REGION_BYTES_PRESENT),absent);b.move(words.get(assignment.destination()),value);b.mark(absent);}
                else if(assignment.kind()==ValueKind.INNER_ERROR){Label absent=b.label("product-service-no-inner-error-"+assignment.destination());b.branchZero(detail(facts,DetailField.INNER_ERROR_PRESENT),absent);b.move(words.get(assignment.destination()),value);b.mark(absent);}
                else if(assignment.kind()==ValueKind.VECTOR_COUNT||assignment.kind()==ValueKind.VECTOR_VALUE){Reg available=assignment.kind()==ValueKind.VECTOR_COUNT?facts.detail().lanes().get(assignment.index()).countPresent():facts.detail().lanes().get(assignment.index()/plan.vector().words()).valuePresent();Label absent=b.label("product-service-vector-inactive-option-"+assignment.destination());b.branchZero(available,absent);b.move(words.get(assignment.destination()),value);b.mark(absent);}
                else if(assignment.kind()==ValueKind.SYNC_WAKE_REASON||assignment.kind()==ValueKind.SYNC_AWAKENED_COUNT){Reg present=detail(facts,assignment.kind()==ValueKind.SYNC_WAKE_REASON?DetailField.SYNC_WAKE_PRESENT:DetailField.SYNC_AWAKENED_COUNT_PRESENT);Label absent=b.label("product-service-sync-inactive-option-"+assignment.destination());b.branchZero(present,absent);b.move(words.get(assignment.destination()),value);b.mark(absent);}
                else if(assignment.kind()==ValueKind.ACTOR_TERMINAL_WORD||assignment.kind()==ValueKind.ACTOR_IDENTITY){Reg present=assignment.kind()==ValueKind.ACTOR_TERMINAL_WORD?transition.get(5):detail(facts,DetailField.ACTOR_ID_PRESENT);Label absent=b.label("product-service-actor-inactive-payload-"+assignment.destination());b.branchZero(present,absent);b.move(words.get(assignment.destination()),value);b.mark(absent);}
                else if(Set.of(ValueKind.DELIVERED_COUNT,ValueKind.CLOSE_FLUSH_STATE,ValueKind.CLOSE_DELIVERED_OPTION,ValueKind.CLOSE_DELIVERED_COUNT).contains(assignment.kind())){Label absent=b.label("product-service-inactive-flush-field-"+assignment.destination());if(assignment.kind()!=ValueKind.DELIVERED_COUNT)b.branchZero(detail(facts,DetailField.CLOSE_FLUSH_PRESENT),absent);if(assignment.kind()==ValueKind.DELIVERED_COUNT||assignment.kind()==ValueKind.CLOSE_DELIVERED_COUNT)b.branchZero(transition.get(6),absent);b.move(words.get(assignment.destination()),value);b.mark(absent);}
                else b.move(words.get(assignment.destination()),value);
            }
            b.jump(done);b.mark(next);
        }
        b.jump(unresolved);b.mark(done);
        var frame=c.helper().result();var expected=frame.slots().get(0);Slot actual=new Slot(expected.logical(),expected.type(),expected.pieces().stream().map(p->p.piece()).toList(),words);R8NativeValueFrame.validateRegisters(b,c.accepted().graph(),frame,List.of(actual),unresolved);
        plan.source().authority().preparePublication(b,caller,root,plan,tag,actual,unresolved);
        b.literal(output.get(0),0);R8NativeValueLowering.copy(b,output.subList(1,output.size()),words);
    }
    private static void verifyFacts(R8WordBuilder b,R8NativeFrameAdmission.Root root,R8NativeActorLowering.IdentityCurrent current,R8NativeSelector.Admission admission,Reg tag,Reg observation,Reg rawError,Reg inputToken,Facts f,int errorWords,Label unresolved){
        require(f.errorWords().size()==errorWords,"Actual protected terminal observer error layout differs");
        nonzero(b,f.observation(),unresolved);equal(b,f.observation(),observation,unresolved);if(rawError!=null)equal(b,f.nativeErrorCode(),rawError,unresolved);nonzero(b,f.terminalReceipt(),unresolved);
        equal(b,f.runLedger(),root.run(),unresolved);equal(b,f.ledgerGeneration(),root.generation(),unresolved);equal(b,f.authority(),root.authority(),unresolved);equal(b,f.actor(),root.actor(),unresolved);equal(b,f.actorGeneration(),root.actorGeneration(),unresolved);equal(b,f.actorScope(),current.actorScope(),unresolved);equal(b,f.worker(),root.worker(),unresolved);equal(b,f.workerGeneration(),root.workerGeneration(),unresolved);
        equal(b,f.sourceSite(),admission.slot().semanticSite(),unresolved);equal(b,f.semanticSequence(),current.occurrenceSequence(),unresolved);equal(b,f.admissionOrdinal(),admission.ordinal(),unresolved);equal(b,f.originalToken(),inputToken,unresolved);nonzero(b,f.originalToken(),unresolved);nonzero(b,f.domain(),unresolved);nonzero(b,f.effectEventId(),unresolved);equal(b,f.eventSequence(),f.admissionOrdinal(),unresolved);
        atMost(b,f.observedState(),b.literal(2),unresolved);atMost(b,f.progress(),b.literal(4),unresolved);atMost(b,f.countPresent(),b.literal(1),unresolved);atMost(b,f.errorPresent(),b.literal(1),unresolved);
        long started=R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","STARTED"),notStarted=R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","NOT_STARTED"),unknown=R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","UNKNOWN");
        R8NativeGuardLowering.require(b,binary(b,"OR",eq(b,f.started(),b.literal(unknown)),binary(b,"OR",eq(b,f.started(),b.literal(started)),eq(b,f.started(),b.literal(notStarted)))),unresolved);
        Reg retired=b.literal(0);for(String state:List.of("MOVED","INVALIDATED","UNKNOWN","CLOSED"))retired=binary(b,"OR",retired,eq(b,f.originalState(),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE",state))));R8NativeGuardLowering.require(b,binary(b,"OR",retired,eq(b,f.originalState(),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE")))),unresolved);
        Label known=b.label("product-service-known-terminal"),stateVerified=b.label("product-service-terminal-state-verified");b.branchZero(eq(b,tag,b.literal(UNKNOWN)),known);constant(b,f.continuation(),CLOSED,unresolved);b.jump(stateVerified);b.mark(known);
        R8NativeGuardLowering.require(b,not(b,eq(b,f.started(),b.literal(unknown))),unresolved);R8NativeGuardLowering.require(b,not(b,eq(b,f.observedState(),b.literal(2))),unresolved);R8NativeGuardLowering.require(b,not(b,eq(b,f.progress(),b.literal(4))),unresolved);
        Label notPartial=b.label("product-service-not-partial"),notUnstarted=b.label("product-service-not-unstarted"),notError=b.label("product-service-not-error");
        b.branchZero(eq(b,tag,b.literal(PARTIAL)),notPartial);constant(b,f.started(),started,unresolved);constant(b,f.observedState(),1,unresolved);b.mark(notPartial);
        b.branchZero(eq(b,tag,b.literal(NOT_STARTED)),notUnstarted);constant(b,f.started(),notStarted,unresolved);constant(b,f.observedState(),0,unresolved);constant(b,f.errorPresent(),1,unresolved);b.mark(notUnstarted);
        b.branchZero(eq(b,tag,b.literal(KNOWN_ERROR)),notError);constant(b,f.errorPresent(),1,unresolved);b.mark(notError);b.mark(stateVerified);
    }
    private static Reg detail(Facts actual,DetailField field){Reg value=actual.detail().fields().get(field);if(value==null)throw unavailable("Actual protected service terminal payload observation unavailable: "+field);return value;}
    private static void verifyVector(R8WordBuilder b,Plan plan,Reg tag,VectorInputs inputs,List<Reg> transition,Facts facts,Label unresolved){
        VectorGeometry g=Objects.requireNonNull(plan.vector());Context c=plan.context();
        require(inputs!=null&&(inputs.mask()!=null)==g.masked()&&(inputs.merge()!=null)==g.merge()&&facts.detail().lanes().size()==g.lanes(),"Actual external vector original operands/lane observations unavailable");
        if(g.masked()){var type=inputs.mask().type();require(type.kind()==R8TypedCore.TypeKind.VECTOR&&"bool".equals(type.elementTypeId())&&c.layouts().get(type.id()).repeat().count().intValueExact()==g.lanes(),"Actual original external vector mask geometry differs");}
        if(g.merge())require(inputs.merge().type().id().equals(g.vectorType()),"Actual original external vector merge payload type differs");
        Reg complete=transition.get(3),stopped=b.fresh("native-vector-lane-prefix-stopped"),affected=b.fresh("native-vector-known-affected-lane");equal(b,complete,eq(b,tag,b.literal(COMPLETED)),unresolved);b.literal(stopped,0);b.literal(affected,0);
        long stride=c.layouts().get(g.vectorType()).repeat().stride().longValueExact();
        for(int lane=0;lane<g.lanes();lane++){
            LaneFacts f=facts.detail().lanes().get(lane);require(f.observedWords().size()==(g.writing()?0:g.words()),"Actual external vector lane scalar observation width differs");constant(b,f.index(),lane,unresolved);nonzero(b,f.observationReceipt(),unresolved);
            Reg originalActive=g.masked()?inputs.mask().managed().word(lane,8):b.literal(1);equal(b,f.active(),originalActive,unresolved);atMost(b,f.active(),b.literal(1),unresolved);atMost(b,f.countPresent(),b.literal(1),unresolved);atMost(b,f.valuePresent(),b.literal(1),unresolved);
            Label inactive=b.label("native-vector-lane-inactive"),notComplete=b.label("native-vector-lane-incomplete"),notStarted=b.label("native-vector-lane-not-started"),countAbsent=b.label("native-vector-lane-count-absent"),laneDone=b.label("native-vector-lane-checked");
            b.branchZero(f.active(),inactive);
            b.branchZero(eq(b,f.state(),b.literal(2)),notComplete);constant(b,stopped,0,unresolved);constant(b,f.countPresent(),1,unresolved);constant(b,f.actualBytes(),g.width()/8L,unresolved);constant(b,f.valuePresent(),g.writing()?0:1,unresolved);b.literal(affected,1);
            if(!g.writing()){Label partial=b.label("native-vector-active-partial-result");b.branchZero(complete,partial);for(int word=0;word<g.words();word++)equal(b,transition.get(4+lane*g.words()+word),f.observedWords().get(word),unresolved);b.mark(partial);}
            b.jump(laneDone);b.mark(notComplete);constant(b,complete,0,unresolved);constant(b,f.valuePresent(),0,unresolved);
            b.branchZero(eq(b,f.state(),b.literal(3)),notStarted);constant(b,stopped,0,unresolved);b.literal(affected,1);b.branchZero(f.countPresent(),countAbsent);atMost(b,f.actualBytes(),b.literal(g.width()/8L),unresolved);b.mark(countAbsent);b.literal(stopped,1);b.jump(laneDone);
            b.mark(notStarted);constant(b,f.state(),1,unresolved);constant(b,f.countPresent(),0,unresolved);b.literal(stopped,1);b.jump(laneDone);
            b.mark(inactive);constant(b,f.state(),0,unresolved);constant(b,f.countPresent(),0,unresolved);constant(b,f.valuePresent(),0,unresolved);
            if(!g.writing()){Label partial=b.label("native-vector-inactive-partial-result");b.branchZero(complete,partial);for(int word=0;word<g.words();word++){Reg expected=g.merge()?inputs.merge().managed().word(Math.addExact(Math.multiplyExact(stride,lane),word*8L),Math.min(g.width(),64)):b.literal(0);equal(b,transition.get(4+lane*g.words()+word),expected,unresolved);}b.mark(partial);}
            b.mark(laneDone);
        }
        Label done=b.label("native-vector-outcome-validated");b.branchZero(eq(b,tag,b.literal(PARTIAL)),done);constant(b,affected,1,unresolved);b.mark(done);
    }
    private static void verifySync(R8WordBuilder b,Plan plan,Reg tag,List<Reg> transition,Facts facts,Label unresolved){
        String service=plan.recipe().serviceId();
        Label partial=b.label("native-sync-partial-result"),done=b.label("native-sync-payload-checked");
        b.branchZero(eq(b,tag,b.literal(COMPLETED)),partial);
        if(service.endsWith(".create"))nonzero(b,transition.get(3),unresolved);
        if(service.equals("condition.wait"))constant(b,detail(facts,DetailField.SYNC_MUTEX_OWNER),0,unresolved);
        if(service.equals("mutex.lock"))equal(b,detail(facts,DetailField.SYNC_MUTEX_OWNER),syncNormalTag(b,plan,transition.get(1)),unresolved);
        b.jump(done);b.mark(partial);
        if(Set.of("mutex.lock","mutex.unlock","condition.wait").contains(service)){
            Reg owner=detail(facts,DetailField.SYNC_MUTEX_OWNER);atMost(b,owner,b.literal(2),unresolved);
            Label known=b.label("native-sync-known-mutex-owner");b.branchZero(eq(b,owner,b.literal(2)),known);constant(b,facts.continuation(),CLOSED,unresolved);b.mark(known);
        }
        if(service.equals("condition.wait")){
            Reg present=detail(facts,DetailField.SYNC_WAKE_PRESENT);atMost(b,present,b.literal(1),unresolved);Label absent=b.label("native-sync-wake-reason-absent");b.branchZero(present,absent);atMost(b,detail(facts,DetailField.SYNC_WAKE_REASON),b.literal(2),unresolved);b.mark(absent);
        }
        if(Set.of("condition.notify_one","condition.notify_all").contains(service)){
            Reg occurred=detail(facts,DetailField.SYNC_NOTIFY_OCCURRED),present=detail(facts,DetailField.SYNC_AWAKENED_COUNT_PRESENT);atMost(b,occurred,b.literal(2),unresolved);atMost(b,present,b.literal(1),unresolved);
            if(service.equals("condition.notify_one")){Label absent=b.label("native-sync-awakened-count-absent");b.branchZero(present,absent);atMost(b,detail(facts,DetailField.SYNC_AWAKENED_COUNT),b.literal(1),unresolved);b.mark(absent);}
        }
        b.mark(done);
    }
    private static void verifyActor(R8WordBuilder b,Plan plan,Reg tag,List<Reg> transition,Facts facts,Label unresolved){
        String service=plan.recipe().serviceId();Reg handle=transition.get(4),packet=transition.get(5);
        if(service.endsWith(".spawn")){nonzero(b,handle,unresolved);equal(b,handle,detail(facts,DetailField.ACTOR_CREATED_HANDLE),unresolved);constant(b,packet,0,unresolved);return;}
        constant(b,handle,0,unresolved);
        if(!actorJoin(service)){constant(b,packet,0,unresolved);return;}
        equal(b,packet,detail(facts,DetailField.ACTOR_TERMINAL_PACKET),unresolved);
        Label ordinary=b.label("native-actor-join-completed"),terminal=b.label("native-actor-transferred-terminal"),done=b.label("native-actor-typed-result-checked");
        b.branchZero(eq(b,tag,b.literal(PARTIAL)),ordinary);b.jump(terminal);b.mark(ordinary);
        b.branchZero(actorNormalTag(b,plan,transition.get(1)),terminal);constant(b,packet,0,unresolved);b.jump(done);
        b.mark(terminal);nonzero(b,packet,unresolved);b.mark(done);
    }
    private static void verifyPayloadFacts(R8WordBuilder b,Plan plan,Reg tag,VectorInputs vectorInputs,List<Reg> transition,Facts facts,Label unresolved){
        Label inactive=b.label("native-service-payload-inactive"),checked=b.label("native-service-payload-verified"),partial=b.label("native-service-payload-partial");
        b.branchZero(binary(b,"OR",eq(b,tag,b.literal(COMPLETED)),eq(b,tag,b.literal(PARTIAL))),inactive);
        switch(plan.payloadLayout()){
            case DIRECT->{}
            case STREAM_SEEK->{b.branchZero(eq(b,tag,b.literal(COMPLETED)),partial);constant(b,transition.get(3),1,unresolved);b.mark(partial);}
            case STREAM_FLUSH,STREAM_CLOSE->{
                atMost(b,transition.get(5),b.literal(1),unresolved);atMost(b,transition.get(6),b.literal(1),unresolved);
                if(plan.payloadLayout()==Layout.STREAM_CLOSE){Reg hasFlush=detail(facts,DetailField.CLOSE_FLUSH_PRESENT);atMost(b,hasFlush,b.literal(1),unresolved);atMost(b,transition.get(8),b.literal(1),unresolved);Label flushPresent=b.label("native-close-observed-flush-present");b.branchZero(hasFlush,flushPresent);b.jump(partial);b.mark(flushPresent);constant(b,transition.get(5),0,unresolved);constant(b,transition.get(6),0,unresolved);b.mark(partial);Label closePartial=b.label("native-close-partial");b.branchZero(eq(b,tag,b.literal(COMPLETED)),closePartial);constant(b,transition.get(8),1,unresolved);b.mark(closePartial);}
                else{b.branchZero(eq(b,tag,b.literal(COMPLETED)),partial);constant(b,transition.get(5),1,unresolved);b.mark(partial);}
            }
            case COUNTED_READ,COUNTED_WRITE->{constant(b,facts.countPresent(),1,unresolved);equal(b,facts.actualCount(),transition.get(3),unresolved);atMost(b,detail(facts,DetailField.INNER_ERROR_PRESENT),b.literal(1),unresolved);require(facts.detail().innerErrorWords().size()==plan.errorPieces().size(),"Actual counted outcome error payload unavailable");if(plan.payloadLayout()==Layout.COUNTED_READ){atMost(b,detail(facts,DetailField.READ_EOF),b.literal(1),unresolved);atMost(b,detail(facts,DetailField.READ_TEMPORARY),b.literal(1),unresolved);}}
            case ENTROPY->{constant(b,facts.countPresent(),1,unresolved);equal(b,facts.actualCount(),transition.get(3),unresolved);equal(b,transition.get(3),transition.get(5),unresolved);Label complete=b.label("native-entropy-complete"),empty=b.label("native-entropy-empty"),entropyDone=b.label("native-entropy-payload-checked");b.branchZero(eq(b,tag,b.literal(PARTIAL)),complete);constant(b,transition.get(6),2,unresolved);b.jump(entropyDone);b.mark(complete);b.branchZero(transition.get(3),empty);constant(b,transition.get(6),1,unresolved);b.jump(entropyDone);b.mark(empty);atMost(b,transition.get(6),b.literal(1),unresolved);b.mark(entropyDone);}
            case SCALAR_REGION->{
                b.branchZero(eq(b,tag,b.literal(COMPLETED)),partial);constant(b,transition.get(3),1,unresolved);b.jump(checked);b.mark(partial);constant(b,transition.get(3),0,unresolved);atMost(b,detail(facts,DetailField.REGION_REGISTERED),b.literal(2),unresolved);atMost(b,detail(facts,DetailField.REGION_RELEASED),b.literal(2),unresolved);var pointer=plan.context().binding().argumentTypes().get(0);var scalar=plan.context().accepted().graph().type(pointer.referentTypeId());Label absent=b.label("native-scalar-partial-byte-count-unavailable"),regionAbsent=b.label("native-scalar-region-byte-count-unavailable");b.branchZero(facts.countPresent(),absent);atMost(b,facts.actualCount(),b.literal(R8NativeBoundaryScalar.width(scalar)/8L),unresolved);b.mark(absent);b.branchZero(detail(facts,DetailField.REGION_BYTES_PRESENT),regionAbsent);atMost(b,detail(facts,DetailField.REGION_BYTES),b.literal(R8NativeBoundaryScalar.width(scalar)/8L),unresolved);Label commonAbsent=b.label("native-scalar-no-common-count");b.branchZero(facts.countPresent(),commonAbsent);equal(b,facts.actualCount(),detail(facts,DetailField.REGION_BYTES),unresolved);b.mark(commonAbsent);b.mark(regionAbsent);
            }
            case VECTOR_REGION->verifyVector(b,plan,tag,vectorInputs,transition,facts,unresolved);
            case IDENTITY->{boolean thread=plan.recipe().serviceId().equals("thread.current");nonzero(b,transition.get(3),unresolved);nonzero(b,transition.get(4),unresolved);if(!thread)atMost(b,transition.get(5),b.literal(3),unresolved);nonzero(b,transition.get(thread?5:6),unresolved);nonzero(b,transition.get(thread?6:7),unresolved);nonzero(b,transition.get(thread?7:8),unresolved);}
            case SYNC->verifySync(b,plan,tag,transition,facts,unresolved);
            case ACTOR->verifyActor(b,plan,tag,transition,facts,unresolved);
        }
        b.jump(checked);b.mark(inactive);b.jump(checked);b.mark(checked);
    }
    private static Reg verifyContinuation(R8WordBuilder b,NativeContext caller,R8NativeFrameAdmission.Root root,Plan plan,Facts f,Reg outcomeTag,Label unresolved){
        Reg result=b.fresh("service-continuation-tag");Label closed=b.label("service-continuation-closed"),original=b.label("service-continuation-original"),successor=b.label("service-continuation-successor"),verify=b.label("service-continuation-live-proof"),bad=b.label("service-continuation-invalid"),done=b.label("service-continuation-selected");
        b.branchZero(eq(b,f.continuation(),b.literal(CLOSED)),original);b.jump(closed);b.mark(original);b.branchZero(eq(b,f.continuation(),b.literal(ORIGINAL)),successor);
        constant(b,f.started(),R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","NOT_STARTED"),unresolved);R8NativeGuardLowering.require(b,binary(b,"OR",eq(b,outcomeTag,b.literal(NOT_STARTED)),eq(b,outcomeTag,b.literal(COMPLETED))),unresolved);constant(b,f.originalState(),R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),unresolved);equal(b,f.continuationToken(),f.originalToken(),unresolved);b.jump(verify);
        b.mark(successor);constant(b,f.continuation(),SUCCESSOR,unresolved);constant(b,f.started(),R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","STARTED"),unresolved);R8NativeGuardLowering.require(b,binary(b,"OR",eq(b,outcomeTag,b.literal(COMPLETED)),binary(b,"OR",eq(b,outcomeTag,b.literal(KNOWN_ERROR)),eq(b,outcomeTag,b.literal(PARTIAL)))),unresolved);R8NativeGuardLowering.require(b,not(b,eq(b,f.continuationToken(),f.originalToken())),unresolved);Reg retired=b.literal(0);for(String state:List.of("MOVED","INVALIDATED","CLOSED"))retired=binary(b,"OR",retired,eq(b,f.originalState(),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE",state))));R8NativeGuardLowering.require(b,retired,unresolved);b.jump(verify);
        b.mark(verify);R8NativeGuardLowering.require(b,not(b,eq(b,outcomeTag,b.literal(UNKNOWN))),unresolved);Reg directory=directory(b,caller,unresolved),gate=directoryLock(b,directory);acquire(b,gate);Reg descriptor=valueDescriptor(b,directory,f.continuationToken(),"effect_token",b.literal(plan.context().registry().type(plan.context().binding().tokenType().id())),bad),payload=fixedPayload(b,directory,descriptor,"EFFECT_TOKEN_PAYLOAD",bad);equal(b,field(b,descriptor,"DescriptorHeader","owner_actor_id"),root.actor(),bad);equal(b,field(b,descriptor,"DescriptorHeader","scope_id"),f.actorScope(),bad);equal(b,field(b,payload,"EffectTokenPayload","domain"),f.domain(),bad);
        Label successorPayload=b.label("service-successor-token-payload"),passed=b.label("service-token-payload-verified");b.branchZero(eq(b,f.continuation(),b.literal(ORIGINAL)),successorPayload);equal(b,field(b,payload,"EffectTokenPayload","sequence"),f.originalSequence(),bad);equal(b,field(b,payload,"EffectTokenPayload","predecessor"),f.originalPredecessor(),bad);b.jump(passed);b.mark(successorPayload);equal(b,field(b,payload,"EffectTokenPayload","sequence"),checkedAdd(b,f.originalSequence(),b.literal(1),bad),bad);equal(b,field(b,payload,"EffectTokenPayload","predecessor"),f.effectEventId(),bad);b.mark(passed);release(b,gate);b.literal(result,0);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);
        b.mark(closed);constant(b,f.continuationToken(),0,unresolved);R8NativeGuardLowering.require(b,not(b,eq(b,f.originalState(),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE")))),unresolved);b.literal(result,1);b.jump(done);b.mark(done);return result;
    }
    private static void present(Context c,ContentRef ref){require(ref!=null&&ref.present(),"Actual native effect terminal observer registration unavailable");c.store().verifyPresent(ref);}
    private static AicException unavailable(String text){return new AicException("E_ENFORCEMENT_UNAVAILABLE",text);}
    private static void require(boolean condition,String text){if(!condition)throw unavailable(text);}
}
