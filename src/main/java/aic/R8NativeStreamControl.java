package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Native stream cursor, bounded buffer drain, and exact owning-handle close transitions. */
final class R8NativeStreamControl {
    private static final Set<String> SERVICES=Set.of("io.stream.seek","io.stream.flush","io.handle.close");
    static boolean supports(String service){return SERVICES.contains(service);}
    static final class BoundProvider {
        final R8NativeServiceLowering.SelectedRecipe recipe;
        final R8ServiceDomain.Binding binding;
        final ContentRef reference;
        final List<Map<String,Object>> endpoints;
        BoundProvider(R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef reference,List<Map<String,Object>> endpoints){
            this.recipe=recipe;this.binding=binding;this.reference=reference;this.endpoints=List.copyOf(endpoints);
        }
    }
    static BoundProvider bind(R8EvidenceStore store,R8Budget.Profile budget,R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef provider){
        if(!supports(recipe.serviceId())||!recipe.serviceId().equals(binding.serviceId())||!recipe.route().equals("OWNED_STREAM_ROUTE"))throw invalid("Exact owning stream control route required");
        var selected=R8StandardServiceRoute.verify(store,budget,binding,recipe.target());store.verifyPresent(provider);var proof=store.readJson(provider);
        if(!selected.reference().equals(recipe.recipeRef())||!"NativeStreamControlProvider/1".equals(proof.get("kind"))||!recipe.serviceId().equals(proof.get("service_id"))||!recipe.target().id.equals(proof.get("target"))||!recipe.recipeRef().wire().equals(proof.get("selected_route_ref")))throw invalid("Actual owning stream control provider differs");
        var endpoints=Json.array(selected.document().get("selected_endpoints")).stream().map(Json::object).toList();if(endpoints.isEmpty()||!endpoints.equals(proof.get("native_endpoints")))throw invalid("Exact selected stream control endpoints required");
        for(String field:List.of("actual_guard_ref","owning_generation_ref","serialized_cursor_ref","pending_buffer_ref","reservation_plan_ref","token_plan_ref","endpoint_observer_ref","retirement_observer_ref","terminal_observer_ref"))store.verifyPresent(ContentRef.read(proof.get(field)));
        return new BoundProvider(recipe,binding,provider,endpoints);
    }
    record Request(Environment environment,ValueShape handle,ValueShape effect,ValueShape displacement,ValueShape origin){Request{for(Object value:List.of(environment,handle,effect))Objects.requireNonNull(value);}}
    /** An actual exclusive logical operation reservation; the queue slice remains stable until settlement. */
    record Admission(Reg handle,Reg generation,Reg actor,Reg scope,Reg token,Reg reservation,Reg serialized,Reg seekable,Reg cursor,Reg pendingAddress,Reg pendingExtent,Reg pendingCount,Reg pendingCharge,Reg maxChunk,Reg maxDispatches){
        Admission{for(Reg r:List.of(handle,generation,actor,scope,token,reservation,serialized,seekable,cursor,pendingAddress,pendingExtent,pendingCount,pendingCharge,maxChunk,maxDispatches))Objects.requireNonNull(r);}
    }
    /** disposition 0 observed success, 1 known error/state, 2 uncertain. A successful seek has a nonnegative resulting position. */
    record Seek(Reg disposition,Reg positionKnown,Reg position,Reg originBaseKnown,Reg originBase,Reg nativeCode,Reg observation){
        Seek{for(Reg r:List.of(disposition,positionKnown,position,originBaseKnown,originBase,nativeCode,observation))Objects.requireNonNull(r);}
    }
    /** Actual one accepted write prefix, with status and independent native observation. */
    record Drain(Reg disposition,Reg countKnown,Reg count,Reg nativeCode,Reg observation){Drain{for(Reg r:List.of(disposition,countKnown,count,nativeCode,observation))Objects.requireNonNull(r);}}
    /** closeState follows ObservedState: 0 known not closed, 1 confirmed closed, 2 unknown. */
    record Close(Reg disposition,Reg closeState,Reg nativeCode,Reg observation){Close{for(Reg r:List.of(disposition,closeState,nativeCode,observation))Objects.requireNonNull(r);}}
    /** Provider supplies the exact D10 settlement, with the observed state fields independently matched below. */
    record Terminal(Reg completion,Reg observation,Reg errorCode,Reg positionKnown,Reg position,Reg flushState,Reg deliveredKnown,Reg delivered,Reg closeState){
        Terminal{for(Reg r:List.of(completion,observation,errorCode,positionKnown,position,flushState,deliveredKnown,delivered,closeState))Objects.requireNonNull(r);}
    }
    interface Runtime {
        BoundProvider provider();
        Admission admit(R8WordBuilder b,Request request,Label denied,Label unknown);
        /** zero started, one confirmed not started, other uncertain */
        Reg start(R8WordBuilder b,Request request,Admission admission);
        Seek seekOnce(R8WordBuilder b,Request request,Admission admission,Reg signedDisplacement,Reg origin);
        Reg commitCursor(R8WordBuilder b,Request request,Admission admission,Seek actual);
        Drain drainChunk(R8WordBuilder b,Request request,Admission admission,Reg queueOffset,Reg count,Reg ordinal);
        /** Confirm actual accepted bytes and remove only that prefix from the protected pending queue. */
        Reg commitPrefix(R8WordBuilder b,Request request,Admission admission,Drain actual,Reg prior,Reg confirmed);
        Close closeOnce(R8WordBuilder b,Request request,Admission admission);
        /** Only actual observed closed state permits consuming the handle generation and all aliases. */
        Reg commitClose(R8WordBuilder b,Request request,Admission admission,Close actual);
        Terminal finish(R8WordBuilder b,Request request,Admission admission,Reg disposition,Reg nativeCode,Reg positionKnown,Reg position,Reg flushState,Reg deliveredKnown,Reg delivered,Reg closeState,Reg endpointStarts);
        Reg settleVerified(R8WordBuilder b,Request request,Admission admission,Terminal actual);
        Terminal reject(R8WordBuilder b,Request request,boolean unknown);
        Terminal unknown(R8WordBuilder b,Request request,Admission admission,Reg positionKnown,Reg position,Reg delivered,Reg closeState,Reg endpointStarts);
    }
    private R8NativeStreamControl(){}

    private static Reg signedOffset(R8WordBuilder b,Reg base,Reg displacement,Label fail){
        atMost(b,base,b.literal(Long.MAX_VALUE),fail);Reg result=b.fresh("stream-checked-position");Label negative=b.label("stream-negative-displacement"),done=b.label("stream-position-checked");
        b.branchZero(ult(b,displacement,b.literal(Long.MIN_VALUE)),negative);b.move(result,checkedAdd(b,base,displacement,fail));atMost(b,result,b.literal(Long.MAX_VALUE),fail);b.jump(done);
        b.mark(negative);Reg magnitude=binary(b,"SUB",b.literal(0),displacement);b.move(result,checkedSubtract(b,base,magnitude,fail));b.mark(done);return result;
    }
    private static void copy(R8WordBuilder b,List<Reg> results,Terminal terminal){
        var actual=List.of(terminal.completion(),terminal.observation(),terminal.errorCode(),terminal.positionKnown(),terminal.position(),terminal.flushState(),terminal.deliveredKnown(),terminal.delivered(),terminal.closeState());
        for(int i=0;i<results.size();i++)b.move(results.get(i),actual.get(i));
    }
    static Terminal emit(R8WordBuilder b,Runtime runtime,Request request){
        BoundProvider provider=Objects.requireNonNull(runtime.provider());String service=provider.recipe.serviceId();boolean seek=service.equals("io.stream.seek"),close=service.equals("io.handle.close");
        if(provider.recipe.target()!=b.target()||!request.handle().type().equals(provider.binding.authorityType())||!request.effect().type().equals(provider.binding.tokenType())||(seek?(request.displacement()==null||request.origin()==null):(request.displacement()!=null||request.origin()!=null)))throw invalid("Exact owning stream control operands required");
        Label denied=b.label("stream-control-denied"),preUnknown=b.label("stream-control-admission-unknown"),unknown=b.label("stream-control-unknown"),finish=b.label("stream-control-finish"),done=b.label("stream-control-done");
        List<Reg> results=java.util.stream.IntStream.range(0,9).mapToObj(i->b.fresh("stream-control-result-"+i)).toList();
        Reg disposition=b.fresh("stream-disposition"),nativeCode=b.fresh("stream-native-error"),positionKnown=b.fresh("stream-position-known"),position=b.fresh("stream-position"),flushState=b.fresh("stream-flush-state"),deliveredKnown=b.fresh("stream-delivered-known"),delivered=b.fresh("stream-delivered"),closeState=b.fresh("stream-close-state"),starts=b.fresh("stream-endpoint-starts");
        for(Reg r:List.of(disposition,nativeCode,positionKnown,position,flushState,deliveredKnown,delivered,closeState,starts))b.literal(r,0);
        Admission a=runtime.admit(b,request,denied,preUnknown);Environment env=request.environment();equal(b,a.handle(),request.handle().single(),denied);equal(b,a.token(),request.effect().single(),denied);equal(b,a.actor(),env.actor(),denied);equal(b,a.scope(),env.scope(),denied);nonzero(b,a.generation(),denied);nonzero(b,a.reservation(),denied);nonzero(b,a.serialized(),denied);atMost(b,a.pendingCount(),a.pendingExtent(),denied);
        Reg origin=null,displacement=null;Reg expectedBase=null;
        if(seek){
            constant(b,a.seekable(),1,denied);origin=request.origin().word(0,8);displacement=request.displacement().single();atMost(b,origin,b.literal(2),denied);expectedBase=b.fresh("stream-expected-origin-base");
            Label current=b.label("stream-seek-current"),end=b.label("stream-seek-end"),ready=b.label("stream-seek-admitted");b.branchZero(eq(b,origin,b.literal(0)),current);b.literal(expectedBase,0);signedOffset(b,expectedBase,displacement,denied);b.jump(ready);
            b.mark(current);b.branchZero(eq(b,origin,b.literal(1)),end);b.move(expectedBase,a.cursor());signedOffset(b,expectedBase,displacement,denied);b.jump(ready);b.mark(end);b.literal(expectedBase,0);b.mark(ready);
        }else{
            Label empty=b.label("stream-no-queued-bytes");b.branchZero(a.pendingCount(),empty);pointer(b,a.pendingAddress(),1,denied);checkedAdd(b,a.pendingAddress(),a.pendingExtent(),denied);nonzero(b,a.pendingCharge(),denied);nonzero(b,a.maxChunk(),denied);nonzero(b,a.maxDispatches(),denied);b.mark(empty);
        }
        Reg started=runtime.start(b,request,a);Label actualStart=b.label("stream-control-started");b.branchZero(started,actualStart);b.branchZero(eq(b,started,b.literal(1)),unknown);b.jump(denied);b.mark(actualStart);
        if(seek){
            b.literal(starts,1);Seek actual=runtime.seekOnce(b,request,a,displacement,origin);atMost(b,actual.disposition(),b.literal(2),unknown);nonzero(b,actual.observation(),unknown);b.branchZero(not(b,eq(b,actual.disposition(),b.literal(2))),unknown);atMost(b,actual.positionKnown(),b.literal(1),unknown);atMost(b,actual.originBaseKnown(),b.literal(1),unknown);
            Label positionAbsent=b.label("stream-seek-position-unobserved"),seekObserved=b.label("stream-seek-observed"),baseObserved=b.label("stream-seek-base-observed");b.branchZero(actual.positionKnown(),positionAbsent);atMost(b,actual.position(),b.literal(Long.MAX_VALUE),unknown);
            b.branchZero(eq(b,actual.disposition(),b.literal(0)),baseObserved);constant(b,actual.originBaseKnown(),1,unknown);Label endOrigin=b.label("stream-seek-actual-end");b.branchZero(not(b,eq(b,origin,b.literal(2))),endOrigin);equal(b,actual.originBase(),expectedBase,unknown);b.mark(endOrigin);equal(b,actual.position(),signedOffset(b,actual.originBase(),displacement,unknown),unknown);
            b.mark(baseObserved);constant(b,runtime.commitCursor(b,request,a,actual),0,unknown);b.literal(positionKnown,1);b.move(position,actual.position());b.jump(seekObserved);b.mark(positionAbsent);nonzero(b,actual.disposition(),unknown);b.mark(seekObserved);
            b.move(disposition,actual.disposition());b.move(nativeCode,actual.nativeCode());b.jump(finish);
        }else{
            b.literal(deliveredKnown,1);Label loop=b.label("stream-drain-loop"),drained=b.label("stream-drained"),drainIncomplete=b.label("stream-drain-incomplete"),drainLimited=b.label("stream-drain-budget-exhausted"),chunkReady=b.label("stream-drain-chunk-ready");b.mark(loop);
            Reg remaining=checkedSubtract(b,a.pendingCount(),delivered,unknown);b.branchZero(remaining,drained);b.branchZero(ult(b,starts,a.maxDispatches()),drainLimited);
            Reg chunk=b.fresh("stream-drain-chunk");b.move(chunk,a.maxChunk());b.branchZero(ult(b,remaining,a.maxChunk()),chunkReady);b.move(chunk,remaining);b.mark(chunkReady);b.move(starts,checkedAdd(b,starts,b.literal(1),unknown));
            Drain actual=runtime.drainChunk(b,request,a,delivered,chunk,starts);atMost(b,actual.disposition(),b.literal(2),unknown);nonzero(b,actual.observation(),unknown);b.branchZero(not(b,eq(b,actual.disposition(),b.literal(2))),unknown);constant(b,actual.countKnown(),1,unknown);atMost(b,actual.count(),chunk,unknown);Reg next=checkedAdd(b,delivered,actual.count(),unknown);atMost(b,next,a.pendingCount(),unknown);
            constant(b,runtime.commitPrefix(b,request,a,actual,delivered,next),0,unknown);b.move(delivered,next);b.move(nativeCode,actual.nativeCode());b.branchZero(eq(b,actual.disposition(),b.literal(0)),drainIncomplete);b.branchZero(actual.count(),drainIncomplete);b.jump(loop);
            b.mark(drainLimited);b.literal(disposition,3);b.literal(nativeCode,0);b.jump(finish);b.mark(drainIncomplete);b.literal(disposition,1);b.jump(finish);b.mark(drained);b.literal(flushState,1);
            if(close){
                b.move(starts,checkedAdd(b,starts,b.literal(1),unknown));Close actualClose=runtime.closeOnce(b,request,a);atMost(b,actualClose.disposition(),b.literal(2),unknown);atMost(b,actualClose.closeState(),b.literal(2),unknown);nonzero(b,actualClose.observation(),unknown);b.move(closeState,actualClose.closeState());b.branchZero(not(b,eq(b,actualClose.disposition(),b.literal(2))),unknown);b.branchZero(not(b,eq(b,closeState,b.literal(2))),unknown);
                Label open=b.label("stream-confirmed-not-closed"),closeObserved=b.label("stream-close-observed");b.branchZero(closeState,open);constant(b,runtime.commitClose(b,request,a,actualClose),0,unknown);b.jump(closeObserved);b.mark(open);nonzero(b,actualClose.disposition(),unknown);b.mark(closeObserved);b.move(disposition,actualClose.disposition());b.move(nativeCode,actualClose.nativeCode());
            }b.jump(finish);
        }
        b.mark(finish);Terminal actual=runtime.finish(b,request,a,disposition,nativeCode,positionKnown,position,flushState,deliveredKnown,delivered,closeState,starts);nonzero(b,actual.observation(),unknown);atMost(b,actual.completion(),b.literal(2),unknown);Label failedTerminal=b.label("stream-known-failure"),checkedTerminal=b.label("stream-known-terminal");b.branchZero(disposition,checkedTerminal);nonzero(b,actual.completion(),unknown);b.jump(failedTerminal);b.mark(checkedTerminal);constant(b,actual.completion(),0,unknown);b.mark(failedTerminal);equal(b,actual.positionKnown(),positionKnown,unknown);equal(b,actual.position(),position,unknown);equal(b,actual.flushState(),flushState,unknown);equal(b,actual.deliveredKnown(),deliveredKnown,unknown);equal(b,actual.delivered(),delivered,unknown);equal(b,actual.closeState(),closeState,unknown);constant(b,runtime.settleVerified(b,request,a,actual),0,unknown);copy(b,results,actual);b.jump(done);
        b.mark(denied);copy(b,results,runtime.reject(b,request,false));b.jump(done);b.mark(preUnknown);copy(b,results,runtime.reject(b,request,true));b.jump(done);
        b.mark(unknown);copy(b,results,runtime.unknown(b,request,a,positionKnown,position,delivered,closeState,starts));b.jump(done);b.mark(done);
        return new Terminal(results.get(0),results.get(1),results.get(2),results.get(3),results.get(4),results.get(5),results.get(6),results.get(7),results.get(8));
    }
}
