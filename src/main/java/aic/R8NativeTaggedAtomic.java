package aic;

import aic.R8MachineIR.Imm;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Mem;
import aic.R8MachineIR.Reg;
import aic.R8NativeAtomicLowering.WordBits;
import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Physical carrier operations for the conditionally admitted DP12 tagged native route. */
final class R8NativeTaggedAtomic {
    private static final String SLOT="TaggedEventSlot";
    private static final long PREPARED=1,STARTED=2,KNOWN=3;

    record Storage(Reg carrier,Reg base,Reg extent,Reg charge,Reg actors,Reg slotsPerActor,
                   Reg actorSlot,Reg slotOrdinal,Reg actorId,Reg actorGeneration,Reg event,Reg sourceSite,
                   Reg location,Reg generation,Reg initialEvent,Reg ownSlot) {
        Storage { for(Reg value:List.of(carrier,base,extent,charge,actors,slotsPerActor,actorSlot,slotOrdinal,
                actorId,actorGeneration,event,sourceSite,location,generation,initialEvent,ownSlot))Objects.requireNonNull(value); }
    }
    record Observed(Reg priorCarrier,Reg priorRaw,Reg priorTag,Reg priorModification,Reg publishedTag,
                    Reg newRaw,Reg success,Reg modified,Reg ownSlot) {}
    /** Actual charged carrier and immutable tag index retained until independently observed scope retirement. */
    record RetirementStorage(Reg carrier,Reg base,Reg extent,Reg charge,Reg actors,Reg slotsPerActor,Reg location,Reg generation,
                             Reg initialEvent,Reg nativeCarrierPlan){
        RetirementStorage{for(Reg value:List.of(carrier,base,extent,charge,actors,slotsPerActor,location,generation,initialEvent,nativeCarrierPlan))Objects.requireNonNull(value);}
    }
    record RetirementValue(Reg raw,Reg event){}

    /** The guard and complete observation authority must themselves satisfy the admitted progress proof. */
    interface Relations {
        void guard(R8WordBuilder b,Storage storage,R8AtomicDomain.Binding accepted,Reg descriptor,Label denied);
        void observe(R8WordBuilder b,Storage storage,R8AtomicDomain.Binding accepted,Observed actual,Label unresolved);
    }
    record Binding(Storage storage,R8AtomicDomain.NativeProof proof,Relations relations) {
        Binding { Objects.requireNonNull(storage);Objects.requireNonNull(proof);Objects.requireNonNull(relations); }
    }
    record FenceReservation(Reg eventId,Reg reservation,Reg oldToken,Reg successorToken){FenceReservation{for(Reg r:List.of(eventId,reservation,oldToken,successorToken))Objects.requireNonNull(r);}}
    interface FenceTrace {
        FenceReservation prepare(R8WordBuilder b,R8AtomicDomain.Binding accepted,Reg token,Label denied,Label unknown);
        /** Actual nonblocking typed fence/SC relation observation. Retain the started event on failure. */
        Reg observe(R8WordBuilder b,R8AtomicDomain.Binding accepted,FenceReservation actual);
        void unknown(R8WordBuilder b,R8AtomicDomain.Binding accepted,FenceReservation actual);
    }
    record FenceBinding(R8AtomicDomain.NativeProof proof,Reg actorId,Reg actorGeneration,Reg sourceSite,FenceTrace trace){FenceBinding{for(Object value:List.of(proof,actorId,actorGeneration,sourceSite,trace))Objects.requireNonNull(value);}}
    private R8NativeTaggedAtomic(){}

    private static Imm bit(int value){return new Imm(BigInteger.valueOf(value),1,"UNSIGNED");}
    private static Mem carrier(Reg address){return new Mem(address.register(),null,1,BigInteger.ZERO,64,8,"HEAP","BASE_ONLY");}
    private static boolean x86(R8WordBuilder b){return switch(b.target()){case T_LX,T_WX,T_MX->true;default->false;};}
    private static boolean arm(R8WordBuilder b){return switch(b.target()){case T_LA,T_WA,T_MA->true;default->false;};}

    private static Reg loadCarrier(R8WordBuilder b,Reg address){
        if(x86(b))return loadWord(b,address,0);
        Reg old=b.fresh("tagged-carrier-load");
        if(arm(b))b.direct("ldar",Map.of("width64",bit(1),"address",carrier(address),"rt",old));
        else b.direct("lr.d",Map.of("rd",old,"address",carrier(address),"aq",bit(1),"rl",bit(0)));
        return old;
    }
    private static Reg swapCarrier(R8WordBuilder b,Reg address,Reg value){
        Reg old=b.fresh("tagged-swap-old");
        if(x86(b)){
            b.move(old,value);b.direct("atomic.xchg/64",Map.of("location",carrier(address),"value",old));
        }else if(arm(b)){
            Reg status=b.fresh("tagged-exclusive-status");Label retry=b.label("tagged-swap-retry");b.mark(retry);
            b.direct("ldaxr",Map.of("width64",bit(1),"address",carrier(address),"rt",old));
            b.direct("stlxr",Map.of("width64",bit(1),"address",carrier(address),"rt",value,"rs",b.view(status,32)));
            b.branchZero(eq(b,status,b.literal(0)),retry);
        }else b.direct("amoswap.d",Map.of("rd",old,"address",carrier(address),"aq",bit(1),"rl",bit(1),"rs2",value));
        return old;
    }
    private static Reg pack(R8WordBuilder b,Reg tag,Reg raw,int width,long mask){return binary(b,"OR",binary(b,"SHL",tag,b.literal(width)),and(b,raw,b.literal(mask)));}
    private static Reg tag(R8WordBuilder b,Reg carrier,int width){return binary(b,"LSHR",carrier,b.literal(width));}
    private static Reg multiplyExact(R8WordBuilder b,Reg a,Reg c,Label bad){
        Reg lowMask=b.literal(0xffffffffL),shift=b.literal(32);Reg a0=and(b,a,lowMask),a1=binary(b,"LSHR",a,shift),c0=and(b,c,lowMask),c1=binary(b,"LSHR",c,shift);
        constant(b,binary(b,"MULLO",a1,c1),0,bad);Reg lo=binary(b,"MULLO",a0,c0),cross=checkedAdd(b,binary(b,"MULLO",a1,c0),binary(b,"MULLO",a0,c1),bad);
        Reg high=checkedAdd(b,cross,binary(b,"LSHR",lo,shift),bad);atMost(b,high,lowMask,bad);return binary(b,"MULLO",a,c);
    }
    private static Reg slot(R8WordBuilder b,Storage s,Reg tag,Label bad){
        nonzero(b,tag,bad);Reg index=checkedSubtract(b,tag,b.literal(1),bad),offset=checkedMultiply(b,index,R8NativeSidecars.stride(SLOT),bad);
        atMost(b,b.literal(R8NativeSidecars.stride(SLOT)),checkedSubtract(b,s.extent(),offset,bad),bad);return checkedAdd(b,s.base(),offset,bad);
    }
    private static Reg prepare(R8WordBuilder b,Storage s,int width,Label bad){
        pointer(b,s.carrier(),8,bad);pointer(b,s.base(),8,bad);nonzero(b,s.charge(),bad);nonzero(b,s.actors(),bad);nonzero(b,s.slotsPerActor(),bad);
        nonzero(b,s.actorId(),bad);nonzero(b,s.actorGeneration(),bad);nonzero(b,s.event(),bad);nonzero(b,s.sourceSite(),bad);nonzero(b,s.location(),bad);nonzero(b,s.generation(),bad);nonzero(b,s.initialEvent(),bad);
        require(b,ult(b,s.actorSlot(),s.actors()),bad);require(b,ult(b,s.slotOrdinal(),s.slotsPerActor()),bad);
        Reg count=multiplyExact(b,s.actors(),s.slotsPerActor(),bad);atMost(b,count,b.literal(BigInteger.ONE.shiftLeft(64-width).subtract(BigInteger.ONE)),bad);
        equal(b,s.extent(),checkedMultiply(b,count,R8NativeSidecars.stride(SLOT),bad),bad);checkedAdd(b,s.base(),s.extent(),bad);
        Reg ownTag=checkedAdd(b,checkedAdd(b,multiplyExact(b,s.actorSlot(),s.slotsPerActor(),bad),s.slotOrdinal(),bad),b.literal(1),bad);
        Reg row=slot(b,s,ownTag,bad);equal(b,row,s.ownSlot(),bad);expectedField(b,row,SLOT,"observed_state",PREPARED,bad);
        for(var value:List.of(Map.entry("tag",ownTag),Map.entry("actor_slot",s.actorSlot()),Map.entry("actor_generation",s.actorGeneration()),Map.entry("semantic_event_id",s.event()),
                Map.entry("source_site",s.sourceSite()),Map.entry("location_id",s.location()),Map.entry("location_generation",s.generation())))equal(b,field(b,row,SLOT,value.getKey()),value.getValue(),bad);
        for(String name:List.of("actual_predecessor","observed_raw","new_raw"))expectedField(b,row,SLOT,name,0,bad);
        return ownTag;
    }
    private static Reg previous(R8WordBuilder b,Storage s,Reg actualTag,Reg ownTag,Label unresolved){
        Reg result=b.fresh("tagged-actual-predecessor");Label initial=b.label("tagged-initial-predecessor"),done=b.label("tagged-predecessor-resolved");b.branchZero(actualTag,initial);
        constant(b,eq(b,actualTag,ownTag),0,unresolved);Reg row=slot(b,s,actualTag,unresolved);
        equal(b,field(b,row,SLOT,"tag"),actualTag,unresolved);equal(b,field(b,row,SLOT,"location_id"),s.location(),unresolved);equal(b,field(b,row,SLOT,"location_generation"),s.generation(),unresolved);
        // STARTED is observable because immutable identity was published before the actual modification.
        Reg state=field(b,row,SLOT,"observed_state");require(b,binary(b,"OR",eq(b,state,b.literal(STARTED)),eq(b,state,b.literal(KNOWN))),unresolved);
        Reg event=field(b,row,SLOT,"semantic_event_id");nonzero(b,event,unresolved);b.move(result,event);b.jump(done);
        b.mark(initial);b.move(result,s.initialEvent());b.mark(done);return result;
    }

    /** Actual final tag determines the modification identity; caller has already stopped admitted users and holds the atomic gate. */
    static RetirementValue retirementValue(R8WordBuilder b,RetirementStorage s,Reg width,Reg location,Reg generation,Label invalid){
        pointer(b,s.carrier(),8,invalid);pointer(b,s.base(),8,invalid);nonzero(b,s.charge(),invalid);nonzero(b,s.nativeCarrierPlan(),invalid);
        nonzero(b,s.actors(),invalid);nonzero(b,s.slotsPerActor(),invalid);nonzero(b,s.initialEvent(),invalid);
        equal(b,s.location(),location,invalid);equal(b,s.generation(),generation,invalid);
        require(b,binary(b,"OR",eq(b,width,b.literal(8)),binary(b,"OR",eq(b,width,b.literal(16)),eq(b,width,b.literal(32)))),invalid);
        Reg count=multiplyExact(b,s.actors(),s.slotsPerActor(),invalid);
        equal(b,s.extent(),checkedMultiply(b,count,R8NativeSidecars.stride(SLOT),invalid),invalid);checkedAdd(b,s.base(),s.extent(),invalid);
        Reg carrier=loadCarrier(b,s.carrier()),mask=sub(b,binary(b,"SHL",b.literal(1),width),b.literal(1)),raw=and(b,carrier,mask),
                tag=binary(b,"LSHR",carrier,width),event=b.fresh();
        Label initial=b.label("tagged-retire-initial"),done=b.label("tagged-retire-final-event");b.branchZero(tag,initial);
        atMost(b,tag,count,invalid);Reg offset=checkedMultiply(b,checkedSubtract(b,tag,b.literal(1),invalid),R8NativeSidecars.stride(SLOT),invalid),row=checkedAdd(b,s.base(),offset,invalid);
        atMost(b,b.literal(R8NativeSidecars.stride(SLOT)),checkedSubtract(b,s.extent(),offset,invalid),invalid);
        equal(b,field(b,row,SLOT,"tag"),tag,invalid);equal(b,field(b,row,SLOT,"location_id"),location,invalid);equal(b,field(b,row,SLOT,"location_generation"),generation,invalid);
        expectedField(b,row,SLOT,"observed_state",KNOWN,invalid);equal(b,field(b,row,SLOT,"new_raw"),raw,invalid);
        b.move(event,field(b,row,SLOT,"semantic_event_id"));nonzero(b,event,invalid);b.jump(done);
        b.mark(initial);b.move(event,s.initialEvent());b.mark(done);return new RetirementValue(raw,event);
    }

    static R8NativeAtomicLowering.Result emit(R8WordBuilder b,R8AtomicDomain.Binding admitted,Binding binding,Reg descriptor,WordBits operand,WordBits expected,Label unresolved){
        var request=admitted.request();if(admitted.managed()||request.fence()||request.graph().target()!=b.target()||binding.proof()!=admitted.nativeProof()||!Objects.equals(binding.proof().physicalCarrierBits(),64))throw invalid("Exact admitted native tagged carrier proof required");
        int width=request.width().intValueExact();if(!List.of(8,16,32).contains(width))throw invalid("No adopted tagged carrier for this logical width");
        String opcode=request.operation();boolean load=opcode.equals("atomic.load"),store=opcode.equals("atomic.store"),exchange=opcode.equals("atomic.exchange"),cas=request.cas();
        if(request.writes()&&(operand==null||operand.width()!=width)||cas&&(expected==null||expected.width()!=width))throw invalid("Exact tagged scalar operand geometry required");
        long mask=(1L<<width)-1;Storage s=binding.storage();Label denied=b.label("tagged-prestart-denied"),unknown=b.label("tagged-observation-unresolved"),done=b.label("tagged-complete");
        binding.relations().guard(b,s,admitted,descriptor,denied);Reg ownTag=prepare(b,s,width,denied);
        setField(b,s.ownSlot(),SLOT,"observed_state",b.literal(STARTED));physicalFence(b);
        Reg observed=b.fresh("tagged-observed-carrier"),newRaw=b.fresh("tagged-new-raw"),modified=b.fresh("tagged-modified"),success=b.fresh("tagged-cas-result");b.literal(newRaw,0);b.literal(modified,0);b.literal(success,0);
        if(load)b.move(observed,loadCarrier(b,s.carrier()));
        else if(store||exchange){b.move(newRaw,and(b,operand.low(),b.literal(mask)));b.move(observed,swapCarrier(b,s.carrier(),pack(b,ownTag,newRaw,width,mask)));b.literal(modified,1);b.literal(success,1);}
        else{
            Label retry=b.label("tagged-compare-retry"),noChange=b.label("tagged-no-modification"),observedDone=b.label("tagged-compare-observed");b.mark(retry);
            b.move(observed,loadCarrier(b,s.carrier()));Reg raw=and(b,observed,b.literal(mask));
            if(cas)b.branchZero(eq(b,raw,and(b,expected.low(),b.literal(mask))),noChange);
            String primitive=switch(opcode){case "atomic.fetch_add"->"ADD";case "atomic.fetch_sub"->"SUB";case "atomic.fetch_and"->"AND";case "atomic.fetch_or"->"OR";case "atomic.fetch_xor"->"XOR";case "atomic.cas.strong","atomic.cas.weak"->null;default->throw invalid("Unknown native tagged operation");};
            b.move(newRaw,and(b,primitive==null?operand.low():binary(b,primitive,raw,operand.low()),b.literal(mask)));
            Reg won=compareExchange(b,s.carrier(),observed,pack(b,ownTag,newRaw,width,mask));b.branchZero(won,opcode.equals("atomic.cas.weak")?noChange:retry);b.literal(modified,1);b.literal(success,1);b.jump(observedDone);
            if(cas){b.mark(noChange);b.literal(newRaw,0);}b.mark(observedDone);
        }
        Reg priorRaw=and(b,observed,b.literal(mask)),priorTag=tag(b,observed,width),previous=previous(b,s,priorTag,ownTag,unknown),published=binary(b,"MULLO",ownTag,modified);
        setField(b,s.ownSlot(),SLOT,"actual_predecessor",priorTag);setField(b,s.ownSlot(),SLOT,"observed_raw",priorRaw);setField(b,s.ownSlot(),SLOT,"new_raw",newRaw);
        binding.relations().observe(b,s,admitted,new Observed(observed,priorRaw,priorTag,previous,published,newRaw,success,modified,s.ownSlot()),unknown);
        physicalFence(b);setField(b,s.ownSlot(),SLOT,"observed_state",b.literal(KNOWN));b.jump(done);
        b.mark(unknown);setField(b,s.ownSlot(),SLOT,"observed_state",b.literal(4));physicalFence(b);b.jump(unresolved);
        b.mark(denied);b.status(3);b.mark(done);
        return new R8NativeAtomicLowering.Result(store?null:new WordBits(priorRaw,null,width),cas?success:null);
    }
    static Reg fence(R8WordBuilder b,R8AtomicDomain.Binding admitted,FenceBinding binding,Reg token,Label unresolved){
        var request=admitted.request();if(admitted.managed()||!request.fence()||request.graph().target()!=b.target()||binding.proof()!=admitted.nativeProof()||binding.proof().physicalCarrierBits()!=null)throw invalid("Exact admitted native fence proof required");
        Label denied=b.label("native-fence-not-started"),unknown=b.label("native-fence-observation-unknown"),done=b.label("native-fence-observed");
        FenceReservation actual=binding.trace().prepare(b,admitted,token,denied,unresolved);nonzero(b,actual.eventId(),denied);nonzero(b,actual.reservation(),denied);equal(b,actual.oldToken(),token,denied);nonzero(b,actual.successorToken(),denied);
        physicalFence(b);constant(b,binding.trace().observe(b,admitted,actual),0,unknown);b.jump(done);
        b.mark(unknown);binding.trace().unknown(b,admitted,actual);b.jump(unresolved);b.mark(denied);b.status(3);b.mark(done);return actual.successorToken();
    }
}
