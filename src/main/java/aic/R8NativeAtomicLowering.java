package aic;

import aic.R8MachineIR.Reg;
import aic.R8MachineIR.Label;
import aic.R8NativeGuardLowering.Access;
import aic.R8NativeGuardLowering.Reference;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeGuardLowering.Table;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Actual managed-gate atomic byte operations, distinct from the optional tagged-native route. */
final class R8NativeAtomicLowering {
    record WordBits(Reg low,Reg high,int width){WordBits{Objects.requireNonNull(low);if(width<=0||width>128||width>64&&high==null)throw invalid("Exact atomic bit extent required");}}
    record Result(WordBits old,Reg succeeded){}
    record Binding(NativeContext context,Reg gate,Reg actor,Reg scope,Reg referenceTypeIndex,Reg pointeeTypeIndex,Reg locationScope,
                   int width,long alignment,String order,String failureOrder){
        Binding{Objects.requireNonNull(context);Objects.requireNonNull(gate);Objects.requireNonNull(actor);Objects.requireNonNull(scope);Objects.requireNonNull(order);}
    }
    record Receipt(Reg eventId,Reg reservation,Reg sourceSite){Receipt{Objects.requireNonNull(eventId);Objects.requireNonNull(reservation);Objects.requireNonNull(sourceSite);}}
    interface PreparedObservation {}
    /** Actual protected native trace producer. It reserves before either lock and commits actual RF/MO/SC observations under the gate. */
    interface Trace {
        Receipt reserve(R8WordBuilder builder,Binding binding,String operation,Label rejected,Label invalid);
        void initialized(R8WordBuilder builder,Binding binding,Reg location,Reg actualPriorModification,WordBits old,Receipt receipt,Label invalid);
        PreparedObservation prepare(R8WordBuilder builder,Binding binding,String operation,Reg location,Reg predecessor,WordBits old,WordBits replacement,
                      boolean modified,Reg success,String effectiveOrder,Receipt receipt,Label unresolved);
        PreparedObservation prepareFence(R8WordBuilder builder,Binding binding,Receipt receipt,Label unresolved);
        /** Commit is emitted after the actual action; all fallible checks belong to prepare. */
        void commit(R8WordBuilder builder,PreparedObservation actual);
        void notStarted(R8WordBuilder builder,Binding binding,Receipt receipt);
        void unknown(R8WordBuilder builder,Binding binding,Receipt receipt);
    }
    private R8NativeAtomicLowering(){}

    private static long mask(int width){return width>=64?-1L:(1L<<width)-1L;}
    static Result emit(R8WordBuilder b,String op,Binding binding,Reg descriptor,WordBits operand,WordBits expected,Trace trace){
        Objects.requireNonNull(trace,"Actual native atomic trace producer required");
        if(op.equals("atomic.fence")){fence(b,binding,trace);return new Result(null,null);}
        if(!Set.of("atomic.load","atomic.store","atomic.exchange","atomic.cas.strong","atomic.cas.weak","atomic.fetch_add","atomic.fetch_sub","atomic.fetch_and","atomic.fetch_or","atomic.fetch_xor").contains(op))
            throw invalid("Unknown atomic native opcode");
        if(binding.width()<=0||binding.width()>128||binding.width()%8!=0||op.startsWith("atomic.fetch_")&&!Set.of(8,16,32,64,128).contains(binding.width()))throw invalid("Actual native atomic carrier geometry is outside its selected bit specialization");
        boolean load=op.equals("atomic.load"),store=op.equals("atomic.store"),cas=op.startsWith("atomic.cas.");
        if(!load&&(operand==null||operand.width()!=binding.width())||cas&&(expected==null||expected.width()!=binding.width()))throw invalid("Exact native atomic operands required");
        Label rejected=b.label("atomic-admission-denied"),invalidBefore=b.label("atomic-state-unknown-before"),invalidLocked=b.label("atomic-state-unknown"),observedUnknown=b.label("atomic-observed-unresolved"),done=b.label("atomic-done");
        Reg directory=directory(b,binding.context(),invalidBefore),directoryGate=directoryLock(b,directory);
        pointer(b,binding.gate(),4,invalidBefore);
        Receipt receipt=trace.reserve(b,binding,op,rejected,invalidBefore);nonzero(b,receipt.eventId(),invalidBefore);nonzero(b,receipt.reservation(),invalidBefore);
        acquire(b,binding.gate());acquire(b,directoryGate);
        Objects.requireNonNull(binding.referenceTypeIndex());Objects.requireNonNull(binding.pointeeTypeIndex());Objects.requireNonNull(binding.locationScope());
        Reference ref=reference(b,directory,descriptor,binding.referenceTypeIndex(),invalidLocked);
        Reg bytes=b.literal(binding.width()/8);
        Access access=access(b,directory,ref,binding.actor(),binding.scope(),bytes,binding.alignment(),!load,true,invalidLocked);
        initialized(b,directory,access,invalidLocked);
        Reg location=location(b,directory,ref,bytes,binding,invalidLocked);
        Reg predecessor=field(b,location,"AtomicLocationRecord","current_modification_id");nonzero(b,predecessor,invalidLocked);
        WordBits old=store?null:read(b,access.address(),binding.width());
        trace.initialized(b,binding,location,predecessor,old,receipt,store?invalidLocked:observedUnknown);
        Reg success=b.fresh();b.literal(success,1);
        WordBits replacement=load?null:operand;
        if(op.startsWith("atomic.fetch_"))replacement=fetch(b,op,old,operand);
        if(cas){
            Reg equal=eq(b,old.low(),and(b,expected.low(),b.literal(mask(binding.width()))));
            if(binding.width()>64)equal=and(b,equal,eq(b,old.high(),expected.high()));
            Label mismatch=b.label("atomic-cas-mismatch"),matched=b.label("atomic-cas-matched");
            b.branchZero(equal,mismatch);b.jump(matched);
            b.mark(mismatch);b.literal(success,0);
            PreparedObservation failed=trace.prepare(b,binding,op,location,predecessor,old,null,false,success,binding.failureOrder(),receipt,observedUnknown);
            if("SEQ_CST".equals(binding.failureOrder()))physicalFence(b);
            trace.commit(b,failed);
            release(b,directoryGate);release(b,binding.gate());b.jump(done);b.mark(matched);
        }
        PreparedObservation prepared=trace.prepare(b,binding,op,location,predecessor,old,replacement,!load,success,binding.order(),receipt,store?invalidLocked:observedUnknown);
        if(!load){
            write(b,access.address(),replacement);setField(b,location,"AtomicLocationRecord","current_modification_id",receipt.eventId());
        }
        if("SEQ_CST".equals(binding.order()))physicalFence(b);
        trace.commit(b,prepared);
        release(b,directoryGate);release(b,binding.gate());b.jump(done);
        b.mark(invalidLocked);release(b,directoryGate);release(b,binding.gate());trace.notStarted(b,binding,receipt);b.status(2);
        if(!store){b.mark(observedUnknown);trace.unknown(b,binding,receipt);release(b,directoryGate);release(b,binding.gate());b.status(2);}
        b.mark(rejected);b.status(3);b.mark(invalidBefore);b.status(3);b.mark(done);
        return new Result(old,success);
    }
    private static void fence(R8WordBuilder b,Binding binding,Trace trace){
        Label denied=b.label("fence-denied"),invalid=b.label("fence-invalid"),lockedInvalid=b.label("fence-locked-invalid"),done=b.label("fence-done");
        pointer(b,binding.gate(),4,invalid);
        Reg directory=directory(b,binding.context(),invalid),directoryGate=directoryLock(b,directory);
        Receipt receipt=trace.reserve(b,binding,"atomic.fence",denied,invalid);
        nonzero(b,receipt.eventId(),invalid);nonzero(b,receipt.reservation(),invalid);
        acquire(b,binding.gate());acquire(b,directoryGate);PreparedObservation prepared=trace.prepareFence(b,binding,receipt,lockedInvalid);physicalFence(b);trace.commit(b,prepared);release(b,directoryGate);release(b,binding.gate());b.jump(done);
        b.mark(lockedInvalid);trace.notStarted(b,binding,receipt);release(b,directoryGate);release(b,binding.gate());b.status(2);
        b.mark(denied);b.status(3);b.mark(invalid);b.status(3);b.mark(done);
    }
    private static Reg location(R8WordBuilder b,Reg directory,Reference ref,Reg size,Binding binding,Label fail){
        String k="AtomicLocationRecord";Table table=table(b,directory,k,fail);Reg index=b.fresh(),match=b.fresh();
        b.literal(index,0);b.literal(match,0);Label loop=b.label("atomic-location-scan"),next=b.label("atomic-location-next"),done=b.label("atomic-location-found");
        Reg end=checkedAdd(b,ref.offset(),size,fail);b.mark(loop);b.branchZero(ult(b,index,table.used()),done);
        Reg at=row(b,table,index,fail);
        for(String field:List.of("allocation_id","generation")){
            Reg value=field.equals("allocation_id")?ref.allocationId():ref.generation();
            b.branchZero(eq(b,field(b,at,k,field),value),next);
        }
        b.branchZero(eq(b,field(b,at,k,"location_state"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"))),next);
        Reg lower=field(b,at,k,"lower"),upper=field(b,at,k,"upper");
        b.branchZero(and(b,ult(b,ref.offset(),upper),ult(b,lower,end)),next);
        equal(b,lower,ref.offset(),fail);equal(b,upper,end,fail);equal(b,field(b,at,k,"type_index"),binding.pointeeTypeIndex(),fail);
        equal(b,field(b,at,k,"scope"),binding.locationScope(),fail);expectedField(b,at,k,"mode",R8NativeSidecars.enumCode("ENUM_ATOMIC_MODE","MANAGED_GATE"),fail);
        constant(b,match,0,fail);b.move(match,at);b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(loop);
        b.mark(done);nonzero(b,match,fail);return match;
    }
    private static WordBits read(R8WordBuilder b,Reg address,int width){
        Reg low=b.fresh(),high=width>64?b.fresh():null;b.literal(low,0);if(high!=null)b.literal(high,0);
        for(int i=0;i<width/8;i++){
            Reg value=loadByte(b,address,i);int shift=(i%8)*8;if(shift!=0)value=binary(b,"SHL",value,b.literal(shift));
            Reg target=i<8?low:high;b.move(target,binary(b,"OR",target,value));
        }
        return new WordBits(low,high,width);
    }
    private static void write(R8WordBuilder b,Reg address,WordBits bits){
        for(int i=0;i<bits.width()/8;i++){
            Reg value=i<8?bits.low():bits.high();int shift=(i%8)*8;
            if(shift!=0)value=binary(b,"LSHR",value,b.literal(shift));
            b.storeByte(address,i,and(b,value,b.literal(255)));
        }
    }
    private static WordBits fetch(R8WordBuilder b,String op,WordBits old,WordBits argument){
        String primitive=switch(op){case "atomic.fetch_add"->"ADD";case "atomic.fetch_sub"->"SUB";case "atomic.fetch_and"->"AND";case "atomic.fetch_or"->"OR";case "atomic.fetch_xor"->"XOR";default->throw invalid("Invalid atomic fetch opcode");};
        Reg low=binary(b,primitive,old.low(),argument.low()),high=null;
        if(old.width()>64){
            high=binary(b,primitive,old.high(),argument.high());
            if(primitive.equals("ADD"))high=add(b,high,ult(b,low,old.low()));
            else if(primitive.equals("SUB"))high=sub(b,high,ult(b,old.low(),argument.low()));
        }else if(old.width()<64)low=and(b,low,b.literal(mask(old.width())));
        return new WordBits(low,high,old.width());
    }
}
