package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import static aic.R8NativeGuardLowering.*;

/** Immutable selected callee frame-plan bindings in actual reserved protected evidence rows. */
final class R8NativeImmutableFramePlans {
    static final long CLEANUP_PLAN=15,CONTINUATION_PLAN=16;
    private R8NativeImmutableFramePlans(){}

    record Ids(Reg cleanup,Reg continuation){}

    /** Caller holds the directory gate. Two precharged rows provide unique actual plan
     * identities, with their complete SHA-256s and extents and exact selected CallPlan. */
    static Ids bind(R8WordBuilder b,R8NativeOperationEvents.MemoryRun events,R8NativePlanProducer.Call call,
                    Reg ticket,Reg resourceReservation,Reg actualPlan,Label unknown){
        nonzero(b,ticket,unknown);nonzero(b,resourceReservation,unknown);pointer(b,actualPlan,8,unknown);
        var frame=call.callee().frame();
        Reg cleanup=publish(b,events,CLEANUP_PLAN,frame.cleanup(),call,ticket,resourceReservation,actualPlan,unknown);
        Reg continuation=publish(b,events,CONTINUATION_PLAN,frame.continuation(),call,ticket,resourceReservation,actualPlan,unknown);
        require(b,not(b,eq(b,cleanup,continuation)),unknown);
        return new Ids(cleanup,continuation);
    }

    private static Reg publish(R8WordBuilder b,R8NativeOperationEvents.MemoryRun events,long kind,ContentRef exact,
                               R8NativePlanProducer.Call call,Reg ticket,Reg resource,Reg address,Label unknown){
        if(!exact.present()||exact.sizeBytes()<=0)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual immutable callee frame plan unavailable");
        byte[] digest=HexFormat.of().parseHex(exact.sha256());
        Reg row=R8NativeOperationEvents.memoryRow(b,events,unknown),identity=loadWord(b,row,0);
        nonzero(b,identity,unknown);
        List<Reg> payload=new ArrayList<>(List.of(ticket,resource,address,b.literal(call.actual().entry().functionIndex()),b.literal(exact.sizeBytes())));
        for(int offset=0;offset<digest.length;offset+=8)payload.add(b.literal(word(digest,offset)));
        R8NativeOperationEvents.publishMemory(b,events,row,kind,payload,unknown);
        // Retain the actual independently reserved identity only after the row is published.
        constant(b,loadWord(b,row,80),R8NativeOperationEvents.KNOWN,unknown);
        equal(b,loadWord(b,row,0),identity,unknown);
        for(int i=0;i<payload.size();i++)equal(b,loadWord(b,row,R8NativeOperationEvents.MEMORY_PAYLOAD+8L*i),payload.get(i),unknown);
        return identity;
    }
}
