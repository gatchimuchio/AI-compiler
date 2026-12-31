package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeManagedLowering.Environment;
import java.util.*;
import static aic.R8NativeGuardLowering.*;

/** Compose installed operation-specific native authorities with the live product-owned guard and arena roots. */
final class R8InstalledNativeOperations {
    record ArenaPorts(R8NativeArenaDispatch.Observation observation,R8NativeArenaDispatch.Growth growth,
                      R8NativeArenaDispatch.OwnershipAuthority ownership,R8NativeArenaDispatch.RetirementAuthority retirement,
                      R8NativeAggregateMemory.DynamicAuthority dynamicCarriers,R8NativeDynamicRace.Authority dynamicRace){
        ArenaPorts{Objects.requireNonNull(observation);}
    }
    record Ports(ArenaPorts arena,R8NativeOrdinaryDispatch.Authority ordinary,R8NativeAddressLowering.Authority address,
                 R8NativeSsaCarrier.Authority carriers){ }

    private final R8LegalIR.Result legal;
    private final R8NativeActorLowering actors;
    private final Map<R8LegalIR.Operation,Ports> installed=new IdentityHashMap<>();

    R8InstalledNativeOperations(R8LegalIR.Result legal,R8NativeActorLowering actors,Map<R8LegalIR.Operation,Ports> selected){
        this.legal=Objects.requireNonNull(legal);this.actors=Objects.requireNonNull(actors);
        if(actors.catalog().legalizations().stream().noneMatch(actual->actual==legal))throw invalid("Actual native operation site catalog differs from module legalization");
        for(var entry:selected.entrySet()){
            if(legal.operations().stream().noneMatch(operation->operation==entry.getKey())||installed.put(entry.getKey(),Objects.requireNonNull(entry.getValue()))!=null)
                throw invalid("Operation authority belongs to another admitted occurrence");
        }
    }

    private Ports ports(R8LegalIR.Operation operation,Environment managed){
        if(managed.graph()!=legal.graph())throw invalid("Actual managed operation graph differs");
        Ports actual=installed.get(operation);if(actual==null)throw invalid("Actual native operation authority unavailable for "+operation.opcode());return actual;
    }
    private R8NativeArenaDispatch.Growth growth(Ports selected){return selected.arena()==null?null:selected.arena().growth();}

    R8NativeArenaDispatch.RuntimeBinding arena(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Environment managed,Label unknown){
        Ports selected=ports(operation,managed);ArenaPorts authority=selected.arena();
        if(authority==null)throw invalid("Actual installed arena observation authority is unavailable");
        var runtime=R8NativeOperationGuardRoot.arena(b,context,managed,unknown);
        return new R8NativeArenaDispatch.RuntimeBinding(runtime,managed,authority.observation(),authority.growth(),authority.ownership(),authority.retirement(),authority.dynamicCarriers(),authority.dynamicRace());
    }

    private R8NativeOrdinaryDispatch.Binding ordinary(Ports selected,R8NativeArenaAllocator.Runtime runtime,Environment managed,Reg generation,Reg site){
        if(selected.ordinary()==null)throw invalid("Actual installed ordinary memory authority is unavailable");
        return new R8NativeOrdinaryDispatch.Binding(runtime,managed,generation,site,selected.ordinary(),growth(selected),managed.frameLoans());
    }
    R8NativeOrdinaryDispatch.Binding ordinary(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Environment managed,Label unknown){
        Ports selected=ports(operation,managed);var runtime=R8NativeOperationGuardRoot.arena(b,context,managed,unknown);
        var actor=actors.scope(b,context,unknown);Reg site=b.literal(actors.catalog().site(operation));
        return ordinary(selected,runtime,managed,actor.generation(),site);
    }

    R8NativeAddressLowering.Binding address(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Environment managed,Label unknown){
        Ports selected=ports(operation,managed);if(selected.address()==null)throw invalid("Actual installed registered address authority is unavailable");
        var runtime=R8NativeOperationGuardRoot.arena(b,context,managed,unknown);var actor=actors.scope(b,context,unknown);Reg site=b.literal(actors.catalog().site(operation));
        R8NativeOrdinaryDispatch.Binding ordinary=Set.of("global.read","global.write").contains(operation.opcode())?
                ordinary(selected,runtime,managed,actor.generation(),site):null;
        return new R8NativeAddressLowering.Binding(runtime,managed,actor.generation(),site,selected.address(),growth(selected),ordinary);
    }

    R8NativeSsaCarrier.Authority aggregateValueAuthority(R8LegalIR.Operation operation,Environment managed){
        // The aggregate emitter itself checks protected leaves at the selected active path; unavailable registry authorities never create usable carriers.
        return ports(operation,managed).carriers();
    }
}
