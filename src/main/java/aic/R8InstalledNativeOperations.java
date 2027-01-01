package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeValueLowering.Slot;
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
    private final R8NativePlanProducer.Registry registry;
    private final R8LogicalLayout.Layouts layouts;
    private final R8NativeSectionProducer sections;

    /** Product-owned operation authority construction for the actual admitted module and type registry. */
    R8InstalledNativeOperations(R8LegalIR.Result legal,R8NativeActorLowering actors,R8NativePlanProducer.Registry registry,R8LogicalLayout.Layouts layouts,R8NativeSectionProducer sections){
        this.legal=Objects.requireNonNull(legal);this.actors=Objects.requireNonNull(actors);this.registry=Objects.requireNonNull(registry);this.layouts=Objects.requireNonNull(layouts);this.sections=Objects.requireNonNull(sections);
        if(layouts.graph()!=legal.graph()||actors.catalog().legalizations().stream().noneMatch(actual->actual==legal)||!registry.types().typeIndices().keySet().equals(legal.graph().types().keySet()))throw invalid("Actual native operation graph, type registry or source catalog differs");
    }

    R8InstalledNativeOperations(R8LegalIR.Result legal,R8NativeActorLowering actors,Map<R8LegalIR.Operation,Ports> selected){
        this.legal=Objects.requireNonNull(legal);this.actors=Objects.requireNonNull(actors);
        registry=null;layouts=null;sections=null;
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
        if(registry!=null){
            if(managed.graph()!=legal.graph()||legal.operations().stream().noneMatch(actual->actual==operation))throw invalid("Actual generated arena operation differs from admitted source");
            var runtime=R8NativeOperationGuardRoot.arena(b,context,managed,unknown);
            return new R8NativeArenaDispatch.RuntimeBinding(runtime,managed,new R8NativeArenaObserver(runtime,managed,actors,operation),null);
        }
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
        if(registry!=null){
            requireSource(operation,managed);if(!Set.of("load","store").contains(operation.opcode())||operation.operands().isEmpty()||operation.operands().get(0).isEmpty())throw invalid("Actual generated ordinary memory route lacks its registered operation authority");
            var ref=operation.operands().get(0).get(0).type();if(ref.kind()!=R8TypedCore.TypeKind.REFERENCE)throw invalid("Actual ordinary memory reference type differs");
            var referent=managed.graph().type(ref.referentTypeId());
            if(!R8NativeOrdinaryDispatch.supportsPlain(managed.graph(),referent)||
                    R8NativeAggregateMemory.scopeBound(managed.graph(),referent)||
                    operation.opcode().equals("load")&&"MOVE".equals(R8TypedCore.text(operation.node().attributes(),"transfer"))&&"NONOWNING".equals(ref.field("ownership")))
                throw invalid("Actual qualified storage or nonowning global move authority is unavailable");
            var runtime=R8NativeOperationGuardRoot.arena(b,context,managed,unknown);var actor=actors.scope(b,context,unknown);Reg site=b.literal(actors.catalog().site(operation));
            return new R8NativeOrdinaryDispatch.Binding(runtime,managed,actor.generation(),site,new R8ManagedOrdinaryAuthority(runtime,actors,operation),null,managed.frameLoans());
        }
        Ports selected=ports(operation,managed);var runtime=R8NativeOperationGuardRoot.arena(b,context,managed,unknown);
        var actor=actors.scope(b,context,unknown);Reg site=b.literal(actors.catalog().site(operation));
        return ordinary(selected,runtime,managed,actor.generation(),site);
    }
    private void requireSource(R8LegalIR.Operation operation,Environment managed){if(managed.graph()!=legal.graph()||legal.operations().stream().noneMatch(actual->actual==operation))throw invalid("Actual generated native operation differs from admitted source");}

    R8NativeAddressLowering.Binding address(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Environment managed,Label unknown){
        if(registry!=null){
            requireSource(operation,managed);boolean global=Set.of("global.read","global.write","ref.addr.global").contains(operation.opcode());if(!operation.opcode().equals("ref.addr.local")&&!global)throw invalid("Actual registered external address source authority is unavailable");
            var runtime=R8NativeOperationGuardRoot.arena(b,context,managed,unknown);var actor=actors.scope(b,context,unknown);Reg site=b.literal(actors.catalog().site(operation));
            if(global){var declaration=R8NativeAddressLowering.global(managed.graph(),operation.node());if(declaration==null||!R8LinuxGlobalStorage.supportsDeclaration(managed.graph(),declaration)||!Set.of(R8Product.Target.T_LX,R8Product.Target.T_LA,R8Product.Target.T_LR).contains(managed.graph().target()))throw invalid("Actual plain Linux static storage authority unavailable");var address=sections.registeredStaticAddress(declaration);var ordinary=operation.opcode().startsWith("global.")?new R8NativeOrdinaryDispatch.Binding(runtime,managed,actor.generation(),site,new R8ManagedOrdinaryAuthority(runtime,actors,operation),null,managed.frameLoans()):null;return new R8NativeAddressLowering.Binding(runtime,managed,actor.generation(),site,new R8NativeLocalAddressAuthority(runtime,managed,legal,actors,operation,address),null,ordinary);}
            return new R8NativeAddressLowering.Binding(runtime,managed,actor.generation(),site,new R8NativeLocalAddressAuthority(runtime,managed,legal,actors,operation),null,null);
        }
        Ports selected=ports(operation,managed);if(selected.address()==null)throw invalid("Actual installed registered address authority is unavailable");
        var runtime=R8NativeOperationGuardRoot.arena(b,context,managed,unknown);var actor=actors.scope(b,context,unknown);Reg site=b.literal(actors.catalog().site(operation));
        R8NativeOrdinaryDispatch.Binding ordinary=Set.of("global.read","global.write").contains(operation.opcode())?
                ordinary(selected,runtime,managed,actor.generation(),site):null;
        return new R8NativeAddressLowering.Binding(runtime,managed,actor.generation(),site,selected.address(),growth(selected),ordinary);
    }

    R8NativeSsaCarrier.Authority aggregateValueAuthority(R8LegalIR.Operation operation,Environment managed){
        // The aggregate emitter itself checks protected leaves at the selected active path; unavailable registry authorities never create usable carriers.
        if(registry!=null){
            if(managed.graph()!=legal.graph()||legal.operations().stream().noneMatch(actual->actual==operation))throw invalid("Actual generated aggregate occurrence differs");
            return new R8InstalledSsaCarrierAuthority(actors,operation);
        }
        return ports(operation,managed).carriers();
    }

    private R8NativeCompilation.AtomicMachine managedFence(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,
            R8AtomicDomain.Binding accepted,List<Slot> operands,Slot result,Label unknown){
        var request=accepted.request();var tokenType=request.tokenType();
        if(!request.fence()||!accepted.managed()||request.actualProgress()!=R8AtomicDomain.Progress.BLOCKING||tokenType==null||
                operands.size()!=1||result==null||operands.get(0).type()!=tokenType||result.type()!=tokenType||
                operands.get(0).registers().size()!=1||result.registers().size()!=1)throw invalid("Actual managed fence's linear token source/result differs");
        var actor=actors.scope(b,context,unknown);Environment managed=new Environment(legal.graph(),layouts,registry.types().typeIndices(),context,actor.actor(),actor.scope());
        var runtime=R8NativeOperationGuardRoot.arena(b,context,managed,unknown);var admitted=actors.activeAdmission(b,context,operation,unknown);var identity=R8NativeActorLowering.currentIdentity(b,context,unknown);
        Label unavailable=b.label("fence-event-backing-unavailable"),done=b.label("fence-event-backing-bound");
        var token=new R8NativeFenceToken(b,runtime,operands.get(0).registers().get(0),managed.index(b,tokenType),tokenType.field("effect_domain"),unknown);
        var actual=R8NativeOperationEvents.atomic(b,runtime,R8NativeOperationEvents.roots(b,context,unknown),identity,admitted.slot().semanticSite(),
                request.operation(),0,0,request.order().name(),null,null,null,null,unavailable,unknown);

        actual.trace().bindFenceToken(token);
        b.jump(done);b.mark(unavailable);b.status(3);b.mark(done);
        return new R8NativeCompilation.AtomicMachine(actual.geometry(),actual.trace(),token.successor());
    }

    R8NativeTaggedAtomic.FenceBinding nativeFence(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,
            R8AtomicDomain.Binding accepted,List<Slot> operands,Slot result,Label unknown){
        if(registry==null||accepted.managed()||!accepted.request().fence()||accepted.request().node().node()!=operation.node()||accepted.nativeProof()==null)
            throw invalid("Actual independent native fence selection differs");
        throw invalid("Actual independently admitted nonblocking fence token/clock publication authority unavailable");
    }
    R8NativeTaggedAtomic.Binding taggedAtomic(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,
            R8AtomicDomain.Binding accepted,List<Slot> operands,Slot result,Label unknown){
        if(registry==null||accepted.managed()||accepted.request().fence()||accepted.request().node().node()!=operation.node()||accepted.nativeProof()==null)
            throw invalid("Actual independent tagged atomic selection differs");
        throw invalid("Actual private tagged carrier registration, participant lifetime and nonblocking relation authority unavailable");
    }

    /** Managed integer/boolean atomic machine binding using the actual protected allocation lease, event and clock roots. */
    R8NativeCompilation.AtomicMachine atomic(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,R8AtomicDomain.Binding accepted,List<Slot> operands,Slot result,Label unknown){
        if(registry==null||accepted.request().graph()!=legal.graph()||accepted.request().node().node()!=operation.node()||!accepted.managed())throw invalid("Actual accepted managed atomic operation differs");
        var request=accepted.request();if(request.fence())return managedFence(b,context,operation,accepted,operands,result,unknown);
        if(operands.isEmpty()||request.referenceType()==null||request.type()==null)throw invalid("Actual atomic reference/result types unavailable");
        var actor=actors.scope(b,context,unknown);Environment managed=new Environment(legal.graph(),layouts,registry.types().typeIndices(),context,actor.actor(),actor.scope());
        var runtime=R8NativeOperationGuardRoot.arena(b,context,managed,unknown);var admitted=actors.activeAdmission(b,context,operation,unknown);var identity=R8NativeActorLowering.currentIdentity(b,context,unknown);
        Reg referenceType=managed.index(b,request.referenceType()),pointeeType=managed.index(b,request.type());
        Reg directory=directory(b,context,unknown),gate=directoryLock(b,directory);Label bad=b.label("atomic-scope-unknown"),validated=b.label("atomic-scope-admitted");
        acquire(b,gate);var ref=reference(b,directory,operands.get(0).registers().get(0),referenceType,bad);nonzero(b,ref.leaseId(),bad);
        Reg lease=lookup(b,table(b,directory,"LeaseRecord",bad),ref.leaseId(),bad);expectedField(b,lease,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),bad);
        equal(b,field(b,lease,"LeaseRecord","allocation_id"),ref.allocationId(),bad);equal(b,field(b,lease,"LeaseRecord","generation"),ref.generation(),bad);equal(b,field(b,lease,"LeaseRecord","holder_scope"),runtime.scope(),bad);
        Reg locationScope=field(b,lease,"LeaseRecord","shared_scope");nonzero(b,locationScope,bad);release(b,gate);b.jump(validated);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(validated);
        Label unavailable=b.label("atomic-event-backing-unavailable"),done=b.label("atomic-event-backing-bound");
        var actual=R8NativeOperationEvents.atomic(b,runtime,R8NativeOperationEvents.roots(b,context,unknown),identity,admitted.slot().semanticSite(),request.operation(),request.width().intValueExact(),request.alignment().longValueExact(),request.order().name(),request.failureOrder()==null?null:request.failureOrder().name(),referenceType,pointeeType,locationScope,unavailable,unknown);
        b.jump(done);b.mark(unavailable);b.status(3);b.mark(done);return new R8NativeCompilation.AtomicMachine(actual.geometry(),actual.trace(),null);
    }
}
