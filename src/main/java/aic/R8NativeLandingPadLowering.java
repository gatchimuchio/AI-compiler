package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Edge;
import aic.R8TypedCore.Function;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.PayloadKind;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Typed exceptional edge reception in the generated DP12 private helper. */
final class R8NativeLandingPadLowering {
    record Binding(String functionId,String nodeId,String edgeId,String handlerType,long sourceSite,long edgeIndex,Runtime runtime){
        Binding{for(Object v:List.of(functionId,nodeId,edgeId,handlerType,runtime))Objects.requireNonNull(v);if(sourceSite<=0||edgeIndex<=0)throw invalid("Actual protected landing-pad site and edge indices required");}
    }
    /** Actual retained exceptional-edge packet, with current actor/frame admission and independent payload owner evidence. */
    record Capture(Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg actor,Reg actorGeneration,Reg scope,Reg frameDepth,Reg frameSlot,
                   Reg sourceSite,Reg occurrence,Reg admissionOrdinal,Reg edge,Reg edgeGeneration,Reg sourceOccurrence,Reg origin,Reg typedException,Reg active,
                   Reg typeIndex,Reg packet,Reg ownerEvidence,Reg edgeEvidence,Slot payload){
        Capture{for(Object v:List.of(runtimeInstance,runLedger,ledgerGeneration,authority,actor,actorGeneration,scope,frameDepth,frameSlot,sourceSite,occurrence,admissionOrdinal,edge,edgeGeneration,sourceOccurrence,origin,typedException,active,typeIndex,packet,ownerEvidence,edgeEvidence,payload))Objects.requireNonNull(v);}
    }
    interface Runtime {
        Capture prepare(R8WordBuilder b,Environment environment,R8LegalIR.Operation operation,Edge incoming,Slot source,Slot destination,Label unavailable,Label invalid,Label unknown);
        /** Consume precisely the prepared live incoming packet and transfer its typed owner, once. */
        Reg commit(R8WordBuilder b,Environment environment,R8LegalIR.Operation operation,Capture actual);
        void unresolved(R8WordBuilder b,Environment environment,R8LegalIR.Operation operation,Capture actual);
    }
    private R8NativeLandingPadLowering(){}
    static Reg emit(R8WordBuilder b,Environment env,Function function,R8LegalIR.Operation operation,Slot source,Slot destination,Binding binding){
        Node node=operation.node();List<String> predecessors=function.predecessors().get(node.blockId());if(node.ordinal()!=0||predecessors==null||predecessors.size()!=1)throw invalid("Exact unique incoming exception edge required");Edge incoming=function.edges().get(predecessors.get(0));
        if(incoming==null||incoming.payloadKind()!=PayloadKind.EXCEPTION||incoming.payloadType()==null||!incoming.payloadType().equals(node.resultType())||!incoming.targetBlock().equals(node.blockId())||!binding.functionId().equals(function.id())||!binding.nodeId().equals(node.id())||!binding.edgeId().equals(incoming.id())||!binding.handlerType().equals(incoming.payloadType().id())||!source.type().equals(incoming.payloadType())||!destination.type().equals(incoming.payloadType()))throw invalid("Actual typed landing-pad binding differs from accepted exception edge");
        var operand=R8TypedCore.record(node.operands().get(0));if(!R8TypedCore.text(operand,"kind").equals("EDGE_PAYLOAD")||!R8TypedCore.text(operand,operand.field("edge_id")!=null?"edge_id":"id").equals(incoming.id()))throw invalid("Exact accepted EdgePayloadRef required");
        Label unavailable=b.label("landing-pad-unavailable"),denied=b.label("landing-pad-invalid-packet"),preUnknown=b.label("landing-pad-unknown-before"),unknown=b.label("landing-pad-unknown"),done=b.label("landing-pad-result");Reg status=b.fresh("landing-pad-status");
        var current=R8NativeActorLowering.currentIdentity(b,env.context(),preUnknown);Capture actual=binding.runtime().prepare(b,env,operation,incoming,source,destination,unavailable,denied,preUnknown);
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.actorId(),current.actorGeneration(),current.actorScope(),current.frameDepth(),current.frameSlot(),current.occurrenceSequence(),current.admissionOrdinal());
        List<Reg> observed=List.of(actual.runtimeInstance(),actual.runLedger(),actual.ledgerGeneration(),actual.authority(),actual.actor(),actual.actorGeneration(),actual.scope(),actual.frameDepth(),actual.frameSlot(),actual.occurrence(),actual.admissionOrdinal());for(int i=0;i<expected.size();i++)equal(b,expected.get(i),observed.get(i),unknown);
        equal(b,actual.actor(),env.actor(),unknown);equal(b,actual.scope(),env.scope(),unknown);constant(b,actual.sourceSite(),binding.sourceSite(),unknown);constant(b,actual.edge(),binding.edgeIndex(),denied);constant(b,actual.typedException(),1,denied);constant(b,actual.active(),1,denied);equal(b,actual.typeIndex(),env.index(b,source.type()),denied);
        for(Reg r:List.of(actual.edgeGeneration(),actual.sourceOccurrence(),actual.origin(),actual.packet(),actual.ownerEvidence(),actual.edgeEvidence()))nonzero(b,r,unknown);require(b,ult(b,actual.sourceOccurrence(),actual.occurrence()),unknown);
        Slot packet=R8NativeValueFrame.rebind(actual.payload(),destination.id(),destination.type(),destination.pieces()),projected=R8NativeValueFrame.rebind(source,destination.id(),destination.type(),destination.pieces());for(int i=0;i<packet.registers().size();i++)equal(b,packet.registers().get(i),projected.registers().get(i),unknown);
        Reg committed=binding.runtime().commit(b,env,operation,actual);nonzero(b,committed,unknown);R8NativeValueLowering.copy(b,destination.registers(),packet.registers());b.literal(status,0);b.jump(done);
        b.mark(unknown);binding.runtime().unresolved(b,env,operation,actual);b.literal(status,2);b.jump(done);b.mark(preUnknown);b.literal(status,2);b.jump(done);b.mark(denied);b.literal(status,2);b.jump(done);b.mark(unavailable);b.literal(status,3);b.mark(done);return status;
    }
}
