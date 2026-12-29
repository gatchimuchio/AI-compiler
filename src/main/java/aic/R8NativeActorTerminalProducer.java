package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorServices.Request;
import aic.R8NativeActorServices.TerminalProof;
import aic.R8NativeActorServices.WorkerIdentity;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.TypeKind;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Validates the actual worker completion escrow before its packet becomes joinable. */
final class R8NativeActorTerminalProducer {
    private R8NativeActorTerminalProducer(){}

    record Registration(Reg packet,Reg entryPlan,R8NativeHelperPlans.FunctionEntry function,Reg functionIndex,
                        Reg child,Reg childGeneration,Reg childScope,Reg childLifetime,
                        Reg escrowScope,Reg escrowIdentity,Reg escrowLifetime,Reg instance,
                        Reg completion,Reg cleanup,Reg frameClosure,Reg custody,Reg storageEvidence,
                        R8NativeHelperPlans.FrameShape layout,R8NativeActorResultTransport.Backing backing){}
    record Published(Reg packet,Reg entryPlan,Reg child,Reg childGeneration,Reg escrowScope,Reg escrowIdentity,
                     Reg escrowLifetime,Reg event,Reg clock,Reg custody,Reg storageEvidence,Reg observation){}

    static void verifyLocked(R8WordBuilder b,Request request,WorkerIdentity worker,Reg directory,Reg entryPlan,TerminalProof terminal,Registration actual,Label unknown){
        Objects.requireNonNull(actual);Environment env=request.environment();var admission=worker.admission();
        List<Reg> supplied=List.of(actual.packet(),actual.entryPlan(),actual.child(),actual.childGeneration(),actual.childScope(),actual.childLifetime(),actual.completion(),actual.cleanup(),actual.instance());
        List<Reg> expected=List.of(terminal.packet(),entryPlan,admission.actor(),admission.actorGeneration(),admission.actorScope(),worker.actorLifetime(),terminal.proof(),terminal.cleanup(),field(b,directory,"MemoryDirectoryPrefix","runtime_instance"));
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);
        var function=Objects.requireNonNull(actual.function(),"Actual selected actor entry function required");
        if(function.graph()!=env.graph()||env.graph().functions().get(function.function().id())!=function.function())throw invalid("Terminal completion function belongs to a different accepted graph");
        if(request.entry()!=null&&!request.entry().type().field("signature").equals(function.function().signature().id()))throw invalid("Actual actor completion signature differs from entry");
        constant(b,actual.functionIndex(),function.functionIndex(),unknown);
        Reg scope=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),actual.escrowScope(),unknown);
        equal(b,field(b,scope,"OwnerScopeRecord","actor_id"),actual.child(),unknown);expectedField(b,scope,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","HEAP_OWNER"),unknown);
        equal(b,field(b,scope,"OwnerScopeRecord","scope_identity"),actual.escrowIdentity(),unknown);equal(b,field(b,scope,"OwnerScopeRecord","lifetime_id"),actual.escrowLifetime(),unknown);
        constant(b,eq(b,actual.escrowScope(),actual.childScope()),0,unknown);
        for(Reg proof:List.of(actual.packet(),actual.escrowIdentity(),actual.escrowLifetime(),actual.frameClosure(),actual.custody(),actual.storageEvidence()))nonzero(b,proof,unknown);
        var result=function.function().signature().resultType();String resultId=result==null?"void":result.id();String terminalId=R8ResultTypes.helperId("ActorTerminalValue",List.of(resultId));
        var declared=env.graph().types().get(terminalId);if(declared!=null){if(request.terminalLayout()!=actual.layout()||actual.layout()==null||actual.layout().slots().size()!=1||actual.layout().slots().get(0).type()!=declared)throw invalid("Actual producer omitted the exact selected terminal variant layout");}
        else if(request.terminalLayout()!=null||actual.layout()!=function.result()||actual.layout().packet()==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual spawn-only internal completion packet must use selected accepted function completion layout");
        var backing=Objects.requireNonNull(actual.backing(),"Actual protected terminal frame backing required");equal(b,backing.packet(),actual.packet(),unknown);equal(b,backing.evidence(),actual.storageEvidence(),unknown);
        var frame=R8NativeActorResultTransport.frame(b,directory,actual.layout(),actual.instance(),backing,unknown);
        if(declared!=null){var slots=R8NativeValueFrame.loadFrame(b,env.graph(),frame,unknown);if(slots.size()!=1)throw invalid("Exact terminal variant frame required");var slot=slots.get(0);R8NativeActorResultTransport.terminal(b,terminal.kind(),slot,unknown);verifyTypedCustody(b,env,directory,slot,actual,unknown);}
        else{var header=R8NativeValueFrame.readPacketHeader(b,frame,unknown);Reg matched=b.literal(0);for(var choice:actual.layout().packet().choices()){Label next=b.label("actor-terminal-internal-choice-next");Reg selected=and(b,eq(b,header.kind(),b.literal(choice.code())),eq(b,header.typeIndex(),b.literal(choice.typeIndex())));b.branchZero(selected,next);constant(b,matched,0,unknown);b.literal(matched,1);R8NativeActorResultTransport.internalTerminal(b,terminal.kind(),choice,unknown);var value=R8NativeValueFrame.loadPacketChoice(b,env.graph(),frame,header,choice,unknown);if(value!=null)verifyTypedCustody(b,env,directory,value,actual,unknown);b.mark(next);}constant(b,matched,1,unknown);}
    }

    private static void verifyTypedCustody(R8WordBuilder b,Environment env,Reg directory,R8NativeValueLowering.Slot slot,Registration actual,Label unknown){
        for(int i=0;i<slot.pieces().size();i++){
            var piece=slot.pieces().get(i);var type=piece.type();
            if(!Set.of(TypeKind.REFERENCE,TypeKind.DYNAMIC_ARRAY,TypeKind.CAPABILITY_HANDLE,TypeKind.TASK,TypeKind.THREAD,TypeKind.EFFECT_TOKEN,TypeKind.BYTES,TypeKind.STRING,TypeKind.FUNCTION_REF).contains(type.kind()))continue;
            if(i>0&&slot.pieces().get(i-1).type()==type&&slot.pieces().get(i-1).path().equals(piece.path()))continue;
            Reg active=R8NativeSharedBoundary.activePath(b,env.graph(),slot,piece.path(),type),id=slot.registers().get(i);Label inactive=b.label("terminal-producer-inactive");b.branchZero(active,inactive);
            if(type.kind()==TypeKind.BYTES||type.kind()==TypeKind.STRING){
                if(i+1>=slot.pieces().size()||slot.pieces().get(i+1).type()!=type||!slot.pieces().get(i+1).path().equals(piece.path()))throw invalid("Exact immutable terminal extent missing");
                var value=new ValueShape(type,List.of(new Piece(id,0,64),new Piece(slot.registers().get(i+1),64,64)));var view=R8NativeManagedLowering.immutable(b,value,env,directory,unknown);if(type.kind()==TypeKind.STRING)R8NativeManagedLowering.validateUtf8(b,view,unknown);
            }else{
                if(type.kind()==TypeKind.REFERENCE&&R8TypedCore.bool(type.definition(),"nullable"))b.branchZero(id,inactive);
                Reg header=valueDescriptor(b,directory,id,type.kind().wire(),env.index(b,type),unknown);
                if(type.kind()!=TypeKind.FUNCTION_REF){equal(b,field(b,header,"DescriptorHeader","owner_actor_id"),actual.child(),unknown);equal(b,field(b,header,"DescriptorHeader","scope_id"),actual.escrowScope(),unknown);}
            }b.mark(inactive);
        }
    }

    static void verifyPublished(R8WordBuilder b,Registration actual,Published observed,Reg event,Reg clock,Label unknown){
        Objects.requireNonNull(observed);List<Reg> supplied=List.of(observed.packet(),observed.entryPlan(),observed.child(),observed.childGeneration(),observed.escrowScope(),observed.escrowIdentity(),observed.escrowLifetime(),observed.event(),observed.clock(),observed.custody(),observed.storageEvidence());
        List<Reg> expected=List.of(actual.packet(),actual.entryPlan(),actual.child(),actual.childGeneration(),actual.escrowScope(),actual.escrowIdentity(),actual.escrowLifetime(),event,clock,actual.custody(),actual.storageEvidence());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);nonzero(b,observed.observation(),unknown);
    }
}
