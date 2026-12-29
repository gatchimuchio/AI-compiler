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

    /** Actual private completion observation: typed payload, if present, was separately registered. */
    record StatusOnly(Reg packet,Reg entryPlan,Reg functionIndex,Reg child,Reg childGeneration,Reg kind,Reg completion,
                      Reg frameClosure,Reg payloadPresent,Reg observation){}
    record NormalReturn(R8NativeHelperPlans.FunctionEntry function,R8NativeHelperPlans.PacketChoice choice,Reg completion,Reg frameClosure,Reg custody,R8NativeActorResultTransport.Backing backing){}
    record Registration(Reg packet,Reg entryPlan,R8NativeHelperPlans.FunctionEntry function,Reg functionIndex,
                        Reg child,Reg childGeneration,Reg childScope,Reg childLifetime,
                        Reg escrowScope,Reg escrowIdentity,Reg escrowLifetime,Reg instance,
                        Reg completion,Reg cleanup,Reg frameClosure,Reg custody,Reg storageEvidence,
                        R8NativeHelperPlans.FrameShape layout,R8NativeActorResultTransport.Backing backing,StatusOnly status,
                        R8NativeActorFailureDiagnostic.Registration diagnostic,R8NativeActorFailureDiagnostic.Escaped escaped,NormalReturn normal){
        Registration(Reg packet,Reg entryPlan,R8NativeHelperPlans.FunctionEntry function,Reg functionIndex,
                     Reg child,Reg childGeneration,Reg childScope,Reg childLifetime,Reg escrowScope,Reg escrowIdentity,Reg escrowLifetime,
                     Reg instance,Reg completion,Reg cleanup,Reg frameClosure,Reg custody,Reg storageEvidence,
                     R8NativeHelperPlans.FrameShape layout,R8NativeActorResultTransport.Backing backing){
            this(packet,entryPlan,function,functionIndex,child,childGeneration,childScope,childLifetime,escrowScope,escrowIdentity,escrowLifetime,instance,completion,cleanup,frameClosure,custody,storageEvidence,layout,backing,null,null,null,null);
        }
        Registration(Reg packet,Reg entryPlan,R8NativeHelperPlans.FunctionEntry function,Reg functionIndex,
                     Reg child,Reg childGeneration,Reg childScope,Reg childLifetime,Reg escrowScope,Reg escrowIdentity,Reg escrowLifetime,
                     Reg instance,Reg completion,Reg cleanup,Reg frameClosure,Reg custody,Reg storageEvidence,
                     R8NativeHelperPlans.FrameShape layout,R8NativeActorResultTransport.Backing backing,StatusOnly status){
            this(packet,entryPlan,function,functionIndex,child,childGeneration,childScope,childLifetime,escrowScope,escrowIdentity,escrowLifetime,instance,completion,cleanup,frameClosure,custody,storageEvidence,layout,backing,status,null,null,null);
        }
        Registration(Reg packet,Reg entryPlan,R8NativeHelperPlans.FunctionEntry function,Reg functionIndex,
                     Reg child,Reg childGeneration,Reg childScope,Reg childLifetime,Reg escrowScope,Reg escrowIdentity,Reg escrowLifetime,
                     Reg instance,Reg completion,Reg cleanup,Reg frameClosure,Reg custody,Reg storageEvidence,
                     R8NativeHelperPlans.FrameShape layout,R8NativeActorResultTransport.Backing backing,StatusOnly status,
                     R8NativeActorFailureDiagnostic.Registration diagnostic,R8NativeActorFailureDiagnostic.Escaped escaped){
            this(packet,entryPlan,function,functionIndex,child,childGeneration,childScope,childLifetime,escrowScope,escrowIdentity,escrowLifetime,instance,completion,cleanup,frameClosure,custody,storageEvidence,layout,backing,status,diagnostic,escaped,null);
        }
    }
    record Published(Reg packet,Reg entryPlan,Reg child,Reg childGeneration,Reg escrowScope,Reg escrowIdentity,
                     Reg escrowLifetime,Reg event,Reg clock,Reg custody,Reg storageEvidence,Reg observation,
                     Reg functionIndex,List<Reg> layoutDigest,Reg diagnosticRegistration){Published{layoutDigest=List.copyOf(layoutDigest);}}

    static void verifyLocked(R8WordBuilder b,Request request,WorkerIdentity worker,Reg directory,Reg entryPlan,TerminalProof terminal,Registration actual,R8NativeHelperPlans.FunctionEntry selectedFunction,Label unknown){
        Objects.requireNonNull(actual);Environment env=request.environment();var admission=worker.admission();
        List<Reg> supplied=List.of(actual.packet(),actual.entryPlan(),actual.child(),actual.childGeneration(),actual.childScope(),actual.childLifetime(),actual.completion(),actual.cleanup(),actual.instance());
        List<Reg> expected=List.of(terminal.packet(),entryPlan,admission.actor(),admission.actorGeneration(),admission.actorScope(),worker.actorLifetime(),terminal.proof(),terminal.cleanup(),field(b,directory,"MemoryDirectoryPrefix","runtime_instance"));
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);
        var function=Objects.requireNonNull(actual.function(),"Actual selected actor entry function required");
        if(function!=selectedFunction||function.graph().target()!=env.graph().target()||function.graph().functions().get(function.function().id())!=function.function())throw invalid("Terminal completion function differs from the actual selected owning entry");
        if(request.entry()!=null&&!request.entry().type().field("signature").equals(function.function().signature().id()))throw invalid("Actual actor completion signature differs from entry");
        constant(b,actual.functionIndex(),function.functionIndex(),unknown);
        Reg scope=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),actual.escrowScope(),unknown);
        equal(b,field(b,scope,"OwnerScopeRecord","actor_id"),actual.child(),unknown);expectedField(b,scope,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","HEAP_OWNER"),unknown);
        equal(b,field(b,scope,"OwnerScopeRecord","scope_identity"),actual.escrowIdentity(),unknown);equal(b,field(b,scope,"OwnerScopeRecord","lifetime_id"),actual.escrowLifetime(),unknown);
        constant(b,eq(b,actual.escrowScope(),actual.childScope()),0,unknown);
        for(Reg proof:List.of(actual.packet(),actual.escrowIdentity(),actual.escrowLifetime(),actual.frameClosure(),actual.custody(),actual.storageEvidence()))nonzero(b,proof,unknown);
        var result=function.function().signature().resultType();String resultId=result==null?"void":result.id();String terminalId=R8ResultTypes.helperId("ActorTerminalValue",List.of(resultId));
        var declared=env.graph().types().get(terminalId);if(declared!=null){if(request.terminalLayout()!=actual.layout()||actual.layout()==null||actual.layout().slots().size()!=1||actual.layout().slots().get(0).type()!=declared)throw invalid("Actual producer omitted the exact selected terminal variant layout");}
        else if(request.terminalLayout()!=null||actual.layout()!=function.result()&&actual.layout()!=function.actorStatus()||actual.layout().packet()==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual spawn-only terminal packet must use selected function completion or observed status layout");
        var backing=Objects.requireNonNull(actual.backing(),"Actual protected terminal frame backing required");equal(b,backing.packet(),actual.packet(),unknown);equal(b,backing.evidence(),actual.storageEvidence(),unknown);
        var frame=R8NativeActorResultTransport.frame(b,directory,actual.layout(),actual.instance(),backing,unknown);
        boolean statusOnly=declared==null&&actual.layout()==function.actorStatus();
        var escrowEnv=new Environment(function.graph(),function.layouts(),function.typeIndices(),env.context(),actual.child(),actual.escrowScope());
        var canonicalEnv=new Environment(env.graph(),env.layouts(),env.nativeTypeIndices(),env.context(),actual.child(),actual.escrowScope());R8NativeActorResultProjection.verifySharedType(escrowEnv,canonicalEnv,resultId);
        if(actual.escaped()!=null&&(actual.diagnostic()==null||!statusOnly&&declared==null))throw invalid("Escaped typed exception requires separate diagnostic registration and no duplicated private result packet");
        Reg escaped=b.literal(0);
        if(actual.escaped()!=null){
            Label absent=b.label("actor-terminal-no-separated-exception");b.branchZero(actual.escaped().registration(),absent);
            b.move(escaped,R8NativeActorFailureDiagnostic.escaped(b,escrowEnv,directory,function,actual.packet(),actual.child(),actual.childScope(),actual.escrowScope(),actual.instance(),actual.completion(),actual.frameClosure(),actual.escaped(),unknown));b.mark(absent);
        }
        R8NativeActorFailureDiagnostic.Observed diagnostic=null;
        if(actual.diagnostic()!=null){
            diagnostic=R8NativeActorFailureDiagnostic.observe(b,directory,actual.diagnostic(),actual.instance(),actual.packet(),actual.entryPlan(),actual.child(),actual.childGeneration(),terminal.kind(),unknown);
            R8NativeActorFailureDiagnostic.producer(b,diagnostic,actual.completion(),actual.frameClosure(),escaped,unknown);
            if(declared!=null)equal(b,diagnostic.present(),R8NativeActorFailureDiagnostic.failure(b,terminal.kind()),unknown);
        }else if(declared!=null)constant(b,R8NativeActorFailureDiagnostic.failure(b,terminal.kind()),0,unknown);
        if(statusOnly)verifyStatusOnly(b,directory,terminal,actual,unknown);
        else if(actual.status()!=null)throw invalid("Typed actor completion cannot carry status-only disposition");
        if(declared!=null){var slots=R8NativeValueFrame.loadFrame(b,env.graph(),frame,unknown);if(slots.size()!=1)throw invalid("Exact terminal variant frame required");var slot=slots.get(0);R8NativeActorResultTransport.terminal(b,terminal.kind(),slot,unknown);if(diagnostic!=null)R8NativeActorFailureDiagnostic.canonical(b,canonicalEnv,directory,diagnostic,slot,unknown);verifyNormalReturn(b,canonicalEnv,directory,terminal,actual,slot,unknown);verifyTypedCustody(b,canonicalEnv,directory,slot,actual,unknown);}
        else{var header=R8NativeValueFrame.readPacketHeader(b,frame,unknown);Reg matched=b.literal(0);for(var choice:actual.layout().packet().choices()){Label next=b.label("actor-terminal-internal-choice-next");Reg selected=and(b,eq(b,header.kind(),b.literal(choice.code())),eq(b,header.typeIndex(),b.literal(choice.typeIndex())));b.branchZero(selected,next);constant(b,matched,0,unknown);b.literal(matched,1);R8NativeActorResultTransport.internalTerminal(b,terminal.kind(),choice,unknown);var value=R8NativeValueFrame.loadPacketChoice(b,function.graph(),frame,header,choice,unknown);if(value!=null)verifyTypedCustody(b,escrowEnv,directory,value,actual,unknown);b.mark(next);}constant(b,matched,1,unknown);}
    }

    private static void verifyNormalReturn(R8WordBuilder b,Environment env,Reg directory,TerminalProof terminal,Registration actual,R8NativeValueLowering.Slot canonical,Label unknown){
        Label notReturn=b.label("actor-terminal-no-normal-return");b.branchZero(eq(b,terminal.kind(),b.literal(R8NativeSsaCarrier.ActorGeometry.code("TERMINAL","RETURNED"))),notReturn);
        NormalReturn normal=actual.normal();
        if(normal==null)b.jump(unknown);
        else{
            var function=actual.function();if(normal.function()!=function||!normal.choice().equals(function.result().packet().normal()))throw invalid("Exact normal private completion choice required");
            equal(b,normal.completion(),actual.completion(),unknown);equal(b,normal.frameClosure(),actual.frameClosure(),unknown);equal(b,normal.custody(),actual.custody(),unknown);
            constant(b,eq(b,normal.backing().packet(),actual.packet()),0,unknown);
            var retained=R8NativeActorResultTransport.frame(b,directory,function.result(),actual.instance(),normal.backing(),unknown);var header=R8NativeValueFrame.readPacketHeader(b,retained,unknown);
            var value=R8NativeValueFrame.loadPacketChoice(b,function.graph(),retained,header,normal.choice(),unknown);
            R8NativeActorResultProjection.verifyReturned(b,env,function,value,actual.layout(),canonical,unknown);
        }b.mark(notReturn);
    }

    private static void verifyStatusOnly(R8WordBuilder b,Reg directory,TerminalProof terminal,Registration actual,Label unknown){
        StatusOnly status=Objects.requireNonNull(actual.status(),"Actual no-payload completion observation required");
        List<Reg> supplied=List.of(status.packet(),status.entryPlan(),status.functionIndex(),status.child(),status.childGeneration(),status.kind(),status.completion(),status.frameClosure());
        List<Reg> expected=List.of(actual.packet(),actual.entryPlan(),actual.functionIndex(),actual.child(),actual.childGeneration(),terminal.kind(),terminal.proof(),actual.frameClosure());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);
        equal(b,status.payloadPresent(),actual.escaped()==null?b.literal(0):not(b,eq(b,actual.escaped().registration(),b.literal(0))),unknown);nonzero(b,status.observation(),unknown);
        emptyEscrowLocked(b,directory,actual.escrowScope(),actual.child(),unknown);
    }

    static void emptyEscrowLocked(R8WordBuilder b,Reg directory,Reg escrow,Reg child,Label unknown){
        Table descriptors=table(b,directory,"DescriptorHeader",unknown);Reg index=b.literal(0);Label scan=b.label("status-only-escrow-scan"),next=b.label("status-only-escrow-next"),done=b.label("status-only-escrow-ready");
        b.mark(scan);b.branchZero(ult(b,index,descriptors.used()),done);Reg row=row(b,descriptors,index,unknown);b.branchZero(eq(b,field(b,row,"DescriptorHeader","scope_id"),escrow),next);
        equal(b,field(b,row,"DescriptorHeader","owner_actor_id"),child,unknown);Reg state=field(b,row,"DescriptorHeader","state");
        constant(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"))),0,unknown);constant(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"))),0,unknown);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);
        for(String kind:List.of("AllocationHeader","LeaseRecord")){
            Table table=table(b,directory,kind,unknown);b.literal(index,0);Label inventory=b.label("status-only-resource-inventory"),skip=b.label("status-only-resource-next"),clear=b.label("status-only-resource-ready");
            b.mark(inventory);b.branchZero(ult(b,index,table.used()),clear);Reg item=row(b,table,index,unknown);boolean lease=kind.equals("LeaseRecord");b.branchZero(eq(b,field(b,item,kind,lease?"holder_scope":"scope_id"),escrow),skip);
            expectedField(b,item,kind,"state",R8NativeSidecars.enumCode(lease?"ENUM_LEASE_STATE":"ENUM_ALLOC_STATE",lease?"RELEASED":"RETIRED"),unknown);
            b.mark(skip);b.move(index,add(b,index,b.literal(1)));b.jump(inventory);b.mark(clear);
        }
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
        equal(b,observed.functionIndex(),actual.functionIndex(),unknown);List<Reg> digest=R8NativeActorResultTransport.layoutDigest(b,actual.layout());if(digest.size()!=observed.layoutDigest().size())throw invalid("Actual terminal layout registration digest population differs");for(int i=0;i<digest.size();i++)equal(b,digest.get(i),observed.layoutDigest().get(i),unknown);
        if(actual.diagnostic()==null)constant(b,observed.diagnosticRegistration(),0,unknown);else equal(b,observed.diagnosticRegistration(),actual.diagnostic().identity(),unknown);
    }
}
