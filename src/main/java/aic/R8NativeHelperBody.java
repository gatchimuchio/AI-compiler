package aic;

import aic.R8MachineIR.*;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.Compiled;
import aic.R8NativeValueFrame.FrameAccess;
import aic.R8NativeValueFrame.Regions;
import aic.R8NativeValueLowering.Registers;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.*;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Actual DP12 specialized private helper body; the enclosing source operation owns the step. */
final class R8NativeHelperBody {
    private R8NativeHelperBody(){}
    enum BodyRoute { NUMERIC,MANAGED,TYPED_BOUNDARY }
    record Binding(R8NativeSelector.FunctionBinding function,byte[] runtimeProfileDigest,long liveMask,long scratchBound){
        Binding{Objects.requireNonNull(function);runtimeProfileDigest=runtimeProfileDigest.clone();if(runtimeProfileDigest.length!=32||liveMask==0||scratchBound<0)throw invalid("Exact protected helper runtime/frame binding required");}
        @Override public byte[] runtimeProfileDigest(){return runtimeProfileDigest.clone();}
    }
    /** Trusted compiler/runtime integration. Every method consumes the original accepted operation. */
    interface Environment {
        Binding binding(R8LegalIR.Operation operation,Compiled compiled);
        /** Establish protected ranges, immutable plan, and the actual already-admitted source occurrence. */
        Regions admit(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Compiled compiled,Label refused);
        BodyRoute route(R8LegalIR.Operation operation,Compiled compiled);
        R8NativeManagedLowering.Environment managed(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Label unknown);
        /** Real typed boundary emission with exact outcome/status. No extra semantic step. */
        Reg boundary(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Compiled compiled,List<Slot> operands,Slot result,Label unknown);
        /** Called after an admitted successful typed boundary has actually stored its result bytes and initialization bitmap. */
        void afterBoundaryPublication(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Compiled compiled,FrameAccess frame,List<Slot> result,Label unknown);
        void trap(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Compiled compiled,String diagnostic,Reg lane);
        void nested(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Compiled child,List<Reg> operands,List<Reg> results);
    }
    private static AicException invalid(String reason){return new AicException("E_LOWERING",reason);}
    private static void scratchBase(R8WordBuilder b,Reg scratch,long offset){String isa=R8MirForms.isa(b.target());Reg sp=new Reg(new Register("PHYSICAL",isa.equals("x86_64")?"rsp":isa.equals("aarch64")?"sp":"x2","GPR",64));if(isa.equals("aarch64"))b.direct("add.imm",Map.of("sf",new Imm(BigInteger.ONE,1,"UNSIGNED"),"sh",new Imm(BigInteger.ZERO,1,"UNSIGNED"),"imm12",new Imm(BigInteger.ZERO,12,"UNSIGNED"),"rn",sp,"rd",scratch));else b.move(scratch,sp);b.pointer(scratch,"STACK");if(offset!=0)b.binary("ADD",scratch,scratch,b.literal(offset));}
    private static void bindInputs(R8WordBuilder b,Registers regs,List<Slot> loaded,Label refused){Map<R8LegalIR.LogicalId,Slot> prior=new LinkedHashMap<>();for(Slot input:loaded){Slot destination=regs.get(input.id().kind(),input.id().id());if(destination.type()!=input.type()||!destination.pieces().equals(input.pieces()))throw invalid("Actual helper operand logical register binding differs");Slot old=prior.putIfAbsent(input.id(),input);if(old==null)R8NativeValueLowering.copy(b,destination.registers(),input.registers());else for(int i=0;i<input.registers().size();i++)R8NativeGuardLowering.equal(b,input.registers().get(i),old.registers().get(i),refused);}}
    private static R8NativeManagedLowering.ValueShape managed(Slot slot){if(slot==null)return null;List<R8NativeManagedLowering.Piece> pieces=new ArrayList<>();for(int i=0;i<slot.pieces().size();i++){var p=slot.pieces().get(i);pieces.add(new R8NativeManagedLowering.Piece(slot.registers().get(i),Math.multiplyExact(p.byteOffset(),8),p.bitWidth(),p.path()));}return new R8NativeManagedLowering.ValueShape(slot.type(),pieces);}
    private static void requireOutcome(R8WordBuilder b,Reg outcome,Label epilogue,Label unknown){if(outcome==null)throw invalid("Actual native typed boundary status unavailable");Label completed=b.label("helper-boundary-completed");b.branchZero(outcome,completed);Reg allowed=b.binary("OR",b.binary("EQ",outcome,b.literal(1)),b.binary("OR",b.binary("EQ",outcome,b.literal(2)),b.binary("EQ",outcome,b.literal(3))));b.branchZero(allowed,unknown);b.move(R8NativePrivateCalls.status(b.target()),outcome);b.jump(epilogue);b.mark(completed);}
    static R8NativeSelector.FunctionBody select(R8LegalIR.Result legal,R8SemanticValidation.Accepted accepted,R8LegalIR.Operation operation,Compiled compiled,Environment environment,R8SymbolJson.Checkpoint checkpoint){
        Objects.requireNonNull(legal);Objects.requireNonNull(accepted);Objects.requireNonNull(operation);Objects.requireNonNull(compiled);Objects.requireNonNull(environment);checkpoint.check();
        Graph graph=accepted.graph();Node node=operation.node();Function function=graph.functions().get(operation.source().function());if(graph!=legal.graph()||function==null||node==null||function.node(node.id())!=node||!operation.route().equals("RUNTIME")||!operation.helpers().contains(compiled.ref())||!operation.algorithm().equals(compiled.algorithm())||operation.charges().size()!=1)throw invalid("Generated helper requires actual accepted runtime operation and specialized plan");
        Binding binding=environment.binding(operation,compiled);var frame=binding.function();String section=frame.section(),prefix=frame.bodyId();Label epilogue=new Label(prefix+"-return",section,null),refused=new Label(prefix+"-refused",section,null),unknown=new Label(prefix+"-unknown",section,null);Reg scratch=new Reg(new Register("VIRTUAL",prefix+"-scratch-base","GPR",64)),status=R8NativePrivateCalls.status(graph.target());NativeContext[] admittedContext=new NativeContext[1];Map<String,Compiled> allowed=new LinkedHashMap<>();for(Compiled child:compiled.nested())allowed.put(child.id(),child);
        R8WordBuilder b=new R8WordBuilder(graph.target(),prefix,section,List.of(operation.id()),scratch,status,epilogue,
                (builder,diagnostic,lane)->environment.trap(builder,Objects.requireNonNull(admittedContext[0]),operation,compiled,diagnostic,lane),
                (builder,key,args,results)->{Compiled child=allowed.get(key);if(child==null)throw invalid("Generated nested helper absent from immutable approved dependency closure: "+key);environment.nested(builder,Objects.requireNonNull(admittedContext[0]),operation,child,args,results);},checkpoint);
        List<Reg> received=new ArrayList<>();for(Reg incoming:R8NativePrivateCalls.arguments(graph.target())){Reg actual=b.fresh("helper-private-input");b.move(actual,incoming);received.add(actual);}NativeContext context=new NativeContext(received.get(0),received.get(1),received.get(2),received.get(3));admittedContext[0]=context;
        long outgoing=Math.max(frame.outgoingBytes(),R8NativePrivateCalls.homeBytes(graph.target())),scratchOffset=Math.addExact(outgoing,15)&-16L;scratchBase(b,scratch,scratchOffset);
        // Independently verified private range/occurrence admission precedes even a header dereference.
        Regions regions=Objects.requireNonNull(environment.admit(b,context,operation,compiled,refused));b.pointer(context.arguments(),regions.args());b.pointer(context.stagedResult(),regions.result());
        R8NativeGuardLowering.validateHelper(b,context,new R8NativeGuardLowering.HelperShape(binding.runtimeProfileDigest(),compiled.bytes(),compiled.args().payloadStart(),compiled.result().payloadStart(),binding.liveMask()),refused);
        Reg instance=b.loadWord(context.context(),48);FrameAccess args=R8NativeValueFrame.bindFrame(b,compiled.args(),context.arguments(),instance,regions.args(),regions.argsBitmap(),refused),result=R8NativeValueFrame.bindFrame(b,compiled.result(),context.stagedResult(),instance,regions.result(),regions.resultBitmap(),refused);
        R8NativeValueFrame.disjoint(b,args,result,refused);R8NativeValueFrame.requireEmpty(b,result,refused);List<Slot> loaded=R8NativeValueFrame.loadFrame(b,graph,args,refused);
        Registers registers=new Registers(b,legal,function);bindInputs(b,registers,loaded,refused);List<Slot> operands=registers.operands(node);Slot destination=node.resultType()==null||node.resultType().isVoid()?null:registers.value(node.id());if(destination!=null)for(Reg reg:destination.registers())b.literal(reg,0);
        R8NumericDomain.Binding numeric=accepted.numeric().stream().filter(n->function.id().equals(n.function())&&n.node().node()==node).findFirst().orElse(null);BodyRoute route=Objects.requireNonNull(environment.route(operation,compiled));
        if(R8NativeValueLowering.numeric(numeric)){if(route!=BodyRoute.NUMERIC)throw invalid("Actual numeric helper route changed by environment");R8NativeValueLowering.emitNumeric(b,numeric,registers);}
        else if(route==BodyRoute.MANAGED){var managed=Objects.requireNonNull(environment.managed(b,context,operation,unknown));if(managed.graph()!=graph||!context.equals(managed.context()))throw invalid("Actual managed helper context differs from protected entry");R8NativeManagedLowering.emit(b,node,operands.stream().map(R8NativeHelperBody::managed).toList(),managed(destination),managed);}
        else if(route==BodyRoute.TYPED_BOUNDARY)requireOutcome(b,environment.boundary(b,context,operation,compiled,operands,destination,unknown),epilogue,unknown);
        else throw invalid("No exact accepted native numeric helper binding");
        List<Slot> published=destination==null?List.of():List.of(destination);R8NativeValueFrame.storeFrame(b,graph,result,published,unknown);
        if(route==BodyRoute.TYPED_BOUNDARY)environment.afterBoundaryPublication(b,context,operation,compiled,result,published,unknown);b.status(0);
        b.mark(refused);b.status(3);b.mark(unknown);b.status(2);b.mark(epilogue);b.terminate();R8WordBuilder.Output selected=b.finish();long actualScratch=Math.max(16,selected.scratchBytes());if(Math.addExact(scratchOffset,actualScratch)>binding.scratchBound())throw new AicException("E_LIMIT","Actual generated helper frame scratch/outgoing extent exceeds admitted bound");
        Map<String,String> values=new LinkedHashMap<>();List<Slot> present=new ArrayList<>(operands);if(destination!=null)present.add(destination);for(Slot slot:present)for(int i=0;i<slot.pieces().size();i++)values.put(slot.pieces().get(i).id(),slot.registers().get(i).register().name());MachineFunction actual=new MachineFunction(compiled.id(),frame.signature(),frame.abi(),frame.frameRequirements(),selected.blocks());return new R8NativeSelector.FunctionBody(actual,actualScratch,scratchOffset,selected.fixups(),values,prefix+"-entry",epilogue.labelId());
    }
}
