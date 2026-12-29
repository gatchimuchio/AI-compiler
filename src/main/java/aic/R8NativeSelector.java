package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.*;
import aic.R8NativeValueLowering.Registers;
import aic.R8NativeValueLowering.Slot;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeGuardLowering.StepSlot;
import aic.R8TypedCore.*;
import aic.R8SymbolCodec.RecordValue;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Actual typed source CFG selection into word MIR and guarded private calls. */
final class R8NativeSelector {
    record FunctionBinding(ContentRef signature,Map<String,Object> abi,ContentRef frameRequirements,String section,String bodyId,long outgoingBytes){
        FunctionBinding{Objects.requireNonNull(signature);abi=Map.copyOf(abi);Objects.requireNonNull(frameRequirements);if(outgoingBytes<0||outgoingBytes%8!=0)throw defect("Invalid actual outgoing frame bound");}
    }
    record FunctionBody(MachineFunction function,long scratchBytes,long scratchOffset,List<Fixup> fixups,Map<String,String> valueRegisters,String entryLabel,String returnLabel,R8AbiVariadic.CursorPlan cursorPlan){
        FunctionBody{fixups=List.copyOf(fixups);valueRegisters=Map.copyOf(valueRegisters);}
        FunctionBody(MachineFunction function,long scratchBytes,long scratchOffset,List<Fixup> fixups,Map<String,String> valueRegisters,String entryLabel,String returnLabel){this(function,scratchBytes,scratchOffset,fixups,valueRegisters,entryLabel,returnLabel,null);}
    }
    record Admission(R8LegalIR.Operation operation,StepSlot slot,Reg ordinal){}
    record PendingPhi(Slot source,Slot destination,List<Reg> staged,R8LegalIR.Operation operation){PendingPhi{staged=List.copyOf(staged);}}
    interface Continuation {
        void terminal(int status,String outcome,String diagnostic,Reg lane);
        void observedHelperTrap();
        void observedHelperBlocked();
        void observedCallTerminal(int status,Reg callerObservation,boolean unknown);
        void completedEdge(String edge);
    }
    /** Internal DP15 runtime bridge selected from the actual protected layout, plan and service bindings. */
    interface Boundary {
        FunctionBinding function(Function function);
        void enter(R8WordBuilder b,Function function,Registers values,NativeContext context,Label preflightFailure,Label unknown);
        StepSlot step(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Label invalid);
        Reg cooperativeCheckpoint(R8WordBuilder b,NativeContext context,Admission admission,Label unknown);
        Reg observation(R8WordBuilder b,NativeContext context,Admission admission,String outcome,String diagnostic,Reg lane,Label invalid);
        void verifyHelperTrap(R8WordBuilder b,NativeContext context,Admission admission,Label invalid);
        Reg observedFailureExit(R8WordBuilder b,NativeContext context,Admission admission,R8CallRuntime.Cause cause,Label invalid);
        Reg observedCancellationExit(R8WordBuilder b,NativeContext context,Admission admission,Reg actualStopIntent,Reg blockedSourceObservation,Label unknown);
        void verifyCallTerminal(R8WordBuilder b,NativeContext context,Admission admission,int status,Reg callerObservation,Label invalid);
        void leave(R8WordBuilder b,Function function,NativeContext context,Slot result,Admission admission,Continuation continuation,Label invalid);
        void finalizeFrame(R8WordBuilder b,NativeContext context,int status,Label unknown);
        void symbolicConstant(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,R8LogicalValue.Value value,Slot result,Label invalid);
        void runtime(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Registers values,Admission admission,Continuation continuation,Label invalid);
        void control(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,Registers values,Admission admission,Continuation continuation,Label invalid);
        List<Reg> stageManagedPhi(R8WordBuilder b,NativeContext context,Slot source,Slot destination,R8LegalIR.Operation operation,R8NativeAggregateValueLowering.PhiOwners owners,Label invalid);
        void publishManagedPhi(R8WordBuilder b,NativeContext context,List<PendingPhi> actual,Label invalid);
        R8NativeManagedLowering.Environment managed(R8WordBuilder b,NativeContext context,Function function,Label invalid);
        Reg denied(R8WordBuilder b,NativeContext context,boolean gateClosed);
        Reg holdGateDenial(R8WordBuilder b,NativeContext context,Reg originalStatus,Label unknown);
    }
    private static AicException defect(String text){return new AicException("E_LOWERING",text);}
    private final R8LegalIR.Result legal;
    private final R8SemanticValidation.Accepted accepted;
    private final R8LoweringPasses.Prepared prepared;
    private final R8ConstantData.ConstantPool constants;
    private final Boundary boundary;
    private final Function function;
    private final FunctionBinding binding;
    private final R8WordBuilder builder;
    private final Registers registers;
    private final NativeContext context;
    private final Label epilogue,invalid,rejected,prestart;
    private final Map<String,Label> blocks=new LinkedHashMap<>(),edges=new LinkedHashMap<>();
    private final Map<String,R8LegalIR.Operation> operations=new LinkedHashMap<>();
    private final Map<String,R8NumericDomain.Binding> numeric=new LinkedHashMap<>();
    private final R8SymbolJson.Checkpoint checkpoint;
    private final long scratchOffset;
    private final String declaration;
    private Admission active;

    private R8NativeSelector(R8LegalIR.Result legal,R8LoweringPasses.Prepared prepared,R8SemanticValidation.Accepted accepted,R8ConstantData.ConstantPool constants,Boundary boundary,Function function,R8SymbolJson.Checkpoint checkpoint){
        this.legal=Objects.requireNonNull(legal);this.prepared=Objects.requireNonNull(prepared);this.accepted=Objects.requireNonNull(accepted);this.constants=Objects.requireNonNull(constants);this.boundary=Objects.requireNonNull(boundary);this.function=Objects.requireNonNull(function);this.checkpoint=checkpoint;
        if(prepared.legal()!=legal)throw defect("Actual optimized legal graph differs");
        if(legal.graph()!=accepted.graph()||accepted.graph().functions().get(function.id())!=function)throw defect("Machine selection requires the actual accepted function");
        binding=boundary.function(function);Objects.requireNonNull(binding);String body=binding.bodyId(),section=binding.section();
        Reg scratch=new Reg(new Register("VIRTUAL",body+"-scratch-base","GPR",64));Reg status=R8NativePrivateCalls.status(legal.graph().target());
        epilogue=new Label(body+"-return",section,null);invalid=new Label(body+"-invalid",section,null);rejected=new Label(body+"-denied",section,null);prestart=new Label(body+"-prestart",section,null);
        declaration=legal.operations().stream().filter(o->o.opcode().equals("function.declare")&&function.id().equals(o.source().function())).findFirst().orElseThrow(()->defect("Function declaration lowering evidence missing")).id();
        builder=new R8WordBuilder(legal.graph().target(),body,section,List.of(declaration),scratch,status,epilogue,this::trap,null,checkpoint);
        registers=new Registers(builder,legal,function);
        List<Reg> input=R8NativePrivateCalls.arguments(legal.graph().target());List<Reg> received=new ArrayList<>();for(Reg actual:input){Reg word=builder.fresh("private-input");builder.move(word,actual);builder.pointer(word,"HEAP");received.add(word);}
        context=new NativeContext(received.get(0),received.get(1),received.get(2),received.get(3));
        long outgoing=Math.max(binding.outgoingBytes(),R8NativePrivateCalls.homeBytes(legal.graph().target()));scratchOffset=Math.addExact(outgoing,15)&-16L;
        initializeScratch(builder,scratch,scratchOffset);
        for(R8TypedCore.Block block:function.blocks().values())blocks.put(block.id(),builder.label("source-block"));
        for(Edge edge:function.edges().values())edges.put(edge.id(),builder.label("source-edge"));
        for(var operation:legal.operations())if(function.id().equals(operation.source().function())&&operation.node()!=null){if(operations.putIfAbsent(operation.node().id(),operation)!=null)throw defect("Duplicate selected source node");}
        for(var number:accepted.numeric())if(function.id().equals(number.function()))numeric.put(number.node().node().id(),number);
        Map<String,String> aliases=new LinkedHashMap<>();for(var op:operations.values()){
            var rewrite=prepared.rewrite(op.id());if(rewrite!=null&&rewrite.kind()==R8StrictOptimization.Kind.COPY)aliases.put(op.node().id(),rewrite.valueId());
        }
        for(var alias:aliases.entrySet()){
            String target=alias.getValue();java.util.Set<String> seen=new java.util.HashSet<>();seen.add(alias.getKey());while(aliases.containsKey(target)){if(!seen.add(target))throw defect("Strict optimized alias cycle");target=aliases.get(target);}
            registers.aliasValue(alias.getKey(),target);
        }
    }
    static FunctionBody select(R8LegalIR.Result legal,R8LoweringPasses.Prepared prepared,R8SemanticValidation.Accepted accepted,R8ConstantData.ConstantPool constants,Boundary boundary,Function function,R8SymbolJson.Checkpoint checkpoint){return new R8NativeSelector(legal,prepared,accepted,constants,boundary,function,checkpoint).select();}
    private static void initializeScratch(R8WordBuilder b,Reg scratch,long offset){
        String isa=R8MirForms.isa(b.target());Reg sp=new Reg(new Register("PHYSICAL",isa.equals("x86_64")?"rsp":isa.equals("aarch64")?"sp":"x2","GPR",64));
        if(isa.equals("aarch64"))b.direct("add.imm",Map.of("sf",new Imm(BigInteger.ONE,1,"UNSIGNED"),"sh",new Imm(BigInteger.ZERO,1,"UNSIGNED"),"imm12",new Imm(BigInteger.ZERO,12,"UNSIGNED"),"rn",sp,"rd",scratch));
        else b.move(scratch,sp);b.pointer(scratch,"STACK");if(offset!=0)b.binary("ADD",scratch,scratch,b.literal(offset));
    }
    private R8LegalIR.Operation operation(Node node){var actual=operations.get(node.id());if(actual==null||actual.node()!=node)throw defect("Actual legal operation missing: "+node.id());return actual;}
    private Label edge(String id){Label actual=edges.get(id);if(actual==null)throw defect("Absent actual selected edge label: "+id);return actual;}
    private Admission admit(R8LegalIR.Operation op){
        if(active!=null||op.charges().stream().filter(c->c.kind().equals("ORIGINAL_AIC_STEP")).count()!=1)throw defect("Missing or overlapping semantic occurrence admission");
        builder.source(List.of(op.id()),List.of());StepSlot slot=boundary.step(builder,context,op,invalid);Reg ordinal=R8NativeGuardLowering.emitStep(builder,context,slot,R8NativeGuardLowering.occurrenceEmitter(invalid),rejected,invalid,List.of(op.id()),op.charges().stream().filter(c->c.kind().equals("ORIGINAL_AIC_STEP")).map(R8LegalIR.Charge::id).toList());
        active=new Admission(op,slot,ordinal);if(!op.opcode().equals("phi"))cooperativeCheckpoint();return active;
    }
    private Reg finishAdmission(String outcome,String diagnostic,Reg lane){
        if(active==null)throw defect("Native result has no actual admitted semantic occurrence");Reg observation=boundary.observation(builder,context,active,outcome,diagnostic,lane,invalid);
        R8NativeGuardLowering.settleOccurrence(builder,active.slot(),active.ordinal(),observation,outcome.equals("UNKNOWN"),invalid);active=null;return observation;
    }
    private void cooperativeCheckpoint(){
        Admission source=active;Reg actual=boundary.cooperativeCheckpoint(builder,context,source,invalid);Label proceed=builder.label("task-source-continue"),known=builder.label("task-cancellation-closure-known");builder.branchZero(actual,proceed);
        Reg blocked=finishAdmission("BLOCKED",null,null);active=source;Reg closed=boundary.observedCancellationExit(builder,context,source,actual,blocked,invalid);builder.branchZero(builder.binary("XOR",closed,builder.literal(1)),known);boundary.finalizeFrame(builder,context,2,invalid);builder.status(2);builder.mark(known);boundary.finalizeFrame(builder,context,1,invalid);builder.status(1);builder.mark(proceed);
    }
    private void trap(R8WordBuilder b,String code,Reg lane){
        if(b!=builder||active==null)throw defect("Native trap lacks exact active source operation");
        // Emission builds both dynamic paths. Preserve the compile-time ticket for the nontrapping continuation.
        Admission saved=active;finishAdmission("TRAPPED",code,lane);active=saved;
        knownFailureExit(saved,R8CallRuntime.Cause.TRAP_EXIT,1);
        boundary.finalizeFrame(builder,context,1,invalid);
    }
    private void knownFailureExit(Admission actual,R8CallRuntime.Cause cause,int primaryStatus){
        Reg closure=boundary.observedFailureExit(builder,context,actual,cause,invalid);
        Label known=builder.label("known-frame-failure-closed");
        builder.branchZero(builder.binary("XOR",closure,builder.literal(primaryStatus)),known);
        boundary.finalizeFrame(builder,context,2,invalid);builder.status(2);builder.mark(known);
    }
    private final Continuation continuation=new Continuation(){
        @Override public void terminal(int status,String outcome,String diagnostic,Reg lane){Admission saved=active;finishAdmission(outcome,diagnostic,lane);active=saved;boundary.finalizeFrame(builder,context,status,invalid);builder.status(status);}
        @Override public void observedHelperTrap(){if(active==null)throw defect("Actual helper trap lacks caller admission");boundary.verifyHelperTrap(builder,context,active,invalid);knownFailureExit(active,R8CallRuntime.Cause.TRAP_EXIT,1);boundary.finalizeFrame(builder,context,1,invalid);builder.status(1);}
        @Override public void observedHelperBlocked(){if(active==null)throw defect("Actual helper refusal lacks caller admission");Admission saved=active;finishAdmission("BLOCKED",null,null);active=saved;knownFailureExit(saved,R8CallRuntime.Cause.BLOCKED,1);boundary.finalizeFrame(builder,context,1,invalid);builder.status(1);}
        @Override public void observedCallTerminal(int status,Reg callerObservation,boolean unknown){
            if(active==null||status<1||status>2||unknown!=(status==2))throw defect("Actual entered caller terminal outcome differs");
            boundary.verifyCallTerminal(builder,context,active,status,callerObservation,invalid);R8NativeGuardLowering.settleOccurrence(builder,active.slot(),active.ordinal(),callerObservation,unknown,invalid);boundary.finalizeFrame(builder,context,status,invalid);builder.status(status);
        }
        @Override public void completedEdge(String target){Admission saved=active;finishAdmission("COMPLETED",null,null);active=saved;builder.jump(edge(target));}
    };
    private void lower(Node node){
        R8LegalIR.Operation op=operation(node);Admission admission=admit(op);
        var rewrite=prepared.rewrite(op.id());
        if(rewrite!=null){
            switch(rewrite.kind()){
                case CONSTANT->{if(!R8NativeValueLowering.emitConstant(builder,registers.value(node.id()),rewrite.constant()))throw defect("Actual strict folded value lacks exact machine representation");}
                case TRAP->{builder.trap(rewrite.trap(),rewrite.lane()==null?null:builder.literal(rewrite.lane()));active=null;builder.mark(builder.label("unreachable-after-proved-trap"));return;}
                case COPY,DCE->{ /* The original source admission and completion still execute. */ }
                case EDGE->throw defect("Selected edge rewrite assigned to nonterminating operation");
            }
            finishAdmission("COMPLETED",null,null);return;
        }
        if(node.opId().equals("const.value")){
            RecordValue source=R8TypedCore.record(node.operands().get(0));R8LogicalValue.Value value=constants.value(R8TypedCore.text(source,"id"));Slot result=registers.value(node.id());
            if(!R8NativeValueLowering.emitConstant(builder,result,value))boundary.symbolicConstant(builder,context,op,value,result,invalid);
        }else if(op.route().equals("RUNTIME")||java.util.Set.of("call.direct","call.indirect","function.address").contains(node.opId()))boundary.runtime(builder,context,op,registers,admission,continuation,invalid);
        else if(R8NativeValueLowering.numeric(numeric.get(node.id())))R8NativeValueLowering.emitNumeric(builder,numeric.get(node.id()),registers);
        else R8NativeValueLowering.emitManaged(builder,node,registers,boundary.managed(builder,context,function,invalid));
        finishAdmission("COMPLETED",null,null);
    }
    private Reg word(Slot value){if(value.registers().size()!=1)throw defect("Expected exactly one machine word for "+value.id());return value.registers().get(0);}
    private String attr(Node node,String name){return R8TypedCore.text(node.attributes(),name);}
    private void terminate(Node node){
        R8LegalIR.Operation op=operation(node);Admission admission=admit(op);
        var rewrite=prepared.rewrite(op.id());if(rewrite!=null){if(rewrite.kind()!=R8StrictOptimization.Kind.EDGE||!op.edges().contains(rewrite.edge()))throw defect("Strict optimized terminator does not bind an actual original edge");finishAdmission("COMPLETED",null,null);builder.jump(edge(rewrite.edge()));return;}
        switch(node.opId()){
            case "br"->{finishAdmission("COMPLETED",null,null);builder.jump(edge(attr(node,"edge")));}
            case "cond_br"->{Reg condition=word(registers.operands(node).get(0));finishAdmission("COMPLETED",null,null);builder.branchZero(condition,edge(attr(node,"false_edge")));builder.jump(edge(attr(node,"true_edge")));}
            case "switch"->{
                Slot selected=registers.operands(node).get(0);finishAdmission("COMPLETED",null,null);
                for(RecordValue c:R8TypedCore.records(node.attributes(),"cases")){
                    var raw=c.field("value");BigInteger bits=selected.type().kind()==TypeKind.BOOL?(R8TypedCore.bool(c,"value")?BigInteger.ONE:BigInteger.ZERO):R8CoreTypes.integerFor(raw,selected.type().width(),selected.type().signed()).and(BigInteger.ONE.shiftLeft(selected.type().width()).subtract(BigInteger.ONE));
                    Reg mismatch=builder.literal(0);for(int i=0;i<selected.registers().size();i++)mismatch=builder.binary("OR",mismatch,builder.binary("XOR",selected.registers().get(i),builder.literal(bits.shiftRight(64*i).and(R8NativeNumerics.MASK64))));
                    builder.branchZero(mismatch,edge(R8TypedCore.text(c,"edge_id")));
                }
                builder.jump(edge(attr(node,"default_edge")));
            }
            case "ret"->{List<Slot> inputs=registers.operands(node);boundary.leave(builder,function,context,inputs.isEmpty()?null:inputs.get(0),admission,continuation,invalid);finishAdmission("COMPLETED",null,null);boundary.finalizeFrame(builder,context,0,invalid);builder.status(0);}
            case "trap","error.return","exception.raise","resume","invoke"->{boundary.control(builder,context,function,op,registers,admission,continuation,invalid);active=null;}
            default->throw defect("Absent exact native terminator lowering "+node.opId());
        }
    }
    private static boolean managedPhi(Slot value){return value.type().linear()||value.pieces().stream().anyMatch(p->p.representation().equals("PROTECTED_DESCRIPTOR")||p.path().stream().anyMatch(s->s.kind().equals("UNION_MEMBER")||s.kind().equals("VARIANT_PAYLOAD")));}
    private void lowerEdge(Edge edge){
        builder.mark(edge(edge.id()));R8TypedCore.Block target=function.blocks().get(edge.targetBlock());List<PendingPhi> pending=new ArrayList<>();
        var edgePlan=prepared.phi(function.id(),edge.id());if(!edgePlan.sourceBlock().equals(edge.sourceBlock())||!edgePlan.targetBlock().equals(edge.targetBlock())||!edgePlan.payloadKind().equals(edge.payloadKind().name()))throw defect("Prepared Phi plan differs from actual selected source edge");
        int transferIndex=0;List<R8LegalIR.Charge> charges=new ArrayList<>();R8NativeAggregateValueLowering.PhiOwners owners=target.phis().isEmpty()?null:R8NativeAggregateValueLowering.phiOwners(builder,edgePlan.transfers().size());
        for(Node phi:target.phis()){
            R8LegalIR.Operation op=operation(phi);admit(op);
            RecordValue incoming=R8TypedCore.records(phi.syntax(),"incomings").stream().filter(r->R8TypedCore.text(r,"edge_id").equals(edge.id())).findFirst().orElseThrow(()->defect("Selected Phi edge is absent"));
            Slot source=registers.reference(R8TypedCore.record(incoming.field("value"))),destination=registers.value(phi.id());
            if(!source.type().id().equals(destination.type().id()))throw defect("Actual Phi TypeId differs");
            if(source.pieces().size()!=destination.pieces().size())throw defect("Actual Phi piece geometry population differs");
            for(int i=0;i<source.pieces().size();i++){
                if(transferIndex>=edgePlan.transfers().size())throw defect("Prepared Phi transfer population is incomplete");var transfer=edgePlan.transfers().get(transferIndex++);var from=source.pieces().get(i);var to=destination.pieces().get(i);
                if(!transfer.source().equals(from.id())||!transfer.destination().equals(to.id())||!transfer.typeId().equals(to.type().id())||transfer.bitWidth()!=to.bitWidth())throw defect("Prepared Phi transfer differs from actual selected source/target pieces");
            }
            charges.addAll(op.charges());
            List<Reg> staged=managedPhi(source)?boundary.stageManagedPhi(builder,context,source,destination,op,owners,invalid):R8NativeValueLowering.snapshot(builder,source);
            pending.add(new PendingPhi(source,destination,staged,op));finishAdmission("PHI_STAGED",null,null);
        }
        if(transferIndex!=edgePlan.transfers().size()||!charges.equals(edgePlan.charges()))throw defect("Prepared Phi charge/transfer population differs");
        List<PendingPhi> managed=pending.stream().filter(p->managedPhi(p.source())).toList();if(!managed.isEmpty())boundary.publishManagedPhi(builder,context,managed,invalid);
        for(PendingPhi phi:pending)if(!managedPhi(phi.source())){
            builder.source(List.of(phi.operation().id()),List.of());R8NativeValueLowering.copy(builder,phi.destination().registers(),phi.staged());
        }
        builder.source(List.of(operation(function.blocks().get(edge.sourceBlock()).terminator()).id()),List.of());builder.jump(blocks.get(target.id()));
    }
    private void failure(Label label,boolean gateClosed){
        builder.mark(label);builder.source(List.of(declaration),List.of());Reg observed=boundary.denied(builder,context,gateClosed);Label unknown=builder.label("failure-unknown");
        if(gateClosed)boundary.holdGateDenial(builder,context,observed,unknown);
        builder.jump(unknown);builder.mark(unknown);builder.status(2);
    }
    private FunctionBody select(){
        boundary.enter(builder,function,registers,context,prestart,invalid);builder.jump(blocks.get(function.entry()));
        for(R8TypedCore.Block block:function.blocks().values()){
            checkpoint.check();builder.mark(blocks.get(block.id()));for(Node node:block.instructions())lower(node);terminate(block.terminator());
        }
        for(Edge edge:function.edges().values()){checkpoint.check();lowerEdge(edge);}
        failure(rejected,true);failure(invalid,false);builder.mark(prestart);builder.source(List.of(declaration),List.of());builder.status(3);builder.mark(epilogue);builder.terminate();
        R8WordBuilder.Output selected=builder.finish();Map<String,String> values=new LinkedHashMap<>();for(Slot slot:registers.all().values())for(int i=0;i<slot.pieces().size();i++)values.put(slot.pieces().get(i).id(),slot.registers().get(i).register().name());
        return new FunctionBody(new MachineFunction(function.id(),binding.signature(),binding.abi(),binding.frameRequirements(),selected.blocks()),Math.max(16,selected.scratchBytes()),scratchOffset,selected.fixups(),values,binding.bodyId()+"-entry",epilogue.labelId());
    }
}
