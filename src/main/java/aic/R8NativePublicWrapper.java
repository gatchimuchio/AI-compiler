package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.*;
import aic.R8NativeFrameAdmission.*;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeSectionProducer.FrameAuthority;
import aic.R8NativeSectionProducer.SymbolSpec;
import aic.R8NativeValueFrame.EntryFrames;
import aic.R8NativeValueLowering.Slot;
import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Product-owned native public entry body crossing the declared native ABI and the private typed call protocol. */
final class R8NativePublicWrapper {
    private R8NativePublicWrapper(){}
    record Binding(String exportId,String machineId,SymbolSpec symbol,R8NativeSelector.FunctionBinding function,
                   FrameAuthority frame,ContentRef exportProof,ContentRef conversion,ContentRef placement,
                   ContentRef failureContract,R8AbiClassifier.Plan abi,R8NativePlanProducer.Call call,long scratchBound){
        Binding{Objects.requireNonNull(symbol);Objects.requireNonNull(function);Objects.requireNonNull(frame);Objects.requireNonNull(abi);Objects.requireNonNull(call);if(scratchBound<0)throw invalid("Invalid wrapper frame extent bound");}
    }
    record Admission(Root root,R8NativeAbiTransfer.EntryAdmission physical){Admission{Objects.requireNonNull(root);Objects.requireNonNull(physical);}}
    record Prepared(Frames frames,FrameTicket ticket,List<Slot> arguments){Prepared{Objects.requireNonNull(frames);Objects.requireNonNull(ticket);arguments=List.copyOf(arguments);}}
    record Started(FrameTicket ticket,Reg evidence,List<Slot> arguments){Started{Objects.requireNonNull(ticket);Objects.requireNonNull(evidence);arguments=List.copyOf(arguments);}}
    record Returned(Reg status,Reg evidence){Returned{Objects.requireNonNull(status);Objects.requireNonNull(evidence);}}
    record Finished(R8NativeAbiTransfer.Image image,Reg evidence,boolean nativeReturnPermitted){Finished{Objects.requireNonNull(evidence);}}
    /** Actual provider controls native caller admission, typed boundary conversion, ownership and terminal settlement. */
    interface Provider extends R8NativeAbiTransfer.CopyOutAuthority {
        Admission admit(R8WordBuilder b,Binding binding,Root independentlyAdmitted,Label denied,Label unknown);
        Prepared prepare(R8WordBuilder b,Binding binding,Admission admission,R8NativeAbiTransfer.Arguments arguments,Label denied,Label unknown);
        Started start(R8WordBuilder b,Binding binding,Admission admission,Prepared prepared,NativeContext context,EntryFrames frames,Label unknown);
        Returned observeReturn(R8WordBuilder b,Binding binding,Admission admission,Prepared prepared,Started start,NativeContext context,Reg actualStatus,Label unknown);
        /** Called while the exact result backing remains live. This also settles typed result custody and cleanup. */
        Finished finish(R8WordBuilder b,Binding binding,Admission admission,Prepared prepared,Started start,Returned returned,
                        R8NativeHelperPlans.PacketChoice choice,Reg origin,Slot value,Label unknown);
        /** Actual native stop/containment with a nonreturning boundary contract. Status is private status or explicit admission failure. */
        void terminate(R8WordBuilder b,Binding binding,Reg status,String cause);
        /** Separate guard-owned UNKNOWN observation and bounded forced-stop request if the terminal endpoint unexpectedly returns. */
        void unexpectedTerminalReturn(R8WordBuilder b,Binding binding);
    }
    private static AicException invalid(String text){return new AicException("E_LOWERING",text);}
    private static void require(boolean value,String text){if(!value)throw invalid(text);}
    private static void scratchBase(R8WordBuilder b,Reg scratch,long offset){
        String isa=R8MirForms.isa(b.target());Reg sp=new Reg(new Register("PHYSICAL",isa.equals("x86_64")?"rsp":isa.equals("aarch64")?"sp":"x2","GPR",64));
        if(isa.equals("aarch64"))b.direct("add.imm",Map.of("sf",new Imm(BigInteger.ONE,1,"UNSIGNED"),"sh",new Imm(BigInteger.ZERO,1,"UNSIGNED"),"imm12",new Imm(BigInteger.ZERO,12,"UNSIGNED"),"rn",sp,"rd",scratch));else b.move(scratch,sp);
        b.pointer(scratch,"STACK");if(offset!=0)b.binary("ADD",scratch,scratch,b.literal(offset));
    }
    private static void matchTicket(R8WordBuilder b,FrameTicket before,FrameTicket after,Label unknown){
        equal(b,before.ticket(),after.ticket(),unknown);equal(b,before.reservation(),after.reservation(),unknown);
        equal(b,before.parentScope(),after.parentScope(),unknown);equal(b,before.recipientScope(),after.recipientScope(),unknown);
        equal(b,before.recipientIdentity(),after.recipientIdentity(),unknown);equal(b,before.recipientLifetime(),after.recipientLifetime(),unknown);
        equal(b,before.parentDepth(),after.parentDepth(),unknown);equal(b,before.reservedBefore(),after.reservedBefore(),unknown);equal(b,before.unknownHold(),after.unknownHold(),unknown);
        nonzero(b,after.startObservation(),unknown);nonzero(b,after.argumentsObservation(),unknown);
    }
    /** The provider's immutable CallPlan must already be registered for the exact same private FunctionEntry. */
    static R8NativeSelector.FunctionBody select(R8LegalIR.Result legal,R8EvidenceStore store,R8NativeSectionProducer sections,
                                               R8NativePlanProducer plans,R8NativeProtectedCalls protectedCalls,Binding binding,Provider provider,Supplier<String> ids,R8SymbolJson.Checkpoint check){
        check.check();Objects.requireNonNull(provider);var graph=legal.graph();FunctionEntry entry=binding.call().actual().entry();
        require(entry.graph()==graph&&binding.abi().target()==graph.target()&&!binding.abi().variadic(),"Actual fixed public entry and private callee graph/target must agree");
        var declaration=graph.exports().get(binding.exportId());if(declaration==null)throw invalid("Public wrapper has no accepted export declaration");
        var symbol=R8TypedCore.record(declaration.syntax().field("symbol"));
        require(R8TypedCore.text(symbol,"kind").equals("FUNCTION")&&R8TypedCore.text(symbol,"id").equals(entry.function().id()),"Actual export wrapper points at a different accepted private function");
        var fn=binding.function();var spec=binding.symbol();
        require(spec.kind().equals("FUNCTION")&&!spec.binding().equals("LOCAL")&&spec.signature().equals(fn.signature())&&Boolean.TRUE.equals(spec.attributes().get("native_export_wrapper"))&&entry.function().id().equals(spec.attributes().get("logical_function_id")),"Actual public native wrapper symbol/signature identity differs");
        require(fn.section().equals(sections.sectionId("CODE","ORDINARY"))&&fn.outgoingBytes()==binding.frame().outgoingBytes()&&binding.machineId()!=null&&!binding.machineId().equals(entry.function().id()),"Actual separate wrapper body/frame identity differs");
        for(ContentRef proof:List.of(binding.exportProof(),binding.conversion(),binding.placement(),binding.failureContract(),fn.signature(),fn.frameRequirements()))store.verifyPresent(proof);
        require(R8NativeForeignService.nativePlacement(binding.abi()).equals(store.readJson(binding.placement())),"Actual public native placement differs from checked classifier");
        require(binding.call().actual().authority().calleeKind()==R8AbiEvidence.CalleeKind.NATIVE_EXPORT_WRAPPER&&(binding.call().actual().authority().source().equals(binding.exportProof())||binding.call().actual().authority().source().equals(binding.conversion())),"Actual private public-wrapper callsite does not retain its boundary authority");
        String source=legal.operations().stream().filter(op->op.opcode().equals("function.declare")&&entry.function().id().equals(op.source().function())).findFirst().orElseThrow(()->invalid("Public wrapper lacks actual declaration source mapping")).id();
        String prefix=fn.bodyId();Label epilogue=new Label(prefix+"-return",fn.section(),null),deny=new Label(prefix+"-admission-denied",fn.section(),null),unknown=new Label(prefix+"-unknown",fn.section(),null),noncomplete=new Label(prefix+"-private-noncomplete",fn.section(),null),guardStop=new Label(prefix+"-unknown-return-from-stop",fn.section(),null);
        Reg scratch=new Reg(new Register("VIRTUAL",prefix+"-scratch-base","GPR",64));Reg status=R8NativePrivateCalls.status(graph.target());
        R8WordBuilder b=new R8WordBuilder(graph.target(),prefix,fn.section(),List.of(source),scratch,status,epilogue,null,null,check);
        long outgoing=Math.max(fn.outgoingBytes(),R8NativePrivateCalls.homeBytes(graph.target())),scratchOffset=Math.addExact(outgoing,15)&-16L;
        scratchBase(b,scratch,scratchOffset);var captured=R8NativeAbiTransfer.capture(b,binding.abi());
        Root current=protectedCalls.root(b,null,deny);Admission admission=Objects.requireNonNull(provider.admit(b,binding,current,deny,unknown));
        require(admission.root().equals(current),"Actual wrapper provider must consume independent current-worker root material");
        require(admission.physical().callerContract().equals(binding.exportProof())&&admission.physical().physicalAdmissionPlan().equals(binding.placement()),"Actual native caller authority differs from declared wrapper");
        var incoming=R8NativeAbiTransfer.read(b,captured,admission.physical(),store,provider,deny,unknown);
        Prepared prepared=Objects.requireNonNull(provider.prepare(b,binding,admission,incoming,deny,unknown));
        R8NativeValueFrame.validateRegisters(b,graph,entry.args(),prepared.arguments(),deny);
        Reg planAddress=b.fresh("wrapper-private-plan-address");R8NativeSymbolAddress.emitPrivate(b,planAddress,binding.call().address(),ids,deny);
        NativeContext context=new NativeContext(admission.root().context(),planAddress,prepared.frames().arguments().address(),prepared.frames().result().address());
        // Actual independent backing and depth grants are required before the private call can start.
        EntryFrames frames=R8NativeFrameAdmission.initializeCallerFrames(b,context,admission.root(),prepared.frames(),entry,deny);
        R8NativeFrameAdmission.reserveDepth(b,context,admission.root(),prepared.ticket(),deny);
        Started started=Objects.requireNonNull(provider.start(b,binding,admission,prepared,context,frames,unknown));
        matchTicket(b,prepared.ticket(),started.ticket(),unknown);nonzero(b,started.evidence(),unknown);
        R8NativeValueFrame.storeFrame(b,graph,frames.arguments(),started.arguments(),unknown);
        var candidate=plans.candidate(binding.call());
        Reg observed=R8NativePrivateCalls.emit(b,candidate.target(),new R8NativePrivateCalls.Pointers(context.context(),context.plan(),context.arguments(),context.stagedResult()),ids);
        Returned returned=Objects.requireNonNull(provider.observeReturn(b,binding,admission,prepared,started,context,observed,unknown));
        nonzero(b,returned.evidence(),unknown);equal(b,returned.status(),observed,unknown);
        Label completed=b.label("wrapper-private-completed");b.branchZero(returned.status(),completed);
        Label childUnknown=b.label("wrapper-child-unknown");b.branchZero(b.binary("OR",eq(b,returned.status(),b.literal(1)),eq(b,returned.status(),b.literal(3))),childUnknown);
        R8NativeFrameAdmission.failedReturn(b,context,admission.root(),prepared.ticket(),returned.evidence(),false,unknown);b.jump(noncomplete);
        b.mark(childUnknown);R8NativeFrameAdmission.failedReturn(b,context,admission.root(),prepared.ticket(),returned.evidence(),true,unknown);b.jump(unknown);
        b.mark(completed);R8NativeFrameAdmission.callerRestored(b,context,admission.root(),prepared.ticket(),unknown);
        var header=R8NativeValueFrame.readPacketHeader(b,frames.result(),unknown);
        for(var choice:entry.result().packet().choices()){
            Label next=b.label("next-wrapper-packet-alternative");
            b.branchZero(and(b,eq(b,header.kind(),b.literal(choice.code())),eq(b,header.typeIndex(),b.literal(choice.typeIndex()))),next);
            Slot value=R8NativeValueFrame.loadPacketChoice(b,graph,frames.result(),header,choice,unknown);
            // The declared boundary adapter owns permitted typed exception mapping; no arbitrary native status return.
            Finished finished=Objects.requireNonNull(provider.finish(b,binding,admission,prepared,started,returned,choice,header.origin(),value,unknown));nonzero(b,finished.evidence(),unknown);
            if(finished.nativeReturnPermitted()){
                ContentRef layout=binding.abi().hiddenReturn()!=null?binding.abi().hiddenReturn().nativeLayoutRef():binding.abi().returns().isEmpty()?null:binding.abi().returns().get(0).nativeLayoutRef();
                R8NativeAbiTransfer.publish(b,incoming,finished.image(),layout,provider,store,unknown,unknown);b.jump(epilogue);
            }else{require(choice.exception()&&finished.image()==null,"Only an actual escaping typed outcome may select the nonreturning exception boundary");provider.terminate(b,binding,header.origin(),"UNMAPPED_TYPED_EXCEPTION");b.jump(guardStop);}
            b.mark(next);
        }
        b.jump(unknown);b.mark(noncomplete);provider.terminate(b,binding,returned.status(),"PRIVATE_NONCOMPLETE");b.jump(guardStop);
        b.mark(deny);provider.terminate(b,binding,b.literal(3),"ENTRY_ADMISSION_DENIED");b.jump(guardStop);
        b.mark(unknown);provider.terminate(b,binding,b.literal(2),"ENTRY_OR_COMPLETION_UNKNOWN");b.jump(guardStop);
        // A provider violating its admitted nonreturning contract cannot return normally or be retried.
        // The mandatory independent guard records UNKNOWN and settles the forced-stop request. The hold itself gives no success evidence.
        b.mark(guardStop);provider.unexpectedTerminalReturn(b,binding);Label hold=b.label("guard-stop-pending");b.jump(hold);b.mark(hold);b.jump(hold);
        b.mark(epilogue);b.terminate();R8WordBuilder.Output output=b.finish();long scratchBytes=Math.max(16,output.scratchBytes());
        if(Math.addExact(scratchOffset,scratchBytes)>binding.scratchBound())throw new AicException("E_LIMIT","Actual selected wrapper scratch exceeds admitted frame plan bound");
        var selected=new R8NativeSelector.FunctionBody(new MachineFunction(binding.machineId(),fn.signature(),fn.abi(),fn.frameRequirements(),output.blocks()),scratchBytes,scratchOffset,output.fixups(),Map.of(),prefix+"-entry",epilogue.labelId());
        sections.registerBody(null,binding.machineId(),spec,binding.frame());sections.registerExport(binding.exportId(),spec.id(),binding.exportProof());return selected;
    }
}
