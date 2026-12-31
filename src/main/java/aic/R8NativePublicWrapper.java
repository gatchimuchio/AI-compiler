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
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Product-owned native public entry body crossing the declared native ABI and the private typed call protocol. */
final class R8NativePublicWrapper {
    private R8NativePublicWrapper(){}
    enum ReturnRoute { DIRECT, VARIANT_MEMBER, NONRETURNING }
    record ResultCase(String packetKind,String packetType,ReturnRoute route,String memberId,ContentRef proof){
        ResultCase{Objects.requireNonNull(packetKind);Objects.requireNonNull(route);Objects.requireNonNull(proof);if((memberId!=null)!=(route==ReturnRoute.VARIANT_MEMBER))throw invalid("Exact native boundary result-case member differs");}
    }
    record CursorBinding(R8AbiVariadic.CursorPlan plan,ContentRef bindingPlan,List<R8AbiLayout.Plan> tailConversions){CursorBinding{Objects.requireNonNull(plan);Objects.requireNonNull(bindingPlan);tailConversions=List.copyOf(tailConversions);}}
    record Binding(String exportId,String machineId,SymbolSpec symbol,R8NativeSelector.FunctionBinding function,
                   FrameAuthority frame,ContentRef exportProof,ContentRef conversion,ContentRef placement,
                   ContentRef failureContract,R8AbiClassifier.Plan abi,List<R8AbiLayout.Plan> inputConversions,R8AbiLayout.Plan resultConversion,
                   List<ResultCase> resultCases,CursorBinding cursor,R8NativePlanProducer.Call call,long scratchBound){
        Binding{Objects.requireNonNull(symbol);Objects.requireNonNull(function);Objects.requireNonNull(frame);Objects.requireNonNull(abi);Objects.requireNonNull(call);inputConversions=List.copyOf(inputConversions);resultCases=List.copyOf(resultCases);if(scratchBound<0)throw invalid("Invalid wrapper frame extent bound");}
        Binding(String exportId,String machineId,SymbolSpec symbol,R8NativeSelector.FunctionBinding function,FrameAuthority frame,ContentRef exportProof,ContentRef conversion,ContentRef placement,ContentRef failureContract,R8AbiClassifier.Plan abi,List<R8AbiLayout.Plan> inputConversions,R8AbiLayout.Plan resultConversion,List<ResultCase> resultCases,R8NativePlanProducer.Call call,long scratchBound){this(exportId,machineId,symbol,function,frame,exportProof,conversion,placement,failureContract,abi,inputConversions,resultConversion,resultCases,null,call,scratchBound);}
    }
    record Admission(Root root,R8NativeAbiTransfer.EntryAdmission physical){Admission{Objects.requireNonNull(root);Objects.requireNonNull(physical);}}
    record Prepared(Frames frames,FrameTicket ticket,List<Slot> arguments){Prepared{Objects.requireNonNull(frames);Objects.requireNonNull(ticket);arguments=List.copyOf(arguments);}}
    record Started(FrameTicket ticket,Reg evidence,List<Slot> arguments){Started{Objects.requireNonNull(ticket);Objects.requireNonNull(evidence);arguments=List.copyOf(arguments);}}
    record Returned(Reg status,Reg evidence){Returned{Objects.requireNonNull(status);Objects.requireNonNull(evidence);}}
    record Finished(Slot value,Reg evidence){Finished{Objects.requireNonNull(evidence);}}
    /** Actual provider controls native caller admission, typed boundary conversion, ownership and terminal settlement. */
    interface Provider extends R8NativeAbiTransfer.CopyOutAuthority,R8NativeCursorDecode.FixedBoundaryAuthority {
        Admission admit(R8WordBuilder b,Binding binding,Root independentlyAdmitted,Reg actualPlan,Reg frameBase,Reg frameExtent,Label denied,Label unknown);
        Prepared prepare(R8WordBuilder b,Binding binding,Admission admission,Reg actualPlan,R8NativeAbiTransfer.Arguments arguments,List<Slot> decoded,Label denied,Label unknown);
        /** Under the actual common gate, report START before the first custody mutation and commit after the exact argument receipt publication. */
        Started start(R8WordBuilder b,Binding binding,Admission admission,Prepared prepared,NativeContext context,EntryFrames frames,R8NativeCallBorrow.ArgumentReceipt receipt,Label unknown);
        Returned observeReturn(R8WordBuilder b,Binding binding,Admission admission,Prepared prepared,Started start,NativeContext context,Reg actualStatus,Label unknown);
        /** Called while the exact result backing remains live. This also settles typed result custody and cleanup. */
        Finished finish(R8WordBuilder b,Binding binding,Admission admission,Prepared prepared,Started start,Returned returned,
                        R8NativeHelperPlans.PacketChoice choice,ResultCase selected,Reg origin,Slot value,Label unknown);
        /** Actual native stop/containment with a nonreturning boundary contract. Status is private status or explicit admission failure. */
        void terminate(R8WordBuilder b,Binding binding,Reg status,String cause);
        /** Separate guard-owned UNKNOWN observation and bounded forced-stop request if the terminal endpoint unexpectedly returns. */
        void unexpectedTerminalReturn(R8WordBuilder b,Binding binding);
    }
    interface CursorProvider extends Provider,R8NativeCursorEntry.CopyAuthority,R8NativeCursorDecode.BoundaryAuthority {
        R8NativeCursorEntry.CapturedAdmission cursorAdmission(R8WordBuilder b,Binding binding,Admission actual,R8NativeCursorEntry.Layout layout,Label denied,Label unknown);
        /** Mechanical native-entry pack allocation and optional metadata conversion use the exact admitted cursor binding. */
        R8NativeCursorPack.Materialized materializeCursorPack(R8WordBuilder b,Binding binding,Admission actual,R8NativeManagedLowering.Environment environment,R8NativeCursorPack.Pending pack,Label denied,Label unknown);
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
    private static void preserve(R8WordBuilder b,R8TypedCore.Graph graph,Slot before,Slot after,boolean custody,Label unknown){
        if(before==null||after==null){require(before==after,"Actual native wrapper payload/void differs");return;}
        Slot mapped=R8NativeValueFrame.rebind(after,before.id(),before.type(),before.pieces());
        List<Reg> source=R8NativeValueLowering.snapshotActive(b,graph,before,unknown),receiving=R8NativeValueLowering.snapshotActive(b,graph,mapped,unknown);
        for(int i=0;i<source.size();i++){
            var piece=before.pieces().get(i);boolean selector=!piece.path().isEmpty()&&piece.path().get(piece.path().size()-1).kind().equals("UNION_ACTIVE_IDENTITY");
            if(!custody||selector||piece.type().kind()==R8TypedCore.TypeKind.RAW_PTR||!piece.representation().equals("PROTECTED_DESCRIPTOR"))equal(b,source.get(i),receiving.get(i),unknown);
            else if(piece.type().kind()==R8TypedCore.TypeKind.REFERENCE&&R8TypedCore.bool(piece.type().definition(),"nullable"))equal(b,eq(b,source.get(i),b.literal(0)),eq(b,receiving.get(i),b.literal(0)),unknown);
        }
    }
    private static ResultCase resultCase(Binding binding,R8NativeHelperPlans.PacketChoice choice){
        List<ResultCase> found=binding.resultCases().stream().filter(actual->actual.packetKind().equals(choice.kind())&&Objects.equals(actual.packetType(),choice.typeId())).toList();
        if(found.size()!=1)throw invalid("Actual native wrapper packet result mapping is absent or ambiguous");return found.get(0);
    }
    private static Slot mappedResult(R8WordBuilder b,Binding binding,FunctionEntry entry,ResultCase mapping,Slot payload){
        if(mapping.route()==ReturnRoute.DIRECT)return payload;
        if(mapping.route()!=ReturnRoute.VARIANT_MEMBER||binding.resultConversion()==null)throw invalid("Actual tagged native boundary result mapping unavailable");
        var type=binding.resultConversion().logicalType();var graph=entry.graph();require(type.kind()==R8TypedCore.TypeKind.VARIANT,"Actual native result mapping carrier is not the declared variant");
        var member=type.components().stream().filter(candidate->candidate.id().equals(mapping.memberId())).findFirst().orElseThrow(()->invalid("Actual mapped native result member unavailable"));
        var memberType=member.typeId()==null?null:graph.type(member.typeId());boolean empty=memberType==null||memberType.isVoid();require(empty?payload==null:payload!=null&&payload.type()==memberType,"Actual selected native result member payload differs");
        var logical=new R8LegalIR.LogicalId(entry.function().id(),"NATIVE_WRAPPER_RESULT",binding.exportId());var pieces=entry.transportPieces(logical,type);List<Reg> registers=new ArrayList<>();for(var ignored:pieces)registers.add(b.literal(0));Slot result=new Slot(logical,type,pieces,registers);
        var layout=entry.layouts().get(type.id()).variant();long tagOffset=layout.tagOffset().longValueExact(),payloadOffset=layout.payloadOffset().longValueExact();int tagWidth=graph.type(type.field("tag_type")).width();
        BigInteger bits=member.tag().and(BigInteger.ONE.shiftLeft(tagWidth).subtract(BigInteger.ONE));int tagBits=0,copied=0;
        for(int i=0;i<pieces.size();i++){
            var piece=pieces.get(i);var path=piece.path();if(path.size()==1&&path.get(0).kind().equals("VARIANT_TAG")){
                int bit=Math.toIntExact(Math.multiplyExact(Math.subtractExact(piece.byteOffset(),tagOffset),8));b.literal(registers.get(i),bits.shiftRight(bit).and(BigInteger.ONE.shiftLeft(piece.bitWidth()).subtract(BigInteger.ONE)));tagBits+=piece.bitWidth();
            }else if(!path.isEmpty()&&path.get(0).kind().equals("VARIANT_PAYLOAD")&&path.get(0).id().equals(member.id())&&path.get(0).activeTag().equals(member.tag().toString())){
                require(payload!=null,"Empty native result variant member unexpectedly has payload pieces");int found=-1;
                for(int j=0;j<payload.pieces().size();j++){
                    var source=payload.pieces().get(j);if(piece.type()==source.type()&&piece.bitWidth()==source.bitWidth()&&piece.representation().equals(source.representation())&&piece.byteOffset()==Math.addExact(payloadOffset,source.byteOffset())&&path.subList(1,path.size()).equals(source.path())){require(found<0,"Ambiguous actual native result payload piece");found=j;}
                }require(found>=0,"Actual native result variant payload piece unavailable");b.move(registers.get(i),payload.registers().get(found));copied++;
            }
        }
        require(tagBits==tagWidth&&copied==(payload==null?0:payload.pieces().size()),"Actual native result variant tag/payload mapping incomplete");return result;
    }
    /** The provider's immutable CallPlan must already be registered for the exact same private FunctionEntry. */
    static R8NativeSelector.FunctionBody select(R8LegalIR.Result legal,R8EvidenceStore store,R8NativeSectionProducer sections,
                                               R8NativePlanProducer plans,R8NativeProtectedCalls protectedCalls,Binding binding,Provider provider,Supplier<String> ids,R8SymbolJson.Checkpoint check){
        check.check();Objects.requireNonNull(provider);var graph=legal.graph();FunctionEntry entry=binding.call().actual().entry();
        require(entry.graph()==graph&&binding.abi().target()==graph.target()&&binding.abi().variadic()==(binding.cursor()!=null),"Actual public entry and private callee graph/target/variadic mode must agree");
        var declaration=graph.exports().get(binding.exportId());if(declaration==null)throw invalid("Public wrapper has no accepted export declaration");
        var symbol=R8TypedCore.record(declaration.syntax().field("symbol"));
        require(R8TypedCore.text(symbol,"kind").equals("FUNCTION")&&R8TypedCore.text(symbol,"id").equals(entry.function().id()),"Actual export wrapper points at a different accepted private function");
        var fn=binding.function();var spec=binding.symbol();
        require(spec.kind().equals("FUNCTION")&&!spec.binding().equals("LOCAL")&&spec.signature().equals(fn.signature())&&Boolean.TRUE.equals(spec.attributes().get("native_export_wrapper"))&&entry.function().id().equals(spec.attributes().get("logical_function_id")),"Actual public native wrapper symbol/signature identity differs");
        require(fn.section().equals(sections.codeSection(spec))&&fn.outgoingBytes()==binding.frame().outgoingBytes()&&binding.machineId()!=null&&!binding.machineId().equals(entry.function().id()),"Actual separate wrapper body/frame identity differs");
        for(ContentRef proof:List.of(binding.exportProof(),binding.conversion(),binding.placement(),binding.failureContract(),fn.signature(),fn.frameRequirements()))store.verifyPresent(proof);
        require(R8NativeForeignService.nativePlacement(binding.abi()).equals(store.readJson(binding.placement())),"Actual public native placement differs from checked classifier");
        int fixedCount=binding.inputConversions().size();require(fixedCount==entry.function().signature().parameters().size()&&fixedCount==binding.abi().fixedCount(),"Actual fixed native input conversion population differs");
        CursorBinding cursor=binding.cursor();
        if(cursor!=null){
            require(provider instanceof CursorProvider&&cursor.plan().caller()==binding.abi()&&cursor.plan().signature()==entry.function().signature()&&cursor.plan().fixedCount()==fixedCount&&cursor.tailConversions().size()==cursor.plan().tail().size()&&binding.abi().arguments().size()==fixedCount+cursor.tailConversions().size(),"Actual native cursor source signature/classifier/provider differs");
            store.verifyPresent(cursor.bindingPlan());require(cursor.bindingPlan().equals(binding.call().actual().authority().variadicBinding()),"Actual cursor binding does not match immutable private CallPlan");
            for(int i=0;i<cursor.tailConversions().size();i++){var plan=cursor.tailConversions().get(i);store.verifyPresent(plan.evidence());require(plan.graph()==graph&&plan.evidence().equals(cursor.plan().tail().get(i).placement().argument().nativeLayoutRef()),"Actual cursor tail conversion layout differs from classifier");}
        }else require(binding.abi().arguments().size()==fixedCount,"Nonvariadic native wrapper has surplus input pieces");
        for(int i=0;i<binding.inputConversions().size();i++){
            var plan=binding.inputConversions().get(i);store.verifyPresent(plan.evidence());require(plan.graph()==graph&&plan.evidence().equals(binding.abi().arguments().get(i).argument().nativeLayoutRef()),"Actual fixed public native conversion layout differs from classifier");
        }
        if(binding.resultConversion()!=null){store.verifyPresent(binding.resultConversion().evidence());require(binding.resultConversion().graph()==graph,"Actual native result conversion graph differs");}
        require(binding.resultCases().size()==entry.result().packet().choices().size(),"Actual native wrapper result-case population differs");
        for(var choice:entry.result().packet().choices()){
            ResultCase selected=resultCase(binding,choice);store.verifyPresent(selected.proof());
            if(selected.route()==ReturnRoute.DIRECT)require(!choice.exception()&&(choice.typeId()==null?binding.resultConversion()==null:binding.resultConversion()!=null&&choice.typeId().equals(binding.resultConversion().logicalType().id())),"Actual direct native result mapping type differs");
            else if(selected.route()==ReturnRoute.NONRETURNING)require(choice.exception(),"Known normal result cannot select native terminal failure mapping");
            else require(binding.resultConversion()!=null&&binding.resultConversion().logicalType().kind()==R8TypedCore.TypeKind.VARIANT,"Actual tagged native result mapping lacks admitted variant layout");
        }
        require(binding.call().actual().authority().calleeKind()==R8AbiEvidence.CalleeKind.NATIVE_EXPORT_WRAPPER&&(binding.call().actual().authority().source().equals(binding.exportProof())||binding.call().actual().authority().source().equals(binding.conversion())),"Actual private public-wrapper callsite does not retain its boundary authority");
        String source=legal.operations().stream().filter(op->op.opcode().equals("function.declare")&&entry.function().id().equals(op.source().function())).findFirst().orElseThrow(()->invalid("Public wrapper lacks actual declaration source mapping")).id();
        String prefix=fn.bodyId();Label epilogue=new Label(prefix+"-return",fn.section(),null),deny=new Label(prefix+"-admission-denied",fn.section(),null),unknown=new Label(prefix+"-unknown",fn.section(),null),noncomplete=new Label(prefix+"-private-noncomplete",fn.section(),null),guardStop=new Label(prefix+"-unknown-return-from-stop",fn.section(),null);
        Reg scratch=new Reg(new Register("VIRTUAL",prefix+"-scratch-base","GPR",64));Reg status=R8NativePrivateCalls.status(graph.target());
        R8WordBuilder b=new R8WordBuilder(graph.target(),prefix,fn.section(),List.of(source),scratch,status,epilogue,null,null,check);
        long outgoing=Math.max(fn.outgoingBytes(),R8NativePrivateCalls.homeBytes(graph.target()));var cursorLayout=cursor==null?null:R8NativeCursorEntry.layout(cursor.plan(),outgoing);long scratchOffset=cursorLayout==null?Math.addExact(outgoing,15)&-16L:cursorLayout.scratchOffset();
        scratchBase(b,scratch,scratchOffset);var captured=cursor==null?R8NativeAbiTransfer.capture(b,binding.abi()):R8NativeAbiTransfer.captureCursor(b,cursor.plan());
        Root current=protectedCalls.root(b,null,deny);
        Reg planAddress=b.fresh("wrapper-private-plan-address");R8NativeSymbolAddress.emitPrivate(b,planAddress,binding.call().address(),ids,deny);
        Admission admission=Objects.requireNonNull(provider.admit(b,binding,current,planAddress,captured.actualSp(),b.frameExtent(),deny,unknown));
        require(admission.root().equals(current),"Actual wrapper provider must consume independent current-worker root material");
        require(admission.physical().callerContract().equals(binding.exportProof())&&admission.physical().physicalAdmissionPlan().equals(binding.placement()),"Actual native caller authority differs from declared wrapper");
        R8NativeStaticImportInitialization.emit(b,current,sections.staticImportInitialization(),legal.graph(),ids,deny,unknown);
        R8NativeAbiTransfer.Arguments incoming;List<Slot> decoded;
        if(cursor==null){incoming=R8NativeAbiTransfer.read(b,captured,admission.physical(),store,provider,deny,unknown);decoded=R8NativeCursorDecode.decodeFixed(b,entry,incoming,binding.inputConversions(),provider,deny,unknown);}
        else{
            CursorProvider selected=(CursorProvider)provider;Reg absent=b.literal(0);NativeContext wrapperContext=new NativeContext(current.context(),planAddress,absent,absent);
            var actor=R8NativeActorLowering.privateFrameRows(b,wrapperContext,unknown);var environment=new R8NativeManagedLowering.Environment(graph,entry.layouts(),entry.typeIndices(),wrapperContext,current.actor(),actor.activeScope());
            var actual=Objects.requireNonNull(selected.cursorAdmission(b,binding,admission,cursorLayout,deny,unknown));
            var saved=R8NativeCursorEntry.saveCaptured(b,environment,cursor.plan(),cursorLayout,captured,actual,admission.physical(),fn.frameRequirements(),store,deny,unknown);
            incoming=R8NativeAbiTransfer.readCursorPrefix(b,captured,cursor.plan(),admission.physical(),store,provider,deny,unknown);var images=R8NativeCursorEntry.read(b,saved,selected,deny,unknown);
            var fixed=R8NativeCursorDecode.prepareCursorPrefix(b,entry,cursor.plan(),incoming,binding.inputConversions(),provider,deny,unknown);
            var tail=R8NativeCursorDecode.prepareCursor(b,environment,entry,saved,images,cursor.tailConversions(),selected,deny,unknown);
            List<Slot> actualFixed=R8NativeCursorDecode.finishFixed(b,fixed,provider,deny,unknown);var actualTail=R8NativeCursorDecode.finishCursor(b,tail,selected,deny,unknown);
            var pack=R8NativeCursorPack.prepare(b,environment,actualTail,unknown,unknown);R8NativeCursorPack.Materialized materialized=null;
            if(pack.dynamic()||pack.countTarget()!=null||pack.sequenceTarget()!=null)materialized=Objects.requireNonNull(selected.materializeCursorPack(b,binding,admission,environment,pack,unknown,unknown));
            decoded=R8NativeCursorPack.complete(b,environment,pack,actualFixed,cursor.bindingPlan(),materialized,store,unknown);
        }
        Prepared prepared=Objects.requireNonNull(provider.prepare(b,binding,admission,planAddress,incoming,decoded,unknown,unknown));
        R8NativeValueFrame.validateRegisters(b,graph,entry.args(),prepared.arguments(),unknown);
        for(int i=0;i<decoded.size();i++)preserve(b,graph,decoded.get(i),prepared.arguments().get(i),false,unknown);
        NativeContext context=new NativeContext(admission.root().context(),planAddress,prepared.frames().arguments().address(),prepared.frames().result().address());
        // Actual independent backing and depth grants are required before the private call can start.
        var reservation=protectedCalls.reserveAdapter(b,context,admission.root(),binding.call().actual(),prepared.frames(),prepared.ticket(),planAddress,
                R8NativePrivateReceipts.SourceKind.ADMITTED_NATIVE_EXPORT,admission.physical().callerObservation(),prepared.arguments(),unknown);
        EntryFrames frames=reservation.frames();
        Started started=Objects.requireNonNull(provider.start(b,binding,admission,prepared,context,frames,protectedCalls.argumentReceipt(b,context,reservation,unknown),unknown));
        matchTicket(b,prepared.ticket(),started.ticket(),unknown);nonzero(b,started.evidence(),unknown);
        R8NativeValueFrame.validateRegisters(b,graph,entry.args(),started.arguments(),unknown);for(int i=0;i<decoded.size();i++)preserve(b,graph,decoded.get(i),started.arguments().get(i),true,unknown);
        protectedCalls.verifyAdapterArguments(b,reservation,started.ticket().startObservation(),started.ticket().argumentsObservation(),unknown);
        R8NativeValueFrame.storeFrame(b,graph,frames.arguments(),started.arguments(),unknown);
        protectedCalls.argumentPacketReady(b,context,reservation,started.arguments(),graph,unknown);
        protectedCalls.invocationIntent(b,context,reservation,unknown);
        var candidate=plans.candidate(binding.call());
        Reg observed=R8NativePrivateCalls.emit(b,candidate.target(),new R8NativePrivateCalls.Pointers(context.context(),context.plan(),context.arguments(),context.stagedResult()),ids);
        Label completed=b.label("wrapper-private-completed"),childTrap=b.label("wrapper-child-trap"),childBlocked=b.label("wrapper-child-blocked"),childUnknown=b.label("wrapper-child-unknown");
        R8NativePrivateCalls.dispatchStatus(b,observed,new R8NativePrivateCalls.StatusEdges(completed,childTrap,childUnknown,childBlocked));
        b.mark(childTrap);protectedCalls.beginFailedReturn(b,context,reservation,observed,1,unknown);
        Returned trapped=Objects.requireNonNull(provider.observeReturn(b,binding,admission,prepared,started,context,observed,unknown));nonzero(b,trapped.evidence(),unknown);equal(b,trapped.status(),observed,unknown);
        protectedCalls.failedReturn(b,context,reservation,trapped.evidence(),1,unknown);b.jump(noncomplete);
        b.mark(childBlocked);protectedCalls.beginFailedReturn(b,context,reservation,observed,3,unknown);
        Returned refused=Objects.requireNonNull(provider.observeReturn(b,binding,admission,prepared,started,context,observed,unknown));nonzero(b,refused.evidence(),unknown);equal(b,refused.status(),observed,unknown);
        protectedCalls.failedReturn(b,context,reservation,refused.evidence(),3,unknown);b.jump(noncomplete);
        b.mark(childUnknown);protectedCalls.beginFailedReturn(b,context,reservation,observed,2,unknown);b.jump(unknown);
        b.mark(completed);protectedCalls.claimReturned(b,context,reservation,observed,0,unknown);
        Returned returned=Objects.requireNonNull(provider.observeReturn(b,binding,admission,prepared,started,context,observed,unknown));nonzero(b,returned.evidence(),unknown);equal(b,returned.status(),observed,unknown);
        var header=R8NativeValueFrame.readPacketHeader(b,frames.result(),unknown);
        protectedCalls.verifyClaimedPacket(b,reservation,header.origin(),unknown);
        for(var choice:entry.result().packet().choices()){
            Label next=b.label("next-wrapper-packet-alternative");
            b.branchZero(and(b,eq(b,header.kind(),b.literal(choice.code())),eq(b,header.typeIndex(),b.literal(choice.typeIndex()))),next);
            Slot value=R8NativeValueFrame.loadPacketChoice(b,graph,frames.result(),header,choice,unknown);
            ResultCase mapping=resultCase(binding,choice);Finished finished=Objects.requireNonNull(provider.finish(b,binding,admission,prepared,started,returned,choice,mapping,header.origin(),value,unknown));nonzero(b,finished.evidence(),unknown);preserve(b,graph,value,finished.value(),true,unknown);
            protectedCalls.settleReturned(b,context,reservation,finished.evidence(),unknown);
            if(mapping.route()!=ReturnRoute.NONRETURNING){
                Slot mapped=mappedResult(b,binding,entry,mapping,finished.value());
                ContentRef layout=binding.resultConversion()==null?null:binding.resultConversion().evidence();
                String parameter=binding.abi().hiddenReturn()!=null?binding.abi().hiddenReturn().paramId():binding.abi().returns().isEmpty()?"result":binding.abi().returns().get(0).paramId();
                var image=R8NativeCursorDecode.encodeFixed(b,entry,parameter,binding.resultConversion(),mapped,provider,unknown,unknown);
                R8NativeAbiTransfer.publish(b,incoming,image,layout,provider,store,unknown,unknown);b.jump(epilogue);
            }else{provider.terminate(b,binding,header.origin(),"UNMAPPED_TYPED_EXCEPTION");if(!b.terminated())b.jump(guardStop);}
            b.mark(next);
        }
        b.jump(unknown);b.mark(noncomplete);provider.terminate(b,binding,observed,"PRIVATE_NONCOMPLETE");if(!b.terminated())b.jump(guardStop);
        b.mark(deny);provider.terminate(b,binding,b.literal(3),"ENTRY_ADMISSION_DENIED");if(!b.terminated())b.jump(guardStop);
        b.mark(unknown);provider.terminate(b,binding,b.literal(2),"ENTRY_OR_COMPLETION_UNKNOWN");if(!b.terminated())b.jump(guardStop);
        // A provider violating its admitted nonreturning contract cannot return normally or be retried.
        // The mandatory independent guard records UNKNOWN and settles the forced-stop request. The hold itself gives no success evidence.
        b.mark(guardStop);provider.unexpectedTerminalReturn(b,binding);if(!b.terminated()){Label hold=b.label("guard-stop-pending");b.jump(hold);b.mark(hold);b.jump(hold);}
        b.mark(epilogue);b.terminate();R8WordBuilder.Output output=b.finish();long scratchBytes=Math.max(16,output.scratchBytes());
        if(Math.addExact(scratchOffset,scratchBytes)>binding.scratchBound())throw new AicException("E_LIMIT","Actual selected wrapper scratch exceeds admitted frame plan bound");
        var selected=new R8NativeSelector.FunctionBody(new MachineFunction(binding.machineId(),fn.signature(),fn.abi(),fn.frameRequirements(),output.blocks()),scratchBytes,scratchOffset,output.fixups(),Map.of(),prefix+"-entry",epilogue.labelId(),cursor==null?null:cursor.plan());
        sections.registerBody(null,binding.machineId(),spec,binding.frame());sections.registerExport(binding.exportId(),spec.id(),binding.exportProof());return selected;
    }
}
