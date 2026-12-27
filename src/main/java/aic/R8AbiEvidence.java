package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8TypedCore.*;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Final D09 native frame and call artifacts, bound to the actual encoded production occurrence. */
final class R8AbiEvidence {
    static final String SCHEMA="DP09_FinalFrameArtifacts.schema.json";
    enum CalleeKind { AIC_DIRECT,AIC_IMPORT,AIC_INDIRECT,FOREIGN_BOUNDARY,NATIVE_EXPORT_WRAPPER }
    record EntryRegisters(List<String> pointers,String statusRegister){EntryRegisters{pointers=List.copyOf(pointers);}}
    static EntryRegisters privateEntry(R8Product.Target target){
        return switch(target){
            case T_LX,T_MX->new EntryRegisters(List.of("rdi","rsi","rdx","rcx"),"eax");
            case T_WX->new EntryRegisters(List.of("rcx","rdx","r8","r9"),"eax");
            case T_LA,T_MA,T_WA->new EntryRegisters(List.of("x0","x1","x2","x3"),"w0");
            case T_LR->new EntryRegisters(List.of("a0","a1","a2","a3"),"a0");
        };
    }
    record LogicalSlot(String argumentId,Type type,String slotId){
        LogicalSlot{Objects.requireNonNull(argumentId);Objects.requireNonNull(type);Objects.requireNonNull(slotId);}
    }
    record PrivatePieces(List<Map<String,Object>> pieces,List<ContentRef> layouts,BigInteger payloadStart,BigInteger totalBytes){
        PrivatePieces{pieces=List.copyOf(pieces);layouts=List.copyOf(layouts);}
    }
    /** DP15 ValueFrame header64 followed by checked DP07-aligned logical payload slots. */
    static PrivatePieces privatePieces(R8LogicalLayout.Layouts layouts,List<LogicalSlot> actualSlots,R8SymbolJson.Checkpoint checkpoint){
        BigInteger maxAlign=BigInteger.valueOf(8);Set<String> ids=new LinkedHashSet<>();
        for(LogicalSlot slot:actualSlots){
            checkpoint.check();if(!ids.add(slot.slotId())||layouts.graph().type(slot.type().id())!=slot.type())throw invalid("Private ValueFrame slot identity differs");
            R8LogicalLayout.Layout layout=layouts.get(slot.type().id());
            if(layout.storage()==R8LogicalLayout.Storage.UNSIZED)throw invalid("Void cannot occupy ValueFrame slot");
            maxAlign=maxAlign.max(layout.alignment());
        }
        BigInteger start=R8LogicalLayout.alignUp(BigInteger.valueOf(64),maxAlign),cursor=start;
        List<Map<String,Object>> pieces=new ArrayList<>();List<ContentRef> refs=new ArrayList<>();
        for(LogicalSlot slot:actualSlots){
            checkpoint.check();R8LogicalLayout.Layout layout=layouts.get(slot.type().id());cursor=R8LogicalLayout.alignUp(cursor,layout.alignment());
            Map<String,Object> location=Json.obj("kind","PRIVATE_FRAME","frame_slot_id",slot.slotId(),"offset_bytes",cursor.toString(),
                    "size_bytes",layout.size().toString(),"alignment_bytes",layout.alignment().toString());
            pieces.add(Json.obj("param_id",slot.argumentId(),"type_id",slot.type().id(),"native_layout_ref",R8SemanticValidation.option(null),"byte_offset","0","bit_offset","0",
                    "bit_width",layout.size().multiply(BigInteger.valueOf(8)).toString(),"class","PRIVATE_FRAME","location",location));
            refs.add(layouts.reference(slot.type().id()));cursor=R8LogicalLayout.alignUp(cursor.add(layout.size()),BigInteger.ONE);
        }
        return new PrivatePieces(pieces,refs,start,R8LogicalLayout.alignUp(cursor,maxAlign));
    }
    static final class Frame {
        private final R8AbiEvidence owner;private final R8AbiFramePlan.Plan plan;private final ContentRef ref;
        private Frame(R8AbiEvidence owner,R8AbiFramePlan.Plan plan,ContentRef ref){this.owner=owner;this.plan=plan;this.ref=ref;}
        ContentRef ref(){return ref;}R8AbiFramePlan.Plan plan(){return plan;}
    }
    /** Actual encoded move schedule, site, relocation and continuation observations from the downstream
     * lowerer and encoder. No emission is inferred from a register allocation plan alone. */
    interface CallAuthority {
        void verify(CallSite site,Frame frame,List<Map<String,Object>> arguments,List<Map<String,Object>> returns,
                    List<Map<String,Object>> moves,List<Map<String,Object>> returnMoves,List<ContentRef> evidence);
    }
    record CallSite(String id,Signature signature,String sourceSite,CalleeKind kind,ContentRef calleeIdentity,ContentRef moduleVersion,
                    ContentRef nativeConversion,ContentRef bridge,List<ContentRef> cleanup,List<ContentRef> ownerBorrow,
                    ContentRef effect,ContentRef resource,ContentRef callInstruction,List<ContentRef> relocations,ContentRef success,ContentRef error,ContentRef unwind){
        CallSite{Objects.requireNonNull(id);Objects.requireNonNull(signature);Objects.requireNonNull(sourceSite);Objects.requireNonNull(kind);cleanup=List.copyOf(cleanup);ownerBorrow=List.copyOf(ownerBorrow);relocations=List.copyOf(relocations);}
    }
    private final R8EvidenceStore store;private final R8StageJournal journal;private final R8StageJournal.Operation operation;
    private final R8SemanticValidation.Accepted accepted;private final ContentRef target;private final List<ContentRef> profiles;private final String prefix;
    private int frames,calls;
    R8AbiEvidence(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,R8SemanticValidation.Accepted accepted,
                 ContentRef target,List<ContentRef> profiles,String prefix){
        this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);this.operation=Objects.requireNonNull(operation);
        this.accepted=Objects.requireNonNull(accepted);this.target=Objects.requireNonNull(target);this.profiles=List.copyOf(profiles);this.prefix=Objects.requireNonNull(prefix);
        store.verifyPresent(target);running();
    }
    private static AicException invalid(String message){return new AicException("E_ABI",message);}
    private void running(){
        store.checkpointGuarded();if(operation.stage()!=R8Product.Stage.ENCODE||journal.view(operation).status()!=R8StageJournal.Status.RUNNING)throw invalid("Actual ENCODE stage required for native frame/call evidence");
    }
    private void parent(Set<ContentRef> parents,ContentRef ref){store.verifyPresent(ref);parents.add(ref);}
    private static String id(ContentRef ref){return ref.artifactId();}
    private static Object option(ContentRef ref){return R8SemanticValidation.option(ref==null||!ref.present()?null:id(ref));}
    private void requireParentId(Set<ContentRef> parents,String ref){if(parents.stream().noneMatch(p->p.artifactId().equals(ref)))throw invalid("Native ABI evidence lacks actual artifact "+ref);}
    Frame retainFrame(R8AbiFramePlan.Plan plan,long functionBytes,List<R8AbiFramePlan.EncodedEvent> prologue,List<R8AbiFramePlan.EncodedEpilogue> epilogues,
                      ContentRef encodedFunction,ContentRef reservation,List<ContentRef> unwind,List<ContentRef> related,R8AbiFramePlan.EncoderAuthority authority){
        running();R8AbiFramePlan.Request request=plan.request();
        if(request.target()!=accepted.graph().target()||!request.profileHash().equals(target.sha256()))throw invalid("Native frame target/profile differs");
        Function function=accepted.graph().functions().get(request.functionId());
        if(function==null||!R8ForeignBinding.signatureHash(function.signature(),store::checkpointGuarded).equals(request.signatureHash()))throw invalid("Native frame signature/function differs from accepted IR");
        Set<ContentRef> parents=new LinkedHashSet<>();for(ContentRef ref:related)parent(parents,ref);parent(parents,accepted.typedRef());parent(parents,encodedFunction);parent(parents,reservation);
        for(ContentRef ref:unwind)parent(parents,ref);
        for(var event:prologue)parent(parents,event.instructionRef());for(var epilogue:epilogues)for(var event:epilogue.events())parent(parents,event.instructionRef());
        requireParentId(parents,request.logicalCleanupPlanRef());requireParentId(parents,request.continuationRef());
        Map<String,Object> body=R8AbiFramePlan.bindEncoded(plan,functionBytes,prologue,epilogues,reservation,unwind,authority,store);
        ContentRef ref=store.putJson(prefix+"-frame-"+frames,SCHEMA,"FrameRecord",body);
        journal.bind(operation,R8StageJournal.Role.RUNTIME,"FRAME_RECORD/"+frames++,ref,List.copyOf(parents),profiles);return new Frame(this,plan,ref);
    }
    ContentRef retainNativeCall(CallSite site,Frame frame,R8AbiClassifier.Plan placement,List<Map<String,Object>> moves,List<Map<String,Object>> returnMoves,
                                List<ContentRef> related,CallAuthority authority){
        if(site.kind()!=CalleeKind.FOREIGN_BOUNDARY&&site.kind()!=CalleeKind.NATIVE_EXPORT_WRAPPER)throw invalid("Native boundary call kind required");
        if(placement.target()!=accepted.graph().target())throw invalid("Native call classifier target differs");
        List<Map<String,Object>> arguments=new ArrayList<>(),returns=new ArrayList<>();Set<ContentRef> parents=new LinkedHashSet<>(related);
        if(placement.hiddenReturn()!=null){arguments.add(placement.hiddenReturn().wire());parents.add(placement.hiddenReturn().nativeLayoutRef());}
        for(var argument:placement.arguments()){
            parents.add(argument.argument().nativeLayoutRef());
            for(var piece:argument.pieces()){arguments.add(piece.wire());parents.add(piece.nativeLayoutRef());}
        }
        for(var piece:placement.returns()){returns.add(piece.wire());parents.add(piece.nativeLayoutRef());}
        if(frame.plan().outgoingBytes()<placement.stackBytes().longValueExact()||frame.plan().alignment()<placement.stackAlignment().longValueExact())
            throw invalid("Actual frame outgoing extent/alignment smaller than selected native ABI placement");
        return retainCall(site,frame,arguments,returns,moves,returnMoves,List.copyOf(parents),authority);
    }
    ContentRef retainPrivateCall(CallSite site,Frame frame,PrivatePieces arguments,PrivatePieces returns,List<Map<String,Object>> moves,
                                 List<Map<String,Object>> returnMoves,List<ContentRef> related,CallAuthority authority){
        if(!Set.of(CalleeKind.AIC_DIRECT,CalleeKind.AIC_IMPORT,CalleeKind.AIC_INDIRECT).contains(site.kind())||
                !"DP09-PRIVATE-CALL".equals(site.signature().abi()))throw invalid("Exact AIC private call ABI required");
        Set<ContentRef> parents=new LinkedHashSet<>(related);parents.addAll(arguments.layouts());parents.addAll(returns.layouts());
        return retainCall(site,frame,arguments.pieces(),returns.pieces(),moves,returnMoves,List.copyOf(parents),authority);
    }
    private ContentRef retainCall(CallSite site,Frame frame,List<Map<String,Object>> arguments,List<Map<String,Object>> returns,
                                  List<Map<String,Object>> moves,List<Map<String,Object>> returnMoves,List<ContentRef> related,CallAuthority authority){
        running();if(frame.owner!=this)throw invalid("Call uses frame from different actual encoding occurrence");
        boolean nativeCall=site.kind()==CalleeKind.FOREIGN_BOUNDARY||site.kind()==CalleeKind.NATIVE_EXPORT_WRAPPER;
        if(nativeCall!=(site.nativeConversion()!=null&&site.nativeConversion().present())||
                !nativeCall&&site.bridge()!=null&&site.bridge().present())throw invalid("Call native conversion/bridge presence differs from callee kind");
        Set<ContentRef> parents=new LinkedHashSet<>();
        for(ContentRef ref:related)parent(parents,ref);
        for(ContentRef ref:List.of(accepted.typedRef(),frame.ref(),site.calleeIdentity(),site.moduleVersion(),site.effect(),site.resource(),site.callInstruction(),site.success(),site.unwind()))parent(parents,ref);
        for(ContentRef ref:new ContentRef[]{site.nativeConversion(),site.bridge(),site.error()})if(ref!=null&&ref.present())parent(parents,ref);
        for(ContentRef ref:site.cleanup())parent(parents,ref);for(ContentRef ref:site.ownerBorrow())parent(parents,ref);for(ContentRef ref:site.relocations())parent(parents,ref);
        Objects.requireNonNull(authority).verify(site,frame,arguments,returns,moves,returnMoves,List.copyOf(parents));
        Map<String,Object> body=Json.obj("call_plan_id",site.id(),"profile",accepted.graph().target().id,"profile_hash",target.sha256(),
                "signature_id",site.signature().id(),"signature_hash",R8ForeignBinding.signatureHash(site.signature(),store::checkpointGuarded),"source_site_id",site.sourceSite(),
                "callee_kind",site.kind().name(),"callee_identity_ref",id(site.calleeIdentity()),"module_version_ref",id(site.moduleVersion()),
                "native_conversion_plan_ref",option(site.nativeConversion()),"bridge_ref",option(site.bridge()),"arg_pieces",arguments,"return_pieces",returns,"frame_record_ref",id(frame.ref()),
                "parallel_move_schedule",moves,"return_extract_schedule",returnMoves,"cleanup_obligation_refs",site.cleanup().stream().map(R8AbiEvidence::id).toList(),
                "pass_borrow_owner_refs",site.ownerBorrow().stream().map(R8AbiEvidence::id).toList(),"effect_plan_ref",id(site.effect()),"resource_reservation_ref",id(site.resource()),
                "call_opcode_ref",id(site.callInstruction()),"relocation_refs",site.relocations().stream().map(R8AbiEvidence::id).toList(),"success_continuation_ref",id(site.success()),
                "error_continuation_ref",option(site.error()),"signature_unwind_ref",id(site.unwind()));
        R8Schema.ofAsset(SCHEMA).validate("CallPlan",body);verifyEvidenceParents("CallPlan",body,List.copyOf(parents));
        ContentRef ref=store.putJson(prefix+"-call-"+calls,SCHEMA,"CallPlan",body);
        journal.bind(operation,R8StageJournal.Role.MIR,"CALL_PLAN/"+calls++,ref,List.copyOf(parents),profiles);return ref;
    }
    static void verifyEvidenceParents(String definition,Map<String,Object> body,List<ContentRef> parents){
        Set<String> required=new LinkedHashSet<>();
        if(definition.equals("FrameRecord")){
            for(String key:List.of("logical_cleanup_plan_ref","continuation_ref"))required.add(Json.text(body.get(key)));
            Map<String,Object> probe=Json.object(body.get("probe_plan"));required.add(Json.text(probe.get("guard_reservation_ref")));
            optionalId(probe.get("helper_ref"),required);
            for(Object event:Json.array(body.get("prologue")))required.add(Json.text(Json.object(event).get("observed_instruction_ref")));
            for(Object item:Json.array(body.get("epilogues")))for(Object event:Json.array(Json.object(item).get("events")))required.add(Json.text(Json.object(event).get("observed_instruction_ref")));
            for(Object ref:Json.array(body.get("unwind_event_refs")))required.add(Json.text(ref));
        }else if(definition.equals("CallPlan")){
            for(String key:List.of("callee_identity_ref","module_version_ref","frame_record_ref","effect_plan_ref","resource_reservation_ref","call_opcode_ref","success_continuation_ref","signature_unwind_ref"))
                required.add(Json.text(body.get(key)));
            for(String key:List.of("native_conversion_plan_ref","bridge_ref","error_continuation_ref"))optionalId(body.get(key),required);
            for(String key:List.of("cleanup_obligation_refs","pass_borrow_owner_refs","relocation_refs"))for(Object ref:Json.array(body.get(key)))required.add(Json.text(ref));
            for(String key:List.of("arg_pieces","return_pieces"))for(Object piece:Json.array(body.get(key)))optionalId(Json.object(piece).get("native_layout_ref"),required);
            for(String key:List.of("parallel_move_schedule","return_extract_schedule"))for(Object move:Json.array(body.get(key)))optionalId(Json.object(move).get("conversion_ref"),required);
        }else throw invalid("Unknown ABI frame artifact definition");
        Set<String> actual=new LinkedHashSet<>();for(ContentRef parent:parents)if(parent.present())actual.add(id(parent));
        if(!actual.containsAll(required))throw new AicException("E_ARTIFACT_CONFLICT","Native ABI artifact lacks actual bound code/plan/observation parent");
    }
    private static void optionalId(Object value,Set<String> required){
        Object item=R8ForeignBinding.optional(value);if(item!=null)required.add(Json.text(item));
    }
}
