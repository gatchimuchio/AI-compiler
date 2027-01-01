package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorLowering.IdentityCurrent;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.FrameShape;
import aic.R8NativeServiceConstruction.Context;
import aic.R8NativeServiceLowering.SelectedRecipe;
import aic.R8NativeServiceResultAssembler.*;
import aic.R8NativeServiceTerminalGeometry.*;
import aic.R8NativeServiceTerminalRegistry.*;
import aic.R8NativeServiceTerminalReceipt.Snapshot;
import aic.R8NativeValueFrame.FrameAccess;
import aic.R8NativeValueLowering.Slot;
import java.util.*;
import static aic.R8NativeGuardLowering.*;
import static aic.R8NativeServiceTerminalRegistry.*;

/** Actual adopted D15 service-terminal frame decoding, typed witness custody and publication binding. */
final class R8NativeServiceTerminalTransport implements R8NativeServiceResultAssembler.Authority {
    private static final int COMPLETED=0,KNOWN_ERROR=1,PARTIAL=2,NOT_STARTED=3,UNKNOWN=4;
    /** Installed native observer operations, each with independent actual provenance. No method constructs terminal facts. */
    interface Physical extends PhysicalRegistry {
        void verifyDiagnosticLocked(R8WordBuilder b,Root root,Prepared prepared,Provider provider,Ticket ticket,Fields evidence,Label unresolved);
        void verifyCountLocked(R8WordBuilder b,Root root,Prepared prepared,Provider provider,Ticket ticket,Fields evidence,Label unresolved);
        void verifyTypedValueLocked(R8WordBuilder b,Root root,Prepared prepared,Provider provider,Ticket ticket,String role,Slot actual,Reg receipt,Label unresolved);
        void verifyCarrierLocked(R8WordBuilder b,Root root,Prepared prepared,Provider provider,Ticket ticket,Projection projection,Fields evidence,Region frame,Region bitmap,Label unresolved);
        void verifyObserverFramesLocked(R8WordBuilder b,Root root,Prepared prepared,Provider provider,Ticket ticket,Locked actual,Label unresolved);
        /** Actual protected claim, exact projection capture and publication intent. Must observe real provider state, not echo supplied words. */
        Claim claimAndCapture(R8WordBuilder b,NativeContext caller,Root root,Prepared prepared,Provider provider,Ticket ticket,Reg tag,Reg event,Slot assembled,Label unresolved);
        /** Actual post-store readback, visibility receipt and durable acknowledgement for the identical protected occurrence. */
        Reg publish(R8WordBuilder b,NativeContext caller,Root root,Prepared prepared,Provider provider,Ticket ticket,Claim claim,FrameAccess published,List<Slot> actual,Label unresolved);
        void retire(R8WordBuilder b,NativeContext caller,Root root,Prepared prepared,Provider provider,Ticket ticket,Label unresolved);
    }
    record Claim(Reg identity,Reg projectionCapture,Reg publicationIntent){
        Claim{for(Reg value:List.of(identity,projectionCapture,publicationIntent))Objects.requireNonNull(value);}
    }
    private record Witness(Root root,Snapshot snapshot,IdentityCurrent current,Reg tag,Fields evidence,List<Reg> normal,List<Reg> partial,Claim claim){
        Witness{normal=List.copyOf(normal);partial=List.copyOf(partial);}
        Witness claimed(Claim actual){return new Witness(root,snapshot,current,tag,evidence,normal,partial,actual);}
    }
    private final Prepared prepared;
    private final ContentRef registration;
    private final Provider provider;
    private final Physical physical;
    private final Map<R8WordBuilder,Witness> emitted=new IdentityHashMap<>();

    private R8NativeServiceTerminalTransport(Prepared prepared,ContentRef registration,Provider provider,Physical physical){
        this.prepared=Objects.requireNonNull(prepared);this.registration=Objects.requireNonNull(registration);this.provider=Objects.requireNonNull(provider);this.physical=Objects.requireNonNull(physical);
    }
    static Source bind(Prepared prepared,ContentRef registration,Provider provider,Physical physical){
        return new Source(registration,new R8NativeServiceTerminalTransport(prepared,registration,provider,physical));
    }
    @Override public void verifyRegistration(Context context,SelectedRecipe recipe,Source selected){
        if(context!=prepared.context()||!recipe.equals(prepared.recipe())||selected.authority()!=this||!registration.equals(selected.registration()))throw invalid("Actual terminal observer belongs to another accepted compiler occurrence");
        context.store().verifyPresent(registration);context.store().verifyPresent(prepared.reference());
        Map<String,Object> doc=context.store().readJson(registration);
        if(!prepared.reference().wire().equals(doc.get("terminal_layout_ref"))||!Archive.sha256(R8Product.current().asset(R8NativeServiceTerminalGeometry.ASSET)).equals(doc.get("adopted_transport_sha256")))throw invalid("Actual service observer registration lacks adopted terminal transport layout");
        if(!provider.wire().equals(doc.get("terminal_provider_identity")))throw invalid("Actual service terminal observer immutable provider registration differs");
        Map<String,ContentRef> refs=provider.registryRefs();context.store().verifyPresent(provider.installation());for(ContentRef ref:refs.values())if(ref.present())context.store().verifyPresent(ref);
        Map<String,ContentRef> expected=Map.of("service_binding_ref",context.binding().ref(),"selected_recipe_ref",recipe.recipeRef(),"helper_signature_ref",context.helper().signature(),"guard_binding_ref",context.guard(),"runtime_profile_ref",context.runtimeProfile());
        expected.forEach((name,value)->{if(!value.equals(refs.get(name)))throw invalid("Actual terminal observer pinned lineage differs "+name);});
        ContentRef count=refs.get("adopted_count_unit_ref"),specialization=prepared.countSpecialization();if(count.present()!=(specialization!=null&&specialization.present())||count.present()&&!count.equals(specialization))throw invalid("Actual terminal observer count specialization reference differs");
        physical.verifyInstallation(prepared,registration,provider);
    }
    @Override public Snapshot reserve(R8WordBuilder b,NativeContext caller,Root root,IdentityCurrent current,Snapshot source,Label unavailable){
        Ticket actual=R8NativeServiceTerminalRegistry.reserve(b,caller,root,prepared,provider,physical,current,source,unavailable);
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("terminal-reserved-control-invalid"),done=b.label("terminal-reserved-control-verified");acquire(b,gate);
        Locked locked=lookupLocked(b,root,prepared,provider,physical,current,source,actual,"RESERVED",bad);
        Region control=role(b,root,actual,locked,1,"CONTROL_FRAME",prepared.control(),false,bad),bitmap=role(b,root,actual,locked,2,"CONTROL_BITMAP",prepared.control(),true,bad);
        Region evidence=role(b,root,actual,locked,3,"EVIDENCE_FRAME",prepared.evidence(),false,bad),evidenceBitmap=role(b,root,actual,locked,4,"EVIDENCE_BITMAP",prepared.evidence(),true,bad);
        Fields observed=readWords(b,root,prepared.control(),control,bitmap,bad);verifyControl(b,locked,observed,evidence,evidenceBitmap,bad);
        for(String field:List.of("start_observation_id","unknown_observation_id"))constant(b,observed.get(field),0,bad);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unavailable);b.mark(done);return source.withTicket(actual);
    }

    @Override public Facts read(R8WordBuilder b,NativeContext caller,Root root,Plan selected,IdentityCurrent current,Snapshot source,
                                Reg transitionObservation,Reg originalToken,Reg tag,Reg rawError,Label unresolved){
        if(emitted.containsKey(b)||selected.source().authority()!=this||selected.context()!=prepared.context()||source.terminalTicket()==null)throw invalid("Actual terminal observer is not bound to this pre-reserved occurrence");
        Ticket actual=source.terminalTicket();Reg gate=directoryLock(b,root.directory());Label bad=b.label("terminal-observer-read-invalid"),done=b.label("terminal-observer-read-verified");acquire(b,gate);
        Locked locked=lookupLocked(b,root,prepared,provider,physical,current,source,actual,"TERMINAL_COMMITTED",bad);
        equal(b,locked.ticket().get("transition_observation_id"),transitionObservation,bad);nonzero(b,transitionObservation,bad);
        for(String field:List.of("consumer_claim_receipt_id","publication_kind","result_publication_receipt_id","suppression_receipt_id","typed_projection_capture_receipt_id","durable_ack_id","ticket_retirement_receipt_id"))constant(b,locked.ticket().get(field),0,bad);
        Region control=role(b,root,actual,locked,1,"CONTROL_FRAME",prepared.control(),false,bad),controlBitmap=role(b,root,actual,locked,2,"CONTROL_BITMAP",prepared.control(),true,bad);
        Region evidence=role(b,root,actual,locked,3,"EVIDENCE_FRAME",prepared.evidence(),false,bad),evidenceBitmap=role(b,root,actual,locked,4,"EVIDENCE_BITMAP",prepared.evidence(),true,bad);
        List<Region> common=List.of(control,controlBitmap,evidence,evidenceBitmap);for(int i=0;i<common.size();i++)for(int j=0;j<i;j++)disjoint(b,common.get(i),common.get(j),bad);
        Fields controlWords=readWords(b,root,prepared.control(),control,controlBitmap,bad),words=readWords(b,root,prepared.evidence(),evidence,evidenceBitmap,bad);
        verifyControl(b,locked,controlWords,evidence,evidenceBitmap,bad);verifyEvidence(b,locked,controlWords,words,source,tag,rawError,bad);
        Reg event=words.get("effect_event_id");
        checkedReceipt(b,root,actual,locked,words,"terminal_receipt_id","TERMINAL",event,bad);
        checkedReceipt(b,root,actual,locked,words,"authority_receipt_id","AUTHORITY",event,bad);
        // Reservation and provider admission predate the actual effect-event identity.
        receiptLocked(b,root,prepared,provider,physical,actual,locked,words.get("reservation_receipt_id"),"RESERVATION",null,bad);
        receiptLocked(b,root,prepared,provider,physical,actual,locked,physical.providerAdmissionReceiptLocked(b,root,actual,bad),"PROVIDER_ADMISSION",null,bad);
        checkedReceipt(b,root,actual,locked,words,"provider_terminal_commit_receipt_id","TERMINAL_COMMIT",event,bad);
        Receipt terminalSource=checkedReceipt(b,root,actual,locked,words,"terminal_observation_source_receipt_id","TERMINAL_SOURCE_OBSERVATION",event,bad);
        equal(b,terminalSource.get("actual_observation_identity"),transitionObservation,bad);
        receiptLocked(b,root,prepared,provider,physical,actual,locked,physical.eventIdentityReceiptLocked(b,root,actual,event,bad),"EVENT_IDENTITY_PUBLICATION",event,bad);
        checkedReceipt(b,root,actual,locked,words,"input_values_receipt_id","INPUT_VALUES",event,bad);
        checkedReceipt(b,root,actual,locked,words,"typed_result_receipt_id","TYPED_RESULT",event,bad);
        optionalReceipt(b,root,actual,locked,words.get("start_observation_receipt_id"),"START",event,bad);
        optionalReceipt(b,root,actual,locked,words.get("actual_effects_receipt_id"),"ACTUAL_EFFECTS",event,bad);
        optionalReceipt(b,root,actual,locked,words.get("actual_resource_receipt_id"),"ACTUAL_RESOURCE",event,bad);
        optionalReceipt(b,root,actual,locked,words.get("native_diagnostic_receipt_id"),"NATIVE_DIAGNOSTIC",event,bad);
        optionalReceipt(b,root,actual,locked,words.get("result_custody_receipt_id"),"RESULT_CUSTODY",event,bad);
        physical.verifyDiagnosticLocked(b,root,prepared,provider,actual,words,bad);physical.verifyCountLocked(b,root,prepared,provider,actual,words,bad);
        List<Reg> error=tail(words,"error-word-",prepared.error().words());verifyError(b,root,actual,words.get("error_present"),error,words.get("typed_result_receipt_id"),"OUTER_ERROR",bad);
        Detail detail=readDetail(b,root,actual,locked,words,event,bad);
        List<Reg> normal=blank(b,prepared.normal().words()),partial=blank(b,prepared.partial().words());
        readCarrier(b,root,actual,locked,words,tag,common,normal,partial,bad);
        physical.verifyObserverFramesLocked(b,root,prepared,provider,actual,locked,bad);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
        equal(b,words.get("original_token_id"),originalToken,unresolved);
        Witness witness=new Witness(root,source,current,tag,words,normal,partial,null);emitted.put(b,witness);
        return new Facts(words.get("terminal_observation_id"),words.get("terminal_receipt_id"),words.get("run_ledger_identity"),words.get("ledger_generation"),words.get("authority_id"),words.get("actor_id"),words.get("actor_generation"),words.get("actor_scope"),words.get("worker_id"),words.get("worker_generation"),words.get("source_site"),words.get("semantic_sequence"),words.get("admission_ordinal"),words.get("semantic_outcome_reservation_id"),words.get("semantic_outcome_sequence"),event,words.get("event_sequence"),words.get("start_code"),words.get("observed_state"),words.get("progress"),words.get("count_present"),words.get("actual_count"),words.get("original_token_id"),words.get("original_sequence"),words.get("original_predecessor"),words.get("original_state"),words.get("effect_domain"),words.get("continuation_code"),words.get("continuation_token_id"),words.get("error_present"),words.get("native_error_code"),error,detail);
    }

    private Region role(R8WordBuilder b,Root root,Ticket actual,Locked locked,int ordinal,String name,FrameShape frame,boolean bitmap,Label bad){
        return requiredRoleLocked(b,root,prepared,provider,physical,actual,locked,ordinal,name,bitmap?frame.initBitmapBytes():frame.totalBytes(),bitmap?1:frame.alignment(),bad);
    }
    private Fields readWords(R8WordBuilder b,Root root,FrameShape shape,Region frame,Region bitmap,Label bad){
        FrameAccess access=R8NativeValueFrame.bindFrame(b,shape,frame.address(),root.instance(),frame.space(),bitmap.space(),bad);equal(b,access.bitmap(),bitmap.address(),bad);
        List<Slot> actual=R8NativeValueFrame.loadFrame(b,prepared.context().accepted().graph(),access,bad);Map<String,Reg> words=new LinkedHashMap<>();
        for(int i=0;i<actual.size();i++){var slot=shape.slots().get(i);if(slot.pieces().size()!=1||slot.pieces().get(0).piece().bitWidth()!=64||words.putIfAbsent(slot.logical().id(),actual.get(i).registers().get(0))!=null)throw invalid("Actual terminal word frame is not exact u64 slot population");}
        return new Fields(words);
    }
    private static void verifyControl(R8WordBuilder b,Locked locked,Fields control,Region evidence,Region bitmap,Label bad){
        constant(b,control.get("format_version"),1,bad);
        for(String field:List.of("ticket_id","record_generation","provider_registration_id","provider_generation","runtime_instance","run_ledger_identity","ledger_generation","authority_id","actor_id","actor_generation","worker_id","worker_generation","semantic_outcome_reservation_id","semantic_outcome_sequence","reservation_receipt_id","phase","terminal_commit_receipt_id","consumer_claim_receipt_id","actor_scope","source_site","semantic_sequence","admission_ordinal","provider_admission_id","transition_observation_id","terminal_receipt_id","publication_kind","result_publication_receipt_id","suppression_receipt_id","raw_capture_receipt_id"))equal(b,control.get(field),locked.ticket().get(field),bad);
        equal(b,control.get("original_token_id"),locked.ticket().get("source_token_id"),bad);equal(b,control.get("retention_ack_id"),locked.ticket().get("durable_ack_id"),bad);
        equal(b,control.get("projection_capture_receipt_id"),locked.ticket().get("typed_projection_capture_receipt_id"),bad);equal(b,control.get("retirement_receipt_id"),locked.ticket().get("ticket_retirement_receipt_id"),bad);
        matchRegion(b,control,"evidence_frame",evidence,bad);matchRegion(b,control,"bitmap",bitmap,bad);
    }
    private static void matchRegion(R8WordBuilder b,Fields fields,String prefix,Region actual,Label bad){
        equal(b,fields.get(prefix+"_allocation_id"),actual.allocation(),bad);equal(b,fields.get(prefix+"_allocation_generation"),actual.generation(),bad);
        equal(b,fields.get(prefix+"_extent"),actual.extent(),bad);equal(b,fields.get(prefix+"_charge_id"),actual.charge(),bad);equal(b,fields.get(prefix+"_backing_receipt"),actual.receipt(),bad);
    }
    private void verifyEvidence(R8WordBuilder b,Locked locked,Fields control,Fields words,Snapshot source,Reg tag,Reg rawError,Label bad){
        constant(b,words.get("format_version"),1,bad);constant(b,words.get("detail_kind"),prepared.profile().code(),bad);constant(b,words.get("detail_word_count"),prepared.detailWords(),bad);
        constant(b,words.get("error_word_count"),prepared.error().words(),bad);equal(b,words.get("error_projection_identity"),locked.actualProvider().errorProjection(),bad);constant(b,words.get("count_unit_code"),prepared.countUnit().code(),bad);
        for(String field:List.of("ticket_id","record_generation","provider_registration_id","provider_generation","runtime_instance","run_ledger_identity","ledger_generation","authority_id","actor_id","actor_generation","actor_scope","worker_id","worker_generation","source_site","semantic_sequence","admission_ordinal","semantic_outcome_reservation_id","semantic_outcome_sequence","reservation_receipt_id","provider_admission_id","terminal_receipt_id"))equal(b,words.get(field),locked.ticket().get(field),bad);
        equal(b,words.get("terminal_observation_id"),locked.ticket().get("transition_observation_id"),bad);equal(b,words.get("provider_terminal_commit_receipt_id"),locked.ticket().get("terminal_commit_receipt_id"),bad);
        equal(b,words.get("service_observation_retention_ticket_id"),locked.ticket().get("retention_ticket_id"),bad);equal(b,words.get("start_observation_receipt_id"),control.get("start_observation_id"),bad);
        equal(b,words.get("original_token_id"),source.token(),bad);equal(b,words.get("original_sequence"),source.sequence(),bad);equal(b,words.get("original_predecessor"),source.predecessor(),bad);equal(b,words.get("effect_domain"),source.domain(),bad);
        equal(b,words.get("event_sequence"),words.get("admission_ordinal"),bad);nonzero(b,words.get("effect_event_id"),bad);equal(b,words.get("outcome_tag"),tag,bad);
        optionalWord(b,words.get("count_present"),words.get("actual_count"),bad);optionalWord(b,words.get("provider_observation_sequence_present"),words.get("provider_observation_sequence"),bad);
        if(prepared.countUnit().code()==0||prepared.countUnit().code()==13&&(prepared.countSpecialization()==null||!prepared.countSpecialization().present()))constant(b,words.get("count_present"),0,bad);
        atMost(b,words.get("error_present"),b.literal(1),bad);atMost(b,words.get("observed_state"),b.literal(2),bad);atMost(b,words.get("progress"),b.literal(4),bad);
        long started=R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","STARTED"),notStarted=R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","NOT_STARTED");
        Label startUnknown=b.label("terminal-no-required-start-receipt"),startKnown=b.label("terminal-start-receipt-checked");b.branchZero(eq(b,words.get("start_code"),b.literal(started)),startUnknown);nonzero(b,words.get("start_observation_receipt_id"),bad);b.jump(startKnown);b.mark(startUnknown);
        Label notKnown=b.label("terminal-start-unknown");b.branchZero(eq(b,words.get("start_code"),b.literal(notStarted)),notKnown);constant(b,words.get("start_observation_receipt_id"),0,bad);b.mark(notKnown);b.mark(startKnown);
        Label known=b.label("terminal-outcome-known"),knownDone=b.label("terminal-outcome-state-checked");b.branchZero(eq(b,tag,b.literal(UNKNOWN)),known);constant(b,words.get("observed_state"),2,bad);constant(b,words.get("error_present"),0,bad);b.jump(knownDone);b.mark(known);
        require(b,not(b,eq(b,words.get("observed_state"),b.literal(2))),bad);require(b,not(b,eq(b,words.get("progress"),b.literal(4))),bad);
        Label notError=b.label("terminal-no-required-error"),notComplete=b.label("terminal-not-completed"),notPartial=b.label("terminal-not-partial");
        b.branchZero(b.binary("OR",eq(b,tag,b.literal(KNOWN_ERROR)),eq(b,tag,b.literal(NOT_STARTED))),notError);constant(b,words.get("error_present"),1,bad);b.mark(notError);
        b.branchZero(eq(b,tag,b.literal(COMPLETED)),notComplete);constant(b,words.get("error_present"),0,bad);b.mark(notComplete);
        b.branchZero(eq(b,tag,b.literal(PARTIAL)),notPartial);constant(b,words.get("start_code"),started,bad);
        require(b,b.binary("OR",eq(b,words.get("progress"),b.literal(1)),eq(b,words.get("progress"),b.literal(3))),bad);b.mark(notPartial);b.mark(knownDone);
        verifyNativeCode(b,words,rawError,bad);
    }
    private static void verifyNativeCode(R8WordBuilder b,Fields words,Reg rawError,Label bad){
        Reg present=words.get("native_error_code_present"),code=words.get("native_error_code"),width=words.get("native_error_width_bits"),domain=words.get("native_error_domain_code"),endpoint=words.get("native_error_source_endpoint_index");
        optionalWord(b,present,code,bad);if(rawError!=null)equal(b,code,rawError,bad);
        Label absent=b.label("terminal-native-diagnostic-absent"),done=b.label("terminal-native-diagnostic-checked");b.branchZero(present,absent);
        nonzero(b,words.get("native_diagnostic_receipt_id"),bad);nonzero(b,domain,bad);atMost(b,domain,b.literal(7),bad);
        Label valid=b.label("terminal-native-diagnostic-width-valid");for(int bits:List.of(8,16,32,64)){
            Label next=b.label("terminal-next-native-width");b.branchZero(eq(b,width,b.literal(bits)),next);if(bits<64)atMost(b,code,b.literal((1L<<bits)-1),bad);b.jump(valid);b.mark(next);
        }b.jump(bad);b.mark(valid);nonzero(b,endpoint,bad);b.jump(done);b.mark(absent);
        constant(b,width,0,bad);constant(b,domain,0,bad);constant(b,endpoint,0,bad);b.mark(done);
    }
    private static void optionalWord(R8WordBuilder b,Reg present,Reg value,Label bad){atMost(b,present,b.literal(1),bad);Label observed=b.label("terminal-option-observed");b.branchZero(not(b,present),observed);constant(b,value,0,bad);b.mark(observed);}
    private Receipt checkedReceipt(R8WordBuilder b,Root root,Ticket actual,Locked locked,Fields words,String field,String role,Reg event,Label bad){return receiptLocked(b,root,prepared,provider,physical,actual,locked,words.get(field),role,event,bad);}
    private void optionalReceipt(R8WordBuilder b,Root root,Ticket actual,Locked locked,Reg id,String role,Reg event,Label bad){Label absent=b.label("terminal-optional-receipt-absent");b.branchZero(id,absent);receiptLocked(b,root,prepared,provider,physical,actual,locked,id,role,event,bad);b.mark(absent);}
    private static List<Reg> tail(Fields words,String prefix,int count){List<Reg> result=new ArrayList<>();for(int i=0;i<count;i++)result.add(words.get(prefix+i));return result;}
    private static List<Reg> blank(R8WordBuilder b,int count){List<Reg> result=new ArrayList<>();for(int i=0;i<count;i++){Reg value=b.fresh("terminal-typed-witness");b.literal(value,0);result.add(value);}return result;}
    private static Slot typed(Projection projection,List<Reg> words){var slot=projection.frame().slots().get(0);return new Slot(slot.logical(),slot.type(),slot.pieces().stream().map(p->p.piece()).toList(),words);}
    private void verifyError(R8WordBuilder b,Root root,Ticket actual,Reg present,List<Reg> error,Reg receipt,String role,Label bad){
        atMost(b,present,b.literal(1),bad);Label absent=b.label("terminal-typed-error-absent"),done=b.label("terminal-typed-error-checked");b.branchZero(present,absent);
        Slot slot=typed(prepared.error(),error);R8NativeValueFrame.validateCanonicalInactiveRegisters(b,prepared.context().accepted().graph(),prepared.error().frame(),List.of(slot),bad);
        physical.verifyTypedValueLocked(b,root,prepared,provider,actual,role,slot,receipt,bad);b.jump(done);b.mark(absent);for(Reg word:error)constant(b,word,0,bad);b.mark(done);
    }
    private Detail readDetail(R8WordBuilder b,Root root,Ticket actual,Locked locked,Fields words,Reg event,Label bad){
        Map<DetailField,Reg> detail=new EnumMap<>(DetailField.class);Map<String,DetailField> names=Map.ofEntries(Map.entry("close_flush_present",DetailField.CLOSE_FLUSH_PRESENT),Map.entry("read_eof",DetailField.READ_EOF),Map.entry("read_temporary",DetailField.READ_TEMPORARY),Map.entry("inner_error_present",DetailField.INNER_ERROR_PRESENT),Map.entry("region_registered",DetailField.REGION_REGISTERED),Map.entry("region_released",DetailField.REGION_RELEASED),Map.entry("region_access_progress",DetailField.REGION_ACCESS_PROGRESS),Map.entry("region_actual_bytes_present",DetailField.REGION_BYTES_PRESENT),Map.entry("region_actual_bytes",DetailField.REGION_BYTES),Map.entry("mutex_owner",DetailField.SYNC_MUTEX_OWNER),Map.entry("wake_present",DetailField.SYNC_WAKE_PRESENT),Map.entry("wake_reason",DetailField.SYNC_WAKE_REASON),Map.entry("notify_occurred",DetailField.SYNC_NOTIFY_OCCURRED),Map.entry("awakened_count_present",DetailField.SYNC_AWAKENED_COUNT_PRESENT),Map.entry("awakened_count",DetailField.SYNC_AWAKENED_COUNT),Map.entry("actor_created",DetailField.ACTOR_CREATED),Map.entry("actor_id_present",DetailField.ACTOR_ID_PRESENT),Map.entry("actor_identity",DetailField.ACTOR_IDENTITY),Map.entry("created_handle_descriptor",DetailField.ACTOR_CREATED_HANDLE),Map.entry("terminal_packet_identity",DetailField.ACTOR_TERMINAL_PACKET),Map.entry("cancel_observation",DetailField.ACTOR_CANCEL_STATE));
        names.forEach((name,field)->{Reg value=words.values().get(name);if(value!=null)detail.put(field,value);});
        if(prepared.profile().code()==8){atMost(b,words.get("region_access_progress"),b.literal(4),bad);optionalWord(b,words.get("region_actual_bytes_present"),words.get("region_actual_bytes"),bad);}
        List<Reg> inner=List.of();if(prepared.profile().code()==5||prepared.profile().code()==6){
            constant(b,words.get("inner_error_word_count"),prepared.error().words(),bad);constant(b,words.get("inner_error_base"),prepared.word("inner-error-word-0"),bad);
            inner=tail(words,"inner-error-word-",prepared.error().words());verifyError(b,root,actual,words.get("inner_error_present"),inner,words.get("typed_result_receipt_id"),"INNER_COUNTED_ERROR",bad);
        }
        List<LaneFacts> lanes=new ArrayList<>();if(prepared.profile().code()==9){
            constant(b,words.get("lane_count"),prepared.vectorLanes(),bad);constant(b,words.get("lane_value_word_count"),prepared.vectorWords(),bad);
            checkedReceipt(b,root,actual,locked,words,"lane_mask_observation_receipt_id","INPUT_VALUES",event,bad);
            for(int i=0;i<prepared.vectorLanes();i++){String prefix="lane-"+i+"-";Reg index=words.get(prefix+"lane_index"),receipt=words.get(prefix+"lane_receipt");constant(b,index,i,bad);
                receiptLocked(b,root,prepared,provider,physical,actual,locked,receipt,"ACTUAL_EFFECTS",event,bad);
                lanes.add(new LaneFacts(index,receipt,words.get(prefix+"active"),words.get(prefix+"state"),words.get(prefix+"count_present"),words.get(prefix+"actual_bytes"),words.get(prefix+"value_present"),tail(words,prefix+"observed-word-",prepared.vectorWords())));
            }
        }
        if(prepared.profile().code()==16){optionalReceipt(b,root,actual,locked,words.get("terminal_transfer_receipt_id"),"RESULT_CUSTODY",event,bad);optionalReceipt(b,root,actual,locked,words.get("terminal_metadata_retirement_receipt_id"),"ACTUAL_RESOURCE",event,bad);}
        return new Detail(detail,inner,lanes);
    }
    private void readCarrier(R8WordBuilder b,Root root,Ticket actual,Locked locked,Fields words,Reg tag,List<Region> common,List<Reg> normal,List<Reg> partial,Label bad){
        Reg kind=words.get("result_carrier_kind");atMost(b,kind,b.literal(3),bad);Label done=b.label("terminal-carrier-verified"),other=b.label("terminal-carrier-non-completed"),noPayload=b.label("terminal-carrier-no-payload");
        b.branchZero(eq(b,tag,b.literal(COMPLETED)),other);
        if(prepared.normal().present()){carrier(b,root,actual,locked,words,prepared.normal(),locked.actualProvider().normalProjection(),locked.actualProvider().normalLayout(),common,normal,bad);b.jump(done);}else b.jump(noPayload);
        b.mark(other);b.branchZero(eq(b,tag,b.literal(PARTIAL)),noPayload);
        if(prepared.partial().present()){carrier(b,root,actual,locked,words,prepared.partial(),locked.actualProvider().partialProjection(),locked.actualProvider().partialLayout(),common,partial,bad);b.jump(done);}else b.jump(bad);
        b.mark(noPayload);constant(b,kind,0,bad);for(String name:List.of("result_carrier_identity","result_carrier_generation","result_carrier_layout_identity","result_type_registry_index","result_projection_identity","carrier_observation_receipt_id"))constant(b,words.get(name),0,bad);
        absentRole(b,locked,5,bad);absentRole(b,locked,6,bad);b.mark(done);
    }
    private void carrier(R8WordBuilder b,Root root,Ticket actual,Locked locked,Fields words,Projection projection,Reg projectionId,Reg layoutId,List<Region> common,List<Reg> destination,Label bad){
        Reg kind=words.get("result_carrier_kind"),event=words.get("effect_event_id");nonzero(b,kind,bad);equal(b,words.get("result_projection_identity"),projectionId,bad);
        constant(b,words.get("result_type_registry_index"),projection.frame().slots().get(0).typeIndex(),bad);
        checkedReceipt(b,root,actual,locked,words,"carrier_observation_receipt_id","TYPED_RESULT",event,bad);
        Label physicalCarrier=b.label("terminal-physical-typed-carrier"),done=b.label("terminal-typed-carrier-captured");b.branchZero(eq(b,kind,b.literal(3)),physicalCarrier);
        if(closedProjection(projection)){
            constant(b,words.get("result_carrier_identity"),0,bad);constant(b,words.get("result_carrier_generation"),0,bad);constant(b,words.get("result_carrier_layout_identity"),0,bad);absentRole(b,locked,5,bad);absentRole(b,locked,6,bad);
            List<Reg> projected=closedWords(projection,words);Slot value=typed(projection,projected);R8NativeValueFrame.validateCanonicalInactiveRegisters(b,prepared.context().accepted().graph(),projection.frame(),List.of(value),bad);
            physical.verifyTypedValueLocked(b,root,prepared,provider,actual,"CLOSED_EVIDENCE_PROJECTION",value,words.get("typed_result_receipt_id"),bad);R8NativeValueLowering.copy(b,destination,projected);b.jump(done);
        }else b.jump(bad);
        b.mark(physicalCarrier);nonzero(b,words.get("result_carrier_identity"),bad);nonzero(b,words.get("result_carrier_generation"),bad);equal(b,words.get("result_carrier_layout_identity"),layoutId,bad);
        Region frame=role(b,root,actual,locked,5,"CARRIER_FRAME",projection.frame(),false,bad),bitmap=null;
        if(projection.frame().initBitmapBytes()>0){bitmap=role(b,root,actual,locked,6,"CARRIER_BITMAP",projection.frame(),true,bad);disjoint(b,frame,bitmap,bad);}else absentRole(b,locked,6,bad);
        for(Region r:common){disjoint(b,r,frame,bad);if(bitmap!=null)disjoint(b,r,bitmap,bad);}
        physical.verifyCarrierLocked(b,root,prepared,provider,actual,projection,words,frame,bitmap,bad);
        FrameAccess access=R8NativeValueFrame.bindFrame(b,projection.frame(),frame.address(),root.instance(),frame.space(),bitmap==null?frame.space():bitmap.space(),bad);
        equal(b,access.bitmap(),bitmap==null?b.literal(0):bitmap.address(),bad);Slot actualValue=R8NativeValueFrame.loadFrame(b,prepared.context().accepted().graph(),access,bad).get(0);
        physical.verifyTypedValueLocked(b,root,prepared,provider,actual,"RESULT_CARRIER",actualValue,words.get("typed_result_receipt_id"),bad);
        R8NativeValueLowering.copy(b,destination,actualValue.registers());b.mark(done);
    }
    private boolean closedProjection(Projection projection){
        var type=projection.frame().slots().get(0).type();String id=type.id();int profile=prepared.profile().code();
        if(closedNominal(id,"EffectObservation"))return true;
        if(profile==9){boolean writing=R8NativeExternalVector.writes(prepared.recipe().serviceId());var vector=writing?prepared.context().binding().argumentTypes().get(1):prepared.context().accepted().graph().type(prepared.context().binding().t());String lanes=vector.field("lane_count");return id.equals(writing?R8ResultTypes.helperId("VectorStorePartial",List.of(lanes)):R8ResultTypes.helperId("VectorLoadPartial",List.of(vector.elementTypeId(),lanes)));}
        return profile==8&&closedNominal(id,"RegionEffectObservation")||Set.of(5,6).contains(profile)&&closedNominal(id,"ReadOutcome","WriteOutcome")||Set.of(12,13,14).contains(profile)&&closedNominal(id,"WaitPartial","MutexObservedOwner","NotificationObservation")||Set.of(15,18).contains(profile)&&closedNominal(id,"ActorStartObservation","CancelObservation");
    }
    private static boolean closedNominal(String id,String... families){for(String family:families)if(id.equals(R8ResultTypes.helperId(family,List.of())))return true;return false;}
    private List<Reg> closedWords(Projection projection,Fields actual){
        var slot=projection.frame().slots().get(0);List<Reg> result=new ArrayList<>();int innerError=0;Map<Integer,Integer> vectorWords=new HashMap<>();
        for(var piece:slot.pieces()){
            var path=piece.piece().path();if(path.isEmpty())throw invalid("Closed terminal projection lacks adopted typed member path");
            String member=path.get(0).id(),source;
            if(closedNominal(slot.type().id(),"MutexObservedOwner","CancelObservation"))source=closedNominal(slot.type().id(),"MutexObservedOwner")?"mutex_owner":"cancel_observation";
            else source=switch(member){
                case "event_sequence","observed_state","progress"->member;
                case "actual_count"->option(path,1,"count_present","actual_count");
                case "actual"->"actual_count";
                case "eof"->"read_eof";case "temporary"->"read_temporary";
                case "error"->{if(path.get(1).kind().equals("VARIANT_TAG"))yield "inner_error_present";yield "inner-error-word-"+(innerError++);}
                case "region_registered","region_released"->member;case "access_progress"->"region_access_progress";
                case "actor_created"->member;case "actor_identity"->option(path,1,"actor_id_present","actor_identity");
                case "mutex_owner","notify_occurred"->member;case "wake_reason"->option(path,1,"wake_present","wake_reason");
                case "awakened_count"->option(path,1,"awakened_count_present","awakened_count");
                case "actual_bytes"->{if(prepared.profile().code()!=9)yield option(path,1,"region_actual_bytes_present","region_actual_bytes");int lane=lane(path,1);yield "lane-"+lane+"-"+option(path,2,"count_present","actual_bytes");}
                case "active","lane_state"->{int lane=lane(path,1);yield "lane-"+lane+"-"+(member.equals("active")?"active":"state");}
                case "observed_values"->{int lane=lane(path,1);if(path.get(2).kind().equals("VARIANT_TAG"))yield "lane-"+lane+"-value_present";
                    if(!path.get(2).id().equals("SOME"))throw invalid("Closed terminal vector payload member differs");int word=vectorWords.merge(lane,1,Integer::sum)-1;if(word>=prepared.vectorWords())throw invalid("Closed terminal vector observed word outside adopted extent");yield "lane-"+lane+"-observed-word-"+word;}
                default->throw invalid("Adopted closed typed service projection has unknown member "+member);
            };
            result.add(actual.get(source));
        }
        return List.copyOf(result);
    }
    private int lane(List<R8LegalIR.PathStep> path,int at){if(path.size()<=at||!Set.of("ARRAY","VECTOR").contains(path.get(at).kind()))throw invalid("Closed terminal vector member lacks actual lane path");int lane=Integer.parseInt(path.get(at).index());if(lane<0||lane>=prepared.vectorLanes())throw invalid("Closed terminal vector lane outside adopted extent");return lane;}
    private static String option(List<R8LegalIR.PathStep> path,int at,String present,String value){if(path.size()<=at)throw invalid("Closed terminal option lacks exact path");var part=path.get(at);if(part.kind().equals("VARIANT_TAG"))return present;if(part.id().equals("SOME"))return value;throw invalid("Closed terminal option payload path differs");}
    @Override public void preparePublication(R8WordBuilder b,NativeContext caller,Root root,Plan plan,Reg tag,Slot assembled,Label unresolved){
        Witness witness=emitted.get(b);if(witness==null||witness.claim()!=null||plan.source().authority()!=this)throw invalid("Actual service terminal observation unavailable before result claim");
        equal(b,witness.tag(),tag,unresolved);
        Label notCompleted=b.label("terminal-compare-not-completed"),done=b.label("terminal-compare-witness-checked");b.branchZero(eq(b,tag,b.literal(COMPLETED)),notCompleted);
        compareProjection(b,witness,prepared.normal(),witness.normal(),assembled,unresolved);b.jump(done);b.mark(notCompleted);
        b.branchZero(eq(b,tag,b.literal(PARTIAL)),done);compareProjection(b,witness,prepared.partial(),witness.partial(),assembled,unresolved);b.mark(done);
        Claim claim=Objects.requireNonNull(physical.claimAndCapture(b,caller,root,prepared,provider,witness.snapshot().terminalTicket(),tag,witness.evidence().get("effect_event_id"),assembled,unresolved));
        for(Reg value:List.of(claim.identity(),claim.projectionCapture(),claim.publicationIntent()))nonzero(b,value,unresolved);
        Reg gate=directoryLock(b,root.directory());Label invalid=b.label("terminal-publication-intent-invalid"),verified=b.label("terminal-publication-intent-verified");acquire(b,gate);
        Ticket ticket=witness.snapshot().terminalTicket();Locked locked=lookupLocked(b,root,prepared,provider,physical,witness.current(),witness.snapshot(),ticket,"PUBLICATION_PENDING",invalid);
        equal(b,locked.ticket().get("consumer_claim_receipt_id"),claim.identity(),invalid);equal(b,locked.ticket().get("typed_projection_capture_receipt_id"),claim.projectionCapture(),invalid);
        receiptLocked(b,root,prepared,provider,physical,ticket,locked,claim.identity(),"CONSUMER_CLAIM",witness.evidence().get("effect_event_id"),invalid);
        receiptLocked(b,root,prepared,provider,physical,ticket,locked,claim.projectionCapture(),"TYPED_PROJECTION_CAPTURE",witness.evidence().get("effect_event_id"),invalid);
        receiptLocked(b,root,prepared,provider,physical,ticket,locked,claim.publicationIntent(),"PUBLICATION_INTENT",witness.evidence().get("effect_event_id"),invalid);
        constant(b,locked.ticket().get("result_publication_receipt_id"),0,invalid);constant(b,locked.ticket().get("suppression_receipt_id"),0,invalid);
        release(b,gate);b.jump(verified);b.mark(invalid);release(b,gate);b.jump(unresolved);b.mark(verified);emitted.put(b,witness.claimed(claim));
    }
    private void compareProjection(R8WordBuilder b,Witness witness,Projection projection,List<Reg> expected,Slot assembled,Label bad){
        if(!projection.present())return;List<Reg> selected=new ArrayList<>();for(int i=0;i<assembled.pieces().size();i++){
            var path=assembled.pieces().get(i).path();boolean match=path.size()>=projection.payloadPath().size();for(int p=0;match&&p<projection.payloadPath().size();p++)match=path.get(p).id().equals(projection.payloadPath().get(p));if(match)selected.add(assembled.registers().get(i));
        }
        if(selected.size()!=expected.size())throw invalid("Actual terminal assembled typed result population differs from its adopted projection");
        for(int i=0;i<selected.size();i++)equal(b,selected.get(i),expected.get(i),bad);
    }
    @Override public void published(R8WordBuilder b,NativeContext caller,FrameAccess frame,List<Slot> actual,Label unresolved){
        Witness witness=emitted.remove(b);if(witness==null||witness.claim()==null||frame.shape()!=prepared.context().helper().result())throw invalid("Actual native terminal publication lacks the selected claim or result frame");
        List<Slot> readback=R8NativeValueFrame.loadFrame(b,prepared.context().accepted().graph(),frame,unresolved);
        if(readback.size()!=actual.size())throw invalid("Actual native result publication slot count differs");
        for(int i=0;i<readback.size();i++)for(int j=0;j<readback.get(i).registers().size();j++)equal(b,readback.get(i).registers().get(j),actual.get(i).registers().get(j),unresolved);
        Ticket ticket=witness.snapshot().terminalTicket();Reg publication=physical.publish(b,caller,witness.root(),prepared,provider,ticket,witness.claim(),frame,readback,unresolved);nonzero(b,publication,unresolved);
        Reg gate=directoryLock(b,witness.root().directory());Label bad=b.label("terminal-result-publication-invalid"),done=b.label("terminal-result-publication-observed");acquire(b,gate);
        Locked observed=lookupLocked(b,witness.root(),prepared,provider,physical,witness.current(),witness.snapshot(),ticket,"RESULT_PUBLISHED",bad);
        equal(b,observed.ticket().get("consumer_claim_receipt_id"),witness.claim().identity(),bad);equal(b,observed.ticket().get("typed_projection_capture_receipt_id"),witness.claim().projectionCapture(),bad);
        equal(b,observed.ticket().get("result_publication_receipt_id"),publication,bad);constant(b,observed.ticket().get("suppression_receipt_id"),0,bad);
        Receipt publicationReceipt=receiptLocked(b,witness.root(),prepared,provider,physical,ticket,observed,publication,"PUBLICATION",witness.evidence().get("effect_event_id"),bad);
        Label ackPending=b.label("terminal-publication-ack-pending");b.branchZero(eq(b,observed.ticket().get("phase"),b.literal(R8NativeServiceTerminalGeometry.phase("DURABLY_RETAINED"))),ackPending);
        constant(b,publicationReceipt.get("state"),3,bad);equal(b,publicationReceipt.get("durable_ack_id"),observed.ticket().get("durable_ack_id"),bad);b.mark(ackPending);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
        physical.retire(b,caller,witness.root(),prepared,provider,ticket,unresolved);
    }
}
