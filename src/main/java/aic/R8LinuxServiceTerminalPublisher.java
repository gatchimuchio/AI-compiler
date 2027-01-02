package aic;

import aic.R8GuardChannel.Ref;
import aic.R8LinuxServiceCallback.*;
import aic.R8LinuxServiceRuntimeRoot.*;
import aic.R8NativeServiceEvidenceRegistry.*;
import aic.R8NativeServiceEffectBackend.DeleteRefusal;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

/** Controller-owned physical ticket, retained receipt, and result publication
 * for one stopped Linux seek occurrence. The actual token/handle authority is
 * supplied by the native startup controller. */
final class R8LinuxServiceTerminalPublisher {
    private static final String TICKET="ticket_row",PROVIDER="provider_row",RECEIPT="receipt_binding_row",ROLE="role_backing";
    private static final List<Role> OWNED=List.of(Role.CONTROL_FRAME,Role.CONTROL_BITMAP,Role.EVIDENCE_FRAME,Role.EVIDENCE_BITMAP,Role.CARRIER_FRAME,Role.CARRIER_BITMAP);
    private final R8NativeServiceTerminalContext context;
    private final R8EffectBroker.Lease lease;
    private final R8GuardSupervisor supervisor;
    private final R8NativeServiceEvidenceRegistry registry;
    private final R8NativeServiceEffectBackend backend;
    private final R8NativeServiceTerminalInstallation installed;
    private final Bound bound;
    private final SourceAuthority authority;
    private final Site site;
    private final long deadline;
    private final boolean fileOpen,identityObserve,fileDelete,fileRoute,close,flush,counted,receiving;
    private final Ref controlLayout,evidenceLayout,normalCarrierLayout,partialCarrierLayout;
    private Ref carrierLayout;
    private final Map<String,Object> terminalLayout;
    private final Map<String,Long> ticketWords=new LinkedHashMap<>(),control=new LinkedHashMap<>();
    private final Map<Integer,Registered> receipts=new LinkedHashMap<>();
    private final List<Registered> allReceipts=new ArrayList<>();
    private final Map<BigInteger,Long> receiptAddresses=new LinkedHashMap<>();
    private byte[] providerBytes,ticketBytes;
    private long phase,ticketAddress,usedReceipts,lastReceipt,event,position,transitionObservation,consumerClaim,projectionCapture,offset,origin,deleteRemoved;
    private Source source;
    private Successor successor;
    private OpenHandle opened;
    private IdentityClaim identityClaim;
    private Map<String,Long> openWords;
    private Map<String,Long> inputs;
    private Ref startIntent,closedHandle,deletedRetirement;
    private DeleteRefusal deleteRefusal;private long deleteRefusalCause;
    private R8LinuxServiceEffects.CountedAdmission countedAdmission;
    private R8LinuxServiceEffects.Result countedResult;
    private Map<String,Long> countedWords;
    private byte[] countedOutbound,countedPrefix;
    private Ref countedConfirmation,countedRelease,countedInputProof,countedRemainder,countedUnknownProof;
    private String countedPublicationState="NOT_STARTED";private long countedUnknownObservation;
    private long countedCount,countedDisposition,countedOutcome,countedErrno;
    private boolean countedFinished,countedZero;
    private Key key;
    private Ticket ticket;
    private Ref reservation,typedResult,capture,visibility,terminalSource,resource,actualEffects;
    private R8LinuxServiceEffects.Result openResult,closeResult;
    private R8LinuxServiceCallback.Diagnostic diagnostic,partialDiagnostic;
    private int nativeErrno;
    private boolean retained,failed,retired,partialOpen,partialDelete,unknownHeld;
    private long previousOrdinal;
    private Retained durable;
    private final Map<Role,Backing> dynamicRoles=new LinkedHashMap<>();
    private final Map<Role,Long> releaseIntents=new LinkedHashMap<>();
    private final Map<Role,Ref> releaseProofs=new LinkedHashMap<>();
    boolean retired(){return retired;}
    private List<Role> physicalRoles(){List<Role> result=new ArrayList<>(OWNED);if(counted||fileOpen||fileDelete)result.addAll(List.of(Role.PARTIAL_CARRIER_FRAME,Role.PARTIAL_CARRIER_BITMAP));return result;}
    private Map<Role,long[]> roleShapes(){
        Map<Role,long[]> result=new LinkedHashMap<>();
        for(Role role:physicalRoles()){
            Ref shape=switch(role){case CONTROL_FRAME,CONTROL_BITMAP->controlLayout;case EVIDENCE_FRAME,EVIDENCE_BITMAP->evidenceLayout;case CARRIER_FRAME,CARRIER_BITMAP->normalCarrierLayout;default->partialCarrierLayout;};
            var row=read(shape);boolean bitmap=role.name().endsWith("BITMAP");
            result.put(role,new long[]{R8Budget.unsigned(row.get(bitmap?"init_bitmap_bytes":"total_bytes")),bitmap?1:R8Budget.unsigned(row.get("alignment_bytes"))});
        }
        return result;
    }

    R8LinuxServiceTerminalPublisher(R8NativeServiceTerminalContext context,R8EffectBroker.Lease lease,R8NativeServiceEvidenceRegistry registry,
            R8NativeServiceEffectBackend backend,R8NativeServiceTerminalInstallation installed,Bound bound,SourceAuthority authority,long deadline){
        this.context=Objects.requireNonNull(context);this.lease=Objects.requireNonNull(lease);this.registry=Objects.requireNonNull(registry);
        this.backend=Objects.requireNonNull(backend);this.installed=Objects.requireNonNull(installed);this.bound=Objects.requireNonNull(bound);this.authority=Objects.requireNonNull(authority);this.deadline=deadline;
        supervisor=context.supervisor();site=installed.site();providerBytes=installed.providerImage();fileOpen=site.source().service().equals("io.file.open");identityObserve=site.source().service().equals("file.identity.observe");fileDelete=site.source().service().equals("io.file.delete");fileRoute=fileOpen||identityObserve||fileDelete;close=site.source().service().equals("io.handle.close");flush=site.source().service().equals("io.stream.flush");receiving=Set.of("io.stream.read","io.console.read").contains(site.source().service());counted=receiving||Set.of("io.stream.write","io.console.write").contains(site.source().service());
        require((fileRoute||close||flush||counted||"io.stream.seek".equals(site.source().service()))&&lease.id.equals(context.leaseId()),"Actual native service controller installation differs");
        supervisor.verifyControllerNativeProof(installed.physicalRegistration());
        terminalLayout=read(site.source().plan().layout());controlLayout=ref(terminalLayout,"control_frame_ref");evidenceLayout=ref(terminalLayout,"evidence_frame_ref");
        carrierLayout=normalCarrierLayout=ref(Json.object(terminalLayout.get("normal_projection")),"frame_ref");
        partialCarrierLayout=counted||fileOpen||fileDelete?ref(Json.object(terminalLayout.get("partial_projection")),"frame_ref"):null;
        require(fileRoute||close||flush||counted||"u64".equals(Json.object(terminalLayout.get("normal_projection")).get("type_id")),"Actual seek normal carrier type differs");
    }
    List<R8LinuxLinkMeter.CallbackRegion> writable(){
        var p=bound.placement();List<R8LinuxLinkMeter.CallbackRegion> ranges=new ArrayList<>();
        ranges.add(new R8LinuxLinkMeter.CallbackRegion(p.result().address(),p.result().extent()));
        ranges.add(new R8LinuxLinkMeter.CallbackRegion(p.resultBitmap().address(),p.resultBitmap().extent()));
        ranges.add(new R8LinuxLinkMeter.CallbackRegion(installed.providerRow().address().longValueExact(),installed.providerRow().bytes()));
        ranges.add(new R8LinuxLinkMeter.CallbackRegion(installed.directoryGate(),Integer.BYTES));
        for(Role role:List.of(Role.TICKET_TABLE,Role.RECEIPT_TABLE)){
            var actual=backing(role).region();ranges.add(new R8LinuxLinkMeter.CallbackRegion(actual.address().longValueExact(),actual.bytes()));
        }
        return List.copyOf(ranges);
    }
    synchronized R8LinuxLinkMeter.CallbackResult invoke(R8LinuxLinkMeter.CallbackEntry actual,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{
        require(!failed&&!retired&&System.nanoTime()-deadline<0,"Actual seek terminal authority is closed");
        Invocation call=R8LinuxServiceCallback.capture(bound,actual.address(),actual.context(),actual.plan(),actual.arguments(),actual.result(),memory::read);
        try{
            if(unknownHeld)require(counted&&call.phase()==R8LinuxStreamServiceIssuer.UNKNOWN,"Actual unknown-held service cannot accept another execution");
            Map<String,Long> response=blankResponse();Ref proof;
            switch((int)call.phase()){
                case (int)R8LinuxStreamServiceIssuer.RESERVE->proof=reserve(call,memory,response);
                case (int)R8LinuxStreamServiceIssuer.DISPATCH->proof=counted?dispatchCounted(call,memory,response):dispatch(call,memory,response);
                case (int)R8LinuxStreamServiceIssuer.START->proof=counted?startCounted(call,memory,response):startOpen(call,memory,response);
                case (int)R8LinuxStreamServiceIssuer.CONFIRM->proof=confirmCounted(call,memory,response);
                case (int)R8LinuxStreamServiceIssuer.FINISH->proof=finishCounted(call,memory,response);
                case (int)R8LinuxStreamServiceIssuer.SETTLE->proof=settleCounted(call,memory,response);
                case (int)R8LinuxStreamServiceIssuer.ZERO->proof=zeroCounted(call,memory,response);
                case (int)R8LinuxStreamServiceIssuer.REJECT->{if(counted)proof=rejectCounted(call,memory,response);else if(fileOpen||fileDelete||identityObserve)proof=rejectRootedFile(call,memory,response);else throw blocked("Actual registered semantic-rejection terminal is unavailable for this service");}
                case (int)R8LinuxStreamServiceIssuer.UNKNOWN->proof=unknownCounted(call,memory,response);
                case (int)R8LinuxStreamServiceIssuer.CLAIM->proof=claim(call,memory,response);
                case (int)R8LinuxStreamServiceIssuer.PUBLISH->proof=publish(call,memory,response);
                case (int)R8LinuxStreamServiceIssuer.RELEASE_INTENT->proof=releaseIntent(call,memory,response);
                case (int)R8LinuxStreamServiceIssuer.RELEASE_OBSERVED->proof=releaseObserved(call,memory,response);
                case (int)R8LinuxStreamServiceIssuer.RETIRE->proof=retire(call,memory,response);
                default->throw blocked("Actual seek callback phase unavailable");
            }
            return new R8LinuxLinkMeter.CallbackResult(0,call.publish(supervisor,memory,response,proof));
        }catch(IOException|RuntimeException failure){
            if(counted&&source!=null&&ticket!=null&&countedAdmission!=null&&!retained&&!retired&&!unknownHeld&&Set.of(R8LinuxStreamServiceIssuer.START,R8LinuxStreamServiceIssuer.DISPATCH,R8LinuxStreamServiceIssuer.CONFIRM,R8LinuxStreamServiceIssuer.FINISH,R8LinuxStreamServiceIssuer.SETTLE).contains(call.phase())){
                try{
                    Map<String,Long> response=blankResponse();Ref proof=holdCountedUnknown(call,memory,"Actual counted controller observation failed",failure.getClass().getName(),response);
                    return new R8LinuxLinkMeter.CallbackResult(0,call.publish(supervisor,memory,response,proof));
                }catch(IOException|RuntimeException holdFailure){failure.addSuppressed(holdFailure);}
            }
            if(fileOpen&&source!=null&&ticket!=null&&ticketBytes!=null&&!retained&&!retired&&!unknownHeld&&phase>0&&phase<R8NativeServiceTerminalGeometry.phase("RESULT_PUBLISHED")&&Set.of(R8LinuxStreamServiceIssuer.START,R8LinuxStreamServiceIssuer.DISPATCH,R8LinuxStreamServiceIssuer.CLAIM,R8LinuxStreamServiceIssuer.PUBLISH).contains(call.phase())){
                try{holdOpenUnknown(call,memory,openResult,failure.getClass().getName());}catch(IOException|RuntimeException holdFailure){failure.addSuppressed(holdFailure);}
            }
            if(close&&source!=null&&ticket!=null&&ticketBytes!=null&&!retained&&!retired&&!unknownHeld&&phase>0&&phase<R8NativeServiceTerminalGeometry.phase("RESULT_PUBLISHED")&&Set.of(R8LinuxStreamServiceIssuer.DISPATCH,R8LinuxStreamServiceIssuer.CLAIM,R8LinuxStreamServiceIssuer.PUBLISH).contains(call.phase())){
                try{holdCloseUnknown(call,memory,closeResult,failure.getClass().getName());}catch(IOException|RuntimeException holdFailure){failure.addSuppressed(holdFailure);}
            }
            failed=true;
            if(fileDelete&&source!=null&&ticket==null&&startIntent==null)try{supervisor.retainMetadata("linux-delete-terminal-reservation-blocked",Json.obj("kind","ACTUAL_LINUX_DELETE_TERMINAL_RESERVATION_BLOCKED","identity",context.binding().plan().identity(),"lease_id",lease.id,"actual_source_ref",source.evidence().wire(),"actual_refusal_ref",deleteRefusal==null?null:deleteRefusal.evidence().wire(),"actual_native_delete_endpoint_started",false,"actual_token_start_attempted",false,"actual_typed_terminal_available",false,"actual_failure_class",failure.getClass().getName()));}catch(RuntimeException evidenceFailure){failure.addSuppressed(evidenceFailure);}
            if(ticket!=null&&!retired&&!unknownHeld)try{if(retained)registry.holdRetainedUnknown(ticket);else registry.holdUnknown(ticket);}catch(RuntimeException hold){failure.addSuppressed(hold);}
            if(ticketBytes!=null&&phase>0&&phase!=13&&!retired&&!unknownHeld)try{if(retained)directoryPhase(memory,"UNKNOWN_HELD",Map.of());else transition(memory,"UNKNOWN_HELD",Map.of());}catch(IOException|RuntimeException hold){failure.addSuppressed(hold);}
            throw failure;
        }
    }
    private Ref reserve(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        require(phase==0&&source==null,"Actual service terminal reservation cannot be repeated");
        source=Objects.requireNonNull(authority.observe(call,m));verifySource(call);require(source.ordinal()>previousOrdinal,"Actual new service occurrence ordinal did not advance");
        if(fileDelete)deleteRefusal=source.delete().refusal();
        dynamicRoles.putAll(authority.reserveTerminalRoles(source,roleShapes(),m));
        if(fileDelete&&deleteRefusal==null)deleteRefusal=authority.deleteStartCapacity(source,m);
        Ref diagnosticReservation=deleteRefusal!=null?authority.reserveDeleteRefusalDiagnostic(source,deleteRefusal,m):!close&&!flush&&(!counted||source.counted().requested()>0)?authority.reserveDiagnostic(source,m):null;
        inputs=new LinkedHashMap<>(call.arguments());for(String phase:List.of("phase","ticket","event","tag","frame","bitmap","chunk_offset","chunk_bytes","dispatch_ordinal","confirmed","disposition","native_code","observed_count","actual_count"))inputs.remove(phase);
        R8LinuxServiceEffects.SeekAdmission seek=null;R8LinuxServiceEffects.CloseAdmission closeAdmission=null;R8LinuxServiceEffects.FlushAdmission flushAdmission=null;
        if(fileDelete&&deleteRefusal!=null){
            supervisor.verifyControllerNativeProof(deleteRefusal.evidence());deleteRefusalCause=identity(m);openWords=new LinkedHashMap<>();
            openWords.put("delete_refusal_tag",R8NativeFileBroker.serviceFailureTag(deleteRefusal.failure()));openWords.put("delete_refusal_cause",deleteRefusalCause);
        }else if(fileRoute){
            var open=source.rooted();var admission=open.admission();supervisor.verifyControllerNativeProof(admission.evidence());verifyOpenPath(m);
            openWords=new LinkedHashMap<>(Map.ofEntries(Map.entry("root_identity",identity(m)),Map.entry("namespace_guard",identity(m)),Map.entry("root_policy",identity(m)),Map.entry("rights_evidence",identity(m)),Map.entry("root_handle",open.rootHandle()),Map.entry("root_generation",open.rootGeneration()),Map.entry("root_scope",open.rootScope()),Map.entry("root_lifetime",open.rootLifetime()),Map.entry("file_type_index",fileOpen?source.open().handleTypeIndex():0L),Map.entry("token_domain",source.domain()),Map.entry("token_sequence",source.sequence()),Map.entry("token_predecessor",source.predecessor()),Map.entry("path_limit",4095L),Map.entry("component_limit",4095L),Map.entry("path_address",open.pathAddress()),Map.entry("path_length",(long)open.relative().length),Map.entry("path_extent",open.pathExtent()),Map.entry("parent_identity",identity(m)),Map.entry("path_evidence",identity(m)),Map.entry("exists",admission.target()==null?0L:1L),Map.entry("regular_file",admission.target()!=null&&admission.target().regular()?1L:0L),Map.entry("target_identity",admission.target()==null?0L:identity(m)),Map.entry("target_generation",admission.target()==null?0L:identity(m)),Map.entry("target_guard",admission.target()==null?0L:identity(m))));
            if(fileDelete){identityClaim=source.delete().identityClaim();openWords.put("identity_active",identityClaim==null?0L:1L);if(identityClaim!=null){openWords.putAll(Map.of("identity_lease",identityClaim.lease(),"identity_generation",identityClaim.generation(),"identity_row",identityClaim.row(),"identity_expiry",identityClaim.expiry(),"identity_charge",identityClaim.charge(),"identity_evidence",identityClaim.evidence()));claimWords("observation",identityClaim.observation());claimWords("root",identityClaim.root());claimWords("digest",identityClaim.digest());}}
        }else if(counted){var buffer=source.counted();supervisor.verifyControllerNativeProof(buffer.evidence());countedAdmission=backend.inspectCounted(source.handle(),source.effect(),receiving,buffer.requested(),deadline);supervisor.verifyControllerNativeProof(countedAdmission.evidence());
            var scratch=backing(Role.COUNTED_CELL_SCRATCH).region();require(scratch.bytes()>0&&scratch.bytes()%8==0,"Actual counted cell scratch geometry differs");
            countedWords=Map.ofEntries(Map.entry("counted_address",buffer.address()),Map.entry("counted_extent",buffer.extent()),Map.entry("counted_requested",buffer.requested()),Map.entry("counted_pin_observation",buffer.pinObservation()),Map.entry("counted_allocation",buffer.allocation()),Map.entry("counted_generation",buffer.generation()),Map.entry("counted_offset",buffer.offset()),Map.entry("counted_pin",buffer.pinLease()),Map.entry("counted_charge",buffer.backingCharge()),Map.entry("counted_scratch_address",scratch.address().longValueExact()),Map.entry("counted_scratch_capacity",scratch.bytes()/8),Map.entry("counted_scratch_extent",scratch.bytes()),Map.entry("counted_scratch_charge",scratch.charge()),Map.entry("max_chunk",buffer.requested()),Map.entry("max_dispatches",1L));
        }
        else if(close)closeAdmission=backend.inspectClose(source.handle(),source.effect(),deadline);else if(flush)flushAdmission=backend.inspectFlush(source.handle(),source.effect(),deadline);else{offset=call.word("offset");origin=call.word("origin");seek=backend.inspectSeek(source.handle(),source.effect(),origin(call),deadline);}
        require(Arrays.equals(providerBytes,read(m,installed.providerRow().address().longValueExact(),providerBytes.length)),"Actual protected provider row changed before reservation");
        require(site.tickets().capacity()>0&&site.receipts().capacity()>=24,"Actual terminal receipt population insufficient");
        List<Role> admittedRoles=physicalRoles();
        for(Role role:admittedRoles){Backing b=backing(role);require(zero(read(m,address(b),Math.toIntExact(b.region().bytes()))),"Actual pre-admitted terminal role already used");}
        ticketAddress=address(backing(Role.TICKET_TABLE));ticketBytes=read(m,ticketAddress,Math.toIntExact(layout(TICKET).stride()));
        require(zero(ticketBytes),"Actual terminal ticket slot is not virgin");
        long id=identity(m),generation=identity(m),retention=identity(m),providerAdmission=identity(m),reservationId=identity(m);
        key=new Key(n(site.registration()),n(site.generation()),n(id),n(generation),n(site.source().numericId()),n(source.semanticSequence()),source.ordinal(),n(source.outcomeReservation()),n(source.outcomeSequence()),n(retention));
        Map<String,Object> evidence=proof("ACTUAL_NATIVE_SERVICE_TERMINAL_TICKET_RESERVATION");
        evidence.putAll(Json.obj("actual_provider_registration_ref",installed.physicalRegistration().wire(),"typed_ir_ref",source.typedIr().wire(),"service_binding_ref",serviceBinding().wire(),"actual_semantic_site_catalog_ref",context.startupSources().catalog().wire(),"actual_service_site",source.siteIdentity(),"actual_effect_id",source.effect().effectId(),"actual_effect_resource_id",source.effect().resourceId(),"actual_service_start_unobserved",true,"actual_ticket_backing_verified",true,"actual_directory_generation",s(installed.directoryGeneration()),"actual_receipt_table_generation",s(site.receipts().generation()),"actual_source_ref",source.evidence().wire(),"actual_handle_descriptor",s(source.handleDescriptor()),"actual_effect_token",s(source.token())));
        if(diagnosticReservation!=null)evidence.put("actual_diagnostic_reservation_ref",diagnosticReservation.wire());
        if(fileDelete&&deleteRefusal!=null){evidence.putAll(Json.obj("actual_delete_prestart_refusal_ref",deleteRefusal.evidence().wire(),"actual_delete_prestart_refusal_cause",s(deleteRefusalCause),"actual_native_dispatch_started",false));}
        else if(fileRoute){var actual=source.rooted().admission();evidence.putAll(Json.obj(fileOpen?"actual_open_admission_ref":fileDelete?"actual_delete_admission_ref":"actual_identity_admission_ref",actual.evidence().wire(),"actual_file_slot",actual.fileSlot(),"actual_relative_path_sha256",actual.pathSha256(),"actual_file_root_identity",actual.rootIdentity(),"actual_open_mode",fileOpen?source.open().mode().name():null,"actual_open_admission_identities",openWords));}
        else if(counted)evidence.putAll(Json.obj("actual_counted_admission_ref",countedAdmission.evidence().wire(),"actual_counted_buffer_ref",source.counted().evidence().wire(),"actual_counted_admission_words",countedWords,"actual_requested",s(countedAdmission.requested()),"actual_receiving",receiving,"actual_file_slot",countedAdmission.fileSlot(),"actual_owned_service_handle",Json.obj("id",source.handle().id().toString(),"generation",source.handle().generation().toString())));
        else evidence.putAll(Json.obj(close?"actual_close_admission_ref":flush?"actual_flush_admission_ref":"actual_seek_admission_ref",close?closeAdmission.evidence().wire():flush?flushAdmission.evidence().wire():seek.evidence().wire(),"actual_file_slot",close?closeAdmission.fileSlot():flush?flushAdmission.fileSlot():seek.fileSlot(),"actual_owned_service_handle",Json.obj("id",source.handle().id().toString(),"generation",source.handle().generation().toString())));
        if(source.predecessorRef()!=null)evidence.putAll(Json.obj("actual_predecessor_ref",source.predecessorRef().wire(),"actual_predecessor_event_id",s(source.predecessor()),"actual_predecessor_birth_or_handoff_verified",false));
        reservation=supervisor.retainMetadata("linux-native-service-ticket-reservation",evidence);
        long cap=Math.min(65536,context.binding().grant().profile().cap("per_file_bytes"));
        ticket=registry.reserve(new Admission(key,installed.physicalRegistration(),reservation,source.typedIr(),serviceBinding(),context.startupSources().catalog(),source.siteIdentity(),source.effect().effectId()),cap,cap);
        initialiseTicket(id,generation,providerAdmission,reservationId,retention);
        // Ordered immutable backing admissions precede the dynamic receipt IDs.
        List<Role> ordered=admittedRoles.stream().sorted(Comparator.comparingLong(r->backing(r).receipt())).toList();
        for(Role role:ordered){
            Backing backing=backing(role);Ref originProof=supervisor.retainMetadata("linux-native-service-role-admission",with("ACTUAL_LINUX_SERVICE_ROLE_BACKING_ADMISSION","actual_backing",backing.wire(),"role",role.name(),"actual_initial_backing_verified",true,"actual_provider_registration_ref",installed.physicalRegistration().wire()));
            receipt(m,"ROLE_BACKING_ADMISSION",backing.receipt(),0,originProof,null,false);
        }
        receipt(m,"PROVIDER_ADMISSION",providerAdmission,0,installed.physicalRegistration(),null,true);
        receipt(m,"RESERVATION",reservationId,0,reservation,ticket.reservation(),true);
        receipt(m,"AUTHORITY",identity(m),0,source.authority(),source.authority(),true);
        receipt(m,"INPUT_VALUES",identity(m),0,source.evidence(),source.inputValues(),true);
        transition(m,"RESERVED",Map.of());
        setProvider(m,"ticket_used",1);
        out.putAll(Map.ofEntries(Map.entry("ticket_id",id),Map.entry("ticket_generation",generation),Map.entry("provider_admission",providerAdmission),Map.entry("reservation_receipt",reservationId),Map.entry("retention_ticket",retention)));
        if(fileRoute)out.putAll(openWords);else if(counted)out.putAll(countedWords);else out.putAll(Map.of("handle_generation",source.handle().generation().longValueExact(),"serialized",1L,"seekable",close||flush?0L:1L,"cursor",close||flush?0L:seek.cursor(),"max_dispatches",1L));
        return reservation;
    }
    private void verifySource(Invocation call){
        for(Ref ref:List.of(source.evidence(),source.inputValues(),source.authority()))supervisor.verifyControllerNativeProof(ref);
        supervisor.verifyNativeAdmissionReference(source.typedIr());
        require(source.effect().serviceId().equals(site.source().service())&&(lease.reservation.effects().containsKey(source.effect())||fileDelete&&source.delete()!=null&&source.delete().refusal()!=null)&&source.handleDescriptor()==call.word(fileRoute?"root":"handle")&&source.token()==call.word("effect"),"Actual seek operands or effect lease differ");
        for(long id:new long[]{source.actor(),source.actorGeneration(),source.scope(),source.worker(),source.workerGeneration(),source.semanticSequence(),source.ordinal(),source.outcomeReservation(),source.outcomeSequence(),source.token(),source.tokenPayload(),source.domain(),source.handleDescriptor()})require(id>0,"Actual active service occurrence identity unavailable");
        require(source.sequence()>=0&&source.predecessor()>=0&&source.scope()>0,"Actual owner of ticket-controlled roles differs");
        require((source.predecessorRef()==null)==(source.predecessor()==0),"Actual input token predecessor availability differs");
        if(source.predecessorRef()!=null)supervisor.verifyControllerNativeProof(source.predecessorRef());
        require(token(source.tokenPayload(),source.sequence()).equals(source.canonicalToken()),"Actual canonical input token differs");
        require(fileOpen==(source.open()!=null)&&identityObserve==(source.identityObservation()!=null)&&fileDelete==(source.delete()!=null),"Actual rooted service source type differs");
        require(counted==(source.counted()!=null),"Actual counted service source type differs");
        if(counted){var buffer=source.counted();require(buffer.receiving()==receiving&&buffer.requested()==call.word("length")&&buffer.descriptor()==call.word("buffer")&&buffer.pinLease()==call.word("pin")&&buffer.pinObservation()==call.word("pin_observation")&&buffer.actor()==source.actor()&&buffer.scope()==source.scope()&&buffer.sourceSite()==call.sourceSite(),"Actual counted buffer capture differs from service occurrence");}
        if(fileOpen){var open=source.open();require(source.handle()==null&&open.mode().ordinal()==call.word("mode")&&call.word("path_encoding")==0&&call.word("path_length")==open.relative().length&&open.handleTypeIndex()>0,"Actual rooted file input differs from admitted source");}
    }
    private void initialiseTicket(long id,long generation,long providerAdmission,long reservationId,long retention){
        var run=context.binding().runtime();
        ticketWords.putAll(Map.ofEntries(Map.entry("ticket_id",id),Map.entry("record_generation",generation),Map.entry("provider_registration_id",site.registration()),Map.entry("provider_generation",site.generation()),Map.entry("runtime_instance",run.runtimeInstance()),Map.entry("run_ledger_identity",run.ledgerId()),Map.entry("ledger_generation",run.generation()),Map.entry("authority_id",run.authorityId()),Map.entry("actor_id",source.actor()),Map.entry("actor_generation",source.actorGeneration()),Map.entry("actor_scope",source.scope()),Map.entry("worker_id",source.worker()),Map.entry("worker_generation",source.workerGeneration()),Map.entry("source_site",site.source().numericId()),Map.entry("semantic_sequence",source.semanticSequence()),Map.entry("admission_ordinal",source.ordinal()),Map.entry("semantic_outcome_reservation_id",source.outcomeReservation()),Map.entry("semantic_outcome_sequence",source.outcomeSequence()),Map.entry("source_token_id",source.token()),Map.entry("provider_admission_id",providerAdmission),Map.entry("reservation_receipt_id",reservationId),Map.entry("retention_ticket_id",retention)));
        control.put("format_version",1L);control.put("original_token_id",source.token());
        regionWords(control,"evidence_frame",backing(Role.EVIDENCE_FRAME));regionWords(control,"bitmap",backing(Role.EVIDENCE_BITMAP));
    }
    private void verifyOpenPath(R8LinuxLinkMeter.CallbackAccess m)throws IOException{
        var open=source.rooted();require(open.pathAddress()>0&&open.pathExtent()>=open.relative().length&&Arrays.equals(read(m,open.pathAddress(),open.relative().length),open.relative()),"Actual rooted pathname changed from independently captured bytes");
    }
    private Ref startCounted(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        require(counted,"Actual counted start is unavailable for this service");sameOccurrence(call,"RESERVED");
        var buffer=source.counted();require(buffer.requested()>0&&call.word("dispatch_ordinal")==0&&call.word("confirmed")==0,"Actual nonempty counted dispatch reservation differs");
        Map<String,Long> other=m.countedOtherCounters();var refusal=backend.countedResourceRefusal(countedAdmission,other,deadline);
        if(refusal!=null){countedResult=refusal;terminalSource=refusal.evidence();out.put("start_status",1L);return terminalSource;}
        backend.preflightCountedCounters(countedAdmission,other,deadline);
        if(!receiving){
            countedOutbound=read(m,buffer.address(),Math.toIntExact(buffer.requested()));
            countedInputProof=authority.verifyCountedPrefix(source,m,countedOutbound,buffer.requested());supervisor.verifyControllerNativeProof(countedInputProof);
        }else{countedInputProof=authority.verifyCountedPrefix(source,m,new byte[0],0);supervisor.verifyControllerNativeProof(countedInputProof);}
        event=identity(m);transition(m,"START_INTENT",Map.of());Ref tokenStart=authority.begin(source,m);supervisor.verifyControllerNativeProof(tokenStart);
        startIntent=supervisor.retainMetadata("linux-native-counted-start-intent",with("ACTUAL_LINUX_NATIVE_SERVICE_START_INTENT","actual_effect_event_id",s(event),"actual_ticket_reservation_ref",reservation.wire(),"actual_token_start_ref",tokenStart.wire(),"actual_counted_admission_ref",countedAdmission.evidence().wire(),"actual_counted_buffer_ref",buffer.evidence().wire(),"actual_counted_input_ref",countedInputProof==null?null:countedInputProof.wire()));
        out.put("start_status",0L);return startIntent;
    }
    private Ref dispatchCounted(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        require(counted&&countedResult==null,"Actual counted dispatch cannot be repeated");sameOccurrence(call,"START_INTENT");
        var buffer=source.counted();require(call.word("chunk_offset")==0&&call.word("chunk_bytes")==buffer.requested()&&call.word("dispatch_ordinal")==1&&call.word("confirmed")==0,"Actual counted endpoint extent or occurrence differs");
        var other=m.countedOtherCounters();backend.preflightCountedCounters(countedAdmission,other,deadline);
        if(receiving){Ref current=authority.verifyCountedPrefix(source,m,new byte[0],0);supervisor.verifyControllerNativeProof(current);countedResult=backend.read(ticket,source.effect(),source.handle(),buffer.requested(),other,deadline);}
        else{
            require(countedOutbound!=null&&Arrays.equals(countedOutbound,read(m,buffer.address(),countedOutbound.length)),"Actual pinned output bytes changed before dispatch");
            Ref current=authority.verifyCountedPrefix(source,m,countedOutbound,buffer.requested());supervisor.verifyControllerNativeProof(current);
            countedResult=backend.write(ticket,source.effect(),source.handle(),countedOutbound,other,deadline);
        }
        terminalSource=countedResult.evidence();supervisor.verifyControllerNativeProof(terminalSource);require(countedResult.start()==R8EffectRuntime.Start.STARTED,"Actual counted dispatch result lacks a start observation");
        transitionObservation=identity(m);
        receipt(m,"EVENT_IDENTITY_PUBLICATION",identity(m),event,startIntent,null,true);
        Registered started=receipt(m,"START",identity(m),event,terminalSource,null,true);control.put("start_observation_id",started.bindingId().longValueExact());transition(m,"START_OBSERVED",Map.of());
        if(countedResult.kind()==R8EffectRuntime.Kind.UNKNOWN)return holdCountedUnknown(call,m,"Actual counted endpoint result, cursor or accepted prefix is unresolved",null,out);
        require(Boolean.TRUE.equals(countedResult.facts().get("actual_count_known"))&&Boolean.TRUE.equals(countedResult.facts().get("actual_cursor_confirmed")),"Actual counted result lacks confirmed count and cursor");
        countedCount=R8Budget.unsigned(countedResult.facts().get("count"));require(countedCount<=buffer.requested(),"Actual counted endpoint accepted more than admitted extent");
        var handle=Json.object(countedResult.facts().get("owned_handle"));require(source.handle().id().toString().equals(handle.get("id"))&&source.handle().generation().toString().equals(handle.get("generation")),"Actual counted endpoint handle differs from source generation");
        countedErrno=countedResult.nativeError();
        if(receiving){
            byte[] actual=countedResult.returned();
            if(countedResult.kind()==R8EffectRuntime.Kind.KNOWN_ERROR){require(countedCount==0&&actual==null,"Actual failed read lacks an empty confirmed prefix");countedPrefix=new byte[0];}
            else{require(actual!=null&&actual.length==countedCount&&Archive.sha256(actual).equals(countedResult.facts().get("actual_returned_sha256")),"Actual returned read bytes differ from retained endpoint observation");countedPrefix=actual;}
            countedRemainder=authority.captureCountedRemainder(source,m,countedCount);supervisor.verifyControllerNativeProof(countedRemainder);
            if(countedPrefix.length>0){countedPublicationState="PREFIX_WRITE_STARTED";m.writeCountedPrefix(buffer,countedPrefix);require(Arrays.equals(countedPrefix,read(m,buffer.address(),countedPrefix.length)),"Actual received prefix publication readback differs");countedPublicationState="PREFIX_BYTES_READ_BACK";}
            else countedPublicationState="EMPTY_PREFIX_OBSERVED";
        }else{
            countedPublicationState="NOT_APPLICABLE_SEND";
            countedPrefix=Arrays.copyOf(countedOutbound,Math.toIntExact(countedCount));
            if(countedResult.kind()!=R8EffectRuntime.Kind.KNOWN_ERROR)require(Archive.sha256(countedPrefix).equals(countedResult.facts().get("actual_input_prefix_sha256")),"Actual written prefix differs from independently retained output bytes");
        }
        countedDisposition=Boolean.TRUE.equals(countedResult.facts().get("temporary"))?2:countedErrno>0?3:receiving&&Boolean.TRUE.equals(countedResult.facts().get("eof"))?1:0;
        out.putAll(Map.of("counted_disposition",countedDisposition,"counted_observed_count",1L,"counted_count",countedCount,"native_code",countedErrno,"observation",transitionObservation));
        return terminalSource;
    }
    private void unknownCountedWords(Map<String,Long> out){
        out.putAll(Map.ofEntries(Map.entry("start_status",2L),Map.entry("counted_status",2L),Map.entry("counted_confirmation",2L),Map.entry("settlement_verified",2L),Map.entry("counted_disposition",4L),Map.entry("counted_outcome",4L),Map.entry("counted_observed_count",0L),Map.entry("counted_count",0L),Map.entry("observation",countedUnknownObservation),Map.entry("terminal_observation",countedUnknownObservation)));
    }
    private Ref unknownCounted(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        require(counted&&ticket!=null,"Actual counted UNKNOWN callback has no protected occurrence");
        if(unknownHeld){sameOccurrence(call,"UNKNOWN_HELD");unknownCountedWords(out);return Objects.requireNonNull(countedUnknownProof);}
        return holdCountedUnknown(call,m,"Actual native counted consumer could not establish a usable terminal",null,out);
    }
    private Ref holdCountedUnknown(Invocation call,R8LinuxLinkMeter.CallbackAccess m,String reason,String failureClass,Map<String,Long> out)throws IOException{
        require(counted&&ticket!=null&&!retained&&!retired&&!unknownHeld&&phase>0&&phase<R8NativeServiceTerminalGeometry.phase("RESULT_PUBLISHED")&&call.ticket().equals(key.ticket())&&inputs.entrySet().stream().allMatch(e->call.word(e.getKey())==e.getValue()),"Actual counted unknown-hold occurrence or phase differs");
        if(event==0)event=identity(m);countedUnknownObservation=identity(m);
        Map<String,Object> details=with("ACTUAL_LINUX_COUNTED_UNKNOWN_OBSERVATION","actual_source_ref",source.evidence().wire(),"actual_kernel_terminal_ref",countedResult==null?null:countedResult.evidence().wire(),"actual_native_effect_start_intent_ref",startIntent==null?null:startIntent.wire(),"actual_counted_buffer_ref",source.counted().evidence().wire(),"actual_counted_input_ref",countedInputProof==null?null:countedInputProof.wire(),"actual_proven_prefix_ref",countedConfirmation==null?null:countedConfirmation.wire(),"actual_remainder_before_ref",countedRemainder==null?null:countedRemainder.wire(),"actual_pin_release_ref",countedRelease==null?null:countedRelease.wire(),"actual_prior_phase",s(phase),"actual_callback_phase",s(call.phase()),"actual_callback_confirmed_word",s(call.word("confirmed")),"actual_callback_dispatch_word",s(call.word("dispatch_ordinal")),"actual_prefix_publication_state",countedPublicationState,"actual_unknown_observation",s(countedUnknownObservation),"actual_failure_class",failureClass,"reason",reason,"actual_usable_result_available",false);
        if(countedResult!=null&&countedResult.returned()!=null&&countedResult.returned().length>0)details.put("actual_controller_returned_bytes_sha256",Archive.sha256(countedResult.returned()));
        if(!receiving&&countedOutbound!=null&&countedResult!=null&&Boolean.TRUE.equals(countedResult.facts().get("actual_count_known"))){
            long count=R8Budget.unsigned(countedResult.facts().get("count"));if(count<=countedOutbound.length)details.put("actual_known_outbound_prefix_sha256",Archive.sha256(Arrays.copyOf(countedOutbound,Math.toIntExact(count))));
        }
        details.put("actual_prior_ticket_ref",supervisor.retainNativeWitnessBytes("linux-counted-unknown-prior-ticket","application/octet-stream",read(m,ticketAddress,ticketBytes.length)).wire());
        Ref observation=supervisor.retainMetadata("linux-counted-unknown-observation",details);
        Ref backendHold=backend.holdCountedUnresolved(countedAdmission,countedResult,observation);supervisor.verifyControllerNativeProof(backendHold);
        Ref custody=authority.holdUnknownCounted(source,m,observation,backendHold,startIntent!=null||countedResult!=null&&countedResult.start()==R8EffectRuntime.Start.STARTED);supervisor.verifyControllerNativeProof(custody);
        countedUnknownProof=supervisor.retainMetadata("linux-counted-unknown-held",with("ACTUAL_LINUX_COUNTED_UNKNOWN_HELD","actual_observation_ref",observation.wire(),"actual_backend_hold_ref",backendHold.wire(),"actual_custody_ref",custody.wire(),"actual_pin_hold_native_continuation_required",source.counted().requested()>0&&countedRelease==null,"actual_ordinary_result_publication",false,"actual_role_release_permitted",false));
        Registered raw=receipt(m,"RAW_CAPTURE",identity(m),event,countedUnknownProof,countedUnknownProof,true);control.put("unknown_observation_id",countedUnknownObservation);
        transition(m,"UNKNOWN_HELD",Map.of("raw_capture_receipt_id",raw.bindingId().longValueExact()));registry.holdUnknown(ticket);unknownHeld=true;
        unknownCountedWords(out);return countedUnknownProof;
    }
    private void countedResultWords(Invocation call){
        require(countedResult!=null&&call.word("dispatch_ordinal")==1&&call.word("confirmed")==countedCount&&call.word("disposition")==countedDisposition&&call.word("native_code")==countedErrno,"Actual counted terminal source words differ from retained endpoint result");
    }
    private Ref confirmCounted(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        require(counted&&countedConfirmation==null,"Actual counted prefix confirmation cannot be repeated");sameOccurrence(call,"START_OBSERVED");countedResultWords(call);
        require(call.word("chunk_offset")==0&&call.word("chunk_bytes")==source.counted().requested()&&call.word("observed_count")==1&&call.word("actual_count")==countedCount,"Actual counted prefix confirmation differs from endpoint extent");
        if(!receiving)require(Arrays.equals(countedOutbound,read(m,source.counted().address(),countedOutbound.length)),"Actual pinned output bytes changed before confirmation");
        countedConfirmation=authority.verifyCountedPrefix(source,m,countedPrefix,countedCount);supervisor.verifyControllerNativeProof(countedConfirmation);if(receiving){require(countedRemainder!=null,"Actual confirmed receive lacks prior suffix observation");countedPublicationState="PREFIX_AND_REMAINDER_CONFIRMED";}
        out.put("counted_confirmation",0L);return countedConfirmation;
    }
    private Ref finishCounted(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        require(counted&&countedConfirmation!=null&&!countedFinished,"Actual counted terminal preparation differs");sameOccurrence(call,"START_OBSERVED");countedResultWords(call);
        require(Set.of(R8EffectRuntime.Kind.COMPLETED,R8EffectRuntime.Kind.PARTIAL,R8EffectRuntime.Kind.KNOWN_ERROR).contains(countedResult.kind()),"Actual counted endpoint classification is unresolved");
        countedOutcome=countedResult.kind()==R8EffectRuntime.Kind.PARTIAL?2:countedResult.kind()==R8EffectRuntime.Kind.KNOWN_ERROR?1:0;
        require(countedOutcome==1?countedErrno>0&&countedCount==0:countedOutcome==2?countedErrno==0||countedCount>0&&Boolean.TRUE.equals(countedResult.facts().get("actual_count_known"))&&Boolean.TRUE.equals(countedResult.facts().get("actual_cursor_confirmed"))&&Boolean.TRUE.equals(countedResult.facts().get("actual_prefix_counter_observed")):countedErrno==0,"Actual counted result diagnostic differs from its known prefix");
        countedFinished=true;out.putAll(Map.of("counted_status",0L,"counted_outcome",countedOutcome,"counted_count",countedCount,"terminal_observation",transitionObservation,"counted_payload_kind",0L));
        return supervisor.retainMetadata("linux-native-counted-terminal-classification",with("ACTUAL_LINUX_NATIVE_COUNTED_TERMINAL_CLASSIFICATION","actual_kernel_terminal_ref",terminalSource.wire(),"actual_confirmed_prefix_ref",countedConfirmation.wire(),"actual_count",s(countedCount),"actual_completion",s(countedOutcome),"actual_terminal_observation",s(transitionObservation)));
    }
    private Ref settleCounted(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        require(counted&&countedFinished&&countedRelease==null,"Actual counted settlement cannot precede terminal classification or repeat");sameOccurrence(call,countedOutcome==3?"RESERVED":"START_OBSERVED");if(countedOutcome==3)require(call.word("dispatch_ordinal")==0&&call.word("confirmed")==0&&call.word("native_code")==0,"Actual unstarted pin settlement coordinates differ");else countedResultWords(call);
        countedRelease=authority.verifyCountedRelease(source,m);supervisor.verifyControllerNativeProof(countedRelease);
        if(countedOutcome==3){successor=authority.rejectCounted(source,countedResult,m);supervisor.verifyControllerNativeProof(successor.evidence());require(successor.token()==source.token()&&successor.originalState()==R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),"Actual prestart refusal continuation differs");receipt(m,"EVENT_IDENTITY_PUBLICATION",identity(m),event,terminalSource,null,true);}else{successor=Objects.requireNonNull(authority.settle(source,event,countedResult,m));verifySuccessor();}
        if(countedOutcome==1||countedOutcome==3){nativeErrno=countedResult.nativeError();diagnostic=authority.diagnostic(source,countedResult,m);}else if(countedOutcome==2&&countedErrno>0){nativeErrno=countedResult.nativeError();partialDiagnostic=authority.diagnostic(source,countedResult,m);}
        Ref terminal=commitCountedTerminal(m);out.put("settlement_verified",0L);return terminal;
    }
    private Ref rejectCounted(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        require(counted&&countedResult!=null&&countedResult.start()==R8EffectRuntime.Start.NOT_STARTED&&countedResult.kind()==R8EffectRuntime.Kind.NOT_STARTED&&"RESOURCE.LIMIT".equals(countedResult.facts().get("registered_code"))&&!countedFinished,"Actual counted prestart rejection reason unavailable");sameOccurrence(call,"RESERVED");
        countedOutcome=3;countedFinished=true;event=identity(m);transitionObservation=identity(m);out.putAll(Map.of("counted_status",0L,"counted_outcome",3L,"counted_count",0L,"terminal_observation",transitionObservation,"counted_payload_kind",0L));return terminalSource;
    }
    private Ref rejectRootedFile(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        require((fileOpen||fileDelete||identityObserve)&&diagnostic==null&&successor==null&&countedOutcome==0,"Actual rooted-file semantic terminal is unavailable or repeated");
        long started=call.frame();require((started==0||started==1)&&call.word("event")>0&&call.word("bitmap")==0,"Actual rooted-file semantic rejection coordinates differ");
        String service=source.effect().serviceId(),code=R8NativeFileBroker.serviceFailureCode(call.word("tag"));sameOccurrence(call,started==1?"START_INTENT":"RESERVED");
        require((started==1)==(startIntent!=null),"Actual rooted-file semantic rejection start state differs");
        if(fileDelete){
            if(deleteRefusal!=null)require(started==0&&call.word("tag")==R8NativeFileBroker.serviceFailureTag(deleteRefusal.failure())&&call.word("event")==deleteRefusalCause,"Actual prestart delete refusal differs from observed controller decision");
            else require(started==0?call.word("event")==ticketWords.get("provider_admission_id")||call.word("event")==ticketWords.get("reservation_receipt_id"):call.word("event")==openWords.get("resolve_observation"),"Actual native delete rejection is not bound to its authorization or resolution");
        }
        if(started==0)event=identity(m);else require(event>0,"Actual rooted-file started rejection lacks its original event");int observedPrestartErrno=deleteRefusal==null?0:deleteRefusal.nativeErrno();Map<String,Object> facts=Json.obj("registered_code",code,"actual_dispatch_started",false,"actual_semantic_rejection",true,"actual_name_unchanged",fileDelete?null:true,"actual_delete_endpoint_started",fileDelete?false:null,"actual_name_mutation_by_this_occurrence",fileDelete?false:null,"handle_issued",false,"actual_failure_tag",Long.toString(call.word("tag")),"actual_cause_identity",Long.toString(call.word("event")),"actual_service_id",service,"actual_effect_id",source.effect().effectId(),"actual_delete_refusal_ref",deleteRefusal==null?null:deleteRefusal.evidence().wire(),"actual_prestart_native_errno",Integer.toString(observedPrestartErrno));
        terminalSource=supervisor.retainMetadata("linux-rooted-file-semantic-rejection",with("ACTUAL_LINUX_ROOTED_FILE_SEMANTIC_REJECTION","actual_source_ref",source.evidence().wire(),"actual_ticket_reservation_ref",ticket.reservation().wire(),"actual_service_binding_ref",serviceBinding().wire(),"actual_service_id",service,"actual_failure_code",code,"actual_failure_tag",Long.toString(call.word("tag")),"actual_cause_identity",Long.toString(call.word("event")),"actual_start_observed",started==1,"actual_native_dispatch_started",false,"actual_delete_endpoint_started",fileDelete?false:null,"actual_prestart_native_errno",Integer.toString(observedPrestartErrno),"actual_delete_refusal_ref",deleteRefusal==null?null:deleteRefusal.evidence().wire(),"actual_effect_event_id",s(event)));
        R8LinuxServiceEffects.Result refusal=new R8LinuxServiceEffects.Result(started==1?R8EffectRuntime.Start.STARTED:R8EffectRuntime.Start.NOT_STARTED,started==1?R8EffectRuntime.Kind.KNOWN_ERROR:R8EffectRuntime.Kind.NOT_STARTED,observedPrestartErrno,terminalSource,facts,null);
        if(started==1){countedOutcome=1;successor=authority.settle(source,event,refusal,m);verifySuccessor();}
        else{countedOutcome=3;successor=authority.rejectUnstarted(source,refusal,m);supervisor.verifyControllerNativeProof(successor.evidence());require(successor.token()==source.token()&&successor.tokenPayload()==source.tokenPayload()&&successor.originalState()==R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),"Actual unstarted file-delete token was not retained");}
        nativeErrno=observedPrestartErrno;diagnostic=authority.diagnostic(source,refusal,m);transitionObservation=identity(m);
        receipt(m,"EVENT_IDENTITY_PUBLICATION",identity(m),event,terminalSource,null,true);
        if(started==1){Registered start=receipt(m,"START",identity(m),event,terminalSource,null,true);control.put("start_observation_id",start.bindingId().longValueExact());}
        actualEffects=terminalSource;resource=supervisor.retainMetadata("linux-rooted-file-semantic-resource-settlement",with("ACTUAL_LINUX_NATIVE_SERVICE_RESOURCE_SETTLEMENT","actual_kernel_terminal_ref",terminalSource.wire(),"actual_token_settlement_ref",successor.evidence().wire(),"actual_observation_reservation_ref",ticket.reservation().wire(),"actual_external_dispatch_count","0","actual_semantic_failure_code",code));
        receipt(m,"ACTUAL_EFFECTS",identity(m),event,terminalSource,actualEffects,true);receipt(m,"ACTUAL_RESOURCE",identity(m),event,resource,resource,true);receipt(m,"RESULT_CUSTODY",identity(m),event,successor.evidence(),null,true);
        typedResult=diagnostic.evidence();if(nativeErrno>0)receipt(m,"NATIVE_DIAGNOSTIC",identity(m),event,typedResult,typedResult,true);receipt(m,"TYPED_RESULT",identity(m),event,typedResult,typedResult,true);receipt(m,"TERMINAL",identity(m),event,terminalSource,null,true);receipt(m,"TERMINAL_SOURCE_OBSERVATION",identity(m),event,terminalSource,terminalSource,true,transitionObservation);
        transition(m,"TERMINAL_PREPARED",Map.of("transition_observation_id",transitionObservation,"terminal_receipt_id",rid("TERMINAL")));long commit=identity(m);writeFrame(m,evidenceLayout,Role.EVIDENCE_FRAME,Role.EVIDENCE_BITMAP,evidence(commit));
        Ref coherent=supervisor.retainMetadata("linux-rooted-file-semantic-terminal-commit",with("ACTUAL_LINUX_NATIVE_SERVICE_TERMINAL_COMMIT","actual_kernel_terminal_ref",terminalSource.wire(),"actual_typed_result_ref",typedResult.wire(),"actual_evidence_frame_sha256",Archive.sha256(readBacking(m,Role.EVIDENCE_FRAME)),"actual_evidence_bitmap_sha256",Archive.sha256(readBacking(m,Role.EVIDENCE_BITMAP)),"actual_control_frame_sha256",Archive.sha256(readBacking(m,Role.CONTROL_FRAME))));
        receipt(m,"TERMINAL_COMMIT",commit,event,coherent,null,true);transition(m,"TERMINAL_COMMITTED",Map.of("terminal_commit_receipt_id",commit));
        out.putAll(Map.of("start_status",0L,"disposition",countedOutcome,"observation",transitionObservation,"native_code",(long)nativeErrno,"terminal_completion",countedOutcome,"terminal_observation",transitionObservation,"error_code",(long)nativeErrno,"settlement_verified",0L));return coherent;
    }
    private Ref zeroCounted(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        require(counted&&source.counted().requested()==0&&source.counted().pinLease()==0&&call.word("dispatch_ordinal")==0&&call.word("confirmed")==0&&!countedFinished,"Actual zero counted service dispatch state differs");sameOccurrence(call,"RESERVED");
        countedRelease=authority.verifyCountedRelease(source,m);supervisor.verifyControllerNativeProof(countedRelease);
        successor=authority.zeroCounted(source,m);supervisor.verifyControllerNativeProof(successor.evidence());
        require(successor.token()==source.token()&&successor.tokenPayload()==source.tokenPayload()&&successor.canonicalToken().equals(source.canonicalToken())&&successor.originalState()==R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),"Actual zero counted continuation does not transfer the original live token");
        countedZero=true;countedFinished=true;countedCount=0;countedOutcome=0;event=identity(m);transitionObservation=identity(m);
        terminalSource=supervisor.retainMetadata("linux-native-counted-zero-observation",with("ACTUAL_LINUX_NATIVE_COUNTED_ZERO_OBSERVATION","actual_counted_admission_ref",countedAdmission.evidence().wire(),"actual_counted_buffer_ref",source.counted().evidence().wire(),"actual_counted_release_ref",countedRelease.wire(),"actual_effect_event_id",s(event),"actual_requested","0","actual_count","0","actual_dispatch_started",false,"start","NOT_STARTED","outcome","COMPLETED"));
        receipt(m,"EVENT_IDENTITY_PUBLICATION",identity(m),event,terminalSource,null,true);
        Ref terminal=commitCountedTerminal(m);out.putAll(Map.of("counted_status",0L,"counted_outcome",0L,"counted_count",0L,"terminal_observation",transitionObservation,"counted_payload_kind",0L));return terminal;
    }
    private void verifySuccessor(){
        supervisor.verifyControllerNativeProof(successor.evidence());
        require(successor.token()>0&&successor.token()!=source.token()&&successor.tokenPayload()>0&&successor.tokenPayload()!=source.tokenPayload()&&token(successor.tokenPayload(),Math.addExact(source.sequence(),1)).equals(successor.canonicalToken())&&Set.of(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED"),R8NativeSidecars.enumCode("ENUM_VALUE_STATE","INVALIDATED"),R8NativeSidecars.enumCode("ENUM_VALUE_STATE","CLOSED")).contains(successor.originalState()),"Actual continuation token is not a committed successor");
    }
    private Ref commitCountedTerminal(R8LinuxLinkMeter.CallbackAccess m)throws IOException{
        require(countedFinished&&countedRelease!=null&&successor!=null,"Actual counted terminal lacks pin or token settlement");
        carrierLayout=countedOutcome==2?partialCarrierLayout:normalCarrierLayout;
        actualEffects=terminalSource;
        resource=supervisor.retainMetadata("linux-native-counted-resource-settlement",with("ACTUAL_LINUX_NATIVE_SERVICE_RESOURCE_SETTLEMENT","actual_kernel_terminal_ref",terminalSource.wire(),"actual_confirmed_prefix_ref",countedConfirmation==null?null:countedConfirmation.wire(),"actual_temporary_or_partial_diagnostic_ref",partialDiagnostic==null?null:partialDiagnostic.evidence().wire(),"actual_remainder_before_ref",countedRemainder==null?null:countedRemainder.wire(),"actual_pin_release_ref",countedRelease.wire(),"actual_token_settlement_ref",successor.evidence().wire(),"actual_observation_reservation_ref",ticket.reservation().wire(),"actual_count",s(countedCount),"actual_dispatch_count",countedZero||countedOutcome==3?"0":"1"));
        receipt(m,"ACTUAL_EFFECTS",identity(m),event,terminalSource,actualEffects,true);
        receipt(m,"ACTUAL_RESOURCE",identity(m),event,resource,resource,true);
        receipt(m,"RESULT_CUSTODY",identity(m),event,successor.evidence(),null,true);
        if(diagnostic!=null){typedResult=diagnostic.evidence();if(nativeErrno>0)receipt(m,"NATIVE_DIAGNOSTIC",identity(m),event,typedResult,typedResult,true);}else{initialiseCarrier(m);if(partialDiagnostic!=null)receipt(m,"NATIVE_DIAGNOSTIC",identity(m),event,partialDiagnostic.evidence(),partialDiagnostic.evidence(),true);}
        receipt(m,"TYPED_RESULT",identity(m),event,typedResult,typedResult,true);
        receipt(m,"TERMINAL",identity(m),event,terminalSource,null,true);
        receipt(m,"TERMINAL_SOURCE_OBSERVATION",identity(m),event,terminalSource,terminalSource,true,transitionObservation);
        transition(m,"TERMINAL_PREPARED",Map.of("transition_observation_id",transitionObservation,"terminal_receipt_id",rid("TERMINAL")));
        long commit=identity(m);writeFrame(m,evidenceLayout,Role.EVIDENCE_FRAME,Role.EVIDENCE_BITMAP,evidence(commit));
        Ref coherent=supervisor.retainMetadata("linux-native-counted-terminal-commit",with("ACTUAL_LINUX_NATIVE_SERVICE_TERMINAL_COMMIT","actual_kernel_terminal_ref",terminalSource.wire(),"actual_typed_result_ref",typedResult.wire(),"actual_pin_release_ref",countedRelease.wire(),"actual_evidence_frame_sha256",Archive.sha256(readBacking(m,Role.EVIDENCE_FRAME)),"actual_evidence_bitmap_sha256",Archive.sha256(readBacking(m,Role.EVIDENCE_BITMAP)),"actual_control_frame_sha256",Archive.sha256(readBacking(m,Role.CONTROL_FRAME))));
        receipt(m,"TERMINAL_COMMIT",commit,event,coherent,null,true);transition(m,"TERMINAL_COMMITTED",Map.of("terminal_commit_receipt_id",commit));return coherent;
    }
    private Ref startOpen(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        require(fileRoute,"Actual rooted file start is unavailable for this service");sameOccurrence(call,"RESERVED");
        if(fileDelete){
            require(deleteRefusal==null,"Actual prestart-refused delete cannot enter activation");
            deleteRefusal=backend.deleteStartPermission(source.effect(),deadline);if(deleteRefusal==null)deleteRefusal=authority.deleteStartCapacity(source,m);
            if(deleteRefusal!=null){
                supervisor.verifyControllerNativeProof(deleteRefusal.evidence());deleteRefusalCause=identity(m);
                out.putAll(Map.of("disposition",3L,"delete_refusal_tag",R8NativeFileBroker.serviceFailureTag(deleteRefusal.failure()),"delete_refusal_cause",deleteRefusalCause));return deleteRefusal.evidence();
            }
        }
        verifyOpenPath(m);
        var file=source.rooted();boolean admittedTarget=fileOpen&&source.open().mode()==R8LinuxServiceEffects.OpenMode.CREATE_NEW_RW?file.admission().target()==null:identityObserve||fileDelete?file.admission().target()==null||file.admission().target().regular():file.admission().target()!=null&&file.admission().target().regular();require(admittedTarget,"Actual rooted file service precondition failed before start");
        // Start intent consumes the occurrence only after reserving both
        // successor and issued handle backing, before any native file effect.
        event=identity(m);transition(m,"START_INTENT",Map.of());Ref tokenStart=authority.begin(source,m);supervisor.verifyControllerNativeProof(tokenStart);if(fileOpen)authority.reserveOpenHandle(source,m);
        openWords.put("start_evidence",identity(m));openWords.put("resolve_observation",identity(m));
        startIntent=supervisor.retainMetadata("linux-native-file-service-start-intent",with("ACTUAL_LINUX_NATIVE_SERVICE_START_INTENT","actual_effect_event_id",s(event),"actual_ticket_reservation_ref",reservation.wire(),"actual_token_start_ref",tokenStart.wire(),fileDelete?"actual_delete_admission_ref":"actual_open_admission_ref",file.admission().evidence().wire(),"actual_open_resolution_identities",openWords));
        out.putAll(openWords);return startIntent;
    }
    private Ref dispatch(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        R8LinuxServiceEffects.Result result;
        if(fileRoute){
            sameOccurrence(call,"START_INTENT");require(!fileDelete||deleteRefusal==null,"Actual refused delete cannot dispatch");verifyOpenPath(m);var file=source.rooted();
            // This namespace is controller-exclusive and the only file-effect
            // executor sharing its reservation. The backend accounts its own
            // cumulative file entries and re-observes held name/identities.
            result=fileOpen?backend.open(ticket,source.effect(),file.root(),file.relative(),source.open().mode(),Map.of(),Map.of(),file.admission(),deadline):identityObserve?backend.observeIdentity(ticket,source.effect(),file.root(),file.relative(),file.admission(),deadline):backend.delete(ticket,source.effect(),file.root(),file.relative(),source.delete().identityKey(),file.admission(),deadline);
        }else{
            sameOccurrence(call,"RESERVED");event=identity(m);transition(m,"START_INTENT",Map.of());
            Ref tokenStart=authority.begin(source,m);supervisor.verifyControllerNativeProof(tokenStart);
            startIntent=supervisor.retainMetadata("linux-native-seek-start-intent",with("ACTUAL_LINUX_NATIVE_SERVICE_START_INTENT","actual_effect_event_id",s(event),"actual_ticket_reservation_ref",reservation.wire(),"actual_token_start_ref",tokenStart.wire()));
            result=R8LinuxServiceCallback.stream(call,supervisor,registry,backend,ticket,source.effect(),deadline);
        }
        if(fileOpen)openResult=result;if(close)closeResult=result;
        terminalSource=result.evidence();supervisor.verifyControllerNativeProof(terminalSource);
        if(fileOpen&&result.kind()==R8EffectRuntime.Kind.UNKNOWN){
            holdOpenUnknown(call,m,result,null);
            throw blocked("Actual rooted file open outcome or descriptor custody is UNKNOWN_HELD");
        }
        if(close&&result.kind()==R8EffectRuntime.Kind.UNKNOWN){holdCloseUnknown(call,m,result,null);throw blocked("Actual owned close outcome or retirement custody is UNKNOWN_HELD");}
        if(fileDelete&&result.kind()==R8EffectRuntime.Kind.UNKNOWN){
            holdDeleteUnknown(m,result);
            throw blocked("Actual rooted delete outcome or cleanup is UNKNOWN_HELD");
        }
        if(result.kind()==R8EffectRuntime.Kind.PARTIAL){
            require((fileOpen||fileDelete)&&result.start()==R8EffectRuntime.Start.STARTED&&result.nativeError()>0,"Actual partial service terminal outside rooted-file contract");
            if(fileOpen){
                boolean created=Boolean.TRUE.equals(result.facts().get("created")),truncated=Boolean.TRUE.equals(result.facts().get("truncated"));
                require((created||truncated)&&Boolean.FALSE.equals(result.facts().get("handle_issued"))&&Boolean.TRUE.equals(result.facts().get("actual_mutation_confirmed"))&&Boolean.TRUE.equals(result.facts().get("actual_name_identity_confirmed"))&&Boolean.TRUE.equals(result.facts().get("actual_opened_fd_retired"))&&result.facts().get("actual_file_identity") instanceof Map<?,?>,"Actual partial file change or missing-handle evidence is incomplete");
                require((!created||source.open().mode()==R8LinuxServiceEffects.OpenMode.CREATE_NEW_RW)&&(!truncated||source.open().mode()==R8LinuxServiceEffects.OpenMode.TRUNCATE_EXISTING_W),"Actual partial file change differs from admitted open mode");
                partialOpen=true;
            }else{
                require(Boolean.TRUE.equals(result.facts().get("removed"))&&Boolean.TRUE.equals(result.facts().get("actual_unlink_returned_success"))&&Boolean.TRUE.equals(result.facts().get("actual_name_absence_observed"))&&Boolean.TRUE.equals(result.facts().get("actual_identity_fd_retired")),"Actual partial delete lacks exact confirmed removal and lease retirement");
                partialDelete=true;
            }
            countedOutcome=2;nativeErrno=result.nativeError();
        }
        if(!flush&&result.kind()==R8EffectRuntime.Kind.KNOWN_ERROR){
            boolean exactNoAction=close?Boolean.TRUE.equals(result.facts().get("actual_close_endpoint_started"))&&Boolean.TRUE.equals(result.facts().get("actual_close_state_known"))&&Boolean.TRUE.equals(result.facts().get("actual_handle_closed"))&&Boolean.TRUE.equals(result.facts().get("actual_owned_fd_descriptor_absence_observed"))&&Boolean.TRUE.equals(result.facts().get("actual_handle_registry_retired"))&&Boolean.TRUE.equals(result.facts().get("actual_flush_completed"))&&"0".equals(result.facts().get("actual_written_bytes"))&&Long.toString(result.nativeError()).equals(result.facts().get("actual_owned_fd_close_native_errno")):fileOpen?(Boolean.TRUE.equals(result.facts().get("actual_final_openat2_failure"))||Boolean.TRUE.equals(result.facts().get("actual_opened_fd_retired"))&&Boolean.TRUE.equals(result.facts().get("actual_name_identity_confirmed")))&&Boolean.TRUE.equals(result.facts().get("actual_name_unchanged"))&&Boolean.FALSE.equals(result.facts().get("created"))&&Boolean.FALSE.equals(result.facts().get("truncated"))&&Boolean.FALSE.equals(result.facts().get("handle_issued")):identityObserve?Boolean.TRUE.equals(result.facts().get("actual_identity_observation_failure"))&&Boolean.TRUE.equals(result.facts().get("actual_final_openat2_failure"))&&Boolean.TRUE.equals(result.facts().get("actual_name_unchanged"))&&Boolean.FALSE.equals(result.facts().get("actual_identity_descriptor_held")):fileDelete?Boolean.TRUE.equals(result.facts().get("actual_delete_no_action"))&&(Boolean.TRUE.equals(result.facts().get("actual_name_unchanged"))||Boolean.TRUE.equals(result.facts().get("actual_delete_preunlink_failure"))&&Boolean.FALSE.equals(result.facts().get("actual_delete_endpoint_started"))):Boolean.TRUE.equals(result.facts().get("actual_cursor_unchanged"))&&Boolean.FALSE.equals(result.facts().get("actual_position_known"));
            boolean changedDelete=fileDelete&&result.nativeError()==0&&"INVALIDATED.HANDLE_OR_GENERATION".equals(result.facts().get("registered_code"))&&Boolean.TRUE.equals(result.facts().get("actual_delete_identity_changed"))&&Boolean.FALSE.equals(result.facts().get("actual_delete_endpoint_started"));
            require(result.start()==R8EffectRuntime.Start.STARTED&&(result.nativeError()>0||changedDelete)&&exactNoAction,"Actual failed service endpoint lacks exact unchanged state observation");if(result.nativeError()>0)nativeEndpointIndex();
            if(close){closedHandle=authority.retireClosedHandle(source,result,m);supervisor.verifyControllerNativeProof(closedHandle);}
            if(fileDelete){require(Boolean.TRUE.equals(result.facts().get("actual_identity_lease_still_held"))&&!Boolean.TRUE.equals(result.facts().get("actual_identity_fd_retired")),"Actual known delete failure lost the original identity lease");openWords.putAll(Map.of("file_identity",openWords.get("target_identity"),"file_generation",openWords.get("target_generation"),"removed",0L,"retirement_evidence",0L));}
            countedOutcome=1;nativeErrno=result.nativeError();successor=authority.settle(source,event,result,m);verifySuccessor();diagnostic=authority.diagnostic(source,result,m);transitionObservation=identity(m);
            receipt(m,"EVENT_IDENTITY_PUBLICATION",identity(m),event,startIntent,null,true);Registered started=receipt(m,"START",identity(m),event,terminalSource,null,true);control.put("start_observation_id",started.bindingId().longValueExact());transition(m,"START_OBSERVED",Map.of());
            actualEffects=terminalSource;resource=supervisor.retainMetadata("linux-native-seek-error-resource-settlement",with("ACTUAL_LINUX_NATIVE_SERVICE_RESOURCE_SETTLEMENT","actual_kernel_terminal_ref",terminalSource.wire(),"actual_token_settlement_ref",successor.evidence().wire(),"actual_observation_reservation_ref",ticket.reservation().wire(),"actual_closed_handle_ref",close?closedHandle.wire():null));
            receipt(m,"ACTUAL_EFFECTS",identity(m),event,terminalSource,actualEffects,true);receipt(m,"ACTUAL_RESOURCE",identity(m),event,resource,resource,true);receipt(m,"RESULT_CUSTODY",identity(m),event,close?closedHandle:successor.evidence(),null,true);typedResult=diagnostic.evidence();if(nativeErrno>0)receipt(m,"NATIVE_DIAGNOSTIC",identity(m),event,typedResult,typedResult,true);receipt(m,"TYPED_RESULT",identity(m),event,typedResult,typedResult,true);receipt(m,"TERMINAL",identity(m),event,terminalSource,null,true);receipt(m,"TERMINAL_SOURCE_OBSERVATION",identity(m),event,terminalSource,terminalSource,true,transitionObservation);
            transition(m,"TERMINAL_PREPARED",Map.of("transition_observation_id",transitionObservation,"terminal_receipt_id",rid("TERMINAL")));long commit=identity(m);writeFrame(m,evidenceLayout,Role.EVIDENCE_FRAME,Role.EVIDENCE_BITMAP,evidence(commit));
            Ref coherent=supervisor.retainMetadata("linux-native-seek-error-terminal-commit",with("ACTUAL_LINUX_NATIVE_SERVICE_TERMINAL_COMMIT","actual_kernel_terminal_ref",terminalSource.wire(),"actual_typed_result_ref",typedResult.wire(),"actual_evidence_frame_sha256",Archive.sha256(readBacking(m,Role.EVIDENCE_FRAME)),"actual_evidence_bitmap_sha256",Archive.sha256(readBacking(m,Role.EVIDENCE_BITMAP)),"actual_control_frame_sha256",Archive.sha256(readBacking(m,Role.CONTROL_FRAME))));receipt(m,"TERMINAL_COMMIT",commit,event,coherent,null,true);transition(m,"TERMINAL_COMMITTED",Map.of("terminal_commit_receipt_id",commit));
            out.putAll(Map.of("start_status",0L,"disposition",1L,"observation",transitionObservation,"native_code",(long)nativeErrno,"terminal_completion",1L,"terminal_observation",transitionObservation,"error_code",(long)nativeErrno,"settlement_verified",0L));
            if(fileRoute)out.putAll(openWords);else if(close)out.putAll(Map.of("flush_state",1L,"delivered_known",1L,"delivered",0L,"close_state",1L,"cursor_committed",0L));else out.putAll(Map.of("position_known",0L,"origin_base_known",1L,"origin_base",R8Budget.unsigned(result.facts().get("actual_origin_base"))));return coherent;
        }
        if(result.kind()!=R8EffectRuntime.Kind.COMPLETED&&!partialOpen&&!partialDelete)throw blocked("Actual service terminal is "+result.kind()+"; its kernel evidence is retained and ordinary publication is unavailable");
        require(result.start()==R8EffectRuntime.Start.STARTED&&(partialOpen||partialDelete?result.nativeError()>0:result.nativeError()==0),"Actual service terminal state or native error differs");
        long originBase=0;
        if(fileOpen&&!partialOpen){
            require(Boolean.TRUE.equals(result.facts().get("handle_issued"))&&Boolean.TRUE.equals(result.facts().get("actual_name_identity_confirmed"))&&Boolean.TRUE.equals(result.facts().get("actual_root_fd_retired"))&&(Boolean.TRUE.equals(result.facts().get("actual_parent_fd_shared_with_root"))||Boolean.TRUE.equals(result.facts().get("actual_parent_fd_retired")))&&Boolean.TRUE.equals(result.facts().get("created"))==(source.open().mode()==R8LinuxServiceEffects.OpenMode.CREATE_NEW_RW)&&Boolean.TRUE.equals(result.facts().get("truncated"))==(source.open().mode()==R8LinuxServiceEffects.OpenMode.TRUNCATE_EXISTING_W),"Actual completed file open effects differ from requested mode");
            var handle=Json.object(result.facts().get("owned_handle"));require(key.ticket().toString().equals(handle.get("id"))&&key.generation().toString().equals(handle.get("generation")),"Actual file descriptor custody differs from the ticket");
        }else if(partialOpen){
            require(Boolean.FALSE.equals(result.facts().get("handle_issued"))&&result.facts().get("actual_file_identity") instanceof Map<?,?>,"Actual partial file open published or failed to observe a handle state");
        }else if(identityObserve){
            require(Boolean.TRUE.equals(result.facts().get("actual_identity_descriptor_held")),"Actual identity endpoint did not retain the descriptor");
        }else if(fileDelete){
            Map<String,Object> actualLease=Json.object(result.facts().get("actual_identity_lease"));R8LinuxServiceEffects.IdentityKey expected=source.delete().identityKey();
            require(Boolean.TRUE.equals(result.facts().get("removed"))&&expected.lease().id().toString().equals(actualLease.get("id"))&&expected.lease().generation().toString().equals(actualLease.get("generation"))&&source.delete().admission().fileSlot().equals(result.facts().get("actual_file_slot")),"Actual delete endpoint did not retire the exact held file identity");
        }else if(close){
            require(Boolean.TRUE.equals(result.facts().get("actual_close_endpoint_started"))&&Boolean.TRUE.equals(result.facts().get("actual_close_state_known"))&&Boolean.TRUE.equals(result.facts().get("actual_handle_registry_retired"))&&Boolean.TRUE.equals(result.facts().get("actual_handle_closed"))&&Boolean.TRUE.equals(result.facts().get("actual_flush_completed"))&&"0".equals(result.facts().get("actual_unbuffered_pending_bytes"))&&"0".equals(result.facts().get("actual_written_bytes")),"Actual completed close or unbuffered flush observation differs");
            closedHandle=authority.retireClosedHandle(source,result,m);supervisor.verifyControllerNativeProof(closedHandle);
        }else if(flush){
            require(Boolean.TRUE.equals(result.facts().get("actual_flush_completed"))&&"0".equals(result.facts().get("actual_unbuffered_pending_bytes"))&&"0".equals(result.facts().get("actual_written_bytes"))&&"0".equals(result.facts().get("actual_write_endpoint_starts"))&&Boolean.FALSE.equals(result.facts().get("durability_requested")),"Actual empty unbuffered flush evidence differs");
        }else{
            require(Boolean.TRUE.equals(result.facts().get("actual_position_known"))&&Boolean.TRUE.equals(result.facts().get("actual_cursor_committed"))&&Boolean.TRUE.equals(result.facts().get("actual_origin_base_known")),"Actual completed seek cursor/position evidence unavailable");
            position=Long.parseLong(Json.text(result.facts().get("actual_position")));originBase=Long.parseLong(Json.text(result.facts().get("actual_origin_base")));
            require(position>=0&&originBase>=0&&position==Math.addExact(originBase,call.word("offset")),"Actual completed seek position differs");
        }
        successor=Objects.requireNonNull(authority.settle(source,event,result,m));verifySuccessor();
        if(partialOpen||partialDelete){partialDiagnostic=authority.diagnostic(source,result,m);supervisor.verifyControllerNativeProof(partialDiagnostic.evidence());}
        if(fileOpen&&!partialOpen){
            opened=Objects.requireNonNull(authority.publishOpenHandle(source,result,m));supervisor.verifyControllerNativeProof(opened.evidence());require(opened.descriptor()>0&&opened.handleScope()>0&&opened.lifetime()>0&&opened.registrationEvidence()>0,"Actual issued file capability unavailable");
            openWords.putAll(Map.ofEntries(Map.entry("file_identity",source.open().admission().target()==null?identity(m):openWords.get("target_identity")),Map.entry("file_generation",source.open().admission().target()==null?identity(m):openWords.get("target_generation")),Map.entry("created",Boolean.TRUE.equals(result.facts().get("created"))?1L:0L),Map.entry("truncated",Boolean.TRUE.equals(result.facts().get("truncated"))?1L:0L),Map.entry("handle_issued",1L),Map.entry("handle_descriptor",opened.descriptor()),Map.entry("opened_handle",key.ticket().longValueExact()),Map.entry("opened_generation",key.generation().longValueExact()),Map.entry("opened_scope",opened.handleScope()),Map.entry("opened_lifetime",opened.lifetime()),Map.entry("registration_evidence",opened.registrationEvidence())));
        }else if(partialOpen){
            openWords.putAll(Map.of("file_identity",source.open().admission().target()==null?identity(m):openWords.get("target_identity"),"file_generation",source.open().admission().target()==null?identity(m):openWords.get("target_generation"),"created",Boolean.TRUE.equals(result.facts().get("created"))?1L:0L,"truncated",Boolean.TRUE.equals(result.facts().get("truncated"))?1L:0L,"handle_issued",0L,"handle_descriptor",0L));
        }
        if(identityObserve){
            identityClaim=authority.publishFileIdentity(source,result,m);supervisor.verifyControllerNativeProof(identityClaim.proof());
            openWords.putAll(Map.of("identity_lease",identityClaim.lease(),"identity_generation",identityClaim.generation(),"identity_row",identityClaim.row(),"identity_expiry",identityClaim.expiry(),"identity_charge",identityClaim.charge(),"identity_evidence",identityClaim.evidence()));
            claimWords("observation",identityClaim.observation());claimWords("root",identityClaim.root());claimWords("digest",identityClaim.digest());
        }
        if(fileDelete){deleteRemoved=1;long retirementId=identity(m);deletedRetirement=authority.retireDeletedIdentity(source,result,retirementId,m);supervisor.verifyControllerNativeProof(deletedRetirement);openWords.putAll(Map.of("file_identity",openWords.get("target_identity"),"file_generation",openWords.get("target_generation"),"removed",deleteRemoved,"retirement_evidence",retirementId));}
        transitionObservation=identity(m);
        receipt(m,"EVENT_IDENTITY_PUBLICATION",identity(m),event,startIntent,null,true);
        Registered started=receipt(m,"START",identity(m),event,terminalSource,null,true);control.put("start_observation_id",started.bindingId().longValueExact());transition(m,"START_OBSERVED",Map.of());
        actualEffects=terminalSource;resource=supervisor.retainMetadata("linux-native-seek-resource-settlement",with("ACTUAL_LINUX_NATIVE_SERVICE_RESOURCE_SETTLEMENT","actual_kernel_terminal_ref",terminalSource.wire(),"actual_token_settlement_ref",successor.evidence().wire(),"actual_observation_reservation_ref",ticket.reservation().wire(),"actual_opened_handle_ref",fileOpen&&!partialOpen?opened.evidence().wire():null,"actual_partial_error_ref",partialDiagnostic==null?null:partialDiagnostic.evidence().wire(),"actual_closed_handle_ref",close?closedHandle.wire():null,"actual_deleted_identity_retirement_ref",fileDelete?deletedRetirement.wire():null));
        receipt(m,"ACTUAL_EFFECTS",identity(m),event,terminalSource,actualEffects,true);
        receipt(m,"ACTUAL_RESOURCE",identity(m),event,resource,resource,true);
        receipt(m,"RESULT_CUSTODY",identity(m),event,fileOpen&&!partialOpen?opened.evidence():identityObserve?identityClaim.proof():fileDelete?deletedRetirement:close?closedHandle:successor.evidence(),null,true);
        carrierLayout=partialOpen||partialDelete?partialCarrierLayout:normalCarrierLayout;
        initialiseCarrier(m);
        if(partialDiagnostic!=null)receipt(m,"NATIVE_DIAGNOSTIC",identity(m),event,partialDiagnostic.evidence(),partialDiagnostic.evidence(),true);
        receipt(m,"TYPED_RESULT",identity(m),event,typedResult,typedResult,true);
        receipt(m,"TERMINAL",identity(m),event,terminalSource,null,true);
        receipt(m,"TERMINAL_SOURCE_OBSERVATION",identity(m),event,terminalSource,terminalSource,true,transitionObservation);
        transition(m,"TERMINAL_PREPARED",Map.of("transition_observation_id",transitionObservation,"terminal_receipt_id",rid("TERMINAL")));
        // Readback of the actual carrier/control backing precedes commit.
        long commit=identity(m);Map<String,Long> values=evidence(commit);writeFrame(m,evidenceLayout,Role.EVIDENCE_FRAME,Role.EVIDENCE_BITMAP,values);
        Ref coherent=supervisor.retainMetadata("linux-native-seek-terminal-commit",with("ACTUAL_LINUX_NATIVE_SERVICE_TERMINAL_COMMIT","actual_kernel_terminal_ref",terminalSource.wire(),"actual_typed_result_ref",typedResult.wire(),"actual_evidence_frame_sha256",Archive.sha256(readBacking(m,Role.EVIDENCE_FRAME)),"actual_evidence_bitmap_sha256",Archive.sha256(readBacking(m,Role.EVIDENCE_BITMAP)),"actual_control_frame_sha256",Archive.sha256(readBacking(m,Role.CONTROL_FRAME))));
        receipt(m,"TERMINAL_COMMIT",commit,event,coherent,null,true);
        transition(m,"TERMINAL_COMMITTED",Map.of("terminal_commit_receipt_id",commit));
        out.putAll(Map.of("start_status",0L,"disposition",partialOpen||partialDelete?2L:0L,"observation",transitionObservation,"native_code",(long)nativeErrno,"terminal_completion",partialOpen||partialDelete?2L:0L,"terminal_observation",transitionObservation,"error_code",(long)nativeErrno,"settlement_verified",0L));
        if(fileRoute)out.putAll(openWords);else if(close||flush)out.putAll(Map.of("flush_state",1L,"delivered_known",1L,"delivered",0L,"close_state",close?1L:0L,"cursor_committed",0L));else out.putAll(Map.of("position_known",1L,"position",position,"origin_base_known",1L,"origin_base",originBase,"cursor_committed",0L));
        return coherent;
    }
    private void holdCloseUnknown(Invocation call,R8LinuxLinkMeter.CallbackAccess m,R8LinuxServiceEffects.Result result,String failureClass)throws IOException{
        require(close&&ticket!=null&&!retained&&!retired&&!unknownHeld&&phase>0&&phase<R8NativeServiceTerminalGeometry.phase("RESULT_PUBLISHED")&&call.ticket().equals(key.ticket())&&inputs.entrySet().stream().allMatch(e->call.word(e.getKey())==e.getValue()),"Actual close UNKNOWN occurrence or prior phase differs");
        if(event==0)event=identity(m);
        Ref observation=supervisor.retainMetadata("linux-close-unknown-observation",with("ACTUAL_LINUX_CLOSE_UNKNOWN_OBSERVATION","actual_source_ref",source.evidence().wire(),"actual_kernel_terminal_ref",result==null?null:result.evidence().wire(),"actual_start_intent_ref",startIntent==null?null:startIntent.wire(),"actual_prior_handle_retirement_ref",closedHandle==null?null:closedHandle.wire(),"actual_callback_phase",s(call.phase()),"actual_prior_phase",s(phase),"actual_failure_class",failureClass,"actual_prior_ticket_ref",supervisor.retainNativeWitnessBytes("linux-close-unknown-prior-ticket","application/octet-stream",read(m,ticketAddress,ticketBytes.length)).wire(),"actual_normal_result_publication",false));
        Ref backendHold=backend.holdCloseUnresolved(source.handle(),source.effect(),result,observation);supervisor.verifyControllerNativeProof(backendHold);
        Ref custody=authority.holdUnknownClose(source,call.sourceSite(),observation,backendHold,m);supervisor.verifyControllerNativeProof(custody);
        Ref proof=supervisor.retainMetadata("linux-close-unknown-held",with("ACTUAL_LINUX_CLOSE_UNKNOWN_HELD","actual_observation_ref",observation.wire(),"actual_backend_hold_ref",backendHold.wire(),"actual_custody_ref",custody.wire(),"actual_normal_result_publication",false,"actual_role_release_permitted",false));
        Registered raw=receipt(m,"RAW_CAPTURE",identity(m),event,proof,proof,true);control.put("unknown_observation_id",identity(m));transition(m,"UNKNOWN_HELD",Map.of("raw_capture_receipt_id",raw.bindingId().longValueExact()));registry.holdUnknown(ticket);unknownHeld=true;
    }
    private void holdOpenUnknown(Invocation call,R8LinuxLinkMeter.CallbackAccess m,R8LinuxServiceEffects.Result result,String failureClass)throws IOException{
        require(fileOpen&&ticket!=null&&!retained&&!retired&&!unknownHeld&&phase>0&&phase<R8NativeServiceTerminalGeometry.phase("RESULT_PUBLISHED")&&call.ticket().equals(key.ticket())&&inputs.entrySet().stream().allMatch(e->call.word(e.getKey())==e.getValue()),"Actual open UNKNOWN occurrence or prior phase differs");
        if(event==0)event=identity(m);
        Ref observation=supervisor.retainMetadata("linux-open-unknown-observation",with("ACTUAL_LINUX_OPEN_UNKNOWN_OBSERVATION","actual_source_ref",source.evidence().wire(),"actual_kernel_terminal_ref",result==null?null:result.evidence().wire(),"actual_start_intent_ref",startIntent==null?null:startIntent.wire(),"actual_callback_phase",s(call.phase()),"actual_prior_phase",s(phase),"actual_failure_class",failureClass,"actual_open_mode",source.open().mode().name(),"actual_prior_ticket_ref",supervisor.retainNativeWitnessBytes("linux-open-unknown-prior-ticket","application/octet-stream",read(m,ticketAddress,ticketBytes.length)).wire(),"actual_normal_result_publication",false));
        Ref backendHold=backend.holdOpenUnresolved(key,source.effect(),result,observation);supervisor.verifyControllerNativeProof(backendHold);
        Ref custody=authority.holdUnknownOpen(source,call.sourceSite(),observation,backendHold,m);supervisor.verifyControllerNativeProof(custody);
        Ref proof=supervisor.retainMetadata("linux-open-unknown-held",with("ACTUAL_LINUX_OPEN_UNKNOWN_HELD","actual_observation_ref",observation.wire(),"actual_backend_hold_ref",backendHold.wire(),"actual_custody_ref",custody.wire(),"actual_normal_result_publication",false,"actual_role_release_permitted",false));
        Registered raw=receipt(m,"RAW_CAPTURE",identity(m),event,proof,proof,true);control.put("unknown_observation_id",identity(m));
        transition(m,"UNKNOWN_HELD",Map.of("raw_capture_receipt_id",raw.bindingId().longValueExact()));registry.holdUnknown(ticket);unknownHeld=true;
    }
    private void holdDeleteUnknown(R8LinuxLinkMeter.CallbackAccess m,R8LinuxServiceEffects.Result result)throws IOException{
        Ref custody=authority.holdUnknownDelete(source,result,m);supervisor.verifyControllerNativeProof(custody);
        Ref actual=supervisor.retainMetadata("linux-delete-unknown-observation",with("ACTUAL_LINUX_DELETE_UNKNOWN_OBSERVATION","actual_kernel_terminal_ref",result.evidence().wire(),"actual_unknown_custody_ref",custody.wire(),"actual_prior_ticket_ref",supervisor.retainNativeWitnessBytes("linux-delete-unknown-prior-ticket","application/octet-stream",read(m,ticketAddress,ticketBytes.length)).wire(),"actual_unknown_result_publication",false,"actual_role_release_permitted",false));
        Registered raw=receipt(m,"RAW_CAPTURE",identity(m),event,actual,actual,true);control.put("unknown_observation_id",identity(m));
        transition(m,"UNKNOWN_HELD",Map.of("raw_capture_receipt_id",raw.bindingId().longValueExact()));
        registry.holdUnknown(ticket);unknownHeld=true;
    }
    private Map<String,Long> evidence(long commit){
        Map<String,Long> values=new LinkedHashMap<>(ticketWords);
        values.putAll(Map.ofEntries(Map.entry("format_version",1L),Map.entry("terminal_observation_id",transitionObservation),Map.entry("effect_event_id",event),Map.entry("event_sequence",source.ordinal()),Map.entry("start_code",R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION",countedZero||countedOutcome==3?"NOT_STARTED":"STARTED")),Map.entry("outcome_tag",counted||partialOpen||partialDelete?countedOutcome:0L),Map.entry("observed_state",countedZero?0L:1L),Map.entry("progress",partialOpen||partialDelete?3L:countedOutcome==2?1L:2L),Map.entry("original_token_id",source.token()),Map.entry("original_sequence",source.sequence()),Map.entry("original_predecessor",source.predecessor()),Map.entry("original_state",successor.originalState()),Map.entry("effect_domain",source.domain()),Map.entry("continuation_code",countedZero?1L:2L),Map.entry("continuation_token_id",successor.token()),Map.entry("error_word_count",(long)Json.array(Json.object(terminalLayout.get("error_projection")).get("piece_map")).size()),Map.entry("detail_kind",R8Budget.unsigned(terminalLayout.get("detail_code"))),Map.entry("detail_word_count",R8Budget.unsigned(terminalLayout.get("detail_words"))),Map.entry("count_unit_code",site.countUnit()),Map.entry("authority_receipt_id",rid("AUTHORITY")),Map.entry("start_observation_receipt_id",countedZero||countedOutcome==3?0L:rid("START")),Map.entry("actual_effects_receipt_id",rid("ACTUAL_EFFECTS")),Map.entry("actual_resource_receipt_id",rid("ACTUAL_RESOURCE")),Map.entry("typed_result_receipt_id",rid("TYPED_RESULT")),Map.entry("result_custody_receipt_id",rid("RESULT_CUSTODY")),Map.entry("result_carrier_kind",2L),Map.entry("result_carrier_identity",carrierBacking(Role.CARRIER_FRAME).allocation()),Map.entry("result_carrier_generation",carrierBacking(Role.CARRIER_FRAME).generation()),Map.entry("service_observation_retention_ticket_id",key.retentionTicket().longValueExact()),Map.entry("provider_terminal_commit_receipt_id",commit),Map.entry("error_projection_identity",site.errorProjection()),Map.entry("result_carrier_layout_identity",countedOutcome==2?site.partialLayout():site.normalLayout()),Map.entry("result_type_registry_index",carrierType()),Map.entry("result_projection_identity",countedOutcome==2?site.partialProjection():site.normalProjection()),Map.entry("carrier_observation_receipt_id",rid("TYPED_RESULT")),Map.entry("input_values_receipt_id",rid("INPUT_VALUES")),Map.entry("terminal_observation_source_receipt_id",rid("TERMINAL_SOURCE_OBSERVATION"))));
        if(close||flush)values.putAll(Map.of("count_present",1L,"actual_count",0L,"close_flush_present",close?1L:0L));
        if(counted){long errorWords=Json.array(Json.object(terminalLayout.get("error_projection")).get("piece_map")).size();int innerBase=Json.array(terminalLayout.get("evidence_word_ids")).indexOf("inner-error-word-0");require(innerBase>=0&&errorWords>0,"Actual counted typed diagnostic geometry unavailable");values.putAll(Map.of("count_present",1L,"actual_count",countedCount,"inner_error_present",partialDiagnostic==null?0L:1L,"inner_error_word_count",errorWords,"inner_error_base",(long)innerBase));if(receiving)values.putAll(Map.of("read_eof",!countedZero&&Boolean.TRUE.equals(countedResult.facts().get("eof"))?1L:0L,"read_temporary",!countedZero&&Boolean.TRUE.equals(countedResult.facts().get("temporary"))?1L:0L));}
        if(diagnostic!=null){
            values.putAll(Map.ofEntries(Map.entry("outcome_tag",countedOutcome),Map.entry("progress",0L),Map.entry("error_present",1L),Map.entry("native_error_code_present",nativeErrno>0?1L:0L),Map.entry("native_error_code",(long)nativeErrno),Map.entry("native_error_width_bits",nativeErrno>0?32L:0L),Map.entry("native_error_domain_code",nativeErrno>0?1L:0L),Map.entry("native_error_source_endpoint_index",nativeErrno>0?nativeEndpointIndex():0L),Map.entry("native_diagnostic_receipt_id",nativeErrno>0?rid("NATIVE_DIAGNOSTIC"):0L)));
            if(countedOutcome==3)values.putAll(Map.of("start_code",R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","NOT_STARTED"),"observed_state",0L,"continuation_code",1L,"start_observation_receipt_id",0L,"count_present",0L,"actual_count",0L));
            for(String id:List.of("result_carrier_kind","result_carrier_identity","result_carrier_generation","result_carrier_layout_identity","result_type_registry_index","result_projection_identity","carrier_observation_receipt_id"))values.put(id,0L);
            int[] pieces={0,0};for(Object raw:Json.array(Json.object(terminalLayout.get("error_projection")).get("piece_map"))){var piece=Json.object(raw);var carrier=Json.object(piece.get("carrier_piece"));var path=Json.array(carrier.get("path")).stream().map(Json::object).toList();values.put("error-word-"+Json.text(piece.get("word_index")),diagnosticPiece(path,pieces));}
            require(pieces[0]==2&&pieces[1]==2,"Actual typed ServiceError descriptor/length population differs");
        }
        if(partialDiagnostic!=null){
            values.putAll(Map.of("error_present",1L,"native_error_code_present",1L,"native_error_code",(long)nativeErrno,"native_error_width_bits",32L,"native_error_domain_code",1L,"native_error_source_endpoint_index",nativeEndpointIndex(),"native_diagnostic_receipt_id",rid("NATIVE_DIAGNOSTIC")));
            int[] pieces={0,0};for(Object raw:Json.array(Json.object(terminalLayout.get("error_projection")).get("piece_map"))){var piece=Json.object(raw);var carrier=Json.object(piece.get("carrier_piece"));var path=Json.array(carrier.get("path")).stream().map(Json::object).toList();long value=diagnosticPiece(path,pieces);String index=Json.text(piece.get("word_index"));values.put("error-word-"+index,value);if(counted)values.put("inner-error-word-"+index,value);}
            require(pieces[0]==2&&pieces[1]==2,"Actual partial ServiceError descriptor/length population differs");
        }
        return values;
    }
    private long nativeEndpointIndex(){String symbol=counted?(receiving?"read":"write"):close?"close":"lseek";List<Object> rows=Json.array(read(site.source().plan().pinned().get("endpoint_registry_ref")).get("selected_endpoints"));
        if(fileRoute){require(rows.size()==1&&"APPROVED_GUARD_PROTOCOL".equals(Json.object(rows.get(0)).get("kind")),"Actual rooted file error lacks unique selected broker protocol attribution");return 1;}
        long result=0;for(int i=0;i<rows.size();i++)if(symbol.equals(Json.object(rows.get(i)).get("native_symbol_or_protocol_id"))){require(result==0,"Actual error endpoint identity is repeated");result=i+1;}require(result>0,"Actual error-producing endpoint absent from selected plan");return result;}
    private long diagnosticPiece(List<Map<String,Object>> path,int[] pieces){
        R8LinuxServiceCallback.Diagnostic actual=partialDiagnostic!=null?partialDiagnostic:diagnostic;require(actual!=null&&!path.isEmpty(),"Actual typed diagnostic member unavailable");String id=Json.text(path.get(0).get("id"));
        return switch(id){case "category"->{require(path.size()==2&&"VARIANT_TAG".equals(path.get(1).get("kind")),"Actual FailureCategory piece differs");yield actual.categoryTag();}case "code"->{require(path.size()==1&&pieces[0]<2,"Actual diagnostic code string piece differs");yield pieces[0]++==0?actual.codeDescriptor():actual.code().getBytes(java.nio.charset.StandardCharsets.UTF_8).length;}case "native_code"->{require(path.size()==2,"Actual native diagnostic string piece differs");if("VARIANT_TAG".equals(path.get(1).get("kind")))yield nativeErrno>0?1L:0L;require("SOME".equals(path.get(1).get("id"))&&pieces[1]<2,"Actual native diagnostic payload differs");yield pieces[1]++==0?actual.nativeDescriptor():actual.nativeCode().getBytes(java.nio.charset.StandardCharsets.UTF_8).length;}default->throw blocked("Unexpected typed ServiceError member");};
    }
    private long carrierType(){return R8Budget.unsigned(Json.object(Json.array(read(carrierLayout).get("slots")).get(0)).get("type_registry_index"));}
    private void initialiseCarrier(R8LinuxLinkMeter.CallbackAccess m)throws IOException{
        Map<String,Object> shape=read(carrierLayout);List<Object> slots=Json.array(shape.get("slots"));require(slots.size()==1,"Actual typed carrier slot population differs");
        var slot=Json.object(slots.get(0));
        if(fileRoute||close||flush||counted){
            Backing frame=carrierBacking(Role.CARRIER_FRAME),bitmap=carrierBacking(Role.CARRIER_BITMAP);
            byte[] old=readBacking(m,carrierRole(Role.CARRIER_FRAME)),oldBitmap=readBacking(m,carrierRole(Role.CARRIER_BITMAP)),bytes=new byte[old.length],bits=new byte[oldBitmap.length];
            require(old.length==R8Budget.unsigned(shape.get("total_bytes"))&&oldBitmap.length==R8Budget.unsigned(shape.get("init_bitmap_bytes"))&&R8Budget.unsigned(shape.get("payload_start"))==64,"Actual opened-file typed carrier extent differs");
            ByteBuffer b=buffer(bytes);b.putLong(0,64L<<32|1);System.arraycopy(HexFormat.of().parseHex(carrierLayout.sha256()),0,bytes,8,32);b.putLong(40,old.length-64L).putLong(48,address(bitmap)).putLong(56,context.binding().runtime().runtimeInstance());
            int active=0;Map<String,Integer> claimPieces=new HashMap<>();int[] innerPieces={0,0};
            for(Object raw:Json.array(slot.get("pieces"))){
                var piece=Json.object(raw);var path=Json.array(piece.get("path")).stream().map(Json::object).toList();
                Long value=identityObserve?identityPiece(path,claimPieces):normalPiece(path,innerPieces);if(value==null)continue;active++;
                int offset=Math.toIntExact(R8Budget.unsigned(piece.get("offset_bytes"))),width=Math.toIntExact(R8Budget.unsigned(piece.get("bit_width"))),count=(width+7)/8;
                require(width>0&&width<=64&&offset>=64&&offset<=bytes.length-count,"Actual service carrier piece extent differs");
                for(int i=0;i<count;i++){bytes[offset+i]=(byte)(value>>>(8*i));int bit=offset-64+i;bits[bit/8]|=(byte)(1<<(bit&7));}
            }
            require(active==(identityObserve?6:fileOpen?partialOpen?3:2:fileDelete?1:counted?(receiving?5:3)+(partialDiagnostic==null?0:6):flush?3:5),"Actual service carrier active pieces unavailable");write(m,address(frame),old,bytes);write(m,address(bitmap),oldBitmap,bits);
        }else{
            require("u64".equals(slot.get("type_id"))&&Json.array(slot.get("pieces")).size()==1,"Actual seek typed carrier is not an exact u64");
            writeFrame(m,carrierLayout,Role.CARRIER_FRAME,Role.CARRIER_BITMAP,Map.of(Json.text(slot.get("logical_id")),position));
        }
        Ref frame=supervisor.retainNativeWitnessBytes("linux-native-service-normal-carrier","application/octet-stream",readBacking(m,carrierRole(Role.CARRIER_FRAME)));
        Ref bitmap=supervisor.retainNativeWitnessBytes("linux-native-service-normal-carrier-bitmap","application/octet-stream",readBacking(m,carrierRole(Role.CARRIER_BITMAP)));
        Map<String,Object> actual=with(identityObserve?"ACTUAL_LINUX_NATIVE_FILE_IDENTITY_TYPED_RESULT":partialOpen?"ACTUAL_LINUX_NATIVE_OPEN_PARTIAL_TYPED_RESULT":fileOpen?"ACTUAL_LINUX_NATIVE_OPENED_FILE_TYPED_RESULT":fileDelete?"ACTUAL_LINUX_NATIVE_FILE_DELETE_TYPED_RESULT":close?"ACTUAL_LINUX_NATIVE_CLOSED_FILE_TYPED_RESULT":flush?"ACTUAL_LINUX_NATIVE_FLUSH_TYPED_RESULT":counted?"ACTUAL_LINUX_NATIVE_COUNTED_TYPED_RESULT":"ACTUAL_LINUX_NATIVE_SEEK_TYPED_RESULT","type_id",slot.get("type_id"),"actual_layout_ref",carrierLayout.wire(),"actual_frame_ref",frame.wire(),"actual_bitmap_ref",bitmap.wire(),"actual_kernel_terminal_ref",terminalSource.wire());
        if(identityObserve)actual.put("actual_claim_ref",identityClaim.proof().wire());else if(partialOpen)actual.putAll(Json.obj("actual_open_mode",source.open().mode().name(),"actual_created",openWords.get("created")==1L,"actual_truncated",openWords.get("truncated")==1L,"actual_handle_issued",false,"actual_error_ref",partialDiagnostic.evidence().wire()));else if(fileOpen)actual.putAll(Json.obj("actual_open_mode",source.open().mode().name(),"actual_handle_descriptor",s(opened.descriptor()),"actual_issued_handle_ref",opened.evidence().wire()));else if(fileDelete)actual.putAll(Json.obj("actual_removed",deleteRemoved==1,"actual_expected_identity_claim_ref",identityClaim.proof().wire(),"actual_identity_retirement_ref",deletedRetirement.wire(),"actual_partial_error_ref",partialDiagnostic==null?null:partialDiagnostic.evidence().wire()));else if(close)actual.putAll(Json.obj("actual_close_completed",true,"actual_delivered_count","0","actual_closed_handle_ref",closedHandle.wire()));else if(flush)actual.putAll(Json.obj("actual_flush_completed",true,"actual_delivered_count","0","actual_durability_requested",false));else if(counted)actual.putAll(Json.obj("actual_count",s(countedCount),"actual_outcome",s(countedOutcome),"actual_prefix_ref",countedConfirmation==null?null:countedConfirmation.wire(),"actual_remainder_before_ref",countedRemainder==null?null:countedRemainder.wire(),"actual_inner_error_ref",partialDiagnostic==null?null:partialDiagnostic.evidence().wire(),"actual_pin_release_ref",countedRelease==null?null:countedRelease.wire()));else actual.put("actual_position",s(position));
        typedResult=supervisor.retainMetadata("linux-native-service-typed-result",actual);
    }
    private void claimWords(String role,ClaimBytes bytes){String prefix="claim_"+role+"_";openWords.putAll(Map.of(prefix+"descriptor",bytes.descriptor(),prefix+"address",bytes.address(),prefix+"length",bytes.length(),prefix+"extent",bytes.extent(),prefix+"evidence",bytes.evidence()));}
    private long identityPiece(List<Map<String,Object>> path,Map<String,Integer> pieces){
        require(path.size()==1&&"FIELD".equals(path.get(0).get("kind")),"Actual ExpectedFileIdentity member path differs");String field=Json.text(path.get(0).get("id"));
        ClaimBytes bytes=switch(field){case "observation_id"->identityClaim.observation();case "authorized_root_id"->identityClaim.root();case "expected_identity_sha256"->identityClaim.digest();default->throw blocked("Unexpected identity claim field");};
        int ordinal=pieces.merge(field,1,Integer::sum);require(ordinal<=2,"Actual identity claim field exceeds descriptor and extent");return ordinal==1?bytes.descriptor():bytes.length();
    }
    private Long normalPiece(List<Map<String,Object>> path,int[] innerPieces){
        if(partialOpen){require(path.size()==2&&"VARIANT_TAG".equals(path.get(1).get("kind")),"Actual OpenPartial field path differs");String field=Json.text(path.get(0).get("id"));return switch(field){case "created"->openWords.get("created")==1L?1L:0L;case "truncated"->openWords.get("truncated")==1L?1L:0L;case "handle_issued"->0L;default->throw blocked("Actual OpenPartial contains an unregistered field");};}
        if(counted){
            require(!path.isEmpty(),"Actual counted result payload requires a member path");String field=Json.text(path.get(0).get("id"));
            if(path.size()==1&&field.equals("actual"))return countedCount;
            if(path.size()==1&&field.equals("eof")&&receiving)return !countedZero&&Boolean.TRUE.equals(countedResult.facts().get("eof"))?1L:0L;
            if(path.size()==1&&field.equals("temporary")&&receiving)return !countedZero&&Boolean.TRUE.equals(countedResult.facts().get("temporary"))?1L:0L;
            if(path.size()==2&&field.equals("progress")&&"VARIANT_TAG".equals(path.get(1).get("kind")))return countedOutcome==2?1L:2L;
            if(field.equals("error")&&path.size()>=2){
                if(path.size()==2&&"VARIANT_TAG".equals(path.get(1).get("kind")))return partialDiagnostic==null?0L:1L;
                if(partialDiagnostic!=null&&"VARIANT_PAYLOAD".equals(path.get(1).get("kind")))return diagnosticPiece(path.subList(2,path.size()),innerPieces);
                return null;
            }
            throw blocked("Actual counted normal carrier contains unexpected piece");
        }
        if(fileOpen){require(path.size()==1,"Actual OpenedFile variant piece path differs");if("VARIANT_TAG".equals(path.get(0).get("kind")))return (long)source.open().mode().ordinal();if("VARIANT_PAYLOAD".equals(path.get(0).get("kind"))&&source.open().mode().name().equals(path.get(0).get("id")))return opened.descriptor();return null;}
        if(fileDelete){require(path.size()==2&&"FIELD".equals(path.get(0).get("kind"))&&"removed".equals(path.get(0).get("id"))&&"VARIANT_TAG".equals(path.get(1).get("kind")),"Actual DeleteObservation member path differs");return deleteRemoved;}
        if(flush){
            List<Object> ids=path.stream().map(p->p.get("id")).toList();String last=Json.text(path.get(path.size()-1).get("kind"));
            if(ids.size()==2&&Set.of("flush_completed","delivered_count").contains(ids.get(0))&&"VARIANT_TAG".equals(last))return 1L;
            if(ids.equals(List.of("delivered_count","SOME"))&&"VARIANT_PAYLOAD".equals(last))return 0L;
            throw blocked("Actual FlushObservation carrier contains unexpected piece");
        }
        if(close){
            List<Object> ids=path.stream().map(p->p.get("id")).toList();String last=Json.text(path.get(path.size()-1).get("kind"));
            if("VARIANT_TAG".equals(last)&&((ids.size()==2&&Set.of("close_completed","flush").contains(ids.get(0)))||(ids.size()==4&&"flush".equals(ids.get(0))&&"SOME".equals(ids.get(1))&&Set.of("flush_completed","delivered_count").contains(ids.get(2)))))return 1L;
            if(ids.equals(List.of("flush","SOME","delivered_count","SOME"))&&"VARIANT_PAYLOAD".equals(last))return 0L;
            throw blocked("Actual CloseObservation carrier contains unexpected piece");
        }
        require(path.isEmpty(),"Actual seek payload piece geometry differs");return position;
    }
    private Ref claim(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        sameOccurrence(call,"TERMINAL_COMMITTED");require(call.word("event")==event&&call.word("tag")==countedOutcome,"Actual typed claim event or result arm differs");
        capture=call.captureProjection(supervisor,installed,m::read,reservation);
        verifyClaimBytes(capture);
        Registered claim=receipt(m,"CONSUMER_CLAIM",identity(m),event,capture,null,true);consumerClaim=claim.bindingId().longValueExact();
        transition(m,"CLAIMED",Map.of("consumer_claim_receipt_id",consumerClaim));
        Registered projection=receipt(m,"TYPED_PROJECTION_CAPTURE",identity(m),event,capture,capture,true);projectionCapture=projection.bindingId().longValueExact();
        Ref intent=supervisor.retainMetadata("linux-native-service-publication-intent",with("ACTUAL_LINUX_NATIVE_SERVICE_PUBLICATION_INTENT","actual_claim_ref",claim.entry().wire(),"actual_projection_ref",projection.entry().wire(),"actual_token_settlement_ref",successor.evidence().wire()));
        Registered publicationIntent=receipt(m,"PUBLICATION_INTENT",identity(m),event,intent,null,true);
        transition(m,"PUBLICATION_PENDING",Map.of("typed_projection_capture_receipt_id",projectionCapture));
        out.put("consumer_claim",consumerClaim);out.put("projection_capture",projectionCapture);out.put("publication_intent",publicationIntent.bindingId().longValueExact());return intent;
    }
    private Ref publish(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        sameOccurrence(call,"PUBLICATION_PENDING");require(call.word("event")==consumerClaim&&call.word("tag")==projectionCapture,"Actual publication claim or capture differs");
        Ref admitted=authority.verifyPublication(source,call,m);supervisor.verifyControllerNativeProof(admitted);
        verifyPublicationBytes(call,m,capture);
        visibility=supervisor.retainMetadata("linux-native-service-result-publication",with("ACTUAL_LINUX_NATIVE_SERVICE_RESULT_PUBLICATION","actual_frame_admission_ref",admitted.wire(),"actual_projection_ref",capture.wire(),"actual_consumer_claim_id",s(consumerClaim),"actual_typed_projection_capture_id",s(projectionCapture),"actual_frame_address",s(call.frame()),"actual_bitmap_address",s(call.bitmap()),"actual_active_bytes_verified",true));
        Registered publication=receipt(m,"PUBLICATION",identity(m),event,visibility,null,true);
        transition(m,"RESULT_PUBLISHED",Map.of("publication_kind",1L,"result_publication_receipt_id",publication.bindingId().longValueExact()));
        Ref body=canonicalObservation();Map<Integer,BigInteger> roles=new LinkedHashMap<>();Map<String,Object> entries=new LinkedHashMap<>();
        receipts.forEach((role,r)->{roles.put(role,r.bindingId());entries.put(Integer.toString(role),r.entry().wire());});
        Ref projection=supervisor.retainMetadata("linux-native-service-observation-projection",with("ACTUAL_NATIVE_SERVICE_OBSERVATION_PROJECTION","actual_service_observation_body_ref",body.wire(),"actual_observation_reservation_ref",ticket.reservation().wire(),"actual_effect_event_id",s(event),"actual_receipt_registry_entries",entries,"actual_consumer_claim_receipt_id",s(consumerClaim),"actual_publication_intent_receipt_id",s(rid("PUBLICATION_INTENT")),"actual_terminal_receipt_id",s(rid("TERMINAL")),"actual_terminal_commit_receipt_id",s(rid("TERMINAL_COMMIT")),"actual_projection_capture_receipt_id",s(projectionCapture),"actual_publication_or_suppression_receipt_id",publication.bindingId().toString()));
        durable=registry.retain(ticket,projection,body,roles,source.predecessorRef());retained=true;
        for(Registered r:allReceipts){
            long at=receiptAddresses.get(r.bindingId());byte[] old=read(m,at,Math.toIntExact(layout(RECEIPT).bytes())),next=old.clone();
            require(get(old,RECEIPT,"controller_registry_entry_id")==r.controllerId()&&get(old,RECEIPT,"state")==2,"Actual protected receipt changed before durable ACK");
            put(next,RECEIPT,"durable_ack_id",durable.ackId());put(next,RECEIPT,"state",3);write(m,at,old,next);
        }
        receipt(m,"RETENTION_ACK",identity(m),event,durable.acknowledgement(),null,true);
        receipt(m,"SERVICE_OBSERVATION",identity(m),event,durable.observation(),null,true);
        transition(m,"DURABLY_RETAINED",Map.of("durable_ack_id",durable.ackId()));out.put("publication",publication.bindingId().longValueExact());return durable.acknowledgement();
    }
    private int ticketRole(Role physical){
        if(physical==Role.PARTIAL_CARRIER_FRAME||physical==Role.PARTIAL_CARRIER_BITMAP)
            return countedOutcome==2&&diagnostic==null?(physical==Role.PARTIAL_CARRIER_FRAME?5:6):0;
        int ordinal=OWNED.indexOf(physical)+1;
        return ordinal<=4||diagnostic==null&&countedOutcome!=2?ordinal:0;
    }
    private void directoryPhase(R8LinuxLinkMeter.CallbackAccess m,String state,Map<String,Long> updates)throws IOException{
        byte[] next=ticketBytes.clone();updates.forEach((field,value)->put(next,TICKET,field,value));long code=R8NativeServiceTerminalGeometry.phase(state);put(next,TICKET,"phase",code);write(m,ticketAddress,ticketBytes,next);ticketBytes=next;phase=code;
    }
    private void roleWords(R8LinuxLinkMeter.CallbackAccess m,int ordinal,Map<String,Long> updates)throws IOException{
        if(ordinal==0)return;
        byte[] next=ticketBytes.clone();long offset=layout(TICKET).bytes()+(ordinal-1)*layout(ROLE).stride();
        updates.forEach((field,value)->buffer(next).putLong(Math.toIntExact(offset+layout(ROLE).offset(field)),value));
        write(m,ticketAddress,ticketBytes,next);ticketBytes=next;
    }
    private Role releasing(Invocation call){
        List<Role> roles=physicalRoles();int i=Math.toIntExact(call.word("tag"));
        require(i>0&&i<=roles.size()&&i==roles.size()-releaseProofs.size(),"Actual terminal retirement order differs");
        return roles.get(i-1);
    }
    private Ref releaseIntent(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        if(phase==R8NativeServiceTerminalGeometry.phase("DURABLY_RETAINED")){sameOccurrence(call,"DURABLY_RETAINED");transition(m,"RELEASE_PENDING",Map.of());}
        sameOccurrence(call,"RELEASE_PENDING");Role role=releasing(call);Backing material=backing(role);
        require(retained&&call.word("event")==0&&!releaseIntents.containsKey(role),"Actual terminal role release already claimed");
        Ref proof=supervisor.retainMetadata("linux-service-role-release-intent",with("ACTUAL_NATIVE_SERVICE_ROLE_RELEASE_INTENT","actual_role",role.name(),"actual_backing",material.wire(),"actual_durable_ack_ref",durable.acknowledgement().wire()));
        long intent=receipt(m,"ROLE_RELEASE_INTENT_OR_OBSERVATION",identity(m),event,proof,null,false).bindingId().longValueExact();
        releaseIntents.put(role,intent);roleWords(m,ticketRole(role),Map.of("release_intent_receipt_id",intent,"release_state",1L));
        out.putAll(Map.ofEntries(Map.entry("release_allocation",material.allocation()),Map.entry("release_generation",material.generation()),Map.entry("release_address",address(material)),Map.entry("release_scope",material.scope()),Map.entry("release_scope_identity",material.scopeIdentity()),Map.entry("release_lifetime",material.lifetime()),Map.entry("release_charge",material.region().charge()),Map.entry("release_contract",material.contract()),Map.entry("release_backing_receipt",material.receipt()),Map.entry("release_exclusive",material.exclusiveReservation())));
        return proof;
    }
    private Ref releaseObserved(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        sameOccurrence(call,"RELEASE_PENDING");Role role=releasing(call);long observed=call.word("event");
        require(observed>0&&releaseIntents.containsKey(role),"Actual terminal role release lacks intent");
        Ref proof=authority.observeTerminalRelease(source,backing(role),observed,m);
        long obs=receipt(m,"ROLE_RELEASE_INTENT_OR_OBSERVATION",identity(m),event,proof,null,false,observed).bindingId().longValueExact();
        long charge=receipt(m,"ROLE_CHARGE_RELEASE",identity(m),event,proof,null,false).bindingId().longValueExact();
        roleWords(m,ticketRole(role),Map.of("release_observed_receipt_id",obs,"charge_release_receipt_id",charge,"release_state",2L));
        releaseProofs.put(role,proof);out.put("settlement_verified",1L);return proof;
    }
    private Ref retire(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Map<String,Long> out)throws IOException{
        sameOccurrence(call,"RELEASE_PENDING");require(call.word("tag")==0&&call.word("event")==0&&releaseProofs.keySet().equals(dynamicRoles.keySet()),"Actual terminal role retirement incomplete");
        var proof=supervisor.retainMetadata("linux-service-ticket-retirement",with("ACTUAL_NATIVE_SERVICE_TICKET_RETIREMENT","actual_durable_ack_ref",durable.acknowledgement().wire(),"actual_release_refs",releaseProofs.values().stream().map(Ref::wire).toList(),"actual_closed_ticket_ref",supervisor.retainNativeWitnessBytes("linux-service-closed-ticket","application/octet-stream",read(m,ticketAddress,ticketBytes.length)).wire()));
        long closure=receipt(m,"TICKET_RETIREMENT",identity(m),event,proof,null,true).bindingId().longValueExact();
        directoryPhase(m,"RETIRED",Map.of("ticket_retirement_receipt_id",closure));
        byte[] finalTicket=read(m,ticketAddress,ticketBytes.length);require(Arrays.equals(finalTicket,ticketBytes),"Actual retired service ticket readback differs");
        List<Object> finalRows=new ArrayList<>();for(Registered r:allReceipts){long at=receiptAddresses.get(r.bindingId());byte[] row=read(m,at,Math.toIntExact(layout(RECEIPT).stride()));require(get(row,RECEIPT,"ticket_id")==key.ticket().longValueExact()&&get(row,RECEIPT,"durable_ack_id")==durable.ackId()&&get(row,RECEIPT,"state")==3,"Actual terminal closure receipt row differs");finalRows.add(supervisor.retainNativeWitnessBytes("linux-service-retired-receipt","application/octet-stream",row).wire());}
        Ref finalProof=supervisor.retainMetadata("linux-service-ticket-retired-readback",with("ACTUAL_NATIVE_SERVICE_TICKET_RETIRED_READBACK","ticket_retirement_receipt_id",s(closure),"actual_retirement_proof_ref",proof.wire(),"actual_retired_ticket_ref",supervisor.retainNativeWitnessBytes("linux-service-retired-ticket","application/octet-stream",finalTicket).wire(),"actual_retired_receipt_refs",finalRows));
        registry.completeRetirement(ticket,finalProof,closure);retired=true;out.put("settlement_verified",closure);return finalProof;
    }
    R8LinuxServiceTerminalPublisher next(R8LinuxLinkMeter.CallbackEntry actual,R8LinuxLinkMeter.CallbackAccess m)throws IOException{
        Invocation call=R8LinuxServiceCallback.capture(bound,actual.address(),actual.context(),actual.plan(),actual.arguments(),actual.result(),m::read);
        require(call.phase()==R8LinuxStreamServiceIssuer.RESERVE&&call.ticket().signum()==0,"Only a fresh actual reservation can follow a retired ticket");
        recycle(m);
        var next=new R8LinuxServiceTerminalPublisher(context,lease,registry,backend,installed,bound,authority,deadline);next.previousOrdinal=source.ordinal();return next;
    }
    private void recycle(R8LinuxLinkMeter.CallbackAccess m)throws IOException{
        require(retired&&!failed&&Arrays.equals(ticketBytes,read(m,ticketAddress,ticketBytes.length)),"Actual retired service slot readback differs");
        for(Registered r:allReceipts){long at=receiptAddresses.get(r.bindingId());byte[] row=read(m,at,Math.toIntExact(layout(RECEIPT).stride()));require(get(row,RECEIPT,"ticket_id")==key.ticket().longValueExact()&&get(row,RECEIPT,"durable_ack_id")==durable.ackId()&&get(row,RECEIPT,"state")==3,"Actual retired receipt row changed");}
        // Closure proof keeps the complete final ticket and receipt bytes before physical reuse.
        List<Object> raw=new ArrayList<>();Map<Long,byte[]> snapshots=new LinkedHashMap<>();for(Registered r:allReceipts){long at=receiptAddresses.get(r.bindingId());byte[] row=read(m,at,Math.toIntExact(layout(RECEIPT).stride()));snapshots.put(at,row);raw.add(supervisor.retainNativeWitnessBytes("linux-service-retired-receipt","application/octet-stream",row).wire());}
        supervisor.retainMetadata("linux-service-retired-slot-reuse",with("ACTUAL_NATIVE_RETIRED_SERVICE_SLOT_REUSE","actual_retired_ticket_ref",supervisor.retainNativeWitnessBytes("linux-service-retired-ticket","application/octet-stream",ticketBytes).wire(),"actual_retired_receipt_refs",raw));
        for(var row:snapshots.entrySet())write(m,row.getKey(),row.getValue(),new byte[row.getValue().length]);
        write(m,ticketAddress,ticketBytes,new byte[ticketBytes.length]);setProvider(m,"receipt_used",0);setProvider(m,"ticket_used",0);
    }
    private Ref canonicalObservation(){
        R8LinuxServiceCallback.Diagnostic observedDiagnostic=partialDiagnostic!=null?partialDiagnostic:diagnostic;require(nativeErrno==0||observedDiagnostic!=null,"Actual native service error lacks its typed ServiceError");Ref binding=serviceBinding();Map<String,Object> nativeDiagnostic=nativeErrno==0?Json.obj("kind","NONE","reason",countedZero?"Zero-length service performed no endpoint dispatch":countedOutcome==3?"Registered semantic rejection before native dispatch":countedOutcome==1?"Registered service failure without a native status":"Actual service result has no native diagnostic"):Json.obj("kind","KNOWN","value",Json.obj("code",observedDiagnostic.code(),"category",observedDiagnostic.category(),"stage","EXECUTE","severity","ERROR","source_span",notApplicable("Native endpoint observation"),"semantic_node",Json.obj("state","KNOWN","value",source.siteIdentity()),"profile",Json.obj("state","KNOWN","value",context.binding().grant().target().id),"expected",notApplicable("Service terminal accepts a known native failure"),"actual",Json.obj("state","KNOWN","value",Json.obj("kind","COUNT","value",Integer.toUnsignedString(nativeErrno))),"native_code",Json.obj("state","KNOWN","value",observedDiagnostic.nativeCode()),"message","Actual selected POSIX endpoint returned a known failure","causal_ref",content(terminalSource),"effects_state","OBSERVED","recovery_condition",notApplicable("Retry is not authorized by this diagnostic")));
        Map<String,Object> body=Json.obj("kind","ServiceObservation","run",context.binding().plan().identity(),"actor_id",s(source.actor()),"actor_generation",s(source.actorGeneration()),"site",source.siteIdentity(),"effect_id",source.effect().effectId(),"service_binding",Json.obj("id",binding.artifactId(),"version","1","sha256",binding.sha256()),"input_token",source.canonicalToken(),"input_values",content(source.inputValues()),"authority_evidence",content(source.authority()),"reservation_evidence",content(ticket.reservation()),"start",countedZero||countedOutcome==3?"NOT_STARTED":"STARTED","outcome",countedOutcome==2?"PARTIAL":countedOutcome==1?"KNOWN_ERROR":countedOutcome==3?"NOT_STARTED":"COMPLETED","actual_result",content(typedResult),"native_diagnostic",nativeDiagnostic,"actual_effects",content(actualEffects),"actual_resource",content(resource),"continuation",countedZero||countedOutcome==3?"ORIGINAL":"SUCCESSOR","token_out",Json.obj("kind","KNOWN","value",successor.canonicalToken()),"predecessor_event",source.predecessorRef()==null?Json.obj("kind","NONE","reason","Authorized chain entry"):Json.obj("kind","KNOWN","value",source.predecessorRef().artifactId()),"observation_evidence",content(terminalSource));
        R8Schema.ofAsset("DP10_FinalServiceArtifacts.schema.json").validate("ServiceObservation",body);
        return supervisor.retainNativeWitnessBytes("linux-native-service-canonical-observation","application/octet-stream",Json.canonicalBytes(body,context.binding().grant().profile().cap("per_file_bytes")));
    }
    private static Map<String,Object> notApplicable(String reason){return Json.obj("state","NOT_APPLICABLE","reason",reason);}
    private Registered receipt(R8LinuxLinkMeter.CallbackAccess m,String role,long id,long effect,Ref origin,Ref actualContent,boolean unique)throws IOException{return receipt(m,role,id,effect,origin,actualContent,unique,identity(m));}
    private Registered receipt(R8LinuxLinkMeter.CallbackAccess m,String role,long id,long effect,Ref origin,Ref actualContent,boolean unique,long observation)throws IOException{
        supervisor.verifyControllerNativeProof(origin);if(actualContent!=null)supervisor.verifyNativeAdmissionReference(actualContent);
        int code=Math.toIntExact(R8NativeServiceTerminalGeometry.receiptRole(role));require(id>lastReceipt&&usedReceipts<site.receipts().capacity()&&(!unique||!receipts.containsKey(code)),"Actual receipt identity or table capacity differs");
        long originId=identity(m),captureId=identity(m);
        Map<String,Long> words=new LinkedHashMap<>();key.wire().forEach((name,value)->words.put(name,Long.parseLong(Json.text(value))));
        words.putAll(Map.of("receipt_binding_id",id,"origin_receipt_identity",originId,"role_code",(long)code,"state",2L,"effect_event_id",effect,"actual_observation_identity",observation,"actual_capture_source_receipt_id",captureId));
        byte[] row=encode(RECEIPT,words);long at=Math.addExact(address(backing(Role.RECEIPT_TABLE)),Math.multiplyExact(usedReceipts,layout(RECEIPT).stride()));
        byte[] previous=read(m,at,row.length);require(zero(previous),"Actual service receipt row already occupied");write(m,at,previous,row);
        Ref raw=supervisor.retainNativeWitnessBytes("linux-service-receipt-row","application/octet-stream",read(m,at,row.length));
        Ref readback=supervisor.retainMetadata("linux-service-receipt-binding-readback",with("ACTUAL_NATIVE_SERVICE_RECEIPT_BINDING_READBACK","actual_directory_generation",s(installed.directoryGeneration()),"actual_receipt_table_generation",s(site.receipts().generation()),"actual_binding_row_ref",raw.wire(),"actual_origin_ref",origin.wire(),"actual_content_ref",actualContent==null?null:actualContent.wire(),"actual_protected_binding_row_readback",true,"origin_receipt_identity",s(originId),"actual_observation_identity",s(observation),"actual_capture_source_receipt_id",s(captureId)));
        Capture capture=new Capture(readback,raw,origin,actualContent);
        Registered registered=retained?registry.registerClosure(ticket,capture,code):registry.register(ticket,capture);byte[] next=row.clone();put(next,RECEIPT,"controller_registry_entry_id",registered.controllerId());
        if(retained){put(next,RECEIPT,"state",3);put(next,RECEIPT,"durable_ack_id",durable.ackId());}write(m,at,row,next);
        allReceipts.add(registered);receiptAddresses.put(registered.bindingId(),at);if(unique)receipts.put(code,registered);
        usedReceipts++;lastReceipt=id;setProvider(m,"receipt_used",usedReceipts);return registered;
    }
    private void transition(R8LinuxLinkMeter.CallbackAccess m,String state,Map<String,Long> updates)throws IOException{
        long next=R8NativeServiceTerminalGeometry.phase(state);ticketWords.putAll(updates);ticketWords.put("phase",next);
        for(String field:ticketWords.keySet())control.put(field,ticketWords.get(field));
        control.put("retention_ack_id",ticketWords.getOrDefault("durable_ack_id",0L));control.put("projection_capture_receipt_id",ticketWords.getOrDefault("typed_projection_capture_receipt_id",0L));control.put("retirement_receipt_id",ticketWords.getOrDefault("ticket_retirement_receipt_id",0L));
        byte[] header=encode(TICKET,ticketWords),record=new byte[Math.toIntExact(layout(TICKET).stride())];System.arraycopy(header,0,record,0,header.length);
        for(int i=0;i<10;i++){Map<String,Long> role=new LinkedHashMap<>();role.put("role_code",(long)i+1);
            if(i<OWNED.size()&&(diagnostic==null||i<4)){Backing backing=carrierBacking(OWNED.get(i));var region=backing.region();role.putAll(Map.ofEntries(Map.entry("present",1L),Map.entry("allocation_id",backing.allocation()),Map.entry("allocation_generation",backing.generation()),Map.entry("subrange_offset",region.address().subtract(backing.registeredBase()).longValueExact()),Map.entry("extent_bytes",region.bytes()),Map.entry("charge_id",region.charge()),Map.entry("owner_actor",backing.owner()),Map.entry("owner_scope",backing.scope()),Map.entry("scope_identity",backing.scopeIdentity()),Map.entry("lifetime_id",backing.lifetime()),Map.entry("space_code",1L),Map.entry("required_rights",3L),Map.entry("alignment_bytes",roleShapes().get(carrierRole(OWNED.get(i)))[1]),Map.entry("backing_receipt_id",backing.receipt()),Map.entry("retirement_kind",1L)));
            }else role.put("release_state",4L);
            byte[] bytes=encode(ROLE,role);System.arraycopy(bytes,0,record,header.length+i*bytes.length,bytes.length);
        }
        writeFrame(m,controlLayout,Role.CONTROL_FRAME,Role.CONTROL_BITMAP,control);
        write(m,ticketAddress,ticketBytes,record);ticketBytes=record;phase=next;
    }
    private void writeFrame(R8LinuxLinkMeter.CallbackAccess m,Ref layout,Role frameRole,Role bitmapRole,Map<String,Long> values)throws IOException{
        Map<String,Object> shape=read(layout);require("AIC.ValueFrameLayout/1".equals(shape.get("schema")),"Actual terminal frame layout differs");
        Backing frame=backing(frameRole),bitmap=backing(bitmapRole);byte[] old=readBacking(m,frameRole),oldBitmap=readBacking(m,bitmapRole),bytes=new byte[old.length],bits=new byte[oldBitmap.length];ByteBuffer b=buffer(bytes);
        require(old.length==R8Budget.unsigned(shape.get("total_bytes"))&&oldBitmap.length==R8Budget.unsigned(shape.get("init_bitmap_bytes"))&&R8Budget.unsigned(shape.get("payload_start"))==64,"Actual terminal frame extent differs");
        b.putLong(0,64L<<32|1);System.arraycopy(HexFormat.of().parseHex(layout.sha256()),0,bytes,8,32);b.putLong(40,old.length-64L).putLong(48,address(bitmap)).putLong(56,context.binding().runtime().runtimeInstance());
        for(Object item:Json.array(shape.get("slots"))){var slot=Json.object(item);var pieces=Json.array(slot.get("pieces"));require(pieces.size()==1&&"u64".equals(slot.get("type_id")),"Actual terminal frame word layout differs");
            var piece=Json.object(pieces.get(0));int offset=Math.toIntExact(R8Budget.unsigned(piece.get("offset_bytes")));require(R8Budget.unsigned(piece.get("bit_width"))==64&&offset>=64&&offset<=bytes.length-8,"Actual terminal frame word extent differs");
            b.putLong(offset,values.getOrDefault(Json.text(slot.get("logical_id")),0L));for(int i=offset-64;i<offset-64+8;i++)bits[i/8]|=(byte)(1<<(i&7));
        }
        write(m,address(frame),old,bytes);write(m,address(bitmap),oldBitmap,bits);
    }
    private void verifyClaimBytes(Ref actual){
        var proof=read(actual);byte[] frame=supervisor.readNativeAdmissionBytes(Ref.read(proof.get("actual_frame_ref"))),bitmap=supervisor.readNativeAdmissionBytes(Ref.read(proof.get("actual_bitmap_ref")));
        Map<String,Object> shape=read(ref(read(site.source().plan().helper()),"result_layout_ref"));
        byte[] expectedBitmap=new byte[bitmap.length];require(R8Budget.unsigned(shape.get("payload_start"))==64,"Actual seek result payload geometry differs");
        Set<String> observed=new HashSet<>();Map<String,Integer> claimPieces=new HashMap<>();int count=0;int[] diagnosticPieces={0,0},innerPieces={0,0};
        for(Object item:Json.array(shape.get("slots"))){var slot=Json.object(item);for(Object raw:Json.array(slot.get("pieces"))){var piece=Json.object(raw);var path=Json.array(piece.get("path")).stream().map(Json::object).toList();Long expected=null;
            if(path.size()==2&&"outcome".equals(path.get(0).get("id"))&&"VARIANT_TAG".equals(path.get(1).get("kind")))expected=countedOutcome;
            else if(diagnostic!=null&&countedOutcome==3&&path.size()>=3&&"outcome".equals(path.get(0).get("id"))&&"NOT_STARTED".equals(path.get(1).get("id"))){
                var relative=path.subList(2,path.size());if(nativeErrno>0||!(relative.size()==2&&"native_code".equals(relative.get(0).get("id"))&&"SOME".equals(relative.get(1).get("id"))))expected=diagnosticPiece(relative,diagnosticPieces);
            }
            else if(diagnostic!=null&&path.size()>=4&&"outcome".equals(path.get(0).get("id"))&&"KNOWN_ERROR".equals(path.get(1).get("id"))){
                if("error".equals(path.get(2).get("id"))){var relative=path.subList(3,path.size());if(nativeErrno>0||!(relative.size()==2&&"native_code".equals(relative.get(0).get("id"))&&"SOME".equals(relative.get(1).get("id"))))expected=diagnosticPiece(relative,diagnosticPieces);}
                else if("observation".equals(path.get(2).get("id")))expected=observationPiece(path.subList(3,path.size()));
            }
            else if(countedOutcome==2&&path.size()>=3&&"outcome".equals(path.get(0).get("id"))&&"PARTIAL".equals(path.get(1).get("id"))){String field=Json.text(path.get(2).get("id"));
                if(field.equals("observed"))expected=normalPiece(path.subList(3,path.size()),innerPieces);
                else if(field.equals("error")&&path.size()==4&&"VARIANT_TAG".equals(path.get(3).get("kind")))expected=partialDiagnostic==null?0L:1L;
                else if(field.equals("error")&&partialDiagnostic!=null&&path.size()>=5&&"VARIANT_PAYLOAD".equals(path.get(3).get("kind")))expected=diagnosticPiece(path.subList(4,path.size()),diagnosticPieces);
                else if(field.equals("observation"))expected=observationPiece(path.subList(3,path.size()));
            }
            else if(countedOutcome==0&&path.size()>=2&&"outcome".equals(path.get(0).get("id"))&&"COMPLETED".equals(path.get(1).get("id")))expected=identityObserve?identityPiece(path.subList(2,path.size()),claimPieces):normalPiece(path.subList(2,path.size()),innerPieces);
            else if(path.size()==2&&"continuation".equals(path.get(0).get("id"))&&"VARIANT_TAG".equals(path.get(1).get("kind")))expected=0L;
            else if(path.size()==2&&"continuation".equals(path.get(0).get("id"))&&"AVAILABLE".equals(path.get(1).get("id")))expected=successor.token();
            if(expected!=null){
                require(observed.add(Archive.sha256(Json.canonicalBytes(piece,8192)))&&pieceWord(frame,bitmap,piece)==expected,"Actual canonical service capture value differs");count++;
                int offset=Math.toIntExact(R8Budget.unsigned(piece.get("offset_bytes")))-64,size=(Math.toIntExact(R8Budget.unsigned(piece.get("bit_width")))+7)/8;for(int i=offset;i<offset+size;i++)expectedBitmap[i/8]|=(byte)(1<<(i&7));
            }
        }}require(count==(diagnostic!=null?(countedOutcome==3?(nativeErrno>0?9:7):nativeErrno==0?11:counted||close?14:13):partialOpen?17:partialDelete?15:counted?(receiving?5:3)+(countedOutcome==2?9:3)+(partialDiagnostic==null?0:12):identityObserve?9:fileOpen?5:close?8:flush?6:4)&&Arrays.equals(expectedBitmap,bitmap),"Actual canonical service capture initialized piece population differs");
    }
    private Long observationPiece(List<Map<String,Object>> path){
        require(!path.isEmpty(),"Actual partial observation member path unavailable");String field=Json.text(path.get(0).get("id"));
        if(path.size()==1&&field.equals("event_sequence"))return source.ordinal();
        if(partialOpen||partialDelete){
            if(path.size()==2&&"VARIANT_TAG".equals(path.get(1).get("kind")))return field.equals("observed_state")?1L:field.equals("progress")?3L:field.equals("actual_count")?0L:null;
            throw blocked("Actual OpenPartial observation contains an unexpected field");
        }
        if(diagnostic!=null){
            if(path.size()==2&&"VARIANT_TAG".equals(path.get(1).get("kind")))return field.equals("observed_state")?1L:field.equals("progress")?0L:field.equals("actual_count")?(counted||close?1L:0L):null;
            if(path.size()==2&&field.equals("actual_count")&&"SOME".equals(path.get(1).get("id")))return counted?countedCount:close?0L:null;
            throw blocked("Actual known-error observation contains unexpected piece");
        }
        if(path.size()==2&&Set.of("observed_state","progress","actual_count").contains(field)&&"VARIANT_TAG".equals(path.get(1).get("kind")))return 1L;
        if(path.size()==2&&field.equals("actual_count")&&"SOME".equals(path.get(1).get("id")))return countedCount;
        throw blocked("Actual partial observation contains unexpected piece");
    }
    private static long pieceWord(byte[] frame,byte[] bitmap,Map<String,Object> piece){int at=Math.toIntExact(R8Budget.unsigned(piece.get("offset_bytes"))),width=Math.toIntExact(R8Budget.unsigned(piece.get("bit_width"))),size=(width+7)/8;require(width>0&&width<=64&&at>=64&&at<=frame.length-size,"Actual typed capture piece outside frame");long value=0;for(int i=0;i<size;i++){int bit=at-64+i;require((bitmap[bit/8]&(1<<(bit&7)))!=0,"Actual typed capture active piece uninitialized");value|=(long)(frame[at+i]&255)<<(8*i);}return value;}
    private void verifyPublicationBytes(Invocation call,R8LinuxLinkMeter.CallbackAccess m,Ref actual)throws IOException{
        var proof=read(actual);byte[] expected=supervisor.readNativeAdmissionBytes(Ref.read(proof.get("actual_frame_ref"))),expectedBitmap=supervisor.readNativeAdmissionBytes(Ref.read(proof.get("actual_bitmap_ref")));
        byte[] observed=read(m,call.frame(),expected.length),bitmap=read(m,call.bitmap(),expectedBitmap.length);
        require(Arrays.equals(expectedBitmap,bitmap)&&Arrays.equals(Arrays.copyOfRange(expected,0,48),Arrays.copyOfRange(observed,0,48))&&buffer(observed).getLong(48)==call.bitmap()&&buffer(expected).getLong(56)==buffer(observed).getLong(56),"Actual published typed frame layout or initialized population differs");
        for(int i=64;i<observed.length;i++)if((bitmap[(i-64)/8]&(1<<((i-64)&7)))!=0)require(observed[i]==expected[i],"Actual published active typed bytes differ");
    }
    private void sameOccurrence(Invocation call,String expected){require(phase==R8NativeServiceTerminalGeometry.phase(expected)&&ticket!=null&&call.ticket().equals(key.ticket())&&inputs.entrySet().stream().allMatch(e->call.word(e.getKey())==e.getValue()),"Actual callback occurrence or one-shot phase differs");}
    private static R8LinuxServiceEffects.Origin origin(Invocation call){long value=call.word("origin");require(value>=0&&value<=2,"Actual seek origin differs");return R8LinuxServiceEffects.Origin.values()[(int)value];}
    private long identity(R8LinuxLinkMeter.CallbackAccess m)throws IOException{long result=authority.identity(m);require(result>0,"Actual shared native identity allocation unavailable");return result;}
    private void setProvider(R8LinuxLinkMeter.CallbackAccess m,String field,long value)throws IOException{byte[] next=providerBytes.clone();put(next,PROVIDER,field,value);write(m,installed.providerRow().address().longValueExact(),providerBytes,next);providerBytes=next;}
    private void write(R8LinuxLinkMeter.CallbackAccess m,long address,byte[] old,byte[] next)throws IOException{
        // Only physical compare/write/readback while the directory gate is held.
        byte[] unlocked=new byte[Integer.BYTES],locked=buffer(new byte[Integer.BYTES]).putInt(1).array();long gate=installed.directoryGate();
        require(zero(read(m,Math.addExact(gate,Integer.BYTES),Integer.BYTES)),"Actual protected directory lock upper bits differ");
        m.compareAndWrite(gate,unlocked,locked);
        try{require(Arrays.equals(old,read(m,address,old.length)),"Actual protected terminal bytes changed before write");Backing logical=dynamicRoles.values().stream().filter(r->address==address(r)&&old.length==r.region().bytes()).findFirst().orElse(null);
            if(logical==null)m.compareAndWrite(address,old,next);else m.writeTerminalStorage(logical.dynamicAdmission(),address,old,next);require(Arrays.equals(next,read(m,address,next.length)),"Actual protected terminal write readback differs");}
        finally{m.compareAndWrite(gate,locked,unlocked);}
    }
    private static byte[] read(R8LinuxLinkMeter.CallbackAccess m,long address,int bytes)throws IOException{byte[] result=m.read(address,bytes);require(result!=null&&result.length==bytes,"Actual protected stopped read extent differs");return result;}
    private byte[] readBacking(R8LinuxLinkMeter.CallbackAccess m,Role role)throws IOException{var backing=backing(role);return read(m,address(backing),Math.toIntExact(backing.region().bytes()));}
    private static long address(Backing backing){return backing.region().address().longValueExact();}
    private Role carrierRole(Role role){return countedOutcome==2?switch(role){case CARRIER_FRAME->Role.PARTIAL_CARRIER_FRAME;case CARRIER_BITMAP->Role.PARTIAL_CARRIER_BITMAP;default->role;}:role;}
    private Backing carrierBacking(Role role){return backing(carrierRole(role));}
    private Backing backing(Role role){Backing result=dynamicRoles.getOrDefault(role,site.regions().get(role));require(result!=null,"Actual service role backing unavailable: "+role);return result;}
    private static void regionWords(Map<String,Long> out,String prefix,Backing b){var r=b.region();out.put(prefix+"_allocation_id",b.allocation());out.put(prefix+"_allocation_generation",b.generation());out.put(prefix+"_extent",r.bytes());out.put(prefix+"_charge_id",r.charge());out.put(prefix+"_backing_receipt",b.receipt());}
    private static R8NativeServiceTerminalGeometry.Layout layout(String name){return R8NativeServiceTerminalGeometry.layout(name);}
    private static byte[] encode(String name,Map<String,Long> words){byte[] bytes=new byte[Math.toIntExact(layout(name).bytes())];words.forEach((field,value)->{if(layout(name).fields().containsKey(field))put(bytes,name,field,value);});return bytes;}
    private static void put(byte[] bytes,String name,String field,long value){buffer(bytes).putLong(Math.toIntExact(layout(name).offset(field)),value);}
    private static long get(byte[] bytes,String name,String field){return buffer(bytes).getLong(Math.toIntExact(layout(name).offset(field)));}
    private static ByteBuffer buffer(byte[] bytes){return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);}
    private static boolean zero(byte[] bytes){for(byte value:bytes)if(value!=0)return false;return true;}
    private static BigInteger n(long v){return BigInteger.valueOf(v);}
    private static String s(long v){return Long.toUnsignedString(v);}
    private static Map<String,Long> blankResponse(){Map<String,Long> result=new LinkedHashMap<>();for(String field:R8LinuxStreamServiceIssuer.OUTPUT)result.put(field,0L);return result;}
    private Map<String,Object> read(Ref ref){supervisor.verifyNativeAdmissionReference(ref);return supervisor.readNativeAdmissionContent(ref);}
    private static Ref ref(Map<String,Object> row,String field){var r=R8EvidenceStore.ContentRef.read(row.get(field));require(r.present(),"Actual terminal content missing: "+field);return new Ref(r.artifactId(),r.sha256(),r.sizeBytes(),r.mediaType(),r.location());}
    private static Map<String,Object> content(Ref r){return R8EvidenceStore.ContentRef.present(r.artifactId(),r.mediaType(),r.sizeBytes(),r.sha256(),r.location()).wire();}
    private Ref serviceBinding(){return site.source().plan().pinned().get("service_binding_ref");}
    private long rid(String name){Registered r=receipts.get(Math.toIntExact(R8NativeServiceTerminalGeometry.receiptRole(name)));require(r!=null,"Actual receipt role missing: "+name);return r.bindingId().longValueExact();}
    private Map<String,Object> token(long id,long sequence){return Json.obj("run",context.binding().plan().identity(),"actor_id",s(source.actor()),"actor_generation",s(source.actorGeneration()),"domain",read(serviceBinding()).get("effect_domain"),"token_id","token-"+id,"sequence",s(sequence));}
    private Map<String,Object> proof(String kind){var run=context.binding().runtime();return new LinkedHashMap<>(Json.obj("kind",kind,"identity",context.binding().plan().identity(),"lease_id",lease.id,"runtime_identity",Json.obj("runtime_instance",s(run.runtimeInstance()),"run_ledger_identity",s(run.ledgerId()),"ledger_generation",s(run.generation()),"authority_id",s(run.authorityId())),"key",key.wire()));}
    private Map<String,Object> with(String kind,Object... fields){Map<String,Object> result=proof(kind);for(int i=0;i<fields.length;i+=2)result.put((String)fields[i],fields[i+1]);return result;}
    private static void require(boolean yes,String reason){if(!yes)throw blocked(reason);}
    private static AicException blocked(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
