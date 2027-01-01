package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8EvidenceStore.RunIdentity;
import aic.R8GuardChannel.Ref;
import java.math.BigInteger;
import java.util.*;

/** Independent controller custody of actual native service-terminal evidence and its D19 slot. */
final class R8NativeServiceEvidenceRegistry {
    private enum State { RESERVED, RETAINING, RETAINED, RETIRED, CANCELLED, UNKNOWN }
    record Key(BigInteger provider,BigInteger providerGeneration,BigInteger ticket,BigInteger generation,
               BigInteger site,BigInteger semanticSequence,long ordinal,BigInteger outcomeReservation,
               BigInteger outcomeSequence,BigInteger retentionTicket){
        Key{
            for(BigInteger id:List.of(provider,providerGeneration,ticket,generation,site,semanticSequence,outcomeReservation,outcomeSequence,retentionTicket))
                require(R8LogicalValue.isU64(id)&&id.signum()>0,"Actual service evidence identity unavailable");
            require(ordinal>0,"Actual service evidence admission ordinal unavailable");
        }
        Map<String,Object> wire(){
            return Json.obj("provider_registration_id",provider.toString(),"provider_generation",providerGeneration.toString(),
                    "ticket_id",ticket.toString(),"record_generation",generation.toString(),"source_site",site.toString(),
                    "semantic_sequence",semanticSequence.toString(),"admission_ordinal",Long.toString(ordinal),
                    "semantic_outcome_reservation_id",outcomeReservation.toString(),"semantic_outcome_sequence",outcomeSequence.toString(),
                    "retention_ticket_id",retentionTicket.toString());
        }
    }
    record Admission(Key key,Ref providerRegistration,Ref actualTicketReservation,Ref typedIr,Ref serviceBinding,Ref actualSemanticCatalog,
                     String siteIdentity,String effectId){
        Admission{for(Object value:List.of(key,providerRegistration,actualTicketReservation,typedIr,serviceBinding,actualSemanticCatalog,siteIdentity,effectId))Objects.requireNonNull(value);}
    }
    /** All four references are from independently observed, registered provider/controller material. */
    record Capture(Ref readback,Ref rawBindingRow,Ref actualOrigin,Ref actualContent){
        Capture{Objects.requireNonNull(readback);Objects.requireNonNull(rawBindingRow);Objects.requireNonNull(actualOrigin);}
    }
    record Registered(long controllerId,BigInteger bindingId,BigInteger eventId,int role,Ref entry,ContentRef content,Ref actualOrigin){}
    record Retained(long ackId,Ref acknowledgement,Ref observation,ContentRef content,List<ContentRef> parents){
        Retained{parents=List.copyOf(parents);}
    }
    static final class Ticket {
        private final Admission admission;private final R8GuardSupervisor.NativeReceiptSlot slot;private final Ref reservation;
        private final Map<BigInteger,Registered> receipts=new LinkedHashMap<>();
        private State state=State.RESERVED;private BigInteger event;
        private boolean dispatchClaimed;
        private Ticket(Admission admission,R8GuardSupervisor.NativeReceiptSlot slot,Ref reservation){this.admission=admission;this.slot=slot;this.reservation=reservation;}
        Ref reservation(){return reservation;}
    }
    private final R8GuardSupervisor supervisor;
    private final R8ProtectedNativeManagedPlan.Binding binding;
    private final R8ProtectedNativeManagedPlan.LeaseIdentity lease;
    private final RunIdentity run;
    private final Map<Key,Ticket> tickets=new LinkedHashMap<>();
    private final Set<BigInteger> ticketIds=new HashSet<>(),bindingIds=new HashSet<>();
    private final Map<BigInteger,Ref> events=new HashMap<>();
    private long nextControllerIdentity=1;

    synchronized Ref retainedEvent(BigInteger event){return events.get(event);}

    R8NativeServiceEvidenceRegistry(R8GuardSupervisor supervisor,R8ProtectedNativeManagedPlan.Binding binding,
                                    R8ProtectedNativeManagedPlan.LeaseIdentity lease){
        this.supervisor=Objects.requireNonNull(supervisor);this.binding=Objects.requireNonNull(binding);this.lease=Objects.requireNonNull(lease);
        run=RunIdentity.read(binding.plan().identity());
        require(run.runId().equals(lease.runId())&&binding.plan().operationId().equals(lease.operationId()),"Actual service evidence registry belongs to another native lease");
        supervisor.verifyControllerNativeProof(binding.actualControllerAdmission());
    }
    synchronized Ticket reserve(Admission a,long maximumBytes,long maximumWriteBytes){
        Key key=a.key();require(!ticketIds.contains(key.ticket())&&!tickets.containsKey(key),"Actual native service ticket already reserved");
        Map<String,Object> proof=proof(a.actualTicketReservation(),"ACTUAL_NATIVE_SERVICE_TERMINAL_TICKET_RESERVATION",key);
        same(proof,"actual_provider_registration_ref",a.providerRegistration().wire());
        same(proof,"typed_ir_ref",a.typedIr().wire());same(proof,"service_binding_ref",a.serviceBinding().wire());
        same(proof,"actual_semantic_site_catalog_ref",a.actualSemanticCatalog().wire());
        same(proof,"actual_service_site",a.siteIdentity());same(proof,"actual_effect_id",a.effectId());
        same(proof,"actual_service_start_unobserved",true);same(proof,"actual_ticket_backing_verified",true);
        supervisor.verifyControllerNativeProof(a.providerRegistration());
        ContentRef typed=content(a.typedIr());Map<String,Object> ir=read(typed);
        require(R8ServiceEvidence.serviceNodes(ir).containsKey(a.siteIdentity())&&R8ServiceEvidence.table(ir,"SERVICE_BINDING/"+a.siteIdentity()).equals(content(a.serviceBinding())),"Actual service reservation is outside accepted TypedIR or binding");
        verifyCatalogSite(a,ir);
        require(decimal(proof,"actual_directory_generation").signum()>0&&decimal(proof,"actual_receipt_table_generation").signum()>0,"Actual service receipt directory/table generation unavailable");
        R8GuardSupervisor.NativeReceiptSlot slot=supervisor.reserveNativeServiceObservationSlot(key.ordinal(),maximumBytes,maximumWriteBytes);
        // The canonical artifact identity and actual controlled write allowance are reserved before action.
        try{
            Ref reservation=supervisor.retainMetadata("native-service-observation-reservation",Json.obj("kind","ACTUAL_NATIVE_SERVICE_OBSERVATION_RESERVATION","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"runtime_identity",runtime(),
                    "key",key.wire(),"actual_ticket_reservation_ref",a.actualTicketReservation().wire(),"slot_artifact_id",slot.artifact(),
                    "maximum_bytes",Long.toString(maximumBytes),"maximum_write_bytes",Long.toString(maximumWriteBytes),"actual_write_reserved",true));
            supervisor.registerNativeServiceEvidenceReservation(reservation,slot);
            Ticket result=new Ticket(a,slot,reservation);tickets.put(key,result);ticketIds.add(key.ticket());return result;
        }catch(RuntimeException failure){supervisor.holdNativeReceiptSlot(slot);throw failure;}
    }
    synchronized Admission inspectDispatch(Ticket ticket){own(ticket);require(!ticket.dispatchClaimed,"Actual service ticket dispatch already claimed");return ticket.admission;}
    synchronized Admission claimDispatch(Ticket ticket){Admission actual=inspectDispatch(ticket);ticket.dispatchClaimed=true;return actual;}
    synchronized Registered register(Ticket ticket,Capture capture){
        own(ticket);
        try{return registerActual(ticket,capture);}catch(RuntimeException failure){ticket.state=State.UNKNOWN;supervisor.holdNativeServiceEvidenceReservation(ticket.reservation);throw failure;}
    }
    /** After durable ServiceObservation acknowledgement, release evidence remains append-only. */
    synchronized Registered registerClosure(Ticket ticket,Capture capture,int expectedRole){
        require(ticket!=null&&tickets.get(ticket.admission.key())==ticket&&ticket.state==State.RETAINED&&List.of("RETENTION_ACK","SERVICE_OBSERVATION","ROLE_RELEASE_INTENT_OR_OBSERVATION","ROLE_CHARGE_RELEASE","TICKET_RETIREMENT").stream().anyMatch(name->R8NativeServiceTerminalGeometry.receiptRole(name)==expectedRole),"Actual retained service release registration unavailable");
        try{
            int role=R8NativeServiceTerminalGeometry.decodeReceiptBinding(supervisor.readNativeAdmissionBytes(capture.rawBindingRow())).words().get("role_code").intValueExact();
            require(role==expectedRole,"Actual service release receipt role differs");return registerActual(ticket,capture);
        }catch(RuntimeException failure){ticket.state=State.UNKNOWN;throw failure;}
    }
    synchronized void completeRetirement(Ticket ticket,Ref proof,long receipt){
        require(ticket!=null&&tickets.get(ticket.admission.key())==ticket&&ticket.state==State.RETAINED,"Actual terminal retirement registration unavailable");
        var observed=proof(proof,"ACTUAL_NATIVE_SERVICE_TICKET_RETIRED_READBACK",ticket.admission.key());
        require(Long.toString(receipt).equals(observed.get("ticket_retirement_receipt_id"))&&ticket.receipts.containsKey(BigInteger.valueOf(receipt))&&ticket.receipts.get(BigInteger.valueOf(receipt)).role()==R8NativeServiceTerminalGeometry.receiptRole("TICKET_RETIREMENT"),"Actual terminal retirement receipt differs");
        ticket.state=State.RETIRED;
    }
    synchronized void holdRetainedUnknown(Ticket ticket){
        require(ticket!=null&&tickets.get(ticket.admission.key())==ticket&&Set.of(State.RETAINED,State.UNKNOWN).contains(ticket.state),"Actual retained service ticket unavailable for unresolved closure");ticket.state=State.UNKNOWN;
    }
    private Registered registerActual(Ticket ticket,Capture capture){
        Admission a=ticket.admission;Key key=a.key();
        Map<String,Object> actual=proof(capture.readback(),"ACTUAL_NATIVE_SERVICE_RECEIPT_BINDING_READBACK",key);
        Map<String,Object> reserved=proof(a.actualTicketReservation(),"ACTUAL_NATIVE_SERVICE_TERMINAL_TICKET_RESERVATION",key);
        verifyReceiptPopulation(key,actual,reserved);
        same(actual,"actual_binding_row_ref",capture.rawBindingRow().wire());
        same(actual,"actual_origin_ref",capture.actualOrigin().wire());
        same(actual,"actual_content_ref",capture.actualContent()==null?null:capture.actualContent().wire());
        same(actual,"actual_protected_binding_row_readback",true);
        supervisor.verifyControllerNativeProof(capture.rawBindingRow());
        supervisor.verifyControllerNativeProof(capture.actualOrigin());
        var row=R8NativeServiceTerminalGeometry.decodeReceiptBinding(supervisor.readNativeAdmissionBytes(capture.rawBindingRow()));
        Map<String,BigInteger> words=row.words();
        for(var field:key.wire().entrySet())require(new BigInteger(Json.text(field.getValue())).equals(words.get(field.getKey())),"Actual receipt binding source identity differs: "+field.getKey());
        BigInteger id=words.get("receipt_binding_id"),event=words.get("effect_event_id");
        int role=words.get("role_code").intValueExact();
        require(id.signum()>0&&!bindingIds.contains(id)&&R8NativeServiceTerminalGeometry.validReceiptRole(role)&&words.get("state").equals(BigInteger.TWO)
                &&words.get("controller_registry_entry_id").signum()==0&&words.get("durable_ack_id").signum()==0,
                "Actual service receipt binding was already assigned, unobserved, or has an invalid role");
        for(String field:List.of("origin_receipt_identity","actual_observation_identity","actual_capture_source_receipt_id"))
            require(words.get(field).signum()>0&&words.get(field).toString().equals(actual.get(field)),"Actual receipt source identity differs: "+field);
        require(words.get("provider_observation_sequence_present").compareTo(BigInteger.ONE)<=0
                &&(words.get("provider_observation_sequence_present").signum()!=0||words.get("provider_observation_sequence").signum()==0),
                "Actual provider observation sequence availability differs");
        if(event.signum()>0)require(ticket.event==null||ticket.event.equals(event),"Actual service receipt refers to another effect event");
        ContentRef content=capture.actualContent()==null?null:content(capture.actualContent());
        long controllerId=nextIdentity();
        Ref entry=supervisor.retainMetadata("native-service-receipt-registry-entry",Json.obj("kind","ACTUAL_NATIVE_SERVICE_RECEIPT_REGISTRY_ENTRY","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"runtime_identity",runtime(),
                "key",key.wire(),"controller_registry_entry_id",Long.toString(controllerId),"receipt_binding",row.wire(),
                "actual_readback_ref",capture.readback().wire(),"actual_origin_ref",capture.actualOrigin().wire(),"actual_content_ref",content==null?null:content.wire()));
        Registered result=new Registered(controllerId,id,event,role,entry,content,capture.actualOrigin());
        bindingIds.add(id);ticket.receipts.put(id,result);if(event.signum()>0)ticket.event=event;return result;
    }
    /** Durable canonical bytes are accepted only from the independently captured typed observation. */
    synchronized Retained retain(Ticket ticket,Ref actualProjection,Ref actualBody,Map<Integer,BigInteger> roles,Ref predecessor){
        own(ticket);ticket.state=State.RETAINING;
        try{return retainActual(ticket,actualProjection,actualBody,roles,predecessor);}catch(RuntimeException failure){ticket.state=State.UNKNOWN;supervisor.holdNativeServiceEvidenceReservation(ticket.reservation);throw failure;}
    }
    private Retained retainActual(Ticket ticket,Ref actualProjection,Ref actualBody,Map<Integer,BigInteger> roles,Ref predecessor){
        Admission a=ticket.admission;Key key=a.key();
        require(ticket.event!=null&&!events.containsKey(ticket.event),"Actual ServiceObservation event identity missing or already retained");
        Map<String,Object> capture=proof(actualProjection,"ACTUAL_NATIVE_SERVICE_OBSERVATION_PROJECTION",key);
        same(capture,"actual_service_observation_body_ref",actualBody.wire());
        same(capture,"actual_observation_reservation_ref",ticket.reservation.wire());
        same(capture,"actual_effect_event_id",ticket.event.toString());
        Map<String,Object> selected=new LinkedHashMap<>();
        roles.forEach((role,id)->{Registered r=selected(ticket,id,role);selected.put(Integer.toString(role),r.entry().wire());});
        same(capture,"actual_receipt_registry_entries",selected);
        Registered terminal=selected(ticket,roles.get(4),4),commit=selected(ticket,roles.get(16),16);
        require(terminal.eventId().equals(ticket.event)&&commit.eventId().equals(ticket.event),"Actual service terminal commitments refer to a different effect event");
        Registered projection=selected(ticket,roles.get(15),15);
        boolean published=roles.containsKey(11),suppressed=roles.containsKey(12);
        require(published!=suppressed,"Actual service result publication or affirmative suppression receipt unavailable");
        Registered visibility=selected(ticket,roles.get(published?11:12),published?11:12);
        if(published){
            Registered claim=selected(ticket,roles.get(25),25),intent=selected(ticket,roles.get(26),26);
            same(capture,"actual_consumer_claim_receipt_id",claim.bindingId().toString());
            same(capture,"actual_publication_intent_receipt_id",intent.bindingId().toString());
        }
        same(capture,"actual_terminal_receipt_id",terminal.bindingId().toString());
        same(capture,"actual_terminal_commit_receipt_id",commit.bindingId().toString());
        same(capture,"actual_projection_capture_receipt_id",projection.bindingId().toString());
        same(capture,"actual_publication_or_suppression_receipt_id",visibility.bindingId().toString());
        supervisor.verifyControllerNativeProof(actualBody);
        byte[] bytes=supervisor.readNativeAdmissionBytes(actualBody);
        Map<String,Object> body=Json.object(Json.parse(bytes));
        same(body,"site",a.siteIdentity());same(body,"effect_id",a.effectId());
        if("STARTED".equals(body.get("start")))selected(ticket,roles.get(3),3);
        if("KNOWN".equals(Json.object(body.get("native_diagnostic")).get("kind")))selected(ticket,roles.get(7),7);
        bindContent(ticket,roles,body,10,"input_values",true);
        bindContent(ticket,roles,body,1,"authority_evidence",true);
        bindContent(ticket,roles,body,2,"reservation_evidence",true);
        bindContent(ticket,roles,body,5,"actual_effects",false);
        bindContent(ticket,roles,body,6,"actual_resource",false);
        bindContent(ticket,roles,body,8,"actual_result",false);
        bindContent(ticket,roles,body,18,"observation_evidence",true);
        Set<ContentRef> parents=new LinkedHashSet<>();
        parents.add(content(a.typedIr()));parents.add(content(a.serviceBinding()));parents.add(content(a.actualSemanticCatalog()));parents.add(content(actualProjection));
        collectParents(body,parents);
        for(Registered r:ticket.receipts.values()){
            parents.add(content(r.entry()));parents.add(content(r.actualOrigin()));if(r.content()!=null)parents.add(r.content());
        }
        Map<String,Object> pred=Json.object(body.get("predecessor_event"));
        if("KNOWN".equals(pred.get("kind"))){
            require(predecessor!=null&&predecessor.artifactId().equals(pred.get("value")),"Actual predecessor event reference unavailable");
            Map<String,Object> before=proof(a.actualTicketReservation(),"ACTUAL_NATIVE_SERVICE_TERMINAL_TICKET_RESERVATION",key);
            same(before,"actual_predecessor_ref",predecessor.wire());
            BigInteger predecessorEvent=decimal(before,"actual_predecessor_event_id");
            Ref retained=events.get(predecessorEvent);
            if(retained!=null)require(retained.equals(predecessor),"Actual predecessor occurrence does not match the service event registry");
            else require(Boolean.TRUE.equals(before.get("actual_predecessor_birth_or_handoff_verified")),"Actual predecessor event is unregistered");
            parents.add(content(predecessor));
        }else require(predecessor==null,"Actual chain entry cannot claim a predecessor");
        for(ContentRef parent:parents)verify(parent);
        R8ServiceEvidence.verifyServiceObservation(body,run,content(a.typedIr()),read(content(a.typedIr())),List.copyOf(parents),this::read);
        byte[] canonical=Json.canonicalBytes(body,binding.grant().profile().cap("per_file_bytes"),Math.toIntExact(binding.grant().profile().cap("parse_depth")),()->{});
        require(Arrays.equals(canonical,bytes),"Actual service observation capture is not canonical");
        Ref stored=supervisor.writeNativeReceiptSlot(ticket.slot,canonical);
        require(stored.artifactId().equals(ticket.slot.artifact())&&stored.sha256().equals(Archive.sha256(canonical)),"Actual retained ServiceObservation identity or hash differs");
        long ackId=nextIdentity();
        Ref ack=supervisor.retainMetadata("native-service-observation-durable-ack",Json.obj("kind","ACTUAL_NATIVE_SERVICE_OBSERVATION_DURABLE_ACK","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"runtime_identity",runtime(),
                "key",key.wire(),"ack_identity",Long.toString(ackId),"effect_event_identity",ticket.event.toString(),
                "actual_observation_reservation_ref",ticket.reservation.wire(),"actual_projection_ref",actualProjection.wire(),
                "terminal_receipt_id",terminal.bindingId().toString(),"terminal_commit_receipt_id",commit.bindingId().toString(),
                "publication_or_suppression_ref",visibility.entry().wire(),"typed_projection_capture_ref",projection.entry().wire(),
                "service_observation_ref",stored.wire(),"source_receipt_registry_entries",selected,"parents",parents.stream().map(ContentRef::wire).toList(),
                "verified_size_bytes",Long.toString(stored.sizeBytes()),"verified_sha256",stored.sha256(),
                "actual_force_and_independent_readback",true));
        supervisor.settleNativeServiceEvidenceReservation(ticket.reservation,ack);
        ticket.state=State.RETAINED;events.put(ticket.event,stored);
        return new Retained(ackId,ack,stored,content(stored),List.copyOf(parents));
    }
    synchronized Ref cancelUnstarted(Ticket ticket,Ref actualUnused){
        own(ticket);
        try{
            Map<String,Object> actual=proof(actualUnused,"ACTUAL_NATIVE_SERVICE_OBSERVATION_PROVED_UNUSED",ticket.admission.key());
            same(actual,"actual_observation_reservation_ref",ticket.reservation.wire());
            same(actual,"slot_artifact_id",ticket.slot.artifact());
            same(actual,"actual_ticket_never_started",true);same(actual,"actual_no_result_visibility",true);
            require(ticket.receipts.isEmpty()&&ticket.event==null,"Actual service ticket has receipt or effect observation");
            supervisor.cancelUnusedNativeReceiptSlot(ticket.slot);
            Ref settlement=supervisor.retainMetadata("native-service-observation-unused-settlement",Json.obj("kind","ACTUAL_NATIVE_SERVICE_OBSERVATION_UNUSED_SETTLEMENT","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"runtime_identity",runtime(),
                    "key",ticket.admission.key().wire(),"actual_observation_reservation_ref",ticket.reservation.wire(),"actual_unused_proof_ref",actualUnused.wire(),"slot_artifact_id",ticket.slot.artifact(),"actual_no_artifact_created",true));
            supervisor.settleNativeServiceEvidenceReservation(ticket.reservation,settlement);ticket.state=State.CANCELLED;return settlement;
        }catch(RuntimeException failure){ticket.state=State.UNKNOWN;supervisor.holdNativeServiceEvidenceReservation(ticket.reservation);throw failure;}
    }
    synchronized void holdUnknown(Ticket ticket){
        own(ticket);ticket.state=State.UNKNOWN;supervisor.holdNativeServiceEvidenceReservation(ticket.reservation);
    }
    private long nextIdentity(){long id=nextControllerIdentity;nextControllerIdentity=Math.addExact(id,1);return id;}
    private void own(Ticket ticket){require(ticket!=null&&tickets.get(ticket.admission.key())==ticket&&ticket.state==State.RESERVED,"Actual native service terminal evidence ticket unavailable");}
    private Registered selected(Ticket ticket,BigInteger id,int role){
        Registered r=ticket.receipts.get(id);require(r!=null&&r.role()==role&&(r.eventId().signum()==0||r.eventId().equals(ticket.event)),"Actual service receipt role or event differs");return r;
    }
    private void bindContent(Ticket ticket,Map<Integer,BigInteger> roles,Map<String,Object> body,int role,String field,boolean required){
        ContentRef actual=ContentRef.read(body.get(field));
        if(!actual.present()){
            require(!required&&(!roles.containsKey(role)||selected(ticket,roles.get(role),role).content()==null),"Actual service receipt availability differs: "+field);
            return;
        }
        Registered registered=selected(ticket,roles.get(role),role);require(actual.equals(registered.content()),"Actual service evidence field differs from independently registered receipt: "+field);
    }
    private void verifyCatalogSite(Admission admission,Map<String,Object> typed){
        Map<String,Object> catalog=read(content(admission.actualSemanticCatalog()));
        require("NativeSemanticSiteCatalog".equals(catalog.get("kind"))&&catalog.containsKey("resolved_graph_ref"),"Actual whole-graph semantic site catalog unavailable");
        List<Map<String,Object>> sites=Json.array(catalog.get("sites")).stream().map(Json::object)
                .filter(row->admission.key().site().toString().equals(row.get("numeric_id"))).toList();
        require(sites.size()==1,"Actual globally identified native service site unavailable or ambiguous");
        Map<String,Object> site=sites.get(0),source=Json.object(site.get("source"));
        ContentRef legal=ContentRef.read(site.get("actual_legal_ir_ref"));
        Map<String,Object> legalIr=read(legal);
        require(ContentRef.read(legalIr.get("source_ir_ref")).equals(content(admission.typedIr())),"Actual global service site belongs to another accepted module");
        String module=Json.text(source.get("module_id"));List<Object> function=Json.array(source.get("function_scope"));
        String service=R8ServiceEvidence.serviceNodes(typed).get(admission.siteIdentity());
        require(function.size()==1&&service!=null&&admission.siteIdentity().equals(R8ServiceDomain.bindingIdentity(module,Json.text(function.get(0)),Json.text(source.get("original_id")),service)),"Actual service source site differs from the accepted selected operation");
        require(module.equals(Json.object(site.get("module_key")).get("module_id")),"Actual global catalog module identity differs");
    }
    private void verifyReceiptPopulation(Key key,Map<String,Object> current,Map<String,Object> original){
        BigInteger oldDirectory=decimal(original,"actual_directory_generation"),oldTable=decimal(original,"actual_receipt_table_generation");
        BigInteger directory=decimal(current,"actual_directory_generation"),table=decimal(current,"actual_receipt_table_generation");
        require(directory.compareTo(oldDirectory)>=0&&table.compareTo(oldTable)>=0,"Actual service receipt directory/table generation regressed");
        if(directory.equals(oldDirectory)&&table.equals(oldTable))return;
        Ref transitionRef=Ref.read(current.get("actual_receipt_population_transition_ref"));
        Map<String,Object> transition=proof(transitionRef,"ACTUAL_NATIVE_SERVICE_RECEIPT_POPULATION_TRANSITION",key);
        same(transition,"prior_directory_generation",oldDirectory.toString());same(transition,"prior_table_generation",oldTable.toString());
        same(transition,"actual_directory_generation",directory.toString());same(transition,"actual_table_generation",table.toString());
        same(transition,"actual_old_and_new_backings_charged",true);same(transition,"actual_live_binding_population_preserved",true);
        same(transition,"actual_current_generation_readback",true);
        supervisor.verifyControllerNativeProof(Ref.read(transition.get("actual_directory_table_transition_observation_ref")));
    }
    private Map<String,Object> runtime(){
        var actual=binding.runtime();
        return Json.obj("runtime_instance",Long.toString(actual.runtimeInstance()),"run_ledger_identity",Long.toString(actual.ledgerId()),
                "ledger_generation",Long.toString(actual.generation()),"authority_id",Long.toString(actual.authorityId()));
    }
    private Map<String,Object> proof(Ref ref,String kind,Key key){
        supervisor.verifyControllerNativeProof(ref);Map<String,Object> result=supervisor.readNativeAdmissionContent(ref);
        same(result,"kind",kind);same(result,"identity",binding.plan().identity());same(result,"lease_id",lease.leaseId());same(result,"runtime_identity",runtime());same(result,"key",key.wire());return result;
    }
    private ContentRef content(Ref actual){
        supervisor.verifyNativeAdmissionReference(actual);
        return ContentRef.present(actual.artifactId(),actual.mediaType(),actual.sizeBytes(),actual.sha256(),actual.location());
    }
    private void verify(ContentRef content){
        require(content.present(),"Actual content unavailable");
        supervisor.verifyNativeAdmissionReference(new Ref(content.artifactId(),content.sha256(),content.sizeBytes(),content.mediaType(),content.location()));
    }
    private Map<String,Object> read(ContentRef content){
        verify(content);
        return supervisor.readNativeAdmissionContent(new Ref(content.artifactId(),content.sha256(),content.sizeBytes(),content.mediaType(),content.location()));
    }
    private static void collectParents(Object value,Set<ContentRef> parents){
        if(value instanceof Map<?,?> raw){
            Map<String,Object> row=Json.object(raw);
            if(row.containsKey("availability")){ContentRef ref=ContentRef.read(row);if(ref.present())parents.add(ref);}
            else row.values().forEach(item->collectParents(item,parents));
        }else if(value instanceof List<?> list)list.forEach(item->collectParents(item,parents));
    }
    private static BigInteger decimal(Map<String,Object> proof,String key){return new BigInteger(Json.text(proof.get(key)));}
    private static void same(Map<String,Object> values,String field,Object expected){require(Objects.equals(values.get(field),expected),"Actual service evidence field differs: "+field);}
    private static void require(boolean ok,String message){if(!ok)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
