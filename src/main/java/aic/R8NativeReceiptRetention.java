package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeReceiptBootstrap.Backing;
import aic.R8NativeReceiptBootstrap.EvidenceDemand;
import aic.R8NativeReceiptBootstrap.Prepared;
import aic.R8NativeReceiptBootstrap.TargetGrant;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Actual supervisor reservation and durable evidence drain for the adopted private-call receipt directory. */
final class R8NativeReceiptRetention {
    private static final int PRIVATE_PHASE_HEADER=R8WindowsPrivatePhaseCapture.HEADER,PRIVATE_PHASE_ROW=R8WindowsPrivatePhaseCapture.ROW;
    record SlotDemand(long maximumBytes,long maximumWriteBytes,long maximumRecords){
        SlotDemand{require(maximumBytes>0&&maximumWriteBytes>=maximumBytes&&maximumRecords>0,"Invalid bounded receipt retention slot demand");}
    }
    record Ticket(BigInteger identity,BigInteger generation){Ticket{positive(identity);positive(generation);}}
    record Observation(String field,BigInteger identity,String mediaType,byte[] bytes){
        Observation{positive(identity);require(field!=null&&!field.isBlank()&&Set.of("application/json","application/octet-stream","text/plain; charset=utf-8").contains(mediaType)&&bytes!=null&&bytes.length>0,"Actual retained native receipt observation bytes unavailable");bytes=bytes.clone();}
        @Override public byte[] bytes(){return bytes.clone();}
        int size(){return bytes.length;}
        Map<String,Object> descriptor(){return Json.obj("field",field,"identity",identity.toString(),"media_type",mediaType,"size_bytes",Long.toString(bytes.length),"sha256",Archive.sha256(bytes));}
        Map<String,Object> retained(){return Json.obj("descriptor",descriptor(),"bytes_base64",Base64.getEncoder().encodeToString(bytes));}
    }
    sealed interface CaptureOutcome permits Capture,PartialCapture {}
    /** Actual coherent native directory+row+immutable CallPlan and phase evidence from the installed protected observer. */
    record Capture(Ref actualProof,long rowOrdinal,BigInteger acknowledgementId,byte[] directory,byte[] row,byte[] callPlan,List<Observation> observations)implements CaptureOutcome{
        Capture{Objects.requireNonNull(actualProof);positive(acknowledgementId);require(rowOrdinal>=0,"Actual receipt row ordinal unavailable");directory=directory.clone();row=row.clone();callPlan=callPlan.clone();observations=List.copyOf(observations);}
        @Override public byte[] directory(){return directory.clone();}
        @Override public byte[] row(){return row.clone();}
        @Override public byte[] callPlan(){return callPlan.clone();}
    }
    /** Forced-stop or partial physical observation, never a row-state or durable-retention acknowledgement. */
    record PartialCapture(Ref actualProof,byte[] directory,byte[] row,byte[] callPlan,List<Observation> observedEvidence)implements CaptureOutcome{
        PartialCapture{Objects.requireNonNull(actualProof);directory=directory.clone();row=row.clone();callPlan=callPlan.clone();observedEvidence=List.copyOf(observedEvidence);}
        PartialCapture(Ref actualProof,byte[] directory,byte[] row,List<Observation> observedEvidence){this(actualProof,directory,row,new byte[0],observedEvidence);}
        @Override public byte[] directory(){return directory.clone();}
        @Override public byte[] row(){return row.clone();}
        @Override public byte[] callPlan(){return callPlan.clone();}
    }
    record Ack(Ticket ticket,BigInteger identity,Ref durableEvidence,String rowSha256){
        Ack{Objects.requireNonNull(ticket);positive(identity);Objects.requireNonNull(durableEvidence);Objects.requireNonNull(rowSha256);}
        Map<String,Object> wire(){return Json.obj("ticket_id",ticket.identity().toString(),"row_generation",ticket.generation().toString(),"acknowledgement_id",identity.toString(),"durable_evidence_ref",durableEvidence.wire(),"row_sha256",rowSha256);}
    }
    interface CaptureSource {
        /** Actual protected source read, bounded by the complete prior evidence slot before allocating/copying native records. */
        CaptureOutcome observe(TargetGrant target,Ticket ticket,Ref actualTicketReservation,String slotArtifact,long maximumBytes,long maximumRecords,R8SymbolJson.Checkpoint check);
    }
    @FunctionalInterface interface LinuxCaptureSource {
        CaptureOutcome observe(Ref reservation,Ref admission,Ref ticketReservation,String slot,long acknowledgementIdentity,long maximumBytes,long maximumRecords);
    }
    /** Select one of the existing durable slots only after observing the native pre-effect ticket reservation. */
    synchronized Ack drainLinux(Ticket ticket,BigInteger resource,Ref beforeEffect,LinuxCaptureSource observer){
        require(state==State.ACTIVE&&!attemptedTickets.contains(ticket),"Actual Linux ticket already attempted or unavailable");
        Map<String,Object> source=proof(beforeEffect,"ACTUAL_LINUX_PRIVATE_CALL_PRE_EFFECT_GROUP");
        same(source,"target_grant_ref",target.observed().wire());same(source,"ticket_id",ticket.identity().toString());same(source,"row_generation",ticket.generation().toString());same(source,"frame_resource_reservation",resource.toString());same(source,"actual_pre_effect_reservation_observed",true);
        Slot slot=slots.stream().filter(s->!s.attempted).findFirst().orElseThrow(()->new AicException("E_RESOURCE_LIMIT","Actual private-call durable receipt slots exhausted"));
        Ref actualTicketReservation=supervisor.retainMetadata("linux-native-private-ticket-reservation",Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_TICKET_EVIDENCE_RESERVATION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"retention_reservation_ref",reservation.wire(),"target_grant_ref",target.observed().wire(),"slot_artifact_id",slot.actual.artifact(),"ticket_id",ticket.identity().toString(),"row_generation",ticket.generation().toString(),"frame_resource_reservation",resource.toString(),"actual_pre_effect_group_ref",beforeEffect.wire(),"actual_before_effect_reservation_observed",true));
        return drain(ticket,slot.actual.artifact(),actualTicketReservation,(grant,receipt,reserved,artifact,maximumBytes,maximumRecords,checkpoint)->observer.observe(reservation,admission,reserved,artifact,slot.acknowledgementIdentity,maximumBytes,maximumRecords));
    }
    synchronized Ack linuxAcknowledgement(Ticket ticket){return acknowledged.get(ticket);}
    private enum State { RESERVED, ADMITTED, ACTIVE, CLOSED, UNKNOWN }
    private static final class Slot {
        final R8GuardSupervisor.NativeReceiptSlot actual;final SlotDemand demand;final long acknowledgementIdentity;boolean attempted;
        Slot(R8GuardSupervisor.NativeReceiptSlot actual,SlotDemand demand,long acknowledgementIdentity){
            this.actual=actual;this.demand=demand;this.acknowledgementIdentity=acknowledgementIdentity;
        }
        Map<String,Object> wire(){return Json.obj("slot_artifact_id",actual.artifact(),"acknowledgement_id",Long.toString(acknowledgementIdentity),"maximum_bytes",Long.toString(demand.maximumBytes()),"maximum_write_bytes",Long.toString(demand.maximumWriteBytes()),"maximum_records",Long.toString(demand.maximumRecords()),"file_entries","1");}
    }
    private final Binding binding;private final R8NativeBootstrapHeap heap;private final R8GuardSupervisor supervisor;private final Backing backing;private final long capacity;private final EvidenceDemand demand;
    private final List<Slot> slots;private final Ref reservation;private final R8SymbolJson.Checkpoint check;private final Map<Ticket,Ack> acknowledged=new LinkedHashMap<>();private final Set<Ticket> attemptedTickets=new HashSet<>();private final Set<BigInteger> acknowledgementIds=new HashSet<>();private final List<Ref> partialEvidence=new ArrayList<>();
    private State state=State.RESERVED;private Ref admission;private TargetGrant target;
    private TablePublication lastRetainedTable;
    private R8NativeReceiptRetention(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Backing backing,long capacity,EvidenceDemand demand,List<Slot> slots,Ref reservation,R8SymbolJson.Checkpoint check){
        this.binding=binding;this.heap=heap;this.supervisor=supervisor;this.backing=backing;this.capacity=capacity;this.demand=demand;this.slots=List.copyOf(slots);this.reservation=reservation;this.check=check;
    }
    Ref reservation(){return reservation;}
    int reservedSlotCount(){return slots.size();}
    synchronized List<Ref> partialEvidence(){return List.copyOf(partialEvidence);}

    /** Reserve each actual controller evidence file, aggregate bytes, write bytes and file entries before native receipt effects. */
    static R8NativeReceiptRetention reserve(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Backing actualRetention,long capacity,EvidenceDemand demand,List<SlotDemand> selected,R8SymbolJson.Checkpoint check){
        check.check();require(binding.equals(heap.binding())&&actualRetention.role()==R8NativeReceiptBootstrap.Role.RETENTION&&capacity>0&&!selected.isEmpty(),"Actual retention storage/source reservation differs");heap.reservationFor(actualRetention.allocation());
        require(actualRetention.bytes()>=R8InstalledPrivateFrames.minimumTicketRetentionBytes(selected.size()),"Actual receipt retention mapping cannot hold process initialization, attachment, detachment and complete prior ticket observations");
        long bytes=0,writes=0,records=0,perFile=0;var profile=binding.grant().profile();for(SlotDemand slot:selected){check.check();bytes=Math.addExact(bytes,slot.maximumBytes());writes=Math.addExact(writes,slot.maximumWriteBytes());records=Math.addExact(records,slot.maximumRecords());perFile=Math.max(perFile,slot.maximumBytes());}
        require(bytes==demand.totalArtifactBytes()&&writes==demand.fileWriteBytes()&&records==demand.recordCount()&&perFile==demand.perFileBytes()&&bytes<=profile.cap("total_artifact_bytes")&&writes<=profile.cap("filesystem_write_bytes")&&records<=profile.cap("record_count")&&perFile<=profile.cap("per_file_bytes")&&perFile<=profile.cap("artifact_bytes"),"Actual complete receipt evidence demand differs from approved bounds");
        List<Slot> slots=new ArrayList<>();try{
            for(SlotDemand slot:selected){
                check.check();long acknowledgementIdentity=heap.allocateIdentity();
                slots.add(new Slot(supervisor.reserveNativeReceiptSlot(slot.maximumBytes(),slot.maximumWriteBytes()),slot,acknowledgementIdentity));
            }
            Ref reservation=supervisor.retainMetadata("native-private-call-retention-reservation",Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_RESERVATION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"retention_backing",actualRetention.wire(),"evidence_demand",demand.wire(),"capacity",Long.toString(capacity),"actual_reserved_evidence_slots",slots.stream().map(Slot::wire).toList(),"target_endpoint_admitted",false));
            supervisor.registerNativeReceiptRetention(reservation);return new R8NativeReceiptRetention(binding,heap,supervisor,actualRetention,capacity,demand,slots,reservation,check);
        }catch(RuntimeException failure){for(Slot slot:slots)try{supervisor.cancelUnusedNativeReceiptSlot(slot.actual);}catch(RuntimeException unresolved){failure.addSuppressed(unresolved);supervisor.holdNativeReceiptSlot(slot.actual);}throw failure;}
    }

    /** Bind the already reserved slots to the actually installed target drain endpoint and protected retention mapping. */
    synchronized Ref admit(Prepared prepared,R8NativeReceiptBootstrap.Mapped mapped,R8ActorLedger.ActorRecord actor,R8NativeMemoryBootstrap.Result memory,Ref actualEndpoint){
        check.check();require(state==State.RESERVED&&prepared.binding().equals(binding)&&prepared.evidenceReservation().equals(reservation)&&prepared.evidence().equals(demand)&&prepared.capacity()==capacity&&prepared.retention().equals(backing)&&mapped.backing().equals(backing),"Actual reserved receipt evidence custody differs");
        try{require(R8NativeReceiptBootstrap.mapped(prepared,heap,supervisor,R8NativeReceiptBootstrap.Role.RETENTION,actor,mapped.delegation(),mapped.observed()).equals(mapped),"Actual protected receipt retention mapping differs");supervisor.verifyControllerNativeProof(memory.publication().observed());
        Map<String,Object> endpoint=proof(actualEndpoint,"ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_ENDPOINT");same(endpoint,"bootstrap_reservation_ref",prepared.reservation().wire());same(endpoint,"retention_reservation_ref",reservation.wire());same(endpoint,"retention_mapping_observation_ref",mapped.observed().wire());same(endpoint,"retention_authority",Long.toString(prepared.retentionAuthority()));same(endpoint,"retention_charge",Long.toString(backing.allocation().charge()));same(endpoint,"native_process_birth_ref",actor.birth().observation().wire());same(endpoint,"actual_memory_publication_ref",memory.publication().observed().wire());same(endpoint,"process_scope",Long.toString(memory.publication().processScope()));same(endpoint,"actual_reserved_evidence_slots",slots.stream().map(Slot::wire).toList());
        admission=supervisor.retainMetadata("native-private-call-retention-admission",Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_ADMISSION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"bootstrap_reservation_ref",prepared.reservation().wire(),"retention_reservation_ref",reservation.wire(),"retention_mapping_observation_ref",mapped.observed().wire(),"retention_authority",Long.toString(prepared.retentionAuthority()),"retention_charge",Long.toString(backing.allocation().charge()),"evidence_demand",demand.wire(),"native_process_birth_ref",actor.birth().observation().wire(),"process_scope",Long.toString(memory.publication().processScope()),"actual_retention_endpoint_ref",actualEndpoint.wire(),"actual_reserved_evidence_slots",slots.stream().map(Slot::wire).toList()));state=State.ADMITTED;return admission;
        }catch(RuntimeException failure){holdUnknown();throw failure;}
    }
    synchronized void attach(TargetGrant actual){
        check.check();require(state==State.ADMITTED,"Actual private-call target retention admission unavailable");try{require(actual.prepared().evidenceReservation().equals(reservation)&&actual.actualRetention().equals(admission)&&actual.prepared().binding().equals(binding),"Actual private-call target retention grant differs");Map<String,Object> observed=proof(actual.observed(),"ACTUAL_NATIVE_PRIVATE_CALL_TARGET_GRANT");same(observed,"retention_admission_ref",admission.wire());same(observed,"bootstrap_reservation_ref",actual.prepared().reservation().wire());same(observed,"retention_authority",Long.toString(actual.prepared().retentionAuthority()));same(observed,"retention_charge",Long.toString(backing.allocation().charge()));same(observed,"retention_base",actual.retention().toString());target=actual;state=State.ACTIVE;}catch(RuntimeException failure){holdUnknown();throw failure;}
    }

    /** One coherent observed terminal record per reserved slot. No acknowledgement is emitted prior to actual file force/readback. */
    synchronized Ack drain(Ticket ticket,String slotId,Ref actualTicketReservation,CaptureSource observer){
        check.check();require(state==State.ACTIVE,"Actual receipt evidence drain is closed or unresolved");
        List<Slot> candidates=slots.stream().filter(x->x.actual.artifact().equals(slotId)).toList();require(candidates.size()==1,"Actual capture selected an unreserved receipt evidence slot");Slot slot=candidates.get(0);require(!slot.attempted&&!attemptedTickets.contains(ticket),"Receipt evidence slot or ticket already attempted");
        try{Map<String,Object> reserved=proof(actualTicketReservation,"ACTUAL_NATIVE_PRIVATE_CALL_TICKET_EVIDENCE_RESERVATION");same(reserved,"retention_reservation_ref",reservation.wire());same(reserved,"target_grant_ref",target.observed().wire());same(reserved,"slot_artifact_id",slotId);same(reserved,"ticket_id",ticket.identity().toString());same(reserved,"row_generation",ticket.generation().toString());same(reserved,"actual_before_effect_reservation_observed",true);
            // The pre-reserved slot and ticket are used once, including a lost protected capture.
            slot.attempted=true;attemptedTickets.add(ticket);
            CaptureOutcome outcome=Objects.requireNonNull(observer.observe(target,ticket,actualTicketReservation,slotId,slot.demand.maximumBytes(),slot.demand.maximumRecords(),check));if(outcome instanceof PartialCapture partial){retainPartial(partial,ticket,actualTicketReservation,slot);throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual private-call receipt capture is partial; no acknowledgement or recycle permitted");}
            Capture capture=(Capture)outcome;Map<String,Object> source=proof(capture.actualProof(),"ACTUAL_NATIVE_PRIVATE_CALL_COHERENT_CAPTURE");same(source,"retention_reservation_ref",reservation.wire());same(source,"target_grant_ref",target.observed().wire());same(source,"retention_admission_ref",admission.wire());same(source,"acknowledgement_id",capture.acknowledgementId().toString());same(source,"slot_artifact_id",slotId);same(source,"actual_ticket_evidence_reservation_ref",actualTicketReservation.wire());
            require(capture.acknowledgementId().equals(BigInteger.valueOf(slot.acknowledgementIdentity))
                    &&acknowledgementIds.add(capture.acknowledgementId()),"Actual receipt acknowledgement is unreserved or already attempted");byte[] row=capture.row();
            Verified verified=verifyCapture(capture,ticket,source,slot);byte[] durable=Json.canonicalBytes(Json.obj("kind","ACTUAL_PRIVATE_CALL_DURABLE_RETENTION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"retention_reservation_ref",reservation.wire(),"target_grant_ref",target.observed().wire(),"actual_capture_ref",capture.actualProof().wire(),"ticket_id",ticket.identity().toString(),"row_generation",ticket.generation().toString(),"acknowledgement_id",capture.acknowledgementId().toString(),"directory_base64",Base64.getEncoder().encodeToString(capture.directory()),"row_base64",Base64.getEncoder().encodeToString(row),"row_sha256",verified.rowSha(),"immutable_call_plan_base64",Base64.getEncoder().encodeToString(capture.callPlan()),"actual_observations",verified.observations().stream().map(Observation::retained).toList()),slot.demand.maximumBytes(),Math.toIntExact(binding.grant().profile().cap("parse_depth")),check::check);
            Ref retained=supervisor.writeNativeReceiptSlot(slot.actual,durable);Ack ack=new Ack(ticket,capture.acknowledgementId(),retained,verified.rowSha());acknowledged.put(ticket,ack);lastRetainedTable=verified.table();return ack;
        }catch(RuntimeException failure){holdUnknown();throw failure;}
    }
    /** Windows physical capture uses the same one-shot durable drain and reservation checks. */
    synchronized Ack drainWindows(Ticket ticket,String slotId,Ref actualTicketReservation,
                                  R8WindowsPrivateReceiptCapture.Views views,R8WindowsPrivateReceiptCapture.Selection selection){
        return drainWindows(ticket,slotId,actualTicketReservation,()->views,selection);
    }
    @FunctionalInterface interface WindowsViews {
        R8WindowsPrivateReceiptCapture.Views actual()throws R8ExecutionGuard.GuardFailure;
    }
    synchronized Ack drainWindows(Ticket ticket,String slotId,Ref actualTicketReservation,WindowsViews views,
                                  R8WindowsPrivateReceiptCapture.Selection selection){
        require(state==State.ACTIVE,"Actual private-call target retention admission unavailable");
        List<Slot> selected=slots.stream().filter(s->s.actual.artifact().equals(slotId)).toList();
        require(selected.size()==1&&!selected.get(0).attempted,"Actual Windows receipt slot is not available");
        return drain(ticket,slotId,actualTicketReservation,(grant,receipt,reserved,slot,maximumBytes,maximumRecords,checkpoint)->{
            try{
                var source=new R8WindowsPrivateReceiptCapture(heap,supervisor,target,reservation,admission,
                        selected.get(0).acknowledgementIdentity,Objects.requireNonNull(views.actual()),selection,check);
                return source.observe(grant,receipt,reserved,slot,maximumBytes,maximumRecords,checkpoint);
            }catch(R8ExecutionGuard.GuardFailure failure){
                var unresolved=new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Windows receipt backing observation unavailable");unresolved.addSuppressed(failure);throw unresolved;
            }
        });
    }
    private void retainPartial(PartialCapture partial,Ticket ticket,Ref ticketReservation,Slot slot){
        Map<String,Object> proof=proof(partial.actualProof(),"ACTUAL_NATIVE_PRIVATE_CALL_PARTIAL_CAPTURE");same(proof,"retention_reservation_ref",reservation.wire());same(proof,"target_grant_ref",target.observed().wire());same(proof,"actual_ticket_evidence_reservation_ref",ticketReservation.wire());same(proof,"slot_artifact_id",slot.actual.artifact());same(proof,"ticket_id",ticket.identity().toString());same(proof,"row_generation",ticket.generation().toString());same(proof,"actual_coherent_protected_capture",false);
        byte[] directory=partial.directory(),row=partial.row(),call=partial.callPlan();require(directory.length<=R8NativePrivateReceipts.directoryBytes()&&row.length<=R8NativePrivateReceipts.recordBytes(1)&&call.length<=R8NativeHelperPlans.CALL_PLAN_BYTES,"Actual partial receipt extent exceeds admitted row or CallPlan");same(proof,"directory_sha256",Archive.sha256(directory));same(proof,"row_sha256",Archive.sha256(row));same(proof,"call_plan_sha256",Archive.sha256(call));same(proof,"directory_observed_bytes",Long.toString(directory.length));same(proof,"row_observed_bytes",Long.toString(row.length));same(proof,"call_plan_observed_bytes",Long.toString(call.length));
        List<Observation> observed=partial.observedEvidence().stream().sorted(Comparator.comparing(Observation::field)).toList();Set<String> fields=new HashSet<>();long encoded=Math.addExact(Math.addExact(base64Length(directory.length),base64Length(row.length)),base64Length(call.length));for(Observation item:observed){check.check();require(fields.add(item.field()),"Actual partial observation aliases evidence field");encoded=Math.addExact(encoded,base64Length(item.size()));}
        long retainedRecords=Math.addExact((long)observed.size(),call.length==0?2:3);
        require(encoded<=slot.demand.maximumBytes()&&retainedRecords<=slot.demand.maximumRecords(),"Actual partial receipt exceeds already reserved evidence capacity");same(proof,"actual_observation_population",observed.stream().map(Observation::descriptor).toList());
        byte[] retained=Json.canonicalBytes(Json.obj("kind","ACTUAL_PRIVATE_CALL_PARTIAL_RETENTION","state","UNKNOWN","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"retention_reservation_ref",reservation.wire(),"target_grant_ref",target.observed().wire(),"actual_capture_ref",partial.actualProof().wire(),"ticket_id",ticket.identity().toString(),"row_generation",ticket.generation().toString(),"directory_base64",Base64.getEncoder().encodeToString(directory),"row_base64",Base64.getEncoder().encodeToString(row),"immutable_call_plan_base64",Base64.getEncoder().encodeToString(call),"actual_observations",observed.stream().map(Observation::retained).toList()),slot.demand.maximumBytes(),Math.toIntExact(binding.grant().profile().cap("parse_depth")),check::check);partialEvidence.add(supervisor.writeNativeReceiptSlot(slot.actual,retained));
    }

    private record TablePublication(BigInteger identity,BigInteger generation,BigInteger base,BigInteger capacity,
                                    BigInteger extent,BigInteger charge,Ref allocation){}
    private record Verified(String rowSha,List<Observation> observations,TablePublication table){}
    private Verified verifyCapture(Capture c,Ticket ticket,Map<String,Object> source,Slot slot){
        byte[] directory=c.directory(),row=c.row(),call=c.callPlan();require(directory.length==R8NativePrivateReceipts.directoryBytes()&&row.length==R8NativePrivateReceipts.recordBytes(1)&&call.length==R8NativeHelperPlans.CALL_PLAN_BYTES,"Actual native receipt capture extent differs");
        same(source,"ticket_id",ticket.identity().toString());same(source,"row_generation",ticket.generation().toString());same(source,"row_ordinal",Long.toString(c.rowOrdinal()));same(source,"directory_sha256",Archive.sha256(directory));String rowSha=Archive.sha256(row);same(source,"row_sha256",rowSha);same(source,"call_plan_sha256",Archive.sha256(call));same(source,"actual_coherent_protected_capture",true);
        Ref planBinding=Ref.read(source.get("actual_immutable_plan_binding_ref"));
        Map<String,Object> plan=proof(planBinding,"ACTUAL_NATIVE_PRIVATE_CALL_IMMUTABLE_PLAN_BINDING");
        same(plan,"ticket_id",ticket.identity().toString());same(plan,"row_generation",ticket.generation().toString());
        same(plan,"target_grant_ref",target.observed().wire());
        same(plan,"actual_immutable_call_plan_address",read(row,216).toString());
        same(plan,"actual_target_sha256",Archive.sha256(call));same(plan,"actual_target_bytes_observed",true);
        Ref planBytes=Ref.read(plan.get("actual_call_plan_bytes_ref"));
        require(planBytes.sizeBytes()==call.length&&planBytes.sha256().equals(Archive.sha256(call)),
                "Actual retained CallPlan reference differs from captured bytes");
        if(binding.grant().host()==R8Product.Host.WINDOWS)verifyWindowsPlanImage(plan,planBytes);
        Ref ticketReservation=Ref.read(source.get("actual_ticket_evidence_reservation_ref"));Map<String,Object> reserved=proof(ticketReservation,"ACTUAL_NATIVE_PRIVATE_CALL_TICKET_EVIDENCE_RESERVATION");same(reserved,"retention_reservation_ref",reservation.wire());same(reserved,"target_grant_ref",target.observed().wire());same(reserved,"slot_artifact_id",slot.actual.artifact());same(reserved,"ticket_id",ticket.identity().toString());same(reserved,"row_generation",ticket.generation().toString());same(reserved,"frame_resource_reservation",read(row,256).toString());same(reserved,"actual_before_effect_reservation_observed",true);
        Ref ackReservation=Ref.read(source.get("actual_acknowledgement_reservation_ref"));Map<String,Object> ack=proof(ackReservation,"ACTUAL_NATIVE_PRIVATE_CALL_ACKNOWLEDGEMENT_RESERVATION");same(ack,"retention_reservation_ref",reservation.wire());same(ack,"slot_artifact_id",slot.actual.artifact());same(ack,"ticket_evidence_reservation_ref",ticketReservation.wire());same(ack,"ticket_id",ticket.identity().toString());same(ack,"row_generation",ticket.generation().toString());same(ack,"row_sha256",rowSha);same(ack,"acknowledgement_id",c.acknowledgementId().toString());same(ack,"actual_slot_reserved_before_target",true);same(ack,"actual_one_shot_reservation_observed",true);
        TablePublication table=verifyDirectory(directory,c.rowOrdinal(),source);verifyKnownRow(row,call,ticket,c.acknowledgementId());Map<String,BigInteger> required=requiredEvidence(row);List<Observation> observations=c.observations().stream().sorted(Comparator.comparing(Observation::field)).toList();Map<String,BigInteger> present=new HashMap<>();long encoded=Math.addExact(Math.addExact(base64Length(directory.length),base64Length(row.length)),base64Length(call.length));
        same(source,"worker_id",read(row,24).toString());same(source,"worker_generation",read(row,32).toString());same(source,"actor_id",read(row,40).toString());same(source,"actor_generation",read(row,48).toString());
        for(Observation item:observations){check.check();require(present.putIfAbsent(item.field(),item.identity())==null,"Duplicate actual receipt evidence field");encoded=Math.addExact(encoded,base64Length(item.size()));}
        require(present.equals(required)&&Math.addExact((long)observations.size(),3L)<=slot.demand.maximumRecords()&&encoded<=slot.demand.maximumBytes(),"Actual full receipt phase/role evidence population exceeds or differs from reserved slot");same(source,"actual_observation_population",observations.stream().map(Observation::descriptor).toList());
        return new Verified(rowSha,observations,table);
    }

    private TablePublication verifyDirectory(byte[] dir,long ordinal,Map<String,Object> source){
        require(Arrays.equals(Arrays.copyOfRange(dir,0,8),"AICPCD1\0".getBytes(StandardCharsets.US_ASCII))&&read(dir,8).equals(BigInteger.valueOf(168L<<32|1)),"Actual native receipt directory version differs");Prepared p=target.prepared();
        exact(dir,16,binding.runtime().runtimeInstance());exact(dir,24,binding.runtime().ledgerId());exact(dir,32,binding.runtime().generation());exact(dir,40,binding.runtime().authorityId());exact(dir,48,target.memoryGeneration());exact(dir,56,p.directoryIdentity());exact(dir,64,1);exact(dir,72,p.directory().allocation().charge());exact(dir,96,target.processScope());exact(dir,120,R8NativePrivateReceipts.recordBytes(1));exact(dir,152,p.retentionAuthority());exact(dir,160,p.retention().allocation().charge());positive(read(dir,144));
        BigInteger table=read(dir,80),generation=read(dir,88),base=read(dir,104),count=read(dir,112),extent=read(dir,128),charge=read(dir,136);for(BigInteger x:List.of(table,generation,base,count,extent,charge))positive(x);
        require(base.and(BigInteger.valueOf(7)).signum()==0&&extent.equals(count.multiply(BigInteger.valueOf(R8NativePrivateReceipts.recordBytes(1))))&&BigInteger.valueOf(ordinal).compareTo(count)<0,"Actual receipt table geometry differs");BigInteger rowAddress=base.add(BigInteger.valueOf(ordinal).multiply(BigInteger.valueOf(R8NativePrivateReceipts.recordBytes(1))));positive(rowAddress);require(rowAddress.add(BigInteger.valueOf(R8NativePrivateReceipts.recordBytes(1))).compareTo(base.add(extent))<=0&&base.add(extent).bitLength()<=64,"Actual captured row outside table extent");
        same(source,"directory_identity",Long.toString(p.directoryIdentity()));same(source,"memory_domain_generation",Long.toString(target.memoryGeneration()));same(source,"record_table_identity",table.toString());same(source,"record_table_generation",generation.toString());same(source,"actual_row_address",rowAddress.toString());same(source,"records_charge",charge.toString());
        boolean initial=generation.equals(BigInteger.ONE);
        if(initial){exact(dir,80,p.tableIdentity());exact(dir,112,p.capacity());exact(dir,128,p.records().bytes());exact(dir,136,p.records().allocation().charge());require(base.equals(target.records()),"Actual initial receipt table base differs");}
        else require(count.compareTo(BigInteger.valueOf(p.capacity()))>0&&!charge.equals(BigInteger.valueOf(p.records().allocation().charge()))&&!base.equals(target.records()),"Actual grown receipt table did not acquire distinct larger backing");
        Ref publication=Ref.read(source.get("actual_table_publication_ref"));Map<String,Object> pub=proof(publication,"ACTUAL_NATIVE_PRIVATE_CALL_TABLE_PUBLICATION");same(pub,"target_grant_ref",target.observed().wire());same(pub,"directory_identity",Long.toString(p.directoryIdentity()));same(pub,"record_table_identity",table.toString());same(pub,"record_table_generation",generation.toString());same(pub,"records_base",base.toString());same(pub,"records_capacity",count.toString());same(pub,"records_extent",extent.toString());same(pub,"records_charge",charge.toString());
        Ref allocation=null;
        if(binding.grant().host()==R8Product.Host.WINDOWS){
            same(pub,"actual_directory_sha256",Archive.sha256(dir));same(pub,"actual_initial_table_observed",initial);
            allocation=Ref.read(pub.get("actual_records_allocation_ref"));
            verifyWindowsTableBacking(pub,allocation,initial,base,extent,charge);
        }
        TablePublication current=new TablePublication(table,generation,base,count,extent,charge,allocation);
        if(lastRetainedTable!=null){
            int order=generation.compareTo(lastRetainedTable.generation());
            require(order>=0,"Actual receipt table generation regressed after durable capture");
            if(order==0)require(current.equals(lastRetainedTable),"Actual receipt table backing changed without a generation switch");
            else require(count.compareTo(lastRetainedTable.capacity())>0&&!charge.equals(lastRetainedTable.charge())
                    &&!base.equals(lastRetainedTable.base())&&(allocation==null||!allocation.equals(lastRetainedTable.allocation())),"Actual growth reused an earlier retained physical table");
        }
        return current;
    }

    /** Bind live plan bytes to the exact admitted final executable or independently linked shared image. */
    private void verifyWindowsPlanImage(Map<String,Object> plan,Ref planBytes){
        Map<String,Object> admitted=supervisor.readNativeAdmissionContent(binding.plan().payload());
        var executable=R8EvidenceStore.ContentRef.read(admitted.get("executable_or_loader_ref"));
        var selectedImage=R8EvidenceStore.ContentRef.read(plan.get("actual_pinned_image_ref"));
        Map<String,Object> runner=supervisor.readNativeAdmissionContent(guarded(R8EvidenceStore.ContentRef.read(admitted.get("runner_ref"))));
        Map<String,Object> linkEvidence=Json.object(runner.get("native_link_evidence"));
        var caller=R8NativeRunnerPreparation.validateLinkEvidence(linkEvidence,executable,binding.grant().target(),binding.plan().identity(),
                ref->supervisor.readNativeAdmissionContent(guarded(ref)));
        Map<String,Object> evidence=linkEvidence;
        if("SHARED_LIBRARY".equals(plan.get("actual_image_kind"))){
            same(admitted,"artifact_kind","SHARED_LIBRARY_CONSUMER");
            Map<String,Object> consumer=supervisor.readNativeAdmissionContent(guarded(R8EvidenceStore.ContentRef.read(admitted.get("consumer_ref"))));
            var shared=R8NativeRunnerPreparation.validateSharedConsumer(consumer,caller,R8EvidenceStore.ContentRef.read(admitted.get("artifact_ref")),
                    R8EvidenceStore.ContentRef.read(runner.get("abi_witness_plan_ref")),binding.grant().target(),binding.plan().identity(),
                    ref->supervisor.readNativeAdmissionContent(guarded(ref)));
            require(shared.image().equals(selectedImage),"Actual shared CallPlan image differs from the admitted library");
            Ref pinRef=Ref.read(plan.get("actual_shared_image_pin_ref"));supervisor.verifyControllerNativeProof(pinRef);
            Map<String,Object> pin=supervisor.readNativeAdmissionContent(pinRef);
            same(pin,"kind","ACTUAL_NATIVE_WINDOWS_SHARED_IMAGE_PIN");same(pin,"identity",binding.plan().identity());
            same(pin,"actual_root_gate_ref",plan.get("actual_root_gate_ref"));same(pin,"actual_root_birth_ref",plan.get("native_process_birth_ref"));
            same(pin,"actual_native_payload_unstarted",true);same(pin,"actual_no_write_or_delete_sharing",true);
            same(pin,"image_ref",selectedImage.wire());same(pin,"image_file_id",plan.get("image_file_id"));
            same(pin,"image_sha256",selectedImage.sha256());same(pin,"image_bytes",Long.toString(selectedImage.sizeBytes()));
            evidence=Json.object(consumer.get("shared_link_evidence"));
        }else{
            same(plan,"actual_image_kind","EXE");require(caller.image().equals(selectedImage)&&plan.get("actual_shared_image_pin_ref")==null,"Actual executable CallPlan image differs from the admitted root image");
        }
        same(plan,"image_sha256",selectedImage.sha256());
        same(plan,"actual_link_record_ref",guarded(R8EvidenceStore.ContentRef.read(evidence.get("link_record_ref"))).wire());
        Ref contribution=guarded(R8EvidenceStore.ContentRef.read(evidence.get("contribution_ref")));same(plan,"actual_linked_contribution_ref",contribution.wire());
        Map<String,Object> catalog=supervisor.readNativeAdmissionContent(contribution);
        List<Map<String,Object>> candidates=Json.array(catalog.get("immutable_private_call_plans")).stream().map(Json::object)
                .filter(row->Objects.equals(row.get("object_id"),plan.get("object_id"))&&Objects.equals(row.get("symbol_id"),plan.get("symbol_id"))).toList();
        require(candidates.size()==1,"Actual retained CallPlan image contribution is ambiguous or absent");
        Map<String,Object> selected=candidates.get(0);same(selected,"state","READ_ONLY_BYTES_OBSERVED");
        same(selected,"actual_linked_sha256",planBytes.sha256());same(selected,"size_bytes",Long.toString(planBytes.sizeBytes()));
        same(selected,"image_relative_address",plan.get("image_relative_address"));
        require(guarded(R8EvidenceStore.ContentRef.read(selected.get("plan_bytes_ref"))).equals(planBytes),"Actual retained CallPlan byte occurrence differs from its linked contribution");
        Map<String,Object> page=Json.object(plan.get("actual_image_page"));
        BigInteger address=new BigInteger(Json.text(plan.get("actual_immutable_call_plan_address"))),allocation=new BigInteger(Json.text(page.get("allocation_base"))),base=new BigInteger(Json.text(page.get("region_base"))),extent=new BigInteger(Json.text(page.get("region_bytes")));
        require(address.subtract(allocation).equals(new BigInteger(Json.text(plan.get("image_relative_address"))))&&base.compareTo(address)<=0
                &&address.add(BigInteger.valueOf(planBytes.sizeBytes())).compareTo(base.add(extent))<=0
                &&new java.math.BigDecimal(page.get("protection").toString()).intValueExact()==2
                &&new java.math.BigDecimal(page.get("state").toString()).intValueExact()==0x1000
                &&new java.math.BigDecimal(page.get("type").toString()).intValueExact()==0x1000000,
                "Actual retained CallPlan page is outside the read-only image range");
    }
    private static Ref guarded(R8EvidenceStore.ContentRef ref){require(ref.present(),"Actual guarded image reference unavailable");return new Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());}

    /** Check the actual retained physical role and shared-view continuity, rather than accepting a self-described table header. */
    private void verifyWindowsTableBacking(Map<String,Object> publication,Ref allocation,boolean initial,
                                           BigInteger base,BigInteger extent,BigInteger charge){
        Prepared p=target.prepared();
        Map<String,Object> root=proof(target.observed(),"ACTUAL_NATIVE_PRIVATE_CALL_TARGET_GRANT");
        same(publication,"actual_root_birth_ref",root.get("native_process_birth_ref"));
        Ref roleRef=Ref.read(publication.get("actual_records_role_ref"));
        Map<String,Object> role=proof(roleRef,"ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT");
        same(role,"allocation_ref",allocation.wire());same(role,"selection_ref",p.selection().wire());same(role,"role","PRIVATE_CALL_RECORDS");
        Map<String,Object> backing=Json.object(role.get("backing"));
        same(backing,"allocation_ref",allocation.wire());same(backing,"role","RECORDS");same(backing,"charge",charge.toString());same(backing,"extent",extent.toString());
        Map<String,Object> physical=proof(allocation,"ACTUAL_NATIVE_BOOTSTRAP_HEAP_ALLOCATION");
        same(physical,"charge_id",charge.toString());same(physical,"mapped_address",base.toString());same(physical,"allocation_id",backing.get("allocation_id"));same(physical,"allocation_generation",backing.get("allocation_generation"));same(physical,"mapping_identity",backing.get("mapping_identity"));same(physical,"charged_native_backing_bytes",backing.get("charged_bytes"));
        BigInteger mapped=new BigInteger(Json.text(physical.get("actual_mapped_bytes"))),charged=new BigInteger(Json.text(physical.get("charged_native_backing_bytes")));
        require(extent.compareTo(mapped)<=0&&mapped.compareTo(charged)<=0&&charged.compareTo(BigInteger.valueOf(binding.grant().profile().cap("native_heap")))<=0,"Actual receipt table exceeds its independently charged extent");
        Map<String,Object> accounting=proof(target.actualAccounting(),"ACTUAL_NATIVE_BOOTSTRAP_HEAP_ACCOUNTING");
        require(Json.array(accounting.get("allocation_receipts")).contains(allocation.wire()),"Actual receipt table is absent from transferred bootstrap accounting");
        if(initial)require(allocation.equals(p.records().allocation().receipt())&&roleRef.equals(p.roleAssignments().get(1)),"Actual initial receipt table role/charge differs");
        else require(!allocation.equals(p.records().allocation().receipt())&&Json.array(accounting.get("allocation_receipts")).contains(p.records().allocation().receipt().wire()),"Actual initial and replacement table were not both charged before payload");
        Ref viewRef=Ref.read(publication.get("actual_records_target_view_ref"));
        Map<String,Object> view=proof(viewRef,"ACTUAL_NATIVE_BOOTSTRAP_TARGET_VIEW");
        same(view,"allocation_ref",allocation.wire());same(view,"actual_role_assignment_ref",roleRef.wire());same(view,"actual_root_birth_ref",root.get("native_process_birth_ref"));same(view,"target_mapping_identity",physical.get("mapping_identity"));same(view,"target_region_address",base.toString());same(view,"target_region_bytes",mapped.toString());same(view,"actual_exact_same_va",true);same(view,"actual_complete_target_byte_readback",true);
        Map<String,Object> continuity=proof(Ref.read(publication.get("actual_records_continuity_ref")),"ACTUAL_NATIVE_WINDOWS_LIVE_MAPPING_CONTINUITY");
        same(continuity,"allocation_ref",allocation.wire());same(continuity,"role_ref",roleRef.wire());same(continuity,"pre_payload_target_view_ref",viewRef.wire());same(continuity,"actual_root_birth_ref",root.get("native_process_birth_ref"));same(continuity,"actual_root_gate_ref",view.get("actual_gate_ref"));same(continuity,"actual_mapping_identity",physical.get("mapping_identity"));same(continuity,"actual_retained_shared_backing_identity_verified",true);same(continuity,"actual_no_replacement_or_unmediated_unmap",true);
        supervisor.verifyControllerNativeProof(Ref.read(continuity.get("actual_independent_continuity_source_ref")));
        Map<String,Object> startup=proof(Ref.read(continuity.get("actual_startup_ref")),"ACTUAL_NATIVE_WINDOWS_STARTUP_ENDPOINT");
        same(startup,"actual_receipt_target_grant_ref",target.observed().wire());
        if(!initial){
            String capacity=extent.divide(BigInteger.valueOf(R8NativePrivateReceipts.recordBytes(1))).toString();
            same(role,"growth_capacity",capacity);
            Map<String,Object> selection=Json.obj("capacity",capacity,"backing",backing,"role_ref",roleRef.wire(),"target_view_ref",viewRef.wire());
            require(Json.array(startup.get("actual_receipt_growth_backings")).contains(selection),"Actual grown receipt backing is not bound by the protected startup endpoint");
        }
    }

    private static final BigInteger MAX_U64=BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    static void verifyKnownRow(byte[] row,byte[] call,Ticket ticket,BigInteger acknowledgement){
        require(read(row,0).equals(ticket.identity())&&read(row,8).equals(ticket.generation()),"Actual receipt ticket capture differs");long phase=read(row,16).longValueExact();require(phase==21||phase==22,"Only actual settled or proved-unentered receipt may acknowledge retention");
        for(int offset:new int[]{24,32,40,48,80,88,96,104,112,120,136,144,152,184,192,200,208,216,256,264,272,280})positive(read(row,offset));
        require(Arrays.equals(Arrays.copyOfRange(call,0,8),"AICCALL1".getBytes(StandardCharsets.US_ASCII))&&read(call,8).equals(BigInteger.valueOf((long)R8NativeHelperPlans.CALL_PLAN_BYTES<<32|1))&&read(call,16).equals(read(row,192))&&Arrays.equals(Arrays.copyOfRange(row,224,256),Arrays.copyOfRange(call,120,152)),"Actual immutable CallPlan authority digest or callee differs from captured receipt");
        BigInteger caller=read(row,1048),callee=read(row,1056);require(Set.of(BigInteger.ZERO,BigInteger.ONE,BigInteger.valueOf(3)).contains(caller)&&(phase!=22||caller.equals(BigInteger.valueOf(3))),"Actual caller terminal status cannot authorize retention");
        require(Set.of(BigInteger.ZERO,BigInteger.ONE,BigInteger.valueOf(3),MAX_U64).contains(callee)&&(!callee.equals(MAX_U64)||phase==22),"Actual callee terminal status differs from settled receipt");
        if(callee.equals(BigInteger.ZERO))require(read(row,1064).signum()==0,"Normal physical callee status has failure detail");else if(!callee.equals(MAX_U64))positive(read(row,1064));if(caller.signum()!=0)positive(read(row,1104));
        if(phase==21)for(int offset:new int[]{968,976,984,1032})positive(read(row,offset));require(read(row,1040).signum()==0,"Actual receipt already has a retention acknowledgement");
        for(int i=0;i<4;i++){
            int at=296+i*136,release=1000+i*8;BigInteger role=read(row,at);if(role.signum()==0){for(int off=at;off<at+136;off+=8)require(read(row,off).signum()==0,"Absent receipt role contains actual backing fields");require(read(row,release).signum()==0,"Absent receipt role has a fabricated release");require(i==1||i==3||phase==22,"Settled receipt lacks mandatory frame role");continue;}
            require(role.equals(BigInteger.valueOf(i+1L)),"Actual role backing tuple index differs");for(int off:new int[]{8,16,24,32,40,48,56,64,72,80,88,96,104,120,128})positive(read(row,at+off));BigInteger alignment=read(row,at+40),address=read(row,at+24),extent=read(row,at+32);require(alignment.and(alignment.subtract(BigInteger.ONE)).signum()==0&&address.mod(alignment).signum()==0&&address.add(extent).bitLength()<=64,"Actual retained frame role geometry differs");positive(read(row,release));
        }
        require(!requiredEvidence(row).containsValue(acknowledgement),"Actual new acknowledgement identity aliases earlier receipt evidence");
    }
    static Map<String,BigInteger> requiredEvidence(byte[] row){
        Map<String,BigInteger> ids=new LinkedHashMap<>();Map<String,Object> correction=Json.object(R8Product.current().objectAsset("DP15_PrivateCallReceiptSupplement.json").get("correction"));
        Set<String> required=Set.of("source_authority","source_observation","frame_resource_reservation","physical_stack_grant","cleanup_plan","continuation_plan","variadic_binding","terminal_detail","primary_failure","first_failure_observation","cleanup_outcome_evidence","resource_disposition_evidence","caller_failure_record","terminal_origin");
        for(Object raw:Json.array(Json.object(correction.get("call_record")).get("fields"))){Map<String,Object> field=Json.object(raw);String name=Json.text(field.get("name"));int offset=Integer.parseInt(field.get("offset_bytes").toString());if(required.contains(name)||offset>=840&&offset<=1032)addEvidence(ids,name,read(row,offset));}
        List<String> roles=List.of("argument_frame","argument_bitmap","result_frame","result_bitmap");for(int i=0;i<4;i++){int role=296+i*136;if(read(row,role).signum()!=0){addEvidence(ids,roles.get(i)+".exclusive_frame_reservation",read(row,role+120));addEvidence(ids,roles.get(i)+".admission_observation",read(row,role+128));}}
        return Map.copyOf(ids);
    }
    private static void addEvidence(Map<String,BigInteger> ids,String field,BigInteger value){if(value.signum()!=0)require(ids.putIfAbsent(field,value)==null,"Duplicate adopted receipt observation field");}

    /** Release only actual unused reserved slots after independent complete native retention closure. */
    synchronized boolean closed(){return state==State.CLOSED;}
    synchronized void finishKnown(Ref actualClosure){
        check.check();require(state==State.ACTIVE,"Actual receipt retention session not active");
        try{
            Map<String,Object> closure=proof(actualClosure,"ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_CLOSURE");same(closure,"retention_reservation_ref",reservation.wire());same(closure,"target_grant_ref",target.observed().wire());same(closure,"retention_admission_ref",admission.wire());same(closure,"all_native_receipts_known_and_retained",true);same(closure,"native_receipt_admissions_closed",true);
            same(closure,"acknowledged_tickets",acknowledged.values().stream().sorted(Comparator.comparing((Ack a)->a.ticket().identity()).thenComparing(a->a.ticket().generation())).map(Ack::wire).toList());require(acknowledged.size()==attemptedTickets.size(),"Actual receipt capture attempt remains unresolved");
            List<Slot> unused=slots.stream().filter(x->!x.attempted).toList();same(closure,"unused_slot_artifact_ids",unused.stream().map(x->x.actual.artifact()).toList());for(Slot slot:unused){check.check();supervisor.cancelUnusedNativeReceiptSlot(slot.actual);}
            supervisor.settleNativeReceiptRetention(reservation,actualClosure);state=State.CLOSED;
        }catch(RuntimeException failure){holdUnknown();throw failure;}
    }
    /** Reconcile the final shared Linux receipt population against actual previously retained acknowledgements.
     * A stopped process alone cannot establish that a private call's phases were durably observed. */
    synchronized boolean finishLinuxQuiescent(Ref terminalBoundary,Ref liveCapture,byte[] directory,byte[] rows,byte[] phase){
        require(binding.grant().host()==R8Product.Host.LINUX&&state==State.ACTIVE,"Actual Linux private receipt endpoint not active");
        try{
            supervisor.verifyControllerNativeProof(terminalBoundary);Map<String,Object> terminal=supervisor.readNativeAdmissionContent(terminalBoundary);require("ACTUAL_LINUX_NATIVE_TERMINAL_BOUNDARY".equals(terminal.get("kind"))&&heap.lease().leaseId().equals(terminal.get("lease_id"))&&Boolean.TRUE.equals(terminal.get("actual_all_target_actors_retired")),"Actual Linux terminal actor scope differs");
            Map<String,Object> capture=proof(liveCapture,"ACTUAL_LINUX_PRIVATE_CALL_LIVE_EXIT_CAPTURE");same(capture,"target_grant_ref",target.observed().wire());same(capture,"actual_complete_stopped_process_readback",true);
            require(Arrays.equals(directory,supervisor.readNativeAdmissionBytes(Ref.read(capture.get("actual_directory_ref"))))&&Arrays.equals(rows,supervisor.readNativeAdmissionBytes(Ref.read(capture.get("actual_rows_ref"))))&&Arrays.equals(phase,supervisor.readNativeAdmissionBytes(Ref.read(capture.get("actual_phase_log_ref")))),"Actual retained Linux receipt bytes differ from terminal shared backing");
            Prepared prepared=target.prepared();require(directory.length==R8NativePrivateReceipts.directoryBytes()&&rows.length==prepared.records().bytes()&&phase.length==prepared.retention().bytes(),"Actual Linux receipt backing extent differs");
            // Native initialization and retirement records remain resident, even if all ticket rows were recycled.
            // A virgin directory cannot be called initialized or used merely because all words are zero.
            boolean virgin=allZero(directory)&&allZero(rows)&&allZero(phase);
            Set<BigInteger> ticketPopulation=new HashSet<>();
            if(!virgin){
                require(Arrays.equals(Arrays.copyOfRange(directory,0,8),"AICPCD1\0".getBytes(StandardCharsets.US_ASCII))&&directory.length==168,"Actual Linux receipt directory initialization unavailable");
                exact(directory,16,binding.runtime().runtimeInstance());exact(directory,24,binding.runtime().ledgerId());exact(directory,32,binding.runtime().generation());exact(directory,40,binding.runtime().authorityId());exact(directory,48,target.memoryGeneration());exact(directory,56,prepared.directoryIdentity());exact(directory,72,prepared.directory().allocation().charge());
                exact(directory,80,prepared.tableIdentity());exact(directory,88,1);require(read(directory,104).equals(target.records()),"Actual Linux receipt table moved outside observed backing");exact(directory,112,prepared.capacity());exact(directory,120,R8NativePrivateReceipts.recordBytes(1));exact(directory,128,prepared.records().bytes());exact(directory,136,prepared.records().allocation().charge());
                require(phase.length>=96,"Actual Linux phase retention header unavailable");exact(phase,16,prepared.retention().bytes());exact(phase,24,binding.runtime().runtimeInstance());exact(phase,32,binding.runtime().ledgerId());exact(phase,40,binding.runtime().generation());exact(phase,48,binding.runtime().authorityId());exact(phase,56,prepared.retentionAuthority());exact(phase,64,prepared.retention().allocation().charge());exact(phase,72,slots.size());exact(phase,88,2);
                int used=read(phase,80).intValueExact();require(96L+120L*used<=phase.length,"Actual native retention extent exceeded");
                for(int i=0;i<used;){int at=96+i*120;long kind=read(phase,at+8).longValueExact();if(kind==4){require(i+96<=used&&read(phase,at+16).longValueExact()==2,"Actual private receipt phase remains unresolved");BigInteger ticket=read(phase,at+72);positive(ticket);require(ticketPopulation.add(ticket),"Duplicate actual retained private ticket");i+=96;}else{i++;}}
                int stride=Math.toIntExact(R8NativePrivateReceipts.recordBytes(1));for(int offset=0;offset<rows.length;offset+=stride){byte[] row=Arrays.copyOfRange(rows,offset,offset+stride);if(allZero(row))continue;Ticket ticket=new Ticket(read(row,0),read(row,8));Ack ack=acknowledged.get(ticket);require(ack!=null&&ticketPopulation.contains(ticket.identity())&&ack.identity().equals(read(row,1040)),"Actual native settled ticket has no durable acknowledgement");}
                require(ticketPopulation.equals(acknowledged.keySet().stream().map(Ticket::identity).collect(java.util.stream.Collectors.toSet())),"Actual native ticket population has unretained phase evidence");
            }else require(acknowledged.isEmpty()&&attemptedTickets.isEmpty(),"Actual virgin receipt backing conflicts with observed tickets");
            Ref closure=supervisor.retainMetadata("linux-private-call-retention-closure",Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_CLOSURE","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"retention_reservation_ref",reservation.wire(),"target_grant_ref",target.observed().wire(),"retention_admission_ref",admission.wire(),"actual_terminal_boundary_ref",terminalBoundary.wire(),"actual_live_capture_ref",liveCapture.wire(),"actual_virgin_directory",virgin,"all_native_receipts_known_and_retained",true,"native_receipt_admissions_closed",true,"acknowledged_tickets",acknowledged.values().stream().sorted(Comparator.comparing((Ack a)->a.ticket().identity()).thenComparing(a->a.ticket().generation())).map(Ack::wire).toList(),"unused_slot_artifact_ids",slots.stream().filter(x->!x.attempted).map(x->x.actual.artifact()).toList()));finishKnown(closure);return true;
        }catch(RuntimeException unresolved){holdUnknown();return false;}
    }
    /** Close Darwin private-call retention only after the reaped-process backing capture
     * is reconciled byte-for-byte with the shared receipt population and prior durable ACKs. */
    synchronized Ref finishDarwinQuiescent(Ref terminalBoundary,Ref terminalCapture,byte[] directory,byte[] rows,byte[] phase){
        require(binding.grant().host()==R8Product.Host.MACOS&&state==State.ACTIVE,"Actual Darwin private receipt endpoint not active");
        try{
            supervisor.verifyControllerNativeProof(terminalBoundary);Map<String,Object> boundary=supervisor.readNativeAdmissionContent(terminalBoundary);
            same(boundary,"kind","ACTUAL_DARWIN_NATIVE_TERMINAL_BOUNDARY");same(boundary,"run_id",binding.plan().identity().get("run_id"));
            same(boundary,"operation_id",binding.plan().operationId());same(boundary,"lease_id",heap.lease().leaseId());
            same(boundary,"actual_all_target_actors_retired",true);same(boundary,"actual_wait4_backing_capture_ref",terminalCapture.wire());
            Map<String,Object> captured=proof(terminalCapture,"ACTUAL_DARWIN_NATIVE_TERMINAL_BACKING_CAPTURE");
            same(captured,"operation_id",binding.plan().operationId());same(captured,"physical_root_reaped",true);same(captured,"actual_direct_children_quiescent",true);
            require(directory.length==R8NativePrivateReceipts.directoryBytes()&&rows.length==target.prepared().records().bytes()
                    &&phase.length==target.prepared().retention().bytes(),"Actual Darwin private receipt backing extent differs");
            require(Arrays.equals(directory,capturedBacking(captured,"PRIVATE_CALL_DIRECTORY",target.prepared().directory()))
                    &&Arrays.equals(rows,capturedBacking(captured,"PRIVATE_CALL_RECORDS",target.prepared().records()))
                    &&Arrays.equals(phase,capturedBacking(captured,"PRIVATE_CALL_RETENTION",target.prepared().retention())),
                    "Actual Darwin terminal shared receipt bytes differ from retained wait4 capture");
            boolean virgin=allZero(directory)&&allZero(rows)&&allZero(phase);Set<BigInteger> ticketPopulation=new HashSet<>();
            if(!virgin){
                require(Arrays.equals(Arrays.copyOfRange(directory,0,8),"AICPCD1\0".getBytes(StandardCharsets.US_ASCII))&&directory.length==168,"Actual Darwin receipt directory initialization unavailable");
                exact(directory,16,binding.runtime().runtimeInstance());exact(directory,24,binding.runtime().ledgerId());exact(directory,32,binding.runtime().generation());exact(directory,40,binding.runtime().authorityId());
                exact(directory,48,target.memoryGeneration());exact(directory,56,target.prepared().directoryIdentity());exact(directory,72,target.prepared().directory().allocation().charge());
                exact(directory,80,target.prepared().tableIdentity());exact(directory,88,1);require(read(directory,104).equals(target.records()),"Actual Darwin receipt table moved outside observed backing");
                exact(directory,112,target.prepared().capacity());exact(directory,120,R8NativePrivateReceipts.recordBytes(1));exact(directory,128,target.prepared().records().bytes());exact(directory,136,target.prepared().records().allocation().charge());
                require(phase.length>=PRIVATE_PHASE_HEADER,"Actual Darwin phase retention header unavailable");exact(phase,16,target.prepared().retention().bytes());
                exact(phase,24,binding.runtime().runtimeInstance());exact(phase,32,binding.runtime().ledgerId());exact(phase,40,binding.runtime().generation());exact(phase,48,binding.runtime().authorityId());
                exact(phase,56,target.prepared().retentionAuthority());exact(phase,64,target.prepared().retention().allocation().charge());exact(phase,72,slots.size());exact(phase,88,2);
                int used=read(phase,80).intValueExact();require(used>=0&&(long)PRIVATE_PHASE_HEADER+(long)PRIVATE_PHASE_ROW*used<=phase.length,"Actual Darwin native retention extent exceeded");
                for(int i=0;i<used;){int at=PRIVATE_PHASE_HEADER+i*PRIVATE_PHASE_ROW;long kind=read(phase,at+8).longValueExact();if(kind==4){
                        require(i+R8WindowsPrivatePhaseCapture.GROUP_ROWS<=used&&read(phase,at+16).longValueExact()==2,"Actual Darwin private receipt phase remains unresolved");
                        BigInteger ticket=read(phase,at+72);positive(ticket);require(ticketPopulation.add(ticket),"Duplicate actual Darwin retained private ticket");i+=R8WindowsPrivatePhaseCapture.GROUP_ROWS;
                    }else i++;}
                int stride=Math.toIntExact(R8NativePrivateReceipts.recordBytes(1));
                for(int offset=0;offset<rows.length;offset+=stride){byte[] row=Arrays.copyOfRange(rows,offset,offset+stride);if(allZero(row))continue;Ticket ticket=new Ticket(read(row,0),read(row,8));Ack ack=acknowledged.get(ticket);
                    require(ack!=null&&ticketPopulation.contains(ticket.identity())&&ack.identity().equals(read(row,1040)),"Actual Darwin private ticket has no durable acknowledgement");}
                require(ticketPopulation.equals(acknowledged.keySet().stream().map(Ticket::identity).collect(java.util.stream.Collectors.toSet())),"Actual Darwin ticket population has unretained phase evidence");
            }else require(acknowledged.isEmpty()&&attemptedTickets.isEmpty(),"Actual virgin Darwin receipt backing conflicts with observed tickets");
            Ref directoryRef=supervisor.retainNativeWitnessBytes("darwin-native-private-directory-at-terminal","application/octet-stream",directory);
            Ref rowsRef=supervisor.retainNativeWitnessBytes("darwin-native-private-rows-at-terminal","application/octet-stream",rows);
            Ref phaseRef=supervisor.retainNativeWitnessBytes("darwin-native-private-phase-log-at-terminal","application/octet-stream",phase);
            Ref closure=supervisor.retainMetadata("darwin-private-call-retention-closure",Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_CLOSURE","identity",binding.plan().identity(),
                    "lease_id",heap.lease().leaseId(),"retention_reservation_ref",reservation.wire(),"target_grant_ref",target.observed().wire(),"retention_admission_ref",admission.wire(),
                    "actual_terminal_boundary_ref",terminalBoundary.wire(),"actual_terminal_backing_capture_ref",terminalCapture.wire(),"actual_directory_ref",directoryRef.wire(),
                    "actual_rows_ref",rowsRef.wire(),"actual_phase_log_ref",phaseRef.wire(),"actual_virgin_directory",virgin,"all_native_receipts_known_and_retained",true,
                    "native_receipt_admissions_closed",true,"actual_receipts_closed",true,"acknowledged_tickets",acknowledged.values().stream()
                            .sorted(Comparator.comparing((Ack a)->a.ticket().identity()).thenComparing(a->a.ticket().generation())).map(Ack::wire).toList(),
                    "unused_slot_artifact_ids",slots.stream().filter(x->!x.attempted).map(x->x.actual.artifact()).toList()));
            finishKnown(closure);return closure;
        }catch(RuntimeException unresolved){holdUnknown();throw unresolved;}
    }
    /** Close the Windows receipt endpoint only after the retired target section has been
     * captured byte-for-byte and reconciled with every durable acknowledgement. */
    synchronized Ref finishWindowsQuiescent(Ref terminalBoundary,Ref terminalCapture,Ref settlement,byte[] directory,byte[] rows,byte[] phase){
        require(binding.grant().host()==R8Product.Host.WINDOWS&&state==State.ACTIVE,"Actual Windows private receipt endpoint not active");
        try{
            supervisor.verifyControllerNativeProof(terminalBoundary);Map<String,Object> boundary=supervisor.readNativeAdmissionContent(terminalBoundary);
            same(boundary,"kind","ACTUAL_NATIVE_ACTOR_HISTORY");same(boundary,"operation_id",binding.plan().operationId());
            require(Boolean.TRUE.equals(boundary.get("complete"))&&Boolean.TRUE.equals(boundary.get("quiescent")),"Actual Windows native actor history is incomplete");
            Map<String,Object> captured=proof(terminalCapture,"ACTUAL_WINDOWS_NATIVE_TERMINAL_BACKING_CAPTURE");
            same(captured,"run_id",binding.plan().identity().get("run_id"));same(captured,"operation_id",binding.plan().operationId());
            same(captured,"actual_actor_history_ref",terminalBoundary.wire());same(captured,"actual_settlement_ref",settlement.wire());
            same(captured,"actual_all_target_actors_retired",true);same(captured,"actual_complete_shared_backing_readback",true);
            require(directory.length==R8NativePrivateReceipts.directoryBytes()&&rows.length==target.prepared().records().bytes()
                    &&phase.length==target.prepared().retention().bytes(),"Actual Windows private receipt backing extent differs");
            require(Arrays.equals(directory,capturedWindowsBacking(captured,"PRIVATE_CALL_DIRECTORY",target.prepared().directory()))
                    &&Arrays.equals(rows,capturedWindowsBacking(captured,"PRIVATE_CALL_RECORDS",target.prepared().records()))
                    &&Arrays.equals(phase,capturedWindowsBacking(captured,"PRIVATE_CALL_RETENTION",target.prepared().retention())),
                    "Actual Windows terminal shared receipt bytes differ from retained section capture");
            boolean virgin=allZero(directory)&&allZero(rows)&&allZero(phase);Set<BigInteger> ticketPopulation=new HashSet<>();
            if(!virgin){
                require(Arrays.equals(Arrays.copyOfRange(directory,0,8),"AICPCD1\0".getBytes(StandardCharsets.US_ASCII))&&directory.length==168,"Actual Windows receipt directory initialization unavailable");
                exact(directory,16,binding.runtime().runtimeInstance());exact(directory,24,binding.runtime().ledgerId());exact(directory,32,binding.runtime().generation());exact(directory,40,binding.runtime().authorityId());
                exact(directory,48,target.memoryGeneration());exact(directory,56,target.prepared().directoryIdentity());exact(directory,72,target.prepared().directory().allocation().charge());
                exact(directory,80,target.prepared().tableIdentity());exact(directory,88,1);require(read(directory,104).equals(target.records()),"Actual Windows receipt table moved outside observed backing");
                exact(directory,112,target.prepared().capacity());exact(directory,120,R8NativePrivateReceipts.recordBytes(1));exact(directory,128,target.prepared().records().bytes());exact(directory,136,target.prepared().records().allocation().charge());
                require(phase.length>=PRIVATE_PHASE_HEADER,"Actual Windows phase retention header unavailable");exact(phase,16,target.prepared().retention().bytes());
                exact(phase,24,binding.runtime().runtimeInstance());exact(phase,32,binding.runtime().ledgerId());exact(phase,40,binding.runtime().generation());exact(phase,48,binding.runtime().authorityId());
                exact(phase,56,target.prepared().retentionAuthority());exact(phase,64,target.prepared().retention().allocation().charge());exact(phase,72,slots.size());exact(phase,88,2);
                int used=read(phase,80).intValueExact();require(used>=0&&(long)PRIVATE_PHASE_HEADER+(long)PRIVATE_PHASE_ROW*used<=phase.length,"Actual Windows native retention extent exceeded");
                for(int i=0;i<used;){int at=PRIVATE_PHASE_HEADER+i*PRIVATE_PHASE_ROW;long kind=read(phase,at+8).longValueExact();if(kind==4){
                        require(i+R8WindowsPrivatePhaseCapture.GROUP_ROWS<=used&&read(phase,at+16).longValueExact()==2,"Actual Windows private receipt phase remains unresolved");
                        BigInteger ticket=read(phase,at+72);positive(ticket);require(ticketPopulation.add(ticket),"Duplicate actual Windows retained private ticket");i+=R8WindowsPrivatePhaseCapture.GROUP_ROWS;
                    }else i++;}
                int stride=Math.toIntExact(R8NativePrivateReceipts.recordBytes(1));
                for(int offset=0;offset<rows.length;offset+=stride){byte[] row=Arrays.copyOfRange(rows,offset,offset+stride);if(allZero(row))continue;Ticket ticket=new Ticket(read(row,0),read(row,8));Ack ack=acknowledged.get(ticket);
                    require(ack!=null&&ticketPopulation.contains(ticket.identity())&&ack.identity().equals(read(row,1040)),"Actual Windows private ticket has no durable acknowledgement");}
                require(ticketPopulation.equals(acknowledged.keySet().stream().map(Ticket::identity).collect(java.util.stream.Collectors.toSet())),"Actual Windows ticket population has unretained phase evidence");
            }else require(acknowledged.isEmpty()&&attemptedTickets.isEmpty(),"Actual virgin Windows receipt backing conflicts with observed tickets");
            Ref directoryRef=supervisor.retainNativeWitnessBytes("windows-native-private-directory-at-terminal","application/octet-stream",directory);
            Ref rowsRef=supervisor.retainNativeWitnessBytes("windows-native-private-rows-at-terminal","application/octet-stream",rows);
            Ref phaseRef=supervisor.retainNativeWitnessBytes("windows-native-private-phase-log-at-terminal","application/octet-stream",phase);
            Ref closure=supervisor.retainMetadata("windows-private-call-retention-closure",Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_CLOSURE","identity",binding.plan().identity(),
                    "lease_id",heap.lease().leaseId(),"retention_reservation_ref",reservation.wire(),"target_grant_ref",target.observed().wire(),"retention_admission_ref",admission.wire(),
                    "actual_terminal_boundary_ref",terminalBoundary.wire(),"actual_terminal_backing_capture_ref",terminalCapture.wire(),"actual_directory_ref",directoryRef.wire(),
                    "actual_rows_ref",rowsRef.wire(),"actual_phase_log_ref",phaseRef.wire(),"actual_virgin_directory",virgin,"all_native_receipts_known_and_retained",true,
                    "native_receipt_admissions_closed",true,"actual_receipts_closed",true,"acknowledged_tickets",acknowledged.values().stream()
                            .sorted(Comparator.comparing((Ack a)->a.ticket().identity()).thenComparing(a->a.ticket().generation())).map(Ack::wire).toList(),
                    "unused_slot_artifact_ids",slots.stream().filter(x->!x.attempted).map(x->x.actual.artifact()).toList()));
            finishKnown(closure);return closure;
        }catch(RuntimeException unresolved){holdUnknown();throw unresolved;}
    }
    private byte[] capturedWindowsBacking(Map<String,Object> capture,String role,Backing expected){
        List<Map<String,Object>> found=Json.array(capture.get("actual_selected_shared_backing_readbacks")).stream().map(Json::object)
                .filter(row->role.equals(row.get("role"))).toList();require(found.size()==1,"Actual Windows terminal private backing role absent or repeated: "+role);
        Map<String,Object> row=found.get(0);same(row,"allocation_ref",expected.allocation().receipt().wire());same(row,"actual_region_address",expected.allocation().base().toString());
        same(row,"actual_region_bytes",Long.toString(expected.bytes()));Ref bytesRef=Ref.read(row.get("actual_bytes_ref"));supervisor.verifyControllerNativeProof(bytesRef);
        byte[] bytes=supervisor.readNativeAdmissionBytes(bytesRef);require(bytes.length==expected.bytes()&&Archive.sha256(bytes).equals(row.get("actual_sha256")),"Actual Windows terminal private backing digest differs");return bytes;
    }
    private byte[] capturedBacking(Map<String,Object> capture,String role,Backing expected){
        List<Map<String,Object>> found=Json.array(capture.get("actual_selected_shared_backing_readbacks")).stream().map(Json::object)
                .filter(row->role.equals(row.get("role"))).toList();require(found.size()==1,"Actual Darwin terminal private backing role absent or repeated: "+role);
        Map<String,Object> row=found.get(0);same(row,"allocation_ref",expected.allocation().receipt().wire());same(row,"actual_region_address",expected.allocation().base().toString());
        same(row,"actual_region_bytes",Long.toString(expected.bytes()));require(expected.bytes()<=Integer.MAX_VALUE,"Actual Darwin captured private backing exceeds addressable evidence extent");
        byte[] result=new byte[Math.toIntExact(expected.bytes())];List<Map<String,Object>> chunks=Json.array(row.get("actual_local_shared_readbacks")).stream().map(Json::object)
                .sorted(Comparator.comparingLong(chunk->R8Budget.unsigned(chunk.get("offset")))).toList();long offset=0;
        for(Map<String,Object> chunk:chunks){long actualOffset=R8Budget.unsigned(chunk.get("offset"));long size=R8Budget.unsigned(chunk.get("size_bytes"));require(actualOffset==offset&&size>0&&size<=result.length-offset,"Actual Darwin captured private backing chunk extent differs");
            Ref bytesRef=Ref.read(chunk.get("actual_bytes_ref"));supervisor.verifyControllerNativeProof(bytesRef);byte[] bytes=supervisor.readNativeAdmissionBytes(bytesRef);
            require(bytes.length==size,"Actual Darwin retained private backing chunk length differs");System.arraycopy(bytes,0,result,Math.toIntExact(offset),bytes.length);offset=Math.addExact(offset,size);}
        require(offset==expected.bytes(),"Actual Darwin captured private backing has a gap");return result;
    }
    private static boolean allZero(byte[] bytes){for(byte b:bytes)if(b!=0)return false;return true;}
    synchronized void cancelLinuxBeforeTarget(){require(binding.grant().host()==R8Product.Host.LINUX&&state==State.RESERVED,"Actual unexposed Linux receipt retention unavailable");Ref proof=supervisor.retainMetadata("linux-private-call-retention-unused",Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_PROVED_UNUSED","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"retention_reservation_ref",reservation.wire(),"actual_target_retention_endpoint_unpublished",true,"actual_native_receipt_effect_unstarted",true,"unused_slot_artifact_ids",slots.stream().map(x->x.actual.artifact()).toList()));cancelBeforeTarget(proof);}
    synchronized void cancelBeforeTarget(Ref actualUnused){
        check.check();require(state==State.RESERVED&&attemptedTickets.isEmpty(),"Receipt evidence reservation may already have native custody");
        try{
            Map<String,Object> unused=proof(actualUnused,"ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_PROVED_UNUSED");same(unused,"retention_reservation_ref",reservation.wire());same(unused,"actual_target_retention_endpoint_unpublished",true);same(unused,"actual_native_receipt_effect_unstarted",true);same(unused,"unused_slot_artifact_ids",slots.stream().map(x->x.actual.artifact()).toList());
            for(Slot slot:slots){check.check();supervisor.cancelUnusedNativeReceiptSlot(slot.actual);}supervisor.settleNativeReceiptRetention(reservation,actualUnused);state=State.CLOSED;
        }catch(RuntimeException failure){holdUnknown();throw failure;}
    }
    synchronized void holdUnknown(){
        if(state==State.UNKNOWN)return;require(state!=State.CLOSED,"Known closed receipt retention cannot become a new attempt");state=State.UNKNOWN;for(Slot slot:slots)supervisor.holdNativeReceiptSlot(slot.actual);supervisor.holdNativeReceiptRetention(reservation);
    }
    private Map<String,Object> proof(Ref ref,String kind){supervisor.verifyControllerNativeProof(ref);Map<String,Object> observation=supervisor.readNativeAdmissionContent(ref);same(observation,"kind",kind);same(observation,"identity",binding.plan().identity());same(observation,"lease_id",heap.lease().leaseId());return observation;}
    private static void same(Map<String,Object> actual,String key,Object expected){require(Objects.equals(actual.get(key),expected),"Actual native receipt evidence differs: "+key);}
    private static void exact(byte[] bytes,int offset,long expected){require(read(bytes,offset).equals(BigInteger.valueOf(expected)),"Actual native receipt field differs at byte "+offset);}
    static BigInteger read(byte[] bytes,int offset){require(offset>=0&&offset<=bytes.length-8,"Actual captured receipt field extent differs");byte[] big=new byte[8];for(int i=0;i<8;i++)big[7-i]=bytes[offset+i];return new BigInteger(1,big);}
    private static long base64Length(long bytes){return Math.multiplyExact(Math.addExact(bytes,2)/3,4);}
    private static void positive(BigInteger value){require(value!=null&&value.signum()>0&&value.compareTo(MAX_U64)<=0,"Actual unsigned native receipt identity unavailable");}
    private static void require(boolean actual,String reason){if(!actual)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
