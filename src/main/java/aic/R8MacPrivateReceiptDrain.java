package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeReceiptRetention.*;
import aic.R8NativeLedgerBootstrap.Region;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

/** Actual stopped Darwin private-call ticket drain. Only durable one-shot ACK words are published. */
final class R8MacPrivateReceiptDrain {
    private final R8MacStartupCoordinator.Local local;
    private final R8MacInstalledRuntimeTables.Material tables;
    private final R8MacStartupCoordinator.Target target;
    private final R8MacOutcomeDrain outcomes;
    private final R8GuardSupervisor supervisor;
    private R8SymbolJson.Checkpoint check;
    private final R8NativeReceiptBootstrap.TargetGrant grant;
    private final Map<String,Object> targetProof;
    private final List<Map<String,Object>> reservedSlots;
    private final Set<String> attemptedSlots=new HashSet<>();
    private final Map<Ticket,Ack> acknowledgements=new LinkedHashMap<>();
    private boolean terminalFinished;
    private static final int ROW=Math.toIntExact(R8NativePrivateReceipts.recordBytes(1)),PHASE_HEADER=R8WindowsPrivatePhaseCapture.HEADER,PHASE_ROW=R8WindowsPrivatePhaseCapture.ROW;

    R8MacPrivateReceiptDrain(R8MacStartupCoordinator.Local local,R8MacInstalledRuntimeTables.Material tables,R8MacStartupCoordinator.Target target,R8MacOutcomeDrain outcomes,R8NativeReceiptBootstrap.TargetGrant actualGrant){
        this.local=local;this.tables=tables;this.target=target;this.outcomes=outcomes;supervisor=local.supervisor();grant=Objects.requireNonNull(actualGrant);supervisor.verifyControllerNativeProof(grant.observed());
        require(grant.prepared().equals(tables.receiptPrepared())&&grant.worker().equals(target.local().plan().workers().get(0).worker()),"Actual Darwin receipt drain grant differs from installed worker");targetProof=supervisor.readNativeAdmissionContent(grant.observed());
        reservedSlots=Json.array(supervisor.readNativeAdmissionContent(tables.retention().reservation()).get("actual_reserved_evidence_slots")).stream().map(Json::object).toList();require(!reservedSlots.isEmpty(),"Actual Darwin durable receipt slots unavailable");
    }
    private static BigInteger w(byte[] b,int offset){return R8NativeReceiptRetention.read(b,offset);}
    private static long n(byte[] b,int offset){return w(b,offset).longValueExact();}
    private static BigInteger payload(byte[] b,int i){return w(b,144+8*i);}
    private static void same(byte[] a,int x,byte[] b,int y){require(w(a,x).equals(w(b,y)),"Actual private-call identity or observation differs");}
    private static void exact(byte[] b,int at,long expected){require(w(b,at).equals(BigInteger.valueOf(expected)),"Actual private-call geometry or observation differs");}
    private static void require(boolean ok,String reason){if(!ok)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static boolean zero(byte[] b){for(byte v:b)if(v!=0)return false;return true;}
    private static byte[] le(BigInteger x){return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(x.longValueExact()).array();}
    private static byte[] at(byte[] b,int start,int count){return Arrays.copyOfRange(b,start,Math.addExact(start,count));}
    void holdUnknown(){tables.retention().holdUnknown();}
    private byte[] read(R8MacGuard.NativeRootGate.LiveReader reader,long address,long bytes)throws IOException{
        require(address>0&&bytes>0&&bytes<=local.binding().grant().profile().cap("artifact_bytes")&&bytes<Integer.MAX_VALUE,"Actual private-call protected extent unavailable");byte[] result=new byte[Math.toIntExact(bytes)];
        for(int i=0;i<result.length;){check.check();int num=Math.min(65536,result.length-i);byte[] part=reader.read(Math.addExact(address,i),num);require(part.length==num,"Actual private-call protected read incomplete");System.arraycopy(part,0,result,i,num);i+=num;}return result;
    }
    private byte[] read(R8MacGuard.NativeRootGate.LiveReader reader,Region region)throws IOException{return read(reader,region.address().longValueExact(),region.bytes());}
    private boolean idle(R8MacGuard.NativeRootGate.LiveReader reader,byte[] root)throws IOException{
        long mem=tables.memory().publication().directoryAddress().longValueExact(),ledger=local.ledger().result().publication().ledgerAddress().longValueExact();
        return zero(reader.read(Math.addExact(mem,R8NativeSidecars.fieldOffset("MemoryDirectoryPrefix","directory_lock")),4))&&zero(reader.read(Math.addExact(ledger,72),4))&&zero(reader.read(Math.addExact(n(root,80),112),8));
    }
    private Map<BigInteger,byte[]> events(R8MacGuard.NativeRootGate.LiveReader reader,byte[] root)throws IOException{
        long start=n(root,104),used=n(root,160),extent=Math.multiplyExact(used,R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES);require(used<=n(root,112),"Actual protected memory event usage overflow");
        require(local.runtimeBackings().regions().stream().anyMatch(r->r.charge()==n(root,120)&&start>=r.address().longValueExact()&&start-r.address().longValueExact()<=r.bytes()&&extent<=r.bytes()-(start-r.address().longValueExact())),"Actual private receipt memory event backing not admitted");
        Map<BigInteger,byte[]> result=new LinkedHashMap<>();if(used==0)return result;
        byte[] bytes=read(reader,start,extent);for(int i=0;i<bytes.length;i+=R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES){byte[] event=at(bytes,i,R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES);if(n(event,80)!=R8NativeOperationEvents.KNOWN)continue;require(w(event,0).signum()>0&&result.putIfAbsent(w(event,0),event)==null,"Actual known memory event identity repeated");same(event,16,root,24);same(event,24,root,40);same(event,88,root,120);}
        return result;
    }
    int drain(R8MacGuard.NativeRootGate.LiveReader reader,boolean terminal,R8SymbolJson.Checkpoint checkpoint)throws IOException{
        check=checkpoint;
        var p=grant.prepared();byte[] root=read(reader,tables.runtime().admission().guard().backing());if(!idle(reader,root)){require(!terminal,"Actual protected gate still owned at kernel exit");return 0;}
        long directoryAddress=grant.directory().longValueExact(),recordsAddress=grant.records().longValueExact(),logAddress=grant.retention().longValueExact();
        byte[] directory=read(reader,directoryAddress,p.directory().bytes());if(zero(directory))return 0;
        exact(directory,56,p.directoryIdentity());exact(directory,80,p.tableIdentity());exact(directory,88,1);exact(directory,104,recordsAddress);exact(directory,112,p.capacity());exact(directory,120,ROW);exact(directory,128,p.records().bytes());exact(directory,136,p.records().allocation().charge());
        byte[] rows=read(reader,recordsAddress,p.records().bytes());List<Integer> pending=new ArrayList<>();
        for(int offset=0;offset<rows.length;offset+=ROW){byte[] row=at(rows,offset,ROW);if(zero(row))continue;long phase=n(row,16);if(phase!=21&&phase!=22){require(!terminal,"Actual private-call row remains unresolved at kernel exit");continue;}Ticket ticket=new Ticket(w(row,0),w(row,8));if(w(row,1040).signum()!=0){Ack old=acknowledgements.get(ticket);require(old!=null&&old.identity().equals(w(row,1040)),"Actual private ticket acknowledgement unrecognized");continue;}pending.add(offset);}
        if(pending.isEmpty())return 0;
        byte[] log=read(reader,logAddress,p.retention().bytes());byte[] header=at(log,0,PHASE_HEADER);exact(header,88,2);long used=n(header,80);require(used>=0&&used<=(log.length-PHASE_HEADER)/PHASE_ROW,"Actual phase retention extent differs");
        Map<BigInteger,R8WindowsPrivatePhaseCapture.Group> groups=new LinkedHashMap<>();for(int i=0;i<used;){int pos=PHASE_HEADER+i*PHASE_ROW;if(n(log,pos+8)!=4){i++;continue;}require(i+R8WindowsPrivatePhaseCapture.GROUP_ROWS<=used,"Actual pre-effect reservation group incomplete");byte[] group=at(log,pos,R8WindowsPrivatePhaseCapture.GROUP_BYTES);require(groups.putIfAbsent(w(group,72),new R8WindowsPrivatePhaseCapture.Group(i,header,group))==null,"Actual duplicate reserved ticket group");i+=R8WindowsPrivatePhaseCapture.GROUP_ROWS;}
        var evidence=events(reader,root);int drained=0;
        for(int offset:pending){
            check.check();byte[] row=at(rows,offset,ROW);Ticket ticket=new Ticket(w(row,0),w(row,8));var group=groups.get(ticket.identity());require(group!=null,"Actual complete pre-effect ticket group absent");
            Map<String,Observation> facts=R8WindowsPrivatePhaseCapture.observations(group,row,ticket,grant,targetProof);long address=n(row,216);var pinned=reader.planSource(address);byte[] plan=pinned.bytes();Map<String,Object> planSource=pinned.source();
            for(var required:R8NativeReceiptRetention.requiredEvidence(row).entrySet())if(!facts.containsKey(required.getKey()))facts.put(required.getKey(),resolve(required.getKey(),required.getValue(),row,evidence,group));
            var reread=reader.planSource(address);require(planSource.equals(reread.source())&&idle(reader,root)&&Arrays.equals(root,read(reader,tables.runtime().admission().guard().backing()))&&Arrays.equals(directory,read(reader,directoryAddress,directory.length))&&Arrays.equals(row,read(reader,recordsAddress+offset,ROW))&&Arrays.equals(log,read(reader,logAddress,log.length))&&Arrays.equals(plan,reread.bytes()),"Actual stopped private receipt or immutable source changed");
            Ref groupProof=supervisor.retainMetadata("darwin-private-call-pre-effect-group",Json.obj("kind","ACTUAL_DARWIN_PRIVATE_CALL_PRE_EFFECT_GROUP","identity",local.binding().plan().identity(),"lease_id",local.lease().leaseId(),"target_grant_ref",grant.observed().wire(),"ticket_id",ticket.identity().toString(),"row_generation",ticket.generation().toString(),"frame_resource_reservation",w(row,256).toString(),"actual_group_ordinal",Long.toString(group.ordinal()),"actual_group_sha256",Archive.sha256(group.bytes()),"actual_group_head",w(group.bytes(),0).toString(),"actual_pre_effect_reservation_observed",true));
            var reserved=reservedSlots.stream().filter(s->!attemptedSlots.contains(Json.text(s.get("slot_artifact_id")))).findFirst().orElseThrow(()->new AicException("E_RESOURCE_LIMIT","Actual Darwin private-call durable slots exhausted"));
            String slot=Json.text(reserved.get("slot_artifact_id"));long acknowledgement=R8Budget.unsigned(reserved.get("acknowledgement_id"));require(attemptedSlots.add(slot)&&!acknowledgements.containsKey(ticket),"Actual Darwin durable ticket reservation repeated");
            Ref retentionReservation=tables.retention().reservation(),admission=grant.actualRetention();Ref ticketReservation=supervisor.retainMetadata("darwin-native-private-ticket-reservation",Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_TICKET_EVIDENCE_RESERVATION","identity",local.binding().plan().identity(),"lease_id",local.lease().leaseId(),"retention_reservation_ref",retentionReservation.wire(),"target_grant_ref",grant.observed().wire(),"slot_artifact_id",slot,"ticket_id",ticket.identity().toString(),"row_generation",ticket.generation().toString(),"frame_resource_reservation",w(row,256).toString(),"actual_pre_effect_group_ref",groupProof.wire(),"actual_before_effect_reservation_observed",true));
            Ack ack=tables.retention().drain(ticket,slot,ticketReservation,(actualGrant,actualTicket,actualReservation,actualSlot,maxBytes,maxRecords,actualCheck)->capture(ticket,offset,directory,row,plan,planSource,facts,retentionReservation,admission,ticketReservation,slot,acknowledgement));
            long at=Math.addExact(recordsAddress,offset);require(Arrays.equals(row,read(reader,at,ROW)),"Actual terminal row changed before ACK");
            reader.compareAndWrite(Math.addExact(at,1040),new byte[8],le(ack.identity()));byte[] acknowledged=row.clone();System.arraycopy(le(ack.identity()),0,acknowledged,1040,8);
            require(Arrays.equals(acknowledged,read(reader,at,ROW)),"Actual private-call durable ACK readback differs");acknowledgements.put(ticket,ack);
            supervisor.retainMetadata("darwin-private-call-acknowledgement",Json.obj("kind","ACTUAL_DARWIN_PRIVATE_CALL_ACKNOWLEDGEMENT_PUBLISHED","identity",local.binding().plan().identity(),"lease_id",local.lease().leaseId(),"target_grant_ref",grant.observed().wire(),"actual_acknowledgement",ack.wire(),"actual_row_address",Long.toString(at),"actual_acknowledged_row_sha256",Archive.sha256(acknowledged),"actual_durable_acknowledgement_readback",true));drained++;
        }
        return drained;
    }
    Ref finishAtTerminal(R8MacGuard.NativeRootGate.LiveReader reader,Ref terminalBoundary,Ref terminalCapture,R8SymbolJson.Checkpoint checkpoint)throws IOException{
        require(!terminalFinished,"Actual Darwin private receipt terminal closure repeated");terminalFinished=true;check=checkpoint;
        try{
            var prepared=grant.prepared();byte[] directory=read(reader,grant.directory().longValueExact(),prepared.directory().bytes());
            byte[] rows=read(reader,grant.records().longValueExact(),prepared.records().bytes());byte[] phase=read(reader,grant.retention().longValueExact(),prepared.retention().bytes());
            Ref closure=tables.retention().finishDarwinQuiescent(terminalBoundary,terminalCapture,directory,rows,phase);
            supervisor.verifyControllerNativeProof(closure);Map<String,Object> proof=supervisor.readNativeAdmissionContent(closure);
            require("ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_CLOSURE".equals(proof.get("kind"))&&terminalBoundary.wire().equals(proof.get("actual_terminal_boundary_ref"))
                    &&terminalCapture.wire().equals(proof.get("actual_terminal_backing_capture_ref"))&&Boolean.TRUE.equals(proof.get("actual_receipts_closed")),
                    "Actual Darwin private receipt terminal closure differs");
            return closure;
        }catch(IOException|RuntimeException failure){
            try{holdUnknown();}catch(RuntimeException hold){failure.addSuppressed(hold);}
            if(failure instanceof IOException io)throw io;
            throw new IOException("Actual Darwin private receipt terminal closure unavailable",failure);
        }
    }
    private Capture capture(Ticket ticket,int offset,byte[] directory,byte[] row,byte[] plan,Map<String,Object> planSource,Map<String,Observation> facts,Ref reservation,Ref admission,Ref ticketReservation,String slot,long ackId){
        var p=grant.prepared();String identity=ticket.identity().toString(),generation=ticket.generation().toString(),ordinal=Integer.toString(offset/ROW),rowHash=Archive.sha256(row),ack=Long.toString(ackId);
        Map<String,Object> bound=new LinkedHashMap<>(planSource);bound.putAll(Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_IMMUTABLE_PLAN_BINDING","identity",local.binding().plan().identity(),"lease_id",local.lease().leaseId(),"ticket_id",identity,"row_generation",generation,"target_grant_ref",grant.observed().wire(),"actual_immutable_call_plan_address",w(row,216).toString(),"actual_target_sha256",Archive.sha256(plan),"actual_target_bytes_observed",true));Ref planProof=supervisor.retainMetadata("darwin-private-call-plan-binding",bound);
        Ref tableProof=supervisor.retainMetadata("darwin-private-call-table-publication",Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_TABLE_PUBLICATION","identity",local.binding().plan().identity(),"lease_id",local.lease().leaseId(),"target_grant_ref",grant.observed().wire(),"directory_identity",Long.toString(p.directoryIdentity()),"record_table_identity",Long.toString(p.tableIdentity()),"record_table_generation","1","records_base",grant.records().toString(),"records_capacity",Long.toString(p.capacity()),"records_extent",Long.toString(p.records().bytes()),"records_charge",Long.toString(p.records().allocation().charge()),"actual_directory_sha256",Archive.sha256(directory),"actual_records_mapping_ref",tables.receiptMappings().get(R8NativeReceiptBootstrap.Role.RECORDS).observed().wire()));
        Ref ackProof=supervisor.retainMetadata("darwin-private-call-ack-reservation",Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_ACKNOWLEDGEMENT_RESERVATION","identity",local.binding().plan().identity(),"lease_id",local.lease().leaseId(),"retention_reservation_ref",reservation.wire(),"slot_artifact_id",slot,"ticket_evidence_reservation_ref",ticketReservation.wire(),"ticket_id",identity,"row_generation",generation,"row_sha256",rowHash,"acknowledgement_id",ack,"actual_slot_reserved_before_target",true,"actual_one_shot_reservation_observed",true));
        List<Observation> ordered=facts.values().stream().sorted(Comparator.comparing(Observation::field)).toList();
        Ref proof=supervisor.retainMetadata("darwin-private-call-coherent-capture",Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_COHERENT_CAPTURE","identity",local.binding().plan().identity(),"lease_id",local.lease().leaseId(),"retention_reservation_ref",reservation.wire(),"retention_admission_ref",admission.wire(),"target_grant_ref",grant.observed().wire(),"actual_ticket_evidence_reservation_ref",ticketReservation.wire(),"actual_acknowledgement_reservation_ref",ackProof.wire(),"actual_table_publication_ref",tableProof.wire(),"actual_immutable_plan_binding_ref",planProof.wire(),"slot_artifact_id",slot,"ticket_id",identity,"row_generation",generation,"acknowledgement_id",ack,"row_ordinal",ordinal,"directory_identity",Long.toString(p.directoryIdentity()),"memory_domain_generation",Long.toString(grant.memoryGeneration()),"record_table_identity",Long.toString(p.tableIdentity()),"record_table_generation","1","actual_row_address",grant.records().add(BigInteger.valueOf(offset)).toString(),"records_charge",Long.toString(p.records().allocation().charge()),"worker_id",w(row,24).toString(),"worker_generation",w(row,32).toString(),"actor_id",w(row,40).toString(),"actor_generation",w(row,48).toString(),"directory_sha256",Archive.sha256(directory),"row_sha256",rowHash,"call_plan_sha256",Archive.sha256(plan),"actual_coherent_protected_capture",true,"actual_observation_population",ordered.stream().map(Observation::descriptor).toList()));
        return new Capture(proof,offset/ROW,BigInteger.valueOf(ackId),directory,row,plan,ordered);
    }
    private byte[] event(Map<BigInteger,byte[]> events,BigInteger identity,long kind,byte[] row){
        byte[] result=events.get(identity);require(result!=null&&n(result,72)==kind,"Actual typed private-call event absent: "+kind);same(result,40,row,40);same(result,48,row,48);same(result,128,row,24);same(result,136,row,32);return result;
    }
    private Observation resolve(String field,BigInteger id,byte[] row,Map<BigInteger,byte[]> events,R8WindowsPrivatePhaseCapture.Group group)throws IOException{
        long sourceKind=n(row,136);boolean semantic=sourceKind==R8NativePrivateReceipts.sourceCode(R8NativePrivateReceipts.SourceKind.SEMANTIC_CALL);
        byte[] admission=event(events,w(row,semantic?184:152),semantic?14:17,row);for(int i=0;i<4;i++)require(payload(admission,i).equals(w(row,new int[]{0,256,216,264}[i])),"Actual native call admission payload differs");
        require(payload(admission,3).equals(BigInteger.valueOf(tables.stackGrant()))&&payload(admission,4).equals(BigInteger.valueOf(tables.stackObservation()))&&payload(admission,5).compareTo(payload(admission,6))>=0&&payload(admission,5).compareTo(payload(admission,6).add(payload(admission,7)))<=0&&payload(admission,8).signum()>0,"Actual physical stack grant differs");
        same(admission,104,row,80);if(semantic){same(admission,32,row,152);same(admission,56,row,168);same(admission,64,row,176);same(admission,112,row,160);same(admission,120,row,56);require(payload(admission,9).equals(w(row,128)),"Actual native parent ticket differs");}else {same(admission,32,row,184);same(admission,8,row,144);require(payload(admission,9).equals(w(row,136)),"Actual native adapter source differs");}
        byte[] bytes;
        switch(field){
            case "source_authority"->{require(semantic?id.equals(BigInteger.valueOf(local.binding().runtime().authorityId())):id.equals(w(admission,8)),"Actual private source authority differs");bytes=admission;}
            case "source_observation"->{if(semantic)bytes=admission;else{long kind=sourceKind==R8NativePrivateReceipts.sourceCode(R8NativePrivateReceipts.SourceKind.ADMITTED_STARTUP_ENTRY)?100:sourceKind==R8NativePrivateReceipts.sourceCode(R8NativePrivateReceipts.SourceKind.ADMITTED_NATIVE_EXPORT)?110:sourceKind==R8NativePrivateReceipts.sourceCode(R8NativePrivateReceipts.SourceKind.ADMITTED_MODULE_LIFECYCLE)?30:0;require(kind>0,"Actual protected adapter source kind unsupported");bytes=event(events,id,kind,row);same(bytes,104,row,80);require(payload(bytes,kind==100?1:kind==110?0:3).equals(w(row,216)),"Actual protected adapter source CallPlan differs");}}
            case "frame_resource_reservation"->{require(id.equals(payload(admission,1))&&id.equals(w(group.bytes(),80)),"Actual pre-effect frame reservation differs");bytes=admission;}
            case "physical_stack_grant"->{require(id.equals(payload(admission,3)),"Actual protected stack grant differs");bytes=admission;}
            case "cleanup_plan","continuation_plan"->{bytes=event(events,id,field.equals("cleanup_plan")?15:16,row);for(int i=0;i<4;i++)require(payload(bytes,i).equals(w(row,new int[]{0,256,216,192}[i])),"Actual immutable callee-plan binding differs");require(payload(bytes,4).signum()>0&&!zero(at(bytes,184,32)),"Actual immutable callee-plan digest or length absent");}
            case "cleanup_terminal"->{bytes=event(events,id,12,row);require(payload(bytes,0).equals(w(row,104))&&payload(bytes,2).equals(w(row,120)),"Actual cleanup scope or lifetime differs");}
            case "scope_retirement"->{bytes=event(events,id,9,row);for(int i=0;i<3;i++)require(payload(bytes,i).equals(w(row,104+8*i)),"Actual retired recipient scope differs");require(payload(bytes,4).equals(w(row,928)),"Actual retirement cleanup observation differs");}
            case "callee_terminal","terminal_origin"->{bytes=outcomes.evidenceFor(id);require(bytes!=null,"Actual retained semantic outcome unavailable for "+field);}
            case "caller_reconciliation"->{bytes=event(events,id,18,row);require(payload(bytes,0).equals(w(row,0))&&payload(bytes,1).equals(w(row,256))&&payload(bytes,2).equals(w(row,952))&&payload(bytes,3).equals(w(row,944))&&payload(bytes,4).equals(w(row,1112)),"Actual adapter reconciliation ticket or terminal differs");}
            default->{bytes=roleEvidence(field,id,row,events);}
        }
        return new Observation(field,id,"application/octet-stream",bytes);
    }
    private byte[] roleEvidence(String field,BigInteger id,byte[] row,Map<BigInteger,byte[]> events){
        List<String> roles=List.of("argument_frame","argument_bitmap","result_frame","result_bitmap");
        for(int role=0;role<roles.size();role++){String name=roles.get(role);int at=296+role*136;
            if(field.equals(name+".exclusive_frame_reservation")||field.equals(name+".admission_observation")){
                byte[] bytes=event(events,w(row,at+128),7,row);same(bytes,8,row,at+120);int[] offsets={8,16,24,32,40,64,88};for(int i=0;i<offsets.length;i++)require(payload(bytes,i).equals(w(row,at+offsets[i])),"Actual frame allocation geometry differs");require(payload(bytes,7).equals(BigInteger.valueOf(role+1L))&&payload(bytes,8).equals(w(row,256))&&payload(bytes,9).equals(w(row,216)),"Actual frame allocation role or ticket differs");return bytes;
            }
            if(field.equals(name+"_release")){byte[] bytes=event(events,id,8,row);int[] offsets={8,16,120,128,24,32,104};for(int i=0;i<offsets.length;i++)require(payload(bytes,i).equals(w(row,at+offsets[i])),"Actual private backing release differs");return bytes;}
        }
        throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual independent private receipt observation unavailable: "+field);
    }
}
