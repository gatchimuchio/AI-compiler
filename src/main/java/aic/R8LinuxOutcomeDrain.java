package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeRuntimeTablesBootstrap.ActorSeed;
import aic.R8NativeRuntimeTablesBootstrap.OutcomeRing;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Drain actual stopped native rows in sequence, acknowledging only independently retained bytes. */
final class R8LinuxOutcomeDrain {
    private static final String DIRECTORY=R8NativeActorLowering.OUTCOMES,ROW=R8NativeActorLowering.OUTCOME;
    private static final String LEDGER="LedgerDirectoryPrefix",STEP="StepOccurrenceRecord";
    private static final int STRIDE=R8NativeActorLowering.stride(ROW);
    private final R8LinuxStartupCoordinator.Local local;
    private final R8LinuxStartupCoordinator.Target target;
    private final OutcomeRing ring;
    private final Region ledger;
    private final Map<Long,ActorSeed> actors=new HashMap<>();
    private final Map<Long,Integer> slots=new HashMap<>();
    private final Map<Long,Long> sequences=new HashMap<>();
    private long retained,receipt,admitted;
    private byte[] firstDeniedRow;
    private long firstDenialDetected=-1;
    private int firstDenialReason;
    private Ref prefix,terminalEvidence;

    R8LinuxOutcomeDrain(R8LinuxStartupCoordinator.Local local,R8LinuxInstalledRuntimeTables.Material tables,R8LinuxStartupCoordinator.Target target){
        this.local=local;this.target=target;
        var admission=tables.runtime().admission();ring=admission.outcomes();ledger=local.ledger().result().admission().ledger();
        if(ring.mode()!=R8NativeRuntimeTablesBootstrap.RingMode.NEW_SHARED_RUN)throw new IllegalStateException("Existing outcome history has no independently retained prefix in this controller");
        for(var actor:admission.activeActors()){
            if(actors.put(actor.actor(),actor)!=null)throw new IllegalStateException("Duplicate admitted native actor");
            for(int i=0;i<actor.slots().size();i++)if(slots.put(actor.slots().get(i).id(),i)!=null)throw new IllegalStateException("Duplicate protected occurrence slot");
        }
    }

    int drain(R8LinuxRuntimeTransactions.LiveExitReader reader,boolean terminal)throws IOException{
        require(terminalEvidence==null,"Native outcome history already closed");
        int result=0;
        do {
            byte[] ledgerBytes=reader.read(address(ledger),R8NativeSidecars.stride(LEDGER));
            if(sidecar(ledgerBytes,LEDGER,"ledger_lock")!=0){require(!terminal,"Native ledger mutation incomplete at exit");return result;}
            byte[] header=reader.read(address(ring.directory()),R8NativeActorLowering.stride(DIRECTORY));
            long next=validateHeader(header);
            int cap=(int)Math.min(4096,local.binding().grant().profile().cap("per_file_bytes")/STRIDE);
            require(cap>0,"Outcome retention evidence extent unavailable");
            var rows=new ByteArrayOutputStream();int count=0;long batchAdmitted=0;
            Map<Long,Long> batchSequences=new HashMap<>(sequences);
            while(count<cap&&retained+count+1<next){
                long sequence=retained+count+1;
                long offset=Math.multiplyExact((sequence-1)&(ring.capacity()-1L),STRIDE);
                byte[] row=reader.read(Math.addExact(address(ring.rows()),offset),STRIDE);
                require(field(row,ROW,"sequence")==sequence,"Native outcome sequence missing or overwritten");
                long state=field(row,ROW,"evidence_state");
                if(state==1||state==2||state==4){require(!terminal,"Unresolved native outcome at exit");break;}
                long code=field(row,ROW,"outcome_code");
                if(!terminal&&code==3)break; // A trapped helper may still need this exact live row to release its packet.
                require((state==3&&(code==1||code==2||code==3||code==5))||(state==5&&code==6),"Native outcome is neither known nor proved unstarted");
                ActorSeed actor=actors.get(field(row,ROW,"actor_id"));long slotId=field(row,ROW,"occurrence_slot_id");Integer slot=slots.get(slotId);
                require(actor!=null&&slot!=null&&slot<actor.slots().size()&&actor.slots().get(slot).id()==slotId&&actor.generation()==field(row,ROW,"actor_generation")&&actor.owner().id()==field(row,ROW,"worker_id")&&actor.owner().generation()==field(row,ROW,"worker_generation"),"Native outcome owner or occurrence slot differs");
                require(field(row,ROW,"outcome_id")>0&&field(row,ROW,"semantic_site")>0&&field(row,ROW,"occurrence_charge_id")==actor.occurrences().charge()&&field(row,ROW,"ring_charge_id")==ring.rows().charge()&&field(row,ROW,"ledger_generation")==local.binding().runtime().generation(),"Native outcome physical identity differs");
                byte[] occurrence=reader.read(Math.addExact(address(actor.occurrences()),Math.multiplyExact((long)slot,R8NativeActorLowering.stride(R8NativeActorLowering.BINDING))),R8NativeActorLowering.stride(R8NativeActorLowering.BINDING));
                if(field(occurrence,R8NativeActorLowering.BINDING,"reserved_outcome_sequence")==sequence){
                    require(field(occurrence,R8NativeActorLowering.BINDING,"reserved_outcome_id")==field(row,ROW,"outcome_id"),"Native occurrence outcome identity differs");
                    if(sidecar(occurrence,STEP,"evidence_state")!=state){require(!terminal,"Native occurrence was not settled at exit");break;}
                }
                long semanticSequence=field(row,ROW,"semantic_sequence");
                require(semanticSequence==Math.addExact(batchSequences.getOrDefault(actor.actor(),0L),1),"Native actor semantic sequence omitted or repeated");
                batchSequences.put(actor.actor(),semanticSequence);
                long ordinal=field(row,ROW,"admission_ordinal");
                long selectedLimit=sidecar(ledgerBytes,LEDGER,"semantic_step_limit");
                long expectedOrdinal=Math.addExact(Math.subtractExact(selectedLimit,local.binding().stepAllowance()),Math.addExact(admitted,batchAdmitted)+1);
                require(state==5?ordinal==0:ordinal==expectedOrdinal&&ordinal<=selectedLimit,"Native outcome admission ordinal differs");
                if(state==5&&firstDeniedRow==null){
                    // The actual stopped row names the winning gate. A losing attempt may
                    // only be evidence of that earlier denial, never its source occurrence.
                    long observedGate=sidecar(ledgerBytes,LEDGER,"step_gate");
                    require(observedGate<0&&field(row,ROW,"observed_gate_word")==observedGate,"Actual first unstarted occurrence has no closed gate");
                    byte[] cell=denialCell(reader,row,observedGate);
                    require(sidecar(cell,"DenialCellRecord","owner_actor")==field(row,ROW,"actor_id")&&sidecar(cell,"DenialCellRecord","actor_generation")==field(row,ROW,"actor_generation")&&sidecar(cell,"DenialCellRecord","semantic_site")==field(row,ROW,"semantic_site")&&sidecar(cell,"DenialCellRecord","event_sequence")==field(row,ROW,"semantic_sequence"),"Actual first unstarted occurrence is not the winning denial");
                    firstDeniedRow=row.clone();firstDenialReason=(int)sidecar(cell,"DenialCellRecord","gate_reason");
                    try{firstDenialDetected=R8LinuxTime.now(true);}catch(Exception unavailable){throw new IOException("Actual first-denial boot clock unavailable",unavailable);}
                }
                if(ordinal!=0)batchAdmitted++;
                rows.writeBytes(row);count++;
            }
            if(count==0){require(!terminal||retained==next-1,"Native outcome prefix incomplete at exit");break;}
            long nextIdentity=sidecar(ledgerBytes,LEDGER,"next_identity"),last=Math.addExact(retained,count);
            require(nextIdentity>0&&nextIdentity<Long.MAX_VALUE,"Native receipt identity exhausted");
            long identityAddress=Math.addExact(address(ledger),R8NativeSidecars.fieldOffset(LEDGER,"next_identity"));
            reader.compareAndWrite(identityAddress,words(nextIdentity),words(nextIdentity+1));
            byte[] actual=rows.toByteArray();Ref raw=local.supervisor().retainNativeWitnessBytes("linux-native-outcome-prefix","application/octet-stream",actual);
            require(Arrays.equals(actual,local.supervisor().readNativeAdmissionBytes(raw)),"Retained native outcome bytes differ");
            Ref acknowledgement=local.supervisor().retainMetadata("linux-native-outcome-retention",Json.obj("kind","ACTUAL_LINUX_NATIVE_OUTCOME_PREFIX","identity",local.binding().plan().identity(),"lease_id",local.lease().leaseId(),"actual_root_birth_ref",target.root().birth().observation().wire(),"drain_authority",Long.toString(ring.drainAuthority()),"first_sequence",Long.toString(retained+1),"last_sequence",Long.toString(last),"previous_retention_ref",prefix==null?null:prefix.wire(),"receipt_id",Long.toString(nextIdentity),"actual_rows_ref",raw.wire()));
            local.supervisor().verifyControllerNativeProof(acknowledgement);
            long retentionAddress=Math.addExact(address(ring.directory()),R8NativeActorLowering.offset(DIRECTORY,"retained_through"));
            reader.compareAndWrite(retentionAddress,words(retained,receipt),words(last,nextIdentity));
            prefix=acknowledgement;retained=last;receipt=nextIdentity;admitted=Math.addExact(admitted,batchAdmitted);result=Math.addExact(result,count);sequences.clear();sequences.putAll(batchSequences);
            validateHeader(reader.read(address(ring.directory()),header.length));
        }while(terminal);
        if(terminal){
            byte[] header=reader.read(address(ring.directory()),R8NativeActorLowering.stride(DIRECTORY));
            require(validateHeader(header)==retained+1,"Native terminal outcome history incomplete");
            byte[] actualLedger=reader.read(address(ledger),R8NativeSidecars.stride(LEDGER));long gate=sidecar(actualLedger,LEDGER,"step_gate"),remaining=gate&0xffffffffL;
            require(sidecar(actualLedger,LEDGER,"ledger_lock")==0&&remaining<=local.binding().stepAllowance()&&admitted==local.binding().stepAllowance()-remaining,"Native observed steps do not reconcile to actual gate");
            Ref denial=null,deniedRow=null,denialSource=null;
            if(gate<0){
                require(firstDeniedRow!=null&&firstDenialDetected>=0,"Actual closed native gate lacks retained denial occurrence");
                byte[] cell=denialCell(reader,firstDeniedRow,gate);
                require(sidecar(cell,"DenialCellRecord","gate_reason")==firstDenialReason&&sidecar(cell,"DenialCellRecord","owner_actor")==field(firstDeniedRow,ROW,"actor_id")&&sidecar(cell,"DenialCellRecord","actor_generation")==field(firstDeniedRow,ROW,"actor_generation")&&sidecar(cell,"DenialCellRecord","semantic_site")==field(firstDeniedRow,ROW,"semantic_site")&&sidecar(cell,"DenialCellRecord","event_sequence")==field(firstDeniedRow,ROW,"semantic_sequence"),"Actual first native denial and gate winner differ");
                byte[] durable=evidenceFor(BigInteger.valueOf(field(firstDeniedRow,ROW,"outcome_id")));require(Arrays.equals(firstDeniedRow,durable),"Actual gate winner lacks matching durable outcome row");
                denial=local.supervisor().retainNativeWitnessBytes("linux-native-first-denial-cell","application/octet-stream",cell);
                deniedRow=local.supervisor().retainNativeWitnessBytes("linux-native-first-denied-row","application/octet-stream",firstDeniedRow);
                denialSource=retainDenialSource(gate,cell,denial,deniedRow);
            }else require(firstDeniedRow==null,"Unstarted step outcome has no closed native gate");
            terminalEvidence=local.supervisor().retainMetadata("linux-native-outcome-terminal",Json.obj("kind","ACTUAL_LINUX_NATIVE_OUTCOME_TERMINAL","identity",local.binding().plan().identity(),"operation_id",local.lease().operationId(),"lease_id",local.lease().leaseId(),"actual_root_birth_ref",target.root().birth().observation().wire(),"actual_retained_through",Long.toString(retained),"actual_retention_receipt_id",Long.toString(receipt),"actual_retention_ref",prefix==null?null:prefix.wire(),"actual_admitted_steps",Long.toString(admitted),"actual_remaining_steps",Long.toString(remaining),"actual_step_gate_word",Long.toUnsignedString(gate),"actual_first_denial_cell_ref",denial==null?null:denial.wire(),"actual_first_denied_row_ref",deniedRow==null?null:deniedRow.wire(),"actual_first_denial_source_ref",denialSource==null?null:denialSource.wire(),"actual_first_denial_detected_mono_ns",denialSource==null?null:Long.toString(firstDenialDetected),"actual_managed_resource_denial",resourceDenial(),"actual_complete_prefix",true));
            local.supervisor().verifyControllerNativeProof(terminalEvidence);
        }
        return result;
    }

    private byte[] denialCell(R8LinuxRuntimeTransactions.LiveExitReader reader,byte[] row,long gate)throws IOException{
        var denials=local.ledger().result().admission().denials();int encoded=(int)((gate>>>32)&0xffffffL);int stride=R8NativeSidecars.stride("DenialCellRecord");
        require(encoded>0&&encoded<=denials.capacity(),"Actual closed native gate denial ordinal differs");
        byte[] cell=reader.read(Math.addExact(address(denials.backing()),Math.multiplyExact(encoded-1L,stride)),stride);
        require(sidecar(cell,"DenialCellRecord","evidence_state")==3&&sidecar(cell,"DenialCellRecord","observed_gate_word")==gate&&field(row,ROW,"observed_gate_word")==gate&&sidecar(cell,"DenialCellRecord","slot_id")==field(row,ROW,"winner_denial_slot_id")&&sidecar(cell,"DenialCellRecord","gate_reason")==((gate>>>56)&0x7f)&&sidecar(cell,"DenialCellRecord","diagnostic_code")>0,"Actual first native denial and gate winner differ");
        return cell;
    }
    private Ref retainDenialSource(long gate,byte[] cell,Ref cellRef,Ref rowRef)throws IOException{
        var s=local.supervisor();Ref catalogRef=local.startupSources().catalog();s.verifyNativeAdmissionReference(catalogRef);Map<String,Object> catalog=s.readNativeAdmissionContent(catalogRef);
        require("NativeSemanticSiteCatalog".equals(catalog.get("kind")),"Actual denied semantic catalog differs");
        long numericSite=sidecar(cell,"DenialCellRecord","semantic_site"),diagnostic=sidecar(cell,"DenialCellRecord","diagnostic_code");
        var sites=Json.array(catalog.get("sites")).stream().map(Json::object).filter(v->R8Budget.unsigned(v.get("numeric_id"))==numericSite).toList();
        var codes=Json.array(catalog.get("diagnostics")).stream().map(Json::object).filter(v->R8Budget.unsigned(v.get("numeric_id"))==diagnostic).toList();
        require(sites.size()==1&&codes.size()==1,"Actual denied semantic site or diagnostic absent from catalog");
        var site=sites.get(0);var charges=Json.array(site.get("charges")).stream().map(Json::object).filter(c->"ORIGINAL_AIC_STEP".equals(c.get("kind"))).toList();
        require(charges.size()==1&&Boolean.TRUE.equals(charges.get(0).get("before_action"))&&site.get("source").equals(charges.get(0).get("source")),"Actual denied charge site ambiguous or not pre-effect");
        String code=Json.text(codes.get(0).get("code")),reason=R8NativeSidecars.enumValue("ENUM_GATE_REASON",BigInteger.valueOf(firstDenialReason));
        require(!resourceDenial()||"E_LIMIT".equals(code),"Actual managed denial diagnostic differs");
        if(firstDenialReason==R8ManagedMeter.GateReason.STEP_LIMIT.code)require((gate&0xffffffffL)==0,"Actual exhausted step gate retains nonzero steps");
        String sourceKind=Json.text(Json.object(site.get("source")).get("source_kind"));
        // The protected row currently carries the selected Phi site, but not its incoming edge.
        Map<String,Object> edge="PHI".equals(sourceKind)?R8GuardChannel.unknown("Actual denied Phi incoming edge is absent from the protected outcome row"):R8GuardChannel.na("Actual denied site is not a Phi occurrence");
        return s.retainMetadata("linux-native-first-denial-source",Json.obj("kind","ACTUAL_LINUX_NATIVE_FIRST_DENIAL_SOURCE","identity",local.binding().plan().identity(),"operation_id",local.lease().operationId(),"lease_id",local.lease().leaseId(),"actual_root_birth_ref",target.root().birth().observation().wire(),"actual_retention_ref",prefix.wire(),"actual_denial_cell_ref",cellRef.wire(),"actual_denied_row_ref",rowRef.wire(),"actual_semantic_site_catalog_ref",catalogRef.wire(),"actual_semantic_site",site,"actual_gate_reason",reason,"actual_diagnostic_code",code,"actual_gate_word",Long.toUnsignedString(gate),"actual_outcome_sequence",Long.toString(field(firstDeniedRow,ROW,"sequence")),"actual_denial_winner",Long.toString(sidecar(cell,"DenialCellRecord","slot_id")),"actual_source_actor_generation",Long.toString(field(firstDeniedRow,ROW,"actor_generation")),"actual_detected_mono_ns",Long.toString(firstDenialDetected),"actual_clock","CLOCK_BOOTTIME","actual_site_id",Json.text(charges.get(0).get("charge_site_id")),"actual_actor_id",Long.toString(field(firstDeniedRow,ROW,"actor_id")),"actual_admission_ordinal",Long.toString(field(firstDeniedRow,ROW,"admission_ordinal")),"actual_thread_order_seq",Long.toString(field(firstDeniedRow,ROW,"semantic_sequence")),"actual_remaining_before",Long.toString(gate&0xffffffffL),"actual_remaining_after",Long.toString(gate&0xffffffffL),"actual_edge_id",edge,"actual_denial_resource",resourceDenial()));
    }
    boolean resourceDenial(){return firstDeniedRow!=null&&List.of(R8ManagedMeter.GateReason.STEP_LIMIT.code,R8ManagedMeter.GateReason.CPU_LIMIT.code,R8ManagedMeter.GateReason.RSS_LIMIT.code,R8ManagedMeter.GateReason.HEAP_LIMIT.code,R8ManagedMeter.GateReason.THREAD_LIMIT.code).contains(firstDenialReason);}
    long denialDetectedMonoNs(){return firstDenialDetected;}

    Ref terminalEvidence(){if(terminalEvidence==null)throw new IllegalStateException("Actual terminal native outcome prefix unavailable");return terminalEvidence;}
    byte[] evidenceFor(BigInteger id)throws IOException{
        if(id.signum()<=0||id.bitLength()>63)return null;
        Ref current=prefix;long expectedLast=retained;
        while(current!=null){
            local.supervisor().verifyControllerNativeProof(current);Map<String,Object> proof=local.supervisor().readNativeAdmissionContent(current);
            require("ACTUAL_LINUX_NATIVE_OUTCOME_PREFIX".equals(proof.get("kind"))&&local.lease().leaseId().equals(proof.get("lease_id")),"Native outcome retention chain ownership differs");
            long first=Long.parseLong((String)proof.get("first_sequence")),last=Long.parseLong((String)proof.get("last_sequence"));
            require(last==expectedLast&&first>0&&first<=last,"Native outcome retention chain discontinuity");
            Ref raw=Ref.read(proof.get("actual_rows_ref"));byte[] bytes=local.supervisor().readNativeAdmissionBytes(raw);
            require(bytes.length==Math.multiplyExact(last-first+1,STRIDE),"Retained native outcome extent differs");
            for(int offset=0;offset<bytes.length;offset+=STRIDE){byte[] row=Arrays.copyOfRange(bytes,offset,offset+STRIDE);if(field(row,ROW,"outcome_id")==id.longValueExact())return row;}
            expectedLast=first-1;current=proof.get("previous_retention_ref")==null?null:Ref.read(proof.get("previous_retention_ref"));
        }
        require(expectedLast==0,"Native outcome retention chain truncated");return null;
    }
    private long validateHeader(byte[] h)throws IOException{
        var run=local.binding().runtime();
        require(field(h,DIRECTORY,"magic")==ByteBuffer.wrap(new byte[]{65,73,67,79,85,84,49,0}).order(ByteOrder.LITTLE_ENDIAN).getLong()&&field(h,DIRECTORY,"version")==1&&field(h,DIRECTORY,"header_bytes")==h.length&&field(h,DIRECTORY,"runtime_instance")==run.runtimeInstance()&&field(h,DIRECTORY,"run_ledger_identity")==run.ledgerId()&&field(h,DIRECTORY,"ledger_generation")==run.generation()&&field(h,DIRECTORY,"authority_id")==run.authorityId(),"Native outcome root identity differs");
        require(field(h,DIRECTORY,"base")==address(ring.rows())&&field(h,DIRECTORY,"extent")==ring.rows().bytes()&&field(h,DIRECTORY,"capacity")==ring.capacity()&&field(h,DIRECTORY,"charge_id")==ring.rows().charge()&&field(h,DIRECTORY,"drain_authority_id")==ring.drainAuthority(),"Native outcome root geometry differs");
        long next=field(h,DIRECTORY,"next_sequence");require(next>retained&&next-retained-1<=ring.capacity()&&field(h,DIRECTORY,"retained_through")==retained&&field(h,DIRECTORY,"retention_receipt_id")==receipt,"Native outcome retention boundary differs");return next;
    }
    private static long address(Region region){return region.address().longValueExact();}
    private static long field(byte[] bytes,String kind,String name){return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getLong(Math.toIntExact(R8NativeActorLowering.offset(kind,name)));}
    private static long sidecar(byte[] bytes,String kind,String name){return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getLong(R8NativeSidecars.fieldOffset(kind,name));}
    private static byte[] words(long... values){ByteBuffer b=ByteBuffer.allocate(values.length*8).order(ByteOrder.LITTLE_ENDIAN);for(long value:values)b.putLong(value);return b.array();}
    private static void require(boolean value,String reason)throws IOException{if(!value)throw new IOException(reason);}
}
