package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeOperationGuardRoot.ReceiptGrant;
import aic.R8NativePrivateReceipts.*;
import aic.R8NativeProtectedCalls.PhaseEvidence;
import java.util.*;
import static aic.R8NativeGuardLowering.*;
import static aic.R8NativePrivateReceipts.*;

/** Ticket-owned observations in the actual precharged process retention mapping. All protected
 * writes use the existing directory gate; no identity or evidence extent is allocated during a phase. */
final class R8NativePrivatePhaseRetention {
    private static final long HEADER=96, ROW=120, TICKET_ROWS=96, FIRST_EVENT=3;
    private static final long TICKET=4,SOURCE=5,BINDING=6,PHASE=7,ENTRY=8,RELEASE=9,HOLD=10,FACTS=11;
    private static final long PENDING=1,KNOWN=2;
    private static final int PAIRS=5;
    private static final String DEPTH="FrameDepthRecord";
    static long ticketBytes(){return TICKET_ROWS*ROW;}
    private R8NativePrivatePhaseRetention(){}

    private static Reg at(R8WordBuilder b,Reg base,Reg index,Label bad){return checkedAdd(b,base,checkedMultiply(b,index,ROW,bad),bad);}
    private static Reg at(R8WordBuilder b,Reg base,long index,Label bad){return at(b,base,b.literal(index),bad);}
    private static Reg first(R8WordBuilder b,ReceiptGrant grant,Label bad){return checkedAdd(b,grant.retention(),b.literal(HEADER),bad);}
    private static void zeroRow(R8WordBuilder b,Reg row,Label bad){for(long off=0;off<ROW;off+=8)constant(b,loadWord(b,row,off),0,bad);}
    private static void words(R8WordBuilder b,Reg address,List<Reg> words){for(int i=0;i<words.size();i++)b.storeWord(address,i*8L,words.get(i));}
    private static void owner(R8WordBuilder b,Root root,ReceiptGrant grant,Reg row,Label bad){
        equal(b,loadWord(b,row,24),root.worker(),bad);equal(b,loadWord(b,row,32),root.workerGeneration(),bad);
        equal(b,loadWord(b,row,40),root.actor(),bad);equal(b,loadWord(b,row,48),root.actorGeneration(),bad);equal(b,loadWord(b,row,56),grant.directory().identity(),bad);
        equal(b,loadWord(b,row,96),grant.directory().admissionObservation(),bad);
    }

    /** Claim complete actual log, identity range and an unrecycled receipt slot before frame backing. */
    static Reg reserve(R8WordBuilder b,NativeContext context,Root root,ReceiptGrant grant,
                       R8NativePrivateFrameStorage.CallIdentity identity,Reg sourceObservation,
                       R8NativeArenaAllocator.IdentityRange identities,Label refused){
        return reserve(b,context,root,grant,identity,sourceObservation,SourceKind.SEMANTIC_CALL,null,identities,refused);
    }
    static Reg reserveAdapter(R8WordBuilder b,NativeContext context,Root root,ReceiptGrant grant,
                               R8NativePrivateFrameStorage.CallIdentity identity,Reg sourceObservation,SourceKind kind,Reg adapterSite,
                               R8NativeArenaAllocator.IdentityRange identities,Label refused){
        if(kind==SourceKind.SEMANTIC_CALL)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Typed root adapter source required");
        return reserve(b,context,root,grant,identity,sourceObservation,kind,adapterSite,identities,refused);
    }
    private static Reg reserve(R8WordBuilder b,NativeContext context,Root root,ReceiptGrant grant,
                               R8NativePrivateFrameStorage.CallIdentity identity,Reg sourceObservation,SourceKind kind,Reg adapterSite,
                               R8NativeArenaAllocator.IdentityRange identities,Label refused){
        Reg pre=identities.block(b,b.literal(TICKET_ROWS),refused);nonzero(b,pre,refused);nonzero(b,sourceObservation,refused);
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("private-ticket-retention-refused"),ready=b.label("private-ticket-retention-reserved");acquire(b,gate);
        R8InstalledPrivateFrames.header(b,root,grant,bad);constant(b,loadWord(b,grant.retention(),88),KNOWN,bad);
        Reg slot,sequence,ordinal,site,parentDepth,scope;
        if(kind==SourceKind.SEMANTIC_CALL){
            var source=R8NativeActorLowering.currentIdentity(b,context,bad);equal(b,source.workerId(),root.worker(),bad);equal(b,source.workerGeneration(),root.workerGeneration(),bad);
            equal(b,source.actorId(),root.actor(),bad);equal(b,source.actorGeneration(),root.actorGeneration(),bad);
            Reg occurrence=R8NativeActorLowering.privateFrameOccurrence(b,context,source.frameDepth(),bad);site=field(b,occurrence,"StepOccurrenceRecord","semantic_site");nonzero(b,site,bad);
            equal(b,source.frameSlot(),field(b,occurrence,"StepOccurrenceRecord","slot_id"),bad);
            slot=source.frameSlot();sequence=source.occurrenceSequence();ordinal=source.admissionOrdinal();parentDepth=source.frameDepth();scope=source.actorScope();
        }else{
            var rows=R8NativeActorLowering.privateFrameRows(b,context,bad);scope=rows.activeScope();parentDepth=field(b,rows.depthRow(),DEPTH,"current_depth");
            constant(b,parentDepth,0,bad);constant(b,field(b,rows.depthRow(),DEPTH,"reserved_depth"),0,bad);constant(b,field(b,rows.depthRow(),DEPTH,"unknown_hold"),0,bad);
            slot=sequence=ordinal=b.literal(0);site=Objects.requireNonNull(adapterSite);nonzero(b,site,bad);
            R8NativeAdapterReceiptAdmission.verifiedAdmissionLocked(b,root,context,kind,sourceObservation,site,identity.ticket(),identity.resourceReservation(),scope,bad);
        }
        Reg used=loadWord(b,grant.retention(),80),cursor=b.literal(0),claimed=b.literal(0),base=first(b,grant,bad);
        Label scan=b.label("private-ticket-capacity-scan"),single=b.label("private-ticket-startup-row"),next=b.label("private-ticket-capacity-next"),done=b.label("private-ticket-capacity-known");b.mark(scan);
        b.branchZero(ult(b,cursor,used),done);Reg candidate=at(b,base,cursor,bad);b.branchZero(eq(b,loadWord(b,candidate,8),b.literal(TICKET)),single);
        nonzero(b,loadWord(b,candidate,0),bad);require(b,not(b,eq(b,loadWord(b,candidate,72),identity.ticket())),bad);
        atMost(b,checkedAdd(b,cursor,b.literal(TICKET_ROWS),bad),used,bad);b.move(claimed,add(b,claimed,b.literal(1)));b.move(cursor,add(b,cursor,b.literal(TICKET_ROWS)));b.jump(next);
        b.mark(single);b.move(cursor,add(b,cursor,b.literal(1)));b.mark(next);b.jump(scan);b.mark(done);
        require(b,ult(b,claimed,grant.slots()),bad);require(b,ult(b,claimed,grant.directory().capacity()),bad);
        Reg after=checkedAdd(b,used,b.literal(TICKET_ROWS),bad);atMost(b,checkedAdd(b,b.literal(HEADER),checkedMultiply(b,checkedAdd(b,after,b.literal(1),bad),ROW,bad),bad),grant.retentionBytes(),bad);
        Reg group=at(b,base,used,bad),i=b.literal(0);Label zeroScan=b.label("private-ticket-fresh-retention"),zeroReady=b.label("private-ticket-fresh-verified");
        b.mark(zeroScan);b.branchZero(ult(b,i,b.literal(TICKET_ROWS)),zeroReady);zeroRow(b,at(b,group,i,bad),bad);b.move(i,add(b,i,b.literal(1)));b.jump(zeroScan);b.mark(zeroReady);
        Reg z=b.literal(0),sourceRow=at(b,group,1,bad),binding=at(b,group,2,bad);
        words(b,sourceRow,List.of(add(b,pre,b.literal(1)),b.literal(SOURCE),b.literal(KNOWN),identity.ticket(),slot,sequence,ordinal,site,parentDepth,scope,z,z,z,z,z));
        words(b,binding,List.of(add(b,pre,b.literal(2)),b.literal(BINDING),b.literal(PENDING),identity.ticket(),z,z,z,z,z,z,z,z,z,b.literal(sourceCode(kind)),z));
        words(b,group,List.of(pre,b.literal(TICKET),b.literal(PENDING),root.worker(),root.workerGeneration(),root.actor(),root.actorGeneration(),grant.directory().identity(),sourceObservation,identity.ticket(),identity.resourceReservation(),root.observation(),grant.directory().admissionObservation(),pre,b.literal(FIRST_EVENT)));
        physicalFence(b);b.storeWord(grant.retention(),80,after);physicalFence(b);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(refused);b.mark(ready);return pre;
    }

    private record Claim(Reg head,Reg source,Reg binding){}
    private static Claim claim(R8WordBuilder b,Handle handle,ReceiptGrant grant,Reg ticket,Label bad){
        Root root=handle.root();R8InstalledPrivateFrames.header(b,root,grant,bad);constant(b,loadWord(b,grant.retention(),88),KNOWN,bad);
        equal(b,grant.directory().address(),handle.grant().address(),bad);equal(b,grant.directory().tableIdentity(),handle.grant().tableIdentity(),bad);
        Reg cursor=b.literal(0),used=loadWord(b,grant.retention(),80),found=b.literal(0),count=b.literal(0),base=first(b,grant,bad);
        Label scan=b.label("private-retention-ticket-scan"),single=b.label("private-retention-non-ticket"),next=b.label("private-retention-ticket-next"),done=b.label("private-retention-ticket-selected");
        b.mark(scan);b.branchZero(ult(b,cursor,used),done);Reg row=at(b,base,cursor,bad);b.branchZero(eq(b,loadWord(b,row,8),b.literal(TICKET)),single);
        atMost(b,checkedAdd(b,cursor,b.literal(TICKET_ROWS),bad),used,bad);Label skip=b.label("private-retention-unrelated-ticket");b.branchZero(eq(b,loadWord(b,row,72),ticket),skip);
        owner(b,root,grant,row,bad);b.move(found,row);b.move(count,add(b,count,b.literal(1)));b.mark(skip);b.move(cursor,add(b,cursor,b.literal(TICKET_ROWS)));b.jump(next);
        b.mark(single);b.move(cursor,add(b,cursor,b.literal(1)));b.mark(next);b.jump(scan);b.mark(done);constant(b,count,1,bad);b.pointer(found,"HEAP");nonzero(b,loadWord(b,found,0),bad);
        equal(b,loadWord(b,found,0),loadWord(b,found,104),bad);Reg source=at(b,found,1,bad),binding=at(b,found,2,bad);
        constant(b,loadWord(b,source,8),SOURCE,bad);constant(b,loadWord(b,source,16),KNOWN,bad);equal(b,loadWord(b,source,24),ticket,bad);
        constant(b,loadWord(b,binding,8),BINDING,bad);equal(b,loadWord(b,binding,24),ticket,bad);
        atMost(b,b.literal(FIRST_EVENT),loadWord(b,found,112),bad);atMost(b,loadWord(b,found,112),b.literal(TICKET_ROWS),bad);return new Claim(found,source,binding);
    }
    static void bindLocked(R8WordBuilder b,Handle handle,ReceiptGrant grant,Reservation actual,Label bad){
        var claim=claim(b,handle,grant,actual.ticket().id(),bad);Reg head=claim.head(),source=claim.source(),binding=claim.binding();
        constant(b,loadWord(b,head,16),PENDING,bad);constant(b,loadWord(b,binding,16),PENDING,bad);
        equal(b,loadWord(b,head,0),actual.preConsumptionObservation(),bad);equal(b,loadWord(b,head,64),actual.source().observation(),bad);equal(b,loadWord(b,head,80),actual.frame().reservation(),bad);
        constant(b,loadWord(b,binding,104),sourceCode(actual.source().kind()),bad);
        if(actual.source().kind()!=SourceKind.SEMANTIC_CALL){
            Root root=handle.root();Reg zero=b.literal(0);var context=new NativeContext(root.context(),actual.callee().immutablePlanAddress(),zero,zero);
            Reg admitted=R8NativeAdapterReceiptAdmission.verifiedAdmissionLocked(b,root,context,actual.source().kind(),actual.source().observation(),
                    actual.source().site(),actual.ticket().id(),actual.frame().reservation(),actual.frame().parentScope(),bad);
            equal(b,loadWord(b,admitted,8),actual.source().authority(),bad);
            equal(b,loadWord(b,admitted,R8NativeOperationEvents.MEMORY_PAYLOAD+24),actual.physicalStackGrant(),bad);
            constant(b,actual.source().slot(),0,bad);constant(b,actual.source().semanticSequence(),0,bad);constant(b,actual.source().admissionOrdinal(),0,bad);
            constant(b,actual.source().parentTicket(),0,bad);constant(b,actual.frame().parentDepth(),0,bad);
        }
        equal(b,loadWord(b,source,32),actual.source().slot(),bad);equal(b,loadWord(b,source,40),actual.source().semanticSequence(),bad);equal(b,loadWord(b,source,48),actual.source().admissionOrdinal(),bad);
        equal(b,loadWord(b,source,56),actual.source().site(),bad);equal(b,loadWord(b,source,64),actual.frame().parentDepth(),bad);equal(b,loadWord(b,source,72),actual.frame().parentScope(),bad);
        for(Reg proof:List.of(actual.physicalStackGrant(),actual.ticket().generation(),actual.source().authority(),actual.callee().cleanupPlan(),actual.callee().continuationPlan()))nonzero(b,proof,bad);
        b.storeWord(source,80,actual.source().authority());b.storeWord(source,88,actual.physicalStackGrant());b.storeWord(source,96,actual.callee().immutablePlanAddress());b.storeWord(source,104,actual.ticket().generation());b.storeWord(source,112,phaseValue(b,Phase.RESERVED));
        b.storeWord(binding,32,actual.source().parentTicket());b.storeWord(binding,40,actual.frame().recipientScope());b.storeWord(binding,48,actual.frame().recipientIdentity());b.storeWord(binding,56,actual.frame().recipientLifetime());
        b.storeWord(binding,64,actual.callee().module());b.storeWord(binding,72,actual.callee().moduleGeneration());b.storeWord(binding,80,actual.callee().cleanupPlan());b.storeWord(binding,88,actual.callee().continuationPlan());
        physicalFence(b);b.storeWord(binding,16,b.literal(KNOWN));b.storeWord(head,16,b.literal(KNOWN));physicalFence(b);
    }

    private static Claim bound(R8WordBuilder b,Handle handle,ReceiptGrant grant,Ticket ticket,Reg row,Label bad){
        Claim c=claim(b,handle,grant,ticket.id(),bad);Reg s=c.source(),r=c.binding(),h=c.head();constant(b,loadWord(b,h,16),KNOWN,bad);constant(b,loadWord(b,r,16),KNOWN,bad);equal(b,loadWord(b,s,104),ticket.generation(),bad);equal(b,loadWord(b,r,104),observationWord(b,row,"source_kind"),bad);
        for(var item:Map.ofEntries(Map.entry("source_observation",loadWord(b,h,64)),Map.entry("frame_resource_reservation",loadWord(b,h,80)),Map.entry("source_occurrence_slot",loadWord(b,s,32)),Map.entry("source_semantic_sequence",loadWord(b,s,40)),Map.entry("source_admission_ordinal",loadWord(b,s,48)),Map.entry("source_site",loadWord(b,s,56)),Map.entry("parent_depth",loadWord(b,s,64)),Map.entry("parent_scope",loadWord(b,s,72)),Map.entry("source_authority",loadWord(b,s,80)),Map.entry("physical_stack_grant",loadWord(b,s,88)),Map.entry("immutable_call_plan_address",loadWord(b,s,96)),Map.entry("row_generation",loadWord(b,s,104)),Map.entry("parent_ticket_id",loadWord(b,r,32)),Map.entry("recipient_scope",loadWord(b,r,40)),Map.entry("recipient_scope_identity",loadWord(b,r,48)),Map.entry("recipient_lifetime",loadWord(b,r,56)),Map.entry("callee_module_id",loadWord(b,r,64)),Map.entry("callee_module_generation",loadWord(b,r,72)),Map.entry("cleanup_plan",loadWord(b,r,80)),Map.entry("continuation_plan",loadWord(b,r,88))).entrySet())equal(b,observationWord(b,row,item.getKey()),item.getValue(),bad);
        return c;
    }
    private record Depth(Reg current,Reg reserved,Reg held,Reg scope){}
    private static Depth depth(R8WordBuilder b,Handle handle,NativeContext context,Label bad){
        R8NativeFrameAdmission.verifyRoot(b,context,handle.root(),bad);var rows=R8NativeActorLowering.privateFrameRows(b,context,bad);Reg d=rows.depthRow();
        return new Depth(field(b,d,DEPTH,"current_depth"),field(b,d,DEPTH,"reserved_depth"),field(b,d,DEPTH,"unknown_hold"),rows.activeScope());
    }
    private static void expectedDepth(R8WordBuilder b,Reg row,Depth actual,boolean entered,boolean reserved,Label bad){
        Reg parent=observationWord(b,row,"parent_depth"),priorReserved=observationWord(b,row,"reserved_before");
        equal(b,actual.current(),entered?checkedAdd(b,parent,b.literal(1),bad):parent,bad);equal(b,actual.reserved(),reserved?checkedAdd(b,priorReserved,b.literal(1),bad):priorReserved,bad);
        equal(b,actual.held(),observationWord(b,row,"unknown_hold_before"),bad);equal(b,actual.scope(),observationWord(b,row,entered?"recipient_scope":"parent_scope"),bad);
    }
    private static void observeDepth(R8WordBuilder b,Reg row,Depth value,Phase from,Phase to,Label bad){
        switch(to){
            case DEPTH_RESERVE_PENDING,RETURN_READY,BACKING_RELEASE_PENDING,CALLER_SETTLED,UNENTERED_REFUSED->expectedDepth(b,row,value,false,false,bad);
            case DEPTH_RESERVED,ARGUMENT_START,ARGUMENTS_COMMITTED,ARGUMENT_PACKET_READY,INVOCATION_START_INTENT,ENTER_PENDING,UNENTERED_RELEASE_PENDING->expectedDepth(b,row,value,false,true,bad);
            case ENTERED,USER_ENTRY_READY,RETURN_PREPARED,RETURN_STARTED,RETURN_CUSTODY_COMMITTED,RESULT_PACKET_READY,EXIT_PENDING->expectedDepth(b,row,value,true,false,bad);
            case CALLER_CLAIM_PENDING->expectedDepth(b,row,value,false,from==Phase.INVOCATION_START_INTENT,bad);
            case CALLER_RECONCILE_PENDING->{Label refused=b.label("private-depth-unentered-claim"),done=b.label("private-depth-claim-known");b.branchZero(not(b,eq(b,observationWord(b,row,"terminal_status"),b.literal(3))),refused);expectedDepth(b,row,value,false,false,bad);b.jump(done);b.mark(refused);expectedDepth(b,row,value,false,true,bad);b.mark(done);}
            default->{}
        }
    }

    private static int factRows(Map<String,Reg> fields){return (fields.size()+PAIRS-1)/PAIRS;}
    private static List<String> keys(Map<String,Reg> fields){return fields.keySet().stream().sorted(Comparator.comparingLong(R8NativePrivateReceipts::observationFieldOffset)).toList();}
    private static Reg nextObservation(R8WordBuilder b,Claim c,Label bad){return checkedAdd(b,loadWord(b,c.head(),104),loadWord(b,c.head(),112),bad);}
    static Reg adapterArgumentObservationLocked(R8WordBuilder b,Handle handle,ReceiptGrant grant,NativeContext context,Ticket ticket,Phase phase,Label bad){
        Reg row=observationRowLocked(b,handle,ticket,bad);Claim c=bound(b,handle,grant,ticket,row,bad);
        require(b,not(b,eq(b,observationWord(b,row,"source_kind"),b.literal(sourceCode(SourceKind.SEMANTIC_CALL)))),bad);
        equal(b,observationWord(b,row,"phase"),phaseValue(b,phase),bad);equal(b,loadWord(b,c.source(),112),phaseValue(b,phase),bad);
        expectedDepth(b,row,depth(b,handle,context,bad),false,true,bad);return nextObservation(b,c,bad);
    }
    /** Append pending phase and all exact facts to the already pre-reserved range. */
    private static Reg append(R8WordBuilder b,Claim c,Ticket ticket,long kind,Reg from,Reg to,Depth depth,Map<String,Reg> fields,Label bad){
        Reg used=loadWord(b,c.head(),112),observation=nextObservation(b,c,bad);nonzero(b,observation,bad);
        int payloads=factRows(fields);Reg end=checkedAdd(b,used,b.literal(1L+payloads),bad);atMost(b,end,b.literal(TICKET_ROWS),bad);
        Reg record=at(b,c.head(),used,bad);zeroRow(b,record,bad);List<String> keys=keys(fields);
        for(int i=0;i<payloads;i++){
            Reg payload=at(b,record,1L+i,bad);zeroRow(b,payload,bad);words(b,payload,List.of(checkedAdd(b,observation,b.literal(1L+i),bad),b.literal(FACTS),b.literal(PENDING),observation,b.literal(i)));
            for(int j=0;j<PAIRS&&i*PAIRS+j<keys.size();j++){String key=keys.get(i*PAIRS+j);b.storeWord(payload,40L+16L*j,b.literal(observationFieldOffset(key)));b.storeWord(payload,48L+16L*j,fields.get(key));}
        }
        words(b,record,List.of(observation,b.literal(kind),b.literal(PENDING),ticket.id(),ticket.generation(),from,to,b.literal(fields.size()),b.literal(payloads),depth.current(),depth.reserved(),depth.held(),depth.scope(),loadWord(b,c.head(),64),loadWord(b,c.head(),80)));
        physicalFence(b);b.storeWord(c.head(),112,end);physicalFence(b);return observation;
    }
    /** Read the just-appended actual observation back before publishing the existing receipt fields. */
    private static void complete(R8WordBuilder b,Claim c,Ticket ticket,long kind,Reg from,Reg to,Reg observation,Map<String,Reg> fields,Label bad){
        Reg position=sub(b,observation,loadWord(b,c.head(),104));atMost(b,b.literal(FIRST_EVENT),position,bad);int payloads=factRows(fields);
        equal(b,checkedAdd(b,position,b.literal(1L+payloads),bad),loadWord(b,c.head(),112),bad);Reg record=at(b,c.head(),position,bad);
        equal(b,loadWord(b,record,0),observation,bad);constant(b,loadWord(b,record,8),kind,bad);constant(b,loadWord(b,record,16),PENDING,bad);equal(b,loadWord(b,record,24),ticket.id(),bad);
        equal(b,loadWord(b,record,32),ticket.generation(),bad);equal(b,loadWord(b,record,40),from,bad);equal(b,loadWord(b,record,48),to,bad);constant(b,loadWord(b,record,56),fields.size(),bad);constant(b,loadWord(b,record,64),payloads,bad);
        equal(b,loadWord(b,record,104),loadWord(b,c.head(),64),bad);equal(b,loadWord(b,record,112),loadWord(b,c.head(),80),bad);
        List<String> keys=keys(fields);List<Reg> verified=new ArrayList<>();for(int i=0;i<payloads;i++){
            Reg payload=at(b,record,1L+i,bad);constant(b,loadWord(b,payload,8),FACTS,bad);constant(b,loadWord(b,payload,16),PENDING,bad);equal(b,loadWord(b,payload,0),checkedAdd(b,observation,b.literal(1L+i),bad),bad);
            equal(b,loadWord(b,payload,24),observation,bad);constant(b,loadWord(b,payload,32),i,bad);for(int j=0;j<PAIRS&&i*PAIRS+j<keys.size();j++){String key=keys.get(i*PAIRS+j);constant(b,loadWord(b,payload,40L+16L*j),observationFieldOffset(key),bad);equal(b,loadWord(b,payload,48L+16L*j),fields.get(key),bad);}verified.add(payload);
        }
        for(Reg payload:verified)b.storeWord(payload,16,b.literal(KNOWN));physicalFence(b);b.storeWord(record,16,b.literal(KNOWN));physicalFence(b);
    }
    /** Incoming call evidence is proved by the actual ticket and exact bound immutable CallPlan. */
    static void checkIncomingLocked(R8WordBuilder b,Handle handle,ReceiptGrant grant,Ticket ticket,EntryProof actual,Label bad){
        Reg row=observationRowLocked(b,handle,ticket,bad);Claim c=bound(b,handle,grant,ticket,row,bad);Reg phase=phaseValue(b,Phase.INVOCATION_START_INTENT);
        equal(b,loadWord(b,c.source(),112),phase,bad);equal(b,observationWord(b,row,"phase"),phase,bad);constant(b,loadWord(b,c.binding(),96),0,bad);
        for(var field:actual.immutable().entrySet())equal(b,observationWord(b,row,field.getKey()),field.getValue(),bad);
        Reg zero=b.literal(0);NativeContext context=new NativeContext(handle.root().context(),actual.immutable().get("immutable_call_plan_address"),zero,zero);Depth depth=depth(b,handle,context,bad);expectedDepth(b,row,depth,false,true,bad);
        Reg id=append(b,c,ticket,ENTRY,phase,phase,depth,Map.of(),bad);complete(b,c,ticket,ENTRY,phase,phase,id,Map.of(),bad);b.storeWord(c.binding(),96,id);physicalFence(b);
    }

    /** All generic observation ids refer to this actual local state readback, not to a token conjured from a pointer. */
    static PhaseEvidence begin(R8WordBuilder b,Handle handle,ReceiptGrant grant,NativeContext context,Ticket ticket,Phase from,Phase to,Map<String,Reg> supplied,Authority authority,Label bad){
        Reg row=observationRowLocked(b,handle,ticket,bad);Claim c=bound(b,handle,grant,ticket,row,bad);Reg prior=phaseValue(b,from),next=phaseValue(b,to);
        equal(b,observationWord(b,row,"phase"),prior,bad);equal(b,loadWord(b,c.source(),112),prior,bad);if(to==Phase.ENTER_PENDING)nonzero(b,loadWord(b,c.binding(),96),bad);
        Depth actual=depth(b,handle,context,bad);observeDepth(b,row,actual,from,to,bad);
        // A physical failure status alone cannot provide an adopted FailureRecord. Preserve the observed prior and ownership instead of claiming settlement.
        for(String status:List.of("terminal_status","caller_terminal_status")){
            Reg value=supplied.get(status);if(value==null)continue;boolean detail= status.equals("terminal_status")?supplied.keySet().containsAll(Set.of("terminal_detail","primary_failure","first_failure_observation","resource_disposition_evidence")):supplied.containsKey("caller_failure_record");
            if(!detail){Label success=b.label("private-phase-no-failure-detail-needed");b.branchZero(value,success);PhaseEvidence hold=unknown(b,handle,grant,context,ticket,prior,bad);R8NativePrivateReceipts.holdUnknownLocked(b,handle,ticket,prior,hold.observation(),hold.fields(),authority,bad);b.jump(bad);b.mark(success);}
        }
        Reg observation=nextObservation(b,c,bad);Map<String,Reg> facts=new LinkedHashMap<>(supplied);
        for(String required:requiredObservations(from,to))if(!facts.containsKey(required)){
            switch(required){
                case "terminal_status","caller_terminal_status","terminal_origin","cleanup_terminal","scope_retirement","caller_failure_record"->{
                    // The actual producer must supply these independently observed fields. A missing mandatory value cannot authorize the phase.
                    b.jump(bad);facts.put(required,b.literal(0));
                }
                default->facts.put(required,observation);
            }
        }
        if(to==Phase.BACKING_RELEASE_PENDING&&!facts.containsKey("caller_reconciliation")){
            require(b,eq(b,observationWord(b,row,"terminal_status"),b.literal(0)),bad);nonzero(b,observationWord(b,row,"result_packet_staged"),bad);facts.put("caller_reconciliation",observation);
        }
        Reg id=append(b,c,ticket,PHASE,prior,next,actual,facts,bad);equal(b,id,observation,bad);return new PhaseEvidence(id,facts);
    }
    static void transitionLocked(R8WordBuilder b,Handle handle,ReceiptGrant grant,Ticket ticket,Phase from,Phase to,Reg observation,Map<String,Reg> facts,Label bad){
        Reg row=observationRowLocked(b,handle,ticket,bad);Claim c=bound(b,handle,grant,ticket,row,bad);
        Reg prior=phaseValue(b,from),next=phaseValue(b,to);equal(b,observationWord(b,row,"phase"),prior,bad);equal(b,loadWord(b,c.source(),112),prior,bad);
        if(to==Phase.FREE){
            if((from!=Phase.CALLER_SETTLED&&from!=Phase.UNENTERED_REFUSED)||!facts.keySet().equals(Set.of("retained_evidence"))){b.jump(bad);return;}
            nonzero(b,observation,bad);equal(b,facts.get("retained_evidence"),observation,bad);
            equal(b,observationWord(b,row,"retained_evidence"),observation,bad);
            // The host's durable acknowledgement authorizes recycling only the receipt row.
            // Keep the original terminal phase group and all its events immutable.
            return;
        }
        complete(b,c,ticket,PHASE,prior,next,observation,facts,bad);b.storeWord(c.source(),112,next);physicalFence(b);
    }
    static PhaseEvidence unknown(R8WordBuilder b,Handle handle,ReceiptGrant grant,NativeContext context,Ticket ticket,Reg prior,Label bad){
        Reg row=observationRowLocked(b,handle,ticket,bad);Claim c=bound(b,handle,grant,ticket,row,bad);equal(b,observationWord(b,row,"phase"),prior,bad);requireHoldAllowed(b,prior,bad);
        Depth actual=depth(b,handle,context,bad);Reg obs=nextObservation(b,c,bad);Map<String,Reg> facts=Map.of("caller_terminal_status",b.literal(2),"caller_failure_record",obs);
        Reg actualId=append(b,c,ticket,HOLD,prior,phaseValue(b,Phase.UNKNOWN_HELD),actual,facts,bad);equal(b,actualId,obs,bad);return new PhaseEvidence(actualId,facts);
    }
    static void holdLocked(R8WordBuilder b,Handle handle,ReceiptGrant grant,Ticket ticket,Reg prior,Reg observation,Map<String,Reg> facts,Label bad){
        Reg row=observationRowLocked(b,handle,ticket,bad);Claim c=bound(b,handle,grant,ticket,row,bad);equal(b,observationWord(b,row,"phase"),prior,bad);
        Reg next=phaseValue(b,Phase.UNKNOWN_HELD);complete(b,c,ticket,HOLD,prior,next,observation,facts,bad);b.storeWord(c.source(),112,next);physicalFence(b);
    }

    /** Reobserve the existing protected allocation release event and retired allocation before recording role release. */
    static void releaseLocked(R8WordBuilder b,Handle handle,ReceiptGrant grant,Ticket ticket,Role role,Reg observation,Label bad){
        Reg row=observationRowLocked(b,handle,ticket,bad);Claim c=bound(b,handle,grant,ticket,row,bad);Reg phase=phaseValue(b,Phase.BACKING_RELEASE_PENDING);
        equal(b,observationWord(b,row,"phase"),phase,bad);equal(b,loadWord(b,c.source(),112),phase,bad);Root root=handle.root();Reg zero=b.literal(0);NativeContext context=new NativeContext(root.context(),zero,zero,zero);
        Reg allocation=backingWord(b,row,role,"allocation_id",bad);Reg header=lookup(b,table(b,root.directory(),"AllocationHeader",bad),allocation,bad);
        constant(b,field(b,header,"AllocationHeader","state"),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED"),bad);equal(b,field(b,header,"AllocationHeader","generation"),backingWord(b,row,role,"allocation_generation",bad),bad);
        var roots=R8NativeOperationEvents.roots(b,context,bad);Reg used=loadWord(b,roots.guard(),160),cursor=b.literal(0),count=b.literal(0);
        Label scan=b.label("private-release-observation-scan"),next=b.label("private-release-observation-next"),done=b.label("private-release-observation-found");b.mark(scan);b.branchZero(ult(b,cursor,used),done);
        Reg event=checkedAdd(b,roots.memoryBase(),checkedMultiply(b,cursor,R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES,bad),bad);b.branchZero(eq(b,loadWord(b,event,0),observation),next);
        constant(b,loadWord(b,event,72),R8NativeOperationEvents.PRIVATE_PACKET_RELEASE,bad);constant(b,loadWord(b,event,80),R8NativeOperationEvents.KNOWN,bad);equal(b,loadWord(b,event,40),root.actor(),bad);equal(b,loadWord(b,event,48),root.actorGeneration(),bad);equal(b,loadWord(b,event,128),root.worker(),bad);equal(b,loadWord(b,event,136),root.workerGeneration(),bad);
        equal(b,loadWord(b,event,16),root.instance(),bad);equal(b,loadWord(b,event,24),root.generation(),bad);equal(b,loadWord(b,event,88),roots.charge(),bad);
        equal(b,loadWord(b,event,32),observationWord(b,row,"source_site"),bad);equal(b,loadWord(b,event,56),observationWord(b,row,"source_semantic_sequence"),bad);
        equal(b,loadWord(b,event,64),observationWord(b,row,"source_admission_ordinal"),bad);equal(b,loadWord(b,event,104),observationWord(b,row,"parent_scope"),bad);
        equal(b,loadWord(b,event,112),observationWord(b,row,"source_occurrence_slot"),bad);equal(b,loadWord(b,event,120),observationWord(b,row,"parent_depth"),bad);
        List<String> wanted=List.of("allocation_id","allocation_generation","exclusive_frame_reservation","admission_observation","physical_subrange","extent_bytes","charge");for(int i=0;i<wanted.size();i++)equal(b,loadWord(b,event,R8NativeOperationEvents.MEMORY_PAYLOAD+8L*i),backingWord(b,row,role,wanted.get(i),bad),bad);
        b.move(count,add(b,count,b.literal(1)));b.mark(next);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(scan);b.mark(done);constant(b,count,1,bad);
        String name=switch(role){case ARGUMENT_FRAME->"argument_frame_release";case ARGUMENT_BITMAP->"argument_bitmap_release";case RESULT_FRAME->"result_frame_release";case RESULT_BITMAP->"result_bitmap_release";};Map<String,Reg> proof=Map.of(name,observation);
        Depth actual=depth(b,handle,context,bad);expectedDepth(b,row,actual,false,false,bad);Reg id=append(b,c,ticket,RELEASE,phase,phase,actual,proof,bad);complete(b,c,ticket,RELEASE,phase,phase,id,proof,bad);
    }
}
