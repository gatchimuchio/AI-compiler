package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorLowering.IdentityCurrent;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeServiceTerminalGeometry.Prepared;
import java.util.*;
import static aic.R8NativeGuardLowering.*;

/** Native lookup of actual service-terminal registry data while the adopted directory gate is held. */
final class R8NativeServiceTerminalRegistry {
    private R8NativeServiceTerminalRegistry(){}
    private static final String DIRECTORY="directory",PROVIDER="provider_row",TICKET="ticket_row",ROLE="role_backing",RECEIPT="receipt_binding_row";
    private static final String ALLOCATION="AllocationHeader",SCOPE="OwnerScopeRecord";
    private static final List<String> PROVIDER_IMMUTABLE_FIELDS=List.of("service_binding_identity","selected_recipe_identity",
            "helper_signature_identity","guard_binding_identity","target_profile_identity","runtime_profile_identity",
            "provider_artifact_identity","registration_receipt_id","adopted_count_unit_identity",
            "typed_projection_registry_identity","typed_projection_registry_generation","endpoint_registry_identity");
    private static final Set<String> PROVIDER_PINNED_REFS=Set.of("service_binding_ref","selected_recipe_ref","helper_signature_ref","guard_binding_ref","target_profile_ref","runtime_profile_ref","provider_artifact_ref","adopted_count_unit_ref","typed_projection_registry_ref","endpoint_registry_ref");
    /** Immutable compilation lineage, never a guessed identifier from a future runtime heap. */
    record Provider(ContentRef installation,Map<String,ContentRef> registryRefs){
        Provider{
            Objects.requireNonNull(installation);registryRefs=Map.copyOf(registryRefs);
            if(!installation.present()||!registryRefs.keySet().equals(PROVIDER_PINNED_REFS))throw invalid("Exact native service provider installation/immutable registration unavailable");
            for(var item:registryRefs.entrySet())if(!item.getKey().equals("adopted_count_unit_ref")&&!item.getValue().present())throw invalid("Missing immutable native service provider reference "+item.getKey());
        }
        Map<String,Object> wire(){Map<String,Object> result=new LinkedHashMap<>();result.put("installation_ref",installation.wire());registryRefs.forEach((name,ref)->result.put(name,ref.wire()));return result;}
    }
    /** Actual per-run numeric mapping independently resolved from the installed, protected per-site provider registry. */
    record RuntimeProvider(Reg registration,Reg generation,Map<String,Reg> immutable,Reg errorProjection,Reg normalProjection,Reg partialProjection,Reg normalLayout,Reg partialLayout){
        RuntimeProvider{
            for(Reg value:List.of(registration,generation,errorProjection,normalProjection,partialProjection,normalLayout,partialLayout))Objects.requireNonNull(value);immutable=Map.copyOf(immutable);
            if(!immutable.keySet().equals(Set.copyOf(PROVIDER_IMMUTABLE_FIELDS)))throw invalid("Actual runtime provider immutable identity population differs");
        }
    }
    /** The actual admission producer must allocate these identities before dispatching the original service. */
    record Ticket(Reg id,Reg generation,Reg providerAdmission,Reg reservationReceipt,Reg retentionTicket){
        Ticket{for(Reg value:List.of(id,generation,providerAdmission,reservationReceipt,retentionTicket))Objects.requireNonNull(value);}
    }
    /** Independent backing admission, supplied by the admitted installed runtime, never reconstructed from a row's claim. */
    record Region(Reg receipt,Reg allocation,Reg generation,Reg address,Reg offset,Reg extent,Reg charge,
                  Reg owner,Reg scope,Reg scopeIdentity,Reg lifetime,Reg rights,Reg regionContract,String space,String scopeKind){
        Region{
            for(Reg value:List.of(receipt,allocation,generation,address,offset,extent,charge,owner,scope,scopeIdentity,lifetime,rights,regionContract))Objects.requireNonNull(value);
            if(!Set.of("HEAP","STACK").contains(space)||!Set.of("FUNCTION_FRAME","THREAD","MODULE","HEAP_OWNER").contains(scopeKind))throw invalid("Unadmitted native terminal backing space/scope");
        }
    }
    /** Installed authority supplies protected backing/custody and origin lookup, never terminal facts. */
    interface PhysicalRegistry {
        void verifyInstallation(Prepared prepared,ContentRef registration,Provider provider);
        Ticket reserve(R8WordBuilder b,NativeContext context,Root root,Prepared prepared,Provider provider,
                       IdentityCurrent current,R8NativeServiceTerminalReceipt.Snapshot snapshot,Label unavailable);
        Region rootBackingLocked(R8WordBuilder b,Root root,Label unresolved);
        Region backingLocked(R8WordBuilder b,Root root,String role,Reg receipt,Label unresolved);
        void verifyDirectoryLocked(R8WordBuilder b,Root root,Fields directory,Label unresolved);
        /** Resolve the expected per-run registered IDs from independently admitted per-site material; the candidate provider row is not supplied. */
        RuntimeProvider resolveProviderLocked(R8WordBuilder b,Root root,Prepared prepared,Provider pinned,Reg sourceSite,Label unresolved);
        void verifyTableLocked(R8WordBuilder b,Root root,String role,Extent table,Label unresolved);
        Reg providerAdmissionReceiptLocked(R8WordBuilder b,Root root,Ticket ticket,Label unresolved);
        Reg eventIdentityReceiptLocked(R8WordBuilder b,Root root,Ticket ticket,Reg actualEvent,Label unresolved);
        /** Independently resolve actual origin/capture receipt through the admitted provider/guard registry. */
        void verifyOriginLocked(R8WordBuilder b,Root root,Prepared prepared,Provider provider,RuntimeProvider actualProvider,Ticket ticket,String role,Receipt row,Label unresolved);
    }
    record Fields(Map<String,Reg> values){
        Fields{values=Collections.unmodifiableMap(new LinkedHashMap<>(values));}
        Reg get(String name){Reg value=values.get(name);if(value==null)throw invalid("Missing native terminal record field "+name);return value;}
    }
    record Receipt(Fields fields){Reg get(String name){return fields.get(name);}}
    record Extent(Reg identity,Reg generation,Reg base,Reg used,Reg capacity,Reg extent,Reg charge,Reg receipt,long stride){
        Table table(){return new Table(identity,base,used,capacity,extent,"native-service-terminal",Math.toIntExact(stride));}
    }
    /** Retained register words only. The protected row address and table cursor must not be used outside the gate. */
    record Locked(Fields directory,Fields provider,RuntimeProvider actualProvider,Fields ticket,Extent receipts,Reg ticketAddress){}

    static Ticket reserve(R8WordBuilder b,NativeContext context,Root root,Prepared prepared,Provider provider,
                          PhysicalRegistry physical,IdentityCurrent current,R8NativeServiceTerminalReceipt.Snapshot snapshot,Label unavailable){
        Ticket actual=Objects.requireNonNull(physical.reserve(b,context,root,prepared,provider,current,snapshot,unavailable));
        for(Reg value:List.of(actual.id(),actual.generation(),actual.providerAdmission(),actual.reservationReceipt(),actual.retentionTicket()))nonzero(b,value,unavailable);
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("terminal-ticket-reservation-invalid"),ready=b.label("terminal-ticket-reservation-verified");
        acquire(b,gate);Locked locked=lookupLocked(b,root,prepared,provider,physical,current,snapshot,actual,"RESERVED",bad);
        for(String name:List.of("transition_observation_id","terminal_receipt_id","terminal_commit_receipt_id","consumer_claim_receipt_id","publication_kind","result_publication_receipt_id","suppression_receipt_id","typed_projection_capture_receipt_id","durable_ack_id","raw_capture_receipt_id","ticket_retirement_receipt_id"))constant(b,locked.ticket().get(name),0,bad);
        receiptLocked(b,root,prepared,provider,physical,actual,locked,actual.reservationReceipt(),"RESERVATION",null,bad);
        receiptLocked(b,root,prepared,provider,physical,actual,locked,physical.providerAdmissionReceiptLocked(b,root,actual,bad),"PROVIDER_ADMISSION",null,bad);
        List<Region> backing=List.of(requiredRoleLocked(b,root,prepared,provider,physical,actual,locked,1,"CONTROL_FRAME",prepared.control().totalBytes(),prepared.control().alignment(),bad),
                requiredRoleLocked(b,root,prepared,provider,physical,actual,locked,2,"CONTROL_BITMAP",prepared.control().initBitmapBytes(),1,bad),
                requiredRoleLocked(b,root,prepared,provider,physical,actual,locked,3,"EVIDENCE_FRAME",prepared.evidence().totalBytes(),prepared.evidence().alignment(),bad),
                requiredRoleLocked(b,root,prepared,provider,physical,actual,locked,4,"EVIDENCE_BITMAP",prepared.evidence().initBitmapBytes(),1,bad));
        for(int i=0;i<backing.size();i++){constant(b,and(b,backing.get(i).rights(),b.literal(3)),3,bad);for(int j=0;j<i;j++)disjoint(b,backing.get(i),backing.get(j),bad);}
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unavailable);b.mark(ready);
        return actual;
    }

    static Locked lookupLocked(R8WordBuilder b,Root root,Prepared prepared,Provider provider,PhysicalRegistry physical,
                               IdentityCurrent current,R8NativeServiceTerminalReceipt.Snapshot snapshot,Ticket actual,String phase,Label bad){
        Region backing=Objects.requireNonNull(physical.rootBackingLocked(b,root,bad));
        verifyAdmittedRegionLocked(b,root,backing,b.literal(R8NativeServiceTerminalGeometry.layout(DIRECTORY).bytes()),8,bad);
        equal(b,backing.address(),root.services(),bad);b.pointer(root.services(),backing.space());
        Fields directory=read(b,root.services(),DIRECTORY);
        constant(b,directory.get("magic"),0x0032455453434941L,bad);constant(b,directory.get("version"),2,bad);
        constant(b,directory.get("header_bytes"),R8NativeServiceTerminalGeometry.layout(DIRECTORY).bytes(),bad);
        equal(b,directory.get("runtime_instance"),root.instance(),bad);equal(b,directory.get("run_ledger_identity"),root.run(),bad);
        equal(b,directory.get("ledger_generation"),root.generation(),bad);equal(b,directory.get("authority_id"),root.authority(),bad);
        equal(b,directory.get("process_scope"),root.processScope(),bad);equal(b,directory.get("directory_gate"),directoryLock(b,root.directory()),bad);
        for(String name:List.of("directory_identity","directory_generation","root_publication_receipt_id"))nonzero(b,directory.get(name),bad);
        physical.verifyDirectoryLocked(b,root,directory,bad);
        RuntimeProvider expected=Objects.requireNonNull(physical.resolveProviderLocked(b,root,prepared,provider,snapshot.sourceSite(),bad));verifyRuntimeProvider(b,prepared,provider,expected,bad);
        Extent providers=extent(b,root,physical,directory,"provider",PROVIDER,"PROVIDER_TABLE",bad);
        Reg row=providerLookup(b,providers,expected,bad);Fields selected=read(b,row,PROVIDER);
        equal(b,selected.get("provider_registration_id"),expected.registration(),bad);equal(b,selected.get("provider_generation"),expected.generation(),bad);
        constant(b,selected.get("state"),1,bad);equal(b,selected.get("source_site"),snapshot.sourceSite(),bad);
        expected.immutable().forEach((name,value)->equal(b,selected.get(name),value,bad));
        constant(b,selected.get("count_unit_code"),prepared.countUnit().code(),bad);
        Region providerRoot=Objects.requireNonNull(physical.backingLocked(b,root,"PROVIDER_ROOT",selected.get("provider_root_backing_receipt"),bad));
        equal(b,providerRoot.receipt(),selected.get("provider_root_backing_receipt"),bad);equal(b,providerRoot.allocation(),selected.get("provider_root_allocation_id"),bad);
        equal(b,providerRoot.generation(),selected.get("provider_root_generation"),bad);equal(b,providerRoot.offset(),selected.get("provider_root_offset"),bad);
        equal(b,providerRoot.charge(),selected.get("provider_root_charge_id"),bad);
        verifyAdmittedRegionLocked(b,root,providerRoot,selected.get("provider_root_extent"),8,bad);
        Extent tickets=extent(b,root,physical,selected,"ticket",TICKET,"TICKET_TABLE",bad);
        Extent receipts=extent(b,root,physical,selected,"receipt",RECEIPT,"RECEIPT_TABLE",bad);
        Reg ticketRow=lookupUnique(b,tickets,actual.id(),bad);Fields ticket=read(b,ticketRow,TICKET);
        equal(b,ticket.get("record_generation"),actual.generation(),bad);equal(b,ticket.get("provider_registration_id"),selected.get("provider_registration_id"),bad);
        equal(b,ticket.get("provider_generation"),selected.get("provider_generation"),bad);
        equal(b,ticket.get("runtime_instance"),root.instance(),bad);equal(b,ticket.get("run_ledger_identity"),root.run(),bad);
        equal(b,ticket.get("ledger_generation"),root.generation(),bad);equal(b,ticket.get("authority_id"),root.authority(),bad);
        equal(b,ticket.get("actor_id"),current.actorId(),bad);equal(b,ticket.get("actor_generation"),current.actorGeneration(),bad);
        equal(b,ticket.get("actor_scope"),current.actorScope(),bad);equal(b,ticket.get("worker_id"),current.workerId(),bad);equal(b,ticket.get("worker_generation"),current.workerGeneration(),bad);
        equal(b,ticket.get("source_site"),selected.get("source_site"),bad);equal(b,ticket.get("semantic_sequence"),current.occurrenceSequence(),bad);equal(b,ticket.get("admission_ordinal"),current.admissionOrdinal(),bad);
        equal(b,ticket.get("semantic_outcome_reservation_id"),snapshot.semanticReservation().identity(),bad);equal(b,ticket.get("semantic_outcome_sequence"),snapshot.semanticReservation().sequence(),bad);
        equal(b,ticket.get("source_token_id"),snapshot.token(),bad);equal(b,ticket.get("provider_admission_id"),actual.providerAdmission(),bad);
        equal(b,ticket.get("reservation_receipt_id"),actual.reservationReceipt(),bad);equal(b,ticket.get("retention_ticket_id"),actual.retentionTicket(),bad);
        if("RESULT_PUBLISHED".equals(phase)){
            Label ordinary=b.label("terminal-publication-before-durable-ack"),verified=b.label("terminal-publication-phase-verified");
            b.branchZero(eq(b,ticket.get("phase"),b.literal(R8NativeServiceTerminalGeometry.phase("DURABLY_RETAINED"))),ordinary);
            nonzero(b,ticket.get("durable_ack_id"),bad);b.jump(verified);
            b.mark(ordinary);constant(b,ticket.get("phase"),R8NativeServiceTerminalGeometry.phase(phase),bad);b.mark(verified);
        }else constant(b,ticket.get("phase"),R8NativeServiceTerminalGeometry.phase(phase),bad);
        return new Locked(directory,selected,expected,ticket,receipts,ticketRow);
    }
    private static void verifyRuntimeProvider(R8WordBuilder b,Prepared prepared,Provider pinned,RuntimeProvider actual,Label bad){
        nonzero(b,actual.registration(),bad);nonzero(b,actual.generation(),bad);nonzero(b,actual.errorProjection(),bad);
        actual.immutable().forEach((name,value)->{if(!name.equals("adopted_count_unit_identity"))nonzero(b,value,bad);});
        Reg countIdentity=actual.immutable().get("adopted_count_unit_identity");if(pinned.registryRefs().get("adopted_count_unit_ref").present())nonzero(b,countIdentity,bad);else constant(b,countIdentity,0,bad);
        verifyProjection(b,prepared.normal().present(),actual.normalProjection(),actual.normalLayout(),bad);verifyProjection(b,prepared.partial().present(),actual.partialProjection(),actual.partialLayout(),bad);
    }
    private static void verifyProjection(R8WordBuilder b,boolean present,Reg identity,Reg layout,Label bad){if(present){nonzero(b,identity,bad);nonzero(b,layout,bad);}else{constant(b,identity,0,bad);constant(b,layout,0,bad);}}

    private static Extent extent(R8WordBuilder b,Root root,PhysicalRegistry physical,Fields row,String prefix,String kind,String role,Label bad){
        long stride=R8NativeServiceTerminalGeometry.layout(kind).stride();
        String table=prefix+"_table_";Reg identity=row.get(table+"identity"),generation=row.get(table+"generation");
        Reg base=row.get(prefix+"_base"),used=row.get(prefix+"_used"),capacity=row.get(prefix+"_capacity"),extent=row.get(prefix+"_extent"),charge=row.get(prefix+"_charge_id");
        Reg receipt=row.get(prefix+"_backing_receipt_id");
        for(Reg value:List.of(identity,generation,capacity,charge,receipt))nonzero(b,value,bad);
        atMost(b,used,capacity,bad);equal(b,checkedMultiply(b,capacity,stride,bad),extent,bad);
        Region actual=Objects.requireNonNull(physical.backingLocked(b,root,role,receipt,bad));equal(b,actual.receipt(),receipt,bad);
        equal(b,actual.address(),base,bad);equal(b,actual.charge(),charge,bad);verifyAdmittedRegionLocked(b,root,actual,extent,8,bad);b.pointer(base,actual.space());
        Extent result=new Extent(identity,generation,base,used,capacity,extent,charge,receipt,stride);physical.verifyTableLocked(b,root,role,result,bad);return result;
    }

    private static Reg providerLookup(R8WordBuilder b,Extent actual,RuntimeProvider provider,Label bad){
        Reg registration=provider.registration(),generation=provider.generation(),low=b.fresh(),high=b.fresh();
        b.literal(low,0);b.move(high,actual.used());Label loop=b.label("terminal-provider-lower-bound"),candidate=b.label("terminal-provider-candidate"),right=b.label("terminal-provider-right"),again=b.label("terminal-provider-next");
        b.mark(loop);b.branchZero(ult(b,low,high),candidate);Reg mid=add(b,low,binary(b,"LSHR",sub(b,high,low),b.literal(1)));Reg row=row(b,actual.table(),mid,bad);
        Reg key=word(b,row,PROVIDER,"provider_registration_id"),gen=word(b,row,PROVIDER,"provider_generation");
        Reg before=b.binary("OR",ult(b,key,registration),and(b,eq(b,key,registration),ult(b,gen,generation)));
        b.branchZero(before,right);b.move(low,add(b,mid,b.literal(1)));b.jump(again);b.mark(right);b.move(high,mid);b.mark(again);b.jump(loop);
        b.mark(candidate);Reg found=row(b,actual.table(),low,bad);equal(b,word(b,found,PROVIDER,"provider_registration_id"),registration,bad);equal(b,word(b,found,PROVIDER,"provider_generation"),generation,bad);
        Reg next=checkedAdd(b,low,b.literal(1),bad);Label unique=b.label("terminal-provider-unique");b.branchZero(ult(b,next,actual.used()),unique);
        Reg successor=row(b,actual.table(),next,bad);Reg nextRegistration=word(b,successor,PROVIDER,"provider_registration_id"),nextGeneration=word(b,successor,PROVIDER,"provider_generation");
        require(b,b.binary("OR",ult(b,registration,nextRegistration),and(b,eq(b,registration,nextRegistration),ult(b,generation,nextGeneration))),bad);b.mark(unique);
        return found;
    }

    private static Reg lookupUnique(R8WordBuilder b,Extent actual,Reg key,Label bad){
        nonzero(b,key,bad);Reg low=b.fresh(),high=b.fresh();b.literal(low,0);b.move(high,actual.used());
        Label loop=b.label("terminal-record-lower-bound"),candidate=b.label("terminal-record-candidate"),right=b.label("terminal-record-right"),again=b.label("terminal-record-next");
        b.mark(loop);b.branchZero(ult(b,low,high),candidate);Reg mid=add(b,low,binary(b,"LSHR",sub(b,high,low),b.literal(1))),entry=row(b,actual.table(),mid,bad);
        b.branchZero(ult(b,loadWord(b,entry,0),key),right);b.move(low,add(b,mid,b.literal(1)));b.jump(again);b.mark(right);b.move(high,mid);b.mark(again);b.jump(loop);
        b.mark(candidate);Reg found=row(b,actual.table(),low,bad);equal(b,loadWord(b,found,0),key,bad);
        Reg next=checkedAdd(b,low,b.literal(1),bad);Label unique=b.label("terminal-record-unique");b.branchZero(ult(b,next,actual.used()),unique);Reg successor=row(b,actual.table(),next,bad);
        require(b,ult(b,key,loadWord(b,successor,0)),bad);b.mark(unique);return found;
    }

    static Receipt receiptLocked(R8WordBuilder b,Root root,Prepared prepared,Provider provider,PhysicalRegistry physical,Ticket actual,Locked locked,
                                 Reg id,String role,Reg event,Label bad){
        Fields fields=read(b,lookupUnique(b,locked.receipts(),id,bad),RECEIPT);Receipt receipt=new Receipt(fields);
        constant(b,fields.get("role_code"),R8NativeServiceTerminalGeometry.receiptRole(role),bad);
        require(b,b.binary("OR",eq(b,fields.get("state"),b.literal(2)),eq(b,fields.get("state"),b.literal(3))),bad);
        for(String field:List.of("provider_registration_id","provider_generation","ticket_id","record_generation","semantic_outcome_reservation_id","semantic_outcome_sequence","source_site","semantic_sequence","admission_ordinal","retention_ticket_id"))equal(b,fields.get(field),locked.ticket().get(field),bad);
        if(event!=null){
            if(Set.of("AUTHORITY","RESERVATION","START","INPUT_VALUES","PROVIDER_ADMISSION","ROLE_BACKING_ADMISSION").contains(role))require(b,b.binary("OR",eq(b,fields.get("effect_event_id"),event),eq(b,fields.get("effect_event_id"),b.literal(0))),bad);
            else equal(b,fields.get("effect_event_id"),event,bad);
        }
        for(String field:List.of("origin_receipt_identity","actual_observation_identity","actual_capture_source_receipt_id"))nonzero(b,fields.get(field),bad);
        Reg present=fields.get("provider_observation_sequence_present");atMost(b,present,b.literal(1),bad);
        Label sequencePresent=b.label("terminal-provider-sequence-present");b.branchZero(not(b,present),sequencePresent);constant(b,fields.get("provider_observation_sequence"),0,bad);b.mark(sequencePresent);
        Label notRetained=b.label("terminal-receipt-not-durable");b.branchZero(eq(b,fields.get("state"),b.literal(3)),notRetained);nonzero(b,fields.get("controller_registry_entry_id"),bad);nonzero(b,fields.get("durable_ack_id"),bad);b.mark(notRetained);
        physical.verifyOriginLocked(b,root,prepared,provider,locked.actualProvider(),actual,role,receipt,bad);
        return receipt;
    }

    static Region requiredRoleLocked(R8WordBuilder b,Root root,Prepared prepared,Provider provider,PhysicalRegistry physical,Ticket ticket,Locked locked,int ordinal,String role,long bytes,long alignment,Label bad){
        if(bytes<=0)throw invalid("Required terminal role requires nonempty backing");
        Fields tuple=role(b,locked,ordinal,bad);constant(b,tuple.get("present"),1,bad);
        constant(b,tuple.get("extent_bytes"),bytes,bad);constant(b,tuple.get("alignment_bytes"),alignment,bad);
        constant(b,tuple.get("release_state"),0,bad);
        for(String field:List.of("release_intent_receipt_id","release_observed_receipt_id","charge_release_receipt_id"))constant(b,tuple.get(field),0,bad);
        Reg receipt=tuple.get("backing_receipt_id");receiptLocked(b,root,prepared,provider,physical,ticket,locked,receipt,"ROLE_BACKING_ADMISSION",null,bad);
        Region actual=Objects.requireNonNull(physical.backingLocked(b,root,role,receipt,bad));equal(b,actual.receipt(),receipt,bad);
        Map<String,Reg> match=Map.ofEntries(Map.entry("allocation_id",actual.allocation()),Map.entry("allocation_generation",actual.generation()),Map.entry("subrange_offset",actual.offset()),Map.entry("extent_bytes",actual.extent()),Map.entry("charge_id",actual.charge()),Map.entry("owner_actor",actual.owner()),Map.entry("owner_scope",actual.scope()),Map.entry("scope_identity",actual.scopeIdentity()),Map.entry("lifetime_id",actual.lifetime()),Map.entry("required_rights",actual.rights()));
        match.forEach((name,value)->equal(b,tuple.get(name),value,bad));
        constant(b,tuple.get("space_code"),actual.space().equals("HEAP")?1:2,bad);
        if(ordinal<=4){constant(b,tuple.get("space_code"),1,bad);constant(b,tuple.get("retirement_kind"),1,bad);}
        else require(b,b.binary("OR",eq(b,tuple.get("retirement_kind"),b.literal(1)),eq(b,tuple.get("retirement_kind"),b.literal(2))),bad);
        verifyAdmittedRegionLocked(b,root,actual,b.literal(bytes),alignment,bad);return actual;
    }
    static Fields role(R8WordBuilder b,Locked locked,int ordinal,Label bad){
        if(ordinal<1||ordinal>10)throw invalid("Invalid adopted terminal backing role");
        long offset=Math.addExact(R8NativeServiceTerminalGeometry.layout(TICKET).bytes(),Math.multiplyExact(ordinal-1L,R8NativeServiceTerminalGeometry.layout(ROLE).stride()));
        Fields tuple=read(b,checkedAdd(b,locked.ticketAddress(),b.literal(offset),bad),ROLE);constant(b,tuple.get("role_code"),ordinal,bad);return tuple;
    }
    static void absentRole(R8WordBuilder b,Locked locked,int ordinal,Label bad){
        Fields tuple=role(b,locked,ordinal,bad);for(var item:tuple.values().entrySet())if(!item.getKey().equals("role_code"))constant(b,item.getValue(),item.getKey().equals("release_state")?4:0,bad);
    }
    static void disjoint(R8WordBuilder b,Region first,Region second,Label bad){
        Reg end=checkedAdd(b,first.address(),first.extent(),bad),other=checkedAdd(b,second.address(),second.extent(),bad);
        constant(b,and(b,ult(b,first.address(),other),ult(b,second.address(),end)),0,bad);
    }
    static void verifyAdmittedRegionLocked(R8WordBuilder b,Root root,Region actual,Reg extent,long alignment,Label bad){
        for(Reg value:List.of(actual.receipt(),actual.allocation(),actual.generation(),actual.charge(),actual.owner(),actual.scope(),actual.scopeIdentity(),actual.lifetime(),extent))nonzero(b,value,bad);
        equal(b,actual.extent(),extent,bad);pointer(b,actual.address(),alignment,bad);b.pointer(actual.address(),actual.space());
        Reg allocation=lookup(b,table(b,root.directory(),ALLOCATION,bad),actual.allocation(),bad);
        expectedField(b,allocation,ALLOCATION,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),bad);
        expectedField(b,allocation,ALLOCATION,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND",actual.space()),bad);
        expectedField(b,allocation,ALLOCATION,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),bad);
        Map<String,Reg> identities=Map.of("generation",actual.generation(),"charge_id",actual.charge(),"owner_actor_id",actual.owner(),"scope_id",actual.scope(),"lifetime_id",actual.lifetime(),"region_contract_id",actual.regionContract());
        identities.forEach((name,value)->equal(b,field(b,allocation,ALLOCATION,name),value,bad));
        constant(b,and(b,actual.rights(),b.literal(1)),1,bad);equal(b,and(b,actual.rights(),field(b,allocation,ALLOCATION,"rights_mask")),actual.rights(),bad);
        Reg base=field(b,allocation,ALLOCATION,"physical_base"),size=field(b,allocation,ALLOCATION,"size_bytes");
        pointer(b,base,1,bad);atMost(b,size,field(b,allocation,ALLOCATION,"charged_extent_bytes"),bad);
        equal(b,checkedAdd(b,base,actual.offset(),bad),actual.address(),bad);
        atMost(b,checkedAdd(b,actual.offset(),extent,bad),size,bad);checkedAdd(b,actual.address(),extent,bad);
        Reg scope=lookup(b,table(b,root.directory(),SCOPE,bad),actual.scope(),bad);
        equal(b,field(b,scope,SCOPE,"actor_id"),actual.owner(),bad);equal(b,field(b,scope,SCOPE,"scope_identity"),actual.scopeIdentity(),bad);
        equal(b,field(b,scope,SCOPE,"lifetime_id"),actual.lifetime(),bad);expectedField(b,scope,SCOPE,"scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND",actual.scopeKind()),bad);
    }
    private static Fields read(R8WordBuilder b,Reg address,String kind){
        Map<String,Reg> values=new LinkedHashMap<>();for(String name:R8NativeServiceTerminalGeometry.layout(kind).names())values.put(name,word(b,address,kind,name));return new Fields(values);
    }
    private static Reg word(R8WordBuilder b,Reg address,String kind,String field){return loadWord(b,address,R8NativeServiceTerminalGeometry.layout(kind).offset(field));}
}
