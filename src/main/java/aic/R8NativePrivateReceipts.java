package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeFrameAdmission.FrameTicket;
import aic.R8NativeFrameAdmission.Frames;
import aic.R8NativeFrameAdmission.Region;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.FrameShape;
import aic.R8NativeHelperPlans.FunctionCall;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Adopted DP15 private-call receipt directory, embedded role receipts and one-shot state transitions. */
final class R8NativePrivateReceipts {
    private R8NativePrivateReceipts(){}
    enum Phase {FREE,RESERVED,DEPTH_RESERVE_PENDING,DEPTH_RESERVED,ARGUMENT_START,ARGUMENTS_COMMITTED,ARGUMENT_PACKET_READY,INVOCATION_START_INTENT,
        ENTER_PENDING,ENTERED,USER_ENTRY_READY,RETURN_PREPARED,RETURN_STARTED,RETURN_CUSTODY_COMMITTED,RESULT_PACKET_READY,EXIT_PENDING,RETURN_READY,
        CALLER_CLAIM_PENDING,CALLER_RECONCILE_PENDING,UNENTERED_RELEASE_PENDING,BACKING_RELEASE_PENDING,CALLER_SETTLED,UNENTERED_REFUSED,UNKNOWN_HELD}
    enum SourceKind {SEMANTIC_CALL,ADMITTED_STARTUP_ENTRY,ADMITTED_NATIVE_EXPORT,ADMITTED_MODULE_LIFECYCLE,ADMITTED_CLEANUP_CALL,ADMITTED_CALLBACK}
    enum Role {ARGUMENT_FRAME,ARGUMENT_BITMAP,RESULT_FRAME,RESULT_BITMAP}
    private static final String ALLOCATION="AllocationHeader",OWNER="OwnerScopeRecord",MEMORY="MemoryDirectoryPrefix",DEPTH="FrameDepthRecord";
    private static final long UNSET=-1;
    private static final long MAGIC=word("AICPCD1\0".getBytes(StandardCharsets.US_ASCII),0);
    private record Field(long offset,int width){}
    private record Geometry(long stride,Map<String,Field> fields){
        Field field(String key){Field actual=fields.get(key);if(actual==null)throw invalid("Private receipt field absent from adopted layout: "+key);return actual;}
    }
    private static final class Contract {
        final Geometry directory,backing,record;final Map<Phase,Long> phases;final Map<SourceKind,Long> sources;final Map<Phase,Set<Phase>> edges;
        Contract(){
            Map<String,Object> adopted=R8Product.current().objectAsset("DP15_PrivateCallReceiptSupplement.json");
            if(!"ADOPTED_CONSTRUCTION_CORRECTION".equals(adopted.get("state")))throw invalid("Private receipt layout lacks actual adopted pin");
            Map<String,Object> correction=Json.object(adopted.get("correction"));directory=geometry(correction.get("directory"),168);backing=geometry(correction.get("frame_backing_tuple"),136);record=geometry(correction.get("call_record"),1120);
            Map<Phase,Long> p=new LinkedHashMap<>();Json.object(correction.get("phase_codes")).forEach((key,value)->p.put(Phase.valueOf(Json.text(value)),Long.parseLong(key)));
            Map<SourceKind,Long> s=new LinkedHashMap<>();Json.object(correction.get("source_kind_codes")).forEach((key,value)->s.put(SourceKind.valueOf(Json.text(value)),Long.parseLong(key)));
            Map<Phase,Set<Phase>> e=new LinkedHashMap<>();Json.object(correction.get("phase_edges")).forEach((key,value)->{Set<Phase> allowed=new LinkedHashSet<>();for(Object item:Json.array(value))allowed.add(Phase.valueOf(Json.text(item)));e.put(Phase.valueOf(key),Set.copyOf(allowed));});
            if(p.size()!=Phase.values().length||s.size()!=SourceKind.values().length||e.size()!=Phase.values().length||new LinkedHashSet<>(p.values()).size()!=p.size()||new LinkedHashSet<>(s.values()).size()!=s.size())throw invalid("Actual private receipt phase/source population differs");
            phases=Map.copyOf(p);sources=Map.copyOf(s);edges=Map.copyOf(e);
        }
        private static Geometry geometry(Object raw,long expected){
            Map<String,Object> layout=Json.object(raw);long stride=number(layout.get("stride_bytes"));if(stride!=expected||number(layout.get("alignment_bytes"))!=8||!"LITTLE_ENDIAN".equals(layout.get("byte_order")))throw invalid("Actual adopted private receipt geometry differs");
            Map<String,Field> fields=new LinkedHashMap<>();long offset=0;for(Object item:Json.array(layout.get("fields"))){Map<String,Object> field=Json.object(item);long at=number(field.get("offset_bytes"));int width=Math.toIntExact(number(field.get("width_bytes")));if(at!=offset||width<=0||Math.addExact(at,width)>stride||fields.putIfAbsent(Json.text(field.get("name")),new Field(at,width))!=null)throw invalid("Overlapping or missing adopted private receipt field");offset=Math.addExact(offset,width);}
            if(offset!=stride)throw invalid("Actual private receipt layout does not cover its extent");return new Geometry(stride,Map.copyOf(fields));
        }
    }
    private static final class Pin {static final Contract ACTUAL=new Contract();}
    private static Contract contract(){return Pin.ACTUAL;}
    static long directoryBytes(){return contract().directory.stride();}
    static long recordBytes(long capacity){shape(capacity>0,"Actual private receipt capacity must be positive");return Math.multiplyExact(capacity,contract().record.stride());}
    private static long number(Object value){return Long.parseLong(Objects.requireNonNull(value).toString());}
    private static AicException invalid(String reason){return new AicException("E_LOWERING",reason);}
    private static void shape(boolean condition,String reason){if(!condition)throw invalid(reason);}
    private static Reg read(R8WordBuilder b,Reg base,Geometry layout,String name){Field field=layout.field(name);shape(field.width()==8,"Exact private receipt word required");return loadWord(b,base,field.offset());}
    private static void write(R8WordBuilder b,Reg base,Geometry layout,String name,Reg value){Field field=layout.field(name);shape(field.width()==8,"Exact private receipt word required");b.storeWord(base,field.offset(),value);}
    private static Reg dir(R8WordBuilder b,Reg base,String name){return read(b,base,contract().directory,name);}
    private static Reg cell(R8WordBuilder b,Reg row,String name){return read(b,row,contract().record,name);}
    private static Reg part(R8WordBuilder b,Reg tuple,String name){return read(b,tuple,contract().backing,name);}
    private static void put(R8WordBuilder b,Reg row,String name,Reg value){write(b,row,contract().record,name,value);}
    private static Reg phase(R8WordBuilder b,Phase value){return b.literal(contract().phases.get(value));}
    static long sourceCode(SourceKind value){return contract().sources.get(value);}
    private static Reg sourceKind(R8WordBuilder b,SourceKind value){return b.literal(sourceCode(value));}
    private static String roleField(Role role){return switch(role){case ARGUMENT_FRAME->"argument_frame";case ARGUMENT_BITMAP->"argument_bitmap";case RESULT_FRAME->"result_frame";case RESULT_BITMAP->"result_bitmap";};}
    private static Reg tuple(R8WordBuilder b,Reg row,Role role,Label bad){Field field=contract().record.field(roleField(role));shape(field.width()==contract().backing.stride(),"Actual role receipt geometry differs");Reg actual=checkedAdd(b,row,b.literal(field.offset()),bad);b.pointer(actual,"HEAP");return actual;}
    private static void fencePhase(R8WordBuilder b,Reg row,Phase next){physicalFence(b);put(b,row,"phase",phase(b,next));physicalFence(b);}
    private static Reg is(R8WordBuilder b,Reg row,Phase selected){return eq(b,cell(b,row,"phase"),phase(b,selected));}
    private static Reg active(R8WordBuilder b,Reg row){return not(b,binary(b,"OR",is(b,row,Phase.FREE),binary(b,"OR",is(b,row,Phase.CALLER_SETTLED),is(b,row,Phase.UNENTERED_REFUSED))));}
    private static void disjoint(R8WordBuilder b,Reg a,Reg extent,Reg c,Reg size,Label bad){Reg ae=checkedAdd(b,a,extent,bad),ce=checkedAdd(b,c,size,bad);require(b,not(b,and(b,ult(b,a,ce),ult(b,c,ae))),bad);}
    private static void zero(R8WordBuilder b,Reg base,Reg extent){Reg cursor=b.literal(0);Label loop=b.label("private-receipt-zero"),done=b.label("private-receipt-zero-complete");b.mark(loop);b.branchZero(ult(b,cursor,extent),done);b.storeWord(add(b,base,cursor),0,b.literal(0));b.binary("ADD",cursor,cursor,b.literal(8));b.jump(loop);b.mark(done);}
    /** Independently admitted actual address/extent/charge and generation of process-owned directory/table backing. */
    record DirectoryGrant(Reg address,Reg extent,Reg identity,Reg generation,Reg charge,Reg tableIdentity,Reg tableGeneration,
                          Reg records,Reg capacity,Reg recordsExtent,Reg recordsCharge,Reg retentionAuthority,Reg retentionCharge,
                          Reg memoryGeneration,Reg admissionObservation){
        DirectoryGrant{for(Reg r:List.of(address,extent,identity,generation,charge,tableIdentity,tableGeneration,records,capacity,recordsExtent,recordsCharge,retentionAuthority,retentionCharge,memoryGeneration,admissionObservation))Objects.requireNonNull(r);}
    }
    record Handle(Root root,DirectoryGrant grant,Reg gate){Handle{Objects.requireNonNull(root);Objects.requireNonNull(grant);Objects.requireNonNull(gate);}}
    @FunctionalInterface interface DirectorySource {DirectoryGrant actual(R8WordBuilder b,Root root,R8NativeRuntimeRoot.WorkerSlot slot,Label refused);}
    record Publication(Handle handle,Reg observation){}
    /** Actual process-owned physical backing reservation, independently observed starts and publication.
     * Methods with Locked suffix inspect already-admitted local metadata only; the directory gate is held. */
    interface BootstrapAuthority {
        Reg claimInitializationLocked(R8WordBuilder b,Handle handle,Label unknown);
        Reg publishInitializationLocked(R8WordBuilder b,Handle handle,Reg start,Label unknown);
        Reg claimAttachmentLocked(R8WordBuilder b,Handle handle,R8NativeRuntimeRoot.WorkerSlot slot,Label unknown);
        void publishAttachmentLocked(R8WordBuilder b,Handle handle,R8NativeRuntimeRoot.WorkerSlot slot,Reg start,Label unknown);
        Reg claimGrowthLocked(R8WordBuilder b,Handle previous,Handle next,Label unknown);
        Reg publishGrowthLocked(R8WordBuilder b,Handle previous,Handle next,Reg start,Label unknown);
        Reg releasePreviousTable(R8WordBuilder b,Handle previous,Handle next,Reg actualPublication,Label unknown);
        Reg claimDetachmentLocked(R8WordBuilder b,Handle handle,R8NativeRuntimeRoot.WorkerSlot slot,Reg retirementObservation,Label unknown);
        void publishDetachmentLocked(R8WordBuilder b,Handle handle,R8NativeRuntimeRoot.WorkerSlot slot,Reg start,Label unknown);
    }
    /** Independently establish the actual worker-local companion pointer, without adding a RuntimeContext offset. */
    static Handle current(R8WordBuilder b,Root root,R8NativeRuntimeRoot.Endpoint companion,R8NativeRuntimeRoot.Authority slotAuthority,DirectorySource source,Supplier<String> ids,Label refused){
        var slot=R8NativeRuntimeRoot.slot(b,companion,slotAuthority,ids,refused);R8NativeRuntimeRoot.worker(b,slot,root,refused);
        DirectoryGrant grant=Objects.requireNonNull(source.actual(b,root,slot,refused));equal(b,loadWord(b,slot.address(),0),grant.address(),refused);return handle(b,root,grant,refused);
    }
    private static Handle handle(R8WordBuilder b,Root root,DirectoryGrant grant,Label refused){
        for(Reg proof:List.of(grant.identity(),grant.generation(),grant.charge(),grant.tableIdentity(),grant.tableGeneration(),grant.recordsCharge(),grant.retentionAuthority(),grant.retentionCharge(),grant.memoryGeneration(),grant.admissionObservation()))nonzero(b,proof,refused);
        pointer(b,grant.address(),8,refused);pointer(b,grant.records(),8,refused);nonzero(b,grant.capacity(),refused);atMost(b,b.literal(contract().directory.stride()),grant.extent(),refused);
        Reg expected=checkedMultiply(b,grant.capacity(),contract().record.stride(),refused);equal(b,expected,grant.recordsExtent(),refused);disjoint(b,grant.address(),grant.extent(),grant.records(),grant.recordsExtent(),refused);
        equal(b,grant.memoryGeneration(),field(b,root.directory(),MEMORY,"domain_generation"),refused);b.pointer(grant.address(),"HEAP");b.pointer(grant.records(),"HEAP");return new Handle(root,grant,directoryLock(b,root.directory()));
    }
    private static Map<String,Reg> header(Root root,DirectoryGrant expected,Reg gate){
        return Map.ofEntries(Map.entry("runtime_instance",root.instance()),Map.entry("run_ledger_identity",root.run()),Map.entry("ledger_generation",root.generation()),Map.entry("authority_id",root.authority()),Map.entry("process_scope",root.processScope()),
            Map.entry("memory_domain_generation",expected.memoryGeneration()),Map.entry("directory_identity",expected.identity()),Map.entry("directory_generation",expected.generation()),Map.entry("directory_charge",expected.charge()),Map.entry("record_table_identity",expected.tableIdentity()),Map.entry("record_table_generation",expected.tableGeneration()),
            Map.entry("records_base",expected.records()),Map.entry("records_capacity",expected.capacity()),Map.entry("records_extent",expected.recordsExtent()),Map.entry("records_charge",expected.recordsCharge()),Map.entry("directory_gate",gate),Map.entry("retention_authority",expected.retentionAuthority()),Map.entry("retention_charge",expected.retentionCharge()));
    }
    static void validateLocked(R8WordBuilder b,Handle handle,Label unknown){
        Root root=handle.root();DirectoryGrant expected=handle.grant();Reg address=expected.address();equal(b,handle.gate(),directoryLock(b,root.directory()),unknown);
        constant(b,dir(b,address,"magic"),MAGIC,unknown);constant(b,loadWord(b,address,8),contract().directory.stride()<<32|1,unknown);
        for(var field:header(root,expected,handle.gate()).entrySet())equal(b,dir(b,address,field.getKey()),field.getValue(),unknown);
        constant(b,dir(b,address,"record_stride"),contract().record.stride(),unknown);equal(b,expected.memoryGeneration(),field(b,root.directory(),MEMORY,"domain_generation"),unknown);
    }
    private static void verifyZero(R8WordBuilder b,Reg base,Reg extent,Label unknown){
        Reg cursor=b.literal(0);Label loop=b.label("private-receipt-zero-readback"),done=b.label("private-receipt-zero-verified");b.mark(loop);b.branchZero(ult(b,cursor,extent),done);constant(b,loadWord(b,add(b,base,cursor),0),0,unknown);b.binary("ADD",cursor,cursor,b.literal(8));b.jump(loop);b.mark(done);
    }
    /** Fresh protected directory/table backing supplied only after complete DP20 charge reservation. Publish magic last. */
    static Publication initialize(R8WordBuilder b,Root root,DirectoryGrant grant,BootstrapAuthority authority,Label unknown){
        Handle handle=handle(b,root,grant,unknown);Reg gate=handle.gate();Label bad=b.label("private-receipt-init-invalid"),ready=b.label("private-receipt-initialized");Reg published=b.fresh("private-receipt-directory-publication");
        acquire(b,gate);Reg start=Objects.requireNonNull(authority.claimInitializationLocked(b,handle,bad));nonzero(b,start,bad);
        Reg address=grant.address();verifyZero(b,address,b.literal(contract().directory.stride()),bad);verifyZero(b,grant.records(),grant.recordsExtent(),bad);
        zero(b,grant.records(),grant.recordsExtent());zero(b,address,b.literal(contract().directory.stride()));b.storeWord(address,8,b.literal(contract().directory.stride()<<32|1));
        for(var field:header(root,grant,gate).entrySet())write(b,address,contract().directory,field.getKey(),field.getValue());write(b,address,contract().directory,"record_stride",b.literal(contract().record.stride()));physicalFence(b);write(b,address,contract().directory,"magic",b.literal(MAGIC));physicalFence(b);validateLocked(b,handle,bad);
        verifyZero(b,grant.records(),grant.recordsExtent(),bad);Reg observed=Objects.requireNonNull(authority.publishInitializationLocked(b,handle,start,bad));nonzero(b,observed,bad);b.move(published,observed);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);return new Publication(handle,published);
    }
    static void attachWorker(R8WordBuilder b,Handle handle,R8NativeRuntimeRoot.WorkerSlot slot,BootstrapAuthority authority,Label unknown){
        R8NativeRuntimeRoot.worker(b,slot,handle.root(),unknown);constant(b,loadWord(b,slot.address(),0),0,unknown);
        Reg gate=handle.gate();Label bad=b.label("private-receipt-attach-invalid"),ready=b.label("private-receipt-attached");acquire(b,gate);validateLocked(b,handle,bad);
        constant(b,loadWord(b,slot.address(),0),0,bad);Reg start=Objects.requireNonNull(authority.claimAttachmentLocked(b,handle,slot,bad));nonzero(b,start,bad);
        b.storeWord(slot.address(),0,handle.grant().address());physicalFence(b);equal(b,loadWord(b,slot.address(),0),handle.grant().address(),bad);authority.publishAttachmentLocked(b,handle,slot,start,bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    static Handle admittedDirectory(R8WordBuilder b,Root root,DirectoryGrant grant,Label unknown){return handle(b,root,grant,unknown);}
    /** Old and new physical table charges coexist before the exact table-generation switch. */
    static Publication grow(R8WordBuilder b,Handle prior,DirectoryGrant next,BootstrapAuthority authority,Label unknown){
        Handle selected=handle(b,prior.root(),next,unknown);DirectoryGrant old=prior.grant();Reg published=b.fresh("private-receipt-table-publication");
        equal(b,old.address(),next.address(),unknown);equal(b,old.identity(),next.identity(),unknown);equal(b,old.generation(),next.generation(),unknown);equal(b,old.charge(),next.charge(),unknown);equal(b,old.memoryGeneration(),next.memoryGeneration(),unknown);equal(b,old.retentionAuthority(),next.retentionAuthority(),unknown);equal(b,old.retentionCharge(),next.retentionCharge(),unknown);
        equal(b,old.extent(),next.extent(),unknown);
        require(b,ult(b,old.capacity(),next.capacity()),unknown);require(b,ult(b,old.tableGeneration(),next.tableGeneration()),unknown);require(b,not(b,eq(b,old.recordsCharge(),next.recordsCharge())),unknown);disjoint(b,old.records(),old.recordsExtent(),next.records(),next.recordsExtent(),unknown);
        Reg gate=prior.gate();Label bad=b.label("private-receipt-growth-invalid"),ready=b.label("private-receipt-growth-ready");acquire(b,gate);validateLocked(b,prior,bad);
        Reg start=Objects.requireNonNull(authority.claimGrowthLocked(b,prior,selected,bad));nonzero(b,start,bad);verifyZero(b,next.records(),next.recordsExtent(),bad);
        zero(b,next.records(),next.recordsExtent());Reg position=b.literal(0);Label loop=b.label("private-receipt-copy-table"),done=b.label("private-receipt-table-copied");b.mark(loop);b.branchZero(ult(b,position,old.recordsExtent()),done);Reg word=loadWord(b,add(b,old.records(),position),0);Reg destination=add(b,next.records(),position);b.storeWord(destination,0,word);equal(b,loadWord(b,destination,0),word,bad);b.binary("ADD",position,position,b.literal(8));b.jump(loop);b.mark(done);
        Map<String,Reg> changed=Map.of("record_table_identity",next.tableIdentity(),"record_table_generation",next.tableGeneration(),"records_base",next.records(),"records_capacity",next.capacity(),"records_extent",next.recordsExtent(),"records_charge",next.recordsCharge());
        for(var field:changed.entrySet())write(b,next.address(),contract().directory,field.getKey(),field.getValue());physicalFence(b);validateLocked(b,selected,bad);
        Reg observed=Objects.requireNonNull(authority.publishGrowthLocked(b,prior,selected,start,bad));nonzero(b,observed,bad);b.move(published,observed);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
        Reg retired=Objects.requireNonNull(authority.releasePreviousTable(b,prior,selected,published,unknown));nonzero(b,retired,unknown);return new Publication(selected,published);
    }
    record Ticket(Reg id,Reg generation){Ticket{Objects.requireNonNull(id);Objects.requireNonNull(generation);}}
    record Source(SourceKind kind,Reg authority,Reg site,Reg slot,Reg semanticSequence,Reg admissionOrdinal,Reg observation,Reg parentTicket,Reg parentScopeIdentity,Reg parentLifetime){
        Source{Objects.requireNonNull(kind);for(Reg r:List.of(authority,site,slot,semanticSequence,admissionOrdinal,observation,parentTicket,parentScopeIdentity,parentLifetime))Objects.requireNonNull(r);}
    }
    record Callee(FunctionCall actual,Reg immutablePlanAddress,Reg module,Reg moduleGeneration,Reg cleanupPlan,Reg continuationPlan,Reg variadicBinding){
        Callee{Objects.requireNonNull(actual);for(Reg r:List.of(immutablePlanAddress,module,moduleGeneration,cleanupPlan,continuationPlan,variadicBinding))Objects.requireNonNull(r);}
    }
    record RoleBacking(Role role,Region region,long extent,long alignment,Reg rights,Reg exclusiveReservation){
        RoleBacking{Objects.requireNonNull(role);Objects.requireNonNull(region);Objects.requireNonNull(rights);Objects.requireNonNull(exclusiveReservation);if(extent<=0||alignment<=0||(alignment&(alignment-1))!=0)throw invalid("Actual receipt backing role geometry differs");}
    }
    record Reservation(Ticket ticket,FrameTicket frame,Source source,Callee callee,Reg physicalStackGrant,Reg preConsumptionObservation,List<RoleBacking> backing){
        Reservation{Objects.requireNonNull(ticket);Objects.requireNonNull(frame);Objects.requireNonNull(source);Objects.requireNonNull(callee);Objects.requireNonNull(physicalStackGrant);Objects.requireNonNull(preConsumptionObservation);backing=List.copyOf(backing);}
    }
    /** Actual protected grants/observations are reobserved under the existing gates; no external provider invocation here. */
    interface Authority {
        void reservationLocked(R8WordBuilder b,Handle handle,Reservation actual,Label refused);
        void entryLocked(R8WordBuilder b,Handle handle,Ticket ticket,EntryProof actual,Label unknown);
        void transitionLocked(R8WordBuilder b,Handle handle,Ticket ticket,Phase from,Phase to,Reg transitionObservation,Map<String,Reg> observed,Label unknown);
        /** Actual dynamic predecessor is retained on an unresolved call, without guessing which interrupted mutation finished. */
        void holdUnknownLocked(R8WordBuilder b,Handle handle,Ticket ticket,Reg actualPriorPhase,Reg transitionObservation,Map<String,Reg> observed,Label unknown);
        void roleReleaseLocked(R8WordBuilder b,Handle handle,Ticket ticket,Role role,Reg actualObservation,Label unknown);
    }
    private static final Set<String> ENTRY_IMMUTABLE=Set.of("ticket_id","row_generation","worker_id","worker_generation","actor_id","actor_generation","parent_depth","reserved_before","unknown_hold_before",
            "parent_scope","parent_scope_identity","parent_lifetime","recipient_scope","recipient_scope_identity","recipient_lifetime","parent_ticket_id","source_kind","source_authority","source_site",
            "source_occurrence_slot","source_semantic_sequence","source_admission_ordinal","source_observation","callee_function_registry_index","callee_module_id","callee_module_generation","immutable_call_plan_address",
            "frame_resource_reservation","physical_stack_grant","cleanup_plan","continuation_plan","variadic_binding");
    /** At an entry with multiple admitted CallPlans, the actual selected source identity is a native value. */
    record EntryProof(Map<String,Reg> immutable,List<RoleBacking> backing){
        EntryProof{
            immutable=Map.copyOf(immutable);backing=List.copyOf(backing);
            shape(immutable.keySet().equals(ENTRY_IMMUTABLE),"Actual entry immutable receipt field population differs");
        }
    }

    /** Emission-time address-space selection from the installed frame provider. Geometry is taken only from FunctionEntry. */
    record EntryRegion(String space,String scopeKind){
        EntryRegion{shape(Set.of("STACK","HEAP").contains(space)&&Set.of("FUNCTION_FRAME","THREAD","MODULE","HEAP_OWNER","CALLER").contains(scopeKind),"Actual entry storage kind unavailable");}
    }
    record EntrySnapshot(Frames frames,FrameTicket ticket,Reg planAddress,Reg functionIndex){}

    /** Read the actual unique invocation already published by the caller. Every address and identity is read
     * under the protected directory gate and checked against live allocation metadata before it is used.
     * This does not authorize an entry: resolveEntry still independently checks the immutable CallPlan and
     * invokes the installed Authority.entryLocked, then the ordinary entry admission advances the depth. */
    static EntrySnapshot readEntering(R8WordBuilder b,Handle handle,NativeContext received,R8NativeHelperPlans.FunctionEntry entry,
                                      Map<Role,EntryRegion> regions,Label unknown){
        for(Role role:Role.values())shape((extent(entry.args(),entry.result(),role)>0)==regions.containsKey(role),"Actual installed entry frame role population differs");
        Root root=handle.root();R8NativeFrameAdmission.verifyRoot(b,received,root,unknown);
        Reg gate=handle.gate();Label bad=b.label("private-entry-material-invalid"),ready=b.label("private-entry-material-ready");
        acquire(b,gate);validateLocked(b,handle,bad);
        var current=R8NativeActorLowering.privateFrameRows(b,received,bad);
        Reg depth=field(b,current.depthRow(),DEPTH,"current_depth"),cursor=b.literal(0),found=b.literal(0),matches=b.literal(0);
        Label loop=b.label("private-entry-material-scan"),next=b.label("private-entry-material-next"),done=b.label("private-entry-material-found");
        b.mark(loop);b.branchZero(ult(b,cursor,handle.grant().capacity()),done);Reg candidate=rowAt(b,handle,cursor,bad);
        b.branchZero(is(b,candidate,Phase.INVOCATION_START_INTENT),next);b.branchZero(eq(b,cell(b,candidate,"worker_id"),root.worker()),next);
        b.branchZero(eq(b,cell(b,candidate,"worker_generation"),root.workerGeneration()),next);b.branchZero(eq(b,cell(b,candidate,"parent_depth"),depth),next);
        ownerLocked(b,handle,candidate,bad);equal(b,cell(b,candidate,"parent_scope"),current.activeScope(),bad);
        equal(b,cell(b,candidate,"immutable_call_plan_address"),received.plan(),bad);constant(b,cell(b,candidate,"callee_function_registry_index"),entry.functionIndex(),bad);
        b.move(found,cursor);b.binary("ADD",matches,matches,b.literal(1));b.mark(next);b.binary("ADD",cursor,cursor,b.literal(1));b.jump(loop);
        b.mark(done);constant(b,matches,1,bad);Reg selected=rowAt(b,handle,found,bad);
        FrameTicket ticket=new FrameTicket(cell(b,selected,"ticket_id"),cell(b,selected,"frame_resource_reservation"),cell(b,selected,"argument_start"),cell(b,selected,"argument_custody_committed"),
                cell(b,selected,"parent_scope"),cell(b,selected,"recipient_scope"),cell(b,selected,"recipient_scope_identity"),cell(b,selected,"recipient_lifetime"),cell(b,selected,"parent_depth"),cell(b,selected,"reserved_before"),cell(b,selected,"unknown_hold_before"));
        for(Reg proof:List.of(ticket.ticket(),ticket.reservation(),ticket.startObservation(),ticket.argumentsObservation(),cell(b,selected,"row_generation"),cell(b,selected,"source_observation"),cell(b,selected,"physical_stack_grant")))nonzero(b,proof,bad);
        equal(b,checkedAdd(b,ticket.reservedBefore(),b.literal(1),bad),field(b,current.depthRow(),DEPTH,"reserved_depth"),bad);
        equal(b,ticket.unknownHold(),field(b,current.depthRow(),DEPTH,"unknown_hold"),bad);
        Map<Role,Region> decoded=new LinkedHashMap<>();
        for(Role role:Role.values()){
            long size=extent(entry.args(),entry.result(),role),align=alignment(entry.args(),entry.result(),role);Reg tuple=tuple(b,selected,role,bad);
            if(size==0){for(String name:contract().backing.fields().keySet())constant(b,part(b,tuple,name),0,bad);continue;}
            EntryRegion kind=regions.get(role);Reg admittedKind=null;
            if(kind.scopeKind().equals("CALLER")){
                admittedKind=part(b,tuple,"expected_scope_kind");Reg want=b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","THREAD"));
                Label rootCaller=b.label("private-entry-root-caller"),kindReady=b.label("private-entry-caller-kind-ready");
                b.branchZero(depth,rootCaller);b.literal(want,R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"));b.jump(kindReady);b.mark(rootCaller);b.jump(kindReady);b.mark(kindReady);
                equal(b,admittedKind,want,bad);
            }
            Region region=new Region(kind.space(),kind.scopeKind(),part(b,tuple,"physical_subrange"),part(b,tuple,"allocation_id"),part(b,tuple,"allocation_generation"),part(b,tuple,"expected_owner_scope"),part(b,tuple,"expected_scope_identity"),part(b,tuple,"expected_lifetime"),part(b,tuple,"charge"),part(b,tuple,"arena_region_contract"),part(b,tuple,"admission_observation"),admittedKind);
            Reg exclusive=part(b,tuple,"exclusive_frame_reservation");nonzero(b,exclusive,bad);RoleBacking material=new RoleBacking(role,region,size,align,part(b,tuple,"expected_rights"),exclusive);
            exactRoleLocked(b,handle,selected,role,material,bad);decoded.put(role,region);
        }
        Frames frames=new Frames(decoded.get(Role.ARGUMENT_FRAME),decoded.get(Role.ARGUMENT_BITMAP),decoded.get(Role.RESULT_FRAME),decoded.get(Role.RESULT_BITMAP));
        equal(b,received.arguments(),frames.arguments().address(),bad);equal(b,received.stagedResult(),frames.result().address(),bad);
        Reg planAddress=cell(b,selected,"immutable_call_plan_address"),functionIndex=cell(b,selected,"callee_function_registry_index");
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
        return new EntrySnapshot(frames,ticket,planAddress,functionIndex);
    }
    private static Reg rowAt(R8WordBuilder b,Handle handle,Reg index,Label bad){
        require(b,ult(b,index,handle.grant().capacity()),bad);Reg offset=checkedMultiply(b,index,contract().record.stride(),bad);atMost(b,checkedAdd(b,offset,b.literal(contract().record.stride()),bad),handle.grant().recordsExtent(),bad);Reg row=checkedAdd(b,handle.grant().records(),offset,bad);b.pointer(row,"HEAP");return row;
    }
    private static Reg findLocked(R8WordBuilder b,Handle handle,Ticket ticket,Label bad){
        nonzero(b,ticket.id(),bad);nonzero(b,ticket.generation(),bad);Reg cursor=b.literal(0),found=b.literal(0),count=b.literal(0);Label loop=b.label("private-receipt-find"),done=b.label("private-receipt-found"),next=b.label("private-receipt-next");
        b.mark(loop);b.branchZero(ult(b,cursor,handle.grant().capacity()),done);Reg row=rowAt(b,handle,cursor,bad);b.branchZero(eq(b,cell(b,row,"ticket_id"),ticket.id()),next);equal(b,cell(b,row,"row_generation"),ticket.generation(),bad);require(b,not(b,is(b,row,Phase.FREE)),bad);b.move(found,row);b.binary("ADD",count,count,b.literal(1));b.mark(next);b.binary("ADD",cursor,cursor,b.literal(1));b.jump(loop);b.mark(done);constant(b,count,1,bad);b.pointer(found,"HEAP");return found;
    }
    /** Read exact live receipt words only while the directory gate is held. */
    static Reg observationRowLocked(R8WordBuilder b,Handle handle,Ticket ticket,Label bad){
        validateLocked(b,handle,bad);Reg row=findLocked(b,handle,ticket,bad);ownerLocked(b,handle,row,bad);return row;
    }
    static Reg observationWord(R8WordBuilder b,Reg row,String name){return cell(b,row,name);}
    static long observationFieldOffset(String name){return contract().record.field(name).offset();}
    static Reg backingWord(R8WordBuilder b,Reg row,Role role,String name,Label bad){return part(b,tuple(b,row,role,bad),name);}
    static Set<String> requiredObservations(Phase from,Phase to){return required(from,to);}
    /** Resolve the real active user's parent ticket, even when multiple nested tickets share the process. */
    static Reg semanticParentTicket(R8WordBuilder b,Handle handle,NativeContext context,Label unknown){
        Reg gate=handle.gate();Label bad=b.label("private-parent-ticket-unresolved"),ready=b.label("private-parent-ticket-ready");acquire(b,gate);validateLocked(b,handle,bad);
        var current=R8NativeActorLowering.privateFrameRows(b,context,bad);Reg depth=field(b,current.depthRow(),DEPTH,"current_depth"),cursor=b.literal(0),matches=b.literal(0),ticket=b.literal(0);nonzero(b,depth,bad);
        Label loop=b.label("private-parent-ticket-scan"),next=b.label("private-parent-ticket-next"),done=b.label("private-parent-ticket-found");b.mark(loop);
        b.branchZero(ult(b,cursor,handle.grant().capacity()),done);Reg row=rowAt(b,handle,cursor,bad);
        b.branchZero(is(b,row,Phase.USER_ENTRY_READY),next);b.branchZero(eq(b,cell(b,row,"worker_id"),handle.root().worker()),next);b.branchZero(eq(b,cell(b,row,"worker_generation"),handle.root().workerGeneration()),next);
        b.branchZero(eq(b,cell(b,row,"actor_id"),handle.root().actor()),next);b.branchZero(eq(b,cell(b,row,"actor_generation"),handle.root().actorGeneration()),next);
        b.branchZero(eq(b,cell(b,row,"recipient_scope"),current.activeScope()),next);equal(b,checkedAdd(b,cell(b,row,"parent_depth"),b.literal(1),bad),depth,bad);
        b.move(ticket,cell(b,row,"ticket_id"));nonzero(b,ticket,bad);b.move(matches,add(b,matches,b.literal(1)));b.mark(next);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(loop);
        b.mark(done);constant(b,matches,1,bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);return ticket;
    }
    /** Re-read the already authenticated incoming row; no incoming identity is derived from an address. */
    static EntryProof incomingProofLocked(R8WordBuilder b,Handle handle,NativeContext context,R8NativeFrameAdmission.EntryMaterial actual,
                                          R8NativeHelperPlans.FunctionEntry entry,Label bad){
        validateLocked(b,handle,bad);Reg cursor=b.literal(0),selected=b.literal(0),matches=b.literal(0);
        Label loop=b.label("private-incoming-proof-scan"),next=b.label("private-incoming-proof-next"),done=b.label("private-incoming-proof-selected");b.mark(loop);b.branchZero(ult(b,cursor,handle.grant().capacity()),done);
        Reg row=rowAt(b,handle,cursor,bad);b.branchZero(eq(b,cell(b,row,"ticket_id"),actual.ticket().ticket()),next);ownerLocked(b,handle,row,bad);
        require(b,is(b,row,Phase.INVOCATION_START_INTENT),bad);equal(b,cell(b,row,"frame_resource_reservation"),actual.ticket().reservation(),bad);equal(b,cell(b,row,"immutable_call_plan_address"),context.plan(),bad);
        equal(b,cell(b,row,"callee_function_registry_index"),actual.functionIndex(),bad);b.move(selected,row);b.move(matches,add(b,matches,b.literal(1)));b.mark(next);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(loop);
        b.mark(done);constant(b,matches,1,bad);b.pointer(selected,"HEAP");Map<String,Reg> values=new LinkedHashMap<>();for(String name:ENTRY_IMMUTABLE.stream().sorted().toList())values.put(name,cell(b,selected,name));
        List<RoleBacking> backing=new ArrayList<>();for(Role role:Role.values()){
            Region region=switch(role){case ARGUMENT_FRAME->actual.frames().arguments();case ARGUMENT_BITMAP->actual.frames().argumentsBitmap();case RESULT_FRAME->actual.frames().result();case RESULT_BITMAP->actual.frames().resultBitmap();};
            long size=extent(entry.args(),entry.result(),role);shape(size==0?region==null:region!=null,"Actual incoming receipt role geometry differs");if(region==null)continue;
            RoleBacking material=new RoleBacking(role,region,size,alignment(entry.args(),entry.result(),role),backingWord(b,selected,role,"expected_rights",bad),backingWord(b,selected,role,"exclusive_frame_reservation",bad));
            exactRoleLocked(b,handle,selected,role,material,bad);backing.add(material);
        }
        return new EntryProof(values,backing);
    }
    /** Cooperative checkpoints are permitted only in an actual stable user frame chain, never during terminal cleanup callbacks. */
    static Reg cooperativeCheckpointAllowed(R8WordBuilder b,Handle handle,Ticket ticket,NativeContext context,Label unknown){
        Label bad=b.label("private-checkpoint-ancestry-unresolved"),ready=b.label("private-checkpoint-ancestry-ready");Reg gate=handle.gate();acquire(b,gate);validateLocked(b,handle,bad);
        Reg row=findLocked(b,handle,ticket,bad);ownerLocked(b,handle,row,bad);require(b,is(b,row,Phase.USER_ENTRY_READY),bad);var current=R8NativeActorLowering.privateFrameRows(b,context,bad);Reg depth=field(b,current.depthRow(),DEPTH,"current_depth");nonzero(b,depth,bad);equal(b,checkedAdd(b,cell(b,row,"parent_depth"),b.literal(1),bad),depth,bad);equal(b,cell(b,row,"recipient_scope"),current.activeScope(),bad);
        Reg allowed=b.literal(1),activeRow=b.fresh("private-checkpoint-ancestor-row"),remaining=b.fresh("private-checkpoint-ancestor-depth");b.move(activeRow,row);b.move(remaining,depth);b.pointer(activeRow,"HEAP");
        Label loop=b.label("private-checkpoint-ancestor"),root=b.label("private-checkpoint-root"),scan=b.label("private-checkpoint-parent-scan"),next=b.label("private-checkpoint-parent-next"),found=b.label("private-checkpoint-parent-found"),done=b.label("private-checkpoint-ancestor-done");b.mark(loop);ownerLocked(b,handle,activeRow,bad);Reg parentDepth=cell(b,activeRow,"parent_depth");equal(b,checkedAdd(b,parentDepth,b.literal(1),bad),remaining,bad);
        Reg user=is(b,activeRow,Phase.USER_ENTRY_READY),cleanup=is(b,activeRow,Phase.RETURN_PREPARED);require(b,binary(b,"OR",user,cleanup),bad);Reg source=cell(b,activeRow,"source_kind");Reg safeSource=and(b,not(b,eq(b,source,sourceKind(b,SourceKind.ADMITTED_CLEANUP_CALL))),not(b,eq(b,source,sourceKind(b,SourceKind.ADMITTED_MODULE_LIFECYCLE))));b.move(allowed,and(b,allowed,and(b,user,safeSource)));
        Reg parent=cell(b,activeRow,"parent_ticket_id");b.branchZero(parentDepth,root);nonzero(b,parent,bad);Reg cursor=b.literal(0),count=b.literal(0),parentRow=b.fresh("private-checkpoint-parent-row");b.literal(parentRow,0);b.mark(scan);b.branchZero(ult(b,cursor,handle.grant().capacity()),found);Reg candidate=rowAt(b,handle,cursor,bad);b.branchZero(eq(b,cell(b,candidate,"ticket_id"),parent),next);
        require(b,not(b,is(b,candidate,Phase.FREE)),bad);nonzero(b,cell(b,candidate,"row_generation"),bad);equal(b,cell(b,candidate,"recipient_scope"),cell(b,activeRow,"parent_scope"),bad);equal(b,cell(b,candidate,"recipient_scope_identity"),cell(b,activeRow,"parent_scope_identity"),bad);equal(b,cell(b,candidate,"recipient_lifetime"),cell(b,activeRow,"parent_lifetime"),bad);b.move(parentRow,candidate);b.binary("ADD",count,count,b.literal(1));b.mark(next);b.binary("ADD",cursor,cursor,b.literal(1));b.jump(scan);
        b.mark(found);constant(b,count,1,bad);b.move(activeRow,parentRow);b.move(remaining,parentDepth);b.jump(loop);b.mark(root);constant(b,parent,0,bad);b.jump(done);b.mark(done);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);return allowed;
    }
    private static RoleBacking role(List<RoleBacking> available,Role role){List<RoleBacking> found=available.stream().filter(v->v.role()==role).toList();shape(found.size()<=1,"Duplicate actual role backing receipt");return found.isEmpty()?null:found.get(0);}
    private static long extent(FrameShape args,FrameShape result,Role role){return switch(role){case ARGUMENT_FRAME->args.totalBytes();case ARGUMENT_BITMAP->args.initBitmapBytes();case RESULT_FRAME->result.totalBytes();case RESULT_BITMAP->result.initBitmapBytes();};}
    private static long alignment(FrameShape args,FrameShape result,Role role){return switch(role){case ARGUMENT_FRAME->args.alignment();case RESULT_FRAME->result.alignment();case ARGUMENT_BITMAP,RESULT_BITMAP->1;};}
    private static void verifyBackingLocked(R8WordBuilder b,Handle handle,Reservation actual,RoleBacking backing,Label bad){
        Region region=backing.region();equal(b,region.scope(),actual.frame().parentScope(),bad);equal(b,region.scopeIdentity(),actual.source().parentScopeIdentity(),bad);equal(b,region.lifetime(),actual.source().parentLifetime(),bad);nonzero(b,backing.exclusiveReservation(),bad);nonzero(b,region.receipt(),bad);
        R8NativeFrameAdmission.verifyBackingLocked(b,handle.root(),region,backing.extent(),backing.alignment(),true,bad);
        Reg row=lookup(b,table(b,handle.root().directory(),ALLOCATION,bad),region.allocation(),bad);equal(b,field(b,row,ALLOCATION,"rights_mask"),backing.rights(),bad);constant(b,and(b,backing.rights(),b.literal(3)),3,bad);
    }
    private static NativeContext rootOnly(R8WordBuilder b,Root root,Reg plan){Reg absent=b.literal(0);return new NativeContext(root.context(),plan,absent,absent);}
    private static void parentLocked(R8WordBuilder b,Handle handle,Reservation actual,Label bad){
        Root root=handle.root();FrameTicket frame=actual.frame();Source origin=actual.source();NativeContext context=rootOnly(b,root,actual.callee().immutablePlanAddress());var current=R8NativeActorLowering.privateFrameRows(b,context,bad);
        equal(b,current.worker(),root.worker(),bad);equal(b,current.workerGeneration(),root.workerGeneration(),bad);equal(b,current.actor(),root.actor(),bad);equal(b,current.actorGeneration(),root.actorGeneration(),bad);equal(b,current.activeScope(),frame.parentScope(),bad);
        equal(b,field(b,current.depthRow(),DEPTH,"current_depth"),frame.parentDepth(),bad);equal(b,field(b,current.depthRow(),DEPTH,"reserved_depth"),frame.reservedBefore(),bad);equal(b,field(b,current.depthRow(),DEPTH,"unknown_hold"),frame.unknownHold(),bad);
        Reg scope=lookup(b,table(b,root.directory(),OWNER,bad),frame.parentScope(),bad),recipient=lookup(b,table(b,root.directory(),OWNER,bad),frame.recipientScope(),bad);equal(b,field(b,scope,OWNER,"actor_id"),root.actor(),bad);equal(b,field(b,scope,OWNER,"scope_identity"),origin.parentScopeIdentity(),bad);equal(b,field(b,scope,OWNER,"lifetime_id"),origin.parentLifetime(),bad);
        equal(b,field(b,recipient,OWNER,"actor_id"),root.actor(),bad);equal(b,field(b,recipient,OWNER,"scope_identity"),frame.recipientIdentity(),bad);equal(b,field(b,recipient,OWNER,"lifetime_id"),frame.recipientLifetime(),bad);expectedField(b,recipient,OWNER,"scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),bad);require(b,not(b,eq(b,frame.parentScope(),frame.recipientScope())),bad);
        for(Reg observation:List.of(origin.authority(),origin.site(),origin.observation()))nonzero(b,observation,bad);
        Label noParent=b.label("private-receipt-root-source"),parentReady=b.label("private-receipt-parent-checked");b.branchZero(frame.parentDepth(),noParent);nonzero(b,origin.parentTicket(),bad);Reg cursor=b.literal(0),matched=b.literal(0);Label loop=b.label("private-receipt-parent-scan"),done=b.label("private-receipt-parent-found"),next=b.label("private-receipt-parent-next");
        b.mark(loop);b.branchZero(ult(b,cursor,handle.grant().capacity()),done);Reg row=rowAt(b,handle,cursor,bad);b.branchZero(eq(b,cell(b,row,"ticket_id"),origin.parentTicket()),next);
        if(origin.kind()==SourceKind.ADMITTED_CLEANUP_CALL||origin.kind()==SourceKind.ADMITTED_CALLBACK)require(b,binary(b,"OR",is(b,row,Phase.USER_ENTRY_READY),is(b,row,Phase.RETURN_PREPARED)),bad);
        else constant(b,cell(b,row,"phase"),contract().phases.get(Phase.USER_ENTRY_READY),bad);
        equal(b,cell(b,row,"worker_id"),root.worker(),bad);equal(b,cell(b,row,"worker_generation"),root.workerGeneration(),bad);equal(b,cell(b,row,"actor_id"),root.actor(),bad);equal(b,cell(b,row,"actor_generation"),root.actorGeneration(),bad);equal(b,checkedAdd(b,cell(b,row,"parent_depth"),b.literal(1),bad),frame.parentDepth(),bad);equal(b,cell(b,row,"recipient_scope"),frame.parentScope(),bad);equal(b,cell(b,row,"recipient_scope_identity"),origin.parentScopeIdentity(),bad);equal(b,cell(b,row,"recipient_lifetime"),origin.parentLifetime(),bad);b.binary("ADD",matched,matched,b.literal(1));b.mark(next);b.binary("ADD",cursor,cursor,b.literal(1));b.jump(loop);b.mark(done);constant(b,matched,1,bad);b.jump(parentReady);
        b.mark(noParent);constant(b,origin.parentTicket(),0,bad);if(origin.kind()==SourceKind.SEMANTIC_CALL)b.jump(bad);b.mark(parentReady);
        if(origin.kind()==SourceKind.SEMANTIC_CALL){
            nonzero(b,origin.slot(),bad);nonzero(b,origin.semanticSequence(),bad);nonzero(b,origin.admissionOrdinal(),bad);var exact=R8NativeActorLowering.currentIdentity(b,context,bad);equal(b,exact.frameSlot(),origin.slot(),bad);equal(b,exact.occurrenceSequence(),origin.semanticSequence(),bad);equal(b,exact.admissionOrdinal(),origin.admissionOrdinal(),bad);
            Reg occurrence=R8NativeActorLowering.privateFrameOccurrence(b,context,frame.parentDepth(),bad);equal(b,field(b,occurrence,"StepOccurrenceRecord","semantic_site"),origin.site(),bad);
        }else{constant(b,origin.slot(),0,bad);constant(b,origin.semanticSequence(),0,bad);constant(b,origin.admissionOrdinal(),0,bad);}
    }
    private static Map<String,Reg> immutable(R8WordBuilder b,Handle handle,Reservation actual){
        Root root=handle.root();FrameTicket frame=actual.frame();Source source=actual.source();Callee callee=actual.callee();
        return Map.ofEntries(Map.entry("ticket_id",actual.ticket().id()),Map.entry("row_generation",actual.ticket().generation()),
            Map.entry("worker_id",root.worker()),Map.entry("worker_generation",root.workerGeneration()),Map.entry("actor_id",root.actor()),Map.entry("actor_generation",root.actorGeneration()),
            Map.entry("parent_depth",frame.parentDepth()),Map.entry("reserved_before",frame.reservedBefore()),Map.entry("unknown_hold_before",frame.unknownHold()),
            Map.entry("parent_scope",frame.parentScope()),Map.entry("parent_scope_identity",source.parentScopeIdentity()),Map.entry("parent_lifetime",source.parentLifetime()),
            Map.entry("recipient_scope",frame.recipientScope()),Map.entry("recipient_scope_identity",frame.recipientIdentity()),Map.entry("recipient_lifetime",frame.recipientLifetime()),Map.entry("parent_ticket_id",source.parentTicket()),
            Map.entry("source_kind",sourceKind(b,source.kind())),Map.entry("source_authority",source.authority()),Map.entry("source_site",source.site()),Map.entry("source_occurrence_slot",source.slot()),
            Map.entry("source_semantic_sequence",source.semanticSequence()),Map.entry("source_admission_ordinal",source.admissionOrdinal()),Map.entry("source_observation",source.observation()),
            Map.entry("callee_function_registry_index",b.literal(callee.actual().entry().functionIndex())),Map.entry("callee_module_id",callee.module()),Map.entry("callee_module_generation",callee.moduleGeneration()),
            Map.entry("immutable_call_plan_address",callee.immutablePlanAddress()),Map.entry("frame_resource_reservation",frame.reservation()),Map.entry("physical_stack_grant",actual.physicalStackGrant()),
            Map.entry("cleanup_plan",callee.cleanupPlan()),Map.entry("continuation_plan",callee.continuationPlan()),Map.entry("variadic_binding",callee.variadicBinding()));
    }
    private static Map<String,Reg> backingWords(R8WordBuilder b,Root root,RoleBacking backing){
        Region region=backing.region();
        return Map.ofEntries(Map.entry("role",b.literal(backing.role().ordinal()+1)),Map.entry("allocation_id",region.allocation()),Map.entry("allocation_generation",region.generation()),
            Map.entry("physical_subrange",region.address()),Map.entry("extent_bytes",b.literal(backing.extent())),Map.entry("alignment_bytes",b.literal(backing.alignment())),
            Map.entry("allocation_kind",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND",region.space()))),Map.entry("expected_owner_actor",root.actor()),Map.entry("expected_owner_scope",region.scope()),
            Map.entry("expected_scope_kind",region.scopeCode(b)),Map.entry("expected_scope_identity",region.scopeIdentity()),Map.entry("expected_lifetime",region.lifetime()),
            Map.entry("expected_rights",backing.rights()),Map.entry("charge",region.charge()),Map.entry("arena_region_contract",region.regionContract()),Map.entry("exclusive_frame_reservation",backing.exclusiveReservation()),Map.entry("admission_observation",region.receipt()));
    }
    private static void digest(R8WordBuilder b,Reg row,FunctionCall actual,boolean writing,Label bad){
        Field field=contract().record.field("callsite_authority_digest");byte[] exact=actual.bytes();shape(field.width()==32&&exact.length==168,"Actual immutable CallPlan digest geometry differs");
        for(int j=0;j<4;j++){long expected=word(exact,120+j*8);if(writing)b.storeWord(row,field.offset()+j*8,b.literal(expected));else constant(b,loadWord(b,row,field.offset()+j*8),expected,bad);}
    }
    private static void backingShape(Reservation actual){
        FrameShape args=actual.callee().actual().entry().args(),result=actual.callee().actual().entry().result();
        for(Role key:Role.values()){
            long count=extent(args,result,key);RoleBacking selected=role(actual.backing(),key);
            shape(count==0?selected==null:selected!=null&&selected.extent()==count&&selected.alignment()==alignment(args,result,key),"Exact frame shape/role receipt population differs: "+key);
        }
    }
    private static void validateNewLocked(R8WordBuilder b,Handle handle,Reservation actual,Label bad){
        Root root=handle.root();FrameTicket frame=actual.frame();Callee callee=actual.callee();
        equal(b,actual.ticket().id(),frame.ticket(),bad);
        for(Reg proof:List.of(actual.ticket().id(),actual.ticket().generation(),frame.reservation(),actual.physicalStackGrant(),actual.preConsumptionObservation(),callee.module(),callee.moduleGeneration(),callee.cleanupPlan(),callee.continuationPlan()))nonzero(b,proof,bad);
        pointer(b,callee.immutablePlanAddress(),8,bad);constant(b,frame.startObservation(),0,bad);constant(b,frame.argumentsObservation(),0,bad);
        if(callee.actual().authority().variadicBinding()==null)constant(b,callee.variadicBinding(),0,bad);else nonzero(b,callee.variadicBinding(),bad);
        parentLocked(b,handle,actual,bad);
        for(int i=0;i<actual.backing().size();i++){
            RoleBacking left=actual.backing().get(i);verifyBackingLocked(b,handle,actual,left,bad);
            disjoint(b,left.region().address(),b.literal(left.extent()),handle.grant().address(),handle.grant().extent(),bad);
            disjoint(b,left.region().address(),b.literal(left.extent()),handle.grant().records(),handle.grant().recordsExtent(),bad);
            for(int j=0;j<i;j++){RoleBacking right=actual.backing().get(j);disjoint(b,left.region().address(),b.literal(left.extent()),right.region().address(),b.literal(right.extent()),bad);}
        }
    }
    /** Exclusive ranges are compared to all active, pending or held tickets regardless of allocation identity. */
    private static Reg findFreeAndExcludeLocked(R8WordBuilder b,Handle handle,Reservation actual,Authority authority,Label bad){
        Reg cursor=b.literal(0),free=b.literal(0);Label loop=b.label("private-receipt-reservation-scan"),done=b.label("private-receipt-reservation-scanned"),occupied=b.label("private-receipt-occupied"),next=b.label("private-receipt-scan-next");
        b.mark(loop);b.branchZero(ult(b,cursor,handle.grant().capacity()),done);Reg row=rowAt(b,handle,cursor,bad);
        b.branchZero(is(b,row,Phase.FREE),occupied);constant(b,cell(b,row,"ticket_id"),0,bad);constant(b,cell(b,row,"row_generation"),0,bad);
        b.branchZero(eq(b,free,b.literal(0)),next);
        b.move(free,row);b.jump(next);
        b.mark(occupied);nonzero(b,cell(b,row,"ticket_id"),bad);nonzero(b,cell(b,row,"row_generation"),bad);
        atMost(b,cell(b,row,"phase"),phase(b,Phase.UNKNOWN_HELD),bad);require(b,not(b,eq(b,cell(b,row,"ticket_id"),actual.ticket().id())),bad);
        Label terminal=b.label("private-receipt-terminal"),refused=b.label("private-receipt-refused-terminal"),reclaimed=b.label("private-receipt-reclaimed");
        b.branchZero(active(b,row),terminal);
        Reg sameWorker=and(b,eq(b,cell(b,row,"worker_id"),handle.root().worker()),eq(b,cell(b,row,"worker_generation"),handle.root().workerGeneration()));
        require(b,not(b,and(b,sameWorker,eq(b,cell(b,row,"parent_depth"),actual.frame().parentDepth()))),bad);
        for(Role key:Role.values()){
            Reg current=tuple(b,row,key,bad),bytes=part(b,current,"extent_bytes");Label absent=b.label("private-receipt-existing-role-absent");b.branchZero(bytes,absent);
            constant(b,part(b,current,"role"),key.ordinal()+1,bad);Reg address=part(b,current,"physical_subrange");nonzero(b,address,bad);
            for(RoleBacking candidate:actual.backing())disjoint(b,address,bytes,candidate.region().address(),b.literal(candidate.extent()),bad);
            b.mark(absent);
        }
        b.jump(next);
        b.mark(terminal);
        Root root=handle.root();
        b.branchZero(and(b,and(b,eq(b,cell(b,row,"worker_id"),root.worker()),eq(b,cell(b,row,"worker_generation"),root.workerGeneration())),and(b,eq(b,cell(b,row,"actor_id"),root.actor()),eq(b,cell(b,row,"actor_generation"),root.actorGeneration()))),next);
        Reg ack=cell(b,row,"retained_evidence");b.branchZero(ack,next);
        Ticket retired=new Ticket(cell(b,row,"ticket_id"),cell(b,row,"row_generation"));
        b.branchZero(is(b,row,Phase.CALLER_SETTLED),refused);
        nonzero(b,cell(b,row,"backing_release"),bad);requireReleased(b,row,bad);
        authority.transitionLocked(b,handle,retired,Phase.CALLER_SETTLED,Phase.FREE,ack,Map.of("retained_evidence",ack),bad);b.jump(reclaimed);
        b.mark(refused);require(b,is(b,row,Phase.UNENTERED_REFUSED),bad);
        authority.transitionLocked(b,handle,retired,Phase.UNENTERED_REFUSED,Phase.FREE,ack,Map.of("retained_evidence",ack),bad);
        b.mark(reclaimed);physicalFence(b);zero(b,row,b.literal(contract().record.stride()));physicalFence(b);
        b.branchZero(eq(b,free,b.literal(0)),next);b.move(free,row);
        b.mark(next);b.binary("ADD",cursor,cursor,b.literal(1));b.jump(loop);b.mark(done);nonzero(b,free,bad);b.pointer(free,"HEAP");return free;
    }
    /** All observation/grant capacity and backing must already be actually reserved; publish RESERVED only once. */
    static void reserve(R8WordBuilder b,Handle handle,Reservation actual,Authority authority,Label refused){
        Objects.requireNonNull(authority);backingShape(actual);
        Reg gate=handle.gate();Label bad=b.label("private-receipt-reservation-refused"),ready=b.label("private-receipt-reservation-published");acquire(b,gate);
        validateLocked(b,handle,bad);authority.reservationLocked(b,handle,actual,bad);validateNewLocked(b,handle,actual,bad);
        Reg row=findFreeAndExcludeLocked(b,handle,actual,authority,bad);Map<String,Reg> immutable=immutable(b,handle,actual);
        // Every potentially failing validation and pointer calculation is before the first receipt mutation.
        Map<Role,Reg> bases=new LinkedHashMap<>();for(Role key:Role.values())bases.put(key,tuple(b,row,key,bad));
        zero(b,row,b.literal(contract().record.stride()));
        for(var value:immutable.entrySet())put(b,row,value.getKey(),value.getValue());digest(b,row,actual.callee().actual(),true,bad);
        for(RoleBacking backing:actual.backing())for(var value:backingWords(b,handle.root(),backing).entrySet())write(b,bases.get(backing.role()),contract().backing,value.getKey(),value.getValue());
        put(b,row,"terminal_status",b.literal(UNSET));put(b,row,"caller_terminal_status",b.literal(UNSET));fencePhase(b,row,Phase.RESERVED);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(refused);b.mark(ready);
    }
    private static void exactRoleLocked(R8WordBuilder b,Handle handle,Reg row,Role key,RoleBacking backing,Label bad){
        Reg base=tuple(b,row,key,bad);
        if(backing==null){for(String field:contract().backing.fields().keySet())constant(b,part(b,base,field),0,bad);return;}
        for(var expected:backingWords(b,handle.root(),backing).entrySet())equal(b,part(b,base,expected.getKey()),expected.getValue(),bad);
        R8NativeFrameAdmission.verifyBackingLocked(b,handle.root(),backing.region(),backing.extent(),backing.alignment(),true,bad);
        Reg allocation=lookup(b,table(b,handle.root().directory(),ALLOCATION,bad),backing.region().allocation(),bad);equal(b,field(b,allocation,ALLOCATION,"rights_mask"),backing.rights(),bad);
    }
    /** No raw record pointer escapes the gate; the actual immutable and live role proof is reobserved. */
    static void verifyLocked(R8WordBuilder b,Handle handle,Reservation expected,Phase selected,Label bad){
        backingShape(expected);validateLocked(b,handle,bad);Reg row=findLocked(b,handle,expected.ticket(),bad);
        require(b,is(b,row,selected),bad);
        for(var value:immutable(b,handle,expected).entrySet())equal(b,cell(b,row,value.getKey()),value.getValue(),bad);digest(b,row,expected.callee().actual(),false,bad);
        for(Role key:Role.values())exactRoleLocked(b,handle,row,key,role(expected.backing(),key),bad);
    }
    static void verify(R8WordBuilder b,Handle handle,Reservation expected,Phase selected,Label unknown){
        Reg gate=handle.gate();Label bad=b.label("private-receipt-reobserve-invalid"),ready=b.label("private-receipt-reobserved");acquire(b,gate);verifyLocked(b,handle,expected,selected,bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    /** Resolve exact invocation by actual current worker and incoming four-place convention, without retaining a row address. */
    static Ticket resolveEntry(R8WordBuilder b,Handle handle,NativeContext received,FrameTicket frame,Frames material,Reg functionIndex,R8NativeHelperPlans.FunctionEntry entry,EntryProof proof,Authority authority,Label unknown){
        for(Role key:Role.values()){RoleBacking backing=role(proof.backing(),key);long count=extent(entry.args(),entry.result(),key);shape(count==0?backing==null:backing!=null&&backing.extent()==count&&backing.alignment()==alignment(entry.args(),entry.result(),key),"Exact actual callee entry role shape differs");}
        Reg gate=handle.gate();Label bad=b.label("private-receipt-entry-invalid"),ready=b.label("private-receipt-entry-selected");acquire(b,gate);validateLocked(b,handle,bad);
        Root root=handle.root();equal(b,received.context(),root.context(),bad);
        var current=R8NativeActorLowering.privateFrameRows(b,received,bad);
        equal(b,current.activeScope(),frame.parentScope(),bad);equal(b,field(b,current.depthRow(),DEPTH,"current_depth"),frame.parentDepth(),bad);
        equal(b,checkedAdd(b,frame.reservedBefore(),b.literal(1),bad),field(b,current.depthRow(),DEPTH,"reserved_depth"),bad);equal(b,frame.unknownHold(),field(b,current.depthRow(),DEPTH,"unknown_hold"),bad);
        Reg cursor=b.literal(0),count=b.literal(0),id=b.literal(0),generation=b.literal(0);Label loop=b.label("private-receipt-entry-scan"),done=b.label("private-receipt-entry-scanned"),next=b.label("private-receipt-entry-next");
        b.mark(loop);b.branchZero(ult(b,cursor,handle.grant().capacity()),done);Reg row=rowAt(b,handle,cursor,bad);b.branchZero(is(b,row,Phase.INVOCATION_START_INTENT),next);
        b.branchZero(eq(b,cell(b,row,"worker_id"),root.worker()),next);b.branchZero(eq(b,cell(b,row,"worker_generation"),root.workerGeneration()),next);b.branchZero(eq(b,cell(b,row,"parent_depth"),frame.parentDepth()),next);
        equal(b,cell(b,row,"actor_id"),root.actor(),bad);equal(b,cell(b,row,"actor_generation"),root.actorGeneration(),bad);
        equal(b,cell(b,row,"ticket_id"),frame.ticket(),bad);equal(b,cell(b,row,"frame_resource_reservation"),frame.reservation(),bad);equal(b,cell(b,row,"parent_scope"),frame.parentScope(),bad);
        equal(b,cell(b,row,"recipient_scope"),frame.recipientScope(),bad);equal(b,cell(b,row,"recipient_scope_identity"),frame.recipientIdentity(),bad);equal(b,cell(b,row,"recipient_lifetime"),frame.recipientLifetime(),bad);
        equal(b,cell(b,row,"reserved_before"),frame.reservedBefore(),bad);equal(b,cell(b,row,"unknown_hold_before"),frame.unknownHold(),bad);equal(b,cell(b,row,"callee_function_registry_index"),functionIndex,bad);
        equal(b,cell(b,row,"immutable_call_plan_address"),received.plan(),bad);equal(b,cell(b,row,"argument_start"),frame.startObservation(),bad);equal(b,cell(b,row,"argument_custody_committed"),frame.argumentsObservation(),bad);
        for(var value:proof.immutable().entrySet())equal(b,cell(b,row,value.getKey()),value.getValue(),bad);
        for(Role key:Role.values())exactRoleLocked(b,handle,row,key,role(proof.backing(),key),bad);
        for(String observation:List.of("depth_reserved","argument_start","argument_custody_committed","argument_packet_staged","invocation_dispatch_intent"))nonzero(b,cell(b,row,observation),bad);
        equal(b,received.arguments(),material.arguments().address(),bad);equal(b,received.stagedResult(),material.result().address(),bad);
        Map<Role,Region> expected=new LinkedHashMap<>();expected.put(Role.ARGUMENT_FRAME,material.arguments());expected.put(Role.ARGUMENT_BITMAP,material.argumentsBitmap());expected.put(Role.RESULT_FRAME,material.result());expected.put(Role.RESULT_BITMAP,material.resultBitmap());
        for(var role:expected.entrySet()){
            Reg actual=tuple(b,row,role.getKey(),bad);Region region=role.getValue();
            if(region==null){for(String field:contract().backing.fields().keySet())constant(b,part(b,actual,field),0,bad);continue;}
            constant(b,part(b,actual,"role"),role.getKey().ordinal()+1,bad);equal(b,part(b,actual,"physical_subrange"),region.address(),bad);equal(b,part(b,actual,"allocation_id"),region.allocation(),bad);equal(b,part(b,actual,"allocation_generation"),region.generation(),bad);
            equal(b,part(b,actual,"expected_owner_actor"),root.actor(),bad);equal(b,part(b,actual,"expected_owner_scope"),region.scope(),bad);equal(b,part(b,actual,"expected_scope_identity"),region.scopeIdentity(),bad);equal(b,part(b,actual,"expected_lifetime"),region.lifetime(),bad);
            expectedFieldForRole(b,actual,"allocation_kind","ENUM_ALLOCATION_KIND",region.space(),bad);equal(b,part(b,actual,"expected_scope_kind"),region.scopeCode(b),bad);
            equal(b,part(b,actual,"charge"),region.charge(),bad);equal(b,part(b,actual,"arena_region_contract"),region.regionContract(),bad);equal(b,part(b,actual,"admission_observation"),region.receipt(),bad);nonzero(b,part(b,actual,"exclusive_frame_reservation"),bad);
        }
        for(int j=0;j<4;j++)equal(b,loadWord(b,received.plan(),120+8L*j),loadWord(b,row,contract().record.field("callsite_authority_digest").offset()+8L*j),bad);
        b.move(id,cell(b,row,"ticket_id"));b.move(generation,cell(b,row,"row_generation"));b.binary("ADD",count,count,b.literal(1));
        authority.entryLocked(b,handle,new Ticket(id,generation),proof,bad);
        b.mark(next);b.binary("ADD",cursor,cursor,b.literal(1));b.jump(loop);b.mark(done);constant(b,count,1,bad);nonzero(b,generation,bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);return new Ticket(id,generation);
    }
    private static void expectedFieldForRole(R8WordBuilder b,Reg tuple,String field,String domain,String name,Label bad){constant(b,part(b,tuple,field),R8NativeSidecars.enumCode(domain,name),bad);}
    private static final Set<String> FAILURE=Set.of("terminal_detail","primary_failure","first_failure_observation","cleanup_outcome_evidence","resource_disposition_evidence");
    private static final Set<String> STATUS=Set.of("terminal_status","caller_terminal_status");
    private static final Set<String> TERMINAL=Set.of("callee_terminal","terminal_status","terminal_origin");
    private static Set<String> merged(Set<String> left,Set<String> right){Set<String> result=new LinkedHashSet<>(left);result.addAll(right);return Set.copyOf(result);}
    private static Set<String> permitted(Phase from,Phase to){
        return switch(to){
            case DEPTH_RESERVE_PENDING->Set.of("depth_reserve_claim");
            case DEPTH_RESERVED->Set.of("depth_reserved");
            case ARGUMENT_START->Set.of("argument_start");
            case ARGUMENTS_COMMITTED->Set.of("argument_custody_committed");
            case ARGUMENT_PACKET_READY->Set.of("argument_packet_staged");
            case INVOCATION_START_INTENT->Set.of("invocation_dispatch_intent");
            case ENTER_PENDING->Set.of("invocation_dispatch_observation");
            case ENTERED->Set.of("callee_entered");
            case USER_ENTRY_READY->Set.of("callee_entry_custody_ready");
            case RETURN_PREPARED->Set.of();
            case RETURN_STARTED->Set.of("return_start");
            case RETURN_CUSTODY_COMMITTED->Set.of("return_custody_committed");
            case RESULT_PACKET_READY->Set.of("result_packet_staged");
            case EXIT_PENDING->merged(merged(TERMINAL,FAILURE),Set.of("cleanup_terminal","scope_retirement"));
            case RETURN_READY->Set.of("depth_restored");
            case CALLER_CLAIM_PENDING->from==Phase.INVOCATION_START_INTENT?
                merged(merged(TERMINAL,FAILURE),Set.of("caller_claim","invocation_dispatch_observation")):Set.of("caller_claim");
            case CALLER_RECONCILE_PENDING->Set.of("caller_reconciliation_start");
            case UNENTERED_RELEASE_PENDING->Set.of("caller_reconciliation","caller_terminal_status","caller_failure_record","resource_disposition_evidence");
            case BACKING_RELEASE_PENDING->Set.of("caller_reconciliation","caller_terminal_status","caller_failure_record","resource_disposition_evidence","backing_release_start","depth_restored");
            case CALLER_SETTLED,UNENTERED_REFUSED->Set.of("caller_terminal_status","caller_failure_record","backing_release","resource_disposition_evidence","retained_evidence");
            case UNKNOWN_HELD->merged(merged(TERMINAL,FAILURE),Set.of("caller_terminal_status","caller_failure_record"));
            case FREE,RESERVED->Set.of();
        };
    }
    private static Set<String> required(Phase from,Phase to){
        return switch(to){
            case DEPTH_RESERVE_PENDING,DEPTH_RESERVED,ARGUMENT_START,ARGUMENTS_COMMITTED,ARGUMENT_PACKET_READY,INVOCATION_START_INTENT,ENTER_PENDING,ENTERED,USER_ENTRY_READY,RETURN_STARTED,RETURN_CUSTODY_COMMITTED,RESULT_PACKET_READY,RETURN_READY,CALLER_RECONCILE_PENDING->permitted(from,to);
            case EXIT_PENDING->merged(TERMINAL,Set.of("cleanup_terminal","scope_retirement"));
            case CALLER_CLAIM_PENDING->from==Phase.INVOCATION_START_INTENT?merged(TERMINAL,Set.of("caller_claim","invocation_dispatch_observation")):Set.of("caller_claim");
            case BACKING_RELEASE_PENDING->Set.of("backing_release_start");
            case CALLER_SETTLED->Set.of("backing_release","caller_terminal_status");
            case UNENTERED_REFUSED->from==Phase.BACKING_RELEASE_PENDING?Set.of("backing_release","caller_terminal_status","caller_failure_record"):Set.of("caller_terminal_status","caller_failure_record");
            default->Set.of();
        };
    }
    private static Reg effective(R8WordBuilder b,Reg row,Map<String,Reg> updates,String key){Reg value=updates.get(key);return value==null?cell(b,row,key):value;}
    private static void validateStatus(R8WordBuilder b,Reg row,Map<String,Reg> observed,boolean caller,Label bad){
        String key=caller?"caller_terminal_status":"terminal_status";Reg value=observed.get(key);if(value==null)return;
        atMost(b,value,b.literal(3),bad);Label success=b.label("private-receipt-terminal-success"),done=b.label("private-receipt-terminal-proved"),notBlocked=b.label("private-receipt-terminal-started");b.branchZero(value,success);
        nonzero(b,effective(b,row,observed,caller?"caller_failure_record":"terminal_detail"),bad);
        if(!caller){
            for(String detail:List.of("primary_failure","first_failure_observation","resource_disposition_evidence"))nonzero(b,effective(b,row,observed,detail),bad);
            constant(b,effective(b,row,observed,"terminal_origin"),0,bad);
        }
        if(caller){b.branchZero(eq(b,value,b.literal(3)),notBlocked);constant(b,cell(b,row,"argument_start"),0,bad);constant(b,cell(b,row,"invocation_dispatch_intent"),0,bad);b.mark(notBlocked);}
        b.jump(done);b.mark(success);
        constant(b,effective(b,row,observed,caller?"caller_failure_record":"terminal_detail"),0,bad);b.mark(done);
    }
    private static void validateUpdates(R8WordBuilder b,Reg row,Map<String,Reg> observed,Label unknown){
        for(var evidence:observed.entrySet()){
            String key=evidence.getKey();Reg value=evidence.getValue(),old=cell(b,row,key);
            if(STATUS.contains(key)){require(b,binary(b,"OR",eq(b,old,b.literal(UNSET)),eq(b,old,value)),unknown);}
            else{require(b,binary(b,"OR",eq(b,old,b.literal(0)),eq(b,old,value)),unknown);if(!key.equals("terminal_origin")&&!key.equals("terminal_detail"))nonzero(b,value,unknown);}
        }
        validateStatus(b,row,observed,false,unknown);validateStatus(b,row,observed,true,unknown);
    }
    private static void requireReleased(R8WordBuilder b,Reg row,Label bad){
        for(Role key:Role.values()){Reg base=tuple(b,row,key,bad),bytes=part(b,base,"extent_bytes"),released=cell(b,row,releaseField(key));Label absent=b.label("private-receipt-empty-role-release"),next=b.label("private-receipt-role-release-known");b.branchZero(bytes,absent);nonzero(b,released,bad);b.jump(next);b.mark(absent);constant(b,released,0,bad);b.mark(next);}
    }
    private static String releaseField(Role role){return roleField(role)+"_release";}
    private static void ownerLocked(R8WordBuilder b,Handle handle,Reg row,Label bad){
        Root root=handle.root();equal(b,cell(b,row,"worker_id"),root.worker(),bad);equal(b,cell(b,row,"worker_generation"),root.workerGeneration(),bad);equal(b,cell(b,row,"actor_id"),root.actor(),bad);equal(b,cell(b,row,"actor_generation"),root.actorGeneration(),bad);
    }
    /** A common custody START/commit uses this held form in the existing monitor -> atomic -> directory order. */
    static void advanceLocked(R8WordBuilder b,Handle handle,Ticket ticket,Phase from,Phase to,Reg transitionObservation,Map<String,Reg> observed,Authority authority,Label unknown){
        shape(from!=Phase.FREE&&to!=Phase.FREE&&contract().edges.get(from).contains(to),"Private receipt transition is not an adopted edge: "+from+" -> "+to);
        shape(permitted(from,to).containsAll(observed.keySet())&&observed.keySet().containsAll(required(from,to)),"Incorrect actual observation fields for receipt transition: "+from+" -> "+to);
        validateLocked(b,handle,unknown);Reg row=findLocked(b,handle,ticket,unknown);ownerLocked(b,handle,row,unknown);require(b,is(b,row,from),unknown);nonzero(b,transitionObservation,unknown);
        validateUpdates(b,row,observed,unknown);
        if(to==Phase.EXIT_PENDING){
            Reg status=observed.get("terminal_status");atMost(b,status,b.literal(1),unknown);
            if(from!=Phase.RESULT_PACKET_READY)nonzero(b,status,unknown);
        }
        if(to==Phase.CALLER_CLAIM_PENDING&&from==Phase.INVOCATION_START_INTENT)constant(b,observed.get("terminal_status"),3,unknown);
        if(to==Phase.CALLER_CLAIM_PENDING&&from==Phase.RETURN_READY){
            Reg status=cell(b,row,"terminal_status");atMost(b,status,b.literal(1),unknown);nonzero(b,cell(b,row,"callee_terminal"),unknown);nonzero(b,cell(b,row,"depth_restored"),unknown);
            Label terminal=b.label("private-receipt-terminal-packet-checked");b.branchZero(eq(b,status,b.literal(0)),terminal);nonzero(b,cell(b,row,"result_packet_staged"),unknown);b.mark(terminal);
        }
        if(to==Phase.CALLER_SETTLED||to==Phase.UNENTERED_REFUSED){
            Reg status=observed.get("caller_terminal_status");require(b,not(b,eq(b,status,b.literal(2))),unknown);
            if(to==Phase.UNENTERED_REFUSED)constant(b,status,3,unknown);
            if(from==Phase.BACKING_RELEASE_PENDING)requireReleased(b,row,unknown);
        }
        if(to==Phase.UNKNOWN_HELD){
            // Any actual earlier callee status remains immutable; the unresolved whole call must retain an uncertainty reference.
            shape(observed.containsKey("caller_terminal_status")&&observed.containsKey("caller_failure_record"),"UNKNOWN_HELD requires actual caller uncertainty and failure evidence");
            constant(b,observed.get("caller_terminal_status"),2,unknown);
        }
        // The authority reobserves exact protected grant/phase evidence (including all adopted guarded edges),
        // without calling out or acquiring the disjoint ledger gate. No field is published on a failed validation.
        authority.transitionLocked(b,handle,ticket,from,to,transitionObservation,Map.copyOf(observed),unknown);
        for(var evidence:observed.entrySet())put(b,row,evidence.getKey(),evidence.getValue());fencePhase(b,row,to);
    }
    static void advance(R8WordBuilder b,Handle handle,Ticket ticket,Phase from,Phase to,Reg transitionObservation,Map<String,Reg> observed,Authority authority,Label unknown){
        Reg gate=handle.gate();Label bad=b.label("private-receipt-transition-invalid"),ready=b.label("private-receipt-transition-published");acquire(b,gate);advanceLocked(b,handle,ticket,from,to,transitionObservation,observed,authority,bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    static Reg currentPhaseLocked(R8WordBuilder b,Handle handle,Ticket ticket,Label unknown){
        validateLocked(b,handle,unknown);Reg row=findLocked(b,handle,ticket,unknown);ownerLocked(b,handle,row,unknown);return cell(b,row,"phase");
    }
    /** Exact adopted dynamic prior phase: one protected hold publication, never a guessed terminal transition. */
    static void requireHoldAllowed(R8WordBuilder b,Reg actualPriorPhase,Label unknown){
        List<Long> allowed=contract().edges.entrySet().stream().filter(e->e.getValue().contains(Phase.UNKNOWN_HELD)).map(e->contract().phases.get(e.getKey())).sorted().toList();
        shape(!allowed.isEmpty(),"Actual adopted UNKNOWN_HELD predecessor population absent");
        long first=allowed.get(0),last=allowed.get(allowed.size()-1);
        shape(last-first+1==allowed.size(),"Actual adopted UNKNOWN_HELD predecessor interval is not contiguous");
        atMost(b,b.literal(first),actualPriorPhase,unknown);atMost(b,actualPriorPhase,b.literal(last),unknown);
    }
    static void holdUnknownLocked(R8WordBuilder b,Handle handle,Ticket ticket,Reg actualPriorPhase,Reg transitionObservation,Map<String,Reg> observed,Authority authority,Label unknown){
        shape(permitted(Phase.RESERVED,Phase.UNKNOWN_HELD).containsAll(observed.keySet())&&observed.containsKey("caller_terminal_status")&&observed.containsKey("caller_failure_record"),"Actual UNKNOWN_HELD observation population differs");
        validateLocked(b,handle,unknown);Reg row=findLocked(b,handle,ticket,unknown);ownerLocked(b,handle,row,unknown);equal(b,cell(b,row,"phase"),actualPriorPhase,unknown);requireHoldAllowed(b,actualPriorPhase,unknown);nonzero(b,transitionObservation,unknown);
        validateUpdates(b,row,observed,unknown);constant(b,observed.get("caller_terminal_status"),2,unknown);
        authority.holdUnknownLocked(b,handle,ticket,actualPriorPhase,transitionObservation,Map.copyOf(observed),unknown);
        for(var evidence:observed.entrySet())put(b,row,evidence.getKey(),evidence.getValue());fencePhase(b,row,Phase.UNKNOWN_HELD);
    }
    static void confirmUnknownLocked(R8WordBuilder b,Handle handle,Ticket ticket,Label unknown){
        validateLocked(b,handle,unknown);Reg row=findLocked(b,handle,ticket,unknown);ownerLocked(b,handle,row,unknown);require(b,is(b,row,Phase.UNKNOWN_HELD),unknown);
        constant(b,cell(b,row,"caller_terminal_status"),2,unknown);nonzero(b,cell(b,row,"caller_failure_record"),unknown);
    }
    static void verifyCommittedArguments(R8WordBuilder b,Handle handle,Ticket ticket,Reg observedStart,Reg observedCommit,Label unknown){
        Reg gate=handle.gate();Label bad=b.label("private-receipt-committed-arguments-invalid"),ready=b.label("private-receipt-committed-arguments-ready");acquire(b,gate);validateLocked(b,handle,bad);Reg row=findLocked(b,handle,ticket,bad);ownerLocked(b,handle,row,bad);
        require(b,is(b,row,Phase.ARGUMENTS_COMMITTED),bad);nonzero(b,observedStart,bad);nonzero(b,observedCommit,bad);equal(b,cell(b,row,"argument_start"),observedStart,bad);equal(b,cell(b,row,"argument_custody_committed"),observedCommit,bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    static void verifyClaimedPacket(R8WordBuilder b,Handle handle,Ticket ticket,Reg observedOrigin,Label unknown){
        Reg gate=handle.gate();Label bad=b.label("private-receipt-claimed-packet-invalid"),ready=b.label("private-receipt-claimed-packet-ready");acquire(b,gate);validateLocked(b,handle,bad);
        Reg row=findLocked(b,handle,ticket,bad);ownerLocked(b,handle,row,bad);require(b,is(b,row,Phase.CALLER_RECONCILE_PENDING),bad);constant(b,cell(b,row,"terminal_status"),0,bad);nonzero(b,cell(b,row,"caller_claim"),bad);nonzero(b,cell(b,row,"caller_reconciliation_start"),bad);
        equal(b,cell(b,row,"terminal_origin"),observedOrigin,bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    /** Reobserve the sealed caller packet and the actual already acquired dispatch prerequisites. */
    static void verifyPlainDispatch(R8WordBuilder b,Handle handle,Ticket ticket,Reg immutablePlan,Label unknown){
        Reg gate=handle.gate();Label bad=b.label("private-plain-dispatch-invalid"),ready=b.label("private-plain-dispatch-ready");
        acquire(b,gate);validateLocked(b,handle,bad);Reg row=findLocked(b,handle,ticket,bad);ownerLocked(b,handle,row,bad);
        require(b,is(b,row,Phase.ARGUMENT_PACKET_READY),bad);equal(b,cell(b,row,"immutable_call_plan_address"),immutablePlan,bad);
        for(String evidence:List.of("frame_resource_reservation","physical_stack_grant","depth_reserved","argument_start","argument_custody_committed","argument_packet_staged"))nonzero(b,cell(b,row,evidence),bad);
        constant(b,cell(b,row,"variadic_binding"),0,bad);constant(b,cell(b,row,"invocation_dispatch_intent"),0,bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    /** Read the actual previously claimed callee terminal or retained caller uncertainty.
     * The following reconciliation transition still consumes its own protected observation. */
    static Reg plainFailureObservation(R8WordBuilder b,Handle handle,Ticket ticket,Reg physicalStatus,int classification,Label unknown){
        shape(classification>=1&&classification<=3,"Actual private failed-call classification differs");
        Reg gate=handle.gate();Label bad=b.label("private-plain-failure-invalid"),ready=b.label("private-plain-failure-observed");
        acquire(b,gate);validateLocked(b,handle,bad);Reg row=findLocked(b,handle,ticket,bad);ownerLocked(b,handle,row,bad);
        constant(b,physicalStatus,classification,bad);constant(b,cell(b,row,"variadic_binding"),0,bad);
        Reg observed;
        if(classification==2){
            require(b,is(b,row,Phase.UNKNOWN_HELD),bad);constant(b,cell(b,row,"caller_terminal_status"),2,bad);
            observed=cell(b,row,"caller_failure_record");
        }else{
            require(b,is(b,row,Phase.CALLER_RECONCILE_PENDING),bad);constant(b,cell(b,row,"terminal_status"),classification,bad);
            nonzero(b,cell(b,row,"caller_claim"),bad);nonzero(b,cell(b,row,"caller_reconciliation_start"),bad);
            nonzero(b,cell(b,row,"first_failure_observation"),bad);nonzero(b,cell(b,row,"resource_disposition_evidence"),bad);
            observed=cell(b,row,"callee_terminal");
        }
        nonzero(b,observed,bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);return observed;
    }
    static Reg phaseValue(R8WordBuilder b,Phase phase){return phase(b,phase);}
    /** Claim and check actual physical status before permitting any ordinary result read or owner consumption. */
    static void claim(R8WordBuilder b,Handle handle,Ticket ticket,Phase from,Reg physicalStatus,Reg claimObservation,Map<String,Reg> observed,Authority authority,Label unknown){
        Reg gate=handle.gate();Label bad=b.label("private-receipt-claim-invalid"),ready=b.label("private-receipt-claim-published");acquire(b,gate);
        claimLocked(b,handle,ticket,from,physicalStatus,claimObservation,observed,authority,bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    static void claimLocked(R8WordBuilder b,Handle handle,Ticket ticket,Phase from,Reg physicalStatus,Reg claimObservation,Map<String,Reg> observed,Authority authority,Label bad){
        shape(from==Phase.RETURN_READY||from==Phase.INVOCATION_START_INTENT,"Only a proved terminal call can be claimed");
        shape(observed.containsKey("caller_claim"),"Actual one-shot claim observation is required");
        validateLocked(b,handle,bad);Reg row=findLocked(b,handle,ticket,bad);
        Reg expected=from==Phase.RETURN_READY?cell(b,row,"terminal_status"):observed.get("terminal_status");
        shape(expected!=null,"Actual positive refusal observation required");equal(b,expected,physicalStatus,bad);equal(b,claimObservation,observed.get("caller_claim"),bad);
        advanceLocked(b,handle,ticket,from,Phase.CALLER_CLAIM_PENDING,claimObservation,observed,authority,bad);
    }
    /** Exact per-role release observation follows actual release under the prior pending receipt; replay is forbidden. */
    static void beforeRoleRelease(R8WordBuilder b,Handle handle,Ticket ticket,RoleBacking expected,Label unknown){
        Reg gate=handle.gate();Label bad=b.label("private-receipt-release-claim-invalid"),ready=b.label("private-receipt-release-claim-ready");acquire(b,gate);validateLocked(b,handle,bad);Reg row=findLocked(b,handle,ticket,bad);ownerLocked(b,handle,row,bad);
        require(b,is(b,row,Phase.BACKING_RELEASE_PENDING),bad);nonzero(b,cell(b,row,"backing_release_start"),bad);constant(b,cell(b,row,releaseField(expected.role())),0,bad);
        exactRoleLocked(b,handle,row,expected.role(),expected,bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    static void roleReleased(R8WordBuilder b,Handle handle,Ticket ticket,Role role,Reg actualObservation,Authority authority,Label unknown){
        Reg gate=handle.gate();Label bad=b.label("private-receipt-release-invalid"),ready=b.label("private-receipt-role-released");acquire(b,gate);validateLocked(b,handle,bad);Reg row=findLocked(b,handle,ticket,bad);ownerLocked(b,handle,row,bad);
        require(b,is(b,row,Phase.BACKING_RELEASE_PENDING),bad);nonzero(b,cell(b,row,"backing_release_start"),bad);nonzero(b,part(b,tuple(b,row,role,bad),"extent_bytes"),bad);constant(b,cell(b,row,releaseField(role)),0,bad);nonzero(b,actualObservation,bad);
        authority.roleReleaseLocked(b,handle,ticket,role,actualObservation,bad);put(b,row,releaseField(role),actualObservation);physicalFence(b);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    /** Known terminal rows remain charged until the independently retained exact full evidence is acknowledged. */
    static void recycle(R8WordBuilder b,Handle handle,Ticket ticket,Phase from,Reg durableAck,Authority authority,Label unknown){
        shape(from==Phase.CALLER_SETTLED||from==Phase.UNENTERED_REFUSED,"Unresolved receipts cannot be recycled");Reg gate=handle.gate();Label bad=b.label("private-receipt-recycle-invalid"),ready=b.label("private-receipt-recycled");acquire(b,gate);validateLocked(b,handle,bad);Reg row=findLocked(b,handle,ticket,bad);
        require(b,is(b,row,from),bad);ownerLocked(b,handle,row,bad);nonzero(b,durableAck,bad);equal(b,cell(b,row,"retained_evidence"),durableAck,bad);
        if(from==Phase.CALLER_SETTLED){nonzero(b,cell(b,row,"backing_release"),bad);requireReleased(b,row,bad);}
        authority.transitionLocked(b,handle,ticket,from,Phase.FREE,durableAck,Map.of("retained_evidence",durableAck),bad);physicalFence(b);zero(b,row,b.literal(contract().record.stride()));physicalFence(b);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    /** Detach this actual worker's TLS pointer only after known retirement. Known rows remain process-owned; unresolved rows prohibit detach. */
    static void detachWorker(R8WordBuilder b,Handle handle,R8NativeRuntimeRoot.WorkerSlot slot,Reg actualRetirement,BootstrapAuthority authority,Label unknown){
        nonzero(b,actualRetirement,unknown);Root root=handle.root();R8NativeRuntimeRoot.worker(b,slot,root,unknown);
        Reg gate=handle.gate();Label bad=b.label("private-receipt-detachment-invalid"),ready=b.label("private-receipt-detached");acquire(b,gate);validateLocked(b,handle,bad);
        equal(b,loadWord(b,slot.address(),0),handle.grant().address(),bad);
        Reg cursor=b.literal(0);Label loop=b.label("private-receipt-detach-scan"),done=b.label("private-receipt-detach-scanned"),next=b.label("private-receipt-detach-next");
        b.mark(loop);b.branchZero(ult(b,cursor,handle.grant().capacity()),done);Reg row=rowAt(b,handle,cursor,bad);b.branchZero(active(b,row),next);
        Reg same=and(b,eq(b,cell(b,row,"worker_id"),root.worker()),eq(b,cell(b,row,"worker_generation"),root.workerGeneration()));constant(b,same,0,bad);b.mark(next);b.binary("ADD",cursor,cursor,b.literal(1));b.jump(loop);b.mark(done);
        Reg start=Objects.requireNonNull(authority.claimDetachmentLocked(b,handle,slot,actualRetirement,bad));nonzero(b,start,bad);b.storeWord(slot.address(),0,b.literal(0));physicalFence(b);constant(b,loadWord(b,slot.address(),0),0,bad);authority.publishDetachmentLocked(b,handle,slot,start,bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
}
