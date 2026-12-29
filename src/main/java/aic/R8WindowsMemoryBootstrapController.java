package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Claim;
import aic.R8NativeLedgerBootstrap.ClaimState;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeMemoryBootstrap.Admission;
import aic.R8NativeMemoryBootstrap.Publication;
import aic.R8NativeMemoryBootstrap.Result;
import aic.R8NativeMemoryBootstrap.Table;
import aic.R8NativeSidecars.Field;
import aic.R8NativeSidecars.Geometry;
import aic.R8NativeSidecars.ObservedRecord;
import aic.R8NativeSidecars.RecordImage;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ManagedMeter.CounterKey;
import aic.R8ManagedMeter.Metric;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/** Actual Windows process-local D08 memory metadata controller before native payload admission. */
final class R8WindowsMemoryBootstrapController implements R8NativeMemoryBootstrap.Controller {
    private static final List<Geometry> TABLES=R8NativeSidecars.geometries().stream().filter(g->g.tableOrdinal()!=null).sorted(Comparator.comparingInt(Geometry::tableOrdinal)).toList();
    private enum State { LOCAL, TARGETS_MAPPED, ADMITTED, CLAIMED, PUBLISHED, REFUSED, UNKNOWN }

    record TableSelection(String geometryId,int capacity,long maximumCharge){
        TableSelection{Objects.requireNonNull(geometryId);require(capacity>=0&&((capacity==0)==(maximumCharge==0))&&maximumCharge>=0,"Actual selected memory table capacity or charge differs");}
    }
    private record RawSlot(String role,R8WindowsProtectedMapping mapping,Region region){}
    record Slot(String role,R8WindowsProtectedMapping mapping,Region region,Ref roleAssignment){
        Slot{Objects.requireNonNull(role);Objects.requireNonNull(mapping);Objects.requireNonNull(region);Objects.requireNonNull(roleAssignment);}
        Allocation allocation(){return region.allocation();}
    }
    record TableBacking(Geometry geometry,long generation,int capacity,Slot slot){
        TableBacking{Objects.requireNonNull(geometry);require(generation>0&&capacity>=0&&(capacity==0)==(slot==null),"Actual memory table backing differs");}
    }
    record Preallocated(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Slot directory,List<TableBacking> tables,
                        long processScope,long domainGeneration,Ref selection,Map<Allocation,Ref> roles){
        Preallocated{
            for(Object value:List.of(binding,heap,supervisor,directory,selection))Objects.requireNonNull(value);
            tables=List.copyOf(tables);roles=Map.copyOf(roles);require(processScope>0&&domainGeneration>0&&tables.size()==19,"Actual preallocated memory directory population differs");
        }
        List<Slot> slots(){List<Slot> all=new ArrayList<>();all.add(directory);for(TableBacking table:tables)if(table.slot()!=null)all.add(table.slot());return List.copyOf(all);}
    }
    /** Installed actual authority admits each existing record/reference and non-directory extent. */
    record InitialRows(Map<String,List<RecordImage>> rows,R8NativeSidecars.Authority authority,Ref actualSource){
        InitialRows{
            Map<String,List<RecordImage>> immutable=new LinkedHashMap<>();rows.forEach((kind,values)->immutable.put(kind,List.copyOf(values)));
            rows=Map.copyOf(immutable);Objects.requireNonNull(authority);Objects.requireNonNull(actualSource);
        }
    }
    private final Preallocated local;
    private final R8NativeLedgerBootstrap.Result ledger;
    private final R8WindowsProtectedMapping.TargetView ledgerTarget;
    private final R8WindowsGuard.NativeRootGate gate;
    private final R8ActorLedger.ActorRecord actor;
    private final InitialRows initial;
    private final R8SymbolJson.Checkpoint check;
    private final Map<Allocation,R8WindowsProtectedMapping.TargetView> targets=new LinkedHashMap<>();
    private final Map<Allocation,R8WindowsProtectedMapping.InitializedTargetView> initialized=new LinkedHashMap<>();
    private final Map<Allocation,Ref> knownTargetRetirements=new LinkedHashMap<>();
    private final Map<Allocation,Slot> slots=new LinkedHashMap<>();
    private State state=State.LOCAL;
    private Admission admission;private Claim start;private Publication publication;private Ref fullPublication;
    private long heapUsed;private Ref actualAccounting;

    /** Allocate the exact directory and selected table extents before the common ledger snapshot. */
    static Preallocated preallocate(R8WindowsStartupAllocator allocator,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,
                                    long directoryMaximumCharge,List<TableSelection> requested,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(allocator);Objects.requireNonNull(heap);Objects.requireNonNull(supervisor);Objects.requireNonNull(check);
        requested=List.copyOf(requested);
        require(TABLES.size()==19&&R8NativeSidecars.stride("MemoryDirectoryPrefix")==80&&R8NativeSidecars.stride("TableDescriptor")==80
                &&requested.size()==TABLES.size()&&directoryMaximumCharge>=1600,"Actual selected D08 memory startup geometry differs");
        Binding b=heap.binding();require(allocator.local().ledger().binding().equals(b),"Actual Windows startup allocator belongs to another action");
        long cap=b.grant().profile().cap("native_heap"),required=1600;
        require(directoryMaximumCharge<=cap,"Actual memory directory charge allowance exceeds selected cap");
        for(int i=0;i<TABLES.size();i++){
            Geometry geometry=TABLES.get(i);TableSelection table=requested.get(i);
            require(geometry.id().equals(table.geometryId()),"Exact adopted memory table order differs");
            long bytes=Math.multiplyExact((long)table.capacity(),geometry.stride());
            require(table.maximumCharge()>=bytes&&table.maximumCharge()<=cap,"Actual memory table selected backing exceeds bound");
            required=Math.addExact(required,bytes);
        }
        require(required<=cap,"Actual selected D08 memory backing exceeds native heap cap");
        check.check();long processScope=heap.allocateIdentity(),domainGeneration=heap.allocateIdentity();
        long[] generations=new long[TABLES.size()];
        for(int i=0;i<generations.length;i++)generations[i]=heap.allocateIdentity();
        RawSlot directory=allocate(allocator,"MEMORY_DIRECTORY",1600,directoryMaximumCharge,check);
        List<RawSlot> raw=new ArrayList<>();
        for(int i=0;i<TABLES.size();i++){
            check.check();TableSelection table=requested.get(i);Geometry geometry=TABLES.get(i);
            raw.add(table.capacity()==0?null:allocate(allocator,"MEMORY_TABLE_"+geometry.id(),Math.multiplyExact((long)table.capacity(),geometry.stride()),table.maximumCharge(),check));
        }
        List<Map<String,Object>> descriptors=new ArrayList<>();
        for(int i=0;i<TABLES.size();i++)descriptors.add(Json.obj("geometry",TABLES.get(i).id(),"generation",Long.toString(generations[i]),
                "capacity",Integer.toString(requested.get(i).capacity()),"backing",raw.get(i)==null?null:slotWire(raw.get(i))));
        Ref selection=supervisor.retainMetadata("native-memory-local-selection",Json.obj("kind","ACTUAL_NATIVE_MEMORY_BOOTSTRAP_SELECTION","identity",b.plan().identity(),
                "lease_id",heap.lease().leaseId(),"process_scope",Long.toString(processScope),"domain_generation",Long.toString(domainGeneration),
                "directory",slotWire(directory),"tables",descriptors));
        Map<Allocation,Ref> roles=new LinkedHashMap<>();
        Slot root=assign(b,heap,supervisor,directory,selection,roles);
        List<TableBacking> tables=new ArrayList<>();
        for(int i=0;i<TABLES.size();i++){
            check.check();RawSlot item=raw.get(i);
            tables.add(new TableBacking(TABLES.get(i),generations[i],requested.get(i).capacity(),item==null?null:assign(b,heap,supervisor,item,selection,roles)));
        }
        return new Preallocated(b,heap,supervisor,root,tables,processScope,domainGeneration,selection,roles);
    }
    private static RawSlot allocate(R8WindowsStartupAllocator allocator,String role,long bytes,long maximum,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        R8WindowsProtectedMapping mapping=allocator.allocateAdditional(bytes,maximum,check);return new RawSlot(role,mapping,mapping.localRegion(0,bytes));
    }
    private static Map<String,Object> slotWire(RawSlot raw){return slotWire(raw.role(),raw.region());}
    private static Map<String,Object> slotWire(String role,Region region){
        Allocation a=region.allocation();return Json.obj("role",role,"allocation_ref",a.receipt().wire(),"allocation_id",Long.toString(a.allocation()),
                "allocation_generation",Long.toString(a.generation()),"charge",Long.toString(a.charge()),"mapping_identity",a.mappingIdentity(),
                "region_address",region.address().toString(),"region_bytes",Long.toString(region.bytes()),"mapped_bytes",Long.toString(a.mappedBytes()),"charged_bytes",Long.toString(a.chargedBytes()));
    }
    private static Slot assign(Binding b,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,RawSlot raw,Ref selection,Map<Allocation,Ref> roles){
        Allocation a=raw.region().allocation();Ref role=supervisor.retainMetadata("native-memory-backing-role",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT",
                "identity",b.plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",a.receipt().wire(),"role",raw.role(),"selection_ref",selection.wire(),"backing",slotWire(raw)));
        heap.assignBootstrapRole(heap.reservationFor(a),role);require(roles.putIfAbsent(a,role)==null,"Actual memory allocation received two roles");
        return new Slot(raw.role(),raw.mapping(),raw.region(),role);
    }
    /** Exact descriptor for an installed producer to bind its actual 19 initial row lists. */
    static List<Map<String,Object>> initialPopulation(Preallocated local,Map<String,List<RecordImage>> rows,R8SymbolJson.Checkpoint check){
        require(rows.keySet().equals(new HashSet<>(TABLES.stream().map(Geometry::id).toList())),"Actual initial memory table population differs");
        List<Map<String,Object>> result=new ArrayList<>();
        for(TableBacking table:local.tables()){
            List<RecordImage> values=rows.get(table.geometry().id());require(values.size()<=table.capacity(),"Actual initial table rows exceed selected capacity");
            MessageDigest digest=sha256();ByteBuffer bytes=ByteBuffer.allocate(table.geometry().stride()).order(ByteOrder.LITTLE_ENDIAN);
            Set<String> fields=Set.copyOf(table.geometry().fields().stream().map(Field::name).toList());
            for(RecordImage row:values){
                check.check();require(row.geometry()==table.geometry()&&row.values().keySet().equals(fields),"Actual initial memory row shape differs");
                bytes.clear();
                for(Field field:table.geometry().fields()){
                    BigInteger word=row.word(field.name());require(word.signum()>=0&&word.bitLength()<=64,"Actual initial memory word is outside U64");
                    bytes.putLong(field.offset(),word.longValue());
                }
                digest.update(bytes.array());
            }
            result.add(Json.obj("geometry",table.geometry().id(),"capacity",Integer.toString(table.capacity()),"generation",Long.toString(table.generation()),
                    "initial_count",Integer.toString(values.size()),"initial_rows_sha256",HexFormat.of().formatHex(digest.digest()),
                    "actual_role_assignment_ref",table.slot()==null?null:table.slot().roleAssignment().wire()));
        }
        return List.copyOf(result);
    }

    R8WindowsMemoryBootstrapController(Preallocated local,R8NativeLedgerBootstrap.Result ledger,R8WindowsProtectedMapping.TargetView ledgerTarget,
                                      R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord actor,InitialRows initial,R8SymbolJson.Checkpoint check){
        this.local=Objects.requireNonNull(local);this.ledger=Objects.requireNonNull(ledger);this.ledgerTarget=Objects.requireNonNull(ledgerTarget);
        this.gate=Objects.requireNonNull(gate);this.actor=Objects.requireNonNull(actor);this.initial=Objects.requireNonNull(initial);this.check=Objects.requireNonNull(check);
        for(Slot slot:local.slots())require(slots.putIfAbsent(slot.allocation(),slot)==null,"Actual selected memory allocation repeated");
        verifySources();
    }
    Result initialize()throws R8ExecutionGuard.GuardFailure{
        require(state==State.LOCAL,"Actual Windows memory bootstrap already attempted");
        try{
            return gate.withSuspendedRoot(actor,(ownedProcess,gateRef)->{
                require(gate.proof().evidence().equals(gateRef),"Actual memory startup gate differs");
                verifySources();
                try{
                    for(Slot slot:local.slots()){
                        check.check();var target=slot.mapping().mapFreshTarget(gate,actor,slot.roleAssignment(),check);
                        targets.put(slot.allocation(),target);
                    }
                }catch(R8ExecutionGuard.GuardFailure failure){
                    if(!failure.startedUnknown()){
                        try{cancelTargets();state=State.REFUSED;}catch(RuntimeException|R8ExecutionGuard.GuardFailure close){failure.addSuppressed(close);holdAll(failure);throw guard("Actual partial memory target cancellation unresolved",true,failure);}
                    }
                    else holdAll(failure);
                    throw failure;
                }
                state=State.TARGETS_MAPPED;
                return initializeWithinViews(0,local.slots());
            });
        }catch(R8ExecutionGuard.GuardFailure failure){
            if(failure.startedUnknown()||state!=State.REFUSED){holdAll(failure);throw guard("Actual Windows protected memory initialization unresolved",true,failure);}
            throw failure;
        }catch(RuntimeException failure){holdAll(failure);throw guard("Actual Windows protected memory initialization unresolved",true,failure);}
    }
    private Result initializeWithinViews(int index,List<Slot> all)throws R8ExecutionGuard.GuardFailure{
        if(index==all.size())return R8NativeMemoryBootstrap.initialize(local.binding(),ledger,this,check);
        return all.get(index).mapping().withGatedInitialization(gate,actor,()->initializeWithinViews(index+1,all),check);
    }
    Map<Allocation,R8WindowsProtectedMapping.TargetView> initialTargets(){return Map.copyOf(targets);}
    Map<Allocation,R8WindowsProtectedMapping.InitializedTargetView> initializedTargets(){return Map.copyOf(initialized);}
    Map<Allocation,Ref> knownTargetRetirements(){return Map.copyOf(knownTargetRetirements);}

    private void verifySources(){
        Binding b=local.binding();R8ProtectedActorAuthority.NativeGate actualGate=gate.proof();
        require(actualGate.root().equals(actor),"Actual memory native process differs");
        local.supervisor().nativeActorAuthority().verifyNativeGate(b.plan().operationId(),actualGate);
        Map<String,Object> selection=proof(local.selection(),"ACTUAL_NATIVE_MEMORY_BOOTSTRAP_SELECTION");
        same(selection,"process_scope",Long.toString(local.processScope()));same(selection,"domain_generation",Long.toString(local.domainGeneration()));
        same(selection,"directory",slotWire(local.directory().role(),local.directory().region()));
        List<Map<String,Object>> tableSelection=new ArrayList<>();
        for(TableBacking table:local.tables())tableSelection.add(Json.obj("geometry",table.geometry().id(),"generation",Long.toString(table.generation()),
                "capacity",Integer.toString(table.capacity()),"backing",table.slot()==null?null:slotWire(table.slot().role(),table.slot().region())));
        same(selection,"tables",tableSelection);
        require(local.roles().keySet().equals(slots.keySet()),"Actual D08 role allocation population differs");
        for(Slot slot:local.slots()){
            require(slot.roleAssignment().equals(local.roles().get(slot.allocation())),"Actual D08 role assignment reference differs");
            local.heap().verifyBootstrapRole(local.heap().reservationFor(slot.allocation()),slot.roleAssignment());
            Map<String,Object> assigned=proof(slot.roleAssignment(),"ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT");
            same(assigned,"allocation_ref",slot.allocation().receipt().wire());same(assigned,"selection_ref",local.selection().wire());
            same(assigned,"role",slot.role());same(assigned,"backing",slotWire(slot.role(),slot.region()));
        }
        local.supervisor().verifyControllerNativeProof(ledger.publication().observed());
        Map<String,Object> physical=proof(ledgerTarget.observed(),"ACTUAL_NATIVE_BOOTSTRAP_TARGET_VIEW");
        local.heap().verifyWindowsTargetView(local.heap().reservationFor(ledger.admission().ledger().allocation()),ledgerTarget.observed(),actualGate);
        require(ledgerTarget.actual().root().equals(actor.birth().identity())&&ledgerTarget.actual().gateProof().equals(actualGate.evidence())&&ledgerTarget.actual().address().equals(ledger.admission().ledger().allocation().base()),"Actual common ledger target geometry differs");
        same(physical,"allocation_ref",ledger.admission().ledger().allocation().receipt().wire());same(physical,"mapping_admission_ref",ledgerTarget.admission().wire());
        same(physical,"actual_gate_ref",actualGate.evidence().wire());same(physical,"actual_root_birth_ref",actor.birth().observation().wire());
        same(physical,"local_publication_ref",ledger.publication().observed().wire());same(physical,"actual_exact_same_va",true);
        same(physical,"actual_complete_target_byte_readback",true);
        Ref reserve=local.heap().localLedgerTransactionCompletion(local.heap().reservationFor(ledger.admission().ledger().allocation()));same(physical,"actual_ledger_reservation_completion_ref",reserve.wire());
        actualAccounting=ledger.admission().initialAccounting();
        Map<String,Object> accounting=proof(actualAccounting,"ACTUAL_NATIVE_BOOTSTRAP_HEAP_ACCOUNTING");
        same(accounting,"reserved","0");same(accounting,"unknown","0");
        heapUsed=Long.parseLong(Json.text(accounting.get("used")));require(heapUsed>=0&&heapUsed<=b.grant().profile().cap("native_heap"),"Actual initial memory heap accounting unavailable");
        Set<Object> admitted=new HashSet<>(Json.array(accounting.get("allocation_receipts")));
        for(Slot slot:local.slots())require(admitted.contains(slot.allocation().receipt().wire()),"Actual initial memory mapping missing from common ledger accounting");
        var heapCounter=ledger.admission().initialCounters().get(new CounterKey(Metric.NATIVE_HEAP,b.runtime().ledgerId()));
        require(heapCounter!=null&&heapCounter.used()==heapUsed,"Actual heap accounting differs from common ledger counter");
        Map<String,Object> source=proof(initial.actualSource(),"ACTUAL_NATIVE_MEMORY_INITIAL_SOURCE");
        same(source,"memory_selection_ref",local.selection().wire());same(source,"actual_gate_ref",actualGate.evidence().wire());same(source,"actual_root_birth_ref",actor.birth().observation().wire());
        same(source,"process_scope",Long.toString(local.processScope()));same(source,"domain_generation",Long.toString(local.domainGeneration()));
        same(source,"actual_common_ledger_publication_ref",ledger.publication().observed().wire());same(source,"actual_common_ledger_target_view_ref",ledgerTarget.observed().wire());
        same(source,"actual_initial_tables",initialPopulation(local,initial.rows(),check));
        local.supervisor().verifyControllerNativeProof(Ref.read(source.get("actual_authority_ref")));
    }
    @Override public Admission prepare(Binding binding,R8NativeLedgerBootstrap.Result actualLedger,List<Geometry> exactTables){
        require(state==State.TARGETS_MAPPED&&local.binding().equals(binding)&&ledger.equals(actualLedger)&&TABLES.equals(exactTables)&&targets.size()==slots.size(),"Actual D08 memory initialization plan differs");
        verifySources();List<Table> tables=new ArrayList<>();
        for(var target:targets.entrySet())local.heap().verifyWindowsTargetView(local.heap().reservationFor(target.getKey()),target.getValue().observed(),gate.proof());
        for(TableBacking table:local.tables())tables.add(new Table(table.geometry(),table.generation(),table.capacity(),table.slot()==null?null:table.slot().region(),initial.rows().get(table.geometry().id())));
        Ref reservation=local.supervisor().retainMetadata("native-memory-gated-initialization-reservation",Json.obj("kind","ACTUAL_NATIVE_MEMORY_BOOTSTRAP_RESERVATION",
                "identity",binding.plan().identity(),"lease_id",local.heap().lease().leaseId(),"memory_selection_ref",local.selection().wire(),"actual_initial_source_ref",initial.actualSource().wire(),
                "actual_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",actor.birth().observation().wire(),"actual_heap_accounting_ref",actualAccounting.wire(),
                "allocations",slots.keySet().stream().map(a->a.receipt().wire()).toList(),"target_views",targets.values().stream().map(t->t.observed().wire()).toList()));
        admission=new Admission(reservation,initial.actualSource(),actualAccounting,local.processScope(),local.domainGeneration(),local.directory().region(),tables,heapUsed);state=State.ADMITTED;return admission;
    }
    @Override public void verifyAdmission(Binding binding,R8NativeLedgerBootstrap.Result actualLedger,Admission actual){
        require(state==State.ADMITTED&&local.binding().equals(binding)&&ledger.equals(actualLedger)&&actual.equals(admission),"Actual Windows memory admission occurrence differs");
        verifySources();local.supervisor().verifyControllerNativeProof(actual.reservation());
        for(var target:targets.entrySet())local.heap().verifyWindowsTargetView(local.heap().reservationFor(target.getKey()),target.getValue().observed(),gate.proof());
    }
    @Override public Claim claim(Binding binding,Admission actual)throws R8ExecutionGuard.GuardFailure{
        verifyAdmission(binding,ledger,actual);
        start=local.heap().beginGatedInitialization(actual.reservation(),List.copyOf(slots.keySet()),gate.proof());state=State.CLAIMED;
        for(Slot slot:slots.values()){check.check();slot.mapping().begin(start,check);}
        return start;
    }
    @Override public void verifyClaim(Binding b,Admission actual,Claim claim){
        require(state==State.CLAIMED&&local.binding().equals(b)&&actual.equals(admission)&&claim.equals(start)&&claim.state()==ClaimState.STARTED,"Actual D08 memory initialization claim differs");
        local.supervisor().nativeActorAuthority().verifyNativeGate(b.plan().operationId(),gate.proof());local.supervisor().verifyControllerNativeProof(claim.evidence());
    }
    private Slot exactRegion(Region region){
        Slot slot=slots.get(region.allocation());require(slot!=null&&slot.region().equals(region),"Actual protected D08 region not admitted");return slot;
    }
    @Override public byte[] read(Admission actual,Region region,long offset,int bytes)throws R8ExecutionGuard.GuardFailure{
        verifyClaim(local.binding(),actual,start);return exactRegion(region).mapping().read(start,region,offset,bytes);
    }
    @Override public void write(Admission actual,Claim claim,Region region,long offset,byte[] value)throws R8ExecutionGuard.GuardFailure{
        verifyClaim(local.binding(),actual,claim);exactRegion(region).mapping().write(claim,region,offset,value);
    }
    @Override public void fence(Admission actual,Claim claim){
        verifyClaim(local.binding(),actual,claim);for(Slot slot:slots.values())slot.mapping().fence(claim);
    }
    @Override public Publication publish(Binding binding,Admission actual,Claim claim)throws R8ExecutionGuard.GuardFailure{
        verifyClaim(binding,actual,claim);fence(actual,claim);
        List<Map<String,Object>> readbacks=new ArrayList<>();
        for(Slot slot:slots.values()){
            Allocation a=slot.allocation();Region full=new Region(a,a.base(),a.mappedBytes());MessageDigest digest=sha256();
            for(long offset=0;offset<a.mappedBytes();){
                check.check();int count=(int)Math.min(8192L,a.mappedBytes()-offset);
                digest.update(slot.mapping().read(claim,full,offset,count));offset=Math.addExact(offset,count);
            }
            readbacks.add(Json.obj("allocation_ref",a.receipt().wire(),"mapping_identity",a.mappingIdentity(),"mapped_bytes",Long.toString(a.mappedBytes()),"sha256",HexFormat.of().formatHex(digest.digest())));
        }
        fullPublication=local.supervisor().retainMetadata("native-memory-gated-initialization-publication",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_GATED_INITIALIZATION_PUBLICATION",
                "identity",binding.plan().identity(),"lease_id",local.heap().lease().leaseId(),"bootstrap_reservation_ref",claim.reservation().wire(),"claim_ref",claim.evidence().wire(),
                "actual_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",actor.birth().observation().wire(),"allocation_readbacks",readbacks));
        for(Slot slot:slots.values())slot.mapping().finishGated(claim,fullPublication,check);
        for(Slot slot:slots.values())initialized.put(slot.allocation(),slot.mapping().observeInitializedTarget(gate,actor,check));
        Ref observed=local.supervisor().retainMetadata("native-memory-directory-publication",Json.obj("kind","ACTUAL_NATIVE_MEMORY_DIRECTORY_PUBLICATION","identity",binding.plan().identity(),
                "lease_id",local.heap().lease().leaseId(),"bootstrap_reservation_ref",claim.reservation().wire(),"claim_ref",claim.evidence().wire(),"memory_selection_ref",local.selection().wire(),
                "actual_initial_source_ref",initial.actualSource().wire(),"actual_gated_initialization_publication_ref",fullPublication.wire(),"actual_gate_ref",gate.proof().evidence().wire(),
                "actual_root_birth_ref",actor.birth().observation().wire(),"actual_common_ledger_publication_ref",ledger.publication().observed().wire(),"actual_heap_accounting_ref",actualAccounting.wire(),
                "directory_address",actual.directory().address().toString(),"directory_charge",Long.toString(actual.directory().charge()),"process_scope",Long.toString(actual.processScope()),
                "domain_generation",Long.toString(actual.domainGeneration()),"initialized_target_views",initialized.values().stream().map(v->v.observed().wire()).toList()));
        publication=new Publication(actual.reservation(),claim.evidence(),observed,actual.directory().address(),actual.directory().charge(),actual.processScope(),actual.domainGeneration());state=State.PUBLISHED;return publication;
    }
    @Override public void verifyPublication(Binding binding,Admission actual,Claim claim,Publication observed){
        require(state==State.PUBLISHED&&local.binding().equals(binding)&&actual.equals(admission)&&claim.equals(start)&&observed.equals(publication)&&initialized.size()==slots.size(),"Actual Windows memory directory publication differs");
        local.supervisor().verifyControllerNativeProof(observed.observed());local.supervisor().verifyControllerNativeProof(fullPublication);
        for(var target:initialized.entrySet())local.heap().verifyWindowsTargetView(local.heap().reservationFor(target.getKey()),target.getValue().observed(),gate.proof());
    }
    @Override public void cancelUnstarted(Binding binding,Admission actual,Claim refusal)throws R8ExecutionGuard.GuardFailure{
        require(state==State.ADMITTED&&local.binding().equals(binding)&&actual.equals(admission)&&start==null&&refusal==null,"Actual memory startup may already have started");
        cancelTargets();state=State.REFUSED;
    }
    private void cancelTargets()throws R8ExecutionGuard.GuardFailure{
        for(Slot slot:slots.values()){
            R8WindowsProtectedMapping.TargetView target=targets.get(slot.allocation());
            if(slot.mapping().targetRetirementObserved())knownTargetRetirements.put(slot.allocation(),slot.mapping().actualTargetRetirement());
            else if(target!=null)knownTargetRetirements.put(slot.allocation(),slot.mapping().unmapTargetBeforeResume(gate,actor,target,check));
            else require(slot.mapping().targetMappingUnattempted(),"Actual fresh memory target map outcome unresolved");
        }
    }
    @Override public void holdUnknown(Binding binding,Admission actual,Claim possibleStart)throws R8ExecutionGuard.GuardFailure{
        require(local.binding().equals(binding)&&admission.equals(actual),"Foreign actual D08 memory custody");
        var failure=guard("Actual protected memory bootstrap unknown",true,null);holdAll(failure);if(failure.getSuppressed().length>0)throw failure;
    }
    private void holdAll(Throwable failure){
        if(state==State.UNKNOWN)return;state=State.UNKNOWN;
        for(Slot slot:slots.values())try{slot.mapping().hold();}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){failure.addSuppressed(hold);}
    }

    @Override public void identity(RecordImage image,Field field,BigInteger id){
        switch(image.geometry().id()){
            case "MemoryDirectoryPrefix"->{
                long exact=switch(field.name()){
                    case "runtime_instance"->local.binding().runtime().runtimeInstance();case "domain_generation"->local.domainGeneration();case "process_scope"->local.processScope();case "directory_charge"->local.directory().region().charge();
                    default->throw unavailable("Actual D08 directory identity field differs");
                };require(id.equals(BigInteger.valueOf(exact)),"Actual D08 directory identity differs");
            }
            case "TableDescriptor"->{
                TableBacking table=descriptor(image);
                long exact=switch(field.name()){case "generation"->table.generation();case "charge_id"->Objects.requireNonNull(table.slot()).region().charge();default->throw unavailable("Actual D08 descriptor identity field differs");};
                require(id.equals(BigInteger.valueOf(exact)),"Actual D08 table identity differs");
            }
            default->initial.authority().identity(image,field,id);
        }
    }
    @Override public void reference(RecordImage image,Field field,String domain,BigInteger id){initial.authority().reference(image,field,domain,id);}
    @Override public void pointer(RecordImage image,Field field,BigInteger address){
        switch(image.geometry().id()){
            case "MemoryDirectoryPrefix"->require("shared_ledger_ptr".equals(field.name())&&ledger.publication().ledgerAddress().equals(address),"Actual D08 shared ledger pointer differs");
            case "TableDescriptor"->{TableBacking table=descriptor(image);require("base".equals(field.name())&&table.slot()!=null&&table.slot().region().address().equals(address),"Actual D08 descriptor base differs");}
            default->initial.authority().pointer(image,field,address);
        }
    }
    private TableBacking descriptor(RecordImage image){int index=image.word("table_kind").intValueExact()-1;require(index>=0&&index<local.tables().size(),"Actual D08 table descriptor kind differs");return local.tables().get(index);}
    @Override public void protectedExtent(BigInteger address,BigInteger extent,int alignment,BigInteger charge){
        for(Slot slot:slots.values())if(charge.equals(BigInteger.valueOf(slot.region().charge()))){
            Region region=slot.region();
            require(targets.containsKey(slot.allocation())&&alignment>0&&(alignment&(alignment-1))==0&&address.mod(BigInteger.valueOf(alignment)).signum()==0
                    &&extent.signum()>0&&address.compareTo(region.address())>=0&&address.add(extent).compareTo(region.address().add(BigInteger.valueOf(region.bytes())))<=0,"Actual D08 protected extent outside its exact target mapping");
            return;
        }
        initial.authority().protectedExtent(address,extent,alignment,charge);
    }
    @Override public void processIdentity(BigInteger runtime,BigInteger generation,BigInteger processScope){
        require(runtime.equals(BigInteger.valueOf(local.binding().runtime().runtimeInstance()))&&generation.equals(BigInteger.valueOf(local.domainGeneration()))&&processScope.equals(BigInteger.valueOf(local.processScope())),"Actual D08 process identity differs");
        initial.authority().processIdentity(runtime,generation,processScope);
    }
    @Override public void commonLedger(BigInteger runtime,BigInteger id,BigInteger generation,BigInteger authority){
        var actual=local.binding().runtime();
        require(runtime.equals(BigInteger.valueOf(actual.runtimeInstance()))&&id.equals(BigInteger.valueOf(actual.ledgerId()))&&generation.equals(BigInteger.valueOf(actual.generation()))&&authority.equals(BigInteger.valueOf(actual.authorityId())),"Actual D08 shared ledger identity differs");
        initial.authority().commonLedger(runtime,id,generation,authority);
    }
    @Override public ObservedRecord ledgerDescriptor(RecordImage image,BigInteger address,String field){return initial.authority().ledgerDescriptor(image,address,field);}

    private Map<String,Object> proof(Ref ref,String kind){
        local.supervisor().verifyControllerNativeProof(ref);Map<String,Object> value=local.supervisor().readNativeAdmissionContent(ref);
        same(value,"kind",kind);same(value,"identity",local.binding().plan().identity());same(value,"lease_id",local.heap().lease().leaseId());return value;
    }
    private static void same(Map<String,Object> actual,String key,Object expected){require(Objects.equals(actual.get(key),expected),"Actual Windows memory bootstrap proof differs: "+key);}
    private static MessageDigest sha256(){try{return MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException impossible){throw new AssertionError(impossible);}}
    private static AicException unavailable(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    private static void require(boolean valid,String detail){if(!valid)throw unavailable(detail);}
    private static R8ExecutionGuard.GuardFailure guard(String detail,boolean uncertain,Throwable cause){var failure=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE",detail,uncertain);if(cause!=null)failure.addSuppressed(cause);return failure;}
}
