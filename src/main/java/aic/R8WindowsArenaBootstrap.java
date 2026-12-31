package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Claim;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeSidecars.Field;
import aic.R8NativeSidecars.RecordImage;
import aic.R8ProtectedNativeManagedPlan.Binding;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/** Actual supplied native arena extents and their allocator records, initialized before payload release. */
final class R8WindowsArenaBootstrap {
    private static final String FREE="FreeIntervalRecord";
    private static final int DIRECTORY_BYTES=112, ROW_BYTES=80;

    record Extent(String kind,long bytes,long maximumCharge,long ownerScope) {
        Extent {
            require(Set.of("HEAP","STACK").contains(kind)&&bytes>0&&maximumCharge>=bytes&&ownerScope>=0,
                    "Actual initial arena extent selection differs");
            require(!kind.equals("STACK")||ownerScope>0,"Stack arena must belong to a specific admitted frame scope");
        }
    }
    record EventSelection(long atomicRows,long actorRows,long clockSlots,long clockEntries,long memoryRows,long maximumCharge){
        EventSelection{require(maximumCharge>=new R8NativeOperationGuardRoot.EventLayout(atomicRows,actorRows,clockSlots,clockEntries,memoryRows).bytes(),"Actual event backing selection exceeds its charge allowance");}
        R8NativeOperationGuardRoot.EventLayout layout(){return new R8NativeOperationGuardRoot.EventLayout(atomicRows,actorRows,clockSlots,clockEntries,memoryRows);}
    }
    record Selection(long directoryMaximumCharge,int tableCapacity,long tableMaximumCharge,long guardMaximumCharge,List<Extent> extents,EventSelection events) {
        Selection(long directoryMaximumCharge,int tableCapacity,long tableMaximumCharge,long guardMaximumCharge,List<Extent> extents){this(directoryMaximumCharge,tableCapacity,tableMaximumCharge,guardMaximumCharge,extents,null);}
        Selection {
            extents=List.copyOf(extents);
            require(directoryMaximumCharge>=DIRECTORY_BYTES&&tableCapacity>0&&tableCapacity>=extents.size()&&
                    tableMaximumCharge>=Math.multiplyExact((long)tableCapacity,ROW_BYTES)&&guardMaximumCharge>=R8NativeOperationGuardRoot.BYTES,"Actual selected arena table geometry differs");
        }
    }
    private record Slot(String role,R8WindowsProtectedMapping mapping,Region region,Ref assignment) {
        Allocation allocation(){return region.allocation();}
    }
    private record Arena(Extent selection,Slot slot,long id,long authority,long freeIdentity) {}
    static final class Prepared {
        private final Binding binding;
        private final R8NativeBootstrapHeap heap;
        private final R8GuardSupervisor supervisor;
        private final Selection selection;
        private final Slot directory,table,guard,eventBacking;
        private final long tableGeneration;
        private final List<Arena> arenas;
        private final Ref selectionRef;
        private final Map<Allocation,Ref> roles;
        private boolean attempted;

        private Prepared(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Selection selection,
                         Slot directory,Slot table,Slot guard,Slot eventBacking,long tableGeneration,List<Arena> arenas,Ref selectionRef,Map<Allocation,Ref> roles){
            this.binding=binding;this.heap=heap;this.supervisor=supervisor;this.selection=selection;
            this.directory=directory;this.table=table;this.guard=guard;this.eventBacking=eventBacking;this.tableGeneration=tableGeneration;this.arenas=List.copyOf(arenas);
            this.selectionRef=selectionRef;this.roles=Map.copyOf(roles);
        }
        Map<Allocation,Ref> roles(){return roles;}
        private List<Slot> slots(){List<Slot> result=new ArrayList<>(List.of(directory,table,guard));if(eventBacking!=null)result.add(eventBacking);for(Arena a:arenas)result.add(a.slot());return result;}
        private List<RecordImage> intervals(long intervalTableCharge){
            List<RecordImage> rows=new ArrayList<>();for(Arena e:arenas){
                rows.add(new RecordImage(R8NativeSidecars.geometry(FREE),Map.of(
                        "interval_id",n(e.freeIdentity()),"arena_id",n(e.id()),"lower",BigInteger.ZERO,
                        "upper",n(e.slot().region().bytes()),"charge_id",n(intervalTableCharge),
                        "state",n(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE")))));
            }
            return List.copyOf(rows);
        }
    }

    /** The original allocation and its peer remain live under the existing common physical ledger. */
    static final class Published {
        private final Prepared actual;
        private final Ref publication;
        private final Map<Allocation,R8WindowsProtectedMapping.InitializedTargetView> views;
        private final R8NativeRuntimeTablesBootstrap.Endpoint guard;
        private Published(Prepared actual,Ref publication,Map<Allocation,R8WindowsProtectedMapping.InitializedTargetView> views,Ref guardLayout,String guardHash){
            this.actual=actual;this.publication=publication;this.views=Map.copyOf(views);
            guard=new R8NativeRuntimeTablesBootstrap.Endpoint(R8NativeRuntimeTablesBootstrap.EndpointKind.GUARD,actual.guard.region(),guardLayout,publication,guardHash,List.of());
        }
        Ref evidence(){return publication;}
        Region directory(){return actual.directory.region();}
        Map<Allocation,R8WindowsProtectedMapping.InitializedTargetView> views(){return views;}
        List<RecordImage> freeIntervals(R8WindowsMemoryBootstrapController.Preallocated memory){
            require(memory.binding().equals(actual.binding),"Actual free-interval table belongs to another run");
            var table=memory.tables().stream().filter(t->t.geometry().id().equals(FREE)).findFirst().orElseThrow(()->new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual free-interval table selection absent"));
            require(table.capacity()>=actual.arenas.size(),"Actual selected free-interval table does not cover admitted arenas");
            return actual.arenas.isEmpty()?List.of():actual.intervals(table.slot().allocation().charge());
        }
        R8NativeRuntimeTablesBootstrap.Endpoint guardEndpoint(){return guard;}
        Ref guardTargetView(){return views.get(actual.guard.allocation()).observed();}
        void verifyGuard(R8WindowsGuard.NativeRootGate gate,R8NativeRuntimeTablesBootstrap.Endpoint endpoint){
            require(guard.equals(endpoint),"Actual product operation guard endpoint differs");actual.supervisor.verifyControllerNativeProof(publication);
            actual.heap.verifyWindowsTargetView(actual.heap.reservationFor(actual.guard.allocation()),guardTargetView(),gate.proof());
        }
        byte[] readGuard(R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,Region region,long offset,int count,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            require(region.equals(guard.backing()),"Actual operation guard readback region differs");verifyGuard(gate,guard);
            return actual.guard.mapping().readInitializedTarget(gate,root,guardTargetView(),region,offset,count,check);
        }
    }

    private R8WindowsArenaBootstrap(){}
    private static BigInteger n(long value){return BigInteger.valueOf(value);}
    private static void require(boolean valid,String detail){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    private static Ref retain(Prepared actual,String name,Object document){return actual.supervisor.retainMetadata(name,document);}
    private static MessageDigest digest(){try{return MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException e){throw new IllegalStateException(e);}}
    private static byte[] words(long... values){ByteBuffer buffer=ByteBuffer.allocate(Math.multiplyExact(values.length,8)).order(ByteOrder.LITTLE_ENDIAN);for(long value:values)buffer.putLong(value);return buffer.array();}
    private static long magic(){return ByteBuffer.wrap("AICARN1\0".getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong();}
    private static Map<String,Object> wire(Region r){Allocation a=r.allocation();return Json.obj("allocation_ref",a.receipt().wire(),"mapping_identity",a.mappingIdentity(),"charge_id",Long.toString(a.charge()),"address",r.address().toString(),"bytes",Long.toString(r.bytes()),"mapped_bytes",Long.toString(a.mappedBytes()));}

    private static Slot allocate(R8WindowsStartupAllocator allocator,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,
                                 String role,long bytes,long maximum,Ref selection,boolean payload,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure {
        R8WindowsProtectedMapping mapping=allocator.allocateAdditional(bytes,maximum,check);
        Allocation a=mapping.localAllocation();Region region=mapping.localRegion(0,payload?a.mappedBytes():bytes);
        Ref assigned=supervisor.retainMetadata("native-arena-role",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT","identity",heap.binding().plan().identity(),
                "lease_id",heap.lease().leaseId(),"allocation_ref",a.receipt().wire(),"role",role,"selection_ref",selection.wire(),"backing",wire(region)));
        heap.assignBootstrapRole(heap.reservationFor(a),assigned);return new Slot(role,mapping,region,assigned);
    }

    static Prepared preallocate(R8WindowsStartupAllocator allocator,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,
                                Selection selection,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure {
        Objects.requireNonNull(selection);Binding b=heap.binding();require(allocator.local().ledger().binding().equals(b),"Actual arena startup belongs to another binding");
        // The existing shared heap supervisor performs each actual reservation and mapping. Selected capacity is not a new product limit.
        Ref selected=supervisor.retainMetadata("native-arena-selection",Json.obj("kind","NATIVE_ARENA_STARTUP_SELECTION","identity",b.plan().identity(),"lease_id",heap.lease().leaseId(),
                "arena_geometry_sha256",Archive.sha256(R8Product.current().asset("DP12_NativeArenaBindingSupplement.json")),"table_capacity",Integer.toString(selection.tableCapacity()),
                "operation_events",selection.events()==null?null:Json.obj("atomic_rows",Long.toString(selection.events().atomicRows()),"actor_rows",Long.toString(selection.events().actorRows()),"clock_slots",Long.toString(selection.events().clockSlots()),"clock_entries",Long.toString(selection.events().clockEntries()),"memory_rows",Long.toString(selection.events().memoryRows()),"maximum_charge",Long.toString(selection.events().maximumCharge())),
                "extents",selection.extents().stream().map(e->Json.obj("kind",e.kind(),"requested_bytes",Long.toString(e.bytes()),"maximum_charge",Long.toString(e.maximumCharge()),"owner_scope",Long.toString(e.ownerScope()))).toList()));
        Slot directory=allocate(allocator,heap,supervisor,"NATIVE_ARENA_DIRECTORY",DIRECTORY_BYTES,selection.directoryMaximumCharge(),selected,false,check);
        Slot table=allocate(allocator,heap,supervisor,"NATIVE_ARENA_TABLE",Math.multiplyExact((long)selection.tableCapacity(),ROW_BYTES),selection.tableMaximumCharge(),selected,false,check);
        Slot guard=allocate(allocator,heap,supervisor,"NATIVE_OPERATION_GUARD_ROOT",R8NativeOperationGuardRoot.BYTES,selection.guardMaximumCharge(),selected,false,check);
        Slot eventBacking=selection.events()==null?null:allocate(allocator,heap,supervisor,"NATIVE_OPERATION_EVENTS",selection.events().layout().bytes(),selection.events().maximumCharge(),selected,false,check);
        long tableGeneration=heap.allocateIdentity();List<Arena> arenas=new ArrayList<>();Map<Allocation,Ref> roles=new LinkedHashMap<>();
        roles.put(directory.allocation(),directory.assignment());roles.put(table.allocation(),table.assignment());roles.put(guard.allocation(),guard.assignment());if(eventBacking!=null)roles.put(eventBacking.allocation(),eventBacking.assignment());
        for(Extent extent:selection.extents()){
            check.check();Slot slot=allocate(allocator,heap,supervisor,"NATIVE_ARENA_"+extent.kind(),extent.bytes(),extent.maximumCharge(),selected,true,check);
            long id=heap.allocateIdentity(),authority=heap.allocateIdentity(),free=heap.allocateIdentity();
            require(roles.putIfAbsent(slot.allocation(),slot.assignment())==null,"An actual arena mapping was assigned twice");arenas.add(new Arena(extent,slot,id,authority,free));
        }
        return new Prepared(b,heap,supervisor,selection,directory,table,guard,eventBacking,tableGeneration,arenas,selected,roles);
    }

    static Published initialize(Prepared actual,R8NativeLedgerBootstrap.Result ledger,R8WindowsGuard.NativeRootGate gate,
                                R8ActorLedger.ActorRecord root,byte[] receiptGrant,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure {
        require(!actual.attempted,"Actual arena startup may occur only once");actual.attempted=true;
        List<Slot> slots=actual.slots();Map<Allocation,R8WindowsProtectedMapping.TargetView> mapped=new LinkedHashMap<>();
        R8ProtectedActorAuthority.NativeGate proof=gate.proof();require(proof.root().equals(root),"Actual arena startup root differs");
        try {
            require(ledger.admission().nextIdentity()>actual.tableGeneration,"Actual initial ledger omitted arena generation reservation");
            for(Arena e:actual.arenas)require(ledger.admission().nextIdentity()>e.freeIdentity(),"Actual initial native ledger omitted arena identities");
            for(Slot s:slots){check.check();mapped.put(s.allocation(),s.mapping().mapFreshTarget(gate,root,s.assignment(),check));}
            Ref reservation=retain(actual,"native-arena-gated-reservation",Json.obj("kind","ACTUAL_NATIVE_ARENA_BOOTSTRAP_RESERVATION","identity",actual.binding.plan().identity(),
                    "lease_id",actual.heap.lease().leaseId(),"selection_ref",actual.selectionRef.wire(),"actual_gate_ref",proof.evidence().wire(),
                    "actual_root_birth_ref",root.birth().observation().wire(),"actual_common_ledger_publication_ref",ledger.publication().observed().wire(),
                    "target_views",mapped.values().stream().map(v->v.observed().wire()).toList()));
            Claim claim=actual.heap.beginGatedInitialization(reservation,slots.stream().map(Slot::allocation).toList(),proof);
            for(Slot s:slots){check.check();s.mapping().begin(claim,check);}
            Map<Allocation,byte[]> headers=new HashMap<>();var run=actual.binding.runtime();
            byte[] directory=words(magic(),1,DIRECTORY_BYTES,run.runtimeInstance(),run.ledgerId(),run.generation(),run.authorityId(),
                    actual.table.region().address().longValue(),actual.arenas.size(),actual.selection.tableCapacity(),actual.table.region().bytes(),actual.tableGeneration,
                    actual.table.allocation().charge(),actual.directory.allocation().charge());
            byte[] rows=new byte[Math.multiplyExact(actual.arenas.size(),ROW_BYTES)];int index=0;
            for(Arena e:actual.arenas){check.check();byte[] row=words(e.id(),e.slot().allocation().generation(),R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND",e.selection().kind()),
                    R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),e.slot().region().address().longValue(),e.slot().region().bytes(),e.slot().allocation().charge(),e.authority(),3,e.selection().ownerScope());
                System.arraycopy(row,0,rows,index,ROW_BYTES);index+=ROW_BYTES;}
            var eventLayout=actual.selection.events()==null?null:actual.selection.events().layout();
            byte[] guardImage=R8NativeOperationGuardRoot.image(run,actual.directory.region().address(),actual.directory.allocation().charge(),actual.guard.allocation().charge(),actual.eventBacking==null?null:actual.eventBacking.region().address(),actual.eventBacking==null?0:actual.eventBacking.allocation().charge(),eventLayout,receiptGrant);
            headers.put(actual.directory.allocation(),directory);headers.put(actual.table.allocation(),rows);headers.put(actual.guard.allocation(),guardImage);
            if(actual.eventBacking!=null){byte[] atomicImage=R8NativeOperationGuardRoot.atomicDirectoryImage(run,actual.eventBacking.region().address(),actual.eventBacking.allocation().charge(),eventLayout);headers.put(actual.eventBacking.allocation(),atomicImage);actual.eventBacking.mapping().write(claim,actual.eventBacking.region(),0,atomicImage);actual.eventBacking.mapping().fence(claim);}
            if(rows.length>0)actual.table.mapping().write(claim,actual.table.region(),0,rows);actual.table.mapping().fence(claim);
            actual.directory.mapping().write(claim,actual.directory.region(),8,Arrays.copyOfRange(directory,8,directory.length));actual.directory.mapping().fence(claim);
            actual.directory.mapping().write(claim,actual.directory.region(),0,Arrays.copyOf(directory,8));actual.directory.mapping().fence(claim);
            actual.guard.mapping().write(claim,actual.guard.region(),8,Arrays.copyOfRange(guardImage,8,guardImage.length));actual.guard.mapping().fence(claim);
            actual.guard.mapping().write(claim,actual.guard.region(),0,Arrays.copyOf(guardImage,8));actual.guard.mapping().fence(claim);
            List<Map<String,Object>> readbacks=new ArrayList<>();for(Slot s:slots){
                Allocation a=s.allocation();Region full=new Region(a,a.base(),a.mappedBytes());MessageDigest hash=digest();byte[] expected=headers.getOrDefault(a,new byte[0]);
                for(long offset=0;offset<a.mappedBytes();){check.check();int count=(int)Math.min(8192L,a.mappedBytes()-offset);byte[] observed=s.mapping().read(claim,full,offset,count);
                    require(observed.length==count,"Actual arena backing readback length differs");
                    for(int i=0;i<count;i++){long position=offset+i;require(observed[i]==(position<expected.length?expected[(int)position]:0),"Actual arena backing initialization differs");}
                    hash.update(observed);offset=Math.addExact(offset,count);}
                readbacks.add(Json.obj("allocation_ref",a.receipt().wire(),"mapping_identity",a.mappingIdentity(),"mapped_bytes",Long.toString(a.mappedBytes()),"sha256",HexFormat.of().formatHex(hash.digest())));
            }
            Ref initialized=retain(actual,"native-arena-gated-publication",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_GATED_INITIALIZATION_PUBLICATION",
                    "identity",actual.binding.plan().identity(),"lease_id",actual.heap.lease().leaseId(),"bootstrap_reservation_ref",reservation.wire(),"claim_ref",claim.evidence().wire(),
                    "actual_gate_ref",proof.evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),"allocation_readbacks",readbacks));
            for(Slot s:slots)s.mapping().finishGated(claim,initialized,check);
            Map<Allocation,R8WindowsProtectedMapping.InitializedTargetView> views=new LinkedHashMap<>();for(Slot s:slots){check.check();views.put(s.allocation(),s.mapping().observeInitializedTarget(gate,root,check));}
            Ref guardLayout=retain(actual,"native-operation-guard-layout",Json.obj("kind","NATIVE_OPERATION_GUARD_ROOT_LAYOUT","version","4","bytes",Integer.toString(R8NativeOperationGuardRoot.BYTES),"memory_event_bytes",Integer.toString(R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES),"private_receipt_grant_offset",Integer.toString(R8NativeOperationGuardRoot.RECEIPT_OFFSET),
                    "context_pointer_offset","104","arena_binding_sha256",Archive.sha256(R8Product.current().asset("DP12_NativeArenaBindingSupplement.json")),"atomic_observation_sha256",Archive.sha256(R8Product.current().asset(R8NativeAtomicWitness.ASSET)),"fields",List.of("magic","version","bytes","runtime_instance","run_ledger_identity","ledger_generation","authority_id","arena_directory","arena_directory_charge","guard_root_charge","atomic_directory","actor_clock_base","actor_clock_capacity","memory_event_base","memory_event_capacity","operation_event_charge","clock_base","clock_slots","clock_entry_capacity","clock_used","memory_event_used","operation_event_extent","receipt_directory","receipt_directory_extent","receipt_directory_identity","receipt_directory_charge","receipt_table_identity","receipt_records","receipt_capacity","receipt_records_extent","receipt_records_charge","receipt_retention_authority","receipt_retention","receipt_retention_extent","receipt_retention_charge","receipt_admission_observation","receipt_evidence_slots")));
            Ref publication=retain(actual,"native-arena-publication",Json.obj("kind","ACTUAL_NATIVE_ARENA_DIRECTORY_PUBLICATION","identity",actual.binding.plan().identity(),
                    "lease_id",actual.heap.lease().leaseId(),"selection_ref",actual.selectionRef.wire(),"actual_gate_ref",proof.evidence().wire(),"actual_gated_initialization_publication_ref",initialized.wire(),
                    "actual_initialized_target_views",views.values().stream().map(v->v.observed().wire()).toList(),"directory",wire(actual.directory.region()),"table",wire(actual.table.region()),"guard",wire(actual.guard.region()),"events",actual.eventBacking==null?null:wire(actual.eventBacking.region()),"guard_layout_ref",guardLayout.wire(),"guard_sha256",Archive.sha256(guardImage),
                    "arenas",actual.arenas.stream().map(e->Json.obj("arena_id",Long.toString(e.id()),"region_authority_id",Long.toString(e.authority()),"interval_id",Long.toString(e.freeIdentity()),"backing",wire(e.slot().region()),"owner_scope_id",Long.toString(e.selection().ownerScope()),"kind",e.selection().kind())).toList()));
            return new Published(actual,publication,views,guardLayout,Archive.sha256(guardImage));
        } catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
            // Published or partly written extents cannot be returned as unused after a lost observation.
            for(Slot s:slots)try{s.mapping().hold();}catch(RuntimeException|R8ExecutionGuard.GuardFailure held){failure.addSuppressed(held);}
            if(failure instanceof R8ExecutionGuard.GuardFailure guard&&guard.startedUnknown())throw guard;
            var unresolved=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual native arena startup observation unresolved",true);unresolved.addSuppressed(failure);throw unresolved;
        }
    }

    /** Augment the actually admitted D08 row source with the product's observed, initially free arena extents. */
    static R8WindowsMemoryBootstrapController.InitialRows memoryRows(Published arena,R8WindowsMemoryBootstrapController.Preallocated memory,
                    R8WindowsMemoryBootstrapController.InitialRows source,R8SymbolJson.Checkpoint check){
        Prepared actual=arena.actual;R8GuardSupervisor supervisor=actual.supervisor;supervisor.verifyControllerNativeProof(arena.evidence());
        supervisor.verifyControllerNativeProof(source.actualSource());Map<String,Object> base=supervisor.readNativeAdmissionContent(source.actualSource());
        List<RecordImage> intervals=arena.freeIntervals(memory);List<RecordImage> previous=source.rows().get(FREE);
        require("ACTUAL_NATIVE_MEMORY_INITIAL_SOURCE".equals(base.get("kind"))&&memory.selection().wire().equals(base.get("memory_selection_ref"))&&
                R8WindowsMemoryBootstrapController.initialPopulation(memory,source.rows(),check).equals(base.get("actual_initial_tables"))&&previous!=null&&
                (previous.isEmpty()||previous.equals(intervals)),"Initial memory source conflicts with actual published arena intervals");
        for(Arena e:actual.arenas)if(e.selection().ownerScope()!=0){
            List<RecordImage> selected=source.rows().get("OwnerScopeRecord").stream().filter(r->r.word("owner_scope_id").equals(n(e.selection().ownerScope()))).toList();
            require(selected.size()==1&&(!e.selection().kind().equals("STACK")||selected.get(0).word("scope_kind").equals(n(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME")))),"Actual arena owner scope is absent or differs from admitted frame");
        }
        Map<String,List<RecordImage>> rows=new LinkedHashMap<>(source.rows());rows.put(FREE,intervals);
        Map<String,Object> augmented=new LinkedHashMap<>(base);augmented.put("actual_initial_tables",R8WindowsMemoryBootstrapController.initialPopulation(memory,rows,check));
        augmented.put("actual_original_initial_source_ref",source.actualSource().wire());augmented.put("actual_arena_publication_ref",arena.evidence().wire());
        Ref retained=supervisor.retainMetadata("native-memory-arena-initial-source",augmented);
        R8NativeSidecars.Authority delegate=source.authority();
        R8NativeSidecars.Authority authority=new R8NativeSidecars.Authority(){
            private boolean actualInterval(RecordImage image,Field field,BigInteger id){
                if(!image.geometry().id().equals(FREE))return false;
                require(intervals.contains(image)&&Set.of("interval_id","arena_id","charge_id").contains(field.name())&&image.word(field.name()).equals(id),"Actual arena interval identity differs");
                return true;
            }
            @Override public void identity(RecordImage image,Field field,BigInteger id){if(!actualInterval(image,field,id))delegate.identity(image,field,id);}
            @Override public void reference(RecordImage image,Field field,String domain,BigInteger id){if(!actualInterval(image,field,id))delegate.reference(image,field,domain,id);}
            @Override public void pointer(RecordImage image,Field field,BigInteger address){delegate.pointer(image,field,address);}
            @Override public void protectedExtent(BigInteger address,BigInteger extent,int alignment,BigInteger charge){delegate.protectedExtent(address,extent,alignment,charge);}
            @Override public void processIdentity(BigInteger runtime,BigInteger generation,BigInteger processScope){delegate.processIdentity(runtime,generation,processScope);}
            @Override public void commonLedger(BigInteger runtime,BigInteger ledger,BigInteger generation,BigInteger author){delegate.commonLedger(runtime,ledger,generation,author);}
            @Override public R8NativeSidecars.ObservedRecord ledgerDescriptor(RecordImage ledger,BigInteger address,String field){return delegate.ledgerDescriptor(ledger,address,field);}
        };
        return new R8WindowsMemoryBootstrapController.InitialRows(rows,authority,retained);
    }
}
