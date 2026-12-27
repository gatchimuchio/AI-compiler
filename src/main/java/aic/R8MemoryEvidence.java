package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8StageJournal.Diagnostic;
import aic.R8StageJournal.Operation;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Durable D08 state and transition observations linked to the actual executing stage. */
final class R8MemoryEvidence {
    static final String SCHEMA="DP08_FinalMemoryArtifacts.schema.json";
    enum Origin { REFERENCE,NATIVE_OBSERVATION }
    enum Outcome { COMPLETED,TRAPPED,KNOWN_ERROR,PARTIAL,UNKNOWN,BLOCKED,NOT_STARTED,LIMIT_REACHED,TIMEOUT }
    enum Guard { IDENTITY,TYPE_SCOPE,ADDRESS_ARITHMETIC,OWNER_LEASE_RIGHTS,SYNC_RACE,BOUNDS,ALIGNMENT,INITIALIZED_REPRESENTATION,RESOURCE_EFFECT_ADMISSION,PIN_COMMIT }
    enum GuardResult { PASS,FAIL,BLOCKED,UNKNOWN,NOT_RUN }
    record GuardObservation(Guard kind,GuardResult result,ContentRef contract){GuardObservation{Objects.requireNonNull(kind);Objects.requireNonNull(result);Objects.requireNonNull(contract);}}
    record StateData(List<Map<String,Object>> allocations,List<Map<String,Object>> references,List<Map<String,Object>> leases,
                     List<Map<String,Object>> rawCarriers,List<Map<String,Object>> cleanupReservations){
        StateData{allocations=List.copyOf(allocations);references=List.copyOf(references);leases=List.copyOf(leases);rawCarriers=List.copyOf(rawCarriers);cleanupReservations=List.copyOf(cleanupReservations);}
    }
    /** Implemented by the measured native runtime observation consumer; the method verifies the
     * captured bytes and exact original step/actor identities against the admitted process. */
    interface NativeObserver {
        StateData readState(ContentRef capture,Operation operation);
        NativeTransition readTransition(ContentRef capture,Operation operation);
    }
    /** Additional actual D09/D10/D11 observations, including foreign raw carriers,
     * cleanup reservation identities and admitted shared synchronization scopes. */
    interface ReferenceAuxiliary {
        List<Map<String,Object>> rawCarriers(R8MemoryState.StateSnapshot snapshot);
        List<Map<String,Object>> cleanupReservations(R8MemoryState.StateSnapshot snapshot);
        long synchronizationBinding(R8MemoryState.StateSnapshot snapshot,R8MemoryState.AllocationSnapshot allocation);
        Map<String,Object> sharedScope(R8MemoryState.StateSnapshot snapshot,R8MemoryState.LeaseSnapshot lease);
    }
    record NativeTransition(String semanticSite,long actor,Map<String,Object> node,Outcome outcome,String trap,
                            List<GuardObservation> guards,ContentRef beforeCapture,ContentRef afterCapture,ContentRef effect,
                            ContentRef resource,List<Diagnostic> diagnostics){
        NativeTransition{guards=List.copyOf(guards);diagnostics=List.copyOf(diagnostics);node=Map.copyOf(node);}
    }
    private record AllocationKey(BigInteger id,BigInteger generation){}
    static final class StateRef {
        private final R8MemoryEvidence owner;
        private final ContentRef ref;
        private final Origin origin;
        private final ContentRef capture;
        private R8MemoryState.StateSnapshot referenceSnapshot;
        private StateRef(R8MemoryEvidence owner,ContentRef ref,Origin origin,ContentRef capture){this.owner=owner;this.ref=ref;this.origin=origin;this.capture=capture;}
        ContentRef ref(){return ref;}
    }
    private final R8EvidenceStore store;
    private final R8StageJournal journal;
    private final Operation operation;
    private final R8SemanticValidation.Accepted accepted;
    private final Map<String,Object> semantic,target;
    private final List<ContentRef> profiles;
    private final String prefix;
    private final Origin origin;
    private int nextState,nextTransition;
    private final Map<ContentRef,StateRef> nativeStates=new LinkedHashMap<>();
    private final Map<String,ContentRef> referenceGuardContracts=new LinkedHashMap<>();
    R8MemoryEvidence(R8EvidenceStore store,R8StageJournal journal,Operation operation,R8SemanticValidation.Accepted accepted,
                    Map<String,Object> semantic,Map<String,Object> target,List<ContentRef> profiles,String prefix){
        this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);this.operation=Objects.requireNonNull(operation);
        this.accepted=Objects.requireNonNull(accepted);this.semantic=Map.copyOf(semantic);this.target=Map.copyOf(target);this.profiles=List.copyOf(profiles);this.prefix=Objects.requireNonNull(prefix);
        origin=switch(operation.stage()){case EXECUTE->Origin.NATIVE_OBSERVATION;case VERIFY->Origin.REFERENCE;default->throw invalid("Wrong D08 observation stage");};
        Map<String,Object> actual=store.readJson(accepted.typedRef());
        if(!semantic.equals(actual.get("semantic_profile"))||!target.equals(actual.get("target_profile"))||!accepted.semanticHash().equals(actual.get("semantic_hash")))
            throw invalid("Memory observation semantic or target identity differs");
        for(ContentRef profile:profiles)store.verifyPresent(profile);
        running();
    }
    private static AicException invalid(String message){return new AicException("E_ARTIFACT_CONFLICT",message);}
    private void running(){
        store.checkpointGuarded();
        if(journal.view(operation).status()!=R8StageJournal.Status.RUNNING)throw invalid("Actual memory evidence stage not running");
    }
    private void sameOrigin(Origin expected){if(origin!=expected)throw invalid("Actual memory observation origin differs");}
    private static BigInteger dec(Object value){
        String decimal=Json.text(value);
        if(!decimal.matches("0|[1-9][0-9]{0,19}"))throw invalid("Invalid memory observation u64");
        BigInteger n=new BigInteger(decimal);if(n.bitLength()>64)throw invalid("Memory observation range exceeds u64");return n;
    }
    private static AllocationKey allocation(Object raw){
        Map<String,Object> object=Json.object(raw);return new AllocationKey(dec(object.get("allocation_id")),dec(object.get("generation")));
    }
    private static Map<String,Object> allocation(long id,long generation){
        return Json.obj("allocation_id",Long.toString(id),"generation",Long.toString(generation));
    }
    private static Map<String,Object> extent(R8MemoryState.Extent extent){
        return Json.obj("lower_bytes",extent.lower().toString(),"upper_bytes",extent.upper().toString());
    }
    private static Map<String,Object> owner(R8MemoryState.Scope scope){
        return scope==null?null:Json.obj("actor_id",Long.toString(scope.actor().actorId()),"scope_kind",scope.kind().name(),"scope_identity",scope.identity(),"lifetime_id",Long.toString(scope.lifetimeId()));
    }
    private static List<Map<String,Object>> path(List<R8MemoryState.PathStep> steps){
        return steps.stream().map(step->switch(step.kind()){
            case FIELD,POSITION,MEMBER->Json.obj("kind",step.kind().name(),"id",step.id());
            case VARIANT_TAG->Json.obj("kind",step.kind().name(),"tag",step.number().toString());
            case INDEX->Json.obj("kind",step.kind().name(),"index",step.number().toString());
        }).toList();
    }
    private static Map<String,Object> cell(R8MemoryState.TypedCell cell){
        R8LogicalValue.Value value=cell.value();
        Object member=value instanceof R8LogicalValue.Union selected?selected.member():null;
        Object tag=value instanceof R8LogicalValue.Variant selected?selected.tag().toString():null;
        Object descriptor=value instanceof R8LogicalValue.Protected protectedValue?protectedValue.identity().descriptorId().toString():null;
        String initialized=cell.state()==R8MemoryState.CellState.UNKNOWN?"UNKNOWN":cell.initialized()?"INITIALIZED":"UNINITIALIZED";
        return Json.obj("cell_id",Long.toString(cell.cellId()),"allocation",allocation(cell.allocationId(),cell.generation()),"type_id",cell.type().id(),"path",path(cell.path()),
                "extent",extent(cell.extent()),"state",cell.state().name(),"initialized",initialized,"active_member",R8SemanticValidation.option(member),
                "active_tag",R8SemanticValidation.option(tag),"owner",R8SemanticValidation.option(owner(cell.owner())),"descriptor_id",R8SemanticValidation.option(descriptor));
    }
    private static Map<String,Object> reference(R8MemoryState.ReferenceSnapshot ref,String liveness){
        R8MemoryState.LogicalView view=ref.view();
        Object logical=view==null?null:Json.obj("id",Long.toString(view.id()),"element_type",view.elementType().id(),"count",view.count().toString(),"index",view.index().toString(),"stride_bytes",view.stride().toString());
        return Json.obj("type_id",ref.type().id(),"kind","LIVE","descriptor_id",Long.toString(ref.descriptorId()),"allocation",allocation(ref.allocationId(),ref.generation()),
                "offset_bytes",ref.offset().toString(),"bounds",extent(ref.bounds()),"rights",ref.rights(),"owner_scope",R8SemanticValidation.option(owner(ref.owner())),
                "lease_id",R8SemanticValidation.option(ref.leaseId()==0?null:Long.toString(ref.leaseId())),"lifetime_id",Long.toString(ref.lifetimeId()),"logical_view",R8SemanticValidation.option(logical),"liveness",liveness);
    }
    private static List<Map<String,Object>> ranges(java.util.BitSet initialized){
        List<Map<String,Object>> ranges=new ArrayList<>();int lower=initialized.nextSetBit(0);
        while(lower>=0){
            int upper=initialized.nextClearBit(lower);
            ranges.add(Json.obj("lower_bytes",Integer.toString(lower),"upper_bytes",Integer.toString(upper)));
            lower=initialized.nextSetBit(upper);
        }
        return ranges;
    }
    private static Map<String,Object> referenceLease(R8MemoryState.StateSnapshot snapshot,R8MemoryState.LeaseSnapshot lease,ReferenceAuxiliary auxiliary){
        Map<String,Object> shared=null;
        if(lease.syncBinding()!=null||lease.access()==R8MemoryState.LeaseAccess.SHARED_SYNC){
            shared=auxiliary.sharedScope(snapshot,lease);
            if(shared==null)throw new AicException("E_ARTIFACT_MISSING","Actual shared lease scope observation unavailable");
        }
        return Json.obj("lease_id",Long.toString(lease.id()),"allocation",allocation(lease.allocationId(),lease.generation()),"holder",owner(lease.holder()),
                "extent",extent(lease.extent()),"access",lease.access().name(),"parent_lease",R8SemanticValidation.option(lease.parent()==0?null:Long.toString(lease.parent())),
                "state",lease.unknown()?"UNKNOWN":lease.active()?"ACTIVE":"RELEASED","pin_count",Integer.toString(lease.pins()),"shared_scope",R8SemanticValidation.option(shared));
    }
    StateRef referenceState(R8MemoryState.StateSnapshot snapshot,ReferenceAuxiliary auxiliary,ContentRef resource,ContentRef effect){
        sameOrigin(Origin.REFERENCE);Objects.requireNonNull(auxiliary);Objects.requireNonNull(snapshot);
        if(!snapshot.complete())throw new AicException("E_ARTIFACT_MISSING","Actual reference memory snapshot incomplete");
        ContentRef capture=snapshot.capture();store.verifyPresent(capture);
        Map<String,Object> captured=store.readJson(capture);
        if(!"STATE_CAPTURE".equals(captured.get("kind"))||!"REFERENCE".equals(captured.get("origin"))||!store.identity().wire().equals(captured.get("identity")))throw invalid("Actual reference memory capture identity differs");
        List<Map<String,Object>> allocations=new ArrayList<>();
        for(R8MemoryState.AllocationImage image:snapshot.allocations()){
            store.checkpointGuarded();R8MemoryState.AllocationSnapshot allocation=image.allocation();Object binding=null;
            if(allocation.sharedMode()!=R8MemoryState.ShareMode.EXCLUSIVE){
                long current=auxiliary.synchronizationBinding(snapshot,allocation);if(current<=0)throw new AicException("E_ARTIFACT_MISSING","Actual shared allocation synchronization identity unavailable");
                binding=Long.toString(current);
            }
            ContentRef physical=allocation.externalProof()==null?ContentRef.notCreated("Reference allocation has no native physical region observation"):allocation.externalProof();
            if(allocation.state()==R8MemoryState.AllocationState.LIVE&&!image.chargeRef().present())throw new AicException("E_ARTIFACT_MISSING","Actual live allocation charge observation unavailable");
            allocations.add(Json.obj("identity",allocation(allocation.id(),allocation.generation()),"kind",allocation.kind().name(),"state",allocation.state().name(),
                    "size_bytes",allocation.size().toString(),"alignment_bytes",allocation.alignment().toString(),"owner_scope",R8SemanticValidation.option(owner(allocation.owner())),
                    "rights",allocation.rights(),"shared_mode",allocation.sharedMode().name(),"sync_binding",R8SemanticValidation.option(binding),
                    "initialized_ranges",ranges(image.initialized()),"byte_storage",image.byteStorage().wire(),"typed_cells",image.cells().stream().map(R8MemoryEvidence::cell).toList(),
                    "physical_region_ref",physical.wire(),"charge_ref",image.chargeRef().wire(),"pin_count",Integer.toString(allocation.pinCount()),"init_evidence",image.initEvidence()));
        }
        List<Map<String,Object>> references=snapshot.references().stream().filter(ref->!ref.internal())
                .map(ref->reference(ref,ref.unknown()?"UNKNOWN":ref.live()?"LIVE":"STALE")).toList();
        List<Map<String,Object>> leases=snapshot.leases().stream().map(lease->referenceLease(snapshot,lease,auxiliary)).toList();
        StateData actual=new StateData(allocations,references,leases,auxiliary.rawCarriers(snapshot),auxiliary.cleanupReservations(snapshot));
        StateRef result=retainState(actual,resource,effect,capture);result.referenceSnapshot=snapshot;return result;
    }
    private static List<Map<String,Object>> rows(Object raw){return Json.array(raw).stream().map(Json::object).toList();}
    private static List<Map<String,Object>> sorted(List<Map<String,Object>> rows,String id){
        return rows.stream().sorted(Comparator.comparing(row->dec(row.get(id)))).toList();
    }
    private static Object optional(Object raw){
        Map<String,Object> option=Json.object(raw);return "SOME".equals(option.get("kind"))?option.get("value"):null;
    }
    private static void extent(Object raw,BigInteger size){
        Map<String,Object> bounds=Json.object(raw);BigInteger low=dec(bounds.get("lower_bytes")),high=dec(bounds.get("upper_bytes"));
        if(low.compareTo(high)>0||high.compareTo(size)>0)throw invalid("Actual memory extent outside allocation");
    }
    private void refs(Object raw){
        if(raw instanceof Map<?,?>){
            Map<String,Object> map=Json.object(raw);
            if(map.containsKey("availability")){ContentRef ref=ContentRef.read(map);if(ref.present())store.verifyPresent(ref);return;}
            for(Object child:map.values())refs(child);
        }else if(raw instanceof List<?> list)for(Object child:list)refs(child);
    }
    private StateRef retainState(StateData observed,ContentRef resource,ContentRef effect,ContentRef capture){
        running();store.verifyPresent(resource);if(effect.present())store.verifyPresent(effect);if(capture!=null)store.verifyPresent(capture);
        List<Map<String,Object>> allocations=observed.allocations().stream().sorted(Comparator
                .comparing((Map<String,Object> row)->allocation(row.get("identity")).id())
                .thenComparing(row->allocation(row.get("identity")).generation())).map(row->{
                    Map<String,Object> copy=new LinkedHashMap<>(row);
                    copy.put("initialized_ranges",rows(row.get("initialized_ranges")).stream().sorted(Comparator
                            .comparing((Map<String,Object> range)->dec(range.get("lower_bytes"))).thenComparing(range->dec(range.get("upper_bytes")))).toList());
                    copy.put("typed_cells",sorted(rows(row.get("typed_cells")),"cell_id"));return copy;
                }).toList();
        Map<String,Object> state=Json.obj("schema","AIC.R8.MemoryState/1","identity",store.identity().wire(),"semantic_profile",semantic,"target_profile",target,
                "origin",origin.name(),"allocations",allocations,"references",observed.references().stream().sorted(Comparator
                        .comparing((Map<String,Object> row)->dec(row.get("descriptor_id"))).thenComparing(row->Json.text(row.get("type_id")))).toList(),
                "leases",sorted(observed.leases(),"lease_id"),"raw_carriers",observed.rawCarriers(),"resource_ledger",resource.wire(),
                "effect_trace",effect.wire(),"cleanup_reservations",sorted(observed.cleanupReservations(),"reservation_id"));
        R8Schema.ofAsset(SCHEMA).validate("MemoryState",state);validateState(state,accepted.graph());refs(state);
        int ordinal=nextState;ContentRef ref=store.putJson(prefix+"-state-"+ordinal,SCHEMA,"MemoryState",state);
        List<ContentRef> parents=new ArrayList<>(List.of(accepted.typedRef(),resource));if(capture!=null)parents.add(capture);if(effect.present())parents.add(effect);
        journal.bind(operation,R8StageJournal.Role.EFFECTS,"MEMORY_STATE/"+ordinal,ref,List.copyOf(new java.util.LinkedHashSet<>(parents)),profiles);
        nextState=Math.incrementExact(nextState);return new StateRef(this,ref,origin,capture);
    }
    StateRef nativeState(NativeObserver observer,ContentRef capture,ContentRef resource,ContentRef effect){
        sameOrigin(Origin.NATIVE_OBSERVATION);store.verifyPresent(capture);StateRef previous=nativeStates.get(capture);
        if(previous!=null)return previous;
        StateRef state=retainState(Objects.requireNonNull(observer.readState(capture,operation)),resource,effect,capture);
        nativeStates.put(capture,state);return state;
    }
    private void requireState(StateRef state){
        if(state==null||state.owner!=this||state.origin!=origin)throw invalid("Memory transition uses state outside actual stage observation");
        store.verifyPresent(state.ref);
    }
    private static void validateState(Map<String,Object> state,R8TypedCore.Graph graph){
        Map<AllocationKey,Map<String,Object>> allocations=new HashMap<>();Set<BigInteger> liveIds=new HashSet<>(),cells=new HashSet<>();
        for(Map<String,Object> row:rows(state.get("allocations"))){
            AllocationKey key=allocation(row.get("identity"));
            if(key.id().signum()==0||key.generation().signum()==0||allocations.putIfAbsent(key,row)!=null)throw invalid("Duplicate or zero allocation observation");
            if("LIVE".equals(row.get("state"))&&!liveIds.add(key.id()))throw invalid("Multiple live generations of allocation");
            BigInteger size=dec(row.get("size_bytes")),align=dec(row.get("alignment_bytes"));
            if(align.signum()==0||align.bitCount()!=1)throw invalid("Invalid observed allocation alignment");
            BigInteger previous=BigInteger.ZERO;
            for(Map<String,Object> range:rows(row.get("initialized_ranges"))){
                extent(range,size);BigInteger low=dec(range.get("lower_bytes")),high=dec(range.get("upper_bytes"));
                if(low.compareTo(previous)<0||low.equals(high))throw invalid("Observed initialized ranges are overlapping or empty");
                previous=high;
            }
            ContentRef backing=ContentRef.read(row.get("byte_storage"));
            if(backing.present()&&!size.equals(BigInteger.valueOf(backing.sizeBytes())))throw invalid("Observed byte storage extent differs from allocation");
            for(Map<String,Object> cell:rows(row.get("typed_cells"))){
                if(!key.equals(allocation(cell.get("allocation")))||!cells.add(dec(cell.get("cell_id"))))throw invalid("Invalid observed typed cell identity");
                extent(cell.get("extent"),size);R8TypedCore.Type type=graph.type(Json.text(cell.get("type_id")));
                if(type==null||type.isVoid())throw invalid("Observed typed cell uses undeclared or void type");
                Object member=optional(cell.get("active_member")),tag=optional(cell.get("active_tag"));
                if(member!=null&&(type.kind()!=R8TypedCore.TypeKind.UNION||type.components().stream().noneMatch(c->c.id().equals(member))))throw invalid("Observed active union member not declared");
                if(tag!=null&&(type.kind()!=R8TypedCore.TypeKind.VARIANT||type.components().stream().noneMatch(c->c.tag().toString().equals(tag))))throw invalid("Observed active variant tag not declared");
            }
        }
        Map<BigInteger,Map<String,Object>> leases=new HashMap<>();
        for(Map<String,Object> lease:rows(state.get("leases"))){
            BigInteger id=dec(lease.get("lease_id"));if(id.signum()==0||leases.putIfAbsent(id,lease)!=null)throw invalid("Duplicate or zero observed lease identity");
            Map<String,Object> allocation=allocations.get(allocation(lease.get("allocation")));
            if(allocation==null)throw invalid("Lease lacks observed allocation generation");
            extent(lease.get("extent"),dec(allocation.get("size_bytes")));
            if("ACTIVE".equals(lease.get("state"))&&!"LIVE".equals(allocation.get("state")))throw invalid("Active lease has no live allocation");
        }
        for(Map<String,Object> lease:leases.values()){
            Object parent=optional(lease.get("parent_lease"));
            if(parent==null)continue;
            Map<String,Object> prior=leases.get(dec(parent));
            if(prior==null||prior==lease||!lease.get("allocation").equals(prior.get("allocation")))throw invalid("Lease parent identity differs from actual allocation");
            Map<String,Object> childBounds=Json.object(lease.get("extent")),parentBounds=Json.object(prior.get("extent"));
            if(dec(childBounds.get("lower_bytes")).compareTo(dec(parentBounds.get("lower_bytes")))<0||
               dec(childBounds.get("upper_bytes")).compareTo(dec(parentBounds.get("upper_bytes")))>0)throw invalid("Child lease outside parent extent");
        }
        Set<BigInteger> descriptors=new HashSet<>();Set<String> nullTypes=new HashSet<>();
        for(Map<String,Object> ref:rows(state.get("references"))){
            String id=Json.text(ref.get("type_id"));R8TypedCore.Type type=graph.type(id);
            if(type==null||type.kind()!=R8TypedCore.TypeKind.REFERENCE)throw invalid("Observed reference type is undeclared");
            if("NULL".equals(ref.get("kind"))){
                if(!nullTypes.add(id)||!R8TypedCore.bool(type.definition(),"nullable"))throw invalid("Duplicate or nonnullable null reference observation");continue;
            }
            if(!descriptors.add(dec(ref.get("descriptor_id"))))throw invalid("Duplicate observed reference descriptor");
            Map<String,Object> allocation=allocations.get(allocation(ref.get("allocation")));
            if(allocation==null)throw invalid("Reference lacks observed allocation generation");
            if("RW".equals(ref.get("rights"))&&(!"RW".equals(allocation.get("rights"))||!"RW".equals(type.field("rights"))))
                throw invalid("Observed reference escalates rights");
            BigInteger size=dec(allocation.get("size_bytes"));extent(ref.get("bounds"),size);
            BigInteger offset=dec(ref.get("offset_bytes"));Map<String,Object> bounds=Json.object(ref.get("bounds"));
            if(offset.compareTo(dec(bounds.get("lower_bytes")))<0||offset.compareTo(dec(bounds.get("upper_bytes")))>0)throw invalid("Reference offset outside observed bounds");
            Object leaseId=optional(ref.get("lease_id"));
            if(leaseId!=null){
                Map<String,Object> lease=leases.get(dec(leaseId));
                if(lease==null||!ref.get("allocation").equals(lease.get("allocation")))throw invalid("Reference lease identity differs");
                if("LIVE".equals(ref.get("liveness"))&&!"ACTIVE".equals(lease.get("state")))throw invalid("Live reference uses inactive lease");
            }
            if("LIVE".equals(ref.get("liveness"))&&!"LIVE".equals(allocation.get("state")))throw invalid("Live reference uses nonlive allocation");
        }
    }
    private void validateNode(Map<String,Object> entity){
        R8TypedCore.Graph graph=accepted.graph();
        if(!graph.moduleId().equals(entity.get("module_id")))throw invalid("Memory transition module identity differs");
        Map<String,Object> functionObservation=Json.object(entity.get("function_id"));
        Map<String,Object> blockObservation=Json.object(entity.get("block_id"));
        if(!"KNOWN".equals(functionObservation.get("state"))||!"KNOWN".equals(blockObservation.get("state")))throw invalid("Memory transition source occurrence unavailable");
        R8TypedCore.Function function=graph.functions().get(Json.text(functionObservation.get("value")));
        R8TypedCore.Node node=function==null?null:function.node(Json.text(entity.get("id")));
        if(node==null||!node.blockId().equals(blockObservation.get("value")))throw invalid("Memory transition is not bound to accepted original node");
    }
    private ContentRef retainTransition(String semanticSite,long actor,Map<String,Object> entity,Outcome outcome,String trap,
                                        List<GuardObservation> actualGuards,StateRef before,StateRef after,ContentRef effect,ContentRef resource,
                                        List<Diagnostic> diagnostics,ContentRef capture){
        running();validateNode(entity);if(actor<=0||semanticSite==null||semanticSite.isBlank())throw invalid("Memory transition lacks actual actor or semantic site");
        if(before!=null)requireState(before);if(after!=null)requireState(after);
        if(outcome==Outcome.COMPLETED&&(before==null||after==null))throw invalid("Completed memory action lacks actual before and after states");
        if((outcome==Outcome.TRAPPED)!=(trap!=null))throw invalid("Typed trap classification differs from actual outcome");
        store.verifyPresent(resource);if(effect.present())store.verifyPresent(effect);if(capture!=null)store.verifyPresent(capture);
        List<Map<String,Object>> guards=new ArrayList<>();int prior=-1;
        for(GuardObservation guard:actualGuards){
            int ordinal=guard.kind().ordinal();
            if(ordinal<=prior)throw invalid("Actual memory guard order differs");prior=ordinal;
            store.verifyPresent(guard.contract());
            if(outcome==Outcome.COMPLETED&&guard.result()!=GuardResult.PASS&&guard.result()!=GuardResult.NOT_RUN)
                throw invalid("Completed memory action has failed or unknown guard");
            guards.add(Json.obj("order",Integer.toString(ordinal),"kind",guard.kind().name(),"contract_ref",guard.contract().wire(),"result",guard.result().name()));
        }
        ContentRef beforeRef=before==null?ContentRef.notCreated("No before-state observation retained"):before.ref,
                afterRef=after==null?ContentRef.notCreated("No after-state observation retained"):after.ref;
        Map<String,Object> transition=Json.obj("schema","AIC.R8.MemoryTransition/1","identity",store.identity().wire(),"operation_id",operation.id(),"node",entity,
                "semantic_site_id",semanticSite,"actor_id",Long.toString(actor),"before_state",beforeRef.wire(),"after_state",afterRef.wire(),"guards",guards,
                "status",outcome.name(),"trap_kind",R8SemanticValidation.option(trap),"effect_observation",effect.wire(),"resource_ledger",resource.wire(),
                "diagnostics",diagnostics.stream().map(Diagnostic::wire).toList());
        R8Schema.ofAsset(SCHEMA).validate("MemoryTransition",transition);refs(transition);
        int ordinal=nextTransition;ContentRef ref=store.putJson(prefix+"-transition-"+ordinal,SCHEMA,"MemoryTransition",transition);
        List<ContentRef> parents=new ArrayList<>(List.of(accepted.typedRef(),resource));for(ContentRef parent:new ContentRef[]{beforeRef,afterRef,effect,capture})if(parent!=null&&parent.present())parents.add(parent);
        journal.bind(operation,R8StageJournal.Role.EFFECTS,"MEMORY_TRANSITION/"+ordinal,ref,List.copyOf(new java.util.LinkedHashSet<>(parents)),profiles);
        nextTransition=Math.incrementExact(nextTransition);return ref;
    }
    ContentRef nativeTransition(NativeObserver observer,ContentRef capture,StateRef before,StateRef after){
        sameOrigin(Origin.NATIVE_OBSERVATION);store.verifyPresent(capture);
        NativeTransition observed=Objects.requireNonNull(observer.readTransition(capture,operation));
        if(!Objects.equals(before==null?null:before.capture,presentCapture(observed.beforeCapture()))||
           !Objects.equals(after==null?null:after.capture,presentCapture(observed.afterCapture())))throw invalid("Native transition capture refers to different states");
        return retainTransition(observed.semanticSite(),observed.actor(),observed.node(),observed.outcome(),observed.trap(),observed.guards(),before,after,
                observed.effect(),observed.resource(),observed.diagnostics(),capture);
    }
    ContentRef referenceTransaction(R8MemoryState.TransitionReceipt receipt,String semanticSite,StateRef before,StateRef after,ContentRef resource){
        sameOrigin(Origin.REFERENCE);requireState(before);requireState(after);Objects.requireNonNull(receipt);
        if(!receipt.completed()||!receipt.orderedWith(before.referenceSnapshot,after.referenceSnapshot))
            throw invalid("Actual committed memory transaction is not bracketed by its observed before and after states");
        store.verifyPresent(receipt.preflight());store.verifyPresent(receipt.terminal());
        R8ManagedMeter.Step step=receipt.step();Map<String,Object> preflight=store.readJson(receipt.preflight()),terminal=store.readJson(receipt.terminal());
        Map<String,Object> pre=Json.object(preflight.get("observation")),post=Json.object(terminal.get("observation"));
        if(!"PREFLIGHT".equals(preflight.get("kind"))||!"COMMITTED".equals(terminal.get("kind"))||
           !store.identity().wire().equals(preflight.get("identity"))||!store.identity().wire().equals(terminal.get("identity"))||
           !Long.toString(step.admissionOrdinal).equals(pre.get("step"))||!pre.get("step").equals(post.get("step"))||
           !receipt.preflight().equals(ContentRef.read(post.get("preflight_ref"))))
            throw invalid("Actual memory transaction observation differs from its private receipt");
        ContentRef contract=referenceContract("DP08-FINAL-GUARD");
        boolean anyAccess=!Json.array(pre.get("accesses")).isEmpty();List<GuardObservation> guards=new ArrayList<>();
        for(Guard kind:Guard.values()){
            GuardResult result=anyAccess||kind==Guard.RESOURCE_EFFECT_ADMISSION||kind==Guard.PIN_COMMIT?GuardResult.PASS:GuardResult.NOT_RUN;
            guards.add(new GuardObservation(kind,result,contract));
        }
        return retainTransition(semanticSite,step.actor.actorId(),stepEntity(step),Outcome.COMPLETED,null,guards,before,after,
                receipt.terminal(),resource,List.of(),receipt.preflight());
    }
    private ContentRef referenceContract(String id){
        ContentRef contract=referenceGuardContracts.get(id);
        if(contract==null){
            contract=store.putBytes(prefix+"-guard-contract-"+referenceGuardContracts.size(),"application/json",R8Product.current().exactRowAsset("DP08_FinalMemoryContract.jsonl","id",id));
            referenceGuardContracts.put(id,contract);
        }
        return contract;
    }
    private Map<String,Object> stepEntity(R8ManagedMeter.Step step){
        R8ManagedMeter.Site site=step.site;R8TypedCore.Function function=accepted.graph().functions().get(site.function());
        R8TypedCore.Node node=function==null?null:function.node(site.node());
        if(node==null||!node.blockId().equals(site.block())||!accepted.graph().moduleId().equals(site.module()))throw invalid("Actual memory transaction step does not name accepted IR");
        return R8SemanticValidation.entity(site.module(),site.function(),site.block(),node.phi()?"PHI":node.terminator()?"TERMINATOR":"INSTRUCTION",site.node());
    }
    ContentRef referenceDirect(R8MemoryState.DirectReceipt receipt,String semanticSite,StateRef before,StateRef after,ContentRef effect,ContentRef resource){
        sameOrigin(Origin.REFERENCE);requireState(before);requireState(after);Objects.requireNonNull(receipt);
        if(!receipt.orderedWith(before.referenceSnapshot,after.referenceSnapshot))throw invalid("Actual direct memory transition does not match before and after observations");
        store.verifyPresent(receipt.terminal());R8ManagedMeter.Step step=receipt.step();Map<String,Object> observed=store.readJson(receipt.terminal());
        Map<String,Object> body=Json.object(observed.get("observation"));
        if(!"REFERENCE".equals(observed.get("origin"))||!store.identity().wire().equals(observed.get("identity"))||
           !Long.toString(step.admissionOrdinal).equals(body.get("step")))throw invalid("Actual direct observation identity differs");
        String kind=Json.text(observed.get("kind"));String id=switch(kind){
            case "ALLOCATION"->"DP08-FINAL-ALLOCATION";
            case "REFERENCE_DERIVED"->"DP08-FINAL-POINTER";
            case "RETIRED","LEASE_ADMITTED","LEASE_RELEASED","OWNER_TRANSFER"->"DP08-FINAL-OWNERSHIP";
            case "IMMUTABLE_BACKING"->"DP08-FINAL-STATE";
            case "EXTERNAL_RETIRED"->"DP08-FINAL-EXTERN-RAW";
            default->throw invalid("Unrecognized completed direct memory transition: "+kind);
        };
        ContentRef contract=referenceContract(id);
        List<GuardObservation> guards=List.of(new GuardObservation(Guard.IDENTITY,GuardResult.PASS,contract),
                new GuardObservation(Guard.RESOURCE_EFFECT_ADMISSION,GuardResult.PASS,contract),
                new GuardObservation(Guard.PIN_COMMIT,Set.of("ALLOCATION","IMMUTABLE_BACKING").contains(kind)?GuardResult.NOT_RUN:GuardResult.PASS,contract));
        return retainTransition(semanticSite,step.actor.actorId(),stepEntity(step),Outcome.COMPLETED,null,guards,before,after,
                effect.present()?effect:receipt.terminal(),resource,List.of(),receipt.terminal());
    }
    ContentRef referenceFailure(R8ManagedMeter.Step step,String semanticSite,RuntimeException actualFailure,StateRef before,StateRef after,
                                ContentRef effect,ContentRef resource,List<Diagnostic> diagnostics){
        sameOrigin(Origin.REFERENCE);Objects.requireNonNull(step);Objects.requireNonNull(actualFailure);
        if(before!=null){requireState(before);if(before.referenceSnapshot.step()!=step)throw invalid("Failed memory observation step differs");}
        if(after!=null){requireState(after);if(after.referenceSnapshot.step()!=step)throw invalid("Failed memory observation step differs");}
        boolean unchanged=before!=null&&after!=null&&before.referenceSnapshot.hasSameState(after.referenceSnapshot);
        Outcome outcome=Outcome.UNKNOWN;String trap=null;
        if(unchanged&&step.observation()!=R8ManagedMeter.Observation.UNKNOWN&&actualFailure instanceof R8NumericValue.Trap typed){
            outcome=Outcome.TRAPPED;trap=typed.kind();
        }else if(unchanged&&step.observation()!=R8ManagedMeter.Observation.UNKNOWN&&actualFailure instanceof AicException failure){
            outcome=switch(failure.code()){
                case "E_LIMIT","E_RESOURCE_LIMIT"->Outcome.LIMIT_REACHED;
                case "E_DEADLINE","E_TIMEOUT"->Outcome.TIMEOUT;
                case "E_PERMISSION","E_ENFORCEMENT_UNAVAILABLE","E_PROFILE_UNKNOWN"->Outcome.BLOCKED;
                default->Outcome.UNKNOWN;
            };
        }
        if(diagnostics.isEmpty())throw invalid("Failed memory transition lacks actual diagnostic occurrence");
        return retainTransition(semanticSite,step.actor.actorId(),stepEntity(step),outcome,trap,List.of(),before,after,effect,resource,diagnostics,null);
    }
    private static ContentRef presentCapture(ContentRef ref){return ref!=null&&ref.present()?ref:null;}
}
