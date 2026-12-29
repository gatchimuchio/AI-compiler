package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8LogicalValue.Value;
import aic.R8LogicalValue.Protected;
import aic.R8ManagedMeter.Step;
import aic.R8ManagedMeter.WorkerKey;
import aic.R8MemoryState.Scope;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Decl;
import aic.R8TypedCore.Type;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/** Per-actual-native-worker TLS generation registry with typed storage and observed lifecycle. */
final class R8TlsRuntime {
    record Worker(WorkerKey key,long nativeActorId,long generation,Scope scope,ContentRef actual){Worker{Objects.requireNonNull(key);Objects.requireNonNull(scope);Objects.requireNonNull(actual);if(nativeActorId<=0||generation<=0||scope.actor().worker()!=key)throw invalid("Exact current native thread identity required");}}
    record Declaration(Graph graph,String moduleVersion,Decl global,ContentRef moduleBinding,ContentRef initializerPlan){Declaration{Objects.requireNonNull(graph);Objects.requireNonNull(moduleVersion);Objects.requireNonNull(global);Objects.requireNonNull(moduleBinding);Objects.requireNonNull(initializerPlan);}}
    record Storage(R8MemoryState.BackingHandle base,Scope nativeScope,ContentRef initialized,ContentRef retirementPlan){Storage{Objects.requireNonNull(base);Objects.requireNonNull(nativeScope);Objects.requireNonNull(initialized);Objects.requireNonNull(retirementPlan);}}
    interface Authority {
        Worker current(Step step,Scope actor);
        List<Declaration> initializedOrder(Step step,Worker worker,ContentRef actualModuleGraph);
        void verifyOrder(Worker worker,List<Declaration> actual,ContentRef graph);
        Storage initialize(Step step,Scope executing,Worker worker,Declaration declaration);
        ContentRef verifyStorage(Step step,Scope executing,Worker worker,Declaration declaration,Storage storage);
        Protected address(Step step,Scope executing,Worker worker,Declaration declaration,Storage storage,Type requested);
        ContentRef verifyAddress(Step step,Scope executing,Worker worker,Declaration declaration,Storage storage,Protected current);
        ContentRef finiAndRetire(Step step,Scope executing,Worker worker,Declaration declaration,Storage storage,ContentRef actualExit);
        R8MemoryOwnership ownership(Scope executing);
    }
    private record WorkerId(WorkerKey key,long actor,long generation){}
    private record Key(WorkerId worker,String module,String version,String slot){}
    private static final class Slot {final Key key;final Declaration declaration;final Storage storage;boolean live=true,unknown;Slot(Key key,Declaration declaration,Storage storage){this.key=key;this.declaration=declaration;this.storage=storage;}}
    record Access(Value value,ContentRef evidence){}
    private final R8EvidenceStore store;private final R8MemoryState memory;private final R8LogicalLayout.Layouts layouts;private final Authority authority;private final R8SymbolJson.Checkpoint checkpoint;
    private final Object lock=new Object();private final Map<Key,Slot> slots=new LinkedHashMap<>();private final Map<WorkerId,List<Key>> initialized=new LinkedHashMap<>();
    R8TlsRuntime(R8EvidenceStore store,R8MemoryState memory,R8LogicalLayout.Layouts layouts,Authority authority,R8SymbolJson.Checkpoint checkpoint){this.store=Objects.requireNonNull(store);this.memory=Objects.requireNonNull(memory);this.layouts=Objects.requireNonNull(layouts);this.authority=Objects.requireNonNull(authority);this.checkpoint=Objects.requireNonNull(checkpoint);}
    private static AicException invalid(String why){return new AicException("E_MEMORY",why);}
    private static AicException blocked(String why){return new AicException("E_ENFORCEMENT_UNAVAILABLE",why);}
    private ContentRef proof(ContentRef ref){if(ref==null||!ref.present())throw blocked("Actual native-thread TLS evidence unavailable");store.verifyPresent(ref);return ref;}
    private Worker worker(Step step,Scope executing){if(step==null||executing==null||!step.actor.equals(executing.actor())||step.observation()!=R8ManagedMeter.Observation.ADMITTED)throw invalid("Actual current semantic actor occurrence required");checkpoint.check();Worker worker=authority.current(step,executing);if(worker==null||worker.key()!=executing.actor().worker())throw invalid("TLS actual native worker differs from executing actor");proof(worker.actual());return worker;}
    private static WorkerId workerId(Worker worker){return new WorkerId(worker.key(),worker.nativeActorId(),worker.generation());}
    private static Key key(Worker worker,Declaration declaration){return new Key(workerId(worker),declaration.graph().moduleId(),declaration.moduleVersion(),declaration.global().id());}
    Value currentIdentity(Step step,Scope executing,Graph graph,Type result){Worker worker=worker(step,executing);return R8ServiceValues.record(graph,result,Map.of("run_id",R8ServiceValues.text(R8ServiceValues.component(graph,result,"run_id"),store.identity().runId(),checkpoint),"actor_id",R8ServiceValues.text(R8ServiceValues.component(graph,result,"actor_id"),Long.toString(worker.nativeActorId()),checkpoint),"generation",R8ServiceValues.integer(graph,R8ServiceValues.component(graph,result,"generation"),BigInteger.valueOf(worker.generation()))));}
    Access currentIdentityObserved(Step step,Scope executing,Graph graph,Type result){Worker worker=worker(step,executing);Value value=R8ServiceValues.record(graph,result,Map.of("run_id",R8ServiceValues.text(R8ServiceValues.component(graph,result,"run_id"),store.identity().runId(),checkpoint),"actor_id",R8ServiceValues.text(R8ServiceValues.component(graph,result,"actor_id"),Long.toString(worker.nativeActorId()),checkpoint),"generation",R8ServiceValues.integer(graph,R8ServiceValues.component(graph,result,"generation"),BigInteger.valueOf(worker.generation()))));return new Access(value,worker.actual());}
    private void requireIdentity(Worker worker,Value actual){String run=new String(((R8LogicalValue.Text)R8ServiceValues.field(actual,"run_id")).bytes(),java.nio.charset.StandardCharsets.UTF_8),actor=new String(((R8LogicalValue.Text)R8ServiceValues.field(actual,"actor_id")).bytes(),java.nio.charset.StandardCharsets.UTF_8);if(!run.equals(store.identity().runId())||!actor.equals(Long.toString(worker.nativeActorId()))||!R8ServiceValues.unsigned(R8ServiceValues.field(actual,"generation")).equals(BigInteger.valueOf(worker.generation())))throw invalid("Serialized TLS thread claim disagrees with actual current native worker generation");}
    /** Initialization follows the actual selected module dependency order before address access. */
    List<ContentRef> initializeThread(Step step,Scope executing,ContentRef actualModuleGraph){Worker worker=worker(step,executing);proof(actualModuleGraph);List<Declaration> declarations=authority.initializedOrder(step,worker,actualModuleGraph);authority.verifyOrder(worker,declarations,actualModuleGraph);WorkerId id=workerId(worker);
        synchronized(lock){if(initialized.containsKey(id))throw invalid("Native worker TLS lifecycle already initialized");List<Key> completed=new ArrayList<>();initialized.put(id,completed);
            for(Declaration declaration:declarations){checkpoint.check();if(declaration.graph().globals().get(declaration.global().id())!=declaration.global()||!R8TypedCore.text(declaration.global().syntax(),"storage").equals("TLS"))throw invalid("Exact adopted TLS declaration required");proof(declaration.moduleBinding());proof(declaration.initializerPlan());Key key=key(worker,declaration);if(slots.containsKey(key))throw invalid("TLS slot generation already exists");Storage storage=authority.initialize(step,executing,worker,declaration);proof(storage.initialized());proof(storage.retirementPlan());proof(authority.verifyStorage(step,executing,worker,declaration,storage));var snapshot=memory.snapshotReference(storage.base());if(!snapshot.live()||!storage.nativeScope().equals(worker.scope())||!storage.base().elementType().equals(declaration.global().type()))throw invalid("Actual TLS storage type/scope/liveness differs");slots.put(key,new Slot(key,declaration,storage));completed.add(key);}
            return completed.stream().map(k->slots.get(k).storage.initialized()).toList();}}
    Access address(Step step,Scope executing,Graph graph,String globalId,Value currentThread,Type target){Worker worker=worker(step,executing);requireIdentity(worker,currentThread);synchronized(lock){Slot slot=null;for(var key:initialized.getOrDefault(workerId(worker),List.of()))if(key.module.equals(graph.moduleId())&&key.slot.equals(globalId)){if(slot!=null)throw invalid("Ambiguous current TLS module generation");slot=slots.get(key);}if(slot==null||!slot.live||slot.unknown)throw blocked("Current native-thread TLS declaration is not initialized");Protected ref=authority.address(step,executing,worker,slot.declaration,slot.storage,target);if(ref==null||!ref.type().equals(target))throw invalid("TLS address result exact TypeId differs");ContentRef actual=proof(authority.verifyAddress(step,executing,worker,slot.declaration,slot.storage,ref));sameRegion(slot,ref);return new Access(ref,actual);}}
    private void sameRegion(Slot slot,Protected ref){var base=memory.snapshotReference(slot.storage.base());var current=memory.snapshotReference(ref);if(!base.live()||!current.live()||base.allocationId()!=current.allocationId()||base.generation()!=current.generation()||!base.bounds().encloses(current.bounds()))throw invalid("TLS reference does not belong to current registered allocation generation");}
    private Slot selected(Step step,Scope executing,Worker worker,Protected reference){var current=memory.snapshotReference(reference);Slot result=null;for(Key key:initialized.getOrDefault(workerId(worker),List.of())){Slot slot=slots.get(key);if(!slot.live||slot.unknown)continue;var base=memory.snapshotReference(slot.storage.base());if(base.allocationId()==current.allocationId()&&base.generation()==current.generation()){if(result!=null)throw invalid("TLS storage generation alias ambiguity");result=slot;}}if(result==null)throw invalid("TLS reference is stale, foreign worker or never initialized");proof(authority.verifyAddress(step,executing,worker,result.declaration,result.storage,reference));sameRegion(result,reference);return result;}
    Access load(Step step,Scope executing,Protected ref,Type result){Worker worker=worker(step,executing);synchronized(lock){selected(step,executing,worker,ref);if(!result.copyable()||!ref.type().referentTypeId().equals(result.id()))throw invalid("TLS typed load requires exact copyable slot type");var layout=layouts.get(result.id());try(var tx=memory.guardAll(step,executing,List.of(new R8MemoryState.AccessRequest(ref,BigInteger.ZERO,layout.size(),result,List.of(),R8MemoryState.AccessMode.READ,true)))){
                    var actual=memory.snapshotReference(ref);List<R8MemoryState.CellValue> cells=new ArrayList<>();for(var cell:tx.cells(0)){List<R8MemoryState.PathStep> path=cell.path();if(path.size()<actual.path().size()||!path.subList(0,actual.path().size()).equals(actual.path()))continue;cells.add(new R8MemoryState.CellValue(cell.type(),path.subList(actual.path().size(),path.size()),cell.extent().lower().subtract(actual.offset()),cell.extent().length(),cell.value()));}
                    Value value=R8MemoryValues.decode(layouts.graph(),layouts,result,tx.read(0).bytes(),cells,memory,tx.capacity(),checkpoint);return new Access(value,tx.commit().terminal());}}}
    Access store(Step step,Scope executing,Protected ref,Value value,R8MemoryOwnership.Slot explicitMove){Worker worker=worker(step,executing);synchronized(lock){selected(step,executing,worker,ref);if(!ref.type().referentTypeId().equals(value.type().id()))throw invalid("TLS store exact declared TypeId differs");R8MemoryOwnership ownership=authority.ownership(executing);
            if(!value.type().copyable()&&(ownership==null||explicitMove==null))throw invalid("Linear TLS store requires actual designated value.move occurrence");
            if(ownership==null)throw blocked("Actual TLS value ownership table unavailable");ownership.registerImmutables(memory,step,executing,value);
            var layout=layouts.get(value.type().id());try(var tx=memory.guardAll(step,executing,List.of(new R8MemoryState.AccessRequest(ref,BigInteger.ZERO,layout.size(),value.type(),List.of(),R8MemoryState.AccessMode.WRITE,false)))){
                Scope destination=tx.storageDestination(0);if(!destination.equals(worker.scope()))throw invalid("Actual TLS destination worker custody differs");
                R8MemoryOwnership.BoundaryBatch transfer=value.type().copyable()?null:ownership.prepareStoreBoundary(step,executing,destination,explicitMove,value);
                R8MemoryValues.Image image=R8MemoryValues.encode(layouts.graph(),layouts,value,memory,tx.capacity(),checkpoint);
                tx.stageTyped(0,image.bytes(),image.cells());ContentRef terminal=tx.commit().terminal();
                if(transfer!=null)try{ownership.settleStoreBoundary(transfer,tx.storageResult(0),terminal);}
                catch(RuntimeException|OutOfMemoryError failure){try{tx.holdStorageSettlementUnknown(0,terminal);}catch(RuntimeException lost){failure.addSuppressed(lost);}throw failure;}
                return new Access(null,terminal);}}}
    List<ContentRef> finalizeThread(Step step,Scope executing,ContentRef actualExit){Worker worker=worker(step,executing);proof(actualExit);synchronized(lock){List<Key> order=initialized.get(workerId(worker));if(order==null)throw invalid("Actual native worker initialization history unavailable");List<ContentRef> retired=new ArrayList<>();for(int i=order.size()-1;i>=0;i--){Slot slot=slots.get(order.get(i));if(!slot.live)continue;if(slot.unknown)throw blocked("Unresolved TLS slot cannot be declared retired");try{ContentRef actual=proof(authority.finiAndRetire(step,executing,worker,slot.declaration,slot.storage,actualExit));slot.live=false;retired.add(actual);}catch(RuntimeException failure){slot.unknown=true;throw failure;}}return List.copyOf(retired);}}
}
