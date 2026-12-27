package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8EvidenceStore.RunIdentity;
import aic.R8TypedCore.*;
import aic.R8SymbolCodec.RecordValue;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** D10 exact invocation DAG and run-local initialize/finalize lifecycle. */
final class R8ModuleLifecycle {
    enum Phase { INIT,FINI }
    enum State { NOT_STARTED,STARTED,COMPLETED,FAILED,UNKNOWN }
    record Entry(String occurrenceId,R8ModuleResolver.Module module,String initializerId,String declarationId,Function function,
                 Map<String,Object> effectPlan,List<String> predecessors,Phase phase){
        Entry{effectPlan=Map.copyOf(effectPlan);predecessors=List.copyOf(predecessors);}
        Map<String,Object> wire(){return Json.obj("occurrence_id",occurrenceId,"module",module.key().wire(),"initializer_id",initializerId,"declaration_id",declarationId,"function_id",function.id(),"signature_id",function.signature().id(),"effect_plan",effectPlan,"predecessors",predecessors,"phase",phase.name());}
    }
    record Plan(R8ModuleResolver.Resolution resolution,List<Entry> init,List<Entry> fini,List<Map<String,Object>> externalDependencyGates){
        Plan{init=List.copyOf(init);fini=List.copyOf(fini);externalDependencyGates=List.copyOf(externalDependencyGates);}
        Map<String,Object> wire(){return Json.obj("kind","ModuleLifecyclePlan","init",init.stream().map(Entry::wire).toList(),"fini",fini.stream().map(Entry::wire).toList(),"external_dependency_gates",externalDependencyGates,"start_rule","guard before native constructors or typed initializer admission; actual instance generation and effect budget","finish_rule","reverse actual completed initialization order, quiescent actor/region proof; never finalize an unresolved instance");}
    }
    private record Key(R8ModuleResolver.ModuleKey module,String id){}
    private record Initial(R8ModuleResolver.Module module,RecordValue declaration,Function function,Map<String,Object> effects,String occurrence){}
    private static final Comparator<String> UTF8=(a,b)->Arrays.compareUnsigned(a.getBytes(StandardCharsets.UTF_8),b.getBytes(StandardCharsets.UTF_8));
    private static final Comparator<Key> ORDER=Comparator.comparing((Key k)->k.module().moduleId(),UTF8).thenComparing(k->k.module().moduleVersion(),UTF8).thenComparing(k->k.module().semanticVersion(),UTF8).thenComparing(k->k.module().sourceSha256(),UTF8).thenComparing(Key::id,UTF8);
    static Plan plan(R8ModuleResolver.Resolution resolution,R8SymbolJson.Checkpoint checkpoint){
        Map<Key,Initial> declared=new LinkedHashMap<>();Map<R8ModuleResolver.ModuleKey,List<Key>> moduleInit=new LinkedHashMap<>();Map<Key,List<RecordValue>> finalizers=new LinkedHashMap<>();
        Map<Graph,R8ModuleResolver.Module> modules=new IdentityHashMap<>();for(R8ModuleResolver.Module module:resolution.modules()){
            checkpoint.check();modules.put(module.graph(),module);Graph graph=module.graph();RecordValue metadata=R8TypedCore.record(graph.module().field("metadata"));List<Key> ids=new ArrayList<>();
            for(RecordValue row:R8TypedCore.records(metadata,"initializers")){
                String id=R8TypedCore.text(row,"id");Key key=new Key(module.key(),id);Function function=entryFunction(graph,row,checkpoint);Map<String,Object> effects=effectPlan(graph,row,function,checkpoint);
                if(declared.putIfAbsent(key,new Initial(module,row,function,effects,occurrence(key)))!=null)throw invalid("Duplicate module initializer occurrence");ids.add(key);
            }
            moduleInit.put(module.key(),List.copyOf(ids));
            for(RecordValue row:R8TypedCore.records(metadata,"finalizers")){
                String owner=R8TypedCore.text(row,"initializer_id");Key key=new Key(module.key(),owner);require(declared.containsKey(key),"Finalizer has no exact declared initializer");
                finalizers.computeIfAbsent(key,k->new ArrayList<>()).add(row);entryFunction(graph,row,checkpoint);
            }
        }
        Map<Key,Set<Key>> before=new LinkedHashMap<>();for(Key key:declared.keySet())before.put(key,new LinkedHashSet<>());
        List<Map<String,Object>> externalGates=new ArrayList<>();Map<Graph,Map<String,R8ModuleResolver.Dependency>> byOwner=new IdentityHashMap<>();
        for(R8ModuleResolver.Dependency edge:resolution.dependencies()){
            byOwner.computeIfAbsent(edge.owner(),k->new LinkedHashMap<>()).put(edge.declaration().id(),edge);R8ModuleResolver.Module owner=modules.get(edge.owner());require(owner!=null,"Dependency owner module absent from resolved graph");
            if(edge.module()!=null){for(Key target:moduleInit.getOrDefault(owner.key(),List.of()))before.get(target).addAll(moduleInit.getOrDefault(edge.module().key(),List.of()));}
            else externalGates.add(Json.obj("owner_module",owner.key().wire(),"dependency_id",edge.declaration().id(),"dependency_resolution",edge.proof().wire(),"guard_before_loader",true));
        }
        // Traverse declaration dependencies through modules with no own initializer as well.
        for(R8ModuleResolver.Module owner:resolution.modules()){
            checkpoint.check();Set<R8ModuleResolver.ModuleKey> seen=new HashSet<>();ArrayDeque<R8ModuleResolver.Module> pending=new ArrayDeque<>();pending.add(owner);seen.add(owner.key());
            while(!pending.isEmpty()){
                R8ModuleResolver.Module current=pending.removeFirst();for(R8ModuleResolver.Dependency dependency:byOwner.getOrDefault(current.graph(),Map.of()).values()){
                    checkpoint.check();R8ModuleResolver.Module target=dependency.module();if(target==null||!seen.add(target.key()))continue;
                    for(Key initializer:moduleInit.getOrDefault(owner.key(),List.of()))before.get(initializer).addAll(moduleInit.getOrDefault(target.key(),List.of()));pending.addLast(target);
                }
            }
        }
        for(var item:declared.entrySet()){
            checkpoint.check();Key current=item.getKey();Initial initializer=item.getValue();for(RecordValue after:R8TypedCore.records(initializer.declaration(),"after")){
                String kind=R8TypedCore.text(after,"kind"),id=R8TypedCore.text(after,"id");
                if(kind.equals("INITIALIZER")){Key prior=new Key(current.module(),id);require(declared.containsKey(prior),"Explicit initializer predecessor absent");before.get(current).add(prior);}
                else{R8ModuleResolver.Dependency dep=byOwner.getOrDefault(initializer.module().graph(),Map.of()).get(id);require(dep!=null,"Explicit initializer dependency unresolved");if(dep.module()!=null)before.get(current).addAll(moduleInit.getOrDefault(dep.module().key(),List.of()));}
            }
        }
        PriorityQueue<Key> ready=new PriorityQueue<>(ORDER);Map<Key,Integer> counts=new LinkedHashMap<>();Map<Key,List<Key>> users=new LinkedHashMap<>();
        for(var item:before.entrySet()){counts.put(item.getKey(),item.getValue().size());if(item.getValue().isEmpty())ready.add(item.getKey());for(Key prior:item.getValue())users.computeIfAbsent(prior,k->new ArrayList<>()).add(item.getKey());}
        List<Entry> init=new ArrayList<>();List<Key> completedOrder=new ArrayList<>();while(!ready.isEmpty()){
            checkpoint.check();Key key=ready.remove();Initial item=declared.get(key);List<String> predecessors=before.get(key).stream().sorted(ORDER).map(R8ModuleLifecycle::occurrence).toList();init.add(new Entry(item.occurrence(),item.module(),key.id(),key.id(),item.function(),item.effects(),predecessors,Phase.INIT));completedOrder.add(key);
            for(Key user:users.getOrDefault(key,List.of())){int count=counts.merge(user,-1,Integer::sum);if(count==0)ready.add(user);}
        }
        require(init.size()==declared.size(),"Strong module initializer dependency cycle");List<Entry> fini=new ArrayList<>();
        for(int index=completedOrder.size()-1;index>=0;index--){Key key=completedOrder.get(index);for(RecordValue row:finalizers.getOrDefault(key,List.of())){Initial source=declared.get(key);Function function=entryFunction(source.module().graph(),row,checkpoint);String id=R8TypedCore.text(row,"id");String finalOccurrence=occurrence(new Key(key.module(),"fini:"+id));fini.add(new Entry(finalOccurrence,source.module(),key.id(),id,function,effectPlan(source.module().graph(),row,function,checkpoint),List.of(source.occurrence()),Phase.FINI));}}
        return new Plan(resolution,init,fini,externalGates);
    }
    private static Function entryFunction(Graph graph,RecordValue declaration,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();Function function=graph.functions().get(R8TypedCore.text(declaration,"function_id"));require(function!=null&&function.signature().abi().equals("DP09-PRIVATE-CALL"),"Lifecycle entry requires actual private callable body");
        R8ForeignBinding.checkSignatureRef(function.signature(),R8ForeignBinding.wire(R8TypedCore.record(declaration.field("signature_ref"))),checkpoint);return function;
    }
    private static Map<String,Object> effectPlan(Graph graph,RecordValue declaration,Function function,R8SymbolJson.Checkpoint checkpoint){
        Map<String,Object> plan=R8ForeignBinding.wire(R8TypedCore.record(declaration.field("effect_plan")));Object selected=R8ForeignBinding.optional(plan.get("signature_ref"));require(selected!=null,"Lifecycle effect plan has no exact signature");R8ForeignBinding.checkSignatureRef(function.signature(),selected,checkpoint);
        exact(R8TypedCore.text(declaration,"id"),R8ForeignBinding.optional(plan.get("initializer_or_finalizer_ref")),"Lifecycle effect plan declaration identity");Set<String> effects=Set.copyOf(Json.array(Json.object(plan.get("effect_set")).get("effect_kinds")).stream().map(Json::text).toList());require(effects.containsAll(function.effects())&&effects.containsAll(function.signature().effects()),"Lifecycle effect plan omits declared effect bound");return plan;
    }
    private static String occurrence(Key key){return "init-"+Archive.sha256(Json.canonicalBytes(Json.obj("module",key.module().wire(),"id",key.id()),R8Budget.Profile.reference().cap("per_file_bytes")));}
    record Instance(String runId,String identity,long generation,ContentRef proof){Instance{nonempty(runId);nonempty(identity);if(generation<=0)throw invalid("Positive actual module instance generation required");present(proof);}}
    record Admission(Entry entry,Instance instance,ContentRef proof){Admission{Objects.requireNonNull(entry);Objects.requireNonNull(instance);present(proof);}}
    record Started(Admission admission,ContentRef observation,ContentRef effectTrace){Started{Objects.requireNonNull(admission);present(observation);Objects.requireNonNull(effectTrace);}}
    record Terminal(Admission admission,State state,ContentRef observation,ContentRef effectTrace){
        Terminal{Objects.requireNonNull(admission);Objects.requireNonNull(state);present(observation);Objects.requireNonNull(effectTrace);if(state==State.STARTED)throw invalid("Initializer terminal cannot remain STARTED");}
    }
    /** Actual guarded D09/15 execution. It binds exact typed frame arguments and resource/effect scope,
     * loader dependencies and instance generation before dispatch. Terminal proofs are actual observed events. */
    interface Runner {
        Instance open(RunIdentity run,R8ModuleResolver.ResolvedGraph resolved);
        void verifyInstance(RunIdentity run,R8ModuleResolver.ResolvedGraph resolved,Instance actual);
        Admission admit(Instance instance,Entry entry,List<ContentRef> completedPredecessors);
        Started start(Admission admitted);
        Terminal execute(Started started);
        Terminal unknown(Admission admitted,Started observedStart,Throwable interruption);
        void verifyStart(Admission admitted,Started started);
        void verifyTerminal(Admission admitted,Started started,Terminal terminal);
        ContentRef quiescent(Instance instance,List<Entry> completed);
        void verifyQuiescence(Instance instance,List<Entry> completed,ContentRef proof);
    }
    record Observation(Entry entry,State state,long sequence,ContentRef evidence,ContentRef actualTrace,ContentRef guardProof,ContentRef actualObservation){}
    record Outcome(State state,List<Observation> observations,List<Entry> initialized,List<Entry> finalized){
        Outcome{observations=List.copyOf(observations);initialized=List.copyOf(initialized);finalized=List.copyOf(finalized);}
    }
    static final class Runtime {
        private final R8EvidenceStore store;private final R8ModuleResolver.ResolvedGraph resolved;private final Runner runner;private final R8SymbolJson.Checkpoint checkpoint;private final String prefix;private final Instance instance;
        private final Map<String,State> state=new LinkedHashMap<>();private final Map<String,ContentRef> completedProofs=new LinkedHashMap<>();private final List<Entry> initialized=new ArrayList<>(),finalized=new ArrayList<>();private final List<Observation> observations=new ArrayList<>();private boolean initializationInvoked,finishInvoked;private long sequence;
        Runtime(R8EvidenceStore store,R8ModuleResolver.ResolvedGraph resolved,Runner runner,String prefix,R8SymbolJson.Checkpoint checkpoint){
            this.store=Objects.requireNonNull(store);this.resolved=Objects.requireNonNull(resolved);this.runner=Objects.requireNonNull(runner);this.prefix=prefix;this.checkpoint=checkpoint;
            store.verifyPresent(resolved.graphRef());store.verifyPresent(resolved.initPlan());instance=runner.open(store.identity(),resolved);if(instance==null)throw unavailable("Actual guarded module instance admission unavailable");
            exact(store.identity().runId(),instance.runId(),"Actual lifecycle run identity");store.verifyPresent(instance.proof());runner.verifyInstance(store.identity(),resolved,instance);
            for(Entry entry:resolved.lifecycle().init())state.put(entry.occurrenceId(),State.NOT_STARTED);for(Entry entry:resolved.lifecycle().fini())state.put(entry.occurrenceId(),State.NOT_STARTED);
        }
        synchronized Outcome initialize(){
            if(initializationInvoked)throw invalid("Module instance initialization already attempted");initializationInvoked=true;
            State result=State.COMPLETED;for(Entry entry:resolved.lifecycle().init()){
                checkpoint.check();List<ContentRef> predecessors=new ArrayList<>();for(String prior:entry.predecessors()){if(state.get(prior)!=State.COMPLETED)throw invalid("Module initializer predecessor not completed");predecessors.add(completedProofs.get(prior));}
                State terminal=invoke(entry,predecessors);if(terminal==State.COMPLETED)initialized.add(entry);else{result=terminal;break;}
            }
            if(result!=State.COMPLETED){for(Entry entry:resolved.lifecycle().init())if(state.get(entry.occurrenceId())==State.NOT_STARTED&&!hasObservation(entry))record(entry,State.NOT_STARTED,ContentRef.notCreated("Predecessor initialization did not complete"));}
            if(result!=State.COMPLETED){Outcome cleanup=finish();if(cleanup.state()==State.UNKNOWN)return outcome(State.UNKNOWN);}
            return outcome(result);
        }
        /** Invoke only finalizers belonging to actually completed init entries, in reverse observed order. */
        synchronized Outcome finish(){
            if(!initializationInvoked||finishInvoked)throw invalid("Lifecycle finish requires one actual preceding initialization attempt");finishInvoked=true;
            List<Entry> completed=List.copyOf(initialized);ContentRef quiet=runner.quiescent(instance,completed);if(quiet==null||!quiet.present())return outcome(State.UNKNOWN);
            store.verifyPresent(quiet);runner.verifyQuiescence(instance,completed,quiet);
            Map<String,List<Entry>> finiByInit=new HashMap<>();for(Entry f:resolved.lifecycle().fini())finiByInit.computeIfAbsent(f.predecessors().get(0),k->new ArrayList<>()).add(f);State result=State.COMPLETED;ContentRef prior=quiet;
            for(int i=completed.size()-1;i>=0;i--){
                Entry init=completed.get(i);for(Entry entry:finiByInit.getOrDefault(init.occurrenceId(),List.of())){
                    checkpoint.check();State terminal=invoke(entry,List.of(completedProofs.get(init.occurrenceId()),prior,quiet));if(terminal!=State.COMPLETED){result=terminal;break;}finalized.add(entry);prior=completedProofs.get(entry.occurrenceId());}if(result!=State.COMPLETED)break;
            }
            for(Entry entry:resolved.lifecycle().fini())if(state.get(entry.occurrenceId())==State.NOT_STARTED&&!hasObservation(entry))record(entry,State.NOT_STARTED,ContentRef.notCreated("Corresponding initializer or preceding finalizer not completed"));
            return outcome(result);
        }
        private State invoke(Entry entry,List<ContentRef> predecessors){
            require(state.get(entry.occurrenceId())==State.NOT_STARTED,"Lifecycle invocation is not uniquely unstarted");for(ContentRef proof:predecessors)store.verifyPresent(proof);
            Admission admitted;
            try{admitted=runner.admit(instance,entry,List.copyOf(new LinkedHashSet<>(predecessors)));if(admitted==null)throw unavailable("Actual guarded lifecycle admission unavailable");require(admitted.entry()==entry&&admitted.instance().equals(instance),"Lifecycle admission identity differs");store.verifyPresent(admitted.proof());}
            catch(AicException denial){record(entry,State.NOT_STARTED,ContentRef.notCreated("Lifecycle admission refused before invocation"));return State.NOT_STARTED;}
            Started start=null;boolean startAttempted=false;
            try{
                checkpoint.check();startAttempted=true;start=runner.start(admitted);if(start==null)throw unavailable("Actual initializer start observation unavailable");runner.verifyStart(admitted,start);require(start.admission()==admitted,"Actual lifecycle start belongs to another admission");store.verifyPresent(start.observation());verifyTrace(start.effectTrace());record(entry,State.STARTED,start.effectTrace(),admitted.proof(),start.observation());
                Terminal terminal=runner.execute(start);return finish(entry,admitted,start,terminal);
            }catch(RuntimeException interruption){
                if(!startAttempted){record(entry,State.NOT_STARTED,ContentRef.notCreated("Lifecycle invocation stopped before start"));return State.NOT_STARTED;}
                try{Terminal unknown=runner.unknown(admitted,start,interruption);return finish(entry,admitted,start,unknown);}catch(RuntimeException absent){record(entry,State.UNKNOWN,ContentRef.notCreated("Actual lifecycle start/terminal evidence unavailable after attempted start"));return State.UNKNOWN;}
            }
        }
        private State finish(Entry entry,Admission admitted,Started start,Terminal terminal){
            if(terminal==null)throw unavailable("Actual lifecycle terminal observation unavailable");require(terminal.admission()==admitted,"Actual lifecycle terminal identity differs");runner.verifyTerminal(admitted,start,terminal);store.verifyPresent(terminal.observation());verifyTrace(terminal.effectTrace());
            if(start!=null&&terminal.state()==State.NOT_STARTED)throw invalid("Observed initializer start cannot become unstarted");if(start==null&&terminal.state()==State.COMPLETED)throw invalid("Initializer completion without actual start proof");
            ContentRef evidence=record(entry,terminal.state(),terminal.effectTrace(),admitted.proof(),terminal.observation());if(terminal.state()==State.COMPLETED)completedProofs.put(entry.occurrenceId(),evidence);return terminal.state();
        }
        private void verifyTrace(ContentRef trace){if(trace.present())store.verifyPresent(trace);else require(trace.availability()==R8EvidenceStore.Availability.NOT_CREATED,"Lifecycle effect trace unavailable or ambiguous");}
        private boolean hasObservation(Entry entry){return observations.stream().anyMatch(o->o.entry()==entry);}
        private ContentRef record(Entry entry,State next,ContentRef trace){return record(entry,next,trace,instance.proof(),ContentRef.notCreated("No actual invocation observation retained"));}
        private ContentRef record(Entry entry,State next,ContentRef trace,ContentRef guardProof,ContentRef actualObservation){
            long n=sequence=Math.incrementExact(sequence);Map<String,Object> wire=Json.obj("kind","InitObservation","run",store.identity().wire(),"module_id",entry.module().key().moduleId(),"initializer_id",entry.initializerId(),"phase",entry.phase().name(),"actual_sequence",Long.toString(n),"state",next.name(),"actual_effect_trace",trace.wire(),"predecessor_ids",entry.predecessors());
            ContentRef evidence=store.putJson(prefix+"-lifecycle-"+n,R8ModuleResolver.SCHEMA,"InitObservation",wire);state.put(entry.occurrenceId(),next);observations.add(new Observation(entry,next,n,evidence,trace,guardProof,actualObservation));return evidence;
        }
        private Outcome outcome(State result){return new Outcome(result,observations,initialized,finalized);}
    }
    private static void exact(Object a,Object b,String reason){if(!Objects.equals(a,b))throw invalid(reason);}
    private static void require(boolean value,String reason){if(!value)throw invalid(reason);}
    private static void nonempty(String value){if(value==null||value.isBlank())throw invalid("Exact lifecycle identity required");}
    private static void present(ContentRef value){if(value==null||!value.present())throw unavailable("Actual lifecycle proof unavailable");}
    private static AicException invalid(String reason){return new AicException("E_ABI",reason);}
    private static AicException unavailable(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
