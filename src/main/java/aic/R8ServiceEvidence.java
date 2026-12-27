package aic;

import aic.R8EvidenceStore.ContentRef;
import java.math.BigInteger;
import java.util.*;
import java.util.function.Function;
import java.util.function.Predicate;

/** Exact D10 static and observed evidence edges shared by journal, publication and readback. */
final class R8ServiceEvidence {
    static final String ASSET="DP10_FinalServiceArtifacts.schema.json";
    record Slot(String id,ContentRef content,List<ContentRef> parents){Slot{parents=List.copyOf(parents);}}
    record StaticScope(ContentRef typedIr,Map<String,Object> ir,Map<String,ContentRef> services,ContentRef moduleGraph) {
        StaticScope {ir=Map.copyOf(ir);services=Map.copyOf(services);}
    }
    private static AicException conflict(String reason){return new AicException("E_ARTIFACT_CONFLICT",reason);}
    private static void require(boolean condition,String reason){if(!condition)throw conflict(reason);}
    private static void same(Object a,Object b,String reason){require(Objects.equals(a,b),reason+" differs");}
    private static String text(Map<String,Object> row,String field){return Json.text(row.get(field));}
    private static ContentRef ref(Map<String,Object> row,String field){return ContentRef.read(row.get(field));}
    static String definition(String role,String slot){
        if(role.equals("VALIDATION")&&indexed(slot,"SERVICE_BINDING"))return "ServiceBinding";
        if(role.equals("VALIDATION")&&indexed(slot,"MODULE_GRAPH"))return "ModuleGraph";
        if(role.equals("EFFECTS")&&indexed(slot,"SERVICE_OBSERVATION"))return "ServiceObservation";
        if(role.equals("EFFECTS")&&indexed(slot,"INIT_OBSERVATION"))return "InitObservation";
        return null;
    }
    private static boolean indexed(String slot,String family){return slot.matches(family+"/(0|[1-9][0-9]*)");}
    private static long ordinal(String slot){return R8Budget.unsigned(slot.substring(slot.indexOf('/')+1));}
    private static List<Slot> ordered(List<Slot> slots,String family){
        List<Slot> result=slots.stream().filter(s->indexed(s.id(),family)).sorted(Comparator.comparingLong(s->ordinal(s.id()))).toList();
        for(int i=0;i<result.size();i++)require(ordinal(result.get(i).id())==i,"Actual "+family+" slot ordinal gap");
        return result;
    }
    static Map<String,String> serviceNodes(Map<String,Object> ir){
        Map<String,Object> module=Json.object(ir.get("module"));String moduleId=text(module,"id");Map<String,String> nodes=new LinkedHashMap<>();
        for(Object rawFn:Json.array(module.get("functions"))){
            Map<String,Object> fn=Json.object(rawFn);String function=text(fn,"id");
            for(Object rawBlock:Json.array(fn.get("blocks"))){
                Map<String,Object> block=Json.object(rawBlock);List<Object> actual=new ArrayList<>(Json.array(block.get("instructions")));actual.add(block.get("terminator"));
                for(Object raw:actual){
                    Map<String,Object> node=Json.object(raw);String op=text(node,"op"),service=op;
                    if(op.equals("service.call")){
                        service=text(Json.object(Json.array(node.get("operands")).get(0)),"id");require(!service.equals(op),"Dispatcher cannot select itself");
                        R8ServiceRegistry.row(service);
                    }
                    if(!R8ServiceRegistry.rows().containsKey(service))continue;
                    if(Set.of("vector.load","vector.store","vector.masked_load","vector.masked_store").contains(op)
                            &&"MANAGED".equals(Json.object(node.get("attrs")).get("boundary_mode")))continue;
                    String identity=R8ServiceDomain.bindingIdentity(moduleId,function,text(node,"id"),service);
                    require(nodes.putIfAbsent(identity,service)==null,"Duplicate actual TypedIR service occurrence");
                }
            }
        }
        return Collections.unmodifiableMap(nodes);
    }
    static StaticScope staticScope(ContentRef typedIr,Map<String,Object> ir,List<Slot> slots,Function<ContentRef,Map<String,Object>> read){
        R8Schema.ofAsset("DP05_FinalValidationArtifacts.schema.json").validate("TypedIR",ir);
        Map<String,String> expected=serviceNodes(ir);Map<String,ContentRef> tables=new LinkedHashMap<>();List<ContentRef> servicesOrdered=new ArrayList<>();
        String moduleId=text(Json.object(ir.get("module")),"id");ContentRef graph=null;
        for(Object raw:Json.array(ir.get("tables"))){
            Map<String,Object> table=Json.object(raw);String identity=text(table,"identity");
            if(identity.startsWith("SERVICE_BINDING/")){
                require("LIFECYCLE".equals(table.get("role")),"Actual service table role differs");
                String site=identity.substring("SERVICE_BINDING/".length());ContentRef content=ref(table,"content");
                require(content.present()&&expected.containsKey(site)&&tables.putIfAbsent(site,content)==null,"Unexpected or duplicate TypedIR service binding");
                Map<String,Object> actual=read.apply(content);R8Schema.ofAsset(ASSET).validate("ServiceBinding",actual);
                same(expected.get(site),actual.get("service_id"),"Actual TypedIR service selection");
                same(Json.object(ir.get("target_profile")).get("id"),actual.get("target"),"Actual service target");
                servicesOrdered.add(content);
            }else if(identity.startsWith("MODULE_GRAPH/")){
                require(graph==null&&identity.equals("MODULE_GRAPH/"+moduleId)&&"LIFECYCLE".equals(table.get("role")),"Duplicate or foreign module graph table");
                graph=ref(table,"content");require(graph.present(),"Actual resolved module graph unavailable");
            }
        }
        same(expected.keySet(),tables.keySet(),"Exact TypedIR service node population");
        List<Slot> actualServices=ordered(slots,"SERVICE_BINDING");same(servicesOrdered,actualServices.stream().map(Slot::content).toList(),"Per-node service binding slot population/order");
        for(Slot s:actualServices){Map<String,Object> actual=read.apply(s.content());R8ServiceDomain.verifyEvidenceParents(actual,s.parents());}
        require(graph!=null,"Actual root module graph missing");List<Slot> actualGraphs=ordered(slots,"MODULE_GRAPH");
        require(actualGraphs.size()==1&&actualGraphs.get(0).content().equals(graph),"Actual one root module graph binding required");
        verifyModuleGraph(ir,read.apply(graph),actualGraphs.get(0).parents(),read);
        return new StaticScope(typedIr,ir,tables,graph);
    }
    static void verifyModuleParents(Map<String,Object> body,List<ContentRef> parents){
        R8Schema.ofAsset(ASSET).validate("ModuleGraph",body);verifyDirectParents(body,parents);
        R8ServiceDomain.verifyEvidenceParents(body,parents);
    }
    private static void verifyModuleGraph(Map<String,Object> ir,Map<String,Object> graph,List<ContentRef> parents,Function<ContentRef,Map<String,Object>> read){
        verifyModuleParents(graph,parents);same(Json.object(ir.get("target_profile")).get("id"),graph.get("target"),"Actual resolved module graph target");
        String root=text(Json.object(ir.get("module")),"id");ContentRef source=ref(ir,"canonical_source");int matches=0;
        List<Object> rows=Json.array(graph.get("module_bindings"));require(!rows.isEmpty(),"Actual module graph has no root");
        Set<List<Object>> modules=new HashSet<>();
        for(Object raw:rows){
            Map<String,Object> row=Json.object(raw);ContentRef content=ref(row,"module_content");
            require(modules.add(List.of(row.get("module_id"),row.get("semantic_version"),content)),"Duplicate exact module binding");
            same(graph.get("target"),row.get("target"),"Actual module target");
            if(root.equals(row.get("module_id"))&&source.equals(content))matches++;
        }
        require(matches==1,"Exact selected canonical module root missing from resolved graph");
        Map<String,Object> plan=read.apply(ref(graph,"init_plan"));same("ModuleLifecyclePlan",plan.get("kind"),"Actual lifecycle plan");
        for(String phase:List.of("init","fini")){
            List<String> entries=Json.array(plan.get(phase)).stream().map(v->text(Json.object(v),"occurrence_id")).toList();
            same(entries,Json.array(graph.get("stable_"+phase+"_order")),"Exact module lifecycle order");
            require(new HashSet<>(entries).size()==entries.size(),"Duplicate lifecycle declaration occurrence");
        }
    }
    static void verifyDirectParents(Map<String,Object> body,List<ContentRef> parents){
        Set<ContentRef> needed=new LinkedHashSet<>();collect(body,needed);
        require(parents.containsAll(needed),"Actual typed D10 content reference missing from artifact parents");
    }
    private static void collect(Object raw,Set<ContentRef> refs){
        if(raw instanceof Map<?,?>){
            Map<String,Object> map=Json.object(raw);
            if(map.containsKey("availability")){ContentRef ref=ContentRef.read(map);if(ref.present())refs.add(ref);return;}
            for(Object value:map.values())collect(value,refs);
        }else if(raw instanceof List<?> list)for(Object value:list)collect(value,refs);
    }
    static void verifyServiceObservation(Map<String,Object> body,R8EvidenceStore.RunIdentity run,ContentRef typedIr,Map<String,Object> ir,
                                         List<ContentRef> parents,Function<ContentRef,Map<String,Object>> read){
        R8Schema.ofAsset(ASSET).validate("ServiceObservation",body);same(run.wire(),body.get("run"),"Actual service observation run");
        require(parents.contains(typedIr),"Actual service observation lacks selected TypedIR parent");verifyDirectParents(body,parents);
        String site=text(body,"site"),service=serviceNodes(ir).get(site);require(service!=null,"Observed service site is outside accepted TypedIR");
        ContentRef binding=table(ir,"SERVICE_BINDING/"+site);require(parents.contains(binding),"Actual service observation lacks exact per-node binding parent");
        Map<String,Object> profile=Json.object(body.get("service_binding"));
        same(binding.artifactId(),profile.get("id"),"Actual service binding artifact identity");same(binding.sha256(),profile.get("sha256"),"Actual service binding digest");
        Map<String,Object> definition=read.apply(binding);R8Schema.ofAsset(ASSET).validate("ServiceBinding",definition);
        same(service,definition.get("service_id"),"Observed service identity");same(Json.object(ir.get("target_profile")).get("id"),definition.get("target"),"Actual observed service target");
        Map<String,Object> token=Json.object(body.get("input_token"));
        same(run.wire(),token.get("run"),"Actual input token run");same(body.get("actor_id"),token.get("actor_id"),"Actual actor identity");
        same(body.get("actor_generation"),token.get("actor_generation"),"Actual actor generation");same(definition.get("effect_domain"),token.get("domain"),"Actual effect domain");
        String start=text(body,"start"),outcome=text(body,"outcome"),continuation=text(body,"continuation");
        Map<String,Object> out=Json.object(body.get("token_out"));String outKind=text(out,"kind");
        require(!start.equals("UNKNOWN")||outcome.equals("UNKNOWN"),"Known service result with unknown actual start");
        require(!outcome.equals("NOT_STARTED")||start.equals("NOT_STARTED"),"Observed started effect cannot be not-started");
        require(!outcome.equals("PARTIAL")||start.equals("STARTED"),"Partial service result without actual dispatch");
        if(outcome.equals("UNKNOWN"))require(continuation.equals("CLOSED"),"Unknown effect cannot expose continuation");
        if(continuation.equals("CLOSED"))require(!outKind.equals("KNOWN"),"Closed continuation cannot expose an actual token");
        else {
            require(outKind.equals("KNOWN"),"Actual available continuation lacks exact token");Map<String,Object> next=Json.object(out.get("value"));
            if(continuation.equals("ORIGINAL")){
                require(start.equals("NOT_STARTED")&&Set.of("NOT_STARTED","COMPLETED").contains(outcome),"Original continuation requires proved no dispatch");
                same(token,next,"Original effect token identity");
            }else{
                require(start.equals("STARTED")&&Set.of("COMPLETED","KNOWN_ERROR","PARTIAL").contains(outcome),"Successor requires known actual dispatch");
                for(String field:List.of("run","actor_id","actor_generation","domain"))same(token.get(field),next.get(field),"Actual successor "+field);
                require(!Objects.equals(token.get("token_id"),next.get("token_id")),"Effect successor cannot reuse consumed identity");
                same(new BigInteger(text(token,"sequence")).add(BigInteger.ONE).toString(),next.get("sequence"),"Actual successor sequence");
            }
        }
        for(String field:List.of("input_values","authority_evidence","reservation_evidence","observation_evidence"))
            require(ref(body,field).present(),"Required actual service provenance unavailable: "+field);
        if(!outcome.equals("UNKNOWN")){
            require(ref(body,"actual_effects").present()&&ref(body,"actual_resource").present(),"Known service result lacks actual effects or resource receipt");
            if(Set.of("KNOWN_ERROR","PARTIAL").contains(outcome)||outcome.equals("COMPLETED")&&"KNOWN".equals(Json.object(definition.get("normal_type")).get("kind")))
                require(ref(body,"actual_result").present(),"Actual known service result evidence unavailable");
        }
        Map<String,Object> predecessor=Json.object(body.get("predecessor_event"));
        if("KNOWN".equals(predecessor.get("kind")))require(parents.stream().anyMatch(p->p.present()&&p.artifactId().equals(predecessor.get("value"))),
                "Actual predecessor effect/birth evidence missing from parents");
    }
    static ContentRef table(Map<String,Object> ir,String identity){
        ContentRef found=null;
        for(Object raw:Json.array(ir.get("tables"))){Map<String,Object> row=Json.object(raw);if(identity.equals(row.get("identity"))){
            require(found==null&&"LIFECYCLE".equals(row.get("role")),"Duplicate or invalid actual lifecycle table role");found=ref(row,"content");
        }}
        require(found!=null&&found.present(),"Actual selected TypedIR table is unavailable: "+identity);return found;
    }
    static void verifyInitObservation(Map<String,Object> body,R8EvidenceStore.RunIdentity run,ContentRef typedIr,Map<String,Object> ir,
                                      List<ContentRef> parents,Function<ContentRef,Map<String,Object>> read){
        R8Schema.ofAsset(ASSET).validate("InitObservation",body);same(run.wire(),body.get("run"),"Actual module lifecycle run");
        require(parents.contains(typedIr),"Actual lifecycle lacks selected TypedIR parent");verifyDirectParents(body,parents);
        ContentRef graph=table(ir,"MODULE_GRAPH/"+text(Json.object(ir.get("module")),"id"));
        require(parents.contains(graph),"Actual lifecycle lacks exact resolved module graph parent");
        Map<String,Object> actualGraph=read.apply(graph);R8Schema.ofAsset(ASSET).validate("ModuleGraph",actualGraph);ContentRef plan=ref(actualGraph,"init_plan");
        require(parents.contains(plan),"Actual lifecycle lacks exact module init/fini plan parent");
        Map<String,Object> actualPlan=read.apply(plan);
        List<Map<String,Object>> candidates=initCandidates(body,actualPlan);
        require(!candidates.isEmpty(),"Actual initializer/finalizer observation outside resolved lifecycle plan");
        require(new BigInteger(text(body,"actual_sequence")).signum()>0,"Actual lifecycle sequence must start at one");
        Set<ContentRef> structural=Set.of(typedIr,graph,plan);ContentRef trace=ref(body,"actual_effect_trace");
        require(parents.stream().anyMatch(p->p.present()&&!structural.contains(p)&&!p.equals(trace)),
                "Actual lifecycle observation lacks producer guard/instance provenance");
    }
    private static List<Map<String,Object>> initCandidates(Map<String,Object> body,Map<String,Object> plan){
        String phase=text(body,"phase");List<Map<String,Object>> result=new ArrayList<>();
        for(Object raw:Json.array(plan.get(phase.equals("INIT")?"init":"fini"))){
            Map<String,Object> row=Json.object(raw);Map<String,Object> module=Json.object(row.get("module"));
            if(Objects.equals(body.get("module_id"),module.get("module_id"))&&Objects.equals(body.get("initializer_id"),row.get("initializer_id"))
                    &&Objects.equals(body.get("phase"),row.get("phase"))&&Objects.equals(body.get("predecessor_ids"),row.get("predecessors")))result.add(row);
        }
        return result;
    }
    /** Runtime producer helper: the actual observation plus exact selected binding and typed IR parents. */
    static void bindService(R8StageJournal journal,R8StageJournal.Operation operation,long ordinal,R8EvidenceStore store,
                            ContentRef observation,ContentRef typedIr,List<ContentRef> additionalParents,List<ContentRef> profiles){
        Map<String,Object> body=store.readJson(observation),ir=store.readJson(typedIr);Set<ContentRef> parents=new LinkedHashSet<>(additionalParents);
        parents.add(typedIr);parents.add(table(ir,"SERVICE_BINDING/"+text(body,"site")));collect(body,parents);
        Map<String,Object> predecessor=Json.object(body.get("predecessor_event"));
        if("KNOWN".equals(predecessor.get("kind"))){
            List<ContentRef> prior=store.references().stream().filter(r->r.present()&&r.artifactId().equals(predecessor.get("value"))).toList();
            require(prior.size()==1,"Actual predecessor effect evidence unavailable");parents.add(prior.get(0));
        }
        verifyServiceObservation(body,store.identity(),typedIr,ir,List.copyOf(parents),store::readJson);
        journal.bind(operation,R8StageJournal.Role.EFFECTS,"SERVICE_OBSERVATION/"+ordinal,observation,List.copyOf(parents),profiles);
    }
    static void bindLifecycle(R8StageJournal journal,R8StageJournal.Operation operation,long ordinal,R8EvidenceStore store,
                              R8ModuleLifecycle.Observation actual,ContentRef typedIr,ContentRef prior,List<ContentRef> additionalParents,List<ContentRef> profiles){
        ContentRef observation=actual.evidence();Map<String,Object> body=store.readJson(observation),ir=store.readJson(typedIr);Set<ContentRef> parents=new LinkedHashSet<>(additionalParents);
        ContentRef graph=table(ir,"MODULE_GRAPH/"+text(Json.object(ir.get("module")),"id"));parents.add(typedIr);parents.add(graph);parents.add(ref(store.readJson(graph),"init_plan"));
        for(ContentRef ref:List.of(actual.guardProof(),actual.actualObservation(),actual.actualTrace()))if(ref.present())parents.add(ref);
        if(prior!=null&&prior.present())parents.add(prior);collect(body,parents);
        same(Long.toString(actual.sequence()),body.get("actual_sequence"),"Actual lifecycle producer sequence");
        same(actual.entry().initializerId(),body.get("initializer_id"),"Actual lifecycle producer initializer");
        same(actual.entry().phase().name(),body.get("phase"),"Actual lifecycle producer phase");
        same(actual.state().name(),body.get("state"),"Actual lifecycle observed state");
        verifyInitObservation(body,store.identity(),typedIr,ir,List.copyOf(parents),store::readJson);
        journal.bind(operation,R8StageJournal.Role.EFFECTS,"INIT_OBSERVATION/"+ordinal,observation,List.copyOf(parents),profiles);
    }
    static ContentRef selectedTypedParent(List<ContentRef> parents,Predicate<ContentRef> typed,Function<ContentRef,Map<String,Object>> read,String definition,Map<String,Object> body){
        List<ContentRef> matches=new ArrayList<>();
        for(ContentRef ref:parents)if(ref.present()&&typed.test(ref)){
            Map<String,Object> ir=read.apply(ref);
            if(definition.equals("ServiceObservation")){
                String identity="SERVICE_BINDING/"+text(body,"site");Map<String,Object> profile=Json.object(body.get("service_binding"));
                for(Object raw:Json.array(ir.get("tables"))){
                    Map<String,Object> row=Json.object(raw);if(identity.equals(row.get("identity"))){
                        ContentRef binding=R8ServiceEvidence.ref(row,"content");
                        if(binding.present()&&parents.contains(binding)&&binding.sha256().equals(profile.get("sha256"))&&binding.artifactId().equals(profile.get("id")))matches.add(ref);
                    }
                }
            }else{
                ContentRef graph=table(ir,"MODULE_GRAPH/"+text(Json.object(ir.get("module")),"id"));
                if(parents.contains(graph))matches.add(ref);
            }
        }
        require(matches.size()==1,"Actual runtime evidence must identify one selected TypedIR parent");return matches.get(0);
    }
    static void verifyHistory(List<Slot> artifacts,Function<ContentRef,Map<String,Object>> read,Predicate<ContentRef> typedParent,boolean completeStage){
        Set<String> consumed=new HashSet<>();Map<String,String> introduced=new HashMap<>();
        for(Slot slot:ordered(artifacts,"SERVICE_OBSERVATION")){
            Map<String,Object> body=read.apply(slot.content()),input=Json.object(body.get("input_token"));String id=tokenKey(input);
            require(!consumed.contains(id),"Effect token was used after its known consumption");
            String actualPredecessor=introduced.get(id);
            if(actualPredecessor!=null){
                Map<String,Object> parent=Json.object(body.get("predecessor_event"));
                require("KNOWN".equals(parent.get("kind"))&&actualPredecessor.equals(parent.get("value")),"Actual effect token predecessor differs from producer occurrence");
            }
            String continuation=text(body,"continuation");
            if(!continuation.equals("ORIGINAL"))consumed.add(id);
            if(continuation.equals("SUCCESSOR")){
                String next=tokenKey(Json.object(Json.object(body.get("token_out")).get("value")));
                require(!consumed.contains(next)&&introduced.putIfAbsent(next,slot.content().artifactId())==null,"Duplicate actual effect token successor identity");
            }
        }
        List<Slot> lifecycle=ordered(artifacts,"INIT_OBSERVATION");Set<ContentRef> all=new HashSet<>();Map<ContentRef,Slot> byRef=new HashMap<>();
        for(Slot s:lifecycle){require(all.add(s.content()),"Duplicate actual lifecycle evidence occurrence");byRef.put(s.content(),s);}
        Map<ContentRef,ContentRef> next=new HashMap<>();Set<ContentRef> visited=new HashSet<>();List<Slot> roots=new ArrayList<>();
        for(Slot s:lifecycle){
            Map<String,Object> row=read.apply(s.content());BigInteger seq=new BigInteger(text(row,"actual_sequence"));
            List<ContentRef> predecessors=s.parents().stream().filter(all::contains).toList();
            // Other lifecycle observations may be causal init/fini dependencies; the immediate predecessor
            // is precisely the earlier same-run observation whose actual sequence is one less.
            List<ContentRef> immediate=predecessors.stream().filter(p->new BigInteger(text(read.apply(p),"actual_sequence")).add(BigInteger.ONE).equals(seq)).toList();
            if(seq.equals(BigInteger.ONE)){require(immediate.isEmpty(),"Lifecycle chain starts with a prior sequence");roots.add(s);}
            else {require(immediate.size()==1&&visited.contains(immediate.get(0))&&next.putIfAbsent(immediate.get(0),s.content())==null,
                    "Actual lifecycle sequence has a gap or duplicate next occurrence");}
            visited.add(s.content());
        }
        Set<ContentRef> checked=new HashSet<>();
        for(Slot root:roots){
            ContentRef current=root.content();Map<String,Object> first=read.apply(current);ContentRef irRef=selectedTypedParent(root.parents(),typedParent,read,"InitObservation",first);
            Map<String,Object> ir=read.apply(irRef);ContentRef graph=table(ir,"MODULE_GRAPH/"+text(Json.object(ir.get("module")),"id"));
            Map<String,Object> plan=read.apply(ref(read.apply(graph),"init_plan"));LifecycleOrder order=new LifecycleOrder(plan);
            while(current!=null){
                require(checked.add(current),"Duplicate actual lifecycle chain occurrence");Map<String,Object> body=read.apply(current);
                Slot occurrence=byRef.get(current);same(irRef,selectedTypedParent(occurrence.parents(),typedParent,read,"InitObservation",body),"Actual lifecycle chain selected TypedIR");
                require(occurrence.parents().contains(graph),"Actual lifecycle chain changed graph");order.observe(body);
                current=next.get(current);
            }
            if(completeStage)order.complete();
        }
        same(all,checked,"Actual lifecycle history chain population");
    }
    private static final class LifecycleOrder {
        private final Map<String,Object> plan;private final List<String> init,fini;private final Map<String,Map<String,Object>> entries=new LinkedHashMap<>();
        private final Map<String,String> observed=new LinkedHashMap<>();private String active;private boolean initHalted,finiHalted,finiPhase;
        LifecycleOrder(Map<String,Object> plan){this.plan=plan;init=entries("init");fini=entries("fini");}
        private List<String> entries(String phase){
            List<String> ids=new ArrayList<>();for(Object raw:Json.array(plan.get(phase))){
                Map<String,Object> entry=Json.object(raw);String id=text(entry,"occurrence_id");
                require(entries.putIfAbsent(id,entry)==null,"Duplicate planned lifecycle occurrence");ids.add(id);
            }return List.copyOf(ids);
        }
        void observe(Map<String,Object> body){
            String phase=text(body,"phase"),state=text(body,"state");boolean finishing=phase.equals("FINI");
            Set<String> candidates=new LinkedHashSet<>();for(Map<String,Object> entry:initCandidates(body,plan))candidates.add(text(entry,"occurrence_id"));
            require(!candidates.isEmpty(),"Actual lifecycle occurrence absent from exact plan");
            if(active!=null){
                require(candidates.contains(active)&&Set.of("COMPLETED","FAILED","UNKNOWN").contains(state),"Started lifecycle occurrence lacks exact terminal");
                observed.put(active,state);active=null;if(!state.equals("COMPLETED")){if(finishing)finiHalted=true;else initHalted=true;}return;
            }
            require(!state.equals("COMPLETED"),"Lifecycle completion lacks actual observed start");
            if(finishing){finiPhase=true;require(observed.keySet().containsAll(init),"Finalization before initializer population observed");}
            else require(!finiPhase,"Initializer observation after finalization began");
            List<String> ordered=finishing?fini:init;
            String next=ordered.stream().filter(id->candidates.contains(id)&&!observed.containsKey(id)).findFirst().orElseThrow(()->conflict("Duplicate actual lifecycle declaration observation"));
            boolean invokes=!state.equals("NOT_STARTED");
            if(!finishing){
                String first=init.stream().filter(id->!observed.containsKey(id)).findFirst().orElseThrow(()->conflict("Unexpected initializer"));
                same(first,next,"Stable initializer order");
                if(invokes){require(!initHalted,"Initializer started after failed or skipped predecessor");require(predecessorsCompleted(next),"Initializer required actual predecessor not completed");}
            }else if(invokes){
                require(!finiHalted,"Finalizer started after failed or unresolved finalization");
                String first=fini.stream().filter(id->!observed.containsKey(id)&&predecessorsCompleted(id)).findFirst().orElseThrow(()->conflict("Finalizer lacks completed owning initializer"));
                same(first,next,"Reverse completed-initializer finalizer order");
            }
            if(state.equals("STARTED"))active=next;
            else {observed.put(next,state);if(!state.equals("NOT_STARTED")||!finishing){if(finishing)finiHalted=true;else initHalted=true;}}
        }
        private boolean predecessorsCompleted(String id){return Json.array(entries.get(id).get("predecessors")).stream().allMatch(p->"COMPLETED".equals(observed.get(p)));}
        void complete(){
            require(active==null,"Unsettled module lifecycle start in complete stage evidence");
            require(observed.keySet().containsAll(init)&&observed.keySet().containsAll(fini),"Actual module lifecycle instance lacks explicit terminal or unstarted occurrence");
        }
    }
    private static String tokenKey(Map<String,Object> token){return text(token,"actor_id")+"/"+text(token,"actor_generation")+"/"+text(token,"domain")+"/"+text(token,"token_id");}
}
