package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8EvidenceStore.RunIdentity;
import java.math.BigInteger;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Predicate;

/** Evidence construction and readback of the frozen D11 actual event and witness contracts. */
final class R8ConcurrencyEvidence {
    static final String ASSET="DP11_FinalConcurrencyArtifacts.schema.json";
    private R8ConcurrencyEvidence(){}
    record Witness(ContentRef ref,List<ContentRef> parents,boolean known){Witness{parents=List.copyOf(parents);}}
    private static AicException conflict(String reason){return new AicException("E_ARTIFACT_CONFLICT",reason);}
    private static void require(boolean condition,String reason){if(!condition)throw conflict(reason);}
    private static String text(Map<String,Object> row,String field){return Json.text(row.get(field));}
    private static ContentRef ref(Map<String,Object> row,String field){return ContentRef.read(row.get(field));}
    static String definition(String role,String slot){return role.equals("EFFECTS")&&slot.matches("CONCURRENCY_WITNESS/(0|[1-9][0-9]*)")?"ConcurrencyWitness":null;}
    static boolean atomicSlot(String role,String slot){return role.equals("VALIDATION")&&slot.matches("ATOMIC_BINDING/(0|[1-9][0-9]*)");}
    static String atomicIdentity(String module,String function,String node,String op){return module+"/"+function+"/"+node+"/"+op;}
    private static String atomicIdentity(Map<String,Object> body){return atomicIdentity(text(body,"module_id"),text(body,"function_id"),text(body,"node_id"),text(body,"op_id"));}
    private static void same(Object expected,Object actual,String message){require(java.util.Objects.equals(expected,actual),message);}
    private static void exactRow(ContentRef actual,String asset,String field,String identity){
        byte[] source=R8Product.current().exactRowAsset(asset,field,identity);require(actual.present()&&actual.sizeBytes()==source.length&&Archive.sha256(source).equals(actual.sha256()),"Actual atomic frozen row evidence differs: "+asset+"/"+identity);
    }
    static void verifyAtomic(Map<String,Object> body,List<ContentRef> parents,Function<ContentRef,byte[]> read){
        same("AtomicRouteSelection",body.get("kind"),"Atomic selection kind differs");String op=text(body,"op_id"),routeId=text(body,"route_id");require(R8AtomicDomain.supports(op),"Atomic selection unknown operation");
        Set<ContentRef> required=new LinkedHashSet<>();Set<String> hashes=new LinkedHashSet<>();collect(body,required,hashes);require(new HashSet<>(parents).containsAll(required),"Atomic binding exact evidence parents unavailable");
        Set<String> actual=new HashSet<>();for(ContentRef ref:parents)if(ref.present())actual.add(ref.sha256());require(actual.containsAll(hashes),"Atomic profile hashes have no actual parent evidence");
        ContentRef matrix=ref(body,"matrix_ref"),route=ref(body,"route_ref"),construction=ref(body,"construction_ref"),target=ref(body,"target_evidence");
        exactRow(matrix,"DP11_FinalAtomicMatrix.jsonl","op_id",op);same(text(Json.object(body.get("target_profile")),"sha256"),target.sha256(),"Exact target profile evidence differs");
        Map<String,Object> matrixRow=Json.object(Json.parse(read.apply(matrix))),routeRow=Json.object(Json.parse(read.apply(route))),constructionRow=Json.object(Json.parse(read.apply(construction)));
        String order=text(body,"order"),implementation=text(body,"implementation"),progress=text(body,"declared_progress"),requirement=text(body,"required_progress");
        require(Json.array(matrixRow.get("ordering")).contains(order),"Illegal atomic order in actual selection");
        if(op.startsWith("atomic.cas."))require(Json.array(Json.object(matrixRow.get("cas_failure_by_success")).get(order)).contains(body.get("failure_order")),"Illegal CAS success/failure order");
        else require(body.get("failure_order")==null,"Non-CAS atomic operation has an extra failure order");
        Map<String,Object> targetProfile=Json.object(body.get("target_profile"));String selectedTarget=text(targetProfile,"id");
        boolean fence=op.equals("atomic.fence"),baseline=fence||Json.array(matrixRow.get("types")).contains(body.get("type_id"));
        if(baseline){exactRow(route,"DP12_FinalAtomicDomainRoutes.jsonl","id",routeId);same(routeId,routeRow.get("id"),"Actual atomic route identity differs");same(selectedTarget,routeRow.get("target"),"Actual atomic route target differs");}
        else{
            same("AdditionalAtomicRouteProof",routeRow.get("kind"),"Additional exact route proof kind differs");same(routeId,routeRow.get("route_id"),"Additional atomic route identity differs");same(targetProfile,routeRow.get("target_profile"),"Additional atomic target profile differs");
            for(String field:List.of("type_layout_profile","width_bits","alignment_bytes","implementation","required_progress"))same(body.get(field),routeRow.get(field),"Additional atomic proof field differs: "+field);
            same(progress,routeRow.get("actual_progress"),"Additional actual progress differs");
            for(String field:List.of("representation_ref","provenance_ref","indivisibility_ref","progress_ref"))required.add(ref(routeRow,field));
        }
        same(op,routeRow.get("op_id"),"Actual atomic route operation differs");same(order,routeRow.get("order"),"Actual atomic route order differs");same(body.get("failure_order"),routeRow.get("failure_order"),"Actual atomic route failure order differs");
        if(fence)require(body.get("type_id")==null&&body.get("type_layout_profile")==null&&body.get("type_layout_evidence")==null&&body.get("width_bits")==null&&body.get("alignment_bytes")==null,"Fence incorrectly has a memory location geometry");
        else{same(body.get("type_id"),routeRow.get(baseline?"type":"type_id"),"Actual atomic route TypeId differs");same(text(body,"width_bits"),String.valueOf(routeRow.get("width_bits")),"Actual atomic route width differs");
            ContentRef layout=ref(body,"type_layout_evidence");same(text(Json.object(body.get("type_layout_profile")),"sha256"),layout.sha256(),"Actual type layout profile differs");}
        require(Set.of("MANAGED_HELPER","NATIVE_SEQUENCE").contains(implementation),"Unknown atomic implementation selection");
        if(implementation.equals("MANAGED_HELPER"))require(requirement.equals("ALLOW_BLOCKING")&&progress.equals("BLOCKING")&&body.get("native_proof")==null,"Managed atomic route cannot claim native progress");
        else{
            require(body.get("native_proof")!=null&&ref(body,"native_proof").present(),"Actual native atomic plan proof unavailable");Map<String,Object> proof=Json.object(Json.parse(read.apply(ref(body,"native_proof"))));
            same(fence?"AtomicFencePlan":"NativeCarrierPlan",proof.get("kind"),"Native atomic proof kind differs");same(routeId,proof.get("route_id"),"Native atomic proof route differs");
            for(String field:List.of("target_profile","op_id","type_id","type_layout_profile","width_bits","alignment_bytes","order","failure_order","required_progress"))same(body.get(field),proof.get(field),"Native atomic proof differs: "+field);
            same(progress,proof.get("actual_progress"),"Native atomic progress differs");for(String field:List.of("selected_forms_ref","guard_ref","progress_ref","relation_ref"))required.add(ref(proof,field));
            if(!fence)for(String field:List.of("carrier_geometry_ref","participant_lifetime_ref","tag_event_directory_ref"))required.add(ref(proof,field));
            if(order.equals("SEQ_CST")||"SEQ_CST".equals(body.get("failure_order")))required.add(ref(proof,"common_sc_ref"));
        }
        String constructionId=text(routeRow,implementation.equals("MANAGED_HELPER")?"managed_construction":"native_construction");exactRow(construction,"DP12_FinalAtomicMIRConstruction.jsonl","id",constructionId);same(constructionId,constructionRow.get("id"),"Actual atomic construction selection differs");
        require(required.stream().allMatch(ContentRef::present)&&new HashSet<>(parents).containsAll(required),"Atomic route proof's independent content parents missing");
    }
    static void atomicStatic(Map<String,Object> ir,List<R8ServiceEvidence.Slot> actual,Function<ContentRef,byte[]> read){
        Map<String,Object> module=Json.object(ir.get("module"));String moduleId=text(module,"id");Map<String,Map<String,Object>> expected=new LinkedHashMap<>();
        for(Object fnRaw:Json.array(module.get("functions"))){Map<String,Object> fn=Json.object(fnRaw);String function=text(fn,"id");
            for(Object blockRaw:Json.array(fn.get("blocks"))){Map<String,Object> block=Json.object(blockRaw);
                for(Object nodeRaw:Json.array(block.get("instructions"))){Map<String,Object> node=Json.object(nodeRaw);String op=text(node,"op");
                    if(R8AtomicDomain.supports(op))require(expected.putIfAbsent(atomicIdentity(moduleId,function,text(node,"id"),op),node)==null,"Duplicate atomic source node");}
            }
        }
        Map<String,ContentRef> tables=new LinkedHashMap<>();
        for(Object raw:Json.array(ir.get("tables"))){Map<String,Object> table=Json.object(raw);String id=text(table,"identity");
            if(id.startsWith("ATOMIC_BINDING/")){String key=id.substring("ATOMIC_BINDING/".length());require("LIFECYCLE".equals(table.get("role"))&&expected.containsKey(key)&&tables.putIfAbsent(key,ref(table,"content"))==null,"Unexpected or duplicate atomic selection table");}
        }
        same(expected.keySet(),tables.keySet(),"Actual atomic node selection population differs");
        Map<String,Map<String,Object>> bindings=new LinkedHashMap<>();
        for(Object raw:Json.array(ir.get("node_bindings"))){Map<String,Object> wire=Json.object(raw),entity=Json.object(wire.get("entity"));String op=text(wire,"op_id");
            if(!R8AtomicDomain.supports(op))continue;String key=atomicIdentity(text(entity,"module_id"),text(Json.object(entity.get("function_id")),"value"),text(entity,"id"),op);
            require(bindings.putIfAbsent(key,wire)==null,"Atomic typed node binding duplicated");}
        same(expected.keySet(),bindings.keySet(),"Atomic typed node binding population differs");
        List<ContentRef> selected=tables.values().stream().toList();List<R8ServiceEvidence.Slot> ordered=actual.stream().sorted(java.util.Comparator.comparingLong(s->R8Budget.unsigned(s.id().substring(s.id().indexOf('/')+1)))).toList();
        same(selected,ordered.stream().map(R8ServiceEvidence.Slot::content).toList(),"Atomic table order or binding population differs");
        for(int i=0;i<ordered.size();i++){
            R8ServiceEvidence.Slot slot=ordered.get(i);same("ATOMIC_BINDING/"+i,slot.id(),"Atomic binding ordinal differs");Map<String,Object> body=Json.object(Json.parse(read.apply(slot.content())));verifyAtomic(body,slot.parents(),read);
            String identity=atomicIdentity(body);same(slot.content(),tables.get(identity),"Atomic selection does not bind exact typed node");Map<String,Object> node=expected.get(identity),attrs=Json.object(node.get("attrs"));String op=text(body,"op_id");boolean fence=op.equals("atomic.fence"),cas=op.startsWith("atomic.cas.");
            same(ir.get("target_profile"),body.get("target_profile"),"Atomic selection target differs from admitted typed IR");
            same(attrs.get(cas?"success_order":"ordering"),body.get("order"),"Atomic selection order differs from typed candidate");same(attrs.get("failure_order"),body.get("failure_order"),"Atomic selection failure order differs from typed candidate");
            same(attrs.get(fence?"atomic_capability_and_fallback":"atomic_capability"),body.get("declared_capability"),"Atomic capability differs from typed candidate");
            if(!fence){same(attrs.get("type"),body.get("type_id"),"Atomic selected TypeId differs");same(attrs.get("width"),body.get("width_bits"),"Atomic selected width differs");same(attrs.get("alignment"),body.get("alignment_bytes"),"Atomic selected alignment differs");same(attrs.get("fallback_policy"),body.get("required_progress"),"Atomic selected progress condition differs");}
            Map<String,Object> wire=bindings.get(identity),entity=Json.object(wire.get("entity"));same(body.get("block_id"),Json.object(entity.get("block_id")).get("value"),"Atomic selected block differs");
            same(body.get("validator_id"),wire.get("validator_id"),"Atomic selected validator differs");same(body.get("transition_id"),wire.get("transition_id"),"Atomic selected transition differs");
        }
    }
    private static List<Map<String,Object>> rows(Object raw){return Json.array(raw).stream().map(Json::object).toList();}
    private static void collect(Object raw,Set<ContentRef> refs,Set<String> profiles){
        if(raw instanceof Map<?,?>){
            Map<String,Object> value=Json.object(raw);
            if(value.containsKey("availability")&&Set.of("PRESENT","NOT_CREATED","HASH_ONLY","MISSING").contains(value.get("availability"))){
                ContentRef linked=ContentRef.read(value);if(linked.present())refs.add(linked);return;
            }
            if(value.keySet().equals(Set.of("id","version","sha256"))){profiles.add(text(value,"sha256"));return;}
            for(Object child:value.values())collect(child,refs,profiles);
        }else if(raw instanceof List<?> list)for(Object child:list)collect(child,refs,profiles);
    }
    private static boolean known(Object optional){return "KNOWN".equals(Json.object(optional).get("kind"));}
    private static String actor(Map<String,Object> row){Map<String,Object> a=Json.object(row.get("actor"));return text(a,"actor_id")+"/"+text(a,"generation");}
    private static String relationKey(String source,String destination,String kind){return source+"\u0000"+destination+"\u0000"+kind;}
    private static void validateEventPopulation(RunIdentity identity,List<Map<String,Object>> events,List<Map<String,Object>> relations,
                                                Map<String,Object> witness,Set<ContentRef> evidence,Set<String> profiles,Runnable checkpoint){
        Map<String,Map<String,Object>> actual=new LinkedHashMap<>();Map<String,Set<BigInteger>> sequence=new HashMap<>();Set<String> unsafe=new LinkedHashSet<>();
        boolean allKnown=true;
        for(Map<String,Object> event:events){
            checkpoint.run();String kind=text(event,"kind");require(Set.of("ActorEvent","MemoryEvent").contains(kind),"Undeclared actual concurrency event kind");
            R8Schema.ofAsset(ASSET).validate(kind,event);require(identity.wire().equals(event.get("run")),"Concurrency event belongs to a different run");
            require(actual.putIfAbsent(text(event,"event_id"),event)==null,"Duplicate actual concurrency event identity");
            require(sequence.computeIfAbsent(kind+"/"+actor(event),k->new HashSet<>()).add(new BigInteger(text(event,"sequence"))),"Actor dynamic event or lifecycle sequence reused");
            collect(event,evidence,profiles);
            if(kind.equals("MemoryEvent")){
                String observation=text(event,"observation"),semantic=text(event,"semantic_event");
                if(observation.equals("UNKNOWN"))allKnown=false;
                if(!observation.equals("UNKNOWN"))require(ref(event,"actual_evidence").present(),"Known or unstarted concurrency event lacks actual evidence");
                if(semantic.equals("UNSAFE_BOUNDARY"))unsafe.add(text(event,"event_id"));
                if(observation.equals("KNOWN")&&known(event.get("location"))){
                    Map<String,Object> location=Json.object(Json.object(event.get("location")).get("value"));BigInteger size=new BigInteger(text(location,"size_bytes"));
                    for(String field:List.of("read_bits","write_bits"))if(known(event.get(field))){Map<String,Object> bits=Json.object(Json.object(event.get(field)).get("value"));
                        require(size.equals(BigInteger.valueOf(text(bits,"bits_hex").length()/2)),"Actual memory bit extent differs from location extent");}
                }
            }else{
                if("UNKNOWN".equals(event.get("actor_state"))||"UNKNOWN".equals(event.get("handle_state")))allKnown=false;
                if(!"UNKNOWN".equals(event.get("actor_state")))require(ref(event,"guard_evidence").present(),"Known actor state lacks actual guard evidence");
            }
        }
        Set<String> observedEdges=new HashSet<>();
        for(Map<String,Object> edge:relations){
            checkpoint.run();R8Schema.ofAsset(ASSET).validate("RelationEdge",edge);String source=text(edge,"source"),destination=text(edge,"destination"),kind=text(edge,"kind");
            require(!source.equals(destination)&&actual.containsKey(source)&&actual.containsKey(destination),"Relation references a foreign or reflexive event");
            require(observedEdges.add(relationKey(source,destination,kind))&&ref(edge,"evidence").present(),"Duplicate relation or actual relation evidence unavailable");collect(edge,evidence,profiles);
            if(kind.equals("SB")){Map<String,Object> a=actual.get(source),b=actual.get(destination);require(actor(a).equals(actor(b))&&new BigInteger(text(a,"sequence")).compareTo(new BigInteger(text(b,"sequence")))<0,"Claimed program sequence crosses actor or reverses actual sequence");}
        }
        for(Map<String,Object> event:events)if("MemoryEvent".equals(event.get("kind"))&&"KNOWN".equals(event.get("observation"))){
            checkpoint.run();String id=text(event,"event_id");
            for(String[] rule:new String[][]{{"rf_source","RF"},{"mo_predecessor","MO"},{"sc_predecessor","SC"}}){
                Map<String,Object> selected=Json.object(event.get(rule[0]));if(known(selected))require(observedEdges.contains(relationKey(text(selected,"value"),id,rule[1])),"Known actual relation lacks bound edge: "+rule[0]);
                else require(!"UNKNOWN".equals(selected.get("kind"))||!"KNOWN".equals(witness.get("trace_status")),"Known concurrency witness has unknown required relation data");
            }
            for(Object member:Json.array(event.get("sw_sources")))require(observedEdges.contains(relationKey(Json.text(member),id,"SW")),"Actual synchronizes-with source has no bound edge");
        }
        for(Map<String,Object> event:events)if("ActorEvent".equals(event.get("kind")))for(Object edge:Json.array(event.get("edge_refs"))){
            Map<String,Object> marker=actual.get(Json.text(edge));require(marker!=null&&"MemoryEvent".equals(marker.get("kind"))&&Set.of("ACTOR","SYNC").contains(marker.get("semantic_event")),"Actor lifecycle edge lacks exact observed actor/synchronization marker");
        }
        require(unsafe.equals(new LinkedHashSet<>(Json.array(witness.get("unsafe_boundary_refs")).stream().map(Json::text).toList())),"Witness unsafe boundary population differs from actual observations");
        if("KNOWN".equals(witness.get("trace_status")))require(allKnown,"Known witness contains unknown actor or memory observation");
    }
    static boolean verify(Map<String,Object> witness,RunIdentity identity,String stage,List<ContentRef> parents,
                          Function<ContentRef,byte[]> read,Runnable checkpoint){
        R8Schema.ofAsset(ASSET).validate("ConcurrencyWitness",witness);require(identity.wire().equals(witness.get("run")),"Actual concurrency witness run differs");
        String origin=text(witness,"origin");
        if(stage.equals("EXECUTE"))require(origin.equals("REAL_NATIVE"),"Native execution witness is not an actual native observation");
        if(stage.equals("VERIFY"))require(!origin.equals("REAL_NATIVE"),"Reference verification witness cannot masquerade as actual native evidence");
        Set<ContentRef> required=new LinkedHashSet<>();Set<String> profiles=new LinkedHashSet<>();collect(witness,required,profiles);
        boolean complete="KNOWN".equals(witness.get("trace_status"));ContentRef trace=ref(witness,"event_trace");List<Map<String,Object>> relations=rows(witness.get("relation_edges"));
        if(trace.present()){
            List<Map<String,Object>> events=rows(Json.parse(read.apply(trace)));
            validateEventPopulation(identity,events,relations,witness,required,profiles,checkpoint);
            verifyActorRecords(events,parents,read,required,checkpoint,complete&&Set.of("REAL_NATIVE","REFERENCE_MODEL").contains(origin));
            verifyFenceTransitions(identity,events,parents,read,required,profiles,checkpoint,complete);
            if(complete)R8ConcurrencyRelations.validate(events,relations,checkpoint::run);
        }else require(!complete&&relations.isEmpty()&&Json.array(witness.get("unsafe_boundary_refs")).isEmpty(),"Missing trace cannot prove actual concurrency relations or unsafe boundary identities");
        Set<ContentRef> actual=Set.copyOf(parents);require(actual.containsAll(required),"Concurrency witness lacks actual event, relation or guard parents");
        Set<String> digests=new HashSet<>();for(ContentRef p:actual)if(p.present())digests.add(p.sha256());require(digests.containsAll(profiles),"Concurrency witness lacks exact model, layout or property profile evidence");
        if(complete)require(ref(witness,"schedule").present()&&ref(witness,"guard_evidence").present(),"Known concurrency witness lacks actual schedule or guard evidence");
        return complete;
    }
    private static void verifyActorRecords(List<Map<String,Object>> events,List<ContentRef> parents,Function<ContentRef,byte[]> read,Set<ContentRef> required,Runnable checkpoint,boolean complete){
        Map<String,ContentRef> byId=new HashMap<>();for(ContentRef parent:parents)if(parent.present())require(byId.putIfAbsent(parent.artifactId(),parent)==null,"Actual witness artifact identity duplicated");
        Map<String,List<Map<String,Object>>> actors=new LinkedHashMap<>();
        for(Map<String,Object> event:events)if("ActorEvent".equals(event.get("kind"))){
            checkpoint.run();ContentRef ref=byId.get(text(event,"event_id"));require(ref!=null&&event.equals(Json.parse(read.apply(ref))),"Actor lifecycle row lacks byte-matched retained evidence");required.add(ref);
            actors.computeIfAbsent(actor(event),k->new java.util.ArrayList<>()).add(event);
        }
        if(complete){require(!actors.isEmpty(),"Actual complete concurrency witness lacks the main actor lifecycle");require(actors.keySet().containsAll(events.stream().filter(e->"MemoryEvent".equals(e.get("kind"))).map(R8ConcurrencyEvidence::actor).toList()),"Actual event actor lifecycle evidence unavailable");}
        for(List<Map<String,Object>> population:actors.values()){
            population.sort(java.util.Comparator.comparing(e->new BigInteger(text(e,"sequence"))));String previous=null,handle=null;long sequence=0;
            for(Map<String,Object> event:population){
                checkpoint.run();same(Long.toString(++sequence),event.get("sequence"),"Actor lifecycle observation sequence gap");String state=text(event,"actor_state"),current=text(event,"handle_state");
                if(previous!=null){
                    require(!previous.equals("UNKNOWN")||state.equals("UNKNOWN"),"Unresolved actor lifecycle was revived");
                    if(Set.of("RETURNED","FAILED","CANCELLED","TRAPPED","TIMEOUT","LIMIT").contains(previous))require(previous.equals(state)||state.equals("UNKNOWN"),"Actual actor terminal result changed");
                    if(previous.equals("RUNNING"))require(!Set.of("RESERVED","STARTED").contains(state),"Running actor reverted to prestart");
                    if(previous.equals("STARTED"))require(!state.equals("RESERVED"),"Started actor reverted to unstarted");
                    if(handle.equals("RETIRED"))same("RETIRED",current,"Retired actor handle revived");
                    if(handle.equals("DETACHED"))require(Set.of("DETACHED","RETIRED","UNKNOWN").contains(current),"Detached actor became joinable");
                }
                previous=state;handle=current;
            }
            if(complete)require(Set.of("RETURNED","FAILED","CANCELLED","TRAPPED","TIMEOUT","LIMIT").contains(previous)||previous.equals("RESERVED")&&handle.equals("RETIRED"),"Known witness contains an actor without actual terminal or proved-unstarted state");
        }
    }
    static ContentRef typedParent(Map<String,Object> witness,List<ContentRef> parents,Predicate<ContentRef> typed,Function<ContentRef,Map<String,Object>> read){
        List<ContentRef> actual=parents.stream().filter(ContentRef::present).filter(typed).filter(ref->witness.get("target").equals(Json.object(read.apply(ref).get("target_profile")).get("id"))).toList();
        require(actual.size()==1,"Concurrency witness lacks one exact current accepted graph parent");return actual.get(0);
    }
    static void knownSlots(List<R8ServiceEvidence.Slot> slots,Function<ContentRef,Map<String,Object>> read){
        List<R8ServiceEvidence.Slot> ordered=slots.stream().sorted(java.util.Comparator.comparingLong(s->R8Budget.unsigned(s.id().substring(s.id().indexOf('/')+1)))).toList();
        for(int i=0;i<ordered.size();i++){R8ServiceEvidence.Slot slot=ordered.get(i);same("CONCURRENCY_WITNESS/"+i,slot.id(),"Actual concurrency witness ordinal differs");require(slot.content().present(),"Actual witness unavailable");same("KNOWN",read.apply(slot.content()).get("trace_status"),"PASS lacks actual complete concurrency relation evidence");}
    }
    static boolean requiredByAcceptedGraph(List<ContentRef> inputs,Predicate<ContentRef> typed,
                                           Function<ContentRef,List<ContentRef>> stageDependencies,Function<ContentRef,Map<String,Object>> read){
        java.util.ArrayDeque<ContentRef> pending=new java.util.ArrayDeque<>(inputs);Set<ContentRef> seen=new HashSet<>();
        while(!pending.isEmpty()){
            ContentRef ref=pending.removeFirst();if(!ref.present()||!seen.add(ref))continue;
            if(typed.test(ref)){Map<String,Object> ir=read.apply(ref);if(Json.array(ir.get("guard_obligations")).stream().map(Json::object).anyMatch(g->"CONCURRENCY".equals(g.get("domain"))))return true;}
            else pending.addAll(stageDependencies.apply(ref));
        }
        return false;
    }
    static List<ContentRef> stageRefs(Map<String,Object> stage,String acceptedAttempt){
        if(stage==null)return List.of();Map<String,Object> actual=Json.object(stage.get("attempt_id"));
        if(acceptedAttempt!=null&&"KNOWN".equals(actual.get("state"))&&!acceptedAttempt.equals(actual.get("value")))return List.of();
        List<ContentRef> references=new java.util.ArrayList<>();
        for(String key:List.of("input_refs","output_refs"))for(Object raw:Json.array(stage.get(key)))references.add(ContentRef.read(raw));return List.copyOf(references);
    }
    private static void verifyFenceTransitions(RunIdentity run,List<Map<String,Object>> events,List<ContentRef> parents,Function<ContentRef,byte[]> read,
                                               Set<ContentRef> required,Set<String> profiles,Runnable checkpoint,boolean complete){
        Map<String,Map<String,Object>> expected=new LinkedHashMap<>();for(Map<String,Object> event:events)
            if("FENCE".equals(event.get("semantic_event"))&&"KNOWN".equals(event.get("observation")))expected.put(text(event,"event_id"),event);
        Set<String> observed=new HashSet<>();Set<String> spent=new HashSet<>();
        for(ContentRef parent:parents)if(parent.present()&&parent.artifactId().startsWith("internal-fence-transition-")){
            checkpoint.run();Map<String,Object> receipt=Json.object(Json.parse(read.apply(parent)));same("InternalFenceTransition",receipt.get("kind"),"Fence transition kind differs");same(run.wire(),receipt.get("run"),"Fence transition run differs");collect(receipt,required,profiles);
            require(parent.artifactId().equals("internal-fence-transition-"+text(receipt,"step")),"Actual fence transition step identity differs");
            Map<String,Object> input=Json.object(receipt.get("input_token")),output=Json.object(receipt.get("token_out"));same(run.wire(),input.get("run"),"Fence input token run differs");
            Object event=receipt.get("actual_event");String state=text(receipt,"state");
            if(state.equals("SUCCESSOR")){
                Map<String,Object> row=Json.object(event);String id=text(row,"event_id");require(observed.add(id)&&row.equals(expected.get(id)),"Fence receipt does not match exact known event");
                same(receipt.get("site"),row.get("site"),"Fence transition site differs");same(receipt.get("order"),Json.object(row.get("order")).get("value"),"Fence transition order differs");same(receipt.get("actual_evidence"),row.get("actual_evidence"),"Fence transition actual evidence differs");
                Map<String,Object> actor=Json.object(row.get("actor"));same(actor.get("actor_id"),input.get("actor_id"),"Fence token actor differs");same(actor.get("generation"),input.get("actor_generation"),"Fence token generation differs");
                require(known(output)&&spent.add(text(input,"token_id")),"Fence consumed token twice or lacks successor");Map<String,Object> successor=Json.object(output.get("value"));
                for(String field:List.of("run","actor_id","actor_generation","domain"))same(input.get(field),successor.get(field),"Fence changed token domain or actor");
                require(!text(input,"token_id").equals(text(successor,"token_id")),"Fence successor reused old token identity");same(new BigInteger(text(input,"sequence")).add(BigInteger.ONE).toString(),successor.get("sequence"),"Fence successor sequence differs");
            }else if(state.equals("ORIGINAL"))require(event==null&&known(output)&&input.equals(output.get("value")),"Unstarted fence changed token or claims actual event");
            else require(state.equals("CLOSED")&&event==null&&!known(output)&&spent.add(text(input,"token_id")),"Unknown internal fence cannot expose continuation");
            Map<String,Object> predecessor=Json.object(receipt.get("predecessor_event"));if(known(predecessor))require(parents.stream().anyMatch(p->p.present()&&p.artifactId().equals(predecessor.get("value"))),"Actual predecessor fence token evidence unavailable");
        }
        if(complete)same(expected.keySet(),observed,"Actual known fence event transition population differs");
    }
    static Witness retain(R8EvidenceStore store,R8Budget.Profile limits,String prefix,R8Product.Target target,String origin,String traceStatus,
                          Map<String,Object> model,Map<String,Object> propertyContract,ContentRef schedule,ContentRef guard,
                          List<Map<String,Object>> events,List<Map<String,Object>> relations,String comparisonScope,
                          ContentRef typedIr,List<ContentRef> actualParents){
        var checkpoint=(Runnable)store::checkpointGuarded;store.verifyPresent(typedIr);Map<String,Object> accepted=store.readJson(typedIr);
        require(target.id.equals(Json.object(accepted.get("target_profile")).get("id")),"Witness target differs from actual accepted graph");
        ContentRef trace=store.putBytes(prefix+"-concurrency-trace","application/json",Json.canonicalBytes(events,limits.cap("per_file_bytes"),Math.toIntExact(limits.cap("parse_depth")),checkpoint));
        List<String> unsafe=events.stream().filter(e->"UNSAFE_BOUNDARY".equals(e.get("semantic_event"))).map(e->text(e,"event_id")).toList();
        Map<String,Object> witness=Json.obj("kind","ConcurrencyWitness","run",store.identity().wire(),"target",target.id,"model",model,"origin",origin,"trace_status",traceStatus,
                "event_trace",trace.wire(),"relation_edges",relations,"schedule",schedule.wire(),"property_contract",propertyContract,"unsafe_boundary_refs",unsafe,"comparison_scope",comparisonScope,"guard_evidence",guard.wire());
        Set<ContentRef> parents=new LinkedHashSet<>(actualParents);parents.add(typedIr);Set<String> profileHashes=new HashSet<>();collect(witness,parents,profileHashes);for(Map<String,Object> event:events)collect(event,parents,profileHashes);
        for(ContentRef parent:List.copyOf(parents))if(parent.present()&&parent.artifactId().startsWith("internal-fence-transition-")){
            Map<String,Object> receipt=store.readJson(parent);collect(receipt,parents,profileHashes);Map<String,Object> predecessor=Json.object(receipt.get("predecessor_event"));
            if(known(predecessor))for(ContentRef candidate:store.references())if(candidate.present()&&candidate.artifactId().equals(predecessor.get("value")))parents.add(candidate);
        }
        for(ContentRef p:parents)store.verifyPresent(p);String stage=origin.equals("REAL_NATIVE")?"EXECUTE":"VERIFY";
        boolean result=verify(witness,store.identity(),stage,List.copyOf(parents),store::readVerified,checkpoint);
        ContentRef reference=store.putJson(prefix+"-concurrency-witness",ASSET,"ConcurrencyWitness",witness);return new Witness(reference,List.copyOf(parents),result);
    }
    /** Trusted reference producer consumes the actual ledger and actor lifecycle records of one comparison scope. */
    static Witness retainReference(R8EvidenceStore store,R8Budget.Profile limits,String prefix,R8Product.Target target,
                                   R8ConcurrencyLedger ledger,R8ActorRuntime actors,Map<String,Object> model,Map<String,Object> propertyContract,
                                   ContentRef schedule,ContentRef guard,String comparisonScope,ContentRef typedIr,List<ContentRef> actualParents){
        require(ledger.origin()==R8ConcurrencyLedger.Origin.REFERENCE_MODEL,"Reference witness requires actual managed reference origin");
        R8ConcurrencyLedger.Snapshot snapshot=ledger.snapshot();List<Map<String,Object>> actorRows=actors.actorRows();List<Map<String,Object>> events=new java.util.ArrayList<>(snapshot.eventRows());events.addAll(actorRows);
        Set<ContentRef> parents=new LinkedHashSet<>(actualParents);parents.addAll(snapshot.parents());parents.addAll(actors.actorEventRefs());
        Map<String,Map<String,Object>> finalActorRows=new LinkedHashMap<>();for(Map<String,Object> row:actorRows)finalActorRows.put(actor(row),row);
        boolean complete=snapshot.complete()&&!finalActorRows.isEmpty()&&actorRows.stream().noneMatch(row->"UNKNOWN".equals(row.get("actor_state"))||"UNKNOWN".equals(row.get("handle_state")))&&finalActorRows.values().stream().allMatch(row->Set.of("RETURNED","FAILED","CANCELLED","TRAPPED","TIMEOUT","LIMIT").contains(row.get("actor_state"))||"RESERVED".equals(row.get("actor_state"))&&"RETIRED".equals(row.get("handle_state")));
        return retain(store,limits,prefix,target,"REFERENCE_MODEL",complete?"KNOWN":"UNKNOWN",model,propertyContract,schedule,guard,events,snapshot.relationRows(),comparisonScope,typedIr,List.copyOf(parents));
    }
    static void bind(R8StageJournal journal,R8StageJournal.Operation op,long ordinal,Witness witness,List<ContentRef> profiles){
        require(op.stage()==R8Product.Stage.EXECUTE||op.stage()==R8Product.Stage.VERIFY,"Actual witness must belong to execution or verification");
        journal.bind(op,R8StageJournal.Role.EFFECTS,"CONCURRENCY_WITNESS/"+ordinal,witness.ref(),witness.parents(),profiles);
    }
}
