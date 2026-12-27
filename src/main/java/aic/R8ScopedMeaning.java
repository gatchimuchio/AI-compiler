package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8SemanticDemand.Key;
import aic.R8SemanticDemand.Demand;
import aic.R8SemanticDemand.Branch;
import aic.R8SemanticDemand.Selector;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/** Closed, source-backed scoped meaning. Registry edges do not confer allowed-use authority. */
final class R8ScopedMeaning {
    private static final String MODEL=R8PromptCatalog.MODEL, REGISTRY="DP03_FinalScopedAtomRegistry.jsonl",
            POLICY="DP03_FinalScopedGraphContract.jsonl", ENCODING="DP03_FinalMeaningCardEncoding.jsonl";
    private static final R8Product PRODUCT=R8Product.current();
    private R8ScopedMeaning(){}

    static final class Published {
        private final ContentRef root,closed,projection,render,renderBytes;
        private final String text;
        private final List<String> roots;
        private final List<Map<String,Object>> closure;
        private final Set<Key> included;
        private final Scope actualScope;
        private Published(ContentRef root,ContentRef closed,ContentRef projection,ContentRef render,ContentRef renderBytes,
                String text,List<String> roots,List<Map<String,Object>> closure,Set<Key> included,Scope actualScope){
            this.root=root;this.closed=closed;this.projection=projection;this.render=render;this.renderBytes=renderBytes;
            this.text=text;this.roots=List.copyOf(roots);this.closure=List.copyOf(closure);this.included=Set.copyOf(included);this.actualScope=actualScope;
        }
        ContentRef rootProof(){return root;} ContentRef closureProof(){return closed;}
        ContentRef semanticProjection(){return projection;} ContentRef renderRef(){return render;}
        ContentRef renderBytesRef(){return renderBytes;} String text(){return text;}
        List<String> roots(){return roots;} List<Map<String,Object>> closure(){return closure;}
        Set<Key> included(){return included;}
        Set<Key> requiredForCandidate(Set<Key> used,Runnable checkpoint){
            TreeSet<String> pending=new TreeSet<>();
            for(Key key:used)pending.add(actualScope.registry.get(key).id());
            Set<Key> required=new TreeSet<>();
            while(!pending.isEmpty()){
                checkpoint.run();Atom current=actualScope.registry.atoms.get(pending.pollFirst());
                if(!required.add(current.key()))continue;
                for(Edge edge:current.edges())if(actualScope.select(current,edge).included())pending.add(edge.target());
            }
            return Collections.unmodifiableSet(required);
        }
    }

    private record Edge(String target,String role,String condition,String authoring){}
    private record Atom(String id,Key key,String file,int line,String sourceDigest,String digest,List<String> fields,
                        List<Edge> edges,Map<String,Object> rules,Map<String,Object> original,Map<String,Object> semantic){}
    private static final class Table {
        final String file;
        final byte[] bytes;
        final List<int[]> intervals=new ArrayList<>();
        Table(String file){
            this.file=file;bytes=PRODUCT.asset(file);
            int start=0;
            for(int i=0;i<=bytes.length;i++)if(i==bytes.length||bytes[i]=='\n'){
                int last=i;if(last>start&&bytes[last-1]=='\r')last--;
                if(last>start)intervals.add(new int[]{start,last});
                else if(i!=bytes.length)throw invalid("Blank adopted source row "+file);
                start=i+1;
            }
        }
        byte[] row(int line){
            if(line<1||line>intervals.size())throw invalid("Unbound adopted source line "+file+":"+line);
            int[] interval=intervals.get(line-1);
            return Arrays.copyOfRange(bytes,interval[0],interval[1]);
        }
    }
    private static final class Registry {
        final Map<String,Atom> atoms=new TreeMap<>();
        final Map<Key,Atom> byKey=new TreeMap<>();
        final Map<String,Table> sources=new TreeMap<>();
        Registry(Runnable checkpoint){
            int edges=0;
            for(Map<String,Object> row:PRODUCT.linesAsset(REGISTRY)){
                checkpoint.run();
                Map<String,Object> source=object(row.get("source_ref"));
                String path=text(source,"path");
                if(!path.startsWith("docs/r8-design/")||path.substring("docs/r8-design/".length()).contains("/"))
                    throw invalid("Unregistered semantic source path");
                String file=path.substring("docs/r8-design/".length());
                int line=((BigDecimal)source.get("line")).intValueExact();
                Table table=sources.computeIfAbsent(file,Table::new);
                byte[] bytes=table.row(line);
                String sourceDigest=text(source,"sha256_no_lf");
                same(sourceDigest,Archive.sha256(bytes),"Semantic atom source row identity");
                Map<String,Object> actual=object(Json.parse(bytes));
                List<String> fields=strings(row.get("semantic_projection"));
                Map<String,Object> semantic=new TreeMap<>();
                for(String k:fields){
                    if(!actual.containsKey(k))throw invalid("Adopted semantic field missing in "+file+":"+line+":"+k);
                    semantic.put(k,actual.get(k));
                }
                String digest=text(row,"semantic_value_sha256");
                // Registry identity is the frozen sorted JSON value without its terminal LF.
                same(digest,Archive.sha256(Json.stringify(sorted(semantic)).getBytes(StandardCharsets.UTF_8)),"Semantic atom value identity");
                List<Edge> links=new ArrayList<>();
                for(Map<String,Object> link:rows(row.get("edges")))links.add(new Edge(text(link,"target"),text(link,"role"),
                        text(link,"condition"),text(link,"authoring_condition")));
                String id=text(row,"key"),expected=file+"#"+line;
                same(expected,id,"Semantic source row key");
                Key key=Key.read(row.get("public_key"));Map<String,Object> condition=row.containsKey("rule_conditions")?object(row.get("rule_conditions")):Map.of();
                Atom a=new Atom(id,key,file,line,sourceDigest,digest,fields,List.copyOf(links),condition,actual,semantic);
                if(atoms.putIfAbsent(id,a)!=null||byKey.putIfAbsent(key,a)!=null)throw invalid("Duplicate adopted semantic atom");
                edges+=links.size();
            }
            same(4300,atoms.size(),"Frozen semantic population");
            same(26665,edges,"Frozen semantic dependency population");
            for(Atom atom:atoms.values())for(Edge edge:atom.edges())if(!atoms.containsKey(edge.target()))throw invalid("Unresolved adopted semantic dependency "+edge.target());
            verifyDuplicates(checkpoint);
        }
        Atom get(Key key){Atom atom=byKey.get(key);if(atom==null)throw invalid("Unresolved semantic key "+key);return atom;}
        Atom named(String namespace,String id){
            Atom matched=null;
            for(Atom atom:byKey.values())if(atom.key().namespace().equals(namespace)&&atom.key().definitionId().equals(id)){
                if(matched!=null)throw invalid("Ambiguous exact semantic source "+namespace+"/"+id);matched=atom;
            }
            if(matched==null)throw invalid("Missing exact semantic source "+namespace+"/"+id);
            return matched;
        }
        private void verifyDuplicates(Runnable checkpoint){
            int equal=0;
            for(String id:PRODUCT.opcodeIds()){
                checkpoint.run();
                Map<String,Object> norm=named("OPCODE",id).original();
                Map<String,Object> card=named("DP04_CardProjection.design.jsonl",id).original();
                Map<String,Object> slots=named("DP04_OpcodeSlots.jsonl",id).original();
                Map<String,Object> validation=named("DP05_FinalOpcodeValidationRows.jsonl",id).original();
                same(card.get("operands"),slots.get("operand_slots"),"Card/slot operands "+id);
                same(card.get("attrs"),slots.get("attribute_slots"),"Card/slot attributes "+id);
                same(card.get("result"),norm.get("result_type_rule"),"Card/normalized result "+id);
                same(card.get("result"),slots.get("result_type_rule"),"Card/slot result "+id);
                same(card.get("result"),validation.get("result_rule"),"Card/validator result "+id);
                same(card.get("effects"),norm.get("effects"),"Card effects "+id);
                same(card.get("trap_conditions"),norm.get("trap_conditions"),"Card traps "+id);
                same(object(norm.get("validator")).get("binding_id"),card.get("validator"),"Card validator identity "+id);
                same(object(norm.get("validator")).get("row_predicates"),validation.get("row_predicates_exact"),"Exact row predicates "+id);
                same(norm.get("reference_transition"),validation.get("reference_transition"),"Exact reference transition "+id);
                Map<String,Object> a=named("DP07_ResultBindingIntegration.jsonl",id).original();
                Map<String,Object> b=named("DP07_ResultOpcodeBindings.jsonl",id).original();
                if(Objects.equals(a.get("result_binding"),b.get("result_binding")))equal++;
                else if(!id.equals("os.process.info"))throw invalid("Adopted result alias differs "+id);
            }
            same(348,equal,"Adopted result alias population");
        }
    }

    private record Fact(Branch branch,ContentRef ref){}
    private record Selection(boolean included,ContentRef evidence){
        static Selection include(){return new Selection(true,ContentRef.notCreated("Included dependency"));}
        static Selection exclude(ContentRef fact){if(fact==null||!fact.present())throw invalid("Excluded dependency lacks actual proof");return new Selection(false,fact);}
    }
    private static final class Scope {
        final Registry registry;
        final Demand demand;
        final List<Fact> facts;
        final ContentRef manifest;
        final ContentRef registryRef;
        Scope(Registry registry,R8SemanticDemand.Published published,ContentRef manifest,ContentRef registryRef){
            this.registry=registry;this.demand=published.demand();this.manifest=manifest;this.registryRef=registryRef;
            List<Fact> f=new ArrayList<>();
            for(int i=0;i<demand.branches().size();i++)f.add(new Fact(demand.branches().get(i),published.branchFacts().get(i)));
            facts=List.copyOf(f);
        }
        private Selection absent(Selector selector,String value){
            for(Fact fact:facts)if(fact.branch().selector()==selector&&fact.branch().known()){
                if(!fact.branch().values().contains(value))return Selection.exclude(fact.ref());
                return Selection.include();
            }
            return Selection.include();
        }
        private Selection condition(String condition,Atom destination){
            int colon=condition.indexOf(':');
            String kind=colon<0?condition:condition.substring(0,colon);
            String value=colon<0?"":condition.substring(colon+1);
            return switch(kind){
                case "ALWAYS" -> Selection.include();
                case "ALLOWED_OPCODE" -> absent(Selector.OPCODE_SET,value);
                case "ALLOWED_TYPE","TYPE" -> absent(Selector.TYPE_KIND_SET,value);
                case "RECORD_USE" -> absent(Selector.RECORD_SET,value);
                case "FEATURE" -> absent(Selector.FEATURE,value);
                case "HELPER_FAMILY_REQUIRED","RULE_REQUIRED","LITERAL_KIND","ABI_PRIVATE" -> Selection.include();
                case "NATIVE_ABI_TYPE" -> absent(Selector.TARGET,value);
                case "COMPILER_PROOF_ONLY","DUPLICATE_RESULT_PROOF" -> Selection.exclude(manifest);
                default -> throw invalid("Unknown adopted semantic dependency predicate "+condition);
            };
        }
        Selection select(Atom source,Edge edge){
            Atom destination=registry.atoms.get(edge.target());
            Selection logical=condition(edge.condition(),destination);
            return logical.included()?condition(edge.authoring(),destination):logical;
        }
    }
    private record SelectedEdge(Atom source,Atom destination,Edge edge,Selection selected){
        Map<String,Object> wire(){
            return Json.obj("source",source.key().wire(),"destination",destination.key().wire(),
                    "edge_role",edge.role(),"selection",selected.included()?"INCLUDED":"EXACT_EXCLUSION",
                    "predicate_evidence_ref",selected.evidence().wire());
        }
    }
    private record Closure(Set<String> selected,List<SelectedEdge> edges){}

    private static Closure fixedPoint(Scope scope,Runnable checkpoint){
        TreeSet<String> pending=new TreeSet<>();
        for(R8SemanticDemand.Root root:scope.demand.roots())pending.add(scope.registry.get(root.key()).id());
        TreeSet<String> selected=new TreeSet<>();
        List<SelectedEdge> edges=new ArrayList<>();
        while(!pending.isEmpty()){
            checkpoint.run();
            String id=pending.pollFirst();if(!selected.add(id))continue;
            Atom source=scope.registry.atoms.get(id);
            for(Edge link:source.edges()){
                Selection decision=scope.select(source,link);
                Atom destination=scope.registry.atoms.get(link.target());
                edges.add(new SelectedEdge(source,destination,link,decision));
                if(decision.included()&&!selected.contains(link.target()))pending.add(link.target());
            }
        }
        if(selected.isEmpty())throw invalid("Ready semantic demand has no root closure");
        edges.sort(Comparator.comparing((SelectedEdge e)->e.source().key()).thenComparing(e->e.destination().key())
                .thenComparing(e->e.edge().role()).thenComparing(e->e.edge().condition()).thenComparing(e->e.edge().authoring()));
        return new Closure(Collections.unmodifiableSet(selected),List.copyOf(edges));
    }

    private static void auditClosure(Scope scope,Closure closure,Runnable checkpoint){
        Map<String,List<SelectedEdge>> bySource=new HashMap<>();
        for(SelectedEdge edge:closure.edges())bySource.computeIfAbsent(edge.source().id(),k->new ArrayList<>()).add(edge);
        java.util.ArrayDeque<String> pending=new java.util.ArrayDeque<>();
        for(R8SemanticDemand.Root root:scope.demand.roots())pending.add(scope.registry.get(root.key()).id());
        Set<String> reached=new HashSet<>();
        while(!pending.isEmpty()){
            checkpoint.run();String id=pending.removeLast();if(!reached.add(id))continue;
            Atom source=scope.registry.atoms.get(id);
            List<SelectedEdge> retained=bySource.getOrDefault(id,List.of());
            same(source.edges().size(),retained.size(),"Exact dependency population for "+id);
            Map<Edge,SelectedEdge> actual=new HashMap<>();
            for(SelectedEdge edge:retained)if(actual.putIfAbsent(edge.edge(),edge)!=null)throw invalid("Duplicate dependency proof");
            for(Edge edge:source.edges()){
                SelectedEdge observed=actual.get(edge);
                if(observed==null)throw invalid("Missing dependency proof");
                same(scope.select(source,edge),observed.selected(),"Actual dependency decision");
                if(observed.selected().included())pending.add(observed.destination().id());
            }
        }
        same(closure.selected(),reached,"Independent reachable semantic atom population");
    }
    static Published retain(R8EvidenceStore store,String prefix,R8SemanticDemand.Published published,
            R8PromptCatalog.Catalog catalog,long maximumMetadataBytes,Runnable checkpoint){
        Demand demand=published.demand();
        same(store.identity(),demand.attempt().run(),"Semantic closure run");
        same(R8SemanticDemand.Status.READY,demand.status(),"Semantic root readiness");
        same(catalog.indexRef(),demand.catalog(),"Actual discovery index");
        store.verifyPresent(published.rootProof());
        same(demand.wire(published.branchFacts()),store.readJson(published.rootProof()),"Actual root proof");
        for(int i=0;i<demand.branches().size();i++){
            ContentRef ref=published.branchFacts().get(i);store.verifyPresent(ref);
            same(demand.branches().get(i).wire(demand.attempt()),store.readJson(ref),"Actual branch fact");
        }
        Registry registry=new Registry(checkpoint);
        ContentRef registryRef=R8PromptCatalog.asset(store,prefix,REGISTRY),policyRef=R8PromptCatalog.asset(store,prefix,POLICY),
                encodingRef=R8PromptCatalog.asset(store,prefix,ENCODING);
        List<Object> sourceManifest=new ArrayList<>();
        for(Table table:registry.sources.values()){
            checkpoint.run();
            sourceManifest.add(Json.obj("asset",table.file,"sha256",Archive.sha256(table.bytes),
                    "size_bytes",Integer.toString(table.bytes.length),"row_count",Integer.toString(table.intervals.size())));
        }
        Map<String,Object> manifestBody=Json.obj("schema","AIC.SemanticRegistryManifest/1","registry",registryRef.wire(),
                "graph_policy",policyRef.wire(),"encoding",encodingRef.wire(),"atoms","4300","edges","26665",
                "sources",sourceManifest);
        ContentRef manifest=R8PromptCatalog.retainBytes(store,prefix+"-semantic-sources","application/json",Json.canonicalBytes(manifestBody,maximumMetadataBytes));
        Scope scope=new Scope(registry,published,manifest,registryRef);
        Closure closure=fixedPoint(scope,checkpoint);
        auditClosure(scope,closure,checkpoint);
        Map<String,ContentRef> sourceRefs=new TreeMap<>();
        Set<Key> selectedKeys=new TreeSet<>();
        List<Map<String,Object>> proofNodes=new ArrayList<>(),promptNodes=new ArrayList<>(),projectedRows=new ArrayList<>();
        Map<String,Set<String>> requiredBy=new TreeMap<>();
        Set<String> rootIds=new TreeSet<>();
        for(R8SemanticDemand.Root root:demand.roots()){
            Atom source=registry.get(root.key());rootIds.add(source.id());
            requiredBy.computeIfAbsent(source.id(),k->new TreeSet<>()).add(root.obligation().kind()+"/"+root.obligation().id());
        }
        for(SelectedEdge edge:closure.edges())if(edge.selected().included())
            requiredBy.computeIfAbsent(edge.destination().id(),k->new TreeSet<>()).add(keyText(edge.source().key()));
        List<Atom> ordered=closure.selected().stream().map(registry.atoms::get).sorted(Comparator.comparing(Atom::key)).toList();
        Set<Object> proofEdges=new LinkedHashSet<>();
        for(SelectedEdge edge:closure.edges())proofEdges.add(edge.wire());
        for(Atom atom:ordered){
            checkpoint.run();selectedKeys.add(atom.key());
            ContentRef actual=sourceRefs.computeIfAbsent(atom.file(),f->R8PromptCatalog.asset(store,prefix,f));
            proofNodes.add(Json.obj("key",atom.key().wire(),"definition_ref",actual.wire(),"semantic_value_sha256",atom.digest()));
            promptNodes.add(Json.obj("kind",kind(atom.key()),"item_id",keyText(atom.key()),"full_definition_ref",actual.wire(),
                    "required_by_ids",List.copyOf(requiredBy.get(atom.id()))));
            Map<String,Object> body=authoring(scope,closure,atom);
            if(!body.isEmpty())projectedRows.add(Json.obj("key",atom.key().wire(),"definition",body));
        }
        // The visible render is a reversible, positional table of exact selected semantic values.
        String table=render(projectedRows);
        List<Map<String,Object>> reconstructed=decodeTable(table);
        same(projectedRows,reconstructed,"Decoded scoped meaning rows");
        List<Object> allowed=demand.allowed().stream().map(Key::wire).map(x->(Object)x).toList();
        List<Object> rootKeys=demand.roots().stream().map(R8SemanticDemand.Root::key).distinct().sorted().map(Key::wire).map(x->(Object)x).toList();
        String scopeHeader="A "+Json.stringify(allowed)+"\nR "+Json.stringify(rootKeys)+"\n";
        String[] actualHeader=scopeHeader.split("\\n");
        if(actualHeader.length!=2||!actualHeader[0].startsWith("A ")||!actualHeader[1].startsWith("R "))
            throw invalid("Rendered scope identity headers differ");
        Object decodedAllowed=Json.parse(actualHeader[0].substring(2).getBytes(StandardCharsets.UTF_8));
        Object decodedRoots=Json.parse(actualHeader[1].substring(2).getBytes(StandardCharsets.UTF_8));
        same(allowed,decodedAllowed,"Decoded allowed-use keys");
        same(rootKeys,decodedRoots,"Decoded scope root keys");
        Map<String,Object> projection=Json.obj("schema","AIC.SemanticProjection/1","rows",projectedRows,
                "allowed_use_keys",allowed,"root_keys",rootKeys);
        byte[] exact=Json.canonicalMetadataBytes(projection,maximumMetadataBytes,128,checkpoint);
        Map<String,Object> decoded=Json.obj("schema","AIC.SemanticProjection/1","rows",reconstructed,
                "allowed_use_keys",decodedAllowed,"root_keys",decodedRoots);
        same(Archive.sha256(exact),Archive.sha256(Json.canonicalMetadataBytes(decoded,maximumMetadataBytes,128,checkpoint)),"Reconstructed scoped semantic projection bytes");
        ContentRef projectionRef=R8PromptCatalog.retainBytes(store,prefix+"-semantic-projection","application/json",exact);
        Map<String,Object> proof=Json.obj("schema","AIC.ScopeClosureProof/1","identity",demand.attempt().wire(),
                "root_proof_ref",published.rootProof().wire(),"graph_source_manifest_ref",manifest.wire(),
                "nodes",proofNodes,"edges",List.copyOf(proofEdges),"semantic_projection_ref",projectionRef.wire(),
                "decoded_projection_sha256",projectionRef.sha256(),"graph_policy_ref",policyRef.wire(),"verification_state","EXACT_CLOSED",
                "branch_fact_refs",published.branchFacts().stream().map(ContentRef::wire).toList());
        ContentRef closureRef=store.putJson(prefix+"-semantic-closure",MODEL,"ScopeClosureProof",proof);
        String text=catalog.renderText()+"\nScope identities: A = allowed use keys (only these may be introduced; documentary dependencies alone give no use), R = required semantic root keys.\n"
                +scopeHeader+"Selected exact semantic tables: Q declares an exact shared value (id,value); {\"$shared\":id} references that delivered value and {\"$literal\":value} preserves an otherwise reserved literal. S declares namespace and ordered columns; D declares definition ID, branch ID, then exact column values. Scoped unions indicate only admissible variants; the compiler retains the full original schema.\n"+table;
        ContentRef renderBytes=R8PromptCatalog.retainBytes(store,prefix+"-scoped-render-text","text/plain; charset=utf-8",text.getBytes(StandardCharsets.UTF_8));
        Map<String,Object> render=Json.obj("schema","AIC.ScopedMeaningRender/1","identity",demand.attempt().wire(),
                "projection_kind",demand.attempt().phase()==R8SemanticDemand.Phase.INTAKE?"INTAKE_DISCOVERY":"REQUIRED_SEMANTIC_CLOSURE",
                "normalized_opcode_schema_ref",catalog.opcodeRef().wire(),"type_schema_ref",catalog.typeRef().wire(),
                "full_schema_ref",catalog.schemaRef().wire(),"full_card_ref",catalog.fullCardRef().wire(),
                "complete_capability_index_ref",catalog.indexRef().wire(),"semantic_registry_manifest_ref",manifest.wire(),
                "root_proof_ref",published.rootProof().wire(),"closure_proof_ref",closureRef.wire(),"intent_plan_ref",demand.intent().wire(),
                "projection_bytes_ref",projectionRef.wire(),"decoded_projection_sha256",projectionRef.sha256(),
                "render_bytes_ref",renderBytes.wire(),"encoding_contract_ref",encodingRef.wire(),"row_count","349","type_count","20",
                "state","COMPLETE_WITH_SCOPE");
        ContentRef renderRef=store.putJson(prefix+"-scoped-render",MODEL,"ScopedMeaningRender",render);
        return new Published(published.rootProof(),closureRef,projectionRef,renderRef,renderBytes,text,
                rootIds.stream().map(registry.atoms::get).map(a->keyText(a.key())).sorted().toList(),promptNodes,selectedKeys,scope);
    }
    private static Map<String,Object> authoring(Scope scope,Closure closure,Atom atom){
        Map<String,Object> projected=new TreeMap<>(atom.semantic());
        String namespace=atom.key().namespace();
        // Compiler/provenance fields are kept in the immutable atom digest and source manifest.
        // Never discard a normative condition from a mixed source rule.
        for(String k:List.of("quality","current_acceptance","state","design_semantic_state","semantic_state",
                "wire_codec_state","implementation","trace","source_sha256","source_ref","prior_source_sha256",
                "source_row_sha256","canonical_line","canonical_sha256_no_lf","result_rule_line","result_rule_sha256_no_lf",
                "prior_source_row_sha256_no_lf"))projected.remove(k);
        if(atom.semantic().get("state") instanceof String state&&state.startsWith("HISTORICAL"))projected.put("source_state",state);
        if(namespace.equals("OPCODE")){
            projected.remove("legalize_rule");projected.remove("target_support");
            projected.remove("compact_attr_slots"); // exact codec descriptor carries slot order
            projected.remove("wire_opcode_surface_eligible");
            Map<String,Object> validator=object(projected.get("validator"));
            Map<String,Object> local=new TreeMap<>(validator);
            local.remove("contract_rule_refs"); // actual joined source rules are included via exact graph edges
            projected.put("validator",local);
        }else if(namespace.equals("DP04_CardProjection.design.jsonl")){
            // These exact equivalent values were crosschecked at construction. Slot codec bodies remain in CODEC.
            for(String k:List.of("op_id","capability_id","record_kind","result","effects","trap_conditions",
                    "target_support","availability","operands","attrs","validator","reference_transition_id"))projected.remove(k);
        }else if(namespace.equals("DP05_FinalOpcodeValidationRows.jsonl")){
            for(String k:List.of("op_id","record_kind","result_rule","effects","traps","row_predicates_exact",
                    "reference_transition","phase_sequence"))projected.remove(k);
        }else if(namespace.equals("DP07_ResultBindingIntegration.jsonl")||namespace.equals("DP07_ResultOpcodeBindings.jsonl")){
            projected.keySet().retainAll(Set.of("result_binding"));
        }else if(namespace.equals("CODEC")){
            projected.remove("definition_id");
            Object descriptor=projected.get("descriptor");
            Map<String,Object> scoped=object(descriptor);
            if("union".equals(scoped.get("kind"))){
                List<Map<String,Object>> variants=rows(scoped.get("variants"));
                if(variants.stream().allMatch(v->"ref".equals(v.get("kind")))){
                    List<Map<String,Object>> kept=new ArrayList<>();
                    for(Map<String,Object> variant:variants){
                        Atom target=scope.registry.get(new Key("CODEC",text(variant,"id"),"FULL"));
                        boolean excluded=closure.edges().stream().filter(e->e.source()==atom&&e.destination()==target)
                                .anyMatch(e->!e.selected().included());
                        boolean included=closure.edges().stream().anyMatch(e->e.source()==atom&&e.destination()==target&&e.selected().included());
                        if(!excluded||included)kept.add(variant);
                    }
                    if(!kept.equals(variants)){
                        // An entirely absent alternative has no legal authoring element; retaining the complete
                        // union description would advertise a prohibited choice. Its empty scope is explicit.
                        Map<String,Object> value=new TreeMap<>(scoped);value.put("variants",kept);
                        projected.put("descriptor",value);
                    }
                }
            }
        }
        // Unknown actual branch retains all source rule bodies. Retain their source-level predicates explicitly.
        if(!atom.rules().isEmpty())projected.put("authoring_rule_conditions",atom.rules());
        return projected;
    }

    /** A section header gives the exact namespace and ordered fields for each following row. */
    private static String render(List<Map<String,Object>> rows){
        StringBuilder text=new StringBuilder();
        Map<String,Integer> count=new TreeMap<>();
        Map<String,Object> bodyByText=new TreeMap<>();
        for(Map<String,Object> row:rows)for(Object value:object(row.get("definition")).values()){
            String literal=Json.stringify(value);
            if(literal.length()>64){count.merge(literal,1,Integer::sum);bodyByText.put(literal,value);}
        }
        Map<String,String> dictionary=new TreeMap<>();
        int next=1;
        for(var entry:count.entrySet())if(entry.getValue()>1){
            String name="Q"+next++;
            dictionary.put(entry.getKey(),name);
            text.append("Q ").append(Json.stringify(Arrays.asList(name,bodyByText.get(entry.getKey())))).append('\n');
        }
        String namespace=null;List<String> columns=List.of();
        for(Map<String,Object> row:rows){
            Key key=Key.read(row.get("key"));Map<String,Object> definition=object(row.get("definition"));
            List<String> actual=new ArrayList<>(new TreeSet<>(definition.keySet()));
            if(!key.namespace().equals(namespace)||!actual.equals(columns)){
                namespace=key.namespace();columns=List.copyOf(actual);
                text.append("S ").append(Json.stringify(List.of(namespace,columns))).append('\n');
            }
            List<Object> values=new ArrayList<>();
            for(String field:columns){
                Object value=definition.get(field);String id=dictionary.get(Json.stringify(value));
                if(id!=null)values.add(Json.obj("$shared",id));
                else if(value instanceof Map<?,?> m&&(m.containsKey("$shared")||m.containsKey("$literal")))values.add(Json.obj("$literal",value));
                else values.add(value);
            }
            text.append("D ").append(Json.stringify(List.of(key.definitionId(),key.branchId(),values))).append('\n');
        }
        return text.toString();
    }
    private static List<Map<String,Object>> decodeTable(String text){
        List<Map<String,Object>> result=new ArrayList<>();
        Set<Key> seen=new TreeSet<>();String namespace=null;List<String> fields=List.of();
        Map<String,Object> dictionary=new TreeMap<>();
        for(String line:text.split("\n")){
            if(line.isEmpty())continue;
            List<Object> v=Json.array(Json.parse(line.substring(2).getBytes(StandardCharsets.UTF_8)));
            if(line.startsWith("Q ")){
                if(v.size()!=2||dictionary.putIfAbsent(Json.text(v.get(0)),v.get(1))!=null)throw invalid("Invalid shared scoped value dictionary");
            }else if(line.startsWith("S ")){
                if(v.size()!=2)throw invalid("Invalid semantic section");
                namespace=Json.text(v.get(0));fields=strings(v.get(1));
                if(new TreeSet<>(fields).size()!=fields.size())throw invalid("Duplicate semantic column");
            }else if(line.startsWith("D ")){
                if(namespace==null||v.size()!=3)throw invalid("Invalid semantic definition row");
                Key key=new Key(namespace,Json.text(v.get(0)),Json.text(v.get(1)));
                if(!seen.add(key))throw invalid("Duplicate rendered scoped definition");
                List<Object> values=Json.array(v.get(2));if(values.size()!=fields.size())throw invalid("Scoped value column count differs");
                Map<String,Object> body=new TreeMap<>();
                for(int i=0;i<fields.size();i++){
                    Object value=values.get(i);
                    if(value instanceof Map<?,?> m&&m.size()==1&&m.containsKey("$shared")){
                        String id=Json.text(m.get("$shared"));if(!dictionary.containsKey(id))throw invalid("Missing shared scoped value");
                        value=dictionary.get(id);
                    }else if(value instanceof Map<?,?> m&&m.size()==1&&m.containsKey("$literal"))value=m.get("$literal");
                    body.put(fields.get(i),value);
                }
                result.add(Json.obj("key",key.wire(),"definition",body));
            }else throw invalid("Unknown semantic text row");
        }
        return List.copyOf(result);
    }
    private static String kind(Key key){
        return switch(key.namespace()){
            case "OPCODE" -> "OPCODE"; case "TYPE_KIND" -> "TYPE";case "CODEC" -> "RECORD";
            case "SERVICE_ID" -> "SERVICE";case "ABI_ID" -> "ABI";
            default -> key.namespace().startsWith("DP17_")?"PATCH_PATH":key.namespace().startsWith("DP20_")?"GUARD":"RULE";
        };
    }
    private static String keyText(Key key){return key.namespace()+"/"+key.definitionId()+"/"+key.branchId();}
    private static Object sorted(Object value){
        if(value instanceof Map<?,?> m){
            Map<String,Object> out=new TreeMap<>();
            m.forEach((k,v)->out.put((String)k,sorted(v)));return out;
        }
        if(value instanceof List<?> l)return l.stream().map(R8ScopedMeaning::sorted).toList();
        return value;
    }
    private static Map<String,Object> object(Object v){return Json.object(v);}
    private static List<Map<String,Object>> rows(Object v){return Json.array(v).stream().map(Json::object).toList();}
    private static List<String> strings(Object v){return Json.array(v).stream().map(Json::text).toList();}
    private static String text(Map<String,Object> m,String key){return Json.text(m.get(key));}
    private static AicException invalid(String reason){return new AicException("E_SCHEMA",reason);}
    private static void same(Object expected,Object actual,String reason){if(!Objects.equals(expected,actual))throw invalid(reason+" differs");}
}
