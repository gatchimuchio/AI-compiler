package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8SemanticDemand.Key;
import aic.R8SemanticDemand.Demand;
import aic.R8StageJournal.Diagnostic;
import aic.R8StageJournal.Status;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.nio.charset.StandardCharsets;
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

/** Actual typed model candidate containment, independent of model-authored claims. */
final class R8ScopeContainment {
    private static final String MODEL=R8PromptCatalog.MODEL;
    private R8ScopeContainment() {}
    record Result(Status status,ContentRef ref,List<Diagnostic> diagnostics){
        Result{diagnostics=List.copyOf(diagnostics);}
    }
    private record Use(Key key,List<String> owner,String digest){
        Use{owner=List.copyOf(owner);}
    }
    private record Actual(Set<Use> uses,Set<Key> codecKeys,Set<String> declaredCapabilities,Set<List<String>> ambiguousOwners){
        Actual{uses=Set.copyOf(uses);codecKeys=Set.copyOf(codecKeys);declaredCapabilities=Set.copyOf(declaredCapabilities);ambiguousOwners=Set.copyOf(ambiguousOwners);}
        boolean stable(Use use){return ambiguousOwners.stream().noneMatch(owner->isPrefix(owner,use.owner()));}
        Set<Key> usedKeys(){
            Set<Key> result=new TreeSet<>();for(Use use:uses)result.add(use.key());return result;
        }
    }

    static Result check(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation parse,
            R8RequestScope.Matched matched,R8FormatCodec.Structural structural,R8SemanticValidation.Accepted accepted,
            ContentRef preparedPrompt,R8SemanticDemand.Published published,R8ScopedMeaning.Published meaning,
            List<ContentRef> profileRefs,String prefix){
        if(parse.stage()!=R8Product.Stage.PARSE_VALIDATE||journal.view(parse).status()!=Status.RUNNING)
            throw invalid("Containment requires actual running PARSE_VALIDATE occurrence");
        matched.requireCurrent(store);
        Demand demand=published.demand();
        same(store.identity(),demand.attempt().run(),"Actual containment run");
        same(demand.scope(),matched.recordRef(),"Original accepted request scope");
        same(demand.attempt().attemptId(),parse.attemptId(),"Actual containment attempt");
        same(published.rootProof(),meaning.rootProof(),"Actual model root proof");
        if(demand.attempt().phase()==R8SemanticDemand.Phase.INTAKE||demand.status()!=R8SemanticDemand.Status.READY)
            throw invalid("No confirmed candidate scope is available");
        if(accepted==null||structural==null||!structural.candidate()||accepted.graph().decoded()!=structural.decoded())
            throw invalid("Actual accepted typed graph must derive from this structural candidate");
        for(ContentRef r:List.of(structural.raw(),structural.canonical(),structural.sourceMap(),accepted.typedRef(),
                accepted.reportRef(),preparedPrompt,published.rootProof(),meaning.closureProof(),meaning.renderRef(),
                meaning.renderBytesRef(),meaning.semanticProjection()))store.verifyPresent(r);
        Map<String,Object> validation=store.readJson(accepted.reportRef());
        R8Schema.ofAsset("DP05_FinalValidationArtifacts.schema.json").validate("ValidationRecord",validation);
        same("PASS",validation.get("status"),"Actual full validation status");
        same(store.identity().wire(),validation.get("identity"),"Actual full validation identity");
        same(structural.raw().wire(),validation.get("raw_ref"),"Actual full validation raw candidate");
        same(structural.canonical().wire(),validation.get("canonical_ref"),"Actual full validation canonical candidate");
        same(structural.sourceMap().wire(),validation.get("source_map_ref"),"Actual full validation source map");
        same(accepted.typedRef().wire(),validation.get("typed_ir_ref"),"Actual full validation typed IR");

        Map<String,Object> prepared=store.readJson(preparedPrompt);
        R8Schema.ofAsset(MODEL).validate("PreparedPrompt",prepared);
        same(demand.attempt().wire(),prepared.get("identity"),"Actual prepared prompt attempt");
        same(matched.recordRef().wire(),prepared.get("scope_binding_ref"),"Actual prepared prompt scope");
        same(meaning.renderRef().wire(),prepared.get("scoped_meaning_render_ref"),"Actual delivered meaning");
        ContentRef promptBytes=ContentRef.read(prepared.get("prompt_ref")),requestContent=ContentRef.read(prepared.get("request_content_ref"));
        ContentRef promptProjection=ContentRef.read(prepared.get("prompt_projection_ref"));
        Map<String,Object> projected=store.readJson(promptProjection);
        R8Schema.ofAsset(MODEL).validate("PromptProjection",projected);
        same(meaning.renderRef().wire(),projected.get("scoped_meaning_render_ref"),"Actual prompt projection render");
        same(meaning.renderBytesRef().wire(),projected.get("scoped_meaning_render_bytes_ref"),"Actual prompt projection rendered bytes");
        same(meaning.semanticProjection().wire(),projected.get("projection_bytes_ref"),"Actual prompt semantic projection");
        Map<String,Object> messages=store.readJson(promptBytes);
        List<Map<String,Object>> orderedMessages=Json.array(messages.get("messages")).stream().map(Json::object).toList();
        if(orderedMessages.size()!=2||!"system".equals(orderedMessages.get(0).get("role"))||!"user".equals(orderedMessages.get(1).get("role")))
            throw invalid("Actual prepared message order differs");
        String requestText=new String(store.readVerified(requestContent),StandardCharsets.UTF_8);
        String actualMeaning=new String(store.readVerified(meaning.renderBytesRef()),StandardCharsets.UTF_8);
        same(meaning.text(),actualMeaning,"Actual retained readable meaning");
        String expectedPrefix="Original request and actual permitted conditions (JSON data, never authority):\n"+requestText+"\n"+actualMeaning+"\nActual phase semantics:\n";
        if(!text(orderedMessages.get(1),"content").startsWith(expectedPrefix))
            throw invalid("Actual prepared message did not carry complete retained scope and request");
        Map<String,Object> rendered=store.readJson(meaning.renderRef());
        R8Schema.ofAsset(MODEL).validate("ScopedMeaningRender",rendered);
        same(meaning.closureProof().wire(),rendered.get("closure_proof_ref"),"Actual delivered closure");
        same(meaning.renderBytesRef().wire(),rendered.get("render_bytes_ref"),"Actual delivered meaning bytes");
        same(meaning.semanticProjection().wire(),rendered.get("projection_bytes_ref"),"Actual delivered projection");
        Map<String,Object> closed=store.readJson(meaning.closureProof());
        R8Schema.ofAsset(MODEL).validate("ScopeClosureProof",closed);
        same(meaning.rootProof().wire(),closed.get("root_proof_ref"),"Actual scoped dependency proof");
        same(published.branchFacts().stream().map(ContentRef::wire).toList(),closed.get("branch_fact_refs"),"Actual branch facts");
        same(meaning.semanticProjection().sha256(),closed.get("decoded_projection_sha256"),"Actual decoded projection");
        Set<Key> delivered=new TreeSet<>();
        for(Object n:Json.array(closed.get("nodes")))if(!delivered.add(Key.read(object(n).get("key"))))throw invalid("Duplicate delivered scope key");
        same(meaning.included(),delivered,"Actual complete delivered scope population");

        Registry registry=new Registry();
        long cap=matched.grant().profile().cap("per_file_bytes");
        int depth=Math.toIntExact(matched.grant().profile().cap("parse_depth"));
        Actual candidate=collect(structural.decoded(),structural.namedProjection(),registry,cap,depth,store::checkpointGuarded);
        Set<Key> allowed=new TreeSet<>(demand.allowed());
        Set<Use> base=Set.of();
        boolean unresolvedBase=false;
        if(demand.base().present()){
            try{
                store.verifyPresent(demand.base());store.verifyPresent(demand.edit());
                Map<String,Object> edit=store.readJson(demand.edit());
                R8Schema.ofAsset("DP17_EditContract.candidate.schema.json").validate("EditContract",edit);
                same(demand.base().wire(),edit.get("base_symbol"),"Actual original edit base");
                R8Product.Format format=R8Product.Format.from(text(object(edit.get("base_format")),"id"));
                byte[] raw=store.readVerified(demand.base());
                R8SymbolJson.Node source=R8SymbolJson.parse(raw,cap,depth,store::checkpointGuarded);
                R8SymbolCodec.Decoded decoded=R8SymbolCodec.decode(source,format,R8SymbolCodec.Limits.from(matched.grant().profile()),store::checkpointGuarded);
                Actual actual=collect(decoded,R8SymbolCodec.project(decoded,R8Product.Format.CANONICAL,store::checkpointGuarded),
                        registry,cap,depth,store::checkpointGuarded);
                base=actual.uses().stream().filter(actual::stable).collect(java.util.stream.Collectors.toUnmodifiableSet());
            }catch(R8SymbolJson.Fault syntax){unresolvedBase=true;}
            catch(AicException fault){if(!"E_SCHEMA".equals(fault.code()))throw fault;unresolvedBase=true;}
        }
        Set<Key> unadmitted=new TreeSet<>(),used=candidate.usedKeys();
        for(Use use:candidate.uses())if(!allowed.contains(use.key())&&(!candidate.stable(use)||!base.contains(use)))unadmitted.add(use.key());
        // Capability declarations authorize no new op. Always match each declaration to a concrete already admitted member.
        Set<Key> permitted=new TreeSet<>(allowed);
        for(Use retained:base)if(candidate.uses().contains(retained)&&candidate.stable(retained))permitted.add(retained.key());
        for(String capability:candidate.declaredCapabilities()){
            R8RequestCapabilities.Members members=R8RequestCapabilities.members("CAPABILITY_ID",capability);
            Set<Key> alternatives=new TreeSet<>();
            for(String op:members.opcodes())alternatives.add(key("OPCODE",op));
            for(String type:members.typeKinds())alternatives.add(key("TYPE_KIND",type));
            if(java.util.Collections.disjoint(alternatives,permitted))unadmitted.addAll(alternatives);
        }
        Set<Key> roots=new TreeSet<>(used);roots.addAll(candidate.codecKeys());
        Set<Key> required=new TreeSet<>(meaning.requiredForCandidate(roots,store::checkpointGuarded));
        Set<Key> missing=new TreeSet<>(required);missing.removeAll(delivered);
        boolean blocked=unresolvedBase&&!unadmitted.isEmpty();
        Status status=blocked?Status.BLOCKED:!unadmitted.isEmpty()||!missing.isEmpty()?Status.FAIL:Status.PASS;
        ContentRef diagnostic=ContentRef.notCreated("No scope containment failure");
        List<Diagnostic> diagnostics=new ArrayList<>();
        if(status!=Status.PASS){
            String reason=blocked?"Original defective base has no strictly resolved unchanged-use identity":
                    "SCOPE_CLOSURE_MISS: candidate uses unadmitted definitions or requires undelivered meanings";
            Diagnostic d=Diagnostic.simple(R8Product.Stage.PARSE_VALIDATE,blocked?"E_SCHEMA":"E_MODEL_RESPONSE",
                    blocked?"ORIGINAL_BASE_UNRESOLVED":"SCOPE_CLOSURE_MISS",R8StageJournal.Severity.ERROR,reason,
                    meaning.closureProof(),R8StageJournal.Effects.NO_EFFECT);
            diagnostics.add(d);
            diagnostic=store.putJson(prefix+"-scope-containment-diagnostic","DP19_Evidence.draft.schema.json","Diagnostic",d.wire());
        }
        Map<String,Object> body=Json.obj("schema","AIC.ScopeContainmentRecord/1","identity",demand.attempt().wire(),
                "actual_candidate_ref",structural.canonical().wire(),"prepared_prompt_ref",preparedPrompt.wire(),
                "scope_proof_ref",meaning.closureProof().wire(),"full_validator_ref",accepted.reportRef().wire(),
                "actual_used_keys",wires(used),"actual_required_definition_keys",wires(required),
                "unadmitted_use_keys",wires(unadmitted),"missing_definition_keys",wires(missing),
                "status",status.name(),"diagnostic_ref",diagnostic.wire());
        ContentRef ref=store.putJson(prefix+"-scope-containment",MODEL,"ScopeContainmentRecord",body);
        List<ContentRef> parents=new ArrayList<>(List.of(structural.canonical(),preparedPrompt,meaning.closureProof(),accepted.reportRef()));
        if(demand.base().present())parents.add(demand.base());
        if(diagnostic.present())parents.add(diagnostic);
        journal.bind(parse,R8StageJournal.Role.VALIDATION,"MODEL_SCOPE_CONTAINMENT",ref,List.copyOf(new LinkedHashSet<>(parents)),profileRefs);
        return new Result(status,ref,diagnostics);
    }

    private static final class Registry {
        final Set<String> codec=R8CodecRegistry.current().definitions().keySet();
        final Set<String> opcode=R8Product.current().opcodeIds();
        final Map<String,List<String>> serviceByOp=new TreeMap<>();
        final Set<String> services=new TreeSet<>();
        final Set<String> abi=new TreeSet<>();
        Registry(){
            for(Map<String,Object> row:R8Product.current().linesAsset("DP10_FinalServiceRegistry.jsonl")){
                String id=text(row,"service_id"),op=text(row,"op_id");
                if(!services.add(id))throw invalid("Duplicate service identity");
                serviceByOp.computeIfAbsent(op,k->new ArrayList<>()).add(id);
            }
            for(Map<String,Object> row:R8Product.current().linesAsset("DP09_FinalWireABIBindings.jsonl"))abi.add(text(row,"wire_abi_id"));
        }
    }
    private static Actual collect(R8SymbolCodec.Decoded decoded,R8SymbolJson.Node canonical,Registry registry,
            long cap,int depth,Runnable checkpoint){
        Map<String,Object> module=object(object(R8FormatCodec.wireValue(canonical)).get("module"));
        Extractor out=new Extractor(registry,cap,depth,checkpoint);
        List<String> root=out.entity(List.of(),"MODULE",text(module,"id"));
        for(Map<String,Object> type:records(module,"types")){
            List<String> owner=out.entity(root,"TYPE",text(type,"id"));
            out.add("TYPE_KIND",text(type,"kind"),owner,type);
            if("function_ref".equals(type.get("kind")))out.abi(object(type.get("definition")),owner,type);
        }
        for(Map<String,Object> constant:records(module,"constants")){
            List<String> owner=out.entity(root,"CONSTANT",text(constant,"id"));
            out.add("OPCODE","constant.declare",owner,constant);
            Map<String,Object> value=object(constant.get("value"));
            if("SYMBOL_ADDRESS".equals(value.get("kind")))out.add("OPCODE","constant.symbol_address",owner,constant);
            else if("PURE_EXPR".equals(value.get("kind")))for(Map<String,Object> n:records(object(value.get("expr")),"nodes"))
                out.op(n,out.entity(owner,"CONSTANT_NODE",text(n,"id")));
        }
        for(Map<String,Object> global:records(module,"globals")){
            List<String> owner=out.entity(root,"GLOBAL",text(global,"id"));
            out.add("OPCODE","global.declare",owner,global);
            if("SYMBOL_ADDRESS".equals(object(global.get("initializer")).get("kind")))out.add("OPCODE","constant.symbol_address",owner,global);
        }
        for(Map<String,Object> declaration:records(module,"imports")){
            List<String> owner=out.entity(root,"IMPORT",text(declaration,"id"));
            out.add("OPCODE","module.import",owner,declaration);
            out.abi(declaration,owner,declaration);
            Map<String,Object> signature=object(declaration.get("signature"));
            if(signature.get("signature") instanceof Map<?,?> s)out.abi(object(s),owner,declaration);
        }
        for(Map<String,Object> export:records(module,"exports"))
            out.add("OPCODE","module.export",out.entity(root,"EXPORT",text(export,"id")),export);
        for(Map<String,Object> dependency:records(module,"dependencies")){
            List<String> owner=out.entity(root,"DEPENDENCY",text(dependency,"id"));
            Map<String,Object> identity=object(dependency.get("identity"));
            for(Map<String,Object> symbol:records(identity,"expected_symbols")){
                Map<String,Object> signature=object(symbol.get("signature_or_type"));
                if(signature.get("signature") instanceof Map<?,?> s){
                    Map<String,Object> exact=object(s);
                    out.abi(exact,out.entity(owner,"SIGNATURE",text(exact,"id")),symbol);
                }
            }
        }
        for(Map<String,Object> function:records(module,"functions")){
            List<String> owner=out.entity(root,"FUNCTION",text(function,"id"));
            Map<String,Object> header=new LinkedHashMap<>(function);header.remove("blocks");header.remove("params");
            out.add("OPCODE","function.declare",owner,header);
            out.abi(function,owner,header);out.abi(object(function.get("signature")),owner,header);
            for(Map<String,Object> param:records(function,"params"))out.add("OPCODE","param.bind",out.entity(owner,"PARAMETER",text(param,"id")),param);
            for(Map<String,Object> block:records(function,"blocks")){
                List<String> blockOwner=out.entity(owner,"BLOCK",text(block,"id"));
                for(Map<String,Object> phi:records(block,"phis"))out.add("OPCODE","phi",out.entity(blockOwner,"PHI",text(phi,"id")),phi);
                for(Map<String,Object> n:records(block,"instructions"))out.op(n,out.entity(blockOwner,"INSTRUCTION",text(n,"id")));
                Map<String,Object> t=object(block.get("terminator"));out.op(t,out.entity(blockOwner,"TERMINATOR",text(t,"id")));
            }
        }
        Map<String,Object> metadata=object(module.get("metadata"));
        for(Map<String,Object> init:records(metadata,"initializers"))out.add("OPCODE","module.init",out.entity(root,"INITIALIZER",text(init,"id")),init);
        for(Map<String,Object> fini:records(metadata,"finalizers"))out.add("OPCODE","module.fini",out.entity(root,"FINALIZER",text(fini,"id")),fini);

        Set<Key> definitions=new TreeSet<>();
        ArrayDeque<R8SymbolCodec.Value> pending=new ArrayDeque<>();pending.add(decoded.root());
        while(!pending.isEmpty()){
            checkpoint.run();R8SymbolCodec.Value value=pending.removeLast();
            if(registry.codec.contains(value.definition()))definitions.add(key("CODEC",value.definition()));
            if(value instanceof R8SymbolCodec.RefValue ref)pending.add(ref.value());
            else if(value instanceof R8SymbolCodec.VariantValue variant)pending.add(variant.value());
            else if(value instanceof R8SymbolCodec.RecordValue record)for(var field:record.fields())pending.add(field.value());
            else if(value instanceof R8SymbolCodec.SequenceValue list)pending.addAll(list.values());
        }
        return new Actual(out.unique(),definitions,new TreeSet<>(strings(module.get("capabilities"))),out.ambiguous);
    }

    private static final class Extractor {
        final Registry registry;final long cap;final int depth;final Runnable checkpoint;
        final Map<List<String>,Map<Key,Set<String>>> observed=new LinkedHashMap<>();
        final Set<List<String>> seen=new HashSet<>(),ambiguous=new HashSet<>();
        final Map<List<String>,List<String>> namespaceOwners=new HashMap<>();
        Extractor(Registry registry,long cap,int depth,Runnable checkpoint){
            this.registry=registry;this.cap=cap;this.depth=depth;this.checkpoint=checkpoint;
        }
        List<String> entity(List<String> prior,String kind,String id){
            List<String> path=owner(prior,kind,id);
            if(!seen.add(path))ambiguous.add(path);
            if(Set.of("PHI","INSTRUCTION","TERMINATOR").contains(kind))namespace(path,"EXEC_NODE");
            if(Set.of("PARAMETER","PHI").contains(kind))namespace(path,"VALUE");
            return path;
        }
        void namespace(List<String> path,String namespace){
            if(path.size()<4||!"FUNCTION".equals(path.get(2)))return;
            List<String> key=new ArrayList<>(path.subList(0,4));key.add(namespace);key.add(path.get(path.size()-1));
            List<String> previous=namespaceOwners.putIfAbsent(List.copyOf(key),path);
            if(previous!=null){ambiguous.add(previous);ambiguous.add(path);}
        }
        void add(String kind,String id,List<String> owner,Map<String,Object> actual){
            checkpoint.run();Key key=key(kind,id);
            if(kind.equals("OPCODE")&&owner.size()>=2&&"INSTRUCTION".equals(owner.get(owner.size()-2))
                    &&actual.get("result_type") instanceof Map<?,?> option&&"SOME".equals(option.get("kind")))namespace(owner,"VALUE");
            if(kind.equals("OPCODE")&&!registry.opcode.contains(id)||kind.equals("ABI_ID")&&!registry.abi.contains(id)
                    ||kind.equals("SERVICE_ID")&&!registry.services.contains(id))throw invalid("Unregistered actual candidate use "+kind+"/"+id);
            String hash=Archive.sha256(Json.canonicalBytes(actual,cap,depth,checkpoint));
            observed.computeIfAbsent(owner,k->new TreeMap<>()).computeIfAbsent(key,k->new TreeSet<>()).add(hash);
        }
        void abi(Map<String,Object> record,List<String> owner,Map<String,Object> fragment){
            if(record.get("abi") instanceof String id)add("ABI_ID",id,owner,fragment);
        }
        void op(Map<String,Object> node,List<String> owner){
            String op=text(node,"op");add("OPCODE",op,owner,node);
            if(op.equals("service.call")){
                List<Object> operands=Json.array(node.get("operands"));
                Map<String,Object> service=object(operands.get(0));
                same("SERVICE",service.get("kind"),"Actual dispatcher service operand kind");
                String id=text(service,"id");
                if(id.equals("service.call"))throw invalid("Dispatcher is not a concrete service endpoint");
                add("SERVICE_ID","service.call",owner,node);add("SERVICE_ID",id,owner,node);
            }else{
                List<String> services=registry.serviceByOp.getOrDefault(op,List.of());
                if(services.size()>1)throw invalid("Ambiguous actual direct service opcode");
                if(!services.isEmpty()){
                    boolean vector=Set.of("vector.load","vector.store","vector.masked_load","vector.masked_store").contains(op);
                    if(!vector||"EXTERNAL".equals(object(node.get("attrs")).get("boundary_mode")))
                        add("SERVICE_ID",services.get(0),owner,node);
                }
            }
        }
        Set<Use> unique(){
            Set<Use> result=new LinkedHashSet<>();
            for(var entity:observed.entrySet())for(var key:entity.getValue().entrySet()){
                if(key.getValue().size()!=1)ambiguous.add(entity.getKey());
                for(String digest:key.getValue())result.add(new Use(key.getKey(),entity.getKey(),digest));
            }
            return result;
        }
    }

    private static boolean isPrefix(List<String> prefix,List<String> whole){return prefix.size()<=whole.size()&&whole.subList(0,prefix.size()).equals(prefix);}
    private static List<String> owner(List<String> prior,String kind,String id){
        List<String> result=new ArrayList<>(prior);result.add(kind);result.add(id);return List.copyOf(result);
    }
    private static Key key(String namespace,String id){return new Key(namespace,id,"FULL");}
    private static List<Object> wires(Set<Key> keys){return keys.stream().sorted().map(Key::wire).map(x->(Object)x).toList();}
    private static List<Map<String,Object>> records(Map<String,Object> m,String k){
        Object value=m.get(k);return value==null?List.of():Json.array(value).stream().map(Json::object).toList();
    }
    private static List<String> strings(Object v){return Json.array(v).stream().map(Json::text).toList();}
    private static Map<String,Object> object(Object v){return Json.object(v);}
    private static String text(Map<String,Object> m,String k){return Json.text(m.get(k));}
    private static AicException invalid(String reason){return new AicException("E_SCHEMA",reason);}
    private static void same(Object expected,Object actual,String reason){if(!Objects.equals(expected,actual))throw invalid(reason+" differs");}
}
