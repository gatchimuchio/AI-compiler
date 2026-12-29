package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8RequestCapabilities.Catalog;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/** Trusted DP02 semantic demand producer. Documentation roots never confer authority. */
final class R8SemanticDemand {
    private static final String REQUEST="DP02_FinalRequestEnvelope.schema.json",MODEL="DP03_FinalModelContracts.schema.json";
    enum Phase { INTAKE,GENERATE,EDIT,REPAIR }
    enum ObligationKind { PRIMARY_GOAL,CLAUSE,SYSTEM }
    enum Status { READY,BLOCKED,REJECTED }
    enum Disposition { EXACT_NEEDS,ALTERNATIVES,PREDICATE_ONLY,UNRESOLVED,CONFLICT,EXCLUDED }
    enum Use { DOCUMENT_ONLY,ALLOWED_USE }
    enum Selector { OPCODE_SET,TYPE_KIND_SET,RECORD_SET,SERVICE_SET,ABI_SCOPE,TARGET,FEATURE,CODEC_FIELD_BRANCH,CODEC_EMPTY_LIST,RULE_APPLICABILITY }
    record Key(String namespace,String definitionId,String branchId) implements Comparable<Key>{
        Key{required(namespace);required(definitionId);required(branchId);}
        Map<String,Object> wire(){return Json.obj("namespace",namespace,"definition_id",definitionId,"branch_id",branchId);}
        static Key read(Object value){Map<String,Object> m=Json.object(value);return new Key(text(m,"namespace"),text(m,"definition_id"),text(m,"branch_id"));}
        @Override public int compareTo(Key k){int n=namespace.compareTo(k.namespace);if(n!=0)return n;n=definitionId.compareTo(k.definitionId);return n!=0?n:branchId.compareTo(k.branchId);}
    }
    record Attempt(R8EvidenceStore.RunIdentity run,String attemptId,Phase phase,String operationId){
        Attempt{Objects.requireNonNull(run);required(attemptId);Objects.requireNonNull(phase);required(operationId);}
        Map<String,Object> wire(){return Json.obj("identity",run.wire(),"attempt_id",attemptId,"phase",phase.name(),"operation_id",operationId);}
    }
    record Obligation(ObligationKind kind,String id) implements Comparable<Obligation>{
        Obligation{Objects.requireNonNull(kind);required(id);if(kind==ObligationKind.PRIMARY_GOAL&&!id.equals("PRIMARY_GOAL"))throw invalid("Invalid primary-goal identity");}
        @Override public int compareTo(Obligation o){int n=kind.compareTo(o.kind);return n!=0?n:id.compareTo(o.id);}
    }
    record Root(Key key,Obligation obligation,ContentRef basis,String reasonKind,Use use,String reason){
        Root{Objects.requireNonNull(key);Objects.requireNonNull(obligation);Objects.requireNonNull(basis);required(reasonKind);Objects.requireNonNull(use);required(reason);}
        Map<String,Object> wire(){return Json.obj("root_key",key.wire(),"obligation_kind",obligation.kind().name(),"obligation_id",obligation.id(),"basis_ref",basis.wire(),"reason_kind",reasonKind,"use_disposition",use.name(),"reason",reason);}
    }
    record Coverage(Obligation obligation,boolean required,ContentRef source,Disposition disposition,List<Key> keys,String reason){
        Coverage{Objects.requireNonNull(obligation);Objects.requireNonNull(source);Objects.requireNonNull(disposition);keys=List.copyOf(keys);R8SemanticDemand.required(reason);}
        Map<String,Object> wire(){return Json.obj("obligation_kind",obligation.kind().name(),"obligation_id",obligation.id(),"required",required,"source_ref",source.wire(),"disposition",disposition.name(),"root_keys",keys.stream().map(Key::wire).toList(),"reason",reason);}
    }
    record Branch(Selector selector,Key key,boolean known,List<String> values,List<ContentRef> sources,String reason){
        Branch{Objects.requireNonNull(selector);Objects.requireNonNull(key);values=List.copyOf(values);sources=List.copyOf(sources);required(reason);if(!known&&!values.isEmpty()||sources.isEmpty())throw invalid("Invalid branch fact evidence");}
        Map<String,Object> wire(Attempt attempt){return Json.obj("schema","AIC.ScopeBranchFact/1","identity",attempt.wire(),"selector_kind",selector.name(),"selector_key",key.wire(),"state",known?"KNOWN":"UNKNOWN","values",values,"source_refs",sources.stream().map(ContentRef::wire).toList(),"reason",reason);}
    }
    /** Actual validated demand, not a model response or output capability grant. */
    record Demand(Attempt attempt,ContentRef raw,ContentRef intent,ContentRef scope,ContentRef catalog,ContentRef base,ContentRef edit,ContentRef repair,
                  List<Root> roots,List<Coverage> coverage,List<Key> allowed,List<Branch> branches,Status status,List<String> diagnostics){
        Demand{roots=List.copyOf(roots);coverage=List.copyOf(coverage);allowed=List.copyOf(allowed);branches=List.copyOf(branches);diagnostics=List.copyOf(diagnostics);}
        Map<String,Object> wire(List<ContentRef> factRefs){
            if(factRefs.size()!=branches.size()||factRefs.stream().anyMatch(r->!r.present()))throw invalid("Actual branch fact occurrence missing");
            return Json.obj("schema","AIC.ScopeRootProof/1","identity",attempt.wire(),"raw_request_ref",raw.wire(),"intent_plan_ref",intent.wire(),"scope_binding_ref",scope.wire(),"catalog_ref",catalog.wire(),
                    "original_base_ref",base.wire(),"edit_contract_ref",edit.wire(),"repair_cause_ref",repair.wire(),"roots",roots.stream().map(Root::wire).toList(),"coverage",coverage.stream().map(Coverage::wire).toList(),
                    "allowed_use_keys",allowed.stream().map(Key::wire).toList(),"status",status.name(),"branch_fact_refs",factRefs.stream().map(ContentRef::wire).toList());
        }
    }
    record Published(ContentRef rootProof,List<ContentRef> branchFacts,Demand demand){Published{branchFacts=List.copyOf(branchFacts);}}
    private record Claim(Map<String,Object> original,boolean applies,boolean available){}
    private record Original(Obligation id,boolean required,boolean applies,boolean requiredHere,String kind,Map<String,Object> meaning,ContentRef source,List<Claim> claims,String actionDisposition){}
    private final R8EvidenceStore store;private final Index index;
    private final Map<Demand,R8RequestScope.Matched> derived=new IdentityHashMap<>();

    R8SemanticDemand(R8EvidenceStore store){this.store=Objects.requireNonNull(store);index=new Index();}
    private static AicException invalid(String s){return new AicException("E_SCHEMA",s);}
    private static AicException unsupported(String s){return new AicException("E_CAPABILITY_UNSUPPORTED",s);}
    private static void required(String s){if(s==null||s.isBlank())throw invalid("Empty trusted demand identity");}
    private static void same(Object a,Object b,String name){if(!Objects.equals(a,b))throw invalid(name+" differs from actual admitted source");}
    private static String text(Map<String,Object> m,String key){return Json.text(m.get(key));}
    private static Map<String,Object> object(Object x){return Json.object(x);}
    private static List<Map<String,Object>> objects(Object x){return Json.array(x).stream().map(Json::object).toList();}
    private static List<String> strings(Object x){return Json.array(x).stream().map(Json::text).toList();}
    private static ContentRef absent(String why){return ContentRef.notCreated(why);}
    private void present(ContentRef ref){if(ref==null||!ref.present())throw invalid("Required actual demand source unavailable");store.verifyPresent(ref);}
    private Map<String,Object> actual(ContentRef ref,String schema,String def){present(ref);Map<String,Object> value=store.readJson(ref);R8Schema.ofAsset(schema).validate(def,value);return value;}
    private static ContentRef ref(Map<String,Object> m,String key){return ContentRef.read(m.get(key));}
    private ContentRef optional(Object value){Map<String,Object> m=object(value);if("KNOWN".equals(m.get("state"))){ContentRef r=ContentRef.read(m.get("value"));present(r);return r;}return null;}
    private static ContentRef orAbsent(ContentRef r,String reason){return r==null?absent(reason):r;}
    private static Key full(String ns,String id){return new Key(ns,id,"FULL");}

    private static final class Index {
        final R8Product product=R8Product.current();final Map<Key,Map<String,Object>> atoms=new TreeMap<>();
        final Map<String,Map<String,Object>> opcodes=new TreeMap<>(),types=new TreeMap<>(),services=new TreeMap<>(),abis=new TreeMap<>();
        final Map<String,Set<String>> servicesForOp=new TreeMap<>();
        Index(){
            for(Map<String,Object> row:product.linesAsset("DP03_FinalScopedAtomRegistry.jsonl")){
                Key k=Key.read(row.get("public_key"));if(atoms.putIfAbsent(k,row)!=null)throw invalid("Frozen semantic atom identity duplicated");
            }
            indexRows(product.linesAsset("OpcodeSchema.normalized.jsonl"),"op_id",opcodes);
            indexRows(product.linesAsset("TypeSchema.concrete.jsonl"),"kind",types);
            indexRows(product.linesAsset("DP10_FinalServiceRegistry.jsonl"),"service_id",services);
            indexRows(product.linesAsset("DP09_FinalWireABIBindings.jsonl"),"wire_abi_id",abis);
            same(product.opcodeIds(),opcodes.keySet(),"Adopted opcode population");same(349,opcodes.size(),"Opcode population");same(20,types.size(),"Type population");same(59,services.size(),"Service population");same(9,abis.size(),"ABI population");
            for(String op:opcodes.keySet())require(full("OPCODE",op));for(String t:types.keySet())require(full("TYPE_KIND",t));for(String s:services.keySet())require(full("SERVICE_ID",s));for(String a:abis.keySet())require(full("ABI_ID",a));
            for(var e:services.entrySet())servicesForOp.computeIfAbsent(text(e.getValue(),"op_id"),k->new TreeSet<>()).add(e.getKey());
        }
        private static void indexRows(List<Map<String,Object>> rows,String id,Map<String,Map<String,Object>> out){for(Map<String,Object> row:rows)if(out.putIfAbsent(text(row,id),row)!=null)throw invalid("Duplicate frozen catalog ID");}
        Key require(Key k){if(!atoms.containsKey(k))throw invalid("Registered scope atom absent: "+k);return k;}
        Key named(String namespace,String id){List<Key> matches=atoms.keySet().stream().filter(k->k.namespace().equals(namespace)&&k.definitionId().equals(id)).toList();if(matches.size()!=1)throw invalid("Missing or ambiguous frozen semantic atom: "+namespace+"/"+id);return matches.get(0);}
        Set<Key> members(String kind,String id){
            TreeSet<Key> out=new TreeSet<>();switch(kind){
                case "OPCODE"->{if(!opcodes.containsKey(id))throw unsupported("Unknown opcode claim: "+id);out.add(require(full(kind,id)));}
                case "TYPE_KIND"->{if(!types.containsKey(id))throw unsupported("Unknown type claim: "+id);out.add(require(full(kind,id)));}
                case "SERVICE_ID"->{Map<String,Object> row=services.get(id);if(row==null)throw unsupported("Unknown service claim: "+id);out.add(require(full(kind,id)));out.add(require(full("OPCODE",text(row,"op_id"))));}
                case "ABI_ID"->{if(!abis.containsKey(id))throw unsupported("Unknown ABI claim: "+id);out.add(require(full(kind,id)));}
                case "CAPABILITY_ID"->{R8Product.Capability c=product.capabilities().get(id);if(c==null)throw unsupported("Unknown capability claim: "+id);if(c.typeKind()!=null)out.add(require(full("TYPE_KIND",c.typeKind())));else for(String op:c.opcodes())out.add(require(full("OPCODE",op)));}
                default->throw unsupported("Unknown capability claim domain: "+kind);
            }return out;
        }
    }
    private Catalog catalog(ContentRef ref,R8Product.Target target,Map<String,Object> targetProfile){
        return R8RequestCapabilities.validateIndex(store,ref,target,targetProfile);
    }

    /** Build actual root demand from an independently matched scope and its retained plan. */
    Demand derive(R8RequestScope.Matched matched,Attempt attempt,ContentRef catalogRef,ContentRef untrustedCandidate,ContentRef repairPlan,R8Budget budget){
        return derive(matched,attempt,catalogRef,untrustedCandidate,repairPlan,budget,null);
    }
    Demand derive(R8RequestScope.Matched matched,Attempt attempt,ContentRef catalogRef,ContentRef untrustedCandidate,ContentRef repairPlan,R8Budget budget,R8IntentPlanner.Plan actualPlan){
        Objects.requireNonNull(matched);Objects.requireNonNull(attempt);same(store.identity(),attempt.run(),"Demand run identity");matched.requireCurrent(store);
        R8Policy.Grant grant=matched.grant();same(grant.taskId(),attempt.run().taskId(),"Grant task");same(grant.revision(),attempt.run().revision(),"Grant revision");
        grant.require(switch(attempt.phase()){case INTAKE->R8Policy.Action.MODEL_INTAKE;case GENERATE->R8Policy.Action.MODEL_GENERATE;case EDIT->R8Policy.Action.MODEL_EDIT;case REPAIR->R8Policy.Action.MODEL_REPAIR;});
        boolean intake=attempt.phase()==Phase.INTAKE;same(intake?R8RequestScope.Phase.RAW_INTAKE:R8RequestScope.Phase.CONFIRMED_OPERATION,matched.phase(),"Trusted scope phase");
        ContentRef raw=matched.rawRef(),context=matched.contextRef(),scope=matched.recordRef(),acquisition=matched.acquisitionRef();present(raw);present(scope);present(acquisition);
        Map<String,Object> scoped=actual(scope,REQUEST,"ScopeBindingRecord");same("MATCHED",scoped.get("state"),"Actual scope admission");same(raw,ref(scoped,"raw_ref"),"Scope raw source");
        Collector result=new Collector();
        if(intake){
            if(actualPlan!=null||matched.requestRef()!=null||matched.planRef()!=null||repairPlan!=null&&repairPlan.present()||untrustedCandidate!=null&&untrustedCandidate.present())throw invalid("INTAKE cannot derive authority from a candidate or prior confirmed plan");
            Map<String,Object> targetProfile="KNOWN".equals(object(scoped.get("target_profile")).get("state"))?object(object(scoped.get("target_profile")).get("value")):null;
            Catalog catalog=catalog(catalogRef,grant.target(),targetProfile);
            result.root(index.named("CoreContracts.concrete.jsonl","D04-FORMAT"),system("INTAKE_DISCOVERY"),catalog.ref(),"FORMAT_RECORD",Use.DOCUMENT_ONLY,"Registered format discovery conditions for the actual intake context");
            matched.requireCurrent(store);
            return retain(new Demand(attempt,raw,absent("INTAKE has no confirmed IntentPlan"),scope,catalogRef,absent("INTAKE base semantics not yet admitted"),absent("INTAKE has no confirmed edit contract"),absent("INTAKE not a repair"),result.roots(),List.of(),List.of(),List.of(),Status.READY,List.of()),matched);
        }
        ContentRef request=matched.requestRef(),plan=matched.planRef();Map<String,Object> envelope=actual(request,REQUEST,"RequestEnvelope"), intent=actual(plan,REQUEST,"IntentPlan");
        validateIdentity(attempt.run(),envelope);validateIdentity(attempt.run(),intent);same(raw,ref(envelope,"original_request"),"Request original raw source");same(request,ref(intent,"request_ref"),"Intent original request");
        same(request,optional(scoped.get("request_ref")),"Actual accepted scope request");same(ref(envelope,"authorization"),ref(intent,"authorization_ref"),"Intent authorization");
        for(String k:List.of("target_profile","format_profile","semantic_profile","resource_profile","verification","operation","capability_claims","required_effects_ref"))same(envelope.get(k),intent.get(k),"Confirmed intent "+k);
        ContentRef clauseRef=ref(intent,"clause_map_ref"),graphRef=ref(intent,"operation_graph_ref");Map<String,Object> clauseMap=actual(clauseRef,REQUEST,"ClauseMap"),graph=actual(graphRef,REQUEST,"IntentOperationGraph");
        if(actualPlan!=null){same(request,actualPlan.requestEnvelope(),"Actual planning occurrence request");same(plan,actualPlan.intentPlan(),"Actual planning occurrence intent");same(clauseRef,actualPlan.clauseMap(),"Actual planning occurrence clauses");same(graphRef,actualPlan.operationGraph(),"Actual planning occurrence graph");}
        validateIdentity(attempt.run(),clauseMap);validateIdentity(attempt.run(),graph);same(raw,ref(clauseMap,"original_request"),"ClauseMap original raw");same(request,ref(graph,"request_ref"),"OperationGraph original request");same(clauseRef,ref(graph,"clause_map_ref"),"OperationGraph confirmed ClauseMap");
        for(String k:List.of("subject","goal","clauses"))same(envelope.get(k),clauseMap.get(k),"Exact confirmed "+k);same(context,optional(clauseMap.get("context_ref")),"Confirmed context");
        if(context==null)same("NOT_APPLICABLE",object(clauseMap.get("context_ref")).get("state"),"Explicitly absent context");
        Map<String,Object> targetProfile=object(envelope.get("target_profile"));if(grant.target()==null)throw invalid("Confirmed operation lacks actual target authority");same(grant.target().id,targetProfile.get("id"),"Confirmed target grant");
        Catalog catalog=catalog(catalogRef,grant.target(),targetProfile);Map<String,Map<String,Object>> graphOperations=uniqueBy(objects(graph.get("operations")),"operation_id");
        ContentRef base=optional(envelope.get("base_symbol")),edit=optional(envelope.get("edit_contract"));if((base==null)!=(edit==null))throw invalid("Original base and edit authority differ");
        Map<String,Object> editContract=null;if(edit!=null){editContract=actual(edit,"DP17_EditContract.candidate.schema.json","EditContract");same(base,ref(editContract,"base_symbol"),"Exact original edit target");same(ref(envelope,"authorization"),ref(editContract,"authorization_ref"),"Actual edit authorization");}
        Map<String,Object> repair=checkAttempt(attempt,envelope,intent,graphOperations,request,base,edit,repairPlan,budget,grant,result);
        Map<String,Object> selected=selectedModelOperation(attempt,envelope,graphOperations,repair);
        if(!"READY_FOR_AUTHORIZATION".equals(selected.get("disposition")))result.problem("REJECTED".equals(selected.get("disposition"))?Status.REJECTED:Status.BLOCKED,"Selected original model operation is nonready");
        List<Original> obligations=obligations(envelope,intent,clauseMap,graphOperations,selected,raw,context,request,clauseRef,grant.target());
        validateMeaning(object(envelope.get("subject")),raw,context,clauseRef);validateProposals(untrustedCandidate,obligations,raw,context,catalog,result);
        Set<ContentRef> sources=new LinkedHashSet<>(distinct(raw,acquisition,context,request,clauseRef,plan,graphRef,scope,catalogRef,base,edit,repairPlan));
        Set<String> effects=admittedServices(grant,attempt,request,graphOperations,selected,actualPlan,result,sources);
        List<ContentRef> actualSources=List.copyOf(sources);
        seedSystem(result,request,catalog,effects,grant.target(),actualPlan);
        Set<Key> compatible=compatible(catalog,grant.target(),effects);
        for(Original original:obligations)resolveObligation(result,original,catalog,grant.target(),effects,compatible);
        // An unbound technical type variable does not let the planner drop compatible type constructors.
        for(Key key:compatible)if(key.namespace().equals("TYPE_KIND"))result.root(key,system("TYPE_DOMAIN"),plan,"TYPE_DOMAIN",Use.ALLOWED_USE,"Actual confirmed plan does not close every type variable; retain compatible type constructors");
        if(base!=null)includeBase(result,base,edit,editContract,repairPlan,repair,grant.target());
        if(repair!=null)includeRepair(result,repairPlan,repair);
        result.finalizeUses();
        List<Branch> branches=branchFacts(result,attempt,actualSources,grant.target(),effects);
        matched.requireCurrent(store);
        return retain(new Demand(attempt,raw,plan,scope,catalogRef,orAbsent(base,"No original editing base"),orAbsent(edit,"No original edit contract"),orAbsent(repairPlan,"No repair cause"),result.roots(),result.coverage(),result.allowed(),branches,result.status,List.copyOf(result.diagnostics)),matched);
    }
    private synchronized Demand retain(Demand demand,R8RequestScope.Matched matched){derived.put(demand,matched);return demand;}
    private static void validateIdentity(R8EvidenceStore.RunIdentity id,Map<String,Object> value){same(id.taskId(),value.get("task_id"),"Demand source task");same(Long.toString(id.revision()),value.get("request_revision"),"Demand source revision");}
    private static Map<String,Map<String,Object>> uniqueBy(List<Map<String,Object>> values,String key){Map<String,Map<String,Object>> m=new LinkedHashMap<>();for(Map<String,Object> item:values)if(m.putIfAbsent(text(item,key),item)!=null)throw invalid("Duplicate actual "+key);return m;}
    private static List<ContentRef> distinct(ContentRef... refs){Set<ContentRef> out=new LinkedHashSet<>();for(ContentRef r:refs)if(r!=null&&r.present())out.add(r);return List.copyOf(out);}
    private static Obligation system(String id){return new Obligation(ObligationKind.SYSTEM,id);}
    private Map<String,Object> checkAttempt(Attempt a,Map<String,Object> envelope,Map<String,Object> plan,Map<String,Map<String,Object>> graph,ContentRef request,ContentRef base,ContentRef edit,
                                            ContentRef repairRef,R8Budget budget,R8Policy.Grant grant,Collector result){
        Map<String,Object> operation=graph.get(a.operationId());String kind="MODEL_"+a.phase().name();
        if(a.phase()!=Phase.REPAIR){
            same(a.phase().name(),envelope.get("operation"),"Confirmed model phase");if(operation==null)throw invalid("Actual phase operation absent from admitted graph");same(kind,operation.get("operation_kind"),"Actual phase operation kind");
            if(!"READY_FOR_AUTHORIZATION".equals(operation.get("disposition")))result.problem(Status.BLOCKED,"Actual model operation has unresolved semantic prerequisites");
            if(repairRef!=null&&repairRef.present())throw invalid("Nonrepair attempt carries repair cause");return null;
        }
        if(operation!=null&&!kind.equals(operation.get("operation_kind")))throw invalid("Repair operation identity aliases another graph operation");
        if(operation!=null&&!"READY_FOR_AUTHORIZATION".equals(operation.get("disposition")))result.problem(Status.BLOCKED,"Repair graph operation is not admitted");
        Map<String,Object> repair=actual(repairRef,MODEL,"RepairPlan");same(a.run().wire(),repair.get("run_identity"),"Repair original run");same(a.attemptId(),repair.get("current_attempt_id"),"Repair new attempt");same(request,ref(repair,"request_ref"),"Repair original request");same(envelope.get("operation"),repair.get("source_request_operation"),"Repair original operation");
        same(ref(envelope,"authorization"),ref(repair,"authorization_ref"),"Repair original authorization");sameOptionalContent(base,ref(repair,"original_base_ref"),"Repair original base");sameOptionalContent(edit,ref(repair,"original_edit_contract_ref"),"Repair original edit contract");
        for(String name:List.of("failure_diagnostic_ref","repair_permission_ref","remaining_budget_ref","permitted_repair_scope_ref"))present(ref(repair,name));
        if(budget==null||budget.profile()!=grant.profile()||budget.remaining("model_logical_attempts")<=0||budget.remainingRunWallMs()<=0)result.problem(Status.BLOCKED,"Actual repair attempt budget unavailable");
        if("UNPARSEABLE_BASE".equals(repair.get("base_class")))result.problem(Status.BLOCKED,"Original repair base has no unique structural identity");
        if("AUTHORIZED_AUTOMATIC_FOLLOWUP".equals(repair.get("authorization_mode"))&&"PRESERVATION_MISMATCH".equals(repair.get("failure_class")))result.problem(Status.REJECTED,"Automatic repair cannot broaden original preservation permission");
        if("KNOWN_PRIOR_ATTEMPT".equals(repair.get("trigger_kind"))&&!"KNOWN".equals(object(repair.get("failed_attempt_id")).get("state")))result.problem(Status.BLOCKED,"Known prior repair cause lacks actual failed attempt identity");
        if("KNOWN".equals(object(repair.get("failed_attempt_id")).get("state"))&&a.attemptId().equals(object(repair.get("failed_attempt_id")).get("value")))throw invalid("Repair attempt aliases failed attempt");
        return repair;
    }
    private void sameOptionalContent(ContentRef actual,ContentRef expected,String reason){if(actual!=null){present(expected);same(actual,expected,reason);}else if(expected.present()||expected.availability()!=R8EvidenceStore.Availability.NOT_CREATED)throw invalid(reason+" unavailable or substituted");}

    /** A separately authorized repair follow-up inherits the actual original model operation scope. */
    private Map<String,Object> selectedModelOperation(Attempt attempt,Map<String,Object> envelope,Map<String,Map<String,Object>> graph,Map<String,Object> repair){
        Map<String,Object> selected=graph.get(attempt.operationId());if(selected!=null)return selected;
        if(attempt.phase()!=Phase.REPAIR||repair==null)throw invalid("Selected actual model operation is absent");
        String originalKind="MODEL_"+text(envelope,"operation");List<Map<String,Object>> originals=graph.values().stream().filter(n->originalKind.equals(n.get("operation_kind"))&&!"NOT_APPLICABLE".equals(n.get("disposition"))).toList();
        if(originals.size()!=1)throw invalid("Repair has no unique original model operation scope");return originals.get(0);
    }
    private List<Original> obligations(Map<String,Object> envelope,Map<String,Object> plan,Map<String,Object> clauseMap,Map<String,Map<String,Object>> graph,Map<String,Object> selected,
                                       ContentRef raw,ContentRef context,ContentRef request,ContentRef clauseRef,R8Product.Target target){
        Map<String,Map<String,Object>> clauses=uniqueBy(objects(clauseMap.get("clauses")),"clause_id"),actions=uniqueBy(objects(plan.get("clause_actions")),"clause_id");same(clauses.keySet(),actions.keySet(),"Confirmed clause-action population");
        String selectedId=text(selected,"operation_id");Set<String> selectedRequired=Set.copyOf(strings(selected.get("required_clause_ids")));if(!clauses.keySet().containsAll(selectedRequired))throw invalid("Selected model operation references absent clause");
        boolean primary=Boolean.TRUE.equals(selected.get("requires_primary_goal"));Map<String,List<Claim>> claims=new HashMap<>();Set<String> claimIds=new HashSet<>();
        for(Map<String,Object> claim:objects(envelope.get("capability_claims"))){
            String clause=text(claim,"clause_id");if(!clauses.containsKey(clause)||!claimIds.add(text(claim,"claim_id")))throw invalid("Unknown or duplicate confirmed capability-claim identity");
            boolean available=true;try{R8RequestCapabilities.checkDeclaredCapability(store,ref(claim,"catalog_ref"),text(claim,"catalog_kind"),text(claim,"catalog_id"),target);}catch(AicException e){if(!"E_CAPABILITY_UNSUPPORTED".equals(e.code()))throw e;available=false;}ContentRef source=ref(claim,"source_ref");present(source);
            Map<String,Object> c=clauses.get(clause),m=object(c.get("meaning"));ContentRef span=meaningSource(m,raw,context,clauseRef);
            ContentRef evidence=meaningEvidence(m);if(!distinct(raw,context,clauseRef,request,span,evidence).contains(source))throw invalid("Capability claim lacks actual confirmed clause source");
            Set<String> affected=Set.copyOf(strings(claim.get("affected_operation_ids")));if(!graph.keySet().containsAll(affected)||!Set.copyOf(strings(actions.get(clause).get("affected_operation_ids"))).containsAll(affected))throw invalid("Confirmed capability claim operation scope differs");
            claims.computeIfAbsent(clause,k->new ArrayList<>()).add(new Claim(claim,affected.contains(selectedId),available));
        }
        List<Original> result=new ArrayList<>();Map<String,Object> goal=object(envelope.get("goal"));ContentRef goalSource=meaningSource(goal,raw,context,clauseRef);
        // A clause ID literally PRIMARY_GOAL remains a distinct CLAUSE obligation.
        List<Claim> goalClaims=new ArrayList<>();for(var e:clauses.entrySet())if("GOAL".equals(e.getValue().get("kind"))&&goal.equals(e.getValue().get("meaning")))goalClaims.addAll(claims.getOrDefault(e.getKey(),List.of()));
        result.add(new Original(new Obligation(ObligationKind.PRIMARY_GOAL,"PRIMARY_GOAL"),true,primary,primary,"GOAL",goal,goalSource,List.copyOf(goalClaims),text(selected,"disposition")));
        for(var e:clauses.entrySet()){
            String id=e.getKey();Map<String,Object> c=e.getValue(),action=actions.get(id),m=object(c.get("meaning"));same(c.get("required"),action.get("required"),"Confirmed required clause state");same(m.get("resolution"),action.get("resolution"),"Confirmed clause resolution");same(c.get("condition"),action.get("condition"),"Confirmed clause condition");
            List<Claim> clauseClaims=claims.getOrDefault(id,List.of());Set<String> actualIds=new HashSet<>();for(Claim claim:clauseClaims)actualIds.add(text(claim.original(),"claim_id"));same(Set.copyOf(strings(action.get("capability_claim_ids"))),actualIds,"Confirmed clause capability bindings");
            Set<String> affected=Set.copyOf(strings(action.get("affected_operation_ids")));if(!graph.keySet().containsAll(affected))throw invalid("Clause action has unknown operation identity");
            boolean requiredHere=selectedRequired.contains(id),applies=requiredHere||affected.contains(selectedId);
            ContentRef source=meaningSource(m,raw,context,clauseRef);result.add(new Original(new Obligation(ObligationKind.CLAUSE,id),Boolean.TRUE.equals(c.get("required")),applies,requiredHere,text(c,"kind"),m,source,List.copyOf(clauseClaims),text(action,"disposition")));
        }return List.copyOf(result);
    }
    private void validateMeaning(Map<String,Object> meaning,ContentRef raw,ContentRef context,ContentRef clauseMap){meaningSource(meaning,raw,context,clauseMap);}
    private ContentRef meaningEvidence(Map<String,Object> meaning){return optional(meaning.get("evidence"));}
    private ContentRef meaningSource(Map<String,Object> meaning,ContentRef raw,ContentRef context,ContentRef clauseMap){
        Map<String,Object> span=object(meaning.get("span"));ContentRef evidence=meaningEvidence(meaning);
        if("KNOWN".equals(span.get("state"))){Map<String,Object> s=object(span.get("value"));ContentRef source=ref(s,"source_ref");if(!distinct(raw,context,evidence,clauseMap).contains(source))throw invalid("Meaning span points outside actual admitted source evidence");spanText(s);return source;}
        if("EXPLICIT".equals(meaning.get("provenance")))throw invalid("Explicit meaning lacks actual source span");return evidence!=null?evidence:clauseMap;
    }
    private String spanText(Map<String,Object> span){ContentRef source=ref(span,"source_ref");present(source);byte[] bytes=store.readVerified(source);long start=R8Budget.unsigned(span.get("start_byte")),end=R8Budget.unsigned(span.get("end_byte"));
        if(start>end||end>bytes.length)throw invalid("Meaning source span outside actual bytes");
        try{return java.nio.charset.StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes,Math.toIntExact(start),Math.toIntExact(end-start))).toString();}catch(java.nio.charset.CharacterCodingException e){throw invalid("Meaning source span is not an exact UTF-8 boundary");}
    }
    private void validateProposals(ContentRef untrusted,List<Original> obligations,ContentRef raw,ContentRef context,Catalog catalog,Collector result){
        if(untrusted==null||!untrusted.present())return;Map<String,Object> candidate=actual(untrusted,MODEL,"IntakeCandidate");
        Map<Obligation,Original> actual=new HashMap<>();for(Original o:obligations)actual.put(o.id(),o);Set<String> needs=new HashSet<>();
        for(Map<String,Object> need:objects(candidate.get("semantic_needs"))){
            String id=text(need,"need_id");if(!needs.add(id))throw invalid("Duplicate intake semantic-need proposal");
            Obligation obligation=new Obligation(ObligationKind.valueOf(text(need,"obligation_kind")),text(need,"obligation_id"));Original source=actual.get(obligation);
            ContentRef r=ref(need,"source_ref");if(source==null||!distinct(raw,context,source.source(),meaningEvidence(source.meaning())).contains(r)){result.diagnostics.add("Untrusted need proposal has no matching confirmed source: "+id);continue;}
            Map<String,Object> span=object(need.get("source_span"));if("KNOWN".equals(span.get("state"))){Map<String,Object> s=object(span.get("value"));same(r,ref(s,"source_ref"),"Untrusted proposal actual source span");spanText(s);}
            for(String claimed:strings(need.get("catalog_ids")))try{index.members(text(need,"catalog_kind"),claimed);}catch(AicException e){result.diagnostics.add("Untrusted need proposes an unavailable catalog identity: "+id+"/"+claimed);}
            // A proposed operation/type/service never becomes an admitted root here. Exact source and accepted plan decide independently.
        }
    }
    private Set<String> admittedServices(R8Policy.Grant grant,Attempt attempt,ContentRef request,Map<String,Map<String,Object>> graph,
                                         Map<String,Object> selected,R8IntentPlanner.Plan actualPlan,Collector result,Set<ContentRef> sources){
        String modelId=text(selected,"operation_id");ContentRef selectedScope=optional(selected.get("required_effects_ref"));
        Map<String,R8IntentPlanner.EffectAdmission> admissions=actualPlan==null?Map.of():actualPlan.effectAdmissions();
        R8IntentPlanner.EffectAdmission modelProof=admissions.get(modelId);
        if(selectedScope!=null&&modelProof==null){result.effectProofUnavailable=true;result.problem(Status.BLOCKED,"Actual selected service declaration proof unavailable");return Set.of();}
        if(selectedScope==null)return Set.of();
        Set<String> out=new TreeSet<>();for(var occurrence:admissions.entrySet()){
            String operation=occurrence.getKey();R8IntentPlanner.EffectAdmission proof=occurrence.getValue();Map<String,Object> node=graph.get(operation);
            if(node==null)throw invalid("Actual effect admission aliases an absent graph operation");
            boolean declaration=operation.equals(modelId),nativeScope=Set.of("EXECUTE","VERIFY").contains(node.get("operation_kind"));
            if(!"READY_FOR_AUTHORIZATION".equals(node.get("disposition"))||!declaration&&!nativeScope)continue;
            if(!declaration&&!dependsOn(graph,operation,modelId))continue;
            ContentRef declaredScope=optional(node.get("required_effects_ref"));if(!selectedScope.equals(declaredScope))continue;
            same(attempt.run(),proof.identity(),"Actual effect admission run");same(request,proof.requestRef(),"Actual effect admission request");same(operation,proof.operationId(),"Actual effect admission operation");
            same(declaredScope,proof.scope(),"Actual effect admission scope");same(declaration,proof.declaration(),"Actual effect declaration role");present(proof.scope());present(proof.evidence());
            if(!graph.keySet().containsAll(proof.grantOperationIds())||!proof.grantOperationIds().contains(operation))throw invalid("Actual effect admission grant scope differs from admitted graph");
            Set<String> requiredIds=new HashSet<>(proof.effects());if(!declaration)requiredIds.retainAll(modelProof.effects());
            out.addAll(permittedServices(grant,proof,requiredIds,result));sources.add(proof.scope());sources.add(proof.evidence());
        }return Set.copyOf(out);
    }
    private Set<String> permittedServices(R8Policy.Grant grant,R8IntentPlanner.EffectAdmission proof,Set<String> requiredIds,Collector result){
        Set<String> matched=new HashSet<>(),out=new TreeSet<>();for(R8Policy.EffectPermit permit:grant.effectPermits()){
            if(permit.maxUses()<=0||!requiredIds.contains(permit.effectId())||Collections.disjoint(permit.operationIds(),proof.grantOperationIds()))continue;
            if(!index.services.containsKey(permit.serviceId()))throw unsupported("Actual effect permit names an unregistered service: "+permit.serviceId());
            matched.add(permit.effectId());out.add(permit.serviceId());Key key=index.require(full("SERVICE_ID",permit.serviceId()));
            result.root(key,system("ACTUAL_EFFECT_SCOPE"),proof.evidence(),"EFFECT_BOUNDARY",Use.DOCUMENT_ONLY,"Actual admitted effect "+permit.effectId()+" and service scope for "+proof.operationId());
        }
        if(!matched.equals(requiredIds))throw invalid("Actual effect admission no longer corresponds to current exact granted effect identities");return out;
    }
    private static boolean dependsOn(Map<String,Map<String,Object>> graph,String operation,String ancestor){
        Set<String> seen=new HashSet<>();List<String> pending=new ArrayList<>(List.of(operation));for(int i=0;i<pending.size();i++){
            String id=pending.get(i);if(id.equals(ancestor))return true;if(!seen.add(id))continue;Map<String,Object> node=graph.get(id);if(node==null)throw invalid("Actual operation dependency absent");pending.addAll(strings(node.get("dependencies")));
        }return false;
    }
    private boolean targetAvailable(Catalog catalog,String op,R8Product.Target target){Map<String,String> a=catalog.availability().get(op);return a!=null&&!"UNSUPPORTED".equals(a.get(target.id));}
    private boolean serviceRelated(Key key){return key.namespace().equals("SERVICE_ID")||key.namespace().equals("OPCODE")&&index.servicesForOp.containsKey(key.definitionId())||key.namespace().equals("ABI_ID")&&key.definitionId().equals("AIC.service.logical.1");}
    private boolean allowed(Key key,Catalog catalog,R8Product.Target target,Set<String> effects){
        switch(key.namespace()){
            case "OPCODE":{
                String op=key.definitionId();if(!targetAvailable(catalog,op,target))return false;
                Set<String> associated=index.servicesForOp.get(op);if(associated==null||associated.isEmpty())return true;
                // These four normalized opcodes also have an independently adopted managed-memory mode.
                if(Set.of("vector.load","vector.store","vector.masked_load","vector.masked_store").contains(op))return true;
                if(op.equals("service.call"))return effects.stream().anyMatch(s->!s.equals("service.call"));
                return associated.stream().anyMatch(effects::contains);
            }
            case "TYPE_KIND":index.product.declaredTypeRoute(key.definitionId(),target);return true;
            case "SERVICE_ID":{
                String service=key.definitionId();Map<String,Object> row=index.services.get(service);if(row==null)return false;
                if(service.equals("service.call"))return effects.stream().anyMatch(s->!s.equals("service.call"));
                return effects.contains(service)&&targetAvailable(catalog,text(row,"op_id"),target);
            }
            case "ABI_ID":return key.definitionId().equals("DP09-PRIVATE-CALL")||key.definitionId().equals("DP09-ABI-"+target.id)||key.definitionId().equals("AIC.service.logical.1")&&!effects.isEmpty();
            default:return false;
        }
    }
    private Set<Key> compatible(Catalog catalog,R8Product.Target target,Set<String> effects){
        Set<Key> all=new TreeSet<>();for(String id:index.opcodes.keySet()){Key k=full("OPCODE",id);if(allowed(k,catalog,target,effects))all.add(k);}
        for(String id:index.types.keySet()){Key k=full("TYPE_KIND",id);if(allowed(k,catalog,target,effects))all.add(k);}
        for(String id:index.services.keySet()){Key k=full("SERVICE_ID",id);if(allowed(k,catalog,target,effects))all.add(k);}
        for(String id:index.abis.keySet()){Key k=full("ABI_ID",id);if(allowed(k,catalog,target,effects))all.add(k);}return all;
    }
    private void seedSystem(Collector result,ContentRef request,Catalog catalog,Set<String> effects,R8Product.Target target,R8IntentPlanner.Plan plan){
        Obligation core=system("AIC_CORE");result.root(index.require(full("CODEC","Root")),core,request,"FORMAT_RECORD",Use.DOCUMENT_ONLY,"Actual adopted outer grammar and transitive structural/type/CFG validation");
        result.root(index.named("CoreContracts.concrete.jsonl","D04-FORMAT"),core,catalog.ref(),"FORMAT_RECORD",Use.DOCUMENT_ONLY,"Adopted canonical and compact forms share core meanings");
        for(String op:List.of("function.declare","param.bind","ret","constant.declare","const.value")){Key k=index.require(full("OPCODE",op));if(allowed(k,catalog,target,effects))result.root(k,core,request,"FORMAT_RECORD",Use.ALLOWED_USE,"Ordinary function, parameter, return and literal representation infrastructure subject to confirmed constraints");}
        if(plan!=null&&plan.emittedKind()!=null&&plan.readyForAuthorization()){
            Key exported=index.require(full("OPCODE","module.export"));
            if(allowed(exported,catalog,target,effects))result.root(exported,core,plan.intentPlan(),"FORMAT_RECORD",Use.ALLOWED_USE,
                    "Actual requested native artifact emission permits its typed consumer-facing exported symbol; exact ABI, visibility and request scope remain separately checked");
        }
        for(String abi:List.of("DP09-PRIVATE-CALL","DP09-ABI-"+target.id)){Key k=index.require(full("ABI_ID",abi));result.root(k,core,catalog.ref(),"ABI_PROFILE",Use.ALLOWED_USE,"Compatible admitted target and private ABI alternatives; actual boundary checked independently");}
        if(!effects.isEmpty())result.root(index.require(full("ABI_ID","AIC.service.logical.1")),core,catalog.ref(),"ABI_PROFILE",Use.ALLOWED_USE,"Registered logical service ABI for actual admitted service alternatives");
    }
    private Set<Key> literalNeeds(Original original){
        Map<String,Object> span=object(original.meaning().get("span"));if(!"KNOWN".equals(span.get("state")))return Set.of();
        Set<String> actual=tokens(spanText(object(span.get("value"))));actual.retainAll(tokens(text(original.meaning(),"meaning")));Set<Key> result=new TreeSet<>();
        for(String token:actual){if(index.opcodes.containsKey(token))result.add(full("OPCODE",token));if(index.types.containsKey(token))result.add(full("TYPE_KIND",token));if(index.services.containsKey(token))result.addAll(index.members("SERVICE_ID",token));if(index.abis.containsKey(token))result.add(full("ABI_ID",token));if(index.product.capabilities().containsKey(token))result.addAll(index.members("CAPABILITY_ID",token));}
        return result;
    }
    private static Set<String> tokens(String text){Set<String> result=new HashSet<>();var m=java.util.regex.Pattern.compile("[A-Za-z0-9_]+(?:[.\\-][A-Za-z0-9_]+)*").matcher(text);while(m.find())result.add(m.group());return result;}
    private void resolveObligation(Collector result,Original o,Catalog catalog,R8Product.Target target,Set<String> effects,Set<Key> compatible){
        Set<Key> literals=literalNeeds(o),declared=new TreeSet<>(),documentary=new TreeSet<>(),requiredKeys=new TreeSet<>();boolean unknownRequired=false,unknownOptional=false;
        List<String> claimSummary=new ArrayList<>();
        for(Claim claim:o.claims()){
            Map<String,Object> raw=claim.original();String id=text(raw,"claim_id");boolean selected=o.applies()&&claim.applies(),required=Boolean.TRUE.equals(raw.get("required"));
            Set<Key> keys=Set.of();try{keys=index.members(text(raw,"catalog_kind"),text(raw,"catalog_id"));}catch(AicException e){if(!"E_CAPABILITY_UNSUPPORTED".equals(e.code()))throw e;}
            claimSummary.add(id+"="+(selected?(claim.available()?"SELECTED":"SELECTED_UNAVAILABLE"):"DISJOINT_DOCUMENTATION"));
            if(!selected||!claim.available()||keys.isEmpty()){
                documentary.addAll(keys);if(selected){unknownRequired|=required;unknownOptional|=!required;result.diagnostics.add("Confirmed capability claim unavailable for selected model: "+id);}
                for(Key k:keys)result.root(k,o.id(),o.source(),"EXCLUSION_DOCUMENTATION",Use.DOCUMENT_ONLY,"Actual claim "+id+" is "+(!selected?"outside selected model operation":"unavailable"));
                continue;
            }
            declared.addAll(keys);if(required)requiredKeys.addAll(keys);
        }
        String sourceState="; original clause action="+o.actionDisposition()+"; claims="+claimSummary;
        String resolution=text(o.meaning(),"resolution");boolean excluded=o.kind().equals("EXCLUSION"),conflict=resolution.equals("CONFLICTING")||unknownRequired;
        boolean unresolved=resolution.equals("UNRESOLVED")||(!"KNOWN".equals(object(o.meaning().get("span")).get("state"))&&!"KNOWN".equals(object(o.meaning().get("evidence")).get("state")));
        if(!o.applies()){
            documentary.addAll(declared);documentary.addAll(literals);documentary.add(index.require(full("CODEC","Root")));
            for(Key k:documentary)result.root(k,o.id(),o.source(),"EXCLUSION_DOCUMENTATION",Use.DOCUMENT_ONLY,"Original obligation remains documentary outside selected graph operation");
            result.coverage.add(new Coverage(o.id(),o.required(),o.source(),conflict?Disposition.CONFLICT:unresolved?Disposition.UNRESOLVED:Disposition.PREDICATE_ONLY,List.copyOf(documentary),"Actual graph proves disjoint obligation; original denominator retained"+sourceState));return;
        }
        if(conflict||unresolved){
            documentary.addAll(declared);documentary.addAll(literals);documentary.add(index.require(full("CODEC","Root")));
            for(Key k:documentary)result.root(k,o.id(),o.source(),"EXCLUSION_DOCUMENTATION",Use.DOCUMENT_ONLY,"Retained nonready confirmed semantic requirement");
            result.coverage.add(new Coverage(o.id(),o.required(),o.source(),conflict?Disposition.CONFLICT:Disposition.UNRESOLVED,List.copyOf(documentary),"Actual selected obligation is nonready"+sourceState));
            if(o.requiredHere()||unknownRequired)result.problem(conflict?Status.REJECTED:Status.BLOCKED,"Required selected obligation unresolved or conflicting: "+o.id());return;
        }
        if(excluded){
            declared.addAll(literals);
            result.denied.addAll(o.requiredHere()?declared:requiredKeys);for(Key k:declared)result.root(k,o.id(),o.source(),"EXCLUSION_DOCUMENTATION",Use.DOCUMENT_ONLY,"Actual confirmed exclusion is documentation only");
            if(declared.isEmpty()){Key k=index.require(full("CODEC","Root"));declared.add(k);result.root(k,o.id(),o.source(),"MANDATORY_VALIDATION",Use.DOCUMENT_ONLY,"Confirmed predicate exclusion remains an original condition for validation");}
            declared.addAll(documentary);result.coverage.add(new Coverage(o.id(),o.required(),o.source(),Disposition.EXCLUDED,List.copyOf(declared),"Confirmed selected source exclusion; never authorizes use"+sourceState));return;
        }
        for(Key literal:literals)if(!declared.contains(literal))result.root(literal,o.id(),o.source(),"MANDATORY_VALIDATION",Use.DOCUMENT_ONLY,"Exact source mentions this meaning; a mention does not establish positive authoring permission");
        boolean alternatives=false;Set<Key> roots=new TreeSet<>(declared);
        if(o.requiredHere()&&o.kind().equals("GOAL")&&requiredKeys.stream().noneMatch(k->k.namespace().equals("OPCODE")||k.namespace().equals("SERVICE_ID"))){roots.addAll(compatible);alternatives=true;}
        if(roots.isEmpty()){
            Key k=index.require(full("CODEC","Root"));roots.add(k);result.root(k,o.id(),o.source(),"MANDATORY_VALIDATION",Use.DOCUMENT_ONLY,"Actual source predicate remains an independent required condition");
            roots.addAll(documentary);roots.addAll(literals);result.coverage.add(new Coverage(o.id(),o.required(),o.source(),unknownOptional?Disposition.UNRESOLVED:Disposition.PREDICATE_ONLY,List.copyOf(roots),"No selected source-proven new operation; preserve actual condition"+sourceState));return;
        }
        for(Key k:new ArrayList<>(roots))if(k.namespace().equals("OPCODE"))for(String service:index.servicesForOp.getOrDefault(k.definitionId(),Set.of()))if(effects.contains(service))roots.add(full("SERVICE_ID",service));
        boolean unauthorized=false,missingEffectProof=false;for(Key k:roots){boolean eligible=allowed(k,catalog,target,effects);boolean actualRequired=requiredKeys.contains(k);
            if(!eligible&&actualRequired){if(result.effectProofUnavailable&&serviceRelated(k))missingEffectProof=true;else unauthorized=true;}if(actualRequired&&eligible)result.requireKey(o.id(),k);
            result.root(k,o.id(),o.source(),!eligible?"EXCLUSION_DOCUMENTATION":alternatives&&!declared.contains(k)?"ADMITTED_ALTERNATIVE":o.id().kind()==ObligationKind.PRIMARY_GOAL?"PRIMARY_GOAL":"CLAUSE_NEED",eligible?Use.ALLOWED_USE:Use.DOCUMENT_ONLY,
                    !eligible?"Actual target or effect authority does not admit this use":alternatives&&!declared.contains(k)?"Confirmed goal leaves technical selection unresolved; retain the compatible admitted alternative":"Actual confirmed source or capability claim");
        }
        if(unauthorized)result.problem(Status.REJECTED,"Required confirmed capability has no actual compatible target or effect permission: "+o.id());
        if(missingEffectProof)result.problem(Status.BLOCKED,"Actual required service proof unavailable: "+o.id());
        roots.addAll(literals);roots.addAll(documentary);result.coverage.add(new Coverage(o.id(),o.required(),o.source(),unauthorized?Disposition.CONFLICT:missingEffectProof||unknownOptional?Disposition.UNRESOLVED:alternatives?Disposition.ALTERNATIVES:Disposition.EXACT_NEEDS,List.copyOf(roots),(unauthorized?"Actual required use is not admitted":missingEffectProof?"Actual required service proof unavailable":unknownOptional?"Selected optional claim unavailable; preserve unresolved evidence":alternatives?"Conservative compatible union; no model-derived narrowing":"Exact selected confirmed catalog needs")+sourceState));
    }
    private void includeBase(Collector result,ContentRef base,ContentRef edit,Map<String,Object> contract,ContentRef repairRef,Map<String,Object> repair,R8Product.Target target){
        Obligation obligation=system("ORIGINAL_EDIT_BASE");present(base);present(edit);Object tree;
        try{tree=Json.parse(store.readVerified(base));}catch(AicException malformed){result.problem(Status.BLOCKED,"Original editing source is not uniquely parseable strict JSON");return;}
        String format=text(object(contract.get("base_format")),"id");String schema=switch(format){case "AIC/1.0"->"AIC_1_0.strict.candidate.schema.json";case "AIC-K/1.0-candidate.1"->"AIC_K_1_0_candidate_1.strict.candidate.schema.json";default->null;};
        if(schema==null){result.problem(Status.REJECTED,"Original editing format is not an adopted exact R8 format");return;}
        try{R8Schema.ofAsset(schema).validate("Root",tree);}catch(AicException defective){
            if("E_LIMIT".equals(defective.code())){result.problem(Status.BLOCKED,"Original base structural reading exceeded actual bounds");return;}
            if(repair==null||!actualDefectBasis(base,repair)){result.problem(Status.BLOCKED,"Original editing base requires a trusted unique structural defect observation");return;}
            result.diagnostics.add("Original repair base has an actual typed defect witness; executable validity remains a downstream validation obligation");
        }
        result.root(index.require(full("CODEC","Root")),obligation,base,"BASE_ENTITY",Use.DOCUMENT_ONLY,"Exact immutable original base format and logical record graph");
        Set<String> ids=new TreeSet<>();collectTokens(tree,ids);
        Set<Key> baseKeys=new TreeSet<>();for(String id:ids){
            if(index.opcodes.containsKey(id))baseKeys.add(full("OPCODE",id));if(index.types.containsKey(id))baseKeys.add(full("TYPE_KIND",id));
            if(index.services.containsKey(id))baseKeys.addAll(index.members("SERVICE_ID",id));if(index.abis.containsKey(id))baseKeys.add(full("ABI_ID",id));if(index.product.capabilities().containsKey(id))baseKeys.addAll(index.members("CAPABILITY_ID",id));
        }
        // Declaration/lifecycle semantics can be represented by record position rather than an explicit opcode token.
        // Keep all possible implicit declaration meanings as documentation; they do not authorize introducing a new entity.
        for(var op:index.opcodes.entrySet())if(!Set.of("INSTRUCTION","TERMINATOR","CONSTANT_EXPRESSION").contains(text(op.getValue(),"record_kind")))baseKeys.add(full("OPCODE",op.getKey()));
        for(Key key:baseKeys)result.root(index.require(key),obligation,base,"BASE_ENTITY",Use.DOCUMENT_ONLY,"Actual original base lexical/structural meaning retained; changed or newly introduced uses require independently admitted scope");
        for(Key k:index.atoms.keySet())if(Set.of("DP17_FinalEntityOperations.jsonl","DP17_FinalPatchTransactionContract.jsonl","DP17_FinalPathRenameContract.jsonl","DP17_FinalRelationPreservation.jsonl").contains(k.namespace()))
            result.root(k,system("EDIT_PRESERVATION"),edit,"EDIT_PATH",Use.DOCUMENT_ONLY,"Exact original-path, relation and preservation contract remains binding");
    }
    private boolean actualDefectBasis(ContentRef base,Map<String,Object> repair){
        String kind=text(repair,"base_class");if(!Set.of("STRUCTURAL_INVALID_REFERENCE","DECLARED_MISSING_FIELD").contains(kind))return false;
        ContentRef defect=ref(repair,"defect_baseline_ref"),scope=ref(repair,"permitted_repair_scope_ref");
        if(!defect.present()||!scope.present())return false;present(defect);present(scope);
        for(ContentRef proof:List.of(defect,scope))try{
            Map<String,Object> m=store.readJson(proof);
            if("AIC.AbsentPathWitness/1".equals(m.get("schema"))){R8Schema.ofAsset("DP17_EditContract.candidate.schema.json").validate("AbsentPathWitness",m);same(base,ref(m,"base_ref"),"Repair witness original base");same(base.sha256(),m.get("base_hash"),"Repair witness original base hash");ContentRef originalDiagnostic=R8EditRepair.verifyWitnessOriginal(store,base,m);if("EXPLICIT_INITIAL".equals(repair.get("trigger_kind")))same(ref(repair,"failure_diagnostic_ref"),originalDiagnostic,"Initial repair witness actual original diagnostic");same(ref(repair,"authorization_ref"),ref(m,"authorization_ref"),"Repair witness original grant");return true;}
            if("AIC.StructureMap/1".equals(m.get("schema"))){R8Schema.ofAsset("DP17_FinalRevisionArtifacts.schema.json").validate("StructureMap",m);same(base,ref(m,"original_base_ref"),"Repair structural original base");same(repair.get("run_identity"),m.get("identity"),"Repair structural run identity");if("PASS".equals(m.get("structural_comparison_state")))return true;}
        }catch(AicException invalidProof){/* A raw candidate or malformed structural proof cannot establish a unique base. */}
        return false;
    }
    private static void collectTokens(Object tree,Set<String> tokens){
        if(tree instanceof String text){tokens.add(text);return;}
        if(tree instanceof Map<?,?> m){for(Object value:m.values())collectTokens(value,tokens);return;}
        if(tree instanceof List<?> list)for(Object value:list)collectTokens(value,tokens);
    }
    private void includeRepair(Collector result,ContentRef repairRef,Map<String,Object> repair){
        for(Key k:index.atoms.keySet())if(k.namespace().equals("DP17_InvalidBaseRepairContract.jsonl")||k.namespace().equals("DP17_FinalPatchTransactionContract.jsonl"))
            result.root(k,system("KNOWN_REPAIR_CAUSE"),repairRef,"REPAIR_CAUSE",Use.DOCUMENT_ONLY,"Actual repair plan preserves original base and exact repair authority");
    }
    private List<Branch> branchFacts(Collector result,Attempt attempt,List<ContentRef> sources,R8Product.Target target,Set<String> effects){
        Key root=index.require(full("CODEC","Root"));List<Key> allowed=result.allowed();List<Branch> facts=new ArrayList<>();
        boolean known=result.status==Status.READY;
        facts.add(new Branch(Selector.OPCODE_SET,root,known,known?selected(allowed,"OPCODE"):List.of(),sources,known?"Exact allowed operation set of actual accepted scope":"Actual semantic demand is nonready"));
        facts.add(new Branch(Selector.TYPE_KIND_SET,root,known,known?selected(allowed,"TYPE_KIND"):List.of(),sources,known?"Compatible type constructor set retained for actual accepted scope":"Actual type demand is nonready"));
        facts.add(new Branch(Selector.SERVICE_SET,root,known,known?selected(allowed,"SERVICE_ID"):List.of(),sources,known?"Exact registered service alternatives intersect actual effect permits":"Actual effect demand is nonready"));
        facts.add(new Branch(Selector.TARGET,root,true,List.of(target.id),sources,"Actual admitted target profile identity"));
        facts.add(new Branch(Selector.RECORD_SET,root,false,List.of(),sources,"Confirmed requirements do not close every optional record population; retain compatible branches"));
        facts.add(new Branch(Selector.ABI_SCOPE,index.require(full("CODEC","Signature")),false,List.of(),sources,"Actual native/private signature exposure remains a later exact declaration constraint"));
        return facts.stream().sorted(java.util.Comparator.comparing((Branch b)->b.selector().name()).thenComparing(Branch::key)).toList();
    }
    private static List<String> selected(List<Key> keys,String namespace){return keys.stream().filter(k->k.namespace().equals(namespace)).map(Key::definitionId).distinct().sorted().toList();}

    /** Save all actual facts before the immutable root proof. The caller binds their exact DP19 role slots. */
    synchronized Published persist(Demand demand,String artifactPrefix){
        required(artifactPrefix);same(store.identity(),demand.attempt().run(),"Demand persistence run");R8RequestScope.Matched scope=derived.remove(demand);if(scope==null)throw invalid("Demand was not produced by this actual trusted resolver or was already published");scope.requireCurrent(store);List<ContentRef> refs=new ArrayList<>();int ordinal=0;
        for(Branch fact:demand.branches()){
            Map<String,Object> body=fact.wire(demand.attempt());R8Schema.ofAsset(MODEL).validate("ScopeBranchFact",body);
            refs.add(store.putJson(artifactPrefix+"-branch-"+ordinal++,MODEL,"ScopeBranchFact",body));
        }
        Map<String,Object> body=demand.wire(refs);R8Schema.ofAsset(MODEL).validate("ScopeRootProof",body);
        ContentRef proof=store.putJson(artifactPrefix+"-root",MODEL,"ScopeRootProof",body);return new Published(proof,refs,demand);
    }
    /** Preserve complete obligations even before actual symbol/entity evidence exists. */
    Map<String,Object> realizationSkeleton(R8RequestScope.Matched matched,Attempt attempt,ContentRef symbol,ContentRef sourceMap){
        matched.requireCurrent(store);same(store.identity(),attempt.run(),"Realization attempt run");same(R8RequestScope.Phase.CONFIRMED_OPERATION,matched.phase(),"Realization scope");
        ContentRef plan=matched.planRef(),request=matched.requestRef();Map<String,Object> p=actual(plan,REQUEST,"IntentPlan");ContentRef clauseRef=ref(p,"clause_map_ref");Map<String,Object> clauses=actual(clauseRef,REQUEST,"ClauseMap");
        if(symbol!=null&&symbol.present())present(symbol);if(sourceMap!=null&&sourceMap.present())present(sourceMap);
        List<Object> rows=new ArrayList<>();rows.add(traceRow(Json.obj("kind","PRIMARY_GOAL"),true,object(clauses.get("goal")),"Primary goal has no independently resolved symbol entity evidence yet"));
        for(Map<String,Object> c:objects(clauses.get("clauses")))rows.add(traceRow(Json.obj("kind","CLAUSE","clause_id",text(c,"clause_id")),Boolean.TRUE.equals(c.get("required")),object(c.get("meaning")),"Clause has no independently resolved symbol entity evidence yet"));
        Map<String,Object> result=Json.obj("schema","AIC.ClauseRealizationTrace/1","task_id",attempt.run().taskId(),"request_revision",Long.toString(attempt.run().revision()),"request_ref",request.wire(),"clause_map_ref",clauseRef.wire(),
                "run_id",attempt.run().runId(),"attempt_id",attempt.attemptId(),"actual_symbol_ref",orAbsent(symbol,"Actual symbol not created").wire(),"source_map_ref",orAbsent(sourceMap,"Actual source map not created").wire(),"rows",rows);
        R8Schema.ofAsset(REQUEST).validate("ClauseRealizationTrace",result);return result;
    }
    private static Map<String,Object> traceRow(Map<String,Object> target,boolean required,Map<String,Object> meaning,String reason){
        return Json.obj("target",target,"required",required,"original_span",meaning.get("span"),"model_claim_ref",Json.obj("state","NOT_APPLICABLE","reason","No actual model claim linked yet"),
                "actual_entity_ids",List.of(),"relation_state","UNKNOWN","residual",Json.obj("state","KNOWN","value",reason),"verdict_refs",List.of());
    }
    /** D04/D16 supply actual entity references; reference validity does not establish semantic satisfaction. */
    Map<String,Object> validateRealizationTrace(R8RequestScope.Matched matched,Attempt attempt,ContentRef traceRef,ContentRef actualSymbol,ContentRef actualSourceMap){
        matched.requireCurrent(store);same(store.identity(),attempt.run(),"Actual realization run");Map<String,Object> trace=actual(traceRef,REQUEST,"ClauseRealizationTrace");
        validateIdentity(attempt.run(),trace);same(attempt.run().runId(),trace.get("run_id"),"Actual trace run");same(attempt.attemptId(),trace.get("attempt_id"),"Actual trace attempt");same(matched.requestRef(),ref(trace,"request_ref"),"Actual trace original request");
        Map<String,Object> plan=actual(matched.planRef(),REQUEST,"IntentPlan");ContentRef clauseRef=ref(plan,"clause_map_ref");same(clauseRef,ref(trace,"clause_map_ref"),"Actual trace ClauseMap");Map<String,Object> clauseMap=actual(clauseRef,REQUEST,"ClauseMap");
        Map<Obligation,Map<String,Object>> originals=new LinkedHashMap<>();originals.put(new Obligation(ObligationKind.PRIMARY_GOAL,"PRIMARY_GOAL"),Json.obj("required",true,"meaning",clauseMap.get("goal")));
        for(Map<String,Object> c:objects(clauseMap.get("clauses")))if(originals.putIfAbsent(new Obligation(ObligationKind.CLAUSE,text(c,"clause_id")),c)!=null)throw invalid("Duplicate confirmed obligation in actual ClauseMap");
        ContentRef symbol=ref(trace,"actual_symbol_ref"),sourceMap=ref(trace,"source_map_ref");sameOptionalTrace(actualSymbol,symbol,"Actual trace symbol");sameOptionalTrace(actualSourceMap,sourceMap,"Actual trace source map");
        Map<String,Set<Map<String,Object>>> entities=new HashMap<>();if(symbol.present()&&sourceMap.present()){
            Map<String,Object> map=store.readJson(sourceMap);R8Schema.ofAsset("DP04_FinalSourceMap.schema.json").validateRoot(map);
            if(!symbol.equals(ref(map,"raw_ref"))&&!symbol.equals(ref(map,"canonical_ref")))throw invalid("Trace source map belongs to a different actual symbol");
            for(Map<String,Object> row:objects(map.get("mappings"))){Map<String,Object> near=object(row.get("nearest_entity"));if("KNOWN".equals(near.get("state")))entity(entities,object(near.get("value")));Map<String,Object> sel=object(row.get("logical_selector"));if("KNOWN".equals(sel.get("state")))entity(entities,object(object(sel.get("value")).get("entity")));}
        }
        Set<Obligation> seen=new HashSet<>();for(Map<String,Object> row:objects(trace.get("rows"))){Map<String,Object> t=object(row.get("target"));Obligation key="PRIMARY_GOAL".equals(t.get("kind"))?new Obligation(ObligationKind.PRIMARY_GOAL,"PRIMARY_GOAL"):new Obligation(ObligationKind.CLAUSE,text(t,"clause_id"));
            Map<String,Object> original=originals.get(key);if(original==null||!seen.add(key))throw invalid("Missing, unknown or duplicate actual realization obligation");same(original.get("required"),row.get("required"),"Actual trace required flag");same(object(original.get("meaning")).get("span"),row.get("original_span"),"Actual trace original source span");
            optional(row.get("model_claim_ref"));for(Object v:Json.array(row.get("verdict_refs")))present(ContentRef.read(v));List<String> ids=strings(row.get("actual_entity_ids"));
            for(String id:ids)if(!entities.containsKey(id)||entities.get(id).size()!=1)throw invalid("Actual realization references absent or ambiguous entity ID");
            if("REFERENCE_VALIDATED".equals(row.get("relation_state"))&&(!symbol.present()||!sourceMap.present()||ids.isEmpty()))throw invalid("Reference-validated relation lacks actual entity evidence");
        }same(originals.keySet(),seen,"Complete actual realization obligation population");return trace;
    }
    private void sameOptionalTrace(ContentRef actual,ContentRef recorded,String reason){if(actual!=null){same(actual,recorded,reason);if(actual.present())present(actual);}else if(recorded.availability()!=R8EvidenceStore.Availability.NOT_CREATED)throw invalid(reason+" was not actually acquired");}
    private static void entity(Map<String,Set<Map<String,Object>>> entities,Map<String,Object> entity){entities.computeIfAbsent(text(entity,"id"),k->new HashSet<>()).add(entity);}
    private static final class Collector{
        final Set<Root> roots=new LinkedHashSet<>();final List<Coverage> coverage=new ArrayList<>();final Set<Key> allowed=new TreeSet<>(),denied=new TreeSet<>(),requiredKeys=new TreeSet<>();final List<String> diagnostics=new ArrayList<>();Status status=Status.READY;boolean effectProofUnavailable;
        final Map<Obligation,Set<Key>> requiredByObligation=new HashMap<>();
        void requireKey(Obligation obligation,Key key){requiredKeys.add(key);requiredByObligation.computeIfAbsent(obligation,k->new HashSet<>()).add(key);}
        void root(Key key,Obligation obligation,ContentRef basis,String why,Use use,String reason){roots.add(new Root(key,obligation,basis,why,use,reason));if(use==Use.ALLOWED_USE)allowed.add(key);}
        void problem(Status next,String reason){if(next==Status.REJECTED||status==Status.READY)status=next;diagnostics.add(reason);}
        void finalizeUses(){Set<Key> conflict=new TreeSet<>(denied);conflict.retainAll(requiredKeys);if(!conflict.isEmpty())problem(Status.REJECTED,"Confirmed required and excluded semantic capabilities conflict: "+conflict);allowed.removeAll(denied);
            List<Root> adjusted=new ArrayList<>();for(Root r:roots)adjusted.add(r.use()==Use.ALLOWED_USE&&!allowed.contains(r.key())?new Root(r.key(),r.obligation(),r.basis(),r.reasonKind(),Use.DOCUMENT_ONLY,r.reason()+"; actual exclusion remains binding"):r);roots.clear();roots.addAll(adjusted);
            if(!conflict.isEmpty())for(int i=0;i<coverage.size();i++){Coverage c=coverage.get(i);if(c.disposition()!=Disposition.EXCLUDED&&requiredByObligation.getOrDefault(c.obligation(),Set.of()).stream().anyMatch(conflict::contains))coverage.set(i,new Coverage(c.obligation(),c.required(),c.source(),Disposition.CONFLICT,c.keys(),c.reason()+"; actual required and excluded meanings conflict"));}}
        List<Root> roots(){return roots.stream().sorted(java.util.Comparator.comparing(Root::obligation).thenComparing(Root::key).thenComparing(Root::reasonKind).thenComparing(Root::reason)).toList();}
        List<Coverage> coverage(){return List.copyOf(coverage);}List<Key> allowed(){return List.copyOf(allowed);}
    }
}
