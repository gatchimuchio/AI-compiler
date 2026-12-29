package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8StageJournal.*;
import static aic.R8EditGraph.*;
import java.util.*;

/** Actual D02/D05/D09/D11 static evidence joined to an exact source graph; no model claim can supply this binding. */
final class R8EditRelationBindings {
    private R8EditRelationBindings(){}
    static List<Relation> fromValidation(R8EvidenceStore store,R8StageJournal journal,R8RequestScope.Matched scope,
                                         ContentRef source,ContentRef validationRef,R8EditGraph graph){
        return fromValidation(store,journal,scope,source,validationRef,graph,null);
    }
    static List<Relation> fromValidation(R8EvidenceStore store,R8StageJournal journal,R8RequestScope.Matched scope,
                                         ContentRef source,ContentRef validationRef,R8EditGraph graph,R8StageJournal.Operation running){
        store.verifyPresent(validationRef);Map<String,Object> report=store.readJson(validationRef);R8Schema.ofAsset("DP05_FinalValidationArtifacts.schema.json").validate("ValidationRecord",report);
        if(!source.equals(ContentRef.read(report.get("raw_ref")))&&!source.equals(ContentRef.read(report.get("canonical_ref"))))throw invalid("Typed relation binding belongs to another source graph");
        if(!store.identity().wire().equals(report.get("identity")))throw invalid("Typed relation binding belongs to another run");
        String attempt=Json.text(report.get("attempt_id")),operation=Json.text(report.get("operation_id"));
        JournalSnapshot snapshot=journal.snapshot();
        boolean runningReceipt=running!=null&&running.stage()==R8Product.Stage.PARSE_VALIDATE&&operation.equals(running.id())&&attempt.equals(running.attemptId())&&journal.view(running).status()==Status.RUNNING&&"PASS".equals(report.get("status"))&&validationRef.equals(journal.actualBoundOutput(running,Role.VALIDATION,"SEMANTIC_REPORT"));
        List<StageView> actual=snapshot.stages().stream().filter(s->s.operation().stage()==R8Product.Stage.PARSE_VALIDATE&&operation.equals(s.operation().id())&&attempt.equals(s.operation().attemptId())&&(runningReceipt&&s.operation()==running||((s.status()==Status.PASS||s.status()==Status.FAIL&&"PASS".equals(report.get("status"))&&s.diagnostics().stream().anyMatch(d->d.category().equals("SCOPE_CLOSURE_MISS")))&&s.outputRefs().contains(validationRef)))).toList();
        if(actual.size()!=1)return List.of();
        List<Relation> result=new ArrayList<>();Set<String> slots=new HashSet<>();
        for(ContentRef bindingRef:snapshot.bindingRefs()){
            store.checkpointGuarded();Map<String,Object> binding=store.readJson(bindingRef);R8Schema.ofAsset("DP19_Evidence.draft.schema.json").validate("ArtifactBinding",binding);
            if(!operation.equals(binding.get("operation_id")))continue;
            String slot=Json.text(binding.get("slot_id")),role=Json.text(binding.get("role"));ContentRef content=ContentRef.read(binding.get("content"));
            if(!content.present()||!(runningReceipt?journal.observesOutput(running,Role.valueOf(role),content):actual.get(0).outputRefs().contains(content)))continue;
            if(!slots.add(role+":"+slot))throw invalid("Duplicate actual typed relation producer slot");
            List<ContentRef> parents=Json.array(binding.get("parent_refs")).stream().map(ContentRef::read).toList();
            if(role.equals("CLAUSES")&&slot.equals("REALIZATION_TRACE"))clauseRelations(store,scope,source,report,graph,content,attempt,operation,result);
            if(role.equals("VALIDATION")&&slot.matches("FOREIGN_BINDING/(0|[1-9][0-9]*)"))foreignRelations(store,graph,content,parents,result);
            if(role.equals("VALIDATION")&&slot.matches("LAYOUT_RECORD/(0|[1-9][0-9]*)"))layoutRelations(store,graph,content,result);
            if(R8ConcurrencyEvidence.atomicSlot(role,slot))atomicRelations(store,graph,content,parents,result);
        }
        return List.copyOf(result);
    }
    private static void clauseRelations(R8EvidenceStore store,R8RequestScope.Matched scope,ContentRef source,Map<String,Object> validation,R8EditGraph graph,ContentRef trace,String attempt,String operation,List<Relation> output){
        Map<String,Object> actual=store.readJson(trace);ContentRef symbol=ContentRef.read(actual.get("actual_symbol_ref"));
        if(!source.equals(symbol)&&!ContentRef.read(validation.get("canonical_ref")).equals(symbol))throw invalid("Clause relation trace belongs to another source");
        ContentRef map=ContentRef.read(validation.get("source_map_ref"));
        String mode=Json.text(store.readJson(scope.requestRef()).get("operation"));R8SemanticDemand.Phase phase=R8SemanticDemand.Phase.valueOf(mode);
        new R8SemanticDemand(store).validateRealizationTrace(scope,new R8SemanticDemand.Attempt(store.identity(),attempt,phase,operation),trace,symbol,map);
        for(Object rowValue:Json.array(actual.get("rows"))){Map<String,Object> row=Json.object(rowValue);if(!"REFERENCE_VALIDATED".equals(row.get("relation_state")))continue;
            for(Object idValue:Json.array(row.get("actual_entity_ids"))){String id=Json.text(idValue);List<Entity> entities=graph.entities.values().stream().filter(e->e.ref().id().equals(id)).toList();
                if(entities.size()!=1)throw invalid("Trusted original clause relation entity is absent or ambiguous");Selector entity=Selector.exact(entities.get(0).ref(),List.of());
                output.add(new Relation("CLAUSE_RELATION",entity,entity,Json.obj("target",row.get("target"),"required",row.get("required"),"original_span",stable(row.get("original_span"))),trace));
            }
        }
    }
    private static void foreignRelations(R8EvidenceStore store,R8EditGraph graph,ContentRef evidence,List<ContentRef> parents,List<Relation> output){
        Map<String,Object> body=store.readJson(evidence);R8Schema.ofAsset("DP09_FinalForeignBinding.schema.json").validate("ForeignBinding",body);R8ForeignBinding.verifyEvidenceParents(body,parents);
        EntityRef foreign=new EntityRef(Json.text(body.get("module_id")),null,null,"IMPORT",Json.text(body.get("foreign_import_id")));
        EntityRef dependency=new EntityRef(foreign.module(),null,null,"DEPENDENCY",Json.text(body.get("dependency_id")));graph.find(foreign,true);graph.find(dependency,true);
        Map<String,Object> semantic=new LinkedHashMap<>();for(String field:List.of("dependency_identity_hash","expected_symbol_name","expected_symbol_version","signature_hash","abi_profile_ref","target_profile_ref","abi_conversion_ref","native_declaration_hash","native_compiler_identity","arguments","result","variadic_binding_plan","bridge","partial_type_id","effect_domain_id","capability_rights_ref","ownership_plan_ref"))semantic.put(field,stable(body.get(field)));
        output.add(new Relation("ABI_REFERENCE",Selector.exact(dependency,List.of()),Selector.exact(foreign,List.of()),semantic,evidence));
        output.add(new Relation("CALL_SIGNATURE",Selector.exact(foreign,List.of()),Selector.exact(foreign,List.of(Step.field("signature"))),semantic,evidence));
    }
    private static void layoutRelations(R8EvidenceStore store,R8EditGraph graph,ContentRef evidence,List<Relation> output){
        Map<String,Object> body=store.readJson(evidence);R8Schema.ofAsset("DP07_FinalLayoutArtifacts.schema.json").validate("LayoutRecord",body);
        EntityRef type=new EntityRef(Json.text(body.get("module_id")),null,null,"TYPE",Json.text(body.get("type_id")));graph.find(type,true);
        Map<String,Object> semantic=new LinkedHashMap<>();for(String field:List.of("semantic_profile","target_profile","layout_mode","logical_policy","external_abi_plan","size_bytes","alignment_bytes","stride_bytes","storage_eligibility","slots","repeat","variant","top_level_padding","representation_contract"))semantic.put(field,stable(body.get(field)));
        output.add(new Relation("ABI_REFERENCE",Selector.exact(type,List.of()),Selector.exact(type,List.of(Step.field("definition"))),semantic,evidence));
    }
    private static void atomicRelations(R8EvidenceStore store,R8EditGraph graph,ContentRef evidence,List<ContentRef> parents,List<Relation> output){
        Map<String,Object> body=store.readJson(evidence);R8ConcurrencyEvidence.verifyAtomic(body,parents,store::readVerified);
        EntityRef node=new EntityRef(Json.text(body.get("module_id")),Json.text(body.get("function_id")),Json.text(body.get("block_id")),"INSTRUCTION",Json.text(body.get("node_id")));
        Entity actual=graph.find(node,true);if(!Objects.equals(body.get("op_id"),Json.object(actual.value()).get("op")))throw invalid("Actual atomic binding opcode differs from source graph");
        Map<String,Object> semantic=new LinkedHashMap<>();for(String field:List.of("op_id","validator_id","transition_id","target_profile","type_layout_profile","width_bits","alignment_bytes","order","failure_order","required_progress","implementation","declared_progress","declared_capability","route_id"))semantic.put(field,stable(body.get(field)));
        output.add(new Relation("EFFECT_ORDER",Selector.exact(node,List.of()),Selector.exact(node,List.of(Step.field("attrs"))),semantic,evidence));
    }
    /** Compare content identity, preserving exact semantic bytes across independently retained artifact locations. */
    private static Object stable(Object value){if(value instanceof Map<?,?> raw){Map<String,Object> map=Json.object(raw);if(map.containsKey("availability")){ContentRef ref=ContentRef.read(map);return ref.present()?Json.obj("availability","PRESENT","sha256",ref.sha256(),"media_type",ref.mediaType(),"size_bytes",Long.toString(ref.sizeBytes())):Json.obj("availability",ref.availability().name());}Map<String,Object> next=new LinkedHashMap<>();for(var field:map.entrySet())next.put(field.getKey(),stable(field.getValue()));return next;}if(value instanceof List<?> list)return list.stream().map(R8EditRelationBindings::stable).toList();return value;}
}
