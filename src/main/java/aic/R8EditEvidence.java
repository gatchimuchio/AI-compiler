package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8StageJournal.*;
import static aic.R8EditGraph.*;
import static aic.R8EditTransaction.*;
import java.util.*;

/** D17 evidence producer; the comparison never uses model-proposed diff claims. */
final class R8EditEvidence {
    record Comparison(Status status,ContentRef observation,ContentRef structure,ContentRef fullDiff,List<Diagnostic> diagnostics){
        Comparison { diagnostics=List.copyOf(diagnostics); }
    }
    private record RelationRow(Relation relation,Map<String,Object> wire){}
    private record RelationComparison(List<Map<String,Object>> differences,List<Map<String,Object>> permissions,boolean forbidden,boolean unknown){}
    private final R8EvidenceStore store;
    private final R8StageJournal journal;
    R8EditEvidence(R8EvidenceStore store,R8StageJournal journal){
        this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);
        if(!store.identity().equals(journal.snapshot().identity()))throw invalid("Edit producer uses a different run journal");
    }

    R8StageJournal journal(){return journal;}

    /** Normal edit-check start is owned by the orchestration consumer. It must supply the actual successful D05 receipt. */
    Comparison check(Operation operation,Baseline base,Applied patch,ContentRef candidate,
                     R8SemanticValidation.Accepted accepted,ContentRef resourceLedger,String prefix){
        if(journal.actualAttempt(operation.attemptId()).kind()!=AttemptKind.DIRECT)throw invalid("Model edit terminal requires actual generation record coordinator");Comparison result=prepare(operation,base,patch,candidate,accepted,resourceLedger,prefix);journal.finishWithBindings(operation,result.status(),List.of(),result.diagnostics(),resourceLedger);return result;
    }
    /** Publish exact comparison artifacts while EDIT_CHECK remains RUNNING for the terminal generation record. */
    Comparison prepare(Operation operation,Baseline base,Applied patch,ContentRef candidate,
                     R8SemanticValidation.Accepted accepted,ContentRef resourceLedger,String prefix){
        if(operation.stage()!=R8Product.Stage.EDIT_CHECK||operation.attemptId()==null||journal.view(operation).status()!=Status.RUNNING)
            throw invalid("Actual running EDIT_CHECK attempt required");
        if(base.store!=store)throw invalid("Original base belongs to a different store");
        base.scope.requireCurrent(store);
        if(journal.actualAttempt(operation.attemptId()).kind()==AttemptKind.DIRECT&&journal.directEditScope(operation.attemptId())!=base.scope)
            throw invalid("Direct preservation requires the actual editor-authorized original scope");
        store.verifyPresent(resourceLedger);
        store.verifyPresent(accepted.reportRef());store.verifyPresent(accepted.typedRef());
        Map<String,Object> validation=store.readJson(accepted.reportRef());
        R8Schema.ofAsset("DP05_FinalValidationArtifacts.schema.json").validate("ValidationRecord",validation);
        same("PASS",validation.get("status"),"Actual candidate validation status");
        same(operation.attemptId(),validation.get("attempt_id"),"Actual validated attempt");
        ContentRef raw=ContentRef.read(validation.get("raw_ref")),canonical=ContentRef.read(validation.get("canonical_ref"));
        if(!candidate.equals(raw)&&!candidate.equals(canonical))throw invalid("Candidate was not the actual validated source");
        if(patch!=null&&!patch.candidate().equals(raw))throw invalid("Patch private candidate differs from actual validated source");
        boolean predecessor=journal.snapshot().stages().stream().anyMatch(s->s.operation().stage()==R8Product.Stage.PARSE_VALIDATE
                &&Objects.equals(s.operation().attemptId(),operation.attemptId())&&s.status()==Status.PASS&&s.outputRefs().containsAll(List.of(accepted.typedRef(),accepted.reportRef())));
        if(!predecessor)throw invalid("Accepted candidate lacks actual successful same-attempt PARSE_VALIDATE producer");
        // Raw input and its source positions are authoritative; candidate canonical output may use another representation.
        ContentRef patchRef=patch==null?none("Authorized full-symbol response"):patch.patch();Comparison result;
        try {result=compare(base,operation.attemptId(),raw,patchRef,accepted.reportRef(),prefix);}catch(AicException failure){result=retainComparisonFailure(base,operation.attemptId(),raw,patchRef,failure,prefix+"-failure");}
        bindComparison(operation,base,result,raw,patchRef,list(accepted.reportRef(),accepted.typedRef(),canonical),prefix);
        return result;
    }
    void bindComparison(Operation operation,Baseline base,Comparison result,ContentRef raw,ContentRef patch,List<ContentRef> additionalParents,String prefix){
        if(operation.stage()!=R8Product.Stage.EDIT_CHECK||journal.view(operation).status()!=Status.RUNNING)throw invalid("Actual running preservation occurrence required");
        List<ContentRef> parents=new ArrayList<>(list(base.base(),base.contractRef(),base.structureRef(),base.validationRef(),raw,patch));for(ContentRef parent:additionalParents)if(parent.present()&&!parents.contains(parent))parents.add(parent);
        List<ContentRef> profiles=list(base.selection.formatRef,base.selection.semanticRef,base.scope.profiles().target(),base.scope.profiles().resource());
        List<ArtifactOutput> outputs=new ArrayList<>();
        outputs.add(new ArtifactOutput(Role.EDIT_DIFF,"FULL_SEMANTIC_DIFF",result.fullDiff(),list(result.structure(),result.observation(),base.base(),raw,base.contractRef()),profiles));
        outputs.add(new ArtifactOutput(Role.VALIDATION,"PRESERVATION_REPORT",result.observation(),parents,profiles));
        int ordinal=0;
        for(Diagnostic diagnostic:result.diagnostics()){
            ContentRef ref=store.putJson(prefix+"-diagnostic-"+ordinal,"DP19_Evidence.draft.schema.json","Diagnostic",diagnostic.wire());
            outputs.add(new ArtifactOutput(Role.DIAGNOSTIC,ordinal==0?"EDIT_CHECK":"EDIT_CHECK/"+ordinal,ref,list(result.observation(),result.structure()),profiles));ordinal++;
        }
        for(ArtifactOutput output:outputs)journal.bind(operation,output.role(),output.slotId(),output.content(),output.parents(),output.profiles());
    }

    /** A failed private Patch has no complete candidate. Preserve only independently observed private deltas and denied permissions. */
    Comparison rejectedPatch(Baseline base,String attempt,ContentRef patch,PatchResult rejection,Diagnostic diagnostic,String prefix){
        if(rejection.success()||rejection.failure()==null||!"E_PRESERVATION_MISMATCH".equals(rejection.failure().code()))throw invalid("Actual private Patch preservation rejection required");
        List<Map<String,Object>> differences=new ArrayList<>(),required=new ArrayList<>();ContentRef latestDelta=none("No private delta was applied");
        for(Map<String,Object> trace:rejection.operationTrace()){
            ContentRef delta=ContentRef.read(trace.get("related_difference_ref"));if(delta.present())latestDelta=delta;
            if(!"FAIL".equals(trace.get("permission_state")))continue;
            ContentRef operation=ContentRef.read(trace.get("patch_operation_ref"));store.verifyPresent(operation);Map<String,Object> op=store.readJson(operation);
            Selector selector=Selector.read(trace.get("original_selector"));String kind=switch(Json.text(op.get("op"))){case "ADD","DELETE","MOVE","RENAME"->Json.text(op.get("op"));case "REWIRE"->"REFERENCE_CLOSURE";default->"FIELD_EXACT";};
            required.add(permission(selector,kind,rejection.failure().getMessage(),none("No individual relation difference established"),base.contractRef()));
        }
        if(latestDelta.present())for(Object raw:Json.array(store.readJson(latestDelta).get("differences"))){
            Map<String,Object> difference=Json.object(raw);R8Schema.ofAsset(EDIT).validate("Difference",difference);differences.add(difference);
            if("FORBIDDEN".equals(difference.get("permission"))){
                Selector selector=Selector.exact(EntityRef.read(difference.get("entity")),steps(difference.get("field_path")));
                String kind=switch(Json.text(difference.get("kind"))){case "ADDED"->"ADD";case "DELETED"->"DELETE";case "MOVED"->"MOVE";case "RENAMED"->"RENAME";case "REWIRED"->"REFERENCE_CLOSURE";default->"FIELD_EXACT";};
                Map<String,Object> needed=permission(selector,kind,Json.text(difference.get("reason")),none("No individual relation difference established"),base.contractRef());if(!required.contains(needed))required.add(needed);
            }
        }
        ContentRef candidate=none("Private Patch rejected before a complete candidate was emitted");
        ContentRef structure=store.putJson(prefix+"-structure",REVISION,"StructureMap",Json.obj("schema","AIC.StructureMap/1","identity",store.identity().wire(),"attempt_id",attempt,"original_base_ref",base.base().wire(),"candidate_ref",candidate.wire(),"descriptor_sha256",descriptorHash(),"identity_entries",List.of(),"original_relation_graph_ref",base.structureRef().wire(),"candidate_relation_graph_ref",none("No complete candidate relation graph").wire(),"original_to_candidate_relation_differences",List.of(),"required_permissions",required,"structural_comparison_state","FAIL"));
        ContentRef observation=store.putJson(prefix+"-observation",EDIT,"EditObservation",Json.obj("schema","AIC.EditObservation/2","identity",store.identity().wire(),"attempt_id",attempt,"base_ref",base.base().wire(),"candidate_ref",candidate.wire(),"contract_ref",base.contractRef().wire(),"patch_ref",patch.wire(),"differences",differences,"status","FAIL","diagnostics",List.of(diagnostic.wire())));
        ContentRef full=retain(base,prefix+"-full-semantic-diff",Json.obj("schema","AIC.R8.FullSemanticDiff/1","identity",store.identity().wire(),"attempt_id",attempt,"structure_map_ref",structure.wire(),"edit_observation_ref",observation.wire(),"required_permissions",required));
        return new Comparison(Status.FAIL,observation,structure,full,List.of(diagnostic));
    }

    /** Independent read-only eligibility comparison (including a failed scope-closure candidate). Never advances a stage. */
    Comparison compare(Baseline base,String attempt,ContentRef candidate,ContentRef patch,String prefix){return compare(base,attempt,candidate,patch,null,prefix);}
    Comparison compare(Baseline base,String attempt,ContentRef candidate,ContentRef patch,ContentRef candidateValidation,String prefix){
        return compare(base,attempt,candidate,patch,candidateValidation,null,prefix);
    }
    Comparison compareScopeFailure(Baseline base,String attempt,ContentRef candidate,ContentRef patch,ContentRef candidateValidation,Operation runningParse,String prefix){
        try{return compare(base,attempt,candidate,patch,candidateValidation,runningParse,prefix);}
        catch(AicException failure){return retainComparisonFailure(base,attempt,candidate,patch,failure,prefix+"-unresolved");}
    }
    Comparison compare(Baseline base,String attempt,ContentRef candidate,ContentRef patch,ContentRef candidateValidation,Operation runningParse,String prefix){
        store.verifyPresent(base.base());store.verifyPresent(base.contractRef());store.verifyPresent(candidate);
        R8EditGraph graph=decode(store,base.limits,base.selection,candidate);
        if(candidateValidation!=null)graph.attachTrustedRelations(R8EditRelationBindings.fromValidation(store,journal,base.scope,candidate,candidateValidation,graph,runningParse));
        List<R8EditDiff.Change> differences=R8EditDiff.changes(base,graph);
        List<Diagnostic> diagnostics=new ArrayList<>();
        ContentRef descriptor=store.putBytes(prefix+"-edit-descriptor","application/json",R8Product.current().asset(R8CodecRegistry.DESCRIPTORS));
        same(descriptorHash(),descriptor.sha256(),"Actual canonical descriptor digest");
        List<RelationRow> before=relationRows(base,base.original,descriptor,prefix+"-original"),after=relationRows(base,graph,descriptor,prefix+"-candidate");
        ContentRef beforeGraph=retain(base,prefix+"-original-relations",Json.obj("base_ref",base.base().wire(),"relations",before.stream().map(RelationRow::wire).toList(),"unresolved",base.original.unresolved));
        ContentRef afterGraph=retain(base,prefix+"-candidate-relations",Json.obj("candidate_ref",candidate.wire(),"relations",after.stream().map(RelationRow::wire).toList(),"unresolved",graph.unresolved));
        RelationComparison relations=compareRelations(base,graph,before,after,differences,prefix);
        boolean forbidden=differences.stream().anyMatch(change->!change.permitted())||relations.forbidden();
        boolean originalUnknown=!base.original.unresolved.isEmpty()&&!"UNIQUE_PARSEABLE_DEFECT".equals(base.baseClass);
        boolean unknown=relations.unknown()||originalUnknown||!graph.unresolved.isEmpty();
        Status status=forbidden?Status.FAIL:unknown?Status.INCONCLUSIVE:Status.PASS;
        if(forbidden){String reason=differences.stream().filter(c->!c.permitted()).map(R8EditDiff.Change::reason).findFirst().orElse("Changed typed relation lacks exact original authorization");diagnostics.add(Diagnostic.simple(R8Product.Stage.EDIT_CHECK,"E_PRESERVATION_MISMATCH","PRESERVATION",Severity.ERROR,reason,base.contractRef(),Effects.NO_EFFECT));}
        if(unknown){String reason="Original/candidate relation closure unresolved: "+String.join("; ",base.original.unresolved)+"; "+String.join("; ",graph.unresolved);diagnostics.add(Diagnostic.simple(R8Product.Stage.EDIT_CHECK,"E_REQUIRED_UNRESOLVED","PRESERVATION",Severity.ERROR,reason,base.contractRef(),Effects.NO_EFFECT));}
        List<Map<String,Object>> required=new ArrayList<>(relations.permissions());
        for(R8EditDiff.Change change:differences)required.add(permission(change.selector(),permissionKind(change),change.reason(),none("No individual relation difference for structural fragment"),base.contractRef()));
        Map<String,Object> structure=Json.obj("schema","AIC.StructureMap/1","identity",store.identity().wire(),"attempt_id",attempt,
                "original_base_ref",base.base().wire(),"candidate_ref",candidate.wire(),"descriptor_sha256",descriptorHash(),
                "identity_entries",identityEntries(base,graph,candidate,differences),"original_relation_graph_ref",beforeGraph.wire(),"candidate_relation_graph_ref",afterGraph.wire(),
                "original_to_candidate_relation_differences",relations.differences(),"required_permissions",required,"structural_comparison_state",wireStatus(status));
        ContentRef structureRef=store.putJson(prefix+"-structure",REVISION,"StructureMap",structure);
        List<Map<String,Object>> wireDifferences=differences.stream().map(c->differenceWire(base,c)).toList();
        Map<String,Object> report=Json.obj("schema","AIC.EditObservation/2","identity",store.identity().wire(),"attempt_id",attempt,"base_ref",base.base().wire(),"candidate_ref",candidate.wire(),"contract_ref",base.contractRef().wire(),"patch_ref",patch.wire(),"differences",wireDifferences,"status",wireStatus(status),"diagnostics",diagnostics.stream().map(Diagnostic::wire).toList());
        ContentRef observation=store.putJson(prefix+"-observation",EDIT,"EditObservation",report);
        ContentRef full=retain(base,prefix+"-full-semantic-diff",Json.obj("schema","AIC.R8.FullSemanticDiff/1","identity",store.identity().wire(),"attempt_id",attempt,"structure_map_ref",structureRef.wire(),"edit_observation_ref",observation.wire(),"required_permissions",required));
        return new Comparison(status,observation,structureRef,full,diagnostics);
    }

    private Comparison retainComparisonFailure(Baseline base,String attempt,ContentRef candidate,ContentRef patch,AicException failure,String prefix){
        Status status=switch(failure.code()){case "E_PRESERVATION_MISMATCH"->Status.FAIL;case "E_LIMIT","E_RESOURCE_LIMIT","E_PERMISSION","E_ENFORCEMENT_UNAVAILABLE"->Status.BLOCKED;case "E_REQUIRED_UNRESOLVED"->Status.INCONCLUSIVE;default->Status.UNKNOWN;};
        Diagnostic diagnostic=Diagnostic.simple(R8Product.Stage.EDIT_CHECK,failure.code(),"PRESERVATION",Severity.ERROR,failure.getMessage(),base.contractRef(),Effects.NO_EFFECT);
        Map<String,Object> structure=Json.obj("schema","AIC.StructureMap/1","identity",store.identity().wire(),"attempt_id",attempt,"original_base_ref",base.base().wire(),"candidate_ref",candidate.wire(),"descriptor_sha256",descriptorHash(),"identity_entries",List.of(),"original_relation_graph_ref",base.structureRef().wire(),"candidate_relation_graph_ref",none("Complete independent comparison unavailable").wire(),"original_to_candidate_relation_differences",List.of(),"required_permissions",List.of(),"structural_comparison_state",wireStatus(status));
        ContentRef structureRef=store.putJson(prefix+"-structure",REVISION,"StructureMap",structure);
        Map<String,Object> report=Json.obj("schema","AIC.EditObservation/2","identity",store.identity().wire(),"attempt_id",attempt,"base_ref",base.base().wire(),"candidate_ref",candidate.wire(),"contract_ref",base.contractRef().wire(),"patch_ref",patch.wire(),"differences",List.of(),"status",wireStatus(status),"diagnostics",List.of(diagnostic.wire()));
        ContentRef observation=store.putJson(prefix+"-observation",EDIT,"EditObservation",report);
        ContentRef full=retain(base,prefix+"-full-semantic-diff",Json.obj("schema","AIC.R8.FullSemanticDiff/1","identity",store.identity().wire(),"attempt_id",attempt,"structure_map_ref",structureRef.wire(),"edit_observation_ref",observation.wire(),"required_permissions",List.of()));
        return new Comparison(status,observation,structureRef,full,List.of(diagnostic));
    }
    private List<RelationRow> relationRows(Baseline base,R8EditGraph graph,ContentRef descriptor,String prefix){
        List<RelationRow> rows=new ArrayList<>();int ordinal=0;
        for(Relation relation:new LinkedHashSet<>(graph.relations)){
            store.checkpointGuarded();
            ContentRef value=retain(base,prefix+"-relation-"+ordinal++,Json.obj("kind",relation.kind(),"producer",relation.producer().wire(),"consumer",relation.consumer().wire(),"value",relation.value()));
            Map<String,Object> wire=Json.obj("kind",relation.kind(),"producer",relation.producer().wire(),"consumer",relation.consumer().wire(),"binding_contract_ref",descriptor.wire(),"relation_value_ref",value.wire(),"proof_ref",(relation.proof()==null?value:relation.proof()).wire());
            R8Schema.ofAsset(REVISION).validate("TypedRelation",wire);rows.add(new RelationRow(relation,wire));
        }
        return List.copyOf(rows);
    }
    private RelationComparison compareRelations(Baseline base,R8EditGraph candidate,List<RelationRow> before,List<RelationRow> after,List<R8EditDiff.Change> changes,String prefix){
        List<Map<String,Object>> differences=new ArrayList<>(),permissions=new ArrayList<>();Set<Integer> taken=new HashSet<>();boolean forbidden=false,unknown=false;
        for(RelationRow original:before){
            Relation r=original.relation();Selector producer=R8EditDiff.mapSelector(base.contract,base.original,candidate,r.producer()),consumer=R8EditDiff.mapSelector(base.contract,base.original,candidate,r.consumer());
            List<Integer> matches=new ArrayList<>();
            for(int i=0;i<after.size();i++)if(!taken.contains(i)){Relation next=after.get(i).relation();if(r.kind().equals(next.kind())&&producer.equals(next.producer())&&consumer.equals(next.consumer()))matches.add(i);}
            Integer match=matches.stream().filter(i->Objects.equals(r.value(),after.get(i).relation().value())).findFirst().orElse(matches.size()==1?matches.get(0):null);
            if(match!=null)taken.add(match);
            RelationRow next=match==null?null:after.get(match);
            boolean same=next!=null&&r.kind().equals(next.relation().kind())&&r.producer().equals(next.relation().producer())&&r.consumer().equals(next.relation().consumer())&&Objects.equals(r.value(),next.relation().value());
            boolean mapped=next!=null&&(!producer.equals(r.producer())||!consumer.equals(r.consumer()));
            boolean required=base.contract.relations.stream().anyMatch(p->p.kind().equals(r.kind())&&p.producer().covers(r.producer())&&p.consumer().covers(r.consumer()));
            List<R8EditDiff.Change> actualChanges=changes.stream().filter(c->touches(c.selector(),r.producer())||touches(c.selector(),r.consumer())).toList();
            String classification,reason;
            if(same){classification="UNCHANGED";reason="Exact independently observed typed relation retained";}
            else if(matches.size()>1&&match==null){classification="UNKNOWN";reason="Ambiguous changed relation correspondence";unknown=true;}
            else if(r.proof()!=null&&next==null){classification="UNKNOWN";reason="Corresponding actual independent relation evidence unavailable";unknown=true;}
            else if(actualChanges.stream().anyMatch(c->!c.permitted())||required&&next==null||required&&r.proof()!=null&&!Objects.equals(r.value(),next.relation().value())){classification="FORBIDDEN";reason="Required relation or forbidden original fragment changed";forbidden=true;}
            else if(mapped&&!actualChanges.isEmpty()&&actualChanges.stream().allMatch(c->c.kind().equals("RENAMED"))){classification="PERMITTED_RENAME_CLOSURE";reason="Authorized identity normalization and exact actual endpoints";}
            else if(!required&&!actualChanges.isEmpty()){classification="PERMITTED_EXPLICIT";reason="Actual affected structural fragments have explicit original grants";}
            else{classification="REQUIRES_AUTHORIZATION";reason="No independently verified original permission for this changed relation";forbidden=true;}
            Map<String,Object> delta=relationDelta(original,next,classification,reason,base.contractRef());differences.add(delta);
            if(!same){ContentRef proof=retain(base,prefix+"-relation-delta-"+differences.size(),delta);permissions.add(permission(r.consumer(),"REFERENCE_CLOSURE",reason,proof,base.contractRef()));}
        }
        for(int i=0;i<after.size();i++)if(!taken.contains(i)){
            RelationRow row=after.get(i);Relation relation=row.relation();boolean allowed=changes.stream().anyMatch(c->c.permitted()&&(touches(R8EditDiff.mapSelector(base.contract,base.original,candidate,c.selector()),relation.consumer())||touches(R8EditDiff.mapSelector(base.contract,base.original,candidate,c.selector()),relation.producer())));
            boolean unavailable=!allowed&&relation.proof()!=null;String reason=allowed?"Added relation follows an explicit changed fragment":unavailable?"Original independent evidence for observed candidate relation unavailable":"Added relation lacks exact structural permission";
            Map<String,Object> delta=relationDelta(null,row,allowed?"PERMITTED_EXPLICIT":unavailable?"UNKNOWN":"REQUIRES_AUTHORIZATION",reason,base.contractRef());differences.add(delta);if(unavailable)unknown=true;else if(!allowed)forbidden=true;
            ContentRef proof=retain(base,prefix+"-relation-delta-"+differences.size(),delta);permissions.add(permission(relation.consumer(),"REFERENCE_CLOSURE",reason,proof,base.contractRef()));
        }
        return new RelationComparison(List.copyOf(differences),List.copyOf(permissions),forbidden,unknown);
    }
    private static boolean touches(Selector a,Selector b){return a.entity().key().equals(b.entity().key())&&(prefix(a.path(),b.path())||prefix(b.path(),a.path()));}
    private static Map<String,Object> relationDelta(RelationRow before,RelationRow after,String classification,String reason,ContentRef permission){
        return Json.obj("before",tagValue(before==null?null:before.wire()),"after",tagValue(after==null?null:after.wire()),"classification",classification,"permission_ref",permission.wire(),"reason",reason);
    }
    private static String permissionKind(R8EditDiff.Change change){return switch(change.kind()){case "ADDED"->"ADD";case "DELETED"->"DELETE";case "MOVED"->"MOVE";case "RENAMED"->"RENAME";case "REWIRED"->"REFERENCE_CLOSURE";default->"FIELD_EXACT";};}
    private static Map<String,Object> permission(Selector selector,String kind,String reason,ContentRef relation,ContentRef scope){return Json.obj("selector",selector.wire(),"kind",kind,"reason",reason,"affected_relation_ref",relation.wire(),"expected_scope_ref",scope.wire());}
    private static Map<String,Object> differenceWire(Baseline base,R8EditDiff.Change change){Map<String,Object> wire=new LinkedHashMap<>(change.wire());if(change.before()==null&&base.absence.present()){
        Map<String,Object> witness=base.store.readJson(base.absence);if(Objects.equals(change.selector().entity().wire(),witness.get("entity"))&&Objects.equals(change.selector().path().stream().map(Step::wire).toList(),witness.get("field_path")))wire.put("before",Json.obj("state","ABSENT","witness_ref",base.absence.wire()));
        }return wire;
    }

    private static List<Map<String,Object>> identityEntries(Baseline base,R8EditGraph candidate,ContentRef candidateRaw,List<R8EditDiff.Change> differences){
        List<Map<String,Object>> entries=new ArrayList<>();Set<String> seen=new HashSet<>();
        for(Entity before:base.original.entities.values()){
            Entity after=candidate.get(R8EditDiff.currentEntity(base.contract,base.original,candidate,before.ref()));if(after!=null)seen.add(after.ref().key());
            String kind=after==null?"DELETED":!before.ref().id().equals(after.ref().id())?"RENAMED":differences.stream().anyMatch(c->c.kind().equals("MOVED")&&c.selector().entity().equals(before.ref()))?"MOVED":"RETAINED";
            entries.add(identityEntry(kind,identity(before),after==null?null:identity(after),actualPosition(base.original,before),after==null?null:actualPosition(candidate,after),span(base.original,before.address(),base.base()),after==null?tagValue(null):span(candidate,after.address(),candidateRaw),base.contractRef()));
        }
        for(Entity after:candidate.entities.values())if(!seen.contains(after.ref().key()))entries.add(identityEntry("ADDED",null,identity(after),null,actualPosition(candidate,after),tagValue(null),span(candidate,after.address(),candidateRaw),base.contractRef()));
        Set<Nested> matched=new HashSet<>();
        for(Nested before:base.original.nested){EntityRef owner=R8EditDiff.currentEntity(base.contract,base.original,candidate,before.owner().ref());List<Step> mapped=R8EditDiff.mappedPath(base.contract,before.owner().ref(),before.path());Nested after=candidate.nested.stream().filter(n->n.owner().ref().equals(owner)&&n.path().equals(mapped)&&n.kind().equals(before.kind())).findFirst().orElse(null);if(after!=null)matched.add(after);
            String kind=after==null?"DELETED":!before.id().equals(after.id())?"RENAMED":"RETAINED";
            entries.add(identityEntry(kind,before.wire(),after==null?null:after.wire(),null,null,span(base.original,before.address(),base.base()),after==null?tagValue(null):span(candidate,after.address(),candidateRaw),base.contractRef()));
        }
        for(Nested after:candidate.nested)if(!matched.contains(after))entries.add(identityEntry("ADDED",null,after.wire(),null,null,tagValue(null),span(candidate,after.address(),candidateRaw),base.contractRef()));
        return List.copyOf(entries);
    }
    private static Map<String,Object> identityEntry(String kind,Object before,Object after,Position old,Position next,Map<String,Object> oldSpan,Map<String,Object> newSpan,ContentRef authorization){return Json.obj("kind",kind,"before",tagValue(before),"after",tagValue(after),"before_location",tagValue(old==null?null:old.wire()),"after_location",tagValue(next==null?null:next.wire()),"old_source_span",oldSpan,"new_source_span",newSpan,"authorization_ref",authorization.wire());}
    private static Map<String,Object> span(R8EditGraph graph,List<Object> path,ContentRef raw){R8SymbolJson.Span span=graph.spans.get(path);return span==null?R8StageJournal.unknown("Actual declaration source span unavailable"):R8StageJournal.known(Json.obj("source_ref",raw.wire(),"start_byte",Integer.toString(span.startByte()),"end_byte",Integer.toString(span.endByte())));}
    private static Map<String,Object> tagValue(Object value){return value==null?R8StageJournal.na("No corresponding occurrence"):R8StageJournal.known(value);}
    private static String wireStatus(Status status){return status==Status.INCONCLUSIVE?"UNKNOWN":status.name();}
    private ContentRef retain(Baseline base,String id,Object value){return metadata(store,base.limits,id,value);}
    private static List<ContentRef> list(ContentRef... values){LinkedHashSet<ContentRef> result=new LinkedHashSet<>();for(ContentRef v:values)if(v!=null&&v.present())result.add(v);return List.copyOf(result);}
}
