package aic;

import aic.R8CodecRegistry.*;
import aic.R8EvidenceStore.ContentRef;
import aic.R8SymbolJson.*;
import static aic.R8EditGraph.*;
import static aic.R8EditTransaction.*;
import java.util.*;

/** Actual original-base repair admission. The diagnostic, immutable lexical occurrence and original grant must agree. */
final class R8EditRepair implements R8RepairAdmission.DefectResolver {
    private record Missing(List<Object> address,Span parentSpan,String kind){Missing{address=List.copyOf(address);}}
    private record Projection(Object value,List<Missing> missing,Map<List<Object>,Span> spans){ }
    private record Defect(Selector selector,Fragment fragment,String kind,Span span){ }
    private final R8EvidenceStore store;
    private final R8RequestScope.Matched scope;
    private final R8FormatCodec.Selection selection;
    private final ContentRef originalValidation;
    private final R8EditEvidence evidence;
    private final String prefix;
    private final Map<String,Baseline> resolved=new LinkedHashMap<>();
    R8EditRepair(R8EvidenceStore store,R8RequestScope.Matched scope,R8FormatCodec.Selection selection,
                 ContentRef originalValidation,R8EditEvidence evidence,String prefix){
        this.store=Objects.requireNonNull(store);this.scope=Objects.requireNonNull(scope);this.selection=Objects.requireNonNull(selection);
        this.originalValidation=Objects.requireNonNull(originalValidation);this.evidence=Objects.requireNonNull(evidence);this.prefix=Objects.requireNonNull(prefix);
    }
    Baseline baseline(String attempt){Baseline base=resolved.get(attempt);if(base==null)throw blocked("Actual repair baseline was not resolved for this attempt");return base;}
    @Override public synchronized R8RepairAdmission.Baseline observe(R8RepairAdmission.Context context){
        scope.requireCurrent(store);same(store.identity(),context.identity(),"Repair run");same(scope.requestRef(),context.request(),"Original repair request");same(scope.authorizationRef(),context.authorization(),"Original repair authorization");
        return resolve(context.next().attemptId(),context.originalBase(),context.editContract(),context.authorization(),context.diagnostic(),context.previousGeneration(),context.failureClass());
    }
    /** Resolve the same actual original defect for an explicitly authorized direct repair, without a model attempt or repair dispatch. */
    synchronized Baseline admitDirect(String attempt){
        scope.requireCurrent(store);
        if(scope.directEdit()==null||!scope.directEdit().causalDiagnostic().present())throw blocked("Direct repair lacks exact approved original diagnostic");
        Map<String,Object> envelope=store.readJson(scope.requestRef());same("REPAIR",envelope.get("operation"),"Direct repair original operation");
        R8RepairAdmission.Baseline observed=resolve(attempt,R8ModelAttemptRecord.taggedRef(envelope.get("base_symbol")),
                R8ModelAttemptRecord.taggedRef(envelope.get("edit_contract")),scope.authorizationRef(),scope.directEdit().causalDiagnostic(),
                none("Direct repair has no previous model generation"),R8RepairAdmission.FailureClass.DECLARED_BASE_DEFECT);
        if(observed.baseClass()==R8RepairAdmission.BaseClass.VALID_BASE)throw blocked("Direct REPAIR requires an actual original-base defect");
        return baseline(attempt);
    }
    private R8RepairAdmission.Baseline resolve(String attempt,ContentRef base,ContentRef editContract,ContentRef authorization,
                                               ContentRef causalDiagnostic,ContentRef previousGeneration,R8RepairAdmission.FailureClass failureClass){
        store.verifyPresent(originalValidation);Map<String,Object> validation=store.readJson(originalValidation);
        same(selection.formatProfile,validation.get("format_profile"),"Actual original validated format");same(selection.semanticProfile,validation.get("semantic_profile"),"Actual original validated semantics");
        R8Schema.ofAsset("DP05_FinalValidationArtifacts.schema.json").validate("ValidationRecord",validation);
        same(store.readJson(scope.requestRef()).get("target_profile"),validation.get("target_profile"),"Actual original validated target");
        if(!base.equals(ContentRef.read(validation.get("raw_ref")))&&!base.equals(ContentRef.read(validation.get("canonical_ref"))))throw blocked("Original-base validation evidence identifies different bytes");
        String id=prefix+"-"+attempt;Baseline baseline;
        R8RepairAdmission.BaseClass kind;ContentRef proof,permitted,eligible=none("No prior scope-closure preservation comparison required");
        if("PASS".equals(validation.get("status"))){
            baseline=admit(store,scope,selection,originalValidation,evidence.journal(),id);kind=R8RepairAdmission.BaseClass.VALID_BASE;proof=originalValidation;permitted=baseline.contractRef();
            if(failureClass==R8RepairAdmission.FailureClass.SCOPE_CLOSURE_MISS){
                store.verifyPresent(previousGeneration);Map<String,Object> generation=store.readJson(previousGeneration);
                String previous=Json.text(Json.object(generation.get("identity")).get("attempt_id"));
                Map<String,Object> priorValidation=store.readJson(ContentRef.read(generation.get("validator_result_ref")));ContentRef actualCandidate=ContentRef.read(priorValidation.get("raw_ref"));R8EditEvidence.Comparison readOnly=evidence.compare(baseline,previous,actualCandidate,none("Prior failure was evaluated from actual validated candidate bytes"),ContentRef.read(generation.get("validator_result_ref")),id+"-scope-failed");
                if(readOnly.status()!=R8StageJournal.Status.PASS)throw blocked("Prior scope-miss candidate does not independently establish original preservation");eligible=readOnly.observation();
            }
        }else{
            ContentRef priorProof=none("Initial original defect"),priorScope=none("Initial original defect"),originalDiagnostic=causalDiagnostic;
            if(previousGeneration.present()){
                Map<String,Object> generation=store.readJson(previousGeneration);R8Schema.ofAsset(R8ModelAttemptRecord.MODEL).validate("GenerationRecord",generation);
                Map<String,Object> previousRequest=store.readJson(ContentRef.read(generation.get("request_ref")));R8Schema.ofAsset(R8ModelAttemptRecord.MODEL).validate("ModelRequest",previousRequest);
                ContentRef planRef=ContentRef.read(previousRequest.get("repair_cause_ref"));if(!planRef.present())throw blocked("Previous failed attempt lacks admitted original-defect lineage");
                Map<String,Object> previousPlan=store.readJson(planRef);R8Schema.ofAsset(R8ModelAttemptRecord.MODEL).validate("RepairPlan",previousPlan);
                same(base,ContentRef.read(previousPlan.get("original_base_ref")),"Prior repair immutable base");same(editContract,ContentRef.read(previousPlan.get("original_edit_contract_ref")),"Prior repair immutable edit contract");same(authorization,ContentRef.read(previousPlan.get("authorization_ref")),"Prior repair immutable authorization");
                priorProof=ContentRef.read(previousPlan.get("defect_baseline_ref"));priorScope=ContentRef.read(previousPlan.get("permitted_repair_scope_ref"));store.verifyPresent(priorProof);store.verifyPresent(priorScope);
                Map<String,Object> proofBody=store.readJson(priorProof);
                if("DECLARED_MISSING_FIELD".equals(previousPlan.get("base_class")))originalDiagnostic=verifyWitnessOriginal(store,base,proofBody);
                else if("STRUCTURAL_INVALID_REFERENCE".equals(previousPlan.get("base_class"))){R8Schema.ofAsset(REVISION).validate("StructureMap",proofBody);same(base,ContentRef.read(proofBody.get("original_base_ref")),"Prior structural proof original base");List<Object> required=array(proofBody.get("required_permissions"));if(required.size()!=1)throw blocked("Prior original invalid reference scope is not unique");Map<String,Object> fragment=store.readJson(ContentRef.read(Json.object(required.get(0)).get("affected_relation_ref")));originalDiagnostic=ContentRef.read(fragment.get("diagnostic_ref"));}
                else throw blocked("Prior repair has no adopted original-defect proof");
            }
            Map<String,Object> diagnostic=store.readJson(originalDiagnostic);R8Schema.ofAsset("DP19_Evidence.draft.schema.json").validate("Diagnostic",diagnostic);
            if(!Json.array(validation.get("diagnostics")).contains(diagnostic))throw blocked("Actual original semantic validation does not establish this diagnostic");
            if(!Set.of("FAIL","REJECTED").contains(validation.get("status")))throw blocked("Original validation did not observe a definite known defect");
            Map<String,Object> envelope=store.readJson(scope.requestRef());ContentRef contractRef=R8ModelAttemptRecord.taggedRef(envelope.get("edit_contract"));same(editContract,contractRef,"Original repair contract");
            Map<String,Object> contractValue=store.readJson(contractRef);R8Schema.ofAsset(EDIT).validate("EditContract",contractValue);Contract contract=new Contract(contractRef,contractValue);
            same(base,contract.base,"Original edit base");same(authorization,contract.authorization,"Original edit authorization");same(selection.formatProfile,contractValue.get("base_format"),"Original format profile");same(selection.semanticProfile,contractValue.get("target_semantics"),"Original semantic profile");
            Span diagnosed=sourceSpan(diagnostic,base);R8EditGraph graph;Defect defect=null;
            try {graph=decode(store,scope.grant().profile(),selection,base);}catch(R8SymbolJson.Fault structural){
                if(!Set.of("REQUIRED_FIELD_MISSING","WRONG_ARITY").contains(structural.reason())||!intersects(diagnosed,structural.span()))throw blocked("Raw original structural defect has no unique admitted missing-position proof");
                Projection partial=projectOriginal(base);if(partial.missing().size()!=1)throw blocked("Original missing positions are not unique");
                graph=new R8EditGraph(mutableMap(partial.value()),partial.spans(),store::checkpointGuarded);
                Missing missing=partial.missing().get(0);defect=selectMissing(graph,contract,missing,diagnosed);
            }
            validateGrant(graph,contract);
            if(defect==null)defect=phiMissing(graph,contract,diagnosed);
            ContentRef structure=metadata(store,scope.grant().profile(),id+"-original-structure",inventory(graph,base)),witness=none("No lexical absence in original");
            if(defect!=null){
                if(!Set.of("REQUIRED_FIELD_MISSING","WRONG_ARITY","PHI_INCOMING_MISMATCH","PHI_PREDECESSOR_SET","E_PHI").contains(Json.text(diagnostic.get("category")))&&!"E_PHI".equals(diagnostic.get("code")))throw blocked("Causal diagnostic is not a specific original absence");
                witness=priorProof.present()?priorProof:retainWitness(base,contract,graph,defect,originalDiagnostic,id);if(priorProof.present()){Map<String,Object> retained=store.readJson(witness);same(defect.selector().entity(),EntityRef.read(retained.get("entity")),"Immutable original witnessed entity");same(defect.selector().path(),steps(retained.get("field_path")),"Immutable original witnessed field");same(priorProof,priorScope,"Immutable original absence scope");}kind=R8RepairAdmission.BaseClass.DECLARED_MISSING_FIELD;proof=witness;permitted=witness;
            }else{
                R8EditGraph diagnosedGraph=graph;List<UnresolvedReference> uses=graph.unresolvedReferences.stream().filter(r->intersects(diagnosed,diagnosedGraph.spans.get(r.address()))).toList();
                if(uses.size()!=1||graph.unresolvedReferences.size()!=1||graph.unresolved.size()!=1)throw blocked("Actual invalid-reference occurrence is not independently unique");
                UnresolvedReference use=uses.get(0);Selector selector=use.consumer();if(!contract.permits(selector)||contract.protects(selector))throw preservation("Actual invalid reference is outside original grant");
                Fragment fragment=graph.fragment(selector.entity(),selector.path(),false);same(use.id(),fragment.value(),"Actual invalid lexical reference");
                structure=priorProof.present()?priorProof:retainInvalidReference(attempt,causalDiagnostic,graph,contract,selector,fragment,structure,id);if(priorProof.present()){Map<String,Object> retained=store.readJson(structure);Map<String,Object> required=Json.object(array(retained.get("required_permissions")).get(0));same(selector.wire(),required.get("selector"),"Immutable original invalid-reference field");same(priorProof,priorScope,"Immutable original invalid-reference scope");}kind=R8RepairAdmission.BaseClass.STRUCTURAL_INVALID_REFERENCE;proof=structure;permitted=structure;
            }
                        baseline=new Baseline(store,scope,contract,graph,originalValidation,structure,witness,selection,"UNIQUE_PARSEABLE_DEFECT");
            if(failureClass==R8RepairAdmission.FailureClass.SCOPE_CLOSURE_MISS){Map<String,Object> generation=store.readJson(previousGeneration);String previous=Json.text(Json.object(generation.get("identity")).get("attempt_id"));ContentRef validationRef=ContentRef.read(generation.get("validator_result_ref"));Map<String,Object> candidateValidation=store.readJson(validationRef);ContentRef actualCandidate=ContentRef.read(candidateValidation.get("raw_ref"));R8EditEvidence.Comparison readOnly=evidence.compare(baseline,previous,actualCandidate,none("Actual prior candidate evaluated against exact original"),validationRef,id+"-scope-failed");if(readOnly.status()!=R8StageJournal.Status.PASS)throw blocked("Prior scope-miss repair lacks actual original preservation");eligible=readOnly.observation();}
        }
        resolved.put(attempt,baseline);
        return new R8RepairAdmission.Baseline(kind,base,baseline.contractRef(),causalDiagnostic,proof,permitted,eligible);
    }
    static ContentRef verifyWitnessOriginal(R8EvidenceStore store,ContentRef base,Map<String,Object> witness){
        R8Schema.ofAsset(EDIT).validate("AbsentPathWitness",witness);same(base,ContentRef.read(witness.get("base_ref")),"Witness exact original base");same(base.sha256(),witness.get("base_hash"),"Witness exact original digest");same(descriptorHash(),witness.get("schema_descriptor_hash"),"Witness descriptor generation");
        ContentRef diagnostic=ContentRef.read(witness.get("diagnostic_ref"));store.verifyPresent(diagnostic);Map<String,Object> actual=store.readJson(diagnostic);R8Schema.ofAsset("DP19_Evidence.draft.schema.json").validate("Diagnostic",actual);sourceSpan(actual,base);
        Map<String,Object> parent=store.readJson(ContentRef.read(witness.get("observed_parent_ref")));same(base,ContentRef.read(parent.get("base_ref")),"Witness actual original parent");same(diagnostic,ContentRef.read(parent.get("original_diagnostic_ref")),"Witness original diagnostic lineage");
        ContentRef validation=ContentRef.read(parent.get("original_validation_ref"));Map<String,Object> record=store.readJson(validation);R8Schema.ofAsset("DP05_FinalValidationArtifacts.schema.json").validate("ValidationRecord",record);
        if(!base.equals(ContentRef.read(record.get("raw_ref")))&&!base.equals(ContentRef.read(record.get("canonical_ref"))))throw blocked("Witness original validation belongs to different bytes");if(!Set.of("FAIL","REJECTED").contains(record.get("status"))||!array(record.get("diagnostics")).contains(actual))throw blocked("Witness original validation does not establish exact observed defect");return diagnostic;
    }
    private static Span sourceSpan(Map<String,Object> diagnostic,ContentRef base){Map<String,Object> tag=Json.object(diagnostic.get("source_span"));if(!"KNOWN".equals(tag.get("state")))throw blocked("Original defect exact raw source span unavailable");Map<String,Object> span=Json.object(tag.get("value"));same(base,ContentRef.read(span.get("source_ref")),"Original defect raw bytes");return new Span(Math.toIntExact(R8Budget.unsigned(span.get("start_byte"))),Math.toIntExact(R8Budget.unsigned(span.get("end_byte"))));}
    private static boolean intersects(Span a,Span b){return b!=null&&a.startByte()<=b.endByte()&&b.startByte()<=a.endByte();}
    private static Defect selectMissing(R8EditGraph graph,Contract contract,Missing missing,Span diagnosed){
        if(!intersects(diagnosed,missing.parentSpan()))throw blocked("Actual missing fragment parent differs from causal diagnostic");
        List<Defect> found=new ArrayList<>();
        for(Selector selector:contract.allowed){
            try{Fragment f=graph.fragment(selector.entity(),selector.path(),true);if(!f.present()&&f.address().equals(missing.address())&&!contract.protects(Selector.exact(selector.entity(),selector.path())))found.add(new Defect(Selector.exact(selector.entity(),selector.path()),f,missing.kind(),missing.parentSpan()));}catch(AicException unavailable){/* Not an exact selectable original path. */}
        }
        if(found.size()!=1)throw blocked("No single authorized exact path selects the actual absent field or ordered slot");return found.get(0);
    }
    private static Defect phiMissing(R8EditGraph graph,Contract contract,Span diagnosed){
        List<Defect> found=new ArrayList<>();for(Entity phi:graph.entities.values())if(phi.ref().kind().equals("PHI")&&intersects(diagnosed,graph.spans.get(phi.address()))){
            Set<String> expected=new LinkedHashSet<>();for(Entity edge:graph.entities.values())if(edge.ref().kind().equals("EDGE")&&Objects.equals(edge.ref().function(),phi.ref().function())&&Objects.equals(Json.object(edge.value()).get("target"),phi.ref().block()))expected.add(edge.ref().id());
            for(Object item:array(Json.object(phi.value()).get("incomings")))expected.remove(Json.text(Json.object(item).get("edge_id")));
            if(expected.size()!=1)continue;List<Step> path=List.of(Step.incoming(expected.iterator().next()));Selector selector=Selector.exact(phi.ref(),path);if(!contract.permits(selector)){path=List.of(Step.field("incomings"),path.get(0));selector=Selector.exact(phi.ref(),path);}if(contract.permits(selector)&&!contract.protects(selector)){Fragment f=graph.fragment(phi,path,true);if(!f.present())found.add(new Defect(selector,f,"PHI_INCOMING_EDGE",graph.spans.get(phi.address())));}
        }if(found.size()>1)throw blocked("Multiple distinguishable original Phi absence positions");return found.isEmpty()?null:found.get(0);
    }
    private ContentRef retainWitness(ContentRef base,Contract contract,R8EditGraph graph,Defect defect,ContentRef diagnostic,String id){
        List<Object> p=defect.fragment().address();if(p.isEmpty())throw blocked("Original missing fragment has no actual parent");Object parent=at(graph.root,p.subList(0,p.size()-1));
        ContentRef observed=metadata(store,scope.grant().profile(),id+"-missing-parent",Json.obj("base_ref",base.wire(),"selector",defect.selector().wire(),"observed_parent",parent,"raw_span",defect.span().wire(),"original_validation_ref",originalValidation.wire(),"original_diagnostic_ref",diagnostic.wire()));
        ContentRef neighbors=none("Named object field identity is unique independent of position");
        if(!defect.kind().equals("OBJECT_FIELD")){
            List<Object> coordinates=p.stream().map(x->x instanceof Integer i?Integer.toString(i):x).toList();
            neighbors=metadata(store,scope.grant().profile(),id+"-missing-neighbors",Json.obj("base_ref",base.wire(),"projected_path",coordinates,"observed_parent",parent,"actual_selector",defect.selector().wire(),"raw_span",defect.span().wire()));
        }
        Map<String,Object> witness=Json.obj("schema","AIC.AbsentPathWitness/1","witness_id",id+"-absence","base_ref",base.wire(),"base_hash",base.sha256(),"entity",defect.selector().entity().wire(),"field_path",defect.selector().path().stream().map(Step::wire).toList(),"schema_descriptor_hash",descriptorHash(),"absence_kind",defect.kind(),"observed_parent_ref",observed.wire(),"neighbor_identity_ref",neighbors.wire(),"diagnostic_ref",diagnostic.wire(),"authorization_ref",contract.authorization.wire());
        return store.putJson(id+"-absence-witness",EDIT,"AbsentPathWitness",witness);
    }
    private ContentRef retainInvalidReference(String attempt,ContentRef diagnostic,R8EditGraph graph,Contract contract,Selector selector,Fragment fragment,ContentRef inventory,String id){
        ContentRef cause=metadata(store,scope.grant().profile(),id+"-invalid-original-fragment",Json.obj("base_ref",contract.base.wire(),"selector",selector.wire(),"actual_lexical_value",fragment.value(),"diagnostic_ref",diagnostic.wire()));
        List<Map<String,Object>> entries=new ArrayList<>();for(Entity entity:graph.entities.values())entries.add(Json.obj("kind","RETAINED","before",R8StageJournal.known(identity(entity)),"after",R8StageJournal.na("No candidate exists during defect admission"),"before_location",R8StageJournal.na("Exact declaration in retained original inventory"),"after_location",R8StageJournal.na("No candidate"),"old_source_span",R8StageJournal.unknown("See retained original inventory and exact raw source"),"new_source_span",R8StageJournal.na("No candidate"),"authorization_ref",contract.ref.wire()));
        Map<String,Object> required=Json.obj("selector",selector.wire(),"kind","FIELD_EXACT","reason","Actual uniquely identified invalid reference lexical occurrence","affected_relation_ref",cause.wire(),"expected_scope_ref",contract.ref.wire());
        Map<String,Object> structure=Json.obj("schema","AIC.StructureMap/1","identity",store.identity().wire(),"attempt_id",attempt,"original_base_ref",contract.base.wire(),"candidate_ref",none("No candidate during original defect admission").wire(),"descriptor_sha256",descriptorHash(),"identity_entries",entries,"original_relation_graph_ref",inventory.wire(),"candidate_relation_graph_ref",none("No candidate during original defect admission").wire(),"original_to_candidate_relation_differences",List.of(),"required_permissions",List.of(required),"structural_comparison_state","PASS");
        return store.putJson(id+"-invalid-original-structure",REVISION,"StructureMap",structure);
    }

    private Projection projectOriginal(ContentRef base){R8Budget.Profile limits=scope.grant().profile();long cap=Math.min(limits.cap("per_file_bytes"),limits.streamCap());Node node=R8SymbolJson.parse(store.readVerified(base),cap,Math.toIntExact(limits.cap("parse_depth")),store::checkpointGuarded);return project(CODEC.definition("Root"),node,List.of(),true);}
    private Projection project(Descriptor input,Node node,List<Object> path,boolean permitMissing){
        store.checkpointGuarded();Descriptor descriptor=CODEC.resolve(input);
        if(descriptor instanceof Union union){
            Dispatch dispatch=CODEC.dispatch(union);List<Descriptor> alternatives=new ArrayList<>();String key=null;
            if(dispatch.tokenKind())key=node instanceof Str?"STRING":node instanceof Bool?"BOOLEAN":null;
            else if(dispatch.width()&&node instanceof Str text)key=Integer.toString(text.value().length());
            else if(selection.format==R8Product.Format.CANONICAL&&node instanceof Obj object&&object.member(dispatch.field())!=null&&object.member(dispatch.field()).value() instanceof Str text)key=text.value();
            else if(selection.format==R8Product.Format.COMPACT&&node instanceof Arr array&&dispatch.slot()<array.values().size()&&array.values().get(dispatch.slot()) instanceof Str text)key=text.value();
            Integer branch=key==null?null:dispatch.branches().get(key);if(branch!=null)alternatives.add(union.alternatives().get(branch));
            if(selection.format==R8Product.Format.COMPACT&&permitMissing)for(Descriptor alternative:union.alternatives())if(!alternatives.contains(alternative))alternatives.add(alternative);
            List<Projection> possible=new ArrayList<>();for(Descriptor alternative:alternatives)try{possible.add(project(alternative,node,path,permitMissing));}catch(AicException invalid){/* This descriptor branch does not match the immutable raw occurrence. */}
            if(possible.size()!=1)throw invalid("Ambiguous or unavailable actual descriptor branch");return possible.get(0);
        }
        if(descriptor instanceof RecordDef record){
            if(selection.format==R8Product.Format.CANONICAL&&node instanceof Obj object){Map<String,Object> fields=new LinkedHashMap<>();List<Missing> missing=new ArrayList<>();Map<List<Object>,Span> spans=spans(path,node);Set<String> expected=new HashSet<>();for(Field f:record.fields())expected.add(f.name());
                for(Member m:object.members())if(!expected.contains(m.name()))throw invalid("Unknown original named field");
                for(Field field:record.fields()){List<Object> address=append(path,field.name());Member member=object.member(field.name());if(member==null){if(!permitMissing)throw invalid("Absent nested field is not admitted by positional proof");missing.add(new Missing(address,node.span(),"OBJECT_FIELD"));}else{Projection p=project(field.codec(),member.value(),address,permitMissing);fields.put(field.name(),p.value());add(missing,spans,p);}}
                if(missing.size()>1)throw invalid("Multiple original source defects");return new Projection(fields,List.copyOf(missing),spans);
            }
            if(selection.format==R8Product.Format.COMPACT&&node instanceof Arr array){List<Field> fields=record.fields();List<Descriptor> children=fields.stream().map(Field::codec).toList();List<Object> names=fields.stream().map(Field::name).map(v->(Object)v).toList();return positional(array,path,children,names,true,permitMissing);}
            throw invalid("Actual record shape differs");
        }
        if(descriptor instanceof Slots slots&&node instanceof Arr array){List<Object> names=new ArrayList<>();for(int i=0;i<slots.slots().size();i++)names.add(i);return positional(array,path,slots.slots(),names,false,permitMissing);}
        if(descriptor instanceof ListDef list&&node instanceof Arr array){if(array.values().size()<list.min()||list.max()!=null&&array.values().size()>list.max())throw invalid("Unkeyed list cardinality cannot identify missing occurrence");List<Object> values=new ArrayList<>();List<Missing> missing=new ArrayList<>();Map<List<Object>,Span> spans=spans(path,node);int i=0;for(Node child:array.values()){Projection p=project(list.item(),child,append(path,i++),permitMissing);values.add(p.value());add(missing,spans,p);}if(list.unique()&&new HashSet<>(values).size()!=values.size())throw invalid("Duplicate actual unique-list value");return new Projection(values,List.copyOf(missing),spans);}
        Object value=R8FormatCodec.wireValue(node);
        if(descriptor instanceof FormatConstant format){same(format.forFormat(selection.format),value,"Actual original format marker");value=format.canonical();}else validate(descriptor,value);
        return new Projection(value,List.of(),spans(path,node));
    }
    private Projection positional(Arr array,List<Object> path,List<Descriptor> children,List<Object> names,boolean named,boolean permitMissing){int size=array.values().size();if(size==children.size())return align(array,path,children,names,named,-1,permitMissing);if(!permitMissing||size!=children.size()-1)throw invalid("No exact one-slot omission");List<Projection> choices=new ArrayList<>();for(int omitted=0;omitted<children.size();omitted++)try{choices.add(align(array,path,children,names,named,omitted,false));}catch(AicException failure){/* Actual positional alignment cannot match the supplied tokens. */}if(choices.size()!=1)throw invalid("The compact omission has multiple or no descriptor-compatible alignments");return choices.get(0);}
    private Projection align(Arr array,List<Object> path,List<Descriptor> children,List<Object> names,boolean named,int omitted,boolean nested){Map<String,Object> fields=new LinkedHashMap<>();List<Object> values=new ArrayList<>();List<Missing> missing=new ArrayList<>();Map<List<Object>,Span> spans=spans(path,array);int raw=0;for(int i=0;i<children.size();i++){Object key=names.get(i);List<Object> address=append(path,key);if(i==omitted){missing.add(new Missing(address,array.span(),"UNIQUE_ORDERED_SLOT"));if(!named)values.add(null);continue;}Projection p=project(children.get(i),array.values().get(raw++),address,nested);if(named)fields.put((String)key,p.value());else values.add(p.value());add(missing,spans,p);}if(missing.size()>1)throw invalid("Multiple original source defects");return new Projection(named?fields:values,List.copyOf(missing),spans);}
    private static Map<List<Object>,Span> spans(List<Object> path,Node node){Map<List<Object>,Span> positions=new LinkedHashMap<>();positions.put(path,node.span());return positions;}
    private static void add(List<Missing> missing,Map<List<Object>,Span> spans,Projection child){missing.addAll(child.missing());spans.putAll(child.spans());if(missing.size()>1)throw invalid("Multiple source defects cannot establish one exact repair scope");}
}
