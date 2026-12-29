package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8EvidenceStore.Reader;
import aic.R8EvidenceStore.RunIdentity;
import java.math.BigInteger;
import java.math.BigDecimal;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Read-only D19 committed-source and independent observation consumer. */
final class R8EvidenceReadback {
    private static final String EVIDENCE=R8EvidenceStore.EVIDENCE_SCHEMA;
    private static final String PUBLIC="DP18_PublicContracts.candidate.schema.json";
    private static final String GATE="DP19_RevisedResourcePublication.schema.json";
    private static final String GUARD="DP20_RevisedGuardProtocol.schema.json";
    private static final String MODEL="DP03_FinalModelContracts.schema.json";
    private static final Set<String> PURE=Set.of("PARSE_VALIDATE","LOWER","ENCODE","OBJECT_WRITE");
    private static final Set<String> SUCCESS=Set.of("COMPILED","EXECUTED","VERIFIED_WITHIN_SCOPE");
    private R8EvidenceReadback(){}

    enum ReadScope { MANIFEST_AND_REFERENCES, AVAILABLE_CONTENT_HASHES, REQUIRED_CONTENT_HASHES }
    enum FindingState { MATCH, MISMATCH, MISSING, NOT_CHECKED }
    record Finding(ContentRef original,ContentRef current,FindingState state,String reason) {}
    record Stage(ContentRef ref,Map<String,Object> record) {
        String stage(){return text(record,"stage");}
        String status(){return text(record,"status");}
        String operationId(){return text(record,"operation_id");}
        Object attempt(){return record.get("attempt_id");}
        List<ContentRef> inputs(){return refs(record,"input_refs");}
        List<ContentRef> outputs(){return refs(record,"output_refs");}
    }
    record Binding(ContentRef ref,Map<String,Object> record,Stage producer) {
        String role(){return text(record,"role");}
        String slot(){return text(record,"slot_id");}
        ContentRef content(){return R8EvidenceReadback.ref(record,"content");}
    }
    record GateAssessment(boolean accepted,String reason,ContentRef ref) {}
    record Inspection(Map<String,Object> observation,String originalStatus,ContentRef sourceResult,
                      List<Finding> findings,GateAssessment gate,boolean originalLocation) {
        Inspection{findings=List.copyOf(findings);}
    }

    static final class Bundle {
        private final Reader reader;
        private final Path root;
        private final String rootIdentity,owner;
        private final ContentRef marker,result;
        private final RunIdentity identity;
        private final Map<String,Object> manifest,resultBody;
        private final Map<String,ContentRef> inventory=new LinkedHashMap<>();
        private final Map<String,ContentRef> locations=new HashMap<>();
        private final Map<ContentRef,Stage> stages=new LinkedHashMap<>();
        private final List<Binding> bindings=new ArrayList<>();
        private final List<Map<String,Object>> events=new ArrayList<>();
        private final List<Map<String,Object>> builds=new ArrayList<>();
        private final List<ContentRef> profiles;
        private final Map<ContentRef,Set<ContentRef>> edges=new LinkedHashMap<>();
        private final Map<ContentRef,Finding> findings=new LinkedHashMap<>();
        private final Map<ContentRef,Map<String,Object>> parsed=new HashMap<>();
        private final List<Map<String,Object>> diagnostics=new ArrayList<>();
        private final R8Schema evidence=R8Schema.ofAsset(EVIDENCE);
        private boolean graphComplete=true;
        private boolean markerPathMismatch;
        private GateAssessment gate=new GateAssessment(false,"Required publication gate unavailable",ContentRef.notCreated("Gate not observed"));
        private Map<String,Object> origin;

        private Bundle(Reader reader,ContentRef marker){
            this.reader=Objects.requireNonNull(reader);this.marker=present(marker,"Public committed manifest marker required");
            require("committed-manifest".equals(marker.artifactId()),"E_ARTIFACT_CONFLICT","Private prepared manifest is not a public result reference");
            root=reader.bundleRoot();rootIdentity=reader.rootIdentity();owner=reader.ownerIdentity();
            require(root!=null&&root.isAbsolute()&&root.equals(root.normalize())&&nonempty(rootIdentity)&&nonempty(owner),"E_PERMISSION","Actual authorized root/owner identity required");
            manifest=json(readMarker());evidence.validate("Manifest",manifest);
            identity=RunIdentity.read(manifest.get("identity"));result=present(ref(manifest,"result_ref"),"Committed staged result required");
            profiles=uniqueRefs(manifest,"profile_refs");
            for(String field:List.of("artifact_refs","event_refs","binding_refs","build_refs","profile_refs","stage_refs"))
                for(ContentRef member:uniqueRefs(manifest,field))register(member);
            register(ref(manifest,"request_ref"));register(result);
            require(!inventory.containsKey(marker.artifactId())&&!locations.containsKey(marker.location()),"E_ARTIFACT_CONFLICT","Manifest contains its own ref");
            resultBody=json(read(result));R8Schema.ofAsset(PUBLIC).validate("CommandResponse",resultBody);
            require(!"inspect".equals(resultBody.get("command"))&&"NOT_CREATED".equals(ref(resultBody,"result_ref").availability().name()),"E_ARTIFACT_CONFLICT","Manifest staged result is not an ordinary pre-publication body");
            for(ContentRef item:refs(resultBody,"artifacts"))edge(result,item);
            edge(result,ref(resultBody,"evidence_ref"));
            Map<String,Object> scope=object(resultBody.get("scope"));
            edge(result,ref(scope,"source_result_ref"));edge(result,ref(scope,"verdict_set_ref"));
            Map<String,Object> exit=object(scope.get("native_exit"));
            if(exit.containsKey("observation_ref"))edge(result,ref(exit,"observation_ref"));
        }

        RunIdentity identity(){return identity;}
        ContentRef manifestRef(){return marker;}
        ContentRef resultBodyRef(){return result;}
        Map<String,Object> resultBody(){return resultBody;}
        String originalStatus(){return text(resultBody,"status");}
        List<ContentRef> profiles(){return List.copyOf(profiles);}
        List<Binding> bindings(){return List.copyOf(bindings);}
        List<Stage> stages(){return List.copyOf(stages.values());}
        GateAssessment gate(){return gate;}
        boolean graphComplete(){return graphComplete;}
        boolean originalLocation(){return origin!=null&&originMatches(origin);}
        List<Map<String,Object>> diagnostics(){return List.copyOf(diagnostics);}
        List<ContentRef> inventory(){return List.copyOf(inventory.values());}

        private void requireRoot(){
            require(root.equals(reader.bundleRoot())&&rootIdentity.equals(reader.rootIdentity())&&owner.equals(reader.ownerIdentity()),
                    "E_PERMISSION","Current authorized root/owner generation changed");
        }
        private byte[] readMarker(){requireRoot();byte[] bytes=reader.readVerified(marker);requireRoot();return bytes;}
        private byte[] read(ContentRef r){
            member(r);present(r,"Required persisted bytes unavailable");requireRoot();
            byte[] bytes=reader.readVerified(r);requireRoot();
            findings.put(r,new Finding(r,r,FindingState.MATCH,"Actual bytes and digest matched"));
            return bytes;
        }
        private void register(ContentRef r){
            if(r.availability()==R8EvidenceStore.Availability.NOT_CREATED)return;
            ContentRef old=inventory.putIfAbsent(r.artifactId(),r);
            require(old==null||old.equals(r),"E_ARTIFACT_CONFLICT","Conflicting artifact identity in manifest");
            if(r.present()){
                old=locations.putIfAbsent(r.location(),r);
                require(old==null||old.equals(r),"E_ARTIFACT_CONFLICT","Conflicting artifact location in manifest");
            }
        }
        private void member(ContentRef r){
            if(r.availability()==R8EvidenceStore.Availability.NOT_CREATED)return;
            require(r.equals(inventory.get(r.artifactId())),"E_ARTIFACT_CONFLICT","Reference not bound by exact manifest inventory");
        }
        private void edge(ContentRef from,ContentRef to){
            member(to);if(to.availability()==R8EvidenceStore.Availability.NOT_CREATED)return;
            require(!from.equals(to),"E_ARTIFACT_CONFLICT","Self-referential immutable evidence");
            edges.computeIfAbsent(from,x->new LinkedHashSet<>()).add(to);
        }
        private void edges(ContentRef from,List<ContentRef> to){for(ContentRef r:to)edge(from,r);}
        private Stage stage(ContentRef r){
            Stage old=stages.get(r);if(old!=null)return old;
            Map<String,Object> value=typed(r,EVIDENCE,"StageRecord");
            require(identity.equals(RunIdentity.read(value.get("identity"))),"E_ARTIFACT_CONFLICT","Stage run identity differs");
            Stage stage=new Stage(r,value);stages.put(r,stage);
            edges(r,stage.inputs());edges(r,stage.outputs());edge(r,ref(value,"resource_ledger_ref"));
            diagnosticEdges(r,value);return stage;
        }
        private Map<String,Object> typed(ContentRef r,String schema,String definition){
            Map<String,Object> value=metadata(r);new R8EvidenceStore.TypedSchema(schema,definition).validate(value);return value;
        }
        private Map<String,Object> metadata(ContentRef r){requireRoot();return parsed.computeIfAbsent(r,key->json(read(key)));}
        private void verifyBytes(ContentRef r){if(!findings.containsKey(r)||findings.get(r).state()!=FindingState.MATCH)read(r);}
        private void diagnosticEdges(ContentRef r,Map<String,Object> v){
            for(Object item:Json.array(v.get("diagnostics"))){
                Map<String,Object> d=object(item);edge(r,ref(d,"causal_ref"));
                Map<String,Object> span=object(d.get("source_span"));
                if("KNOWN".equals(span.get("state"))){
                    Map<String,Object> s=object(span.get("value"));
                    if(s.containsKey("source_ref"))edge(r,ref(s,"source_ref"));
                }
            }
        }
        private void failure(String code,String reason){
            graphComplete=false;diagnostics.add(diagnostic(code,reason));
        }
        private void check(Runnable action,String label){
            try{action.run();}catch(AicException e){failure(e.code(),label+": "+e.getMessage());}
            catch(RuntimeException e){failure("E_ARTIFACT_CONFLICT",label+": malformed retained evidence");}
        }


        private void populate(){
            check(()->{
                read(ref(manifest,"request_ref"));
                for(ContentRef profile:profiles)read(profile);
                for(Object value:Json.array(resultBody.get("profile_refs"))){
                    String hash=text(object(value),"sha256");
                    require(profiles.stream().anyMatch(p->p.present()&&hash.equals(p.sha256())),"E_PROFILE_UNKNOWN","Result profile absent from manifest");
                }
                schemaEdges(result,PUBLIC,"CommandResponse",resultBody);
            },"Result provenance");
            for(ContentRef r:refs(manifest,"stage_refs"))check(()->stage(r),"Stage");
            Set<List<Object>> slots=new HashSet<>();
            for(ContentRef r:refs(manifest,"binding_refs"))check(()->{
                Map<String,Object> value=typed(r,EVIDENCE,"ArtifactBinding");
                require(identity.equals(RunIdentity.read(value.get("identity"))),"E_ARTIFACT_CONFLICT","Artifact binding identity differs");
                Stage producer=stage(ref(value,"producer_stage_ref"));
                require(producer.operationId().equals(value.get("operation_id"))&&producer.attempt().equals(value.get("attempt_id")),
                        "E_ARTIFACT_CONFLICT","Artifact binding producer operation or attempt differs");
                require(slots.add(List.of(value.get("operation_id"),value.get("role"),value.get("slot_id"))),"E_ARTIFACT_CONFLICT","Duplicate producer role and slot");
                Binding b=new Binding(r,value,producer);
                schemaEdges(r,EVIDENCE,"ArtifactBinding",value);
                bindings.add(b);knownTyped(b);
            },"Artifact binding");
            long[] next={1};
            for(ContentRef r:refs(manifest,"event_refs"))check(()->{
                Map<String,Object> v=typed(r,EVIDENCE,"EventRecord");
                require(identity.equals(RunIdentity.read(v.get("identity")))&&number(v,"event_seq")==next[0],
                        "E_ARTIFACT_CONFLICT","Run event ordering incomplete or ambiguous");
                next[0]++;
                Stage producer=stage(ref(v,"stage_ref"));
                require(producer.operationId().equals(v.get("operation_id"))&&producer.attempt().equals(v.get("attempt_id"))
                        &&producer.stage().equals(v.get("stage")),"E_ARTIFACT_CONFLICT","Event stage identity differs");
                schemaEdges(r,EVIDENCE,"EventRecord",v);events.add(v);
            },"Event history");
            for(ContentRef r:refs(manifest,"build_refs"))check(()->{
                Map<String,Object> v=typed(r,EVIDENCE,"BuildRecord");
                require(identity.equals(RunIdentity.read(v.get("identity"))),"E_ARTIFACT_CONFLICT","Build provenance identity differs");
                schemaEdges(r,EVIDENCE,"BuildRecord",v);
                if("KNOWN".equals(object(v.get("external_tools")).get("state")))
                    for(Object item:Json.array(object(v.get("external_tools")).get("value"))){
                        Map<String,Object> invocation=object(item);Stage started=stage(ref(invocation,"stage_ref"));
                        require("RUNNING".equals(started.status())&&started.attempt().equals(v.get("attempt_id")),"E_ARTIFACT_CONFLICT","Tool provenance lacks prior running stage");
                    }
                builds.add(v);
            },"Build provenance");
            check(this::checkBindings,"Producer outputs");check(this::findOrigin,"Source origin");
            try{gate=verifyGate();}
            catch(AicException e){gate=new GateAssessment(false,e.getMessage(),gate.ref());failure(e.code(),"Publication gate: "+e.getMessage());}
            catch(RuntimeException e){gate=new GateAssessment(false,"Malformed publication evidence",gate.ref());failure("E_ARTIFACT_CONFLICT","Malformed publication evidence");}
            check(this::checkAcyclic,"Immutable evidence graph");
        }
        private boolean actualBindingEvent(Binding binding){
            return events.stream().filter(e->"ARTIFACT_OBSERVED".equals(e.get("event_kind"))&&binding.ref().equals(ref(e,"causal_ref"))&&binding.producer().ref().equals(ref(e,"stage_ref"))&&binding.producer().operationId().equals(e.get("operation_id"))).count()==1;
        }
        private Map<String,Stage> selectedStageHistory(){
            // Manifest.stage_refs contains every immutable transition, not only final views. Select final views in actual event order.
            List<ContentRef> ordered=refs(manifest,"stage_refs");Map<String,Stage> selected=new LinkedHashMap<>();Set<ContentRef> seen=new HashSet<>();int position=0;
            for(Map<String,Object> event:events)if("STAGE_TRANSITION".equals(event.get("event_kind"))){
                ContentRef actual=ref(event,"stage_ref");require(position<ordered.size()&&ordered.get(position++).equals(actual)&&seen.add(actual),"E_ARTIFACT_CONFLICT","Missing, reordered or repeated actual stage transition");
                Stage next=stage(actual),old=selected.get(next.operationId());
                if(old==null)require("NOT_RUN".equals(next.status())&&next.outputs().isEmpty()&&Json.array(next.record().get("diagnostics")).isEmpty(),"E_ARTIFACT_CONFLICT","Actual stage lacks exact initial snapshot");
                else{
                    require(old.attempt().equals(next.attempt())&&old.stage().equals(next.stage())&&next.inputs().containsAll(old.inputs())&&next.outputs().containsAll(old.outputs()),"E_ARTIFACT_CONFLICT","Actual stage identity or monotonic refs changed");
                    String a=old.status(),b=next.status();boolean terminal=R8StageJournal.Status.valueOf(b).terminal();
                    boolean dependentNotRun="NOT_RUN".equals(a)&&Json.array(old.record().get("diagnostics")).stream().map(Json::object).anyMatch(d->"NOT_RUN".equals(d.get("code")));
                    boolean valid=!dependentNotRun&&(a.equals("NOT_RUN")&&(b.equals("READY")||terminal&&!b.equals("PASS")||b.equals("NOT_RUN")&&Json.array(next.record().get("diagnostics")).stream().map(Json::object).anyMatch(d->"NOT_RUN".equals(d.get("code"))))
                            ||a.equals("READY")&&(b.equals("RUNNING")||terminal&&!Set.of("PASS","NOT_APPLICABLE").contains(b))||a.equals("RUNNING")&&terminal&&!b.equals("NOT_APPLICABLE"));
                    require(valid,"E_ARTIFACT_CONFLICT","Actual stage transition cannot replace closed or unrelated evidence");
                    if(a.equals("RUNNING"))require(Objects.equals(old.record().get("started_at"),next.record().get("started_at")),"E_ARTIFACT_CONFLICT","Actual started time changed");
                }
                selected.put(next.operationId(),next);
            }
            require(position==ordered.size(),"E_ARTIFACT_CONFLICT","Stage inventory has no actual event for each transition");return selected;
        }
        private void checkBindings(){
            Map<String,Stage> selected=selectedStageHistory();
            for(Binding b:bindings){
                if(!b.content().present())continue;
                member(b.content());Stage fin=selected.get(b.producer().operationId());
                require(fin!=null&&fin.attempt().equals(b.producer().attempt())&&fin.stage().equals(b.producer().stage()),
                        "E_ARTIFACT_CONFLICT","Artifact binding lacks exact final stage occurrence");
                boolean actualReady="RESULT_COMMIT".equals(fin.stage())&&"READY".equals(b.producer().status())&&Set.of("RESOURCE_LEDGER:PUBLICATION_GATE","RESOURCE_LEDGER:DEADLINE_CHECK","RESOURCE_LEDGER:FINAL_RESOURCE_EVIDENCE","RESULT:STAGED_RUN_RESULT","RESULT:SELECTED_REVISION","BUILD_RECORD:ACTUAL_PROVENANCE","AUTHORIZATION:COMMIT_GRANT","RESULT:RUN_RESULT").contains(b.role()+":"+b.slot());
                require(actualBindingEvent(b)&&(fin.outputs().contains(b.content())||b.producer().outputs().contains(b.content())||actualReady),
                        "E_ARTIFACT_CONFLICT","Artifact content lacks actual stage output or observed READY publication binding");
            }
            List<Binding> revisions=bindings.stream().filter(b->b.role().equals("RESULT")&&b.slot().equals("SELECTED_REVISION")).toList();
            require(revisions.size()==1,"E_ARTIFACT_CONFLICT","Ordinary manifest must retain exactly one actual worker revision selection");
            Binding revision=revisions.get(0);require(actualBindingEvent(revision)&&revision.producer().stage().equals("RESULT_COMMIT")&&revision.producer().status().equals("READY"),"E_ARTIFACT_CONFLICT","Selected revision lacks actual worker READY binding event");
            if(revision.content().present())checkSelectedRevision(revision,selected);
            else require(revision.content().availability()==R8EvidenceStore.Availability.NOT_CREATED&&refs(revision.record(),"parent_refs").isEmpty(),"E_ARTIFACT_CONFLICT","Absent revision selection is not actual no-candidate state");
            for(Stage stage:selected.values())if("PASS".equals(stage.status())){
                List<Binding> population=bindings.stream().filter(b->b.producer().operationId().equals(stage.operationId())&&b.content().present()).toList();
                List<R8ServiceEvidence.Slot> actual=population.stream().filter(b->R8ServiceEvidence.definition(b.role(),b.slot())!=null)
                        .map(b->new R8ServiceEvidence.Slot(b.slot(),b.content(),refs(b.record(),"parent_refs"))).toList();
                if(stage.stage().equals("PARSE_VALIDATE")){
                    List<ContentRef> typed=population.stream().filter(b->b.role().equals("IR")&&b.slot().equals("TYPED_IR")).map(Binding::content).toList();
                    require(typed.size()==1,"E_ARTIFACT_CONFLICT","Actual selected TypedIR producer population differs");
                    R8ServiceEvidence.staticScope(typed.get(0),typed(typed.get(0),"DP05_FinalValidationArtifacts.schema.json","TypedIR"),actual,this::metadata);
                    List<R8ServiceEvidence.Slot> atomics=population.stream().filter(b->R8ConcurrencyEvidence.atomicSlot(b.role(),b.slot())).map(b->new R8ServiceEvidence.Slot(b.slot(),b.content(),refs(b.record(),"parent_refs"))).toList();
                    R8ConcurrencyEvidence.atomicStatic(typed(typed.get(0),"DP05_FinalValidationArtifacts.schema.json","TypedIR"),atomics,this::read);
                }else if(Set.of("EXECUTE","VERIFY").contains(stage.stage())){
                    R8ServiceEvidence.verifyHistory(actual,this::metadata,this::typedIrParent,true);
                    List<R8ServiceEvidence.Slot> concurrency=population.stream().filter(b->R8ConcurrencyEvidence.definition(b.role(),b.slot())!=null).map(b->new R8ServiceEvidence.Slot(b.slot(),b.content(),refs(b.record(),"parent_refs"))).toList();
                    Map<String,Object> attempt=Json.object(stage.attempt());String acceptedAttempt="KNOWN".equals(attempt.get("state"))?Json.text(attempt.get("value")):null;
                    if(concurrency.isEmpty())require(!R8ConcurrencyEvidence.requiredByAcceptedGraph(stage.inputs(),this::typedIrParent,p->{Stage found=stages.get(p);return found==null?List.of():R8ConcurrencyEvidence.stageRefs(found.record(),acceptedAttempt);},this::metadata),"E_ARTIFACT_CONFLICT","Accepted concurrency obligations lack an actual witness");
                    R8ConcurrencyEvidence.knownSlots(concurrency,this::metadata);
                }
            }
        }
        private Binding exactSelectedSlot(Stage stage,String role,String slot){
            List<Binding> matches=bindings.stream().filter(b->b.producer().operationId().equals(stage.operationId())&&b.role().equals(role)&&b.slot().equals(slot)&&b.content().present()).toList();
            require(matches.size()==1&&stage.outputs().contains(matches.get(0).content()),"E_ARTIFACT_CONFLICT","Missing exact retained candidate slot "+role+":"+slot);return matches.get(0);
        }
        private Stage selectedStage(Map<String,Stage> selected,String attempt,String kind,List<ContentRef> parents){
            List<Stage> matches=selected.values().stream().filter(s->s.attempt().equals(R8StageJournal.known(attempt))&&s.stage().equals(kind)&&s.status().equals("PASS")&&parents.contains(s.ref())).toList();
            require(matches.size()==1,"E_ARTIFACT_CONFLICT","Selected revision lacks exact successful candidate stage "+kind);return matches.get(0);
        }
        private void checkSelectedRevision(Binding binding,Map<String,Stage> selected){
            require(binding.producer().stage().equals("RESULT_COMMIT")&&binding.producer().status().equals("READY"),"E_ARTIFACT_CONFLICT","Revision publication producer differs");
            Map<String,Object> revision=typed(binding.content(),"DP17_FinalRevisionArtifacts.schema.json","RevisionState");
            require(identity.wire().equals(revision.get("identity")),"E_ARTIFACT_CONFLICT","Selected revision run differs");
            String attempt=text(revision,"attempt_id");List<ContentRef> parents=refs(binding.record(),"parent_refs");
            Set<ContentRef> selectedAncestors=new HashSet<>();ArrayDeque<ContentRef> pending=new ArrayDeque<>(binding.producer().inputs());
            while(!pending.isEmpty()){ContentRef predecessor=pending.removeFirst();Stage actual=stages.get(predecessor);if(actual!=null&&selectedAncestors.add(predecessor))pending.addAll(actual.inputs());}
            ContentRef original=ref(revision,"original_request_ref"),envelopeRef=ref(revision,"request_envelope_ref"),planRef=ref(revision,"intent_plan_ref"),authority=ref(revision,"authorization_ref"),raw=ref(revision,"candidate_raw_ref"),semantic=ref(revision,"candidate_semantic_ref");
            require(parents.containsAll(List.of(original,envelopeRef,planRef,authority,raw,semantic))&&List.of(original,envelopeRef).contains(ref(manifest,"request_ref")),"E_ARTIFACT_CONFLICT","Selected revision request and candidate parents differ");
            Map<String,Object> envelope=typed(envelopeRef,R8RequestScope.REQUEST_SCHEMA,"RequestEnvelope"),plan=typed(planRef,R8RequestScope.REQUEST_SCHEMA,"IntentPlan");
            require(original.equals(ref(envelope,"original_request"))&&authority.equals(ref(envelope,"authorization"))&&envelopeRef.equals(ref(plan,"request_ref"))&&authority.equals(ref(plan,"authorization_ref")),"E_ARTIFACT_CONFLICT","Selected revision request/intent authority differs");
            for(String field:List.of("format_profile","semantic_profile","target_profile"))require(Objects.equals(envelope.get(field),revision.get(field+"_ref")),"E_ARTIFACT_CONFLICT","Selected revision profile differs");
            Stage parse=selectedStage(selected,attempt,"PARSE_VALIDATE",parents);require(selectedAncestors.contains(parse.ref())&&Json.array(revision.get("stages")).contains(parse.record()),"E_ARTIFACT_CONFLICT","Revision selected validation occurrence differs");
            ContentRef canonical=exactSelectedSlot(parse,"SYMBOL","CANONICAL_CANDIDATE").content(),typed=exactSelectedSlot(parse,"IR","TYPED_IR").content();
            require(parents.containsAll(List.of(canonical,typed))&&semantic.equals(exactSelectedSlot(parse,"VALIDATION","SEMANTIC_REPORT").content()),"E_ARTIFACT_CONFLICT","Selected revision actual validation bindings differ");
            Map<String,Object> validation=typed(semantic,"DP05_FinalValidationArtifacts.schema.json","ValidationRecord");
            require(identity.wire().equals(validation.get("identity"))&&attempt.equals(validation.get("attempt_id"))&&"PASS".equals(validation.get("status"))&&raw.equals(ref(validation,"raw_ref"))&&canonical.equals(ref(validation,"canonical_ref")),"E_ARTIFACT_CONFLICT","Selected revision validation receipt differs");
            ContentRef preservation=ref(revision,"edit_observation_ref");Stage candidateTerminal=parse;Map<String,Object> observation=null;
            if(Set.of("EDIT","REPAIR").contains(envelope.get("operation"))){
                Stage edit=selectedStage(selected,attempt,"EDIT_CHECK",parents);candidateTerminal=edit;
                require(selectedAncestors.contains(edit.ref())&&"PASS".equals(revision.get("structure_verdict"))&&Json.array(revision.get("stages")).contains(edit.record())&&parents.contains(preservation)&&preservation.equals(exactSelectedSlot(edit,"VALIDATION","PRESERVATION_REPORT").content())&&parents.contains(exactSelectedSlot(edit,"EDIT_DIFF","FULL_SEMANTIC_DIFF").content()),"E_ARTIFACT_CONFLICT","Selected revision preservation binding differs");
                observation=typed(preservation,"DP17_EditContract.candidate.schema.json","EditObservation");
                require(identity.wire().equals(observation.get("identity"))&&attempt.equals(observation.get("attempt_id"))&&"PASS".equals(observation.get("status"))&&raw.equals(ref(observation,"candidate_ref")),"E_ARTIFACT_CONFLICT","Actual selected preservation result differs");
                require(ref(revision,"original_base_raw_ref").equals(ref(observation,"base_ref"))&&ref(revision,"edit_contract_ref").equals(ref(observation,"contract_ref"))&&R8ModelAttemptRecord.taggedRef(envelope.get("base_symbol")).equals(ref(observation,"base_ref"))&&R8ModelAttemptRecord.taggedRef(envelope.get("edit_contract")).equals(ref(observation,"contract_ref")),"E_ARTIFACT_CONFLICT","Selected revision original edit authority differs");
            }else require(preservation.availability()==R8EvidenceStore.Availability.NOT_CREATED,"E_ARTIFACT_CONFLICT","Generated revision contains inapplicable preservation");
            boolean model=selected.values().stream().anyMatch(s->s.attempt().equals(R8StageJournal.known(attempt))&&s.stage().equals("MODEL_INVOKE")&&s.status().equals("PASS"));
            if(model){
                ContentRef generated=exactSelectedSlot(candidateTerminal,"RESULT","ATTEMPT_GENERATION_RECORD").content(),containment=exactSelectedSlot(parse,"VALIDATION","MODEL_SCOPE_CONTAINMENT").content();
                require(parents.containsAll(List.of(generated,containment)),"E_ARTIFACT_CONFLICT","Selected revision model acceptance parents differ");
                Map<String,Object> record=typed(generated,MODEL,"GenerationRecord");require("COMPLETE".equals(record.get("status"))&&semantic.equals(ref(record,"validator_result_ref")),"E_ARTIFACT_CONFLICT","Selected revision actual generation differs");
            }else{
                require(observation!=null,"E_ARTIFACT_CONFLICT","Direct selected revision requires actual editing preservation");
                for(Stage stage:selected.values())if(stage.attempt().equals(R8StageJournal.known(attempt))&&Set.of("MODEL_PREPARE","MODEL_INVOKE","EXTRACT").contains(stage.stage()))
                    require(Set.of("NOT_APPLICABLE","NOT_RUN").contains(stage.status()),"E_ARTIFACT_CONFLICT","Direct selected revision contains applicable model work");
                checkDirectRevision(parse,selected,plan,revision,observation,parents);
            }
        }
        private void checkDirectRevision(Stage parse,Map<String,Stage> selected,Map<String,Object> plan,Map<String,Object> revision,Map<String,Object> preservation,List<ContentRef> parents){
            R8RequestScope.DirectSelection input=R8RequestScope.directRevisionSelection(plan,revision,preservation,this::metadata);
            ContentRef request=ref(plan,"request_ref"),authority=ref(plan,"authorization_ref"),intent=ref(revision,"intent_plan_ref"),payload=input.input().payload(),cause=input.input().causalDiagnostic();
            require(parents.containsAll(List.of(input.graph(),input.evidence(),payload))&&parse.inputs().containsAll(List.of(request,authority,intent,payload))&&(!cause.present()||parents.contains(cause)&&parse.inputs().contains(cause)),"E_ARTIFACT_CONFLICT","Direct selected revision lacks exact original input declaration");
            schemaEdges(input.graph(),R8RequestScope.REQUEST_SCHEMA,"IntentOperationGraph",typed(input.graph(),R8RequestScope.REQUEST_SCHEMA,"IntentOperationGraph"));
            Map<String,Object> declaration=metadata(input.evidence());
            for(String field:List.of("request_ref","authorization_ref","original_condition_ref","original_scope_evidence_ref"))edge(input.evidence(),ref(declaration,field));
            edge(input.evidence(),payload);if(cause.present())edge(input.evidence(),cause);
            List<Binding> scopeBindings=new ArrayList<>();int containment=0;
            for(Binding binding:bindings){
                if(binding.producer().operationId().equals(parse.operationId())&&binding.role().equals("VALIDATION")&&binding.slot().equals("MODEL_SCOPE_CONTAINMENT")){
                    require(actualBindingEvent(binding)&&parents.contains(binding.ref())&&binding.content().availability()==R8EvidenceStore.Availability.NOT_CREATED&&binding.content().reason().startsWith("NOT_APPLICABLE:"),"E_ARTIFACT_CONFLICT","Direct revision lacks actual nonapplicable model containment evidence");containment++;
                }
                Stage auth=selected.get(binding.producer().operationId());
                if(auth==null||!auth.stage().equals("AUTHORIZATION")||!auth.status().equals("PASS")||!parse.inputs().contains(auth.ref())||!binding.role().equals("AUTHORIZATION")||!binding.slot().equals("ACCEPTED_GRANT")||!authority.equals(binding.content()))continue;
                List<ContentRef> admitted=refs(binding.record(),"parent_refs");
                for(ContentRef scope:admitted)if(("request-scope-"+auth.operationId()).equals(scope.artifactId())&&parse.inputs().contains(scope)){
                    Map<String,Object> record=typed(scope,R8RequestScope.REQUEST_SCHEMA,"ScopeBindingRecord");R8RequestScope.verifyDirectScopeRecord(record,plan,revision);
                    ContentRef approval=ref(record,"authority_approval_ref"),guard=ContentRef.read(object(record.get("guard_binding_ref")).get("value"));
                    require(actualBindingEvent(binding)&&parents.containsAll(List.of(scope,approval,guard,binding.ref(),auth.ref()))&&admitted.containsAll(List.of(request,intent,payload,approval,guard))&&(!cause.present()||admitted.contains(cause)),"E_ARTIFACT_CONFLICT","Direct revision actual accepted authorization scope/proof differs");
                    schemaEdges(scope,R8RequestScope.REQUEST_SCHEMA,"ScopeBindingRecord",record);scopeBindings.add(binding);
                }
            }
            require(scopeBindings.size()==1&&containment==1,"E_ARTIFACT_CONFLICT","Direct revision requires one actual matching authorization and nonapplicable containment binding");
        }
        private void knownTyped(Binding b){
            if(!b.content().present())return;
            String role=b.role()+":"+b.slot();
            if(role.equals("SOURCE_MAP:CANONICAL_IDS")){
                String asset="DP04_FinalSourceMap.schema.json",root=R8EvidenceStore.TypedSchema.ROOT;
                schemaEdges(b.content(),asset,root,typed(b.content(),asset,root));return;
            }
            if(role.equals("IR:TYPED_IR")||role.equals("VALIDATION:SEMANTIC_REPORT")){
                String asset="DP05_FinalValidationArtifacts.schema.json",definition=role.equals("IR:TYPED_IR")?"TypedIR":"ValidationRecord";
                schemaEdges(b.content(),asset,definition,typed(b.content(),asset,definition));return;
            }
            if(role.equals("MIR:LEGALIZED_IR")){
                schemaEdges(b.content(),R8MachineIR.SCHEMA,"MIRModule",typed(b.content(),R8MachineIR.SCHEMA,"MIRModule"));return;
            }
            if(role.equals("MACHINE_BYTES:ENCODED_SECTIONS")){
                String asset="DP13_FinalEncoderOutput.schema.json";
                schemaEdges(b.content(),asset,"MachineByteSections",typed(b.content(),asset,"MachineByteSections"));return;
            }
            if(role.equals("RELOCATION:OBJECT_RECORDS")){
                Map<String,Object> body=metadata(b.content());String version=Json.text(body.get("schema"));
                String asset=version.equals("AIC.FormatRecord/3")?"DP14_FinalFormatRecords.r3.schema.json":"DP14_FinalFormatRecords.schema.json";
                schemaEdges(b.content(),asset,"FormatRecord",typed(b.content(),asset,"FormatRecord"));return;
            }
            if(role.equals("LINK_OUTPUT:TOOL_STDOUT_STDERR_STATUS")&&"application/json".equals(b.content().mediaType())){
                Map<String,Object> detail=metadata(b.content());if("INTERNAL_ARCHIVE".equals(detail.get("kind"))){
                    ContentRef manifestRef=ref(detail,"archive_manifest_ref"),archiveRef=ref(detail,"actual_archive_ref");
                    Map<String,Object> archive=typed(manifestRef,R8ObjectWriter.SCHEMA,"ArchiveManifest");
                    require(archiveRef.equals(ref(archive,"archive_ref"))&&b.producer().outputs().contains(archiveRef),"E_ARTIFACT_CONFLICT","Actual archive manifest refers to different LINK output");
                    edge(b.content(),manifestRef);edge(b.content(),archiveRef);schemaEdges(manifestRef,R8ObjectWriter.SCHEMA,"ArchiveManifest",archive);return;
                }
            }
            if(role.matches("VALIDATION:LAYOUT_RECORD/(0|[1-9][0-9]*)")||role.matches("VALIDATION:CONSTANT_EVALUATION/(0|[1-9][0-9]*)")||role.equals("IR:STATIC_DATA_PLAN")){
                String definition=role.startsWith("VALIDATION:LAYOUT_RECORD/")?"LayoutRecord":role.startsWith("VALIDATION:CONSTANT_EVALUATION/")?"ConstantEvaluation":"StaticDataPlan";
                Map<String,Object> body=metadata(b.content());String version=Json.text(body.get("schema"));
                String asset=version.endsWith("/2")?"DP07_FinalLayoutArtifacts.r2.schema.json":"DP07_FinalLayoutArtifacts.schema.json";
                schemaEdges(b.content(),asset,definition,typed(b.content(),asset,definition));return;
            }
            if(role.matches("VALIDATION:FOREIGN_BINDING/(0|[1-9][0-9]*)")){
                String asset="DP09_FinalForeignBinding.schema.json";Map<String,Object> body=typed(b.content(),asset,"ForeignBinding");
                schemaEdges(b.content(),asset,"ForeignBinding",body);
                R8ForeignBinding.verifyEvidenceParents(body,refs(b.record(),"parent_refs"));return;
            }
            if(R8ConcurrencyEvidence.atomicSlot(b.role(),b.slot())){
                require("PARSE_VALIDATE".equals(b.producer().stage()),"E_ARTIFACT_CONFLICT","Unexpected atomic selection producer stage");
                List<ContentRef> parents=refs(b.record(),"parent_refs");R8ConcurrencyEvidence.verifyAtomic(metadata(b.content()),parents,this::read);edges(b.content(),parents);return;
            }
            if(R8ConcurrencyEvidence.definition(b.role(),b.slot())!=null){
                Map<String,Object> witness=typed(b.content(),R8ConcurrencyEvidence.ASSET,"ConcurrencyWitness");schemaEdges(b.content(),R8ConcurrencyEvidence.ASSET,"ConcurrencyWitness",witness);
                List<ContentRef> parents=refs(b.record(),"parent_refs");R8ConcurrencyEvidence.typedParent(witness,parents,this::typedIrParent,this::metadata);
                require(Set.of("EXECUTE","VERIFY").contains(b.producer().stage()),"E_ARTIFACT_CONFLICT","Unexpected concurrency witness producer");
                R8ConcurrencyEvidence.verify(witness,identity,b.producer().stage(),parents,this::read,this::requireRoot);edges(b.content(),parents);return;
            }
            String serviceDefinition=R8ServiceEvidence.definition(b.role(),b.slot());
            if(serviceDefinition!=null){
                Map<String,Object> body=typed(b.content(),R8ServiceEvidence.ASSET,serviceDefinition);
                schemaEdges(b.content(),R8ServiceEvidence.ASSET,serviceDefinition,body);
                List<ContentRef> parents=refs(b.record(),"parent_refs");
                if(Set.of("ServiceBinding","ModuleGraph").contains(serviceDefinition)){
                    require("PARSE_VALIDATE".equals(b.producer().stage()),"E_ARTIFACT_CONFLICT","Unexpected actual D10 validation producer");
                    if(serviceDefinition.equals("ServiceBinding"))R8ServiceDomain.verifyEvidenceParents(body,parents);
                    else R8ServiceEvidence.verifyModuleParents(body,parents);
                }else{
                    require(Set.of("EXECUTE","VERIFY").contains(b.producer().stage()),"E_ARTIFACT_CONFLICT","Unexpected actual D10 runtime producer");
                    ContentRef selected=R8ServiceEvidence.selectedTypedParent(parents,this::typedIrParent,this::metadata,serviceDefinition,body);
                    Map<String,Object> ir=typed(selected,"DP05_FinalValidationArtifacts.schema.json","TypedIR");
                    if(serviceDefinition.equals("ServiceObservation"))R8ServiceEvidence.verifyServiceObservation(body,identity,selected,ir,parents,this::metadata);
                    else R8ServiceEvidence.verifyInitObservation(body,identity,selected,ir,parents,this::metadata);
                }
                return;
            }
            if(role.matches("RUNTIME:FRAME_RECORD/(0|[1-9][0-9]*)")||role.matches("MIR:CALL_PLAN/(0|[1-9][0-9]*)")){
                String definition=role.startsWith("RUNTIME:")?"FrameRecord":"CallPlan";
                require(definition.equals("FrameRecord")?Set.of("ENCODE","OBJECT_WRITE").contains(b.producer().stage()):"ENCODE".equals(b.producer().stage()),"E_ARTIFACT_CONFLICT","Unexpected actual native ABI evidence producer stage");
                Map<String,Object> body=typed(b.content(),R8AbiEvidence.SCHEMA,definition);
                schemaEdges(b.content(),R8AbiEvidence.SCHEMA,definition,body);
                R8AbiEvidence.verifyEvidenceParents(definition,body,refs(b.record(),"parent_refs"));return;
            }
            if(role.matches("EFFECTS:MEMORY_(STATE|TRANSITION)/(0|[1-9][0-9]*)")){
                String asset="DP08_FinalMemoryArtifacts.schema.json",definition=role.startsWith("EFFECTS:MEMORY_STATE/")?"MemoryState":"MemoryTransition";
                Map<String,Object> body=typed(b.content(),asset,definition);
                schemaEdges(b.content(),asset,definition,body);
                require(identity.wire().equals(body.get("identity")),"E_ARTIFACT_CONFLICT","Memory evidence run identity differs");
                String origin="EXECUTE".equals(b.producer().stage())?"NATIVE_OBSERVATION":"REFERENCE";
                require(Set.of("EXECUTE","VERIFY").contains(b.producer().stage()),"E_ARTIFACT_CONFLICT","Unexpected memory evidence stage");
                if(definition.equals("MemoryState"))require(origin.equals(body.get("origin")),"E_ARTIFACT_CONFLICT","Memory evidence origin differs");
                else{
                    require(b.producer().operationId().equals(body.get("operation_id")),"E_ARTIFACT_CONFLICT","Memory transition operation identity differs");
                    for(String field:List.of("before_state","after_state")){
                        ContentRef linked=ref(body,field);
                        if(!linked.present()){
                            require(!"COMPLETED".equals(body.get("status")),"E_ARTIFACT_CONFLICT","Completed memory transition state missing");
                            continue;
                        }
                        require(bindings.stream().anyMatch(state->state.content().equals(linked)&&state.role().equals("EFFECTS")
                                        &&state.slot().startsWith("MEMORY_STATE/")&&state.producer().operationId().equals(b.producer().operationId())),
                                "E_ARTIFACT_CONFLICT","Actual memory transition state producer differs");
                        Map<String,Object> observed=typed(linked,asset,"MemoryState");
                        require(identity.wire().equals(observed.get("identity")),"E_ARTIFACT_CONFLICT","Memory transition state run identity differs");
                        require(origin.equals(observed.get("origin")),"E_ARTIFACT_CONFLICT","Memory transition state origin differs");
                    }
                }return;
            }
            if(role.equals("RESULT:SELECTED_REVISION")){String asset="DP17_FinalRevisionArtifacts.schema.json";Map<String,Object> revision=typed(b.content(),asset,"RevisionState");require("READY_FOR_AUTHORIZED_DOWNSTREAM".equals(revision.get("actual_revision_state")),"E_ARTIFACT_CONFLICT","Selected revision is not ready");schemaEdges(b.content(),asset,"RevisionState",revision);return;}
            String def=switch(role){
                case "CLAUSES:INTAKE_CANDIDATE"->"IntakeCandidate";
                case "PROMPT:MODEL_REQUEST"->"ModelRequest";
                case "PROMPT:PREPARED_PROMPT"->"PreparedPrompt";
                case "FORMAT_CARD:SEMANTIC_ROOT_PROOF"->"ScopeRootProof";
                case "FORMAT_CARD:SEMANTIC_CLOSURE_PROOF"->"ScopeClosureProof";
                case "FORMAT_CARD:SCOPED_MEANING_RENDER"->"ScopedMeaningRender";
                case "RAW_RESPONSE:RAW_METADATA"->"RawResponse";
                case "RESOURCE_LEDGER:MODEL_INVOCATION"->"Invocation";
                case "RESOURCE_LEDGER:MODEL_USAGE"->"Usage";
                case "VALIDATION:MODEL_SCOPE_CONTAINMENT"->"ScopeContainmentRecord";
                case "RESULT:ATTEMPT_GENERATION_RECORD"->"GenerationRecord";
                default->b.role().equals("FORMAT_CARD")&&b.slot().matches("SEMANTIC_BRANCH_FACT/(0|[1-9][0-9]*)")?"ScopeBranchFact":null;
            };
            if(def!=null)schemaEdges(b.content(),MODEL,def,typed(b.content(),MODEL,def));
        }
        private boolean typedIrParent(ContentRef ref){
            if(bindings.stream().anyMatch(b->b.content().equals(ref)&&b.role().equals("IR")&&b.slot().equals("TYPED_IR")))return true;
            // Saved-artifact verify may carry an exact prior TypedIR as an actual retained parent without a new PARSE_VALIDATE producer.
            if(!ref.present()||!ref.mediaType().equals("application/json")||ref.sizeBytes()>R8Budget.Profile.reference().cap("per_file_bytes"))return false;
            Map<String,Object> actual;
            try{actual=metadata(ref);}catch(RuntimeException unavailable){return false;}
            if(!"AIC.R8.TypedIR/1".equals(actual.get("schema")))return false;
            R8Schema.ofAsset("DP05_FinalValidationArtifacts.schema.json").validate("TypedIR",actual);return true;
        }
        private void schemaEdges(ContentRef from,String asset,String definition,Map<String,Object> value){
            for(ContentRef dependency:new SchemaEdges().collect(asset,definition,value))edge(from,dependency);
        }
        private void checkAcyclic(){
            Map<ContentRef,Integer> indegree=new LinkedHashMap<>();
            for(Map.Entry<ContentRef,Set<ContentRef>> row:edges.entrySet()){
                indegree.putIfAbsent(row.getKey(),0);
                for(ContentRef child:row.getValue())indegree.merge(child,1,Math::addExact);
            }
            ArrayDeque<ContentRef> ready=new ArrayDeque<>();
            indegree.forEach((r,n)->{if(n==0)ready.add(r);});
            int visited=0;
            while(!ready.isEmpty()){
                ContentRef r=ready.remove();visited++;
                for(ContentRef child:edges.getOrDefault(r,Set.of()))if(indegree.merge(child,-1,Math::addExact)==0)ready.add(child);
            }
            require(visited==indegree.size(),"E_ARTIFACT_CONFLICT","Cyclic immutable evidence graph");
        }


        private Finding observe(ContentRef expected){
            Finding old=findings.get(expected);if(old!=null)return old;
            if(!expected.present()){
                Finding f=new Finding(expected,expected,expected.availability()==R8EvidenceStore.Availability.MISSING?FindingState.MISSING:FindingState.NOT_CHECKED,
                        "Original availability retained");findings.put(expected,f);return f;
            }
            requireRoot();ContentRef actual=reader.observe(expected);requireRoot();
            FindingState state=actual.equals(expected)?FindingState.MATCH:actual.present()||actual.availability()==R8EvidenceStore.Availability.HASH_ONLY?FindingState.MISMATCH:FindingState.MISSING;
            Finding f=new Finding(expected,actual,state,state==FindingState.MATCH?"Actual hash and extent match":"Current bytes absent or differ from original");
            findings.put(expected,f);return f;
        }
        private void exactClosure(ContentRef start){
            Set<ContentRef> seen=new HashSet<>();ArrayDeque<ContentRef> queue=new ArrayDeque<>();queue.add(start);
            while(!queue.isEmpty()){
                ContentRef r=queue.remove();if(!seen.add(r))continue;
                verifyBytes(r);
                queue.addAll(edges.getOrDefault(r,Set.of()));
            }
        }
        private Binding uniqueBinding(String role,String slot){
            List<Binding> found=bindings.stream().filter(b->role.equals(b.role())&&slot.equals(b.slot())).toList();
            require(found.size()==1,"E_ARTIFACT_CONFLICT","Required unique "+role+":"+slot+" binding missing or ambiguous");
            return found.get(0);
        }
        private void findOrigin(){
            Binding gateBinding=uniqueBinding("RESOURCE_LEDGER","PUBLICATION_GATE");
            List<ContentRef> found=refs(gateBinding.record(),"parent_refs").stream().filter(r->r.present()&&"run-origin".equals(r.artifactId())).toList();
            require(found.size()==1,"E_ARTIFACT_MISSING","Actual original run root/owner provenance unavailable");
            Map<String,Object> v=metadata(found.get(0));R8EvidenceStore.Origin actual=R8EvidenceStore.Origin.read(v);
            ContentRef grant=present(actual.commitGrantRef(),"Original commit grant absent");
            require(identity.equals(actual.identity())&&gateBinding.producer().inputs().contains(grant),
                    "E_ARTIFACT_CONFLICT","Original run or commit grant identity differs");
            for(String field:List.of("bundle_root","create_root","commit_root")){
                Path path=Path.of(text(v,field));
                require(path.isAbsolute()&&path.equals(path.normalize()),"E_ARTIFACT_CONFLICT","Original authorized root path differs");
            }
            markerPathMismatch=!marker.location().equals(actual.commitMarkerRelative());
            require(!markerPathMismatch,"E_ARTIFACT_CONFLICT","Actual marker is not the pre-reserved public destination");
            edge(found.get(0),grant);Map<String,Object> originalGrant=metadata(grant);
            R8Schema.ofAsset("DP20_AuthorizationResource.draft.schema.json").validate("Authorization",originalGrant);
            require(identity.taskId().equals(originalGrant.get("task_id"))&&identity.revision()==number(originalGrant,"request_revision")
                    &&Json.array(originalGrant.get("allowed_ops")).contains("COMMIT_ARTIFACT"),"E_PERMISSION","Original commit authorization scope differs");
            origin=v;
        }
        private boolean originMatches(Map<String,Object> value){
            return root.toString().equals(value.get("bundle_root"))&&rootIdentity.equals(value.get("bundle_root_identity"))
                    &&owner.equals(value.get("bundle_owner"));
        }
        private void requireSameOrigin(){
            require(origin!=null&&originMatches(origin),"E_PERMISSION","Original actual bundle root or owner differs; inspect only");
            try{
                Path create=Path.of(text(origin,"create_root")),commit=Path.of(text(origin,"commit_root"));
                require(root.startsWith(create)&&root.startsWith(commit)&&create.equals(create.toRealPath())&&commit.equals(commit.toRealPath()),
                        "E_PERMISSION","Original approved roots unavailable");
                require(text(origin,"create_root_identity").equals(R8FileIdentity.identity(create))
                        &&text(origin,"commit_root_identity").equals(R8FileIdentity.identity(commit)),"E_PERMISSION","Original approved root generation changed");
            }catch(java.io.IOException e){throw error("E_PERMISSION","Original approved root unavailable");}
        }


        private GateAssessment verifyGate(){
            Binding b=uniqueBinding("RESOURCE_LEDGER","PUBLICATION_GATE");
            gate=new GateAssessment(false,"Publication gate under verification",b.content());
            require("RESULT_COMMIT".equals(b.producer().stage())&&"READY".equals(b.producer().status()),"E_ARTIFACT_CONFLICT","Publication gate lacks RESULT_COMMIT READY provenance");
            Map<String,Object> g=typed(b.content(),GATE,"Gate");
            require(identity.equals(RunIdentity.read(g.get("identity"))),"E_ARTIFACT_CONFLICT","Publication gate run differs");
            schemaEdges(b.content(),GATE,"Gate",g);
            require("ALLOW_NORMAL_COMMIT".equals(g.get("decision"))&&Boolean.FALSE.equals(g.get("resource_violation_observed")),
                    "E_ENFORCEMENT_UNAVAILABLE","Ordinary publication gate refused");
            ContentRef profile=ref(g,"resource_profile_ref"),protocol=ref(g,"host_guard_protocol_ref");
            require(profiles.contains(profile)&&profiles.contains(protocol),"E_PROFILE_UNKNOWN","Guard protocol or resource profile absent from manifest");
            R8Budget.Profile limits=R8Budget.Profile.from(metadata(profile));
            require(protocol.sha256().equals(Archive.sha256(R8Product.current().asset(GUARD))),"E_PROFILE_UNKNOWN","Exact adopted guard protocol differs");
            read(protocol);
            Set<String> required=new LinkedHashSet<>();
            for(Object id:Json.array(g.get("required_operation_ids")))require(required.add(Json.text(id)),"E_ARTIFACT_CONFLICT","Duplicate required operation");
            Set<String> present=new HashSet<>();
            for(Object segment:Json.array(g.get("segments"))){
                Map<String,Object> s=object(segment);String operation=text(s,"operation_id");
                require(present.add(operation),"E_ARTIFACT_CONFLICT","Duplicate resource-gate segment");
                List<Stage> matching=stages.values().stream().filter(x->operation.equals(x.operationId())).toList();
                require(!matching.isEmpty(),"E_ARTIFACT_CONFLICT","Resource gate segment has no actual stage occurrence");
                if("NOT_APPLICABLE".equals(s.get("state"))){
                    require(!required.contains(operation)&&matching.stream().anyMatch(x->"NOT_APPLICABLE".equals(x.status())),
                            "E_ARTIFACT_CONFLICT","Applicable stage omitted from resource gate");
                    continue;
                }
                require(required.contains(operation)&&"WITHIN_LIMIT".equals(s.get("state"))&&"STARTED".equals(s.get("start")),
                        "E_ENFORCEMENT_UNAVAILABLE","Required runtime segment unresolved");
                guardEvidence(ref(s,"guard_evidence_ref"),profile,limits,operation);
            }
            require(present.containsAll(required),"E_ARTIFACT_CONFLICT","Required resource-gate segment missing");
            guardEvidence(ref(g,"whole_run_evidence_ref"),profile,limits,null);
            return new GateAssessment(true,"Actual ordinary resource gate and required evidence verified",b.content());
        }

        private void guardEvidence(ContentRef reference,ContentRef profile,R8Budget.Profile limits,String operation){
            Map<String,Object> v=metadata(reference);ContentRef finalRef=reference;ContentRef observationBinding=null;
            if("AIC.ExecutionGuardObservation/2".equals(v.get("schema"))){
                R8Schema.ofAsset(GUARD).validate("ExecutionGuardObservation",v);
                schemaEdges(reference,GUARD,"ExecutionGuardObservation",v);
                observationBinding=guardRef(v.get("binding_ref"));
                require("COMPLETED".equals(v.get("result_state")),"E_ENFORCEMENT_UNAVAILABLE","Execution guard terminal observation incomplete");
                Set<String> kinds=new HashSet<>();long last=-1;
                for(Object raw:Json.array(v.get("events"))){
                    Map<String,Object> e=object(raw);long sequence=number(e,"event_seq");
                    require(sequence>last,"E_ARTIFACT_CONFLICT","Guard event sequence differs");last=sequence;
                    if("PASS".equals(e.get("state"))&&!Json.array(e.get("evidence_refs")).isEmpty())kinds.add(text(e,"event_kind"));
                }
                require(kinds.containsAll(Set.of("VERIFY_IDENTITY","AUTHORIZE","CONTROL_READBACK","ARM","START_OBSERVED","TERM_OBSERVED")),
                        "E_ENFORCEMENT_UNAVAILABLE","Required actual guard lifecycle events absent");
                finalRef=guardRef(known(v,"final_resource_evidence_ref"));
                v=typed(finalRef,GUARD,"FinalResourceEvidence");
            }else R8Schema.ofAsset(GUARD).validate("FinalResourceEvidence",v);
            schemaEdges(finalRef,GUARD,"FinalResourceEvidence",v);
            require(Boolean.TRUE.equals(v.get("normal_publication_eligible"))&&"COMPLETE".equals(v.get("required_evidence_state"))
                    &&"PASS".equals(v.get("resource_result"))&&Boolean.TRUE.equals(known(v,"payload_quiescent"))
                    &&Boolean.FALSE.equals(known(v,"resource_violation_observed")),"E_ENFORCEMENT_UNAVAILABLE","Actual resource terminal evidence insufficient");
            ContentRef binding=guardRef(v.get("binding_ref")),plan=guardRef(v.get("measurement_plan_ref"));
            require(observationBinding==null||observationBinding.equals(binding),"E_ARTIFACT_CONFLICT","Guard observation binding differs");
            Map<String,Object> bd=typed(binding,GUARD,"GuardBinding"),mp=typed(plan,GUARD,"MeasurementPlan");
            schemaEdges(binding,GUARD,"GuardBinding",bd);schemaEdges(plan,GUARD,"MeasurementPlan",mp);
            require(identity.runId().equals(bd.get("run_id"))&&identity.taskId().equals(bd.get("task_id"))
                    &&identity.revision()==number(bd,"request_revision")&&identity.runId().equals(mp.get("run_id"))
                    &&profile.equals(guardRef(bd.get("resource_profile_ref")))&&profile.equals(guardRef(mp.get("resource_profile_ref")))
                    &&plan.equals(guardRef(known(bd,"measurement_plan_ref")))&&"READY".equals(mp.get("state"))&&"ARMED".equals(bd.get("state")),
                    "E_ARTIFACT_CONFLICT","Guard binding, profile or measurement identity differs");
            if(operation!=null)require(operation.equals(bd.get("operation_id")),"E_ARTIFACT_CONFLICT","Resource segment guard operation differs");
            Set<String> controlIds=new HashSet<>();
            for(Object raw:Json.array(bd.get("required_control_ids")))require(controlIds.add(Json.text(raw)),"E_ARTIFACT_CONFLICT","Duplicate guard control");
            Set<String> actual=new HashSet<>();
            for(Object item:Json.array(bd.get("control_proofs"))){
                Map<String,Object> proof=object(item);
                require("ESTABLISHED".equals(proof.get("proof_state"))&&!Json.array(proof.get("proof_refs")).isEmpty()
                        &&controlIds.contains(text(proof,"control_id"))&&actual.add(text(proof,"control_id")),"E_ENFORCEMENT_UNAVAILABLE","Required actual control proof absent");
            }
            require(!controlIds.isEmpty()&&actual.equals(controlIds),"E_ENFORCEMENT_UNAVAILABLE","Actual control inventory incomplete");
            verifySamples(v,bd,plan,limits,operation!=null);
            ContentRef group=guardRef(known(v,"final_group_accounting_ref"));Map<String,Object> whole=metadata(group);
            require(identity.runId().equals(whole.get("run_id"))&&Boolean.TRUE.equals(whole.get("complete"))&&Boolean.TRUE.equals(whole.get("quiescent"))
                    &&Boolean.FALSE.equals(whole.get("violation"))&&number(whole,"cpu_ms")<=limits.aggregate("cpu_ms")
                    &&number(whole,"peak_rss_bytes")<=limits.aggregate("memory_bytes"),"E_ENFORCEMENT_UNAVAILABLE","Final whole-run accounting incomplete or exceeded");
            Map<String,Object> actors=metadata(guardRef(known(v,"actor_lifecycle_ref")));
            require(Boolean.TRUE.equals(actors.get("common_workload_actor_evidence_complete")),"E_ENFORCEMENT_UNAVAILABLE","Common whole-run actor lifecycle unavailable");
            ContentRef ledgerRef=guardRef(known(actors,"common_run_actor_ledger_ref"));verifyActorLedger(ledgerRef,limits);
            Map<String,Object> providerLifecycle=object(actors.get("provider_lifecycle_ref"));
            if("KNOWN".equals(providerLifecycle.get("state")))verifyBytes(guardRef(providerLifecycle.get("value")));
            verifyBytes(guardRef(known(v,"managed_ledger_ref")));
            exactClosure(reference);
        }


        private void verifySamples(Map<String,Object> resource,Map<String,Object> binding,ContentRef plan,R8Budget.Profile limits,boolean singleOperation){
            long sequence=0,previous=-1;
            for(Object raw:Json.array(resource.get("sample_refs"))){
                ContentRef sr=guardRef(raw);Map<String,Object> sample=typed(sr,GUARD,"OSResourceSample");schemaEdges(sr,GUARD,"OSResourceSample",sample);
                require(binding.get("binding_id").equals(sample.get("binding_id"))&&plan.equals(guardRef(sample.get("plan_ref")))
                        &&number(sample,"sample_seq")==++sequence&&"ACCEPTED".equals(sample.get("sample_state"))
                        &&"NOT_APPLICABLE".equals(object(sample.get("known_violations_ref")).get("state")),
                        "E_ENFORCEMENT_UNAVAILABLE","Accepted sample identity or violation evidence differs");
                long start=number(sample,"started_mono_ns"),end=R8Budget.unsigned(known(sample,"completed_mono_ns"));
                require(start>=previous&&end>=start&&end-start<=200_000_000L
                        &&(!singleOperation||previous<0||start-previous<=500_000_000L),"E_ENFORCEMENT_UNAVAILABLE","Actual resource sample timing differs");
                previous=start;
                ContentRef beforeRef=guardRef(known(sample,"membership_before_ref")),afterRef=guardRef(known(sample,"membership_after_ref"));
                Map<String,Object> before=metadata(beforeRef),after=metadata(afterRef);
                ContentRef rawRef=guardRef(before.get("sample_ref"));
                require(rawRef.equals(guardRef(after.get("sample_ref")))&&before.get("members").equals(after.get("members")),
                        "E_ENFORCEMENT_UNAVAILABLE","Actual membership census changed");
                Map<String,Object> membership=object(before.get("members")),rawSample=metadata(rawRef),rawValues=object(rawSample.get("evidence"));
                require(Boolean.TRUE.equals(rawSample.get("provider_complete"))&&Boolean.FALSE.equals(rawValues.get("resource_violation"))
                        &&rawCount(rawValues.get("sweepStartedNs"))==start&&rawCount(rawValues.get("sweepCompletedNs"))==end
                        &&membership.equals(rawValues.get("membershipBefore"))&&membership.equals(rawValues.get("membershipAfter")),
                        "E_ENFORCEMENT_UNAVAILABLE","Actual raw sweep or violation evidence differs");
                Map<String,Map<String,Object>> members=new HashMap<>();
                Set<String> actualPids=new HashSet<>();
                for(Object item:Json.array(sample.get("members"))){
                    Map<String,Object> m=object(item);
                    require("KNOWN".equals(m.get("state"))&&members.putIfAbsent(text(m,"member_id"),m)==null,
                            "E_ENFORCEMENT_UNAVAILABLE","Actual member observation incomplete");
                    String pid=text(m,"process_id"),generation=text(m,"generation"),group=text(m,"group");
                    Object actualMember=membership.get(pid);long observedAt=R8Budget.unsigned(known(m,"observed_mono_ns"));
                    require(actualPids.add(pid)&&text(m,"member_id").equals(group+":"+pid+":"+generation)
                            &&afterRef.equals(guardRef(known(m,"membership_ref")))&&observedAt>=start&&observedAt<=end,
                            "E_ENFORCEMENT_UNAVAILABLE","Actual member identity, time or census ref differs");
                    if(actualMember instanceof Map<?,?>){Map<String,Object> a=object(actualMember);
                        require(group.equals(a.get("group"))&&generation.equals(String.valueOf(a.get("generation"))),"E_ARTIFACT_CONFLICT","Actual member generation differs");
                    }else require(group.equals(actualMember),"E_ARTIFACT_CONFLICT","Actual member group differs");
                    for(Object metric:Json.array(m.get("raw_metrics"))){
                        Map<String,Object> metricValue=object(metric);
                        require(rawRef.equals(guardRef(known(metricValue,"source_ref")))&&R8Budget.unsigned(known(metricValue,"observed_mono_ns"))==observedAt,
                                "E_ENFORCEMENT_UNAVAILABLE","Raw member observation source differs");
                    }
                }
                require(actualPids.equals(membership.keySet()),"E_ENFORCEMENT_UNAVAILABLE","Actual sample member census incomplete");
                Set<String> groupNames=new HashSet<>();
                for(Object item:Json.array(sample.get("groups"))){
                    Map<String,Object> g=object(item);String group=text(g,"group");
                    require(groupNames.add(group)&&"COMPLETE".equals(g.get("status")),"E_ENFORCEMENT_UNAVAILABLE","Actual group accounting incomplete");
                    long cpu=group.equals("WHOLE_RUN")?limits.aggregate("cpu_ms"):limits.cap(group.equals("COMPILER")?"compile_cpu_time":"native_cpu_time");
                    long rss=group.equals("WHOLE_RUN")?limits.aggregate("memory_bytes"):limits.cap(group.equals("COMPILER")?"compile_peak_memory":"native_memory");
                    long wall=group.equals("WHOLE_RUN")?limits.aggregate("wall_ms"):limits.cap(group.equals("COMPILER")?"compile_wall_time":"native_wall_time");
                    Set<String> expected=new HashSet<>(),ids=new HashSet<>();long resident=0;
                    for(Map.Entry<String,Map<String,Object>> m:members.entrySet())
                        if(group.equals("WHOLE_RUN")||group.equals(m.getValue().get("group"))){expected.add(m.getKey());resident=Math.addExact(resident,R8Budget.unsigned(known(m.getValue(),"resident_bytes")));}
                    for(Object id:Json.array(g.get("member_ids")))require(ids.add(Json.text(id)),"E_ARTIFACT_CONFLICT","Duplicate sample member");
                    Map<String,Object> ratio=object(known(g,"cpu_total_ns"));
                    BigInteger numer=new BigInteger(text(ratio,"numerator")),denom=new BigInteger(text(ratio,"denominator"));
                    require(ids.equals(expected)&&number(g,"cpu_limit_ms")==cpu&&number(g,"rss_limit_bytes")==rss
                            &&resident==R8Budget.unsigned(known(g,"rss_sum_bytes"))&&resident<=rss
                            &&numer.compareTo(BigInteger.valueOf(cpu).multiply(BigInteger.valueOf(1_000_000L)).multiply(denom))<=0
                            &&R8Budget.unsigned(known(g,"wall_elapsed_ms"))<=wall,"E_ENFORCEMENT_UNAVAILABLE","Actual group totals or limits differ");
                    guardRef(known(g,"raw_accounting_ref"));
                }
                require(groupNames.contains("WHOLE_RUN")&&members.values().stream().allMatch(m->groupNames.contains(text(m,"group"))),
                        "E_ENFORCEMENT_UNAVAILABLE","Whole-run or member group missing");
            }
            require(sequence>0,"E_ENFORCEMENT_UNAVAILABLE","Actual guard samples missing");
            Map<String,Object> stop=object(resource.get("stop_observation_ref"));
            if("KNOWN".equals(stop.get("state"))){
                ContentRef r=guardRef(stop.get("value"));Map<String,Object> actual=typed(r,GUARD,"StopObservation");schemaEdges(r,GUARD,"StopObservation",actual);
                require(binding.get("binding_id").equals(actual.get("binding_id"))&&"CONFIRMED".equals(actual.get("quiescence_state"))
                        &&"WITHIN".equals(actual.get("protocol_timing_state")),"E_ENFORCEMENT_UNAVAILABLE","Actual stop/quiescence evidence differs");
            }else require("NOT_APPLICABLE".equals(stop.get("state")),"E_ENFORCEMENT_UNAVAILABLE","Actual stop evidence unresolved");
        }
        private void verifyActorLedger(ContentRef ledger,R8Budget.Profile limits){
            Map<String,Object> v=metadata(ledger);
            require("AIC.RunActorLedger/1".equals(v.get("schema"))&&identity.runId().equals(v.get("run_id"))
                    &&Boolean.TRUE.equals(v.get("complete"))&&Boolean.TRUE.equals(v.get("all_workload_terminal"))
                    &&Boolean.FALSE.equals(v.get("native_delegated"))&&Boolean.FALSE.equals(v.get("unresolved"))&&Boolean.FALSE.equals(v.get("known_limit_violation"))
                    &&rawCount(v.get("process_limit"))==limits.cap("process_tree_limit")&&rawCount(v.get("child_limit"))==limits.cap("child_count")
                    &&rawCount(v.get("process_held"))==0&&rawCount(v.get("child_held"))==0,
                    "E_ENFORCEMENT_UNAVAILABLE","Common actor ledger incomplete or over limit");
            Set<List<String>> identities=new HashSet<>();Set<String> ids=new HashSet<>();int children=0;boolean supervisor=false;
            for(Object row:Json.array(v.get("actors"))){
                Map<String,Object> actor=object(row);String domain=text(actor,"domain"),state=text(actor,"state"),charge=text(actor,"charge");
                require(ids.add(text(actor,"admission_id"))&&identities.add(List.of(text(actor,"pid"),text(actor,"generation")))
                        &&Set.of("PROCESS_AND_CHILD","PROCESS_ONLY").contains(charge)&&Set.of("CONTROL","COMPILER","NATIVE").contains(domain)
                        &&("RETIRED".equals(state)||"CONTROL".equals(domain)&&"LIVE".equals(state)),"E_ARTIFACT_CONFLICT","Actual common actor identity or state differs");
                if("PROCESS_AND_CHILD".equals(charge))children++;
                supervisor|="SUPERVISOR".equals(actor.get("role"))&&"CONTROL".equals(domain);
                verifyBytes(guardRef(actor.get("prior_admission_ref")));verifyBytes(guardRef(actor.get("birth_ref")));
                if("RETIRED".equals(state))verifyBytes(guardRef(known(actor,"terminal_ref")));
            }
            require(supervisor&&identities.size()==rawCount(v.get("process_spent"))&&children==rawCount(v.get("child_spent"))
                    &&identities.size()<=limits.cap("process_tree_limit")&&children<=limits.cap("child_count"),"E_ENFORCEMENT_UNAVAILABLE","Actual actor cumulative counts differ");
            for(Object ref:Json.array(v.get("history_refs")))verifyBytes(guardRef(ref));
        }
    }

    static Bundle open(Reader reader,ContentRef actualManifestMarker){
        Bundle bundle=new Bundle(reader,actualManifestMarker);bundle.populate();
        require(!bundle.markerPathMismatch,"E_ARTIFACT_CONFLICT","Selected manifest is not the reserved public marker");return bundle;
    }
    static Bundle open(Reader reader,ContentRef actualManifestMarker,ContentRef expectedResultBody){
        Bundle b=open(reader,actualManifestMarker);
        if(expectedResultBody!=null)require(expectedResultBody.equals(b.resultBodyRef()),"E_ARTIFACT_CONFLICT","Expected committed result body differs");
        return b;
    }


    /** Traverse only schema-declared reference fields of a validated typed record.
     * Opaque JSON and arbitrary nested keys cannot create graph edges. */
    private static final class SchemaEdges {
        private final Map<String,Map<String,Object>> schemas=new HashMap<>();
        private final Set<ContentRef> refs=new LinkedHashSet<>();
        Set<ContentRef> collect(String asset,String definition,Object value){
            walk(asset,definition(asset,definition),value,0);return Set.copyOf(refs);
        }
        private Map<String,Object> definition(String asset,String name){
            Map<String,Object> doc=schemas.computeIfAbsent(asset,k->R8Product.current().objectAsset(k));
            if(R8EvidenceStore.TypedSchema.ROOT.equals(name))return doc;
            return object(object(doc.get("$defs")).get(name));
        }
        private String[] target(String asset,String raw){
            int i=raw.indexOf("#/$defs/");
            require(i>=0,"E_SCHEMA","Unrecognized typed reference");
            String file=i==0?asset:raw.substring(0,i),name=raw.substring(i+8);
            require(file.matches("[A-Za-z0-9_.-]+\\.schema\\.json")&&!name.isEmpty()&&!name.contains("/"),"E_SCHEMA","Unrecognized typed reference path");
            return new String[]{file,name};
        }
        private void walk(String asset,Map<String,Object> schema,Object value,int depth){
            require(depth<=512,"E_LIMIT","Typed evidence reference depth exceeded");
            if(schema.containsKey("$ref")){
                String[] t=target(asset,text(schema,"$ref"));
                if(t[1].equals("ContentRef")||t[1].equals("PresentRef")){refs.add(ContentRef.read(value));return;}
                if(t[0].equals(GUARD)&&t[1].equals("Ref")){refs.add(guardRef(value));return;}
                walk(t[0],definition(t[0],t[1]),value,depth+1);
            }
            if(value instanceof Map<?,?> m&&schema.get("properties") instanceof Map<?,?> properties)
                for(Map.Entry<?,?> p:properties.entrySet())if(m.containsKey(p.getKey())&&p.getValue() instanceof Map<?,?>)
                    walk(asset,object(p.getValue()),m.get(p.getKey()),depth+1);
            if(value instanceof List<?> list){
                if(schema.get("items") instanceof Map<?,?> items)for(Object x:list)walk(asset,object(items),x,depth+1);
                if(schema.get("prefixItems") instanceof List<?> items)for(int i=0;i<Math.min(list.size(),items.size());i++)
                    if(items.get(i) instanceof Map<?,?>)walk(asset,object(items.get(i)),list.get(i),depth+1);
            }
            if(schema.get("allOf") instanceof List<?> branches)
                for(Object branch:branches)if(branch instanceof Map<?,?>)walk(asset,object(branch),value,depth+1);
            for(String union:List.of("oneOf","anyOf"))if(schema.get(union) instanceof List<?> branches)
                for(Object branch:branches)if(branch instanceof Map<?,?>&&matches(asset,object(branch),value,depth+1))
                    walk(asset,object(branch),value,depth+1);
        }
        private boolean matches(String asset,Map<String,Object> schema,Object value,int depth){
            require(depth<=512,"E_LIMIT","Typed evidence branch depth exceeded");
            if(schema.containsKey("$ref")){
                String[] t=target(asset,text(schema,"$ref"));return matches(t[0],definition(t[0],t[1]),value,depth+1);
            }
            if(schema.containsKey("const")&&!Objects.equals(schema.get("const"),value))return false;
            if(schema.get("enum") instanceof List<?> choices&&!choices.contains(value))return false;
            if("object".equals(schema.get("type"))&&!(value instanceof Map<?,?>))return false;
            if("array".equals(schema.get("type"))&&!(value instanceof List<?>))return false;
            if("string".equals(schema.get("type"))&&!(value instanceof String))return false;
            if(value instanceof Map<?,?> m){
                if(schema.get("required") instanceof List<?> required&&!m.keySet().containsAll(required))return false;
                if(schema.get("properties") instanceof Map<?,?> p)
                    for(Map.Entry<?,?> entry:p.entrySet())if(m.containsKey(entry.getKey())&&entry.getValue() instanceof Map<?,?>
                            &&!matches(asset,object(entry.getValue()),m.get(entry.getKey()),depth+1))return false;
            }
            if(schema.get("allOf") instanceof List<?> branches)
                for(Object b:branches)if(b instanceof Map<?,?>&&!matches(asset,object(b),value,depth+1))return false;
            for(String union:List.of("oneOf","anyOf"))if(schema.get(union) instanceof List<?> branches&&branches.stream()
                    .noneMatch(b->b instanceof Map<?,?>&&matches(asset,object(b),value,depth+1)))return false;
            return true;
        }
    }


    static Inspection inspect(Bundle source,RunIdentity observationIdentity,R8Policy.Grant grant,ReadScope scope,List<ContentRef> required){
        Objects.requireNonNull(source);Objects.requireNonNull(scope);requireGrant(grant,observationIdentity,R8Product.Operation.INSPECT,R8Policy.Action.INSPECT);
        require(!observationIdentity.equals(source.identity),"E_SCHEMA","Observation requires a distinct invocation identity");
        grant.requireRoot(R8Policy.RootAccess.READ_ONLY,source.root,true);source.requireRoot();List<ContentRef> exactRequired=List.copyOf(required);
        for(ContentRef r:exactRequired){source.member(present(r,"Required inspect reference must be PRESENT"));source.observe(r);}
        if(scope==ReadScope.AVAILABLE_CONTENT_HASHES)for(ContentRef r:source.inventory.values())source.observe(r);
        List<Map<String,Object>> diagnostics=new ArrayList<>(source.diagnostics);
        for(Finding f:source.findings.values())if(f.state()==FindingState.MISSING||f.state()==FindingState.MISMATCH)
            diagnostics.add(diagnostic(f.state()==FindingState.MISSING?"E_ARTIFACT_MISSING":"E_ARTIFACT_HASH",f.reason()+" ("+f.original().artifactId()+")"));
        List<ContentRef> input=new ArrayList<>();input.add(source.marker);input.addAll(exactRequired);
        List<ContentRef> observed=new ArrayList<>();observed.add(source.marker);source.findings.values().forEach(f->observed.add(f.current()));
        Map<String,Object> record=observation(observationIdentity,source.identity,source.marker,"INSPECT",input,observed,diagnostics,
                na("No model attempt"),na("No provider"),na("No invocation"),na("No provider request"),na("No provider response"),
                ContentRef.notCreated("No model invocation"));
        source.requireRoot();
        return new Inspection(record,source.originalStatus(),source.marker,List.copyOf(source.findings.values()),source.gate,source.originalLocation());
    }
    static Inspection inspect(Reader reader,RunIdentity identity,R8Policy.Grant grant,Map<String,Object> request){
        R8Schema.ofAsset(PUBLIC).validate("InspectRequest",request);
        requireGrant(grant,identity,R8Product.Operation.INSPECT,R8Policy.Action.INSPECT);
        require(grant.authorizationDigest().equals(ref(request,"authorization").sha256()),"E_PERMISSION","Inspect authorization identity differs");
        ContentRef marker=ref(request,"result_ref");Map<String,Object> scope=object(request.get("read_scope"));
        Map<String,Object> expected=object(scope.get("expected_manifest_ref"));
        if("KNOWN".equals(expected.get("state")))require(marker.equals(ContentRef.read(expected.get("value"))),"E_ARTIFACT_CONFLICT","Expected public manifest differs");
        return inspect(open(reader,marker),identity,grant,ReadScope.valueOf(text(scope,"kind")),refs(scope,"required_refs"));
    }

    enum CacheDecision { MISS, HIT, REJECTED }
    record CachedContent(ContentRef source,byte[] bytes){
        CachedContent{bytes=bytes.clone();}
        @Override public byte[] bytes(){return bytes.clone();}
    }
    record CacheResult(CacheDecision decision,Map<String,Object> key,ContentRef sourceManifest,ContentRef sourceStage,List<CachedContent> content,String reason){
        CacheResult { key=Map.copyOf(key);content=List.copyOf(content); }
        Map<String,Object> recordFor(RunIdentity current,Map<String,Object> attempt,List<ContentRef> actualCurrentOutputs){
            List<ContentRef> outputs=List.copyOf(actualCurrentOutputs);
            if(decision==CacheDecision.HIT){
                require(outputs.size()==content.size(),"E_ARTIFACT_CONFLICT","Cache output set differs");
                for(int i=0;i<outputs.size();i++){
                    ContentRef old=content.get(i).source(),now=present(outputs.get(i),"Actual new cache output required");
                    require(old.sha256().equals(now.sha256())&&old.sizeBytes()==now.sizeBytes()&&old.mediaType().equals(now.mediaType()),
                            "E_ARTIFACT_CONFLICT","Current cache output bytes differ");
                }
            }else require(outputs.isEmpty(),"E_ARTIFACT_CONFLICT","Rejected or missed cache has no outputs");
            Map<String,Object> record=Json.obj("schema","AIC.CacheRecord/2","identity",current.wire(),"attempt_id",attempt,"key",key,
                    "decision",decision.name(),"source_manifest_ref",sourceManifest.wire(),"source_stage_ref",sourceStage.wire(),
                    "output_refs",wire(outputs),"reason",reason);
            R8Schema.ofAsset(EVIDENCE).validate("CacheRecord",record);return record;
        }
    }

    /** Source key must be retained in the committed source's actual CACHE_DECISION
     * event, not supplied separately as a claim about an older result. */
    static CacheResult cache(Reader current,RunIdentity identity,R8Policy.Grant grant,Map<String,Object> key,
                             Bundle source,ContentRef sourceCacheRecord,ContentRef sourceStage,List<ContentRef> outputs){
        R8Schema.ofAsset(EVIDENCE).validate("CacheKey",key);
        require(Set.of(R8Product.Operation.COMPILE,R8Product.Operation.RUN).contains(grant.operation())
                &&grant.taskId().equals(identity.taskId())&&grant.revision()==identity.revision(),"E_PERMISSION","Current cache grant identity differs");
        grant.require(R8Policy.Action.READ_INPUT);
        ContentRef none=ContentRef.notCreated("No eligible cache source");
        if(source==null)return new CacheResult(CacheDecision.MISS,key,none,none,List.of(),"No committed source candidate");
        try{
            require(PURE.contains(text(key,"stage")),"E_PERMISSION","Stage is not deterministic cache scope");
            List<ContentRef> keyRefs=new ArrayList<>();
            for(String f:List.of("compiler_ref","settings_ref","format_ref","semantic_ref","authorization_ref"))keyRefs.add(ref(key,f));
            for(String f:List.of("input_refs","dependency_refs","profile_refs"))keyRefs.addAll(refs(key,f));
            if(keyRefs.stream().anyMatch(r->!r.present()))return new CacheResult(CacheDecision.MISS,key,none,none,List.of(),"Current exact key bytes unavailable");
            require(grant.authorizationDigest().equals(ref(key,"authorization_ref").sha256()),"E_PERMISSION","Actual current authorization differs from cache key");
            for(ContentRef r:keyRefs)current.readVerified(r);
            grant.requireRoot(R8Policy.RootAccess.READ_ONLY,source.root,true);
            source.requireSameOrigin();source.requireRoot();
            require(source.owner.equals(current.ownerIdentity()),"E_PERMISSION","Current permitted cache owner differs");
            require(source.graphComplete&&source.gate.accepted()&&SUCCESS.contains(source.originalStatus()),
                    "E_ENFORCEMENT_UNAVAILABLE","Source ordinary result/resource/provenance not eligible");
            Stage stage=source.stage(sourceStage);
            require("PASS".equals(stage.status())&&text(key,"stage").equals(stage.stage())
                    &&refs(source.manifest,"stage_refs").contains(sourceStage),"E_ARTIFACT_CONFLICT","Source cache stage not actual selected PASS");
            Map<String,Object> saved=source.typed(sourceCacheRecord,EVIDENCE,"CacheRecord");
            source.schemaEdges(sourceCacheRecord,EVIDENCE,"CacheRecord",saved);
            source.checkAcyclic();
            require(source.identity.equals(RunIdentity.read(saved.get("identity")))&&stage.attempt().equals(saved.get("attempt_id"))
                    &&source.events.stream().anyMatch(e->"CACHE_DECISION".equals(e.get("event_kind"))&&stage.operationId().equals(e.get("operation_id"))
                    &&sourceCacheRecord.equals(ref(e,"causal_ref"))),"E_ARTIFACT_CONFLICT","Source key lacks actual cache decision producer");
            if(!key.equals(saved.get("key")))return new CacheResult(CacheDecision.MISS,key,source.marker,sourceStage,List.of(),"Cache key differs");
            for(ContentRef r:keyRefs)source.exactClosure(r);
            source.exactClosure(sourceStage);source.exactClosure(sourceCacheRecord);
            Set<ContentRef> unique=new HashSet<>();List<CachedContent> selected=new ArrayList<>();
            for(ContentRef r:List.copyOf(outputs)){
                require(unique.add(r)&&stage.outputs().contains(r),"E_ARTIFACT_CONFLICT","Cache output not actual selected stage output");
                require(source.bindings.stream().anyMatch(b->b.content().equals(r)&&stage.operationId().equals(b.producer().operationId())
                        &&pureOutput(stage.stage(),b.role(),b.slot())),"E_ARTIFACT_CONFLICT","Cache output has no eligible typed producer binding");
                source.exactClosure(r);selected.add(new CachedContent(r,source.reader.readVerified(r)));
            }
            require(!selected.isEmpty(),"E_ARTIFACT_MISSING","No cacheable output bytes");
            grant.require(R8Policy.Action.READ_INPUT);source.requireRoot();source.reader.readVerified(source.marker);
            return new CacheResult(CacheDecision.HIT,key,source.marker,sourceStage,selected,"Exact eligible committed pure content");
        }catch(RuntimeException e){return new CacheResult(CacheDecision.REJECTED,key,source.marker,none,List.of(),"Source cache eligibility or current permission unavailable");}
    }

    private static boolean pureOutput(String stage,String role,String slot){
        return switch(stage){
            case "PARSE_VALIDATE"->Set.of("SYMBOL:CANONICAL_CANDIDATE","VALIDATION:SEMANTIC_REPORT","IR:TYPED_IR","SOURCE_MAP:CANONICAL_IDS").contains(role+":"+slot);
            case "LOWER"->Set.of("MIR:LEGALIZED_IR","SOURCE_MAP:METER_AND_NODE_MAP","RELOCATION:SYMBOLIC_RELOCS").contains(role+":"+slot);
            case "ENCODE"->Set.of("MACHINE_BYTES:ENCODED_SECTIONS","RELOCATION:TARGET_RELOCS","SOURCE_MAP:PC_MAP").contains(role+":"+slot);
            case "OBJECT_WRITE"->Set.of("OBJECT:ACTUAL_OBJECT_BYTES","RELOCATION:OBJECT_RECORDS","SOURCE_MAP:OBJECT_MAP").contains(role+":"+slot);
            default->false;
        };
    }


    record VerifySelection(ContentRef artifact,ContentRef typedIr,ContentRef consumer,List<ContentRef> runtimeRefs,
                           List<ContentRef> dependencyRefs,boolean relink,boolean sign,Path destination){
        VerifySelection{runtimeRefs=List.copyOf(runtimeRefs);dependencyRefs=List.copyOf(dependencyRefs);Objects.requireNonNull(destination);}
    }
    record OwnerProof(String ownerIdentity,String rootIdentity,String authorizationDigest) {}
    /** Trusted current host authorization/identity producer, including actual
     * executing subject ownership and separately approved original-root access. */
    interface VerifyAuthority { OwnerProof observeOwner(Bundle source,R8Policy.Grant current,RunIdentity newRun); }
    record VerifySource(RunIdentity identity,RunIdentity sourceIdentity,ContentRef sourceManifest,ContentRef originalArtifact,
                        ContentRef typedIr,ContentRef inputBank,ContentRef inputPlan,ContentRef oracleSet,List<ContentRef> independentExpected,
                        ContentRef scope,Map<String,Object> effectScope,ContentRef consumer,List<ContentRef> runtimeRefs,
                        List<ContentRef> dependencyRefs,boolean relink,boolean sign,Map<String,Object> sourceEnvelope,OwnerProof ownerProof){
        VerifySource{independentExpected=List.copyOf(independentExpected);runtimeRefs=List.copyOf(runtimeRefs);dependencyRefs=List.copyOf(dependencyRefs);}
    }
    private static final String REQUEST="DP02_FinalRequestEnvelope.schema.json";

    /** Select exact saved inputs for later independently guarded D15/D16 execution.
     * No link/start/rebuild or model use occurs at the readback boundary. */
    static VerifySource verifySource(Bundle source,RunIdentity run,R8Policy.Grant grant,Map<String,Object> request,
                                     VerifySelection selection,VerifyAuthority authority){
        R8Schema.ofAsset(PUBLIC).validate("VerifyRequest",request);
        requireGrant(grant,run,R8Product.Operation.VERIFY,R8Policy.Action.VERIFY);
        require(!run.runId().equals(source.identity.runId())&&run.taskId().equals(source.identity.taskId())&&run.revision()==source.identity.revision(),
                "E_PERMISSION","Verification requires distinct same-task/revision source observation");
        require(source.marker.equals(ref(request,"result_ref"))&&grant.authorizationDigest().equals(ref(request,"authorization").sha256()),
                "E_PERMISSION","Verify request source or current grant differs");
        grant.require(R8Policy.Action.EXECUTE);grant.require(R8Policy.Action.WRITE_STAGING);grant.require(R8Policy.Action.COMMIT_ARTIFACT);
        grant.requireRoot(R8Policy.RootAccess.READ_ONLY,source.root,true);source.requireSameOrigin();source.requireRoot();
        require(source.graphComplete&&source.gate.accepted()&&"run".equals(source.resultBody.get("command")),
                "E_ENFORCEMENT_UNAVAILABLE","Actual ordinary direct-run source not eligible for verification");
        OwnerProof ownerProof=Objects.requireNonNull(authority.observeOwner(source,grant,run));
        require(source.owner.equals(ownerProof.ownerIdentity())&&source.rootIdentity.equals(ownerProof.rootIdentity())
                &&grant.authorizationDigest().equals(ownerProof.authorizationDigest()),"E_PERMISSION","Actual current executing owner or source root differs");
        Path destination=selection.destination();
        require(destination.isAbsolute()&&destination.equals(destination.normalize())&&!destination.startsWith(source.root)&&!source.root.startsWith(destination),
                "E_PERMISSION","New verification destination must be distinct from original bundle");
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,destination,false);
        grant.requireRoot(R8Policy.RootAccess.COMMIT_DESTINATION,destination,false);
        Map<String,Object> requestedScope=object(request.get("observation_scope"));
        ContentRef scope=ref(requestedScope,"source_scope_ref"),inputPlan=ref(requestedScope,"input_plan_ref");
        require(source.bindings.stream().anyMatch(b->b.content().equals(scope)&&"ORACLE".equals(b.role())&&"SCOPE_BINDING_RECORD".equals(b.slot())),
                "E_ARTIFACT_CONFLICT","Original scope binding absent");
        Map<String,Object> originalScope=source.typed(scope,REQUEST,"ScopeBindingRecord");
        source.schemaEdges(scope,REQUEST,"ScopeBindingRecord",originalScope);
        require(source.identity.taskId().equals(originalScope.get("task_id"))&&source.identity.revision()==number(originalScope,"request_revision")
                &&"MATCHED".equals(originalScope.get("state"))&&"CONFIRMED_OPERATION".equals(originalScope.get("phase")),
                "E_ARTIFACT_CONFLICT","Original confirmed scope differs");
        ContentRef envRef=ContentRef.read(known(originalScope,"request_ref"));
        Map<String,Object> env=source.typed(envRef,REQUEST,"RequestEnvelope");
        source.schemaEdges(envRef,REQUEST,"RequestEnvelope",env);
        require(source.bindings.stream().anyMatch(b->b.content().equals(envRef)&&"CLAUSES".equals(b.role())&&"REQUEST_ENVELOPE".equals(b.slot()))
                &&source.identity.taskId().equals(env.get("task_id"))&&source.identity.revision()==number(env,"request_revision"),
                "E_ARTIFACT_CONFLICT","Source confirmed request identity differs");
        require(grant.target()!=null&&grant.target().id.equals(object(env.get("target_profile")).get("id"))
                &&env.get("execution_profile").equals(request.get("execution_profile")),"E_PROFILE_UNKNOWN","Original target or exact execution profile differs");
        Map<String,Object> verification=object(env.get("verification"));
        require("VERIFY_WITHIN_SCOPE".equals(verification.get("mode")),"E_ARTIFACT_MISSING","Original fixed verification scope missing");
        ContentRef bank=present(ref(verification,"input_bank_ref"),"Original input bank absent");
        ContentRef oracle=ContentRef.read(known(verification,"oracle_set_ref"));
        List<ContentRef> expected=refs(verification,"independent_expected_refs");
        require(!expected.isEmpty(),"E_ARTIFACT_MISSING","Independent original expectation absent");
        Map<String,Object> savedBank=source.typed(bank,REQUEST,"InputBank"),savedOracle=source.typed(oracle,REQUEST,"OracleSet");
        source.schemaEdges(bank,REQUEST,"InputBank",savedBank);source.schemaEdges(oracle,REQUEST,"OracleSet",savedOracle);
        for(Map<String,Object> material:List.of(savedBank,savedOracle))require(source.identity.taskId().equals(material.get("task_id"))
                &&source.identity.revision()==number(material,"request_revision"),"E_ARTIFACT_CONFLICT","Original verification material identity differs");
        require(!Json.array(savedOracle.get("oracles")).isEmpty(),"E_ARTIFACT_MISSING","Independent original oracle alternatives absent");
        if(!bank.equals(inputPlan)){
            Map<String,Object> partition=source.typed(inputPlan,REQUEST,"InputPartition");
            require(bank.equals(ref(partition,"input_bank_ref"))&&source.identity.taskId().equals(partition.get("task_id"))
                    &&source.identity.revision()==number(partition,"request_revision"),"E_ARTIFACT_CONFLICT","Original input partition differs");
            source.schemaEdges(inputPlan,REQUEST,"InputPartition",partition);
        }
        Map<String,Object> effectScope=object(verification.get("effect_scope"));
        require(effectScope.equals(requestedScope.get("effect_scope_ref"))&&!"UNKNOWN".equals(effectScope.get("state")),
                "E_PERMISSION","Actual original effect scope differs or is unknown");
        if("KNOWN".equals(effectScope.get("state")))source.exactClosure(ContentRef.read(effectScope.get("value")));
        ContentRef ir=selection.typedIr(),artifact=selection.artifact(),consumer=selection.consumer();
        Binding artifactBinding=source.bindings.stream().filter(b->b.content().equals(artifact)&&Set.of("OBJECT:ACTUAL_OBJECT_BYTES","LINK_OUTPUT:ACTUAL_EXE_STATIC_SHARED").contains(b.role()+":"+b.slot()))
                .findFirst().orElseThrow(()->error("E_ARTIFACT_MISSING","Exact saved build artifact producer absent"));
        Stage producer=source.stages.values().stream().filter(x->x.operationId().equals(artifactBinding.producer().operationId())&&"PASS".equals(x.status())&&x.outputs().contains(artifact))
                .findFirst().orElseThrow(()->error("E_ARTIFACT_CONFLICT","Saved artifact not produced by actual PASS stage"));
        require(source.bindings.stream().anyMatch(b->b.content().equals(ir)&&"IR".equals(b.role())&&"TYPED_IR".equals(b.slot())
                &&producer.attempt().equals(b.producer().attempt())),"E_ARTIFACT_CONFLICT","Saved typed IR differs from artifact attempt");
        require(source.stages.values().stream().anyMatch(s->"PARSE_VALIDATE".equals(s.stage())&&"PASS".equals(s.status())
                &&producer.attempt().equals(s.attempt())&&s.outputs().contains(ir)&&refs(source.manifest,"stage_refs").contains(s.ref())),
                "E_ARTIFACT_CONFLICT","Actual selected original typed validation PASS absent");
        Map<String,Object> build=source.builds.stream().filter(b->producer.attempt().equals(b.get("attempt_id"))&&refs(b,"output_refs").contains(artifact))
                .findFirst().orElseThrow(()->error("E_ARTIFACT_MISSING","Exact saved build provenance absent"));
        require(refs(build,"runtime_refs").equals(selection.runtimeRefs())&&refs(build,"dependency_refs").equals(selection.dependencyRefs()),
                "E_PROFILE_UNKNOWN","Saved runtime or dependency identities differ");
        require(source.bindings.stream().anyMatch(b->b.content().equals(consumer)&&producer.attempt().equals(b.producer().attempt())
                &&Set.of("CONSUMER_INPUT","LINK_INPUT","LINK_OUTPUT","RUNTIME").contains(b.role())),
                "E_ARTIFACT_MISSING","Original declared consumer contract unavailable");
        String emit=Json.text(known(object(source.resultBody.get("scope")),"requested_emit_kind"));
        require(refs(source.resultBody,"artifacts").contains(artifact)&&("object".equals(emit)?"OBJECT".equals(artifactBinding.role()):"LINK_OUTPUT".equals(artifactBinding.role())),
                "E_ARTIFACT_CONFLICT","Selected artifact differs from original requested emitted result");
        if(selection.relink()){
            require(Set.of("object","static-lib").contains(emit),"E_PERMISSION","Only saved object/archive independent consumer may relink");grant.require(R8Policy.Action.LINK);
        }else if(Set.of("object","static-lib").contains(emit))require(source.bindings.stream().anyMatch(b->b.content().equals(consumer)
                &&"LINK_OUTPUT".equals(b.role())&&!consumer.equals(artifact)),"E_ARTIFACT_MISSING","Original executable independent consumer missing");
        if(selection.sign()){require(selection.relink(),"E_PERMISSION","Existing saved consumer cannot be implicitly signed");grant.require(R8Policy.Action.SIGN);}
        List<ContentRef> required=new ArrayList<>(List.of(artifact,ir,consumer,scope,envRef,inputPlan,bank,oracle,present(ref(verification,"symbol_reference_plan_ref"),"Original reference plan absent")));
        required.addAll(expected);required.addAll(selection.runtimeRefs());required.addAll(selection.dependencyRefs());
        for(ContentRef r:required)source.exactClosure(r);
        source.checkAcyclic();
        source.requireRoot();source.reader.readVerified(source.marker);grant.require(R8Policy.Action.VERIFY);
        return new VerifySource(run,source.identity,source.marker,artifact,ir,bank,inputPlan,oracle,expected,scope,effectScope,consumer,
                selection.runtimeRefs(),selection.dependencyRefs(),selection.relink(),selection.sign(),env,ownerProof);
    }


    record AuthenticatedLate(RunIdentity sourceIdentity,String attemptId,String providerId,String invocationId,String requestId,
                             Map<String,Object> responseId,ContentRef sourceInvocation,ContentRef rawResponse){}
    /** Installed authenticated provider/transport observation producer. This is
     * only correlation of already acquired response bytes; no query or resend. */
    interface LateAuthority {
        AuthenticatedLate correlate(ContentRef invocation,byte[] actualInvocation,ContentRef raw,byte[] actualRaw);
    }
    record LateObservation(boolean linked,ContentRef rawResponse,Map<String,Object> observation,String reason){}
    static LateObservation observeLate(RunIdentity observationIdentity,Reader sourceReader,ContentRef sourceManifest,
                                       ContentRef invocationRef,Reader responseReader,ContentRef rawResponse,LateAuthority authority){
        try{
            byte[] invocation=sourceReader.readVerified(present(invocationRef,"Actual source invocation absent"));
            byte[] raw=responseReader.readVerified(present(rawResponse,"Actual late response bytes absent"));
            Map<String,Object> v=json(invocation);R8Schema.ofAsset(MODEL).validate("Invocation",v);
            Map<String,Object> attempt=object(v.get("identity")),model=object(v.get("model"));
            RunIdentity source=RunIdentity.read(attempt.get("identity"));
            require(!source.equals(observationIdentity)&&"UNKNOWN".equals(v.get("state"))&&Set.of("REAL_REMOTE","REAL_LOCAL").contains(model.get("origin_kind")),
                    "E_ARTIFACT_CONFLICT","Source invocation is not an actual interrupted model invocation");
            if(sourceManifest.present()){
                Bundle b=open(sourceReader,sourceManifest);
                require(source.equals(b.identity())&&b.inventory().contains(invocationRef),"E_ARTIFACT_CONFLICT","Source invocation manifest identity differs");
            }else require(sourceManifest.availability()==R8EvidenceStore.Availability.NOT_CREATED,"E_ARTIFACT_MISSING","Source marker outcome unresolved");
            AuthenticatedLate actual=Objects.requireNonNull(authority.correlate(invocationRef,invocation,rawResponse,raw));
            require(source.equals(actual.sourceIdentity())&&text(attempt,"attempt_id").equals(actual.attemptId())
                    &&known(model,"provider_id").equals(actual.providerId())&&text(v,"invocation_id").equals(actual.invocationId())
                    &&invocationRef.equals(actual.sourceInvocation())&&rawResponse.equals(actual.rawResponse()),"E_ARTIFACT_CONFLICT","Authenticated late response identity differs");
            textValue(actual.responseId());
            long matches=Json.array(v.get("physical_dispatches")).stream().map(R8EvidenceReadback::object)
                    .filter(d->"INVOKE_MODEL".equals(d.get("purpose"))&&Set.of("UNKNOWN","START_OBSERVED").contains(d.get("state"))
                            &&"KNOWN".equals(object(d.get("provider_request_id")).get("state"))
                            &&actual.requestId().equals(object(d.get("provider_request_id")).get("value"))).count();
            require(matches==1,"E_ARTIFACT_CONFLICT","Authenticated provider request does not match one actual interrupted dispatch");
            Map<String,Object> observation=observation(observationIdentity,source,sourceManifest,"LATE_MODEL_RESPONSE",
                    List.of(invocationRef),List.of(rawResponse),List.of(),knownValue(actual.attemptId()),knownValue(actual.providerId()),
                    knownValue(actual.invocationId()),knownValue(actual.requestId()),actual.responseId(),invocationRef);
            return new LateObservation(true,rawResponse,observation,"Authenticated source and response correlation");
        }catch(RuntimeException e){return new LateObservation(false,rawResponse,null,"Late response correlation UNKNOWN; original invocation unchanged");}
    }

    private static Map<String,Object> observation(RunIdentity identity,RunIdentity source,ContentRef marker,String kind,
                                                  List<ContentRef> inputs,List<ContentRef> observed,List<Map<String,Object>> diagnostics,
                                                  Map<String,Object> attempt,Map<String,Object> provider,Map<String,Object> invocation,
                                                  Map<String,Object> request,Map<String,Object> response,ContentRef sourceInvocation){
        Map<String,Object> v=Json.obj("schema","AIC.ObservationRecord/2","identity",identity.wire(),"source_identity",source.wire(),
                "source_manifest_ref",marker.wire(),"kind",kind,"observed_at",knownValue(Instant.now().toString()),
                "input_refs",wire(inputs),"observed_refs",wire(observed),"diagnostics",diagnostics,"source_attempt_id",attempt,
                "provider_id",provider,"invocation_id",invocation,"provider_request_id",request,"provider_response_id",response,
                "source_invocation_ref",sourceInvocation.wire());
        R8Schema.ofAsset(EVIDENCE).validate("ObservationRecord",v);return v;
    }

    private static Map<String,Object> diagnostic(String code,String message){
        return Json.obj("code",code,"category","PERSISTED_EVIDENCE","stage","REQUEST_CHECK","severity","ERROR",
                "source_span",na("No source span"),"semantic_node",na("No semantic node"),"profile",na("No profile projection"),
                "expected",na("See original content reference"),"actual",na("See current content observation"),"native_code",na("No native code"),
                "message",message,"causal_ref",ContentRef.notCreated("No retained causal ref"),"effects_state","NO_EFFECT",
                "recovery_condition",na("Independent read-only observation"));
    }
    private static void requireGrant(R8Policy.Grant grant,RunIdentity identity,R8Product.Operation operation,R8Policy.Action action){
        require(grant!=null&&grant.operation()==operation&&grant.taskId().equals(identity.taskId())&&grant.revision()==identity.revision(),
                "E_PERMISSION","Current authorized operation/task/revision differs");
        grant.require(R8Policy.Action.READ_INPUT);grant.require(action);
    }
    private static ContentRef guardRef(Object o){
        Map<String,Object> m=object(o);
        require(m.keySet().equals(Set.of("artifact_id","media_type","size_bytes","sha256","location")),"E_ARTIFACT_CONFLICT","Actual DP20 present-only descriptor differs");
        return ContentRef.present(text(m,"artifact_id"),text(m,"media_type"),number(m,"size_bytes"),text(m,"sha256"),text(m,"location"));
    }
    private static ContentRef present(ContentRef ref,String reason){require(ref!=null&&ref.present(),"E_ARTIFACT_MISSING",reason);return ref;}
    private static ContentRef ref(Map<String,Object> data,String name){return ContentRef.read(data.get(name));}
    private static List<ContentRef> refs(Map<String,Object> data,String name){return Json.array(data.get(name)).stream().map(ContentRef::read).toList();}
    private static List<ContentRef> uniqueRefs(Map<String,Object> data,String name){
        List<ContentRef> refs=refs(data,name);require(new HashSet<>(refs).size()==refs.size(),"E_ARTIFACT_CONFLICT","Duplicate manifest reference: "+name);return refs;
    }
    private static List<Map<String,Object>> wire(List<ContentRef> refs){return refs.stream().map(ContentRef::wire).toList();}
    private static Map<String,Object> json(byte[] value){return object(Json.parse(value));}
    private static Map<String,Object> object(Object value){return Json.object(value);}
    private static String text(Map<String,Object> map,String k){return Json.text(map.get(k));}
    private static long number(Map<String,Object> map,String k){return R8Budget.unsigned(map.get(k));}
    private static long rawCount(Object value){
        if(value instanceof BigDecimal n){long count=n.longValueExact();require(count>=0,"E_ARTIFACT_CONFLICT","Negative actual resource observation");return count;}
        return R8Budget.unsigned(value);
    }
    private static Object known(Map<String,Object> map,String key){
        Map<String,Object> value=object(map.get(key));require("KNOWN".equals(value.get("state"))&&value.containsKey("value"),"E_ARTIFACT_MISSING","Required known evidence absent: "+key);return value.get("value");
    }
    private static void textValue(Map<String,Object> value){R8Schema.ofAsset(EVIDENCE).validate("TextValue",value);}
    private static Map<String,Object> knownValue(Object value){return R8EvidenceStore.known(value);}
    private static Map<String,Object> na(String reason){return R8EvidenceStore.na(reason);}
    private static boolean nonempty(String value){return value!=null&&!value.isBlank();}
    private static void require(boolean condition,String code,String reason){if(!condition)throw error(code,reason);}
    private static AicException error(String code,String reason){return new AicException(code,reason);}
}
