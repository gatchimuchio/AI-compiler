package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8StageJournal.*;
import static aic.R8EditGraph.*;
import static aic.R8EditTransaction.*;
import java.util.*;

/** Immutable revision snapshots. Publication advances by independent observations, never by rewriting a prior revision. */
final class R8EditRevision {
    private final R8EvidenceStore store;
    private final R8StageJournal journal;
    R8EditRevision(R8EvidenceStore store,R8StageJournal journal){
        this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);
        if(!store.identity().equals(journal.snapshot().identity()))throw invalid("Revision journal belongs to another run");
    }

    ContentRef retain(Baseline base,String attempt,ContentRef parent,ContentRef cause,Applied patch,
                      ContentRef candidate,R8SemanticValidation.Accepted accepted,R8EditEvidence.Comparison comparison,
                      ContentRef independentVerification,String prefix){return retainActual(base,attempt,parent,cause,patch,patch==null?none("No patch input"):patch.patch(),patch==null?List.of():patch.operationTrace(),candidate,accepted,comparison,independentVerification,prefix);}
    ContentRef retainFailedPatch(Baseline base,String attempt,ContentRef parent,ContentRef cause,ContentRef patchRef,PatchResult failed,String prefix){
        if(failed.success()||failed.failure()==null)throw invalid("Failed revision requires actual failed private patch outcome");store.verifyPresent(patchRef);
        return retainActual(base,attempt,parent,cause,null,patchRef,failed.operationTrace(),null,null,null,null,prefix);
    }
    private ContentRef retainActual(Baseline base,String attempt,ContentRef parent,ContentRef cause,Applied patch,ContentRef patchRef,List<Map<String,Object>> operationTrace,
                      ContentRef candidate,R8SemanticValidation.Accepted accepted,R8EditEvidence.Comparison comparison,ContentRef independentVerification,String prefix){
        if(base.store!=store)throw invalid("Revision base belongs to another run");base.scope.requireCurrent(store);
        Map<String,Object> envelope=store.readJson(base.scope.requestRef());
        R8Schema.ofAsset("DP02_FinalRequestEnvelope.schema.json").validate("RequestEnvelope",envelope);
        String operation=Json.text(envelope.get("operation"));
        if(!Set.of("EDIT","REPAIR").contains(operation))throw invalid("Revision operation must be EDIT or REPAIR");
        if(patch!=null){if(candidate!=null&&candidate.present()&&!patch.candidate().equals(candidate))throw invalid("Revision candidate differs from actual patch output");candidate=patch.candidate();}
        candidate=optional(candidate,"No private candidate observed");parent=optional(parent,"No validated parent revision supplied");cause=optional(cause,"No repair cause supplied");
        if(parent.present())verifyParent(parent,base);
        if(cause.present())store.verifyPresent(cause);
        if(candidate.present())store.verifyPresent(candidate);
        ContentRef semantic=accepted==null?none("No accepted semantic validation"):accepted.reportRef();
        ContentRef structure=comparison==null?none("No structure comparison"):comparison.structure();
        ContentRef observation=comparison==null?none("No preservation observation"):comparison.observation();
        JournalSnapshot snapshot=journal.snapshot();List<StageView> actual=snapshot.stages().stream().filter(s->s.operation().attemptId()==null||attempt.equals(s.operation().attemptId())).toList();
        StageView parse=one(actual,R8Product.Stage.PARSE_VALIDATE),edit=one(actual,R8Product.Stage.EDIT_CHECK),verify=one(actual,R8Product.Stage.VERIFY);
        if(accepted!=null&&(parse==null||parse.status()!=Status.PASS||!parse.outputRefs().containsAll(List.of(accepted.typedRef(),accepted.reportRef()))))throw invalid("Revision semantic output lacks observed successful producer");
        if(comparison!=null&&(edit==null||edit.status()!=comparison.status()||!edit.outputRefs().containsAll(List.of(observation,comparison.fullDiff()))))throw invalid("Revision comparison lacks actual applicable EDIT_CHECK terminal observation");
        independentVerification=optional(independentVerification,"No independent verification observation");
        if(independentVerification.present()&&(verify==null||!verify.outputRefs().contains(independentVerification)))throw invalid("Revision verification lacks actual selected VERIFY producer");
        String state=state(candidate,parse,edit,actual);if(patchRef.present()&&patch==null&&!candidate.present())state="FAILED";
        String verdict=edit==null||!edit.status().terminal()?"NOT_RUN":switch(edit.status()){case PASS->"PASS";case FAIL->"FAIL";case BLOCKED->"BLOCKED";case REJECTED->"REJECTED";default->"UNKNOWN";};
        List<Map<String,Object>> stages=actual.stream().map(s->store.readJson(s.latestStageRef())).toList();
        Map<String,Object> value=Json.obj("schema","AIC.EditRevisionState/1","identity",store.identity().wire(),"attempt_id",attempt,"operation",operation,
                "request_envelope_ref",base.scope.requestRef().wire(),"original_request_ref",ContentRef.read(envelope.get("original_request")).wire(),"intent_plan_ref",base.scope.planRef().wire(),"authorization_ref",base.scope.authorizationRef().wire(),"resource_profile_ref",base.scope.profiles().resource().wire(),
                "format_profile_ref",base.selection.formatProfile,"semantic_profile_ref",base.selection.semanticProfile,"target_profile_ref",envelope.get("target_profile"),"original_base_class",base.baseClass,
                "original_base_raw_ref",base.base().wire(),"original_base_structure_ref",base.structureRef().wire(),"original_base_semantic_ref",base.validationRef().wire(),"parent_revision_ref",parent.wire(),"edit_contract_ref",base.contractRef().wire(),"repair_cause_ref",cause.wire(),"patch_ref",patchRef.wire(),
                "candidate_raw_ref",candidate.wire(),"candidate_semantic_ref",semantic.wire(),"structure_map_ref",structure.wire(),"edit_observation_ref",observation.wire(),"operation_trace",operationTrace,"structure_verdict",verdict,"independent_verification_ref",independentVerification.wire(),"stages",stages,
                "result_manifest_ref",none("No publication observed at this snapshot").wire(),"commit_observation_ref",none("No separate publication observation").wire(),"actual_revision_state",state);
        return store.putJson(prefix,REVISION,"RevisionState",value);
    }

    /** The caller uses a postpublication evidence store when the original manifest has already been sealed. */
    static ContentRef retainPublication(R8EvidenceStore priorStore,R8EvidenceStore postStore,ContentRef prior,
                                        R8EvidenceManifest.ObservedPublication observed,String artifactId){
        Objects.requireNonNull(observed);priorStore.verifyPresent(prior);Map<String,Object> previous=priorStore.readJson(prior);
        R8Schema.ofAsset(REVISION).validate("RevisionState",previous);
        same(priorStore.identity(),postStore.identity(),"Postpublication revision run");same(priorStore.identity().wire(),previous.get("identity"),"Actual revision identity");
        if(!"READY_FOR_AUTHORIZED_DOWNSTREAM".equals(previous.get("actual_revision_state")))throw invalid("Publication revision must derive from an accepted original revision");
        Map<String,Object> next=new LinkedHashMap<>(previous);next.put("parent_revision_ref",prior.wire());
        next.put("result_manifest_ref",observed.manifest().wire());next.put("commit_observation_ref",observed.observation().wire());
        String status=observed.committed()?"COMMITTED":observed.actual().state()==R8PrivateStage.PublicationState.UNKNOWN?"COMMIT_UNKNOWN":"FAILED";
        next.put("actual_revision_state",status);
        return postStore.putJson(artifactId,REVISION,"RevisionState",next);
    }

    /** Undo is acquisition of exact immutable original bytes. Any new edit needs a fresh authorized request. */
    static byte[] retrieveOriginal(R8EvidenceStore store,ContentRef revision,ContentRef expectedOriginal){
        store.verifyPresent(revision);Map<String,Object> actual=store.readJson(revision);R8Schema.ofAsset(REVISION).validate("RevisionState",actual);
        same(store.identity().wire(),actual.get("identity"),"Original revision run");
        ContentRef ref=ContentRef.read(actual.get("original_base_raw_ref"));same(expectedOriginal,ref,"Expected immutable original base");
        return store.readVerified(ref);
    }
    private void verifyParent(ContentRef parent,Baseline base){store.verifyPresent(parent);Map<String,Object> record=store.readJson(parent);R8Schema.ofAsset(REVISION).validate("RevisionState",record);
        if(!"COMMITTED".equals(record.get("actual_revision_state")))throw invalid("A failed or uncommitted private candidate cannot be a new original");
        if(!base.base().equals(ContentRef.read(record.get("candidate_raw_ref")))&&!base.base().equals(ContentRef.read(record.get("original_base_raw_ref"))))throw invalid("Revision parent has no exact original-base identity");
    }
    private static StageView one(List<StageView> stages,R8Product.Stage stage){List<StageView> matches=stages.stream().filter(s->s.operation().stage()==stage).toList();if(matches.size()>1)throw invalid("Ambiguous actual revision stage "+stage);return matches.isEmpty()?null:matches.get(0);}
    private static ContentRef optional(ContentRef ref,String reason){return ref==null?none(reason):ref;}
    private static String state(ContentRef candidate,StageView parse,StageView edit,List<StageView> stages){
        if(edit!=null&&edit.status().terminal()){if(edit.status()!=Status.PASS)return "EDIT_FAILED";if(stages.stream().anyMatch(s->Set.of(R8Product.Stage.LOWER,R8Product.Stage.ENCODE,R8Product.Stage.OBJECT_WRITE,R8Product.Stage.LINK,R8Product.Stage.EXECUTE,R8Product.Stage.VERIFY).contains(s.operation().stage())&&Set.of(Status.FAIL,Status.REJECTED,Status.UNKNOWN,Status.BLOCKED,Status.TIMEOUT,Status.INCONCLUSIVE).contains(s.status())))return "FAILED";return "READY_FOR_AUTHORIZED_DOWNSTREAM";}
        if(parse!=null&&parse.status().terminal()&&parse.status()!=Status.PASS)return "VALIDATION_FAILED";
        if(stages.stream().anyMatch(s->s.status()==Status.REJECTED))return "REJECTED";
        if(stages.stream().anyMatch(s->s.status()==Status.BLOCKED))return "BLOCKED";
        return candidate.present()?"PRIVATE_CANDIDATE":"ADMITTED";
    }
}
