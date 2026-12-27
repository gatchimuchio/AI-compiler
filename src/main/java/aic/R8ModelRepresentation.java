package aic;

import aic.R8EvidenceStore.ContentRef;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** D03 exact representation choice for an actual independently admitted attempt. */
final class R8ModelRepresentation {
    private R8ModelRepresentation(){}
    static final class FullSymbolPermission {
        private final ContentRef evidence,scope;
        private final String operationId;
        private FullSymbolPermission(ContentRef evidence,ContentRef scope,String operationId){this.evidence=evidence;this.scope=scope;this.operationId=operationId;}
    }
    /** The trusted D17/D18 source authorization producer resolves explicit permission. No model claim can mint it. */
    static FullSymbolPermission authorizeFullSymbol(R8EvidenceStore store,R8RequestScope.Matched scope,ContentRef approval,
                                                    R8Policy.ApprovalKey key,R8Policy.ApprovalResolver independent){
        scope.requireCurrent(store);scope.grant().require(R8Policy.Action.MODEL_EDIT);store.verifyPresent(approval);
        byte[] exact=store.readVerified(approval),authorization=store.readVerified(scope.authorizationRef());
        String role="MODEL_EDIT_FULL_SYMBOL:"+scope.fingerprint();
        R8Policy.ApprovalEvidence evidence=independent.resolve(key,authorization,role);
        if(evidence==null||evidence.sourceIdentity().isBlank()||!role.equals(evidence.scopeRole())||!scope.grant().authorizationDigest().equals(evidence.authorizationDigest())
                ||!key.digest().equals(approval.sha256())||!java.util.Arrays.equals(exact,evidence.bytes()))
            throw new AicException("E_PERMISSION","Actual explicit full symbol edit permission is unavailable");
        return new FullSymbolPermission(approval,scope.recordRef(),scope.operationId());
    }
    record Selection(Set<R8ModelExtraction.Representation> kinds,ContentRef evidence){Selection{kinds=Set.copyOf(kinds);Objects.requireNonNull(evidence);}}
    static Selection select(R8EvidenceStore store,R8RequestScope.Matched scope,R8SemanticDemand.Attempt attempt,
                            ContentRef repair,FullSymbolPermission explicit){
        scope.requireCurrent(store);if(!scope.operationId().equals(attempt.operationId()))throw new AicException("E_PERMISSION","Representation scope operation differs");
        return switch(attempt.phase()){
            case INTAKE->new Selection(Set.of(R8ModelExtraction.Representation.INTAKE_CANDIDATE),scope.recordRef());
            case GENERATE->new Selection(Set.of(R8ModelExtraction.Representation.SYMBOL),scope.recordRef());
            case EDIT->{
                if(explicit==null)yield new Selection(Set.of(R8ModelExtraction.Representation.EDIT_PATCH),scope.recordRef());
                if(!scope.recordRef().equals(explicit.scope)||!attempt.operationId().equals(explicit.operationId))throw new AicException("E_PERMISSION","Full symbol permission belongs to another request occurrence");
                store.verifyPresent(explicit.evidence);yield new Selection(Set.of(R8ModelExtraction.Representation.EDIT_PATCH,R8ModelExtraction.Representation.SYMBOL),explicit.evidence);
            }
            case REPAIR->{
                store.verifyPresent(repair);Map<String,Object> plan=store.readJson(repair);R8Schema.ofAsset("DP03_FinalModelContracts.schema.json").validate("RepairPlan",plan);
                if(!attempt.run().wire().equals(plan.get("run_identity"))||!attempt.attemptId().equals(plan.get("current_attempt_id"))||!scope.requestRef().wire().equals(plan.get("request_ref")))
                    throw new AicException("E_PERMISSION","Repair representation belongs to another attempt");
                Set<R8ModelExtraction.Representation> kinds=new LinkedHashSet<>();for(Object value:Json.array(plan.get("allowed_representation_kinds")))kinds.add(R8ModelExtraction.Representation.valueOf(Json.text(value)));
                if(kinds.isEmpty()||kinds.contains(R8ModelExtraction.Representation.INTAKE_CANDIDATE))throw new AicException("E_SCHEMA","Exact repair representation set missing");
                yield new Selection(kinds,repair);
            }
        };
    }
}
