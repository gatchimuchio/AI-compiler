package aic;

import java.nio.file.Path;
import java.util.Map;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.HashSet;
import java.util.Set;

/**
 * Trusted DI10/DI15-to-DI20 boundary. Only an internal typed service broker
 * with the actual admission/effect ledger supplies this object. Text from a
 * request or model cannot instantiate a binding or authorize an actor.
 */
interface R8PosixBrokerBinding {
    record Admission(String runId, String operationId, String providerId, Set<String> effects,
                     Map<String,Object> actualControlEvidence) {
        public Admission {
            effects = Set.copyOf(effects);
            actualControlEvidence = Map.copyOf(actualControlEvidence);
        }
    }

    @FunctionalInterface
    interface ChildStarter {
        R8ExecutionGuard.Session startAuthorizedChild(R8ExecutionGuard.Spec child)
                throws R8ExecutionGuard.GuardFailure;
    }

    record Domain(String runId, String operationId, String providerId,
                  String identity, Path approvedRoot, ChildStarter directChildStarter) {}

    enum SettlementState { KNOWN_COMPLETE, KNOWN_PARTIAL, UNKNOWN }

    record Settlement(String runId,String operationId,String providerId,String guardIdentity,
                      SettlementState state,List<String> effectObservationIds,
                      List<R8GuardedWriteReceipt> writeReceipts,Map<String,Object> observations) {
        public Settlement {
            effectObservationIds=List.copyOf(effectObservationIds);
            writeReceipts=List.copyOf(writeReceipts);
            observations=Map.copyOf(observations);
        }
        public boolean exact(Domain domain) {
            if(!domain.runId().equals(runId)||!domain.operationId().equals(operationId)
                    ||!domain.providerId().equals(providerId)||!domain.identity().equals(guardIdentity)
                    ||state==null||observations.isEmpty()||effectObservationIds.isEmpty()
                    ||new HashSet<>(effectObservationIds).size()!=effectObservationIds.size())return false;
            HashSet<String> slots=new HashSet<>();
            for(R8GuardedWriteReceipt receipt:writeReceipts) {
                if(!runId.equals(receipt.runId())||!operationId.equals(receipt.operationId())
                        ||!guardIdentity.equals(receipt.producerGuardIdentity())
                        ||!receipt.path().startsWith(domain.approvedRoot())
                        ||!slots.add(receipt.slotId()))return false;
            }
            return true;
        }
        public boolean complete() {
            // Completeness here is actual observation of terminal effect state.
            // Known partial failure remains a known outcome; Stage separately
            // requires the exact successful slot receipt for publication.
            return state!=SettlementState.UNKNOWN
                    &&writeReceipts.stream().noneMatch(r->r.state()==R8GuardedWriteReceipt.State.UNKNOWN);
        }
        public Map<String,Object> evidence() {
            Map<String,Object> data=new LinkedHashMap<>();
            data.put("runId",runId);data.put("operationId",operationId);data.put("providerId",providerId);
            data.put("guardIdentity",guardIdentity);data.put("state",state.name());
            data.put("effectObservationIds",effectObservationIds);
            data.put("writeReceipts",writeReceipts.stream().map(R8GuardedWriteReceipt::evidence).toList());
            data.put("observations",observations);
            return data;
        }
    }

    interface Armed {
        /** Close all actor/effect admission before scoped stop. */
        void closeAdmissions() throws R8ExecutionGuard.GuardFailure;
        /** Return actual settlement, not a modeled/default success. */
        Settlement settlementEvidence() throws R8ExecutionGuard.GuardFailure;
    }

    Admission preflight(R8ExecutionGuard.Spec spec, String providerId) throws R8ExecutionGuard.GuardFailure;
    Armed arm(Admission admission, Domain domain) throws R8ExecutionGuard.GuardFailure;

    static Admission authorize(R8ExecutionGuard.Spec spec, String providerId)
            throws R8ExecutionGuard.GuardFailure {
        if (spec.allowedEffects().isEmpty()&&!spec.control().containsKey("actualNativeEffectLease")) return null;
        if (!(spec.control().get("posixBrokerBinding") instanceof R8PosixBrokerBinding binding))
            throw new R8ExecutionGuard.GuardFailure("E_GUARD_BLOCKED","actual typed POSIX effect broker binding unavailable", false);
        Admission proof=binding.preflight(spec,providerId);
        if (proof==null || !spec.runId().equals(proof.runId()) || !spec.operationId().equals(proof.operationId())
                || !providerId.equals(proof.providerId()) || !proof.effects().equals(spec.allowedEffects())
                || proof.actualControlEvidence().isEmpty())
            throw new R8ExecutionGuard.GuardFailure("E_GUARD_BLOCKED","broker admission identity/effect mismatch",false);
        return proof;
    }

    static Armed arm(R8ExecutionGuard.Spec spec, Admission admission, Domain domain)
            throws R8ExecutionGuard.GuardFailure {
        if (admission==null) return null;
        if (!(spec.control().get("posixBrokerBinding") instanceof R8PosixBrokerBinding binding))
            throw new R8ExecutionGuard.GuardFailure("E_GUARD_BLOCKED","actual typed broker lost before start",false);
        Armed armed=binding.arm(admission,domain);
        if(armed==null)throw new R8ExecutionGuard.GuardFailure("E_GUARD_BLOCKED","broker domain not armed",false);
        return armed;
    }
}
