package aic;

import aic.R8EvidenceStore.ContentRef;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Binds the selected D10 service to an independently approved, exact source and effect registration. */
final class R8ServiceAuthority implements R8ServiceDomain.Authority {
    record Registration(String moduleId,String functionId,String nodeId,String serviceId,String effectId,
                        String executeOperationId,String resourceId,ContentRef binding,ContentRef signature,
                        List<ContentRef> profileEvidence,ContentRef resolutionEvidence){
        Registration{
            for(String id:List.of(moduleId,functionId,nodeId,serviceId,effectId,executeOperationId))
                if(id.isBlank())throw new AicException("E_PERMISSION","Empty registered service selection identity");
            Objects.requireNonNull(binding);Objects.requireNonNull(signature);Objects.requireNonNull(resolutionEvidence);
            profileEvidence=List.copyOf(profileEvidence);
        }
        String identity(){return R8ServiceDomain.bindingIdentity(moduleId,functionId,nodeId,serviceId);}
    }
    private final R8EvidenceStore store;
    private final R8Policy.Grant grant;
    private final ContentRef authorization;
    private final R8IntentPlanner.EffectAdmission source;
    private final Map<String,Registration> registrations=new LinkedHashMap<>();
    private final Map<String,R8ServiceDomain.Actual> resolved=new LinkedHashMap<>();

    R8ServiceAuthority(R8EvidenceStore store,R8Policy.Grant grant,ContentRef authorization,
                       R8IntentPlanner.EffectAdmission source,List<Registration> registrations){
        this.store=Objects.requireNonNull(store);this.grant=Objects.requireNonNull(grant);
        this.authorization=Objects.requireNonNull(authorization);this.source=source;
        for(Registration registration:registrations)if(this.registrations.putIfAbsent(registration.identity(),registration)!=null)
            throw unavailable("Duplicate approved service occurrence");
    }
    private static AicException unavailable(String text){return new AicException("E_ENFORCEMENT_UNAVAILABLE",text);}
    private static void require(boolean condition,String text){if(!condition)throw new AicException("E_PERMISSION",text);}
    private String site(R8ServiceDomain.Request request){
        var c=request.context();return R8ServiceDomain.bindingIdentity(c.graph().moduleId(),c.function().id(),c.node().node().id(),request.serviceId());
    }
    private Registration select(R8ServiceDomain.Request request){
        store.checkpointGuarded();Registration registration=registrations.get(site(request));
        if(registration==null||source==null)throw unavailable("Actual approved service registration and source effect admission unavailable");
        require(store.identity().equals(source.identity()),"Service registration belongs to another run");
        require(source.effects().contains(registration.effectId())&&source.grantOperationIds().contains(registration.executeOperationId()),"Service selection expands actual requested effect scope");
        require(java.time.Instant.now().isBefore(grant.expiry()),"Service authorization expired");
        boolean permitted=grant.effectPermits().stream().anyMatch(p->p.effectId().equals(registration.effectId())&&p.serviceId().equals(registration.serviceId())&&
                p.operationIds().contains(registration.executeOperationId())&&p.maxUses()>0&&(registration.resourceId()==null?p.resourceIds().isEmpty():p.resourceIds().contains(registration.resourceId())));
        require(permitted,"Service registration lacks exact granted effect, operation and resource");
        return registration;
    }
    static Map<String,Object> resolutionDocument(Registration registration,R8IntentPlanner.EffectAdmission source,ContentRef authorization){
        return Json.obj("kind","ServiceOccurrenceRegistration","site",registration.identity(),"request",source.requestRef().wire(),
                "scope",source.scope().wire(),"authorization",authorization.wire(),"execute_operation_id",registration.executeOperationId(),
                "effect_id",registration.effectId(),"service_id",registration.serviceId(),"resource_id",registration.resourceId(),
                "binding",registration.binding().wire(),"signature",registration.signature().wire(),
                "profile_evidence",registration.profileEvidence().stream().map(ContentRef::wire).toList());
    }
    @Override public R8ServiceDomain.Actual resolve(R8ServiceDomain.Request request){
        Registration selected=select(request);R8ServiceDomain.Actual existing=resolved.get(selected.identity());
        if(existing!=null)return existing;
        Set<ContentRef> parents=new LinkedHashSet<>(selected.profileEvidence());
        parents.addAll(List.of(source.requestRef(),source.scope(),source.evidence(),authorization,selected.signature()));
        for(ContentRef ref:parents)store.verifyPresent(ref);
        store.verifyPresent(selected.binding());
        require(authorization.sha256().equals(grant.authorizationDigest()),"Actual service authorization bytes differ from protected grant");
        store.verifyPresent(selected.resolutionEvidence());
        require(resolutionDocument(selected,source,authorization).equals(store.readJson(selected.resolutionEvidence())),"Trusted resolver record does not bind the exact selection, source and profiles");
        parents.add(selected.resolutionEvidence());
        R8ServiceDomain.Actual actual=new R8ServiceDomain.Actual(selected.binding(),selected.signature(),List.copyOf(parents));
        resolved.put(selected.identity(),actual);return actual;
    }
    @Override public void verify(R8ServiceDomain.Request request,R8ServiceDomain.Actual actual,Map<String,Object> binding,Map<String,Object> signature){
        Registration selected=select(request);
        require(actual==resolved.get(selected.identity())&&actual.binding().equals(selected.binding())&&actual.signature().equals(selected.signature()),"Foreign actual service registration");
        require(grant.authorizationDigest().equals(Json.object(binding.get("authorization")).get("sha256")),"Service binding authorization profile differs");
        require(grant.target().id.equals(binding.get("target")),"Service binding target differs from protected grant");
        Map<String,Object> attributes=request.context().attributes();
        Object budget=attributes.getOrDefault("declared_limit",attributes.get("budget_ref"));
        if(budget instanceof Map<?,?> raw){
            Map<String,Object> metadata=Json.object(raw);
            require(Objects.equals(metadata.get("profile_ref"),binding.get("resource")),"Service ResourceBudgetRef differs from admitted resource profile");
            require(Objects.equals(metadata.get("authorization_ref"),authorization.wire()),"Service ResourceBudgetRef differs from actual authorization");
            require(Objects.equals(metadata.get("effect_permission_ref"),selected.effectId()),"Service ResourceBudgetRef differs from actual effect permission");
        }
        Object effectOrder=attributes.getOrDefault("effect_order",attributes.get("order"));
        if(effectOrder instanceof Map<?,?> raw){
            String digest=Json.text(Json.object(binding.get("effect_order")).get("sha256"));
            List<ContentRef> candidates=actual.evidence().stream().filter(ref->digest.equals(ref.sha256())).toList();
            require(!candidates.isEmpty()&&candidates.stream().anyMatch(ref->store.readJson(ref).equals(raw)),"EffectOrderRef differs from exact admitted actor and ordering profile");
        }
        R8ServiceDomain.verifyEvidenceParents(binding,actual.evidence());
        require(store.readJson(actual.signature()).equals(signature)&&store.readJson(actual.binding()).equals(binding),"Actual approved service bytes changed");
    }
}
