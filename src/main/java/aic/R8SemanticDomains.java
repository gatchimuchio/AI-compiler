package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8TypedCore.Graph;
import java.util.List;
import java.util.Objects;

/** One occurrence of all adopted semantic domains, sharing the actual decoded typed graph. */
final class R8SemanticDomains {
    /** Selections come from independently registered dependency, service and ABI authorities. */
    record Registrations(List<R8ModuleResolver.Registration> dependencies,
                         List<R8ModuleResolver.LinkSelection> linkSelections,
                         List<R8ForeignAuthority.Registration> foreignCalls,
                         List<R8ForeignAuthority.LayoutGrant> externalLayouts,
                         List<R8ServiceAuthority.Registration> services) {
        Registrations {
            dependencies=List.copyOf(dependencies);
            linkSelections=List.copyOf(linkSelections);
            foreignCalls=List.copyOf(foreignCalls);
            externalLayouts=List.copyOf(externalLayouts);
            services=List.copyOf(services);
        }
    }

    interface RegistrationSource {
        Registrations select(Graph graph);
    }

    record Authorities(ContentRef authorization,R8Policy.ApprovalResolver approvals,
                       R8ModuleResolver.AcquisitionAuthority acquisition,
                       R8IntentPlanner.EffectAdmission effects,R8AtomicDomain.Authority atomic,
                       RegistrationSource registrations) {
        Authorities {
            Objects.requireNonNull(authorization);
            Objects.requireNonNull(registrations);
        }
    }

    private final Graph graph;
    private final R8ModuleResolver.ModuleAuthorityAdapter modules;
    private final R8AggregateDomain aggregate;
    private final R8AtomicDomain atomic;
    private final R8ServiceDomain services;
    private final R8AbiDomain abi;
    private final R8ForeignAuthority foreign;

    private R8SemanticDomains(R8EvidenceStore store,Graph graph,R8Policy.Grant grant,
                              ContentRef target,Authorities authorities,String prefix) {
        this.graph=graph;
        Registrations selected=Objects.requireNonNull(authorities.registrations().select(graph));
        R8ModuleResolver resolver=new R8ModuleResolver(store,grant,authorities.authorization(),
                authorities.approvals(),authorities.acquisition(),selected.dependencies(),
                selected.linkSelections(),prefix+"-modules",store::checkpointGuarded);
        modules=new R8ModuleResolver.ModuleAuthorityAdapter(resolver,target);
        foreign=new R8ForeignAuthority(store,resolver,selected.foreignCalls(),selected.externalLayouts(),
                prefix+"-foreign",store::checkpointGuarded);
        R8AbiLayout.Resolver layouts=new R8AbiLayout.Resolver(store,foreign,grant.profile(),
                prefix+"-external-layout",selected.externalLayouts().stream()
                .filter(selection->selection.graph()==graph).map(R8ForeignAuthority.LayoutGrant::binding).toList());
        atomic=new R8AtomicDomain(store,prefix+"-atomic",grant.profile(),authorities.atomic());
        R8ConcurrencyDomain concurrency=new R8ConcurrencyDomain(store,prefix+"-concurrency",atomic);
        R8ServiceAuthority serviceAuthority=new R8ServiceAuthority(store,grant,authorities.authorization(),
                authorities.effects(),selected.services());
        services=new R8ServiceDomain(store,prefix+"-service",serviceAuthority,modules,concurrency,null);
        abi=new R8AbiDomain(store,prefix+"-abi",foreign,services,services);
        aggregate=new R8AggregateDomain(store,prefix+"-aggregate",layouts,abi,abi);
    }

    /** Preserve the domain instances and the journal occurrence that actually admitted the graph. */
    static final class Validation {
        private final R8StageJournal.Operation operation;
        private final R8SemanticValidation.Result result;
        private final R8SemanticDomains domains;
        private final R8Policy.Grant grant;
        private final R8Budget budget;
        private final ContentRef target;

        private Validation(R8StageJournal.Operation operation,R8SemanticValidation.Result result,
                           R8SemanticDomains domains,R8Policy.Grant grant,R8Budget budget,ContentRef target) {
            this.operation=operation;this.result=result;this.domains=domains;
            this.grant=grant;this.budget=budget;this.target=target;
        }
        R8SemanticValidation.Result result(){return result;}
        R8StageJournal.Operation operation(){return operation;}
        R8Policy.Grant grant(){return grant;}
        R8Budget budget(){return budget;}
        ContentRef target(){return target;}
        R8SemanticDomains admitted(R8StageJournal journal){
            var accepted=result.accepted();
            if(result.status()!=R8StageJournal.Status.PASS||accepted==null||domains==null||
                    accepted.graph()!=domains.graph||journal.view(operation).status()!=R8StageJournal.Status.PASS||
                    !accepted.typedRef().equals(journal.actualBoundOutput(operation,R8StageJournal.Role.IR,"TYPED_IR"))||
                    !accepted.reportRef().equals(journal.actualBoundOutput(operation,R8StageJournal.Role.VALIDATION,"SEMANTIC_REPORT")))
                throw new AicException("E_ARTIFACT_CONFLICT","Actual completed semantic validation occurrence required");
            return domains;
        }
    }

    static Validation validate(R8EvidenceStore store,R8StageJournal journal,R8FormatCodec codec,
                               R8StageJournal.Operation operation,R8FormatCodec.Structural candidate,
                               R8Policy.Grant grant,ContentRef target,ContentRef resource,R8Budget budget,
                               Authorities authorities,String prefix) {
        Objects.requireNonNull(authorities);
        R8SemanticDomains[] actual=new R8SemanticDomains[1];
        R8SemanticValidation.Result result=new R8SemanticValidation(store,journal,codec).validateConstructed(
                operation,candidate,grant,target,resource,budget,graph->{
                    actual[0]=new R8SemanticDomains(store,graph,grant,target,authorities,prefix+"-domains");
                    return actual[0].aggregate;
                },prefix);
        return new Validation(operation,result,actual[0],grant,budget,target);
    }

    R8ModuleResolver.ResolvedGraph resolved(){return modules.resolved(graph);}
    R8AggregateDomain aggregate(){return aggregate;}
    R8AtomicDomain atomic(){return atomic;}
    R8ServiceDomain services(){return services;}
    R8AbiDomain abi(){return abi;}
    R8ForeignAuthority foreign(){return foreign;}
}
