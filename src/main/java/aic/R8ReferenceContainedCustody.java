package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MemoryState.AllocationSnapshot;
import aic.R8MemoryState.LeaseSnapshot;
import aic.R8MemoryState.ReferenceSnapshot;
import aic.R8MemoryState.Scope;
import aic.R8MemoryState.TypedCell;
import aic.R8TypedCore.Type;
import java.util.Objects;
import java.util.Set;
import java.util.function.Consumer;

/** Exact recipient authority of one independently discovered contained reference. */
final class R8ReferenceContainedCustody {
    record Request(Scope source,Scope recipient,TypedCell cell,ReferenceSnapshot reference,AllocationSnapshot referent,
                   LeaseSnapshot sourceLease,boolean referentMoves,ContentRef actualBoundary){
        Request{Objects.requireNonNull(source);Objects.requireNonNull(recipient);Objects.requireNonNull(cell);Objects.requireNonNull(reference);Objects.requireNonNull(referent);Objects.requireNonNull(actualBoundary);}
    }
    record Grant(Request request,long recipientLease,ContentRef scopeProof,ContentRef lifetimeProof,ContentRef leaseProof,
                 ContentRef authorization,R8ConcurrencyLedger.Event sourceEvent,R8ConcurrencyLedger.Event recipientEvent){
        Grant{Objects.requireNonNull(request);Objects.requireNonNull(scopeProof);Objects.requireNonNull(lifetimeProof);Objects.requireNonNull(leaseProof);Objects.requireNonNull(authorization);if(recipientLease<0)throw R8LogicalValue.invalid("Negative actual recipient lease");}
    }
    static boolean shared(Type type){return Set.of("ATOMIC","MUTEX_PROTECTED").contains(type.field("access_mode"));}
    static boolean control(Type type){return Set.of("BORROW_READ","BORROW_WRITE","SHARED_SYNC").contains(type.field("ownership"));}
    static void verify(Request expected,Grant actual,R8ConcurrencyLedger ledger,Consumer<ContentRef> proof){
        if(actual==null||!expected.equals(actual.request()))throw R8LogicalValue.unavailable("Exact contained reference recipient grant unavailable");
        for(ContentRef ref:java.util.List.of(actual.scopeProof(),actual.lifetimeProof(),actual.leaseProof(),actual.authorization()))proof.accept(ref);
        if(!expected.source().actor().equals(expected.recipient().actor())){
            if(ledger==null||ledger.origin()==R8ConcurrencyLedger.Origin.REAL_NATIVE||actual.sourceEvent()==null||actual.recipientEvent()==null||!actual.sourceEvent().actor().equals(expected.source().actor())||
                    !actual.recipientEvent().actor().equals(expected.recipient().actor())||!ledger.happensBefore(actual.sourceEvent(),actual.recipientEvent()))
                throw R8LogicalValue.unavailable("Actual contained reference handoff happens-before unavailable");
            proof.accept(actual.sourceEvent().evidence());proof.accept(actual.recipientEvent().evidence());
        }else if(actual.sourceEvent()!=null||actual.recipientEvent()!=null)throw R8LogicalValue.unavailable("Same-actor contained reference must use actual scope authority");
    }
    private R8ReferenceContainedCustody(){}
}
