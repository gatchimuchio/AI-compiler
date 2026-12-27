package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8LogicalValue.*;
import aic.R8ManagedMeter.Step;
import aic.R8MemoryState.*;
import aic.R8ConcurrencyLedger.*;
import aic.R8TypedCore.*;
import java.lang.invoke.VarHandle;
import java.math.BigInteger;
import java.util.*;

/** Reference-model managed atomic gate. Its serialization is implementation bookkeeping,
 * not a native witness or a semantic sync edge. All location state is owned by D08. */
final class R8AtomicRuntime {
    record Result(Value value,Event event,ContentRef actualMemoryEvidence){Result{Objects.requireNonNull(event);Objects.requireNonNull(actualMemoryEvidence);}}
    record FenceResult(Protected successor,Event event,ContentRef actualFenceEvidence,ContentRef transitionEvidence){FenceResult{Objects.requireNonNull(successor);Objects.requireNonNull(event);}}
    static final class Interrupted extends RuntimeException {
        private final ContentRef latest;private final boolean possiblyCommitted;
        Interrupted(String reason,Throwable failure,ContentRef latest,boolean possiblyCommitted){super(reason,failure);this.latest=latest;this.possiblyCommitted=possiblyCommitted;}
        ContentRef latestEvidence(){return latest;}boolean possiblyCommitted(){return possiblyCommitted;}
    }
    private final Graph graph;private final R8LogicalLayout.Layouts layouts;private final R8MemoryState memory;
    private final R8ConcurrencyLedger ledger;private final R8EffectRuntime effects;private final R8EvidenceStore store;private final R8Budget.Profile profile;private final String prefix;private final R8SymbolJson.Checkpoint checkpoint;
    private long nextFence;
    R8AtomicRuntime(Graph graph,R8LogicalLayout.Layouts layouts,R8MemoryState memory,R8ConcurrencyLedger ledger,R8EffectRuntime effects,R8EvidenceStore store,R8Budget.Profile profile,String prefix,R8SymbolJson.Checkpoint checkpoint){
        this.graph=Objects.requireNonNull(graph);this.layouts=Objects.requireNonNull(layouts);this.memory=Objects.requireNonNull(memory);this.ledger=Objects.requireNonNull(ledger);this.effects=effects;this.store=Objects.requireNonNull(store);this.profile=Objects.requireNonNull(profile);this.prefix=prefix;this.checkpoint=Objects.requireNonNull(checkpoint);
        if(layouts.graph()!=graph)throw invalid("Exact actual logical graph/layouts required for atomic runtime");
        memory.attachConcurrency(ledger);
    }
    /** Single admitted original step; no retry charge or successful simulated native result. */
    Result execute(R8AtomicDomain.Binding binding,Step step,Scope scope,Protected reference,Value operand,Value expected,Value desired,List<Dependency> dependencies){
        R8AtomicDomain.Request request=own(binding);if(request.fence())throw invalid("Fence requires separate exact effect token transition");Objects.requireNonNull(step);Objects.requireNonNull(scope);Objects.requireNonNull(reference);
        requireStep(request,step,scope);require(reference.type().equals(request.referenceType()),"Actual atomic reference TypeId differs from accepted node");
        String op=request.operation();boolean cas=request.cas(),writing=request.writes();if(cas){require(operand==null&&exactType(request.type(),expected)&&exactType(request.type(),desired),"Exact CAS expected/desired operands required");}
        else if(op.equals("atomic.load"))require(operand==null&&expected==null&&desired==null,"Atomic load has no value operand");
        else require(exactType(request.type(),operand)&&expected==null&&desired==null,"Exact atomic value operand required");
        List<Dependency> actualDependencies=List.copyOf(dependencies);checkpoint.check();
        synchronized(ledger.managedGate()){
            checkpoint.check();AtomicPermit permit=memory.prepareAtomic(step,scope,reference,request.type(),request.layout().size(),request.alignment(),writing,binding.selectionRef());
            Permit trace=null;ContentRef latest=permit.preflightEvidence();
            try(permit){
                try{
                    present(latest);R8MemoryValues.Capacity capacity=permit.capacity();AtomicLocation registered=permit.location();
                    require(registered.type().equals(request.type())&&registered.size().equals(request.layout().size()),"Actual atomic location type/extent differs from accepted binding");
                    Location location=new Location(registered.allocationId(),registered.generation(),registered.offset(),registered.size(),request.type().id(),request.typeLayoutProfile());
                    ByteSlice oldMemory=permit.read();byte[] oldBits=oldMemory.bytes();require(BigInteger.valueOf(oldBits.length).equals(request.layout().size()),"Actual indivisible location bytes differ from exact width");
                    if(oldMemory.initialized().cardinality()!=oldBits.length)throw new R8NumericValue.Trap("UNINITIALIZED_MEMORY","Atomic location representation is not completely initialized");
                    Value old=R8MemoryValues.decode(graph,layouts,request.type(),oldBits,permit.typedCells(),memory,capacity,checkpoint);
                    if(!binding.route().baseline()){
                        R8MemoryValues.Image canonical=R8MemoryValues.encode(graph,layouts,old,memory,capacity,checkpoint);
                        require(Arrays.equals(oldBits,canonical.bytes()),"Actual additional atomic representation is not the admitted deterministic form");
                    }
                    boolean success=true;Value newValue=null,result=null;
                    switch(op){
                        case "atomic.load"->result=old;
                        case "atomic.store"->newValue=operand;
                        case "atomic.exchange"->{newValue=operand;result=old;}
                        case "atomic.cas.strong","atomic.cas.weak"->{
                            R8MemoryValues.Image compare=R8MemoryValues.encode(graph,layouts,expected,memory,capacity,checkpoint);
                            success=Arrays.equals(oldBits,compare.bytes());if(success)newValue=desired;result=casResult(request,old,success,capacity);
                        }
                        case "atomic.fetch_add","atomic.fetch_sub","atomic.fetch_and","atomic.fetch_or","atomic.fetch_xor"->{newValue=fetch(request,old,operand);result=old;}
                        default->throw invalid("Unknown exact atomic reference transition");
                    }
                    R8MemoryValues.Image replacement=newValue==null?null:R8MemoryValues.encode(graph,layouts,newValue,memory,capacity,checkpoint);if(replacement!=null)require(BigInteger.valueOf(replacement.bytes().length).equals(request.layout().size()),"Exact atomic replacement extent differs");
                    if(result!=null&&!cas)capacity.admit(layouts.get(result.type().id()).size(),BigInteger.ONE,BigInteger.ZERO);
                    ledger.initialize(step,scope,op,location,oldBits,registered.registrationEvidence());
                    SemanticEvent kind=op.equals("atomic.load")?SemanticEvent.ATOMIC_READ:op.equals("atomic.store")?SemanticEvent.ATOMIC_WRITE:SemanticEvent.ATOMIC_RMW;
                    trace=ledger.reserve(step,scope,op,kind,location,order(request.order()),latest);
                    checkpoint.check();
                    if(replacement==null)permit.commitRead(latest);else permit.commit(replacement.bytes(),replacement.cells(),latest);
                    latest=permit.terminalEvidence();present(latest);SemanticEvent actualKind=cas&&!success?SemanticEvent.CAS_FAILED:kind;R8ConcurrencyLedger.Order actualOrder=order(cas&&!success?request.failureOrder():request.order());
                    Event event=ledger.observeAtomic(trace,actualKind,actualOrder,request.reads()?oldBits:null,replacement==null?null:replacement.bytes(),List.of(),actualDependencies,latest);
                    return new Result(result,event,latest);
                }catch(RuntimeException|OutOfMemoryError failure){
                    if(permit.effectAttempted()){
                        try{latest=permit.terminalEvidence();}catch(RuntimeException lost){failure.addSuppressed(lost);}
                        try{permit.holdUnknown(latest);}catch(RuntimeException retained){failure.addSuppressed(retained);}
                        if(trace!=null)try{ledger.holdUnknown(trace,latest);}catch(RuntimeException retained){failure.addSuppressed(retained);}
                        throw new Interrupted("Actual atomic commitment/relations evidence unavailable",failure,latest,true);
                    }
                    if(trace!=null)try{
                        permit.close();ContentRef unstarted=permit.terminalEvidence();present(unstarted);ledger.abandon(trace,unstarted);
                    }catch(RuntimeException|OutOfMemoryError unstarted){failure.addSuppressed(unstarted);try{ledger.holdUnknown(trace,latest);}catch(RuntimeException retained){failure.addSuppressed(retained);}}
                    throw failure;
                }
            }
        }
    }
    private Value casResult(R8AtomicDomain.Request request,Value old,boolean success,R8MemoryValues.Capacity capacity){
        Type result=request.node().node().resultType(),bool=graph.type("bool");require(result!=null&&bool!=null&&result.components().size()==2&&result.components().get(0).id().equals("old")&&result.components().get(0).typeId().equals(old.type().id())&&result.components().get(1).id().equals("success")&&result.components().get(1).typeId().equals(bool.id()),"Exact AtomicCASResult declared members differ");
        capacity.admit(layouts.get(result.id()).size(),BigInteger.valueOf(3),BigInteger.valueOf(2));return R8LogicalValue.sequence(graph,result,List.of(old,R8LogicalValue.numeric(graph,bool,R8NumericValue.Scalar.bool(success))));
    }
    private Value fetch(R8AtomicDomain.Request request,Value old,Value operand){
        if(!(old instanceof Numeric oldNumber)||!(operand instanceof Numeric argument)||!(oldNumber.value() instanceof R8NumericValue.Scalar a)||!(argument.value() instanceof R8NumericValue.Scalar b)||a.type().kind()!=R8NumericValue.Kind.INT||!a.type().equals(b.type()))throw invalid("Exact atomic integer fetch operands differ");
        BigInteger left=a.unsigned(),right=b.unsigned(),bits=switch(request.operation()){
            case "atomic.fetch_add"->left.add(right);case "atomic.fetch_sub"->left.subtract(right);case "atomic.fetch_and"->left.and(right);case "atomic.fetch_or"->left.or(right);case "atomic.fetch_xor"->left.xor(right);default->throw invalid("Unknown atomic fetch operation");};
        BigInteger modulo=BigInteger.ONE.shiftLeft(a.type().width());return R8LogicalValue.numeric(graph,request.type(),R8NumericValue.Scalar.bits(a.type(),bits.mod(modulo)));
    }
    FenceResult fence(R8AtomicDomain.Binding binding,Step step,Scope scope,Protected token,List<Dependency> dependencies){
        R8AtomicDomain.Request request=own(binding);requireStep(request,step,scope);require(request.fence()&&token!=null&&token.type().equals(request.tokenType()),"Exact accepted same-domain fence token required");if(effects==null)throw R8AtomicDomain.unavailable("Actual linear effect-token transition unavailable");
        List<Dependency> actualDependencies=List.copyOf(dependencies);checkpoint.check();
        synchronized(ledger.managedGate()){
            checkpoint.check();R8EffectRuntime.InternalPermit admitted=effects.beginInternal(step,scope,token,"atomic.fence",binding.selectionRef());ContentRef latest=admitted.admissionEvidence();present(latest);
            Permit trace=null;boolean actionAttempted=false;
            try{
                trace=ledger.reserve(step,scope,"atomic.fence",SemanticEvent.FENCE,null,order(request.order()),latest);checkpoint.check();actionAttempted=true;
                String barrier=switch(request.order()){
                    case ACQUIRE->{VarHandle.acquireFence();yield "java.lang.invoke.VarHandle.acquireFence";}
                    case RELEASE->{VarHandle.releaseFence();yield "java.lang.invoke.VarHandle.releaseFence";}
                    case ACQ_REL,SEQ_CST->{VarHandle.fullFence();yield "java.lang.invoke.VarHandle.fullFence";}
                    default->throw invalid("Relaxed fence is not in adopted capability");
                };
                latest=retainFence(binding,step,scope,admitted.admissionEvidence(),"OBSERVED",barrier);
                Event event=ledger.observeAtomic(trace,SemanticEvent.FENCE,order(request.order()),null,null,List.of(),actualDependencies,latest);
                Protected successor=effects.completeInternal(admitted,event);require(successor!=null&&token.type().equals(successor.type()),"Actual fence continuation must preserve exact effect-token domain");ContentRef transition=admitted.transitionEvidence();present(transition);return new FenceResult(successor,event,latest,transition);
            }catch(RuntimeException|OutOfMemoryError failure){
                if(actionAttempted){if(trace!=null)try{ledger.holdUnknown(trace,latest);}catch(RuntimeException retained){failure.addSuppressed(retained);}try{effects.unknownInternal(admitted,latest);}catch(RuntimeException retained){failure.addSuppressed(retained);}throw new Interrupted("Actual fence event/continuation evidence unavailable",failure,latest,true);}
                try{
                    ContentRef unstarted=retainFence(binding,step,scope,admitted.admissionEvidence(),"NOT_STARTED",null);
                    if(trace!=null)ledger.abandon(trace,unstarted);effects.abandonInternal(admitted,unstarted);
                }catch(RuntimeException unavailable){failure.addSuppressed(unavailable);if(trace!=null)try{ledger.holdUnknown(trace,latest);}catch(RuntimeException retained){failure.addSuppressed(retained);}try{effects.unknownInternal(admitted,latest);}catch(RuntimeException retained){failure.addSuppressed(retained);}}
                throw failure;
            }
        }
    }
    private ContentRef retainFence(R8AtomicDomain.Binding binding,Step step,Scope scope,ContentRef admission,String observed,String barrier){
        R8AtomicDomain.Request request=binding.request();Map<String,Object> wire=Json.obj("kind","ReferenceAtomicFenceObservation","run",store.identity().wire(),"module_id",graph.moduleId(),"function_id",request.function().id(),"node_id",request.node().node().id(),"actor_id",Long.toString(scope.actor().actorId()),"actor_generation",Long.toString(scope.actor().generation()),"original_step",Long.toString(step.admissionOrdinal),"order",request.order().name(),"origin",ledger.origin().name(),"actual_state",observed,"actual_java_barrier",barrier,"selection_ref",binding.selectionRef().wire(),"token_admission_ref",admission.wire());
        return store.putBytes(prefix+"-fence-"+(nextFence++),"application/json",Json.canonicalBytes(wire,profile.cap("per_file_bytes"),Math.toIntExact(profile.cap("parse_depth")),checkpoint::check));
    }
    private R8AtomicDomain.Request own(R8AtomicDomain.Binding binding){
        Objects.requireNonNull(binding);R8AtomicDomain.Request request=binding.request();require(request.graph()==graph&&graph.functions().get(request.function().id())==request.function()&&request.function().node(request.node().node().id())==request.node().node(),"Actual atomic binding belongs to another graph/node");
        if(!binding.managed())throw R8AtomicDomain.unavailable("Selected optional native atomic plan requires actual independent tagged/fence backend; no managed fallback");
        if(ledger.origin()==Origin.REAL_NATIVE)throw R8AtomicDomain.unavailable("Managed Java reference operation cannot supply actual native witness");store.verifyPresent(binding.selectionRef());return request;
    }
    private static void requireStep(R8AtomicDomain.Request request,Step step,Scope scope){
        Objects.requireNonNull(step);Objects.requireNonNull(scope);Node node=request.node().node();
        require(scope.actor().equals(step.actor)&&Objects.equals(step.site.module(),request.graph().moduleId())
                &&Objects.equals(step.site.function(),request.function().id())&&Objects.equals(step.site.block(),node.blockId())
                &&Objects.equals(step.site.node(),node.id()),"Exact admitted atomic actor/scope or original semantic site differs");
    }
    private static R8ConcurrencyLedger.Order order(R8AtomicDomain.Order order){return R8ConcurrencyLedger.Order.valueOf(order.name());}
    private static boolean exactType(Type type,Value value){return value!=null&&type.equals(value.type());}
    private static void require(boolean value,String reason){if(!value)throw invalid(reason);}
    private void present(ContentRef ref){if(ref==null||!ref.present())throw R8AtomicDomain.unavailable("Actual atomic gate evidence unavailable");store.verifyPresent(ref);}
    private static AicException invalid(String reason){return new AicException("E_TYPE",reason);}
}
