package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8LogicalValue.Value;
import aic.R8LogicalValue.Protected;
import aic.R8ManagedMeter.Step;
import aic.R8MemoryState.Scope;
import aic.R8MemoryState.PathStep;
import aic.R8MemoryState.PathKind;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import aic.R8TypedCore.ValueDef;
import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** D07/D08 runtime ownership of actual SSA occurrences and selected aggregate paths. */
final class R8MemoryOwnership {
    private static final BigInteger ZERO=BigInteger.ZERO,ONE=BigInteger.ONE;
    enum Transfer { COPY,MOVE }
    /** Actual scope, lease and cleanup authority from the shared execution state. */
    interface Authority {
        ContentRef scope(Step step,Scope scope);
        ContentRef introduce(Step step,Scope scope,String valueId,Value value);
        ContentRef transfer(Step step,Scope scope,Value selected,List<PathStep> path);
        ContentRef cleanup(Step step,Scope scope,Value selected,List<PathStep> path,ContentRef obligation,boolean disarm);
        ContentRef cleanupSettlement(Step step,Scope scope,Value selected,ContentRef obligation,ContentRef actualSettlement,boolean knownRetired);
        ContentRef externalParcelSettlement(Scope recipient,Value value,ContentRef actualSettlement);
        ContentRef confirmPrivateHandoff(Step step,Scope source,Scope recipient,List<BoundaryInput> inputs,List<Value> received,ContentRef actualTransition);
        ContentRef confirmPrivateParcel(Step step,Scope source,Scope recipient,Value original,Value received,ContentRef actualTransition);
        ContentRef confirmCleanupHandoff(Step step,Scope source,Scope recipient,Value original,List<PathStep> path,BoundaryMode mode,ContentRef obligation,Value received,ContentRef actualTransition);
        ContentRef authorizeActorHandoff(Step step,Scope source,Scope recipient,List<BoundaryInput> inputs,ContentRef actualPlan);
        ContentRef confirmActorHandoff(Step step,Scope source,Scope recipient,List<BoundaryInput> inputs,List<Value> received,ContentRef actualTransition);
        ContentRef authorizeEscrowHandoff(Step step,Scope source,Scope escrow,List<BoundaryInput> inputs,ContentRef actualPlan);
        ContentRef confirmEscrowHandoff(Step step,Scope source,Scope escrow,List<BoundaryInput> inputs,List<Value> received,ContentRef actualTransition);
        ContentRef confirmEscrowParcel(Step step,Scope source,Scope escrow,Value original,Value received,ContentRef actualTransition);
        ContentRef confirmActorResult(Step step,Scope escrow,Scope recipient,Value original,Value received,ContentRef actualTransition);
        ContentRef confirmBorrowReturn(Step step,Scope source,Scope recipient,Value original,Value received,ContentRef actualSettlement);
        ContentRef confirmDetachedResult(Scope escrow,Scope supervisor,Value original,Value retained,ContentRef actualSettlement);
    }
    private record Key(Scope scope,String valueId){}
    private record LeafId(String runId,BigInteger descriptorId){}
    private record Leaf(LeafId id,List<PathStep> path){}
    static final class Slot {
        private final R8MemoryOwnership owner;
        private final Key key;
        private final long occurrence;
        private final Value value;
        private final List<Leaf> leaves;
        private final Set<List<PathStep>> moved=new LinkedHashSet<>();
        private final String designatedConsumer;
        private boolean unknown;
        private Slot(R8MemoryOwnership owner,Key key,long occurrence,Value value,List<Leaf> leaves,String designatedConsumer){this.owner=owner;this.key=key;this.occurrence=occurrence;this.value=value;this.leaves=List.copyOf(leaves);this.designatedConsumer=designatedConsumer;}
        Scope scope(){return key.scope();}String valueId(){return key.valueId();}Type type(){return value.type();}long occurrence(){return occurrence;}
    }
    static final class CleanupReservation {
        private final R8MemoryOwnership owner;private final Slot slot;private final List<PathStep> path;private final ContentRef obligation;
        private boolean active=true;
        private CleanupReservation(R8MemoryOwnership owner,Slot slot,List<PathStep> path,ContentRef obligation){this.owner=owner;this.slot=slot;this.path=List.copyOf(path);this.obligation=obligation;}
        ContentRef obligation(){return obligation;}
    }
    record Input(Value copy,Slot moved){
        Input {if((copy==null)==(moved==null))throw fault("Exact COPY value or explicit MOVE occurrence required");}
        static Input copy(Value value){return new Input(Objects.requireNonNull(value),null);}
        static Input move(Slot source){return new Input(null,Objects.requireNonNull(source));}
    }
    private final Graph graph;private final R8EvidenceStore store;private final Authority authority;
    private final R8LogicalValue.IdentityAuthority identities;private final R8MemoryValues.Capacity capacity;private final R8SymbolJson.Checkpoint checkpoint;
    private final Map<Key,Slot> active=new LinkedHashMap<>();private final Map<LeafId,Slot> owners=new LinkedHashMap<>();
    private final Set<CleanupReservation> cleanup=new LinkedHashSet<>();
    R8MemoryOwnership(Graph graph,R8EvidenceStore store,Authority authority,R8LogicalValue.IdentityAuthority identities,R8MemoryValues.Capacity capacity,R8SymbolJson.Checkpoint checkpoint){
        this.graph=Objects.requireNonNull(graph);this.store=Objects.requireNonNull(store);this.authority=Objects.requireNonNull(authority);this.identities=Objects.requireNonNull(identities);this.capacity=Objects.requireNonNull(capacity);this.checkpoint=Objects.requireNonNull(checkpoint);
    }
    private void scope(Step step,Scope scope){if(step==null||scope==null||!step.actor.equals(scope.actor())||step.observation()!=R8ManagedMeter.Observation.ADMITTED)throw fault("Exact active semantic occurrence and actor scope required");store.verifyPresent(authority.scope(step,scope));checkpoint.check();}
    private ValueDef definition(Step step,String valueId){var function=graph.functions().get(step.site.function());ValueDef def=function==null?null:function.values().get(valueId);if(def==null)throw fault("Exact current function SSA definition unavailable: "+valueId);return def;}
    private void result(Step step,String valueId,Value value){ValueDef def=definition(step,valueId);if(!def.type().equals(value.type()))throw fault("SSA result is not exact declared TypeId");R8LogicalValue.actual(graph,value.type());}
    private record Visit(Value value,List<PathStep> path){}
    private List<Leaf> leaves(Value root){
        ArrayList<Leaf> out=new ArrayList<>();ArrayDeque<Visit> pending=new ArrayDeque<>();pending.push(new Visit(root,List.of()));Set<LeafId> distinct=new LinkedHashSet<>();BigInteger n=ZERO,p=ZERO;
        while(!pending.isEmpty()){
            checkpoint.check();Visit next=pending.pop();Value v=next.value();R8LogicalValue.actual(graph,v.type());n=n.add(ONE);p=p.add(BigInteger.valueOf(next.path().size()));capacity.admit(ZERO,n,p);
            if(v instanceof Protected protectedValue){
                identities.verifyCurrent(v.type(),protectedValue.identity());if(v.type().linear()){
                    LeafId id=new LeafId(protectedValue.identity().runId(),protectedValue.identity().descriptorId());
                    if(!store.identity().runId().equals(id.runId())||!distinct.add(id))throw fault("Owner duplicated or foreign run descriptor");out.add(new Leaf(id,next.path()));
                }
            }else if(v instanceof R8LogicalValue.NullReference){
                // A declared nullable value has no protected descriptor or owned backing to transfer.
            }else if(v instanceof R8LogicalValue.Sequence seq){
                BigInteger count=BigInteger.valueOf(seq.values().size());capacity.admit(ZERO,n.add(count),p.add(count.multiply(BigInteger.valueOf(next.path().size()+1L))));
                for(int i=seq.values().size()-1;i>=0;i--){checkpoint.check();PathStep step=v.type().kind()==TypeKind.ARRAY?new PathStep(PathKind.INDEX,null,BigInteger.valueOf(i)):new PathStep(v.type().kind()==TypeKind.RECORD?PathKind.FIELD:PathKind.POSITION,v.type().components().get(i).id(),null);pending.push(new Visit(seq.values().get(i),append(next.path(),step)));}
            }else if(v instanceof R8LogicalValue.Union u)pending.push(new Visit(u.payload(),append(next.path(),new PathStep(PathKind.MEMBER,u.member(),null))));
            else if(v instanceof R8LogicalValue.Variant variant&&variant.payload()!=null)pending.push(new Visit(variant.payload(),append(next.path(),new PathStep(PathKind.VARIANT_TAG,null,variant.tag()))));
            else if(v instanceof R8LogicalValue.SymbolicAddress)throw fault("Unresolved symbolic value cannot enter a runtime owner slot");
            else if(v.type().linear()&&v.type().kind()!=TypeKind.VARIANT&&v.type().kind()!=TypeKind.UNION&&v.type().kind()!=TypeKind.ARRAY&&v.type().kind()!=TypeKind.RECORD&&v.type().kind()!=TypeKind.TUPLE)throw fault("Actual linear value lacks protected descriptor identity");
        }return List.copyOf(out);
    }
    synchronized Slot introduce(Step step,Scope scope,String valueId,Value value){
        scope(step,scope);result(step,valueId,value);List<Leaf> ids=leaves(value);Key key=new Key(scope,valueId);preflightDestination(key,Set.of());checkAvailable(ids,Set.of());store.verifyPresent(authority.introduce(step,scope,valueId,value));return publish(key,step,value,ids,null);
    }
    private void preflightDestination(Key key,Set<Slot> consumed){
        Slot old=active.get(key);if(old==null||consumed.contains(old)||!old.value.type().linear()||old.moved.contains(List.of()))return;
        if(!old.unknown&&old.leaves.stream().noneMatch(leaf->owners.get(leaf.id())==old)&&cleanup.stream().noneMatch(item->item.active&&item.slot==old))return;
        throw fault("Previous actual linear SSA occurrence has not been consumed");
    }
    private void admitOwnerState(BigInteger extraCells,BigInteger extraPaths){
        BigInteger cells=extraCells,paths=extraPaths;
        for(Slot current:active.values()){
            cells=cells.add(ONE).add(BigInteger.valueOf(current.leaves.size()+current.moved.size()));
            for(Leaf leaf:current.leaves)paths=paths.add(BigInteger.valueOf(leaf.path().size()));
            for(List<PathStep> path:current.moved)paths=paths.add(BigInteger.valueOf(path.size()));
        }
        for(CleanupReservation entry:cleanup){cells=cells.add(ONE);paths=paths.add(BigInteger.valueOf(entry.path.size()));}
        capacity.admit(ZERO,cells,paths);
    }
    private void admitResult(List<Leaf> ids,BigInteger otherPaths,BigInteger otherCells){
        BigInteger paths=otherPaths;for(Leaf leaf:ids)paths=paths.add(BigInteger.valueOf(leaf.path().size()));
        admitOwnerState(otherCells.add(ONE).add(BigInteger.valueOf(ids.size())),paths);
    }
    private void checkAvailable(List<Leaf> ids,Set<Slot> allowed){admitResult(ids,ZERO,BigInteger.valueOf(allowed.size()));for(Leaf leaf:ids){Slot prior=owners.get(leaf.id());if(prior!=null&&!allowed.contains(prior))throw fault("Descriptor already has a different live SSA owner");}}
    private Slot publish(Key key,Step step,Value value,List<Leaf> ids,String designated){Slot slot=new Slot(this,key,step.occurrenceSequence,value,ids,designated);active.put(key,slot);for(Leaf leaf:ids)owners.put(leaf.id(),slot);return slot;}
    private void live(Slot slot,List<PathStep> path){
        if(slot==null||slot.owner!=this||active.get(slot.key)!=slot||slot.unknown||suspendedLoans.contains(slot))throw fault("SSA occurrence is no longer current");
        for(List<PathStep> moved:slot.moved)if(overlap(path,moved))throw fault("Selected ownership path contains or lies inside a moved path");
    }
    private void unreserved(Slot slot,List<PathStep> path){for(CleanupReservation item:cleanup)if(item.active&&item.slot==slot&&overlap(item.path,path))throw fault("Active cleanup reservation blocks owner-invalidating transition");}
    private static boolean prefix(List<PathStep> a,List<PathStep> b){return a.size()<=b.size()&&b.subList(0,a.size()).equals(a);}
    private static boolean overlap(List<PathStep> a,List<PathStep> b){return prefix(a,b)||prefix(b,a);}
    private static List<PathStep> append(List<PathStep> path,PathStep step){List<PathStep> next=new ArrayList<>(path);next.add(step);return List.copyOf(next);}
    private Value at(Slot slot,List<PathStep> path){
        live(slot,path);Value value=slot.value;
        for(int j=0;j<path.size();j++){PathStep step=path.get(j);checkpoint.check();
            if(value instanceof R8LogicalValue.Sequence seq){
                int index;
                if(seq.type().kind()==TypeKind.ARRAY&&step.kind()==PathKind.INDEX)index=index(step.number(),BigInteger.valueOf(seq.values().size()));
                else if(seq.type().kind()==TypeKind.RECORD&&step.kind()==PathKind.FIELD||seq.type().kind()==TypeKind.TUPLE&&step.kind()==PathKind.POSITION)index=R8LogicalValue.componentIndex(seq.type(),step.id());
                else throw fault("Selected path does not match declared aggregate kind");value=seq.values().get(index);
            }else if(value instanceof R8LogicalValue.Union u&&step.kind()==PathKind.MEMBER&&u.member().equals(step.id()))value=u.payload();
            else if(value instanceof R8LogicalValue.Variant v&&step.kind()==PathKind.VARIANT_TAG&&v.tag().equals(step.number()))value=v.payload();
            else throw fault("Selected component is inactive or not a declared aggregate path");
            if(value==null&&j<path.size()-1)throw fault("Absent variant payload has no descendant");
        }return value;
    }
    synchronized Value inspect(Step step,Slot source,List<PathStep> path){scope(step,source.scope());Value selected=at(source,path);if(selected!=null)leaves(selected);return selected;}
    synchronized Value copy(Step step,Slot source,List<PathStep> path){Value v=inspect(step,source,path);if(v!=null&&!v.type().copyable())throw fault("Selected component is not recursively copyable");return v;}
    private void preflightTransfer(Step step,Slot source,List<PathStep> path,Value value){
        live(source,path);unreserved(source,path);if(value==null||!value.type().movable())throw fault("Selected path is not movable");
        store.verifyPresent(authority.transfer(step,source.scope(),value,path));admitOwnerState(ONE,BigInteger.valueOf(path.size()));
    }
    private void consume(Slot source,List<PathStep> path){source.moved.add(List.copyOf(path));for(Leaf leaf:source.leaves)if(prefix(path,leaf.path()))owners.remove(leaf.id(),source);}
    synchronized Slot project(Step step,Slot source,List<PathStep> path,Transfer mode,String resultValueId){
        scope(step,source.scope());List<PathStep> selectedPath=List.copyOf(path);Value value=at(source,selectedPath);
        if(value==null){if(mode!=Transfer.COPY||resultValueId!=null)throw fault("Absent variant projection only permits COPY/no result");return null;}
        result(step,resultValueId,value);Key key=new Key(source.scope(),resultValueId);List<Leaf> ids=leaves(value);
        if(mode==Transfer.COPY){if(!value.type().copyable())throw fault("Selected path is not recursively copyable");preflightDestination(key,Set.of());checkAvailable(ids,Set.of());return publish(key,step,value,ids,null);}
        preflightTransfer(step,source,selectedPath,value);preflightDestination(key,Set.of());checkAvailable(ids,Set.of(source));consume(source,selectedPath);return publish(key,step,value,ids,null);
    }
    synchronized Slot move(Step step,Slot source,String resultValueId,String designatedConsumer){
        scope(step,source.scope());var function=graph.functions().get(step.site.function());var node=function==null?null:function.nodes().get(step.site.node());
        if(node==null||!"value.move".equals(node.opId())||!node.id().equals(resultValueId)||node.operands().size()!=1||!references(node.operands().get(0)).equals(List.of(source.valueId())))throw fault("Exact value.move definition/source required");
        if(designatedConsumer!=null){var designated=function.nodes().get(designatedConsumer);if(designated==null||designated.operands().stream().flatMap(v->references(v).stream()).filter(resultValueId::equals).count()!=1)throw fault("Exact unique designated consuming use of value.move required");}
        Value value=at(source,List.of());result(step,resultValueId,value);List<Leaf> ids=leaves(value);Key key=new Key(source.scope(),resultValueId);
        preflightTransfer(step,source,List.of(),value);preflightDestination(key,Set.of());checkAvailable(ids,Set.of(source));consume(source,List.of());return publish(key,step,value,ids,designatedConsumer);
    }
    private List<String> references(R8SymbolCodec.Value raw){
        List<String> ids=new ArrayList<>();ArrayDeque<R8SymbolCodec.Value> pending=new ArrayDeque<>();pending.push(raw);
        while(!pending.isEmpty()){
            checkpoint.check();R8SymbolCodec.Value value=R8SymbolCodec.content(pending.pop());
            if(value instanceof R8SymbolCodec.RecordValue r){if(r.definition().equals("Ref_VALUE"))ids.add(R8TypedCore.text(r,"id"));else for(int i=r.fields().size()-1;i>=0;i--)pending.push(r.fields().get(i).value());}
            else if(value instanceof R8SymbolCodec.SequenceValue seq)for(int i=seq.values().size()-1;i>=0;i--)pending.push(seq.values().get(i));
        }return List.copyOf(ids);
    }
    synchronized Slot construct(Step step,Scope scope,String resultValueId,Type resultType,List<Input> inputs,String unionMember,BigInteger variantTag){
        scope(step,scope);Prepared prepared=prepareInputs(step,scope,inputs);List<Value> values=prepared.values();Value result;
        result=switch(resultType.kind()){
            case RECORD,TUPLE,ARRAY -> R8LogicalValue.sequence(graph,resultType,values);
            case UNION -> {if(values.size()!=1)throw fault("Union construction requires one exact selected payload");yield R8LogicalValue.union(graph,resultType,unionMember,values.get(0));}
            case VARIANT -> {if(values.size()>1)throw fault("Variant construction permits at most one exact selected payload");yield R8LogicalValue.variant(graph,resultType,variantTag,values.isEmpty()?null:values.get(0));}
            default -> throw fault("Exact aggregate constructor result required");
        };return publishConstructed(step,scope,resultValueId,result,prepared);
    }
    synchronized Slot insert(Step step,Scope scope,Slot original,PathStep selected,Input input,String resultValueId){
        scope(step,scope);if(!scope.equals(original.scope()))throw fault("Aggregate source scope differs");Value source=at(original,List.of());Prepared prepared=prepareInputs(step,scope,input==null?List.of():List.of(input));Value replacement=prepared.values().isEmpty()?null:prepared.values().get(0);Value result;
        if(source instanceof R8LogicalValue.Sequence seq){if(replacement==null)throw fault("Aggregate sequence insert requires a replacement value");capacity.admit(ZERO,BigInteger.valueOf(seq.values().size()),ZERO);List<Value> resultValues=new ArrayList<>(seq.values());int position;
            if(seq.type().kind()==TypeKind.ARRAY&&selected.kind()==PathKind.INDEX)position=index(selected.number(),BigInteger.valueOf(resultValues.size()));
            else if(seq.type().kind()==TypeKind.RECORD&&selected.kind()==PathKind.FIELD||seq.type().kind()==TypeKind.TUPLE&&selected.kind()==PathKind.POSITION)position=R8LogicalValue.componentIndex(seq.type(),selected.id());
            else throw fault("Functional insert selected exact declared component required");
            for(int i=0;i<resultValues.size();i++)if(i!=position&&!resultValues.get(i).type().copyable())throw fault("Functional insert would copy a retained linear component");
            resultValues.set(position,replacement);result=R8LogicalValue.sequence(graph,seq.type(),resultValues);
        }else if(source instanceof R8LogicalValue.Union u&&selected.kind()==PathKind.MEMBER&&replacement!=null)result=R8LogicalValue.union(graph,u.type(),selected.id(),replacement);
        else if(source instanceof R8LogicalValue.Variant v&&selected.kind()==PathKind.VARIANT_TAG)result=R8LogicalValue.variant(graph,v.type(),selected.number(),replacement);
        else throw fault("Exact functional aggregate insert selector required");
        return publishConstructed(step,scope,resultValueId,result,prepared);
    }
    private void ownershipPlan(Step step,R8AggregateMath.OwnershipPlan plan){
        var function=graph.functions().get(step.site.function());var node=function==null?null:function.nodes().get(step.site.node());
        if(plan.graph()!=graph||node==null||!node.opId().equals(plan.opcode()))throw fault("Ownership plan differs from actual typed operation");
    }
    private static PathStep planSelector(R8AggregateMath.SelectedPath p){
        return switch(p.kind()){
            case ARRAY_INDEX->new PathStep(PathKind.INDEX,null,p.ordinalOrTag());
            case FIELD->new PathStep(PathKind.FIELD,p.identity(),null);
            case POSITION->new PathStep(PathKind.POSITION,p.identity(),null);
            case MEMBER->new PathStep(PathKind.MEMBER,p.identity(),null);
            case TAG->new PathStep(PathKind.VARIANT_TAG,null,p.ordinalOrTag());
            case WHOLE->throw fault("Selected component plan required");
        };
    }
    synchronized Slot executeOwnership(Step step,Scope scope,R8AggregateMath.OwnershipPlan plan,String resultId,
                                       List<Slot> sources,List<Input> inputs,String designatedConsumer){
        scope(step,scope);ownershipPlan(step,plan);
        if(plan.kind()==R8AggregateMath.OwnershipKind.CONSTRUCT){
            List<Value> planned=plan.operands().stream().filter(Value.class::isInstance).map(Value.class::cast).toList();
            if(!inputValues(inputs).equals(planned))throw fault("Aggregate construction inputs differ from actual plan");
            String member=(String)plan.attributes().get("member");String tag=(String)plan.attributes().get("tag");
            return construct(step,scope,resultId,plan.resultType(),inputs,member,tag==null?null:new BigInteger(tag));
        }
        if(sources.isEmpty())throw fault("Actual source occurrence required");Slot source=sources.get(0);
        if(!scope.equals(source.scope())||source.value!=plan.operands().get(0))throw fault("Ownership plan source differs from actual SSA occurrence");
        return switch(plan.kind()){
            case EXTRACT_COPY,EXTRACT_MOVE -> project(step,source,List.of(planSelector(plan.selected())),plan.kind()==R8AggregateMath.OwnershipKind.EXTRACT_COPY?Transfer.COPY:Transfer.MOVE,resultId);
            case COPY -> project(step,source,List.of(),Transfer.COPY,resultId);
            case MOVE -> move(step,source,resultId,designatedConsumer);
            case FUNCTIONAL_INSERT -> {
                List<Value> supplied=inputValues(inputs);Object replacement=plan.operands().get(plan.operands().size()-1);
                if(replacement==R8AggregateMath.Absent.INSTANCE?!supplied.isEmpty():supplied.size()!=1||!supplied.get(0).equals(replacement))throw fault("Functional insert replacement differs from actual plan");
                yield insert(step,scope,source,planSelector(plan.selected()),inputs.isEmpty()?null:inputs.get(0),resultId);
            }
            case ACTIVE_INSPECTION -> {
                if(source.owner!=this||active.get(source.key)!=source||source.unknown)throw fault("Actual active identity unavailable");
                BigInteger value;if(source.value instanceof R8LogicalValue.Union u)value=BigInteger.valueOf(R8LogicalValue.componentIndex(u.type(),u.member()));
                else if(source.value instanceof R8LogicalValue.Variant v)value=v.tag();else throw fault("Active inspection requires actual union/variant identity");
                Value result=R8LogicalValue.numeric(graph,plan.resultType(),R8NumericValue.Scalar.fromInteger(R8NumericValue.ScalarType.of(plan.resultType().id()),value));yield introduce(step,scope,resultId,result);
            }
            case EQUALITY -> {
                if(sources.size()!=2||!scope.equals(sources.get(1).scope())||sources.get(1).value!=plan.operands().get(1))throw fault("Equality source occurrence differs");
                Value a=at(source,List.of()),b=at(sources.get(1),List.of());boolean equal=R8LogicalValue.equal(a,b,identities,checkpoint);yield introduce(step,scope,resultId,R8LogicalValue.numeric(graph,plan.resultType(),R8NumericValue.Scalar.bool(equal)));
            }
            case CONSTRUCT -> throw fault("Constructor must use its typed input branch");
        };
    }
    private List<Value> inputValues(List<Input> inputs){List<Value> values=new ArrayList<>();capacity.admit(ZERO,BigInteger.valueOf(inputs.size()),ZERO);for(Input in:inputs){checkpoint.check();values.add(in.copy()!=null?in.copy():at(in.moved(),List.of()));}return List.copyOf(values);}
    private record Prepared(List<Value> values,Set<Slot> moved){}
    private Prepared prepareInputs(Step step,Scope scope,List<Input> inputs){
        List<Value> values=new ArrayList<>();Set<Slot> moved=new LinkedHashSet<>();capacity.admit(ZERO,BigInteger.valueOf(inputs.size()),ZERO);
        for(Input input:inputs){checkpoint.check();if(input.copy()!=null){Value value=input.copy();if(!value.type().copyable())throw fault("Linear constructor/storage input requires actual explicit value.move");leaves(value);values.add(value);}
            else {Slot slot=input.moved();if(!scope.equals(slot.scope())||!moved.add(slot)||!Objects.equals(step.site.node(),slot.designatedConsumer))throw fault("MOVE input lacks its unique actual designated consuming use");Value v=at(slot,List.of());preflightTransfer(step,slot,List.of(),v);values.add(v);}}
        return new Prepared(List.copyOf(values),Set.copyOf(moved));
    }
    private Slot publishConstructed(Step step,Scope scope,String id,Value value,Prepared prepared){
        result(step,id,value);List<Leaf> ids=leaves(value);Set<LeafId> expected=new LinkedHashSet<>();for(Slot slot:prepared.moved())for(Leaf leaf:slot.leaves)expected.add(leaf.id());
        Set<LeafId> actual=new LinkedHashSet<>();for(Leaf leaf:ids)actual.add(leaf.id());if(!actual.equals(expected))throw fault("Owning constructor result does not conserve transferred leaves");
        Key key=new Key(scope,id);preflightDestination(key,prepared.moved());checkAvailable(ids,prepared.moved());for(Slot slot:prepared.moved())consume(slot,List.of());return publish(key,step,value,ids,null);
    }
    synchronized CleanupReservation reserveCleanup(Step step,Slot slot,List<PathStep> path,ContentRef obligation){
        scope(step,slot.scope());Value value=at(slot,path);if(value==null)throw fault("Cleanup requires selected actual live resource");unreserved(slot,path);store.verifyPresent(obligation);store.verifyPresent(authority.cleanup(step,slot.scope(),value,path,obligation,false));
        admitOwnerState(ONE,BigInteger.valueOf(path.size()));CleanupReservation reservation=new CleanupReservation(this,slot,path,obligation);cleanup.add(reservation);return reservation;
    }
    synchronized void disarm(Step step,CleanupReservation entry){
        requireCleanup(entry);scope(step,entry.slot.scope());Value value=at(entry.slot,entry.path);store.verifyPresent(authority.cleanup(step,entry.slot.scope(),value,entry.path,entry.obligation,true));entry.active=false;cleanup.remove(entry);
    }
    synchronized void cleanupObserved(Step step,CleanupReservation entry,ContentRef actualSettlement,boolean knownRetired){
        requireCleanup(entry);scope(step,entry.slot.scope());store.verifyPresent(actualSettlement);Value selected=at(entry.slot,entry.path);
        store.verifyPresent(authority.cleanupSettlement(step,entry.slot.scope(),selected,entry.obligation,actualSettlement,knownRetired));
        if(knownRetired){consume(entry.slot,entry.path);entry.active=false;cleanup.remove(entry);}else entry.slot.unknown=true;
    }
    private void requireCleanup(CleanupReservation item){if(item==null||item.owner!=this||!item.active||!cleanup.contains(item))throw fault("Cleanup obligation is absent or already consumed");}
    synchronized void requireUnreserved(Value value){
        for(Leaf leaf:leaves(value)){Slot slot=owners.get(leaf.id());if(slot!=null){for(Leaf own:slot.leaves)if(own.id().equals(leaf.id()))unreserved(slot,own.path());}}
    }
    synchronized void retireScope(Step step,Scope scope){
        scope(step,scope);for(Slot slot:active.values())if(slot.scope().equals(scope)&&slot.value.type().linear()){
            if(slot.unknown)throw fault("Unknown owner transition blocks scope retirement");
            for(Leaf leaf:slot.leaves)if(owners.get(leaf.id())==slot)throw fault("Still-live owned path at scope retirement");
        }
        for(CleanupReservation entry:cleanup)if(entry.active&&entry.slot.scope().equals(scope))throw fault("Still-active cleanup obligation at scope retirement");
        active.entrySet().removeIf(e->e.getKey().scope().equals(scope));
    }
    enum BoundaryMode { COPY,MOVE,LOAN }
    record BoundaryInput(Slot source,Value actual,BoundaryMode mode){
        BoundaryInput {Objects.requireNonNull(actual);Objects.requireNonNull(mode);if(mode!=BoundaryMode.COPY&&source==null)throw fault("Linear or loaned call argument needs actual source occurrence");}
    }
    static final class CallParcel {
        private final R8MemoryOwnership producer;private final Scope recipient;private final Slot source;private final Value value;private final BoundaryMode mode;
        private final ContentRef started;private Slot bound;private boolean closed,unknown;
        private CallParcel(R8MemoryOwnership producer,Scope recipient,Slot source,Value value,BoundaryMode mode,ContentRef started){this.producer=producer;this.recipient=recipient;this.source=source;this.value=value;this.mode=mode;this.started=started;}
        Value value(){return value;}BoundaryMode mode(){return mode;}ContentRef evidence(){return started;}R8MemoryOwnership producer(){return producer;}Slot boundSlot(){return bound;}Scope recipient(){return recipient;}
    }
    static final class BoundaryBatch {
        private final R8MemoryOwnership owner;private final Step step;private final Scope from,to;private final List<BoundaryInput> inputs;
        private boolean consumed;
        private BoundaryBatch(R8MemoryOwnership owner,Step step,Scope from,Scope to,List<BoundaryInput> inputs){this.owner=owner;this.step=step;this.from=from;this.to=to;this.inputs=List.copyOf(inputs);}
    }
    private final Set<Slot> suspendedLoans=new LinkedHashSet<>();
    synchronized BoundaryBatch prepareBoundary(Step step,Scope from,Scope to,List<BoundaryInput> inputs){
        scope(step,from);if(!from.actor().equals(to.actor()))throw fault("Private call must preserve actual actor identity");
        Set<Slot> consumed=new LinkedHashSet<>();BigInteger count=BigInteger.valueOf(inputs.size());admitOwnerState(count,ZERO);
        for(BoundaryInput input:inputs){checkpoint.check();Value value=input.actual();R8LogicalValue.actual(graph,value.type());leaves(value);
            if(input.source()!=null&&(!input.source().scope().equals(from)||at(input.source(),List.of())!=value))throw fault("Call operand differs from actual live SSA source");
            if(input.mode()==BoundaryMode.COPY){if(!value.type().copyable())throw fault("Call COPY cannot duplicate linear value");}
            else{if(!consumed.add(input.source()))throw fault("Private call duplicates MOVE/LOAN source");preflightTransfer(step,input.source(),List.of(),value);}
        }return new BoundaryBatch(this,step,from,to,inputs);
    }
    synchronized BoundaryBatch prepareStoreBoundary(Step step,Scope scope,Slot exactMove,Value value){
        return prepareStoreBoundary(step,scope,scope,exactMove,value);
    }
    static final class LoadBoundary {
        private final R8MemoryOwnership owner;private final Step step;private final Scope scope;private final String resultId;private final Type type;private final boolean destructive;
        private boolean settled;
        private LoadBoundary(R8MemoryOwnership owner,Step step,Scope scope,String resultId,Type type,boolean destructive){this.owner=owner;this.step=step;this.scope=scope;this.resultId=resultId;this.type=type;this.destructive=destructive;}
    }
    void preflightResultType(Step step,Scope scope,String resultId,Type type){
        synchronized(this){scope(step,scope);ValueDef definition=definition(step,resultId);if(!definition.type().equals(type))throw fault("Exact declared memory result TypeId required");
            preflightDestination(new Key(scope,resultId),Set.of());admitOwnerState(ONE,ZERO);}
    }
    /** Reserve the SSA result before a destructive typed memory transfer. */
    synchronized LoadBoundary prepareLoadBoundary(Step step,Scope scope,String resultId,Value selected,boolean destructive){
        preflightResultType(step,scope,resultId,selected.type());List<Leaf> exact=leaves(selected);checkAvailable(exact,Set.of());
        return new LoadBoundary(this,step,scope,resultId,selected.type(),destructive);
    }
    /** The actual committed successor from memory is the only value admitted as this SSA result. */
    synchronized Slot settleLoadBoundary(LoadBoundary pending,Value result,ContentRef actualCommit){
        if(pending==null||pending.owner!=this||pending.settled||!pending.type.equals(result.type()))throw fault("Actual pending typed load result required");
        scope(pending.step,pending.scope);store.verifyPresent(actualCommit);result(pending.step,pending.resultId,result);
        List<Leaf> exact=leaves(result);Key key=new Key(pending.scope,pending.resultId);preflightDestination(key,Set.of());checkAvailable(exact,Set.of());
        if(pending.destructive)store.verifyPresent(authority.externalParcelSettlement(pending.scope,result,actualCommit));store.verifyPresent(authority.introduce(pending.step,pending.scope,pending.resultId,result));
        pending.settled=true;return publish(key,pending.step,result,exact,null);
    }
    /** Registered storage recipient is selected by the actual guarded memory transaction. */
    synchronized BoundaryBatch prepareStoreBoundary(Step step,Scope source,Scope destination,Slot exactMove,Value value){
        scope(step,source);
        if(exactMove==null||!source.equals(exactMove.scope())||!Objects.equals(exactMove.designatedConsumer,step.site.node())||at(exactMove,List.of())!=value)
            throw fault("Store requires actual unique designated value.move source");
        if(source.equals(destination))return prepareBoundary(step,source,source,List.of(new BoundaryInput(exactMove,value,BoundaryMode.MOVE)));
        preflightTransfer(step,exactMove,List.of(),value);admitOwnerState(ONE,ZERO);
        return new BoundaryBatch(this,step,source,destination,List.of(new BoundaryInput(exactMove,value,BoundaryMode.MOVE)));
    }
    /** Consume the original designated SSA slot and settle the actual stored successor, after observed memory commit. */
    synchronized void settleStoreBoundary(BoundaryBatch batch,Value stored,ContentRef actualSettlement){
        if(batch==null||batch.owner!=this||batch.consumed||batch.inputs.size()!=1)throw fault("Actual pending typed store boundary required");
        BoundaryInput input=batch.inputs.get(0);
        if(input.mode()!=BoundaryMode.MOVE||!input.actual().type().equals(stored.type()))throw fault("Actual stored successor TypeId differs");
        scope(batch.step,batch.from);store.verifyPresent(actualSettlement);live(input.source(),List.of());unreserved(input.source(),List.of());
        consume(input.source(),List.of());batch.consumed=true;
        store.verifyPresent(authority.externalParcelSettlement(batch.to,stored,actualSettlement));
    }
    synchronized BoundaryBatch prepareActorBoundary(Step step,Scope from,Scope to,List<BoundaryInput> inputs,ContentRef actualPlan){
        if(from.actor().equals(to.actor()))throw fault("Cross-actor handoff requires distinct actual actor identity");return prepareObservedBoundary(step,from,to,inputs,actualPlan,false);
    }
    synchronized BoundaryBatch prepareEscrowBoundary(Step step,Scope from,Scope escrow,List<BoundaryInput> inputs,ContentRef actualPlan){
        if(!from.actor().equals(escrow.actor())||from.equals(escrow)||escrow.kind()!=R8MemoryState.ScopeKind.HEAP_OWNER)throw fault("Actual actor-owned result escrow required");
        return prepareObservedBoundary(step,from,escrow,inputs,actualPlan,true);
    }
    private BoundaryBatch prepareObservedBoundary(Step step,Scope from,Scope to,List<BoundaryInput> inputs,ContentRef actualPlan,boolean escrow){
        scope(step,from);store.verifyPresent(actualPlan);
        Set<Slot> moved=new LinkedHashSet<>();admitOwnerState(BigInteger.valueOf(inputs.size()),ZERO);
        for(BoundaryInput input:inputs){Value value=input.actual();R8LogicalValue.actual(graph,value.type());leaves(value);if(input.source()!=null&&(!from.equals(input.source().scope())||at(input.source(),List.of())!=value))throw fault("Actual cross-actor argument source differs");
            if(input.mode()==BoundaryMode.COPY){if(!value.type().copyable())throw fault("Cross-actor copy would duplicate linear owner");}
            else{if(!moved.add(input.source()))throw fault("Cross-actor handoff duplicates owned source");preflightTransfer(step,input.source(),List.of(),value);}}
        store.verifyPresent(escrow?authority.authorizeEscrowHandoff(step,from,to,inputs,actualPlan):authority.authorizeActorHandoff(step,from,to,inputs,actualPlan));return new BoundaryBatch(this,step,from,to,inputs);
    }
    private enum ObservedBoundary { PRIVATE,ACTOR,ESCROW }
    synchronized List<CallParcel> startPrivateBoundary(BoundaryBatch batch,List<Value> received,ContentRef actualTransition){
        if(batch==null||!batch.from.actor().equals(batch.to.actor())||batch.from.equals(batch.to)||batch.to.kind()!=R8MemoryState.ScopeKind.FUNCTION_FRAME)throw fault("Exact pending private frame ownership handoff required");
        return startObservedBoundary(batch,received,actualTransition,ObservedBoundary.PRIVATE);
    }
    synchronized List<CallParcel> startActorBoundary(BoundaryBatch batch,List<Value> received,ContentRef actualTransition){
        if(batch==null||batch.from.actor().equals(batch.to.actor()))throw fault("Exact pending cross-actor ownership handoff required");return startObservedBoundary(batch,received,actualTransition,ObservedBoundary.ACTOR);
    }
    synchronized List<CallParcel> startEscrowBoundary(BoundaryBatch batch,List<Value> received,ContentRef actualTransition){
        if(batch==null||!batch.from.actor().equals(batch.to.actor())||batch.from.equals(batch.to)||batch.to.kind()!=R8MemoryState.ScopeKind.HEAP_OWNER)throw fault("Exact pending actor result escrow handoff required");return startObservedBoundary(batch,received,actualTransition,ObservedBoundary.ESCROW);
    }
    private List<CallParcel> startObservedBoundary(BoundaryBatch batch,List<Value> received,ContentRef actualTransition,ObservedBoundary boundary){
        if(batch.owner!=this||batch.consumed||received.size()!=batch.inputs.size())throw fault("Exact pending ownership handoff required");scope(batch.step,batch.from);store.verifyPresent(actualTransition);
        for(int i=0;i<received.size();i++){BoundaryInput input=batch.inputs.get(i);Value value=received.get(i);verifyTransportedValue(input.actual(),value,batch.to);leaves(value);if(input.source()!=null){live(input.source(),List.of());if(input.mode()!=BoundaryMode.COPY)unreserved(input.source(),List.of());}}
        store.verifyPresent(switch(boundary){
            case PRIVATE->authority.confirmPrivateHandoff(batch.step,batch.from,batch.to,batch.inputs,received,actualTransition);
            case ACTOR->authority.confirmActorHandoff(batch.step,batch.from,batch.to,batch.inputs,received,actualTransition);
            case ESCROW->authority.confirmEscrowHandoff(batch.step,batch.from,batch.to,batch.inputs,received,actualTransition);
        });List<CallParcel> parcels=new ArrayList<>();
        for(int i=0;i<received.size();i++){BoundaryInput input=batch.inputs.get(i);Value value=received.get(i);if(input.mode()==BoundaryMode.MOVE)consume(input.source(),List.of());else if(input.mode()==BoundaryMode.LOAN&&!input.source().type().copyable()){suspendedLoans.add(input.source());for(Leaf leaf:input.source().leaves)owners.remove(leaf.id(),input.source());}
            parcels.add(new CallParcel(this,batch.to,input.source(),value,input.mode(),actualTransition));}
        batch.consumed=true;return List.copyOf(parcels);
    }
    synchronized List<CallParcel> startBoundary(BoundaryBatch batch,ContentRef actualStart){
        if(batch==null||batch.owner!=this||batch.consumed||!batch.from.equals(batch.to))throw fault("Local ownership batch absent, cross-scope or already started");scope(batch.step,batch.from);store.verifyPresent(actualStart);
        for(BoundaryInput input:batch.inputs)if(input.source()!=null){live(input.source(),List.of());if(input.mode()!=BoundaryMode.COPY)unreserved(input.source(),List.of());}
        List<CallParcel> parcels=new ArrayList<>();for(BoundaryInput input:batch.inputs)parcels.add(new CallParcel(this,batch.to,input.source(),input.actual(),input.mode(),actualStart));
        for(CallParcel p:parcels){if(p.mode==BoundaryMode.MOVE)consume(p.source,List.of());else if(p.mode==BoundaryMode.LOAN){suspendedLoans.add(p.source);for(Leaf leaf:p.source.leaves)owners.remove(leaf.id(),p.source);}}
        batch.consumed=true;return List.copyOf(parcels);
    }
    synchronized Slot bindParcel(Step step,Scope recipient,String valueId,CallParcel parcel){
        scope(step,recipient);if(parcel==null||parcel.closed||parcel.unknown||parcel.bound!=null||!recipient.equals(parcel.recipient))throw fault("Call/return parcel absent, stale or wrong frame");store.verifyPresent(parcel.started);
        result(step,valueId,parcel.value);List<Leaf> ids=leaves(parcel.value);Key key=new Key(recipient,valueId);preflightDestination(key,Set.of());checkAvailable(ids,Set.of());store.verifyPresent(authority.introduce(step,recipient,valueId,parcel.value));
        Slot slot=publish(key,step,parcel.value,ids,null);parcel.bound=slot;return slot;
    }
    synchronized CallParcel forwardPrivateParcel(Step step,CallParcel parcel,Scope destination,Value received,ContentRef actualTransfer){
        if(parcel==null||parcel.producer!=this||parcel.bound!=null||parcel.closed||parcel.unknown||parcel.mode==BoundaryMode.LOAN||!parcel.recipient.actor().equals(destination.actor())||parcel.recipient.equals(destination)||!step.actor.equals(destination.actor())||destination.kind()!=R8MemoryState.ScopeKind.FUNCTION_FRAME)throw fault("Actual unbound private return transfer required");
        store.verifyPresent(actualTransfer);verifyTransportedValue(parcel.value,Objects.requireNonNull(received),destination);leaves(received);
        store.verifyPresent(authority.confirmPrivateParcel(step,parcel.recipient,destination,parcel.value,received,actualTransfer));parcel.closed=true;
        return new CallParcel(this,destination,parcel.source,received,parcel.mode,actualTransfer);
    }
    synchronized CallParcel forwardActorResult(Step step,CallParcel parcel,Scope destination,Value received,ContentRef actualTransfer){
        if(parcel==null||parcel.producer!=this||parcel.bound!=null||parcel.closed||parcel.unknown||parcel.mode==BoundaryMode.LOAN||parcel.recipient.kind()!=R8MemoryState.ScopeKind.HEAP_OWNER||parcel.recipient.actor().equals(destination.actor())||!step.actor.equals(destination.actor()))throw fault("Actual unbound actor escrow result required");
        store.verifyPresent(actualTransfer);verifyTransportedValue(parcel.value,received,destination);leaves(received);
        store.verifyPresent(authority.confirmActorResult(step,parcel.recipient,destination,parcel.value,received,actualTransfer));
        parcel.closed=true;return new CallParcel(this,destination,parcel.source,received,parcel.mode,actualTransfer);
    }
    synchronized void confirmActorResultValue(Step step,Scope escrow,Scope destination,Value original,Value received,ContentRef actualTransfer){
        if(escrow.kind()!=R8MemoryState.ScopeKind.HEAP_OWNER||escrow.actor().equals(destination.actor())||!step.actor.equals(destination.actor()))throw fault("Actual actor result scope transition required");store.verifyPresent(actualTransfer);verifyTransportedValue(original,received,destination);if(received!=null&&!leaves(received).isEmpty())throw fault("Actual result has unbound linear owner population");store.verifyPresent(authority.confirmActorResult(step,escrow,destination,original,received,actualTransfer));
    }
    synchronized CallParcel projectReceivedActorResult(CallParcel parcel,R8MemoryOwnership recipient,Value visible,ContentRef actualProjection){
        if(parcel==null||parcel.producer!=this||parcel.bound!=null||parcel.closed||parcel.unknown||parcel.mode==BoundaryMode.LOAN)throw fault("Actual unbound received actor parcel required");Objects.requireNonNull(recipient);store.verifyPresent(actualProjection);recipient.store.verifyPresent(actualProjection);
        Set<LeafId> source=new LinkedHashSet<>(),target=new LinkedHashSet<>();for(Leaf leaf:leaves(parcel.value))source.add(leaf.id());for(Leaf leaf:recipient.leaves(visible))target.add(leaf.id());if(!source.equals(target))throw fault("Actor result projection dropped or duplicated actual received ownership");parcel.closed=true;
        return new CallParcel(recipient,parcel.recipient,parcel.source,visible,parcel.mode,actualProjection);
    }
    synchronized boolean hasOwnedLeaves(Value value){return value!=null&&!leaves(value).isEmpty();}
    synchronized void settleDetachedResult(CallParcel parcel,Scope escrow,Scope supervisor,Value original,Value retained,ContentRef settlement){
        if(escrow.kind()!=R8MemoryState.ScopeKind.HEAP_OWNER||escrow.equals(supervisor))throw fault("Actual detached result supervisor custody required");store.verifyPresent(settlement);
        if(parcel!=null&&(parcel.producer!=this||!parcel.recipient.equals(escrow)||parcel.bound!=null||parcel.closed||parcel.unknown||parcel.mode==BoundaryMode.LOAN||parcel.value!=original))throw fault("Actual unbound detached result parcel differs");
        if(retained!=null){verifyTransportedValue(original,retained,supervisor);leaves(retained);}store.verifyPresent(authority.confirmDetachedResult(escrow,supervisor,original,retained,settlement));if(parcel!=null)parcel.closed=true;
    }
    synchronized CallParcel forwardEscrowParcel(Step step,CallParcel parcel,Scope escrow,Value received,ContentRef actualTransfer){
        if(parcel==null||parcel.producer!=this||parcel.bound!=null||parcel.closed||parcel.unknown||parcel.mode==BoundaryMode.LOAN||escrow.kind()!=R8MemoryState.ScopeKind.HEAP_OWNER||!parcel.recipient.actor().equals(escrow.actor())||parcel.recipient.equals(escrow)||!step.actor.equals(escrow.actor()))throw fault("Actual unbound actor return parcel for escrow required");
        store.verifyPresent(actualTransfer);verifyTransportedValue(parcel.value,received,escrow);leaves(received);store.verifyPresent(authority.confirmEscrowParcel(step,parcel.recipient,escrow,parcel.value,received,actualTransfer));parcel.closed=true;
        return new CallParcel(this,escrow,parcel.source,received,parcel.mode,actualTransfer);
    }
    synchronized void holdActorResultUnknown(CallParcel parcel,ContentRef actual){
        if(parcel==null||parcel.producer!=this||parcel.bound!=null)throw fault("Actual actor result parcel required");store.verifyPresent(actual);parcel.unknown=true;
    }
    private void verifyTransportedValue(Value original,Value received,Scope destination){
        record Pair(Value original,Value received){}
        var pending=new ArrayDeque<Pair>();capacity.admit(ZERO,ONE,ZERO);pending.add(new Pair(original,received));BigInteger visited=ZERO;
        while(!pending.isEmpty()){
            checkpoint.check();var pair=pending.removeLast();visited=visited.add(ONE);capacity.admit(ZERO,visited.add(BigInteger.valueOf(pending.size())),ZERO);
            Value before=pair.original(),after=pair.received();
            if(before==null||after==null){if(before!=after)throw fault("Actual actor transfer changed payload presence");continue;}
            if(!before.type().equals(after.type()))throw fault("Actual actor transfer changed exact TypeId");
            if(before instanceof R8LogicalValue.Sequence left&&after instanceof R8LogicalValue.Sequence right){
                if(left.values().size()!=right.values().size())throw fault("Actual actor transfer changed aggregate extent");
                capacity.admit(ZERO,visited.add(BigInteger.valueOf((long)pending.size()+left.values().size())),ZERO);
                for(int i=0;i<left.values().size();i++){checkpoint.check();pending.add(new Pair(left.values().get(i),right.values().get(i)));}
            }else if(before instanceof R8LogicalValue.Union left&&after instanceof R8LogicalValue.Union right){
                if(!left.member().equals(right.member()))throw fault("Actual actor transfer changed union member");capacity.admit(ZERO,visited.add(BigInteger.valueOf(pending.size()+1L)),ZERO);pending.add(new Pair(left.payload(),right.payload()));
            }else if(before instanceof R8LogicalValue.Variant left&&after instanceof R8LogicalValue.Variant right){
                if(!left.tag().equals(right.tag()))throw fault("Actual actor transfer changed variant tag");capacity.admit(ZERO,visited.add(BigInteger.valueOf(pending.size()+1L)),ZERO);pending.add(new Pair(left.payload(),right.payload()));
            }else if(before instanceof Protected left&&after instanceof Protected right){
                var a=left.identity();var b=right.identity();store.verifyPresent(b.evidence());identities.verifyCurrent(after.type(),b);
                if(!a.runId().equals(b.runId())||!a.generation().equals(b.generation())||!Objects.equals(a.allocationIdentity(),b.allocationIdentity())||!Objects.equals(a.byteOffset(),b.byteOffset())||!Objects.equals(a.length(),b.length())||!Objects.equals(a.capacity(),b.capacity()))throw fault("Actual actor successor changed backing identity or typed extent");
                if(Set.of(TypeKind.REFERENCE,TypeKind.DYNAMIC_ARRAY,TypeKind.TASK,TypeKind.THREAD,TypeKind.CAPABILITY_HANDLE).contains(after.type().kind())&&!b.actorIdentity().equals(Long.toString(destination.actor().actorId())))throw fault("Actual memory successor holder differs from recipient");
                if(Set.of(TypeKind.FUNCTION_REF,TypeKind.TASK,TypeKind.THREAD,TypeKind.CAPABILITY_HANDLE).contains(after.type().kind())&&!a.objectIdentity().equals(b.objectIdentity()))throw fault("Actual handoff changed stable function, actor or capability resource identity");
                if(after.type().kind()==TypeKind.EFFECT_TOKEN&&!a.actorIdentity().equals(b.actorIdentity()))throw fault("Existing effect token chain cannot change actor");
            }else if(before instanceof R8LogicalValue.SymbolicAddress||after instanceof R8LogicalValue.SymbolicAddress||!before.equals(after))throw fault("Actual actor transfer changed logical value bits");
        }
    }
    synchronized CallParcel reshapeParcel(CallParcel parcel,Value exact,ContentRef actualTransform){
        if(parcel==null||parcel.producer!=this||parcel.bound!=null||parcel.closed||parcel.unknown||parcel.mode==BoundaryMode.LOAN)throw fault("Unbound MOVE/COPY parcel required");store.verifyPresent(actualTransform);
        Set<LeafId> a=new LinkedHashSet<>(),b=new LinkedHashSet<>();for(Leaf leaf:leaves(parcel.value))a.add(leaf.id());for(Leaf leaf:leaves(exact))b.add(leaf.id());if(!a.equals(b))throw fault("Typed parcel projection would drop or duplicate a live owner");
        parcel.closed=true;return new CallParcel(this,parcel.recipient,parcel.source,exact,parcel.mode,actualTransform);
    }
    synchronized void settleExternalParcel(CallParcel parcel,ContentRef actualSettlement){
        if(parcel==null||parcel.producer!=this||parcel.bound!=null||parcel.closed||parcel.unknown||parcel.mode==BoundaryMode.LOAN)throw fault("Actual unbound transfer required");store.verifyPresent(actualSettlement);store.verifyPresent(authority.externalParcelSettlement(parcel.recipient,parcel.value,actualSettlement));parcel.closed=true;
    }
    synchronized CallParcel returnLoan(Step step,CallParcel parcel,Scope recipient,Value received,ContentRef actualSettlement,boolean originalLeaseRemainsLive){
        if(parcel==null||parcel.mode!=BoundaryMode.LOAN||parcel.closed||parcel.unknown||parcel.bound==null||parcel.bound.owner!=this)throw fault("Actual bound call loan required for a returning lease");
        scope(step,parcel.bound.scope());store.verifyPresent(actualSettlement);Value selected=at(parcel.bound,List.of());if(!selected.type().copyable()&&originalLeaseRemainsLive)throw fault("Returning an exclusive loan cannot preserve a second owner");
        unreserved(parcel.bound,List.of());verifyTransportedValue(selected,Objects.requireNonNull(received,"Actual returning loan successor required"),recipient);leaves(received);store.verifyPresent(authority.confirmBorrowReturn(step,parcel.bound.scope(),recipient,selected,received,actualSettlement));consume(parcel.bound,List.of());parcel.closed=true;parcel.producer.restoreLoan(parcel,originalLeaseRemainsLive);
        return new CallParcel(this,recipient,parcel.bound,received,selected.type().copyable()?BoundaryMode.COPY:BoundaryMode.MOVE,actualSettlement);
    }
    synchronized void closeBorrowedParcel(CallParcel parcel,ContentRef actualSettlement,boolean originalLeaseRemainsLive){
        if(parcel==null||parcel.mode!=BoundaryMode.LOAN||parcel.closed||parcel.producer==null)throw fault("Actual pending loan parcel required");store.verifyPresent(actualSettlement);
        if(parcel.bound!=null){if(parcel.bound.owner!=this)throw fault("Loan must settle in actual callee owner table");if(active.get(parcel.bound.key)==parcel.bound){unreserved(parcel.bound,List.of());consume(parcel.bound,List.of());}}
        parcel.closed=true;parcel.producer.restoreLoan(parcel,originalLeaseRemainsLive);
    }
    private synchronized void restoreLoan(CallParcel parcel,boolean liveAfter){
        if(parcel.producer!=this)throw fault("Actual original loan producer differs");
        if(!suspendedLoans.remove(parcel.source)){if(!parcel.source.type().copyable())throw fault("Original exclusive loan occurrence is not suspended");if(!liveAfter)consume(parcel.source,List.of());return;}
        if(liveAfter){for(Leaf leaf:parcel.source.leaves){if(owners.putIfAbsent(leaf.id(),parcel.source)!=null)throw fault("Unexpected live owner after call loan");}}
        else consume(parcel.source,List.of());
    }
    private record ControlPath(Slot owner,List<PathStep> path){}
    private ControlPath protectedControl(Step step,Scope scope,Protected control,ContentRef actual){
        scope(step,scope);store.verifyPresent(actual);LeafId key=new LeafId(control.identity().runId(),control.identity().descriptorId());Slot owner=owners.get(key);if(owner==null||!owner.scope().equals(scope))throw fault("No actual live scoped control-token owner");
        List<PathStep> path=null;for(Leaf leaf:owner.leaves)if(leaf.id().equals(key)){path=leaf.path();break;}if(path==null||at(owner,path)!=control)throw fault("Actual scoped control-token path differs");preflightTransfer(step,owner,path,control);return new ControlPath(owner,path);
    }
    synchronized void preflightProtectedControl(Step step,Scope scope,Protected control,ContentRef actual){protectedControl(step,scope,control,actual);}
    synchronized void consumeProtectedControl(Step step,Scope scope,Protected control,ContentRef actual){
        ControlPath selected=protectedControl(step,scope,control,actual);consume(selected.owner(),selected.path());
    }
    synchronized void preflightReservedCleanup(Step step,CleanupReservation entry,Scope recipient,BoundaryMode mode,Value original){
        requireCleanup(entry);scope(step,entry.slot.scope());Value value=at(entry.slot,entry.path);
        if(value!=original||!entry.slot.scope().actor().equals(recipient.actor())||entry.slot.scope().equals(recipient)||recipient.kind()!=R8MemoryState.ScopeKind.FUNCTION_FRAME||mode==BoundaryMode.COPY&&!value.type().copyable()||mode==BoundaryMode.LOAN&&!entry.path.isEmpty())throw fault("Cleanup resource transfer mode or scope differs");
        store.verifyPresent(authority.cleanup(step,entry.slot.scope(),value,entry.path,entry.obligation,false));admitOwnerState(ONE,BigInteger.valueOf(entry.path.size()));
    }
    synchronized CallParcel startReservedCleanup(Step step,CleanupReservation entry,Scope recipient,BoundaryMode mode,Value received,ContentRef actualStart){
        requireCleanup(entry);scope(step,entry.slot.scope());store.verifyPresent(actualStart);Value value=at(entry.slot,entry.path);
        if(!entry.slot.scope().actor().equals(recipient.actor())||entry.slot.scope().equals(recipient)||recipient.kind()!=R8MemoryState.ScopeKind.FUNCTION_FRAME||mode==BoundaryMode.COPY&&!value.type().copyable()||mode==BoundaryMode.LOAN&&!entry.path.isEmpty())throw fault("Cleanup resource transfer mode or scope differs");
        verifyTransportedValue(value,Objects.requireNonNull(received),recipient);leaves(received);store.verifyPresent(authority.confirmCleanupHandoff(step,entry.slot.scope(),recipient,value,entry.path,mode,entry.obligation,received,actualStart));
        CallParcel parcel=new CallParcel(this,recipient,entry.slot,received,mode,actualStart);
        if(mode==BoundaryMode.MOVE){consume(entry.slot,entry.path);entry.active=false;cleanup.remove(entry);}
        else if(mode==BoundaryMode.LOAN){suspendedLoans.add(entry.slot);for(Leaf leaf:entry.slot.leaves)owners.remove(leaf.id(),entry.slot);}
        return parcel;
    }
    private static int index(BigInteger i,BigInteger upper){if(i==null||i.signum()<0||i.compareTo(upper)>=0)throw trap("INDEX_RANGE_OR_EMPTY","Index outside actual selected logical extent");try{return i.intValueExact();}catch(ArithmeticException ex){throw new AicException("E_LIMIT","Actual logical index exceeds Java materialization");}}
    private static AicException fault(String message){return new AicException("E_MEMORY",message);}
    private static R8NumericValue.Trap trap(String kind,String message){return new R8NumericValue.Trap(kind,message);}
    /** Actual shared-state realization of the exact D07 dynamic plan. */
    synchronized Slot dynamic(Step step,Scope scope,String resultId,R8MemoryState state,R8LogicalLayout.Layouts layouts,
                              R8AggregateMath.DynamicPlan plan,Slot original,List<Input> inputs){
        scope(step,scope);if(layouts.graph()!=graph)throw fault("Dynamic plan layout is from another graph");
        var ownerFunction=graph.functions().get(step.site.function());var actualNode=ownerFunction==null?null:ownerFunction.nodes().get(step.site.node());
        if(actualNode==null||!actualNode.opId().equals("dynamic_array."+plan.kind().name().toLowerCase(java.util.Locale.ROOT)))throw fault("Dynamic plan does not match actual semantic occurrence");
        Type resultType=definition(step,resultId).type();if(!resultType.equals(plan.resultType()))throw fault("Dynamic plan exact result TypeId differs");
        Protected old=plan.original();
        if(old!=null){if(original==null||!original.scope().equals(scope)||at(original,List.of())!=old)throw fault("Dynamic operation requires exact current original SSA owner");identities.verifyCurrent(old.type(),old.identity());}
        else if(original!=null)throw fault("Dynamic new cannot have an existing owner");
        Prepared prepared=prepareInputs(step,scope,inputs);List<Value> expected=plan.kind()==R8AggregateMath.DynamicKind.NEW?plan.initial():plan.fillOrReplacement()==null?List.of():List.of(plan.fillOrReplacement());
        if(!prepared.values().equals(expected))throw fault("Dynamic storage inputs differ from actual planned operands");
        R8MemoryState.BackingHandle oldBacking=old==null?null:state.dynamicBacking(old);Type element=plan.elementType();var elementLayout=layouts.get(element.id());
        if(plan.kind()==R8AggregateMath.DynamicKind.LENGTH||plan.kind()==R8AggregateMath.DynamicKind.CAPACITY){
            BigInteger count=plan.kind()==R8AggregateMath.DynamicKind.LENGTH?plan.oldLength():plan.oldCapacity();Value value=R8LogicalValue.numeric(graph,resultType,R8NumericValue.Scalar.bits(R8NumericValue.ScalarType.of("u64"),count));return introduce(step,scope,resultId,value);
        }
        if(plan.kind()==R8AggregateMath.DynamicKind.BORROW_ELEMENT){
            Value borrowed=state.borrowBacking(step,scope,oldBacking,resultType,plan.index(),plan.oldLength(),scope,switch(plan.borrowKind()){case "read"->R8MemoryState.LeaseAccess.READ;case "write"->R8MemoryState.LeaseAccess.WRITE;default->throw fault("Unknown exact borrow kind");});return introduce(step,scope,resultId,borrowed);
        }
        if(plan.kind()==R8AggregateMath.DynamicKind.GET){
            if(!element.copyable())throw fault("Dynamic get requires recursively copyable element");
            try(var tx=state.guardAll(step,scope,List.of(access(oldBacking,plan.index(),element,elementLayout,R8MemoryState.AccessMode.READ,true)))){
                Value value=readDynamic(tx,0,state,layouts,element,elementLayout,plan.index());tx.commit();return introduce(step,scope,resultId,value);
            }
        }
        if(original!=null)preflightTransfer(step,original,List.of(),old);
        Set<Slot> consumed=new LinkedHashSet<>(prepared.moved());if(original!=null&&!consumed.add(original))throw fault("Dynamic owner cannot simultaneously be its own consumed input");
        Key resultKey=new Key(scope,resultId);preflightDestination(resultKey,consumed);
        BigInteger copying=plan.replaceBacking()?plan.oldLength():ZERO;
        BigInteger writes=plan.initialize()==null?ZERO:plan.initialize().end().subtract(plan.initialize().start());
        BigInteger retires=plan.retire()==null?ZERO:plan.retire().end().subtract(plan.retire().start());
        BigInteger requestCount=copying.multiply(BigInteger.TWO).add(writes).add(retires);
        capacity.admit(ZERO,requestCount,requestCount);int maxRequests=materialCount(requestCount);
        for(Value value:prepared.values())registerImmutables(state,step,scope,value);
        R8MemoryState.BackingHandle destination=oldBacking;boolean newBacking=plan.replaceBacking();
        if(newBacking)destination=state.allocateBacking(step,scope,element,plan.newBackingBytes(),elementLayout.alignment());
        boolean committed=false,commitStarted=false;
        try{
            List<R8MemoryState.AccessRequest> requests=new ArrayList<>(maxRequests);List<Action> actions=new ArrayList<>();
            if(newBacking&&oldBacking!=null){
                int count=materialCount(plan.oldLength());for(int i=0;i<count;i++){
                    checkpoint.check();BigInteger idx=BigInteger.valueOf(i);int read=requests.size();
                    requests.add(access(oldBacking,idx,element,elementLayout,element.linear()?R8MemoryState.AccessMode.MOVE:R8MemoryState.AccessMode.READ,true));int write=requests.size();
                    requests.add(access(destination,idx,element,elementLayout,R8MemoryState.AccessMode.WRITE,false));actions.add(new Action(ActionKind.RELOCATE,idx,read,write,null));
                }
            }
            if(plan.kind()==R8AggregateMath.DynamicKind.SET){
                int item=requests.size();requests.add(access(destination,plan.index(),element,elementLayout,R8MemoryState.AccessMode.MOVE,true));int write=requests.size();requests.add(access(destination,plan.index(),element,elementLayout,R8MemoryState.AccessMode.WRITE,false));actions.add(new Action(ActionKind.REPLACE,plan.index(),item,write,plan.fillOrReplacement()));
            }else{
                if(plan.retire()!=null){
                    BigInteger before=plan.retire().start(),end=plan.retire().end();materialCount(end.subtract(before));
                    for(BigInteger i=end;i.compareTo(before)>0;){checkpoint.check();i=i.subtract(ONE);int item=requests.size();requests.add(access(oldBacking,i,element,elementLayout,R8MemoryState.AccessMode.MOVE,true));actions.add(new Action(plan.kind()==R8AggregateMath.DynamicKind.POP?ActionKind.POP:ActionKind.RETIRE,i,item,-1,null));}
                }
                if(plan.initialize()!=null){
                    BigInteger start=plan.initialize().start(),end=plan.initialize().end();materialCount(end.subtract(start));
                    for(BigInteger i=start;i.compareTo(end)<0;i=i.add(ONE)){checkpoint.check();int item=requests.size();requests.add(access(destination,i,element,elementLayout,R8MemoryState.AccessMode.WRITE,false));Value v=plan.kind()==R8AggregateMath.DynamicKind.NEW?plan.initial().get(i.intValueExact()):plan.fillOrReplacement();actions.add(new Action(ActionKind.INIT,i,-1,item,v));}
                }
            }
            Value popped=null;
            try(var tx=state.guardAll(step,scope,requests)){
                for(Action action:actions){checkpoint.check();switch(action.kind()){
                    case RELOCATE -> {Value v=readDynamic(tx,action.read(),state,layouts,element,elementLayout,action.index());if(element.linear())tx.stageMove(action.read());writeDynamic(tx,action.write(),v,state,layouts);}
                    case REPLACE -> {if(element.linear())tx.stageRetireManaged(action.read());else tx.stageMove(action.read());writeDynamic(tx,action.write(),action.value(),state,layouts);}
                    case POP -> {popped=readDynamic(tx,action.read(),state,layouts,element,elementLayout,action.index());tx.stageMove(action.read());}
                    case RETIRE -> {if(element.linear())tx.stageRetireManaged(action.read());else tx.stageMove(action.read());}
                    case INIT -> writeDynamic(tx,action.write(),action.value(),state,layouts);
                }}
                if(plan.kind()==R8AggregateMath.DynamicKind.POP){Type exact=new R8ResultTypes(graph,null,checkpoint).instantiate("DynamicPopResult",List.of(element.id()));if(!resultType.equals(exact)||popped==null)throw fault("DynamicPopResult exact nominal result/payload differs");}
                else if(!resultType.equals(plan.arrayType()))throw fault("Dynamic mutator exact array result required");
                // Reserve the actual resulting owner occurrence and all moved markers before publication.
                List<Leaf> payloadLeaves=popped==null?List.of():leaves(popped);
                admitResult(payloadLeaves,BigInteger.valueOf(payloadLeaves.size()+1L),BigInteger.valueOf(consumed.size()+1L));
                tx.stageDynamic(destination,plan.arrayType(),plan.newLength(),plan.newCapacity(),old,newBacking);commitStarted=true;tx.commit();committed=true;
                Protected successor=tx.dynamicResult();Value result=plan.kind()==R8AggregateMath.DynamicKind.POP?R8LogicalValue.sequence(graph,resultType,List.of(successor,popped)):successor;
                List<Leaf> ids=leaves(result);checkAvailable(ids,consumed);for(Slot slot:consumed)consume(slot,List.of());return publish(resultKey,step,result,ids,null);
            }
        } catch(RuntimeException|OutOfMemoryError failure){
            if(committed){for(Slot slot:consumed)slot.unknown=true;throw failure;}
            if(commitStarted&&old!=null){try{state.dynamicBacking(old);}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);for(Slot slot:consumed)slot.unknown=true;throw failure;}}
            if(newBacking)try{state.freeBacking(step,scope,destination);}catch(RuntimeException cleanupFailure){failure.addSuppressed(cleanupFailure);for(Slot slot:consumed)slot.unknown=true;}
            throw failure;
        }
    }
    private enum ActionKind{RELOCATE,REPLACE,POP,RETIRE,INIT}
    private record Action(ActionKind kind,BigInteger index,int read,int write,Value value){}
    private static int materialCount(BigInteger value){try{return value.intValueExact();}catch(ArithmeticException e){throw new AicException("E_LIMIT","Actual dynamic logical count exceeds materialization representation");}}
    private static R8MemoryState.AccessRequest access(R8MemoryState.BackingHandle backing,BigInteger index,Type element,R8LogicalLayout.Layout layout,R8MemoryState.AccessMode mode,boolean initialized){
        return new R8MemoryState.AccessRequest(backing,index.multiply(layout.stride()),layout.size(),element,List.of(new PathStep(PathKind.INDEX,null,index)),mode,initialized);
    }
    private Value readDynamic(R8MemoryState.Transaction tx,int request,R8MemoryState state,R8LogicalLayout.Layouts layouts,Type type,R8LogicalLayout.Layout layout,BigInteger index){
        List<PathStep> root=List.of(new PathStep(PathKind.INDEX,null,index));BigInteger origin=index.multiply(layout.stride());List<R8MemoryState.CellValue> cells=new ArrayList<>();
        for(var actual:tx.cells(request)){checkpoint.check();if(actual.state()!=R8MemoryState.CellState.VALID||!actual.initialized()||!prefix(root,actual.path()))continue;
            cells.add(new R8MemoryState.CellValue(actual.type(),actual.path().subList(root.size(),actual.path().size()),actual.extent().lower().subtract(origin),actual.extent().length(),actual.value()));}
        return R8MemoryValues.decode(graph,layouts,type,tx.read(request).bytes(),cells,state,tx.capacity(),checkpoint);
    }
    private void writeDynamic(R8MemoryState.Transaction tx,int request,Value value,R8MemoryState state,R8LogicalLayout.Layouts layouts){
        R8MemoryValues.Image image=R8MemoryValues.encode(graph,layouts,value,state,tx.capacity(),checkpoint);tx.stageTyped(request,image.bytes(),image.cells());
    }
    void registerImmutables(R8MemoryState state,Step step,Scope scope,Value root){
        ArrayDeque<Value> pending=new ArrayDeque<>();pending.push(root);
        while(!pending.isEmpty()){
            checkpoint.check();Value v=pending.pop();if(v instanceof R8LogicalValue.Bytes||v instanceof R8LogicalValue.Text)state.registerImmutable(step,scope,v);
            else if(v instanceof R8LogicalValue.Sequence seq)for(Value child:seq.values())pending.push(child);
            else if(v instanceof R8LogicalValue.Union u)pending.push(u.payload());else if(v instanceof R8LogicalValue.Variant variant&&variant.payload()!=null)pending.push(variant.payload());
        }
    }
}
