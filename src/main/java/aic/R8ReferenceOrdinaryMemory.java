package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8LogicalValue.Protected;
import aic.R8LogicalValue.Value;
import aic.R8ManagedMeter.Step;
import aic.R8MemoryState.AccessMode;
import aic.R8MemoryState.AccessRequest;
import aic.R8MemoryState.Scope;
import aic.R8MemoryState.StaticBinding;
import aic.R8MemoryOwnership.Slot;
import aic.R8TypedCore.Decl;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.List;
import java.util.Objects;

/** Reference execution of ordinary typed access and accepted registered static declaration use. */
final class R8ReferenceOrdinaryMemory {
    record Result(Slot value,ContentRef observed){}
    private final Graph graph;
    private final R8LogicalLayout.Layouts layouts;
    private final R8MemoryState memory;
    private final R8MemoryOwnership ownership;
    private final R8ConstantData.ConstantPool constants;
    private final R8SymbolJson.Checkpoint checkpoint;

    R8ReferenceOrdinaryMemory(Graph graph,R8LogicalLayout.Layouts layouts,R8MemoryState memory,R8MemoryOwnership ownership,
                              R8ConstantData.ConstantPool constants,R8SymbolJson.Checkpoint checkpoint){
        this.graph=Objects.requireNonNull(graph);this.layouts=Objects.requireNonNull(layouts);this.memory=Objects.requireNonNull(memory);
        this.ownership=Objects.requireNonNull(ownership);this.constants=constants;this.checkpoint=Objects.requireNonNull(checkpoint);
        if(layouts.graph()!=graph||constants!=null&&constants.graph()!=graph)throw invalid("Reference memory graph/constant pool differs");
    }
    private static AicException invalid(String detail){return new AicException("E_TYPE",detail);}
    private void site(Step step,Scope scope,Node node,String opcode){
        checkpoint.check();var function=graph.functions().get(step.site.function());
        if(!scope.actor().equals(step.actor)||!graph.moduleId().equals(step.site.module())||function==null||function.node(node.id())!=node||
                !node.id().equals(step.site.node())||!node.blockId().equals(step.site.block())||!node.opId().equals(opcode)||
                step.observation()!=R8ManagedMeter.Observation.ADMITTED)throw invalid("Actual reference memory source occurrence differs");
    }
    private static String id(R8SymbolCodec.Value value){var exact=R8SymbolCodec.content(value);return exact instanceof R8SymbolCodec.RecordValue row?R8TypedCore.text(row,"id"):R8TypedCore.text(exact);}
    private Value operand(Step step,Scope scope,R8SymbolCodec.Value syntax,Slot slot){
        var reference=R8TypedCore.record(syntax);String kind=reference.definition(),id=R8TypedCore.text(reference,"id");
        if(kind.equals("Ref_VALUE")){
            if(slot==null||!slot.scope().equals(scope)||!slot.valueId().equals(id))throw invalid("Actual ordinary memory SSA operand differs");
            return ownership.inspect(step,slot,List.of());
        }
        if(!kind.equals("Ref_CONSTANT")||slot!=null||constants==null||!graph.constants().containsKey(id))throw invalid("Actual accepted typed operand unavailable");
        Value value=constants.value(id);if(!value.type().copyable())throw invalid("Constant cannot provide a linear owner");return value;
    }
    private Protected reference(Step step,Scope scope,R8SymbolCodec.Value syntax,Slot slot){
        Value value=operand(step,scope,syntax,slot);
        if(value instanceof R8LogicalValue.NullReference)throw new R8NumericValue.Trap("NULL_REFERENCE","Actual null ordinary reference cannot be dereferenced");
        if(!(value instanceof Protected protectedValue)||value.type().kind()!=TypeKind.REFERENCE||!value.type().field("access_mode").equals("ORDINARY"))
            throw invalid("Exact live ordinary reference operand required");
        return protectedValue;
    }
    private Decl global(Node node){
        String globalId=node.opId().equals("ref.addr.global")?id(node.attributes().field("global_id")):id(node.operands().get(0));
        Decl declaration=graph.globals().get(globalId);if(declaration==null)throw invalid("Exact declared GlobalId unavailable");return declaration;
    }
    Result addressGlobal(Step step,Scope scope,Node node,StaticBinding module,ContentRef actualSelection){
        site(step,scope,node,"ref.addr.global");if(!node.operands().isEmpty()||node.resultType()==null)throw invalid("Exact declared global address result required");
        Decl declaration=global(node);ownership.preflightResultType(step,scope,node.id(),node.resultType());
        Protected actual=memory.addressStatic(step,scope,module,declaration,node.resultType(),actualSelection);
        ContentRef observed=actual.identity().evidence();try{return new Result(ownership.introduce(step,scope,node.id(),actual),observed);}
        catch(RuntimeException|OutOfMemoryError failure){try{memory.holdProjectionSettlementUnknown(actual,observed);}catch(RuntimeException lost){failure.addSuppressed(lost);}throw failure;}
    }
    Result globalRead(Step step,Scope scope,Node node,StaticBinding module,ContentRef actualSelection){
        site(step,scope,node,"global.read");Decl declaration=global(node);
        if(node.operands().size()!=1||!declaration.type().equals(node.resultType())||!declaration.type().copyable())throw invalid("Exact copyable global read required");
        return read(step,scope,node,memory.selectStatic(step,scope,module,declaration,actualSelection),declaration.type(),false);
    }
    Result globalWrite(Step step,Scope scope,Node node,StaticBinding module,ContentRef actualSelection,Slot source){
        site(step,scope,node,"global.write");Decl declaration=global(node);
        if(node.operands().size()!=2||!R8TypedCore.text(declaration.syntax(),"mutability").equals("mutable"))throw invalid("Exact mutable global write required");
        Value value=operand(step,scope,node.operands().get(1),source);if(!declaration.type().equals(value.type()))throw invalid("Global write TypeId differs");
        return write(step,scope,memory.selectStatic(step,scope,module,declaration,actualSelection),value,source);
    }
    Result load(Step step,Scope scope,Node node,Slot address){
        site(step,scope,node,"load");if(node.operands().size()!=1)throw invalid("Exact typed load operands required");
        Protected ref=reference(step,scope,node.operands().get(0),address);Type type=graph.type(ref.type().referentTypeId());String transfer=R8TypedCore.text(node.attributes(),"transfer");
        if(!type.equals(node.resultType())||!List.of("COPY","MOVE").contains(transfer)||transfer.equals("COPY")&&!type.copyable()||transfer.equals("MOVE")&&!type.movable())
            throw invalid("Exact ordinary typed load transfer/TypeId required");
        return read(step,scope,node,ref,type,transfer.equals("MOVE"));
    }
    Result store(Step step,Scope scope,Node node,Slot address,Slot source){
        site(step,scope,node,"store");if(node.operands().size()!=2)throw invalid("Exact ordinary typed store operands required");
        Protected ref=reference(step,scope,node.operands().get(0),address);Value value=operand(step,scope,node.operands().get(1),source);
        if(!ref.type().referentTypeId().equals(value.type().id()))throw invalid("Ordinary store exact referent TypeId differs");
        return write(step,scope,ref,value,source);
    }
    private Result read(Step step,Scope scope,Node node,Object address,Type type,boolean move){
        var layout=layouts.get(type.id());try(var tx=memory.guardAll(step,scope,List.of(new AccessRequest(address,BigInteger.ZERO,layout.size(),type,List.of(),move?AccessMode.MOVE:AccessMode.READ,true)))){
            Value selected=move?tx.stageTypedMove(0):tx.stageTypedCopy(0);
            var pending=ownership.prepareLoadBoundary(step,scope,node.id(),selected,move);ContentRef observed=tx.commit().terminal();
            try{
                Value actual=move?tx.committedMoveResult(0):tx.committedCopyResult(0);
                return new Result(ownership.settleLoadBoundary(pending,actual,observed),observed);
            }catch(RuntimeException|OutOfMemoryError failure){if(move||tx.hasStorageCustody(0))try{tx.holdTypedSettlementUnknown(0,observed);}catch(RuntimeException lost){failure.addSuppressed(lost);}throw failure;}
        }
    }
    private Result write(Step step,Scope scope,Object address,Value value,Slot source){
        ownership.registerImmutables(memory,step,scope,value);var layout=layouts.get(value.type().id());
        try(var tx=memory.guardAll(step,scope,List.of(new AccessRequest(address,BigInteger.ZERO,layout.size(),value.type(),List.of(),AccessMode.WRITE,false)))){
            var pending=value.type().linear()?ownership.prepareStoreBoundary(step,scope,tx.storageDestination(0),source,value):null;
            var image=R8MemoryValues.encode(graph,layouts,value,memory,tx.capacity(),checkpoint);tx.stageTyped(0,image.bytes(),image.cells());ContentRef observed=tx.commit().terminal();
            if(pending!=null)try{ownership.settleStoreBoundary(pending,tx.committedStoreResult(0),observed);}
            catch(RuntimeException|OutOfMemoryError failure){try{tx.holdTypedSettlementUnknown(0,observed);}catch(RuntimeException lost){failure.addSuppressed(lost);}throw failure;}
            return new Result(null,observed);
        }
    }
}
