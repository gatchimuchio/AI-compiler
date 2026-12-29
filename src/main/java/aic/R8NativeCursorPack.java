package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeHelperPlans.SlotShape;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeValueLowering.Slot;
import aic.R8SymbolCodec.RecordValue;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Exact tagged tail and fixed typed pack staging for an actual native entry cursor. */
final class R8NativeCursorPack {
    private R8NativeCursorPack(){}
    record Pending(FunctionEntry entry,R8NativeCursorDecode.Decoded decoded,SlotShape target,List<Slot> elements,Slot fixed,
                   SlotShape countTarget,SlotShape sequenceTarget,Reg actualCount,List<Reg> actualTypeSequence){
        Pending{elements=List.copyOf(elements);actualTypeSequence=List.copyOf(actualTypeSequence);}
        boolean dynamic(){return fixed==null;}
    }
    /** Actual dynamic allocation/custody and exact cursor-binding metadata conversion observed by the guarded wrapper provider. */
    record Materialized(ContentRef binding,Slot dynamic,Reg dynamicObservation,Slot count,Reg countObservation,Slot sequence,Reg sequenceObservation){}
    private static AicException invalid(String detail){return new AicException("E_ABI_MISMATCH",detail);}
    private static SlotShape parameter(FunctionEntry entry,String id){
        List<SlotShape> found=entry.args().slots().stream().filter(slot->slot.logical().id().equals(id)).toList();if(found.size()!=1)throw invalid("Exact native cursor supplemental parameter absent");return found.get(0);
    }
    private static SlotShape optionalParameter(FunctionEntry entry,RecordValue binding,String field){var value=R8TypedCore.option(binding.field(field));return value==null?null:parameter(entry,R8TypedCore.text(value));}
    private static Slot slot(R8WordBuilder b,FunctionEntry entry,String id,Type type){
        var logical=new R8LegalIR.LogicalId(entry.function().id(),"NATIVE_CURSOR_PACK",id);var pieces=entry.transportPieces(logical,type);List<Reg> regs=new ArrayList<>();for(var ignored:pieces)regs.add(b.literal(0));return new Slot(logical,type,pieces,regs);
    }
    private static Slot slot(R8WordBuilder b,SlotShape target){
        var pieces=target.pieces().stream().map(p->p.piece()).toList();List<Reg> regs=new ArrayList<>();for(var ignored:pieces)regs.add(b.literal(0));return new Slot(target.logical(),target.type(),pieces,regs);
    }
    private static void insert(R8WordBuilder b,Slot pack,Slot value,R8LegalIR.PathStep path,long offset){
        int copied=0;for(int i=0;i<pack.pieces().size();i++){
            var to=pack.pieces().get(i);if(to.path().isEmpty()||!to.path().get(0).equals(path))continue;
            int found=-1;for(int j=0;j<value.pieces().size();j++){var from=value.pieces().get(j);
                if(from.type()==to.type()&&from.bitWidth()==to.bitWidth()&&Math.addExact(from.byteOffset(),offset)==to.byteOffset()&&from.path().equals(to.path().subList(1,to.path().size()))){if(found!=-1)throw invalid("Ambiguous native cursor pack field mapping");found=j;}
            }
            if(found<0)throw invalid("Missing exact native cursor pack field mapping");b.move(pack.registers().get(i),value.registers().get(found));copied++;
        }if(copied!=value.pieces().size())throw invalid("Incomplete native cursor pack element projection");
    }
    private static void linearInventory(R8WordBuilder b,Environment env,List<Slot> values,Label denied,Label unknown){
        int bound=0;for(Slot value:values)if(value.type().linear())bound=Math.addExact(bound,value.pieces().size());if(bound==0)return;
        var inventory=R8NativeAggregateValueLowering.phiOwners(b,bound);
        for(Slot value:values)for(int i=0;i<value.pieces().size();i++){
            var word=value.pieces().get(i);if(!word.type().linear()||!word.representation().equals("PROTECTED_DESCRIPTOR")||!word.path().isEmpty()&&word.path().get(word.path().size()-1).kind().equals("UNION_ACTIVE_IDENTITY"))continue;
            boolean first=true;for(int j=0;j<i;j++)if(value.pieces().get(j).path().equals(word.path())&&value.pieces().get(j).type()==word.type()){first=false;break;}if(!first)continue;
            if(!word.type().movable()||word.bitWidth()!=64)throw invalid("Exact movable native cursor linear carrier required");Label inactive=b.label("native-pack-linear-inactive");
            b.branchZero(R8NativeSharedBoundary.activePath(b,env.graph(),value,word.path(),word.type()),inactive);
            Reg identity=value.registers().get(i);if(word.type().kind()==TypeKind.REFERENCE&&R8TypedCore.bool(word.type().definition(),"nullable"))b.branchZero(identity,inactive);else nonzero(b,identity,denied);
            Reg index=b.fresh();b.literal(index,0);Label scan=b.label("native-pack-owner-scan"),append=b.label("native-pack-owner-record");b.mark(scan);b.branchZero(ult(b,index,inventory.count()),append);
            constant(b,eq(b,identity,loadWord(b,checkedAdd(b,inventory.identities(),checkedMultiply(b,index,8,unknown),unknown),0)),0,denied);b.move(index,add(b,index,b.literal(1)));b.jump(scan);
            b.mark(append);require(b,ult(b,inventory.count(),b.literal(inventory.capacity())),unknown);b.storeWord(checkedAdd(b,inventory.identities(),checkedMultiply(b,inventory.count(),8,unknown),unknown),0,identity);b.move(inventory.count(),add(b,inventory.count(),b.literal(1)));b.mark(inactive);
        }
    }
    static Pending prepare(R8WordBuilder b,Environment env,R8NativeCursorDecode.Decoded decoded,Label denied,Label unknown){
        FunctionEntry entry=decoded.entry();if(entry.graph()!=env.graph()||env.graph()!=decoded.saved().plan().graph()||entry.function().signature()!=decoded.saved().plan().signature())throw invalid("Native cursor pack belongs to another accepted entry");decoded.claimPack();
        RecordValue policy=R8TypedCore.record(entry.function().signature().syntax().field("variadic_policy")),binding=R8TypedCore.record(policy.field("callee_binding"));
        if(!R8TypedCore.text(policy,"kind").equals("C_ABI_VARIADIC")||!R8TypedCore.text(binding,"kind").equals("NATIVE_CURSOR_ADAPTER"))throw invalid("Exact native cursor pack binding required");
        Type pack=env.graph().type(R8TypedCore.text(binding,"pack_type")),element=env.graph().type(R8TypedCore.text(binding,"element_variant_type"));
        if(pack==null||element==null||element.kind()!=TypeKind.VARIANT)throw invalid("Exact native cursor pack/element TypeIds required");
        SlotShape target=parameter(entry,R8TypedCore.text(binding,"pack_param_id"));if(target.type()!=pack)throw invalid("Exact native cursor pack entry parameter differs");
        SlotShape countTarget=optionalParameter(entry,binding,"count_param_id"),sequenceTarget=optionalParameter(entry,binding,"type_sequence_param_id");
        var actual=decoded.saved().admission();equal(b,actual.actualCount(),b.literal(decoded.slots().size()),denied);linearInventory(b,env,decoded.slots(),denied,unknown);
        List<Slot> tagged=new ArrayList<>();var variant=env.layouts().get(element.id()).variant();String id=decoded.saved().plan().id();
        for(int index=0;index<decoded.slots().size();index++){
            Slot tail=decoded.slots().get(index);var matches=element.components().stream().filter(candidate->tail.type().id().equals(candidate.typeId())).toList();
            if(matches.size()!=1)throw invalid("Native cursor tail TypeId needs one exact promoted variant member");var selected=matches.get(0);Slot value=slot(b,entry,id+"/element/"+index,element);
            int tagWidth=env.graph().type(element.field("tag_type")).width();BigInteger bits=selected.tag().and(BigInteger.ONE.shiftLeft(tagWidth).subtract(BigInteger.ONE));
            for(int i=0;i<value.pieces().size();i++){var piece=value.pieces().get(i);if(piece.path().size()==1&&piece.path().get(0).kind().equals("VARIANT_TAG")){
                long shift=Math.multiplyExact(Math.subtractExact(piece.byteOffset(),variant.tagOffset().longValueExact()),8);b.literal(value.registers().get(i),bits.shiftRight(Math.toIntExact(shift)).and(BigInteger.ONE.shiftLeft(piece.bitWidth()).subtract(BigInteger.ONE)));
            }}
            insert(b,value,tail,new R8LegalIR.PathStep("VARIANT_PAYLOAD",selected.id(),"",selected.tag().toString()),variant.payloadOffset().longValueExact());tagged.add(value);
        }
        Slot fixed=null;var layout=env.layouts().get(pack.id());
        if(pack.kind()==TypeKind.DYNAMIC_ARRAY){if(!pack.elementTypeId().equals(element.id())||!R8NativeAggregateDynamic.supports(env.graph(),element))throw invalid("Native cursor dynamic pack has no exact storable tagged element");}
        else if(pack.kind()==TypeKind.ARRAY){
            if(!pack.elementTypeId().equals(element.id())||!layout.repeat().count().equals(BigInteger.valueOf(tagged.size())))throw invalid("Native cursor fixed array pack arity/element differs");fixed=slot(b,target);
            for(int i=0;i<tagged.size();i++)insert(b,fixed,tagged.get(i),new R8LegalIR.PathStep("ARRAY",element.id(),Integer.toString(i),""),Math.multiplyExact(layout.repeat().stride().longValueExact(),i));
        }else if(List.of(TypeKind.RECORD,TypeKind.TUPLE).contains(pack.kind())){
            var fields=layout.slots().stream().filter(field->field.typeId()!=null).toList();if(fields.size()!=tagged.size())throw invalid("Native cursor fixed structural pack arity differs");fixed=slot(b,target);
            for(int i=0;i<fields.size();i++){var field=fields.get(i);if(!field.typeId().equals(element.id()))throw invalid("Native cursor structural element TypeId differs");insert(b,fixed,tagged.get(i),new R8LegalIR.PathStep(field.kind(),field.id(),"",""),field.offset().longValueExact());}
        }else throw invalid("Native cursor pack requires its adopted typed dynamic/fixed representation");
        return new Pending(entry,decoded,target,tagged,fixed,countTarget,sequenceTarget,actual.actualCount(),actual.actualTypes());
    }
    private static Slot exact(Slot value,SlotShape expected){
        if(value==null||value.type()!=expected.type())throw invalid("Actual native cursor supplemental slot TypeId differs");
        return R8NativeValueFrame.rebind(value,expected.logical(),expected.type(),expected.pieces().stream().map(piece->piece.piece()).toList());
    }
    /** The actual private ValueFrame argument bank includes all fixed, pack and declared metadata slots in source order. */
    static List<Slot> complete(R8WordBuilder b,Environment env,Pending pending,List<Slot> fixed,ContentRef binding,Materialized actual,R8EvidenceStore store,Label unknown){
        FunctionEntry entry=pending.entry();if(entry.graph()!=env.graph()||fixed.size()!=entry.function().signature().parameters().size())throw invalid("Actual native cursor fixed parameter population differs");store.verifyPresent(binding);
        if(pending.dynamic()||pending.countTarget()!=null||pending.sequenceTarget()!=null){if(actual==null||!binding.equals(actual.binding()))throw invalid("Actual native cursor allocation/metadata conversion belongs to another binding plan");}
        Map<String,Slot> inputs=new LinkedHashMap<>();for(int i=0;i<fixed.size();i++){var shape=entry.args().slots().get(i);inputs.put(shape.logical().id(),exact(fixed.get(i),shape));}
        Slot packed;if(pending.dynamic()){
            packed=exact(actual.dynamic(),pending.target());nonzero(b,Objects.requireNonNull(actual.dynamicObservation()),unknown);
            Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);Label bad=b.label("native-cursor-pack-backing-unresolved"),ready=b.label("native-cursor-pack-backing-ready");
            acquire(b,gate);var view=R8NativeDynamicLowering.view(b,packed.managed(),env,directory,bad);constant(b,view.borrowed(),0,bad);equal(b,view.length(),pending.actualCount(),bad);equal(b,view.capacity(),pending.actualCount(),bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
        }else{packed=exact(pending.fixed(),pending.target());if(actual!=null&&(actual.dynamic()!=null||actual.dynamicObservation()!=null))throw invalid("Fixed structural cursor pack cannot substitute dynamic allocation");}
        if(inputs.putIfAbsent(pending.target().logical().id(),packed)!=null)throw invalid("Native cursor pack aliases a fixed parameter identity");
        if(pending.countTarget()!=null){Slot count=exact(actual.count(),pending.countTarget());nonzero(b,Objects.requireNonNull(actual.countObservation()),unknown);if(inputs.putIfAbsent(pending.countTarget().logical().id(),count)!=null)throw invalid("Duplicate native cursor count slot");}
        else if(actual!=null&&(actual.count()!=null||actual.countObservation()!=null))throw invalid("Unrequested native cursor count conversion");
        if(pending.sequenceTarget()!=null){Slot sequence=exact(actual.sequence(),pending.sequenceTarget());nonzero(b,Objects.requireNonNull(actual.sequenceObservation()),unknown);if(inputs.putIfAbsent(pending.sequenceTarget().logical().id(),sequence)!=null)throw invalid("Duplicate native cursor type sequence slot");}
        else if(actual!=null&&(actual.sequence()!=null||actual.sequenceObservation()!=null))throw invalid("Unrequested native cursor sequence conversion");
        List<Slot> ordered=new ArrayList<>();for(var shape:entry.args().slots()){Slot value=inputs.remove(shape.logical().id());if(value==null)throw invalid("Actual native cursor private argument slot unavailable");ordered.add(value);}
        if(!inputs.isEmpty())throw invalid("Unexpected native cursor argument bank values");R8NativeValueFrame.validateRegisters(b,entry.graph(),entry.args(),ordered,unknown);return List.copyOf(ordered);
    }
}
