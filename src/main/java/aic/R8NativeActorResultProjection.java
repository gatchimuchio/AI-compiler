package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeHelperPlans.FrameShape;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeHelperPlans.PacketChoice;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Exact typed projection between independently selected producer and recipient frames. */
final class R8NativeActorResultProjection {
    private R8NativeActorResultProjection(){}

    record Source(FunctionEntry function,FrameShape layout,PacketChoice choice,R8NativeHelperPlans.ActorTerminalSource canonical){
        Source(FunctionEntry function,FrameShape layout,PacketChoice choice){this(function,layout,choice,null);}
        Source{Objects.requireNonNull(function);Objects.requireNonNull(layout);if(canonical!=null&&(canonical.selected().entry()!=function||canonical.layout()!=layout||choice!=null))throw invalid("Exact registered caller canonical terminal packet source differs");}
        FunctionEntry packetOwner(){return canonical==null?function:canonical.caller();}
        boolean canonicalPacket(){return canonical!=null||layout==function.actorTerminal();}
    }
    record Plan(Source actual,Environment source,FrameShape destination,List<Integer> wordMap,int tag,boolean failure){
        Plan(Source actual,Environment source,FrameShape destination,List<Integer> wordMap,int tag){this(actual,source,destination,wordMap,tag,false);}
        Plan{wordMap=List.copyOf(wordMap);}
        Slot project(R8WordBuilder b,Slot value){
            if(failure)throw invalid("Actual verified ServiceError material required for failure projection");
            var shape=destination.slots().get(0);List<Reg> words=new ArrayList<>();
            for(int index:wordMap){if(index>=0){if(value==null)throw invalid("Missing actual projected actor result word");words.add(value.registers().get(index));}else words.add(b.literal(index==-2?tag:0));}
            return new Slot(shape.logical(),shape.type(),shape.pieces().stream().map(R8NativeHelperPlans.PieceShape::piece).toList(),words);
        }
    }

    static Plan plan(R8WordBuilder b,Environment recipient,R8NativeActorResultTransport.Boundary join,
                     R8NativeActorResultTransport.Escrow escrow,Source supplied,FrameShape destination,Label unavailable,Label unknown){
        var function=supplied.function();var selected=supplied.layout();var choice=supplied.choice();
        constant(b,join.functionIndex(b),function.functionIndex(),unknown);
        R8NativeActorResultTransport.verifyLayout(b,join,selected,unknown);
        if(function.graph().target()!=recipient.graph().target()||function.graph().functions().get(function.function().id())!=function.function())throw invalid("Exact accepted producer function and target required");
        FunctionEntry packetOwner=supplied.packetOwner();Environment source=new Environment(packetOwner.graph(),packetOwner.layouts(),packetOwner.typeIndices(),recipient.context(),escrow.child(),escrow.sourceScope());
        registry(source,recipient);
        Type terminal=destination.slots().get(0).type();Type result=function.function().signature().resultType();String resultId=result==null||result.isVoid()?"void":result.id();
        if(!terminal.id().equals(R8ResultTypes.helperId("ActorTerminalValue",List.of(resultId))))throw invalid("Recipient actor terminal type differs from selected producer signature");
        if(packetOwner!=function){Environment callee=new Environment(function.graph(),function.layouts(),function.typeIndices(),recipient.context(),escrow.child(),escrow.sourceScope());verifySharedType(callee,source,resultId);}
        types(source,recipient,resultId,new HashSet<>());
        if(supplied.canonicalPacket()){
            if(choice!=null||selected.packet()!=null||selected.slots().size()!=1)throw invalid("Exact actual producer terminal variant required");
            types(source,recipient,selected.slots().get(0).type().id(),new HashSet<>());
            return new Plan(supplied,source,destination,map(recipient,selected.slots().get(0),destination.slots().get(0),null),-1);
        }
        if(choice==null||selected.packet()==null||!selected.packet().choices().contains(choice))throw invalid("Actual selected private actor completion required");
        R8NativeActorResultTransport.internalTerminal(b,join.terminalKind(b),choice,unknown);
        if(selected==function.result()&&choice.equals(selected.packet().normal())){
            // DP09 error.return carries the exact declared R variant in this normal machine packet. It remains RETURNED, even with the declared error tag.
            var payload=terminal.components().stream().filter(c->c.id().equals("RETURNED")).findFirst().orElseThrow(()->invalid("Exact RETURNED member required"));
            if(choice.slotIndex()<0){if(payload.typeId()!=null)throw invalid("Void producer completion cannot provide actor payload");return new Plan(supplied,source,destination,map(recipient,null,destination.slots().get(0),"RETURNED"),0);}
            var from=selected.slots().get(choice.slotIndex());if(!Objects.equals(payload.typeId(),from.type().id()))throw invalid("Actual private return payload TypeId differs");
            return new Plan(supplied,source,destination,map(recipient,from,destination.slots().get(0),"RETURNED"),0);
        }
        if(selected==function.actorStatus()&&choice.kind().equals("ACTOR_STATUS_CANCELLED"))return new Plan(supplied,source,destination,map(recipient,null,destination.slots().get(0),"CANCELLED"),2);
        if(selected==function.actorStatus()&&Set.of("ACTOR_STATUS_FAILED","ACTOR_STATUS_TRAPPED","ACTOR_STATUS_TIMEOUT","ACTOR_STATUS_LIMIT").contains(choice.kind()))
            return new Plan(supplied,source,destination,List.of(),-1,true);
        // A private escaping exception packet still in its original escrow cannot be silently discarded.
        throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Visible actor failure requires actual status custody and a separately registered typed exception disposition");
    }

    /** Actual canonical producer RETURNED must wrap the complete normal machine R, including its declared error tag. */
    static void verifyReturned(R8WordBuilder b,Environment env,R8NativeHelperPlans.FunctionEntry function,Slot privateValue,FrameShape destination,Slot canonical,Label unknown){
        var source=new Environment(function.graph(),function.layouts(),function.typeIndices(),env.context(),env.actor(),env.scope());if(function.function().signature().resultType()!=null)verifySharedType(source,env,function.function().signature().resultType().id());
        var choice=function.result().packet().normal();var from=choice.slotIndex()<0?null:function.result().slots().get(choice.slotIndex());
        if((privateValue==null)!=(from==null))throw invalid("Actual private normal result payload presence differs");
        var words=map(env,from,destination.slots().get(0),"RETURNED");
        for(int i=0;i<words.size();i++){int index=words.get(i);Reg expected=index>=0?privateValue.registers().get(index):b.literal(0);equal(b,canonical.registers().get(i),expected,unknown);}
    }

    static void verifySharedType(Environment source,Environment recipient,String typeId){registry(source,recipient);types(source,recipient,typeId,new HashSet<>());}

    private static void registry(Environment source,Environment recipient){
        Map<Long,String> names=new HashMap<>();for(var entry:source.nativeTypeIndices().entrySet())names.put(entry.getValue(),entry.getKey());
        for(var entry:recipient.nativeTypeIndices().entrySet()){String old=names.get(entry.getValue());if(old!=null&&!old.equals(entry.getKey()))throw invalid("Protected runtime TypeId index aliases distinct producer and recipient types");}
    }
    private static void types(Environment source,Environment recipient,String id,Set<String> seen){
        if(!seen.add(id)||id.equals("void"))return;Type a=source.graph().types().get(id),c=recipient.graph().types().get(id);
        if(a==null||c==null||a.kind()!=c.kind()||a.copyable()!=c.copyable()||a.movable()!=c.movable()||a.linear()!=c.linear()||a.comparable()!=c.comparable()||a.nominalState()!=c.nominalState()||!a.components().equals(c.components())||!R8NumericDomain.wireValue(a.definition()).equals(R8NumericDomain.wireValue(c.definition()))||!Objects.equals(source.nativeTypeIndices().get(id),recipient.nativeTypeIndices().get(id))||!source.layouts().get(id).equals(recipient.layouts().get(id)))throw invalid("Producer and recipient exact type/layout/registry identity differs: "+id);
        for(var member:a.components())if(member.typeId()!=null)types(source,recipient,member.typeId(),seen);
        switch(a.kind()){
            case ARRAY,VECTOR,DYNAMIC_ARRAY->types(source,recipient,a.elementTypeId(),seen);
            case REFERENCE,RAW_PTR->types(source,recipient,a.referentTypeId(),seen);
            case TASK,THREAD->types(source,recipient,a.field("result_type"),seen);
            case VARIANT->types(source,recipient,a.field("tag_type"),seen);
            case FUNCTION_REF->{var first=source.graph().signatures().get(a.field("signature"));var second=recipient.graph().signatures().get(c.field("signature"));if(first==null||second==null||!R8NumericDomain.wireValue(first.syntax()).equals(R8NumericDomain.wireValue(second.syntax())))throw invalid("Producer and recipient function reference signature differs");for(var param:first.parameters())types(source,recipient,param.type().id(),seen);if(first.resultType()!=null)types(source,recipient,first.resultType().id(),seen);}
            default->{ }
        }
    }
    private static List<Integer> map(Environment recipient,R8NativeHelperPlans.SlotShape from,R8NativeHelperPlans.SlotShape to,String alternative){
        List<Integer> words=new ArrayList<>();Set<Integer> used=new HashSet<>();long payloadOffset=alternative==null?0:recipient.layouts().get(to.type().id()).variant().payloadOffset().longValueExact();
        for(var destination:to.pieces()){
            var target=destination.piece();var path=target.path();
            if(alternative!=null){
                if(path.size()==1&&path.get(0).kind().equals("VARIANT_TAG")){if(target.bitWidth()!=8)throw invalid("Actor terminal discriminator width differs");words.add(-2);continue;}
                if(path.isEmpty()||!path.get(0).kind().equals("VARIANT_PAYLOAD"))throw invalid("Unexpected actor terminal projection path");
                if(!path.get(0).id().equals(alternative)){words.add(-1);continue;}path=path.subList(1,path.size());
            }
            if(from==null)throw invalid("Observed no-payload actor terminal cannot supply a typed piece");int match=-1;
            for(int i=0;i<from.pieces().size();i++){var actual=from.pieces().get(i).piece();if(actual.path().equals(path)&&actual.type().id().equals(target.type().id())&&actual.bitWidth()==target.bitWidth()&&actual.byteOffset()==target.byteOffset()-payloadOffset&&representation(actual.representation()).equals(representation(target.representation()))){if(match!=-1)throw invalid("Ambiguous exact actor terminal piece projection");match=i;}}
            if(match<0||!used.add(match))throw invalid("Actual actor terminal piece missing or repeated");words.add(match);
        }
        if(from!=null&&used.size()!=from.pieces().size())throw invalid("Actor terminal projection loses an actual source piece");return List.copyOf(words);
    }
    private static String representation(String value){return Set.of("RAW_BITS","TYPED_COMPONENT").contains(value)?"VALUE_BITS":value;}
}
