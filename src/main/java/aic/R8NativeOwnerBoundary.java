package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Exact active owner roots of a typed boundary bank. */
final class R8NativeOwnerBoundary {
    private R8NativeOwnerBoundary(){}
    record Leaf(int ordinal,int descriptorIndex,List<R8LegalIR.PathStep> path,Type type,R8NativeOwnerForest.Root root,int lengthIndex,int capacityIndex){
        Leaf{path=List.copyOf(path);}
    }
    record Plan(int ordinal,Slot snapshot,List<Leaf> leaves){Plan{leaves=List.copyOf(leaves);}}
    private static boolean owner(Type type){return type.linear()&&(type.kind()==TypeKind.DYNAMIC_ARRAY||type.kind()==TypeKind.REFERENCE&&type.field("ownership").equals("OWNER"));}
    static boolean needsTransport(Slot source){return source.pieces().stream().anyMatch(piece->owner(piece.type()));}
    static Plan plan(R8WordBuilder b,Environment env,int ordinal,Slot source,Label invalid){
        if(ordinal<0)throw invalid("Owner boundary slot ordinal invalid");
        Slot snapshot=new Slot(source.id(),source.type(),source.pieces(),R8NativeValueLowering.snapshotActive(b,env.graph(),source,invalid));
        List<Leaf> leaves=new ArrayList<>();
        for(int i=0;i<source.pieces().size();i++){
            var piece=source.pieces().get(i);Type type=piece.type();if(!owner(type))continue;
            if(!type.movable()||piece.bitWidth()!=64)throw invalid("Exact movable owner descriptor carrier required");
            List<Integer> indices=component(snapshot,piece.path(),type);
            if(indices.get(0)!=i)continue;
            int count=type.kind()==TypeKind.DYNAMIC_ARRAY?3:1;if(indices.size()!=count)throw invalid("Exact owner descriptor carrier geometry differs");
            for(int j=0;j<count;j++){var word=source.pieces().get(indices.get(j));if(word.bitWidth()!=64||word.byteOffset()!=piece.byteOffset()+8L*j)throw invalid("Owner descriptor words are not in adopted carrier order");}
            Reg active=R8NativeSharedBoundary.activePath(b,env.graph(),snapshot,piece.path(),type),descriptor=snapshot.registers().get(i),length=null,capacity=null;
            int lengthIndex=-1,capacityIndex=-1;
            if(type.kind()==TypeKind.DYNAMIC_ARRAY){lengthIndex=indices.get(1);capacityIndex=indices.get(2);length=snapshot.registers().get(lengthIndex);capacity=snapshot.registers().get(capacityIndex);}
            else if(R8TypedCore.bool(type.definition(),"nullable"))active=and(b,active,not(b,eq(b,descriptor,b.literal(0))));
            Reg element=type.kind()==TypeKind.DYNAMIC_ARRAY?env.index(b,env.graph().type(type.elementTypeId())):null;
            leaves.add(new Leaf(ordinal,i,piece.path(),type,new R8NativeOwnerForest.Root(descriptor,env.index(b,type),active,null,length,capacity,element),lengthIndex,capacityIndex));
        }
        return new Plan(ordinal,snapshot,leaves);
    }
    private static List<Integer> component(Slot slot,List<R8LegalIR.PathStep> path,Type type){
        List<Integer> indices=new ArrayList<>();for(int j=0;j<slot.pieces().size();j++){
            var word=slot.pieces().get(j);if(word.path().equals(path)&&word.type().id().equals(type.id()))indices.add(j);
        }if(indices.isEmpty())throw invalid("Exact owner component path absent");return indices;
    }
    static List<R8NativeOwnerForest.Root> roots(List<Plan> plans){return plans.stream().flatMap(plan->plan.leaves().stream()).map(Leaf::root).toList();}
    /** Replace only the admitted active owner leaves, preserving actual source dynamic extents and other handoff carriers. */
    static List<Slot> replace(R8WordBuilder b,Graph graph,List<Plan> plans,List<Slot> handed,R8NativeOwnerForest.Prepared prepared,Label unknown){
        List<Slot> result=new ArrayList<>(handed);int index=0;
        for(Plan plan:plans){
            Slot original=result.get(plan.ordinal());if(!original.type().id().equals(plan.snapshot().type().id()))throw invalid("Owner boundary recipient TypeId differs");
            List<Reg> registers=new ArrayList<>(R8NativeValueLowering.snapshotActive(b,graph,original,unknown));
            for(Leaf leaf:plan.leaves()){
                Reg replacement=prepared.replacements().get(index++);List<Integer> target=component(original,leaf.path(),leaf.type());
                if(target.size()!=(leaf.lengthIndex()<0?1:3))throw invalid("Owner recipient exact carrier geometry differs");
                Slot recipient=new Slot(original.id(),original.type(),original.pieces(),registers);
                Reg sourceActive=R8NativeSharedBoundary.activePath(b,graph,plan.snapshot(),leaf.path(),leaf.type());
                Reg targetActive=R8NativeSharedBoundary.activePath(b,graph,recipient,leaf.path(),leaf.type());equal(b,sourceActive,targetActive,unknown);
                Label inactive=b.label("owner-boundary-inactive-leaf"),done=b.label("owner-boundary-owner-argument-ready");b.branchZero(leaf.root().active(),inactive);
                nonzero(b,replacement,unknown);b.move(registers.get(target.get(0)),replacement);
                if(leaf.lengthIndex()>=0){b.move(registers.get(target.get(1)),leaf.root().length());b.move(registers.get(target.get(2)),leaf.root().capacity());}
                b.jump(done);b.mark(inactive);constant(b,replacement,0,unknown);constant(b,registers.get(target.get(0)),0,unknown);b.mark(done);
            }
            result.set(plan.ordinal(),new Slot(original.id(),original.type(),original.pieces(),registers));
        }
        if(index!=prepared.replacements().size())throw invalid("Owner boundary root receipt population differs");return List.copyOf(result);
    }
}
