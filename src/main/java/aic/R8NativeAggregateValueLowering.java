package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Logical SSA aggregate transitions, preserving active paths and actual protected leaf identity. */
final class R8NativeAggregateValueLowering {
    private static final Set<String> OPERATIONS=Set.of("value.copy","value.move","select","array.construct","record.construct","tuple.construct","union.construct","variant.construct",
            "array.extract","record.extract","tuple.extract","union.extract","variant.extract","array.insert","record.insert","tuple.insert","union.insert","variant.insert",
            "array.eq","record.eq","tuple.eq","union.eq","variant.eq");
    private enum Transfer { COPY, MOVE, OBSERVE }
    private record Child(R8LegalIR.PathStep path,Type type,long offset,BigInteger tag){}
    private record RefKey(Reg present,Reg allocation,Reg generation,Reg offset){}
    private R8NativeAggregateValueLowering(){}
    private static boolean aggregate(Type type){return Set.of(TypeKind.ARRAY,TypeKind.VECTOR,TypeKind.RECORD,TypeKind.TUPLE,TypeKind.UNION,TypeKind.VARIANT).contains(type.kind());}
    private static boolean supported(Graph graph,Type type){
        if(type==null)return true;if(R8NativeManagedLowering.supportsProtectedLeaf(type)||R8NativeSsaCarrier.supports(type))return true;
        return switch(type.kind()){
            case VOID,BOOL,INT,FLOAT->true;
            case ARRAY,VECTOR->supported(graph,graph.type(type.elementTypeId()));
            case RECORD,TUPLE,UNION,VARIANT->type.components().stream().allMatch(c->c.typeId()==null||supported(graph,graph.type(c.typeId())));
            default->false;
        };
    }
    static boolean supports(Graph graph,Node node,List<Type> operands){
        Type result=node.resultType();return OPERATIONS.contains(node.opId())&&supported(graph,result)&&operands.stream().allMatch(t->supported(graph,t))&&
                (result!=null&&(aggregate(result)||R8NativeSsaCarrier.supports(result)||node.opId().equals("select")&&R8NativeManagedLowering.supportsProtectedLeaf(result))||operands.stream().anyMatch(t->aggregate(t)||R8NativeSsaCarrier.supports(t)));
    }
    private static List<Child> children(Environment env,Type type){
        var layout=env.layouts().get(type.id());List<Child> result=new ArrayList<>();
        if(type.kind()==TypeKind.ARRAY||type.kind()==TypeKind.VECTOR){
            Type element=env.graph().type(type.elementTypeId());long stride=Math.multiplyExact(layout.repeat().stride().longValueExact(),8),count=layout.repeat().count().longValueExact();
            for(long i=0;i<count;i++)result.add(new Child(new R8LegalIR.PathStep(type.kind().name(),element.id(),Long.toString(i),""),element,Math.multiplyExact(stride,i),null));
        }else if(type.kind()==TypeKind.VARIANT){
            for(var component:type.components()){
                if(component.typeId()==null)result.add(new Child(new R8LegalIR.PathStep("VARIANT_PAYLOAD",component.id(),"",component.tag().toString()),null,Math.multiplyExact(layout.variant().payloadOffset().longValueExact(),8),component.tag()));
                else{var slot=layout.slots().stream().filter(s->s.id().equals(component.id())&&s.kind().equals("VARIANT_PAYLOAD")).findFirst().orElseThrow(()->invalid("Exact variant payload layout missing"));result.add(child(env,slot));}
            }
        }else for(var slot:layout.slots())if(slot.typeId()!=null&&!slot.kind().equals("VARIANT_TAG"))result.add(child(env,slot));
        return List.copyOf(result);
    }
    private static Child child(Environment env,R8LogicalLayout.Slot slot){return new Child(new R8LegalIR.PathStep(slot.kind(),slot.id(),"",slot.activeTag()==null?"":slot.activeTag().toString()),env.graph().type(slot.typeId()),Math.multiplyExact(slot.offset().longValueExact(),8),slot.activeTag());}
    private static ValueShape sub(ValueShape shape,Child child){
        if(child.type()==null)return null;List<Piece> result=new ArrayList<>();for(Piece piece:shape.pieces())if(!piece.path().isEmpty()&&piece.path().get(0).equals(child.path()))result.add(new Piece(piece.register(),Math.subtractExact(piece.bitOffset(),child.offset()),piece.bitWidth(),piece.path().subList(1,piece.path().size())));
        return new ValueShape(child.type(),result);
    }
    private static ValueShape variantTag(Environment env,ValueShape value){
        var layout=env.layouts().get(value.type().id()).variant();Type type=env.graph().type(layout.tagType());long offset=Math.multiplyExact(layout.tagOffset().longValueExact(),8);List<Piece> pieces=new ArrayList<>();for(Piece piece:value.pieces())if(!piece.path().isEmpty()&&piece.path().get(0).kind().equals("VARIANT_TAG"))pieces.add(new Piece(piece.register(),Math.subtractExact(piece.bitOffset(),offset),piece.bitWidth(),piece.path().subList(1,piece.path().size())));return new ValueShape(type,pieces);
    }
    private static boolean tagged(Type type){return type.kind()==TypeKind.UNION||type.kind()==TypeKind.VARIANT;}
    private static Reg tagMatches(R8WordBuilder b,ValueShape tag,BigInteger value){
        Reg valid=b.literal(1);BigInteger bits=value.mod(BigInteger.ONE.shiftLeft(tag.type().width()));for(Piece piece:tag.pieces()){
            BigInteger expected=bits.shiftRight(Math.toIntExact(piece.bitOffset())).and(BigInteger.ONE.shiftLeft(piece.bitWidth()).subtract(BigInteger.ONE));valid=and(b,valid,eq(b,piece.register(),b.literal(expected)));
        }return valid;
    }
    private static Reg ordinal(R8WordBuilder b,Environment env,ValueShape value,List<Child> children,Label invalid){
        if(value.type().kind()==TypeKind.UNION){Reg identity=Objects.requireNonNull(value.activeIdentity(),"Actual union active identity missing");nonzero(b,identity,invalid);atMost(b,identity,b.literal(children.size()),invalid);return R8NativeGuardLowering.sub(b,identity,b.literal(1));}
        ValueShape tag=variantTag(env,value);Reg ordinal=b.fresh("aggregate-variant-ordinal");Label done=b.label("aggregate-variant-mapped");for(int i=0;i<children.size();i++){
            Label next=b.label("aggregate-variant-next");b.branchZero(tagMatches(b,tag,children.get(i).tag()),next);b.literal(ordinal,i);b.jump(done);b.mark(next);
        }b.jump(invalid);b.mark(done);return ordinal;
    }
    private static void publishTag(R8WordBuilder b,Environment env,ValueShape result,Child selected,int ordinal){
        if(result.type().kind()==TypeKind.UNION)b.literal(Objects.requireNonNull(result.activeIdentity()),ordinal+1);
        else{ValueShape tag=variantTag(env,result);BigInteger bits=selected.tag().mod(BigInteger.ONE.shiftLeft(tag.type().width()));for(Piece p:tag.pieces())b.literal(p.register(),bits.shiftRight(Math.toIntExact(p.bitOffset())).and(BigInteger.ONE.shiftLeft(p.bitWidth()).subtract(BigInteger.ONE)));}
    }
    private static void copyPieces(R8WordBuilder b,ValueShape input,ValueShape output){
        if(!input.type().equals(output.type())||input.pieces().size()!=output.pieces().size())throw invalid("Exact SSA component projection differs");
        for(Piece target:output.pieces()){
            Piece source=input.pieces().stream().filter(p->p.bitOffset()==target.bitOffset()&&p.bitWidth()==target.bitWidth()&&p.path().equals(target.path())).findFirst().orElseThrow(()->invalid("Actual SSA component piece absent"));b.move(target.register(),source.register());
        }
    }
    private static void clear(R8WordBuilder b,ValueShape output){if(output!=null)for(Piece p:output.pieces())b.literal(p.register(),0);}
    private static RefKey referenceKey(R8WordBuilder b,Environment env,Reg directory,ValueShape value,Label denied,Label unknown){
        Reg present=b.fresh("aggregate-reference-present"),allocation=b.fresh(),generation=b.fresh(),offset=b.fresh();Label absent=b.label("aggregate-reference-null"),done=b.label("aggregate-reference-live");b.branchZero(value.single(),absent);
        Reference reference=reference(b,directory,value.single(),env.index(b,value.type()),denied,unknown);equal(b,field(b,reference.descriptor(),"DescriptorHeader","owner_actor_id"),env.actor(),denied);equal(b,field(b,reference.descriptor(),"DescriptorHeader","scope_id"),env.scope(),denied);b.literal(present,1);b.move(allocation,reference.allocationId());b.move(generation,reference.generation());b.move(offset,reference.offset());b.jump(done);
        b.mark(absent);if(!R8TypedCore.bool(value.type().definition(),"nullable"))b.jump(denied);else for(Reg r:List.of(present,allocation,generation,offset))b.literal(r,0);b.mark(done);return new RefKey(present,allocation,generation,offset);
    }
    /** A single edge owns the uniqueness inventory for every simultaneously transferred Phi. */
    record PhiOwners(Reg identities,Reg count,int capacity){}
    static PhiOwners phiOwners(R8WordBuilder b,int pieceBound){int capacity=Math.max(1,pieceBound);Reg identities=b.scratch(Math.multiplyExact(8L,capacity),8).base(),count=b.fresh("phi-linear-owner-count");b.literal(count,0);return new PhiOwners(identities,count,capacity);}
    private static final class Transaction {
        final R8WordBuilder b;final Environment env;final Node node;final R8NativeSsaCarrier.Authority authority;final Reg directory,gate,owners,count;final int capacity;final Label unavailable,denied,unknown,range,inactive;
        Transaction(R8WordBuilder b,Environment env,Node node,R8NativeSsaCarrier.Authority authority,Reg directory,Reg gate,List<ValueShape> inputs,Label unavailable,Label denied,Label unknown,Label range,Label inactive){this(b,env,node,authority,directory,gate,inputs,unavailable,denied,unknown,range,inactive,null);}
        Transaction(R8WordBuilder b,Environment env,Node node,R8NativeSsaCarrier.Authority authority,Reg directory,Reg gate,List<ValueShape> inputs,Label unavailable,Label denied,Label unknown,Label range,Label inactive,PhiOwners shared){
            this.b=b;this.env=env;this.node=node;this.authority=authority;this.directory=directory;this.gate=gate;this.unavailable=unavailable;this.denied=denied;this.unknown=unknown;this.range=range;this.inactive=inactive;if(shared==null){int bound=0;for(ValueShape input:inputs)if(input.type().linear())bound=Math.addExact(bound,input.pieces().size());shared=phiOwners(b,bound);}capacity=shared.capacity();owners=shared.identities();count=shared.count();
        }
        void unique(Reg identity){
            Label done=b.label("aggregate-owner-unique"),scan=b.label("aggregate-owner-duplicate-scan"),insert=b.label("aggregate-owner-record");b.branchZero(identity,done);Reg index=b.fresh();b.literal(index,0);b.mark(scan);b.branchZero(ult(b,index,count),insert);Reg prior=loadWord(b,checkedAdd(b,owners,checkedMultiply(b,index,8,unknown),unknown),0);constant(b,eq(b,prior,identity),0,denied);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(insert);require(b,ult(b,count,b.literal(capacity)),unknown);b.storeWord(checkedAdd(b,owners,checkedMultiply(b,count,8,unknown),unknown),0,identity);b.move(count,add(b,count,b.literal(1)));b.mark(done);
        }
        void leaf(ValueShape input,ValueShape output,Transfer transfer){
            Type type=input.type();if(transfer==Transfer.COPY&&!type.copyable()||transfer==Transfer.MOVE&&!type.movable())throw invalid("Exact selected component transfer not admitted");
            if(R8NativeManagedLowering.supportsProtectedLeaf(type)){
                if(transfer==Transfer.OBSERVE&&type.kind()==TypeKind.REFERENCE)referenceKey(b,env,directory,input,denied,unknown);
                else{var actual=R8NativeManagedLowering.protectedValue(b,env,directory,input,denied,unknown);if(transfer==Transfer.MOVE&&type.linear()){
                    R8NativeManagedLowering.guardStoredOwner(b,directory,actual.id(),b.literal(0),denied,unknown);R8NativeManagedLowering.guardCleanup(b,directory,actual.id(),b.literal(0),denied,unknown);unique(actual.id());
                }}
            }else if(R8NativeSsaCarrier.supports(type)){
                Reg identity=R8NativeSsaCarrier.validate(b,env,directory,node,input,transfer==Transfer.MOVE,authority,unavailable,denied,unknown);if(transfer==Transfer.MOVE&&type.linear())unique(identity);
            }if(output!=null)copyPieces(b,input,output);
        }
        void transfer(ValueShape input,ValueShape output,Transfer kind){
            if(input==null||input.type().isVoid())return;if(output!=null&&!input.type().equals(output.type()))throw invalid("Actual SSA aggregate component type differs");Type type=input.type();
            if(kind==Transfer.COPY&&!type.copyable()||kind==Transfer.MOVE&&!type.movable())throw invalid("Actual aggregate transfer violates selected type ownership");
            if(!aggregate(type)){leaf(input,output,kind);return;}if(input.pieces().isEmpty())return;List<Child> rows=children(env,type);
            if(tagged(type)){
                Reg selected=ordinal(b,env,input,rows,denied);Label done=b.label("aggregate-active-path-transferred");for(int i=0;i<rows.size();i++){
                    Child child=rows.get(i);Label next=b.label("aggregate-active-path-next");b.branchZero(eq(b,selected,b.literal(i)),next);if(output!=null)publishTag(b,env,output,child,i);if(child.type()!=null)transfer(sub(input,child),output==null?null:sub(output,child),childKind(kind,child.type()));b.jump(done);b.mark(next);
                }b.jump(denied);b.mark(done);
            }else for(Child child:rows)transfer(sub(input,child),output==null?null:sub(output,child),childKind(kind,child.type()));
        }
        private Transfer childKind(Transfer parent,Type child){return parent==Transfer.MOVE&&!child.linear()&&child.copyable()?Transfer.COPY:parent;}
        void compare(ValueShape a,ValueShape other,Label unequal){
            Type type=a.type();if(!type.equals(other.type())||!type.comparable())throw invalid("Exact comparable aggregate component required");if(a.pieces().isEmpty())return;
            if(aggregate(type)){List<Child> rows=children(env,type);if(tagged(type)){
                Reg x=ordinal(b,env,a,rows,denied),y=ordinal(b,env,other,rows,denied);equal(b,x,y,unequal);Label done=b.label("aggregate-active-equality");for(int i=0;i<rows.size();i++){Child child=rows.get(i);Label next=b.label("aggregate-equality-next");b.branchZero(eq(b,x,b.literal(i)),next);if(child.type()!=null)compare(sub(a,child),sub(other,child),unequal);b.jump(done);b.mark(next);}b.jump(denied);b.mark(done);
            }else for(Child child:rows)compare(sub(a,child),sub(other,child),unequal);return;}
            if(type.kind()==TypeKind.BYTES||type.kind()==TypeKind.STRING){var x=R8NativeManagedLowering.immutable(b,a,env,directory,unknown);var y=R8NativeManagedLowering.immutable(b,other,env,directory,unknown);equal(b,x.length(),y.length(),unequal);Reg index=b.fresh();b.literal(index,0);Label scan=b.label("aggregate-byte-equality"),done=b.label("aggregate-byte-equal");b.mark(scan);b.branchZero(ult(b,index,x.length()),done);equal(b,loadByte(b,add(b,x.address(),index),0),loadByte(b,add(b,y.address(),index),0),unequal);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);return;}
            if(R8NativeSsaCarrier.supports(type)){constant(b,R8NativeSsaCarrier.equal(b,env,directory,node,a,other,authority,unavailable,denied,unknown),1,unequal);return;}
            if(type.kind()==TypeKind.REFERENCE){var x=referenceKey(b,env,directory,a,denied,unknown);var y=referenceKey(b,env,directory,other,denied,unknown);equal(b,x.present(),y.present(),unequal);equal(b,x.allocation(),y.allocation(),unequal);equal(b,x.generation(),y.generation(),unequal);equal(b,x.offset(),y.offset(),unequal);return;}
            if(type.kind()==TypeKind.FLOAT){int width=type.width();long absolute=width==32?0x7fff_ffffL:Long.MAX_VALUE,exponent=width==32?0x7f80_0000L:0x7ff0_0000_0000_0000L,fraction=width==32?0x007f_ffffL:0x000f_ffff_ffff_ffffL;Reg x=a.single(),y=other.single();for(Reg r:List.of(x,y)){Reg nan=and(b,eq(b,and(b,r,b.literal(exponent)),b.literal(exponent)),not(b,eq(b,and(b,r,b.literal(fraction)),b.literal(0))));constant(b,nan,0,unequal);}Reg zeros=and(b,eq(b,and(b,x,b.literal(absolute)),b.literal(0)),eq(b,and(b,y,b.literal(absolute)),b.literal(0)));require(b,binary(b,"OR",zeros,eq(b,x,y)),unequal);return;}
            if(type.kind()!=TypeKind.BOOL&&type.kind()!=TypeKind.INT&&type.kind()!=TypeKind.VOID)throw invalid("No adopted aggregate logical equality for this leaf");for(int i=0;i<a.pieces().size();i++)equal(b,a.pieces().get(i).register(),other.pieces().get(i).register(),unequal);
        }
    }
    private static Transfer consume(Type type){return type.linear()?Transfer.MOVE:Transfer.COPY;}
    private static Transfer transferAttr(Node node){return Transfer.valueOf(R8TypedCore.text(node.attributes(),"transfer"));}
    private static int selected(Node node,List<Child> children,Type type){
        for(int i=0;i<children.size();i++){Child child=children.get(i);if(type.kind()==TypeKind.UNION&&child.path().id().equals(R8TypedCore.text(node.attributes(),"member")))return i;
            if(type.kind()==TypeKind.VARIANT&&child.tag().equals(new BigInteger(R8TypedCore.text(R8TypedCore.record(node.attributes().field("tag")),"value"))))return i;
            if(!tagged(type)&&type.kind()!=TypeKind.ARRAY&&child.path().id().equals(R8TypedCore.text(R8TypedCore.record(node.operands().get(1)),"id")))return i;}
        throw invalid("Exact selected aggregate field/member/tag absent");
    }
    private static void component(Transaction tx,Node node,List<ValueShape> operands,ValueShape output){
        String op=node.opId();ValueShape source=operands.get(0);Type type=source.type();boolean insert=op.endsWith(".insert");
        // A repeated zero-carrier subtree has no runtime owner or active tag to copy, but its exact index guard still applies.
        if(type.kind()==TypeKind.ARRAY&&source.pieces().isEmpty()){Reg index=operands.get(1).single();require(tx.b,ult(tx.b,index,tx.b.literal(tx.env.layouts().get(type.id()).repeat().count())),tx.range);return;}
        List<Child> rows=children(tx.env,type);if(tagged(type)){
            int chosen=selected(node,rows,type);Child child=rows.get(chosen);if(insert){ordinal(tx.b,tx.env,source,rows,tx.denied);publishTag(tx.b,tx.env,output,child,chosen);if(child.type()!=null)tx.transfer(operands.get(1),sub(output,child),consume(child.type()));}
            else{equal(tx.b,ordinal(tx.b,tx.env,source,rows,tx.denied),tx.b.literal(chosen),tx.inactive);if(child.type()!=null)tx.transfer(sub(source,child),output,transferAttr(node));}return;
        }
        if(type.kind()!=TypeKind.ARRAY){int chosen=selected(node,rows,type);componentAt(tx,node,operands,output,rows,chosen);return;}
        Reg index=operands.get(1).single();require(tx.b,ult(tx.b,index,tx.b.literal(rows.size())),tx.range);Label done=tx.b.label("aggregate-index-selected");for(int i=0;i<rows.size();i++){
            Label next=tx.b.label("aggregate-index-next");tx.b.branchZero(eq(tx.b,index,tx.b.literal(i)),next);componentAt(tx,node,operands,output,rows,i);tx.b.jump(done);tx.b.mark(next);
        }tx.b.jump(tx.denied);tx.b.mark(done);
    }
    private static void componentAt(Transaction tx,Node node,List<ValueShape> operands,ValueShape output,List<Child> children,int chosen){
        ValueShape source=operands.get(0);Child child=children.get(chosen);if(node.opId().endsWith(".extract")){tx.transfer(sub(source,child),output,transferAttr(node));return;}
        for(int i=0;i<children.size();i++){Child current=children.get(i);if(i==chosen){ValueShape replacement=operands.get(source.type().kind()==TypeKind.ARRAY?2:1);tx.transfer(replacement,sub(output,current),consume(current.type()));}
            else tx.transfer(sub(source,current),sub(output,current),Transfer.COPY);}
    }
    /** During the actual Phi admission, validate the selected active managed value and accumulate unique owner IDs without changing an SSA carrier. */
    static void preflightPhi(R8WordBuilder b,Node phi,ValueShape source,Environment env,R8NativeSsaCarrier.Authority authority,PhiOwners edge,Label invalid){
        if(!phi.opId().equals("phi")||phi.resultType()!=source.type())throw invalid("Exact selected typed Phi source required");env.actualContext();Reg directory=directory(b,env.context(),invalid),gate=directoryLock(b,directory);
        Label refused=b.label("phi-ownership-refused"),done=b.label("phi-ownership-preflight");acquire(b,gate);Transaction tx=new Transaction(b,env,phi,authority,directory,gate,List.of(source),refused,refused,refused,refused,refused,edge);
        tx.transfer(source,null,source.type().linear()?Transfer.MOVE:Transfer.COPY);release(b,gate);b.jump(done);b.mark(refused);release(b,gate);b.jump(invalid);b.mark(done);
    }
    static Reg emit(R8WordBuilder b,Node node,List<ValueShape> inputs,ValueShape result,Environment env,R8NativeSsaCarrier.Authority authority){
        if(!supports(env.graph(),node,inputs.stream().map(ValueShape::type).toList()))throw invalid("Exact supported aggregate SSA operation required");env.actualContext();Label refused=b.label("aggregate-ssa-runtime-unavailable"),unavailable=b.label("aggregate-ssa-carrier-unavailable"),denied=b.label("aggregate-ssa-ownership-denied"),unknown=b.label("aggregate-ssa-evidence-unknown"),range=b.label("aggregate-ssa-index-range"),inactive=b.label("aggregate-ssa-inactive"),done=b.label("aggregate-ssa-result");Reg status=b.fresh("aggregate-ssa-status"),directory=directory(b,env.context(),refused),gate=directoryLock(b,directory);acquire(b,gate);Transaction tx=new Transaction(b,env,node,Objects.requireNonNull(authority),directory,gate,inputs,unavailable,denied,unknown,range,inactive);clear(b,result);
        String op=node.opId();if(op.equals("value.copy")||op.equals("value.move"))tx.transfer(inputs.get(0),result,op.equals("value.move")?Transfer.MOVE:Transfer.COPY);
        else if(op.equals("select")){Reg condition=inputs.get(0).single();atMost(b,condition,b.literal(1),denied);Label otherwise=b.label("aggregate-select-false"),selected=b.label("aggregate-select-done");b.branchZero(condition,otherwise);tx.transfer(inputs.get(1),result,Transfer.COPY);b.jump(selected);b.mark(otherwise);tx.transfer(inputs.get(2),result,Transfer.COPY);b.mark(selected);}
        else if(op.endsWith(".construct")){
            Type type=result.type();if(result.pieces().isEmpty()){if(type.kind()==TypeKind.ARRAY&&!env.layouts().get(type.id()).repeat().count().equals(BigInteger.valueOf(inputs.size())))throw invalid("Exact zero-carrier array constructor population differs");}
            else{List<Child> rows=children(env,type);if(tagged(type)){int chosen=selected(node,rows,type);Child child=rows.get(chosen);publishTag(b,env,result,child,chosen);if(child.type()!=null)tx.transfer(inputs.get(0),sub(result,child),consume(child.type()));}
                else{if(rows.size()!=inputs.size())throw invalid("Exact aggregate constructor input population differs");for(int i=0;i<rows.size();i++)tx.transfer(inputs.get(i),sub(result,rows.get(i)),consume(rows.get(i).type()));}}
        }else if(op.endsWith(".extract")||op.endsWith(".insert"))component(tx,node,inputs,result);
        else if(op.endsWith(".eq")){tx.transfer(inputs.get(0),null,Transfer.OBSERVE);tx.transfer(inputs.get(1),null,Transfer.OBSERVE);Label unequal=b.label("aggregate-logical-unequal"),compared=b.label("aggregate-logical-equality");tx.compare(inputs.get(0),inputs.get(1),unequal);b.literal(result.single(),1);b.jump(compared);b.mark(unequal);b.literal(result.single(),0);b.mark(compared);}
        else throw invalid("Missing adopted aggregate SSA transition");release(b,gate);b.literal(status,0);b.jump(done);b.mark(denied);release(b,gate);b.literal(status,2);b.jump(done);b.mark(unknown);release(b,gate);b.literal(status,2);b.jump(done);b.mark(unavailable);release(b,gate);b.literal(status,3);b.jump(done);b.mark(refused);b.literal(status,3);b.jump(done);if(op.startsWith("array.")&&(op.endsWith(".extract")||op.endsWith(".insert"))){b.mark(range);release(b,gate);b.trap("INDEX_RANGE",null);}if((op.startsWith("union.")||op.startsWith("variant."))&&op.endsWith(".extract")){b.mark(inactive);release(b,gate);b.trap("INACTIVE_MEMBER_OR_INVALID_TAG",null);}b.mark(done);return status;
    }
}
