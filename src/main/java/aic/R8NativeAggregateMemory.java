package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeMemoryTransaction.AccessPlan;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Exact active logical tree, protected leaf validation, and grouped typed-cell publication. */
final class R8NativeAggregateMemory {
    private static final String CELL="TypedCellRecord",STEP="PathStepRecord",SLICE="SliceDescriptor";
    private record Key(Reg kind,Reg low,Reg high,Reg tagType){}
    private record Branch(Reg active,Key key,ValueShape value,long offset,List<Key> suffix,BigInteger tag,int ordinal){}
    private record Node(Type type,ValueShape value,long offset,List<Key> suffix,Reg active,Reg typeIndex,Reg cell,Reg owner,Reg descriptor,Reg member,Reg tagPresent,Reg tagType,Reg tagLow,Reg tagHigh){}
    private record ZeroGroup(R8NativeCellLowering.Bound recipe,long offset,List<Key> suffix,Reg active){}
    private record ZeroPublication(ZeroGroup group,Reg firstCell,Reg firstSlice){}
    private record Context(R8WordBuilder b,Environment env,Reg directory,AccessPlan access,Table ids,Table cells,Table base,boolean read,boolean move,Label ownership,Label uninitialized,Label invalid,List<Node> nodes,List<ZeroGroup> zeroGroups,
                           R8NativeOrdinaryDispatch.Binding binding,aic.R8TypedCore.Node source,Label unavailable,Label limit,DynamicBinding dynamic,DynamicBacking backing,Reg index,Reg crossScope){}
    record Values(Environment env,AccessPlan access,ValueShape value,Table ids,Table cells,Table base,List<Node> nodes,List<ZeroGroup> zeroGroups,Reg count,Reg pathBytes,Reg indexBytes,Reg backingBytes){Values{nodes=List.copyOf(nodes);zeroGroups=List.copyOf(zeroGroups);}}
    /** A single exact selected dynamic element, with no published allocation, descriptor, row or path implied. */
    record ArrayElement(Environment env,ValueShape value,Reg index,List<Node> nodes,List<ZeroGroup> zeroGroups,Reg cellCount,Reg pathBytes){ArrayElement{nodes=List.copyOf(nodes);zeroGroups=List.copyOf(zeroGroups);}}
    /** Caller-selected grouped protected cell/SliceDescriptor blocks and path/index backing, with mutable precharged publication cursors. */
    record ArrayRows(Reg cellBase,Reg sliceBase,Reg cellListBase,Reg cellCharge,Reg pathCharge,Reg nextCell,Reg nextSlice,Reg rowIndex,Reg pathCursor){}
    @FunctionalInterface interface OwnedLeafVisitor {void visit(Type type,Reg cell,Reg descriptor);}
    /** Exact selected current or privately prepared dynamic backing. The future backing is the allocator's actual reserved identity, never a fabricated reference. */
    record DynamicBacking(Reg allocation,Reg generation,Reg descriptor,Reg ownerActor,Reg ownerScope,Reg lifetime,Reg base,Reg extent,Reg length,Reg capacity,Reg charge,long stride,boolean future,boolean ordinarySource){
        DynamicBacking{if(stride<0||ordinarySource&&future)throw invalid("Exact stored element or ordinary projection geometry required");}
        DynamicBacking(Reg allocation,Reg generation,Reg descriptor,Reg ownerActor,Reg ownerScope,Reg lifetime,Reg base,Reg extent,Reg length,Reg capacity,Reg charge,long stride,boolean future){this(allocation,generation,descriptor,ownerActor,ownerScope,lifetime,base,extent,length,capacity,charge,stride,future,false);}
    }
    record DynamicLocation(DynamicBacking backing,Reg index,Reg lower,Reg upper,Reg typeIndex,Reg bits,Reg cellId,Reg pathId,Reg pathGeneration,List<R8NativeOrdinaryDispatch.StoragePathStep> path,boolean read,boolean move,
                           Reg projectionDescriptor,Reg projectionLease,Reg projectionPath,Reg projectionPathGeneration){DynamicLocation{path=List.copyOf(path);}}
    record DynamicGrant(Reg runtime,Reg run,Reg ledgerGeneration,Reg authority,Reg actor,Reg actorGeneration,Reg scope,Reg frame,Reg occurrence,Reg admissionOrdinal,Reg sourceSite,
                        DynamicLocation location,Reg scopeProof,Reg storagePolicy,Reg authorization,Reg reservation){}
    interface DynamicAuthority extends R8NativeSsaCarrier.Authority {
        /** Actual pre-admitted source/destination lifetime, scope/escape and exact logical path authority. No external effect is dispatched under the directory gate. */
        DynamicGrant storage(R8WordBuilder b,Environment env,Reg directory,aic.R8TypedCore.Node source,ValueShape value,DynamicLocation exact,Label unavailable,Label denied,Label unknown);
    }
    record DynamicBinding(DynamicAuthority authority,aic.R8TypedCore.Node source,Label unavailable,R8NativeDynamicOrdinaryRead.Reader ordinaryRead,R8NativeDynamicSpecialRead.Reader specialRead,AccessPlan projection){
        DynamicBinding(DynamicAuthority authority,aic.R8TypedCore.Node source,Label unavailable){this(authority,source,unavailable,null,null,null);}
        DynamicBinding(DynamicAuthority authority,aic.R8TypedCore.Node source,Label unavailable,R8NativeDynamicOrdinaryRead.Reader ordinaryRead){this(authority,source,unavailable,ordinaryRead,null,null);}
        DynamicBinding(DynamicAuthority authority,aic.R8TypedCore.Node source,Label unavailable,R8NativeDynamicOrdinaryRead.Reader ordinaryRead,R8NativeDynamicSpecialRead.Reader specialRead){this(authority,source,unavailable,ordinaryRead,specialRead,null);}
    }
    private record CellChange(Reg base,Reg count,boolean move){}
    record Move(Values values,CellChange changes,R8NativeMemoryTransaction.BitmapPlan bitmap){}
    record Store(Values values,CellChange changes,R8NativeMemoryTransaction.BitmapPlan bitmap){}
    record Publication(Values values,R8NativeCellLowering.Block cells,Reg firstCell,Reg indexId,Reg priorIndexId,Reg retirement,Reg address,Reg charge,Reg indexAddress,List<Reg> cellIds,List<Reg> sliceIds,List<Reg> pathAddresses,List<ZeroPublication> zeroGroups){Publication{cellIds=List.copyOf(cellIds);sliceIds=List.copyOf(sliceIds);pathAddresses=List.copyOf(pathAddresses);zeroGroups=List.copyOf(zeroGroups);}}
    private R8NativeAggregateMemory(){}
    private static Reg code(R8WordBuilder b,String type,String selected){return b.literal(R8NativeSidecars.enumCode(type,selected));}
    private static boolean aggregate(Type type){return switch(type.kind()){case ARRAY,VECTOR,RECORD,TUPLE,UNION,VARIANT->true;default->false;};}
    private static boolean zeroWithoutCarrier(Graph g,Type t){return switch(t.kind()){
        case RECORD,TUPLE->t.components().stream().allMatch(c->zeroWithoutCarrier(g,g.type(c.typeId())));
        case ARRAY->new BigInteger(t.field("length")).signum()==0||zeroWithoutCarrier(g,g.type(t.elementTypeId()));
        default->false;};}
    private static boolean supported(Graph graph,Type t){
        if(R8NativeManagedLowering.supportsProtectedLeaf(t)||specialCarrier(t))return true;
        return switch(t.kind()){
            case BOOL,INT,FLOAT->true;
            case ARRAY->supported(graph,graph.type(t.elementTypeId()));
            case VECTOR->supported(graph,graph.type(t.elementTypeId()));
            case RECORD,TUPLE,UNION,VARIANT->t.components().stream().allMatch(c->c.typeId()==null||supported(graph,graph.type(c.typeId())));
            default->false;
        };
    }
    static boolean supports(Graph graph,Type t){return specialCarrier(t)||aggregate(t)&&supported(graph,t)&&!R8NativeOrdinaryDispatch.supportsPlain(graph,t);}
    private static boolean specialCarrier(Type type){return type.kind()==TypeKind.RAW_PTR||type.kind()==TypeKind.FUNCTION_REF||type.kind()==TypeKind.REFERENCE&&!R8NativeManagedLowering.supportsProtectedLeaf(type);}
    static boolean requiresDynamicCarrier(Graph graph,Type type){
        if(specialCarrier(type))return true;return switch(type.kind()){
            case ARRAY,VECTOR->requiresDynamicCarrier(graph,graph.type(type.elementTypeId()));
            case RECORD,TUPLE,UNION,VARIANT->type.components().stream().anyMatch(c->c.typeId()!=null&&requiresDynamicCarrier(graph,graph.type(c.typeId())));
            default->false;
        };
    }
    static boolean supportsArrayElement(Graph graph,Type type){
        if(R8NativeManagedLowering.supportsProtectedLeaf(type)||specialCarrier(type))return true;
        return switch(type.kind()){
            case ARRAY,VECTOR->supportsArrayElement(graph,graph.type(type.elementTypeId()));
            case RECORD,TUPLE,UNION,VARIANT->type.components().stream().allMatch(c->c.typeId()==null||supportsArrayElement(graph,graph.type(c.typeId())));
            case BOOL,INT,FLOAT->true;
            default->false;
        };
    }
    static boolean scopeBound(Graph graph,Type type){
        if(type.linear()||type.kind()==TypeKind.REFERENCE||type.kind()==TypeKind.RAW_PTR)return true;
        return switch(type.kind()){
            case ARRAY,VECTOR->scopeBound(graph,graph.type(type.elementTypeId()));
            case RECORD,TUPLE,UNION,VARIANT->type.components().stream().anyMatch(c->c.typeId()!=null&&scopeBound(graph,graph.type(c.typeId())));
            default->false;
        };
    }
    private static ValueShape project(ValueShape source,Type target,String kind,String id,String index,long offset){
        List<Piece> result=new ArrayList<>();long bits=Math.multiplyExact(offset,8);
        for(Piece p:source.pieces())if(!p.path().isEmpty()){
            var key=p.path().get(0);if(key.kind().equals(kind)&&key.id().equals(id)&&(index==null||index.equals(key.index())))result.add(new Piece(p.register(),Math.subtractExact(p.bitOffset(),bits),p.bitWidth(),p.path().subList(1,p.path().size())));
        }
        return new ValueShape(target,result);
    }
    private static Reg loadPiece(R8WordBuilder b,Reg address,Piece p){
        if((p.bitOffset()&7)!=0||(p.bitWidth()&7)!=0)throw invalid("Exact native typed memory byte piece required");
        Reg word=b.fresh();b.literal(word,0);for(int n=0;n<p.bitWidth()/8;n++){
            Reg octet=loadByte(b,address,p.bitOffset()/8+n);b.move(word,binary(b,"OR",word,n==0?octet:binary(b,"SHL",octet,b.literal(n*8L))));
        }return word;
    }
    private static void storePiece(R8WordBuilder b,Reg address,Piece p){
        if((p.bitOffset()&7)!=0||(p.bitWidth()&7)!=0)throw invalid("Exact native typed memory byte piece required");
        for(int n=0;n<p.bitWidth()/8;n++)b.storeByte(address,p.bitOffset()/8+n,n==0?p.register():binary(b,"LSHR",p.register(),b.literal(n*8L)));
    }
    private static void init(Context c,long offset,long count){
        R8WordBuilder b=c.b();Access a=c.access().access();long end=Math.addExact(offset,count);atMost(b,b.literal(end),a.size(),c.invalid());
        if(count!=0)initialized(b,c.directory(),new Access(add(b,a.address(),b.literal(offset)),add(b,a.offset(),b.literal(offset)),b.literal(count),a.allocation(),a.initMap()),c.uninitialized(),c.invalid());
    }
    private static void readPieces(Context c,ValueShape v,long offset){for(Piece p:v.pieces()){
        if(!p.path().isEmpty())throw invalid("Nested logical piece escaped exact aggregate projection");init(c,Math.addExact(offset,p.bitOffset()/8),p.bitWidth()/8);c.b().move(p.register(),loadPiece(c.b(),add(c.b(),c.access().access().address(),c.b().literal(offset)),p));
    }}
    private static Reg pathMatches(Context c,Table actual,List<Key> suffix){
        R8WordBuilder b=c.b();Reg result=b.fresh(),i=b.fresh();b.literal(result,0);b.literal(i,0);Label scan=b.label("aggregate-base-path"),tail=b.label("aggregate-path-tail"),done=b.label("aggregate-path-match");
        b.branchZero(eq(b,actual.used(),checkedAdd(b,c.base().used(),b.literal(suffix.size()),c.invalid())),done);b.mark(scan);b.branchZero(ult(b,i,c.base().used()),tail);
        Reg a=row(b,actual,i,c.invalid()),base=row(b,c.base(),i,c.invalid());for(int n=0;n<R8NativeSidecars.stride(STEP);n+=8)b.branchZero(eq(b,loadWord(b,a,n),loadWord(b,base,n)),done);b.move(i,add(b,i,b.literal(1)));b.jump(scan);
        b.mark(tail);for(int j=0;j<suffix.size();j++){
            Reg path=row(b,actual,add(b,c.base().used(),b.literal(j)),c.invalid());Key k=suffix.get(j);for(int n=0;n<4;n++)b.branchZero(eq(b,loadWord(b,path,n*8L),List.of(k.kind(),k.low(),k.high(),k.tagType()).get(n)),done);
        }b.literal(result,1);b.mark(done);return result;
    }
    private static Reg cell(Context c,Node n,boolean required){
        R8WordBuilder b=c.b();Reg found=b.fresh(),i=b.fresh();b.literal(found,0);b.literal(i,0);Reference ref=c.access().reference();Reg lower=add(b,ref.offset(),b.literal(n.offset())),upper=checkedAdd(b,lower,b.literal(c.env().layouts().get(n.type().id()).size()),c.invalid());
        Label scan=b.label("aggregate-cell-scan"),next=b.label("aggregate-cell-next"),done=b.label("aggregate-cell-found");b.mark(scan);b.branchZero(ult(b,i,c.ids().used()),done);Reg item=lookup(b,c.cells(),loadWord(b,row(b,c.ids(),i,c.invalid()),0),c.invalid());
        equal(b,field(b,item,CELL,"allocation_id"),ref.allocationId(),c.invalid());equal(b,field(b,item,CELL,"generation"),ref.generation(),c.invalid());
        b.branchZero(and(b,eq(b,field(b,item,CELL,"type_index"),n.typeIndex()),and(b,eq(b,field(b,item,CELL,"lower"),lower),eq(b,field(b,item,CELL,"upper"),upper))),next);
        Table path=slice(b,c.directory(),field(b,item,CELL,"path_slice"),"PATH_STEP",c.invalid());b.branchZero(pathMatches(c,path,n.suffix()),next);Reg state=field(b,item,CELL,"value_state");constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,c.invalid());
        b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","VALID")),next);constant(b,found,0,c.invalid());expectedField(b,item,CELL,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED"),c.uninitialized());b.move(found,item);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);if(required)nonzero(b,found,c.uninitialized());return found;
    }
    private static Reg registry(Context c,Type t){
        R8WordBuilder b=c.b();Reg index=c.env().index(b,t),row=lookup(b,table(b,c.directory(),"TypeLayoutRecord",c.invalid()),index,c.invalid());var layout=c.env().layouts().get(t.id());
        expectedField(b,row,"TypeLayoutRecord","kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE",t.kind().wire()),c.invalid());equal(b,field(b,row,"TypeLayoutRecord","size_bytes"),b.literal(layout.size()),c.invalid());equal(b,field(b,row,"TypeLayoutRecord","alignment_bytes"),b.literal(layout.alignment()),c.invalid());equal(b,field(b,row,"TypeLayoutRecord","stride_bytes"),b.literal(layout.stride()),c.invalid());constant(b,and(b,field(b,row,"TypeLayoutRecord","lifecycle_flags"),b.literal(1)),1,c.invalid());return row;
    }
    private static Key memberKey(Context c,Type parent,Reg registry,R8LogicalLayout.Slot slot,Reg typeIndex){
        R8WordBuilder b=c.b();Reg identity=R8NativeArenaAllocator.identity(b,c.directory(),field(b,registry,"TypeLayoutRecord","nominal_type_id"),field(b,registry,"TypeLayoutRecord","kind"),slot.id(),c.invalid());
        String keyKind=switch(parent.kind()){case RECORD->"FIELD";case TUPLE->"POSITION";case UNION->"MEMBER";case VARIANT->"VARIANT_TAG";default->throw invalid("Exact aggregate member kind required");};
        Reg kind=code(b,"ENUM_PATH_KIND",keyKind),lo=identity,hi=b.literal(0),tagType=b.literal(0);if(parent.kind()==TypeKind.VARIANT){Type tag=c.env().graph().type(parent.field("tag_type"));BigInteger bits=slot.activeTag().mod(BigInteger.ONE.shiftLeft(tag.width()));lo=b.literal(bits.and(BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE)));hi=b.literal(bits.shiftRight(64));tagType=c.env().index(b,tag);}
        Table components=slice(b,c.directory(),field(b,registry,"TypeLayoutRecord","component_map"),"COMPONENT",c.invalid());Reg i=b.fresh(),found=b.fresh();b.literal(i,0);b.literal(found,0);String k="ComponentRecord";
        Label scan=b.label("aggregate-member-scan"),next=b.label("aggregate-member-next"),done=b.label("aggregate-member-ready");b.mark(scan);b.branchZero(ult(b,i,components.used()),done);Reg row=row(b,components,i,c.invalid());b.branchZero(eq(b,field(b,row,k,"component_id"),identity),next);constant(b,found,0,c.invalid());b.literal(found,1);
        equal(b,field(b,row,k,"component_kind"),kind,c.invalid());equal(b,field(b,row,k,"element_type_index"),typeIndex,c.invalid());equal(b,field(b,row,k,"byte_offset"),b.literal(slot.offset()),c.invalid());equal(b,field(b,row,k,"byte_extent"),b.literal(slot.size()),c.invalid());
        if(parent.kind()==TypeKind.VARIANT){equal(b,field(b,row,k,"tag_type_index"),tagType,c.invalid());equal(b,field(b,row,k,"tag_lo"),lo,c.invalid());equal(b,field(b,row,k,"tag_hi"),hi,c.invalid());}
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,found,c.invalid());return new Key(kind,lo,hi,tagType);
    }
    private static Reg activeTag(R8WordBuilder b,ValueShape tag,BigInteger value){BigInteger bits=value.mod(BigInteger.ONE.shiftLeft(tag.type().width()));Reg match=b.literal(1);for(Piece p:tag.pieces())match=and(b,match,eq(b,p.register(),b.literal(bits.shiftRight(Math.toIntExact(p.bitOffset())).and(BigInteger.ONE.shiftLeft(p.bitWidth()).subtract(BigInteger.ONE)))));return match;}
    private static List<R8NativeOrdinaryDispatch.StoragePathStep> carrierPath(Node node){return node.suffix().stream().map(k->new R8NativeOrdinaryDispatch.StoragePathStep(k.kind(),k.low(),k.high(),k.tagType())).toList();}
    private static void storageGrant(Context c,Node node,Reg bits,R8NativeOrdinaryDispatch.StorageGrant grant){
        R8WordBuilder b=c.b();var current=R8NativeActorLowering.currentIdentity(b,c.env().context(),c.invalid());Reference ref=c.access().reference();Reg lower=checkedAdd(b,ref.offset(),b.literal(node.offset()),c.invalid()),upper=checkedAdd(b,lower,b.literal(c.env().layouts().get(node.type().id()).size()),c.invalid());
        List<Reg> found=List.of(grant.runtimeInstance(),grant.runLedger(),grant.ledgerGeneration(),grant.authority(),grant.actor(),grant.actorGeneration(),grant.scope(),grant.sourceSite(),grant.occurrence(),grant.admissionOrdinal(),grant.allocation(),grant.allocationGeneration(),grant.lower(),grant.upper(),grant.lifetime(),grant.typeIndex(),grant.bits());
        List<Reg> expect=List.of(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.actorId(),current.actorGeneration(),current.actorScope(),c.binding().sourceSite(),current.occurrenceSequence(),current.admissionOrdinal(),ref.allocationId(),ref.generation(),lower,upper,ref.life(),node.typeIndex(),bits);
        for(int i=0;i<found.size();i++)equal(b,found.get(i),expect.get(i),c.invalid());equal(b,current.actorGeneration(),c.binding().actorGeneration(),c.invalid());equal(b,current.actorScope(),c.binding().managed().scope(),c.invalid());constant(b,grant.read(),c.read()?1:0,c.invalid());constant(b,grant.move(),c.move()?1:0,c.invalid());nonzero(b,grant.evidence(),c.unavailable());
        equal(b,grant.basePathId(),field(b,c.base().descriptor(),SLICE,"slice_id"),c.invalid());equal(b,grant.basePathGeneration(),field(b,c.base().descriptor(),SLICE,"generation"),c.invalid());
        if(grant.path().size()!=node.suffix().size())throw invalid("Exact carrier grant path population differs");for(int i=0;i<grant.path().size();i++){var foundStep=grant.path().get(i);Key expected=node.suffix().get(i);for(int j=0;j<4;j++)equal(b,List.of(foundStep.kind(),foundStep.low(),foundStep.high(),foundStep.tagType()).get(j),List.of(expected.kind(),expected.low(),expected.high(),expected.tagType()).get(j),c.invalid());}
    }
    private static Reg identity(Context c,Reg id,String namespace,String exact){
        R8WordBuilder b=c.b();Reg row=lookup(b,table(b,c.directory(),"IdentityRecord",c.invalid()),id,c.invalid());expectedField(b,row,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE",namespace),c.invalid());
        if(exact!=null){byte[] ascii=exact.getBytes(java.nio.charset.StandardCharsets.US_ASCII);if(ascii.length==0||!exact.equals(new String(ascii,java.nio.charset.StandardCharsets.US_ASCII)))throw invalid("Exact identity ASCII geometry required");constant(b,field(b,row,"IdentityRecord","byte_count"),ascii.length,c.invalid());Table data=slice(b,c.directory(),field(b,row,"IdentityRecord","exact_ascii_bytes"),"BYTE",c.invalid());constant(b,data.used(),ascii.length,c.invalid());for(int i=0;i<ascii.length;i++)constant(b,loadByte(b,data.base(),i),ascii[i]&255,c.invalid());}
        return row;
    }
    private static void rawCarrier(Context c,Node node){
        R8WordBuilder b=c.b();Reg bits=node.value().single(),lower=checkedAdd(b,c.access().reference().offset(),b.literal(node.offset()),c.invalid());var authority=c.binding().authority().rawStorage(b,c.binding().runtime(),c.directory(),c.source(),c.access(),node.type(),carrierPath(node),lower,bits,c.read(),c.move(),c.unavailable(),c.ownership(),c.invalid());storageGrant(c,node,bits,authority.storage());
        nonzero(b,authority.scopeAuthority(),c.unavailable());Reg scope=lookup(b,table(b,c.directory(),"IdentityRecord",c.invalid()),authority.unsafeScope(),c.invalid()),kind=field(b,scope,"IdentityRecord","namespace_kind");
        require(b,binary(b,"OR",eq(b,kind,code(b,"ENUM_ID_NAMESPACE","SCOPE")),eq(b,kind,code(b,"ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT"))),c.invalid());Reg profile=lookup(b,table(b,c.directory(),"ProfileRecord",c.invalid()),authority.targetProfile(),c.invalid());identity(c,field(b,profile,"ProfileRecord","id_index"),"PROFILE",b.target().id);
        Label bitsOnly=b.label("aggregate-raw-bits-only"),done=b.label("aggregate-raw-scope-ready"),noPin=b.label("aggregate-raw-no-pin");b.branchZero(authority.proofId(),bitsOnly);
        Reg proof=lookup(b,table(b,c.directory(),"RawProofRecord",c.invalid()),authority.proofId(),c.invalid());expectedField(b,proof,"RawProofRecord","width_bits",64,c.invalid());equal(b,field(b,proof,"RawProofRecord","address_bits"),bits,c.invalid());
        for(int i=0;i<5;i++)equal(b,field(b,proof,"RawProofRecord",List.of("target_profile","unsafe_scope","authority_record","generation","pin_lease").get(i)),List.of(authority.targetProfile(),authority.unsafeScope(),authority.proofAuthority(),authority.proofGeneration(),authority.pinLease()).get(i),c.invalid());
        nonzero(b,authority.proofAuthority(),c.invalid());nonzero(b,authority.proofGeneration(),c.invalid());b.branchZero(authority.pinLease(),noPin);
        Reg lease=lookup(b,table(b,c.directory(),"LeaseRecord",c.invalid()),authority.pinLease(),c.invalid());expectedField(b,lease,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),c.ownership());nonzero(b,field(b,lease,"LeaseRecord","pin_count"),c.ownership());equal(b,field(b,lease,"LeaseRecord","holder_scope"),authority.pinHolderScope(),c.ownership());Reg holder=lookup(b,table(b,c.directory(),"OwnerScopeRecord",c.invalid()),authority.pinHolderScope(),c.invalid());equal(b,field(b,holder,"OwnerScopeRecord","actor_id"),c.env().actor(),c.ownership());
        Reg allocation=lookup(b,table(b,c.directory(),"AllocationHeader",c.invalid()),field(b,lease,"LeaseRecord","allocation_id"),c.invalid());expectedField(b,allocation,"AllocationHeader","state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),c.ownership());equal(b,field(b,allocation,"AllocationHeader","generation"),field(b,lease,"LeaseRecord","generation"),c.ownership());Reg base=field(b,allocation,"AllocationHeader","physical_base");pointer(b,base,1,c.invalid());
        Reg lo=checkedAdd(b,base,field(b,lease,"LeaseRecord","lower"),c.invalid()),hi=checkedAdd(b,base,field(b,lease,"LeaseRecord","upper"),c.invalid());atMost(b,lo,bits,c.ownership());atMost(b,bits,hi,c.ownership());b.jump(done);b.mark(noPin);constant(b,authority.pinHolderScope(),0,c.invalid());b.jump(done);
        b.mark(bitsOnly);for(Reg r:List.of(authority.proofGeneration(),authority.proofAuthority(),authority.pinLease(),authority.pinHolderScope()))constant(b,r,0,c.invalid());b.mark(done);
        // Only the raw bits are stored. Even an independently admitted optional pin is never encoded as a descriptor or synthesized on read.
    }
    private static void functionCarrier(Context c,Node node){
        R8WordBuilder b=c.b();Reg descriptor=node.value().single(),lower=checkedAdd(b,c.access().reference().offset(),b.literal(node.offset()),c.invalid());var authority=c.binding().authority().functionStorage(b,c.binding().runtime(),c.directory(),c.source(),c.access(),node.type(),carrierPath(node),lower,descriptor,c.read(),c.move(),c.unavailable(),c.ownership(),c.invalid());storageGrant(c,node,descriptor,authority.storage());
        nonzero(b,authority.codeEvidence(),c.unavailable());nonzero(b,authority.moduleLiveness(),c.unavailable());nonzero(b,authority.codeIdentity(),c.invalid());Reg row=valueDescriptor(b,c.directory(),descriptor,"function_ref",node.typeIndex(),c.ownership()),payload=fixedPayload(b,c.directory(),row,"FUNCTION_REF_PAYLOAD",c.invalid());
        equal(b,field(b,payload,"FunctionRefPayload","code_identity"),authority.codeIdentity(),c.invalid());equal(b,field(b,payload,"FunctionRefPayload","module_generation"),authority.moduleGeneration(),c.invalid());identity(c,authority.moduleIdentity(),"MODULE",null);
        Reg gen=identity(c,authority.moduleGeneration(),"MODULE_GENERATION",null);equal(b,field(b,gen,"IdentityRecord","module_index"),authority.moduleIdentity(),c.invalid());Reg function=lookup(b,table(b,c.directory(),"IdentityRecord",c.invalid()),authority.functionIdentity(),c.invalid()),namespace=field(b,function,"IdentityRecord","namespace_kind");require(b,binary(b,"OR",eq(b,namespace,code(b,"ENUM_ID_NAMESPACE","FUNCTION")),eq(b,namespace,code(b,"ENUM_ID_NAMESPACE","IMPORT"))),c.invalid());equal(b,field(b,function,"IdentityRecord","module_index"),authority.moduleIdentity(),c.invalid());identity(c,authority.signatureIdentity(),"CALL_SIGNATURE",node.type().field("signature"));identity(c,authority.abiIdentity(),"PROFILE",node.type().field("abi"));
        b.move(node.descriptor(),descriptor);if(c.read()){equal(b,field(b,node.cell(),CELL,"descriptor_id"),descriptor,c.invalid());constant(b,field(b,node.cell(),CELL,"owner_scope"),0,c.invalid());}
    }
    private static void qualifiedReferenceCarrier(Context c,Node node){
        R8WordBuilder b=c.b();Reg descriptor=node.value().single(),lower=checkedAdd(b,c.access().reference().offset(),b.literal(node.offset()),c.invalid());var authority=c.binding().authority().qualifiedReferenceStorage(b,c.binding().runtime(),c.directory(),c.source(),c.access(),node.type(),carrierPath(node),lower,descriptor,c.read(),c.move(),c.unavailable(),c.ownership(),c.invalid());storageGrant(c,node,descriptor,authority.storage());
        Reg actual=R8NativeSsaCarrier.validateStored(b,c.env(),c.directory(),c.source(),node.value(),node.type().linear()&&(!c.read()||c.move()),authority.carrierAuthority(),c.read()?node.cell():null,c.unavailable(),c.ownership(),c.invalid());b.move(node.descriptor(),actual);
        if(node.type().linear()){Label empty=b.label("qualified-storage-null-owner");b.branchZero(actual,empty);b.move(node.owner(),c.env().scope());b.mark(empty);}
        if(c.read()){equal(b,field(b,node.cell(),CELL,"descriptor_id"),actual,c.invalid());equal(b,field(b,node.cell(),CELL,"owner_scope"),node.owner(),c.invalid());}
        if(node.type().linear()&&(!c.read()||c.move()))for(Node prior:c.nodes()){if(prior==node)break;if(prior.type().linear()&&ownedCarrier(prior.type()))constant(b,and(b,prior.active(),and(b,not(b,eq(b,actual,b.literal(0))),eq(b,actual,prior.descriptor()))),0,c.ownership());}
    }
    private static void custodyReferenceCarrier(Context c,Node node){
        R8WordBuilder b=c.b();Reg id=node.value().single();Label ordinary=b.label("custody-qualified-current-scope"),empty=b.label("custody-qualified-null"),done=b.label("custody-qualified-validated");
        b.branchZero(c.crossScope(),ordinary);b.move(node.descriptor(),id);b.branchZero(id,empty);
        Reference reference=reference(b,c.directory(),id,node.typeIndex(),c.ownership(),c.invalid());R8NativeManagedLowering.liveIdentity(b,reference,node.type(),c.env(),c.directory(),c.ownership(),c.invalid());
        if(node.type().linear()){
            b.move(node.owner(),c.env().scope());R8NativeManagedLowering.guardStoredOwner(b,c.directory(),id,c.read()?node.cell():b.literal(0),c.ownership(),c.invalid());
            R8NativeManagedLowering.guardCleanup(b,c.directory(),id,c.read()?field(b,node.cell(),CELL,"cell_id"):b.literal(0),c.ownership(),c.invalid());
        }
        if(c.read()){equal(b,field(b,node.cell(),CELL,"descriptor_id"),id,c.invalid());equal(b,field(b,node.cell(),CELL,"owner_scope"),node.owner(),c.invalid());}b.jump(done);
        b.mark(empty);if(!R8TypedCore.bool(node.type().definition(),"nullable"))b.jump(c.ownership());else if(c.read()){constant(b,field(b,node.cell(),CELL,"descriptor_id"),0,c.invalid());constant(b,field(b,node.cell(),CELL,"owner_scope"),0,c.invalid());}b.jump(done);
        b.mark(ordinary);qualifiedReferenceCarrier(c,node);b.mark(done);
    }
    private static boolean ownedCarrier(Type type){return R8NativeManagedLowering.supportsProtectedLeaf(type)||type.kind()==TypeKind.REFERENCE;}
    private static List<Reg> backingWords(DynamicBacking b){return List.of(b.allocation(),b.generation(),b.descriptor(),b.ownerActor(),b.ownerScope(),b.lifetime(),b.base(),b.extent(),b.length(),b.capacity(),b.charge());}
    private static DynamicGrant dynamicStorage(R8WordBuilder b,Environment env,Reg directory,DynamicBinding binding,Node node,DynamicBacking backing,Reg index,Reg cell,boolean read,boolean move,Label denied,Label invalid){
        if(binding==null||binding.authority()==null){b.jump(binding==null?invalid:binding.unavailable());return null;}
        if(read&&backing.future())throw invalid("A future allocation cannot provide an actual stored carrier");
        R8NativeActorLowering.IdentityCurrent current=R8NativeActorLowering.currentIdentity(b,env.context(),invalid);
        boolean scopedRead=read&&!move&&binding.specialRead()!=null;
        if(scopedRead)binding.specialRead().verifyBacking(b,backing,index,invalid);
        else{equal(b,current.actorId(),backing.ownerActor(),denied);equal(b,current.actorScope(),backing.ownerScope(),denied);}
        for(Reg r:List.of(backing.allocation(),backing.generation(),backing.descriptor(),backing.lifetime(),backing.charge()))nonzero(b,r,invalid);atMost(b,backing.length(),backing.capacity(),invalid);require(b,ult(b,index,backing.length()),denied);if(!backing.ordinarySource())equal(b,backing.extent(),checkedMultiply(b,backing.capacity(),backing.stride(),invalid),invalid);
        Reg scope=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),backing.ownerScope(),invalid);equal(b,field(b,scope,"OwnerScopeRecord","actor_id"),backing.ownerActor(),invalid);equal(b,field(b,scope,"OwnerScopeRecord","lifetime_id"),backing.lifetime(),invalid);checkedAdd(b,backing.base(),backing.extent(),invalid);
        if(!backing.future()){
            Reg a=lookup(b,table(b,directory,"AllocationHeader",invalid),backing.allocation(),invalid),state=field(b,a,"AllocationHeader","state");constant(b,eq(b,state,code(b,"ENUM_ALLOC_STATE","UNKNOWN")),0,invalid);constant(b,state,R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),denied);
            List<String> fields=List.of("generation","scope_id","owner_actor_id","lifetime_id","physical_base","size_bytes","charge_id");List<Reg> expected=List.of(backing.generation(),backing.ownerScope(),backing.ownerActor(),backing.lifetime(),backing.base(),backing.extent(),backing.charge());for(int i=0;i<fields.size();i++)equal(b,field(b,a,"AllocationHeader",fields.get(i)),expected.get(i),invalid);
            Reg descriptor=lookup(b,table(b,directory,"DescriptorHeader",invalid),backing.descriptor(),denied);expectedField(b,descriptor,"DescriptorHeader","state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),denied);
            equal(b,field(b,descriptor,"DescriptorHeader","owner_actor_id"),scopedRead?current.actorId():backing.ownerActor(),denied);equal(b,field(b,descriptor,"DescriptorHeader","scope_id"),scopedRead?current.actorScope():backing.ownerScope(),denied);
            if(backing.ordinarySource()){
                if(binding.projection()==null||!scopedRead)throw invalid("Actual ordinary source projection required");
                expectedField(b,descriptor,"DescriptorHeader","value_kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","reference"),invalid);
                Reference ref=binding.projection().reference();equal(b,ref.descriptor(),descriptor,invalid);equal(b,ref.allocationId(),backing.allocation(),invalid);equal(b,ref.generation(),backing.generation(),invalid);nonzero(b,ref.leaseId(),denied);constant(b,index,0,invalid);constant(b,backing.length(),1,invalid);constant(b,backing.capacity(),1,invalid);
            }else{
                expectedField(b,descriptor,"DescriptorHeader","value_kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","dynamic_array"),invalid);Reg payload=fixedPayload(b,directory,descriptor,"DYNAMIC_ARRAY_PAYLOAD",invalid);equal(b,field(b,payload,"DynamicArrayPayload","allocation_id"),backing.allocation(),invalid);equal(b,field(b,payload,"DynamicArrayPayload","generation"),backing.generation(),invalid);equal(b,field(b,payload,"DynamicArrayPayload","capacity"),backing.capacity(),invalid);
                // A growth destination has the admitted successor length, while its old descriptor remains unchanged until publication.
                if(read)equal(b,field(b,payload,"DynamicArrayPayload","length"),backing.length(),invalid);
            }
        }else constant(b,backing.generation(),1,invalid);
        // A projected load uses its actual protected reference prefix and an independently matched static relative suffix.
        AccessPlan projected=binding.projection();if(projected!=null&&(!read||move||!scopedRead))throw invalid("Exact projected dynamic COPY read required");
        Reg projectionId=b.literal(0),projectionLease=b.literal(0),projectionPath=b.literal(0),projectionPathGeneration=b.literal(0),baseCount=b.literal(0);
        Table prefix=null;Reg base=checkedMultiply(b,index,backing.stride(),invalid);
        List<Key> selectedPath=arrayPath(b,index,node.suffix());
        if(projected!=null){Reference ref=projected.reference();equal(b,ref.allocationId(),backing.allocation(),invalid);equal(b,ref.generation(),backing.generation(),invalid);
            projectionId=field(b,ref.descriptor(),"DescriptorHeader","descriptor_id");projectionLease=ref.leaseId();nonzero(b,projectionLease,denied);
            prefix=referencePath(b,directory,ref,invalid);projectionPath=field(b,prefix.descriptor(),SLICE,"slice_id");projectionPathGeneration=field(b,prefix.descriptor(),SLICE,"generation");baseCount=prefix.used();base=ref.offset();selectedPath=node.suffix();}
        Reg lower=checkedAdd(b,base,b.literal(node.offset()),invalid),upper=checkedAdd(b,lower,b.literal(env.layouts().get(node.type().id()).size()),invalid);atMost(b,upper,backing.extent(),invalid);
        if(projected!=null)atMost(b,upper,checkedAdd(b,projected.reference().offset(),projected.access().size(),invalid),invalid);
        List<R8NativeOrdinaryDispatch.StoragePathStep> path=selectedPath.stream().map(k->new R8NativeOrdinaryDispatch.StoragePathStep(k.kind(),k.low(),k.high(),k.tagType())).toList();Reg cellId=b.literal(0),pathId=b.literal(0),pathGeneration=b.literal(0);
        if(read){
            nonzero(b,cell,invalid);cellId=field(b,cell,CELL,"cell_id");equal(b,field(b,cell,CELL,"allocation_id"),backing.allocation(),invalid);equal(b,field(b,cell,CELL,"generation"),backing.generation(),invalid);equal(b,field(b,cell,CELL,"lower"),lower,invalid);equal(b,field(b,cell,CELL,"upper"),upper,invalid);equal(b,field(b,cell,CELL,"type_index"),node.typeIndex(),invalid);pathId=field(b,cell,CELL,"path_slice");Table actualPath=slice(b,directory,pathId,"PATH_STEP",invalid);pathGeneration=field(b,actualPath.descriptor(),SLICE,"generation");equal(b,actualPath.used(),checkedAdd(b,baseCount,b.literal(path.size()),invalid),invalid);
            if(prefix!=null){Reg i=b.literal(0);Label scan=b.label("projected-dynamic-prefix"),ready=b.label("projected-dynamic-prefix-ready");b.mark(scan);b.branchZero(ult(b,i,baseCount),ready);Reg a=row(b,actualPath,i,invalid),c=row(b,prefix,i,invalid);for(int j=0;j<4;j++)equal(b,loadWord(b,a,8L*j),loadWord(b,c,8L*j),invalid);b.move(i,checkedAdd(b,i,b.literal(1),invalid));b.jump(scan);b.mark(ready);}
            for(int i=0;i<path.size();i++){Reg row=row(b,actualPath,checkedAdd(b,baseCount,b.literal(i),invalid),invalid);var step=path.get(i);for(int j=0;j<4;j++)equal(b,loadWord(b,row,8L*j),List.of(step.kind(),step.low(),step.high(),step.tagType()).get(j),invalid);}
        }
        DynamicLocation location=new DynamicLocation(backing,index,lower,upper,node.typeIndex(),node.value().single(),cellId,pathId,pathGeneration,path,read,move,projectionId,projectionLease,projectionPath,projectionPathGeneration);DynamicGrant actual=binding.authority().storage(b,env,directory,binding.source(),node.value(),location,binding.unavailable(),denied,invalid);
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.actorId(),current.actorGeneration(),current.actorScope(),current.frameSlot(),current.occurrenceSequence(),current.admissionOrdinal());List<Reg> found=List.of(actual.runtime(),actual.run(),actual.ledgerGeneration(),actual.authority(),actual.actor(),actual.actorGeneration(),actual.scope(),actual.frame(),actual.occurrence(),actual.admissionOrdinal());for(int i=0;i<expected.size();i++)equal(b,found.get(i),expected.get(i),invalid);
        for(Reg r:List.of(actual.sourceSite(),actual.scopeProof(),actual.storagePolicy(),actual.authorization(),actual.reservation()))nonzero(b,r,binding.unavailable());DynamicLocation exact=actual.location();if(exact.read()!=read||exact.move()!=move||exact.backing().future()!=backing.future()||exact.backing().stride()!=backing.stride()||exact.backing().ordinarySource()!=backing.ordinarySource()||exact.path().size()!=path.size())throw invalid("Exact dynamic carrier transition/path differs");
        for(int i=0;i<backingWords(backing).size();i++)equal(b,backingWords(exact.backing()).get(i),backingWords(backing).get(i),invalid);List<Reg> a=List.of(exact.index(),exact.lower(),exact.upper(),exact.typeIndex(),exact.bits(),exact.cellId(),exact.pathId(),exact.pathGeneration(),exact.projectionDescriptor(),exact.projectionLease(),exact.projectionPath(),exact.projectionPathGeneration()),e=List.of(index,lower,upper,node.typeIndex(),node.value().single(),cellId,pathId,pathGeneration,projectionId,projectionLease,projectionPath,projectionPathGeneration);for(int i=0;i<a.size();i++)equal(b,a.get(i),e.get(i),invalid);
        for(int i=0;i<path.size();i++){var x=exact.path().get(i);var y=path.get(i);for(int j=0;j<4;j++)equal(b,List.of(x.kind(),x.low(),x.high(),x.tagType()).get(j),List.of(y.kind(),y.low(),y.high(),y.tagType()).get(j),invalid);}
        return actual;
    }
    private static void recurse(Context c,ValueShape value,long offset,List<Key> suffix,Reg active){
        R8WordBuilder b=c.b();Type type=value.type();var layout=c.env().layouts().get(type.id());
        if(aggregate(type)&&type.copyable()&&layout.size().signum()==0&&zeroWithoutCarrier(c.env().graph(),type)){
            if(!value.pieces().isEmpty())throw invalid("No-carrier zero-size subtree has unexpected physical pieces");
            var plan=R8NativeCellLowering.zeroPlan(c.env(),type);if(plan==null)throw invalid("Exact copyable zero-stride logical tree absent");
            // A zero-byte, untagged copyable tree carries no observable value bytes, but its stored logical paths remain distinct.
            if(!c.read()&&!plan.representable()){Label inactive=b.label("aggregate-oversize-inactive-zero-tree");b.branchZero(active,inactive);b.jump(c.limit());b.mark(inactive);return;}
            c.zeroGroups().add(new ZeroGroup(R8NativeCellLowering.bind(b,c.env(),c.directory(),plan,c.invalid()),offset,List.copyOf(suffix),active));
            return;
        }
        Reg typeIndex=c.env().index(b,type),selected=b.fresh(),owner=b.fresh(),descriptor=b.fresh(),member=b.fresh(),present=b.fresh(),tagType=b.fresh(),low=b.fresh(),high=b.fresh();
        for(Reg r:List.of(selected,owner,descriptor,member,present,tagType,low,high))b.literal(r,0);Node node=new Node(type,value,offset,List.copyOf(suffix),active,typeIndex,selected,owner,descriptor,member,present,tagType,low,high);c.nodes().add(node);
        Reg registry=registry(c,type);List<Branch> branches=new ArrayList<>();
        if(type.kind()==TypeKind.ARRAY||type.kind()==TypeKind.VECTOR){
            Type child=c.env().graph().type(type.elementTypeId());long count=layout.repeat().count().longValueExact(),stride=layout.repeat().stride().longValueExact();
            for(long i=0;i<count;i++){
                long local=Math.multiplyExact(i,stride);ValueShape projected=project(value,child,type.kind().name(),child.id(),Long.toString(i),local);Key item=new Key(code(b,"ENUM_PATH_KIND","INDEX"),b.literal(i),b.literal(0),b.literal(0));List<Key> key=new ArrayList<>(suffix);key.add(item);
                branches.add(new Branch(active,item,projected,Math.addExact(offset,local),key,null,0));
            }
        }else if(aggregate(type)){
            int ordinal=0;for(var slot:layout.slots()){
                if(slot.typeId()==null||slot.kind().equals("VARIANT_TAG"))continue;Type child=c.env().graph().type(slot.typeId());Key item=memberKey(c,type,registry,slot,c.env().index(b,child));Reg chosen=active;
                if(type.kind()==TypeKind.UNION||type.kind()==TypeKind.VARIANT){chosen=b.fresh();b.literal(chosen,0);}
                List<Key> path=new ArrayList<>(suffix);path.add(item);ValueShape projected=project(value,child,slot.kind(),slot.id(),null,slot.offset().longValueExact());
                branches.add(new Branch(chosen,item,projected,Math.addExact(offset,slot.offset().longValueExact()),path,slot.activeTag(),ordinal++));
            }
        }
        R8NativeDynamicOrdinaryRead.Reader ordinaryRead=c.read()&&!c.move()&&c.dynamic()!=null?c.dynamic().ordinaryRead():null;
        R8NativeDynamicOrdinaryRead.Leaf ordinaryLeaf=ordinaryRead!=null&&R8NativeDynamicOrdinaryRead.ordinary(type)?ordinaryRead.declare(b,value,selected,active):null;
        R8NativeDynamicSpecialRead.Reader specialRead=c.read()&&!c.move()&&c.dynamic()!=null?c.dynamic().specialRead():null;
        R8NativeDynamicSpecialRead.Leaf specialLeaf=specialRead!=null&&specialCarrier(type)?specialRead.declare(b,value,active,selected):null;
        Label inactive=b.label("aggregate-node-inactive");b.branchZero(active,inactive);
        boolean protectedLeaf=R8NativeManagedLowering.supportsProtectedLeaf(type),functionRef=type.kind()==TypeKind.FUNCTION_REF,rawPointer=type.kind()==TypeKind.RAW_PTR,special=specialCarrier(type),tagged=type.kind()==TypeKind.UNION||type.kind()==TypeKind.VARIANT;
        if(c.crossScope()!=null&&type.kind()==TypeKind.REFERENCE&&!"OWNER".equals(type.field("ownership"))&&!R8NativeStorageCustody.qualifiedShared(type)&&!protectedLeaf)constant(b,c.crossScope(),0,c.unavailable());
        if(c.read()&&(tagged||protectedLeaf||functionRef||special&&(!rawPointer||c.dynamic()!=null)||c.move()&&(suffix.isEmpty()||type.linear())))b.move(selected,cell(c,node,true));
        if(protectedLeaf){
            if(c.read())readPieces(c,value,offset);var actual=ordinaryLeaf==null?R8NativeManagedLowering.protectedValue(b,c.env(),c.directory(),value,c.ownership(),c.invalid()):ordinaryRead.observe(b,ordinaryLeaf);b.move(descriptor,actual.id());b.move(owner,actual.ownerScope());
            if(c.read()){equal(b,field(b,selected,CELL,"descriptor_id"),descriptor,c.invalid());equal(b,field(b,selected,CELL,"owner_scope"),owner,c.invalid());}
            if(type.linear()&&(!c.read()||c.move())){
                R8NativeManagedLowering.guardStoredOwner(b,c.directory(),descriptor,c.read()?selected:b.literal(0),c.ownership(),c.invalid());R8NativeManagedLowering.guardCleanup(b,c.directory(),descriptor,c.read()?field(b,selected,CELL,"cell_id"):b.literal(0),c.ownership(),c.invalid());
                for(Node prior:c.nodes()){if(prior==node)break;if(prior.type().linear()&&ownedCarrier(prior.type()))constant(b,and(b,prior.active(),and(b,not(b,eq(b,descriptor,b.literal(0))),eq(b,descriptor,prior.descriptor()))),0,c.ownership());}
            }
            b.mark(inactive);return;
        }
        if(special){
            if(c.read())readPieces(c,value,offset);
            if(c.dynamic()!=null){
                if(c.dynamic().authority()==null){b.jump(c.dynamic().unavailable());b.mark(inactive);return;}
                DynamicGrant storage=c.read()?dynamicStorage(b,c.env(),c.directory(),c.dynamic(),node,c.backing(),c.index(),selected,true,c.move(),c.ownership(),c.invalid()):null;
                Reg actual=specialLeaf!=null?specialRead.observe(b,specialLeaf,Objects.requireNonNull(storage),c.dynamic().authority()):R8NativeSsaCarrier.validateStored(b,c.env(),c.directory(),c.dynamic().source(),value,type.linear()&&(!c.read()||c.move()),c.dynamic().authority(),c.read()?selected:null,c.dynamic().unavailable(),c.ownership(),c.invalid());
                b.move(descriptor,actual);
                if(type.linear()){Label empty=b.label("aggregate-dynamic-null-owner");b.literal(owner,0);b.branchZero(actual,empty);b.move(owner,c.env().scope());b.mark(empty);}
                if(c.read()){equal(b,field(b,selected,CELL,"descriptor_id"),descriptor,c.invalid());equal(b,field(b,selected,CELL,"owner_scope"),owner,c.invalid());}
                if(type.linear()&&(!c.read()||c.move()))for(Node prior:c.nodes()){if(prior==node)break;if(prior.type().linear()&&ownedCarrier(prior.type()))constant(b,and(b,prior.active(),and(b,not(b,eq(b,descriptor,b.literal(0))),eq(b,descriptor,prior.descriptor()))),0,c.ownership());}
            }else if(functionRef)functionCarrier(c,node);else if(rawPointer)rawCarrier(c,node);else if(c.crossScope()!=null&&R8NativeStorageCustody.qualifiedShared(type))custodyReferenceCarrier(c,node);else qualifiedReferenceCarrier(c,node);
            b.mark(inactive);return;
        }
        if(!aggregate(type)){
            if(c.read())readPieces(c,value,offset);if(type.kind()==TypeKind.BOOL)atMost(b,value.single(),b.literal(1),c.uninitialized());b.mark(inactive);return;
        }
        if(type.linear()){b.move(owner,c.env().scope());if(c.read()&&c.move())equal(b,field(b,selected,CELL,"owner_scope"),owner,c.ownership());}
        if(type.kind()==TypeKind.UNION){
            if(value.activeIdentity()==null)throw invalid("Exact private union identity carrier absent");if(c.read()){nonzero(b,field(b,selected,CELL,"active_member"),c.uninitialized());b.move(member,field(b,selected,CELL,"active_member"));}
            else{nonzero(b,value.activeIdentity(),c.ownership());atMost(b,value.activeIdentity(),b.literal(layout.slots().size()),c.ownership());}
        }
        ValueShape tag=null;if(type.kind()==TypeKind.VARIANT){
            Type tagTypeValue=c.env().graph().type(layout.variant().tagType());tag=project(value,tagTypeValue,"VARIANT_TAG",tagTypeValue.id(),null,layout.variant().tagOffset().longValueExact());
            if(c.read())readPieces(c,tag,Math.addExact(offset,layout.variant().tagOffset().longValueExact()));b.literal(present,1);b.move(tagType,c.env().index(b,tagTypeValue));
            for(Piece p:tag.pieces()){if(p.bitOffset()==0)b.move(low,p.register());else if(p.bitOffset()==64)b.move(high,p.register());else throw invalid("Exact variant tag word geometry differs");}
            if(c.read()){equal(b,field(b,selected,CELL,"tag_present"),present,c.invalid());equal(b,field(b,selected,CELL,"tag_type"),tagType,c.invalid());equal(b,field(b,selected,CELL,"tag_lo"),low,c.invalid());equal(b,field(b,selected,CELL,"tag_hi"),high,c.invalid());}
        }
        // Active selection is completed before recursively preparing each child; inactive outputs stay private and zeroed.
        Reg matched=b.fresh();b.literal(matched,0);
        for(Branch branch:branches){
            if(type.kind()==TypeKind.UNION){Reg chosen=eq(b,c.read()?member:value.activeIdentity(),c.read()?branch.key().low():b.literal(branch.ordinal()+1));b.move(branch.active(),chosen);Label different=b.label("aggregate-union-other-member");b.branchZero(branch.active(),different);b.move(member,branch.key().low());if(c.read())b.literal(value.activeIdentity(),branch.ordinal()+1);b.literal(matched,1);b.mark(different);}
            if(type.kind()==TypeKind.VARIANT){b.move(branch.active(),activeTag(b,tag,branch.tag()));b.move(matched,binary(b,"OR",matched,branch.active()));}
        }
        if(type.kind()==TypeKind.UNION)constant(b,matched,1,c.uninitialized());
        if(type.kind()==TypeKind.VARIANT){for(var component:type.components())if(component.typeId()==null)b.move(matched,binary(b,"OR",matched,activeTag(b,tag,component.tag())));constant(b,matched,1,c.uninitialized());}
        b.mark(inactive);for(Branch branch:branches)recurse(c,branch.value(),branch.offset(),branch.suffix(),branch.active());
    }
    static Values prepareValues(R8WordBuilder b,Environment env,Reg directory,AccessPlan access,ValueShape value,boolean read,boolean move,
                                R8NativeOrdinaryDispatch.Binding binding,aic.R8TypedCore.Node source,Label unavailable,Label limit,Label ownership,Label uninitialized,Label invalid){
        return prepareValues(b,env,directory,access,value,read,move,binding,source,unavailable,limit,ownership,uninitialized,invalid,null,null,null,null);
    }
    static Values prepareCustodyValues(R8WordBuilder b,R8NativeStorageCustody.Context custody,ValueShape value,boolean read,boolean move,
                                       Label unavailable,Label limit,Label ownership,Label uninitialized,Label invalid){
        return prepareValues(b,custody.sourceEnvironment(),custody.directory(),custody.access(),value,read,move,custody.binding(),custody.node(),unavailable,limit,ownership,uninitialized,invalid,null,null,null,custody.crossScope());
    }
    static Values prepareDynamicValues(R8WordBuilder b,Environment env,Reg directory,AccessPlan access,ValueShape value,boolean move,DynamicBinding dynamic,DynamicBacking backing,Reg index,Label ownership,Label limit,Label invalid){
        return prepareValues(b,env,directory,access,value,true,move,null,dynamic==null?null:dynamic.source(),dynamic==null?invalid:dynamic.unavailable(),limit,ownership,invalid,invalid,dynamic,backing,index,null);
    }
    static Values prepareProjectedDynamicValues(R8WordBuilder b,Environment env,Reg directory,AccessPlan access,ValueShape value,DynamicBinding dynamic,DynamicBacking backing,Reg index,
                                                Label ownership,Label uninitialized,Label limit,Label invalid){
        if(dynamic==null||dynamic.projection()!=access||!access.read()||access.write())throw invalid("Exact projected borrowed COPY access required");
        return prepareValues(b,env,directory,access,value,true,false,null,dynamic.source(),dynamic.unavailable(),limit,ownership,uninitialized,invalid,dynamic,backing,index,null);
    }
    private static Values prepareValues(R8WordBuilder b,Environment env,Reg directory,AccessPlan access,ValueShape value,boolean read,boolean move,
                                       R8NativeOrdinaryDispatch.Binding binding,aic.R8TypedCore.Node source,Label unavailable,Label limit,Label ownership,Label uninitialized,Label invalid,DynamicBinding dynamic,DynamicBacking backing,Reg index,Reg crossScope){
        if(dynamic==null?!supports(env.graph(),value.type()):!supportsArrayElement(env.graph(),value.type()))throw invalid("Exact protected aggregate tree unavailable");Reference ref=access.reference();Table ids=slice(b,directory,field(b,ref.allocation(),"AllocationHeader","cell_table_ref"),"ID_WORD",invalid),cells=table(b,directory,CELL,invalid),base=referencePath(b,directory,ref,invalid);
        if(read)for(Piece p:value.pieces())b.literal(p.register(),0);List<Node> nodes=new ArrayList<>();List<ZeroGroup> zeroGroups=new ArrayList<>();Context c=new Context(b,env,directory,access,ids,cells,base,read,move,ownership,uninitialized,invalid,nodes,zeroGroups,binding,source,unavailable,limit,dynamic,backing,index,crossScope);recurse(c,value,0,List.of(),b.literal(1));
        if(read){Reg zero=b.literal(0);return new Values(env,access,value,ids,cells,base,nodes,zeroGroups,zero,zero,zero,zero);}
        Reg count=b.fresh(),paths=b.fresh();b.literal(count,0);b.literal(paths,0);for(Node node:nodes){Label skip=b.label("aggregate-selected-cell-count");b.branchZero(node.active(),skip);b.move(count,checkedAdd(b,count,b.literal(1),invalid));b.move(paths,checkedAdd(b,paths,checkedMultiply(b,checkedAdd(b,base.used(),b.literal(node.suffix().size()),invalid),R8NativeSidecars.stride(STEP),invalid),invalid));b.mark(skip);}
        for(ZeroGroup group:zeroGroups){
            Label inactive=b.label("aggregate-zero-group-count");b.branchZero(group.active(),inactive);long exactPopulation=group.recipe().plan().cellCount().longValueExact();Reg population=b.literal(exactPopulation),prefix=checkedAdd(b,base.used(),b.literal(group.suffix().size()),limit),steps=checkedAdd(b,b.literal(group.recipe().plan().pathSteps()),checkedMultiply(b,prefix,exactPopulation,limit),limit);
            b.move(count,checkedAdd(b,count,population,limit));b.move(paths,checkedAdd(b,paths,checkedMultiply(b,steps,R8NativeSidecars.stride(STEP),limit),limit));b.mark(inactive);
        }
        Reg listBytes=checkedMultiply(b,checkedAdd(b,ids.used(),count,limit),8,limit),bytes=checkedAdd(b,listBytes,paths,limit);return new Values(env,access,value,ids,cells,base,nodes,zeroGroups,count,paths,listBytes,bytes);
    }
    /** No destination authority is inferred here; the dynamic allocator supplies actual admitted backing and ownership at grouped commit. */
    static ArrayElement prepareArrayElement(R8WordBuilder b,Environment env,Reg directory,ValueShape value,Reg index,Label ownership,Label uninitialized,Label limit,Label invalid){
        return prepareArrayElement(b,env,directory,value,index,null,ownership,uninitialized,limit,invalid);
    }
    static ArrayElement prepareArrayElement(R8WordBuilder b,Environment env,Reg directory,ValueShape value,Reg index,DynamicBinding dynamic,Label ownership,Label uninitialized,Label limit,Label invalid){
        if(!supportsArrayElement(env.graph(),value.type()))throw invalid("Exact dynamic element carrier/ownership plan required");
        if(requiresDynamicCarrier(env.graph(),value.type())&&dynamic==null)throw invalid("Actual dynamic carrier binding required");
        List<Node> nodes=new ArrayList<>();List<ZeroGroup> zero=new ArrayList<>();Context c=new Context(b,env,directory,null,null,null,null,false,false,ownership,uninitialized,invalid,nodes,zero,null,null,dynamic==null?invalid:dynamic.unavailable(),limit,dynamic,null,index,null);
        recurse(c,value,0,List.of(),b.literal(1));return arrayElement(b,env,value,index,nodes,zero,limit);
    }
    static void admitArrayDestination(R8WordBuilder b,Reg directory,ArrayElement element,DynamicBinding binding,DynamicBacking backing,Label denied,Label invalid){
        for(Node node:element.nodes())if(specialCarrier(node.type())){Label inactive=b.label("dynamic-destination-inactive-carrier");b.branchZero(node.active(),inactive);dynamicStorage(b,element.env(),directory,binding,node,backing,element.index(),b.literal(0),false,node.type().linear(),denied,invalid);b.mark(inactive);}
    }
    /** Reuse the same observed, still-pinned logical subtree without materializing a second owner. */
    static ArrayElement relocateArrayElement(R8WordBuilder b,Values source,Reg index,Label limit){
        if(!source.access().read()||(source.value().type().linear()&&!source.access().write())||!supportsArrayElement(source.env().graph(),source.value().type()))throw invalid("Actual move-admitted dynamic element source required");
        return arrayElement(b,source.env(),source.value(),index,source.nodes(),source.zeroGroups(),limit);
    }
    private static ArrayElement arrayElement(R8WordBuilder b,Environment env,ValueShape value,Reg index,List<Node> nodes,List<ZeroGroup> zeroGroups,Label limit){
        Reg count=b.fresh(),paths=b.fresh();b.literal(count,0);b.literal(paths,0);
        for(Node node:nodes){Label skip=b.label("array-element-active-count");b.branchZero(node.active(),skip);b.move(count,checkedAdd(b,count,b.literal(1),limit));b.move(paths,checkedAdd(b,paths,b.literal(Math.multiplyExact(node.suffix().size()+1L,R8NativeSidecars.stride(STEP))),limit));b.mark(skip);}
        for(ZeroGroup group:zeroGroups){Label inactive=b.label("array-element-zero-count");b.branchZero(group.active(),inactive);var plan=group.recipe().plan();if(!plan.representable()){b.jump(limit);b.mark(inactive);continue;}
            Reg n=b.literal(plan.cellCount()),steps=checkedAdd(b,b.literal(plan.pathSteps()),checkedMultiply(b,n,group.suffix().size()+1L,limit),limit);b.move(count,checkedAdd(b,count,n,limit));b.move(paths,checkedAdd(b,paths,checkedMultiply(b,steps,R8NativeSidecars.stride(STEP),limit),limit));b.mark(inactive);}
        return new ArrayElement(env,value,index,nodes,zeroGroups,count,paths);
    }
    static void forEachOwnedLeaf(R8WordBuilder b,Values values,OwnedLeafVisitor visitor){
        if(!values.access().read())throw invalid("Actual observed typed element required for contained owner visitor");
        for(Node node:values.nodes())if(node.type().linear()&&ownedCarrier(node.type())){
            Label skip=b.label("array-element-inactive-owner");b.branchZero(node.active(),skip);b.branchZero(node.descriptor(),skip);visitor.visit(node.type(),node.cell(),node.descriptor());b.mark(skip);
        }
    }
    static List<R8NativeStorageCustody.Leaf> custodyLeaves(Values values){
        List<R8NativeStorageCustody.Leaf> leaves=new ArrayList<>();
        for(Node node:values.nodes())if(!aggregate(node.type())&&(node.type().kind()==TypeKind.REFERENCE||node.type().kind()==TypeKind.DYNAMIC_ARRAY||node.type().kind()==TypeKind.RAW_PTR))
            leaves.add(new R8NativeStorageCustody.Leaf(node.value(),node.active(),node.cell(),node.descriptor(),node.owner(),node.offset(),carrierPath(node)));
        return List.copyOf(leaves);
    }
    /** Aggregate container custody follows all previously validated active contained owner successors. */
    static void rebindAggregateOwners(R8WordBuilder b,Values values,Reg crossScope,Reg recipientScope){
        Label done=b.label("storage-aggregate-owners-ready");b.branchZero(crossScope,done);
        for(Node node:values.nodes())if(aggregate(node.type())&&node.type().linear()){
            Label inactive=b.label("storage-aggregate-inactive-owner");b.branchZero(node.active(),inactive);b.move(node.owner(),recipientScope);b.mark(inactive);
        }b.mark(done);
    }
    static void forEachArrayOwner(R8WordBuilder b,ArrayElement element,java.util.function.Consumer<Reg> visitor){
        for(Node node:element.nodes())if(node.type().linear()&&ownedCarrier(node.type())){
            Label skip=b.label("array-element-new-inactive-owner");b.branchZero(node.active(),skip);b.branchZero(node.descriptor(),skip);visitor.accept(node.descriptor());b.mark(skip);
        }
    }
    static ValueShape scratchShape(R8WordBuilder b,Environment env,Type type){List<Piece> pieces=new ArrayList<>();scratchPieces(b,env,type,0,List.of(),pieces);return new ValueShape(type,pieces);}
    private static List<R8LegalIR.PathStep> path(List<R8LegalIR.PathStep> prefix,R8LegalIR.PathStep step){List<R8LegalIR.PathStep> answer=new ArrayList<>(prefix);answer.add(step);return List.copyOf(answer);}
    private static void scratchPieces(R8WordBuilder b,Environment env,Type type,long offset,List<R8LegalIR.PathStep> path,List<Piece> out){
        var layout=env.layouts().get(type.id());long bits=Math.multiplyExact(offset,8);
        switch(type.kind()){
            case VOID->{}
            case BOOL->out.add(new Piece(b.fresh(),bits,8,path));
            case INT,FLOAT->{int width=type.width();out.add(new Piece(b.fresh(),bits,Math.min(width,64),path));if(width==128)out.add(new Piece(b.fresh(),Math.addExact(bits,64),64,path));}
            case BYTES,STRING,DYNAMIC_ARRAY,REFERENCE,RAW_PTR,FUNCTION_REF,TASK,THREAD,CAPABILITY_HANDLE,EFFECT_TOKEN->{long size=layout.size().longValueExact();for(long i=0;i<size;i+=8)out.add(new Piece(b.fresh(),Math.addExact(bits,Math.multiplyExact(i,8)),64,path));}
            case ARRAY,VECTOR->{Type child=env.graph().type(type.elementTypeId());if(env.layouts().get(child.id()).size().signum()==0&&zeroWithoutCarrier(env.graph(),child))return;long count=layout.repeat().count().longValueExact(),stride=layout.repeat().stride().longValueExact();
                for(long i=0;i<count;i++)scratchPieces(b,env,child,Math.addExact(offset,Math.multiplyExact(i,stride)),path(path,new R8LegalIR.PathStep(type.kind().name(),child.id(),Long.toString(i),"")),out);}
            case RECORD,TUPLE,UNION,VARIANT->{
                if(type.kind()==TypeKind.UNION)out.add(new Piece(b.fresh(),bits,64,path(path,new R8LegalIR.PathStep("UNION_ACTIVE_IDENTITY",type.id(),"",""))));
                if(type.kind()==TypeKind.VARIANT){Type tag=env.graph().type(layout.variant().tagType());scratchPieces(b,env,tag,Math.addExact(offset,layout.variant().tagOffset().longValueExact()),path(path,new R8LegalIR.PathStep("VARIANT_TAG",tag.id(),"","")),out);}
                for(var slot:layout.slots())if(slot.typeId()!=null&&!slot.kind().equals("VARIANT_TAG"))scratchPieces(b,env,env.graph().type(slot.typeId()),Math.addExact(offset,slot.offset().longValueExact()),path(path,new R8LegalIR.PathStep(slot.kind(),slot.id(),"",slot.activeTag()==null?"":slot.activeTag().toString())),out);
            }
        }
    }
    private static Reg prefix(R8WordBuilder b,Table a,Table c,Label invalid){
        Reg result=b.fresh(),i=b.fresh();b.literal(result,0);b.literal(i,0);Label loop=b.label("aggregate-prefix-loop"),yes=b.label("aggregate-prefix-yes"),done=b.label("aggregate-prefix-done");
        b.branchZero(not(b,ult(b,c.used(),a.used())),done);b.mark(loop);b.branchZero(ult(b,i,a.used()),yes);Reg x=row(b,a,i,invalid),y=row(b,c,i,invalid);
        for(int n=0;n<R8NativeSidecars.stride(STEP);n+=8)b.branchZero(eq(b,loadWord(b,x,n),loadWord(b,y,n)),done);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(yes);b.literal(result,1);b.mark(done);return result;
    }
    private static CellChange prepareChanges(R8WordBuilder b,Reg directory,Values values,R8NativeRaceLowering.Region scratch,boolean move,Label capacity,Label ownership,Label invalid){
        Reference ref=values.access().reference();Reg i=b.fresh(),used=b.fresh();b.literal(i,0);b.literal(used,0);Reg end=checkedAdd(b,ref.offset(),values.access().access().size(),invalid);
        equal(b,checkedMultiply(b,scratch.capacity(),8,invalid),scratch.extent(),invalid);Label empty=b.label("aggregate-empty-scratch");b.branchZero(scratch.capacity(),empty);pointer(b,scratch.base(),8,invalid);nonzero(b,scratch.chargeId(),invalid);checkedAdd(b,scratch.base(),scratch.extent(),invalid);b.mark(empty);
        Table types=table(b,directory,"TypeLayoutRecord",invalid);Context c=new Context(b,values.env(),directory,values.access(),values.ids(),values.cells(),values.base(),false,move,ownership,invalid,invalid,values.nodes(),values.zeroGroups(),null,null,null,null,null,null,null,null);
        Label scan=b.label("aggregate-change-scan"),next=b.label("aggregate-change-next"),done=b.label("aggregate-change-ready");
        b.mark(scan);b.branchZero(ult(b,i,values.ids().used()),done);Reg cell=lookup(b,values.cells(),loadWord(b,row(b,values.ids(),i,invalid),0),invalid);
        equal(b,field(b,cell,CELL,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,cell,CELL,"generation"),ref.generation(),invalid);
        Reg lo=field(b,cell,CELL,"lower"),hi=field(b,cell,CELL,"upper"),state=field(b,cell,CELL,"value_state"),typeIndex=field(b,cell,CELL,"type_index");atMost(b,lo,hi,invalid);atMost(b,hi,field(b,ref.allocation(),"AllocationHeader","size_bytes"),invalid);
        Table path=slice(b,directory,field(b,cell,CELL,"path_slice"),"PATH_STEP",invalid);Reg ancestor=prefix(b,path,values.base(),invalid),descendant=prefix(b,values.base(),path,invalid);
        Reg encloses=and(b,not(b,ult(b,lo,ref.offset())),not(b,ult(b,end,hi))),enclosed=and(b,not(b,ult(b,ref.offset(),lo)),not(b,ult(b,hi,end)));
        Reg overlap=and(b,and(b,ult(b,ref.offset(),hi),ult(b,lo,end)),and(b,ult(b,ref.offset(),end),ult(b,lo,hi))),properAncestor=and(b,ancestor,and(b,enclosed,ult(b,path.used(),values.base().used())));
        b.branchZero(binary(b,"OR",overlap,binary(b,"OR",and(b,ancestor,enclosed),and(b,descendant,encloses))),next);constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalid);
        if(!move)b.branchZero(not(b,properAncestor),next);
        Label live=b.label("aggregate-current-live-cell"),stage=b.label("aggregate-cell-stage");b.branchZero(not(b,eq(b,state,code(b,"ENUM_VALUE_STATE","VALID"))),live);
        if(move)b.jump(next);else{b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","UNINITIALIZED")),next);constant(b,field(b,cell,CELL,"owner_scope"),0,invalid);constant(b,field(b,cell,CELL,"descriptor_id"),0,invalid);b.jump(stage);}
        b.mark(live);
        Reg typeRow=lookup(b,types,typeIndex,invalid),isLinear=not(b,eq(b,and(b,field(b,typeRow,"TypeLayoutRecord","lifecycle_flags"),b.literal(128)),b.literal(0)));Label ownerReady=b.label("aggregate-change-owner-ready");b.branchZero(isLinear,ownerReady);
        if(!move)b.jump(ownership);else{
            Reg matched=b.fresh();b.move(matched,properAncestor);
            for(Node node:values.nodes()){
                Label inactive=b.label("aggregate-change-inactive-node");b.branchZero(node.active(),inactive);b.branchZero(eq(b,typeIndex,node.typeIndex()),inactive);
                Reg from=checkedAdd(b,ref.offset(),b.literal(node.offset()),invalid),to=checkedAdd(b,from,b.literal(values.env().layouts().get(node.type().id()).size()),invalid);
                b.branchZero(and(b,eq(b,from,lo),eq(b,to,hi)),inactive);b.move(matched,binary(b,"OR",matched,pathMatches(c,path,node.suffix())));b.mark(inactive);
            }nonzero(b,matched,ownership);
        }
        b.mark(ownerReady);R8NativeManagedLowering.guardCleanup(b,directory,field(b,cell,CELL,"descriptor_id"),field(b,cell,CELL,"cell_id"),ownership,invalid);b.mark(stage);
        require(b,ult(b,used,scratch.capacity()),capacity);constant(b,and(b,cell,b.literal(7)),0,invalid);
        // Exact enclosing path remains selected after a partial move. The aligned private row handle carries this one preflight bit.
        b.storeWord(add(b,scratch.base(),binary(b,"SHL",used,b.literal(3))),0,binary(b,"OR",cell,properAncestor));b.move(used,add(b,used,b.literal(1)));
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);return new CellChange(scratch.base(),used,move);
    }
    static Move prepareMove(R8WordBuilder b,Reg directory,Values values,R8NativeRaceLowering.Region scratch,Label capacity,Label ownership,Label invalid){
        return new Move(values,prepareChanges(b,directory,values,scratch,true,capacity,ownership,invalid),R8NativeMemoryTransaction.bitmapPlan(b,directory,values.access().access(),invalid));
    }
    static Store prepareStore(R8WordBuilder b,Reg directory,Values values,R8NativeRaceLowering.Region scratch,Label capacity,Label ownership,Label invalid){
        return new Store(values,prepareChanges(b,directory,values,scratch,false,capacity,ownership,invalid),R8NativeMemoryTransaction.bitmapPlan(b,directory,values.access().access(),invalid));
    }
    @FunctionalInterface interface SliceAppender {void append(Reg id,String element,Reg count,Reg base,Reg extent,Reg charge);}
    @FunctionalInterface private interface ZeroVisitor {void node(R8NativeCellLowering.Bound plan,Reg offset,List<Key> path);}
    /** Runtime traversal of a fixed zero-storage tree. Repeated indices remain distinct without enumerating Java source or MIR. */
    private static void enumerateZero(R8WordBuilder b,R8NativeCellLowering.Bound plan,Reg offset,List<Key> path,ZeroVisitor visitor){
        visitor.node(plan,offset,path);for(var child:plan.children()){
            var relation=child.child();var step=child.step();List<Key> next=new ArrayList<>(path);
            if(relation.pathKind().equals("INDEX")){
                Reg i=b.fresh();b.literal(i,0);next.add(new Key(step.kind(),i,b.literal(0),b.literal(0)));Label loop=b.label("aggregate-zero-index"),done=b.label("aggregate-zero-index-done");b.mark(loop);b.branchZero(ult(b,i,b.literal(relation.repeat())),done);
                Reg at=add(b,add(b,offset,b.literal(relation.offset())),binary(b,"MULLO",i,b.literal(relation.stride())));enumerateZero(b,child.target(),at,next,visitor);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
            }else{next.add(new Key(step.kind(),step.low(),step.high(),step.tagType()));enumerateZero(b,child.target(),add(b,offset,b.literal(relation.offset())),next,visitor);}
        }
    }
    private static void stagePath(R8WordBuilder b,Values values,List<Key> suffix,Reg pathCursor,Reg pathEnd,Reg sliceId,Reg charge,SliceAppender appender,Label invalid){
        Reg count=checkedAdd(b,values.base().used(),b.literal(suffix.size()),invalid),extent=checkedMultiply(b,count,R8NativeSidecars.stride(STEP),invalid),path=b.fresh(),pathCharge=b.fresh();b.literal(path,0);b.literal(pathCharge,0);
        Label empty=b.label("aggregate-path-empty");b.branchZero(extent,empty);atMost(b,extent,checkedSubtract(b,pathEnd,pathCursor,invalid),invalid);b.move(path,pathCursor);b.move(pathCharge,charge);Reg prefix=checkedMultiply(b,values.base().used(),R8NativeSidecars.stride(STEP),invalid);byteCopy(b,path,values.base().base(),prefix);
        Reg start=add(b,path,prefix);for(int n=0;n<suffix.size();n++){Key key=suffix.get(n);Reg item=add(b,start,b.literal((long)n*R8NativeSidecars.stride(STEP)));for(int j=0;j<4;j++)b.storeWord(item,j*8L,List.of(key.kind(),key.low(),key.high(),key.tagType()).get(j));}
        b.move(pathCursor,checkedAdd(b,pathCursor,extent,invalid));b.mark(empty);appender.append(sliceId,"PATH_STEP",count,path,extent,pathCharge);
    }
    private static void byteCopy(R8WordBuilder b,Reg target,Reg source,Reg bytes){Reg i=b.fresh();b.literal(i,0);Label loop=b.label("aggregate-path-copy"),done=b.label("aggregate-path-copied");b.mark(loop);b.branchZero(ult(b,i,bytes),done);b.storeByte(add(b,target,i),0,loadByte(b,add(b,source,i),0));b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);}
    /** Build exact fresh paths/index privately, adjacent to the same reservation as the race reader backing. */
    static Publication materialize(R8WordBuilder b,Runtime runtime,Reg directory,Values values,IdentityRange ids,Reg address,Reg charge,SliceAppender appender,Label capacity,Label invalid){
        nonzero(b,values.count(),invalid);pointer(b,address,8,invalid);nonzero(b,charge,invalid);checkedAdd(b,address,values.backingBytes(),invalid);
        Reg first=b.fresh();b.move(first,ids.cursor());Reg end=checkedAdd(b,first,values.count(),invalid);atMost(b,end,ids.end(),invalid);b.move(ids.cursor(),end);
        var block=R8NativeCellLowering.prepareBlock(b,values.cells(),first,values.count(),0,capacity,invalid);Reg cellCursor=b.fresh(),pathCursor=b.fresh(),pathEnd=checkedAdd(b,address,values.pathBytes(),invalid);b.move(cellCursor,first);b.move(pathCursor,address);
        List<Reg> cellIds=new ArrayList<>(),sliceIds=new ArrayList<>(),pathAddresses=new ArrayList<>();
        for(Node node:values.nodes()){
            Reg cell=b.fresh(),sliceId=b.fresh(),path=b.fresh();for(Reg r:List.of(cell,sliceId,path))b.literal(r,0);cellIds.add(cell);sliceIds.add(sliceId);pathAddresses.add(path);
            Label skip=b.label("aggregate-inactive-cell-materialize"),noPath=b.label("aggregate-empty-path"),ready=b.label("aggregate-materialized-path");b.branchZero(node.active(),skip);
            b.move(cell,cellCursor);b.move(cellCursor,add(b,cellCursor,b.literal(1)));b.move(sliceId,ids.next(b,invalid));Reg count=checkedAdd(b,values.base().used(),b.literal(node.suffix().size()),invalid),extent=checkedMultiply(b,count,R8NativeSidecars.stride(STEP),invalid),pathCharge=b.fresh();b.literal(pathCharge,0);
            b.branchZero(extent,noPath);atMost(b,extent,checkedSubtract(b,pathEnd,pathCursor,invalid),invalid);b.move(path,pathCursor);b.move(pathCharge,charge);Reg prefixBytes=checkedMultiply(b,values.base().used(),R8NativeSidecars.stride(STEP),invalid);byteCopy(b,path,values.base().base(),prefixBytes);
            Reg suffixBase=add(b,path,prefixBytes);for(int n=0;n<node.suffix().size();n++){Key k=node.suffix().get(n);Reg item=add(b,suffixBase,b.literal((long)n*R8NativeSidecars.stride(STEP)));for(int j=0;j<4;j++)b.storeWord(item,8L*j,List.of(k.kind(),k.low(),k.high(),k.tagType()).get(j));}
            b.move(pathCursor,checkedAdd(b,pathCursor,extent,invalid));b.jump(ready);b.mark(noPath);b.mark(ready);appender.append(sliceId,"PATH_STEP",count,path,extent,pathCharge);b.mark(skip);
        }
        List<ZeroPublication> zeroPublications=new ArrayList<>();for(ZeroGroup group:values.zeroGroups()){
            Reg groupCell=b.fresh(),groupSlice=b.fresh();b.literal(groupCell,0);b.literal(groupSlice,0);zeroPublications.add(new ZeroPublication(group,groupCell,groupSlice));Label inactive=b.label("aggregate-zero-group-materialize");b.branchZero(group.active(),inactive);
            b.move(groupCell,cellCursor);b.move(groupSlice,ids.cursor());Reg expectedCell=checkedAdd(b,groupCell,b.literal(group.recipe().plan().cellCount()),invalid),expectedSlice=checkedAdd(b,groupSlice,b.literal(group.recipe().plan().cellCount()),invalid);atMost(b,expectedCell,end,invalid);atMost(b,expectedSlice,ids.end(),invalid);
            enumerateZero(b,group.recipe(),b.literal(group.offset()),group.suffix(),(plan,offset,path)->{Reg id=ids.next(b,invalid);stagePath(b,values,path,pathCursor,pathEnd,id,charge,appender,invalid);b.move(cellCursor,add(b,cellCursor,b.literal(1)));});
            equal(b,cellCursor,expectedCell,invalid);equal(b,ids.cursor(),expectedSlice,invalid);b.mark(inactive);
        }
        equal(b,cellCursor,end,invalid);equal(b,pathCursor,pathEnd,invalid);Reg indexAddress=b.fresh();b.move(indexAddress,pathCursor);Reg indexId=ids.next(b,invalid);
        // Preserve the exact prior cell IDs and insert the contiguous fresh ID range in sorted order.
        Reg old=b.fresh(),fresh=b.fresh(),out=b.fresh(),previous=b.fresh();for(Reg reg:List.of(old,out,previous))b.literal(reg,0);b.move(fresh,first);
        Label merge=b.label("aggregate-cell-index-merge"),oldOnly=b.label("aggregate-cell-index-old"),newOnly=b.label("aggregate-cell-index-new"),choose=b.label("aggregate-cell-index-choose"),write=b.label("aggregate-cell-index-write"),done=b.label("aggregate-cell-index-ready");
        Reg selected=b.fresh(),indexCount=binary(b,"LSHR",values.indexBytes(),b.literal(3));b.mark(merge);b.branchZero(ult(b,old,values.ids().used()),newOnly);b.branchZero(ult(b,fresh,end),oldOnly);
        Reg oldId=loadWord(b,row(b,values.ids(),old,invalid),0);constant(b,eq(b,oldId,fresh),0,invalid);b.branchZero(ult(b,oldId,fresh),choose);b.move(selected,oldId);b.move(old,add(b,old,b.literal(1)));b.jump(write);
        b.mark(choose);b.move(selected,fresh);b.move(fresh,add(b,fresh,b.literal(1)));b.jump(write);
        b.mark(oldOnly);b.move(selected,loadWord(b,row(b,values.ids(),old,invalid),0));b.move(old,add(b,old,b.literal(1)));b.jump(write);
        b.mark(newOnly);b.branchZero(ult(b,fresh,end),done);b.move(selected,fresh);b.move(fresh,add(b,fresh,b.literal(1)));
        b.mark(write);require(b,ult(b,previous,selected),invalid);require(b,ult(b,out,indexCount),invalid);b.move(previous,selected);b.storeWord(add(b,indexAddress,binary(b,"SHL",out,b.literal(3))),0,selected);b.move(out,add(b,out,b.literal(1)));b.jump(merge);b.mark(done);
        equal(b,checkedMultiply(b,out,8,invalid),values.indexBytes(),invalid);appender.append(indexId,"ID_WORD",out,indexAddress,values.indexBytes(),charge);
        Reg retirement=R8NativeArenaAllocator.forestRetiredSliceState(b,runtime,directory,values.access().reference().allocation(),values.ids(),invalid);
        return new Publication(values,block,first,indexId,field(b,values.ids().descriptor(),SLICE,"slice_id"),retirement,address,charge,indexAddress,cellIds,sliceIds,pathAddresses,zeroPublications);
    }
    private static void applyChanges(R8WordBuilder b,CellChange change){
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("aggregate-cell-transition"),done=b.label("aggregate-cells-transitioned");b.mark(loop);b.branchZero(ult(b,i,change.count()),done);
        Reg packed=loadWord(b,add(b,change.base(),binary(b,"SHL",i,b.literal(3))),0),item=and(b,packed,b.literal(-8)),ancestor=and(b,packed,b.literal(1));
        setField(b,item,CELL,"value_state",code(b,"ENUM_VALUE_STATE",change.move()?"MOVED":"INVALIDATED"));setField(b,item,CELL,"initialized",code(b,"ENUM_INIT_STATE","UNINITIALIZED"));
        for(String f:List.of("owner_scope","descriptor_id"))setField(b,item,CELL,f,b.literal(0));
        Label retainTag=b.label("aggregate-retain-enclosing-tag");b.branchZero(not(b,ancestor),retainTag);
        for(String f:List.of("active_member","tag_present","tag_type","tag_lo","tag_hi"))setField(b,item,CELL,f,b.literal(0));b.mark(retainTag);
        b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    static void applyMove(R8WordBuilder b,Move move){R8NativeMemoryTransaction.markBytes(b,move.bitmap(),false);applyChanges(b,move.changes());}
    private static void writeActiveBytes(R8WordBuilder b,Environment env,List<Node> nodes,Reg address,Reg size){
        Reg i=b.fresh();b.literal(i,0);Label clear=b.label("aggregate-zero-padding"),ready=b.label("aggregate-padding-ready");
        b.mark(clear);b.branchZero(ult(b,i,size),ready);b.storeByte(add(b,address,i),0,b.literal(0));b.move(i,add(b,i,b.literal(1)));b.jump(clear);b.mark(ready);
        for(Node node:nodes){
            Label inactive=b.label("aggregate-write-inactive");b.branchZero(node.active(),inactive);
            if(!aggregate(node.type()))for(Piece p:node.value().pieces())storePiece(b,add(b,address,b.literal(node.offset())),p);
            else if(node.type().kind()==TypeKind.VARIANT){var layout=env.layouts().get(node.type().id()).variant();Type tag=env.graph().type(layout.tagType());ValueShape tagValue=project(node.value(),tag,"VARIANT_TAG",tag.id(),null,layout.tagOffset().longValueExact());for(Piece p:tagValue.pieces())storePiece(b,add(b,address,b.literal(Math.addExact(node.offset(),layout.tagOffset().longValueExact()))),p);}
            b.mark(inactive);
        }
    }
    /** Writes only the caller's already reserved private element backing and active representation. */
    static void writeArrayElementBytes(R8WordBuilder b,ArrayElement element,Reg address){writeActiveBytes(b,element.env(),element.nodes(),address,b.literal(element.env().layouts().get(element.value().type().id()).size()));}
    private static List<Key> arrayPath(R8WordBuilder b,Reg index,List<Key> suffix){List<Key> result=new ArrayList<>();result.add(new Key(code(b,"ENUM_PATH_KIND","INDEX"),index,b.literal(0),b.literal(0)));result.addAll(suffix);return List.copyOf(result);}
    private static void emitArrayRow(R8WordBuilder b,ArrayRows rows,Reg allocation,Reg generation,Reg offset,Reg type,Reg size,List<Key> path,Reg owner,Reg descriptor,Reg member,Reg present,Reg tagType,Reg low,Reg high){
        Reg slice=add(b,rows.sliceBase(),binary(b,"MULLO",rows.rowIndex(),b.literal(R8NativeSidecars.stride(SLICE)))),cell=add(b,rows.cellBase(),binary(b,"MULLO",rows.rowIndex(),b.literal(R8NativeSidecars.stride(CELL))));
        long bytes=Math.multiplyExact(path.size(),R8NativeSidecars.stride(STEP));Reg count=b.literal(path.size()),extent=b.literal(bytes);Reg[] sliceWords={rows.nextSlice(),b.literal(1),code(b,"ENUM_SLICE_KIND","PATH_STEP"),b.literal(R8NativeSidecars.stride(STEP)),count,count,rows.pathCursor(),extent,rows.pathCharge(),code(b,"ENUM_ALLOC_STATE","LIVE")};
        for(int i=0;i<sliceWords.length;i++)b.storeWord(slice,i*8L,sliceWords[i]);
        for(int i=0;i<path.size();i++){Key key=path.get(i);Reg step=add(b,rows.pathCursor(),b.literal((long)i*R8NativeSidecars.stride(STEP)));for(int w=0;w<4;w++)b.storeWord(step,w*8L,List.of(key.kind(),key.low(),key.high(),key.tagType()).get(w));}
        Reg[] cellWords={rows.nextCell(),allocation,generation,type,rows.nextSlice(),offset,add(b,offset,size),code(b,"ENUM_VALUE_STATE","VALID"),code(b,"ENUM_INIT_STATE","INITIALIZED"),member,present,tagType,low,high,owner,descriptor,rows.cellCharge()};
        for(int i=0;i<cellWords.length;i++)b.storeWord(cell,i*8L,cellWords[i]);b.storeWord(add(b,rows.cellListBase(),binary(b,"SHL",rows.rowIndex(),b.literal(3))),0,rows.nextCell());
        b.move(rows.nextCell(),add(b,rows.nextCell(),b.literal(1)));b.move(rows.nextSlice(),add(b,rows.nextSlice(),b.literal(1)));b.move(rows.rowIndex(),add(b,rows.rowIndex(),b.literal(1)));b.move(rows.pathCursor(),add(b,rows.pathCursor(),extent));
    }
    /** Preflighted grouped publication; capacity, original owner admission, output interval, contiguous IDs and exact INDEX were selected by the caller. */
    static void emitArrayElementRows(R8WordBuilder b,ArrayElement element,Reg allocationId,Reg generation,Reg elementOffset,ArrayRows rows){
        for(Node node:element.nodes()){
            Label inactive=b.label("array-element-inactive-row");b.branchZero(node.active(),inactive);emitArrayRow(b,rows,allocationId,generation,add(b,elementOffset,b.literal(node.offset())),node.typeIndex(),b.literal(element.env().layouts().get(node.type().id()).size()),arrayPath(b,element.index(),node.suffix()),node.owner(),node.descriptor(),node.member(),node.tagPresent(),node.tagType(),node.tagLow(),node.tagHigh());b.mark(inactive);
        }
        for(ZeroGroup group:element.zeroGroups()){
            Label inactive=b.label("array-element-inactive-zero-rows");b.branchZero(group.active(),inactive);Reg zero=b.literal(0);
            enumerateZero(b,group.recipe(),add(b,elementOffset,b.literal(group.offset())),arrayPath(b,element.index(),group.suffix()),(plan,offset,path)->emitArrayRow(b,rows,allocationId,generation,offset,plan.type(),b.literal(plan.plan().size()),path,zero,zero,zero,zero,zero,zero,zero));b.mark(inactive);
        }
    }
    static void applyStore(R8WordBuilder b,Store store,Publication published){
        applyStore(b,store,published,null,null);
    }
    /** A compound custody prefix may have shifted SliceDescriptor rows under the same directory gate. */
    static void applyStore(R8WordBuilder b,Store store,Publication published,Reg directory,Label unknown){
        Values values=store.values();writeActiveBytes(b,values.env(),values.nodes(),values.access().access().address(),values.access().access().size());
        R8NativeMemoryTransaction.markBytes(b,store.bitmap(),true);applyChanges(b,store.changes());
        R8NativeCellLowering.shiftBlock(b,published.cells());Reg rowIndex=b.fresh();b.literal(rowIndex,0);Reference ref=values.access().reference();
        for(int n=0;n<values.nodes().size();n++){
            Node node=values.nodes().get(n);Label inactive=b.label("aggregate-publish-inactive-cell");b.branchZero(node.active(),inactive);Reg row=add(b,published.cells().start(),binary(b,"MULLO",rowIndex,b.literal(R8NativeSidecars.stride(CELL)))),lo=add(b,ref.offset(),b.literal(node.offset())),hi=add(b,lo,b.literal(values.env().layouts().get(node.type().id()).size()));
            Reg[] words={published.cellIds().get(n),ref.allocationId(),ref.generation(),node.typeIndex(),published.sliceIds().get(n),lo,hi,code(b,"ENUM_VALUE_STATE","VALID"),code(b,"ENUM_INIT_STATE","INITIALIZED"),node.member(),node.tagPresent(),node.tagType(),node.tagLow(),node.tagHigh(),node.owner(),node.descriptor(),field(b,values.cells().descriptor(),"TableDescriptor","charge_id")};
            for(int j=0;j<words.length;j++)b.storeWord(row,8L*j,words[j]);b.move(rowIndex,add(b,rowIndex,b.literal(1)));b.mark(inactive);
        }
        for(ZeroPublication zero:published.zeroGroups()){
            Label inactive=b.label("aggregate-zero-publish-inactive");b.branchZero(zero.group().active(),inactive);Reg cell=b.fresh(),slice=b.fresh();b.move(cell,zero.firstCell());b.move(slice,zero.firstSlice());
            enumerateZero(b,zero.group().recipe(),b.literal(zero.group().offset()),zero.group().suffix(),(plan,offset,path)->{
                Reg row=add(b,published.cells().start(),binary(b,"MULLO",rowIndex,b.literal(R8NativeSidecars.stride(CELL)))),lo=add(b,ref.offset(),offset),hi=add(b,lo,b.literal(plan.plan().size())),unused=b.literal(0);
                Reg[] words={cell,ref.allocationId(),ref.generation(),plan.type(),slice,lo,hi,code(b,"ENUM_VALUE_STATE","VALID"),code(b,"ENUM_INIT_STATE","INITIALIZED"),unused,unused,unused,unused,unused,unused,unused,field(b,values.cells().descriptor(),"TableDescriptor","charge_id")};
                for(int j=0;j<words.length;j++)b.storeWord(row,j*8L,words[j]);b.move(rowIndex,add(b,rowIndex,b.literal(1)));b.move(cell,add(b,cell,b.literal(1)));b.move(slice,add(b,slice,b.literal(1)));
            });b.mark(inactive);
        }
        R8NativeCellLowering.sealBlock(b,published.cells());setField(b,ref.allocation(),"AllocationHeader","cell_table_ref",published.indexId());
        Label pending=b.label("aggregate-prior-index-release-pending");b.branchZero(eq(b,published.retirement(),code(b,"ENUM_ALLOC_STATE","RETIRED")),pending);
        Reg prior=directory==null?values.ids().descriptor():lookup(b,table(b,directory,SLICE,unknown),published.priorIndexId(),unknown);
        setField(b,prior,SLICE,"state",published.retirement());b.mark(pending);
    }
}
