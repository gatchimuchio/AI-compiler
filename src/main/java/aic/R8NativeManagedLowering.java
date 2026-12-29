package aic;

import aic.R8MachineIR.*;
import aic.R8TypedCore.*;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeGuardLowering.Reference;
import aic.R8NativeGuardLowering.Access;
import aic.R8LogicalLayout.Layouts;
import aic.R8LogicalLayout.Layout;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Word-MIR construction of managed value and reference operations using protected runtime geometry. */
final class R8NativeManagedLowering {
    record Piece(Reg register,long bitOffset,int bitWidth,List<R8LegalIR.PathStep> path){
        Piece{Objects.requireNonNull(register);path=List.copyOf(path);if(bitOffset<0||bitWidth<=0||bitWidth>64)throw invalid("Invalid exact value piece");}
        Piece(Reg register,long bitOffset,int bitWidth){this(register,bitOffset,bitWidth,List.of());}
    }
    record ValueShape(Type type,List<Piece> pieces,Reg activeIdentity){
        ValueShape{
            Objects.requireNonNull(type);pieces=List.copyOf(pieces);
            if(activeIdentity==null)activeIdentity=pieces.stream().filter(p->p.path().size()==1&&p.path().get(0).kind().equals("UNION_ACTIVE_IDENTITY")).map(Piece::register).findFirst().orElse(null);
            Map<List<R8LegalIR.PathStep>,Long> ends=new LinkedHashMap<>();
            for(Piece p:pieces){Long prior=ends.put(p.path(),Math.addExact(p.bitOffset(),p.bitWidth()));if(prior!=null&&p.bitOffset()<prior)throw invalid("Overlapping or unordered same logical path piece geometry");}
        }
        ValueShape(Type type,List<Piece> pieces){this(type,pieces,null);}
        Reg word(long offset,int width){
            long bit=Math.multiplyExact(offset,8);
            return pieces.stream().filter(x->x.bitOffset()==bit&&x.bitWidth()==width).findFirst().orElseThrow(()->invalid("Exact value piece absent: "+type.id()+"/"+offset+"/"+width)).register();
        }
        Reg single(){if(pieces.size()!=1||pieces.get(0).bitOffset()!=0)throw invalid("Exact one-piece value required");return pieces.get(0).register();}
    }
    /** Runtime metadata authority is an actual compiler-selected private ABI binding, never an operand-supplied pointer. */
    record Environment(Graph graph,Layouts layouts,Map<String,Long> nativeTypeIndices,NativeContext context,Reg actor,Reg scope,R8NativeOrdinaryDispatch.FrameLoans frameLoans,R8NativeDynamicLoanEntry.FrameLoans dynamicFrameLoans,R8NativeDynamicReadLoans.FrameBinding dynamicReadFrame){
        Environment(Graph graph,Layouts layouts,Map<String,Long> nativeTypeIndices,NativeContext context,Reg actor,Reg scope){
            this(graph,layouts,nativeTypeIndices,context,actor,scope,null,null,null);
        }
        Environment(Graph graph,Layouts layouts,Map<String,Long> nativeTypeIndices,NativeContext context,Reg actor,Reg scope,R8NativeOrdinaryDispatch.FrameLoans frameLoans){this(graph,layouts,nativeTypeIndices,context,actor,scope,frameLoans,null,null);}
        Environment(Graph graph,Layouts layouts,Map<String,Long> nativeTypeIndices,NativeContext context,Reg actor,Reg scope,R8NativeOrdinaryDispatch.FrameLoans frameLoans,R8NativeDynamicLoanEntry.FrameLoans dynamicFrameLoans){this(graph,layouts,nativeTypeIndices,context,actor,scope,frameLoans,dynamicFrameLoans,null);}
        Environment{Objects.requireNonNull(graph);Objects.requireNonNull(layouts);nativeTypeIndices=Map.copyOf(nativeTypeIndices);}
        Environment withOrdinaryLoans(R8NativeOrdinaryLoanEntry.EntryRows rows){return new Environment(graph,layouts,nativeTypeIndices,context,actor,scope,new R8NativeOrdinaryDispatch.FrameLoans(rows,null),dynamicFrameLoans,dynamicReadFrame);}
        Environment withRetainedOrdinaryLoans(R8NativeHelperPlans.FunctionEntry entry){return new Environment(graph,layouts,nativeTypeIndices,context,actor,scope,new R8NativeOrdinaryDispatch.FrameLoans(null,Objects.requireNonNull(entry)),dynamicFrameLoans,dynamicReadFrame);}
        Environment withDynamicLoans(R8NativeDynamicLoanEntry.EntryRows rows){return new Environment(graph,layouts,nativeTypeIndices,context,actor,scope,frameLoans,new R8NativeDynamicLoanEntry.FrameLoans(rows,null),dynamicReadFrame);}
        Environment withRetainedDynamicLoans(R8NativeHelperPlans.FunctionEntry entry){return new Environment(graph,layouts,nativeTypeIndices,context,actor,scope,frameLoans,new R8NativeDynamicLoanEntry.FrameLoans(null,Objects.requireNonNull(entry)),dynamicReadFrame);}
        Environment withDynamicReadFrame(R8NativeDynamicReadLoans.Binding registry){return new Environment(graph,layouts,nativeTypeIndices,context,actor,scope,frameLoans,dynamicFrameLoans,registry==null?null:new R8NativeDynamicReadLoans.FrameBinding(registry,null));}
        Environment withRetainedDynamicReadFrame(R8NativeHelperPlans.FunctionEntry entry){return new Environment(graph,layouts,nativeTypeIndices,context,actor,scope,frameLoans,dynamicFrameLoans,R8NativeDynamicReadLoans.needed(entry)?new R8NativeDynamicReadLoans.FrameBinding(null,entry):null);}
        Reg index(R8WordBuilder b,Type type){
            Long index=nativeTypeIndices.get(type.id());if(index==null||index<=0)throw invalid("Actual DP08 native TypeId registry entry absent: "+type.id());return b.literal(index);
        }
        void actualContext(){if(context==null||actor==null||scope==null)throw invalid("Actual protected actor/runtime context binding required");}
    }
    /** Already emitted actual pre-reservation and complete sidecar-transition staging for one current pinned access. */
    record MutationBinding(Reg directory,R8NativeMemoryTransaction.AccessPlan access,Reg reservation,Reg observation,
                           List<R8NativeMemoryTransaction.RecordEdit> edits,List<R8NativeMemoryTransaction.PreparedInsertion> insertions){
        MutationBinding{Objects.requireNonNull(directory);Objects.requireNonNull(access);Objects.requireNonNull(reservation);Objects.requireNonNull(observation);edits=List.copyOf(edits);insertions=List.copyOf(insertions);}
    }
    record ImmutableView(Reg address,Reg length,Reg allocation,Access access){}
    private record RefKey(Reg allocation,Reg generation,Reg offset,Reg present,Reg payload){}
    record Scalar(Reg value,Reg width){}
    private R8NativeManagedLowering(){}

    /** Pure construction dispatch before emission. Supported managed instances still require their actual runtime context. */
    static boolean supports(Graph graph,Node node,List<Type> operands){
        String op=node.opId();Type result=node.resultType();
        if(op.startsWith("layout.")||op.equals("ref.null"))return true;
        if(Set.of("bytes.length","bytes.index","bytes.compare","bytes.eq","string.byte_length","string.byte_index","string.compare","string.eq",
                "string.codepoint_length","string.codepoint_index","dynamic_array.length","dynamic_array.capacity","ref.is_null","ref.eq","ref.order","ref.diff").contains(op))return true;
        if(Set.of("value.copy","value.move").contains(op)&&result!=null&&supportsProtectedLeaf(result))
            return operands.size()==1&&operands.get(0).equals(result)&&(op.equals("value.copy")?result.copyable():result.movable());
        if(Set.of("select","bitcast","value.copy","value.move","array.construct","record.construct","tuple.construct","array.extract","record.extract","tuple.extract","array.insert","record.insert","tuple.insert").contains(op))
            return result!=null&&bitOnly(graph,result,new java.util.HashSet<>())&&operands.stream().allMatch(t->bitOnly(graph,t,new java.util.HashSet<>()));
        if(Set.of("array.eq","record.eq","tuple.eq").contains(op))return !operands.isEmpty()&&operands.stream().allMatch(t->bitOnly(graph,t,new java.util.HashSet<>()));
        if(op.startsWith("union.")||op.startsWith("variant.")){
            if(op.endsWith(".active"))return !operands.isEmpty();
            if(!Set.of("union.construct","union.insert","union.extract","union.eq","variant.construct","variant.insert","variant.extract","variant.eq").contains(op))return false;
            Type container=op.endsWith(".construct")?result:operands.isEmpty()?null:operands.get(0);
            return container!=null&&container.components().stream().allMatch(c->c.typeId()==null||bitOnly(graph,graph.types().get(c.typeId()),new java.util.HashSet<>()));
        }
        return false;
    }

    static void emit(R8WordBuilder b,Node node,List<ValueShape> operands,ValueShape result,Environment e){
        String op=node.opId();
        if(op.startsWith("layout.")){layout(b,node,result,e);return;}
        if(op.equals("ref.null")){b.literal(result.single(),0);return;}
        if(Set.of("value.copy","value.move").contains(op)&&supportsProtectedLeaf(result.type())){
            protectedValueTransfer(b,operands.get(0),result,e,op.equals("value.move"));return;
        }
        if(op.equals("select")){select(b,operands,result,e);return;}
        if(op.equals("bitcast")||op.equals("value.copy")){
            ValueShape value=operands.get(0);
            if(!bitOnly(e.graph(),value.type(),new java.util.HashSet<>())||!bitOnly(e.graph(),result.type(),new java.util.HashSet<>()))
                throw invalid("Managed copy requires actual ownership/liveness transition: "+op);
            project(b,value,result,0,0,extentBits(e,result.type()));return;
        }
        if(Set.of("array.construct","record.construct","tuple.construct","value.move").contains(op)){
            plainConstruct(b,node,operands,result,e);return;
        }
        if(Set.of("array.extract","record.extract","tuple.extract","array.insert","record.insert","tuple.insert").contains(op)){
            component(b,node,operands,result,e);return;
        }
        if(Set.of("array.eq","record.eq","tuple.eq").contains(op)){
            aggregateEqual(b,operands.get(0),operands.get(1),result,e);return;
        }
        if(op.startsWith("union.")||op.startsWith("variant.")){activeComponent(b,node,operands,result,e);return;}
        if(Set.of("bytes.length","bytes.index","bytes.compare","bytes.eq","string.byte_length","string.byte_index","string.compare","string.eq",
                "string.codepoint_length","string.codepoint_index","dynamic_array.length","dynamic_array.capacity","ref.is_null","ref.eq","ref.order","ref.diff").contains(op)){
            observed(b,node,operands,result,e);return;
        }
        throw invalid("Required managed machine transition has no generated implementation: "+op);
    }
    private static long extentBits(Environment e,Type type){return e.layouts().get(type.id()).size().multiply(BigInteger.valueOf(8)).longValueExact();}
    private static String attr(Node node,String name){return R8TypedCore.text(node.attributes(),name);}
    private static void layout(R8WordBuilder b,Node node,ValueShape result,Environment e){
        BigInteger n=R8LogicalLayout.query(e.layouts(),node.opId(),node.attributes());
        if(n.signum()<0||n.bitLength()>64)throw invalid("Layout constant outside result domain");
        b.literal(result.single(),n);
    }
    static boolean bitOnly(Graph graph,Type t,Set<String> active){
        if(!active.add(t.id()))throw invalid("Cyclic by-value type in native projection");
        boolean answer=switch(t.kind()){
            case BOOL,INT,FLOAT,VOID->true;
            case ARRAY,VECTOR->bitOnly(graph,graph.types().get(t.elementTypeId()),active);
            case RECORD,TUPLE->t.components().stream().allMatch(c->bitOnly(graph,graph.types().get(c.typeId()),active));
            default->false;
        };
        active.remove(t.id());return answer;
    }
    private static long mask(int width){return width==64?-1L:(1L<<width)-1L;}
    private static Reg extract(R8WordBuilder b,Piece p,int skip,int width){
        Reg out=p.register();if(skip!=0)out=binary(b,"LSHR",out,b.literal(skip));if(width!=64)out=and(b,out,b.literal(mask(width)));return out;
    }
    /** Logical piece intersections, excluding declared padding. Does not create owner/provenance metadata. */
    private static void project(R8WordBuilder b,ValueShape from,ValueShape to,long fromStart,long toStart,long extent){
        long fromEnd=Math.addExact(fromStart,extent),toEnd=Math.addExact(toStart,extent);
        for(Piece d:to.pieces()){
            long lo=Math.max(d.bitOffset(),toStart),hi=Math.min(Math.addExact(d.bitOffset(),d.bitWidth()),toEnd);if(lo>=hi)continue;
            Reg combined=b.fresh();b.literal(combined,0);
            for(Piece s:from.pieces()){
                long start=Math.max(Math.addExact(fromStart,lo-toStart),s.bitOffset());
                long end=Math.min(Math.addExact(fromStart,hi-toStart),Math.addExact(s.bitOffset(),s.bitWidth()));
                end=Math.min(end,fromEnd);if(start>=end)continue;
                int width=Math.toIntExact(end-start),skip=Math.toIntExact(start-s.bitOffset()),shift=Math.toIntExact(toStart+(start-fromStart)-d.bitOffset());
                Reg part=extract(b,s,skip,width);if(shift!=0)part=binary(b,"SHL",part,b.literal(shift));
                b.move(combined,binary(b,"OR",combined,part));
            }
            long targetMask=mask(Math.toIntExact(hi-lo))<<Math.toIntExact(lo-d.bitOffset());
            if(targetMask!=mask(d.bitWidth()))combined=binary(b,"OR",and(b,d.register(),b.literal(~targetMask)),combined);
            b.move(d.register(),and(b,combined,b.literal(mask(d.bitWidth()))));
        }
    }
    private static void plainConstruct(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,Environment e){
        if(!bitOnly(e.graph(),result.type(),new java.util.HashSet<>()))throw invalid("Actual linear/managed component ownership producer required: "+node.opId());
        for(Piece d:result.pieces())b.literal(d.register(),0);
        if(node.opId().equals("value.move")){project(b,values.get(0),result,0,0,extentBits(e,result.type()));return;}
        Layout layout=e.layouts().get(result.type().id());
        if(result.type().kind()==TypeKind.ARRAY){
            if(layout.repeat()==null||!layout.repeat().count().equals(BigInteger.valueOf(values.size())))throw invalid("Exact array component population differs");
            long stride=layout.repeat().stride().multiply(BigInteger.valueOf(8)).longValueExact();
            for(int i=0;i<values.size();i++)project(b,values.get(i),result,0,Math.multiplyExact(i,stride),extentBits(e,values.get(i).type()));
        }else {
            if(layout.slots().size()!=values.size())throw invalid("Exact field/position population differs");
            for(int i=0;i<values.size();i++){
                R8LogicalLayout.Slot slot=layout.slots().get(i);ValueShape value=values.get(i);
                if(!slot.typeId().equals(value.type().id()))throw invalid("Native component exact type differs");
                project(b,value,result,0,slot.offset().multiply(BigInteger.valueOf(8)).longValueExact(),extentBits(e,value.type()));
            }
        }
    }
    private static void component(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,Environment e){
        ValueShape source=values.get(0);String op=node.opId();boolean insert=op.endsWith(".insert");
        if(!bitOnly(e.graph(),source.type(),new java.util.HashSet<>())||!bitOnly(e.graph(),result.type(),new java.util.HashSet<>()))
            throw invalid("Actual component owner transfer/active path producer required");
        Layout layout=e.layouts().get(source.type().id());
        for(Piece p:result.pieces())b.literal(p.register(),0);
        if(insert)project(b,source,result,0,0,extentBits(e,source.type()));
        if(!op.startsWith("array.")){
            String id=R8TypedCore.text(R8TypedCore.record(node.operands().get(1)),"id");
            R8LogicalLayout.Slot slot=layout.slots().stream().filter(s->s.id().equals(id)).findFirst().orElseThrow(()->invalid("Exact component slot absent"));
            long offset=slot.offset().multiply(BigInteger.valueOf(8)).longValueExact(),length=slot.size().multiply(BigInteger.valueOf(8)).longValueExact();
            if(insert)project(b,values.get(1),result,0,offset,length);
            else project(b,source,result,offset,0,length);
            return;
        }
        BigInteger count=layout.repeat().count();long stride=layout.repeat().stride().multiply(BigInteger.valueOf(8)).longValueExact();
        Reg index=values.get(1).single();Label invalid=b.label("array-index-invalid"),done=b.label("array-component-done");
        require(b,ult(b,index,b.literal(count)),invalid);
        if(stride==0)b.jump(done);
        else{
            long size=layout.size().longValueExact(),align=layout.alignment().longValueExact();
            R8WordBuilder.Scratch slot=b.scratch(size,align);
            Reg base=slot.base();stagePlain(b,source,base);
            Reg address=checkedAdd(b,base,checkedMultiply(b,index,layout.repeat().stride().longValueExact(),invalid),invalid);
            if(insert){stagePlain(b,values.get(2),address);restorePlain(b,result,base);}
            else restorePlain(b,result,address);
            b.jump(done);
        }
        b.mark(invalid);b.trap("INDEX_RANGE",null);b.mark(done);
    }
    static void stagePlain(R8WordBuilder b,ValueShape value,Reg address){
        for(Piece p:value.pieces()){
            if((p.bitOffset()&7)!=0||(p.bitWidth()&7)!=0)throw invalid("Exact byte-aligned logical value piece required");
            for(int i=0;i<p.bitWidth()/8;i++)b.storeByte(address,p.bitOffset()/8+i,extract(b,p,i*8,8));
        }
    }
    static void restorePlain(R8WordBuilder b,ValueShape value,Reg address){
        for(Piece p:value.pieces()){
            if((p.bitOffset()&7)!=0||(p.bitWidth()&7)!=0)throw invalid("Exact byte-aligned logical value piece required");
            Reg bits=b.fresh();b.literal(bits,0);
            for(int i=0;i<p.bitWidth()/8;i++){
                Reg octet=loadByte(b,address,p.bitOffset()/8+i);
                if(i!=0)octet=binary(b,"SHL",octet,b.literal(i*8));
                b.move(bits,binary(b,"OR",bits,octet));
            }
            b.move(p.register(),bits);
        }
    }
    /** Actual scalar/plain component load after full DP08 access/race preflight and staged race update. */
    static void emitPlainLoad(R8WordBuilder b,Environment e,ValueShape result,MutationBinding actual,Label fail){
        if(!bitOnly(e.graph(),result.type(),new java.util.HashSet<>())||!actual.access().read()||actual.access().write())
            throw invalid("Actual COPY load requires an exact plain copyable typed read transition");
        long size=e.layouts().get(result.type().id()).size().longValueExact();
        constant(b,actual.access().access().size(),size,fail);
        R8NativeMemoryTransaction.Staged staged=new R8NativeMemoryTransaction.Staged(actual.edits(),List.of(),actual.reservation(),actual.observation());
        R8NativeMemoryTransaction.Prepared prepared=R8NativeMemoryTransaction.prepare(b,staged,fail);
        restorePlain(b,result,actual.access().access().address());
        R8NativeMemoryTransaction.apply(b,prepared);
        for(var insertion:actual.insertions())R8NativeMemoryTransaction.applyInsertion(b,insertion);
    }
    /** Stages exact declared representation, including zero padding, before the first live memory write. */
    static void emitPlainStore(R8WordBuilder b,Environment e,ValueShape input,MutationBinding actual,Label fail){
        if(!bitOnly(e.graph(),input.type(),new java.util.HashSet<>())||!actual.access().write())
            throw invalid("Actual store requires exact plain typed value or a separate owner-transfer route");
        Layout layout=e.layouts().get(input.type().id());long size=layout.size().longValueExact(),alignment=layout.alignment().longValueExact();
        constant(b,actual.access().access().size(),size,fail);
        List<R8NativeMemoryTransaction.ByteEdit> bytes=new ArrayList<>();
        if(size!=0){
            Reg scratch=b.scratch(size,alignment).base();Reg i=b.fresh();b.literal(i,0);
            Label clear=b.label("typed-store-stage-zero"),ready=b.label("typed-store-stage-ready");
            b.mark(clear);b.branchZero(ult(b,i,b.literal(size)),ready);b.storeByte(add(b,scratch,i),0,b.literal(0));b.move(i,add(b,i,b.literal(1)));b.jump(clear);b.mark(ready);
            stagePlain(b,input,scratch);
            bytes.add(new R8NativeMemoryTransaction.ByteEdit(actual.access().access().address(),b.literal(size),scratch,b.literal(size),b.literal(size),false));
        }
        List<R8NativeMemoryTransaction.RecordEdit> edits=new ArrayList<>(actual.edits());
        edits.add(R8NativeMemoryTransaction.fieldEdit(b,actual.access().cell(),"TypedCellRecord",Map.of(
                "initialized",b.literal(R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED")),
                "value_state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID")))));
        R8NativeMemoryTransaction.BitmapPlan bitmap=R8NativeMemoryTransaction.bitmapPlan(b,actual.directory(),actual.access().access(),fail);
        R8NativeMemoryTransaction.Prepared prepared=R8NativeMemoryTransaction.prepare(b,new R8NativeMemoryTransaction.Staged(edits,bytes,actual.reservation(),actual.observation()),fail);
        R8NativeMemoryTransaction.apply(b,prepared);R8NativeMemoryTransaction.markBytes(b,bitmap,true);
        for(var insertion:actual.insertions())R8NativeMemoryTransaction.applyInsertion(b,insertion);
    }
    static boolean supportsProtectedLeaf(Type type){
        return switch(type.kind()){
            case BYTES,STRING,DYNAMIC_ARRAY->true;
            case REFERENCE->type.field("access_mode").equals("ORDINARY")&&!type.field("ownership").equals("SHARED_SYNC");
            default->false;
        };
    }
    record ProtectedValue(Reg id,Reg ownerScope){}
    /** An actual protected value resolves its private descriptor and the exact current logical carrier. */
    static ProtectedValue protectedValue(R8WordBuilder b,Environment e,Reg directory,ValueShape value,Label denied,Label invalid){
        Type type=value.type();Reg id=value.word(0,64),ownerScope=b.fresh();b.literal(ownerScope,0);
        if(type.kind()==TypeKind.BYTES||type.kind()==TypeKind.STRING){
            ImmutableView view=immutable(b,value,e,directory,invalid);
            if(type.kind()==TypeKind.STRING)validateUtf8(b,view,invalid);
        }else if(type.kind()==TypeKind.DYNAMIC_ARRAY){
            var view=R8NativeDynamicLowering.view(b,value,e,directory,invalid);R8NativeDynamicLowering.requireOwner(b,view,denied);
            guardLinearRegion(b,directory,view.allocation(),view.allocationId(),view.generation(),view.ownerBinding(),true,denied,invalid);
            b.move(ownerScope,e.scope());
        }else if(type.kind()==TypeKind.REFERENCE){
            Label empty=b.label("protected-null-reference"),finish=b.label("protected-reference-valid");
            b.branchZero(id,empty);
            Reference ref=reference(b,directory,id,e.index(b,type),denied,invalid);
            liveIdentity(b,ref,type,e,directory,denied,invalid);
            if(type.linear()){
                if(type.field("ownership").equals("OWNER"))guardLinearRegion(b,directory,ref.allocation(),ref.allocationId(),ref.generation(),ref.leaseId(),true,denied,invalid);
                else if(!type.field("ownership").equals("NONOWNING"))guardLinearRegion(b,directory,ref.allocation(),ref.allocationId(),ref.generation(),ref.leaseId(),false,denied,invalid);
                b.move(ownerScope,e.scope());
            }
            b.jump(finish);b.mark(empty);if(!R8TypedCore.bool(type.definition(),"nullable"))b.jump(denied);b.mark(finish);
        }else throw invalid("Protected leaf authority unavailable for exact type");
        return new ProtectedValue(id,ownerScope);
    }
    /** A whole owner cannot move while a dependent pin or borrow is active; a lease may not move with live children. */
    private static void guardLinearRegion(R8WordBuilder b,Reg directory,Reg allocation,Reg allocationId,Reg generation,Reg currentLease,
                                          boolean wholeOwner,Label denied,Label invalid){
        constant(b,field(b,allocation,"AllocationHeader","pin_count"),0,denied);
        Table ids=slice(b,directory,field(b,allocation,"AllocationHeader","lease_table_ref"),"ID_WORD",invalid),leases=table(b,directory,"LeaseRecord",invalid);
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("protected-owner-lease-scan"),next=b.label("protected-owner-lease-next"),done=b.label("protected-owner-lease-clear");
        b.mark(loop);b.branchZero(ult(b,i,ids.used()),done);Reg id=loadWord(b,row(b,ids,i,invalid),0),lease=lookup(b,leases,id,invalid);
        equal(b,field(b,lease,"LeaseRecord","allocation_id"),allocationId,invalid);equal(b,field(b,lease,"LeaseRecord","generation"),generation,invalid);
        Reg state=field(b,lease,"LeaseRecord","state");b.branchZero(not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED")))),next);
        expectedField(b,lease,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),invalid);
        constant(b,field(b,lease,"LeaseRecord","pin_count"),0,denied);
        if(wholeOwner)equal(b,id,currentLease,denied);else constant(b,eq(b,field(b,lease,"LeaseRecord","parent_lease"),currentLease),0,denied);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    static void guardStoredOwner(R8WordBuilder b,Reg directory,Reg descriptor,Reg permittedCell,Label denied,Label invalid){
        Label noOwner=b.label("protected-null-owner");b.branchZero(descriptor,noOwner);
        Table cells=table(b,directory,"TypedCellRecord",invalid);Reg i=b.fresh();b.literal(i,0);
        Label loop=b.label("protected-stored-owner-scan"),next=b.label("protected-stored-owner-next");
        b.mark(loop);b.branchZero(ult(b,i,cells.used()),noOwner);Reg cell=row(b,cells,i,invalid);
        b.branchZero(eq(b,field(b,cell,"TypedCellRecord","descriptor_id"),descriptor),next);
        Reg state=field(b,cell,"TypedCellRecord","value_state");constant(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"))),0,invalid);
        b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),next);
        nonzero(b,field(b,cell,"TypedCellRecord","owner_scope"),invalid);equal(b,cell,permittedCell,denied);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(noOwner);
    }
    static void guardCleanup(R8WordBuilder b,Reg directory,Reg descriptor,Reg cellId,Label denied,Label invalid){
        Table reservations=table(b,directory,"CleanupReservationRecord",invalid),resources=table(b,directory,"CleanupResourceRecord",invalid);
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("protected-cleanup-scan"),next=b.label("protected-cleanup-next"),done=b.label("protected-cleanup-clear");
        b.mark(loop);b.branchZero(ult(b,i,reservations.used()),done);Reg row=row(b,reservations,i,invalid),state=field(b,row,"CleanupReservationRecord","state");
        Reg unresolved=eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_CLEANUP_STATE","UNKNOWN")));
        Reg armed=binary(b,"OR",unresolved,binary(b,"OR",eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_CLEANUP_STATE","REGISTERED"))),eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_CLEANUP_STATE","RUNNING")))));
        b.branchZero(armed,next);Reg resource=lookup(b,resources,field(b,row,"CleanupReservationRecord","resource_identity"),invalid);
        Reg byValue=and(b,not(b,eq(b,descriptor,b.literal(0))),eq(b,field(b,resource,"CleanupResourceRecord","descriptor_id"),descriptor));
        Reg byCell=and(b,not(b,eq(b,cellId,b.literal(0))),eq(b,field(b,resource,"CleanupResourceRecord","cell_id"),cellId));
        Reg related=binary(b,"OR",byValue,byCell);constant(b,and(b,related,unresolved),0,invalid);constant(b,related,0,denied);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    private record CellNeighborhood(Table ids,Table cells,Table slices,Table targetPath,Reg root,Reg from,Reg end,boolean move){}
    private static Reg prefix(R8WordBuilder b,Reg prefixBase,Reg prefixCount,Reg pathBase,Reg pathCount){
        Reg same=b.fresh(),i=b.fresh();b.literal(same,0);b.literal(i,0);Label loop=b.label("protected-path-prefix"),yes=b.label("protected-path-prefix-yes"),done=b.label("protected-path-prefix-done");
        b.branchZero(not(b,ult(b,pathCount,prefixCount)),done);b.mark(loop);b.branchZero(ult(b,i,prefixCount),yes);
        int stride=R8NativeSidecars.stride("PathStepRecord");Reg offset=binary(b,"MULLO",i,b.literal(stride)),a=add(b,prefixBase,offset),c=add(b,pathBase,offset);
        for(int field=0;field<stride;field+=8)b.branchZero(eq(b,loadWord(b,a,field),loadWord(b,c,field)),done);
        b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(yes);b.literal(same,1);b.mark(done);return same;
    }
    private record Relation(Reg affected,Reg ancestor){}
    private static Relation relation(R8WordBuilder b,Reg lower,Reg upper,Reg from,Reg end,Reg base,Reg count,Table target){
        Reg sameOrAncestor=prefix(b,base,count,target.base(),target.used()),descendant=prefix(b,target.base(),target.used(),base,count);
        Reg encloses=and(b,not(b,ult(b,from,lower)),not(b,ult(b,upper,end))),enclosed=and(b,not(b,ult(b,lower,from)),not(b,ult(b,end,upper)));
        Reg overlap=and(b,ult(b,lower,upper),and(b,ult(b,from,end),and(b,ult(b,lower,end),ult(b,from,upper))));
        Reg affected=binary(b,"OR",overlap,and(b,binary(b,"OR",sameOrAncestor,descendant),binary(b,"OR",encloses,enclosed)));
        return new Relation(affected,and(b,sameOrAncestor,and(b,encloses,ult(b,count,target.used()))));
    }
    private static CellNeighborhood preflightNeighborhood(R8WordBuilder b,MutationBinding actual,boolean move,Label denied,Label invalid){
        Reg directory=actual.directory(),root=actual.access().cell();Reference ref=actual.access().reference();
        nonzero(b,root,invalid);Table ids=slice(b,directory,field(b,ref.allocation(),"AllocationHeader","cell_table_ref"),"ID_WORD",invalid),
                cells=table(b,directory,"TypedCellRecord",invalid),slices=table(b,directory,"SliceDescriptor",invalid),types=table(b,directory,"TypeLayoutRecord",invalid),target=referencePath(b,directory,ref,invalid);
        Reg from=ref.offset(),end=checkedAdd(b,from,actual.access().access().size(),invalid),i=b.fresh();b.literal(i,0);
        Label loop=b.label("protected-cell-neighborhood"),next=b.label("protected-cell-neighborhood-next"),done=b.label("protected-cell-neighborhood-ready");
        b.mark(loop);b.branchZero(ult(b,i,ids.used()),done);Reg item=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,item,"TypedCellRecord","allocation_id"),ref.allocationId(),invalid);equal(b,field(b,item,"TypedCellRecord","generation"),ref.generation(),invalid);
        Reg lower=field(b,item,"TypedCellRecord","lower"),upper=field(b,item,"TypedCellRecord","upper"),state=field(b,item,"TypedCellRecord","value_state");
        atMost(b,lower,upper,invalid);atMost(b,upper,field(b,ref.allocation(),"AllocationHeader","size_bytes"),invalid);
        Table path=slice(b,directory,field(b,item,"TypedCellRecord","path_slice"),"PATH_STEP",invalid);
        Relation related=relation(b,lower,upper,from,end,path.base(),path.used(),target);
        b.branchZero(related.affected(),next);
        constant(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"))),0,invalid);
        b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),next);
        Reg selected=eq(b,item,root),type=lookup(b,types,field(b,item,"TypedCellRecord","type_index"),invalid);
        Reg linear=not(b,eq(b,and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(128)),b.literal(0)));
        Reg permitted=move?binary(b,"OR",selected,related.ancestor()):related.ancestor();
        constant(b,and(b,linear,not(b,permitted)),0,denied);
        if(move){guardCleanup(b,directory,field(b,item,"TypedCellRecord","descriptor_id"),field(b,item,"TypedCellRecord","cell_id"),denied,invalid);}
        else{Label retain=b.label("protected-store-retain-ancestor");b.branchZero(not(b,related.ancestor()),retain);
            guardCleanup(b,directory,field(b,item,"TypedCellRecord","descriptor_id"),field(b,item,"TypedCellRecord","cell_id"),denied,invalid);b.mark(retain);}
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
        return new CellNeighborhood(ids,cells,slices,target,root,from,end,move);
    }
    /** The gate and stable keys were checked above; commit traversal cannot introduce a new rejection after user bytes change. */
    private static Reg trustedLookup(R8WordBuilder b,Table table,Reg id){
        Reg low=b.fresh(),high=b.fresh();b.literal(low,0);b.move(high,table.used());Label loop=b.label("protected-commit-key"),lower=b.label("protected-commit-lower"),done=b.label("protected-commit-key-found");
        b.mark(loop);b.branchZero(ult(b,low,high),done);Reg middle=add(b,low,binary(b,"LSHR",sub(b,high,low),b.literal(1))),
                current=add(b,table.base(),binary(b,"MULLO",middle,b.literal(table.stride())));
        b.branchZero(ult(b,loadWord(b,current,0),id),lower);b.move(low,add(b,middle,b.literal(1)));b.jump(loop);
        b.mark(lower);b.move(high,middle);b.jump(loop);b.mark(done);return add(b,table.base(),binary(b,"MULLO",low,b.literal(table.stride())));
    }
    private static void commitNeighborhood(R8WordBuilder b,CellNeighborhood plan){
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("protected-cell-commit"),next=b.label("protected-cell-commit-next"),done=b.label("protected-cell-commit-done");
        b.mark(loop);b.branchZero(ult(b,i,plan.ids().used()),done);
        Reg item=trustedLookup(b,plan.cells(),loadWord(b,add(b,plan.ids().base(),binary(b,"SHL",i,b.literal(3))),0));
        b.branchZero(not(b,eq(b,item,plan.root())),next);
        Reg state=field(b,item,"TypedCellRecord","value_state");b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),next);
        Reg path=trustedLookup(b,plan.slices(),field(b,item,"TypedCellRecord","path_slice"));
        Relation related=relation(b,field(b,item,"TypedCellRecord","lower"),field(b,item,"TypedCellRecord","upper"),plan.from(),plan.end(),
                field(b,path,"SliceDescriptor","base"),field(b,path,"SliceDescriptor","used_count"),plan.targetPath());
        b.branchZero(related.affected(),next);if(!plan.move())b.branchZero(not(b,related.ancestor()),next);
        setField(b,item,"TypedCellRecord","value_state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE",plan.move()?"MOVED":"INVALIDATED")));
        setField(b,item,"TypedCellRecord","initialized",b.literal(R8NativeSidecars.enumCode("ENUM_INIT_STATE","UNINITIALIZED")));
        setField(b,item,"TypedCellRecord","owner_scope",b.literal(0));setField(b,item,"TypedCellRecord","descriptor_id",b.literal(0));
        Label retainTag=b.label("protected-retain-enclosing-tag");b.branchZero(not(b,related.ancestor()),retainTag);
        for(String name:List.of("active_member","tag_present","tag_type","tag_lo","tag_hi"))setField(b,item,"TypedCellRecord",name,b.literal(0));b.mark(retainTag);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }

    /** Fully preflighted typed leaf transaction, kept private until the actual enclosing occurrence starts. */
    record ProtectedTransaction(R8NativeMemoryTransaction.Prepared staged,R8NativeMemoryTransaction.BitmapPlan bitmap,CellNeighborhood neighborhood,
                                boolean write,List<R8NativeMemoryTransaction.PreparedInsertion> insertions){ProtectedTransaction{insertions=List.copyOf(insertions);}}
    /** COPY uses the actual typed root and protected value; MOVE additionally transfers the unique current cell owner. */
    static void emitProtectedLoad(R8WordBuilder b,Environment e,ValueShape result,MutationBinding actual,boolean move,Label ownership,Label invalid){
        commitProtected(b,prepareProtectedLoad(b,e,result,actual,move,ownership,invalid));
    }
    static ProtectedTransaction prepareProtectedLoad(R8WordBuilder b,Environment e,ValueShape result,MutationBinding actual,boolean move,Label ownership,Label invalid){
        if(!supportsProtectedLeaf(result.type())||!actual.access().read()||actual.access().write()!=move||(!move&&!result.type().copyable()))throw invalid("Protected load transfer differs from adopted contract");
        Reg cell=actual.access().cell();nonzero(b,cell,invalid);restorePlain(b,result,actual.access().access().address());
        ProtectedValue value=protectedValue(b,e,actual.directory(),result,ownership,invalid);
        equal(b,field(b,cell,"TypedCellRecord","descriptor_id"),value.id(),invalid);
        equal(b,field(b,cell,"TypedCellRecord","owner_scope"),value.ownerScope(),invalid);
        List<R8NativeMemoryTransaction.RecordEdit> edits=new ArrayList<>(actual.edits());CellNeighborhood neighborhood=null;
        R8NativeMemoryTransaction.BitmapPlan bitmap=null;
        if(move){
            Reference source=actual.access().reference();constant(b,source.leaseId(),0,ownership);
            equal(b,field(b,source.allocation(),"AllocationHeader","owner_actor_id"),e.actor(),ownership);
            constant(b,field(b,source.allocation(),"AllocationHeader","pin_count"),0,ownership);
            if(result.type().linear())guardStoredOwner(b,actual.directory(),value.id(),cell,ownership,invalid);
            guardCleanup(b,actual.directory(),value.id(),field(b,cell,"TypedCellRecord","cell_id"),ownership,invalid);
            neighborhood=preflightNeighborhood(b,actual,true,ownership,invalid);bitmap=R8NativeMemoryTransaction.bitmapPlan(b,actual.directory(),actual.access().access(),invalid);
            edits.add(R8NativeMemoryTransaction.fieldEdit(b,cell,"TypedCellRecord",Map.of("value_state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED")),
                    "initialized",b.literal(R8NativeSidecars.enumCode("ENUM_INIT_STATE","UNINITIALIZED")),"owner_scope",b.literal(0),"descriptor_id",b.literal(0))));
        }
        var staged=R8NativeMemoryTransaction.prepare(b,new R8NativeMemoryTransaction.Staged(edits,List.of(),actual.reservation(),actual.observation()),invalid);
        return new ProtectedTransaction(staged,bitmap,neighborhood,false,actual.insertions());
    }
    /** Store exactly the validated carrier and current logical owner. No descriptor authority is reconstructed from stored bits. */
    static void emitProtectedStore(R8WordBuilder b,Environment e,ValueShape input,MutationBinding actual,Label ownership,Label invalid){
        commitProtected(b,prepareProtectedStore(b,e,input,actual,ownership,invalid));
    }
    static ProtectedTransaction prepareProtectedStore(R8WordBuilder b,Environment e,ValueShape input,MutationBinding actual,Label ownership,Label invalid){
        ProtectedValue value=preflightProtectedStore(b,e,input,actual,ownership,invalid);
        return prepareProtectedStoreValidated(b,e,input,actual,value,ownership,invalid);
    }
    /** Validate the source owner before any private projection of its admitted successor. */
    static ProtectedValue preflightProtectedStore(R8WordBuilder b,Environment e,ValueShape input,MutationBinding actual,Label ownership,Label invalid){
        if(!supportsProtectedLeaf(input.type())||!actual.access().write())throw invalid("Protected store requires actual admitted typed value and target");
        Reg cell=actual.access().cell();nonzero(b,cell,invalid);ProtectedValue value=protectedValue(b,e,actual.directory(),input,ownership,invalid);
        if(input.type().linear()){
            guardStoredOwner(b,actual.directory(),value.id(),b.literal(0),ownership,invalid);
            guardCleanup(b,actual.directory(),value.id(),b.literal(0),ownership,invalid);
        }
        return value;
    }
    /** Prepare the exact bytes and metadata after an independently staged storage custody successor. */
    static ProtectedTransaction prepareProtectedStoreValidated(R8WordBuilder b,Environment e,ValueShape input,MutationBinding actual,ProtectedValue value,Label ownership,Label invalid){
        Reg cell=actual.access().cell();nonzero(b,cell,invalid);
        equal(b,input.word(0,64),value.id(),invalid);
        CellNeighborhood neighborhood=preflightNeighborhood(b,actual,false,ownership,invalid);
        guardCleanup(b,actual.directory(),field(b,cell,"TypedCellRecord","descriptor_id"),field(b,cell,"TypedCellRecord","cell_id"),ownership,invalid);
        var layout=e.layouts().get(input.type().id());long size=layout.size().longValueExact();Reg scratch=b.scratch(size,layout.alignment().longValueExact()).base();
        stagePlain(b,input,scratch);
        var bytes=new R8NativeMemoryTransaction.ByteEdit(actual.access().access().address(),b.literal(size),scratch,b.literal(size),b.literal(size),false);
        List<R8NativeMemoryTransaction.RecordEdit> edits=new ArrayList<>(actual.edits());
        edits.add(R8NativeMemoryTransaction.fieldEdit(b,cell,"TypedCellRecord",Map.of("value_state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID")),
                "initialized",b.literal(R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED")),"owner_scope",value.ownerScope(),"descriptor_id",value.id(),
                "active_member",b.literal(0),"tag_present",b.literal(0),"tag_type",b.literal(0),"tag_lo",b.literal(0),"tag_hi",b.literal(0))));
        var bitmap=R8NativeMemoryTransaction.bitmapPlan(b,actual.directory(),actual.access().access(),invalid);
        var staged=R8NativeMemoryTransaction.prepare(b,new R8NativeMemoryTransaction.Staged(edits,List.of(bytes),actual.reservation(),actual.observation()),invalid);
        return new ProtectedTransaction(staged,bitmap,neighborhood,true,actual.insertions());
    }
    static void commitProtected(R8WordBuilder b,ProtectedTransaction prepared){
        R8NativeMemoryTransaction.apply(b,prepared.staged());
        if(prepared.bitmap()!=null){R8NativeMemoryTransaction.markBytes(b,prepared.bitmap(),prepared.write());commitNeighborhood(b,prepared.neighborhood());}
        for(var insertion:prepared.insertions())R8NativeMemoryTransaction.applyInsertion(b,insertion);
    }
    /** The adopted checked SSA flow consumes the source of a MOVE; actual descriptor ownership remains the same identity in the result. */
    private static void protectedValueTransfer(R8WordBuilder b,ValueShape source,ValueShape result,Environment e,boolean move){
        if(!source.type().equals(result.type())||(move?!result.type().movable():!result.type().copyable()))throw invalid("Exact protected value transfer differs");
        e.actualContext();Label before=b.label("protected-transfer-runtime-unavailable"),denied=b.label("protected-transfer-owner-denied"),
                bad=b.label("protected-transfer-unknown"),done=b.label("protected-transfer-complete");
        Reg directory=directory(b,e.context(),before),gate=directoryLock(b,directory);acquire(b,gate);
        ProtectedValue actual=protectedValue(b,e,directory,source,denied,bad);
        if(move&&source.type().linear()){
            guardStoredOwner(b,directory,actual.id(),b.literal(0),denied,bad);
            guardCleanup(b,directory,actual.id(),b.literal(0),denied,bad);
        }
        project(b,source,result,0,0,extentBits(e,result.type()));release(b,gate);b.jump(done);
        b.mark(denied);release(b,gate);b.status(2);
        b.mark(bad);release(b,gate);b.status(2);b.mark(before);b.status(3);b.mark(done);
    }
    private static void aggregateEqual(R8WordBuilder b,ValueShape a,ValueShape c,ValueShape result,Environment e){
        if(!bitOnly(e.graph(),a.type(),new java.util.HashSet<>())||!a.type().equals(c.type()))throw invalid("Actual managed component equality/liveness required");
        Label unequal=b.label("component-unequal"),done=b.label("component-equality");
        semanticEq(b,e,a.type(),a,c,0,unequal);
        b.literal(result.single(),1);b.jump(done);b.mark(unequal);b.literal(result.single(),0);b.mark(done);
    }
    private static Reg bitsAt(R8WordBuilder b,ValueShape value,long offset,int width){
        Reg combined=b.fresh();b.literal(combined,0);long end=Math.addExact(offset,width);
        for(Piece p:value.pieces()){
            long low=Math.max(offset,p.bitOffset()),high=Math.min(end,p.bitOffset()+p.bitWidth());if(low>=high)continue;
            Reg bits=extract(b,p,Math.toIntExact(low-p.bitOffset()),Math.toIntExact(high-low));
            int shift=Math.toIntExact(low-offset);if(shift!=0)bits=binary(b,"SHL",bits,b.literal(shift));
            b.move(combined,binary(b,"OR",combined,bits));
        }return combined;
    }
    private static void semanticEq(R8WordBuilder b,Environment e,Type t,ValueShape a,ValueShape c,long offset,Label unequal){
        Layout l=e.layouts().get(t.id());
        switch(t.kind()){
            case VOID->{}
            case BOOL,INT->{
                int width=t.kind()==TypeKind.BOOL?8:t.width();
                for(int i=0;i<width;i+=64){int bits=Math.min(64,width-i);equal(b,bitsAt(b,a,offset+i,bits),bitsAt(b,c,offset+i,bits),unequal);}
            }
            case FLOAT->{
                int width=t.width();long absoluteMask=width==32?0x7fff_ffffL:Long.MAX_VALUE,exp=width==32?0x7f80_0000L:0x7ff0_0000_0000_0000L;
                long fraction=width==32?0x007f_ffffL:0x000f_ffff_ffff_ffffL;
                Reg x=bitsAt(b,a,offset,width),y=bitsAt(b,c,offset,width);
                for(Reg r:List.of(x,y)){
                    Reg nan=and(b,eq(b,and(b,r,b.literal(exp)),b.literal(exp)),not(b,eq(b,and(b,r,b.literal(fraction)),b.literal(0))));
                    constant(b,nan,0,unequal);
                }
                Reg bothZero=and(b,eq(b,and(b,x,b.literal(absoluteMask)),b.literal(0)),eq(b,and(b,y,b.literal(absoluteMask)),b.literal(0)));
                require(b,binary(b,"OR",bothZero,eq(b,x,y)),unequal);
            }
            case ARRAY,VECTOR->{
                if(l.repeat()==null)throw invalid("Exact repeated component geometry unavailable");
                Type element=e.graph().types().get(t.elementTypeId());long stride=l.repeat().stride().multiply(BigInteger.valueOf(8)).longValueExact();
                if(stride==0){if(l.repeat().count().signum()!=0)semanticEq(b,e,element,a,c,offset,unequal);return;}
                long count=l.repeat().count().longValueExact();
                for(long i=0;i<count;i++)semanticEq(b,e,element,a,c,Math.addExact(offset,Math.multiplyExact(i,stride)),unequal);
            }
            case RECORD,TUPLE->{
                for(R8LogicalLayout.Slot slot:l.slots())semanticEq(b,e,e.graph().types().get(slot.typeId()),a,c,
                        Math.addExact(offset,slot.offset().multiply(BigInteger.valueOf(8)).longValueExact()),unequal);
            }
            default->throw invalid("No raw comparison for managed/active identity");
        }
    }
    private static ValueShape alternative(ValueShape value,R8LogicalLayout.Slot slot,Type payload){
        List<Piece> selected=new ArrayList<>();long base=slot.offset().multiply(BigInteger.valueOf(8)).longValueExact();
        for(Piece piece:value.pieces())if(!piece.path().isEmpty()&&piece.path().get(0).kind().equals(slot.kind())&&piece.path().get(0).id().equals(slot.id()))
            selected.add(new Piece(piece.register(),Math.subtractExact(piece.bitOffset(),base),piece.bitWidth(),piece.path().subList(1,piece.path().size())));
        return new ValueShape(payload,selected);
    }
    private static ValueShape tag(ValueShape value,Layout layout,Environment e){
        Type type=e.graph().types().get(layout.variant().tagType());long offset=layout.variant().tagOffset().multiply(BigInteger.valueOf(8)).longValueExact();
        List<Piece> pieces=new ArrayList<>();
        for(Piece piece:value.pieces())if(!piece.path().isEmpty()&&piece.path().get(0).kind().equals("VARIANT_TAG"))
            pieces.add(new Piece(piece.register(),Math.subtractExact(piece.bitOffset(),offset),piece.bitWidth(),piece.path().subList(1,piece.path().size())));
        return new ValueShape(type,pieces);
    }
    private static List<R8LogicalLayout.Slot> alternatives(Layout layout,Type container){
        if(container.kind()==TypeKind.UNION)return layout.slots();
        List<R8LogicalLayout.Slot> result=new ArrayList<>();
        for(Component c:container.components()){
            if(c.typeId()==null)result.add(new R8LogicalLayout.Slot("VARIANT_PAYLOAD",c.id(),null,layout.variant().payloadOffset(),BigInteger.ZERO,BigInteger.ONE,c.tag()));
            else result.add(layout.slots().stream().filter(s->s.kind().equals("VARIANT_PAYLOAD")&&s.id().equals(c.id())).findFirst().orElseThrow(()->invalid("Declared variant payload slot absent")));
        }
        return List.copyOf(result);
    }
    private static BigInteger tagValue(Node node){return new BigInteger(R8TypedCore.text(R8TypedCore.record(node.attributes().field("tag")),"value"));}
    private static int selected(Node node,List<R8LogicalLayout.Slot> alternatives,boolean union){
        for(int i=0;i<alternatives.size();i++){
            R8LogicalLayout.Slot slot=alternatives.get(i);
            if(union?slot.id().equals(attr(node,"member")):Objects.equals(slot.activeTag(),tagValue(node)))return i;
        }
        throw invalid("Exact declared active alternative absent");
    }
    private static Reg variantEquals(R8WordBuilder b,ValueShape tag,BigInteger mathematical){
        BigInteger bits=mathematical.mod(BigInteger.ONE.shiftLeft(tag.type().width()));Reg same=b.literal(1);
        for(Piece p:tag.pieces()){
            BigInteger selected=bits.shiftRight(Math.toIntExact(p.bitOffset())).and(BigInteger.ONE.shiftLeft(p.bitWidth()).subtract(BigInteger.ONE));
            same=and(b,same,eq(b,p.register(),b.literal(selected)));
        }
        return same;
    }
    private static void emitVariantTag(R8WordBuilder b,ValueShape tag,BigInteger mathematical){
        BigInteger bits=mathematical.mod(BigInteger.ONE.shiftLeft(tag.type().width()));
        for(Piece p:tag.pieces())b.literal(p.register(),bits.shiftRight(Math.toIntExact(p.bitOffset())).and(BigInteger.ONE.shiftLeft(p.bitWidth()).subtract(BigInteger.ONE)));
    }
    private static Reg ordinal(R8WordBuilder b,ValueShape value,Layout layout,List<R8LogicalLayout.Slot> rows,Environment e,boolean union,Label fail){
        if(union){
            if(value.activeIdentity()==null)throw invalid("Actual private union active identity carrier required");
            nonzero(b,value.activeIdentity(),fail);atMost(b,value.activeIdentity(),b.literal(rows.size()),fail);return sub(b,value.activeIdentity(),b.literal(1));
        }
        ValueShape tag=tag(value,layout,e);Reg ordinal=b.fresh();Label found=b.label("variant-active-found");
        for(int i=0;i<rows.size();i++){
            Label next=b.label("variant-tag-next");b.branchZero(variantEquals(b,tag,rows.get(i).activeTag()),next);
            b.literal(ordinal,i);b.jump(found);b.mark(next);
        }
        b.jump(fail);b.mark(found);return ordinal;
    }
    private static void activeComponent(R8WordBuilder b,Node node,List<ValueShape> operands,ValueShape result,Environment e){
        String op=node.opId();boolean union=op.startsWith("union."),construct=op.endsWith(".construct"),insert=op.endsWith(".insert");
        Type container=construct?result.type():operands.get(0).type();
        Layout layout=e.layouts().get(container.id());List<R8LogicalLayout.Slot> rows=alternatives(layout,container);
        if(!op.endsWith(".active"))for(R8LogicalLayout.Slot slot:rows)if(slot.typeId()!=null&&!bitOnly(e.graph(),e.graph().types().get(slot.typeId()),new java.util.HashSet<>()))
            throw invalid("Active managed/linear payload requires exact owner transition and nested active path metadata");
        Label bad=b.label("active-invalid"),mismatch=b.label("active-mismatch"),done=b.label("active-done");
        Reg current=construct?null:ordinal(b,operands.get(0),layout,rows,e,union,bad);
        if(construct||insert){
            int index=selected(node,rows,union);R8LogicalLayout.Slot slot=rows.get(index);
            if(union){if(result.activeIdentity()==null)throw invalid("Actual union active result carrier required");b.literal(result.activeIdentity(),index+1);}
            else emitVariantTag(b,tag(result,layout,e),slot.activeTag());
            if(slot.typeId()!=null){Type payload=e.graph().types().get(slot.typeId());ValueShape actual=operands.get(insert?1:0);
                project(b,actual,alternative(result,slot,payload),0,0,extentBits(e,payload));}
            b.jump(done);
        }else if(op.endsWith(".active")){
            if(union)b.move(result.single(),current);
            else {ValueShape tag=tag(operands.get(0),layout,e);project(b,tag,result,0,0,extentBits(e,tag.type()));}
            b.jump(done);
        }else if(op.endsWith(".extract")){
            int index=selected(node,rows,union);equal(b,current,b.literal(index),mismatch);
            R8LogicalLayout.Slot slot=rows.get(index);
            if(slot.typeId()!=null)project(b,alternative(operands.get(0),slot,result.type()),result,0,0,extentBits(e,result.type()));
            b.jump(done);
        }else if(op.endsWith(".eq")){
            Reg other=ordinal(b,operands.get(1),layout,rows,e,union,bad);Label different=b.label("active-unequal"),same=b.label("active-equal");
            equal(b,current,other,different);
            for(int i=0;i<rows.size();i++){
                Label next=b.label("active-payload-next");b.branchZero(eq(b,current,b.literal(i)),next);R8LogicalLayout.Slot slot=rows.get(i);
                if(slot.typeId()!=null){Type payload=e.graph().types().get(slot.typeId());
                    semanticEq(b,e,payload,alternative(operands.get(0),slot,payload),alternative(operands.get(1),slot,payload),0,different);}
                b.jump(same);b.mark(next);
            }
            b.jump(bad);b.mark(different);b.literal(result.single(),0);b.jump(done);
            b.mark(same);b.literal(result.single(),1);b.jump(done);
        }else throw invalid("Unknown active component operation");
        b.mark(bad);b.status(2);
        if(op.endsWith(".extract")){b.mark(mismatch);b.trap("INACTIVE_MEMBER_OR_INVALID_TAG",null);}
        b.mark(done);
    }
    private static void select(R8WordBuilder b,List<ValueShape> values,ValueShape result,Environment e){
        if(!bitOnly(e.graph(),result.type(),new java.util.HashSet<>()))throw invalid("Actual descriptor/lifetime select guard unavailable");
        Reg condition=values.get(0).single();
        Label falsePath=b.label("select-false"),done=b.label("select-done"),bad=b.label("select-bool-trap");
        atMost(b,condition,b.literal(1),bad);b.branchZero(condition,falsePath);
        project(b,values.get(1),result,0,0,extentBits(e,result.type()));b.jump(done);
        b.mark(falsePath);project(b,values.get(2),result,0,0,extentBits(e,result.type()));b.jump(done);
        b.mark(bad);b.status(2);b.mark(done);
    }
    private static void observed(R8WordBuilder b,Node node,List<ValueShape> operands,ValueShape result,Environment e){
        e.actualContext();Label beforeLock=b.label("runtime-unavailable"),corrupt=b.label("protected-state-unknown"),range=b.label("range-trap"),
                invalidUtf=b.label("utf8-trap"),stale=b.label("reference-stale"),nullRef=b.label("reference-null"),different=b.label("reference-provenance"),alignment=b.label("reference-alignment"),overflow=b.label("reference-overflow"),complete=b.label("managed-complete");
        Reg directory=directory(b,e.context(),beforeLock),lock=directoryLock(b,directory);acquire(b,lock);
        String op=node.opId();
        if(op.startsWith("ref.")){
            references(b,node,operands,result,e,directory,corrupt,stale,nullRef,different,alignment,overflow);
        }else if(op.startsWith("dynamic_array.")){
            dynamicView(b,operands.get(0),result,e,directory,corrupt,op.equals("dynamic_array.capacity"));
        }else {
            ImmutableView first=immutable(b,operands.get(0),e,directory,corrupt);
            switch(op){
                case "bytes.length","string.byte_length"->b.move(result.single(),first.length());
                case "bytes.index","string.byte_index"->{
                    Reg index=operands.get(1).single();require(b,ult(b,index,first.length()),range);
                    b.move(result.single(),loadByte(b,add(b,first.address(),index),0));
                }
                case "bytes.compare","bytes.eq","string.compare","string.eq"->{
                    ImmutableView second=immutable(b,operands.get(1),e,directory,corrupt);
                    if(op.startsWith("string.")){validateUtf8(b,first,invalidUtf);validateUtf8(b,second,invalidUtf);}
                    compareBytes(b,first,second,result.single(),op.endsWith(".eq"));
                }
                case "string.codepoint_length"->scalarCount(b,first,result.single(),invalidUtf);
                case "string.codepoint_index"->scalarAt(b,first,operands.get(1).single(),result.single(),range,invalidUtf);
                default->throw invalid("Unknown adopted read-only managed operation");
            }
        }
        release(b,lock);b.jump(complete);
        b.mark(corrupt);release(b,lock);b.status(2);
        if(Set.of("bytes.index","string.byte_index","string.codepoint_index").contains(op)){b.mark(range);release(b,lock);b.trap(op.startsWith("bytes.")?"BYTE_RANGE_OR_SIZE_LIMIT":"INDEX_OR_SIZE_LIMIT",null);}
        if(Set.of("string.compare","string.eq","string.codepoint_length","string.codepoint_index").contains(op)){b.mark(invalidUtf);release(b,lock);b.trap("INVALID_UTF8_OR_SCALAR",null);}
        if(op.startsWith("ref.")){b.mark(stale);release(b,lock);b.trap("STALE_REFERENCE",null);}
        if(Set.of("ref.order","ref.diff").contains(op)){
            b.mark(nullRef);release(b,lock);b.trap("NULL_REFERENCE",null);
            b.mark(different);release(b,lock);b.trap("REFERENCE_PROVENANCE_FAILURE",null);
        }
        if(op.equals("ref.diff")){b.mark(alignment);release(b,lock);b.trap("REFERENCE_ALIGNMENT_FAILURE",null);b.mark(overflow);release(b,lock);b.trap("OFFSET_OVERFLOW",null);}
        b.mark(beforeLock);b.status(3);b.mark(complete);
    }
    static ImmutableView immutable(R8WordBuilder b,ValueShape v,Environment e,Reg directory,Label fail){
        Reg id=v.word(0,64),length=v.word(8,64),address=b.fresh(),allocation=b.fresh();
        Label empty=b.label("immutable-empty"),done=b.label("immutable-ready");
        b.branchZero(id,empty);
        Reg record=valueDescriptor(b,directory,id,v.type().kind().wire(),e.index(b,v.type()),fail);
        Reg payload=fixedPayload(b,directory,record,"IMMUTABLE_VIEW_PAYLOAD",fail);
        String p="ImmutableViewPayload",a="AllocationHeader";
        Reg storage=lookup(b,table(b,directory,a,fail),field(b,payload,p,"allocation_id"),fail);
        expectedField(b,storage,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),fail);
        equal(b,field(b,storage,a,"generation"),field(b,payload,p,"generation"),fail);
        expectedField(b,storage,a,"rights_mask",1,fail);
        equal(b,length,field(b,payload,p,"length"),fail);nonzero(b,length,fail);
        Reg offset=field(b,payload,p,"offset");
        atMost(b,length,checkedSubtract(b,field(b,storage,a,"size_bytes"),offset,fail),fail);
        Reg base=field(b,storage,a,"physical_base");pointer(b,base,1,fail);
        Reg start=checkedAdd(b,base,offset,fail);checkedAdd(b,start,length,fail);
        Reg init=lookup(b,table(b,directory,"InitMapRecord",fail),field(b,storage,a,"init_bitmap_ref"),fail);
        equal(b,field(b,init,"InitMapRecord","byte_size"),field(b,storage,a,"size_bytes"),fail);
        initialized(b,directory,new Access(start,offset,length,storage,init),fail);
        b.move(allocation,storage);b.move(address,start);b.jump(done);
        b.mark(empty);constant(b,length,0,fail);b.literal(address,0);b.literal(allocation,0);
        b.mark(done);return new ImmutableView(address,length,allocation,null);
    }
    private static void compareBytes(R8WordBuilder b,ImmutableView a,ImmutableView c,Reg result,boolean equalsOnly){
        Reg index=b.fresh();b.literal(index,0);
        Label loop=b.label("compare-octet"),prefix=b.label("compare-prefix"),prefixDistinct=b.label("prefix-distinct"),different=b.label("compare-distinct"),less=b.label("compare-less"),
                greater=b.label("compare-greater"),same=b.label("compare-equal"),done=b.label("compare-done");
        b.mark(loop);b.branchZero(and(b,ult(b,index,a.length()),ult(b,index,c.length())),prefix);
        Reg x=loadByte(b,add(b,a.address(),index),0),y=loadByte(b,add(b,c.address(),index),0);
        b.branchZero(eq(b,x,y),different);b.move(index,add(b,index,b.literal(1)));b.jump(loop);
        b.mark(different);b.branchZero(ult(b,x,y),greater);b.jump(less);
        b.mark(prefix);b.branchZero(eq(b,a.length(),c.length()),prefixDistinct);b.jump(same);
        b.mark(prefixDistinct);b.branchZero(ult(b,a.length(),c.length()),greater);b.jump(less);
        b.mark(less);b.literal(result,equalsOnly?0:0xffff_ffffL);b.jump(done);
        b.mark(greater);b.literal(result,equalsOnly?0:1);b.jump(done);
        b.mark(same);b.literal(result,equalsOnly?1:0);b.mark(done);
    }
    private static Reg scalarByte(R8WordBuilder b,ImmutableView v,Reg pos,int delta,Label fail){
        Reg index=checkedAdd(b,pos,b.literal(delta),fail);require(b,ult(b,index,v.length()),fail);
        return loadByte(b,add(b,v.address(),index),0);
    }
    private static Reg continuation(R8WordBuilder b,ImmutableView v,Reg pos,int delta,Label fail){
        Reg value=scalarByte(b,v,pos,delta,fail);constant(b,and(b,value,b.literal(0xc0)),0x80,fail);return value;
    }
    static Scalar decode(R8WordBuilder b,ImmutableView v,Reg pos,Label fail){
        Reg lead=scalarByte(b,v,pos,0,fail),value=b.fresh(),width=b.fresh();
        Label notAscii=b.label("utf8-multi"),threeOrMore=b.label("utf8-three-or-more"),four=b.label("utf8-four"),done=b.label("utf8-decoded");
        b.branchZero(ult(b,lead,b.literal(0x80)),notAscii);
        b.move(value,lead);b.literal(width,1);b.jump(done);
        b.mark(notAscii);require(b,not(b,ult(b,lead,b.literal(0xc2))),fail);
        b.branchZero(ult(b,lead,b.literal(0xe0)),threeOrMore);
        Reg second=continuation(b,v,pos,1,fail);
        b.move(value,binary(b,"OR",binary(b,"SHL",and(b,lead,b.literal(31)),b.literal(6)),and(b,second,b.literal(63))));b.literal(width,2);b.jump(done);
        b.mark(threeOrMore);b.branchZero(ult(b,lead,b.literal(0xf0)),four);
        Reg next=continuation(b,v,pos,1,fail),third=continuation(b,v,pos,2,fail);
        Reg partial=binary(b,"OR",binary(b,"SHL",and(b,lead,b.literal(15)),b.literal(6)),and(b,next,b.literal(63)));
        Reg cp=binary(b,"OR",binary(b,"SHL",partial,b.literal(6)),and(b,third,b.literal(63)));
        require(b,not(b,ult(b,cp,b.literal(0x800))),fail);
        Reg inSurrogate=and(b,not(b,ult(b,cp,b.literal(0xd800))),ult(b,cp,b.literal(0xe000)));constant(b,inSurrogate,0,fail);
        b.move(value,cp);b.literal(width,3);b.jump(done);
        b.mark(four);require(b,ult(b,lead,b.literal(0xf5)),fail);
        Reg b1=continuation(b,v,pos,1,fail),b2=continuation(b,v,pos,2,fail),b3=continuation(b,v,pos,3,fail);
        Reg code=and(b,lead,b.literal(7));
        for(Reg x:List.of(b1,b2,b3))code=binary(b,"OR",binary(b,"SHL",code,b.literal(6)),and(b,x,b.literal(63)));
        require(b,not(b,ult(b,code,b.literal(0x10000))),fail);atMost(b,code,b.literal(0x10ffff),fail);
        b.move(value,code);b.literal(width,4);b.mark(done);return new Scalar(value,width);
    }
    static void validateUtf8(R8WordBuilder b,ImmutableView v,Label fail){scalarCount(b,v,b.fresh(),fail);}
    private static void scalarCount(R8WordBuilder b,ImmutableView v,Reg result,Label fail){
        Reg offset=b.fresh(),count=b.fresh();b.literal(offset,0);b.literal(count,0);
        Label loop=b.label("utf8-count"),done=b.label("utf8-counted");b.mark(loop);
        b.branchZero(ult(b,offset,v.length()),done);Scalar scalar=decode(b,v,offset,fail);
        b.move(offset,checkedAdd(b,offset,scalar.width(),fail));b.move(count,checkedAdd(b,count,b.literal(1),fail));b.jump(loop);
        b.mark(done);equal(b,offset,v.length(),fail);b.move(result,count);
    }
    private static void scalarAt(R8WordBuilder b,ImmutableView v,Reg index,Reg result,Label range,Label invalidUtf){
        // First validate the complete immutable UTF-8 view; a malformed tail cannot be hidden by an early index.
        validateUtf8(b,v,invalidUtf);Reg offset=b.fresh(),count=b.fresh();b.literal(offset,0);b.literal(count,0);
        Label loop=b.label("utf8-index"),next=b.label("utf8-index-next"),done=b.label("utf8-indexed");b.mark(loop);
        require(b,ult(b,offset,v.length()),range);Scalar scalar=decode(b,v,offset,invalidUtf);
        b.branchZero(eq(b,count,index),next);b.move(result,scalar.value());b.jump(done);
        b.mark(next);b.move(offset,add(b,offset,scalar.width()));b.move(count,add(b,count,b.literal(1)));b.jump(loop);b.mark(done);
    }
    /** Observation validates the actual live descriptor and its scope/lease without requiring dereference access. */
    static void liveIdentity(R8WordBuilder b,Reference ref,Type type,Environment e,Reg directory,Label stale,Label unknown){
        String h="DescriptorHeader",p="ReferencePayload",a="AllocationHeader",l="LeaseRecord",s="SharedScopeRecord",o="OwnerScopeRecord";
        equal(b,field(b,ref.descriptor(),h,"owner_actor_id"),e.actor(),stale);equal(b,field(b,ref.descriptor(),h,"scope_id"),e.scope(),stale);
        equal(b,field(b,ref.payload(),p,"owner_actor_id"),e.actor(),stale);
        constant(b,ref.rights(),"RW".equals(type.field("rights"))?3:1,stale);
        Table scopes=table(b,directory,o,unknown);Reg holder=lookup(b,scopes,e.scope(),unknown),storage=lookup(b,scopes,field(b,ref.allocation(),a,"scope_id"),unknown);
        equal(b,field(b,holder,o,"actor_id"),e.actor(),unknown);nonzero(b,field(b,holder,o,"lifetime_id"),unknown);
        equal(b,field(b,storage,o,"actor_id"),field(b,ref.allocation(),a,"owner_actor_id"),unknown);equal(b,field(b,storage,o,"lifetime_id"),ref.life(),unknown);
        String qualifier=type.field("ownership"),mode=type.field("access_mode");Reg sharing=field(b,ref.allocation(),a,"shared_mode");
        Label leased=b.label("reference-key-leased"),ordinary=b.label("reference-key-ordinary-lease"),done=b.label("reference-key-live-identity");
        b.branchZero(eq(b,ref.leaseId(),b.literal(0)),leased);
        if(!Set.of("OWNER","NONOWNING").contains(qualifier)||!"ORDINARY".equals(mode))b.jump(stale);
        else{
            constant(b,sharing,R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),stale);
            if("OWNER".equals(qualifier)){
                equal(b,field(b,ref.allocation(),a,"owner_actor_id"),e.actor(),stale);equal(b,field(b,ref.allocation(),a,"scope_id"),e.scope(),stale);
            }
            b.jump(done);
        }
        b.mark(leased);if("OWNER".equals(qualifier))b.jump(stale);
        Reg lease=lookup(b,table(b,directory,l,unknown),ref.leaseId(),unknown),state=field(b,lease,l,"state"),access=field(b,lease,l,"access");
        constant(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN"))),0,unknown);constant(b,state,R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),stale);
        equal(b,field(b,lease,l,"allocation_id"),ref.allocationId(),unknown);equal(b,field(b,lease,l,"generation"),ref.generation(),unknown);
        nonzero(b,sharedListContains(b,directory,field(b,ref.allocation(),a,"lease_table_ref"),ref.leaseId(),unknown),unknown);
        atMost(b,field(b,lease,l,"lower"),ref.lower(),stale);atMost(b,ref.upper(),field(b,lease,l,"upper"),stale);
        b.branchZero(eq(b,access,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","SHARED_SYNC"))),ordinary);
        if(!Set.of("SHARED_SYNC","NONOWNING").contains(qualifier)||!Set.of("ATOMIC","MUTEX_PROTECTED").contains(mode))b.jump(stale);
        else{
            Reg shared=lookup(b,table(b,directory,s,unknown),field(b,lease,l,"shared_scope"),unknown),quiescence=field(b,shared,s,"quiescence");
            constant(b,eq(b,quiescence,b.literal(R8NativeSidecars.enumCode("ENUM_QUIESCENCE","UNKNOWN"))),0,unknown);
            constant(b,quiescence,R8NativeSidecars.enumCode("ENUM_QUIESCENCE","ACTIVE"),stale);
            equal(b,field(b,shared,s,"original_owner"),field(b,ref.allocation(),a,"scope_id"),unknown);
            equal(b,field(b,shared,s,"mode"),sharing,unknown);constant(b,sharing,R8NativeSidecars.enumCode("ENUM_SHARED_MODE","ATOMIC".equals(mode)?"ATOMIC_ONLY":"MUTEX_PROTECTED"),stale);
            nonzero(b,field(b,ref.allocation(),a,"sync_binding_id"),unknown);
            if("SHARED_SYNC".equals(qualifier)){
                equal(b,field(b,lease,l,"holder_scope"),e.scope(),stale);constant(b,field(b,lease,l,"parent_lease"),0,unknown);
                constant(b,sharedListContains(b,directory,field(b,shared,s,"dependent_views"),field(b,ref.descriptor(),h,"descriptor_id"),unknown),0,unknown);
            }else sharedMember(b,directory,ref,shared,e.actor(),e.scope(),stale,unknown);
            b.jump(done);
        }
        b.mark(ordinary);
        if("SHARED_SYNC".equals(qualifier)||!"ORDINARY".equals(mode))b.jump(stale);
        else{
            constant(b,field(b,lease,l,"shared_scope"),0,unknown);constant(b,sharing,R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),stale);
            equal(b,field(b,lease,l,"holder_scope"),e.scope(),stale);
            Reg read=eq(b,access,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"))),write=eq(b,access,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE")));
            require(b,binary(b,"OR",read,write),unknown);
            if("BORROW_WRITE".equals(qualifier)||"RW".equals(type.field("rights")))nonzero(b,write,stale);
            if("BORROW_READ".equals(qualifier))nonzero(b,read,stale);
        }
        b.mark(done);
        logicalIdentity(b,ref,type,e,directory,stale,unknown);
    }
    private static void logicalIdentity(R8WordBuilder b,Reference ref,Type type,Environment e,Reg directory,Label stale,Label unknown){
        String v="LogicalViewRecord",l="LeaseRecord";Reg id=field(b,ref.payload(),"ReferencePayload","logical_view_id");Label done=b.label("reference-key-view-ready"),lease=b.label("reference-key-view-owner-lease");
        b.branchZero(id,done);Reg view=lookup(b,table(b,directory,v,unknown),id,unknown);
        equal(b,field(b,view,v,"allocation_id"),ref.allocationId(),unknown);equal(b,field(b,view,v,"generation"),ref.generation(),unknown);
        equal(b,field(b,view,v,"element_type"),e.index(b,e.graph().type(type.referentTypeId())),unknown);atMost(b,field(b,view,v,"index"),field(b,view,v,"count"),unknown);
        Reg owner=field(b,view,v,"owner_or_lease_id");b.branchZero(eq(b,field(b,view,v,"owner_kind"),b.literal(R8NativeSidecars.enumCode("ENUM_OWNER_KIND","OWNER_SCOPE"))),lease);
        equal(b,owner,field(b,ref.allocation(),"AllocationHeader","scope_id"),unknown);b.jump(done);
        b.mark(lease);constant(b,field(b,view,v,"owner_kind"),R8NativeSidecars.enumCode("ENUM_OWNER_KIND","LEASE"),unknown);
        Reg current=b.fresh(),visited=b.fresh();b.move(current,ref.leaseId());b.literal(visited,0);Table leases=table(b,directory,l,unknown);
        Label chain=b.label("reference-key-view-lease-chain");b.mark(chain);nonzero(b,current,stale);require(b,ult(b,visited,leases.used()),unknown);
        Reg row=lookup(b,leases,current,unknown),state=field(b,row,l,"state");constant(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN"))),0,unknown);
        constant(b,state,R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),stale);equal(b,field(b,row,l,"allocation_id"),ref.allocationId(),unknown);equal(b,field(b,row,l,"generation"),ref.generation(),unknown);
        Label parent=b.label("reference-key-ancestor-lease");b.branchZero(eq(b,current,owner),parent);b.jump(done);b.mark(parent);b.move(current,field(b,row,l,"parent_lease"));b.move(visited,add(b,visited,b.literal(1)));b.jump(chain);b.mark(done);
    }
    private static RefKey key(R8WordBuilder b,ValueShape v,Environment e,Reg directory,Label stale,Label unknown){
        Reg allocation=b.fresh(),generation=b.fresh(),offset=b.fresh(),present=b.fresh(),payload=b.fresh();
        Label absent=b.label("reference-null-case"),done=b.label("reference-live");
        b.branchZero(v.single(),absent);
        Reference reference=reference(b,directory,v.single(),e.index(b,v.type()),stale,unknown);liveIdentity(b,reference,v.type(),e,directory,stale,unknown);
        b.move(allocation,reference.allocationId());b.move(generation,reference.generation());b.move(offset,reference.offset());
        b.move(payload,reference.payload());b.literal(present,1);b.jump(done);
        b.mark(absent);
        if(!R8TypedCore.bool(v.type().definition(),"nullable"))b.jump(stale);
        else{b.literal(allocation,0);b.literal(generation,0);b.literal(offset,0);b.literal(payload,0);b.literal(present,0);b.jump(done);}
        b.mark(done);return new RefKey(allocation,generation,offset,present,payload);
    }
    private static void references(R8WordBuilder b,Node node,List<ValueShape> operands,ValueShape result,Environment e,Reg directory,
                                   Label corrupt,Label stale,Label nullRef,Label different,Label alignment,Label overflow){
        RefKey x=key(b,operands.get(0),e,directory,stale,corrupt);Reg out=result.single();
        if(node.opId().equals("ref.is_null")){b.move(out,not(b,x.present()));return;}
        RefKey y=key(b,operands.get(1),e,directory,stale,corrupt);
        Reg sameAllocation=and(b,eq(b,x.allocation(),y.allocation()),eq(b,x.generation(),y.generation()));
        if(node.opId().equals("ref.eq")){
            b.move(out,and(b,eq(b,x.present(),y.present()),and(b,sameAllocation,eq(b,x.offset(),y.offset()))));return;
        }
        nonzero(b,x.present(),nullRef);nonzero(b,y.present(),nullRef);require(b,sameAllocation,different);
        if(node.opId().equals("ref.order")){
            Reg compare=switch(attr(node,"pred")){
                case "LT"->ult(b,x.offset(),y.offset());case "LE"->not(b,ult(b,y.offset(),x.offset()));
                case "GT"->ult(b,y.offset(),x.offset());case "GE"->not(b,ult(b,x.offset(),y.offset()));
                default->throw invalid("Exact reference order predicate required");
            };
            b.move(out,compare);return;
        }
        Reg a=x.offset(),c=y.offset();long stride=1;
        if(attr(node,"unit").equals("ELEMENTS")){
            String element=operands.get(0).type().referentTypeId();stride=e.layouts().get(element).stride().longValueExact();
            if(stride==0){
                Reg vx=logicalView(b,x,element,e,directory,alignment,corrupt),vy=logicalView(b,y,element,e,directory,alignment,corrupt);
                for(String field:new String[]{"count","owner_kind","owner_or_lease_id"})equal(b,field(b,vx,"LogicalViewRecord",field),field(b,vy,"LogicalViewRecord",field),alignment);
                a=field(b,vx,"LogicalViewRecord","index");c=field(b,vy,"LogicalViewRecord","index");stride=1;
            }
        }
        Reg negative=ult(b,a,c),absolute=b.fresh();
        Label positive=b.label("reference-diff-positive"),sign=b.label("reference-diff-sign"),plus=b.label("reference-diff-plus"),done=b.label("reference-diff-done");
        b.branchZero(negative,positive);b.move(absolute,sub(b,c,a));b.jump(sign);
        b.mark(positive);b.move(absolute,sub(b,a,c));b.mark(sign);
        Reg magnitude=absolute;
        if(stride!=1){Div quotient=divide(b,absolute,b.literal(stride));constant(b,quotient.remainder(),0,alignment);magnitude=quotient.quotient();}
        b.branchZero(negative,plus);atMost(b,magnitude,b.literal(Long.MIN_VALUE),overflow);b.move(out,sub(b,b.literal(0),magnitude));b.jump(done);
        b.mark(plus);atMost(b,magnitude,b.literal(Long.MAX_VALUE),overflow);b.move(out,magnitude);b.mark(done);
    }
    private static Reg logicalView(R8WordBuilder b,RefKey k,String element,Environment e,Reg directory,Label fail,Label unknown){
        String kind="LogicalViewRecord";Reg id=field(b,k.payload(),"ReferencePayload","logical_view_id");nonzero(b,id,fail);Reg v=lookup(b,table(b,directory,kind,unknown),id,unknown);
        equal(b,field(b,v,kind,"element_type"),e.index(b,e.graph().types().get(element)),unknown);
        equal(b,field(b,v,kind,"allocation_id"),k.allocation(),unknown);equal(b,field(b,v,kind,"generation"),k.generation(),unknown);
        expectedField(b,v,kind,"stride_bytes",0,unknown);atMost(b,field(b,v,kind,"index"),field(b,v,kind,"count"),unknown);return v;
    }
    private record Div(Reg quotient,Reg remainder){}
    /** Restoring unsigned 64-bit division, with explicit carried bit for a full-width divisor. */
    private static Div divide(R8WordBuilder b,Reg numerator,Reg divisor){
        Reg quotient=b.fresh(),remainder=b.fresh(),count=b.fresh();b.literal(quotient,0);b.literal(remainder,0);b.literal(count,64);
        Label loop=b.label("divide-bit"),noSub=b.label("divide-no-sub"),done=b.label("divide-done");b.mark(loop);
        b.branchZero(count,done);b.move(count,sub(b,count,b.literal(1)));
        Reg carry=binary(b,"LSHR",remainder,b.literal(63));
        Reg bit=and(b,binary(b,"LSHR",numerator,count),b.literal(1));
        b.move(remainder,binary(b,"OR",binary(b,"SHL",remainder,b.literal(1)),bit));
        Reg subtract=binary(b,"OR",carry,not(b,ult(b,remainder,divisor)));
        b.branchZero(subtract,noSub);b.move(remainder,sub(b,remainder,divisor));
        b.move(quotient,binary(b,"OR",quotient,binary(b,"SHL",b.literal(1),count)));
        b.mark(noSub);b.jump(loop);b.mark(done);return new Div(quotient,remainder);
    }
    private static void dynamicView(R8WordBuilder b,ValueShape value,ValueShape result,Environment e,Reg directory,Label fail,boolean capacity){
        R8NativeDynamicLowering.View actual=R8NativeDynamicLowering.view(b,value,e,directory,fail);
        b.move(result.single(),capacity?actual.capacity():actual.length());
    }
}
