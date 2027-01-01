package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Type;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Bind immutable constant leaves to the independently reconstructed, held
 * startup registry. Evaluation of a pure const.value never allocates storage. */
final class R8NativeImmutableConstantLowering {
    private static final String ALLOCATION="AllocationHeader",DESCRIPTOR="DescriptorHeader",OWNER="OwnerScopeRecord",PAYLOAD="ImmutableViewPayload";
    private R8NativeImmutableConstantLowering(){}

    static byte[] content(R8LogicalValue.Value value){
        if(value instanceof R8LogicalValue.Bytes bytes)return bytes.bytes();
        if(value instanceof R8LogicalValue.Text text)return text.bytes();
        return null;
    }
    static String key(R8ModuleResolver.ModuleKey module,Type type,byte[] content){
        return key(module,type.id(),content);
    }
    static String key(R8ModuleResolver.ModuleKey module,String typeId,byte[] content){
        return "AIC.ImmutableConstant/"+module.sourceSha256()+"/"+typeId+"/"+Archive.sha256(content);
    }
    private static List<Object> parts(Slot slot,R8LogicalValue.Value value,Predicate<R8LogicalValue.SymbolicAddress> supportsAddress){
        if(!slot.type().id().equals(value.type().id()))throw invalid("Actual immutable constant TypeId differs");
        List<Object> result=new ArrayList<>();
        for(var piece:slot.pieces()){
            Object part=R8NativeValueLowering.constantPart(value,piece,slot.pieces());
            if(part instanceof R8LogicalValue.SymbolicAddress address){
                if(address.type().kind()!=R8TypedCore.TypeKind.RAW_PTR||!piece.type().equals(address.type())||piece.bitWidth()!=64||!supportsAddress.test(address))return null;
                result.add(address);continue;
            }
            if(!(part instanceof BigInteger)&&!(part instanceof R8LogicalValue.Bytes)&&!(part instanceof R8LogicalValue.Text))return null;
            if(part instanceof R8LogicalValue.Value leaf){
                long first=firstOffset(slot,piece);if(!piece.type().equals(leaf.type())||piece.bitWidth()!=64||piece.byteOffset()!=first&&piece.byteOffset()!=first+8)return null;
            }
            result.add(part);
        }
        return result;
    }
    private static long firstOffset(Slot slot,R8LegalIR.Piece piece){
        return slot.pieces().stream().filter(p->p.path().equals(piece.path())&&p.type().id().equals(piece.type().id())).mapToLong(R8LegalIR.Piece::byteOffset).min().orElseThrow();
    }
    static boolean supports(Slot slot,R8LogicalValue.Value value,Predicate<R8LogicalValue.SymbolicAddress> supportsAddress){
        List<Object> parts=parts(slot,value,supportsAddress);return parts!=null&&parts.stream().anyMatch(p->p instanceof R8LogicalValue.Bytes||p instanceof R8LogicalValue.Text);
    }
    static void emit(R8WordBuilder b,Environment env,R8ModuleResolver.ModuleKey module,Slot result,R8LogicalValue.Value value,
                     Predicate<R8LogicalValue.SymbolicAddress> supportsAddress,Function<R8LogicalValue.SymbolicAddress,R8NativeSymbolAddress.Binding> bindAddress,Supplier<String> ids,Label invalid){
        List<Object> parts=parts(result,value,supportsAddress);if(parts==null)throw invalid("Actual immutable constant representation is unavailable");
        List<R8NativeSymbolAddress.Binding> addresses=new ArrayList<>();for(Object part:parts)addresses.add(part instanceof R8LogicalValue.SymbolicAddress address?bindAddress.apply(address):null);
        Reg directory=directory(b,env.context(),invalid),lock=directoryLock(b,directory);acquire(b,lock);
        Label bad=b.label("immutable-constant-registry-unresolved"),done=b.label("immutable-constant-bound");
        Map<String,Reg> descriptors=new LinkedHashMap<>();
        for(int i=0;i<parts.size();i++){
            Object part=parts.get(i);Reg dest=result.registers().get(i);var piece=result.pieces().get(i);
            if(part instanceof BigInteger bits){b.literal(dest,bits);continue;}
            if(part instanceof R8LogicalValue.SymbolicAddress)continue;
            var leaf=(R8LogicalValue.Value)part;byte[] exact=content(leaf);String identity=key(module,leaf.type(),exact);
            Reg descriptor=descriptors.get(identity);if(descriptor==null){descriptor=read(b,env,directory,identity,leaf.type(),exact.length,bad);descriptors.put(identity,descriptor);}
            if(piece.byteOffset()==firstOffset(result,piece))b.move(dest,descriptor);else b.literal(dest,exact.length);
        }
        release(b,lock);b.jump(done);b.mark(bad);release(b,lock);b.jump(invalid);b.mark(done);
        for(int i=0;i<parts.size();i++)if(parts.get(i) instanceof R8LogicalValue.SymbolicAddress address){
            Slot word=new Slot(result.id(),address.type(),List.of(result.pieces().get(i)),List.of(result.registers().get(i)));
            R8NativeSymbolAddress.emitRawPointer(b,word,address,addresses.get(i),ids,invalid);
        }
    }
    private static Reg read(R8WordBuilder b,Environment env,Reg directory,String identity,Type type,int length,Label bad){
        Reg contract=R8InstalledSsaCarrierAuthority.identity(b,directory,"BOUNDARY_CONTRACT",identity,null,bad,bad);
        Table allocations=table(b,directory,ALLOCATION,bad);Reg cursor=b.fresh(),allocation=b.fresh("immutable-constant-allocation");b.literal(cursor,0);b.literal(allocation,0);
        Label scan=b.label("immutable-constant-allocation-scan"),next=b.label("immutable-constant-allocation-next"),found=b.label("immutable-constant-allocation-found");
        b.mark(scan);b.branchZero(ult(b,cursor,allocations.used()),found);Reg candidate=row(b,allocations,cursor,bad);
        b.branchZero(eq(b,field(b,candidate,ALLOCATION,"region_contract_id"),contract),next);constant(b,allocation,0,bad);b.move(allocation,candidate);
        b.mark(next);b.move(cursor,checkedAdd(b,cursor,b.literal(1),bad));b.jump(scan);b.mark(found);nonzero(b,allocation,bad);
        constant(b,field(b,allocation,ALLOCATION,"kind"),R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","STATIC"),bad);
        constant(b,field(b,allocation,ALLOCATION,"state"),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),bad);
        constant(b,field(b,allocation,ALLOCATION,"rights_mask"),1,bad);constant(b,field(b,allocation,ALLOCATION,"size_bytes"),length,bad);
        nonzero(b,field(b,allocation,ALLOCATION,"charge_id"),bad);
        Reg scope=field(b,allocation,ALLOCATION,"scope_id"),owner=lookup(b,table(b,directory,OWNER,bad),scope,bad);
        constant(b,field(b,owner,OWNER,"scope_kind"),R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","MODULE"),bad);
        equal(b,field(b,owner,OWNER,"actor_id"),field(b,allocation,ALLOCATION,"owner_actor_id"),bad);
        equal(b,field(b,owner,OWNER,"lifetime_id"),field(b,allocation,ALLOCATION,"lifetime_id"),bad);
        nonzero(b,field(b,owner,OWNER,"lifetime_id"),bad);
        Table descriptors=table(b,directory,DESCRIPTOR,bad);Reg selected=b.fresh("immutable-constant-descriptor"),typeIndex=env.index(b,type);b.literal(cursor,0);b.literal(selected,0);
        Label scanDescriptor=b.label("immutable-constant-descriptor-scan"),nextDescriptor=b.label("immutable-constant-descriptor-next"),foundDescriptor=b.label("immutable-constant-descriptor-found");
        b.mark(scanDescriptor);b.branchZero(ult(b,cursor,descriptors.used()),foundDescriptor);Reg descriptor=row(b,descriptors,cursor,bad);
        b.branchZero(eq(b,field(b,descriptor,DESCRIPTOR,"scope_id"),scope),nextDescriptor);
        b.branchZero(eq(b,field(b,descriptor,DESCRIPTOR,"type_registry_index"),typeIndex),nextDescriptor);
        b.branchZero(eq(b,field(b,descriptor,DESCRIPTOR,"state"),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"))),nextDescriptor);
        constant(b,field(b,descriptor,DESCRIPTOR,"value_kind"),R8NativeSidecars.enumCode("TYPE_KIND_CODE",type.kind().wire()),bad);
        Reg payload=fixedPayload(b,directory,descriptor,"IMMUTABLE_VIEW_PAYLOAD",bad);
        b.branchZero(eq(b,field(b,payload,PAYLOAD,"allocation_id"),field(b,allocation,ALLOCATION,"allocation_id")),nextDescriptor);
        constant(b,selected,0,bad);equal(b,field(b,descriptor,DESCRIPTOR,"owner_actor_id"),field(b,owner,OWNER,"actor_id"),bad);
        constant(b,field(b,payload,PAYLOAD,"offset"),0,bad);b.move(selected,field(b,descriptor,DESCRIPTOR,"descriptor_id"));
        b.mark(nextDescriptor);b.move(cursor,checkedAdd(b,cursor,b.literal(1),bad));b.jump(scanDescriptor);b.mark(foundDescriptor);nonzero(b,selected,bad);
        var view=R8NativeManagedLowering.immutable(b,new ValueShape(type,List.of(new Piece(selected,0,64),new Piece(b.literal(length),64,64))),env,directory,bad);
        equal(b,view.allocation(),allocation,bad);if(type.kind()==R8TypedCore.TypeKind.STRING)R8NativeManagedLowering.validateUtf8(b,view,bad);
        return selected;
    }
}
