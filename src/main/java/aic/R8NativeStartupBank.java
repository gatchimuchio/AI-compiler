package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeHelperPlans.FrameShape;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeFrameAdmission.FrameTicket;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.TypeKind;
import aic.R8TypedCore.Type;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Materialize the actual independently fixed typed values into the selected private argument frame.
 * The result has no target pointer. The protected native loader supplies the actual mapped address,
 * instance and bitmap pointer only after independently verifying the material and target mapping. */
final class R8NativeStartupBank {
    private static final Set<TypeKind> VALUE_LEAVES=Set.of(TypeKind.BOOL,TypeKind.INT,TypeKind.FLOAT);
    private static final Set<TypeKind> VALUE_AGGREGATES=Set.of(TypeKind.VECTOR,TypeKind.ARRAY,TypeKind.RECORD,TypeKind.TUPLE,TypeKind.UNION,TypeKind.VARIANT);
    private static final int HEADER_BYTES=64;
    private R8NativeStartupBank(){}

    record ProtectedArgument(String parameterId,String typeId,String kind,String effectDomain,String resourceId,
                             String rootPath,String rootIdentity,String rootAccess,ContentRef source,ContentRef plan,long offset){
        ProtectedArgument{
            for(Object value:List.of(parameterId,typeId,kind,effectDomain,resourceId,rootPath,rootIdentity,rootAccess,source,plan))Objects.requireNonNull(value);
            require(source.present()&&plan.present()&&offset>=0&&(offset&7)==0,"Invalid protected startup argument reservation");
        }
        Map<String,Object> wire(){return Json.obj("parameter_id",parameterId,"type_id",typeId,"kind",kind,"effect_domain",effectDomain,
                "resource_id",resourceId,"root_path",rootPath,"root_identity",rootIdentity,"root_access",rootAccess,
                "source_ref",source.wire(),"plan_ref",plan.wire(),"payload_offset",Long.toString(offset));}
        static ProtectedArgument read(Object value){
            Map<String,Object> row=Json.object(value);
            require(row.keySet().equals(Set.of("parameter_id","type_id","kind","effect_domain","resource_id","root_path","root_identity","root_access","source_ref","plan_ref","payload_offset")),"Invalid protected startup reservation record");
            return new ProtectedArgument(Json.text(row.get("parameter_id")),Json.text(row.get("type_id")),Json.text(row.get("kind")),Json.text(row.get("effect_domain")),
                    Json.text(row.get("resource_id")),Json.text(row.get("root_path")),Json.text(row.get("root_identity")),Json.text(row.get("root_access")),
                    ContentRef.read(row.get("source_ref")),ContentRef.read(row.get("plan_ref")),amount(row,"payload_offset"));
        }
    }
    record Material(ContentRef proof,ContentRef entry,ContentRef signature,ContentRef layout,ContentRef payload,ContentRef bitmap,
                    long frameBytes,long bitmapBytes,long alignment,List<ProtectedArgument> protectedArguments){
        Material{
            for(ContentRef ref:List.of(proof,entry,signature,layout,payload,bitmap))Objects.requireNonNull(ref);
            protectedArguments=List.copyOf(protectedArguments);
            var offsets=new java.util.HashSet<Long>();var ids=new java.util.HashSet<String>();
            for(var argument:protectedArguments)require(frameBytes!=0&&argument.offset()<=payload.sizeBytes()-8&&offsets.add(argument.offset())&&ids.add(argument.parameterId()),"Overlapping or invalid protected startup arguments");
        }
        Material(ContentRef proof,ContentRef entry,ContentRef signature,ContentRef layout,ContentRef payload,ContentRef bitmap,
                 long frameBytes,long bitmapBytes,long alignment){this(proof,entry,signature,layout,payload,bitmap,frameBytes,bitmapBytes,alignment,List.of());}
        boolean absent(){return frameBytes==0;}
    }
    record Mapping(long address,long bytes,long bitmap,long bitmapBytes,long observation){
        Mapping{require(address>=0&&bytes>=0&&bitmap>=0&&bitmapBytes>=0&&observation>=0,"Actual startup bank mapping coordinates differ");}
        boolean absent(){return address==0&&bytes==0&&bitmap==0&&bitmapBytes==0&&observation==0;}
    }

    static boolean valueOnly(FrameShape frame){
        for(var slot:frame.slots()){
            if(!slot.type().copyable()||!VALUE_LEAVES.contains(slot.type().kind())&&!VALUE_AGGREGATES.contains(slot.type().kind()))return false;
            for(var piece:slot.pieces())if(!piece.activeIdentity()&&!VALUE_LEAVES.contains(piece.piece().type().kind()))return false;
        }
        return true;
    }

    /** Trusted startup capabilities and tokens use direct MOVE custody. */
    private static boolean protectedEntry(Type type){
        return type.kind()==TypeKind.EFFECT_TOKEN||type.kind()==TypeKind.CAPABILITY_HANDLE&&"ROOT".equals(type.field("kind_id"));
    }
    static boolean entryArguments(FunctionEntry entry){
        var parameters=entry.function().signature().parameters();var slots=entry.args().slots();
        if(parameters.size()!=slots.size())return false;
        for(int i=0;i<slots.size();i++){
            var parameter=parameters.get(i);var slot=slots.get(i);
            if(protectedEntry(parameter.type())){
                if(!parameter.passMode().equals("MOVE")||slot.pieces().size()!=1||slot.pieces().get(0).piece().bitWidth()!=64||!slot.pieces().get(0).piece().representation().equals("PROTECTED_DESCRIPTOR"))return false;
            }else if(!parameter.passMode().equals("COPY")||!R8NativeFunctionTransport.plainType(entry.graph(),parameter.type()))return false;
        }
        return true;
    }

    private static final String DESCRIPTOR="DescriptorHeader",TOKEN="EffectTokenPayload",CAPABILITY="CapabilityPayload",
            IDENTITY="IdentityRecord",OWNER="OwnerScopeRecord";
    record ProtectedMove(Reg original,Reg successor,Reg type,Reg payload){}
    record ProtectedTransfer(List<Slot> arguments,List<ProtectedMove> moves,R8NativeMemoryTransaction.PreparedInsertion insertion){
        ProtectedTransfer{arguments=List.copyOf(arguments);moves=List.copyOf(moves);}
    }
    static long protectedCount(FunctionEntry entry){return entry.function().signature().parameters().stream().filter(p->protectedEntry(p.type())).count();}

    /** Validate the actual protected payload and uniqueness of its live custody. */
    private static Reg verifyProtected(R8WordBuilder b,Root root,Table descriptors,Reg id,Reg type,Type declared,
                                       Reg holderScope,Reg initialLifetime,Label unknown){
        Reg directory=root.directory();
        boolean token=declared.kind()==TypeKind.EFFECT_TOKEN;
        String kind=declared.kind().wire(),payloadKind=token?"EFFECT_TOKEN_PAYLOAD":"CAPABILITY_PAYLOAD",layout=token?TOKEN:CAPABILITY;
        Reg descriptor=valueDescriptor(b,directory,id,kind,type,unknown);
        equal(b,field(b,descriptor,DESCRIPTOR,"owner_actor_id"),root.actor(),unknown);
        equal(b,field(b,descriptor,DESCRIPTOR,"scope_id"),holderScope,unknown);
        Reg payload=fixedPayload(b,directory,descriptor,payloadKind,unknown),identity,generation;
        if(token){
            identity=field(b,payload,TOKEN,"domain");generation=b.literal(0);
            constant(b,field(b,payload,TOKEN,"sequence"),0,unknown);
            constant(b,field(b,payload,TOKEN,"predecessor"),0,unknown);
            verifyDomain(b,directory,identity,declared.field("effect_domain"),unknown);
        }else{
            identity=field(b,payload,CAPABILITY,"handle");generation=field(b,payload,CAPABILITY,"generation");
            nonzero(b,identity,unknown);nonzero(b,generation,unknown);
            equal(b,field(b,payload,CAPABILITY,"owner_actor"),root.actor(),unknown);
            equal(b,field(b,payload,CAPABILITY,"lifetime"),initialLifetime,unknown);
            Reg scope=lookup(b,table(b,directory,IDENTITY,unknown),field(b,payload,CAPABILITY,"scope"),unknown);
            expectedField(b,scope,IDENTITY,"namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","SCOPE"),unknown);
        }
        Reg cursor=b.literal(0),kindCode=b.literal(R8NativeSidecars.enumCode("TYPE_KIND_CODE",kind));
        Reg live=b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE")),held=b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"));
        Label scan=b.label("startup-protected-chain-scan"),next=b.label("startup-protected-chain-next"),done=b.label("startup-protected-chain-checked");
        b.mark(scan);b.branchZero(ult(b,cursor,descriptors.used()),done);Reg other=row(b,descriptors,cursor,unknown);
        b.branchZero(eq(b,field(b,other,DESCRIPTOR,"value_kind"),kindCode),next);
        b.branchZero(eq(b,field(b,other,DESCRIPTOR,"owner_actor_id"),root.actor()),next);
        Reg state=field(b,other,DESCRIPTOR,"state");constant(b,eq(b,state,held),0,unknown);b.branchZero(eq(b,state,live),next);
        Reg otherPayload=fixedPayload(b,directory,other,payloadKind,unknown);
        b.branchZero(eq(b,field(b,otherPayload,layout,token?"domain":"handle"),identity),next);
        if(!token)b.branchZero(eq(b,field(b,otherPayload,CAPABILITY,"generation"),generation),next);
        equal(b,other,descriptor,unknown);
        b.mark(next);b.move(cursor,checkedAdd(b,cursor,b.literal(1),unknown));b.jump(scan);b.mark(done);
        return descriptor;
    }

    /** Observe the unique live custody in the recipient scope before user entry. */
    static void verifyReceivedProtected(R8WordBuilder b,Root root,Reg recipientScope,Reg recipientLifetime,Reg parentLifetime,
                                        FunctionEntry entry,List<Slot> decoded,Label unknown){
        require(entryArguments(entry)&&protectedCount(entry)>0&&decoded.size()==entry.args().slots().size(),"Actual startup protected recipient signature differs");
        Reg directory=root.directory(),recipient=lookup(b,table(b,directory,OWNER,unknown),recipientScope,unknown);
        equal(b,field(b,recipient,OWNER,"actor_id"),root.actor(),unknown);equal(b,field(b,recipient,OWNER,"lifetime_id"),recipientLifetime,unknown);
        expectedField(b,recipient,OWNER,"scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),unknown);
        Table descriptors=table(b,directory,DESCRIPTOR,unknown);List<Reg> received=new ArrayList<>();
        for(int i=0;i<decoded.size();i++){
            Slot slot=decoded.get(i);if(!protectedEntry(slot.type()))continue;
            Reg descriptor=verifyProtected(b,root,descriptors,slot.registers().get(0),b.literal(entry.args().slots().get(i).typeIndex()),
                    slot.type(),recipientScope,parentLifetime,unknown);
            for(Reg prior:received)constant(b,eq(b,descriptor,prior),0,unknown);received.add(descriptor);
        }
    }

    private static void verifyDomain(R8WordBuilder b,Reg directory,Reg domain,String exact,Label unknown){
        byte[] name=exact.getBytes(StandardCharsets.US_ASCII);require(name.length>0&&exact.equals(new String(name,StandardCharsets.US_ASCII)),"Exact entry token domain is unavailable");
        Reg domainRow=lookup(b,table(b,directory,IDENTITY,unknown),domain,unknown);
        expectedField(b,domainRow,IDENTITY,"namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","EFFECT_DOMAIN"),unknown);
        constant(b,field(b,domainRow,IDENTITY,"byte_count"),name.length,unknown);
        Table text=slice(b,directory,field(b,domainRow,IDENTITY,"exact_ascii_bytes"),"BYTE",unknown);constant(b,text.used(),name.length,unknown);
        for(int n=0;n<name.length;n++)constant(b,loadByte(b,text.base(),n),name[n]&255,unknown);
    }

    /** Reserve every successor under the directory gate before the argument START. */
    static ProtectedTransfer prepareProtectedTransfer(R8WordBuilder b,Root root,FrameTicket ticket,FunctionEntry entry,List<Slot> decoded,
                                                        R8NativeArenaAllocator.IdentityRange ids,Label unknown){
        require(entryArguments(entry)&&decoded.size()==entry.args().slots().size()&&protectedCount(entry)>0,"Actual protected entry shape differs");
        Reg directory=root.directory();Table descriptors=table(b,directory,DESCRIPTOR,unknown);
        Reg recipient=lookup(b,table(b,directory,OWNER,unknown),ticket.recipientScope(),unknown);
        equal(b,field(b,recipient,OWNER,"actor_id"),root.actor(),unknown);equal(b,field(b,recipient,OWNER,"lifetime_id"),ticket.recipientLifetime(),unknown);
        expectedField(b,recipient,OWNER,"scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),unknown);
        Reg parent=lookup(b,table(b,directory,OWNER,unknown),ticket.parentScope(),unknown);
        equal(b,field(b,parent,OWNER,"actor_id"),root.actor(),unknown);expectedField(b,parent,OWNER,"scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","THREAD"),unknown);
        Reg parentLifetime=field(b,parent,OWNER,"lifetime_id"),held=b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"));
        List<Slot> transferred=new ArrayList<>(decoded);List<ProtectedMove> moves=new ArrayList<>();List<R8NativeMemoryTransaction.NewRecord> records=new ArrayList<>();
        for(int i=0;i<decoded.size();i++){
            Slot source=decoded.get(i);if(!protectedEntry(source.type()))continue;
            Reg type=b.literal(entry.args().slots().get(i).typeIndex()),original=verifyProtected(b,root,descriptors,source.registers().get(0),
                    type,source.type(),ticket.parentScope(),parentLifetime,unknown);
            for(ProtectedMove prior:moves)constant(b,eq(b,original,prior.original()),0,unknown);
            Reg replacement=ids.next(b,unknown),originalPayload=field(b,original,DESCRIPTOR,"payload_ref");
            Reg kind=b.literal(R8NativeSidecars.enumCode("TYPE_KIND_CODE",source.type().kind().wire()));
            Reg last=row(b,descriptors,checkedSubtract(b,descriptors.used(),b.literal(1),unknown),unknown);
            R8NativeGuardLowering.require(b,ult(b,field(b,last,DESCRIPTOR,"descriptor_id"),replacement),unknown);
            records.add(new R8NativeMemoryTransaction.NewRecord(DESCRIPTOR,Map.of("descriptor_id",replacement,"value_kind",kind,"type_registry_index",type,"state",held,
                    "owner_actor_id",root.actor(),"scope_id",ticket.recipientScope(),"payload_ref",originalPayload,"charge_id",field(b,descriptors.descriptor(),"TableDescriptor","charge_id"))));
            moves.add(new ProtectedMove(original,replacement,type,originalPayload));transferred.set(i,new Slot(source.id(),source.type(),source.pieces(),List.of(replacement)));
        }
        var insertion=R8NativeMemoryTransaction.prepareInsertion(b,descriptors,List.of("descriptor_id"),records,unknown);
        return new ProtectedTransfer(transferred,moves,insertion);
    }

    /** MOVE publishes the same protected payload with a new recipient descriptor after START. */
    static void commitProtectedTransfer(R8WordBuilder b,Root root,FrameTicket ticket,ProtectedTransfer transfer,Label unknown){
        Reg held=b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"));
        for(ProtectedMove move:transfer.moves())setField(b,move.original(),DESCRIPTOR,"state",held);
        physicalFence(b);R8NativeMemoryTransaction.applyInsertion(b,transfer.insertion());
        Table descriptors=table(b,root.directory(),DESCRIPTOR,unknown);List<Reg> replacements=new ArrayList<>();
        for(ProtectedMove move:transfer.moves()){
            Reg replacement=lookup(b,descriptors,move.successor(),unknown);
            equal(b,field(b,replacement,DESCRIPTOR,"state"),held,unknown);equal(b,field(b,replacement,DESCRIPTOR,"owner_actor_id"),root.actor(),unknown);
            equal(b,field(b,replacement,DESCRIPTOR,"scope_id"),ticket.recipientScope(),unknown);equal(b,field(b,replacement,DESCRIPTOR,"type_registry_index"),move.type(),unknown);
            equal(b,field(b,replacement,DESCRIPTOR,"payload_ref"),move.payload(),unknown);replacements.add(replacement);
        }
        for(ProtectedMove move:transfer.moves())setField(b,move.original(),DESCRIPTOR,"state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED")));
        physicalFence(b);for(Reg replacement:replacements)setField(b,replacement,DESCRIPTOR,"state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE")));physicalFence(b);
    }
    private static AicException invalid(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    private static void require(boolean ok,String detail){if(!ok)throw invalid(detail);}
    private static long amount(Map<String,Object> object,String key){return R8Budget.unsigned(object.get(key));}
    private static BigInteger mask(int bits){return BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE);}

    static Material prepare(R8EvidenceStore store,ContentRef entry,ContentRef selectedInput,List<R8NativeInputValues.EntryValue> values,String id,
                            R8Budget.Profile budget,R8SymbolJson.Checkpoint check){
        store.checkpointGuarded();store.verifyPresent(entry);store.verifyPresent(selectedInput);Map<String,Object> actual=store.readJson(entry);
        require("AIC.PrivateFunctionEntry/1".equals(actual.get("schema")),"Actual resolved startup entry required");
        ContentRef signature=ContentRef.read(actual.get("signature_ref")),layout=ContentRef.read(actual.get("args_layout_ref"));
        store.verifyPresent(signature);store.verifyPresent(layout);Map<String,Object> sign=store.readJson(signature),shape=store.readJson(layout);
        require("AIC.PrivateFunctionSignature/1".equals(sign.get("schema"))&&Objects.equals(actual.get("function_id"),sign.get("function_id"))
                &&layout.wire().equals(sign.get("args_layout_ref"))&&"AIC.ValueFrameLayout/1".equals(shape.get("schema"))
                &&"function-arguments".equals(shape.get("role"))&&amount(shape,"header_bytes")==HEADER_BYTES,"Actual startup signature and argument layout differ");
        List<Object> slots=Json.array(shape.get("slots")),parameters=Json.array(sign.get("parameters"));
        require(slots.size()==values.size()&&parameters.size()==values.size(),"Actual startup input parameter population differs");
        long start=amount(shape,"payload_start"),total=amount(shape,"total_bytes"),payloadBytes=amount(shape,"payload_bytes"),bitmapBytes=amount(shape,"init_bitmap_bytes"),alignment=amount(shape,"alignment_bytes");
        require(start>=HEADER_BYTES&&total>=start&&payloadBytes==total-start&&bitmapBytes==(payloadBytes+7)/8
                &&alignment>=8&&(alignment&(alignment-1))==0&&total<=Integer.MAX_VALUE&&bitmapBytes<=Integer.MAX_VALUE
                &&Math.addExact(total,bitmapBytes)<=budget.compilationNativeCap("native_memory"),"Actual startup argument frame extent exceeds admitted contract");
        byte[] payload=new byte[Math.toIntExact(payloadBytes)],bitmap=new byte[Math.toIntExact(bitmapBytes)];
        List<Object> bindings=new ArrayList<>();List<ProtectedArgument> protectedArguments=new ArrayList<>();
        for(int i=0;i<values.size();i++){
            check.check();Map<String,Object> slot=Json.object(slots.get(i)),parameter=Json.object(parameters.get(i));
            var input=values.get(i);List<Object> pieces=Json.array(slot.get("pieces"));
            require(Objects.equals(parameter.get("parameter_id"),slot.get("logical_id")),"Actual startup parameter and frame slot differ");
            if(input.protectedSource()!=null){
                var requested=input.protectedSource();
                require("MOVE".equals(parameter.get("pass_mode"))&&requested.parameterId().equals(parameter.get("signature_parameter_id"))
                        &&requested.typeId().equals(parameter.get("type_id"))&&requested.typeId().equals(slot.get("type_id"))&&pieces.size()==1,"Actual protected startup parameter requires exact fixed MOVE transport");
                Map<String,Object> piece=Json.object(pieces.get(0));
                require("PROTECTED_DESCRIPTOR".equals(piece.get("representation"))&&amount(piece,"bit_width")==64&&Json.array(piece.get("path")).isEmpty(),"Actual protected entry slot is not a direct descriptor");
                long relative=Math.subtractExact(amount(piece,"offset_bytes"),start);
                require(relative>=0&&relative<=payload.length-8&&(relative&7)==0,"Actual protected startup descriptor outside frame payload");
                protectedArguments.add(new ProtectedArgument(requested.parameterId(),requested.typeId(),requested.kind(),requested.effectDomain(),
                        requested.resourceId(),requested.root()==null?"":requested.root().toString(),requested.rootIdentity(),requested.rootAccess()==null?"":requested.rootAccess().name(),
                        input.sourceRef(),input.planRef(),relative));
                bindings.add(Json.obj("parameter_id",parameter.get("parameter_id"),"signature_parameter_id",parameter.get("signature_parameter_id"),"type_id",requested.typeId()));
                continue;
            }
            R8LogicalValue.Value value=input.literal();
            require(value!=null&&value.type().copyable()&&"COPY".equals(parameter.get("pass_mode"))&&value.type().id().equals(slot.get("type_id"))
                    &&value.type().id().equals(parameter.get("type_id")),"Actual typed startup parameter requires an admitted fixed value-copy transport");
            for(int n=0;n<pieces.size();n++){
                check.check();Map<String,Object> piece=Json.object(pieces.get(n));int bits=Math.toIntExact(amount(piece,"bit_width"));
                require(bits>0&&bits<=64,"Actual startup piece width differs");
                BigInteger word=word(value,piece,pieces,n);
                if(word==null)continue; // inactive alternatives have no initialized payload.
                require(word.signum()>=0&&word.bitLength()<=bits,"Actual startup piece cannot be represented exactly");
                long relative=Math.subtractExact(amount(piece,"offset_bytes"),start);int count=(bits+7)/8;
                require(relative>=0&&relative<=payload.length-count,"Actual startup piece outside admitted frame payload");
                for(int k=0;k<count;k++){
                    int index=Math.toIntExact(relative+k),bit=1<<(index&7);
                    require((bitmap[index/8]&bit)==0,"Actual active startup piece overlaps another initialized byte");
                    payload[index]=(byte)word.shiftRight(8*k).intValue();bitmap[index/8]=(byte)(bitmap[index/8]|bit);
                }
            }
            bindings.add(Json.obj("parameter_id",parameter.get("parameter_id"),"signature_parameter_id",parameter.get("signature_parameter_id"),"type_id",value.type().id()));
        }
        for(var argument:protectedArguments)for(int n=0;n<8;n++){
            int index=Math.toIntExact(argument.offset()+n);
            require(payload[index]==0&&(bitmap[index/8]&(1<<(index&7)))==0,"Protected entry descriptor reservation overlaps scalar input");
        }
        boolean absent=values.isEmpty();
        ContentRef bytes=absent?ContentRef.notCreated("Parameterless native startup has no input frame"):store.putBytes(id+"-payload","application/octet-stream",payload);
        ContentRef marks=absent?ContentRef.notCreated("Parameterless native startup has no input bitmap"):store.putBytes(id+"-bitmap","application/octet-stream",bitmap);
        long frame=absent?0:total,mark=absent?0:bitmapBytes;
        ContentRef proof=store.putBytes(id,"application/json",Json.canonicalBytes(Json.obj("kind","ACTUAL_NATIVE_STARTUP_ARGUMENT_MATERIALIZATION","state","PREPARED_FOR_PROTECTED_MAPPING",
                "input_ref",selectedInput.wire(),"entry_ref",entry.wire(),"signature_ref",signature.wire(),"layout_ref",layout.wire(),
                 "argument_bindings",bindings,"protected_arguments",protectedArguments.stream().map(ProtectedArgument::wire).toList(),"payload_ref",bytes.wire(),"bitmap_ref",marks.wire(),"frame_bytes",Long.toString(frame),
                "bitmap_bytes",Long.toString(mark),"alignment_bytes",Long.toString(alignment)),budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));
        return new Material(proof,entry,signature,layout,bytes,marks,frame,mark,alignment,protectedArguments);
    }

    /** Resolve one exact canonical value leaf. Inactive aggregate alternatives are never materialized. */
    private static BigInteger word(R8LogicalValue.Value source,Map<String,Object> piece,List<Object> pieces,int ordinal){
        R8LogicalValue.Value value=source;BigInteger special=null;String leafType=null;
        List<Object> path=Json.array(piece.get("path"));
        for(Object raw:path){
            Map<String,Object> step=Json.object(raw);String kind=Json.text(step.get("kind")),id=Json.text(step.get("id"));
            switch(kind){
                case "ARRAY"->{require(value instanceof R8LogicalValue.Sequence&&value.type().kind()==TypeKind.ARRAY,"Actual startup array path differs");
                    int index=Integer.parseInt(Json.text(step.get("index")));var sequence=(R8LogicalValue.Sequence)value;
                    require(index>=0&&index<sequence.values().size(),"Actual startup array index differs");value=sequence.values().get(index);require(value.type().id().equals(id),"Actual startup array TypeId differs");}
                case "VECTOR"->{require(value instanceof R8LogicalValue.Numeric&&((R8LogicalValue.Numeric)value).value() instanceof R8NumericValue.Vector,"Actual startup vector path differs");
                    var vector=(R8NumericValue.Vector)((R8LogicalValue.Numeric)value).value();int index=Integer.parseInt(Json.text(step.get("index")));
                    require(index>=0&&index<vector.lanes().size()&&vector.lanes().get(index).type().id().equals(id),"Actual startup vector lane TypeId differs");
                    special=vector.lanes().get(index).bits();leafType=id;}
                case "UNION_ACTIVE_IDENTITY"->{require(value instanceof R8LogicalValue.Union&&value.type().id().equals(id)&&Boolean.TRUE.equals(piece.get("active_identity")),"Actual startup union active-member identity differs");
                    special=BigInteger.valueOf(R8LogicalValue.componentIndex(value.type(),((R8LogicalValue.Union)value).member())+1L);leafType=id;}
                case "UNION_MEMBER"->{require(value instanceof R8LogicalValue.Union,"Actual startup union member path differs");var union=(R8LogicalValue.Union)value;if(!id.equals(union.member()))return null;value=union.payload();}
                case "VARIANT_TAG"->{require(value instanceof R8LogicalValue.Variant,"Actual startup variant tag path differs");special=((R8LogicalValue.Variant)value).tag();leafType=id;}
                case "VARIANT_PAYLOAD"->{require(value instanceof R8LogicalValue.Variant,"Actual startup variant payload path differs");var variant=(R8LogicalValue.Variant)value;
                    if(!variant.tag().equals(new BigInteger(Json.text(step.get("active_tag")))))return null;
                    require(variant.payload()!=null&&R8LogicalValue.alternative(variant.type(),variant.tag()).id().equals(id),"Actual startup variant payload identity differs");value=variant.payload();}
                case "RECORD_FIELD","TUPLE_POSITION"->{require(value instanceof R8LogicalValue.Sequence&&("RECORD_FIELD".equals(kind)?value.type().kind()==TypeKind.RECORD:value.type().kind()==TypeKind.TUPLE),"Actual startup aggregate component path differs");
                    var sequence=(R8LogicalValue.Sequence)value;value=sequence.values().get(R8LogicalValue.componentIndex(sequence.type(),id));}
                default->throw invalid("Actual startup value path kind unavailable");
            }
        }
        BigInteger bits=special;
        if(bits==null){require(value instanceof R8LogicalValue.Numeric&&((R8LogicalValue.Numeric)value).value() instanceof R8NumericValue.Scalar,"Actual typed startup leaf requires a value-only scalar, not a native address or protected descriptor");bits=((R8NumericValue.Scalar)((R8LogicalValue.Numeric)value).value()).bits();leafType=value.type().id();}
        require(leafType.equals(piece.get("type_id")),"Actual typed startup leaf TypeId differs");
        int shift=0;for(int n=0;n<ordinal;n++){Map<String,Object> prior=Json.object(pieces.get(n));if(Objects.equals(prior.get("path"),piece.get("path")))shift=Math.addExact(shift,Math.toIntExact(amount(prior,"bit_width")));}
        int width=Math.toIntExact(amount(piece,"bit_width"));return bits.shiftRight(shift).and(mask(width));
    }

    /** Physical initialization uses only the independently mapped pointer and runtime instance. */
    static byte[] targetFrame(Material material,byte[] payload,long actualBitmap,long runtimeInstance){
        require(!material.absent()&&(material.bitmapBytes()==0?actualBitmap==0:actualBitmap>0)&&runtimeInstance>0&&payload.length==material.payload().sizeBytes()
                &&Archive.sha256(payload).equals(material.payload().sha256())&&material.frameBytes()>=HEADER_BYTES+payload.length,"Actual protected startup input bytes or native mapping differs");
        ByteBuffer frame=ByteBuffer.allocate(Math.toIntExact(material.frameBytes())).order(ByteOrder.LITTLE_ENDIAN);
        frame.putInt(1).putInt(HEADER_BYTES).put(HexFormat.of().parseHex(material.layout().sha256())).putLong(payload.length).putLong(actualBitmap).putLong(runtimeInstance);
        frame.position(frame.capacity()-payload.length);frame.put(payload);return frame.array();
    }

    /** No private data is converted to a host command-line string. The exact admitted vector is
     * bound separately to the product-owned input bank, which the protected loader must map. */
    static ContentRef arguments(R8EvidenceStore store,ContentRef selectedInput,Material material,Path executable,List<String> arguments,
                                String id,R8Budget.Profile budget,R8SymbolJson.Checkpoint check){
        check.check();store.verifyPresent(material.proof());store.verifyPresent(selectedInput);
        require(selectedInput.wire().equals(store.readJson(material.proof()).get("input_ref"))&&executable.isAbsolute()&&executable.normalize().equals(executable),"Exact admitted startup input or executable argument route differs");
        List<String> argv=new ArrayList<>();argv.add(executable.toString());for(String argument:arguments){require(argument!=null&&argument.indexOf(0)<0,"Actual admitted native argument contains NUL");argv.add(argument);}
        return store.putBytes(id,"application/json",Json.canonicalBytes(Json.obj("kind","ACTUAL_NATIVE_ARGUMENT_MATERIALIZATION","input_ref",selectedInput.wire(),"argv",argv,
                "startup_bank_ref",material.proof().wire(),"entry_ref",material.entry().wire(),"signature_ref",material.signature().wire()),budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));
    }

    static Material readMaterial(ContentRef proof,Map<String,Object> record){
        require("ACTUAL_NATIVE_STARTUP_ARGUMENT_MATERIALIZATION".equals(record.get("kind"))&&"PREPARED_FOR_PROTECTED_MAPPING".equals(record.get("state")),"Actual startup material proof differs");
        Material actual=new Material(proof,ContentRef.read(record.get("entry_ref")),ContentRef.read(record.get("signature_ref")),ContentRef.read(record.get("layout_ref")),
                ContentRef.read(record.get("payload_ref")),ContentRef.read(record.get("bitmap_ref")),amount(record,"frame_bytes"),amount(record,"bitmap_bytes"),amount(record,"alignment_bytes"),
                Json.array(record.getOrDefault("protected_arguments",List.of())).stream().map(ProtectedArgument::read).toList());
        require(actual.absent()?actual.bitmapBytes()==0&&!actual.payload().present()&&!actual.bitmap().present():actual.frameBytes()>=HEADER_BYTES&&actual.payload().present()&&actual.bitmap().present()
                &&actual.frameBytes()>=Math.addExact(HEADER_BYTES,actual.payload().sizeBytes())&&actual.bitmapBytes()==actual.bitmap().sizeBytes()&&actual.bitmapBytes()==(actual.payload().sizeBytes()+7)/8,
                "Actual startup material frame geometry differs");
        require(proof.present()&&actual.entry().present()&&actual.signature().present()&&actual.layout().present()&&actual.alignment()>=8&&(actual.alignment()&(actual.alignment()-1))==0,"Actual startup material identity or frame alignment differs");return actual;
    }

    /** The witness plan pins both sides of the generated wrapper. It asks the actual guard for
     * observations, never claims ABI success merely from the retained compiler signature. */
    static ContentRef abiWitnessPlan(R8EvidenceStore store,R8Product.Target target,Material input,ContentRef physicalSignature,String resultType,
                                     boolean aggregate,Map<String,Object> resultTypes,String id,R8Budget.Profile budget,R8SymbolJson.Checkpoint check){
        check.check();store.verifyPresent(input.entry());store.verifyPresent(input.signature());store.verifyPresent(physicalSignature);
        var actual=store.readJson(physicalSignature);
        require("NATIVE_EXECUTABLE_STARTUP_SIGNATURE".equals(actual.get("kind"))&&target.id.equals(actual.get("target"))
                &&input.entry().wire().equals(actual.get("actual_entry_ref"))&&resultType!=null&&!resultType.isBlank(),"Actual native startup ABI signature or result type differs");
        var signature=store.readJson(input.signature());ContentRef resultLayout=ContentRef.read(signature.get("result_layout_ref"));store.verifyPresent(resultLayout);
        var packet=Json.object(store.readJson(resultLayout).get("private_completion_packet"));
        var normal=Json.array(packet.get("choices")).stream().map(Json::object).filter(choice->"NORMAL_RESULT".equals(choice.get("kind"))).findFirst().orElseThrow(()->invalid("Actual startup return packet unavailable"));
        require(resultType.equals(normal.get("type_id")==null?"void":normal.get("type_id")),"Actual native startup result type differs from retained logical signature");
        List<String> checks=new ArrayList<>(List.of("ARGUMENT_CLASS","RETURN_CLASS","LAYOUT","STACK_ALIGNMENT","NONVOLATILE_GP","NONVOLATILE_FP_CONTROL","CALL_CONVENTION","FRAME","TLS","UNWIND"));if(aggregate)checks.add("AGGREGATE");
        require(resultType.equals("void")?resultTypes.isEmpty():resultTypes.containsKey(resultType),"Actual selected startup result TypeId population unavailable");
        return store.putBytes(id,"application/json",Json.canonicalBytes(Json.obj("kind","NATIVE_ABI_WITNESS_PLAN","state","ADMITTED_PLAN","target_id",target.id,
                "abi",R8Product.current().target(target).abi(),"signature_ref",input.signature().wire(),"physical_signature_ref",physicalSignature.wire(),
                "actual_entry_ref",input.entry().wire(),"startup_bank_ref",input.proof().wire(),"result_type_id",resultType,"actual_result_types",resultTypes,"required_checks",checks),budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));
    }

    private static ContentRef content(R8GuardChannel.Ref ref){return ContentRef.present(ref.artifactId(),ref.mediaType(),ref.sizeBytes(),ref.sha256(),ref.location());}
    private static R8GuardChannel.Ref guarded(ContentRef ref){return new R8GuardChannel.Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());}

    /** Observe exact protected input mappings through the actual held-process reader. The controller
     * mapping proof must identify the read-only target ranges, same root gate, and material. */
    @FunctionalInterface interface TargetReadback {byte[] read(long address,long bytes)throws R8ExecutionGuard.GuardFailure;}
    static R8GuardChannel.Ref observeMapping(R8GuardSupervisor supervisor,R8ProtectedActorAuthority.NativeGate gate,
            R8NativeRuntimeTablesBootstrap.WorkerRoot root,long runtimeInstance,R8GuardChannel.Ref actualMaterial,
            R8GuardChannel.Ref actualMapping,long observation,TargetReadback read,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        check.check();supervisor.verifyControllerNativeProof(gate.evidence());supervisor.verifyControllerNativeProof(root.actualObservation());
        supervisor.verifyControllerNativeProof(actualMapping);Map<String,Object> mapping=supervisor.readNativeAdmissionContent(actualMapping);
        require("ACTUAL_NATIVE_STARTUP_TARGET_BANK_MAPPING".equals(mapping.get("kind"))&&"OBSERVED".equals(mapping.get("state"))
                &&Boolean.TRUE.equals(mapping.get("target_read_only"))&&Boolean.TRUE.equals(mapping.get("payload_held"))
                &&gate.evidence().wire().equals(mapping.get("actual_root_gate_ref"))&&root.actualObservation().wire().equals(mapping.get("actual_runtime_root_ref"))
                &&actualMaterial.wire().equals(mapping.get("startup_bank_ref")),"Actual protected startup target mapping unavailable");
        Material material=readMaterial(content(actualMaterial),supervisor.readNativeAdmissionContent(actualMaterial));require(!material.absent()&&observation>0,"Actual mapped startup argument bank required");
        long frame=amount(mapping,"frame_address"),bitmap=amount(mapping,"bitmap_address");
        require(frame>0&&(material.bitmapBytes()==0?bitmap==0:bitmap>0)&&(frame&(material.alignment()-1))==0&&material.frameBytes()==amount(mapping,"frame_bytes")
                &&material.bitmapBytes()==amount(mapping,"bitmap_bytes"),"Actual protected startup target mapping geometry differs");
        long frameEnd=Math.addExact(frame,material.frameBytes()),bitmapEnd=Math.addExact(bitmap,material.bitmapBytes());require(material.bitmapBytes()==0||frameEnd<=bitmap||bitmapEnd<=frame,"Actual startup bank/bitmap mappings overlap");
        byte[] payload=supervisor.readNativeAdmissionBytes(guarded(material.payload())),marks=supervisor.readNativeAdmissionBytes(guarded(material.bitmap()));
        byte[] expected=targetFrame(material,payload,bitmap,runtimeInstance),actualFrame=read.read(frame,material.frameBytes()),actualBitmap=material.bitmapBytes()==0?new byte[0]:read.read(bitmap,material.bitmapBytes());
        require(java.util.Arrays.equals(expected,actualFrame)&&java.util.Arrays.equals(marks,actualBitmap),"Actual protected startup target bytes differ from the admitted typed frame");
        var frameRef=supervisor.retainNativeWitnessBytes("actual-startup-frame","application/octet-stream",actualFrame);
        var bitmapRef=supervisor.retainNativeWitnessBytes("actual-startup-bitmap","application/octet-stream",actualBitmap);
        check.check();return supervisor.retainMetadata("actual-startup-input-mapping",Json.obj("kind","ACTUAL_NATIVE_STARTUP_INPUT_MAPPING","state","OBSERVED",
                "actual_root_gate_ref",gate.evidence().wire(),"actual_runtime_root_ref",root.actualObservation().wire(),"startup_bank_ref",actualMaterial.wire(),
                "actual_target_mapping_ref",actualMapping.wire(),"actual_frame_readback_ref",frameRef.wire(),"actual_bitmap_readback_ref",bitmapRef.wire(),
                "runtime_instance",Long.toString(runtimeInstance),"worker",Long.toString(root.worker().id()),"worker_generation",Long.toString(root.worker().generation()),
                "frame_address",Long.toString(frame),"frame_bytes",Long.toString(material.frameBytes()),"bitmap_address",Long.toString(bitmap),"bitmap_bytes",Long.toString(material.bitmapBytes()),"observation_id",Long.toString(observation)));
    }

    static Mapping verifyMapping(R8GuardSupervisor supervisor,R8GuardChannel.Ref source,R8GuardChannel.Ref gate,R8GuardChannel.Ref runtimeRoot,long worker,long generation,long instance){
        if(source==null)return new Mapping(0,0,0,0,0);
        supervisor.verifyControllerNativeProof(source);Map<String,Object> actual=supervisor.readNativeAdmissionContent(source);
        require("ACTUAL_NATIVE_STARTUP_INPUT_MAPPING".equals(actual.get("kind"))&&"OBSERVED".equals(actual.get("state"))
                &&gate.wire().equals(actual.get("actual_root_gate_ref"))&&runtimeRoot.wire().equals(actual.get("actual_runtime_root_ref"))
                &&worker==amount(actual,"worker")&&generation==amount(actual,"worker_generation")&&instance==amount(actual,"runtime_instance"),"Actual startup input mapping belongs to another root or worker");
        Mapping mapped=new Mapping(amount(actual,"frame_address"),amount(actual,"frame_bytes"),amount(actual,"bitmap_address"),amount(actual,"bitmap_bytes"),amount(actual,"observation_id"));
        require(!mapped.absent()&&mapped.address()>0&&mapped.bytes()>0&&(mapped.bitmapBytes()==0?mapped.bitmap()==0:mapped.bitmap()>0)&&mapped.observation()>0,"Actual startup input mapping unavailable");
        var materialRef=R8GuardChannel.Ref.read(actual.get("startup_bank_ref"));Material material=readMaterial(content(materialRef),supervisor.readNativeAdmissionContent(materialRef));
        var mappingRef=R8GuardChannel.Ref.read(actual.get("actual_target_mapping_ref"));supervisor.verifyControllerNativeProof(mappingRef);var mapping=supervisor.readNativeAdmissionContent(mappingRef);
        require("ACTUAL_NATIVE_STARTUP_TARGET_BANK_MAPPING".equals(mapping.get("kind"))&&"OBSERVED".equals(mapping.get("state"))&&Boolean.TRUE.equals(mapping.get("target_read_only"))&&Boolean.TRUE.equals(mapping.get("payload_held"))
                &&gate.wire().equals(mapping.get("actual_root_gate_ref"))&&runtimeRoot.wire().equals(mapping.get("actual_runtime_root_ref"))&&materialRef.wire().equals(mapping.get("startup_bank_ref"))
                &&mapped.address()==amount(mapping,"frame_address")&&mapped.bitmap()==amount(mapping,"bitmap_address")&&mapped.bytes()==amount(mapping,"frame_bytes")&&mapped.bitmapBytes()==amount(mapping,"bitmap_bytes"),"Actual source startup target mapping differs");
        require(mapped.bytes()==material.frameBytes()&&mapped.bitmapBytes()==material.bitmapBytes()&&(mapped.address()&(material.alignment()-1))==0,"Actual startup input frame/bitmap extent differs");
        long frameEnd=Math.addExact(mapped.address(),mapped.bytes()),bitmapEnd=Math.addExact(mapped.bitmap(),mapped.bitmapBytes());require(mapped.bitmapBytes()==0||frameEnd<=mapped.bitmap()||bitmapEnd<=mapped.address(),"Actual startup bank overlaps its bitmap");
        var frameRef=R8GuardChannel.Ref.read(actual.get("actual_frame_readback_ref"));var marksRef=R8GuardChannel.Ref.read(actual.get("actual_bitmap_readback_ref"));supervisor.verifyControllerNativeProof(frameRef);supervisor.verifyControllerNativeProof(marksRef);
        byte[] payload=supervisor.readNativeAdmissionBytes(guarded(material.payload())),marks=supervisor.readNativeAdmissionBytes(guarded(material.bitmap()));
        require(java.util.Arrays.equals(targetFrame(material,payload,mapped.bitmap(),instance),supervisor.readNativeAdmissionBytes(frameRef))
                &&java.util.Arrays.equals(marks,supervisor.readNativeAdmissionBytes(marksRef)),"Actual startup input target readback differs from the independently fixed payload");return mapped;
    }
}
