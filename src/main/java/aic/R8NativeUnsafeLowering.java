package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Exact native raw-bit conversions and bounded mathematical raw offset. */
final class R8NativeUnsafeLowering {
    static final String ASSET="DP12_NativeRawBindingSupplement.json",RECORD="NativeRawOperationBinding";
    private static final String CAP="CapabilityPayload",DESCRIPTOR="DescriptorHeader",PROOF="RawProofRecord";
    private static final long PREPARED=1,KNOWN=3,NOT_STARTED=5;
    private static final class Geometry {
        final Map<String,Long> offsets=new LinkedHashMap<>();final Map<String,Long> operations=new LinkedHashMap<>();
        Geometry(){var asset=R8Product.current().objectAsset(ASSET);var record=Json.object(asset.get("record"));if(!RECORD.equals(record.get("id"))||number(record.get("stride_bytes"))!=336||number(record.get("alignment_bytes"))!=8)throw invalid("Exact native raw binding geometry differs");
            long offset=0;for(Object raw:Json.array(record.get("fields"))){var f=Json.object(raw);if(number(f.get("offset_bytes"))!=offset||number(f.get("width_bytes"))!=8||offsets.putIfAbsent(Json.text(f.get("name")),offset)!=null)throw invalid("Invalid raw binding field geometry");offset+=8;}
            if(offset!=336)throw invalid("Incomplete native raw binding record");Json.object(asset.get("operation_codes")).forEach((id,value)->operations.put(id,number(value)));if(!operations.equals(Map.of("raw.from.int",1L,"raw.to.int",2L,"raw.offset",3L,"ref.to.raw",4L,"raw.to.ref",5L)))throw invalid("Native raw operation contracts differ");}
    }
    private static final class Holder {static final Geometry VALUE=new Geometry();}
    private static long number(Object x){return Long.parseLong(x.toString());}
    static long offset(String field){Long result=Holder.VALUE.offsets.get(field);if(result==null)throw invalid("Unknown native raw binding field "+field);return result;}
    private static Reg get(R8WordBuilder b,Reg row,String name){return loadWord(b,row,offset(name));}
    private static void set(R8WordBuilder b,Reg row,String name,Reg value){b.storeWord(row,offset(name),value);}
    private static void expected(R8WordBuilder b,Reg row,String name,long value,Label bad){constant(b,get(b,row,name),value,bad);}
    private R8NativeUnsafeLowering(){}

    /** Binding supplied by the protected, operation-specific native guard after actual admission. */
    interface Observation {void retain(R8WordBuilder b,Node original,Reg actualBinding,Label unresolved);}
    record Binding(NativeContext context,Reg record,Reg actor,Reg actorGeneration,Reg scope,Reg sourceSite,Reg capabilityType,
                   R8NativeManagedLowering.Environment managed,R8NativeArenaAllocator.Runtime arena,R8NativeArenaDispatch.Growth growth,Observation observation){
        Binding{for(Object value:List.of(context,record,actor,actorGeneration,scope,sourceSite,capabilityType,managed,observation))Objects.requireNonNull(value);if(!context.equals(managed.context())||!actor.equals(managed.actor())||!scope.equals(managed.scope()))throw invalid("Exact managed raw operation context required");if(arena!=null&&(!context.equals(arena.context())||!actor.equals(arena.actor())||!scope.equals(arena.scope())))throw invalid("Actual raw pin arena binding differs");}
    }
    static boolean supports(Graph graph,Node node,List<Type> operands){
        String op=node.opId();if(!List.of("raw.from.int","raw.to.int","raw.offset","ref.to.raw","raw.to.ref").contains(op))return false;
        int count=op.equals("raw.offset")?3:op.equals("raw.to.ref")?4:2;
        if(operands.size()!=count||node.resultType()==null||operands.get(operands.size()-1).kind()!=TypeKind.CAPABILITY_HANDLE)return false;
        Type first=operands.get(0),out=node.resultType();
        return switch(op){case "raw.from.int"->integer(first,false)&&out.kind()==TypeKind.RAW_PTR;case "raw.to.int"->first.kind()==TypeKind.RAW_PTR&&integer(out,false);case "raw.offset"->first.kind()==TypeKind.RAW_PTR&&first.equals(out)&&integer(operands.get(1),true);case "ref.to.raw"->first.kind()==TypeKind.REFERENCE&&out.kind()==TypeKind.RAW_PTR&&first.referentTypeId().equals(out.referentTypeId());case "raw.to.ref"->first.kind()==TypeKind.RAW_PTR&&operands.get(1).kind()==TypeKind.REFERENCE&&integer(operands.get(2),false)&&out.kind()==TypeKind.REFERENCE&&first.referentTypeId().equals(out.referentTypeId());default->false;};
    }
    private static boolean integer(Type type,boolean signed){return type.kind()==TypeKind.INT&&type.width()==64&&type.signed()==signed;}
    private static void admit(R8WordBuilder b,Reg directory,Binding binding,String opcode,Reg capability,Reg input,Label denied){
        Reg grant=binding.record();pointer(b,grant,8,denied);expected(b,grant,"state",PREPARED,denied);expected(b,grant,"operation_code",Holder.VALUE.operations.get(opcode),denied);
        Reg ledger=field(b,directory,"MemoryDirectoryPrefix","shared_ledger_ptr");pointer(b,ledger,8,denied);
        for(String field:List.of("runtime_instance","domain_generation"))equal(b,get(b,grant,field),field(b,directory,"MemoryDirectoryPrefix",field),denied);
        for(String field:List.of("run_ledger_identity","ledger_generation","authority_id"))equal(b,get(b,grant,field),field(b,ledger,"LedgerDirectoryPrefix",field),denied);
        for(var e:List.of(Map.entry("actor_id",binding.actor()),Map.entry("actor_generation",binding.actorGeneration()),Map.entry("actor_scope",binding.scope()),Map.entry("semantic_site",binding.sourceSite()),Map.entry("input_bits",input)))equal(b,get(b,grant,e.getKey()),e.getValue(),denied);
        for(String name:List.of("reservation_id","charge_id","semantic_site","actor_id","actor_generation","actor_scope"))nonzero(b,get(b,grant,name),denied);
        for(String field:List.of("output_bits","output_proof_id","output_proof_generation","output_pin_lease","output_allocation_id","output_allocation_generation"))expected(b,grant,field,0,denied);
        Reg descriptor=valueDescriptor(b,directory,capability,"capability_handle",binding.capabilityType(),denied),payload=fixedPayload(b,directory,descriptor,"CAPABILITY_PAYLOAD",denied);
        equal(b,field(b,descriptor,DESCRIPTOR,"owner_actor_id"),get(b,grant,"capability_owner_actor"),denied);equal(b,field(b,descriptor,DESCRIPTOR,"scope_id"),get(b,grant,"capability_owner_scope"),denied);
        equal(b,field(b,payload,CAP,"owner_actor"),get(b,grant,"capability_owner_actor"),denied);nonzero(b,get(b,grant,"capability_owner_scope"),denied);
        for(var e:List.of(Map.entry("capability_handle","handle"),Map.entry("capability_generation","generation"),Map.entry("capability_scope","scope"),Map.entry("capability_lifetime","lifetime"))){Reg actual=field(b,payload,CAP,e.getValue());nonzero(b,actual,denied);equal(b,get(b,grant,e.getKey()),actual,denied);}
    }
    private static Reg rawOffset(R8WordBuilder b,Reg directory,Reg grant,Reg raw,Reg delta,Label denied,Label range){
        nonzero(b,get(b,grant,"pin_evidence_id"),denied);Reg proof=lookup(b,table(b,directory,PROOF,denied),get(b,grant,"raw_proof_id"),denied);
        expectedField(b,proof,PROOF,"width_bits",64,denied);equal(b,field(b,proof,PROOF,"address_bits"),raw,denied);
        for(var e:List.of(Map.entry("raw_scope","unsafe_scope"),Map.entry("target_profile","target_profile"),Map.entry("raw_authority_record","authority_record"),Map.entry("raw_proof_generation","generation")))equal(b,get(b,grant,e.getKey()),field(b,proof,PROOF,e.getValue()),denied);
        nonzero(b,get(b,grant,"raw_scope"),denied);nonzero(b,get(b,grant,"raw_authority_record"),denied);nonzero(b,get(b,grant,"target_profile"),denied);nonzero(b,get(b,grant,"raw_proof_generation"),denied);
        lookup(b,table(b,directory,"ProfileRecord",denied),get(b,grant,"target_profile"),denied);
        Reg lease=field(b,proof,PROOF,"pin_lease");Label scopeReady=b.label("raw-protected-scope-ready");b.branchZero(lease,scopeReady);
        Reg leaseRecord=lookup(b,table(b,directory,"LeaseRecord",denied),lease,denied);expectedField(b,leaseRecord,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);nonzero(b,field(b,leaseRecord,"LeaseRecord","pin_count"),denied);b.mark(scopeReady);
        Reg lower=get(b,grant,"lower"),upper=get(b,grant,"upper");atMost(b,lower,upper,denied);atMost(b,lower,raw,range);atMost(b,raw,upper,range);
        Reg target=b.fresh("raw-mathematical-address");Label positive=b.label("raw-positive-offset"),adjusted=b.label("raw-offset-adjusted");
        b.branchZero(binary(b,"LSHR",delta,b.literal(63)),positive);b.move(target,checkedSubtract(b,raw,sub(b,b.literal(0),delta),range));b.jump(adjusted);
        b.mark(positive);b.move(target,checkedAdd(b,raw,delta,range));b.mark(adjusted);atMost(b,lower,target,range);atMost(b,target,upper,range);return target;
    }
    static Reg emit(R8WordBuilder b,Graph graph,Node node,List<ValueShape> operands,ValueShape output,Binding binding,Label unresolved){
        if(!supports(graph,node,operands.stream().map(ValueShape::type).toList())||output==null||!output.type().equals(node.resultType()))throw invalid("Actual exact raw-bit typed operation differs");
        String opcode=node.opId();Reg input=operands.get(0).single(),capability=operands.get(operands.size()-1).single();
        if(opcode.equals("ref.to.raw")||opcode.equals("raw.to.ref"))return pinOperation(b,graph,node,operands,output,binding,unresolved);
        Label denied=b.label("raw-admission-unavailable"),range=b.label("raw-range-denied"),unknown=b.label("raw-protected-evidence-unavailable"),done=b.label("raw-observed");Reg dir=directory(b,binding.context(),unresolved),gate=directoryLock(b,dir);
        acquire(b,gate);admit(b,dir,binding,opcode,capability,input,denied);Reg result=opcode.equals("raw.offset")?rawOffset(b,dir,binding.record(),input,operands.get(1).single(),unknown,range):input;
        set(b,binding.record(),"output_bits",result);physicalFence(b);set(b,binding.record(),"state",b.literal(KNOWN));release(b,gate);binding.observation().retain(b,node,binding.record(),unresolved);b.move(output.single(),result);b.jump(done);
        b.mark(denied);release(b,gate);b.status(3);
        if(opcode.equals("raw.offset")){
            b.mark(range);set(b,binding.record(),"state",b.literal(NOT_STARTED));release(b,gate);binding.observation().retain(b,node,binding.record(),unresolved);b.trap("MEMORY_RANGE_FAILURE",null);
            b.mark(unknown);release(b,gate);b.jump(unresolved);
        }
        b.mark(done);return b.literal(0);
    }
    private static void publishPin(R8WordBuilder b,Reg record,Reg result,Reg proof,Reg generation,Reg lease,Reg allocation,Reg allocationGeneration){
        for(var item:List.of(Map.entry("output_bits",result),Map.entry("output_proof_id",proof),Map.entry("output_proof_generation",generation),Map.entry("output_pin_lease",lease),Map.entry("output_allocation_id",allocation),Map.entry("output_allocation_generation",allocationGeneration)))set(b,record,item.getKey(),item.getValue());
        physicalFence(b);set(b,record,"state",b.literal(KNOWN));
    }
    private static Reg pinOperation(R8WordBuilder b,Graph graph,Node node,List<ValueShape> operands,ValueShape output,Binding binding,Label unknown){
        boolean export=node.opId().equals("ref.to.raw");var arena=Objects.requireNonNull(binding.arena(),"Actual protected pin arena required");var env=binding.managed();
        Label attempt=b.label("raw-pin-attempt"),grantDenied=b.label("raw-pin-grant-denied"),capacity=b.label("raw-pin-capacity"),denied=b.label("raw-pin-denied"),range=b.label("raw-pin-range"),invalid=b.label("raw-pin-unresolved"),done=b.label("raw-pin-observed");
        Reg status=b.fresh("raw-pin-status"),result=b.fresh("raw-pin-result"),record=binding.record();Reg input=operands.get(0).single(),capability=operands.get(operands.size()-1).single();b.mark(attempt);
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,arena,b.literal(export?4:7),unknown);Reg dir=directory(b,binding.context(),unknown),gate=directoryLock(b,dir);acquire(b,gate);admit(b,dir,binding,node.opId(),capability,input,grantDenied);
        Type source=operands.get(export?0:1).type();Reg sourceType=env.index(b,source),targetType=env.index(b,output.type());equal(b,get(b,record,"source_type_index"),sourceType,invalid);equal(b,get(b,record,"target_type_index"),targetType,invalid);
        Reg allocation=get(b,record,"allocation_id"),generation=get(b,record,"allocation_generation");
        var grant=new R8NativeArenaAllocator.RawGrant(get(b,record,"target_profile"),get(b,record,"raw_scope"),get(b,record,"raw_authority_record"),allocation,generation,get(b,record,"lower"),get(b,record,"upper"),get(b,record,"rights_mask"),get(b,record,"pin_evidence_id"));
        if(export){
            var actual=R8NativeArenaAllocator.rawExportLocked(b,arena,dir,input,sourceType,grant,ids,capacity,denied,invalid);b.move(result,actual.address());publishPin(b,record,result,actual.proofId(),actual.proofGeneration(),actual.pinLease(),actual.allocationId(),actual.allocationGeneration());
        }else{
            Reg region=operands.get(1).single(),count=operands.get(2).single();equal(b,region,get(b,record,"region_descriptor"),invalid);equal(b,count,get(b,record,"requested_count"),invalid);
            Type pointee=graph.type(output.type().referentTypeId());long alignment=env.layouts().get(pointee.id()).alignment().longValueExact();long rights=output.type().field("rights").equals("RW")?3:1;constant(b,get(b,record,"requested_rights"),rights,invalid);
            var actual=R8NativeArenaAllocator.rawImportLocked(b,arena,dir,input,region,sourceType,targetType,env.index(b,pointee),count,alignment,rights,grant,get(b,record,"raw_proof_id"),get(b,record,"raw_proof_generation"),ids,capacity,denied,range,invalid);
            b.move(result,actual.descriptorId());publishPin(b,record,result,actual.proofId(),actual.proofGeneration(),actual.pinLease(),actual.allocationId(),actual.allocationGeneration());
        }
        release(b,gate);binding.observation().retain(b,node,record,unknown);b.move(output.single(),result);b.literal(status,0);b.jump(done);
        b.mark(grantDenied);release(b,gate);b.status(3);
        b.mark(invalid);release(b,gate);b.jump(unknown);
        b.mark(denied);set(b,record,"state",b.literal(NOT_STARTED));release(b,gate);binding.observation().retain(b,node,record,unknown);b.status(3);
        if(!export){b.mark(range);set(b,record,"state",b.literal(NOT_STARTED));release(b,gate);binding.observation().retain(b,node,record,unknown);b.trap("MEMORY_RANGE_FAILURE",null);}
        b.mark(capacity);release(b,gate);
        if(binding.growth()!=null){Reg growth=binding.growth().grow(b,arena,node,unknown);b.branchZero(growth,attempt);Label blocked=b.label("raw-pin-growth-blocked");b.branchZero(not(b,eq(b,growth,b.literal(1))),blocked);set(b,record,"state",b.literal(NOT_STARTED));binding.observation().retain(b,node,record,unknown);b.trap("RESOURCE_LIMIT",null);b.mark(blocked);require(b,binary(b,"OR",eq(b,growth,b.literal(2)),binary(b,"OR",eq(b,growth,b.literal(3)),eq(b,growth,b.literal(5)))),unknown);}
        set(b,record,"state",b.literal(NOT_STARTED));binding.observation().retain(b,node,record,unknown);b.literal(status,3);b.jump(done);b.mark(done);return status;
    }
}
