package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8TypedCore.*;
import aic.R8SymbolCodec.RecordValue;
import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Exact D07 protected logical layout, with separate independently supplied D09 external layout. */
final class R8LogicalLayout {
    static final String SCHEMA="DP07_FinalLayoutArtifacts.schema.json";
    private static final String KINDS="DP07_FinalLayoutKinds.jsonl";
    private static final BigInteger ZERO=BigInteger.ZERO,ONE=BigInteger.ONE,MAX=ONE.shiftLeft(64).subtract(ONE);
    enum Storage { STORABLE,MANAGED_STORABLE,SSA_ONLY,UNSIZED }
    record Slot(String kind,String id,String typeId,BigInteger offset,BigInteger size,BigInteger alignment,BigInteger activeTag){}
    record Repeat(String kind,String elementType,BigInteger count,BigInteger stride){}
    record VariantLayout(String tagType,BigInteger tagOffset,BigInteger payloadOffset,BigInteger payloadSize){}
    record Range(BigInteger offset,BigInteger size){}
    record Layout(String typeId,String mode,BigInteger size,BigInteger alignment,BigInteger stride,Storage storage,List<Slot> slots,
                  Repeat repeat,VariantLayout variant,List<Range> padding,ContentRef externalPlan){
        Layout{slots=List.copyOf(slots);padding=List.copyOf(padding);Objects.requireNonNull(storage);Objects.requireNonNull(typeId);Objects.requireNonNull(mode);}
    }
    /** D09 trusted actual ABI producer. Returned layout must carry its retained exact plan. */
    interface ExternalResolver {Layout resolve(Graph graph,Type type,Layout internal,R8SymbolJson.Checkpoint checkpoint);}
    static final class Layouts {
        private final Graph graph;private final Map<String,Layout> logical;private final ExternalResolver externalResolver;
        private final R8SymbolJson.Checkpoint checkpoint;private final Map<String,Layout> external=new LinkedHashMap<>();
        private final Map<List<String>,ContentRef> refs=new LinkedHashMap<>();
        private final Map<String,ContentRef> contracts=new LinkedHashMap<>();
        private Layouts(Graph graph,Map<String,Layout> logical,ExternalResolver externalResolver,R8SymbolJson.Checkpoint checkpoint){this.graph=graph;this.logical=Map.copyOf(logical);this.externalResolver=externalResolver;this.checkpoint=checkpoint;}
        Graph graph(){return graph;}
        Layout get(String typeId){Layout value=logical.get(typeId);if(value==null)throw invalid("Exact layout TypeId unavailable: "+typeId);return value;}
        Layout get(String typeId,String mode){
            Layout own=get(typeId);if(mode.equals("logical"))return own;
            if(!mode.equals("extern_abi")||own.storage()==Storage.UNSIZED)throw invalid("Exact external layout requires sized declared TypeRef");
            Layout present=external.get(typeId);if(present!=null)return present;
            if(externalResolver==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Exact D09 external ABI layout plan unavailable");
            checkpoint.check();Layout actual=externalResolver.resolve(graph,graph.types().get(typeId),own,checkpoint);
            if(actual==null||!typeId.equals(actual.typeId())||!"extern_abi".equals(actual.mode())||actual.externalPlan()==null||!actual.externalPlan().present())throw new AicException("E_ABI","Actual external ABI layout lacks exact selected plan");
            validate(actual);validateExternal(own,actual);external.put(typeId,actual);return actual;
        }
        List<Layout> logical(){return graph.types().keySet().stream().map(logical::get).toList();}
        ContentRef reference(String typeId){return reference(typeId,"logical");}
        ContentRef reference(String typeId,String mode){ContentRef result=refs.get(List.of(typeId,mode));if(result==null)throw new AicException("E_ARTIFACT_CONFLICT","Actual retained layout occurrence unavailable");return result;}
        List<ContentRef> retainAll(R8EvidenceStore store,Map<String,Object> semantic,Map<String,Object> target,R8Budget.Profile profile,String prefix){
            Map<String,Object> named=Json.object(R8FormatCodec.wireValue(R8SymbolCodec.project(graph.decoded(),R8Product.Format.CANONICAL,checkpoint)));
            Map<String,Map<String,Object>> declarations=new LinkedHashMap<>();for(Object raw:Json.array(Json.object(named.get("module")).get("types"))){Map<String,Object> decl=Json.object(raw);declarations.put(Json.text(decl.get("id")),decl);}
            for(Type type:graph.types().values()){
                checkpoint.check();Layout layout=get(type.id());if(layout.storage()==Storage.UNSIZED)continue;
                retainOne(store,type,layout,declarations.get(type.id()),semantic,target,profile,prefix);
                Layout physical=external.get(type.id());if(physical!=null)retainOne(store,type,physical,declarations.get(type.id()),semantic,target,profile,prefix);
            }return List.copyOf(refs.values());
        }
        private void retainOne(R8EvidenceStore store,Type type,Layout layout,Map<String,Object> declaration,
                               Map<String,Object> semantic,Map<String,Object> target,R8Budget.Profile profile,String prefix){
            List<String> identity=List.of(type.id(),layout.mode());if(refs.containsKey(identity))return;
            if(declaration==null)throw new AicException("E_ARTIFACT_CONFLICT","Actual layout lacks common typed declaration");
            String kind=type.kind().wire();ContentRef contract=contracts.get(kind);
            if(contract==null){contract=store.putBytes(prefix+"-layout-contract-"+contracts.size(),"application/json",R8Product.current().exactRowAsset(KINDS,"kind",kind));contracts.put(kind,contract);}
            if(layout.externalPlan()!=null)store.verifyPresent(layout.externalPlan());
            String digest=Archive.sha256(Json.canonicalBytes(declaration,profile.cap("per_file_bytes"),Math.toIntExact(profile.cap("parse_depth")),checkpoint::check));
            Map<String,Object> body=wire(graph.moduleId(),layout,digest,semantic,target,contract);
            ContentRef ref=store.putJson(prefix+"-layout-"+refs.size(),SCHEMA,"LayoutRecord",body);refs.put(identity,ref);
        }
    }
    private R8LogicalLayout(){}
    private static AicException invalid(String message){return new AicException("E_TYPE",message);}
    private static BigInteger number(long n){return BigInteger.valueOf(n);}
    private static BigInteger u64(BigInteger value){if(value.signum()<0||value.compareTo(MAX)>0)throw new AicException("E_LIMIT","Logical layout extent outside exact u64 domain");return value;}
    private static BigInteger add(BigInteger a,BigInteger b){return u64(a.add(b));}
    private static BigInteger multiply(BigInteger a,BigInteger b){return u64(a.multiply(b));}
    private static BigInteger power(BigInteger a){u64(a);if(a.signum()==0||a.bitCount()!=1)throw invalid("Layout alignment must be positive power of two");return a;}
    static BigInteger alignUp(BigInteger value,BigInteger alignment){u64(value);power(alignment);BigInteger remainder=value.remainder(alignment);return remainder.signum()==0?value:add(value,alignment.subtract(remainder));}
    private static BigInteger unsigned(R8SymbolCodec.Value value){return R8CoreTypes.unsigned(value,64);}
    private record Frame(Type type,List<String> children,int position){}
    static Layouts compute(Graph graph,ExternalResolver external,R8SymbolJson.Checkpoint checkpoint){
        Map<String,Layout> calculated=new LinkedHashMap<>();Set<String> visiting=new LinkedHashSet<>();ArrayDeque<Frame> work=new ArrayDeque<>();
        for(Type type:graph.types().values()){
            if(calculated.containsKey(type.id()))continue;work.push(new Frame(type,children(type),0));visiting.add(type.id());
            while(!work.isEmpty()){
                checkpoint.check();Frame frame=work.pop();Type current=frame.type();
                if(frame.position()<frame.children().size()){
                    String id=frame.children().get(frame.position());work.push(new Frame(current,frame.children(),frame.position()+1));
                    if(!calculated.containsKey(id)){Type child=graph.types().get(id);if(child==null||!visiting.add(id))throw invalid("Unresolved or cyclic by-value layout dependency "+id);work.push(new Frame(child,children(child),0));}
                }else{
                    Layout layout=calculate(current,calculated);validate(layout);calculated.put(current.id(),layout);visiting.remove(current.id());
                }
            }
        }return new Layouts(graph,calculated,external,checkpoint);
    }
    private static List<String> children(Type type){
        return switch(type.kind()){
            case VECTOR,ARRAY->List.of(type.elementTypeId());
            case RECORD,TUPLE,UNION->type.components().stream().map(Component::typeId).toList();
            case VARIANT->{List<String> fields=new ArrayList<>();fields.add(type.field("tag_type"));for(Component component:type.components())if(component.typeId()!=null)fields.add(component.typeId());yield List.copyOf(fields);}
            default->List.of();
        };
    }
    private static Layout calculate(Type type,Map<String,Layout> known){
        return switch(type.kind()){
            case VOID->new Layout(type.id(),"logical",ZERO,ZERO,ZERO,Storage.UNSIZED,List.of(),null,null,List.of(),null);
            case BOOL->scalar(type,1,1,Storage.STORABLE);
            case INT->scalar(type,type.width()/8,Math.min(type.width()/8,16),Storage.STORABLE);
            case FLOAT->scalar(type,type.width()/8,type.width()/8,Storage.STORABLE);
            case BYTES,STRING->scalar(type,16,8,Storage.STORABLE);
            case DYNAMIC_ARRAY->scalar(type,24,8,Storage.MANAGED_STORABLE);
            case REFERENCE->scalar(type,8,8,Storage.MANAGED_STORABLE);
            case RAW_PTR,FUNCTION_REF->scalar(type,8,8,Storage.STORABLE);
            case TASK,THREAD,CAPABILITY_HANDLE,EFFECT_TOKEN->scalar(type,8,8,Storage.SSA_ONLY);
            case ARRAY,VECTOR->repeat(type,known);
            case RECORD,TUPLE,UNION,VARIANT->aggregate(type,known);
        };
    }
    private static Layout scalar(Type type,long size,long align,Storage storage){return new Layout(type.id(),"logical",number(size),number(align),alignUp(number(size),number(align)),storage,List.of(),null,null,List.of(),null);}
    private static Layout sized(Map<String,Layout> known,String id){Layout value=known.get(id);if(value==null||value.storage()==Storage.UNSIZED)throw invalid("Sized exact component layout unavailable: "+id);return value;}
    private static Layout repeat(Type type,Map<String,Layout> known){
        Layout element=sized(known,type.elementTypeId());boolean vector=type.kind()==TypeKind.VECTOR;
        BigInteger count=vector?new BigInteger(type.field("lane_count")):unsigned(type.definition().field("length"));
        if(vector&&!Set.of(number(2),number(4),number(8),number(16)).contains(count))throw invalid("Unsupported declared vector lane count");
        BigInteger size=multiply(element.stride(),count);return new Layout(type.id(),"logical",size,element.alignment(),alignUp(size,element.alignment()),element.storage(),List.of(),
                new Repeat(vector?"VECTOR":"ARRAY",element.typeId(),count,element.stride()),null,List.of(),null);
    }
    private record Policy(BigInteger pack,BigInteger override){}
    private static Policy policy(Type type){
        RecordValue layout=R8TypedCore.record(type.definition().field("layout"));String mode=R8TypedCore.text(layout,"mode");
        if(mode.equals("extern_abi"))return new Policy(null,null); // Internal value layout remains logical default.
        if(!mode.equals("logical"))throw invalid("Unknown declared layout policy");
        var pack=R8TypedCore.option(layout.field("pack"));var override=R8TypedCore.option(layout.field("align_override"));
        return new Policy(pack==null?null:power(unsigned(pack)),override==null?null:power(unsigned(override)));
    }
    private static BigInteger effective(BigInteger natural,Policy policy){return policy.pack()==null?natural:natural.min(policy.pack());}
    private static BigInteger aggregateAlign(BigInteger maximum,Policy policy){
        if(policy.override()==null)return maximum;if(policy.override().compareTo(maximum)<0)throw invalid("Logical alignment override is less than effective member alignment");return policy.override();
    }
    private static Storage combine(Storage a,Storage b){
        if(a==Storage.UNSIZED||b==Storage.UNSIZED)throw invalid("Void cannot be a by-value aggregate member");
        if(a==Storage.SSA_ONLY||b==Storage.SSA_ONLY)return Storage.SSA_ONLY;
        return a==Storage.MANAGED_STORABLE||b==Storage.MANAGED_STORABLE?Storage.MANAGED_STORABLE:Storage.STORABLE;
    }
    private static void padding(List<Range> ranges,BigInteger from,BigInteger to){if(to.compareTo(from)>0)ranges.add(new Range(from,to.subtract(from)));}
    private static Layout aggregate(Type type,Map<String,Layout> known){
        Policy policy=policy(type);List<Slot> slots=new ArrayList<>();List<Range> padding=new ArrayList<>();
        BigInteger offset=ZERO,maximum=ONE;Storage storage=Storage.STORABLE;VariantLayout variant=null;
        if(type.kind()==TypeKind.RECORD||type.kind()==TypeKind.TUPLE){
            String kind=type.kind()==TypeKind.RECORD?"RECORD_FIELD":"TUPLE_POSITION";
            for(Component member:type.components()){
                Layout child=sized(known,member.typeId());BigInteger effective=effective(child.alignment(),policy);maximum=maximum.max(effective);storage=combine(storage,child.storage());
                BigInteger start=alignUp(offset,effective);padding(padding,offset,start);slots.add(new Slot(kind,member.id(),child.typeId(),start,child.size(),effective,null));offset=add(start,child.size());
            }
        }else if(type.kind()==TypeKind.UNION){
            for(Component member:type.components()){
                Layout child=sized(known,member.typeId());BigInteger effective=effective(child.alignment(),policy);maximum=maximum.max(effective);storage=combine(storage,child.storage());
                slots.add(new Slot("UNION_MEMBER",member.id(),child.typeId(),ZERO,child.size(),effective,null));offset=offset.max(child.size());
            }
        }else{
            Layout tag=sized(known,type.field("tag_type"));BigInteger tagAlign=effective(tag.alignment(),policy);storage=combine(storage,tag.storage());
            BigInteger payloadAlignment=ONE,payloadExtent=ZERO;for(Component member:type.components())if(member.typeId()!=null){
                Layout child=sized(known,member.typeId());payloadAlignment=payloadAlignment.max(effective(child.alignment(),policy));payloadExtent=payloadExtent.max(child.size());storage=combine(storage,child.storage());
            }
            BigInteger payloadSize=alignUp(payloadExtent,payloadAlignment),payloadOffset=alignUp(tag.size(),payloadAlignment);
            slots.add(new Slot("VARIANT_TAG","tag",tag.typeId(),ZERO,tag.size(),tagAlign,null));padding(padding,tag.size(),payloadOffset);
            for(Component member:type.components())if(member.typeId()!=null){Layout child=sized(known,member.typeId());slots.add(new Slot("VARIANT_PAYLOAD",member.id(),child.typeId(),payloadOffset,child.size(),effective(child.alignment(),policy),member.tag()));}
            padding(padding,add(payloadOffset,payloadExtent),add(payloadOffset,payloadSize));
            variant=new VariantLayout(tag.typeId(),ZERO,payloadOffset,payloadSize);offset=add(payloadOffset,payloadSize);maximum=tagAlign.max(payloadAlignment);
        }
        BigInteger alignment=aggregateAlign(maximum,policy),size=alignUp(offset,alignment);padding(padding,offset,size);
        return new Layout(type.id(),"logical",size,alignment,alignUp(size,alignment),storage,slots,null,variant,padding,null);
    }
    private static void validate(Layout layout){
        if(layout.storage()==Storage.UNSIZED){if(!layout.size().equals(ZERO)||!layout.alignment().equals(ZERO)||!layout.stride().equals(ZERO))throw invalid("Unsized layout has a physical extent");return;}
        u64(layout.size());power(layout.alignment());if(!alignUp(layout.size(),layout.alignment()).equals(layout.stride()))throw invalid("Exact layout stride differs");
        Set<List<String>> ids=new LinkedHashSet<>();for(Slot slot:layout.slots()){
            u64(slot.offset());u64(slot.size());power(slot.alignment());
            if(!ids.add(List.of(slot.kind(),slot.id()))||add(slot.offset(),slot.size()).compareTo(layout.size())>0||slot.offset().remainder(slot.alignment()).signum()!=0)throw invalid("Layout slot duplicates, alignment or extent differ");
        }
        if(layout.repeat()!=null){Repeat r=layout.repeat();if(!layout.slots().isEmpty()||!multiply(r.count(),r.stride()).equals(layout.size()))throw invalid("Repeat extent differs from actual size");}
        if(layout.variant()!=null){VariantLayout v=layout.variant();if(add(v.payloadOffset(),v.payloadSize()).compareTo(layout.size())>0||v.tagOffset().signum()<0||v.tagOffset().compareTo(layout.size())>=0)throw invalid("Variant tag/payload layout differs from extent");}
        BigInteger end=ZERO;for(Range range:layout.padding()){
            if(range.size().signum()<=0||range.offset().compareTo(end)<0||add(range.offset(),range.size()).compareTo(layout.size())>0)throw invalid("Padding intervals are not exact ordered in-bounds regions");end=add(range.offset(),range.size());
        }
    }
    private static void validateExternal(Layout logical,Layout external){
        if(logical.storage()==Storage.SSA_ONLY||logical.storage()!=external.storage())throw new AicException("E_ABI","External layout cannot fabricate ordinary storage eligibility");
        if(logical.slots().size()!=external.slots().size())throw new AicException("E_ABI","External layout omits declared typed components");
        for(int i=0;i<logical.slots().size();i++){
            Slot a=logical.slots().get(i),b=external.slots().get(i);
            if(!a.kind().equals(b.kind())||!a.id().equals(b.id())||!a.typeId().equals(b.typeId())||!Objects.equals(a.activeTag(),b.activeTag()))throw new AicException("E_ABI","External layout changed declared member identity");
        }
        if((logical.repeat()==null)!=(external.repeat()==null)||(logical.variant()==null)!=(external.variant()==null))throw new AicException("E_ABI","External layout changed declared shape");
        if(logical.repeat()!=null){Repeat a=logical.repeat(),b=external.repeat();if(!a.kind().equals(b.kind())||!a.elementType().equals(b.elementType())||!a.count().equals(b.count()))throw new AicException("E_ABI","External layout changed repeat type/count");}
        if(logical.variant()!=null&&!logical.variant().tagType().equals(external.variant().tagType()))throw new AicException("E_ABI","External layout changed variant tag type");
    }
    static BigInteger query(Layouts layouts,String opcode,RecordValue attrs){
        String id=R8TypedCore.text(attrs,"type"),mode=R8TypedCore.text(attrs,"layout_mode");Layout layout=layouts.get(id,mode);Type type=layouts.graph().types().get(id);
        if(layout.storage()==Storage.UNSIZED)throw invalid("Layout query requires sized exact TypeRef");
        return switch(opcode){
            case "layout.size"->layout.size();case "layout.alignment"->layout.alignment();case "layout.stride"->layout.stride();
            case "layout.field_offset"->{
                if(type.kind()!=TypeKind.RECORD&&type.kind()!=TypeKind.TUPLE)throw invalid("Field offset requires exact record field or tuple position");
                String field=R8TypedCore.text(attrs,"field");yield layout.slots().stream().filter(s->s.id().equals(field)).findFirst().orElseThrow(()->invalid("Unresolved layout member identity "+field)).offset();
            }
            case "layout.union_payload_size"->{if(type.kind()!=TypeKind.UNION)throw invalid("Union payload layout requires declared union");yield layout.size();}
            case "layout.variant_tag_offset"->{if(layout.variant()==null)throw invalid("Variant tag layout requires exact variant");yield layout.variant().tagOffset();}
            case "layout.variant_payload_offset"->{
                if(layout.variant()==null)throw invalid("Variant payload layout requires exact variant");RecordValue tag=R8TypedCore.record(attrs.field("tag"));
                String tagType=R8TypedCore.text(tag,"type");if(!tagType.equals(layout.variant().tagType()))throw invalid("Exact layout tag TypeRef differs");
                Type declared=layouts.graph().types().get(tagType);BigInteger value=R8CoreTypes.integerFor(tag.field("value"),declared.width(),declared.signed());
                if(type.components().stream().noneMatch(c->value.equals(c.tag())))throw invalid("Layout query tag not declared");yield layout.variant().payloadOffset();
            }
            default->throw new AicException("E_CAPABILITY_UNSUPPORTED","Unknown exact D07 layout operation");
        };
    }
    private static String dec(BigInteger value){return value.toString();}
    private static Map<String,Object> wire(String module,Layout layout,String typeDigest,Map<String,Object> semantic,Map<String,Object> target,ContentRef contract){
        List<Map<String,Object>> slots=layout.slots().stream().map(s->Json.obj("kind",s.kind(),"id",s.id(),"type_id",s.typeId(),"offset_bytes",dec(s.offset()),
                "size_bytes",dec(s.size()),"alignment_bytes",dec(s.alignment()),"active_tag",R8SemanticValidation.option(s.activeTag()==null?null:dec(s.activeTag())))).toList();
        Repeat r=layout.repeat();Object repeat=r==null?null:Json.obj("kind",r.kind(),"element_type",r.elementType(),"count",dec(r.count()),"stride_bytes",dec(r.stride()));
        VariantLayout v=layout.variant();Object variant=v==null?null:Json.obj("tag_type",v.tagType(),"tag_offset_bytes",dec(v.tagOffset()),"payload_offset_bytes",dec(v.payloadOffset()),"payload_slot_bytes",dec(v.payloadSize()));
        List<Map<String,Object>> padding=layout.padding().stream().map(p->Json.obj("offset_bytes",dec(p.offset()),"size_bytes",dec(p.size()))).toList();
        return Json.obj("schema","AIC.R8.LayoutRecord/1","module_id",module,"type_id",layout.typeId(),"type_decl_sha256",typeDigest,"semantic_profile",semantic,"target_profile",target,
                "layout_mode",layout.mode(),"logical_policy","R8.logical-layout/1","external_abi_plan",R8SemanticValidation.option(layout.externalPlan()==null?null:layout.externalPlan().wire()),
                "size_bytes",dec(layout.size()),"alignment_bytes",dec(layout.alignment()),"stride_bytes",dec(layout.stride()),"storage_eligibility",layout.storage().name(),"slots",slots,
                "repeat",R8SemanticValidation.option(repeat),"variant",R8SemanticValidation.option(variant),"top_level_padding",padding,"representation_contract",contract.wire());
    }
}
