package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8LogicalLayout.*;
import aic.R8TypedCore.*;
import java.math.BigInteger;
import java.util.*;

/** C11: independent physical native declaration and exact typed conversion plan. */
final class R8AbiLayout {
    static final BigInteger ZERO=BigInteger.ZERO,ONE=BigInteger.ONE,EIGHT=BigInteger.valueOf(8),MAX=ONE.shiftLeft(64).subtract(ONE);
    enum Kind { VOID,BOOL,INTEGER,FLOAT,POINTER,VECTOR,ARRAY,STRUCT,UNION }
    /** Declared native representation. No use of Java or host C representation. */
    record Declaration(String identity,Kind kind,BigInteger size,BigInteger alignment,int bits,boolean signed,
                       Declaration element,BigInteger count,List<MemberDeclaration> members,BigInteger pack,
                       BigInteger alignmentOverride,boolean zeroSizeExtension){
        Declaration{nonempty(identity);Objects.requireNonNull(kind);members=List.copyOf(members);}
    }
    /** Normally bitWidth null. Explicit bitfield allocation unit and bit order are native declaration facts. */
    record MemberDeclaration(String id,Declaration type,BigInteger offset,Integer bitLow,Integer bitWidth){
        MemberDeclaration{nonempty(id);Objects.requireNonNull(type);u64(offset);if((bitLow==null)!=(bitWidth==null))throw invalid("Incomplete native bitfield declaration");}
    }
    record Member(String id,NativeType type,BigInteger offset,BigInteger alignment,Integer bitLow,Integer bitWidth){}
    static final class NativeType {
        private final R8Product.Target target;private final Declaration declaration;private final NativeType element;private final List<Member> members;private final ContentRef planEvidence;
        private NativeType(R8Product.Target target,Declaration declaration,NativeType element,List<Member> members,ContentRef planEvidence){this.target=target;this.declaration=declaration;this.element=element;this.members=List.copyOf(members);this.planEvidence=planEvidence;}
        R8Product.Target target(){return target;}String identity(){return declaration.identity();}Kind kind(){return declaration.kind();}
        BigInteger size(){return declaration.size();}BigInteger alignment(){return declaration.alignment();}BigInteger stride(){return alignUp(size(),alignment());}
        int bits(){return declaration.bits();}boolean signed(){return declaration.signed();}NativeType element(){return element;}BigInteger count(){return declaration.count();}
        List<Member> members(){return members;}boolean explicitPacked(){return declaration.pack()!=null;}boolean zeroSizeExtension(){return declaration.zeroSizeExtension();}
        Declaration declaration(){return declaration;}ContentRef planEvidence(){return planEvidence;}
        boolean aggregate(){return Set.of(Kind.ARRAY,Kind.STRUCT,Kind.UNION).contains(kind());}
        Map<String,Object> wire(){
            List<Object> fields=new ArrayList<>();for(Member m:members)fields.add(Json.obj("id",m.id(),"type",m.type().wire(),"offset",m.offset().toString(),"alignment",m.alignment().toString(),"bit_low",m.bitLow(),"bit_width",m.bitWidth()));
            return Json.obj("identity",identity(),"kind",kind().name(),"size",size().toString(),"alignment",alignment().toString(),"bits",Integer.toString(bits()),"signed",signed(),"element",element==null?null:element.wire(),"count",count()==null?null:count().toString(),"members",fields,"pack",declaration.pack()==null?null:declaration.pack().toString(),"align_override",declaration.alignmentOverride()==null?null:declaration.alignmentOverride().toString(),"zero_size_extension",zeroSizeExtension(),"endian","LE","padding_bits",nativePadding(this),"repeat_padding",repeatPadding(this));
        }
    }
    /** Verifies the independent compiler/ABI declaration; all checked sizes and offsets come from it. */
    static NativeType declared(R8Product.Target target,Declaration input,R8SymbolJson.Checkpoint checkpoint){
        Objects.requireNonNull(target);Objects.requireNonNull(input);return checked(target,input,new IdentityHashMap<>(),Collections.newSetFromMap(new IdentityHashMap<>()),checkpoint);
    }
    private static NativeType checked(R8Product.Target target,Declaration d,Map<Declaration,NativeType> known,Set<Declaration> active,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();NativeType previous=known.get(d);if(previous!=null)return previous;if(!active.add(d))throw invalid("Recursive native by-value type declaration");
        u64(d.size());power(d.alignment());if(d.pack()!=null)power(d.pack());if(d.alignmentOverride()!=null)power(d.alignmentOverride());
        NativeType element=d.element()==null?null:checked(target,d.element(),known,active,checkpoint);List<Member> fields=new ArrayList<>();Set<String> ids=new HashSet<>();
        for(MemberDeclaration m:d.members()){
            checkpoint.check();if(!ids.add(m.id()))throw invalid("Duplicate native member identity");NativeType t=checked(target,m.type(),known,active,checkpoint);if(t.kind()==Kind.VOID)throw invalid("Void native member");
            BigInteger effective=d.pack()==null?t.alignment():t.alignment().min(d.pack());fields.add(new Member(m.id(),t,m.offset(),effective,m.bitLow(),m.bitWidth()));
        }
        boolean aggregate=d.kind()==Kind.STRUCT||d.kind()==Kind.UNION;
        if(!aggregate&&(!fields.isEmpty()||d.pack()!=null||d.alignmentOverride()!=null))throw invalid("Native nonaggregate has aggregate layout attributes");
        switch(d.kind()){
            case VOID->{shape(d,ZERO,ONE);primitive(d,element,0,false);}
            case BOOL->{shape(d,ONE,ONE);primitive(d,element,8,false);}
            case POINTER->{shape(d,EIGHT,EIGHT);primitive(d,element,64,false);}
            case INTEGER->{
                if(!Set.of(8,16,32,64,128).contains(d.bits())||d.bits()==128&&(target==R8Product.Target.T_WX||target==R8Product.Target.T_WA))throw invalid("Native integer width outside selected ABI; explicit carrier required");
                BigInteger width=number(d.bits()/8);shape(d,width,width);primitive(d,element,d.bits(),d.signed());
            }
            case FLOAT->{if(!Set.of(32,64).contains(d.bits()))throw invalid("Native extended floating requires explicit bridge");BigInteger width=number(d.bits()/8);shape(d,width,width);primitive(d,element,d.bits(),false);}
            case VECTOR->{
                require(element!=null&&Set.of(Kind.INTEGER,Kind.FLOAT,Kind.BOOL).contains(element.kind())&&d.count()!=null&&d.count().signum()>0&&d.bits()==0&&!d.signed(),"Exact native vector lane shape required");
                BigInteger actual=mul(element.size(),d.count());power(actual);boolean arm=Set.of(R8Product.Target.T_LA,R8Product.Target.T_MA,R8Product.Target.T_WA).contains(target);
                if(target==R8Product.Target.T_LR||arm&&!Set.of(number(8),number(16)).contains(actual)||actual.compareTo(number(16))>0)throw invalid("Native vector shape outside admitted ABI/ISA; explicit carrier required");
                shape(d,actual,actual);if(d.zeroSizeExtension())throw invalid("Native vector is not empty");
            }
            case ARRAY->{require(element!=null&&element.kind()!=Kind.VOID&&d.count()!=null&&d.bits()==0&&!d.signed(),"Exact native fixed array shape required");u64(d.count());if(d.count().signum()==0&&!d.zeroSizeExtension())throw invalid("Native zero-length array requires explicit compiler rule");shape(d,mul(element.stride(),d.count()),element.alignment());}
            case STRUCT,UNION->{require(element==null&&d.count()==null&&d.bits()==0&&!d.signed(),"Unexpected aggregate scalar/element attributes");aggregate(d,fields,checkpoint);}
        }
        NativeType result=new NativeType(target,d,element,fields,null);active.remove(d);known.put(d,result);return result;
    }
    private static void primitive(Declaration d,NativeType element,int bits,boolean signed){require(element==null&&d.count()==null&&d.bits()==bits&&d.signed()==signed&&!d.zeroSizeExtension(),"Native scalar representation differs");}
    private static void shape(Declaration d,BigInteger size,BigInteger alignment){if(!d.size().equals(size)||!d.alignment().equals(alignment))throw invalid("Independent native compiler size/alignment conflicts with ABI: "+d.identity());}
    private static void aggregate(Declaration d,List<Member> fields,R8SymbolJson.Checkpoint checkpoint){
        if(fields.isEmpty()){require(d.zeroSizeExtension()&&d.size().equals(ZERO)&&d.alignment().equals(d.alignmentOverride()==null?ONE:d.alignmentOverride()),"Native empty aggregate needs exact admitted zero-size compiler extension");return;}
        BigInteger end=ZERO,maximum=ONE,bitUnitStart=null,bitUnitExtent=null;int nextBit=0;
        for(Member field:fields){
            checkpoint.check();NativeType t=field.type();BigInteger align=field.alignment();maximum=maximum.max(align);boolean union=d.kind()==Kind.UNION;
            if(field.bitLow()!=null){
                int low=field.bitLow(),width=field.bitWidth();require(t.kind()==Kind.INTEGER&&low>=0&&low<=t.bits()&&width>=0&&width<=t.bits()-low,"Invalid explicit native bitfield range");
                if(union){require(field.offset().equals(ZERO),"Native union bitfield offset differs");end=end.max(t.size());continue;}
                if(width==0){require(low==0&&field.offset().equals(alignUp(end,align)),"Explicit bitfield allocation-unit barrier differs");end=field.offset();bitUnitStart=null;nextBit=0;continue;}
                boolean same=field.offset().equals(bitUnitStart)&&t.size().equals(bitUnitExtent);
                if(same){require(low>=nextBit,"Overlapping native bitfield ranges");}
                else{require(field.offset().equals(alignUp(end,align)),"Explicit native bitfield allocation unit offset differs");bitUnitStart=field.offset();bitUnitExtent=t.size();end=add(field.offset(),t.size());}
                nextBit=low+width;continue;
            }
            bitUnitStart=null;nextBit=0;BigInteger expected=union?ZERO:alignUp(end,align);require(field.offset().equals(expected),"Independent native field offset conflicts: "+field.id());end=union?end.max(t.size()):add(field.offset(),t.size());
        }
        if(d.alignmentOverride()!=null){require(d.alignmentOverride().compareTo(maximum)>=0,"Native aggregate explicit alignment below effective member alignment");maximum=d.alignmentOverride();}
        if(end.signum()==0)require(d.zeroSizeExtension(),"Native zero-size aggregate needs explicit compiler rule");shape(d,alignUp(end,maximum),maximum);
    }
    static BigInteger number(long value){return BigInteger.valueOf(value);}
    static BigInteger u64(BigInteger value){if(value==null||value.signum()<0||value.compareTo(MAX)>0)throw invalid("Native extent outside exact u64 domain");return value;}
    static BigInteger add(BigInteger a,BigInteger b){return u64(a.add(b));}
    static BigInteger mul(BigInteger a,BigInteger b){return u64(a.multiply(b));}
    static BigInteger power(BigInteger value){u64(value);if(value.signum()<=0||value.and(value.subtract(ONE)).signum()!=0)throw invalid("Native alignment must be positive power-of-two");return value;}
    static BigInteger alignUp(BigInteger value,BigInteger alignment){u64(value);power(alignment);return u64(value.add(alignment.subtract(ONE)).divide(alignment).multiply(alignment));}
    static void require(boolean condition,String reason){if(!condition)throw invalid(reason);}
    static void nonempty(String value){if(value==null||value.isBlank())throw invalid("Exact native identity required");}
    static AicException invalid(String reason){return new AicException("E_ABI",reason);}
    enum Conversion { EXACT_BITS,CHECKED_INTEGER,BOOL_01,FLOAT_BITS,RECORD,UNION,VARIANT,REPEAT,
        NATIVE_POINTER,BUFFER_CARRIER,UTF8_CARRIER,DYNAMIC_CARRIER,CALLABLE_BRIDGE,HANDLE_BRIDGE }
    /** Paths are exact native member IDs (and canonical decimal element indices); each child is relative to its parent native selection. */
    record FieldMap(String logicalId,Mapping mapped){FieldMap{nonempty(logicalId);Objects.requireNonNull(mapped);}}
    record Mapping(String logicalTypeId,List<String> nativePath,Conversion conversion,List<FieldMap> children,ContentRef boundaryContract){
        Mapping{nonempty(logicalTypeId);nativePath=List.copyOf(nativePath);Objects.requireNonNull(conversion);children=List.copyOf(children);for(String step:nativePath)nonempty(step);}
    }
    record Binding(String logicalTypeId,Declaration nativeDeclaration,Mapping mapping,ContentRef declarationRef,ContentRef compilerIdentityRef,ContentRef conversionRef){
        Binding{nonempty(logicalTypeId);Objects.requireNonNull(nativeDeclaration);Objects.requireNonNull(mapping);present(declarationRef);present(compilerIdentityRef);present(conversionRef);}
    }
    /** Actual owner-approved native declaration/compiler/mapping resolver. It checks source identity,
     * bridge policy, active cases, signed conversions, region/ownership/borrow and lifetime/copy rules.
     * No supplied address or self-declared conversion ref constitutes authority. */
    interface BindingAuthority {
        void verify(Graph graph,Type type,Layout logical,NativeType nativeType,Binding binding);
    }
    private record Selection(NativeType type,BigInteger offset,BigInteger alignment,Integer bitLow,Integer bitWidth){}
    record RepeatStep(BigInteger count,BigInteger logicalStride,BigInteger nativeStride){Map<String,Object> wire(){return Json.obj("count",count.toString(),"logical_stride",logicalStride.toString(),"native_stride",nativeStride.toString());}}
    record ActiveCase(List<String> aggregatePath,String memberId,BigInteger tag,ContentRef caseContract){ActiveCase{aggregatePath=List.copyOf(aggregatePath);}Map<String,Object> wire(){return Json.obj("aggregate_path",aggregatePath,"member_id",memberId,"tag",tag==null?null:tag.toString(),"contract_ref",caseContract.wire());}}
    record ConversionStep(List<String> logicalPath,String logicalTypeId,BigInteger logicalOffset,BigInteger logicalExtent,List<String> nativePath,BigInteger nativeBitOffset,BigInteger nativeBitWidth,Conversion conversion,boolean semanticOnly,List<RepeatStep> repeats,List<ActiveCase> activeCases,ContentRef contract){
        ConversionStep{logicalPath=List.copyOf(logicalPath);nativePath=List.copyOf(nativePath);repeats=List.copyOf(repeats);activeCases=List.copyOf(activeCases);}
        Map<String,Object> wire(){return Json.obj("logical_path",logicalPath,"logical_type_id",logicalTypeId,"logical_offset",logicalOffset.toString(),"logical_extent",logicalExtent.toString(),"native_path",nativePath,"native_bit_offset",nativeBitOffset.toString(),"native_bit_width",nativeBitWidth.toString(),"conversion",conversion.name(),"semantic_only",semanticOnly,"repeats",repeats.stream().map(RepeatStep::wire).toList(),"active_cases",activeCases.stream().map(ActiveCase::wire).toList(),"contract_ref",contract==null?null:contract.wire());}
    }
    record Plan(Graph graph,Type logicalType,Layout logical,NativeType nativeType,Binding binding,List<ConversionStep> steps,ContentRef evidence){
        Plan{steps=List.copyOf(steps);Objects.requireNonNull(graph);Objects.requireNonNull(logicalType);Objects.requireNonNull(logical);Objects.requireNonNull(nativeType);Objects.requireNonNull(binding);present(evidence);require(evidence.equals(nativeType.planEvidence()),"Native layout plan lacks privately issued exact shape evidence");}
    }
    /** Maintains one independently admitted explicit layout per type for layout.* extern_abi.
     * A different native ABI carrier for the same logical type remains a distinct call plan. */
    static final class Resolver implements R8LogicalLayout.ExternalResolver {
        private final R8EvidenceStore store;private final BindingAuthority authority;private final R8Budget.Profile profile;private final String prefix;
        private final Map<String,Binding> bindings;private final Map<String,Plan> plans=new LinkedHashMap<>();
        Resolver(R8EvidenceStore store,BindingAuthority authority,R8Budget.Profile profile,String prefix,List<Binding> input){
            this.store=Objects.requireNonNull(store);this.authority=Objects.requireNonNull(authority);this.profile=Objects.requireNonNull(profile);nonempty(prefix);this.prefix=prefix;
            Map<String,Binding> known=new LinkedHashMap<>();for(Binding binding:input)if(known.putIfAbsent(binding.logicalTypeId(),binding)!=null)throw invalid("Ambiguous selected external layout TypeId");bindings=Map.copyOf(known);
        }
        Plan admitted(Graph graph,Type type,Layout logical,R8SymbolJson.Checkpoint checkpoint){
            Plan prior=plans.get(type.id());if(prior!=null){if(prior.graph()!=graph||!prior.logical().equals(logical))throw invalid("External layout plan belongs to another actual typed graph");return prior;}
            Binding selected=bindings.get(type.id());if(selected==null)throw unavailable("Exact selected native layout conversion unavailable: "+type.id());
            Plan plan=admit(graph,type,logical,selected,store,authority,profile,prefix+"-"+plans.size(),checkpoint);plans.put(type.id(),plan);return plan;
        }
        @Override public Layout resolve(Graph graph,Type type,Layout internal,R8SymbolJson.Checkpoint checkpoint){return externalLayout(admitted(graph,type,internal,checkpoint),checkpoint);}
    }
    /** Also used for call-specific native carriers that need not have the shape of an extern_abi layout query. */
    static Plan admit(Graph graph,Type type,Layout logical,Binding binding,R8EvidenceStore store,BindingAuthority authority,R8Budget.Profile profile,String prefix,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();Objects.requireNonNull(authority);Objects.requireNonNull(store);
        require(graph.type(type.id())==type&&logical.typeId().equals(type.id())&&"logical".equals(logical.mode())&&binding.logicalTypeId().equals(type.id())&&binding.mapping().logicalTypeId().equals(type.id()),"Exact actual logical TypeRef/layout binding differs");
        store.verifyPresent(binding.declarationRef());store.verifyPresent(binding.compilerIdentityRef());store.verifyPresent(binding.conversionRef());
        NativeType nativeType=declared(graph.target(),binding.nativeDeclaration(),checkpoint);require(binding.mapping().nativePath().isEmpty(),"Root external conversion must bind exact full native carrier");
        verifyMapping(graph,type,nativeType,binding.mapping(),store,checkpoint);authority.verify(graph,type,logical,nativeType,binding);
        List<Object> refs=new ArrayList<>();for(String asset:List.of("DP09_FinalABIClassification.jsonl","DP09_FinalABITypeMatrix.jsonl")){
            String id=asset.contains("Classification")?"DP09-ABI-"+graph.target().id:graph.target().id+"/"+type.kind().wire();
            refs.add(store.putBytes(prefix+"-contract-"+refs.size(),"application/json",R8Product.current().exactRowAsset(asset,"id",id)).wire());
        }
        R8LogicalLayout.Layouts logicalLayouts=R8LogicalLayout.compute(graph,null,checkpoint);require(logicalLayouts.get(type.id()).equals(logical),"Logical layout producer differs from independently checked layout");List<ConversionStep> steps=new ArrayList<>();collect(graph,type,nativeType,binding.mapping(),logicalLayouts,ZERO,ZERO,List.of(),List.of(),List.of(),List.of(),steps,checkpoint);
        Map<String,Object> report=Json.obj("kind","NativeAbiLayout","module_id",graph.moduleId(),"logical_type_id",type.id(),"logical_extent",logical.size().toString(),"logical_alignment",logical.alignment().toString(),"abi_profile","DP09-ABI-"+graph.target().id,"native",nativeType.wire(),"conversion",mappingWire(binding.mapping()),"value_moves",steps.stream().map(ConversionStep::wire).toList(),"padding_policy","INITIALIZE_OWNED_NATIVE_PADDING_ZERO_AND_IGNORE_FOREIGN_PADDING_ON_IMPORT","native_declaration_ref",binding.declarationRef().wire(),"native_compiler_identity_ref",binding.compilerIdentityRef().wire(),"conversion_contract_ref",binding.conversionRef().wire(),"source_refs",refs);
        ContentRef ref=store.putBytes(prefix+"-native-layout-plan","application/json",Json.canonicalBytes(report,profile.cap("per_file_bytes"),Math.toIntExact(profile.cap("parse_depth")),checkpoint::check));
        NativeType admitted=new NativeType(nativeType.target(),nativeType.declaration(),nativeType.element(),nativeType.members(),ref);return new Plan(graph,type,logical,admitted,binding,steps,ref);
    }
    private static Map<String,Object> mappingWire(Mapping map){List<Object> children=new ArrayList<>();for(FieldMap child:map.children())children.add(Json.obj("logical_id",child.logicalId(),"mapped",mappingWire(child.mapped())));return Json.obj("logical_type_id",map.logicalTypeId(),"native_path",map.nativePath(),"conversion",map.conversion().name(),"children",children,"boundary_contract",map.boundaryContract()==null?null:map.boundaryContract().wire());}
    private static Map<String,Mapping> childMap(Mapping mapping){Map<String,Mapping> out=new LinkedHashMap<>();for(FieldMap child:mapping.children())if(out.putIfAbsent(child.logicalId(),child.mapped())!=null)throw invalid("Duplicate logical field mapping");return out;}
    private static Selection select(NativeType root,List<String> path){
        NativeType current=root;BigInteger offset=ZERO,alignment=root.alignment();Integer bitLow=null,bitWidth=null;
        for(String step:path){
            if(bitLow!=null)throw invalid("Cannot select nested member of native bitfield");
            if(current.kind()==Kind.STRUCT||current.kind()==Kind.UNION){Member member=current.members().stream().filter(m->m.id().equals(step)).findFirst().orElseThrow(()->invalid("Unknown native member: "+step));offset=add(offset,member.offset());alignment=alignment.min(member.alignment());current=member.type();bitLow=member.bitLow();bitWidth=member.bitWidth();}
            else if(current.kind()==Kind.ARRAY||current.kind()==Kind.VECTOR){if(!step.matches("0|[1-9][0-9]*"))throw invalid("Exact native element index required");BigInteger index=u64(new BigInteger(step));require(index.compareTo(current.count())<0,"Native element index outside extent");offset=add(offset,mul(index,current.element().stride()));current=current.element();alignment=alignment.min(current.alignment());}
            else throw invalid("Native scalar has no nested path");
        }
        return new Selection(current,offset,alignment,bitLow,bitWidth);
    }
    private static void proof(Mapping mapping,R8EvidenceStore store){if(mapping.boundaryContract()==null)throw unavailable("Explicit mapped native conversion/ownership/active-case evidence unavailable");store.verifyPresent(mapping.boundaryContract());}
    private static void noChildren(Mapping mapping){require(mapping.children().isEmpty(),"Native scalar mapping has nested field mappings");}
    private static void verifyMapping(Graph graph,Type type,NativeType nativeRoot,Mapping mapping,R8EvidenceStore store,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();require(type.id().equals(mapping.logicalTypeId()),"Exact logical field TypeRef mismatch");Selection selected=select(nativeRoot,mapping.nativePath());NativeType nativeType=selected.type();Map<String,Mapping> children=childMap(mapping);
        switch(type.kind()){
            case VOID->{require(nativeType.kind()==Kind.VOID&&mapping.conversion()==Conversion.EXACT_BITS,"Void ABI result differs");noChildren(mapping);}
            case BOOL->{require(mapping.conversion()==Conversion.BOOL_01&&(nativeType.kind()==Kind.BOOL||nativeType.kind()==Kind.INTEGER),"Explicit native bool representation required");noChildren(mapping);}
            case INT->{
                require(nativeType.kind()==Kind.INTEGER&&Set.of(Conversion.EXACT_BITS,Conversion.CHECKED_INTEGER).contains(mapping.conversion()),"Integer ABI conversion requires explicit native width/signedness");
                int width=selected.bitWidth()==null?nativeType.bits():selected.bitWidth();if(mapping.conversion()==Conversion.EXACT_BITS)require(width==type.width()&&nativeType.signed()==type.signed(),"Exact integer width/signedness differs");else proof(mapping,store);noChildren(mapping);
            }
            case FLOAT->{require(nativeType.kind()==Kind.FLOAT&&nativeType.bits()==type.width()&&mapping.conversion()==Conversion.FLOAT_BITS,"Exact f32/f64 native representation required");noChildren(mapping);}
            case REFERENCE,RAW_PTR->{require(nativeType.kind()==Kind.POINTER&&mapping.conversion()==Conversion.NATIVE_POINTER,"Explicit native pointer region translation required");proof(mapping,store);noChildren(mapping);}
            case FUNCTION_REF->{require(nativeType.kind()==Kind.POINTER&&mapping.conversion()==Conversion.CALLABLE_BRIDGE,"Explicit pinned native callable bridge required");proof(mapping,store);noChildren(mapping);}
            case BYTES,STRING,DYNAMIC_ARRAY->{Conversion expected=type.kind()==TypeKind.BYTES?Conversion.BUFFER_CARRIER:type.kind()==TypeKind.STRING?Conversion.UTF8_CARRIER:Conversion.DYNAMIC_CARRIER;require(mapping.conversion()==expected&&(nativeType.aggregate()||nativeType.kind()==Kind.POINTER),"Explicit buffer/lifetime carrier required");proof(mapping,store);noChildren(mapping);}
            case TASK,THREAD,CAPABILITY_HANDLE->{require(!(type.kind()==TypeKind.CAPABILITY_HANDLE&&"CLEANUP_ENTRY".equals(type.field("kind_id")))&&mapping.conversion()==Conversion.HANDLE_BRIDGE&&Set.of(Kind.POINTER,Kind.INTEGER).contains(nativeType.kind()),"Protected handle requires explicitly adopted native bridge");proof(mapping,store);noChildren(mapping);}
            case EFFECT_TOKEN->throw invalid("Internal effect token cannot be native data");
            case ARRAY,VECTOR->{
                require(mapping.conversion()==Conversion.REPEAT,"Explicit repeated native conversion required");Type lane=graph.type(type.elementTypeId());BigInteger count=numberFromType(type);
                if(nativeType.kind()==Kind.ARRAY||nativeType.kind()==Kind.VECTOR){require(nativeType.count().equals(count)&&children.keySet().equals(Set.of("$element")),"Native repeated shape/count differs");verifyMapping(graph,lane,nativeType.element(),children.get("$element"),store,checkpoint);}
                else{require(nativeType.kind()==Kind.STRUCT&&count.equals(number(children.size())),"Explicit vector/array record carrier lacks element mapping");for(int i=0;i<children.size();i++){Mapping child=children.get(Integer.toString(i));require(child!=null,"Missing exact repeated logical index");verifyMapping(graph,lane,nativeType,child,store,checkpoint);}nonoverlap(children.values(),nativeType);coverage(nativeType,children.values().stream().map(Mapping::nativePath).toList(),checkpoint);}
            }
            case RECORD,TUPLE,UNION,VARIANT->{
                boolean union=type.kind()==TypeKind.UNION,variant=type.kind()==TypeKind.VARIANT;Conversion required=union?Conversion.UNION:variant?Conversion.VARIANT:Conversion.RECORD;
                require(mapping.conversion()==required&&(nativeType.kind()==Kind.STRUCT||nativeType.kind()==Kind.UNION),"Explicit matching aggregate carrier required");
                Set<String> logicalIds=new LinkedHashSet<>();if(variant){logicalIds.add("tag");Mapping tag=children.get("tag");require(tag!=null,"Native variant lacks exact discriminant map");verifyMapping(graph,graph.type(type.field("tag_type")),nativeType,tag,store,checkpoint);}
                for(Component component:type.components())if(component.typeId()!=null){logicalIds.add(component.id());Mapping child=children.get(component.id());require(child!=null,"Missing logical component mapping: "+component.id());verifyMapping(graph,graph.type(component.typeId()),nativeType,child,store,checkpoint);}
                require(children.keySet().equals(logicalIds),"Native aggregate mapping has missing or extra logical members");if(union||variant)proof(mapping,store);else {require(nativeType.kind()==Kind.STRUCT,"Logical record/tuple requires independently addressable native struct fields");nonoverlap(children.values(),nativeType);coverage(nativeType,children.values().stream().map(Mapping::nativePath).toList(),checkpoint);}
                if(variant){Selection tag=select(nativeType,children.get("tag").nativePath());for(String id:logicalIds)if(!id.equals("tag"))require(!overlap(tag,select(nativeType,children.get(id).nativePath())),"Native discriminant overlaps payload");}
            }
        }
    }
    private static <T> List<T> append(List<T> values,T item){List<T> result=new ArrayList<>(values);result.add(item);return List.copyOf(result);}
    private static <T> List<T> concat(List<T> prefix,List<T> suffix){List<T> result=new ArrayList<>(prefix);result.addAll(suffix);return List.copyOf(result);}
    private static void collect(Graph graph,Type type,NativeType nativeRoot,Mapping mapping,R8LogicalLayout.Layouts logicalLayouts,
                                BigInteger logicalOffset,BigInteger nativeBase,List<String> logicalPath,List<String> nativePrefix,
                                List<RepeatStep> repeats,List<ActiveCase> active,List<ConversionStep> out,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();Selection selected=select(nativeRoot,mapping.nativePath());NativeType nativeType=selected.type();BigInteger nativeOffset=add(nativeBase,selected.offset());List<String> nativePath=concat(nativePrefix,mapping.nativePath());Layout layout=logicalLayouts.get(type.id());
        Map<String,Mapping> children=childMap(mapping);
        if(type.kind()==TypeKind.ARRAY||type.kind()==TypeKind.VECTOR){
            Type element=graph.type(type.elementTypeId());BigInteger count=numberFromType(type),logicalStride=layout.repeat().stride();
            if(nativeType.kind()==Kind.ARRAY||nativeType.kind()==Kind.VECTOR){
                List<RepeatStep> next=append(repeats,new RepeatStep(count,logicalStride,nativeType.element().stride()));
                collect(graph,element,nativeType.element(),children.get("$element"),logicalLayouts,logicalOffset,nativeOffset,append(logicalPath,"$element"),append(nativePath,"$element"),next,active,out,checkpoint);
            }else for(int i=0;i<children.size();i++)collect(graph,element,nativeType,children.get(Integer.toString(i)),logicalLayouts,add(logicalOffset,mul(number(i),logicalStride)),nativeOffset,append(logicalPath,Integer.toString(i)),nativePath,repeats,active,out,checkpoint);
            return;
        }
        if(Set.of(TypeKind.RECORD,TypeKind.TUPLE,TypeKind.UNION,TypeKind.VARIANT).contains(type.kind())){
            for(Slot slot:layout.slots()){
                checkpoint.check();List<ActiveCase> cases=active;
                if(slot.kind().equals("UNION_MEMBER")||slot.kind().equals("VARIANT_PAYLOAD"))cases=append(active,new ActiveCase(logicalPath,slot.id(),slot.activeTag(),mapping.boundaryContract()));
                collect(graph,graph.type(slot.typeId()),nativeType,children.get(slot.id()),logicalLayouts,add(logicalOffset,slot.offset()),nativeOffset,append(logicalPath,slot.id()),nativePath,repeats,cases,out,checkpoint);
            }
            return;
        }
        if(type.kind()==TypeKind.VOID)return;
        boolean semanticOnly=Set.of(Conversion.NATIVE_POINTER,Conversion.BUFFER_CARRIER,Conversion.UTF8_CARRIER,Conversion.DYNAMIC_CARRIER,Conversion.CALLABLE_BRIDGE,Conversion.HANDLE_BRIDGE).contains(mapping.conversion());
        BigInteger bitOffset=nativeOffset.multiply(EIGHT).add(number(selected.bitLow()==null?0:selected.bitLow())),width=selected.bitWidth()==null?nativeType.size().multiply(EIGHT):number(selected.bitWidth());
        out.add(new ConversionStep(logicalPath,type.id(),logicalOffset,layout.size(),nativePath,bitOffset,width,mapping.conversion(),semanticOnly,repeats,active,mapping.boundaryContract()));
    }
    /** Exact unconditional native padding; alternative-dependent inactive storage is initialized by carrier policy. */
    private record BitInterval(BigInteger from,BigInteger to){}
    private static List<Map<String,Object>> nativePadding(NativeType type){
        if(type.kind()!=Kind.STRUCT&&type.kind()!=Kind.UNION)return List.of();List<BitInterval> intervals=new ArrayList<>();
        for(Member field:type.members()){BigInteger start=field.offset().multiply(EIGHT).add(number(field.bitLow()==null?0:field.bitLow()));BigInteger width=field.bitWidth()==null?field.type().size().multiply(EIGHT):number(field.bitWidth());if(width.signum()>0)intervals.add(new BitInterval(start,start.add(width)));}
        intervals.sort(Comparator.comparing(BitInterval::from));List<Map<String,Object>> padding=new ArrayList<>();BigInteger cursor=ZERO;
        for(BitInterval value:intervals){if(value.from().compareTo(cursor)>0)padding.add(Json.obj("bit_offset",cursor.toString(),"bit_width",value.from().subtract(cursor).toString()));cursor=cursor.max(value.to());}
        BigInteger end=type.size().multiply(EIGHT);if(cursor.compareTo(end)<0)padding.add(Json.obj("bit_offset",cursor.toString(),"bit_width",end.subtract(cursor).toString()));return List.copyOf(padding);
    }
    private static Map<String,Object> repeatPadding(NativeType type){
        if(type.kind()!=Kind.ARRAY&&type.kind()!=Kind.VECTOR)return null;BigInteger size=type.element().size(),stride=type.element().stride();
        if(size.equals(stride))return null;return Json.obj("count",type.count().toString(),"stride_bytes",stride.toString(),"padding_offset_bytes",size.toString(),"padding_size_bytes",stride.subtract(size).toString());
    }
    /** Every independent value-bearing native member must be represented by an explicit logical map.
     * Inactive alternatives and protected carrier translations have their separate exact contracts. */
    private static void coverage(NativeType nativeType,List<List<String>> paths,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();if(paths.stream().anyMatch(List::isEmpty)||nativeType.size().signum()==0)return;
        if(nativeType.kind()==Kind.STRUCT){
            for(Member member:nativeType.members()){
                if(member.type().size().signum()==0||Integer.valueOf(0).equals(member.bitWidth()))continue;
                List<List<String>> child=paths.stream().filter(p->!p.isEmpty()&&p.get(0).equals(member.id())).map(p->List.copyOf(p.subList(1,p.size()))).toList();
                require(!child.isEmpty(),"Missing explicit native value-field map: "+member.id());if(member.bitWidth()!=null)require(child.stream().anyMatch(List::isEmpty),"Native bitfield cannot partially map nested fields");else coverage(member.type(),child,checkpoint);
            }
        }else if(nativeType.kind()==Kind.ARRAY||nativeType.kind()==Kind.VECTOR){
            Map<String,List<List<String>>> children=new HashMap<>();for(List<String> path:paths)if(!path.isEmpty())children.computeIfAbsent(path.get(0),k->new ArrayList<>()).add(List.copyOf(path.subList(1,path.size())));
            require(number(children.size()).equals(nativeType.count()),"Native repeat has unmapped value elements");for(List<List<String>> child:children.values())coverage(nativeType.element(),child,checkpoint);
        }else throw invalid("Explicit native value mapping does not cover selected carrier");
    }
    private static BigInteger numberFromType(Type type){return u64(new BigInteger(type.field(type.kind()==TypeKind.VECTOR?"lane_count":"length")));}
    private static BigInteger bitStart(Selection s){return s.offset().multiply(EIGHT).add(number(s.bitLow()==null?0:s.bitLow()));}
    private static BigInteger bitEnd(Selection s){return bitStart(s).add(s.bitWidth()==null?s.type().size().multiply(EIGHT):number(s.bitWidth()));}
    private static boolean overlap(Selection a,Selection b){return bitStart(a).compareTo(bitEnd(a))<0&&bitStart(b).compareTo(bitEnd(b))<0&&bitStart(a).compareTo(bitEnd(b))<0&&bitStart(b).compareTo(bitEnd(a))<0;}
    private static void nonoverlap(Collection<Mapping> mappings,NativeType nativeType){List<Selection> used=new ArrayList<>();for(Mapping mapping:mappings){Selection x=select(nativeType,mapping.nativePath());if(bitStart(x).compareTo(bitEnd(x))<0)used.add(x);}used.sort(Comparator.comparing(R8AbiLayout::bitStart));BigInteger end=ZERO;for(Selection x:used){require(bitStart(x).compareTo(end)>=0,"Distinct logical members overlap native value bits");end=bitEnd(x);}}
    private static Layout externalLayout(Plan plan,R8SymbolJson.Checkpoint checkpoint){
        Layout internal=plan.logical();NativeType nativeType=plan.nativeType();Mapping map=plan.binding().mapping();Map<String,Mapping> children=childMap(map);List<Slot> slots=new ArrayList<>();Repeat repeat=null;VariantLayout variant=null;
        if(internal.storage()==Storage.UNSIZED||internal.storage()==Storage.SSA_ONLY)throw invalid("Logical extern_abi query has no eligible storage layout");
        for(Slot slot:internal.slots()){
            checkpoint.check();Mapping mapped=children.get(slot.id());require(mapped!=null,"External layout query lacks exact logical member mapping");Selection s=select(nativeType,mapped.nativePath());
            require(s.bitLow()==null,"Native bitfield has no ordinary typed byte-offset projection; use explicit conversion plan");
            slots.add(new Slot(slot.kind(),slot.id(),slot.typeId(),s.offset(),s.type().size(),s.alignment(),slot.activeTag()));
        }
        if(internal.repeat()!=null){
            BigInteger stride;
            if(nativeType.kind()==Kind.ARRAY||nativeType.kind()==Kind.VECTOR)stride=nativeType.element().stride();
            else{
                require(!children.isEmpty(),"External repeat cannot infer empty native carrier stride");Selection first=select(nativeType,children.get("0").nativePath());stride=first.type().stride();
                for(int i=0;i<children.size();i++){Selection lane=select(nativeType,children.get(Integer.toString(i)).nativePath());require(lane.bitLow()==null&&lane.offset().equals(mul(number(i),stride))&&lane.type().size().equals(first.type().size()),"Explicit aggregate carrier lacks uniform native repeat stride");}
            }
            require(mul(internal.repeat().count(),stride).equals(nativeType.size()),"Native carrier extent differs from logical repeat projection");repeat=new Repeat(internal.repeat().kind(),internal.repeat().elementType(),internal.repeat().count(),stride);
        }
        if(internal.variant()!=null){
            Selection tag=select(nativeType,children.get("tag").nativePath());List<Selection> payload=new ArrayList<>();List<List<String>> payloadPaths=new ArrayList<>();
            for(var entry:children.entrySet())if(!entry.getKey().equals("tag")){payload.add(select(nativeType,entry.getValue().nativePath()));payloadPaths.add(entry.getValue().nativePath());}
            BigInteger payloadStart=tag.offset().add(tag.type().size()),payloadSize=ZERO;
            if(!payload.isEmpty()){
                payloadStart=payload.get(0).offset();BigInteger maxAlign=ONE;for(Selection alternative:payload){require(alternative.offset().equals(payloadStart),"Explicit variant carrier has no single payload offset");payloadSize=payloadSize.max(alternative.type().size());maxAlign=maxAlign.max(alternative.alignment());}
                List<String> common=new ArrayList<>(payloadPaths.get(0));for(List<String> path:payloadPaths){while(common.size()>path.size())common.remove(common.size()-1);while(!path.subList(0,common.size()).equals(common))common.remove(common.size()-1);}
                if(!common.isEmpty()){Selection selected=select(nativeType,common);if(selected.type().kind()==Kind.UNION&&selected.offset().equals(payloadStart))payloadSize=selected.type().size();else payloadSize=alignUp(payloadSize,maxAlign);}
                else payloadSize=alignUp(payloadSize,maxAlign);
            }
            require(add(payloadStart,payloadSize).compareTo(nativeType.size())<=0,"Exact native variant payload extent differs");variant=new VariantLayout(internal.variant().tagType(),tag.offset(),payloadStart,payloadSize);
        }
        List<Range> padding=new ArrayList<>();if(nativeType.kind()==Kind.STRUCT||nativeType.kind()==Kind.UNION){
            List<Member> ordered=new ArrayList<>(nativeType.members());ordered.sort(Comparator.comparing(Member::offset));BigInteger cursor=ZERO;
            for(Member member:ordered){if(member.offset().compareTo(cursor)>0)padding.add(new Range(cursor,member.offset().subtract(cursor)));cursor=cursor.max(add(member.offset(),member.type().size()));}
            if(nativeType.size().compareTo(cursor)>0)padding.add(new Range(cursor,nativeType.size().subtract(cursor)));
        }
        return new Layout(plan.logicalType().id(),"extern_abi",nativeType.size(),nativeType.alignment(),nativeType.stride(),internal.storage(),slots,repeat,variant,padding,plan.evidence());
    }
    private static void present(ContentRef ref){if(ref==null||!ref.present())throw unavailable("Actual native layout evidence unavailable");}
    private static AicException unavailable(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
