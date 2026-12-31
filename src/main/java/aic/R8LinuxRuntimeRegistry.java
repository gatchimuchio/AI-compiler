package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeSidecars.RecordImage;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Protected immutable startup registry reconstructed from the retained, accepted module population.
 * All variable-size byte and component rows occupy an actually charged native backing. */
final class R8LinuxRuntimeRegistry {
    private record Slice(long id,long generation,String kind,long count,long offset,byte[] bytes){}
    private final Binding binding;
    private final R8GuardSupervisor supervisor;
    private final R8NativeBootstrapHeap heap;
    private final Map<String,List<RecordImage>> rows=new LinkedHashMap<>();
    private final List<Slice> slices=new ArrayList<>();
    private final ByteArrayOutputStream bytes=new ByteArrayOutputStream();
    private final Set<Long> identities=new HashSet<>();
    private final Set<Long> registeredTypes=new HashSet<>();
    private final Map<List<Object>,Long> names=new LinkedHashMap<>();
    private final Map<Long,List<RecordImage>> components=new LinkedHashMap<>();
    private long layoutProfile;
    private Region backing;
    R8LinuxRuntimeRegistry(Binding binding,R8GuardSupervisor supervisor,R8NativeBootstrapHeap heap){
        this.binding=binding;this.supervisor=supervisor;this.heap=heap;
        R8NativeSidecars.geometries().stream().filter(g->g.tableOrdinal()!=null).sorted(Comparator.comparingInt(R8NativeSidecars.Geometry::tableOrdinal)).forEach(g->rows.put(g.id(),new ArrayList<>()));
    }
    long id(){long value=heap.allocateIdentity();require(identities.add(value),"Duplicate protected startup identity");return value;}
    Set<Long> identities(){return Set.copyOf(identities);}
    Map<String,List<RecordImage>> rows(){Map<String,List<RecordImage>> result=new LinkedHashMap<>();rows.forEach((kind,values)->result.put(kind,values.stream().sorted(Comparator.comparing(r->r.word(r.geometry().fields().get(0).name()))).toList()));return Map.copyOf(result);}
    Region backing(){return backing;}
    byte[] backingBytes(){return bytes.toByteArray();}
    List<RecordImage> componentRows(long slice){return components.getOrDefault(slice,List.of());}
    RecordImage add(String kind,long... fields){BigInteger[] words=Arrays.stream(fields).mapToObj(BigInteger::valueOf).toArray(BigInteger[]::new);return add(kind,words);}
    RecordImage add(String kind,BigInteger... words){RecordImage row=image(kind,words);List<RecordImage> table=rows.get(kind);require(table!=null,"Actual non-table startup row");table.add(row);return row;}
    static RecordImage image(String kind,BigInteger... words){var geometry=R8NativeSidecars.geometry(kind);require(geometry.fields().size()==words.length,"Actual startup row geometry differs: "+kind);Map<String,BigInteger> values=new LinkedHashMap<>();for(int i=0;i<words.length;i++)values.put(geometry.fields().get(i).name(),words[i]);return new RecordImage(geometry,values);}
    static BigInteger n(long value){return BigInteger.valueOf(value);}
    static BigInteger u(long bits){return new BigInteger(Long.toUnsignedString(bits));}
    static long code(String domain,String value){return R8NativeSidecars.enumCode(domain,value);}
    long slice(String kind,long count,byte[] exact){
        require(count>=0&&exact.length==Math.multiplyExact(count,R8NativeSidecars.sliceStride(kind)),"Actual startup slice extent differs");
        long id=id(),generation=id();while(bytes.size()%8!=0)bytes.write(0);int offset=bytes.size();bytes.writeBytes(exact);
        require(bytes.size()<=binding.grant().profile().cap("native_heap"),"Actual immutable registry exceeds native heap bound");
        slices.add(new Slice(id,generation,kind,count,offset,exact.clone()));return id;
    }
    long name(String namespace,long module,long function,long block,long parent,String exact){
        List<Object> key=List.of(namespace,module,function,block,parent,exact);Long prior=names.get(key);if(prior!=null)return prior;
        byte[] ascii=exact.getBytes(StandardCharsets.US_ASCII);require(ascii.length>0&&exact.equals(new String(ascii,StandardCharsets.US_ASCII)),"Actual identity is not exact ASCII");
        long identity=id(),data=slice("BYTE",ascii.length,ascii);add("IdentityRecord",identity,code("ENUM_ID_NAMESPACE",namespace),module,function,block,parent,data,ascii.length);names.put(key,identity);return identity;
    }
    long profile(String name,String version,String sha256){
        long identity=name("PROFILE",0,0,0,0,name),profile=id();byte[] exact=version.getBytes(StandardCharsets.US_ASCII);long versionSlice=slice("BYTE",exact.length,exact);ByteBuffer sha=ByteBuffer.wrap(HexFormat.of().parseHex(sha256)).order(ByteOrder.LITTLE_ENDIAN);
        add("ProfileRecord",n(profile),n(identity),n(versionSlice),u(sha.getLong()),u(sha.getLong()),u(sha.getLong()),u(sha.getLong()));return profile;
    }
    private static Ref ref(Object raw){var r=R8EvidenceStore.ContentRef.read(raw);require(r.present(),"Actual retained source missing");return new Ref(r.artifactId(),r.sha256(),r.sizeBytes(),r.mediaType(),r.location());}
    void readTypes(R8NativeStartupSources.Retained source,R8SymbolJson.Checkpoint check){
        byte[] layoutContract=R8Product.current().asset("DP07_FinalLayoutKinds.jsonl");
        layoutProfile=profile("R8.logical-layout/1","1",Archive.sha256(layoutContract));
        for(var module:source.modules()){
            check.check();Map<String,Object> typed=supervisor.readNativeAdmissionContent(module.inputs().get("typed_ir_ref"));
            require("AIC.R8.TypedIR/1".equals(typed.get("schema")),"Actual accepted TypedIR source unavailable");
            byte[] canonical=supervisor.readNativeAdmissionBytes(ref(typed.get("canonical_source")));var limits=R8SymbolCodec.Limits.from(binding.grant().profile());
            var decoded=R8SymbolCodec.decode(R8SymbolJson.parse(canonical,limits.perFileBytes(),limits.parseDepth(),check),R8Product.Format.CANONICAL,Json.text(typed.get("semantic_version")),limits,check);
            var graph=R8TypedCore.build(decoded,binding.grant().target(),check);require(graph.moduleId().equals(module.module().moduleId()),"Actual selected graph module differs");
            var layouts=R8LogicalLayout.compute(graph,null,check);
            Map<String,Object> registry=supervisor.readNativeAdmissionContent(module.inputs().get("native_registry_ref"));require("NATIVE_COMPILED_IDENTITY_REGISTRY".equals(registry.get("kind"))&&registry.get("typed_ir_ref").equals(typedRef(module).wire()),"Actual compiled native type registry differs");
            Map<String,Object> protectedPopulation=supervisor.readNativeAdmissionContent(ref(registry.get("resolved_protected_population_ref")));require("NATIVE_RESOLVED_PROTECTED_IDENTITY_POPULATION".equals(protectedPopulation.get("kind"))&&source.graph().equals(ref(protectedPopulation.get("resolved_graph_ref"))),"Actual linked type population differs");
            List<Map<String,Object>> projections=Json.array(protectedPopulation.get("module_projections")).stream().map(Json::object).filter(p->module.module().wire().equals(p.get("module"))).toList();
            require(projections.size()==1&&Objects.equals(projections.get(0).get("type_indices"),registry.get("type_indices"))&&Objects.equals(projections.get(0).get("function_indices"),registry.get("function_indices")),"Actual compiled protected identity projection differs");
            Map<String,Object> indices=Json.object(registry.get("type_indices"));require(indices.keySet().equals(graph.types().keySet()),"Actual native registered type population differs");
            long mod=name("MODULE",0,0,0,0,graph.moduleId());name("MODULE_GENERATION",mod,0,0,0,module.module().sourceSha256());
            for(var signature:graph.signatures().values()){long sid=name("CALL_SIGNATURE",mod,0,0,0,signature.id());name("PROFILE",0,0,0,0,signature.abi());for(var p:signature.parameters())name("SIGNATURE_PARAMETER",mod,0,0,sid,p.id());}
            for(var function:graph.functions().values()){
                long fid=name("FUNCTION",mod,0,0,0,function.id());for(var block:function.blocks().values()){long bid=name("BLOCK",mod,fid,0,0,block.id());for(var node:block.instructions())name("INSTRUCTION",mod,fid,bid,0,node.id());for(var phi:block.phis())name("PHI",mod,fid,bid,0,phi.id());name("TERMINATOR",mod,fid,bid,0,block.terminator().id());}
            }
            for(var decl:graph.globals().values())name("GLOBAL",mod,0,0,0,decl.id());
            for(var decl:graph.imports().values())name("IMPORT",mod,0,0,0,decl.id());
            for(var type:graph.types().values()){
                check.check();long index=R8Budget.unsigned(indices.get(type.id()));if(!registeredTypes.add(index))continue;
                var layout=layouts.get(type.id());long nominal=name("TYPE",mod,0,0,0,type.id());List<RecordImage> componentRows=new ArrayList<>();int ordinal=0;
                for(var slot:layout.slots()){
                    if(slot.kind().equals("VARIANT_TAG"))continue;
                    String namespace=switch(slot.kind()){case "RECORD_FIELD"->"FIELD";case "TUPLE_POSITION"->"POSITION";case "UNION_MEMBER"->"MEMBER";case "VARIANT_PAYLOAD"->"VARIANT_ALTERNATIVE";default->throw blocked("Actual retained type component differs");};
                    String pathKind=namespace.equals("VARIANT_ALTERNATIVE")?"VARIANT_TAG":namespace;
                    long component=name(namespace,mod,0,0,nominal,slot.id());BigInteger tag=slot.activeTag()==null?BigInteger.ZERO:slot.activeTag().mod(BigInteger.ONE.shiftLeft(graph.type(type.field("tag_type")).width()));
                    long tagIndex=slot.activeTag()==null?0:R8Budget.unsigned(indices.get(type.field("tag_type")));
                    componentRows.add(image("ComponentRecord",n(code("ENUM_PATH_KIND",pathKind)),n(component),n(ordinal++),n(R8Budget.unsigned(indices.get(slot.typeId()))),slot.offset(),slot.size(),n(tagIndex),tag.and(BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE)),tag.shiftRight(64)));
                }
                if(layout.repeat()!=null){var repeat=layout.repeat();componentRows.add(image("ComponentRecord",n(code("ENUM_PATH_KIND","INDEX")),BigInteger.ZERO,repeat.count(),n(R8Budget.unsigned(indices.get(repeat.elementType()))),BigInteger.ZERO,repeat.stride(),BigInteger.ZERO,BigInteger.ZERO,BigInteger.ZERO));}
                ByteArrayOutputStream componentBytes=new ByteArrayOutputStream();for(var row:componentRows){ByteBuffer out=ByteBuffer.allocate(row.geometry().stride()).order(ByteOrder.LITTLE_ENDIAN);for(var field:row.geometry().fields())out.putLong(field.offset(),row.word(field.name()).longValue());componentBytes.writeBytes(out.array());}
                long componentMap=slice("COMPONENT",componentRows.size(),componentBytes.toByteArray());components.put(componentMap,List.copyOf(componentRows));
                long flags=(layout.storage()==R8LogicalLayout.Storage.STORABLE||layout.storage()==R8LogicalLayout.Storage.MANAGED_STORABLE?1|16:0)|(type.copyable()?2:0)|(type.movable()?4:0)|(type.comparable()?8:0)|(!type.isVoid()?32:0)|(type.linear()?128:0)|(layout.storage()==R8LogicalLayout.Storage.SSA_ONLY?256:0);
                add("TypeLayoutRecord",n(index),n(nominal),n(layoutProfile),layout.size(),layout.alignment(),layout.stride(),n(code("TYPE_KIND_CODE",type.kind().wire())),n(flags),n(componentMap),BigInteger.ZERO);
            }
        }
    }
    private static R8EvidenceStore.ContentRef typedRef(R8NativeStartupSources.ModuleSource module){Ref ref=module.inputs().get("typed_ir_ref");return R8EvidenceStore.ContentRef.present(ref.artifactId(),ref.mediaType(),ref.sizeBytes(),ref.sha256(),ref.location());}
    void allocate(R8LinuxRuntimeBackings physical,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(backing==null&&bytes.size()>0,"Actual immutable registry population unavailable");backing=physical.allocate("IMMUTABLE_TYPE_IDENTITY_DATA",bytes.size(),8,check);
        for(Slice slice:slices){
            BigInteger address=slice.count()==0?BigInteger.ZERO:backing.address().add(n(slice.offset()));
            add("SliceDescriptor",n(slice.id()),n(slice.generation()),n(code("ENUM_SLICE_KIND",slice.kind())),n(R8NativeSidecars.sliceStride(slice.kind())),n(slice.count()),n(slice.count()),address,n(slice.bytes().length),n(slice.count()==0?0:backing.charge()),n(code("ENUM_ALLOC_STATE","LIVE")));
        }
    }
    private static AicException blocked(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean ok,String reason){if(!ok)throw blocked(reason);}
}
