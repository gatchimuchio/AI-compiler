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
    private record ModuleTypes(R8TypedCore.Graph graph,R8LogicalLayout.Layouts layouts,Map<String,Object> indices){}
    private record StaticScope(long module,long generation,long owner,long lifetime){}
    private record StaticPlan(R8LinuxGlobalStorage.Source source,StaticScope scope,long global,long allocation,long generation,long contract,long type,long init,long cells,long leases,long cellCount){}
    private record StaticPathStep(long kind,long value){}
    private record StaticDemand(BigInteger cells,BigInteger steps){}
    private final Map<R8ModuleResolver.ModuleKey,ModuleTypes> staticTypes=new LinkedHashMap<>();
    private final List<StaticPlan> staticPlans=new ArrayList<>();
    private final Map<Long,R8LinuxGlobalStorage.Observed> staticObserved=new LinkedHashMap<>();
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
    int backingExtent(){return bytes.size();}
    int sliceCount(){return slices.size();}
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
            require(staticTypes.putIfAbsent(module.module(),new ModuleTypes(graph,layouts,Map.copyOf(indices)))==null,"Actual native static module projection repeated");
            long mod=name("MODULE",0,0,0,0,graph.moduleId());name("MODULE_GENERATION",mod,0,0,0,module.module().sourceSha256());
            for(var signature:graph.signatures().values()){long sid=name("CALL_SIGNATURE",mod,0,0,0,signature.id());name("PROFILE",0,0,0,0,signature.abi());for(var p:signature.parameters())name("SIGNATURE_PARAMETER",mod,0,0,sid,p.id());}
            for(var function:graph.functions().values()){
                long fid=name("FUNCTION",mod,0,0,0,function.id());for(var block:function.blocks().values()){long bid=name("BLOCK",mod,fid,0,0,block.id());for(var node:block.instructions())name("INSTRUCTION",mod,fid,bid,0,node.id());for(var phi:block.phis())name("PHI",mod,fid,bid,0,phi.id());name("TERMINATOR",mod,fid,bid,0,block.terminator().id());}
            }
            for(var decl:graph.globals().values())name("GLOBAL",mod,0,0,0,decl.id());
            for(var decl:graph.imports().values())name("IMPORT",mod,0,0,0,decl.id());
            for(var type:graph.types().values()){
                check.check();long index=R8Budget.unsigned(indices.get(type.id()));if(!registeredTypes.add(index))continue;
                var layout=layouts.get(type.id());long nominal=name("TYPE",mod,0,0,0,type.id());if(type.kind()==R8TypedCore.TypeKind.EFFECT_TOKEN)name("EFFECT_DOMAIN",0,0,0,0,type.field("effect_domain"));if(type.kind()==R8TypedCore.TypeKind.CAPABILITY_HANDLE){name("CAPABILITY",0,0,0,0,type.field("kind_id"));name("CAPABILITY",0,0,0,0,type.field("rights_class"));}List<RecordImage> componentRows=new ArrayList<>();int ordinal=0;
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
    /** Immutable scope of a payload reserved by the installed entry or service
     * producer. Actual LIVE descriptor and payload readback are independently required. */
    void carrierIssuer(String role,long payload){
        require(payload>0&&Set.of("entry-root","entry-token","service-file","service-token").contains(role),"Actual protected carrier issuer reservation differs");
        name("SCOPE",0,0,0,0,R8InstalledSsaCarrierAuthority.issuerPrefix(role)+String.format(Locale.ROOT,"%016x",payload));
    }
    /** Reserve all static owner/cell/bitmap identities and physical metadata
     * before the common native heap ledger is sealed. Actual image addresses
     * are bound only after the independently stopped ELF image is read back. */
    void prepareStatic(List<R8LinuxGlobalStorage.Source> globals,long actor,R8SymbolJson.Checkpoint check){
        require(backing==null&&staticPlans.isEmpty(),"Actual static registration reservation repeated");
        Ref executable=ref(supervisor.readNativeAdmissionContent(binding.plan().payload()).get("executable_or_loader_ref"));Map<R8ModuleResolver.ModuleKey,StaticScope> scopes=new LinkedHashMap<>();Set<List<Object>> declarations=new HashSet<>();
        Map<Long,RecordImage> types=new HashMap<>();for(var row:rows.get("TypeLayoutRecord"))require(types.putIfAbsent(row.word("type_index").longValueExact(),row)==null,"Actual protected static TypeIndex is ambiguous");
        for(var source:globals){
            check.check();require(Set.of(R8Product.Target.T_LX,R8Product.Target.T_LA,R8Product.Target.T_LR).contains(binding.grant().target())&&source.image().equals(executable),"Actual non-main or non-Linux static initialization admission unavailable");
            var module=staticTypes.get(source.module());require(module!=null&&declarations.add(List.of(source.module(),source.global())),"Actual retained static source repeated or unrelated");var decl=module.graph().globals().get(source.global());require(decl!=null&&R8LinuxGlobalStorage.supportsDeclaration(module.graph(),decl)&&decl.type().id().equals(source.type()),"Actual declared static type requires qualified initializer custody");var layout=module.layouts().get(source.type());require(layout.size().longValueExact()==source.bytes()&&R8CoreTypes.unsigned(decl.syntax().field("alignment"),64).longValueExact()==source.alignment()&&R8TypedCore.text(decl.syntax(),"storage").equals(source.storage())&&R8TypedCore.text(decl.syntax(),"mutability").equals(source.mutability()),"Actual retained global storage differs from independently rebuilt DP07 layout");
            StaticScope scope=scopes.get(source.module());if(scope==null){long moduleId=name("MODULE",0,0,0,0,source.module().moduleId()),moduleGeneration=name("MODULE_GENERATION",moduleId,0,0,0,source.module().sourceSha256()),owner=id(),lifetime=id();scope=new StaticScope(moduleId,moduleGeneration,owner,lifetime);scopes.put(source.module(),scope);add("OwnerScopeRecord",owner,actor,code("ENUM_SCOPE_KIND","MODULE"),moduleGeneration,lifetime);}
            var demand=staticDemand(module,source.type(),new HashMap<>(),check);long recordCap=binding.grant().profile().cap("record_count");
            BigInteger cellCount=demand.cells(),required=cellCount.multiply(n(R8NativeSidecars.stride("TypedCellRecord")+R8NativeSidecars.stride("SliceDescriptor")+8L))
                    .add(demand.steps().multiply(n(R8NativeSidecars.stride("PathStepRecord")))).add(n(Math.addExact(source.bytes(),7)/8));
            require(cellCount.add(n(rows.get("TypedCellRecord").size())).compareTo(n(recordCap))<=0&&cellCount.add(n(slices.size()+4L)).compareTo(n(recordCap))<=0
                    &&required.add(n(bytes.size())).compareTo(n(binding.grant().profile().cap("native_heap")))<=0,"Actual static aggregate typed-cell and backing demand exceeds the protected profile");
            long global=name("GLOBAL",scope.module(),0,0,0,source.global()),allocation=id(),generation=id(),contract=id(),type=R8Budget.unsigned(module.indices().get(source.type())),init=id();
            List<Long> cellIds=new ArrayList<>();addStaticCells(module,types,source.type(),allocation,generation,0,source.bytes(),List.of(),cellIds,check);
            require(cellIds.size()==cellCount.longValueExact(),"Actual static aggregate typed-cell population differs from reserved demand");
            ByteBuffer index=ByteBuffer.allocate(Math.multiplyExact(cellIds.size(),8)).order(ByteOrder.LITTLE_ENDIAN);for(long cell:cellIds)index.putLong(cell);
            int bitmapBytes=Math.toIntExact(Math.addExact(source.bytes(),7)/8);byte[] bitmap=new byte[bitmapBytes];Arrays.fill(bitmap,(byte)0xff);if(source.bytes()%8!=0)bitmap[bitmap.length-1]=(byte)((1<<(source.bytes()%8))-1);
            long bits=slice("INIT_BITMAP",bitmapBytes,bitmap),cells=slice("ID_WORD",cellIds.size(),index.array()),leases=slice("ID_WORD",0,new byte[0]);
            add("InitMapRecord",init,source.bytes(),bits,0,code("ENUM_INIT_EVIDENCE","KNOWN"),0);
            staticPlans.add(new StaticPlan(source,scope,global,allocation,generation,contract,type,init,cells,leases,cellIds.size()));
        }
    }
    private StaticDemand staticDemand(ModuleTypes module,String typeId,Map<String,StaticDemand> memo,R8SymbolJson.Checkpoint check){
        check.check();var cached=memo.get(typeId);if(cached!=null)return cached;var layout=module.layouts().get(typeId);BigInteger count=BigInteger.ONE,steps=BigInteger.ZERO;
        if(layout.repeat()!=null){var repeat=layout.repeat();if(repeat.count().signum()!=0){var child=staticDemand(module,repeat.elementType(),memo,check);count=count.add(repeat.count().multiply(child.cells()));steps=steps.add(repeat.count().multiply(child.steps().add(child.cells())));}}
        else for(var slot:layout.slots()){var child=staticDemand(module,slot.typeId(),memo,check);count=count.add(child.cells());steps=steps.add(child.steps().add(child.cells()));}
        require(count.compareTo(n(binding.grant().profile().cap("record_count")))<=0&&steps.compareTo(n(binding.grant().profile().cap("native_heap")/R8NativeSidecars.stride("PathStepRecord")))<=0,"Actual static aggregate type population exceeds the protected profile");
        var demand=new StaticDemand(count,steps);memo.put(typeId,demand);return demand;
    }
    private void addStaticCells(ModuleTypes module,Map<Long,RecordImage> types,String typeId,long allocation,long generation,long offset,long extent,
                                List<StaticPathStep> path,List<Long> cells,R8SymbolJson.Checkpoint check){
        check.check();var layout=module.layouts().get(typeId);var type=module.graph().type(typeId);long typeIndex=R8Budget.unsigned(module.indices().get(typeId));var registered=types.get(typeIndex);
        require(registered!=null&&registered.word("size_bytes").equals(layout.size())&&registered.word("kind").longValueExact()==code("TYPE_KIND_CODE",type.kind().wire())&&offset>=0&&offset<=extent&&layout.size().compareTo(n(extent-offset))<=0,"Actual static typed-cell extent or TypeIndex differs");
        ByteBuffer steps=ByteBuffer.allocate(Math.multiplyExact(path.size(),R8NativeSidecars.stride("PathStepRecord"))).order(ByteOrder.LITTLE_ENDIAN);
        for(var step:path)steps.putLong(step.kind()).putLong(step.value()).putLong(0).putLong(0);
        long cell=id(),pathId=slice("PATH_STEP",path.size(),steps.array()),end=Math.addExact(offset,layout.size().longValueExact());cells.add(cell);
        add("TypedCellRecord",cell,allocation,generation,typeIndex,pathId,offset,end,code("ENUM_VALUE_STATE","VALID"),code("ENUM_INIT_STATE","INITIALIZED"),0,0,0,0,0,0,0,0);
        List<RecordImage> components=componentRows(registered.word("component_map").longValueExact());
        if(layout.repeat()!=null){
            var repeat=layout.repeat();require(components.size()==1&&components.get(0).word("component_kind").longValueExact()==code("ENUM_PATH_KIND","INDEX")&&components.get(0).word("ordinal_or_index").equals(repeat.count())&&components.get(0).word("byte_extent").equals(repeat.stride())&&components.get(0).word("element_type_index").longValueExact()==R8Budget.unsigned(module.indices().get(repeat.elementType())),"Actual static repeated element registry differs");
            long count=repeat.count().longValueExact(),stride=repeat.stride().longValueExact();
            for(long i=0;i<count;i++)addStaticCells(module,types,repeat.elementType(),allocation,generation,Math.addExact(offset,Math.multiplyExact(i,stride)),extent,staticChild(path,code("ENUM_PATH_KIND","INDEX"),i),cells,check);
        }else{
            require(components.size()==layout.slots().size(),"Actual static component registry population differs");
            for(int i=0;i<layout.slots().size();i++){
                var slot=layout.slots().get(i);var component=components.get(i);long kind=code("ENUM_PATH_KIND",type.kind()==R8TypedCore.TypeKind.RECORD?"FIELD":"POSITION"),member=component.word("component_id").longValueExact();
                require(member>0&&component.word("component_kind").longValueExact()==kind&&component.word("ordinal_or_index").longValueExact()==i&&component.word("element_type_index").longValueExact()==R8Budget.unsigned(module.indices().get(slot.typeId()))&&component.word("byte_offset").equals(slot.offset())&&component.word("byte_extent").equals(slot.size()),"Actual static field or position registry differs");
                addStaticCells(module,types,slot.typeId(),allocation,generation,Math.addExact(offset,slot.offset().longValueExact()),extent,staticChild(path,kind,member),cells,check);
            }
        }
    }
    private static List<StaticPathStep> staticChild(List<StaticPathStep> path,long kind,long member){List<StaticPathStep> child=new ArrayList<>(path);child.add(new StaticPathStep(kind,member));return List.copyOf(child);}
    int pendingStaticAllocations(){return staticPlans.size();}
    List<Ref> registerStatic(List<R8LinuxGlobalStorage.Observed> observed,long actor,R8SymbolJson.Checkpoint check){
        require(backing!=null&&staticObserved.isEmpty()&&observed.size()==staticPlans.size(),"Actual loaded static registration population differs");List<Ref> proofs=new ArrayList<>();
        for(int i=0;i<staticPlans.size();i++){
            check.check();var plan=staticPlans.get(i);var actual=observed.get(i);var source=plan.source();require(source.equals(actual.source())&&staticObserved.putIfAbsent(plan.allocation(),actual)==null,"Actual loaded static registration source differs");supervisor.verifyControllerNativeProof(actual.evidence());
            add("AllocationHeader",plan.allocation(),plan.generation(),code("ENUM_ALLOCATION_KIND","STATIC"),code("ENUM_ALLOC_STATE","LIVE"),source.bytes(),source.alignment(),actual.address(),source.bytes(),actor,plan.scope().owner(),source.writable()?3:1,code("ENUM_SHARED_MODE","EXCLUSIVE"),0,plan.init(),plan.cells(),plan.leases(),0,0,plan.contract(),plan.scope().lifetime());
            proofs.add(supervisor.retainMetadata("linux-native-static-global-registration",Json.obj("kind","ACTUAL_NATIVE_STATIC_GLOBAL_REGISTRATION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"actual_global_storage_observation_ref",actual.evidence().wire(),"module",source.module().wire(),"global_id",source.global(),"module_identity",Long.toString(plan.scope().module()),"module_generation",Long.toString(plan.scope().generation()),"global_identity",Long.toString(plan.global()),"allocation_id",Long.toString(plan.allocation()),"allocation_generation",Long.toString(plan.generation()),"module_scope",Long.toString(plan.scope().owner()),"module_lifetime",Long.toString(plan.scope().lifetime()),"region_contract",Long.toString(plan.contract()),"type_index",Long.toString(plan.type()),"initialized_map",Long.toString(plan.init()),"cell_table_ref",Long.toString(plan.cells()),"actual_cell_count",Long.toString(plan.cellCount()),"actual_value_address",Long.toString(actual.address()),"actual_value_extent",Long.toString(source.bytes()),"rights",source.writable()?"RW":"RO","actual_backing_kind","MAPPED_IMAGE_STATIC","heap_charge_for_backing","0")));
        }return List.copyOf(proofs);
    }
    boolean staticPointer(RecordImage row,R8NativeSidecars.Field field,BigInteger address){
        if(!row.geometry().id().equals("AllocationHeader")||!field.name().equals("physical_base")||!row.word("kind").equals(n(code("ENUM_ALLOCATION_KIND","STATIC"))))return false;
        var actual=staticObserved.get(row.word("allocation_id").longValueExact());if(actual==null||!address.equals(n(actual.address()))||!row.word("size_bytes").equals(n(actual.source().bytes())))return false;
        supervisor.verifyControllerNativeProof(actual.evidence());return true;
    }
    private static R8EvidenceStore.ContentRef typedRef(R8NativeStartupSources.ModuleSource module){Ref ref=module.inputs().get("typed_ir_ref");return R8EvidenceStore.ContentRef.present(ref.artifactId(),ref.mediaType(),ref.sizeBytes(),ref.sha256(),ref.location());}
    void allocate(R8LinuxRuntimeBackings physical,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(backing==null&&bytes.size()>0,"Actual immutable registry population unavailable");
        allocate(physical.allocate("IMMUTABLE_TYPE_IDENTITY_DATA",bytes.size(),8,check));
    }
    void allocate(Region actualBacking){
        require(backing==null&&bytes.size()>0&&actualBacking.bytes()==bytes.size()&&actualBacking.address().mod(n(8)).signum()==0,"Actual immutable registry backing extent differs");
        backing=actualBacking;
        for(Slice slice:slices){
            BigInteger address=slice.count()==0?BigInteger.ZERO:backing.address().add(n(slice.offset()));
            add("SliceDescriptor",n(slice.id()),n(slice.generation()),n(code("ENUM_SLICE_KIND",slice.kind())),n(R8NativeSidecars.sliceStride(slice.kind())),n(slice.count()),n(slice.count()),address,n(slice.bytes().length),n(slice.count()==0?0:backing.charge()),n(code("ENUM_ALLOC_STATE","LIVE")));
        }
    }
    private static AicException blocked(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean ok,String reason){if(!ok)throw blocked(reason);}
}
