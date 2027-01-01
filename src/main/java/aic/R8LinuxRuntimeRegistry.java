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
    private record ImmutableConstant(R8ModuleResolver.ModuleKey module,String typeId,StaticScope scope,long type,long contract,long allocation,long generation,long descriptor,long payload,long init,long cells,long leases,long dataOffset,byte[] content){}
    private record StaticPlan(R8LinuxGlobalStorage.Source source,StaticScope scope,long global,long allocation,long generation,long contract,long type,long init,long cells,long leases,long cellCount){}
    private record StaticPathStep(long kind,long low,long high,long tagType){}
    private record StaticDemand(BigInteger cells,BigInteger steps){}
    private record StaticCell(long type,long offset,long end,List<StaticPathStep> path,long member,long tagType,BigInteger tagBits){}
    private record StaticInitializer(byte[] bytes,Map<List<R8ConstantData.PathStep>,R8ConstantData.ActiveMember> members){}
    private static final class StaticPopulation {
        final List<StaticCell> cells=new ArrayList<>();
        final Set<List<R8ConstantData.PathStep>> seenMembers=new HashSet<>();
        final long cellCap,byteCap;
        long usedBytes;
        StaticPopulation(long cellCap,long byteCap){this.cellCap=cellCap;this.byteCap=byteCap;}
        void add(StaticCell cell){
            long cost=Math.addExact(R8NativeSidecars.stride("TypedCellRecord")+R8NativeSidecars.stride("SliceDescriptor")+8L,Math.multiplyExact((long)cell.path().size(),R8NativeSidecars.stride("PathStepRecord")));
            require(cells.size()<cellCap&&cost<=byteCap-usedBytes,"Actual selected static aggregate population exceeds the protected profile");
            usedBytes=Math.addExact(usedBytes,cost);cells.add(cell);
        }
    }
    private final Map<R8ModuleResolver.ModuleKey,ModuleTypes> staticTypes=new LinkedHashMap<>();
    private final Map<R8ModuleResolver.ModuleKey,StaticScope> moduleScopes=new LinkedHashMap<>();
    private final Map<String,ImmutableConstant> immutableConstants=new LinkedHashMap<>();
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
    private StaticScope moduleScope(R8ModuleResolver.ModuleKey module,long actor){
        StaticScope scope=moduleScopes.get(module);if(scope!=null)return scope;
        long moduleId=name("MODULE",0,0,0,0,module.moduleId()),generation=name("MODULE_GENERATION",moduleId,0,0,0,module.sourceSha256()),owner=id(),lifetime=id();
        scope=new StaticScope(moduleId,generation,owner,lifetime);moduleScopes.put(module,scope);
        add("OwnerScopeRecord",owner,actor,code("ENUM_SCOPE_KIND","MODULE"),generation,lifetime);return scope;
    }
    /** Reserve exact nonempty immutable leaves referenced by actual const.value
     * instructions. Their region survives individual native frame lifetimes. */
    void prepareImmutableConstants(long actor,R8SymbolJson.Checkpoint check){
        require(backing==null&&immutableConstants.isEmpty(),"Actual immutable constant reservation repeated");
        for(var entry:staticTypes.entrySet()){
            var module=entry.getValue();Set<String> selected=new LinkedHashSet<>();
            for(var function:module.graph().functions().values())for(var block:function.blocks().values())for(var node:block.instructions()){
                check.check();if(node.opId().equals("const.value"))selected.add(R8TypedCore.text(R8TypedCore.record(node.operands().get(0)),"id"));
            }
            if(selected.isEmpty())continue;
            var pool=R8ConstantData.reconstructConstants(module.graph(),module.layouts(),binding.grant().profile(),check);
            ArrayDeque<R8LogicalValue.Value> pending=new ArrayDeque<>();for(String id:selected)pending.add(pool.value(id));
            while(!pending.isEmpty()){
                check.check();var value=pending.removeFirst();
                if(value instanceof R8LogicalValue.Sequence sequence){pending.addAll(sequence.values());continue;}
                if(value instanceof R8LogicalValue.Union union){pending.add(union.payload());continue;}
                if(value instanceof R8LogicalValue.Variant variant){pending.add(variant.payload());continue;}
                byte[] content=R8NativeImmutableConstantLowering.content(value);if(content==null||content.length==0)continue;
                String key=R8NativeImmutableConstantLowering.key(entry.getKey(),value.type(),content);
                ImmutableConstant prior=immutableConstants.get(key);if(prior!=null){require(Arrays.equals(prior.content(),content),"Actual immutable constant identity collision");continue;}
                var scope=moduleScope(entry.getKey(),actor);long type=R8Budget.unsigned(module.indices().get(value.type().id()));
                long contract=name("BOUNDARY_CONTRACT",0,0,0,0,key),allocation=id(),generation=id(),descriptor=id(),init=id();
                while(bytes.size()%8!=0)bytes.write(0);int offset=bytes.size();
                require(content.length<=binding.grant().profile().cap("native_heap")-offset,"Actual immutable constant backing exceeds native heap bound");bytes.writeBytes(content);
                int bitmapBytes=Math.toIntExact((content.length+7L)/8);byte[] bitmap=new byte[bitmapBytes];Arrays.fill(bitmap,(byte)0xff);if(content.length%8!=0)bitmap[bitmapBytes-1]=(byte)((1<<(content.length%8))-1);
                long bits=slice("INIT_BITMAP",bitmapBytes,bitmap),cells=slice("ID_WORD",0,new byte[0]),leases=slice("ID_WORD",0,new byte[0]);
                byte[] payloadBytes=ByteBuffer.allocate(R8NativeSidecars.stride("ImmutableViewPayload")).order(ByteOrder.LITTLE_ENDIAN).putLong(allocation).putLong(generation).putLong(0).putLong(content.length).array();
                long payload=slice("IMMUTABLE_VIEW_PAYLOAD",1,payloadBytes);
                add("InitMapRecord",init,content.length,bits,0,code("ENUM_INIT_EVIDENCE","KNOWN"),0);
                immutableConstants.put(key,new ImmutableConstant(entry.getKey(),value.type().id(),scope,type,contract,allocation,generation,descriptor,payload,init,cells,leases,offset,content));
                require(immutableConstants.size()<=binding.grant().profile().cap("record_count"),"Actual immutable constant registry exceeds record bound");
            }
        }
    }
    /** Reserve all static owner/cell/bitmap identities and physical metadata
     * before the common native heap ledger is sealed. Actual image addresses
     * are bound only after the independently stopped target image is read back. */
    void prepareStatic(List<R8LinuxGlobalStorage.Source> globals,long actor,R8SymbolJson.Checkpoint check){
        require(backing==null&&staticPlans.isEmpty(),"Actual static registration reservation repeated");
        Ref executable=ref(supervisor.readNativeAdmissionContent(binding.plan().payload()).get("executable_or_loader_ref"));Set<List<Object>> declarations=new HashSet<>();
        Map<Long,RecordImage> types=new HashMap<>();for(var row:rows.get("TypeLayoutRecord"))require(types.putIfAbsent(row.word("type_index").longValueExact(),row)==null,"Actual protected static TypeIndex is ambiguous");
        R8ModuleResolver.ModuleKey reconstructedModule=null;R8ConstantData.StaticPlan reconstructed=null;
        for(var source:globals){
            check.check();require(Set.of(R8Product.Target.T_LX,R8Product.Target.T_LA,R8Product.Target.T_LR,R8Product.Target.T_WX,R8Product.Target.T_WA,R8Product.Target.T_MX).contains(binding.grant().target())&&source.image().equals(executable),"Actual non-main or unsupported-target static initialization admission unavailable");
            var module=staticTypes.get(source.module());require(module!=null&&declarations.add(List.of(source.module(),source.global())),"Actual retained static source repeated or unrelated");var decl=module.graph().globals().get(source.global());require(decl!=null&&R8LinuxGlobalStorage.supportsDeclaration(module.graph(),decl)&&decl.type().id().equals(source.type()),"Actual declared static type requires qualified initializer custody");var layout=module.layouts().get(source.type());require(layout.size().longValueExact()==source.bytes()&&R8CoreTypes.unsigned(decl.syntax().field("alignment"),64).longValueExact()==source.alignment()&&R8TypedCore.text(decl.syntax(),"storage").equals(source.storage())&&R8TypedCore.text(decl.syntax(),"mutability").equals(source.mutability()),"Actual retained global storage differs from independently rebuilt DP07 layout");
            StaticScope scope=moduleScope(source.module(),actor);
            long recordCap=binding.grant().profile().cap("record_count"),bitmapExtent=Math.addExact(source.bytes(),7)/8;
            long cellCap=Math.min(recordCap-rows.get("TypedCellRecord").size(),recordCap-slices.size()-4L),byteCap=binding.grant().profile().cap("native_heap")-bytes.size()-bitmapExtent;
            require(cellCap>0&&byteCap>=0,"Actual static aggregate capacity unavailable");
            boolean plain=R8NativeOrdinaryDispatch.supportsPlain(module.graph(),decl.type());StaticInitializer initializer;
            if(plain){
                require(source.activeMembers().isEmpty(),"Actual ordinary static initializer has excess active members");
                var demand=staticDemand(module,source.type(),new HashMap<>(),check);
                BigInteger required=demand.cells().multiply(n(R8NativeSidecars.stride("TypedCellRecord")+R8NativeSidecars.stride("SliceDescriptor")+8L)).add(demand.steps().multiply(n(R8NativeSidecars.stride("PathStepRecord"))));
                require(demand.cells().compareTo(n(cellCap))<=0&&required.compareTo(n(byteCap))<=0,"Actual static aggregate typed-cell and backing demand exceeds the protected profile");
                initializer=new StaticInitializer(null,Map.of());
            }else{
                if(!source.module().equals(reconstructedModule)){reconstructed=R8ConstantData.reconstructStatic(module.graph(),module.layouts(),binding.grant().profile(),check);reconstructedModule=source.module();}
                var image=reconstructed.globals().stream().filter(g->g.global()==decl).findFirst().orElseThrow(()->blocked("Actual reconstructed static initializer missing"));
                initializer=staticInitializer(source,image,check);
            }
            StaticPopulation population=new StaticPopulation(cellCap,byteCap);
            planStaticCells(module,types,source.type(),0,source.bytes(),List.of(),List.of(),initializer,population,check);
            require(population.seenMembers.equals(initializer.members().keySet()),"Actual active union initialization population differs from independently reconstructed graph");
            long global=name("GLOBAL",scope.module(),0,0,0,source.global()),allocation=id(),generation=id(),contract=name("BOUNDARY_CONTRACT",scope.module(),0,0,global,R8LinuxGlobalStorage.regionName(source.global())),type=R8Budget.unsigned(module.indices().get(source.type())),init=id();
            List<Long> cellIds=new ArrayList<>();for(StaticCell cell:population.cells)addStaticCell(cell,allocation,generation,cellIds,check);
            ByteBuffer index=ByteBuffer.allocate(Math.multiplyExact(cellIds.size(),8)).order(ByteOrder.LITTLE_ENDIAN);for(long cell:cellIds)index.putLong(cell);
            int bitmapBytes=Math.toIntExact(Math.addExact(source.bytes(),7)/8);byte[] bitmap=new byte[bitmapBytes];Arrays.fill(bitmap,(byte)0xff);if(source.bytes()%8!=0)bitmap[bitmap.length-1]=(byte)((1<<(source.bytes()%8))-1);
            long bits=slice("INIT_BITMAP",bitmapBytes,bitmap),cells=slice("ID_WORD",cellIds.size(),index.array()),leases=slice("ID_WORD",0,new byte[0]);
            add("InitMapRecord",init,source.bytes(),bits,0,code("ENUM_INIT_EVIDENCE","KNOWN"),0);
            staticPlans.add(new StaticPlan(source,scope,global,allocation,generation,contract,type,init,cells,leases,cellIds.size()));
        }
    }
    private StaticInitializer staticInitializer(R8LinuxGlobalStorage.Source source,R8ConstantData.GlobalImage image,R8SymbolJson.Checkpoint check){
        check.check();require(image.global().id().equals(source.global())&&image.global().type().id().equals(source.type())&&image.initialization().name().equals(source.initialization())&&image.storage().equals(source.storage())&&image.mutability().equals(source.mutability())&&image.alignment().longValueExact()==source.alignment()&&image.layout().size().longValueExact()==source.bytes()&&image.runtimeInitializer()==null&&image.relocations().isEmpty()&&image.fixups().isEmpty(),"Actual independently reconstructed static initializer differs");
        byte[] expected=image.backing();require((expected!=null)==(source.initializer()!=null),"Actual static initializer materialization differs");
        if(expected!=null){supervisor.verifyNativeAdmissionReference(source.initializer());require(Arrays.equals(expected,supervisor.readNativeArtifactBytes(source.initializer())),"Actual static initializer bytes differ from independently evaluated typed source");}
        Map<List<R8ConstantData.PathStep>,R8ConstantData.ActiveMember> members=new LinkedHashMap<>();List<Map<String,Object>> wire=new ArrayList<>();
        for(var member:image.activeMembers()){
            check.check();require(members.putIfAbsent(member.path(),member)==null,"Actual reconstructed active union path repeated");
            wire.add(Json.obj("offset_bytes",member.offset().toString(),"field_path",member.path().stream().map(R8ConstantData.PathStep::wire).toList(),"type_id",member.type().id(),"member_id",member.memberId()));
        }
        require(wire.equals(source.activeMembers()),"Actual retained union active members differ from independently evaluated typed source");return new StaticInitializer(expected,Map.copyOf(members));
    }
    private StaticDemand staticDemand(ModuleTypes module,String typeId,Map<String,StaticDemand> memo,R8SymbolJson.Checkpoint check){
        check.check();var cached=memo.get(typeId);if(cached!=null)return cached;var layout=module.layouts().get(typeId);BigInteger count=BigInteger.ONE,steps=BigInteger.ZERO;
        if(layout.repeat()!=null){var repeat=layout.repeat();if(repeat.count().signum()!=0){var child=staticDemand(module,repeat.elementType(),memo,check);count=count.add(repeat.count().multiply(child.cells()));steps=steps.add(repeat.count().multiply(child.steps().add(child.cells())));}}
        else for(var slot:layout.slots()){var child=staticDemand(module,slot.typeId(),memo,check);count=count.add(child.cells());steps=steps.add(child.steps().add(child.cells()));}
        require(count.compareTo(n(binding.grant().profile().cap("record_count")))<=0&&steps.compareTo(n(binding.grant().profile().cap("native_heap")/R8NativeSidecars.stride("PathStepRecord")))<=0,"Actual static aggregate type population exceeds the protected profile");
        var demand=new StaticDemand(count,steps);memo.put(typeId,demand);return demand;
    }
    private void planStaticCells(ModuleTypes module,Map<Long,RecordImage> types,String typeId,long offset,long extent,List<StaticPathStep> path,
                                 List<R8ConstantData.PathStep> logicalPath,StaticInitializer initializer,StaticPopulation population,R8SymbolJson.Checkpoint check){
        check.check();var layout=module.layouts().get(typeId);var type=module.graph().type(typeId);long typeIndex=R8Budget.unsigned(module.indices().get(typeId));var registered=types.get(typeIndex);
        require(registered!=null&&registered.word("size_bytes").equals(layout.size())&&registered.word("kind").longValueExact()==code("TYPE_KIND_CODE",type.kind().wire())&&offset>=0&&offset<=extent&&layout.size().compareTo(n(extent-offset))<=0,"Actual static typed-cell extent or TypeIndex differs");
        List<RecordImage> components=componentRows(registered.word("component_map").longValueExact());
        long activeMember=0,tagType=0,end=Math.addExact(offset,layout.size().longValueExact());BigInteger tagBits=null;String selected=null;
        if(type.kind()==R8TypedCore.TypeKind.UNION){
            var actual=initializer.members().get(logicalPath);require(actual!=null&&actual.offset().equals(n(offset))&&actual.type().id().equals(typeId)&&population.seenMembers.add(logicalPath),"Actual static union has no unique independently selected active member");
            selected=actual.memberId();int ordinal=slotIndex(layout,selected);require(ordinal>=0&&components.size()==layout.slots().size(),"Actual static union selection differs from registered layout");
            activeMember=checkedComponent(module,components.get(ordinal),layout.slots().get(ordinal),ordinal,code("ENUM_PATH_KIND","MEMBER")).word("component_id").longValueExact();
        }else if(type.kind()==R8TypedCore.TypeKind.VARIANT){
            var tag=module.graph().type(layout.variant().tagType());tagType=R8Budget.unsigned(module.indices().get(tag.id()));
            tagBits=staticTag(initializer.bytes(),Math.addExact(offset,layout.variant().tagOffset().longValueExact()),tag.width(),extent);
            BigInteger bits=tagBits;List<R8TypedCore.Component> matches=type.components().stream().filter(component->component.tag().mod(BigInteger.ONE.shiftLeft(tag.width())).equals(bits)).toList();
            require(matches.size()==1,"Actual static variant tag selects no unique declared alternative");selected=matches.get(0).typeId()==null?null:matches.get(0).id();
        }
        population.add(new StaticCell(typeIndex,offset,end,path,activeMember,tagType,tagBits));
        if(layout.repeat()!=null){
            var repeat=layout.repeat();require(components.size()==1&&components.get(0).word("component_kind").longValueExact()==code("ENUM_PATH_KIND","INDEX")&&components.get(0).word("ordinal_or_index").equals(repeat.count())&&components.get(0).word("byte_extent").equals(repeat.stride())&&components.get(0).word("element_type_index").longValueExact()==R8Budget.unsigned(module.indices().get(repeat.elementType())),"Actual static repeated element registry differs");
            long count=repeat.count().longValueExact(),stride=repeat.stride().longValueExact();
            require(count<=population.cellCap-population.cells.size(),"Actual static repeated element population exceeds remaining protected records");
            for(long i=0;i<count;i++)planStaticCells(module,types,repeat.elementType(),Math.addExact(offset,Math.multiplyExact(i,stride)),extent,staticChild(path,new StaticPathStep(code("ENUM_PATH_KIND","INDEX"),i,0,0)),logicalChild(logicalPath,new R8ConstantData.PathStep(R8ConstantData.PathKind.INDEX,null,n(i))),initializer,population,check);
        }else{
            List<R8LogicalLayout.Slot> slots=layout.slots().stream().filter(slot->!slot.kind().equals("VARIANT_TAG")).toList();require(components.size()==slots.size(),"Actual static component registry population differs");
            for(int i=0;i<slots.size();i++){
                var slot=slots.get(i);if((type.kind()==R8TypedCore.TypeKind.UNION||type.kind()==R8TypedCore.TypeKind.VARIANT)&&!slot.id().equals(selected))continue;
                String pathKind=switch(type.kind()){case RECORD->"FIELD";case TUPLE->"POSITION";case UNION->"MEMBER";case VARIANT->"VARIANT_TAG";default->throw blocked("Actual static type has unexpected component");};
                long kind=code("ENUM_PATH_KIND",pathKind);var component=checkedComponent(module,components.get(i),slot,i,kind);long member=component.word("component_id").longValueExact();
                StaticPathStep step;R8ConstantData.PathKind logicalKind;
                if(type.kind()==R8TypedCore.TypeKind.VARIANT){
                    require(tagBits!=null&&component.word("tag_type_index").longValueExact()==tagType&&component.word("tag_lo").equals(u(tagBits.longValue()))&&component.word("tag_hi").equals(tagBits.shiftRight(64)),"Actual static variant alternative tag registry differs");
                    step=new StaticPathStep(kind,tagBits.longValue(),tagBits.shiftRight(64).longValue(),tagType);logicalKind=R8ConstantData.PathKind.ALTERNATIVE;
                }else{step=new StaticPathStep(kind,member,0,0);logicalKind=R8ConstantData.PathKind.valueOf(pathKind);}
                planStaticCells(module,types,slot.typeId(),Math.addExact(offset,slot.offset().longValueExact()),extent,staticChild(path,step),logicalChild(logicalPath,new R8ConstantData.PathStep(logicalKind,slot.id(),null)),initializer,population,check);
            }
        }
    }
    private static int slotIndex(R8LogicalLayout.Layout layout,String selected){for(int i=0;i<layout.slots().size();i++)if(layout.slots().get(i).id().equals(selected))return i;return -1;}
    private static RecordImage checkedComponent(ModuleTypes module,RecordImage component,R8LogicalLayout.Slot slot,int ordinal,long kind){
        require(component.word("component_id").signum()>0&&component.word("component_kind").longValueExact()==kind&&component.word("ordinal_or_index").longValueExact()==ordinal&&component.word("element_type_index").longValueExact()==R8Budget.unsigned(module.indices().get(slot.typeId()))&&component.word("byte_offset").equals(slot.offset())&&component.word("byte_extent").equals(slot.size()),"Actual selected static component registry differs");return component;
    }
    private static BigInteger staticTag(byte[] backing,long offset,int width,long extent){
        require(width>0&&width<=128&&width%8==0&&offset>=0&&offset<=extent-width/8,"Actual static variant tag extent differs");if(backing==null)return BigInteger.ZERO;
        require(backing.length==extent,"Actual independently reconstructed variant backing extent differs");byte[] big=new byte[width/8];for(int i=0;i<big.length;i++)big[big.length-i-1]=backing[Math.toIntExact(offset+i)];return new BigInteger(1,big);
    }
    private void addStaticCell(StaticCell actual,long allocation,long generation,List<Long> cells,R8SymbolJson.Checkpoint check){
        check.check();ByteBuffer steps=ByteBuffer.allocate(Math.multiplyExact(actual.path().size(),R8NativeSidecars.stride("PathStepRecord"))).order(ByteOrder.LITTLE_ENDIAN);
        for(var step:actual.path())steps.putLong(step.kind()).putLong(step.low()).putLong(step.high()).putLong(step.tagType());
        long cell=id(),pathId=slice("PATH_STEP",actual.path().size(),steps.array());cells.add(cell);BigInteger bits=actual.tagBits()==null?BigInteger.ZERO:actual.tagBits();
        add("TypedCellRecord",n(cell),n(allocation),n(generation),n(actual.type()),n(pathId),n(actual.offset()),n(actual.end()),n(code("ENUM_VALUE_STATE","VALID")),n(code("ENUM_INIT_STATE","INITIALIZED")),n(actual.member()),n(actual.tagBits()==null?0:1),n(actual.tagType()),u(bits.longValue()),bits.shiftRight(64),BigInteger.ZERO,BigInteger.ZERO,BigInteger.ZERO);
    }
    private static List<StaticPathStep> staticChild(List<StaticPathStep> path,StaticPathStep step){List<StaticPathStep> child=new ArrayList<>(path);child.add(step);return List.copyOf(child);}
    private static List<R8ConstantData.PathStep> logicalChild(List<R8ConstantData.PathStep> path,R8ConstantData.PathStep step){List<R8ConstantData.PathStep> child=new ArrayList<>(path);child.add(step);return List.copyOf(child);}
    int pendingStaticAllocations(){return staticPlans.size();}
    List<Ref> registerStatic(List<R8LinuxGlobalStorage.Observed> observed,long actor,R8SymbolJson.Checkpoint check){
        require(backing!=null&&staticObserved.isEmpty()&&observed.size()==staticPlans.size(),"Actual loaded static registration population differs");List<Ref> proofs=new ArrayList<>();
        for(int i=0;i<staticPlans.size();i++){
            check.check();var plan=staticPlans.get(i);var actual=observed.get(i);var source=plan.source();require(source.equals(actual.source())&&staticObserved.putIfAbsent(plan.allocation(),actual)==null,"Actual loaded static registration source differs");supervisor.verifyControllerNativeProof(actual.evidence());
            add("AllocationHeader",plan.allocation(),plan.generation(),code("ENUM_ALLOCATION_KIND","STATIC"),code("ENUM_ALLOC_STATE","LIVE"),source.bytes(),source.alignment(),actual.address(),source.physicalBytes(),actor,plan.scope().owner(),source.writable()?3:1,code("ENUM_SHARED_MODE","EXCLUSIVE"),0,plan.init(),plan.cells(),plan.leases(),0,0,plan.contract(),plan.scope().lifetime());
            proofs.add(supervisor.retainMetadata("native-static-global-registration",Json.obj("kind","ACTUAL_NATIVE_STATIC_GLOBAL_REGISTRATION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"actual_global_storage_observation_ref",actual.evidence().wire(),"module",source.module().wire(),"global_id",source.global(),"module_identity",Long.toString(plan.scope().module()),"module_generation",Long.toString(plan.scope().generation()),"global_identity",Long.toString(plan.global()),"allocation_id",Long.toString(plan.allocation()),"allocation_generation",Long.toString(plan.generation()),"module_scope",Long.toString(plan.scope().owner()),"module_lifetime",Long.toString(plan.scope().lifetime()),"region_contract",Long.toString(plan.contract()),"type_index",Long.toString(plan.type()),"initialized_map",Long.toString(plan.init()),"cell_table_ref",Long.toString(plan.cells()),"actual_cell_count",Long.toString(plan.cellCount()),"actual_active_member_count",Long.toString(source.activeMembers().size()),"actual_value_address",Long.toString(actual.address()),"actual_value_extent",Long.toString(source.bytes()),"actual_physical_extent",Long.toString(source.physicalBytes()),"rights",source.writable()?"RW":"RO","actual_backing_kind","MAPPED_IMAGE_STATIC","heap_charge_for_backing","0")));
        }return List.copyOf(proofs);
    }
    boolean staticPointer(RecordImage row,R8NativeSidecars.Field field,BigInteger address){
        if(!row.geometry().id().equals("AllocationHeader")||!field.name().equals("physical_base")||!row.word("kind").equals(n(code("ENUM_ALLOCATION_KIND","STATIC"))))return false;
        var actual=staticObserved.get(row.word("allocation_id").longValueExact());if(actual==null||!address.equals(n(actual.address()))||!row.word("size_bytes").equals(n(actual.source().bytes()))||!row.word("charged_extent_bytes").equals(n(actual.source().physicalBytes())))return false;
        supervisor.verifyControllerNativeProof(actual.evidence());return true;
    }
    Ref immutableConstantRegistration(Ref actualPublication,R8SymbolJson.Checkpoint check){
        if(immutableConstants.isEmpty())return null;
        require(backing!=null,"Actual immutable constant physical reservation unavailable");supervisor.verifyControllerNativeProof(actualPublication);
        List<Map<String,Object>> registered=new ArrayList<>();
        for(var entry:immutableConstants.entrySet()){
            check.check();var value=entry.getValue();registered.add(Json.obj("module",value.module().wire(),"type_id",value.typeId(),"type_index",Long.toString(value.type()),"region_identity",entry.getKey(),"region_contract",Long.toString(value.contract()),"allocation_id",Long.toString(value.allocation()),"allocation_generation",Long.toString(value.generation()),"module_scope",Long.toString(value.scope().owner()),"module_lifetime",Long.toString(value.scope().lifetime()),"descriptor_id",Long.toString(value.descriptor()),"payload_id",Long.toString(value.payload()),"physical_address",backing.address().add(n(value.dataOffset())).toString(),"content_bytes",Integer.toString(value.content().length),"content_sha256",Archive.sha256(value.content()),"backing_charge",Long.toString(backing.charge())));
        }
        return supervisor.retainMetadata("linux-native-immutable-constant-registration",Json.obj("kind","ACTUAL_NATIVE_IMMUTABLE_CONSTANT_REGISTRATION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"actual_immutable_registry_publication_ref",actualPublication.wire(),"constants",registered));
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
        Map<Long,RecordImage> types=new HashMap<>();for(var row:rows.get("TypeLayoutRecord"))types.put(row.word("type_index").longValueExact(),row);
        Map<Long,RecordImage> owners=new HashMap<>();for(var row:rows.get("OwnerScopeRecord"))owners.put(row.word("owner_scope_id").longValueExact(),row);
        for(var constant:immutableConstants.values()){
            var owner=owners.get(constant.scope().owner());long actor=owner.word("actor_id").longValueExact();var type=types.get(constant.type());
            add("AllocationHeader",n(constant.allocation()),n(constant.generation()),n(code("ENUM_ALLOCATION_KIND","STATIC")),n(code("ENUM_ALLOC_STATE","LIVE")),n(constant.content().length),n(1),backing.address().add(n(constant.dataOffset())),n(constant.content().length),n(actor),n(constant.scope().owner()),n(1),n(code("ENUM_SHARED_MODE","EXCLUSIVE")),n(0),n(constant.init()),n(constant.cells()),n(constant.leases()),n(0),n(backing.charge()),n(constant.contract()),n(constant.scope().lifetime()));
            add("DescriptorHeader",n(constant.descriptor()),type.word("kind"),n(constant.type()),n(code("ENUM_VALUE_STATE","LIVE")),n(actor),n(constant.scope().owner()),n(constant.payload()),n(0));
        }
    }
    private static AicException blocked(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean ok,String reason){if(!ok)throw blocked(reason);}
}
