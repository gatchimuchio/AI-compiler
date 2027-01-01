package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import aic.R8TypedCore.Decl;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Type;
import java.io.IOException;
import java.nio.file.*;
import java.util.*;
import java.util.function.Consumer;
import java.util.function.Function;

/** Exact admitted static object in a kernel-loaded ELF image. The bootstrap
 * owns its DP08 metadata; the image's actual PT_LOAD memory is the value backing. */
final class R8LinuxGlobalStorage {
    private R8LinuxGlobalStorage(){}
    static String regionName(String globalId){return "AIC.StaticGlobalRegion/"+globalId;}
    record Source(R8ModuleResolver.ModuleKey module,String global,String type,String storage,String mutability,String initialization,long bytes,long physicalBytes,long alignment,
                  Ref plan,Ref template,Ref initializer,Ref image,Ref contribution,String objectId,String symbol,String nativeName,long virtualAddress,List<Map<String,Object>> activeMembers){
        Source{activeMembers=List.copyOf(activeMembers);}
        boolean writable(){return mutability.equals("mutable");}
    }
    record Observed(Source source,long address,Ref evidence,byte[] readback){Observed{readback=readback.clone();}@Override public byte[] readback(){return readback.clone();}}
    static boolean supportsDeclaration(Graph graph,Decl decl){
        var syntax=decl.syntax();String storage=R8TypedCore.text(syntax,"storage"),mode=R8TypedCore.text(syntax,"mutability"),init=R8TypedCore.text(R8TypedCore.record(syntax.field("initializer")),"kind");
        return supportsValue(graph,decl.type())&&Set.of("DATA","BSS","RODATA").contains(storage)&&Set.of("mutable","immutable").contains(mode)
                &&(!storage.equals("RODATA")||mode.equals("immutable"))&&Set.of("ZERO","CONSTANT").contains(init)&&(!storage.equals("BSS")||init.equals("ZERO"));
    }
    /** Ordinary scalar-only aggregate topology, including discriminated values
     * that require exact active-cell metadata but no descriptor custody. */
    static boolean supportsValue(Graph graph,Type value){return supportsValue(graph,value,new HashMap<>());}
    private static boolean supportsValue(Graph graph,Type value,Map<String,Boolean> memo){
        Boolean known=memo.get(value.id());if(known!=null)return known;boolean supported=value.copyable()&&switch(value.kind()){
            case BOOL,INT,FLOAT->true;
            case ARRAY,VECTOR->supportsValue(graph,graph.type(value.elementTypeId()),memo);
            case RECORD,TUPLE,UNION,VARIANT->value.components().stream().allMatch(component->component.typeId()==null||supportsValue(graph,graph.type(component.typeId()),memo));
            default->false;
        };memo.put(value.id(),supported);return supported;
    }
    static Source retained(R8ModuleResolver.ModuleKey module,Map<String,Object> source,ContentRef planRef,Map<String,Object> plan,
                           Map<String,Object> legal,ContentRef selectedImage,ContentRef contribution,String objectId,Map<String,Object> linked,Function<ContentRef,Map<String,Object>> read,Consumer<Ref> verify){
        String global=Json.text(plan.get("global_id"));same(plan,"kind","NATIVE_GLOBAL_PLAN");require(plan.get("runtime_initializer_binding_ref")==null&&plan.get("static_import_initialization_ref")==null,"Actual static global requires a different runtime initializer route");
        Ref template=ref(plan.get("static_source_ref"));verify.accept(template);Map<String,Object> definition=read.apply(content(template));same(definition,"kind","NATIVE_STATIC_TEMPLATE_SOURCE");same(definition,"global_id",global);same(definition,"symbol_id",plan.get("symbol_id"));same(definition,"template_symbol_id",plan.get("template_symbol_id"));same(definition,"section_id",plan.get("template_section_id"));require(definition.get("native_group_ref")==null,"Actual coalesced static storage admission unavailable");
        Ref staticPlan=ref(definition.get("static_data_plan_ref"));verify.accept(staticPlan);var data=read.apply(content(staticPlan));same(data,"validated_ir",source.get("typed_ir_ref"));var row=Json.object(definition.get("actual_global"));require(Json.array(data.get("globals")).contains(row),"Actual static template source is outside retained DP07 static data plan");same(row,"global_id",global);
        require("global.declare".equals(legal.get("op_id"))&&global.equals(Json.object(legal.get("source")).get("original_id")),"Actual native global is outside retained legal declaration");
        String type=Json.text(row.get("type_id")),storage=Json.text(row.get("storage")),mutability=Json.text(row.get("mutability")),init=Json.text(row.get("initialization"));
        List<Map<String,Object>> active=Json.array(row.get("active_members")).stream().map(Json::object).toList();boolean needsActive=!active.isEmpty();
        same(plan,"runtime_initialization_pending",needsActive);same(definition,"runtime_registration_required",needsActive);same(definition,"native_initialization_state",needsActive?"PENDING_TRUSTED_INITIALIZATION":"TYPED_TEMPLATE");
        require(Set.of("DATA","BSS","RODATA").contains(storage)&&(needsActive?init.equals("PROTECTED_DESCRIPTOR_FIXUP")&&!storage.equals("BSS"):Set.of("TYPED_ZERO","CONSTANT_BYTES").contains(init))&&(!storage.equals("RODATA")||mutability.equals("immutable"))&&Json.array(row.get("relocations")).isEmpty()&&Json.array(row.get("protected_fixups")).isEmpty(),"Actual static template requires a nonordinary or relocated initializer route");
        same(plan,"logical_storage",storage);same(plan,"mutability",mutability);same(plan,"logical_size_bytes",row.get("logical_size_bytes"));same(plan,"alignment_bytes",row.get("alignment_bytes"));long bytes=R8Budget.unsigned(row.get("logical_size_bytes")),alignment=R8Budget.unsigned(row.get("alignment_bytes"));
        long physical=R8Budget.unsigned(definition.get("physical_storage_bytes"));same(plan,"physical_storage_bytes",definition.get("physical_storage_bytes"));same(definition,"elf_empty_anchor",bytes==0);same(plan,"elf_empty_anchor",bytes==0);
        require(physical==Math.max(1,bytes)&&alignment>0&&(alignment&(alignment-1))==0,"Actual static logical extent and linked physical storage differ");
        ContentRef backing=ContentRef.read(row.get("physical_backing_ref"));require(backing.present()||storage.equals("BSS")&&init.equals("TYPED_ZERO"),"Actual static initializer backing unavailable");Ref initializer=backing.present()?guarded(backing):null;if(initializer!=null){verify.accept(initializer);require(initializer.sizeBytes()==bytes,"Actual static initializer extent differs");}
        String symbol=Json.text(plan.get("template_symbol_id"));same(plan,"symbol_id",symbol);same(linked,"kind","NATIVE_LINK_CONTRIBUTION_OBSERVATION");same(linked,"state","OBSERVED");
        var selected=Json.array(linked.get("symbols")).stream().map(Json::object).filter(s->objectId.equals(s.get("object_id"))&&symbol.equals(s.get("symbol_id"))).toList();require(selected.size()==1,"Actual linked static symbol is absent or ambiguous");var nativeSymbol=selected.get(0);require(Set.of("MAP_BYTES_OBSERVED","SYMBOL_BYTES_CORRELATED","MAP_ZERO_FILL_OBSERVED").contains(nativeSymbol.get("state"))&&nativeSymbol.get("owner_evidence")!=null&&R8Budget.unsigned(nativeSymbol.get("size_bytes"))==bytes,"Actual linked static storage symbol source differs");
        return new Source(module,global,type,storage,mutability,init,bytes,physical,alignment,guarded(planRef),template,initializer,guarded(selectedImage),guarded(contribution),objectId,symbol,Json.text(nativeSymbol.get("native_name")),R8Budget.unsigned(nativeSymbol.get("linked_address")),active);
    }
    private record Load(long file,long virtual,long raw,long memory,int flags){boolean contains(long address,long bytes){return address>=virtual&&bytes>0&&address-virtual<=memory&&bytes<=memory-(address-virtual);}}
    private record MapRow(long start,long end,String permissions,long offset,long major,long minor,String inode,String line){boolean contains(long address,long bytes){return start>=0&&end>start&&address>=start&&bytes>0&&bytes<=end-address;}boolean file(FileKey key){return major==key.major()&&minor==key.minor()&&inode.equals(key.inode());}boolean anonymous(){return major==0&&minor==0&&inode.equals("0");}}
    private record FileKey(long major,long minor,String inode){static FileKey read(Path path)throws IOException{var a=Files.readAttributes(path,"unix:dev,ino");long dev=((Number)a.get("dev")).longValue();return new FileKey((dev>>>8&0xfffL)|(dev>>>32&0xfffff000L),(dev&0xffL)|(dev>>>12&0xffffff00L),Long.toUnsignedString(((Number)a.get("ino")).longValue()));}}
    private record Image(Ref ref,Path path,FileKey key,String identity,List<Load> loads,long bias){Image{loads=List.copyOf(loads);}}
    static List<Observed> observe(R8LinuxStartupCoordinator.Target target,List<Source> sources,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        if(sources.isEmpty())return List.of();var local=target.local();var s=local.supervisor();var binding=local.binding();var gate=target.gate();
        try{
            s.nativeActorAuthority().verifyNativeGate(binding.plan().operationId(),gate.proof());var request=s.readNativeAdmissionContent(binding.plan().payload());Ref executable=ref(request.get("executable_or_loader_ref"));String observedMaps=gate.mappings();List<MapRow> maps=maps(observedMaps);Map<Ref,Image> images=new LinkedHashMap<>();long imageCap=binding.grant().profile().cap("artifact_bytes");
            for(Source source:sources){
                check.check();Ref actual=source.image();if(images.containsKey(actual))continue;s.verifyNativeAdmissionReference(actual);
                require(actual.sizeBytes()<=imageCap&&actual.sizeBytes()<=Integer.MAX_VALUE,"Actual admitted ELF image exceeds the bounded static-source readback extent");
                Path path=s.nativeAdmissionPath(actual);FileKey key=FileKey.read(path);String identity=R8FileIdentity.identity(path);byte[] original=s.readNativeArtifactBytes(actual);require(original.length==actual.sizeBytes(),"Actual admitted ELF image readback extent differs from its retained reference");
                var elf=new R8NativeImageReader.Bytes(original,check);require(elf.u32(0)==0x464c457fL&&elf.u8(4)==2&&elf.u8(5)==1&&elf.u16(18)==(binding.grant().target()==R8Product.Target.T_LX?62:binding.grant().target()==R8Product.Target.T_LA?183:243)&&elf.u16(54)==56,"Actual loaded ELF static source differs");if(binding.grant().target()==R8Product.Target.T_LR){long flags=elf.u32(48);require((flags&6)==4&&(flags&~7L)==0,"Actual RV64 static source lacks LP64D ABI flags");}
                long ph=elf.u64(32),population=elf.u16(56);elf.range(ph,Math.multiplyExact(population,56));List<Load> loads=new ArrayList<>();for(long i=0;i<population;i++){long at=ph+i*56;if(elf.u32(at)==1){var load=new Load(elf.u64(at+8),elf.u64(at+16),elf.u64(at+32),elf.u64(at+40),Math.toIntExact(elf.u32(at+4)));elf.range(load.file(),load.raw());loads.add(load);}}require(!loads.isEmpty(),"Actual admitted ELF image has no PT_LOAD mappings");
                long mappedBias=loadBias(loads,maps,key);boolean main=actual.equals(executable);if(main){long entryBias=Math.subtractExact(target.initialStack().entry(),elf.u64(24));require(entryBias>=0&&entryBias==mappedBias&&maps.stream().anyMatch(m->m.file(key)&&m.permissions().charAt(2)=='x'&&m.contains(target.initialStack().entry(),1)),"Actual loaded executable entry or load bias differs from its mapped image");}
                images.put(actual,new Image(actual,path,key,identity,loads,mappedBias));
            }
            List<Observed> result=new ArrayList<>();
            for(Source source:sources){
                check.check();Image image=images.get(source.image());require(image!=null,"Actual static source image admission absent");long physical=source.physicalBytes();require(physical<=binding.grant().profile().cap("per_file_bytes")&&physical<=Integer.MAX_VALUE-8,"Actual static initializer extent exceeds guarded capture");long address=Math.addExact(image.bias(),source.virtualAddress());require(address>0&&address%source.alignment()==0,"Actual loaded global address or alignment differs");var segments=image.loads().stream().filter(l->l.contains(source.virtualAddress(),physical)&&(l.flags()&4)!=0&&(!source.writable()||(l.flags()&2)!=0)).toList();require(segments.size()==1,"Actual loaded static object is outside its ELF PT_LOAD");Load load=segments.get(0);long delta=source.virtualAddress()-load.virtual();
                boolean inZeroFill=source.storage().equals("BSS")&&delta>=load.raw()&&load.memory()>load.raw();var candidates=maps.stream().filter(m->(m.file(image.key())||inZeroFill&&m.anonymous())&&m.contains(address,physical)&&m.permissions().charAt(0)=='r'&&m.permissions().charAt(2)=='-'&&(!source.writable()||m.permissions().charAt(1)=='w')&&(!source.storage().equals("RODATA")||m.permissions().charAt(1)=='-')).toList();require(candidates.size()==1,"Actual loaded static object VMA differs");MapRow mapping=candidates.get(0);boolean mappedFile=mapping.file(image.key())&&Math.addExact(mapping.offset(),address-mapping.start())==Math.addExact(load.file(),delta);
                if(source.storage().equals("BSS")){require(delta>=load.raw()||physical<=load.raw()-delta,"Actual BSS object straddles unverifiable file/zero boundary");boolean zeroTail=delta>=load.raw()&&(mappedFile||mapping.anonymous()&&maps.stream().anyMatch(m->m.file(image.key())&&m.end()==mapping.start()));require(mappedFile||zeroTail,"Actual BSS mapping lacks exact ELF zero-fill provenance");}else require(mappedFile&&delta<=load.raw()&&physical<=load.raw()-delta,"Actual initialized global lacks exact ELF file extent");
                if(source.initializer()!=null)require(source.initializer().sizeBytes()==source.bytes()&&source.initializer().sizeBytes()<=binding.grant().profile().cap("per_file_bytes")&&source.initializer().sizeBytes()<=Integer.MAX_VALUE,"Actual retained ELF initializer exceeds its admitted bounded readback extent");
                byte[] expected=source.initializer()==null?new byte[Math.toIntExact(source.bytes())]:s.readNativeArtifactBytes(source.initializer());require(expected.length==source.bytes(),"Actual retained global initializer extent differs");byte[] physicalRead=gate.read(address,Math.toIntExact(physical));byte[] read=source.bytes()==0?new byte[0]:physicalRead;require(Arrays.equals(expected,read)&&(source.bytes()!=0||physicalRead.length==1&&physicalRead[0]==0),"Actual loaded global initializer or empty anchor differs from admitted typed storage");for(Observed prior:result)require(address>=Math.addExact(prior.address(),prior.source().physicalBytes())||prior.address()>=Math.addExact(address,physical),"Actual independently declared static allocations overlap");
                Ref bytes=s.retainNativeWitnessBytes("linux-native-global-initializer-readback","application/octet-stream",read);Ref anchor=source.bytes()==0?s.retainNativeWitnessBytes("linux-native-empty-global-anchor-readback","application/octet-stream",physicalRead):null;Ref proof=s.retainMetadata("linux-native-global-loaded-storage",Json.obj("kind","ACTUAL_LINUX_NATIVE_GLOBAL_STORAGE_OBSERVATION","identity",binding.plan().identity(),"lease_id",local.lease().leaseId(),"actual_root_gate_ref",gate.proof().evidence().wire(),"actual_initial_stack_ref",target.initialStack().evidence().wire(),"actual_image_ref",image.ref().wire(),"actual_load_bias",Long.toString(image.bias()),"actual_image_identity",image.identity(),"actual_link_contribution_ref",source.contribution().wire(),"actual_global_plan_ref",source.plan().wire(),"actual_static_template_ref",source.template().wire(),"module",source.module().wire(),"global_id",source.global(),"actual_symbol_id",source.symbol(),"actual_native_name",source.nativeName(),"actual_linked_address",Long.toString(source.virtualAddress()),"actual_address",Long.toString(address),"actual_bytes",Long.toString(source.bytes()),"actual_physical_extent",Long.toString(physical),"actual_empty_anchor_ref",anchor==null?null:anchor.wire(),"actual_alignment",Long.toString(source.alignment()),"actual_file_identity",image.identity(),"actual_vma",mapping.line(),"actual_initializer_ref",source.initializer()==null?null:source.initializer().wire(),"actual_readback_ref",bytes.wire(),"actual_initializer_matched",true,"payload_unstarted",true));result.add(new Observed(source,address,proof,read));
            }
            require(observedMaps.equals(gate.mappings()),"Actual static loader mappings changed during registration");for(Image image:images.values())require(image.identity().equals(R8FileIdentity.identity(image.path()))&&image.key().equals(FileKey.read(image.path())),"Actual static loader image identity changed during registration");return List.copyOf(result);
        }catch(IOException|RuntimeException failure){var unavailable=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Linux protected global load registration unresolved",true);unavailable.addSuppressed(failure);throw unavailable;}
    }
    private static long loadBias(List<Load> loads,List<MapRow> maps,FileKey key){
        Set<Long> biases=new LinkedHashSet<>();for(Load load:loads)if(load.raw()>0)for(MapRow mapping:maps)if(mapping.file(key)&&mapping.offset()<=load.file()&&load.file()-mapping.offset()<mapping.end()-mapping.start())biases.add(Math.subtractExact(Math.addExact(mapping.start(),load.file()-mapping.offset()),load.virtual()));
        require(!biases.isEmpty(),"Actual retained ELF image has no mapped PT_LOAD file coordinate");require(biases.size()==1,"Actual retained ELF image maps at multiple or inconsistent load biases");return biases.iterator().next();
    }
    private static List<MapRow> maps(String text){return text.lines().map(line->{String[] row=line.trim().split("\\s+",6),range=row[0].split("-"),dev=row[3].split(":");return new MapRow(Long.parseUnsignedLong(range[0],16),Long.parseUnsignedLong(range[1],16),row[1],Long.parseUnsignedLong(row[2],16),Long.parseLong(dev[0],16),Long.parseLong(dev[1],16),row[4],line);}).toList();}
    private static Ref ref(Object raw){return guarded(ContentRef.read(raw));}
    private static Ref guarded(ContentRef c){require(c.present(),"Actual native global reference unavailable");return new Ref(c.artifactId(),c.sha256(),c.sizeBytes(),c.mediaType(),c.location());}
    private static ContentRef content(Ref r){return ContentRef.present(r.artifactId(),r.mediaType(),r.sizeBytes(),r.sha256(),r.location());}
    private static void same(Map<String,Object> actual,String key,Object value){require(Objects.equals(actual.get(key),value),"Actual native global lineage differs: "+key);}
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
