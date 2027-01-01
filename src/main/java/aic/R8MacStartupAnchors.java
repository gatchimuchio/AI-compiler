package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.util.*;
import java.util.function.Function;

/** Exact linked Mach runtime admission anchors and independently observed TLVP
 * cells in the owned stopped executable. A linked descriptor is not a resolved
 * worker TLS slot and cannot establish runtime readiness by itself. */
final class R8MacStartupAnchors {
    private record Anchor(Map<String,Object> row,long address,long bytes,long descriptor,long template,long offset,List<Binding> bindings,Resolver resolver){}
    private record Binding(long codeAddress,byte[] code,long pointerAddress,long linkedPointer){}
    private record Resolver(String provider,ContentRef image,Path filePath,String fileIdentity,String headerSha256,long linkedBase,long address,byte[] instructionBytes,List<String> reexports){}
    private final ContentRef executable,contribution;
    private final Path path;
    private final String identity;
    private final long preferred,base,slide,entry;
    private final byte[] file;
    private final Map<String,Object> structure;
    private final List<Anchor> anchors;

    private R8MacStartupAnchors(ContentRef executable,ContentRef contribution,Path path,String identity,long preferred,long base,long entry,byte[] file,Map<String,Object> structure,List<Anchor> anchors){
        this.executable=executable;this.contribution=contribution;this.path=path;this.identity=identity;this.preferred=preferred;this.base=base;slide=Math.subtractExact(base,preferred);
        this.entry=entry;this.file=file;this.structure=structure;this.anchors=List.copyOf(anchors);
    }
    static R8MacStartupAnchors admit(R8ExecutionGuard.Spec spec,R8Policy.Grant grant,Map<String,Object> rootImage,R8SymbolJson.Checkpoint check){
        require(spec.control().get("actualGuardSupervisor") instanceof R8GuardSupervisor&&spec.control().get("actualNativeEffectLease") instanceof R8EffectBroker.Lease,"Actual protected Darwin startup lease unavailable");
        var supervisor=(R8GuardSupervisor)spec.control().get("actualGuardSupervisor");var lease=(R8EffectBroker.Lease)spec.control().get("actualNativeEffectLease");
        require(grant.host()==R8Product.Host.MACOS&&lease.plan.operationId().equals(spec.operationId())&&lease.plan.identity().equals(supervisor.nativeAdmissionScope().identity()),"Actual Darwin startup admission scope differs");
        var request=supervisor.readNativeAdmissionContent(lease.plan.payload());
        require("EXE".equals(request.get("artifact_kind")),"Actual Darwin shared consumer requires a separate dynamically loaded anchor gate");
        ContentRef executable=ContentRef.read(request.get("executable_or_loader_ref"));Path path=Path.of(spec.argv().get(0));
        require(executable.sha256().equals(spec.control().get("executableSha256"))&&supervisor.nativeAdmissionPath(ref(executable)).equals(path),"Actual guarded Mach executable differs from startup plan");
        byte[] file=supervisor.readNativeArtifactBytes(ref(executable));require(file.length==executable.sizeBytes()&&Archive.sha256(file).equals(executable.sha256()),"Actual retained Mach executable bytes differ");
        var structure=R8NativeImageReader.read(grant.target(),R8Product.ArtifactKind.EXE,file,grant.profile().cap("artifact_bytes"),check);
        var runner=supervisor.readNativeAdmissionContent(ref(ContentRef.read(request.get("runner_ref"))));Function<ContentRef,Map<String,Object>> read=r->supervisor.readNativeAdmissionContent(ref(r));
        var linked=R8NativeRunnerPreparation.validateLinkEvidence(Json.object(runner.get("native_link_evidence")),executable,grant.target(),lease.plan.identity(),read);
        Map<String,Object> contribution=read.apply(linked.contribution());
        require("NATIVE_LINK_CONTRIBUTION_OBSERVATION".equals(contribution.get("kind"))&&"OBSERVED".equals(contribution.get("state"))&&linked.original().wire().equals(contribution.get("image_ref")),"Actual Mach linker contribution differs");
        Map<String,Object> closure=read.apply(linked.dependencyClosure());
        require("NativeDependencyClosure".equals(closure.get("kind"))&&grant.target().id.equals(closure.get("target"))&&linked.original().wire().equals(closure.get("root_image_ref")),"Actual Mach loader dependency closure differs");
        long preferred=R8Budget.unsigned(rootImage.get("linked_image_base")),base=R8Budget.unsigned(rootImage.get("actual_image_base")),slide=Math.subtractExact(base,preferred);
        long entry=Math.addExact(number(structure.get("entry")),slide);
        require(entry==number(rootImage.get("actual_entry_address")),"Actual Mach root entry coordinate differs");
        var symbols=Json.array(contribution.get("symbols")).stream().map(Json::object).toList();
        var relocations=Json.array(contribution.get("relocations")).stream().map(Json::object).toList();
        List<Anchor> anchors=new ArrayList<>();Set<String> names=new HashSet<>();Set<Long> slots=new HashSet<>();
        for(Object raw:Json.array(contribution.get("runtime_loader_admissions"))){
            check.check();var row=Json.object(raw);String symbol=Json.text(row.get("symbol_id")),object=Json.text(row.get("object_id"));
            long bytes=number(row.get("size_bytes")),address=number(row.get("linked_address"));
            require(symbol.endsWith("-loader-admission")&&names.add(object+"/"+symbol)&&slots.add(address)&&"OBSERVED".equals(row.get("state"))&&"NOT_RUN".equals(row.get("loader_publication"))
                    &&bytes==R8NativeLoaderRoot.BYTES&&Archive.sha256(new byte[R8NativeLoaderRoot.BYTES]).equals(row.get("empty_template_sha256"))&&address-preferred==number(row.get("image_relative_address")),
                    "Actual Mach startup anchor contribution unavailable or repeated");
            require(section(file,"__TEXT","__const",address,bytes,0),"Actual Mach startup anchor is not in the exact linked read-only data section");
            require(Arrays.equals(new byte[R8NativeLoaderRoot.BYTES],linkedBytes(file,structure,address,bytes)),"Actual linked startup anchor is not the virgin template");
            String tlsId=symbol.substring(0,symbol.length()-"-loader-admission".length());
            var descriptorSymbol=unique(symbols,object,tlsId,24);var templateSymbol=unique(symbols,object,tlsId+"-template",8);
            long descriptor=number(descriptorSymbol.get("linked_address")),template=number(templateSymbol.get("linked_address"));
            require(section(file,null,"__thread_vars",descriptor,24,19)&&section(file,null,"__thread_data",template,8,17),"Actual Mach root descriptor or eight-byte TLS template section differs");
            Map<String,Object> fact=descriptor(structure,descriptor);
            require(number(fact.get("template_address"))==template&&"0".equals(fact.get("initial_key"))&&Arrays.equals(new byte[8],linkedBytes(file,structure,template,8)),"Actual Mach root TLV template coordinate or initial bytes differ");
            long offset=number(fact.get("template_offset"));Map<Long,Binding> bindings=new LinkedHashMap<>();
            for(var reloc:relocations){
                if(!(reloc.get("actual_tls_link_binding") instanceof Map<?,?>))continue;var proof=Json.object(reloc.get("actual_tls_link_binding"));
                if(!object.equals(proof.get("target_object_id"))||!tlsId.equals(proof.get("target_symbol_id")))continue;
                require("DYNAMIC_FIELD_BINDING_OBSERVED".equals(reloc.get("state"))&&Set.of("D15-TLS-MAC-X64-TLV","D15-TLS-MAC-A64-TLVP").contains(proof.get("recipe"))
                        &&descriptor==number(proof.get("descriptor_address"))&&template==number(proof.get("template_address"))&&offset==number(proof.get("template_offset"))
                        &&"NOT_RUN".equals(proof.get("runtime_tls_observation")),"Actual linked Mach root TLVP recipe differs");
                long site=number(proof.get("recipe_address")),pointer=number(proof.get("tlv_pointer_address"));byte[] code=HexFormat.of().parseHex(Json.text(proof.get("recipe_bytes")));
                require(section(file,null,"__thread_ptrs",pointer,8,20)&&Arrays.equals(code,linkedBytes(file,structure,site,code.length)),"Actual linked Mach root TLVP code or pointer section differs");
                long pointerWord=word(linkedBytes(file,structure,pointer,8),0);var binding=new Binding(site,code,pointer,pointerWord);var previous=bindings.putIfAbsent(site,binding);
                require(previous==null||previous.pointerAddress()==pointer&&previous.linkedPointer()==pointerWord&&Arrays.equals(previous.code(),code),"Actual linked paired Mach TLVP recipe observations differ");
            }
            require(!bindings.isEmpty(),"Actual emitted Mach runtime root has no proved linked TLVP resolver access");
            var thunk=Json.object(fact.get("thunk_fixup"));Resolver resolver=resolver(supervisor,grant,closure,Json.text(thunk.get("provider")),Json.text(thunk.get("name")),check);
            anchors.add(new Anchor(row,address,bytes,descriptor,template,offset,List.copyOf(bindings.values()),resolver));
        }
        require(!anchors.isEmpty(),"Actual Mach runtime loader anchor population unavailable");
        return new R8MacStartupAnchors(executable,linked.contribution(),path,R8FileIdentity.identity(path),preferred,base,entry,file,structure,anchors);
    }
    Map<String,Object> observeInitial(R8MacNative.TargetTask task,R8MacBootstrapPins.Selection sdk,R8SymbolJson.Checkpoint check)throws Exception{
        task.verify();require(identity.equals(R8FileIdentity.identity(path)),"Actual guarded Mach executable identity changed");
        List<Map<String,Object>> observed=new ArrayList<>();
        for(Anchor anchor:anchors){
            check.check();long address=actual(anchor.address()),descriptor=actual(anchor.descriptor()),template=actual(anchor.template());
            byte[] virgin=read(task,sdk,address,Math.toIntExact(anchor.bytes()),1,2,check);require(Arrays.equals(virgin,new byte[R8NativeLoaderRoot.BYTES]),"Actual stopped Mach runtime anchor is not virgin");
            byte[] tlv=read(task,sdk,descriptor,24,1,4,check),initial=linkedBytes(file,structure,anchor.descriptor(),24);
            require(Arrays.equals(tlv,initial)&&word(tlv,8)==0&&word(tlv,16)==anchor.offset(),"Actual stopped Mach TLV descriptor differs from pre-fixup linked source");
            byte[] zero=read(task,sdk,template,8,1,4,check);require(Arrays.equals(zero,new byte[8]),"Actual stopped Mach TLS template is not virgin");
            List<Map<String,Object>> bindings=new ArrayList<>();
            for(Binding binding:anchor.bindings()){
                long code=actual(binding.codeAddress()),pointer=actual(binding.pointerAddress());byte[] raw=read(task,sdk,pointer,8,1,4,check);
                require(word(raw,0)==binding.linkedPointer()&&Arrays.equals(binding.code(),read(task,sdk,code,binding.code().length,5,2,check)),"Actual stopped Mach TLVP pointer or resolver call bytes differ");
                bindings.add(Json.obj("actual_code_address",Long.toString(code),"actual_code_sha256",Archive.sha256(binding.code()),"actual_pointer_address",Long.toString(pointer),"actual_pre_fixup_word",Long.toUnsignedString(word(raw,0))));
            }
            observed.add(Json.obj("object_id",anchor.row().get("object_id"),"symbol_id",anchor.row().get("symbol_id"),"actual_anchor_address",Long.toString(address),"actual_anchor_bytes",Long.toString(anchor.bytes()),
                    "actual_virgin_anchor_sha256",Archive.sha256(virgin),"actual_tlv_descriptor_address",Long.toString(descriptor),"actual_tlv_descriptor_sha256",Archive.sha256(tlv),"actual_template_address",Long.toString(template),
                    "actual_template_offset",Long.toString(anchor.offset()),"actual_initial_key","0","actual_tlvp_bindings",bindings,"actual_locked_tlv_resolver_source",anchor.resolver()==null?null:anchor.resolver().image().wire()));
        }
        task.verify();check.check();
        return Json.obj("kind","ACTUAL_DARWIN_INITIAL_LINKED_LOADER_ANCHORS","actual_image_ref",executable.wire(),"actual_contribution_ref",contribution.wire(),"actual_image_base",Long.toString(base),
                "linked_image_base",Long.toString(preferred),"actual_entry_address",Long.toString(entry),"actual_anchors",observed,"actual_runtime_anchor_published",false,"actual_worker_tls_slot_resolved",false);
    }
    /** Read actual post-fixup TLVP and descriptor coordinates from a stopped
     * primary thread at the linked entry. This observes the loader data; it
     * does not by itself prove how the process reached this stop. */
    Map<String,Object> observeApplied(R8MacNative.TargetTask task,R8MacBootstrapPins.Selection sdk,R8Policy.Grant grant,long thread,R8SymbolJson.Checkpoint check)throws Exception{
        var before=task.primaryThreadState(sdk,grant.target());require(before.id()==thread&&before.pc()==entry,"Actual Darwin held post-loader entry PC differs");
        var dyld=task.observeDyld(sdk,grant.target(),grant.profile().cap("record_count"),grant.profile().cap("per_file_bytes"));
        require(Boolean.TRUE.equals(dyld.get("libsystem_initialized"))&&"DYLD_IMAGE_ARRAY_OBSERVED".equals(dyld.get("state")),"Actual Darwin loader completion state unavailable");
        List<Map<String,Object>> observed=new ArrayList<>();
        for(Anchor anchor:anchors){
            check.check();long address=actual(anchor.address()),descriptor=actual(anchor.descriptor());byte[] virgin=read(task,sdk,address,Math.toIntExact(anchor.bytes()),1,2,check),
                    raw=read(task,sdk,descriptor,24,1,4,check);
            long thunk=word(raw,0),key=word(raw,8),offset=word(raw,16);
            require(Arrays.equals(virgin,new byte[R8NativeLoaderRoot.BYTES])&&thunk>0&&offset==anchor.offset(),"Actual loaded Mach anchor or TLV descriptor differs");
            var executableMapping=task.nextRegion(thunk,sdk);require(executableMapping!=null&&executableMapping.includes(thunk,1)&&(executableMapping.protection()&7)==5,"Actual loaded TLV thunk executable mapping unavailable");
            List<Map<String,Object>> cells=new ArrayList<>();
            for(Binding binding:anchor.bindings()){
                long pointer=actual(binding.pointerAddress()),code=actual(binding.codeAddress());
                require(word(read(task,sdk,pointer,8,1,4,check),0)==descriptor&&Arrays.equals(binding.code(),read(task,sdk,code,binding.code().length,5,2,check)),"Actual dyld-applied TLVP pointer or code differs");
                cells.add(Json.obj("actual_pointer_address",Long.toString(pointer),"actual_descriptor_pointer",Long.toString(descriptor),"actual_code_address",Long.toString(code)));
            }
            Map<String,Object> resolved=observeResolver(anchor.resolver(),dyld,task,sdk,grant,thunk,check);
            observed.add(Json.obj("object_id",anchor.row().get("object_id"),"symbol_id",anchor.row().get("symbol_id"),"actual_anchor_address",Long.toString(address),"actual_anchor_sha256",Archive.sha256(virgin),
                    "actual_tlv_descriptor_address",Long.toString(descriptor),"actual_tlv_thunk_address",Long.toString(thunk),"actual_tlv_thunk_mapping_path",task.mappedFile(thunk),"actual_tlv_key",Long.toUnsignedString(key),
                    "actual_template_offset",Long.toString(offset),"actual_descriptor_sha256",Archive.sha256(raw),"actual_applied_tlvp_cells",cells,"actual_resolver_identity_proved",resolved!=null,"actual_resolver_observation",resolved));
        }
        require(before.equals(task.primaryThreadState(sdk,grant.target())),"Actual held Darwin post-loader thread state changed");
        return Json.obj("kind","ACTUAL_DARWIN_APPLIED_TLVP_OBSERVATION","actual_image_ref",executable.wire(),"actual_contribution_ref",contribution.wire(),"actual_primary_thread",Long.toUnsignedString(thread),
                "actual_entry_address",Long.toString(entry),"actual_dyld_state",dyld,"actual_anchors",observed,"actual_payload_unexecuted_proved",false,"actual_worker_tls_slot_resolved",false,"actual_runtime_anchor_published",false);
    }
    /** Follow exact locked Mach reexports. Actual resolver functions and weak
     * dynamic alternatives need a distinct live-loader observation. */
    private static Resolver resolver(R8GuardSupervisor supervisor,R8Policy.Grant grant,Map<String,Object> closure,String provider,String name,R8SymbolJson.Checkpoint check){
        var dependencies=Json.array(closure.get("actual_dependencies")).stream().map(Json::object).toList();Set<String> seen=new HashSet<>();List<String> reexports=new ArrayList<>();
        for(;;){
            check.check();String selected=provider,symbol=name;require(seen.add(selected+"\0"+symbol),"Actual Mach TLV resolver reexport cycle");
            var matches=dependencies.stream().filter(row->selected.equals(row.get("loader_name"))).toList();
            require(matches.size()==1,"Actual Mach TLV resolver is outside the retained dependency lock");
            var dependency=matches.get(0);var observation=Json.object(dependency.get("actual_native_observation"));var exports=Json.array(observation.get("exports")).stream().map(Json::object).filter(row->symbol.equals(row.get("name"))).toList();
            if(exports.size()!=1)return null;var export=exports.get(0);
            if(export.get("provider") instanceof String next){reexports.add(selected+"/"+symbol);provider=next;name=Json.text(export.get("import_name"));continue;}
            if(export.get("address")==null||export.get("resolver")!=null||Boolean.TRUE.equals(export.get("weak"))||!"0".equals(export.get("kind")))return null;
            ContentRef image=ContentRef.read(dependency.get("actual_image_ref"));byte[] bytes=supervisor.readNativeArtifactBytes(ref(image));
            require(image.sizeBytes()==bytes.length&&image.sha256().equals(Archive.sha256(bytes))&&R8NativeImageReader.readDependency(grant.target(),bytes,grant.profile().cap("artifact_bytes"),check).equals(observation),"Actual independent Mach TLV resolver image differs");
            long base=number(Json.array(observation.get("regions")).stream().map(Json::object).filter(r->"__TEXT".equals(r.get("id"))&&Boolean.TRUE.equals(r.get("execute"))).findFirst().orElseThrow().get("address")),address=number(export.get("address"));
            int length=grant.target()==R8Product.Target.T_MX?1:4;boolean executable=Json.array(observation.get("regions")).stream().map(Json::object).anyMatch(r->{long s=number(r.get("address")),n=number(r.get("file_bytes"));return Boolean.TRUE.equals(r.get("execute"))&&address>=s&&address-s<=n-length;});
            require(executable,"Actual locked Mach TLV resolver entry is not executable file bytes");
            int header=32+ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt(20);
            require(header>=32&&header<=bytes.length,"Actual locked Mach TLV resolver header extent differs");
            var acquired=Json.object(supervisor.readNativeAdmissionContent(ref(ContentRef.read(dependency.get("actual_acquisition_ref")))).get("actual_acquisition"));
            return new Resolver(selected,image,Path.of(Json.text(acquired.get("absolute_path"))),Json.text(acquired.get("file_identity")),Archive.sha256(Arrays.copyOf(bytes,header)),base,address,linkedBytes(bytes,observation,address,length),List.copyOf(reexports));
        }
    }
    /** Exact standalone loaded provider. Shared-cache transformations are
     * intentionally unresolved until the target cache identity/export proof
     * is independently produced. */
    private static Map<String,Object> observeResolver(Resolver resolver,Map<String,Object> dyld,R8MacNative.TargetTask task,R8MacBootstrapPins.Selection sdk,R8Policy.Grant grant,long thunk,R8SymbolJson.Checkpoint check)throws Exception{
        if(resolver==null)return null;
        var images=Json.array(dyld.get("images")).stream().map(Json::object).filter(r->resolver.provider().equals(r.get("path"))).toList();
        if(images.size()!=1||!resolver.headerSha256().equals(images.get(0).get("actual_mach_header_and_load_commands_sha256")))return null;
        Path actual=Path.of(task.mappedFile(thunk)).toRealPath();if(!actual.equals(resolver.filePath().toRealPath()))return null;
        grant.requireRoot(R8Policy.RootAccess.READ_ONLY,actual,true);require(resolver.fileIdentity().equals(R8FileIdentity.identity(actual)),"Actual locked Mach TLV resolver file identity changed");
        long base=number(images.get(0).get("load_address"));long address=Math.addExact(base,Math.subtractExact(resolver.address(),resolver.linkedBase()));
        require(address==thunk&&Arrays.equals(resolver.instructionBytes(),task.remoteBytes(address,resolver.instructionBytes().length)),"Actual loaded Mach TLV resolver symbol address or bytes differ");check.check();
        return Json.obj("actual_locked_resolver_image_ref",resolver.image().wire(),"actual_provider",resolver.provider(),"actual_provider_header_sha256",resolver.headerSha256(),"actual_provider_vnode",actual.toString(),"actual_provider_file_identity",resolver.fileIdentity(),
                "actual_resolver_address",Long.toString(address),"actual_resolver_instruction_sha256",Archive.sha256(resolver.instructionBytes()),"actual_locked_reexport_chain",resolver.reexports());
    }
    private long actual(long linked){return Math.addExact(linked,slide);}
    private byte[] read(R8MacNative.TargetTask task,R8MacBootstrapPins.Selection sdk,long address,int bytes,int required,int denied,R8SymbolJson.Checkpoint check)throws Exception{
        byte[] data=new byte[bytes];for(int done=0;done<bytes;){check.check();long at=Math.addExact(address,done);var region=task.nextRegion(at,sdk);
            require(region!=null&&region.includes(at,1)&&(region.protection()&required)==required&&(region.protection()&denied)==0&&Path.of(task.mappedFile(at)).toRealPath().equals(path.toRealPath()),"Actual Mach anchor, TLS or code mapping differs from exact root file");
            int count=Math.toIntExact(Math.min(Math.min(bytes-done,65536L),region.bytes()-(at-region.address())));byte[] chunk=task.remoteBytes(at,count);System.arraycopy(chunk,0,data,done,count);done+=count;}
        return data;
    }
    private static Map<String,Object> unique(List<Map<String,Object>> rows,String object,String symbol,long size){
        var selected=rows.stream().filter(r->object.equals(r.get("object_id"))&&symbol.equals(r.get("symbol_id"))).toList();
        require(selected.size()==1&&selected.get(0).get("owner_evidence")!=null&&Set.of("MAP_BYTES_OBSERVED","SYMBOL_BYTES_CORRELATED").contains(selected.get(0).get("state"))&&number(selected.get(0).get("size_bytes"))==size,"Actual Mach TLS source symbol placement unavailable: "+symbol);
        return selected.get(0);
    }
    private static Map<String,Object> descriptor(Map<String,Object> structure,long address){
        List<Map<String,Object>> found=new ArrayList<>();
        for(Object raw:Json.array(structure.get("tls"))){var section=Json.object(raw);if(section.get("descriptors") instanceof List<?>)for(Object value:Json.array(section.get("descriptors"))){var row=Json.object(value);if(number(row.get("address"))==address)found.add(row);}}
        require(found.size()==1,"Actual linked Mach root TLV descriptor differs");return found.get(0);
    }
    private static byte[] linkedBytes(byte[] file,Map<String,Object> structure,long address,long bytes){
        var selected=Json.array(structure.get("regions")).stream().map(Json::object).filter(r->{long at=number(r.get("address")),extent=number(r.get("file_bytes"));return address>=at&&address-at<=extent&&bytes<=extent-(address-at);}).toList();
        require(selected.size()==1,"Actual linked Mach byte extent ambiguous or unavailable");var region=selected.get(0);long at=Math.addExact(number(region.get("file_offset")),address-number(region.get("address")));
        require(at>=0&&bytes>0&&at<=file.length-bytes,"Actual linked Mach file coordinate differs");return Arrays.copyOfRange(file,Math.toIntExact(at),Math.toIntExact(at+bytes));
    }
    private static boolean section(byte[] file,String segment,String name,long address,long bytes,long kind){
        ByteBuffer b=ByteBuffer.wrap(file).order(ByteOrder.LITTLE_ENDIAN);int commands=b.getInt(16),at=32,matches=0;
        for(int i=0;i<commands;i++){int command=b.getInt(at),size=b.getInt(at+4);if(command==0x19){int count=b.getInt(at+64);for(int j=0;j<count;j++){int q=at+72+80*j;long base=b.getLong(q+32),extent=b.getLong(q+40);int flags=b.getInt(q+64);
                    if(name.equals(text(file,q))&&(segment==null||segment.equals(text(file,q+16)))&&(flags&255)==kind&&(flags&0x80000400)==0&&address>=base&&address-base<=extent&&bytes<=extent-(address-base))matches++;}}at+=size;}
        return matches==1;
    }
    private static String text(byte[] bytes,int at){int end=at;while(end<at+16&&bytes[end]!=0)end++;return new String(bytes,at,end-at,java.nio.charset.StandardCharsets.US_ASCII);}
    private static long word(byte[] data,int at){return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).getLong(at);}
    private static long number(Object value){return R8Budget.unsigned(value);}
    private static Ref ref(ContentRef c){require(c.present(),"Actual Mach startup source unavailable");return new Ref(c.artifactId(),c.sha256(),c.sizeBytes(),c.mediaType(),c.location());}
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
