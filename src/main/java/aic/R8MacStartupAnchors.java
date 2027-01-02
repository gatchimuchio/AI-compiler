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
    private final Map<String,Object> structure,closure;
    private final List<Anchor> anchors;

    private R8MacStartupAnchors(ContentRef executable,ContentRef contribution,Path path,String identity,long preferred,long base,long entry,byte[] file,Map<String,Object> structure,Map<String,Object> closure,List<Anchor> anchors){
        this.executable=executable;this.contribution=contribution;this.path=path;this.identity=identity;this.preferred=preferred;this.base=base;slide=Math.subtractExact(base,preferred);
        this.entry=entry;this.file=file;this.structure=structure;this.closure=closure;this.anchors=List.copyOf(anchors);
    }
    ContentRef executable(){return executable;}
    Ref contributionRef(){return ref(contribution);}
    Path path(){return path;}
    long preferredBase(){return preferred;}
    long actualBase(){return base;}
    /** Resolve bytes only from the retained, independently parsed Mach image. */
    byte[] linkedBytes(long address,int bytes,boolean executableRange){
        require(bytes>0&&address>=preferred,"Actual Darwin linked callback coordinate differs");
        List<Map<String,Object>> matches=Json.array(structure.get("regions")).stream().map(Json::object).filter(region->{
            long start=number(region.get("address")),extent=number(region.get("file_bytes"));
            return address>=start&&address-start<=extent&&bytes<=extent-(address-start)
                    &&Boolean.TRUE.equals(region.get("read"))&&!Boolean.TRUE.equals(region.get("write"))
                    &&Boolean.valueOf(executableRange).equals(region.get("execute"));
        }).toList();
        require(matches.size()==1,"Actual Darwin callback range is not in one exact linked image protection region");
        return linkedBytes(file,structure,address,bytes);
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
        var text=Json.array(structure.get("regions")).stream().map(Json::object).filter(r->"__TEXT".equals(r.get("id"))).toList();require(text.size()==1,"Actual retained Mach text region differs");
        long preferred=number(text.get(0).get("address")),base=rootImage==null?preferred:R8Budget.unsigned(rootImage.get("actual_image_base")),slide=Math.subtractExact(base,preferred);
        long entry=Math.addExact(number(structure.get("entry")),slide);
        if(rootImage!=null)require(preferred==number(rootImage.get("linked_image_base"))&&entry==number(rootImage.get("actual_entry_address")),"Actual Mach root entry coordinate differs");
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
        return new R8MacStartupAnchors(executable,linked.contribution(),path,R8FileIdentity.identity(path),preferred,base,entry,file,structure,closure,anchors);
    }
    Map<String,Object> selectedSource(R8ExecutionGuard.Spec spec,R8Policy.Grant grant,R8MacBootstrapPins.Selection sdk,R8MacBootstrapPins.Debugger debugger,R8SymbolJson.Checkpoint check)throws Exception{
        require(anchors.stream().allMatch(anchor->anchor.resolver()!=null),"Actual approved Darwin TLV resolver source unavailable before native creation");
        var linked=prepareAdvance(spec,grant,sdk,debugger,null,check);require(linked.barriers().size()==1,"Actual Darwin generated initializer startup route not constructed");
        return Json.obj("kind","ACTUAL_DARWIN_LINKED_STARTUP_SOURCE_ADMISSION","actual_executable_ref",executable.wire(),"actual_contribution_ref",contribution.wire(),"actual_executable_identity",identity,"linked_image_base",Long.toString(preferred),"linked_entry",Long.toString(entry-slide),"actual_sdk_source_sha256",sdk.source().sha256(),"actual_approved_system_dependencies",linked.evidence().get("actual_approved_system_dependencies"),"actual_linked_loader_anchors",anchors.stream().map(a->Json.obj("object_id",a.row().get("object_id"),"symbol_id",a.row().get("symbol_id"),"linked_address",Long.toString(a.address()),"linked_descriptor",Long.toString(a.descriptor()),"linked_template",Long.toString(a.template()),"linked_template_offset",Long.toString(a.offset()),"actual_locked_resolver_image_ref",a.resolver().image().wire(),"actual_locked_resolver_provider",a.resolver().provider(),"linked_resolver_symbol",Long.toString(a.resolver().address()))).toList(),"actual_target_image_observed",false);
    }
    record AdvancePlan(List<Long> barriers,Map<String,Object> evidence){
        AdvancePlan{barriers=List.copyOf(barriers);evidence=Map.copyOf(evidence);}
    }
    record ResolvableAnchor(String key,Map<String,Object> source,long address,long descriptor,long thunk,Map<String,Object> actualBinding){
        ResolvableAnchor{source=Collections.unmodifiableMap(new LinkedHashMap<>(source));actualBinding=Collections.unmodifiableMap(new LinkedHashMap<>(actualBinding));}
    }
    record StartupCall(ContentRef abi,ContentRef entry,ContentRef plan,long callAddress,long continuation,long callee,long planAddress,byte[] code,byte[] planBytes,Map<String,Object> observation){
        StartupCall{code=code.clone();planBytes=planBytes.clone();observation=Collections.unmodifiableMap(new LinkedHashMap<>(observation));}
    }
    /** Physical CallPlan source is resolved only from the exact independently
     * linked root image. A raw address supplied by a receipt is never authority. */
    Map<String,Object> observePrivateCallPlan(R8GuardSupervisor supervisor,R8MacNative.TargetTask task,R8MacBootstrapPins.Selection sdk,long address,byte[] bytes,R8SymbolJson.Checkpoint check)throws Exception{
        require(bytes.length==R8NativeHelperPlans.CALL_PLAN_BYTES&&identity.equals(R8FileIdentity.identity(path)),"Actual Darwin immutable CallPlan source extent differs");
        Map<String,Object> linked=supervisor.readNativeAdmissionContent(ref(contribution));List<Map<String,Object>> selected=Json.array(linked.get("immutable_private_call_plans")).stream().map(Json::object).filter(r->"READ_ONLY_BYTES_OBSERVED".equals(r.get("state"))&&actual(number(r.get("linked_address")))==address).toList();
        require(selected.size()==1,"Actual Darwin immutable CallPlan lacks exact linked source");var row=selected.get(0);ContentRef source=ContentRef.read(row.get("plan_bytes_ref")),callPlan=ContentRef.read(row.get("call_plan_ref"));long virtual=number(row.get("linked_address"));
        require(source.present()&&source.sizeBytes()==bytes.length&&source.sha256().equals(row.get("actual_linked_sha256"))&&Arrays.equals(bytes,supervisor.readNativeAdmissionBytes(ref(source)))&&Arrays.equals(bytes,linkedBytes(file,structure,virtual,bytes.length)),"Actual Darwin CallPlan bytes differ from locked image or plan");
        var region=Json.array(structure.get("regions")).stream().map(Json::object).filter(r->{long base=number(r.get("address")),extent=number(r.get("file_bytes"));return virtual>=base&&virtual-base<=extent&&bytes.length<=extent-(virtual-base);}).toList();
        require(region.size()==1&&Math.addExact(number(region.get(0).get("file_offset")),virtual-number(region.get(0).get("address")))==number(row.get("file_offset")),"Actual Darwin immutable CallPlan file coordinate differs");
        var physical=task.nextRegion(address,sdk);require(physical!=null&&physical.includes(address,bytes.length)&&(physical.protection()&3)==1&&Arrays.equals(bytes,read(task,sdk,address,bytes.length,1,2,check)),"Actual held Darwin immutable CallPlan readback differs");
        var plan=supervisor.readNativeAdmissionContent(ref(callPlan));require("AIC.PrivateFunctionCallPlan/1".equals(plan.get("schema"))&&source.equals(ContentRef.read(plan.get("plan_bytes_ref")))&&R8Budget.unsigned(plan.get("function_registry_index"))==word(bytes,16),"Actual Darwin immutable CallPlan function identity differs");
        return Json.obj("actual_pinned_image_ref",executable.wire(),"actual_link_contribution_ref",contribution.wire(),"actual_call_plan_ref",callPlan.wire(),"actual_call_plan_bytes_ref",ref(source).wire(),"object_id",row.get("object_id"),"symbol_id",row.get("symbol_id"),"actual_image_slide",Long.toString(slide),"actual_linked_address",Long.toString(virtual),"actual_file_offset",row.get("file_offset"),"actual_mapping_address",Long.toString(physical.address()),"actual_mapping_protection",Integer.toString(physical.protection()),"actual_target_sha256",Archive.sha256(bytes));
    }
    StartupCall startupCall(R8ExecutionGuard.Spec spec,R8Policy.Grant grant,R8GuardSupervisor supervisor,R8MacNative.TargetTask task,R8MacBootstrapPins.Selection sdk,R8SymbolJson.Checkpoint check)throws Exception{
        boolean arm=grant.target()==R8Product.Target.T_MA;
        require((arm||grant.target()==R8Product.Target.T_MX)&&task.primaryThreadState(sdk,grant.target()).pc()==entry,"Actual held Darwin EXE startup-call barrier differs");
        var lease=(R8EffectBroker.Lease)spec.control().get("actualNativeEffectLease");var request=supervisor.readNativeAdmissionContent(lease.plan.payload());var runner=supervisor.readNativeAdmissionContent(ref(ContentRef.read(request.get("runner_ref"))));
        ContentRef abi=ContentRef.read(runner.get("abi_witness_plan_ref"));var witness=supervisor.readNativeAdmissionContent(ref(abi));require("NATIVE_ABI_WITNESS_PLAN".equals(witness.get("kind"))&&grant.target().id.equals(witness.get("target_id"))&&executable.wire().equals(request.get("artifact_ref")),"Actual Darwin executable ABI witness source differs");
        ContentRef selectedEntry=ContentRef.read(witness.get("actual_entry_ref"));var linked=supervisor.readNativeAdmissionContent(ref(contribution));List<Map<String,Object>> symbols=Json.array(linked.get("symbols")).stream().map(Json::object).toList();
        List<Map<String,Object>> marks=symbols.stream().filter(r->r.get("actual_startup_call_marker") instanceof Map<?,?>&&selectedEntry.wire().equals(Json.object(r.get("actual_startup_call_marker")).get("actual_startup_entry_ref"))).toList();
        require(marks.size()==2,"Actual Darwin startup call marker population unavailable");var before=marker(marks,"BEFORE");var after=marker(marks,"AFTER");var authority=Json.object(before.get("actual_startup_call_marker"));var afterAuthority=Json.object(after.get("actual_startup_call_marker"));String object=Json.text(before.get("object_id"));
        for(String key:List.of("actual_startup_entry_ref","actual_startup_call_plan_ref","actual_startup_callee_symbol_id","actual_startup_main_symbol_id"))require(Objects.equals(authority.get(key),afterAuthority.get(key)),"Actual Darwin startup paired call marker source differs");require(object.equals(after.get("object_id")),"Actual Darwin startup markers use different objects");
        String calleeId=Json.text(authority.get("actual_startup_callee_symbol_id")),mainId=Json.text(authority.get("actual_startup_main_symbol_id"));var callee=linkedSymbol(symbols,object,calleeId);var main=linkedSymbol(symbols,object,mainId);
        long lower=number(before.get("linked_address")),upper=number(after.get("linked_address")),mainAddress=number(main.get("linked_address")),mainBytes=number(main.get("size_bytes")),target=number(callee.get("linked_address"));
        require(Set.of("main","_main").contains(main.get("native_name"))&&actual(mainAddress)==entry&&lower>=mainAddress&&upper>lower&&upper<=mainAddress+mainBytes,"Actual Darwin startup call marker escapes selected LC_MAIN");
        List<Map<String,Object>> branches=Json.array(linked.get("relocations")).stream().map(Json::object).filter(r->object.equals(r.get("object_id"))&&calleeId.equals(r.get("target_id"))&&"STATIC_FIELD_OBSERVED".equals(r.get("state"))&&r.get("linked_field_address")!=null&&number(r.get("linked_field_address"))>=lower&&number(r.get("linked_field_address"))<upper).toList();
        String branchKind=arm?"ARM64_RELOC_BRANCH26":"X86_64_RELOC_BRANCH";require(branches.size()==1&&branchKind.equals(branches.get(0).get("kind"))&&number(branches.get(0).get("actual_target_address"))==target,"Actual Darwin startup private call relocation binding differs");
        long virtual=number(branches.get(0).get("linked_field_address"))-(arm?0:1),extent=arm?4:5,callAddress=actual(virtual),continuation=Math.addExact(callAddress,extent),entryAddress=actual(target);byte[] callCode=linkedBytes(file,structure,virtual,Math.toIntExact(extent));
        boolean branchMatches;
        if(arm){long instruction=Integer.toUnsignedLong(ByteBuffer.wrap(callCode).order(ByteOrder.LITTLE_ENDIAN).getInt()),immediate=instruction&0x03ffffffL;long displacement=((immediate<<6)<<32>>32)>>4;
            branchMatches=(instruction&0xfc000000L)==0x94000000L&&Math.addExact(callAddress,displacement)==entryAddress;
        }else branchMatches=Byte.toUnsignedInt(callCode[0])==0xe8&&Math.addExact(continuation,ByteBuffer.wrap(callCode,1,4).order(ByteOrder.LITTLE_ENDIAN).getInt())==entryAddress;
        int alignment=arm?4:5,observedExtent=Math.toIntExact(extent);require(virtual>=lower&&virtual+extent<=upper&&branchMatches&&Arrays.equals(callCode,read(task,sdk,callAddress,observedExtent,alignment,2,check)),"Actual Darwin native startup call bytes or branch target differs");
        int anchorBytes=arm?4:1;byte[] continuationByte=read(task,sdk,continuation,anchorBytes,arm?4:5,2,check),entryByte=read(task,sdk,entryAddress,anchorBytes,arm?4:5,2,check);require(Arrays.equals(continuationByte,linkedBytes(file,structure,virtual+extent,anchorBytes))&&Arrays.equals(entryByte,linkedBytes(file,structure,target,anchorBytes)),"Actual Darwin native call continuation or callee entry differs");
        ContentRef planRef=ContentRef.read(authority.get("actual_startup_call_plan_ref"));var plan=supervisor.readNativeAdmissionContent(ref(planRef));require(selectedEntry.wire().equals(plan.get("entry_ref"))&&Objects.equals(witness.get("signature_ref"),plan.get("signature_ref")),"Actual Darwin private startup CallPlan signature differs");
        var plans=Json.array(linked.get("immutable_private_call_plans")).stream().map(Json::object).filter(r->object.equals(r.get("object_id"))&&planRef.wire().equals(r.get("call_plan_ref"))&&"READ_ONLY_BYTES_OBSERVED".equals(r.get("state"))).toList();require(plans.size()==1,"Actual Darwin linked startup CallPlan unavailable");
        long planAddress=actual(number(plans.get(0).get("linked_address")));byte[] planBytes=read(task,sdk,planAddress,R8NativeHelperPlans.CALL_PLAN_BYTES,1,2,check);var actualPlan=observePrivateCallPlan(supervisor,task,sdk,planAddress,planBytes,check);require(planRef.wire().equals(actualPlan.get("actual_call_plan_ref")),"Actual Darwin startup CallPlan substituted");
        Map<String,Object> evidence=Json.obj("actual_abi_witness_plan_ref",abi.wire(),"actual_entry_ref",selectedEntry.wire(),"actual_pinned_image_ref",executable.wire(),"actual_link_contribution_ref",contribution.wire(),"actual_private_call_plan",actualPlan,"actual_call_address",Long.toString(callAddress),"actual_call_instruction_sha256",Archive.sha256(callCode),"actual_continuation_address",Long.toString(continuation),"actual_continuation_instruction_sha256",Archive.sha256(continuationByte),"actual_callee_address",Long.toString(entryAddress),"actual_callee_instruction_sha256",Archive.sha256(entryByte),"actual_main_address",Long.toString(entry),"actual_call_executed",false);
        return new StartupCall(abi,selectedEntry,planRef,callAddress,continuation,entryAddress,planAddress,callCode,planBytes,evidence);
    }
    private static Map<String,Object> marker(List<Map<String,Object>> symbols,String phase){var selected=symbols.stream().filter(r->phase.equals(Json.object(r.get("actual_startup_call_marker")).get("native_startup_call_marker"))).toList();require(selected.size()==1&&Set.of("MAP_BYTES_OBSERVED","SYMBOL_BYTES_CORRELATED").contains(selected.get(0).get("state")),"Actual Darwin call marker placement unresolved");return selected.get(0);}
    private static Map<String,Object> linkedSymbol(List<Map<String,Object>> symbols,String object,String id){var selected=symbols.stream().filter(r->object.equals(r.get("object_id"))&&id.equals(r.get("symbol_id"))&&Set.of("MAP_BYTES_OBSERVED","SYMBOL_BYTES_CORRELATED").contains(r.get("state"))).toList();require(selected.size()==1,"Actual Darwin linked call symbol absent or ambiguous");return selected.get(0);}
    /** The live descriptor's actual thunk and key must match the independently
     * locked provider before invoking it on the owning stopped worker. */
    List<ResolvableAnchor> resolvable(R8MacNative.TargetTask task,R8MacBootstrapPins.Selection sdk,R8Policy.Grant grant,long thread,long stopped,AdvancePlan plan,R8SymbolJson.Checkpoint check)throws Exception{
        require(stopped==entry&&plan.barriers().size()==1,"Actual Darwin TLV acquisition requires a main entry without pending generated initializer callbacks");
        Map<String,Object> applied=observeApplied(task,sdk,grant,thread,stopped,plan,check);
        List<ResolvableAnchor> result=new ArrayList<>();for(Object raw:Json.array(applied.get("actual_anchors"))){
            var actual=Json.object(raw);String object=Json.text(actual.get("object_id")),symbol=Json.text(actual.get("symbol_id"));
            Anchor anchor=anchors.stream().filter(a->object.equals(a.row().get("object_id"))&&symbol.equals(a.row().get("symbol_id"))).findFirst().orElseThrow();
            require(Boolean.TRUE.equals(actual.get("actual_resolver_identity_proved"))&&actual.get("actual_resolver_observation") instanceof Map<?,?>,"Actual Darwin TLV resolver provider not independently established");
            long descriptor=number(actual.get("actual_tlv_descriptor_address")),thunk=number(actual.get("actual_tlv_thunk_address"));
            require(descriptor==actual(anchor.descriptor())&&thunk==number(Json.object(actual.get("actual_resolver_observation")).get("actual_resolver_address")),"Actual Darwin TLV thunk binding differs");
            result.add(new ResolvableAnchor(object+"/"+symbol,anchor.row(),actual(anchor.address()),descriptor,thunk,actual));
        }
        require(result.size()==anchors.size(),"Actual Darwin resolvable anchor population incomplete");return List.copyOf(result);
    }
    Map<String,Object> publish(R8MacNative.TargetTask task,R8MacBootstrapPins.Selection sdk,ResolvableAnchor anchor,byte[] directory,R8SymbolJson.Checkpoint check)throws Exception{
        require(directory.length==R8NativeLoaderRoot.BYTES&&identity.equals(R8FileIdentity.identity(path)),"Actual Darwin loader directory or root identity differs");
        long address=anchor.address();require(Arrays.equals(new byte[directory.length],read(task,sdk,address,directory.length,1,2,check)),"Actual Darwin runtime anchor no longer virgin");
        int page=task.pageBytes();long first=address&-page,last=Math.addExact(Math.addExact(address,directory.length),page-1L)&-page;
        List<Map<String,Object>> pages=new ArrayList<>();
        for(long at=first;at<last;at+=page){
            check.check();var mapping=task.nextRegion(at,sdk);require(mapping!=null&&mapping.includes(at,page)&&(mapping.protection()&3)==1&&(mapping.maximum()&6)!=6&&Path.of(task.mappedFile(at)).toRealPath().equals(path.toRealPath()),"Actual Darwin immutable anchor page identity differs");
            int start=Math.toIntExact(Math.max(address,at)-at),end=Math.toIntExact(Math.min(address+directory.length,at+page)-at);
            byte[] previous=task.remoteBytes(at,page),expected=previous.clone();System.arraycopy(directory,Math.toIntExact(at+start-address),expected,start,end-start);
            task.protectRemote(at,page,false,1|2|16);var writable=task.nextRegion(at,sdk);
            require(writable!=null&&writable.includes(at,page)&&(writable.protection()&7)==3,"Actual Darwin copy-on-write anchor protection unavailable");
            task.writeRemote(at+start,Arrays.copyOfRange(expected,start,end));
            task.protectRemote(at,page,false,mapping.protection());var restored=task.nextRegion(at,sdk);
            require(restored!=null&&restored.includes(at,page)&&restored.protection()==mapping.protection(),"Actual Darwin anchor read-only protection failed to restore");
            if(restored.maximum()!=mapping.maximum()){task.protectRemote(at,page,true,mapping.maximum());restored=task.nextRegion(at,sdk);}
            require(restored!=null&&restored.includes(at,page)&&restored.protection()==mapping.protection()&&restored.maximum()==mapping.maximum()&&Arrays.equals(expected,task.remoteBytes(at,page)),"Actual Darwin anchor page preservation or maximum protection differs");
            pages.add(Json.obj("actual_page",Long.toString(at),"actual_prior_sha256",Archive.sha256(previous),"actual_after_sha256",Archive.sha256(expected),"actual_current_protection",Integer.toString(restored.protection()),"actual_maximum_protection",Integer.toString(restored.maximum())));
        }
        byte[] actual=task.remoteBytes(address,directory.length);require(Arrays.equals(directory,actual),"Actual Darwin sealed loader directory readback differs");
        return Json.obj("actual_object_id",anchor.source().get("object_id"),"symbol_id",anchor.source().get("symbol_id"),"actual_address",Long.toString(address),"actual_sha256",Archive.sha256(actual),"actual_page_preservation",pages);
    }
    /** The installed debugger may run only the approved OS loader/system
     * images before trapping every possible generated loader entry.
     * A generated resolver or unknown/non-system dylib prevents advancement. */
    AdvancePlan prepareAdvance(R8ExecutionGuard.Spec spec,R8Policy.Grant grant,R8MacBootstrapPins.Selection sdk,R8MacBootstrapPins.Debugger debugger,
                               R8MacNative.TargetTask task,R8SymbolJson.Checkpoint check)throws Exception{
        require((grant.target()==R8Product.Target.T_MX||grant.target()==R8Product.Target.T_MA)&&spec.environment().keySet().stream().noneMatch(name->name.startsWith("DYLD_")||name.startsWith("LD_"))&&identity.equals(R8FileIdentity.identity(path)),"Actual Darwin loader environment or root image identity differs");
        require(!debugger.loaderModules().containsKey(sdk.loaderPath()),"Actual dyld loader has a distinct independently pinned source");
        long flags=number(Json.object(structure.get("policy_facts")).get("header_flags"));
        require((flags&0x80)!=0&&(flags&0x100)==0,"Actual generated Mach image lacks a two-level non-flat namespace");
        require(Json.array(structure.get("exports")).stream().map(Json::object).noneMatch(r->r.get("resolver")!=null),"Generated Mach export resolver may execute before product entry");
        for(Object raw:Json.array(structure.get("imports"))){
            var imp=Json.object(raw);Object provider=imp.get("provider");
            require(provider instanceof String name&&(name.startsWith("/usr/lib/")&&debugger.loaderModules().containsKey(name)||Set.of("SELF","MAIN_EXECUTABLE").contains(name)),"Actual Mach loader import has an unapproved dynamic provider");
        }
        List<Map<String,Object>> dependencies=new ArrayList<>();Set<String> observed=new HashSet<>();
        for(Object raw:Json.array(closure.get("actual_dependencies"))){
            check.check();var selected=Json.object(raw);String name=Json.text(selected.get("loader_name"));var pin=debugger.loaderModules().get(name);
            require(name.startsWith("/usr/lib/")&&pin!=null&&observed.add(name),"Actual locked Mach dependencies include non-system or unapproved loader image");
            var actual=Json.object(selected.get("actual_native_observation"));require(name.equals(Json.object(actual.get("loader")).get("install_name")),"Actual locked Mach system install name differs");
            // Every transitive selected dependency must be the approved native
            // image. Cache transformations still need the actual cache UUID.
            ContentRef image=ContentRef.read(selected.get("actual_image_ref"));
            if(pin.file()!=null)require(image.sha256().equals(pin.file().sha256())&&image.sizeBytes()==pin.file().sizeBytes(),"Actual locked standalone Darwin system image pin differs");
            for(Object needed:Json.array(actual.get("dependencies")))require(debugger.loaderModules().containsKey(Json.text(needed)),"Actual locked system image has an unapproved transitive loader dependency");
            long dependencyFlags=number(Json.object(actual.get("policy_facts")).get("header_flags"));
            require((dependencyFlags&0x80)!=0&&(dependencyFlags&0x100)==0&&Json.array(actual.get("imports")).stream().map(Json::object)
                    .noneMatch(row->Set.of("MAIN_EXECUTABLE","FLAT_LOOKUP","WEAK_LOOKUP").contains(row.get("provider"))),"Actual locked Mach system image may invoke unobserved generated symbols through dynamic lookup");
            dependencies.add(Json.obj("loader_name",name,"actual_locked_image_ref",image.wire(),"approved_header_sha256",pin.identitySha256(),"approved_uuid",pin.uuid(),"approved_cache_uuid",pin.cacheUuid()));
        }
        require(!dependencies.isEmpty(),"Actual protected Darwin system loader dependency closure unavailable");
        for(Object needed:Json.array(structure.get("dependencies")))require(observed.contains(Json.text(needed)),"Actual Mach root dependency closure differs");
        Map<String,Object> loader=Json.object(structure.get("loader"));Set<Long> barriers=new LinkedHashSet<>();barriers.add(entry);
        // Read exact native section types rather than names alone. All generated
        // loader-invocable code must be trapped before its first instruction.
        ByteBuffer header=ByteBuffer.wrap(file).order(ByteOrder.LITTLE_ENDIAN);int commands=header.getInt(16),at=32;
        for(int i=0;i<commands;i++){
            check.check();int command=header.getInt(at),size=header.getInt(at+4);
            require(command!=0x1a&&command!=0x11&&command!=5&&command!=0x27,"Actual generated Mach image includes an additional native entry or loader environment command");
            if(command==0x19){int count=header.getInt(at+64);for(int j=0;j<count;j++){
                int q=at+72+80*j,kind=header.getInt(q+64)&255;long extent=header.getLong(q+40);
                require(extent==0||kind!=13&&!"__interpose".equals(text(file,q)),"Actual generated Mach image has an interposing symbol population");
                if(!Set.of(9,21,22).contains(kind)||extent==0)continue;
                var section=Json.object(loader.get(text(file,q+16)+","+text(file,q)));
                require(number(section.get("bytes"))==extent&&number(section.get("address"))==header.getLong(q+32),"Actual Mach loader callback section identity differs");
                if(kind==22){var offsets=Json.array(section.get("initializer_offsets_resolved"));require(extent==offsets.size()*4L,"Actual Mach initializer offset population differs");for(Object target:offsets)barriers.add(actual(number(target)));}
                else{var pointers=Json.array(section.get("pointers"));require(extent==pointers.size()*8L,"Actual Mach initializer pointer population differs");
                    for(Object pointer:pointers){Map<String,Object> row=Json.object(pointer);Object rawFixup=row.get("fixup");long target;
                        if(rawFixup instanceof Map<?,?>){var fixup=Json.object(rawFixup);require("CHAINED_REBASE".equals(fixup.get("table"))&&"0".equals(fixup.get("high8"))&&"8".equals(fixup.get("width")),"Generated Mach loader callback may resolve to an unapproved target");target=number(fixup.get("target"));}
                        else{require(slide==0,"Generated Mach PIE callback lacks exact runtime rebase");target=number(row.get("raw_word"));}
                        barriers.add(actual(target));
                    }}
            }}
            at+=size;
        }
        require(barriers.size()<=4,"Actual x64 execute hardware breakpoint population cannot cover all generated loader callbacks");
        List<Map<String,Object>> points=new ArrayList<>();
        for(long address:barriers){
            byte[] expected=linkedBytes(file,structure,Math.subtractExact(address,slide),1);
            if(task!=null)require(Arrays.equals(expected,read(task,sdk,address,1,5,2,check)),"Actual stopped generated Mach entry bytes differ");
            points.add(Json.obj(task==null?"linked_address":"actual_address",Long.toString(task==null?Math.subtractExact(address,slide):address),task==null?"linked_first_instruction_byte":"actual_first_instruction_byte",HexFormat.of().formatHex(expected)));
        }
        return new AdvancePlan(List.copyOf(barriers),Json.obj("kind",task==null?"ACTUAL_DARWIN_X64_LINKED_ADVANCE_SOURCE":"ACTUAL_DARWIN_X64_LOADER_ADVANCE_ADMISSION","source_image_ref",executable.wire(),"actual_approved_system_dependencies",dependencies,
                task==null?"linked_all_generated_loader_entries":"actual_all_generated_loader_entries",points,"actual_tls_origin_anchor_count",Integer.toString(anchors.size()),"actual_generated_export_resolvers_absent",true,"actual_loader_environment_no_override",true));
    }
    Map<String,Object> observeLoadedPopulation(R8MacNative.TargetTask task,R8MacBootstrapPins.Selection sdk,R8MacBootstrapPins.Debugger debugger,R8Policy.Grant grant,
                                               Map<String,Object> initialLoader,long stopped,AdvancePlan plan,R8SymbolJson.Checkpoint check)throws Exception{
        require(plan.barriers().contains(stopped),"Actual Darwin loader stopped outside a selected generated entry");
        Map<String,Object> dyld=task.observeDyld(sdk,grant.target(),grant.profile().cap("record_count"),grant.profile().cap("per_file_bytes"));
        require("DYLD_IMAGE_ARRAY_OBSERVED".equals(dyld.get("state"))&&Boolean.TRUE.equals(dyld.get("libsystem_initialized")),"Actual Darwin system loader initialization is unresolved at product gate");
        String cache=task.observeSharedCacheUuid(sdk,debugger,dyld);Set<String> population=new HashSet<>();boolean main=false,loader=false;List<Map<String,Object>> approved=new ArrayList<>();
        for(Object raw:Json.array(dyld.get("images"))){
            check.check();var image=Json.object(raw);String name=Json.text(image.get("path"));long mapped=number(image.get("load_address"));
            if(Path.of(name).equals(path)){require(!main&&mapped==base,"Actual loaded Mach root image table identity differs");main=true;continue;}
            if(name.equals(sdk.loaderPath())){require(!loader&&mapped==number(initialLoader.get("actual_loader_image_base"))&&Objects.equals(image.get("actual_mach_header_and_load_commands_sha256"),initialLoader.get("actual_loader_header_sha256")),"Actual dyld image table loader identity differs");loader=true;continue;}
            var pin=debugger.loaderModules().get(name);require(pin!=null&&population.add(name)&&pin.uuid().equals(image.get("actual_image_uuid"))&&pin.identitySha256().equals(image.get("actual_mach_header_and_load_commands_sha256")),"Actual loaded Darwin system module is outside exact approved population: "+name);
            if(pin.file()!=null){require(Path.of(task.mappedFile(mapped)).toRealPath().equals(pin.file().path()),"Actual standalone loaded Darwin system dylib vnode differs");}
            else require(pin.cacheUuid().equals(cache),"Actual loaded Darwin target shared-cache UUID differs from approved system image");
            approved.add(Json.obj("module_path",name,"actual_image_base",Long.toString(mapped),"actual_image_uuid",pin.uuid(),"actual_image_header_sha256",pin.identitySha256(),"actual_cache_uuid",pin.cacheUuid()));
        }
        require(main&&population.equals(debugger.loaderModules().keySet()),"Actual stopped Darwin loader image population incomplete");
        return Json.obj("kind","ACTUAL_DARWIN_APPROVED_LOADER_POPULATION","actual_stopped_generated_entry",Long.toString(stopped),"actual_dyld_observation",dyld,"actual_target_cache_uuid",cache,"actual_approved_images",approved,
                "actual_complete_approved_population_observed",true);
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
    Map<String,Object> observeApplied(R8MacNative.TargetTask task,R8MacBootstrapPins.Selection sdk,R8Policy.Grant grant,long thread,long stopped,AdvancePlan plan,R8SymbolJson.Checkpoint check)throws Exception{
        var before=task.primaryThreadState(sdk,grant.target());require(before.id()==thread&&before.pc()==stopped&&plan.barriers().contains(stopped),"Actual Darwin held post-loader entry PC differs");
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
                "actual_entry_address",Long.toString(entry),"actual_stopped_generated_entry",Long.toString(stopped),"actual_dyld_state",dyld,"actual_anchors",observed,"actual_payload_unexecuted_proved",false,"actual_worker_tls_slot_resolved",false,"actual_runtime_anchor_published",false);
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
