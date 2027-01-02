package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

/** Windows loader publication from the actual independently stopped PE entry and static TLS state. */
final class R8WindowsStartupEndpoint {
    private R8WindowsStartupEndpoint(){ }
    static final Set<String> SUPPORTED_SERVICE_CALLBACKS=Set.of("file.identity.observe","io.file.open","io.file.delete",
            "io.stream.read","io.stream.write","io.console.read","io.console.write","io.stream.seek","io.stream.flush","io.handle.close");

    record IdentityCallback(R8LinuxServiceCallback.Bound bound,Ref observation,long address,byte[] code){
        IdentityCallback{code=code.clone();}
        @Override public byte[] code(){return code.clone();}
    }

    /** Resolve the actual protected callback and immutable HelperPlan in the held executable. No trap or dispatch is claimed here. */
    static IdentityCallback observeIdentityCallback(R8WindowsStartupCoordinator.TargetScope scope,R8LinuxServiceRuntimeRoot.Site site,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        var pre=scope.local().preallocation();var binding=pre.binding();var supervisor=pre.supervisor();var selected=site.source();var callback=selected.plan().callback();
        require(SUPPORTED_SERVICE_CALLBACKS.contains(selected.service())&&callback!=null&&Objects.equals(pre.startupSources().services().get(selected.numericId()),selected),"Actual Windows service callback selection differs");
        Ref loaderStop=Objects.requireNonNull(scope.gate().actualLoaderStop());supervisor.verifyControllerNativeProof(loaderStop);Map<String,Object> stopped=supervisor.readNativeAdmissionContent(loaderStop);
        require("ACTUAL_WINDOWS_PREPAYLOAD_LOADER_STOP".equals(stopped.get("kind"))&&binding.plan().identity().equals(stopped.get("identity"))&&pre.lease().leaseId().equals(stopped.get("lease_id"))&&scope.gate().proof().evidence().wire().equals(stopped.get("actual_root_gate_ref"))&&Boolean.TRUE.equals(stopped.get("actual_payload_entry_unexecuted")),"Actual Windows callback loader gate differs");
        var request=supervisor.readNativeAdmissionContent(binding.plan().payload());ContentRef image=ContentRef.read(request.get("executable_or_loader_ref"));require(image.present()&&image.sha256().equals(stopped.get("actual_exe_sha256")),"Actual Windows callback executable differs");
        Ref imageRef=guardRef(image);byte[] bytes=supervisor.readNativeArtifactBytes(imageRef);long cap=binding.grant().profile().cap("artifact_bytes");require(bytes.length==image.sizeBytes()&&bytes.length<=cap&&Archive.sha256(bytes).equals(image.sha256()),"Actual Windows callback image bytes differ");
        var structure=R8NativeImageReader.read(binding.grant().target(),R8Product.ArtifactKind.EXE,bytes,cap,check);require("PE32PLUS".equals(structure.get("format")),"Actual Windows callback requires selected PE32+ image");
        var runner=supervisor.readNativeAdmissionContent(guardRef(ContentRef.read(request.get("runner_ref"))));var linked=R8NativeRunnerPreparation.validateLinkEvidence(Json.object(runner.get("native_link_evidence")),image,binding.grant().target(),binding.plan().identity(),r->supervisor.readNativeAdmissionContent(guardRef(r)));Ref contributionRef=guardRef(linked.contribution());var contribution=supervisor.readNativeAdmissionContent(contributionRef);
        List<Map<String,Object>> symbols=Json.array(contribution.get("symbols")).stream().map(Json::object).toList();String planId="native-service-adapter-plan-"+Archive.sha256((binding.grant().target().id+"/"+selected.module().moduleId()+"/"+callback.registration().artifactId()).getBytes(java.nio.charset.StandardCharsets.UTF_8));String planName="aic_immutable_"+Archive.sha256(planId.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        var function=callbackSymbol(symbols,callback.symbolId(),callback.symbolName());var plan=callbackSymbol(symbols,planId,planName);require(function.get("object_id").equals(plan.get("object_id"))&&R8Budget.unsigned(plan.get("size_bytes"))==160,"Actual Windows callback/plan linked contribution differs");
        long preferred=R8Budget.unsigned(Json.object(structure.get("loader")).get("image_base"));long functionRva=Math.subtractExact(R8Budget.unsigned(function.get("linked_address")),preferred),planRva=Math.subtractExact(R8Budget.unsigned(plan.get("linked_address")),preferred);int functionBytes=Math.toIntExact(R8Budget.unsigned(function.get("size_bytes")));require(functionBytes>0&&functionBytes<=binding.grant().profile().cap("per_file_bytes"),"Actual Windows callback linked extent differs");
        byte[] expectedCode=linkedBytes(structure,bytes,functionRva,functionBytes,true),expectedPlan=linkedBytes(structure,bytes,planRva,160,false);supervisor.verifyNativeAdmissionReference(callback.immutablePlan());require(Arrays.equals(expectedPlan,supervisor.readNativeAdmissionBytes(callback.immutablePlan())),"Actual Windows immutable callback plan differs from retained exact plan");
        var code=scope.gate().observeStoppedCallbackRva(scope.root(),imageRef,functionRva,functionBytes,check);var immutable=scope.gate().observeStoppedImageRva(scope.root(),imageRef,true,planRva,160,false,check);
        require(Arrays.equals(code.bytes(),expectedCode)&&Arrays.equals(immutable.bytes(),expectedPlan),"Actual held Windows callback or immutable plan bytes differ");
        RegionPlacement placed=new RegionPlacement(site,pre.runtime().workerBackings().get(0).runtimeContext().region());
        var transportPlacement=new R8LinuxServiceCallback.Placement(code.address().longValueExact(),placed.context(),new R8LinuxServiceCallback.Region(immutable.address().longValueExact(),160),placed.role(R8LinuxServiceRuntimeRoot.Role.ADAPTER_ARGUMENTS),placed.role(R8LinuxServiceRuntimeRoot.Role.ADAPTER_ARGUMENT_BITMAP),placed.role(R8LinuxServiceRuntimeRoot.Role.ADAPTER_RESULT),placed.role(R8LinuxServiceRuntimeRoot.Role.ADAPTER_RESULT_BITMAP),binding.runtime().runtimeInstance());
        var bound=R8LinuxServiceCallback.bind(supervisor,selected,callback.symbolId(),code.address().longValueExact(),transportPlacement,binding.grant().target());
        Ref proof=supervisor.retainMetadata("windows-native-identity-callback-linked-binding",Json.obj("kind","ACTUAL_WINDOWS_NATIVE_SERVICE_CALLBACK_LINKED_BINDING","identity",binding.plan().identity(),"lease_id",pre.lease().leaseId(),"actual_root_gate_ref",scope.gate().proof().evidence().wire(),"actual_loader_stop_ref",loaderStop.wire(),"actual_loaded_image_ref",imageRef.wire(),"actual_link_contribution_ref",contributionRef.wire(),"source_site",Long.toString(selected.numericId()),"actual_callback_symbol",callback.symbolId(),"actual_callback_address",code.address().toString(),"actual_callback_code_sha256",Archive.sha256(code.bytes()),"actual_callback_mapping",code.pages(),"actual_immutable_plan_address",immutable.address().toString(),"actual_immutable_plan_ref",callback.immutablePlan().wire(),"actual_plan_mapping",immutable.pages(),"actual_transport_ref",callback.transport().wire(),"dispatch_state","NOT_INSTALLED","payload_unstarted",true));return new IdentityCallback(bound,proof,code.address().longValueExact(),code.bytes());
    }
    private record RegionPlacement(R8LinuxServiceRuntimeRoot.Site site,R8NativeLedgerBootstrap.Region contextBacking){
        R8LinuxServiceCallback.Region context(){return new R8LinuxServiceCallback.Region(contextBacking.address().longValueExact(),contextBacking.bytes());}
        R8LinuxServiceCallback.Region role(R8LinuxServiceRuntimeRoot.Role role){var backing=site.regions().get(role);require(backing!=null,"Actual Windows callback frame role absent");return new R8LinuxServiceCallback.Region(backing.region().address().longValueExact(),backing.region().bytes());}
    }
    private static Map<String,Object> callbackSymbol(List<Map<String,Object>> symbols,String id,String name){
        var matches=symbols.stream().filter(row->id.equals(row.get("symbol_id"))&&name.equals(row.get("native_name"))).toList();require(matches.size()==1&&matches.get(0).get("owner_evidence")!=null&&Set.of("MAP_BYTES_OBSERVED","SYMBOL_BYTES_CORRELATED").contains(matches.get(0).get("state")),"Actual Windows callback linked symbol owner is unresolved: "+id);return matches.get(0);
    }
    private static byte[] linkedBytes(Map<String,Object> structure,byte[] image,long rva,int size,boolean executable){
        require(rva>=0&&size>0,"Actual Windows callback linked range differs");var regions=Json.array(structure.get("regions")).stream().map(Json::object).filter(row->{long base=R8Budget.unsigned(row.get("address")),extent=R8Budget.unsigned(row.get("file_bytes"));return rva>=base&&size<=extent&&rva-base<=extent-size&&Boolean.FALSE.equals(row.get("write"))&&Boolean.valueOf(executable).equals(row.get("execute"));}).toList();require(regions.size()==1,"Actual Windows callback linked image range unavailable");var row=regions.get(0);long offset=Math.addExact(R8Budget.unsigned(row.get("file_offset")),rva-R8Budget.unsigned(row.get("address")));require(offset>=0&&offset<=image.length-size,"Actual Windows callback linked file extent differs");return Arrays.copyOfRange(image,Math.toIntExact(offset),Math.toIntExact(offset+size));
    }

    static Ref publish(R8WindowsStartupCoordinator.TargetMaterial actual,Ref inputMapping,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure {
        require(Objects.equals(actual.startupInputMapping(),inputMapping),"Actual Windows loader input differs from its guarded startup bank");
        var scope=actual.scope();var pre=scope.local().preallocation();var binding=pre.binding();var supervisor=pre.supervisor();var lease=pre.lease();
        require(pre.startupSources().services().isEmpty()&&actual.serviceTerminals().installed().isEmpty(),
                "Actual Windows service population has no connected callback terminal dispatcher");
        Ref loaderStop=Objects.requireNonNull(scope.gate().actualLoaderStop());supervisor.verifyControllerNativeProof(loaderStop);
        Map<String,Object> stopped=supervisor.readNativeAdmissionContent(loaderStop);
        require("ACTUAL_WINDOWS_PREPAYLOAD_LOADER_STOP".equals(stopped.get("kind"))&&binding.plan().identity().equals(stopped.get("identity"))&&lease.leaseId().equals(stopped.get("lease_id"))&&scope.gate().proof().evidence().wire().equals(stopped.get("actual_root_gate_ref"))&&scope.root().birth().observation().wire().equals(stopped.get("actual_root_birth_ref"))&&Boolean.TRUE.equals(stopped.get("actual_payload_entry_unexecuted")),"Actual guarded Windows PE entry stop differs");
        Map<String,Object> request=supervisor.readNativeAdmissionContent(binding.plan().payload());ContentRef image=ContentRef.read(request.get("executable_or_loader_ref"));
        require(image.present()&&image.sha256().equals(stopped.get("actual_exe_sha256")),"Actual Windows loaded image differs from the retained executable");
        byte[] executable=supervisor.readNativeArtifactBytes(guardRef(image));require(image.sha256().equals(Archive.sha256(executable))&&image.sizeBytes()==executable.length,"Actual retained Windows linked image changed");
        Map<String,Object> structure=R8NativeImageReader.read(binding.grant().target(),R8Product.ArtifactKind.EXE,executable,binding.grant().profile().cap("artifact_bytes"),check);
        Map<String,Object> runner=supervisor.readNativeAdmissionContent(guardRef(ContentRef.read(request.get("runner_ref"))));
        var linked=R8NativeRunnerPreparation.validateLinkEvidence(Json.object(runner.get("native_link_evidence")),image,binding.grant().target(),binding.plan().identity(),r->supervisor.readNativeAdmissionContent(guardRef(r)));
        Map<String,Object> contribution=supervisor.readNativeAdmissionContent(guardRef(linked.contribution()));
        List<Object> templates=Json.array(structure.get("tls"));require(templates.size()==1,"Actual linked Windows TLS directory unavailable or ambiguous");
        Map<String,Object> template=Json.object(templates.get(0));require(Json.array(template.get("callbacks")).isEmpty(),"Actual generated Windows loader callbacks require a separate guarded startup boundary");
        long preferred=R8Budget.unsigned(Json.object(structure.get("loader")).get("image_base")),templateStart=R8Budget.unsigned(template.get("template_start_va")),templateBytes=R8Budget.unsigned(template.get("template_bytes"));
        long extent=Math.addExact(templateBytes,R8Budget.unsigned(template.get("zero_fill"))),indexRva=R8Budget.unsigned(template.get("index_rva"));
        require(templateStart>=preferred&&templateBytes>=8,"Actual Windows template start or size differs");
        var worker=actual.receipts().worker();var root=actual.runtime().publication().roots().get(worker);require(root!=null,"Actual Windows loader worker root was not independently published");
        var seed=actual.runtime().admission().activeWorkers().stream().filter(w->w.worker().equals(worker)).findFirst().orElseThrow(()->unavailable("Actual Windows loader worker seed unavailable"));
        Ref materialRef=R8LinuxStartupBank.materialRef(pre.heap(),supervisor);var input=R8NativeStartupBank.readMaterial(content(materialRef),supervisor.readNativeAdmissionContent(materialRef));
        require(input.absent()==(inputMapping==null),"Actual Windows startup input bank is absent or not protected read-only");
        if(inputMapping!=null)require(!R8NativeStartupBank.verifyMapping(supervisor,inputMapping,scope.gate().proof().evidence(),root.actualObservation(),worker.id(),worker.generation(),binding.runtime().runtimeInstance()).absent(),"Actual Windows startup input map unavailable");
        List<Map<String,Object>> symbols=Json.array(contribution.get("symbols")).stream().map(Json::object).toList();
        List<Object> published=new ArrayList<>();Set<String> observed=new HashSet<>();
        for(Object value:Json.array(contribution.get("runtime_loader_admissions"))){
            check.check();Map<String,Object> anchor=Json.object(value);String object=Json.text(anchor.get("object_id")),symbol=Json.text(anchor.get("symbol_id")),key=object+"/"+symbol;
            var ids=pre.loaderIds().get(key);require(ids!=null&&observed.add(key)&&symbol.endsWith("-loader-admission")&&"OBSERVED".equals(anchor.get("state"))&&"NOT_RUN".equals(anchor.get("loader_publication"))&&R8Budget.unsigned(anchor.get("size_bytes"))==R8NativeLoaderRoot.BYTES,"Actual retained Windows loader anchor or reservation differs");
            String rootId=symbol.substring(0,symbol.length()-"-loader-admission".length());
            var tls=unique(symbols,object,rootId,8);var offset=unique(symbols,object,rootId+"-secrel",4);
            long offsetRva=Math.subtractExact(R8Budget.unsigned(offset.get("linked_address")),preferred),expectedOffset=Math.subtractExact(R8Budget.unsigned(tls.get("linked_address")),templateStart);
            // An SECREL can only identify this slot when its linked displacement
            // equals the displacement from the actual PE TLS raw-data start.
            require(expectedOffset>=0&&expectedOffset<=templateBytes-8&&expectedOffset==linkedU32(structure,executable,offsetRva),"Actual linked Windows TLS SECREL and template layout disagree");
            var physical=scope.gate().observeLoaderTls(scope.root(),indexRva,offsetRva,expectedOffset,extent,binding.grant().profile().cap("native_memory"),check);
            require(loaderStop.equals(physical.loaderStop()),"Actual Windows TLS source belongs to a different loader stop");
            Ref tlsProof=supervisor.retainMetadata("actual-windows-loader-worker-tls",Json.obj("kind","ACTUAL_WINDOWS_LOADER_WORKER_ADMISSION","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_root_gate_ref",scope.gate().proof().evidence().wire(),"actual_loader_stop_ref",loaderStop.wire(),"actual_native_thread_ref",seed.nativeThreadObservation().wire(),"actual_runtime_root_ref",root.actualObservation().wire(),"worker",Long.toString(worker.id()),"worker_generation",Long.toString(worker.generation()),"actual_image_ref",image.wire(),"actual_link_contribution_ref",linked.contribution().wire(),"actual_tls_symbol",tls,"actual_secrel_symbol",offset,"actual_template",template,"actual_tls_index_address",Long.toUnsignedString(physical.actualIndexAddress()),"actual_secrel_address",Long.toUnsignedString(physical.actualOffsetAddress()),"actual_template_offset",Long.toString(physical.templateOffset()),"resolver_observation",Long.toString(ids.resolver()),"slot_observation",Long.toString(ids.slot()),"tls_index",Long.toString(physical.index()),"tls_vector",Long.toString(physical.vector()),"tls_vector_extent",Long.toString(physical.vectorExtent()),"tls_block",Long.toString(physical.block()),"tls_block_extent",Long.toString(physical.blockExtent()),"tls_slot",Long.toString(physical.slot()),"tls_slot_lower",Long.toString(physical.block()),"tls_slot_extent",Long.toString(physical.blockExtent()),"startup_input_mapping_ref",inputMapping==null?null:inputMapping.wire()));
            long rva=R8Budget.unsigned(anchor.get("image_relative_address"));published.add(Json.obj("object_id",object,"symbol_id",symbol,"image_relative_address",Long.toString(rva),"actual_address",Long.toString(Math.addExact(physical.base(),rva)),"publication_observation_id",Long.toString(ids.publication()),"worker_observations",List.of(Json.obj("observation_ref",tlsProof.wire()))));
        }
        require(!published.isEmpty()&&observed.equals(pre.loaderIds().keySet()),"Actual Windows loader anchor population incomplete");
        Ref endpoint=supervisor.retainMetadata("actual-windows-loader-endpoint",Json.obj("kind","ACTUAL_WINDOWS_LOADER_ENDPOINT_OBSERVATION","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_loader_stop_ref",loaderStop.wire(),"actual_image_ref",image.wire(),"actual_root_gate_ref",scope.gate().proof().evidence().wire(),"runtime_loader_admissions",published));
        Map<String,Object> proof=Json.obj("kind","ACTUAL_NATIVE_WINDOWS_STARTUP_ENDPOINT","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_root_gate_ref",scope.gate().proof().evidence().wire(),"actual_root_birth_ref",scope.root().birth().observation().wire(),"actual_loader_stop_ref",loaderStop.wire(),"actual_primary_thread_ref",scope.actualPrimaryThread().wire(),"actual_worker_root_ref",root.actualObservation().wire(),"actual_memory_publication_ref",actual.memory().publication().observed().wire(),"actual_runtime_publication_ref",actual.runtime().publication().observed().wire(),"actual_ledger_custody_ref",actual.ledgerCustody().custody().wire(),"actual_actor_meter_binding_ref",actual.ledgerCustody().meterBinding().wire(),"actual_actor_prior_ref",actual.ledgerCustody().actualActorPrior().wire(),"actual_receipt_target_grant_ref",actual.receipts().observed().wire(),"actual_root_accounting_completion_ref",actual.ledgerCustody().rootAccounting().completion().wire(),"actual_root_managed_accounting_ref",actual.actualRootManagedAccounting().wire(),"actual_service_terminal_directory_publication_ref",actual.serviceTerminals().actualPublication().wire(),"actual_native_payload_unstarted",true,"actual_endpoint_observation_ref",endpoint.wire());
        var growth=scope.receiptMappings().growthPopulation(pre.receiptBacking());if(!growth.isEmpty())proof.put("actual_receipt_growth_backings",growth);
        if(scope.arena()!=null){proof.put("actual_arena_publication_ref",scope.arena().evidence().wire());proof.put("actual_arena_directory_address",scope.arena().directory().address().toString());}
        if(scope.gate().sharedImagePinEvidence()!=null)proof.put("actual_shared_image_pin_ref",scope.gate().sharedImagePinEvidence().wire());
        if(inputMapping!=null)proof.put("actual_startup_input_mapping_ref",inputMapping.wire());
        check.check();return supervisor.retainMetadata("actual-windows-native-startup-endpoint",proof);
    }
    private static Map<String,Object> unique(List<Map<String,Object>> symbols,String object,String id,long bytes){
        var selected=symbols.stream().filter(row->object.equals(row.get("object_id"))&&id.equals(row.get("symbol_id"))).toList();
        require(selected.size()==1&&selected.get(0).get("owner_evidence")!=null&&Set.of("MAP_BYTES_OBSERVED","SYMBOL_BYTES_CORRELATED").contains(selected.get(0).get("state"))&&R8Budget.unsigned(selected.get(0).get("size_bytes"))==bytes,"Actual linked Windows TLS symbol placement unavailable: "+id);return selected.get(0);
    }
    private static long linkedU32(Map<String,Object> structure,byte[] bytes,long rva){
        var selected=Json.array(structure.get("regions")).stream().map(Json::object).filter(row->{long address=R8Budget.unsigned(row.get("address")),extent=R8Budget.unsigned(row.get("file_bytes"));return rva>=address&&rva-address<=extent-4&&!Boolean.TRUE.equals(row.get("write"))&&!Boolean.TRUE.equals(row.get("execute"));}).toList();
        require(selected.size()==1,"Actual linked TLS SECREL literal file offset unavailable");var section=selected.get(0);long file=Math.addExact(R8Budget.unsigned(section.get("file_offset")),Math.subtractExact(rva,R8Budget.unsigned(section.get("address"))));
        require(file>=0&&file<=bytes.length-4,"Actual linked TLS SECREL literal outside pinned image");return Integer.toUnsignedLong(ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt(Math.toIntExact(file)));
    }
    private static ContentRef content(Ref r){return ContentRef.present(r.artifactId(),r.mediaType(),r.sizeBytes(),r.sha256(),r.location());}
    private static Ref guardRef(ContentRef r){require(r.present(),"Actual Windows startup source absent");return new Ref(r.artifactId(),r.sha256(),r.sizeBytes(),r.mediaType(),r.location());}
    private static AicException unavailable(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean valid,String reason){if(!valid)throw unavailable(reason);}
}
