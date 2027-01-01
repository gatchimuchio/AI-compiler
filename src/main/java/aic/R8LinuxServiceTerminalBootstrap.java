package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeRuntimeTablesBootstrap.Endpoint;
import aic.R8NativeRuntimeTablesBootstrap.EndpointKind;
import aic.R8NativeRuntimeTablesBootstrap.Service;
import aic.R8LinuxServiceRuntimeRoot.*;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.BiConsumer;

/** Linux protected, physically populated terminal tables and registered adapter
 * frames. Executable callback installation remains an actual loader-gate action. */
final class R8LinuxServiceTerminalBootstrap {
    record Installation(Site site,Ref physicalRegistration,Region providerRow,long directoryGeneration,long directoryGate,byte[] providerImage){
        Installation{providerImage=providerImage.clone();}
        @Override public byte[] providerImage(){return providerImage.clone();}
        R8NativeRetainedServicePlan.Callback callback(){return site.source().plan().callback();}
    }
    record Result(Endpoint endpoint,Ref publication,List<Installation> installations){Result{installations=List.copyOf(installations);}}
    private static final Set<String> SUPPORTED=Set.of("io.file.open","file.identity.observe","io.file.delete","io.stream.read","io.stream.write","io.stream.seek","io.stream.flush","io.handle.close");
    private static final List<Role> TERMINAL_BACKINGS=List.of(Role.CONTROL_FRAME,Role.CONTROL_BITMAP,Role.EVIDENCE_FRAME,Role.EVIDENCE_BITMAP,Role.CAPTURE_FRAME,Role.CAPTURE_BITMAP,Role.CARRIER_FRAME,Role.CARRIER_BITMAP,Role.PARTIAL_CARRIER_FRAME,Role.PARTIAL_CARRIER_BITMAP,Role.COUNTED_CELL_SCRATCH);
    private final Binding binding;
    private final R8NativeBootstrapHeap heap;
    private final R8GuardSupervisor supervisor;
    private final R8LinuxRuntimeBackings physical;
    private final R8LinuxRuntimeRegistry registry;
    private final long actor,scope,scopeIdentity,lifetime,processScope,directoryIdentity,directoryGeneration,publicationIdentity;
    private final Region backing,directory,index,providers;
    private final Table providerTable;
    private final Map<Role,Backing> header;
    private final List<Site> sites;
    private final R8NativeStartupSources.Retained sources;
    private boolean attempted;

    static void verifySelected(Binding binding,R8NativeStartupSources.Retained sources){
        for(var selected:sources.services().values()){
            require(Set.of(R8Product.Target.T_LX,R8Product.Target.T_LA).contains(binding.grant().target())&&SUPPORTED.contains(selected.service())&&selected.plan().callback()!=null,"Actual emitted and registered Linux file/stream callback unavailable: "+selected.service());
        }
    }
    R8LinuxServiceTerminalBootstrap(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8LinuxRuntimeBackings physical,
            R8LinuxRuntimeRegistry registry,R8NativeStartupSources.Retained sources,long actor,long scope,long scopeIdentity,long lifetime,long processScope,
            BiConsumer<Region,Long> register,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        verifySelected(binding,sources);this.binding=binding;this.heap=heap;this.supervisor=supervisor;this.physical=physical;this.registry=registry;this.sources=sources;this.actor=actor;this.scope=scope;this.scopeIdentity=scopeIdentity;this.lifetime=lifetime;this.processScope=processScope;
        directoryIdentity=id();directoryGeneration=id();publicationIdentity=id();
        var ordered=sources.services().values().stream().sorted(Comparator.comparingLong(R8NativeStartupSources.ServiceSite::numericId)).toList();
        int capacity=Math.max(1,ordered.size());providerTable=new Table(id(),id(),capacity);
        long directoryBytes=R8NativeServiceTerminalGeometry.layout("directory").bytes(),providerStride=R8NativeServiceTerminalGeometry.layout("provider_row").stride(),ticketStride=R8NativeServiceTerminalGeometry.layout("ticket_row").stride(),receiptStride=R8NativeServiceTerminalGeometry.layout("receipt_binding_row").stride();
        require(directoryBytes==R8LinuxServiceRuntimeRoot.DIRECTORY_BYTES,"Actual adopted Linux terminal directory differs");
        // Each supported broker call is synchronous and cannot reenter the user
        // program. At most one live callback per admitted worker occupies a slot.
        // Receipt roles 1–27 include ten independent backing, up to twenty
        // release-intent/observation, and ten physical charge-release receipts.
        int tickets=Math.toIntExact(Math.min(Math.max(1,binding.stepAllowance()),binding.grant().profile().cap("native_threads"))),receipts=Math.multiplyExact(tickets,64);
        long indexBytes=R8LinuxServiceRuntimeRoot.bytes(ordered.size()),providerBytes=Math.multiplyExact(capacity,providerStride),ticketBytes=Math.multiplyExact(tickets,ticketStride),receiptBytes=Math.multiplyExact(receipts,receiptStride);
        long total=Math.addExact(Math.addExact(directoryBytes,indexBytes),Math.addExact(providerBytes,Math.multiplyExact(ordered.size(),Math.addExact(ticketBytes,receiptBytes))));
        require(total<=binding.grant().profile().cap("native_heap"),"Actual service terminal table population exceeds native heap");
        backing=physical.allocate("SERVICE_TERMINAL_DIRECTORY_AND_TABLES",total,8,check);long commonContract=id();register.accept(backing,commonContract);
        directory=sub(backing,0,directoryBytes);index=sub(backing,directoryBytes,indexBytes);providers=sub(backing,Math.addExact(directoryBytes,indexBytes),providerBytes);
        header=Map.of(Role.DIRECTORY,grant(backing,directory,commonContract),Role.INDEX,grant(backing,index,commonContract),Role.PROVIDER_TABLE,grant(backing,providers,commonContract));
        long offset=Math.addExact(Math.addExact(directoryBytes,indexBytes),providerBytes);List<Site> rows=new ArrayList<>();
        for(var source:ordered){
            check.check();var plan=source.plan();var callback=plan.callback();var args=callback.arguments();var result=callback.result();long argsStart=0,argsBitmapStart=args.bytes(),resultStart=align(Math.addExact(argsBitmapStart,args.bitmapBytes()),result.alignment()),resultBitmapStart=Math.addExact(resultStart,result.bytes()),rootBytes=Math.addExact(resultBitmapStart,result.bitmapBytes());
            int rootAlignment=Math.toIntExact(Math.max(8,Math.max(args.alignment(),result.alignment())));Region root=physical.allocate("NATIVE_SERVICE_PROVIDER_ROOT_"+source.numericId(),rootBytes,rootAlignment,check);long contract=id();register.accept(root,contract);
            Map<Role,Backing> regions=new EnumMap<>(Role.class);regions.put(Role.PROVIDER_ROOT,grant(root,root,contract));regions.put(Role.ADAPTER_ARGUMENTS,grant(root,sub(root,argsStart,args.bytes()),contract));regions.put(Role.ADAPTER_RESULT,grant(root,sub(root,resultStart,result.bytes()),contract));
            if(args.bitmapBytes()>0)regions.put(Role.ADAPTER_ARGUMENT_BITMAP,grant(root,sub(root,argsBitmapStart,args.bitmapBytes()),contract));if(result.bitmapBytes()>0)regions.put(Role.ADAPTER_RESULT_BITMAP,grant(root,sub(root,resultBitmapStart,result.bitmapBytes()),contract));
            regions.put(Role.TICKET_TABLE,grant(backing,sub(backing,offset,ticketBytes),commonContract));offset=Math.addExact(offset,ticketBytes);
            regions.put(Role.RECEIPT_TABLE,grant(backing,sub(backing,offset,receiptBytes),commonContract));offset=Math.addExact(offset,receiptBytes);
            // These are independent precharged protected extents, disjoint
            // from the adapter and each other. Capture is a non-owning copy.
            Map<String,Object> terminalLayout=supervisor.readNativeAdmissionContent(plan.layout());
            Map<String,Object> helper=supervisor.readNativeAdmissionContent(plan.helper());
            frame(regions,source.numericId(),Role.CONTROL_FRAME,Role.CONTROL_BITMAP,reference(terminalLayout,"control_frame_ref"),register,check);
            frame(regions,source.numericId(),Role.EVIDENCE_FRAME,Role.EVIDENCE_BITMAP,reference(terminalLayout,"evidence_frame_ref"),register,check);
            frame(regions,source.numericId(),Role.CAPTURE_FRAME,Role.CAPTURE_BITMAP,reference(helper,"result_layout_ref"),register,check);
            boolean counted=Set.of("io.stream.read","io.stream.write").contains(source.service());
            if((counted||Set.of("io.stream.seek","io.file.open","io.handle.close").contains(source.service()))&&plan.normalProjection())
                frame(regions,source.numericId(),Role.CARRIER_FRAME,Role.CARRIER_BITMAP,reference(Json.object(terminalLayout.get("normal_projection")),"frame_ref"),register,check);
            if(counted&&plan.partialProjection())
                frame(regions,source.numericId(),Role.PARTIAL_CARRIER_FRAME,Role.PARTIAL_CARRIER_BITMAP,reference(Json.object(terminalLayout.get("partial_projection")),"frame_ref"),register,check);
            if(counted){
                // The same cap used for initial TypedCellRecord table capacity. The
                // receive transition reserves one protected word per possible cell.
                var profile=binding.grant().profile();
                long cells=Math.max(1,Math.min(profile.cap("record_count"),Math.max(profile.cap("native_stack_depth"),Math.max(1,profile.cap("native_heap")/32768))));
                Region scratch=physical.allocate("NATIVE_SERVICE_"+source.numericId()+"_COUNTED_CELL_SCRATCH",Math.multiplyExact(cells,8),8,check);
                long scratchContract=id();register.accept(scratch,scratchContract);regions.put(Role.COUNTED_CELL_SCRATCH,grant(scratch,scratch,scratchContract));
            }
            Map<String,Long> immutable=new LinkedHashMap<>();for(String field:R8LinuxServiceRuntimeRoot.IMMUTABLE_FIELDS)immutable.put(field,field.equals("adopted_count_unit_identity")&&!plan.pinned().containsKey("adopted_count_unit_ref")?0L:id());
            rows.add(new Site(source,id(),id(),plan.countUnit(),immutable,id(),plan.normalProjection()?id():0,plan.partialProjection()?id():0,plan.normalProjection()?id():0,plan.partialProjection()?id():0,new Table(id(),id(),tickets),new Table(id(),id(),receipts),regions));
        }
        require(offset==backing.bytes(),"Actual terminal allocation subranges differ");sites=List.copyOf(rows);
    }
    List<Site> sites(){return sites;}
    Region directory(){return directory;}
    Result publish(R8LinuxStartupCoordinator.Target target,R8NativeMemoryBootstrap.Result memory,Ref preallocation,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!attempted&&target.local().binding().equals(binding)&&target.local().heap()==heap&&target.local().runtimeBackings()==physical&&target.local().startupSources().equals(sources),"Actual Linux terminal publication scope differs");attempted=true;
        var gate=target.gate().proof();supervisor.verifyControllerNativeProof(gate.evidence());supervisor.verifyControllerNativeProof(memory.publication().observed());
        Map<String,Long> fields=new LinkedHashMap<>();var run=binding.runtime();fields.put("magic",magic("AICSTE2\0"));fields.put("version",2L);fields.put("header_bytes",directory.bytes());fields.put("runtime_instance",run.runtimeInstance());fields.put("run_ledger_identity",run.ledgerId());fields.put("ledger_generation",run.generation());fields.put("authority_id",run.authorityId());fields.put("process_scope",processScope);fields.put("directory_identity",directoryIdentity);fields.put("directory_generation",directoryGeneration);table(fields,"provider",providerTable,header.get(Role.PROVIDER_TABLE),sites.size());fields.put("directory_gate",memory.publication().directoryAddress().add(BigInteger.valueOf(R8NativeSidecars.fieldOffset("MemoryDirectoryPrefix","directory_lock"))).longValueExact());fields.put("root_publication_receipt_id",publicationIdentity);
        byte[] directoryImage=encode("directory",fields),indexImage=R8LinuxServiceRuntimeRoot.image(binding,processScope,directoryIdentity,directoryGeneration,publicationIdentity,providerTable,header,sites);
        Map<Region,byte[]> records=new LinkedHashMap<>();records.put(directory,directoryImage);records.put(index,indexImage);long stride=R8NativeServiceTerminalGeometry.layout("provider_row").stride();
        List<Region> allocations=new ArrayList<>();allocations.add(backing);
        for(int i=0;i<sites.size();i++){Site site=sites.get(i);records.put(sub(providers,Math.multiplyExact((long)i,stride),stride),providerRow(site));allocations.add(site.regions().get(Role.PROVIDER_ROOT).region());
            for(Role role:TERMINAL_BACKINGS){
                Backing actual=site.regions().get(role);if(actual!=null)allocations.add(actual.region());
            }
        }
        Ref reservation=supervisor.retainMetadata("linux-native-service-initialization",body("ACTUAL_NATIVE_SERVICE_TERMINAL_INITIALIZATION_RESERVATION","preallocation_ref",preallocation.wire(),"actual_gate_ref",gate.evidence().wire(),"actual_root_birth_ref",target.root().birth().observation().wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),"actual_site_plans",sites.stream().map(site->site.source().plan().plan().wire()).toList(),"allocation_refs",allocations.stream().map(r->r.allocation().receipt().wire()).toList()));
        var claim=physical.claim(reservation,allocations,check);for(var entry:records.entrySet()){check.check();physical.write(claim,entry.getKey(),0,entry.getValue());}physical.fence(claim);
        for(var entry:records.entrySet())require(Arrays.equals(entry.getValue(),physical.read(entry.getKey(),0,entry.getValue().length)),"Actual populated Linux service registry readback differs");
        if(sites.isEmpty())verifyZero(providers,check);
        for(Site site:sites){verifyZero(site.regions().get(Role.TICKET_TABLE).region(),check);verifyZero(site.regions().get(Role.RECEIPT_TABLE).region(),check);verifyZero(site.regions().get(Role.PROVIDER_ROOT).region(),check);
            for(Role role:TERMINAL_BACKINGS){Backing actual=site.regions().get(role);if(actual!=null)verifyZero(actual.region(),check);}
        }
        var actual=physical.publish(claim,check);List<Installation> installed=new ArrayList<>();List<Service> services=new ArrayList<>();
        for(int i=0;i<sites.size();i++){
            Site site=sites.get(i);
            var source=site.source();var plan=source.plan();var root=site.regions().get(Role.PROVIDER_ROOT);var view=actual.targetViews().get(root.region().allocation());require(view!=null,"Actual provider root readback unavailable");
            Map<String,Object> registryWords=new LinkedHashMap<>(),pinnedRefs=new LinkedHashMap<>();site.immutable().forEach((name,value)->registryWords.put(name,Long.toString(value)));plan.pinned().forEach((name,ref)->pinnedRefs.put(name,ref.wire()));
            Ref registration=supervisor.retainMetadata("linux-native-service-provider-registration",body("ACTUAL_NATIVE_SERVICE_TERMINAL_PROVIDER_REGISTRATION","actual_gate_ref",gate.evidence().wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),"actual_initialization_ref",actual.publication().wire(),"actual_provider_root_ref",root.region().allocation().receipt().wire(),"actual_provider_root_view_ref",view.observed().wire(),"actual_service_plan_ref",plan.plan().wire(),"actual_provider_ref",plan.provider().wire(),"actual_guard_ref",plan.guard().wire(),"actual_callback_registration_ref",plan.callback().registration().wire(),"actual_callback_transport_ref",plan.callback().transport().wire(),"source_site",Long.toString(source.numericId()),"provider_registration_id",Long.toString(site.registration()),"provider_generation",Long.toString(site.generation()),"actual_registry_words",registryWords,"actual_pinned_refs",pinnedRefs,"actual_installation_ref",plan.installation().wire(),"actual_installation_index_sha256",Archive.sha256(indexImage),"projection_ids",List.of(Long.toString(site.errorProjection()),Long.toString(site.normalProjection()),Long.toString(site.partialProjection()),Long.toString(site.normalLayout()),Long.toString(site.partialLayout())),"callback_installation_state","PENDING_LOADER_GATE","actual_protected_registry_readback_verified",true,"regions",site.regions().entrySet().stream().map(e->Json.obj("role",e.getKey().name(),"backing",e.getValue().wire())).toList()));
            installed.add(new Installation(site,registration,sub(providers,Math.multiplyExact((long)i,stride),stride),directoryGeneration,fields.get("directory_gate"),providerRow(site)));services.add(new Service(source.numericId(),source.module(),source.operation(),source.service(),plan.plan(),plan.provider(),plan.guard()));
        }
        Ref layout=supervisor.retainMetadata("linux-native-service-terminal-layout",body("ACTUAL_NATIVE_SERVICE_TERMINAL_LAYOUT","supplement_sha256",R8Product.DP15_SERVICE_TERMINAL_TRANSPORT_SUPPLEMENT_SHA256,"directory_bytes",Long.toString(directory.bytes()),"provider_stride",Long.toString(stride),"actual_installation_index_bytes",Long.toString(index.bytes()),"actual_installation_index_sha256",Archive.sha256(indexImage)));
        Ref publication=supervisor.retainMetadata("linux-native-service-terminal-publication",body("ACTUAL_NATIVE_SERVICE_TERMINAL_DIRECTORY_PUBLICATION","actual_gate_ref",gate.evidence().wire(),"actual_root_birth_ref",target.root().birth().observation().wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),"actual_initialization_ref",actual.publication().wire(),"actual_layout_ref",layout.wire(),"actual_source_catalog_ref",sources.catalog().wire(),"provider_registration_refs",installed.stream().map(i->i.physicalRegistration().wire()).toList(),"directory_address",directory.address().toString(),"directory_identity",Long.toString(directoryIdentity),"directory_generation",Long.toString(directoryGeneration),"root_publication_receipt_id",Long.toString(publicationIdentity),"callback_installation_state",sites.isEmpty()?"NOT_REQUIRED":"PENDING_LOADER_GATE"));
        return new Result(new Endpoint(EndpointKind.EFFECTS_SERVICES,directory,layout,publication,Archive.sha256(directoryImage),services),publication,installed);
    }
    private byte[] providerRow(Site site){var row=new LinkedHashMap<>(site.immutable());var root=site.regions().get(Role.PROVIDER_ROOT);row.put("provider_registration_id",site.registration());row.put("provider_generation",site.generation());row.put("state",1L);row.put("source_site",site.source().numericId());row.put("provider_root_allocation_id",root.region().allocation().allocation());row.put("provider_root_generation",root.region().allocation().generation());row.put("provider_root_offset",root.region().address().subtract(root.registeredBase()).longValueExact());row.put("provider_root_extent",root.region().bytes());row.put("provider_root_charge_id",root.region().charge());row.put("provider_root_backing_receipt",root.receipt());row.put("count_unit_code",site.countUnit());table(row,"ticket",site.tickets(),site.regions().get(Role.TICKET_TABLE),0);table(row,"receipt",site.receipts(),site.regions().get(Role.RECEIPT_TABLE),0);return encode("provider_row",row);}
    private static void table(Map<String,Long> row,String prefix,Table table,Backing backing,int used){row.put(prefix+"_table_identity",table.identity());row.put(prefix+"_table_generation",table.generation());row.put(prefix+"_base",backing.region().address().longValueExact());row.put(prefix+"_used",(long)used);row.put(prefix+"_capacity",(long)table.capacity());row.put(prefix+"_extent",backing.region().bytes());row.put(prefix+"_charge_id",backing.region().charge());row.put(prefix+"_backing_receipt_id",backing.receipt());}
    private void verifyZero(Region region,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{for(long offset=0;offset<region.bytes();){check.check();int count=(int)Math.min(8192,region.bytes()-offset);byte[] bytes=physical.read(region,offset,count);for(byte value:bytes)require(value==0,"Actual unused service terminal backing is not zero");offset=Math.addExact(offset,count);}}
    private Backing grant(Region whole,Region region,long contract){return new Backing(region,whole.address(),id(),actor,scope,scopeIdentity,lifetime,contract);}
    private static Ref reference(Map<String,Object> source,String field){
        var ref=R8EvidenceStore.ContentRef.read(source.get(field));require(ref.present(),"Actual service frame layout unavailable: "+field);return new Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());
    }
    private void frame(Map<Role,Backing> regions,long site,Role frame,Role bitmap,Ref layout,BiConsumer<Region,Long> register,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        supervisor.verifyNativeAdmissionReference(layout);Map<String,Object> shape=supervisor.readNativeAdmissionContent(layout);
        require("AIC.ValueFrameLayout/1".equals(shape.get("schema")),"Actual service frame layout differs");
        long bytes=R8Budget.unsigned(shape.get("total_bytes")),bitmapBytes=R8Budget.unsigned(shape.get("init_bitmap_bytes")),alignment=R8Budget.unsigned(shape.get("alignment_bytes"));
        require(bytes>=64&&alignment>=8&&(alignment&(alignment-1))==0&&bitmapBytes>0,"Actual service terminal frame or bitmap extent differs");
        for(Role role:List.of(frame,bitmap)){
            Region actual=physical.allocate("NATIVE_SERVICE_"+site+"_"+role.name(),role==frame?bytes:bitmapBytes,role==frame?Math.toIntExact(alignment):8,check);long contract=id();register.accept(actual,contract);regions.put(role,grant(actual,actual,contract));
        }
    }
    private long id(){return registry.id();}
    private Map<String,Object> body(String kind,Object... entries){Map<String,Object> result=new LinkedHashMap<>(Json.obj("kind",kind,"identity",binding.plan().identity(),"lease_id",heap.lease().leaseId()));for(int i=0;i<entries.length;i+=2)result.put((String)entries[i],entries[i+1]);return result;}
    private static Region sub(Region parent,long offset,long bytes){require(offset>=0&&bytes>0&&offset<=parent.bytes()-bytes,"Actual service backing subrange differs");return new Region(parent.allocation(),parent.address().add(BigInteger.valueOf(offset)),bytes);}
    private static long align(long at,long alignment){return Math.multiplyExact(Math.floorDiv(Math.addExact(at,alignment-1),alignment),alignment);}
    private static long magic(String text){return ByteBuffer.wrap(text.getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong();}
    private static byte[] encode(String kind,Map<String,Long> values){var layout=R8NativeServiceTerminalGeometry.layout(kind);require(layout.fields().keySet().containsAll(values.keySet()),"Actual adopted service terminal record differs");ByteBuffer out=ByteBuffer.allocate(Math.toIntExact(layout.bytes())).order(ByteOrder.LITTLE_ENDIAN);values.forEach((key,value)->out.putLong(Math.toIntExact(layout.offset(key)),value));return out.array();}
    private static void require(boolean ok,String reason){if(!ok)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
