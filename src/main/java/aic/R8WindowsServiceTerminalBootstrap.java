package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Claim;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeRuntimeTablesBootstrap.Endpoint;
import aic.R8NativeRuntimeTablesBootstrap.EndpointKind;
import aic.R8NativeRuntimeTablesBootstrap.Service;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/** Actual startup backing for the adopted service terminal directory at RuntimeContext.services. */
final class R8WindowsServiceTerminalBootstrap {
    record Site(R8ModuleResolver.ModuleKey module,String operationId,String serviceId,long sourceSite,int ticketCapacity,int receiptCapacity){
        Site{
            Objects.requireNonNull(module);Objects.requireNonNull(operationId);Objects.requireNonNull(serviceId);
            require(sourceSite>0&&ticketCapacity>0&&receiptCapacity>0&&!serviceId.equals("service.call"),"Actual selected service terminal site is unavailable");
        }
    }
    record Selection(int providerCapacity,long maximumCharge,List<Site> sites,Ref actualSelection){
        Selection{
            sites=List.copyOf(sites);Objects.requireNonNull(actualSelection);
            require(providerCapacity>0&&providerCapacity>=sites.size()&&maximumCharge>0,"Actual native service terminal capacity unavailable");
            Set<Long> identities=new HashSet<>();Set<List<Object>> operations=new HashSet<>();
            for(Site site:sites)require(identities.add(site.sourceSite())&&operations.add(List.of(site.module(),site.operationId())),"Duplicate actual service terminal site");
        }
    }
    record Table(long identity,long generation,long backingReceipt,Region region,int capacity,long stride){}
    record ProviderSlot(Site site,long registration,long generation,Table tickets,Table receipts){}
    record Preallocated(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,
                        Selection selection,R8WindowsProtectedMapping mapping,Region backing,Region directory,Region index,Table providers,
                        long directoryIdentity,long directoryGeneration,long publicationIdentity,List<ProviderSlot> slots,Ref role){
        Preallocated{slots=List.copyOf(slots);}
        Allocation allocation(){return directory.allocation();}
        Map<Allocation,Ref> roles(){return Map.of(allocation(),role);}
    }
    /** Selected provider-owned backing and independently verified numeric registry material. */
    record Installed(ProviderSlot slot,Service service,Region actualProviderRoot,Ref actualProviderRootView,
                     Map<String,BigInteger> registryWords,Ref actualRegistration,R8LinuxServiceRuntimeRoot.Site indexSite,Map<R8LinuxServiceRuntimeRoot.Role,R8LinuxServiceRuntimeRoot.Backing> indexHeader){
        Installed{
            Objects.requireNonNull(slot);Objects.requireNonNull(service);Objects.requireNonNull(actualProviderRoot);
            Objects.requireNonNull(actualProviderRootView);Objects.requireNonNull(actualRegistration);Objects.requireNonNull(indexSite);registryWords=Map.copyOf(registryWords);indexHeader=Map.copyOf(indexHeader);
        }
    }
    record Result(Endpoint endpoint,Ref initializedTargetView,Ref actualPublication,List<Installed> installed,
                  List<R8NativeServiceTerminalInstallation> serviceInstallations){
        Result{installed=List.copyOf(installed);serviceInstallations=List.copyOf(serviceInstallations);}
    }
    private static final Set<String> REGISTRY_FIELDS=Set.of("service_binding_identity","selected_recipe_identity","helper_signature_identity",
            "guard_binding_identity","target_profile_identity","runtime_profile_identity","provider_artifact_identity","provider_root_backing_receipt",
            "registration_receipt_id","count_unit_code","adopted_count_unit_identity","typed_projection_registry_identity",
            "typed_projection_registry_generation","endpoint_registry_identity");
    private final Preallocated local;
    private final R8WindowsGuard.NativeRootGate gate;
    private final R8ActorLedger.ActorRecord actor;
    private final R8SymbolJson.Checkpoint check;
    private R8WindowsProtectedMapping.TargetView target;
    private boolean attempted;private Result published;

    static Preallocated preallocate(R8WindowsStartupAllocator allocator,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Selection selection,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        check.check();Binding b=heap.binding();
        supervisor.verifyControllerNativeProof(selection.actualSelection());
        Map<String,Object> source=supervisor.readNativeAdmissionContent(selection.actualSelection());
        same(source,"kind","ACTUAL_NATIVE_SERVICE_TERMINAL_SELECTION");same(source,"identity",b.plan().identity());same(source,"lease_id",heap.lease().leaseId());
        same(source,"provider_capacity",Integer.toString(selection.providerCapacity()));same(source,"maximum_charge",Long.toString(selection.maximumCharge()));
        same(source,"sites",selection.sites().stream().map(R8WindowsServiceTerminalBootstrap::siteWire).toList());
        var directoryLayout=R8NativeServiceTerminalGeometry.layout("directory");
        long providerStride=R8NativeServiceTerminalGeometry.layout("provider_row").stride();
        long ticketStride=R8NativeServiceTerminalGeometry.layout("ticket_row").stride();
        long receiptStride=R8NativeServiceTerminalGeometry.layout("receipt_binding_row").stride();
        long providersBytes=Math.multiplyExact(providerStride,selection.providerCapacity());
        long indexBytes=selection.sites().isEmpty()?0:R8LinuxServiceRuntimeRoot.bytes(selection.sites().size());
        long bytes=Math.addExact(Math.addExact(directoryLayout.bytes(),indexBytes),providersBytes);
        for(Site site:selection.sites()){
            check.check();R8NativeServiceTerminalGeometry.profile(site.serviceId());
            bytes=Math.addExact(bytes,Math.addExact(Math.multiplyExact(ticketStride,site.ticketCapacity()),Math.multiplyExact(receiptStride,site.receiptCapacity())));
        }
        require(bytes<=selection.maximumCharge()&&selection.maximumCharge()<=b.grant().profile().cap("native_heap"),"Actual service terminal backing capacity exceeds native heap limit");
        R8WindowsProtectedMapping mapping=allocator.allocateAdditional(bytes,selection.maximumCharge(),check);
        long directoryIdentity=heap.allocateIdentity(),directoryGeneration=heap.allocateIdentity(),publicationIdentity=heap.allocateIdentity();
        Region backing=mapping.localRegion(0,bytes),directory=mapping.localRegion(0,directoryLayout.bytes());
        Region index=indexBytes==0?null:mapping.localRegion(directoryLayout.bytes(),indexBytes);
        Table providers=table(heap,mapping,Math.addExact(directoryLayout.bytes(),indexBytes),selection.providerCapacity(),providerStride);
        long offset=Math.addExact(Math.addExact(directoryLayout.bytes(),indexBytes),providersBytes);List<ProviderSlot> slots=new ArrayList<>();
        List<Site> ordered=selection.sites().stream().sorted(Comparator.comparingLong(Site::sourceSite)).toList();
        for(Site site:ordered){
            check.check();long registration=heap.allocateIdentity(),generation=heap.allocateIdentity();
            Table tickets=table(heap,mapping,offset,site.ticketCapacity(),ticketStride);offset=Math.addExact(offset,tickets.region().bytes());
            Table receipts=table(heap,mapping,offset,site.receiptCapacity(),receiptStride);offset=Math.addExact(offset,receipts.region().bytes());
            slots.add(new ProviderSlot(site,registration,generation,tickets,receipts));
        }
        require(offset==bytes,"Actual service terminal protected subrange population differs");
        Allocation allocation=directory.allocation();
        Ref role=supervisor.retainMetadata("native-service-terminal-backing-role",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT","identity",b.plan().identity(),"lease_id",heap.lease().leaseId(),
                "allocation_ref",allocation.receipt().wire(),"role","SERVICE_TERMINAL_DIRECTORY_AND_TABLES","selection_ref",selection.actualSelection().wire(),
                "directory_identity",Long.toString(directoryIdentity),"directory_generation",Long.toString(directoryGeneration),"directory_address",directory.address().toString(),
                "directory_extent",Long.toString(directory.bytes()),"installation_index_extent",Long.toString(indexBytes),"provider_table",tableWire(providers),"slots",slots.stream().map(R8WindowsServiceTerminalBootstrap::slotWire).toList()));
        heap.assignBootstrapRole(heap.reservationFor(allocation),role);
        return new Preallocated(b,heap,supervisor,selection,mapping,backing,directory,index,providers,directoryIdentity,directoryGeneration,publicationIdentity,slots,role);
    }
    R8WindowsServiceTerminalBootstrap(Preallocated local,R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord actor,R8SymbolJson.Checkpoint check){
        this.local=Objects.requireNonNull(local);this.gate=Objects.requireNonNull(gate);this.actor=Objects.requireNonNull(actor);this.check=Objects.requireNonNull(check);
        require(gate.proof().root().equals(actor),"Actual terminal directory root gate differs");
    }
    R8WindowsProtectedMapping.TargetView map()throws R8ExecutionGuard.GuardFailure{
        require(target==null&&!attempted,"Actual service terminal fresh target mapping already attempted");
        target=local.mapping().mapFreshTarget(gate,actor,local.role(),check);
        return target;
    }
    Result initialize(R8NativeMemoryBootstrap.Result memory,List<Installed> installed)throws R8ExecutionGuard.GuardFailure{
        require(target!=null&&!attempted,"Actual service terminal guarded initialization unavailable");
        attempted=true;
        try{
            List<Installed> sources=List.copyOf(installed);
            published=local.mapping().withGatedInitialization(gate,actor,()->initializeClaim(memory,sources),check);
            return published;
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
            try{local.mapping().hold();}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){failure.addSuppressed(hold);}
            var unresolved=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual native service terminal directory initialization unresolved",true);unresolved.addSuppressed(failure);throw unresolved;
        }
    }
    void verifyPublished(Result actual){
        require(actual!=null&&actual.equals(published),"Actual service terminal publication differs");
        local.heap().verifyWindowsTargetView(local.heap().reservationFor(local.allocation()),actual.initializedTargetView(),gate.proof());
        local.supervisor().verifyControllerNativeProof(actual.actualPublication());
    }
    byte[] readPublished(Result actual,Region region,long offset,int count)throws R8ExecutionGuard.GuardFailure{
        verifyPublished(actual);
        require(actual.endpoint().backing().equals(region),"Actual runtime service directory read region differs");
        return local.mapping().readInitializedTarget(gate,actor,actual.initializedTargetView(),region,offset,count,check);
    }
    private Result initializeClaim(R8NativeMemoryBootstrap.Result memory,List<Installed> installed)throws R8ExecutionGuard.GuardFailure{
        check.check();Binding b=local.binding();var supervisor=local.supervisor();var heap=local.heap();var mapping=local.mapping();
        heap.verifyWindowsTargetView(heap.reservationFor(local.allocation()),target.observed(),gate.proof());
        supervisor.verifyControllerNativeProof(memory.publication().observed());
        require(installed.size()==local.slots().size(),"Actual installed service registration population differs");
        Map<ProviderSlot,Installed> bySlot=new LinkedHashMap<>();
        for(Installed source:installed)require(bySlot.putIfAbsent(source.slot(),source)==null&&local.slots().contains(source.slot()),"Actual installed provider slot differs");
        Map<Long,byte[]> records=new TreeMap<>();List<Service> services=new ArrayList<>();List<R8NativeServiceTerminalInstallation> serviceInstallations=new ArrayList<>();
        var runtime=b.runtime();var header=words("directory");
        header.put("magic",new BigInteger(Long.toUnsignedString(ByteBuffer.wrap("AICSTE2\0".getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong())));
        put(header,"version",2);put(header,"header_bytes",local.directory().bytes());put(header,"runtime_instance",runtime.runtimeInstance());
        put(header,"run_ledger_identity",runtime.ledgerId());put(header,"ledger_generation",runtime.generation());put(header,"authority_id",runtime.authorityId());
        put(header,"process_scope",memory.publication().processScope());put(header,"directory_identity",local.directoryIdentity());
        put(header,"directory_generation",local.directoryGeneration());writeTable(header,local.providers(),"provider",installed.size());
        header.put("directory_gate",memory.publication().directoryAddress().add(BigInteger.valueOf(R8NativeSidecars.fieldOffset("MemoryDirectoryPrefix","directory_lock"))));
        put(header,"root_publication_receipt_id",local.publicationIdentity());
        byte[] directory=encode("directory",header);records.put(0L,directory);
        if(!installed.isEmpty()){
            require(local.index()!=null,"Actual selected provider index backing unavailable");
            var indexHeader=installed.get(0).indexHeader();List<R8LinuxServiceRuntimeRoot.Site> exactSites=new ArrayList<>();
            for(ProviderSlot slot:local.slots()){
                Installed entry=bySlot.get(slot);require(entry.indexHeader().equals(indexHeader)&&entry.indexSite().source().numericId()==slot.site().sourceSite()&&entry.indexSite().registration()==slot.registration()&&entry.indexSite().generation()==slot.generation(),"Actual provider index source differs from selected protected registration");exactSites.add(entry.indexSite());
            }
            var providerTable=new R8LinuxServiceRuntimeRoot.Table(local.providers().identity(),local.providers().generation(),local.providers().capacity());
            byte[] index=R8LinuxServiceRuntimeRoot.image(b,memory.publication().processScope(),local.directoryIdentity(),local.directoryGeneration(),local.publicationIdentity(),providerTable,indexHeader,exactSites);
            require(index.length==local.index().bytes(),"Actual service installation index bytes differ");records.put(offset(local.index()),index);
        }
        for(int i=0;i<local.slots().size();i++){
            check.check();ProviderSlot slot=local.slots().get(i);Installed actual=bySlot.get(slot);
            byte[] provider=providerRow(memory,actual);long providerOffset=Math.multiplyExact((long)i,local.providers().stride());
            records.put(Math.addExact(offset(local.providers().region()),providerOffset),provider);
            Region providerBacking=new Region(local.providers().region().allocation(),local.providers().region().address().add(BigInteger.valueOf(providerOffset)),local.providers().stride());
            serviceInstallations.add(new R8NativeServiceTerminalInstallation.Entry(actual.indexSite(),actual.actualRegistration(),providerBacking,
                    local.directoryGeneration(),header.get("directory_gate").longValueExact(),provider));
            services.add(actual.service());
        }
        Ref reservation=supervisor.retainMetadata("native-service-terminal-initialization-reservation",Json.obj("kind","ACTUAL_NATIVE_SERVICE_TERMINAL_INITIALIZATION_RESERVATION","identity",b.plan().identity(),"lease_id",heap.lease().leaseId(),
                "role_ref",local.role().wire(),"actual_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",actor.birth().observation().wire(),
                "actual_memory_publication_ref",memory.publication().observed().wire(),"actual_target_view_ref",target.observed().wire(),
                "installed_registrations",installed.stream().map(i->i.actualRegistration().wire()).toList()));
        Claim claim=heap.beginGatedInitialization(reservation,List.of(local.allocation()),gate.proof());
        mapping.begin(claim,check);
        Region full=new Region(local.allocation(),local.allocation().base(),local.allocation().mappedBytes());
        for(var entry:records.entrySet()){check.check();mapping.write(claim,full,entry.getKey(),entry.getValue());}
        mapping.fence(claim);String digest=verifyFull(claim,full,records);
        Ref gated=supervisor.retainMetadata("native-service-terminal-gated-publication",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_GATED_INITIALIZATION_PUBLICATION",
                "identity",b.plan().identity(),"lease_id",heap.lease().leaseId(),"bootstrap_reservation_ref",reservation.wire(),"claim_ref",claim.evidence().wire(),
                "actual_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",actor.birth().observation().wire(),
                "allocation_readbacks",List.of(Json.obj("allocation_ref",local.allocation().receipt().wire(),"mapping_identity",local.allocation().mappingIdentity(),
                "mapped_bytes",Long.toString(local.allocation().mappedBytes()),"sha256",digest))));
        mapping.finishGated(claim,gated,check);
        var initialized=mapping.observeInitializedTarget(gate,actor,check);
        Ref layout=supervisor.retainMetadata("native-service-terminal-layout",Json.obj("kind","ACTUAL_NATIVE_SERVICE_TERMINAL_LAYOUT",
                "supplement_sha256",R8Product.DP15_SERVICE_TERMINAL_TRANSPORT_SUPPLEMENT_SHA256,"directory_bytes",Long.toString(local.directory().bytes()),
                "provider_stride",Long.toString(local.providers().stride()),"role_ref",local.role().wire()));
        Ref publication=supervisor.retainMetadata("native-service-terminal-directory-publication",Json.obj("kind","ACTUAL_NATIVE_SERVICE_TERMINAL_DIRECTORY_PUBLICATION",
                "identity",b.plan().identity(),"lease_id",heap.lease().leaseId(),"actual_gate_ref",gate.proof().evidence().wire(),
                "actual_root_birth_ref",actor.birth().observation().wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),"actual_layout_ref",layout.wire(),
                "actual_initialization_ref",gated.wire(),"actual_initialized_target_view_ref",initialized.observed().wire(),
                "directory_address",local.directory().address().toString(),"directory_identity",Long.toString(local.directoryIdentity()),
                "directory_generation",Long.toString(local.directoryGeneration()),"root_publication_receipt_id",Long.toString(local.publicationIdentity()),
                "provider_registration_refs",installed.stream().map(i->i.actualRegistration().wire()).toList(),"actual_full_backing_sha256",digest));
        return new Result(new Endpoint(EndpointKind.EFFECTS_SERVICES,local.directory(),layout,publication,Archive.sha256(directory),services),initialized.observed(),publication,installed,serviceInstallations);
    }
    private byte[] providerRow(R8NativeMemoryBootstrap.Result memory,Installed actual){
        require(actual!=null,"Actual service terminal provider source is absent");ProviderSlot slot=actual.slot();
        Site site=slot.site();Service service=actual.service();Region root=actual.actualProviderRoot();
        require(site.sourceSite()==service.sourceSite()&&site.module().equals(service.module())&&site.operationId().equals(service.operationId())&&site.serviceId().equals(service.serviceId())&&actual.registryWords().keySet().equals(REGISTRY_FIELDS),"Actual selected provider service or registry population differs");
        var supervisor=local.supervisor();
        supervisor.verifyControllerNativeProof(actual.actualRegistration());
        Map<String,Object> source=supervisor.readNativeAdmissionContent(actual.actualRegistration());
        same(source,"kind","ACTUAL_NATIVE_SERVICE_TERMINAL_PROVIDER_REGISTRATION");same(source,"identity",local.binding().plan().identity());same(source,"lease_id",local.heap().lease().leaseId());
        same(source,"selection_ref",local.selection().actualSelection().wire());same(source,"actual_gate_ref",gate.proof().evidence().wire());same(source,"actual_memory_publication_ref",memory.publication().observed().wire());
        same(source,"actual_slot",slotWire(slot));same(source,"actual_provider_root_ref",root.allocation().receipt().wire());same(source,"actual_provider_root_view_ref",actual.actualProviderRootView().wire());
        same(source,"actual_service_plan_ref",service.actualPlan().wire());same(source,"actual_provider_ref",service.actualProvider().wire());same(source,"actual_guard_ref",service.actualGuard().wire());
        verifyTerminalBackings(actual,source);
        Ref linked=Ref.read(source.get("actual_linked_callback_ref"));supervisor.verifyControllerNativeProof(linked);Map<String,Object> callback=supervisor.readNativeAdmissionContent(linked);
        same(callback,"kind","ACTUAL_WINDOWS_NATIVE_SERVICE_CALLBACK_LINKED_BINDING");same(callback,"identity",local.binding().plan().identity());same(callback,"lease_id",local.heap().lease().leaseId());same(callback,"actual_root_gate_ref",gate.proof().evidence().wire());same(callback,"source_site",Long.toString(site.sourceSite()));same(callback,"actual_transport_ref",actual.indexSite().source().plan().callback().transport().wire());same(callback,"actual_callback_symbol",actual.indexSite().source().plan().callback().symbolId());same(callback,"dispatch_state","NOT_INSTALLED");
        Map<String,Object> registry=new LinkedHashMap<>();actual.registryWords().forEach((k,v)->registry.put(k,v.toString()));same(source,"actual_registry_words",registry);
        same(source,"actual_installed_provider_registration_verified",true);
        for(Ref ref:List.of(service.actualPlan(),service.actualProvider(),service.actualGuard()))supervisor.verifyNativeAdmissionReference(ref);
        local.heap().verifyWindowsTargetView(local.heap().reservationFor(root.allocation()),actual.actualProviderRootView(),gate.proof());
        require(!root.allocation().equals(local.allocation()),"Actual provider root aliases its terminal directory backing");
        var row=words("provider_row");row.putAll(actual.registryWords());
        long unit=R8NativeServiceTerminalGeometry.countUnit(site.serviceId()).code();BigInteger actualUnit=row.get("count_unit_code");
        require(actualUnit.equals(BigInteger.valueOf(unit))||unit==0&&actualUnit.equals(BigInteger.valueOf(13)),"Actual provider count unit differs from adopted service contract");
        for(String field:REGISTRY_FIELDS)if(!Set.of("count_unit_code","adopted_count_unit_identity").contains(field))require(row.get(field).signum()>0,"Actual provider registry identity missing: "+field);
        BigInteger specialization=row.get("adopted_count_unit_identity");
        if(actualUnit.intValueExact()==13){
            // The adopted foreign route may expressly have no common count. An existing
            // no-common-count service specialized to code13 requires its actual adopted binding.
            require(unit==13||specialization.signum()>0,"Actual adopted provider count specialization is missing");
            if(specialization.signum()>0)supervisor.verifyNativeAdmissionReference(Ref.read(source.get("actual_count_specialization_ref")));
            else require(source.get("actual_count_specialization_ref")==null,"Actual foreign no-count registration supplies a conflicting specialization");
        }else require(specialization.signum()==0&&source.get("actual_count_specialization_ref")==null,"Actual fixed provider count unit cannot carry another specialization");
        put(row,"provider_registration_id",slot.registration());put(row,"provider_generation",slot.generation());put(row,"state",1);put(row,"source_site",site.sourceSite());
        put(row,"provider_root_allocation_id",root.allocation().allocation());put(row,"provider_root_generation",root.allocation().generation());
        row.put("provider_root_offset",root.address().subtract(root.allocation().base()));put(row,"provider_root_extent",root.bytes());put(row,"provider_root_charge_id",root.charge());
        writeTable(row,slot.tickets(),"ticket",0);writeTable(row,slot.receipts(),"receipt",0);
        return encode("provider_row",row);
    }
    private void verifyTerminalBackings(Installed actual,Map<String,Object> registration){
        var supervisor=local.supervisor();
        List<Map.Entry<R8LinuxServiceRuntimeRoot.Role,R8LinuxServiceRuntimeRoot.Backing>> expected=actual.indexSite().regions().entrySet().stream().sorted(Map.Entry.comparingByKey()).toList();
        List<Object> rows=Json.array(registration.get("actual_terminal_role_backings"));require(rows.size()==expected.size(),"Actual Windows terminal role backing population differs");
        for(int index=0;index<expected.size();index++){
            var item=expected.get(index);var row=Json.object(rows.get(index));var role=item.getKey();var backing=item.getValue();Region region=backing.region();
            same(row,"role",role.name());same(row,"actual_backing",backing.wire());
            Ref roleAssignment=Ref.read(row.get("actual_role_assignment_ref"));supervisor.verifyControllerNativeProof(roleAssignment);
            Map<String,Object> assignment=supervisor.readNativeAdmissionContent(roleAssignment);
            same(assignment,"identity",local.binding().plan().identity());same(assignment,"lease_id",local.heap().lease().leaseId());
            same(assignment,"allocation_ref",region.allocation().receipt().wire());
            if(region.allocation().equals(local.allocation())){
                same(row,"actual_role_assignment_ref",local.role().wire());same(assignment,"kind","ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT");
                same(assignment,"role","SERVICE_TERMINAL_DIRECTORY_AND_TABLES");same(assignment,"selection_ref",local.selection().actualSelection().wire());
            }else{
                same(assignment,"kind","ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT");same(assignment,"role","SERVICE_CALLBACK_PROTECTED_BACKING");
                same(assignment,"selection_ref",local.selection().actualSelection().wire());same(assignment,"source_site",Long.toString(actual.slot().site().sourceSite()));
                same(assignment,"backing_role",role.name());same(assignment,"address",region.address().toString());same(assignment,"extent",Long.toString(region.bytes()));same(assignment,"charge",Long.toString(region.charge()));
            }
            Ref targetView=Ref.read(row.get("actual_target_view_ref"));supervisor.verifyControllerNativeProof(targetView);
            local.heap().verifyWindowsTargetView(local.heap().reservationFor(region.allocation()),targetView,gate.proof());
        }
    }
    private String verifyFull(Claim claim,Region full,Map<Long,byte[]> expected)throws R8ExecutionGuard.GuardFailure{
        MessageDigest digest;try{digest=MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException impossible){throw new AssertionError(impossible);}
        long offset=0;
        for(var record:expected.entrySet()){
            require(record.getKey()>=offset,"Actual terminal records overlap");
            offset=verifyZero(claim,full,offset,record.getKey(),digest);
            byte[] read=local.mapping().read(claim,full,offset,record.getValue().length);
            require(Arrays.equals(read,record.getValue()),"Actual service terminal populated record readback differs");
            digest.update(read);offset=Math.addExact(offset,read.length);
        }
        verifyZero(claim,full,offset,full.bytes(),digest);return HexFormat.of().formatHex(digest.digest());
    }
    private long verifyZero(Claim claim,Region full,long start,long end,MessageDigest digest)throws R8ExecutionGuard.GuardFailure{
        for(long offset=start;offset<end;){
            check.check();int count=(int)Math.min(8192L,end-offset);byte[] read=local.mapping().read(claim,full,offset,count);
            for(byte value:read)require(value==0,"Actual unused service terminal table/backing is not zero");
            digest.update(read);offset=Math.addExact(offset,count);
        }
        return end;
    }
    private static Table table(R8NativeBootstrapHeap heap,R8WindowsProtectedMapping mapping,long offset,int capacity,long stride){
        return new Table(heap.allocateIdentity(),heap.allocateIdentity(),heap.allocateIdentity(),mapping.localRegion(offset,Math.multiplyExact(capacity,stride)),capacity,stride);
    }
    private long offset(Region region){return region.address().subtract(local.allocation().base()).longValueExact();}
    private static Map<String,BigInteger> words(String name){Map<String,BigInteger> row=new LinkedHashMap<>();R8NativeServiceTerminalGeometry.layout(name).names().forEach(field->row.put(field,BigInteger.ZERO));return row;}
    private static void put(Map<String,BigInteger> row,String field,long value){require(row.containsKey(field)&&value>=0,"Actual terminal record field unavailable: "+field);row.put(field,BigInteger.valueOf(value));}
    private static void writeTable(Map<String,BigInteger> row,Table table,String prefix,int used){
        put(row,prefix+"_table_identity",table.identity());put(row,prefix+"_table_generation",table.generation());
        row.put(prefix+"_base",table.region().address());put(row,prefix+"_used",used);put(row,prefix+"_capacity",table.capacity());
        put(row,prefix+"_extent",table.region().bytes());put(row,prefix+"_charge_id",table.region().charge());put(row,prefix+"_backing_receipt_id",table.backingReceipt());
    }
    private static byte[] encode(String name,Map<String,BigInteger> words){
        var layout=R8NativeServiceTerminalGeometry.layout(name);require(words.keySet().equals(layout.fields().keySet()),"Actual terminal record geometry differs");
        ByteBuffer bytes=ByteBuffer.allocate(Math.toIntExact(layout.bytes())).order(ByteOrder.LITTLE_ENDIAN);
        for(String field:layout.names()){BigInteger word=words.get(field);require(R8LogicalValue.isU64(word),"Actual terminal record exceeds unsigned word range");bytes.putLong(Math.toIntExact(layout.offset(field)),word.longValue());}
        return bytes.array();
    }
    static Map<String,Object> siteWire(Site site){return Json.obj("module_key",site.module().wire(),"operation_id",site.operationId(),"service_id",site.serviceId(),"source_site",Long.toString(site.sourceSite()),"ticket_capacity",Integer.toString(site.ticketCapacity()),"receipt_capacity",Integer.toString(site.receiptCapacity()));}
    private static Map<String,Object> tableWire(Table table){return Json.obj("identity",Long.toString(table.identity()),"generation",Long.toString(table.generation()),"backing_receipt",Long.toString(table.backingReceipt()),"address",table.region().address().toString(),"extent",Long.toString(table.region().bytes()),"capacity",Integer.toString(table.capacity()),"stride",Long.toString(table.stride()));}
    static Map<String,Object> slotWire(ProviderSlot slot){return Json.obj("site",siteWire(slot.site()),"registration",Long.toString(slot.registration()),"generation",Long.toString(slot.generation()),"tickets",tableWire(slot.tickets()),"receipts",tableWire(slot.receipts()));}
    private static void same(Map<String,Object> source,String key,Object actual){require(Objects.equals(source.get(key),actual),"Actual service terminal source differs: "+key);}
    private static void require(boolean value,String reason){if(!value)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
