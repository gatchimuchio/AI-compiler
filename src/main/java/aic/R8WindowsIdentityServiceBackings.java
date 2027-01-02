package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.*;
import aic.R8LinuxServiceRuntimeRoot.Backing;
import aic.R8LinuxServiceRuntimeRoot.Role;
import aic.R8LinuxServiceRuntimeRoot.Site;
import aic.R8LinuxServiceRuntimeRoot.Table;
import aic.R8NativeRuntimeTablesBootstrap.Service;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.function.BiConsumer;
import java.util.function.LongSupplier;

/** Held provider and immutable installation-index backing for Windows rooted-file callbacks. */
final class R8WindowsIdentityServiceBackings {
    private static final List<Role> PER_SITE_PHYSICAL_ROLES=List.of(
            Role.PROVIDER_ROOT,Role.CAPTURE_FRAME,Role.CAPTURE_BITMAP,
            Role.CONTROL_FRAME,Role.CONTROL_BITMAP,Role.EVIDENCE_FRAME,Role.EVIDENCE_BITMAP,
            Role.CARRIER_FRAME,Role.CARRIER_BITMAP,Role.PARTIAL_CARRIER_FRAME,Role.PARTIAL_CARRIER_BITMAP);
 private static final List<Role> TERMINAL_FRAME_ROLES=List.of(
 Role.CONTROL_FRAME,Role.CONTROL_BITMAP,Role.EVIDENCE_FRAME,Role.EVIDENCE_BITMAP,Role.CARRIER_FRAME,Role.CARRIER_BITMAP);
    private record Physical(R8WindowsProtectedMapping mapping,Region root,Ref assignment){}
    private record Selected(R8WindowsServiceTerminalBootstrap.ProviderSlot slot,Site site,Physical provider,List<Physical> backings){}
    private final R8WindowsStartupCoordinator.Preallocation pre;
    private final Binding binding;
    private final R8NativeBootstrapHeap heap;
    private final R8GuardSupervisor supervisor;
    private final long actor,scope,scopeIdentity,lifetime,successorCapacity;
    private final LongSupplier registryIdentity;
    private final R8LinuxRuntimeRegistry registry;
    private final Map<Role,Backing> header;
    private final List<Selected> selected;
    private final Map<Allocation,Ref> roles=new LinkedHashMap<>(),views=new LinkedHashMap<>();
    private final Map<Long,R8WindowsStartupEndpoint.IdentityCallback> callbacks=new LinkedHashMap<>();
    private final Map<Allocation,Region> extents=new LinkedHashMap<>();
    private final Physical successorPoolBacking;
    private final R8WindowsServiceSourceAuthority.Pool successorPool;
    private boolean attempted;

    /** Number of independently allocated physical backings registered for each Windows identity site.
     * Adapter argument/result regions are subranges of PROVIDER_ROOT and are not extra allocations. */
    static long physicalAllocationsPerSite(){return PER_SITE_PHYSICAL_ROLES.size();}

    R8WindowsIdentityServiceBackings(R8WindowsStartupCoordinator.Preallocation pre,long actor,long scope,long scopeIdentity,long lifetime,long successorCapacity,
            R8LinuxRuntimeRegistry registry,LongSupplier registryIdentity,BiConsumer<Region,Long> register,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        this.pre=pre;binding=pre.binding();heap=pre.heap();supervisor=pre.supervisor();this.actor=actor;this.scope=scope;this.scopeIdentity=scopeIdentity;this.lifetime=lifetime;this.successorCapacity=successorCapacity;this.registry=Objects.requireNonNull(registry);this.registryIdentity=registryIdentity;
        var terminal=pre.serviceTerminals();require(!terminal.slots().isEmpty()&&terminal.index()!=null,"Actual Windows selected terminal index unavailable");
        long directoryContract=registryIdentity.getAsLong();register.accept(terminal.backing(),directoryContract);
        header=Map.of(Role.DIRECTORY,backing(terminal.backing(),terminal.directory(),heap.allocateIdentity(),directoryContract),Role.INDEX,backing(terminal.backing(),terminal.index(),heap.allocateIdentity(),directoryContract),Role.PROVIDER_TABLE,backing(terminal.backing(),terminal.providers().region(),terminal.providers().backingReceipt(),directoryContract));
        List<Selected> population=new ArrayList<>();for(var slot:terminal.slots()){
            check.check();var source=pre.startupSources().services().get(slot.site().sourceSite());require(source!=null&&R8WindowsStartupEndpoint.SUPPORTED_SERVICE_CALLBACKS.contains(source.service())&&source.plan().callback()!=null&&source.module().equals(slot.site().module())&&source.operation().equals(slot.site().operationId()),"Actual Windows service callback source absent");
            var plan=source.plan();var callback=plan.callback();var args=callback.arguments();var result=callback.result();
            require(args.bitmapBytes()>0&&result.bitmapBytes()>0,"Actual protected Windows callback frame bitmap absent");
            long resultStart=align(Math.addExact(args.bytes(),args.bitmapBytes()),result.alignment()),resultBitmapStart=Math.addExact(resultStart,result.bytes()),rootBytes=Math.addExact(resultBitmapStart,result.bitmapBytes());
            Physical provider=allocate(slot,Role.PROVIDER_ROOT,rootBytes,register,check);Region root=provider.root();long providerContract=contracts.get(root.allocation());
            require(root.address().mod(n(Math.max(args.alignment(),result.alignment()))).signum()==0,"Actual protected provider physical alignment differs");
            Map<Role,Backing> regions=new EnumMap<>(Role.class);regions.put(Role.PROVIDER_ROOT,backing(root,root,heap.allocateIdentity(),providerContract));
            regions.put(Role.ADAPTER_ARGUMENTS,backing(root,sub(root,0,args.bytes()),heap.allocateIdentity(),providerContract));regions.put(Role.ADAPTER_ARGUMENT_BITMAP,backing(root,sub(root,args.bytes(),args.bitmapBytes()),heap.allocateIdentity(),providerContract));
            regions.put(Role.ADAPTER_RESULT,backing(root,sub(root,resultStart,result.bytes()),heap.allocateIdentity(),providerContract));regions.put(Role.ADAPTER_RESULT_BITMAP,backing(root,sub(root,resultBitmapStart,result.bitmapBytes()),heap.allocateIdentity(),providerContract));
            regions.put(Role.TICKET_TABLE,backing(terminal.backing(),slot.tickets().region(),slot.tickets().backingReceipt(),directoryContract));regions.put(Role.RECEIPT_TABLE,backing(terminal.backing(),slot.receipts().region(),slot.receipts().backingReceipt(),directoryContract));
            var helper=supervisor.readNativeAdmissionContent(plan.helper());Ref layout=reference(helper,"result_layout_ref");supervisor.verifyNativeAdmissionReference(layout);var capture=supervisor.readNativeAdmissionContent(layout);
            require("AIC.ValueFrameLayout/1".equals(capture.get("schema")),"Actual Windows typed capture layout differs");long captureBytes=R8Budget.unsigned(capture.get("total_bytes")),bitmapBytes=R8Budget.unsigned(capture.get("init_bitmap_bytes")),alignment=R8Budget.unsigned(capture.get("alignment_bytes"));
            require(captureBytes>=64&&bitmapBytes>0&&alignment>=8&&(alignment&(alignment-1))==0,"Actual Windows capture frame geometry differs");
            Physical captureFrame=allocate(slot,Role.CAPTURE_FRAME,captureBytes,register,check),captureBitmap=allocate(slot,Role.CAPTURE_BITMAP,bitmapBytes,register,check);
            require(captureFrame.root().address().mod(n(alignment)).signum()==0,"Actual Windows capture frame alignment differs");
            for(var entry:Map.of(Role.CAPTURE_FRAME,captureFrame,Role.CAPTURE_BITMAP,captureBitmap).entrySet()){Region region=entry.getValue().root();regions.put(entry.getKey(),backing(region,region,heap.allocateIdentity(),contracts.get(region.allocation())));}
            require(plan.normalProjection()&&plan.partialProjection(),"Actual Windows identity service normal/partial terminal projections unavailable");
            Map<String,Object> terminalLayout=supervisor.readNativeAdmissionContent(plan.layout());
            List<Physical> terminalFrames=new ArrayList<>();
            terminalFrames.addAll(frameBackings(slot,Role.CONTROL_FRAME,Role.CONTROL_BITMAP,reference(terminalLayout,"control_frame_ref"),regions,register,check));
            terminalFrames.addAll(frameBackings(slot,Role.EVIDENCE_FRAME,Role.EVIDENCE_BITMAP,reference(terminalLayout,"evidence_frame_ref"),regions,register,check));
            Map<String,Object> normalProjection=Json.object(terminalLayout.get("normal_projection"));
            Map<String,Object> partialProjection=Json.object(terminalLayout.get("partial_projection"));
            terminalFrames.addAll(frameBackings(slot,Role.CARRIER_FRAME,Role.CARRIER_BITMAP,reference(normalProjection,"frame_ref"),regions,register,check));
            terminalFrames.addAll(frameBackings(slot,Role.PARTIAL_CARRIER_FRAME,Role.PARTIAL_CARRIER_BITMAP,reference(partialProjection,"frame_ref"),regions,register,check));
            Map<String,Long> immutable=new LinkedHashMap<>();for(String field:R8LinuxServiceRuntimeRoot.IMMUTABLE_FIELDS)immutable.put(field,field.equals("adopted_count_unit_identity")&&!plan.pinned().containsKey("adopted_count_unit_ref")?0L:heap.allocateIdentity());
            Site index=new Site(source,slot.registration(),slot.generation(),plan.countUnit(),immutable,heap.allocateIdentity(),plan.normalProjection()?heap.allocateIdentity():0,plan.partialProjection()?heap.allocateIdentity():0,plan.normalProjection()?heap.allocateIdentity():0,plan.partialProjection()?heap.allocateIdentity():0,new Table(slot.tickets().identity(),slot.tickets().generation(),slot.tickets().capacity()),new Table(slot.receipts().identity(),slot.receipts().generation(),slot.receipts().capacity()),regions);
            List<Physical> physicalBackings=new ArrayList<>(List.of(provider,captureFrame,captureBitmap));physicalBackings.addAll(terminalFrames);
            require(physicalBackings.size()==PER_SITE_PHYSICAL_ROLES.size(),"Actual Windows physical backing population differs from the preallocation contract");
            population.add(new Selected(slot,index,provider,List.copyOf(physicalBackings)));
        }selected=List.copyOf(population);
        require(successorCapacity>0&&successorCapacity<=binding.stepAllowance()&&successorCapacity<=binding.grant().profile().cap("record_count"),
                "Actual Windows identity token successor reservation differs");
        long tokenStride=R8NativeSidecars.stride("EffectTokenPayload"),tokenBytes=Math.multiplyExact(successorCapacity,tokenStride);
        long poolCharge=Math.multiplyExact(Math.addExact(tokenBytes,65535)/65536,65536);var poolMapping=pre.allocator().allocateAdditional(tokenBytes,poolCharge,check);Region poolRegion=poolMapping.localRegion(0,tokenBytes);long poolContract=registryIdentity.getAsLong();
        Ref poolRole=supervisor.retainMetadata("windows-service-token-successor-role",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),
                "allocation_ref",poolRegion.allocation().receipt().wire(),"role","NATIVE_SERVICE_TOKEN_SUCCESSORS","selection_ref",pre.serviceTerminals().selection().actualSelection().wire(),
                "capacity",Long.toString(successorCapacity),"stride",Long.toString(tokenStride),"extent",Long.toString(tokenBytes)));
        heap.assignBootstrapRole(heap.reservationFor(poolRegion.allocation()),poolRole);roles.put(poolRegion.allocation(),poolRole);contracts.put(poolRegion.allocation(),poolContract);extents.put(poolRegion.allocation(),poolRegion);register.accept(poolRegion,poolContract);
        List<R8WindowsServiceSourceAuthority.Slot> slots=new ArrayList<>();for(long i=0;i<successorCapacity;i++){
            check.check();long id=registryIdentity.getAsLong(),generation=registryIdentity.getAsLong(),at=Math.addExact(poolRegion.address().longValueExact(),Math.multiplyExact(i,tokenStride));
            registry.add("SliceDescriptor",id,generation,R8NativeSidecars.enumCode("ENUM_SLICE_KIND","EFFECT_TOKEN_PAYLOAD"),tokenStride,1,1,at,tokenStride,poolRegion.charge(),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"));
            slots.add(new R8WindowsServiceSourceAuthority.Slot(id,generation,at));
        }
        successorPoolBacking=new Physical(poolMapping,poolRegion,poolRole);successorPool=new R8WindowsServiceSourceAuthority.Pool(poolRegion,slots,null,List.of());
    }
    private final Map<Allocation,Long> contracts=new LinkedHashMap<>();
    private Physical allocate(R8WindowsServiceTerminalBootstrap.ProviderSlot slot,Role role,long bytes,BiConsumer<Region,Long> register,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(bytes>0,"Actual Windows callback backing extent absent");long charge=Math.multiplyExact(Math.addExact(bytes,65535)/65536,65536);var mapping=pre.allocator().allocateAdditional(bytes,charge,check);Region region=mapping.localRegion(0,bytes);long contract=registryIdentity.getAsLong();
        Ref assignment=supervisor.retainMetadata("windows-service-protected-backing-role",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",region.allocation().receipt().wire(),"role","SERVICE_CALLBACK_PROTECTED_BACKING","selection_ref",pre.serviceTerminals().selection().actualSelection().wire(),"source_site",s(slot.site().sourceSite()),"backing_role",role.name(),"address",region.address().toString(),"extent",s(region.bytes()),"charge",s(region.charge())));
        heap.assignBootstrapRole(heap.reservationFor(region.allocation()),assignment);roles.put(region.allocation(),assignment);contracts.put(region.allocation(),contract);extents.put(region.allocation(),region);register.accept(region,contract);return new Physical(mapping,region,assignment);
    }
    private List<Physical> frameBackings(R8WindowsServiceTerminalBootstrap.ProviderSlot slot,Role frameRole,Role bitmapRole,Ref layout,
            Map<Role,Backing> regions,BiConsumer<Region,Long> register,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        supervisor.verifyNativeAdmissionReference(layout);Map<String,Object> shape=supervisor.readNativeAdmissionContent(layout);
        require("AIC.ValueFrameLayout/1".equals(shape.get("schema")),"Actual Windows terminal value frame layout differs");
        long bytes=R8Budget.unsigned(shape.get("total_bytes")),bitmapBytes=R8Budget.unsigned(shape.get("init_bitmap_bytes")),alignment=R8Budget.unsigned(shape.get("alignment_bytes"));
        require(bytes>=64&&bitmapBytes>0&&alignment>=8&&(alignment&(alignment-1))==0,"Actual Windows terminal frame or bitmap geometry differs");
        Physical frame=allocate(slot,frameRole,bytes,register,check),bitmap=allocate(slot,bitmapRole,bitmapBytes,register,check);
        require(frame.root().address().mod(n(alignment)).signum()==0,"Actual Windows terminal frame physical alignment differs");
        for(var entry:Map.of(frameRole,frame,bitmapRole,bitmap).entrySet()){Region region=entry.getValue().root();regions.put(entry.getKey(),backing(region,region,heap.allocateIdentity(),contracts.get(region.allocation())));}
        return List.of(frame,bitmap);
    }
    private Backing backing(Region whole,Region part,long receipt,long contract){return new Backing(part,whole.address(),receipt,actor,scope,scopeIdentity,lifetime,contract);}
    private static Region sub(Region region,long offset,long bytes){require(offset>=0&&bytes>0&&offset<=region.bytes()-bytes,"Actual Windows provider subrange differs");return new Region(region.allocation(),region.address().add(n(offset)),bytes);}
    private static long align(long value,long alignment){return Math.multiplyExact(Math.addExact(value,alignment-1)/alignment,alignment);}
    private static BigInteger n(long v){return BigInteger.valueOf(v);}
    private static String s(long v){return Long.toString(v);}
    private static Ref reference(Map<String,Object> source,String field){var ref=R8EvidenceStore.ContentRef.read(source.get(field));require(ref.present(),"Actual Windows service frame layout missing");return new Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());}
    private static void require(boolean condition,String reason){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    Map<Allocation,Ref> roles(){return Map.copyOf(roles);}
    Map<Allocation,Region> extents(){return Map.copyOf(extents);}
    Map<Allocation,Ref> views(){return Map.copyOf(views);}
    R8WindowsServiceSourceAuthority.Pool successorPool(){return successorPool;}
    R8WindowsGuard.CallbackBacking callbackSuccessorPoolBacking(){
        Ref view=views.get(successorPoolBacking.root().allocation());require(view!=null,"Actual Windows token successor pool initialized target view unavailable");
        return new R8WindowsGuard.CallbackBacking(successorPoolBacking.mapping(),successorPoolBacking.root(),successorPoolBacking.assignment(),view);
    }
    Map<Long,R8WindowsStartupEndpoint.IdentityCallback> linkedCallbacks(){
        require(callbacks.keySet().equals(selected.stream().map(item->item.site().source().numericId()).collect(java.util.stream.Collectors.toSet())),"Actual held Windows identity callback population incomplete");
        return Map.copyOf(callbacks);
    }
    Map<Long,R8WindowsGuard.CallbackBacking> callbackProviderBackings(){
        Map<Long,R8WindowsGuard.CallbackBacking> result=new LinkedHashMap<>();
        for(var item:selected){Physical provider=item.provider();Ref view=views.get(provider.root().allocation());require(view!=null,"Actual Windows callback provider initialized target view unavailable");result.put(item.site().source().numericId(),new R8WindowsGuard.CallbackBacking(provider.mapping(),provider.root(),provider.assignment(),view));}
        return Map.copyOf(result);
    }
    Map<Long,List<R8WindowsGuard.CallbackBacking>> callbackTicketBackings(R8WindowsStartupCoordinator.TargetScope target){
        require(attempted&&target.local().preallocation()==pre&&target.serviceTerminalTarget()!=null,"Actual Windows callback ticket backing scope differs");
        var terminal=pre.serviceTerminals();Ref view=target.serviceTerminalTarget().observed();List<R8WindowsGuard.CallbackBacking> common=new ArrayList<>();
        for(Role role:List.of(Role.DIRECTORY,Role.PROVIDER_TABLE)){
            Backing region=header.get(role);require(region!=null,"Actual Windows callback terminal header backing unavailable: "+role);
            common.add(callbackBacking(terminal,region.region(),view));
        }
        Map<Long,List<R8WindowsGuard.CallbackBacking>> result=new LinkedHashMap<>();
        for(var item:selected){Backing tickets=item.site().regions().get(Role.TICKET_TABLE),receipts=item.site().regions().get(Role.RECEIPT_TABLE);
            require(tickets!=null&&receipts!=null,"Actual Windows callback ticket or receipt table backing unavailable");
            List<R8WindowsGuard.CallbackBacking> admitted=new ArrayList<>(common);admitted.add(callbackBacking(terminal,tickets.region(),view));admitted.add(callbackBacking(terminal,receipts.region(),view));
            require(result.putIfAbsent(item.site().source().numericId(),List.copyOf(admitted))==null,"Actual Windows callback ticket backing site repeated");
        }
        return Map.copyOf(result);
    }
 Map<Long,List<R8WindowsGuard.CallbackBacking>> callbackTerminalFrameBackings(R8WindowsStartupCoordinator.TargetScope target){
 require(attempted&&target.local().preallocation()==pre&&target.serviceTerminalTarget()!=null,"Actual Windows callback terminal frame backing scope differs");
 Map<Long,List<R8WindowsGuard.CallbackBacking>> result=new LinkedHashMap<>();
 for(var item:selected){
 List<R8WindowsGuard.CallbackBacking> frames=new ArrayList<>();
 for(Role role:TERMINAL_FRAME_ROLES){
 Backing region=item.site().regions().get(role);int ordinal=PER_SITE_PHYSICAL_ROLES.indexOf(role);
 require(region!=null&&ordinal>=0&&ordinal<item.backings().size(),"Actual Windows callback terminal role backing is unavailable: "+role);
 Physical physical=item.backings().get(ordinal);require(physical.root().equals(region.region()),"Actual Windows callback terminal role physical extent differs: "+role);
 Ref view=views.get(physical.root().allocation());require(view!=null,"Actual Windows callback terminal role initialized view unavailable: "+role);
 frames.add(new R8WindowsGuard.CallbackBacking(physical.mapping(),region.region(),physical.assignment(),view));
 }
 require(result.putIfAbsent(item.site().source().numericId(),List.copyOf(frames))==null,"Actual Windows callback terminal frame site repeated");
 }
 return Map.copyOf(result);
 }
    private R8WindowsGuard.CallbackBacking callbackBacking(R8WindowsServiceTerminalBootstrap.Preallocated terminal,Region region,Ref view){
        Region whole=terminal.backing();require(region.allocation().equals(whole.allocation())&&region.address().compareTo(whole.address())>=0
                &&region.bytes()<=whole.bytes()&&region.address().subtract(whole.address()).compareTo(n(whole.bytes()-region.bytes()))<=0,
                "Actual Windows callback table escaped its installed service-terminal allocation");
        return new R8WindowsGuard.CallbackBacking(terminal.mapping(),region,terminal.role(),view);
    }

    /** All backing is first charged in the common ledger, then initialized only while held. */
    void initialize(R8WindowsStartupCoordinator.TargetScope target,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!attempted&&target.local().preallocation()==pre,"Actual Windows provider root initialization scope differs");attempted=true;var gate=target.gate();var root=target.root();
        for(Selected item:selected)for(Physical physical:item.backings()){
            check.check();var region=physical.root();var allocation=region.allocation();var initial=pre.allocator().mapServiceBacking(physical.mapping(),physical.assignment(),gate,root,check);
            Ref reservation=supervisor.retainMetadata("windows-service-backing-initialization",Json.obj("kind","ACTUAL_WINDOWS_SERVICE_PROTECTED_BACKING_INITIALIZATION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"actual_gate_ref",gate.proof().evidence().wire(),"actual_allocation_ref",allocation.receipt().wire(),"actual_role_ref",physical.assignment().wire(),"actual_initial_target_view_ref",initial.observed().wire()));
            physical.mapping().withGatedInitialization(gate,root,()->{
                Claim claim=heap.beginGatedInitialization(reservation,List.of(allocation),gate.proof());physical.mapping().begin(claim,check);physical.mapping().fence(claim);Region full=new Region(allocation,allocation.base(),allocation.mappedBytes());MessageDigest digest=sha();
                for(long offset=0;offset<full.bytes();){check.check();int count=(int)Math.min(8192,full.bytes()-offset);byte[] bytes=physical.mapping().read(claim,full,offset,count);require(bytes.length==count,"Actual Windows provider zero readback length differs");for(byte value:bytes)require(value==0,"Actual Windows unused provider backing is not virgin zero");digest.update(bytes);offset+=count;}
                Ref publication=supervisor.retainMetadata("windows-service-protected-backing-publication",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_GATED_INITIALIZATION_PUBLICATION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"bootstrap_reservation_ref",reservation.wire(),"claim_ref",claim.evidence().wire(),"actual_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),"allocation_readbacks",List.of(Json.obj("allocation_ref",allocation.receipt().wire(),"mapping_identity",allocation.mappingIdentity(),"mapped_bytes",s(allocation.mappedBytes()),"sha256",HexFormat.of().formatHex(digest.digest())))));
                physical.mapping().finishGated(claim,publication,check);return publication;
            },check);
            Ref observed=physical.mapping().observeInitializedTarget(gate,root,check).observed();heap.verifyWindowsTargetView(heap.reservationFor(allocation),observed,gate.proof());require(views.putIfAbsent(allocation,observed)==null,"Actual Windows provider backing repeated");
        }
        Physical pool=successorPoolBacking;Region poolRegion=pool.root();Allocation poolAllocation=poolRegion.allocation();
        var poolInitial=pre.allocator().mapServiceBacking(pool.mapping(),pool.assignment(),gate,root,check);
        Ref poolReservation=supervisor.retainMetadata("windows-service-token-pool-initialization",Json.obj("kind","ACTUAL_WINDOWS_SERVICE_TOKEN_POOL_INITIALIZATION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),
                "actual_gate_ref",gate.proof().evidence().wire(),"actual_allocation_ref",poolAllocation.receipt().wire(),"actual_role_ref",pool.assignment().wire(),"actual_initial_target_view_ref",poolInitial.observed().wire(),"actual_capacity",Long.toString(successorCapacity)));
        pool.mapping().withGatedInitialization(gate,root,()->{
            Claim claim=heap.beginGatedInitialization(poolReservation,List.of(poolAllocation),gate.proof());pool.mapping().begin(claim,check);pool.mapping().fence(claim);
            Region full=new Region(poolAllocation,poolAllocation.base(),poolAllocation.mappedBytes());MessageDigest digest=sha();
            for(long offset=0;offset<full.bytes();){check.check();int count=(int)Math.min(8192,full.bytes()-offset);byte[] bytes=pool.mapping().read(claim,full,offset,count);
                require(bytes.length==count,"Actual Windows token successor zero readback length differs");for(byte value:bytes)require(value==0,"Actual Windows token successor slot was not virgin zero");digest.update(bytes);offset+=count;}
            Ref publication=supervisor.retainMetadata("windows-service-token-pool-publication",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_GATED_INITIALIZATION_PUBLICATION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),
                    "bootstrap_reservation_ref",poolReservation.wire(),"claim_ref",claim.evidence().wire(),"actual_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),
                    "allocation_readbacks",List.of(Json.obj("allocation_ref",poolAllocation.receipt().wire(),"mapping_identity",poolAllocation.mappingIdentity(),"mapped_bytes",s(poolAllocation.mappedBytes()),"sha256",HexFormat.of().formatHex(digest.digest())))));
            pool.mapping().finishGated(claim,publication,check);return publication;
        },check);
        Ref poolView=pool.mapping().observeInitializedTarget(gate,root,check).observed();heap.verifyWindowsTargetView(heap.reservationFor(poolAllocation),poolView,gate.proof());
        require(views.putIfAbsent(poolAllocation,poolView)==null,"Actual Windows token successor pool mapping repeated");
    }
    private static MessageDigest sha(){try{return MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException failure){throw new IllegalStateException(failure);}}

    List<R8WindowsServiceTerminalBootstrap.Installed> registrations(R8WindowsStartupCoordinator.TargetScope target,R8NativeMemoryBootstrap.Result memory,Ref installation,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(attempted&&views.keySet().equals(roles.keySet())&&target.local().preallocation()==pre,"Actual Windows provider backing population not initialized");supervisor.verifyControllerNativeProof(installation);supervisor.verifyControllerNativeProof(memory.publication().observed());
        var result=new ArrayList<R8WindowsServiceTerminalBootstrap.Installed>();for(var item:selected){check.check();var site=item.site();var plan=site.source().plan();var root=item.provider().root();Ref targetView=views.get(root.allocation());
            for(Ref ref:List.of(plan.plan(),plan.provider(),plan.guard(),plan.callback().registration(),plan.callback().transport(),plan.callback().immutablePlan()))supervisor.verifyNativeAdmissionReference(ref);
            var callback=R8WindowsStartupEndpoint.observeIdentityCallback(target,site,check);require(callbacks.putIfAbsent(site.source().numericId(),callback)==null,"Actual Windows identity linked callback occurrence repeated");
            Map<String,BigInteger> words=new LinkedHashMap<>();site.immutable().forEach((field,value)->words.put(field,n(value)));words.put("provider_root_backing_receipt",n(site.regions().get(Role.PROVIDER_ROOT).receipt()));words.put("count_unit_code",n(site.countUnit()));
            var registry=new LinkedHashMap<String,Object>();words.forEach((field,value)->registry.put(field,value.toString()));
            List<Map<String,Object>> terminalRoles=new ArrayList<>();for(var entry:site.regions().entrySet().stream().sorted(Map.Entry.comparingByKey()).toList()){
                Role role=entry.getKey();Backing backing=entry.getValue();Allocation allocation=backing.region().allocation();Ref roleAssignment=roles.get(allocation);
                if(roleAssignment==null&&allocation.equals(pre.serviceTerminals().allocation()))roleAssignment=pre.serviceTerminals().role();
                Ref actualView=views.get(allocation);if(actualView==null&&allocation.equals(pre.serviceTerminals().allocation()))actualView=target.serviceTerminalTarget().observed();
                require(roleAssignment!=null&&actualView!=null,"Actual Windows provider terminal role assignment or target view unavailable: "+role.name());
                terminalRoles.add(Json.obj("role",role.name(),"actual_backing",backing.wire(),"actual_role_assignment_ref",roleAssignment.wire(),"actual_target_view_ref",actualView.wire()));
            }
            Ref proof=supervisor.retainMetadata("windows-native-service-provider-registration",Json.obj("kind","ACTUAL_NATIVE_SERVICE_TERMINAL_PROVIDER_REGISTRATION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"selection_ref",pre.serviceTerminals().selection().actualSelection().wire(),"actual_gate_ref",target.gate().proof().evidence().wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),"actual_slot",R8WindowsServiceTerminalBootstrap.slotWire(item.slot()),"actual_provider_root_ref",root.allocation().receipt().wire(),"actual_provider_root_view_ref",targetView.wire(),"actual_terminal_role_backings",terminalRoles,"actual_service_plan_ref",plan.plan().wire(),"actual_provider_ref",plan.provider().wire(),"actual_guard_ref",plan.guard().wire(),"actual_registry_words",registry,"actual_count_specialization_ref",plan.pinned().containsKey("adopted_count_unit_ref")?plan.pinned().get("adopted_count_unit_ref").wire():null,"actual_os_endpoint_installation_ref",installation.wire(),"actual_callback_registration_ref",plan.callback().registration().wire(),"actual_callback_transport_ref",plan.callback().transport().wire(),"actual_linked_callback_ref",callback.observation().wire(),"actual_native_callback_installation","PENDING_LOADER_GATE","actual_installed_provider_registration_verified",true,"actual_effect_started",false));
            Service service=new Service(site.source().numericId(),site.source().module(),site.source().operation(),site.source().service(),plan.plan(),plan.provider(),plan.guard());result.add(new R8WindowsServiceTerminalBootstrap.Installed(item.slot(),service,root,targetView,words,proof,site,header));
        }return List.copyOf(result);
    }
}
