package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeSidecars.RecordImage;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Actual Win32 startup capability/token issuance in a precharged section and
 * the normal protected initial-memory publication. No worker-supplied handle is used. */
final class R8WindowsEntryIssuance {
    record Issued(long descriptorId,long payloadId,long actor,long actorGeneration,long typeIndex,long resourceScope,
                  long ownerScope,long lifetime,long handle,long handleGeneration,String parameterId,String typeId,
                  String kind,R8NativeEntryInput.Source source,Ref proof){
        Issued{Objects.requireNonNull(parameterId);Objects.requireNonNull(typeId);Objects.requireNonNull(kind);Objects.requireNonNull(source);Objects.requireNonNull(proof);
            require(descriptorId>0&&payloadId>0&&actor>0&&actorGeneration>0&&typeIndex>0&&resourceScope>0&&ownerScope>0&&lifetime>0,"Actual Windows issued entry identity differs");
            require(source.kind().equals(kind)&&source.parameterId().equals(parameterId)&&source.typeId().equals(typeId),"Actual Windows issued source differs from its selected identity");
            require(Set.of("ROOT","CONSOLE").contains(kind)?handle>0&&handleGeneration>0:handle==0&&handleGeneration==0,"Actual Windows issued handle generation differs from its entry kind");}
    }
    private record Name(long identity,long slice,long generation,String namespace,byte[] bytes,long offset){}
    private record Selected(R8NativeStartupBank.ProtectedArgument argument,R8NativeEntryInput.Source source,long type,long descriptor,long payload,long payloadGeneration,
                            long payloadOffset,Name resource,Name carrier,long handle,long handleGeneration,Ref sourceAcquisition,Ref planAcquisition,Ref signatureAcquisition){}
    private record Bound(Selected selected,long resourceScope,byte[] payload,RecordImage descriptor,RecordImage slice,Ref rootScope){}
    private record Owner(long actor,long scope,long lifetime){}
    private final Binding binding;private final R8NativeBootstrapHeap heap;private final R8GuardSupervisor supervisor;private final Ref template;
    private final R8WindowsProtectedMapping mapping;private final Region region;private final Ref role;private final List<Selected> selected;
    private final List<Bound> bound=new ArrayList<>();private Owner owner;private Ref backingPublication;private Map<String,List<RecordImage>> publishedRows;private boolean attempted,observed;private List<Issued> publishedIssues;

    private R8WindowsEntryIssuance(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Ref template,R8WindowsProtectedMapping mapping,
            Region region,Ref role,List<Selected> selected){this.binding=binding;this.heap=heap;this.supervisor=supervisor;this.template=template;this.mapping=mapping;this.region=region;this.role=role;this.selected=List.copyOf(selected);}

    static R8WindowsEntryIssuance reserve(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8WindowsStartupAllocator allocator,
            Ref template,R8NativeStartupBank.Material material,R8NativeStartupSources.Retained sources,List<R8EffectBroker.FileAllowance> files,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        if(material.absent()||material.protectedArguments().isEmpty())return null;
        var lease=heap.lease();require(binding.plan().ref().equals(lease.action())&&binding.plan().authorization().equals(lease.authorization()),"Actual Windows protected entry lease differs");
        Map<String,Object> admission=supervisor.readNativeAdmissionContent(binding.plan().payload());Ref inputRef=ref(admission.get("input_ref"));Map<String,Object> input=supervisor.readNativeAdmissionContent(inputRef);
        require(content(inputRef).wire().equals(supervisor.readNativeAdmissionContent(template).get("input_ref")),"Actual Windows protected entry input differs from template");
        var initial=Json.object(input.get("initial_state_ref"));require("KNOWN".equals(initial.get("state")),"Actual Windows protected entry initialization source unavailable");
        Ref initRef=ref(initial.get("value")),planAcq=supervisor.requireNativeAcquiredInput(initRef);var initialPlan=R8NativeEntryInput.parsePlan(supervisor.readNativeAdmissionContent(initRef));
        ContentRef independent=ContentRef.read(input.get("signature_ref"));Ref signatureAcq=supervisor.requireNativeAcquiredInput(ref(independent.wire()));
        Map<String,Object> entry=supervisor.readNativeAdmissionContent(ref(material.entry().wire())),signature=supervisor.readNativeAdmissionContent(ref(material.signature().wire()));String functionId=Json.text(input.get("entry_id"));
        require(functionId.equals(entry.get("function_id"))&&functionId.equals(signature.get("function_id"))&&material.signature().wire().equals(entry.get("signature_ref"))&&material.layout().wire().equals(signature.get("args_layout_ref")),"Actual Windows selected entry signature differs");
        Ref typed=ref(signature.get("typed_ir_ref"));var modules=sources.modules().stream().filter(m->typed.equals(m.inputs().get("typed_ir_ref"))).toList();require(modules.size()==1,"Actual Windows selected entry module missing");var module=modules.get(0);
        Map<String,Object> typedRecord=supervisor.readNativeAdmissionContent(typed);var limits=R8SymbolCodec.Limits.from(binding.grant().profile());
        byte[] canonical=supervisor.readNativeAdmissionBytes(ref(typedRecord.get("canonical_source")));
        var decoded=R8SymbolCodec.decode(R8SymbolJson.parse(canonical,limits.perFileBytes(),limits.parseDepth(),check),R8Product.Format.CANONICAL,Json.text(typedRecord.get("semantic_version")),limits,check);
        var graph=R8TypedCore.build(decoded,binding.grant().target(),check);var function=graph.functions().get(functionId);
        require(function!=null&&graph.moduleId().equals(module.module().moduleId())&&function.signature().id().equals(signature.get("signature_id"))&&supervisor.readNativeAdmissionContent(ref(independent.wire())).equals(R8ForeignBinding.wire(function.signature().syntax())),"Actual independent Windows entry signature differs from accepted graph");
        Map<String,Object> compiled=supervisor.readNativeAdmissionContent(module.inputs().get("native_registry_ref"));var indices=Json.object(compiled.get("type_indices"));
        require(Objects.equals(Json.object(compiled.get("function_indices")).get(functionId),signature.get("function_registry_index")),"Actual Windows selected entry registry index differs");
        Map<String,Object> shape=supervisor.readNativeAdmissionContent(ref(material.layout().wire()));long payloadStart=number(shape,"payload_start");
        var parameters=Json.array(signature.get("parameters"));var slots=Json.array(shape.get("slots"));var arguments=Json.array(input.get("arguments"));
        require(parameters.size()==slots.size()&&slots.size()==arguments.size()&&function.signature().parameters().size()==parameters.size(),"Actual Windows entry parameter population differs");
        byte[] payload=supervisor.readNativeAdmissionBytes(ref(material.payload().wire())),bitmap=supervisor.readNativeAdmissionBytes(ref(material.bitmap().wire()));
        supervisor.verifyControllerNativeProof(binding.actualControllerAdmission());Ref containment=Ref.read(supervisor.readNativeAdmissionContent(binding.actualControllerAdmission()).get("actual_containment_ref"));supervisor.verifyControllerNativeProof(containment);
        var controller=supervisor.readNativeAdmissionContent(containment);require(binding.plan().ref().wire().equals(controller.get("action_plan_ref"))&&binding.plan().identity().equals(controller.get("identity")),"Actual Windows entry containment differs");
        var effects=Json.array(controller.get("actual_effect_bounds")).stream().map(Json::object).toList();
        List<Selected> selected=new ArrayList<>();List<R8NativeEntryInput.Binding> bindings=new ArrayList<>();Set<String> domains=new HashSet<>();long cursor=0;int index=0;
        for(int i=0;i<parameters.size();i++){
            check.check();var p=function.signature().parameters().get(i);Map<String,Object> parameter=Json.object(parameters.get(i)),declared=Json.object(arguments.get(i)),slot=Json.object(slots.get(i));
            require(p.id().equals(declared.get("parameter_id"))&&p.id().equals(parameter.get("signature_parameter_id"))&&p.type().id().equals(declared.get("type_id"))&&p.type().id().equals(parameter.get("type_id"))&&p.type().id().equals(slot.get("type_id"))&&Objects.equals(parameter.get("parameter_id"),slot.get("logical_id"))&&p.passMode().equals(parameter.get("pass_mode")),"Actual Windows entry parameter identity or type differs");
            if(!R8NativeEntryInput.supports(p.type()))continue;
            require(index<material.protectedArguments().size(),"Actual Windows protected argument missing");var argument=material.protectedArguments().get(index++);ContentRef original=ContentRef.read(declared.get("typed_value_ref"));
            require(argument.parameterId().equals(p.id())&&argument.typeId().equals(p.type().id())&&argument.source().equals(original)&&ref(argument.plan().wire()).equals(initRef),"Actual Windows protected argument source differs");
            Ref sourceAcq=supervisor.requireNativeAcquiredInput(ref(original.wire()));var source=R8NativeEntryInput.parseSource(supervisor.readNativeAdmissionContent(ref(original.wire())));
            R8NativeEntryInput.validateType(source,p.type());R8NativeEntryInput.validateRoot(source,binding.grant(),p.type());
            require(source.parameterId().equals(argument.parameterId())&&source.typeId().equals(argument.typeId())&&source.kind().equals(argument.kind())&&source.effectDomain().equals(argument.effectDomain())&&source.resourceId().equals(argument.resourceId())&&(source.root()==null?"":source.root().toString()).equals(argument.rootPath())&&source.rootIdentity().equals(argument.rootIdentity())&&(source.rootAccess()==null?"":source.rootAccess().name()).equals(argument.rootAccess()),"Actual independently adopted Windows argument differs from template");
            long type=R8Budget.unsigned(indices.get(p.type().id()));require(type>0&&type==R8Budget.unsigned(parameter.get("type_registry_index"))&&"MOVE".equals(p.passMode()),"Actual Windows protected entry MOVE binding differs");
            var pieces=Json.array(slot.get("pieces"));require(pieces.size()==1,"Actual Windows protected entry piece population differs");var piece=Json.object(pieces.get(0));long offset=Math.subtractExact(number(piece,"offset_bytes"),payloadStart);
            require("PROTECTED_DESCRIPTOR".equals(piece.get("representation"))&&Json.array(piece.get("path")).isEmpty()&&number(piece,"bit_width")==64&&offset==argument.offset()&&offset>=0&&offset<=payload.length-8,"Actual Windows protected argument hole geometry differs");
            for(int at=Math.toIntExact(offset);at<offset+8;at++)require(payload[at]==0&&(bitmap[at/8]&(1<<(at&7)))==0,"Actual protected Windows startup argument already populated");
            bindings.add(new R8NativeEntryInput.Binding(p.id(),p.type().id(),original.sha256()));
            boolean root="ROOT".equals(source.kind()),console="CONSOLE".equals(source.kind()),capability=root||console;authorize(binding,supervisor,sources,effects,source,check);
            if(root){for(var wanted:source.files()){var exact=files.stream().filter(f->f.slotId().equals(wanted.slotId())).toList();require(exact.size()==1&&exact.get(0).path().equals(wanted.path(source.root()))&&exact.get(0).access()==wanted.access()&&exact.get(0).existing()==wanted.existing(),"Actual protected Windows ROOT file slot unavailable");}}
            else if(!console)require(domains.add(source.effectDomain()),"Actual initial Windows effect token domain repeated");
            long descriptor=heap.allocateIdentity(),payloadId=heap.allocateIdentity(),payloadGeneration=heap.allocateIdentity();long payloadOffset=cursor;cursor=align(Math.addExact(cursor,capability?40:24));
            String resourceName=root?"root-"+Archive.sha256(Json.canonicalBytes(Json.obj("identity",source.rootIdentity(),"resource_id",source.resourceId(),"root_access",source.rootAccess().name()),binding.grant().profile().cap("per_file_bytes"))):console?"console-"+Archive.sha256(Json.canonicalBytes(Json.obj("type_id",source.typeId(),"resource_id",source.resourceId()),binding.grant().profile().cap("per_file_bytes"))):source.effectDomain();
            Name resource=name(heap,capability?"SCOPE":"EFFECT_DOMAIN",resourceName,cursor);cursor=align(Math.addExact(cursor,resource.bytes().length));
            Name carrier=name(heap,"SCOPE",R8InstalledSsaCarrierAuthority.issuerPrefix(root?"entry-root":console?"entry-console":"entry-token")+String.format(Locale.ROOT,"%016x",payloadId),cursor);cursor=align(Math.addExact(cursor,carrier.bytes().length));
            selected.add(new Selected(argument,source,type,descriptor,payloadId,payloadGeneration,payloadOffset,resource,carrier,capability?heap.allocateIdentity():0,capability?heap.allocateIdentity():0,sourceAcq,planAcq,signatureAcq));
        }
        require(index==material.protectedArguments().size()&&!selected.isEmpty(),"Actual Windows protected argument population differs");R8NativeEntryInput.verifyPlan(initialPlan,functionId,independent,bindings);
        long maximum=Math.multiplyExact(Math.floorDiv(Math.addExact(cursor,65535L),65536L),65536L);require(maximum<=binding.grant().profile().cap("native_heap")&&cursor<=Integer.MAX_VALUE,"Actual Windows entry payload backing exceeds reservation");
        R8WindowsProtectedMapping mapping=allocator.allocateAdditional(cursor,maximum,check);Allocation allocation=mapping.localAllocation();Region region=mapping.localRegion(0,cursor);
        Ref role=supervisor.retainMetadata("windows-entry-payload-role",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"allocation_ref",allocation.receipt().wire(),"role","STARTUP_PROTECTED_ENTRY_PAYLOADS","actual_startup_template_ref",template.wire()));heap.assignBootstrapRole(heap.reservationFor(allocation),role);
        return new R8WindowsEntryIssuance(binding,heap,supervisor,template,mapping,region,role,selected);
    }

    Map<Allocation,Ref> roles(){return Map.of(region.allocation(),role);}
    /** Reserve the exact extra rows, including the native startup MOVE successor. */
    static List<R8WindowsMemoryBootstrapController.TableSelection> withEntryCapacity(List<R8WindowsMemoryBootstrapController.TableSelection> tables,int count){
        if(count==0)return tables;List<R8WindowsMemoryBootstrapController.TableSelection> result=new ArrayList<>();
        for(var table:tables){int extra=switch(table.geometryId()){case "DescriptorHeader","IdentityRecord"->Math.multiplyExact(count,2);case "SliceDescriptor"->Math.multiplyExact(count,3);default->0;};
            if(extra==0){result.add(table);continue;}int capacity=Math.addExact(table.capacity(),extra);long bytes=Math.multiplyExact((long)capacity,R8NativeSidecars.stride(table.geometryId())),maximum=Math.multiplyExact(Math.floorDiv(Math.addExact(bytes,65535L),65536L),65536L);
            result.add(new R8WindowsMemoryBootstrapController.TableSelection(table.geometryId(),capacity,Math.max(table.maximumCharge(),maximum)));}
        return List.copyOf(result);
    }

    /** Actual initialized runtime-context allocation establishes the parent
     * THREAD owner and lifetime before any protected entry descriptor is added. */
    synchronized R8WindowsMemoryBootstrapController.InitialRows augment(R8WindowsStartupCoordinator.TargetScope scope,
            R8WindowsMemoryBootstrapController.InitialRows original,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!attempted&&scope.local().preallocation().heap()==heap,"Actual Windows entry memory extension unavailable or repeated");attempted=true;
        var pre=scope.local().preallocation();var worker=pre.runtime().workerBackings().get(0);Region context=worker.runtimeContext().region();
        var workerView=scope.runtimeTargets().get(context.allocation());require(workerView!=null,"Actual Windows runtime-context target mapping unavailable");heap.verifyWindowsTargetView(heap.reservationFor(context.allocation()),workerView.observed(),scope.gate().proof());
        var allocations=original.rows().get("AllocationHeader").stream().filter(row->row.word("physical_base").equals(context.address())&&row.word("charge_id").equals(n(context.charge()))&&row.word("size_bytes").compareTo(n(context.bytes()))>=0).toList();
        require(allocations.size()==1,"Actual Windows runtime-context allocation owner unavailable");var allocation=allocations.get(0);require(allocation.word("state").equals(n(code("ENUM_ALLOC_STATE","LIVE"))),"Actual Windows runtime-context allocation not live");
        var owners=original.rows().get("OwnerScopeRecord").stream().filter(row->row.word("owner_scope_id").equals(allocation.word("scope_id"))).toList();require(owners.size()==1,"Actual Windows startup owner scope unavailable");var parent=owners.get(0);
        require(parent.word("scope_kind").equals(n(code("ENUM_SCOPE_KIND","THREAD")))&&parent.word("actor_id").equals(allocation.word("owner_actor_id"))&&parent.word("lifetime_id").equals(allocation.word("lifetime_id")),"Actual Windows startup THREAD scope or lifetime differs");
        owner=new Owner(parent.word("actor_id").longValueExact(),parent.word("owner_scope_id").longValueExact(),parent.word("lifetime_id").longValueExact());require(owner.actor()>0&&owner.scope()>0&&owner.lifetime()>0,"Actual Windows startup owner identity absent");
        long descriptorCharge=pre.memory().tables().stream().filter(table->table.geometry().id().equals("DescriptorHeader")).findFirst().orElseThrow().slot().region().charge();
        Map<String,List<RecordImage>> rows=new LinkedHashMap<>();original.rows().forEach((kind,values)->rows.put(kind,new ArrayList<>(values)));
        Map<String,Long> names=new HashMap<>();List<RecordImage> authored=new ArrayList<>();byte[] bytes=new byte[Math.toIntExact(region.bytes())];
        for(var entry:selected){check.check();var source=entry.source();R8NativeEntryInput.validateRoot(source,binding.grant());boolean root="ROOT".equals(source.kind()),capability=Set.of("ROOT","CONSOLE").contains(source.kind());
            List<RecordImage> types=rows.get("TypeLayoutRecord").stream().filter(row->row.word("type_index").equals(n(entry.type()))).toList();require(types.size()==1&&types.get(0).word("kind").equals(n(code("TYPE_KIND_CODE",capability?"capability_handle":"effect_token"))),"Actual Windows entry native type registry differs");
            Ref rootScope=root?scope.gate().verifyEntryRootScope(scope.root(),supervisor,binding,source,check):null;
            long resource=publishName(scope,original,rows,authored,names,entry.resource(),bytes,check);publishName(scope,original,rows,authored,names,entry.carrier(),bytes,check);
            byte[] value=capability?words(entry.handle(),resource,entry.handleGeneration(),owner.actor(),owner.lifetime()):words(0,resource,0);System.arraycopy(value,0,bytes,Math.toIntExact(entry.payloadOffset()),value.length);
            RecordImage slice=slice(entry.payload(),entry.payloadGeneration(),capability?"CAPABILITY_PAYLOAD":"EFFECT_TOKEN_PAYLOAD",value.length,1,entry.payloadOffset(),value.length);
            RecordImage descriptor=image("DescriptorHeader",entry.descriptor(),code("TYPE_KIND_CODE",capability?"capability_handle":"effect_token"),entry.type(),code("ENUM_VALUE_STATE","LIVE"),owner.actor(),owner.scope(),entry.payload(),descriptorCharge);
            rows.get("SliceDescriptor").add(slice);rows.get("DescriptorHeader").add(descriptor);authored.add(slice);authored.add(descriptor);bound.add(new Bound(entry,resource,value,descriptor,slice,rootScope));
        }
        for(String kind:List.of("DescriptorHeader","SliceDescriptor","IdentityRecord")){List<RecordImage> values=rows.get(kind);String key=values.get(0).geometry().fields().get(0).name();values.sort(Comparator.comparing(row->row.word(key)));Set<BigInteger> distinct=new HashSet<>();for(RecordImage row:values)require(distinct.add(row.word(key)),"Actual Windows entry identity collides with existing protected registry");}
        var gate=scope.gate();var actor=scope.root();var proof=gate.proof();
        var initialTarget=pre.allocator().mapEntryPayload(mapping,role,gate,actor,check);
        Ref reservation=supervisor.retainMetadata("windows-entry-payload-initialization",Json.obj("kind","ACTUAL_WINDOWS_ENTRY_PAYLOAD_INITIALIZATION_RESERVATION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"actual_root_gate_ref",proof.evidence().wire(),"allocation_ref",region.allocation().receipt().wire(),"actual_root_role_ref",role.wire(),"actual_startup_template_ref",template.wire()));
        Ref gatedPublication=mapping.withGatedInitialization(gate,actor,()->{
            var claim=heap.beginGatedInitialization(reservation,List.of(region.allocation()),proof);mapping.begin(claim,check);mapping.write(claim,region,0,bytes);mapping.fence(claim);
            Allocation a=region.allocation();Region full=new Region(a,a.base(),a.mappedBytes());java.security.MessageDigest digest=sha256();
            for(long offset=0;offset<full.bytes();){check.check();int count=(int)Math.min(8192L,full.bytes()-offset);byte[] read=mapping.read(claim,full,offset,count);require(read.length==count,"Actual Windows entry backing readback extent differs");
                for(int i=0;i<count;i++){long position=offset+i;require(read[i]==(position<bytes.length?bytes[(int)position]:0),"Actual Windows entry payload or padding readback differs");}digest.update(read);offset+=count;}
            var readback=Json.obj("allocation_ref",a.receipt().wire(),"mapping_identity",a.mappingIdentity(),"mapped_bytes",Long.toString(a.mappedBytes()),"sha256",HexFormat.of().formatHex(digest.digest()));
            Ref initialized=supervisor.retainMetadata("windows-entry-payload-gated-publication",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_GATED_INITIALIZATION_PUBLICATION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"bootstrap_reservation_ref",reservation.wire(),"claim_ref",claim.evidence().wire(),"actual_gate_ref",proof.evidence().wire(),"actual_root_birth_ref",actor.birth().observation().wire(),"allocation_readbacks",List.of(readback)));
            mapping.finishGated(claim,initialized,check);return initialized;
        },check);
        var target=mapping.observeInitializedTarget(gate,actor,check);heap.verifyWindowsTargetView(heap.reservationFor(region.allocation()),target.observed(),proof);
        require(Arrays.equals(bytes,mapping.readHeldPublished(heap,gate,actor,region,0,bytes.length,check)),"Actual Windows held target entry payload readback differs");
        backingPublication=supervisor.retainMetadata("windows-entry-payload-target-publication",Json.obj("kind","ACTUAL_WINDOWS_ENTRY_PAYLOAD_TARGET_PUBLICATION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",region.allocation().receipt().wire(),"actual_gated_publication_ref",gatedPublication.wire(),"actual_initial_target_view_ref",initialTarget.observed().wire(),"actual_target_view_ref",target.observed().wire(),"actual_root_gate_ref",proof.evidence().wire(),"actual_payload_sha256",Archive.sha256(bytes)));
        supervisor.verifyControllerNativeProof(original.actualSource());var originalSource=supervisor.readNativeAdmissionContent(original.actualSource());
        require("ACTUAL_NATIVE_MEMORY_INITIAL_SOURCE".equals(originalSource.get("kind"))&&R8WindowsMemoryBootstrapController.initialPopulation(pre.memory(),original.rows(),check).equals(originalSource.get("actual_initial_tables")),"Actual Windows original initial source differs");
        Map<String,Object> source=new LinkedHashMap<>(originalSource);source.put("actual_initial_tables",R8WindowsMemoryBootstrapController.initialPopulation(pre.memory(),rows,check));source.put("actual_preceding_initial_source_ref",original.actualSource().wire());source.put("actual_entry_payload_publication_ref",backingPublication.wire());
        Ref actualSource=supervisor.retainMetadata("windows-entry-memory-initial-source",source);
        R8NativeSidecars.Authority delegate=original.authority();Set<RecordImage> exact=Set.copyOf(authored);
        R8NativeSidecars.Authority authority=new R8NativeSidecars.Authority(){
            private boolean supplied(RecordImage image,R8NativeSidecars.Field field,BigInteger value){return exact.contains(image)&&image.word(field.name()).equals(value);}
            @Override public void identity(RecordImage image,R8NativeSidecars.Field field,BigInteger id){if(!supplied(image,field,id))delegate.identity(image,field,id);}
            @Override public void reference(RecordImage image,R8NativeSidecars.Field field,String domain,BigInteger id){if(!supplied(image,field,id))delegate.reference(image,field,domain,id);}
            @Override public void pointer(RecordImage image,R8NativeSidecars.Field field,BigInteger address){if(!supplied(image,field,address))delegate.pointer(image,field,address);else require(address.compareTo(region.address())>=0&&address.compareTo(region.address().add(n(region.bytes())))<0,"Actual Windows entry registry pointer outside backing");}
            @Override public void protectedExtent(BigInteger address,BigInteger extent,int alignment,BigInteger charge){if(charge.equals(n(region.charge()))){require(extent.signum()>0&&address.compareTo(region.address())>=0&&address.add(extent).compareTo(region.address().add(n(region.bytes())))<=0&&address.mod(n(alignment)).signum()==0,"Actual Windows entry registry extent outside protected backing");}else delegate.protectedExtent(address,extent,alignment,charge);}
            @Override public void processIdentity(BigInteger runtime,BigInteger generation,BigInteger processScope){delegate.processIdentity(runtime,generation,processScope);}
            @Override public void commonLedger(BigInteger runtime,BigInteger ledger,BigInteger generation,BigInteger author){delegate.commonLedger(runtime,ledger,generation,author);}
            @Override public R8NativeSidecars.ObservedRecord ledgerDescriptor(RecordImage ledger,BigInteger address,String field){return delegate.ledgerDescriptor(ledger,address,field);}
        };
        var result=new R8WindowsMemoryBootstrapController.InitialRows(rows,authority,actualSource);publishedRows=result.rows();return result;
    }

    private long publishName(R8WindowsStartupCoordinator.TargetScope scope,R8WindowsMemoryBootstrapController.InitialRows original,Map<String,List<RecordImage>> rows,List<RecordImage> authored,
            Map<String,Long> selected,Name name,byte[] bytes,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        String key=name.namespace()+"/"+new String(name.bytes(),StandardCharsets.US_ASCII);Long prior=selected.get(key);if(prior!=null)return prior;
        List<Long> matches=new ArrayList<>();
        for(var row:original.rows().get("IdentityRecord")){
            check.check();if(!row.word("namespace_kind").equals(n(code("ENUM_ID_NAMESPACE",name.namespace())))||!row.word("byte_count").equals(n(name.bytes().length)))continue;
            if(List.of("module_index","function_index","block_index","nominal_parent_scope_index").stream().anyMatch(field->row.word(field).signum()!=0))continue;
            var slices=original.rows().get("SliceDescriptor").stream().filter(slice->slice.word("slice_id").equals(row.word("exact_ascii_bytes"))).toList();require(slices.size()==1,"Actual existing Windows identity name slice unavailable");var slice=slices.get(0);
            require(slice.word("element_kind").equals(n(code("ENUM_SLICE_KIND","BYTE")))&&slice.word("element_stride").equals(n(1))&&slice.word("used_count").equals(n(name.bytes().length))&&slice.word("state").equals(n(code("ENUM_ALLOC_STATE","LIVE"))),"Actual existing Windows identity name geometry differs");
            BigInteger address=slice.word("base"),charge=slice.word("charge_id");var physical=scope.local().preallocation().allocator().additional().entrySet().stream().filter(e->n(e.getKey().charge()).equals(charge)&&address.compareTo(e.getKey().base())>=0&&address.add(n(name.bytes().length)).compareTo(e.getKey().base().add(n(e.getKey().mappedBytes())))<=0).toList();require(physical.size()==1,"Actual existing Windows identity name has no uniquely held backing");
            var item=physical.get(0);Region readRegion=new Region(item.getKey(),address,name.bytes().length);byte[] observed=item.getValue().readHeldPublished(heap,scope.gate(),scope.root(),readRegion,0,name.bytes().length,check);
            if(Arrays.equals(observed,name.bytes()))matches.add(row.word("identity_index").longValueExact());
        }
        require(matches.size()<=1,"Actual Windows protected identity name is ambiguous");if(!matches.isEmpty()){selected.put(key,matches.get(0));return matches.get(0);}
        System.arraycopy(name.bytes(),0,bytes,Math.toIntExact(name.offset()),name.bytes().length);
        RecordImage slice=slice(name.slice(),name.generation(),"BYTE",1,name.bytes().length,name.offset(),name.bytes().length),identity=image("IdentityRecord",name.identity(),code("ENUM_ID_NAMESPACE",name.namespace()),0,0,0,0,name.slice(),name.bytes().length);
        rows.get("SliceDescriptor").add(slice);rows.get("IdentityRecord").add(identity);authored.add(slice);authored.add(identity);selected.put(key,name.identity());return name.identity();
    }

    synchronized List<Issued> observe(R8WindowsStartupCoordinator.TargetScope scope,R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,
            R8WindowsMemoryBootstrapController memoryController,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(attempted&&!observed&&publishedRows!=null&&backingPublication!=null,"Actual Windows protected entry physical issuance unavailable");observed=true;
        var pre=scope.local().preallocation();var actual=runtime.admission().activeWorkers();require(actual.size()==1,"Actual Windows startup worker population differs");var worker=actual.get(0);var root=runtime.publication().roots().get(worker.worker());
        require(root!=null&&root.actor()==owner.actor()&&worker.currentActor()==owner.actor()&&worker.workerScope()==owner.scope()&&worker.lifetime()==owner.lifetime()&&root.actorGeneration()==worker.currentActorGeneration(),"Actual Windows startup actor or owner lifetime differs from protected issued rows");
        List<Issued> issued=new ArrayList<>();for(var item:bound){check.check();var entry=item.selected();byte[] descriptor=readRow(scope,pre,memoryController,item.descriptor(),check),slice=readRow(scope,pre,memoryController,item.slice(),check);
            byte[] payload=mapping.readHeldPublished(heap,scope.gate(),scope.root(),region,entry.payloadOffset(),item.payload().length,check);require(Arrays.equals(payload,item.payload()),"Actual Windows protected entry payload byte readback differs");
            Ref descriptorRef=supervisor.retainNativeWitnessBytes("windows-entry-descriptor","application/octet-stream",descriptor),sliceRef=supervisor.retainNativeWitnessBytes("windows-entry-slice","application/octet-stream",slice),payloadRef=supervisor.retainNativeWitnessBytes("windows-entry-payload","application/octet-stream",payload);
            Ref proof=supervisor.retainMetadata("windows-entry-issuance",Json.obj("kind","ACTUAL_WINDOWS_ENTRY_ISSUANCE","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"actual_root_gate_ref",scope.gate().proof().evidence().wire(),"actual_runtime_root_ref",root.actualObservation().wire(),"actual_startup_template_ref",template.wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),"actual_authorization_ref",heap.lease().authorization().wire(),"actual_entry_payload_publication_ref",backingPublication.wire(),"actual_root_scope_ref",item.rootScope()==null?null:item.rootScope().wire(),"argument_kind",entry.source().kind(),"parameter_id",entry.source().parameterId(),"type_id",entry.source().typeId(),"actual_descriptor_id",Long.toString(entry.descriptor()),"actual_payload_id",Long.toString(entry.payload()),"actor",Long.toString(root.actor()),"actor_generation",Long.toString(root.actorGeneration()),"owner_scope",Long.toString(owner.scope()),"lifetime",Long.toString(owner.lifetime()),"resource_scope",Long.toString(item.resourceScope()),"actual_descriptor_bytes_ref",descriptorRef.wire(),"actual_slice_bytes_ref",sliceRef.wire(),"actual_payload_bytes_ref",payloadRef.wire(),"actual_source_ref",ref(entry.argument().source().wire()).wire(),"actual_plan_ref",ref(entry.argument().plan().wire()).wire(),"actual_source_acquisition_ref",entry.sourceAcquisition().wire(),"actual_plan_acquisition_ref",entry.planAcquisition().wire(),"actual_signature_acquisition_ref",entry.signatureAcquisition().wire()));
            issued.add(new Issued(entry.descriptor(),entry.payload(),root.actor(),root.actorGeneration(),entry.type(),item.resourceScope(),
                    owner.scope(),owner.lifetime(),entry.handle(),entry.handleGeneration(),entry.source().parameterId(),entry.source().typeId(),
                    entry.source().kind(),entry.source(),proof));}
        publishedIssues=List.copyOf(issued);return publishedIssues;
    }
    synchronized List<Issued> issued(){require(publishedIssues!=null,"Actual complete Windows protected entry issuance was not retained");return publishedIssues;}
    private byte[] readRow(R8WindowsStartupCoordinator.TargetScope scope,R8WindowsStartupCoordinator.Preallocation pre,R8WindowsMemoryBootstrapController memoryController,RecordImage expected,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        String kind=expected.geometry().id();var table=pre.memory().tables().stream().filter(t->t.geometry().id().equals(kind)).findFirst().orElseThrow();int index=publishedRows.get(kind).indexOf(expected);require(index>=0&&memoryController.initializedTargets().containsKey(table.slot().allocation()),"Actual Windows issued memory row is absent from published table");
        byte[] bytes=table.slot().mapping().readHeldPublished(heap,scope.gate(),scope.root(),table.slot().region(),Math.multiplyExact((long)index,expected.geometry().stride()),expected.geometry().stride(),check);require(expected.equals(R8NativeSidecars.decode(kind,bytes,0)),"Actual Windows issued protected record readback differs");return bytes;
    }
    private RecordImage slice(long id,long generation,String kind,long stride,long count,long offset,long extent){return image("SliceDescriptor",id,generation,code("ENUM_SLICE_KIND",kind),stride,count,count,region.address().add(n(offset)).longValueExact(),extent,region.charge(),code("ENUM_ALLOC_STATE","LIVE"));}
    private static RecordImage image(String kind,long... words){return R8NativeSidecars.decode(kind,words(words),0);}
    private static byte[] words(long... words){ByteBuffer data=ByteBuffer.allocate(Math.multiplyExact(words.length,8)).order(ByteOrder.LITTLE_ENDIAN);for(long value:words)data.putLong(value);return data.array();}
    private static BigInteger n(long value){return BigInteger.valueOf(value);}
    private static long code(String domain,String member){return R8NativeSidecars.enumCode(domain,member);}
    private static java.security.MessageDigest sha256(){try{return java.security.MessageDigest.getInstance("SHA-256");}catch(java.security.NoSuchAlgorithmException impossible){throw new AssertionError(impossible);}}
    private static Name name(R8NativeBootstrapHeap heap,String namespace,String text,long offset){byte[] bytes=text.getBytes(StandardCharsets.US_ASCII);require(bytes.length>0&&text.equals(new String(bytes,StandardCharsets.US_ASCII)),"Actual protected Windows identity name is unavailable");return new Name(heap.allocateIdentity(),heap.allocateIdentity(),heap.allocateIdentity(),namespace,bytes,offset);}
    private static long align(long n){return Math.addExact(n,7)&~7L;}
    private static void authorize(Binding binding,R8GuardSupervisor supervisor,R8NativeStartupSources.Retained sources,List<Map<String,Object>> effects,R8NativeEntryInput.Source source,R8SymbolJson.Checkpoint check){
        boolean matched=false;for(Map<String,Object> effect:effects){check.check();String service=Json.text(effect.get("service_id")),resource=(String)effect.get("resource_id");
            if(Set.of("ROOT","CONSOLE").contains(source.kind())){
                if(!source.resourceId().equals(resource))continue;
                if("CONSOLE".equals(source.kind())&&!Set.of("io.console.read","io.console.write").contains(service))continue;
            }
            else{boolean domain=false;for(var site:sources.services().values()){if(!service.equals(site.service()))continue;Ref serviceRef=site.plan().pinned().get("service_binding_ref");require(serviceRef!=null,"Actual Windows selected service domain source missing");if(!source.effectDomain().equals(supervisor.readNativeAdmissionContent(serviceRef).get("effect_domain")))continue;Map<String,Object> attributes=supervisor.readNativeAdmissionContent(site.attributes());Map<String,Object> attrs=Json.object(Json.object(attributes.get("source_syntax")).get("attrs"));Map<String,Object> budget=Json.object(attrs.getOrDefault("declared_limit",attrs.get("budget_ref")));if(Objects.equals(effect.get("effect_id"),budget.get("effect_permission_ref")))domain=true;}if(!domain)continue;}
            long uses=number(effect,"uses"),bytes=number(effect,"bytes");if(uses==0)continue;var permit=binding.grant().requireEffect(Json.text(effect.get("effect_id")),service,binding.plan().operationId(),resource);require(uses<=permit.maxUses()&&bytes<=permit.maxBytes(),"Actual protected Windows entry effect reservation exceeds scope");matched=true;}
        require(matched,"Actual protected Windows entry root or token has no selected admitted effect");
    }

    private static Ref ref(Object raw){ContentRef content=ContentRef.read(raw);require(content.present(),"Actual protected Windows source absent");return new Ref(content.artifactId(),content.sha256(),content.sizeBytes(),content.mediaType(),content.location());}
    private static ContentRef content(Ref ref){return ContentRef.present(ref.artifactId(),ref.mediaType(),ref.sizeBytes(),ref.sha256(),ref.location());}
    private static long number(Map<String,Object> row,String key){return R8Budget.unsigned(row.get(key));}
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
