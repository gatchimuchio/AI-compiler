package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeSidecars.RecordImage;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.util.*;

/** Supervisor issuance of exact independently admitted startup capabilities and effect tokens. */
final class R8LinuxEntryIssuance {
    record Issued(long descriptorId,long payloadId,long actor,long generation,long typeIndex,long resourceScope,long lifetime,
                  long handle,long handleGeneration,String kind,String parameterId,String typeId,Path root,String rootIdentity,
                  R8Policy.RootAccess rootAccess,String resourceId,String effectDomain,Ref proof){}
    private record Reserved(R8NativeStartupBank.ProtectedArgument argument,R8NativeEntryInput.Source source,long type,long descriptor,long payload,
                            long resourceScope,long handle,long handleGeneration,byte[] image,List<Map<String,Object>> files,
                            Ref sourceAcquisition,Ref planAcquisition,Ref signatureAcquisition){}
    private final Binding binding;
    private final R8NativeBootstrapHeap heap;
    private final R8GuardSupervisor supervisor;
    private final Ref template;
    private final R8LinuxRuntimeRegistry registry;
    private final long actor,generation,scope,lifetime;
    private final List<Reserved> selected=new ArrayList<>();
    private Ref containment;
    private boolean descriptors,published;

    private R8LinuxEntryIssuance(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Ref template,
                                 R8LinuxRuntimeRegistry registry,long actor,long generation,long scope,long lifetime){
        this.binding=binding;this.heap=heap;this.supervisor=supervisor;this.template=template;this.registry=registry;
        this.actor=actor;this.generation=generation;this.scope=scope;this.lifetime=lifetime;
    }

    static R8LinuxEntryIssuance reserve(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8LinuxRuntimeRegistry registry,
                                      R8NativeStartupSources.Retained sources,R8LinuxStartupBank bank,List<R8EffectBroker.FileAllowance> files,
                                      long actor,long generation,long scope,long lifetime,R8SymbolJson.Checkpoint check){
        if(bank==null||bank.material().protectedArguments().isEmpty())return null;
        var actual=new R8LinuxEntryIssuance(binding,heap,supervisor,bank.materialRef(),registry,actor,generation,scope,lifetime);
        actual.reserve(bank.material(),sources,files,check);return actual;
    }

    private void reserve(R8NativeStartupBank.Material material,R8NativeStartupSources.Retained sources,List<R8EffectBroker.FileAllowance> files,R8SymbolJson.Checkpoint check){
        var lease=heap.lease();require(binding.plan().ref().equals(lease.action())&&binding.plan().authorization().equals(lease.authorization()),"Actual entry issuance lease differs");
        var planRecord=supervisor.readNativeAdmissionContent(binding.plan().payload());
        Ref inputRef=ref(planRecord.get("input_ref"));var input=supervisor.readNativeAdmissionContent(inputRef);
        require(content(inputRef).wire().equals(supervisor.readNativeAdmissionContent(template).get("input_ref")),"Actual input and startup template differ");
        var initial=Json.object(input.get("initial_state_ref"));require("KNOWN".equals(initial.get("state")),"Actual protected entry initialization source unavailable");
        Ref initRef=ref(initial.get("value")),planAcquisition=supervisor.requireNativeAcquiredInput(initRef);var initialPlan=R8NativeEntryInput.parsePlan(supervisor.readNativeAdmissionContent(initRef));
        ContentRef independent=ContentRef.read(input.get("signature_ref"));Ref signatureAcquisition=supervisor.requireNativeAcquiredInput(ref(independent.wire()));
        var entry=supervisor.readNativeAdmissionContent(ref(material.entry().wire()));var signature=supervisor.readNativeAdmissionContent(ref(material.signature().wire()));
        String functionId=Json.text(input.get("entry_id"));
        require(functionId.equals(entry.get("function_id"))&&functionId.equals(signature.get("function_id"))&&material.signature().wire().equals(entry.get("signature_ref"))
                &&material.layout().wire().equals(signature.get("args_layout_ref")),"Actual selected input entry differs from private signature");
        Ref typed=ref(signature.get("typed_ir_ref"));
        var modules=sources.modules().stream().filter(m->typed.equals(m.inputs().get("typed_ir_ref"))).toList();
        require(modules.size()==1,"Actual selected entry module unavailable");var module=modules.get(0);
        var typedRecord=supervisor.readNativeAdmissionContent(typed);var limits=R8SymbolCodec.Limits.from(binding.grant().profile());
        byte[] canonical=supervisor.readNativeAdmissionBytes(ref(typedRecord.get("canonical_source")));
        var decoded=R8SymbolCodec.decode(R8SymbolJson.parse(canonical,limits.perFileBytes(),limits.parseDepth(),check),R8Product.Format.CANONICAL,Json.text(typedRecord.get("semantic_version")),limits,check);
        var graph=R8TypedCore.build(decoded,binding.grant().target(),check);var function=graph.functions().get(functionId);
        require(function!=null&&graph.moduleId().equals(module.module().moduleId())&&function.signature().id().equals(signature.get("signature_id")),"Actual accepted entry graph differs");
        require(supervisor.readNativeAdmissionContent(ref(independent.wire())).equals(R8ForeignBinding.wire(function.signature().syntax())),"Actual independent entry signature body differs from accepted graph");
        var compiled=supervisor.readNativeAdmissionContent(module.inputs().get("native_registry_ref"));var indices=Json.object(compiled.get("type_indices"));
        require(Objects.equals(Json.object(compiled.get("function_indices")).get(functionId),signature.get("function_registry_index")),"Actual selected entry registry index differs");
        var shape=supervisor.readNativeAdmissionContent(ref(material.layout().wire()));long payloadStart=number(shape,"payload_start");
        var parameters=Json.array(signature.get("parameters"));var slots=Json.array(shape.get("slots"));var inputs=Json.array(input.get("arguments"));
        require(parameters.size()==slots.size()&&slots.size()==inputs.size()&&function.signature().parameters().size()==parameters.size(),"Actual selected entry parameter population differs");
        byte[] payload=supervisor.readNativeAdmissionBytes(ref(material.payload().wire())),bitmap=supervisor.readNativeAdmissionBytes(ref(material.bitmap().wire()));
        var admission=supervisor.readNativeAdmissionContent(binding.actualControllerAdmission());containment=Ref.read(admission.get("actual_containment_ref"));
        supervisor.verifyControllerNativeProof(containment);var controller=supervisor.readNativeAdmissionContent(containment);
        require(binding.plan().ref().wire().equals(controller.get("action_plan_ref"))&&binding.plan().identity().equals(controller.get("identity")),"Actual entry issuance containment differs");
        var effects=Json.array(controller.get("actual_effect_bounds")).stream().map(Json::object).toList();
        var planBindings=new ArrayList<R8NativeEntryInput.Binding>();var domains=new HashSet<String>();var protectedArguments=material.protectedArguments();int protectedIndex=0;
        for(int index=0;index<parameters.size();index++){
            check.check();var p=function.signature().parameters().get(index);var privateParameter=Json.object(parameters.get(index));var declared=Json.object(inputs.get(index));var slot=Json.object(slots.get(index));
            require(p.id().equals(declared.get("parameter_id"))&&p.id().equals(privateParameter.get("signature_parameter_id"))&&p.type().id().equals(declared.get("type_id"))
                    &&p.type().id().equals(privateParameter.get("type_id"))&&p.type().id().equals(slot.get("type_id"))&&Objects.equals(privateParameter.get("parameter_id"),slot.get("logical_id"))
                    &&p.passMode().equals(privateParameter.get("pass_mode")),"Actual selected entry parameter identity/type differs");
            if(!R8NativeEntryInput.supports(p.type()))continue;
            require(protectedIndex<protectedArguments.size(),"Actual protected entry argument missing from template");var argument=protectedArguments.get(protectedIndex++);
            var original=ContentRef.read(declared.get("typed_value_ref"));
            require(argument.parameterId().equals(p.id())&&argument.typeId().equals(p.type().id())&&argument.source().equals(original)&&ref(argument.plan().wire()).equals(initRef),"Actual protected argument references differ from selected input");
            Ref sourceAcquisition=supervisor.requireNativeAcquiredInput(ref(original.wire()));var source=R8NativeEntryInput.parseSource(supervisor.readNativeAdmissionContent(ref(original.wire())));
            R8NativeEntryInput.validateType(source,p.type());R8NativeEntryInput.validateRoot(source,binding.grant(),p.type());
            require(source.parameterId().equals(argument.parameterId())&&source.typeId().equals(argument.typeId())&&source.kind().equals(argument.kind())
                    &&source.effectDomain().equals(argument.effectDomain())&&source.resourceId().equals(argument.resourceId())
                    &&(source.root()==null?"":source.root().toString()).equals(argument.rootPath())&&source.rootIdentity().equals(argument.rootIdentity())
                    &&(source.rootAccess()==null?"":source.rootAccess().name()).equals(argument.rootAccess()),"Actual independently admitted protected argument differs from template");
            long type=R8Budget.unsigned(indices.get(p.type().id()));
            require(type>0&&type==R8Budget.unsigned(privateParameter.get("type_registry_index"))&&"MOVE".equals(p.passMode()),"Actual protected entry type/pass mode differs");
            var pieces=Json.array(slot.get("pieces"));require(pieces.size()==1,"Protected entry descriptor requires one exact argument piece");
            var piece=Json.object(pieces.get(0));long offset=Math.subtractExact(number(piece,"offset_bytes"),payloadStart);
            require("PROTECTED_DESCRIPTOR".equals(piece.get("representation"))&&Json.array(piece.get("path")).isEmpty()&&number(piece,"bit_width")==64&&offset==argument.offset()&&offset>=0&&offset<=payload.length-8,"Actual protected argument slot differs");
            for(int k=Math.toIntExact(offset);k<offset+8;k++)require(payload[k]==0&&(bitmap[k/8]&(1<<(k&7)))==0,"Actual protected entry slot already contains untrusted initialized data");
            planBindings.add(new R8NativeEntryInput.Binding(p.id(),p.type().id(),original.sha256()));
            long resourceScope,handle=0,handleGeneration=0;byte[] image;List<Map<String,Object>> selectedFiles=List.of();
            boolean root="ROOT".equals(source.kind()),console="CONSOLE".equals(source.kind()),capability=root||console;
            if(root){
                require(source.rootIdentity().equals(R8LinuxServiceRoot.verify(supervisor,binding.grant(),containment,source.root(),source.rootIdentity(),source.rootAccess())),"Actual dedicated protected ROOT identity differs");
                authorizeEffects(effects,source.resourceId(),null,sources);
                selectedFiles=files(source,files);resourceScope=registry.name("SCOPE",0,0,0,0,"root-"+Archive.sha256(Json.canonicalBytes(Json.obj("identity",source.rootIdentity(),"resource_id",source.resourceId(),"root_access",source.rootAccess().name()),binding.grant().profile().cap("per_file_bytes"))));
                handle=registry.id();handleGeneration=registry.id();image=words(handle,resourceScope,handleGeneration,actor,lifetime);
            }else if(console){
                authorizeEffects(effects,source.resourceId(),null,sources,Set.of("io.console.read","io.console.write"));
                resourceScope=registry.name("SCOPE",0,0,0,0,"console-"+Archive.sha256(Json.canonicalBytes(Json.obj("type_id",source.typeId(),"resource_id",source.resourceId()),binding.grant().profile().cap("per_file_bytes"))));
                handle=registry.id();handleGeneration=registry.id();image=words(handle,resourceScope,handleGeneration,actor,lifetime);
            }else{
                require(domains.add(source.effectDomain()),"Actual entry token domain repeated");
                authorizeEffects(effects,null,source.effectDomain(),sources);resourceScope=registry.name("EFFECT_DOMAIN",0,0,0,0,source.effectDomain());
                image=words(0,resourceScope,0);
            }
            long descriptor=registry.id(),payloadId=registry.slice(capability?"CAPABILITY_PAYLOAD":"EFFECT_TOKEN_PAYLOAD",1,image);
            registry.carrierIssuer(root?"entry-root":console?"entry-console":"entry-token",payloadId);
            selected.add(new Reserved(argument,source,type,descriptor,payloadId,resourceScope,handle,handleGeneration,image,selectedFiles,sourceAcquisition,planAcquisition,signatureAcquisition));
        }
        require(protectedIndex==protectedArguments.size(),"Actual protected argument template contains extra descriptors");
        R8NativeEntryInput.verifyPlan(initialPlan,functionId,independent,planBindings);check.check();
    }

    private void authorizeEffects(List<Map<String,Object>> effects,String resource,String domain,R8NativeStartupSources.Retained sources){
        authorizeEffects(effects,resource,domain,sources,null);
    }
    private void authorizeEffects(List<Map<String,Object>> effects,String resource,String domain,R8NativeStartupSources.Retained sources,Set<String> selectedServices){
        boolean matched=false;
        for(var effect:effects){
            String service=Json.text(effect.get("service_id"));String resourceId=effect.get("resource_id")==null?null:Json.text(effect.get("resource_id"));
            if(selectedServices!=null&&!selectedServices.contains(service))continue;
            if(resource!=null&&!resource.equals(resourceId))continue;
            if(domain!=null){
                boolean domainBound=false;
                for(var site:sources.services().values()){
                    if(!service.equals(site.service()))continue;
                    Ref serviceRef=site.plan().pinned().get("service_binding_ref");require(serviceRef!=null,"Actual selected service domain source unavailable");
                    var selected=supervisor.readNativeAdmissionContent(serviceRef);
                    if(!domain.equals(selected.get("effect_domain")))continue;
                    var attributes=supervisor.readNativeAdmissionContent(site.attributes());
                    var attrs=Json.object(Json.object(attributes.get("source_syntax")).get("attrs"));
                    var budget=Json.object(attrs.getOrDefault("declared_limit",attrs.get("budget_ref")));
                    if(effect.get("effect_id").equals(budget.get("effect_permission_ref")))domainBound=true;
                }
                if(!domainBound)continue;
            }
            long uses=number(effect,"uses"),bytes=number(effect,"bytes");if(uses==0)continue;
            var permit=binding.grant().requireEffect(Json.text(effect.get("effect_id")),service,binding.plan().operationId(),resourceId);
            require(uses<=permit.maxUses()&&bytes<=permit.maxBytes(),"Actual protected entry effect reservation exceeds approved scope");matched=true;
        }
        require(matched,"Actual protected entry resource or token has no selected admitted effect");
    }
    private List<Map<String,Object>> files(R8NativeEntryInput.Source source,List<R8EffectBroker.FileAllowance> allowed){
        var result=new ArrayList<Map<String,Object>>();
        for(var file:source.files()){
            Path path=file.path(source.root());var slots=allowed.stream().filter(f->f.slotId().equals(file.slotId())).toList();
            require(slots.size()==1,"Actual protected ROOT file slot was not reserved");var slot=slots.get(0);
            var approved=binding.grant().approvedRoot(file.access(),path,file.existing());
            require(!slot.writeSlot()&&slot.path().equals(path)&&slot.access()==file.access()&&slot.existing()==file.existing()&&slot.maximumEntries()==(file.existing()?0:1)&&slot.coveringRoots().contains(approved.stableIdentity()),"Actual ROOT file slot differs from selected lease and approved root");
            result.add(Json.obj("slot_id",file.slotId(),"path",path.toString(),"access",file.access().name(),"existing",file.existing(),"root_identity",source.rootIdentity()));
        }
        return List.copyOf(result);
    }
    int descriptorCount(){return selected.size();}
    void addDescriptors(Region descriptorTable){
        require(!descriptors,"Actual protected entry descriptors already assigned");descriptors=true;
        for(var row:selected)registry.add("DescriptorHeader",row.descriptor(),code("TYPE_KIND_CODE",Set.of("ROOT","CONSOLE").contains(row.source().kind())?"capability_handle":"effect_token"),row.type(),code("ENUM_VALUE_STATE","LIVE"),actor,scope,row.payload(),descriptorTable.charge());
    }
    List<Issued> observe(R8LinuxStartupCoordinator.Target target,R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.WorkerRoot root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(descriptors&&!published&&target.local().heap()==heap&&target.local().binding().equals(binding)&&root.actor()==actor&&root.actorGeneration()==generation,"Actual entry issuance publication scope differs");
        published=true;supervisor.nativeActorAuthority().verifyNativeGate(binding.plan().operationId(),target.gate().proof());
        var result=new ArrayList<Issued>();
        try{
            for(var reserved:selected){
                check.check();var source=reserved.source();R8NativeEntryInput.validateRoot(source,binding.grant());
                if(source.root()!=null)require(source.rootIdentity().equals(R8LinuxServiceRoot.verify(supervisor,binding.grant(),containment,source.root(),source.rootIdentity(),source.rootAccess())),"Actual held dedicated ROOT identity differs");
                var descriptor=readRow(target,memory,"DescriptorHeader",reserved.descriptor());var slice=readRow(target,memory,"SliceDescriptor",reserved.payload());
                require(descriptor.row().word("owner_actor_id").longValueExact()==actor&&descriptor.row().word("scope_id").longValueExact()==scope&&descriptor.row().word("payload_ref").longValueExact()==reserved.payload()
                        &&descriptor.row().word("type_registry_index").longValueExact()==reserved.type()&&descriptor.row().word("state").longValueExact()==code("ENUM_VALUE_STATE","LIVE"),"Actual initial entry descriptor custody differs");
                long base=slice.row().word("base").longValueExact();byte[] payload=target.gate().read(base,reserved.image().length);
                require(Arrays.equals(payload,reserved.image()),"Actual initial entry payload differs from protected issuer material");
                Ref descriptorRef=supervisor.retainNativeWitnessBytes("linux-entry-descriptor","application/octet-stream",descriptor.bytes()),payloadRef=supervisor.retainNativeWitnessBytes("linux-entry-payload","application/octet-stream",payload),
                        sliceRef=supervisor.retainNativeWitnessBytes("linux-entry-slice","application/octet-stream",slice.bytes());
                Ref proof=supervisor.retainMetadata("linux-entry-issuance",Json.obj("kind","ACTUAL_LINUX_ENTRY_ISSUANCE","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"actual_root_gate_ref",target.gate().proof().evidence().wire(),
                        "actual_runtime_root_ref",root.actualObservation().wire(),"actual_startup_template_ref",template.wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),
                        "actual_authorization_ref",heap.lease().authorization().wire(),"actual_containment_ref",containment.wire(),"argument_kind",source.kind(),"parameter_id",source.parameterId(),"type_id",source.typeId(),"type_index",s(reserved.type()),
                        "actual_descriptor_id",s(reserved.descriptor()),"actual_payload_id",s(reserved.payload()),"actor",s(actor),"actor_generation",s(generation),"owner_scope",s(scope),"resource_scope",s(reserved.resourceScope()),
                        "lifetime",s(lifetime),"handle",s(reserved.handle()),"handle_generation",s(reserved.handleGeneration()),"root_path",source.root()==null?"":source.root().toString(),"root_identity",source.rootIdentity(),"root_access",source.rootAccess()==null?"":source.rootAccess().name(),
                        "resource_id",source.resourceId(),"effect_domain",source.effectDomain(),"actual_file_slots",reserved.files(),"actual_descriptor_bytes_ref",descriptorRef.wire(),"actual_slice_bytes_ref",sliceRef.wire(),"actual_payload_bytes_ref",payloadRef.wire(),
                        "actual_source_ref",ref(reserved.argument().source().wire()).wire(),"actual_plan_ref",ref(reserved.argument().plan().wire()).wire(),"actual_source_acquisition_ref",reserved.sourceAcquisition().wire(),
                        "actual_plan_acquisition_ref",reserved.planAcquisition().wire(),"actual_signature_acquisition_ref",reserved.signatureAcquisition().wire()));
                result.add(new Issued(reserved.descriptor(),reserved.payload(),actor,generation,reserved.type(),reserved.resourceScope(),lifetime,reserved.handle(),reserved.handleGeneration(),source.kind(),source.parameterId(),source.typeId(),source.root(),source.rootIdentity(),source.rootAccess(),source.resourceId(),source.effectDomain(),proof));
            }
        }catch(IOException failure){var unavailable=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual initial protected entry physical readback unavailable",true);unavailable.addSuppressed(failure);throw unavailable;}
        return List.copyOf(result);
    }
    private record PhysicalRow(RecordImage row,byte[] bytes){}
    private static PhysicalRow readRow(R8LinuxStartupCoordinator.Target target,R8NativeMemoryBootstrap.Result memory,String kind,long key)throws IOException{
        var table=memory.admission().tables().stream().filter(t->kind.equals(t.geometry().id())).findFirst().orElseThrow();
        for(int i=0;i<table.initial().size();i++){
            var expected=table.initial().get(i);
            if(expected.word(expected.geometry().fields().get(0).name()).longValueExact()!=key)continue;
            int stride=table.geometry().stride();byte[] actual=target.gate().read(Math.addExact(table.backing().address().longValueExact(),Math.multiplyExact((long)i,stride)),stride);
            var row=R8NativeSidecars.decode(kind,actual,0);require(row.equals(expected),"Actual physical initial entry registry row differs: "+kind);return new PhysicalRow(row,actual);
        }
        throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual initial entry registry key unavailable: "+kind);
    }
    private static byte[] words(long... values){ByteBuffer b=ByteBuffer.allocate(Math.multiplyExact(values.length,8)).order(ByteOrder.LITTLE_ENDIAN);for(long value:values)b.putLong(value);return b.array();}
    private static Ref ref(Object raw){ContentRef c=ContentRef.read(raw);require(c.present(),"Actual protected entry source absent");return new Ref(c.artifactId(),c.sha256(),c.sizeBytes(),c.mediaType(),c.location());}
    private static ContentRef content(Ref r){return ContentRef.present(r.artifactId(),r.mediaType(),r.sizeBytes(),r.sha256(),r.location());}
    private static long number(Map<String,Object> row,String key){return R8Budget.unsigned(row.get(key));}
    private static long code(String domain,String value){return R8NativeSidecars.enumCode(domain,value);}
    private static String s(long value){return Long.toString(value);}
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
