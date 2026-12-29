package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8Product.Target;
import java.util.*;

/** Guarded internal Java static archive LINK producer, preserving exact object occurrences and relocation bytes. */
final class R8NativeStaticArchivePipeline {
    private static final String MEDIA="application/octet-stream";
    private R8NativeStaticArchivePipeline(){}
    record Member(String id,String name,R8NativeLinkBindings.ObjectEvidence actual){
        Member{require(id!=null&&!id.isBlank()&&name!=null&&!name.isBlank(),"Actual archive member identity unavailable");Objects.requireNonNull(actual);}
    }
    record Prepared(ContentRef plan,ContentRef order,List<Member> members,String outputArtifactId,String outputSlot,Target target){
        Prepared{Objects.requireNonNull(plan);Objects.requireNonNull(order);members=List.copyOf(members);Objects.requireNonNull(outputArtifactId);Objects.requireNonNull(outputSlot);Objects.requireNonNull(target);}
    }
    record Result(ContentRef archive,ContentRef observation,ContentRef linkRecord,ContentRef buildRecord,ContentRef memberPreservation){}

    static Prepared prepare(R8EvidenceStore store,R8Policy.Grant grant,ContentRef actualResourceProfile,Map<String,Object> targetProfile,
                            R8NativeLinkCommand.LinkEvidence links,List<Member> members,String outputArtifactId,String outputSlot,String prefix,R8SymbolJson.Checkpoint check){
        check.check();store.checkpointGuarded();grant.require(R8Policy.Action.LINK);grant.require(R8Policy.Action.WRITE_STAGING);
        store.requireGuardedAdmission(links.guardProof(),links.authorization(),actualResourceProfile);
        require(grant.authorizationDigest().equals(links.authorization().sha256())&&grant.target()!=null&&grant.target().id.equals(targetProfile.get("id"))&&actualResourceProfile.sha256().equals(links.resourceProfile().get("sha256")),"Actual archive grant, resource or target identity differs");
        require(!members.isEmpty()&&outputArtifactId!=null&&!outputArtifactId.isBlank()&&R8EvidenceStore.relative(outputSlot).getNameCount()==1,"Exact nonempty native archive input and output slot required");
        for(ContentRef ref:List.of(links.dependencyLock(),links.ordersAndSymbols(),links.sectionPlan(),links.relocations(),links.runtimeRegistry()))store.verifyPresent(ref);
        List<Map<String,Object>> order=new ArrayList<>();Set<String> ids=new HashSet<>();
        for(Member member:members){
            check.check();require(ids.add(member.id())&&member.id().equals(member.actual().id()),"Repeated or conflicting exact native archive member identity");
            var object=member.actual().emitted();for(ContentRef ref:List.of(object.objectRef(),object.formatRef(),object.observation(),object.sourceMap(),object.buildRecord()))store.verifyPresent(ref);
            Map<String,Object> format=store.readJson(object.formatRef());R8Schema.ofAsset(R8ObjectWriter.SCHEMA).validate("FormatRecord",format);
            require(object.plan().target()==grant.target()&&targetProfile.equals(format.get("target_profile"))&&object.objectRef().wire().equals(format.get("output_artifact_ref"))&&object.observation().wire().equals(format.get("validation_record_ref")),"Archive member differs from actual target object output and validation occurrence");
            order.add(Json.obj("member_id",member.id(),"member_name",member.name(),"object_ref",object.objectRef().wire(),"format_ref",object.formatRef().wire(),"observation_ref",object.observation().wire(),"source_map_ref",object.sourceMap().wire(),"build_record_ref",object.buildRecord().wire()));
        }
        ContentRef ordered=evidence(store,grant.profile(),prefix+"-archive-order",Json.obj("kind","ACTUAL_NATIVE_STATIC_ARCHIVE_ORDER","target",grant.target().id,"input_order_ref",links.ordersAndSymbols().wire(),"members",order),check);
        ContentRef absent=ContentRef.notCreated("Internal Java archive has no external linker, SDK or startup invocation");
        ContentRef plan=store.putJson(prefix+"-archive-plan",R8NativeLinkCommand.SCHEMA,"LinkPlan",Json.obj("schema","AIC.LinkPlan/2","identity",store.identity().wire(),"target_profile",targetProfile,"artifact_kind","STATIC_LIBRARY","input_objects",members.stream().map(m->m.actual().emitted().objectRef().wire()).toList(),"dependency_lock",links.dependencyLock().wire(),"orders_and_symbols_ref",ordered.wire(),"section_plan_ref",links.sectionPlan().wire(),"relocations_ref",links.relocations().wire(),"runtime_registry_ref",links.runtimeRegistry().wire(),"startup_and_export_ref",absent.wire(),"mode","INTERNAL_STATIC_ARCHIVE","linker_tool_ref",absent.wire(),"argv",List.of(),"sdk_and_loader_refs",List.of(),"resource_profile",links.resourceProfile(),"authorization_ref",links.authorization().wire(),"guard_proof_ref",links.guardProof().wire(),"output_ref",ContentRef.notCreated("Archive has not been produced").wire(),"destination_slot",outputSlot));
        return new Prepared(plan,ordered,members,outputArtifactId,outputSlot,grant.target());
    }

    /** Actual caller admits LINK with this immutable plan and closes its resource observation after construction. */
    static Result execute(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,Prepared prepared,R8Policy.Grant grant,ContentRef actualResource,ContentRef buildBasis,List<ContentRef> profiles,String prefix,R8SymbolJson.Checkpoint check){
        check.check();store.checkpointGuarded();grant.require(R8Policy.Action.LINK);grant.require(R8Policy.Action.WRITE_STAGING);
        require(grant.target()==prepared.target(),"Actual archive target differs from admitted grant");store.verifyPresent(prepared.plan());store.verifyPresent(prepared.order());store.verifyPresent(buildBasis);for(ContentRef profile:profiles)store.verifyPresent(profile);
        Map<String,Object> plan=store.readJson(prepared.plan());R8Schema.ofAsset(R8NativeLinkCommand.SCHEMA).validate("LinkPlan",plan);
        require(prepared.order().wire().equals(plan.get("orders_and_symbols_ref"))&&prepared.outputSlot().equals(plan.get("destination_slot"))&&grant.authorizationDigest().equals(ContentRef.read(plan.get("authorization_ref")).sha256())&&prepared.members().stream().map(m->m.actual().emitted().objectRef().wire()).toList().equals(plan.get("input_objects")),"Frozen internal archive plan differs from actual execution inputs");
        journal.startInternalArchive(operation,prepared.plan(),actualResource);
        long maximum=store.payloadCapacity(prepared.outputArtifactId(),MEDIA);List<R8NativeArchive.Member> inputs=new ArrayList<>();
        long populated=0;for(Member member:prepared.members()){
            check.check();byte[] object=store.readVerified(member.actual().emitted().objectRef());populated=Math.addExact(populated,object.length);require(populated<=maximum,"Actual archive member population exceeds reserved artifact bytes");
            inputs.add(new R8NativeArchive.Member(member.id(),member.name(),object,R8NativeArchive.eligibleSymbols(prepared.target(),object,check)));
        }
        var written=R8NativeArchive.write(prepared.target(),inputs,maximum,check);byte[] archive=written.bytes();store.requirePayloadCapacity(prepared.outputArtifactId(),MEDIA,archive.length);
        ContentRef output=store.putBytes(prepared.outputArtifactId(),MEDIA,archive);require(prepared.outputSlot().equals(output.location()),"Created archive slot differs from frozen plan");
        byte[] retained=store.readVerified(output);require(Arrays.equals(retained,archive),"Actual retained static archive bytes differ from internal writer");Map<String,Object> observed=R8NativeArchive.read(prepared.target(),retained,maximum,check);require(written.expectedObservation().equals(observed),"Actual independent archive/index observation differs from internal writer");
        require(written.members().size()==prepared.members().size(),"Actual archive member location population differs");List<Map<String,Object>> locations=new ArrayList<>();
        for(int i=0;i<written.members().size();i++){
            check.check();var member=prepared.members().get(i);var location=written.members().get(i);ContentRef original=member.actual().emitted().objectRef();
            require(member.id().equals(location.id())&&original.sizeBytes()==location.originalSize()&&original.sha256().equals(location.originalSha256())&&location.payloadOffset()>=0&&location.originalSize()<=retained.length-location.payloadOffset(),"Actual archive member original identity or retained extent differs");
            byte[] actualMember=Arrays.copyOfRange(retained,Math.toIntExact(location.payloadOffset()),Math.toIntExact(location.payloadOffset()+location.originalSize()));require(Archive.sha256(actualMember).equals(original.sha256()),"Archive member changes original object/relocation bytes");
            locations.add(Json.obj("member_id",member.id(),"member_name",member.name(),"original_object_ref",original.wire(),"format_ref",member.actual().emitted().formatRef().wire(),"header_offset",Long.toString(location.headerOffset()),"payload_offset",Long.toString(location.payloadOffset()),"original_size",Long.toString(location.originalSize()),"stored_size",Long.toString(location.storedPayloadSize()),"actual_member_sha256",Archive.sha256(actualMember),"eligible_symbols",location.symbols()));
        }
        ContentRef structure=evidence(store,grant.profile(),prefix+"-archive-structure",Json.obj("kind","ACTUAL_NATIVE_STATIC_ARCHIVE_STRUCTURE","target",prepared.target().id,"image_ref",output.wire(),"actual_observation",observed),check);
        ContentRef preservation=evidence(store,grant.profile(),prefix+"-archive-preservation",Json.obj("kind","ACTUAL_NATIVE_ARCHIVE_MEMBER_PRESERVATION","archive_ref",output.wire(),"actual_order_ref",prepared.order().wire(),"structure_ref",structure.wire(),"members",locations,"original_object_relocations_preserved",true),check);
        ContentRef unavailable=ContentRef.notCreated("Internal Java archive writer has no external tool invocation");
        ContentRef linkRecord=store.putJson(prefix+"-archive-record",R8NativeLinkCommand.SCHEMA,"LinkRecord",Json.obj("schema","AIC.LinkRecord/2","identity",store.identity().wire(),"plan_ref",prepared.plan().wire(),"link_invocation_ref",unavailable.wire(),"output_ref",output.wire(),"validated_structure_ref",structure.wire(),"relocation_resolution_ref",preservation.wire(),"state","PASS","diagnostics",List.of()));
        ContentRef detail=evidence(store,grant.profile(),prefix+"-archive-operation",Json.obj("kind","INTERNAL_ARCHIVE","identity",store.identity().wire(),"actual_link_record_ref",linkRecord.wire(),"actual_archive_ref",output.wire(),"actual_structure_ref",structure.wire(),"actual_preservation_ref",preservation.wire(),"actual_external_invocation_ref",unavailable.wire()),check);
        ContentRef build=R8BuildProvenance.retainStage(store,prefix+"-archive-build",buildBasis,operation,List.of(output,linkRecord,structure,preservation),detail);
        journal.bind(operation,R8StageJournal.Role.LINK_OUTPUT,"TOOL_STDOUT_STDERR_STATUS",detail,List.of(prepared.plan(),linkRecord,structure,preservation),profiles);
        journal.bind(operation,R8StageJournal.Role.LINK_OUTPUT,"ACTUAL_EXE_STATIC_SHARED",output,List.of(prepared.plan(),linkRecord,structure,preservation,prepared.order()),profiles);
        journal.bind(operation,R8StageJournal.Role.BUILD_RECORD,"ACTUAL_PROVENANCE",build,List.of(output,linkRecord,detail,structure,preservation,buildBasis),profiles);
        return new Result(output,structure,linkRecord,build,preservation);
    }
    private static ContentRef evidence(R8EvidenceStore store,R8Budget.Profile budget,String id,Map<String,Object> body,R8SymbolJson.Checkpoint check){check.check();return store.putBytes(id,"application/json",Json.canonicalBytes(body,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));}
    private static void require(boolean condition,String detail){if(!condition)throw new AicException("E_LINK",detail);}
}
