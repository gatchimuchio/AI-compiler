package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8Product.Target;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Guarded D14 static archive operation, consumed by the D15 LINK path. */
final class R8ArchivePublication {
    private static final String MEDIA="application/octet-stream";
    record Member(String id,String name,ContentRef object,ContentRef format,ContentRef sourceMap){
        Member{Objects.requireNonNull(id);Objects.requireNonNull(name);Objects.requireNonNull(object);Objects.requireNonNull(format);Objects.requireNonNull(sourceMap);}
    }
    record Result(ContentRef archive,ContentRef manifest,ContentRef sourceMap,ContentRef observation,ContentRef buildRecord){ }
    private R8ArchivePublication(){ }
    private static AicException invalid(String detail){return new AicException("E_OBJECT",detail);}
    private static void require(boolean b,String detail){if(!b)throw invalid(detail);}
    private static ContentRef evidence(R8EvidenceStore store,R8Budget.Profile budget,String id,Object data){return store.putBytes(id,"application/json",Json.canonicalBytes(data,budget.cap("per_file_bytes")));}
    private static byte[] slice(byte[] source,long offset,long size){require(offset>=0&&size>=0&&offset<=source.length-size,"Archive member extent exceeds actual retained bytes");return Arrays.copyOfRange(source,Math.toIntExact(offset),Math.toIntExact(offset+size));}

    static Result build(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,Target target,
                        Map<String,Object> targetProfile,Map<String,Object> archiveProfile,ContentRef archiveProfileRef,
                        List<Member> members,ContentRef staticLinkPlan,ContentRef buildIdentity,ContentRef resource,
                        List<ContentRef> profiles,R8Budget.Profile budget,String prefix,R8SymbolJson.Checkpoint check){
        check.check();store.checkpointGuarded();require(operation.stage()==R8Product.Stage.LINK&&journal.view(operation).status()==R8StageJournal.Status.RUNNING,"Actual running static archive LINK stage required");
        require(target.id.equals(targetProfile.get("id"))&&R8Product.current().target(target).version().equals(targetProfile.get("version")),"Archive target profile differs");
        R8Schema.ofAsset("DP02_FinalRequestEnvelope.schema.json").validate("ProfileRef",archiveProfile);store.verifyPresent(archiveProfileRef);require(archiveProfileRef.sha256().equals(archiveProfile.get("sha256")),"Actual archive profile digest differs");
        Map<String,Object> actualProfile=store.readJson(archiveProfileRef);String family=switch(target){case T_LX,T_LA,T_LR->"ELF_SVR4_GNU";case T_WX,T_WA->"COFF_DUAL_LINKER";case T_MX,T_MA->"MACH_BSD_ALIGNED";};
        require(archiveProfile.get("id").equals(actualProfile.get("id"))&&archiveProfile.get("version").equals(actualProfile.get("version"))&&family.equals(actualProfile.get("family")),"Actual native archive family or version differs from adopted target");
        for(ContentRef ref:List.of(staticLinkPlan,buildIdentity,resource))store.verifyPresent(ref);for(ContentRef ref:profiles)store.verifyPresent(ref);
        Map<String,Object> actualPlan=store.readJson(staticLinkPlan);List<Map<String,Object>> order=members.stream().map(m->Json.obj("member_id",m.id(),"name",m.name(),"source_object_ref",m.object().wire(),"format_record_ref",m.format().wire(),"source_map_ref",m.sourceMap().wire())).toList();
        require("STATIC_ARCHIVE".equals(actualPlan.get("kind"))&&targetProfile.equals(actualPlan.get("target_profile"))&&order.equals(actualPlan.get("members")),"Actual ordered static link plan differs from archive member population");
        long maximum=store.payloadCapacity(prefix+"-archive",MEDIA);List<R8NativeArchive.Member> nativeMembers=new ArrayList<>();Map<String,Member> memberIds=new LinkedHashMap<>();long sourceBytes=0;
        for(Member member:members){
            check.check();require(memberIds.putIfAbsent(member.id(),member)==null,"Duplicate actual archive member identity");store.verifyPresent(member.sourceMap());
            Map<String,Object> format=store.readJson(member.format());String asset="AIC.FormatRecord/3".equals(format.get("schema"))?R8ObjectWriter.SCHEMA:"DP14_FinalFormatRecords.schema.json";
            R8Schema.ofAsset(asset).validate("FormatRecord",format);require(format.get("target_profile").equals(targetProfile)&&format.get("output_artifact_ref").equals(member.object().wire()),"Archive member object identity differs from actual format record");
            require(member.object().sizeBytes()<=maximum-sourceBytes,"Actual source objects already exceed archive output bound");sourceBytes+=member.object().sizeBytes();byte[] bytes=store.readVerified(member.object());
            Map<String,Object> observation=R8ObjectWriter.read(target,bytes,maximum,check),retained=store.readJson(ContentRef.read(format.get("validation_record_ref")));
            require(Arrays.equals(Json.canonicalBytes(observation,budget.cap("per_file_bytes")),Json.canonicalBytes(retained.get("actual_observation"),budget.cap("per_file_bytes"))),"Archive input object no longer agrees with independent object observation");
            nativeMembers.add(new R8NativeArchive.Member(member.id(),member.name(),bytes,R8NativeArchive.eligibleSymbols(target,bytes,check)));
        }
        R8NativeArchive.Written written=R8NativeArchive.write(target,nativeMembers,maximum,check);byte[] exact=written.bytes();store.requirePayloadCapacity(prefix+"-archive",MEDIA,exact.length);
        ContentRef archive=store.putBytes(prefix+"-archive",MEDIA,exact);byte[] actual=store.readVerified(archive);Map<String,Object> observation=R8NativeArchive.read(target,actual,maximum,check);
        byte[] expected=Json.canonicalBytes(written.expectedObservation(),budget.cap("per_file_bytes")),observed=Json.canonicalBytes(observation,budget.cap("per_file_bytes"));require(Arrays.equals(expected,observed),"Independent archive structure or symbol index differs from actual writer layout");
        ContentRef observationRef=evidence(store,budget,prefix+"-observation",Json.obj("archive_ref",archive.wire(),"target_profile",targetProfile,"expected_observation_sha256",Archive.sha256(expected),"actual_observation",observation,"structural_match",true));
        List<Map<String,Object>> memberRecords=new ArrayList<>(),indexRefs=new ArrayList<>(),maps=new ArrayList<>();Set<String> accounted=new LinkedHashSet<>();
        Map<String,List<String>> memberIndexIds=new LinkedHashMap<>();Map<Long,R8NativeArchive.MemberLocation> headerLocations=new LinkedHashMap<>();
        for(var location:written.members()){require(headerLocations.putIfAbsent(location.headerOffset(),location)==null,"Duplicate actual archive member header");memberIndexIds.put(location.id(),new ArrayList<>());}
        for(String kind:List.of("primary_index","secondary_index")){
            int ordinal=0;for(Object raw:Json.array(observation.get(kind))){
                check.check();Map<String,Object> row=Json.object(raw);long offset=((Number)row.get("member_header_offset")).longValue();int memberOrdinal=((Number)row.get("member_ordinal")).intValue();
                R8NativeArchive.MemberLocation location=headerLocations.get(offset);require(location!=null&&memberOrdinal>=0&&memberOrdinal<written.members().size()&&written.members().get(memberOrdinal).id().equals(location.id()),"Actual archive index record references no exact member header");
                String symbol=Json.text(row.get("symbol"));require(location.symbols().contains(symbol),"Actual archive index entry has no admitted native member symbol");
                String entryId="archive-index-"+Archive.sha256((kind+"\u0000"+ordinal+"\u0000"+location.id()+"\u0000"+symbol).getBytes(java.nio.charset.StandardCharsets.UTF_8));
                memberIndexIds.get(location.id()).add(entryId);indexRefs.add(Json.obj("id",entryId,"index_kind",kind,"record_ordinal",Integer.toString(ordinal++),"member_id",location.id(),"actual_native_index_record",row));
            }
        }
        for(R8NativeArchive.MemberLocation location:written.members()){
            check.check();Member source=memberIds.get(location.id());require(source!=null&&accounted.add(location.id()),"Unexpected actual archive member location");
            require(source.object().sizeBytes()==location.originalSize()&&source.object().sha256().equals(location.originalSha256()),"Archive member original object identity differs");
            byte[] payload=slice(actual,location.payloadOffset(),location.originalSize());require(Archive.sha256(payload).equals(location.originalSha256()),"Actual archive member does not contain exact original native object");
            byte[] stored=slice(actual,location.payloadOffset(),location.storedPayloadSize());require(Archive.sha256(stored).equals(location.storedSha256()),"Actual archive stored member hash differs");
            boolean mach=target==Target.T_MX||target==Target.T_MA;
            if(mach){require(location.storedPayloadSize()==location.originalSize()+location.padBytes()&&location.padBytes()>=0&&location.padBytes()<8,"Actual aligned Mach member padding differs");for(int i=payload.length;i<stored.length;i++)require(stored[i]==10,"Actual Mach archive inside-member padding differs");}
            else{require(location.storedPayloadSize()==location.originalSize()&&location.padBytes()==(location.originalSize()&1),"Actual conventional archive member extent/padding differs");if(location.padBytes()!=0){long end=location.payloadOffset()+location.storedPayloadSize();require(end<actual.length&&actual[Math.toIntExact(end)]==10,"Actual archive outside-member padding differs");}}
            List<String> entries=memberIndexIds.get(location.id());
            memberRecords.add(Json.obj("member_id",location.id(),"name",source.name(),"source_object_ref",source.object().wire(),"header_offset",Long.toString(location.headerOffset()),"name_prefix_bytes",Long.toString(location.namePrefixBytes()),"stored_payload_offset",Long.toString(location.payloadOffset()),"original_object_size",Long.toString(location.originalSize()),"stored_payload_size",Long.toString(location.storedPayloadSize()),"pad_bytes",Long.toString(location.padBytes()),"original_object_sha256",location.originalSha256(),"stored_payload_sha256",location.storedSha256(),"symbol_index_refs",entries));
            maps.add(Json.obj("member_id",location.id(),"source_map_ref",source.sourceMap().wire(),"member_payload_offset",Long.toString(location.payloadOffset()),"original_object_size",Long.toString(location.originalSize())));
        }
        require(new ArrayList<>(accounted).equals(new ArrayList<>(memberIds.keySet())),"Archive member order/population differs from frozen static link plan");
        ContentRef index=evidence(store,budget,prefix+"-index",Json.obj("archive_ref",archive.wire(),"independent_observation_ref",observationRef.wire(),"actual_symbol_index_entries",indexRefs));
        ContentRef orderRef=evidence(store,budget,prefix+"-member-order",Json.obj("static_link_plan_ref",staticLinkPlan.wire(),"members",order));
        ContentRef sourceMap=evidence(store,budget,prefix+"-source-map",Json.obj("archive_ref",archive.wire(),"actual_member_source_maps",maps));
        ContentRef manifest=store.putJson(prefix+"-manifest",R8ObjectWriter.SCHEMA,"ArchiveManifest",Json.obj("schema","AIC.ArchiveManifest/2","target_profile",targetProfile,"archive_format_profile",archiveProfile,"archive_ref",archive.wire(),"members",memberRecords,"index_record_ref",index.wire(),"member_order_ref",orderRef.wire(),"validation_record_ref",observationRef.wire(),"source_map_ref",sourceMap.wire()));
        ContentRef detail=evidence(store,budget,prefix+"-operation",Json.obj("kind","INTERNAL_ARCHIVE","actual_archive_ref",archive.wire(),"archive_manifest_ref",manifest.wire(),"actual_static_link_plan_ref",staticLinkPlan.wire(),"external_tool_invocation",R8EvidenceStore.na("Direct Java native archive writer"),"resource_ledger_ref",resource.wire(),"independent_observation_ref",observationRef.wire()));
        ContentRef build=R8BuildProvenance.retainStage(store,prefix+"-build-record",buildIdentity,operation,List.of(archive,manifest,index,orderRef,sourceMap,observationRef),detail);
        journal.bind(operation,R8StageJournal.Role.LINK_OUTPUT,"ACTUAL_EXE_STATIC_SHARED",archive,List.of(staticLinkPlan,manifest,index,observationRef),profiles);
        journal.bind(operation,R8StageJournal.Role.LINK_OUTPUT,"TOOL_STDOUT_STDERR_STATUS",detail,List.of(archive,manifest,staticLinkPlan),profiles);
        journal.bind(operation,R8StageJournal.Role.BUILD_RECORD,"ACTUAL_PROVENANCE",build,List.of(archive,manifest,detail,observationRef,buildIdentity),profiles);
        return new Result(archive,manifest,sourceMap,observationRef,build);
    }
}
