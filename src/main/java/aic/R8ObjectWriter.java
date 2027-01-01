package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Fixup;
import aic.R8ObjectModel.*;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Actual guarded OBJECT_WRITE stage and D14 format-specific immutable record handoff. */
final class R8ObjectWriter {
    static final String SCHEMA="DP14_FinalFormatRecords.r3.schema.json";
    private static final String RELOCATION_TABLE="DP13_FinalRelocationRegistry.jsonl";
    private static final String BYTE_MEDIA="application/octet-stream";

    record Material(ContentRef planRef,ContentRef permissions,ContentRef payload,long logicalSize,
                    List<R8DirectEncoder.Range> ranges,ContentRef sourceMap){
        Material{Objects.requireNonNull(planRef);Objects.requireNonNull(permissions);Objects.requireNonNull(sourceMap);ranges=List.copyOf(ranges);}
        boolean zeroFill(){return payload==null;}
    }
    record SymbolInput(Symbol symbol,ContentRef planRef,ContentRef sourceRef,Map<String,Object> abiProfile,
                       ContentRef dependency,ContentRef signature,boolean required){
        SymbolInput{Objects.requireNonNull(symbol);Objects.requireNonNull(planRef);Objects.requireNonNull(sourceRef);abiProfile=Map.copyOf(abiProfile);Objects.requireNonNull(dependency);Objects.requireNonNull(signature);}
    }
    record MetadataRelocation(Map<String,Object> intent,String form,ContentRef actualProducer){
        MetadataRelocation{intent=R8ObjectModel.freezeMap(intent);Objects.requireNonNull(form);Objects.requireNonNull(actualProducer);}
    }
    record Metadata(List<Material> sections,List<SymbolInput> symbols,List<MetadataRelocation> relocations,
                    Map<String,ContentRef> frameRecords,Map<String,ContentRef> frameParentRecords,ContentRef proof){
        Metadata{sections=List.copyOf(sections);symbols=List.copyOf(symbols);relocations=List.copyOf(relocations);frameRecords=Map.copyOf(frameRecords);frameParentRecords=Map.copyOf(frameParentRecords);Objects.requireNonNull(proof);}
    }
    record Inputs(List<SymbolInput> symbols,Map<String,R8FrameMetadata.LanguagePlan> nativeLanguagePlans,Map<String,Object> objectFormat,ContentRef objectFormatRef,
                  Map<String,Object> abiProfile,ContentRef abiProfileRef,ContentRef sdkProof,ContentRef bigObjProof,ContentRef atomProof){
        Inputs{symbols=List.copyOf(symbols);nativeLanguagePlans=Map.copyOf(nativeLanguagePlans);objectFormat=Map.copyOf(objectFormat);abiProfile=Map.copyOf(abiProfile);for(ContentRef ref:List.of(objectFormatRef,abiProfileRef,sdkProof,bigObjProof,atomProof))Objects.requireNonNull(ref);}
    }
    record Result(ContentRef objectRef,ContentRef formatRef,ContentRef sourceMap,ContentRef observation,ContentRef provenance,
                  ContentRef buildRecord,Plan plan){ }

    private final R8EvidenceStore store;
    private final R8StageJournal journal;
    private final R8StageJournal.Operation operation;
    private final R8Lowering.Result lowering;
    private final R8DirectEncoder.Result encoded;
    private final Inputs inputs;
    private final R8Budget.Profile budget;
    private final ContentRef resource,relocationTable,writerIdentity;
    private final List<ContentRef> profiles;
    private final String prefix;
    private final R8SymbolJson.Checkpoint checkpoint;
    private final Target target;
    private final Map<String,Object> targetProfile;
    private final Map<String,Material> material=new LinkedHashMap<>();
    private final Map<String,SymbolInput> symbolInputs=new LinkedHashMap<>();
    private final Map<String,Relocation> relocations=new LinkedHashMap<>();
    private Metadata metadata;
    private long ordinal;

    private R8ObjectWriter(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,R8Lowering.Result lowering,
                           R8DirectEncoder.Result encoded,Inputs inputs,R8Budget.Profile budget,ContentRef resource,ContentRef relocationTable,
                           ContentRef writerIdentity,List<ContentRef> profiles,String prefix,R8SymbolJson.Checkpoint checkpoint){
        this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);this.operation=Objects.requireNonNull(operation);
        this.lowering=Objects.requireNonNull(lowering);this.encoded=Objects.requireNonNull(encoded);this.inputs=Objects.requireNonNull(inputs);this.budget=Objects.requireNonNull(budget);
        this.resource=Objects.requireNonNull(resource);this.relocationTable=Objects.requireNonNull(relocationTable);this.writerIdentity=Objects.requireNonNull(writerIdentity);this.profiles=List.copyOf(profiles);this.prefix=Objects.requireNonNull(prefix);this.checkpoint=Objects.requireNonNull(checkpoint);
        target=lowering.legal().graph().target();targetProfile=lowering.machine().mir().targetProfile();
    }

    static Result build(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,R8Lowering.Result lowering,
                        R8DirectEncoder.Result encoded,Inputs inputs,R8Budget.Profile budget,ContentRef resource,ContentRef relocationTable,
                        ContentRef writerIdentity,List<ContentRef> profiles,String prefix,R8SymbolJson.Checkpoint checkpoint){
        return new R8ObjectWriter(store,journal,operation,lowering,encoded,inputs,budget,resource,relocationTable,writerIdentity,profiles,prefix,checkpoint).build();
    }

    private static AicException invalid(String detail){return new AicException("E_OBJECT",detail);}
    private static void require(boolean value,String detail){if(!value)throw invalid(detail);}
    private static void same(Object actual,Object expected,String detail){require(Objects.equals(actual,expected),detail);}
    private String id(String part){return prefix+"-"+part+"-"+ordinal++;}
    private String objectId(){return prefix+"-object";}
    private String sectionPayloadId(int index){return prefix+"-object-section-"+index;}
    private ContentRef evidence(String part,Object body){checkpoint.check();return store.putBytes(id(part),"application/json",Json.canonicalBytes(body,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),checkpoint::check));}
    private static Map<String,Object> groupWire(Group group){return group==null?R8EvidenceStore.na("No typed section association"):R8EvidenceStore.known(Json.obj("id",group.id(),"selection",group.selection(),"key_symbol_id",group.keySymbolId(),"parent_section_id",group.parentSectionId()));}
    static Group group(Object wire){
        Map<String,Object> value=Json.object(wire);if("NOT_APPLICABLE".equals(value.get("state")))return null;
        require("KNOWN".equals(value.get("state")),"Section association evidence is unavailable");Map<String,Object> g=Json.object(value.get("value"));
        return new Group(Json.text(g.get("id")),Json.text(g.get("selection")),(String)g.get("key_symbol_id"),(String)g.get("parent_section_id"));
    }

    /** Shared actual producer representation for the D14 SectionPlan fields. */
    static Map<String,Object> sectionPlan(String id,String name,String segment,String kind,long alignment,long initialSize,
                                          ContentRef permissions,ContentRef payload,Group group,Map<String,Object> nativeAttributes,
                                          List<String> entityOrder,String addressPolicy){
        Map<String,Object> payloadWire=payload==null?Json.obj("kind","ZERO_FILL","file_length_bytes","0"):
                Json.obj("kind","RAW_BYTES","content_ref",payload.wire(),"file_length_bytes",Long.toString(initialSize));
        return Json.obj("section_id",id,"format_name",Json.obj("name",name,"segment",segment),"section_kind",kind,"permissions",permissions.wire(),
                "alignment_bytes",Long.toString(alignment),"logical_size",Long.toString(initialSize),"file_bytes_or_zero_fill",payloadWire,
                "native_flags",nativeAttributes,"entity_order",entityOrder,"group_binding",groupWire(group),"object_address_policy",addressPolicy);
    }
    static Map<String,Object> permissions(Set<String> permissions){return Json.obj("permissions",permissions.stream().sorted().toList());}

    /** The exact actual SymbolPlan is retained by the symbol producer before the writer consumes it. */
    static Map<String,Object> symbolPlan(Symbol symbol,ContentRef sourceRef,Map<String,Object> abiProfile,
                                         ContentRef dependency,ContentRef signature,boolean required){
        Map<String,Object> definition=switch(symbol.definition()){
            case "SECTION"->Json.obj("kind","SECTION","section_id",symbol.sectionId());
            case "ABSOLUTE"->Json.obj("kind","ABSOLUTE","value",symbol.absoluteValue().toString());
            case "COMMON"->Json.obj("kind","COMMON");
            case "UNDEFINED"->Json.obj("kind","UNDEFINED");
            default->throw invalid("Unregistered actual symbol definition");
        };
        Map<String,Object> weak=symbol.weakFallbackSymbolId()==null?R8EvidenceStore.na("No weak external fallback"):R8EvidenceStore.known(Json.obj("fallback_symbol_id",symbol.weakFallbackSymbolId(),"search",symbol.weakSearch()));
        return Json.obj("symbol_id",symbol.id(),"name_bytes",HexFormat.of().formatHex(symbol.name().getBytes(StandardCharsets.UTF_8)),"binding",symbol.binding(),"visibility",symbol.visibility(),"kind",symbol.kind(),"definition_state",symbol.definition(),"section_id_or_absolute_or_undefined",definition,"section_offset",symbol.definition().equals("SECTION")?Long.toString(symbol.offset()):"0","size_bytes",Long.toString(symbol.size()),"alignment",Long.toString(symbol.alignment()),"ABI_linkage",Json.obj("abi_profile",abiProfile,"dependency_ref",dependency.wire(),"signature_ref",signature.wire(),"required",required,"attributes",symbol.attributes()),"weak_fallback_or_group",weak,"source_map",sourceRef.wire());
    }

    private void profile(Map<String,Object> profile,ContentRef ref){
        R8Schema.ofAsset("DP02_FinalRequestEnvelope.schema.json").validate("ProfileRef",profile);store.verifyPresent(ref);same(ref.sha256(),profile.get("sha256"),"Actual object observed profile digest differs");
    }
    private boolean actualProof(ContentRef proof,String kind){
        if(!proof.present())return false;
        Map<String,Object> actual=store.readJson(proof);same(actual.get("kind"),kind,"Unexpected actual object guard proof kind");same(actual.get("target_profile"),targetProfile,"Object guard proof refers to a different target");
        require("ADMITTED".equals(actual.get("status")),"Object guard proof does not admit the requested native format capability");
        ContentRef observation=ContentRef.read(actual.get("actual_observation_ref"));store.verifyPresent(observation);
        Map<String,Object> observed=store.readJson(observation);same(observed.get("target_profile"),targetProfile,"Actual native object guard observation refers to another target");
        switch(kind){
            case "SDK_IDENTITY"->{require(target==Target.T_MX||target==Target.T_MA,"macOS SDK proof applied to a different object profile");require("15.5".equals(observed.get("sdk_version"))&&"16.4".equals(observed.get("xcode_version")),"Actual adopted macOS SDK/toolchain version differs");store.verifyPresent(ContentRef.read(observed.get("sdk_identity_ref")));}
            case "BIGOBJ_NATIVE_ACCEPTANCE"->{require(target==Target.T_WX||target==Target.T_WA,"BigObj acceptance proof applied to a different object profile");require("BIGOBJ".equals(observed.get("object_kind"))&&"PASS".equals(observed.get("consumer_acceptance")),"Actual target BigObj acceptance was not observed");store.verifyPresent(ContentRef.read(observed.get("native_consumer_ref")));}
            case "MACH_SYMBOL_ATOM_PARTITION"->{require(target==Target.T_MX||target==Target.T_MA,"Mach atom proof applied to a different object profile");same(observed.get("mir_ref"),lowering.machine().mirRef().wire(),"Actual symbol atom partition belongs to another placed MIR");}
            default->throw invalid("Unknown actual format proof kind");
        }
        return true;
    }
    private long admit(){
        checkpoint.check();store.checkpointGuarded();require(operation.stage()==R8Product.Stage.OBJECT_WRITE&&journal.view(operation).status()==R8StageJournal.Status.RUNNING,"Actual running OBJECT_WRITE required");
        same(lowering.buildIdentity(),writerIdentity,"Actual compiler identity changed across object production");
        for(ContentRef ref:List.of(encoded.encoderRef(),encoded.manifestRef(),encoded.pcMapRef(),encoded.relocationsRef(),encoded.provenance(),encoded.buildRecord(),resource,relocationTable,writerIdentity))store.verifyPresent(ref);
        for(ContentRef ref:profiles)store.verifyPresent(ref);
        profile(inputs.objectFormat(),inputs.objectFormatRef());profile(inputs.abiProfile(),inputs.abiProfileRef());
        Map<String,Object> format=store.readJson(inputs.objectFormatRef());same(format.get("id"),inputs.objectFormat().get("id"),"Actual native object format profile ID differs");same(format.get("version"),inputs.objectFormat().get("version"),"Actual native object format profile version differs");same(format.get("family"),R8Product.current().target(target).objectFormat(),"Actual native object format family differs from adopted target");
        same(relocationTable.sha256(),Archive.sha256(R8Product.current().asset(RELOCATION_TABLE)),"Actual native relocation registry differs from adopted table");
        Map<String,Object> actual=store.readJson(encoded.manifestRef());R8Schema.ofAsset("DP13_FinalEncoderOutput.schema.json").validate("MachineByteSections",actual);
        same(actual.get("target_profile"),targetProfile,"Machine section manifest target differs");same(actual.get("mir_ref"),lowering.machine().mirRef().wire(),"Machine section manifest derives from another MIR");
        same(actual.get("byte_sections"),encoded.sections().stream().map(R8DirectEncoder.EncodedSection::wire).toList(),"Actual encoder section population differs from retained manifest");
        same(actual.get("unresolved_relocations"),lowering.machine().mir().relocationIntents(),"Encoder unresolved relocation intents differ from placed MIR");
        Map<String,Object> output=store.readJson(encoded.encoderRef());R8Schema.ofAsset(R8MachineIR.SCHEMA).validate("EncoderOutput",output);same(output.get("machine_bytes_ref"),encoded.manifestRef().wire(),"Actual EncoderOutput refers to different native bytes");
        return store.payloadCapacity(objectId(),BYTE_MEDIA);
    }

    private Section materialize(Material initial){
        checkpoint.check();Map<String,Object> plan=store.readJson(initial.planRef());store.verifyPresent(initial.permissions());store.verifyPresent(initial.sourceMap());
        String sectionId=Json.text(plan.get("section_id")),kind=Json.text(plan.get("section_kind"));Map<String,Object> name=Json.object(plan.get("format_name"));
        long alignment=R8Budget.unsigned(plan.get("alignment_bytes"));same(plan.get("permissions"),initial.permissions().wire(),"Actual section permissions plan differs");
        Set<String> permissions=new LinkedHashSet<>();for(Object value:Json.array(store.readJson(initial.permissions()).get("permissions")))require(permissions.add(Json.text(value)),"Duplicate section permission");
        Map<String,Object> attrs=new LinkedHashMap<>(Json.object(plan.get("native_flags")));attrs.put("ranges",initial.ranges().stream().map(R8DirectEncoder.Range::wire).toList());
        attrs.put("entity_order",plan.get("entity_order"));attrs.put("object_address_policy",plan.get("object_address_policy"));
        long end=0;for(var r:initial.ranges()){require(r.offset()==end&&r.length()<=initial.logicalSize()-end,"Object section source ranges do not cover exact logical extent");end+=r.length();}same(end,initial.logicalSize(),"Object section logical extent differs from actual source ranges");
        byte[] raw=initial.zeroFill()?null:store.readVerified(initial.payload());require(initial.logicalSize()>=0&&(raw==null||raw.length==initial.logicalSize()),"Actual encoded or metadata section payload length differs");
        require(material.putIfAbsent(sectionId,initial)==null,"Duplicate actual object section identity");
        return new Section(sectionId,Json.text(name.get("name")),(String)name.get("segment"),kind,alignment,initial.logicalSize(),raw,permissions,group(plan.get("group_binding")),attrs);
    }
    private List<Section> sections(){
        List<Section> result=new ArrayList<>();for(var section:encoded.sections()){
            var plan=section.plan();result.add(materialize(new Material(plan.planRef(),plan.permissions(),section.payload(),section.logicalSize(),section.ranges(),encoded.pcMapRef())));
        }
        for(Material section:metadata.sections()){
            Map<String,Object> plan=store.readJson(section.planRef());same(R8Budget.unsigned(plan.get("logical_size")),section.logicalSize(),"Actual native metadata section size differs from retained plan");
            Map<String,Object> payload=section.zeroFill()?Json.obj("kind","ZERO_FILL","file_length_bytes","0"):Json.obj("kind","RAW_BYTES","content_ref",section.payload().wire(),"file_length_bytes",Long.toString(section.logicalSize()));
            same(plan.get("file_bytes_or_zero_fill"),payload,"Actual native metadata payload differs from retained section plan");result.add(materialize(section));
        }return List.copyOf(result);
    }
    private List<Symbol> symbols(){
        List<SymbolInput> all=new ArrayList<>(inputs.symbols());all.addAll(metadata.symbols());List<Symbol> result=new ArrayList<>();
        for(SymbolInput input:all){
            checkpoint.check();Symbol symbol=input.symbol();store.verifyPresent(input.sourceRef());R8Schema.ofAsset("DP02_FinalRequestEnvelope.schema.json").validate("ProfileRef",input.abiProfile());
            if(symbol.definition().equals("UNDEFINED")){store.verifyPresent(input.dependency());store.verifyPresent(input.signature());}
            require(input.abiProfile().get("sha256").equals(inputs.abiProfileRef().sha256())||profiles.stream().anyMatch(p->p.present()&&p.sha256().equals(input.abiProfile().get("sha256"))),"Object symbol has no actual admitted ABI profile reference");
            same(store.readJson(input.planRef()),symbolPlan(symbol,input.sourceRef(),input.abiProfile(),input.dependency(),input.signature(),input.required()),"Actual native symbol plan source differs");
            require(symbolInputs.putIfAbsent(symbol.id(),input)==null,"Duplicate actual object symbol source");result.add(symbol);
        }
        for(var entry:lowering.frames().entrySet()){
            checkpoint.check();var frame=entry.getValue();var begin=lowering.machine().placement().labelSites().get(frame.request().beginLabel());var end=lowering.machine().placement().labelSites().get(frame.request().endLabel());
            require(begin!=null&&end!=null&&begin.sectionId().equals(end.sectionId())&&end.offset()>begin.offset(),"Actual function frame lacks contiguous native code extent");
            require(result.stream().anyMatch(s->s.kind().equals("FUNCTION")&&s.definition().equals("SECTION")&&entry.getKey().equals(s.attributes().get("function_id"))&&begin.sectionId().equals(s.sectionId())&&s.offset()==begin.offset()&&s.size()==end.offset()-begin.offset()),"Actual function symbol lacks exact code extent: "+entry.getKey());
        }
        return List.copyOf(result);
    }
    private static BigInteger mask(Map<String,Object> intent){
        BigInteger mask=BigInteger.ZERO;for(Object raw:Json.array(intent.get("bitfield"))){
            Map<String,Object> slice=Json.object(raw);int first=Math.addExact(Math.multiplyExact(Math.toIntExact(R8Budget.unsigned(slice.get("byte_offset"))),8),Math.toIntExact(R8Budget.unsigned(slice.get("bit_offset")))),width=Math.toIntExact(R8Budget.unsigned(slice.get("width")));
            require(first>=0&&width>0&&first<=128-width,"Relocation destination slice outside bounded patch container");BigInteger part=BigInteger.ONE.shiftLeft(width).subtract(BigInteger.ONE).shiftLeft(first);require(mask.and(part).signum()==0,"Relocation has overlapping destination slices");mask=mask.or(part);
        }return mask;
    }
    private static String option(Object raw){Map<String,Object> value=Json.object(raw);if("KNOWN".equals(value.get("state")))return Json.text(value.get("value"));require("NOT_APPLICABLE".equals(value.get("state")),"Actual relocation group is unknown");return null;}
    private Relocation relocation(Map<String,Object> intent,String form,Map<String,Map<String,Object>> registry,Map<String,Integer> pairOrder,boolean metadata){
        R8Schema.ofAsset(R8MachineIR.SCHEMA).validate("RelocationIntent",intent);String id=Json.text(intent.get("id")),kind=Json.text(intent.get("kind")),pair=option(intent.get("pair_group"));Map<String,Object> row=registry.get(kind);
        require(row!=null,"Unadmitted native relocation kind: "+kind);List<Object> binding=Json.array(row.get(metadata?"metadata_producer_binding":"form_operand_binding"));
        require(!binding.isEmpty()&&(metadata||binding.contains(form)),"Actual native relocation form/metadata producer differs from registry");
        int order=pair==null?0:pairOrder.merge(pair,1,Integer::sum)-1;
        Relocation r=new Relocation(id,Json.text(intent.get("section_id")),R8Budget.unsigned(intent.get("offset")),kind,Json.text(intent.get("target_symbol_id")),new BigInteger(Json.text(intent.get("addend"))),Math.toIntExact(R8Budget.unsigned(intent.get("width"))),mask(intent),Json.text(Json.object(intent.get("pc_anchor")).get("kind")),pair,order,form,row,intent);
        require(relocations.putIfAbsent(id,r)==null,"Duplicate actual object relocation identity");return r;
    }
    private List<Relocation> relocationPlans(){
        Map<String,Map<String,Object>> registry=new LinkedHashMap<>();for(var row:R8Product.current().linesAsset(RELOCATION_TABLE))if(target.id.equals(row.get("target")))require(registry.putIfAbsent(Json.text(row.get("name")),row)==null,"Duplicate adopted target relocation registry identity");
        Map<String,Fixup> origins=new LinkedHashMap<>();for(Fixup fix:lowering.machine().mir().symbolicFixups())origins.put(fix.id(),fix);
        List<Relocation> plans=new ArrayList<>();Map<String,Integer> pairOrder=new LinkedHashMap<>();
        for(var intent:lowering.machine().mir().relocationIntents()){
            checkpoint.check();Fixup origin=origins.get(Json.text(intent.get("id")));require(origin!=null,"Unresolved relocation has no actual MIR origin");boolean data="DATA".equals(origin.origin().get("kind"));
            plans.add(relocation(intent,Json.text(origin.origin().get(data?"field_role":"opcode_id")),registry,pairOrder,data));
        }
        Set<String> metadataSectionIds=new LinkedHashSet<>();for(Material section:metadata.sections())metadataSectionIds.add(Json.text(store.readJson(section.planRef()).get("section_id")));
        for(MetadataRelocation extra:metadata.relocations()){
            checkpoint.check();store.verifyPresent(extra.actualProducer());require(metadataSectionIds.contains(extra.intent().get("section_id")),"Metadata relocation does not target an actual produced metadata section");
            plans.add(relocation(extra.intent(),extra.form(),registry,pairOrder,true));
        }
        return List.copyOf(plans);
    }
    private static Written write(Plan plan,R8SymbolJson.Checkpoint check){return switch(plan.target()){
        case T_LX,T_LA,T_LR->R8Elf64Object.write(plan,check);case T_WX,T_WA->R8CoffObject.write(plan,check);case T_MX,T_MA->R8MachO64Object.write(plan,check);};}
    static Map<String,Object> read(Target target,byte[] bytes,long maximum,R8SymbolJson.Checkpoint check){return switch(target){
        case T_LX,T_LA,T_LR->R8Elf64Object.read(target,bytes,maximum,check);case T_WX,T_WA->R8CoffObject.read(target,bytes,maximum,check);case T_MX,T_MA->R8MachO64Object.read(target,bytes,maximum,check);};}

    private static Map<String,Object> range(Range value,String reason){return value==null?Json.obj("state","NOT_APPLICABLE","reason",reason):Json.obj("state","KNOWN","range",value.wire());}
    private static List<Map<String,Object>> indices(Map<String,Integer> values){return values.entrySet().stream().map(e->Json.obj("id",e.getKey(),"index",Integer.toUnsignedString(e.getValue()))).toList();}
    private static String decimal(Object value){try{return new BigInteger(Objects.requireNonNull(value).toString()).toString();}catch(RuntimeException ex){throw invalid("Native record has invalid integer field");}}
    private static Map<String,Object> definition(SymbolInput input){Symbol symbol=input.symbol();return switch(symbol.definition()){
        case "SECTION"->Json.obj("kind","DEFINED","section_id",symbol.sectionId(),"offset",Long.toString(symbol.offset()),"size",Long.toString(symbol.size()),"alignment",Long.toString(symbol.alignment()));
        case "ABSOLUTE"->Json.obj("kind","ABSOLUTE","value",symbol.absoluteValue().toString(),"size",Long.toString(symbol.size()));
        case "COMMON"->Json.obj("kind","COMMON","size",Long.toString(symbol.size()),"alignment",Long.toString(symbol.alignment()));
        case "UNDEFINED"->Json.obj("kind","UNDEFINED","dependency_ref",input.dependency().wire(),"signature_ref",input.signature().wire(),"required",input.required());
        default->throw invalid("Unexpected symbol definition");};}
    private List<Map<String,Object>> symbolRecords(){
        List<Map<String,Object>> records=new ArrayList<>();for(SymbolInput input:symbolInputs.values()){
            Symbol s=input.symbol();records.add(Json.obj("id",s.id(),"name",s.name(),"binding",s.binding(),"visibility",s.visibility(),"type",s.kind(),"abi_profile",input.abiProfile(),"definition",definition(input),"source_ref",input.sourceRef().wire()));
        }return records;
    }
    private byte[] sectionBytes(byte[] object,Range range){require(range!=null&&range.end()<=object.length,"Actual materialized object range exceeds retained bytes");return Arrays.copyOfRange(object,Math.toIntExact(range.offset()),Math.toIntExact(range.end()));}
    private ContentRef retainedSection(int index,Section section,Written writer,byte[] object){
        Material source=material.get(section.id());Range file=writer.fileRanges().get(section.id());
        if(section.zeroFill()){require(file==null,"Zero-fill section unexpectedly has file bytes");return null;}
        require(file!=null&&file.size()==section.logicalSize(),"Object file range differs from actual logical/materialized extent");byte[] before=section.raw(),after=sectionBytes(object,file);
        Map<Integer,Integer> permitted=new LinkedHashMap<>();boolean elf=target==Target.T_LX||target==Target.T_LA||target==Target.T_LR;
        if(!elf)for(Relocation relocation:relocations.values())if(relocation.sectionId().equals(section.id())){
            BigInteger mask=relocation.mask();for(int i=0;i<relocation.patchSpan();i++)permitted.merge(Math.toIntExact(relocation.offset())+i,mask.shiftRight(i*8).byteValue()&255,(a,b)->a|b);
        }
        for(int i=0;i<before.length;i++){
            if((i&0xffff)==0)checkpoint.check();int changed=(before[i]^after[i])&255;require((changed&~permitted.getOrDefault(i,0))==0,"Native writer changed bytes outside exact implicit relocation field");
        }
        if(Arrays.equals(before,after))return source.payload();
        store.requirePayloadCapacity(sectionPayloadId(index),BYTE_MEDIA,after.length);return store.putBytes(sectionPayloadId(index),BYTE_MEDIA,after);
    }
    private List<Map<String,Object>> sectionRecords(Plan plan,Written writer,byte[] object,ContentRef observation){
        List<Map<String,Object>> records=new ArrayList<>();int index=0;
        for(Section section:plan.sections()){
            checkpoint.check();Material src=material.get(section.id());ContentRef payload=retainedSection(index++,section,writer,object);
            Integer nativeIndex=writer.sectionIndices().get(section.id());require(nativeIndex!=null,"Actual section lacks native index");
            ContentRef flags=evidence("format-flags",Json.obj("section_id",section.id(),"native_section_index",Integer.toString(nativeIndex),"section_plan_ref",src.planRef().wire(),"independent_observation_ref",observation.wire(),"semantic_kind",section.kind(),"format_name",section.name(),"segment",section.segment()));
            Map<String,Object> wirePayload=payload==null?Json.obj("kind","ZERO_FILL","file_length_bytes","0"):Json.obj("kind","RAW_BYTES","content_ref",payload.wire(),"file_length_bytes",Long.toString(payload.sizeBytes()));
            records.add(Json.obj("id",section.id(),"kind",section.kind(),"permissions_ref",src.permissions().wire(),"format_flags_ref",flags.wire(),"alignment_bytes",Long.toString(section.alignment()),"logical_size_bytes",Long.toString(section.logicalSize()),"payload",wirePayload,"relocation_ids",plan.relocations().stream().filter(r->r.sectionId().equals(section.id())).map(Relocation::id).toList(),"symbol_ids",plan.symbols().stream().filter(s->section.id().equals(s.sectionId())).map(Symbol::id).toList(),"source_map_ref",src.sourceMap().wire(),"file_range",range(writer.fileRanges().get(section.id()),"Logical zero-fill has no file payload"),"virtual_range",range(writer.virtualRanges().get(section.id()),"No assigned object virtual coordinates")));
        }return records;
    }
    private List<Map<String,Object>> nativeRecords(Written writer,byte[] object){
        List<Map<String,Object>> result=new ArrayList<>();Set<String> seen=new HashSet<>();Map<String,ContentRef> pairProofs=new LinkedHashMap<>();Map<String,byte[]> originalSections=new LinkedHashMap<>();boolean elf=target==Target.T_LX||target==Target.T_LA||target==Target.T_LR;
        for(Map<String,Object> item:writer.nativeRelocations()){
            checkpoint.check();String intentId=Json.text(item.get("intent_id"));Relocation relocation=relocations.get(intentId);require(relocation!=null&&seen.add(intentId),"Actual native relocation records have missing or repeated original intent identity");
            ContentRef pair=relocation.pairGroup()==null?ContentRef.notCreated("No typed relocation pair"):
                    pairProofs.computeIfAbsent(relocation.pairGroup(),g->evidence("pair-plan",Json.obj("group_id",g,"actual_intents",relocations.values().stream().filter(r->g.equals(r.pairGroup())).map(Relocation::intent).toList(),"actual_native_records",writer.nativeRelocations().stream().filter(r->{Relocation x=relocations.get(r.get("intent_id"));return x!=null&&g.equals(x.pairGroup());}).toList())));
            Material source=material.get(relocation.sectionId());Range file=writer.fileRanges().get(relocation.sectionId());require(file!=null,"Native relocation source lacks materialized section payload");
            int start=Math.toIntExact(relocation.offset()),span=relocation.patchSpan();byte[] original=originalSections.computeIfAbsent(relocation.sectionId(),unused->store.readVerified(source.payload()));require(start<=original.length-span,"Actual native patch field outside original source");
            int fileOffset=Math.toIntExact(Math.addExact(file.offset(),start));require(fileOffset<=object.length-span,"Actual native patch field outside object bytes");
            byte[] before=Arrays.copyOfRange(original,start,start+span),after=Arrays.copyOfRange(object,fileOffset,fileOffset+span);
            ContentRef implicit=elf?null:evidence("relocation-field",Json.obj("intent",relocation.intent(),"actual_native_emission",item,"source_payload_ref",source.payload().wire(),"patch_mask_hex",relocation.mask().toString(16),"original_slice_sha256",Archive.sha256(before),"retained_slice_sha256",Archive.sha256(after),"original_bytes_hex",HexFormat.of().formatHex(before),"retained_bytes_hex",HexFormat.of().formatHex(after)));
            List<Object> records=Json.array(item.get("records"));require(!records.isEmpty(),"Actual emitted relocation population is empty");
            for(Object raw:records){Map<String,Object> nativeRow=Json.object(raw);String sectionId=Json.text(nativeRow.get("section_id"));same(sectionId,relocation.sectionId(),"Native relocation record belongs to another source section");
                Map<String,Object> common=Json.obj("intent_id",intentId,"section_id",sectionId,"record_offset",decimal(nativeRow.get("record_offset")));
                switch(target){
                    case T_LX,T_LA,T_LR->{common.put("kind","ELF64_RELA");for(String key:List.of("r_offset","symbol_index","r_type","r_addend"))common.put(key,decimal(nativeRow.get(key)));common.put("pair_plan_ref",pair.wire());}
                    case T_WX,T_WA->{common.put("kind","COFF");for(String key:List.of("VirtualAddress","SymbolTableIndex","Type"))common.put(key,decimal(nativeRow.get(key)));common.put("implicit_field_ref",implicit.wire());}
                    case T_MX,T_MA->{common.put("kind","MACHO64");for(String key:List.of("r_address","r_symbolnum","r_length","r_type"))common.put(key,decimal(nativeRow.get(key)));for(String key:List.of("r_pcrel","r_extern","symbolnum_kind"))common.put(key,nativeRow.get(key));common.put("pair_plan_ref",pair.wire());common.put("implicit_field_ref",implicit.wire());}
                }result.add(common);
            }
        }
        same(seen,relocations.keySet(),"Actual native relocation records omit a required typed intent");return result;
    }

    private Result build(){
        long maximum=admit();boolean sdk=actualProof(inputs.sdkProof(),"SDK_IDENTITY"),bigObj=actualProof(inputs.bigObjProof(),"BIGOBJ_NATIVE_ACCEPTANCE"),atoms=actualProof(inputs.atomProof(),"MACH_SYMBOL_ATOM_PARTITION");
        if((target==Target.T_MX||target==Target.T_MA)&&!sdk)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual adopted macOS SDK identity unavailable before object construction");
        metadata=R8NativeObjectMetadata.build(store,lowering,encoded,budget,inputs.symbols(),inputs.nativeLanguagePlans(),inputs.abiProfile(),prefix+"-native-metadata",checkpoint);
        store.verifyPresent(metadata.proof());same(metadata.frameRecords().keySet(),lowering.frames().keySet(),"Native metadata does not account for every actual physical function frame");same(metadata.frameParentRecords().keySet(),metadata.frameRecords().keySet(),"Native frame parent evidence population differs");for(ContentRef proof:metadata.frameRecords().values())store.verifyPresent(proof);
        List<Section> sections=sections();List<Symbol> symbols=symbols();List<Relocation> plans=relocationPlans();
        Plan plan=new Plan(target,targetProfile,sections,symbols,plans,maximum,sdk,atoms,bigObj);Written written=write(plan,checkpoint);byte[] object=written.bytes();
        store.requirePayloadCapacity(objectId(),BYTE_MEDIA,object.length);ContentRef objectRef=store.putBytes(objectId(),BYTE_MEDIA,object);byte[] actual=store.readVerified(objectRef);
        Map<String,Object> observed=read(target,actual,maximum,checkpoint);
        byte[] expectedBytes=Json.canonicalBytes(written.expectedObservation(),budget.cap("per_file_bytes")),observedBytes=Json.canonicalBytes(observed,budget.cap("per_file_bytes"));
        require(Arrays.equals(expectedBytes,observedBytes),"Independent object reader observation differs from exact immutable writer plan");
        same(written.sectionIndices().keySet(),material.keySet(),"Actual native section-index population differs");require(written.symbolIndices().keySet().containsAll(symbolInputs.keySet()),"Actual native symbols omit a typed symbol");
        for(String id:written.symbolIndices().keySet())require(symbolInputs.containsKey(id)||material.containsKey(id),"Unowned native symbol index identity");
        Map<String,Integer> typedSymbolIndices=new LinkedHashMap<>();for(String id:symbolInputs.keySet())typedSymbolIndices.put(id,written.symbolIndices().get(id));
        ContentRef observation=evidence("independent-object-read",Json.obj("object_ref",objectRef.wire(),"target_profile",targetProfile,
                "target_artifact_profile",R8NativeLinkCommand.artifactProfile(target,R8Product.ArtifactKind.OBJECT),
                "expected_observation_sha256",Archive.sha256(expectedBytes),"actual_observation",observed,"structural_match",true));
        List<Map<String,Object>> sectionRecords=sectionRecords(plan,written,actual,observation),nativeRecords=nativeRecords(written,actual);
        ContentRef layout=evidence("object-layout",Json.obj("object_ref",objectRef.wire(),"machine_byte_sections_ref",encoded.manifestRef().wire(),"ordered_section_plan_refs",material.values().stream().map(m->m.planRef().wire()).toList(),"section_indices",indices(written.sectionIndices()),"symbol_indices",indices(written.symbolIndices()),"native_relocation_population",written.nativeRelocations(),"computed_file_size",Long.toString(actual.length),"actual_observation_ref",observation.wire()));
        ContentRef metadataRef=evidence("object-metadata",Json.obj("actual_metadata_producer_ref",metadata.proof().wire(),"frame_records",lowering.machine().mir().functions().stream().map(fn->Json.obj("function_id",fn.id(),"frame_record_ref",metadata.frameRecords().get(fn.id()).wire(),"frame_parent_record_ref",metadata.frameParentRecords().get(fn.id()).wire())).toList(),"sdk_identity_proof",inputs.sdkProof().wire(),"bigobj_proof",inputs.bigObjProof().wire(),"symbol_atom_proof",inputs.atomProof().wire(),"observation_ref",observation.wire()));
        ContentRef format=store.putJson(id("format-record"),SCHEMA,"FormatRecord",Json.obj("schema","AIC.FormatRecord/3","target_profile",targetProfile,"format_profile",inputs.objectFormat(),"output_artifact_ref",objectRef.wire(),"machine_byte_sections_ref",encoded.manifestRef().wire(),"sections",sectionRecords,"symbols",symbolRecords(),"section_indices",indices(written.sectionIndices()),"symbol_indices",indices(typedSymbolIndices),"relocations",nativeRecords,"metadata_ref",metadataRef.wire(),"layout_ref",layout.wire(),"computed_file_size",Long.toString(actual.length),"validation_record_ref",observation.wire()));
        ContentRef source=evidence("object-source-map",Json.obj("object_ref",objectRef.wire(),"format_record_ref",format.wire(),"actual_pc_map_ref",encoded.pcMapRef().wire(),"section_indices",indices(written.sectionIndices()),"section_records",sectionRecords,"symbol_indices",indices(written.symbolIndices())));
        ContentRef provenance=evidence("object-provenance",Json.obj("actual_build_identity_ref",writerIdentity.wire(),"actual_encoder_output",encoded.encoderRef().wire(),"object_ref",objectRef.wire(),"format_record_ref",format.wire(),"metadata_ref",metadataRef.wire(),"validation_record_ref",observation.wire(),"source_map_ref",source.wire(),"resource_ledger_ref",resource.wire()));
        journal.bind(operation,R8StageJournal.Role.OBJECT,"ACTUAL_OBJECT_BYTES",objectRef,List.of(encoded.manifestRef(),encoded.relocationsRef(),layout),profiles);
        journal.bind(operation,R8StageJournal.Role.RELOCATION,"OBJECT_RECORDS",format,List.of(objectRef,encoded.manifestRef(),relocationTable,layout,metadataRef,observation),profiles);
        journal.bind(operation,R8StageJournal.Role.SOURCE_MAP,"OBJECT_MAP",source,List.of(objectRef,format,encoded.pcMapRef()),profiles);
        List<ContentRef> buildOutputs=new ArrayList<>(List.of(objectRef,format,source,observation,metadataRef,layout));int frameIndex=0;
        for(var fn:lowering.machine().mir().functions()){
            ContentRef record=metadata.frameRecords().get(fn.id()),parentRecord=metadata.frameParentRecords().get(fn.id());Map<String,Object> evidence=store.readJson(parentRecord);same(evidence.get("frame_record_ref"),record.wire(),"Actual frame record parent evidence refers to another frame");
            LinkedHashSet<ContentRef> parents=new LinkedHashSet<>();for(Object raw:Json.array(evidence.get("actual_parent_refs")))parents.add(ContentRef.read(raw));parents.add(objectRef);parents.add(observation);
            R8AbiEvidence.verifyEvidenceParents("FrameRecord",store.readJson(record),List.copyOf(parents));journal.bind(operation,R8StageJournal.Role.RUNTIME,"FRAME_RECORD/"+frameIndex++,record,List.copyOf(parents),profiles);buildOutputs.add(record);
        }
        ContentRef buildRecord=R8BuildProvenance.retainStage(store,id("build-record"),writerIdentity,operation,buildOutputs,provenance);
        journal.bind(operation,R8StageJournal.Role.BUILD_RECORD,"ACTUAL_PROVENANCE",buildRecord,List.of(objectRef,format,source,observation,provenance,writerIdentity,encoded.buildRecord()),profiles);
        return new Result(objectRef,format,source,observation,provenance,buildRecord,plan);
    }
}
