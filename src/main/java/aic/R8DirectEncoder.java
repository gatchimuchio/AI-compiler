package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.*;
import aic.R8Product.Target;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** D13 direct encoding of the actual immutable, placed machine program. */
final class R8DirectEncoder {
    private static final String SCHEMA="DP13_FinalEncoderOutput.schema.json";
    private static final String FORM_TABLE="DP13_FinalFormRegistry.jsonl";
    private static final String RELOCATION_TABLE="DP13_FinalRelocationRegistry.jsonl";
    private static final String BYTE_MEDIA="application/octet-stream";

    record Range(String kind,long offset,long length,List<String> sourceIds){
        Range{
            require(Set.of("INSTRUCTION_BYTES","LITERAL_DATA","OTHER_DATA","PADDING").contains(kind),"Unknown materialized section range kind");
            require(offset>=0&&length>0,"Invalid materialized section range");
            sourceIds=List.copyOf(sourceIds);
        }
        Map<String,Object> wire(){return Json.obj("kind",kind,"offset",Long.toString(offset),"length",Long.toString(length),"source_ids",sourceIds);}
    }

    /** The upstream section producer provides its actual initial data and source ranges. */
    record SectionInput(ContentRef planRef,String id,String kind,long alignment,long initialSize,
                        ContentRef permissions,ContentRef initialPayload,boolean zeroFill,List<Range> initialRanges){
        SectionInput{
            Objects.requireNonNull(planRef);Objects.requireNonNull(permissions);
            require(id!=null&&!id.isBlank()&&kind!=null&&!kind.isBlank(),"Missing section identity or kind");
            require(alignment>0&&(alignment&(alignment-1))==0&&initialSize>=0,"Invalid initial section size or alignment");
            require(zeroFill?initialPayload==null:initialPayload!=null,"Section initial payload disposition differs");
            initialRanges=List.copyOf(initialRanges);
        }
        Map<String,Object> initialPayloadWire(){return zeroFill?Json.obj("kind","ZERO_FILL","file_length_bytes","0"):
                Json.obj("kind","RAW_BYTES","content_ref",initialPayload.wire(),"file_length_bytes",Long.toString(initialSize));}
    }

    record EncodedSection(SectionInput plan,long logicalSize,ContentRef payload,List<Range> ranges){
        EncodedSection{ranges=List.copyOf(ranges);}
        Map<String,Object> wire(){return Json.obj("id",plan.id(),"kind",plan.kind(),"alignment_bytes",Long.toString(plan.alignment()),
                "logical_size_bytes",Long.toString(logicalSize),"permissions_ref",plan.permissions().wire(),
                "payload",plan.zeroFill()?Json.obj("kind","ZERO_FILL","file_length_bytes","0"):
                        Json.obj("kind","RAW_BYTES","content_ref",payload.wire(),"file_length_bytes",Long.toString(logicalSize)),
                "ranges",ranges.stream().map(Range::wire).toList());}
    }

    record Result(ContentRef encoderRef,ContentRef manifestRef,ContentRef relocationsRef,ContentRef pcMapRef,
                  ContentRef provenance,ContentRef buildRecord,List<EncodedSection> sections){Result{sections=List.copyOf(sections);}}

    private record Occurrence(Instruction instruction,R8BranchPlacement.Site site){ }
    private record Slice(byte[] pristine,byte[] actual,BigInteger localMask){ }

    private final R8EvidenceStore store;
    private final R8StageJournal journal;
    private final R8StageJournal.Operation operation;
    private final R8Lowering.Result lowering;
    private final R8Budget.Profile budget;
    private final ContentRef encodingTable,relocationTable,encoderBuild,resource;
    private final List<ContentRef> profiles;
    private final List<SectionInput> inputs;
    private final R8SymbolJson.Checkpoint checkpoint;
    private final String prefix;
    private final Target target;
    private final R8MachineIR.Module mir;
    private final R8BranchPlacement.Result placement;
    private final Map<String,List<Occurrence>> bySection=new LinkedHashMap<>();
    private final Map<String,Occurrence> instructions=new LinkedHashMap<>();
    private final Map<String,Slice> localSlices=new LinkedHashMap<>();
    private final List<Map<String,Object>> slices=new ArrayList<>(),map=new ArrayList<>();
    private final Map<String,Map<String,Object>> featureRequirements=new LinkedHashMap<>();
    private R8EncoderFixups.Plan fixups;
    private ContentRef layoutRecord;
    private long ordinal;

    private R8DirectEncoder(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,
                            R8Lowering.Result lowering,R8Budget.Profile budget,
                            ContentRef encodingTable,ContentRef relocationTable,ContentRef encoderBuild,ContentRef resource,
                            List<ContentRef> profiles,String prefix,R8SymbolJson.Checkpoint checkpoint){
        this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);this.operation=Objects.requireNonNull(operation);
        this.lowering=Objects.requireNonNull(lowering);this.budget=Objects.requireNonNull(budget);this.inputs=lowering.sections().inputPlans();
        this.encodingTable=Objects.requireNonNull(encodingTable);this.relocationTable=Objects.requireNonNull(relocationTable);
        this.encoderBuild=Objects.requireNonNull(encoderBuild);this.resource=Objects.requireNonNull(resource);this.profiles=List.copyOf(profiles);
        this.prefix=Objects.requireNonNull(prefix);this.checkpoint=Objects.requireNonNull(checkpoint);
        target=lowering.legal().graph().target();mir=lowering.machine().mir();placement=lowering.machine().placement();
    }

    static Result build(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,R8Lowering.Result lowering,
                        R8Budget.Profile budget,ContentRef encodingTable,ContentRef relocationTable,
                        ContentRef encoderBuild,ContentRef resource,List<ContentRef> profiles,String prefix,R8SymbolJson.Checkpoint checkpoint){
        return new R8DirectEncoder(store,journal,operation,lowering,budget,encodingTable,relocationTable,encoderBuild,resource,profiles,prefix,checkpoint).build();
    }

    private static AicException invalid(String message){return new AicException("E_ENCODE",message);}
    private static void require(boolean condition,String message){if(!condition)throw invalid(message);}
    private static void requireRelocation(boolean condition,String message){if(!condition)throw new AicException("E_RELOCATION",message);}
    private static void same(Object actual,Object expected,String message){require(Objects.equals(actual,expected),message);}
    private String id(String part){return prefix+"-"+part+"-"+ordinal++;}
    private String sectionPayloadId(int index){return prefix+"-section-"+index;}
    private ContentRef evidence(String part,Object payload){
        checkpoint.check();return store.putBytes(id(part),"application/json",Json.canonicalBytes(payload,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),checkpoint::check));
    }
    private void exactAsset(ContentRef ref,String asset){
        store.verifyPresent(ref);
        require(ref.sha256().equals(Archive.sha256(R8Product.current().asset(asset))),"Actual retained encoding asset differs: "+asset);
    }

    private void admit(){
        checkpoint.check();store.checkpointGuarded();
        require(operation.stage()==R8Product.Stage.ENCODE&&journal.view(operation).status()==R8StageJournal.Status.RUNNING,"Actual running ENCODE stage required");
        require(mir.stage().equals("PLACED_READY"),"Only immutable PLACED_READY machine IR may be encoded");
        same(mir.functions(),placement.functions(),"Placed functions differ from actual final MIR");
        same(mir.relocationIntents(),placement.relocationIntents(),"Placed relocation intents differ from actual final MIR");
        same(mir.sections(),lowering.sections().sections(),"Actual lowering section population differs");
        same(mir.targetProfile(),lowering.legal().target(),"Actual target profile changed after lowering");
        same(mir.semanticProfile(),lowering.legal().semantic(),"Actual semantic profile changed after lowering");
        same(encoderBuild,lowering.buildIdentity(),"Actual compiler build identity changed between lowering and encoding");
        same(mir.targetProfile().get("id"),target.id,"Actual selected target identity differs");
        same(mir.targetProfile().get("version"),R8Product.current().target(target).version(),"Actual target version differs");
        require(profiles.stream().anyMatch(ref->ref.present()&&ref.sha256().equals(mir.targetProfile().get("sha256"))),"Actual admitted target profile reference absent");
        require(profiles.stream().anyMatch(ref->ref.present()&&ref.sha256().equals(mir.semanticProfile().get("sha256"))),"Actual admitted semantic profile reference absent");
        for(ContentRef ref:profiles)store.verifyPresent(ref);
        for(ContentRef ref:List.of(encoderBuild,resource,lowering.provenance(),lowering.machine().mirRef(),lowering.machine().branchPlan(),lowering.machine().frameEvidence(),lowering.machine().sourceMap(),lowering.machine().chargeMap(),mir.sourceRef(),mir.sourceMap()))store.verifyPresent(ref);
        for(ContentRef ref:mir.passRecords())store.verifyPresent(ref);
        for(ContentRef ref:lowering.machine().allocationPlans())store.verifyPresent(ref);
        same(store.readJson(lowering.machine().mirRef()),mir.wire(),"Retained final MIR bytes differ from actual producer");
        exactAsset(encodingTable,FORM_TABLE);exactAsset(relocationTable,RELOCATION_TABLE);
        validateLayoutRecord();
        populateSectionInputs();
        populateInstructions();
        validateMaterializedDataLabels();
        fixups=R8EncoderFixups.analyze(target,mir,placement,checkpoint);
        same(fixups.instructions().keySet(),instructions.keySet(),"Actual encode fixup inputs do not cover placed instructions");
    }

    private void validateLayoutRecord(){
        Map<String,Object> branch=store.readJson(lowering.machine().branchPlan());
        same(branch.get("target_profile"),mir.targetProfile(),"Retained branch layout target differs");
        layoutRecord=ContentRef.read(branch.get("section_layout_ref"));Map<String,Object> actual=store.readJson(layoutRecord);
        same(actual.get("actual_placed_mir"),branch.get("placed_mir_ref"),"Layout record actual placed MIR identity differs");
        Map<String,Object> sizes=new LinkedHashMap<>();placement.sectionBytes().forEach((key,value)->sizes.put(key,Long.toString(value)));
        same(actual.get("section_sizes"),sizes,"Retained placed section extents differ");
        List<Map<String,Object>> sites=new ArrayList<>(),labels=new ArrayList<>(),dataLabels=new ArrayList<>();
        placement.instructionSites().forEach((id,site)->sites.add(Json.obj("instruction_id",id,"section_id",site.sectionId(),"offset",Long.toString(site.offset()),"byte_length",Integer.toString(site.length()))));
        placement.labelSites().forEach((id,site)->labels.add(Json.obj("label_id",id,"section_id",site.sectionId(),"offset",Long.toString(site.offset()),"block_id",site.blockId())));
        placement.dataLabels().forEach((id,label)->{var field=placement.dataFields().get(label.dataFieldId());dataLabels.add(Json.obj("label_id",id,"section_id",label.sectionId(),"offset",Long.toString(label.offset()),"data_field_id",label.dataFieldId(),"field_width_bits",Integer.toString(field.widthBits()),"field_alignment_bytes",Integer.toString(field.alignmentBytes()),"field_signedness",field.signedness()));});
        same(actual.get("instruction_sites"),sites,"Retained instruction sites differ");same(actual.get("label_sites"),labels,"Retained label sites differ");same(actual.get("data_labels"),dataLabels,"Retained actual typed data labels differ");
        same(actual.get("actual_unresolved_relocations"),placement.relocationIntents(),"Retained layout relocation intents differ");
        ContentRef local=ContentRef.read(actual.get("local_bindings_ref"));Map<String,Object> bindings=store.readJson(local);same(bindings.get("actual_placed_mir"),branch.get("placed_mir_ref"),"Local binding record refers to different placement");
        List<Map<String,Object>> expected=new ArrayList<>();for(var binding:placement.localBindings())expected.add(Json.obj("instruction_id",binding.instructionId(),"selected_variant_id",binding.selectedFormId(),"target_label_id",binding.targetLabelId(),"section_id",binding.sectionId(),"from_offset",Long.toString(binding.fromOffset()),"target_offset",Long.toString(binding.targetOffset()),"byte_delta",Long.toString(binding.byteDelta()),"promotion_rank",Integer.toString(binding.promotionRank()),"source_edge_ids",binding.sourceEdgeIds(),"veneer_instruction_ids",binding.veneerIds(),"resolved_symbolic_fixup_id",binding.resolvedSymbolicFixupId()));
        same(bindings.get("bindings"),expected,"Retained local bindings differ from actual placement");
    }

    private void populateSectionInputs(){
        same(inputs.stream().map(SectionInput::planRef).toList(),mir.sections(),"Section order or actual producer reference changed");
        Set<String> seen=new LinkedHashSet<>();long total=0;
        for(int index=0;index<inputs.size();index++){
            checkpoint.check();SectionInput input=inputs.get(index);
            require(seen.add(input.id()),"Duplicate initial section identity");
            store.verifyPresent(input.permissions());Map<String,Object> plan=store.readJson(input.planRef());
            same(plan.get("section_id"),input.id(),"Actual section plan id differs");
            same(plan.get("section_kind"),input.kind(),"Actual section kind differs");
            same(R8Budget.unsigned(plan.get("alignment_bytes")),input.alignment(),"Actual section alignment differs");
            same(R8Budget.unsigned(plan.get("logical_size")),input.initialSize(),"Actual initial section size differs");
            same(plan.get("permissions"),input.permissions().wire(),"Actual section permissions differ");
            same(plan.get("file_bytes_or_zero_fill"),input.initialPayloadWire(),"Actual initial data publication differs");
            same(lowering.sections().initialBytes().get(input.id()),input.initialSize(),"Initial prefix extent differs from lowering layout");
            Long size=placement.sectionBytes().get(input.id());require(size!=null&&size>=input.initialSize(),"Missing or shortened placed section");
            checkRanges(input.initialRanges(),input.initialSize(),false);
            if(input.zeroFill())require(size==input.initialSize(),"Zero-fill section cannot hold emitted code");
            else{
                require(size<=Integer.MAX_VALUE&&size<=budget.cap("artifact_bytes"),"Placed section exceeds materialization cap");
                total=Math.addExact(total,size);
                require(total<=budget.cap("total_artifact_bytes"),"Total encoded payloads exceed resource cap");
                // The actual monitored worker already holds this output slot and byte reservation.
                store.requirePayloadCapacity(sectionPayloadId(index),BYTE_MEDIA,size);
                store.verifyPresent(input.initialPayload());same(input.initialPayload().sizeBytes(),input.initialSize(),"Initial section bytes differ from planned prefix");
            }
            bySection.put(input.id(),new ArrayList<>());
        }
        same(seen,placement.sectionBytes().keySet(),"Section plan does not cover actual placed section extents");
        same(seen,lowering.sections().initialBytes().keySet(),"Section plan does not cover actual initial section extents");
    }

    private static void checkRanges(List<Range> ranges,long extent,boolean codeAllowed){
        long end=0;
        for(Range range:ranges){
            require(range.offset()==end,"Gap or overlap in actual materialized section ranges");
            require(codeAllowed||!range.kind().equals("INSTRUCTION_BYTES"),"Initial data prefix claims emitted instruction bytes");
            require(range.length()<=extent-end,"Section range exceeds extent");end+=range.length();
        }
        same(end,extent,"Actual section ranges do not cover logical extent");
    }

    private void validateMaterializedDataLabels(){
        same(lowering.sections().dataLabels(),placement.dataLabels(),"Placed data-label population differs from actual initial data producer");
        Map<String,SectionInput> population=new LinkedHashMap<>();for(SectionInput input:inputs)population.put(input.id(),input);
        for(var entry:placement.dataLabels().entrySet()){
            checkpoint.check();var label=entry.getValue();SectionInput input=population.get(label.sectionId());
            require(input!=null&&!input.zeroFill(),"Data label has no materialized initial section");
            var field=lowering.sections().fields().get(label.dataFieldId());require(field!=null,"Data label lacks exact typed data field");
            long width=(field.widthBits()+7L)/8L,end=Math.addExact(label.offset(),width);
            require(input.initialRanges().stream().anyMatch(r->Set.of("LITERAL_DATA","OTHER_DATA").contains(r.kind())&&r.offset()<=label.offset()&&r.length()>=end-r.offset()),"Data label points outside actual initial data ranges");
        }
        for(Occurrence occurrence:instructions.values()){
            String form=R8MirForms.form(target,occurrence.instruction().opcodeId()).base();
            if(!form.startsWith("ldr.literal")&&!form.equals("ldrsw.literal"))continue;
            for(Operand operand:occurrence.instruction().operands()){
                String labelId=operand instanceof Label label?label.labelId():operand instanceof Symbol symbol?symbol.symbolId():null;
                if(operand instanceof Label)require(placement.dataLabels().containsKey(labelId),"Literal-load local label has no typed literal-pool placement");
                if(labelId==null||!placement.dataLabels().containsKey(labelId))continue;
                var data=placement.dataLabels().get(labelId);SectionInput section=population.get(data.sectionId());
                var field=lowering.sections().fields().get(data.dataFieldId());long end=Math.addExact(data.offset(),(field.widthBits()+7L)/8L);
                require(section.initialRanges().stream().anyMatch(r->r.kind().equals("LITERAL_DATA")&&r.offset()<=data.offset()&&r.length()>=end-r.offset()),"Literal-load label lacks an actual literal-pool range");
            }
        }
    }

    private void populateInstructions(){
        for(MachineFunction function:mir.functions()){
            store.verifyPresent(function.signatureRef());store.verifyPresent(function.frameRef());
            for(Block block:function.blocks()){
                List<Occurrence> section=bySection.get(block.sectionId());require(section!=null,"Machine block section is not admitted");
                for(Instruction instruction:block.instructions()){
                    checkpoint.check();validateForm(instruction);
                    R8BranchPlacement.Site site=placement.instructionSites().get(instruction.id());
                    require(site!=null&&site.sectionId().equals(block.sectionId())&&site.length()>0&&site.offset()>=0,"Instruction has no exact placed site");
                    int selectedLength;try{selectedLength=R8BranchPlacement.shape(target,instruction).size();}catch(AicException failure){throw encodingGeometry(failure);}
                    same(selectedLength,site.length(),"Placed length conflicts with selected machine form");
                    Occurrence occurrence=new Occurrence(instruction,site);
                    require(instructions.putIfAbsent(instruction.id(),occurrence)==null,"Duplicate machine instruction identity");section.add(occurrence);
                }
            }
        }
        same(instructions.keySet(),placement.instructionSites().keySet(),"Placed instruction population differs from MIR");
        for(SectionInput input:inputs){
            List<Occurrence> code=bySection.get(input.id());long offset=input.initialSize();
            require(!input.zeroFill()||code.isEmpty(),"Zero-fill section contains instruction");
            for(Occurrence occurrence:code){same(occurrence.site().offset(),offset,"Instruction site is noncontiguous or stale");offset=Math.addExact(offset,occurrence.site().length());}
            same(offset,placement.sectionBytes().get(input.id()),"Final section extent differs from code and data placement");
        }
    }

    private void validateForm(Instruction actual){
        String isa=R8MirForms.isa(target);R8MirForms.form(target,actual.opcodeId());Instruction expected;
        try{expected=R8MirForms.direct(target,actual.opcodeId(),R8MirForms.roles(target,actual),actual.id(),actual.sourceIds(),actual.chargeSiteIds());}catch(AicException failure){throw encodingGeometry(failure);}
        same(actual.features(),expected.features(),"Actual form feature declaration differs from frozen registry");
        require(registerKeys(isa,actual.defs()).containsAll(registerKeys(isa,expected.defs()))&&registerKeys(isa,actual.uses()).containsAll(registerKeys(isa,expected.uses())),"Actual physical register dataflow or clobber differs");
        require(actual.implicitEffects().containsAll(expected.implicitEffects()),"Actual machine effects omit required form effects");
        for(Operand operand:actual.operands()){
            if(operand instanceof Reg r)physical(isa,r.register());
            if(operand instanceof Mem m){if(m.base()!=null)physical(isa,m.base());if(m.index()!=null)physical(isa,m.index());}
        }
        require(!actual.sourceIds().isEmpty(),"Actual instruction source identity is absent");
    }
    private static AicException encodingGeometry(AicException failure){return Set.of("E_SCHEMA","E_LOWERING","E_CAPABILITY_UNSUPPORTED").contains(failure.code())?invalid(failure.getMessage()):failure;}
    private static void physical(String isa,Register register){require(register.physical(),"Virtual register reached machine encoder");try{R8MirForms.physicalCode(isa,register);}catch(AicException failure){throw encodingGeometry(failure);}}
    private static Set<String> registerKeys(String isa,List<Register> registers){
        Set<String> keys=new HashSet<>();for(Register register:registers){physical(isa,register);keys.add(R8MirForms.alias(isa,register)+"/"+register.registerClass()+"/"+register.widthBits());}return keys;
    }

    private Slice encode(Occurrence occurrence){
        Instruction instruction=occurrence.instruction();R8EncoderFixups.InstructionInput input=fixups.instructions().get(instruction.id());
        R8MirForms.Form form=R8MirForms.form(target,instruction.opcodeId());Slice slice;List<String> nativeObligations;
        if(form.x86()){
            R8X86Encoder.Encoded actual=R8X86Encoder.encode(target,instruction,occurrence.site(),input.local(),input.unresolvedMask(),input.relocatedRoles());
            slice=new Slice(actual.pristine(),actual.bytes(),actual.localMask());
            nativeObligations=instruction.features().stream().filter(f->f.equals("approved OS XMM state")||f.startsWith("Actual CPU and OS allow unprivileged CPUID;")).toList();
        }else{
            R8WordEncoder.Encoded actual=R8WordEncoder.encode(target,instruction,occurrence.site(),input.local(),input.pairedLocalOwner(),input.unresolvedMask(),input.relocatedRoles());
            slice=new Slice(actual.pristine(),actual.bytes(),actual.localMask());
            nativeObligations=instruction.features().stream().filter(actual.nativeAdmissionObligations()::contains).toList();
        }
        int length=occurrence.site().length();same(slice.pristine().length,length,"Pristine encoding length differs from actual placement");same(slice.actual().length,length,"Actual encoding length differs from placement");
        BigInteger before=bits(slice.pristine()),after=bits(slice.actual()),local=slice.localMask(),unresolved=input.unresolvedMask();
        requireRelocation(local.equals(input.localMask()),"Actual encoder local patch mask differs from placed fixup geometry");
        requireRelocation(local.signum()>=0&&local.bitLength()<=length*8&&unresolved.signum()>=0&&unresolved.bitLength()<=length*8,"Actual patch masks exceed instruction extent");
        requireRelocation(local.and(unresolved).signum()==0&&before.xor(after).andNot(local).signum()==0,"Local patch overlaps unresolved or changes nonpatch bits");
        requireRelocation(before.and(local).signum()==0&&before.and(unresolved).signum()==0&&after.and(unresolved).signum()==0,"Relocation placeholder is not pristine zero");
        if(local.signum()!=0){requireRelocation(input.local()!=null||input.pairedLocalOwner()!=null,"Unowned local patch");localSlices.put(instruction.id(),slice);}
        Map<String,Object> featureRecord=Json.obj("opcode_id",instruction.opcodeId(),"target_feature_requirements",instruction.features(),"native_admission_obligations",nativeObligations);
        var prior=featureRequirements.putIfAbsent(instruction.opcodeId(),featureRecord);require(prior==null||prior.equals(featureRecord),"Inconsistent native feature obligations for selected form");
        return slice;
    }

    private static BigInteger bits(byte[] bytes){
        byte[] big=bytes.clone();for(int left=0,right=big.length-1;left<right;left++,right--){byte value=big[left];big[left]=big[right];big[right]=value;}return new BigInteger(1,big);
    }

    private EncodedSection emitSection(SectionInput input,int index){
        checkpoint.check();long extent=placement.sectionBytes().get(input.id());List<Range> ranges=new ArrayList<>(input.initialRanges());
        List<R8EncoderFixups.DataPatch> dataPatches=fixups.dataPatches().stream().filter(p->p.sectionId().equals(input.id())).toList();
        if(input.zeroFill()){
            require(dataPatches.isEmpty(),"Unresolved relocation requires actual materialized data bytes");return new EncodedSection(input,extent,null,ranges);
        }
        int length=Math.toIntExact(extent);store.requirePayloadCapacity(sectionPayloadId(index),BYTE_MEDIA,length);
        byte[] bytes=new byte[length],initial=store.readVerified(input.initialPayload());
        same(initial.length,Math.toIntExact(input.initialSize()),"Actual initial section bytes differ from planned extent");System.arraycopy(initial,0,bytes,0,initial.length);
        for(R8EncoderFixups.DataPatch patch:dataPatches){
            checkpoint.check();require(patch.offset()>=0&&patch.spanBytes()>0&&patch.offset()<=initial.length-patch.spanBytes(),"Unresolved data relocation is outside materialized prefix");
            requireRelocation(input.initialRanges().stream().anyMatch(r->Set.of("LITERAL_DATA","OTHER_DATA").contains(r.kind())&&r.offset()<=patch.offset()&&r.length()>=patch.offset()+patch.spanBytes()-r.offset()),"Unresolved data relocation touches no actual materialized data field range");
            byte[] source=Arrays.copyOfRange(initial,Math.toIntExact(patch.offset()),Math.toIntExact(patch.offset())+patch.spanBytes());
            require(patch.mask().signum()>=0&&patch.mask().bitLength()<=patch.spanBytes()*8&&bits(source).and(patch.mask()).signum()==0,"Actual data relocation placeholder differs");
        }
        for(Occurrence occurrence:bySection.get(input.id())){
            checkpoint.check();store.checkpointGuarded();Instruction instruction=occurrence.instruction();R8BranchPlacement.Site site=occurrence.site();Slice encoded=encode(occurrence);
            int offset=Math.toIntExact(site.offset());System.arraycopy(encoded.actual(),0,bytes,offset,encoded.actual().length);
            ranges.add(new Range("INSTRUCTION_BYTES",site.offset(),site.length(),instruction.sourceIds()));
            slices.add(Json.obj("mir_id",instruction.id(),"section_id",input.id(),"offset",Long.toString(site.offset()),"length",Integer.toString(site.length()),"opcode_id",instruction.opcodeId(),"source_ids",instruction.sourceIds(),"actual_slice_sha256",Archive.sha256(encoded.actual())));
            map.add(Json.obj("source_ids",instruction.sourceIds(),"mir_id",instruction.id(),"section",input.id(),"offset",Long.toString(site.offset()),"length",Integer.toString(site.length()),"opcode_id",instruction.opcodeId()));
        }
        checkRanges(ranges,extent,true);ContentRef payload=store.putBytes(sectionPayloadId(index),BYTE_MEDIA,bytes);
        same(payload.sizeBytes(),extent,"Retained actual encoded section length differs");return new EncodedSection(input,extent,payload,ranges);
    }

    private List<Map<String,Object>> retainLocalPatches(){
        List<Map<String,Object>> records=new ArrayList<>();Set<String> consumed=new HashSet<>(),ids=new HashSet<>();
        for(R8EncoderFixups.LocalPlan plan:fixups.localPlans()){
            checkpoint.check();require(ids.add(plan.id()),"Duplicate local relocation identity");
            R8BranchPlacement.LocalBinding binding=plan.binding();
            long offset=plan.offset();ByteArrayOutputStream prior=new ByteArrayOutputStream(),after=new ByteArrayOutputStream();List<Map<String,Object>> forms=new ArrayList<>();
            for(String instructionId:plan.instructionIds()){
                Occurrence occurrence=instructions.get(instructionId);Slice slice=localSlices.get(instructionId);
                require(occurrence!=null&&slice!=null&&consumed.add(instructionId),"Local fixup lacks unique actual patched instruction");
                same(occurrence.site().sectionId(),plan.sectionId(),"Local patch section differs");same(occurrence.site().offset(),offset,"Local patch span differs from actual placed instruction");offset=Math.addExact(offset,occurrence.site().length());
                prior.writeBytes(slice.pristine());after.writeBytes(slice.actual());
                forms.add(Json.obj("instruction_id",instructionId,"opcode_id",occurrence.instruction().opcodeId(),"patch_mask_hex",slice.localMask().toString(16),"source_ids",occurrence.instruction().sourceIds()));
            }
            same(offset-plan.offset(),(long)plan.spanBytes(),"Local patch actual span differs");
            String beforeHash=Archive.sha256(prior.toByteArray()),afterHash=Archive.sha256(after.toByteArray());
            ContentRef rule=evidence("patch-rule",Json.obj("encoding_table_ref",encodingTable.wire(),"relocation_table_ref",relocationTable.wire(),"target_profile",mir.targetProfile(),"forms",forms,"resolved_symbolic_fixup_id",binding.resolvedSymbolicFixupId()));
            ContentRef validation=evidence("patch-validation",Json.obj("layout_record_ref",layoutRecord.wire(),"intent_id",plan.id(),"target_label_id",binding.targetLabelId(),"section_id",plan.sectionId(),"offset",Long.toString(plan.offset()),"target_offset",Long.toString(binding.targetOffset()),"byte_delta",Long.toString(binding.byteDelta()),"span_bytes",Integer.toString(plan.spanBytes()),"actual_form_records",forms,"original_slice_sha256",beforeHash,"patched_slice_sha256",afterHash));
            records.add(Json.obj("intent_id",plan.id(),"target_label_id",binding.targetLabelId(),"section_id",plan.sectionId(),"offset",Long.toString(plan.offset()),"span_bytes",Integer.toString(plan.spanBytes()),"original_slice_sha256",beforeHash,"patched_slice_sha256",afterHash,"calculated_value",Long.toString(binding.byteDelta()),"patch_rule_ref",rule.wire(),"validation_record_ref",validation.wire()));
        }
        same(consumed,localSlices.keySet(),"Unrecorded actual local patch bytes");return List.copyOf(records);
    }

    private Result build(){
        admit();List<EncodedSection> sections=new ArrayList<>();
        for(int index=0;index<inputs.size();index++)sections.add(emitSection(inputs.get(index),index));
        List<Map<String,Object>> local=retainLocalPatches(),labels=new ArrayList<>();
        for(var entry:placement.labelSites().entrySet()){
            checkpoint.check();var site=entry.getValue();Long size=placement.sectionBytes().get(site.sectionId());require(size!=null&&site.offset()>=0&&site.offset()<=size,"Actual label lies outside section extent");
            labels.add(Json.obj("label_id",entry.getKey(),"section_id",site.sectionId(),"offset",Long.toString(site.offset())));
        }
        ContentRef mirRef=lowering.machine().mirRef(),layout=layoutRecord;
        ContentRef manifest=store.putJson(id("machine-byte-sections"),SCHEMA,"MachineByteSections",Json.obj("schema","AIC.MachineByteSections/1","mir_ref",mirRef.wire(),"target_profile",mir.targetProfile(),"encoding_table_ref",encodingTable.wire(),"byte_sections",sections.stream().map(EncodedSection::wire).toList(),"instruction_slices",slices,"label_offsets",labels,"layout_record_ref",layout.wire(),"local_fixups",local,"unresolved_relocations",mir.relocationIntents(),"encoder_build_identity_ref",encoderBuild.wire(),"resource_ledger_ref",resource.wire()));
        ContentRef encoder=store.putJson(id("encoder-output"),R8MachineIR.SCHEMA,"EncoderOutput",Json.obj("schema","AIC.EncoderOutput/1","mir_ref",mirRef.wire(),"target_profile",mir.targetProfile(),"encoding_table_ref",encodingTable.wire(),"machine_bytes_ref",manifest.wire(),"map",map,"unresolved_relocations",mir.relocationIntents()));
        ContentRef relocations=evidence("target-relocations",Json.obj("mir_ref",mirRef.wire(),"machine_bytes_ref",manifest.wire(),"relocation_table_ref",relocationTable.wire(),"unresolved_relocations",mir.relocationIntents(),"local_fixups",local));
        ContentRef pcMap=evidence("pc-map",Json.obj("mir_ref",mirRef.wire(),"machine_bytes_ref",manifest.wire(),"source_map_ref",lowering.machine().sourceMap().wire(),"charge_map_ref",lowering.machine().chargeMap().wire(),"instruction_slices",slices,"label_offsets",labels));
        ContentRef features=evidence("target-feature-requirements",Json.obj("target_profile",mir.targetProfile(),"mir_ref",mirRef.wire(),"encoding_table_ref",encodingTable.wire(),"actual_selected_form_requirements",List.copyOf(featureRequirements.values()),"native_cpu_os_admission","NOT_RUN"));
        ContentRef provenance=evidence("encoder-provenance",Json.obj("encoder_output_ref",encoder.wire(),"machine_bytes_ref",manifest.wire(),"actual_lowering_ref",lowering.provenance().wire(),"encoding_table_ref",encodingTable.wire(),"relocation_table_ref",relocationTable.wire(),"encoder_build_identity_ref",encoderBuild.wire(),"section_plan_refs",inputs.stream().map(i->i.planRef().wire()).toList(),"layout_record_ref",layout.wire(),"relocation_ref",relocations.wire(),"pc_map_ref",pcMap.wire(),"target_feature_requirements_ref",features.wire(),"resource_ledger_ref",resource.wire()));
        journal.bind(operation,R8StageJournal.Role.MACHINE_BYTES,"ENCODED_SECTIONS",manifest,List.of(mirRef,layout,encodingTable,resource),profiles);
        journal.bind(operation,R8StageJournal.Role.RELOCATION,"TARGET_RELOCS",relocations,List.of(mirRef,manifest,relocationTable),profiles);
        journal.bind(operation,R8StageJournal.Role.SOURCE_MAP,"PC_MAP",pcMap,List.of(mirRef,manifest,lowering.machine().sourceMap(),lowering.machine().chargeMap()),profiles);
        ContentRef buildRecord=R8BuildProvenance.retainStage(store,id("build-record"),encoderBuild,operation,List.of(encoder,manifest,relocations,pcMap,features),provenance);
        journal.bind(operation,R8StageJournal.Role.BUILD_RECORD,"ACTUAL_PROVENANCE",buildRecord,List.of(encoder,manifest,relocations,pcMap,features,provenance,encoderBuild,lowering.buildRecord()),profiles);
        return new Result(encoder,manifest,relocations,pcMap,provenance,buildRecord,sections);
    }
}
