package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.*;
import aic.R8Product.Target;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.*;
import java.util.function.Supplier;

/** Product-owned, separately encoded native caller. Only the original requested export supplies call semantics. */
final class R8NativeConsumerCaller {
    record Built(ContentRef object,ContentRef source,ContentRef abiPlan,R8ObjectModel.Plan plan,
                 R8ObjectModel.Written written,R8StaticLinker.ObjectUnit unit,Map<String,Object> observation,
                 ContentRef machine,ContentRef frame,ContentRef original,ContentRef export,ContentRef format,ContentRef sourceMap){
        R8NativeLinkStaging.Source staging(){return new R8NativeLinkStaging.Source(unit.id(),object,format,sourceMap);}
    }
    private record Export(R8NativeLinkBindings.ObjectEvidence owner,R8NativeSectionProducer.ExportBinding binding,
                          R8ObjectWriter.SymbolInput symbol,ContentRef physical,Map<String,Object> placement){ }
    private record RegisterValue(String name,String bank,int width,BigInteger bits){ }
    private record StackValue(long offset,int bytes,BigInteger bits){ }
    private record Arguments(List<RegisterValue> registers,List<StackValue> stack,boolean hasFp,List<Map<String,Object>> evidence){ }
    private static final BigInteger MASK64=BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    private final R8EvidenceStore store;private final R8Budget.Profile budget;private final R8SymbolJson.Checkpoint check;
    private final Target target;private final Map<String,Object> profile;private final String prefix;private int next;
    private final List<Instruction> body=new ArrayList<>();private final List<Fixup> fixups=new ArrayList<>();
    private final List<R8ObjectModel.Section> sections=new ArrayList<>();private final List<R8ObjectModel.Symbol> symbols=new ArrayList<>();
    private final List<R8ObjectModel.Relocation> relocations=new ArrayList<>();
    private final String code="consumer-code",main="consumer-main",callee="consumer-target",before="consumer-before",after="consumer-after";
    private R8AbiFramePlan.Plan physicalFrame;private ContentRef source;

    private R8NativeConsumerCaller(R8EvidenceStore store,Target target,Map<String,Object> profile,R8Budget.Profile budget,String prefix,R8SymbolJson.Checkpoint check){
        this.store=store;this.target=target;this.profile=Map.copyOf(profile);this.budget=budget;this.prefix=prefix;this.check=check;
    }
    private static void require(boolean condition,String message){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private String id(){return prefix+"-"+(next++);}
    private ContentRef evidence(String part,Object wire){return store.putBytes(prefix+"-"+part,"application/json",Json.canonicalBytes(wire,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));}
    private static BigInteger number(Object value){return new BigInteger(Objects.requireNonNull(value).toString());}
    private static BigInteger mask(int bits){return BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE);}
    private boolean x86(){return target==Target.T_LX||target==Target.T_WX||target==Target.T_MX;}
    private boolean mach(){return target==Target.T_MX||target==Target.T_MA;}
    private boolean windows(){return target==Target.T_WX||target==Target.T_WA;}
    private Reg gp(String name){return new Reg(R8MirForms.physical(name,64,"GPR"));}
    private Reg sp(){return gp(x86()?"rsp":target==Target.T_LR?"x2":"sp");}
    private Reg temporary(){return gp(x86()?"r11":target==Target.T_LR?"x5":"x16");}
    private String nativeName(String name){return mach()?"_"+name:name;}

    /** The input occurrence and graph entry are independently fixed by the request bank. The
     * original compiled artifact is never rewritten or specialized to the input. */
    static Built build(R8EvidenceStore store,R8Policy.Grant grant,ContentRef original,List<R8NativeObjectPipeline.Written> originalObjects,
                       R8TypedCore.Function function,String exportId,R8RequestOracle.Input input,List<R8LogicalValue.Value> values,
                       String dependencyId,String dependencyVersion,ContentRef dependencyLock,Map<String,Object> targetProfile,
                       String prefix,R8SymbolJson.Checkpoint check){
        store.checkpointGuarded();grant.require(R8Policy.Action.LINK);grant.require(R8Policy.Action.EXECUTE);require(grant.operation()==R8Product.Operation.RUN,"Native independent caller requires actual RUN authorization");
        require(grant.target().id.equals(targetProfile.get("id"))&&input.readiness()==R8RequestOracle.Readiness.READY,"Actual typed consumer input is not admitted");
        for(ContentRef ref:List.of(original,dependencyLock,input.signature()))store.verifyPresent(ref);
        var generator=new R8NativeConsumerCaller(store,grant.target(),targetProfile,grant.profile(),prefix,check);
        return generator.build(original,originalObjects,function,exportId,input,values,dependencyId,dependencyVersion,dependencyLock);
    }

    private Export select(List<R8NativeObjectPipeline.Written> objects,R8TypedCore.Function function,String exportId){
        List<Export> selected=new ArrayList<>();
        for(var object:objects){
            var owner=object.actual();var accepted=object.encoded().lower().context().accepted();if(accepted.graph().functions().get(function.id())!=function)continue;
            for(var export:owner.exports())if(export.declarationId().equals(exportId)&&!export.nativeArtifactReexport()){
                var matches=owner.symbols().stream().filter(s->s.symbol().id().equals(export.symbolId())&&Boolean.TRUE.equals(s.symbol().attributes().get("native_export_wrapper"))&&function.id().equals(s.symbol().attributes().get("logical_function_id"))).toList();
                require(matches.size()==1,"Actual selected export lacks one produced public ABI wrapper");var symbol=matches.get(0);store.verifyPresent(symbol.signature());store.verifyPresent(export.proof());store.verifyPresent(owner.emitted().objectRef());
                Map<String,Object> physical=store.readJson(symbol.signature());require("NATIVE_EXPORT_PHYSICAL_SIGNATURE".equals(physical.get("kind"))&&exportId.equals(physical.get("export_id"))&&target.id.equals(physical.get("target")),"Actual native export physical signature differs");
                var privateSignature=store.readJson(ContentRef.read(physical.get("signature_ref")));
                require(function.id().equals(privateSignature.get("function_id"))&&R8ForeignBinding.wire(function.signature().syntax()).equals(privateSignature.get("signature_syntax")),"Original public function signature differs from selected ABI wrapper");
                ContentRef placement=ContentRef.read(physical.get("actual_native_placement_ref"));store.verifyPresent(placement);
                selected.add(new Export(owner,export,symbol,symbol.signature(),store.readJson(placement)));
            }
        }
        require(selected.size()==1,"Exactly one actual declared callable export is required");return selected.get(0);
    }

    private Built build(ContentRef original,List<R8NativeObjectPipeline.Written> originalObjects,R8TypedCore.Function function,String exportId,
                        R8RequestOracle.Input input,List<R8LogicalValue.Value> values,String dependencyId,String dependencyVersion,ContentRef dependencyLock){
        Export export=select(originalObjects,function,exportId);Map<String,Object> placement=export.placement();
        require("ForeignNativePlacement/2".equals(placement.get("kind"))&&target.id.equals(placement.get("target"))&&!Boolean.TRUE.equals(placement.get("variadic"))
                &&placement.get("hidden_return")==null&&Json.array(placement.get("copies")).isEmpty(),"Actual variadic or indirect-custody caller provider unavailable");
        require(function.signature().parameters().size()==values.size()&&values.size()==input.arguments().size(),"Actual caller input argument population differs from the public signature");
        byte[] signature=Json.canonicalBytes(R8ForeignBinding.wire(function.signature().syntax()),budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check);
        require(input.signature().sha256().equals(Archive.sha256(signature)),"Fixed typed input signature differs from original export declaration");
        Arguments arguments=arguments(placement,function,input,values);source=evidence("caller-source",Json.obj("kind","ACTUAL_NATIVE_CONSUMER_SOURCE","state","COMPILE_PLAN","identity",store.identity().wire(),
                "original_artifact_ref",original.wire(),"actual_original_object_ref",export.owner().emitted().objectRef().wire(),"actual_export_ref",export.binding().proof().wire(),"native_export_name",export.binding().nativeName(),
                "physical_signature_ref",export.physical().wire(),"fixed_input_id",input.inputId(),"entry_id",input.entryId(),"signature_ref",input.signature().wire(),"actual_argument_sources",arguments.evidence(),"dependency_lock_ref",dependencyLock.wire(),"dependency_id",dependencyId));
        var context=originalObjects.stream().filter(o->o.actual()==export.owner()).findFirst().orElseThrow().encoded().lower().context();
        var installation=context.actualPlatform().compilerInstallation();Map<String,Object> stack=store.readJson(installation.stack().installedTargetRuntime());
        List<R8AbiFramePlan.SlotDemand> slots=arguments.hasFp()?List.of(new R8AbiFramePlan.SlotDemand("consumer-abi-carrier",R8AbiFramePlan.SlotKind.LOCAL,16,16,null,source.artifactId())):List.of();
        long outgoing=R8Budget.unsigned(placement.get("stack_bytes")),alignment=R8Budget.unsigned(placement.get("stack_alignment"));
        physicalFrame=R8AbiFramePlan.plan(new R8AbiFramePlan.Request(target,Json.text(profile.get("sha256")),main,export.physical().sha256(),source.artifactId(),main+"-begin",main+"-end",List.of(main+"-epilogue"),
                new R8AbiFramePlan.EntryAlignment(R8Budget.unsigned(stack.get("entry_modulus")),R8Budget.unsigned(stack.get("entry_residue")),installation.stack().installedTargetRuntime().artifactId()),slots,List.of(),true,false,false,outgoing,alignment,
                R8Budget.unsigned(stack.get("stack_bound_bytes")),R8Budget.unsigned(stack.get("page_size_bytes")),null,source.artifactId(),source.artifactId()),check);
        require(physicalFrame.probe().kind()==R8AbiFramePlan.ProbeKind.NONE,"Actual large consumer stack probe provider unavailable");
        R8NativeFrameLowering.Emission frame=R8NativeFrameLowering.emit(physicalFrame,null,this::id,check);
        body.addAll(frame.prologue());emitArguments(arguments);
        int callIndex=body.size();emitCall();int afterIndex=body.size();literal(R8NativePrivateCalls.status(target),BigInteger.ZERO);
        body.addAll(frame.epilogues().get(main+"-epilogue"));
        ContentRef frameRef=evidence("caller-frame",Json.obj("kind","NATIVE_CONSUMER_FRAME_PLAN","source_ref",source.wire(),"frame_plan_id",physicalFrame.id(),"native_bytes",Long.toString(physicalFrame.nativeBytes()),"outgoing_bytes",Long.toString(physicalFrame.outgoingBytes()),"prologue",physicalFrame.prologue().stream().map(R8AbiFramePlan.Event::template).toList(),"epilogue",physicalFrame.epilogues().get(0).events().stream().map(R8AbiFramePlan.Event::template).toList()));
        MachineFunction machine=new MachineFunction(main,export.physical(),installation.abiProfile(),frameRef,List.of(new Block(main+"-block",code,List.of(main),List.of(),List.of(),body)));
        R8BranchPlacement.Result placed=R8BranchPlacement.place(target,List.of(machine),fixups,Map.of(code,0L),Map.of(),budget.cap("artifact_bytes"),this::id,check);
        require(placed.functions().get(0).blocks().get(0).instructions().equals(body),"Native consumer instruction placement unexpectedly rewrote the exact caller");
        R8MachineIR.Module mir=new R8MachineIR.Module(profile,source,Map.of(),"PLACED_READY",List.of(),placed.functions(),List.of(),List.of(),List.of(),source,placed.relocationIntents(),List.of(),fixups);
        R8EncoderFixups.Plan patches=R8EncoderFixups.analyze(target,mir,placed,check);ByteArrayOutputStream encoded=new ByteArrayOutputStream();
        for(Instruction instruction:body){check.check();var site=placed.instructionSites().get(instruction.id());var fix=patches.instructions().get(instruction.id());require(site.offset()==encoded.size(),"Actual consumer machine byte placement differs");
            encoded.writeBytes(x86()?R8X86Encoder.encode(target,instruction,site,fix.local(),fix.unresolvedMask(),fix.relocatedRoles()).bytes():R8WordEncoder.encode(target,instruction,site,fix.local(),fix.pairedLocalOwner(),fix.unresolvedMask(),fix.relocatedRoles()).bytes());}
        byte[] bytes=encoded.toByteArray();long beforeAddress=placed.instructionSites().get(body.get(callIndex).id()).offset(),afterAddress=placed.instructionSites().get(body.get(afterIndex).id()).offset();
        sections.add(new R8ObjectModel.Section(code,mach()?"__text":".text",mach()?"__TEXT":null,"CODE",16,bytes.length,bytes,Set.of("READ","EXECUTE"),null,Json.obj("ranges",List.of(Json.obj("kind","INSTRUCTION_BYTES","offset","0","length",Integer.toString(bytes.length),"source_ids",List.of(source.artifactId()))))));
        symbols.add(defined(main,nativeName("main"),"GLOBAL","DEFAULT","FUNCTION",code,0,bytes.length));
        symbols.add(defined(before,nativeName("aic_consumer_before_call"),"GLOBAL","HIDDEN","NOTYPE",code,beforeAddress,0));
        symbols.add(defined(after,nativeName("aic_consumer_after_call"),"GLOBAL","HIDDEN","NOTYPE",code,afterAddress,0));
        symbols.add(new R8ObjectModel.Symbol(callee,export.binding().nativeName(),"GLOBAL","DEFAULT","FUNCTION","UNDEFINED",null,0,0,1,null,null,Map.of()));
        for(var intent:placed.relocationIntents()){Fixup f=fixups.stream().filter(r->r.id().equals(intent.get("id"))).findFirst().orElseThrow();relocation(intent,Json.text(f.origin().get("opcode_id")));}
        Map<String,R8FrameMetadata.PlacedEvent> frameEvents=new LinkedHashMap<>();for(var binding:frame.events()){
            List<Instruction> instructions=binding.orderedInstructionIds().stream().map(key->body.stream().filter(i->i.id().equals(key)).findFirst().orElseThrow()).toList();
            var first=placed.instructionSites().get(instructions.get(0).id());var last=placed.instructionSites().get(instructions.get(instructions.size()-1).id());
            var event=java.util.stream.Stream.concat(physicalFrame.prologue().stream(),physicalFrame.epilogues().get(0).events().stream()).filter(e->e.id().equals(binding.templateId())).findFirst().orElseThrow();frameEvents.put(event.id(),new R8FrameMetadata.PlacedEvent(event,first.offset(),last.offset()+last.length()-first.offset(),instructions));}
        var prologue=physicalFrame.prologue().stream().map(e->frameEvents.get(e.id())).toList();var epilogue=physicalFrame.epilogues().get(0).events().stream().map(e->frameEvents.get(e.id())).toList();
        metadata(new R8FrameMetadata.Function(target,main,main,code,0,bytes.length,physicalFrame,prologue,List.of(new R8FrameMetadata.Exit(main+"-epilogue",epilogue.get(0).offset(),epilogue)),null));
        R8ObjectModel.Plan objectPlan=new R8ObjectModel.Plan(target,profile,sections,symbols,relocations,budget.cap("artifact_bytes"),export.owner().emitted().plan().sdkVerified(),false,false);
        R8ObjectModel.Written written=switch(target){case T_LX,T_LA,T_LR->R8Elf64Object.write(objectPlan,check);case T_WX,T_WA->R8CoffObject.write(objectPlan,check);case T_MX,T_MA->R8MachO64Object.write(objectPlan,check);};
        ContentRef object=store.putBytes(prefix+"-caller-object","application/octet-stream",written.bytes());byte[] actual=store.readVerified(object);
        Map<String,Object> observation=R8ObjectWriter.read(target,actual,budget.cap("artifact_bytes"),check);require(Arrays.equals(Json.canonicalBytes(written.expectedObservation(),budget.cap("per_file_bytes")),Json.canonicalBytes(observation,budget.cap("per_file_bytes"))),"Independent native consumer object readback differs");
        ContentRef machineRef=evidence("caller-machine",Json.obj("kind","ACTUAL_NATIVE_CONSUMER_MACHINE","source_ref",source.wire(),"frame_ref",frameRef.wire(),"instructions",body.stream().map(Instruction::wire).toList(),"relocation_intents",relocations.stream().map(R8ObjectModel.Relocation::intent).toList(),"machine_bytes_sha256",Archive.sha256(bytes),"before_call_offset",Long.toString(beforeAddress),"after_call_offset",Long.toString(afterAddress)));
        ContentRef abiPlan=evidence("caller-abi",Json.obj("kind","ACTUAL_NATIVE_CONSUMER_WITNESS_PLAN","target_id",target.id,"abi",R8Product.current().target(target).abi(),"signature_ref",input.signature().wire(),"result_type_id",function.signature().resultType()==null?"void":function.signature().resultType().id(),"required_checks",List.of("ARGUMENT_CLASS","RETURN_CLASS","LAYOUT","STACK_ALIGNMENT","NONVOLATILE_GP","NONVOLATILE_FP_CONTROL","CALL_CONVENTION"),"actual_caller_source_ref",source.wire(),"actual_caller_machine_ref",machineRef.wire(),"actual_caller_object_ref",object.wire(),"before_call_symbol",nativeName("aic_consumer_before_call"),"after_call_symbol",nativeName("aic_consumer_after_call"),"actual_argument_registers",arguments.registers().stream().map(a->Json.obj("register_id",a.name(),"bank",a.bank(),"width_bits",Integer.toString(a.width()),"bits_hex",a.bits().toString(16))).toList(),"actual_argument_stack",arguments.stack().stream().map(a->Json.obj("offset",Long.toString(a.offset()),"size",Integer.toString(a.bytes()),"bits_hex",a.bits().toString(16))).toList(),"actual_return_placement",placement.get("returns")));
        Map<String,R8StaticLinker.Linkage> linkage=new LinkedHashMap<>();for(var symbol:symbols)if(!symbol.binding().equals("LOCAL"))linkage.put(symbol.id(),new R8StaticLinker.Linkage(symbol.id().equals(callee)?dependencyVersion:"1",installation.abi().sha256(),symbol.id().equals(callee)?input.signature().sha256():export.physical().sha256(),symbol.id().equals(callee),false,symbol.id().equals(callee)?dependencyId:null));
        ContentRef format=retainFormat(object,actual,written,observation,machineRef,frameRef,installation.abiProfile(),
                Json.object(store.readJson(export.owner().emitted().formatRef()).get("format_profile")),dependencyLock,input.signature());
        ContentRef sourceMap=evidence("caller-source-map",Json.obj("object_ref",object.wire(),"format_record_ref",format.wire(),"machine_ref",machineRef.wire(),"source_ref",source.wire()));
        return new Built(object,source,abiPlan,objectPlan,written,new R8StaticLinker.ObjectUnit(prefix,objectPlan,actual,linkage),observation,machineRef,frameRef,original,export.binding().proof(),format,sourceMap);
    }

    private ContentRef retainFormat(ContentRef object,byte[] actual,R8ObjectModel.Written written,Map<String,Object> observation,ContentRef machine,ContentRef frame,
            Map<String,Object> abi,Map<String,Object> formatProfile,ContentRef dependency,ContentRef signature){
        ContentRef validated=evidence("caller-object-validation",Json.obj("object_ref",object.wire(),"target_profile",profile,"structural_match",true,"actual_observation",observation));
        ContentRef layout=evidence("caller-object-layout",Json.obj("object_ref",object.wire(),"section_indices",indices(written.sectionIndices()),"symbol_indices",indices(written.symbolIndices()),"actual_observation_ref",validated.wire()));
        Map<String,ContentRef> rawRefs=new LinkedHashMap<>();List<Map<String,Object>> sectionRecords=new ArrayList<>(),symbolRecords=new ArrayList<>(),relocationRecords=new ArrayList<>();
        for(var section:sections){
            check.check();var range=written.fileRanges().get(section.id());require(range!=null&&range.size()==section.logicalSize()&&range.end()<=actual.length,"Consumer object actual section extent differs");byte[] raw=section.raw(),retained=Arrays.copyOfRange(actual,Math.toIntExact(range.offset()),Math.toIntExact(range.end()));
            Map<Integer,Integer> allowed=new HashMap<>();if(mach()||windows())for(var fix:relocations)if(section.id().equals(fix.sectionId()))for(int i=0;i<fix.patchSpan();i++)allowed.merge(Math.toIntExact(fix.offset())+i,fix.mask().shiftRight(i*8).intValue()&255,(a,b)->a|b);
            for(int i=0;i<raw.length;i++)require(((raw[i]^retained[i])&255&~allowed.getOrDefault(i,0))==0,"Native consumer writer changed bytes outside admitted relocation fields");
            ContentRef before=store.putBytes(id(),"application/octet-stream",raw);ContentRef payload=Arrays.equals(raw,retained)?before:store.putBytes(id(),"application/octet-stream",retained);rawRefs.put(section.id(),before);
            ContentRef permissions=store.putBytes(id(),"application/json",Json.canonicalBytes(Json.obj("permissions",section.permissions().stream().sorted().toList()),budget.cap("per_file_bytes")));
            ContentRef flags=store.putBytes(id(),"application/json",Json.canonicalBytes(Json.obj("section_id",section.id(),"native_section_index",Integer.toString(written.sectionIndices().get(section.id())),"actual_observation_ref",validated.wire(),"semantic_kind",section.kind(),"format_name",section.name()),budget.cap("per_file_bytes")));
            sectionRecords.add(Json.obj("id",section.id(),"kind",section.kind(),"permissions_ref",permissions.wire(),"format_flags_ref",flags.wire(),"alignment_bytes",Long.toString(section.alignment()),"logical_size_bytes",Long.toString(section.logicalSize()),"payload",Json.obj("kind","RAW_BYTES","content_ref",payload.wire(),"file_length_bytes",Long.toString(payload.sizeBytes())),"relocation_ids",relocations.stream().filter(r->r.sectionId().equals(section.id())).map(R8ObjectModel.Relocation::id).toList(),"symbol_ids",symbols.stream().filter(s->section.id().equals(s.sectionId())).map(R8ObjectModel.Symbol::id).toList(),"source_map_ref",source.wire(),"file_range",range(range),"virtual_range",range(written.virtualRanges().get(section.id()))));
        }
        for(var symbol:symbols){Map<String,Object> definition=symbol.definition().equals("DEFINED")||symbol.definition().equals("SECTION")?Json.obj("kind","DEFINED","section_id",symbol.sectionId(),"offset",Long.toString(symbol.offset()),"size",Long.toString(symbol.size()),"alignment",Long.toString(symbol.alignment())):Json.obj("kind","UNDEFINED","dependency_ref",dependency.wire(),"signature_ref",signature.wire(),"required",true);
            symbolRecords.add(Json.obj("id",symbol.id(),"name",symbol.name(),"binding",symbol.binding(),"visibility",symbol.visibility(),"type",symbol.kind(),"abi_profile",abi,"definition",definition,"source_ref",source.wire()));}
        Map<String,ContentRef> pairs=new HashMap<>();Set<String> seen=new HashSet<>();for(Map<String,Object> item:written.nativeRelocations()){
            String intent=Json.text(item.get("intent_id"));var fix=relocations.stream().filter(r->r.id().equals(intent)).findFirst().orElseThrow();require(seen.add(intent),"Actual consumer relocation emitted twice");
            ContentRef pair=fix.pairGroup()==null?ContentRef.notCreated("No typed relocation pair"):pairs.computeIfAbsent(fix.pairGroup(),name->store.putBytes(id(),"application/json",Json.canonicalBytes(Json.obj("group_id",name,"actual_intents",relocations.stream().filter(r->name.equals(r.pairGroup())).map(R8ObjectModel.Relocation::intent).toList(),"actual_native_records",written.nativeRelocations().stream().filter(r->relocations.stream().anyMatch(q->q.id().equals(r.get("intent_id"))&&name.equals(q.pairGroup()))).toList()),budget.cap("per_file_bytes"))));
            ContentRef implicit=ContentRef.notCreated("Explicit ELF relocation");if(mach()||windows()){
                byte[] raw=store.readVerified(rawRefs.get(fix.sectionId()));var range=written.fileRanges().get(fix.sectionId());int at=Math.toIntExact(fix.offset()),length=fix.patchSpan(),file=Math.toIntExact(range.offset()+fix.offset());
                byte[] old=Arrays.copyOfRange(raw,at,at+length),now=Arrays.copyOfRange(actual,file,file+length);implicit=store.putBytes(id(),"application/json",Json.canonicalBytes(Json.obj("intent",fix.intent(),"actual_native_emission",item,"source_payload_ref",rawRefs.get(fix.sectionId()).wire(),"patch_mask_hex",fix.mask().toString(16),"original_slice_sha256",Archive.sha256(old),"retained_slice_sha256",Archive.sha256(now)),budget.cap("per_file_bytes")));
            }
            for(Object raw:Json.array(item.get("records"))){Map<String,Object> row=Json.object(raw),record=Json.obj("intent_id",intent,"section_id",fix.sectionId(),"record_offset",row.get("record_offset").toString());
                if(mach()){record.put("kind","MACHO64");for(String key:List.of("r_address","r_symbolnum","r_length","r_type"))record.put(key,row.get(key).toString());for(String key:List.of("r_pcrel","r_extern","symbolnum_kind"))record.put(key,row.get(key));record.put("pair_plan_ref",pair.wire());record.put("implicit_field_ref",implicit.wire());}
                else if(windows()){record.put("kind","COFF");for(String key:List.of("VirtualAddress","SymbolTableIndex","Type"))record.put(key,row.get(key).toString());record.put("implicit_field_ref",implicit.wire());}
                else{record.put("kind","ELF64_RELA");for(String key:List.of("r_offset","symbol_index","r_type","r_addend"))record.put(key,row.get(key).toString());record.put("pair_plan_ref",pair.wire());}relocationRecords.add(record);}
        }
        require(seen.size()==relocations.size(),"Actual consumer native relocation population differs");
        return store.putJson(prefix+"-caller-format",R8ObjectWriter.SCHEMA,"FormatRecord",Json.obj("schema","AIC.FormatRecord/3","target_profile",profile,"format_profile",formatProfile,"output_artifact_ref",object.wire(),"machine_byte_sections_ref",machine.wire(),"sections",sectionRecords,"symbols",symbolRecords,"section_indices",indices(written.sectionIndices()),"symbol_indices",indices(written.symbolIndices()),"relocations",relocationRecords,"metadata_ref",frame.wire(),"layout_ref",layout.wire(),"computed_file_size",Long.toString(actual.length),"validation_record_ref",validated.wire()));
    }
    private static List<Map<String,Object>> indices(Map<String,Integer> values){return values.entrySet().stream().map(e->Json.obj("id",e.getKey(),"index",Integer.toString(e.getValue()))).toList();}
    private static Map<String,Object> range(R8ObjectModel.Range value){return value==null?R8EvidenceStore.na("No object virtual placement"):Json.obj("state","KNOWN","range",value.wire());}

    private Arguments arguments(Map<String,Object> placement,R8TypedCore.Function function,R8RequestOracle.Input input,List<R8LogicalValue.Value> values){
        List<Object> placed=Json.array(placement.get("arguments"));require(placed.size()==values.size(),"Actual physical caller argument count differs");
        Map<String,RegisterValue> registers=new LinkedHashMap<>();List<StackValue> stack=new ArrayList<>();List<Map<String,Object>> evidence=new ArrayList<>();
        for(int i=0;i<values.size();i++){
            check.check();var parameter=function.signature().parameters().get(i);Map<String,Object> slot=Json.object(placed.get(i)),declared=input.arguments().get(i);var value=values.get(i);
            require(parameter.id().equals(slot.get("parameter_id"))&&parameter.id().equals(declared.get("parameter_id"))&&parameter.type()==value.type()&&parameter.type().id().equals(slot.get("type_id"))&&!Boolean.TRUE.equals(slot.get("indirect")),"Actual caller parameter identity or custody differs");
            ContentRef layout=ContentRef.read(slot.get("layout_ref"));Map<String,Object> nativeLayout=store.readJson(layout);BigInteger bits=scalarBits(value,nativeLayout);
            evidence.add(Json.obj("parameter_id",parameter.id(),"actual_value_ref",declared.get("typed_value_ref"),"native_layout_ref",layout.wire(),"native_bits_hex",bits.toString(16)));
            for(Object raw:Json.array(slot.get("pieces"))){Map<String,Object> piece=Json.object(raw),location=Json.object(piece.get("location"));int width=number(piece.get("bit_width")).intValueExact(),offset=number(piece.get("byte_offset")).intValueExact()*8+number(piece.get("bit_offset")).intValueExact();require(width>0&&width<=128&&offset>=0&&offset+width<=number(Json.object(nativeLayout.get("native")).get("size")).intValueExact()*8,"Exact native argument piece escapes typed layout");BigInteger field=bits.shiftRight(offset).and(mask(width));int extWidth=width;
                String extension=Json.text(piece.get("extension"));switch(extension){case "NONE"->{}case "ZERO_EXTEND_32","SIGN_EXTEND_32"->extWidth=32;case "SIGN_EXTEND_32_TO_64","ZERO_EXTEND_32_SIGN_EXTEND_64","NAN_BOX_F32"->extWidth=64;default->throw new AicException("E_ABI_MISMATCH","Actual argument extension unavailable");}
                if(extension.equals("NAN_BOX_F32")||extension.startsWith("SIGN_EXTEND")&&field.testBit(width-1)||extension.equals("ZERO_EXTEND_32_SIGN_EXTEND_64")&&width==32&&field.testBit(31))field=field.or(mask(extWidth).xor(mask(width)));
                if("REGISTER".equals(location.get("kind"))){String name=Json.text(location.get("register_id")),bank=Json.text(location.get("bank"));int low=number(location.get("bit_low")).intValueExact();int carrier=bank.equals("GP")||target==Target.T_LR?64:128;require(low>=0&&low+extWidth<=carrier,"Actual ABI register piece escapes carrier");RegisterValue prior=registers.get(name);require(prior==null||prior.bank().equals(bank),"Conflicting ABI register carrier banks");BigInteger merged=(prior==null?BigInteger.ZERO:prior.bits()).or(field.shiftLeft(low));registers.put(name,new RegisterValue(name,bank,carrier,merged));}
                else if("STACK".equals(location.get("kind"))){long at=R8Budget.unsigned(location.get("offset_bytes"));int size=number(location.get("size_bytes")).intValueExact();require(size>0&&size<=16&&at<=R8Budget.unsigned(placement.get("stack_bytes"))-size,"Actual stack argument exceeds caller frame");stack.add(new StackValue(at,size,field));}
                else throw new AicException("E_ABI_MISMATCH","Actual fixed caller ABI carrier unavailable");
            }
        }
        return new Arguments(List.copyOf(registers.values()),List.copyOf(stack),registers.values().stream().anyMatch(r->!r.bank().equals("GP")),List.copyOf(evidence));
    }

    private static BigInteger scalarBits(R8LogicalValue.Value value,Map<String,Object> layout){
        require("NativeAbiLayout".equals(layout.get("kind"))&&value.type().id().equals(layout.get("logical_type_id"))&&value instanceof R8LogicalValue.Numeric,"Actual composite/managed native consumer conversion requires typed layout producer");
        var numeric=(R8LogicalValue.Numeric)value;require(numeric.value() instanceof R8NumericValue.Scalar,"Actual vector native consumer conversion unavailable");var scalar=(R8NumericValue.Scalar)numeric.value();
        Map<String,Object> nativeType=Json.object(layout.get("native")),conversion=Json.object(layout.get("conversion"));int width=number(nativeType.get("bits")).intValueExact();String method=Json.text(conversion.get("conversion"));
        require(width>0&&width<=128&&Json.array(conversion.get("children")).isEmpty(),"Actual scalar native conversion extent differs");
        return switch(method){
            case "EXACT_BITS","FLOAT_BITS"->{require(width==scalar.type().width(),"Actual scalar native bit conversion width differs");yield scalar.bits();}
            case "BOOL_01"->{require(scalar.type().kind()==R8NumericValue.Kind.BOOL,"Actual bool conversion type differs");yield scalar.bits();}
            case "CHECKED_INTEGER"->{require(scalar.type().kind()==R8NumericValue.Kind.INT,"Actual integer conversion type differs");boolean signed=Boolean.TRUE.equals(nativeType.get("signed"));BigInteger min=signed?BigInteger.ONE.shiftLeft(width-1).negate():BigInteger.ZERO,max=signed?mask(width-1):mask(width),actual=scalar.integerValue();require(actual.compareTo(min)>=0&&actual.compareTo(max)<=0,"Actual consumer integer native conversion exceeds approved range");yield actual.and(mask(width));}
            default->throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual consumer scalar conversion contract unavailable: "+method);
        };
    }

    private void word(String macro,Map<String,Operand> operands){body.addAll(R8MirForms.expand(target,macro,operands,this::id,List.of(source.artifactId()),List.of()));}
    private Instruction direct(String form,Map<String,Operand> operands){Instruction i=R8MirForms.direct(target,form,operands,id(),List.of(source.artifactId()),List.of());body.add(i);return i;}
    private void literal(Reg register,BigInteger bits){word("LITERAL",Map.of("d",register,"value",new Imm(bits.and(MASK64),64,"BIT_PATTERN")));}
    private Mem stackAt(long offset,int width){return new Mem(sp().register(),null,1,BigInteger.valueOf(offset),width,width/8,"STACK","BASE_ONLY");}
    private void emitArguments(Arguments arguments){
        Reg temp=temporary();for(StackValue value:arguments.stack())for(int i=0;i<value.bytes();i++){literal(temp,value.bits().shiftRight(i*8).and(mask(8)));word("STORE_BYTE",Map.of("address",stackAt(value.offset()+i,8),"a",temp));}
        for(RegisterValue register:arguments.registers())if(!register.bank().equals("GP")){
            long at=physicalFrame.slot("consumer-abi-carrier").offset();String name=register.name();if(target==Target.T_LR&&name.matches("fa[0-7]"))name="f"+(10+Integer.parseInt(name.substring(2)));literal(temp,register.bits());word("STORE_WORD",Map.of("address",stackAt(at,64),"a",temp));
            if(register.width()==128){literal(temp,register.bits().shiftRight(64));word("STORE_WORD",Map.of("address",stackAt(at+8,64),"a",temp));}
            Reg physical=new Reg(R8MirForms.physical(name,register.width(),x86()?"XMM":"FPR"));
            if(x86())direct("sse2.movdqu.load/128/RM",Map.of("dest",physical,"src",stackAt(at,128)));else if(target==Target.T_LR)direct("fld",Map.of("rd",physical,"address",stackAt(at,64)));else direct("ldr.q.unsignedoff",Map.of("rt",physical,"address",stackAt(at,128)));
        }
        for(RegisterValue register:arguments.registers())if(register.bank().equals("GP")){String name=register.name();if(target==Target.T_LR&&name.matches("a[0-7]"))name="x"+(10+Integer.parseInt(name.substring(1)));literal(gp(name),register.bits());}
    }

    private void emitCall(){String kind=switch(target){case T_LX->"R_X86_64_PLT32";case T_LA->"R_AARCH64_CALL26";case T_LR->"R_RISCV_CALL_PLT";case T_WX->"IMAGE_REL_AMD64_REL32";case T_WA->"IMAGE_REL_ARM64_BRANCH26";case T_MX->"X86_64_RELOC_BRANCH";case T_MA->"ARM64_RELOC_BRANCH26";};
        String relocation=id(),form,role,anchor,pair=null;Symbol symbol=new Symbol(callee,relocation);Instruction instruction;
        if(x86()){form="call.rel32/rel32";role="target";anchor="NEXT_INSTRUCTION";instruction=direct(form,Map.of(role,symbol));}
        else if(target==Target.T_LR){form="auipc";role="address_high";anchor="PAIRED_ANCHOR";pair=id();instruction=direct(form,Map.of("rd",gp("x1"),role,symbol));direct("jalr",Map.of("rd",gp("x1"),"rs1",gp("x1"),"imm12",new Imm(BigInteger.ZERO,12,"SIGNED")));}
        else{form="bl";role="pc_target";anchor="INSTRUCTION_START";instruction=direct(form,Map.of(role,symbol));}
        fixups.add(new Fixup(relocation,Json.obj("kind","INSTRUCTION","mir_id",instruction.id(),"opcode_id",form,"operand_role",role),kind,callee,BigInteger.ZERO,anchor,pair,false));
    }

    private R8ObjectModel.Symbol defined(String id,String name,String binding,String visibility,String kind,String section,long offset,long size){return new R8ObjectModel.Symbol(id,name,binding,visibility,kind,"SECTION",section,offset,size,kind.equals("FUNCTION")?16:1,null,null,Map.of());}
    private void relocation(Map<String,Object> intent,String form){String kind=Json.text(intent.get("kind"));Map<String,Object> row=R8Product.current().linesAsset("DP13_FinalRelocationRegistry.jsonl").stream().filter(r->target.id.equals(r.get("target"))&&kind.equals(r.get("name"))).findFirst().orElseThrow();
        BigInteger mask=BigInteger.ZERO;for(Object raw:Json.array(intent.get("bitfield"))){Map<String,Object> slice=Json.object(raw);int start=number(slice.get("byte_offset")).intValueExact()*8+number(slice.get("bit_offset")).intValueExact();mask=mask.or(mask(number(slice.get("width")).intValueExact()).shiftLeft(start));}
        Map<String,Object> group=Json.object(intent.get("pair_group"));String pair="KNOWN".equals(group.get("state"))?Json.text(group.get("value")):null;int order=pair==null?0:(int)relocations.stream().filter(r->pair.equals(r.pairGroup())).count();
        relocations.add(new R8ObjectModel.Relocation(Json.text(intent.get("id")),Json.text(intent.get("section_id")),R8Budget.unsigned(intent.get("offset")),kind,Json.text(intent.get("target_symbol_id")),number(intent.get("addend")),number(intent.get("width")).intValueExact(),mask,Json.text(Json.object(intent.get("pc_anchor")).get("kind")),pair,order,form,row,intent));
    }
    private void metadataFix(String section,long offset,String targetSymbol,String kind,BigInteger addend,String anchor,String pair,boolean signed){
        relocation(Json.obj("id",id(),"kind",kind,"target_symbol_id",targetSymbol,"section_id",section,"offset",Long.toString(offset),"bitfield",List.of(Json.obj("byte_offset","0","bit_offset","0","width","32","value_lsb","0")),"width","32","signedness",signed?"SIGNED":"UNSIGNED","addend",addend.toString(),"pc_anchor",Json.obj("kind",anchor,"anchor_id",R8EvidenceStore.na("Actual metadata field anchor"),"bias","0"),"range",Json.obj("min",signed?"-2147483648":"0","max",signed?"2147483647":"4294967295"),"alignment","1","pair_group",pair==null?R8EvidenceStore.na("No native metadata pair"):R8EvidenceStore.known(pair),"relaxation_allowed",false),"NATIVE_FRAME_METADATA");
    }
    private void metadata(R8FrameMetadata.Function function){
        if(!windows()){
            R8DwarfFrame.Encoded frame=R8DwarfFrame.encode(function,check,budget.cap("artifact_bytes"),0);String section="consumer-eh";sections.add(new R8ObjectModel.Section(section,mach()?"__eh_frame":".eh_frame",mach()?"__TEXT":null,"UNWIND",8,frame.frame().length,frame.frame(),Set.of("READ"),null,Map.of()));
            for(var field:frame.fields()){String targetSymbol=main;if(field.role().equals("FIELD_ANCHOR")){targetSymbol=id();symbols.add(defined(targetSymbol,nativeName(targetSymbol),"LOCAL","DEFAULT","NOTYPE",section,field.offset(),0));}else require(field.role().equals("FUNCTION"),"Unadmitted consumer unwind pointer role");metadataFix(section,field.offset(),targetSymbol,field.kind(),field.addend(),field.pcAnchor(),field.pairGroup(),true);}
        }else{
            var fragments=R8WindowsUnwind.windows(function,check,budget.cap("artifact_bytes"),budget.cap("artifact_bytes"));ByteArrayOutputStream xdata=new ByteArrayOutputStream(),pdata=new ByteArrayOutputStream();List<String> xdataIds=new ArrayList<>();List<Long> xoffsets=new ArrayList<>(),poffsets=new ArrayList<>();
            for(var fragment:fragments){long x=xdata.size(),p=pdata.size();String xid=id();xoffsets.add(x);poffsets.add(p);xdata.writeBytes(fragment.xdata());pdata.writeBytes(fragment.pdata());symbols.add(defined(xid,xid,"LOCAL","DEFAULT","OBJECT","consumer-xdata",x,fragment.xdata().length));xdataIds.add(xid);}
            sections.add(new R8ObjectModel.Section("consumer-xdata",".xdata",null,"UNWIND",4,xdata.size(),xdata.toByteArray(),Set.of("READ"),null,Map.of()));sections.add(new R8ObjectModel.Section("consumer-pdata",".pdata",null,"UNWIND",4,pdata.size(),pdata.toByteArray(),Set.of("READ"),null,Map.of()));
            String kind=target==Target.T_WX?"IMAGE_REL_AMD64_ADDR32NB":"IMAGE_REL_ARM64_ADDR32NB";
            for(int i=0;i<fragments.size();i++){var fragment=fragments.get(i);windowsFields(fragment.xdataFields(),"consumer-xdata",xoffsets.get(i),xdataIds,kind);windowsFields(fragment.pdataFields(),"consumer-pdata",poffsets.get(i),xdataIds,kind);}
        }
    }
    private void windowsFields(List<R8FrameMetadata.WindowsField> fields,String section,long base,List<String> xdata,String kind){for(var field:fields){String symbol;if(field.role().equals("XDATA_FRAGMENT"))symbol=xdata.get(field.fragmentIndex());else{require(field.role().equals("FUNCTION_OFFSET"),"Unadmitted consumer Windows unwind pointer");symbol=field.functionOffset()==0?main:id();if(!symbol.equals(main))symbols.add(defined(symbol,symbol,"LOCAL","DEFAULT","NOTYPE",code,field.functionOffset(),0));}metadataFix(section,base+field.offset(),symbol,kind,BigInteger.ZERO,"ABSOLUTE",null,false);}}
}
