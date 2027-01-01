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
                 ContentRef machine,ContentRef frame,ContentRef original,ContentRef export,ContentRef format,ContentRef sourceMap,
                 R8NativeSectionProducer.SymbolSpec stackProbe,ContentRef stackProbeContract){
        R8NativeLinkStaging.Source staging(){return new R8NativeLinkStaging.Source(unit.id(),object,format,sourceMap);}
    }
    private record Export(R8NativeLinkBindings.ObjectEvidence owner,R8NativeSectionProducer.ExportBinding binding,
                          R8ObjectWriter.SymbolInput symbol,ContentRef physical,Map<String,Object> placement){ }
    private record RegisterValue(String name,String bank,int width,BigInteger bits,String pointerSlot){ }
    private record StackValue(long offset,int bytes,BigInteger bits,String pointerSlot){ }
    private record CopyValue(String parameter,String slot,int bytes,long alignment,BigInteger bits,boolean returned,ContentRef layout){ }
    private record Arguments(List<RegisterValue> registers,List<StackValue> stack,List<CopyValue> copies,boolean hasFp,List<Map<String,Object>> evidence){ }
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
    private static boolean aggregate(R8TypedCore.Type type){return Set.of(R8TypedCore.TypeKind.ARRAY,R8TypedCore.TypeKind.VECTOR,R8TypedCore.TypeKind.RECORD,R8TypedCore.TypeKind.TUPLE,R8TypedCore.TypeKind.UNION,R8TypedCore.TypeKind.VARIANT).contains(type.kind());}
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
        require("ForeignNativePlacement/2".equals(placement.get("kind"))&&target.id.equals(placement.get("target"))&&!Boolean.TRUE.equals(placement.get("variadic")),"Actual independent variadic caller requires explicit promoted argument population");
        require(function.signature().parameters().size()==values.size()&&values.size()==input.arguments().size(),"Actual caller input argument population differs from the public signature");
        byte[] signature=Json.canonicalBytes(R8ForeignBinding.wire(function.signature().syntax()),budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check);
        require(input.signature().sha256().equals(Archive.sha256(signature)),"Fixed typed input signature differs from original export declaration");
        var context=originalObjects.stream().filter(o->o.actual()==export.owner()).findFirst().orElseThrow().encoded().lower().context();
        Arguments arguments=arguments(placement,context.accepted().graph(),function,input,values);
        var installation=context.actualPlatform().compilerInstallation();Map<String,Object> stack=store.readJson(installation.stack().installedTargetRuntime());
        R8NativeCompilerPreflight.Probe selectedProbe=R8NativeStackProfilePublisher.consumerProbe(store,installation,budget,prefix,check);
        ContentRef probeContract=selectedProbe==null?ContentRef.notCreated("No selected installed target stack probe"):selectedProbe.contract();
        source=evidence("caller-source",Json.obj("kind","ACTUAL_NATIVE_CONSUMER_SOURCE","state","COMPILE_PLAN","identity",store.identity().wire(),
                "original_artifact_ref",original.wire(),"actual_original_object_ref",export.owner().emitted().objectRef().wire(),"actual_export_ref",export.binding().proof().wire(),"native_export_name",export.binding().nativeName(),
                "physical_signature_ref",export.physical().wire(),"fixed_input_id",input.inputId(),"entry_id",input.entryId(),"signature_ref",input.signature().wire(),"actual_argument_sources",arguments.evidence(),"dependency_lock_ref",dependencyLock.wire(),"dependency_id",dependencyId,"stack_probe_contract_ref",probeContract.wire()));
        List<R8AbiFramePlan.SlotDemand> slots=new ArrayList<>();
        if(arguments.hasFp())slots.add(new R8AbiFramePlan.SlotDemand("consumer-abi-carrier",R8AbiFramePlan.SlotKind.LOCAL,16,16,null,source.artifactId()));
        for(CopyValue copy:arguments.copies())slots.add(new R8AbiFramePlan.SlotDemand(copy.slot(),copy.returned()?R8AbiFramePlan.SlotKind.SRET:R8AbiFramePlan.SlotKind.NATIVE_COPY,copy.bytes(),copy.alignment(),null,source.artifactId()));
        long outgoing=R8Budget.unsigned(placement.get("stack_bytes")),alignment=R8Budget.unsigned(placement.get("stack_alignment"));
        physicalFrame=R8AbiFramePlan.plan(new R8AbiFramePlan.Request(target,Json.text(profile.get("sha256")),main,export.physical().sha256(),source.artifactId(),main+"-begin",main+"-end",List.of(main+"-epilogue"),
                new R8AbiFramePlan.EntryAlignment(R8Budget.unsigned(stack.get("entry_modulus")),R8Budget.unsigned(stack.get("entry_residue")),installation.stack().installedTargetRuntime().artifactId()),slots,List.of(),true,false,false,outgoing,alignment,
                R8Budget.unsigned(stack.get("stack_bound_bytes")),R8Budget.unsigned(stack.get("page_size_bytes")),selectedProbe==null?null:selectedProbe.contract().artifactId(),source.artifactId(),source.artifactId()),check);
        R8NativeFrameLowering.ProbeBinding frameProbe=null;R8NativeSectionProducer.SymbolSpec stackProbe=null;
        if(physicalFrame.probe().kind()==R8AbiFramePlan.ProbeKind.NATIVE_HELPER){
            require(selectedProbe!=null,"Actual approved target stack-probe contract unavailable");stackProbe=selectedProbe.symbol();
            String relocation=target==Target.T_WX?"IMAGE_REL_AMD64_REL32":"IMAGE_REL_ARM64_BRANCH26";
            frameProbe=new R8NativeFrameLowering.ProbeBinding(selectedProbe.contract().artifactId(),stackProbe.id(),relocation);
        }
        R8NativeFrameLowering.Emission frame=R8NativeFrameLowering.emit(physicalFrame,frameProbe,this::id,check);
        fixups.addAll(frame.fixups());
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
        if(stackProbe!=null)symbols.add(new R8ObjectModel.Symbol(stackProbe.id(),stackProbe.name(),stackProbe.binding(),stackProbe.visibility(),stackProbe.kind(),"UNDEFINED",null,0,0,1,null,null,stackProbe.attributes()));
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
        var returnType=function.signature().resultType();
        ContentRef returnLayout=returnLayout(placement,returnType);
        var typePopulation=new LinkedHashMap<String,Object>();
        if(returnType!=null)retainReturnType(context.accepted().graph(),returnType,typePopulation,check);
        ContentRef logicalReturn=evidence("caller-return-types",Json.obj("kind","ACTUAL_NATIVE_CONSUMER_RETURN_TYPES","signature_ref",input.signature().wire(),"typed_ir_ref",context.accepted().typedRef().wire(),"actual_caller_source_ref",source.wire(),"result_type_id",returnType==null?"void":returnType.id(),"types",typePopulation));
        ContentRef placementRef=ContentRef.read(store.readJson(export.physical()).get("actual_native_placement_ref"));
        store.verifyPresent(placementRef);
        List<String> requiredChecks=new ArrayList<>(List.of("ARGUMENT_CLASS","RETURN_CLASS","LAYOUT","STACK_ALIGNMENT","NONVOLATILE_GP","NONVOLATILE_FP_CONTROL","CALL_CONVENTION"));
        boolean aggregate=function.signature().parameters().stream().anyMatch(p->aggregate(p.type()))
                ||function.signature().resultType()!=null&&aggregate(function.signature().resultType());
        if(aggregate)requiredChecks.add("AGGREGATE");
        ContentRef abiPlan=evidence("caller-abi",Json.obj("kind","ACTUAL_NATIVE_CONSUMER_WITNESS_PLAN","target_id",target.id,"abi",R8Product.current().target(target).abi(),"signature_ref",input.signature().wire(),"result_type_id",function.signature().resultType()==null?"void":function.signature().resultType().id(),"required_checks",requiredChecks,"actual_caller_source_ref",source.wire(),"actual_caller_machine_ref",machineRef.wire(),"actual_caller_object_ref",object.wire(),"before_call_symbol",nativeName("aic_consumer_before_call"),"after_call_symbol",nativeName("aic_consumer_after_call"),"actual_argument_registers",arguments.registers().stream().map(a->carrierEvidence(Json.obj("register_id",a.name(),"bank",a.bank(),"width_bits",Integer.toString(a.width())),a.bits(),a.pointerSlot())).toList(),"actual_argument_stack",arguments.stack().stream().map(a->carrierEvidence(Json.obj("offset",Long.toString(a.offset()),"size",Integer.toString(a.bytes())),a.bits(),a.pointerSlot())).toList(),"actual_native_placement_ref",placementRef.wire(),"actual_result_native_layout_ref",returnLayout.wire(),"actual_result_type_population_ref",logicalReturn.wire(),"actual_return_placement",placement.get("returns"),"actual_hidden_return_placement",placement.get("hidden_return"),"actual_copy_regions",arguments.copies().stream().map(c->Json.obj("parameter_id",c.parameter(),"offset",Long.toString(physicalFrame.slot(c.slot()).offset()),"size",Integer.toString(c.bytes()),"alignment",Long.toString(c.alignment()),"return_buffer",c.returned(),"native_layout_ref",c.layout().wire(),"initial_bits_hex",c.bits().toString(16))).toList()));
        Map<String,R8StaticLinker.Linkage> linkage=new LinkedHashMap<>();for(var symbol:symbols)if(!symbol.binding().equals("LOCAL")&&(stackProbe==null||!symbol.id().equals(stackProbe.id())))linkage.put(symbol.id(),new R8StaticLinker.Linkage(symbol.id().equals(callee)?dependencyVersion:"1",installation.abi().sha256(),symbol.id().equals(callee)?input.signature().sha256():export.physical().sha256(),symbol.id().equals(callee),false,symbol.id().equals(callee)?dependencyId:null));
        ContentRef format=retainFormat(object,actual,written,observation,machineRef,frameRef,installation.abiProfile(),
                Json.object(store.readJson(export.owner().emitted().formatRef()).get("format_profile")),dependencyLock,input.signature(),stackProbe);
        ContentRef sourceMap=evidence("caller-source-map",Json.obj("object_ref",object.wire(),"format_record_ref",format.wire(),"machine_ref",machineRef.wire(),"source_ref",source.wire()));
        return new Built(object,source,abiPlan,objectPlan,written,new R8StaticLinker.ObjectUnit(prefix,objectPlan,actual,linkage),observation,machineRef,frameRef,original,export.binding().proof(),format,sourceMap,stackProbe,probeContract);
    }

    private ContentRef retainFormat(ContentRef object,byte[] actual,R8ObjectModel.Written written,Map<String,Object> observation,ContentRef machine,ContentRef frame,
            Map<String,Object> abi,Map<String,Object> formatProfile,ContentRef dependency,ContentRef signature,R8NativeSectionProducer.SymbolSpec nativeProbe){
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
        for(var symbol:symbols){ContentRef symbolDependency=nativeProbe!=null&&symbol.id().equals(nativeProbe.id())?nativeProbe.dependency():dependency;ContentRef symbolSignature=nativeProbe!=null&&symbol.id().equals(nativeProbe.id())?nativeProbe.signature():signature;Map<String,Object> symbolAbi=nativeProbe!=null&&symbol.id().equals(nativeProbe.id())?nativeProbe.abiProfile():abi;
            Map<String,Object> definition=symbol.definition().equals("DEFINED")||symbol.definition().equals("SECTION")?Json.obj("kind","DEFINED","section_id",symbol.sectionId(),"offset",Long.toString(symbol.offset()),"size",Long.toString(symbol.size()),"alignment",Long.toString(symbol.alignment())):Json.obj("kind","UNDEFINED","dependency_ref",symbolDependency.wire(),"signature_ref",symbolSignature.wire(),"required",true);
            symbolRecords.add(Json.obj("id",symbol.id(),"name",symbol.name(),"binding",symbol.binding(),"visibility",symbol.visibility(),"type",symbol.kind(),"abi_profile",symbolAbi,"definition",definition,"source_ref",source.wire()));}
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

    private Arguments arguments(Map<String,Object> placement,R8TypedCore.Graph graph,R8TypedCore.Function function,R8RequestOracle.Input input,List<R8LogicalValue.Value> values){
        List<Object> placed=Json.array(placement.get("arguments"));require(placed.size()==values.size(),"Actual physical caller argument count differs");
        Map<String,RegisterValue> registers=new LinkedHashMap<>();List<StackValue> stack=new ArrayList<>();List<Map<String,Object>> evidence=new ArrayList<>();List<CopyValue> copies=new ArrayList<>();
        Map<String,Map<String,Object>> copyPlans=new LinkedHashMap<>();for(Object raw:Json.array(placement.get("copies"))){Map<String,Object> copy=Json.object(raw);require(copyPlans.putIfAbsent(Json.text(copy.get("parameter_id")),copy)==null,"Duplicate actual ABI copy plan");}
        if(placement.get("hidden_return")!=null){
            Map<String,Object> hidden=Json.object(placement.get("hidden_return"));String parameter=Json.text(hidden.get("param_id"));ContentRef layout=ContentRef.read(hidden.get("native_layout_ref"));
            require(function.signature().resultType()!=null&&function.signature().resultType().id().equals(hidden.get("type_id")),"Actual hidden return type differs");
            CopyValue copy=copyValue(parameter,copyPlans.remove(parameter),layout,BigInteger.ZERO,true,copies.size());copies.add(copy);
            pointerCarrier(hidden,copy.slot(),registers,stack,placement);
        }
        for(int i=0;i<values.size();i++){
            check.check();var parameter=function.signature().parameters().get(i);Map<String,Object> slot=Json.object(placed.get(i)),declared=input.arguments().get(i);var value=values.get(i);
            require(parameter.id().equals(slot.get("parameter_id"))&&parameter.id().equals(declared.get("parameter_id"))&&parameter.type()==value.type()&&parameter.type().id().equals(slot.get("type_id")),"Actual caller parameter identity differs");
            ContentRef layout=ContentRef.read(slot.get("layout_ref"));Map<String,Object> nativeLayout=store.readJson(layout);BigInteger bits=nativeBits(graph,value,nativeLayout);
            evidence.add(Json.obj("parameter_id",parameter.id(),"actual_value_ref",declared.get("typed_value_ref"),"native_layout_ref",layout.wire(),"native_bits_hex",bits.toString(16)));
            if(Boolean.TRUE.equals(slot.get("indirect"))){
                CopyValue copy=copyValue(parameter.id(),copyPlans.remove(parameter.id()),layout,bits,false,copies.size());copies.add(copy);
                List<Object> pieces=Json.array(slot.get("pieces"));require(pieces.size()==1,"Actual indirect argument must have one pointer carrier");pointerCarrier(Json.object(pieces.get(0)),copy.slot(),registers,stack,placement);continue;
            }
            require(!copyPlans.containsKey(parameter.id()),"Unexpected native copy for direct argument");
            int imageWidth=Math.multiplyExact(nativeBytes(Json.object(nativeLayout.get("native"))),8);
            for(Object raw:Json.array(slot.get("pieces"))){Map<String,Object> piece=Json.object(raw),location=Json.object(piece.get("location"));int width=number(piece.get("bit_width")).intValueExact(),offset=Math.addExact(Math.multiplyExact(number(piece.get("byte_offset")).intValueExact(),8),number(piece.get("bit_offset")).intValueExact());require(width>0&&offset>=0&&offset<=imageWidth-width,"Exact native argument piece escapes typed layout");BigInteger field=bits.shiftRight(offset).and(mask(width));int extWidth=width;
                String extension=Json.text(piece.get("extension"));switch(extension){case "NONE"->{}case "ZERO_EXTEND_32","SIGN_EXTEND_32"->extWidth=Math.max(width,32);case "SIGN_EXTEND_32_TO_64","ZERO_EXTEND_32_SIGN_EXTEND_64","NAN_BOX_F32"->extWidth=Math.max(width,64);default->throw new AicException("E_ABI_MISMATCH","Actual argument extension unavailable");}
                if(extension.equals("NAN_BOX_F32")||extension.startsWith("SIGN_EXTEND")&&field.testBit(width-1)||extension.equals("ZERO_EXTEND_32_SIGN_EXTEND_64")&&width==32&&field.testBit(31))field=field.or(mask(extWidth).xor(mask(width)));
                if("REGISTER".equals(location.get("kind"))){String name=Json.text(location.get("register_id")),bank=Json.text(location.get("bank"));int low=number(location.get("bit_low")).intValueExact();int carrier=bank.equals("GP")||target==Target.T_LR?64:128;require(low>=0&&low+extWidth<=carrier,"Actual ABI register piece escapes carrier");RegisterValue prior=registers.get(name);require(prior==null||prior.bank().equals(bank)&&prior.pointerSlot()==null,"Conflicting ABI register carrier banks");BigInteger merged=(prior==null?BigInteger.ZERO:prior.bits()).or(field.shiftLeft(low));registers.put(name,new RegisterValue(name,bank,carrier,merged,null));}
                else if("STACK".equals(location.get("kind"))){long at=R8Budget.unsigned(location.get("offset_bytes"));int size=number(location.get("size_bytes")).intValueExact();require(size>0&&extWidth<=Math.multiplyExact(size,8)&&at<=R8Budget.unsigned(placement.get("stack_bytes"))-size,"Actual stack argument exceeds caller frame");stack.add(new StackValue(at,size,field,null));}
                else throw new AicException("E_ABI_MISMATCH","Actual fixed caller ABI carrier unavailable");
            }
        }
        require(copyPlans.isEmpty(),"Actual ABI copy plan has no caller value or return buffer");
        return new Arguments(List.copyOf(registers.values()),List.copyOf(stack),List.copyOf(copies),registers.values().stream().anyMatch(r->!r.bank().equals("GP")),List.copyOf(evidence));
    }

    private CopyValue copyValue(String parameter,Map<String,Object> copy,ContentRef layout,BigInteger bits,boolean returned,int index){
        require(copy!=null&&parameter.equals(copy.get("parameter_id"))&&Boolean.valueOf(returned).equals(copy.get("return_buffer")),"Actual ABI copy role differs");
        int extent=number(copy.get("extent")).intValueExact();long alignment=R8Budget.unsigned(copy.get("alignment"));
        require(extent>0&&extent==nativeBytes(Json.object(store.readJson(layout).get("native")))&&alignment>0&&(alignment&(alignment-1))==0&&bits.signum()>=0&&bits.bitLength()<=Math.multiplyExact(extent,8),"Actual ABI copy extent or value differs");
        return new CopyValue(parameter,"consumer-native-copy-"+index,extent,alignment,bits,returned,layout);
    }
    private void pointerCarrier(Map<String,Object> piece,String slot,Map<String,RegisterValue> registers,List<StackValue> stack,Map<String,Object> placement){
        Map<String,Object> location=Json.object(piece.get("location"));
        require(Set.of("INDIRECT","HIDDEN_RETURN").contains(piece.get("abi_class"))&&number(piece.get("byte_offset")).signum()==0&&number(piece.get("bit_offset")).signum()==0&&number(piece.get("bit_width")).intValueExact()==64&&"NONE".equals(piece.get("extension")),"Actual ABI pointer carrier differs");
        if("REGISTER".equals(location.get("kind"))){String name=Json.text(location.get("register_id"));require("GP".equals(location.get("bank"))&&number(location.get("bit_low")).signum()==0&&number(location.get("width_bits")).intValueExact()==64&&registers.putIfAbsent(name,new RegisterValue(name,"GP",64,BigInteger.ZERO,slot))==null,"Actual ABI pointer register conflicts");}
        else if("STACK".equals(location.get("kind"))){long at=R8Budget.unsigned(location.get("offset_bytes"));int size=number(location.get("size_bytes")).intValueExact();require(size==8&&at<=R8Budget.unsigned(placement.get("stack_bytes"))-8,"Actual indirect pointer stack extent differs");stack.add(new StackValue(at,size,BigInteger.ZERO,slot));}
        else throw new AicException("E_ABI_MISMATCH","Actual indirect pointer location unavailable");
    }
    private Map<String,Object> carrierEvidence(Map<String,Object> row,BigInteger bits,String pointerSlot){Map<String,Object> actual=new LinkedHashMap<>(row);if(pointerSlot==null)actual.put("bits_hex",bits.toString(16));else actual.put("call_sp_relative_pointer",Long.toString(physicalFrame.slot(pointerSlot).offset()));return actual;}

    private ContentRef returnLayout(Map<String,Object> placement,R8TypedCore.Type type){
        var pieces=new ArrayList<Map<String,Object>>();
        for(Object raw:Json.array(placement.get("returns")))pieces.add(Json.object(raw));
        if(placement.get("hidden_return")!=null)pieces.add(Json.object(placement.get("hidden_return")));
        if(type==null||type.isVoid()){
            require(pieces.isEmpty(),"Void native return has nonempty ABI placement");
            return ContentRef.notCreated("Void native return does not have an ABI value layout");
        }
        if(pieces.isEmpty())return ContentRef.notCreated("No carrier exists for the selected empty native return");
        ContentRef layout=ContentRef.read(pieces.get(0).get("native_layout_ref"));store.verifyPresent(layout);
        for(var piece:pieces)require(type.id().equals(piece.get("type_id"))&&layout.wire().equals(piece.get("native_layout_ref")),"Actual return ABI piece layout differs");
        return layout;
    }
    static void retainReturnType(R8TypedCore.Graph graph,R8TypedCore.Type type,Map<String,Object> byId,R8SymbolJson.Checkpoint check){
        check.check();if(byId.containsKey(type.id()))return;
        var row=new LinkedHashMap<String,Object>();
        row.put("type_id",type.id());row.put("kind",type.kind().name());row.put("declaration",R8ForeignBinding.wire(type.syntax()));
        switch(type.kind()){
            case INT->{row.put("width_bits",Integer.toString(type.width()));row.put("signed",type.signed());}
            case FLOAT->row.put("width_bits",Integer.toString(type.width()));
            case BOOL->row.put("width_bits","1");
            case ARRAY,VECTOR->{row.put("element_type_id",type.elementTypeId());row.put("element_count",type.field(type.kind()==R8TypedCore.TypeKind.ARRAY?"length":"lane_count"));}
            case RECORD,TUPLE,UNION,VARIANT->{row.put("components",type.components().stream().map(c->Json.obj("id",c.id(),"type_id",c.typeId(),"tag",c.tag()==null?null:c.tag().toString())).toList());if(type.kind()==R8TypedCore.TypeKind.VARIANT)row.put("tag_type_id",type.field("tag_type"));}
            default->{}
        }
        byId.put(type.id(),row);
        if(type.kind()==R8TypedCore.TypeKind.ARRAY||type.kind()==R8TypedCore.TypeKind.VECTOR)retainReturnType(graph,graph.type(type.elementTypeId()),byId,check);
        if(type.kind()==R8TypedCore.TypeKind.VARIANT)retainReturnType(graph,graph.type(type.field("tag_type")),byId,check);
        for(var component:type.components())if(component.typeId()!=null)retainReturnType(graph,graph.type(component.typeId()),byId,check);
    }
    private int nativeBytes(Map<String,Object> nativeType){long bytes=R8Budget.unsigned(nativeType.get("size"));require(bytes<=Math.min(budget.cap("native_memory"),budget.cap("per_file_bytes"))&&bytes<=Integer.MAX_VALUE/8,"Actual native consumer value extent exceeds bounded image");require("LE".equals(nativeType.get("endian")),"Actual native consumer byte order differs");return Math.toIntExact(bytes);}
    private BigInteger nativeBits(R8TypedCore.Graph graph,R8LogicalValue.Value value,Map<String,Object> layout){
        require("NativeAbiLayout".equals(layout.get("kind"))&&value.type().id().equals(layout.get("logical_type_id")),"Actual logical to native consumer layout differs");
        Map<String,Object> nativeType=Json.object(layout.get("native"));byte[] image=new byte[nativeBytes(nativeType)];
        writeValue(graph,value,nativeType,Json.object(layout.get("conversion")),0,image,new BitSet());
        byte[] bigEndian=new byte[image.length];for(int i=0;i<image.length;i++)bigEndian[image.length-1-i]=image[i];return new BigInteger(1,bigEndian);
    }
    private record NativeSelection(Map<String,Object> type,int bitOffset,Integer width){}
    private NativeSelection selectNative(Map<String,Object> root,List<Object> path,int base){
        Map<String,Object> current=root;int offset=base;Integer width=null;
        for(Object raw:path){String step=Json.text(raw);require(width==null,"Native consumer path traverses a bitfield");String kind=Json.text(current.get("kind"));
            if(Set.of("STRUCT","UNION").contains(kind)){
                List<Map<String,Object>> fields=Json.array(current.get("members")).stream().map(Json::object).filter(field->step.equals(field.get("id"))).toList();require(fields.size()==1,"Actual native consumer member identity differs");Map<String,Object> field=fields.get(0);
                offset=Math.addExact(offset,Math.multiplyExact(number(field.get("offset")).intValueExact(),8));if(field.get("bit_low")!=null){offset=Math.addExact(offset,number(field.get("bit_low")).intValueExact());width=number(field.get("bit_width")).intValueExact();}current=Json.object(field.get("type"));
            }else if(Set.of("ARRAY","VECTOR").contains(kind)){
                int index=Integer.parseInt(step);require(step.equals(Integer.toString(index))&&index>=0&&BigInteger.valueOf(index).compareTo(number(current.get("count")))<0,"Actual native consumer element index differs");current=Json.object(current.get("element"));offset=Math.addExact(offset,Math.multiplyExact(index,strideBits(current)));
            }else throw new AicException("E_ABI_MISMATCH","Actual native consumer path traverses a scalar");
        }
        return new NativeSelection(current,offset,width);
    }
    private int strideBits(Map<String,Object> type){long size=nativeBytes(type),alignment=R8Budget.unsigned(type.get("alignment"));require(alignment>0&&(alignment&(alignment-1))==0,"Actual native consumer alignment differs");return Math.toIntExact(Math.multiplyExact(Math.multiplyExact(Math.floorDiv(Math.addExact(size,alignment-1),alignment),alignment),8));}
    private void writeValue(R8TypedCore.Graph graph,R8LogicalValue.Value value,Map<String,Object> nativeRoot,Map<String,Object> conversion,int base,byte[] image,BitSet written){
        check.check();require(value.type().id().equals(conversion.get("logical_type_id")),"Actual native conversion logical identity differs");NativeSelection selected=selectNative(nativeRoot,Json.array(conversion.get("native_path")),base);
        Map<String,Object> nativeType=selected.type();String method=Json.text(conversion.get("conversion"));Map<String,Map<String,Object>> children=new LinkedHashMap<>();for(Object raw:Json.array(conversion.get("children"))){Map<String,Object> child=Json.object(raw);require(children.putIfAbsent(Json.text(child.get("logical_id")),Json.object(child.get("mapped")))==null,"Duplicate native conversion child");}
        if(value instanceof R8LogicalValue.Numeric numeric&&numeric.value() instanceof R8NumericValue.Scalar scalar){
            int width=selected.width()==null?number(nativeType.get("bits")).intValueExact():selected.width();require(width>0&&width<=128&&children.isEmpty(),"Actual native scalar or bitfield extent differs");writeBits(image,written,selected.bitOffset(),width,scalarBits(scalar,nativeType,width,method));return;
        }
        if(value instanceof R8LogicalValue.Numeric numeric&&numeric.value() instanceof R8NumericValue.Vector vector){
            var lane=graph.type(value.type().elementTypeId());List<R8LogicalValue.Value> lanes=vector.lanes().stream().map(v->(R8LogicalValue.Value)new R8LogicalValue.Numeric(lane,v)).toList();writeRepeated(graph,lanes,nativeType,children,method,selected.bitOffset(),image,written);return;
        }
        if(value instanceof R8LogicalValue.Sequence sequence){
            if(value.type().kind()==R8TypedCore.TypeKind.ARRAY){writeRepeated(graph,sequence.values(),nativeType,children,method,selected.bitOffset(),image,written);return;}
            require(method.equals("RECORD")&&children.size()==sequence.values().size(),"Actual native aggregate mapping differs");for(int i=0;i<sequence.values().size();i++)writeValue(graph,sequence.values().get(i),nativeType,requiredChild(children,value.type().components().get(i).id()),selected.bitOffset(),image,written);return;
        }
        if(value instanceof R8LogicalValue.Union union){require(method.equals("UNION")&&conversion.get("boundary_contract")!=null,"Actual native union active-member contract unavailable");store.verifyPresent(ContentRef.read(conversion.get("boundary_contract")));writeValue(graph,union.payload(),nativeType,requiredChild(children,union.member()),selected.bitOffset(),image,written);return;}
        if(value instanceof R8LogicalValue.Variant variant){
            require(method.equals("VARIANT")&&conversion.get("boundary_contract")!=null,"Actual native variant active-case contract unavailable");store.verifyPresent(ContentRef.read(conversion.get("boundary_contract")));
            var tag=graph.type(value.type().field("tag_type"));var tagType=R8NumericValue.ScalarType.of(tag.id());var tagValue=new R8LogicalValue.Numeric(tag,R8NumericValue.Scalar.fromInteger(tagType,variant.tag()));
            writeValue(graph,tagValue,nativeType,requiredChild(children,"tag"),selected.bitOffset(),image,written);if(variant.payload()!=null)writeValue(graph,variant.payload(),nativeType,requiredChild(children,R8LogicalValue.alternative(value.type(),variant.tag()).id()),selected.bitOffset(),image,written);return;
        }
        throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual protected consumer pointer, descriptor or external carrier authority unavailable");
    }
    private void writeRepeated(R8TypedCore.Graph graph,List<R8LogicalValue.Value> elements,Map<String,Object> nativeType,Map<String,Map<String,Object>> children,String method,int offset,byte[] image,BitSet written){
        require("REPEAT".equals(method),"Actual native repeated conversion differs");String kind=Json.text(nativeType.get("kind"));
        if(Set.of("ARRAY","VECTOR").contains(kind)){
            require(number(nativeType.get("count")).intValueExact()==elements.size()&&children.keySet().equals(Set.of("$element")),"Actual native repeated population differs");Map<String,Object> element=Json.object(nativeType.get("element"));int stride=strideBits(element);
            for(int i=0;i<elements.size();i++)writeValue(graph,elements.get(i),element,requiredChild(children,"$element"),Math.addExact(offset,Math.multiplyExact(i,stride)),image,written);
        }else{require("STRUCT".equals(kind)&&children.size()==elements.size(),"Actual native record carrier population differs");for(int i=0;i<elements.size();i++)writeValue(graph,elements.get(i),nativeType,requiredChild(children,Integer.toString(i)),offset,image,written);}
    }
    private static Map<String,Object> requiredChild(Map<String,Map<String,Object>> children,String key){Map<String,Object> child=children.get(key);require(child!=null,"Actual native logical component mapping absent: "+key);return child;}
    private static void writeBits(byte[] image,BitSet occupied,int offset,int width,BigInteger bits){int end=Math.addExact(offset,width);require(offset>=0&&width>0&&end<=Math.multiplyExact(image.length,8)&&bits.signum()>=0&&bits.bitLength()<=width,"Native consumer image bit extent differs");int overlap=occupied.nextSetBit(offset);require(overlap<0||overlap>=end,"Actual active native components overlap");occupied.set(offset,end);for(int i=0;i<width;i++)if(bits.testBit(i))image[(offset+i)/8]|=(byte)(1<<((offset+i)%8));}
    private static BigInteger scalarBits(R8NumericValue.Scalar scalar,Map<String,Object> nativeType,int width,String method){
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
    private void stackAddress(Reg destination,long offset){
        require(offset>=0,"Actual caller stack-relative address differs");
        if(x86()){direct("lea/64",Map.of("dest",destination,"addr",new Mem(sp().register(),null,1,BigInteger.valueOf(offset),64,1,"STACK",offset==0?"BASE_ONLY":"DISPLACEMENT")));return;}
        if(target==Target.T_LR){literal(destination,BigInteger.valueOf(offset));word("ADD",Map.of("d",destination,"a",sp(),"b",destination));return;}
        Reg from=sp();long remaining=offset;
        do{long amount=remaining>=4096?Math.min(4095,remaining/4096)*4096:remaining;boolean pages=amount>=4096;
            direct("add.imm",Map.of("sf",new Imm(BigInteger.ONE,1,"UNSIGNED"),"sh",new Imm(pages?BigInteger.ONE:BigInteger.ZERO,1,"UNSIGNED"),"imm12",new Imm(BigInteger.valueOf(pages?amount/4096:amount),12,"UNSIGNED"),"rn",from,"rd",destination));remaining-=amount;from=destination;
        }while(remaining>0);
    }
    private Mem stackAt(long offset,int width){
        Reg base=sp();long displacement=offset;
        boolean canOffset=x86()?offset<=Integer.MAX_VALUE:target==Target.T_LR?offset<=2047:offset%(width/8)==0&&offset/(width/8)<=4095;
        if(!canOffset){base=gp(x86()?"r10":target==Target.T_LR?"x6":"x17");stackAddress(base,offset);displacement=0;}
        return new Mem(base.register(),null,1,BigInteger.valueOf(displacement),width,width/8,"STACK",displacement==0?"BASE_ONLY":"DISPLACEMENT");
    }
    private void emitStackValue(long offset,int bytes,BigInteger bits){
        Reg tmp=temporary();byte[] encoded=bits.toByteArray();
        for(int i=0;i<bytes;){
            check.check();int count=(offset+i)%8==0&&bytes-i>=8?8:1;long wordBits=0;
            for(int j=0;j<count;j++){int index=encoded.length-1-i-j;if(index>=0)wordBits|=(long)(encoded[index]&255)<<(8*j);}
            literal(tmp,new BigInteger(Long.toUnsignedString(wordBits)));word(count==8?"STORE_WORD":"STORE_BYTE",Map.of("address",stackAt(offset+i,count*8),"a",tmp));i+=count;
        }
    }
    private void emitArguments(Arguments arguments){
        Reg temp=temporary();for(CopyValue copy:arguments.copies())emitStackValue(physicalFrame.slot(copy.slot()).offset(),copy.bytes(),copy.bits());
        for(StackValue value:arguments.stack()){
            if(value.pointerSlot()==null)emitStackValue(value.offset(),value.bytes(),value.bits());
            else{stackAddress(temp,physicalFrame.slot(value.pointerSlot()).offset());word("STORE_WORD",Map.of("address",stackAt(value.offset(),64),"a",temp));}
        }
        for(RegisterValue register:arguments.registers())if(!register.bank().equals("GP")){
            long at=physicalFrame.slot("consumer-abi-carrier").offset();String name=register.name();if(target==Target.T_LR&&name.matches("fa[0-7]"))name="f"+(10+Integer.parseInt(name.substring(2)));literal(temp,register.bits());word("STORE_WORD",Map.of("address",stackAt(at,64),"a",temp));
            if(register.width()==128){literal(temp,register.bits().shiftRight(64));word("STORE_WORD",Map.of("address",stackAt(at+8,64),"a",temp));}
            Reg physical=new Reg(R8MirForms.physical(name,register.width(),x86()?"XMM":"FPR"));
            if(x86())direct("sse2.movdqu.load/128/RM",Map.of("dest",physical,"src",stackAt(at,128)));else if(target==Target.T_LR)direct("fld",Map.of("rd",physical,"address",stackAt(at,64)));else direct("ldr.q.unsignedoff",Map.of("rt",physical,"address",stackAt(at,128)));
        }
        for(RegisterValue register:arguments.registers())if(register.bank().equals("GP")){String name=register.name();if(target==Target.T_LR&&name.matches("a[0-7]"))name="x"+(10+Integer.parseInt(name.substring(1)));Reg destination=gp(name);if(register.pointerSlot()==null)literal(destination,register.bits());else stackAddress(destination,physicalFrame.slot(register.pointerSlot()).offset());}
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
