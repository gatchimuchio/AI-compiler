package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Instruction;
import aic.R8MachineIR.MachineFunction;
import aic.R8Product.Target;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Binds mandatory native unwind metadata to actual placed instruction events. */
final class R8FrameMetadata {
    private static final byte[] MAGIC={'A','I','C','N','E','H','1',0};
    private R8FrameMetadata(){ }
    static AicException invalid(String detail){return new AicException("E_OBJECT",detail);}
    static void require(boolean value,String detail){if(!value)throw invalid(detail);}
    record PlacedEvent(R8AbiFramePlan.Event event,long offset,long length,List<Instruction> instructions){
        PlacedEvent{Objects.requireNonNull(event);instructions=List.copyOf(instructions);require(offset>=0&&length>0&&!instructions.isEmpty(),"Native frame event lacks actual instruction extent");}
        long end(){return Math.addExact(offset,length);}
    }
    record Exit(String label,long offset,List<PlacedEvent> events){Exit{events=List.copyOf(events);require(!events.isEmpty()&&offset==events.get(0).offset(),"Actual epilogue start differs from its physical event");}}
    record Handler(String symbolId,byte[] languageData,ContentRef proof){
        Handler{Objects.requireNonNull(symbolId);Objects.requireNonNull(proof);languageData=languageData.clone();decode(languageData);}
        @Override public byte[] languageData(){return languageData.clone();}
        int languageBytes(){return languageData.length;}
    }
    record Function(Target target,String id,String symbolId,String sectionId,long offset,long size,R8AbiFramePlan.Plan plan,
                    List<PlacedEvent> prologue,List<Exit> epilogues,Handler handler){
        Function{Objects.requireNonNull(target);Objects.requireNonNull(plan);prologue=List.copyOf(prologue);epilogues=List.copyOf(epilogues);require(offset>=0&&size>0&&plan.request().target()==target&&plan.request().functionId().equals(id),"Actual frame geometry differs");}
    }
    record WindowsField(int offset,String role,long functionOffset,int fragmentIndex){
        WindowsField{require(offset>=0&&Set.of("FUNCTION_OFFSET","XDATA_FRAGMENT","HANDLER").contains(role)&&functionOffset>=0&&fragmentIndex>=0,"Invalid native Windows metadata field identity");}
    }
    record WindowsFragment(long offset,long size,byte[] xdata,byte[] pdata,List<WindowsField> xdataFields,List<WindowsField> pdataFields){
        WindowsFragment{require(offset>=0&&size>0&&xdata.length>0&&pdata.length>0,"Invalid actual Windows frame fragment");xdata=xdata.clone();pdata=pdata.clone();xdataFields=List.copyOf(xdataFields);pdataFields=List.copyOf(pdataFields);}
        @Override public byte[] xdata(){return xdata.clone();}@Override public byte[] pdata(){return pdata.clone();}
    }
    record Site(long start,long end,long landing,int action,long cleanupScope){ }
    record Action(int kind,long mapping,long payloadType){ }
    record LanguagePlan(String functionId,String symbolId,long compiledFunctionId,long planOrdinal,List<Site> sites,List<Action> actions,ContentRef handlerAuthority,ContentRef mappingRegistry,ContentRef proof){
        LanguagePlan{Objects.requireNonNull(functionId);Objects.requireNonNull(symbolId);Objects.requireNonNull(handlerAuthority);Objects.requireNonNull(mappingRegistry);Objects.requireNonNull(proof);require(compiledFunctionId!=0&&planOrdinal!=0,"Actual native language plan lacks compiled identity");sites=List.copyOf(sites);actions=List.copyOf(actions);}
        Map<String,Object> wire(Map<String,Object> target,String frameId){return Json.obj("kind","AIC_NATIVE_LANGUAGE_PLAN","target_profile",target,"frame_plan_id",frameId,"function_id",functionId,"handler_symbol_id",symbolId,"compiled_function_id",Long.toUnsignedString(compiledFunctionId),"plan_ordinal",Long.toUnsignedString(planOrdinal),"handler_authority_ref",handlerAuthority.wire(),"mapping_registry_ref",mappingRegistry.wire(),"sites",sites.stream().map(s->Json.obj("start",Long.toString(s.start()),"end",Long.toString(s.end()),"landing",Long.toString(s.landing()),"action",Integer.toString(s.action()),"cleanup_scope",Long.toUnsignedString(s.cleanupScope()))).toList(),"actions",actions.stream().map(a->Json.obj("kind",Integer.toString(a.kind()),"mapping",Long.toUnsignedString(a.mapping()),"payload_type",Long.toUnsignedString(a.payloadType()))).toList());}
    }
    private record LanguageTable(long functionSize,long offset,long size,long functionId,long ordinal,List<Site> sites,List<Action> actions){ }

    static List<Function> bind(R8EvidenceStore store,R8Lowering.Result lowering,List<R8ObjectWriter.SymbolInput> symbols,
                               Map<String,LanguagePlan> language,R8Budget.Profile budget,R8SymbolJson.Checkpoint check){
        var machine=lowering.machine();var placement=machine.placement();Map<String,Object> actual=store.readJson(machine.frameEvidence());
        Map<String,Map<String,Object>> frameRows=new LinkedHashMap<>();for(Object raw:Json.array(actual.get("function_frames"))){Map<String,Object> row=Json.object(raw);require(frameRows.putIfAbsent(Json.text(row.get("function_id")),row)==null,"Duplicate actual native frame event producer");}
        require(frameRows.keySet().equals(lowering.frames().keySet()),"Actual frame event population differs from planned physical functions");
        Map<String,ContentRef> exceptionRefs=new LinkedHashMap<>();for(ContentRef ref:machine.mir().exceptionFrames()){
            check.check();Map<String,Object> exception=store.readJson(ref);String id=Json.text(exception.get("function_id"));require(exceptionRefs.putIfAbsent(id,ContentRef.read(exception.get("language_plan_ref")))==null,"Duplicate actual native exception plan");
        }
        require(exceptionRefs.keySet().equals(language.keySet()),"A native exception function lacks its actual typed language plan");
        Map<String,R8ObjectWriter.SymbolInput> functionSymbols=new LinkedHashMap<>(),symbolInputs=new LinkedHashMap<>();
        for(var input:symbols){var symbol=input.symbol();require(symbolInputs.putIfAbsent(symbol.id(),input)==null,"Duplicate actual native symbol plan");if(symbol.kind().equals("FUNCTION")&&symbol.attributes().get("function_id") instanceof String functionId){require(functionSymbols.putIfAbsent(functionId,input)==null,"Ambiguous native frame function symbol");}}
        List<Function> functions=new ArrayList<>();Target target=lowering.legal().graph().target();long languageBytes=0;
        for(MachineFunction machineFunction:machine.mir().functions()){
            check.check();String id=machineFunction.id();var plan=lowering.frames().get(id);Map<String,Object> row=frameRows.get(id);var symbol=functionSymbols.get(id);
            require(plan!=null&&row!=null&&symbol!=null,"Actual frame or its native function symbol is missing");
            require(row.get("actual_frame_ref").equals(machineFunction.frameRef().wire())&&row.get("entry_label").equals(plan.request().beginLabel())&&row.get("end_label").equals(plan.request().endLabel()),"Actual frame record source differs from placed MIR");
            var begin=placement.labelSites().get(plan.request().beginLabel());var end=placement.labelSites().get(plan.request().endLabel());
            require(begin!=null&&end!=null&&begin.sectionId().equals(end.sectionId())&&end.offset()>begin.offset(),"Native frame requires actual contiguous function code range");
            long size=end.offset()-begin.offset();var nativeSymbol=symbol.symbol();require(nativeSymbol.definition().equals("SECTION")&&nativeSymbol.sectionId().equals(begin.sectionId())&&nativeSymbol.offset()==begin.offset()&&nativeSymbol.size()==size,"Actual native function symbol extent differs from FramePlan");
            Map<String,Instruction> instructions=new LinkedHashMap<>();Map<Long,Instruction> previousInstructions=new LinkedHashMap<>();Set<Long> boundaries=new HashSet<>(),landings=new HashSet<>();
            for(var block:machineFunction.blocks()){
                require(block.sectionId().equals(begin.sectionId()),"Discontiguous frame requires actual fragment state producer");
                for(String label:block.labels()){var labelSite=placement.labelSites().get(label);if(labelSite!=null&&labelSite.offset()>=begin.offset()&&labelSite.offset()<end.offset())landings.add(labelSite.offset()-begin.offset());}
                for(Instruction instruction:block.instructions()){
                    var site=placement.instructionSites().get(instruction.id());require(site!=null&&site.offset()>=begin.offset()&&site.length()<=end.offset()-site.offset(),"Actual frame instruction is outside function extent");
                    instructions.put(instruction.id(),instruction);boundaries.add(site.offset()-begin.offset());long finish=site.offset()+site.length()-begin.offset();boundaries.add(finish);previousInstructions.put(finish,instruction);
                }
            }
            Map<String,Map<String,Object>> emitted=new LinkedHashMap<>();for(Object raw:Json.array(row.get("actual_events"))){Map<String,Object> event=Json.object(raw);require(emitted.putIfAbsent(Json.text(event.get("template_id")),event)==null,"Duplicate emitted native frame event");}
            List<PlacedEvent> prologue=bindEvents(plan.prologue(),emitted,instructions,placement,begin.offset(),check);List<Exit> epilogues=new ArrayList<>();
            for(var exit:plan.epilogues()){List<PlacedEvent> events=bindEvents(exit.events(),emitted,instructions,placement,begin.offset(),check);require(!events.isEmpty(),"Actual physical epilogue is empty");epilogues.add(new Exit(exit.entryLabel(),events.get(0).offset(),events));}
            require(emitted.isEmpty(),"Actual emitted native frame events are not completely accounted for");
            Handler handler=null;LanguagePlan declared=language.get(id);
            if(declared!=null){
                var handlerSymbol=symbolInputs.get(declared.symbolId());require(handlerSymbol!=null&&declared.proof().equals(exceptionRefs.get(id)),"Actual native handler or retained exception source is absent");
                var handlerPlan=handlerSymbol.symbol();String handlerKind=target==Target.T_WX||target==Target.T_WA?"AIC_OWNED_SEH_HANDLER":"AIC_OWNED_PERSONALITY";
                require(handlerPlan.kind().equals("FUNCTION")&&handlerPlan.definition().equals("SECTION")&&(handlerPlan.binding().equals("LOCAL")||Set.of("HIDDEN","INTERNAL").contains(handlerPlan.visibility()))&&handlerKind.equals(handlerPlan.attributes().get("native_handler_kind")),"Actual language handler is not the private admitted native handler function");
                Map<String,Object> authority=store.readJson(declared.handlerAuthority());require(handlerKind.equals(authority.get("kind"))&&declared.symbolId().equals(authority.get("handler_symbol_id"))&&machine.mir().targetProfile().equals(authority.get("target_profile"))&&"ADMITTED".equals(authority.get("status")),"Actual native exception handler authority differs");
                store.verifyPresent(ContentRef.read(authority.get("actual_binding_ref")));
                require(store.readJson(declared.proof()).equals(declared.wire(machine.mir().targetProfile(),plan.id())),"Actual compiled native language source differs from retained plan");
                verifyMappings(store,declared,machine.mir().targetProfile());
                for(Site site:declared.sites()){
                    require(boundaries.contains(site.start())&&boundaries.contains(site.end())&&landings.contains(site.landing()),"Native protected range or landing does not bind actual instruction boundaries");
                    Instruction preceding=previousInstructions.get(site.landing());require(preceding!=null&&noFallthrough(target,preceding),"Actual native exception landing has an ordinary fallthrough entry");
                }
                long upper=64L+32L*declared.sites().size()+24L*declared.actions().size();if(upper>budget.cap("artifact_bytes")||upper>budget.cap("total_artifact_bytes")-languageBytes)throw new AicException("E_LIMIT","Native language metadata exceeds actual admitted materialization cap");languageBytes+=upper;
                handler=new Handler(declared.symbolId(),encode(new LanguageTable(size,0,size,declared.compiledFunctionId(),declared.planOrdinal(),declared.sites(),declared.actions())),declared.proof());
            }
            functions.add(new Function(target,id,nativeSymbol.id(),begin.sectionId(),begin.offset(),size,plan,prologue,epilogues,handler));
        }
        require(functions.size()==lowering.frames().size(),"Placed native frame function population differs");return List.copyOf(functions);
    }
    private static boolean noFallthrough(Target target,Instruction instruction){
        if(instruction.implicitEffects().stream().anyMatch(effect->effect.kind().equals("RETURN")))return true;
        String form=R8MirForms.form(target,instruction.opcodeId()).base();
        if(form.startsWith("jmp.")||form.equals("b")||form.equals("br"))return true;
        if(form.equals("jal")||form.equals("jalr")){
            var role=R8MirForms.roles(target,instruction).get("rd");return role instanceof R8MachineIR.Reg r&&R8MirForms.physicalCode("riscv64",r.register())==0;
        }
        return false;
    }
    private static void verifyMappings(R8EvidenceStore store,LanguagePlan plan,Map<String,Object> target){
        List<Action> foreign=plan.actions().stream().filter(a->a.kind()==1).toList();if(foreign.isEmpty())return;
        Map<String,Object> registry=store.readJson(plan.mappingRegistry());require("AIC_NATIVE_EXCEPTION_MAPPING_REGISTRY".equals(registry.get("kind"))&&target.equals(registry.get("target_profile")),"Actual native exception mapping registry target differs");
        Map<String,Map<String,Object>> entries=new LinkedHashMap<>();for(Object raw:Json.array(registry.get("mappings"))){Map<String,Object> entry=Json.object(raw);require(entries.putIfAbsent(Json.text(entry.get("mapping_ordinal")),entry)==null,"Duplicate actual foreign exception mapping ordinal");}
        for(Action a:foreign){Map<String,Object> entry=entries.get(Long.toUnsignedString(a.mapping()));require(entry!=null&&Long.toUnsignedString(a.payloadType()).equals(entry.get("payload_type_ordinal")),"Actual foreign exception mapping/payload identity absent");for(String field:List.of("dependency_ref","abi_profile_ref","class_type_probe_ref","ownership_release_adapter_ref","effect_failure_policy_ref"))store.verifyPresent(ContentRef.read(entry.get(field)));}
    }
    private static List<PlacedEvent> bindEvents(List<R8AbiFramePlan.Event> templates,Map<String,Map<String,Object>> emitted,
                                                Map<String,Instruction> instructions,R8BranchPlacement.Result placement,long begin,R8SymbolJson.Checkpoint check){
        List<PlacedEvent> result=new ArrayList<>();PlacedEvent prior=null;
        for(var event:templates){
            check.check();Map<String,Object> actual=emitted.remove(event.id());require(actual!=null&&event.instructionGroup().equals(actual.get("group")),"Actual frame event/template group identity differs");
            List<Instruction> members=new ArrayList<>();long start=-1,end=-1;String last=null;
            for(Object raw:Json.array(actual.get("instruction_ids"))){String id=Json.text(raw);Instruction instruction=instructions.get(id);var site=placement.instructionSites().get(id);
                require(instruction!=null&&site!=null,"Actual frame event has missing physical instruction");long position=site.offset()-begin;
                if(start<0){start=position;end=position;}require(position==end,"Actual multi-instruction frame event is noncontiguous");end+=site.length();members.add(instruction);last=id;
            }
            require(last!=null&&last.equals(actual.get("last_instruction_id")),"Actual frame event last instruction differs");PlacedEvent placed=new PlacedEvent(event,start,end-start,members);
            if(prior!=null){boolean shared=prior.event().instructionGroup().equals(event.instructionGroup())&&prior.offset()==placed.offset()&&prior.length()==placed.length()&&prior.instructions().equals(placed.instructions());require(shared||prior.end()<=placed.offset(),"Actual physical frame events overlap without a typed shared instruction group");}
            result.add(placed);prior=placed;
        }return List.copyOf(result);
    }

    /** Exact native AIC language table: rebase a proven fragment without inventing a foreign landing. */
    static byte[] fragmentLanguage(byte[] full,long offset,long size){
        LanguageTable source=decode(full);require(source.offset()==0&&source.size()==source.functionSize()&&offset>=0&&size>0&&offset<=source.functionSize()-size,"Actual full native language table or fragment extent differs");
        List<Site> sites=new ArrayList<>();long end=offset+size;
        for(Site site:source.sites()){
            if(site.end()<=offset||site.start()>=end)continue;
            require(site.start()>=offset&&site.end()<=end&&site.landing()>=offset&&site.landing()<end,"Native frame fragmentation would split a protected range or require an unconstructed landing stub");
            sites.add(new Site(site.start()-offset,site.end()-offset,site.landing()-offset,site.action(),site.cleanupScope()));
        }
        return encode(new LanguageTable(source.functionSize(),offset,size,source.functionId(),source.ordinal(),sites,source.actions()));
    }
    private static void tableValid(LanguageTable table){
        require(table.functionSize()>0&&table.functionSize()<=0xffff_ffffL&&table.offset()>=0&&table.size()>0&&table.offset()<=table.functionSize()-table.size()&&table.functionId()!=0&&table.ordinal()!=0,"Native language table header coordinates differ");
        long prior=0;for(Site site:table.sites()){
            require(site.start()>=prior&&site.end()>site.start()&&site.end()<=table.size()&&site.landing()>=0&&site.landing()<table.size()&&site.action()>=0&&site.action()<table.actions().size()&&site.cleanupScope()!=0,"Native protected-site range, landing, action or scope differs");prior=site.end();
        }
        for(Action action:table.actions())require(action.kind()>=0&&action.kind()<=2&&(action.kind()==1?action.mapping()!=0&&action.payloadType()!=0:action.mapping()==0&&action.payloadType()==0),"Native exception action registration or payload binding differs");
    }
    private static byte[] encode(LanguageTable table){
        tableValid(table);int bytes=Math.addExact(64,Math.addExact(Math.multiplyExact(table.sites().size(),32),Math.multiplyExact(table.actions().size(),24)));ByteBuffer b=ByteBuffer.allocate(bytes).order(ByteOrder.LITTLE_ENDIAN);
        b.put(MAGIC).putInt(1).putInt(64).putInt(bytes).putInt(0).putInt((int)table.functionSize()).putInt((int)table.offset()).putInt((int)table.size()).putInt(table.sites().size()).putInt(table.actions().size()).putInt(0).putLong(table.functionId()).putLong(table.ordinal());
        for(Site site:table.sites())b.putInt((int)site.start()).putInt((int)site.end()).putInt((int)site.landing()).putInt(site.action()).putLong(site.cleanupScope()).putInt(0).putInt(0);
        for(Action action:table.actions())b.putInt(action.kind()).putInt(0).putLong(action.mapping()).putLong(action.payloadType());return b.array();
    }
    private static LanguageTable decode(byte[] bytes){
        require(bytes.length>=64,"Native language table is truncated");ByteBuffer b=ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);byte[] magic=new byte[8];b.get(magic);
        require(Arrays.equals(magic,MAGIC)&&b.getInt()==1&&b.getInt()==64&&b.getInt()==bytes.length&&b.getInt()==0,"Native language table header identity differs");
        long function=Integer.toUnsignedLong(b.getInt()),offset=Integer.toUnsignedLong(b.getInt()),size=Integer.toUnsignedLong(b.getInt());int count=b.getInt(),actions=b.getInt();require(count>=0&&actions>=0&&64L+32L*count+24L*actions==bytes.length&&b.getInt()==0,"Native language table population or reserved field differs");long functionId=b.getLong(),ordinal=b.getLong();
        List<Site> sites=new ArrayList<>();for(int i=0;i<count;i++){sites.add(new Site(Integer.toUnsignedLong(b.getInt()),Integer.toUnsignedLong(b.getInt()),Integer.toUnsignedLong(b.getInt()),b.getInt(),b.getLong()));require(b.getInt()==0&&b.getInt()==0,"Native language site reserved fields differ");}
        List<Action> decoded=new ArrayList<>();for(int i=0;i<actions;i++){int kind=b.getInt();require(b.getInt()==0,"Native exception action flags differ");decoded.add(new Action(kind,b.getLong(),b.getLong()));}
        LanguageTable result=new LanguageTable(function,offset,size,functionId,ordinal,List.copyOf(sites),List.copyOf(decoded));tableValid(result);return result;
    }
}
