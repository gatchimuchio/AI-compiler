package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8Product.Target;
import java.util.*;

/** Fixed, guarded machine-frame geometry and labelled unwind contract. */
final class R8AbiFramePlan {
    private static final String SCHEMA="DP09_FinalFrameArtifacts.schema.json";
    enum SlotKind { ARG,RESULT,LOCAL,SAVED_REGISTER,SPILL,NATIVE_COPY,SRET,OUTGOING,VARARG_SAVE,HOME,PADDING,PROBE_SCRATCH }
    enum EventKind { PUSH_SAVE,ADJUST_SP,STORE_SAVE,SET_FP,PROBE,RESTORE_REG,RESTORE_SP,RETURN,NO_STATE_CHANGE }
    enum ProbeKind { NONE,PAGE_TOUCH,NATIVE_HELPER }
    enum UnwindKind { ELF_DWARF_CFI,MACH_DWARF_CFI,PE_X64_UNWIND,PE_ARM64_UNWIND }
    record SlotDemand(String id,SlotKind kind,long size,long alignment,String typeId,String ownerRef) {
        SlotDemand {
            text(id);Objects.requireNonNull(kind);R8AbiFramePlan.alignment(alignment);nonnegative(size);
            if(Set.of(SlotKind.SAVED_REGISTER,SlotKind.OUTGOING,SlotKind.HOME,SlotKind.PADDING).contains(kind))
                throw invalid("Frame geometry assigns reserved slot kinds");
        }
    }
    record Slot(String id,SlotKind kind,String base,long offset,long size,long alignment,String typeId,String ownerRef,String register) {
        Map<String,Object> wire(){return Json.obj("slot_id",id,"kind",kind.name(),"base",base,"offset_bytes",dec(offset),
                "size_bytes",dec(size),"alignment_bytes",dec(alignment),"type_id",option(typeId),"owner_ref",option(ownerRef),"register_id",option(register));}
    }
    record Cfa(String register,long offset) {
        Map<String,Object> wire(){return Json.obj("register_id",register,"offset_bytes",dec(offset));}
    }
    /** Exact admitted entry stack residue, never guessed from a host Java frame. */
    record EntryAlignment(long modulus,long residue,String admittedBoundaryRef) {
        EntryAlignment {alignment(modulus);if(residue<0||residue>=modulus)throw invalid("Entry stack residue outside modulus");text(admittedBoundaryRef);}
    }
    record Request(Target target,String profileHash,String functionId,String signatureHash,String sourceSiteId,
                   String beginLabel,String endLabel,List<String> returnLabels,EntryAlignment entry,
                   List<SlotDemand> slots,List<String> usedNonvolatileRegisters,boolean calls,boolean modifiesFpControl,
                   boolean framePointer,long outgoingBytes,long outgoingAlignment,long stackByteBound,long pageBytes,
                   String nativeProbeHelperRef,String logicalCleanupPlanRef,String continuationRef) {
        Request {
            Objects.requireNonNull(target);digest(profileHash);digest(signatureHash);text(functionId);text(sourceSiteId);
            text(beginLabel);text(endLabel);Objects.requireNonNull(entry);returnLabels=List.copyOf(returnLabels);slots=List.copyOf(slots);
            usedNonvolatileRegisters=List.copyOf(usedNonvolatileRegisters);nonnegative(outgoingBytes);alignment(outgoingAlignment);
            nonnegative(stackByteBound);alignment(pageBytes);text(logicalCleanupPlanRef);text(continuationRef);
            if(nativeProbeHelperRef!=null)text(nativeProbeHelperRef);
            if(new HashSet<>(returnLabels).size()!=returnLabels.size()||beginLabel.equals(endLabel))throw invalid("Invalid frame body boundaries");
            for(String label:returnLabels)text(label);
        }
    }
    /** An exact planned state transition. Emitter must retain actual bytes and instruction end offsets. */
    record Event(String id,EventKind kind,long spBefore,long spAfter,Cfa cfaBefore,Cfa cfaAfter,
                 String register,String slotId,Long probeEntryOffset,String instructionGroup) {
        Map<String,Object> template(){return Json.obj("id",id,"kind",kind.name(),"sp_before",dec(spBefore),"sp_after",dec(spAfter),
                "cfa_before",cfaBefore.wire(),"cfa_after",cfaAfter.wire(),"register",option(register),"slot",option(slotId),
                "probe",option(probeEntryOffset==null?null:dec(probeEntryOffset)),"group",instructionGroup);}
    }
    record Epilogue(String entryLabel,List<Event> events) {Epilogue {events=List.copyOf(events);}}
    record Probe(ProbeKind kind,long pageBytes,long probeBytes,String helperRef,List<String> eventIds) {
        Probe {eventIds=List.copyOf(eventIds);}
        Map<String,Object> wire(String reservation){return Json.obj("kind",kind.name(),"page_size_bytes",option(dec(pageBytes)),"probe_bytes",dec(probeBytes),
                "helper_ref",option(helperRef),"guard_reservation_ref",reservation,"event_ids",eventIds);}
    }
    static final class Plan {
        private final Request request;private final String id,abiHash,stackRegister;
        private final long nativeBytes,outgoingBytes,alignment;private final Cfa entryCfa;
        private final Map<String,Object> returnLocation;private final List<Slot> slots;private final List<Event> prologue;
        private final List<Epilogue> epilogues;private final Probe probe;private final UnwindKind unwind;
        private Plan(Request request,String id,String abiHash,String stackRegister,long nativeBytes,long outgoingBytes,long alignment,Cfa entryCfa,
                     Map<String,Object> returnLocation,List<Slot> slots,List<Event> prologue,List<Epilogue> epilogues,Probe probe,UnwindKind unwind){
            this.request=request;this.id=id;this.abiHash=abiHash;this.stackRegister=stackRegister;this.nativeBytes=nativeBytes;this.outgoingBytes=outgoingBytes;
            this.alignment=alignment;this.entryCfa=entryCfa;this.returnLocation=Collections.unmodifiableMap(returnLocation);this.slots=List.copyOf(slots);
            this.prologue=List.copyOf(prologue);this.epilogues=List.copyOf(epilogues);this.probe=probe;this.unwind=unwind;
        }
        Request request(){return request;}String id(){return id;}String abiHash(){return abiHash;}String stackRegister(){return stackRegister;}
        long nativeBytes(){return nativeBytes;}long outgoingBytes(){return outgoingBytes;}long alignment(){return alignment;}
        Cfa entryCfa(){return entryCfa;}List<Slot> slots(){return slots;}List<Event> prologue(){return prologue;}List<Epilogue> epilogues(){return epilogues;}
        Probe probe(){return probe;}UnwindKind unwind(){return unwind;}
        Slot slot(String id){return slots.stream().filter(s->s.id().equals(id)).findFirst().orElseThrow(()->invalid("Unknown frame slot "+id));}
    }
    private record Saved(String register,long size,long alignment,boolean push){}
    private static final class Builder {
        final Request request;final List<Slot> slots=new ArrayList<>();final List<Event> prologue=new ArrayList<>();
        final Set<String> slotIds=new HashSet<>();final String sp,fp;final long entryOffset;final boolean x86,win;final R8SymbolJson.Checkpoint checkpoint;
        Cfa cfa;long currentSp,ordinal;ProbeKind probeKind=ProbeKind.NONE;long probeBytes;final List<String> probeIds=new ArrayList<>();
        Builder(Request r,R8SymbolJson.Checkpoint checkpoint){request=r;this.checkpoint=checkpoint;x86=x86(r.target());win=windows(r.target());sp=x86?"rsp":"sp";fp=x86?"rbp":r.target()==Target.T_LR?"s0":"x29";
            entryOffset=x86?8:0;cfa=new Cfa(sp,entryOffset);}
        void slot(Slot s){if(!slotIds.add(s.id()))throw invalid("Duplicate frame slot "+s.id());slots.add(s);}
        Event append(List<Event> list,String path,EventKind kind,long nextSp,Cfa nextCfa,String register,String slot,Long touch,String group){
            checkpoint.check();
            String id=path+"-"+(++ordinal);Event e=new Event(id,kind,currentSp,nextSp,cfa,nextCfa,register,slot,touch,group==null?id:group);
            list.add(e);currentSp=nextSp;cfa=nextCfa;return e;
        }
        Cfa adjustCfa(long nextSp){return cfa.register().equals(sp)?new Cfa(sp,subtract(entryOffset,nextSp)):cfa;}
        void adjust(List<Event> list,String path,long nextSp,boolean restore){
            while(currentSp!=nextSp){
                long distance=Math.abs(subtract(nextSp,currentSp)),step;
                if(x86)step=distance;
                else if(request.target()==Target.T_LR)step=Math.min(distance,2032);
                else step=distance>=4096?Math.min(distance>>>12,4095)<<12:distance;
                long next=currentSp<nextSp?add(currentSp,step):subtract(currentSp,step);
                append(list,path,restore?EventKind.RESTORE_SP:EventKind.ADJUST_SP,next,adjustCfa(next),null,null,null,null);
            }
        }
        void allocate(long bytes,R8SymbolJson.Checkpoint checkpoint){
            if(bytes==0)return;long target=subtract(currentSp,bytes),page=request.pageBytes();
            if(win&&bytes>=Math.min(4096,page)){
                if(request.nativeProbeHelperRef()==null)throw blocked("Actual target __chkstk import/admission unavailable");
                probeKind=ProbeKind.NATIVE_HELPER;probeBytes=add(probeBytes,bytes);
                probeIds.add(append(prologue,"pro",EventKind.PROBE,currentSp,cfa,null,null,target,null).id());
            }else if(!win){
                probeKind=ProbeKind.PAGE_TOUCH;probeBytes=add(probeBytes,bytes);long cursor=currentSp;
                while(cursor>target){checkpoint.check();cursor=Math.max(target,subtract(cursor,page));probeIds.add(append(prologue,"pro",EventKind.PROBE,currentSp,cfa,null,null,cursor,null).id());}
            }
            adjust(prologue,"pro",target,false);
        }
    }

    static Plan plan(Request r,R8SymbolJson.Checkpoint checkpoint){
        Objects.requireNonNull(checkpoint);checkpoint.check();Builder b=new Builder(r,checkpoint);
        long callAlignment=Math.max(16,r.outgoingAlignment()),a=callAlignment,outgoing=r.outgoingBytes();
        if(r.target()==Target.T_WX&&r.calls())outgoing=Math.max(32,outgoing);
        if((!b.x86||r.target()==Target.T_WX)&&callAlignment!=16||callAlignment>64)throw invalid("Stack call alignment differs from target ABI");
        for(SlotDemand d:r.slots())a=Math.max(a,d.alignment());
        if(r.entry().modulus()<a)throw blocked("Wider outgoing alignment requires exact entry residue or bounded frame-pointer realignment");
        long residue=r.entry().residue()%a;
        if(residue%16!=(b.x86?8:0))throw invalid("Entry stack residue differs from ABI");
        List<Saved> saves=saved(r);long cursor=outgoing;
        if(outgoing!=0){
            long home=r.target()==Target.T_WX&&r.calls()?32:0;
            if(home!=0)b.slot(new Slot("abi-home",SlotKind.HOME,"CALL_SP",0,home,16,null,null,null));
            if(outgoing>home)b.slot(new Slot("abi-outgoing",SlotKind.OUTGOING,"CALL_SP",home,outgoing-home,8,null,null,null));
        }
        SlotDemand contiguousArgs=null;
        for(SlotDemand demand:r.slots()){
            if(demand.id().equals("vararg-incoming-gp")){
                if(r.target()!=Target.T_WA&&r.target()!=Target.T_LR||demand.kind()!=SlotKind.VARARG_SAVE||demand.size()>64||demand.size()%8!=0||demand.alignment()!=8||contiguousArgs!=null)
                    throw invalid("Contiguous incoming variadic register save area differs from profile");
                contiguousArgs=demand;continue;
            }
            checkpoint.check();if(demand.alignment()>a)throw blocked("Actual slot alignment needs exact larger frame alignment");
            cursor=align(cursor,demand.alignment());b.slot(new Slot(demand.id(),demand.kind(),"FRAME_SP",cursor,demand.size(),demand.alignment(),demand.typeId(),demand.ownerRef(),null));
            cursor=add(cursor,demand.size());
        }
        Map<String,Long> offsets=new LinkedHashMap<>();long saveCursor=0,pushBytes=0;
        long x86SaveBase=b.x86?align(cursor,16):0;
        for(Saved s:saves){
            checkpoint.check();if(s.push()){pushBytes=add(pushBytes,s.size());continue;}
            saveCursor=align(saveCursor,s.alignment());offsets.put(s.register(),saveCursor);saveCursor=add(saveCursor,s.size());
        }
        long contiguousBytes=contiguousArgs==null?0:contiguousArgs.size();
        long saveArea=b.x86?saveCursor:align(add(saveCursor,contiguousBytes),16);
        long totalMinimum=b.x86?add(add(saveArea==0?cursor:x86SaveBase,saveArea),pushBytes):add(cursor,saveArea);
        boolean alignedBody=r.calls()||totalMinimum!=0||r.framePointer();
        long total=alignedBody?alignResidue(totalMinimum,a,residue):0;
        if(total>r.stackByteBound())throw new AicException("E_RESOURCE_LIMIT","Planned native stack bytes exceed admitted bound");
        long saveBase=b.x86?x86SaveBase:subtract(total,saveArea),pushed=0;
        if(contiguousArgs!=null)b.slot(new Slot(contiguousArgs.id(),SlotKind.VARARG_SAVE,"FRAME_SP",subtract(total,contiguousBytes),contiguousBytes,8,null,contiguousArgs.ownerRef(),null));
        for(Saved s:saves){
            long offset;if(s.push()){pushed=add(pushed,s.size());offset=subtract(total,pushed);}else offset=add(saveBase,offsets.get(s.register()));
            b.slot(new Slot("save-"+s.register(),SlotKind.SAVED_REGISTER,"FRAME_SP",offset,s.size(),s.alignment(),null,null,s.register()));
        }
        if(b.x86){
            for(Saved s:saves)if(s.push()){
                long next=subtract(b.currentSp,8);b.append(b.prologue,"pro",EventKind.PUSH_SAVE,next,b.adjustCfa(next),s.register(),"save-"+s.register(),null,null);
            }
            b.allocate(subtract(total,pushBytes),checkpoint);
            for(Saved s:saves)if(!s.push())b.append(b.prologue,"pro",EventKind.STORE_SAVE,b.currentSp,b.cfa,s.register(),"save-"+s.register(),null,null);
            if(r.framePointer())b.append(b.prologue,"pro",EventKind.SET_FP,b.currentSp,new Cfa(b.fp,subtract(b.entryOffset,b.currentSp)),b.fp,null,null,null);
        }else{
            b.allocate(saveArea,checkpoint);
            for(Saved s:saves)b.append(b.prologue,"pro",EventKind.STORE_SAVE,b.currentSp,b.cfa,s.register(),"save-"+s.register(),null,pairGroup(r,saves,s,"pro"));
            if(r.framePointer()||isA64(r.target())&&contains(saves,"x29")){
                Slot fp=b.slots.stream().filter(s->b.fp.equals(s.register())).findFirst().orElseThrow(()->invalid("Missing saved frame pointer"));
                b.append(b.prologue,"pro",EventKind.SET_FP,b.currentSp,new Cfa(b.fp,subtract(b.entryOffset,add(-total,fp.offset()))),b.fp,fp.id(),null,null);
            }
            b.allocate(subtract(total,saveArea),checkpoint);
        }
        if(b.currentSp!=-total||alignedBody&&Math.floorMod(add(residue,b.currentSp),a)!=0)throw invalid("Body stack alignment differs from plan");
        requireDisjoint(b.slots,total);
        Cfa bodyCfa=b.cfa,entry=new Cfa(b.sp,b.entryOffset);List<Epilogue> epilogues=new ArrayList<>();
        for(String label:r.returnLabels()){
            checkpoint.check();b.currentSp=-total;b.cfa=bodyCfa;List<Event> events=new ArrayList<>();
            if(b.x86){
                for(int i=saves.size()-1;i>=0;i--){Saved s=saves.get(i);if(!s.push())b.append(events,label,EventKind.RESTORE_REG,b.currentSp,b.cfa,s.register(),"save-"+s.register(),null,null);}
                long next=-pushBytes;
                if(b.cfa.register().equals(b.fp))b.append(events,label,EventKind.RESTORE_SP,next,new Cfa(b.sp,subtract(b.entryOffset,next)),null,null,null,null);
                else b.adjust(events,label,next,true);
                for(int i=saves.size()-1;i>=0;i--){Saved s=saves.get(i);if(s.push()){
                    next=add(b.currentSp,8);b.append(events,label,EventKind.RESTORE_REG,next,b.adjustCfa(next),s.register(),"save-"+s.register(),null,null);
                }}
            }else{
                if(b.cfa.register().equals(b.fp))b.append(events,label,EventKind.RESTORE_SP,-saveArea,b.cfa,null,null,null,null);
                else b.adjust(events,label,-saveArea,true);
                for(int i=saves.size()-1;i>=0;i--){Saved s=saves.get(i);Cfa after=s.register().equals(b.fp)&&b.cfa.register().equals(b.fp)?new Cfa(b.sp,subtract(b.entryOffset,b.currentSp)):b.cfa;
                    b.append(events,label,EventKind.RESTORE_REG,b.currentSp,after,s.register(),"save-"+s.register(),null,pairGroup(r,saves,s,label));}
                b.adjust(events,label,0,true);
            }
            if(b.currentSp!=0||!b.cfa.equals(entry))throw invalid("Epilogue did not restore exact entry state");
            b.append(events,label,EventKind.RETURN,0,entry,null,null,null,null);epilogues.add(new Epilogue(label,events));
        }
        Map<String,Object> ra=b.x86?Json.obj("kind","STACK","base","CFA","offset_bytes","-8","size_bytes","8","alignment_bytes","8"):
                Json.obj("kind","REGISTER","bank","GP","register_id",r.target()==Target.T_LR?"ra":"x30","bit_low","0","width_bits","64");
        String abiHash=Archive.sha256(R8Product.current().exactRowAsset("DP09_FinalABIClassification.jsonl","id","DP09-ABI-"+r.target().id));
        UnwindKind unwind=switch(r.target()){case T_LX,T_LA,T_LR->UnwindKind.ELF_DWARF_CFI;case T_MX,T_MA->UnwindKind.MACH_DWARF_CFI;case T_WX->UnwindKind.PE_X64_UNWIND;case T_WA->UnwindKind.PE_ARM64_UNWIND;};
        String id=Archive.sha256(Json.canonicalMetadataBytes(Json.obj("target",r.target().id,"profile_hash",r.profileHash(),"abi_hash",abiHash,"signature_hash",r.signatureHash(),
                "function",r.functionId(),"source",r.sourceSiteId(),"alignment",dec(a),"entry_modulus",dec(r.entry().modulus()),"entry_residue",dec(residue),
                "entry_proof",r.entry().admittedBoundaryRef(),"frame_bytes",dec(total),"outgoing",dec(outgoing),"slots",b.slots.stream().map(Slot::wire).toList(),
                "cleanup",r.logicalCleanupPlanRef(),"continuation",r.continuationRef(),"frame_pointer",r.framePointer(),"page",dec(r.pageBytes()),"probe_helper",option(r.nativeProbeHelperRef()),
                "prologue",b.prologue.stream().map(Event::template).toList(),"epilogues",epilogues.stream().map(e->Json.obj("entry_label",e.entryLabel(),"events",e.events().stream().map(Event::template).toList())).toList()),
                16_777_216,128,checkpoint::check));
        return new Plan(r,id,abiHash,b.sp,total,outgoing,a,entry,ra,b.slots,b.prologue,epilogues,
                new Probe(b.probeKind,r.pageBytes(),b.probeBytes,b.probeKind==ProbeKind.NATIVE_HELPER?r.nativeProbeHelperRef():null,b.probeIds),unwind);
    }
    private static String pairGroup(Request r,List<Saved> saves,Saved s,String path){
        return isA64(r.target())&&(s.register().equals("x29")||s.register().equals("x30"))&&contains(saves,"x29")&&contains(saves,"x30")?path+"-frame-pair":null;
    }
    private static List<Saved> saved(Request r){
        LinkedHashSet<String> used=new LinkedHashSet<>(r.usedNonvolatileRegisters());
        if(used.size()!=r.usedNonvolatileRegisters().size())throw invalid("Duplicate used nonvolatile register");
        boolean x86=x86(r.target());Set<String> allowed=new LinkedHashSet<>();
        if(x86){allowed.addAll(List.of("rbx","rbp","r12","r13","r14","r15"));if(r.target()==Target.T_WX){allowed.addAll(List.of("rdi","rsi"));for(int i=6;i<16;i++)allowed.add("xmm"+i);}if(r.framePointer())used.add("rbp");}
        else if(r.target()==Target.T_LR){for(int i=0;i<12;i++){allowed.add("s"+i);allowed.add("fs"+i);}allowed.add("ra");if(r.calls())used.add("ra");if(r.framePointer())used.add("s0");}
        else {for(int i=19;i<=30;i++)allowed.add("x"+i);for(int i=8;i<=15;i++)allowed.add("v"+i);if(r.calls()||r.framePointer()||used.contains("x29")||used.contains("x30")){used.add("x29");used.add("x30");}}
        if(!allowed.containsAll(used))throw invalid("Reserved or non-profile register selected for nonvolatile storage");
        List<Saved> result=new ArrayList<>();
        if(x86){
            for(String reg:allowed)if(used.contains(reg)&&!reg.startsWith("xmm"))result.add(new Saved(reg,8,8,true));
            for(String reg:allowed)if(used.contains(reg)&&reg.startsWith("xmm"))result.add(new Saved(reg,16,16,false));
            if(r.modifiesFpControl()){result.add(new Saved("mxcsr",4,4,false));result.add(new Saved("x87cw",2,2,false));}
        }else{
            if(isA64(r.target())&&used.contains("x29")){result.add(new Saved("x29",8,8,false));result.add(new Saved("x30",8,8,false));}
            for(String reg:allowed)if(used.contains(reg)&&!reg.equals("x29")&&!reg.equals("x30"))result.add(new Saved(reg,8,8,false));
            if(r.modifiesFpControl())result.add(new Saved(r.target()==Target.T_LR?"fcsr":"fpcr",r.target()==Target.T_LR?4:8,r.target()==Target.T_LR?4:8,false));
        }
        return List.copyOf(result);
    }
    private static boolean contains(List<Saved> rows,String reg){return rows.stream().anyMatch(s->s.register().equals(reg));}
    private static void requireDisjoint(List<Slot> slots,long total){
        List<Slot> ordered=slots.stream().sorted(Comparator.comparingLong(Slot::offset)).toList();long end=0;
        for(Slot s:ordered){if(s.offset()<0||s.offset()%s.alignment()!=0||add(s.offset(),s.size())>total||s.size()!=0&&s.offset()<end)throw invalid("Frame slot extent/alignment conflict: "+s.id());end=Math.max(end,add(s.offset(),s.size()));}
    }

    record EncodedEvent(String templateId,String label,long pcAfterOffset,ContentRef instructionRef) {
        EncodedEvent {text(templateId);text(label);nonnegative(pcAfterOffset);Objects.requireNonNull(instructionRef);}
    }
    record EncodedEpilogue(String entryLabel,List<EncodedEvent> events) {EncodedEpilogue {text(entryLabel);events=List.copyOf(events);}}
    interface EncoderAuthority {
        /** Verify actual bytes/labels and native transition, including exact selected target encoding. */
        void requireInstruction(Plan plan,Event planned,EncodedEvent actual);
        void requireFunction(Plan plan,long functionBytes,List<EncodedEvent> prologue,List<EncodedEpilogue> epilogues,List<ContentRef> unwindRefs);
    }
    static Map<String,Object> bindEncoded(Plan plan,long functionBytes,List<EncodedEvent> prologue,List<EncodedEpilogue> epilogues,
                                          ContentRef guardReservationRef,List<ContentRef> unwindRefs,EncoderAuthority authority,R8EvidenceStore store){
        Objects.requireNonNull(authority);Objects.requireNonNull(store);store.verifyPresent(guardReservationRef);nonnegative(functionBytes);
        if(epilogues.size()!=plan.epilogues().size())throw invalid("Actual epilogue population differs from planned returns");
        List<Map<String,Object>> p=bindEvents(plan,plan.prologue(),prologue,functionBytes,authority,store);
        List<Map<String,Object>> es=new ArrayList<>();Set<String> labels=new HashSet<>();long previous=prologue.isEmpty()?0:prologue.get(prologue.size()-1).pcAfterOffset();
        for(int i=0;i<epilogues.size();i++){
            EncodedEpilogue actual=epilogues.get(i);Epilogue expected=plan.epilogues().get(i);
            if(!actual.entryLabel().equals(expected.entryLabel())||!labels.add(actual.entryLabel())||actual.events().isEmpty()||actual.events().get(0).pcAfterOffset()<=previous)
                throw invalid("Actual epilogue entry or order differs");
            es.add(Json.obj("entry_label",actual.entryLabel(),"events",bindEvents(plan,expected.events(),actual.events(),functionBytes,authority,store)));
            previous=actual.events().get(actual.events().size()-1).pcAfterOffset();
        }
        for(ContentRef ref:unwindRefs)store.verifyPresent(ref);
        authority.requireFunction(plan,functionBytes,prologue,epilogues,unwindRefs);
        Request r=plan.request();Map<String,Object> result=Json.obj("frame_plan_id",plan.id(),"target",r.target().id,"profile_hash",r.profileHash(),"function_id",r.functionId(),
                "signature_hash",r.signatureHash(),"function_begin",r.beginLabel(),"function_end",r.endLabel(),"source_site_id",r.sourceSiteId(),"entry_cfa",plan.entryCfa().wire(),
                "return_address_location",plan.returnLocation,"native_frame_bytes",dec(plan.nativeBytes()),"outgoing_bytes",dec(plan.outgoingBytes()),"stack_alignment_bytes",dec(plan.alignment()),
                "slots",plan.slots().stream().map(Slot::wire).toList(),"prologue",p,"epilogues",es,"probe_plan",plan.probe().wire(guardReservationRef.artifactId()),
                "logical_cleanup_plan_ref",r.logicalCleanupPlanRef(),"continuation_ref",r.continuationRef(),"unwind_encoding_kind",plan.unwind().name(),
                "unwind_event_refs",unwindRefs.stream().map(ContentRef::artifactId).toList());
        R8Schema.ofAsset(SCHEMA).validate("FrameRecord",result);return result;
    }
    private static List<Map<String,Object>> bindEvents(Plan plan,List<Event> expected,List<EncodedEvent> actual,long functionBytes,EncoderAuthority authority,R8EvidenceStore store){
        if(expected.size()!=actual.size())throw invalid("Actual native frame event population differs from plan");
        List<Map<String,Object>> result=new ArrayList<>();long previous=-1;String previousGroup=null;ContentRef previousInstruction=null;
        for(int i=0;i<actual.size();i++){
            EncodedEvent a=actual.get(i);Event e=expected.get(i);store.verifyPresent(a.instructionRef());
            if(!a.templateId().equals(e.id())||a.pcAfterOffset()<=0||a.pcAfterOffset()>functionBytes||a.pcAfterOffset()<previous
                    ||a.pcAfterOffset()==previous&&(!e.instructionGroup().equals(previousGroup)||!a.instructionRef().equals(previousInstruction)))throw invalid("Encoded frame event location/order differs");
            authority.requireInstruction(plan,e,a);
            result.add(Json.obj("id",e.id(),"label",a.label(),"pc_after_offset",dec(a.pcAfterOffset()),"kind",e.kind().name(),"sp_before",dec(e.spBefore()),"sp_after",dec(e.spAfter()),
                    "cfa_before",e.cfaBefore().wire(),"cfa_after",e.cfaAfter().wire(),"register_id",option(e.register()),"slot_id",option(e.slotId()),"observed_instruction_ref",a.instructionRef().artifactId()));
            previous=a.pcAfterOffset();previousGroup=e.instructionGroup();previousInstruction=a.instructionRef();
        }
        return List.copyOf(result);
    }

    /** Actual stack extent, guard page geometry and protected storage must be admitted before prologue. */
    interface StackAuthority {
        ContentRef reserve(Plan plan,R8ManagedMeter.Actor actor,long protectedHeapBytes);
        ContentRef confirmEntered(Plan plan,R8ManagedMeter.Actor actor,ContentRef reservation,ContentRef actualPrologue);
        ContentRef confirmRetired(Plan plan,R8ManagedMeter.Actor actor,ContentRef reservation,ContentRef actualClosure);
        ContentRef confirmUnused(Plan plan,R8ManagedMeter.Actor actor,ContentRef reservation,ContentRef actualNotStarted);
    }
    static final class Admission {
        private final Plan plan;private final R8ManagedMeter meter;private final R8ManagedMeter.Actor actor;private final StackAuthority authority;
        private final R8EvidenceStore store;private final R8ManagedMeter.Reservation reservation;private final ContentRef stackProof;private final long protectedBytes;
        private R8ManagedMeter.Charge charge;private boolean ended;
        private Admission(Plan plan,R8ManagedMeter meter,R8ManagedMeter.Actor actor,StackAuthority authority,R8EvidenceStore store,R8ManagedMeter.Reservation reservation,ContentRef stackProof,long protectedBytes){
            this.plan=plan;this.meter=meter;this.actor=actor;this.authority=authority;this.store=store;this.reservation=reservation;this.stackProof=stackProof;this.protectedBytes=protectedBytes;
        }
        ContentRef stackProof(){return stackProof;}
        synchronized void observeEntered(ContentRef actualPrologue){
            if(ended||charge!=null)throw invalid("Frame admission already settled");
            try{
                store.verifyPresent(actualPrologue);ContentRef proof=authority.confirmEntered(plan,actor,stackProof,actualPrologue);store.verifyPresent(proof);
                charge=meter.observeCommitted(reservation,protectedBytes==0?Map.of():Map.of(meter.runKey(R8ManagedMeter.Metric.NATIVE_HEAP),protectedBytes),Map.of(actor.worker(),1L),proof.artifactId());
                meter.finishKnownUnused(reservation,proof.artifactId());
            }catch(RuntimeException failure){if(charge==null)meter.holdUnknown(reservation,actualPrologue.artifactId());else meter.holdReleaseUnknown(charge,actualPrologue.artifactId());ended=true;throw failure;}
        }
        synchronized void observeRetired(ContentRef actualClosure){
            if(ended||charge==null)throw invalid("Actual active frame admission required");
            try{store.verifyPresent(actualClosure);ContentRef proof=authority.confirmRetired(plan,actor,stackProof,actualClosure);store.verifyPresent(proof);meter.releaseConfirmed(charge,proof.artifactId());ended=true;}
            catch(RuntimeException failure){meter.holdReleaseUnknown(charge,actualClosure.artifactId());ended=true;throw failure;}
        }
        synchronized void abandon(ContentRef actualNotStarted){
            if(ended||charge!=null)throw invalid("Only pending frame admission may be abandoned");
            try{store.verifyPresent(actualNotStarted);ContentRef proof=authority.confirmUnused(plan,actor,stackProof,actualNotStarted);store.verifyPresent(proof);meter.finishKnownUnused(reservation,proof.artifactId());ended=true;}
            catch(RuntimeException failure){meter.holdUnknown(reservation,actualNotStarted.artifactId());ended=true;throw failure;}
        }
        synchronized void unknown(ContentRef actualUnknown){
            if(ended)throw invalid("Frame admission already settled");store.verifyPresent(actualUnknown);
            if(charge==null)meter.holdUnknown(reservation,actualUnknown.artifactId());else meter.holdReleaseUnknown(charge,actualUnknown.artifactId());ended=true;
        }
    }
    static Admission reserve(Plan plan,R8ManagedMeter meter,R8ManagedMeter.Step step,long protectedHeapBytes,StackAuthority authority,R8EvidenceStore store){
        Objects.requireNonNull(step);nonnegative(protectedHeapBytes);Objects.requireNonNull(authority);Objects.requireNonNull(store);
        R8ManagedMeter.Actor actor=step.actor;
        R8ManagedMeter.Reservation reservation=meter.reserve(step,new R8ManagedMeter.Demand(protectedHeapBytes==0?Map.of():Map.of(meter.runKey(R8ManagedMeter.Metric.NATIVE_HEAP),protectedHeapBytes),Map.of(actor.worker(),1L),List.of(),List.of()));
        try{ContentRef proof=authority.reserve(plan,actor,protectedHeapBytes);store.verifyPresent(proof);return new Admission(plan,meter,actor,authority,store,reservation,proof,protectedHeapBytes);}
        catch(RuntimeException failure){meter.holdUnknown(reservation,"frame-reservation-unresolved:"+plan.id());throw failure;}
    }

    private static boolean x86(Target t){return t==Target.T_LX||t==Target.T_MX||t==Target.T_WX;}
    private static boolean windows(Target t){return t==Target.T_WX||t==Target.T_WA;}
    private static boolean isA64(Target t){return t==Target.T_LA||t==Target.T_MA||t==Target.T_WA;}
    private static long align(long value,long alignment){return add(value,alignment-1)&-alignment;}
    private static long alignResidue(long minimum,long alignment,long residue){return minimum<=residue?residue:add(align(subtract(minimum,residue),alignment),residue);}
    private static long add(long a,long b){try{return Math.addExact(a,b);}catch(ArithmeticException e){throw new AicException("E_RESOURCE_LIMIT","Native frame size overflow");}}
    private static long subtract(long a,long b){try{return Math.subtractExact(a,b);}catch(ArithmeticException e){throw new AicException("E_RESOURCE_LIMIT","Native frame offset overflow");}}
    private static void alignment(long a){if(a<=0||(a&(a-1))!=0)throw invalid("Alignment must be a positive power of two");}
    private static void nonnegative(long v){if(v<0)throw invalid("Negative native byte count");}
    private static void text(String s){if(s==null||s.isBlank())throw invalid("Missing exact frame identity");}
    private static void digest(String s){if(s==null||!s.matches("[0-9a-f]{64}"))throw invalid("Invalid exact frame profile/signature digest");}
    private static String dec(long n){return Long.toString(n);}
    private static Map<String,Object> option(String value){return value==null?Json.obj("kind","NONE"):Json.obj("kind","SOME","value",value);}
    private static AicException invalid(String message){return new AicException("E_ABI_MISMATCH",message);}
    private static AicException blocked(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
