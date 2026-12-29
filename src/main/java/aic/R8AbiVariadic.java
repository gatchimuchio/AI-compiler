package aic;

import aic.R8AbiClassifier.*;
import aic.R8EvidenceStore.ContentRef;
import aic.R8Product.Target;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Signature;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import aic.R8SymbolCodec.RecordValue;
import java.math.BigInteger;
import java.util.*;

/** Exact finite variadic adapter geometry derived from the same caller classifier. */
final class R8AbiVariadic {
    enum Mode { FIXED,TYPED_VARIADIC,C_ABI_VARIADIC }
    enum Binding { IMPORT_ONLY,TYPED_PACK,NATIVE_CURSOR_ADAPTER }
    enum Area { REGISTER_SAVE,ENTRY_STACK,INCOMING_HOME }
    record Promotion(String sourceTypeId,String promotedTypeId,String operation) {}
    /** The declared extra_types population is the exact post-promotion set. Rules authorize only their explicit sources. */
    record CPolicy(Set<String> permitted,Map<String,Promotion> declared){
        CPolicy{permitted=Set.copyOf(permitted);declared=Map.copyOf(declared);}
        Promotion resolve(Type source){
            Promotion explicit=declared.get(source.id());if(explicit!=null)return explicit;
            if(requiredPromotion(source)!=null||!permitted.contains(source.id()))throw invalid("C variadic source has neither exact admitted identity nor explicitly declared default promotion");
            return new Promotion(source.id(),source.id(),"IDENTITY");
        }
        boolean admits(Type source,Promotion actual){
            if(requiredPromotion(source)==null&&permitted.contains(source.id())&&actual.equals(new Promotion(source.id(),source.id(),"IDENTITY")))return true;
            return resolve(source).equals(actual);
        }
    }
    record Save(String register,String areaId,long byteOffset,long bytes) {}
    record SaveArea(String id,long size,long alignment,boolean incomingContiguous) {
        SaveArea {if(size<0||alignment<=0||(alignment&(alignment-1))!=0)throw invalid("Invalid variadic save extent");}
        R8AbiFramePlan.SlotDemand slotDemand(){return new R8AbiFramePlan.SlotDemand(id,R8AbiFramePlan.SlotKind.VARARG_SAVE,size,alignment,null,null);}
    }
    record ReadPiece(Piece callerPiece,Area area,String slotId,long offset,long bitLow,long bitWidth,long observedWidth) {
        ReadPiece {Objects.requireNonNull(callerPiece);Objects.requireNonNull(area);if(offset<0||bitLow<0||bitWidth<=0||observedWidth<bitWidth)throw invalid("Invalid cursor piece extent");}
        long bytes(){return ceilBytes(Math.addExact(bitLow,observedWidth));}
    }
    record TailArgument(int ordinal,Placement placement,List<ReadPiece> pieces,Copy indirectCopy) {
        TailArgument {pieces=List.copyOf(pieces);}
        String typeId(){return placement.argument().typeId();}
    }
    /** All offsets are relative to actual saved area or entry SP. */
    static final class CursorPlan {
        private final Graph graph;private final Signature signature;private final Target target;private final String id,signatureId,signatureHash,abiHash;private final Plan caller;
        private final List<Promotion> promotions;
        private final int fixedCount;private final List<SaveArea> saveAreas;private final List<Save> saves;private final List<TailArgument> tail;
        private final Map<String,Long> cursor;private final long stackExtent,scratchBytes;
        private CursorPlan(Graph graph,Signature signature,String id,String signatureHash,Plan caller,List<Promotion> promotions,int fixedCount,List<SaveArea> saveAreas,List<Save> saves,
                           List<TailArgument> tail,Map<String,Long> cursor,long stackExtent,long scratchBytes){
            this.graph=graph;this.signature=signature;this.target=caller.target();this.id=id;this.signatureId=signature.id();this.signatureHash=signatureHash;this.abiHash=caller.abiHash();this.caller=caller;this.promotions=List.copyOf(promotions);this.fixedCount=fixedCount;this.saveAreas=List.copyOf(saveAreas);
            this.saves=List.copyOf(saves);this.tail=List.copyOf(tail);this.cursor=Map.copyOf(cursor);this.stackExtent=stackExtent;this.scratchBytes=scratchBytes;
        }
        Graph graph(){return graph;}Signature signature(){return signature;}Target target(){return target;}String id(){return id;}String signatureId(){return signatureId;}String signatureHash(){return signatureHash;}String abiHash(){return abiHash;}Plan caller(){return caller;}List<Promotion> promotions(){return promotions;}
        int fixedCount(){return fixedCount;}List<SaveArea> saveAreas(){return saveAreas;}List<Save> saves(){return saves;}List<TailArgument> tail(){return tail;}
        Map<String,Long> initialCursor(){return cursor;}long stackExtent(){return stackExtent;}long scratchBytes(){return scratchBytes;}
        List<R8AbiFramePlan.SlotDemand> frameSlotDemands(){return saveAreas.stream().filter(a->a.size()!=0).map(SaveArea::slotDemand).toList();}
        void requireFrame(R8AbiFramePlan.Plan frame){
            if(frame.request().target()!=target||!frame.abiHash().equals(abiHash))throw invalid("Cursor and frame profile differ");
            for(SaveArea area:saveAreas)if(area.size()!=0){
                R8AbiFramePlan.Slot slot=frame.slot(area.id());
                if(slot.kind()!=R8AbiFramePlan.SlotKind.VARARG_SAVE||slot.size()!=area.size()||slot.alignment()!=area.alignment()
                        ||area.incomingContiguous()&&slot.offset()!=frame.nativeBytes()-area.size())throw invalid("Actual cursor save slot differs from ABI geometry");
            }
        }
    }
    static String requiredPromotion(Type source){
        if(source.kind()==TypeKind.BOOL||source.kind()==TypeKind.INT&&source.width()<32)return "i32";
        if(source.kind()==TypeKind.FLOAT&&source.width()==32)return "f64";return null;
    }
    static void validatePromotion(Graph graph,Type source,Type promoted,String conversion){
        if(graph.type(source.id())!=source||graph.type(promoted.id())!=promoted)throw invalid("Foreign TypeId in variadic promotion");
        boolean narrow=source.kind()==TypeKind.BOOL||source.kind()==TypeKind.INT&&source.width()<32;
        if(narrow){
            if(!promoted.id().equals("i32")||promoted.kind()!=TypeKind.INT||promoted.width()!=32||!promoted.signed())throw invalid("C default promotion must represent all narrow integer values in exact i32");
            if(!Set.of("SIGN_EXTEND","ZERO_EXTEND","INTEGER_VALUE_PRESERVING").contains(conversion)
                    ||conversion.equals("SIGN_EXTEND")&&(source.kind()==TypeKind.BOOL||!source.signed())
                    ||conversion.equals("ZERO_EXTEND")&&source.kind()==TypeKind.INT&&source.signed())
                throw invalid("Explicit C integer promotion differs from source value semantics");
        }else if(source.kind()==TypeKind.FLOAT&&source.width()==32){
            if(!promoted.id().equals("f64")||promoted.kind()!=TypeKind.FLOAT||promoted.width()!=64||!conversion.equals("FLOAT_WIDEN"))throw invalid("C f32 promotion requires explicit exact f64 widening");
        }else if(!source.equals(promoted)||!(conversion.equals("IDENTITY")||source.kind()==TypeKind.INT&&conversion.equals("INTEGER_VALUE_PRESERVING")))
            throw invalid("Already promoted variadic values require exact identity or separately admitted native conversion");
    }
    static CPolicy cPolicy(Graph graph,Signature signature,R8SymbolJson.Checkpoint checkpoint){
        RecordValue policy=R8TypedCore.record(signature.syntax().field("variadic_policy"));
        if(!R8TypedCore.text(policy,"kind").equals("C_ABI_VARIADIC"))throw invalid("Exact declared C_ABI variadic mode required");
        Set<String> permitted=R8TypedCore.set(policy,"extra_types");
        for(String id:permitted){
            checkpoint.check();Type type=graph.type(id);if(type==null||type.isVoid()||requiredPromotion(type)!=null)throw invalid("C extra_types must contain only exact admissible post-promotion TypeIds");
        }
        Map<String,Promotion> rules=new LinkedHashMap<>();
        for(RecordValue rule:R8TypedCore.records(policy,"default_promotion_rules")){
            checkpoint.check();String sourceId=R8TypedCore.text(rule,"source_type"),targetId=R8TypedCore.text(rule,"promoted_type"),conversion=R8TypedCore.text(rule,"conversion");
            Type source=graph.type(sourceId),target=graph.type(targetId);if(source==null||target==null||source.isVoid()||target.isVoid()||!permitted.contains(targetId))throw invalid("C promotion source or admitted post-promotion destination is absent");
            if(conversion.equals("IDENTITY"))throw invalid("A declared C default-promotion rule must use its exact authored conversion kind");
            validatePromotion(graph,source,target,conversion);Promotion declared=new Promotion(sourceId,targetId,conversion);
            if(rules.putIfAbsent(sourceId,declared)!=null)throw invalid("C promotion source has multiple declared rules");
        }
        return new CPolicy(permitted,rules);
    }
    static CursorPlan plan(Graph graph,Signature signature,Plan caller,int fixedCount,List<Promotion> actualPromotions,long trustedExtraBound,
                           R8SymbolJson.Checkpoint checkpoint){
        Objects.requireNonNull(graph);Objects.requireNonNull(signature);Objects.requireNonNull(caller);Objects.requireNonNull(checkpoint);
        actualPromotions=List.copyOf(actualPromotions);
        if(graph.signatures().get(signature.id())!=signature||graph.target()!=caller.target())throw invalid("Cursor signature/target differs from accepted graph");
        RecordValue policy=R8TypedCore.record(signature.syntax().field("variadic_policy"));
        Mode mode=Mode.valueOf(R8TypedCore.text(policy,"kind"));
        if(mode!=Mode.C_ABI_VARIADIC)throw invalid("Native cursor requires C_ABI_VARIADIC mode");
        if(!signature.abi().equals("DP09-ABI-"+graph.target().id)||!signature.callingConvention().equals(signature.abi()))throw invalid("Native cursor requires the exact selected native signature ABI");
        RecordValue binding=R8TypedCore.record(policy.field("callee_binding"));
        if(Binding.valueOf(R8TypedCore.text(binding,"kind"))!=Binding.NATIVE_CURSOR_ADAPTER)throw invalid("Native cursor requires explicit NATIVE_CURSOR_ADAPTER");
        String pack=R8TypedCore.text(binding,"pack_param_id");
        var fixed=signature.parameters();
        if(fixed.stream().anyMatch(p->p.id().equals(pack))||fixedCount!=fixed.size()||fixedCount<0||fixedCount>caller.arguments().size())throw invalid("Exact fixed native parameter prefix differs");
        if(!caller.variadic()||caller.fixedCount()!=fixedCount)throw invalid("Actual native classifier must use this exact variadic fixed prefix");
        for(int i=0;i<fixedCount;i++){
            var actual=caller.arguments().get(i).argument();var expected=fixed.get(i);
            if(!actual.paramId().equals(expected.id())||!actual.typeId().equals(expected.type().id()))throw invalid("Native fixed prefix TypeId/order differs");
        }
        int extras=caller.arguments().size()-fixedCount;
        if(trustedExtraBound<0||extras>trustedExtraBound)throw new AicException("E_RESOURCE_LIMIT","Variadic argument count exceeds actual admitted resource bound");
        RecordValue max=R8TypedCore.record(policy.field("max_extra_args"));
        if(R8TypedCore.text(max,"kind").equals("SOME")&&BigInteger.valueOf(extras).compareTo(new BigInteger(R8TypedCore.text(max,"value")))>0)
            throw invalid("Variadic argument count exceeds declared bound");
        CPolicy admitted=cPolicy(graph,signature,checkpoint);
        if(actualPromotions.size()!=extras)throw invalid("Missing exact promoted native tail identities");
        for(int i=0;i<extras;i++){
            checkpoint.check();Promotion p=actualPromotions.get(i);String type=caller.arguments().get(fixedCount+i).argument().typeId();
            Type source=graph.type(p.sourceTypeId()),promoted=graph.type(p.promotedTypeId());
            if(source==null||promoted==null||!type.equals(promoted.id())||!admitted.permitted().contains(type))throw invalid("Variadic promoted TypeId outside exact signature");
            if(!admitted.admits(source,p))throw invalid("Actual C promotion differs from the exact declared source and destination contract");
            validatePromotion(graph,source,promoted,p.operation());
        }
        return geometry(graph,signature,caller,fixedCount,actualPromotions,checkpoint);
    }
    private static CursorPlan geometry(Graph graph,Signature signature,Plan caller,int fixed,List<Promotion> actualPromotions,R8SymbolJson.Checkpoint checkpoint){
        Target target=caller.target();Cursor n=caller.named();List<SaveArea> areas=new ArrayList<>();List<Save> saves=new ArrayList<>();Map<String,Long> cursor=new LinkedHashMap<>();
        long bias=exact(caller.entryStackBias()),stack=add(bias,exact(caller.stackBytes())),namedStack=add(bias,exact(n.stackEnd()));
        switch(target){
            case T_LX,T_MX->{
                if(n.gp()<0||n.gp()>6||n.fp()<0||n.fp()>8||caller.sysvAl()<0||caller.sysvAl()>8)throw invalid("SysV variadic bank count differs");
                areas.add(new SaveArea("vararg-sysv",176,16,false));String[] gp={"rdi","rsi","rdx","rcx","r8","r9"};
                for(int i=n.gp();i<6;i++)saves.add(new Save(gp[i],"vararg-sysv",i*8L,8));
                for(int i=n.fp();i<caller.sysvAl();i++)saves.add(new Save("xmm"+i,"vararg-sysv",48+i*16L,16));
                cursor.put("gp_offset",n.gp()*8L);cursor.put("fp_offset",48+n.fp()*16L);cursor.put("overflow_entry_offset",namedStack);cursor.put("simd_upper_bound",(long)caller.sysvAl());
            }
            case T_WX->{
                if(n.ordinal()<0||!caller.homeBytes().equals(BigInteger.valueOf(32)))throw invalid("Windows x64 variadic home geometry differs");
                String[] gp={"rcx","rdx","r8","r9"};for(int i=Math.min(4,n.ordinal());i<4;i++)saves.add(new Save(gp[i],"incoming-home",add(bias,i*8L),8));
                cursor.put("entry_cursor",add(bias,n.ordinal()*8L));
            }
            case T_LA->{
                requireBank(n.gp());requireBank(n.fp());areas.add(new SaveArea("vararg-arm-gp",(8-n.gp())*8L,8,false));areas.add(new SaveArea("vararg-arm-fp",(8-n.fp())*16L,16,false));
                for(int i=n.gp();i<8;i++)saves.add(new Save("x"+i,"vararg-arm-gp",(i-n.gp())*8L,8));
                for(int i=n.fp();i<8;i++)saves.add(new Save("v"+i,"vararg-arm-fp",(i-n.fp())*16L,16));
                cursor.put("gr_offs",-(8-n.gp())*8L);cursor.put("vr_offs",-(8-n.fp())*16L);cursor.put("stack_entry_offset",namedStack);
            }
            case T_MA->cursor.put("stack_entry_offset",namedStack);
            case T_WA,T_LR->{
                int first=target==Target.T_WA?(int)Math.min(8,ceilBytes(exact(n.imaginaryBytes()))):n.gp();
                requireBank(first);long saveBytes=(8-first)*8L;areas.add(new SaveArea("vararg-incoming-gp",saveBytes,8,true));
                for(int i=first;i<8;i++)saves.add(new Save((target==Target.T_WA?"x":"a")+i,"vararg-incoming-gp",(i-first)*8L,8));
                long initial=target==Target.T_WA?subtract(exact(n.imaginaryBytes()),64):first<8?-saveBytes:namedStack;
                cursor.put("entry_cursor",initial);
            }
        }
        Map<String,Save> registerSave=new HashMap<>();for(Save s:saves)if(registerSave.put(s.register(),s)!=null)throw invalid("Duplicate variadic save register");
        Map<String,Copy> copies=new HashMap<>();for(Copy copy:caller.copies())if(!copy.returnBuffer())copies.put(copy.paramId(),copy);
        List<TailArgument> tail=new ArrayList<>();long scratch=0;
        for(int i=fixed;i<caller.arguments().size();i++){
            checkpoint.check();Placement arg=caller.arguments().get(i);List<ReadPiece> reads=reads(arg,target,registerSave,bias,stack,namedStack);
            Copy indirect=arg.indirect()?copies.get(arg.argument().paramId()):null;
            if(arg.indirect()&&indirect==null)throw invalid("Indirect variadic argument has no exact native copy");
            scratch=add(scratch,exact(arg.argument().nativeType().size()));
            for(ReadPiece read:reads)scratch=add(scratch,Math.multiplyExact(2,read.bytes()));
            if(indirect!=null)scratch=add(scratch,Math.multiplyExact(2,exact(indirect.extent())));
            tail.add(new TailArgument(i-fixed,arg,reads,indirect));
        }
        String signatureHash=R8ForeignBinding.signatureHash(signature,checkpoint);
        String id=Archive.sha256(Json.canonicalMetadataBytes(Json.obj("target",target.id,"abi",caller.abiHash(),"signature",signature.id(),"signature_sha256",signatureHash,"fixed",fixed,"classified_variadic",caller.variadic(),"cursor",cursor,
                "promotions",actualPromotions.stream().map(p->Json.obj("source_type",p.sourceTypeId(),"promoted_type",p.promotedTypeId(),"conversion",p.operation())).toList(),
                "save",saves.stream().map(s->Json.obj("register",s.register(),"area",s.areaId(),"offset",s.byteOffset(),"size",s.bytes())).toList(),
                "tail",tail.stream().map(t->Json.obj("type",t.typeId(),"pieces",t.pieces().stream().map(p->Json.obj("piece",p.callerPiece().wire(),"extension",p.callerPiece().extension().name())).toList())).toList(),"stack",stack,"scratch",scratch),16_777_216,128,checkpoint::check));
        return new CursorPlan(graph,signature,id,signatureHash,caller,actualPromotions,fixed,areas,saves,tail,cursor,stack,scratch);
    }
    private static List<ReadPiece> reads(Placement arg,Target target,Map<String,Save> registerSave,long bias,long stack,long namedStack){
        List<ReadPiece> reads=new ArrayList<>();
        boolean duplicate=arg.pieces().stream().anyMatch(p->p.abiClass()==AbiClass.DUPLICATE);
        for(Piece p:arg.pieces()){
            if(duplicate&&target==Target.T_WX&&p.location() instanceof Register reg&&reg.bank()!=Bank.GP)continue;
            if(p.location() instanceof Register reg){
                String name=reg.registerId();if(target==Target.T_LA&&reg.bank()!=Bank.GP&&name.matches("[sd][0-7]"))name="v"+name.substring(1);
                Save saved=registerSave.get(name);if(saved==null)throw invalid("Caller anonymous register outside exact callee save bank: "+name);
                long low=exact(reg.bitLow()),width=exact(p.bitWidth()),observed=p.extension()==Extension.NONE?width:exact(reg.widthBits());
                ReadPiece read=new ReadPiece(p,saved.areaId().equals("incoming-home")?Area.INCOMING_HOME:Area.REGISTER_SAVE,saved.areaId(),saved.byteOffset(),low,width,observed);
                if(read.bytes()>saved.bytes())throw invalid("Variadic register payload exceeds exact saved extent");reads.add(read);
            }else if(p.location() instanceof R8AbiClassifier.Stack loc){
                long offset=add(bias,exact(loc.offsetBytes())),width=exact(p.bitWidth());ReadPiece read=new ReadPiece(p,Area.ENTRY_STACK,null,offset,0,width,width);
                if(read.bytes()>exact(loc.sizeBytes())||offset<namedStack||add(offset,read.bytes())>stack)throw invalid("Anonymous stack argument outside declared caller extent");reads.add(read);
            }else throw invalid("Unknown variadic native location");
        }
        if(arg.argument().nativeType().size().signum()!=0&&reads.isEmpty())throw invalid("Nonempty variadic native argument without pieces");
        return List.copyOf(reads);
    }
    /** Independently admitted native count, argument sequence, actual saved registers and stack/copy extents. */
    interface CursorAuthority {
        ContentRef admit(CursorPlan plan,R8AbiFramePlan.Plan frame,R8ManagedMeter.Actor actor,ContentRef actualCallerContract,long extraCount,List<String> actualTypeSequence);
        ContentRef savedRegisterEvidence(CursorPlan plan,ContentRef admission,List<Save> saves);
        PhysicalRead read(CursorPlan plan,ContentRef admission,TailArgument argument,ReadPiece piece);
        PhysicalRead readAuthorizedCopy(CursorPlan plan,ContentRef admission,TailArgument argument,BigInteger actualPointer);
        LogicalArgument convert(CursorPlan plan,ContentRef admission,TailArgument argument,byte[] valueBytes,List<ContentRef> reads);
        CursorClosure close(CursorPlan plan,ContentRef admission,List<ContentRef> argumentObservations);
    }
    record PhysicalRead(byte[] bytes,ContentRef observation) {
        PhysicalRead{bytes=bytes.clone();Objects.requireNonNull(observation);}
        @Override public byte[] bytes(){return bytes.clone();}
    }
    record LogicalArgument(R8LogicalValue.Value value,ContentRef observation) {
        LogicalArgument{Objects.requireNonNull(value);Objects.requireNonNull(observation);}
    }
    record CursorClosure(long observedScratchBytes,ContentRef observation) {
        CursorClosure {if(observedScratchBytes<0)throw invalid("Negative actual cursor scratch extent");Objects.requireNonNull(observation);}
    }
    static final class CursorAdmission {
        private final CursorPlan plan;private final CursorAuthority authority;private final R8EvidenceStore store;
        private final R8ManagedMeter meter;private final R8ManagedMeter.Reservation reservation;private final ContentRef admission;
        private final List<ContentRef> arguments=new ArrayList<>();private int index;private boolean closed;
        private CursorAdmission(CursorPlan plan,CursorAuthority authority,R8EvidenceStore store,R8ManagedMeter meter,R8ManagedMeter.Reservation reservation,ContentRef admission){
            this.plan=plan;this.authority=authority;this.store=store;this.meter=meter;this.reservation=reservation;this.admission=admission;
        }
        synchronized LogicalArgument next(R8SymbolJson.Checkpoint checkpoint){
            if(closed||index>=plan.tail().size())throw invalid("Cursor exhausted or closed");
            checkpoint.check();TailArgument argument=plan.tail().get(index);List<ContentRef> observed=new ArrayList<>();
            try{
                long size=argument.indirectCopy()==null?exact(argument.placement().argument().nativeType().size()):8;
                byte[] image=new byte[Math.toIntExact(size)];
                for(ReadPiece piece:argument.pieces()){
                    checkpoint.check();PhysicalRead actual=authority.read(plan,admission,argument,piece);
                    store.verifyPresent(actual.observation());observed.add(actual.observation());
                    byte[] bytes=actual.bytes();if(bytes.length!=piece.bytes())throw invalid("Actual cursor read size differs from planned extent");
                    verifyExtension(piece,bytes);
                    long start=add(Math.multiplyExact(exact(piece.callerPiece().byteOffset()),8),exact(piece.callerPiece().bitOffset()));
                    if(add(start,piece.bitWidth())>Math.multiplyExact(size,8))throw invalid("Actual cursor destination exceeds native argument");
                    for(long bit=0;bit<piece.bitWidth();bit++){
                        long src=add(piece.bitLow(),bit),dst=add(start,bit);
                        int bitValue=(bytes[Math.toIntExact(src/8)]>>>(int)(src%8))&1;
                        int to=Math.toIntExact(dst/8),mask=1<<(int)(dst%8);image[to]=(byte)((image[to]&~mask)|(bitValue==0?0:mask));
                    }
                }
                if(argument.indirectCopy()!=null){
                    BigInteger pointer=BigInteger.ZERO;for(int i=image.length-1;i>=0;i--)pointer=pointer.shiftLeft(8).add(BigInteger.valueOf(image[i]&255));
                    if(pointer.signum()==0||pointer.mod(argument.indirectCopy().alignment()).signum()!=0)throw invalid("Native copy pointer outside admitted aligned region");
                    PhysicalRead actual=authority.readAuthorizedCopy(plan,admission,argument,pointer);
                    store.verifyPresent(actual.observation());observed.add(actual.observation());image=actual.bytes();
                    if(image.length!=exact(argument.indirectCopy().extent()))throw invalid("Native indirect copy byte extent differs");
                }
                LogicalArgument value=authority.convert(plan,admission,argument,image,List.copyOf(observed));store.verifyPresent(value.observation());
                if(!value.value().type().id().equals(argument.typeId()))throw invalid("Actual promoted logical value has wrong TypeId");
                arguments.add(value.observation());index++;return value;
            }catch(RuntimeException|OutOfMemoryError failure){closed=true;meter.holdUnknown(reservation,admission.artifactId());throw failure;}
        }
        synchronized ContentRef finish(){
            if(closed||index!=plan.tail().size())throw invalid("Variadic cursor has not observed all admitted arguments");
            try{
                CursorClosure closure=authority.close(plan,admission,List.copyOf(arguments));ContentRef actual=closure.observation();store.verifyPresent(actual);
                // The native adapter must retain actual logical pack/allocation charges separately.
                if(closure.observedScratchBytes()!=0){
                    var charge=meter.observeCommitted(reservation,Map.of(meter.runKey(R8ManagedMeter.Metric.NATIVE_HEAP),closure.observedScratchBytes()),Map.of(),actual.artifactId());
                    meter.releaseConfirmed(charge,actual.artifactId());
                }
                meter.finishKnownUnused(reservation,actual.artifactId());closed=true;return actual;
            }catch(RuntimeException failure){closed=true;meter.holdUnknown(reservation,admission.artifactId());throw failure;}
        }
        synchronized void unknown(ContentRef observation){
            if(closed)throw invalid("Variadic cursor already closed");store.verifyPresent(observation);meter.holdUnknown(reservation,observation.artifactId());closed=true;
        }
    }
    private static void verifyExtension(ReadPiece piece,byte[] bytes){
        if(piece.observedWidth()==piece.bitWidth())return;
        int expected=switch(piece.callerPiece().extension()){
            case SIGN_EXTEND_32,SIGN_EXTEND_32_TO_64->bit(bytes,add(piece.bitLow(),piece.bitWidth()-1));
            case ZERO_EXTEND_32,ZERO_EXTEND_32_SIGN_EXTEND_64->0;
            case NAN_BOX_F32->1;
            case NONE->throw invalid("Unexpected native extension bits");
        };
        for(long i=piece.bitWidth();i<piece.observedWidth();i++)if(bit(bytes,add(piece.bitLow(),i))!=expected)
            throw invalid("Actual native argument extension differs from ABI plan");
    }
    private static int bit(byte[] bytes,long index){return (bytes[Math.toIntExact(index/8)]>>>(int)(index%8))&1;}
    static CursorAdmission admit(CursorPlan plan,R8AbiFramePlan.Plan frame,R8ManagedMeter meter,R8ManagedMeter.Step step,
                                 ContentRef actualCallerContract,long actualCount,List<String> actualTypeSequence,
                                 CursorAuthority authority,R8EvidenceStore store){
        Objects.requireNonNull(authority);Objects.requireNonNull(step);plan.requireFrame(frame);store.verifyPresent(actualCallerContract);
        if(actualCount!=plan.tail().size()||!actualTypeSequence.equals(plan.tail().stream().map(TailArgument::typeId).toList()))
            throw invalid("Independent native count/type sequence differs from exact cursor plan");
        var reservation=meter.reserve(step,R8ManagedMeter.Demand.counters(plan.scratchBytes()==0?Map.of():Map.of(meter.runKey(R8ManagedMeter.Metric.NATIVE_HEAP),plan.scratchBytes())));
        try{
            ContentRef admission=authority.admit(plan,frame,step.actor,actualCallerContract,actualCount,List.copyOf(actualTypeSequence));store.verifyPresent(admission);
            ContentRef saved=authority.savedRegisterEvidence(plan,admission,plan.saves());store.verifyPresent(saved);
            return new CursorAdmission(plan,authority,store,meter,reservation,admission);
        }catch(RuntimeException failure){meter.holdUnknown(reservation,actualCallerContract.artifactId());throw failure;}
    }
    private static void requireBank(int count){if(count<0||count>8)throw invalid("Variadic bank cursor outside ABI");}
    private static long ceilBytes(long bits){return add(bits,7)/8;}
    private static long exact(BigInteger value){try{return value.longValueExact();}catch(ArithmeticException e){throw new AicException("E_RESOURCE_LIMIT","Variadic physical extent exceeds guard budget");}}
    private static long add(long a,long b){try{return Math.addExact(a,b);}catch(ArithmeticException e){throw new AicException("E_RESOURCE_LIMIT","Variadic extent overflow");}}
    private static long subtract(long a,long b){try{return Math.subtractExact(a,b);}catch(ArithmeticException e){throw new AicException("E_RESOURCE_LIMIT","Variadic cursor overflow");}}
    private static AicException invalid(String message){return new AicException("E_ABI_MISMATCH",message);}
}
