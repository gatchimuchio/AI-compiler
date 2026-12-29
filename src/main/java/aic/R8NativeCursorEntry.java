package aic;

import aic.R8AbiVariadic.CursorPlan;
import aic.R8AbiVariadic.ReadPiece;
import aic.R8AbiVariadic.Save;
import aic.R8AbiVariadic.TailArgument;
import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Imm;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Mem;
import aic.R8MachineIR.Reg;
import aic.R8MachineIR.Register;
import aic.R8NativeManagedLowering.Environment;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Generated native callee cursor save and byte reconstruction, prior to private AIC argument frame construction. */
final class R8NativeCursorEntry {
    private static final String SCRATCH="vararg-decode-scratch";
    private R8NativeCursorEntry(){}
    /** The actual native entry wrapper supplies independent caller proof, frame reservation and exact type sequence. */
    record Admission(String cursorPlan,String framePlan,ContentRef callerContract,Reg actualCount,List<Reg> actualTypes,
                     Reg frameStart,Reg frameExtent,Reg entryStack,Reg entryExtent,Reg frameReservation,Reg callerEvidence,Reg stackAuthority){
        Admission{Objects.requireNonNull(cursorPlan);Objects.requireNonNull(framePlan);Objects.requireNonNull(callerContract);actualTypes=List.copyOf(actualTypes);}
    }
    /** The generated wrapper's stable frame-demand ID is bound to the actual finalized FramePlan by the runtime registry. */
    record CapturedAdmission(Admission actual,ContentRef frameRequirements,Reg finalizedFrameIdentity,Reg finalizedFrameObservation){
        CapturedAdmission{Objects.requireNonNull(actual);Objects.requireNonNull(frameRequirements);Objects.requireNonNull(finalizedFrameIdentity);Objects.requireNonNull(finalizedFrameObservation);}
    }
    record CopyAdmission(R8AbiClassifier.Copy planned,Reg actualPointer,Reg regionBase,Reg regionExtent,Reg generation,Reg permission,Reg observation){}
    interface CopyAuthority {
        /** Physical region material for this exact existing admitted native copy, never a replacement argument value. */
        CopyAdmission authorize(R8WordBuilder b,Admission actual,TailArgument argument,Reg pointer,Label denied,Label unknown);
    }
    static final class Saved {
        private final CursorPlan plan;private final R8AbiFramePlan.Plan frame;private final Admission admission;private final Reg sp,entry,scratch;private final Map<String,Reg> areas;private boolean consumed,decoded;private List<Image> images;
        private Saved(CursorPlan plan,R8AbiFramePlan.Plan frame,Admission admission,Reg sp,Reg entry,Reg scratch,Map<String,Reg> areas){this.plan=plan;this.frame=frame;this.admission=admission;this.sp=sp;this.entry=entry;this.scratch=scratch;this.areas=Map.copyOf(areas);}
        CursorPlan plan(){return plan;}Admission admission(){return admission;}
        void claimImages(List<Image> actual){if(decoded||images==null||!images.equals(actual))throw invalid("Native cursor conversion requires its exact once-read image population");decoded=true;}
    }
    static final class Image {
        private final TailArgument argument;private final Reg base;private final long bytes;private final Saved saved;
        private Image(TailArgument argument,Reg base,long bytes,Saved saved){this.argument=argument;this.base=base;this.bytes=bytes;this.saved=saved;}
        TailArgument argument(){return argument;}Reg base(){return base;}long bytes(){return bytes;}Saved saved(){return saved;}
    }
    static List<R8AbiFramePlan.SlotDemand> slots(CursorPlan plan){
        List<R8AbiFramePlan.SlotDemand> result=new ArrayList<>(plan.frameSlotDemands());
        if(plan.scratchBytes()!=0)result.add(new R8AbiFramePlan.SlotDemand(SCRATCH,R8AbiFramePlan.SlotKind.NATIVE_COPY,plan.scratchBytes(),16,null,plan.id()));return List.copyOf(result);
    }
    /** Deterministic prefix geometry before register allocation. The incoming-contiguous slot remains relative to actual entry SP. */
    record Layout(CursorPlan cursor,List<R8AbiFramePlan.SlotDemand> demands,Map<String,Long> offsets,long scratchOffset){
        Layout{demands=List.copyOf(demands);offsets=Map.copyOf(offsets);}
        void requireFrame(R8AbiFramePlan.Plan frame){
            cursor.requireFrame(frame);for(var demand:demands){var actual=frame.slot(demand.id());
                if(actual.kind()!=demand.kind()||actual.size()!=demand.size()||actual.alignment()!=demand.alignment()||!actual.base().equals("FRAME_SP"))throw invalid("Actual finalized cursor slot geometry differs");
                Long fixed=offsets.get(demand.id());if(fixed!=null&&actual.offset()!=fixed)throw invalid("Actual finalized cursor prefix offset differs");
                if(demand.id().equals(SCRATCH)&&!cursor.id().equals(actual.ownerRef()))throw invalid("Actual cursor reconstruction slot owner differs");
            }
        }
    }
    private static long align(long value,long alignment){return Math.addExact(value,alignment-1)&-alignment;}
    static Layout layout(CursorPlan plan,long outgoing){
        List<R8AbiFramePlan.SlotDemand> demands=slots(plan);Map<String,Long> offsets=new LinkedHashMap<>();long next=outgoing;
        for(var demand:demands){if(demand.id().equals("vararg-incoming-gp"))continue;next=align(next,demand.alignment());offsets.put(demand.id(),next);next=addExact(next,demand.size());}
        return new Layout(plan,demands,offsets,align(next,16));
    }
    private static Reg physical(String id,String kind,int width){return new Reg(new Register("PHYSICAL",id,kind,width));}
    private static Imm imm(long n,int width){return new Imm(BigInteger.valueOf(n),width,"UNSIGNED");}
    private static Reg stackPointer(R8WordBuilder b){
        String isa=R8MirForms.isa(b.target());Reg physical=physical(isa.equals("x86_64")?"rsp":isa.equals("aarch64")?"sp":"x2","GPR",64),result=b.fresh("native-entry-sp");
        if(isa.equals("aarch64"))b.direct("add.imm",Map.of("sf",imm(1,1),"sh",imm(0,1),"imm12",imm(0,12),"rn",physical,"rd",result));else b.move(result,physical);
        b.pointer(result,"STACK");return result;
    }
    private static AicException invalid(String detail){return new AicException("E_ABI_MISMATCH",detail);}
    private static long exact(BigInteger number){try{return number.longValueExact();}catch(ArithmeticException e){throw new AicException("E_RESOURCE_LIMIT","Native cursor extent exceeds exact machine bound");}}
    private static long addExact(long a,long c){try{return Math.addExact(a,c);}catch(ArithmeticException e){throw new AicException("E_RESOURCE_LIMIT","Native cursor extent overflow");}}
    private static Reg at(R8WordBuilder b,Reg base,long offset,Label unknown){if(offset<0)throw invalid("Negative native cursor byte offset");return checkedAdd(b,base,b.literal(offset),unknown);}
    private static void distinct(R8WordBuilder b,Reg a,long length,Reg c,long extent,Label unknown){
        if(length==0||extent==0)return;Reg end=at(b,a,length,unknown),other=at(b,c,extent,unknown);constant(b,and(b,ult(b,a,other),ult(b,c,end)),0,unknown);
    }
    private static Reg area(R8WordBuilder b,CursorPlan plan,R8AbiFramePlan.Plan frame,Reg frameStart,Reg entry,String id,Label unknown){
        if(id.equals("incoming-home"))return entry;
        var specification=plan.saveAreas().stream().filter(a->a.id().equals(id)).findFirst().orElseThrow(()->invalid("Unadmitted native save area"));
        var slot=frame.slot(id);if(slot.size()!=specification.size()||slot.alignment()!=specification.alignment()||!slot.base().equals("FRAME_SP"))throw invalid("Exact native save slot differs from cursor");
        Reg base=at(b,frameStart,slot.offset(),unknown);pointer(b,base,slot.alignment(),unknown);return base;
    }
    /** Emit immediately after the admitted native prologue, before consuming or clobbering incoming variadic arguments. */
    static Saved save(R8WordBuilder b,Environment env,CursorPlan plan,R8AbiFramePlan.Plan frame,Admission actual,R8EvidenceStore store,Label denied,Label unknown){
        if(plan.target()!=b.target()||env.graph()!=plan.graph()||!plan.id().equals(actual.cursorPlan())||!frame.id().equals(actual.framePlan()))throw invalid("Actual native cursor/entry frame identity differs");
        var signature=env.graph().signatures().get(plan.signatureId());if(signature!=plan.signature()||!signature.abi().equals("DP09-ABI-"+plan.target().id)||!signature.callingConvention().equals(signature.abi()))throw invalid("Native cursor requires the exact selected native ABI signature");
        var policy=R8TypedCore.record(signature.syntax().field("variadic_policy"));if(!R8TypedCore.text(policy,"kind").equals("C_ABI_VARIADIC")||!R8TypedCore.text(R8TypedCore.record(policy.field("callee_binding")),"kind").equals("NATIVE_CURSOR_ADAPTER"))throw invalid("Native cursor entry is confined to the approved C_ABI adapter mode");
        plan.requireFrame(frame);store.verifyPresent(actual.callerContract());
        equal(b,actual.actualCount(),b.literal(plan.tail().size()),denied);if(actual.actualTypes().size()!=plan.tail().size())throw invalid("Exact independently admitted type observation population required");
        for(int i=0;i<plan.tail().size();i++)equal(b,actual.actualTypes().get(i),env.index(b,env.graph().type(plan.tail().get(i).typeId())),denied);
        for(Reg evidence:List.of(actual.frameReservation(),actual.callerEvidence(),actual.stackAuthority()))nonzero(b,evidence,denied);
        Reg sp=stackPointer(b);pointer(b,sp,frame.alignment(),unknown);equal(b,actual.frameStart(),sp,unknown);equal(b,actual.frameExtent(),b.literal(frame.nativeBytes()),unknown);
        Reg entry=at(b,sp,frame.nativeBytes(),unknown);equal(b,actual.entryStack(),entry,unknown);b.pointer(entry,"STACK");
        equal(b,and(b,entry,b.literal(frame.request().entry().modulus()-1)),b.literal(frame.request().entry().residue()),unknown);
        atMost(b,b.literal(plan.stackExtent()),actual.entryExtent(),denied);checkedAdd(b,entry,actual.entryExtent(),unknown);
        Reg scratch=b.literal(0);
        if(plan.scratchBytes()!=0){var slot=frame.slot(SCRATCH);if(slot.kind()!=R8AbiFramePlan.SlotKind.NATIVE_COPY||slot.size()!=plan.scratchBytes()||slot.alignment()!=16||!plan.id().equals(slot.ownerRef())||!slot.base().equals("FRAME_SP"))throw invalid("Exact cursor reconstruction scratch slot missing");
            scratch=at(b,sp,slot.offset(),unknown);pointer(b,scratch,16,unknown);atMost(b,at(b,scratch,slot.size(),unknown),entry,unknown);
            for(var save:plan.saveAreas())if(save.size()!=0)distinct(b,scratch,slot.size(),area(b,plan,frame,sp,entry,save.id(),unknown),save.size(),unknown);
        }
        String isa=R8MirForms.isa(b.target());
        if(plan.target()==R8Product.Target.T_LX||plan.target()==R8Product.Target.T_MX){Reg al=and(b,physical("rax","GPR",64),b.literal(255));atMost(b,b.literal(plan.caller().sysvAl()),al,denied);atMost(b,al,b.literal(8),denied);}
        for(Save save:plan.saves()){
            Reg base=area(b,plan,frame,sp,entry,save.areaId(),unknown);long bytes=save.bytes(),end=addExact(save.byteOffset(),bytes);
            if(save.areaId().equals("incoming-home")){long bias=exact(plan.caller().entryStackBias());if(save.byteOffset()<bias||end>addExact(bias,exact(plan.caller().homeBytes())))throw invalid("Native home register save outside incoming home area");atMost(b,b.literal(end),actual.entryExtent(),denied);}
            else {var slot=frame.slot(save.areaId());if(end>slot.size())throw invalid("Native save exceeds reserved exact frame slot");atMost(b,at(b,base,end,unknown),entry,unknown);}
            Reg address=at(b,base,save.byteOffset(),unknown);pointer(b,address,bytes,unknown);boolean vector=save.register().startsWith("xmm")||save.register().startsWith("v");
            String name=save.register();if(isa.equals("riscv64")&&name.matches("a[0-7]"))name="x"+(10+Integer.parseInt(name.substring(1)));
            Reg source=physical(name,vector?(isa.equals("x86_64")?"XMM":"FPR"):"GPR",Math.toIntExact(bytes*8));
            Mem memory=new Mem(address.register(),null,1,BigInteger.ZERO,Math.toIntExact(bytes*8),Math.toIntExact(bytes),"STACK","BASE_ONLY");
            if(isa.equals("x86_64"))b.direct(vector?"sse2.movdqu.store/128/MR":"mov.r_rm/64/MR",Map.of("dest",memory,"src",source));
            else if(isa.equals("aarch64"))b.direct(vector?"str.q.unsignedoff":"str.8.unsignedoff",Map.of("address",memory,"rt",source));
            else{if(vector||bytes!=8)throw invalid("RV native anonymous save must be an integer argument register");b.direct("sd",Map.of("address",memory,"rs2",source));}
        }
        return new Saved(plan,frame,actual,sp,entry,scratch,Map.of());
    }
    private record Placement(Reg captured,Reg address,long bytes){}
    /** After save-before-clobber capture, place registers into the exact admitted ABI save areas of the finalized wrapper. */
    static Saved saveCaptured(R8WordBuilder b,Environment env,CursorPlan plan,Layout layout,R8NativeAbiTransfer.Captured capture,
                              CapturedAdmission selected,R8NativeAbiTransfer.EntryAdmission physical,ContentRef frameRequirements,
                              R8EvidenceStore store,Label denied,Label unknown){
        Admission actual=selected.actual();if(plan!=layout.cursor()||capture.plan()!=plan.caller()||plan.target()!=b.target()||env.graph()!=plan.graph()||!plan.id().equals(actual.cursorPlan())||!frameRequirements.equals(selected.frameRequirements())||!frameRequirements.artifactId().equals(actual.framePlan()))throw invalid("Actual captured cursor/root frame demand differs");
        if(!actual.callerContract().equals(physical.callerContract()))throw invalid("Actual native cursor and fixed prefix caller authority differ");store.verifyPresent(actual.callerContract());store.verifyPresent(frameRequirements);
        var signature=env.graph().signatures().get(plan.signatureId());if(signature!=plan.signature()||!signature.abi().equals("DP09-ABI-"+plan.target().id)||!signature.callingConvention().equals(signature.abi()))throw invalid("Actual native cursor ABI signature differs");
        equal(b,actual.actualCount(),b.literal(plan.tail().size()),denied);if(actual.actualTypes().size()!=plan.tail().size())throw invalid("Exact independently admitted cursor type sequence required");
        for(int i=0;i<plan.tail().size();i++)equal(b,actual.actualTypes().get(i),env.index(b,env.graph().type(plan.tail().get(i).typeId())),denied);
        for(Reg proof:List.of(actual.frameReservation(),actual.callerEvidence(),actual.stackAuthority(),selected.finalizedFrameIdentity(),selected.finalizedFrameObservation()))nonzero(b,proof,denied);
        equal(b,actual.frameReservation(),physical.frameReservation(),unknown);equal(b,actual.stackAuthority(),physical.stackAuthority(),unknown);equal(b,actual.frameStart(),physical.frameBase(),unknown);equal(b,actual.frameExtent(),physical.frameExtent(),unknown);equal(b,actual.entryStack(),physical.entrySp(),unknown);equal(b,actual.entryExtent(),physical.entryExtent(),unknown);
        Reg sp=capture.actualSp();equal(b,actual.frameStart(),sp,unknown);pointer(b,sp,Math.max(16,exact(plan.caller().stackAlignment())),unknown);atMost(b,b.literal(layout.scratchOffset()),actual.frameExtent(),unknown);
        Reg entry=checkedAdd(b,sp,actual.frameExtent(),unknown);equal(b,entry,actual.entryStack(),unknown);b.pointer(entry,"STACK");
        aligned(b,at(b,entry,exact(plan.caller().entryStackBias()),unknown),exact(plan.caller().stackAlignment()),unknown);atMost(b,b.literal(plan.stackExtent()),actual.entryExtent(),denied);checkedAdd(b,entry,actual.entryExtent(),unknown);
        Map<String,Reg> areas=new LinkedHashMap<>();for(var area:plan.saveAreas())if(area.size()!=0){
            Reg base=area.incomingContiguous()?checkedSubtract(b,entry,b.literal(area.size()),unknown):at(b,sp,Objects.requireNonNull(layout.offsets().get(area.id())),unknown);
            pointer(b,base,area.alignment(),unknown);atMost(b,sp,base,unknown);atMost(b,at(b,base,area.size(),unknown),entry,unknown);b.pointer(base,"STACK");areas.put(area.id(),base);
        }
        Reg scratch=b.literal(0);if(plan.scratchBytes()!=0){scratch=at(b,sp,Objects.requireNonNull(layout.offsets().get(SCRATCH)),unknown);pointer(b,scratch,16,unknown);b.pointer(scratch,"STACK");atMost(b,at(b,scratch,plan.scratchBytes(),unknown),entry,unknown);for(var area:plan.saveAreas())if(area.size()!=0)distinct(b,scratch,plan.scratchBytes(),areas.get(area.id()),area.size(),unknown);}
        if(plan.target()==R8Product.Target.T_LX||plan.target()==R8Product.Target.T_MX){Reg al=Objects.requireNonNull(capture.sysvAl());atMost(b,b.literal(plan.caller().sysvAl()),al,denied);atMost(b,al,b.literal(8),denied);}
        List<Placement> placements=new ArrayList<>();for(Save save:plan.saves()){
            Reg base;long available;if(save.areaId().equals("incoming-home")){base=entry;available=addExact(exact(plan.caller().entryStackBias()),exact(plan.caller().homeBytes()));if(save.byteOffset()<exact(plan.caller().entryStackBias()))throw invalid("Actual Windows native home save precedes incoming area");atMost(b,b.literal(available),actual.entryExtent(),denied);}
            else{base=Objects.requireNonNull(areas.get(save.areaId()));available=plan.saveAreas().stream().filter(area->area.id().equals(save.areaId())).findFirst().orElseThrow(()->invalid("Actual captured cursor area missing")).size();}
            if(addExact(save.byteOffset(),save.bytes())>available)throw invalid("Actual captured cursor register save exceeds admitted area");
            Reg address=at(b,base,save.byteOffset(),unknown);pointer(b,address,save.bytes(),unknown);b.pointer(address,"STACK");Reg captured=R8NativeAbiTransfer.cursorSave(capture,save);
            distinct(b,captured,save.bytes(),address,save.bytes(),unknown);placements.add(new Placement(captured,address,save.bytes()));
        }
        for(Placement placement:placements)R8NativeAbiTransfer.gather(b,placement.captured(),0,placement.address(),0,Math.multiplyExact(placement.bytes(),8));
        return new Saved(plan,null,actual,sp,entry,scratch,areas);
    }
    static Reg bit(R8WordBuilder b,Reg base,long bit){if(bit<0)throw invalid("Negative bit offset");Reg value=loadByte(b,base,bit/8);return and(b,binary(b,"LSHR",value,b.literal(bit%8)),b.literal(1));}
    static Reg bits(R8WordBuilder b,Reg base,long offset,int width){
        if(offset<0||width<0||width>64)throw invalid("Native bit slice bounds differ");Reg result=b.fresh();b.literal(result,0);
        for(int copied=0;copied<width;){
            long position=Math.addExact(offset,copied);int low=(int)(position%8),count=Math.min(width-copied,8-low);Reg octet=loadByte(b,base,position/8);
            if(low!=0)octet=binary(b,"LSHR",octet,b.literal(low));octet=and(b,octet,b.literal((1<<count)-1));if(copied!=0)octet=binary(b,"SHL",octet,b.literal(copied));
            b.move(result,binary(b,"OR",result,octet));copied+=count;
        }return result;
    }
    private static Reg bit(R8WordBuilder b,Reg base,Reg bit){Reg address=add(b,base,binary(b,"LSHR",bit,b.literal(3)));return and(b,binary(b,"LSHR",loadByte(b,address,0),and(b,bit,b.literal(7))),b.literal(1));}
    private static void zero(R8WordBuilder b,Reg target,long extent){
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("cursor-zero-native-image"),done=b.label("cursor-native-image-zero");b.mark(loop);b.branchZero(ult(b,i,b.literal(extent)),done);b.storeByte(add(b,target,i),0,b.literal(0));b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    private static void copy(R8WordBuilder b,Reg target,Reg source,Reg extent){
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("cursor-copy-native-bytes"),done=b.label("cursor-native-bytes-ready");b.mark(loop);b.branchZero(ult(b,i,extent),done);
        b.storeByte(add(b,target,i),0,loadByte(b,add(b,source,i),0));b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    private static void gather(R8WordBuilder b,Reg source,long input,Reg image,long output,long width,Label unknown){
        if(input%8==0&&output%8==0&&width%8==0){copy(b,at(b,image,output/8,unknown),at(b,source,input/8,unknown),b.literal(width/8));return;}
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("cursor-copy-native-bits"),done=b.label("cursor-native-bits-ready");b.mark(loop);b.branchZero(ult(b,i,b.literal(width)),done);
        Reg incoming=bit(b,source,add(b,b.literal(input),i)),destination=add(b,b.literal(output),i),address=add(b,image,binary(b,"LSHR",destination,b.literal(3)));
        Reg shift=and(b,destination,b.literal(7)),mask=binary(b,"SHL",b.literal(1),shift),previous=loadByte(b,address,0);
        b.storeByte(address,0,binary(b,"OR",and(b,previous,binary(b,"XOR",mask,b.literal(255))),binary(b,"SHL",incoming,shift)));b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    private static void extension(R8WordBuilder b,Reg source,ReadPiece piece,Label denied){
        if(piece.observedWidth()==piece.bitWidth())return;
        Reg expected=switch(piece.callerPiece().extension()){
            case SIGN_EXTEND_32,SIGN_EXTEND_32_TO_64->bit(b,source,addExact(piece.bitLow(),piece.bitWidth()-1));
            case ZERO_EXTEND_32,ZERO_EXTEND_32_SIGN_EXTEND_64->b.literal(0);case NAN_BOX_F32->b.literal(1);case NONE->throw invalid("Unexpected native extension bits");
        };
        for(long i=piece.bitWidth();i<piece.observedWidth();i++)equal(b,bit(b,source,addExact(piece.bitLow(),i)),expected,denied);
    }
    private static Reg readWord(R8WordBuilder b,Reg base){Reg word=b.fresh();b.literal(word,0);for(int i=0;i<8;i++){Reg octet=loadByte(b,base,i);if(i!=0)octet=binary(b,"SHL",octet,b.literal(i*8));b.move(word,binary(b,"OR",word,octet));}return word;}
    /** Actual bytes are reconstructed solely from the retained register saves and admitted entry/copy extents. */
    static List<Image> read(R8WordBuilder b,Saved saved,CopyAuthority copies,Label denied,Label unknown){
        if(saved.consumed)throw invalid("Native cursor image construction already consumed");saved.consumed=true;
        CursorPlan plan=saved.plan;List<Image> images=new ArrayList<>();long cursor=0;
        for(TailArgument argument:plan.tail()){
            long nativeBytes=exact(argument.placement().argument().nativeType().size()),incomingBytes=argument.indirectCopy()==null?nativeBytes:8,reserved=Math.max(incomingBytes,nativeBytes);
            if(addExact(cursor,reserved)>plan.scratchBytes())throw invalid("Native image exceeds exact cursor scratch plan");Reg image=at(b,saved.scratch,cursor,unknown);cursor=addExact(cursor,reserved);zero(b,image,reserved);
            for(ReadPiece piece:argument.pieces()){
                Reg base;long extent;
                if(piece.area()==R8AbiVariadic.Area.ENTRY_STACK||piece.area()==R8AbiVariadic.Area.INCOMING_HOME){base=saved.entry;extent=plan.stackExtent();}
                else if(saved.frame!=null){base=area(b,plan,saved.frame,saved.sp,saved.entry,piece.slotId(),unknown);extent=saved.frame.slot(piece.slotId()).size();}
                else{base=Objects.requireNonNull(saved.areas.get(piece.slotId()));extent=plan.saveAreas().stream().filter(area->area.id().equals(piece.slotId())).findFirst().orElseThrow(()->invalid("Actual captured cursor read area missing")).size();}
                if(addExact(piece.offset(),piece.bytes())>extent)throw invalid("Cursor piece outside admitted source extent");Reg source=at(b,base,piece.offset(),unknown);extension(b,source,piece,denied);
                long destination=addExact(Math.multiplyExact(exact(piece.callerPiece().byteOffset()),8),exact(piece.callerPiece().bitOffset()));
                if(addExact(destination,piece.bitWidth())>Math.multiplyExact(incomingBytes,8))throw invalid("Cursor piece outside exact native argument image");gather(b,source,piece.bitLow(),image,destination,piece.bitWidth(),unknown);
            }
            if(argument.indirectCopy()!=null){
                Reg pointer=readWord(b,image);long alignment=exact(argument.indirectCopy().alignment()),extent=exact(argument.indirectCopy().extent());pointer(b,pointer,alignment,denied);
                if(extent!=nativeBytes||copies==null)throw invalid("Exact native copy authority and extent required");CopyAdmission region=Objects.requireNonNull(copies.authorize(b,saved.admission,argument,pointer,denied,unknown));
                if(!argument.indirectCopy().equals(region.planned()))throw invalid("Native copy material belongs to another argument");equal(b,pointer,region.actualPointer(),unknown);
                nonzero(b,region.generation(),denied);nonzero(b,region.permission(),denied);nonzero(b,region.observation(),unknown);pointer(b,region.regionBase(),1,unknown);
                atMost(b,region.regionBase(),pointer,denied);atMost(b,at(b,pointer,extent,unknown),checkedAdd(b,region.regionBase(),region.regionExtent(),unknown),denied);
                distinct(b,pointer,extent,saved.scratch,plan.scratchBytes(),unknown);b.pointer(pointer,"REGISTERED_EXTERN");copy(b,image,pointer,b.literal(extent));
            }
            images.add(new Image(argument,image,nativeBytes,saved));
        }
        saved.images=List.copyOf(images);return saved.images;
    }
}
