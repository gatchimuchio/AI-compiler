package aic;

import aic.R8AbiClassifier.Copy;
import aic.R8AbiClassifier.Piece;
import aic.R8AbiClassifier.Placement;
import aic.R8AbiClassifier.Plan;
import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Imm;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Mem;
import aic.R8MachineIR.Reg;
import aic.R8MachineIR.Register;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Actual native register/stack transport into typed ABI byte images and back into result carriers. */
final class R8NativeAbiTransfer {
    private R8NativeAbiTransfer(){}
    record EntryAdmission(ContentRef callerContract,ContentRef physicalAdmissionPlan,Reg frameBase,Reg frameExtent,Reg entrySp,Reg entryExtent,
                          Reg callerObservation,Reg frameReservation,Reg stackAuthority){
        EntryAdmission{Objects.requireNonNull(callerContract);Objects.requireNonNull(physicalAdmissionPlan);for(Reg r:List.of(frameBase,frameExtent,entrySp,entryExtent,callerObservation,frameReservation,stackAuthority))Objects.requireNonNull(r);}
    }
    record CopyRegion(Copy planned,Reg pointer,Reg lower,Reg extent,Reg generation,Reg rights,Reg observation){}
    interface CopyAuthority {
        CopyRegion admit(R8WordBuilder b,Copy copy,Reg actualPointer,boolean write,Label denied,Label unknown);
    }
    /** All permitted copy-out byte stores are started and settled by the actual external boundary observer. */
    interface CopyOutAuthority extends CopyAuthority {
        Reg start(R8WordBuilder b,CopyRegion region,Label denied,Label unknown);
        void complete(R8WordBuilder b,CopyRegion region,Reg actualStart,Label unknown);
    }
    record Image(String paramId,String typeId,ContentRef layout,Reg bytes,long extent){
        Image{Objects.requireNonNull(paramId);Objects.requireNonNull(typeId);Objects.requireNonNull(layout);Objects.requireNonNull(bytes);if(extent<0)throw invalid("Negative admitted native image extent");}
    }
    private record Carrier(String name,boolean vector,int bytes){}
    private record SavedRegister(Carrier carrier,Reg address){}
    static final class Captured {
        private final Plan plan;private final R8WordBuilder builder;private final Reg actualSp,sysvAl;private final Map<String,SavedRegister> registers;private boolean read;
        private Captured(Plan plan,R8WordBuilder builder,Reg actualSp,Reg sysvAl,Map<String,SavedRegister> registers){this.plan=plan;this.builder=builder;this.actualSp=actualSp;this.sysvAl=sysvAl;this.registers=Map.copyOf(registers);}
        Plan plan(){return plan;}Reg actualSp(){return actualSp;}Reg sysvAl(){return sysvAl;}
    }
    private record ReadSource(Reg base,long low,long availableBits){}
    static final class Arguments {
        private final Captured captured;private final List<Image> images;private final Reg hiddenReturn;private final CopyRegion hiddenRegion;private final CopyAuthority copyAuthority;
        private Arguments(Captured captured,List<Image> images,Reg hiddenReturn,CopyRegion hiddenRegion,CopyAuthority copyAuthority){this.captured=captured;this.images=List.copyOf(images);this.hiddenReturn=hiddenReturn;this.hiddenRegion=hiddenRegion;this.copyAuthority=copyAuthority;}
        List<Image> images(){return images;}Reg hiddenReturn(){return hiddenReturn;}Plan plan(){return captured.plan();}
    }
    private static AicException invalid(String message){return new AicException("E_ABI_MISMATCH",message);}
    private static long exact(BigInteger value){try{return value.longValueExact();}catch(ArithmeticException e){throw new AicException("E_LIMIT","Native ABI extent outside machine bound");}}
    private static long addExact(long a,long b){try{return Math.addExact(a,b);}catch(ArithmeticException e){throw new AicException("E_LIMIT","Native ABI extent overflow");}}
    private static Reg physical(String id,int width,String bank){return new Reg(new Register("PHYSICAL",id,bank,width));}
    private static boolean x86(Target t){return t==Target.T_LX||t==Target.T_MX||t==Target.T_WX;}
    private static boolean arm(Target t){return t==Target.T_LA||t==Target.T_MA||t==Target.T_WA;}
    private static Reg sp(R8WordBuilder b){
        Reg physical=physical(x86(b.target())?"rsp":arm(b.target())?"sp":"x2",64,"GPR"),virtual=b.fresh("wrapper-body-sp");
        if(arm(b.target()))b.direct("add.imm",Map.of("sf",new Imm(BigInteger.ONE,1,"UNSIGNED"),"sh",new Imm(BigInteger.ZERO,1,"UNSIGNED"),"imm12",new Imm(BigInteger.ZERO,12,"UNSIGNED"),"rn",physical,"rd",virtual));else b.move(virtual,physical);
        b.pointer(virtual,"STACK");return virtual;
    }
    private static Carrier carrier(Target target,R8AbiClassifier.Register location){
        String name=location.registerId();boolean vector=location.bank()!=R8AbiClassifier.Bank.GP;
        if(target==Target.T_LR&&name.matches("a[0-7]"))name="x"+(10+Integer.parseInt(name.substring(1)));
        if(target==Target.T_LR&&name.matches("fa[0-7]"))name="f"+(10+Integer.parseInt(name.substring(2)));
        if(location.bank()==R8AbiClassifier.Bank.SPECIAL)throw invalid("Native special ABI carrier requires exact selected representation");
        int bytes=vector&&target!=Target.T_LR?16:8;
        if(x86(target)) {
            if(vector&&!name.matches("xmm([0-9]|1[0-5])"))throw invalid("Unadmitted x64 SIMD/FP carrier");
        }else if(arm(target)){
            if(vector&&!name.matches("v([0-9]|[12][0-9]|3[01])"))throw invalid("Unadmitted ARM64 SIMD/FP carrier");
        }else if(vector&&!name.matches("f([0-9]|[12][0-9]|3[01])"))throw invalid("Unadmitted RV64 FP carrier");
        if(exact(location.bitLow())+exact(location.widthBits())>bytes*8L)throw invalid("Native ABI register piece escapes actual physical carrier");
        return new Carrier(name,vector,bytes);
    }
    private static void transfer(R8WordBuilder b,Carrier carrier,Reg base,boolean read){
        boolean vector=carrier.vector();Reg reg=physical(carrier.name(),carrier.bytes()*8,vector?(x86(b.target())?"XMM":"FPR"):"GPR");
        if(!vector){if(read)b.loadWord(reg,base,0);else b.storeWord(base,0,reg);return;}
        Mem address=new Mem(base.register(),null,1,BigInteger.ZERO,carrier.bytes()*8,carrier.bytes(),"STACK","BASE_ONLY");
        if(x86(b.target()))b.direct(read?"sse2.movdqu.load/128/RM":"sse2.movdqu.store/128/MR",read?Map.of("dest",reg,"src",address):Map.of("dest",address,"src",reg));
        else if(arm(b.target()))b.direct(read?"ldr.q.unsignedoff":"str.q.unsignedoff",Map.of("rt",reg,"address",address));
        else b.direct(read?"fld":"fsd",Map.of("address",address,read?"rd":"rs2",reg));
    }
    /** Emit first in the actual wrapper, before invoking any provider; incoming physical aliases stay live until their stores. */
    static Captured capture(R8WordBuilder b,Plan plan){
        if(plan.target()!=b.target()||plan.variadic())throw invalid("Fixed native ABI transfer requires exact nonvariadic classifier plan");
        return capture(b,plan,null);
    }
    private static Carrier cursorCarrier(Target target,R8AbiVariadic.Save save){
        String name=save.register();if(target==Target.T_LR&&name.matches("a[0-7]"))name="x"+(10+Integer.parseInt(name.substring(1)));
        boolean vector=name.startsWith("xmm")||name.matches("v([0-9]|[12][0-9]|3[01])");return new Carrier(name,vector,Math.toIntExact(save.bytes()));
    }
    static Captured captureCursor(R8WordBuilder b,R8AbiVariadic.CursorPlan cursor){
        if(cursor.target()!=b.target()||!cursor.caller().variadic())throw invalid("Actual admitted native cursor classifier required");return capture(b,cursor.caller(),cursor);
    }
    private static Captured capture(R8WordBuilder b,Plan plan,R8AbiVariadic.CursorPlan cursor){
        Reg stack=sp(b),al=null;Map<String,SavedRegister> saved=new LinkedHashMap<>();
        if(cursor!=null&&(b.target()==Target.T_LX||b.target()==Target.T_MX))al=and(b,physical("rax",64,"GPR"),b.literal(255));
        List<Piece> input=new ArrayList<>();if(plan.hiddenReturn()!=null)input.add(plan.hiddenReturn());
        for(Placement actual:plan.arguments())input.addAll(actual.pieces());
        List<Carrier> population=new ArrayList<>();for(Piece piece:input)if(piece.location() instanceof R8AbiClassifier.Register location)population.add(carrier(b.target(),location));
        if(cursor!=null)for(var save:cursor.saves())population.add(cursorCarrier(b.target(),save));
        for(Carrier carrier:population){SavedRegister prior=saved.get(carrier.name());
            if(prior!=null){if(!prior.carrier().equals(carrier))throw invalid("Conflicting native carrier views");continue;}
            Reg address=b.scratch(carrier.bytes(),carrier.bytes()).base();transfer(b,carrier,address,false);saved.put(carrier.name(),new SavedRegister(carrier,address));
        }
        return new Captured(plan,b,stack,al,saved);
    }
    static Reg cursorSave(Captured captured,R8AbiVariadic.Save save){Carrier expected=cursorCarrier(captured.plan().target(),save);SavedRegister actual=captured.registers.get(expected.name());if(actual==null||!actual.carrier().equals(expected))throw invalid("Actual incoming variadic save register was not captured before provider invocation");return actual.address();}
    /** Before reading the caller's stack, consume actual guarded frame/stack admission and exact caller contract. */
    static Arguments read(R8WordBuilder b,Captured captured,EntryAdmission admission,R8EvidenceStore store,CopyAuthority copies,Label denied,Label unknown){
        if(captured.plan().variadic())throw invalid("Variadic native cursor requires its exact fixed-prefix and cursor readers");return read(b,captured,admission,store,copies,captured.plan().arguments().size(),denied,unknown);
    }
    static Arguments readCursorPrefix(R8WordBuilder b,Captured captured,R8AbiVariadic.CursorPlan cursor,EntryAdmission admission,R8EvidenceStore store,CopyAuthority copies,Label denied,Label unknown){
        if(captured.plan()!=cursor.caller()||!captured.plan().variadic())throw invalid("Actual incoming cursor fixed prefix differs from captured classifier");return read(b,captured,admission,store,copies,cursor.fixedCount(),denied,unknown);
    }
    private static Arguments read(R8WordBuilder b,Captured captured,EntryAdmission admission,R8EvidenceStore store,CopyAuthority copies,int prefixCount,Label denied,Label unknown){
        if(captured.builder!=b||captured.read)throw invalid("Native incoming physical carriers may be consumed only once");
        captured.read=true;Plan plan=captured.plan();store.verifyPresent(admission.callerContract());store.verifyPresent(admission.physicalAdmissionPlan());
        if(!R8NativeForeignService.nativePlacement(plan).equals(store.readJson(admission.physicalAdmissionPlan())))throw invalid("Actual native caller ABI placement proof differs from privately issued classifier");
        equal(b,admission.frameBase(),captured.actualSp,unknown);pointer(b,admission.frameBase(),16,unknown);nonzero(b,admission.frameExtent(),unknown);
        equal(b,admission.entrySp(),checkedAdd(b,admission.frameBase(),admission.frameExtent(),unknown),unknown);b.pointer(admission.entrySp(),"STACK");
        long bias=exact(plan.entryStackBias());aligned(b,checkedAdd(b,admission.entrySp(),b.literal(bias),unknown),exact(plan.stackAlignment()),unknown);
        for(Reg proof:List.of(admission.callerObservation(),admission.frameReservation(),admission.stackAuthority()))nonzero(b,proof,denied);
        long stackRequired=addExact(exact(plan.entryStackBias()),exact(plan.stackBytes()));atMost(b,b.literal(stackRequired),admission.entryExtent(),denied);checkedAdd(b,admission.entrySp(),admission.entryExtent(),unknown);
        Reg hidden=null;CopyRegion hiddenRegion=null;
        if(plan.hiddenReturn()!=null){
            if(copies==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual hidden-result region must be independently admitted before invocation");
            ReadSource pointer=readSource(b,captured,admission,plan.hiddenReturn(),denied,unknown);hidden=R8NativeCursorEntry.bits(b,pointer.base(),pointer.low(),64);
            Copy copy=plan.copies().stream().filter(Copy::returnBuffer).findFirst().orElseThrow(()->invalid("Actual hidden return lacks native buffer plan"));
            hiddenRegion=Objects.requireNonNull(copies.admit(b,copy,hidden,true,denied,unknown));
            verifyCopy(b,copy,hidden,hiddenRegion,true,denied,unknown);
        }
        List<Image> result=new ArrayList<>();
        for(Placement argument:plan.arguments().subList(0,prefixCount)){
            long size=exact(argument.argument().nativeType().size()),transport=argument.indirect()?8:size,extent=Math.max(transport,size);
            Reg image=extent==0?b.literal(0):b.scratch(extent,16).base();if(extent!=0)zero(b,image,extent);
            for(Piece piece:argument.pieces()){
                ReadSource input=readSource(b,captured,admission,piece,denied,unknown);
                long width=exact(piece.bitWidth()),to=addExact(Math.multiplyExact(exact(piece.byteOffset()),8),exact(piece.bitOffset()));
                if(width>Math.multiplyExact(transport,8)-to)throw invalid("Native classifier argument piece escapes actual typed image");
                extension(b,input,width,piece.location() instanceof R8AbiClassifier.Stack?R8AbiClassifier.Extension.NONE:piece.extension(),denied);
                if(piece.abiClass()==R8AbiClassifier.AbiClass.DUPLICATE){
                    compare(b,input.base(),input.low(),image,to,width,denied);
                }else gather(b,input.base(),input.low(),image,to,width);
            }
            if(argument.indirect()){
                if(copies==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual registered native by-value copy admission unavailable");
                Copy copy=plan.copies().stream().filter(c->!c.returnBuffer()&&c.paramId().equals(argument.argument().paramId())).findFirst().orElseThrow(()->invalid("Actual indirect argument lacks classified native copy"));
                if(exact(copy.extent())!=size)throw invalid("Actual indirect native copy extent differs from admitted layout");
                Reg pointer=R8NativeCursorEntry.bits(b,image,0,64);CopyRegion region=Objects.requireNonNull(copies.admit(b,copy,pointer,false,denied,unknown));
                verifyCopy(b,copy,pointer,region,false,denied,unknown);
                disjoint(b,image,extent,pointer,size,unknown);b.pointer(pointer,"REGISTERED_EXTERN");gather(b,pointer,0,image,0,Math.multiplyExact(size,8));
            }
            result.add(new Image(argument.argument().paramId(),argument.argument().typeId(),argument.argument().nativeLayoutRef(),image,size));
        }
        return new Arguments(captured,result,hidden,hiddenRegion,copies);
    }
    private static ReadSource readSource(R8WordBuilder b,Captured captured,EntryAdmission actual,Piece piece,Label denied,Label unknown){
        if(piece.location() instanceof R8AbiClassifier.Register register){
            Carrier c=carrier(b.target(),register);SavedRegister stored=captured.registers.get(c.name());if(stored==null||!stored.carrier().equals(c))throw invalid("Actual ABI input carrier was not physically captured");
            long low=exact(register.bitLow());return new ReadSource(stored.address(),low,c.bytes()*8L-low);
        }
        R8AbiClassifier.Stack stack=(R8AbiClassifier.Stack)piece.location();long offset=addExact(exact(captured.plan().entryStackBias()),exact(stack.offsetBytes())),extent=exact(stack.sizeBytes());
        atMost(b,b.literal(addExact(offset,extent)),actual.entryExtent(),denied);Reg address=checkedAdd(b,actual.entrySp(),b.literal(offset),unknown);b.pointer(address,"STACK");return new ReadSource(address,0,Math.multiplyExact(extent,8));
    }
    private static long observedWidth(long width,R8AbiClassifier.Extension extension){
        return switch(extension){case NONE->width;case SIGN_EXTEND_32,ZERO_EXTEND_32->Math.max(width,32);case SIGN_EXTEND_32_TO_64,ZERO_EXTEND_32_SIGN_EXTEND_64,NAN_BOX_F32->Math.max(width,64);};
    }
    private static Reg extensionBit(R8WordBuilder b,R8AbiClassifier.Extension extension,Reg source,long signAt){
        return switch(extension){case SIGN_EXTEND_32,SIGN_EXTEND_32_TO_64->R8NativeCursorEntry.bit(b,source,signAt);case ZERO_EXTEND_32,ZERO_EXTEND_32_SIGN_EXTEND_64->b.literal(0);case NAN_BOX_F32->b.literal(1);case NONE->throw invalid("Unexpected native extension bits");};
    }
    private static void extension(R8WordBuilder b,ReadSource source,long width,R8AbiClassifier.Extension extension,Label denied){
        long observed=observedWidth(width,extension);if(width<=0||observed>source.availableBits())throw invalid("Native extension bits escape actual ABI carrier");
        if(observed==width)return;Reg expected=extensionBit(b,extension,source.base(),addExact(source.low(),width-1));for(long j=width;j<observed;j++)equal(b,R8NativeCursorEntry.bit(b,source.base(),addExact(source.low(),j)),expected,denied);
    }
    /** Return values must already have gone through the exact logical-to-native conversion contract. */
    static void publish(R8WordBuilder b,Arguments incoming,Image result,ContentRef actualResultLayout,CopyOutAuthority copies,R8EvidenceStore store,Label denied,Label unknown){
        Plan plan=incoming.plan();if(incoming.captured.builder!=b)throw invalid("Actual ABI return belongs to another wrapper occurrence");
        if(plan.hiddenReturn()==null&&plan.returns().isEmpty()){if(result!=null&&result.extent()!=0)throw invalid("Void ABI return has bytes");return;}
        if(result==null||actualResultLayout==null||!actualResultLayout.equals(result.layout()))throw invalid("Actual admitted ABI result image/layout missing");
        store.verifyPresent(actualResultLayout);Map<String,Reg> carriers=new LinkedHashMap<>();Map<String,Carrier> physical=new LinkedHashMap<>();
        for(Piece piece:plan.returns()){
            if(!(piece.location() instanceof R8AbiClassifier.Register location)||!piece.nativeLayoutRef().equals(result.layout())||!piece.typeId().equals(result.typeId()))throw invalid("Actual ABI result classifier layout differs");
            Carrier carrier=carrier(b.target(),location);Carrier previous=physical.putIfAbsent(carrier.name(),carrier);if(previous!=null&&!previous.equals(carrier))throw invalid("Native return has conflicting physical carrier views");
            Reg address=carriers.get(carrier.name());if(address==null){address=b.scratch(carrier.bytes(),carrier.bytes()).base();zero(b,address,carrier.bytes());carriers.put(carrier.name(),address);}
            long low=exact(location.bitLow()),width=exact(piece.bitWidth());
            if(piece.abiClass()==R8AbiClassifier.AbiClass.HIDDEN_RETURN){
                if(incoming.hiddenReturn==null||width!=64||low!=0)throw invalid("Actual hidden native result pointer return differs");b.storeWord(address,0,incoming.hiddenReturn);continue;
            }
            long offset=addExact(Math.multiplyExact(exact(piece.byteOffset()),8),exact(piece.bitOffset()));
            if(width<=0||offset>Math.multiplyExact(result.extent(),8)-width||low>carrier.bytes()*8L-width)throw invalid("Native return piece escapes actual converted image or carrier");
            gather(b,result.bytes(),offset,address,low,width);long observed=observedWidth(width,piece.extension());if(low+observed>carrier.bytes()*8L)throw invalid("Native ABI result extension escapes physical carrier");
            if(observed>width){Reg bit=extensionBit(b,piece.extension(),address,low+width-1);for(long j=width;j<observed;j++)writeBit(b,address,low+j,bit);}
        }
        if(plan.hiddenReturn()!=null){
            if(copies==null||copies!=incoming.copyAuthority||incoming.hiddenReturn==null||!plan.hiddenReturn().nativeLayoutRef().equals(result.layout())||!plan.hiddenReturn().typeId().equals(result.typeId()))throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual admitted native hidden-result region unavailable");
            Copy copy=plan.copies().stream().filter(Copy::returnBuffer).findFirst().orElseThrow(()->invalid("Actual hidden return lacks native buffer plan"));
            if(exact(copy.extent())!=result.extent())throw invalid("Actual hidden native result extent differs");
            CopyRegion region=Objects.requireNonNull(incoming.hiddenRegion,"Actual hidden-result grant was not admitted before invocation");
            verifyCopy(b,copy,incoming.hiddenReturn,region,true,denied,unknown);disjoint(b,result.bytes(),result.extent(),incoming.hiddenReturn,result.extent(),unknown);
            Reg started=copies.start(b,region,denied,unknown);nonzero(b,started,unknown);b.pointer(incoming.hiddenReturn,"REGISTERED_EXTERN");gather(b,result.bytes(),0,incoming.hiddenReturn,0,Math.multiplyExact(result.extent(),8));
            physicalFence(b);compare(b,result.bytes(),0,incoming.hiddenReturn,0,Math.multiplyExact(result.extent(),8),unknown);copies.complete(b,region,started,unknown);
        }
        // Only now publish every physical carrier. Liveness keeps all staged carrier addresses intact.
        for(var entry:carriers.entrySet())transfer(b,physical.get(entry.getKey()),entry.getValue(),true);
        if(!physical.isEmpty()){
            List<Reg> live=new ArrayList<>();for(Carrier carrier:physical.values())live.add(physical(carrier.name(),carrier.bytes()*8,carrier.vector()?(x86(b.target())?"XMM":"FPR"):"GPR"));
            // Physical result registers are ABI live-outs even though the physical RET is inserted after allocation.
            b.directWithUses(x86(b.target())?"nop/fixed":"nop",Map.of(),live);
        }
    }
    private static void verifyCopy(R8WordBuilder b,Copy copy,Reg pointer,CopyRegion region,boolean write,Label denied,Label unknown){
        if(!copy.equals(region.planned())||copy.returnBuffer()!=write)throw invalid("Actual native-copy grant belongs to another ABI layout/direction");
        equal(b,pointer,region.pointer(),unknown);pointer(b,pointer,exact(copy.alignment()),denied);pointer(b,region.lower(),1,unknown);nonzero(b,region.generation(),denied);nonzero(b,region.observation(),unknown);
        long rights=write?3:1;constant(b,and(b,region.rights(),b.literal(rights)),rights,denied);
        atMost(b,region.lower(),pointer,denied);atMost(b,checkedAdd(b,pointer,b.literal(exact(copy.extent())),unknown),checkedAdd(b,region.lower(),region.extent(),unknown),denied);
    }
    private static void disjoint(R8WordBuilder b,Reg a,long size,Reg c,long extent,Label unknown){
        if(size==0||extent==0)return;Reg ae=checkedAdd(b,a,b.literal(size),unknown),ce=checkedAdd(b,c,b.literal(extent),unknown);
        constant(b,and(b,ult(b,a,ce),ult(b,c,ae)),0,unknown);
    }
    static void zero(R8WordBuilder b,Reg base,long bytes){
        Reg index=b.literal(0);Label loop=b.label("abi-image-zero"),done=b.label("abi-image-zeroed");b.mark(loop);b.branchZero(ult(b,index,b.literal(bytes)),done);b.storeByte(add(b,base,index),0,b.literal(0));b.binary("ADD",index,index,b.literal(1));b.jump(loop);b.mark(done);
    }
    static void gather(R8WordBuilder b,Reg source,long from,Reg target,long to,long width){
        if(width%8==0&&from%8==0&&to%8==0){
            Reg i=b.literal(0),src=from==0?source:add(b,source,b.literal(from/8)),dst=to==0?target:add(b,target,b.literal(to/8));Label loop=b.label("abi-copy-bytes"),done=b.label("abi-copy-complete");
            b.mark(loop);b.branchZero(ult(b,i,b.literal(width/8)),done);b.storeByte(add(b,dst,i),0,b.loadByte(add(b,src,i),0));b.binary("ADD",i,i,b.literal(1));b.jump(loop);b.mark(done);return;
        }
        // Native bitfield images preserve exact declared destination bits, never padding from an unrelated carrier.
        Reg cursor=b.literal(0);Label loop=b.label("abi-copy-bits"),done=b.label("abi-bit-copy-complete");
        b.mark(loop);b.branchZero(ult(b,cursor,b.literal(width)),done);
        Reg incoming=readBit(b,source,add(b,b.literal(from),cursor)),position=add(b,b.literal(to),cursor);
        Reg address=add(b,target,b.binary("LSHR",position,b.literal(3))),shift=and(b,position,b.literal(7)),mask=b.binary("SHL",b.literal(1),shift);
        b.storeByte(address,0,b.binary("OR",and(b,b.loadByte(address,0),b.binary("XOR",mask,b.literal(255))),b.binary("SHL",incoming,shift)));
        b.binary("ADD",cursor,cursor,b.literal(1));b.jump(loop);b.mark(done);
    }
    static void writeBit(R8WordBuilder b,Reg target,long position,Reg bit){
        long offset=position/8;int shift=(int)(position%8);Reg old=b.loadByte(target,offset),mask=b.literal(1L<<shift);
        b.storeByte(target,offset,b.binary("OR",and(b,old,b.binary("XOR",mask,b.literal(255))),b.binary("SHL",bit,b.literal(shift))));
    }
    private static void compare(R8WordBuilder b,Reg a,long from,Reg c,long to,long width,Label denied){
        if((from|to|width)%8==0){
            Reg first=from==0?a:add(b,a,b.literal(from/8)),second=to==0?c:add(b,c,b.literal(to/8)),cursor=b.literal(0);
            Label loop=b.label("abi-compare-bytes"),done=b.label("abi-compare-confirmed");
            b.mark(loop);b.branchZero(ult(b,cursor,b.literal(width/8)),done);
            equal(b,b.loadByte(add(b,first,cursor),0),b.loadByte(add(b,second,cursor),0),denied);
            b.binary("ADD",cursor,cursor,b.literal(1));b.jump(loop);b.mark(done);return;
        }
        Reg cursor=b.literal(0);Label loop=b.label("abi-duplicate-bits"),done=b.label("abi-duplicate-confirmed");b.mark(loop);b.branchZero(ult(b,cursor,b.literal(width)),done);
        equal(b,readBit(b,a,add(b,b.literal(from),cursor)),readBit(b,c,add(b,b.literal(to),cursor)),denied);b.binary("ADD",cursor,cursor,b.literal(1));b.jump(loop);b.mark(done);
    }
    private static Reg readBit(R8WordBuilder b,Reg address,Reg position){
        Reg octet=b.loadByte(add(b,address,b.binary("LSHR",position,b.literal(3))),0);
        return and(b,b.binary("LSHR",octet,and(b,position,b.literal(7))),b.literal(1));
    }
}
