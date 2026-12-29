package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeHelperPlans.Activation;
import aic.R8NativeHelperPlans.FrameShape;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeHelperPlans.PacketChoice;
import aic.R8NativeHelperPlans.PacketShape;
import aic.R8NativeHelperPlans.PieceShape;
import aic.R8NativeHelperPlans.SlotShape;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Component;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** DP15 private frame transport over independently admitted protected frame and bitmap extents. */
final class R8NativeValueFrame {
    private R8NativeValueFrame(){}
    record Regions(String args,String argsBitmap,String result,String resultBitmap){
        Regions{for(String name:List.of(args,argsBitmap,result,resultBitmap))if(!List.of("STACK","HEAP").contains(name))throw invalid("Private frame region must be actual protected stack or heap");}
    }
    record FrameAccess(FrameShape shape,Reg base,Reg bitmap,Reg instance,String frameSpace,String bitmapSpace){
        FrameAccess{Objects.requireNonNull(shape);Objects.requireNonNull(base);Objects.requireNonNull(bitmap);Objects.requireNonNull(instance);}
    }
    record AuthorizedCall(List<Reg> callsiteDigestWords,Regions regions){AuthorizedCall{callsiteDigestWords=List.copyOf(callsiteDigestWords);if(callsiteDigestWords.size()!=4)throw invalid("Actual protected SHA-256 callsite identity requires four words");Objects.requireNonNull(regions);}}
    @FunctionalInterface interface FunctionAdmission {AuthorizedCall authorize(R8WordBuilder b,NativeContext context,FunctionEntry entry,Label fail);}
    record EntryFrames(Reg instance,FrameAccess arguments,FrameAccess result){}
    static final class PacketHeader {
        private final FrameAccess frame;private final Reg kind,typeIndex,origin;
        private PacketHeader(FrameAccess frame,Reg kind,Reg typeIndex,Reg origin){this.frame=frame;this.kind=kind;this.typeIndex=typeIndex;this.origin=origin;}
        Reg kind(){return kind;}Reg typeIndex(){return typeIndex;}Reg origin(){return origin;}
    }
    private static byte[] hash(FrameShape shape){return HexFormat.of().parseHex(shape.ref().sha256());}
    private static void protectedExtents(R8WordBuilder b,FrameShape shape,Reg base,Reg bitmap,Reg instance,String frameSpace,String bitmapSpace,Label fail){
        pointer(b,base,shape.alignment(),fail);nonzero(b,instance,fail);b.pointer(base,frameSpace);Reg end=checkedAdd(b,base,b.literal(shape.totalBytes()),fail);
        if(shape.initBitmapBytes()!=0){pointer(b,bitmap,1,fail);b.pointer(bitmap,bitmapSpace);Reg bitmapEnd=checkedAdd(b,bitmap,b.literal(shape.initBitmapBytes()),fail);require(b,b.binary("OR",not(b,ult(b,bitmap,end)),not(b,ult(b,base,bitmapEnd))),fail);}
    }
    /** The caller has already admitted both bounded, exclusive backing extents. */
    static FrameAccess initializeFrame(R8WordBuilder b,FrameShape shape,Reg base,Reg bitmap,Reg instance,String frameSpace,String bitmapSpace,Label fail){
        protectedExtents(b,shape,base,bitmap,instance,frameSpace,bitmapSpace,fail);byte[] digest=hash(shape);b.storeWord(base,0,b.literal(64L<<32|1));for(int off=0;off<32;off+=8)b.storeWord(base,8L+off,b.literal(word(digest,off)));b.storeWord(base,40,b.literal(shape.payloadBytes()));b.storeWord(base,48,bitmap);b.storeWord(base,56,instance);
        FrameAccess access=new FrameAccess(shape,base,bitmap,instance,frameSpace,bitmapSpace);bitmapLoop(b,access,false,fail);return access;
    }
    /** Validate the exact received frame header; never derive ownership from its bytes. */
    static FrameAccess bindFrame(R8WordBuilder b,FrameShape shape,Reg base,Reg instance,String frameSpace,String bitmapSpace,Label fail){
        pointer(b,base,shape.alignment(),fail);b.pointer(base,frameSpace);checkedAdd(b,base,b.literal(shape.totalBytes()),fail);constant(b,b.loadWord(base,0),64L<<32|1,fail);byte[] digest=hash(shape);
        for(int off=0;off<32;off+=8)constant(b,b.loadWord(base,8L+off),word(digest,off),fail);constant(b,b.loadWord(base,40),shape.payloadBytes(),fail);equal(b,b.loadWord(base,56),instance,fail);Reg bitmap=b.loadWord(base,48);protectedExtents(b,shape,base,bitmap,instance,frameSpace,bitmapSpace,fail);return new FrameAccess(shape,base,bitmap,instance,frameSpace,bitmapSpace);
    }
    /** Protected caller admission precedes the distinct DP09 CallPlan read. */
    static EntryFrames validateFunctionEntry(R8WordBuilder b,NativeContext context,FunctionEntry entry,byte[] runtimeProfileDigest,long liveMask,FunctionAdmission authority,Label fail){
        if(runtimeProfileDigest.length!=32||liveMask==0)throw invalid("Actual private runtime profile/flags required");AuthorizedCall admitted=Objects.requireNonNull(authority.authorize(b,context,entry,fail));Regions regions=admitted.regions();pointer(b,context.context(),8,fail);pointer(b,context.plan(),8,fail);checkedAdd(b,context.context(),b.literal(112),fail);checkedAdd(b,context.plan(),b.literal(R8NativeHelperPlans.CALL_PLAN_BYTES),fail);
        constant(b,b.loadWord(context.context(),0),word("AICRT\0\1\0".getBytes(java.nio.charset.StandardCharsets.US_ASCII),0),fail);constant(b,b.loadWord(context.context(),8),112L<<32|1,fail);for(int i=0;i<32;i+=8)constant(b,b.loadWord(context.context(),16L+i),word(runtimeProfileDigest,i),fail);Reg instance=b.loadWord(context.context(),48);nonzero(b,instance,fail);constant(b,and(b,b.loadWord(context.context(),56),b.literal(liveMask)),liveMask,fail);for(int i=64;i<112;i+=8)pointer(b,b.loadWord(context.context(),i),8,fail);
        constant(b,b.loadWord(context.plan(),0),word("AICCALL1".getBytes(java.nio.charset.StandardCharsets.US_ASCII),0),fail);constant(b,b.loadWord(context.plan(),8),(long)R8NativeHelperPlans.CALL_PLAN_BYTES<<32|1,fail);constant(b,b.loadWord(context.plan(),16),entry.functionIndex(),fail);
        byte[] signature=HexFormat.of().parseHex(entry.signature().sha256()),args=hash(entry.args()),result=hash(entry.result());for(int off=0;off<32;off+=8){constant(b,b.loadWord(context.plan(),24L+off),word(signature,off),fail);constant(b,b.loadWord(context.plan(),56L+off),word(args,off),fail);constant(b,b.loadWord(context.plan(),88L+off),word(result,off),fail);equal(b,b.loadWord(context.plan(),120L+off),admitted.callsiteDigestWords().get(off/8),fail);}
        constant(b,b.loadWord(context.plan(),152),entry.args().totalBytes(),fail);constant(b,b.loadWord(context.plan(),160),entry.result().totalBytes(),fail);ledger(b,context,fail);directory(b,context,fail);FrameAccess in=bindFrame(b,entry.args(),context.arguments(),instance,regions.args(),regions.argsBitmap(),fail),out=bindFrame(b,entry.result(),context.stagedResult(),instance,regions.result(),regions.resultBitmap(),fail);disjoint(b,in,out,fail);requireEmpty(b,out,fail);return new EntryFrames(instance,in,out);
    }
    /** Both value frames and both initialization maps must be exclusive and nonoverlapping. */
    static void disjoint(R8WordBuilder b,FrameAccess args,FrameAccess result,Label fail){
        noOverlap(b,args.base(),args.shape().totalBytes(),result.base(),result.shape().totalBytes(),fail);
        noOverlap(b,args.base(),args.shape().totalBytes(),result.bitmap(),result.shape().initBitmapBytes(),fail);
        noOverlap(b,args.bitmap(),args.shape().initBitmapBytes(),result.base(),result.shape().totalBytes(),fail);
        noOverlap(b,args.bitmap(),args.shape().initBitmapBytes(),result.bitmap(),result.shape().initBitmapBytes(),fail);
    }
    private static void noOverlap(R8WordBuilder b,Reg a,long n,Reg c,long m,Label fail){if(n==0||m==0)return;Reg ae=checkedAdd(b,a,b.literal(n),fail),ce=checkedAdd(b,c,b.literal(m),fail);require(b,b.binary("OR",not(b,ult(b,c,ae)),not(b,ult(b,a,ce))),fail);}
    private static void bitmapLoop(R8WordBuilder b,FrameAccess frame,boolean requireEmpty,Label fail){long count=frame.shape().initBitmapBytes();if(count==0)return;Reg index=b.fresh("frame-bitmap-index");b.literal(index,0);Reg limit=b.literal(count),zero=b.literal(0);Label loop=b.label("frame-bitmap-loop"),done=b.label("frame-bitmap-end");b.mark(loop);b.branchZero(ult(b,index,limit),done);Reg address=add(b,frame.bitmap(),index);if(requireEmpty)constant(b,b.loadByte(address,0),0,fail);else b.storeByte(address,0,zero);b.binary("ADD",index,index,b.literal(1));b.jump(loop);b.mark(done);}
    static void requireEmpty(R8WordBuilder b,FrameAccess frame,Label fail){bitmapLoop(b,frame,true,fail);}
    private static Map<Long,Integer> masks(FrameShape shape,long physical,int bytes){long start=Math.subtractExact(physical,shape.payloadStart()),end=Math.addExact(start,bytes);if(start<0||end>shape.payloadBytes())throw invalid("Typed frame piece outside actual payload extent");Map<Long,Integer> result=new LinkedHashMap<>();for(long i=start;i<end;i++)result.merge(i/8,1<<(i%8),(a,c)->a|c);return result;}
    private static void requireInit(R8WordBuilder b,FrameAccess frame,long offset,int bytes,Label fail){for(var item:masks(frame.shape(),offset,bytes).entrySet()){Reg actual=b.loadByte(frame.bitmap(),item.getKey());constant(b,and(b,actual,b.literal(item.getValue())),item.getValue(),fail);}}
    private static void markInit(R8WordBuilder b,FrameAccess frame,long offset,int bytes){for(var item:masks(frame.shape(),offset,bytes).entrySet()){Reg actual=b.loadByte(frame.bitmap(),item.getKey());b.storeByte(frame.bitmap(),item.getKey(),b.binary("OR",actual,b.literal(item.getValue())));}}
    private static Reg readWord(R8WordBuilder b,FrameAccess frame,long offset,int bits,Label fail){int bytes=(bits+7)/8;if(bits<1||bits>64)throw invalid("Exact private word width must be 1..64");requireInit(b,frame,offset,bytes,fail);if(bits==64&&offset%8==0)return b.loadWord(frame.base(),offset);Reg value=b.literal(0);for(int i=0;i<bytes;i++){Reg part=b.loadByte(frame.base(),offset+i);if(i!=0)part=b.binary("SHL",part,b.literal(i*8));value=b.binary("OR",value,part);}return value;}
    private static void writeWord(R8WordBuilder b,FrameAccess frame,long offset,int bits,Reg value){int count=(bits+7)/8;if(bits==64&&offset%8==0)b.storeWord(frame.base(),offset,value);else for(int i=0;i<count;i++){Reg part=i==0?value:b.binary("LSHR",value,b.literal(i*8));b.storeByte(frame.base(),offset+i,part);}markInit(b,frame,offset,count);}
    private static BigInteger raw(BigInteger value,int bits){return value.and(BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE));}
    private static Reg equalBits(R8WordBuilder b,List<Reg> words,BigInteger expected,int width){if(words.size()!=(width+63)/64)throw invalid("Exact selector word population differs");Reg ok=b.literal(1);BigInteger bits=raw(expected,width);for(int i=0;i<words.size();i++)ok=and(b,ok,eq(b,words.get(i),b.literal(bits.shiftRight(i*64).and(R8NativeNumerics.MASK64))));return ok;}
    private static List<Reg> readSelector(R8WordBuilder b,FrameAccess frame,long offset,int bits,Label fail){List<Reg> values=new ArrayList<>();for(int pos=0;pos<bits;pos+=64)values.add(readWord(b,frame,offset+pos/8,Math.min(64,bits-pos),fail));return values;}
    /** Outer discriminants are resolved before any nested selector or payload read. */
    private static void readActivation(R8WordBuilder b,FrameAccess frame,PieceShape piece,Label inactive,Label fail){for(Activation select:piece.activation())b.branchZero(equalBits(b,readSelector(b,frame,select.selectorOffset(),select.selectorBits(),fail),select.expected(),select.selectorBits()),inactive);}
    private static List<PieceShape> selectorPieces(SlotShape slot,Activation activation){String marker=activation.kind().equals("UNION_ACTIVE_IDENTITY")?"UNION_ACTIVE_IDENTITY":"VARIANT_TAG";List<PieceShape> found=slot.pieces().stream().filter(p->matchesSelector(p,marker,activation.ownerPath())).sorted(Comparator.comparingLong(PieceShape::offset)).toList();int bits=0;long expected=activation.selectorOffset();for(PieceShape p:found){if(p.offset()!=expected)throw invalid("Selector register address differs from compiled private layout");bits+=p.piece().bitWidth();expected+=(p.piece().bitWidth()+7)/8;}if(bits!=activation.selectorBits())throw invalid("Actual typed selector register span differs");return found;}
    private static boolean matchesSelector(PieceShape p,String marker,List<R8LegalIR.PathStep> owner){List<R8LegalIR.PathStep> path=p.piece().path();return path.size()==owner.size()+1&&path.subList(0,owner.size()).equals(owner)&&path.get(path.size()-1).kind().equals(marker);}
    private static List<Reg> registers(SlotShape shape,Slot slot,List<PieceShape> pieces){List<Reg> result=new ArrayList<>();for(PieceShape p:pieces){int index=shape.pieces().indexOf(p);if(index<0||!slot.pieces().get(index).equals(p.piece()))throw invalid("Exact private selector register identity differs");result.add(slot.registers().get(index));}return result;}
    private static void registerActivation(R8WordBuilder b,SlotShape shape,Slot slot,PieceShape p,Label inactive){for(Activation a:p.activation())b.branchZero(equalBits(b,registers(shape,slot,selectorPieces(shape,a)),a.expected(),a.selectorBits()),inactive);}
    private static void exactSlot(SlotShape shape,Slot slot){if(!shape.logical().equals(slot.id())||shape.type()!=slot.type()||!shape.pieces().stream().map(PieceShape::piece).toList().equals(slot.pieces())||shape.pieces().size()!=slot.registers().size())throw invalid("Actual typed frame slot/register population differs");}
    private static Type owner(Graph graph,SlotShape slot,List<R8LegalIR.PathStep> path){Type type=slot.type();for(var step:path){if(step.kind().equals("ARRAY")||step.kind().equals("VECTOR")){if(!type.kind().name().equals(step.kind())||!type.elementTypeId().equals(step.id()))throw invalid("Actual typed selector path differs");type=graph.type(step.id());}else{Component part=type.components().stream().filter(c->c.id().equals(step.id())).findFirst().orElseThrow(()->invalid("Actual typed selector owner path unavailable"));type=graph.type(part.typeId());}}return type;}
    private static void validateWord(R8WordBuilder b,PieceShape p,Reg word,Label fail){int bits=p.piece().bitWidth();if(bits<64){BigInteger mask=BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE);equal(b,word,and(b,word,b.literal(mask)),fail);}if(p.activeIdentity()){int count=p.piece().type().components().size();nonzero(b,word,fail);atMost(b,word,b.literal(count),fail);}else if(p.piece().type().kind()==TypeKind.BOOL)atMost(b,word,b.literal(1),fail);}
    private static List<PieceShape> tagPieces(SlotShape slot,PieceShape piece){List<R8LegalIR.PathStep> path=piece.piece().path();if(path.isEmpty()||!path.get(path.size()-1).kind().equals("VARIANT_TAG"))return List.of();return slot.pieces().stream().filter(p->p.piece().path().equals(path)).sorted(Comparator.comparingLong(PieceShape::offset)).toList();}
    private static void validateTag(R8WordBuilder b,Graph graph,SlotShape slot,PieceShape first,List<Reg> values,Label fail){List<R8LegalIR.PathStep> path=first.piece().path();Type variant=owner(graph,slot,path.subList(0,path.size()-1));if(variant.kind()!=TypeKind.VARIANT)throw invalid("Typed variant tag has wrong logical owner");int width=graph.type(variant.field("tag_type")).width();Reg valid=b.literal(0);for(Component choice:variant.components())valid=b.binary("OR",valid,equalBits(b,values,choice.tag(),width));require(b,valid,fail);}
    private static Slot allocateSlot(R8WordBuilder b,SlotShape slot){List<Reg> regs=new ArrayList<>();for(PieceShape piece:slot.pieces()){Reg r=b.fresh("frame-piece");b.literal(r,0);regs.add(r);}return new Slot(slot.logical(),slot.type(),slot.pieces().stream().map(PieceShape::piece).toList(),regs);}
    static List<Slot> allocateRegisters(R8WordBuilder b,FrameShape shape){if(shape.packet()!=null)throw invalid("Select one actual function completion packet alternative first");List<Slot> result=new ArrayList<>();for(SlotShape slot:shape.slots())result.add(allocateSlot(b,slot));return List.copyOf(result);}
    /** Inactive registers are mechanically initialized; the corresponding frame bytes are never read. */
    static List<Slot> loadFrame(R8WordBuilder b,Graph graph,FrameAccess frame,Label fail){List<Slot> result=allocateRegisters(b,frame.shape());loadFrame(b,graph,frame,result,fail);return result;}
    static void loadFrame(R8WordBuilder b,Graph graph,FrameAccess frame,List<Slot> slots,Label fail){if(frame.shape().packet()!=null||slots.size()!=frame.shape().slots().size())throw invalid("Actual private frame slot count or packet alternative differs");for(int s=0;s<slots.size();s++)loadSlot(b,graph,frame,frame.shape().slots().get(s),slots.get(s),fail);}
    private static void loadSlot(R8WordBuilder b,Graph graph,FrameAccess frame,SlotShape shape,Slot slot,Label fail){exactSlot(shape,slot);for(int i=0;i<shape.pieces().size();i++){
                PieceShape piece=shape.pieces().get(i);Reg dest=slot.registers().get(i);b.literal(dest,0);Label inactive=b.label("frame-inactive-read");readActivation(b,frame,piece,inactive,fail);
                List<PieceShape> tags=tagPieces(shape,piece);if(!tags.isEmpty()&&tags.get(0).equals(piece)){int width=piece.piece().type().width();validateTag(b,graph,shape,piece,readSelector(b,frame,piece.offset(),width,fail),fail);}
                Reg actual=readWord(b,frame,piece.offset(),piece.piece().bitWidth(),fail);validateWord(b,piece,actual,fail);b.move(dest,actual);b.mark(inactive);
            }
    }
    /** Validate all active discriminants and exact bits before the first staged-result write. */
    static void validateRegisters(R8WordBuilder b,Graph graph,FrameShape frame,List<Slot> slots,Label fail){if(frame.packet()!=null||slots.size()!=frame.slots().size())throw invalid("Actual private frame register slot count or packet alternative differs");for(int s=0;s<slots.size();s++)validateSlot(b,graph,frame.slots().get(s),slots.get(s),fail);}
    /** Terminal evidence carries an explicit word for each legal piece, including inactive alternatives. */
    static void validateCanonicalInactiveRegisters(R8WordBuilder b,Graph graph,FrameShape frame,List<Slot> slots,Label fail){
        validateRegisters(b,graph,frame,slots,fail);
        for(int s=0;s<slots.size();s++){
            SlotShape shape=frame.slots().get(s);Slot slot=slots.get(s);
            for(int i=0;i<shape.pieces().size();i++){
                PieceShape piece=shape.pieces().get(i);if(piece.activation().isEmpty())continue;
                Label inactive=b.label("terminal-inactive-word"),done=b.label("terminal-canonical-word");
                registerActivation(b,shape,slot,piece,inactive);b.jump(done);b.mark(inactive);constant(b,slot.registers().get(i),0,fail);b.mark(done);
            }
        }
    }
    private static void validateSlot(R8WordBuilder b,Graph graph,SlotShape shape,Slot slot,Label fail){exactSlot(shape,slot);for(int i=0;i<shape.pieces().size();i++){PieceShape piece=shape.pieces().get(i);Label inactive=b.label("frame-inactive-preflight");registerActivation(b,shape,slot,piece,inactive);validateWord(b,piece,slot.registers().get(i),fail);List<PieceShape> tags=tagPieces(shape,piece);if(!tags.isEmpty()&&tags.get(0).equals(piece))validateTag(b,graph,shape,piece,registers(shape,slot,tags),fail);b.mark(inactive);}}
    static void storeFrame(R8WordBuilder b,Graph graph,FrameAccess frame,List<Slot> slots,Label fail){requireEmpty(b,frame,fail);validateRegisters(b,graph,frame.shape(),slots,fail);
        for(int s=0;s<slots.size();s++)storeSlot(b,frame,frame.shape().slots().get(s),slots.get(s));
    }
    private static void storeSlot(R8WordBuilder b,FrameAccess frame,SlotShape shape,Slot slot){exactSlot(shape,slot);for(int i=0;i<shape.pieces().size();i++){PieceShape piece=shape.pieces().get(i);Label inactive=b.label("frame-inactive-write");registerActivation(b,shape,slot,piece,inactive);writeWord(b,frame,piece.offset(),piece.piece().bitWidth(),slot.registers().get(i));b.mark(inactive);}}
    private static PacketShape packet(FrameAccess frame){PacketShape packet=frame.shape().packet();if(packet==null)throw invalid("Actual private function completion packet required");return packet;}
    private static void choice(PacketShape packet,PacketChoice selected){if(!packet.choices().contains(selected))throw invalid("Selected outcome is outside actual private function packet declaration");}
    private static void verifyChoice(R8WordBuilder b,PacketHeader header,PacketChoice selected,Label fail){constant(b,header.kind(),selected.code(),fail);constant(b,header.typeIndex(),selected.typeIndex(),fail);if(selected.exception())nonzero(b,header.origin(),fail);else constant(b,header.origin(),0,fail);}
    /** Read only the actual initialized packet discriminants. A typed origin still needs caller resolution. */
    static PacketHeader readPacketHeader(R8WordBuilder b,FrameAccess frame,Label fail){PacketShape packet=packet(frame);PacketHeader header=new PacketHeader(frame,readWord(b,frame,packet.kindOffset(),64,fail),readWord(b,frame,packet.typeOffset(),64,fail),readWord(b,frame,packet.originOffset(),64,fail));Reg known=b.literal(0);for(PacketChoice selected:packet.choices()){Reg matches=and(b,eq(b,header.kind(),b.literal(selected.code())),eq(b,header.typeIndex(),b.literal(selected.typeIndex())));Reg origin=eq(b,header.origin(),b.literal(0));matches=and(b,matches,selected.exception()?not(b,origin):origin);known=b.binary("OR",known,matches);}require(b,known,fail);return header;}
    static Slot loadPacketChoice(R8WordBuilder b,Graph graph,FrameAccess frame,PacketHeader header,PacketChoice selected,Label fail){PacketShape packet=packet(frame);choice(packet,selected);if(header==null||header.frame!=frame)throw invalid("Actual completion discriminants belong to another frame");verifyChoice(b,header,selected,fail);if(selected.slotIndex()<0)return null;SlotShape shape=frame.shape().slots().get(selected.slotIndex());Slot slot=allocateSlot(b,shape);loadSlot(b,graph,frame,shape,slot,fail);return slot;}
    /** Rebind equivalent typed transport pieces, without treating synthetic packet IDs as SSA IDs. */
    static Slot rebind(Slot source,R8LegalIR.LogicalId id,Type type,List<R8LegalIR.Piece> destination){if(source==null||source.type()!=type||source.pieces().size()!=destination.size())throw invalid("Actual packet payload TypeId/word count differs");List<Reg> regs=new ArrayList<>();for(int i=0;i<destination.size();i++){var a=source.pieces().get(i);var c=destination.get(i);if(a.type()!=c.type()||a.byteOffset()!=c.byteOffset()||a.bitWidth()!=c.bitWidth()||!a.representation().equals(c.representation())||!a.path().equals(c.path()))throw invalid("Private payload physical/logical piece projection differs");regs.add(source.registers().get(i));}return new Slot(id,type,destination,regs);}
    /** Only the actual selected normal or typed exception slot is staged; discriminator written last. */
    static void storePacket(R8WordBuilder b,Graph graph,FrameAccess frame,PacketChoice selected,Slot source,Reg actualOrigin,Label fail){PacketShape packet=packet(frame);choice(packet,selected);requireEmpty(b,frame,fail);Reg origin=selected.exception()?Objects.requireNonNull(actualOrigin):b.literal(0);if(selected.exception())nonzero(b,origin,fail);else if(actualOrigin!=null)constant(b,actualOrigin,0,fail);
        if(selected.slotIndex()<0){if(source!=null)throw invalid("Void normal private completion has payload");}else{SlotShape shape=frame.shape().slots().get(selected.slotIndex());Slot selectedSlot=rebind(source,shape.logical(),shape.type(),shape.pieces().stream().map(PieceShape::piece).toList());validateSlot(b,graph,shape,selectedSlot,fail);storeSlot(b,frame,shape,selectedSlot);}
        writeWord(b,frame,packet.typeOffset(),64,b.literal(selected.typeIndex()));writeWord(b,frame,packet.originOffset(),64,origin);writeWord(b,frame,packet.kindOffset(),64,b.literal(selected.code()));
    }
}
