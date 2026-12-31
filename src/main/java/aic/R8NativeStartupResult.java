package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeFrameAdmission.FrameTicket;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeHelperPlans.PacketChoice;
import aic.R8NativeValueFrame.PacketHeader;
import aic.R8NativeValueLowering.Slot;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Protected, pre-reserved transport of the actual typed result bits from the native startup.
 * The host reads the retained row bytes after actual process closure. These bits alone do not
 * establish physical ABI conformance or an OS exit. */
final class R8NativeStartupResult {
    static final long HEADER=107,PIECE=108,LAYOUT=109;
    private R8NativeStartupResult(){}
    record Capture(R8NativeOperationEvents.MemoryRun run){}
    record Identity(long instance,long generation,long actor,long actorGeneration,long worker,long workerGeneration){
        Identity{for(long n:new long[]{instance,generation,actor,actorGeneration,worker,workerGeneration})require(n>0,"Actual result root identity required");}
    }
    record Readback(long header,long startup,long ticket,long reconciliation,String typeId,String nativeStatus,Object value,
                    R8GuardChannel.Ref entry,R8GuardChannel.Ref signature,R8GuardChannel.Ref layout,R8GuardChannel.Ref rows){}
    private static void require(boolean ok,String message){if(!ok)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    static Capture reserve(R8WordBuilder b,Root root,Reg startup,FunctionEntry entry,Label refused,Label unknown){
        Reg zero=b.literal(0);var context=new NativeContext(root.context(),zero,zero,zero);
        var scope=R8NativeActorLowering.privateFrameRows(b,context,refused);
        var runtime=new R8NativeArenaAllocator.Runtime(context,R8NativeOperationGuardRoot.validatedArenaDirectory(b,context,refused),root.actor(),scope.activeScope());
        int maximum=entry.result().slots().stream().mapToInt(s->s.pieces().size()).max().orElse(0);
        var run=R8NativeOperationEvents.reserveAdapterMemory(b,runtime,R8NativeOperationEvents.roots(b,context,refused),
                root,startup,Math.addExact(2,maximum),refused,unknown);
        return new Capture(run);
    }
    private static List<Reg> digest(R8WordBuilder b,String digest){
        ByteBuffer source=ByteBuffer.wrap(HexFormat.of().parseHex(digest)).order(ByteOrder.LITTLE_ENDIAN);
        List<Reg> result=new ArrayList<>();while(source.hasRemaining())result.add(b.literal(source.getLong()));return result;
    }
    private static Reg publish(R8WordBuilder b,Capture capture,long kind,List<Reg> facts,Label unknown){
        var run=capture.run();var row=R8NativeOperationEvents.memoryRow(b,run,unknown);Reg id=loadWord(b,row,0);nonzero(b,id,unknown);
        R8NativeOperationEvents.publishMemory(b,run,row,kind,facts,unknown);
        constant(b,loadWord(b,row,72),kind,unknown);constant(b,loadWord(b,row,80),R8NativeOperationEvents.KNOWN,unknown);
        for(int i=0;i<facts.size();i++)equal(b,loadWord(b,row,R8NativeOperationEvents.MEMORY_PAYLOAD+8L*i),facts.get(i),unknown);
        return id;
    }

    static Reg capture(R8WordBuilder b,Root root,Reg startup,Capture capture,FunctionEntry entry,FrameTicket ticket,
            Reg reconciliation,PacketChoice choice,PacketHeader packet,Slot payload,Reg exit,Label unknown){
        require(entry.result().packet().choices().contains(choice)&&!choice.exception(),"Actual normal result packet choice differs");
        var slot=choice.slotIndex()<0?null:entry.result().slots().get(choice.slotIndex());
        require(slot==null?payload==null:payload!=null&&slot.type()==payload.type()&&slot.logical().equals(payload.id())
                &&slot.pieces().stream().map(p->p.piece()).toList().equals(payload.pieces())&&slot.pieces().size()==payload.registers().size(),"Actual checked native packet pieces differ");
        nonzero(b,reconciliation,unknown);constant(b,packet.kind(),choice.code(),unknown);constant(b,packet.typeIndex(),choice.typeIndex(),unknown);
        constant(b,packet.origin(),0,unknown);
        int n=slot==null?0:slot.pieces().size();
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("startup-typed-result-unresolved"),done=b.label("startup-typed-result-published");acquire(b,gate);
        Reg header=publish(b,capture,HEADER,List.of(startup,ticket.ticket(),reconciliation,packet.kind(),packet.typeIndex(),packet.origin(),
                b.literal(choice.slotIndex()),b.literal(n),exit,b.literal(0)),bad);
        List<Reg> layout=new ArrayList<>(List.of(header,b.literal(entry.functionIndex())));
        layout.addAll(digest(b,entry.result().ref().sha256()));layout.addAll(digest(b,entry.signature().sha256()));
        publish(b,capture,LAYOUT,layout,bad);
        for(int i=0;i<n;i++){
            var piece=slot.pieces().get(i);var word=payload.registers().get(i);
            if(piece.piece().bitWidth()<64)equal(b,word,and(b,word,b.literal(BigInteger.ONE.shiftLeft(piece.piece().bitWidth()).subtract(BigInteger.ONE))),bad);
            publish(b,capture,PIECE,List.of(header,b.literal(i),b.literal(piece.offset()),b.literal(piece.piece().bitWidth()),word),bad);
        }
        R8NativeOperationEvents.finishMemory(b,capture.run(),bad);release(b,gate);b.jump(done);
        b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);return header;
    }

    private static BigInteger bits(long value){return new BigInteger(Long.toUnsignedString(value));}
    private static long count(Map<String,Object> map,String key){return R8Budget.unsigned(map.get(key));}
    private static long word(long[] row,int offset){return row[offset/8];}
    private static long fact(long[] row,int n){return word(row,R8NativeOperationEvents.MEMORY_PAYLOAD+8*n);}
    private static boolean rooted(long[] row,Identity identity){
        return word(row,16)==identity.instance()&&word(row,24)==identity.generation()&&word(row,40)==identity.actor()
                &&word(row,48)==identity.actorGeneration()&&word(row,128)==identity.worker()&&word(row,136)==identity.workerGeneration();
    }
    private static boolean known(long[] row,long kind){return word(row,72)==kind&&word(row,80)==R8NativeOperationEvents.KNOWN;}
    private static long[] unique(List<long[]> rows,java.util.function.Predicate<long[]> match){
        long[] result=null;for(var row:rows)if(match.test(row)){require(result==null,"Duplicate actual startup result observation");result=row;}
        require(result!=null,"Required actual startup result observation missing");return result;
    }
    private static void exactDigest(long[] row,int position,R8GuardChannel.Ref ref){
        ByteBuffer expected=ByteBuffer.wrap(HexFormat.of().parseHex(ref.sha256())).order(ByteOrder.LITTLE_ENDIAN);
        for(int i=0;i<4;i++)require(fact(row,position+i)==expected.getLong(),"Actual startup result signature/layout digest differs");
    }
    private static void actualBoundary(long[] row,long[] header){
        for(int offset:new int[]{16,24,40,48,88,104,128,136})require(word(row,offset)==word(header,offset),"Actual startup result row belongs to another custody boundary");
        for(int offset:new int[]{56,64,112,120})require(word(row,offset)==0,"Actual startup result row is not a root boundary");
    }
    private static boolean active(List<Object> pieces,List<BigInteger> values,int ordinal){
        var piece=Json.object(pieces.get(ordinal));
        for(Object raw:Json.array(piece.get("activation"))){
            var activation=Json.object(raw);long offset=count(activation,"selector_byte_offset");int width=Math.toIntExact(count(activation,"selector_bit_width"));
            String marker="UNION_ACTIVE_IDENTITY".equals(activation.get("kind"))?"UNION_ACTIVE_IDENTITY":"VARIANT_TAG";
            var owner=Json.array(activation.get("owner_path"));BigInteger selector=BigInteger.ZERO;int consumed=0;
            for(int i=0;i<pieces.size();i++){
                var candidate=Json.object(pieces.get(i));var path=Json.array(candidate.get("path"));
                if(path.size()!=owner.size()+1||!path.subList(0,owner.size()).equals(owner)||!marker.equals(Json.object(path.get(path.size()-1)).get("kind")))continue;
                require(count(candidate,"offset_bytes")==offset+consumed/8,"Actual result selector geometry differs");
                int pieceWidth=Math.toIntExact(count(candidate,"bit_width"));selector=selector.or(values.get(i).shiftLeft(consumed));consumed+=pieceWidth;
            }
            require(consumed==width,"Actual result selector piece population differs");
            BigInteger expected=new BigInteger(Json.text(activation.get("expected"))).mod(BigInteger.ONE.shiftLeft(width));
            if(!selector.equals(expected))return false;
        }
        return true;
    }

    /** Decode bytes independently acquired by the actual controller from its protected ledger.
     * The entry/scope identity must come from the independently selected and admitted root. */
    static Readback readback(R8GuardSupervisor supervisor,R8GuardChannel.Ref rowsRef,Identity identity,
                            R8GuardChannel.Ref entryRef,long startup){
        supervisor.verifyControllerNativeProof(rowsRef);
        byte[] exact=supervisor.readNativeAdmissionBytes(rowsRef);
        require(startup>0&&exact.length>0&&exact.length%R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES==0,"Actual native startup memory rows unavailable");
        List<long[]> rows=new ArrayList<>();HashSet<Long> ids=new HashSet<>();
        ByteBuffer buffer=ByteBuffer.wrap(exact).order(ByteOrder.LITTLE_ENDIAN);
        while(buffer.hasRemaining()){
            long[] row=new long[R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES/8];for(int i=0;i<row.length;i++)row[i]=buffer.getLong();
            if(word(row,0)==0){require(Arrays.stream(row).allMatch(v->v==0),"Unplanned partially written native memory event");continue;}
            require(ids.add(word(row,0)),"Duplicate native memory event identity");rows.add(row);
        }
        var actualStartup=unique(rows,r->word(r,0)==startup&&known(r,100)&&rooted(r,identity));
        var header=unique(rows,r->rooted(r,identity)&&known(r,HEADER)&&word(r,32)==startup&&fact(r,0)==startup);
        actualBoundary(header,actualStartup);
        long id=word(header,0),ticket=fact(header,1),reconciliation=fact(header,2),exit=fact(header,8);
        require(ticket>0&&reconciliation>0&&fact(header,5)==0&&fact(header,9)==0&&exit>=0&&exit<=0xffff_ffffL,"Actual normal typed result header differs");
        var intent=unique(rows,r->rooted(r,identity)&&known(r,105)&&word(r,32)==startup&&fact(r,0)==startup&&fact(r,7)==id);
        actualBoundary(intent,header);
        require(fact(intent,1)==ticket&&fact(intent,2)==reconciliation&&fact(intent,3)==exit&&fact(intent,4)==fact(header,3)
                &&fact(intent,5)==fact(header,4)&&fact(intent,6)==0,"Actual startup exit-intent and typed result differ");
        var closed=unique(rows,r->rooted(r,identity)&&known(r,106)&&word(r,32)==startup&&fact(r,1)==word(intent,0));
        actualBoundary(closed,header);require(fact(closed,0)==reconciliation&&fact(closed,2)==exit&&fact(closed,3)==0&&fact(closed,4)==0,"Actual startup logical closure differs");
        var reconciled=unique(rows,r->rooted(r,identity)&&known(r,R8NativeOperationEvents.PRIVATE_ADAPTER_RECONCILIATION)&&word(r,0)==reconciliation);
        actualBoundary(reconciled,header);require(fact(reconciled,0)==ticket&&fact(reconciled,4)==0&&fact(reconciled,8)==fact(header,3)&&fact(reconciled,9)==fact(header,4),"Actual adapter reconciliation and result packet differ");

        var entry=supervisor.readNativeAdmissionContent(entryRef);require("AIC.PrivateFunctionEntry/1".equals(entry.get("schema")),"Actually selected function entry required");
        R8GuardChannel.Ref signature=guarded(entry.get("signature_ref")),layout=guarded(entry.get("result_layout_ref"));
        var sign=supervisor.readNativeAdmissionContent(signature);var shape=supervisor.readNativeAdmissionContent(layout);
        require("AIC.PrivateFunctionSignature/1".equals(sign.get("schema"))&&Objects.equals(entry.get("function_id"),sign.get("function_id"))
                &&Objects.equals(entry.get("result_layout_ref"),sign.get("result_layout_ref"))&&"AIC.ValueFrameLayout/1".equals(shape.get("schema")),"Actual selected function result layout differs");
        var digest=unique(rows,r->rooted(r,identity)&&known(r,LAYOUT)&&word(r,32)==startup&&fact(r,0)==id);
        actualBoundary(digest,header);require(fact(digest,1)==count(entry,"function_registry_index")&&fact(actualStartup,9)==fact(digest,1),"Actual result function index differs");
        exactDigest(digest,2,layout);exactDigest(digest,6,signature);
        Map<String,Object> choice=null;
        for(Object raw:Json.array(Json.object(shape.get("private_completion_packet")).get("choices"))){
            var candidate=Json.object(raw);
            if("NORMAL_RESULT".equals(candidate.get("kind"))&&count(candidate,"code")==fact(header,3)&&count(candidate,"type_registry_index")==fact(header,4)){
                require(choice==null,"Duplicate actual normal packet choice");choice=candidate;
            }
        }
        require(choice!=null,"Actual native normal result packet not declared");int slot=Integer.parseInt(Json.text(choice.get("slot_index")));
        require(slot==fact(header,6),"Actual result slot differs");List<Object> pieces=slot<0?List.of():Json.array(Json.object(Json.array(shape.get("slots")).get(slot)).get("pieces"));
        require(pieces.size()==fact(header,7),"Actual declared packet piece count differs");
        Map<Integer,BigInteger> actual=new HashMap<>();
        for(var row:rows)if(rooted(row,identity)&&known(row,PIECE)&&word(row,32)==startup&&fact(row,0)==id){
            actualBoundary(row,header);int i=Math.toIntExact(fact(row,1));require(i>=0&&i<pieces.size(),"Actual result piece ordinal differs");
            var declared=Json.object(pieces.get(i));int width=Math.toIntExact(count(declared,"bit_width"));BigInteger observed=bits(fact(row,4));
            require(fact(row,2)==count(declared,"offset_bytes")&&fact(row,3)==width&&width>0&&width<=64&&observed.bitLength()<=width&&actual.put(i,observed)==null,"Actual native result piece geometry or population differs");
        }
        require(actual.size()==pieces.size(),"Actual native typed result piece missing");
        List<BigInteger> values=new ArrayList<>();for(int i=0;i<pieces.size();i++)values.add(actual.get(i));
        List<Object> result=new ArrayList<>();for(int i=0;i<pieces.size();i++){
            var declared=Json.object(pieces.get(i));var value=values.get(i);boolean active=active(pieces,values,i);
            require(active||value.signum()==0,"Actual inactive native result piece is noncanonical");
            if(active&&Boolean.TRUE.equals(declared.get("active_identity"))){
                require(Json.array(declared.get("union_member_codes")).stream().map(Json::object).anyMatch(member->new BigInteger(Json.text(member.get("code"))).equals(value)),"Actual native result union selector differs");
            }
            result.add(Json.obj("piece_id",declared.get("piece_id"),"type_id",declared.get("type_id"),"path",declared.get("path"),
                    "bit_width",declared.get("bit_width"),"offset_bytes",declared.get("offset_bytes"),"active",active,"bits",value.toString()));
        }
        String typeId=slot<0?"void":Json.text(choice.get("type_id"));
        Object value=slot<0?Json.obj("kind","VOID"):Json.obj("kind","TYPED_NATIVE_VALUE_PIECES","type_id",typeId,"pieces",result);
        return new Readback(id,startup,ticket,reconciliation,typeId,Long.toUnsignedString(exit),value,entryRef,signature,layout,rowsRef);
    }
    private static R8GuardChannel.Ref guarded(Object raw){
        var source=R8EvidenceStore.ContentRef.read(raw);require(source.present(),"Actual selected startup result source unavailable");
        return new R8GuardChannel.Ref(source.artifactId(),source.sha256(),source.sizeBytes(),source.mediaType(),source.location());
    }
}
