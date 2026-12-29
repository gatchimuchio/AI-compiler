package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.ImmutableView;
import aic.R8NativeManagedLowering.Scalar;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.Node;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Complete byte/UTF8 data transforms over actual pinned inputs and reserved unpublished result backing. */
final class R8NativeImmutableLowering {
    record Span(Reg address,Reg length){}
    record Body(String operation,Reg length,List<Span> spans,Reg replacement,Reg replacementIndex,List<Reg> literalValues,boolean appendNul){
        Body{spans=List.copyOf(spans);literalValues=List.copyOf(literalValues);}
    }
    record Prepared(Reg address,Reg extent,Reg descriptorId,Reg logicalLength,boolean retainedView,Reg reservation,Reg observation,
                    List<R8NativeMemoryTransaction.RecordEdit> publication,List<R8NativeMemoryTransaction.PreparedInsertion> insertions){
        Prepared{publication=List.copyOf(publication);insertions=List.copyOf(insertions);Objects.requireNonNull(address);Objects.requireNonNull(extent);Objects.requireNonNull(descriptorId);Objects.requireNonNull(logicalLength);Objects.requireNonNull(reservation);Objects.requireNonNull(observation);}
    }
    private R8NativeImmutableLowering(){}

    /** Compute actual destination size before storage reservation, with no write to any live user region. */
    static Body measure(R8WordBuilder b,Node node,List<ImmutableView> views,List<Reg> scalars,Label range,Label utf,Label nul){
        String op=node.opId();
        if(op.equals("bytes.construct")){
            for(Reg x:scalars)atMost(b,x,b.literal(255),range);
            return new Body(op,b.literal(scalars.size()),List.of(),null,null,scalars,false);
        }
        if(op.equals("string.from_codepoints")){
            Reg total=b.literal(0);for(Reg scalar:scalars)total=checkedAdd(b,total,encodedWidth(b,scalar,utf),range);
            return new Body(op,total,List.of(),null,null,scalars,false);
        }
        ImmutableView first=views.get(0);Reg count=first.length(),start=first.address();
        if(op.startsWith("string.")&&!op.equals("string.from_c_bytes"))R8NativeManagedLowering.validateUtf8(b,first,utf);
        if(Set.of("bytes.concat","string.concat").contains(op)){
            ImmutableView second=views.get(1);if(op.startsWith("string."))R8NativeManagedLowering.validateUtf8(b,second,utf);
            return new Body(op,checkedAdd(b,count,second.length(),range),List.of(new Span(start,count),new Span(second.address(),second.length())),null,null,List.of(),false);
        }
        if(op.equals("bytes.insert")){
            Reg index=scalars.get(0),replacement=scalars.get(1);require(b,ult(b,index,count),range);atMost(b,replacement,b.literal(255),range);
            return new Body(op,count,List.of(new Span(start,count)),replacement,index,List.of(),false);
        }
        if(op.equals("bytes.slice")){
            Reg index=scalars.get(0),length=scalars.get(1);atMost(b,length,checkedSubtract(b,count,index,range),range);
            return new Body(op,length,List.of(new Span(checkedAdd(b,start,index,range),length)),null,null,List.of(),false);
        }
        if(op.equals("string.slice_codepoints")){
            Reg from=scalars.get(0),total=checkedAdd(b,from,scalars.get(1),range);
            Reg lo=scalarOffset(b,first,from,range,utf),hi=scalarOffset(b,first,total,range,utf),n=checkedSubtract(b,hi,lo,range);
            return new Body(op,n,List.of(new Span(checkedAdd(b,start,lo,range),n)),null,null,List.of(),false);
        }
        if(op.equals("string.insert_codepoint")){
            Reg index=scalars.get(0),replacement=scalars.get(1),lo=scalarOffset(b,first,index,range,utf);
            require(b,ult(b,lo,count),range);Scalar old=R8NativeManagedLowering.decode(b,first,lo,utf);Reg hi=checkedAdd(b,lo,old.width(),range);
            Reg width=encodedWidth(b,replacement,utf),total=checkedAdd(b,checkedSubtract(b,count,old.width(),range),width,range);
            return new Body(op,total,List.of(new Span(start,lo),new Span(checkedAdd(b,start,hi,range),sub(b,count,hi))),replacement,lo,List.of(),false);
        }
        if(op.equals("string.to_c_bytes")){
            forbidNul(b,first,nul);return new Body(op,checkedAdd(b,count,b.literal(1),range),List.of(new Span(start,count)),null,null,List.of(),true);
        }
        if(op.equals("string.from_c_bytes")){
            Reg end=firstNul(b,first,nul);
            if(R8TypedCore.text(node.attributes(),"trailing_policy").equals("reject_extra"))equal(b,add(b,end,b.literal(1)),first.length(),nul);
            R8NativeManagedLowering.validateUtf8(b,new ImmutableView(start,end,first.allocation(),first.access()),utf);
            return new Body(op,end,List.of(new Span(start,end)),null,null,List.of(),false);
        }
        if(Set.of("string.from_bytes","string.to_bytes","string.utf8_refresh").contains(op))
            return new Body(op,count,List.of(new Span(start,count)),null,null,List.of(),false);
        throw invalid("Unknown immutable construction opcode "+op);
    }
    private static Reg scalarOffset(R8WordBuilder b,ImmutableView view,Reg sought,Label range,Label utf){
        Reg count=b.fresh(),offset=b.fresh();b.literal(count,0);b.literal(offset,0);
        Label loop=b.label("scalar-offset"),advance=b.label("scalar-offset-next"),done=b.label("scalar-offset-found");
        b.mark(loop);b.branchZero(eq(b,count,sought),advance);b.jump(done);b.mark(advance);
        require(b,ult(b,offset,view.length()),range);Scalar scalar=R8NativeManagedLowering.decode(b,view,offset,utf);
        b.move(offset,checkedAdd(b,offset,scalar.width(),range));b.move(count,checkedAdd(b,count,b.literal(1),range));b.jump(loop);b.mark(done);return offset;
    }
    private static void forbidNul(R8WordBuilder b,ImmutableView view,Label fail){
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("check-no-nul"),done=b.label("check-no-nul-done");
        b.mark(loop);b.branchZero(ult(b,i,view.length()),done);nonzero(b,loadByte(b,add(b,view.address(),i),0),fail);
        b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    private static Reg firstNul(R8WordBuilder b,ImmutableView view,Label fail){
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("find-first-nul"),done=b.label("first-nul");
        b.mark(loop);require(b,ult(b,i,view.length()),fail);b.branchZero(loadByte(b,add(b,view.address(),i),0),done);
        b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);return i;
    }
    private static Reg encodedWidth(R8WordBuilder b,Reg scalar,Label fail){
        atMost(b,scalar,b.literal(0x10ffff),fail);
        Reg surrogate=and(b,not(b,ult(b,scalar,b.literal(0xd800))),ult(b,scalar,b.literal(0xe000)));constant(b,surrogate,0,fail);
        Reg width=b.fresh();Label two=b.label("utf8-width-two"),three=b.label("utf8-width-three"),four=b.label("utf8-width-four"),done=b.label("utf8-width-known");
        b.branchZero(ult(b,scalar,b.literal(0x80)),two);b.literal(width,1);b.jump(done);
        b.mark(two);b.branchZero(ult(b,scalar,b.literal(0x800)),three);b.literal(width,2);b.jump(done);
        b.mark(three);b.branchZero(ult(b,scalar,b.literal(0x10000)),four);b.literal(width,3);b.jump(done);
        b.mark(four);b.literal(width,4);b.mark(done);return width;
    }
    private static Reg emitScalar(R8WordBuilder b,Reg address,Reg scalar){
        Reg width=b.fresh();Label two=b.label("encode-utf8-two"),three=b.label("encode-utf8-three"),four=b.label("encode-utf8-four"),done=b.label("encoded-utf8");
        b.branchZero(ult(b,scalar,b.literal(0x80)),two);b.storeByte(address,0,scalar);b.literal(width,1);b.jump(done);
        b.mark(two);b.branchZero(ult(b,scalar,b.literal(0x800)),three);encodeWidth(b,address,scalar,2,0xc0);b.literal(width,2);b.jump(done);
        b.mark(three);b.branchZero(ult(b,scalar,b.literal(0x10000)),four);encodeWidth(b,address,scalar,3,0xe0);b.literal(width,3);b.jump(done);
        b.mark(four);encodeWidth(b,address,scalar,4,0xf0);b.literal(width,4);b.mark(done);return width;
    }
    private static void encodeWidth(R8WordBuilder b,Reg address,Reg scalar,int width,int prefix){
        Reg lead=binary(b,"OR",b.literal(prefix),binary(b,"LSHR",scalar,b.literal((width-1)*6)));b.storeByte(address,0,lead);
        for(int i=1;i<width;i++){
            int shift=(width-1-i)*6;Reg part=shift==0?scalar:binary(b,"LSHR",scalar,b.literal(shift));
            b.storeByte(address,i,binary(b,"OR",b.literal(0x80),and(b,part,b.literal(63))));
        }
    }
    /** Destination and publication records originate in the actual native allocator's preparation. */
    static void emit(R8WordBuilder b,Body body,ValueShape result,Prepared actual,Label invalid){
        equal(b,body.length(),actual.logicalLength(),invalid);atMost(b,body.length(),actual.extent(),invalid);
        Label empty=b.label("immutable-no-storage"),prepared=b.label("immutable-storage-prepared");
        b.branchZero(body.length(),empty);nonzero(b,actual.descriptorId(),invalid);pointer(b,actual.address(),1,invalid);checkedAdd(b,actual.address(),body.length(),invalid);b.jump(prepared);
        b.mark(empty);constant(b,actual.descriptorId(),0,invalid);b.mark(prepared);
        if(actual.retainedView()){
            if(body.spans().size()!=1||body.replacement()!=null||!body.literalValues().isEmpty()||body.appendNul())throw invalid("Mutating immutable construction cannot reuse source backing");
            Label noAlias=b.label("immutable-empty-view");
            b.branchZero(body.length(),noAlias);equal(b,actual.address(),body.spans().get(0).address(),invalid);b.mark(noAlias);
            equal(b,body.length(),body.spans().get(0).length(),invalid);
        }
        if(!actual.retainedView())validateDestination(b,body,actual.address(),actual.extent(),invalid);
        R8NativeMemoryTransaction.Prepared publication=R8NativeMemoryTransaction.prepare(b,new R8NativeMemoryTransaction.Staged(actual.publication(),List.of(),actual.reservation(),actual.observation()),invalid);
        if(!actual.retainedView())writeBody(b,body,actual.address());
        R8NativeMemoryTransaction.apply(b,publication);for(var insertion:actual.insertions())R8NativeMemoryTransaction.applyInsertion(b,insertion);
        b.move(result.word(0,64),actual.descriptorId());b.move(result.word(8,64),actual.logicalLength());
    }
    /** Verify the entire reserved interval is disjoint from the immutable source spans. */
    static void validateDestination(R8WordBuilder b,Body body,Reg address,Reg extent,Label invalid){
        atMost(b,body.length(),extent,invalid);
        Reg destEnd=checkedAdd(b,address,extent,invalid);
        for(Span span:body.spans()){
            Reg sourceEnd=checkedAdd(b,span.address(),span.length(),invalid);
            Reg overlap=and(b,and(b,not(b,eq(b,span.length(),b.literal(0))),not(b,eq(b,extent,b.literal(0)))),
                    and(b,ult(b,span.address(),destEnd),ult(b,address,sourceEnd)));
            constant(b,overlap,0,invalid);
        }
    }
    /** Only call after all source, extent and actual table-publication guards have passed. */
    static void writeBody(R8WordBuilder b,Body body,Reg address){
        Reg offset=b.fresh();b.literal(offset,0);
        if(body.operation().equals("bytes.construct"))for(Reg value:body.literalValues()){
            b.storeByte(add(b,address,offset),0,value);b.move(offset,add(b,offset,b.literal(1)));
        }
        else if(body.operation().equals("string.from_codepoints"))for(Reg value:body.literalValues())b.move(offset,add(b,offset,emitScalar(b,add(b,address,offset),value)));
        else{
            for(int i=0;i<body.spans().size();i++){
                Span span=body.spans().get(i);copy(b,add(b,address,offset),span.address(),span.length());b.move(offset,add(b,offset,span.length()));
                if(body.operation().equals("string.insert_codepoint")&&i==0)b.move(offset,add(b,offset,emitScalar(b,add(b,address,offset),body.replacement())));
            }
            if(body.operation().equals("bytes.insert"))b.storeByte(add(b,address,body.replacementIndex()),0,body.replacement());
            if(body.appendNul())b.storeByte(add(b,address,offset),0,b.literal(0));
        }
    }
    private static void copy(R8WordBuilder b,Reg dest,Reg source,Reg size){
        Reg offset=b.fresh();b.literal(offset,0);Label loop=b.label("immutable-copy"),done=b.label("immutable-copy-done");
        b.mark(loop);b.branchZero(ult(b,offset,size),done);b.storeByte(add(b,dest,offset),0,loadByte(b,add(b,source,offset),0));
        b.move(offset,add(b,offset,b.literal(1)));b.jump(loop);b.mark(done);
    }
}
