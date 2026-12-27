package aic;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CoderResult;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** D04 lexical JSON, with byte provenance from the exact admitted UTF-8 payload. */
final class R8SymbolJson {
    private static final long REFERENCE_FILE_BYTES=16_777_216L;
    private static final int REFERENCE_OPEN_DEPTH=128;
    private static final int CHECK_INTERVAL=8192;
    private R8SymbolJson(){}

    record Span(int startByte,int endByte){
        Span{if(startByte<0||endByte<startByte)throw new IllegalArgumentException("Invalid byte interval");}
        Map<String,Object> wire(){return Json.obj("start_byte",Integer.toString(startByte),"end_byte",Integer.toString(endByte));}
    }
    sealed interface Node permits Obj,Arr,Str,Bool,Num,Nil { Span span(); }
    record Member(String name,Span keySpan,Node value){
        Member{Objects.requireNonNull(name);Objects.requireNonNull(keySpan);Objects.requireNonNull(value);}
    }
    record Obj(List<Member> members,Span span) implements Node {
        Obj{members=List.copyOf(members);Objects.requireNonNull(span);}
        Member member(String name){for(Member member:members)if(member.name().equals(name))return member;return null;}
    }
    record Arr(List<Node> values,Span span) implements Node {
        Arr{values=List.copyOf(values);Objects.requireNonNull(span);}
    }
    record Str(String value,Span span) implements Node {
        Str{Objects.requireNonNull(value);Objects.requireNonNull(span);}
    }
    record Bool(boolean value,Span span) implements Node { Bool{Objects.requireNonNull(span);} }
    /** Retain the exact lexical number. Typed descriptors decide whether a number is legal. */
    record Num(String lexeme,Span span) implements Node {
        Num{Objects.requireNonNull(lexeme);Objects.requireNonNull(span);}
    }
    record Nil(Span span) implements Node { Nil{Objects.requireNonNull(span);} }

    @FunctionalInterface interface Checkpoint { void check(); }
    static final class Fault extends RuntimeException {
        private final String code,reason;
        private final Span span,prior;
        Fault(String code,String reason,Span span,Span prior,String message){
            super(message);this.code=Objects.requireNonNull(code);this.reason=Objects.requireNonNull(reason);
            this.span=Objects.requireNonNull(span);this.prior=prior;
        }
        String code(){return code;} String reason(){return reason;} Span span(){return span;} Span prior(){return prior;}
    }

    /** A guard-bounded source acquisition precedes this decoder. No authority is derived here. */
    static Node parse(byte[] exact,long maximumBytes,int maxOpenDepth,Checkpoint checkpoint){
        Objects.requireNonNull(exact);Objects.requireNonNull(checkpoint);
        if(maximumBytes<0||maximumBytes>REFERENCE_FILE_BYTES||maxOpenDepth<0||maxOpenDepth>REFERENCE_OPEN_DEPTH)
            throw new IllegalArgumentException("Invalid admitted R8 lexical limits");
        checkpoint.check();
        if(exact.length>maximumBytes){int surplus=(int)maximumBytes;throw limit("per_file_bytes",new Span(surplus,surplus+1),"Source exceeds its admitted byte allowance");}
        if(exact.length>=3&&(exact[0]&255)==0xef&&(exact[1]&255)==0xbb&&(exact[2]&255)==0xbf)
            throw syntax("BOM",new Span(0,3),"Initial UTF-8 BOM is forbidden in symbol payload");
        String decoded=decodeUtf8(exact,checkpoint);
        return new Reader(decoded,exact.length,maxOpenDepth,checkpoint).read();
    }
    private static Fault syntax(String reason,Span span,String message){return new Fault("E_SCHEMA",reason,span,null,message);}
    private static Fault limit(String field,Span span,String message){return new Fault("E_LIMIT",field,span,null,message);}

    /** Decode once, in bounded increments, keeping the decoder's actual offending byte interval. */
    private static String decodeUtf8(byte[] exact,Checkpoint checkpoint){
        CharsetDecoder decoder=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT);
        ByteBuffer input=ByteBuffer.wrap(exact);input.limit(0);
        CharBuffer output=CharBuffer.allocate(CHECK_INTERVAL);
        StringBuilder text=new StringBuilder(Math.min(exact.length,CHECK_INTERVAL));
        int extent=0;
        boolean finished;
        do{
            extent=Math.min(exact.length,extent+CHECK_INTERVAL);input.limit(extent);finished=extent==exact.length;
            while(true){
                checkpoint.check();CoderResult result=decoder.decode(input,output,finished);
                if(result.isError()){
                    int start=input.position();throw syntax("UTF8_MALFORMED",new Span(start,start+result.length()),"Malformed or unmappable UTF-8 sequence");
                }
                drain(output,text);
                if(result.isUnderflow())break;
            }
        }while(!finished);
        while(true){
            checkpoint.check();CoderResult result=decoder.flush(output);
            if(result.isError())throw syntax("UTF8_MALFORMED",new Span(input.position(),input.position()),"Invalid UTF-8 decoder terminal state");
            drain(output,text);if(result.isUnderflow())break;
        }
        if(input.position()!=exact.length)throw syntax("UTF8_MALFORMED",new Span(input.position(),exact.length),"Unconsumed UTF-8 sequence");
        return text.toString();
    }
    private static void drain(CharBuffer output,StringBuilder text){output.flip();text.append(output);output.clear();}

    private static final class Reader {
        private final String source;
        private final int extent,maxOpenDepth;
        private final Checkpoint checkpoint;
        private int index,offset,nextCheckpoint=CHECK_INTERVAL;
        Reader(String source,int extent,int maxOpenDepth,Checkpoint checkpoint){
            this.source=source;this.extent=extent;this.maxOpenDepth=maxOpenDepth;this.checkpoint=checkpoint;
        }
        Node read(){
            space();Node root=value(0);space();
            if(!eof())throw syntax("TRAILING_INPUT",currentSpan(),"Unexpected bytes after the complete JSON root");
            if(offset!=extent)throw new IllegalStateException("Decoded UTF-8 extent differs from actual input bytes");
            checkpoint.check();return root;
        }
        private boolean eof(){return index==source.length();}
        private int peek(){return eof()?-1:source.codePointAt(index);}
        private static int utf8Width(int cp){return cp<=0x7f?1:cp<=0x7ff?2:cp<=0xffff?3:4;}
        private int advance(){
            if(eof())throw grammar("Unexpected end of JSON input");
            int cp=source.codePointAt(index);index+=Character.charCount(cp);offset+=utf8Width(cp);
            if(offset>=nextCheckpoint){checkpoint.check();nextCheckpoint=offset+CHECK_INTERVAL;}
            return cp;
        }
        private Span currentSpan(){return eof()?new Span(offset,offset):new Span(offset,offset+utf8Width(peek()));}
        private Fault grammar(String message){return syntax("JSON_GRAMMAR",currentSpan(),message);}
        private boolean take(int cp){if(peek()!=cp)return false;advance();return true;}
        private void expect(int cp,String message){if(!take(cp))throw grammar(message);}
        private void space(){
            while(true){int cp=peek();if(cp!=' '&&cp!='\t'&&cp!='\n'&&cp!='\r')return;advance();}
        }
        private Node value(int openDepth){
            space();int start=offset;
            return switch(peek()){
                case '{' -> object(openDepth);
                case '[' -> array(openDepth);
                case '"' -> string();
                case 't' -> {literal("true");yield new Bool(true,new Span(start,offset));}
                case 'f' -> {literal("false");yield new Bool(false,new Span(start,offset));}
                case 'n' -> {literal("null");yield new Nil(new Span(start,offset));}
                default -> {
                    if(peek()=='-'||digit(peek()))yield number();
                    throw grammar("Expected a JSON value");
                }
            };
        }
        /** Count open containers only. A scalar inside the last admitted container is valid JSON. */
        private void requireContainer(int depth){
            if(depth>=maxOpenDepth)throw limit("parse_depth",currentSpan(),"Opening another JSON container exceeds the admitted depth");
        }
        private Obj object(int openDepth){
            requireContainer(openDepth);int start=offset;advance();space();
            List<Member> members=new ArrayList<>();Map<String,Span> firstKeys=new HashMap<>();
            if(take('}'))return new Obj(members,new Span(start,offset));
            while(true){
                space();if(peek()!='"')throw grammar("Expected a quoted JSON object member name");
                Str key=string();Span first=firstKeys.putIfAbsent(key.value(),key.span());
                if(first!=null)throw new Fault("E_SCHEMA","DUPLICATE_KEY",key.span(),first,"Duplicate decoded JSON object member name");
                space();expect(':',"Expected ':' after JSON object member name");
                Node field=value(openDepth+1);members.add(new Member(key.value(),key.span(),field));space();
                if(take('}'))return new Obj(members,new Span(start,offset));
                expect(',',"Expected ',' or '}' in JSON object");space();
                if(peek()=='}')throw grammar("Trailing comma is forbidden in JSON object");
            }
        }
        private Arr array(int openDepth){
            requireContainer(openDepth);int start=offset;advance();space();List<Node> values=new ArrayList<>();
            if(take(']'))return new Arr(values,new Span(start,offset));
            while(true){
                values.add(value(openDepth+1));space();if(take(']'))return new Arr(values,new Span(start,offset));
                expect(',',"Expected ',' or ']' in JSON array");space();
                if(peek()==']')throw grammar("Trailing comma is forbidden in JSON array");
            }
        }
        private void literal(String token){
            for(int i=0;i<token.length();i++)expect(token.charAt(i),"Invalid JSON literal");
        }
        private static boolean digit(int cp){return cp>='0'&&cp<='9';}
        private void requireDigits(String message){
            if(!digit(peek()))throw grammar(message);while(digit(peek()))advance();
        }
        private Num number(){
            int start=offset,firstCharacter=index;take('-');
            if(take('0')){if(digit(peek()))throw grammar("Leading zero in JSON number");}
            else requireDigits("Expected decimal digit in JSON number");
            if(take('.'))requireDigits("Expected fractional digit in JSON number");
            if(take('e')||take('E')){
                if(!take('+'))take('-');requireDigits("Expected exponent digit in JSON number");
            }
            return new Num(source.substring(firstCharacter,index),new Span(start,offset));
        }
        private Str string(){
            int start=offset;expect('"',"Expected JSON string");StringBuilder value=new StringBuilder();
            while(!eof()){
                int cp=peek();
                if(take('"'))return new Str(value.toString(),new Span(start,offset));
                if(cp<0x20)throw grammar("Unescaped control scalar in JSON string");
                if(cp!='\\'){value.appendCodePoint(advance());continue;}
                int escapeStart=offset;advance();if(eof())throw grammar("Incomplete JSON escape");int escape=advance();
                switch(escape){
                    case '"','\\','/' -> value.append((char)escape);
                    case 'b' -> value.append('\b');
                    case 'f' -> value.append('\f');
                    case 'n' -> value.append('\n');
                    case 'r' -> value.append('\r');
                    case 't' -> value.append('\t');
                    case 'u' -> unicodeEscape(value,escapeStart);
                    default -> throw syntax("JSON_GRAMMAR",new Span(escapeStart,offset),"Unknown JSON string escape");
                }
            }
            throw grammar("Unterminated JSON string");
        }
        private char hexUnit(){
            int unit=0;
            for(int i=0;i<4;i++){
                int cp=peek(),hex=cp>='0'&&cp<='9'?cp-'0':cp>='a'&&cp<='f'?cp-'a'+10:cp>='A'&&cp<='F'?cp-'A'+10:-1;
                if(hex<0)throw grammar(eof()?"Incomplete JSON Unicode escape":"Invalid hexadecimal digit in JSON Unicode escape");
                advance();unit=unit*16+hex;
            }
            return (char)unit;
        }
        private void unicodeEscape(StringBuilder result,int start){
            char unit=hexUnit();Span first=new Span(start,offset);
            if(Character.isHighSurrogate(unit)){
                if(!take('\\')||!take('u'))throw syntax("UNPAIRED_SURROGATE",first,"Escaped high surrogate has no escaped low surrogate");
                char low=hexUnit();
                if(!Character.isLowSurrogate(low))throw syntax("UNPAIRED_SURROGATE",first,"Escaped high surrogate is followed by a non-low-surrogate unit");
                result.appendCodePoint(Character.toCodePoint(unit,low));
            }else if(Character.isLowSurrogate(unit))throw syntax("UNPAIRED_SURROGATE",first,"Escaped low surrogate has no escaped high surrogate");
            else result.append(unit);
        }
    }
}
