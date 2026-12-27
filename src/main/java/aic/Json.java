package aic;

import java.math.BigDecimal;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class Json {
    private static final int MAX_DEPTH = 128;

    private Json() {}

    static Object parse(byte[] bytes) {
        try {
            return new Reader(StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString()).read();
        } catch (CharacterCodingException e) {
            throw invalid("JSON is not UTF-8");
        }
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> object(Object value) {
        if (value instanceof Map<?, ?>) {
            return (Map<String, Object>) value;
        }
        throw invalid("expected an object");
    }

    @SuppressWarnings("unchecked")
    static List<Object> array(Object value) {
        if (value instanceof List<?>) {
            return (List<Object>) value;
        }
        throw invalid("expected an array");
    }

    static String text(Object value) {
        if (value instanceof String str) {
            return str;
        }
        throw invalid("expected a string");
    }

    static Map<String, Object> obj(Object... pairs) {
        if (pairs.length % 2 != 0) {
            throw new IllegalArgumentException("unpaired member");
        }
        Map<String, Object> object = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            object.put((String) pairs[i], pairs[i + 1]);
        }
        return object;
    }

    static byte[] bytes(Object value) {
        return stringify(value).getBytes(StandardCharsets.UTF_8);
    }

    /** R8 preflight for a bounded, strictly encoded immutable JSON value. */
    static byte[] boundedBytes(Object value,long maximumBytes) {
        if(maximumBytes<0 || maximumBytes>Integer.MAX_VALUE-8L)throw new AicException("E_LIMIT","Invalid JSON output allowance");
        long count=measure(value,maximumBytes,0);
        byte[] content=bytes(value);
        if(content.length!=count)throw new AicException("E_ARTIFACT_CONFLICT","JSON value changed during serialization");
        return content;
    }

    /** Adopted R8 canonical JSON: fixed ASCII key order, explicit control
     * escapes, strict scalars and one terminal LF. Legacy bytes are unchanged. */
    static byte[] canonicalBytes(Object value,long maximumBytes) {
        return canonical(value,maximumBytes,MAX_DEPTH,()->{},false,false).bytes();
    }

    static byte[] canonicalBytes(Object value,long maximumBytes,int maximumOpenDepth,Runnable checkpoint){
        return canonical(value,maximumBytes,maximumOpenDepth,checkpoint,false,false).bytes();
    }

    record CanonicalToken(List<Object> path,int startByte,int endByte,Integer keyStartByte,Integer keyEndByte){
        CanonicalToken{path=List.copyOf(path);}
    }
    record CanonicalDocument(byte[] bytes,List<CanonicalToken> tokens){
        CanonicalDocument{bytes=bytes.clone();tokens=List.copyOf(tokens);}
        @Override public byte[] bytes(){return bytes.clone();}
    }

    /** Intervals are observed during actual UTF-8 emission, not inferred
     * from re-parsing or searching the serialized text. */
    static CanonicalDocument canonicalWithSpans(Object value,long maximumBytes,int maximumOpenDepth,Runnable checkpoint){
        return canonical(value,maximumBytes,maximumOpenDepth,checkpoint,true,false);
    }

    /** Frozen descriptive card metadata can retain a literal null from its
     * adopted source rows; symbol/DTO serialization remains strict. */
    static byte[] canonicalMetadataBytes(Object value,long maximumBytes,int maximumOpenDepth,Runnable checkpoint){
        return canonical(value,maximumBytes,maximumOpenDepth,checkpoint,false,true).bytes();
    }

    private static CanonicalDocument canonical(Object value,long maximumBytes,int maximumOpenDepth,Runnable checkpoint,boolean spans,boolean metadataNull){
        if(maximumBytes<1||maximumBytes>Integer.MAX_VALUE-8L)
            throw new AicException("E_LIMIT","Invalid canonical JSON output allowance");
        if(maximumOpenDepth<0||maximumOpenDepth>MAX_DEPTH)
            throw new AicException("E_LIMIT","Invalid canonical container depth allowance");
        java.util.Objects.requireNonNull(checkpoint).run();
        long count=measure(value,maximumBytes-1,0,true,maximumOpenDepth,metadataNull)+1;
        checkpoint.run();
        CanonicalWriter writer=new CanonicalWriter((int)count,spans,metadataNull,checkpoint);
        writer.value(value,null,null);
        writer.output.write('\n');
        byte[] exact=writer.output.toByteArray();
        if(exact.length!=count)throw new AicException("E_ARTIFACT_CONFLICT","Canonical JSON changed during serialization");
        return new CanonicalDocument(exact,writer.tokens);
    }

    private static long measure(Object value,long remaining,int depth) {
        return measure(value,remaining,depth,false,MAX_DEPTH,false);
    }

    private static long measure(Object value,long remaining,int depth,boolean canonical,int maximumOpenDepth,boolean metadataNull) {
        if(depth>=maximumOpenDepth&&(!canonical||value instanceof Map<?,?>||value instanceof Iterable<?>))
            throw new AicException("E_LIMIT","JSON output nesting limit");
        if(value==null){
            if(canonical&&!metadataNull)throw invalid("R8 canonical records require explicit absence");
            return charge(4,remaining);
        }
        if(value instanceof String str)return quotedBytes(str,remaining,canonical);
        if(value instanceof Boolean)return charge(value.toString().length(),remaining);
        if(value instanceof Number){
            String number=value.toString();
            if(!number.matches("-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?"))throw invalid("Invalid JSON number");
            return charge(number.length(),remaining);
        }
        if(value instanceof Map<?,?> map){
            long bytes=charge(2,remaining);boolean first=true;
            for(Map.Entry<?,?> entry:map.entrySet()){
                if(!first)bytes+=charge(1,remaining-bytes);
                String key=(String)entry.getKey();
                if(canonical&&key.chars().anyMatch(ch->ch>127||ch<32))throw invalid("R8 canonical record key must be ASCII");
                bytes+=quotedBytes(key,remaining-bytes,canonical);
                bytes+=charge(1,remaining-bytes);
                bytes+=measure(entry.getValue(),remaining-bytes,depth+1,canonical,maximumOpenDepth,metadataNull);
                first=false;
            }
            return bytes;
        }
        if(value instanceof Iterable<?> items){
            long bytes=charge(2,remaining);boolean first=true;
            for(Object item:items){
                if(!first)bytes+=charge(1,remaining-bytes);
                bytes+=measure(item,remaining-bytes,depth+1,canonical,maximumOpenDepth,metadataNull);
                first=false;
            }
            return bytes;
        }
        throw invalid("expected immutable JSON-compatible value");
    }

    private static long quotedBytes(String text,long remaining,boolean canonical){
        long bytes=charge(2,remaining);
        for(int i=0;i<text.length();i++){
            char ch=text.charAt(i);int width;
            switch(ch){
                case '"','\\' -> width=2;
                case '\b','\f','\n','\r','\t' -> width=canonical?6:2;
                default -> {
                    if(ch<0x20)width=6;
                    else if(ch<0x80)width=1;
                    else if(ch<0x800)width=2;
                    else if(Character.isHighSurrogate(ch)){
                        if(i+1>=text.length()||!Character.isLowSurrogate(text.charAt(++i)))throw invalid("Unpaired surrogate");
                        width=4;
                    }else if(Character.isLowSurrogate(ch))throw invalid("Unpaired surrogate");
                    else width=3;
                }
            }
            bytes+=charge(width,remaining-bytes);
        }
        return bytes;
    }

    private static long charge(long bytes,long remaining){
        if(bytes>remaining)throw new AicException("E_LIMIT","JSON output exceeds actual reserved bytes");
        return bytes;
    }

    static String stringify(Object value) {
        StringBuilder buffer = new StringBuilder();
        write(value, buffer);
        return buffer.toString();
    }

    private static final class CanonicalWriter {
        private final CanonicalOutput output;
        private final boolean capture;
        private final boolean metadataNull;
        private final Runnable checkpoint;
        private final List<CanonicalToken> tokens=new ArrayList<>();
        private final List<Object> path=new ArrayList<>();

        private CanonicalWriter(int exactLimit,boolean capture,boolean metadataNull,Runnable checkpoint){
            output=new CanonicalOutput(exactLimit);this.capture=capture;this.metadataNull=metadataNull;this.checkpoint=checkpoint;
        }

        private void value(Object value,Integer keyStart,Integer keyEnd){
            checkpoint.run();
            int start=output.size();
            if(value==null&&metadataNull){
                output.writeBytes(new byte[]{'n','u','l','l'});
            }else if(value instanceof String text){
                quote(text);
            }else if(value instanceof Boolean||value instanceof Number){
                output.writeBytes(value.toString().getBytes(StandardCharsets.US_ASCII));
            }else if(value instanceof Map<?,?> map){
                output.write('{');
                boolean first=true;
                for(String key:map.keySet().stream().map(k->(String)k).sorted().toList()){
                    if(!first)output.write(',');
                    int from=output.size();quote(key);int to=output.size();output.write(':');
                    if(capture)path.add(key);
                    value(map.get(key),from,to);
                    if(capture)path.remove(path.size()-1);
                    first=false;
                }
                output.write('}');
            }else if(value instanceof Iterable<?> items){
                output.write('[');
                int index=0;
                for(Object item:items){
                    if(index!=0)output.write(',');
                    if(capture)path.add(index);
                    value(item,null,null);
                    if(capture)path.remove(path.size()-1);
                    index++;
                }
                output.write(']');
            }else throw invalid("Unsupported R8 canonical value");
            if(capture)tokens.add(new CanonicalToken(path,start,output.size(),keyStart,keyEnd));
        }

        private void quote(String text){
            output.write('"');
            for(int i=0;i<text.length();){
                if((i&1023)==0)checkpoint.run();
                int cp=text.codePointAt(i);i+=Character.charCount(cp);
                if(cp=='"'||cp=='\\'){
                    output.write('\\');output.write(cp);
                }else if(cp<32){
                    output.write('\\');output.write('u');output.write('0');output.write('0');
                    output.write(Character.forDigit(cp>>>4,16));output.write(Character.forDigit(cp&15,16));
                }else writeUtf8(cp);
            }
            output.write('"');
        }

        private void writeUtf8(int cp){
            if(cp<0x80)output.write(cp);
            else if(cp<0x800){output.write(0xc0|(cp>>>6));output.write(0x80|(cp&63));}
            else if(cp<0x10000){
                if(cp>=0xd800&&cp<=0xdfff)throw invalid("Unpaired surrogate");
                output.write(0xe0|(cp>>>12));output.write(0x80|((cp>>>6)&63));output.write(0x80|(cp&63));
            }else{
                output.write(0xf0|(cp>>>18));output.write(0x80|((cp>>>12)&63));
                output.write(0x80|((cp>>>6)&63));output.write(0x80|(cp&63));
            }
        }
    }

    /** Defense of the actual premeasured extent, including the final LF. */
    private static final class CanonicalOutput extends ByteArrayOutputStream{
        private final int limit;
        private CanonicalOutput(int limit){super(Math.min(limit,8192));this.limit=limit;}
        @Override public synchronized void write(int value){
            if(count>=limit)throw new AicException("E_LIMIT","Canonical output exceeds premeasured extent");
            super.write(value);
        }
        @Override public synchronized void write(byte[] bytes,int offset,int length){
            if(length>limit-count)throw new AicException("E_LIMIT","Canonical output exceeds premeasured extent");
            super.write(bytes,offset,length);
        }
    }

    private static void write(Object value, StringBuilder out) {
        if (value == null) {
            out.append("null");
        } else if (value instanceof String str) {
            quote(str, out);
        } else if (value instanceof Boolean || value instanceof Number) {
            out.append(value);
        } else if (value instanceof Map<?, ?> map) {
            out.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!first) out.append(',');
                quote((String) entry.getKey(), out);
                out.append(':');
                write(entry.getValue(), out);
                first = false;
            }
            out.append('}');
        } else if (value instanceof Iterable<?> items) {
            out.append('[');
            boolean first = true;
            for (Object item : items) {
                if (!first) out.append(',');
                write(item, out);
                first = false;
            }
            out.append(']');
        } else {
            throw new IllegalArgumentException("not a JSON value: " + value.getClass().getSimpleName());
        }
    }

    private static void quote(String value, StringBuilder out) {
        out.append('"');
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (ch < 0x20) {
                        out.append("\\u00");
                        out.append(Character.forDigit(ch >>> 4, 16));
                        out.append(Character.forDigit(ch & 15, 16));
                    } else {
                        out.append(ch);
                    }
                }
            }
        }
        out.append('"');
    }

    private static AicException invalid(String message) {
        return new AicException("E_JSON", message);
    }

    private static final class Reader {
        private final String input;
        private int pos;

        Reader(String input) {
            this.input = input;
        }

        Object read() {
            Object result = value(0);
            space();
            if (pos != input.length()) throw error("trailing data after JSON value");
            return result;
        }

        private Object value(int depth) {
            if (depth >= MAX_DEPTH) throw error("JSON nesting limit exceeded");
            space();
            if (pos >= input.length()) throw error("expected JSON value");
            return switch (input.charAt(pos)) {
                case '{' -> objectValue(depth + 1);
                case '[' -> arrayValue(depth + 1);
                case '"' -> string();
                case 't' -> literal("true", Boolean.TRUE);
                case 'f' -> literal("false", Boolean.FALSE);
                case 'n' -> literal("null", null);
                default -> number();
            };
        }

        private Map<String, Object> objectValue(int depth) {
            pos++;
            Map<String, Object> result = new LinkedHashMap<>();
            space();
            if (use('}')) return result;
            do {
                space();
                String key = string();
                if (result.containsKey(key)) throw error("duplicate object key");
                space();
                require(':');
                result.put(key, value(depth));
                space();
            } while (use(','));
            require('}');
            return result;
        }

        private List<Object> arrayValue(int depth) {
            pos++;
            List<Object> result = new ArrayList<>();
            space();
            if (use(']')) return result;
            do {
                result.add(value(depth));
                space();
            } while (use(','));
            require(']');
            return result;
        }

        private Object literal(String token, Object value) {
            if (!input.startsWith(token, pos)) throw error("invalid JSON literal");
            pos += token.length();
            return value;
        }

        private String string() {
            require('"');
            StringBuilder result = new StringBuilder();
            while (pos < input.length()) {
                char ch = input.charAt(pos++);
                if (ch == '"') return result.toString();
                if (ch < 0x20) throw error("unescaped control character in string");
                if (ch != '\\') {
                    result.append(ch);
                    continue;
                }
                if (pos == input.length()) throw error("incomplete escape sequence");
                switch (input.charAt(pos++)) {
                    case '"', '\\', '/' -> result.append(input.charAt(pos - 1));
                    case 'b' -> result.append('\b');
                    case 'f' -> result.append('\f');
                    case 'n' -> result.append('\n');
                    case 'r' -> result.append('\r');
                    case 't' -> result.append('\t');
                    case 'u' -> {
                        char unit = hexUnit();
                        if (Character.isHighSurrogate(unit)) {
                            require('\\');
                            require('u');
                            char low = hexUnit();
                            if (!Character.isLowSurrogate(low)) throw error("unpaired high surrogate");
                            result.append(unit).append(low);
                        } else if (Character.isLowSurrogate(unit)) {
                            throw error("unpaired low surrogate");
                        } else {
                            result.append(unit);
                        }
                    }
                    default -> throw error("invalid escape sequence");
                }
            }
            throw error("unterminated JSON string");
        }

        private char hexUnit() {
            int value = 0;
            for (int i = 0; i < 4; i++) {
                if (pos == input.length()) throw error("incomplete Unicode escape");
                char ch = input.charAt(pos++);
                int digit = ch <= 0x7f ? Character.digit(ch, 16) : -1;
                if (digit < 0) throw error("invalid Unicode escape");
                value = value * 16 + digit;
            }
            return (char) value;
        }

        private BigDecimal number() {
            int start = pos;
            use('-');
            if (!use('0')) digits();
            if (use('.')) digits();
            if (use('e') || use('E')) {
                if (!use('+')) use('-');
                digits();
            }
            if (pos - start > 1024) throw error("JSON number is too long");
            try {
                return new BigDecimal(input.substring(start, pos));
            } catch (NumberFormatException e) {
                throw error("invalid JSON number");
            }
        }

        private void digits() {
            int start = pos;
            while (pos < input.length() && input.charAt(pos) >= '0' && input.charAt(pos) <= '9') pos++;
            if (start == pos) throw error("expected an ASCII digit");
        }

        private void space() {
            while (pos < input.length()) {
                char ch = input.charAt(pos);
                if (ch != ' ' && ch != '\n' && ch != '\r' && ch != '\t') break;
                pos++;
            }
        }

        private boolean use(char token) {
            if (pos == input.length() || input.charAt(pos) != token) return false;
            pos++;
            return true;
        }

        private void require(char token) {
            if (!use(token)) throw error("expected '" + token + "'");
        }

        private AicException error(String message) {
            int line = 1;
            int start = 0;
            for (int i = 0; i < pos; i++) {
                if (input.charAt(i) == '\n') {
                    line++;
                    start = i + 1;
                }
            }
            int column = input.substring(start, pos).getBytes(StandardCharsets.UTF_8).length + 1;
            return new AicException("E_JSON", message, line, column);
        }
    }
}
