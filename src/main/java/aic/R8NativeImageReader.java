package aic;

import aic.R8Product.ArtifactKind;
import aic.R8Product.Target;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Independent bounded structural observation of a linked native image. */
final class R8NativeImageReader {
    private R8NativeImageReader(){ }
    static Map<String,Object> read(Target target,ArtifactKind kind,byte[] image,long maximumBytes,R8SymbolJson.Checkpoint check){
        return read(target,kind,image,maximumBytes,check,false);
    }
    static Map<String,Object> readDependency(Target target,byte[] image,long maximumBytes,R8SymbolJson.Checkpoint check){
        return read(target,ArtifactKind.SHARED_LIBRARY,image,maximumBytes,check,true);
    }
    private static Map<String,Object> read(Target target,ArtifactKind kind,byte[] image,long maximum,R8SymbolJson.Checkpoint check,boolean dependency){
        Objects.requireNonNull(target);Objects.requireNonNull(kind);Objects.requireNonNull(image);Objects.requireNonNull(check);check.check();
        require(kind==ArtifactKind.EXE||kind==ArtifactKind.SHARED_LIBRARY,"Native image reader requires linked executable or shared library");
        if(maximum<0||image.length>maximum)throw limit("Actual native image exceeds admitted file-byte capacity");
        Bytes in=new Bytes(image,check);Observation result=new Observation(target,kind,in,dependency);
        try{switch(target){case T_LX,T_LA,T_LR->R8ElfImageReader.read(in,result);case T_WX,T_WA->R8PeImageReader.read(in,result);case T_MX,T_MA->R8MachImageReader.read(in,result);}}
        catch(ArithmeticException|IndexOutOfBoundsException invalid){throw bad("Invalid actual native image extent or record coordinate");}
        return result.wire();
    }
    static final class Observation {
        final Target target;final ArtifactKind kind;final Bytes in;final boolean dependency;
        String format;Long entry;final List<Object> regions=new ArrayList<>(),imports=new ArrayList<>(),exports=new ArrayList<>(),relocations=new ArrayList<>(),tls=new ArrayList<>(),unwind=new ArrayList<>();
        final List<String> dependencies=new ArrayList<>();final Map<String,Object> loader=new LinkedHashMap<>(),signing=new LinkedHashMap<>(),policy=new LinkedHashMap<>();
        Observation(Target target,ArtifactKind kind,Bytes in,boolean dependency){this.target=target;this.kind=kind;this.in=in;this.dependency=dependency;}
        boolean executable(){return kind==ArtifactKind.EXE;}
        void region(Region r){in.step();regions.add(r.wire());}
        Map<String,Object> wire(){
            require(format!=null,"Actual linked image format not identified");return Json.obj("format",format,"target",target.id,"artifact_kind",kind.wire,"image_bytes",num(in.bytes.length),"image_sha256",Archive.sha256(in.bytes),"entry",entry==null?null:num(entry),"regions",List.copyOf(regions),"dependencies",List.copyOf(dependencies),"imports",List.copyOf(imports),"exports",List.copyOf(exports),"relocations",List.copyOf(relocations),"tls",List.copyOf(tls),"unwind",List.copyOf(unwind),"loader",loader,"signing",signing,"policy_facts",policy,"dependency_read",dependency);
        }
    }
    record Region(String id,long va,long mem,long file,long raw,int permissions){
        Region{require(va>=0&&mem>=0&&file>=0&&raw>=0&&raw<=mem&&permissions>=0&&permissions<=7,"Invalid native image region geometry");add(va,mem);add(file,raw);}
        boolean has(long value,long width){return value>=va&&width>=0&&value-va<=mem&&width<=mem-(value-va);}
        boolean material(long value,long width){return has(value,width)&&value-va<=raw&&width<=raw-(value-va);}
        long end(){return add(va,mem);}
        long fileAt(long value){return add(file,value-va);}
        boolean exec(){return (permissions&1)!=0;}boolean write(){return (permissions&2)!=0;}boolean read(){return (permissions&4)!=0;}
        Map<String,Object> wire(){return Json.obj("id",id,"address",num(va),"memory_bytes",num(mem),"file_offset",num(file),"file_bytes",num(raw),"read",read(),"write",write(),"execute",exec());}
    }
    static final class Mapping {
        final List<Region> regions,ordered;final Bytes in;
        Mapping(List<Region> regions,Bytes in,long page){
            require(power(page),"Invalid native page geometry");this.regions=List.copyOf(regions);this.in=in;
            ordered=regions.stream().filter(r->r.mem()>0).sorted(Comparator.comparingLong(Region::va)).toList();Region previous=null;long tailPage=-1;int tailPermissions=0;
            for(Region region:ordered){
                in.step();in.range(region.file(),region.raw());require(!region.write()||!region.exec(),"Native mapped region has writable executable permissions");
                if(previous!=null)require(previous.end()<=region.va(),"Overlapping native mapped regions");long start=floor(region.va(),page),last=floor(region.end()-1,page);
                int combined=start==tailPage?tailPermissions|region.permissions():region.permissions();require((combined&3)!=3,"Shared native mapped page has writable executable permission union");
                tailPermissions=start==last?combined:region.permissions();tailPage=last;previous=region;
            }
        }
        Region region(long va,long width){require(width>0,"Native mapped field must have exact positive width");int low=0,high=ordered.size();
            while(low<high){int mid=(low+high)>>>1;if(ordered.get(mid).va()<=va)low=mid+1;else high=mid;}
            require(low>0&&ordered.get(low-1).has(va,width),"Native field address outside mapped image");return ordered.get(low-1);
        }
        long file(long va,long width){Region region=region(va,width);require(region.material(va,width),"Native address field lies in zero-fill or unmapped file bytes");long at=region.fileAt(va);in.range(at,width);return at;}
        long word(long va){Region region=region(va,8);if(!region.material(va,8)){require(va-region.va()>=region.raw(),"Native word overlaps materialized and zero-fill bytes");return 0;}return in.bits64(region.fileAt(va));}
        String string(long va){Region region=region(va,1);require(region.material(va,1),"Native name lies in zero-fill bytes");return in.string(region.fileAt(va),region.file()+region.raw());}
        void execute(long va){require(region(va,1).exec()&&region(va,1).material(va,1),"Native code pointer does not target file-backed executable region");}
        void patch(long va,long width){Region region=region(va,width);require(region.write()&&!region.exec(),"Dynamic relocation target lacks writable non-executable mapped range");}
    }
    static final class Bytes {
        final byte[] bytes;final ByteBuffer data;final R8SymbolJson.Checkpoint check;final long maximumWork;long work;
        Bytes(byte[] bytes,R8SymbolJson.Checkpoint check){this.bytes=bytes;this.data=ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);this.check=check;maximumWork=Math.max(4096,Math.multiplyExact((long)bytes.length,16));}
        void step(){consume(1);}
        void consume(long amount){check.check();if(amount<0||amount>maximumWork-work)throw limit("Native image metadata expansion exceeds bounded structural work");work+=amount;}
        void range(long at,long size){require(at>=0&&size>=0&&at<=bytes.length&&size<=bytes.length-at,"Native image file field outside actual bytes");}
        int u8(long at){range(at,1);return Byte.toUnsignedInt(bytes[integer(at)]);}
        int u16(long at){range(at,2);return Short.toUnsignedInt(data.getShort(integer(at)));}
        long u32(long at){range(at,4);return Integer.toUnsignedLong(data.getInt(integer(at)));}
        long bits64(long at){range(at,8);return data.getLong(integer(at));}
        long u64(long at){long value=bits64(at);require(value>=0,"Native image offset/address exceeds signed host extent domain");return value;}
        String hash(long at,long size){range(at,size);step();return Archive.sha256(Arrays.copyOfRange(bytes,integer(at),integer(at+size)));}
        String string(long at,long end){require(end>=at,"Reversed native string range");range(at,end-at);long stop=at;while(stop<end&&u8(stop)!=0){if((stop-at)%256==0)step();stop++;}require(stop<end,"Unterminated native image string");return decode(at,stop-at);}
        String fixed(long at,int size){range(at,size);int n=0;while(n<size&&u8(at+n)!=0)n++;return decode(at,n);}
        String decode(long at,long size){range(at,size);try{return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes,integer(at),integer(size))).toString();}
            catch(CharacterCodingException invalid){throw bad("Invalid UTF-8 native image name");}}
        Cursor cursor(long at,long end){return new Cursor(this,at,end);}
    }
    static final class Cursor {
        final Bytes in;final long end;long pos;
        Cursor(Bytes in,long pos,long end){in.range(pos,end-pos);this.in=in;this.pos=pos;this.end=end;}
        int u8(){need(1);return in.u8(pos++);}int u16(){need(2);int v=in.u16(pos);pos+=2;return v;}long u32(){need(4);long v=in.u32(pos);pos+=4;return v;}
        long u64(){need(8);long v=in.u64(pos);pos+=8;return v;}long bits64(){need(8);long v=in.bits64(pos);pos+=8;return v;}
        String string(){String value=in.string(pos,end);while(u8()!=0){ }return value;}
        void need(long size){require(size>=0&&pos<=end&&size<=end-pos,"Truncated bounded native metadata record");}
        long uleb(){long value=0;for(int shift=0;shift<63;shift+=7){int b=u8();value|=(long)(b&127)<<shift;if((b&128)==0){require(shift==0||b!=0,"Noncanonical native ULEB128");return value;}}throw bad("Native ULEB128 exceeds supported extent");}
        long sleb(){long value=0;int previous=0;for(int shift=0;shift<64;shift+=7){int b=u8();require(shift!=63||(b==0||b==127),"Native SLEB128 exceeds signed64");value|=(long)(b&127)<<shift;
                if((b&128)==0){require(shift==0||!(b==0&&(previous&64)==0||b==127&&(previous&64)!=0),"Noncanonical native SLEB128");return shift>=57||(b&64)==0?value:value|(-1L<<(shift+7));}previous=b;}throw bad("Unterminated native SLEB128");}
    }
    static final class Sites {
        final NavigableMap<Long,Long> ranges=new TreeMap<>();
        void add(long start,long width){long end=R8NativeImageReader.add(start,width);Map.Entry<Long,Long> lower=ranges.floorEntry(start),upper=ranges.ceilingEntry(start);require(width>0&&(lower==null||lower.getValue()<=start)&&(upper==null||end<=upper.getKey()),"Overlapping or repeated native relocation target");ranges.put(start,end);}
    }
    static String num(long value){return Long.toUnsignedString(value);}static int integer(long n){return Math.toIntExact(n);}static long add(long a,long b){return Math.addExact(a,b);}static long mul(long a,long b){return Math.multiplyExact(a,b);}
    static boolean power(long value){return value>0&&(value&(value-1))==0;}static long floor(long value,long alignment){return value&-alignment;}static long round(long value,long alignment){return add(value,alignment-1)&-alignment;}
    static void require(boolean value,String detail){if(!value)throw bad(detail);}static AicException bad(String detail){return new AicException("E_LINK",detail);}static AicException limit(String detail){return new AicException("E_LIMIT",detail);}static AicException unsupported(String detail){return new AicException("E_CAPABILITY_UNSUPPORTED",detail);}
}
