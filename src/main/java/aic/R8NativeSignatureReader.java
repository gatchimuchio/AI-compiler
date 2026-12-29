package aic;

import aic.R8Product.ArtifactKind;
import aic.R8Product.Target;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.*;
import javax.security.auth.x500.X500Principal;
import static aic.R8NativeImageReader.*;

/** Independent PE embedded Authenticode and Mach-O code-directory observation, with no OS trust claim. */
final class R8NativeSignatureReader {
    private R8NativeSignatureReader(){ }
    private static final String SIGNED_DATA="2a864886f70d010702", DATA="2a864886f70d010701", SPC_INDIRECT="2b060104018237020104", SPC_PE_IMAGE="2b06010401823702010f", MESSAGE_DIGEST="2a864886f70d010904";
    private static final long CODE_DIRECTORY=0xfade0c02L, SUPERBLOB=0xfade0cc0L, CMS_WRAPPER=0xfade0b01L;
    private record Span(long start,long bytes){long end(){return add(start,bytes);}}
    private record Pe(long checksum,long directory,long headers,List<Span> sections,Span certificate){long payloadEnd(long file){return certificate.bytes()==0?file:certificate.start();}}
    private record Command(long type,long start,long size,boolean linkedit){ }
    private record Mach(long commandsEnd,List<Command> commands,Span signature){long payloadEnd(long file){return signature.bytes()==0?file:signature.start();}}
    private record Blob(long type,long magic,Span range){ }
    private record Der(int tag,long start,long value,long end){long bytes(){return end-value;}long extent(){return end-start;}}
    private record Certificate(Der der,X509Certificate value,String sha256,String sha1){ }
    private record Signer(String digest,String certificateSha256,String certificateSha1,byte[] messageDigest){ }
    private record Cms(String contentType,Der content,boolean octetContent,List<Certificate> certificates,List<Signer> signers){ }
    record Result(Map<String,Object> originalImage,Map<String,Object> signedImage,Map<String,Object> signature){ }

    static Result compare(Target target,ArtifactKind kind,byte[] original,byte[] signed,long maximum,R8SymbolJson.Checkpoint check){
        Map<String,Object> before=R8NativeImageReader.read(target,kind,original,maximum,check),after=R8NativeImageReader.read(target,kind,signed,maximum,check);
        Bytes old=new Bytes(original,check),current=new Bytes(signed,check);Map<String,Object> signature;
        switch(target){
            case T_WX,T_WA->{Pe p=pe(old),q=pe(current);preservePe(old,p,current,q);signature=readPe(current,q);}
            case T_MX,T_MA->{Mach p=mach(old),q=mach(current);preserveMach(old,p,current,q);signature=readMach(current,q);}
            default->throw unsupported("No selected embedded image signing profile for this target");
        }
        same(normalized(before,target),normalized(after,target),"Signature operation changed the independently observed native image structure");
        return new Result(R8ObjectModel.freezeMap(before),R8ObjectModel.freezeMap(after),R8ObjectModel.freezeMap(signature));
    }
    static Map<String,Object> inspect(Target target,ArtifactKind kind,byte[] image,long maximum,R8SymbolJson.Checkpoint check){
        R8NativeImageReader.read(target,kind,image,maximum,check);Bytes in=new Bytes(image,check);
        return R8ObjectModel.freezeMap(switch(target){case T_WX,T_WA->readPe(in,pe(in));case T_MX,T_MA->readMach(in,mach(in));default->throw unsupported("No selected embedded image signing profile for this target");});
    }
    private static void same(Object a,Object b,String message){require(Objects.equals(a,b),message);}
    private static Map<String,Object> normalized(Map<String,Object> original,Target target){
        Map<String,Object> copy=new LinkedHashMap<>(original);copy.remove("image_bytes");copy.remove("image_sha256");copy.remove("signing");
        if(target==Target.T_WX||target==Target.T_WA){Map<String,Object> loader=new LinkedHashMap<>(Json.object(copy.get("loader")));loader.put("directories",Json.array(loader.get("directories")).stream().filter(row->!"4".equals(Json.object(row).get("index"))).toList());copy.put("loader",loader);}
        else{List<Object> regions=new ArrayList<>();for(Object value:Json.array(copy.get("regions"))){Map<String,Object> row=new LinkedHashMap<>(Json.object(value));if("__LINKEDIT".equals(row.get("id"))){row.remove("memory_bytes");row.remove("file_bytes");}regions.add(row);}copy.put("regions",regions);}
        return copy;
    }
    private static void equalBytes(Bytes a,long start,Bytes b,long other,long count){
        a.range(start,count);b.range(other,count);for(long i=0;i<count;i++){if((i&65535)==0){a.step();b.step();}require(a.u8(start+i)==b.u8(other+i),"Signature operation modified a non-signature byte");}
    }
    private static void zeros(Bytes in,long from,long end){in.range(from,end-from);for(long i=from;i<end;i++){if(((i-from)&65535)==0)in.step();require(in.u8(i)==0,"Unexpected nonzero signature alignment or trailing bytes");}}
    private static void checkSignExtent(Bytes in,Span signature){require(signature.bytes()>0&&signature.end()==in.bytes.length,"Selected embedded signature table must be the final file extent");}
    private static void noOriginalOverlayReplaced(Bytes before,long oldPayload,Bytes after,long newPayload){require(newPayload>=oldPayload,"Signature operation removed original non-signature bytes");zeros(after,oldPayload,newPayload);}

    private static Pe pe(Bytes in){
        long pe=in.u32(0x3c),coff=pe+4,opt=coff+20,table=opt+in.u16(coff+16);long headers=in.u32(opt+60),checksum=opt+64,dir=opt+112+4*8L;
        require(in.u32(opt+108)>4&&dir+8<=table,"Selected PE32+ image lacks actual security directory slot");long address=in.u32(dir),size=in.u32(dir+4);Span cert=new Span(address,size);if(size>0)checkSignExtent(in,cert);
        List<Span> sections=new ArrayList<>();for(int i=0;i<in.u16(coff+2);i++){in.step();long row=table+40L*i,raw=in.u32(row+16),file=in.u32(row+20);if(raw>0)sections.add(new Span(file,raw));}
        sections.sort(Comparator.comparingLong(Span::start));long next=headers;for(Span section:sections){require(section.start()==next,"Selected PE signing layout requires unambiguous contiguous section file order");next=section.end();}
        require(next<=(size==0?in.bytes.length:address),"PE certificate table overlaps image payload");return new Pe(checksum,dir,headers,List.copyOf(sections),cert);
    }
    private static void preservePe(Bytes old,Pe a,Bytes current,Pe b){
        same(a.checksum(),b.checksum(),"PE checksum coordinate changed");same(a.directory(),b.directory(),"PE security directory coordinate changed");same(a.headers(),b.headers(),"PE header extent changed");same(a.sections(),b.sections(),"PE section file layout changed");checkSignExtent(current,b.certificate());long end=a.payloadEnd(old.bytes.length);noOriginalOverlayReplaced(old,end,current,b.payloadEnd(current.bytes.length));
        equalBytes(old,0,current,0,a.checksum());equalBytes(old,a.checksum()+4,current,a.checksum()+4,a.directory()-(a.checksum()+4));equalBytes(old,a.directory()+8,current,a.directory()+8,end-(a.directory()+8));
    }
    private static byte[] peDigest(Bytes in,Pe pe,String algorithm){
        MessageDigest digest=digest(algorithm);feed(digest,in,0,pe.checksum());feed(digest,in,pe.checksum()+4,pe.directory()-(pe.checksum()+4));feed(digest,in,pe.directory()+8,pe.headers()-(pe.directory()+8));long end=pe.headers();
        for(Span section:pe.sections()){feed(digest,in,section.start(),section.bytes());end=section.end();}
        feed(digest,in,end,pe.certificate().start()-end);return digest.digest();
    }
    private static Map<String,Object> readPe(Bytes in,Pe pe){
        checkSignExtent(in,pe.certificate());require(pe.certificate().start()%8==0&&pe.certificate().bytes()%8==0,"PE certificate table alignment differs");List<Object> records=new ArrayList<>();Set<String> signers=new LinkedHashSet<>();long pos=pe.certificate().start();
        while(pos<pe.certificate().end()){
            in.step();long length=in.u32(pos);require(length>=8&&length<=pe.certificate().end()-pos&&in.u16(pos+6)==2&&Set.of(0x100,0x200).contains(in.u16(pos+4)),"Invalid actual WIN_CERTIFICATE PKCS#7 record");Cms cms=cms(in,pos+8,pos+length);same(SPC_INDIRECT,cms.contentType(),"Authenticode content type is not the PE image indirect-data form");
            Der indirect=encapsulatedSequence(in,cms);List<Der> indirectParts=children(in,indirect);require(indirectParts.size()==2&&indirectParts.get(0).tag()==0x30,"Malformed Authenticode indirect PE content");List<Der> attribute=children(in,indirectParts.get(0));require(!attribute.isEmpty()&&SPC_PE_IMAGE.equals(oid(in,attribute.get(0))),"Authenticode indirect data is not PE image data");
            List<Der> info=children(in,indirectParts.get(1));require(info.size()==2&&info.get(1).tag()==0x04,"Malformed Authenticode image digest");String algorithm=algorithm(in,info.get(0));byte[] expected=bytes(in,info.get(1).value(),info.get(1).bytes()),actual=peDigest(in,pe,algorithm);require(MessageDigest.isEqual(expected,actual),"Authenticode embedded image digest differs from actual signed PE bytes");
            for(Signer signer:cms.signers())signers.add(signer.certificateSha256());records.add(Json.obj("certificate_record_offset",num(pos),"certificate_record_bytes",num(length),"pkcs7_sha256",hash(in,pos+8,length-8,"SHA-256"),"image_digest_algorithm",algorithm,"embedded_image_digest",hex(expected),"computed_image_digest",hex(actual),"certificates",certificateFacts(cms),"signers",signerFacts(cms)));
            long next=round(pos+length,8);require(next<=pe.certificate().end(),"PE certificate record padding outside table");zeros(in,pos+length,next);pos=next;
        }
        require(!records.isEmpty()&&!signers.isEmpty(),"Actual PE Authenticode signer identity unavailable");return Json.obj("format","PE_AUTHENTICODE","signature_file_offset",num(pe.certificate().start()),"signature_bytes",num(pe.certificate().bytes()),"certificate_records",records,"signer_certificate_sha256",List.copyOf(signers),"structural_image_digest_verified",true,"os_trust","NOT_OBSERVED");
    }

    private static Mach mach(Bytes in){
        long count=in.u32(16),end=32+in.u32(20),at=32;List<Command> commands=new ArrayList<>();Span signature=new Span(0,0);boolean found=false;
        for(long i=0;i<count;i++){in.step();long type=in.u32(at),size=in.u32(at+4);in.range(at,size);require(size>=8&&size<=end-at,"Mach-O signature command extent differs");
            if(type==0x1d){require(!found&&size==16,"Duplicate or malformed Mach-O code signature command");found=true;signature=new Span(in.u32(at+8),in.u32(at+12));if(signature.bytes()>0)checkSignExtent(in,signature);}
            else commands.add(new Command(type,at,size,type==0x19&&"__LINKEDIT".equals(in.fixed(at+8,16))));at+=size;}
        require(at==end,"Mach-O command population differs");return new Mach(end,List.copyOf(commands),signature);
    }
    private static void preserveMach(Bytes old,Mach a,Bytes current,Mach b){
        checkSignExtent(current,b.signature());same(a.commands().size(),b.commands().size(),"Signing changed non-signature Mach-O load command population");equalBytes(old,0,current,0,16);equalBytes(old,24,current,24,8);
        for(int i=0;i<a.commands().size();i++){Command p=a.commands().get(i),q=b.commands().get(i);same(p.type(),q.type(),"Signature operation changed Mach-O load command kind/order");same(p.size(),q.size(),"Signature operation changed Mach-O load command extent");same(p.linkedit(),q.linkedit(),"Signature operation changed Mach-O LINKEDIT identity");
            if(!p.linkedit())equalBytes(old,p.start(),current,q.start(),p.size());else{equalBytes(old,p.start(),current,q.start(),32);equalBytes(old,p.start()+40,current,q.start()+40,8);equalBytes(old,p.start()+56,current,q.start()+56,p.size()-56);}}
        long start=Math.max(a.commandsEnd(),b.commandsEnd()),oldPayload=a.payloadEnd(old.bytes.length);require(start<=oldPayload,"Signature load command growth overwrote actual source payload");
        if(a.commandsEnd()<start)zeros(old,a.commandsEnd(),start);if(b.commandsEnd()<start)zeros(current,b.commandsEnd(),start);
        noOriginalOverlayReplaced(old,oldPayload,current,b.payloadEnd(current.bytes.length));equalBytes(old,start,current,start,oldPayload-start);
        same(protectedSignatureSlots(old,a.signature()),protectedSignatureSlots(current,b.signature()),"Signing modified entitlements or launch/library constraints outside the selected policy");
    }
    private static long be32(Bytes in,long offset){return (long)in.u8(offset)<<24|(long)in.u8(offset+1)<<16|(long)in.u8(offset+2)<<8|in.u8(offset+3);}
    private static long be64(Bytes in,long offset){long high=be32(in,offset),low=be32(in,offset+4);require(high<=0x7fff_ffffL,"Mach-O CodeDirectory extent exceeds host range");return high<<32|low;}
    private static Map<Long,Blob> embeddedBlobs(Bytes in,Span signature){
        checkSignExtent(in,signature);long start=signature.start(),length=be32(in,start+4),count=be32(in,start+8);require(start%16==0&&be32(in,start)==SUPERBLOB&&length>=12&&length<=signature.bytes()&&count<=(length-12)/8,"Invalid actual Mach-O signature superblob");
        Sites occupied=new Sites();occupied.add(start,12+count*8);Map<Long,Blob> blobs=new LinkedHashMap<>();
        for(long i=0;i<count;i++){in.step();long type=be32(in,start+12+i*8),offset=be32(in,start+16+i*8);require(offset<=length-8,"Mach-O signature blob offset exceeds superblob");long at=start+offset,magic=be32(in,at),size=be32(in,at+4);require(size>=8&&size<=length-offset,"Mach-O signature blob extent differs");occupied.add(at,size);require(blobs.putIfAbsent(type,new Blob(type,magic,new Span(at,size)))==null,"Duplicate Mach-O signature slot");}
        zeros(in,start+length,signature.end());return blobs;
    }
    private static Map<Long,String> protectedSignatureSlots(Bytes in,Span signature){Map<Long,String> result=new LinkedHashMap<>();if(signature.bytes()>0)for(Blob blob:embeddedBlobs(in,signature).values())if(Set.of(5L,7L,8L,9L,10L,11L).contains(blob.type()))result.put(blob.type(),hash(in,blob.range().start(),blob.range().bytes(),"SHA-256"));return result;}
    private static Map<String,Object> readMach(Bytes in,Mach mach){
        Span signature=mach.signature();long start=signature.start();Map<Long,Blob> blobs=embeddedBlobs(in,signature);Blob primary=blobs.get(0L);require(primary!=null&&primary.magic()==CODE_DIRECTORY,"Mach-O primary CodeDirectory unavailable");List<Object> directories=new ArrayList<>(),facts=new ArrayList<>();List<String> cdhashes=new ArrayList<>();Map<String,Object> primaryCd=codeDirectory(in,primary,blobs,signature.start());boolean adhoc=Boolean.TRUE.equals(primaryCd.get("ad_hoc")),modern=false;
        for(Blob blob:blobs.values()){
            facts.add(Json.obj("slot",num(blob.type()),"magic",num(blob.magic()),"file_offset",num(blob.range().start()),"bytes",num(blob.range().bytes()),"sha256",hash(in,blob.range().start(),blob.range().bytes(),"SHA-256")));
            if(blob.type()==0||blob.type()>=0x1000&&blob.type()<0x1005){require(blob.magic()==CODE_DIRECTORY,"Mach-O CodeDirectory slot has another blob kind");Map<String,Object> cd=blob.type()==0?primaryCd:codeDirectory(in,blob,blobs,signature.start());directories.add(cd);cdhashes.add(Json.text(cd.get("cdhash")));same(adhoc,Boolean.TRUE.equals(cd.get("ad_hoc")),"Mach-O alternate CodeDirectory signing mode differs");modern|=Set.of("2","4").contains(cd.get("hash_type"));}
        }
        require(modern,"Selected Mach-O signing profile lacks a verified modern CodeDirectory digest");Blob wrapper=blobs.get(0x10000L);List<Object> certs=List.of(),cmsSigners=List.of();List<String> certHashes=List.of();
        if(wrapper!=null){require(wrapper.magic()==CMS_WRAPPER,"Mach-O CMS slot has another blob kind");if(wrapper.range().bytes()>8){require(!adhoc,"Ad-hoc CodeDirectory carries a certificate signature");Cms cms=cms(in,wrapper.range().start()+8,wrapper.range().end());same(DATA,cms.contentType(),"Mach-O CMS content type differs");
                if(cms.content()!=null){require(cms.octetContent(),"Mach-O CMS encapsulated CodeDirectory form differs");require(MessageDigest.isEqual(bytes(in,cms.content().value(),cms.content().bytes()),bytes(in,primary.range().start(),primary.range().bytes())),"Mach-O CMS encapsulated CodeDirectory differs");}
                for(Signer signer:cms.signers()){require(signer.messageDigest()!=null&&MessageDigest.isEqual(signer.messageDigest(),hashBytes(in,primary.range().start(),primary.range().bytes(),signer.digest())),"Mach-O CMS signed digest differs from actual primary CodeDirectory");}
                certs=certificateFacts(cms);cmsSigners=signerFacts(cms);certHashes=cms.signers().stream().map(Signer::certificateSha256).distinct().toList();}}
        require(adhoc?certHashes.isEmpty():!certHashes.isEmpty(),"Mach-O signature mode and actual certificate signer differ");return Json.obj("format","MACH_CODE_SIGNATURE","signature_file_offset",num(start),"signature_bytes",num(signature.bytes()),"blobs",facts,"code_directories",directories,"code_directory_hashes",cdhashes,"ad_hoc",adhoc,"certificates",certs,"signers",cmsSigners,"signer_certificate_sha256",certHashes,"structural_image_digest_verified",true,"os_trust","NOT_OBSERVED");
    }
    private static Map<String,Object> codeDirectory(Bytes in,Blob blob,Map<Long,Blob> blobs,long expectedLimit){
        long start=blob.range().start(),length=blob.range().bytes();require(length>=44,"Truncated Mach-O CodeDirectory");long version=be32(in,start+8),flags=be32(in,start+12),hashOffset=be32(in,start+16),identOffset=be32(in,start+20),special=be32(in,start+24),slots=be32(in,start+28),limit=be32(in,start+32);int hashSize=in.u8(start+36),type=in.u8(start+37),pageExponent=in.u8(start+39);require(be32(in,start+40)==0,"Mach-O CodeDirectory spare field is nonzero");
        require(version>=0x20000&&version<=0x20600,"Unsupported Mach-O CodeDirectory version");int header=version>=0x20600?108:version>=0x20500?96:version>=0x20400?88:version>=0x20300?64:version>=0x20200?52:version>=0x20100?48:44;require(length>=header,"Truncated versioned Mach-O CodeDirectory");
        if(version>=0x20100)require(be32(in,start+44)==0,"Selected contiguous Mach-O code signing profile does not admit scattered page hashes");long teamOffset=version>=0x20200?be32(in,start+48):0;
        if(version>=0x20300){require(be32(in,start+52)==0,"Mach-O CodeDirectory reserved field differs");long limit64=be64(in,start+56);if(limit==0)limit=limit64;else require(limit64==0||limit64==limit,"Mach-O CodeDirectory 32/64-bit limits differ");}
        long execFlags=version>=0x20400?be64(in,start+80):0;require((execFlags&~1L)==0,"Selected Mach-O signing profile does not authorize unsigned executable pages, debugger or JIT execution flags");
        if(version>=0x20500)require(be32(in,start+92)==0,"Selected Mach-O signing profile does not admit pre-encrypt CodeDirectory hashes");if(version>=0x20600)require(be32(in,start+96)==0&&be32(in,start+100)==0&&be32(in,start+104)==0,"Selected Mach-O signing profile does not admit CodeDirectory linkage payloads");
        String algorithm=switch(type){case 1->"SHA-1";case 2,3->"SHA-256";case 4->"SHA-384";default->throw unsupported("Unadopted Mach-O CodeDirectory digest type");};int exactHashSize=switch(type){case 1,3->20;case 2->32;case 4->48;default->0;};require(hashSize==exactHashSize&&limit==expectedLimit&&limit>0&&pageExponent<=30,"Mach-O CodeDirectory hash/extent geometry differs");
        long specialBytes=mul(special,hashSize),slotBytes=mul(slots,hashSize);require(hashOffset>=specialBytes+header&&hashOffset<=length&&slotBytes<=length-hashOffset,"Mach-O CodeDirectory hash table exceeds blob");long firstHash=hashOffset-specialBytes;require(identOffset>=header&&identOffset<firstHash&&(teamOffset==0||teamOffset>=header&&teamOffset<firstHash),"Mach-O CodeDirectory string offset differs");String identifier=in.string(start+identOffset,start+firstHash),team=teamOffset==0?null:in.string(start+teamOffset,start+firstHash);require(!identifier.isEmpty(),"Mach-O CodeDirectory identifier unavailable");
        long page=pageExponent==0?limit:1L<<pageExponent;require(slots==1+(limit-1)/page,"Mach-O CodeDirectory page hash count differs from actual file range");
        for(long i=0;i<slots;i++){in.step();long file=mul(i,page),extent=Math.min(page,limit-file);verifyHash(in,start+hashOffset+i*hashSize,hashSize,hashBytes(in,file,extent,algorithm),"Mach-O CodeDirectory page hash differs from actual image bytes");}
        for(long i=1;i<=special;i++){in.step();long at=start+hashOffset-i*hashSize;Blob selected=blobs.get(i);if(selected==null){zeros(in,at,at+hashSize);}else{long magic= i==2?0xfade0c01L:i==5?0xfade7171L:i==7?0xfade7172L:i>=8&&i<=11?0xfade8181L:0;require(magic!=0&&selected.magic()==magic,"Actual Mach-O special slot has another blob kind or requires an admitted external resource sealing identity");verifyHash(in,at,hashSize,hashBytes(in,selected.range().start(),selected.range().bytes(),algorithm),"Mach-O CodeDirectory special-slot hash differs from actual embedded blob");}}
        for(long slot:new long[]{2,5,7,8,9,10,11})if(blobs.containsKey(slot))require(slot<=special,"Actual embedded Mach-O special slot is absent from CodeDirectory hash coverage");
        byte[] full=hashBytes(in,start,length,algorithm);return Json.obj("slot",num(blob.type()),"version",num(version),"flags",num(flags),"exec_segment_flags",num(execFlags),"identifier",identifier,"team_id",team,"hash_algorithm",algorithm,"hash_type",Integer.toString(type),"hash_bytes",Integer.toString(hashSize),"code_limit",num(limit),"page_bytes",num(page),"page_slots",num(slots),"special_slots",num(special),"ad_hoc",(flags&2)!=0,"code_directory_sha256",hash(in,start,length,"SHA-256"),"code_directory_digest",hex(full),"cdhash",hex(Arrays.copyOf(full,20)));
    }
    private static void verifyHash(Bytes in,long offset,int size,byte[] actual,String reason){require(MessageDigest.isEqual(bytes(in,offset,size),Arrays.copyOf(actual,size)),reason);}

    private static MessageDigest digest(String algorithm){try{return MessageDigest.getInstance(algorithm);}catch(NoSuchAlgorithmException failure){throw unsupported("Actual signature digest algorithm unavailable");}}
    private static void feed(MessageDigest digest,Bytes in,long start,long size){in.range(start,size);for(long done=0;done<size;){in.step();int chunk=integer(Math.min(65536,size-done));digest.update(in.bytes,integer(start+done),chunk);done+=chunk;}}
    private static byte[] hashBytes(Bytes in,long start,long size,String algorithm){MessageDigest d=digest(algorithm);feed(d,in,start,size);return d.digest();}
    private static String hash(Bytes in,long start,long size,String algorithm){return hex(hashBytes(in,start,size,algorithm));}
    private static String hex(byte[] bytes){return HexFormat.of().formatHex(bytes);}
    private static byte[] bytes(Bytes in,long start,long size){in.range(start,size);in.step();return Arrays.copyOfRange(in.bytes,integer(start),integer(start+size));}
    private static Der der(Bytes in,long start,long bound){
        in.step();require(start>=0&&bound<=in.bytes.length&&bound-start>=2,"Truncated actual signature DER node");int tag=in.u8(start),lead=in.u8(start+1);require((tag&31)!=31,"Unadopted high-tag-number signature DER");long value=start+2,length=lead;
        if((lead&128)!=0){int count=lead&127;require(count>=1&&count<=4&&count<=bound-value&&in.u8(value)!=0,"Invalid actual signature DER length");length=0;for(int i=0;i<count;i++)length=length<<8|in.u8(value++);require(length>=128,"Noncanonical actual signature DER length");}
        require(length<=bound-value,"Actual signature DER node exceeds enclosing extent");return new Der(tag,start,value,value+length);
    }
    private static List<Der> children(Bytes in,Der node){require((node.tag()&32)!=0,"Actual signature DER node is not constructed");List<Der> result=new ArrayList<>();for(long at=node.value();at<node.end();){Der child=der(in,at,node.end());result.add(child);at=child.end();}return List.copyOf(result);}
    private static Der only(Bytes in,Der node){List<Der> items=children(in,node);require(items.size()==1,"Actual signature DER wrapper has multiple records");return items.get(0);}
    private static String oid(Bytes in,Der node){require(node.tag()==0x06&&node.bytes()>0&&node.bytes()<=64,"Actual signature DER object identifier differs");return hex(bytes(in,node.value(),node.bytes()));}
    private static String algorithm(Bytes in,Der node){require(node.tag()==0x30,"Actual signature digest algorithm identifier differs");List<Der> values=children(in,node);require(values.size()==1||values.size()==2&&values.get(1).tag()==5&&values.get(1).bytes()==0,"Actual signature digest algorithm parameters differ");return switch(oid(in,values.get(0))){case "2b0e03021a"->"SHA-1";case "608648016503040201"->"SHA-256";case "608648016503040202"->"SHA-384";case "608648016503040203"->"SHA-512";default->throw unsupported("Unadopted signature digest algorithm");};}
    private static BigInteger integerValue(Bytes in,Der node){require(node.tag()==2&&node.bytes()>0&&node.bytes()<=1024,"Actual signature DER integer differs");return new BigInteger(bytes(in,node.value(),node.bytes()));}
    private static Cms cms(Bytes in,long start,long end){
        Der outer=der(in,start,end);require(outer.tag()==0x30,"Actual CMS ContentInfo is not a sequence");zeros(in,outer.end(),end);List<Der> outerParts=children(in,outer);require(outerParts.size()==2&&SIGNED_DATA.equals(oid(in,outerParts.get(0)))&&outerParts.get(1).tag()==0xa0,"Actual signature CMS SignedData missing");
        Der signed=only(in,outerParts.get(1));require(signed.tag()==0x30,"Actual CMS SignedData sequence differs");List<Der> parts=children(in,signed);require(parts.size()>=4&&parts.get(0).tag()==2&&parts.get(1).tag()==0x31&&parts.get(2).tag()==0x30,"Actual CMS SignedData fields differ");
        Set<String> algorithms=new HashSet<>();for(Der alg:children(in,parts.get(1)))require(algorithms.add(algorithm(in,alg)),"Repeated actual CMS digest algorithm");List<Der> encapsulated=children(in,parts.get(2));require(encapsulated.size()==1||encapsulated.size()==2&&encapsulated.get(1).tag()==0xa0,"Actual CMS encapsulated content fields differ");String contentType=oid(in,encapsulated.get(0));Der content=encapsulated.size()==2?only(in,encapsulated.get(1)):null;boolean octets=content!=null&&content.tag()==4;
        int index=3;List<Certificate> certificates=new ArrayList<>();if(parts.get(index).tag()==0xa0){for(Der encoded:children(in,parts.get(index++)))certificates.add(certificate(in,encoded));}if(index<parts.size()&&parts.get(index).tag()==0xa1)index++;
        require(index==parts.size()-1&&parts.get(index).tag()==0x31&&!certificates.isEmpty(),"Actual embedded CMS signer/certificate population unavailable");List<Signer> signers=new ArrayList<>();for(Der info:children(in,parts.get(index)))signers.add(signer(in,info,certificates,algorithms));require(!signers.isEmpty(),"Actual CMS signature has no signer");return new Cms(contentType,content,octets,List.copyOf(certificates),List.copyOf(signers));
    }
    private static Der encapsulatedSequence(Bytes in,Cms cms){require(cms.content()!=null,"Actual embedded signature content unavailable");Der result=cms.content();if(cms.octetContent()){result=der(in,result.value(),result.end());require(result.end()==cms.content().end(),"Actual CMS encapsulated indirect-data extent differs");}require(result.tag()==0x30,"Actual embedded image indirect-data sequence differs");return result;}
    private static Certificate certificate(Bytes in,Der encoded){
        require(encoded.tag()==0x30,"Unadopted non-X.509 CMS certificate choice");try{byte[] exact=bytes(in,encoded.start(),encoded.extent());X509Certificate cert=(X509Certificate)CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(exact));require(Arrays.equals(exact,cert.getEncoded()),"Actual X.509 certificate encoding extent differs");return new Certificate(encoded,cert,hex(digest("SHA-256").digest(exact)),hex(digest("SHA-1").digest(exact)));}catch(java.security.cert.CertificateException invalid){throw bad("Malformed actual embedded X.509 certificate");}
    }
    private static Signer signer(Bytes in,Der info,List<Certificate> certificates,Set<String> algorithms){
        require(info.tag()==0x30,"Actual CMS SignerInfo sequence differs");List<Der> parts=children(in,info);require(parts.size()>=5&&parts.get(0).tag()==2,"Malformed actual CMS SignerInfo");Der sid=parts.get(1);List<Certificate> matches=new ArrayList<>();
        if(sid.tag()==0x30){List<Der> identity=children(in,sid);require(identity.size()==2&&identity.get(0).tag()==0x30,"Actual CMS issuer/serial identity differs");X500Principal issuer=new X500Principal(bytes(in,identity.get(0).start(),identity.get(0).extent()));BigInteger serial=integerValue(in,identity.get(1));for(Certificate cert:certificates)if(issuer.equals(cert.value().getIssuerX500Principal())&&serial.equals(cert.value().getSerialNumber()))matches.add(cert);}
        else if(sid.tag()==0x80){byte[] wanted=bytes(in,sid.value(),sid.bytes());for(Certificate cert:certificates){byte[] extension=cert.value().getExtensionValue("2.5.29.14");if(extension==null)continue;Bytes own=new Bytes(extension,in.check);Der outer=der(own,0,extension.length),inner=der(own,outer.value(),outer.end());if(outer.tag()==4&&inner.tag()==4&&inner.end()==outer.end()&&MessageDigest.isEqual(wanted,bytes(own,inner.value(),inner.bytes())))matches.add(cert);}}
        else throw unsupported("Unadopted CMS signer identity form");require(matches.size()==1,"Actual CMS signer certificate is absent or ambiguous");Certificate cert=matches.get(0);String algorithm=algorithm(in,parts.get(2));require(algorithms.contains(algorithm),"Actual CMS signer digest absent from SignedData digest set");int index=3;byte[] message=null;
        if(parts.get(index).tag()==0xa0){for(Der attr:children(in,parts.get(index++))){List<Der> fields=children(in,attr);require(fields.size()==2&&fields.get(1).tag()==0x31,"Malformed actual CMS signed attribute");if(MESSAGE_DIGEST.equals(oid(in,fields.get(0)))){require(message==null,"Duplicate CMS signed message digest");Der value=only(in,fields.get(1));require(value.tag()==4,"CMS signed message digest is not an octet string");message=bytes(in,value.value(),value.bytes());}}}
        require(index+1<parts.size()&&parts.get(index++).tag()==0x30&&parts.get(index).tag()==4&&parts.get(index++).bytes()>0,"Actual CMS signature value differs");require(index==parts.size()||index==parts.size()-1&&parts.get(index).tag()==0xa1,"Unexpected CMS SignerInfo trailing fields");return new Signer(algorithm,cert.sha256(),cert.sha1(),message);
    }
    private static List<Object> certificateFacts(Cms cms){List<Object> result=new ArrayList<>();for(Certificate cert:cms.certificates())result.add(Json.obj("sha256",cert.sha256(),"sha1",cert.sha1(),"issuer",cert.value().getIssuerX500Principal().getName(),"serial",cert.value().getSerialNumber().toString(16),"subject",cert.value().getSubjectX500Principal().getName()));return List.copyOf(result);}
    private static List<Object> signerFacts(Cms cms){List<Object> result=new ArrayList<>();for(Signer signer:cms.signers())result.add(Json.obj("certificate_sha256",signer.certificateSha256(),"certificate_sha1",signer.certificateSha1(),"digest_algorithm",signer.digest(),"signed_message_digest",signer.messageDigest()==null?null:hex(signer.messageDigest())));return List.copyOf(result);}
}
