package aic;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/** Establish the kernel's initial dyld entry before releasing the exact post-exec
 * suspended child. Neither an empty dyld image array nor the stopped process flag
 * proves that boundary by itself. No instruction, breakpoint or thread state is written. */
final class R8MacLoaderEntryGate {
    private static final int MACH64=0xfeedfacf,FAT32=0xcafebabe,FAT64=0xcafebabf;
    private static final int X64=0x01000007,ARM64=0x0100000c,MH_DYLINKER=7;
    private static final int LC_SEGMENT_64=0x19,LC_UNIXTHREAD=5,LC_UUID=0x1b;
    private static final int READ_EXECUTE=5;

    private record Slice(int offset,int bytes,int cpu,int subtype){ }
    private record Segment(long base,long fileBytes){ }
    private record Loader(Slice slice,byte[] header,String uuid,long entry,Segment text){ }

    private R8MacLoaderEntryGate(){ }

    static Map<String,Object> observe(R8MacNative.TargetTask task,R8MacBootstrapPins.Selection sdk,R8Policy.Grant grant,
                                      long expectedThread,Map<String,Object> initialDyld,R8SymbolJson.Checkpoint check)throws Exception{
        check.check();task.verify();
        var pinned=sdk.loaderFile();Path path=pinned.path();
        require(Path.of(sdk.loaderPath()).toRealPath().equals(path)&&path.equals(path.toRealPath()),"Actual installed Darwin loader path differs");
        grant.requireRoot(R8Policy.RootAccess.READ_ONLY,path,true);
        long limit=grant.profile().cap("per_file_bytes"),records=grant.profile().cap("record_count");
        require(pinned.sizeBytes()>=32&&pinned.sizeBytes()<=limit&&pinned.sizeBytes()<=Integer.MAX_VALUE-8L,"Actual pinned Darwin loader exceeds admitted extent");
        String identity=R8FileIdentity.identity(path);byte[] file=R8FileIdentity.read(path,pinned.sizeBytes());
        require(file.length==pinned.sizeBytes()&&pinned.sha256().equals(Archive.sha256(file))&&identity.equals(R8FileIdentity.identity(path)),"Actual installed Darwin loader file or digest differs");
        var before=task.primaryThreadState(sdk,grant.target());
        require(before.id()==expectedThread&&!Boolean.TRUE.equals(initialDyld.get("libsystem_initialized")),"Actual post-exec stopped primary thread or initial dyld state differs");
        int cpu=grant.target()==R8Product.Target.T_MX?X64:ARM64;
        Loader selected=null;long actualBase=0;
        for(Slice slice:slices(file,records)){
            check.check();if(slice.cpu()!=cpu)continue;
            Loader candidate=parse(file,slice,records);
            long delta=Math.subtractExact(candidate.entry(),candidate.text().base());
            if(before.pc()<=delta)continue;long at=before.pc()-delta;
            var mapping=task.nextRegion(at,sdk);
            if(mapping==null||!mapping.includes(at,candidate.header().length)||(mapping.protection()&7)!=READ_EXECUTE)continue;
            if(!Arrays.equals(candidate.header(),task.remoteBytes(at,candidate.header().length)))continue;
            require(selected==null,"More than one pinned dyld slice matches actual loader entry");selected=candidate;actualBase=at;
        }
        require(selected!=null,"Actual stopped primary PC does not identify an executable pinned dyld LC_UNIXTHREAD entry");
        // The kernel reports the backing vnode of the actual mappings as well as their bytes.
        String headerPath=task.mappedFile(actualBase),pcPath=task.mappedFile(before.pc());
        require(Path.of(headerPath).toRealPath().equals(path)&&Path.of(pcPath).toRealPath().equals(path),"Actual stopped dyld mapping is not the pinned loader file");
        long extent=selected.text().fileBytes();require(extent<=limit&&extent<=selected.slice().bytes(),"Actual dyld executable extent exceeds admitted readback");
        long checked=0,regionCount=0;
        while(checked<extent){
            check.check();long address=Math.addExact(actualBase,checked);var region=task.nextRegion(address,sdk);
            require(++regionCount<=records&&region!=null&&region.includes(address,1)&&(region.protection()&7)==READ_EXECUTE,"Actual pinned dyld executable mapping is missing or writable");
            require(Path.of(task.mappedFile(address)).toRealPath().equals(path),"Actual dyld executable mapping changed its backing file");
            long inRegion=Math.min(extent-checked,region.bytes()-(address-region.address()));
            for(long done=0;done<inRegion;){
                check.check();int n=Math.toIntExact(Math.min(65536L,inRegion-done));int from=Math.toIntExact(selected.slice().offset()+checked+done);
                byte[] bytes=task.remoteBytes(Math.addExact(address,done),n);
                require(Arrays.equals(bytes,Arrays.copyOfRange(file,from,from+n)),"Actual mapped dyld executable bytes differ from pinned loader");done+=n;
            }
            checked+=inRegion;
        }
        var after=task.primaryThreadState(sdk,grant.target());task.verify();check.check();
        require(before.equals(after)&&identity.equals(R8FileIdentity.identity(path))&&headerPath.equals(task.mappedFile(actualBase))&&pcPath.equals(task.mappedFile(before.pc())),"Actual dyld loader entry custody changed during observation");
        return Json.obj("kind","ACTUAL_DARWIN_INITIAL_LOADER_ENTRY_BARRIER","target_id",grant.target().id,"actual_native_loader_path",sdk.loaderPath(),
                "actual_pinned_loader_file",path.toString(),"actual_loader_file_identity",identity,"actual_loader_file_sha256",pinned.sha256(),
                "actual_loader_slice_offset",Integer.toString(selected.slice().offset()),"actual_loader_slice_bytes",Integer.toString(selected.slice().bytes()),
                "actual_loader_cpu",Integer.toUnsignedString(selected.slice().cpu()),"actual_loader_subtype",Integer.toUnsignedString(selected.slice().subtype()),
                "actual_loader_image_uuid",selected.uuid(),"actual_loader_image_base",Long.toString(actualBase),"linked_loader_image_base",Long.toString(selected.text().base()),
                "actual_loader_slide",Long.toString(Math.subtractExact(actualBase,selected.text().base())),"actual_loader_header_sha256",Archive.sha256(selected.header()),
                "actual_loader_executable_bytes_verified",Long.toString(checked),"actual_loader_header_vnode_path",headerPath,"actual_loader_pc_vnode_path",pcPath,
                "linked_lc_unixthread_entry",Long.toString(selected.entry()),"actual_primary_thread_id",Long.toUnsignedString(before.id()),
                "actual_primary_pc",Long.toString(before.pc()),"actual_primary_sp",Long.toString(before.sp()),"actual_thread_state_flavor",Integer.toString(before.flavor()),
                "actual_thread_state_count",Integer.toString(before.count()),"actual_thread_state_sha256",before.rawSha256(),"actual_thread_state_bytes",before.rawState(),
                "actual_thread_state_stable",true,"actual_pc_matches_kernel_loader_entry",true,"pre_initializer_barrier_proved",true,"loader_completion_observed",false);
    }

    private static List<Slice> slices(byte[] bytes,long records){
        ByteBuffer big=ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN),little=ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        if(little.getInt(0)==MACH64)return List.of(new Slice(0,bytes.length,little.getInt(4),little.getInt(8)));
        int magic=big.getInt(0);require(magic==FAT32||magic==FAT64,"Actual pinned Darwin loader has no supported Mach-O envelope");
        int count=big.getInt(4),stride=magic==FAT32?20:32;
        require(count>0&&count<=records&&count<=(bytes.length-8)/stride,"Actual Darwin loader universal slice table differs");
        long tableEnd=8L+(long)count*stride;List<Slice> result=new ArrayList<>();
        for(int i=0;i<count;i++){
            int at=8+i*stride,cpu=big.getInt(at),subtype=big.getInt(at+4);
            long offset=magic==FAT32?Integer.toUnsignedLong(big.getInt(at+8)):big.getLong(at+8),size=magic==FAT32?Integer.toUnsignedLong(big.getInt(at+12)):big.getLong(at+16);
            int alignment=big.getInt(at+(magic==FAT32?16:24));
            require((magic!=FAT64||big.getInt(at+28)==0)&&alignment>=0&&alignment<=31&&offset>=tableEnd&&size>=32&&offset<=bytes.length-size&&offset%(1L<<alignment)==0,"Actual Darwin universal loader slice extent or alignment differs");
            for(Slice old:result)require(offset>=old.offset()+(long)old.bytes()||offset+size<=old.offset(),"Actual Darwin universal loader slices overlap");
            result.add(new Slice(Math.toIntExact(offset),Math.toIntExact(size),cpu,subtype));
        }
        return List.copyOf(result);
    }

    private static Loader parse(byte[] bytes,Slice slice,long recordLimit){
        ByteBuffer in=ByteBuffer.wrap(bytes,slice.offset(),slice.bytes()).slice().order(ByteOrder.LITTLE_ENDIAN);
        int cpu=in.getInt(4),subtype=in.getInt(8),commands=in.getInt(16),commandBytes=in.getInt(20);
        int baseSubtype=subtype&0x00ffffff;
        require(in.getInt(0)==MACH64&&cpu==slice.cpu()&&subtype==slice.subtype()&&in.getInt(12)==MH_DYLINKER&&in.getInt(28)==0
                &&(cpu==X64&&(baseSubtype==3||baseSubtype==8)||cpu==ARM64&&baseSubtype<=2)
                &&commands>0&&commands<=recordLimit&&commandBytes>=8&&commandBytes<=slice.bytes()-32&&commands<=commandBytes/8,"Actual pinned dyld Mach-O CPU, architecture subtype or command geometry differs");
        int end=32+commandBytes,at=32;Segment text=null;long entry=0;String uuid=null;
        for(int i=0;i<commands;i++){
            require(at<=end-8,"Actual dyld load command truncated");int cmd=in.getInt(at),size=in.getInt(at+4);
            require(size>=8&&(size&7)==0&&size<=end-at,"Actual dyld load command extent differs");
            if(cmd==LC_SEGMENT_64){
                require(size>=72,"Actual dyld segment command truncated");
                byte[] name=new byte[16];in.get(at+8,name);byte[] wanted=Arrays.copyOf(new byte[]{'_', '_', 'T', 'E', 'X', 'T'},16);
                if(Arrays.equals(name,wanted)){
                    long base=in.getLong(at+24),mapped=in.getLong(at+32),fileOffset=in.getLong(at+40),fileBytes=in.getLong(at+48);
                    int prot=in.getInt(at+60);require(text==null&&base>=0&&mapped>=fileBytes&&fileBytes>=end&&fileBytes<=slice.bytes()&&fileOffset==0&&(prot&7)==READ_EXECUTE,"Actual dyld __TEXT geometry differs");
                    text=new Segment(base,fileBytes);
                }
            }else if(cmd==LC_UNIXTHREAD){
                int flavor=cpu==X64?4:6,count=cpu==X64?42:68,pc=cpu==X64?128:256;
                require(entry==0&&size==16+4*count&&in.getInt(at+8)==flavor&&in.getInt(at+12)==count,"Actual dyld initial thread command differs");
                entry=in.getLong(at+16+pc);require(entry>0&&(cpu!=ARM64||(entry&3)==0),"Actual pinned dyld initial PC unavailable");
            }else if(cmd==LC_UUID){
                require(size==24&&uuid==null,"Actual dyld UUID command differs");byte[] raw=new byte[16];in.get(at+8,raw);uuid=HexFormat.of().formatHex(raw);
                require(!uuid.equals("00000000000000000000000000000000"),"Actual pinned dyld UUID absent");
            }
            at+=size;
        }
        require(at==end&&uuid!=null&&text!=null&&entry>text.base()&&entry-text.base()<text.fileBytes(),"Actual pinned dyld has no file-backed initial executable entry");
        return new Loader(slice,Arrays.copyOfRange(bytes,slice.offset(),slice.offset()+end),uuid,entry,text);
    }
    private static void require(boolean condition,String reason){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
