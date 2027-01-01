package aic;

import aic.R8Product.ArtifactKind;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Exact executable mapping, LC_MAIN and loader-owned data addresses in the kernel-stopped image. */
final class R8MacRootImageObservation {
    private final R8MacNative.TargetTask task;
    private final R8MacBootstrapPins.Selection sdk;
    private final R8SymbolJson.Checkpoint check;
    private final long recordLimit;
    private long remainingBytes;
    private final List<R8MacNative.TargetTask.Region> regions=new ArrayList<>();

    private R8MacRootImageObservation(R8MacNative.TargetTask task,R8MacBootstrapPins.Selection sdk,
                                      R8Policy.Grant grant,R8SymbolJson.Checkpoint check){
        this.task=task;this.sdk=sdk;this.check=check;
        recordLimit=grant.profile().cap("record_count");remainingBytes=grant.profile().cap("per_file_bytes");
    }

    static Map<String,Object> observe(R8MacNative.TargetTask task,R8MacBootstrapPins.Selection sdk,R8Policy.Grant grant,
                                      Path path,String fileIdentity,String expectedDigest,R8SymbolJson.Checkpoint check)throws Exception{
        check.check();long size=Files.size(path);
        require(size>=32&&size<=grant.profile().cap("per_file_bytes")&&size<=grant.profile().cap("artifact_bytes")
                &&fileIdentity.equals(R8FileIdentity.identity(path)),"Actual Darwin root executable identity or file extent unavailable");
        byte[] bytes=R8FileIdentity.read(path,size);
        require(bytes.length==size&&expectedDigest.equals(Archive.sha256(bytes))&&fileIdentity.equals(R8FileIdentity.identity(path)),"Actual Darwin root executable bytes differ");
        Map<String,Object> linked=R8NativeImageReader.read(grant.target(),ArtifactKind.EXE,bytes,size,check);
        R8MacRootImageObservation observer=new R8MacRootImageObservation(task,sdk,grant,check);
        Map<String,Object> result=observer.observeBytes(bytes,linked);
        require(fileIdentity.equals(R8FileIdentity.identity(path)),"Actual Darwin root executable identity changed during mapping observation");
        return result;
    }

    private Map<String,Object> observeBytes(byte[] file,Map<String,Object> linked)throws Exception{
        task.verify();
        require(sdk.loaderPath().equals(Json.object(linked.get("loader")).get("dylinker")),"Actual root executable dylinker differs from approved loader");
        int commands=ByteBuffer.wrap(file).order(ByteOrder.LITTLE_ENDIAN).getInt(20);
        require(commands>=8&&commands<=file.length-32,"Actual root Mach-O header command extent differs");
        byte[] header=Arrays.copyOf(file,32+commands),prefixBytes=Arrays.copyOf(header,32);
        long base=0,cursor=0;
        for(long i=0;;i++){
            check.check();require(i<=recordLimit,"Actual Darwin VM populations exceed admitted record count");
            var region=task.nextRegion(cursor,sdk);
            if(region==null)break;
            require(i<recordLimit&&region.address()>=cursor,"Actual Darwin VM enumeration differs");
            regions.add(region);
            if(region.address()>0&&(region.protection()&7)==5&&region.bytes()>=header.length){
                byte[] prefix=read(region.address(),32);
                if(Arrays.equals(prefix,prefixBytes)&&Arrays.equals(header,read(region.address(),header.length))){
                    require(base==0,"Actual stopped Darwin executable header maps more than once");base=region.address();
                }
            }
            cursor=Math.addExact(region.address(),region.bytes());
        }
        require(base>0,"Actual root executable Mach-O header not present in guarded target mappings");
        List<Object> linkedRegions=Json.array(linked.get("regions"));
        List<Map<String,Object>> textRegions=linkedRegions.stream().map(Json::object).filter(row->"__TEXT".equals(row.get("id"))).toList();
        require(textRegions.size()==1,"Actual root linked text region differs");
        Map<String,Object> text=textRegions.get(0);
        long preferred=number(text.get("address")),entry=number(linked.get("entry")),slide=Math.subtractExact(base,preferred);
        long actualEntry=Math.addExact(entry,slide),entryOffset=Math.subtractExact(entry,preferred);
        int entryBytes=Math.toIntExact(Math.min(16,number(text.get("file_bytes"))-entryOffset));
        require(entryBytes>0&&entryOffset>=0&&entryOffset<=file.length-entryBytes,"Actual root entry bytes unavailable");
        var entryRegion=region(actualEntry,entryBytes,5,2);
        byte[] code=read(actualEntry,entryBytes);
        require(Arrays.equals(code,Arrays.copyOfRange(file,Math.toIntExact(entryOffset),Math.toIntExact(entryOffset+entryBytes))),"Actual mapped LC_MAIN machine bytes differ from root executable");

        List<Map<String,Object>> tlv=new ArrayList<>();
        for(Object value:Json.array(linked.get("tls"))){
            check.check();Map<String,Object> row=Json.object(value);long address=Math.addExact(number(row.get("address")),slide),bytes=number(row.get("bytes"));
            Map<String,Object> observed=new LinkedHashMap<>(Json.obj("section",row.get("section"),"kind",row.get("kind"),"actual_address",Long.toString(address),"bytes",row.get("bytes")));
            if(bytes>0){var mapping=region(address,bytes,1,4);observed.put("actual_protection",Integer.toString(mapping.protection()));}
            if(row.get("descriptors")!=null){
                List<Map<String,Object>> descriptors=new ArrayList<>();
                for(Object item:Json.array(row.get("descriptors"))){
                    check.check();Map<String,Object> descriptor=Json.object(item);long at=Math.addExact(number(descriptor.get("address")),slide);
                    region(at,24,1,4);byte[] raw=read(at,24);ByteBuffer data=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
                    require(data.getLong(8)==number(descriptor.get("initial_key"))&&data.getLong(16)==number(descriptor.get("template_offset")),"Actual initial Darwin TLV key or template coordinate differs");
                    long template=Math.addExact(number(descriptor.get("template_address")),slide);region(template,1,1,4);
                    descriptors.add(Json.obj("actual_descriptor_address",Long.toString(at),"actual_thunk_word",Long.toUnsignedString(data.getLong(0)),"actual_key_word",Long.toUnsignedString(data.getLong(8)),
                            "actual_template_offset",Long.toUnsignedString(data.getLong(16)),"actual_template_address",Long.toString(template),"raw_sha256",Archive.sha256(raw)));
                }
                observed.put("descriptors",List.copyOf(descriptors));
            }
            tlv.add(Map.copyOf(observed));
        }
        List<Map<String,Object>> initializers=new ArrayList<>();
        for(var section:Json.object(linked.get("loader")).entrySet()){
            if(!(section.getValue() instanceof Map<?,?>))continue;
            Map<String,Object> row=Json.object(section.getValue());
            if(!row.containsKey("pointers")&&!row.containsKey("initializer_offsets_resolved"))continue;
            check.check();long address=Math.addExact(number(row.get("address")),slide),bytes=number(row.get("bytes"));
            if(bytes>0){region(address,bytes,1,0);}
            initializers.add(Json.obj("section",section.getKey(),"actual_address",Long.toString(address),"bytes",Long.toString(bytes),
                    "linked_pointer_population",row.get("pointers"),"linked_resolved_offsets",row.get("initializer_offsets_resolved")));
        }
        require(Arrays.equals(header,read(base,header.length))&&entryRegion.equals(task.nextRegion(entryRegion.address(),sdk))&&Arrays.equals(code,read(actualEntry,entryBytes)),"Actual root Mach-O mapping changed during guarded observation");
        task.verify();check.check();
        return Json.obj("actual_image_base",Long.toString(base),"linked_image_base",Long.toString(preferred),"slide",Long.toString(slide),"actual_root_dylinker",sdk.loaderPath(),
                "actual_header_and_load_commands_sha256",Archive.sha256(header),"actual_entry_address",Long.toString(actualEntry),
                "actual_entry_bytes",HexFormat.of().formatHex(code),"actual_entry_mapping_protection",Integer.toString(entryRegion.protection()),
                "actual_entry_mapping_maximum",Integer.toString(entryRegion.maximum()),"actual_initial_tlv",List.copyOf(tlv),"actual_loader_section_addresses",List.copyOf(initializers),
                "loader_completion_observed",false,"pre_initializer_barrier_proved",false);
    }

    private byte[] read(long address,int bytes)throws Exception{
        check.check();require(bytes>0&&bytes<=remainingBytes,"Actual Darwin mapping readback exceeds admitted extent");remainingBytes-=bytes;
        return task.remoteBytes(address,bytes);
    }
    private R8MacNative.TargetTask.Region region(long address,long bytes,int required,int denied){
        for(var region:regions)if(region.includes(address,bytes)&&(region.protection()&required)==required&&(region.protection()&denied)==0)return region;
        throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin root region protection or extent differs");
    }
    private static long number(Object value){return R8Budget.unsigned(value);}
    private static void require(boolean valid,String why){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",why);}
}
