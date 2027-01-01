package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Region;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.function.Function;

/** Linux ELF loader handoff. The target is traced behind the payload gate;
 * glibc answers TLS queries in the actual loaded address space. */
final class R8LinuxStartupEndpoint {
    record Ids(long publication,long resolver,long slot){Ids{require(publication>0&&resolver>0&&slot>0&&publication!=resolver&&publication!=slot&&resolver!=slot,"Actual loader observations lack reserved identities");}}
    private record FileKey(long major,long minor,String inode){
        static FileKey read(Path path)throws IOException{
            var a=Files.readAttributes(path,"unix:dev,ino");long dev=((Number)a.get("dev")).longValue();
            return new FileKey(((dev>>>8)&0xfffL)|((dev>>>32)&0xfffff000L),(dev&0xffL)|((dev>>>12)&0xffffff00L),Long.toUnsignedString(((Number)a.get("ino")).longValue()));
        }
    }
    private record Vma(long start,long end,String mode,long offset,FileKey key,String line){
        boolean covers(long at,long size){return at>=start&&size>=0&&at<=end&&size<=end-at;}
        static Vma read(String line){
            String[] t=line.trim().split("\\s+",6),range=t[0].split("-"),dev=t[3].split(":");
            long lo=Long.parseUnsignedLong(range[0],16),hi=Long.parseUnsignedLong(range[1],16);
            if(lo<0||hi<0||hi<=lo)return null;
            return new Vma(lo,hi,t[1],Long.parseUnsignedLong(t[2],16),new FileKey(Long.parseLong(dev[0],16),Long.parseLong(dev[1],16),t[4]),line);
        }
    }
    private record Segment(long kind,long offset,long address,long fileBytes,long memoryBytes,int flags,long alignment){
        boolean hasFile(long at,long n){return at>=address&&n>=0&&at-address<=fileBytes&&n<=fileBytes-(at-address);}
    }
    private record Symbol(long value,long size,int type,int section){}
    private static final class Image {
        final ContentRef ref;final Path path;final FileKey key;final R8NativeImageReader.Bytes in;final List<Segment> loads=new ArrayList<>();
        final Map<Long,Long> dynamic=new LinkedHashMap<>();final Map<String,Set<Symbol>> symbols=new LinkedHashMap<>();
        final Map<String,Set<Symbol>> dynamicFunctions=new LinkedHashMap<>();
        final Set<Long> barriers=new LinkedHashSet<>();final long entry;final Segment tls,dynamicSegment;final long debugCell;
        Image(ContentRef ref,Path path,byte[] actual,R8Product.Target target,boolean executable,boolean generated,R8SymbolJson.Checkpoint check)throws IOException{
            this.ref=ref;this.path=path;key=FileKey.read(path);require(actual.length==ref.sizeBytes()&&Archive.sha256(actual).equals(ref.sha256()),"Actual loaded ELF source bytes differ");
            in=new R8NativeImageReader.Bytes(actual,check);require(in.u32(0)==0x464c457fL&&in.u8(4)==2&&in.u8(5)==1&&in.u16(18)==switch(target){case T_LX->62;case T_LA->183;case T_LR->243;default->0;},"Actual ELF image architecture differs");
            if(target==R8Product.Target.T_LR){long flags=in.u32(48);require((flags&6)==4&&(flags&~7L)==0,"Actual RV64 ELF image lacks the adopted LP64D ABI flags");}
            entry=in.u64(24);long ph=in.u64(32),count=in.u16(56);require(count>0&&in.u16(54)==56,"Actual ELF program header population differs");
            Segment actualTls=null,actualDynamic=null;long debug=0;
            for(long i=0;i<count;i++){
                check.check();long off=Math.addExact(ph,Math.multiplyExact(i,56));in.range(off,56);
                Segment s=new Segment(in.u32(off),in.u64(off+8),in.u64(off+16),in.u64(off+32),in.u64(off+40),Math.toIntExact(in.u32(off+4)),in.u64(off+48));in.range(s.offset(),s.fileBytes());
                if(s.kind()==1)loads.add(s);else if(s.kind()==2){require(actualDynamic==null,"Repeated actual ELF dynamic segment");actualDynamic=s;}else if(s.kind()==7){require(actualTls==null,"Repeated actual ELF TLS segment");actualTls=s;}
            }
            tls=actualTls;dynamicSegment=Objects.requireNonNull(actualDynamic,"Actual ELF dynamic segment unavailable");
            require(!loads.isEmpty()&&dynamicSegment.fileBytes()%16==0,"Actual ELF dynamic metadata extent differs");
            for(long off=0;off<dynamicSegment.fileBytes();off+=16){long tag=in.bits64(dynamicSegment.offset()+off),value=in.bits64(dynamicSegment.offset()+off+8);if(tag==0)break;if(tag==1)continue;require(dynamic.putIfAbsent(tag,value)==null,"Repeated actual ELF dynamic tag");if(tag==21)debug=dynamicSegment.address()+off+8;}
            debugCell=debug;
            readSymbols();
            if(executable){require(entry>0&&debugCell>0,"Actual ELF program entry or debugger cell missing");barriers.add(entry);}
            if(generated){long init=dynamic.getOrDefault(12L,0L);if(init!=0)barriers.add(init);addCallbacks(25,27,target);addCallbacks(32,33,target);}
            for(long barrier:barriers)instructions(barrier,target);
        }
        private void readSymbols(){
            long sh=in.u64(40),count=in.u16(60);require(sh>0&&count>0&&in.u16(58)==64,"Actual linked ELF symbol sections unavailable");
            in.range(sh,count*64);
            for(long i=0;i<count;i++){
                long h=sh+i*64,kind=in.u32(h+4);if(kind!=2&&kind!=11)continue;
                long off=in.u64(h+24),bytes=in.u64(h+32),str=in.u32(h+40),stride=in.u64(h+56);require(str<count&&stride==24&&bytes%24==0,"Actual ELF symbol table geometry differs");in.range(off,bytes);
                long strings=sh+str*64,stringOff=in.u64(strings+24),stringBytes=in.u64(strings+32);in.range(stringOff,stringBytes);
                for(long at=off;at<off+bytes;at+=24){in.step();long name=in.u32(at);int section=in.u16(at+6),type=in.u8(at+4)&15;if(name==0||section==0||type!=0&&type!=1&&type!=2&&type!=6)continue;require(name<stringBytes,"Actual symbol name outside linked strings");String n=in.string(stringOff+name,stringOff+stringBytes);if(type==0&&!Set.of("aic_consumer_before_call","aic_consumer_after_call","aic_startup_before_private_call","aic_startup_after_private_call").contains(n))continue;Symbol value=new Symbol(in.u64(at+8),in.u64(at+16),type,section);symbols.computeIfAbsent(n,k->new LinkedHashSet<>()).add(value);
                    int binding=in.u8(at+4)>>>4,visibility=in.u8(at+5)&3;
                    if(kind==11&&type==2&&(binding==1||binding==2)&&(visibility==0||visibility==3))dynamicFunctions.computeIfAbsent(n,k->new LinkedHashSet<>()).add(value);
                }
            }
        }
        private void addCallbacks(long addressTag,long extentTag,R8Product.Target target){
            long extent=dynamic.getOrDefault(extentTag,0L);if(extent==0)return;Long array=dynamic.get(addressTag);require(array!=null&&extent%8==0&&extent>0&&extent<=65536,"Actual ELF loader callback population is unbounded");
            long off=file(array,extent);for(long i=0;i<extent;i+=8){long slot=Math.addExact(array,i),raw=in.u64(off+i);Long relocated=relative(slot,target);long actual=relocated!=null?relocated:raw;require(actual>0,"Actual generated pre-entry callback target unresolved");barriers.add(actual);}
        }
        private Long relative(long slot,R8Product.Target target){
            long table=dynamic.getOrDefault(7L,0L),extent=dynamic.getOrDefault(8L,0L);if(extent==0)return null;require(extent%24==0&&dynamic.getOrDefault(9L,0L)==24,"Actual ELF callback relocation record geometry differs");
            long at=file(table,extent);Long value=null;long expected=target==R8Product.Target.T_LX?8:target==R8Product.Target.T_LA?1027:3;
            for(long i=0;i<extent;i+=24){in.step();if(in.u64(at+i)!=slot)continue;long info=in.bits64(at+i+8);require(value==null&&(info>>>32)==0&&(info&0xffffffffL)==expected,"Actual callback relocation requires an unresolved external loader target");value=in.u64(at+i+16);}
            return value;
        }
        private Map<Long,Long> finiRelocations(long array,long bytes,R8Product.Target target){
            Map<Long,Long> result=new LinkedHashMap<>();long expected=switch(target){case T_LX->8;case T_LA->1027;case T_LR->3;default->throw new IllegalArgumentException("Actual Linux ELF target required");};
            require(dynamic.getOrDefault(35L,0L)==0,"Actual shared packed relative fini relocations are unresolved");
            for(boolean rela:new boolean[]{true,false}){
                long extent=dynamic.getOrDefault(rela?8L:18L,0L);if(extent==0)continue;long stride=rela?24:16;
                require(extent%stride==0&&dynamic.getOrDefault(rela?9L:19L,0L)==stride,"Actual shared fini relocation geometry differs");long table=file(dynamic.getOrDefault(rela?7L:17L,0L),extent);
                for(long i=0;i<extent;i+=stride){in.step();long slot=in.u64(table+i);if(slot<array||slot-array>=bytes)continue;long info=in.bits64(table+i+8);require((slot-array)%8==0&&(info>>>32)==0&&(info&0xffffffffL)==expected,"Actual shared fini relocation is not an exact relative target");long value=rela?in.u64(table+i+16):in.u64(file(slot,8));require(result.putIfAbsent(slot,value)==null,"Actual shared fini relocation repeats a slot");}
            }
            return result;
        }
        long file(long address,long bytes){List<Segment> selected=loads.stream().filter(s->s.hasFile(address,bytes)).toList();require(selected.size()==1,"Actual ELF source field does not occupy a unique file-backed load");Segment p=selected.get(0);return Math.addExact(p.offset(),address-p.address());}
        byte[] instructions(long address,R8Product.Target target){int n=target==R8Product.Target.T_LX?1:4;require(loads.stream().anyMatch(p->(p.flags()&1)!=0&&p.hasFile(address,n)),"Actual generated loader barrier is outside executable source");long off=file(address,n);return Arrays.copyOfRange(in.bytes,Math.toIntExact(off),Math.toIntExact(off+n));}
        Symbol symbol(String name,int type){Set<Symbol> values=new LinkedHashSet<>(symbols.getOrDefault(name,Set.of()));values.removeIf(s->s.type()!=type);require(values.size()==1,"Actual linked ELF symbol identity absent or ambiguous: "+name);return values.iterator().next();}
        private long dynamicSymbol(long index){require(dynamic.getOrDefault(11L,0L)==24&&dynamic.containsKey(6L),"Actual ELF dynamic symbol geometry differs");return file(Math.addExact(dynamic.get(6L),Math.multiplyExact(index,24L)),24);}
        private String dynamicSymbolName(long index){long symbol=dynamicSymbol(index),stringSize=dynamic.getOrDefault(10L,0L),name=in.u32(symbol);require(name<stringSize&&dynamic.containsKey(5L),"Actual relocated symbol name differs");long strings=file(dynamic.get(5L),stringSize);return in.string(strings+name,strings+stringSize);}
        List<Map<String,Object>> tlsRelaSite(long address,long code,String relocation){
            List<Map<String,Object>> result=new ArrayList<>();
            for(boolean plt:new boolean[]{false,true}){
                long extent=dynamic.getOrDefault(plt?2L:8L,0L);if(extent==0)continue;
                require(extent%24==0&&(plt?dynamic.getOrDefault(20L,0L)==7:dynamic.getOrDefault(9L,0L)==24),"Actual TLS dynamic RELA table geometry differs");
                long table=file(dynamic.getOrDefault(plt?23L:7L,0L),extent);
                for(long offset=0;offset<extent;offset+=24){in.step();long at=table+offset;if(in.u64(at)!=address)continue;long info=in.bits64(at+8),index=info>>>32;
                    require(result.isEmpty()&&(info&0xffff_ffffL)==code,"Actual TLS dynamic relocation site type or uniqueness differs");
                    result.add(Json.obj("table",plt?"PLT_RELA":"RELA","address",Long.toString(address),"width","8","type",relocation,"code",Long.toString(code),"symbol_index",Long.toString(index),"symbol",dynamicSymbolName(index),"addend",Long.toString(in.bits64(at+16))));
                }
            }return List.copyOf(result);
        }
        Map<String,Object> resolverJumpSlot(long address,R8Product.Target target){
            List<Map<String,Object>> candidates=tlsRelaSite(address,target==R8Product.Target.T_LA?1026:5,target==R8Product.Target.T_LA?"R_AARCH64_JUMP_SLOT":"R_RISCV_JUMP_SLOT");
            require(candidates.size()==1,"Actual resolver JUMP_SLOT absent from linked dynamic metadata");Map<String,Object> row=candidates.get(0);long index=R8Budget.unsigned(row.get("symbol_index")),symbol=dynamicSymbol(index);
            require(index>0&&in.u16(symbol+6)==0&&(in.u8(symbol+4)>>>4)==1&&"__tls_get_addr".equals(row.get("symbol"))&&"0".equals(row.get("addend")),"Actual resolver JUMP_SLOT import symbol differs");return row;
        }
        Long bias(List<Vma> maps,long page){
            Set<Long> candidates=new HashSet<>();for(Segment p:loads)if((p.flags()&1)!=0&&p.fileBytes()>0){
                long filePage=p.offset()&-page,virtualPage=p.address()&-page;
                for(Vma m:maps)if(m.key().equals(key)&&m.mode().equals("r-xp")&&m.offset()==filePage&&m.start()>=virtualPage)candidates.add(m.start()-virtualPage);
            }
            if(candidates.isEmpty())return null;require(candidates.size()==1,"Actual mapped ELF load bias is ambiguous");return candidates.iterator().next();
        }
        Vma fileMapping(List<Vma> maps,long bias,long address,long bytes,String mode){
            long at=Math.addExact(bias,address),offset=file(address,bytes);List<Vma> m=maps.stream().filter(v->v.key().equals(key)&&v.mode().equals(mode)&&v.covers(at,bytes)&&Math.addExact(v.offset(),at-v.start())==offset).toList();require(m.size()==1,"Actual mapped ELF field identity or protection differs");return m.get(0);
        }
    }
    private record Loaded(Image image,long bias,long linkMap){}
    private record Anchor(Image image,Map<String,Object> row,String tlsName,Ids ids,List<Map<String,Object>> bindings){Anchor{bindings=List.copyOf(bindings);}}
    private record Tls(long module,long base,Map<String,Object> moduleObservation,Map<String,Object> dataObservation){}
    private static List<Vma> maps(String lines){return lines.lines().map(Vma::read).filter(Objects::nonNull).toList();}
    private static Ref guarded(ContentRef c){require(c.present(),"Actual ELF content reference unavailable");return new Ref(c.artifactId(),c.sha256(),c.sizeBytes(),c.mediaType(),c.location());}
    private static ContentRef content(Ref r){return R8EvidenceManifest.guardRef(r.wire());}
    private static long word(byte[] b,int at){return ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN).getLong(at);}
    private static long positive(long x,String reason){require(x>0,reason);return x;}
    private static long word(R8LinuxGuard.NativeRootGate gate,long at)throws IOException{return word(gate.read(positive(at,"Actual loader memory address differs"),8),0);}
    private static void readable(List<Vma> maps,long at,long bytes){require(at>0&&maps.stream().anyMatch(m->m.mode().startsWith("r")&&m.covers(at,bytes)),"Actual loader read outside mapped readable region");}
    private static Map<Long,Long> linkMaps(R8LinuxGuard.NativeRootGate gate,Image main,long bias,List<Vma> maps,long interpreter,R8SymbolJson.Checkpoint check)throws IOException{
        long debugAt=Math.addExact(bias,main.debugCell);readable(maps,debugAt,8);long debug=word(gate,debugAt);readable(maps,debug,40);byte[] info=gate.read(debug,40);ByteBuffer b=ByteBuffer.wrap(info).order(ByteOrder.LITTLE_ENDIAN);
        require(b.getInt(0)>=1&&b.getInt(24)==0&&b.getLong(32)==interpreter,"Actual dynamic loader debugger state is not consistent");
        long next=b.getLong(8),prior=0;Set<Long> visited=new HashSet<>();Map<Long,Long> result=new LinkedHashMap<>();
        while(next!=0){check.check();require(visited.size()<4096&&visited.add(next),"Actual dynamic loader link-map chain is cyclic or over limit");readable(maps,next,40);byte[] m=gate.read(next,40);long dyn=word(m,16),advance=word(m,24);require(word(m,32)==prior&&dyn>0&&result.putIfAbsent(dyn,next)==null,"Actual loader link-map linkage differs");prior=next;next=advance;}
        require(result.containsKey(Math.addExact(bias,main.dynamicSegment.address())),"Actual executable link-map unavailable");return result;
    }
    private static Loaded loaded(Image image,List<Vma> maps,long page,Map<Long,Long> linkMaps){Long bias=image.bias(maps,page);require(bias!=null,"Actual linked ELF image not mapped");Long link=linkMaps.get(Math.addExact(bias,image.dynamicSegment.address()));require(link!=null,"Actual linked ELF image absent from loader link-map");return new Loaded(image,bias,link);}
    private static Image image(R8GuardSupervisor supervisor,R8NativeRunnerPreparation.LinkedImage linked,R8Product.Target target,boolean executable,R8SymbolJson.Checkpoint check)throws IOException{
        Ref actual=guarded(linked.image());supervisor.verifyNativeAdmissionReference(actual);return new Image(linked.image(),supervisor.nativeAdmissionPath(actual),supervisor.readNativeArtifactBytes(actual),target,executable,true,check);
    }
    /** Prove the actual stopped target address against the admitted linked immutable plan and ELF load mapping. */
    static Map<String,Object> observePrivateCallPlan(R8LinuxStartupCoordinator.Target target,String actualMaps,long address,byte[] bytes,R8SymbolJson.Checkpoint check)throws IOException{
        var local=target.local();var s=local.supervisor();var binding=local.binding();var profile=binding.grant().target();
        var request=s.readNativeAdmissionContent(binding.plan().payload());ContentRef executable=ContentRef.read(request.get("executable_or_loader_ref"));
        var runner=s.readNativeAdmissionContent(guarded(ContentRef.read(request.get("runner_ref"))));Function<ContentRef,Map<String,Object>> read=c->s.readNativeAdmissionContent(guarded(c));
        var caller=R8NativeRunnerPreparation.validateLinkEvidence(Json.object(runner.get("native_link_evidence")),executable,profile,binding.plan().identity(),read);
        List<R8NativeRunnerPreparation.LinkedImage> images=new ArrayList<>(List.of(caller));
        if("SHARED_LIBRARY_CONSUMER".equals(request.get("artifact_kind")))images.add(R8NativeRunnerPreparation.validateSharedConsumer(read.apply(ContentRef.read(request.get("consumer_ref"))),caller,ContentRef.read(request.get("artifact_ref")),ContentRef.read(runner.get("abi_witness_plan_ref")),profile,binding.plan().identity(),read));
        long page=R8Budget.unsigned(s.readNativeAdmissionContent(target.initialStack().evidence()).get("actual_target_page_bytes"));List<Vma> mapped=maps(actualMaps);List<Map<String,Object>> found=new ArrayList<>();
        for(var linked:images){
            Image img=image(s,linked,profile,linked==caller,check);Long bias=img.bias(mapped,page);if(bias==null)continue;
            var contribution=read.apply(linked.contribution());
            require("NATIVE_LINK_CONTRIBUTION_OBSERVATION".equals(contribution.get("kind"))&&"OBSERVED".equals(contribution.get("state"))&&linked.image().equals(ContentRef.read(contribution.get("image_ref"))),"Actual immutable private CallPlan link provenance differs");
            for(Object raw:Json.array(contribution.get("immutable_private_call_plans"))){
                check.check();var plan=Json.object(raw);if(!"READ_ONLY_BYTES_OBSERVED".equals(plan.get("state")))continue;long virtual=R8Budget.unsigned(plan.get("linked_address"));if(Math.addExact(bias,virtual)!=address)continue;
                ContentRef exact=ContentRef.read(plan.get("plan_bytes_ref"));require(exact.sizeBytes()==bytes.length&&exact.sha256().equals(plan.get("actual_linked_sha256"))&&Arrays.equals(bytes,s.readNativeAdmissionBytes(guarded(exact))),"Actual immutable private CallPlan bytes differ from admitted linked plan");
                long offset=img.file(virtual,bytes.length);require(offset==R8Budget.unsigned(plan.get("file_offset"))&&Arrays.equals(bytes,Arrays.copyOfRange(img.in.bytes,Math.toIntExact(offset),Math.toIntExact(offset+bytes.length))),"Actual private CallPlan linked file offset or contents differ");
                Vma map=img.fileMapping(mapped,bias,virtual,bytes.length,"r--p");var call=read.apply(ContentRef.read(plan.get("call_plan_ref")));require("AIC.PrivateFunctionCallPlan/1".equals(call.get("schema"))&&exact.equals(ContentRef.read(call.get("plan_bytes_ref")))&&R8Budget.unsigned(call.get("function_registry_index"))==word(bytes,16),"Actual private CallPlan function binding differs");
                found.add(Json.obj("actual_pinned_image_ref",linked.image().wire(),"actual_link_contribution_ref",linked.contribution().wire(),"actual_call_plan_ref",plan.get("call_plan_ref"),"actual_call_plan_bytes_ref",guarded(exact).wire(),"object_id",plan.get("object_id"),"symbol_id",plan.get("symbol_id"),"actual_image_bias",Long.toString(bias),"actual_linked_address",Long.toString(virtual),"actual_file_offset",Long.toString(offset),"actual_readonly_mapping",map.line()));
            }
        }
        require(found.size()==1,"Actual stopped private CallPlan has no uniquely pinned ELF source");return found.get(0);
    }
    private static void collectAnchors(R8GuardSupervisor s,R8NativeRunnerPreparation.LinkedImage linked,Image image,Map<String,Ids> ids,List<Anchor> result){
        Map<String,Object> contribution=s.readNativeAdmissionContent(guarded(linked.contribution()));
        List<Map<String,Object>> symbols=Json.array(contribution.get("symbols")).stream().map(Json::object).toList();
        for(Object raw:Json.array(contribution.get("runtime_loader_admissions"))){Map<String,Object> row=Json.object(raw);String id=Json.text(row.get("symbol_id"));require("OBSERVED".equals(row.get("state"))&&id.endsWith("-loader-admission")&&R8Budget.unsigned(row.get("size_bytes"))==R8NativeLoaderRoot.BYTES,"Actual linked runtime directory anchor differs");
            String rootId=id.substring(0,id.length()-"-loader-admission".length());List<Map<String,Object>> matching=symbols.stream().filter(v->rootId.equals(v.get("symbol_id"))&&row.get("object_id").equals(v.get("object_id"))).toList();
            String key=Json.text(row.get("object_id"))+"/"+id;require(matching.size()==1&&ids.containsKey(key),"Actual linked TLS source symbol or reserved observation identity absent");
            Map<String,Map<String,Object>> exact=new LinkedHashMap<>();for(Object rawReloc:Json.array(contribution.get("relocations"))){Map<String,Object> relocation=Json.object(rawReloc);if(!(relocation.get("actual_tls_link_binding") instanceof Map<?,?>))continue;var proof=Json.object(relocation.get("actual_tls_link_binding"));
                if(!row.get("object_id").equals(proof.get("target_object_id"))||!rootId.equals(proof.get("target_symbol_id")))continue;String occurrence=Json.text(proof.get("recipe_address"));Map<String,Object> prior=exact.putIfAbsent(occurrence,proof);require(prior==null||prior.equals(proof),"Actual shared TLS recipe evidence differs between paired relocations");}
            result.add(new Anchor(image,row,Json.text(matching.get(0).get("native_name")),ids.get(key),new ArrayList<>(exact.values())));
        }
    }
    private static List<Map<String,Object>> observeX64TlsBindings(Anchor anchor,Loaded loaded,Loaded libc,R8LinuxStartupCoordinator.Target target,
                List<Vma> maps,long slot,Symbol symbol,R8SymbolJson.Checkpoint check)throws IOException{
        require(!anchor.bindings().isEmpty(),"Actual linked x64 TLS root recipe proof absent");var gate=target.gate();var regs=Json.object(gate.registers().get("registers"));long fs=R8Budget.unsigned(regs.get("fs_base"));readable(maps,fs,8);long threadPointer=word(gate,fs);require(fs>0&&threadPointer==fs,"Actual glibc thread pointer differs from x64 TLS recipe");long actualOffset=Math.subtractExact(slot,threadPointer);
        List<Vma> interpreter=maps.stream().filter(m->m.covers(target.initialStack().interpreterBase(),1)&&!m.key().inode().equals("0")).toList();require(interpreter.size()==1,"Actual dynamic interpreter mapping identity unavailable");List<Map<String,Object>> observations=new ArrayList<>();
        for(Map<String,Object> proof:anchor.bindings()){
            check.check();require(anchor.tlsName().equals(proof.get("tls_symbol"))&&symbol.value()==R8Budget.unsigned(proof.get("tls_symbol_offset"))&&symbol.size()==R8Budget.unsigned(proof.get("tls_symbol_bytes")),"Actual linked TLS binding does not identify the measured worker-local root slot");
            long virtual=R8Budget.unsigned(proof.get("recipe_address")),address=Math.addExact(loaded.bias(),virtual);byte[] code=HexFormat.of().parseHex(Json.text(proof.get("recipe_bytes")));require(code.length==18,"Actual linked TLS recipe extent differs");anchor.image().fileMapping(maps,loaded.bias(),virtual,code.length,"r-xp");require(Arrays.equals(code,gate.read(address,code.length)),"Actual loaded x64 TLS recipe bytes differ from linked proof");
            String rewrite=Json.text(proof.get("rewrite"));Map<String,Object> actual=Json.obj("actual_recipe_address",Long.toString(address),"actual_recipe_sha256",Archive.sha256(code),"actual_thread_pointer",Long.toString(threadPointer),"actual_tls_slot",Long.toString(slot),"actual_tpoff",Long.toString(actualOffset),"rewrite",rewrite);
            if(proof.get("expected_tpoff")!=null)require(Long.parseLong(Json.text(proof.get("expected_tpoff")))==actualOffset,"Actual loaded TLS thread offset differs from exact static linker binding");
            if("TLSDESC_TO_IE".equals(rewrite)||"TLSDESC_UNRELAXED".equals(rewrite)){
                long got=R8Budget.unsigned(proof.get("got_address")),at=Math.addExact(loaded.bias(),got);int extent="TLSDESC_TO_IE".equals(rewrite)?8:16;anchor.image().fileMapping(maps,loaded.bias(),got,extent,"r--p");byte[] bytes=gate.read(at,extent);actual.put("actual_got_address",Long.toString(at));actual.put("actual_got_bytes",HexFormat.of().formatHex(bytes));
                if(extent==8)require(word(bytes,0)==actualOffset,"Actual initial-exec TLS GOT word differs from worker-local slot");
                else{long resolver=word(bytes,0);require(resolver>0&&maps.stream().anyMatch(m->m.mode().equals("r-xp")&&m.covers(resolver,1)&&(m.key().equals(libc.image().key)||m.key().equals(interpreter.get(0).key()))),"Actual TLS descriptor resolver outside loaded approved loader/libc code");actual.put("actual_resolver_address",Long.toString(resolver));}
            }else require("TLSDESC_TO_LE".equals(rewrite)&&proof.containsKey("expected_tpoff"),"Actual x64 TLS transformation is outside adopted linked recipes");
            observations.add(actual);
        }return List.copyOf(observations);
    }
    private static Loaded loadedInterpreter(R8LinuxStartupCoordinator.Target target,Map<String,Object> runner,R8NativeRunnerPreparation.LinkedImage caller,
                                            Function<ContentRef,Map<String,Object>> read,List<Vma> maps,long page,Map<Long,Long> linkMaps,R8SymbolJson.Checkpoint check)throws IOException{
        var local=target.local();var grant=local.binding().grant();var s=local.supervisor();
        Map<String,Object> link=read.apply(ContentRef.read(Json.object(runner.get("native_link_evidence")).get("link_record_ref")));
        Map<String,Object> plan=read.apply(ContentRef.read(link.get("plan_ref")));List<Object> sources=Json.array(plan.get("sdk_and_loader_refs"));
        require(sources.size()==2,"Actual qualified Linux interpreter source absent");Map<String,Object> loader=read.apply(ContentRef.read(sources.get(1)));
        ContentRef loaderRef=ContentRef.read(loader.get("actual_file_ref"));Map<String,Object> source=Json.object(loader.get("actual_file_observation"));
        require("ACTUAL_NATIVE_LOADER_IDENTITY".equals(loader.get("kind"))&&grant.target().id.equals(loader.get("target"))&&"ELF64_ET_DYN_LOADER".equals(loader.get("actual_binary_kind"))
                &&caller.dependencies().stream().anyMatch(ref->ref.sha256().equals(loaderRef.sha256())&&ref.sizeBytes()==loaderRef.sizeBytes()),"Actual interpreter image is outside the admitted link evidence");
        s.verifyNativeAdmissionReference(guarded(loaderRef));R8NativeLinkPreparation.verifyOriginalIdentity(grant,loaderRef,source);check.check();
        Path path=Path.of(Json.text(source.get("physical_path")));require(Path.of(Json.text(loader.get("native_path"))).toRealPath().equals(path.toRealPath()),"Actual Linux interpreter path differs from its approved file");
        byte[] bytes=R8FileIdentity.read(path,loaderRef.sizeBytes());Image image=new Image(loaderRef,path,bytes,grant.target(),false,false,check);
        Loaded actual=loaded(image,maps,page,linkMaps);require(actual.bias()==target.initialStack().interpreterBase(),"Actual mapped interpreter differs from kernel initial AT_BASE");return actual;
    }
    private static byte[] observedCode(Image image,long bias,long virtual,byte[] proof,List<Vma> maps,R8LinuxGuard.NativeRootGate gate)throws IOException{
        long file=image.file(virtual,proof.length),address=Math.addExact(bias,virtual);image.fileMapping(maps,bias,virtual,proof.length,"r-xp");
        require(Arrays.equals(proof,Arrays.copyOfRange(image.in.bytes,Math.toIntExact(file),Math.toIntExact(file+proof.length)))&&Arrays.equals(proof,gate.read(address,proof.length)),"Actual loaded TLS code differs from exact linked file and binding");return proof;
    }
    private static int instruction(byte[] bytes,int at){return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt(at);}
    private static long signed(long value,int bits){return (value<<(64-bits))>>(64-bits);}
    private static long armPage(long pc,int word){long immediate=((word>>>5)&0x7ffffL)*4+((word>>>29)&3);return Math.addExact(pc&-4096L,Math.multiplyExact(signed(immediate,21),4096L));}
    private static long rvRelative(long pc,int high,int low){return Math.addExact(Math.addExact(pc,high&0xfffff000),low>>20);}
    private static void verifyGdChain(R8Product.Target profile,long recipe,long got,long plt,long resolverGot,byte[] body,byte[] stub){
        int first=instruction(body,0),second=instruction(body,4),third=instruction(body,8);
        int p0=instruction(stub,0),p1=instruction(stub,4),p2=instruction(stub,8),p3=instruction(stub,12);
        if(profile==R8Product.Target.T_LA){
            require((first&0x9f00001f)==0x90000000&&(second&0xffc003ff)==0x91000000&&(third&0xfc000000)==0x94000000
                    &&Math.addExact(armPage(recipe,first),(second>>>10)&4095)==got&&Math.addExact(recipe+8,Math.multiplyExact(signed(third&0x03ffffffL,26),4))==plt,"Actual AArch64 TLSGD code does not materialize GOT index and branch to exact PLT");
            require((p0&0x9f00001f)==0x90000010&&(p1&0xffc003ff)==0xf9400211&&(p2&0xffc003ff)==0x91000210&&p3==0xd61f0220
                    &&Math.addExact(armPage(plt,p0),Math.multiplyExact((p1>>>10)&4095,8L))==resolverGot&&Math.addExact(armPage(plt,p0),(p2>>>10)&4095)==resolverGot,"Actual AArch64 TLS resolver PLT does not use exact JUMP_SLOT");
        }else{
            int fourth=instruction(body,12);require(profile==R8Product.Target.T_LR&&(first&4095)==0x517&&(second&0xfffff)==0x50513&&(third&4095)==0x97&&(fourth&0xfffff)==0x80e7
                    &&rvRelative(recipe,first,second)==got&&(rvRelative(recipe+8,third,fourth)&-2L)==plt,"Actual RV64 TLSGD code does not materialize GOT index and branch to exact PLT");
            require((p0&4095)==0xe17&&(p1&0xfffff)==0xe3e03&&p2==0xe0367&&p3==0x13&&rvRelative(plt,p0,p1)==resolverGot,"Actual RV64 TLS resolver PLT does not use exact JUMP_SLOT");
        }
    }
    private static Map<String,Object> observeGdResolver(long address,List<Loaded> providers,R8Product.Target profile,R8LinuxGuard.NativeRootGate gate,List<Vma> maps)throws IOException{
        List<Map<String,Object>> observed=new ArrayList<>();
        for(Loaded provider:providers){Set<Symbol> symbols=provider.image().dynamicFunctions.getOrDefault("__tls_get_addr",Set.of());
            for(Symbol symbol:symbols){if(Math.addExact(provider.bias(),symbol.value())!=address)continue;
                require(symbols.size()==1,"Actual resolver definition is ambiguous in its approved loaded provider");byte[] entry=provider.image().instructions(symbol.value(),profile);
                observedCode(provider.image(),provider.bias(),symbol.value(),entry,maps,gate);Vma vma=provider.image().fileMapping(maps,provider.bias(),symbol.value(),entry.length,"r-xp");
                observed.add(Json.obj("actual_resolver_provider_ref",provider.image().ref.wire(),"actual_resolver_provider_file",provider.image().path.toString(),"actual_resolver_link_map",Long.toString(provider.linkMap()),"actual_resolver_symbol","__tls_get_addr","actual_resolver_symbol_value",Long.toString(symbol.value()),"actual_resolver_symbol_extent",Long.toString(symbol.size()),"actual_resolver_address",Long.toString(address),"actual_resolver_entry_sha256",Archive.sha256(entry),"actual_resolver_mapping",vma.line()));
            }
        }
        require(observed.size()==1,"Actual GD TLS resolver is not the unique exact symbol in the admitted loaded interpreter/libc");return observed.get(0);
    }
    /** Observe the pointer-sized TLS-index words actually populated by the dynamic loader.
     * AArch64 DTPREL uses block-relative offsets, whereas RV64 uses the DTV bias 0x800. */
    private static List<Map<String,Object>> observeGdTlsBindings(Anchor anchor,Loaded loaded,Loaded libc,Loaded interpreter,R8LinuxStartupCoordinator.Target target,
                  List<Vma> maps,long slot,Symbol symbol,Tls block,R8SymbolJson.Checkpoint check)throws IOException{
        require(!anchor.bindings().isEmpty(),"Actual linked GD TLS root recipe proof absent");var gate=target.gate();R8Product.Target profile=target.local().binding().grant().target();
        boolean arm=profile==R8Product.Target.T_LA;require(arm||profile==R8Product.Target.T_LR,"Actual Linux GD TLS target differs");String recipeId=arm?"D15-TLS-LINUX-A64":"D15-TLS-LINUX-RV64";
        long bias=arm?0:0x800,dtp=Math.subtractExact(symbol.value(),bias);require(slot==Math.addExact(block.base(),Math.addExact(dtp,bias)),"Actual queried worker TLS slot differs from target ABI block-relative offset");
        Segment template=anchor.image().tls;List<Map<String,Object>> observations=new ArrayList<>();
        for(var proof:anchor.bindings()){
            check.check();long alignment=R8Budget.unsigned(proof.get("tls_symbol_alignment"));var linkedTemplate=Json.object(proof.get("actual_tls_template"));
            require(recipeId.equals(proof.get("recipe"))&&"GD_UNRELAXED".equals(proof.get("rewrite"))&&anchor.tlsName().equals(proof.get("tls_symbol"))&&symbol.value()==R8Budget.unsigned(proof.get("tls_symbol_offset"))&&symbol.size()==R8Budget.unsigned(proof.get("tls_symbol_bytes"))
                    &&alignment>0&&(alignment&(alignment-1))==0&&symbol.value()%alignment==0&&slot%alignment==0&&Long.parseLong(Json.text(proof.get("expected_dtp_offset")))==dtp,"Actual GD TLS proof does not identify exact measured aligned root slot");
            require(template.address()==R8Budget.unsigned(linkedTemplate.get("template_address"))&&template.offset()==R8Budget.unsigned(linkedTemplate.get("file_offset"))&&template.fileBytes()==R8Budget.unsigned(linkedTemplate.get("initialized_bytes"))&&template.memoryBytes()==R8Budget.unsigned(linkedTemplate.get("memory_bytes"))&&template.alignment()==R8Budget.unsigned(linkedTemplate.get("alignment")),"Actual linked GD TLS PT_TLS geometry differs");
            List<Object> symbolRows=Json.array(proof.get("actual_tls_symbol_rows"));require(!symbolRows.isEmpty()&&symbolRows.stream().map(Json::object).allMatch(row->symbol.section()==R8Budget.unsigned(row.get("section_index"))&&symbol.value()==R8Budget.unsigned(row.get("offset"))&&symbol.size()==R8Budget.unsigned(row.get("size"))),"Actual linked GD TLS symbol table evidence differs");
            long virtual=R8Budget.unsigned(proof.get("recipe_address")),got=R8Budget.unsigned(proof.get("got_address")),plt=R8Budget.unsigned(proof.get("resolver_plt_address")),resolverGot=R8Budget.unsigned(proof.get("resolver_got_address"));
            byte[] code=HexFormat.of().parseHex(Json.text(proof.get("recipe_bytes"))),stub=HexFormat.of().parseHex(Json.text(proof.get("resolver_plt_bytes")));
            require(code.length==(arm?12:16)&&stub.length==16&&R8Budget.unsigned(proof.get("got_bytes"))==16&&got%8==0&&resolverGot%8==0&&Math.abs(Math.subtractExact(got,resolverGot))>=8&&resolverGot!=got+8,"Actual linked GD recipe, index or resolver extent differs");
            verifyGdChain(profile,virtual,got,plt,resolverGot,code,stub);observedCode(anchor.image(),loaded.bias(),virtual,code,maps,gate);observedCode(anchor.image(),loaded.bias(),plt,stub,maps,gate);
            List<Map<String,Object>> moduleRows=anchor.image().tlsRelaSite(got,arm?1028:7,arm?"R_AARCH64_TLS_IMPDEF1":"R_RISCV_TLS_DTPMOD64"),offsetRows=anchor.image().tlsRelaSite(Math.addExact(got,8),arm?1029:9,arm?"R_AARCH64_TLS_IMPDEF2":"R_RISCV_TLS_DTPREL64");
            require(moduleRows.equals(Json.array(proof.get("actual_module_site_records")))&&offsetRows.equals(Json.array(proof.get("actual_offset_site_records"))),"Actual linked GD module/offset relocation metadata differs from binding");
            long descriptorFile=anchor.image().file(got,16);byte[] fileIndex=Arrays.copyOfRange(anchor.image().in.bytes,Math.toIntExact(descriptorFile),Math.toIntExact(descriptorFile+16));
            require(HexFormat.of().formatHex(fileIndex).equals(proof.get("actual_got_file_bytes"))&&(!moduleRows.isEmpty()||word(fileIndex,0)==block.module())&&(!offsetRows.isEmpty()||word(fileIndex,8)==dtp),"Actual linked GD static TLS-index bytes differ from proof or loaded module/offset");
            Map<String,Object> relocation=anchor.image().resolverJumpSlot(resolverGot,profile);require(relocation.equals(Json.object(proof.get("actual_resolver_site_record"))),"Actual resolver JUMP_SLOT independently decoded from linked bytes differs from proof");
            Vma gotMap=anchor.image().fileMapping(maps,loaded.bias(),got,16,"r--p"),resolverMap=anchor.image().fileMapping(maps,loaded.bias(),resolverGot,8,"r--p");
            long actualGot=Math.addExact(loaded.bias(),got),actualResolverGot=Math.addExact(loaded.bias(),resolverGot);byte[] index=gate.read(actualGot,16),resolverWord=gate.read(actualResolverGot,8);long resolver=word(resolverWord,0);
            require(word(index,0)==block.module()&&word(index,8)==dtp&&resolver>0,"Actual dynamic loader TLS index module/offset or resolver differs from measured worker-local TLS");
            Map<String,Object> actual=Json.obj("rewrite","GD_UNRELAXED","recipe",recipeId,"actual_recipe_address",Long.toString(Math.addExact(loaded.bias(),virtual)),"actual_recipe_sha256",Archive.sha256(code),"actual_resolver_plt_address",Long.toString(Math.addExact(loaded.bias(),plt)),"actual_resolver_plt_sha256",Archive.sha256(stub),"actual_got_address",Long.toString(actualGot),"actual_got_mapping",gotMap.line(),"actual_got_bytes",HexFormat.of().formatHex(index),"actual_resolver_got_address",Long.toString(actualResolverGot),"actual_resolver_got_mapping",resolverMap.line(),"actual_resolver_got_bytes",HexFormat.of().formatHex(resolverWord),"actual_resolver_site_record",relocation,"actual_tls_module_id",Long.toString(block.module()),"actual_tls_dtp_offset",Long.toString(dtp),"actual_tls_dtv_bias",Long.toString(bias),"actual_tls_block",Long.toString(block.base()),"actual_tls_slot",Long.toString(slot));
            actual.putAll(observeGdResolver(resolver,List.of(libc,interpreter),profile,gate,maps));observations.add(actual);
        }return List.copyOf(observations);
    }
    static Ref publish(R8LinuxStartupCoordinator.Target target,R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,
                       Region scratch,long stackGrant,long stackObservation,Ref inputMapping,Map<String,Ids> ids,List<R8LinuxServiceTerminalBootstrap.Installation> serviceInstallations,R8LinuxServiceSourceAuthority.Pool serviceTokens,List<R8LinuxEntryIssuance.Issued> entryIssues,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        var local=target.local();var s=local.supervisor();var binding=local.binding();var gate=target.gate();var profile=binding.grant().target();
        try{
            check.check();s.nativeActorAuthority().verifyNativeGate(local.lease().operationId(),gate.proof());
            var request=s.readNativeAdmissionContent(binding.plan().payload());ContentRef executable=ContentRef.read(request.get("executable_or_loader_ref"));
            Map<String,Object> runner=s.readNativeAdmissionContent(guarded(ContentRef.read(request.get("runner_ref"))));Function<ContentRef,Map<String,Object>> read=c->s.readNativeAdmissionContent(guarded(c));
            var caller=R8NativeRunnerPreparation.validateLinkEvidence(Json.object(runner.get("native_link_evidence")),executable,profile,binding.plan().identity(),read);
            Image main=image(s,caller,profile,true,check);List<Image> generated=new ArrayList<>(List.of(main));List<Anchor> anchors=new ArrayList<>();collectAnchors(s,caller,main,ids,anchors);
            if("SHARED_LIBRARY_CONSUMER".equals(request.get("artifact_kind"))){var selected=R8NativeRunnerPreparation.validateSharedConsumer(read.apply(ContentRef.read(request.get("consumer_ref"))),caller,ContentRef.read(request.get("artifact_ref")),ContentRef.read(runner.get("abi_witness_plan_ref")),profile,binding.plan().identity(),read);Image library=image(s,selected,profile,false,check);generated.add(library);collectAnchors(s,selected,library,ids,anchors);}
            Set<String> anchorIds=new HashSet<>();for(Anchor a:anchors)require(anchorIds.add(Json.text(a.row().get("object_id"))+"/"+Json.text(a.row().get("symbol_id"))),"Repeated actual linked loader anchor ID");require(!anchors.isEmpty()&&anchorIds.equals(ids.keySet()),"Actual linked loader anchor population differs from reserved observation IDs");
            var stack=s.readNativeAdmissionContent(target.initialStack().evidence());long page=R8Budget.unsigned(stack.get("actual_target_page_bytes"));
            require(page>=4096&&(page&(page-1))==0&&target.initialStack().interpreterBase()>0,"Actual dynamic ELF page or interpreter geometry differs");
            Map<String,Object> barrier=gate.advanceLoader(raw->{List<Vma> mapped=maps(raw);Map<Long,byte[]> points=new LinkedHashMap<>();for(Image image:generated){Long bias=image.bias(mapped,page);if(bias==null)continue;for(long at:image.barriers){long address=Math.addExact(bias,at);byte[] bytes=image.instructions(at,profile);image.fileMapping(mapped,bias,at,bytes.length,"r-xp");require(points.putIfAbsent(address,bytes)==null,"Actual generated loader barrier addresses alias");}}return points;});
            List<Vma> actualMaps=maps(gate.mappings());Long mainBias=main.bias(actualMaps,page);require(mainBias!=null&&Math.addExact(mainBias,main.entry)==target.initialStack().entry(),"Actual executable entry and loaded image bias differ");
            Map<Long,Long> linkMaps=linkMaps(gate,main,mainBias,actualMaps,target.initialStack().interpreterBase(),check);
            var libc=local.plan().libc();List<ContentRef> libcRefs=caller.dependencies().stream().filter(c->c.sha256().equals(libc.sha256())&&c.sizeBytes()==libc.sizeBytes()).toList();require(libcRefs.size()==1,"Actual linked libc dependency differs from installed query authority");
            ContentRef libcRef=libcRefs.get(0);Path libcPath=libc.path();require(libc.sizeBytes()<=binding.grant().profile().cap("artifact_bytes"),"Actual installed libc exceeds approved artifact extent");byte[] libcBytes=R8FileIdentity.read(libcPath,libc.sizeBytes());Image libcImage=new Image(libcRef,libcPath,libcBytes,profile,false,false,check);Loaded actualLibc=loaded(libcImage,actualMaps,page,linkMaps);Symbol query=libcImage.symbol("dlinfo",2);
            Loaded actualInterpreter=profile==R8Product.Target.T_LX?null:loadedInterpreter(target,runner,caller,read,actualMaps,page,linkMaps,check);
            long queryAddress=Math.addExact(actualLibc.bias(),query.value());byte[] queryInstruction=libcImage.instructions(query.value(),profile);libcImage.fileMapping(actualMaps,actualLibc.bias(),query.value(),queryInstruction.length,"r-xp");require(Arrays.equals(queryInstruction,gate.read(queryAddress,queryInstruction.length)),"Actual loaded glibc query code differs from approved image");
            require(runtime.publication().roots().size()==1&&runtime.admission().activeWorkers().size()==1,"Actual primary native worker publication differs");
            var seed=runtime.admission().activeWorkers().get(0);var root=runtime.publication().roots().get(seed.worker());require(root!=null&&seed.physicalProcess().equals(target.root())&&seed.nativeThreadIdentity()==gate.primaryThread(),"Actual Linux primary thread and runtime root differ");
            var regs=Json.object(gate.registers().get("registers"));long sp=R8Budget.unsigned(regs.get(profile==R8Product.Target.T_LX?"rsp":"sp"));List<Vma> stackMaps=actualMaps.stream().filter(v->v.mode().equals("rw-p")&&v.line().endsWith("[stack]")&&v.covers(sp,8)).toList();require(stackMaps.size()==1,"Actual loaded primary stack unavailable");Vma stackMap=stackMaps.get(0);long stackBytes=stackMap.end()-stackMap.start();require(stackBytes>0&&stackBytes<=binding.grant().profile().cap("native_memory")&&stackGrant>0&&stackObservation>0,"Actual native stack bounds differ from admitted grant");
            Ref loadedBarrier=s.retainMetadata("linux-loaded-native-barrier",Json.obj("kind","ACTUAL_LINUX_NATIVE_PRE_PAYLOAD_LOADER_BARRIER","identity",binding.plan().identity(),"lease_id",local.lease().leaseId(),"actual_gate_ref",gate.proof().evidence().wire(),"initial_exec_ref",target.initialStack().evidence().wire(),"actual_observation",barrier,"actual_worker_tid",Long.toString(seed.nativeThreadIdentity()),"actual_main_load_bias",Long.toString(mainBias),"actual_libc_ref",libcRef.wire(),"actual_loader_query_address",Long.toString(queryAddress),"actual_link_maps",linkMaps.entrySet().stream().map(e->Json.obj("dynamic_address",Long.toString(e.getKey()),"link_map_address",Long.toString(e.getValue()))).toList()));
            List<Map<String,Object>> published=new ArrayList<>();Map<Image,Tls> tls=new IdentityHashMap<>();
            for(Anchor anchor:anchors){check.check();Loaded image=loaded(anchor.image(),actualMaps,page,linkMaps);Tls block=tls.get(anchor.image());
                if(block==null){Map<String,Object> module=gate.queryLoader(queryAddress,image.linkMap(),9,scratch),data=gate.queryLoader(queryAddress,image.linkMap(),10,scratch);require(R8Budget.unsigned(module.get("actual_status"))==0&&R8Budget.unsigned(data.get("actual_status"))==0&&anchor.image().tls!=null,"Actual loader TLS query failed");
                    block=new Tls(positive(R8Budget.unsigned(module.get("actual_value")),"Actual TLS module identity missing"),positive(R8Budget.unsigned(data.get("actual_value")),"Actual loader TLS block unavailable"),module,data);tls.put(anchor.image(),block);}
                Segment template=anchor.image().tls;Symbol slot=anchor.image().symbol(anchor.tlsName(),6);require(slot.size()==8&&slot.value()<=template.memoryBytes()-8,"Actual runtime TLS symbol differs from module template");long address=Math.addExact(block.base(),slot.value());List<Vma> current=maps(gate.mappings());
                long tlsLo=block.base(),tlsBytes=template.memoryBytes();require(current.stream().anyMatch(v->v.mode().startsWith("rw-")&&v.covers(tlsLo,tlsBytes))&&address%8==0&&word(gate,address)==0,"Actual worker-local TLS mapping or virgin root pointer differs");
                long virtual=R8Budget.unsigned(anchor.row().get("linked_address"));Vma readonly=anchor.image().fileMapping(current,image.bias(),virtual,R8NativeLoaderRoot.BYTES,"r--p");long actualAddress=Math.addExact(image.bias(),virtual);
                List<Map<String,Object>> bindings=profile==R8Product.Target.T_LX?observeX64TlsBindings(anchor,image,actualLibc,target,current,address,slot,check):observeGdTlsBindings(anchor,image,actualLibc,actualInterpreter,target,current,address,slot,block,check);
                Ref workerObservation=s.retainMetadata("linux-native-loader-worker",Json.obj("kind","ACTUAL_LINUX_LOADER_WORKER_ADMISSION","identity",binding.plan().identity(),"lease_id",local.lease().leaseId(),"actual_root_gate_ref",gate.proof().evidence().wire(),"actual_loaded_barrier_ref",loadedBarrier.wire(),"actual_runtime_root_ref",root.actualObservation().wire(),"actual_native_thread_ref",seed.nativeThreadObservation().wire(),"worker",Long.toString(root.worker().id()),"worker_generation",Long.toString(root.worker().generation()),"actual_image_ref",anchor.image().ref.wire(),"actual_link_map",Long.toString(image.linkMap()),"actual_module_query",block.moduleObservation(),"actual_tls_data_query",block.dataObservation(),"actual_linked_tls_bindings",bindings,"tls_module_id",Long.toString(block.module()),"tls_block",Long.toString(tlsLo),"tls_block_extent",Long.toString(tlsBytes),"tls_slot",Long.toString(address),"tls_slot_lower",Long.toString(tlsLo),"tls_slot_extent",Long.toString(tlsBytes),"resolver_observation",Long.toString(anchor.ids().resolver()),"slot_observation",Long.toString(anchor.ids().slot()),"stack_grant",Long.toString(stackGrant),"stack_observation",Long.toString(stackObservation),"stack_lower",Long.toString(stackMap.start()),"stack_extent",Long.toString(stackBytes),"actual_stack_vma",stackMap.line(),"startup_input_mapping_ref",inputMapping==null?null:inputMapping.wire()));
                byte[] directory=R8NativeLoaderRoot.linuxDirectory(anchor.row(),target,memory,runtime,anchor.ids().publication(),workerObservation);
                byte[] readback=gate.publishLoaderAnchor(actualAddress,directory,new byte[R8NativeLoaderRoot.BYTES],readonly.line());require(Arrays.equals(directory,readback),"Actual sealed loader directory readback differs");
                published.add(Json.obj("symbol_id",anchor.row().get("symbol_id"),"actual_image_ref",anchor.image().ref.wire(),"actual_address",Long.toString(actualAddress),"actual_sha256",Archive.sha256(readback),"actual_vma",readonly.line(),"actual_worker_observation_ref",workerObservation.wire(),"publication_observation_id",Long.toString(anchor.ids().publication())));
            }
            check.check();require(published.size()==anchors.size(),"Actual loader anchor readback population incomplete");
            List<Map<String,Object>> globals=recheckStaticGlobals(target,memory,check);
            Ref callbacks=bindServiceCallbacks(target,generated,page,linkMaps,memory,runtime,root,serviceInstallations,serviceTokens,entryIssues,check);
            Ref call="EXE".equals(request.get("artifact_kind"))?installExecutableCallWitness(target,request,runner,caller,main,page,linkMaps,read,root,memory,runtime,published,check):installIndependentCallWitness(target,request,runner,caller,generated,page,linkMaps,read,check);
            Ref fini=installSharedFiniWitness(target,request,generated,page,linkMaps,call,check);
            gate.installNativeImageWitness(target,loadedBarrier,check);
            return s.retainMetadata("linux-native-runtime-startup-endpoint",Json.obj("kind","ACTUAL_LINUX_NATIVE_RUNTIME_STARTUP_ENDPOINT","identity",binding.plan().identity(),"lease_id",local.lease().leaseId(),"actual_root_gate_ref",gate.proof().evidence().wire(),"actual_loaded_barrier_ref",loadedBarrier.wire(),"actual_runtime_publication_ref",runtime.publication().observed().wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),"actual_root_accounting_ref",target.rootAccounting().completion().wire(),"runtime_loader_admissions",published,"actual_static_global_loader_readbacks",globals,"actual_service_callback_installation_ref",callbacks.wire(),"actual_native_call_installation_ref",call==null?null:call.wire(),"actual_shared_fini_installation_ref",fini==null?null:fini.wire(),"actual_complete_target_byte_readback",true,"payload_unstarted",true));
        }catch(IOException|RuntimeException failure){var error=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Linux loaded TLS, stack or runtime directory publication unresolved",true);error.addSuppressed(failure);throw error;}
    }
    private static List<Map<String,Object>> recheckStaticGlobals(R8LinuxStartupCoordinator.Target target,R8NativeMemoryBootstrap.Result memory,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        var s=target.local().supervisor();var sources=target.local().startupSources().globals();var actual=R8LinuxGlobalStorage.observe(target,sources,check);s.verifyControllerNativeProof(memory.admission().actualAdmission());var admission=s.readNativeAdmissionContent(memory.admission().actualAdmission());
        List<Ref> registrations=Json.array(admission.getOrDefault("actual_static_global_registration_refs",List.of())).stream().map(Ref::read).toList();require(actual.size()==registrations.size(),"Actual static global loader registration population differs");Set<Ref> used=new HashSet<>();List<Map<String,Object>> result=new ArrayList<>();
        for(var observed:actual){var source=observed.source();List<Ref> exact=new ArrayList<>();for(Ref reg:registrations){s.verifyControllerNativeProof(reg);var row=s.readNativeAdmissionContent(reg);if(source.module().wire().equals(row.get("module"))&&source.global().equals(row.get("global_id"))){require(Long.toString(observed.address()).equals(row.get("actual_value_address"))&&Long.toString(source.bytes()).equals(row.get("actual_value_extent")),"Actual loaded static value moved after protected registration");var old=s.readNativeAdmissionContent(Ref.read(row.get("actual_global_storage_observation_ref")));require(source.plan().wire().equals(old.get("actual_global_plan_ref"))&&Archive.sha256(observed.readback()).equals(Ref.read(old.get("actual_readback_ref")).sha256()),"Actual static initializer differs after loader startup");exact.add(reg);}}
            require(exact.size()==1&&used.add(exact.get(0)),"Actual protected global registration missing or repeated");result.add(Json.obj("actual_registration_ref",exact.get(0).wire(),"actual_held_loader_readback_ref",observed.evidence().wire()));}
        require(used.size()==registrations.size(),"Actual registered static global readback incomplete");return List.copyOf(result);
    }
    private static Ref installExecutableCallWitness(R8LinuxStartupCoordinator.Target target,Map<String,Object> request,Map<String,Object> runner,R8NativeRunnerPreparation.LinkedImage caller,Image main,long page,Map<Long,Long> linkMaps,Function<ContentRef,Map<String,Object>> read,R8NativeRuntimeTablesBootstrap.WorkerRoot root,R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,List<Map<String,Object>> published,R8SymbolJson.Checkpoint check)throws IOException{
        var local=target.local();var gate=target.gate();var profile=local.binding().grant().target();var supervisor=local.supervisor();ContentRef abi=ContentRef.read(runner.get("abi_witness_plan_ref"));var plan=read.apply(abi);
        require("NATIVE_ABI_WITNESS_PLAN".equals(plan.get("kind"))&&profile.id.equals(plan.get("target_id"))&&request.get("artifact_ref").equals(main.ref.wire()),"Actual executable startup ABI source differs");
        ContentRef selectedEntry=ContentRef.read(plan.get("actual_entry_ref"));var contribution=read.apply(caller.contribution());List<Map<String,Object>> symbols=Json.array(contribution.get("symbols")).stream().map(Json::object).toList();
        List<Map<String,Object>> markers=symbols.stream().filter(row->row.get("actual_startup_call_marker") instanceof Map<?,?>&&selectedEntry.wire().equals(Json.object(row.get("actual_startup_call_marker")).get("actual_startup_entry_ref"))).toList();require(markers.size()==2,"Actual startup private call marker population unavailable");
        Map<String,Object> before=oneMarker(markers,"BEFORE"),after=oneMarker(markers,"AFTER"),authority=Json.object(before.get("actual_startup_call_marker")),afterAuthority=Json.object(after.get("actual_startup_call_marker"));String object=Json.text(before.get("object_id"));
        for(String key:List.of("actual_startup_entry_ref","actual_startup_call_plan_ref","actual_startup_callee_symbol_id","actual_startup_main_symbol_id"))require(Objects.equals(authority.get(key),afterAuthority.get(key)),"Actual paired startup marker source differs");require(object.equals(after.get("object_id")),"Actual paired startup markers belong to different objects");
        String entryId=Json.text(authority.get("actual_startup_callee_symbol_id")),mainId=Json.text(authority.get("actual_startup_main_symbol_id"));Map<String,Object> entrySymbol=linkedSymbol(symbols,object,entryId),mainSymbol=linkedSymbol(symbols,object,mainId);require("main".equals(mainSymbol.get("native_name")),"Actual executable C main symbol differs");
        long lower=R8Budget.unsigned(before.get("linked_address")),upper=R8Budget.unsigned(after.get("linked_address")),entryVirtual=R8Budget.unsigned(entrySymbol.get("linked_address")),mainVirtual=R8Budget.unsigned(mainSymbol.get("linked_address")),mainBytes=R8Budget.unsigned(mainSymbol.get("size_bytes"));
        require(lower>=mainVirtual&&upper>lower&&upper<=Math.addExact(mainVirtual,mainBytes)&&main.symbol("aic_startup_before_private_call",0).value()==lower&&main.symbol("aic_startup_after_private_call",0).value()==upper,"Actual placed startup call markers escape selected C main");
        String entryName=Json.text(entrySymbol.get("native_name"));require(main.symbol(entryName,2).value()==entryVirtual,"Actual selected private entry symbol differs");
        List<Map<String,Object>> relocs=Json.array(contribution.get("relocations")).stream().map(Json::object).filter(row->object.equals(row.get("object_id"))&&entryId.equals(row.get("target_id"))&&"STATIC_FIELD_OBSERVED".equals(row.get("state"))&&row.get("linked_field_address")!=null&&R8Budget.unsigned(row.get("linked_field_address"))>=lower&&R8Budget.unsigned(row.get("linked_field_address"))<upper).toList();require(relocs.size()==1,"Actual startup private call relocation absent or ambiguous");
        Map<String,Object> relocation=relocs.get(0);boolean x64=profile==R8Product.Target.T_LX;boolean callRelocation=switch(profile){case T_LX->Set.of("R_X86_64_PLT32","R_X86_64_PC32").contains(relocation.get("kind"));case T_LA->"R_AARCH64_CALL26".equals(relocation.get("kind"));case T_LR->Set.of("R_RISCV_CALL","R_RISCV_CALL_PLT").contains(relocation.get("kind"));default->false;};require(callRelocation,"Actual startup private call encoding relocation differs");require(Long.toString(entryVirtual).equals(relocation.get("actual_target_address")),"Actual startup private call linked target differs");
        long callVirtual=R8Budget.unsigned(relocation.get("linked_field_address"))-(x64?1:0);int extent=R8LinuxSyscallTrace.callExtent(profile);long afterVirtual=Math.addExact(callVirtual,extent);require(callVirtual>=lower&&afterVirtual<=upper,"Actual startup private call falls outside selected markers");
        List<Vma> current=maps(gate.mappings());Loaded loaded=loaded(main,current,page,linkMaps);long callAddress=Math.addExact(loaded.bias(),callVirtual),continuation=Math.addExact(loaded.bias(),afterVirtual),entryAddress=Math.addExact(loaded.bias(),entryVirtual);
        long file=main.file(callVirtual,extent);byte[] code=Arrays.copyOfRange(main.in.bytes,Math.toIntExact(file),Math.toIntExact(file+extent));long branch=R8LinuxSyscallTrace.decodeCallTarget(profile,callAddress,code);
        require(branch==entryAddress&&Arrays.equals(code,gate.read(callAddress,extent)),"Actual startup call instruction does not target exact selected private entry");byte[] afterCode=main.instructions(afterVirtual,profile),entryCode=main.instructions(entryVirtual,profile);Vma callerMap=main.fileMapping(current,loaded.bias(),callVirtual,extent,"r-xp"),entryMap=main.fileMapping(current,loaded.bias(),entryVirtual,entryCode.length,"r-xp");require(main.fileMapping(current,loaded.bias(),afterVirtual,afterCode.length,"r-xp").equals(callerMap),"Actual startup call continuation VMA differs");
        ContentRef privatePlan=ContentRef.read(authority.get("actual_startup_call_plan_ref"));var privateRecord=read.apply(privatePlan);require(selectedEntry.wire().equals(privateRecord.get("entry_ref"))&&plan.get("signature_ref").equals(privateRecord.get("signature_ref")),"Actual startup selected private CallPlan differs");
        List<Map<String,Object>> plans=Json.array(contribution.get("immutable_private_call_plans")).stream().map(Json::object).filter(row->object.equals(row.get("object_id"))&&privatePlan.wire().equals(row.get("call_plan_ref"))&&"READ_ONLY_BYTES_OBSERVED".equals(row.get("state"))).toList();require(plans.size()==1,"Actual startup immutable CallPlan mapping unavailable");var privateLink=plans.get(0);long planAddress=Math.addExact(loaded.bias(),R8Budget.unsigned(privateLink.get("linked_address")));ContentRef privateBytes=ContentRef.read(privateLink.get("plan_bytes_ref"));byte[] bytes=gate.read(planAddress,Math.toIntExact(privateBytes.sizeBytes()));var actualPlan=observePrivateCallPlan(target,gate.mappings(),planAddress,bytes,check);require(privatePlan.wire().equals(actualPlan.get("actual_call_plan_ref")),"Actual loaded startup CallPlan source differs");
        Ref call=gate.installNativeCall(new R8LinuxLinkMeter.NativeCallPlan(guarded(abi),guarded(main.ref),guarded(main.ref),guarded(selectedEntry),guarded(caller.contribution()),entryName,"aic_startup_before_private_call","aic_startup_after_private_call",callAddress,continuation,branch,entryAddress,code,afterCode,entryCode,callerMap.line(),entryMap.line(),entryMap.line(),0,request));
        List<Ref> loaderObservations=published.stream().filter(row->main.ref.wire().equals(row.get("actual_image_ref"))).map(row->Ref.read(row.get("actual_worker_observation_ref"))).toList();require(loaderObservations.size()==1,"Actual selected startup runtime TLS worker source unavailable");
        long mainAddress=Math.addExact(loaded.bias(),mainVirtual);byte[] mainCode=main.instructions(mainVirtual,profile);Vma mainMap=main.fileMapping(current,loaded.bias(),mainVirtual,mainCode.length,"r-xp");
        gate.installExecutableStartup(new R8LinuxStartupCallWitness(target,root,memory,runtime,guarded(abi),guarded(privatePlan),guarded(privateBytes),planAddress,call,loaderObservations.get(0),mainAddress,mainCode,mainMap.line()));
        return call;
    }
    private static Map<String,Object> oneMarker(List<Map<String,Object>> markers,String phase){List<Map<String,Object>> rows=markers.stream().filter(row->phase.equals(Json.object(row.get("actual_startup_call_marker")).get("native_startup_call_marker"))).toList();require(rows.size()==1&&Set.of("MAP_BYTES_OBSERVED","SYMBOL_BYTES_CORRELATED").contains(rows.get(0).get("state")),"Actual startup marker placement unresolved");return rows.get(0);}
    private static Map<String,Object> linkedSymbol(List<Map<String,Object>> symbols,String object,String id){List<Map<String,Object>> rows=symbols.stream().filter(row->object.equals(row.get("object_id"))&&id.equals(row.get("symbol_id"))&&Set.of("MAP_BYTES_OBSERVED","SYMBOL_BYTES_CORRELATED").contains(row.get("state"))).toList();require(rows.size()==1,"Actual startup linked symbol absent or ambiguous");return rows.get(0);}
    /** Read the actual loaded dynamic finalizer population before admitting the payload. */
    private static Ref installSharedFiniWitness(R8LinuxStartupCoordinator.Target target,Map<String,Object> request,List<Image> generated,long page,Map<Long,Long> linkMaps,Ref call,R8SymbolJson.Checkpoint check)throws IOException{
        if(!"SHARED_LIBRARY_CONSUMER".equals(request.get("artifact_kind")))return null;
        var local=target.local();var gate=target.gate();var profile=local.binding().grant().target();var s=local.supervisor();
        require(call!=null,"Actual shared export call installation unavailable");ContentRef selected=ContentRef.read(request.get("artifact_ref"));
        List<Image> matching=generated.stream().filter(image->selected.equals(image.ref)).toList();require(matching.size()==1,"Actual requested shared image missing or repeated");
        Image image=matching.get(0);List<Vma> current=maps(gate.mappings());Loaded loaded=loaded(image,current,page,linkMaps);
        Segment segment=image.dynamicSegment;long dynamicAddress=Math.addExact(loaded.bias(),segment.address());
        require(segment.fileBytes()>0&&segment.fileBytes()<=65536,"Actual shared dynamic population exceeds observation extent");
        require(current.stream().anyMatch(v->v.key().equals(image.key)&&v.mode().startsWith("r")&&v.covers(dynamicAddress,segment.fileBytes())&&v.offset()+dynamicAddress-v.start()==segment.offset()),"Actual shared dynamic mapping differs from requested image");
        byte[] dynamicReadback=gate.read(dynamicAddress,Math.toIntExact(segment.fileBytes()));Map<Long,Long> finiTags=new LinkedHashMap<>();Set<Long> relevant=Set.of(13L,26L,28L);boolean terminated=false;
        for(int at=0;at<dynamicReadback.length;at+=16){check.check();long tag=word(dynamicReadback,at),value=word(dynamicReadback,at+8);if(tag==0){terminated=true;break;}if(relevant.contains(tag))require(finiTags.putIfAbsent(tag,value)==null,"Actual shared fini tag repeats");}
        require(terminated,"Actual shared dynamic table terminator missing");Map<Long,Long> linkedTags=new LinkedHashMap<>();for(long tag:relevant)if(image.dynamic.containsKey(tag))linkedTags.put(tag,image.dynamic.get(tag));
        require(linkedTags.equals(finiTags),"Actual loaded fini dynamic tags differ from pinned shared ELF bytes");
        Ref dynamicRef=s.retainNativeWitnessBytes("linux-shared-fini-dynamic-readback","application/octet-stream",dynamicReadback);
        long extent=finiTags.getOrDefault(28L,0L),array=finiTags.getOrDefault(26L,0L);List<R8LinuxLinkMeter.FiniEntry> entries=new ArrayList<>();Ref arrayRef=null;long arrayAddress=0;
        require(extent>=0&&extent<=65536&&extent%8==0&&(extent==0||array>0),"Actual shared fini array geometry differs");
        if(extent>0){
            arrayAddress=Math.addExact(loaded.bias(),array);long file=image.file(array,extent);image.fileMapping(current,loaded.bias(),array,extent,"r--p");
            byte[] actual=gate.read(arrayAddress,Math.toIntExact(extent));arrayRef=s.retainNativeWitnessBytes("linux-shared-fini-array-readback","application/octet-stream",actual);Map<Long,Long> relocations=image.finiRelocations(array,extent,profile);
            for(long index=extent/8;index>0;){check.check();index--;long offset=index*8,slot=Math.addExact(array,offset);long virtual=relocations.getOrDefault(slot,image.in.u64(file+offset));
                require(virtual>0&&word(actual,Math.toIntExact(offset))==Math.addExact(loaded.bias(),virtual),"Actual relocated shared fini entry differs from pinned ELF source");
                entries.add(finiEntry(gate,image,current,loaded.bias(),profile,"FINI_ARRAY",Long.toString(index),virtual));}
        }
        long fini=finiTags.getOrDefault(13L,0L);if(fini!=0)entries.add(finiEntry(gate,image,current,loaded.bias(),profile,"FINI",null,fini));
        return gate.installSharedFini(new R8LinuxLinkMeter.SharedFiniPlan(guarded(selected),call,loaded.bias(),dynamicAddress,dynamicRef,arrayAddress,arrayRef,entries));
    }
    private static R8LinuxLinkMeter.FiniEntry finiEntry(R8LinuxGuard.NativeRootGate gate,Image image,List<Vma> current,long bias,R8Product.Target profile,String role,String index,long virtual)throws IOException{
        byte[] original=image.instructions(virtual,profile);long address=Math.addExact(bias,virtual);Vma mapping=image.fileMapping(current,bias,virtual,original.length,"r-xp");
        require(Arrays.equals(original,gate.read(address,original.length)),"Actual loaded shared fini instruction differs from pinned image");
        return new R8LinuxLinkMeter.FiniEntry(role,index,virtual,address,original,mapping.line());
    }
    private static Ref installIndependentCallWitness(R8LinuxStartupCoordinator.Target target,Map<String,Object> request,Map<String,Object> runner,R8NativeRunnerPreparation.LinkedImage caller,List<Image> generated,long page,Map<Long,Long> linkMaps,Function<ContentRef,Map<String,Object>> read,R8SymbolJson.Checkpoint check)throws IOException{
        var local=target.local();var s=local.supervisor();var gate=target.gate();var profile=local.binding().grant().target();ContentRef abi=ContentRef.read(runner.get("abi_witness_plan_ref"));s.verifyNativeAdmissionReference(guarded(abi));Map<String,Object> plan=read.apply(abi);
        if(!"ACTUAL_NATIVE_CONSUMER_WITNESS_PLAN".equals(plan.get("kind")))return null;
        check.check();require(profile.id.equals(plan.get("target_id")),"Actual independent native consumer target differs");
        ContentRef source=ContentRef.read(plan.get("actual_caller_source_ref")),object=ContentRef.read(plan.get("actual_caller_object_ref"));s.verifyNativeAdmissionReference(guarded(source));s.verifyNativeAdmissionReference(guarded(object));Map<String,Object> actualSource=read.apply(source);
        require("ACTUAL_NATIVE_CONSUMER_SOURCE".equals(actualSource.get("kind"))&&local.binding().plan().identity().equals(actualSource.get("identity"))&&request.get("artifact_ref").equals(actualSource.get("original_artifact_ref")),"Actual caller source and exact requested artifact differ");
        ContentRef export=ContentRef.read(actualSource.get("actual_export_ref"));s.verifyNativeAdmissionReference(guarded(export));String exportName=Json.text(actualSource.get("native_export_name")),beforeName=Json.text(plan.get("before_call_symbol")),afterName=Json.text(plan.get("after_call_symbol"));
        require("aic_consumer_before_call".equals(beforeName)&&"aic_consumer_after_call".equals(afterName),"Actual independent caller witness symbol population differs");
        Map<String,Object> contribution=read.apply(caller.contribution());List<Map<String,Object>> objects=Json.array(contribution.get("actual_staged_objects")).stream().map(Json::object).filter(row->object.wire().equals(row.get("original_object_ref"))).toList();require(objects.size()==1,"Actual independent caller object contribution unavailable");String objectId=Json.text(objects.get(0).get("object_id"));
        Image main=generated.get(0);List<Vma> current=maps(gate.mappings());Loaded loadedMain=loaded(main,current,page,linkMaps);Symbol before=main.symbol(beforeName,0),after=main.symbol(afterName,0);verifyCallLabel(contribution,objectId,beforeName,before.value());verifyCallLabel(contribution,objectId,afterName,after.value());
        int extent=R8LinuxSyscallTrace.callExtent(profile);require(after.value()==Math.addExact(before.value(),extent),"Actual independent caller call and continuation do not delimit the adopted direct call encoding");
        long callAddress=Math.addExact(loadedMain.bias(),before.value()),continuation=Math.addExact(loadedMain.bias(),after.value());long file=main.file(before.value(),extent);byte[] callCode=Arrays.copyOfRange(main.in.bytes,Math.toIntExact(file),Math.toIntExact(file+extent));require(Arrays.equals(callCode,gate.read(callAddress,extent)),"Actual loaded independent call instruction differs from linked bytes");
        long branchTarget=R8LinuxSyscallTrace.decodeCallTarget(profile,callAddress,callCode);
        Vma callerMap=main.fileMapping(current,loadedMain.bias(),before.value(),extent,"r-xp");byte[] afterCode=main.instructions(after.value(),profile);main.fileMapping(current,loadedMain.bias(),after.value(),afterCode.length,"r-xp");require(Arrays.equals(afterCode,gate.read(continuation,afterCode.length)),"Actual loaded post-call instruction differs");
        boolean shared="SHARED_LIBRARY_CONSUMER".equals(request.get("artifact_kind"));ContentRef original=ContentRef.read(request.get("artifact_ref"));Image exportImage=main;ContentRef targetContribution=caller.contribution();long linkedExport;
        if(shared){List<Image> exact=generated.stream().filter(image->image.ref.equals(original)).toList();require(exact.size()==1,"Actual requested shared export image unavailable");exportImage=exact.get(0);var selected=R8NativeRunnerPreparation.validateSharedConsumer(read.apply(ContentRef.read(request.get("consumer_ref"))),caller,original,abi,profile,local.binding().plan().identity(),read);targetContribution=selected.contribution();
            List<Map<String,Object>> rows=Json.array(read.apply(targetContribution).get("public_export_bindings")).stream().map(Json::object).filter(row->exportName.equals(row.get("native_name"))&&"OBSERVED".equals(row.get("state"))).toList();require(rows.size()==1,"Actual shared export contribution is absent or repeated");linkedExport=R8Budget.unsigned(rows.get(0).get("selected_linked_address"));
        }else{List<Map<String,Object>> originalInputs=Json.array(contribution.get("actual_relocatable_inputs")).stream().map(Json::object).filter(row->original.wire().equals(row.get("artifact_ref"))&&"OBSERVED".equals(row.get("state"))).toList();require(originalInputs.size()==1,"Actual original relocatable consumer contribution absent");List<Map<String,Object>> rows=Json.array(originalInputs.get(0).get("actual_linked_symbols")).stream().map(Json::object).filter(row->exportName.equals(row.get("native_name"))).distinct().toList();require(rows.size()==1,"Actual selected original relocatable export absent or repeated");linkedExport=R8Budget.unsigned(rows.get(0).get("linked_address"));}
        Loaded loadedExport=loaded(exportImage,current,page,linkMaps);Symbol exported=exportImage.symbol(exportName,2);require(exported.value()==linkedExport,"Actual loaded export symbol differs from exact original contribution");long exportAddress=Math.addExact(loadedExport.bias(),exported.value());byte[] exportCode=exportImage.instructions(exported.value(),profile);Vma targetMap=exportImage.fileMapping(current,loadedExport.bias(),exported.value(),exportCode.length,"r-xp");require(Arrays.equals(exportCode,gate.read(exportAddress,exportCode.length)),"Actual selected export source instruction differs");
        require(shared||branchTarget==exportAddress,"Actual linked relocatable consumer call does not target original export");List<Vma> branchMaps=current.stream().filter(map->map.mode().equals("r-xp")&&map.covers(branchTarget,1)&&(map.key().equals(main.key)||map.key().equals(targetMap.key()))).toList();require(branchMaps.size()==1,"Actual call branch target is outside exact caller or export image");
        s.verifyNativeAdmissionReference(guarded(targetContribution));long stackBytes=R8LinuxNativeAbiWitness.stackExtent(plan);
        return gate.installNativeCall(new R8LinuxLinkMeter.NativeCallPlan(guarded(abi),guarded(main.ref),guarded(exportImage.ref),guarded(export),guarded(targetContribution),exportName,beforeName,afterName,callAddress,continuation,branchTarget,exportAddress,callCode,afterCode,exportCode,callerMap.line(),targetMap.line(),branchMaps.get(0).line(),stackBytes,request));
    }
    private static void verifyCallLabel(Map<String,Object> contribution,String object,String name,long address){List<Map<String,Object>> rows=Json.array(contribution.get("symbols")).stream().map(Json::object).filter(row->object.equals(row.get("object_id"))&&name.equals(row.get("native_name"))&&Set.of("MAP_BYTES_OBSERVED","SYMBOL_BYTES_CORRELATED").contains(row.get("state"))).toList();require(rows.size()==1&&R8Budget.unsigned(rows.get(0).get("linked_address"))==address,"Actual native call witness symbol is outside independent caller contribution");}
    private static Ref bindServiceCallbacks(R8LinuxStartupCoordinator.Target target,List<Image> generated,long page,Map<Long,Long> linkMaps,R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,R8NativeRuntimeTablesBootstrap.WorkerRoot root,List<R8LinuxServiceTerminalBootstrap.Installation> installations,R8LinuxServiceSourceAuthority.Pool serviceTokens,List<R8LinuxEntryIssuance.Issued> entryIssues,R8SymbolJson.Checkpoint check)throws IOException{
        var local=target.local();var supervisor=local.supervisor();var gate=target.gate();var profile=local.binding().grant().target();Set<Long> sites=new HashSet<>();
        if(installations.isEmpty()){require(local.startupSources().services().isEmpty()&&serviceTokens==null,"Actual service callback population incomplete");return supervisor.retainMetadata("linux-native-service-callback-installation",gate.installServiceCallbacks(List.of(),null));}
        R8EffectBroker.Lease lease=gate.serviceLease();require(serviceTokens!=null&&local.lease().leaseId().equals(lease.id),"Actual service continuation backing or lease unavailable");
        var registry=new R8NativeServiceEvidenceRegistry(supervisor,local.binding(),local.lease());var backend=new R8LinuxServiceEffects(supervisor,target,lease,registry);
        var authority=new R8LinuxServiceSourceAuthority(target,lease,registry,backend,memory,runtime,root,serviceTokens,entryIssues,gate.serviceDeadline());
        List<R8LinuxLinkMeter.ServiceCallback> callbacks=new ArrayList<>();
        for(var installation:installations){
            check.check();var site=installation.site().source();require(sites.add(site.numericId())&&site.equals(local.startupSources().services().get(site.numericId())),"Actual callback installation differs from retained service population");
            var callback=Objects.requireNonNull(installation.callback());supervisor.verifyControllerNativeProof(installation.physicalRegistration());
            List<Image> matching=generated.stream().filter(image->image.symbols.getOrDefault(callback.symbolName(),Set.of()).stream().anyMatch(symbol->symbol.type()==2)).toList();require(matching.size()==1,"Actual retained service callback function is absent or repeated across linked images");
            Image image=matching.get(0);List<Vma> current=maps(gate.mappings());Loaded loaded=loaded(image,current,page,linkMaps);Symbol function=image.symbol(callback.symbolName(),2);
            long address=Math.addExact(loaded.bias(),function.value());byte[] original=image.instructions(function.value(),profile);Vma callbackMap=image.fileMapping(current,loaded.bias(),function.value(),original.length,"r-xp");require(Arrays.equals(original,gate.read(address,original.length)),"Actual linked service callback first instruction differs");
            String planId="native-service-adapter-plan-"+Archive.sha256((profile.id+"/"+site.module().moduleId()+"/"+callback.registration().artifactId()).getBytes(StandardCharsets.UTF_8));
            String nativePlan="aic_immutable_"+Archive.sha256(planId.getBytes(StandardCharsets.UTF_8));Symbol plan=image.symbol(nativePlan,1);require(plan.size()==160,"Actual immutable service adapter plan symbol extent differs");long planAddress=Math.addExact(loaded.bias(),plan.value());
            image.fileMapping(current,loaded.bias(),plan.value(),plan.size(),"r--p");supervisor.verifyNativeAdmissionReference(callback.immutablePlan());require(Arrays.equals(gate.read(planAddress,160),supervisor.readNativeAdmissionBytes(callback.immutablePlan())),"Actual mapped immutable service adapter HelperPlan differs");
            var regions=installation.site().regions();
            var placement=new R8LinuxServiceCallback.Placement(address,new R8LinuxServiceCallback.Region(root.context().longValueExact(),112),new R8LinuxServiceCallback.Region(planAddress,160),callbackRegion(regions,R8LinuxServiceRuntimeRoot.Role.ADAPTER_ARGUMENTS),callbackRegion(regions,R8LinuxServiceRuntimeRoot.Role.ADAPTER_ARGUMENT_BITMAP),callbackRegion(regions,R8LinuxServiceRuntimeRoot.Role.ADAPTER_RESULT),callbackRegion(regions,R8LinuxServiceRuntimeRoot.Role.ADAPTER_RESULT_BITMAP),local.binding().runtime().runtimeInstance());
            R8LinuxServiceCallback.Bound bound=R8LinuxServiceCallback.bind(supervisor,site,callback.symbolId(),address,placement,profile);
            Map<String,Object> attrs=Json.object(Json.object(supervisor.readNativeAdmissionContent(site.attributes()).get("source_syntax")).get("attrs"));Map<String,Object> budget=Json.object(attrs.getOrDefault("declared_limit",attrs.get("budget_ref")));String effect=Json.text(budget.get("effect_permission_ref"));
            require(lease.reservation.effects().keySet().stream().anyMatch(key->key.effectId().equals(effect)&&key.serviceId().equals(site.service())),"Actual selected service has no protected effect reservation");
            var controller=new R8LinuxServiceCallback.Controller(target,lease,registry,backend,installation,bound,authority,gate.serviceDeadline());
            callbacks.add(new R8LinuxLinkMeter.ServiceCallback(bound.name(),address,original,callbackMap.line(),controller.writable(),Set.of(effect),controller));
            supervisor.retainMetadata("linux-native-service-callback-linked-binding",Json.obj("kind","ACTUAL_LINUX_NATIVE_SERVICE_CALLBACK_LINKED_BINDING","identity",local.binding().plan().identity(),"lease_id",local.lease().leaseId(),"actual_physical_registration_ref",installation.physicalRegistration().wire(),"source_site",Long.toString(site.numericId()),"actual_loaded_image_ref",image.ref.wire(),"actual_callback_symbol",bound.symbol(),"actual_callback_address",Long.toString(address),"actual_callback_mapping",callbackMap.line(),"actual_immutable_plan_address",Long.toString(planAddress),"actual_immutable_plan_ref",callback.immutablePlan().wire(),"actual_callback_frames_verified",true,"dispatch_state","HANDLER_BOUND","payload_unstarted",true));
        }
        require(sites.equals(local.startupSources().services().keySet()),"Actual service callback installation population incomplete");
        return supervisor.retainMetadata("linux-native-service-callback-installation",gate.installServiceCallbacks(callbacks,backend,entryIssues));
    }
    private static R8LinuxServiceCallback.Region callbackRegion(Map<R8LinuxServiceRuntimeRoot.Role,R8LinuxServiceRuntimeRoot.Backing> regions,R8LinuxServiceRuntimeRoot.Role role){var backing=regions.get(role);require(backing!=null,"Actual service callback protected frame or bitmap absent: "+role);var region=backing.region();return new R8LinuxServiceCallback.Region(region.address().longValueExact(),region.bytes());}
    private static void require(boolean ok,String why){if(!ok)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",why);}
}
