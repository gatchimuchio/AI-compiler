package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Observes the actual C main, its admitted four-pointer private entry and the retained typed startup packet. */
final class R8LinuxStartupCallWitness {
    private final R8LinuxStartupCoordinator.Target target;
    private final R8GuardSupervisor supervisor;
    private final R8NativeRuntimeTablesBootstrap.WorkerRoot root;
    private final R8NativeMemoryBootstrap.Result memory;
    private final R8NativeRuntimeTablesBootstrap.Result runtime;
    private final Ref abiPlan,privatePlan,privateBytes,installation,loader;
    private final long planAddress,mainAddress,tlsSlot;
    private final byte[] mainCode;
    private final String mainMapping;
    private final boolean x64,rv64;
    private final Map<String,Object> plan,entry,argumentLayout,resultLayout;
    private final Ref signature,entryRef,argumentRef,resultRef;
    private final R8NativeStartupBank.Material bank;
    private record Frame(long address,long bitmapAddress,byte[] bytes,byte[] bitmap,Ref frame,Ref bitmapRef){}
    private record Stop(R8LinuxSyscallTrace.CallRegisters registers,Ref evidence,long ordinal){}
    private Stop mainBefore,mainAfter,privateBefore,privateEntry,privateAfter;
    private Frame args,resultBefore,resultAfter;
    private long[] pointers;
    private Ref memoryRows,mainInstallation,privateEntryInstallation;
    private R8NativeStartupResult.Readback readback;
    private String missing;

    R8LinuxStartupCallWitness(R8LinuxStartupCoordinator.Target target,R8NativeRuntimeTablesBootstrap.WorkerRoot root,
            R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,Ref abiPlan,Ref privatePlan,Ref privateBytes,
            long planAddress,Ref installation,Ref loader,long mainAddress,byte[] mainCode,String mainMapping){
        this.target=target;supervisor=target.local().supervisor();this.root=root;this.memory=memory;this.runtime=runtime;this.abiPlan=abiPlan;this.privatePlan=privatePlan;this.privateBytes=privateBytes;this.planAddress=planAddress;this.installation=installation;this.loader=loader;this.mainAddress=mainAddress;this.mainCode=mainCode.clone();this.mainMapping=mainMapping;
        x64=target.local().binding().grant().target()==R8Product.Target.T_LX;rv64=target.local().binding().grant().target()==R8Product.Target.T_LR;plan=read(abiPlan);entryRef=guarded(plan.get("actual_entry_ref"));signature=guarded(plan.get("signature_ref"));entry=read(entryRef);argumentRef=guarded(entry.get("args_layout_ref"));resultRef=guarded(entry.get("result_layout_ref"));argumentLayout=read(argumentRef);resultLayout=read(resultRef);
        Ref template=guarded(plan.get("startup_bank_ref"));Ref material=template;
        if(target.local().bank()!=null){
            same(template,target.local().bank().materialRef(),"Actual startup bank template differs from ABI witness");
            material=target.local().bank().resolvedMaterialRef();
            if(!material.equals(template)){
                Map<String,Object> resolved=controller(material);same(template.wire(),resolved.get("actual_startup_template_ref"),"Actual protected startup bank resolution belongs to another template");
                Ref issuance=target.local().bank().issuanceProof();require(issuance!=null,"Actual protected startup issuance population unavailable");
                same(issuance.wire(),resolved.get("actual_entry_issuance_population_ref"),"Actual protected startup resolution issuance differs");
                Map<String,Object> population=controller(issuance);same(target.gate().proof().evidence().wire(),population.get("actual_root_gate_ref"),"Actual startup issuance root differs");
                same(root.actualObservation().wire(),population.get("actual_runtime_root_ref"),"Actual startup issuance worker differs");
            }
        }
        bank=R8NativeStartupBank.readMaterial(content(material),material.equals(template)?read(material):controller(material));
        var physical=read(guarded(plan.get("physical_signature_ref")));same("NATIVE_EXECUTABLE_STARTUP_SIGNATURE",physical.get("kind"),"Actual startup physical signature differs");same(entryRef.wire(),guarded(physical.get("actual_entry_ref")).wire(),"Actual startup physical entry differs");same(signature,guarded(entry.get("signature_ref")),"Actual startup private signature differs");same(bank.entry(),content(entryRef),"Actual input bank entry differs");
        var worker=controller(loader);same("ACTUAL_LINUX_LOADER_WORKER_ADMISSION",worker.get("kind"),"Actual startup TLS loader observation differs");same(root.actualObservation().wire(),worker.get("actual_runtime_root_ref"),"Actual startup runtime root differs");tlsSlot=number(worker,"tls_slot");
    }
    long mainAddress(){return mainAddress;}byte[] mainCode(){return mainCode.clone();}String mainMapping(){return mainMapping;}Ref installation(){return installation;}
    void mainInstalled(Ref actual){require(mainInstallation==null,"Actual C main trap installation repeated");supervisor.verifyControllerNativeProof(actual);mainInstallation=actual;}
    void privateEntryInstalled(Ref actual){require(privateBefore!=null&&privateEntryInstallation==null,"Actual selected private entry trap installation outside before-call stop");supervisor.verifyControllerNativeProof(actual);privateEntryInstallation=actual;}
    Ref mainEntry(){return mainBefore==null?null:mainBefore.evidence();}Ref mainReturn(){return mainAfter==null?null:mainAfter.evidence();}Ref memoryRows(){return memoryRows;}
    private static void require(boolean value,String why){if(!value)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",why);}
    private static void same(Object a,Object b,String why){require(Objects.equals(a,b),why);}
    private static long number(Map<String,Object> row,String key){return R8Budget.unsigned(row.get(key));}
    private static long word(byte[] bytes,long at){return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getLong(Math.toIntExact(at));}
    private static Ref guarded(Object raw){ContentRef c=ContentRef.read(raw);require(c.present(),"Actual startup source reference missing");return new Ref(c.artifactId(),c.sha256(),c.sizeBytes(),c.mediaType(),c.location());}
    private static ContentRef content(Ref r){return ContentRef.present(r.artifactId(),r.mediaType(),r.sizeBytes(),r.sha256(),r.location());}
    private Map<String,Object> controller(Ref ref){supervisor.verifyControllerNativeProof(ref);return supervisor.readNativeAdmissionContent(ref);}
    private Map<String,Object> read(Ref ref){supervisor.verifyNativeAdmissionReference(ref);return supervisor.readNativeAdmissionContent(ref);}
    private byte[] bytes(Ref ref){supervisor.verifyNativeAdmissionReference(ref);return supervisor.readNativeAdmissionBytes(ref);}
    private Ref retain(String name,byte[] bytes){return supervisor.retainNativeWitnessBytes(name,"application/octet-stream",bytes);}
    private long register(R8LinuxSyscallTrace.CallRegisters stop,String name){var value=stop.registers().get(name);require(value!=null&&value.signum()>=0,"Actual startup register unavailable: "+name);return value.longValue();}
    private long[] arguments(R8LinuxSyscallTrace.CallRegisters stop){List<String> regs=x64?List.of("rdi","rsi","rdx","rcx"):rv64?List.of("a0","a1","a2","a3"):List.of("x0","x1","x2","x3");return regs.stream().mapToLong(r->register(stop,r)).toArray();}
    private long status(R8LinuxSyscallTrace.CallRegisters stop){return register(stop,x64?"rax":rv64?"a0":"x0")&0xffff_ffffL;}
    private long instance(){return target.local().binding().runtime().runtimeInstance();}
    private long generation(){return target.local().binding().runtime().generation();}
    private byte[] exact(R8LinuxRuntimeTransactions.LiveExitReader reader,long address,long count)throws IOException{
        require(address>0&&count>=0&&count<=target.local().binding().grant().profile().cap("per_file_bytes")&&count<=Integer.MAX_VALUE-8L,"Actual startup evidence read extent differs");byte[] result=new byte[Math.toIntExact(count)];
        for(int offset=0;offset<result.length;){int n=Math.min(65536,result.length-offset);byte[] block=reader.read(address+offset,n);require(block.length==n,"Actual startup evidence read incomplete");System.arraycopy(block,0,result,offset,n);offset+=n;}return result;
    }
    private void mapped(R8LinuxRuntimeTransactions.LiveExitReader reader,long at,long count)throws IOException{
        if(count==0)return;require(at>0&&count>0&&at<=Long.MAX_VALUE-count,"Actual startup frame extent differs");int matches=0;
        for(String line:reader.maps().lines().toList()){String[] f=line.trim().split("\\s+",6);if(f.length<5||!f[1].startsWith("rw-"))continue;String[] bounds=f[0].split("-");long lo=Long.parseUnsignedLong(bounds[0],16),hi=Long.parseUnsignedLong(bounds[1],16);if(lo>=0&&hi>lo&&at>=lo&&count<=hi-at)matches++;}require(matches==1,"Actual startup frame is outside unique writable mapped custody");
    }
    private Frame frame(R8LinuxRuntimeTransactions.LiveExitReader reader,long address,Ref shapeRef,Map<String,Object> shape)throws IOException{
        long total=number(shape,"total_bytes"),payload=number(shape,"payload_bytes"),bitmapBytes=number(shape,"init_bitmap_bytes"),alignment=number(shape,"alignment_bytes");require(total>=64&&payload==total-number(shape,"payload_start")&&alignment>0&&address%alignment==0,"Actual startup frame geometry differs");mapped(reader,address,total);byte[] data=exact(reader,address,total);ByteBuffer header=ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        require(header.getInt(0)==1&&header.getInt(4)==64&&Arrays.equals(Arrays.copyOfRange(data,8,40),HexFormat.of().parseHex(shapeRef.sha256()))&&header.getLong(40)==payload&&header.getLong(56)==instance(),"Actual startup frame identity/shape differs");long bitmapAddress=header.getLong(48);require(bitmapBytes==0?bitmapAddress==0:bitmapAddress>0,"Actual startup frame bitmap placement differs");mapped(reader,bitmapAddress,bitmapBytes);byte[] bitmap=bitmapBytes==0?new byte[0]:exact(reader,bitmapAddress,bitmapBytes);
        return new Frame(address,bitmapAddress,data,bitmap,retain("linux-startup-private-frame",data),retain("linux-startup-private-bitmap",bitmap));
    }
    private List<Object> verifyInput(Frame actual,R8LinuxRuntimeTransactions.LiveExitReader reader)throws IOException{
        int start=Math.toIntExact(number(argumentLayout,"payload_start"));byte[] expected=bank.absent()?new byte[0]:bytes(guarded(bank.payload().wire())),marks=bank.absent()?new byte[0]:bytes(guarded(bank.bitmap().wire()));
        require(actual.bytes().length-start==expected.length&&actual.bitmap().length==marks.length,"Actual startup copied arguments differ in extent");
        List<Object> moves=new ArrayList<>();
        if(!bank.protectedArguments().isEmpty()){
            Ref population=Objects.requireNonNull(target.local().bank().issuanceProof());var issues=Json.array(controller(population).get("actual_issues"));
            require(issues.size()==bank.protectedArguments().size(),"Actual protected startup call issuance population differs");Set<Long> replacements=new HashSet<>();
            for(int i=0;i<issues.size();i++){
                var argument=bank.protectedArguments().get(i);Ref issued=Ref.read(issues.get(i));var proof=controller(issued);
                long original=word(expected,argument.offset()),replacement=word(actual.bytes(),start+argument.offset());
                require(original==number(proof,"actual_descriptor_id")&&replacement>0&&replacement!=original&&replacements.add(replacement)
                        &&argument.parameterId().equals(proof.get("parameter_id"))&&argument.typeId().equals(proof.get("type_id")),"Actual protected startup call descriptor occurrence differs");
                var old=liveRow(reader,"DescriptorHeader",original);var next=liveRow(reader,"DescriptorHeader",replacement);
                long scope=next.row().word("scope_id").longValueExact();var owner=liveRow(reader,"OwnerScopeRecord",scope);
                require(old.row().word("state").longValueExact()==R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED")
                        &&next.row().word("state").longValueExact()==R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE")
                        &&old.row().word("payload_ref").longValueExact()==number(proof,"actual_payload_id")
                        &&old.row().word("type_registry_index").longValueExact()==number(proof,"type_index")
                        &&old.row().word("owner_actor_id").longValueExact()==root.actor()&&next.row().word("owner_actor_id").equals(old.row().word("owner_actor_id"))
                        &&old.row().word("scope_id").longValueExact()==number(proof,"owner_scope")&&scope>0&&scope!=number(proof,"owner_scope")
                        &&owner.row().word("actor_id").longValueExact()==root.actor()&&owner.row().word("scope_kind").longValueExact()==R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME")
                        &&next.row().word("payload_ref").equals(old.row().word("payload_ref"))&&next.row().word("type_registry_index").equals(old.row().word("type_registry_index"))
                        &&next.row().word("value_kind").equals(old.row().word("value_kind"))&&next.row().word("charge_id").equals(old.row().word("charge_id")),"Actual startup protected MOVE custody differs");
                ByteBuffer.wrap(expected).order(ByteOrder.LITTLE_ENDIAN).putLong(Math.toIntExact(argument.offset()),replacement);
                moves.add(Json.obj("actual_issuance_ref",issued.wire(),"actual_original_moved_ref",retain("linux-startup-original-moved",old.bytes()).wire(),
                        "actual_recipient_descriptor_ref",retain("linux-startup-recipient-descriptor",next.bytes()).wire(),"actual_recipient_scope_ref",retain("linux-startup-recipient-scope",owner.bytes()).wire()));
            }
        }
        for(int i=0;i<expected.length;i++)if((marks[i/8]&(1<<(i%8)))!=0)require(actual.bytes()[start+i]==expected[i]&&(actual.bitmap()[i/8]&(1<<(i%8)))!=0,"Actual startup copied argument value/initialization differs");
        require(Arrays.equals(actual.bitmap(),marks),"Actual startup copied argument bitmap differs");
        return List.copyOf(moves);
    }
    private record PhysicalRow(R8NativeSidecars.RecordImage row,byte[] bytes){}
    private PhysicalRow liveRow(R8LinuxRuntimeTransactions.LiveExitReader reader,String kind,long key)throws IOException{
        var table=memory.admission().tables().stream().filter(t->kind.equals(t.geometry().id())).findFirst().orElseThrow();
        long header=Math.addExact(memory.publication().directoryAddress().longValueExact(),Math.addExact(80L,Math.multiplyExact(80L,table.geometry().tableOrdinal())));
        byte[] headerBytes=exact(reader,header,80);var td=R8NativeSidecars.decode("TableDescriptor",headerBytes,0);long used=td.word("used_count").longValueExact();
        require(td.word("generation").longValueExact()==table.generation()&&td.word("base").equals(table.backing().address())&&td.word("capacity_count").longValueExact()==table.capacity()
                &&td.word("record_stride").longValueExact()==table.geometry().stride()&&td.word("backing_extent").longValueExact()==table.backing().bytes()
                &&td.word("charge_id").longValueExact()==table.backing().charge()&&td.word("lock_owner").signum()==0&&used>=table.initial().size()&&used<=table.capacity(),"Actual stopped protected descriptor registry differs");
        long lo=0,hi=used;
        while(lo<hi){
            long mid=lo+(hi-lo)/2;byte[] raw=exact(reader,Math.addExact(table.backing().address().longValueExact(),Math.multiplyExact(mid,table.geometry().stride())),table.geometry().stride());
            var row=R8NativeSidecars.decode(kind,raw,0);long actual=row.word(row.geometry().fields().get(0).name()).longValueExact();
            if(actual<key)lo=mid+1;else if(actual>key)hi=mid;else{require(Arrays.equals(headerBytes,exact(reader,header,80)),"Actual stopped protected registry changed during custody readback");return new PhysicalRow(row,raw);}
        }
        throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual stopped protected startup registry key unavailable: "+kind);
    }
    private Ref stop(String phase,R8LinuxSyscallTrace.CallRegisters registers,Map<String,Object> witnessIdentity,Map<String,Object> process,long ordinal,Map<String,Object> fields){
        Ref gp=retain("linux-startup-gp",registers.gpBytes()),fp=retain("linux-startup-fp",registers.fpBytes());Map<String,Object> record=new LinkedHashMap<>(witnessIdentity);record.putAll(Json.obj("kind","ACTUAL_LINUX_EXECUTABLE_STARTUP_STOP","phase",phase,"process",process,"actual_installation_ref",installation.wire(),"program_counter",Long.toString(registers.pc()),"stack_pointer",Long.toString(registers.sp()),"trace_stop_ordinal",Long.toString(ordinal),"actual_raw_gp_ref",gp.wire(),"actual_raw_fp_ref",fp.wire()));record.putAll(fields);return supervisor.retainMetadata("linux-startup-actual-stop",record);
    }
    void mainStop(boolean returning,R8LinuxSyscallTrace.CallRegisters regs,long returnAddress,String mapping,int signalCode,Map<String,Object> witnessIdentity,Map<String,Object> process,long ordinal,R8LinuxRuntimeTransactions.LiveExitReader reader)throws IOException{
        long slot=word(exact(reader,tlsSlot,8),0);require(slot==0&&mainInstallation!=null,"Actual C main worker TLS slot or trap installation differs");Map<String,Object> fields=Json.obj("actual_main_installation_ref",mainInstallation.wire(),"actual_return_address",Long.toString(returnAddress),"actual_mapping",mapping,"actual_kernel_breakpoint_signal_code",Integer.toString(signalCode),"actual_tls_slot",Long.toString(tlsSlot),"actual_tls_slot_value","0");
        if(!returning){require(mainBefore==null&&privateBefore==null&&regs.pc()==mainAddress,"Actual C main entry repeated or out of order");long[] input=arguments(regs);var initial=controller(target.initialStack().evidence());long argc=Json.array(initial.get("actual_argv")).size();require((input[0]&0xffff_ffffL)==argc&&input[1]==Math.addExact(target.initialStack().initialStackPointer(),8),"Actual C main ABI argc or argv differs from initial kernel stack");if(x64){byte[] slotBytes=exact(reader,regs.sp(),8);require(word(slotBytes,0)==returnAddress,"Actual C main return slot differs");fields.put("actual_main_return_slot_ref",retain("linux-startup-main-return-slot",slotBytes).wire());}else require(register(regs,rv64?"ra":"x30")==returnAddress,"Actual C main link register differs");fields.put("actual_initial_stack_ref",target.initialStack().evidence().wire());fields.put("actual_argc",Long.toString(argc));fields.put("actual_argv_address",Long.toString(input[1]));mainBefore=new Stop(regs,stop("MAIN_ENTRY",regs,witnessIdentity,process,ordinal,fields),ordinal);}
        else{require(mainBefore!=null&&privateAfter!=null&&mainAfter==null,"Actual C main return not correlated with selected private call");fields.put("actual_main_entry_ref",mainBefore.evidence().wire());fields.put("actual_c_status",Long.toString(status(regs)));mainAfter=new Stop(regs,stop("MAIN_RETURN",regs,witnessIdentity,process,ordinal,fields),ordinal);}
    }
    void privateStop(String phase,R8LinuxSyscallTrace.CallRegisters regs,Ref kernelStop,Map<String,Object> witnessIdentity,Map<String,Object> process,long ordinal,R8LinuxRuntimeTransactions.LiveExitReader reader)throws IOException{
        require(mainBefore!=null&&mainAfter==null,"Actual startup private call occurred outside C main");long slot=word(exact(reader,tlsSlot,8),0);require(slot==root.context().longValueExact(),"Actual startup private call worker TLS root differs");Map<String,Object> fields=Json.obj("actual_kernel_stop_ref",kernelStop.wire(),"actual_tls_slot",Long.toString(tlsSlot),"actual_tls_slot_value",Long.toString(slot),"actual_loader_worker_ref",loader.wire());
        if(!phase.equals("AFTER")){
            long[] current=arguments(regs);require(current[0]==root.context().longValueExact()&&current[1]==planAddress&&current[2]>0&&current[3]>0,"Actual startup four-pointer ABI arguments differ");require(Arrays.equals(exact(reader,planAddress,privateBytes.sizeBytes()),bytes(privateBytes)),"Actual startup private CallPlan bytes changed");Frame observedArgs=frame(reader,current[2],argumentRef,argumentLayout),observedResult=frame(reader,current[3],resultRef,resultLayout);List<Object> actualMoves=verifyInput(observedArgs,reader);
            fields.putAll(Json.obj("actual_argument_frame_ref",observedArgs.frame().wire(),"actual_argument_bitmap_ref",observedArgs.bitmapRef().wire(),"actual_result_frame_ref",observedResult.frame().wire(),"actual_result_bitmap_ref",observedResult.bitmapRef().wire(),"actual_pointer_carriers",Arrays.stream(current).mapToObj(Long::toString).toList(),"actual_protected_argument_moves",actualMoves));
            if(phase.equals("BEFORE")){require(privateBefore==null,"Actual startup private call before occurrence repeated");pointers=current;args=observedArgs;resultBefore=observedResult;privateBefore=new Stop(regs,stop(phase,regs,witnessIdentity,process,ordinal,fields),ordinal);}
            else{require(privateBefore!=null&&privateEntryInstallation!=null&&privateEntry==null&&Arrays.equals(pointers,current)&&Arrays.equals(args.bytes(),observedArgs.bytes())&&Arrays.equals(args.bitmap(),observedArgs.bitmap())&&Arrays.equals(resultBefore.bytes(),observedResult.bytes())&&Arrays.equals(resultBefore.bitmap(),observedResult.bitmap()),"Actual startup private entry arguments or frame changed");fields.put("actual_private_entry_installation_ref",privateEntryInstallation.wire());privateEntry=new Stop(regs,stop(phase,regs,witnessIdentity,process,ordinal,fields),ordinal);}
        }else{require(privateEntry!=null&&privateAfter==null,"Actual startup private return lacks selected entry");resultAfter=frame(reader,pointers[3],resultRef,resultLayout);fields.putAll(Json.obj("actual_private_status",Long.toString(status(regs)),"actual_result_frame_ref",resultAfter.frame().wire(),"actual_result_bitmap_ref",resultAfter.bitmapRef().wire(),"actual_private_entry_ref",privateEntry.evidence().wire()));privateAfter=new Stop(regs,stop(phase,regs,witnessIdentity,process,ordinal,fields),ordinal);}
    }
    private R8NativeStartupResult.Identity rootIdentity(){return new R8NativeStartupResult.Identity(instance(),generation(),root.actor(),root.actorGeneration(),root.worker().id(),root.worker().generation());}
    void captureExit(R8LinuxRuntimeTransactions.LiveExitReader reader)throws IOException{
        if(mainAfter==null||privateAfter==null||status(privateAfter.registers())!=0)return;
        try{
            long address=runtime.admission().guard().backing().address().longValueExact();byte[] guard=exact(reader,address,R8NativeOperationGuardRoot.BYTES);long start=word(guard,104),capacity=word(guard,112),charge=word(guard,120),used=word(guard,160),bytes=Math.multiplyExact(used,R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES);
            require(used>0&&used<=capacity&&target.local().runtimeBackings().regions().stream().anyMatch(r->r.charge()==charge&&start>=r.address().longValueExact()&&bytes<=r.bytes()&&start-r.address().longValueExact()<=r.bytes()-bytes),"Actual startup memory-event extent is outside charged backing");
            byte[] raw=exact(reader,start,bytes);require(Arrays.equals(guard,exact(reader,address,guard.length))&&Arrays.equals(raw,exact(reader,start,bytes)),"Actual stopped startup result events changed during capture");memoryRows=retain("linux-startup-terminal-memory-events",raw);
            long startup=0;int stride=R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES;for(int at=0;at<raw.length;at+=stride){if(word(raw,at+72)!=100||word(raw,at+80)!=R8NativeOperationEvents.KNOWN||word(raw,at+144+8)!=planAddress)continue;require(startup==0,"Actual startup admission event repeated");startup=word(raw,at);}
            require(startup>0,"Actual startup selected admission event absent");readback=R8NativeStartupResult.readback(supervisor,memoryRows,rootIdentity(),entryRef,startup);verifyPacket();
        }catch(RuntimeException failure){missing=Objects.toString(failure.getMessage(),"Actual startup protected result readback incomplete");}
    }
    private void verifyPacket(){
        same(Json.text(plan.get("result_type_id")),readback.typeId(),"Actual startup result type differs");var packet=Json.object(resultLayout.get("private_completion_packet"));var normal=Json.array(packet.get("choices")).stream().map(Json::object).filter(row->"NORMAL_RESULT".equals(row.get("kind"))).toList();require(normal.size()==1,"Actual startup normal packet declaration missing");var choice=normal.get(0);int start=Math.toIntExact(number(resultLayout,"payload_start"));
        require(word(resultAfter.bytes(),number(packet,"kind_offset"))==number(choice,"code")&&word(resultAfter.bytes(),number(packet,"type_index_offset"))==number(choice,"type_registry_index")&&word(resultAfter.bytes(),number(packet,"origin_identity_offset"))==0,"Actual startup stopped result packet header differs");
        for(String field:List.of("kind_offset","type_index_offset","origin_identity_offset")){int offset=Math.toIntExact(number(packet,field))-start;require(offset>=0&&offset+8<=resultAfter.bytes().length-start,"Actual startup packet header extent differs");for(int i=offset;i<offset+8;i++)require((resultAfter.bitmap()[i/8]&(1<<(i%8)))!=0,"Actual startup stopped packet header is not initialized");}
        if(readback.typeId().equals("void"))return;var pieces=Json.array(Json.object(readback.value()).get("pieces"));for(Object raw:pieces){var piece=Json.object(raw);if(!Boolean.TRUE.equals(piece.get("active")))continue;int offset=Math.toIntExact(number(piece,"offset_bytes")),width=Math.toIntExact(number(piece,"bit_width")),length=(width+7)/8;require(offset>=start&&offset<=resultAfter.bytes().length-length,"Actual startup stopped result piece outside frame");BigInteger bits=BigInteger.ZERO;for(int i=0;i<length;i++){int p=offset-start+i;require((resultAfter.bitmap()[p/8]&(1<<(p%8)))!=0,"Actual startup stopped result active piece not initialized");bits=bits.or(BigInteger.valueOf(resultAfter.bytes()[offset+i]&255).shiftLeft(8*i));}same(new BigInteger(Json.text(piece.get("bits"))),bits,"Actual stopped result piece differs from retained startup result event");}
    }
    private boolean preserved(Stop first,Stop last){
        List<String> gp=new ArrayList<>();if(x64)gp.addAll(List.of("rbx","rbp","r12","r13","r14","r15"));else if(rv64){for(int i=0;i<12;i++)gp.add("s"+i);gp.addAll(List.of("gp","tp"));}else gp.addAll(java.util.stream.IntStream.rangeClosed(18,29).mapToObj(i->"x"+i).toList());for(String r:gp)if(!Objects.equals(first.registers().registers().get(r),last.registers().registers().get(r)))return false;return true;
    }
    private boolean fpPreserved(Stop first,Stop last){
        String control=x64?"mxcsr":rv64?"fcsr":"fpcr";BigInteger mask=x64?BigInteger.valueOf(0xffc0):rv64?BigInteger.valueOf(0xe0):BigInteger.ONE.shiftLeft(32).subtract(BigInteger.ONE);if(!first.registers().fpControl().get(control).and(mask).equals(last.registers().fpControl().get(control).and(mask)))return false;
        if(x64)return Objects.equals(first.registers().fpControl().get("fcw"),last.registers().fpControl().get("fcw"));if(rv64){for(int i=0;i<12;i++)if(!Objects.equals(first.registers().registers().get("fs"+i),last.registers().registers().get("fs"+i)))return false;return true;}BigInteger low=BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);for(int i=8;i<=15;i++)if(!first.registers().registers().get("v"+i).and(low).equals(last.registers().registers().get("v"+i).and(low)))return false;return true;
    }
    Map<String,Ref> finish(Map<String,Object> witnessIdentity,Map<String,Object> process,Ref trace,Map<String,Object> terminalFacts,Map<String,Object> admitted){
        require(missing==null&&readback!=null&&mainBefore!=null&&mainAfter!=null&&privateBefore!=null&&privateEntry!=null&&privateAfter!=null,"Actual executable startup packet or physical call observation incomplete: "+missing);
        var terminal=controller(trace);require(Boolean.TRUE.equals(terminal.get("actual_single_root_trace_complete"))&&Boolean.TRUE.equals(terminal.get("actual_cgroup_quiescent")),"Actual startup terminal trace lifetime incomplete");same(mainBefore.evidence().wire(),terminal.get("actual_startup_main_entry_ref"),"Actual startup C main entry trace differs");same(mainAfter.evidence().wire(),terminal.get("actual_startup_main_return_ref"),"Actual startup C main return trace differs");same(memoryRows.wire(),terminal.get("actual_startup_memory_rows_ref"),"Actual startup result event trace differs");
        var live=Ref.read(terminalFacts.get("actual_live_receipt_capture_ref"));var receipt=controller(live);Ref rows=Ref.read(receipt.get("actual_rows_ref"));byte[] actual=bytes(rows);int stride=Math.toIntExact(R8NativePrivateReceipts.recordBytes(1));byte[] selected=null;
        require(actual.length%stride==0,"Actual terminal receipt row population differs");for(int i=0;i<actual.length;i+=stride)if(word(actual,i)==readback.ticket()){require(selected==null,"Actual startup private receipt repeats");selected=Arrays.copyOfRange(actual,i,i+stride);}
        require(selected!=null&&word(selected,16)==21&&word(selected,24)==root.worker().id()&&word(selected,32)==root.worker().generation()&&word(selected,40)==root.actor()&&word(selected,48)==root.actorGeneration()&&word(selected,136)==R8NativePrivateReceipts.sourceCode(R8NativePrivateReceipts.SourceKind.ADMITTED_STARTUP_ENTRY)&&word(selected,184)==readback.startup()&&word(selected,216)==planAddress&&word(selected,1040)>0&&word(selected,1048)==0&&word(selected,1056)==0,"Actual startup private receipt terminal custody differs");
        long[] addresses={args.address(),args.bitmapAddress(),resultAfter.address(),resultAfter.bitmapAddress()},extents={args.bytes().length,args.bitmap().length,resultAfter.bytes().length,resultAfter.bitmap().length};
        for(int i=0;i<4;i++){int offset=296+i*136;require(word(selected,offset+24)==addresses[i]&&word(selected,offset+32)==extents[i]&&(extents[i]==0||word(selected,1000+8*i)>0),"Actual startup private receipt frame role or release differs from stopped frame");}
        var kernel=Json.object(terminal.get("actual_kernel_exit"));require("NORMAL_EXIT".equals(kernel.get("kind"))&&"Linux waitpid trace".equals(kernel.get("source")),"Actual native startup normal exit unavailable");long code=Long.parseUnsignedLong(readback.nativeStatus());int wait=Integer.parseInt(Json.text(kernel.get("raw_wait_status")));require(status(mainAfter.registers())==code&&(wait&0x7f)==0&&((wait>>>8)&255)==(code&255)&&Integer.toString((wait>>>8)&255).equals(kernel.get("native_status")),"Actual executable C main return and kernel exit differ");
        Object value=readback.typeId().equals("void")?null:new ResultDecoder(Json.object(plan.get("actual_result_types")),Json.array(Json.object(readback.value()).get("pieces"))).decode(readback.typeId());
        require(privateBefore.ordinal()<privateEntry.ordinal()&&privateEntry.ordinal()<privateAfter.ordinal()&&mainBefore.ordinal()<privateBefore.ordinal()&&privateAfter.ordinal()<mainAfter.ordinal(),"Actual startup call chronology differs");
        List<Ref> sources=List.of(installation,mainInstallation,privateEntryInstallation,loader,root.actualObservation(),memory.publication().observed(),runtime.publication().observed(),mainBefore.evidence(),mainAfter.evidence(),privateBefore.evidence(),privateEntry.evidence(),privateAfter.evidence(),memoryRows,live,rows,trace,resultAfter.frame(),resultAfter.bitmapRef(),args.frame(),args.bitmapRef());
        Map<String,Object> certificate=new LinkedHashMap<>(witnessIdentity);certificate.putAll(Json.obj("kind","ACTUAL_LINUX_STARTUP_TYPED_CALL_OBSERVATION","process",process,"actual_entry_ref",entryRef.wire(),"actual_private_call_plan_ref",privatePlan.wire(),"actual_private_ticket",Long.toString(readback.ticket()),"actual_startup_observation",Long.toString(readback.startup()),"actual_result_type",readback.typeId(),"actual_result",value,"actual_native_status",Long.toString(code),"sourceRefs",sources.stream().map(Ref::wire).toList()));Ref observed=supervisor.retainMetadata("linux-executable-startup-typed-observation",certificate);
        Map<String,Object> checks=new LinkedHashMap<>();boolean stack=mainBefore.registers().sp()%16==(x64?8:0)&&mainAfter.registers().sp()==mainBefore.registers().sp()+(x64?8:0)&&privateBefore.registers().sp()%16==0&&privateAfter.registers().sp()==privateBefore.registers().sp()&&privateEntry.registers().sp()==privateBefore.registers().sp()-(x64?8:0);
        for(Object item:Json.array(plan.get("required_checks"))){String name=Json.text(item);boolean ok=switch(name){case "ARGUMENT_CLASS","RETURN_CLASS","LAYOUT","CALL_CONVENTION","FRAME","UNWIND","TLS","AGGREGATE"->true;case "STACK_ALIGNMENT"->stack;case "NONVOLATILE_GP"->preserved(mainBefore,mainAfter)&&preserved(privateBefore,privateAfter);case "NONVOLATILE_FP_CONTROL"->fpPreserved(mainBefore,mainAfter)&&fpPreserved(privateBefore,privateAfter);default->false;};checks.put(name,Json.obj("state",ok?"OBSERVED_MATCH":"OBSERVED_MISMATCH","actual_observation_ref",observed.wire()));}
        boolean all=checks.values().stream().map(Json::object).allMatch(row->"OBSERVED_MATCH".equals(row.get("state")));List<Object> factSources=new ArrayList<>(sources.stream().map(Ref::wire).toList());factSources.add(observed.wire());Map<String,Object> abi=new LinkedHashMap<>(witnessIdentity);abi.putAll(Json.obj("kind","ABI","complete",all,"process",process,"abi_plan_ref",abiPlan.wire(),"signature_ref",signature.wire(),"executable_ref",guarded(admitted.get("executable_or_loader_ref")).wire(),"artifact_ref",guarded(admitted.get("artifact_ref")).wire(),"input_ref",guarded(admitted.get("input_ref")).wire(),"consumer_ref",null,"abi",plan.get("abi"),"provenance","PRODUCT_NATIVE_BRIDGE","checks",checks,"sourceRefs",factSources));Ref abiRef=supervisor.retainMetadata("linux-executable-startup-abi",abi);if(!all)return Map.of("abi",abiRef);
        Map<String,Object> typed=new LinkedHashMap<>(witnessIdentity);typed.putAll(Json.obj("kind","AIC.NativeTypedResult/1","process",process,"signature_ref",signature.wire(),"result_type_id",readback.typeId(),"actual_return_ref",observed.wire(),"value",value));Ref result=supervisor.retainMetadata("linux-executable-startup-typed-return",typed);
        Map<String,Object> os=new LinkedHashMap<>(witnessIdentity);os.putAll(Json.obj("kind","NATIVE_OS_TERMINATION","process",process,"complete",true,"independent_os_observation",true,"exit_kind","NORMAL_EXIT","native_status",kernel.get("native_status"),"actual_kernel_trace_ref",trace.wire()));Ref osRef=supervisor.retainMetadata("linux-executable-startup-os-exit",os);
        Map<String,Object> exit=new LinkedHashMap<>(witnessIdentity);exit.putAll(Json.obj("kind","RUNTIME_EXIT","process",process,"complete",true,"exit_kind","NORMAL_EXIT","native_code",kernel.get("native_status"),"signature_ref",signature.wire(),"normal_return_proved",true,"actual_return_ref",observed.wire(),"typed_result_ref",result.wire(),"actual_os_exit_ref",osRef.wire(),"sourceRefs",List.of(observed.wire(),result.wire(),osRef.wire(),trace.wire(),abiRef.wire())));return Map.of("abi",abiRef,"runtimeExit",supervisor.retainMetadata("linux-executable-startup-runtime-exit",exit));
    }

    private static final class ResultDecoder {
        private final Map<String,Object> types;private final List<Map<String,Object>> pieces;private final Set<Integer> consumed=new HashSet<>();
        ResultDecoder(Map<String,Object> types,List<Object> pieces){this.types=types;this.pieces=pieces.stream().map(Json::object).toList();}
        Object decode(String type){Object value=value(type,List.of(),0);require(consumed.size()==pieces.stream().filter(p->Boolean.TRUE.equals(p.get("active"))).count(),"Actual startup normalized result leaves active pieces unconsumed");return value;}
        private Map<String,Object> type(String id){var row=Json.object(types.get(id));same(id,row.get("type_id"),"Actual startup result nominal TypeId differs");return row;}
        private List<Map<String,Object>> next(List<Map<String,Object>> path,String kind,String id,String index){List<Map<String,Object>> found=new ArrayList<>();for(var piece:pieces){if(!Boolean.TRUE.equals(piece.get("active")))continue;var steps=Json.array(piece.get("path"));if(steps.size()<=path.size()||!steps.subList(0,path.size()).equals(path))continue;var step=Json.object(steps.get(path.size()));if(kind.equals(step.get("kind"))&&id.equals(step.get("id"))&&(index==null||index.equals(step.get("index")))&&!found.contains(step))found.add(step);}require(found.size()==1,"Actual startup result component path missing or ambiguous: "+kind+"/"+id);List<Map<String,Object>> result=new ArrayList<>(path);result.add(found.get(0));return result;}
        private BigInteger bits(String id,List<Map<String,Object>> path,int width){BigInteger value=BigInteger.ZERO;int n=0;for(int i=0;i<pieces.size();i++){var p=pieces.get(i);if(!Boolean.TRUE.equals(p.get("active"))||!path.equals(Json.array(p.get("path"))))continue;int part=Math.toIntExact(number(p,"bit_width"));require(id.equals(p.get("type_id"))&&consumed.add(i)&&part>0&&n<=width-part,"Actual startup result scalar piece population differs");value=value.or(new BigInteger(Json.text(p.get("bits"))).shiftLeft(n));n+=part;}require(n==width,"Actual startup result scalar width differs");return value;}
        private Object value(String id,List<Map<String,Object>> path,int depth){require(depth<=128,"Actual startup nominal result nesting too deep");var t=type(id);String kind=Json.text(t.get("kind"));
            if(Set.of("BOOL","INT","FLOAT").contains(kind)){int width=Math.toIntExact(number(t,"width_bits"));BigInteger raw=bits(id,path,width);if(kind.equals("BOOL"))return Json.obj("kind","BOOL","value",raw.signum()!=0);if(kind.equals("FLOAT")){String hex=raw.toString(16);return Json.obj("kind","F"+width,"value","0".repeat(width/4-hex.length())+hex);}if(Boolean.TRUE.equals(t.get("signed"))&&raw.testBit(width-1))raw=raw.subtract(BigInteger.ONE.shiftLeft(width));return Json.obj("kind","INT","value",raw.toString());}
            if(Set.of("ARRAY","VECTOR").contains(kind)){String element=Json.text(t.get("element_type_id"));int count=Math.toIntExact(number(t,"element_count"));require(count>=0&&count<=pieces.size(),"Actual startup result element population differs");List<Object> result=new ArrayList<>();for(int i=0;i<count;i++)result.add(value(element,next(path,kind,element,Integer.toString(i)),depth+1));return Json.obj("kind",kind,"value",result);}
            List<Map<String,Object>> components=Json.array(t.get("components")).stream().map(Json::object).toList();if(Set.of("RECORD","TUPLE").contains(kind)){List<Object> result=new ArrayList<>();for(var component:components)result.add(value(Json.text(component.get("type_id")),next(path,kind.equals("RECORD")?"RECORD_FIELD":"TUPLE_POSITION",Json.text(component.get("id")),null),depth+1));return Json.obj("kind",kind,"value",result);}
            if(kind.equals("UNION")){List<Map<String,Object>> selector=next(path,"UNION_ACTIVE_IDENTITY",id,null);int width=pieces.stream().filter(p->selector.equals(Json.array(p.get("path")))&&Boolean.TRUE.equals(p.get("active"))).mapToInt(p->Math.toIntExact(number(p,"bit_width"))).sum();int active=bits(id,selector,width).intValueExact();require(active>0&&active<=components.size(),"Actual startup union member identity differs");var member=components.get(active-1);String name=Json.text(member.get("id"));return Json.obj("kind","UNION","value",Json.obj("member",name,"payload",value(Json.text(member.get("type_id")),next(path,"UNION_MEMBER",name,null),depth+1)));}
            if(kind.equals("VARIANT")){String tagType=Json.text(t.get("tag_type_id"));String tag=Json.text(Json.object(value(tagType,next(path,"VARIANT_TAG",tagType,null),depth+1)).get("value"));var alternatives=components.stream().filter(row->tag.equals(row.get("tag"))).toList();require(alternatives.size()==1,"Actual startup variant tag differs");var alt=alternatives.get(0);Object payload=alt.get("type_id")==null?Json.obj("kind","NONE"):Json.obj("kind","SOME","value",value(Json.text(alt.get("type_id")),next(path,"VARIANT_PAYLOAD",Json.text(alt.get("id")),null),depth+1));return Json.obj("kind","VARIANT","value",Json.obj("tag",tag,"payload",payload));}
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual startup result contains unsupported protected type: "+kind);
        }
    }
}
