package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import java.math.BigInteger;
import java.util.*;

/** Normalize actual retained return carrier bytes from the independent, stopped native caller. */
final class R8LinuxNativeReturnWitness {
    private R8LinuxNativeReturnWitness(){}
    static final class Observed{
        private final Ref raw,plan;
        private final boolean normalized;
        private final Object value;
        private Observed(Ref raw,Ref plan,boolean normalized,Object value){this.raw=raw;this.plan=plan;this.normalized=normalized;this.value=value instanceof Map<?,?> map?R8ObjectModel.freezeMap(Json.object(map)):value;}
        Ref raw(){return raw;}
        boolean normalized(){return normalized;}
        Object value(){return value;}
    }
    record Finished(Ref typed,Ref runtimeExit){}
    private record NativeImage(BigInteger bits,BitSet covered,int extent,List<Map<String,Object>> carriers){}
    private record Selection(Map<String,Object> type,int bitOffset,Integer width){}
    private static void require(boolean valid,String detail){if(!valid)throw unavailable(detail);}
    private static void same(Object a,Object b,String detail){require(Objects.equals(a,b),detail);}
    private static AicException unavailable(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    private static Ref ref(Object raw){ContentRef c=ContentRef.read(raw);require(c.present(),"Actual return source reference unavailable");return new Ref(c.artifactId(),c.sha256(),c.sizeBytes(),c.mediaType(),c.location());}
    private static Map<String,Object> read(R8GuardSupervisor supervisor,Ref ref){supervisor.verifyNativeAdmissionReference(ref);return supervisor.readNativeAdmissionContent(ref);}
    private static Map<String,Object> controller(R8GuardSupervisor supervisor,Ref ref){supervisor.verifyControllerNativeProof(ref);return supervisor.readNativeAdmissionContent(ref);}
    private static BigInteger n(Object raw){return new BigInteger(Objects.requireNonNull(raw).toString());}
    private static int integer(Object raw){return n(raw).intValueExact();}
    private static BigInteger mask(int bits){return BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE);}
    private static BigInteger signed(BigInteger value,int width){return value.testBit(width-1)?value.subtract(BigInteger.ONE.shiftLeft(width)):value;}
    private static int size(Map<String,Object> nativeType){int size=integer(nativeType.get("size"));require(size>=0&&size<=Integer.MAX_VALUE/8&&"LE".equals(nativeType.get("endian")),"Actual little-endian native return extent unavailable");return size;}
    private static int stride(Map<String,Object> type){int amount=size(type),alignment=integer(type.get("alignment"));require(alignment>0&&(alignment&(alignment-1))==0,"Actual return native alignment differs");return Math.multiplyExact(Math.multiplyExact(Math.floorDiv(Math.addExact(amount,alignment-1),alignment),alignment),8);}
    private static BigInteger register(R8LinuxNativeCallSnapshot snapshot,Map<String,Object> location){
        same("REGISTER",location.get("kind"),"Actual return carrier is not a register");
        String register=Json.text(location.get("register_id"));BigInteger raw=snapshot.registers().get(register);
        require(raw!=null&&raw.signum()>=0,"Actual stopped return register unavailable: "+register);
        int low=integer(location.get("bit_low")),width=integer(location.get("width_bits"));
        require(low>=0&&width>0&&Math.addExact(low,width)<=128,"Actual return register bit extent differs");
        return raw.shiftRight(low).and(mask(width));
    }
    private static BigInteger little(byte[] bytes,int offset,int count){
        require(count>=0&&offset>=0&&offset<=bytes.length-count,"Actual retained return stack range is unavailable");
        byte[] reversed=new byte[count];for(int i=0;i<count;i++)reversed[count-1-i]=bytes[offset+i];
        return count==0?BigInteger.ZERO:new BigInteger(1,reversed);
    }
    private static NativeImage image(Map<String,Object> plan,Map<String,Object> layout,R8LinuxNativeCallSnapshot before,R8LinuxNativeCallSnapshot after){
        int extent=size(Json.object(layout.get("native"))),imageBits=Math.multiplyExact(extent,8);
        BitSet covered=new BitSet();BigInteger bits=BigInteger.ZERO;List<Map<String,Object>> rows=new ArrayList<>();
        var returns=Json.array(plan.get("actual_return_placement")).stream().map(Json::object).toList();
        Object hidden=plan.get("actual_hidden_return_placement");
        if(hidden!=null){
            Map<String,Object> placement=Json.object(hidden),loc=Json.object(placement.get("location"));String param=Json.text(placement.get("param_id"));
            List<Map<String,Object>> copies=Json.array(plan.get("actual_copy_regions")).stream().map(Json::object)
                    .filter(copy->Boolean.TRUE.equals(copy.get("return_buffer"))&&param.equals(copy.get("parameter_id"))).toList();
            require(copies.size()==1,"Actual hidden return buffer binding absent or ambiguous");
            var copy=copies.get(0);int offset=integer(copy.get("offset")),count=integer(copy.get("size")),alignment=integer(copy.get("alignment"));
            long address=Math.addExact(before.stackPointer(),offset);BigInteger destination=BigInteger.valueOf(address);
            require(offset>=0&&count==extent&&alignment>0&&(alignment&(alignment-1))==0&&address>0&&address%alignment==0&&destination.equals(register(before,loc)),"Actual pre-call hidden return buffer address or extent differs");
            same(plan.get("actual_result_native_layout_ref"),copy.get("native_layout_ref"),"Actual hidden return buffer layout differs");
            BigInteger initial=little(before.stack(),offset,count);
            same(new BigInteger(Json.text(copy.get("initial_bits_hex")),16),initial,"Actual pre-call hidden result buffer initialization differs");
            bits=little(after.stack(),offset,count);covered.set(0,imageBits);
            rows.add(Json.obj("kind","HIDDEN_RETURN_BUFFER","call_sp_offset",Integer.toString(offset),"address",Long.toString(address),"size_bytes",Integer.toString(count),"observed_bits_hex",bits.toString(16)));
            for(var piece:returns){
                same("HIDDEN_RETURN",piece.get("abi_class"),"Unexpected direct return accompanying actual hidden return");
                same(destination,register(after,Json.object(piece.get("location"))),"Actual hidden return pointer echo differs");
                rows.add(Json.obj("kind","HIDDEN_RETURN_POINTER","placement",piece,"observed_bits_hex",destination.toString(16)));
            }
            return new NativeImage(bits,covered,extent,rows);
        }
        for(var piece:returns){
            same(plan.get("result_type_id"),piece.get("type_id"),"Actual return ABI TypeId differs");
            same(plan.get("actual_result_native_layout_ref"),piece.get("native_layout_ref"),"Actual return ABI layout differs");
            Map<String,Object> location=Json.object(piece.get("location"));BigInteger carrier=register(after,location);
            int width=integer(piece.get("bit_width")),at=Math.addExact(Math.multiplyExact(integer(piece.get("byte_offset")),8),integer(piece.get("bit_offset")));
            int end=Math.addExact(at,width),registerWidth=integer(location.get("width_bits"));require(width>0&&at>=0&&end<=imageBits&&width<=registerWidth,"Actual direct return ABI bit extent differs");
            int overlap=covered.nextSetBit(at);require(overlap<0||overlap>=end,"Actual direct return ABI pieces overlap");
            BigInteger field=carrier.and(mask(width));checkExtension(piece,carrier,field,width,registerWidth);covered.set(at,end);bits=bits.or(field.shiftLeft(at));
            rows.add(Json.obj("kind","REGISTER","placement",piece,"actual_carrier_bits_hex",carrier.toString(16),"actual_value_bits_hex",field.toString(16)));
        }
        return new NativeImage(bits,covered,extent,rows);
    }
    private static void checkExtension(Map<String,Object> piece,BigInteger carrier,BigInteger field,int width,int registerWidth){
        String extension=Json.text(piece.get("extension"));if("NONE".equals(extension))return;
        int ext=switch(extension){case "SIGN_EXTEND_32","ZERO_EXTEND_32"->Math.max(32,width);case "SIGN_EXTEND_32_TO_64","ZERO_EXTEND_32_SIGN_EXTEND_64","NAN_BOX_F32"->Math.max(64,width);default->throw unavailable("Actual return carrier extension unavailable");};
        require(registerWidth>=ext,"Actual extended return register carrier unavailable");BigInteger expected=field;
        if(extension.equals("NAN_BOX_F32")||extension.startsWith("SIGN_EXTEND")&&field.testBit(width-1)||extension.equals("ZERO_EXTEND_32_SIGN_EXTEND_64")&&width==32&&field.testBit(31))expected=expected.or(mask(ext).xor(mask(width)));
        same(expected,carrier.and(mask(ext)),"Actual return register extension differs");
    }

    static Observed observe(R8GuardSupervisor supervisor,Map<String,Object> identity,Map<String,Object> process,Ref abiPlan,
                            R8LinuxNativeCallSnapshot before,R8LinuxNativeCallSnapshot after){
        Map<String,Object> p=read(supervisor,abiPlan);
        same("ACTUAL_NATIVE_CONSUMER_WITNESS_PLAN",p.get("kind"),"Exact independent native caller return plan unavailable");
        require(Set.of("T-LX","T-LA","T-LR").contains(p.get("target_id")),"Actual Linux return target unavailable");
        require(before!=null&&after!=null&&!before.evidence().equals(after.evidence()),"Actual independent before/after return stops unavailable");
        same("BEFORE",before.phase(),"Actual before-call occurrence differs");same("AFTER",after.phase(),"Actual after-call occurrence differs");
        require(before.programCounter()==before.callAddress()&&after.programCounter()==before.continuation()&&before.callAddress()==after.callAddress()&&
                before.continuation()==after.continuation()&&before.callTarget()==after.callTarget()&&before.stackPointer()==after.stackPointer()&&before.stackPointer()>0,
                "Actual stopped native caller/continuation coordinates differ");
        same(before.installation(),after.installation(),"Actual independently installed linked caller differs");
        Map<String,Object> installed=controller(supervisor,before.installation());
        same("ACTUAL_LINUX_NATIVE_CALL_TRAP_INSTALLATION",installed.get("kind"),"Actual independent caller installation differs");
        same(identity,installed.get("identity"),"Actual installed native call identity differs");same(process,installed.get("process"),"Actual installed native call process differs");
        same(abiPlan.wire(),installed.get("abi_plan_ref"),"Actual installed native call ABI plan differs");
        require(Boolean.TRUE.equals(installed.get("actual_three_breakpoints_installed"))&&Boolean.TRUE.equals(installed.get("payload_unstarted")),"Actual prestart independent call trap installation unavailable");
        same(Long.toString(before.callAddress()),installed.get("call_address"),"Actual installed call site differs");
        same(Long.toString(before.continuation()),installed.get("continuation"),"Actual installed continuation differs");same(Long.toString(before.callTarget()),installed.get("call_target"),"Actual installed target differs");
        R8LinuxNativeAbiWitness.verifyStop(supervisor,before,identity,process);R8LinuxNativeAbiWitness.verifyStop(supervisor,after,identity,process);
        var entry=controller(supervisor,Ref.read(controller(supervisor,after.evidence()).get("actual_export_entry_ref")));
        same("ACTUAL_LINUX_NATIVE_EXPORT_ENTRY",entry.get("kind"),"Actual selected export entry observation absent");
        same(identity,entry.get("identity"),"Actual export entry identity differs");same(process,entry.get("process"),"Actual export entry process differs");
        same(before.installation().wire(),entry.get("actual_installation_ref"),"Actual export entry installation differs");
        same(installed.get("actual_target_address"),entry.get("program_counter"),"Actual selected linked export entry differs");
        same(Long.toString(before.continuation()),entry.get("actual_return_address"),"Actual selected export entry return continuation differs");
        Ref signature=ref(p.get("signature_ref")),typeRef=ref(p.get("actual_result_type_population_ref")),placementRef=ref(p.get("actual_native_placement_ref"));
        supervisor.verifyNativeAdmissionReference(signature);
        Map<String,Object> population=read(supervisor,typeRef),placement=read(supervisor,placementRef);
        var callerSource=read(supervisor,ref(p.get("actual_caller_source_ref")));
        same("ACTUAL_NATIVE_CONSUMER_SOURCE",callerSource.get("kind"),"Actual native consumer source differs");
        same(p.get("signature_ref"),callerSource.get("signature_ref"),"Actual native caller source signature differs");
        var physical=read(supervisor,ref(callerSource.get("physical_signature_ref")));
        same("NATIVE_EXPORT_PHYSICAL_SIGNATURE",physical.get("kind"),"Actual exported native signature differs");
        same(p.get("actual_native_placement_ref"),physical.get("actual_native_placement_ref"),"Actual returned native placement differs from original export signature");
        same("ForeignNativePlacement/2",placement.get("kind"),"Actual retained native placement differs");same(p.get("target_id"),placement.get("target"),"Actual retained placement target differs");
        same(p.get("actual_return_placement"),placement.get("returns"),"Actual retained ABI return population differs");same(p.get("actual_hidden_return_placement"),placement.get("hidden_return"),"Actual retained ABI hidden return differs");
        same("ACTUAL_NATIVE_CONSUMER_RETURN_TYPES",population.get("kind"),"Actual retained return TypeId population differs");
        for(String field:List.of("signature_ref","actual_caller_source_ref","result_type_id"))same(p.get(field),population.get(field),"Actual retained return TypeId lineage differs: "+field);
        supervisor.verifyNativeAdmissionReference(ref(population.get("typed_ir_ref")));
        String resultType=Json.text(p.get("result_type_id"));Map<String,Object> types=Json.object(population.get("types"));
        ContentRef layoutRef=ContentRef.read(p.get("actual_result_native_layout_ref"));NativeImage img;
        Map<String,Object> layout=null;
        if(layoutRef.present()){
            layout=read(supervisor,ref(layoutRef.wire()));same("NativeAbiLayout",layout.get("kind"),"Actual retained NativeAbiLayout differs");
            same(resultType,layout.get("logical_type_id"),"Actual retained return layout TypeId differs");same("DP09-ABI-"+p.get("target_id"),layout.get("abi_profile"),"Actual native return layout ABI differs");
            img=image(p,layout,before,after);
        }else{
            require(Json.array(p.get("actual_return_placement")).isEmpty()&&p.get("actual_hidden_return_placement")==null,"No return layout for actual nonempty ABI carrier");
            img=new NativeImage(BigInteger.ZERO,new BitSet(),0,List.of());
        }
        Object value=null;boolean normalized=false;String limitation=null;
        if(resultType.equals("void")){normalized=layout==null;}
        else if(layout!=null){
            try{value=new Decoder(supervisor,types,img).value(resultType,Json.object(layout.get("native")),Json.object(layout.get("conversion")),0,0);normalized=true;}
            catch(RuntimeException unavailable){limitation=Objects.toString(unavailable.getMessage(),"Actual normalized return value unavailable");}
        }else limitation="Actual empty native return has no retained value layout";
        Map<String,Object> raw=new LinkedHashMap<>(identity);
        raw.putAll(Json.obj("kind","NATIVE_RETURN_CARRIER_OBSERVATION","process",process,"abi_plan_ref",abiPlan.wire(),"signature_ref",signature.wire(),
                "result_type_id",resultType,"actual_before_ref",before.evidence().wire(),"actual_after_ref",after.evidence().wire(),"actual_export_entry_ref",controller(supervisor,after.evidence()).get("actual_export_entry_ref"),
                "actual_installation_ref",before.installation().wire(),"actual_return_placement",p.get("actual_return_placement"),
                "actual_hidden_return_placement",p.get("actual_hidden_return_placement"),"actual_native_layout_ref",layoutRef.wire(),
                "actual_native_extent",Integer.toString(img.extent()),"actual_native_image_bits_hex",img.bits().toString(16),
                "observed_carriers",img.carriers(),"observed_bit_ranges",ranges(img.covered()),
                "logical_value_observed",normalized,"normalized_value",normalized?value:null,"normalization_limitation",limitation,"complete",true));
        Ref retained=supervisor.retainMetadata("linux-native-return-carriers",raw);supervisor.verifyControllerNativeProof(retained);
        return new Observed(retained,abiPlan,normalized,value);
    }
    private static List<Map<String,Object>> ranges(BitSet covered){List<Map<String,Object>> out=new ArrayList<>();for(int start=covered.nextSetBit(0);start>=0;){int end=covered.nextClearBit(start);out.add(Json.obj("bit_offset",Integer.toString(start),"bit_count",Integer.toString(end-start)));start=covered.nextSetBit(end);}return out;}

    /** A normal typed return is issued only after its observed ABI and real terminal wait status both agree. */
    static Finished finish(R8GuardSupervisor supervisor,Map<String,Object> identity,Map<String,Object> process,Ref abiPlan,
                           Observed observed,Ref terminalTrace,Ref completeAbi){
        require(observed!=null&&observed.normalized()&&observed.plan.equals(abiPlan),"Actual normalized observed typed return unavailable");
        Map<String,Object> raw=controller(supervisor,observed.raw()),abi=controller(supervisor,completeAbi),trace=controller(supervisor,terminalTrace);
        same("NATIVE_RETURN_CARRIER_OBSERVATION",raw.get("kind"),"Actual raw return observation differs");same("ABI",abi.get("kind"),"Actual ABI fact differs");
        for(var item:identity.entrySet()){same(item.getValue(),raw.get(item.getKey()),"Actual return occurrence identity differs");same(item.getValue(),abi.get(item.getKey()),"Actual ABI occurrence identity differs");}
        same(process,raw.get("process"),"Actual return process differs");same(process,abi.get("process"),"Actual ABI process differs");
        same(abiPlan.wire(),abi.get("abi_plan_ref"),"Actual ABI witness plan differs");same(abiPlan.wire(),raw.get("abi_plan_ref"),"Actual return plan differs");
        same(raw.get("signature_ref"),abi.get("signature_ref"),"Actual return ABI signature differs");
        require(Boolean.TRUE.equals(abi.get("complete"))&&Boolean.TRUE.equals(raw.get("logical_value_observed"))&&Json.array(abi.get("sourceRefs")).contains(observed.raw().wire()),"Actual completed ABI or typed carrier proof unavailable");
        for(Object item:Json.object(abi.get("checks")).values())same("OBSERVED_MATCH",Json.object(item).get("state"),"Actual required ABI return check not established");
        same("ACTUAL_LINUX_NATIVE_TERMINAL_TRACE",trace.get("kind"),"Actual terminal kernel trace differs");
        same(identity.get("runId"),trace.get("run_id"),"Actual terminal run differs");same(identity.get("operationId"),trace.get("operation_id"),"Actual terminal operation differs");same(identity.get("leaseId"),trace.get("lease_id"),"Actual terminal lease differs");
        same(identity.get("actionId"),Ref.read(trace.get("action_ref")).artifactId(),"Actual terminal action differs");
        same(process.get("pid"),trace.get("actual_root_pid"),"Actual terminal process differs");same(process.get("generation"),trace.get("actual_root_generation"),"Actual terminal process generation differs");
        same(raw.get("actual_installation_ref"),trace.get("actual_native_call_installation_ref"),"Actual terminal trace call installation differs");
        same(raw.get("actual_before_ref"),trace.get("actual_native_call_before_ref"),"Actual terminal trace before-call occurrence differs");
        same(raw.get("actual_export_entry_ref"),trace.get("actual_native_export_entry_ref"),"Actual terminal trace export-entry occurrence differs");
        same(raw.get("actual_after_ref"),trace.get("actual_native_call_after_ref"),"Actual terminal trace after-call occurrence differs");
        require(Boolean.TRUE.equals(trace.get("actual_single_root_trace_complete"))&&Boolean.TRUE.equals(trace.get("actual_cgroup_quiescent")),"Actual Linux normal exit trace incomplete");
        var exit=Json.object(trace.get("actual_kernel_exit"));same("NORMAL_EXIT",exit.get("kind"),"Actual kernel normal exit unavailable");same("Linux waitpid trace",exit.get("source"),"Actual Linux wait status source differs");
        int wait=integer(exit.get("raw_wait_status"));String code=Integer.toString((wait>>>8)&255);require((wait&0x7f)==0&&code.equals(exit.get("native_status")),"Actual Linux waitpid normal exit status differs");
        same(observed.value(),raw.get("normalized_value"),"Actual retained normalized return logical value differs");
        Map<String,Object> value=new LinkedHashMap<>(identity);value.putAll(Json.obj("kind","AIC.NativeTypedResult/1","process",process,"signature_ref",raw.get("signature_ref"),"result_type_id",raw.get("result_type_id"),"actual_return_ref",observed.raw().wire(),"value",raw.get("normalized_value")));
        Ref typed=supervisor.retainMetadata("linux-native-typed-return",value);
        Map<String,Object> osExit=new LinkedHashMap<>(identity);osExit.putAll(Json.obj("kind","NATIVE_OS_TERMINATION","process",process,"complete",true,"independent_os_observation",true,"exit_kind","NORMAL_EXIT","native_status",code,"actual_kernel_trace_ref",terminalTrace.wire()));
        Ref osTerminal=supervisor.retainMetadata("linux-native-return-os-exit",osExit);
        Map<String,Object> fact=new LinkedHashMap<>(identity);fact.putAll(Json.obj("kind","RUNTIME_EXIT","process",process,"complete",true,"exit_kind","NORMAL_EXIT","native_code",code,"signature_ref",raw.get("signature_ref"),"normal_return_proved",true,"actual_return_ref",observed.raw().wire(),"typed_result_ref",typed.wire(),"actual_os_exit_ref",osTerminal.wire(),
                "sourceRefs",List.of(observed.raw().wire(),typed.wire(),osTerminal.wire(),terminalTrace.wire(),completeAbi.wire())));
        Ref runtime=supervisor.retainMetadata("linux-native-normal-runtime-exit",fact);return new Finished(typed,runtime);
    }

    private static final class Decoder{
        private final R8GuardSupervisor supervisor;
        private final Map<String,Object> types;
        private final NativeImage image;
        Decoder(R8GuardSupervisor supervisor,Map<String,Object> types,NativeImage image){this.supervisor=supervisor;this.types=types;this.image=image;}
        private Map<String,Object> type(String id){Map<String,Object> t=Json.object(types.get(id));same(id,t.get("type_id"),"Actual nominal return type identity differs");return t;}
        private BigInteger bits(int at,int width){
            int end=Math.addExact(at,width);require(at>=0&&width>0&&end<=Math.multiplyExact(image.extent(),8)&&image.covered().nextClearBit(at)>=end,"Actual active return bit range unobserved");
            return image.bits().shiftRight(at).and(mask(width));
        }
        Object value(String typeId,Map<String,Object> root,Map<String,Object> conversion,int base,int depth){
            require(depth<=128,"Actual return nominal recursion too deep");Map<String,Object> type=type(typeId);same(typeId,conversion.get("logical_type_id"),"Actual return conversion logical TypeId differs");
            Selection selected=select(root,Json.array(conversion.get("native_path")),base);Map<String,Object> nativeType=selected.type();String method=Json.text(conversion.get("conversion")),kind=Json.text(type.get("kind"));
            Map<String,Map<String,Object>> children=new LinkedHashMap<>();for(Object raw:Json.array(conversion.get("children"))){var child=Json.object(raw);require(children.putIfAbsent(Json.text(child.get("logical_id")),Json.object(child.get("mapped")))==null,"Duplicate actual return conversion child");}
            if(Set.of("BOOL","INT","FLOAT").contains(kind)){
                require(children.isEmpty(),"Actual scalar return has aggregate children");int width=selected.width()==null?integer(nativeType.get("bits")):selected.width(),logical=integer(type.get("width_bits"));require(width>0&&width<=128&&logical>0&&logical<=128,"Actual scalar/bitfield return width differs");
                BigInteger raw=bits(selected.bitOffset(),width);
                return switch(method){
                    case "BOOL_01"->{same("BOOL",kind,"Native bool conversion has different logical type");require(raw.compareTo(BigInteger.ONE)<=0,"Actual native bool has noncanonical representation");yield Json.obj("kind","BOOL","value",raw.signum()!=0);}
                    case "EXACT_BITS","FLOAT_BITS"->{require(width==logical,"Actual exact scalar return width differs");if("FLOAT".equals(kind)){require(method.equals("FLOAT_BITS")&&Set.of(32,64).contains(width),"Actual floating return format differs");String hex=raw.toString(16);yield Json.obj("kind","F"+width,"value","0".repeat(width/4-hex.length())+hex);}same("INT",kind,"Actual exact return logical kind differs");same(nativeType.get("signed"),type.get("signed"),"Actual exact native integer signedness differs");yield Json.obj("kind","INT","value",(Boolean.TRUE.equals(type.get("signed"))?signed(raw,width):raw).toString());}
                    case "CHECKED_INTEGER"->{boundary(conversion);same("INT",kind,"Actual checked scalar return has different logical type");BigInteger logicalValue=Boolean.TRUE.equals(nativeType.get("signed"))?signed(raw,width):raw;boolean sign=Boolean.TRUE.equals(type.get("signed"));BigInteger lo=sign?BigInteger.ONE.shiftLeft(logical-1).negate():BigInteger.ZERO,hi=sign?mask(logical-1):mask(logical);require(logicalValue.compareTo(lo)>=0&&logicalValue.compareTo(hi)<=0,"Actual checked native integer return exceeds logical range");yield Json.obj("kind","INT","value",logicalValue.toString());}
                    default->throw unavailable("Actual scalar return conversion unavailable: "+method);
                };
            }
            require(selected.width()==null,"Actual aggregate native return traverses a bitfield");
            if(Set.of("ARRAY","VECTOR").contains(kind)){
                same("REPEAT",method,"Actual repeated return conversion differs");int count=integer(type.get("element_count"));require(count>=0&&count<=Math.multiplyExact(Math.max(1,image.extent()),8),"Actual repeated return exceeds observed image");
                String element=Json.text(type.get("element_type_id"));List<Object> items=new ArrayList<>(count);
                if(Set.of("ARRAY","VECTOR").contains(nativeType.get("kind"))){same(Integer.toString(count),nativeType.get("count"),"Actual native repeat return count differs");same(Set.of("$element"),children.keySet(),"Actual native repeat mapping differs");Map<String,Object> nativeElement=Json.object(nativeType.get("element"));int step=stride(nativeElement);for(int i=0;i<count;i++)items.add(value(element,nativeElement,child(children,"$element"),Math.addExact(selected.bitOffset(),Math.multiplyExact(i,step)),depth+1));}
                else{same("STRUCT",nativeType.get("kind"),"Actual repeated native struct return carrier differs");require(children.size()==count,"Actual repeated native struct return mapping differs");for(int i=0;i<count;i++)items.add(value(element,nativeType,child(children,Integer.toString(i)),selected.bitOffset(),depth+1));}
                return Json.obj("kind",kind,"value",items);
            }
            if(Set.of("RECORD","TUPLE").contains(kind)){
                same("RECORD",method,"Actual aggregate return mapping differs");List<Object> components=Json.array(type.get("components"));require(children.size()==components.size(),"Actual aggregate return mapping population differs");List<Object> values=new ArrayList<>();
                for(Object item:components){var component=Json.object(item);values.add(value(Json.text(component.get("type_id")),nativeType,child(children,Json.text(component.get("id"))),selected.bitOffset(),depth+1));}return Json.obj("kind",kind,"value",values);
            }
            if(kind.equals("VARIANT")){
                same("VARIANT",method,"Actual native variant return mapping differs");boundary(conversion);Object tagValue=value(Json.text(type.get("tag_type_id")),nativeType,child(children,"tag"),selected.bitOffset(),depth+1);var tag=Json.object(tagValue);same("INT",tag.get("kind"),"Actual variant return discriminant differs");String actualTag=Json.text(tag.get("value"));
                List<Map<String,Object>> active=Json.array(type.get("components")).stream().map(Json::object).filter(c->actualTag.equals(c.get("tag"))).toList();require(active.size()==1,"Actual native variant tag has no unique logical alternative");
                Map<String,Object> alt=active.get(0);Object payload=alt.get("type_id")==null?Json.obj("kind","NONE"):Json.obj("kind","SOME","value",value(Json.text(alt.get("type_id")),nativeType,child(children,Json.text(alt.get("id"))),selected.bitOffset(),depth+1));
                return Json.obj("kind","VARIANT","value",Json.obj("tag",actualTag,"payload",payload));
            }
            if(kind.equals("UNION")){
                same("UNION",method,"Actual native union return mapping differs");boundary(conversion);
                List<Object> members=Json.array(type.get("components"));require(members.size()==1,"Actual returned union active member has no independent discriminator observation");
                var member=Json.object(members.get(0));String id=Json.text(member.get("id"));return Json.obj("kind","UNION","value",Json.obj("member",id,"payload",value(Json.text(member.get("type_id")),nativeType,child(children,id),selected.bitOffset(),depth+1)));
            }
            throw unavailable("Actual managed/descriptor return requires independent protected logical identity: "+kind);
        }
        private void boundary(Map<String,Object> conversion){Object raw=conversion.get("boundary_contract");require(raw!=null,"Adopted native active-case boundary evidence unavailable");supervisor.verifyNativeAdmissionReference(ref(raw));}
        private static Map<String,Object> child(Map<String,Map<String,Object>> children,String id){var child=children.get(id);require(child!=null,"Actual logical component mapping absent: "+id);return child;}
        private static Selection select(Map<String,Object> root,List<Object> path,int base){
            Map<String,Object> current=root;int at=base;Integer width=null;
            for(Object raw:path){String step=Json.text(raw);require(width==null,"Actual return native path traverses a bitfield");String kind=Json.text(current.get("kind"));
                if(Set.of("STRUCT","UNION").contains(kind)){
                    List<Map<String,Object>> fields=Json.array(current.get("members")).stream().map(Json::object).filter(f->step.equals(f.get("id"))).toList();require(fields.size()==1,"Actual native return member identity differs");var field=fields.get(0);at=Math.addExact(at,Math.multiplyExact(integer(field.get("offset")),8));
                    if(field.get("bit_low")!=null){at=Math.addExact(at,integer(field.get("bit_low")));width=integer(field.get("bit_width"));}current=Json.object(field.get("type"));
                }else if(Set.of("ARRAY","VECTOR").contains(kind)){
                    int index=Integer.parseInt(step);require(step.equals(Integer.toString(index))&&index>=0&&index<integer(current.get("count")),"Actual native return element index differs");current=Json.object(current.get("element"));at=Math.addExact(at,Math.multiplyExact(index,stride(current)));
                }else throw unavailable("Actual return native path traverses a scalar");
            }
            return new Selection(current,at,width);
        }
    }
}
