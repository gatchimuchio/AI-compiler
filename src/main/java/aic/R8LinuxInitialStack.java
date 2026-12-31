package aic;

import aic.R8GuardChannel.Ref;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Observe the actual ELF exec-stop stack and loader geometry, before the
 * dynamic loader or generated startup code has run. */
final class R8LinuxInitialStack {
    private record Mapping(long lower,long upper,String access,String line){boolean covers(long address,long bytes){return address>=lower&&bytes>=0&&address<=upper&&bytes<=upper-address;}}
    record Observed(Ref evidence,long initialStackPointer,long stackLower,long stackUpper,long entry,long interpreterBase,long initialProgramCounter){ }

    static Observed observe(R8LinuxStartupCoordinator.Local local,R8LinuxGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        R8GuardSupervisor supervisor=local.supervisor();supervisor.nativeActorAuthority().verifyNativeGate(local.lease().operationId(),gate.proof());require(gate.proof().root().equals(root)&&"SUSPENDED_LINUX_IMAGE".equals(gate.proof().phase()),"Actual held Linux exec stack identity differs");
        Ref actorProof=root.priorAdmission();supervisor.verifyControllerNativeProof(actorProof);Map<String,Object> actor=supervisor.readNativeAdmissionContent(actorProof);require("ACTUAL_NATIVE_ACTOR_ADMISSION".equals(actor.get("kind")),"Actual precreation Linux native actor admission missing");
        Ref preflight=Ref.read(actor.get("actual_preflight_ref"));supervisor.verifyControllerNativeProof(preflight);Map<String,Object> admission=supervisor.readNativeAdmissionContent(preflight);require("ACTUAL_PROTECTED_ACTOR_PREFLIGHT".equals(admission.get("kind"))&&Boolean.TRUE.equals(admission.get("before_creation"))&&root.admission().runId().equals(admission.get("run_id"))&&local.binding().grant().authorizationDigest().equals(admission.get("authorization_sha256")),"Actual Linux native precreation argv authority differs");List<String> argv=Json.array(admission.get("actual_argv")).stream().map(Json::text).toList();require(!argv.isEmpty(),"Actual admitted Linux argv missing");
        try{
            check.check();long tid=gate.primaryThread();require(tid==gate.pid()&&tid==root.birth().identity().pid(),"Actual initial native thread identity differs");Map<String,Object> regs=gate.registers();Map<String,Object> words=Json.object(regs.get("registers"));boolean x64=local.binding().grant().target()==R8Product.Target.T_LX;
            long sp=R8Budget.unsigned(words.get(x64?"rsp":"sp")),pc=R8Budget.unsigned(words.get(x64?"rip":"pc"));require(sp>0&&pc>0&&sp%16==0,"Actual Linux ELF exec registers differ");
            String maps=gate.mappings();List<Mapping> regions=maps.lines().map(R8LinuxInitialStack::mapping).filter(Objects::nonNull).toList();List<Mapping> stacks=regions.stream().filter(m->m.access().equals("rw-p")&&m.line().endsWith("[stack]")&&m.covers(sp,8)).toList();require(stacks.size()==1,"Actual initial non-executable Linux primary stack unavailable");Mapping stack=stacks.get(0);
            long count=word(gate.read(sp,8));require(count==argv.size()&&stack.covers(sp,Math.multiplyExact(count+2,8)),"Actual initial Linux argument table extent differs");List<Map<String,Object>> argumentRows=new ArrayList<>();
            for(int i=0;i<argv.size();i++){
                check.check();byte[] expected=argv.get(i).getBytes(StandardCharsets.UTF_8);require(argv.get(i).indexOf(0)<0&&expected.length<local.binding().grant().profile().cap("per_file_bytes"),"Actual argv encoding exceeds guarded extent");long at=word(gate.read(Math.addExact(sp,Math.multiplyExact(i+1L,8)),8));require(stack.covers(at,expected.length+1L),"Actual initial argv bytes outside Linux primary stack");byte[] actual=gate.read(at,expected.length+1);require(actual[expected.length]==0&&Arrays.equals(expected,Arrays.copyOf(actual,expected.length)),"Actual initial Linux argv bytes differ from precreation admission");argumentRows.add(Json.obj("index",Integer.toString(i),"address",Long.toString(at),"bytes",Integer.toString(expected.length),"sha256",Archive.sha256(expected)));
            }
            require(word(gate.read(Math.addExact(sp,Math.multiplyExact(count+1,8)),8))==0,"Actual initial Linux argv terminator absent");
            byte[] aux=gate.auxVector();ByteBuffer vector=ByteBuffer.wrap(aux).order(ByteOrder.LITTLE_ENDIAN);Map<Long,Long> entries=new LinkedHashMap<>();boolean ended=false;while(vector.remaining()>=16){long key=vector.getLong(),value=vector.getLong();if(key==0){require(value==0&&vector.remaining()==0,"Actual ELF auxiliary vector terminal differs");ended=true;break;}require(key>0&&entries.putIfAbsent(key,value)==null,"Actual ELF auxiliary vector key repeated");}
            long entry=entries.getOrDefault(9L,0L),base=entries.getOrDefault(7L,0L),pages=entries.getOrDefault(6L,0L),phdr=entries.getOrDefault(3L,0L);require(ended&&entry>0&&phdr>0&&pages>=4096&&(pages&(pages-1))==0&&regions.stream().anyMatch(m->m.access().equals("r-xp")&&m.covers(entry,1))&&regions.stream().anyMatch(m->m.access().equals("r-xp")&&m.covers(pc,1))&&regions.stream().anyMatch(m->m.access().startsWith("r-")&&m.covers(phdr,1)),"Actual ELF entry/program header/loader mapping unavailable");
            if(base==0)require(pc==entry,"Actual static ELF initial entry differs");else require(regions.stream().anyMatch(m->m.covers(base,1))&&pc!=entry,"Actual dynamic interpreter exec-stop differs");
            require(gate.primaryThread()==tid&&gate.registers().equals(regs)&&gate.mappings().equals(maps)&&Arrays.equals(aux,gate.auxVector()),"Actual held Linux initial stack or loader geometry changed during observation");
            Ref observed=supervisor.retainMetadata("linux-native-initial-exec-stack",Json.obj("kind","ACTUAL_LINUX_NATIVE_INITIAL_EXEC_STACK","identity",local.binding().plan().identity(),"lease_id",local.lease().leaseId(),"actual_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),"actual_preflight_ref",preflight.wire(),"actual_thread_id",Long.toString(tid),"actual_initial_registers",regs,"actual_initial_stack_vma",stack.line(),"actual_initial_stack_pointer",Long.toString(sp),"actual_initial_stack_lower",Long.toString(stack.lower()),"actual_initial_stack_upper",Long.toString(stack.upper()),"actual_argv",argumentRows,"actual_auxv_sha256",Archive.sha256(aux),"actual_elf_entry",Long.toString(entry),"actual_interpreter_base",Long.toString(base),"actual_initial_pc",Long.toString(pc),"actual_program_headers",Long.toString(phdr),"actual_target_page_bytes",Long.toString(pages),"loader_tls_initialization","NOT_OBSERVED","actual_native_payload_unstarted",true));
            return new Observed(observed,sp,stack.lower(),stack.upper(),entry,base,pc);
        }catch(IOException|RuntimeException failure){var error=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual held Linux exec stack and loader observation unavailable",true);error.addSuppressed(failure);throw error;}
    }
    private static Mapping mapping(String row){String[] columns=row.trim().split("\\s+",6);if(columns.length<5)return null;String[] bounds=columns[0].split("-");if(bounds.length!=2)return null;long lo=Long.parseUnsignedLong(bounds[0],16),hi=Long.parseUnsignedLong(bounds[1],16);return lo>=0&&hi>lo?new Mapping(lo,hi,columns[1],row):null;}
    private static long word(byte[] bytes){return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getLong();}
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
