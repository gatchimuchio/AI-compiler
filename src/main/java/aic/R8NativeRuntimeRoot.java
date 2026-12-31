package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.*;
import aic.R8NativeFrameAdmission.Region;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeSectionProducer.SymbolSpec;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** The actual runtime root is reached through a compiler-owned native current-worker TLS pointer cell. */
final class R8NativeRuntimeRoot {
    private R8NativeRuntimeRoot(){}
    record Endpoint(Target target,R8NativeSectionProducer.RuntimeTlsStorage storage,ContentRef rootContract,
                    ContentRef profile,ContentRef loaderContract,SymbolSpec resolver,R8NativeSymbolAddress.Binding tlsIndex,
                    R8NativeSymbolAddress.Binding sectionOffset,R8NativeSymbolAddress.Binding loaderAdmission,long liveMask){
        Endpoint{Objects.requireNonNull(target);Objects.requireNonNull(storage);Objects.requireNonNull(rootContract);Objects.requireNonNull(profile);Objects.requireNonNull(loaderContract);Objects.requireNonNull(loaderAdmission);if(liveMask==0)throw invalid("Actual runtime live mask required");}
    }
    /** Actual independent worker and loader admission. The Windows vector/block extents are OS-owned observations. */
    record NativeGrant(Reg worker,Reg generation,Reg nativeIdentity,Reg resolverObservation,Reg tlsIndex,Reg tlsVector,Reg tlsVectorExtent,
                       Reg tlsBlock,Reg tlsBlockExtent,Reg admissionRow){
        NativeGrant{for(Reg r:List.of(worker,generation,nativeIdentity,resolverObservation))Objects.requireNonNull(r);}
        NativeGrant(Reg worker,Reg generation,Reg nativeIdentity,Reg resolverObservation,Reg tlsIndex,Reg tlsVector,Reg tlsVectorExtent,Reg tlsBlock,Reg tlsBlockExtent){this(worker,generation,nativeIdentity,resolverObservation,tlsIndex,tlsVector,tlsVectorExtent,tlsBlock,tlsBlockExtent,null);}
    }
    record SlotGrant(Reg address,Reg lower,Reg extent,Reg worker,Reg generation,Reg nativeIdentity,Reg observation){
        SlotGrant{for(Reg r:List.of(address,lower,extent,worker,generation,nativeIdentity,observation))Objects.requireNonNull(r);}
    }
    /** No user pointer or TLS header is the source of this admission. The real guarded loader supplies it. */
    interface Authority {
        NativeGrant admit(R8WordBuilder b,Endpoint endpoint,Label refused);
        SlotGrant observe(R8WordBuilder b,Endpoint endpoint,NativeGrant grant,Reg actualSlot,Label refused);
        Root actualRoot(R8WordBuilder b,Endpoint endpoint,NativeGrant grant,SlotGrant slot,Label refused);
    }
    record WorkerSlot(NativeGrant nativeGrant,SlotGrant slotGrant,Reg address){}
    /** The current stack pointer and the admitted worst-case extent below it.
     * The loader observation and grant identify the independently reserved worker stack. */
    record PhysicalStack(Reg grantId,Reg observation,Reg lower,Reg extent,Reg pointer,Reg required,Reg requiredLower){}
    static PhysicalStack admitStack(R8WordBuilder b,Root root,long frameBound,Label refused){
        var grant=root.stack();
        check(grant!=null,"Actual guarded worker stack grant unavailable");
        check(frameBound>0,"Actual callee frame bound unavailable");
        String isa=R8MirForms.isa(b.target());
        long required=Math.addExact(frameBound,isa.equals("x86_64")?8:0);
        Reg sp=b.fresh("private-call-current-stack-pointer");
        if(isa.equals("aarch64"))b.direct("add.imm",Map.of("sf",u(1,1),"sh",u(0,1),"imm12",u(0,12),"rn",gp("sp"),"rd",sp));
        else b.move(sp,gp(isa.equals("x86_64")?"rsp":"x2"));
        pointer(b,sp,16,refused);b.pointer(sp,"STACK");
        nonzero(b,grant.grantId(),refused);nonzero(b,grant.observation(),refused);
        pointer(b,grant.lower(),8,refused);nonzero(b,grant.extent(),refused);
        Reg upper=checkedAdd(b,grant.lower(),grant.extent(),refused);
        atMost(b,sp,upper,refused);
        Reg demand=b.literal(required),lower=checkedSubtract(b,sp,demand,refused);
        atMost(b,grant.lower(),lower,refused);
        return new PhysicalStack(grant.grantId(),grant.observation(),grant.lower(),grant.extent(),sp,demand,lower);
    }
    private static boolean windows(Target target){return target==Target.T_WX||target==Target.T_WA;}
    private static boolean mach(Target target){return target==Target.T_MX||target==Target.T_MA;}
    private static AicException invalid(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private static void check(boolean actual,String text){if(!actual)throw invalid(text);}
    private static void proof(R8EvidenceStore store,ContentRef value){store.verifyPresent(value);}
    /** Actual native dependency identities are supplied by the locked target startup/loader plan. */
    static Endpoint register(R8EvidenceStore store,R8NativeSectionProducer sections,Target target,String moduleId,String rootSymbol,ContentRef rootContract,
                             ContentRef profile,ContentRef loaderContract,SymbolSpec dependency,R8NativeSymbolAddress.Binding tlsIndex,
                             R8Budget.Profile budget,String prefix,long liveMask,R8SymbolJson.Checkpoint check){
        check.check();for(ContentRef ref:List.of(rootContract,profile,loaderContract))proof(store,ref);
        if(windows(target)){
            check(dependency!=null&&dependency.name().equals("_tls_index")&&dependency.kind().equals("OBJECT")&&tlsIndex!=null&&tlsIndex.request().target()==target&&tlsIndex.request().objectSymbolId().equals(dependency.id())&&tlsIndex.request().addend().signum()==0,"Actual loader-owned Windows TLS index symbol unavailable");
            sections.registerRuntimeRootDependency(dependency,false);
        }else if(mach(target)){
            check(dependency!=null&&dependency.name().equals("__tlv_bootstrap")&&dependency.kind().equals("FUNCTION")&&tlsIndex==null,"Actual Mach TLV bootstrap dependency unavailable");sections.registerRuntimeRootDependency(dependency,true);
        }else if(target==Target.T_LA||target==Target.T_LR){
            check(dependency!=null&&dependency.name().equals("__tls_get_addr")&&dependency.kind().equals("FUNCTION")&&tlsIndex==null,"Actual ELF TLS resolver dependency unavailable");sections.registerRuntimeRootDependency(dependency,false);
        }else check(dependency==null&&tlsIndex==null,"ELF x64 TLSDESC uses its loader-bound descriptor, not a substituted resolver symbol");
        var storage=sections.runtimeRootTls(rootSymbol,rootContract);R8NativeSymbolAddress.Binding offset=null;
        if(windows(target)){
            String symbol=storage.sectionOffsetSymbol();var request=new R8NativeSymbolAddress.Request(target,moduleId,rootSymbol,symbol,R8NativeSymbolAddress.Route.DIRECT_LOCAL,"STATIC",BigInteger.ZERO);
            var body=Json.obj("kind","NativeSymbolAddressBinding","request",request.wire(),"declaration_ref",rootContract.wire(),"symbol_plan_ref",storage.source().wire(),"linkage_authority_ref",loaderContract.wire(),"resolution","LOCAL_DEFINITION");
            ContentRef actual=store.putBytes(prefix+"-runtime-root-tls-offset-plan","application/json",Json.canonicalBytes(body,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));
            offset=R8NativeSymbolAddress.bind(store,request,ignored->actual);
        }
        var anchor=sections.runtimeLoaderAdmission(rootSymbol+"-loader-admission",rootContract,profile,loaderContract,R8NativeLoaderRoot.BYTES);
        var request=new R8NativeSymbolAddress.Request(target,moduleId,rootSymbol+"-loader-admission",anchor.id(),R8NativeSymbolAddress.Route.DIRECT_LOCAL,"STATIC",BigInteger.ZERO);
        var body=Json.obj("kind","NativeSymbolAddressBinding","request",request.wire(),"declaration_ref",rootContract.wire(),"symbol_plan_ref",anchor.source().wire(),"linkage_authority_ref",loaderContract.wire(),"resolution","LOCAL_DEFINITION");
        ContentRef actual=store.putBytes(prefix+"-runtime-loader-admission-plan","application/json",Json.canonicalBytes(body,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));
        var admission=R8NativeSymbolAddress.bind(store,request,ignored->actual);
        return new Endpoint(target,storage,rootContract,profile,loaderContract,dependency,tlsIndex,offset,admission,liveMask);
    }
    private static Reg gp(String name){return new Reg(new Register("PHYSICAL",name,"GPR",64));}
    private static Imm u(long value,int width){return new Imm(BigInteger.valueOf(value),width,"UNSIGNED");}
    private static Mem rip(int bits){return new Mem(null,null,1,BigInteger.ZERO,bits,bits/8,"STATIC","RIP_REL");}
    private static Mem mem(Reg base,long displacement,int width,String space){return new Mem(base.register(),null,1,BigInteger.valueOf(displacement),width,width/8,space,"BASE_ONLY");}
    private static void fix(R8WordBuilder b,String instruction,String form,String role,String kind,String symbol,String id,String anchor,String pair){
        b.fixup(new Fixup(id,Json.obj("kind","INSTRUCTION","mir_id",instruction,"opcode_id",form,"operand_role",role),kind,symbol,BigInteger.ZERO,anchor,pair,false));
    }
    private static void symbol(R8WordBuilder b,String form,Map<String,Operand> operands,String role,String kind,String target,String id,String anchor,String pair,List<Reg> uses){
        fix(b,b.directWithUses(form,operands,uses),form,role,kind,target,id,anchor,pair);
    }
    private static Reg copy(R8WordBuilder b,Reg source){Reg actual=b.fresh("runtime-root-address");b.move(actual,source);return actual;}
    private static Reg x64Descriptor(R8WordBuilder b,Endpoint e,Supplier<String> ids){
        Reg rax=gp("rax");String pair=ids.get(),high=ids.get(),call=ids.get(),target=e.storage().addressSymbol();
        symbol(b,"lea/64",Map.of("dest",rax,"addr",rip(64)),"addr","R_X86_64_GOTPC32_TLSDESC",target,high,"NEXT_INSTRUCTION",pair,List.of());
        symbol(b,"call.indirect/rm64",Map.of("target",mem(rax,0,64,"STATIC")),"target","R_X86_64_TLSDESC_CALL",target,call,"INSTRUCTION_START",pair,List.of(rax));
        b.direct("linux.tls.add_tp_rax.fs0",Map.of());return copy(b,rax);
    }
    private static Reg a64Elf(R8WordBuilder b,Endpoint e,Supplier<String> ids){
        Reg x0=gp("x0");String pair=ids.get(),hi=ids.get(),lo=ids.get(),target=e.storage().addressSymbol();
        symbol(b,"adrp",Map.of("pc_target",new Symbol(target,hi),"rd",x0),"pc_target","R_AARCH64_TLSGD_ADR_PAGE21",target,hi,"INSTRUCTION_START",pair,List.of());
        symbol(b,"add.imm",Map.of("sf",u(1,1),"sh",u(0,1),"imm12",new Symbol(target,lo),"rn",x0,"rd",x0),"imm12","R_AARCH64_TLSGD_ADD_LO12_NC",target,lo,"INSTRUCTION_START",pair,List.of());
        String call=ids.get(),resolver=e.resolver().id();symbol(b,"bl",Map.of("pc_target",new Symbol(resolver,call)),"pc_target","R_AARCH64_CALL26",resolver,call,"INSTRUCTION_START",null,List.of(x0));return copy(b,x0);
    }
    private static Reg rvElf(R8WordBuilder b,Endpoint e,Supplier<String> ids){
        Reg a0=gp("x10"),ra=gp("x1");String hi=ids.get(),lo=ids.get(),target=e.storage().addressSymbol();Label anchor=b.label("root-tls-index-hi");b.mark(anchor);String pair=anchor.labelId();
        symbol(b,"auipc",Map.of("rd",a0,"address_high",new Symbol(target,hi)),"address_high","R_RISCV_TLS_GD_HI20",target,hi,"PAIRED_ANCHOR",pair,List.of());
        symbol(b,"addi",Map.of("rd",a0,"rs1",a0,"imm12",new Symbol(pair,lo)),"imm12","R_RISCV_PCREL_LO12_I",pair,lo,"PAIRED_ANCHOR",pair,List.of());
        String call=ids.get(),callPair=ids.get(),resolver=e.resolver().id();symbol(b,"auipc",Map.of("rd",ra,"address_high",new Symbol(resolver,call)),"address_high","R_RISCV_CALL_PLT",resolver,call,"PAIRED_ANCHOR",callPair,List.of());
        b.directWithUses("jalr",Map.of("rd",ra,"rs1",ra,"imm12",new Imm(BigInteger.ZERO,12,"SIGNED")),List.of(a0));return copy(b,a0);
    }
    private static Reg x64Mach(R8WordBuilder b,Endpoint e,Supplier<String> ids,Label refused){
        Reg rdi=gp("rdi"),rax=gp("rax");String target=e.storage().addressSymbol(),id=ids.get();
        symbol(b,"mov.r_rm/64/RM",Map.of("dest",rdi,"src",rip(64)),"src","X86_64_RELOC_TLV",target,id,"NEXT_INSTRUCTION",null,List.of());
        b.directWithUses("call.indirect/rm64",Map.of("target",mem(rdi,0,64,"STATIC")),List.of(rdi));return copy(b,rax);
    }
    private static Reg a64Mach(R8WordBuilder b,Endpoint e,Supplier<String> ids,Label refused){
        Reg x0=gp("x0"),x1=gp("x1");String target=e.storage().addressSymbol(),pair=ids.get(),hi=ids.get(),lo=ids.get();
        symbol(b,"adrp",Map.of("pc_target",new Symbol(target,hi),"rd",x0),"pc_target","ARM64_RELOC_TLVP_LOAD_PAGE21",target,hi,"INSTRUCTION_START",pair,List.of());
        symbol(b,"ldr.8.unsignedoff",Map.of("rt",x0,"address",mem(x0,0,64,"STATIC")),"address","ARM64_RELOC_TLVP_LOAD_PAGEOFF12",target,lo,"INSTRUCTION_START",pair,List.of());
        pointer(b,x0,8,refused);b.direct("ldr.8.unsignedoff",Map.of("rt",x1,"address",mem(x0,0,64,"STATIC")));pointer(b,x1,4,refused);b.directWithUses("blr",Map.of("rn",x1),List.of(x0));return copy(b,x0);
    }
    private static Reg dword(R8WordBuilder b,Reg address){
        Reg value=b.fresh("runtime-tls-dword",32);Mem field=mem(address,0,32,"STATIC");
        if(b.target()==Target.T_WX)b.direct("mov.r_rm/32/RM",Map.of("dest",value,"src",field));else b.direct("ldr.4.unsignedoff",Map.of("rt",value,"address",field));
        return b.view(value,64);
    }
    private static Reg windows(R8WordBuilder b,Endpoint e,NativeGrant grant,Supplier<String> ids,Label refused){
        for(Reg r:List.of(grant.tlsIndex(),grant.tlsVector(),grant.tlsVectorExtent(),grant.tlsBlock(),grant.tlsBlockExtent()))Objects.requireNonNull(r);
        Reg idxAddress=b.fresh("runtime-tls-index-address");R8NativeSymbolAddress.emitPrivate(b,idxAddress,e.tlsIndex(),ids,refused);Reg index=dword(b,idxAddress);equal(b,index,grant.tlsIndex(),refused);
        Reg nativeVector=gp(b.target()==Target.T_WX?"r11":"x11");if(b.target()==Target.T_WX)b.direct("windows.tls.teb_vector.gs58",Map.of("dest",nativeVector));else b.direct("ldr.8.unsignedoff",Map.of("rt",nativeVector,"address",mem(gp("x18"),88,64,"TLS")));Reg vector=copy(b,nativeVector);
        pointer(b,vector,8,refused);equal(b,vector,grant.tlsVector(),refused);Reg byteOffset=checkedMultiply(b,index,8,refused);atMost(b,checkedAdd(b,byteOffset,b.literal(8),refused),grant.tlsVectorExtent(),refused);
        Reg tlsBlockAddress=checkedAdd(b,vector,byteOffset,refused);b.pointer(tlsBlockAddress,"TLS");Reg block=loadWord(b,tlsBlockAddress,0);pointer(b,block,8,refused);equal(b,block,grant.tlsBlock(),refused);
        Reg offsetAddress=b.fresh("runtime-root-tls-relative-offset");R8NativeSymbolAddress.emitPrivate(b,offsetAddress,e.sectionOffset(),ids,refused);Reg offset=dword(b,offsetAddress);
        atMost(b,checkedAdd(b,offset,b.literal(8),refused),grant.tlsBlockExtent(),refused);return checkedAdd(b,block,offset,refused);
    }
    private static Reg resolveNonWindows(R8WordBuilder b,Endpoint endpoint,Supplier<String> ids,Label refused){
        return switch(b.target()){case T_LX->x64Descriptor(b,endpoint,ids);case T_LA->a64Elf(b,endpoint,ids);case T_LR->rvElf(b,endpoint,ids);case T_MX->x64Mach(b,endpoint,ids,refused);case T_MA->a64Mach(b,endpoint,ids,refused);default->throw invalid("Unexpected non-Windows TLS resolver route");};
    }
    static WorkerSlot slot(R8WordBuilder b,Endpoint endpoint,Authority source,Supplier<String> ids,Label refused){
        check(endpoint.target()==b.target(),"Actual root TLS target differs");
        NativeGrant grant;Reg actual;
        if(!windows(b.target())&&source instanceof R8NativeLoaderRoot loader){
            // Verify the protected image's loader/resolver publication before a native TLS resolver call;
            // then match its returned address against the independently published worker slot directory.
            Reg admitted=loader.beforeResolve(b,endpoint,refused);
            actual=resolveNonWindows(b,endpoint,ids,refused);
            grant=loader.admitResolved(b,endpoint,admitted,actual,refused);
        }else{
            grant=Objects.requireNonNull(source.admit(b,endpoint,refused));
            actual=windows(b.target())?windows(b,endpoint,grant,ids,refused):resolveNonWindows(b,endpoint,ids,refused);
        }
        for(Reg r:List.of(grant.worker(),grant.generation(),grant.nativeIdentity(),grant.resolverObservation()))nonzero(b,r,refused);
        SlotGrant admitted=Objects.requireNonNull(source.observe(b,endpoint,grant,actual,refused));equal(b,actual,admitted.address(),refused);equal(b,grant.worker(),admitted.worker(),refused);equal(b,grant.generation(),admitted.generation(),refused);equal(b,grant.nativeIdentity(),admitted.nativeIdentity(),refused);nonzero(b,admitted.observation(),refused);
        pointer(b,actual,8,refused);pointer(b,admitted.lower(),1,refused);atMost(b,admitted.lower(),actual,refused);atMost(b,checkedAdd(b,actual,b.literal(8),refused),checkedAdd(b,admitted.lower(),admitted.extent(),refused),refused);b.pointer(actual,"TLS");
        return new WorkerSlot(grant,admitted,actual);
    }
    private static long magic(){return word("AICRT\0\1\0".getBytes(StandardCharsets.US_ASCII),0);}
    private static NativeContext context(R8WordBuilder b,Root root){Reg absent=b.literal(0);return new NativeContext(root.context(),absent,absent,absent);}
    private static void header(R8WordBuilder b,Endpoint endpoint,Root root,Label refused){
        pointer(b,root.context(),8,refused);b.pointer(root.context(),"HEAP");checkedAdd(b,root.context(),b.literal(112),refused);
        constant(b,loadWord(b,root.context(),0),magic(),refused);constant(b,loadWord(b,root.context(),8),112L<<32|1,refused);
        byte[] digest=java.util.HexFormat.of().parseHex(endpoint.profile().sha256());for(int off=0;off<32;off+=8)constant(b,loadWord(b,root.context(),16+off),word(digest,off),refused);
        constant(b,and(b,loadWord(b,root.context(),56),b.literal(endpoint.liveMask())),endpoint.liveMask(),refused);
    }
    static void worker(R8WordBuilder b,WorkerSlot slot,Root root,Label refused){
        equal(b,slot.nativeGrant().worker(),root.worker(),refused);equal(b,slot.nativeGrant().generation(),root.workerGeneration(),refused);
        var current=R8NativeActorLowering.closingIdentity(b,context(b,root),false,refused);equal(b,slot.nativeGrant().nativeIdentity(),current.nativeIdentity(),refused);equal(b,root.worker(),current.worker(),refused);equal(b,root.workerGeneration(),current.workerGeneration(),refused);
    }
    /** Must receive an independently admitted actual RuntimeContext backing from guarded worker startup. */
    static void initialize(R8WordBuilder b,Endpoint endpoint,WorkerSlot slot,Root root,Region backing,Label refused){
        constant(b,loadWord(b,slot.address(),0),0,refused);equal(b,root.context(),backing.address(),refused);
        nonzero(b,root.observation(),refused);nonzero(b,root.instance(),refused);equal(b,root.worker(),slot.nativeGrant().worker(),refused);equal(b,root.workerGeneration(),slot.nativeGrant().generation(),refused);
        // These directory and ledger addresses are real independent bootstrap-owned material; no reads derive them from an uninitialised prefix.
        pointer(b,root.directory(),8,refused);pointer(b,root.ledger(),8,refused);b.pointer(root.directory(),"HEAP");b.pointer(root.ledger(),"HEAP");
        constant(b,field(b,root.directory(),"MemoryDirectoryPrefix","magic"),word("AICMEM1\0".getBytes(StandardCharsets.US_ASCII),0),refused);
        constant(b,field(b,root.ledger(),"LedgerDirectoryPrefix","magic"),word("AICLED1\0".getBytes(StandardCharsets.US_ASCII),0),refused);
        equal(b,field(b,root.directory(),"MemoryDirectoryPrefix","runtime_instance"),root.instance(),refused);equal(b,field(b,root.ledger(),"LedgerDirectoryPrefix","runtime_instance"),root.instance(),refused);
        equal(b,field(b,root.directory(),"MemoryDirectoryPrefix","shared_ledger_ptr"),root.ledger(),refused);equal(b,field(b,root.directory(),"MemoryDirectoryPrefix","process_scope"),root.processScope(),refused);
        equal(b,field(b,root.ledger(),"LedgerDirectoryPrefix","run_ledger_identity"),root.run(),refused);equal(b,field(b,root.ledger(),"LedgerDirectoryPrefix","ledger_generation"),root.generation(),refused);equal(b,field(b,root.ledger(),"LedgerDirectoryPrefix","authority_id"),root.authority(),refused);
        R8NativeFrameAdmission.verifyRegisteredBacking(b,root,backing,112,8,true,refused);
        Reg address=root.context();b.pointer(address,"HEAP");b.storeWord(address,0,b.literal(magic()));b.storeWord(address,8,b.literal(112L<<32|1));byte[] profile=java.util.HexFormat.of().parseHex(endpoint.profile().sha256());
        for(int off=0;off<32;off+=8)b.storeWord(address,16+off,b.literal(word(profile,off)));b.storeWord(address,48,root.instance());b.storeWord(address,56,b.literal(endpoint.liveMask()));
        List<Reg> actual=List.of(root.ledger(),root.directory(),root.actors(),root.services(),root.outcomes(),root.guard());for(int i=0;i<actual.size();i++){pointer(b,actual.get(i),8,refused);b.storeWord(address,64+i*8L,actual.get(i));}
        physicalFence(b);header(b,endpoint,root,refused);R8NativeFrameAdmission.verifyRoot(b,context(b,root),root,refused);worker(b,slot,root,refused);
        b.storeWord(slot.address(),0,address);physicalFence(b);
    }
    /** Lookup never dereferences incoming private ctx before independent current-worker TLS/root authority. */
    static Root lookup(R8WordBuilder b,Endpoint endpoint,Authority source,Supplier<String> ids,Reg incoming,Label refused){
        WorkerSlot slot=slot(b,endpoint,source,ids,refused);Root root=Objects.requireNonNull(source.actualRoot(b,endpoint,slot.nativeGrant(),slot.slotGrant(),refused));
        equal(b,loadWord(b,slot.address(),0),root.context(),refused);if(incoming!=null)equal(b,incoming,root.context(),refused);nonzero(b,root.observation(),refused);
        header(b,endpoint,root,refused);R8NativeFrameAdmission.verifyRoot(b,context(b,root),root,refused);worker(b,slot,root,refused);return root;
    }
    /** Only known worker retirement may remove the active cell; unresolved shutdown preserves the original root. */
    static void clear(R8WordBuilder b,Endpoint endpoint,WorkerSlot slot,Root root,Reg knownRetirement,Reg observation,Label unknown){
        constant(b,knownRetirement,0,unknown);nonzero(b,observation,unknown);equal(b,loadWord(b,slot.address(),0),root.context(),unknown);
        equal(b,slot.nativeGrant().worker(),root.worker(),unknown);equal(b,slot.nativeGrant().generation(),root.workerGeneration(),unknown);
        b.storeWord(root.context(),56,b.literal(0));physicalFence(b);b.storeWord(slot.address(),0,b.literal(0));physicalFence(b);
    }
}
