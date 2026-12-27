package aic;

import aic.R8MachineIR.*;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

/** DP09 four-pointer private convention. Only validated compiler-owned call bindings enter construction. */
final class R8NativePrivateCalls {
    private R8NativePrivateCalls(){}
    record Pointers(Reg context,Reg callPlan,Reg arguments,Reg result){
        Pointers{Objects.requireNonNull(context);Objects.requireNonNull(callPlan);Objects.requireNonNull(arguments);Objects.requireNonNull(result);}
        List<Reg> words(){return List.of(context,callPlan,arguments,result);}
    }
    record CallTarget(Operand entry,String relocationKind){CallTarget{Objects.requireNonNull(entry);if(!(entry instanceof Reg||entry instanceof Label||entry instanceof Symbol))throw invalid("Exact admitted private callee form required");if((entry instanceof Symbol)!=(relocationKind!=null))throw invalid("Private external relocation selector mismatch");}}
    record StatusEdges(Label completed,Label trapped,Label unknown,Label blocked){StatusEdges{Objects.requireNonNull(completed);Objects.requireNonNull(trapped);Objects.requireNonNull(unknown);Objects.requireNonNull(blocked);}}
    record OutcomeEdges(Label normal,Label typedException,Label invalid){OutcomeEdges{Objects.requireNonNull(normal);Objects.requireNonNull(typedException);Objects.requireNonNull(invalid);}}
    static List<Reg> arguments(Target target){return switch(target){
        case T_LX,T_MX->List.of(gp("rdi"),gp("rsi"),gp("rdx"),gp("rcx"));
        case T_WX->List.of(gp("rcx"),gp("rdx"),gp("r8"),gp("r9"));
        case T_LA,T_MA,T_WA->List.of(gp("x0"),gp("x1"),gp("x2"),gp("x3"));
        case T_LR->List.of(gp("x10"),gp("x11"),gp("x12"),gp("x13"));};}
    static Reg status(Target target){return switch(target){case T_LX,T_MX,T_WX->gp("rax");case T_LA,T_MA,T_WA->gp("x0");case T_LR->gp("x10");};}
    static int homeBytes(Target target){return target==Target.T_WX?32:0;}
    private static Reg gp(String name){return new Reg(R8MirForms.physical(name,64,"GPR"));}
    private static AicException invalid(String text){return new AicException("E_ARTIFACT_CONFLICT",text);}
    private static Reg copy(R8WordBuilder b,Reg value){if(value.register().widthBits()!=64||R8MirForms.vectorRegister(value.register()))throw invalid("Private pointer operand must be a protected exact word register");Reg out=b.fresh("private-call-move");b.move(out,value);return out;}
    /** Stage every incoming pointer and indirect callee before writing any ABI argument register. */
    static Reg emit(R8WordBuilder b,CallTarget call,Pointers pointers,Supplier<String> ids){
        Target target=b.target();List<Reg> argumentRegisters=arguments(target),staged=new ArrayList<>();for(Reg value:pointers.words())staged.add(copy(b,value));Operand entry=call.entry();if(entry instanceof Reg register)entry=copy(b,register);
        for(int i=0;i<4;i++)b.move(argumentRegisters.get(i),staged.get(i));
        boolean x86=R8MirForms.isa(target).equals("x86_64"),rv=target==Target.T_LR;
        if(entry instanceof Reg indirect){if(x86)b.directWithUses("call.indirect/rm64",Map.of("target",indirect),argumentRegisters);else if(rv)b.directWithUses("jalr",Map.of("rd",gp("x1"),"rs1",indirect,"imm12",new Imm(BigInteger.ZERO,12,"SIGNED")),argumentRegisters);else b.directWithUses("blr",Map.of("rn",indirect),argumentRegisters);}
        else if(entry instanceof Label label){if(label.relocIntentId()!=null)throw invalid("Private direct label cannot carry an external relocation");if(x86)b.directWithUses("call.rel32/rel32",Map.of("target",label),argumentRegisters);else if(rv)b.directWithUses("jal",Map.of("rd",gp("x1"),"pc_target",label),argumentRegisters);else b.directWithUses("bl",Map.of("pc_target",label),argumentRegisters);}
        else if(entry instanceof Symbol symbol){String kind=call.relocationKind();String form,role,anchor,pair=null,callId;
            if(rv&&(kind.equals("R_RISCV_CALL")||kind.equals("R_RISCV_CALL_PLT"))){form="auipc";role="address_high";anchor="PAIRED_ANCHOR";pair=ids.get();Reg link=gp("x1");callId=b.directWithUses(form,Map.of("rd",link,role,symbol),List.of());b.directWithUses("jalr",Map.of("rd",link,"rs1",link,"imm12",new Imm(BigInteger.ZERO,12,"SIGNED")),argumentRegisters);}
            else if(rv){form="jal";role="pc_target";anchor="INSTRUCTION_START";if(!kind.equals("R_RISCV_JAL"))throw invalid("Unadopted RV64 private call relocation");callId=b.directWithUses(form,Map.of("rd",gp("x1"),role,symbol),argumentRegisters);}
            else if(x86){form="call.rel32/rel32";role="target";anchor="NEXT_INSTRUCTION";String required=target==Target.T_LX?"R_X86_64_PLT32":target==Target.T_MX?"X86_64_RELOC_BRANCH":"IMAGE_REL_AMD64_REL32";if(!required.equals(kind)&&!(target==Target.T_LX&&kind.equals("R_X86_64_PC32")))throw invalid("Private x64 call relocation differs from target");callId=b.directWithUses(form,Map.of(role,symbol),argumentRegisters);}
            else{form="bl";role="pc_target";anchor="INSTRUCTION_START";String required=target==Target.T_LA?"R_AARCH64_CALL26":target==Target.T_MA?"ARM64_RELOC_BRANCH26":"IMAGE_REL_ARM64_BRANCH26";if(!required.equals(kind))throw invalid("Private A64 call relocation differs from target");callId=b.directWithUses(form,Map.of(role,symbol),argumentRegisters);}
            b.fixup(new Fixup(symbol.relocIntentId(),Json.obj("kind","INSTRUCTION","mir_id",callId,"opcode_id",form,"operand_role",role),kind,symbol.symbolId(),BigInteger.ZERO,anchor,pair,false));
        }else throw invalid("Exact actual private call entry unavailable");
        return b.binary("AND",status(target),b.literal(BigInteger.valueOf(0xffffffffL)));
    }
    /** Nonzero or unrecognized status is never ordinary semantic completion. */
    static void dispatchStatus(R8WordBuilder b,Reg status,StatusEdges continuations){b.branchZero(status,continuations.completed());b.branchZero(b.binary("XOR",status,b.literal(BigInteger.ONE)),continuations.trapped());b.branchZero(b.binary("XOR",status,b.literal(BigInteger.valueOf(3))),continuations.blocked());b.jump(continuations.unknown());}
    /** Caller supplies the original bound packet tags and the exact typed CFG continuations. */
    static void dispatchOutcome(R8WordBuilder b,Reg tag,BigInteger normalTag,BigInteger exceptionTag,OutcomeEdges continuations){if(normalTag.equals(exceptionTag)||normalTag.signum()<0||exceptionTag.signum()<0||normalTag.bitLength()>64||exceptionTag.bitLength()>64)throw invalid("Exact private outcome tag identities differ");b.branchZero(b.binary("XOR",tag,b.literal(normalTag)),continuations.normal());b.branchZero(b.binary("XOR",tag,b.literal(exceptionTag)),continuations.typedException());b.jump(continuations.invalid());}
}
