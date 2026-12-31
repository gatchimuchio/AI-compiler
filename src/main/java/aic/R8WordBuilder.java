package aic;

import aic.R8MachineIR.*;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Bounded algorithm construction into actual selected word-machine forms and explicit machine CFG. */
final class R8WordBuilder {
    private static final BigInteger MODULUS=BigInteger.ONE.shiftLeft(64),MASK=MODULUS.subtract(BigInteger.ONE);
    record Scratch(Reg base,long offset,long bytes){}
    record Output(List<Block> blocks,long scratchBytes,List<Fixup> fixups){Output{blocks=List.copyOf(blocks);fixups=List.copyOf(fixups);}}
    @FunctionalInterface interface TrapSink {void emit(R8WordBuilder builder,String code,Reg lane);}
    @FunctionalInterface interface CallSink {void emit(R8WordBuilder builder,String helperKey,List<Reg> arguments,List<Reg> results);}
    private static final class Draft {
        final Label label;final List<Instruction> instructions=new ArrayList<>();final List<String> incoming=new ArrayList<>(),outgoing=new ArrayList<>();boolean terminal;
        Draft(Label label){this.label=label;}
    }
    private record Edge(String id,Label from,Label to){}
    private final R8Product.Target target;private final String prefix,sectionId;
    private final Reg scratchBase,status;private final Label epilogue;
    private final TrapSink traps;private final CallSink calls;private final R8SymbolJson.Checkpoint checkpoint;
    private final Map<String,Draft> drafts=new LinkedHashMap<>();private final List<Edge> edges=new ArrayList<>();private final List<Fixup> fixups=new ArrayList<>();
    private final Map<String,String> pointerSpaces=new LinkedHashMap<>();
    private Draft current;private long nextWord,nextInstruction,nextLabel,nextEdge,scratchBytes;
    private List<String> sourceIds;private List<String> pendingCharges=List.of();
    R8WordBuilder(R8Product.Target target,String prefix,String sectionId,List<String> sourceIds,Reg scratchBase,Reg status,Label epilogue,
                  TrapSink traps,CallSink calls,R8SymbolJson.Checkpoint checkpoint){
        this.target=Objects.requireNonNull(target);this.prefix=Objects.requireNonNull(prefix);this.sectionId=Objects.requireNonNull(sectionId);this.sourceIds=List.copyOf(sourceIds);
        this.scratchBase=scratchBase;this.status=status;this.epilogue=epilogue;this.traps=traps;this.calls=calls;this.checkpoint=Objects.requireNonNull(checkpoint);
        if(scratchBase!=null)pointer(scratchBase,"STACK");
        mark(new Label(prefix+"-entry",sectionId,null));
    }
    R8Product.Target target(){return target;}
    Reg fresh(){return fresh(64);}
    Reg fresh(String hint){return fresh(hint,64);}
    Reg fresh(int widthBits){return fresh("word",widthBits);}
    Reg fresh(String hint,int widthBits){checkpoint.check();return new Reg(new Register("VIRTUAL",prefix+"-"+hint+"-"+nextWord++,"GPR",widthBits));}
    Reg view(Reg original,int widthBits){return new Reg(original.register().view(widthBits));}
    void pointer(Reg base,String addressSpace){if(!Set.of("STACK","STATIC","HEAP","TLS","REGISTERED_EXTERN","USER_REGION","CODE").contains(addressSpace))throw invalid("Unregistered protected pointer address space");pointerSpaces.put(base.register().name(),addressSpace);}
    Label label(){return label("block");}
    Label label(String hint){checkpoint.check();return new Label(prefix+"-"+hint+"-"+nextLabel++,sectionId,null);}
    private String instructionId(){return prefix+"-mi-"+nextInstruction++;}
    void source(List<String> actual,List<String> charges){if(!pendingCharges.isEmpty())throw invalid("Unconsumed actual semantic site admission");sourceIds=List.copyOf(actual);pendingCharges=List.copyOf(charges);}
    private static AicException invalid(String text){return new AicException("E_ARTIFACT_CONFLICT",text);}
    private void open(){checkpoint.check();if(current==null||current.terminal)throw invalid("No live actual machine block for emission");}
    private void edge(Label to){String id=prefix+"-edge-"+nextEdge++;edges.add(new Edge(id,current.label,to));current.outgoing.add(id);}
    void mark(Label label){
        checkpoint.check();if(!sectionId.equals(label.sectionId())||drafts.containsKey(label.labelId()))throw invalid("Duplicate or foreign machine label");
        if(current!=null&&!current.terminal){edge(label);current.terminal=true;}current=new Draft(label);drafts.put(label.labelId(),current);
    }
    private void emit(List<Instruction> instructions){
        open();if(instructions.isEmpty())throw invalid("Selected word macro emitted no machine forms");current.instructions.addAll(instructions);pendingCharges=List.of();
    }
    void word(String primitive,Map<String,Operand> inputs){open();emit(R8MirForms.expand(target,primitive,inputs,this::instructionId,sourceIds,pendingCharges));}
    void direct(String form,Map<String,Operand> inputs){open();emit(List.of(R8MirForms.direct(target,form,inputs,instructionId(),sourceIds,pendingCharges)));}
    String directWithUses(String form,Map<String,Operand> inputs,List<Reg> additionalUses){
        open();Instruction actual=R8MirForms.direct(target,form,inputs,instructionId(),sourceIds,pendingCharges);
        List<Register> uses=new ArrayList<>(actual.uses());for(Reg value:additionalUses)if(!uses.contains(value.register()))uses.add(value.register());
        Instruction bound=new Instruction(actual.id(),actual.mnemonic(),actual.opcodeId(),actual.operands(),actual.features(),actual.defs(),uses,actual.implicitEffects(),actual.sourceIds(),actual.chargeSiteIds());emit(List.of(bound));return bound.id();
    }
    Reg literal(long bits){return literal(new BigInteger(Long.toUnsignedString(bits)));}
    Reg literal(BigInteger bits){Reg result=fresh("literal");literal(result,bits);return result;}
    void literal(Reg destination,long bits){literal(destination,new BigInteger(Long.toUnsignedString(bits)));}
    void literal(Reg destination,BigInteger bits){
        if(bits.compareTo(MODULUS.negate())<0||bits.compareTo(MODULUS)>=0)throw invalid("Word literal outside one exact 64-bit representation");
        word("LITERAL",Map.of("d",view(destination,64),"value",new Imm(bits.and(MASK),64,"BIT_PATTERN")));pointerSpaces.remove(destination.register().name());
    }
    /** The exact native prologue extent is only known after register allocation. Emit the
     * ordinary target literal now; pass 07 binds its tagged immediate parts to the final plan. */
    Reg frameExtent(){
        Reg destination=fresh("entry-frame-extent");
        String marker=prefix+"-frame-extent-"+nextInstruction+++"-part-";
        java.util.concurrent.atomic.AtomicInteger part=new java.util.concurrent.atomic.AtomicInteger();
        emit(R8MirForms.expand(target,"LITERAL",Map.of("d",destination,"value",new Imm(BigInteger.ZERO,64,"BIT_PATTERN")),
                ()->marker+part.getAndIncrement(),sourceIds,pendingCharges));
        return destination;
    }
    Reg binary(String macro,Reg a,Reg b){Reg result=fresh(macro.toLowerCase(java.util.Locale.ROOT));binary(macro,result,a,b);return result;}
    void binary(String macro,Reg destination,Reg a,Reg b){
        if(!Set.of("ADD","SUB","AND","OR","XOR","SHL","LSHR","ASHR","ULT","SLT","EQ","MULLO").contains(macro))throw invalid("Unregistered binary word primitive: "+macro);
        String aSpace=pointerSpaces.get(a.register().name()),bSpace=pointerSpaces.get(b.register().name());
        word(macro,Map.of("d",view(destination,64),"a",view(a,64),"b",view(b,64)));
        if(Set.of("ADD","SUB").contains(macro)&&aSpace!=null&&bSpace==null)pointer(destination,aSpace);
        else if(macro.equals("ADD")&&aSpace==null&&bSpace!=null)pointer(destination,bSpace);else pointerSpaces.remove(destination.register().name());
    }
    void move(Reg destination,Reg source){if(!destination.equals(source)){String space=pointerSpaces.get(source.register().name());word("MOVE",Map.of("d",view(destination,64),"a",view(source,64)));if(space!=null)pointer(destination,space);else pointerSpaces.remove(destination.register().name());}}
    void jump(Label targetLabel){word("BRANCH",Map.of("label",targetLabel));edge(targetLabel);current.terminal=true;}
    void branchZero(Reg condition,Label targetLabel){
        word("BRANCH_ZERO",Map.of("a",view(condition,64),"label",targetLabel));edge(targetLabel);Label fallthrough=label("fallthrough");edge(fallthrough);current.terminal=true;mark(fallthrough);
    }
    private Reg address(Reg base,long offset){return offset==0?view(base,64):binary("ADD",view(base,64),literal(offset));}
    private Mem memory(Reg base,long offset,int width,String space){Reg actual=address(base,offset);return new Mem(actual.register(),null,1,BigInteger.ZERO,width,width/8,pointerSpaces.getOrDefault(actual.register().name(),space),"BASE_ONLY");}
    Reg loadWord(Reg base,long offset){Reg result=fresh("load");loadWord(result,base,offset);return result;}
    void loadWord(Reg destination,Reg base,long offset){word("LOAD_WORD",Map.of("d",view(destination,64),"address",memory(base,offset,64,"HEAP")));pointerSpaces.remove(destination.register().name());}
    Reg loadByte(Reg base,long offset){Reg result=fresh("byte");loadByte(result,base,offset);return result;}
    void loadByte(Reg destination,Reg base,long offset){word("LOAD_BYTE",Map.of("d",view(destination,64),"address",memory(base,offset,8,"HEAP")));pointerSpaces.remove(destination.register().name());}
    void storeWord(Reg base,long offset,Reg value){word("STORE_WORD",Map.of("a",view(value,64),"address",memory(base,offset,64,"HEAP")));}
    void storeByte(Reg base,long offset,Reg value){word("STORE_BYTE",Map.of("a",view(value,64),"address",memory(base,offset,8,"HEAP")));}
    Scratch scratch(long bytes,long align){
        checkpoint.check();if(scratchBase==null||bytes<=0||align<=0||(align&(align-1))!=0)throw invalid("Actual positive bounded helper scratch required");
        long offset=Math.addExact(scratchBytes,align-1)&-align;scratchBytes=Math.addExact(offset,bytes);return new Scratch(address(scratchBase,offset),offset,bytes);
    }
    long scratchBytes(){return scratchBytes;}
    void trap(String code,Reg lane){if(traps==null)throw invalid("Actual native trap diagnostic emitter unavailable");traps.emit(this,code,lane);status(1);}
    void status(int actual){if(status==null||epilogue==null||actual<0||actual>3)throw invalid("Actual private helper status path unavailable");literal(status,actual);jump(epilogue);}
    void callHelper(String key,List<Reg> args,List<Reg> results){if(calls==null)throw invalid("Actual native helper ABI/target unavailable: "+key);calls.emit(this,key,List.copyOf(args),List.copyOf(results));}
    void fixup(Fixup actual){if(fixups.stream().anyMatch(f->f.id().equals(actual.id())))throw invalid("Duplicate symbolic fixup");fixups.add(actual);}
    boolean terminated(){return current!=null&&current.terminal;}
    void terminate(){open();current.terminal=true;}
    Output finish(){
        checkpoint.check();if(current==null||!current.terminal||!pendingCharges.isEmpty())throw invalid("Actual machine body has unclosed control or unbound charge");
        for(Edge edge:edges){Draft destination=drafts.get(edge.to().labelId());if(destination==null)throw invalid("Machine branch target was not emitted: "+edge.to().labelId());destination.incoming.add(edge.id());}
        List<Block> blocks=drafts.values().stream().map(d->new Block(d.label.labelId(),sectionId,List.of(d.label.labelId()),d.incoming,d.outgoing,d.instructions)).toList();
        return new Output(blocks,scratchBytes,fixups);
    }
}
