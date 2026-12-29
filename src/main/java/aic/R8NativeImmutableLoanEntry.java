package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeValueFrame.EntryFrames;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.ParamSpec;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Actual callee entry and known terminal closure of a retained immutable READ logical loan. */
final class R8NativeImmutableLoanEntry {
    private R8NativeImmutableLoanEntry(){}
    static final long INACTIVE=0,CLOSED=1;
    record FrameGrant(Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg ticket,Reg functionIndex,
                      Reg arguments,Reg result,Reg actor,Reg actorGeneration,Reg worker,Reg workerGeneration,Reg scope,Reg scopeIdentity,
                      Reg lifetime,Reg callerScope,Reg callerLifetime,Reg loanAuthority,Reg entryEvidence,Reg frameReceipt){}
    /** Exact retained carrier receipt plus actual lookup provenance and independently retained live code/backing evidence. */
    record LeafGrant(Reg ticket,Reg frameReceipt,Reg ordinal,Reg piece,Reg type,R8NativePrivateCarrierTransfer.Receipt retained,
                     Reg sourceScope,Reg recipientScope,Reg recipientLifetime,Reg originalReceipt,Reg entryLiveness,
                     Reg codeIdentity,Reg moduleIdentity,Reg functionIdentity,Reg signatureIdentity,Reg abiIdentity){}
    interface Authority {
        FrameGrant frameLocked(R8WordBuilder b,Environment env,FunctionEntry entry,EntryFrames frames,Label unknown);
        LeafGrant leafLocked(R8WordBuilder b,FrameGrant frame,R8NativePrivateCarrierTransfer.Leaf leaf,Label unknown);
    }
    record EntryLoan(int ordinal,int piece,List<R8LegalIR.PathStep> path,ParamSpec parameter,Type type,Reg typeIndex,Reg active,
                     Reg source,Reg descriptor,Reg length,Reg sourceLifetime,Reg lifetimeEvidence,Reg loanEvidence,Reg registryEvidence,
                     Reg originalReceipt,Reg entryLiveness,Reg codeIdentity,Reg moduleIdentity,Reg functionIdentity,Reg signatureIdentity,Reg abiIdentity){EntryLoan{path=List.copyOf(path);}}
    record EntryRows(Reg ticket,Reg frameReceipt,Reg callerScope,Reg callerLifetime,Reg scope,Reg lifetime,Reg loanAuthority,List<EntryLoan> loans){EntryRows{loans=List.copyOf(loans);}}
    /** The independently observed known frame terminal and exact closed logical loan receipt population. */
    record Closure(Reg ticket,Reg frameReceipt,Reg callerScope,Reg callerLifetime,Reg scope,Reg lifetime,Reg loanAuthority,Reg terminalEvidence,Reg known,Reg observation){}
    record CloseLoan(int ordinal,int piece,List<R8LegalIR.PathStep> path,ParamSpec parameter,Reg ticket,Reg frameReceipt,Reg type,
                     Reg active,Reg source,Reg descriptor,Reg length,Reg sourceLifetime,Reg lifetimeEvidence,Reg loanEvidence,Reg registryEvidence,
                     Reg originalReceipt,Reg entryLiveness,Reg codeIdentity,Reg moduleIdentity,Reg functionIdentity,Reg signatureIdentity,Reg abiIdentity,
                     Reg terminalEvidence,Reg disposition,Reg authorization,Reg observation){CloseLoan{path=List.copyOf(path);}}
    record CloseResult(Reg observation,List<CloseLoan> loans){CloseResult{loans=List.copyOf(loans);}}
    private static boolean immutable(Type type){return Set.of(TypeKind.BYTES,TypeKind.STRING,TypeKind.FUNCTION_REF).contains(type.kind());}
    private static boolean logicalRead(ParamSpec parameter){
        if(parameter==null||!parameter.passMode().equals("BORROW"))return false;var policy=parameter.borrowPolicy();
        return R8TypedCore.text(policy,"kind").equals("READ")&&Set.of("CALL_ONLY","SOURCE_LIFETIME").contains(R8TypedCore.text(policy,"lifetime"))&&R8TypedCore.text(policy,"escape").equals("FORBID")&&R8TypedCore.option(policy.field("destination_policy_ref"))==null;
    }
    static boolean needsCapture(FunctionEntry entry,List<Slot> entered){
        var fixed=entry.function().signature().parameters();if(entered.size()<fixed.size())throw invalid("Exact fixed private entry carrier arguments required");
        for(int i=0;i<fixed.size();i++)if(logicalRead(fixed.get(i))&&entered.get(i).pieces().stream().anyMatch(piece->immutable(piece.type())))return true;return false;
    }
    private static Reg freeze(R8WordBuilder b,Reg value){Reg result=b.fresh();b.move(result,value);return result;}
    private static void sameParameter(ParamSpec actual,ParamSpec expected){
        if(actual==null||expected==null||!actual.id().equals(expected.id())||!actual.type().id().equals(expected.type().id())||!actual.passMode().equals(expected.passMode())
                ||!R8NumericDomain.wireValue(actual.borrowPolicy()).equals(R8NumericDomain.wireValue(expected.borrowPolicy())))throw invalid("Exact retained immutable BORROW parameter policy differs");
    }
    private static void verifyFrame(R8WordBuilder b,Environment env,FunctionEntry entry,EntryFrames frames,FrameGrant grant,Reg directory,Label unknown){
        var current=R8NativeActorLowering.closingIdentity(b,env.context(),false,unknown);
        List<Reg> supplied=List.of(grant.runtimeInstance(),grant.runLedger(),grant.ledgerGeneration(),grant.authority(),grant.functionIndex(),grant.arguments(),grant.result(),grant.actor(),grant.actorGeneration(),grant.worker(),grant.workerGeneration(),grant.scope());
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedger(),current.ledgerGeneration(),current.authority(),b.literal(entry.functionIndex()),frames.arguments().base(),frames.result().base(),current.actor(),current.actorGeneration(),current.worker(),current.workerGeneration(),current.actorScope());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);
        equal(b,grant.runtimeInstance(),frames.instance(),unknown);equal(b,grant.actor(),env.actor(),unknown);equal(b,grant.scope(),env.scope(),unknown);constant(b,eq(b,grant.callerScope(),grant.scope()),0,unknown);
        Table scopes=table(b,directory,"OwnerScopeRecord",unknown);String kind=scopes.kind();Reg scope=lookup(b,scopes,grant.scope(),unknown),caller=lookup(b,scopes,grant.callerScope(),unknown);
        for(Reg actual:List.of(scope,caller)){expectedField(b,actual,kind,"scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),unknown);equal(b,field(b,actual,kind,"actor_id"),grant.actor(),unknown);}
        equal(b,field(b,scope,kind,"scope_identity"),grant.scopeIdentity(),unknown);equal(b,field(b,scope,kind,"lifetime_id"),grant.lifetime(),unknown);equal(b,field(b,caller,kind,"lifetime_id"),grant.callerLifetime(),unknown);
        for(Reg proof:List.of(grant.ticket(),grant.scopeIdentity(),grant.lifetime(),grant.callerLifetime(),grant.loanAuthority(),grant.entryEvidence(),grant.frameReceipt()))nonzero(b,proof,unknown);
    }
    private static Reg identity(R8WordBuilder b,Reg directory,Reg id,String namespace,String text,Label unknown){
        Reg row=lookup(b,table(b,directory,"IdentityRecord",unknown),id,unknown);expectedField(b,row,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE",namespace),unknown);
        if(text!=null){byte[] bytes=text.getBytes(StandardCharsets.US_ASCII);if(bytes.length==0||!text.equals(new String(bytes,StandardCharsets.US_ASCII)))throw invalid("Exact native code identity required");constant(b,field(b,row,"IdentityRecord","byte_count"),bytes.length,unknown);Table data=slice(b,directory,field(b,row,"IdentityRecord","exact_ascii_bytes"),"BYTE",unknown);constant(b,data.used(),bytes.length,unknown);for(int i=0;i<bytes.length;i++)constant(b,loadByte(b,data.base(),i),bytes[i]&255,unknown);}return row;
    }
    private static void verifyFunction(R8WordBuilder b,Environment env,Reg directory,R8NativePrivateCarrierTransfer.Leaf leaf,LeafGrant grant,Label unknown){
        var receipt=grant.retained();String p="FunctionRefPayload";Reg header=valueDescriptor(b,directory,receipt.recipientDescriptor(),"function_ref",env.index(b,leaf.type()),unknown),payload=fixedPayload(b,directory,header,"FUNCTION_REF_PAYLOAD",unknown);
        equal(b,field(b,payload,p,"code_identity"),grant.codeIdentity(),unknown);equal(b,field(b,payload,p,"module_generation"),receipt.sourceLifetime(),unknown);
        nonzero(b,grant.codeIdentity(),unknown);nonzero(b,receipt.registryEvidence(),unknown);identity(b,directory,grant.moduleIdentity(),"MODULE",null,unknown);
        Reg generation=identity(b,directory,receipt.sourceLifetime(),"MODULE_GENERATION",null,unknown);equal(b,field(b,generation,"IdentityRecord","module_index"),grant.moduleIdentity(),unknown);
        Reg function=lookup(b,table(b,directory,"IdentityRecord",unknown),grant.functionIdentity(),unknown),kind=field(b,function,"IdentityRecord","namespace_kind");
        require(b,binary(b,"OR",eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","FUNCTION"))),eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","IMPORT")))),unknown);
        equal(b,field(b,function,"IdentityRecord","module_index"),grant.moduleIdentity(),unknown);
        identity(b,directory,grant.signatureIdentity(),"CALL_SIGNATURE",leaf.type().field("signature"),unknown);identity(b,directory,grant.abiIdentity(),"PROFILE",leaf.type().field("abi"),unknown);
    }
    private static EntryLoan captureLeaf(R8WordBuilder b,Environment env,Reg directory,FrameGrant frame,R8NativePrivateCarrierTransfer.Leaf leaf,LeafGrant grant,Label unknown){
        var receipt=Objects.requireNonNull(grant.retained());sameParameter(receipt.parameter(),leaf.parameter());
        if(receipt.ordinal()!=leaf.ordinal()||!receipt.path().equals(leaf.path())||!receipt.mode().equals("BORROW"))throw invalid("Exact retained immutable loan path/pass mode differs");
        Reg descriptor=leaf.value().word(0,64),length=leaf.lengthIndex()<0?b.literal(0):leaf.value().word(8,64);
        List<Reg> supplied=List.of(grant.ticket(),grant.frameReceipt(),grant.ordinal(),grant.piece(),grant.type(),grant.sourceScope(),grant.recipientScope(),grant.recipientLifetime(),receipt.active(),receipt.sourceDescriptor(),receipt.recipientDescriptor());
        List<Reg> expected=List.of(frame.ticket(),frame.frameReceipt(),b.literal(leaf.ordinal()),b.literal(leaf.descriptorIndex()),env.index(b,leaf.type()),frame.callerScope(),frame.scope(),frame.lifetime(),leaf.active(),descriptor,descriptor);
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);
        Label inactive=b.label("immutable-entry-loan-inactive"),done=b.label("immutable-entry-loan-verified");b.branchZero(leaf.active(),inactive);
        nonzero(b,receipt.sourceLifetime(),unknown);nonzero(b,receipt.lifetimeEvidence(),unknown);equal(b,receipt.loanEvidence(),frame.loanAuthority(),unknown);nonzero(b,grant.originalReceipt(),unknown);nonzero(b,grant.entryLiveness(),unknown);
        if(leaf.type().kind()==TypeKind.FUNCTION_REF)verifyFunction(b,env,directory,leaf,grant,unknown);
        else{
            for(Reg absent:List.of(receipt.registryEvidence(),grant.codeIdentity(),grant.moduleIdentity(),grant.functionIdentity(),grant.signatureIdentity(),grant.abiIdentity()))constant(b,absent,0,unknown);
            var view=R8NativeManagedLowering.immutable(b,leaf.value(),env,directory,unknown);if(leaf.type().kind()==TypeKind.STRING)R8NativeManagedLowering.validateUtf8(b,view,unknown);
            Label empty=b.label("immutable-entry-empty-loan"),backingDone=b.label("immutable-entry-backing-lifetime");b.branchZero(view.length(),empty);
            equal(b,receipt.sourceLifetime(),field(b,view.allocation(),"AllocationHeader","lifetime_id"),unknown);b.jump(backingDone);
            b.mark(empty);equal(b,receipt.sourceLifetime(),frame.callerLifetime(),unknown);b.mark(backingDone);equal(b,receipt.lifetimeEvidence(),frame.loanAuthority(),unknown);
        }
        b.jump(done);b.mark(inactive);
        for(Reg absent:List.of(descriptor,length,receipt.sourceDescriptor(),receipt.recipientDescriptor(),receipt.sourceLifetime(),receipt.lifetimeEvidence(),receipt.loanEvidence(),receipt.registryEvidence(),grant.originalReceipt(),grant.entryLiveness(),grant.codeIdentity(),grant.moduleIdentity(),grant.functionIdentity(),grant.signatureIdentity(),grant.abiIdentity()))constant(b,absent,0,unknown);
        b.mark(done);return new EntryLoan(leaf.ordinal(),leaf.descriptorIndex(),leaf.path(),leaf.parameter(),leaf.type(),freeze(b,grant.type()),freeze(b,leaf.active()),freeze(b,receipt.sourceDescriptor()),freeze(b,descriptor),freeze(b,length),freeze(b,receipt.sourceLifetime()),freeze(b,receipt.lifetimeEvidence()),freeze(b,receipt.loanEvidence()),freeze(b,receipt.registryEvidence()),freeze(b,grant.originalReceipt()),freeze(b,grant.entryLiveness()),freeze(b,grant.codeIdentity()),freeze(b,grant.moduleIdentity()),freeze(b,grant.functionIdentity()),freeze(b,grant.signatureIdentity()),freeze(b,grant.abiIdentity()));
    }
    /** Capture the exact active and inactive loan rows before the callee body can consume or alter its SSA values. */
    static EntryRows capture(R8WordBuilder b,Environment env,FunctionEntry entry,EntryFrames frames,List<Slot> entered,Authority authority,Label unknown){
        Objects.requireNonNull(authority);List<R8NativePrivateCarrierTransfer.Leaf> leaves=new ArrayList<>();var fixed=entry.function().signature().parameters();
        if(entered.size()<fixed.size())throw invalid("Actual fixed private entry arguments absent");
        for(int i=0;i<fixed.size();i++)if(logicalRead(fixed.get(i))&&entered.get(i).pieces().stream().anyMatch(piece->immutable(piece.type()))){
            var plan=R8NativePrivateCarrierTransfer.plan(b,env,i,fixed.get(i),entered.get(i),unknown);for(var leaf:plan.leaves())if(immutable(leaf.type()))leaves.add(leaf);
        }
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);Label failed=b.label("immutable-entry-loans-unresolved"),done=b.label("immutable-entry-loans-captured");acquire(b,gate);
        FrameGrant frame=Objects.requireNonNull(authority.frameLocked(b,env,entry,frames,failed));verifyFrame(b,env,entry,frames,frame,directory,failed);List<EntryLoan> loans=new ArrayList<>();
        for(var leaf:leaves){LeafGrant receipt=Objects.requireNonNull(authority.leafLocked(b,frame,leaf,failed));EntryLoan saved=captureLeaf(b,env,directory,frame,leaf,receipt,failed);
            loans.add(saved);
        }
        EntryRows rows=new EntryRows(freeze(b,frame.ticket()),freeze(b,frame.frameReceipt()),freeze(b,frame.callerScope()),freeze(b,frame.callerLifetime()),freeze(b,frame.scope()),freeze(b,frame.lifetime()),freeze(b,frame.loanAuthority()),loans);
        release(b,gate);b.jump(done);b.mark(failed);release(b,gate);b.jump(unknown);b.mark(done);return rows;
    }
    /** The actual original population is authoritative even if the callee no longer contains the original SSA parameter registers. */
    static CloseResult validateClose(R8WordBuilder b,EntryRows entered,Closure closure,List<CloseLoan> requested,Reg terminalEvidence,Label unknown){
        requested=List.copyOf(requested);if(requested.size()!=entered.loans().size())throw invalid("Exact retained immutable logical loan population differs");
        List<Reg> supplied=List.of(closure.ticket(),closure.frameReceipt(),closure.callerScope(),closure.callerLifetime(),closure.scope(),closure.lifetime(),closure.loanAuthority(),closure.terminalEvidence());
        List<Reg> expected=List.of(entered.ticket(),entered.frameReceipt(),entered.callerScope(),entered.callerLifetime(),entered.scope(),entered.lifetime(),entered.loanAuthority(),terminalEvidence);
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);constant(b,closure.known(),1,unknown);nonzero(b,closure.observation(),unknown);nonzero(b,terminalEvidence,unknown);
        for(int i=0;i<requested.size();i++){
            EntryLoan loan=entered.loans().get(i);CloseLoan close=requested.get(i);sameParameter(close.parameter(),loan.parameter());
            if(close.ordinal()!=loan.ordinal()||close.piece()!=loan.piece()||!close.path().equals(loan.path()))throw invalid("Exact retained immutable close path differs");
            List<Reg> before=List.of(entered.ticket(),entered.frameReceipt(),loan.typeIndex(),loan.active(),loan.source(),loan.descriptor(),loan.length(),loan.sourceLifetime(),loan.lifetimeEvidence(),loan.loanEvidence(),loan.registryEvidence(),loan.originalReceipt(),loan.entryLiveness(),loan.codeIdentity(),loan.moduleIdentity(),loan.functionIdentity(),loan.signatureIdentity(),loan.abiIdentity(),terminalEvidence);
            List<Reg> after=List.of(close.ticket(),close.frameReceipt(),close.type(),close.active(),close.source(),close.descriptor(),close.length(),close.sourceLifetime(),close.lifetimeEvidence(),close.loanEvidence(),close.registryEvidence(),close.originalReceipt(),close.entryLiveness(),close.codeIdentity(),close.moduleIdentity(),close.functionIdentity(),close.signatureIdentity(),close.abiIdentity(),close.terminalEvidence());
            for(int j=0;j<before.size();j++)equal(b,before.get(j),after.get(j),unknown);
            Label inactive=b.label("immutable-close-inactive-loan"),done=b.label("immutable-close-known");b.branchZero(loan.active(),inactive);constant(b,close.disposition(),CLOSED,unknown);nonzero(b,close.authorization(),unknown);nonzero(b,close.observation(),unknown);b.jump(done);
            b.mark(inactive);constant(b,close.disposition(),INACTIVE,unknown);constant(b,close.authorization(),0,unknown);constant(b,close.observation(),0,unknown);b.mark(done);
        }
        return new CloseResult(closure.observation(),requested);
    }
}
