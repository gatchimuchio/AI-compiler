package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeValueFrame.EntryFrames;
import aic.R8NativeValueLowering.Slot;
import aic.R8NativeSsaCarrier.ActorGeometry;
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
    /** Independent actual child entry, original parent START and exact retained actor argument handoff. */
    record ActorOrigin(Reg present,Reg registry,Reg rowIndex,Reg realm,Reg realmGeneration,Reg parentActor,Reg parentGeneration,Reg parentScope,Reg parentLifetime,
                       Reg childScope,Reg childLifetime,Reg startIntent,Reg startEvent,Reg startClock,Reg resourceReservation,Reg entryPlan,Reg argsEnvelope,Reg argsHandoff,
                       Reg childClockState,Reg entryEvent,Reg entryClock,Reg entryObservation,Reg monitorEvidence,Reg entryMonitorEvidence){
        List<Reg> words(){return List.of(present,registry,rowIndex,realm,realmGeneration,parentActor,parentGeneration,parentScope,parentLifetime,childScope,childLifetime,startIntent,startEvent,startClock,resourceReservation,entryPlan,argsEnvelope,argsHandoff,childClockState,entryEvent,entryClock,entryObservation,monitorEvidence,entryMonitorEvidence);}
    }
    /** Actual common actor monitor, acquired before the memory directory gate. A private call leaves it unheld. */
    record EntryMonitor(Reg held,Reg registry,Reg realm,Reg realmGeneration,Reg actor,Reg actorGeneration,Reg evidence){}
    record FrameGrant(Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg ticket,Reg functionIndex,
                      Reg arguments,Reg result,Reg actor,Reg actorGeneration,Reg worker,Reg workerGeneration,Reg scope,Reg scopeIdentity,
                      Reg lifetime,Reg callerScope,Reg callerLifetime,Reg loanAuthority,Reg entryEvidence,Reg frameReceipt,ActorOrigin actorOrigin){
        FrameGrant(Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg ticket,Reg functionIndex,Reg arguments,Reg result,Reg actor,Reg actorGeneration,Reg worker,Reg workerGeneration,Reg scope,Reg scopeIdentity,Reg lifetime,Reg callerScope,Reg callerLifetime,Reg loanAuthority,Reg entryEvidence,Reg frameReceipt){this(runtimeInstance,runLedger,ledgerGeneration,authority,ticket,functionIndex,arguments,result,actor,actorGeneration,worker,workerGeneration,scope,scopeIdentity,lifetime,callerScope,callerLifetime,loanAuthority,entryEvidence,frameReceipt,null);}
    }
    /** Exact retained carrier receipt plus actual lookup provenance and independently retained live code/backing evidence. */
    record LeafGrant(Reg ticket,Reg frameReceipt,Reg ordinal,Reg piece,Reg type,R8NativePrivateCarrierTransfer.Receipt retained,
                     Reg sourceScope,Reg recipientScope,Reg recipientLifetime,Reg originalReceipt,Reg entryLiveness,
                     Reg codeIdentity,Reg moduleIdentity,Reg functionIdentity,Reg signatureIdentity,Reg abiIdentity,R8NativeActorValueTransport.Receipt actorRetained){
        LeafGrant(Reg ticket,Reg frameReceipt,Reg ordinal,Reg piece,Reg type,R8NativePrivateCarrierTransfer.Receipt retained,Reg sourceScope,Reg recipientScope,Reg recipientLifetime,Reg originalReceipt,Reg entryLiveness,Reg codeIdentity,Reg moduleIdentity,Reg functionIdentity,Reg signatureIdentity,Reg abiIdentity){this(ticket,frameReceipt,ordinal,piece,type,retained,sourceScope,recipientScope,recipientLifetime,originalReceipt,entryLiveness,codeIdentity,moduleIdentity,functionIdentity,signatureIdentity,abiIdentity,null);}
    }
    interface Authority {
        default EntryMonitor acquireActorEntry(R8WordBuilder b,Environment env,FunctionEntry entry,EntryFrames frames,Label unknown){return null;}
        default void releaseActorEntry(R8WordBuilder b,EntryMonitor monitor,Label unknown){throw invalid("Actual actor entry monitor release producer absent");}
        FrameGrant frameLocked(R8WordBuilder b,Environment env,FunctionEntry entry,EntryFrames frames,Label unknown);
        LeafGrant leafLocked(R8WordBuilder b,FrameGrant frame,R8NativePrivateCarrierTransfer.Leaf leaf,Label unknown);
    }
    record EntryLoan(int ordinal,int piece,List<R8LegalIR.PathStep> path,ParamSpec parameter,Type type,Reg typeIndex,Reg active,
                     Reg source,Reg descriptor,Reg length,Reg sourceLifetime,Reg lifetimeEvidence,Reg loanEvidence,Reg registryEvidence,
                     Reg originalReceipt,Reg entryLiveness,Reg codeIdentity,Reg moduleIdentity,Reg functionIdentity,Reg signatureIdentity,Reg abiIdentity,List<Reg> actorReceipt){EntryLoan{path=List.copyOf(path);actorReceipt=List.copyOf(actorReceipt);}}
    record EntryRows(Reg ticket,Reg frameReceipt,Reg callerScope,Reg callerLifetime,Reg scope,Reg lifetime,Reg loanAuthority,List<EntryLoan> loans,List<Reg> actorOrigin){EntryRows{loans=List.copyOf(loans);actorOrigin=List.copyOf(actorOrigin);}}
    /** The independently observed known frame terminal and exact closed logical loan receipt population. */
    record Closure(Reg ticket,Reg frameReceipt,Reg callerScope,Reg callerLifetime,Reg scope,Reg lifetime,Reg loanAuthority,Reg terminalEvidence,Reg known,Reg observation,ActorOrigin actorOrigin){
        Closure(Reg ticket,Reg frameReceipt,Reg callerScope,Reg callerLifetime,Reg scope,Reg lifetime,Reg loanAuthority,Reg terminalEvidence,Reg known,Reg observation){this(ticket,frameReceipt,callerScope,callerLifetime,scope,lifetime,loanAuthority,terminalEvidence,known,observation,null);}
    }
    record ActorClose(Reg retention,Reg loan,Reg parentStartEvent,Reg argsHandoff,Reg childScope,Reg childLifetime,Reg originalReceipt,Reg terminalEvidence,Reg authorization,Reg observation){
        List<Reg> words(){return List.of(retention,loan,parentStartEvent,argsHandoff,childScope,childLifetime,originalReceipt,terminalEvidence,authorization,observation);}
    }
    record CloseLoan(int ordinal,int piece,List<R8LegalIR.PathStep> path,ParamSpec parameter,Reg ticket,Reg frameReceipt,Reg type,
                     Reg active,Reg source,Reg descriptor,Reg length,Reg sourceLifetime,Reg lifetimeEvidence,Reg loanEvidence,Reg registryEvidence,
                     Reg originalReceipt,Reg entryLiveness,Reg codeIdentity,Reg moduleIdentity,Reg functionIdentity,Reg signatureIdentity,Reg abiIdentity,
                     Reg terminalEvidence,Reg disposition,Reg authorization,Reg observation,R8NativeActorValueTransport.Receipt actorRetained,ActorClose actorClose){
        CloseLoan{path=List.copyOf(path);}
        CloseLoan(int ordinal,int piece,List<R8LegalIR.PathStep> path,ParamSpec parameter,Reg ticket,Reg frameReceipt,Reg type,Reg active,Reg source,Reg descriptor,Reg length,Reg sourceLifetime,Reg lifetimeEvidence,Reg loanEvidence,Reg registryEvidence,Reg originalReceipt,Reg entryLiveness,Reg codeIdentity,Reg moduleIdentity,Reg functionIdentity,Reg signatureIdentity,Reg abiIdentity,Reg terminalEvidence,Reg disposition,Reg authorization,Reg observation){this(ordinal,piece,path,parameter,ticket,frameReceipt,type,active,source,descriptor,length,sourceLifetime,lifetimeEvidence,loanEvidence,registryEvidence,originalReceipt,entryLiveness,codeIdentity,moduleIdentity,functionIdentity,signatureIdentity,abiIdentity,terminalEvidence,disposition,authorization,observation,null,null);}
    }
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
    private static void verifyFrame(R8WordBuilder b,Environment env,FunctionEntry entry,EntryFrames frames,FrameGrant grant,EntryMonitor monitor,Reg directory,Label unknown){
        var current=R8NativeActorLowering.closingIdentity(b,env.context(),false,unknown);
        List<Reg> supplied=List.of(grant.runtimeInstance(),grant.runLedger(),grant.ledgerGeneration(),grant.authority(),grant.functionIndex(),grant.arguments(),grant.result(),grant.actor(),grant.actorGeneration(),grant.worker(),grant.workerGeneration(),grant.scope());
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedger(),current.ledgerGeneration(),current.authority(),b.literal(entry.functionIndex()),frames.arguments().base(),frames.result().base(),current.actor(),current.actorGeneration(),current.worker(),current.workerGeneration(),current.actorScope());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);
        equal(b,grant.runtimeInstance(),frames.instance(),unknown);equal(b,grant.actor(),env.actor(),unknown);equal(b,grant.scope(),env.scope(),unknown);constant(b,eq(b,grant.callerScope(),grant.scope()),0,unknown);
        Table scopes=table(b,directory,"OwnerScopeRecord",unknown);String kind=scopes.kind();Reg scope=lookup(b,scopes,grant.scope(),unknown),caller=lookup(b,scopes,grant.callerScope(),unknown);
        equal(b,field(b,scope,kind,"actor_id"),grant.actor(),unknown);
        if(grant.actorOrigin()==null){if(monitor!=null)constant(b,monitor.held(),0,unknown);verifyPrivateCaller(b,scope,caller,grant,unknown);}
        else{
            ActorOrigin origin=grant.actorOrigin();atMost(b,origin.present(),b.literal(1),unknown);if(monitor!=null)equal(b,monitor.held(),origin.present(),unknown);
            Label privateCaller=b.label("immutable-loan-private-caller"),ready=b.label("immutable-loan-origin-bound");b.branchZero(origin.present(),privateCaller);
            Reg scopeKind=field(b,scope,kind,"scope_kind");require(b,binary(b,"OR",eq(b,scopeKind,b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"))),and(b,eq(b,grant.scope(),origin.childScope()),eq(b,scopeKind,b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","THREAD"))))),unknown);
            if(monitor==null)b.jump(unknown);else verifyActorOrigin(b,directory,grant,caller,current,monitor,unknown);b.jump(ready);
            b.mark(privateCaller);for(Reg absent:origin.words())constant(b,absent,0,unknown);verifyPrivateCaller(b,scope,caller,grant,unknown);b.mark(ready);
        }
        equal(b,field(b,scope,kind,"scope_identity"),grant.scopeIdentity(),unknown);equal(b,field(b,scope,kind,"lifetime_id"),grant.lifetime(),unknown);equal(b,field(b,caller,kind,"lifetime_id"),grant.callerLifetime(),unknown);
        for(Reg proof:List.of(grant.ticket(),grant.scopeIdentity(),grant.lifetime(),grant.callerLifetime(),grant.loanAuthority(),grant.entryEvidence(),grant.frameReceipt()))nonzero(b,proof,unknown);
    }
    private static void verifyPrivateCaller(R8WordBuilder b,Reg scope,Reg caller,FrameGrant grant,Label unknown){for(Reg actual:List.of(scope,caller)){expectedField(b,actual,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),unknown);equal(b,field(b,actual,"OwnerScopeRecord","actor_id"),grant.actor(),unknown);}}
    private static Reg actorField(R8WordBuilder b,Reg row,String field){return ActorGeometry.get(b,row,ActorGeometry.ROW,field);}
    private static Reg clockField(R8WordBuilder b,Reg row,String field){return loadWord(b,row,R8NativeAtomicWitness.offset("NativeActorClockState",field));}
    private static void clockActor(R8WordBuilder b,Reg directory,Reg clock,Reg actor,Reg generation,Label unknown){
        Reg row=lookup(b,table(b,directory,"ClockRecord",unknown),clock,unknown);Table entries=slice(b,directory,field(b,row,"ClockRecord","clock_entries"),"CLOCK_ENTRY",unknown);equal(b,entries.used(),field(b,row,"ClockRecord","entry_count"),unknown);
        Reg i=b.literal(0),found=b.literal(0);Label scan=b.label("immutable-actor-clock-identity"),next=b.label("immutable-actor-clock-next"),done=b.label("immutable-actor-clock-bound");b.mark(scan);b.branchZero(ult(b,i,entries.used()),done);Reg item=row(b,entries,i,unknown);b.branchZero(and(b,eq(b,field(b,item,"ClockEntryRecord","actor_id"),actor),eq(b,field(b,item,"ClockEntryRecord","actor_generation"),generation)),next);constant(b,found,0,unknown);nonzero(b,field(b,item,"ClockEntryRecord","tick"),unknown);b.literal(found,1);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,found,unknown);
    }
    private static void verifyActorOrigin(R8WordBuilder b,Reg directory,FrameGrant frame,Reg caller,R8NativeActorLowering.ClosingIdentity current,EntryMonitor monitor,Label unknown){
        ActorOrigin o=frame.actorOrigin();String root=ActorGeometry.ROOT,rowKind=ActorGeometry.ROW;Reg registry=o.registry();pointer(b,registry,8,unknown);
        constant(b,monitor.held(),1,unknown);equal(b,monitor.registry(),registry,unknown);equal(b,monitor.realm(),o.realm(),unknown);equal(b,monitor.realmGeneration(),o.realmGeneration(),unknown);equal(b,monitor.actor(),frame.actor(),unknown);equal(b,monitor.actorGeneration(),frame.actorGeneration(),unknown);equal(b,monitor.evidence(),o.entryMonitorEvidence(),unknown);nonzero(b,monitor.evidence(),unknown);
        constant(b,ActorGeometry.get(b,registry,root,"magic"),ActorGeometry.magic(),unknown);constant(b,ActorGeometry.get(b,registry,root,"version"),ActorGeometry.version(),unknown);constant(b,ActorGeometry.get(b,registry,root,"header_bytes"),ActorGeometry.stride(root),unknown);
        List<String> names=List.of("runtime_instance","domain_generation","run_ledger_identity","ledger_generation","authority_id","process_scope","realm_id","realm_generation");List<Reg> expected=List.of(current.runtimeInstance(),field(b,directory,"MemoryDirectoryPrefix","domain_generation"),current.runLedger(),current.ledgerGeneration(),current.authority(),field(b,directory,"MemoryDirectoryPrefix","process_scope"),o.realm(),o.realmGeneration());
        for(int i=0;i<names.size();i++)equal(b,ActorGeometry.get(b,registry,root,names.get(i)),expected.get(i),unknown);
        Reg base=ActorGeometry.get(b,registry,root,"base"),used=ActorGeometry.get(b,registry,root,"used"),capacity=ActorGeometry.get(b,registry,root,"capacity"),extent=ActorGeometry.get(b,registry,root,"extent"),charge=ActorGeometry.get(b,registry,root,"charge_id");pointer(b,base,8,unknown);nonzero(b,charge,unknown);atMost(b,used,capacity,unknown);equal(b,extent,checkedMultiply(b,capacity,ActorGeometry.stride(rowKind),unknown),unknown);require(b,ult(b,o.rowIndex(),used),unknown);
        Reg row=checkedAdd(b,base,checkedMultiply(b,o.rowIndex(),ActorGeometry.stride(rowKind),unknown),unknown);R8NativePrivateCarrierTransfer.registryExtent(b,directory,base,extent,row,ActorGeometry.stride(rowKind),charge,unknown);
        constant(b,actorField(b,row,"actor_state"),ActorGeometry.code("ACTOR","RUNNING"),unknown);constant(b,actorField(b,row,"activation"),ActorGeometry.code("ACTIVATION","OPEN"),unknown);
        names=List.of("actor_id","actor_generation","actor_scope","actor_lifetime","worker_id","worker_generation","start_intent","start_event","start_clock","resource_reservation","entry_plan","args_envelope","args_handoff","latest_observation");
        expected=List.of(frame.actor(),frame.actorGeneration(),o.childScope(),o.childLifetime(),frame.worker(),frame.workerGeneration(),o.startIntent(),o.startEvent(),o.startClock(),o.resourceReservation(),o.entryPlan(),o.argsEnvelope(),o.argsHandoff(),o.entryObservation());for(int i=0;i<names.size();i++)equal(b,actorField(b,row,names.get(i)),expected.get(i),unknown);
        for(String name:List.of("birth_observation","worker_membership","child_token","child_token_observation"))nonzero(b,actorField(b,row,name),unknown);
        equal(b,o.parentScope(),frame.callerScope(),unknown);equal(b,o.parentLifetime(),frame.callerLifetime(),unknown);equal(b,field(b,caller,"OwnerScopeRecord","actor_id"),o.parentActor(),unknown);constant(b,eq(b,o.parentActor(),frame.actor()),0,unknown);nonzero(b,o.parentGeneration(),unknown);nonzero(b,o.monitorEvidence(),unknown);
        Reg child=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),o.childScope(),unknown);equal(b,field(b,child,"OwnerScopeRecord","actor_id"),frame.actor(),unknown);equal(b,field(b,child,"OwnerScopeRecord","lifetime_id"),o.childLifetime(),unknown);
        Reg clock=o.childClockState();pointer(b,clock,8,unknown);names=List.of("runtime_instance","domain_generation","run_ledger_identity","ledger_generation","authority_id","actor_id","actor_generation","current_clock","last_event");expected=List.of(current.runtimeInstance(),field(b,directory,"MemoryDirectoryPrefix","domain_generation"),current.runLedger(),current.ledgerGeneration(),current.authority(),frame.actor(),frame.actorGeneration(),o.entryClock(),o.entryEvent());for(int i=0;i<names.size();i++)equal(b,clockField(b,clock,names.get(i)),expected.get(i),unknown);
        constant(b,clockField(b,clock,"state"),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),unknown);nonzero(b,clockField(b,clock,"charge_id"),unknown);nonzero(b,clockField(b,clock,"last_tick"),unknown);
        for(Reg proof:List.of(o.startIntent(),o.startEvent(),o.startClock(),o.resourceReservation(),o.entryPlan(),o.argsEnvelope(),o.argsHandoff(),o.entryEvent(),o.entryClock(),o.entryObservation()))nonzero(b,proof,unknown);
        clockActor(b,directory,o.startClock(),o.parentActor(),o.parentGeneration(),unknown);clockActor(b,directory,o.entryClock(),frame.actor(),frame.actorGeneration(),unknown);clockBefore(b,directory,o.startClock(),o.entryClock(),unknown,unknown);
    }
    private static Reg identity(R8WordBuilder b,Reg directory,Reg id,String namespace,String text,Label unknown){
        Reg row=lookup(b,table(b,directory,"IdentityRecord",unknown),id,unknown);expectedField(b,row,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE",namespace),unknown);
        if(text!=null){byte[] bytes=text.getBytes(StandardCharsets.US_ASCII);if(bytes.length==0||!text.equals(new String(bytes,StandardCharsets.US_ASCII)))throw invalid("Exact native code identity required");constant(b,field(b,row,"IdentityRecord","byte_count"),bytes.length,unknown);Table data=slice(b,directory,field(b,row,"IdentityRecord","exact_ascii_bytes"),"BYTE",unknown);constant(b,data.used(),bytes.length,unknown);for(int i=0;i<bytes.length;i++)constant(b,loadByte(b,data.base(),i),bytes[i]&255,unknown);}return row;
    }
    private static void verifyFunction(R8WordBuilder b,Environment env,Reg directory,R8NativePrivateCarrierTransfer.Leaf leaf,LeafGrant grant,Reg descriptor,Reg sourceLifetime,Reg registryEvidence,Label unknown){
        String p="FunctionRefPayload";Reg header=valueDescriptor(b,directory,descriptor,"function_ref",env.index(b,leaf.type()),unknown),payload=fixedPayload(b,directory,header,"FUNCTION_REF_PAYLOAD",unknown);
        equal(b,field(b,payload,p,"code_identity"),grant.codeIdentity(),unknown);equal(b,field(b,payload,p,"module_generation"),sourceLifetime,unknown);
        nonzero(b,grant.codeIdentity(),unknown);nonzero(b,registryEvidence,unknown);identity(b,directory,grant.moduleIdentity(),"MODULE",null,unknown);
        Reg generation=identity(b,directory,sourceLifetime,"MODULE_GENERATION",null,unknown);equal(b,field(b,generation,"IdentityRecord","module_index"),grant.moduleIdentity(),unknown);
        Reg function=lookup(b,table(b,directory,"IdentityRecord",unknown),grant.functionIdentity(),unknown),kind=field(b,function,"IdentityRecord","namespace_kind");
        require(b,binary(b,"OR",eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","FUNCTION"))),eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","IMPORT")))),unknown);
        equal(b,field(b,function,"IdentityRecord","module_index"),grant.moduleIdentity(),unknown);
        identity(b,directory,grant.signatureIdentity(),"CALL_SIGNATURE",leaf.type().field("signature"),unknown);identity(b,directory,grant.abiIdentity(),"PROFILE",leaf.type().field("abi"),unknown);
    }
    private static EntryLoan capturePrivateLeaf(R8WordBuilder b,Environment env,Reg directory,FrameGrant frame,R8NativePrivateCarrierTransfer.Leaf leaf,LeafGrant grant,Label unknown){
        var receipt=Objects.requireNonNull(grant.retained());sameParameter(receipt.parameter(),leaf.parameter());
        if(receipt.ordinal()!=leaf.ordinal()||!receipt.path().equals(leaf.path())||!receipt.mode().equals("BORROW"))throw invalid("Exact retained immutable loan path/pass mode differs");
        Reg descriptor=leaf.value().word(0,64),length=leaf.lengthIndex()<0?b.literal(0):leaf.value().word(8,64);
        List<Reg> supplied=List.of(grant.ticket(),grant.frameReceipt(),grant.ordinal(),grant.piece(),grant.type(),grant.sourceScope(),grant.recipientScope(),grant.recipientLifetime(),receipt.active(),receipt.sourceDescriptor(),receipt.recipientDescriptor());
        List<Reg> expected=List.of(frame.ticket(),frame.frameReceipt(),b.literal(leaf.ordinal()),b.literal(leaf.descriptorIndex()),env.index(b,leaf.type()),frame.callerScope(),frame.scope(),frame.lifetime(),leaf.active(),descriptor,descriptor);
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);
        Label inactive=b.label("immutable-entry-loan-inactive"),done=b.label("immutable-entry-loan-verified");b.branchZero(leaf.active(),inactive);
        nonzero(b,receipt.sourceLifetime(),unknown);nonzero(b,receipt.lifetimeEvidence(),unknown);equal(b,receipt.loanEvidence(),frame.loanAuthority(),unknown);nonzero(b,grant.originalReceipt(),unknown);nonzero(b,grant.entryLiveness(),unknown);
        if(leaf.type().kind()==TypeKind.FUNCTION_REF)verifyFunction(b,env,directory,leaf,grant,receipt.recipientDescriptor(),receipt.sourceLifetime(),receipt.registryEvidence(),unknown);
        else{
            for(Reg absent:List.of(receipt.registryEvidence(),grant.codeIdentity(),grant.moduleIdentity(),grant.functionIdentity(),grant.signatureIdentity(),grant.abiIdentity()))constant(b,absent,0,unknown);
            var view=R8NativeManagedLowering.immutable(b,leaf.value(),env,directory,unknown);if(leaf.type().kind()==TypeKind.STRING)R8NativeManagedLowering.validateUtf8(b,view,unknown);
            Label empty=b.label("immutable-entry-empty-loan"),backingDone=b.label("immutable-entry-backing-lifetime");b.branchZero(view.length(),empty);
            equal(b,receipt.sourceLifetime(),field(b,view.allocation(),"AllocationHeader","lifetime_id"),unknown);b.jump(backingDone);
            b.mark(empty);equal(b,receipt.sourceLifetime(),frame.callerLifetime(),unknown);b.mark(backingDone);equal(b,receipt.lifetimeEvidence(),frame.loanAuthority(),unknown);
        }
        b.jump(done);b.mark(inactive);
        for(Reg absent:List.of(descriptor,length,receipt.sourceDescriptor(),receipt.recipientDescriptor(),receipt.sourceLifetime(),receipt.lifetimeEvidence(),receipt.loanEvidence(),receipt.registryEvidence(),grant.originalReceipt(),grant.entryLiveness(),grant.codeIdentity(),grant.moduleIdentity(),grant.functionIdentity(),grant.signatureIdentity(),grant.abiIdentity()))constant(b,absent,0,unknown);
        b.mark(done);return new EntryLoan(leaf.ordinal(),leaf.descriptorIndex(),leaf.path(),leaf.parameter(),leaf.type(),freeze(b,grant.type()),freeze(b,leaf.active()),freeze(b,receipt.sourceDescriptor()),freeze(b,descriptor),freeze(b,length),freeze(b,receipt.sourceLifetime()),freeze(b,receipt.lifetimeEvidence()),freeze(b,receipt.loanEvidence()),freeze(b,receipt.registryEvidence()),freeze(b,grant.originalReceipt()),freeze(b,grant.entryLiveness()),freeze(b,grant.codeIdentity()),freeze(b,grant.moduleIdentity()),freeze(b,grant.functionIdentity()),freeze(b,grant.signatureIdentity()),freeze(b,grant.abiIdentity()),List.of());
    }
    private static EntryLoan captureActorLeaf(R8WordBuilder b,Environment env,Reg directory,FrameGrant frame,R8NativePrivateCarrierTransfer.Leaf leaf,LeafGrant grant,Label unknown){
        var origin=frame.actorOrigin();var receipt=Objects.requireNonNull(grant.actorRetained());
        if(receipt.ordinal()!=leaf.ordinal()||receipt.piece()!=leaf.descriptorIndex()||!receipt.path().equals(leaf.path())||!receipt.mode().equals("BORROW"))throw invalid("Exact actor immutable READ receipt path required");
        Reg descriptor=leaf.value().word(0,64),length=leaf.lengthIndex()<0?b.literal(0):leaf.value().word(8,64),registryEvidence=b.literal(0);
        equalAll(b,List.of(grant.ticket(),grant.frameReceipt(),grant.ordinal(),grant.piece(),grant.type(),grant.sourceScope(),grant.recipientScope(),grant.recipientLifetime(),receipt.active()),
                List.of(frame.ticket(),frame.frameReceipt(),b.literal(leaf.ordinal()),b.literal(leaf.descriptorIndex()),env.index(b,leaf.type()),frame.callerScope(),frame.scope(),frame.lifetime(),leaf.active()),unknown);
        Label inactive=b.label("immutable-actor-loan-inactive"),done=b.label("immutable-actor-loan-entry-bound");b.branchZero(leaf.active(),inactive);
        var binding=receipt.originalBinding();var source=receipt.originalSource();Reg targetScope=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),origin.childScope(),unknown);
        equalAll(b,List.of(binding.resourceReservation(),binding.startIntent(),binding.entryPlan(),binding.argsEnvelope(),binding.registry(),binding.realmId(),binding.realmGeneration(),binding.ordinal(),binding.piece(),binding.type(),binding.mode(),binding.sourceActor(),binding.sourceGeneration(),binding.sourceScope(),binding.recipientActor(),binding.recipientGeneration(),binding.recipientScope(),binding.recipientScopeIdentity(),binding.recipientScopeKind(),binding.recipientLifetime(),binding.monitorEvidence()),
                List.of(origin.resourceReservation(),origin.startIntent(),origin.entryPlan(),origin.argsEnvelope(),origin.registry(),origin.realm(),origin.realmGeneration(),b.literal(leaf.ordinal()),b.literal(leaf.descriptorIndex()),env.index(b,leaf.type()),b.literal(R8NativeSidecars.enumCode("ENUM_PASS_MODE","BORROW")),origin.parentActor(),origin.parentGeneration(),origin.parentScope(),frame.actor(),frame.actorGeneration(),origin.childScope(),field(b,targetScope,"OwnerScopeRecord","scope_identity"),field(b,targetScope,"OwnerScopeRecord","scope_kind"),origin.childLifetime(),origin.monitorEvidence()),unknown);
        for(Reg proof:List.of(binding.occurrence(),binding.semanticSite(),binding.realm(),binding.admissionReservation(),binding.actorAuthorization(),binding.sourceSlot(),binding.sourceSequence(),binding.sourceAdmission()))nonzero(b,proof,unknown);
        equalAll(b,List.of(receipt.source(),receipt.recipient(),receipt.length(),receipt.sourceLifetime(),receipt.event(),receipt.clock(),receipt.observation(),source.bits(),source.length(),source.lifetime()),
                List.of(descriptor,descriptor,length,source.lifetime(),origin.startEvent(),origin.startClock(),grant.originalReceipt(),descriptor,length,receipt.sourceLifetime()),unknown);
        var reservation=receipt.originalReservation();equalAll(b,reservation.subList(1,4),List.of(receipt.retention(),receipt.lifetimeEvidence(),receipt.loanEvidence()),unknown);
        for(Reg proof:List.of(reservation.get(0),reservation.get(4),reservation.get(5),receipt.sourceLifetime(),receipt.lifetimeEvidence(),receipt.loanEvidence(),grant.originalReceipt(),grant.entryLiveness()))nonzero(b,proof,unknown);
        for(Reg absent:receipt.originalRawRecipient())constant(b,absent,0,unknown);
        for(Reg absent:List.of(source.profile(),source.addressSpace(),source.unsafeScope(),source.unsafeAuthority(),source.proof(),source.proofGeneration(),source.proofAuthority(),source.pin(),source.pinScope()))constant(b,absent,0,unknown);
        if(leaf.type().kind()==TypeKind.FUNCTION_REF){
            nonzero(b,receipt.retention(),unknown);nonzero(b,source.moduleLiveness(),unknown);nonzero(b,source.permission(),unknown);b.move(registryEvidence,source.codeEvidence());
            equalAll(b,List.of(source.code(),source.module(),source.function(),source.signature(),source.abi()),List.of(grant.codeIdentity(),grant.moduleIdentity(),grant.functionIdentity(),grant.signatureIdentity(),grant.abiIdentity()),unknown);
            verifyFunction(b,env,directory,leaf,grant,descriptor,source.lifetime(),registryEvidence,unknown);
            Reg header=valueDescriptor(b,directory,descriptor,"function_ref",env.index(b,leaf.type()),unknown);equalAll(b,List.of(field(b,header,"DescriptorHeader","payload_ref"),field(b,header,"DescriptorHeader","owner_actor_id"),field(b,header,"DescriptorHeader","scope_id")),List.of(source.payload(),source.originalActor(),source.originalScope()),unknown);
            for(Reg absent:List.of(source.allocation(),source.generation(),source.backingCharge(),source.backingRegion()))constant(b,absent,0,unknown);
        }else{
            for(Reg absent:List.of(grant.codeIdentity(),grant.moduleIdentity(),grant.functionIdentity(),grant.signatureIdentity(),grant.abiIdentity(),source.code(),source.module(),source.function(),source.signature(),source.abi(),source.codeEvidence(),source.moduleLiveness()))constant(b,absent,0,unknown);
            var actual=R8NativeManagedLowering.immutable(b,leaf.value(),env,directory,unknown);if(leaf.type().kind()==TypeKind.STRING)R8NativeManagedLowering.validateUtf8(b,actual,unknown);
            Label empty=b.label("immutable-actor-loan-empty"),live=b.label("immutable-actor-loan-backing-proved");b.branchZero(descriptor,empty);nonzero(b,receipt.retention(),unknown);Reg allocation=actual.allocation(),header=valueDescriptor(b,directory,descriptor,leaf.type().kind().wire(),env.index(b,leaf.type()),unknown);
            equalAll(b,List.of(field(b,allocation,"AllocationHeader","allocation_id"),field(b,allocation,"AllocationHeader","generation"),field(b,allocation,"AllocationHeader","lifetime_id"),field(b,allocation,"AllocationHeader","owner_actor_id"),field(b,allocation,"AllocationHeader","scope_id"),field(b,allocation,"AllocationHeader","charge_id"),field(b,allocation,"AllocationHeader","region_contract_id"),field(b,header,"DescriptorHeader","payload_ref")),
                    List.of(source.allocation(),source.generation(),source.lifetime(),source.originalActor(),source.originalScope(),source.backingCharge(),source.backingRegion(),source.payload()),unknown);b.jump(live);
            b.mark(empty);equal(b,source.lifetime(),frame.callerLifetime(),unknown);for(Reg absent:List.of(receipt.retention(),source.allocation(),source.generation(),source.payload(),source.backingCharge(),source.backingRegion()))constant(b,absent,0,unknown);b.mark(live);
        }
        b.jump(done);b.mark(inactive);for(Reg absent:receipt.words())constant(b,absent,0,unknown);
        for(Reg absent:List.of(descriptor,length,grant.originalReceipt(),grant.entryLiveness(),grant.codeIdentity(),grant.moduleIdentity(),grant.functionIdentity(),grant.signatureIdentity(),grant.abiIdentity()))constant(b,absent,0,unknown);b.mark(done);
        List<Reg> captured=receipt.words().stream().map(value->freeze(b,value)).toList();
        return new EntryLoan(leaf.ordinal(),leaf.descriptorIndex(),leaf.path(),leaf.parameter(),leaf.type(),freeze(b,grant.type()),freeze(b,leaf.active()),freeze(b,receipt.source()),freeze(b,descriptor),freeze(b,length),freeze(b,receipt.sourceLifetime()),freeze(b,receipt.lifetimeEvidence()),freeze(b,receipt.loanEvidence()),freeze(b,registryEvidence),freeze(b,grant.originalReceipt()),freeze(b,grant.entryLiveness()),freeze(b,grant.codeIdentity()),freeze(b,grant.moduleIdentity()),freeze(b,grant.functionIdentity()),freeze(b,grant.signatureIdentity()),freeze(b,grant.abiIdentity()),captured);
    }
    private static void equalAll(R8WordBuilder b,List<Reg> actual,List<Reg> expected,Label unknown){if(actual.size()!=expected.size())throw invalid("Actual retained immutable receipt word population differs");for(int i=0;i<actual.size();i++)equal(b,actual.get(i),expected.get(i),unknown);}
    private static List<Reg> loanWords(EntryLoan loan){return List.of(loan.typeIndex(),loan.active(),loan.source(),loan.descriptor(),loan.length(),loan.sourceLifetime(),loan.lifetimeEvidence(),loan.loanEvidence(),loan.registryEvidence(),loan.originalReceipt(),loan.entryLiveness(),loan.codeIdentity(),loan.moduleIdentity(),loan.functionIdentity(),loan.signatureIdentity(),loan.abiIdentity());}
    private static void noPrivateAlternative(R8WordBuilder b,LeafGrant grant,Label unknown){var other=grant.retained();if(other==null)return;for(Reg absent:List.of(other.active(),other.sourceDescriptor(),other.recipientDescriptor(),other.registryEvidence(),other.sourceLifetime(),other.lifetimeEvidence(),other.loanEvidence()))constant(b,absent,0,unknown);if(other.raw()!=null)throw invalid("Immutable actor loan cannot contain raw private receipt");}
    private static void noActorAlternative(R8WordBuilder b,LeafGrant grant,Label unknown){if(grant.actorRetained()!=null)for(Reg absent:grant.actorRetained().words())constant(b,absent,0,unknown);}
    private static EntryLoan captureLeaf(R8WordBuilder b,Environment env,Reg directory,FrameGrant frame,R8NativePrivateCarrierTransfer.Leaf leaf,LeafGrant grant,Label unknown){
        if(frame.actorOrigin()==null){noActorAlternative(b,grant,unknown);return capturePrivateLeaf(b,env,directory,frame,leaf,grant,unknown);}
        List<Reg> words=new ArrayList<>();for(int i=0;i<16;i++)words.add(b.literal(0));List<Reg> actorWords=new ArrayList<>();int count=R8NativeActorValueTransport.receiptWords();if(grant.actorRetained()!=null&&grant.actorRetained().words().size()!=count)throw invalid("Actor immutable receipt population differs");for(int i=0;i<count;i++)actorWords.add(b.literal(0));
        Label privateLeaf=b.label("immutable-loan-private-source"),done=b.label("immutable-loan-source-captured");b.branchZero(frame.actorOrigin().present(),privateLeaf);
        if(grant.actorRetained()==null)b.jump(unknown);else{noPrivateAlternative(b,grant,unknown);EntryLoan actual=captureActorLeaf(b,env,directory,frame,leaf,grant,unknown);List<Reg> actualWords=loanWords(actual);for(int i=0;i<words.size();i++)b.move(words.get(i),actualWords.get(i));for(int i=0;i<actorWords.size();i++)b.move(actorWords.get(i),actual.actorReceipt().get(i));}b.jump(done);
        b.mark(privateLeaf);if(grant.retained()==null)b.jump(unknown);else{noActorAlternative(b,grant,unknown);EntryLoan actual=capturePrivateLeaf(b,env,directory,frame,leaf,grant,unknown);List<Reg> actualWords=loanWords(actual);for(int i=0;i<words.size();i++)b.move(words.get(i),actualWords.get(i));}b.mark(done);
        return new EntryLoan(leaf.ordinal(),leaf.descriptorIndex(),leaf.path(),leaf.parameter(),leaf.type(),words.get(0),words.get(1),words.get(2),words.get(3),words.get(4),words.get(5),words.get(6),words.get(7),words.get(8),words.get(9),words.get(10),words.get(11),words.get(12),words.get(13),words.get(14),words.get(15),actorWords);
    }
    /** Capture the exact active and inactive loan rows before the callee body can consume or alter its SSA values. */
    static EntryRows capture(R8WordBuilder b,Environment env,FunctionEntry entry,EntryFrames frames,List<Slot> entered,Authority authority,Label unknown){
        Objects.requireNonNull(authority);List<R8NativePrivateCarrierTransfer.Leaf> leaves=new ArrayList<>();var fixed=entry.function().signature().parameters();
        if(entered.size()<fixed.size())throw invalid("Actual fixed private entry arguments absent");
        for(int i=0;i<fixed.size();i++)if(logicalRead(fixed.get(i))&&entered.get(i).pieces().stream().anyMatch(piece->immutable(piece.type()))){
            var plan=R8NativePrivateCarrierTransfer.plan(b,env,i,fixed.get(i),entered.get(i),unknown);for(var leaf:plan.leaves())if(immutable(leaf.type()))leaves.add(leaf);
        }
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);Label failed=b.label("immutable-entry-loans-unresolved"),done=b.label("immutable-entry-loans-captured");
        EntryMonitor monitor=authority.acquireActorEntry(b,env,entry,frames,unknown);if(monitor!=null)atMost(b,monitor.held(),b.literal(1),unknown);acquire(b,gate);
        FrameGrant frame=Objects.requireNonNull(authority.frameLocked(b,env,entry,frames,failed));verifyFrame(b,env,entry,frames,frame,monitor,directory,failed);List<EntryLoan> loans=new ArrayList<>();
        for(var leaf:leaves){LeafGrant receipt=Objects.requireNonNull(authority.leafLocked(b,frame,leaf,failed));EntryLoan saved=captureLeaf(b,env,directory,frame,leaf,receipt,failed);
            loans.add(saved);
        }
        List<Reg> actorOrigin=frame.actorOrigin()==null?List.of():frame.actorOrigin().words().stream().map(value->freeze(b,value)).toList();
        EntryRows rows=new EntryRows(freeze(b,frame.ticket()),freeze(b,frame.frameReceipt()),freeze(b,frame.callerScope()),freeze(b,frame.callerLifetime()),freeze(b,frame.scope()),freeze(b,frame.lifetime()),freeze(b,frame.loanAuthority()),loans,actorOrigin);
        release(b,gate);releaseMonitor(b,authority,monitor,unknown);b.jump(done);b.mark(failed);release(b,gate);releaseMonitor(b,authority,monitor,unknown);b.jump(unknown);b.mark(done);return rows;
    }
    private static void releaseMonitor(R8WordBuilder b,Authority authority,EntryMonitor monitor,Label unknown){if(monitor==null)return;Label done=b.label("immutable-actor-monitor-released");b.branchZero(monitor.held(),done);authority.releaseActorEntry(b,monitor,unknown);b.mark(done);}
    /** The actual original population is authoritative even if the callee no longer contains the original SSA parameter registers. */
    static CloseResult validateClose(R8WordBuilder b,EntryRows entered,Closure closure,List<CloseLoan> requested,Reg terminalEvidence,Label unknown){
        requested=List.copyOf(requested);if(requested.size()!=entered.loans().size())throw invalid("Exact retained immutable logical loan population differs");
        List<Reg> supplied=List.of(closure.ticket(),closure.frameReceipt(),closure.callerScope(),closure.callerLifetime(),closure.scope(),closure.lifetime(),closure.loanAuthority(),closure.terminalEvidence());
        List<Reg> expected=List.of(entered.ticket(),entered.frameReceipt(),entered.callerScope(),entered.callerLifetime(),entered.scope(),entered.lifetime(),entered.loanAuthority(),terminalEvidence);
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);constant(b,closure.known(),1,unknown);nonzero(b,closure.observation(),unknown);nonzero(b,terminalEvidence,unknown);
        if(closure.actorOrigin()==null){for(Reg absent:entered.actorOrigin())constant(b,absent,0,unknown);}
        else if(entered.actorOrigin().isEmpty()){for(Reg absent:closure.actorOrigin().words())constant(b,absent,0,unknown);}
        else equalAll(b,closure.actorOrigin().words(),entered.actorOrigin(),unknown);
        for(int i=0;i<requested.size();i++){
            EntryLoan loan=entered.loans().get(i);CloseLoan close=requested.get(i);sameParameter(close.parameter(),loan.parameter());
            if(close.ordinal()!=loan.ordinal()||close.piece()!=loan.piece()||!close.path().equals(loan.path()))throw invalid("Exact retained immutable close path differs");
            List<Reg> before=List.of(entered.ticket(),entered.frameReceipt(),loan.typeIndex(),loan.active(),loan.source(),loan.descriptor(),loan.length(),loan.sourceLifetime(),loan.lifetimeEvidence(),loan.loanEvidence(),loan.registryEvidence(),loan.originalReceipt(),loan.entryLiveness(),loan.codeIdentity(),loan.moduleIdentity(),loan.functionIdentity(),loan.signatureIdentity(),loan.abiIdentity(),terminalEvidence);
            List<Reg> after=List.of(close.ticket(),close.frameReceipt(),close.type(),close.active(),close.source(),close.descriptor(),close.length(),close.sourceLifetime(),close.lifetimeEvidence(),close.loanEvidence(),close.registryEvidence(),close.originalReceipt(),close.entryLiveness(),close.codeIdentity(),close.moduleIdentity(),close.functionIdentity(),close.signatureIdentity(),close.abiIdentity(),close.terminalEvidence());
            for(int j=0;j<before.size();j++)equal(b,before.get(j),after.get(j),unknown);
            if(close.actorRetained()==null){for(Reg absent:loan.actorReceipt())constant(b,absent,0,unknown);}
            else if(loan.actorReceipt().isEmpty()){for(Reg absent:close.actorRetained().words())constant(b,absent,0,unknown);}
            else{var receipt=close.actorRetained();if(receipt.ordinal()!=loan.ordinal()||receipt.piece()!=loan.piece()||!receipt.path().equals(loan.path())||!receipt.mode().equals("BORROW"))throw invalid("Exact actor immutable closure receipt path differs");equalAll(b,receipt.words(),loan.actorReceipt(),unknown);}
            actorClose(b,entered,closure,loan,close,terminalEvidence,unknown);
            Label inactive=b.label("immutable-close-inactive-loan"),done=b.label("immutable-close-known");b.branchZero(loan.active(),inactive);constant(b,close.disposition(),CLOSED,unknown);nonzero(b,close.authorization(),unknown);nonzero(b,close.observation(),unknown);b.jump(done);
            b.mark(inactive);constant(b,close.disposition(),INACTIVE,unknown);constant(b,close.authorization(),0,unknown);constant(b,close.observation(),0,unknown);b.mark(done);
        }
        return new CloseResult(closure.observation(),requested);
    }
    private static void actorClose(R8WordBuilder b,EntryRows entered,Closure closure,EntryLoan loan,CloseLoan close,Reg terminalEvidence,Label unknown){
        if(entered.actorOrigin().isEmpty()){if(close.actorClose()!=null)for(Reg absent:close.actorClose().words())constant(b,absent,0,unknown);return;}
        Label inactive=b.label("immutable-actor-close-not-active"),done=b.label("immutable-actor-close-release-bound");b.branchZero(and(b,entered.actorOrigin().get(0),loan.active()),inactive);
        if(closure.actorOrigin()==null||close.actorRetained()==null||close.actorClose()==null)b.jump(unknown);
        else{ActorOrigin origin=closure.actorOrigin();var receipt=close.actorRetained();equalAll(b,close.actorClose().words(),List.of(receipt.retention(),receipt.loanEvidence(),origin.startEvent(),origin.argsHandoff(),origin.childScope(),origin.childLifetime(),loan.originalReceipt(),terminalEvidence,close.authorization(),close.observation()),unknown);nonzero(b,close.actorClose().authorization(),unknown);nonzero(b,close.actorClose().observation(),unknown);}
        b.jump(done);b.mark(inactive);if(close.actorClose()!=null)for(Reg absent:close.actorClose().words())constant(b,absent,0,unknown);b.mark(done);
    }
}
