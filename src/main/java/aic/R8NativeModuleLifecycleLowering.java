package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.*;
import aic.R8ModuleLifecycle.Entry;
import aic.R8ModuleLifecycle.Phase;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeFrameAdmission.Frames;
import aic.R8NativeFrameAdmission.FrameTicket;
import aic.R8NativeHelperPlans.FunctionCall;
import aic.R8NativeHelperPlans.PacketChoice;
import aic.R8NativeValueFrame.FrameAccess;
import aic.R8NativeValueFrame.PacketHeader;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Signature;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Product-owned native module initializer/finalizer sequencing; lifecycle metadata itself is not a semantic step. */
final class R8NativeModuleLifecycleLowering {
    static final int HEADER_BYTES=176,ROW_BYTES=88;
    private static final long NOT_STARTED=0,STARTED=1,COMPLETED=2,FAILED=3,UNKNOWN=4;
    private static final int R_PHASE=32,R_INITIALIZER=40,R_STATE=48,R_START=56,R_TERMINAL=64,R_START_SEQUENCE=72,R_TERMINAL_SEQUENCE=80;
    private static final int H_INSTANCE=56,H_GENERATION=64,H_PLAN=72,H_BASE=104,H_COUNT=112,H_STRIDE=120,H_EXTENT=128,H_CHARGE=136,H_SEQUENCE=144,H_GATE=152,H_HEADER_CHARGE=160,H_AUTHORIZATION=168;
    private static final long MAGIC=word("AICLIFE1".getBytes(StandardCharsets.US_ASCII),0);
    private R8NativeModuleLifecycleLowering(){}
    private record Row(Entry entry,int index,int initializer,byte[] occurrenceDigest){
        Row{occurrenceDigest=occurrenceDigest.clone();}
    }
    static final class BoundPlan {
        final R8ModuleResolver.ResolvedGraph resolved;final Graph graph;final List<Row> rows;
        final Map<String,FunctionCall> calls;final Map<String,Row> byId;final int initCount;final List<Row> init,fini;
        private BoundPlan(R8ModuleResolver.ResolvedGraph resolved,Graph graph,List<Row> rows,Map<String,FunctionCall> calls,int initCount){
            this.resolved=resolved;this.graph=graph;this.rows=List.copyOf(rows);this.calls=Map.copyOf(calls);this.initCount=initCount;
            Map<String,Row> index=new LinkedHashMap<>();for(Row row:rows)index.put(row.entry().occurrenceId(),row);byId=Map.copyOf(index);
            init=rows.stream().filter(r->r.entry().phase()==Phase.INIT&&calls.containsKey(r.entry().occurrenceId())).toList();
            fini=rows.stream().filter(r->r.entry().phase()==Phase.FINI&&calls.containsKey(r.entry().occurrenceId())).toList();
        }
        List<R8ModuleResolver.ModuleKey> initializationModules(){return moduleOrder(resolved.lifecycle().init());}
        List<R8ModuleResolver.ModuleKey> finalizationModules(){return moduleOrder(resolved.lifecycle().fini());}
        private static List<R8ModuleResolver.ModuleKey> moduleOrder(List<Entry> entries){
            List<R8ModuleResolver.ModuleKey> result=new ArrayList<>();for(Entry entry:entries)
                if(result.isEmpty()||!result.get(result.size()-1).equals(entry.module().key()))result.add(entry.module().key());
            return List.copyOf(result);
        }
    }
    static BoundPlan bind(R8EvidenceStore store,R8ModuleResolver.ResolvedGraph resolved,R8LegalIR.Result legal,Map<String,FunctionCall> calls,R8SymbolJson.Checkpoint checkpoint){
        Objects.requireNonNull(resolved);Objects.requireNonNull(legal);Objects.requireNonNull(checkpoint);checkpoint.check();
        var plan=resolved.lifecycle();if(plan.resolution()!=resolved.resolution()||resolved.resolution().modules().stream().noneMatch(m->m.graph()==legal.graph()))throw invalid("Exact accepted resolved lifecycle graph required");
        for(ContentRef ref:List.of(resolved.graphRef(),resolved.initPlan(),resolved.effectPlan(),resolved.nativeLinkPlan()))store.verifyPresent(ref);
        if(!plan.wire().equals(store.readJson(resolved.initPlan()))||!plan.wire().equals(R8ModuleLifecycle.plan(resolved.resolution(),checkpoint).wire()))throw invalid("Retained stable lifecycle plan differs");
        List<Row> rows=new ArrayList<>();Map<String,Integer> initializers=new LinkedHashMap<>();HashSet<String> local=new HashSet<>(),all=new HashSet<>();
        for(Entry entry:plan.init()){
            checkpoint.check();int index=rows.size();if(entry.phase()!=Phase.INIT||!all.add(entry.occurrenceId()))throw invalid("Repeated lifecycle initializer identity");
            for(String prior:entry.predecessors())if(!initializers.containsKey(prior))throw invalid("Initializer predecessor order differs");
            initializers.put(entry.occurrenceId(),index);rows.add(row(entry,index,index));if(entry.module().graph()==legal.graph())local.add(entry.occurrenceId());
        }
        for(Entry entry:plan.fini()){
            checkpoint.check();if(entry.phase()!=Phase.FINI||!all.add(entry.occurrenceId())||entry.predecessors().size()!=1||!initializers.containsKey(entry.predecessors().get(0)))
                throw invalid("Exact finalizer initializer identity required");
            rows.add(row(entry,rows.size(),initializers.get(entry.predecessors().get(0))));if(entry.module().graph()==legal.graph())local.add(entry.occurrenceId());
        }
        if(!calls.keySet().equals(local)&&!calls.keySet().equals(all))throw invalid("Lifecycle callable population differs from the selected module or exact full resolution");
        for(Row row:rows){
            FunctionCall call=calls.get(row.entry().occurrenceId());if(call==null)continue;Entry entry=row.entry();checkpoint.check();
            if(call.entry().function()!=entry.function()||call.entry().graph()!=entry.module().graph()||call.entry().graph().target()!=legal.graph().target()||
                    !call.authority().siteId().equals(entry.occurrenceId())||!entry.function().signature().abi().equals("DP09-PRIVATE-CALL")||
                    !List.of(R8AbiEvidence.CalleeKind.AIC_DIRECT,R8AbiEvidence.CalleeKind.AIC_IMPORT).contains(call.authority().calleeKind()))
                throw invalid("Selected lifecycle private function call differs from accepted declaration and occurrence");
            for(ContentRef ref:List.of(call.ref(),call.planBytes(),call.callsite(),call.entry().ref(),call.entry().signature()))store.verifyPresent(ref);
            ContentRef source=call.authority().source();store.verifyPresent(source);
            if(!source.equals(resolved.initPlan())&&!entry.wire().equals(store.readJson(source)))throw invalid("Private lifecycle callsite does not identify its exact retained declaration");
            ContentRef effects=call.authority().effect();store.verifyPresent(effects);
            if(!effects.equals(resolved.effectPlan())&&!entry.effectPlan().equals(store.readJson(effects)))throw invalid("Private lifecycle effect binding differs");
        }
        return new BoundPlan(resolved,legal.graph(),rows,calls,plan.init().size());
    }
    private static Row row(Entry entry,int index,int initializer){
        String id=entry.occurrenceId();if(!id.matches("init-[0-9a-f]{64}"))throw invalid("Exact lifecycle occurrence digest expected");
        return new Row(entry,index,initializer,HexFormat.of().parseHex(id.substring(5)));
    }
    record BodyBinding(R8NativeSelector.FunctionBinding function,long scratchBound){
        BodyBinding{Objects.requireNonNull(function);if(scratchBound<0)throw invalid("Exact lifecycle frame bound required");}
    }
    /** Actual trusted lifecycle instance and registry extents supplied only after guard/context preflight. */
    record Instance(Reg registry,Reg registryExtent,Reg headerCharge,Reg rows,Reg rowsExtent,Reg rowsCharge,Reg identity,Reg generation,
                    Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg authorization,Reg actor,Reg actorGeneration,Reg actorScope,Reg instanceEvidence){}
    record Quiescence(Reg identity,Reg generation,Reg completedPrefix,Reg sequence,Reg evidence){}
    record Invocation(R8NativePrivateCalls.CallTarget target,Reg immutablePlan,Reg planExtent,List<Slot> arguments,Reg functionIndex,
                      Reg instance,Reg generation,Reg rowIndex,Reg actor,Reg actorGeneration,Reg actorScope,Reg admission,Reg targetEvidence,Frames frames,FrameTicket ticket){
        Invocation{arguments=List.copyOf(arguments);Objects.requireNonNull(frames);Objects.requireNonNull(ticket);}
    }
    record ArgumentsStarted(List<Slot> actual,Reg start,Reg committed){ArgumentsStarted{actual=List.copyOf(actual);Objects.requireNonNull(start);Objects.requireNonNull(committed);}}
    /** Actual start result: status 0 observed started, 3 proved unstarted, 2 or other unknown. */
    record Start(Reg status,Reg observation){}
    enum Cause {NORMAL,TYPED_RETURN_ERROR,TYPED_EXCEPTION,KNOWN_TRAP,CALLEE_BLOCKED,UNRESOLVED}
    /** This observer returns an actual terminal receipt, not an inferred normal output. */
    record Receipt(Reg state,Reg observation,Reg reconciliation){}
    interface Environment {
        BodyBinding body(R8LegalIR.Operation metadata,BoundPlan plan);
        Instance admit(R8WordBuilder b,NativeContext context,R8LegalIR.Operation metadata,BoundPlan plan,Label blocked,Label unknown);
        /** Exact startup/global constant/native dependency admission. Loader constructors cannot run before this actual guard. */
        void dependencies(R8WordBuilder b,NativeContext context,BoundPlan plan,Instance instance,Label blocked,Label unknown);
        Invocation prepare(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,FunctionCall call,int rowIndex,List<Reg> actualPredecessors,
                           Quiescence quiescence,Label blocked,Label unknown);
        /** Exact physical quiescence of the established instance and completed-prefix actors/regions; no reaping or implicit finalization. */
        Quiescence quiescence(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,Reg completedPrefix,Reg sequence,List<Reg> completedProofs,Label unknown);
        /** Emit only the protected observed-start transition for this exact admitted private invocation, with the registry gate held. */
        Start startLocked(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,Invocation invocation,R8NativeCallFrames.Staging frames,Reg sequence);
        /** Transfer exact typed argument custody, using the common directory gate receipt START and commit before packet staging. */
        ArgumentsStarted transferArguments(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,Invocation invocation,Start start,
                                           R8NativeCallFrames.Staging frames,R8NativeCallBorrow.ArgumentReceipt receipt,Label unknown);
        Receipt terminal(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,Invocation invocation,Start start,Reg nativeStatus,Cause cause,PacketHeader packet,Slot actual);
        /** Actual proof of no attempted private call (or known noneligible finalizer). */
        Reg notStarted(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,Invocation invocation,boolean skipped);
        /** Settle the exact rejected attempt's unused reservation, if admitted, without modifying the original occurrence. */
        Reg cancelDuplicate(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,Invocation invocation);
        /** Confirm resource settlement for the exact already observed unstarted invocation. */
        Reg settleUnstarted(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,Invocation invocation,Start actual);
        Reg unresolved(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,Invocation invocation);
        /** Release only unused pre-reserved observation rows after the actual lifecycle and private receipt close. */
        void finishEvidence(R8WordBuilder b,NativeContext context,Instance instance,Entry entry,Invocation invocation,Label unknown);
    }
    private record Ledger(Instance instance,Reg header,Reg base,Reg gate){}
    private static Reg at(R8WordBuilder b,Ledger ledger,int row){return add(b,ledger.base(),b.literal(Math.multiplyExact(row,(long)ROW_BYTES)));}
    private static Reg get(R8WordBuilder b,Reg row,int offset){return loadWord(b,row,offset);}
    private static void put(R8WordBuilder b,Reg row,int offset,Reg value){b.storeWord(row,offset,value);}
    private static Ledger ledger(R8WordBuilder b,NativeContext context,BoundPlan plan,Instance instance,Label unknown){
        Reg header=instance.registry(),base=instance.rows();pointer(b,header,8,unknown);constant(b,instance.registryExtent(),HEADER_BYTES,unknown);
        checkedAdd(b,header,b.literal(HEADER_BYTES),unknown);nonzero(b,instance.headerCharge(),unknown);
        Reg actual=R8NativeGuardLowering.ledger(b,context,unknown);
        equal(b,instance.runtimeInstance(),loadWord(b,context.context(),48),unknown);
        equal(b,instance.runLedger(),field(b,actual,"LedgerDirectoryPrefix","run_ledger_identity"),unknown);
        equal(b,instance.ledgerGeneration(),field(b,actual,"LedgerDirectoryPrefix","ledger_generation"),unknown);
        equal(b,instance.authority(),field(b,actual,"LedgerDirectoryPrefix","authority_id"),unknown);
        for(Reg value:List.of(instance.identity(),instance.generation(),instance.authorization(),instance.actor(),instance.actorGeneration(),instance.actorScope(),instance.instanceEvidence()))nonzero(b,value,unknown);
        constant(b,get(b,header,0),MAGIC,unknown);constant(b,get(b,header,8),1,unknown);constant(b,get(b,header,16),HEADER_BYTES,unknown);
        List<Reg> identities=List.of(instance.runtimeInstance(),instance.runLedger(),instance.ledgerGeneration(),instance.authority(),instance.identity(),instance.generation());
        for(int i=0;i<identities.size();i++)equal(b,get(b,header,24+8*i),identities.get(i),unknown);
        byte[] digest=HexFormat.of().parseHex(plan.resolved.initPlan().sha256());for(int i=0;i<4;i++)constant(b,get(b,header,H_PLAN+8*i),word(digest,8*i),unknown);
        equal(b,get(b,header,H_BASE),base,unknown);constant(b,get(b,header,H_COUNT),plan.rows.size(),unknown);constant(b,get(b,header,H_STRIDE),ROW_BYTES,unknown);
        long extent=Math.multiplyExact((long)plan.rows.size(),ROW_BYTES);constant(b,instance.rowsExtent(),extent,unknown);equal(b,get(b,header,H_EXTENT),instance.rowsExtent(),unknown);
        equal(b,get(b,header,H_CHARGE),instance.rowsCharge(),unknown);equal(b,get(b,header,H_HEADER_CHARGE),instance.headerCharge(),unknown);
        equal(b,get(b,header,H_AUTHORIZATION),instance.authorization(),unknown);
        if(extent==0){constant(b,base,0,unknown);constant(b,instance.rowsCharge(),0,unknown);}
        else {pointer(b,base,8,unknown);nonzero(b,instance.rowsCharge(),unknown);Reg end=checkedAdd(b,base,instance.rowsExtent(),unknown);
            constant(b,and(b,ult(b,header,end),ult(b,base,checkedAdd(b,header,b.literal(HEADER_BYTES),unknown))),0,unknown);}
        return new Ledger(instance,header,base,add(b,header,b.literal(H_GATE)));
    }
    private static void rowShape(R8WordBuilder b,Ledger ledger,Row expected,Label unknown){
        Reg row=at(b,ledger,expected.index());byte[] digest=expected.occurrenceDigest();
        for(int i=0;i<4;i++)constant(b,get(b,row,8*i),word(digest,8*i),unknown);
        constant(b,get(b,row,R_PHASE),expected.entry().phase()==Phase.INIT?1:2,unknown);
        constant(b,get(b,row,R_INITIALIZER),expected.initializer(),unknown);atMost(b,get(b,row,R_STATE),b.literal(UNKNOWN),unknown);
    }
    private static Reg sequence(R8WordBuilder b,Ledger ledger,Label unknown){
        Reg next=get(b,ledger.header(),H_SEQUENCE);nonzero(b,next,unknown);return next;
    }
    private static Reg completed(R8WordBuilder b,Ledger ledger,Row expected,Label unknown){
        Reg row=at(b,ledger,expected.index());constant(b,get(b,row,R_STATE),COMPLETED,unknown);
        nonzero(b,get(b,row,R_START),unknown);Reg terminal=get(b,row,R_TERMINAL);nonzero(b,terminal,unknown);
        Reg start=get(b,row,R_START_SEQUENCE),end=get(b,row,R_TERMINAL_SEQUENCE);nonzero(b,start,unknown);require(b,ult(b,start,end),unknown);
        require(b,ult(b,end,sequence(b,ledger,unknown)),unknown);return terminal;
    }
    private static void unstarted(R8WordBuilder b,Ledger ledger,Row expected,Label duplicate){
        Reg row=at(b,ledger,expected.index());constant(b,get(b,row,R_STATE),NOT_STARTED,duplicate);
        for(int off:List.of(R_START,R_TERMINAL,R_START_SEQUENCE,R_TERMINAL_SEQUENCE))constant(b,get(b,row,off),0,duplicate);
    }
    private record Predecessors(List<Reg> evidence,Reg prefix,Reg sequence){}
    private static Predecessors predecessors(R8WordBuilder b,BoundPlan plan,Ledger ledger,Row selected,Label skip,Label duplicate,Label blocked,Label unknown){
        for(Row row:plan.rows)rowShape(b,ledger,row,unknown);unstarted(b,ledger,selected,duplicate);List<Reg> proofs=new ArrayList<>();
        if(selected.entry().phase()==Phase.INIT){
            for(int i=0;i<selected.index();i++){
                Row row=plan.rows.get(i);constant(b,get(b,at(b,ledger,i),R_STATE),COMPLETED,blocked);Reg evidence=completed(b,ledger,row,unknown);
                if(selected.entry().predecessors().contains(row.entry().occurrenceId()))proofs.add(evidence);
            }
            for(int i=selected.index()+1;i<plan.initCount;i++)unstarted(b,ledger,plan.rows.get(i),blocked);
            for(int i=plan.initCount;i<plan.rows.size();i++)unstarted(b,ledger,plan.rows.get(i),blocked);
            return new Predecessors(proofs,b.literal(selected.index()),sequence(b,ledger,unknown));
        }
        Reg prefix=b.fresh(),stopped=b.fresh();b.literal(prefix,0);b.literal(stopped,0);
        for(int i=0;i<plan.initCount;i++){
            Row row=plan.rows.get(i);Reg state=get(b,at(b,ledger,i),R_STATE),proof=b.fresh();b.literal(proof,0);Label other=b.label("lifecycle-init-not-completed"),next=b.label("lifecycle-init-prefix");
            b.branchZero(eq(b,state,b.literal(COMPLETED)),other);constant(b,stopped,0,unknown);b.move(proof,completed(b,ledger,row,unknown));
            b.move(prefix,add(b,prefix,b.literal(1)));b.jump(next);
            b.mark(other);constant(b,eq(b,state,b.literal(STARTED)),0,unknown);Label never=b.label("lifecycle-init-never-started");b.branchZero(stopped,never);
            constant(b,state,NOT_STARTED,unknown);b.mark(never);b.literal(stopped,1);b.mark(next);proofs.add(proof);
        }
        b.branchZero(ult(b,b.literal(selected.initializer()),prefix),skip);
        for(int i=plan.initCount;i<selected.index();i++){
            Row prior=plan.rows.get(i);Reg proof=b.fresh();b.literal(proof,0);Label notEligible=b.label("lifecycle-prior-finalizer-ineligible");b.branchZero(ult(b,b.literal(prior.initializer()),prefix),notEligible);
            constant(b,get(b,at(b,ledger,i),R_STATE),COMPLETED,blocked);b.move(proof,completed(b,ledger,prior,unknown));b.mark(notEligible);proofs.add(proof);
        }
        for(int i=selected.index()+1;i<plan.rows.size();i++)unstarted(b,ledger,plan.rows.get(i),blocked);
        return new Predecessors(proofs,prefix,sequence(b,ledger,unknown));
    }
    private static void invocation(R8WordBuilder b,Instance instance,Row row,FunctionCall call,Invocation prepared,Label unknown){
        equal(b,prepared.instance(),instance.identity(),unknown);equal(b,prepared.generation(),instance.generation(),unknown);
        equal(b,prepared.actor(),instance.actor(),unknown);equal(b,prepared.actorGeneration(),instance.actorGeneration(),unknown);equal(b,prepared.actorScope(),instance.actorScope(),unknown);
        constant(b,prepared.rowIndex(),row.index(),unknown);constant(b,prepared.functionIndex(),call.entry().functionIndex(),unknown);
        nonzero(b,prepared.admission(),unknown);nonzero(b,prepared.targetEvidence(),unknown);
        byte[] bytes=call.bytes();constant(b,prepared.planExtent(),bytes.length,unknown);pointer(b,prepared.immutablePlan(),8,unknown);
        checkedAdd(b,prepared.immutablePlan(),prepared.planExtent(),unknown);for(int i=0;i<bytes.length;i+=8)constant(b,loadWord(b,prepared.immutablePlan(),i),word(bytes,i),unknown);
    }
    private static Reg returnError(R8WordBuilder b,Graph graph,Signature signature,Slot actual){
        var policy=R8TypedCore.record(R8TypedCore.record(signature.syntax().field("unwind_policy")).field("return_error"));
        if(!"TYPED_RESULT_VARIANT".equals(R8TypedCore.text(policy,"kind")))return b.literal(0);
        if(actual==null||actual.type().kind()!=aic.R8TypedCore.TypeKind.VARIANT)throw invalid("Exact lifecycle typed return-error carrier absent");
        int width=graph.type(actual.type().field("tag_type")).width();BigInteger error=new BigInteger(R8TypedCore.text(policy,"error_tag")).mod(BigInteger.ONE.shiftLeft(width));
        Reg match=b.literal(1);int found=0;for(int i=0;i<actual.pieces().size();i++){
            var piece=actual.pieces().get(i);if(piece.path().size()!=1||!piece.path().get(0).kind().equals("VARIANT_TAG"))continue;
            long offset=Math.multiplyExact(piece.byteOffset(),8);BigInteger part=error.shiftRight(Math.toIntExact(offset)).and(BigInteger.ONE.shiftLeft(piece.bitWidth()).subtract(BigInteger.ONE));
            match=and(b,match,eq(b,actual.registers().get(i),b.literal(part)));found+=piece.bitWidth();
        }
        if(found!=width)throw invalid("Exact lifecycle return-error tag span differs");return match;
    }
    private static void recordTerminal(R8WordBuilder b,Ledger ledger,Row selected,Start start,Receipt receipt,long expected,Label unknown){
        acquire(b,ledger.gate());Label locked=b.label("lifecycle-terminal-locked-unknown"),done=b.label("lifecycle-terminal-recorded");
        rowShape(b,ledger,selected,locked);Reg row=at(b,ledger,selected.index());
        constant(b,get(b,row,R_STATE),STARTED,locked);equal(b,get(b,row,R_START),start.observation(),locked);constant(b,get(b,row,R_TERMINAL),0,locked);
        constant(b,receipt.state(),expected,locked);nonzero(b,receipt.observation(),locked);
        Reg seq=sequence(b,ledger,locked),next=checkedAdd(b,seq,b.literal(1),locked);
        require(b,ult(b,get(b,row,R_START_SEQUENCE),seq),locked);
        put(b,row,R_TERMINAL,receipt.observation());put(b,row,R_TERMINAL_SEQUENCE,seq);put(b,row,R_STATE,b.literal(expected));put(b,ledger.header(),H_SEQUENCE,next);
        release(b,ledger.gate());b.jump(done);b.mark(locked);release(b,ledger.gate());b.jump(unknown);b.mark(done);
    }
    private static void terminal(R8WordBuilder b,Environment environment,R8NativeProtectedCalls calls,R8NativeProtectedCalls.Reservation reservation,NativeContext context,Ledger ledger,Row row,Invocation invocation,Start start,Reg status,
                                 Cause cause,PacketHeader packet,Slot actual,long expected,Reg result,Label finished,Label unknown){
        Receipt receipt=environment.terminal(b,context,ledger.instance(),row.entry(),invocation,start,status,cause,packet,actual);
        constant(b,receipt.state(),expected,unknown);nonzero(b,receipt.observation(),unknown);nonzero(b,receipt.reconciliation(),unknown);
        if(cause==Cause.KNOWN_TRAP||cause==Cause.CALLEE_BLOCKED)calls.failedReturn(b,context,reservation,receipt.reconciliation(),cause==Cause.KNOWN_TRAP?1:3,unknown);
        else calls.settleReturned(b,context,reservation,receipt.reconciliation(),unknown);
        recordTerminal(b,ledger,row,start,receipt,expected,unknown);
        environment.finishEvidence(b,context,ledger.instance(),row.entry(),invocation,unknown);
        b.literal(result,expected==COMPLETED?0:1);b.jump(finished);
    }
    @FunctionalInterface private interface AttemptObserver {Reg observe(Invocation actual);}
    private static Reg observeAttempt(R8WordBuilder b,Reg prepared,Invocation invocation,AttemptObserver observer){
        Reg proof=b.fresh();Label before=b.label("lifecycle-observer-unadmitted"),done=b.label("lifecycle-observer-ready");
        b.branchZero(prepared,before);b.move(proof,observer.observe(invocation));b.jump(done);
        b.mark(before);b.move(proof,observer.observe(null));b.mark(done);return proof;
    }
    private static Reg unstartedObservation(R8WordBuilder b,Environment environment,NativeContext context,Ledger ledger,Row selected,Reg prepared,Invocation invocation,boolean skipped,Label unknown){
        Reg proof=observeAttempt(b,prepared,invocation,actual->environment.notStarted(b,context,ledger.instance(),selected.entry(),actual,skipped));nonzero(b,proof,unknown);
        acquire(b,ledger.gate());Label bad=b.label("lifecycle-unstarted-locked-unknown"),done=b.label("lifecycle-unstarted-recorded");
        rowShape(b,ledger,selected,bad);unstarted(b,ledger,selected,bad);Reg seq=sequence(b,ledger,bad),next=checkedAdd(b,seq,b.literal(1),bad),row=at(b,ledger,selected.index());
        put(b,row,R_TERMINAL,proof);put(b,row,R_TERMINAL_SEQUENCE,seq);put(b,ledger.header(),H_SEQUENCE,next);release(b,ledger.gate());b.jump(done);
        b.mark(bad);release(b,ledger.gate());b.jump(unknown);b.mark(done);return proof;
    }
    private static void unknownObservation(R8WordBuilder b,Environment environment,NativeContext context,Ledger ledger,Row selected,Reg prepared,Invocation invocation,Reg ownStart){
        Reg proof=observeAttempt(b,prepared,invocation,actual->environment.unresolved(b,context,ledger.instance(),selected.entry(),actual));acquire(b,ledger.gate());
        Label preserve=b.label("lifecycle-unknown-existing-terminal"),noSequence=b.label("lifecycle-unknown-no-sequence");b.branchZero(proof,preserve);rowShape(b,ledger,selected,preserve);
        Reg row=at(b,ledger,selected.index()),state=get(b,row,R_STATE);
        Label beforeStart=b.label("lifecycle-unknown-before-own-start"),exact=b.label("lifecycle-unknown-exact-attempt");
        b.branchZero(ownStart,beforeStart);
        constant(b,state,STARTED,preserve);equal(b,get(b,row,R_START),ownStart,preserve);b.jump(exact);
        b.mark(beforeStart);constant(b,state,NOT_STARTED,preserve);b.mark(exact);
        b.branchZero(eq(b,get(b,row,R_TERMINAL),b.literal(0)),preserve);
        put(b,row,R_TERMINAL,proof);put(b,row,R_STATE,b.literal(UNKNOWN));
        Reg seq=sequence(b,ledger,noSequence),next=checkedAdd(b,seq,b.literal(1),noSequence);
        put(b,row,R_TERMINAL_SEQUENCE,seq);put(b,ledger.header(),H_SEQUENCE,next);b.mark(noSequence);b.mark(preserve);release(b,ledger.gate());
    }
    private static Reg invoke(R8WordBuilder b,Environment environment,R8NativeProtectedCalls calls,NativeContext context,BoundPlan plan,Ledger ledger,Row selected,Supplier<String> ids){
        FunctionCall call=plan.calls.get(selected.entry().occurrenceId());Reg result=b.fresh(),prepared=b.fresh(),ownStart=b.fresh(),reserved=b.fresh();b.literal(prepared,0);b.literal(ownStart,0);b.literal(reserved,0);
        Label blocked=b.label("lifecycle-invocation-blocked"),unknown=b.label("lifecycle-invocation-unknown"),skip=b.label("lifecycle-invocation-skipped"),
                lockBlocked=b.label("lifecycle-locked-blocked"),lockUnknown=b.label("lifecycle-locked-unknown"),lockSkip=b.label("lifecycle-locked-skip"),
                duplicate=b.label("lifecycle-locked-duplicate"),duplicateUnknown=b.label("lifecycle-duplicate-unresolved"),finished=b.label("lifecycle-invocation-finished");
        acquire(b,ledger.gate());Predecessors prior=predecessors(b,plan,ledger,selected,lockSkip,duplicate,lockBlocked,lockUnknown);release(b,ledger.gate());
        Quiescence quiet=null;if(selected.entry().phase()==Phase.FINI){
            quiet=environment.quiescence(b,context,ledger.instance(),selected.entry(),prior.prefix(),prior.sequence(),prior.evidence(),unknown);
            equal(b,quiet.identity(),ledger.instance().identity(),unknown);equal(b,quiet.generation(),ledger.instance().generation(),unknown);
            equal(b,quiet.completedPrefix(),prior.prefix(),unknown);equal(b,quiet.sequence(),prior.sequence(),unknown);nonzero(b,quiet.evidence(),unknown);
        }
        Invocation admission=environment.prepare(b,context,ledger.instance(),selected.entry(),call,selected.index(),prior.evidence(),quiet,blocked,unknown);
        b.literal(prepared,1);
        invocation(b,ledger.instance(),selected,call,admission,unknown);
        var root=calls.root(b,context.context(),unknown);
        var reservation=calls.reserveAdapter(b,context,root,call,admission.frames(),admission.ticket(),admission.immutablePlan(),
                R8NativePrivateReceipts.SourceKind.ADMITTED_MODULE_LIFECYCLE,admission.admission(),admission.arguments(),unknown);
        b.literal(reserved,1);var registered=reservation.frames();R8NativeCallFrames.Staging staged=new R8NativeCallFrames.Staging(registered.arguments(),registered.result(),registered.instance());
        acquire(b,ledger.gate());Predecessors current=predecessors(b,plan,ledger,selected,lockSkip,duplicate,lockBlocked,lockUnknown);
        equal(b,current.sequence(),prior.sequence(),lockBlocked);
        Reg seq=current.sequence(),next=checkedAdd(b,seq,b.literal(1),lockUnknown);checkedAdd(b,next,b.literal(1),lockUnknown);
        Reg row=at(b,ledger,selected.index());Start start=environment.startLocked(b,context,ledger.instance(),selected.entry(),admission,staged,seq);Label started=b.label("lifecycle-observed-start"),startBlocked=b.label("lifecycle-proved-not-started");
        b.branchZero(start.status(),started);b.branchZero(eq(b,start.status(),b.literal(3)),lockUnknown);b.jump(startBlocked);
        b.mark(startBlocked);nonzero(b,start.observation(),lockUnknown);
        put(b,row,R_TERMINAL,start.observation());put(b,row,R_TERMINAL_SEQUENCE,seq);put(b,ledger.header(),H_SEQUENCE,next);release(b,ledger.gate());
        calls.beginAdapterUnstarted(b,context,reservation,unknown);
        Reg unused=environment.settleUnstarted(b,context,ledger.instance(),selected.entry(),admission,start);nonzero(b,unused,unknown);
        calls.settleAdapterUnstarted(b,context,reservation,unused,unknown);environment.finishEvidence(b,context,ledger.instance(),selected.entry(),admission,unknown);b.literal(result,3);b.jump(finished);
        b.mark(started);nonzero(b,start.observation(),lockUnknown);b.move(ownStart,start.observation());put(b,row,R_START,start.observation());put(b,row,R_START_SEQUENCE,seq);put(b,row,R_STATE,b.literal(STARTED));put(b,ledger.header(),H_SEQUENCE,next);release(b,ledger.gate());
        var custody=Objects.requireNonNull(environment.transferArguments(b,context,ledger.instance(),selected.entry(),admission,start,staged,calls.argumentReceipt(b,context,reservation,unknown),unknown));
        R8NativeValueFrame.validateRegisters(b,call.entry().graph(),call.entry().args(),custody.actual(),unknown);
        for(int i=0;i<custody.actual().size();i++)R8NativeFunctionTransport.preserveBits(b,call.entry().graph(),admission.arguments().get(i),custody.actual().get(i),unknown);
        calls.verifyAdapterArguments(b,reservation,custody.start(),custody.committed(),unknown);
        R8NativeValueFrame.storeFrame(b,call.entry().graph(),staged.arguments(),custody.actual(),unknown);
        calls.argumentPacketReady(b,context,reservation,custody.actual(),call.entry().graph(),unknown);calls.invocationIntent(b,context,reservation,unknown);
        Reg observed=R8NativePrivateCalls.emit(b,calls.adapterTarget(b,call,admission.target(),unknown),new R8NativePrivateCalls.Pointers(context.context(),admission.immutablePlan(),staged.arguments().base(),staged.result().base()),ids);
        Label normal=b.label("lifecycle-private-return"),trap=b.label("lifecycle-private-trap"),calleeBlocked=b.label("lifecycle-private-blocked");
        R8NativePrivateCalls.dispatchStatus(b,observed,new R8NativePrivateCalls.StatusEdges(normal,trap,unknown,calleeBlocked));
        b.mark(trap);calls.beginFailedReturn(b,context,reservation,observed,1,unknown);terminal(b,environment,calls,reservation,context,ledger,selected,admission,start,observed,Cause.KNOWN_TRAP,null,null,FAILED,result,finished,unknown);
        b.mark(calleeBlocked);calls.beginFailedReturn(b,context,reservation,observed,3,unknown);terminal(b,environment,calls,reservation,context,ledger,selected,admission,start,observed,Cause.CALLEE_BLOCKED,null,null,FAILED,result,finished,unknown);
        b.mark(normal);calls.claimReturned(b,context,reservation,observed,0,unknown);FrameAccess returned=R8NativeValueFrame.bindFrame(b,call.entry().result(),staged.result().base(),staged.instance(),staged.result().frameSpace(),staged.result().bitmapSpace(),unknown);
        equal(b,returned.bitmap(),staged.result().bitmap(),unknown);R8NativeValueFrame.disjoint(b,staged.arguments(),returned,unknown);
        PacketHeader packet=R8NativeValueFrame.readPacketHeader(b,returned,unknown);calls.verifyClaimedPacket(b,reservation,packet.origin(),unknown);
        for(PacketChoice choice:call.entry().result().packet().choices()){
            Label other=b.label("lifecycle-other-packet");
            b.branchZero(and(b,eq(b,packet.kind(),b.literal(choice.code())),eq(b,packet.typeIndex(),b.literal(choice.typeIndex()))),other);
            Slot actual=R8NativeValueFrame.loadPacketChoice(b,call.entry().graph(),returned,packet,choice,unknown);
            if(choice.exception())terminal(b,environment,calls,reservation,context,ledger,selected,admission,start,observed,Cause.TYPED_EXCEPTION,packet,actual,FAILED,result,finished,unknown);
            else{
                Label success=b.label("lifecycle-normal-result");b.branchZero(returnError(b,call.entry().graph(),call.entry().function().signature(),actual),success);
                terminal(b,environment,calls,reservation,context,ledger,selected,admission,start,observed,Cause.TYPED_RETURN_ERROR,packet,actual,FAILED,result,finished,unknown);
                b.mark(success);terminal(b,environment,calls,reservation,context,ledger,selected,admission,start,observed,Cause.NORMAL,packet,actual,COMPLETED,result,finished,unknown);
            }
            b.mark(other);
        }
        b.jump(unknown);
        b.mark(lockSkip);release(b,ledger.gate());b.jump(skip);b.mark(lockBlocked);release(b,ledger.gate());b.jump(blocked);b.mark(lockUnknown);release(b,ledger.gate());b.jump(unknown);
        b.mark(duplicate);release(b,ledger.gate());
        Label noDuplicateReceipt=b.label("lifecycle-duplicate-no-receipt"),duplicateReady=b.label("lifecycle-duplicate-release-ready");b.branchZero(reserved,noDuplicateReceipt);calls.beginAdapterUnstarted(b,context,reservation,duplicateUnknown);b.mark(noDuplicateReceipt);
        Reg cancelled=observeAttempt(b,prepared,admission,actual->environment.cancelDuplicate(b,context,ledger.instance(),selected.entry(),actual));nonzero(b,cancelled,duplicateUnknown);
        b.branchZero(reserved,duplicateReady);calls.settleAdapterUnstarted(b,context,reservation,cancelled,duplicateUnknown);b.mark(duplicateReady);
        finishPreparedEvidence(b,environment,context,ledger,selected,admission,prepared,duplicateUnknown);
        b.literal(result,3);b.jump(finished);
        b.mark(duplicateUnknown);b.jump(unknown);
        b.mark(skip);Label skipWithoutReceipt=b.label("lifecycle-skip-no-receipt"),skipReady=b.label("lifecycle-skip-release-complete");b.branchZero(reserved,skipWithoutReceipt);calls.beginAdapterUnstarted(b,context,reservation,unknown);b.mark(skipWithoutReceipt);
        Reg skipped=unstartedObservation(b,environment,context,ledger,selected,prepared,admission,true,unknown);b.branchZero(reserved,skipReady);calls.settleAdapterUnstarted(b,context,reservation,skipped,unknown);b.mark(skipReady);finishPreparedEvidence(b,environment,context,ledger,selected,admission,prepared,unknown);b.literal(result,0);b.jump(finished);
        b.mark(blocked);Label blockedWithoutReceipt=b.label("lifecycle-blocked-no-receipt"),blockedReady=b.label("lifecycle-blocked-release-complete");b.branchZero(reserved,blockedWithoutReceipt);calls.beginAdapterUnstarted(b,context,reservation,unknown);b.mark(blockedWithoutReceipt);
        Reg refusal=unstartedObservation(b,environment,context,ledger,selected,prepared,admission,false,unknown);b.branchZero(reserved,blockedReady);calls.settleAdapterUnstarted(b,context,reservation,refusal,unknown);b.mark(blockedReady);finishPreparedEvidence(b,environment,context,ledger,selected,admission,prepared,unknown);b.literal(result,3);b.jump(finished);
        b.mark(unknown);unknownObservation(b,environment,context,ledger,selected,prepared,admission,ownStart);Label unknownReady=b.label("lifecycle-unknown-retained");b.branchZero(reserved,unknownReady);calls.holdAdapter(b,context,reservation,unknownReady);b.mark(unknownReady);b.literal(result,2);b.mark(finished);return result;
    }
    private static void finishPreparedEvidence(R8WordBuilder b,Environment environment,NativeContext context,Ledger ledger,Row selected,Invocation invocation,Reg prepared,Label unknown){
        Label done=b.label("lifecycle-observation-reservation-closed");
        b.branchZero(prepared,done);environment.finishEvidence(b,context,ledger.instance(),selected.entry(),invocation,unknown);b.mark(done);
    }
    private static void scratchBase(R8WordBuilder b,Reg scratch,long offset){
        String isa=R8MirForms.isa(b.target());Reg sp=new Reg(new Register("PHYSICAL",isa.equals("x86_64")?"rsp":isa.equals("aarch64")?"sp":"x2","GPR",64));
        if(isa.equals("aarch64"))b.direct("add.imm",Map.of("sf",new Imm(BigInteger.ONE,1,"UNSIGNED"),"sh",new Imm(BigInteger.ZERO,1,"UNSIGNED"),
                "imm12",new Imm(BigInteger.ZERO,12,"UNSIGNED"),"rn",sp,"rd",scratch));else b.move(scratch,sp);
        b.pointer(scratch,"STACK");if(offset!=0)b.binary("ADD",scratch,scratch,b.literal(offset));
    }
    /** The generated native startup body directly emits the same complete admitted lifecycle sequence as the metadata body. */
    static Reg runStartup(R8WordBuilder b,Environment environment,R8NativeProtectedCalls calls,NativeContext context,BoundPlan plan,Instance instance,boolean initialize,Supplier<String> ids,Label unknown){
        if(plan.calls.size()!=plan.rows.size()||plan.graph!=plan.resolved.resolution().root().graph())throw invalid("Executable startup requires complete actual resolved root lifecycle call population");
        Ledger ledger=ledger(b,context,plan,instance,unknown);var current=R8NativeActorLowering.privateFrameRows(b,context,unknown);
        equal(b,current.actor(),instance.actor(),unknown);equal(b,current.actorGeneration(),instance.actorGeneration(),unknown);equal(b,current.activeScope(),instance.actorScope(),unknown);
        Reg status=b.literal(0);Label done=b.label("startup-lifecycle-completed"),blocked=b.label("startup-lifecycle-dependency-blocked");
        if(initialize)environment.dependencies(b,context,plan,instance,blocked,unknown);
        for(Row row:initialize?plan.init:plan.fini){
            Reg actual=invoke(b,environment,calls,context,plan,ledger,row,ids);Label next=b.label("startup-lifecycle-entry-returned");
            b.branchZero(actual,next);b.move(status,actual);b.jump(done);b.mark(next);
        }
        b.jump(done);b.mark(blocked);b.literal(status,3);b.mark(done);return status;
    }
    static R8NativeSelector.FunctionBody select(R8LegalIR.Result legal,R8SemanticValidation.Accepted accepted,R8LegalIR.Operation metadata,BoundPlan plan,Environment environment,R8NativeProtectedCalls calls,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();if(legal.graph()!=accepted.graph()||plan.graph!=legal.graph()||!legal.operations().contains(metadata)||metadata.node()!=null||
                !metadata.route().equals("RUNTIME")||!metadata.charges().isEmpty()||!List.of("module.init","module.fini").contains(metadata.opcode()))throw invalid("Exact accepted lifecycle metadata site required");
        boolean init=metadata.opcode().equals("module.init");List<Row> selected=init?plan.init:plan.fini;
        BodyBinding binding=environment.body(metadata,plan);var frame=binding.function();String prefix=frame.bodyId(),section=frame.section();
        Label epilogue=new Label(prefix+"-return",section,null),blocked=new Label(prefix+"-blocked",section,null),unknown=new Label(prefix+"-unknown",section,null);
        Reg scratch=new Reg(new Register("VIRTUAL",prefix+"-scratch-base","GPR",64)),status=R8NativePrivateCalls.status(legal.graph().target());
        R8WordBuilder b=new R8WordBuilder(legal.graph().target(),prefix,section,List.of(metadata.id()),scratch,status,epilogue,
                (builder,diagnostic,lane)->builder.status(2),(builder,key,args,results)->{throw invalid("Lifecycle metadata cannot dispatch an unbound nested helper");},checkpoint);
        List<Reg> input=new ArrayList<>();for(Reg incoming:R8NativePrivateCalls.arguments(b.target())){Reg r=b.fresh("lifecycle-private-input");b.move(r,incoming);input.add(r);}
        NativeContext context=new NativeContext(input.get(0),input.get(1),input.get(2),input.get(3));
        long outgoing=Math.max(frame.outgoingBytes(),R8NativePrivateCalls.homeBytes(b.target())),scratchOffset=Math.addExact(outgoing,15)&-16L;scratchBase(b,scratch,scratchOffset);
        Instance instance=environment.admit(b,context,metadata,plan,blocked,unknown);Ledger ledger=ledger(b,context,plan,instance,unknown);
        var actor=new R8NativeActorLowering(new R8NativeActorLowering.Catalog(legal)).scope(b,context,unknown);
        equal(b,actor.actor(),instance.actor(),unknown);equal(b,actor.generation(),instance.actorGeneration(),unknown);equal(b,actor.scope(),instance.actorScope(),unknown);
        if(init)environment.dependencies(b,context,plan,instance,blocked,unknown);
        java.util.concurrent.atomic.AtomicLong next=new java.util.concurrent.atomic.AtomicLong();Supplier<String> ids=()->prefix+"-lifecycle-call-"+next.getAndIncrement();
        for(Row row:selected){checkpoint.check();Reg actual=invoke(b,environment,calls,context,plan,ledger,row,ids);Label completed=b.label("lifecycle-entry-completed");b.branchZero(actual,completed);b.move(status,actual);b.jump(epilogue);b.mark(completed);}
        b.status(0);b.mark(blocked);b.status(3);b.mark(unknown);b.status(2);b.mark(epilogue);b.terminate();
        R8WordBuilder.Output output=b.finish();long required=Math.max(16,output.scratchBytes());
        if(Math.addExact(scratchOffset,required)>binding.scratchBound())throw new AicException("E_LIMIT","Actual lifecycle private frame exceeds admitted extent");
        MachineFunction function=new MachineFunction(prefix,frame.signature(),frame.abi(),frame.frameRequirements(),output.blocks());
        return new R8NativeSelector.FunctionBody(function,required,scratchOffset,output.fixups(),Map.of(),prefix+"-entry",epilogue.labelId());
    }
}
