package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeFrameAdmission.*;
import aic.R8NativeFunctionTransport.*;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.Compiled;
import aic.R8NativeHelperPlans.FunctionCall;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeSelector.Admission;
import aic.R8NativeValueFrame.EntryFrames;
import aic.R8NativeValueLowering.Slot;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Concrete product connection between immutable preselection, the independent TLS root, actual registered frame backing and DI12 custody. */
final class R8NativeProtectedCalls {
    record Entering(Frames frames,FrameTicket ticket,Reg planAddress,Reg functionIndex){Entering{Objects.requireNonNull(frames);Objects.requireNonNull(ticket);Objects.requireNonNull(planAddress);Objects.requireNonNull(functionIndex);}}
    record Calling(Frames frames,FrameTicket ticket){Calling{Objects.requireNonNull(frames);Objects.requireNonNull(ticket);}}
    record HelperEntering(Frames frames,Reg planAddress,Reg frameReservation,Reg sourceSite,Reg sourceSlot,Reg sourceOrdinal){}
    record HelperCalling(Frames frames,Reg reservation,Reg originalSite,Reg originalSlot,Reg originalOrdinal){}
    record PublicEntry(R8NativePublicWrapper.Binding binding,R8NativePublicWrapper.Provider provider){PublicEntry{Objects.requireNonNull(binding);Objects.requireNonNull(provider);}}
    /** Existing DP12/15 native providers supply actual backing, owner scope, grants and receipt material. No inferred receipt records. */
    interface Material extends R8NativePlanProducer.PreflightSource {
        Entering entry(R8WordBuilder b,NativeContext received,Root root,FunctionEntry entry,Label refused);
        Calling call(R8WordBuilder b,NativeContext caller,Root root,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,Admission admission,Label refused);
        HelperEntering helperEntry(R8WordBuilder b,NativeContext received,Root root,R8LegalIR.Operation operation,Compiled plan,Label refused);
        HelperCalling helperCall(R8WordBuilder b,NativeContext caller,Root root,R8LegalIR.Operation operation,Compiled plan,Label refused);
        /** Observe exact helper frame settlement once after status. For COMPLETED the result stays live through typed extraction. */
        Reg observeHelper(R8WordBuilder b,NativeContext caller,R8LegalIR.Operation operation,Compiled plan,HelperCalling actual,Reg status,Label unavailable);
        Reg releaseHelper(R8WordBuilder b,NativeContext caller,R8LegalIR.Operation operation,Compiled plan,HelperCalling actual,Reg observation,Label unavailable);
        PublicEntry publicEntry(R8TypedCore.Decl export,FunctionEntry entry,R8NativePlanProducer.Call actual);
    }
    record Reservation(Root root,FrameTicket ticket,EntryFrames frames,NativeContext context){}
    record HelperReservation(Root root,HelperCalling actual,EntryFrames frames,NativeContext context){}
    private final R8NativePlanProducer producer;private final R8NativeRuntimeRoot.Endpoint endpoint;private final R8NativeRuntimeRoot.Authority rootAuthority;
    private final Material material;private final Supplier<String> ids;private final R8SymbolJson.Checkpoint check;
    private final Map<FunctionEntry,R8NativeFrameAdmission.EntryAuthority> entries=new IdentityHashMap<>();
    private final Map<R8WordBuilder,Map<String,Reservation>> callers=new IdentityHashMap<>();
    private aic.R8TypedCore.Graph graph;private boolean preselected;
    R8NativeProtectedCalls(R8NativePlanProducer producer,R8NativeRuntimeRoot.Endpoint endpoint,R8NativeRuntimeRoot.Authority rootAuthority,Material material,Supplier<String> ids,R8SymbolJson.Checkpoint check){
        this.producer=Objects.requireNonNull(producer);this.endpoint=Objects.requireNonNull(endpoint);this.rootAuthority=Objects.requireNonNull(rootAuthority);this.material=Objects.requireNonNull(material);this.ids=Objects.requireNonNull(ids);this.check=Objects.requireNonNull(check);
    }
    void preselect(R8LegalIR.Result legal,R8NativeHelperPlans plans,Map<String,FunctionEntry> actual,R8NativeHelperPlans.RegistryBinding types){
        require(!preselected&&producer.registry().types().equals(types)&&legal.graph().target()==endpoint.target()&&producer.runtimeProfile().equals(endpoint.profile()),"Actual native plan/root registry or target differs");
        producer.preflight(legal,plans,actual,material);graph=legal.graph();
        for(FunctionEntry entry:actual.values()){
            check.check();var authority=new R8NativeFrameAdmission.EntryAuthority(entry,producer.callsFor(entry),(b,received,target,refused)->{
                Root root=R8NativeRuntimeRoot.lookup(b,endpoint,rootAuthority,ids,received.context(),refused);
                Entering admitted=Objects.requireNonNull(material.entry(b,received,root,target,refused));
                return new EntryMaterial(root,admitted.frames(),admitted.ticket(),admitted.planAddress(),admitted.functionIndex());
            },ids);
            entries.put(entry,authority);
        }
        preselected=true;
    }
    private static void require(boolean actual,String text){if(!actual)throw new AicException("E_LOWERING",text);}
    private R8NativeFrameAdmission.EntryAuthority entryAuthority(FunctionEntry entry){var authority=entries.get(entry);if(!preselected||authority==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual complete entry/call registry unavailable");return authority;}
    EntryBinding entry(FunctionEntry entry){return producer.entry(entry,endpoint.liveMask(),entryAuthority(entry));}
    void enter(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,Label unknown){entryAuthority(entry).enter(b,context,frames,unknown);}
    Resolution resolve(R8WordBuilder b,R8LegalIR.Operation operation,String kind,Resolution observed,Label unknown){
        List<R8NativePlanProducer.Call> local=producer.sourceCalls(operation);List<FunctionCall> external=producer.externalCalls(operation);
        if(kind.equals("FUNCTION")){
            require(observed==null&&local.size()==1&&external.isEmpty(),"Actual direct private source preselection differs");return new Resolution(List.of(producer.candidate(local.get(0))),null);
        }
        Objects.requireNonNull(observed);List<Candidate> candidates=new ArrayList<>();
        for(var call:local){long count=observed.candidates().stream().filter(c->c.plan()==call.actual()).count();require(count==1,"Actual selected local private callee absent from complete source registry");candidates.add(producer.candidate(call));}
        for(FunctionCall call:external){List<Candidate> matching=observed.candidates().stream().filter(c->c.plan()==call).toList();require(matching.size()==1,"Actual selected imported private callee absent from complete source registry");candidates.add(matching.get(0));}
        require(candidates.size()==observed.candidates().size(),"Actual observed callee population exceeds immutable admitted module registry");
        if(kind.equals("VALUE")){require(observed.selectedIndex()!=null,"Actual protected function-ref selection missing");nonzero(b,observed.selectedIndex(),unknown);}return new Resolution(candidates,observed.selectedIndex());
    }
    Reservation reserve(R8WordBuilder b,NativeContext caller,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,Reg planAddress,Admission admission,Label refused){
        Root root=R8NativeRuntimeRoot.lookup(b,endpoint,rootAuthority,ids,caller.context(),refused);
        Calling actual=Objects.requireNonNull(material.call(b,caller,root,operation,selected,prepared,admission,refused));equal(b,actual.ticket().ticket(),prepared.actualTicket(),refused);
        FunctionEntry entry=selected.plan().entry();R8NativeValueFrame.validateRegisters(b,entry.graph(),entry.args(),prepared.arguments(),refused);
        NativeContext outgoing=new NativeContext(root.context(),planAddress,actual.frames().arguments().address(),actual.frames().result().address());
        R8NativeFrameAdmission.verifyFreshCallerFrames(b,outgoing,root,actual.frames(),entry,refused);
        R8NativeFrameAdmission.reserveDepth(b,caller,root,actual.ticket(),refused);
        EntryFrames frames=R8NativeFrameAdmission.initializeCallerFrames(b,outgoing,root,actual.frames(),entry,refused);
        Reservation reservation=new Reservation(root,actual.ticket(),frames,outgoing);Map<String,Reservation> current=callers.computeIfAbsent(b,ignored->new LinkedHashMap<>());
        require(current.putIfAbsent(prepared.actualTicket().register().name(),reservation)==null,"Duplicate actual outgoing private frame reservation construction");return reservation;
    }
    private Reservation reservation(R8WordBuilder b,PreparedCall prepared){Map<String,Reservation> current=callers.get(b);return current==null?null:current.get(prepared.actualTicket().register().name());}
    void preparedFailure(R8WordBuilder b,NativeContext context,PreparedCall prepared,Reg actualObservation,boolean unresolved,Label unknown){
        Reservation actual=reservation(b,prepared);if(actual!=null)R8NativeFrameAdmission.settleUnentered(b,context,actual.root(),actual.ticket(),actualObservation,unresolved,unknown);
    }
    void returned(R8WordBuilder b,NativeContext context,PreparedCall prepared,Label unknown){
        Reservation actual=Objects.requireNonNull(reservation(b,prepared));R8NativeFrameAdmission.callerRestored(b,context,actual.root(),actual.ticket(),unknown);
    }
    void failedReturn(R8WordBuilder b,NativeContext context,PreparedCall prepared,Reg observation,boolean unresolved,Label unknown){
        Reservation actual=Objects.requireNonNull(reservation(b,prepared));R8NativeFrameAdmission.failedReturn(b,context,actual.root(),actual.ticket(),observation,unresolved,unknown);
    }
    /** Closure already derives from actual cleanup/escape/owner/loan retirement, never from the returned status alone. */
    void closeKnown(R8WordBuilder b,NativeContext context,FunctionEntry entry,Reg attempted,Reg retirementStatus,Reg observation,int terminalStatus,Label unknown){
        if(terminalStatus==2)return;constant(b,attempted,1,unknown);constant(b,retirementStatus,0,unknown);
        entryAuthority(entry).leaveKnown(b,context,retirementStatus,observation,unknown);
    }
    R8NativeHelperBody.Binding helperBinding(Compiled plan){var selected=producer.registeredHelper(plan);return producer.helperBinding(plan,endpoint.liveMask(),selected.body().frame().stackBound());}
    R8NativeValueFrame.Regions admitHelper(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Compiled plan,long site,Label refused){
        var selected=producer.registeredHelper(plan);return R8NativeFrameAdmission.helper(b,context,selected,(builder,received,actual,deny)->{
            Root root=R8NativeRuntimeRoot.lookup(builder,endpoint,rootAuthority,ids,received.context(),deny);HelperEntering admitted=Objects.requireNonNull(material.helperEntry(builder,received,root,operation,actual,deny));
            return new HelperMaterial(root,admitted.frames(),admitted.planAddress(),admitted.frameReservation(),admitted.sourceSite(),admitted.sourceSlot(),admitted.sourceOrdinal());
        },site,ids,refused);
    }
    R8NativeCallFrames.Invocation invocation(R8WordBuilder b,Compiled plan,Label invalid){return producer.invocation(b,plan,invalid,ids);}
    Root root(R8WordBuilder b,Reg incoming,Label refused){return R8NativeRuntimeRoot.lookup(b,endpoint,rootAuthority,ids,incoming,refused);}
    List<R8NativeSelector.FunctionBody> publicWrappers(R8LegalIR.Result legal,Map<String,FunctionEntry> functions){
        require(preselected&&legal.graph()==graph,"Actual public wrapper source graph differs");List<R8NativeSelector.FunctionBody> result=new ArrayList<>();
        for(var export:graph.exports().values()){
            check.check();var symbol=R8TypedCore.record(export.syntax().field("symbol"));if(!R8TypedCore.text(symbol,"kind").equals("FUNCTION"))continue;
            FunctionEntry entry=functions.get(R8TypedCore.text(symbol,"id"));if(entry==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual exported private entry unavailable");
            List<R8NativePlanProducer.Call> actual=producer.callsFor(entry).stream().filter(call->call.actual().authority().calleeKind()==R8AbiEvidence.CalleeKind.NATIVE_EXPORT_WRAPPER&&call.actual().authority().siteId().equals(export.id())).toList();
            if(actual.size()!=1)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Exact export wrapper CallPlan was not registered in preselection: "+export.id());
            PublicEntry selected=Objects.requireNonNull(material.publicEntry(export,entry,actual.get(0)));
            require(selected.binding().call()==actual.get(0)&&selected.binding().exportId().equals(export.id()),"Actual native public wrapper supplied another preselected callsite");
            result.add(R8NativePublicWrapper.select(legal,producer.store(),producer.sections(),producer,this,selected.binding(),selected.provider(),ids,check));
        }return List.copyOf(result);
    }
    HelperReservation reserveHelper(R8WordBuilder b,NativeContext caller,R8LegalIR.Operation operation,Compiled plan,long site,Reg immutablePlan,List<Slot> args,Label refused){
        Root root=R8NativeRuntimeRoot.lookup(b,endpoint,rootAuthority,ids,caller.context(),refused);HelperCalling actual=Objects.requireNonNull(material.helperCall(b,caller,root,operation,plan,refused));
        var current=R8NativeActorLowering.currentIdentity(b,caller,refused);equal(b,actual.originalSlot(),current.frameSlot(),refused);equal(b,actual.originalOrdinal(),current.admissionOrdinal(),refused);constant(b,actual.originalSite(),site,refused);nonzero(b,actual.reservation(),refused);
        NativeContext outgoing=new NativeContext(root.context(),immutablePlan,actual.frames().arguments().address(),actual.frames().result().address());
        EntryFrames frames=R8NativeFrameAdmission.initializeCallerFrames(b,outgoing,root,actual.frames(),plan.args(),plan.result(),refused);R8NativeValueFrame.storeFrame(b,graph,frames.arguments(),args,refused);
        return new HelperReservation(root,actual,frames,outgoing);
    }
    Reg observeHelper(R8WordBuilder b,NativeContext caller,R8LegalIR.Operation operation,Compiled plan,HelperReservation actual,Reg status,Label unknown){Reg observed=Objects.requireNonNull(material.observeHelper(b,caller,operation,plan,actual.actual(),status,unknown));nonzero(b,observed,unknown);return observed;}
    void releaseHelper(R8WordBuilder b,NativeContext caller,R8LegalIR.Operation operation,Compiled plan,HelperReservation actual,Reg observation,Label unknown){Reg released=Objects.requireNonNull(material.releaseHelper(b,caller,operation,plan,actual.actual(),observation,unknown));nonzero(b,released,unknown);}
}
