package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeFrameAdmission.*;
import aic.R8NativePrivateReceipts.Phase;
import aic.R8NativePrivateReceipts.Ticket;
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
    record FunctionAddressPlan(String logicalId,long codeIdentity,R8TypedCore.Function function,R8ModuleResolver.Import imported,ContentRef registry){FunctionAddressPlan{Objects.requireNonNull(logicalId);Objects.requireNonNull(function);Objects.requireNonNull(registry);}}
    record PublicEntry(R8NativePublicWrapper.Binding binding,R8NativePublicWrapper.Provider provider){PublicEntry{Objects.requireNonNull(binding);Objects.requireNonNull(provider);}}
    record PhaseEvidence(Reg observation,Map<String,Reg> fields){
        PhaseEvidence{Objects.requireNonNull(observation);fields=Map.copyOf(fields);}
    }
    record PhysicalAdmission(Reg observation,Reg stackGrant){
        PhysicalAdmission{Objects.requireNonNull(observation);Objects.requireNonNull(stackGrant);}
    }
    /** DI15 actual guard material, with independent protected grant and event verification. */
    interface ReceiptMaterial extends R8NativePrivateReceiptStartup.Provider,R8NativePrivateReceipts.Authority {
        /** Reserve the exact receipt retention and checked physical stack grant before frame storage is allocated. */
        PhysicalAdmission admitPhysicalFrame(R8WordBuilder b,NativeContext caller,Root root,R8LegalIR.Operation operation,Candidate selected,R8NativePlanProducer.Call compiled,Reg plan,Admission admission,R8NativePrivateFrameStorage.CallIdentity identities,Label refused);
        R8NativePrivateReceipts.Reservation outgoing(R8WordBuilder b,NativeContext caller,Root root,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,Calling actual,R8NativePrivateFrameStorage.Reservation physical,Reg plan,Admission admission,Label refused);
        R8NativePrivateReceipts.Reservation adapter(R8WordBuilder b,NativeContext caller,Root root,FunctionCall call,Calling actual,Reg plan,R8NativePrivateReceipts.SourceKind sourceKind,Reg sourceObservation,Label refused);
        R8NativePrivateReceipts.EntryProof incoming(R8WordBuilder b,NativeContext received,Root root,FunctionEntry entry,EntryMaterial actual,Label refused);
        /** Consume only prior reserved evidence associated with the actual phase and provided facts; no external provider call under the gate. */
        PhaseEvidence phaseLocked(R8WordBuilder b,R8NativePrivateReceipts.Handle handle,NativeContext context,Ticket ticket,Phase from,Phase to,Map<String,Reg> facts,Label unknown);
        PhaseEvidence unknownLocked(R8WordBuilder b,R8NativePrivateReceipts.Handle handle,NativeContext context,Ticket ticket,Reg actualPriorPhase,Label unknown);
        /** Apply one actual known release to the previously claimed role; no reset/retry on interruption. */
        Reg releaseRole(R8WordBuilder b,NativeContext context,Root root,Ticket ticket,R8NativePrivateReceipts.RoleBacking role,Label unknown);
    }
    /** Existing DP12/15 native providers supply actual backing, owner scope, grants and receipt material. No inferred receipt records. */
    interface Material {
        R8NativeCompilerPreflight compilerPreflight();
        ReceiptMaterial receipts();
        /** Actual authorized requested artifact and the selected root module/user entry. */
        R8NativeStartupEntry.Selection startupSelection();
        R8NativeActorReaperThunk.Material runtimeReaper(R8ModuleResolver.ResolvedGraph graph);
        List<R8NativeActorWorkerThunk.TargetCall> actorWorkerCandidates(R8LegalIR.Operation operation);
        R8NativeExternalCallbacks.Candidate externalCallback(FunctionCall actual);
        R8NativePrivateLinkage.Pair externalPrivateLink(FunctionCall actual);
        R8NativeActorWorkerThunk.Material actorWorker(R8LegalIR.Operation operation,R8NativeActorServices.Kind kind,R8NativeActorWorkerThunk.TargetCall registered);
        /** Register the actual selected native startup producer before machine body selection. */
        void registerReceiptStartup(R8NativePrivateReceiptStartup actual);
        Entering entry(R8WordBuilder b,NativeContext received,Root root,FunctionEntry entry,Label refused);
        Calling call(R8WordBuilder b,NativeContext caller,Root root,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,Admission admission,Label refused);
        PublicEntry publicEntry(R8TypedCore.Decl export,FunctionEntry entry,R8NativePlanProducer.Call actual);
    }
    private record Receipt(Root root,Ticket ticket){}
    record Reservation(Root root,FrameTicket ticket,EntryFrames frames,NativeContext context,Ticket receipt,List<R8NativePrivateReceipts.RoleBacking> backing,boolean productBacking){}
    record HelperReservation(Root root,HelperCalling actual,EntryFrames frames,NativeContext context,List<R8NativePrivateReceipts.RoleBacking> backing,R8NativeOperationEvents.MemoryRun completion){}
    private record PhysicalPreparation(Root root,R8NativePrivateFrameStorage.Reservation storage,PhysicalAdmission admission){}
    private final R8NativePlanProducer producer;private final R8NativeRuntimeRoot.Endpoint endpoint;private final R8NativeRuntimeRoot.Authority rootAuthority;
    private final Material material;private final Supplier<String> ids;private final R8SymbolJson.Checkpoint check;
    private final Map<FunctionEntry,R8NativeFrameAdmission.EntryAuthority> entries=new IdentityHashMap<>();
    private final Map<R8WordBuilder,Map<String,Reservation>> callers=new IdentityHashMap<>();
    private final Map<R8WordBuilder,Map<String,PhysicalPreparation>> physicalPreparations=new IdentityHashMap<>();
    private final Map<R8WordBuilder,Receipt> enteredReceipts=new IdentityHashMap<>();
    private final Map<R8WordBuilder,Reg> checkpointEligibility=new IdentityHashMap<>();
    private R8NativePrivateReceiptStartup receiptStartup;
    private R8NativeStartupEntry.Selection startupSelection;
    private final Map<R8LegalIR.Operation,List<R8NativeActorWorkerThunk.Binding>> actorWorkers=new IdentityHashMap<>();
    private aic.R8TypedCore.Graph graph;private boolean preselected;
    R8NativeProtectedCalls(R8NativePlanProducer producer,R8NativeRuntimeRoot.Endpoint endpoint,R8NativeRuntimeRoot.Authority rootAuthority,Material material,Supplier<String> ids,R8SymbolJson.Checkpoint check){
        this.producer=Objects.requireNonNull(producer);this.endpoint=Objects.requireNonNull(endpoint);this.rootAuthority=Objects.requireNonNull(rootAuthority);this.material=Objects.requireNonNull(material);this.ids=Objects.requireNonNull(ids);this.check=Objects.requireNonNull(check);
    }
    void preselect(R8LegalIR.Result legal,R8NativeHelperPlans plans,Map<String,FunctionEntry> actual,R8NativeHelperPlans.RegistryBinding types){
        require(!preselected&&producer.registry().types().equals(types)&&legal.graph().target()==endpoint.target()&&producer.runtimeProfile().equals(endpoint.profile()),"Actual native plan/root registry or target differs");
        producer.bindExternal(Objects.requireNonNull(material.compilerPreflight()));graph=legal.graph();
        receiptStartup=R8NativePrivateReceiptStartup.register(producer,endpoint,graph.moduleId(),receipts(),ids,check);
        material.registerReceiptStartup(receiptStartup);
        startupSelection=Objects.requireNonNull(material.startupSelection(),"Actual requested artifact/root startup selection required");
        require(startupSelection.intent().readyForAuthorization(),"Actual confirmed startup artifact intent unavailable");producer.store().verifyPresent(startupSelection.intent().intentPlan());
        if(startupSelection.selected())require(startupSelection.binding().call().actual().entry().graph()==graph,"Startup selected another accepted root module");
        for(FunctionEntry entry:actual.values()){
            check.check();var authority=new R8NativeFrameAdmission.EntryAuthority(entry,producer.callsFor(entry),(b,received,target,refused)->{
                Root root=R8NativeRuntimeRoot.lookup(b,endpoint,rootAuthority,ids,received.context(),refused);
                Entering admitted=Objects.requireNonNull(material.entry(b,received,root,target,refused));
                return new EntryMaterial(root,admitted.frames(),admitted.ticket(),admitted.planAddress(),admitted.functionIndex());
            },(b,received,target,entryMaterial,refused)->{
                ReceiptMaterial provider=receipts();var handle=directory(b,entryMaterial.root(),refused);
                var proof=Objects.requireNonNull(provider.incoming(b,received,entryMaterial.root(),target,entryMaterial,refused));
                Ticket ticket=R8NativePrivateReceipts.resolveEntry(b,handle,received,entryMaterial.ticket(),entryMaterial.frames(),entryMaterial.functionIndex(),target,proof,provider,refused);
                require(enteredReceipts.putIfAbsent(b,new Receipt(entryMaterial.root(),ticket))==null,"Duplicate actual private entry receipt");
            },ids);
            entries.put(entry,authority);
        }
        for(R8LegalIR.Operation operation:legal.operations()){
            check.check();if(operation.node()==null)continue;String service=R8ServiceRegistry.selected(operation.node());
            if(!"thread.spawn".equals(service)&&!"task.spawn".equals(service))continue;
            var kind="thread.spawn".equals(service)?R8NativeActorServices.Kind.THREAD:R8NativeActorServices.Kind.TASK;
            List<R8NativeActorWorkerThunk.Binding> registered=new ArrayList<>();
            for(var call:material.actorWorkerCandidates(operation)){
                FunctionEntry entry=call.actual().entry();require(call.local()!=null?actual.get(entry.function().id())==entry:material.externalCallback(call.actual())==call.external(),"Actual selected actor callback belongs to another accepted registry");
                require(call.actual().authority().siteId().equals(operation.id()),"Actual actor source lacks exact registered callback candidate: "+entry.function().id());verifyRegisteredCallback(call.actual(),"ACTOR_CALLBACK");
                var caller=Objects.requireNonNull(actual.get(operation.source().function()),"Actual accepted actor source function absent");var terminalSource=caller.actorTerminalSource(operation,call.actual());registered.add(R8NativeActorWorkerThunk.register(producer,graph,operation,kind,call,terminalSource,Objects.requireNonNull(material.actorWorker(operation,kind,call)),ids,check));
            }
            require(!registered.isEmpty(),"Actual actor spawn source has no registered callback body candidate");actorWorkers.put(operation,List.copyOf(registered));
        }
        preselected=true;
    }
    private static void require(boolean actual,String text){if(!actual)throw new AicException("E_LOWERING",text);}
    private ReceiptMaterial receipts(){return Objects.requireNonNull(material.receipts(),"Actual protected receipt provider required");}
    private R8NativePrivateReceipts.Handle directory(R8WordBuilder b,Root root,Label unknown){
        return Objects.requireNonNull(receiptStartup,"Actual registered receipt startup producer required").current(b,root,unknown);
    }
    boolean startupRequired(){return preselected&&startupSelection.selected();}
    List<R8NativeSelector.FunctionBody> startupBodies(R8LegalIR.Result legal,R8NativeModuleLifecycleLowering.BoundPlan lifecycle,R8NativeModuleLifecycleLowering.Environment environment){
        require(preselected&&legal.graph()==graph,"Actual native startup source graph differs");
        if(!startupRequired())return List.of();
        R8NativeActorReaperThunk.Binding reaper=null;List<R8NativeSelector.FunctionBody> bodies=new ArrayList<>();
        if(R8NativeActorReaperThunk.required(lifecycle.resolved)){reaper=R8NativeActorReaperThunk.register(producer,legal,lifecycle,startupSelection,Objects.requireNonNull(material.runtimeReaper(lifecycle.resolved)),ids,check);bodies.add(R8NativeActorReaperThunk.select(reaper,this,ids,check));}
        bodies.add(R8NativeStartupEntry.select(legal,producer,this,startupSelection,lifecycle,environment,reaper,ids,check));return List.copyOf(bodies);
    }
    record StartupRoot(R8NativeRuntimeRoot.WorkerSlot slot,R8NativeRuntimeTablesBootstrap.StartupMaterial material){}
    StartupRoot startupRootAdmission(R8WordBuilder b,R8NativeRuntimeTablesBootstrap.StartupSource source,Label refused){
        var slot=R8NativeRuntimeRoot.slot(b,endpoint,rootAuthority,ids,refused);
        var actual=Objects.requireNonNull(source.initialization(b,endpoint,slot,refused));
        return new StartupRoot(slot,actual);
    }
    Root initializeStartupRoot(R8WordBuilder b,StartupRoot actual,Label unknown){
        Root root=actual.material().root();
        R8NativeRuntimeRoot.initialize(b,endpoint,actual.slot(),root,actual.material().context(),unknown);
        receiptStartup.initializeProcess(b,root,root.observation(),unknown);return root;
    }
    Root initializeStartupRoot(R8WordBuilder b,R8NativeRuntimeTablesBootstrap.StartupSource source,Reg guardedStartup,Label unknown){
        Root root=R8NativeRuntimeTablesBootstrap.emitInitialize(b,endpoint,source,ids,unknown);
        receiptStartup.initializeProcess(b,root,guardedStartup,unknown);return root;
    }
    Root initializeAttachedWorkerRoot(R8WordBuilder b,R8NativeRuntimeTablesBootstrap.StartupSource source,Reg guardedWorker,Label unknown){
        Root root=R8NativeRuntimeTablesBootstrap.emitInitialize(b,endpoint,source,ids,unknown);receiptStartup.attachWorker(b,root,guardedWorker,unknown);return root;
    }
    Root existingReceiptWorkerRoot(R8WordBuilder b,Label unknown){Root root=R8NativeRuntimeRoot.lookup(b,endpoint,rootAuthority,ids,null,unknown);directory(b,root,unknown);return root;}
    Reg cooperativeCheckpointAllowed(R8WordBuilder b){return Objects.requireNonNull(checkpointEligibility.get(b),"Actual stable private receipt ancestry required at cooperative source boundary");}
    List<R8NativeActorWorkerThunk.Binding> actorWorkers(R8LegalIR.Operation source,R8NativeActorServices.Kind kind){
        require(preselected,"Actual actor worker registry is not frozen");List<R8NativeActorWorkerThunk.Binding> selected=actorWorkers.get(source);require(selected!=null&&!selected.isEmpty()&&selected.stream().allMatch(x->x.operation()==source&&x.kind()==kind),"Actual actor worker registration differs from source");return selected;
    }
    List<R8NativeActorWorkerThunk.Binding> terminalSources(R8LegalIR.Result legal){
        require(preselected&&legal.graph()==graph,"Actual actor terminal sources require frozen owning accepted preselection");List<R8NativeActorWorkerThunk.Binding> result=new ArrayList<>();for(var operation:legal.operations())result.addAll(actorWorkers.getOrDefault(operation,List.of()));return List.copyOf(result);
    }
    R8NativeActorTerminalCatalog terminalCatalog(R8NativeActorTerminalCatalog actual){
        Objects.requireNonNull(actual);require(preselected&&actual.resolved()==producer.resolvedGraph(),"Actual terminal catalog belongs to another accepted resolved program");producer.store().verifyPresent(actual.proof());for(var bindings:actorWorkers.values())for(var b:bindings)require(actual.contains(b.terminalSource()),"Actual complete terminal catalog omits this owning actor source");return actual;
    }
    List<R8NativeSelector.FunctionBody> actorWorkerBodies(R8LegalIR.Result legal){
        require(preselected&&legal.graph()==graph,"Actual worker thunk body graph differs");List<R8NativeSelector.FunctionBody> result=new ArrayList<>();
        for(R8LegalIR.Operation operation:legal.operations())for(var binding:actorWorkers.getOrDefault(operation,List.of()))result.add(R8NativeActorWorkerThunk.select(binding,this,ids,check));return List.copyOf(result);
    }
    void closeStartupRoot(R8WordBuilder b,Root root,Reg logicalRetirementStatus,Reg logicalRetirementObservation,Label unknown){
        constant(b,logicalRetirementStatus,0,unknown);receiptStartup.detachWorker(b,root,logicalRetirementObservation,unknown);
        var slot=R8NativeRuntimeRoot.slot(b,endpoint,rootAuthority,ids,unknown);R8NativeRuntimeRoot.clear(b,endpoint,slot,root,logicalRetirementStatus,logicalRetirementObservation,unknown);
    }
    R8NativePrivateCalls.CallTarget startupTarget(R8NativePlanProducer.Call actual){return producer.candidate(actual).target();}
    private PhaseEvidence evidenceLocked(R8WordBuilder b,R8NativePrivateReceipts.Handle handle,NativeContext context,Ticket ticket,Phase from,Phase to,Map<String,Reg> facts,Label unknown){
        R8NativePrivateReceipts.validateLocked(b,handle,unknown);
        PhaseEvidence result=Objects.requireNonNull(receipts().phaseLocked(b,handle,context,ticket,from,to,Map.copyOf(facts),unknown));
        nonzero(b,result.observation(),unknown);
        for(var fact:facts.entrySet()){Reg evidence=result.fields().get(fact.getKey());require(evidence!=null,"Actual phase proof omitted observed "+fact.getKey());equal(b,evidence,fact.getValue(),unknown);}
        return result;
    }
    private void phaseLocked(R8WordBuilder b,R8NativePrivateReceipts.Handle handle,NativeContext context,Ticket ticket,Phase from,Phase to,Map<String,Reg> facts,Label unknown){
        PhaseEvidence proof=evidenceLocked(b,handle,context,ticket,from,to,facts,unknown);
        R8NativePrivateReceipts.advanceLocked(b,handle,ticket,from,to,proof.observation(),proof.fields(),receipts(),unknown);
    }
    private void phase(R8WordBuilder b,Receipt receipt,NativeContext context,Phase from,Phase to,Map<String,Reg> facts,Label unknown){
        var handle=directory(b,receipt.root(),unknown);Reg gate=handle.gate();Label bad=b.label("protected-call-phase-invalid"),ready=b.label("protected-call-phase-published");
        acquire(b,gate);phaseLocked(b,handle,context,receipt.ticket(),from,to,facts,bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    private void phaseFrom(R8WordBuilder b,Receipt receipt,NativeContext context,List<Phase> allowed,Phase to,Map<String,Reg> facts,Label unknown){
        var handle=directory(b,receipt.root(),unknown);Reg gate=handle.gate();Label bad=b.label("protected-call-actual-phase-invalid"),done=b.label("protected-call-actual-phase-ready");
        acquire(b,gate);Reg from=R8NativePrivateReceipts.currentPhaseLocked(b,handle,receipt.ticket(),bad);
        List<Label> choices=new ArrayList<>();for(Phase candidate:allowed){Label choice=b.label("protected-call-actual-phase");choices.add(choice);b.branchZero(not(b,eq(b,from,R8NativePrivateReceipts.phaseValue(b,candidate))),choice);}b.jump(bad);
        for(int i=0;i<allowed.size();i++){b.mark(choices.get(i));phaseLocked(b,handle,context,receipt.ticket(),allowed.get(i),to,facts,bad);b.jump(done);}
        b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);release(b,gate);
    }
    private void holdReceipt(R8WordBuilder b,Receipt receipt,NativeContext context,Label unknown){
        var handle=directory(b,receipt.root(),unknown);Reg gate=handle.gate();Label bad=b.label("protected-call-hold-invalid"),done=b.label("protected-call-known-held"),existing=b.label("protected-call-already-held");
        acquire(b,gate);Reg from=R8NativePrivateReceipts.currentPhaseLocked(b,handle,receipt.ticket(),bad);
        b.branchZero(not(b,eq(b,from,R8NativePrivateReceipts.phaseValue(b,Phase.UNKNOWN_HELD))),existing);
        R8NativePrivateReceipts.requireHoldAllowed(b,from,bad);
        PhaseEvidence proof=Objects.requireNonNull(receipts().unknownLocked(b,handle,context,receipt.ticket(),from,bad));
        R8NativePrivateReceipts.holdUnknownLocked(b,handle,receipt.ticket(),from,proof.observation(),proof.fields(),receipts(),bad);b.jump(done);
        b.mark(existing);R8NativePrivateReceipts.confirmUnknownLocked(b,handle,receipt.ticket(),bad);b.jump(done);
        b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);release(b,gate);
    }
    private R8NativeFrameAdmission.EntryAuthority entryAuthority(FunctionEntry entry){var authority=entries.get(entry);if(!preselected||authority==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual complete entry/call registry unavailable");return authority;}
    EntryBinding entry(FunctionEntry entry){return producer.entry(entry,endpoint.liveMask(),entryAuthority(entry));}
    void verifyStartupProtectedEntry(R8WordBuilder b,FunctionEntry entry,List<Slot> decoded,Label unknown){
        Receipt receipt=Objects.requireNonNull(enteredReceipts.get(b),"Actual startup invocation receipt required");
        var handle=directory(b,receipt.root(),unknown);Reg gate=handle.gate();
        Label bad=b.label("startup-protected-custody-unresolved"),ready=b.label("startup-protected-custody-observed");
        acquire(b,gate);
        Reg row=R8NativePrivateReceipts.observationRowLocked(b,handle,receipt.ticket(),bad);
        constant(b,R8NativePrivateReceipts.observationWord(b,row,"source_kind"),R8NativePrivateReceipts.sourceCode(R8NativePrivateReceipts.SourceKind.ADMITTED_STARTUP_ENTRY),bad);
        Reg scope=R8NativePrivateReceipts.observationWord(b,row,"recipient_scope"),lifetime=R8NativePrivateReceipts.observationWord(b,row,"recipient_lifetime");
        Reg parentScope=R8NativePrivateReceipts.observationWord(b,row,"parent_scope");
        Reg directory=receipt.root().directory(),parent=lookup(b,table(b,directory,"OwnerScopeRecord",bad),parentScope,bad);
        equal(b,field(b,parent,"OwnerScopeRecord","actor_id"),receipt.root().actor(),bad);
        Reg parentLifetime=R8NativePrivateReceipts.observationWord(b,row,"parent_lifetime");
        equal(b,field(b,parent,"OwnerScopeRecord","lifetime_id"),parentLifetime,bad);
        R8NativeStartupBank.verifyReceivedProtected(b,receipt.root(),scope,lifetime,parentLifetime,entry,decoded,bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    void enter(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,Label unknown){
        Receipt receipt=Objects.requireNonNull(enteredReceipts.get(b),"Actual private invocation receipt required");
        phase(b,receipt,context,Phase.INVOCATION_START_INTENT,Phase.ENTER_PENDING,Map.of(),unknown);
        entryAuthority(entry).enter(b,context,frames,unknown);
        phase(b,receipt,context,Phase.ENTER_PENDING,Phase.ENTERED,Map.of(),unknown);
    }
    void entryReady(R8WordBuilder b,NativeContext context,Label unknown){
        Receipt receipt=Objects.requireNonNull(enteredReceipts.get(b));phase(b,receipt,context,Phase.ENTERED,Phase.USER_ENTRY_READY,Map.of(),unknown);
        Reg eligibility=R8NativePrivateReceipts.cooperativeCheckpointAllowed(b,directory(b,receipt.root(),unknown),receipt.ticket(),context,unknown);require(checkpointEligibility.putIfAbsent(b,eligibility)==null,"Duplicate actual cooperative private frame ancestry observation");
    }
    boolean importedFunctionAlias(R8LegalIR.Operation operation){
        return producer.sourceCalls(operation).isEmpty()&&producer.externalCalls(operation).size()==1;
    }
    FunctionAddressPlan functionAddressPlan(R8LegalIR.Operation operation,R8TypedCore.Signature signature){
        require(operation.node()!=null&&operation.opcode().equals("function.address")&&operation.source().module().equals(graph.moduleId()),"Actual function.address source differs");String id=R8TypedCore.text(operation.node().attributes(),"function_id");var local=graph.functions().get(id);R8ModuleResolver.Import imported=null;R8TypedCore.Function selected=local;
        if(local==null){var matches=producer.resolvedGraph().resolution().imports().stream().filter(i->i.owner()==graph&&i.declaration().id().equals(id)&&i.module()!=null&&i.function()!=null).toList();require(matches.size()==1,"Actual function.address AIC import resolution unavailable");imported=matches.get(0);selected=imported.function();producer.store().verifyPresent(imported.evidence());}
        require(R8ForeignBinding.signatureHash(signature,check).equals(R8ForeignBinding.signatureHash(selected.signature(),check)),"Actual function.address exact resolved signature differs");long index=producer.registry().functions().codeIndex(id);return new FunctionAddressPlan(id,index,selected,imported,producer.registry().functions().registryRef());
    }
    void verifyFunctionAddress(R8WordBuilder b,R8NativeManagedLowering.Environment caller,Slot destination,FunctionAddressPlan plan,R8NativeActorResultTransport.FunctionGrant actual,Label unknown){
        require(caller.graph()==graph&&plan.registry().equals(producer.registry().functions().registryRef())&&destination.type().kind()==R8TypedCore.TypeKind.FUNCTION_REF&&destination.registers().size()==1,"Actual function.address descriptor target or registry differs");var value=new R8NativeManagedLowering.ValueShape(destination.type(),List.of(new R8NativeManagedLowering.Piece(actual.descriptor(),0,64)));Reg directory=R8NativeGuardLowering.directory(b,caller.context(),unknown),gate=directoryLock(b,directory);Label bad=b.label("function-address-protected-descriptor-invalid"),ready=b.label("function-address-protected-descriptor-verified");acquire(b,gate);
        R8NativeActorResultTransport.function(b,caller,directory,value,actual,bad);constant(b,actual.code(),plan.codeIdentity(),bad);R8NativeActorWorkerThunk.exactIdentity(b,directory,actual.module(),"MODULE",graph.moduleId(),bad);R8NativeActorWorkerThunk.exactIdentity(b,directory,actual.function(),plan.imported()==null?"FUNCTION":"IMPORT",plan.logicalId(),bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);b.move(destination.registers().get(0),actual.descriptor());
    }
    Resolution resolve(R8WordBuilder b,R8LegalIR.Operation operation,String kind,Resolution observed,Label unknown){
        List<R8NativePlanProducer.Call> local=producer.sourceCalls(operation);List<FunctionCall> external=producer.externalCalls(operation);
        if(kind.equals("FUNCTION")&&!local.isEmpty()){
            require(observed==null&&local.size()==1&&external.isEmpty(),"Actual direct private source preselection differs");return new Resolution(List.of(producer.candidate(local.get(0))),null);
        }
        if(kind.equals("FUNCTION"))require(local.isEmpty()&&external.size()==1&&external.get(0).authority().calleeKind()==R8AbiEvidence.CalleeKind.AIC_IMPORT,"Actual D10 FUNCTION alias lacks exact registered internal import");
        Objects.requireNonNull(observed);List<Candidate> candidates=new ArrayList<>();
        for(var call:local){long count=observed.candidates().stream().filter(c->c.plan()==call.actual()).count();require(count==1,"Actual selected local private callee absent from complete source registry");candidates.add(producer.candidate(call));}
        for(FunctionCall call:external){List<Candidate> matching=observed.candidates().stream().filter(c->c.plan()==call).toList();require(matching.size()==1,"Actual selected imported private callee absent from complete source registry");var link=Objects.requireNonNull(material.externalPrivateLink(call),"Actual imported semantic code/immutable plan linkage absent");var observedCandidate=matching.get(0);require(observedCandidate.planAddress().evidence().equals(link.plan().evidence()),"Actual imported immutable CallPlan address differs from product internal linkage");candidates.add(new Candidate(call,observedCandidate.target(),link.plan()));}
        require(candidates.size()==observed.candidates().size(),"Actual observed callee population exceeds immutable admitted module registry");
        if(kind.equals("VALUE")){require(observed.selectedIndex()!=null&&observed.selectedOrdinal()!=null&&observed.selectedPlanAddress()!=null&&observed.indirectIdentity()!=null,"Actual protected function-ref selection missing");for(int i=0;i<candidates.size();i++)require(candidates.get(i).plan()==observed.candidates().get(i).plan(),"Actual selected ordinal belongs to another immutable ordered candidate population");nonzero(b,observed.selectedIndex(),unknown);nonzero(b,observed.selectedOrdinal(),unknown);nonzero(b,observed.selectedPlanAddress(),unknown);return new Resolution(candidates,observed.selectedIndex(),observed.selectedOrdinal(),observed.selectedPlanAddress(),observed.indirectIdentity());}
        require(candidates.size()==1,"Actual fixed imported private target population differs");
        if(observed.selectedIndex()!=null)constant(b,observed.selectedIndex(),candidates.get(0).plan().entry().functionIndex(),unknown);
        return new Resolution(candidates,null);
    }
    /** Reobserve the exact protected descriptor and selected owning function, including the admitted D10 import alias. */
    void verifyIndirect(R8WordBuilder b,R8NativeManagedLowering.Environment caller,R8NativeManagedLowering.ValueShape descriptor,Candidate selected,R8NativeFunctionTransport.IndirectIdentity identity,Label unknown){
        require(caller.graph()==graph&&identity!=null,"Actual indirect callable descriptor source differs");var grant=identity.descriptor();var entry=selected.plan().entry();Reg directory=R8NativeGuardLowering.directory(b,caller.context(),unknown),gate=directoryLock(b,directory);Label bad=b.label("private-indirect-function-unresolved"),ready=b.label("private-indirect-function-verified");acquire(b,gate);
        R8NativeActorResultTransport.function(b,caller,directory,descriptor,grant,bad);verifyOwnerLocked(b,directory,selected.plan(),identity,bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    /** A captured import may name the caller's alias generation. The private receipt must use the resolved owner's generation. */
    void verifyCallbackOwnerLocked(R8WordBuilder b,Reg directory,FunctionCall call,R8NativeFunctionTransport.IndirectIdentity identity,Reg sourceCode,Reg sourceGeneration,Label bad){
        var grant=identity.descriptor();equal(b,grant.code(),sourceCode,bad);equal(b,grant.moduleGeneration(),sourceGeneration,bad);
        for(Reg proof:List.of(grant.descriptor(),grant.codeEvidence(),grant.moduleLiveness(),grant.receipt()))nonzero(b,proof,bad);
        var signature=call.entry().function().signature();R8NativeActorWorkerThunk.exactIdentity(b,directory,grant.signature(),"CALL_SIGNATURE",signature.id(),bad);
        R8NativeActorWorkerThunk.exactIdentity(b,directory,grant.abi(),"PROFILE",signature.abi(),bad);
        verifyOwnerLocked(b,directory,call,identity,bad);
    }
    void verifyCallbackOwner(R8WordBuilder b,NativeContext caller,FunctionCall call,R8NativeFunctionTransport.IndirectIdentity identity,Reg sourceCode,Reg sourceGeneration,Label unknown){
        Reg directory=R8NativeGuardLowering.directory(b,caller,unknown),gate=directoryLock(b,directory);Label bad=b.label("callback-owner-unresolved"),ready=b.label("callback-owner-verified");acquire(b,gate);
        verifyCallbackOwnerLocked(b,directory,call,identity,sourceCode,sourceGeneration,bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    private void verifyOwnerLocked(R8WordBuilder b,Reg directory,FunctionCall call,R8NativeFunctionTransport.IndirectIdentity identity,Label bad){
        var grant=identity.descriptor();var entry=call.entry();R8NativeActorWorkerThunk.exactIdentity(b,directory,identity.calleeModule(),"MODULE",entry.graph().moduleId(),bad);R8NativeActorWorkerThunk.exactIdentity(b,directory,identity.calleeFunction(),"FUNCTION",entry.function().id(),bad);
        Table identities=table(b,directory,"IdentityRecord",bad);Reg selectedFunction=lookup(b,identities,identity.calleeFunction(),bad),selectedGeneration=lookup(b,identities,identity.calleeGeneration(),bad);equal(b,field(b,selectedFunction,"IdentityRecord","module_index"),identity.calleeModule(),bad);expectedField(b,selectedGeneration,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","MODULE_GENERATION"),bad);equal(b,field(b,selectedGeneration,"IdentityRecord","module_index"),identity.calleeModule(),bad);
        if(entry.graph()==graph){equal(b,grant.module(),identity.calleeModule(),bad);equal(b,grant.function(),identity.calleeFunction(),bad);equal(b,grant.moduleGeneration(),identity.calleeGeneration(),bad);constant(b,grant.code(),entry.functionIndex(),bad);}
        else{
            var link=Objects.requireNonNull(material.externalPrivateLink(call),"Actual caller-side indirect import linkage absent");require(link.owning().actual()==call,"Actual imported callable owner differs from its native linkage");String importId=Json.text(producer.store().readJson(link.proof()).get("actual_import_id"));Reg descriptorIdentity=lookup(b,identities,grant.function(),bad);Label imported=b.label("private-indirect-import-alias"),matched=b.label("private-indirect-owner-matched");b.branchZero(eq(b,field(b,descriptorIdentity,"IdentityRecord","namespace_kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","FUNCTION"))),imported);
            equal(b,grant.module(),identity.calleeModule(),bad);equal(b,grant.function(),identity.calleeFunction(),bad);equal(b,grant.moduleGeneration(),identity.calleeGeneration(),bad);constant(b,grant.code(),entry.functionIndex(),bad);b.jump(matched);
            b.mark(imported);R8NativeActorWorkerThunk.exactIdentity(b,directory,grant.module(),"MODULE",graph.moduleId(),bad);R8NativeActorWorkerThunk.exactIdentity(b,directory,grant.function(),"IMPORT",importId,bad);equal(b,field(b,descriptorIdentity,"IdentityRecord","module_index"),grant.module(),bad);constant(b,grant.code(),producer.registry().functions().importCodeIndex(importId),bad);b.mark(matched);
        }
    }
    PreparedCall preparePlain(R8WordBuilder b,NativeContext caller,R8LegalIR.Operation operation,Candidate selected,List<Slot> arguments,Reg planAddress,Admission admission,Label refused){
        require(admission.operation()==operation&&selected.plan().entry().graph()==graph,"Actual plain frame reservation belongs to another source admission or module");
        Root root=R8NativeRuntimeRoot.lookup(b,endpoint,rootAuthority,ids,caller.context(),refused);
        R8NativeValueFrame.validateRegisters(b,selected.plan().entry().graph(),selected.plan().entry().args(),arguments,refused);
        var compiled=producer.call(selected.plan());Reg exact=b.fresh("private-selected-immutable-callplan");
        R8NativeSymbolAddress.emitPrivate(b,exact,compiled.address(),ids,refused);equal(b,exact,planAddress,refused);
        var identities=R8NativePrivateFrameStorage.callIdentity(b,caller,root,refused);
        PhysicalAdmission grant=Objects.requireNonNull(receipts().admitPhysicalFrame(b,caller,root,operation,selected,compiled,planAddress,admission,identities,refused));
        nonzero(b,grant.observation(),refused);nonzero(b,grant.stackGrant(),refused);
        var storage=R8NativePrivateFrameStorage.reserve(b,caller,root,selected.plan().entry(),"FUNCTION_FRAME",identities,grant.observation(),planAddress,refused,refused);
        var preparations=physicalPreparations.computeIfAbsent(b,ignored->new LinkedHashMap<>());
        require(preparations.putIfAbsent(identities.ticket().register().name(),new PhysicalPreparation(root,storage,grant))==null,"Duplicate product private physical reservation");
        return new PreparedCall(arguments,identities.ticket());
    }
    Reservation reserve(R8WordBuilder b,NativeContext caller,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,Reg planAddress,Admission admission,R8NativeFunctionTransport.IndirectIdentity selectedIdentity,Label refused){
        var preparations=physicalPreparations.get(b);
        PhysicalPreparation physical=preparations==null?null:preparations.remove(prepared.actualTicket().register().name());
        Root root=physical==null?R8NativeRuntimeRoot.lookup(b,endpoint,rootAuthority,ids,caller.context(),refused):physical.root();
        Calling actual=physical==null?Objects.requireNonNull(material.call(b,caller,root,operation,selected,prepared,admission,refused)):physical.storage().calling();
        equal(b,actual.ticket().ticket(),prepared.actualTicket(),refused);
        FunctionEntry entry=selected.plan().entry();R8NativeValueFrame.validateRegisters(b,entry.graph(),entry.args(),prepared.arguments(),refused);
        ReceiptMaterial provider=receipts();var proof=Objects.requireNonNull(provider.outgoing(b,caller,root,operation,selected,prepared,actual,physical==null?null:physical.storage(),planAddress,admission,refused));
        equal(b,proof.ticket().id(),prepared.actualTicket(),refused);if(selectedIdentity!=null){equal(b,proof.callee().module(),selectedIdentity.calleeModule(),refused);equal(b,proof.callee().moduleGeneration(),selectedIdentity.calleeGeneration(),refused);}
        if(physical!=null){
            equal(b,proof.ticket().generation(),physical.storage().generation(),refused);
            equal(b,proof.physicalStackGrant(),physical.admission().stackGrant(),refused);
            equal(b,proof.preConsumptionObservation(),physical.admission().observation(),refused);
            equal(b,proof.callee().module(),physical.storage().module(),refused);
            equal(b,proof.source().parentScopeIdentity(),physical.storage().parentIdentity(),refused);
            equal(b,proof.source().parentLifetime(),physical.storage().parentLifetime(),refused);
            require(proof.backing().equals(physical.storage().backing()),"Actual product physical role observations differ from admitted receipt");
        }
        Reservation reservation=reserveActual(b,caller,root,selected.plan(),actual,planAddress,proof,R8NativePrivateReceipts.SourceKind.SEMANTIC_CALL,physical!=null,refused);
        Map<String,Reservation> current=callers.computeIfAbsent(b,ignored->new LinkedHashMap<>());
        require(current.putIfAbsent(prepared.actualTicket().register().name(),reservation)==null,"Duplicate actual outgoing private frame reservation construction");return reservation;
    }
    /** Same four physical places for each explicitly admitted non-semantic adapter; no synthetic ordinary call occurrence. */
    Reservation reserveAdapter(R8WordBuilder b,NativeContext caller,Root root,FunctionCall call,Frames backing,FrameTicket ticket,Reg plan,
                               R8NativePrivateReceipts.SourceKind kind,Reg sourceObservation,List<Slot> arguments,Label refused){
        return reserveAdapter(b,caller,root,call,backing,ticket,plan,kind,sourceObservation,null,null,arguments,refused);
    }
    Reservation reserveCallback(R8WordBuilder b,NativeContext caller,Root root,FunctionCall call,Frames backing,FrameTicket ticket,Reg plan,
                                R8NativePrivateReceipts.SourceKind kind,Reg sourceObservation,R8NativeFunctionTransport.IndirectIdentity owner,List<Slot> arguments,Label refused){
        require(kind==R8NativePrivateReceipts.SourceKind.ADMITTED_CALLBACK||kind==R8NativePrivateReceipts.SourceKind.ADMITTED_CLEANUP_CALL,"Actual callback source kind differs");
        Objects.requireNonNull(owner);return reserveAdapter(b,caller,root,call,backing,ticket,plan,kind,sourceObservation,owner.calleeModule(),owner.calleeGeneration(),arguments,refused);
    }
    /** Actor dispatch already carries the owning generation selected by its protected worker thunk. */
    Reservation reserveActorCallback(R8WordBuilder b,NativeContext caller,Root root,FunctionCall call,Frames backing,FrameTicket ticket,Reg plan,
                                     Reg sourceObservation,Reg ownerGeneration,List<Slot> arguments,Label refused){
        return reserveAdapter(b,caller,root,call,backing,ticket,plan,R8NativePrivateReceipts.SourceKind.ADMITTED_CALLBACK,sourceObservation,null,Objects.requireNonNull(ownerGeneration),arguments,refused);
    }
    private Reservation reserveAdapter(R8WordBuilder b,NativeContext caller,Root root,FunctionCall call,Frames backing,FrameTicket ticket,Reg plan,
                                       R8NativePrivateReceipts.SourceKind kind,Reg sourceObservation,Reg expectedModule,Reg expectedModuleGeneration,List<Slot> arguments,Label refused){
        require(kind!=R8NativePrivateReceipts.SourceKind.SEMANTIC_CALL,"Actual provider adapter source must be explicit");
        if(call.entry().graph()==graph){
            Reg actualPlan=b.fresh("admitted-adapter-plan-address");R8NativeSymbolAddress.emitPrivate(b,actualPlan,producer.call(call).address(),ids,refused);equal(b,actualPlan,plan,refused);
        }else{
            var link=Objects.requireNonNull(material.externalPrivateLink(call),"Actual external adapter immutable CallPlan linkage absent");Reg actualPlan=b.fresh("admitted-imported-adapter-plan-address");R8NativeSymbolAddress.emitPrivate(b,actualPlan,link.plan(),ids,refused);equal(b,actualPlan,plan,refused);
        }
        Calling actual=new Calling(backing,ticket);R8NativeValueFrame.validateRegisters(b,call.entry().graph(),call.entry().args(),arguments,refused);
        var proof=Objects.requireNonNull(receipts().adapter(b,caller,root,call,actual,plan,kind,sourceObservation,refused));
        equal(b,proof.source().observation(),sourceObservation,refused);
        if(expectedModule!=null)equal(b,proof.callee().module(),expectedModule,refused);
        if(expectedModuleGeneration!=null)equal(b,proof.callee().moduleGeneration(),expectedModuleGeneration,refused);
        return reserveActual(b,caller,root,call,actual,plan,proof,kind,false,refused);
    }
    R8NativePrivateCalls.CallTarget adapterTarget(R8WordBuilder b,FunctionCall actual,R8NativePrivateCalls.CallTarget observed,Label refused){
        if(actual.entry().graph()!=graph){
            return externalCode(b,actual,observed,refused);
        }
        R8NativePrivateCalls.CallTarget expected=producer.candidate(producer.call(actual)).target();
        require(expected.entry() instanceof R8MachineIR.Symbol&&observed.entry() instanceof R8MachineIR.Symbol,"Actual local adapter requires registered selected callee code symbol");
        require(((R8MachineIR.Symbol)expected.entry()).symbolId().equals(((R8MachineIR.Symbol)observed.entry()).symbolId())&&Objects.equals(expected.relocationKind(),observed.relocationKind()),"Actual adapter local callee code symbol differs");
        return expected;
    }
    R8NativePrivateCalls.CallTarget semanticTarget(R8WordBuilder b,Candidate actual,Label refused){return actual.plan().entry().graph()==graph?actual.target():externalCode(b,actual.plan(),actual.target(),refused);}
    private R8NativePrivateCalls.CallTarget externalCode(R8WordBuilder b,FunctionCall actual,R8NativePrivateCalls.CallTarget observed,Label refused){
        var link=Objects.requireNonNull(material.externalPrivateLink(actual),"Actual cross-object private code linkage absent");Reg entry=b.fresh("admitted-imported-private-code-address");R8NativeSymbolAddress.emitPrivate(b,entry,link.code(),ids,refused);
        if(observed.entry() instanceof Reg address)equal(b,entry,address,refused);else require(observed.entry() instanceof R8MachineIR.Symbol symbol&&symbol.symbolId().equals(link.code().request().objectSymbolId()),"Actual imported private native code symbol differs from product internal linkage");return new R8NativePrivateCalls.CallTarget(entry,null);
    }
    void verifyRegisteredCleanup(FunctionCall actual){
        verifyRegisteredCallback(actual,"CLEANUP_CALLBACK");
    }
    void verifyRegisteredCallback(FunctionCall actual,String kind){
        require(List.of("CLEANUP_CALLBACK","ONCE_CALLBACK","ACTOR_CALLBACK","STARTUP").contains(kind)&&actual.entry().graph().target()==graph.target(),"Actual registered callback target or source kind differs");
        if(actual.entry().graph()==graph)producer.call(actual);else require(material.externalCallback(actual)!=null,"Actual imported callback has no exact caller-side admitted code and plan binding");
        producer.store().verifyPresent(actual.authority().source());Map<String,Object> source=producer.store().readJson(actual.authority().source());
        require("AIC.NativeRegisteredIncoming/1".equals(source.get("schema"))&&"COMPILE_PLAN".equals(source.get("state"))&&kind.equals(source.get("kind"))
                &&actual.authority().siteId().equals(source.get("site_id"))&&actual.entry().function().id().equals(source.get("function_id"))
                &&actual.entry().ref().wire().equals(source.get("function_entry_ref")),"Actual callback source is absent from selected typed incoming registry");
    }
    private Reservation reserveActual(R8WordBuilder b,NativeContext caller,Root root,FunctionCall call,Calling actual,Reg planAddress,R8NativePrivateReceipts.Reservation proof,R8NativePrivateReceipts.SourceKind kind,boolean productBacking,Label refused){
        FunctionEntry entry=call.entry();
        NativeContext outgoing=new NativeContext(root.context(),planAddress,actual.frames().arguments().address(),actual.frames().result().address());
        R8NativeFrameAdmission.verifyFreshCallerFrames(b,outgoing,root,actual.frames(),entry,refused);
        ReceiptMaterial provider=receipts();require(proof.callee().actual()==call&&proof.frame().equals(actual.ticket()),"Actual pre-reserved immutable call or ticket differs");
        equal(b,proof.callee().immutablePlanAddress(),planAddress,refused);
        require(proof.source().kind()==kind,"Actual call receipt does not retain its admitted exact source kind");
        for(var backing:proof.backing()){
            Region expected=switch(backing.role()){case ARGUMENT_FRAME->actual.frames().arguments();case ARGUMENT_BITMAP->actual.frames().argumentsBitmap();case RESULT_FRAME->actual.frames().result();case RESULT_BITMAP->actual.frames().resultBitmap();};
            require(backing.region().equals(expected),"Actual frame admission and immutable role receipt refer to different backing");
        }
        var handle=directory(b,root,refused);R8NativePrivateReceipts.reserve(b,handle,proof,provider,refused);Receipt receipt=new Receipt(root,proof.ticket());
        phase(b,receipt,caller,Phase.RESERVED,Phase.DEPTH_RESERVE_PENDING,Map.of(),refused);
        R8NativeFrameAdmission.reserveDepth(b,caller,root,actual.ticket(),refused);
        phase(b,receipt,caller,Phase.DEPTH_RESERVE_PENDING,Phase.DEPTH_RESERVED,Map.of(),refused);
        EntryFrames frames=R8NativeFrameAdmission.initializeCallerFrames(b,outgoing,root,actual.frames(),entry,refused);
        return new Reservation(root,actual.ticket(),frames,outgoing,proof.ticket(),proof.backing(),productBacking);
    }
    private Reservation reservation(R8WordBuilder b,PreparedCall prepared){Map<String,Reservation> current=callers.get(b);return current==null?null:current.get(prepared.actualTicket().register().name());}
    R8NativeCallBorrow.ArgumentReceipt argumentReceipt(R8WordBuilder b,NativeContext caller,PreparedCall prepared,Label unknown){
        return argumentReceipt(b,caller,Objects.requireNonNull(reservation(b,prepared)),unknown);
    }
    R8NativeCallBorrow.ArgumentReceipt argumentReceipt(R8WordBuilder b,NativeContext caller,Reservation actual,Label unknown){
        var handle=directory(b,actual.root(),unknown);
        return (builder,directory,gate,started,observation,invalid)->{
            equal(builder,handle.root().directory(),directory,invalid);equal(builder,handle.gate(),gate,invalid);
            if(started)phaseLocked(builder,handle,caller,actual.receipt(),Phase.DEPTH_RESERVED,Phase.ARGUMENT_START,Map.of("argument_start",observation),invalid);
            else phaseLocked(builder,handle,caller,actual.receipt(),Phase.ARGUMENT_START,Phase.ARGUMENTS_COMMITTED,Map.of("argument_custody_committed",observation),invalid);
        };
    }
    void emptyArguments(R8WordBuilder b,NativeContext context,PreparedCall prepared,Label unknown){
        emptyArguments(b,context,Objects.requireNonNull(reservation(b,prepared)),unknown);
    }
    void emptyArguments(R8WordBuilder b,NativeContext context,Reservation actual,Label unknown){
        var handle=directory(b,actual.root(),unknown);Reg gate=handle.gate();
        Label bad=b.label("private-empty-arguments-invalid"),ready=b.label("private-empty-arguments-committed");acquire(b,gate);
        phaseLocked(b,handle,context,actual.receipt(),Phase.DEPTH_RESERVED,Phase.ARGUMENT_START,Map.of(),bad);
        phaseLocked(b,handle,context,actual.receipt(),Phase.ARGUMENT_START,Phase.ARGUMENTS_COMMITTED,Map.of(),bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    void argumentPacketReady(R8WordBuilder b,NativeContext caller,PreparedCall prepared,aic.R8TypedCore.Graph targetGraph,Label unknown){
        argumentPacketReady(b,caller,Objects.requireNonNull(reservation(b,prepared)),prepared.arguments(),targetGraph,unknown);
    }
    void argumentPacketReady(R8WordBuilder b,NativeContext caller,Reservation actual,List<Slot> arguments,aic.R8TypedCore.Graph targetGraph,Label unknown){
        var handle=directory(b,actual.root(),unknown);Reg gate=handle.gate();
        Label bad=b.label("private-argument-packet-invalid"),ready=b.label("private-argument-packet-observed");acquire(b,gate);
        var frame=actual.frames().arguments();var rebound=R8NativeValueFrame.bindFrame(b,frame.shape(),frame.base(),frame.instance(),frame.frameSpace(),frame.bitmapSpace(),bad);equal(b,rebound.bitmap(),frame.bitmap(),bad);
        List<Slot> actualArguments=R8NativeValueFrame.loadFrame(b,targetGraph,rebound,bad);
        require(actualArguments.size()==arguments.size(),"Actual argument readback population differs");
        for(int i=0;i<actualArguments.size();i++)R8NativeFunctionTransport.preservePacket(b,targetGraph,arguments.get(i),actualArguments.get(i),bad);
        phaseLocked(b,handle,caller,actual.receipt(),Phase.ARGUMENTS_COMMITTED,Phase.ARGUMENT_PACKET_READY,Map.of(),bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    void verifyAdapterArguments(R8WordBuilder b,Reservation actual,Reg observedStart,Reg observedCommit,Label unknown){
        R8NativePrivateReceipts.verifyCommittedArguments(b,directory(b,actual.root(),unknown),actual.receipt(),observedStart,observedCommit,unknown);
    }
    void invocationIntent(R8WordBuilder b,NativeContext caller,PreparedCall prepared,Label unknown){
        invocationIntent(b,caller,Objects.requireNonNull(reservation(b,prepared)),unknown);
    }
    /** The product has already reserved and read back the complete fixed value packet. */
    void startPlainCall(R8WordBuilder b,NativeContext caller,PreparedCall prepared,Reg immutablePlan,Label unknown){
        Reservation actual=Objects.requireNonNull(reservation(b,prepared));require(actual.productBacking(),"Actual plain dispatch requires product-owned frame backing");
        R8NativeFrameAdmission.verifyRoot(b,caller,actual.root(),unknown);
        R8NativePrivateReceipts.verifyPlainDispatch(b,directory(b,actual.root(),unknown),actual.receipt(),immutablePlan,unknown);
    }
    /** No custody transfer exists for a fixed value-only frame; the callee observation remains the child cause. */
    Reg reconcilePlainCall(R8WordBuilder b,NativeContext caller,PreparedCall prepared,Reg physicalStatus,int classification,Label unknown){
        Reservation actual=Objects.requireNonNull(reservation(b,prepared));require(actual.productBacking(),"Actual plain failure reconciliation requires product-owned frame backing");
        R8NativeFrameAdmission.verifyRoot(b,caller,actual.root(),unknown);
        return R8NativePrivateReceipts.plainFailureObservation(b,directory(b,actual.root(),unknown),actual.receipt(),physicalStatus,classification,unknown);
    }
    void invocationIntent(R8WordBuilder b,NativeContext caller,Reservation actual,Label unknown){
        phase(b,new Receipt(actual.root(),actual.receipt()),caller,Phase.ARGUMENT_PACKET_READY,Phase.INVOCATION_START_INTENT,Map.of(),unknown);
    }
    void returnPrepared(R8WordBuilder b,NativeContext context,Label unknown){
        phase(b,Objects.requireNonNull(enteredReceipts.get(b)),context,Phase.USER_ENTRY_READY,Phase.RETURN_PREPARED,Map.of(),unknown);
    }
    /** The typed local value is already materialized and there is no runtime custody transfer. */
    R8NativeFunctionTransport.ExitPrepared preparePlainExit(R8WordBuilder b,NativeContext context,Slot value,Reg origin,Label unknown){
        Receipt receipt=Objects.requireNonNull(enteredReceipts.get(b));var handle=directory(b,receipt.root(),unknown);Reg gate=handle.gate();
        Label failed=b.label("plain-return-preparation-unresolved"),ready=b.label("plain-return-prepared");acquire(b,gate);
        PhaseEvidence proof=evidenceLocked(b,handle,context,receipt.ticket(),Phase.USER_ENTRY_READY,Phase.RETURN_PREPARED,Map.of(),failed);
        R8NativePrivateReceipts.advanceLocked(b,handle,receipt.ticket(),Phase.USER_ENTRY_READY,Phase.RETURN_PREPARED,proof.observation(),proof.fields(),receipts(),failed);
        release(b,gate);b.jump(ready);b.mark(failed);release(b,gate);b.jump(unknown);b.mark(ready);
        return new R8NativeFunctionTransport.ExitPrepared(value,origin,receipt.ticket().id(),new Terminal(b.literal(0),proof.observation()));
    }
    R8NativeScopeRetirement.Outcome retirePlainScope(R8WordBuilder b,NativeContext context,Reg terminalEvidence,Reg cleanupEvidence,FunctionEntry entry,List<Slot> arguments,boolean normal,Reg cleanupStatus,Label unknown){
        Receipt receipt=Objects.requireNonNull(enteredReceipts.get(b));
        if(!normal||!R8NativeStartupBank.entryArguments(entry)||R8NativeStartupBank.protectedCount(entry)==0)return R8NativePrivateFrameStorage.retireEmptyScope(b,context,receipt.root(),terminalEvidence,cleanupEvidence,unknown);
        // A trusted startup entry with committed normal return custody alone may end
        // its issued scoped authority. Ordinary private-call receipts cannot authorize it.
        constant(b,cleanupStatus,0,unknown);equal(b,terminalEvidence,receipt.ticket().id(),unknown);
        var handle=directory(b,receipt.root(),unknown);Reg gate=handle.gate();Label bad=b.label("startup-authority-retirement-unresolved"),ready=b.label("startup-authority-retirement-admitted");
        acquire(b,gate);Reg row=R8NativePrivateReceipts.observationRowLocked(b,handle,receipt.ticket(),bad);
        constant(b,R8NativePrivateReceipts.observationWord(b,row,"source_kind"),R8NativePrivateReceipts.sourceCode(R8NativePrivateReceipts.SourceKind.ADMITTED_STARTUP_ENTRY),bad);
        equal(b,R8NativePrivateReceipts.currentPhaseLocked(b,handle,receipt.ticket(),bad),R8NativePrivateReceipts.phaseValue(b,Phase.RETURN_CUSTODY_COMMITTED),bad);
        Reg scope=R8NativePrivateReceipts.observationWord(b,row,"recipient_scope"),lifetime=R8NativePrivateReceipts.observationWord(b,row,"recipient_lifetime"),parent=R8NativePrivateReceipts.observationWord(b,row,"parent_scope"),parentLifetime=R8NativePrivateReceipts.observationWord(b,row,"parent_lifetime");
        var startup=new R8NativePrivateFrameStorage.StartupExit(entry,arguments,scope,lifetime,parent,parentLifetime);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
        return R8NativePrivateFrameStorage.retireEmptyScope(b,context,receipt.root(),terminalEvidence,cleanupEvidence,startup,unknown);
    }
    R8NativeCallBorrow.ArgumentReceipt returnReceipt(R8WordBuilder b,NativeContext context,Label unknown){
        Receipt receipt=Objects.requireNonNull(enteredReceipts.get(b));var handle=directory(b,receipt.root(),unknown);
        return (builder,directory,gate,started,observation,invalid)->{
            equal(builder,handle.root().directory(),directory,invalid);equal(builder,handle.gate(),gate,invalid);
            if(started)phaseLocked(builder,handle,context,receipt.ticket(),Phase.RETURN_PREPARED,Phase.RETURN_STARTED,Map.of("return_start",observation),invalid);
            else phaseLocked(builder,handle,context,receipt.ticket(),Phase.RETURN_STARTED,Phase.RETURN_CUSTODY_COMMITTED,Map.of("return_custody_committed",observation),invalid);
        };
    }
    void emptyReturn(R8WordBuilder b,NativeContext context,Label unknown){
        Receipt receipt=Objects.requireNonNull(enteredReceipts.get(b));var handle=directory(b,receipt.root(),unknown);Reg gate=handle.gate();Label bad=b.label("private-empty-result-invalid"),ready=b.label("private-empty-result-committed");acquire(b,gate);
        phaseLocked(b,handle,context,receipt.ticket(),Phase.RETURN_PREPARED,Phase.RETURN_STARTED,Map.of(),bad);
        phaseLocked(b,handle,context,receipt.ticket(),Phase.RETURN_STARTED,Phase.RETURN_CUSTODY_COMMITTED,Map.of(),bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    Reg resultPacketReady(R8WordBuilder b,NativeContext context,R8NativeValueFrame.FrameAccess frame,R8NativeHelperPlans.PacketChoice choice,Slot value,Reg origin,Label unknown){
        Receipt receipt=Objects.requireNonNull(enteredReceipts.get(b));var handle=directory(b,receipt.root(),unknown);Reg gate=handle.gate();Label bad=b.label("private-result-packet-invalid"),ready=b.label("private-result-packet-observed");acquire(b,gate);
        var rebound=R8NativeValueFrame.bindFrame(b,frame.shape(),frame.base(),frame.instance(),frame.frameSpace(),frame.bitmapSpace(),bad);equal(b,rebound.bitmap(),frame.bitmap(),bad);
        var header=R8NativeValueFrame.readPacketHeader(b,rebound,bad);equal(b,header.origin(),origin,bad);
        Slot observed=R8NativeValueFrame.loadPacketChoice(b,graph,rebound,header,choice,bad);R8NativeFunctionTransport.preservePacket(b,graph,value,observed,bad);
        PhaseEvidence proof=evidenceLocked(b,handle,context,receipt.ticket(),Phase.RETURN_CUSTODY_COMMITTED,Phase.RESULT_PACKET_READY,Map.of(),bad);
        R8NativePrivateReceipts.advanceLocked(b,handle,receipt.ticket(),Phase.RETURN_CUSTODY_COMMITTED,Phase.RESULT_PACKET_READY,proof.observation(),proof.fields(),receipts(),bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
        return proof.observation();
    }
    void beginPreparedFailure(R8WordBuilder b,NativeContext context,PreparedCall prepared,boolean unresolved,Label unknown){
        Reservation actual=reservation(b,prepared);if(actual==null)return;Receipt receipt=new Receipt(actual.root(),actual.receipt());
        if(unresolved)holdReceipt(b,receipt,context,unknown);
        else phase(b,receipt,context,Phase.DEPTH_RESERVED,Phase.UNENTERED_RELEASE_PENDING,Map.of(),unknown);
    }
    void preparedFailure(R8WordBuilder b,NativeContext context,PreparedCall prepared,Reg actualObservation,boolean unresolved,Label unknown){
        Reservation actual=reservation(b,prepared);if(actual==null||unresolved)return;Receipt receipt=new Receipt(actual.root(),actual.receipt());
        R8NativeFrameAdmission.settleUnentered(b,context,actual.root(),actual.ticket(),actualObservation,false,unknown);
        Reg status=b.literal(1);phase(b,receipt,context,Phase.UNENTERED_RELEASE_PENDING,Phase.BACKING_RELEASE_PENDING,Map.of("caller_reconciliation",actualObservation,"caller_terminal_status",status),unknown);
        releaseBacking(b,context,actual,Phase.CALLER_SETTLED,status,unknown);
    }
    void beginAdapterUnstarted(R8WordBuilder b,NativeContext context,Reservation actual,Label unknown){
        phase(b,new Receipt(actual.root(),actual.receipt()),context,Phase.DEPTH_RESERVED,Phase.UNENTERED_RELEASE_PENDING,Map.of(),unknown);
    }
    void settleAdapterUnstarted(R8WordBuilder b,NativeContext context,Reservation actual,Reg observation,Label unknown){
        Receipt receipt=new Receipt(actual.root(),actual.receipt());R8NativeFrameAdmission.settleUnentered(b,context,actual.root(),actual.ticket(),observation,false,unknown);
        Reg status=b.literal(3);phase(b,receipt,context,Phase.UNENTERED_RELEASE_PENDING,Phase.BACKING_RELEASE_PENDING,Map.of("caller_reconciliation",observation,"caller_terminal_status",status),unknown);
        releaseBacking(b,context,actual,Phase.UNENTERED_REFUSED,status,unknown);
    }
    void holdAdapter(R8WordBuilder b,NativeContext context,Reservation actual,Label unknown){
        holdReceipt(b,new Receipt(actual.root(),actual.receipt()),context,unknown);
    }
    void claimReturned(R8WordBuilder b,NativeContext context,PreparedCall prepared,Reg status,int physicalStatus,Label unknown){
        claimReturned(b,context,Objects.requireNonNull(reservation(b,prepared)),status,physicalStatus,unknown);
    }
    void claimReturned(R8WordBuilder b,NativeContext context,Reservation actual,Reg status,int physicalStatus,Label unknown){
        Receipt receipt=new Receipt(actual.root(),actual.receipt());Phase from=physicalStatus==3?Phase.INVOCATION_START_INTENT:Phase.RETURN_READY;
        if(physicalStatus!=3)R8NativeFrameAdmission.callerRestored(b,context,actual.root(),actual.ticket(),unknown);
        var handle=directory(b,actual.root(),unknown);Reg gate=handle.gate();Label bad=b.label("protected-caller-claim-invalid"),ready=b.label("protected-caller-claim-ready");acquire(b,gate);
        Map<String,Reg> facts=physicalStatus==3?Map.of("terminal_status",status):Map.of();
        PhaseEvidence proof=evidenceLocked(b,handle,context,receipt.ticket(),from,Phase.CALLER_CLAIM_PENDING,facts,bad);
        Reg claim=Objects.requireNonNull(proof.fields().get("caller_claim"),"Actual caller claim evidence required");
        equal(b,claim,proof.observation(),bad);R8NativePrivateReceipts.claimLocked(b,handle,receipt.ticket(),from,status,claim,proof.fields(),receipts(),bad);
        phaseLocked(b,handle,context,receipt.ticket(),Phase.CALLER_CLAIM_PENDING,Phase.CALLER_RECONCILE_PENDING,Map.of(),bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    private void releaseBacking(R8WordBuilder b,NativeContext context,Reservation actual,Phase terminal,Reg wholeStatus,Label unknown){
        Receipt receipt=new Receipt(actual.root(),actual.receipt());ReceiptMaterial provider=receipts();
        for(var role:actual.backing()){
            var before=directory(b,actual.root(),unknown);R8NativePrivateReceipts.beforeRoleRelease(b,before,receipt.ticket(),role,unknown);
            Reg released=actual.productBacking()?R8NativePrivateFrameStorage.releaseSemanticRole(b,context,actual.root(),role,unknown):Objects.requireNonNull(provider.releaseRole(b,context,actual.root(),receipt.ticket(),role,unknown));nonzero(b,released,unknown);
            var after=directory(b,actual.root(),unknown);R8NativePrivateReceipts.roleReleased(b,after,receipt.ticket(),role.role(),released,provider,unknown);
        }
        phase(b,receipt,context,Phase.BACKING_RELEASE_PENDING,terminal,Map.of("caller_terminal_status",wholeStatus),unknown);
    }
    void settleReturned(R8WordBuilder b,NativeContext context,PreparedCall prepared,Reg observation,Label unknown){
        settleReturned(b,context,Objects.requireNonNull(reservation(b,prepared)),observation,unknown);
    }
    void settleReturned(R8WordBuilder b,NativeContext context,Reservation actual,Reg observation,Label unknown){
        Receipt receipt=new Receipt(actual.root(),actual.receipt());Reg status=b.literal(0);
        phase(b,receipt,context,Phase.CALLER_RECONCILE_PENDING,Phase.BACKING_RELEASE_PENDING,Map.of("caller_reconciliation",observation,"caller_terminal_status",status),unknown);
        releaseBacking(b,context,actual,Phase.CALLER_SETTLED,status,unknown);
    }
    /** A value-only packet has no owner/view/loan to adopt. Its decoded payload is already verified
     * by the product; the actual protected receipt provider still must observe the known reconciliation
     * and one-shot backing release. It cannot be replaced by a literal success or the native status. */
    void settlePlainReturn(R8WordBuilder b,NativeContext context,PreparedCall prepared,Label unknown){
        Reservation actual=Objects.requireNonNull(reservation(b,prepared));
        require(prepared.sharedReceipts()==null&&prepared.ownerReceipt()==null&&prepared.borrowReceipt()==null&&prepared.dynamicLoanReceipt()==null&&prepared.carrierReceipt()==null&&prepared.variadicPlan()==null,
                "Actual value-only call cannot omit owned or borrowed argument settlement");
        Receipt receipt=new Receipt(actual.root(),actual.receipt());var handle=directory(b,actual.root(),unknown);Reg status=b.literal(0),gate=handle.gate();
        Label bad=b.label("plain-return-reconciliation-invalid"),ready=b.label("plain-return-reconciled");acquire(b,gate);
        PhaseEvidence proof=evidenceLocked(b,handle,context,receipt.ticket(),Phase.CALLER_RECONCILE_PENDING,Phase.BACKING_RELEASE_PENDING,Map.of("caller_terminal_status",status),bad);
        Reg reconciliation=Objects.requireNonNull(proof.fields().get("caller_reconciliation"),"Actual value-only caller reconciliation observation unavailable");nonzero(b,reconciliation,bad);
        R8NativePrivateReceipts.advanceLocked(b,handle,receipt.ticket(),Phase.CALLER_RECONCILE_PENDING,Phase.BACKING_RELEASE_PENDING,proof.observation(),proof.fields(),receipts(),bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
        releaseBacking(b,context,actual,Phase.CALLER_SETTLED,status,unknown);
    }
    void verifyClaimedPacket(R8WordBuilder b,PreparedCall prepared,Reg origin,Label unknown){
        verifyClaimedPacket(b,Objects.requireNonNull(reservation(b,prepared)),origin,unknown);
    }
    void verifyClaimedPacket(R8WordBuilder b,Reservation actual,Reg origin,Label unknown){
        var handle=directory(b,actual.root(),unknown);R8NativePrivateReceipts.verifyClaimedPacket(b,handle,actual.receipt(),origin,unknown);
    }
    void beginFailedReturn(R8WordBuilder b,NativeContext context,PreparedCall prepared,Reg physicalStatus,int classification,Label unknown){
        beginFailedReturn(b,context,Objects.requireNonNull(reservation(b,prepared)),physicalStatus,classification,unknown);
    }
    void beginFailedReturn(R8WordBuilder b,NativeContext context,Reservation actual,Reg physicalStatus,int classification,Label unknown){
        if(classification==2)holdReceipt(b,new Receipt(actual.root(),actual.receipt()),context,unknown);
        else claimReturned(b,context,actual,physicalStatus,classification,unknown);
    }
    void failedReturn(R8WordBuilder b,NativeContext context,PreparedCall prepared,Reg observation,int classification,Label unknown){
        failedReturn(b,context,Objects.requireNonNull(reservation(b,prepared)),observation,classification,unknown);
    }
    void failedReturn(R8WordBuilder b,NativeContext context,Reservation actual,Reg observation,int classification,Label unknown){
        if(classification==2)return;Receipt receipt=new Receipt(actual.root(),actual.receipt());Reg status=b.literal(1);
        Phase from=Phase.CALLER_RECONCILE_PENDING;
        if(classification==3){
            phase(b,receipt,context,from,Phase.UNENTERED_RELEASE_PENDING,Map.of("caller_reconciliation",observation,"caller_terminal_status",status),unknown);
            R8NativeFrameAdmission.settleUnentered(b,context,actual.root(),actual.ticket(),observation,false,unknown);from=Phase.UNENTERED_RELEASE_PENDING;
        }
        phase(b,receipt,context,from,Phase.BACKING_RELEASE_PENDING,Map.of("caller_reconciliation",observation,"caller_terminal_status",status),unknown);
        releaseBacking(b,context,actual,Phase.CALLER_SETTLED,status,unknown);
    }
    /** Closure already derives from actual cleanup/escape/owner/loan retirement, never from the returned status alone. */
    void closeKnown(R8WordBuilder b,NativeContext context,FunctionEntry entry,Reg attempted,Reg retirementStatus,Reg observation,Reg cleanupObservation,int terminalStatus,Label unknown){
        if(terminalStatus==2)return;constant(b,attempted,1,unknown);constant(b,retirementStatus,0,unknown);nonzero(b,observation,unknown);nonzero(b,cleanupObservation,unknown);
        Receipt receipt=Objects.requireNonNull(enteredReceipts.get(b));
        var source=R8NativeActorLowering.cleanupIdentity(b,context,unknown);Reg occurrence=R8NativeActorLowering.privateFrameOccurrence(b,context,source.frameDepth(),unknown);
        constant(b,field(b,occurrence,"StepOccurrenceRecord","evidence_state"),R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","KNOWN"),unknown);
        equal(b,field(b,occurrence,"StepOccurrenceRecord","slot_id"),source.frameSlot(),unknown);equal(b,field(b,occurrence,"StepOccurrenceRecord","observed_admission_ordinal"),source.admissionOrdinal(),unknown);
        Reg calleeTerminal=field(b,occurrence,"StepOccurrenceRecord","observation_id"),origin=b.literal(0);nonzero(b,calleeTerminal,unknown);
        if(terminalStatus==0){
            var handle=directory(b,receipt.root(),unknown);Reg gate=handle.gate();Label bad=b.label("private-terminal-packet-origin-invalid"),ready=b.label("private-terminal-packet-origin-observed");acquire(b,gate);
            var actual=entryAuthority(entry).material(b);var region=actual.frames().result();var bitmap=actual.frames().resultBitmap();
            R8NativeFrameAdmission.verifyBackingLocked(b,receipt.root(),region,entry.result().totalBytes(),entry.result().alignment(),true,bad);
            if(bitmap!=null)R8NativeFrameAdmission.verifyBackingLocked(b,receipt.root(),bitmap,entry.result().initBitmapBytes(),1,true,bad);
            var packet=R8NativeValueFrame.bindFrame(b,entry.result(),region.address(),receipt.root().instance(),region.space(),bitmap==null?region.space():bitmap.space(),bad);
            if(bitmap!=null)equal(b,packet.bitmap(),bitmap.address(),bad);else constant(b,packet.bitmap(),0,bad);
            b.move(origin,R8NativeValueFrame.readPacketHeader(b,packet,bad).origin());release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
        }
        List<Phase> preceding=terminalStatus==0?List.of(Phase.RESULT_PACKET_READY):List.of(Phase.ENTERED,Phase.USER_ENTRY_READY,Phase.RETURN_PREPARED,Phase.RETURN_CUSTODY_COMMITTED,Phase.RESULT_PACKET_READY);
        phaseFrom(b,receipt,context,preceding,Phase.EXIT_PENDING,Map.of("terminal_status",b.literal(terminalStatus),"scope_retirement",observation,"cleanup_terminal",cleanupObservation,"callee_terminal",calleeTerminal,"terminal_origin",origin),unknown);
        entryAuthority(entry).leaveKnown(b,context,retirementStatus,observation,unknown);
        phase(b,receipt,context,Phase.EXIT_PENDING,Phase.RETURN_READY,Map.of(),unknown);
    }
    void holdEntered(R8WordBuilder b,NativeContext context,Label unknown){
        holdReceipt(b,Objects.requireNonNull(enteredReceipts.get(b)),context,unknown);
    }
    R8NativeHelperBody.Binding helperBinding(Compiled plan){var selected=producer.registeredHelper(plan);return producer.helperBinding(plan,endpoint.liveMask(),selected.body().frame().stackBound());}
    R8NativeValueFrame.Regions admitHelper(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Compiled plan,long site,Label refused){
        var selected=producer.registeredHelper(plan);return R8NativeFrameAdmission.helper(b,context,selected,(builder,received,actual,deny)->{
            Root root=R8NativeRuntimeRoot.lookup(builder,endpoint,rootAuthority,ids,received.context(),deny);HelperEntering admitted=R8NativePrivateFrameStorage.helperEntry(builder,received,root,actual.args(),actual.result(),deny);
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
        Root root=R8NativeRuntimeRoot.lookup(b,endpoint,rootAuthority,ids,caller.context(),refused);
        var current=R8NativeActorLowering.currentIdentity(b,caller,refused);
        Reg occurrence=R8NativeActorLowering.privateFrameOccurrence(b,caller,current.frameDepth(),refused),actualSite=field(b,occurrence,"StepOccurrenceRecord","semantic_site");
        constant(b,actualSite,site,refused);
        var physical=R8NativePrivateFrameStorage.reserveHelper(b,caller,root,plan.args(),plan.result(),immutablePlan,refused,refused);
        HelperCalling actual=new HelperCalling(physical.frames(),physical.reservation(),actualSite,current.frameSlot(),current.admissionOrdinal());
        NativeContext outgoing=new NativeContext(root.context(),immutablePlan,actual.frames().arguments().address(),actual.frames().result().address());
        EntryFrames frames=R8NativeFrameAdmission.initializeCallerFrames(b,outgoing,root,actual.frames(),plan.args(),plan.result(),refused);R8NativeValueFrame.storeFrame(b,graph,frames.arguments(),args,refused);
        return new HelperReservation(root,actual,frames,outgoing,physical.backing(),physical.completion());
    }
    Reg observeHelper(R8WordBuilder b,NativeContext caller,HelperReservation actual,Reg status,int classification,Label unknown){
        constant(b,status,classification,unknown);
        Reg source=classification==1?R8NativeActorLowering.helperTrapObservation(b,caller,unknown):b.literal(0);
        if(classification!=2){
            var current=classification==1?R8NativeActorLowering.cleanupIdentity(b,caller,unknown):R8NativeActorLowering.currentIdentity(b,caller,unknown);
            equal(b,current.frameSlot(),actual.actual().originalSlot(),unknown);equal(b,current.admissionOrdinal(),actual.actual().originalOrdinal(),unknown);
            if(classification==3)R8NativeValueFrame.requireEmpty(b,actual.frames().result(),unknown);
        }
        var completion=actual.completion();Reg gate=directoryLock(b,actual.root().directory());
        Label invalid=b.label("private-helper-terminal-observation-unresolved"),done=b.label("private-helper-terminal-observed");acquire(b,gate);
        Reg row=R8NativeOperationEvents.memoryRow(b,completion,invalid),observation=loadWord(b,row,0);
        nonzero(b,observation,invalid);equal(b,completion.site(),actual.actual().originalSite(),invalid);
        List<Reg> fields=List.of(actual.actual().reservation(),status,actual.actual().frames().arguments().allocation(),actual.actual().frames().result().allocation(),actual.context().plan(),source);
        if(classification==2){
            b.storeWord(row,72,b.literal(R8NativeOperationEvents.PRIVATE_HELPER_RETURN));
            for(int i=0;i<fields.size();i++)b.storeWord(row,R8NativeOperationEvents.MEMORY_PAYLOAD+8L*i,fields.get(i));
            R8NativeOperationEvents.unknownMemory(b,completion,invalid);
        }else R8NativeOperationEvents.publishMemory(b,completion,row,R8NativeOperationEvents.PRIVATE_HELPER_RETURN,fields,invalid);
        release(b,gate);b.jump(done);b.mark(invalid);release(b,gate);b.jump(unknown);b.mark(done);return observation;
    }
    void releaseHelper(R8WordBuilder b,NativeContext caller,R8LegalIR.Operation operation,Compiled plan,HelperReservation actual,Reg observation,Label unknown){
        nonzero(b,observation,unknown);
        var event=actual.completion();Reg gate=directoryLock(b,actual.root().directory());Label bad=b.label("private-helper-release-unresolved"),ready=b.label("private-helper-release-claim");acquire(b,gate);
        equal(b,event.cursor(),event.count(),bad);Reg row=checkedAdd(b,event.first(),checkedMultiply(b,checkedSubtract(b,event.count(),b.literal(1),bad),R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES,bad),bad);
        equal(b,loadWord(b,row,0),observation,bad);constant(b,loadWord(b,row,72),R8NativeOperationEvents.PRIVATE_HELPER_RETURN,bad);constant(b,loadWord(b,row,80),R8NativeOperationEvents.KNOWN,bad);
        equal(b,loadWord(b,row,R8NativeOperationEvents.MEMORY_PAYLOAD),actual.actual().reservation(),bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
        for(var role:actual.backing())R8NativePrivateFrameStorage.releaseSemanticRole(b,caller,actual.root(),role,unknown);
    }
}
