package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8LogicalValue.Value;
import aic.R8LogicalValue.Protected;
import aic.R8LogicalValue.ProtectedIdentity;
import aic.R8MemoryState.Scope;
import aic.R8ManagedMeter.Actor;
import aic.R8ManagedMeter.Step;
import aic.R8TypedCore.*;
import aic.R8SymbolCodec.RecordValue;
import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** D09 private reference call frames. The interpreter advances frames explicitly. */
final class R8CallRuntime implements R8LogicalValue.IdentityAuthority {
    private static final BigInteger ZERO=BigInteger.ZERO;
    enum Cause { NORMAL_RETURN,RETURN_ERROR,TYPED_UNWIND,TRAP_EXIT,BLOCKED,UNKNOWN }
    enum FrameState { ADMITTED,ACTIVE,EXIT_PENDING,CLOSED,UNKNOWN }
    record Imported(Graph graph,Function function,String moduleVersion,ContentRef binding) {}
    record BoundArgument(String parameterId,Type type,R8MemoryOwnership.BoundaryInput input) {}
    record PreparedArguments(List<BoundArgument> bindings,ContentRef actualEvidence) {PreparedArguments{bindings=List.copyOf(bindings);}}
    record BorrowSettlement(R8MemoryOwnership.CallParcel parcel,boolean originalLeaseRemainsLive,ContentRef evidence,Value actualReturned){BorrowSettlement(R8MemoryOwnership.CallParcel parcel,boolean originalLeaseRemainsLive,ContentRef evidence){this(parcel,originalLeaseRemainsLive,evidence,null);}}
    record ActorReturn(List<Value> received,ContentRef actualTransition){ActorReturn{received=List.copyOf(received);}}
    record PrivateHandoff(List<Value> received,ContentRef actualTransition){PrivateHandoff{received=List.copyOf(received);}}
    interface Authority {
        ContentRef localExecutable(Graph graph,Function function,String signatureHash);
        Imported resolveAicImport(Graph caller,Decl actualImport,Signature declaredSignature);
        ContentRef current(Graph graph,Function function,String moduleVersion,ContentRef actualBinding);
        R8MemoryOwnership ownership(Graph graph);
        R8LogicalLayout.Layouts layouts(Graph graph);
        ContentRef admitRoot(Actor actor,Target target,Scope scope,List<Value> values,FrameGeometry geometry);
        ContentRef admitActorRoot(Target target,Scope scope,Scope joinRecipient,Scope resultEscrow,ContentRef escrowRegistration,List<R8MemoryOwnership.CallParcel> arguments,ContentRef actualSchedulerStart);
        ContentRef planActorReturn(Step step,Frame frame,Scope recipient,R8MemoryOwnership.BoundaryInput value);
        ActorReturn transferActorReturn(Step step,Frame frame,Scope recipient,R8MemoryOwnership.BoundaryInput value,ContentRef actualPlan);
        ActorReturn transferActorParcelReturn(Step step,Frame frame,Scope escrow,R8MemoryOwnership.CallParcel parcel,ContentRef actualExit);
        PreparedArguments prepareArguments(Step step,Frame caller,Target target,Scope destination,List<R8MemoryOwnership.BoundaryInput> exactRawArguments);
        ContentRef admitCall(Step step,Frame caller,Target target,Scope destination,PreparedArguments args,FrameGeometry geometry);
        PrivateHandoff transferPrivateArguments(Step step,Frame caller,Target target,Scope destination,PreparedArguments args,ContentRef admission,ContentRef actualStart);
        ContentRef planPrivateReturn(Step step,Frame frame,Scope destination,R8MemoryOwnership.BoundaryInput value);
        PrivateHandoff transferPrivateReturn(Step step,Frame frame,Scope destination,R8MemoryOwnership.BoundaryInput value,ContentRef actualPlan);
        PrivateHandoff transferPrivateParcel(Step step,Frame frame,Scope destination,R8MemoryOwnership.CallParcel parcel,ContentRef actualExit);
        ContentRef planCleanupArgument(Step step,Frame caller,Target target,Scope destination,R8MemoryOwnership.CleanupReservation reservation,Value resource,R8MemoryOwnership.BoundaryMode mode,ContentRef admission);
        PrivateHandoff transferCleanupArgument(Step step,Frame caller,Target target,Scope destination,R8MemoryOwnership.CleanupReservation reservation,Value resource,R8MemoryOwnership.BoundaryMode mode,ContentRef plan,ContentRef actualStart);
        ContentRef settleFrameStartPreparation(Step step,Frame caller,Scope destination,ContentRef preparation,ContentRef latestActual,boolean mayHaveStarted);
        ContentRef returnLifetime(Step step,Frame frame,Value result,RecordValue resultPolicy);
        ContentRef exitScopes(Step step,Frame frame,List<String> cleanupPolicies,Cause cause);
        List<BorrowSettlement> settleBorrows(Step actualExit,Frame frame,List<R8MemoryOwnership.CallParcel> loans,Exit exit);
        ContentRef retireFrame(Step actualExit,Frame frame,Exit exit);
        ContentRef rootResult(Step actualExit,Frame frame,Value value);
        ContentRef unknownFrame(Frame frame,ContentRef actualObservation);
    }
    static final class Target {
        private final R8CallRuntime owner;private final Graph graph;private final Function function;private final String signatureHash,moduleVersion;private final ContentRef binding;
        private Target(R8CallRuntime owner,Graph graph,Function function,String signatureHash,String moduleVersion,ContentRef binding){this.owner=owner;this.graph=graph;this.function=function;this.signatureHash=signatureHash;this.moduleVersion=moduleVersion;this.binding=binding;}
        Graph graph(){return graph;}Function function(){return function;}Signature signature(){return function.signature();}String signatureHash(){return signatureHash;}String moduleVersion(){return moduleVersion;}ContentRef binding(){return binding;}
    }
    record LogicalSlot(String id,Type type,BigInteger offset,BigInteger size,BigInteger alignment){}
    record FrameGeometry(List<LogicalSlot> slots,long logicalBytes,long accountedBytes){FrameGeometry{slots=List.copyOf(slots);}}
    private record Argument(String id,Type type,Value value,R8MemoryOwnership.CallParcel parcel){}
    static final class Frame {
        private final R8CallRuntime owner;private final Frame parent;private final Target target;private final Scope scope;private final Step callStep;private final FrameGeometry geometry;
        private final R8MemoryOwnership ownership;private final Map<String,Argument> args;private final Set<String> bound=new LinkedHashSet<>();
        private final List<R8MemoryOwnership.CallParcel> loans;private final R8ManagedMeter.Charge charge;private final ContentRef admission,start;
        private FrameState state=FrameState.ADMITTED;private Scope actorRecipient;private EdgePacket incoming;private String activeHandler;private final Set<R8MemoryOwnership.Slot> activePacketSlots=new LinkedHashSet<>();
        private Frame(R8CallRuntime owner,Frame parent,Target target,Scope scope,Step callStep,FrameGeometry geometry,R8MemoryOwnership ownership,Map<String,Argument> args,List<R8MemoryOwnership.CallParcel> loans,R8ManagedMeter.Charge charge,ContentRef admission,ContentRef start){
            this.owner=owner;this.parent=parent;this.target=target;this.scope=scope;this.callStep=callStep;this.geometry=geometry;this.ownership=ownership;this.args=Map.copyOf(args);this.loans=List.copyOf(loans);this.charge=charge;this.admission=admission;this.start=start;
        }
        Frame parent(){return parent;}Target target(){return target;}Function function(){return target.function();}Graph graph(){return target.graph();}Scope scope(){return scope;}FrameState state(){return state;}Step callStep(){return callStep;}
        R8MemoryOwnership ownership(){return ownership;}FrameGeometry geometry(){return geometry;}ContentRef start(){return start;}
    }
    static final class Exit {
        private final Frame frame;private final Step step;private final Cause cause;private final Value value;private final R8MemoryOwnership.Slot source;private final ContentRef evidence;private R8MemoryOwnership.CallParcel carried;
        private Exit(Frame frame,Step step,Cause cause,Value value,R8MemoryOwnership.Slot source,ContentRef evidence){this.frame=frame;this.step=step;this.cause=cause;this.value=value;this.source=source;this.evidence=evidence;}
        Cause cause(){return cause;}Value value(){return value;}ContentRef evidence(){return evidence;}Frame frame(){return frame;}Step step(){return step;}
    }
    static final class Completion {
        private final Frame frame;private final Exit exit;private final R8MemoryOwnership.CallParcel parcel;private final ContentRef closure;
        private boolean consumed;
        private Completion(Frame frame,Exit exit,R8MemoryOwnership.CallParcel parcel,ContentRef closure){this.frame=frame;this.exit=exit;this.parcel=parcel;this.closure=closure;}
        Cause cause(){return exit.cause();}Value value(){return parcel==null?exit.value():parcel.value();}ContentRef closure(){return closure;}Frame frame(){return frame;}R8MemoryOwnership.CallParcel parcel(){return parcel;}Step terminalStep(){return exit.step;}
    }
    static final class EdgePacket {
        private final Frame frame;private final Edge edge;private final Value payload;private final R8MemoryOwnership.CallParcel parcel;private final Cause cause;private final String handler;private final ContentRef evidence;
        private boolean used;
        private EdgePacket(Frame frame,Edge edge,Value payload,R8MemoryOwnership.CallParcel parcel,Cause cause,String handler,ContentRef evidence){this.frame=frame;this.edge=edge;this.payload=payload;this.parcel=parcel;this.cause=cause;this.handler=handler;this.evidence=evidence;}
        Edge edge(){return edge;}Value payload(){return payload;}Cause cause(){return cause;}ContentRef evidence(){return evidence;}
    }
    private final R8EvidenceStore store;private final R8ManagedMeter meter;private final R8MemoryState memory;private final Authority authority;private final R8SymbolJson.Checkpoint checkpoint;private final String prefix;
    private final Map<R8ManagedMeter.WorkerKey,ArrayDeque<Frame>> stacks=new LinkedHashMap<>();
    private record FunctionEntry(Target target,Type type,ProtectedIdentity identity){}
    private final Map<Long,FunctionEntry> functions=new LinkedHashMap<>();private long ordinal=1,frames=1;
    R8CallRuntime(R8EvidenceStore store,R8ManagedMeter meter,R8MemoryState memory,Authority authority,R8SymbolJson.Checkpoint checkpoint,String prefix){this.store=Objects.requireNonNull(store);this.meter=Objects.requireNonNull(meter);this.memory=Objects.requireNonNull(memory);this.authority=Objects.requireNonNull(authority);this.checkpoint=Objects.requireNonNull(checkpoint);this.prefix=Objects.requireNonNull(prefix);}
    private static AicException fault(String message){return new AicException("E_ABI",message);}
    private static AicException blocked(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private ContentRef proof(ContentRef ref){if(ref==null||!ref.present())throw blocked("Actual call/frame authority proof unavailable");store.verifyPresent(ref);return ref;}
    private synchronized ContentRef retain(String kind,Map<String,Object> body){checkpoint.check();long n=ordinal++;if(n<=0)throw new AicException("E_LIMIT","Call observation sequence exhausted");return proof(store.putBytes(prefix+"-call-"+n,"application/json",Json.canonicalBytes(Json.obj("schema","AIC.R8.ReferenceCallObservation/1","identity",store.identity().wire(),"kind",kind,"observation",body),1_048_576)));}
    private String signatureHash(Signature signature){return R8ForeignBinding.signatureHash(signature,store::checkpointGuarded);}
    private void own(Target target){if(target==null||target.owner!=this||target.function!=target.graph.functions().get(target.function.id()))throw fault("Actual registered AIC target required");proof(target.binding);proof(authority.current(target.graph,target.function,target.moduleVersion,target.binding));}
    synchronized Target direct(Graph caller,String id,Signature expected){
        checkpoint.check();Function local=caller.functions().get(id);Graph graph=caller;Function selected=local;ContentRef binding;String version;
        if(local!=null){String hash=signatureHash(local.signature());binding=proof(authority.localExecutable(caller,local,hash));version=binding.sha256();}
        else{Decl declaration=caller.imports().get(id);if(declaration==null||declaration.signature()==null||!"FUNCTION".equals(R8TypedCore.text(declaration.syntax(),"kind")))throw fault("Direct call requires local function or actual adopted AIC module import");
            Decl dependency=caller.dependencies().get(R8TypedCore.text(declaration.syntax(),"dependency_id"));if(dependency==null||!R8TypedCore.text(R8TypedCore.record(dependency.syntax().field("identity")),"kind").equals("AIC_MODULE"))throw fault("Foreign/native dependency cannot enter private call");
            Imported imported=authority.resolveAicImport(caller,declaration,expected);if(imported==null||imported.function()==null||imported.graph()==null||imported.graph().functions().get(imported.function().id())!=imported.function()||imported.moduleVersion()==null||imported.moduleVersion().isBlank())throw blocked("Actual adopted AIC import body/version unavailable");
            graph=imported.graph();selected=imported.function();binding=proof(imported.binding());version=imported.moduleVersion();
        }
        if(!graph.target().equals(caller.target())||expected==null||!signatureHash(expected).equals(signatureHash(selected.signature())))throw fault("Resolved target profile/signature differs from actual call declaration");
        Target target=new Target(this,graph,selected,signatureHash(expected),version,binding);own(target);return target;
    }
    synchronized Protected functionAddress(Step step,Frame frame,Target target,Type type){
        active(frame,step);own(target);if(type.kind()!=TypeKind.FUNCTION_REF||!type.field("signature").equals(target.signature().id())||!type.field("abi").equals(target.signature().abi()))throw fault("Exact function_ref signature/ABI differs");
        R8MemoryState.ProtectedIssue issue=memory.reserveProtectedIdentity(step,frame.scope,type,false);boolean registered=false;
        try{ContentRef observation=retain("FUNCTION_ADDRESS",Json.obj("frame",frame.scope.identity(),"descriptor_id",Long.toString(issue.id()),"target_module",target.graph.moduleId(),"target_function",target.function.id(),"signature_hash",target.signatureHash,"binding_ref",target.binding.wire()));
            ProtectedIdentity identity=new ProtectedIdentity(store.identity().runId(),BigInteger.valueOf(issue.id()),"function-"+issue.id(),BigInteger.ONE,null,null,Long.toString(step.actor.actorId()),null,null,observation);
            functions.put(issue.id(),new FunctionEntry(target,type,identity));registered=true;return memory.publishProtectedIdentity(issue,identity,this,observation);
        }catch(RuntimeException failure){if(registered)functions.remove(issue.id());try{memory.unknownProtectedIssue(issue,"function_address_publication_unresolved");}catch(RuntimeException ignored){}throw failure;}
    }
    @Override public synchronized void verifyCurrent(Type type,ProtectedIdentity identity){
        FunctionEntry item=functions.get(identity.descriptorId().longValueExact());if(item==null||!item.type().equals(type)||!item.identity().equals(identity))throw fault("Stale or foreign function reference");own(item.target());
    }
    synchronized Target indirect(Protected actual,Signature expected){verifyCurrent(actual.type(),actual.identity());FunctionEntry item=functions.get(actual.identity().descriptorId().longValueExact());if(!signatureHash(expected).equals(item.target.signatureHash))throw fault("Indirect callee signature differs");return item.target;}
    private FrameGeometry geometry(Target target){
        R8LogicalLayout.Layouts layouts=authority.layouts(target.graph);if(layouts==null||layouts.graph()!=target.graph)throw blocked("Actual private logical frame layout unavailable");
        List<LogicalSlot> slots=new ArrayList<>();BigInteger offset=ZERO,alignment=BigInteger.ONE;
        Map<String,Type> fields=new LinkedHashMap<>();for(ParamSpec p:target.signature().parameters())fields.put("arg/"+p.id(),p.type());
        for(ValueDef def:target.function.values().values())fields.put("ssa/"+def.id(),def.type());if(target.signature().resultType()!=null)fields.put("return",target.signature().resultType());
        RecordValue variadic=R8TypedCore.record(target.signature().syntax().field("variadic_policy"));if(!R8TypedCore.text(variadic,"kind").equals("FIXED")){
            RecordValue pack=R8TypedCore.record(variadic.field("callee_binding"));if(!R8TypedCore.text(pack,"kind").equals("IMPORT_ONLY"))fields.put("arg/"+R8TypedCore.text(pack,"pack_param_id"),target.graph.type(R8TypedCore.text(pack,"pack_type")));}
        for(var part:fields.entrySet()){checkpoint.check();Type type=part.getValue();var l=layouts.get(type.id());if(l.storage()==R8LogicalLayout.Storage.UNSIZED)throw fault("Unsized value frame slot");alignment=alignment.max(l.alignment());offset=R8LogicalLayout.alignUp(offset,l.alignment());slots.add(new LogicalSlot(part.getKey(),type,offset,l.size(),l.alignment()));offset=offset.add(l.size());if(!R8LogicalValue.isU64(offset))throw new AicException("E_LIMIT","Private frame extent overflow");}
        BigInteger logical=R8LogicalLayout.alignUp(offset,alignment);Map<String,Long> geometry=new LinkedHashMap<>();for(Map<String,Object> row:R8Product.current().linesAsset("DP08_FinalNativeSidecarLayout.jsonl"))geometry.put(Json.text(row.get("id")),Long.parseLong(String.valueOf(row.get("stride_bytes"))));
        long cell=Math.addExact(geometry.get("TypedCellRecord"),Math.addExact(geometry.get("OwnerScopeRecord"),geometry.get("IdentityRecord")));
        long overhead=Math.addExact(geometry.get("OwnerScopeRecord"),Math.multiplyExact(cell,slots.size()));
        try{return new FrameGeometry(slots,logical.longValueExact(),Math.addExact(logical.longValueExact(),overhead));}catch(ArithmeticException failure){throw new AicException("E_LIMIT","Actual private frame exceeds finite managed extent");}
    }
    private Scope freshScope(Actor actor,Target target){long id=frames++;if(id<=0)throw new AicException("E_LIMIT","Frame lifetime exhausted");return new Scope(actor,R8MemoryState.ScopeKind.FUNCTION_FRAME,target.graph.moduleId()+"/"+target.function.id()+"/frame-"+id,id);}
    private ArrayDeque<Frame> stack(Actor actor){return stacks.computeIfAbsent(actor.worker(),ignored->new ArrayDeque<>());}
    private void active(Frame frame,Step step){
        if(frame==null||frame.owner!=this||step==null||!frame.scope.actor().equals(step.actor)||stack(step.actor).peek()!=frame||frame.state!=FrameState.ACTIVE||!frame.graph().moduleId().equals(step.site.module())||!frame.function().id().equals(step.site.function())||step.observation()!=R8ManagedMeter.Observation.ADMITTED)throw fault("Actual current private frame/semantic occurrence required");checkpoint.check();
    }
    private Map<String,Type> parameterTypes(Target target){Map<String,Type> expected=new LinkedHashMap<>();for(ParamSpec param:target.signature().parameters())expected.put(param.id(),param.type());RecordValue v=R8TypedCore.record(target.signature().syntax().field("variadic_policy"));if(!R8TypedCore.text(v,"kind").equals("FIXED")){RecordValue pack=R8TypedCore.record(v.field("callee_binding"));if(R8TypedCore.text(pack,"kind").equals("IMPORT_ONLY"))throw fault("Private body cannot use import-only variadic declaration");expected.put(R8TypedCore.text(pack,"pack_param_id"),target.graph.type(R8TypedCore.text(pack,"pack_type")));}return expected;}
    private R8ManagedMeter.Demand frameDemand(Actor actor,FrameGeometry geometry){return new R8ManagedMeter.Demand(Map.of(meter.runKey(R8ManagedMeter.Metric.NATIVE_HEAP),geometry.accountedBytes()),Map.of(actor.worker(),1L),List.of(),List.of());}
    private R8ManagedMeter.Charge observeFrame(R8ManagedMeter.Reservation held,Actor actor,FrameGeometry geometry,ContentRef started){R8ManagedMeter.Charge charge=meter.observeCommitted(held,Map.of(meter.runKey(R8ManagedMeter.Metric.NATIVE_HEAP),geometry.accountedBytes()),Map.of(actor.worker(),1L),started.artifactId());meter.finishKnownUnused(held,started.artifactId());return charge;}
    private ContentRef startRecord(Frame parent,Target target,Scope scope,FrameGeometry geometry,ContentRef admitted,ContentRef argumentEvidence){return retain("FRAME_STARTED",Json.obj("frame",scope.identity(),"parent",parent==null?"NONE":parent.scope.identity(),"module",target.graph.moduleId(),"function",target.function.id(),"signature_hash",target.signatureHash,"logical_bytes",Long.toString(geometry.logicalBytes()),"accounted_bytes",Long.toString(geometry.accountedBytes()),"admission_ref",admitted.wire(),"argument_ref",argumentEvidence.wire()));}
    synchronized FrameGeometry actorGeometry(Target target){own(target);return geometry(target);}
    /** Protected child start consumes the actual previously reserved worker/frame capacity. */
    synchronized Frame beginActorRoot(Target target,Scope child,Scope joinRecipient,Scope resultEscrow,ContentRef escrowRegistration,List<R8MemoryOwnership.CallParcel> parcels,
                                      R8ManagedMeter.Reservation held,ContentRef schedulerStart){
        own(target);proof(schedulerStart);if(child.actor().equals(joinRecipient.actor()))throw fault("Actor root requires distinct actual logical actor");
        proof(escrowRegistration);if(!resultEscrow.actor().equals(child.actor())||resultEscrow.equals(child)||resultEscrow.kind()!=R8MemoryState.ScopeKind.HEAP_OWNER)throw fault("Actor root requires its independently registered result escrow");
        Map<String,Type> expected=parameterTypes(target);if(expected.size()!=parcels.size())throw fault("Actor root parameter population differs");FrameGeometry geometry=geometry(target);R8MemoryOwnership ownership=authority.ownership(target.graph);if(ownership==null)throw blocked("Actual actor root ownership table unavailable");
        Map<String,Argument> args=new LinkedHashMap<>();List<R8MemoryOwnership.CallParcel> loans=new ArrayList<>();int index=0;for(var entry:expected.entrySet()){var parcel=parcels.get(index++);if(!child.equals(parcel.recipient())||!entry.getValue().equals(parcel.value().type()))throw fault("Actual child argument recipient/TypeId differs");args.put(entry.getKey(),new Argument(entry.getKey(),entry.getValue(),parcel.value(),parcel));if(parcel.mode()==R8MemoryOwnership.BoundaryMode.LOAN)loans.add(parcel);}
        ContentRef admitted=proof(authority.admitActorRoot(target,child,joinRecipient,resultEscrow,escrowRegistration,parcels,schedulerStart));ContentRef started=startRecord(null,target,child,geometry,admitted,schedulerStart);R8ManagedMeter.Charge charge=observeFrame(held,child.actor(),geometry,started);
        Frame frame=new Frame(this,null,target,child,null,geometry,ownership,args,loans,charge,admitted,started);frame.actorRecipient=resultEscrow;stack(child.actor()).push(frame);frame.state=FrameState.ACTIVE;return frame;
    }
    synchronized Frame beginRoot(Actor actor,Target target,List<Value> values){
        own(target);if(!stack(actor).isEmpty())throw fault("Root frame already exists");Map<String,Type> types=parameterTypes(target);if(types.size()!=values.size())throw fault("Root parameter count differs");
        Map<String,Argument> args=new LinkedHashMap<>();int i=0;for(var entry:types.entrySet()){Value value=values.get(i++);if(!entry.getValue().equals(value.type()))throw fault("Root exact parameter type differs");args.put(entry.getKey(),new Argument(entry.getKey(),entry.getValue(),value,null));}
        Scope scope=freshScope(actor,target);FrameGeometry geometry=geometry(target);R8MemoryOwnership ownership=authority.ownership(target.graph);if(ownership==null)throw blocked("Actual frame ownership table unavailable");
        ContentRef admitted=proof(authority.admitRoot(actor,target,scope,values,geometry));R8ManagedMeter.Site site=new R8ManagedMeter.Site(target.graph.moduleId(),target.function.id(),target.function.entry(),"entry",null);
        R8ManagedMeter.Reservation held=meter.reserveEntryFrame(actor,site,geometry.accountedBytes());
        try{ContentRef started=startRecord(null,target,scope,geometry,admitted,admitted);R8ManagedMeter.Charge charge=observeFrame(held,actor,geometry,started);Frame frame=new Frame(this,null,target,scope,null,geometry,ownership,args,List.of(),charge,admitted,started);stack(actor).push(frame);frame.state=FrameState.ACTIVE;return frame;}
        catch(RuntimeException|OutOfMemoryError failure){try{meter.holdUnknown(held,"root-frame-start-unresolved");}catch(RuntimeException ignored){}throw failure;}
    }
    synchronized Frame beginCall(Step step,Frame caller,Target target,List<R8MemoryOwnership.BoundaryInput> raw){
        return beginCall(step,caller,target,raw,false);
    }
    synchronized Frame beginInitializer(Step step,Frame caller,R8SyncRuntime.OnceTicket ticket){
        active(caller,step);if(ticket==null)throw fault("Actual once initializer ticket required");Target target=ticket.target();proof(ticket.start());own(target);var call=caller.function().nodes().get(step.site.node());
        if(call==null||!(call.opId().equals("once.run")||call.opId().equals("service.call")&&R8TypedCore.text(R8TypedCore.record(call.operands().get(0)),"id").equals("once.run")))throw fault("Actual once.run service occurrence required");
        if(target.signature().resultType()!=null||!target.signature().parameters().isEmpty()||!R8TypedCore.text(R8TypedCore.record(target.signature().syntax().field("variadic_policy")),"kind").equals("FIXED"))throw fault("Exact FIXED void initializer required");
        ticket.claim(step.actor);Frame frame=beginCall(step,caller,target,List.of(),true);ticket.bind(frame);return frame;
    }
    private Frame beginCall(Step step,Frame caller,Target target,List<R8MemoryOwnership.BoundaryInput> raw,boolean initializer){
        active(caller,step);own(target);var call=caller.function().nodes().get(step.site.node());if(call==null||!initializer&&!Set.of("call.direct","call.indirect","invoke","cleanup.execute").contains(call.opId()))throw fault("Actual private call opcode required");
        if(!caller.function().effects().containsAll(target.signature().effects()))throw fault("Callee declared effects exceed actual caller scope");
        List<ParamSpec> fixed=target.signature().parameters();if(raw.size()<fixed.size())throw fault("Missing fixed call arguments");
        for(int i=0;i<fixed.size();i++){ParamSpec param=fixed.get(i);var input=raw.get(i);if(!input.actual().type().equals(param.type())||input.mode()!=mode(param.passMode()))throw fault("Exact fixed argument type/pass mode differs");}
        RecordValue variadic=R8TypedCore.record(target.signature().syntax().field("variadic_policy"));String varKind=R8TypedCore.text(variadic,"kind");int extras=raw.size()-fixed.size();
        if(varKind.equals("FIXED")&&extras!=0)throw fault("FIXED signature has surplus operands");if(!varKind.equals("FIXED")){
            var max=R8TypedCore.option(variadic.field("max_extra_args"));if(max!=null&&R8CoreTypes.unsigned(max,64).compareTo(BigInteger.valueOf(extras))<0)throw fault("Variadic count exceeds declared bound");Set<String> allowed=R8TypedCore.set(variadic,"extra_types");for(int i=fixed.size();i<raw.size();i++)if(!allowed.contains(raw.get(i).actual().type().id()))throw fault("Variadic exact type outside declaration");}
        Scope scope=freshScope(step.actor,target);FrameGeometry geometry=geometry(target);Map<String,Type> expected=parameterTypes(target);R8MemoryOwnership ownership=authority.ownership(target.graph);if(ownership==null)throw blocked("Actual callee ownership table unavailable");
        R8ManagedMeter.Reservation held=meter.reserve(step,frameDemand(step.actor,geometry));boolean startedState=false;R8ManagedMeter.Charge charged=null;
        ContentRef preparation=null,latest=target.binding();
        try{
            PreparedArguments prepared=authority.prepareArguments(step,caller,target,scope,raw);if(prepared==null)throw blocked("Actual prepared argument/lease/variadic binding unavailable");preparation=proof(prepared.actualEvidence);latest=preparation;if(prepared.bindings().size()!=expected.size())throw fault("Actual prepared argument population differs");
            int i=0;for(var entry:expected.entrySet()){BoundArgument bind=prepared.bindings().get(i);if(!entry.getKey().equals(bind.parameterId)||!entry.getValue().equals(bind.type)||!bind.input.actual().type().equals(bind.type))throw fault("Actual prepared ordered argument type or id differs");if(i<fixed.size()&&(bind.input.mode()!=raw.get(i).mode()||bind.input.source()!=raw.get(i).source()||bind.input.actual()!=raw.get(i).actual()))throw fault("Prepared fixed argument changed actual value/source/mode");i++;}
            List<R8MemoryOwnership.BoundaryInput> inputs=prepared.bindings().stream().map(BoundArgument::input).toList();R8MemoryOwnership.BoundaryBatch transfer=caller.ownership.prepareBoundary(step,caller.scope,scope,inputs);
            ContentRef admitted=proof(authority.admitCall(step,caller,target,scope,prepared,geometry));latest=admitted;ContentRef started=startRecord(caller,target,scope,geometry,admitted,prepared.actualEvidence);latest=started;startedState=true;charged=observeFrame(held,step.actor,geometry,started);
            PrivateHandoff actual=Objects.requireNonNull(authority.transferPrivateArguments(step,caller,target,scope,prepared,admitted,started),"Actual private argument handoff required");
            latest=proof(actual.actualTransition());List<R8MemoryOwnership.CallParcel> parcels=caller.ownership.startPrivateBoundary(transfer,actual.received(),latest);Map<String,Argument> args=new LinkedHashMap<>();List<R8MemoryOwnership.CallParcel> loans=new ArrayList<>();i=0;
            for(BoundArgument item:prepared.bindings()){var parcel=parcels.get(i++);args.put(item.parameterId,new Argument(item.parameterId,item.type,parcel.value(),parcel));if(parcel.mode()==R8MemoryOwnership.BoundaryMode.LOAN)loans.add(parcel);}
            Frame frame=new Frame(this,caller,target,scope,step,geometry,ownership,args,loans,charged,admitted,started);stack(step.actor).push(frame);frame.state=FrameState.ACTIVE;return frame;
        }catch(RuntimeException|OutOfMemoryError failure){
            settleFailedFrameStart(step,caller,scope,preparation,latest,startedState,held,charged,failure);
            throw failure;
        }
    }
    private void settleFailedFrameStart(Step step,Frame caller,Scope destination,ContentRef preparation,ContentRef latest,boolean mayHaveStarted,R8ManagedMeter.Reservation held,R8ManagedMeter.Charge charged,Throwable failure){
        boolean preparationSettled=false;
        if(!mayHaveStarted){
            try{
                ContentRef refused=retain("FRAME_NOT_STARTED",Json.obj("frame",destination.identity(),"source",step.site.node(),"latest_actual",latest.wire()));
                latest=proof(authority.settleFrameStartPreparation(step,caller,destination,preparation,refused,false));preparationSettled=true;
                meter.finishKnownUnused(held,latest.artifactId());return;
            }catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
        }
        if(!preparationSettled)try{latest=proof(authority.settleFrameStartPreparation(step,caller,destination,preparation,latest,true));}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
        if(charged!=null)try{meter.holdReleaseUnknown(charged,latest.artifactId());}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
        try{meter.holdUnknown(held,latest.artifactId());}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
    }
    @FunctionalInterface interface CleanupStart {void started(ContentRef evidence);}
    synchronized Frame beginCleanup(Step step,Frame caller,Target target,R8MemoryOwnership.CleanupReservation reservation,
                                    Value resource,R8MemoryOwnership.BoundaryMode pass,ContentRef actualAdmission,CleanupStart onStart){
        if(caller==null||caller.owner!=this||stack(step.actor).peek()!=caller||(caller.state!=FrameState.ACTIVE&&caller.state!=FrameState.EXIT_PENDING)||!caller.scope.actor().equals(step.actor)||step.observation()!=R8ManagedMeter.Observation.ADMITTED)throw fault("Actual executing cleanup frame/step required");
        own(target);proof(actualAdmission);if(target.signature().parameters().size()!=1||!target.signature().parameters().get(0).type().equals(resource.type())||mode(target.signature().parameters().get(0).passMode())!=pass)throw fault("Exact cleanup signature/argument transfer differs");
        ParamSpec param=target.signature().parameters().get(0);if(!parameterTypes(target).keySet().equals(Set.of(param.id())))throw fault("Cleanup cannot have unbound variadic pack");
        Scope scope=freshScope(step.actor,target);FrameGeometry geometry=geometry(target);R8MemoryOwnership ownership=authority.ownership(target.graph);if(ownership==null)throw blocked("Actual cleanup ownership table unavailable");
        R8ManagedMeter.Reservation held=meter.reserve(step,frameDemand(step.actor,geometry));R8ManagedMeter.Charge charged=null;boolean started=false;
        ContentRef plan=null,latest=actualAdmission;
        try{
            caller.ownership.preflightReservedCleanup(step,reservation,scope,pass,resource);
            plan=proof(authority.planCleanupArgument(step,caller,target,scope,reservation,resource,pass,actualAdmission));latest=plan;
            ContentRef observed=startRecord(caller,target,scope,geometry,actualAdmission,plan);latest=observed;started=true;charged=observeFrame(held,step.actor,geometry,observed);onStart.started(observed);
            PrivateHandoff actual=Objects.requireNonNull(authority.transferCleanupArgument(step,caller,target,scope,reservation,resource,pass,plan,observed),"Actual reserved cleanup argument handoff required");
            if(actual.received().size()!=1)throw fault("Exact cleanup argument successor required");
            latest=proof(actual.actualTransition());var parcel=caller.ownership.startReservedCleanup(step,reservation,scope,pass,actual.received().get(0),latest);
            Frame frame=new Frame(this,caller,target,scope,step,geometry,ownership,Map.of(param.id(),new Argument(param.id(),param.type(),parcel.value(),parcel)),pass==R8MemoryOwnership.BoundaryMode.LOAN?List.of(parcel):List.of(),charged,actualAdmission,observed);stack(step.actor).push(frame);frame.state=FrameState.ACTIVE;return frame;
        }catch(RuntimeException|OutOfMemoryError failure){settleFailedFrameStart(step,caller,scope,plan,latest,started,held,charged,failure);throw failure;}
    }
    private static R8MemoryOwnership.BoundaryMode mode(String pass){return switch(pass){case "COPY"->R8MemoryOwnership.BoundaryMode.COPY;case "MOVE"->R8MemoryOwnership.BoundaryMode.MOVE;case "BORROW","SHARE_SYNC"->R8MemoryOwnership.BoundaryMode.LOAN;default->throw fault("Exact pass mode required");};}
    synchronized R8MemoryOwnership.Slot parameter(Step step,Frame frame,String parameterId,String resultId){
        active(frame,step);Node node=frame.function().nodes().get(step.site.node());if(node==null||!node.opId().equals("param.bind")||!node.id().equals(resultId)||!R8TypedCore.text(node.attributes(),"parameter_id").equals(parameterId))throw fault("Actual exact param.bind site required");
        Argument arg=frame.args.get(parameterId);if(arg==null||frame.bound.contains(parameterId)||!arg.type.equals(node.resultType()))throw fault("Parameter absent, already bound or wrong TypeId");
        R8MemoryOwnership.Slot value=arg.parcel==null?frame.ownership.introduce(step,frame.scope,resultId,arg.value):frame.ownership.bindParcel(step,frame.scope,resultId,arg.parcel);frame.bound.add(parameterId);return value;
    }
    synchronized Exit returnValue(Step step,Frame frame,R8MemoryOwnership.Slot source){
        active(frame,step);Node node=frame.function().nodes().get(step.site.node());if(node==null||!Set.of("ret","error.return").contains(node.opId()))throw fault("Actual return terminator required");
        Value value=source==null?null:frame.ownership.inspect(step,source,List.of());Cause cause=Cause.NORMAL_RETURN;Signature signature=frame.target.signature();
        RecordValue unwind=R8TypedCore.record(signature.syntax().field("unwind_policy"));RecordValue retError=R8TypedCore.record(unwind.field("return_error"));
        if(node.opId().equals("error.return")){
            if(value==null||!R8TypedCore.text(retError,"kind").equals("TYPED_RESULT_VARIANT")||!value.type().id().equals(R8TypedCore.text(retError,"payload_type")))throw fault("Exact declared typed return error required");
            BigInteger tag=new BigInteger(R8TypedCore.text(retError,"error_tag"));value=R8LogicalValue.variant(frame.graph(),signature.resultType(),tag,value);cause=Cause.RETURN_ERROR;
        }else if((value==null)!=(signature.resultType()==null)||value!=null&&!value.type().equals(signature.resultType()))throw fault("Return exact result TypeId/void differs");
        if(value instanceof R8LogicalValue.Variant variant&&R8TypedCore.text(retError,"kind").equals("TYPED_RESULT_VARIANT")&&variant.tag().equals(new BigInteger(R8TypedCore.text(retError,"error_tag"))))cause=Cause.RETURN_ERROR;
        RecordValue policy=R8TypedCore.record(R8TypedCore.record(frame.function().syntax().field("attributes")).field("result_policy"));String kind=R8TypedCore.text(policy,"kind");
        if(value==null&&!kind.equals("VOID")||value!=null&&kind.equals("VOID")||kind.equals("COPY")&&value!=null&&!value.type().copyable())throw fault("Declared result lifetime/ownership policy differs");
        ContentRef lifetime=proof(authority.returnLifetime(step,frame,value,policy));return exit(frame,step,cause,value,source,lifetime);
    }
    synchronized Exit observedFailure(Step step,Frame frame,Cause cause,ContentRef actualObservation){
        active(frame,step);if(cause!=Cause.TRAP_EXIT&&cause!=Cause.BLOCKED&&cause!=Cause.UNKNOWN)throw fault("Actual failure cause required");return exit(frame,step,cause,null,null,proof(actualObservation));
    }
    private Exit exit(Frame frame,Step step,Cause cause,Value value,R8MemoryOwnership.Slot source,ContentRef previous){
        ContentRef observed=retain("FRAME_EXIT_PENDING",Json.obj("frame",frame.scope.identity(),"cause",cause.name(),"source_node",step.site.node(),"type_id",value==null?"VOID":value.type().id(),"actual_ref",previous.wire()));frame.state=FrameState.EXIT_PENDING;return new Exit(frame,step,cause,value,source,observed);
    }
    private static Value actualResultValue(Frame frame,Value declared,Value received){
        if(declared.type().equals(received.type()))return received;
        if(declared instanceof R8LogicalValue.Variant variant&&variant.payload()!=null&&variant.payload().type().equals(received.type()))return R8LogicalValue.variant(frame.graph(),variant.type(),variant.tag(),received);
        throw fault("Actual returned value cannot be reconstructed in the declared result carrier");
    }
    synchronized Completion finish(Exit exit,ContentRef actualCleanupClosure){
        Frame frame=exit.frame;Step step=exit.step;if(frame.owner!=this||frame.state!=FrameState.EXIT_PENDING||stack(frame.scope.actor()).peek()!=frame)throw fault("Frame exit is absent or already settled");proof(actualCleanupClosure);
        if(exit.cause==Cause.UNKNOWN){ContentRef observed=proof(authority.unknownFrame(frame,exit.evidence));meter.holdReleaseUnknown(frame.charge,observed.artifactId());frame.state=FrameState.UNKNOWN;return new Completion(frame,exit,null,observed);}
        ContentRef latestActual=actualCleanupClosure;
        try{List<BorrowSettlement> settlements=authority.settleBorrows(step,frame,frame.loans,exit);Set<R8MemoryOwnership.CallParcel> settled=new LinkedHashSet<>();R8MemoryOwnership.CallParcel parcel=null;
        for(BorrowSettlement actual:settlements){if(!frame.loans.contains(actual.parcel())||!settled.add(actual.parcel()))throw fault("Call lease settlement population differs");latestActual=proof(actual.evidence());
            if(exit.value!=null&&actual.parcel().boundSlot()!=null&&actual.parcel().boundSlot()==exit.source){
                RecordValue policy=R8TypedCore.record(R8TypedCore.record(frame.function().syntax().field("attributes")).field("result_policy"));if(!Set.of("RETURN_BORROW","RETURN_SYNC_REFERENCE").contains(R8TypedCore.text(policy,"kind")))throw fault("Returning a call loan requires its exact declared lifetime policy");
                Scope recipient=frame.actorRecipient!=null?frame.actorRecipient:frame.parent==null?frame.scope:frame.parent.scope;parcel=frame.ownership.returnLoan(step,actual.parcel(),recipient,actual.actualReturned(),proof(actual.evidence()),actual.originalLeaseRemainsLive());
                Value returned=actualResultValue(frame,exit.value,parcel.value());if(parcel.value()!=returned)parcel=parcel.producer().reshapeParcel(parcel,returned,actual.evidence());
            }else frame.ownership.closeBorrowedParcel(actual.parcel(),proof(actual.evidence()),actual.originalLeaseRemainsLive());}
        if(settled.size()!=frame.loans.size())throw blocked("Actual call loan settlement incomplete");
        if(exit.value!=null&&parcel==null){
            if(frame.parent!=null&&exit.carried!=null){
                PrivateHandoff actual=Objects.requireNonNull(authority.transferPrivateParcel(step,frame,frame.parent.scope,exit.carried,exit.evidence),"Actual typed private exception handoff required");
                if(actual.received().size()!=1)throw fault("Exact private exception parcel successor required");
                latestActual=proof(actual.actualTransition());parcel=exit.carried.producer().forwardPrivateParcel(step,exit.carried,frame.parent.scope,actual.received().get(0),latestActual);}
            else if(exit.carried!=null&&frame.actorRecipient!=null){ActorReturn actual=Objects.requireNonNull(authority.transferActorParcelReturn(step,frame,frame.actorRecipient,exit.carried,exit.evidence));if(actual.received().size()!=1)throw fault("Exact actor return parcel successor required");latestActual=proof(actual.actualTransition());parcel=exit.carried.producer().forwardEscrowParcel(step,exit.carried,frame.actorRecipient,actual.received().get(0),latestActual);}
            else if(exit.carried!=null){ContentRef exported=proof(authority.rootResult(step,frame,exit.value));latestActual=exported;exit.carried.producer().settleExternalParcel(exit.carried,exported);}
            else {R8MemoryOwnership.Slot source=exit.source;Value underlying=source==null?exit.value:frame.ownership.inspect(step,source,List.of());
            Scope recipient=frame.actorRecipient!=null?frame.actorRecipient:frame.parent==null?frame.scope:frame.parent.scope;R8MemoryOwnership.BoundaryMode mode=underlying.type().copyable()?R8MemoryOwnership.BoundaryMode.COPY:R8MemoryOwnership.BoundaryMode.MOVE;
            if(frame.parent==null&&frame.actorRecipient==null)latestActual=proof(authority.rootResult(step,frame,exit.value));
            R8MemoryOwnership.BoundaryInput input=new R8MemoryOwnership.BoundaryInput(source,underlying,mode);
            if(frame.actorRecipient!=null){ContentRef actualPlan=proof(authority.planActorReturn(step,frame,recipient,input));latestActual=actualPlan;var prepared=frame.ownership.prepareEscrowBoundary(step,frame.scope,recipient,List.of(input),actualPlan);ActorReturn actual=Objects.requireNonNull(authority.transferActorReturn(step,frame,recipient,input,actualPlan),"Actual actor escrow return handoff required");latestActual=proof(actual.actualTransition());parcel=frame.ownership.startEscrowBoundary(prepared,actual.received(),latestActual).get(0);Value returned=actualResultValue(frame,exit.value,parcel.value());if(parcel.value()!=returned)parcel=frame.ownership.reshapeParcel(parcel,returned,actual.actualTransition());}
            else if(frame.parent!=null){
                var prepared=frame.ownership.prepareBoundary(step,frame.scope,recipient,List.of(input));ContentRef actualPlan=proof(authority.planPrivateReturn(step,frame,recipient,input));latestActual=actualPlan;
                PrivateHandoff actual=Objects.requireNonNull(authority.transferPrivateReturn(step,frame,recipient,input,actualPlan),"Actual private return handoff required");
                latestActual=proof(actual.actualTransition());parcel=frame.ownership.startPrivateBoundary(prepared,actual.received(),latestActual).get(0);Value returned=actualResultValue(frame,exit.value,parcel.value());if(parcel.value()!=returned)parcel=parcel.producer().reshapeParcel(parcel,returned,actual.actualTransition());}
            else {var prepared=frame.ownership.prepareBoundary(step,frame.scope,recipient,List.of(input));ContentRef transfer=retain("RETURN_TRANSFER",Json.obj("frame",frame.scope.identity(),"target_frame",recipient.identity(),"cause",exit.cause.name(),"exit_ref",exit.evidence.wire(),"cleanup_ref",actualCleanupClosure.wire()));latestActual=transfer;parcel=frame.ownership.startBoundary(prepared,transfer).get(0);if(underlying!=exit.value)parcel=frame.ownership.reshapeParcel(parcel,exit.value,transfer);}}
        }
        ContentRef retired=proof(authority.retireFrame(step,frame,exit));latestActual=retired;frame.ownership.retireScope(step,frame.scope);ContentRef closure=retain("FRAME_CLOSED",Json.obj("frame",frame.scope.identity(),"cause",exit.cause.name(),"exit_ref",exit.evidence.wire(),"cleanup_ref",actualCleanupClosure.wire(),"retirement_ref",retired.wire()));meter.releaseConfirmed(frame.charge,closure.artifactId());stack(frame.scope.actor()).pop();frame.state=FrameState.CLOSED;return new Completion(frame,exit,parcel,closure);}
        catch(RuntimeException failure){
            try{latestActual=proof(authority.unknownFrame(frame,latestActual));}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
            frame.state=FrameState.UNKNOWN;
            try{meter.holdReleaseUnknown(frame.charge,latestActual.artifactId());}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
            throw failure;
        }
    }
    synchronized R8MemoryOwnership.Slot acceptCallResult(Step step,Frame caller,Completion completed,String resultId){
        active(caller,step);if(completed==null||completed.consumed||completed.frame.parent!=caller||completed.frame.callStep!=step||completed.frame.state!=FrameState.CLOSED)throw fault("Actual direct/indirect call completion differs");
        if(completed.cause()!=Cause.NORMAL_RETURN&&completed.cause()!=Cause.RETURN_ERROR)throw fault("Non-normal call outcome requires actual unwind/failure propagation");
        if(completed.value()==null){if(resultId!=null)throw fault("Void completion has no SSA result");completed.consumed=true;return null;}
        R8MemoryOwnership.Slot result=caller.ownership.bindParcel(step,caller.scope,resultId,completed.parcel);completed.consumed=true;return result;
    }
    synchronized Exit propagateCallFailure(Step step,Frame caller,Completion completed){
        active(caller,step);if(completed==null||completed.consumed||completed.frame.parent!=caller||completed.frame.callStep!=step)throw fault("Actual escaping call completion required");
        Node node=caller.function().nodes().get(step.site.node());if(node==null||!Set.of("call.direct","call.indirect").contains(node.opId()))throw fault("Direct call failure propagation site differs");
        if(completed.cause()==Cause.NORMAL_RETURN||completed.cause()==Cause.RETURN_ERROR)throw fault("Ordinary result cannot propagate as exceptional failure");
        Cause cause=completed.cause();Value value=completed.value();if(cause==Cause.TYPED_UNWIND){RecordValue unwind=R8TypedCore.record(caller.target.signature().syntax().field("unwind_policy"));if(value==null||!R8TypedCore.set(unwind,"escaping_exception_types").contains(value.type().id()))throw fault("Undeclared escaping exception from private call");}
        Exit result=exit(caller,step,cause,value,null,completed.closure);result.carried=completed.parcel;completed.consumed=true;return result;
    }
    synchronized R8MemoryOwnership.Slot bindCleanupResult(Step step,Frame caller,Completion completed,Value actual,String resultId,ContentRef observation){
        active(caller,step);proof(observation);if(completed==null||completed.consumed||completed.frame.parent!=caller||completed.frame.callStep!=step||completed.frame.state!=FrameState.CLOSED)throw fault("Actual completed cleanup frame required");
        R8MemoryOwnership.Slot result;if(completed.parcel!=null){var wrapped=completed.parcel.producer().reshapeParcel(completed.parcel,actual,observation);result=caller.ownership.bindParcel(step,caller.scope,resultId,wrapped);}else result=caller.ownership.introduce(step,caller.scope,resultId,actual);
        completed.consumed=true;return result;
    }
    synchronized void acceptAutomaticCleanup(Frame caller,Completion completed,Value actual,ContentRef observation){
        proof(observation);if(completed==null||completed.consumed||completed.frame.parent!=caller||completed.frame.state!=FrameState.CLOSED&&completed.frame.state!=FrameState.UNKNOWN)throw fault("Exact automatic cleanup completion required");
        if(completed.parcel!=null){var wrapped=completed.parcel.producer().reshapeParcel(completed.parcel,actual,observation);wrapped.producer().settleExternalParcel(wrapped,observation);}
        completed.consumed=true;
    }
    private Edge edge(Frame frame,String id,PayloadKind kind,Value payload){Edge e=frame.function().edges().get(id);if(e==null||e.payloadKind()!=kind||(payload==null)!=(e.payloadType()==null)||payload!=null&&!payload.type().equals(e.payloadType()))throw fault("Actual selected EdgeId/payload differs from validated CFG");return e;}
    synchronized EdgePacket invokeResult(Step step,Frame caller,Completion completed){
        active(caller,step);if(completed==null||completed.consumed||completed.frame.parent!=caller||completed.frame.callStep!=step||completed.frame.state!=FrameState.CLOSED)throw fault("Actual invoke completion differs");Node node=caller.function().nodes().get(step.site.node());if(node==null||!node.opId().equals("invoke"))throw fault("Actual invoke terminator required");
        RecordValue attrs=node.attributes(),unwind=R8TypedCore.record(completed.frame.target.signature().syntax().field("unwind_policy"));RecordValue returns=R8TypedCore.record(unwind.field("return_error")),delivery=R8TypedCore.record(unwind.field("invoke_error_payload"));
        Value payload=completed.value();R8MemoryOwnership.CallParcel parcel=completed.parcel;boolean error=false;PayloadKind payloadKind=payload==null?PayloadKind.NONE:PayloadKind.NORMAL;String cause=null;
        if(completed.cause()==Cause.TYPED_UNWIND){error=true;cause="TYPED_EXCEPTION";payloadKind=PayloadKind.EXCEPTION;}
        else if(completed.cause()==Cause.RETURN_ERROR&&R8TypedCore.text(returns,"kind").equals("TYPED_RESULT_VARIANT")&&R8TypedCore.text(returns,"invoke_delivery").equals("ERROR_EDGE")){
            if(!(payload instanceof R8LogicalValue.Variant variant)||variant.payload()==null)throw fault("Actual ReturnError variant payload unavailable");payload=variant.payload();error=true;cause="RETURN_ERROR";payloadKind=PayloadKind.RETURN_ERROR;
        }else if(completed.cause()!=Cause.NORMAL_RETURN&&completed.cause()!=Cause.RETURN_ERROR)throw fault("Trap/unknown/blocked call cannot choose an invoke edge");
        if(error){String kind=R8TypedCore.text(delivery,"kind");if(kind.equals("TAGGED_OUTCOME")){
                Type carrier=caller.graph().type(R8TypedCore.text(delivery,"carrier_variant_type"));RecordValue selected=null;for(RecordValue candidate:R8TypedCore.records(delivery,"cases"))if(R8TypedCore.text(candidate,"cause").equals(cause)&&R8TypedCore.text(candidate,"payload_type").equals(payload.type().id())){if(selected!=null)throw fault("Ambiguous typed invoke error case");selected=candidate;}
                if(selected==null)throw fault("Declared invoke error carrier has no exact actual case");payload=R8LogicalValue.variant(caller.graph(),carrier,new BigInteger(R8TypedCore.text(selected,"tag")),payload);payloadKind=PayloadKind.ERROR_OUTCOME;
            }else if(kind.equals("NONE")||!kind.equals(cause))throw fault("Actual error cause not admitted by invoke delivery policy");
        }
        String id=R8TypedCore.text(attrs,error?"error_edge":"success_edge");Edge edge=edge(caller,id,payloadKind,payload);if(!edge.sourceBlock().equals(node.blockId()))throw fault("Invoke edge source differs");
        ContentRef actual=retain("INVOKE_EDGE",Json.obj("frame",caller.scope.identity(),"edge_id",id,"cause",completed.cause().name(),"completion_ref",completed.closure.wire()));
        if(parcel!=null&&parcel.value()!=payload)parcel=parcel.producer().reshapeParcel(parcel,payload,actual);EdgePacket packet=new EdgePacket(caller,edge,payload,parcel,completed.cause(),null,actual);caller.incoming=packet;completed.consumed=true;return packet;
    }
    record ExceptionRoute(EdgePacket local,Exit escaping){ExceptionRoute{if((local==null)==(escaping==null))throw fault("Exact local edge or escaping outcome required");}}
    private static String parent(RecordValue scope){var p=R8TypedCore.option(scope.field("parent_scope_id"));return p==null?null:R8TypedCore.text(p);}
    synchronized ExceptionRoute raiseOrResume(Step step,Frame frame,R8MemoryOwnership.Slot source){
        active(frame,step);Node node=frame.function().nodes().get(step.site.node());if(node==null||!Set.of("exception.raise","resume").contains(node.opId()))throw fault("Actual raise/resume terminator required");
        Value payload=frame.ownership.inspect(step,source,List.of());RecordValue attrs=node.attributes(),fnAttrs=R8TypedCore.record(frame.function().syntax().field("attributes"));Map<String,RecordValue> scopes=R8TypedCore.index(fnAttrs,"handler_scopes","E_TYPE");String current;
        if(node.opId().equals("resume")){if(frame.activeHandler==null||!frame.activeHandler.equals(R8TypedCore.text(attrs,"unwind_scope"))||!frame.activePacketSlots.contains(source))throw fault("Resume requires exact currently active exception packet");current=parent(scopes.get(frame.activeHandler));}
        else{if(!payload.type().id().equals(R8TypedCore.text(attrs,"exception_type")))throw fault("Raised exact exception type differs");current=R8TypedCore.text(attrs,"handler_scope");if(!scopes.containsKey(current))current=null;else if(!R8TypedCore.set(scopes.get(current),"protected_block_ids").contains(node.blockId()))throw fault("Raise handler scope is not active");}
        String selected=null,handlerBlock=null;List<String> cleanup=new ArrayList<>();for(String id=current;id!=null;id=parent(scopes.get(id))){RecordValue scope=scopes.get(id);cleanup.add(R8TypedCore.text(scope,"cleanup_policy_id"));for(RecordValue h:R8TypedCore.records(scope,"handlers"))if(R8TypedCore.text(h,"exception_type").equals(payload.type().id())){selected=id;handlerBlock=R8TypedCore.text(h,"handler_block_id");break;}if(selected!=null)break;}
        var edgeRef=R8TypedCore.option(attrs.field("handler_edge"));if((selected==null)!=(edgeRef==null))throw fault("Exact handler edge presence differs from selected typed exception");ContentRef cleaned=proof(authority.exitScopes(step,frame,cleanup,Cause.TYPED_UNWIND));
        if(selected==null){RecordValue unwind=R8TypedCore.record(frame.target.signature().syntax().field("unwind_policy"));if(!R8TypedCore.set(unwind,"escaping_exception_types").contains(payload.type().id())){
                ContentRef trap=retain("UNCAUGHT_EXCEPTION",Json.obj("frame",frame.scope.identity(),"type_id",payload.type().id(),"cleanup_ref",cleaned.wire()));return new ExceptionRoute(null,exit(frame,step,Cause.TRAP_EXIT,null,null,trap));}
            return new ExceptionRoute(null,exit(frame,step,Cause.TYPED_UNWIND,payload,source,cleaned));}
        Edge actual=edge(frame,R8TypedCore.text(edgeRef),PayloadKind.EXCEPTION,payload);if(!actual.sourceBlock().equals(node.blockId())||!actual.targetBlock().equals(handlerBlock))throw fault("Selected local exceptional edge differs");
        R8MemoryOwnership.BoundaryMode mode=payload.type().copyable()?R8MemoryOwnership.BoundaryMode.COPY:R8MemoryOwnership.BoundaryMode.MOVE;var planned=frame.ownership.prepareBoundary(step,frame.scope,frame.scope,List.of(new R8MemoryOwnership.BoundaryInput(source,payload,mode)));
        ContentRef observed=retain("EXCEPTION_EDGE",Json.obj("frame",frame.scope.identity(),"edge_id",actual.id(),"handler_scope",selected,"cleanup_ref",cleaned.wire()));var parcel=frame.ownership.startBoundary(planned,observed).get(0);EdgePacket packet=new EdgePacket(frame,actual,payload,parcel,Cause.TYPED_UNWIND,selected,observed);frame.incoming=packet;frame.activeHandler=selected;frame.activePacketSlots.clear();return new ExceptionRoute(packet,null);
    }
    synchronized R8MemoryOwnership.Slot bindEdgePayload(Step step,Frame frame,EdgePacket packet,String resultId){
        active(frame,step);if(packet==null||packet.frame!=frame||packet!=frame.incoming||packet.payload==null||packet.used&&!packet.payload.type().copyable()||!packet.edge.targetBlock().equals(step.site.block()))throw fault("Actual unique selected edge payload required");
        Node node=frame.function().nodes().get(step.site.node());if(node==null||!node.id().equals(resultId)||!node.resultType().equals(packet.payload.type())||!node.phi()&&!node.opId().equals("exception.landing_pad"))throw fault("Actual Phi/landing-pad binding differs");
        if(!node.phi()&&(packet.edge.payloadKind()!=PayloadKind.EXCEPTION||frame.function().predecessors().get(node.blockId()).size()!=1||node.ordinal()!=0))throw fault("Landing pad requires sole actual exceptional predecessor");
        if(node.phi()){if(!packet.edge.id().equals(step.site.edge()))throw fault("Phi occurrence does not name actual selected EdgeId");RecordValue incoming=null;for(RecordValue candidate:R8TypedCore.records(node.syntax(),"incomings"))if(R8TypedCore.text(candidate,"edge_id").equals(packet.edge.id()))incoming=candidate;if(incoming==null||!R8TypedCore.text(R8TypedCore.record(incoming.field("value")),"kind").equals("EDGE_PAYLOAD"))throw fault("Phi does not consume actual selected edge payload");}
        R8MemoryOwnership.Slot slot=packet.used?frame.ownership.introduce(step,frame.scope,resultId,packet.payload):frame.ownership.bindParcel(step,frame.scope,resultId,packet.parcel);packet.used=true;if(packet.handler!=null){frame.activeHandler=packet.handler;frame.activePacketSlots.add(slot);}return slot;
    }
}
