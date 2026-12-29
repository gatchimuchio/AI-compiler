package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8ManagedMeter.Actor;
import aic.R8ManagedMeter.Step;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Decl;
import aic.R8TypedCore.DeclarationKind;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import aic.R8LogicalValue.Protected;
import aic.R8LogicalValue.ProtectedIdentity;
import aic.R8LogicalValue.Value;
import java.math.BigInteger;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import static aic.R8LogicalValue.*;

/** Protected reference-evaluator memory table. Native execution uses its separate generated sidecars. */
final class R8MemoryState implements IdentityAuthority,R8MemoryValues.DescriptorAuthority {
    enum ScopeKind { FUNCTION_FRAME,THREAD,MODULE,HEAP_OWNER,EXTERNAL_REGION }
    enum AllocationKind { STACK,STATIC,HEAP,TLS,EXTERN_REGION }
    enum AllocationState { LIVE,RELEASE_PENDING,RETIRED,UNKNOWN }
    enum ShareMode { EXCLUSIVE,ATOMIC_ONLY,MUTEX_PROTECTED }
    enum AccessMode { READ,WRITE,MOVE }
    enum LeaseAccess { READ,WRITE,SHARED_SYNC }
    enum CellState { VALID,MOVED,INVALIDATED,UNINITIALIZED,UNKNOWN }
    enum PathKind { FIELD,POSITION,MEMBER,VARIANT_TAG,INDEX }
    record Scope(Actor actor,ScopeKind kind,String identity,long lifetimeId){
        Scope {Objects.requireNonNull(actor);Objects.requireNonNull(kind);if(identity==null||identity.isBlank()||lifetimeId<=0)throw invalid("Exact active memory scope required");}
    }
    record Extent(BigInteger lower,BigInteger upper){
        Extent {if(!isU64(lower)||!isU64(upper)||lower.compareTo(upper)>0)throw invalid("Invalid half-open memory extent");}
        BigInteger length(){return upper.subtract(lower);}
        boolean encloses(Extent other){return lower.compareTo(other.lower)<=0&&upper.compareTo(other.upper)>=0;}
        boolean overlaps(Extent other){return lower.compareTo(other.upper)<0&&other.lower.compareTo(upper)<0&&length().signum()!=0&&other.length().signum()!=0;}
    }
    record PathStep(PathKind kind,String id,BigInteger number){
        PathStep {
            Objects.requireNonNull(kind);boolean named=Set.of(PathKind.FIELD,PathKind.POSITION,PathKind.MEMBER).contains(kind);
            if(named?(id==null||id.isBlank()||number!=null):(id!=null||number==null||kind==PathKind.INDEX&&!isU64(number)))throw invalid("Exact memory path step required");
        }
    }
    record LogicalView(long id,Type elementType,BigInteger count,BigInteger index,BigInteger stride){
        LogicalView{if(id<=0||elementType==null||!isU64(count)||!isU64(index)||!isU64(stride)||index.compareTo(count)>0)throw invalid("Exact logical view required");}
    }
    record ReferenceSnapshot(Type type,long descriptorId,long allocationId,long generation,BigInteger offset,Extent bounds,
                             String rights,Scope owner,long leaseId,long lifetimeId,LogicalView view,boolean live,
                             List<PathStep> path,ContentRef externalProof,boolean unknown,boolean internal){
        ReferenceSnapshot{path=List.copyOf(path);}
    }
    record CellValue(Type type,List<PathStep> path,BigInteger relativeOffset,BigInteger length,Value value){
        CellValue{Objects.requireNonNull(type);Objects.requireNonNull(value);path=List.copyOf(path);
            if(!type.equals(value.type())||!isU64(relativeOffset)||!isU64(length))throw invalid("Exact typed storage value required");}
    }
    record TypedCell(long cellId,long allocationId,long generation,Type type,List<PathStep> path,Extent extent,
                     CellState state,boolean initialized,Scope owner,Value value){
        TypedCell{path=List.copyOf(path);}
    }
    record ByteSlice(byte[] bytes,BitSet initialized){
        ByteSlice{bytes=bytes.clone();initialized=(BitSet)initialized.clone();if(initialized.length()>bytes.length)throw invalid("Initialization map exceeds byte extent");}
        @Override public byte[] bytes(){return bytes.clone();}
        @Override public BitSet initialized(){return (BitSet)initialized.clone();}
        static ByteSlice initialized(byte[] bytes){BitSet bits=new BitSet(bytes.length);bits.set(0,bytes.length);return new ByteSlice(bytes,bits);}
    }
    record AccessRequest(Object reference,BigInteger relativeOffset,BigInteger length,Type type,List<PathStep> path,
                         AccessMode mode,boolean requireInitialized){
        AccessRequest{Objects.requireNonNull(reference);Objects.requireNonNull(relativeOffset);Objects.requireNonNull(mode);path=List.copyOf(path);
            if(!isU64(length)||relativeOffset.bitLength()>64)throw invalid("Invalid typed memory extent");}
    }
    record AllocationSnapshot(long id,long generation,AllocationKind kind,AllocationState state,BigInteger size,
                              BigInteger alignment,Scope owner,String rights,ShareMode sharedMode,int pinCount,ContentRef externalProof){}
    record LeaseSnapshot(long id,long allocationId,long generation,Scope holder,Extent extent,LeaseAccess access,long parent,
                         boolean active,boolean unknown,int pins,String syncBinding){}
    /** Trusted actual runtime actor, path/cleanup, HB and external-region authority. */
    interface Authority {
        ContentRef scope(Step step,Scope scope);
        default ContentRef entryScope(R8ManagedMeter.Actor actor,R8ManagedMeter.Site site,Scope scope){
            throw unavailable("Actual trusted entry scope proof unavailable");
        }
        default ContentRef handoffScope(Step source,Scope recipient,ContentRef actualHandoffPlan){
            throw unavailable("Actual admitted recipient handoff scope proof unavailable");
        }
        default ContentRef supervisorScope(Scope recipient,R8ManagedMeter.Site origin,ContentRef terminalObservation,ContentRef actualHandoffPlan){
            throw unavailable("Actual registered supervisor custody scope proof unavailable");
        }
        ContentRef access(Step step,Scope scope,ReferenceSnapshot reference,Extent extent,AccessRequest request);
        ContentRef store(Step step,Scope scope,ReferenceSnapshot reference,Extent extent,List<CellValue> values);
        ContentRef retire(Step step,Scope scope,AllocationSnapshot allocation);
        ContentRef derive(Step step,Scope scope,ReferenceSnapshot source,Type target,Extent bounds,BigInteger offset);
        ContentRef borrow(Step step,Scope scope,ReferenceSnapshot source,Scope holder,LeaseAccess mode,String syncBinding);
        ContentRef release(Step step,Scope scope,LeaseSnapshot lease,List<ReferenceSnapshot> dependents);
        ContentRef ownerTransfer(Step step,Scope from,Scope to,ReferenceSnapshot source);
        /** Exact existing recipient scope/lifetime and lease admission for one actual contained reference path. */
        default R8ReferenceContainedCustody.Grant containedReferenceTransfer(Step step,R8ReferenceContainedCustody.Request request){
            throw unavailable("Actual contained reference recipient authority unavailable");
        }
        default R8ReferenceContainedCustody.Grant storageReferenceTransfer(Step step,R8ReferenceContainedCustody.Request request){
            throw unavailable("Actual registered storage reference recipient authority unavailable");
        }
        default R8ReferenceContainedCustody.RawGrant storageRawTransfer(Step step,R8ReferenceContainedCustody.RawRequest request){
            throw unavailable("Actual source and recipient unsafe-scope permission unavailable");
        }
        default R8ReferenceContainedCustody.ContainedRawGrant containedRawTransfer(Step step,R8ReferenceContainedCustody.ContainedRawRequest request){
            throw unavailable("Actual contained raw bits source and recipient unsafe-scope permission unavailable");
        }
        default R8ReferenceContainedCustody.BorrowGroupGrant ordinaryBorrowGroup(Step step,R8ReferenceContainedCustody.BorrowGroupRequest request){
            throw unavailable("Actual complete grouped borrower-control dependency and destination authority unavailable");
        }
        /** Actual registered-storage path and source/recipient scope of a typed move, copy or store. Linear stores additionally have the designated SSA admission. */
        default ContentRef storageCustody(Step step,Scope executing,ReferenceSnapshot storage,Extent selected,
                                          Scope from,Scope to,Value value,boolean moveFromStorage){
            throw unavailable("Actual registered storage custody authority unavailable");
        }
        ContentRef externalRegistration(Step step,Scope scope,Type referenceType,BigInteger size,BigInteger alignment,String rights,ContentRef actualRegionProof);
        ContentRef externalRetirement(Step step,Scope scope,AllocationSnapshot allocation,ContentRef actualRetirementProof);
        ContentRef externalPin(Scope scope,ReferenceSnapshot reference,ContentRef actualBoundaryAuthority);
        default ContentRef atomicAccess(Step step,Scope scope,ReferenceSnapshot reference,Extent extent,Type pointee,boolean write,ContentRef actualRouteProof){
            throw unavailable("Actual qualified atomic route, share scope and alignment proof unavailable");
        }
        default ContentRef tlsScope(Step step,Scope executing,Scope nativeThread,ContentRef actualTlsProof){
            throw unavailable("Actual native-thread TLS scope and generation proof unavailable");
        }
        /** Actual module-generation and declaration registration or selection for reference static storage. */
        default ContentRef staticScope(Step step,Scope executing,StaticBinding module,Decl declaration,String action,ContentRef actualProof){
            throw unavailable("Actual static module/declaration scope and initialization proof unavailable");
        }
        default ContentRef externalUnstarted(Step step,Scope scope,String action,ContentRef actualProof){
            throw unavailable("Actual independently verified external unused proof unavailable");
        }
    }
    private static final BigInteger ZERO=BigInteger.ZERO,ONE=BigInteger.ONE;
    private static final String STATE_SCHEMA="AIC.R8.ReferenceMemoryObservation/1";
    private final Graph graph;private final R8LogicalLayout.Layouts layouts;private final R8ManagedMeter meter;
    private final R8EvidenceStore store;private final Authority authority;private final R8SymbolJson.Checkpoint checkpoint;private final String prefix;
    private final Object lock=new Object();private final AtomicLong evidenceOrdinal=new AtomicLong();
    private long nextId=1;private boolean poisoned;
    private R8ConcurrencyLedger concurrency;
    void attachConcurrency(R8ConcurrencyLedger actual){
        synchronized(lock){open();Objects.requireNonNull(actual);if(concurrency==actual)return;
            if(concurrency!=null||!allocations.isEmpty())throw invalid("Actual concurrency ledger must be bound before memory creation");
            concurrency=actual;}
    }
    private static long meta(String id){return R8NativeSidecars.stride(id);}
    private static long bytes(BigInteger v){if(!isU64(v)||v.bitLength()>31)throw new AicException("E_LIMIT","Memory backing exceeds bounded Java representation");return v.longValueExact();}
    private static long add(long... amounts){long n=0;for(long amount:amounts)n=Math.addExact(n,amount);return n;}
    private static long bitmap(long n){return (n+7)/8;}
    private static long refMeta(boolean view){return add(meta("DescriptorHeader"),meta("ReferencePayload"),meta("SliceDescriptor"),meta("IdentityRecord"),view?meta("LogicalViewRecord"):0L);}
    private static long allocationMeta(){return add(meta("AllocationHeader"),meta("OwnerScopeRecord"),meta("InitMapRecord"),meta("SliceDescriptor")*3,meta("IdentityRecord"),meta("FreeIntervalRecord"));}
    private static long cellMeta(int pathSteps){return add(meta("TypedCellRecord"),meta("IdentityRecord"),meta("SliceDescriptor"),Math.multiplyExact(meta("PathStepRecord"),pathSteps));}
    private static long leaseMeta(boolean shared){return add(meta("LeaseRecord"),meta("OwnerScopeRecord"),meta("IdentityRecord"),shared?add(meta("SharedScopeRecord"),meta("SliceDescriptor")*3):0L);}
    private static Map<String,Object> scopeWire(Scope s){return Json.obj("actor_id",Long.toString(s.actor().actorId()),"scope_kind",s.kind().name(),"scope_identity",s.identity(),"lifetime_id",Long.toString(s.lifetimeId()));}
    private static Map<String,Object> extentWire(Extent e){return Json.obj("lower_bytes",e.lower().toString(),"upper_bytes",e.upper().toString());}
    private static Map<String,Object> idWire(long id,long generation){return Json.obj("allocation_id",Long.toString(id),"generation",Long.toString(generation));}
    private static Object option(Object value){return value==null?Json.obj("kind","NONE"):Json.obj("kind","SOME","value",value);}
    private static Map<String,Object> pathWire(PathStep p){return p.id()!=null?Json.obj("kind",p.kind().name(),"id",p.id()):Json.obj("kind",p.kind().name(),p.kind()==PathKind.INDEX?"index":"tag",p.number().toString());}
    private static Object viewWire(LogicalView v){return v==null?null:Json.obj("id",Long.toString(v.id()),"element_type",v.elementType().id(),"count",v.count().toString(),"index",v.index().toString(),"stride_bytes",v.stride().toString());}

    private static final class Allocation {
        final long id,generation;final AllocationKind kind;final BigInteger size,alignment;final ContentRef externalProof;
        Scope owner;String rights;AllocationState state=AllocationState.LIVE;ShareMode share=ShareMode.EXCLUSIVE;
        String syncBinding;byte[] backing;BitSet initialized;long epoch;int pins;
        Map<Long,TypedCell> cells=new LinkedHashMap<>();final Set<Long> leases=new LinkedHashSet<>();
        final Set<Transaction> transactions=new LinkedHashSet<>();final List<Pin> externalPins=new ArrayList<>();
        R8ManagedMeter.Charge backingCharge,metadataCharge;ContentRef allocationEvidence;
        Allocation(long id,AllocationKind kind,BigInteger size,BigInteger align,Scope owner,String rights,ContentRef externalProof,byte[] bytes,BitSet init){
            this.id=id;generation=1;this.kind=kind;this.size=size;alignment=align;this.owner=owner;this.rights=rights;this.externalProof=externalProof;backing=bytes;initialized=init;
        }
        AllocationSnapshot snapshot(){return new AllocationSnapshot(id,generation,kind,state,size,alignment,owner,rights,share,pins,externalProof);}
    }
    private static final class Descriptor {
        final long id;final Type type;final Allocation allocation;final BigInteger offset;final Extent bounds;String rights;
        final Scope holder;final long leaseId,lifetime;final LogicalView view;final List<PathStep> path;
        final BigInteger effectiveAlignment;final boolean internal;boolean live=true,unknown;
        ContentRef evidence;Protected value;R8ManagedMeter.Charge charge;
        Descriptor(long id,Type type,Allocation a,BigInteger offset,Extent bounds,String rights,Scope holder,long leaseId,LogicalView view,List<PathStep> path,BigInteger alignment,boolean internal){
            this.id=id;this.type=type;allocation=a;this.offset=offset;this.bounds=bounds;this.rights=rights;this.holder=holder;this.leaseId=leaseId;lifetime=holder.lifetimeId();
            this.view=view;this.path=List.copyOf(path);effectiveAlignment=alignment;this.internal=internal;
        }
        ReferenceSnapshot snapshot(){return new ReferenceSnapshot(type,id,allocation.id,allocation.generation,offset,bounds,rights,holder,leaseId,lifetime,view,live&&!unknown&&allocation.state==AllocationState.LIVE,path,allocation.externalProof,unknown||allocation.state==AllocationState.UNKNOWN,internal);}
    }
    private static final class LeaseRecord {
        final long id;final Allocation allocation;Scope holder;final Extent bounds;final LeaseAccess access;final long parent;final String syncBinding;
        boolean active=true,unknown;int pins;R8ManagedMeter.Charge charge;
        LeaseRecord(long id,Allocation a,Scope holder,Extent bounds,LeaseAccess access,long parent,String syncBinding){
            this.id=id;allocation=a;this.holder=holder;this.bounds=bounds;this.access=access;this.parent=parent;this.syncBinding=syncBinding;
        }
        LeaseSnapshot snapshot(){return new LeaseSnapshot(id,allocation.id,allocation.generation,holder,bounds,access,parent,active,unknown,pins,syncBinding);}
    }
    static final class Pin {
        private final R8MemoryState owner;private final long id;private final Descriptor descriptor;private final Scope holder;private final ContentRef proof;
        private boolean live=true;
        private Pin(R8MemoryState owner,long id,Descriptor descriptor,Scope holder,ContentRef proof){this.owner=owner;this.id=id;this.descriptor=descriptor;this.holder=holder;this.proof=proof;}
        long id(){return id;}ReferenceSnapshot reference(){return descriptor.snapshot();}ContentRef proof(){return proof;}boolean live(){return live;}
    }
    static final class BackingHandle {
        private final R8MemoryState owner;private final Descriptor descriptor;
        private BackingHandle(R8MemoryState owner,Descriptor descriptor){this.owner=owner;this.descriptor=descriptor;}
        Type elementType(){return descriptor.type;}long allocationId(){return descriptor.allocation.id;}
        BigInteger size(){return descriptor.allocation.size;}
    }
    record StaticBinding(String moduleId,long generation,Scope owner,ContentRef binding){
        StaticBinding{if(moduleId==null||moduleId.isBlank()||generation<=0||owner==null||owner.kind()!=ScopeKind.MODULE)throw invalid("Exact actual static module generation required");Objects.requireNonNull(binding);}
    }
    private record StaticKey(String module,long generation,String global){}
    private record RegisteredStatic(StaticBinding binding,Decl declaration,BackingHandle backing,ContentRef initialization,ContentRef registration){}
    private final Map<StaticKey,RegisteredStatic> staticRegistrations=new LinkedHashMap<>();
    private final Set<StaticKey> staticPending=new LinkedHashSet<>();
    private record ImmutableDescriptor(long id,Value value,ContentRef evidence,R8ManagedMeter.Charge charge){}
    private record DynamicEntry(Protected descriptor,BackingHandle backing,R8ManagedMeter.Charge charge){}
    private final Map<Long,Allocation> allocations=new LinkedHashMap<>();
    private final Map<Long,Descriptor> descriptors=new LinkedHashMap<>();
    private final Map<Long,LeaseRecord> leases=new LinkedHashMap<>();
    private final Map<Long,ImmutableDescriptor> immutableById=new LinkedHashMap<>();
    private final IdentityHashMap<Value,ImmutableDescriptor> immutableByValue=new IdentityHashMap<>();
    private final Map<Long,DynamicEntry> dynamicById=new LinkedHashMap<>();
    private final Map<Long,ProtectedIdentity> pendingDynamic=new LinkedHashMap<>();
    private R8ManagedMeter.Charge directoryCharge;
    R8MemoryState(Graph graph,R8LogicalLayout.Layouts layouts,R8ManagedMeter meter,R8EvidenceStore store,Authority authority,
                  R8SymbolJson.Checkpoint checkpoint,String prefix){
        this.graph=Objects.requireNonNull(graph);this.layouts=Objects.requireNonNull(layouts);if(layouts.graph()!=graph)throw invalid("Memory layout belongs to a different graph");
        this.meter=Objects.requireNonNull(meter);this.store=Objects.requireNonNull(store);this.authority=Objects.requireNonNull(authority);
        this.checkpoint=Objects.requireNonNull(checkpoint);this.prefix=Objects.requireNonNull(prefix);
    }
    private long id(){if(nextId==Long.MAX_VALUE)throw new AicException("E_LIMIT","Protected memory identity exhausted");return nextId++;}
    /** Shared run-wide identity reservation for actual D09/D10/D11 protected producers. */
    static final class ProtectedIssue {
        private final R8MemoryState owner;private final long id,metadata;private final Step step;private final Scope scope;private final Type type;
        private final R8ManagedMeter.Reservation reservation;private boolean settled;
        private ProtectedIssue(R8MemoryState owner,long id,long metadata,Step step,Scope scope,Type type,R8ManagedMeter.Reservation reservation){this.owner=owner;this.id=id;this.metadata=metadata;this.step=step;this.scope=scope;this.type=type;this.reservation=reservation;}
        long id(){return id;}Type type(){return type;}boolean settled(){return settled;}
    }
    private record DelegatedDescriptor(Protected value,IdentityAuthority registry,R8ManagedMeter.Charge charge){}
    private final Map<Long,DelegatedDescriptor> delegatedDescriptors=new LinkedHashMap<>();
    private final Map<Long,ProtectedIdentity> pendingDelegated=new LinkedHashMap<>();
    ProtectedIssue reserveProtectedIdentity(Step step,Scope scope,Type type,boolean cleanupEntry){
        checkScope(step,scope);actual(graph,type);
        long metadata=protectedMetadata(type,cleanupEntry);
        return protectedIssue(step,scope,type,metadata,reserve(step,metadata));
    }
    ProtectedIssue reserveEntryProtectedIdentity(R8ManagedMeter.Actor actor,R8ManagedMeter.Site site,Scope scope,Type type){
        Objects.requireNonNull(actor);if(scope==null||!scope.actor().equals(actor))throw invalid("Trusted entry actor/scope mismatch");
        checkpoint.check();actual(graph,type);proof(authority.entryScope(actor,site,scope));
        long metadata=protectedMetadata(type,false);
        return protectedIssue(null,scope,type,metadata,meter.reserveEntryMetadata(actor,site,metadata));
    }
    ProtectedIssue reserveHandoffProtectedIdentity(Step source,Scope recipient,Type type,ContentRef actualHandoffPlan){
        Objects.requireNonNull(source);Objects.requireNonNull(recipient);checkpoint.check();actual(graph,type);
        proof(actualHandoffPlan);proof(authority.handoffScope(source,recipient,actualHandoffPlan));
        long metadata=protectedMetadata(type,false);
        return protectedIssue(source,recipient,type,metadata,reserve(source,metadata));
    }
    ProtectedIssue reserveSupervisorProtectedIdentity(Scope recipient,Type type,R8ManagedMeter.Site origin,ContentRef terminalObservation,ContentRef actualHandoffPlan){
        Objects.requireNonNull(recipient);Objects.requireNonNull(origin);checkpoint.check();actual(graph,type);
        if(recipient.kind()!=ScopeKind.HEAP_OWNER)throw invalid("Actual supervisor heap owner scope required");
        proof(terminalObservation);proof(actualHandoffPlan);proof(authority.supervisorScope(recipient,origin,terminalObservation,actualHandoffPlan));
        long metadata=protectedMetadata(type,false);
        return protectedIssue(null,recipient,type,metadata,meter.reserveSupervisorMetadata(recipient.actor(),origin,metadata));
    }
    private long protectedMetadata(Type type,boolean cleanupEntry){
        String payload=switch(type.kind()){
            case FUNCTION_REF->"FunctionRefPayload";case TASK,THREAD->"ActorHandlePayload";
            case CAPABILITY_HANDLE->"CapabilityPayload";case EFFECT_TOKEN->"EffectTokenPayload";
            default->throw invalid("Delegated issuer requires an exact protected non-memory kind");
        };
        if(cleanupEntry&&type.kind()!=TypeKind.CAPABILITY_HANDLE)throw invalid("Cleanup identity requires exact capability handle kind");
        return add(meta("DescriptorHeader"),meta(payload),meta("IdentityRecord"),meta("SliceDescriptor"),cleanupEntry?add(meta("CleanupResourceRecord"),meta("CleanupReservationRecord")):0);
    }
    private ProtectedIssue protectedIssue(Step step,Scope scope,Type type,long metadata,R8ManagedMeter.Reservation reservation){
        long identity;
        synchronized(lock){open();identity=id();}return new ProtectedIssue(this,identity,metadata,step,scope,type,reservation);
    }
    Protected publishProtectedIdentity(ProtectedIssue issue,ProtectedIdentity identity,IdentityAuthority registry,ContentRef actualRegistration){
        requireProtectedIssue(issue);proof(actualRegistration);Objects.requireNonNull(registry);
        if(!identity.descriptorId().equals(BigInteger.valueOf(issue.id))||!identity.runId().equals(store.identity().runId())||!identity.actorIdentity().equals(Long.toString(issue.scope.actor().actorId()))||!identity.evidence().equals(actualRegistration))throw invalid("Delegated protected identity differs from actual issuance");
        registry.verifyCurrent(issue.type,identity);
        R8ManagedMeter.Charge paid=null;
        try{
            paid=charge(issue.reservation,issue.metadata,actualRegistration);finish(issue.reservation,actualRegistration);
            Protected value;synchronized(lock){open();pendingDelegated.put(issue.id,identity);try{value=protectedValue(issue.type,identity,this);delegatedDescriptors.put(issue.id,new DelegatedDescriptor(value,registry,paid));}finally{pendingDelegated.remove(issue.id);}issue.settled=true;}
            return value;
        }catch(RuntimeException|OutOfMemoryError failure){issue.settled=true;unknown(issue.reservation,"delegated_protected_identity_unresolved");if(paid!=null)meter.holdReleaseUnknown(paid,actualRegistration.artifactId());throw failure;}
    }
    void cancelProtectedIssue(ProtectedIssue issue,ContentRef actualNotStarted){requireProtectedIssue(issue);proof(actualNotStarted);finish(issue.reservation,actualNotStarted);issue.settled=true;}
    void unknownProtectedIssue(ProtectedIssue issue,String reason){requireProtectedIssue(issue);issue.settled=true;unknown(issue.reservation,reason);}
    private void requireProtectedIssue(ProtectedIssue issue){if(issue==null||issue.owner!=this||issue.settled)throw invalid("Missing or already settled protected identity reservation");}
    void retireDelegatedIdentity(Protected actual,IdentityAuthority registry,ContentRef observed){
        proof(observed);long key=actual.identity().descriptorId().longValueExact();DelegatedDescriptor descriptor;
        synchronized(lock){open();descriptor=delegatedDescriptors.get(key);if(descriptor==null||descriptor.value()!=actual||descriptor.registry()!=registry)throw invalid("Exact owning delegated descriptor registry required");delegatedDescriptors.remove(key);}
        try{meter.releaseConfirmed(descriptor.charge(),observed.artifactId());}catch(RuntimeException failure){meter.holdReleaseUnknown(descriptor.charge(),observed.artifactId());throw failure;}
    }

    private void open(){if(poisoned)throw unavailable("Actual reference memory evidence unresolved");}
    private void checkScope(Step step,Scope scope){
        checkpoint.check();if(step==null||scope==null||!step.actor.equals(scope.actor()))throw invalid("Actual original semantic step and scope required");
        proof(authority.scope(step,scope));synchronized(lock){open();}
    }
    private ContentRef proof(ContentRef evidence){if(evidence==null||!evidence.present())throw unavailable("Actual memory authority proof unavailable");store.verifyPresent(evidence);return evidence;}
    private ContentRef retain(String kind,Map<String,Object> body){
        checkpoint.check();long n=evidenceOrdinal.incrementAndGet();if(n<=0)throw new AicException("E_LIMIT","Memory evidence sequence exhausted");
        Map<String,Object> exact=Json.obj("schema",STATE_SCHEMA,"identity",store.identity().wire(),"origin","REFERENCE","kind",kind,"observation",body);
        ContentRef result=store.putBytes(prefix+"-memory-observation-"+n,"application/json",Json.canonicalBytes(exact,1_048_576));
        store.verifyPresent(result);return result;
    }
    static final class DirectReceipt {
        private final R8MemoryState owner;private final Step step;private final Scope scope;private final ContentRef ref;private final long ordinal;
        private DirectReceipt(R8MemoryState owner,Step step,Scope scope,ContentRef ref,long ordinal){this.owner=owner;this.step=step;this.scope=scope;this.ref=ref;this.ordinal=ordinal;}
        Step step(){return step;}Scope scope(){return scope;}ContentRef terminal(){return ref;}
        boolean orderedWith(StateSnapshot before,StateSnapshot after){
            return before!=null&&after!=null&&before.owner==owner&&after.owner==owner&&before.step==step&&after.step==step
                    &&before.ordinal<ordinal&&ordinal<after.ordinal;
        }
    }
    private final Map<R8ManagedMeter.WorkerKey,DirectReceipt> latestDirect=new LinkedHashMap<>();
    private ContentRef retainDirect(Step step,Scope scope,String kind,Map<String,Object> body){
        Map<String,Object> exact=new LinkedHashMap<>(body);exact.put("step",Long.toString(step.admissionOrdinal));exact.put("actor",scopeWire(scope));
        ContentRef actual=retain(kind,exact);
        synchronized(lock){latestDirect.put(step.actor.worker(),new DirectReceipt(this,step,scope,actual,observationOrdinal(actual)));}
        return actual;
    }
    DirectReceipt directReceipt(Step step){
        synchronized(lock){DirectReceipt actual=latestDirect.get(step.actor.worker());if(actual==null||actual.step!=step)throw unavailable("Actual direct memory transition receipt unavailable");return actual;}
    }
    private long observationOrdinal(ContentRef actual){
        String expected=prefix+"-memory-observation-";String id=actual.artifactId();
        if(!id.startsWith(expected))throw invalid("Actual memory observation identity differs");
        return Long.parseLong(id.substring(expected.length()));
    }
    private R8ManagedMeter.Reservation reserve(Step step,long max){
        return meter.reserve(step,R8ManagedMeter.Demand.counters(Map.of(meter.runKey(R8ManagedMeter.Metric.NATIVE_HEAP),max)));
    }
    private R8ManagedMeter.Charge charge(R8ManagedMeter.Reservation reservation,long amount,ContentRef evidence){
        return meter.observeCommitted(reservation,Map.of(meter.runKey(R8ManagedMeter.Metric.NATIVE_HEAP),amount),Map.of(),evidence.artifactId());
    }
    private void finish(R8ManagedMeter.Reservation reservation,ContentRef evidence){meter.finishKnownUnused(reservation,evidence.artifactId());}
    private void unknown(R8ManagedMeter.Reservation reservation,String reason){
        synchronized(lock){poisoned=true;}
        if(reservation!=null)try{meter.holdUnknown(reservation,reason);}catch(RuntimeException ignored){/* actual prior ledger retained */}
    }
    private RuntimeException trap(String kind,String reason){return new R8NumericValue.Trap(kind,reason);}
    private static BigInteger power(BigInteger value){if(!isU64(value)||value.signum()<=0||value.bitCount()!=1)throw invalid("Exact positive power-of-two alignment required");return value;}
    private static String rights(Type type){if(type.kind()!=TypeKind.REFERENCE)throw invalid("Checked reference type required");return type.field("rights");}
    private static boolean writable(String rights){return rights.equals("RW");}
    private static boolean narrower(String from,String to){return from.equals(to)||writable(from)&&to.equals("RO");}
    private static boolean sameActor(Scope a,Scope b){return a.actor().equals(b.actor());}
    private static boolean prefix(List<PathStep> parent,List<PathStep> child){return parent.size()<=child.size()&&child.subList(0,parent.size()).equals(parent);}
    private static List<PathStep> append(List<PathStep> a,List<PathStep> b){List<PathStep> all=new ArrayList<>(a);all.addAll(b);return List.copyOf(all);}

    private Map<String,Object> referenceWire(Descriptor d){
        return Json.obj("type_id",d.type.id(),"kind","LIVE","descriptor_id",Long.toString(d.id),"allocation",idWire(d.allocation.id,d.allocation.generation),
                "offset_bytes",d.offset.toString(),"bounds",extentWire(d.bounds),"rights",d.rights,"owner_scope",option(scopeWire(d.holder)),
                "lease_id",option(d.leaseId==0?null:Long.toString(d.leaseId)),"lifetime_id",Long.toString(d.lifetime),"logical_view",option(viewWire(d.view)),
                "liveness",d.unknown?"UNKNOWN":d.live&&d.allocation.state==AllocationState.LIVE?"LIVE":"STALE");
    }
    private Protected issue(Descriptor d,ContentRef evidence){
        proof(evidence);
        synchronized(lock){
            open();d.evidence=evidence;
            ProtectedIdentity identity=new ProtectedIdentity(store.identity().runId(),BigInteger.valueOf(d.id),"ref-"+d.id,
                    BigInteger.valueOf(d.allocation.generation),"alloc-"+d.allocation.id,d.offset,Long.toString(d.holder.actor().actorId()),null,null,evidence);
            d.value=protectedValue(d.type,identity,this);return d.value;
        }
    }
    private Descriptor descriptor(Object supplied){
        Descriptor d;
        if(supplied instanceof Protected value){
            d=descriptors.get(value.identity().descriptorId().longValueExact());
            if(d==null||d.value!=value||!d.type.equals(value.type())||!value.identity().evidence().equals(d.evidence))throw trap("INVALID_DESCRIPTOR","Foreign protected memory descriptor");
        }else if(supplied instanceof BackingHandle backing&&backing.owner==this){d=backing.descriptor;}
        else throw trap("INVALID_DESCRIPTOR","Actual protected memory descriptor required");
        if(!d.live||d.unknown||d.allocation.state!=AllocationState.LIVE)throw trap("INVALID_DESCRIPTOR","Stale or unknown memory descriptor");
        if(d.leaseId!=0){LeaseRecord l=leases.get(d.leaseId);if(l==null||!l.active||l.unknown)throw trap("INVALID_DESCRIPTOR","Expired memory lease");}
        return d;
    }
    ReferenceSnapshot snapshotReference(Protected value){synchronized(lock){open();return descriptor(value).snapshot();}}
    ReferenceSnapshot snapshotReference(BackingHandle value){synchronized(lock){open();return descriptor(value).snapshot();}}
    @Override public void verifyCurrent(Type type,ProtectedIdentity identity){
        DelegatedDescriptor delegated;
        synchronized(lock){
            open();long id=identity.descriptorId().longValueExact();Descriptor d=descriptors.get(id);
            if(d!=null&&!d.internal){
                if(!d.live||d.unknown||d.allocation.state!=AllocationState.LIVE||!d.type.equals(type)||!identity.runId().equals(store.identity().runId())
                        ||!identity.generation().equals(BigInteger.valueOf(d.allocation.generation))||!identity.objectIdentity().equals("ref-"+id)
                        ||!identity.allocationIdentity().equals("alloc-"+d.allocation.id)||!identity.byteOffset().equals(d.offset)
                        ||!identity.actorIdentity().equals(Long.toString(d.holder.actor().actorId()))||!identity.evidence().equals(d.evidence))throw trap("INVALID_DESCRIPTOR","Actual memory identity differs");
                if(d.leaseId!=0){LeaseRecord l=leases.get(d.leaseId);if(l==null||!l.active||l.unknown)throw trap("INVALID_DESCRIPTOR","Actual reference lease stale");}
                return;
            }
            DynamicEntry dynamic=dynamicById.get(id);
            if(dynamic!=null){descriptor(dynamic.backing());if(dynamic.descriptor().type().equals(type)&&dynamic.descriptor().identity().equals(identity))return;}
            if(type.kind()==TypeKind.DYNAMIC_ARRAY&&identity.equals(pendingDynamic.get(id)))return;
            if(identity.equals(pendingDelegated.get(id)))return;
            delegated=delegatedDescriptors.get(id);
            if(delegated==null||!delegated.value().type().equals(type)||!delegated.value().identity().equals(identity))throw trap("INVALID_DESCRIPTOR","Unregistered actual protected identity");
        }
        delegated.registry().verifyCurrent(type,identity);
    }
    private void validateAlloc(Type reference,BigInteger size,BigInteger alignment,AllocationKind kind){
        actual(graph,reference);if(reference.kind()!=TypeKind.REFERENCE||!reference.field("ownership").equals("OWNER")||R8TypedCore.bool(reference.definition(),"nullable")||!writable(rights(reference))
                ||!reference.field("access_mode").equals("ORDINARY"))throw invalid("Allocation requires exact nonnullable exclusive owner reference");
        R8LogicalLayout.Layout layout=layouts.get(reference.referentTypeId());
        if(layout.storage()==R8LogicalLayout.Storage.UNSIZED||layout.storage()==R8LogicalLayout.Storage.SSA_ONLY)throw invalid("Allocating unsized or SSA-only type forbidden");
        if(!isU64(size)||power(alignment).compareTo(layout.alignment())<0)throw trap("REFERENCE_ALIGNMENT_FAILURE","Allocation extent/alignment differs");
        if(kind==AllocationKind.EXTERN_REGION)throw invalid("External region needs distinct actual registration");
    }

    private Descriptor allocateRecord(Step step,Scope scope,Type type,BigInteger size,BigInteger alignment,AllocationKind kind,
                                      boolean zeroInit,boolean internal,ContentRef regionProof,byte[] initial,BitSet initialMap){
        checkScope(step,scope);
        return allocateHeld(step,scope,type,size,alignment,kind,zeroInit,internal,regionProof,initial,initialMap,reserveAllocation(step,size));
    }
    private record AllocationHold(R8ManagedMeter.Reservation reservation,long backing,long metadata,long directory){}
    private AllocationHold reserveAllocation(Step step,BigInteger size){
        int n=Math.toIntExact(bytes(size));long backing=add(n,bitmap(n)),metadata=add(allocationMeta(),refMeta(false));boolean directory;
        synchronized(lock){open();directory=directoryCharge==null;}
        long ds=directory?add(meta("MemoryDirectoryPrefix"),Math.multiplyExact(19L,meta("TableDescriptor"))):0;
        return new AllocationHold(reserve(step,add(backing,metadata,ds)),backing,metadata,ds);
    }
    private Descriptor allocateHeld(Step step,Scope scope,Type type,BigInteger size,BigInteger alignment,AllocationKind kind,
                                    boolean zeroInit,boolean internal,ContentRef regionProof,byte[] initial,BitSet initialMap,AllocationHold held){
        return allocateHeld(step,scope,scope,type,size,alignment,kind,zeroInit,internal,regionProof,initial,initialMap,held);
    }
    private Descriptor allocateHeld(Step step,Scope scope,Scope ownerScope,Type type,BigInteger size,BigInteger alignment,AllocationKind kind,
                                    boolean zeroInit,boolean internal,ContentRef regionProof,byte[] initial,BitSet initialMap,AllocationHold held){
        int n=Math.toIntExact(bytes(size));long backing=held.backing(),metadata=held.metadata(),directorySize=held.directory();
        R8ManagedMeter.Reservation reservation=held.reservation();
        Allocation a=null;Descriptor d=null;
        try{
            byte[] data=initial==null?new byte[n]:initial.clone();if(data.length!=n)throw invalid("Actual backing byte extent differs");
            BitSet init=initialMap==null?new BitSet(n):(BitSet)initialMap.clone();
            if(zeroInit)init.set(0,n);if(init.length()>n)throw invalid("Actual initialization extent differs");
            synchronized(lock){
                open();a=new Allocation(id(),kind,size,alignment,ownerScope,internal?"RW":rights(type),regionProof,data,init);
                d=new Descriptor(id(),type,a,ZERO,new Extent(ZERO,size),a.rights,ownerScope,0,null,List.of(),alignment,internal);
                allocations.put(a.id,a);descriptors.put(d.id,d);
            }
            ContentRef evidence=retainDirect(step,scope,"ALLOCATION",Json.obj("allocation",idWire(a.id,a.generation),"kind",kind.name(),"size_bytes",size.toString(),
                    "alignment_bytes",alignment.toString(),"zero_init",zeroInit,"descriptor_id",Long.toString(d.id),"internal_backing",internal,
                    "owner",scopeWire(ownerScope),"region_proof",option(regionProof==null?null:regionProof.wire())));
            a.backingCharge=charge(reservation,backing,evidence);a.metadataCharge=charge(reservation,metadata,evidence);a.allocationEvidence=evidence;
            if(directorySize>0){
                R8ManagedMeter.Charge created=charge(reservation,directorySize,evidence);
                synchronized(lock){if(directoryCharge==null)directoryCharge=created;}
            }
            finish(reservation,evidence);d.evidence=evidence;return d;
        }catch(RuntimeException|OutOfMemoryError failure){
            if(a!=null)synchronized(lock){a.state=AllocationState.UNKNOWN;if(d!=null)d.unknown=true;}
            unknown(reservation,"reference_allocation_outcome_unavailable");throw failure;
        }
    }
    Protected allocate(Step step,Scope scope,Type referenceType,BigInteger size,BigInteger alignment,AllocationKind kind,boolean zeroInit){
        validateAlloc(referenceType,size,alignment,kind);
        if(kind!=AllocationKind.STACK&&kind!=AllocationKind.HEAP)throw invalid("Static, TLS and external memory require actual declaration/region registration");
        if(kind==AllocationKind.STACK&&scope.kind()!=ScopeKind.FUNCTION_FRAME)throw invalid("Stack allocation requires exact active frame");
        Descriptor d=allocateRecord(step,scope,referenceType,size,alignment,kind,zeroInit,false,null,null,null);
        Protected result=issue(d,d.evidence);
        // Typed zero is valid only for the exact D07 zero-eligible type, with actual sidecars.
        Type valueType=graph.type(referenceType.referentTypeId());R8LogicalLayout.Layout l=layouts.get(valueType.id());
        if(zeroInit&&size.compareTo(l.size())>=0&&R8MemoryValues.zeroEligible(graph,valueType,checkpoint)){
            try(Transaction tx=guardAll(step,scope,List.of(new AccessRequest(result,ZERO,l.size(),valueType,List.of(),AccessMode.WRITE,false)))){
                Value zero=R8MemoryValues.zero(graph,layouts,valueType,tx.capacity(),checkpoint);
                R8MemoryValues.Image image=R8MemoryValues.encode(graph,layouts,zero,this,tx.capacity(),checkpoint);
                tx.stageTyped(0,image.bytes(),image.cells());tx.commit();
            }catch(RuntimeException failure){synchronized(lock){d.allocation.state=AllocationState.UNKNOWN;d.unknown=true;poisoned=true;}throw failure;}
        }
        return result;
    }
    BackingHandle allocateBacking(Step step,Scope scope,Type elementType,BigInteger size,BigInteger alignment){
        actual(graph,elementType);R8LogicalLayout.Layout l=layouts.get(elementType.id());
        if(!Set.of(R8LogicalLayout.Storage.STORABLE,R8LogicalLayout.Storage.MANAGED_STORABLE).contains(l.storage())||power(alignment).compareTo(l.alignment())<0)
            throw invalid("Invalid managed dynamic backing element/align");
        Descriptor d=allocateRecord(step,scope,elementType,size,alignment,AllocationKind.HEAP,false,true,null,null,null);return new BackingHandle(this,d);
    }
    private StaticKey staticKey(StaticBinding module,Decl declaration){
        if(!graph.moduleId().equals(module.moduleId())||graph.globals().get(declaration.id())!=declaration||declaration.kind()!=DeclarationKind.GLOBAL||
                !Set.of("DATA","BSS","RODATA").contains(R8TypedCore.text(declaration.syntax(),"storage")))
            throw invalid("Exact accepted non-TLS global declaration and module required");
        return new StaticKey(module.moduleId(),module.generation(),declaration.id());
    }
    private ContentRef staticScope(Step step,Scope executing,StaticBinding module,Decl declaration,String action,ContentRef actual){
        checkScope(step,executing);staticKey(module,declaration);proof(module.binding());proof(actual);
        if(!sameActor(module.owner(),executing))throw trap("REFERENCE_LIFETIME_FAILURE","Static exclusive owner belongs to another actual actor");
        return proof(authority.staticScope(step,executing,module,declaration,action,actual));
    }
    /** A declared static object becomes visible after exact typed initialization and actual module registration. */
    BackingHandle registerStatic(Step step,Scope executing,StaticBinding module,Decl declaration,Value initialized,
                                 R8MemoryOwnership ownership,R8MemoryOwnership.Slot moved,ContentRef actualInitialization){
        StaticKey key=staticKey(module,declaration);ContentRef allowed=staticScope(step,executing,module,declaration,"REGISTER",actualInitialization);
        Type type=declaration.type();var layout=layouts.get(type.id());BigInteger align=R8CoreTypes.unsigned(declaration.syntax().field("alignment"),64);
        if(!Set.of(R8LogicalLayout.Storage.STORABLE,R8LogicalLayout.Storage.MANAGED_STORABLE).contains(layout.storage())||power(align).compareTo(layout.alignment())<0)
            throw invalid("Actual static declaration extent/alignment differs");
        String initializer=R8TypedCore.text(R8TypedCore.record(declaration.syntax().field("initializer")),"kind");
        boolean zero=initializer.equals("ZERO"),mutable=R8TypedCore.text(declaration.syntax(),"mutability").equals("mutable");
        if(zero){if(initialized!=null||moved!=null||!R8MemoryValues.zeroEligible(graph,type,checkpoint))throw invalid("Exact declared typed zero initializer required");}
        else if(initialized==null||!initialized.type().equals(type))throw unavailable("Actual settled typed global initializer value unavailable");
        if(!zero&&ownership==null)throw unavailable("Actual initializer ownership and descriptor registry unavailable");
        if(!zero&&type.linear()&&moved==null)throw unavailable("Actual linear initializer ownership settlement unavailable");
        synchronized(lock){open();if(staticRegistrations.containsKey(key)||!staticPending.add(key))throw invalid("Static global generation already registered or unresolved");}
        Descriptor base=null;boolean allocationAttempted=false;
        try{
            if(initialized!=null)ownership.registerImmutables(this,step,executing,initialized);
            AllocationHold held=reserveAllocation(step,layout.size());allocationAttempted=true;
            base=allocateHeld(step,executing,module.owner(),type,layout.size(),align,AllocationKind.STATIC,false,true,allowed,null,null,held);
            BackingHandle backing=new BackingHandle(this,base);ContentRef terminal;
            try(Transaction tx=guardAll(step,executing,List.of(new AccessRequest(backing,ZERO,layout.size(),type,List.of(),AccessMode.WRITE,false)))){
                Value value=zero?R8MemoryValues.zero(graph,layouts,type,tx.capacity(),checkpoint):initialized;
                R8MemoryOwnership.BoundaryBatch transfer=!zero&&type.linear()?ownership.prepareStoreBoundary(step,executing,module.owner(),moved,value):null;
                var image=R8MemoryValues.encode(graph,layouts,value,this,tx.capacity(),checkpoint);tx.stageTyped(0,image.bytes(),image.cells(),zero);terminal=tx.commit().terminal();
                if(transfer!=null)try{ownership.settleStoreBoundary(transfer,tx.storageResult(0),terminal);}
                catch(RuntimeException|OutOfMemoryError failure){try{tx.holdStorageSettlementUnknown(0,terminal);}catch(RuntimeException lost){failure.addSuppressed(lost);}throw failure;}
            }
            ContentRef registration=retainDirect(step,executing,"STATIC_REGISTER",Json.obj("module",module.moduleId(),"module_generation",Long.toString(module.generation()),
                    "global_id",declaration.id(),"type_id",type.id(),"allocation",idWire(base.allocation.id,base.allocation.generation),"owner",scopeWire(module.owner()),
                    "rights",mutable?"RW":"RO","initialization",actualInitialization.wire(),"typed_initialization",terminal.wire(),"authority",allowed.wire()));
            synchronized(lock){open();if(!mutable){base.rights="RO";base.allocation.rights="RO";}staticRegistrations.put(key,new RegisteredStatic(module,declaration,backing,terminal,registration));staticPending.remove(key);}
            return backing;
        }catch(RuntimeException|OutOfMemoryError failure){
            synchronized(lock){if(base!=null){base.unknown=true;base.allocation.state=AllocationState.UNKNOWN;}if(!allocationAttempted)staticPending.remove(key);}
            throw failure;
        }
    }
    private record StaticSelection(RegisteredStatic registered,ContentRef authorization){}
    private StaticSelection selectedStatic(Step step,Scope executing,StaticBinding module,Decl declaration,ContentRef actualSelection){
        ContentRef authorization=staticScope(step,executing,module,declaration,"SELECT",actualSelection);StaticKey key=staticKey(module,declaration);
        synchronized(lock){open();RegisteredStatic actual=staticRegistrations.get(key);
            if(actual==null||!actual.binding().equals(module)||actual.declaration()!=declaration)throw unavailable("Actual static global registration/initialization unavailable");
            descriptor(actual.backing());return new StaticSelection(actual,authorization);}
    }
    BackingHandle selectStatic(Step step,Scope executing,StaticBinding module,Decl declaration,ContentRef actualSelection){return selectedStatic(step,executing,module,declaration,actualSelection).registered().backing();}
    Protected addressStatic(Step step,Scope executing,StaticBinding module,Decl declaration,Type requested,ContentRef actualSelection){
        StaticSelection selection=selectedStatic(step,executing,module,declaration,actualSelection);BackingHandle backing=selection.registered().backing();actual(graph,requested);Descriptor base;
        synchronized(lock){base=descriptor(backing);}
        if(requested.kind()!=TypeKind.REFERENCE||!requested.referentTypeId().equals(base.type.id())||!requested.field("ownership").equals("NONOWNING")||
                !requested.field("access_mode").equals("ORDINARY")||R8TypedCore.bool(requested.definition(),"nullable")||!narrower(base.rights,rights(requested)))
            throw invalid("Exact declared nonowning ordinary static address TypeId/rights required");
        long cost=refMeta(false);R8ManagedMeter.Reservation hold=reserve(step,cost);Descriptor projected=null;
        try{
            synchronized(lock){descriptor(backing);projected=new Descriptor(id(),requested,base.allocation,ZERO,base.bounds,rights(requested),executing,0,null,List.of(),base.effectiveAlignment,false);descriptors.put(projected.id,projected);}
            ContentRef evidence=retainDirect(step,executing,"STATIC_ADDRESS",Json.obj("reference",referenceWire(projected),"module",module.moduleId(),"module_generation",Long.toString(module.generation()),
                    "global_id",declaration.id(),"selection",actualSelection.wire(),"authorization",selection.authorization().wire(),"registration",selection.registered().registration().wire(),
                    "initialization",selection.registered().initialization().wire()));projected.charge=charge(hold,cost,evidence);finish(hold,evidence);return issue(projected,evidence);
        }catch(RuntimeException|OutOfMemoryError failure){if(projected!=null)projected.unknown=true;unknown(hold,"static_address_unresolved");throw failure;}
    }
    void holdProjectionSettlementUnknown(Protected value,ContentRef projection){
        proof(projection);synchronized(lock){Descriptor actual=descriptor(value);if(!actual.evidence.equals(projection)||actual.internal)throw invalid("Exact actual projected reference required");actual.unknown=true;poisoned=true;}
        retain("STATIC_ADDRESS_SETTLEMENT_UNKNOWN",Json.obj("projection",projection.wire()));
    }
    void retireStatic(Step step,Scope executing,StaticBinding module,Decl declaration,ContentRef actualRetirement){
        staticScope(step,executing,module,declaration,"RETIRE",actualRetirement);RegisteredStatic registered;
        synchronized(lock){registered=staticRegistrations.get(staticKey(module,declaration));if(registered==null||!registered.binding().equals(module))throw invalid("Actual static global generation unavailable");}
        freeObject(step,executing,registered.backing(),AllocationKind.STATIC,null);
    }
    BackingHandle allocateThreadLocal(Step step,Scope executing,Scope nativeThread,Type elementType,BigInteger size,BigInteger alignment,boolean zeroInit,ContentRef actualTlsProof){
        checkScope(step,executing);actual(graph,elementType);ContentRef allowed=tlsScope(step,executing,nativeThread,actualTlsProof);
        R8LogicalLayout.Layout l=layouts.get(elementType.id());
        if(!Set.of(R8LogicalLayout.Storage.STORABLE,R8LogicalLayout.Storage.MANAGED_STORABLE).contains(l.storage())||!l.size().equals(size)||power(alignment).compareTo(l.alignment())<0)
            throw invalid("Actual TLS storage requires exact storable declaration extent");
        Descriptor d=allocateHeld(step,executing,nativeThread,elementType,size,alignment,AllocationKind.TLS,zeroInit,true,allowed,null,null,reserveAllocation(step,size));
        BackingHandle backing=new BackingHandle(this,d);
        if(zeroInit&&R8MemoryValues.zeroEligible(graph,elementType,checkpoint)){
            try(Transaction tx=guardAll(step,executing,List.of(new AccessRequest(backing,ZERO,size,elementType,List.of(),AccessMode.WRITE,false)))){
                Value zero=R8MemoryValues.zero(graph,layouts,elementType,tx.capacity(),checkpoint);
                R8MemoryValues.Image image=R8MemoryValues.encode(graph,layouts,zero,this,tx.capacity(),checkpoint);tx.stageTyped(0,image.bytes(),image.cells());tx.commit();
            }catch(RuntimeException failure){synchronized(lock){d.allocation.state=AllocationState.UNKNOWN;d.unknown=true;}throw failure;}
        }
        return backing;
    }
    Protected addressThreadLocal(Step step,Scope executing,BackingHandle backing,Type requested,ContentRef actualTlsProof){
        checkScope(step,executing);actual(graph,requested);Descriptor base;
        synchronized(lock){base=descriptor(backing);if(base.allocation.kind!=AllocationKind.TLS)throw invalid("Exact TLS backing required");}
        ContentRef allowed=tlsScope(step,executing,base.allocation.owner,actualTlsProof);
        if(requested.kind()!=TypeKind.REFERENCE||!requested.referentTypeId().equals(base.type.id())||!requested.field("ownership").equals("NONOWNING")
                ||!requested.field("access_mode").equals("ORDINARY")||!narrower(base.rights,rights(requested)))throw invalid("Exact nonowning TLS address TypeId required");
        long cost=refMeta(false);R8ManagedMeter.Reservation hold=reserve(step,cost);Descriptor d=null;
        try{synchronized(lock){descriptor(backing);d=new Descriptor(id(),requested,base.allocation,ZERO,base.bounds,rights(requested),executing,0,null,List.of(),base.effectiveAlignment,false);descriptors.put(d.id,d);}
            ContentRef evidence=retainDirect(step,executing,"TLS_ADDRESS",Json.obj("reference",referenceWire(d),"native_thread",scopeWire(base.allocation.owner),"authority_ref",allowed.wire()));
            d.charge=charge(hold,cost,evidence);finish(hold,evidence);return issue(d,evidence);
        }catch(RuntimeException failure){if(d!=null)d.unknown=true;unknown(hold,"tls_address_unresolved");throw failure;}
    }
    void retireThreadLocal(Step step,Scope executing,BackingHandle backing,ContentRef actualTlsProof){
        checkScope(step,executing);Descriptor base;synchronized(lock){base=descriptor(backing);if(base.allocation.kind!=AllocationKind.TLS)throw invalid("Exact TLS backing required");}
        tlsScope(step,executing,base.allocation.owner,actualTlsProof);freeObject(step,executing,backing,AllocationKind.TLS,null);
    }
    private ContentRef tlsScope(Step step,Scope executing,Scope nativeThread,ContentRef actualTlsProof){
        if(nativeThread.kind()!=ScopeKind.THREAD||nativeThread.actor().worker()!=executing.actor().worker())throw trap("REFERENCE_LIFETIME_FAILURE","Actual TLS worker differs");
        proof(actualTlsProof);return proof(authority.tlsScope(step,executing,nativeThread,actualTlsProof));
    }
    static final class ExternalRegistrationPermit {
        private final R8MemoryState owner;private final Step step;private final Scope scope;private final Type type;
        private final BigInteger size,alignment;private final String rights;private final AllocationHold held;private boolean finished;
        private final ContentRef preflight;
        private ExternalRegistrationPermit(R8MemoryState owner,Step step,Scope scope,Type type,BigInteger size,BigInteger alignment,String rights,AllocationHold held,ContentRef preflight){
            this.owner=owner;this.step=step;this.scope=scope;this.type=type;this.size=size;this.alignment=alignment;this.rights=rights;this.held=held;this.preflight=preflight;
        }
        ContentRef preflightEvidence(){return preflight;}
    }
    ExternalRegistrationPermit prepareExternalRegistration(Step step,Scope scope,Type type,BigInteger size,BigInteger alignment,String rights){
        checkScope(step,scope);actual(graph,type);
        if(!rights.equals(rights(type))||!isU64(size)||!power(alignment).equals(alignment))throw invalid("Invalid exact external reference permissions or shape");
        AllocationHold held=reserveAllocation(step,size);
        try{
            ContentRef preflight=retain("EXTERNAL_REGISTER_PREFLIGHT",Json.obj("step",Long.toString(step.admissionOrdinal),"actor",scopeWire(scope),"type_id",type.id(),"size",size.toString(),"alignment",alignment.toString(),"rights",rights));
            return new ExternalRegistrationPermit(this,step,scope,type,size,alignment,rights,held,preflight);
        }catch(RuntimeException failure){unknown(held.reservation(),"external_register_preflight_evidence_lost");throw failure;}
    }
    private void own(ExternalRegistrationPermit permit){if(permit==null||permit.owner!=this||permit.finished)throw invalid("Inactive external registration permit");}
    Protected registerExternal(ExternalRegistrationPermit permit,ContentRef actualRegionProof,byte[] knownBytes,BitSet initialized){
        own(permit);proof(actualRegionProof);
        proof(authority.externalRegistration(permit.step,permit.scope,permit.type,permit.size,permit.alignment,permit.rights,actualRegionProof));
        if(knownBytes==null||initialized==null||knownBytes.length!=bytes(permit.size))throw unavailable("Actual external byte/init observation incomplete");
        permit.finished=true;
        Descriptor d=allocateHeld(permit.step,permit.scope,permit.type,permit.size,permit.alignment,AllocationKind.EXTERN_REGION,false,false,actualRegionProof,knownBytes,initialized,permit.held);
        return issue(d,d.evidence);
    }
    void abandonRegistration(ExternalRegistrationPermit permit,ContentRef observed){
        own(permit);ContentRef actual=proof(authority.externalUnstarted(permit.step,permit.scope,"extern.region.register",observed));permit.finished=true;
        finish(permit.held.reservation(),actual);
    }
    void holdRegistrationUnknown(ExternalRegistrationPermit permit,ContentRef observed){
        own(permit);proof(observed);permit.finished=true;unknown(permit.held.reservation(),observed.artifactId());
    }

    private record AccessPlan(Descriptor descriptor,AccessRequest request,Extent extent,List<PathStep> path,long epoch){}
    record AtomicLocation(long allocationId,long generation,BigInteger offset,BigInteger size,Type type,long scopeId,ContentRef registrationEvidence){}
    private record AtomicKey(long allocationId,long generation,Extent extent,String typeId){}
    private static final class AtomicRegistration {
        final AtomicLocation location;final R8ManagedMeter.Charge charge;
        AtomicRegistration(AtomicLocation location,R8ManagedMeter.Charge charge){this.location=location;this.charge=charge;}
    }
    private final Map<AtomicKey,AtomicRegistration> atomicLocations=new LinkedHashMap<>();
    AtomicPermit prepareAtomic(Step step,Scope scope,Protected reference,Type pointee,BigInteger length,BigInteger alignment,boolean write,ContentRef routeProof){
        checkScope(step,scope);actual(graph,pointee);proof(routeProof);
        R8ConcurrencyLedger ledger=concurrency;
        if(ledger==null||ledger.origin()==R8ConcurrencyLedger.Origin.REAL_NATIVE||!Thread.holdsLock(ledger.managedGate()))
            throw unavailable("Actual managed atomic route and shared event gate unavailable");
        Descriptor d;LeaseRecord shared;Extent area;AtomicKey key;AtomicRegistration existing;long epoch;
        synchronized(lock){
            open();d=descriptor(reference);Allocation a=d.allocation;
            if(a.kind==AllocationKind.EXTERN_REGION||a.share!=ShareMode.ATOMIC_ONLY||d.internal||!d.type.field("access_mode").equals("ATOMIC")
                    ||d.type.field("ownership").equals("SHARED_SYNC")||!sameActor(d.holder,scope)||d.leaseId==0||write&&!writable(d.rights))
                throw trap("REFERENCE_OWNERSHIP_FAILURE","Exact live qualified atomic view and rights required");
            if(!d.type.referentTypeId().equals(pointee.id())||!pointee.copyable()||!pointee.movable()||pointee.linear()
                    ||!layouts.get(pointee.id()).size().equals(length)||length.signum()<=0)
                throw invalid("Exact copyable atomic representation and extent required");
            if(!isU64(d.offset.add(length)))throw trap("MEMORY_RANGE_FAILURE","Atomic extent overflows");
            area=new Extent(d.offset,d.offset.add(length));
            if(!d.bounds.encloses(area)||!new Extent(ZERO,a.size).encloses(area))throw trap("MEMORY_RANGE_FAILURE","Atomic location outside live view");
            if(d.effectiveAlignment.compareTo(power(alignment))<0||a.alignment.compareTo(alignment)<0||d.offset.remainder(alignment).signum()!=0)
                throw trap("REFERENCE_ALIGNMENT_FAILURE","Actual atomic alignment differs");
            LeaseRecord lease=leases.get(d.leaseId);shared=null;
            while(lease!=null){
                if(!lease.active||lease.unknown||!lease.bounds.encloses(area))throw trap("REFERENCE_BORROW_CONFLICT","Atomic view lease unavailable");
                if(lease.access==LeaseAccess.SHARED_SYNC){shared=lease;break;}lease=leases.get(lease.parent);
            }
            if(shared==null||shared.allocation!=a||a.pins!=0||!a.externalPins.isEmpty())throw trap("REFERENCE_BORROW_CONFLICT","Atomic location conflicts with active pin or sharing scope");
            if(!initialized(a.initialized,area))throw trap("UNINITIALIZED_MEMORY","Atomic representation is not wholly initialized");
            key=new AtomicKey(a.id,a.generation,area,pointee.id());existing=atomicLocations.get(key);epoch=a.epoch;
            for(AtomicKey old:atomicLocations.keySet())if(old.allocationId==a.id&&old.generation==a.generation&&old.extent.overlaps(area)&&!old.equals(key))
                throw trap("ATOMIC_LOCATION_CONFLICT","Atomic access overlaps a different live typed location");
            if(existing!=null&&existing.location.scopeId()!=shared.id)throw trap("REFERENCE_BORROW_CONFLICT","Atomic location belongs to another live shared lease");
        }
        ContentRef allowed=proof(authority.atomicAccess(step,scope,d.snapshot(),area,pointee,write,routeProof));
        long scratch=add(bytes(length)*3,bitmap(bytes(length)),meta("SliceDescriptor")*3),registration=existing==null?meta("AtomicLocationRecord"):0;
        R8ManagedMeter.Reservation holding=reserve(step,add(scratch,registration));AtomicRegistration actual=existing;
        boolean pinned=false;
        try{
            synchronized(lock){
                if(descriptor(reference)!=d||d.allocation.epoch!=epoch||d.allocation.pins!=0||!shared.active||shared.unknown)throw unavailable("Atomic view changed during actual admission");
                d.allocation.pins++;leases.get(d.leaseId).pins++;if(shared.id!=d.leaseId)shared.pins++;pinned=true;
            }
            ContentRef preflight=retain("ATOMIC_PREFLIGHT",Json.obj("step",Long.toString(step.admissionOrdinal),"actor",scopeWire(scope),"reference",referenceWire(d),
                    "extent",extentWire(area),"type",pointee.id(),"write",write,"authority_ref",allowed.wire(),"route_ref",routeProof.wire()));
            if(actual==null){
                byte[] initializedBits;synchronized(lock){initializedBits=Arrays.copyOfRange(d.allocation.backing,Math.toIntExact(bytes(area.lower())),Math.toIntExact(bytes(area.upper())));}
                ContentRef observed=retain("ATOMIC_LOCATION_REGISTERED",Json.obj("step",Long.toString(step.admissionOrdinal),"actor",scopeWire(scope),"allocation",idWire(d.allocation.id,d.allocation.generation),
                        "extent",extentWire(area),"scope_id",Long.toString(shared.id),"type",pointee.id(),"preflight",preflight.wire(),"initial_bits_sha256",Archive.sha256(initializedBits),"initialized",true));
                AtomicLocation location=new AtomicLocation(d.allocation.id,d.allocation.generation,area.lower(),area.length(),pointee,shared.id,observed);
                actual=new AtomicRegistration(location,charge(holding,registration,observed));
                synchronized(lock){atomicLocations.put(key,actual);}
            }
            return new AtomicPermit(step,scope,d,shared,area,actual,write,holding,scratch,preflight);
        }catch(RuntimeException|OutOfMemoryError failure){
            if(pinned){synchronized(lock){d.allocation.state=AllocationState.UNKNOWN;shared.unknown=true;}unknown(holding,"atomic_admission_unresolved");}
            else{ContentRef ended=retain("NOT_STARTED",Json.obj("step",Long.toString(step.admissionOrdinal)));finish(holding,ended);}throw failure;
        }
    }
    final class AtomicPermit implements AutoCloseable {
        private final Step step;private final Scope scope;private final Descriptor descriptor;private final LeaseRecord shared;private final Extent extent;
        private final AtomicRegistration registration;private final boolean write;private final R8ManagedMeter.Reservation holding;private final long scratch;
        private final ContentRef preflight;private ContentRef terminal;private boolean closed,committed,effectAttempted;private String readDigest,writeDigest;
        private final List<Hold> extra=new ArrayList<>();private BigInteger capBytes=ZERO,capCells=ZERO,capPaths=ZERO;
        private AtomicPermit(Step step,Scope scope,Descriptor descriptor,LeaseRecord shared,Extent extent,AtomicRegistration registration,boolean write,
                             R8ManagedMeter.Reservation holding,long scratch,ContentRef preflight){
            this.step=step;this.scope=scope;this.descriptor=descriptor;this.shared=shared;this.extent=extent;this.registration=registration;
            this.write=write;this.holding=holding;this.scratch=scratch;this.preflight=preflight;
        }
        AtomicLocation location(){return registration.location;}
        ContentRef registrationEvidence(){return registration.location.registrationEvidence();}
        ContentRef preflightEvidence(){return preflight;}
        boolean effectAttempted(){return effectAttempted;}
        ContentRef terminalEvidence(){if(terminal==null)throw unavailable("Actual atomic terminal evidence unavailable");return terminal;}
        private void active(){if(closed||!Thread.holdsLock(concurrency.managedGate()))throw invalid("Atomic permit is closed or outside actual shared gate");checkpoint.check();}
        ByteSlice read(){
            active();synchronized(lock){Allocation a=descriptor.allocation;if(a.state!=AllocationState.LIVE||!initialized(a.initialized,extent))throw unavailable("Actual atomic representation unavailable");
                int from=Math.toIntExact(bytes(extent.lower())),end=Math.toIntExact(bytes(extent.upper()));byte[] actual=Arrays.copyOfRange(a.backing,from,end);readDigest=Archive.sha256(actual);return ByteSlice.initialized(actual);}
        }
        List<CellValue> typedCells(){
            active();synchronized(lock){List<CellValue> result=new ArrayList<>();
                for(TypedCell cell:descriptor.allocation.cells.values())if(cell.state()==CellState.VALID&&prefix(descriptor.path,cell.path())&&extent.encloses(cell.extent())){
                    List<PathStep> relative=cell.path().subList(descriptor.path.size(),cell.path().size());
                    result.add(new CellValue(cell.type(),relative,cell.extent().lower().subtract(extent.lower()),cell.extent().length(),cell.value()));
                }
                return List.copyOf(result);}
        }
        R8MemoryValues.Capacity capacity(){return this::reserveCapacity;}
        private void reserveCapacity(BigInteger bytes,BigInteger cells,BigInteger paths){
            active();BigInteger b=bytes.max(capBytes),c=cells.max(capCells),p=paths.max(capPaths);
            BigInteger additional=b.subtract(capBytes).add(c.subtract(capCells).multiply(BigInteger.valueOf(cellMeta(0))))
                    .add(p.subtract(capPaths).multiply(BigInteger.valueOf(meta("PathStepRecord"))));
            if(additional.signum()>0){long n=R8MemoryState.bytes(additional);extra.add(new Hold(reserve(step,n),n,false));capBytes=b;capCells=c;capPaths=p;}
        }
        void commitRead(ContentRef actualEvidence){active();proof(actualEvidence);if(readDigest==null)throw invalid("Actual atomic read representation unavailable");effectAttempted=true;settle(false,actualEvidence);}
        void commit(byte[] replacement,List<CellValue> typed,ContentRef actualEvidence){
            active();proof(actualEvidence);if(!write||replacement==null||replacement.length!=bytes(extent.length()))throw invalid("Exact atomic store replacement required");
            CellValue root=null;long metadata=0;Set<List<PathStep>> paths=new HashSet<>();
            for(CellValue c:typed){
                if(!paths.add(c.path())||c.relativeOffset().add(c.length()).compareTo(extent.length())>0||!c.type().copyable())
                    throw invalid("Invalid atomic replacement typed cells");
                if(c.path().isEmpty()&&c.type().equals(location().type())&&c.relativeOffset().signum()==0&&c.length().equals(extent.length()))root=c;
                metadata=add(metadata,cellMeta(descriptor.path.size()+c.path().size()));
            }
            if(root==null)throw invalid("Atomic replacement requires exact root typed value");
            BigInteger priorB=capBytes,priorC=capCells,priorP=capPaths;
            R8MemoryValues.Image exact=R8MemoryValues.encode(graph,layouts,root.value(),R8MemoryState.this,(b,c,p)->reserveCapacity(priorB.add(b),priorC.add(c),priorP.add(p)),checkpoint);
            if(!Arrays.equals(replacement,exact.bytes())||!typed.equals(exact.cells()))throw invalid("Atomic replacement differs from exact typed value representation");
            if(metadata>0)extra.add(new Hold(reserve(step,metadata),metadata,true));
            synchronized(lock){
                Allocation a=descriptor.allocation;if(a.state!=AllocationState.LIVE||!shared.active||shared.unknown)throw unavailable("Atomic location no longer live");
                Map<Long,TypedCell> cells=new LinkedHashMap<>(a.cells);
                cells.replaceAll((id,c)->c.state()==CellState.VALID&&extent.overlaps(c.extent())?new TypedCell(c.cellId(),c.allocationId(),c.generation(),c.type(),c.path(),c.extent(),CellState.INVALIDATED,false,null,c.value()):c);
                for(CellValue c:typed){BigInteger start=extent.lower().add(c.relativeOffset());long id=id();
                    cells.put(id,new TypedCell(id,a.id,a.generation,c.type(),append(descriptor.path,c.path()),new Extent(start,start.add(c.length())),CellState.VALID,true,null,c.value()));}
                int from=Math.toIntExact(bytes(extent.lower()));writeDigest=Archive.sha256(replacement);effectAttempted=true;System.arraycopy(replacement,0,a.backing,from,replacement.length);
                a.initialized.set(from,from+replacement.length);a.cells=cells;a.epoch++;
            }
            try{settle(true,actualEvidence);}catch(RuntimeException|OutOfMemoryError failure){holdUnknown(actualEvidence);throw failure;}
        }
        private void settle(boolean modified,ContentRef actualEvidence){
            terminal=retainDirect(step,scope,modified?"ATOMIC_WRITE_OBSERVED":"ATOMIC_READ_OBSERVED",Json.obj("location_ref",registrationEvidence().wire(),
                    "preflight_ref",preflight.wire(),"actual_evidence",actualEvidence.wire(),"modified",modified,"actual_before_sha256",option(readDigest),"actual_replacement_sha256",option(writeDigest),
                    "extent",extentWire(extent)));
            settleHolds(terminal,true);committed=true;closed=true;unpin();
        }
        private void settleHolds(ContentRef observed,boolean committed){
            if(committed&&scratch>0){var scratchCharge=charge(holding,scratch,observed);meter.releaseConfirmed(scratchCharge,observed.artifactId());}
            finish(holding,observed);
            for(Hold hold:extra){
                if(committed){R8ManagedMeter.Charge paid=charge(hold.reservation(),hold.amount(),observed);if(!hold.permanent())meter.releaseConfirmed(paid,observed.artifactId());}
                finish(hold.reservation(),observed);
            }
        }
        private void unpin(){synchronized(lock){descriptor.allocation.pins--;leases.get(descriptor.leaseId).pins--;if(shared.id!=descriptor.leaseId)shared.pins--;}}
        void holdUnknown(ContentRef actualEvidence){
            proof(actualEvidence);synchronized(lock){descriptor.allocation.state=AllocationState.UNKNOWN;shared.unknown=true;}
            if(!closed){unknown(holding,actualEvidence.artifactId());for(Hold h:extra)unknown(h.reservation(),actualEvidence.artifactId());closed=true;}
        }
        @Override public void close(){
            if(closed)return;if(effectAttempted){holdUnknown(terminal==null?preflight:terminal);return;}
            terminal=retain("ATOMIC_NOT_STARTED",Json.obj("step",Long.toString(step.admissionOrdinal),"actor",scopeWire(scope),"preflight_ref",preflight.wire()));
            settleHolds(terminal,false);closed=true;unpin();
        }
    }
    private static boolean ancestorLease(Map<Long,LeaseRecord> leases,long ancestor,long child){
        while(child!=0){if(child==ancestor)return true;LeaseRecord l=leases.get(child);if(l==null)return false;child=l.parent;}return false;
    }
    private void checkRights(Descriptor d,Scope scope,Extent area,AccessMode mode){
        Allocation a=d.allocation;
        boolean tls=a.kind==AllocationKind.TLS&&a.owner.actor().worker()==scope.actor().worker();
        if(a.kind==AllocationKind.TLS&&!tls)throw trap("REFERENCE_LIFETIME_FAILURE","TLS belongs to another actual native worker");
        if(!sameActor(d.holder,scope)&&!(tls&&d.internal))throw trap("INVALID_DESCRIPTOR","Reference belongs to another actual actor");
        if(mode!=AccessMode.READ&&!writable(d.rights))throw trap("REFERENCE_OWNERSHIP_FAILURE","Read-only reference cannot write");
        if(a.kind==AllocationKind.EXTERN_REGION)throw unavailable("Actual external boundary dispatch required");
        if(a.share==ShareMode.ATOMIC_ONLY)throw trap("REFERENCE_OWNERSHIP_FAILURE","Ordinary memory prohibited for atomic-only scope");
        if(a.share==ShareMode.MUTEX_PROTECTED&&concurrency==null)throw unavailable("Actual shared race/HB ledger unavailable");
        if(a.share!=ShareMode.EXCLUSIVE&&d.leaseId==0)throw trap("REFERENCE_OWNERSHIP_FAILURE","Exclusive access is suspended by an actual shared scope");
        if(!d.internal&&d.type.field("ownership").equals("SHARED_SYNC"))throw trap("REFERENCE_OWNERSHIP_FAILURE","Shared scope control cannot access memory directly");
        if(d.leaseId==0&&a.share==ShareMode.EXCLUSIVE&&!sameActor(a.owner,scope)&&!tls)throw trap("REFERENCE_OWNERSHIP_FAILURE","Actual exclusive owner differs");
        for(long id:a.leases){
            LeaseRecord l=leases.get(id);if(l==null||!l.active||!l.bounds.overlaps(area))continue;
            if(l.unknown)throw unavailable("Actual overlapping lease state unknown");
            if(ancestorLease(leases,l.id,d.leaseId))continue;
            if(mode!=AccessMode.READ||l.access!=LeaseAccess.READ)throw trap("REFERENCE_OWNERSHIP_FAILURE","Conflicting active memory lease");
        }
        if(mode==AccessMode.MOVE&&(a.share!=ShareMode.EXCLUSIVE||d.leaseId!=0||!sameActor(a.owner,scope)&&!tls||a.pins!=0))
            throw trap("REFERENCE_OWNERSHIP_FAILURE","Destructive load requires actual exclusive owned path");
    }
    private AccessPlan prepareAccess(Scope scope,AccessRequest request){
        Descriptor d=descriptor(request.reference());Allocation a=d.allocation;
        BigInteger start=d.offset.add(request.relativeOffset()),end=start.add(request.length());
        if(!isU64(start)||!isU64(end))throw trap("SIZE_OVERFLOW","Checked memory address arithmetic exceeds u64");
        Extent area=new Extent(start,end);checkRights(d,scope,area,request.mode());
        return new AccessPlan(d,request,area,append(d.path,request.path()),a.epoch);
    }
    private static boolean initialized(BitSet bits,Extent interval){
        int start=Math.toIntExact(bytes(interval.lower())),end=Math.toIntExact(bytes(interval.upper()));
        return bits.nextClearBit(start)>=end;
    }
    private TypedCell cell(AccessPlan plan){
        for(TypedCell c:plan.descriptor.allocation.cells.values())
            if(c.path().equals(plan.path)&&c.type().equals(plan.request.type())&&c.extent().equals(plan.extent)&&c.state()==CellState.VALID)return c;
        return null;
    }
    private void requiredInit(Allocation a,Type type,BigInteger offset,List<PathStep> path){
        R8LogicalLayout.Layout layout=layouts.get(type.id());
        if(layout.size().signum()==0)return;
        switch(type.kind()){
            case ARRAY->{
                Type elem=graph.type(type.elementTypeId());BigInteger stride=layouts.get(elem.id()).stride(),n=new BigInteger(type.field("length"));
                if(stride.signum()==0)return;
                for(BigInteger i=ZERO;i.compareTo(n)<0;i=i.add(ONE)){
                    checkpoint.check();requiredInit(a,elem,offset.add(i.multiply(stride)),append(path,List.of(new PathStep(PathKind.INDEX,null,i))));
                }
            }
            case RECORD,TUPLE->{
                for(R8LogicalLayout.Slot slot:layout.slots()){
                    PathKind kind=type.kind()==TypeKind.RECORD?PathKind.FIELD:PathKind.POSITION;
                    requiredInit(a,graph.type(slot.typeId()),offset.add(slot.offset()),append(path,List.of(new PathStep(kind,slot.id(),null))));
                }
            }
            case UNION,VARIANT->{
                TypedCell active=a.cells.values().stream().filter(c->c.type().equals(type)&&c.path().equals(path)&&c.state()==CellState.VALID&&c.extent().lower().equals(offset)).findFirst().orElse(null);
                if(active==null)throw trap("INVALID_DESCRIPTOR","Typed active union/variant metadata unavailable");
                if(active.value() instanceof R8LogicalValue.Union u){
                    requiredInit(a,u.payload().type(),offset,append(path,List.of(new PathStep(PathKind.MEMBER,u.member(),null))));
                }else if(active.value() instanceof R8LogicalValue.Variant v){
                    Type tag=graph.type(type.field("tag_type"));requiredInit(a,tag,offset,List.of());
                    if(v.payload()!=null)requiredInit(a,v.payload().type(),offset.add(layout.variant().payloadOffset()),append(path,List.of(new PathStep(PathKind.VARIANT_TAG,null,v.tag()))));
                }else throw trap("INVALID_DESCRIPTOR","Typed active payload unavailable");
            }
            default->{if(!initialized(a.initialized,new Extent(offset,offset.add(layout.size()))))throw trap("UNINITIALIZED_MEMORY","Actual required value bytes uninitialized");}
        }
    }
    private void finishAccess(AccessPlan plan,BigInteger baseAlignment){
        Descriptor d=plan.descriptor;Allocation a=d.allocation;AccessRequest r=plan.request;
        if(a.epoch!=plan.epoch||!d.live||a.state!=AllocationState.LIVE)throw unavailable("Memory preflight generation changed");
        if(!d.bounds.encloses(plan.extent))throw trap("MEMORY_RANGE_FAILURE","Reference extent outside exact narrowed bounds");
        if(baseAlignment!=null&&(a.alignment.compareTo(baseAlignment)<0||d.offset.remainder(baseAlignment).signum()!=0))throw trap("REFERENCE_ALIGNMENT_FAILURE","Actual vector base alignment differs");
        if(r.type()!=null){
            actual(graph,r.type());R8LogicalLayout.Layout l=layouts.get(r.type().id());
            Type referent=d.internal?d.type:graph.type(d.type.referentTypeId());
            if(!referent.equals(r.type())&&(d.internal||referent.kind()!=TypeKind.VECTOR||!referent.elementTypeId().equals(r.type().id())))
                throw invalid("Typed access must match the exact reference referent or vector lane type");
            if(l.storage()==R8LogicalLayout.Storage.UNSIZED||l.storage()==R8LogicalLayout.Storage.SSA_ONLY||!l.size().equals(r.length()))throw invalid("Typed access extent or storage eligibility differs");
            if(d.view!=null&&d.view.index().equals(d.view.count()))throw trap("MEMORY_RANGE_FAILURE","Logical one-past value has no typed access");
            if(!d.internal&&d.offset.equals(d.bounds.upper())&&d.bounds.length().signum()!=0)throw trap("MEMORY_RANGE_FAILURE","One-past typed access");
            BigInteger align=l.alignment().min(d.effectiveAlignment);
            if(a.alignment.compareTo(align)<0||plan.extent.lower().remainder(align).signum()!=0)throw trap("REFERENCE_ALIGNMENT_FAILURE","Typed memory alignment differs");
            if(r.mode()==AccessMode.READ&&!r.type().copyable())throw trap("REFERENCE_OWNERSHIP_FAILURE","Typed COPY cannot duplicate a linear value");
            if(r.requireInitialized()||r.mode()==AccessMode.MOVE)requiredInit(a,r.type(),plan.extent.lower(),plan.path);
            if(r.mode()==AccessMode.MOVE&&cell(plan)==null)throw trap("INVALID_DESCRIPTOR","Typed MOVE requires exact live stored cell");
        }else if(r.requireInitialized()&&!initialized(a.initialized,plan.extent))throw trap("UNINITIALIZED_MEMORY","Actual byte extent uninitialized");
    }
    Transaction guardAll(Step step,Scope scope,List<AccessRequest> requests){return guardAll(step,scope,requests,null);}
    Transaction guardAll(Step step,Scope scope,List<AccessRequest> requests,BigInteger requiredBaseAlignment){
        checkScope(step,scope);if(requiredBaseAlignment!=null)power(requiredBaseAlignment);
        List<AccessPlan> plans=new ArrayList<>();List<ContentRef> proofs=new ArrayList<>();long scratch=0;
        for(AccessRequest request:requests){
            checkpoint.check();AccessPlan plan;
            synchronized(lock){open();plan=prepareAccess(scope,request);}
            ContentRef actual=proof(authority.access(step,scope,plan.descriptor.snapshot(),plan.extent,request));
            synchronized(lock){open();finishAccess(plan,requiredBaseAlignment);}
            plans.add(plan);proofs.add(actual);long n=bytes(request.length());
            scratch=add(scratch,Math.multiplyExact(n,3),Math.multiplyExact(bitmap(n),3),meta("TypedCellRecord"),meta("SliceDescriptor"));
        }
        R8ManagedMeter.Reservation reservation=reserve(step,scratch);
        Transaction tx=new Transaction(step,scope,plans,reservation,scratch);
        boolean pinned=false;
        try{
            tx.preflight=retain("PREFLIGHT",Json.obj("actor",scopeWire(scope),"step",Long.toString(step.admissionOrdinal),"accesses",
                    plans.stream().map(p->Json.obj("reference",referenceWire(p.descriptor),"extent",extentWire(p.extent),"mode",p.request.mode().name(),"path",p.path.stream().map(R8MemoryState::pathWire).toList())).toList(),
                    "authority_refs",proofs.stream().map(ContentRef::wire).toList()));
            if(concurrency!=null){
                List<R8ConcurrencyLedger.OrdinaryAccess> actual=new ArrayList<>();
                for(int i=0;i<plans.size();i++){AccessPlan p=plans.get(i);Allocation a=p.descriptor.allocation;
                    actual.add(new R8ConcurrencyLedger.OrdinaryAccess(i,a.id,a.generation,p.extent.lower(),p.extent.length(),p.request.type(),p.request.mode()!=AccessMode.WRITE,p.request.mode()!=AccessMode.READ));}
                tx.raceBatch=concurrency.prepareOrdinary(step,scope,actual,tx.preflight);
            }
            synchronized(lock){
                open();
                for(AccessPlan p:plans){
                    finishAccess(p,requiredBaseAlignment);
                    for(Transaction active:p.descriptor.allocation.transactions)if(active.conflicts(p))throw unavailable("Conflicting pinned memory transaction");
                }
                for(AccessPlan p:plans){Allocation a=p.descriptor.allocation;a.transactions.add(tx);a.pins++;if(p.descriptor.leaseId!=0)leases.get(p.descriptor.leaseId).pins++;}
                pinned=true;
            }
            return tx;
        }catch(RuntimeException failure){
            if(pinned)synchronized(lock){tx.unpin();}
            try{ContentRef observed=retain("NOT_STARTED",Json.obj("step",Long.toString(step.admissionOrdinal),"reason","Memory preflight failed before effect"));
                if(tx.raceBatch!=null)concurrency.finishOrdinary(tx.raceBatch,Set.of(),Map.of(),observed);finish(reservation,observed);}
            catch(RuntimeException lost){unknown(reservation,"reference_preflight_evidence_unavailable");}
            throw failure;
        }
    }

    private record Hold(R8ManagedMeter.Reservation reservation,long amount,boolean permanent){}
    private record Staged(ByteSlice bytes,List<CellValue> values,boolean typed){}
    private record StorageTransfer(int index,Scope from,Scope to,Value original,boolean read,ContentRef authority,HandoffReservation forest,List<R8ReferenceContainedCustody.RawGrant> rawGrants){}
    private record PreparedStorage(StorageTransfer transfer,List<PreparedOwner> owners,List<PreparedView> views,ContentRef prepared){}
    private record DynamicChange(BackingHandle backing,Type type,BigInteger length,BigInteger capacity,DynamicEntry old,
                                 boolean replace,R8ManagedMeter.Reservation reservation,long metadata){}
    final class Transaction implements AutoCloseable {
        private final Step step;private final Scope scope;private final List<AccessPlan> plans;
        private final R8ManagedMeter.Reservation initialReservation;private final long initialScratch;
        private final Map<Integer,Staged> writes=new LinkedHashMap<>();private final Set<Integer> moves=new LinkedHashSet<>();
        private final Map<Integer,StorageTransfer> storageTransfers=new LinkedHashMap<>();
        private final Map<Integer,Value> storageResults=new LinkedHashMap<>();
        private final Map<Integer,Value> typedMoveResults=new LinkedHashMap<>();
        private final Map<Integer,Value> typedCopyResults=new LinkedHashMap<>();
        private final Map<Integer,List<Descriptor>> custodySuccessors=new LinkedHashMap<>();
        private final Set<Integer> claimedStoreResults=new LinkedHashSet<>();
        private final Set<Integer> observedReads=new LinkedHashSet<>();private R8ConcurrencyLedger.OrdinaryBatch raceBatch;
        private final Set<Integer> prefixDestinations=new LinkedHashSet<>();
        private final Set<Allocation> retirements=new LinkedHashSet<>();private final Set<Long> retireDynamicIds=new LinkedHashSet<>();
        private final Set<Allocation> attachedPins=new LinkedHashSet<>();private final List<Hold> holds=new ArrayList<>();
        private ContentRef preflight,terminal;private boolean closed,committed;private DynamicChange dynamic;private Protected dynamicResult;
        private BigInteger capacityBytes=ZERO,capacityCells=ZERO,capacityPaths=ZERO;
        private Transaction(Step step,Scope scope,List<AccessPlan> plans,R8ManagedMeter.Reservation initialReservation,long initialScratch){
            this.step=step;this.scope=scope;this.plans=List.copyOf(plans);this.initialReservation=initialReservation;this.initialScratch=initialScratch;
        }
        private void active(){if(closed||committed)throw invalid("Memory transaction already closed");checkpoint.check();}
        private AccessPlan plan(int index){active();if(index<0||index>=plans.size())throw invalid("Invalid exact access slot");return plans.get(index);}
        private boolean conflicts(AccessPlan p){
            return plans.stream().anyMatch(x->x.descriptor.allocation==p.descriptor.allocation&&x.extent.overlaps(p.extent)
                    &&(x.request.mode()!=AccessMode.READ||p.request.mode()!=AccessMode.READ))
                    ||attachedPins.contains(p.descriptor.allocation);
        }
        private void unpin(){
            for(AccessPlan p:plans){
                Allocation a=p.descriptor.allocation;a.pins--;a.transactions.remove(this);
                if(p.descriptor.leaseId!=0)leases.get(p.descriptor.leaseId).pins--;
            }
            for(Allocation a:attachedPins){a.pins--;a.transactions.remove(this);}
        }
        ContentRef preflightEvidence(){if(preflight==null)throw unavailable("Actual memory preflight not retained");return preflight;}
        ContentRef terminalEvidence(){if(terminal==null)throw unavailable("Actual terminal memory evidence not retained");return terminal;}
        ByteSlice read(int index){
            AccessPlan p=plan(index);
            if(p.request.mode()==AccessMode.WRITE)throw invalid("Write-only guard does not permit reading");
            synchronized(lock){
                open();Allocation a=p.descriptor.allocation;int from=Math.toIntExact(bytes(p.extent.lower())),to=Math.toIntExact(bytes(p.extent.upper()));
                byte[] observed=Arrays.copyOfRange(a.backing,from,to);BitSet init=a.initialized.get(from,to);
                // Typed loads use zero only for non-value padding whose actual init is absent.
                if(p.request.type()!=null)for(int i=init.nextClearBit(0);i<observed.length;i=init.nextClearBit(i+1))observed[i]=0;
                observedReads.add(index);return new ByteSlice(observed,init);
            }
        }
        TypedCell cell(int index){AccessPlan p=plan(index);synchronized(lock){return R8MemoryState.this.cell(p);}}
        List<TypedCell> cells(int index){
            AccessPlan p=plan(index);synchronized(lock){return p.descriptor.allocation.cells.values().stream()
                    .filter(c->prefix(p.path,c.path())&&p.extent.encloses(c.extent())&&c.state()==CellState.VALID).toList();}
        }
        R8MemoryValues.Capacity capacity(){return this::reserveCapacity;}
        void reserveCapacity(BigInteger physicalBytes,BigInteger logicalCells,BigInteger pathSteps){
            active();if(!isU64(physicalBytes)||!isU64(logicalCells)||!isU64(pathSteps))throw new AicException("E_LIMIT","Actual memory materialization exceeds u64");
            BigInteger b=capacityBytes.max(physicalBytes),c=capacityCells.max(logicalCells),p=capacityPaths.max(pathSteps);
            BigInteger delta=b.subtract(capacityBytes).add(c.subtract(capacityCells).multiply(BigInteger.valueOf(meta("TypedCellRecord"))))
                    .add(p.subtract(capacityPaths).multiply(BigInteger.valueOf(meta("PathStepRecord"))));
            if(delta.signum()>0){
                long exact=bytes(delta);holds.add(new Hold(reserve(step,exact),exact,false));
                capacityBytes=b;capacityCells=c;capacityPaths=p;
            }
        }
        void stageBytes(int index,ByteSlice slice){
            AccessPlan p=plan(index);if(p.request.mode()!=AccessMode.WRITE||p.request.type()!=null||slice.bytes.length!=bytes(p.extent.length()))throw invalid("Exact byte write guard required");
            proof(authority.store(step,scope,p.descriptor.snapshot(),p.extent,List.of()));
            if(writes.putIfAbsent(index,new Staged(slice,List.of(),false))!=null)throw invalid("Duplicate staged memory write");
        }
        /** Preflight the whole maximum destination before starting an external receive. */
        void requireSafeBytePrefixDestination(int index){
            AccessPlan p=plan(index);if(p.request.mode()!=AccessMode.WRITE||p.request.type()!=null)throw invalid("Exact guarded byte receive destination required");
            synchronized(lock){open();for(TypedCell cell:p.descriptor.allocation.cells.values())
                if(cell.state()==CellState.VALID&&cell.type().linear()&&p.extent.overlaps(cell.extent()))throw trap("RESOURCE_OR_MEMORY_GUARD","Receive destination would overwrite an actual live owner");}
            proof(authority.store(step,scope,p.descriptor.snapshot(),p.extent,List.of()));
            prefixDestinations.add(index);
        }
        void stageObservedBytePrefix(int index,byte[] confirmed,ContentRef actualObservation){
            AccessPlan p=plan(index);proof(actualObservation);
            if(!prefixDestinations.remove(index)||p.request.mode()!=AccessMode.WRITE||p.request.type()!=null||confirmed==null||BigInteger.valueOf(confirmed.length).compareTo(p.extent.length())>0)throw invalid("Actual confirmed receive prefix exceeds its fully guarded destination or was not admitted before the effect");
            if(confirmed.length==0)return;
            Extent actual=new Extent(p.extent.lower(),p.extent.lower().add(BigInteger.valueOf(confirmed.length)));
            proof(authority.store(step,scope,p.descriptor.snapshot(),actual,List.of()));
            if(writes.putIfAbsent(index,new Staged(ByteSlice.initialized(confirmed),List.of(),false))!=null)throw invalid("Duplicate staged receive prefix");
        }
        void stageTyped(int index,byte[] encoded,List<CellValue> values){stageTyped(index,encoded,values,false);}
        private void stageTyped(int index,byte[] encoded,List<CellValue> values,boolean declaredStaticZero){
            AccessPlan p=plan(index);if(p.request.mode()==AccessMode.READ||p.request.type()==null||encoded.length!=bytes(p.extent.length()))throw invalid("Exact typed write guard required");
            CellValue root=null;long metadata=0;Set<List<PathStep>> paths=new HashSet<>();
            for(CellValue value:values){
                actual(graph,value.type());if(!paths.add(value.path())||value.relativeOffset().add(value.length()).compareTo(p.extent.length())>0
                        ||!layouts.get(value.type().id()).size().equals(value.length()))throw invalid("Typed storage path/extent differs");
                if(value.path().isEmpty()&&value.type().equals(p.request.type())&&value.relativeOffset().signum()==0&&value.length().equals(p.extent.length()))root=value;
                metadata=add(metadata,cellMeta(p.path.size()+value.path().size()));
            }
            if(root==null)throw invalid("Typed store must include exact complete root cell");
            BigInteger priorBytes=capacityBytes,priorCells=capacityCells,priorPaths=capacityPaths;
            R8MemoryValues.Image image=R8MemoryValues.encode(graph,layouts,root.value(),R8MemoryState.this,
                    (b,c,pth)->reserveCapacity(priorBytes.add(b),priorCells.add(c),priorPaths.add(pth)),checkpoint);
            if(!Arrays.equals(encoded,image.bytes())||!values.equals(image.cells()))throw invalid("Typed store bytes or sidecars differ from exact logical value encoding");
            proof(authority.store(step,scope,p.descriptor.snapshot(),p.extent,values));
            if(writes.containsKey(index))throw invalid("Duplicate staged memory write");
            if(metadata>0)holds.add(new Hold(reserve(step,metadata),metadata,true));
            if(declaredStaticZero){synchronized(lock){if(!p.descriptor.internal||p.descriptor.allocation.kind!=AllocationKind.STATIC||!p.descriptor.allocation.cells.isEmpty()||!p.descriptor.allocation.initialized.isEmpty())throw invalid("Actual newly allocated declaration ZERO destination required");}}
            else stageStorageCustody(index,p,root.value(),false,values);
            writes.put(index,new Staged(ByteSlice.initialized(encoded),List.copyOf(values),true));
        }
        void stageMove(int index){
            AccessPlan p=plan(index);if(p.request.mode()!=AccessMode.MOVE||p.request.type()==null||cell(index)==null)throw invalid("MOVE requires actual guarded live source cell");
            if(moves.contains(index))throw invalid("Duplicate staged source move");
            if(registeredStorage(p)){
                stageStorageCustody(index,p,typedRead(index),true,List.of());
            }
            moves.add(index);
        }
        Value typedRead(int index){
            AccessPlan p=plan(index);if(p.request.type()==null||p.request.mode()==AccessMode.WRITE)throw invalid("Exact guarded typed read required");
            List<CellValue> selected=new ArrayList<>();for(TypedCell actual:cells(index))
                selected.add(new CellValue(actual.type(),actual.path().subList(p.path.size(),actual.path().size()),
                        actual.extent().lower().subtract(p.extent.lower()),actual.extent().length(),actual.value()));
            return R8MemoryValues.decode(graph,layouts,p.request.type(),read(index).bytes(),selected,R8MemoryState.this,capacity(),checkpoint);
        }
        /** Retain actual typed source before destructive result publication. */
        Value stageTypedMove(int index){
            AccessPlan p=plan(index);if(p.request.mode()!=AccessMode.MOVE||p.request.type()==null||cell(index)==null||moves.contains(index))
                throw invalid("MOVE requires actual guarded live source cell");
            Value exact=typedRead(index);if(registeredStorage(p))stageStorageCustody(index,p,exact,true,List.of());
            typedMoveResults.put(index,exact);moves.add(index);return exact;
        }
        Value stageTypedCopy(int index){
            AccessPlan plan=plan(index);if(plan.request.mode()!=AccessMode.READ||plan.request.type()==null||!plan.request.type().copyable()||typedCopyResults.containsKey(index))throw invalid("Exact guarded typed COPY source required");
            Value exact=typedRead(index);if(registeredStorage(plan))stageStorageCustody(index,plan,exact,true,List.of());typedCopyResults.put(index,exact);return exact;
        }
        private boolean registeredStorage(AccessPlan p){
            Allocation a=p.descriptor.allocation;return a.kind==AllocationKind.TLS||a.kind==AllocationKind.STATIC;
        }
        private Scope storageScope(AccessPlan p){return registeredStorage(p)?p.descriptor.allocation.owner:scope;}
        /** Committed typed store or destructive load result. The moved value must use the actual successor identity. */
        Value storageResult(int index){
            synchronized(lock){open();if(!committed||!storageResults.containsKey(index))throw invalid("Actual unconsumed committed registered storage custody result required");
                return storageResults.remove(index);}
        }
        Value committedMoveResult(int index){
            synchronized(lock){open();if(!committed||!typedMoveResults.containsKey(index))throw invalid("Exact unconsumed typed MOVE result required");
                Value original=typedMoveResults.remove(index);return storageTransfers.containsKey(index)?storageResult(index):original;}
        }
        Value committedCopyResult(int index){synchronized(lock){open();if(!committed||!typedCopyResults.containsKey(index))throw invalid("Exact unconsumed typed COPY result required");Value original=typedCopyResults.remove(index);return storageTransfers.containsKey(index)?storageResult(index):original;}}
        Value committedStoreResult(int index){
            synchronized(lock){open();if(!committed||!writes.containsKey(index)||!writes.get(index).typed()||!claimedStoreResults.add(index))throw invalid("Actual unconsumed committed typed store required");
                if(storageTransfers.containsKey(index))return storageResult(index);
                return writes.get(index).values().stream().filter(c->c.path().isEmpty()).findFirst().orElseThrow(()->invalid("Actual typed store root absent")).value();}
        }
        Scope storageDestination(int index){return storageScope(plan(index));}
        boolean hasStorageCustody(int index){StorageTransfer transfer=storageTransfers.get(index);return transfer!=null&&transfer.forest()!=null;}
        /** Memory commit was observed, but the owner-table settlement was not confirmed. Hold the affected custody. */
        void holdStorageSettlementUnknown(int index,ContentRef actualCommit){
            if(!committed||terminal==null||!terminal.equals(actualCommit)||!storageTransfers.containsKey(index))
                throw invalid("Actual observed storage commit required");
            holdTypedSettlementUnknown(index,actualCommit);
        }
        void holdTypedSettlementUnknown(int index,ContentRef actualCommit){
            if(!committed||terminal==null||!terminal.equals(actualCommit)||!moves.contains(index)&&!writes.containsKey(index)&&!storageTransfers.containsKey(index))
                throw invalid("Actual observed typed mutation and unresolved result settlement required");
            synchronized(lock){if(moves.contains(index)||writes.containsKey(index)){plans.get(index).descriptor.allocation.state=AllocationState.UNKNOWN;
                    StorageTransfer transfer=storageTransfers.get(index);if(transfer!=null&&transfer.forest()!=null)markForestUnknown(transfer.forest());}
                for(Descriptor successor:custodySuccessors.getOrDefault(index,List.of()))successor.unknown=true;
                poisoned=true;}
            proof(actualCommit);retain("STORAGE_OWNER_SETTLEMENT_UNKNOWN",Json.obj("commit",actualCommit.wire(),"slot",Integer.toString(index)));
        }
        private record ScopeLeaf(Value value,List<PathStep> path){}
        private List<ScopeLeaf> storageScopeLeaves(Value value){
            List<ScopeLeaf> leaves=new ArrayList<>();ArrayDeque<ScopeLeaf> pending=new ArrayDeque<>();pending.push(new ScopeLeaf(value,List.of()));
            while(!pending.isEmpty()){checkpoint.check();ScopeLeaf item=pending.pop();Value selected=item.value();
                if(selected instanceof RawPointer||selected instanceof Protected protectedValue&&protectedValue.type().kind()==TypeKind.REFERENCE&&!managedOwner(protectedValue)){leaves.add(item);continue;}
                if(managedOwner(selected))continue;List<Value> children=ownerChildren(selected);for(int i=children.size()-1;i>=0;i--)pending.push(new ScopeLeaf(children.get(i),childPath(selected,item.path(),i)));
            }return List.copyOf(leaves);
        }
        private void stageStorageCustody(int index,AccessPlan p,Value value,boolean read,List<CellValue> stagedValues){
            if(!registeredStorage(p))return;List<ScopeLeaf> leaves=storageScopeLeaves(value);
            if(!value.type().linear()&&leaves.isEmpty())return;
            Scope stored=storageScope(p),from=read?stored:scope,to=read?scope:stored;
            if(p.descriptor.allocation.kind==AllocationKind.TLS&&(stored.kind()!=ScopeKind.THREAD||stored.actor().worker()!=scope.actor().worker())
                    ||p.descriptor.allocation.kind==AllocationKind.STATIC&&stored.kind()!=ScopeKind.MODULE)
                throw trap("REFERENCE_LIFETIME_FAILURE","Actual registered storage scope differs");
            if(read&&value.type().linear()){TypedCell selected=cell(index);if(selected==null||!stored.equals(selected.owner()))throw trap("REFERENCE_OWNERSHIP_FAILURE","Actual stored linear owner scope differs");}
            if(storageTransfers.containsKey(index))throw invalid("Duplicate registered storage custody");
            ContentRef admitted=null;HandoffReservation forest=null;List<R8ReferenceContainedCustody.RawGrant> rawGrants=new ArrayList<>();
            if(!from.equals(to)){
                admitted=proof(authority.storageCustody(step,scope,p.descriptor.snapshot(),p.extent,from,to,value,read));
                List<Protected> roots=storageOwnedRoots(value);
                List<ViewSource> references=new ArrayList<>();List<ContentRef> rawProofs=new ArrayList<>();
                synchronized(lock){validateStorageRoots(p,roots,from,read);}
                for(ScopeLeaf leaf:leaves){checkpoint.check();TypedCell actualSource=null;Extent selected;
                    if(read)synchronized(lock){Allocation container=p.descriptor.allocation;List<PathStep> path=append(p.path,leaf.path());for(TypedCell candidate:container.cells.values())if(candidate.state()==CellState.VALID&&candidate.path().equals(path)&&candidate.type().equals(leaf.value().type())&&Objects.equals(candidate.value(),leaf.value())){if(actualSource!=null)throw invalid("Ambiguous actual registered storage leaf");actualSource=candidate;}
                        if(actualSource==null||actualSource.generation()!=container.generation||!p.extent.encloses(actualSource.extent())||!actualSource.initialized()||!initialized(container.initialized,actualSource.extent()))throw trap("INVALID_DESCRIPTOR","Exact registered source leaf is outside initialized selected extent");selected=actualSource.extent();}
                    else{CellValue exact=stagedValues.stream().filter(c->c.path().equals(leaf.path())&&c.type().equals(leaf.value().type())&&Objects.equals(c.value(),leaf.value())).findFirst().orElseThrow(()->invalid("Exact encoded registered destination leaf unavailable"));BigInteger lower=p.extent.lower().add(exact.relativeOffset());selected=new Extent(lower,lower.add(exact.length()));}
                    var storage=new R8ReferenceContainedCustody.StoragePath(scope,p.descriptor.snapshot(),p.extent,selected,leaf.path(),read,actualSource==null?null:actualSource.cellId());
                    if(leaf.value() instanceof RawPointer raw){var request=new R8ReferenceContainedCustody.RawRequest(from,to,raw,storage,admitted);var grant=authority.storageRawTransfer(step,request);
                        if(grant==null||!request.equals(grant.request()))throw unavailable("Exact registered raw-bits scope grant unavailable");rawProofs.addAll(List.of(proof(grant.sourcePermission()),proof(grant.recipientPermission()),proof(grant.authority())));rawGrants.add(grant);continue;}
                    Protected ref=(Protected)leaf.value();synchronized(lock){Descriptor actual=descriptor(ref);references.add(new ViewSource(read?p.descriptor.allocation:null,actualSource,ref,actual,actual.allocation.epoch,storage));}
                }
                if(!roots.isEmpty()||!references.isEmpty()||!rawProofs.isEmpty())forest=reserveOwnerForest(step,from,to,roots,Map.of(),admitted,false,references,rawProofs);
            }
            StorageTransfer transfer=new StorageTransfer(index,from,to,value,read,admitted,forest,List.copyOf(rawGrants));storageTransfers.put(index,transfer);
            if(forest!=null)synchronized(lock){exactStorageOwners(forest.owners(),from);}
        }
        private List<Protected> storageOwnedRoots(Value root){
            List<Protected> owners=new ArrayList<>();ArrayDeque<Value> pending=new ArrayDeque<>();pending.push(root);
            while(!pending.isEmpty()){
                checkpoint.check();Value value=pending.pop();
                if(managedOwner(value))owners.add((Protected)value);
                else if(value instanceof Protected p&&p.type().linear()&&p.type().kind()!=TypeKind.REFERENCE)
                    throw invalid("Nonmemory linear carrier cannot enter registered typed storage");
                else for(Value child:ownerChildren(value))pending.push(child);
            }return List.copyOf(owners);
        }
        private void validateStorageRoots(AccessPlan p,List<Protected> roots,Scope source,boolean read){
            Set<BigInteger> seen=new HashSet<>();for(Protected root:roots){
                BigInteger identity=root.identity().descriptorId();if(!seen.add(identity))throw trap("REFERENCE_OWNERSHIP_FAILURE","Duplicate stored owner root");
                int found=0;for(Allocation a:allocations.values())for(TypedCell cell:a.cells.values()){
                    if(cell.state()!=CellState.VALID||!(cell.value() instanceof Protected current)||!current.identity().descriptorId().equals(identity))continue;
                    if(a.state==AllocationState.UNKNOWN)throw unavailable("Actual stored owner path unresolved");
                    if(!read||a!=p.descriptor.allocation||!p.extent.encloses(cell.extent())||!prefix(p.path,cell.path())||!source.equals(cell.owner()))
                        throw trap("REFERENCE_OWNERSHIP_FAILURE","Actual root is already stored under another owner path");
                    found++;
                }
                if(read&&found!=1)throw trap("REFERENCE_OWNERSHIP_FAILURE","Exact stored owner leaf unavailable");
            }
        }
        private List<PreparedStorage> prepareStorageForests(){
            List<PreparedStorage> out=new ArrayList<>();Set<Long> allocationsSeen=new HashSet<>();
            for(StorageTransfer transfer:storageTransfers.values()){
                if(transfer.forest()==null){out.add(new PreparedStorage(transfer,List.of(),List.of(),null));continue;}
                HandoffReservation reservation=transfer.forest();exactStorageOwners(reservation.owners(),transfer.from());
                validateStorageRoots(plans.get(transfer.index()),storageOwnedRoots(transfer.original()),transfer.from(),transfer.read());
                AccessPlan access=plans.get(transfer.index());for(MovingView view:reservation.views())if(view.request().storage()!=null)verifyStoragePath(transfer,access,view.request().storage());
                for(var raw:transfer.rawGrants())verifyStoragePath(transfer,access,raw.request().storage());
                for(MovingOwner owner:reservation.owners())if(!allocationsSeen.add(owner.descriptor().allocation.id))
                    throw trap("REFERENCE_OWNERSHIP_FAILURE","One allocation appears in more than one storage custody transfer");
                List<PreparedOwner> owners=prepareOwnerForest(reservation.owners(),transfer.from(),transfer.to(),Map.of());
                List<PreparedView> views=prepareContainedViews(reservation);
                List<Map<String,Object>> containedRaw=prepareContainedRaw(reservation);
                ContentRef prepared=retain("STORAGE_CUSTODY_PREPARED",Json.obj("source",scopeWire(transfer.from()),"recipient",scopeWire(transfer.to()),
                        "slot",Integer.toString(transfer.index()),"admission",transfer.authority().wire(),
                        "authority_refs",reservation.proofs().stream().map(ContentRef::wire).toList(),
                        "owners",owners.stream().map(o->Json.obj("old",o.old().old().identity().descriptorId().toString(),"new",Long.toString(o.dynamicId()!=0?o.dynamicId():o.next().id))).toList(),
                        "contained_references",views.stream().map(R8MemoryState::viewEvidence).toList(),"raw_bits_scope",transfer.rawGrants().stream().map(R8MemoryState::rawStorageEvidence).toList(),"contained_raw_bits",containedRaw,"borrow_groups",reservation.borrowGroups().stream().map(R8MemoryState::borrowGroupEvidence).toList()));
                out.add(new PreparedStorage(transfer,owners,views,prepared));
            }return List.copyOf(out);
        }
        private void verifyStoragePath(StorageTransfer transfer,AccessPlan access,R8ReferenceContainedCustody.StoragePath path){
            if(!path.executing().equals(scope)||!path.storage().equals(access.descriptor.snapshot())||!path.selected().equals(access.extent)||path.read()!=transfer.read())throw unavailable("Actual registered storage custody route changed before publication");
            if(path.read()){
                TypedCell source=access.descriptor.allocation.cells.get(path.sourceCell());if(source==null||source.state()!=CellState.VALID||!source.path().equals(append(access.path,path.path()))||!source.extent().equals(path.leaf())||!source.initialized())throw unavailable("Actual registered source cell path changed before publication");
            }else{Staged staged=writes.get(transfer.index());if(staged==null||staged.values().stream().noneMatch(c->c.path().equals(path.path())&&path.leaf().lower().equals(access.extent.lower().add(c.relativeOffset()))&&path.leaf().length().equals(c.length())))throw unavailable("Actual registered destination leaf path changed before publication");}
        }
        private void publishStorageForests(List<PreparedStorage> prepared,Map<Allocation,Map<Long,TypedCell>> updated,List<R8ManagedMeter.Charge> released){
            for(PreparedStorage item:prepared){
                StorageTransfer transfer=item.transfer();IdentityHashMap<Protected,Protected> replacements=new IdentityHashMap<>();
                if(!item.owners().isEmpty()){
                    commitTransferredIdentities(item.owners(),transfer.to(),item.prepared(),replacements,released);
                }
                PublishedViews published=commitContainedViews(item.views(),item.prepared(),released);
                List<Descriptor> successors=new ArrayList<>();for(PreparedOwner owner:item.owners())successors.add(owner.next());for(PreparedView view:item.views())successors.add(view.next());custodySuccessors.put(transfer.index(),List.copyOf(successors));
                if(!item.owners().isEmpty())rewriteTransferredCells(item.owners(),replacements,published.contained(),transfer.to());
                Map<List<PathStep>,Protected> roots=published.roots();boolean changed=!replacements.isEmpty()||!roots.isEmpty();
                Value result=changed?rewriteStoredValue(transfer.original(),List.of(),replacements,roots):transfer.original();storageResults.put(transfer.index(),result);
                if(transfer.read()||!changed)continue;
                Staged old=writes.get(transfer.index());byte[] bytes=old.bytes().bytes();List<CellValue> cells=new ArrayList<>();
                for(CellValue cell:old.values()){
                    Value actual=rewriteStoredValue(cell.value(),cell.path(),replacements,roots);
                    if(cell.value() instanceof Protected previous&&actual!=previous){
                        BigInteger bits=((Protected)actual).identity().descriptorId();int offset=cell.relativeOffset().intValueExact();
                        for(int i=0;i<8;i++)bytes[offset+i]=bits.shiftRight(i*8).byteValue();
                    }
                    cells.add(new CellValue(cell.type(),cell.path(),cell.relativeOffset(),cell.length(),actual));
                }
                writes.put(transfer.index(),new Staged(new ByteSlice(bytes,old.bytes().initialized()),List.copyOf(cells),true));
                AccessPlan plan=plans.get(transfer.index());Map<Long,TypedCell> rows=updated.get(plan.descriptor.allocation);
                rows.replaceAll((id,cell)->{
                    if(cell.state()!=CellState.VALID||!plan.extent.encloses(cell.extent())||!prefix(plan.path,cell.path()))return cell;
                    Value actual=rewriteStoredValue(cell.value(),cell.path().subList(plan.path.size(),cell.path().size()),replacements,roots);
                    return new TypedCell(cell.cellId(),cell.allocationId(),cell.generation(),cell.type(),cell.path(),cell.extent(),cell.state(),cell.initialized(),cell.owner(),actual);
                });
            }
        }
        private void finishStorageForests(List<PreparedStorage> prepared,ContentRef evidence){
            for(PreparedStorage item:prepared){HandoffReservation forest=item.transfer().forest();if(forest==null)continue;
                for(PreparedOwner owner:item.owners())if(owner.dynamicId()==0)owner.next().charge=charge(forest.held(),owner.metadata(),evidence);
                else{long refBytes=refMeta(owner.next().view!=null);owner.next().charge=charge(forest.held(),refBytes,evidence);DynamicEntry current=dynamicById.get(owner.dynamicId());dynamicById.put(owner.dynamicId(),new DynamicEntry(current.descriptor(),current.backing(),charge(forest.held(),owner.metadata()-refBytes,evidence)));}
                for(PreparedView view:item.views())view.next().charge=charge(forest.held(),view.metadata(),evidence);
                finish(forest.held(),evidence);for(var scratch:forest.scratch())finish(scratch,evidence);
            }
        }
        private void holdStorageForests(List<PreparedStorage> prepared){
            synchronized(lock){for(PreparedStorage item:prepared){for(PreparedOwner owner:item.owners())owner.next().unknown=true;for(PreparedView view:item.views())view.next().unknown=true;}
                for(StorageTransfer transfer:storageTransfers.values())if(transfer.forest()!=null)markForestUnknown(transfer.forest());}
            for(StorageTransfer transfer:storageTransfers.values())if(transfer.forest()!=null){unknown(transfer.forest().held(),"reference_storage_custody_unresolved");for(var scratch:transfer.forest().scratch())unknown(scratch,"reference_storage_custody_unresolved");}
        }
        void stageRetireManaged(int index){
            AccessPlan p=plan(index);TypedCell root=cell(index);if(root==null||root.value()==null)throw invalid("Managed retirement requires exact live cell");
            ArrayDeque<Value> work=new ArrayDeque<>();work.push(root.value());
            while(!work.isEmpty()){
                Value v=work.pop();checkpoint.check();
                if(v instanceof R8LogicalValue.Sequence sequence){for(Value child:sequence.values())work.push(child);}
                else if(v instanceof R8LogicalValue.Union union)work.push(union.payload());
                else if(v instanceof R8LogicalValue.Variant variant){if(variant.payload()!=null)work.push(variant.payload());}
                else if(v instanceof Protected protectedValue){
                    if(v.type().kind()==TypeKind.DYNAMIC_ARRAY){
                        DynamicEntry entry=dynamicEntry(protectedValue);Allocation a=entry.backing.descriptor.allocation;
                        prepareRetirement(a);retireDynamicIds.add(protectedValue.identity().descriptorId().longValueExact());
                        synchronized(lock){for(TypedCell c:a.cells.values())if(c.path().size()==1&&c.state()==CellState.VALID&&c.value()!=null)work.push(c.value());}
                    }else if(v.type().kind()==TypeKind.REFERENCE&&v.type().field("ownership").equals("OWNER")){
                        Descriptor d;synchronized(lock){d=descriptor(protectedValue);}
                        prepareRetirement(d.allocation);
                    }else if(!v.type().copyable())throw trap("REFERENCE_OWNERSHIP_FAILURE","Selected value requires explicit non-managed effect or release");
                }
            }
            if(!moves.add(index))throw invalid("Selected path already staged");
        }
        private void prepareRetirement(Allocation a){
            AllocationSnapshot snapshot;
            synchronized(lock){if(retirements.contains(a))return;checkRetirable(a,scope,true);snapshot=a.snapshot();}
            proof(authority.retire(step,scope,snapshot));
            synchronized(lock){checkRetirable(a,scope,true);attach(a);retirements.add(a);}
        }
        private void attach(Allocation a){
            if(a.transactions.contains(this))return;
            if(a.pins!=0)throw unavailable("Allocation has an active unrelated pin");
            if(attachedPins.add(a)){a.transactions.add(this);a.pins++;}
        }
        void stageDynamic(BackingHandle backing,Type arrayType,BigInteger length,BigInteger capacity,Protected original,boolean replaceBacking){
            active();actual(graph,arrayType);
            if(dynamic!=null||arrayType.kind()!=TypeKind.DYNAMIC_ARRAY||!arrayType.elementTypeId().equals(backing.elementType().id())
                    ||!isU64(length)||!isU64(capacity)||length.compareTo(capacity)>0)throw invalid("Exact dynamic owner transition differs");
            BigInteger required=capacity.multiply(layouts.get(backing.elementType().id()).stride());
            if(!required.equals(backing.size()))throw invalid("Exact dynamic backing extent differs");
            DynamicEntry old=original==null?null:dynamicEntry(original);
            if(old!=null&&replaceBacking==(old.backing.descriptor.allocation==backing.descriptor.allocation))throw invalid("Dynamic backing generation transition differs");
            synchronized(lock){
                descriptor(backing);Allocation a=backing.descriptor.allocation;
                if(!sameActor(a.owner,scope)||a.share!=ShareMode.EXCLUSIVE||!a.leases.isEmpty()||!a.externalPins.isEmpty())
                    throw trap("REFERENCE_OWNERSHIP_FAILURE","Dynamic owner transition requires the actual unleased exclusive backing");
                attach(a);
            }
            if(old!=null&&replaceBacking)prepareRetirement(old.backing.descriptor.allocation);
            long metadata=add(meta("DescriptorHeader"),meta("DynamicArrayPayload"),meta("IdentityRecord"),meta("SliceDescriptor"));
            R8ManagedMeter.Reservation r=reserve(step,metadata);dynamic=new DynamicChange(backing,arrayType,length,capacity,old,replaceBacking,r,metadata);
        }
        Protected dynamicResult(){if(!committed||dynamicResult==null)throw unavailable("Actual committed dynamic successor unavailable");return dynamicResult;}
        private boolean selectedByMove(Allocation a,TypedCell cell){
            return moves.stream().map(plans::get).anyMatch(p->p.descriptor.allocation==a&&prefix(p.path,cell.path())&&p.extent.encloses(cell.extent()));
        }
        private boolean affected(AccessPlan plan,TypedCell cell,boolean typed){
            return plan.extent.overlaps(cell.extent())||typed&&(prefix(plan.path,cell.path())||prefix(cell.path(),plan.path))
                    &&(plan.extent.encloses(cell.extent())||cell.extent().encloses(plan.extent));
        }
        private boolean affectedWrite(AccessPlan plan,TypedCell cell,Staged staged){
            if(staged.typed)return affected(plan,cell,true);
            Extent actual=new Extent(plan.extent.lower(),plan.extent.lower().add(BigInteger.valueOf(staged.bytes.bytes.length)));
            return actual.overlaps(cell.extent());
        }
        private void preflightWrites(){
            for(var entry:writes.entrySet()){
                AccessPlan p=plans.get(entry.getKey());Staged staged=entry.getValue();
                for(TypedCell old:p.descriptor.allocation.cells.values()){
                    if(old.state()==CellState.VALID&&old.type().linear()&&affectedWrite(p,old,staged)
                            &&!selectedByMove(p.descriptor.allocation,old)&&(!staged.typed||!prefix(old.path(),p.path())))
                        throw trap("REFERENCE_OWNERSHIP_FAILURE","Typed/raw overwrite would discard a live owner");
                    if(old.state()==CellState.VALID&&old.type().linear()&&affectedWrite(p,old,staged)
                            &&old.path().equals(p.path)&&!selectedByMove(p.descriptor.allocation,old))
                        throw trap("REFERENCE_OWNERSHIP_FAILURE","Whole live owner overwrite requires explicit move or managed retirement");
                }
            }
        }
        private Map<Allocation,Map<Long,TypedCell>> prepareCells(){
            Map<Allocation,Map<Long,TypedCell>> updated=new LinkedHashMap<>();
            for(int index:moves){
                AccessPlan p=plans.get(index);Map<Long,TypedCell> cells=updated.computeIfAbsent(p.descriptor.allocation,a->new LinkedHashMap<>(a.cells));
                cells.replaceAll((id,old)->old.state()==CellState.VALID&&affected(p,old,true)?changed(old,CellState.MOVED):old);
            }
            for(var entry:writes.entrySet()){
                AccessPlan p=plans.get(entry.getKey());Staged staged=entry.getValue();Allocation a=p.descriptor.allocation;
                Map<Long,TypedCell> cells=updated.computeIfAbsent(a,key->new LinkedHashMap<>(key.cells));
                cells.replaceAll((id,old)->old.state()==CellState.VALID&&affectedWrite(p,old,staged)?changed(old,CellState.INVALIDATED):old);
                for(CellValue value:staged.values){
                    BigInteger from=p.extent.lower().add(value.relativeOffset());long id=id();
                    TypedCell actual=new TypedCell(id,a.id,a.generation,value.type(),append(p.path,value.path()),new Extent(from,from.add(value.length())),
                            CellState.VALID,true,value.type().linear()?storageScope(p):null,value.value());
                    cells.put(id,actual);
                }
            }
            return updated;
        }
        private TypedCell changed(TypedCell old,CellState state){
            return new TypedCell(old.cellId(),old.allocationId(),old.generation(),old.type(),old.path(),old.extent(),state,false,null,old.value());
        }
        private void applyBytes(){
            for(int index:moves){
                AccessPlan p=plans.get(index);p.descriptor.allocation.initialized.clear(Math.toIntExact(bytes(p.extent.lower())),Math.toIntExact(bytes(p.extent.upper())));
            }
            for(var entry:writes.entrySet()){
                AccessPlan p=plans.get(entry.getKey());ByteSlice s=entry.getValue().bytes;Allocation a=p.descriptor.allocation;
                int from=Math.toIntExact(bytes(p.extent.lower())),n=s.bytes.length;
                System.arraycopy(s.bytes,0,a.backing,from,n);a.initialized.clear(from,from+n);
                for(int i=s.initialized.nextSetBit(0);i>=0;i=s.initialized.nextSetBit(i+1))a.initialized.set(from+i);
            }
        }
        TransitionReceipt commit(){
            boolean shared=storageTransfers.values().stream().anyMatch(t->t.forest()!=null&&t.forest().shared());
            if(shared){if(concurrency==null)throw unavailable("Actual contained storage custody shared gate unavailable");synchronized(concurrency.managedGate()){return commitUnderGate();}}
            return commitUnderGate();
        }
        private TransitionReceipt commitUnderGate(){
            active();if(preflight==null)throw unavailable("Actual memory preflight unavailable");
            List<R8ManagedMeter.Charge> released=new ArrayList<>();long newDynamicId=0;boolean changed=false;List<PreparedStorage> preparedStorage=List.of();
            try{
                synchronized(lock){
                    open();
                    for(AccessPlan p:plans)if(!p.descriptor.live||p.descriptor.allocation.state!=AllocationState.LIVE||p.descriptor.allocation.epoch!=p.epoch)
                        throw unavailable("Actual pinned memory state changed");
                    preflightWrites();preparedStorage=prepareStorageForests();Map<Allocation,Map<Long,TypedCell>> updated=prepareCells();
                    if(dynamic!=null){descriptor(dynamic.backing());if(dynamic.old()!=null&&dynamicById.get(dynamic.old().descriptor().identity().descriptorId().longValueExact())!=dynamic.old())throw trap("INVALID_DESCRIPTOR","Dynamic original already consumed");newDynamicId=id();}
                    changed=true;publishStorageForests(preparedStorage,updated,released);
                    applyBytes();updated.forEach((allocation,cells)->{allocation.cells=cells;allocation.epoch++;});
                    for(long oldId:retireDynamicIds){
                        DynamicEntry old=dynamicById.remove(oldId);if(old==null)throw invalid("Dynamic owner retirement differs");
                    }
                    if(dynamic!=null&&dynamic.old()!=null)dynamicById.remove(dynamic.old().descriptor().identity().descriptorId().longValueExact());
                    for(Allocation a:retirements){
                        a.state=AllocationState.RETIRED;a.epoch++;a.backing=null;a.initialized.clear();
                        descriptors.values().stream().filter(d->d.allocation==a).forEach(d->d.live=false);
                        a.cells.replaceAll((id,old)->changed(old,CellState.INVALIDATED));
                        if(a.backingCharge!=null)released.add(a.backingCharge);
                    }
                }
                Map<Integer,BigInteger> actualWrites=new LinkedHashMap<>();
                for(int index:moves){observedReads.add(index);actualWrites.put(index,plans.get(index).extent.length());}
                writes.forEach((index,staged)->actualWrites.put(index,BigInteger.valueOf(staged.bytes.bytes.length)));
                terminal=retain("COMMITTED",Json.obj("step",Long.toString(step.admissionOrdinal),"actor",scopeWire(scope),"preflight_ref",preflight.wire(),
                        "writes",writes.keySet().stream().map(Object::toString).toList(),"moves",moves.stream().map(Object::toString).toList(),
                        "ordinary_reads",observedReads.stream().map(Object::toString).toList(),"ordinary_write_extents",actualWrites.entrySet().stream().map(e->Json.obj("slot",e.getKey().toString(),"size",e.getValue().toString())).toList(),
                        "retired_allocations",retirements.stream().map(a->Long.toString(a.id)).toList(),
                        "storage_custody",preparedStorage.stream().map(p->Json.obj("slot",Integer.toString(p.transfer().index()),
                                "source",scopeWire(p.transfer().from()),"recipient",scopeWire(p.transfer().to()),"authority",option(p.transfer().authority()==null?null:p.transfer().authority().wire()),"prepared",option(p.prepared()==null?null:p.prepared().wire()))).toList(),
                        "dynamic_successor",option(dynamic==null?null:Long.toString(newDynamicId))));
                if(raceBatch!=null)concurrency.finishOrdinary(raceBatch,new LinkedHashSet<>(observedReads),actualWrites,terminal);
                if(concurrency!=null)for(Allocation retired:retirements)concurrency.retireOrdinaryAllocation(retired.id,retired.generation,terminal);
                if(initialScratch>0){R8ManagedMeter.Charge temp=charge(initialReservation,initialScratch,terminal);meter.releaseConfirmed(temp,terminal.artifactId());}
                finish(initialReservation,terminal);
                for(Hold hold:holds){
                    R8ManagedMeter.Charge actual=charge(hold.reservation(),hold.amount(),terminal);
                    finish(hold.reservation(),terminal);
                    if(!hold.permanent())meter.releaseConfirmed(actual,terminal.artifactId());
                }
                if(dynamic!=null){
                    R8ManagedMeter.Charge c=charge(dynamic.reservation(),dynamic.metadata(),terminal);finish(dynamic.reservation(),terminal);
                    synchronized(lock){
                        Allocation a=dynamic.backing().descriptor.allocation;ProtectedIdentity identity=new ProtectedIdentity(store.identity().runId(),BigInteger.valueOf(newDynamicId),"dynamic-"+newDynamicId,
                                BigInteger.valueOf(a.generation),"alloc-"+a.id,ZERO,Long.toString(scope.actor().actorId()),dynamic.length(),dynamic.capacity(),terminal);
                        pendingDynamic.put(newDynamicId,identity);dynamicResult=protectedValue(dynamic.type(),identity,R8MemoryState.this);
                        dynamicById.put(newDynamicId,new DynamicEntry(dynamicResult,dynamic.backing(),c));pendingDynamic.remove(newDynamicId);
                    }
                }
                synchronized(lock){finishStorageForests(preparedStorage,terminal);}
                for(R8ManagedMeter.Charge retired:released)meter.releaseConfirmed(retired,terminal.artifactId());
                synchronized(lock){unpin();committed=true;closed=true;}
                return new TransitionReceipt(R8MemoryState.this,step,scope,preflight,terminal,true,observationOrdinal(preflight),observationOrdinal(terminal));
            }catch(RuntimeException|OutOfMemoryError failure){
                if(changed){
                    if(raceBatch!=null)try{concurrency.unknownOrdinary(raceBatch,terminal==null?preflight:terminal);}catch(RuntimeException observationFailure){failure.addSuppressed(observationFailure);}
                    synchronized(lock){for(AccessPlan p:plans)p.descriptor.allocation.state=AllocationState.UNKNOWN;for(Allocation a:attachedPins)a.state=AllocationState.UNKNOWN;poisoned=true;}
                    holdStorageForests(preparedStorage);
                    unknown(initialReservation,"reference_memory_transaction_unresolved");
                    for(Hold h:holds)unknown(h.reservation(),"reference_memory_transaction_unresolved");
                    if(dynamic!=null)unknown(dynamic.reservation(),"reference_dynamic_result_unresolved");
                    closed=true;
                }
                throw failure;
            }
        }
        @Override public void close(){
            if(closed)return;closed=true;synchronized(lock){unpin();}
            try{
                terminal=retain(observedReads.isEmpty()?"NOT_STARTED":"READS_OBSERVED_NO_WRITE",Json.obj("step",Long.toString(step.admissionOrdinal),"preflight_ref",preflight.wire(),
                        "ordinary_reads",observedReads.stream().map(Object::toString).toList()));
                if(raceBatch!=null)concurrency.finishOrdinary(raceBatch,new LinkedHashSet<>(observedReads),Map.of(),terminal);
                finish(initialReservation,terminal);for(Hold hold:holds)finish(hold.reservation(),terminal);
                for(StorageTransfer transfer:storageTransfers.values())if(transfer.forest()!=null){finish(transfer.forest().held(),terminal);for(var scratch:transfer.forest().scratch())finish(scratch,terminal);}
                if(dynamic!=null)finish(dynamic.reservation(),terminal);
            }catch(RuntimeException failure){
                for(StorageTransfer transfer:storageTransfers.values())if(transfer.forest()!=null){unknown(transfer.forest().held(),"reference_storage_preflight_unresolved");for(var scratch:transfer.forest().scratch())unknown(scratch,"reference_storage_preflight_unresolved");}
                unknown(initialReservation,"reference_unused_reservation_unresolved");
                for(Hold hold:holds)unknown(hold.reservation(),"reference_unused_reservation_unresolved");
                if(dynamic!=null)unknown(dynamic.reservation(),"reference_unused_reservation_unresolved");throw failure;
            }
        }
    }
    static final class TransitionReceipt {
        private final R8MemoryState owner;private final Step step;private final Scope scope;private final ContentRef preflight,terminal;private final boolean completed;
        private final long preflightOrdinal,terminalOrdinal;
        private TransitionReceipt(R8MemoryState owner,Step step,Scope scope,ContentRef preflight,ContentRef terminal,boolean completed,long preflightOrdinal,long terminalOrdinal){
            this.owner=owner;this.step=step;this.scope=scope;this.preflight=preflight;this.terminal=terminal;this.completed=completed;
            this.preflightOrdinal=preflightOrdinal;this.terminalOrdinal=terminalOrdinal;
        }
        Step step(){return step;}Scope scope(){return scope;}ContentRef preflight(){return preflight;}ContentRef terminal(){return terminal;}boolean completed(){return completed;}
        boolean orderedWith(StateSnapshot before,StateSnapshot after){
            return before!=null&&after!=null&&before.owner==owner&&after.owner==owner&&before.step==step&&after.step==step
                    &&before.ordinal<preflightOrdinal&&preflightOrdinal<terminalOrdinal&&terminalOrdinal<after.ordinal;
        }
    }

    private void checkRetirable(Allocation a,Scope scope,boolean managedChildren){
        boolean tls=a.kind==AllocationKind.TLS&&a.owner.actor().worker()==scope.actor().worker();
        if(a.state!=AllocationState.LIVE||!sameActor(a.owner,scope)&&!tls||a.share!=ShareMode.EXCLUSIVE)throw trap("REFERENCE_OWNERSHIP_FAILURE","Actual allocation owner not exclusively live");
        if(a.leases.stream().map(leases::get).anyMatch(l->l!=null&&l.active)||a.externalPins.stream().anyMatch(Pin::live))
            throw trap("REFERENCE_BORROW_CONFLICT","Live lease or pin prevents retirement");
        if(!managedChildren&&a.cells.values().stream().anyMatch(c->c.state()==CellState.VALID&&c.type().linear()))
            throw trap("REFERENCE_OWNERSHIP_FAILURE","Live stored owner prevents free");
    }
    private void freeObject(Step step,Scope scope,Object reference,AllocationKind expected,ContentRef regionProof){
        checkScope(step,scope);Descriptor d;AllocationSnapshot snapshot;
        synchronized(lock){
            open();d=descriptor(reference);Allocation a=d.allocation;
            if(a.kind!=expected||d.leaseId!=0||d.offset.signum()!=0||!d.bounds.equals(new Extent(ZERO,a.size))
                    ||!d.internal&&!d.type.field("ownership").equals("OWNER")||a.pins!=0)throw trap("INVALID_ALLOCATION","Free requires actual whole exclusive owner");
            checkRetirable(a,scope,false);snapshot=a.snapshot();
        }
        ContentRef allowed=expected==AllocationKind.EXTERN_REGION?proof(authority.externalRetirement(step,scope,snapshot,regionProof)):proof(authority.retire(step,scope,snapshot));
        R8ManagedMeter.Reservation reservation=reserve(step,meta("FreeIntervalRecord"));
        boolean changed=false;
        try{
            synchronized(lock){
                open();Allocation a=d.allocation;if(a.pins!=0)throw trap("REFERENCE_BORROW_CONFLICT","Active memory pin");
                checkRetirable(a,scope,false);a.state=AllocationState.RETIRED;a.epoch++;a.backing=null;a.initialized.clear();
                descriptors.values().stream().filter(ref->ref.allocation==a).forEach(ref->ref.live=false);changed=true;
            }
            ContentRef result=retainDirect(step,scope,"RETIRED",Json.obj("allocation",idWire(d.allocation.id,d.allocation.generation),"authority_ref",allowed.wire()));
            if(concurrency!=null)concurrency.retireOrdinaryAllocation(d.allocation.id,d.allocation.generation,result);
            R8ManagedMeter.Charge meta=charge(reservation,meta("FreeIntervalRecord"),result);finish(reservation,result);
            if(d.allocation.backingCharge!=null)meter.releaseConfirmed(d.allocation.backingCharge,result.artifactId());
        }catch(RuntimeException failure){
            if(changed){synchronized(lock){d.allocation.state=AllocationState.UNKNOWN;}unknown(reservation,"reference_retirement_unresolved");}
            else {ContentRef result=retain("NOT_STARTED",Json.obj("step",Long.toString(step.admissionOrdinal)));finish(reservation,result);}
            throw failure;
        }
    }
    void free(Step step,Scope scope,Protected owner){freeObject(step,scope,owner,AllocationKind.HEAP,null);}
    void freeBacking(Step step,Scope scope,BackingHandle backing){freeObject(step,scope,backing,AllocationKind.HEAP,null);}

    void retireFrameOrModule(Step step,Scope scope,Protected reference,AllocationKind kind){
        if(!Set.of(AllocationKind.STACK,AllocationKind.STATIC,AllocationKind.TLS).contains(kind))throw invalid("Not frame/module/thread allocation");
        freeObject(step,scope,reference,kind,null);
    }

    Protected deriveReference(Step step,Scope scope,Protected base,Type target,BigInteger offset,Extent bounds,LogicalView view,List<PathStep> path){
        checkScope(step,scope);actual(graph,target);Descriptor old;ReferenceSnapshot observed;
        synchronized(lock){
            open();old=descriptor(base);
            if(!sameActor(old.holder,scope)||!old.bounds.encloses(bounds)||!isU64(offset)||offset.compareTo(bounds.lower())<0||offset.compareTo(bounds.upper())>0
                    ||!narrower(old.rights,rights(target)))throw trap("STALE_OR_OUT_OF_BOUNDS_REFERENCE","Derived reference exceeds actual source bounds or rights");
            if(target.field("ownership").equals("OWNER"))throw trap("REFERENCE_OWNERSHIP_FAILURE","Ordinary reference derivation cannot duplicate owner");
            if(old.type.field("ownership").equals("SHARED_SYNC")&&(!target.field("ownership").equals("NONOWNING")||R8TypedCore.bool(target.definition(),"nullable")))
                throw trap("REFERENCE_OWNERSHIP_FAILURE","Shared control requires exact nonowner scoped view");
            observed=old.snapshot();
        }
        ContentRef allowed=proof(authority.derive(step,scope,observed,target,bounds,offset));
        long chargeBytes=refMeta(view!=null);R8ManagedMeter.Reservation reservation=reserve(step,chargeBytes);Descriptor d=null;
        try{
            synchronized(lock){
                if(descriptor(base)!=old)throw unavailable("Actual source reference changed");
                BigInteger alignment=old.effectiveAlignment.min(layouts.get(target.referentTypeId()).alignment());
                d=new Descriptor(id(),target,old.allocation,offset,bounds,rights(target),scope,old.leaseId,view,append(old.path,path),alignment,false);
                descriptors.put(d.id,d);
            }
            ContentRef evidence=retainDirect(step,scope,"REFERENCE_DERIVED",Json.obj("reference",referenceWire(d),"source_descriptor",Long.toString(old.id),"authority_ref",allowed.wire()));
            d.charge=charge(reservation,chargeBytes,evidence);finish(reservation,evidence);return issue(d,evidence);
        }catch(RuntimeException failure){
            if(d!=null){synchronized(lock){d.unknown=true;}unknown(reservation,"reference_derivation_unresolved");}
            else {ContentRef result=retain("NOT_STARTED",Json.obj("step",Long.toString(step.admissionOrdinal)));finish(reservation,result);}throw failure;
        }
    }
    Protected borrow(Step step,Scope scope,Protected source,Type target,Scope holder,LeaseAccess mode){
        return borrowRecord(step,scope,source,target,holder,mode,null,null,null,List.of());
    }
    Protected shareSync(Step step,Scope scope,Protected source,Type target,Scope holder,String syncBinding){
        if(syncBinding==null||syncBinding.isBlank())throw invalid("Exact shared sync binding required");
        if(concurrency==null)throw unavailable("Actual shared race/HB ledger unavailable");
        synchronized(lock){if(descriptor(source).allocation.kind==AllocationKind.TLS)throw trap("REFERENCE_OWNERSHIP_FAILURE","TLS storage is thread-affine");}
        return borrowRecord(step,scope,source,target,holder,LeaseAccess.SHARED_SYNC,syncBinding,null,null,List.of());
    }
    Protected borrowBacking(Step step,Scope scope,BackingHandle source,Type target,BigInteger index,BigInteger count,Scope holder,LeaseAccess mode){
        if(!isU64(index)||!isU64(count)||index.compareTo(count)>=0)throw trap("INDEX_RANGE","Dynamic logical element index outside initialized length");
        synchronized(lock){
            descriptor(source);
            if(dynamicById.values().stream().noneMatch(entry->entry.backing()==source&&count.equals(entry.descriptor().identity().length())))
                throw trap("INVALID_DESCRIPTOR","Actual dynamic array length or backing identity differs");
        }
        BigInteger stride=layouts.get(source.elementType().id()).stride(),offset=index.multiply(stride),size=layouts.get(source.elementType().id()).size();
        return borrowRecord(step,scope,source,target,holder,mode,null,new Extent(offset,offset.add(size)),new LogicalView(1,source.elementType(),count,index,stride),List.of(new PathStep(PathKind.INDEX,null,index)));
    }

    private Protected borrowRecord(Step step,Scope scope,Object source,Type target,Scope holder,LeaseAccess access,String syncBinding,
                                   Extent selected,LogicalView view,List<PathStep> path){
        checkScope(step,scope);actual(graph,target);Descriptor old;Extent extent;ReferenceSnapshot observed;
        synchronized(lock){
            open();old=descriptor(source);String referent=old.internal?old.type.id():old.type.referentTypeId();
            if(target.kind()!=TypeKind.REFERENCE||!target.referentTypeId().equals(referent)||!sameActor(old.holder,scope))throw invalid("Exact borrowed reference TypeId differs");
            String ownership=target.field("ownership");
            if(access==LeaseAccess.READ&&(!ownership.equals("BORROW_READ")||!rights(target).equals("RO"))
                    ||access==LeaseAccess.WRITE&&(!ownership.equals("BORROW_WRITE")||!writable(rights(target))||!writable(old.rights))
                    ||access==LeaseAccess.SHARED_SYNC&&(!ownership.equals("SHARED_SYNC")||old.internal||!old.type.field("ownership").equals("OWNER")))
                throw invalid("Borrow/share qualifier differs");
            extent=selected==null?old.bounds:selected;
            if(!old.bounds.encloses(extent)||!narrower(old.rights,rights(target))||old.allocation.pins!=0)throw trap("REFERENCE_BORROW_CONFLICT","Borrow exceeds source extent or conflicts with pin");
            if(old.allocation.share!=ShareMode.EXCLUSIVE)throw trap("REFERENCE_BORROW_CONFLICT","Existing shared domain requires explicit scoped view");
            for(long id:old.allocation.leases){
                LeaseRecord l=leases.get(id);
                if(l!=null&&l.active&&l.bounds.overlaps(extent)&&!ancestorLease(leases,l.id,old.leaseId)
                        &&(access!=LeaseAccess.READ||l.access!=LeaseAccess.READ))throw trap("REFERENCE_BORROW_CONFLICT","Conflicting actual borrow");
            }
            observed=old.snapshot();
        }
        ContentRef allowed=proof(authority.borrow(step,scope,observed,holder,access,syncBinding));
        long metadata=add(leaseMeta(access==LeaseAccess.SHARED_SYNC),refMeta(view!=null));R8ManagedMeter.Reservation reservation=reserve(step,metadata);
        LeaseRecord lease=null;Descriptor d=null;
        try{
            synchronized(lock){
                if(descriptor(source)!=old||old.allocation.pins!=0)throw unavailable("Borrow source changed");
                lease=new LeaseRecord(id(),old.allocation,holder,extent,access,old.leaseId,syncBinding);
                leases.put(lease.id,lease);old.allocation.leases.add(lease.id);
                if(access==LeaseAccess.SHARED_SYNC){
                    old.allocation.share=switch(target.field("access_mode")){case "ATOMIC"->ShareMode.ATOMIC_ONLY;case "MUTEX_PROTECTED"->ShareMode.MUTEX_PROTECTED;default->throw invalid("Exact shared access mode required");};
                    old.allocation.syncBinding=syncBinding;
                }
                LogicalView actualView=view==null?null:new LogicalView(id(),view.elementType(),view.count(),view.index(),view.stride());
                BigInteger offset=selected==null?old.offset:extent.lower();
                d=new Descriptor(id(),target,old.allocation,offset,extent,rights(target),holder,lease.id,actualView,append(old.path,path),old.effectiveAlignment,false);
                descriptors.put(d.id,d);old.allocation.epoch++;
            }
            ContentRef evidence=retainDirect(step,scope,"LEASE_ADMITTED",Json.obj("reference",referenceWire(d),"lease_id",Long.toString(lease.id),"access",access.name(),"authority_ref",allowed.wire()));
            lease.charge=charge(reservation,leaseMeta(access==LeaseAccess.SHARED_SYNC),evidence);d.charge=charge(reservation,refMeta(view!=null),evidence);
            finish(reservation,evidence);return issue(d,evidence);
        }catch(RuntimeException failure){
            if(lease!=null){synchronized(lock){lease.unknown=true;old.allocation.state=AllocationState.UNKNOWN;}unknown(reservation,"reference_lease_admission_unresolved");}
            else{ContentRef ended=retain("NOT_STARTED",Json.obj("step",Long.toString(step.admissionOrdinal)));finish(reservation,ended);}
            throw failure;
        }
    }
    void releaseBorrow(Step step,Scope scope,Protected reference){
        checkScope(step,scope);LeaseRecord lease;List<ReferenceSnapshot> dependent;
        synchronized(lock){
            Descriptor d=descriptor(reference);lease=leases.get(d.leaseId);
            if(lease==null||!lease.active||lease.unknown||lease.pins!=0||!sameActor(lease.holder,scope))throw trap("REFERENCE_BORROW_CONFLICT","Actual lease not releasable");
            if(leases.values().stream().anyMatch(l->l.active&&l.parent==lease.id))throw trap("REFERENCE_BORROW_CONFLICT","Dependent lease still live");
            dependent=descriptors.values().stream().filter(r->r.live&&r.leaseId==lease.id).map(Descriptor::snapshot).toList();
        }
        ContentRef allowed=proof(authority.release(step,scope,lease.snapshot(),dependent));
        if(lease.access==LeaseAccess.SHARED_SYNC){
            R8ConcurrencyLedger ledger=concurrency;if(ledger==null)throw unavailable("Actual sharing retirement HB ledger unavailable");
            synchronized(ledger.managedGate()){releaseBorrowObserved(step,scope,lease,allowed);}
        }else releaseBorrowObserved(step,scope,lease,allowed);
    }
    private void releaseBorrowObserved(Step step,Scope scope,LeaseRecord lease,ContentRef allowed){
        R8ManagedMeter.Reservation reservation=reserve(step,0);boolean changed=false;
        R8ConcurrencyLedger.Retirement retirement=null;ContentRef retiredEvidence=null;
        try{
            boolean lastShared;
            synchronized(lock){lastShared=lease.access==LeaseAccess.SHARED_SYNC&&lease.allocation.leases.stream().map(leases::get).noneMatch(l->l!=null&&l!=lease&&l.active&&l.access==LeaseAccess.SHARED_SYNC);}
            if(lastShared&&lease.allocation.share==ShareMode.ATOMIC_ONLY){
                synchronized(lock){if(!lease.active||lease.pins!=0||lease.allocation.pins!=0||leases.values().stream().anyMatch(l->l.active&&l.parent==lease.id))throw unavailable("Shared atomic scope still has live users");}
                retirement=concurrency.prepareRetirement(step,scope,lease.allocation.id,lease.allocation.generation,allowed);
                List<AtomicRegistration> retired=new ArrayList<>();
                synchronized(lock){
                    if(!lease.active||lease.pins!=0||lease.allocation.pins!=0)throw unavailable("Shared atomic scope changed before retirement");
                    var iterator=atomicLocations.entrySet().iterator();
                    while(iterator.hasNext()){var entry=iterator.next();AtomicLocation at=entry.getValue().location;if(at.allocationId()==lease.allocation.id&&at.generation()==lease.allocation.generation){retired.add(entry.getValue());iterator.remove();changed=true;}}
                }
                retiredEvidence=retain("ATOMIC_LOCATIONS_RETIRED",Json.obj("step",Long.toString(step.admissionOrdinal),"actor",scopeWire(scope),"lease_id",Long.toString(lease.id),
                        "locations",retired.stream().map(r->r.location.registrationEvidence().wire()).toList(),"quiescence",allowed.wire()));
                changed=true;concurrency.completeRetirement(retirement,retiredEvidence);
                for(AtomicRegistration actual:retired)meter.releaseConfirmed(actual.charge,retiredEvidence.artifactId());
            }
            synchronized(lock){
                if(!lease.active||lease.pins!=0||leases.values().stream().anyMatch(l->l.active&&l.parent==lease.id))throw unavailable("Lease preflight changed");
                lease.active=false;lease.allocation.leases.remove(lease.id);descriptors.values().stream().filter(r->r.leaseId==lease.id).forEach(r->r.live=false);
                if(lease.access==LeaseAccess.SHARED_SYNC&&lease.allocation.leases.stream().map(leases::get).noneMatch(l->l!=null&&l.active&&l.access==LeaseAccess.SHARED_SYNC)){
                    lease.allocation.share=ShareMode.EXCLUSIVE;lease.allocation.syncBinding=null;}
                lease.allocation.epoch++;changed=true;
            }
            ContentRef evidence=retainDirect(step,scope,"LEASE_RELEASED",Json.obj("lease_id",Long.toString(lease.id),"authority_ref",allowed.wire(),"allocation",idWire(lease.allocation.id,lease.allocation.generation)));
            finish(reservation,evidence);
        }catch(RuntimeException failure){
            if(retirement!=null)try{concurrency.unknownRetirement(retirement,retiredEvidence==null?allowed:retiredEvidence);}catch(RuntimeException lost){failure.addSuppressed(lost);}
            if(changed){synchronized(lock){lease.unknown=true;lease.allocation.state=AllocationState.UNKNOWN;}unknown(reservation,"reference_lease_release_unresolved");}
            else{ContentRef ended=retain("NOT_STARTED",Json.obj("step",Long.toString(step.admissionOrdinal)));finish(reservation,ended);}
            throw failure;
        }
    }
    Protected transferOwner(Step step,Scope scope,Protected reference,Type target,Scope recipient){
        checkScope(step,scope);actual(graph,target);Descriptor old;ReferenceSnapshot observed;
        synchronized(lock){
            old=descriptor(reference);Allocation a=old.allocation;
            if(!old.type.field("ownership").equals("OWNER")||!target.field("ownership").equals("OWNER")||!target.referentTypeId().equals(old.type.referentTypeId())
                    ||!narrower(old.rights,rights(target))||old.offset.signum()!=0||!old.bounds.equals(new Extent(ZERO,a.size))||a.pins!=0)
                throw trap("REFERENCE_OWNERSHIP_FAILURE","Whole owner transfer preconditions differ");
            if(a.kind!=AllocationKind.HEAP&&a.kind!=AllocationKind.STACK||a.kind==AllocationKind.STACK&&!sameActor(scope,recipient))throw trap("REFERENCE_OWNERSHIP_FAILURE","Actual explicit owner transfer requires heap or same-actor stack root");
            checkRetirable(a,scope,true);observed=old.snapshot();
        }
        ContentRef allowed=proof(authority.ownerTransfer(step,scope,recipient,observed));
        return transferManagedOwners(step,scope,recipient,List.of(reference),allowed,Map.of(reference,target),Map.of(reference,allowed)).replacements().get(reference);
    }

    record ManagedHandoff(Map<Protected,Protected> replacements,ContentRef evidence){
        ManagedHandoff{replacements=Collections.unmodifiableMap(new IdentityHashMap<>(replacements));}
    }
    private record MovingOwner(Protected old,Descriptor descriptor,DynamicEntry dynamic,long epoch,boolean stackRootAllowed){}
    private record PreparedOwner(MovingOwner old,Descriptor next,long dynamicId,long metadata){}
    private record ViewSource(Allocation container,TypedCell cell,Protected old,Descriptor descriptor,long referentEpoch,R8ReferenceContainedCustody.StoragePath storage){
        ViewSource(Allocation container,TypedCell cell,Protected old,Descriptor descriptor,long referentEpoch){this(container,cell,old,descriptor,referentEpoch,null);}
        List<PathStep> resultPath(){return storage==null?cell.path():storage.path();}
    }
    private record RawSource(Allocation container,TypedCell cell,RawPointer value,long epoch){}
    private record MovingRaw(RawSource source,R8ReferenceContainedCustody.ContainedRawRequest request,R8ReferenceContainedCustody.ContainedRawGrant grant){}
    private record MovingForest(List<MovingOwner> owners,List<ViewSource> views,List<RawSource> raws){}
    private record MovingView(ViewSource source,R8ReferenceContainedCustody.Request request,R8ReferenceContainedCustody.Grant grant){}
    private record PreparedView(MovingView original,Descriptor next,LeaseRecord control,boolean retireSource,long metadata){}
    private static boolean managedOwner(Value value){return value instanceof Protected p&&(p.type().kind()==TypeKind.DYNAMIC_ARRAY||p.type().kind()==TypeKind.REFERENCE&&p.type().field("ownership").equals("OWNER"));}
    private static List<Value> ownerChildren(Value value){
        if(value instanceof R8LogicalValue.Sequence sequence)return sequence.values();
        if(value instanceof R8LogicalValue.Union union)return List.of(union.payload());
        if(value instanceof R8LogicalValue.Variant variant&&variant.payload()!=null)return List.of(variant.payload());
        return List.of();
    }
    private static List<PathStep> childPath(Value value,List<PathStep> parent,int index){
        PathStep step;if(value instanceof R8LogicalValue.Sequence seq)step=Set.of(TypeKind.ARRAY,TypeKind.VECTOR).contains(seq.type().kind())?new PathStep(PathKind.INDEX,null,BigInteger.valueOf(index)):new PathStep(seq.type().kind()==TypeKind.RECORD?PathKind.FIELD:PathKind.POSITION,seq.type().components().get(index).id(),null);
        else if(value instanceof R8LogicalValue.Union union)step=new PathStep(PathKind.MEMBER,union.member(),null);
        else if(value instanceof R8LogicalValue.Variant variant)step=new PathStep(PathKind.VARIANT_TAG,null,variant.tag());else throw invalid("Exact aggregate child path required");
        return append(parent,List.of(step));
    }
    private void validateMovingOwner(Descriptor descriptor,Scope source,boolean stackRootAllowed){
        Allocation a=descriptor.allocation;
        if(a.kind!=AllocationKind.HEAP&&!(stackRootAllowed&&a.kind==AllocationKind.STACK)||a.pins!=0||descriptor.leaseId!=0||descriptor.offset.signum()!=0||!descriptor.bounds.equals(new Extent(ZERO,a.size)))throw trap("REFERENCE_OWNERSHIP_FAILURE","Whole exclusive live owner backing is required");
        if(!descriptor.holder.equals(source)||!a.owner.equals(source))throw trap("REFERENCE_OWNERSHIP_FAILURE","Actual whole-owner source scope differs");
        for(Descriptor alias:descriptors.values())if(alias.allocation==a){if(alias.unknown)throw unavailable("Actual owner alias unresolved");if(alias!=descriptor&&alias.live&&alias.type.kind()==TypeKind.REFERENCE&&"OWNER".equals(alias.type.field("ownership")))throw trap("REFERENCE_OWNERSHIP_FAILURE","Actual allocation has more than one live owner");}
        checkRetirable(a,source,true);
    }
    private void exactContainedCarrier(Allocation container,TypedCell cell,Protected leaf){
        if(cell.allocationId()!=container.id||cell.generation()!=container.generation||!cell.type().equals(leaf.type())||cell.state()!=CellState.VALID||!cell.initialized()||
                cell.extent().upper().compareTo(container.size)>0||cell.extent().length().compareTo(BigInteger.valueOf(8))<0||!initialized(container.initialized,new Extent(cell.extent().lower(),cell.extent().lower().add(BigInteger.valueOf(8)))))
            throw trap("INVALID_DESCRIPTOR","Contained reference carrier is not the exact initialized cell");
        int offset=Math.toIntExact(bytes(cell.extent().lower()));BigInteger actual=ZERO;
        for(int i=7;i>=0;i--)actual=actual.shiftLeft(8).or(BigInteger.valueOf(container.backing[offset+i]&255));
        if(!actual.equals(leaf.identity().descriptorId()))throw trap("INVALID_DESCRIPTOR","Contained reference bytes and actual identity disagree");
    }
    private void exactContainedRaw(RawSource raw,Scope source){
        Allocation container=raw.container();TypedCell cell=raw.cell();RawPointer value=raw.value();
        if(container.state!=AllocationState.LIVE||container.epoch!=raw.epoch()||!container.owner.equals(source)||!cell.equals(container.cells.get(cell.cellId())))throw unavailable("Actual contained raw storage identity changed");
        if(cell.allocationId()!=container.id||cell.generation()!=container.generation||cell.type().kind()!=TypeKind.RAW_PTR||!cell.type().equals(value.type())||cell.owner()!=null||cell.state()!=CellState.VALID||!cell.initialized()||!value.equals(cell.value())||!cell.extent().length().equals(BigInteger.valueOf(8))||cell.extent().upper().compareTo(container.size)>0||!initialized(container.initialized,cell.extent()))throw trap("INVALID_DESCRIPTOR","Actual contained raw typed cell or initialized extent differs");
        BigInteger bits=ZERO;int offset=Math.toIntExact(bytes(cell.extent().lower()));for(int i=7;i>=0;i--)bits=bits.shiftLeft(8).or(BigInteger.valueOf(container.backing[offset+i]&255));
        if(!value.bits().equals(bits))throw trap("INVALID_DESCRIPTOR","Contained raw value bits differ from actual storage");
    }
    private MovingForest collectMoving(Step step,Scope source,Scope recipient,List<Protected> roots,boolean stackRoots,List<R8ManagedMeter.Reservation> scratch){
        scratch.add(reserve(step,Math.multiplyExact(meta("IdentityRecord"),roots.size())));
        Set<Protected> direct=Collections.newSetFromMap(new IdentityHashMap<>());ArrayDeque<Protected> pending=new ArrayDeque<>();
        for(Protected value:roots){if(!managedOwner(value)||!direct.add(value))throw trap("REFERENCE_OWNERSHIP_FAILURE","Duplicate or non-managed owner in transfer root set");pending.add(value);}
        Map<Long,MovingOwner> byAllocation=new LinkedHashMap<>();Set<Protected> seen=Collections.newSetFromMap(new IdentityHashMap<>());Map<Protected,List<Object>> stored=new IdentityHashMap<>();List<ViewSource> views=new ArrayList<>();List<RawSource> raws=new ArrayList<>();
        while(!pending.isEmpty()){
            checkpoint.check();Protected value=pending.removeFirst();if(!seen.add(value))continue;
            DynamicEntry dynamic=value.type().kind()==TypeKind.DYNAMIC_ARRAY?dynamicEntry(value):null;Descriptor d=dynamic==null?descriptor(value):descriptor(dynamic.backing());boolean stackRoot=stackRoots&&direct.contains(value)&&dynamic==null&&sameActor(source,recipient);validateMovingOwner(d,source,stackRoot);
            long actualScratch=add(meta("IdentityRecord"),meta("AllocationHeader"));for(TypedCell cell:d.allocation.cells.values()){if(cell.state()==CellState.UNKNOWN)throw unavailable("Contained owner forest cell state unresolved");if(cell.state()==CellState.VALID)actualScratch=add(actualScratch,cellMeta(cell.path().size()));}scratch.add(reserve(step,actualScratch));
            if(byAllocation.putIfAbsent(d.allocation.id,new MovingOwner(value,d,dynamic,d.allocation.epoch,stackRoot))!=null)throw trap("REFERENCE_OWNERSHIP_FAILURE","Managed owner forest aliases one allocation twice");
            for(TypedCell cell:d.allocation.cells.values())if(cell.state()==CellState.VALID){
                if(cell.value() instanceof RawPointer raw){RawSource actual=new RawSource(d.allocation,cell,raw,d.allocation.epoch);exactContainedRaw(actual,source);raws.add(actual);continue;}
                if(!(cell.value() instanceof Protected leaf))continue;
                if(managedOwner(leaf)){if(direct.contains(leaf)||stored.putIfAbsent(leaf,List.of(d.allocation.id,cell.path()))!=null)throw trap("REFERENCE_OWNERSHIP_FAILURE","Duplicate or cyclic contained owner path");
                    if(!source.equals(cell.owner()))throw trap("REFERENCE_OWNERSHIP_FAILURE","Contained allocation owner cell scope differs");exactContainedCarrier(d.allocation,cell,leaf);pending.add(leaf);
                }else if(leaf.type().kind()==TypeKind.REFERENCE){
                    exactContainedCarrier(d.allocation,cell,leaf);Descriptor ref=descriptor(leaf);
                    if(!ref.holder.equals(source)||leaf.type().linear()&&!source.equals(cell.owner())||!leaf.type().linear()&&cell.owner()!=null)
                        throw trap("REFERENCE_OWNERSHIP_FAILURE","Contained reference path does not belong to actual source scope");
                    if(leaf.type().linear()&&stored.putIfAbsent(leaf,List.of(d.allocation.id,cell.path()))!=null)throw trap("REFERENCE_OWNERSHIP_FAILURE","Duplicate contained linear reference path");
                    views.add(new ViewSource(d.allocation,cell,leaf,ref,ref.allocation.epoch));
                }
            }
        }
        return new MovingForest(byAllocation.values().stream().sorted(Comparator.comparingLong(o->o.descriptor().allocation.id)).toList(),List.copyOf(views),List.copyOf(raws));
    }
    private record HandoffReservation(List<MovingOwner> owners,List<MovingView> views,List<MovingRaw> raws,List<R8ReferenceContainedCustody.BorrowGroupGrant> borrowGroups,List<ContentRef> proofs,R8ManagedMeter.Reservation held,List<R8ManagedMeter.Reservation> scratch){
        boolean shared(){return views.stream().anyMatch(v->R8ReferenceContainedCustody.shared(v.source().old().type()));}
    }
    private LeaseRecord exactViewSource(ViewSource view,Scope source){
        Allocation container=view.container();TypedCell cell=view.cell();Descriptor d=view.descriptor();
        if(d.unknown||d.allocation.state==AllocationState.UNKNOWN||d.allocation.epoch!=view.referentEpoch()||descriptor(view.old())!=d||!d.holder.equals(source))
            throw unavailable("Actual contained reference source changed");
        if(cell!=null){if(container==null||container.state!=AllocationState.LIVE||!cell.equals(container.cells.get(cell.cellId())))throw unavailable("Actual registered reference source cell changed");exactContainedCarrier(container,cell,view.old());}
        else if(view.storage()==null||view.storage().read())throw invalid("Exact stored source or admitted SSA storage leaf required");
        if(d.type.linear()){
            if(cell!=null&&!source.equals(cell.owner()))throw trap("REFERENCE_OWNERSHIP_FAILURE","Actual contained linear reference owner changed");
            for(Allocation a:allocations.values())for(TypedCell other:a.cells.values()){
                checkpoint.check();if(other.value() instanceof Protected value&&value.identity().descriptorId().equals(view.old().identity().descriptorId())&&(cell==null||a!=container||other.cellId()!=cell.cellId())){
                    if(other.state()==CellState.UNKNOWN||a.state==AllocationState.UNKNOWN)throw unavailable("Contained linear reference alternative stored state unresolved");
                    if(other.state()==CellState.VALID)throw trap("REFERENCE_OWNERSHIP_FAILURE","Contained linear reference has another stored owner");
                }
            }
        }
        if(d.leaseId==0)return null;
        LeaseRecord lease=leases.get(d.leaseId);if(lease==null||lease.allocation!=d.allocation||!lease.active||lease.unknown||!lease.bounds.encloses(d.bounds))throw trap("REFERENCE_BORROW_CONFLICT","Actual contained reference lease differs");
        return lease;
    }
    private List<R8ReferenceContainedCustody.BorrowGroupRequest> ordinaryBorrowGroups(List<MovingView> views){
        List<R8ReferenceContainedCustody.BorrowGroupRequest> groups=new ArrayList<>();Set<Long> controlling=new HashSet<>();
        for(MovingView control:views){Descriptor original=control.source().descriptor();Type type=original.type;
            if(control.grant()==null||R8ReferenceContainedCustody.shared(type)||!R8ReferenceContainedCustody.control(type))continue;
            var request=control.request();LeaseRecord lease=exactViewSource(control.source(),request.source());
            if(lease==null||lease.access==LeaseAccess.SHARED_SYNC||!lease.holder.equals(request.source())||control.grant().recipientLease()!=lease.id||!controlling.add(lease.id))throw trap("REFERENCE_BORROW_CONFLICT","Actual unique borrower control group differs");
            List<Descriptor> dependents=new ArrayList<>();for(Descriptor d:descriptors.values())if(d!=original&&d.leaseId==lease.id&&(d.live||d.unknown)){
                checkpoint.check();if(d.unknown)throw unavailable("Actual borrower dependent state unresolved");dependents.add(d);}
            if(dependents.isEmpty())continue;
            if(lease.pins!=0||lease.allocation.pins!=0||leases.values().stream().anyMatch(l->l.active&&l.parent==lease.id))throw trap("REFERENCE_BORROW_CONFLICT","Actual borrower child lease or pin must close before control movement");
            dependents.sort(Comparator.comparingLong(d->d.id));List<R8ReferenceContainedCustody.Request> paths=new ArrayList<>();List<ReferenceSnapshot> live=new ArrayList<>();
            for(Descriptor dependent:dependents){
                if(dependent.type.kind()!=TypeKind.REFERENCE||!"NONOWNING".equals(dependent.type.field("ownership"))||R8ReferenceContainedCustody.shared(dependent.type)||dependent.allocation!=lease.allocation||!dependent.holder.equals(request.source())||!lease.bounds.encloses(dependent.bounds))throw trap("REFERENCE_BORROW_CONFLICT","Actual borrower dependent is not an admitted same-lease ordinary view");
                List<MovingView> selected=views.stream().filter(v->v.source().descriptor()==dependent).toList();if(selected.isEmpty())throw trap("REFERENCE_BORROW_CONFLICT","Borrower control has an unselected live dependent descriptor");Set<Long> cells=new HashSet<>();
                for(MovingView view:selected){if(view.grant()==null||view.request().referentMoves()||!view.request().source().equals(request.source())||!view.request().recipient().equals(request.recipient())||view.grant().recipientLease()!=lease.id)throw trap("REFERENCE_BORROW_CONFLICT","Actual grouped dependent recipient lease/scope differs");exactViewSource(view.source(),request.source());paths.add(view.request());if(view.source().cell()!=null)cells.add(view.source().cell().cellId());}
                for(Allocation allocation:allocations.values())for(TypedCell cell:allocation.cells.values()){
                    checkpoint.check();if(!(cell.value() instanceof Protected p)||p.identity().descriptorId().longValueExact()!=dependent.id)continue;
                    if(cell.state()==CellState.UNKNOWN||allocation.state==AllocationState.UNKNOWN)throw unavailable("Actual borrower dependent stored path unresolved");if(cell.state()==CellState.VALID&&!cells.contains(cell.cellId()))throw trap("REFERENCE_BORROW_CONFLICT","Borrower dependent has an unselected live stored path");
                }live.add(dependent.snapshot());
            }
            groups.add(new R8ReferenceContainedCustody.BorrowGroupRequest(lease.snapshot(),request,paths,live));
        }return List.copyOf(groups);
    }
    private HandoffReservation reserveOwnerForest(Step step,Scope source,Scope recipient,List<Protected> roots,Map<Protected,ContentRef> authorized,ContentRef boundary,boolean stackRoots){
        return reserveOwnerForest(step,source,recipient,roots,authorized,boundary,stackRoots,List.of(),List.of());
    }
    private HandoffReservation reserveOwnerForest(Step step,Scope source,Scope recipient,List<Protected> roots,Map<Protected,ContentRef> authorized,ContentRef boundary,boolean stackRoots,List<ViewSource> storageViews,List<ContentRef> extraProofs){
        List<R8ManagedMeter.Reservation> scratch=new ArrayList<>();try{MovingForest discovered;synchronized(lock){open();discovered=collectMoving(step,source,recipient,roots,stackRoots,scratch);}
            List<MovingOwner> moving=discovered.owners();Set<Long> referents=new HashSet<>();for(MovingOwner owner:moving)referents.add(owner.descriptor().allocation.id);
            List<ContentRef> proofs=new ArrayList<>(extraProofs);long permanent=0;
            for(MovingOwner owner:moving){checkpoint.check();Descriptor d=owner.descriptor();ContentRef allowed=authorized.get(owner.old());proofs.add(proof(allowed==null?authority.ownerTransfer(step,source,recipient,d.snapshot()):allowed));long metadata=refMeta(d.view!=null);if(owner.dynamic()!=null)metadata=add(metadata,meta("DescriptorHeader"),meta("DynamicArrayPayload"),meta("IdentityRecord"),meta("SliceDescriptor"));permanent=add(permanent,metadata);}
            List<MovingView> views=new ArrayList<>();List<ViewSource> sources=new ArrayList<>(discovered.views());sources.addAll(storageViews);
            for(ViewSource view:sources){
                checkpoint.check();R8ReferenceContainedCustody.Request request;boolean internal=referents.contains(view.descriptor().allocation.id);
                synchronized(lock){LeaseRecord lease=exactViewSource(view,source);request=new R8ReferenceContainedCustody.Request(source,recipient,view.cell(),view.descriptor().snapshot(),view.descriptor().allocation.snapshot(),lease==null?null:lease.snapshot(),internal,boundary,view.storage());}
                boolean shared=R8ReferenceContainedCustody.shared(view.old().type());if(shared&&(concurrency==null||concurrency.origin()==R8ConcurrencyLedger.Origin.REAL_NATIVE))throw unavailable("Actual qualified contained reference gate unavailable");
                if(!internal&&source.equals(recipient)){views.add(new MovingView(view,request,null));continue;}
                R8ReferenceContainedCustody.Grant admitted=view.storage()==null?authority.containedReferenceTransfer(step,request):authority.storageReferenceTransfer(step,request);
                R8ReferenceContainedCustody.verify(request,admitted,concurrency,this::proof);
                proofs.addAll(List.of(admitted.authorization(),admitted.scopeProof(),admitted.lifetimeProof(),admitted.leaseProof()));
                permanent=add(permanent,refMeta(view.descriptor().view!=null));views.add(new MovingView(view,request,admitted));
            }
            List<MovingRaw> raws=new ArrayList<>();for(RawSource raw:discovered.raws()){
                checkpoint.check();R8ReferenceContainedCustody.ContainedRawRequest request;synchronized(lock){exactContainedRaw(raw,source);request=new R8ReferenceContainedCustody.ContainedRawRequest(source,recipient,raw.cell(),raw.container().snapshot(),raw.value(),boundary);}
                if(source.equals(recipient)){raws.add(new MovingRaw(raw,request,null));continue;}
                var admitted=authority.containedRawTransfer(step,request);if(admitted==null||!request.equals(admitted.request()))throw unavailable("Exact contained raw scope grant unavailable");
                proofs.addAll(List.of(proof(admitted.sourcePermission()),proof(admitted.recipientPermission()),proof(admitted.authority())));raws.add(new MovingRaw(raw,request,admitted));
            }
            List<R8ReferenceContainedCustody.BorrowGroupRequest> groupRequests;synchronized(lock){groupRequests=ordinaryBorrowGroups(views);}
            List<R8ReferenceContainedCustody.BorrowGroupGrant> groups=new ArrayList<>();for(var request:groupRequests){var actual=authority.ordinaryBorrowGroup(step,request);if(actual==null||!request.equals(actual.request()))throw unavailable("Actual complete borrower group grant unavailable");proofs.addAll(List.of(proof(actual.authority()),proof(actual.dependencyProof()),proof(actual.destinationPolicy())));groups.add(actual);}
            return new HandoffReservation(moving,List.copyOf(views),List.copyOf(raws),List.copyOf(groups),List.copyOf(proofs),reserve(step,permanent),List.copyOf(scratch));
        }catch(RuntimeException|OutOfMemoryError failure){ContentRef ended=retain("NOT_STARTED",Json.obj("step",Long.toString(step.admissionOrdinal),"operation","managed-owner-forest-preflight"));for(var hold:scratch)finish(hold,ended);throw failure;}
    }
    private void exactStorageOwners(List<MovingOwner> moving,Scope source){
        for(MovingOwner owner:moving)if(!source.equals(owner.descriptor().holder)||!source.equals(owner.descriptor().allocation.owner))
            throw trap("REFERENCE_OWNERSHIP_FAILURE","Actual registered storage source owner scope differs");
    }
    private List<PreparedOwner> prepareOwnerForest(List<MovingOwner> moving,Scope source,Scope recipient,Map<Protected,Type> overrides){
        List<PreparedOwner> prepared=new ArrayList<>();for(MovingOwner item:moving){Descriptor d=item.descriptor();validateMovingOwner(d,source,item.stackRootAllowed());if(d.allocation.epoch!=item.epoch())throw unavailable("Actual managed owner forest changed before publication");if(item.dynamic()!=null&&dynamicEntry(item.old())!=item.dynamic()||item.dynamic()==null&&descriptor(item.old())!=d)throw unavailable("Actual managed owner descriptor changed");long metadata=refMeta(d.view!=null);long dynamicId=0;
            if(item.dynamic()!=null){dynamicId=id();metadata=add(metadata,meta("DescriptorHeader"),meta("DynamicArrayPayload"),meta("IdentityRecord"),meta("SliceDescriptor"));}
            Type target=overrides.getOrDefault(item.old(),d.type);String rights=d.rights;
            if(!target.equals(d.type)){if(item.dynamic()!=null||target.kind()!=TypeKind.REFERENCE||!target.field("ownership").equals("OWNER")||!target.referentTypeId().equals(d.type.referentTypeId())||!narrower(d.rights,rights(target)))throw invalid("Managed owner transfer TypeRef/rights override differs");rights=rights(target);}
            Descriptor next=new Descriptor(id(),target,d.allocation,d.offset,d.bounds,rights,recipient,0,d.view,d.path,d.effectiveAlignment,d.internal);prepared.add(new PreparedOwner(item,next,dynamicId,metadata));}return prepared;
    }
    private List<PreparedView> prepareContainedViews(HandoffReservation reservation){
        List<PreparedView> prepared=new ArrayList<>();
        List<R8ReferenceContainedCustody.BorrowGroupRequest> actualGroups=ordinaryBorrowGroups(reservation.views());
        if(!actualGroups.equals(reservation.borrowGroups().stream().map(R8ReferenceContainedCustody.BorrowGroupGrant::request).toList()))throw unavailable("Actual grouped borrower dependency population changed before owner publication");
        Map<Long,R8ReferenceContainedCustody.BorrowGroupGrant> grouped=new HashMap<>();for(var group:reservation.borrowGroups())grouped.put(group.request().lease().id(),group);
        for(MovingView view:reservation.views()){
            checkpoint.check();var request=view.request();ViewSource origin=view.source();Descriptor d=origin.descriptor();LeaseRecord oldLease=exactViewSource(origin,request.source());
            if(!request.reference().equals(d.snapshot())||!request.referent().equals(d.allocation.snapshot())||!Objects.equals(request.sourceLease(),oldLease==null?null:oldLease.snapshot()))throw unavailable("Actual contained reference or lease changed before owner publication");
            if(R8ReferenceContainedCustody.shared(d.type)&&(concurrency==null||!Thread.holdsLock(concurrency.managedGate())))throw unavailable("Actual shared contained custody gate unavailable");
            if(view.grant()==null){if(request.referentMoves()||!request.source().equals(request.recipient()))throw invalid("Contained reference retention is only permitted in its unchanged actual scope");continue;}
            long targetLease=view.grant().recipientLease();LeaseRecord control=null;String ownership=d.type.field("ownership");boolean shared=R8ReferenceContainedCustody.shared(d.type);
            var group=grouped.get(d.leaseId);boolean groupedDependent=group!=null&&group.request().selected().contains(request);
            if(request.referentMoves()){
                if(!ownership.equals("NONOWNING")||shared||oldLease!=null||targetLease!=0)throw trap("REFERENCE_BORROW_CONFLICT","Moved allocation dependent view must retain its actual exclusive owner scope");
            }else{
                if(d.allocation.kind==AllocationKind.EXTERN_REGION)throw unavailable("Actual external reference boundary required");
                if(d.allocation.kind==AllocationKind.STACK&&!request.recipient().equals(d.allocation.owner)||request.source().kind()==ScopeKind.FUNCTION_FRAME&&request.source().equals(d.allocation.owner))
                    throw trap("REFERENCE_LIFETIME_FAILURE","Contained reference would escape its owner frame");
                if(d.type.linear()&&d.allocation.pins!=0)throw trap("REFERENCE_BORROW_CONFLICT","Contained linear reference is pinned");
                if(shared){
                    ShareMode mode="ATOMIC".equals(d.type.field("access_mode"))?ShareMode.ATOMIC_ONLY:ShareMode.MUTEX_PROTECTED;
                    if(oldLease==null||oldLease.access!=LeaseAccess.SHARED_SYNC||oldLease.pins!=0||targetLease!=oldLease.id||d.allocation.share!=mode||!Objects.equals(oldLease.syncBinding,d.allocation.syncBinding))throw trap("REFERENCE_BORROW_CONFLICT","Actual shared contained reference scope differs");
                    if("SHARED_SYNC".equals(ownership))control=controlForMove(d,oldLease,request.source(),true,null);
                    else if(!"NONOWNING".equals(ownership))throw invalid("Exact qualified dependent view or shared control required");
                }else{
                    if(d.allocation.share!=ShareMode.EXCLUSIVE)throw trap("REFERENCE_BORROW_CONFLICT","Actual contained ordinary reference is shared");
                    if(R8ReferenceContainedCustody.control(d.type)){
                        LeaseAccess expected="BORROW_READ".equals(ownership)?LeaseAccess.READ:LeaseAccess.WRITE;
                        if(oldLease==null||oldLease.access!=expected||targetLease!=oldLease.id)throw trap("REFERENCE_BORROW_CONFLICT","Exact contained unique borrow control differs");
                        control=controlForMove(d,oldLease,request.source(),false,group);
                    }else if(!"NONOWNING".equals(ownership))throw invalid("Exact ordinary contained dependent reference required");
                    else if(targetLease==0){if(!sameActor(d.allocation.owner,request.recipient()))throw trap("REFERENCE_OWNERSHIP_FAILURE","Unleased recipient does not own the live referent");}
                    else{LeaseRecord target=leases.get(targetLease);boolean pendingHolder=groupedDependent&&targetLease==d.leaseId&&target!=null&&target.holder.equals(request.source());if(target==null||!target.active||target.unknown||target.allocation!=d.allocation||!target.holder.equals(request.recipient())&&!pendingHolder||!target.bounds.encloses(d.bounds)||target.access==LeaseAccess.SHARED_SYNC||writable(d.rights)&&target.access!=LeaseAccess.WRITE)
                        throw trap("REFERENCE_BORROW_CONFLICT","Actual recipient lease is not the admitted compatible ordinary view");}
                }
            }
            Descriptor successor=new Descriptor(id(),d.type,d.allocation,d.offset,d.bounds,d.rights,request.recipient(),targetLease,d.view,d.path,d.effectiveAlignment,false);
            prepared.add(new PreparedView(view,successor,control,d.type.linear()||request.referentMoves()||groupedDependent,refMeta(d.view!=null)));
        }return List.copyOf(prepared);
    }
    private LeaseRecord controlForMove(Descriptor d,LeaseRecord lease,Scope source,boolean shared,R8ReferenceContainedCustody.BorrowGroupGrant group){
        if(!lease.holder.equals(source)||lease.pins!=0||!lease.bounds.equals(d.bounds)||leases.values().stream().anyMatch(l->l.active&&l.parent==lease.id))throw trap("REFERENCE_BORROW_CONFLICT","Actual unique reference control cannot change scope");
        for(Descriptor dependent:descriptors.values())if(dependent!=d&&dependent.leaseId==lease.id&&(dependent.live||dependent.unknown)){
            if(dependent.unknown)throw unavailable("Actual dependent reference state unresolved");
            boolean ordinaryAdmitted=group!=null&&!shared&&group.request().liveDependents().contains(dependent.snapshot());
            if(!ordinaryAdmitted&&(!shared||!"NONOWNING".equals(dependent.type.field("ownership"))||!R8ReferenceContainedCustody.shared(dependent.type)))throw trap("REFERENCE_BORROW_CONFLICT","Dependent reference must close or have a grouped lease-control admission");
        }
        if(!shared){Set<Long> visited=new HashSet<>();for(long parent=lease.parent;parent!=0;){checkpoint.check();LeaseRecord l=leases.get(parent);if(!visited.add(parent)||l==null||!l.active||l.unknown||l.allocation!=d.allocation||l.holder.equals(source))throw trap("REFERENCE_LIFETIME_FAILURE","Contained loan parent cannot survive recipient scope");parent=l.parent;}}
        return lease;
    }
    private record PublishedViews(Map<Allocation,Map<List<PathStep>,Protected>> contained,Map<List<PathStep>,Protected> roots){}
    private PublishedViews commitContainedViews(List<PreparedView> prepared,ContentRef registered,List<R8ManagedMeter.Charge> retired){
        Map<Allocation,Map<List<PathStep>,Protected>> result=new IdentityHashMap<>();Map<List<PathStep>,Protected> roots=new LinkedHashMap<>();Set<Descriptor> settled=Collections.newSetFromMap(new IdentityHashMap<>());
        for(PreparedView item:prepared)if(item.control()!=null)item.control().holder=item.next().holder;
        for(PreparedView item:prepared){ViewSource source=item.original().source();Descriptor old=source.descriptor(),next=item.next();
            if(item.retireSource()){old.live=false;if(settled.add(old)&&old.charge!=null)retired.add(old.charge);}
            descriptors.put(next.id,next);old.allocation.epoch++;Protected actual=issue(next,registered);
            Map<List<PathStep>,Protected> target=source.storage()==null?result.computeIfAbsent(source.container(),ignored->new LinkedHashMap<>()):roots;
            if(target.putIfAbsent(source.resultPath(),actual)!=null)throw invalid("Duplicate prepared reference custody path");
        }return new PublishedViews(result,roots);
    }
    private static Map<String,Object> viewEvidence(PreparedView item){
        ViewSource source=item.original().source();var grant=item.original().grant();Descriptor next=item.next();
        return Json.obj("cell",option(source.cell()==null?null:Long.toString(source.cell().cellId())),"container",option(source.container()==null?null:idWire(source.container().id,source.container().generation)),
                "path",source.resultPath().stream().map(R8MemoryState::pathWire).toList(),"source_descriptor",Long.toString(source.descriptor().id),"recipient_descriptor",Long.toString(next.id),
                "referent",idWire(next.allocation.id,next.allocation.generation),"source_scope",scopeWire(source.descriptor().holder),"recipient_scope",scopeWire(next.holder),
                "source_lease",Long.toString(source.descriptor().leaseId),"recipient_lease",Long.toString(next.leaseId),"scope_proof",grant.scopeProof().wire(),
                "lifetime_proof",grant.lifetimeProof().wire(),"lease_proof",grant.leaseProof().wire(),"authority_ref",grant.authorization().wire(),
                "source_handoff_event",option(grant.sourceEvent()==null?null:grant.sourceEvent().id()),"recipient_handoff_event",option(grant.recipientEvent()==null?null:grant.recipientEvent().id()),
                "registered_storage",option(source.storage()==null?null:storagePathEvidence(source.storage())),"source_retired",item.retireSource());
    }
    private static Map<String,Object> borrowGroupEvidence(R8ReferenceContainedCustody.BorrowGroupGrant grant){
        var request=grant.request();return Json.obj("lease",Long.toString(request.lease().id()),"control",Long.toString(request.control().reference().descriptorId()),"source",scopeWire(request.control().source()),"recipient",scopeWire(request.control().recipient()),"actual_boundary",request.control().actualBoundary().wire(),
                "dependent_descriptors",request.liveDependents().stream().map(d->Long.toString(d.descriptorId())).toList(),"selected_paths",request.selected().stream().map(d->Json.obj("descriptor",Long.toString(d.reference().descriptorId()),"cell",option(d.cell()==null?null:Long.toString(d.cell().cellId())),"storage",option(d.storage()==null?null:storagePathEvidence(d.storage())),"path",d.cell()==null?List.of():d.cell().path().stream().map(R8MemoryState::pathWire).toList())).toList(),
                "authority",grant.authority().wire(),"complete_dependency_proof",grant.dependencyProof().wire(),"destination_policy",grant.destinationPolicy().wire());
    }
    private static Map<String,Object> storagePathEvidence(R8ReferenceContainedCustody.StoragePath actual){
        return Json.obj("executing",scopeWire(actual.executing()),"allocation",idWire(actual.storage().allocationId(),actual.storage().generation()),"descriptor",Long.toString(actual.storage().descriptorId()),
                "extent",extentWire(actual.selected()),"leaf_extent",extentWire(actual.leaf()),"source_cell",option(actual.sourceCell()==null?null:Long.toString(actual.sourceCell())),"path",actual.path().stream().map(R8MemoryState::pathWire).toList(),"read",actual.read());
    }
    private static Map<String,Object> rawStorageEvidence(R8ReferenceContainedCustody.RawGrant grant){
        var request=grant.request();return Json.obj("source",scopeWire(request.source()),"recipient",scopeWire(request.recipient()),"storage",storagePathEvidence(request.storage()),
                "type_id",request.value().type().id(),"bits",request.value().bits().toString(),"source_permission",grant.sourcePermission().wire(),"recipient_permission",grant.recipientPermission().wire(),"authority_ref",grant.authority().wire());
    }
    private List<Map<String,Object>> prepareContainedRaw(HandoffReservation reservation){
        List<Map<String,Object>> actual=new ArrayList<>();for(MovingRaw raw:reservation.raws()){
            checkpoint.check();var request=raw.request();exactContainedRaw(raw.source(),request.source());if(!request.container().equals(raw.source().container().snapshot()))throw unavailable("Actual contained raw storage changed before publication");
            var grant=raw.grant();if(grant==null&&!request.source().equals(request.recipient()))throw unavailable("Actual contained raw recipient authority absent");
            actual.add(Json.obj("container",idWire(request.container().id(),request.container().generation()),"cell",Long.toString(request.cell().cellId()),"path",request.cell().path().stream().map(R8MemoryState::pathWire).toList(),"type",request.value().type().id(),"extent",extentWire(request.cell().extent()),"bits",request.value().bits().toString(),"source",scopeWire(request.source()),"recipient",scopeWire(request.recipient()),
                    "permission",option(grant==null?null:Json.obj("source",grant.sourcePermission().wire(),"recipient",grant.recipientPermission().wire(),"authority",grant.authority().wire()))));
        }return List.copyOf(actual);
    }
    private void markForestUnknown(HandoffReservation reservation){
        for(MovingOwner owner:reservation.owners())owner.descriptor().allocation.state=AllocationState.UNKNOWN;
        for(MovingView view:reservation.views())if(view.grant()!=null){Descriptor source=view.source().descriptor();source.allocation.state=AllocationState.UNKNOWN;
            if(R8ReferenceContainedCustody.control(source.type)&&source.leaseId!=0){LeaseRecord lease=leases.get(source.leaseId);if(lease!=null)lease.unknown=true;}}
    }
    private void commitTransferredIdentities(List<PreparedOwner> prepared,Scope recipient,ContentRef registered,IdentityHashMap<Protected,Protected> replacements,List<R8ManagedMeter.Charge> retired){
        for(PreparedOwner item:prepared){MovingOwner original=item.old();Descriptor old=original.descriptor(),next=item.next();Allocation a=old.allocation;
            for(Descriptor alias:descriptors.values())if(alias.allocation==a&&alias.live)alias.live=false;
            a.owner=recipient;a.rights=next.rights;a.epoch++;descriptors.put(next.id,next);if(old.charge!=null)retired.add(old.charge);
            if(original.dynamic()==null)replacements.put(original.old(),issue(next,registered));
            else{DynamicEntry prior=original.dynamic();dynamicById.remove(original.old().identity().descriptorId().longValueExact());if(prior.charge()!=null)retired.add(prior.charge());next.evidence=registered;
                ProtectedIdentity identity=new ProtectedIdentity(store.identity().runId(),BigInteger.valueOf(item.dynamicId()),"dynamic-"+item.dynamicId(),BigInteger.valueOf(a.generation),"alloc-"+a.id,ZERO,Long.toString(recipient.actor().actorId()),original.old().identity().length(),original.old().identity().capacity(),registered);pendingDynamic.put(item.dynamicId(),identity);Protected value=protectedValue(original.old().type(),identity,this);pendingDynamic.remove(item.dynamicId());replacements.put(original.old(),value);dynamicById.put(item.dynamicId(),new DynamicEntry(value,new BackingHandle(this,next),null));}
        }
    }
    private Value rewriteStoredValue(Value root,List<PathStep> rootPath,IdentityHashMap<Protected,Protected> owners,Map<List<PathStep>,Protected> views){
        record Visit(Value value,List<PathStep> path,boolean expanded){}
        Map<List<PathStep>,Value> results=new HashMap<>();ArrayDeque<Visit> pending=new ArrayDeque<>();pending.push(new Visit(root,rootPath,false));
        while(!pending.isEmpty()){
            checkpoint.check();Visit visit=pending.pop();Value value=visit.value();List<PathStep> path=visit.path();
            if(value instanceof Protected old){Protected replacement=views.get(path);results.put(path,replacement==null?owners.getOrDefault(old,old):replacement);continue;}
            List<Value> children=ownerChildren(value);if(children.isEmpty()){results.put(path,value);continue;}
            List<List<PathStep>> paths=new ArrayList<>();for(int i=0;i<children.size();i++)paths.add(childPath(value,path,i));
            if(!visit.expanded()){pending.push(new Visit(value,path,true));for(int i=children.size()-1;i>=0;i--)pending.push(new Visit(children.get(i),paths.get(i),false));continue;}
            List<Value> rewritten=paths.stream().map(results::get).toList();Value actual;
            if(value instanceof R8LogicalValue.Sequence seq)actual=R8LogicalValue.sequence(graph,seq.type(),rewritten);
            else if(value instanceof R8LogicalValue.Union union)actual=R8LogicalValue.union(graph,union.type(),union.member(),rewritten.get(0));
            else if(value instanceof R8LogicalValue.Variant variant)actual=R8LogicalValue.variant(graph,variant.type(),variant.tag(),rewritten.get(0));else throw invalid("Exact stored aggregate value required");
            results.put(path,actual);
        }return results.get(rootPath);
    }
    private void rewriteTransferredCells(List<PreparedOwner> prepared,IdentityHashMap<Protected,Protected> replacements,Map<Allocation,Map<List<PathStep>,Protected>> views,Scope recipient){
        for(PreparedOwner item:prepared){Allocation a=item.next().allocation;Map<List<PathStep>,Protected> references=views.getOrDefault(a,Map.of());Map<Long,TypedCell> cells=new LinkedHashMap<>(a.cells);for(var entry:a.cells.entrySet()){TypedCell cell=entry.getValue();if(cell.state()!=CellState.VALID||cell.value()==null)continue;Value value=rewriteStoredValue(cell.value(),cell.path(),replacements,references);
                if(cell.value() instanceof Protected old&&value!=old){BigInteger bits=((Protected)value).identity().descriptorId();int offset=Math.toIntExact(bytes(cell.extent().lower()));for(int i=0;i<8;i++)a.backing[offset+i]=bits.shiftRight(i*8).byteValue();}
                cells.put(entry.getKey(),new TypedCell(cell.cellId(),cell.allocationId(),cell.generation(),cell.type(),cell.path(),cell.extent(),cell.state(),cell.initialized(),cell.type().linear()?recipient:cell.owner(),value));}a.cells=cells;}
    }
    ManagedHandoff transferManagedOwners(Step step,Scope source,Protected owner,Scope recipient,ContentRef actualHandoffPlan){return transferManagedOwners(step,source,recipient,List.of(owner),actualHandoffPlan);}
    ManagedHandoff transferManagedOwners(Step step,Scope source,Scope recipient,List<Protected> roots,ContentRef actualHandoffPlan){
        return transferManagedOwners(step,source,recipient,roots,actualHandoffPlan,Map.of(),Map.of());
    }
    private ManagedHandoff transferManagedOwners(Step step,Scope source,Scope recipient,List<Protected> roots,ContentRef actualHandoffPlan,Map<Protected,Type> overrides,Map<Protected,ContentRef> authorized){
        checkScope(step,source);proof(actualHandoffPlan);
        HandoffReservation reservation=reserveOwnerForest(step,source,recipient,roots,authorized,actualHandoffPlan,true);
        if(reservation.shared())synchronized(concurrency.managedGate()){return commitOwnerForest(step,source,recipient,actualHandoffPlan,overrides,reservation);}
        return commitOwnerForest(step,source,recipient,actualHandoffPlan,overrides,reservation);
    }
    private ManagedHandoff commitOwnerForest(Step step,Scope source,Scope recipient,ContentRef actualHandoffPlan,Map<Protected,Type> overrides,HandoffReservation reservation){
        R8ManagedMeter.Reservation held=reservation.held();boolean changed=false;List<PreparedOwner> prepared=List.of();List<PreparedView> views=List.of();IdentityHashMap<Protected,Protected> replacements=new IdentityHashMap<>();List<R8ManagedMeter.Charge> retired=new ArrayList<>();
        try{synchronized(lock){open();prepared=prepareOwnerForest(reservation.owners(),source,recipient,overrides);
            views=prepareContainedViews(reservation);
            List<Map<String,Object>> containedRaw=prepareContainedRaw(reservation);
            ContentRef registered=retain("MANAGED_OWNER_FOREST_PREPARED",Json.obj("source",scopeWire(source),"recipient",scopeWire(recipient),"actual_plan",actualHandoffPlan.wire(),"authority_refs",reservation.proofs().stream().map(ContentRef::wire).toList(),"owners",prepared.stream().map(p->Json.obj("old",p.old().old().identity().descriptorId().toString(),"new",Long.toString(p.dynamicId()!=0?p.dynamicId():p.next().id),"allocation",Long.toString(p.next().allocation.id))).toList(),"contained_references",views.stream().map(R8MemoryState::viewEvidence).toList(),"contained_raw_bits",containedRaw,"borrow_groups",reservation.borrowGroups().stream().map(R8MemoryState::borrowGroupEvidence).toList()));
            changed=true;commitTransferredIdentities(prepared,recipient,registered,replacements,retired);var contained=commitContainedViews(views,registered,retired);rewriteTransferredCells(prepared,replacements,contained.contained(),recipient);
            ContentRef actual=retainDirect(step,source,"MANAGED_OWNER_FOREST_TRANSFERRED",Json.obj("identity_preflight",registered.wire(),"recipient",scopeWire(recipient),"owner_count",Integer.toString(prepared.size())));
            for(PreparedOwner item:prepared){if(item.dynamicId()==0)item.next().charge=charge(held,item.metadata(),actual);else{long refBytes=refMeta(item.next().view!=null);item.next().charge=charge(held,refBytes,actual);DynamicEntry current=dynamicById.get(item.dynamicId());dynamicById.put(item.dynamicId(),new DynamicEntry(current.descriptor(),current.backing(),charge(held,item.metadata()-refBytes,actual)));}}
            for(PreparedView view:views)view.next().charge=charge(held,view.metadata(),actual);
            finish(held,actual);for(var scratch:reservation.scratch())finish(scratch,actual);for(var old:retired)meter.releaseConfirmed(old,actual.artifactId());return new ManagedHandoff(replacements,actual);}
        }catch(RuntimeException|OutOfMemoryError failure){if(changed){synchronized(lock){markForestUnknown(reservation);for(PreparedOwner item:prepared)item.next().unknown=true;for(PreparedView item:views)item.next().unknown=true;}unknown(held,"managed_owner_forest_transfer_unresolved");for(var scratch:reservation.scratch())unknown(scratch,"managed_owner_forest_transfer_unresolved");}else{try{ContentRef ended=retain("NOT_STARTED",Json.obj("step",Long.toString(step.admissionOrdinal),"owner_plan",actualHandoffPlan.wire()));finish(held,ended);for(var scratch:reservation.scratch())finish(scratch,ended);}catch(RuntimeException lost){unknown(held,"managed_owner_forest_preflight_unresolved");for(var scratch:reservation.scratch())unknown(scratch,"managed_owner_forest_preflight_unresolved");}}throw failure;}
    }
    Protected transferDynamicOwner(Step step,Scope source,Protected array,Scope recipient,ContentRef actualHandoffPlan){
        if(array.type().kind()!=TypeKind.DYNAMIC_ARRAY)throw invalid("Exact dynamic owner TypeId required");return transferManagedOwners(step,source,recipient,List.of(array),actualHandoffPlan).replacements().get(array);
    }

    Pin pinExternal(Protected reference,Scope scope,ContentRef actualBoundaryAuthority){
        Descriptor d;
        synchronized(lock){open();d=descriptor(reference);if(!sameActor(d.holder,scope))throw trap("REFERENCE_LIFETIME_FAILURE","Actual pin holder differs");}
        ContentRef allowed=proof(authority.externalPin(scope,d.snapshot(),actualBoundaryAuthority));
        synchronized(lock){if(descriptor(reference)!=d)throw unavailable("Actual pin source changed");Pin pin=new Pin(this,id(),d,scope,allowed);d.allocation.externalPins.add(pin);d.allocation.pins++;if(d.leaseId!=0)leases.get(d.leaseId).pins++;return pin;}
    }
    void releasePin(Pin pin,ContentRef actualTerminal){
        proof(actualTerminal);
        synchronized(lock){if(pin==null||pin.owner!=this||!pin.live||!pin.descriptor.allocation.externalPins.remove(pin))throw trap("INVALID_DESCRIPTOR","Actual region pin already released");
            pin.live=false;pin.descriptor.allocation.pins--;if(pin.descriptor.leaseId!=0)leases.get(pin.descriptor.leaseId).pins--;}
    }

    private DynamicEntry dynamicEntry(Protected value){
        synchronized(lock){
            open();if(value.type().kind()!=TypeKind.DYNAMIC_ARRAY)throw invalid("Exact dynamic owner required");
            DynamicEntry entry=dynamicById.get(value.identity().descriptorId().longValueExact());
            if(entry==null||entry.descriptor()!=value)throw trap("INVALID_DESCRIPTOR","Stale or foreign dynamic owner");
            descriptor(entry.backing());return entry;
        }
    }
    BackingHandle dynamicBacking(Protected array){return dynamicEntry(array).backing();}

    void registerImmutable(Step step,Scope scope,Value value){
        checkScope(step,scope);actual(graph,value.type());int length=immutableLength(value);
        if(length==0)return;
        synchronized(lock){if(immutableByValue.containsKey(value))return;}
        long total=add(length,meta("DescriptorHeader"),meta("ImmutableViewPayload"),meta("SliceDescriptor"),meta("IdentityRecord"));
        R8ManagedMeter.Reservation r=reserve(step,add(total,length));
        try{
            byte[] raw=immutableBytes(value);
            long id;synchronized(lock){id=id();}
            ContentRef backing=store.putBytes(prefix+"-immutable-backing-"+id,"application/octet-stream",raw);
            ContentRef evidence=retainDirect(step,scope,"IMMUTABLE_BACKING",Json.obj("descriptor_id",Long.toString(id),"type_id",value.type().id(),"size_bytes",Integer.toString(length),
                    "backing_ref",backing.wire(),"owner",scopeWire(scope)));
            R8ManagedMeter.Charge actual=charge(r,total,evidence);finish(r,evidence);
            synchronized(lock){
                if(immutableByValue.containsKey(value))throw unavailable("Concurrent immutable backing registration");
                ImmutableDescriptor d=new ImmutableDescriptor(id,value,evidence,actual);immutableByValue.put(value,d);immutableById.put(id,d);
            }
        }catch(RuntimeException|OutOfMemoryError failure){unknown(r,"immutable_descriptor_registration_unresolved");throw failure;}
    }
    private static int immutableLength(Value value){
        if(value instanceof R8LogicalValue.Bytes b)return b.byteLength();
        if(value instanceof R8LogicalValue.Text t)return t.byteLength();
        throw invalid("Immutable bytes or string value required");
    }
    private static byte[] immutableBytes(Value value){
        if(value instanceof R8LogicalValue.Bytes b)return b.bytes();
        if(value instanceof R8LogicalValue.Text t)return t.bytes();
        throw invalid("Immutable bytes or string value required");
    }
    @Override public R8MemoryValues.DescriptorData describe(Value value){
        actual(graph,value.type());
        if(value instanceof R8LogicalValue.NullReference)return R8MemoryValues.DescriptorData.empty();
        if(value instanceof R8LogicalValue.Bytes||value instanceof R8LogicalValue.Text){
            int length=immutableLength(value);if(length==0)return R8MemoryValues.DescriptorData.empty();
            synchronized(lock){
                open();ImmutableDescriptor registered=immutableByValue.get(value);if(registered==null)throw unavailable("Actual immutable backing descriptor not registered");
                return new R8MemoryValues.DescriptorData(BigInteger.valueOf(registered.id()),BigInteger.valueOf(length),ZERO);
            }
        }
        if(value instanceof Protected p){
            verifyCurrent(p.type(),p.identity());ProtectedIdentity i=p.identity();
            return new R8MemoryValues.DescriptorData(i.descriptorId(),i.length()==null?ZERO:i.length(),i.capacity()==null?ZERO:i.capacity());
        }
        throw invalid("Value has no protected descriptor carrier");
    }
    @Override public void verify(Value value,R8MemoryValues.DescriptorData data){
        if(!describe(value).equals(data))throw trap("INVALID_DESCRIPTOR","Actual stored descriptor fields differ");
    }
    @Override public Value resolve(Type type,R8MemoryValues.DescriptorData data){
        actual(graph,type);
        if(data.id().signum()==0){
            if(!data.equals(R8MemoryValues.DescriptorData.empty()))throw trap("INVALID_DESCRIPTOR","Noncanonical zero descriptor");
            return switch(type.kind()){
                case REFERENCE->nullReference(type);
                case BYTES->R8LogicalValue.bytes(type,new byte[0]);
                case STRING->R8LogicalValue.text(type,new byte[0]);
                default->throw trap("INVALID_DESCRIPTOR","Zero descriptor forbidden for this type");
            };
        }
        Value value;
        synchronized(lock){
            open();long id=data.id().longValueExact();Descriptor ref=descriptors.get(id);DynamicEntry dynamic=dynamicById.get(id);ImmutableDescriptor immutable=immutableById.get(id);
            if(ref!=null&&!ref.internal)value=ref.value;
            else if(dynamic!=null)value=dynamic.descriptor();
            else if(immutable!=null)value=immutable.value();
            else {DelegatedDescriptor delegated=delegatedDescriptors.get(id);if(delegated==null)throw trap("INVALID_DESCRIPTOR","No actual registered logical descriptor");value=delegated.value();}
        }
        if(value==null||!value.type().equals(type))throw trap("INVALID_DESCRIPTOR","Actual nominal descriptor type differs");
        verify(value,data);return value;
    }

    /** Snapshot content is retained by the guarded worker; no native physical address is inferred. */
    static final class AllocationImage {
        private final AllocationSnapshot allocation;private final ContentRef storage,charge;private final BitSet initialized;
        private final List<TypedCell> cells;private final String initEvidence;private final long epoch;
        private AllocationImage(AllocationSnapshot allocation,ContentRef storage,ContentRef charge,BitSet initialized,List<TypedCell> cells,String initEvidence,long epoch){
            this.allocation=allocation;this.storage=storage;this.charge=charge;this.initialized=(BitSet)initialized.clone();this.cells=List.copyOf(cells);this.initEvidence=initEvidence;this.epoch=epoch;
        }
        AllocationSnapshot allocation(){return allocation;}ContentRef byteStorage(){return storage;}ContentRef chargeRef(){return charge;}
        BitSet initialized(){return (BitSet)initialized.clone();}List<TypedCell> cells(){return cells;}String initEvidence(){return initEvidence;}long epoch(){return epoch;}
    }
    static final class StateSnapshot {
        private final R8MemoryState owner;private final Step step;private final long ordinal;private final List<AllocationImage> allocations;private final List<ReferenceSnapshot> references;
        private final List<LeaseSnapshot> leases;private final ContentRef capture;private final boolean complete;
        private StateSnapshot(R8MemoryState owner,Step step,long ordinal,List<AllocationImage> allocations,List<ReferenceSnapshot> references,List<LeaseSnapshot> leases,ContentRef capture,boolean complete){
            this.owner=owner;this.step=step;this.ordinal=ordinal;this.allocations=List.copyOf(allocations);this.references=List.copyOf(references);this.leases=List.copyOf(leases);this.capture=capture;this.complete=complete;
        }
        List<AllocationImage> allocations(){return allocations;}List<ReferenceSnapshot> references(){return references;}List<LeaseSnapshot> leases(){return leases;}
        ContentRef capture(){return capture;}boolean complete(){return complete;}
        Step step(){return step;}
        boolean hasSameState(StateSnapshot other){
            if(other==null||owner!=other.owner||!references.equals(other.references)||!leases.equals(other.leases)||allocations.size()!=other.allocations.size())return false;
            for(int i=0;i<allocations.size();i++){
                AllocationImage a=allocations.get(i),b=other.allocations.get(i);
                if(!a.allocation.equals(b.allocation)||a.epoch!=b.epoch||!a.initialized.equals(b.initialized)||!a.cells.equals(b.cells)
                        ||!a.initEvidence.equals(b.initEvidence)||a.storage.present()!=b.storage.present()
                        ||a.storage.present()&&!a.storage.sha256().equals(b.storage.sha256()))return false;
            }
            return true;
        }
    }
    StateSnapshot snapshot(Step step,Scope scope){
        checkScope(step,scope);List<Allocation> snapshot;long scratch=0;
        synchronized(lock){snapshot=List.copyOf(allocations.values());for(Allocation a:snapshot)if(a.backing!=null)scratch=add(scratch,a.backing.length,bitmap(a.backing.length));}
        R8ManagedMeter.Reservation r=reserve(step,scratch);List<AllocationImage> result=new ArrayList<>();List<ReferenceSnapshot> refs;List<LeaseSnapshot> leaseRows;
        try{
            for(Allocation a:snapshot){
                byte[] copy;BitSet init;long epoch;AllocationSnapshot meta;List<TypedCell> cells;
                synchronized(lock){
                    if(a.pins!=0)throw unavailable("Memory snapshot requires exact quiescent affected allocation");
                    copy=a.kind==AllocationKind.EXTERN_REGION||a.backing==null?null:a.backing.clone();init=a.kind==AllocationKind.EXTERN_REGION?new BitSet():(BitSet)a.initialized.clone();meta=a.snapshot();cells=List.copyOf(a.cells.values());epoch=a.epoch;
                }
                ContentRef storage=copy==null?ContentRef.notCreated("No live logical backing"):store.putBytes(prefix+"-memory-bytes-"+evidenceOrdinal.incrementAndGet(),"application/octet-stream",copy);
                ContentRef chargeRef=a.allocationEvidence==null?ContentRef.notCreated("Actual allocation charge observation unavailable"):a.allocationEvidence;
                result.add(new AllocationImage(meta,storage,chargeRef,init,cells,a.state==AllocationState.UNKNOWN||a.kind==AllocationKind.EXTERN_REGION&&a.state==AllocationState.LIVE?"UNKNOWN":"KNOWN",epoch));
            }
            synchronized(lock){
                for(AllocationImage image:result){Allocation actual=allocations.get(image.allocation.id());if(actual.epoch!=image.epoch)throw unavailable("Memory snapshot epoch changed");}
                refs=descriptors.values().stream().filter(d->!d.internal).map(Descriptor::snapshot).toList();leaseRows=leases.values().stream().map(LeaseRecord::snapshot).toList();
            }
            ContentRef capture=retain("STATE_CAPTURE",Json.obj("step",Long.toString(step.admissionOrdinal),"allocation_ids",result.stream().map(a->Long.toString(a.allocation.id())).toList()));
            if(scratch!=0){R8ManagedMeter.Charge temporary=charge(r,scratch,capture);meter.releaseConfirmed(temporary,capture.artifactId());}finish(r,capture);
            return new StateSnapshot(this,step,observationOrdinal(capture),result,refs,leaseRows,capture,result.stream().allMatch(a->!a.initEvidence().equals("UNKNOWN")));
        }catch(RuntimeException|OutOfMemoryError failure){unknown(r,"reference_memory_snapshot_unavailable");throw failure;}
    }

    static final class ExternalReleasePermit {
        private final R8MemoryState owner;private final Step step;private final Scope scope;private final Descriptor descriptor;
        private final R8ManagedMeter.Reservation reservation;private final ContentRef preflight;private boolean finished;
        private ExternalReleasePermit(R8MemoryState owner,Step step,Scope scope,Descriptor descriptor,R8ManagedMeter.Reservation reservation,ContentRef preflight){
            this.owner=owner;this.step=step;this.scope=scope;this.descriptor=descriptor;this.reservation=reservation;this.preflight=preflight;
        }
        ContentRef preflightEvidence(){return preflight;}
    }
    ExternalReleasePermit prepareExternalRelease(Step step,Scope scope,Protected reference){
        checkScope(step,scope);Descriptor d;AllocationSnapshot observed;
        synchronized(lock){
            d=descriptor(reference);Allocation a=d.allocation;
            if(a.kind!=AllocationKind.EXTERN_REGION||d.leaseId!=0||!d.path.isEmpty()||d.offset.signum()!=0||!d.bounds.equals(new Extent(ZERO,a.size))
                    ||!Set.of("OWNER","NONOWNING").contains(d.type.field("ownership"))||a.pins!=0)throw trap("INVALID_ALLOCATION","Exact registered region release descriptor required");
            checkRetirable(a,scope,false);observed=a.snapshot();
        }
        ContentRef actual=proof(authority.retire(step,scope,observed));R8ManagedMeter.Reservation reservation=reserve(step,meta("FreeIntervalRecord"));
        try{
            synchronized(lock){if(descriptor(reference)!=d||d.allocation.pins!=0)throw unavailable("External release source changed");
                checkRetirable(d.allocation,scope,false);d.allocation.state=AllocationState.RELEASE_PENDING;}
            ContentRef preflight=retain("EXTERNAL_RELEASE_PREFLIGHT",Json.obj("step",Long.toString(step.admissionOrdinal),"actor",scopeWire(scope),"allocation",idWire(d.allocation.id,d.allocation.generation),"authority_ref",actual.wire()));
            return new ExternalReleasePermit(this,step,scope,d,reservation,preflight);
        }catch(RuntimeException failure){synchronized(lock){d.allocation.state=AllocationState.UNKNOWN;}unknown(reservation,"external_release_preflight_unresolved");throw failure;}
    }
    private void own(ExternalReleasePermit permit){if(permit==null||permit.owner!=this||permit.finished)throw invalid("Inactive external release permit");}
    void retireExternal(ExternalReleasePermit permit,ContentRef actualRetirementProof){
        own(permit);Descriptor d=permit.descriptor;Allocation a=d.allocation;
        ContentRef actual=proof(authority.externalRetirement(permit.step,permit.scope,a.snapshot(),actualRetirementProof));
        try{
            synchronized(lock){if(a.state!=AllocationState.RELEASE_PENDING)throw unavailable("External retirement no longer admitted");
                a.state=AllocationState.RETIRED;a.epoch++;a.backing=null;a.initialized.clear();descriptors.values().stream().filter(r->r.allocation==a).forEach(r->r.live=false);}
            ContentRef evidence=retainDirect(permit.step,permit.scope,"EXTERNAL_RETIRED",Json.obj("step",Long.toString(permit.step.admissionOrdinal),"actor",scopeWire(permit.scope),"allocation",idWire(a.id,a.generation),"authority_ref",actual.wire()));
            charge(permit.reservation,meta("FreeIntervalRecord"),evidence);finish(permit.reservation,evidence);
            if(a.backingCharge!=null)meter.releaseConfirmed(a.backingCharge,evidence.artifactId());permit.finished=true;
        }catch(RuntimeException failure){synchronized(lock){a.state=AllocationState.UNKNOWN;}permit.finished=true;unknown(permit.reservation,"external_retirement_unresolved");throw failure;}
    }
    void abandonRelease(ExternalReleasePermit permit,ContentRef observed){
        own(permit);ContentRef actual=proof(authority.externalUnstarted(permit.step,permit.scope,"extern.region.release",observed));
        synchronized(lock){if(permit.descriptor.allocation.state!=AllocationState.RELEASE_PENDING)throw unavailable("External release state differs");permit.descriptor.allocation.state=AllocationState.LIVE;}
        finish(permit.reservation,actual);permit.finished=true;
    }
    void holdReleaseUnknown(ExternalReleasePermit permit,ContentRef observed){
        own(permit);proof(observed);synchronized(lock){permit.descriptor.allocation.state=AllocationState.UNKNOWN;}permit.finished=true;unknown(permit.reservation,observed.artifactId());
    }
}
