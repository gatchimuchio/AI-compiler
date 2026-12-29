package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8ManagedMeter.Actor;
import aic.R8ManagedMeter.Step;
import aic.R8MemoryState.Scope;
import java.math.BigInteger;
import java.util.*;

/** Actual event, relation and ordinary race ledger for one controlled run. */
final class R8ConcurrencyLedger {
    static final String SCHEMA="DP11_FinalConcurrencyArtifacts.schema.json";
    enum Origin { REAL_NATIVE,REFERENCE_MODEL,FIXTURE,REPLAY }
    enum ActorKind { NATIVE_THREAD,LOGICAL_TASK }
    enum SemanticEvent { INITIALIZE,ORDINARY_READ,ORDINARY_WRITE,ATOMIC_READ,ATOMIC_WRITE,ATOMIC_RMW,CAS_FAILED,FENCE,SYNC,ACTOR,UNSAFE_BOUNDARY }
    enum Order { RELAXED,ACQUIRE,RELEASE,ACQ_REL,SEQ_CST }
    enum Relation { SB,RF,MO,SW,HB,SC,DATA_DEPENDENCY,ADDRESS_DEPENDENCY,CONTROL_DEPENDENCY }
    enum SyncKind { SPAWN_START,SCHEDULER_HANDOFF,TERMINAL_JOIN,MUTEX_UNLOCK_ACQUIRE,SEMAPHORE_MATCH,ONCE_PUBLISH_OBSERVE,CONDITION_REACQUIRE }
    record WorkerIdentity(String id,Long generation,ContentRef actualProof) {
        WorkerIdentity {Objects.requireNonNull(actualProof);if((id==null)!=(generation==null)||generation!=null&&generation<=0)throw invalid("Actual worker identity/generation pair differs");}
    }
    record Location(long allocationId,long generation,BigInteger offset,BigInteger size,String typeId,Map<String,Object> typeLayout) {
        Location {if(allocationId<=0||generation<=0||offset==null||offset.signum()<0||size==null||size.signum()<=0||!R8LogicalValue.isU64(offset.add(size)))throw invalid("Invalid actual live location extent");
            text(typeId);typeLayout=Map.copyOf(typeLayout);R8Schema.ofAsset(SCHEMA).validate("Location",wire(allocationId,generation,offset,size,typeLayout));}
        private static Map<String,Object> wire(long allocationId,long generation,BigInteger offset,BigInteger size,Map<String,Object> typeLayout){
            return Json.obj("allocation_id",Long.toString(allocationId),"generation",Long.toString(generation),"offset_bytes",offset.toString(),"size_bytes",size.toString(),"type_layout",typeLayout);
        }
        Map<String,Object> wire(){return wire(allocationId,generation,offset,size,typeLayout);}
        BigInteger upper(){return offset.add(size);}
        boolean overlaps(Location other){return allocationId==other.allocationId&&generation==other.generation&&offset.compareTo(other.upper())<0&&other.offset.compareTo(upper())<0;}
    }
    private record ActorKey(long id,long generation){}
    private static final class ActorState {
        final Actor actor;final ActorKind kind;final Scope creation;WorkerIdentity worker;long sequence;Event last;
        Map<ActorKey,Long> clock=new HashMap<>();
        ActorState(Actor actor,ActorKind kind,Scope creation,WorkerIdentity worker){this.actor=actor;this.kind=kind;this.creation=creation;this.worker=worker;}
        Map<String,Object> wire(){return Json.obj("actor_id",Long.toString(actor.actorId()),"generation",Long.toString(actor.generation()),
                "actual_worker_id",worker.id()==null?none("No actual native worker in this origin"):known(worker.id()),
                "actual_worker_generation",worker.generation()==null?none("No actual native worker in this origin"):known(Long.toString(worker.generation())),
                "actor_kind",kind.name(),"creation_scope",scope(creation));}
    }
    static final class Event {
        private final R8ConcurrencyLedger owner;private final Step step;private final String id,site,operation;private final Actor actor;private final long sequence;
        private final SemanticEvent kind;private final Location location;private final Order order;private final byte[] read,write;
        private final String observation;private final ContentRef evidence;private final Map<String,Object> actorWire;private final Map<ActorKey,Long> clock;
        private final Event rf,mo,sc;private final List<Event> sw;
        private Event(R8ConcurrencyLedger owner,Step step,String id,String site,String operation,ActorState actor,long sequence,SemanticEvent kind,Location location,Order order,
                      byte[] read,byte[] write,String observation,ContentRef evidence,Map<ActorKey,Long> clock,Event rf,Event mo,Event sc,List<Event> sw){
            this.owner=owner;this.step=step;this.id=id;this.site=site;this.operation=operation;this.actor=actor.actor;this.sequence=sequence;this.kind=kind;this.location=location;this.order=order;
            this.read=read==null?null:read.clone();this.write=write==null?null:write.clone();this.observation=observation;this.evidence=evidence;this.actorWire=actor.wire();
            this.clock=Map.copyOf(clock);this.rf=rf;this.mo=mo;this.sc=sc;this.sw=List.copyOf(sw);
        }
        String id(){return id;}Step step(){return step;}Actor actor(){return actor;}long sequence(){return sequence;}ContentRef evidence(){return evidence;}
        SemanticEvent kind(){return kind;}Location location(){return location;}Order order(){return order;}String operation(){return operation;}
        Map<String,Object> wire(R8EvidenceStore.RunIdentity run){
            return Json.obj("kind","MemoryEvent","run",run.wire(),"event_id",id,"actor",actorWire,"sequence",Long.toString(sequence),"site",site,"operation",operation,
                    "semantic_event",kind.name(),"observation",observation,"location",location==null?none("No memory location"):known(location.wire()),
                    "order",order==null?none("No atomic order"):known(order.name()),"read_bits",bits(read,location),"write_bits",bits(write,location),
                    "rf_source",relation(rf,observation),"mo_predecessor",relation(mo,observation),"sc_predecessor",relation(sc,observation),
                    "sw_sources",sw.stream().map(Event::id).toList(),"actual_evidence",evidence.wire());
        }
        byte[] writeBits(){return write==null?null:write.clone();}
    }
    record SyncSource(Event source,SyncKind kind,ContentRef actualMatchingProof){SyncSource{Objects.requireNonNull(source);Objects.requireNonNull(kind);Objects.requireNonNull(actualMatchingProof);}}
    record Dependency(Event source,Relation kind,ContentRef evidence){Dependency{if(!Set.of(Relation.DATA_DEPENDENCY,Relation.ADDRESS_DEPENDENCY,Relation.CONTROL_DEPENDENCY).contains(kind))throw invalid("Actual dependency kind required");Objects.requireNonNull(source);Objects.requireNonNull(evidence);}}
    record Edge(String source,String destination,Relation kind,ContentRef evidence){
        Map<String,Object> wire(){return Json.obj("source",source,"destination",destination,"kind",kind.name(),"evidence",evidence.wire());}
    }
    interface Authority {
        WorkerIdentity verifyActor(Actor actor,ActorKind kind,Scope creation,ContentRef actualBirth);
        ContentRef admit(Step source,Scope eventActor,String operation,SemanticEvent kind,Location location,Order order,ContentRef admission);
        ContentRef observe(Permit permit,SemanticEvent actualKind,Order order,byte[] read,byte[] write,ContentRef actualEvidence);
        ContentRef verifySynchronization(Permit permit,SyncSource actual,ContentRef actualEvidence);
        ContentRef verifyDependency(Permit permit,Dependency actual,ContentRef actualEvidence);
        ContentRef verifyUnknown(Permit permit,ContentRef actualUnknown);
        ContentRef verifyUnstarted(Permit permit,ContentRef actualUnstarted);
        Location ordinaryLocation(Step step,Scope scope,long allocationId,long generation,BigInteger lower,BigInteger size,R8TypedCore.Type type,ContentRef admission);
    }
    static final class Permit {
        private final R8ConcurrencyLedger owner;private final Step step;private final Scope scope;private final String operation,site;private final SemanticEvent kind;
        private final Location admittedLocation;private Location location;private final Order order;private final ContentRef admission;private final long reservedBytes,maxSources;
        private final R8ManagedMeter.Reservation reservation;private boolean settled;
        private Permit(R8ConcurrencyLedger owner,Step step,Scope scope,String site,String operation,SemanticEvent kind,Location location,Order order,ContentRef admission,long reservedBytes,long maxSources,R8ManagedMeter.Reservation reservation){
            this.owner=owner;this.step=step;this.scope=scope;this.site=site;this.operation=operation;this.kind=kind;this.admittedLocation=location;this.location=location;this.order=order;this.admission=admission;
            this.reservedBytes=reservedBytes;this.maxSources=maxSources;this.reservation=reservation;
        }
        Scope scope(){return scope;}Step step(){return step;}String operation(){return operation;}SemanticEvent kind(){return kind;}Location location(){return location;}Location admittedLocation(){return admittedLocation;}Order order(){return order;}ContentRef admission(){return admission;}
    }
    private final R8EvidenceStore store;private final R8ManagedMeter meter;private final Authority authority;private final Origin origin;private final R8SymbolJson.Checkpoint checkpoint;
    private final Object managedGate=new Object();private final Map<ActorKey,ActorState> actors=new LinkedHashMap<>();
    private final Map<Location,List<Event>> modifications=new LinkedHashMap<>();private final Map<String,Event> events=new LinkedHashMap<>();
    private final List<Edge> edges=new ArrayList<>();private Event lastSc;private long nextEvent;private boolean unknown;
    private record AllocationKey(long id,long generation){}
    record OrdinaryAccess(int index,long allocationId,long generation,BigInteger lower,BigInteger size,R8TypedCore.Type type,boolean read,boolean write) {
        OrdinaryAccess {if(index<0||allocationId<=0||generation<=0||lower.signum()<0||size.signum()<0||!read&&!write)throw invalid("Invalid ordinary access plan");}
    }
    private record Stamp(BigInteger lower,BigInteger upper,Event event,R8ManagedMeter.Charge charge){}
    private static final class RaceBook {
        List<Stamp> writes=new ArrayList<>();Map<ActorKey,List<Stamp>> reads=new LinkedHashMap<>();
    }
    private final Map<AllocationKey,RaceBook> race=new LinkedHashMap<>();
    private final Set<OrdinaryBatch> pendingOrdinary=new LinkedHashSet<>();
    private final Set<Permit> pendingEvents=new LinkedHashSet<>();
    private record OrdinaryEvent(int index,boolean write,Permit permit){}
    static final class OrdinaryBatch {
        private final R8ConcurrencyLedger owner;private final Step step;private final Scope scope;private final List<OrdinaryEvent> permits;private final R8ManagedMeter.Reservation reservation;
        private final long capacity;private boolean settled;
        private OrdinaryBatch(R8ConcurrencyLedger owner,Step step,Scope scope,List<OrdinaryEvent> permits,R8ManagedMeter.Reservation reservation,long capacity){
            this.owner=owner;this.step=step;this.scope=scope;this.permits=List.copyOf(permits);this.reservation=reservation;this.capacity=capacity;
        }
    }
    static final class Retirement {
        private final R8ConcurrencyLedger owner;private final List<Permit> permits;private boolean settled;
        private Retirement(R8ConcurrencyLedger owner,List<Permit> permits){this.owner=owner;this.permits=List.copyOf(permits);}
    }
    R8ConcurrencyLedger(R8EvidenceStore store,R8ManagedMeter meter,Authority authority,Origin origin,R8SymbolJson.Checkpoint checkpoint){
        this.store=Objects.requireNonNull(store);this.meter=Objects.requireNonNull(meter);this.authority=Objects.requireNonNull(authority);
        this.origin=Objects.requireNonNull(origin);this.checkpoint=Objects.requireNonNull(checkpoint);
    }
    Object managedGate(){return managedGate;}
    Origin origin(){return origin;}
    synchronized void registerActor(Actor actor,ActorKind kind,Scope creation,ContentRef actualBirth,Step source,R8ManagedMeter.Site entrySite){
        checkpoint.check();proof(actualBirth);same(actor,creation.actor(),"Actual actor creation scope");
        ActorKey key=key(actor);require(!actors.containsKey(key),"Logical actor generation reused");
        WorkerIdentity worker=Objects.requireNonNull(authority.verifyActor(actor,kind,creation,actualBirth));proof(worker.actualProof());
        if(origin==Origin.REAL_NATIVE&&worker.id()==null)throw unavailable("Actual native worker identity required");
        long bytes=add(stride("OwnerScopeRecord"),stride("IdentityRecord"),stride("ClockRecord"));
        R8ManagedMeter.Reservation reserve=source!=null?meter.reserve(source,R8ManagedMeter.Demand.counters(Map.of(meter.runKey(R8ManagedMeter.Metric.NATIVE_HEAP),bytes)))
                :meter.reserveEntryMetadata(actor,entrySite,bytes);
        try{var charge=meter.observeCommitted(reserve,Map.of(meter.runKey(R8ManagedMeter.Metric.NATIVE_HEAP),bytes),Map.of(),worker.actualProof().artifactId());
            meter.finishKnownUnused(reserve,worker.actualProof().artifactId());actors.put(key,new ActorState(actor,kind,creation,worker));
        }catch(RuntimeException|OutOfMemoryError failure){unknown=true;throw failure;}
    }
    synchronized Permit reserve(Step original,Scope actor,String operation,SemanticEvent kind,Location location,Order order,ContentRef admission){
        return reserve(original,actor,operation,kind,location,order,admission,1);
    }
    synchronized Permit reserve(Step original,Scope actor,String operation,SemanticEvent kind,Location location,Order order,ContentRef admission,long maximumMatchedSources){
        Objects.requireNonNull(original);checkpoint.check();actor(actor.actor());proof(admission);text(operation);if(maximumMatchedSources<0)throw invalid("Negative synchronization source bound");
        ContentRef actual=proof(authority.admit(original,actor,operation,kind,location,order,admission));
        long sourceBound=atomic(kind)||kind==SemanticEvent.FENCE?add(maximumMatchedSources,events.size()):maximumMatchedSources;
        long reserved=eventBytes(sourceBound,location==null||!atomic(kind)&&kind!=SemanticEvent.INITIALIZE?0:exact(location.size()));
        var reservation=meter.reserve(original,R8ManagedMeter.Demand.counters(Map.of(meter.runKey(R8ManagedMeter.Metric.NATIVE_HEAP),reserved)));
        Permit permit=new Permit(this,original,actor,site(original.site),operation,kind,location,order,actual,reserved,sourceBound,reservation);
        pendingEvents.add(permit);return permit;
    }
    private long eventBytes(long sources,long byteCount){
        return add(stride("TaggedEventSlot"),stride("IdentityRecord"),stride("ClockRecord"),Math.multiplyExact(stride("ClockEntryRecord"),actors.size()),
                Math.multiplyExact(stride("SliceDescriptor"),add(sources,8)),Math.multiplyExact(byteCount,2));
    }
    synchronized Event initialize(Step step,Scope scope,String operation,Location location,byte[] initial,ContentRef actualRegistration){
        require(Thread.holdsLock(managedGate),"Managed location initialization must hold actual shared gate");
        List<Event> prior=modifications.get(location);
        if(prior!=null){
            Event last=prior.get(prior.size()-1);require(Arrays.equals(last.write,initial),"Actual initialized backing and protected current modification differ");return prior.get(0);
        }
        for(Location registered:modifications.keySet())if(registered.overlaps(location))throw trap("ATOMIC_LOCATION_CONFLICT","Overlapping atomic location differs from live key");
        Permit permit=reserve(step,scope,operation,SemanticEvent.INITIALIZE,location,null,actualRegistration);
        return observeAtomic(permit,SemanticEvent.INITIALIZE,null,null,initial,List.of(),List.of(),actualRegistration);
    }
    synchronized Event observe(Permit permit,byte[] read,byte[] write,List<SyncSource> synchronization,List<Dependency> dependencies,ContentRef actualEvidence){
        if(atomic(permit.kind())||permit.kind()==SemanticEvent.FENCE||permit.kind()==SemanticEvent.INITIALIZE)
            return observeAtomic(permit,permit.kind(),permit.order(),read,write,synchronization,dependencies,actualEvidence);
        return append(permit,permit.kind(),permit.order(),read,write,synchronization,dependencies,actualEvidence);
    }
    synchronized Event observeAtomic(Permit permit,SemanticEvent actualKind,Order effectiveOrder,byte[] read,byte[] write,List<SyncSource> synchronization,List<Dependency> dependencies,ContentRef actualEvidence){
        require(Thread.holdsLock(managedGate),"Managed atomic/fence observation outside shared physical gate");
        if(origin==Origin.REAL_NATIVE)throw unavailable("Native RF/MO/SC requires actual independently identified native witness");
        require(permit.kind()==actualKind||permit.kind()==SemanticEvent.ATOMIC_RMW&&actualKind==SemanticEvent.CAS_FAILED,"Actual atomic operation kind differs from reserved transition");
        return append(permit,actualKind,effectiveOrder,read,write,synchronization,dependencies,actualEvidence);
    }
    private Event append(Permit p,SemanticEvent actualKind,Order order,byte[] read,byte[] write,List<SyncSource> synchronization,List<Dependency> dependencies,ContentRef actualEvidence){
        pending(p);checkpoint.check();proof(actualEvidence);ActorState actor=actor(p.scope.actor());
        validateShape(p,actualKind,order,read,write);
        ContentRef observed=proof(authority.observe(p,actualKind,order,read,write,actualEvidence));
        long sequence=Math.incrementExact(actor.sequence);Map<ActorKey,Long> clock=new HashMap<>(actor.clock);
        Map<Event,ContentRef> sw=new LinkedHashMap<>();List<Event> history=p.location==null?null:modifications.get(p.location);
        Event rf=null,mo=null,sc=order==Order.SEQ_CST?lastSc:null;
        if(actualKind==SemanticEvent.INITIALIZE){
            require(history==null,"Atomic location initialization repeated");
            for(Location old:modifications.keySet())require(!old.overlaps(p.location),"Atomic location registration overlaps another key");
        }else if(atomic(actualKind)){
            require(history!=null&&!history.isEmpty(),"Atomic location has no actual initialized modification");
            Event last=history.get(history.size()-1);
            if(read!=null){require(Arrays.equals(last.write,read),"Managed atomic old bits do not match actual current MO");rf=last;}
            if(write!=null)mo=last;
            if(rf!=null&&acquires(order))collectRelease(rf,sw,observed);
        }else if(actualKind==SemanticEvent.FENCE&&acquires(order)){
            for(Event prior:events.values())if(key(prior.actor).equals(key(actor.actor))&&prior.rf!=null)collectRelease(prior.rf,sw,observed);
        }
        for(SyncSource source:synchronization){
            require(actualKind==SemanticEvent.SYNC||actualKind==SemanticEvent.ACTOR,"Explicit synchronization only on actual sync/actor events");
            own(source.source());proof(source.actualMatchingProof());sw.put(source.source(),proof(authority.verifySynchronization(p,source,actualEvidence)));
        }
        if(sw.size()>p.maxSources)throw unavailable("Actual synchronization metadata exceeds pre-reserved source bound");
        for(Event source:sw.keySet())source.clock.forEach((key,value)->clock.merge(key,value,Math::max));
        clock.put(key(actor.actor),sequence);
        long identity=Math.incrementExact(nextEvent);String id="concurrency-event-"+identity;
        Event event=new Event(this,p.step,id,p.site,p.operation,actor,sequence,actualKind,p.location,order,read,write,"KNOWN",observed,clock,rf,mo,sc,List.copyOf(sw.keySet()));
        List<Edge> actualEdges=new ArrayList<>();
        if(actor.last!=null)actualEdges.add(edge(actor.last,event,Relation.SB,observed));
        if(rf!=null)actualEdges.add(edge(rf,event,Relation.RF,observed));
        if(mo!=null)actualEdges.add(edge(mo,event,Relation.MO,observed));
        if(sc!=null)actualEdges.add(edge(sc,event,Relation.SC,observed));
        sw.forEach((source,evidence)->actualEdges.add(edge(source,event,Relation.SW,evidence)));
        for(Dependency dependency:dependencies){own(dependency.source());proof(dependency.evidence());actualEdges.add(edge(dependency.source(),event,dependency.kind(),proof(authority.verifyDependency(p,dependency,actualEvidence))));}
        long actualBytes=add(stride("TaggedEventSlot"),stride("IdentityRecord"),stride("ClockRecord"),Math.multiplyExact(stride("ClockEntryRecord"),clock.size()),
                Math.multiplyExact(stride("SliceDescriptor"),actualEdges.size()),read==null?0:read.length,write==null?0:write.length);
        if(actualBytes>p.reservedBytes){unknown=true;meter.holdUnknown(p.reservation,observed.artifactId());p.settled=true;throw unavailable("Actual event/clock metadata exceeds pre-reserved capacity");}
        R8Schema.ofAsset(SCHEMA).validate("MemoryEvent",event.wire(store.identity()));
        try{
            meter.observeCommitted(p.reservation,Map.of(meter.runKey(R8ManagedMeter.Metric.NATIVE_HEAP),actualBytes),Map.of(),observed.artifactId());
            meter.finishKnownUnused(p.reservation,observed.artifactId());p.settled=true;pendingEvents.remove(p);
            nextEvent=identity;events.put(id,event);edges.addAll(actualEdges);actor.sequence=sequence;actor.last=event;actor.clock=clock;
            if(write!=null&&(atomic(actualKind)||actualKind==SemanticEvent.INITIALIZE))modifications.computeIfAbsent(p.location,k->new ArrayList<>()).add(event);
            if(order==Order.SEQ_CST)lastSc=event;
            return event;
        }catch(RuntimeException|OutOfMemoryError failure){unknown=true;throw failure;}
    }
    private void collectRelease(Event source,Map<Event,ContentRef> sw,ContentRef actualEvidence){
        for(Event candidate=source;candidate!=null;candidate=candidate.mo){
            if(releases(candidate.order))sw.put(candidate,actualEvidence);
            for(Event fence:events.values())if(fence.kind==SemanticEvent.FENCE&&releases(fence.order)
                    &&key(fence.actor).equals(key(candidate.actor))&&fence.sequence<candidate.sequence)sw.put(fence,actualEvidence);
            if(candidate.kind!=SemanticEvent.ATOMIC_RMW)break;
        }
    }
    private void validateShape(Permit p,SemanticEvent kind,Order order,byte[] read,byte[] write){
        if(atomic(kind)||kind==SemanticEvent.INITIALIZE){
            require(p.location!=null,"Atomic event lacks exact location");int size=p.location.size().intValueExact();
            require((read==null||read.length==size)&&(write==null||write.length==size),"Actual atomic bit width differs from location");
            if(kind==SemanticEvent.INITIALIZE)require(order==null&&read==null&&write!=null,"Invalid atomic initialization transition");
            if(kind==SemanticEvent.ATOMIC_READ||kind==SemanticEvent.CAS_FAILED)require(read!=null&&write==null&&Set.of(Order.RELAXED,Order.ACQUIRE,Order.SEQ_CST).contains(order),"Invalid atomic read/effective failed CAS order");
            if(kind==SemanticEvent.ATOMIC_WRITE)require(read==null&&write!=null&&Set.of(Order.RELAXED,Order.RELEASE,Order.SEQ_CST).contains(order),"Invalid atomic store order");
            if(kind==SemanticEvent.ATOMIC_RMW)require(read!=null&&write!=null&&order!=null,"Invalid atomic read-modify-write observation");
        }else if(kind==SemanticEvent.FENCE)require(p.location==null&&read==null&&write==null&&order!=null&&order!=Order.RELAXED,"Invalid fence location/order");
        else require(order==null&&read==null&&write==null,"Ordinary/sync event cannot claim atomic bits/order");
    }
    synchronized void abandon(Permit permit,ContentRef actualUnstarted){
        pending(permit);proof(actualUnstarted);ContentRef observed=proof(authority.verifyUnstarted(permit,actualUnstarted));
        meter.finishKnownUnused(permit.reservation,observed.artifactId());permit.settled=true;pendingEvents.remove(permit);
    }
    synchronized void holdUnknown(Permit permit,ContentRef actualUnknown){
        require(permit!=null&&permit.owner==this,"Foreign event permit");proof(actualUnknown);unknown=true;
        if(permit.settled)return;
        ContentRef actual=proof(authority.verifyUnknown(permit,actualUnknown));
        meter.holdUnknown(permit.reservation,actual.artifactId());permit.settled=true;pendingEvents.remove(permit);
        ActorState actor=actor(permit.scope.actor());long identity=Math.incrementExact(nextEvent),sequence=Math.incrementExact(actor.sequence);
        Event event=new Event(this,permit.step,"concurrency-event-"+identity,permit.site,permit.operation,actor,sequence,permit.kind,permit.location,permit.order,
                null,null,"UNKNOWN",actual,actor.clock,null,null,null,List.of());
        R8Schema.ofAsset(SCHEMA).validate("MemoryEvent",event.wire(store.identity()));events.put(event.id,event);nextEvent=identity;actor.sequence=sequence;
    }
    synchronized OrdinaryBatch prepareOrdinary(Step step,Scope scope,List<OrdinaryAccess> accesses,ContentRef admission){
        proof(admission);ActorState current=actor(scope.actor());Map<ActorKey,Long> clock=current.clock;List<OrdinaryEvent> permits=new ArrayList<>();
        List<Location> locations=new ArrayList<>();List<OrdinaryAccess> nonempty=new ArrayList<>();long records=0;
        for(OrdinaryAccess access:accesses){
            checkpoint.check();if(access.size().signum()==0)continue;
            Location location=authority.ordinaryLocation(step,scope,access.allocationId(),access.generation(),access.lower(),access.size(),access.type(),admission);
            require(location.allocationId()==access.allocationId()&&location.generation()==access.generation()&&location.offset().equals(access.lower())&&location.size().equals(access.size()),"Actual ordinary location differs from guarded bytes");
            for(Location atomic:modifications.keySet())if(location.overlaps(atomic))throw trap("DATA_RACE","Ordinary access overlaps live atomic location");
            for(OrdinaryBatch batch:pendingOrdinary)if(!key(batch.scope.actor()).equals(key(scope.actor())))for(OrdinaryEvent pending:batch.permits)
                if(!pending.permit.settled&&location.overlaps(pending.permit.location)&&(access.write()||pending.write))throw trap("DATA_RACE","Conflicting concurrent ordinary access lacks happens-before");
            RaceBook book=race.get(allocation(location));
            if(book!=null){
                for(Stamp old:book.writes)if(overlap(old,location))requireOrdered(old.event,current,clock);
                if(access.write())for(List<Stamp> rows:book.reads.values())for(Stamp old:rows)if(overlap(old,location))requireOrdered(old.event,current,clock);
                if(access.read())records=add(records,3,Math.multiplyExact(2,book.reads.getOrDefault(key(scope.actor()),List.of()).stream().filter(old->overlap(old,location)).count()));
                if(access.write()){
                    long overlaps=book.writes.stream().filter(old->overlap(old,location)).count();
                    for(List<Stamp> rows:book.reads.values())overlaps=add(overlaps,rows.stream().filter(old->overlap(old,location)).count());
                    records=add(records,3,Math.multiplyExact(2,overlaps));
                }
            }else records=add(records,(access.read()?3:0)+(access.write()?3:0));
            nonempty.add(access);locations.add(location);
        }
        // Earlier accesses in this same admitted batch can introduce at most two endpoints per access.
        records=add(records,Math.multiplyExact(4L,Math.multiplyExact(nonempty.size(),nonempty.size())));
        long capacity=Math.multiplyExact(records,add(stride("RaceIntervalRecord"),stride("ReadClockEntry")));
        R8ManagedMeter.Reservation reserve=meter.reserve(step,R8ManagedMeter.Demand.counters(Map.of(meter.runKey(R8ManagedMeter.Metric.NATIVE_HEAP),capacity)));
        try{
            for(int i=0;i<nonempty.size();i++){OrdinaryAccess access=nonempty.get(i);Location at=locations.get(i);
                if(access.read())permits.add(new OrdinaryEvent(access.index(),false,reserve(step,scope,"ordinary.read",SemanticEvent.ORDINARY_READ,at,null,admission,0)));
                if(access.write())permits.add(new OrdinaryEvent(access.index(),true,reserve(step,scope,"ordinary.write",SemanticEvent.ORDINARY_WRITE,at,null,admission,0)));
            }
            OrdinaryBatch batch=new OrdinaryBatch(this,step,scope,permits,reserve,capacity);pendingOrdinary.add(batch);return batch;
        }catch(RuntimeException failure){
            for(OrdinaryEvent p:permits)try{abandon(p.permit,admission);}catch(RuntimeException unavailable){failure.addSuppressed(unavailable);meter.holdUnknown(p.permit.reservation,admission.artifactId());}
            meter.finishKnownUnused(reserve,admission.artifactId());throw failure;
        }
    }
    synchronized void finishOrdinary(OrdinaryBatch batch,Set<Integer> readIndexes,Map<Integer,BigInteger> writeExtents,ContentRef actual){
        require(batch!=null&&batch.owner==this&&!batch.settled&&pendingOrdinary.contains(batch),"Missing pending ordinary race reservation");proof(actual);
        try{
            List<OrdinaryEvent> observed=new ArrayList<>();
            for(int index:readIndexes)for(OrdinaryEvent planned:batch.permits)if(!planned.write&&planned.index==index)observed.add(planned);
            for(int index:writeExtents.keySet())for(OrdinaryEvent planned:batch.permits)if(planned.write&&planned.index==index)observed.add(planned);
            for(OrdinaryEvent planned:batch.permits)if(!observed.contains(planned))abandon(planned.permit,actual);
            for(OrdinaryEvent planned:observed){
                BigInteger size=planned.write?writeExtents.get(planned.index):readIndexes.contains(planned.index)?planned.permit.location.size():null;
                if(size==null||size.signum()==0){abandon(planned.permit,actual);continue;}
                Location admitted=planned.permit.admittedLocation;
                require(size.signum()>0&&size.compareTo(admitted.size())<=0,"Observed ordinary extent exceeds pre-reserved interval");
                if(!size.equals(admitted.size()))planned.permit.location=new Location(admitted.allocationId(),admitted.generation(),admitted.offset(),size,admitted.typeId(),admitted.typeLayout());
                Event event=observe(planned.permit,null,null,List.of(),List.of(),actual);Location location=event.location;RaceBook book=race.computeIfAbsent(allocation(location),k->new RaceBook());
                if(planned.write){
                    book.writes=replace(batch,book.writes,location,event,false,actual);
                    book.reads.replaceAll((actor,reads)->replace(batch,reads,location,null,true,actual));book.reads.values().removeIf(List::isEmpty);
                }else {
                    ActorKey actor=key(batch.scope.actor());book.reads.put(actor,replace(batch,book.reads.getOrDefault(actor,List.of()),location,event,true,actual));
                }
            }
            meter.finishKnownUnused(batch.reservation,actual.artifactId());batch.settled=true;pendingOrdinary.remove(batch);
        }catch(RuntimeException|OutOfMemoryError failure){unknownOrdinary(batch,actual);throw failure;}
    }
    private List<Stamp> replace(OrdinaryBatch batch,List<Stamp> prior,Location location,Event next,boolean read,ContentRef actual){
        List<Stamp> result=new ArrayList<>(),retired=new ArrayList<>();
        for(Stamp old:prior){
            if(!overlap(old,location)){result.add(old);continue;}retired.add(old);
            if(old.lower.compareTo(location.offset())<0)result.add(stamp(batch,old.lower,location.offset(),old.event,read,actual));
            if(old.upper.compareTo(location.upper())>0)result.add(stamp(batch,location.upper(),old.upper,old.event,read,actual));
        }
        if(next!=null)result.add(stamp(batch,location.offset(),location.upper(),next,read,actual));
        result.sort(Comparator.comparing(Stamp::lower));for(Stamp old:retired)meter.releaseConfirmed(old.charge,actual.artifactId());
        return result;
    }
    private Stamp stamp(OrdinaryBatch batch,BigInteger lower,BigInteger upper,Event event,boolean read,ContentRef actual){
        long bytes=add(stride("RaceIntervalRecord"),read?stride("ReadClockEntry"):0);
        var charge=meter.observeCommitted(batch.reservation,Map.of(meter.runKey(R8ManagedMeter.Metric.NATIVE_HEAP),bytes),Map.of(),actual.artifactId());
        return new Stamp(lower,upper,event,charge);
    }
    synchronized void unknownOrdinary(OrdinaryBatch batch,ContentRef actual){
        proof(actual);unknown=true;if(batch==null||batch.settled)return;
        for(OrdinaryEvent planned:batch.permits)if(!planned.permit.settled)holdUnknown(planned.permit,actual);
        meter.holdUnknown(batch.reservation,actual.artifactId());batch.settled=true;
    }
    private static AllocationKey allocation(Location location){return new AllocationKey(location.allocationId,location.generation);}
    synchronized void retireOrdinaryAllocation(long allocationId,long generation,ContentRef actualRetirement){
        proof(actualRetirement);AllocationKey key=new AllocationKey(allocationId,generation);
        for(OrdinaryBatch batch:pendingOrdinary)for(OrdinaryEvent event:batch.permits)
            require(!allocation(event.permit.location).equals(key),"Retired allocation has a pending ordinary access");
        RaceBook book=race.remove(key);if(book==null)return;
        for(Stamp old:book.writes)meter.releaseConfirmed(old.charge,actualRetirement.artifactId());
        for(List<Stamp> reads:book.reads.values())for(Stamp old:reads)meter.releaseConfirmed(old.charge,actualRetirement.artifactId());
    }
    private static boolean overlap(Stamp stamp,Location location){return stamp.lower.compareTo(location.upper())<0&&location.offset().compareTo(stamp.upper)<0;}
    private static void requireOrdered(Event old,ActorState current,Map<ActorKey,Long> clock){
        if(!key(old.actor).equals(key(current.actor))&&!before(old.clock,clock))throw trap("DATA_RACE","Actual ordinary accesses conflict without happens-before");
    }
    synchronized Retirement prepareRetirement(Step step,Scope scope,long allocationId,long generation,ContentRef actualQuiescence){
        require(Thread.holdsLock(managedGate),"Atomic retirement outside actual shared gate");proof(actualQuiescence);ActorState current=actor(scope.actor());
        List<Permit> permits=new ArrayList<>();
        try{
            for(var entry:modifications.entrySet()){
                Location at=entry.getKey();if(at.allocationId()!=allocationId||at.generation()!=generation)continue;
                Set<Event> actualWrites=new HashSet<>(entry.getValue());
                for(Event e:events.values())if(actualWrites.contains(e)||e.rf!=null&&actualWrites.contains(e.rf))requireOrdered(e,current,current.clock);
                permits.add(reserve(step,scope,"ref.borrow.release",SemanticEvent.SYNC,at,null,actualQuiescence,0));
            }
            return new Retirement(this,permits);
        }catch(RuntimeException failure){for(Permit p:permits)try{abandon(p,actualQuiescence);}catch(RuntimeException lost){failure.addSuppressed(lost);holdUnknown(p,actualQuiescence);}throw failure;}
    }
    synchronized void completeRetirement(Retirement retirement,ContentRef actualRetirement){
        require(retirement!=null&&retirement.owner==this&&!retirement.settled&&Thread.holdsLock(managedGate),"Missing actual atomic retirement reservation");
        proof(actualRetirement);
        try{
            for(Permit permit:retirement.permits){observe(permit,null,null,List.of(),List.of(),actualRetirement);require(modifications.remove(permit.location)!=null,"Atomic location already retired");}
            retirement.settled=true;
        }catch(RuntimeException failure){unknownRetirement(retirement,actualRetirement);throw failure;}
    }
    synchronized void unknownRetirement(Retirement retirement,ContentRef actual){
        proof(actual);unknown=true;
        if(retirement!=null&&!retirement.settled){for(Permit p:retirement.permits)if(!p.settled)holdUnknown(p,actual);retirement.settled=true;}
    }
    synchronized void markUnknown(ContentRef actual){proof(actual);unknown=true;}
    synchronized boolean happensBefore(Event a,Event b){own(a);own(b);return a!=b&&before(a.clock,b.clock);}
    synchronized void verifyActorTransferEvent(Event actual,Step operation){own(actual);require(actual.step()==operation&&actual.kind()==SemanticEvent.ACTOR&&Set.of("actor.spawn","actor.join").contains(actual.operation()),"Actual actor handoff event differs from original operation");}
    private static boolean before(Map<ActorKey,Long> from,Map<ActorKey,Long> to){
        for(var entry:from.entrySet())if(entry.getValue()>to.getOrDefault(entry.getKey(),0L))return false;return true;
    }
    synchronized List<Event> events(){return List.copyOf(events.values());}
    synchronized List<Edge> edges(){return List.copyOf(edges);}
    synchronized Map<String,Object> actorIdentity(Actor actual){return Map.copyOf(actor(actual).wire());}
    record Snapshot(List<Map<String,Object>> eventRows,List<Map<String,Object>> relationRows,List<ContentRef> parents,boolean complete){}
    synchronized Snapshot snapshot(){
        List<Map<String,Object>> rows=events.values().stream().map(e->e.wire(store.identity())).toList(),relations=edges.stream().map(Edge::wire).toList();
        Set<ContentRef> parents=new LinkedHashSet<>();for(Event e:events.values())parents.add(e.evidence());for(Edge e:edges)parents.add(e.evidence());
        boolean complete=!unknown&&pendingEvents.isEmpty()&&pendingOrdinary.isEmpty();
        if(complete)R8ConcurrencyRelations.validate(rows,relations,checkpoint);
        return new Snapshot(rows,relations,List.copyOf(parents),complete);
    }
    private static Edge edge(Event source,Event destination,Relation kind,ContentRef evidence){
        if(source==destination)throw invalid("Reflexive concurrency edge");return new Edge(source.id,destination.id,kind,evidence);
    }
    private void own(Event e){require(e!=null&&e.owner==this&&events.get(e.id)==e,"Foreign concurrency event identity");}
    private ActorState actor(Actor a){ActorState result=actors.get(key(a));require(result!=null,"Actual actor generation not admitted");return result;}
    private void pending(Permit p){require(p!=null&&p.owner==this&&!p.settled,"Missing pending actual concurrency transition");}
    private static ActorKey key(Actor actor){return new ActorKey(actor.actorId(),actor.generation());}
    private static boolean atomic(SemanticEvent kind){return Set.of(SemanticEvent.ATOMIC_READ,SemanticEvent.ATOMIC_WRITE,SemanticEvent.ATOMIC_RMW,SemanticEvent.CAS_FAILED).contains(kind);}
    private static boolean acquires(Order order){return order==Order.ACQUIRE||order==Order.ACQ_REL||order==Order.SEQ_CST;}
    private static boolean releases(Order order){return order==Order.RELEASE||order==Order.ACQ_REL||order==Order.SEQ_CST;}
    private static Map<String,Object> scope(Scope s){return Json.obj("actor_id",Long.toString(s.actor().actorId()),"scope_kind",s.kind().name(),"scope_identity",s.identity(),"lifetime_id",Long.toString(s.lifetimeId()));}
    private static Map<String,Object> bits(byte[] bits,Location location){return bits==null?none("No observed atomic bits"):known(Json.obj("type_id",location.typeId(),"bits_hex",HexFormat.of().formatHex(bits)));}
    private static Map<String,Object> relation(Event e,String observation){return e==null?(observation.equals("UNKNOWN")?Json.obj("kind","UNKNOWN","reason","Actual relation unavailable"):none("No applicable relation")):known(e.id);}
    private static Map<String,Object> known(Object value){return Json.obj("kind","KNOWN","value",value);}
    private static Map<String,Object> none(String reason){return Json.obj("kind","NONE","reason",reason);}
    private static String site(R8ManagedMeter.Site site){return site.module()+"/"+site.function()+"/"+site.block()+"/"+site.node()+(site.edge()==null?"":"/"+site.edge());}
    private ContentRef proof(ContentRef ref){if(ref==null||!ref.present())throw unavailable("Actual concurrency evidence unavailable");store.verifyPresent(ref);return ref;}
    private static long stride(String kind){return R8NativeSidecars.stride(kind);}
    private static long add(long... values){long n=0;for(long v:values)n=Math.addExact(n,v);return n;}
    private static long exact(BigInteger n){try{return n.longValueExact();}catch(ArithmeticException e){throw new AicException("E_LIMIT","Actual concurrency extent exceeds resource domain");}}
    private static void text(String s){if(s==null||s.isBlank())throw invalid("Missing actual concurrency identity");}
    private static void require(boolean c,String reason){if(!c)throw invalid(reason);}
    private static void same(Object a,Object b,String reason){require(Objects.equals(a,b),reason+" differs");}
    private static AicException invalid(String s){return new AicException("E_TYPE",s);}
    private static AicException unavailable(String s){return new AicException("E_ENFORCEMENT_UNAVAILABLE",s);}
    private static R8NumericValue.Trap trap(String kind,String message){return new R8NumericValue.Trap(kind,message);}
}
