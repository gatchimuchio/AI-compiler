package aic;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Run-wide cumulative actor admission, owned by the trusted controller. */
final class R8ActorLedger {
    enum Domain { CONTROL, COMPILER, NATIVE }
    enum Role { SUPERVISOR, BOOTSTRAP, WORKER, MODEL_ADAPTER, LINKER, NATIVE_ROOT, SERVICE_CHILD, FFI_HELPER, OTHER_HELPER }
    enum Charge { PROCESS_ONLY, PROCESS_AND_CHILD }
    enum State { RESERVED, START_UNKNOWN, LIVE, TERMINATION_UNKNOWN, RETIRED, NOT_STARTED }

    /** Canonical host physical PID and generation from the installed observer. */
    record Identity(long pid,String generation) {
        Identity { if(pid<=0)throw invalid("Actual physical PID required");text(generation); }
    }
    record LaunchIntent(String operationId,Domain domain,Role role,Identity physicalParent,Identity logicalParent,Charge charge) {
        LaunchIntent {
            text(operationId);Objects.requireNonNull(domain);Objects.requireNonNull(role);
            Objects.requireNonNull(physicalParent);Objects.requireNonNull(charge);
            if(role==Role.NATIVE_ROOT&&(domain!=Domain.NATIVE||logicalParent!=null))throw invalid("Native root actor classification differs");
        }
        boolean childStart(){return charge==Charge.PROCESS_AND_CHILD;}
    }
    record AdmissionKey(String runId,long reservationId,LaunchIntent intent) {
        AdmissionKey { text(runId);if(reservationId<=0)throw invalid("Invalid actor reservation");Objects.requireNonNull(intent); }
    }
    record Birth(Identity identity,Identity actualPhysicalParent,R8GuardChannel.Ref observation) {
        Birth { Objects.requireNonNull(identity);Objects.requireNonNull(actualPhysicalParent);Objects.requireNonNull(observation); }
    }
    record Terminal(Identity identity,R8GuardChannel.Ref observation) {
        Terminal { Objects.requireNonNull(identity);Objects.requireNonNull(observation); }
    }
    record ActorRecord(AdmissionKey admission,R8GuardChannel.Ref priorAdmission,Birth birth,Terminal terminal) {
        ActorRecord { Objects.requireNonNull(admission);Objects.requireNonNull(priorAdmission);Objects.requireNonNull(birth); }
    }
    /** Actual exact birth identities, including retirees; incomplete histories
     * contain only the independently established actual prefix. */
    record History(List<ActorRecord> actors,int observedProcesses,int observedChildren,boolean complete,boolean quiescent,
                   R8GuardChannel.Ref observation) {
        History {
            actors=List.copyOf(actors);Objects.requireNonNull(observation);
            if(observedProcesses<0||observedChildren<0||observedChildren>observedProcesses)throw invalid("Invalid actor history amounts");
        }
    }
    record NativeAuthorization(Charge rootCharge,R8GuardChannel.Ref priorAdmission) {
        NativeAuthorization { Objects.requireNonNull(rootCharge);Objects.requireNonNull(priorAdmission); }
    }

    /** Installed trusted host producer. Validate actual run, operation, scope,
     * pre-admission, identities and observation. No-start requires affirmative
     * proof of no creation. Native history proves pre-consumption admission,
     * all births and retirements, and absence of unregistered actors. */
    interface Authority {
        R8GuardChannel.Ref authorize(AdmissionKey key);
        Birth observeBirth(AdmissionKey key,R8GuardChannel.Ref priorAdmission,R8GuardChannel.Ref actual);
        void observeNotStarted(AdmissionKey key,R8GuardChannel.Ref priorAdmission,R8GuardChannel.Ref actual);
        Terminal observeTerminal(ActorRecord actor,R8GuardChannel.Ref actual);
        History observePrior(String runId,R8GuardChannel.Ref actual);
        NativeAuthorization authorizeNative(NativeAdmission slice);
        ActorRecord observeNativeRoot(NativeAdmission slice,Identity identity,R8GuardChannel.Ref actual);
        void authorizeMeterClaim(NativeAdmission slice,ActorRecord root,R8ManagedMeter.RunIdentity runtime);
        History observeNative(NativeAdmission slice,R8GuardChannel.Ref actual);
    }

    static final class Reservation {
        private final R8ActorLedger owner;
        private final AdmissionKey key;
        private final R8GuardChannel.Ref priorAdmission;
        private State state=State.RESERVED;
        private R8GuardChannel.Ref settlement;
        private Reservation(R8ActorLedger owner,AdmissionKey key,R8GuardChannel.Ref priorAdmission){this.owner=owner;this.key=key;this.priorAdmission=priorAdmission;}
        AdmissionKey key(){return key;}
        R8GuardChannel.Ref priorAdmission(){return priorAdmission;}
    }

    record MeterPrior(int processCount,int childCount) {}
    /** The native root is charged once by the native meter. Its physical
     * direct-child charge, if applicable, is in the child baseline. */
    static final class NativeAdmission {
        private final R8ActorLedger owner;
        private final String operationId;
        private final long generation;
        private final int priorProcessCount,priorChildCount,processCapacity,childCapacity;
        private NativeAuthorization authorization;
        private ActorRecord root;
        private R8ManagedMeter.RunIdentity meterIdentity;
        private NativeAdmission(R8ActorLedger owner,String operationId,long generation,int priorProcessCount,int priorChildCount,
                                int processCapacity,int childCapacity){
            this.owner=owner;this.operationId=operationId;this.generation=generation;this.priorProcessCount=priorProcessCount;
            this.priorChildCount=priorChildCount;this.processCapacity=processCapacity;this.childCapacity=childCapacity;
        }
        String runId(){return owner.runId;}
        String operationId(){return operationId;}
        long generation(){return generation;}
        int priorProcessCount(){return priorProcessCount;}
        int priorChildCount(){return priorChildCount;}
        int processCapacity(){return processCapacity;}
        int childCapacity(){return childCapacity;}
        Charge rootCharge(){return authorization==null?null:authorization.rootCharge();}
        R8GuardChannel.Ref priorAdmission(){if(authorization==null)throw unavailable("Native pre-admission absent");return authorization.priorAdmission();}
        void observeNativeRoot(Identity identity,R8GuardChannel.Ref actual){owner.observeNativeRoot(this,identity,actual);}
        MeterPrior claim(long processLimit,long childLimit,R8ManagedMeter.RunIdentity runtime){return owner.claim(this,processLimit,childLimit,runtime);}
        boolean meterClaimed(R8ManagedMeter.RunIdentity runtime){return owner.meterClaimed(this,runtime);}
        R8GuardChannel.Ref rootBirthEvidence(){return owner.rootBirthEvidence(this);}
        void reconcile(R8GuardChannel.Ref actual,long processes,long children){owner.reconcileNative(this,actual,processes,children);}
        void unstarted(R8GuardChannel.Ref actual){owner.nativeUnstarted(this,actual);}
        void unknown(R8GuardChannel.Ref actual){owner.nativeUnknown(this,actual);}
    }

    record ActorView(ActorRecord actor,State state) {}
    record ReservationView(AdmissionKey key,R8GuardChannel.Ref priorAdmission,State state,R8GuardChannel.Ref lastObservation) {}
    record Snapshot(String runId,int processLimit,int childLimit,int processSpent,int childSpent,int processHeld,int childHeld,
                    boolean admissionsClosed,boolean nativeDelegated,boolean unresolved,boolean knownLimitViolation,
                    List<ActorView> actors,List<ReservationView> reservations,List<R8GuardChannel.Ref> retainedHistory,
                    boolean allWorkloadTerminal,boolean allActorsTerminal) {
        Snapshot { actors=List.copyOf(actors);reservations=List.copyOf(reservations);retainedHistory=List.copyOf(retainedHistory); }
    }

    private static final class Tracked {
        ActorRecord record;
        State state;
        Tracked(ActorRecord record){this.record=record;state=record.terminal()==null?State.LIVE:State.RETIRED;}
    }
    private final String runId;
    private final int processLimit,childLimit;
    private final Authority authority;
    private final Map<Long,Reservation> pending=new LinkedHashMap<>();
    private final Map<Identity,Tracked> actors=new LinkedHashMap<>();
    private final Map<Identity,ActorRecord> nativePrefix=new LinkedHashMap<>();
    private final List<R8GuardChannel.Ref> historyRefs=new ArrayList<>();
    private int processSpent,childSpent,heldProcesses,heldChildren;
    private long nextId;
    private boolean closed,historyUnknown,knownLimitViolation,initialized;
    private NativeAdmission nativeSlice;

    R8ActorLedger(String runId,int processLimit,int childLimit,Authority authority){
        text(runId);if(processLimit<1||processLimit>32||childLimit<0||childLimit>16)throw invalid("Run actor ceilings differ");
        this.runId=runId;this.processLimit=processLimit;this.childLimit=childLimit;this.authority=Objects.requireNonNull(authority);
    }


    /** Import actual earlier pre-reservations and births across a protected
     * process boundary. No post-hoc registration of unadmitted actors. */
    synchronized void importPrior(R8GuardChannel.Ref actual){
        Objects.requireNonNull(actual);
        if(initialized||closed||nativeSlice!=null||!actors.isEmpty()||!pending.isEmpty())throw invalid("Prior actor history already initialized");
        initialized=true;retain(actual);
        try{
            History history=Objects.requireNonNull(authority.observePrior(runId,actual));requireRef(actual,history.observation());
            if(history.observedProcesses()>processLimit||history.observedChildren()>childLimit){knownLimitViolation=true;throw limit();}
            validateHistory(history,null);checkAmount(history);commitHistory(history.actors());
            if(!history.complete())throw unavailable("Prior actor admission/birth history unresolved");
        }catch(RuntimeException e){historyUnknown=true;closed=true;throw e;}
    }

    synchronized Reservation reserve(LaunchIntent intent){
        Objects.requireNonNull(intent);ensureAdmission();initialized=true;
        if(intent.domain()==Domain.NATIVE)throw invalid("Native launches consume the exclusive delegation");
        if(intent.logicalParent()!=null){
            Tracked parent=actors.get(intent.logicalParent());
            if(parent==null||parent.state!=State.LIVE)throw invalid("Actual live logical parent required");
        }
        if(processSpent+heldProcesses>=processLimit||(intent.childStart()&&childSpent+heldChildren>=childLimit))throw limit();
        AdmissionKey key=new AdmissionKey(runId,allocateId(),intent);
        R8GuardChannel.Ref approval=Objects.requireNonNull(authority.authorize(key));
        retain(approval);
        Reservation reservation=new Reservation(this,key,approval);
        pending.put(key.reservationId(),reservation);heldProcesses++;if(intent.childStart())heldChildren++;
        return reservation;
    }

    synchronized Identity born(Reservation reservation,R8GuardChannel.Ref actual){
        ownPending(reservation);Objects.requireNonNull(actual);retain(actual);
        try{
            Birth birth=Objects.requireNonNull(authority.observeBirth(reservation.key,reservation.priorAdmission,actual));
            requireRef(actual,birth.observation());
            ActorRecord record=new ActorRecord(reservation.key,reservation.priorAdmission,birth,null);
            checkRecord(record,actors);commitOne(record);settle(reservation,State.LIVE,actual);return birth.identity();
        }catch(RuntimeException e){reservation.state=State.START_UNKNOWN;reservation.settlement=actual;throw e;}
    }

    synchronized void unstarted(Reservation reservation,R8GuardChannel.Ref actual){
        ownPending(reservation);Objects.requireNonNull(actual);retain(actual);
        try{authority.observeNotStarted(reservation.key,reservation.priorAdmission,actual);settle(reservation,State.NOT_STARTED,actual);}
        catch(RuntimeException e){reservation.state=State.START_UNKNOWN;reservation.settlement=actual;throw e;}
    }
    synchronized void unknown(Reservation reservation,R8GuardChannel.Ref actual){
        ownPending(reservation);if(actual!=null)retain(actual);reservation.state=State.START_UNKNOWN;reservation.settlement=actual;
    }

    synchronized void retire(Identity identity,R8GuardChannel.Ref actual){
        Tracked actor=liveActor(identity);Objects.requireNonNull(actual);retain(actual);
        try{
            Terminal terminal=Objects.requireNonNull(authority.observeTerminal(actor.record,actual));requireRef(actual,terminal.observation());
            if(!identity.equals(terminal.identity()))throw invalid("Terminal physical identity differs");
            actor.record=new ActorRecord(actor.record.admission(),actor.record.priorAdmission(),actor.record.birth(),terminal);actor.state=State.RETIRED;
        }catch(RuntimeException e){actor.state=State.TERMINATION_UNKNOWN;throw e;}
    }
    synchronized void terminationUnknown(Identity identity){liveActor(identity).state=State.TERMINATION_UNKNOWN;}

    synchronized NativeAdmission delegateNative(String operationId){
        text(operationId);ensureAdmission();initialized=true;
        if(!pending.isEmpty())throw unavailable("Prior actor reservations must settle before native delegation");
        if(actors.values().stream().noneMatch(a->a.state==State.LIVE&&a.record.admission().intent().role()==Role.SUPERVISOR
                &&a.record.admission().intent().domain()==Domain.CONTROL))throw unavailable("Actual live run supervisor required before native delegation");
        int processes=processLimit-processSpent,children=childLimit-childSpent;
        if(processes<1)throw limit();
        NativeAdmission slice=new NativeAdmission(this,operationId,allocateId(),processSpent,childSpent,processes,children);
        slice.authorization=Objects.requireNonNull(authority.authorizeNative(slice));
        if(slice.rootCharge()==Charge.PROCESS_AND_CHILD&&children<1)throw limit();
        retain(slice.priorAdmission());
        nativeSlice=slice;return slice;
    }

    private synchronized void observeNativeRoot(NativeAdmission slice,Identity identity,R8GuardChannel.Ref actual){
        ownSlice(slice);Objects.requireNonNull(identity);Objects.requireNonNull(actual);
        if(slice.root!=null)throw invalid("Actual native root already observed");retain(actual);
        ActorRecord root=Objects.requireNonNull(authority.observeNativeRoot(slice,identity,actual));
        requireRef(actual,root.birth().observation());checkRecord(root,actors);
        LaunchIntent intent=root.admission().intent();
        if(!identity.equals(root.birth().identity())||root.terminal()!=null||root.admission().reservationId()!=slice.generation
                ||intent.role()!=Role.NATIVE_ROOT||!slice.operationId.equals(intent.operationId())||intent.charge()!=slice.rootCharge()
                ||!root.priorAdmission().equals(slice.priorAdmission()))
            throw invalid("Actual native root differs from delegated pre-admission");
        slice.root=root;nativePrefix.put(identity,root);
    }

    private synchronized MeterPrior claim(NativeAdmission slice,long processCap,long childCap,R8ManagedMeter.RunIdentity runtime){
        ownSlice(slice);Objects.requireNonNull(runtime);
        if(closed||slice.root==null||slice.meterIdentity!=null||processCap!=processLimit||childCap!=childLimit)
            throw unavailable("Actual native root bound to exclusive meter required");
        authority.authorizeMeterClaim(slice,slice.root,runtime);slice.meterIdentity=runtime;
        return new MeterPrior(slice.priorProcessCount,slice.priorChildCount+(slice.rootCharge()==Charge.PROCESS_AND_CHILD?1:0));
    }

    private synchronized R8GuardChannel.Ref rootBirthEvidence(NativeAdmission slice){
        if(slice.owner!=this||slice.root==null)throw unavailable("Actual native root birth unavailable");
        return slice.root.birth().observation();
    }
    private synchronized boolean meterClaimed(NativeAdmission slice,R8ManagedMeter.RunIdentity runtime){ownSlice(slice);return slice.root!=null&&runtime.equals(slice.meterIdentity);}

    /** Only a complete, quiescent verified transcript releases unused capacity.
     * Retained known births do not disappear if later observations are uncertain. */
    synchronized void reconcileNative(NativeAdmission slice,R8GuardChannel.Ref actual,long meterProcessCount,long meterChildCount){
        ownSlice(slice);Objects.requireNonNull(actual);retain(actual);
        History history=Objects.requireNonNull(authority.observeNative(slice,actual));requireRef(actual,history.observation());
        if(history.observedProcesses()>slice.processCapacity||history.observedChildren()>slice.childCapacity){
            knownLimitViolation=true;closed=true;throw limit();
        }
        validateHistory(history,slice);checkAmount(history);retainNativePrefix(history.actors());
        if(!history.complete()||!history.quiescent()||history.actors().stream().anyMatch(a->a.terminal()==null))
            throw unavailable("Native actor history or terminal quiescence unresolved");
        if(!history.actors().isEmpty()&&(slice.root==null||slice.meterIdentity==null))
            throw unavailable("Actual native root or its meter claim unresolved");
        if(meterProcessCount!=slice.priorProcessCount+history.observedProcesses()||meterChildCount!=slice.priorChildCount+history.observedChildren())
            throw unavailable("Native meter and independent actual actor totals differ");
        commitHistory(history.actors());nativePrefix.clear();nativeSlice=null;
    }
    synchronized void nativeUnknown(NativeAdmission slice,R8GuardChannel.Ref actual){
        ownSlice(slice);if(actual!=null)retain(actual);
    }
    private synchronized void nativeUnstarted(NativeAdmission slice,R8GuardChannel.Ref actual){
        ownSlice(slice);if(slice.root!=null||slice.meterIdentity!=null||!nativePrefix.isEmpty())throw invalid("Native birth already observed");
        reconcileNative(slice,actual,slice.priorProcessCount,slice.priorChildCount);
    }
    synchronized void closeAdmissions(){closed=true;}


    synchronized Snapshot snapshot(){
        List<ActorView> views=new ArrayList<>();
        actors.values().forEach(a->views.add(new ActorView(a.record,a.state)));
        nativePrefix.values().forEach(a->views.add(new ActorView(a,a.terminal()==null?State.LIVE:State.RETIRED)));
        List<ReservationView> reservations=pending.values().stream().map(r->new ReservationView(r.key,r.priorAdmission,r.state,r.settlement)).toList();
        int knownNativeProcesses=nativePrefix.size();
        int knownNativeChildren=(int)nativePrefix.values().stream().filter(a->a.admission().intent().childStart()).count();
        int heldP=heldProcesses,heldC=heldChildren;
        if(nativeSlice!=null){heldP+=nativeSlice.processCapacity-knownNativeProcesses;heldC+=nativeSlice.childCapacity-knownNativeChildren;}
        if(historyUnknown){heldP=processLimit-processSpent;heldC=childLimit-childSpent;}
        boolean accounted=!historyUnknown&&!knownLimitViolation&&nativeSlice==null&&pending.isEmpty();
        boolean workload=accounted&&actors.values().stream().noneMatch(a->a.record.admission().intent().domain()!=Domain.CONTROL&&a.state!=State.RETIRED);
        boolean terminal=accounted&&actors.values().stream().allMatch(a->a.state==State.RETIRED);
        boolean unresolved=historyUnknown||nativeSlice!=null||pending.values().stream().anyMatch(r->r.state==State.START_UNKNOWN)
                ||actors.values().stream().anyMatch(a->a.state==State.TERMINATION_UNKNOWN);
        return new Snapshot(runId,processLimit,childLimit,processSpent+knownNativeProcesses,childSpent+knownNativeChildren,heldP,heldC,
                closed,nativeSlice!=null,unresolved,knownLimitViolation,views,reservations,historyRefs,workload,terminal);
    }

    private void ensureAdmission(){
        if(closed||historyUnknown||knownLimitViolation||nativeSlice!=null)throw unavailable("Run actor admissions unavailable");
        if(pending.values().stream().anyMatch(r->r.state==State.START_UNKNOWN)||actors.values().stream().anyMatch(a->a.state==State.TERMINATION_UNKNOWN))
            throw unavailable("Actual actor start or terminal evidence unresolved");
    }
    private void ownPending(Reservation reservation){
        if(reservation==null||reservation.owner!=this||pending.get(reservation.key.reservationId())!=reservation
                ||(reservation.state!=State.RESERVED&&reservation.state!=State.START_UNKNOWN))throw invalid("Foreign or settled actor reservation");
    }
    private void ownSlice(NativeAdmission slice){if(slice==null||slice.owner!=this||nativeSlice!=slice)throw invalid("Foreign or settled native actor delegation");}
    private Tracked liveActor(Identity identity){
        Tracked actor=actors.get(Objects.requireNonNull(identity));
        if(actor==null||(actor.state!=State.LIVE&&actor.state!=State.TERMINATION_UNKNOWN))throw invalid("Actual live actor identity unavailable");
        return actor;
    }
    private void settle(Reservation reservation,State state,R8GuardChannel.Ref actual){
        pending.remove(reservation.key.reservationId());heldProcesses--;if(reservation.key.intent().childStart())heldChildren--;
        reservation.state=state;reservation.settlement=actual;
    }
    private long allocateId(){nextId=Math.incrementExact(nextId);return nextId;}
    private void retain(R8GuardChannel.Ref actual){if(!historyRefs.contains(actual))historyRefs.add(actual);}

    private static void checkAmount(History history){
        long children=history.actors().stream().filter(a->a.admission().intent().childStart()).count();
        if(history.observedProcesses()!=history.actors().size()||history.observedChildren()!=children)throw invalid("Actual actor identities and cumulative amounts differ");
        if(history.quiescent()&&history.actors().stream().anyMatch(a->a.terminal()==null))throw invalid("Actor history quiescence contradicts actual retirements");
    }
    private void validateHistory(History history,NativeAdmission slice){
        if(history.actors().size()>32)throw invalid("Actor history exceeds bounded registry");
        Map<Identity,Tracked> observed=new LinkedHashMap<>(actors);
        Set<Long> ids=new HashSet<>();actors.values().forEach(a->ids.add(a.record.admission().reservationId()));
        int roots=0;
        for(ActorRecord record:history.actors()){
            if(slice!=null){
                LaunchIntent intent=record.admission().intent();
                if(intent.domain()!=Domain.NATIVE||record.admission().reservationId()<slice.generation)
                    throw invalid("Actor outside exclusive native delegation");
                if(intent.role()==Role.NATIVE_ROOT){
                    roots++;
                    if(record.admission().reservationId()!=slice.generation||!slice.operationId.equals(intent.operationId())||slice.rootCharge()!=intent.charge()
                            ||!slice.priorAdmission().equals(record.priorAdmission()))
                        throw invalid("Native root differs from pre-admission");
                }else if(record.admission().reservationId()==slice.generation||intent.logicalParent()==null)
                    throw invalid("Native child lacks distinct admission and logical parent");
            }
            if(!ids.add(record.admission().reservationId()))throw invalid("Duplicate actor admission identity");
            checkRecord(record,observed);observed.put(record.birth().identity(),new Tracked(record));
        }
        if(slice!=null&&!history.actors().isEmpty()&&roots!=1)throw invalid("Actual native history lacks unique root process");
    }
    private void retainNativePrefix(List<ActorRecord> records){
        Map<Identity,ActorRecord> incoming=new LinkedHashMap<>();records.forEach(r->incoming.put(r.birth().identity(),r));
        for(Map.Entry<Identity,ActorRecord> old:nativePrefix.entrySet()){
            ActorRecord actual=incoming.get(old.getKey()),previous=old.getValue();
            if(actual==null||!previous.admission().equals(actual.admission())||!previous.priorAdmission().equals(actual.priorAdmission())
                    ||!previous.birth().equals(actual.birth())||(previous.terminal()!=null&&!previous.terminal().equals(actual.terminal())))
                throw invalid("Native reconciliation omitted or changed earlier actual observation");
        }
        nativePrefix.clear();nativePrefix.putAll(incoming);
    }
    private void checkRecord(ActorRecord record,Map<Identity,Tracked> registry){
        AdmissionKey key=record.admission();Birth birth=record.birth();
        if(!runId.equals(key.runId())||!key.intent().physicalParent().equals(birth.actualPhysicalParent())||birth.identity().equals(birth.actualPhysicalParent()))
            throw invalid("Actor physical parent or run differs from admission");
        if(record.terminal()!=null&&!record.terminal().identity().equals(birth.identity()))throw invalid("Terminal physical identity differs");
        if(registry.containsKey(birth.identity()))throw invalid("Duplicate actual physical identity");
        for(Tracked old:registry.values())if(old.record.birth().identity().pid()==birth.identity().pid()&&old.state!=State.RETIRED)
            throw invalid("Physical PID reused before exact prior retirement");
        if(key.intent().logicalParent()!=null&&!registry.containsKey(key.intent().logicalParent()))
            throw invalid("Logical parent absent from actual actor registry");
    }
    private void commitOne(ActorRecord record){
        actors.put(record.birth().identity(),new Tracked(record));processSpent++;
        if(record.admission().intent().childStart())childSpent++;
        nextId=Math.max(nextId,record.admission().reservationId());
    }
    private void commitHistory(List<ActorRecord> records){for(ActorRecord record:records)commitOne(record);}
    private static void requireRef(R8GuardChannel.Ref expected,R8GuardChannel.Ref actual){if(!expected.equals(actual))throw invalid("Actual observation reference differs");}
    private static void text(String value){if(value==null||value.isBlank()||value.length()>4096)throw invalid("Actual actor identity value absent");}
    private static AicException invalid(String message){return new AicException("E_PERMISSION",message);}
    private static AicException unavailable(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private static AicException limit(){return new AicException("E_LIMIT","Run cumulative process or child capacity exceeded");}
}
