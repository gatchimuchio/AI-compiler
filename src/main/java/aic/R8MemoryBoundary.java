package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8LogicalValue.*;
import aic.R8ManagedMeter.Step;
import aic.R8TypedCore.*;
import aic.R8MemoryState.*;
import aic.R8VectorMath.*;
import java.math.BigInteger;
import java.util.*;

/** D08 explicit external-region and vector transitions over actual protected memory state. */
final class R8MemoryBoundary {
    private static final BigInteger MAX=BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    enum Ownership {BORROWED,TRANSFERRED}
    enum RegionLife {LIVE,RETIRED,UNKNOWN}
    record RegionProof(String runId,String regionId,BigInteger address,BigInteger extent,BigInteger alignment,
                       String rights,Ownership ownership,String deallocator,ContentRef evidence){
        RegionProof{
            Objects.requireNonNull(ownership);present(evidence);nonempty(runId);nonempty(regionId);u64(address);u64(extent);positiveAlignment(alignment);
            if(!Set.of("RO","RW").contains(rights)||address.add(extent).compareTo(MAX)>0||address.mod(alignment).signum()!=0||
                    (ownership==Ownership.TRANSFERRED)!=(deallocator!=null&&!deallocator.isBlank()))throw invalid("Invalid actual region shape/ownership");
        }
    }
    /** Trusted actual hardware interval and pin. Raw bits on their own are never this proof. */
    record PhysicalScope(String runId,String boundaryId,String regionId,BigInteger lower,BigInteger upper,String rights,ContentRef evidence){
        PhysicalScope{nonempty(runId);nonempty(boundaryId);nonempty(regionId);u64(lower);u64(upper);present(evidence);if(lower.compareTo(upper)>0||!Set.of("RO","RW").contains(rights))throw invalid("Invalid pinned physical extent");}
        void contains(BigInteger address,BigInteger bytes,boolean writing){if(address==null||bytes==null||address.signum()<0||bytes.signum()<0||address.compareTo(MAX)>0||address.compareTo(lower)<0||address.add(bytes).compareTo(upper)>0)throw new R8NumericValue.Trap("MEMORY_RANGE_FAILURE","Raw address is outside actual pinned scope");if(writing&&!rights.equals("RW"))throw new R8NumericValue.Trap("REFERENCE_RIGHTS_FAILURE","Actual pinned scope has no write authority");}
    }
    record ExportProof(PhysicalScope scope,BigInteger actualAddress,ContentRef evidence){
        ExportProof{Objects.requireNonNull(scope);present(evidence);scope.contains(actualAddress,BigInteger.ZERO,false);}
    }
    record RegionInit(byte[] knownBytes,BitSet initialized){
        RegionInit{knownBytes=knownBytes.clone();initialized=(BitSet)initialized.clone();if(initialized.length()>knownBytes.length)throw invalid("Invalid region initialized extent");}
        @Override public byte[] knownBytes(){return knownBytes.clone();}@Override public BitSet initialized(){return (BitSet)initialized.clone();}
    }
    record Request(Step step,Scope scope,String opcode,String boundaryId,Protected capability,Protected token){
        Request{Objects.requireNonNull(step);Objects.requireNonNull(scope);nonempty(opcode);nonempty(boundaryId);Objects.requireNonNull(capability);}
    }
    record Dispatch(int lane,BigInteger address,BigInteger bytes,boolean write,Type valueType,Value value){
        Dispatch{u64(address);u64(bytes);Objects.requireNonNull(valueType);if(write!=(value!=null)||value!=null&&!valueType.equals(value.type()))throw invalid("Exact typed external transfer required");}
    }
    record LaneReceipt(int lane,StartState start,LaneState state,BigInteger actualBytes,Value completed,ContentRef evidence){
        LaneReceipt{Objects.requireNonNull(start);Objects.requireNonNull(state);present(evidence);if(actualBytes!=null)u64(actualBytes);}
    }
    /** Actual protected broker observation, including terminal continuation and exact event/log evidence. */
    record Terminal(OutcomeKind outcome,ForeignError error,TokenReceipt token,BigInteger bytes,Value value,RegionProof registered,
                    RegionInit initialization,ContentRef effectTrace){
        Terminal{Objects.requireNonNull(outcome);present(effectTrace);if(bytes!=null)u64(bytes);if(outcome!=OutcomeKind.COMPLETED&&value!=null)throw invalid("Incomplete external effect cannot fabricate typed value");if(outcome==OutcomeKind.UNKNOWN&&(error!=null||registered!=null))throw invalid("Unknown external result cannot invent known region/error");}
    }
    /** Sole DI10/15 native authority. Implementations must bind actual grant,
     * protected capability/token liveness, guard/readback, exact operation and
     * resource holds. A caller's IR attribute/address is never authority. */
    interface Authority {
        ContentRef authorizeRawBits(Request request,RawPointer raw,Set<String> requiredRights);
        PhysicalScope rawScope(Request request,RawPointer raw,String requiredRight);
        ExportProof exportReference(Request request,Protected reference,ReferenceSnapshot actual);
        void verifyRegion(Request request,RegionProof proof,ReferenceSnapshot current);
        Session admit(Request request,RegionProof region,List<Dispatch> ordered,MemoryPlan plan);
        Session admitRegistration(Request request,Registration registration,ContentRef preReservedMemory);
        Session admitRelease(Request request,RegionProof region,ContentRef actualRetirementPreflight);
        Session admitRaw(Request request,PhysicalScope actualScope,Dispatch dispatch);
        Session admitVector(Request request,Protected base,RegionProof region,List<Dispatch> ordered,MemoryPlan plan,ForeignError knownPrestartError);
        void verifyVector(Request request,Session session,MemoryPlan plan,VectorPreflight guard,List<LaneReceipt> lanes,Terminal terminal);
        void verifyTerminal(Request request,Session session,Terminal terminal);
        void verifyLane(Request request,Session session,Dispatch dispatch,LaneReceipt receipt);
        ContentRef pinProof(Request request,RegionProof region,ReferenceSnapshot current,BigInteger address,BigInteger length,String rights);
        void verifyPinTerminal(Request request,ContentRef pinProof,ContentRef actualTerminal);
        ContentRef proveAdmissionUnstarted(Request request,Throwable failure);
    }
    interface Session extends AutoCloseable {
        VectorPreflight preflight();
        ContentRef start(); // actual logical event and token transition before any irreversible dispatch
        LaneReceipt dispatch(Dispatch dispatch);
        Terminal finish();
        List<LaneReceipt> finalLanes();
        Terminal unknown(Throwable interruption); // protected observation/freeze, never retry
        @Override void close();
    }
    record EffectResult(Terminal observed,Protected region,ContentRef trace){EffectResult{present(trace);}}
    private static final class Region {
        final RegionProof proof;final Protected reference;RegionLife life=RegionLife.LIVE;
        Region(RegionProof proof,Protected reference){this.proof=proof;this.reference=reference;}
    }
    private record RegionKey(long allocation,long generation){}
    private final R8MemoryState state;private final Graph graph;private final R8LogicalLayout.Layouts layouts;
    private final Authority authority;private final R8SymbolJson.Checkpoint checkpoint;
    private final Map<RegionKey,Region> regions=new LinkedHashMap<>();
    private record UnresolvedRegion(BigInteger address,BigInteger extent,ContentRef evidence){}
    private final List<UnresolvedRegion> unresolvedRegions=new ArrayList<>();
    private record HeldPin(Request request,Pin actualPin,ContentRef proof){}
    private final List<HeldPin> heldPins=new ArrayList<>();
    R8MemoryBoundary(R8MemoryState state,Graph graph,R8LogicalLayout.Layouts layouts,Authority authority,R8SymbolJson.Checkpoint checkpoint){
        this.state=Objects.requireNonNull(state);this.graph=Objects.requireNonNull(graph);this.layouts=Objects.requireNonNull(layouts);this.authority=authority;this.checkpoint=Objects.requireNonNull(checkpoint);
    }
    private Authority actual(){if(authority==null)throw unavailable("Actual native boundary grant/guard/broker unavailable");return authority;}
    private static void expect(Request request,String opcode){if(!opcode.equals(request.opcode()))throw invalid("Actual memory boundary opcode differs");}
    private Region region(Request request,Protected reference){ReferenceSnapshot snapshot=state.snapshotReference(reference);Region region=regions.get(new RegionKey(snapshot.allocationId(),snapshot.generation()));if(!snapshot.live()||region==null||region.life!=RegionLife.LIVE)throw unavailable("Live registered physical region proof unavailable");actual().verifyRegion(request,region.proof,snapshot);return region;}

    private static R8NumericValue.Scalar unsigned(R8NumericValue.Scalar v){if(v.type().kind()!=R8NumericValue.Kind.INT||v.type().signed()||v.type().width()!=64)throw invalid("Exact u64 raw carrier required");return v;}
    RawPointer rawFromInt(Request request,Type rawType,R8NumericValue.Scalar bits){
        expect(request,"raw.from.int");RawPointer pointer=new RawPointer(rawType,unsigned(bits).unsigned());present(actual().authorizeRawBits(request,pointer,Set.of("CREATE_BITS")));return pointer;
    }
    R8NumericValue.Scalar rawToInt(Request request,RawPointer raw){
        expect(request,"raw.to.int");present(actual().authorizeRawBits(request,raw,Set.of()));return R8NumericValue.Scalar.bits(R8NumericValue.ScalarType.of("u64"),raw.bits());
    }
    RawPointer rawOffset(Request request,RawPointer raw,R8NumericValue.Scalar delta){
        expect(request,"raw.offset");if(delta.type().kind()!=R8NumericValue.Kind.INT||!delta.type().signed()||delta.type().width()!=64)throw invalid("Exact signed pointer delta required");
        PhysicalScope scope=actual().rawScope(request,raw,"OFFSET_WITHIN_APPROVED_SCOPE");scope.contains(raw.bits(),BigInteger.ZERO,false);BigInteger address=raw.bits().add(delta.integerValue());scope.contains(address,BigInteger.ZERO,false);return new RawPointer(raw.type(),address);
    }
    synchronized RawPointer refToRaw(Request request,Type rawType,Protected reference){
        expect(request,"ref.to.raw");ReferenceSnapshot current=state.snapshotReference(reference);if(!current.live()||!rawType.referentTypeId().equals(reference.type().referentTypeId()))throw invalid("Live exact reference-to-raw type required");
        ExportProof proof=actual().exportReference(request,reference,current);hold(request,reference,proof.evidence());return new RawPointer(rawType,proof.actualAddress());
    }
    synchronized Protected rawToRef(Request request,Type target,RawPointer raw,Protected registered,BigInteger count,String rights){
        expect(request,"raw.to.ref");Region region=region(request,registered);ReferenceSnapshot current=state.snapshotReference(registered);u64(count);
        if(!target.referentTypeId().equals(raw.type().referentTypeId())||!target.field("rights").equals(rights)||rights.equals("RW")&&!current.rights().equals("RW"))throw invalid("Raw reimport cannot widen type/rights");
        PhysicalScope physical=actual().rawScope(request,raw,"IMPORT_REGISTERED_REFERENCE");if(!physical.regionId().equals(region.proof.regionId()))throw unavailable("Raw scope differs from registered region");physical.contains(raw.bits(),count,rights.equals("RW"));
        BigInteger offset=raw.bits().subtract(region.proof.address());Extent extent=new Extent(offset,offset.add(count));if(!current.bounds().encloses(extent)||raw.bits().mod(layouts.get(target.referentTypeId()).alignment()).signum()!=0)throw new R8NumericValue.Trap("MEMORY_RANGE_FAILURE","Raw import extent/alignment outside registered region");
        ContentRef pin=actual().pinProof(request,region.proof,current,raw.bits(),count,rights);present(pin);hold(request,registered,pin);
        return state.deriveReference(request.step(),request.scope(),registered,target,offset,extent,null,List.of());
    }
    private HeldPin hold(Request request,Protected reference,ContentRef evidence){
        present(evidence);HeldPin pin=new HeldPin(request,state.pinExternal(reference,request.scope(),evidence),evidence);heldPins.add(pin);return pin;
    }
    private void release(HeldPin pin,ContentRef actualTerminal){
        present(actualTerminal);actual().verifyPinTerminal(pin.request(),pin.proof(),actualTerminal);state.releasePin(pin.actualPin(),actualTerminal);heldPins.remove(pin);
    }
    /** A boundary close must be actual protected terminal/lifetime evidence for every retained pin. */
    synchronized void closePinnedScope(Request request,ContentRef actualTerminal){
        present(actualTerminal);for(HeldPin pin:List.copyOf(heldPins))if(pin.request().boundaryId().equals(request.boundaryId())&&pin.request().scope().equals(request.scope()))release(pin,actualTerminal);
    }
    record Registration(RawPointer raw,Type referenceType,BigInteger extent,BigInteger alignment,String rights,Ownership ownership,String deallocator){
        Registration{Objects.requireNonNull(raw);Objects.requireNonNull(referenceType);Objects.requireNonNull(ownership);u64(extent);positiveAlignment(alignment);
            if(referenceType.kind()!=TypeKind.REFERENCE||!referenceType.referentTypeId().equals(raw.type().referentTypeId())||!referenceType.field("rights").equals(rights)||R8TypedCore.bool(referenceType.definition(),"nullable")||!referenceType.field("access_mode").equals("ORDINARY")||!referenceType.field("ownership").equals(ownership==Ownership.TRANSFERRED?"OWNER":"NONOWNING")||
                    (ownership==Ownership.TRANSFERRED)!=(deallocator!=null&&!deallocator.isBlank()))throw invalid("Exact region registration type, rights and ownership required");}
    }
    /** Registry publication follows actual completed registration and state-issued descriptor. */
    synchronized EffectResult register(Request request,Registration input){
        expect(request,"extern.region.register");actual();if(request.token()==null)throw invalid("Region registration requires actual input effect token");
        BigInteger address=input.raw().bits(),end=address.add(input.extent());u64(end);
        if(address.mod(input.alignment()).signum()!=0||input.alignment().compareTo(layouts.get(input.referenceType().referentTypeId()).alignment())<0)throw unavailable("Actual registration alignment incompatible with type");
        for(UnresolvedRegion unknown:unresolvedRegions)if(overlap(address,input.extent(),unknown.address(),unknown.extent()))throw unavailable("Physical region overlaps unresolved earlier registration");
        for(Region known:regions.values())if(known.life!=RegionLife.RETIRED&&overlap(address,input.extent(),known.proof.address(),known.proof.extent()))throw unavailable("Overlapping physical registration requires a separately approved existing identity/narrow view");
        ExternalRegistrationPermit permit=state.prepareExternalRegistration(request.step(),request.scope(),input.referenceType(),input.extent(),input.alignment(),input.rights());
        Terminal observed;
        try{observed=effect(request,actual().admitRegistration(request,input,permit.preflightEvidence()),List.of(),null);}
        catch(BoundaryInterrupted interrupted){
            ContentRef observedRef=interrupted.terminal()==null?interrupted.startEvidence():interrupted.terminal().effectTrace();
            if(interrupted.startedUnknown()||interrupted.terminal()!=null&&Set.of(OutcomeKind.COMPLETED,OutcomeKind.PARTIAL,OutcomeKind.UNKNOWN).contains(interrupted.terminal().outcome())){
                ContentRef evidence=observedRef==null?permit.preflightEvidence():observedRef;unresolvedRegions.add(new UnresolvedRegion(address,input.extent(),evidence));state.holdRegistrationUnknown(permit,evidence);
            }else abandonRegistration(request,permit,input,interrupted,observedRef);
            throw interrupted;
        }catch(RuntimeException rejected){abandonRegistration(request,permit,input,rejected,null);throw rejected;}
        if(observed.outcome()!=OutcomeKind.COMPLETED){
            if(Set.of(OutcomeKind.UNKNOWN,OutcomeKind.PARTIAL).contains(observed.outcome())){unresolvedRegions.add(new UnresolvedRegion(address,input.extent(),observed.effectTrace()));state.holdRegistrationUnknown(permit,observed.effectTrace());}
            else abandonRegistration(request,permit,input,null,observed.effectTrace());
            return new EffectResult(observed,null,observed.effectTrace());
        }
        RegionProof proof=observed.registered();RegionInit init=observed.initialization();
        if(proof==null||init==null||!proof.address().equals(address)||!proof.extent().equals(input.extent())||!proof.alignment().equals(input.alignment())||!proof.rights().equals(input.rights())||proof.ownership()!=input.ownership()||!Objects.equals(proof.deallocator(),input.deallocator())||regions.values().stream().anyMatch(r->r.life!=RegionLife.RETIRED&&r.proof.regionId().equals(proof.regionId()))){
            unresolvedRegions.add(new UnresolvedRegion(address,input.extent(),observed.effectTrace()));state.holdRegistrationUnknown(permit,observed.effectTrace());throw new BoundaryInterrupted("Completed registration lacks exact unique region proof",null,observed,null,true);
        }
        try{
            Protected created=state.registerExternal(permit,proof.evidence(),init.knownBytes(),init.initialized());
            ReferenceSnapshot current=state.snapshotReference(created);RegionKey key=new RegionKey(current.allocationId(),current.generation());if(regions.putIfAbsent(key,new Region(proof,created))!=null)throw invalid("Actual region identity already registered");return new EffectResult(observed,created,observed.effectTrace());
        }catch(RuntimeException settlement){unresolvedRegions.add(new UnresolvedRegion(address,input.extent(),observed.effectTrace()));try{state.holdRegistrationUnknown(permit,observed.effectTrace());}catch(RuntimeException held){settlement.addSuppressed(held);}throw new BoundaryInterrupted("Observed registration was not published to protected state",settlement,observed,null,true);}
    }
    private void abandonRegistration(Request request,ExternalRegistrationPermit permit,Registration input,Throwable failure,ContentRef observed){
        try{ContentRef proof=observed==null?actual().proveAdmissionUnstarted(request,failure):observed;present(proof);state.abandonRegistration(permit,proof);}
        catch(RuntimeException unresolved){ContentRef retained=observed==null?permit.preflightEvidence():observed;unresolvedRegions.add(new UnresolvedRegion(input.raw().bits(),input.extent(),retained));try{state.holdRegistrationUnknown(permit,retained);}catch(RuntimeException held){unresolved.addSuppressed(held);}throw unresolved;}
    }
    private static boolean overlap(BigInteger a,BigInteger n,BigInteger b,BigInteger m){return n.signum()>0&&m.signum()>0&&a.compareTo(b.add(m))<0&&b.compareTo(a.add(n))<0;}
    synchronized EffectResult release(Request request,Protected reference){
        expect(request,"extern.region.release");Region region=region(request,reference);ReferenceSnapshot current=state.snapshotReference(reference);
        if(reference!=region.reference||current.offset().signum()!=0||!current.bounds().lower().equals(BigInteger.ZERO)||!current.bounds().upper().equals(region.proof.extent()))throw invalid("Region release requires exact registration identity and whole extent");
        ExternalReleasePermit permit=state.prepareExternalRelease(request.step(),request.scope(),reference);Terminal observed;
        try{observed=effect(request,actual().admitRelease(request,region.proof,permit.preflightEvidence()),List.of(),null);}
        catch(BoundaryInterrupted interrupted){
            ContentRef trace=interrupted.terminal()==null?interrupted.startEvidence():interrupted.terminal().effectTrace();
            if(interrupted.startedUnknown()||interrupted.terminal()!=null&&Set.of(OutcomeKind.COMPLETED,OutcomeKind.PARTIAL,OutcomeKind.UNKNOWN).contains(interrupted.terminal().outcome())){region.life=RegionLife.UNKNOWN;state.holdReleaseUnknown(permit,trace==null?permit.preflightEvidence():trace);}
            else abandonRelease(request,permit,region,interrupted,trace);
            throw interrupted;
        }catch(RuntimeException rejected){abandonRelease(request,permit,region,rejected,null);throw rejected;}
        if(observed.outcome()==OutcomeKind.COMPLETED){
            try{state.retireExternal(permit,observed.effectTrace());region.life=RegionLife.RETIRED;}catch(RuntimeException failed){region.life=RegionLife.UNKNOWN;try{state.holdReleaseUnknown(permit,observed.effectTrace());}catch(RuntimeException held){failed.addSuppressed(held);}throw new BoundaryInterrupted("Observed region retirement was not settled",failed,observed,null,true);}
        }else if(Set.of(OutcomeKind.UNKNOWN,OutcomeKind.PARTIAL).contains(observed.outcome())){region.life=RegionLife.UNKNOWN;state.holdReleaseUnknown(permit,observed.effectTrace());}
        else abandonRelease(request,permit,region,null,observed.effectTrace());
        return new EffectResult(observed,null,observed.effectTrace());
    }
    private void abandonRelease(Request request,ExternalReleasePermit permit,Region region,Throwable failure,ContentRef observed){
        try{ContentRef evidence=observed==null?actual().proveAdmissionUnstarted(request,failure):observed;present(evidence);state.abandonRelease(permit,evidence);}
        catch(RuntimeException unresolved){region.life=RegionLife.UNKNOWN;try{state.holdReleaseUnknown(permit,observed==null?permit.preflightEvidence():observed);}catch(RuntimeException held){unresolved.addSuppressed(held);}throw unresolved;}
    }
    /** Typed raw/volatile has exactly one ordered access. Partial/unknown receipts carry no executable scalar. */
    synchronized EffectResult scalar(Request request,Type valueType,Protected reference,RawPointer raw,Value stored){
        boolean write=Set.of("store.volatile","raw.store").contains(request.opcode()),volatileAccess=request.opcode().endsWith(".volatile");
        if(!Set.of("load.volatile","store.volatile","raw.load","raw.store").contains(request.opcode())||write!=(stored!=null)||request.token()==null)throw invalid("Exact scalar memory boundary request required");
        if(volatileAccess!=(reference!=null)||volatileAccess==(raw!=null))throw invalid("Exact raw or volatile operand required");
        if(!Set.of(TypeKind.BOOL,TypeKind.INT,TypeKind.FLOAT).contains(valueType.kind()))throw invalid("Raw or volatile scalar type required");
        BigInteger size=layouts.get(valueType.id()).size(),align=layouts.get(valueType.id()).alignment(),address;Region known=null;PhysicalScope physical=null;
        if(reference!=null){known=region(request,reference);ReferenceSnapshot ref=state.snapshotReference(reference);if(!reference.type().referentTypeId().equals(valueType.id())||write&&!ref.rights().equals("RW"))throw invalid("Volatile exact referent/rights differs");address=known.proof.address().add(ref.offset());if(!ref.bounds().encloses(new Extent(ref.offset(),ref.offset().add(size))))throw unavailable("Volatile access exceeds actual typed reference bounds");}
        else {if(!raw.type().referentTypeId().equals(valueType.id()))throw invalid("Raw access exact referent differs");physical=actual().rawScope(request,raw,write?"RAW_WRITE":"RAW_READ");address=raw.bits();try{physical.contains(address,size,write);}catch(R8NumericValue.Trap guard){throw unavailable(guard.getMessage());}}
        if(address.mod(align).signum()!=0)throw unavailable("Actual scalar physical alignment differs");
        Dispatch dispatch=new Dispatch(0,address,size,write,valueType,stored);Terminal observed=effect(request,known==null?actual().admitRaw(request,physical,dispatch):actual().admit(request,known.proof,List.of(dispatch),null),List.of(dispatch),reference);
        if(observed.outcome()==OutcomeKind.COMPLETED){if(!size.equals(observed.bytes())||write&&observed.value()!=null||!write&&(observed.value()==null||!observed.value().type().equals(valueType)))throw unavailable("Exact complete scalar observation unavailable");}
        if(known!=null&&observed.outcome()==OutcomeKind.UNKNOWN)known.life=RegionLife.UNKNOWN;
        return new EffectResult(observed,null,observed.effectTrace());
    }
    /** Retain known external evidence if local settlement or cleanup cannot complete. */
    static final class BoundaryInterrupted extends RuntimeException {
        private final Terminal terminal;private final ContentRef startEvidence;private final boolean startAttempted;
        BoundaryInterrupted(String reason,Throwable cause,Terminal terminal,ContentRef startEvidence,boolean startAttempted){super(reason,cause);this.terminal=terminal;this.startEvidence=startEvidence;this.startAttempted=startAttempted;}
        Terminal terminal(){return terminal;}ContentRef startEvidence(){return startEvidence;}
        boolean startedUnknown(){return startAttempted&&(terminal==null||terminal.outcome()==OutcomeKind.UNKNOWN);}
    }
    private Terminal effect(Request request,Session session,List<Dispatch> dispatches,Protected pinReference){
        Objects.requireNonNull(session);boolean startAttempted=false;Terminal terminal=null;HeldPin pin=null;ContentRef startEvidence=null;
        try(session){
            try{
                VectorPreflight guard=session.preflight();present(guard.evidence());
                if(guard.state()!=GuardState.READY){
                    Terminal stopped=session.finish();actual().verifyTerminal(request,session,stopped);terminal=stopped;
                    if(terminal.outcome()==OutcomeKind.COMPLETED)throw unavailable("External effect cannot complete without actual preflight");
                }else{
                    if(!guard.resultCarrierReserved()||!guard.leaseHeldThroughAccess())throw unavailable("External effect carrier and lifetime must be reserved before startup");
                    if(pinReference!=null)pin=hold(request,pinReference,guard.evidence());
                    checkpoint.check();startAttempted=true;startEvidence=session.start();present(startEvidence);
                    for(Dispatch dispatch:dispatches){checkpoint.check();LaneReceipt lane=session.dispatch(dispatch);actual().verifyLane(request,session,dispatch,lane);if(lane.state()!=LaneState.COMPLETE)break;}
                    Terminal observed=session.finish();actual().verifyTerminal(request,session,observed);terminal=observed;
                }
            }catch(RuntimeException failure){
                if(!startAttempted){if(pin!=null){Terminal unused=session.finish();actual().verifyTerminal(request,session,unused);terminal=unused;if(unused.outcome()==OutcomeKind.UNKNOWN)throw unavailable("Unresolved prestart pin");release(pin,unused.effectTrace());pin=null;}throw failure;}
                try{Terminal unknown=session.unknown(failure);actual().verifyTerminal(request,session,unknown);if(unknown.outcome()!=OutcomeKind.UNKNOWN)throw unavailable("Unresolved external dispatch requires UNKNOWN disposition");terminal=unknown;}
                catch(RuntimeException unresolved){throw new BoundaryInterrupted("External dispatch terminal evidence unavailable",unresolved,null,startEvidence,true);}
            }
            if(pin!=null&&terminal.outcome()!=OutcomeKind.UNKNOWN)release(pin,terminal.effectTrace());
            return terminal;
        }catch(BoundaryInterrupted failure){throw failure;}
        catch(RuntimeException failure){if(startAttempted||terminal!=null||pin!=null)throw new BoundaryInterrupted("External boundary settlement incomplete",failure,terminal,startEvidence,startAttempted);throw failure;}
    }
    /** Managed vector uses one all-active guarded transaction and one atomic store commit. */
    MemoryOutcome managedVector(Step step,Scope scope,MemoryPlan plan,Protected base){
        if(plan.mode()!=BoundaryMode.MANAGED)throw invalid("Managed vector plan required");checkpoint.check();
        Type laneType=graph.type(plan.vectorType().laneType().id());if(laneType==null)throw invalid("Exact declared vector lane type unavailable");
        List<AccessRequest> requests=new ArrayList<>();boolean writing=plan.access()==Access.STORE;
        for(LaneAccess access:plan.accesses()){
            checkpoint.check();if(!access.offsetFitsU64())throw new R8NumericValue.Trap("MEMORY_RANGE_FAILURE","Active vector lane offset overflow");
            requests.add(new AccessRequest(base,access.relativeOffset(),plan.layout().valueBytes(),laneType,List.of(),writing?AccessMode.WRITE:AccessMode.READ,!writing));
        }
        try(Transaction transaction=state.guardAll(step,scope,requests,plan.baseAlignment().max(plan.layout().naturalAlignment()))){
            R8MemoryValues.Capacity capacity=transaction.capacity();
            if(!writing)capacity.admit(layouts.get(plan.vectorType().id()).size(),BigInteger.valueOf(plan.vectorType().laneCount()),BigInteger.ZERO);
            ContentRef preflight=transaction.preflightEvidence();present(preflight);
            List<R8NumericValue.Scalar> loaded=new ArrayList<>();int n=0;
            for(LaneAccess access:plan.accesses()){
                checkpoint.check();
                if(writing){Value value=R8LogicalValue.numeric(graph,laneType,access.storeValue());R8MemoryValues.Image image=R8MemoryValues.encodePlain(graph,layouts,value,capacity,checkpoint);transaction.stageTyped(n,image.bytes(),image.cells());}
                else {ByteSlice bytes=transaction.read(n);if(bytes.initialized().cardinality()!=bytes.bytes().length)throw new R8NumericValue.Trap("UNINITIALIZED_MEMORY","Vector lane contains uninitialized byte");Numeric value=(Numeric)R8MemoryValues.decodePlain(graph,layouts,laneType,bytes.bytes(),capacity,checkpoint);loaded.add((R8NumericValue.Scalar)value.value());}
                n++;
            }
            transaction.commit();ContentRef terminal=transaction.terminalEvidence();present(terminal);
            List<Integer> active=plan.accesses().stream().map(LaneAccess::lane).toList();VectorPreflight proof=new VectorPreflight(plan.hasActive()?GuardState.READY:GuardState.NO_ACTIVE,active,plan.hasActive(),plan.hasActive(),true,preflight);
            List<LaneObservation> lanes=new ArrayList<>();int loadIndex=0;
            for(int i=0;i<plan.active().size();i++)lanes.add(plan.active().get(i)?new LaneObservation(i,LaneState.COMPLETE,StartState.YES,plan.layout().valueBytes(),writing?null:loaded.get(loadIndex++),terminal):new LaneObservation(i,LaneState.INACTIVE,StartState.NO,null,null,terminal));
            MemoryObservation observation=new MemoryObservation(plan,proof,lanes,OutcomeKind.COMPLETED,null,null,terminal);
            return R8VectorMath.projectMemoryOutcome(plan,observation,(p,o)->{if(p!=plan||o!=observation||!o.effectEvidence().equals(transaction.terminalEvidence())||!o.preflight().evidence().equals(transaction.preflightEvidence()))throw unavailable("Managed vector receipt detached from actual committed transaction");});
        }
    }
    /** External vector dispatch is ascending, one logical effect, no post-failure lane or inactive address. */
    synchronized MemoryOutcome externalVector(Request request,MemoryPlan plan,Protected base){
        if(plan.mode()!=BoundaryMode.EXTERNAL||!request.opcode().equals(plan.opcode())||!request.boundaryId().equals(plan.boundary().boundaryId())||request.token()==null)throw invalid("Exact external vector plan/effect boundary required");
        Type laneType=graph.type(plan.vectorType().laneType().id());if(laneType==null)throw invalid("Exact declared vector lane TypeId unavailable");
        Region known=null;List<Dispatch> ordered=new ArrayList<>();ForeignError prestart=null;boolean writing=plan.access()==Access.STORE;
        if(plan.hasActive()){
            known=region(request,base);ReferenceSnapshot current=state.snapshotReference(base);BigInteger address=known.proof.address().add(current.offset());
            if(address.mod(plan.baseAlignment()).signum()!=0)prestart=ForeignError.ALIGNMENT;
            if(writing&&!current.rights().equals("RW"))throw unavailable("External vector lacks actual write rights");
            for(LaneAccess lane:plan.accesses()){
                checkpoint.check();BigInteger offset=current.offset().add(lane.relativeOffset()),end=offset.add(plan.layout().valueBytes()),absolute=known.proof.address().add(offset);
                if(!lane.offsetFitsU64()||offset.compareTo(current.bounds().lower())<0||end.compareTo(current.bounds().upper())>0||absolute.add(plan.layout().valueBytes()).compareTo(MAX)>0){if(prestart==null)prestart=ForeignError.EXTENT;continue;}
                if(absolute.mod(plan.layout().naturalAlignment()).signum()!=0){if(prestart==null)prestart=ForeignError.ALIGNMENT;continue;}
                Value value=writing?R8LogicalValue.numeric(graph,laneType,lane.storeValue()):null;
                ordered.add(new Dispatch(lane.lane(),absolute,plan.layout().valueBytes(),writing,laneType,value));
            }
            if(prestart!=null)ordered.clear();
        }
        Session session=actual().admitVector(request,plan.hasActive()?base:null,known==null?null:known.proof,List.copyOf(ordered),plan,prestart);Objects.requireNonNull(session);
        boolean startAttempted=false;VectorPreflight guard;Terminal terminal=null;ContentRef startEvidence=null;HeldPin statePin=null;
        List<LaneReceipt> actualLanes;
        try(session){
            guard=session.preflight();
            try{
                present(guard.evidence());if(guard.state()==GuardState.READY){
                    if(!plan.hasActive()||prestart!=null||ordered.size()!=plan.accesses().size()||!guard.validatedActiveLanes().equals(plan.accesses().stream().map(LaneAccess::lane).toList())||!guard.baseAlignmentObserved()||!guard.leaseHeldThroughAccess()||!guard.resultCarrierReserved())throw unavailable("All active vector guards and bounded carrier are mandatory before startup");
                    statePin=hold(request,base,guard.evidence());checkpoint.check();startAttempted=true;startEvidence=session.start();present(startEvidence);
                    for(Dispatch dispatch:ordered){checkpoint.check();LaneReceipt lane=session.dispatch(dispatch);actual().verifyLane(request,session,dispatch,lane);if(lane.state()!=LaneState.COMPLETE)break;}
                }else if(!plan.hasActive()&&guard.state()!=GuardState.NO_ACTIVE&&guard.state()!=GuardState.HARD_STOP)throw unavailable("All-inactive vector must not access base or any lane");
                Terminal observed=session.finish();actual().verifyTerminal(request,session,observed);terminal=observed;
            }catch(RuntimeException error){
                if(!startAttempted){if(statePin!=null){Terminal unused=session.finish();actual().verifyTerminal(request,session,unused);terminal=unused;if(unused.outcome()==OutcomeKind.UNKNOWN)throw unavailable("Unresolved prestart vector pin");release(statePin,unused.effectTrace());statePin=null;}throw error;}
                Terminal unknown=session.unknown(error);actual().verifyTerminal(request,session,unknown);if(unknown.outcome()!=OutcomeKind.UNKNOWN)throw unavailable("Unresolved vector dispatch must remain UNKNOWN");terminal=unknown;
            }
            actualLanes=session.finalLanes();actual().verifyVector(request,session,plan,guard,actualLanes,terminal);
            List<LaneObservation> observations=new ArrayList<>();
            for(LaneReceipt lane:actualLanes){R8NumericValue.Scalar value=null;if(lane.completed()!=null){if(!(lane.completed() instanceof Numeric numeric)||!(numeric.value() instanceof R8NumericValue.Scalar scalar))throw unavailable("Actual lane receipt did not carry exact scalar");value=scalar;}observations.add(new LaneObservation(lane.lane(),lane.state(),lane.start(),lane.actualBytes(),value,lane.evidence()));}
            MemoryObservation observation=new MemoryObservation(plan,guard,observations,terminal.outcome(),terminal.error(),terminal.token(),terminal.effectTrace());
            if(known!=null&&terminal.outcome()==OutcomeKind.UNKNOWN)known.life=RegionLife.UNKNOWN;
            if(statePin!=null&&terminal.outcome()!=OutcomeKind.UNKNOWN)release(statePin,terminal.effectTrace());
            return R8VectorMath.projectMemoryOutcome(plan,observation,(p,o)->{if(p!=plan||o!=observation)throw invalid("External vector observation detached from actual session");});
        }catch(RuntimeException failure){if(startAttempted||terminal!=null||statePin!=null){if(known!=null&&(terminal==null||terminal.outcome()==OutcomeKind.UNKNOWN))known.life=RegionLife.UNKNOWN;throw new BoundaryInterrupted("External vector settlement/projection incomplete",failure,terminal,startEvidence,startAttempted);}throw failure;}
    }
    private static void nonempty(String value){if(value==null||value.isBlank())throw invalid("Exact boundary identity required");}
    private static void present(ContentRef ref){if(ref==null||!ref.present())throw unavailable("Actual protected memory evidence unavailable");}
    private static void u64(BigInteger n){if(n==null||n.signum()<0||n.compareTo(MAX)>0)throw invalid("Exact unsigned 64-bit memory extent required");}
    private static void positiveAlignment(BigInteger n){u64(n);if(n.signum()<=0||n.and(n.subtract(BigInteger.ONE)).signum()!=0)throw invalid("Exact positive power-of-two alignment required");}
    private static AicException unavailable(String why){return new AicException("E_ENFORCEMENT_UNAVAILABLE",why);}
    private static AicException invalid(String why){return new AicException("E_TYPE",why);}
}
