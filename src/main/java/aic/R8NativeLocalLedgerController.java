package aic;

import aic.R8GuardChannel.Ref;
import aic.R8ManagedMeter.CounterKey;
import aic.R8ManagedMeter.Limits;
import aic.R8ManagedMeter.Metric;
import aic.R8NativeLedgerBootstrap.*;
import aic.R8NativeSidecars.Field;
import aic.R8NativeSidecars.RecordImage;
import aic.R8NativeSidecars.ObservedRecord;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/** Builds and observes the actual local protected ledger backing before target payload admission. */
final class R8NativeLocalLedgerController implements R8NativeLedgerBootstrap.Controller {
    private static final String PREFIX="LedgerDirectoryPrefix", DESCRIPTOR="TableDescriptor", COUNTER="BudgetCounterRecord", DEPTH="FrameDepthRecord", DENIAL="DenialCellRecord";
    // All four views are the product's already allocated, physically observed OS mappings.
    private sealed interface View permits Linux,Windows,Darwin,Riscv {
        Allocation allocation();
        void begin(Claim claim,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        byte[] read(Claim claim,Region region,long offset,int bytes)throws R8ExecutionGuard.GuardFailure;
        void write(Claim claim,Region region,long offset,byte[] bytes)throws R8ExecutionGuard.GuardFailure;
        void fence(Claim claim)throws R8ExecutionGuard.GuardFailure;
        void publish(Claim claim,Publication publication,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        void retire(Ref evidence,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
    }
    private record Linux(R8LinuxProtectedMapping actual)implements View {
        public Allocation allocation(){return actual.localAllocation();}
        public void begin(Claim c,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{actual.begin(c,k);}
        public byte[] read(Claim c,Region r,long o,int n)throws R8ExecutionGuard.GuardFailure{return actual.read(c,r,o,n);}
        public void write(Claim c,Region r,long o,byte[] v)throws R8ExecutionGuard.GuardFailure{actual.write(c,r,o,v);}
        public void fence(Claim c){actual.fence(c);}
        public void publish(Claim c,Publication p,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{actual.finishLocal(c,p,k);}
        public void retire(Ref r,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{actual.retire(r,k);}
    }
    private record Windows(R8WindowsProtectedMapping actual)implements View {
        public Allocation allocation(){return actual.localAllocation();}
        public void begin(Claim c,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{actual.begin(c,k);}
        public byte[] read(Claim c,Region r,long o,int n)throws R8ExecutionGuard.GuardFailure{return actual.read(c,r,o,n);}
        public void write(Claim c,Region r,long o,byte[] v)throws R8ExecutionGuard.GuardFailure{actual.write(c,r,o,v);}
        public void fence(Claim c){actual.fence(c);}
        public void publish(Claim c,Publication p,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{actual.finishLocal(c,p,k);}
        public void retire(Ref r,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{actual.retire(r,k);}
    }
    private record Darwin(R8MacProtectedMapping actual)implements View {
        public Allocation allocation(){return actual.localAllocation();}
        public void begin(Claim c,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{actual.begin(c,k);}
        public byte[] read(Claim c,Region r,long o,int n)throws R8ExecutionGuard.GuardFailure{return actual.read(c,r,o,n);}
        public void write(Claim c,Region r,long o,byte[] v)throws R8ExecutionGuard.GuardFailure{actual.write(c,r,o,v);}
        public void fence(Claim c){actual.fence(c);}
        public void publish(Claim c,Publication p,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{actual.finishLocal(c,p,k);}
        public void retire(Ref r,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{actual.retire(r,k);}
    }
    private record Riscv(R8RiscvProtectedMapping actual)implements View {
        public Allocation allocation(){return actual.localAllocation();}
        public void begin(Claim c,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{actual.begin(c,k);}
        public byte[] read(Claim c,Region r,long o,int n)throws R8ExecutionGuard.GuardFailure{return actual.read(c,r,o,n);}
        public void write(Claim c,Region r,long o,byte[] v)throws R8ExecutionGuard.GuardFailure{actual.write(c,r,o,v);}
        public void fence(Claim c){actual.fence(c);}
        public void publish(Claim c,Publication p,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{actual.finishLocal(c,p,k);}
        public void retire(Ref r,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{if(actual.retire(r,k)!=R8RiscvProtectedMapping.Retirement.RETIRED)throw unavailable("Actual RV64 local view retirement is pending",true);}
    }
    /** Actual source quantities are retained by the controller that owns each prior cumulative counter. */
    record Prior(long used,long reserved,long unknown,Ref evidence){Prior{require(used>=0&&reserved>=0&&unknown>=0,"Invalid actual initial counter quantities");Objects.requireNonNull(evidence);}}
    record WorkerSeed(R8ProtectedNativeManagedPlan.Worker worker,long current,long reserved,long unknown,Ref actual){WorkerSeed{Objects.requireNonNull(worker);require(current>=0&&reserved>=0&&unknown>=0,"Actual initial worker accounting invalid");Objects.requireNonNull(actual);}}
    record Sources(Map<CounterKey,Prior> counters,List<WorkerSeed> workers,int depthCapacity,int denialCapacity,long stopSignal,Ref actualStop){
        Sources{counters=Map.copyOf(counters);workers=List.copyOf(workers);require(depthCapacity>=workers.size()&&denialCapacity>=Math.max(1,workers.size())&&denialCapacity<0xffffff&&stopSignal>0,"Actual ledger capacity/stop binding unavailable");Objects.requireNonNull(actualStop);}
    }
    private enum State { PREPARED, ADMITTED, CLAIMED, PUBLISHED, RETIRED, UNKNOWN }
    private final Binding binding;private final R8NativeBootstrapHeap heap;private final R8GuardSupervisor supervisor;private final View view;
    private final R8SymbolJson.Checkpoint check;private final Sources sources;private final Allocation allocation;private final R8NativeBootstrapHeap.Reservation reservation;
    private final Map<CounterKey,Long> counterIds=new LinkedHashMap<>();private final List<DenialSlot> denialSlots=new ArrayList<>();private final List<Frame> frames=new ArrayList<>();private final long counterGeneration,depthGeneration,denialGeneration;
    private final Region prefix;private final TableGrant counters,depths,denials;private final Map<String,Region> descriptors;private State state=State.PREPARED;
    private Admission admission;private Claim claim;private Publication publication;
    private R8NativeInitialLedgerCapture initialCapture;

    static R8NativeLocalLedgerController linux(Binding b,R8NativeBootstrapHeap heap,R8GuardSupervisor s,R8LinuxProtectedMapping view,Sources sources,R8SymbolJson.Checkpoint k){return new R8NativeLocalLedgerController(b,heap,s,new Linux(view),sources,k);}
    static R8NativeLocalLedgerController windows(Binding b,R8NativeBootstrapHeap heap,R8GuardSupervisor s,R8WindowsProtectedMapping view,Sources sources,R8SymbolJson.Checkpoint k){return new R8NativeLocalLedgerController(b,heap,s,new Windows(view),sources,k);}
    static R8NativeLocalLedgerController darwin(Binding b,R8NativeBootstrapHeap heap,R8GuardSupervisor s,R8MacProtectedMapping view,Sources sources,R8SymbolJson.Checkpoint k){return new R8NativeLocalLedgerController(b,heap,s,new Darwin(view),sources,k);}
    static R8NativeLocalLedgerController riscv(Binding b,R8NativeBootstrapHeap heap,R8GuardSupervisor s,R8RiscvProtectedMapping view,Sources sources,R8SymbolJson.Checkpoint k){return new R8NativeLocalLedgerController(b,heap,s,new Riscv(view),sources,k);}

    /** Seed cumulative quantities from the actual common budget held by this lease and the actual actor ledger. */
    static Sources sources(Binding b,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8NativeBudgetBridge.Prior actualPrior,List<WorkerSeed> workers,long stopSignal,Ref stop){
        require(heap.binding().equals(b)&&actualPrior.matches(heap.lease()),"Actual prior common quota belongs to a different lease");
        R8NativeBudgetBridge.Current current=actualPrior.current();
        R8ActorLedger.Snapshot actors=supervisor.nativeActorAuthority().ledger().snapshot();require(actors.runId().equals(heap.lease().runId())&&!actors.nativeDelegated()&&!actors.unresolved()&&!actors.admissionsClosed()&&!actors.knownLimitViolation(),"Actual common actor prior is unavailable");
        int capacity=Math.toIntExact(b.grant().profile().cap("native_threads"));require(workers.size()<=capacity,"Actual initial worker reservations exceed selected cap");Set<R8ProtectedNativeManagedPlan.Worker> identities=new HashSet<>();
        for(WorkerSeed worker:workers){supervisor.verifyControllerNativeProof(worker.actual());Map<String,Object> source=supervisor.readNativeAdmissionContent(worker.actual());require(identities.add(worker.worker())&&"ACTUAL_NATIVE_WORKER_PRE_ADMISSION".equals(source.get("kind"))&&b.plan().identity().equals(source.get("identity"))&&heap.lease().leaseId().equals(source.get("lease_id"))&&"RESERVED".equals(source.get("physical_thread_slot_state"))&&Long.toString(worker.worker().id()).equals(source.get("worker_id"))&&Long.toString(worker.worker().generation()).equals(source.get("worker_generation"))&&worker.current()==0&&worker.unknown()==0,"Actual initial worker physical slot not reserved");}
        Ref prior=supervisor.retainMetadata("native-ledger-common-prior",Json.obj("kind","ACTUAL_NATIVE_COMMON_QUOTA_PRIOR","identity",b.plan().identity(),"lease_id",heap.lease().leaseId(),"action_ref",b.plan().ref().wire(),"used",current.used(),"reserved",current.reserved(),"root_used",current.rootUsed(),"root_reserved",current.rootReserved(),"process_spent",Integer.toString(actors.processSpent()),"process_held",Integer.toString(actors.processHeld()),"child_spent",Integer.toString(actors.childSpent()),"child_held",Integer.toString(actors.childHeld()),"actor_evidence",actors.retainedHistory().stream().map(Ref::wire).toList(),"initial_worker_reservations",workers.stream().map(w->w.actual().wire()).toList()));
        Map<CounterKey,Prior> seeds=new LinkedHashMap<>();for(Metric metric:Metric.values()){
            if(metric==Metric.NATIVE_HEAP||metric==Metric.PER_PATH_FILE_COUNT)continue;
            long used,reserved;switch(metric){
                case NATIVE_THREADS->{used=0;reserved=workers.size();}
                case CHILD_COUNT->{used=actors.childSpent();reserved=actors.childHeld();}
                case PROCESS_TREE_LIMIT->{used=actors.processSpent();reserved=actors.processHeld();}
                default->{used=current.used().getOrDefault(metric.field,0L);reserved=current.reserved().getOrDefault(metric.field,0L);}
            }
            CounterKey key=new CounterKey(metric,b.runtime().ledgerId());seeds.put(key,priorCounter(b,heap,supervisor,key,used,reserved,prior));
        }
        for(var root:b.nativeRootScopes().entrySet()){CounterKey key=new CounterKey(Metric.PER_PATH_FILE_COUNT,root.getValue());require(!seeds.containsKey(key),"Duplicate actual native root counter scope");seeds.put(key,priorCounter(b,heap,supervisor,key,current.rootUsed().getOrDefault(root.getKey(),0L),current.rootReserved().getOrDefault(root.getKey(),0L),prior));}
        return new Sources(seeds,workers,capacity,Math.addExact(capacity,1),stopSignal,stop);
    }
    private static Prior priorCounter(Binding b,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,CounterKey key,long used,long reserved,Ref parent){Ref evidence=supervisor.retainMetadata("native-ledger-initial-counter",Json.obj("kind","ACTUAL_NATIVE_INITIAL_COUNTER","identity",b.plan().identity(),"lease_id",heap.lease().leaseId(),"metric",key.metric().field,"scope_identity",Long.toString(key.scopeIdentity()),"used",Long.toString(used),"reserved",Long.toString(reserved),"unknown","0","actual_common_prior_ref",parent.wire()));return new Prior(used,reserved,0,evidence);}

    static long requiredBytes(int counterCount,int depthCapacity,int denialCapacity){require(counterCount>0&&depthCapacity>=0&&denialCapacity>0,"Invalid actual protected ledger population");return Math.addExact(Math.addExact(stride(PREFIX),Math.multiplyExact(3L,stride(DESCRIPTOR))),Math.addExact(Math.multiplyExact((long)counterCount,stride(COUNTER)),Math.addExact(Math.multiplyExact((long)depthCapacity,stride(DEPTH)),Math.multiplyExact((long)denialCapacity,stride(DENIAL)))));}

    private R8NativeLocalLedgerController(Binding b,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,View view,Sources sources,R8SymbolJson.Checkpoint check){
        binding=Objects.requireNonNull(b);this.heap=Objects.requireNonNull(heap);this.supervisor=Objects.requireNonNull(supervisor);this.view=view;this.sources=sources;this.check=check;
        require(binding.equals(heap.binding()),"Actual protected ledger and heap bind different operations");allocation=view.allocation();reservation=heap.reservationFor(allocation);
        Set<CounterKey> keys=new HashSet<>();for(Metric metric:Metric.values())if(metric!=Metric.PER_PATH_FILE_COUNT)keys.add(new CounterKey(metric,b.runtime().ledgerId()));for(long scope:b.nativeRootScopes().values())require(keys.add(new CounterKey(Metric.PER_PATH_FILE_COUNT,scope)),"Duplicate actual root scope");
        CounterKey heapKey=new CounterKey(Metric.NATIVE_HEAP,b.runtime().ledgerId());Set<CounterKey> nonHeap=new HashSet<>(keys);nonHeap.remove(heapKey);require(sources.counters().keySet().equals(nonHeap),"Actual prebootstrap counter source population differs");
        require(requiredBytes(keys.size(),sources.depthCapacity(),sources.denialCapacity())<=allocation.mappedBytes(),"Actual ledger mapping does not fit every protected table");
        Ref role=retain("native-ledger-backing-role",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT","identity",b.plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",allocation.receipt().wire(),"role","COMMON_LEDGER"));heap.assignBootstrapRole(reservation,role);
        List<CounterKey> ordered=keys.stream().sorted(Comparator.comparingInt((CounterKey k)->k.metric().code).thenComparingLong(CounterKey::scopeIdentity)).toList();for(CounterKey key:ordered)counterIds.put(key,heap.allocateIdentity());
        counterGeneration=heap.allocateIdentity();depthGeneration=heap.allocateIdentity();denialGeneration=heap.allocateIdentity();
        for(int i=0;i<sources.denialCapacity();i++){long id=heap.allocateIdentity();Ref ref=retain("native-ledger-denial-slot",Json.obj("kind","ACTUAL_LEDGER_DENIAL_SLOT_RESERVATION","identity",b.plan().identity(),"allocation_ref",allocation.receipt().wire(),"ordinal",Integer.toString(i),"slot_id",Long.toString(id)));denialSlots.add(new DenialSlot(i,id,ref));}
        // Bind each admitted worker to a unique physically reserved denial ordinal after authenticating its admission.
        List<WorkerSeed> workers=sources.workers().stream().sorted(Comparator.comparingLong((WorkerSeed w)->w.worker().id()).thenComparingLong(w->w.worker().generation())).toList();Set<R8ProtectedNativeManagedPlan.Worker> seen=new HashSet<>();
        for(int i=0;i<workers.size();i++){WorkerSeed w=workers.get(i);verifyWorker(w);require(seen.add(w.worker()),"Duplicate actual initial worker reservation");DenialSlot slot=denialSlots.get(i);Ref ref=retain("native-ledger-worker-reservation",Json.obj("kind","ACTUAL_NATIVE_INITIAL_WORKER_RESERVATION","identity",b.plan().identity(),"lease_id",heap.lease().leaseId(),"worker_id",Long.toString(w.worker().id()),"worker_generation",Long.toString(w.worker().generation()),"depth_ordinal",Integer.toString(i),"denial_ordinal",Integer.toString(i),"denial_slot",Long.toString(slot.id()),"current_depth",Long.toString(w.current()),"reserved_depth",Long.toString(w.reserved()),"unknown_depth",Long.toString(w.unknown()),"worker_source_ref",w.actual().wire(),"slot_source_ref",slot.reservation().wire()));frames.add(new Frame(w.worker(),i,i,slot.id(),w.current(),w.reserved(),w.unknown(),ref));}
        long at=0;prefix=region(at,stride(PREFIX));at+=prefix.bytes();Region cd=region(at,stride(DESCRIPTOR));at+=cd.bytes();Region fd=region(at,stride(DESCRIPTOR));at+=fd.bytes();Region dd=region(at,stride(DESCRIPTOR));at+=dd.bytes();
        Region cb=region(at,Math.multiplyExact((long)keys.size(),stride(COUNTER)));at+=cb.bytes();Region fb=sources.depthCapacity()==0?null:region(at,Math.multiplyExact((long)sources.depthCapacity(),stride(DEPTH)));if(fb!=null)at+=fb.bytes();Region db=region(at,Math.multiplyExact((long)sources.denialCapacity(),stride(DENIAL)));
        counters=new TableGrant(cd,counterGeneration,cb,keys.size());depths=new TableGrant(fd,depthGeneration,fb,sources.depthCapacity());denials=new TableGrant(dd,denialGeneration,db,sources.denialCapacity());descriptors=Map.of("counter_table",cd,"depth_table",fd,"denial_cells",dd);
    }

    @Override public synchronized Admission prepare(Binding b,Limits limits,int exactCounterCount)throws R8ExecutionGuard.GuardFailure{
        require(state==State.PREPARED&&binding.equals(b)&&exactCounterCount==counterIds.size()&&limits.equals(Limits.fromCaps(b.grant().profile()::cap)),"Actual initial ledger plan occurrence differs");check.check();
        R8NativeBootstrapHeap.Snapshot accounting=heap.snapshot();require(accounting.reserved()==0&&accounting.unknown()==0&&accounting.allocations().contains(allocation),"Actual protected bootstrap allocation population unsettled");
        Map<CounterKey,Counter> quantities=new LinkedHashMap<>();for(var item:counterIds.entrySet()){CounterKey key=item.getKey();Prior p=key.metric()==Metric.NATIVE_HEAP?new Prior(accounting.used(),accounting.reserved(),accounting.unknown(),accounting.actual()):sources.counters().get(key);if(key.metric()!=Metric.NATIVE_HEAP)verifyPrior(key,p);long limit=limits.counters().get(key.metric());require(p.used()<=limit&&p.reserved()<=limit-p.used()&&p.unknown()==0,"Actual initial ledger accounting exceeds selected cap or is unknown");quantities.put(key,new Counter(item.getValue(),p.used(),p.reserved(),p.unknown(),p.evidence()));}
        for(Frame f:frames){verifyFrame(f);}
        verifyStop();Ref startReservation=retain("native-ledger-initialization-reservation",Json.obj("kind","ACTUAL_NATIVE_LEDGER_LOCAL_INITIALIZATION","identity",b.plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",allocation.receipt().wire(),"accounting_ref",accounting.actual().wire(),"stop_ref",sources.actualStop().wire(),"counter_sources",quantities.values().stream().map(c->c.actualAccounting().wire()).toList(),"native_address",prefix.address().toString()));
        admission=new Admission(binding.actualControllerAdmission(),startReservation,allocation.mappingIdentity(),prefix,counters,depths,denials,quantities,frames,denialSlots,accounting.nextIdentity(),sources.stopSignal(),accounting.actual());state=State.ADMITTED;return admission;
    }
    @Override public synchronized void verifyAdmission(Binding b,Admission a){require(binding.equals(b)&&state==State.ADMITTED&&a.equals(admission)&&view.allocation().equals(allocation),"Actual protected ledger local admission differs");heap.reservationFor(allocation);supervisor.verifyControllerNativeProof(a.reserveReceipt());supervisor.verifyControllerNativeProof(a.initialAccounting());}
    @Override public synchronized Claim claim(Binding b,Admission a)throws R8ExecutionGuard.GuardFailure{verifyAdmission(b,a);claim=heap.beginInitialization(a.reserveReceipt(),List.of(allocation));state=State.CLAIMED;view.begin(claim,check);return claim;}
    @Override public synchronized void verifyClaim(Binding b,Admission a,Claim c){require(binding.equals(b)&&a.equals(admission)&&state==State.CLAIMED&&c.equals(claim),"Actual exclusive ledger claim differs");supervisor.verifyControllerNativeProof(c.evidence());}
    @Override public synchronized byte[] read(Admission a,Region r,long offset,int bytes)throws R8ExecutionGuard.GuardFailure{verifyClaim(binding,a,claim);require(regionAuthorized(r),"Actual local ledger read outside admitted region");return view.read(claim,r,offset,bytes);}
    @Override public synchronized void write(Admission a,Claim c,Region r,long offset,byte[] bytes)throws R8ExecutionGuard.GuardFailure{verifyClaim(binding,a,c);require(regionAuthorized(r),"Actual local ledger write outside admitted region");view.write(c,r,offset,bytes);}
    @Override public synchronized void fence(Admission a,Claim c)throws R8ExecutionGuard.GuardFailure{verifyClaim(binding,a,c);view.fence(c);}
    @Override public synchronized Publication publish(Binding b,Admission a,Claim c)throws R8ExecutionGuard.GuardFailure{
        verifyClaim(b,a,c);view.fence(c);Map<String,Object> hashes=new LinkedHashMap<>();for(Region r:regions()){MessageDigest digest=sha256();for(long offset=0;offset<r.bytes();){check.check();int count=(int)Math.min(8192,r.bytes()-offset);digest.update(view.read(c,r,offset,count));offset+=count;}hashes.put(r.address().toString(),HexFormat.of().formatHex(digest.digest()));}
        Ref observed=retain("native-ledger-local-publication",Json.obj("kind","ACTUAL_NATIVE_LEDGER_LOCAL_PUBLICATION","identity",b.plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",allocation.receipt().wire(),"claim_ref",c.evidence().wire(),"accounting_ref",a.initialAccounting().wire(),"native_address",prefix.address().toString(),"local_region_sha256",hashes,"target_mapping_state","NOT_OBSERVED"));
        R8NativeInitialLedgerCapture capture=R8NativeInitialLedgerCapture.capture(b,heap.lease(),supervisor,this,a,c,observed,check);
        Publication result=new Publication(a.reserveReceipt(),c.evidence(),observed,allocation.mappingIdentity(),prefix.address(),allocation.charge());view.publish(c,result,check);publication=result;initialCapture=capture;state=State.PUBLISHED;return result;
    }
    synchronized R8NativeInitialLedgerCapture initialCapture(){require(state==State.PUBLISHED&&initialCapture!=null,"Actual exclusively initialized local ledger capture unavailable");return initialCapture;}
    @Override public synchronized void verifyPublication(Binding b,Admission a,Claim c,Publication p){require(binding.equals(b)&&a.equals(admission)&&c.equals(claim)&&state==State.PUBLISHED&&p.equals(publication),"Actual local protected ledger publication differs");supervisor.verifyControllerNativeProof(p.observed());}
    @Override public synchronized void cancelUnstarted(Binding b,Admission a,Claim refused)throws R8ExecutionGuard.GuardFailure{require(binding.equals(b)&&a.equals(admission)&&state==State.ADMITTED&&refused==null,"Actual local ledger initialization may already have started");Ref retirement=heap.localRetirement(reservation);view.retire(retirement,check);state=State.RETIRED;}
    @Override public synchronized void holdUnknown(Binding b,Admission a,Claim c){require(binding.equals(b)&&a.equals(admission),"Foreign local ledger custody");if(state==State.UNKNOWN)return;state=State.UNKNOWN;heap.holdUnknown(reservation,Json.obj("allocation_ref",allocation.receipt().wire(),"initialization_reservation_ref",a.reserveReceipt().wire(),"claim_ref",c==null?null:c.evidence().wire(),"local_view_retained",true));}

    @Override public synchronized void identity(RecordImage image,Field field,BigInteger id){require(admission!=null&&expectedId(image,field,id),"Native local ledger record identity not admitted: "+image.geometry().id()+"/"+field.name());}
    private boolean expectedId(RecordImage image,Field field,BigInteger id){long n=id.longValueExact();String name=field.name();return switch(image.geometry().id()){
        case PREFIX->switch(name){case "runtime_instance"->n==binding.runtime().runtimeInstance();case "run_ledger_identity"->n==binding.runtime().ledgerId();case "ledger_generation"->n==binding.runtime().generation();case "authority_id"->n==binding.runtime().authorityId();case "next_identity"->n==admission.nextIdentity();case "stop_signal_ref"->n==sources.stopSignal();case "charge_id"->n==allocation.charge();default->false;};
        case DESCRIPTOR->switch(name){case "generation"->n==counterGeneration||n==depthGeneration||n==denialGeneration;case "charge_id"->n==allocation.charge();default->false;};
        case COUNTER->counterIds.entrySet().stream().anyMatch(e->image.word("metric_code").longValueExact()==e.getKey().metric().code&&image.word("scope_identity").longValueExact()==e.getKey().scopeIdentity()&&image.word("counter_id").longValueExact()==e.getValue()&&switch(name){case "counter_id"->n==e.getValue();case "scope_identity"->n==e.getKey().scopeIdentity();case "charge_id"->n==allocation.charge();default->false;});
        case DEPTH->frames.stream().anyMatch(f->image.word("worker_id").longValueExact()==f.worker().id()&&image.word("worker_generation").longValueExact()==f.worker().generation()&&(name.equals("worker_id")&&n==f.worker().id()||name.equals("worker_generation")&&n==f.worker().generation()));
        default->false;};}
    @Override public void reference(RecordImage image,Field field,String domain,BigInteger id){throw invalid("Unexpected reference in local initial ledger record");}
    @Override public synchronized void pointer(RecordImage image,Field field,BigInteger address){boolean valid=image.geometry().id().equals(PREFIX)?descriptors.containsKey(field.name())&&descriptors.get(field.name()).address().equals(address):image.geometry().id().equals(DESCRIPTOR)&&field.name().equals("base")&&List.of(counters,depths,denials).stream().anyMatch(t->t.backing()!=null&&t.backing().address().equals(address)&&image.word("generation").longValueExact()==t.generation());require(valid,"Local initial ledger pointer differs from actual mapping geometry");}
    @Override public synchronized void protectedExtent(BigInteger address,BigInteger extent,int alignment,BigInteger charge){require(extent.signum()>0&&alignment>0&&address.mod(BigInteger.valueOf(alignment)).signum()==0&&charge.equals(BigInteger.valueOf(allocation.charge()))&&regions().stream().anyMatch(r->address.equals(r.address())&&extent.equals(BigInteger.valueOf(r.bytes()))),"Native local ledger extent differs from actual reservation");}
    @Override public void processIdentity(BigInteger runtime,BigInteger generation,BigInteger scope){throw invalid("Native target process identity not established by local bootstrap");}
    @Override public void commonLedger(BigInteger runtime,BigInteger ledger,BigInteger generation,BigInteger authority){var actual=binding.runtime();require(runtime.equals(BigInteger.valueOf(actual.runtimeInstance()))&&ledger.equals(BigInteger.valueOf(actual.ledgerId()))&&generation.equals(BigInteger.valueOf(actual.generation()))&&authority.equals(BigInteger.valueOf(actual.authorityId())),"Actual common ledger identity differs");}
    @Override public synchronized ObservedRecord ledgerDescriptor(RecordImage ledger,BigInteger address,String field){Region region=descriptors.get(field);require(region!=null&&region.address().equals(address),"Actual local ledger descriptor pointer differs");try{return new ObservedRecord(read(admission,region,0,stride(DESCRIPTOR)),BigInteger.valueOf(region.charge()));}catch(R8ExecutionGuard.GuardFailure e){throw invalid(e.getMessage());}}

    private void verifyPrior(CounterKey key,Prior prior){Map<String,Object> source=actual(prior.evidence());require("ACTUAL_NATIVE_INITIAL_COUNTER".equals(source.get("kind"))&&key.metric().field.equals(source.get("metric"))&&Long.toString(key.scopeIdentity()).equals(source.get("scope_identity"))&&Long.toString(prior.used()).equals(source.get("used"))&&Long.toString(prior.reserved()).equals(source.get("reserved"))&&Long.toString(prior.unknown()).equals(source.get("unknown")),"Actual prior native counter source differs");}
    private void verifyWorker(WorkerSeed worker){Map<String,Object> source=actual(worker.actual());require("ACTUAL_NATIVE_WORKER_PRE_ADMISSION".equals(source.get("kind"))&&Long.toString(worker.worker().id()).equals(source.get("worker_id"))&&Long.toString(worker.worker().generation()).equals(source.get("worker_generation"))&&Long.toString(worker.current()).equals(source.get("current_depth"))&&Long.toString(worker.reserved()).equals(source.get("reserved_depth"))&&Long.toString(worker.unknown()).equals(source.get("unknown_depth")),"Actual initial worker pre-admission differs");}
    private void verifyFrame(Frame frame){Map<String,Object> source=actual(frame.admission());require("ACTUAL_NATIVE_INITIAL_WORKER_RESERVATION".equals(source.get("kind"))&&Long.toString(frame.worker().id()).equals(source.get("worker_id"))&&Long.toString(frame.worker().generation()).equals(source.get("worker_generation"))&&Integer.toString(frame.ordinal()).equals(source.get("depth_ordinal"))&&Integer.toString(frame.denialOrdinal()).equals(source.get("denial_ordinal"))&&Long.toString(frame.denialSlot()).equals(source.get("denial_slot"))&&Long.toString(frame.current()).equals(source.get("current_depth"))&&Long.toString(frame.reserved()).equals(source.get("reserved_depth"))&&Long.toString(frame.unknown()).equals(source.get("unknown_depth")),"Actual initial worker reservation differs");}
    private void verifyStop(){Map<String,Object> source=actual(sources.actualStop());require("ACTUAL_NATIVE_STOP_SIGNAL_RESERVATION".equals(source.get("kind"))&&Long.toString(sources.stopSignal()).equals(source.get("stop_signal_id")),"Actual reserved native stop signal differs");}
    private Map<String,Object> actual(Ref ref){supervisor.verifyControllerNativeProof(ref);Map<String,Object> source=supervisor.readNativeAdmissionContent(ref);require(binding.plan().identity().equals(source.get("identity"))&&heap.lease().leaseId().equals(source.get("lease_id")),"Actual local ledger prior proof scope differs");return source;}
    private Region region(long offset,long size){return new Region(allocation,allocation.base().add(BigInteger.valueOf(offset)),size);}
    private List<Region> regions(){List<Region> regions=new ArrayList<>();regions.add(prefix);for(TableGrant t:List.of(counters,depths,denials)){regions.add(t.descriptor());if(t.backing()!=null)regions.add(t.backing());}return regions;}
    private boolean regionAuthorized(Region region){return regions().contains(region);}
    private Ref retain(String name,Object value){return supervisor.retainMetadata(name,value);}
    private static int stride(String kind){return R8NativeSidecars.stride(kind);}
    private static MessageDigest sha256(){try{return MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException impossible){throw new IllegalStateException(impossible);}}
    private static AicException invalid(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private static void require(boolean value,String message){if(!value)throw invalid(message);}
    private static R8ExecutionGuard.GuardFailure unavailable(String message,boolean uncertain){return new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE",message,uncertain);}
}
