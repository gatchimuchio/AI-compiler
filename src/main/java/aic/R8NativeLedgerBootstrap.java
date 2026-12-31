package aic;

import aic.R8GuardChannel.Ref;
import aic.R8ManagedMeter.CounterKey;
import aic.R8ManagedMeter.Limits;
import aic.R8ManagedMeter.Metric;
import aic.R8NativeSidecars.RecordImage;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ProtectedNativeManagedPlan.Worker;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

/** The supervisor initializes the one actual shared-run ledger before admitting native payload. */
final class R8NativeLedgerBootstrap {
    private static final String LEDGER="LedgerDirectoryPrefix", TABLE="TableDescriptor", COUNTER="BudgetCounterRecord",
            DEPTH="FrameDepthRecord", DENIAL="DenialCellRecord";
    private static final BigInteger ZERO=BigInteger.ZERO, MAX=BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    private R8NativeLedgerBootstrap(){}

    /** Actual physical mapping and its single charged allocation, including heap-backed overhead. */
    record Allocation(long charge,long allocation,long generation,String mappingIdentity,BigInteger base,long mappedBytes,long chargedBytes,Ref receipt){
        Allocation{
            positive(charge);positive(allocation);positive(generation);text(mappingIdentity);address(base);
            require(mappedBytes>0&&chargedBytes>=mappedBytes,"Invalid actual bootstrap allocation extent");
            end(base,mappedBytes);Objects.requireNonNull(receipt);
        }
    }
    /** Target-native address; the controller independently maps it for its own protected read/write. */
    record Region(Allocation allocation,BigInteger address,long bytes){
        Region{Objects.requireNonNull(allocation);R8NativeLedgerBootstrap.address(address);require(bytes>0&&address.compareTo(allocation.base())>=0&&end(address,bytes).compareTo(end(allocation.base(),allocation.mappedBytes()))<=0,"Unadmitted bootstrap subregion");}
        long charge(){return allocation.charge();}
    }
    record TableGrant(Region descriptor,long generation,Region backing,int capacity){
        TableGrant{Objects.requireNonNull(descriptor);positive(generation);require(capacity>=0&&(capacity==0)==(backing==null),"Invalid actual table capacity/backing");}
    }
    record Counter(long id,long used,long reserved,long unknown,Ref actualAccounting){
        Counter{positive(id);require(used>=0&&reserved>=0&&unknown>=0,"Invalid initial counter accounting");Objects.requireNonNull(actualAccounting);}
    }
    /** The actual worker's protected registry uses these exact row and denial ordinals. */
    record Frame(Worker worker,int ordinal,int denialOrdinal,long denialSlot,long current,long reserved,long unknown,Ref admission){
        Frame{Objects.requireNonNull(worker);positive(denialSlot);require(ordinal>=0&&denialOrdinal>=0&&current>=0&&reserved>=0&&unknown>=0,"Invalid initial worker depth");Objects.requireNonNull(admission);}
    }
    /** Every physical denial slot is reserved, but no denial event exists until the actual winning CAS. */
    record DenialSlot(int ordinal,long id,Ref reservation){
        DenialSlot{require(ordinal>=0&&ordinal<0xffffff,"Denial ordinal outside adopted packed gate");positive(id);Objects.requireNonNull(reservation);}
    }
    record Admission(Ref admission,Ref reserveReceipt,String sharedBackingIdentity,Region ledger,TableGrant counters,TableGrant depths,
                     TableGrant denials,Map<CounterKey,Counter> initialCounters,List<Frame> frames,List<DenialSlot> denialSlots,
                     long nextIdentity,long stopSignal,Ref initialAccounting){
        Admission{
            Objects.requireNonNull(admission);Objects.requireNonNull(reserveReceipt);text(sharedBackingIdentity);Objects.requireNonNull(ledger);
            Objects.requireNonNull(counters);Objects.requireNonNull(depths);Objects.requireNonNull(denials);
            initialCounters=Map.copyOf(initialCounters);frames=List.copyOf(frames);denialSlots=List.copyOf(denialSlots);
            positive(nextIdentity);positive(stopSignal);Objects.requireNonNull(initialAccounting);
        }
    }
    enum ClaimState { STARTED, PROVED_UNSTARTED, UNKNOWN }
    record Claim(ClaimState state,Ref reservation,Ref evidence){Claim{Objects.requireNonNull(state);Objects.requireNonNull(reservation);Objects.requireNonNull(evidence);}}
    record Publication(Ref reservation,Ref started,Ref observed,String backingIdentity,BigInteger ledgerAddress,long ledgerCharge){
        Publication{Objects.requireNonNull(reservation);Objects.requireNonNull(started);Objects.requireNonNull(observed);text(backingIdentity);address(ledgerAddress);positive(ledgerCharge);}
    }
    record Result(Admission admission,Publication publication){Result{Objects.requireNonNull(admission);Objects.requireNonNull(publication);}}

    /** Installed guarded controller, with exclusive bootstrap access and no untrusted threads before publication.
     * Preparation reserves all limits BEFORE allocation; a lost preparation result is retained as UNKNOWN by the controller.
     * The same protected backing, including actual encoded absolute pointer addresses, must be observed on subsequent admission. */
    interface Controller extends R8NativeSidecars.Authority {
        Admission prepare(Binding binding,Limits limits,int exactCounterCount) throws R8ExecutionGuard.GuardFailure;
        /** Authenticate native mapping, reserve receipt, exact scope/worker/ID populations, accounting snapshots and reserved stop signal. */
        void verifyAdmission(Binding binding,Admission admission) throws R8ExecutionGuard.GuardFailure;
        /** Fence concurrent access, verify positively fresh backing, and observe one START. Never replay a lost claim. */
        Claim claim(Binding binding,Admission admission) throws R8ExecutionGuard.GuardFailure;
        void verifyClaim(Binding binding,Admission admission,Claim claim) throws R8ExecutionGuard.GuardFailure;
        byte[] read(Admission admission,Region region,long offset,int bytes) throws R8ExecutionGuard.GuardFailure;
        void write(Admission admission,Claim start,Region region,long offset,byte[] value) throws R8ExecutionGuard.GuardFailure;
        void fence(Admission admission,Claim start) throws R8ExecutionGuard.GuardFailure;
        /** Actual publication after complete coherent native readback, preserving common shared backing ownership. */
        Publication publish(Binding binding,Admission admission,Claim start) throws R8ExecutionGuard.GuardFailure;
        void verifyPublication(Binding binding,Admission admission,Claim start,Publication actual) throws R8ExecutionGuard.GuardFailure;
        /** Release only independently observed unused/unstarted reservation and actually freed backing. */
        void cancelUnstarted(Binding binding,Admission admission,Claim refusal) throws R8ExecutionGuard.GuardFailure;
        /** Preserve attempted claim, allocation and possibly written bytes. Null claim means its receipt was not established. */
        void holdUnknown(Binding binding,Admission admission,Claim attempt) throws R8ExecutionGuard.GuardFailure;
    }

    static Result initialize(Binding binding,Controller controller,R8SymbolJson.Checkpoint check) throws R8ExecutionGuard.GuardFailure {
        Objects.requireNonNull(binding);Objects.requireNonNull(controller);Objects.requireNonNull(check);check.check();
        Limits limits=Limits.fromCaps(binding.grant().profile()::cap);List<CounterKey> keys=keys(binding);
        Admission prepared;
        try{prepared=Objects.requireNonNull(controller.prepare(binding,limits,keys.size()));}
        catch(RuntimeException failure){var unresolved=unavailable("Actual bootstrap preparation receipt unresolved",true);unresolved.addSuppressed(failure);throw unresolved;}
        Claim claim=null;
        boolean claimAttempted=false,positiveRefusal=false;
        try{
            controller.verifyAdmission(binding,prepared);validate(binding,limits,prepared,keys,controller);check.check();
            claimAttempted=true;claim=Objects.requireNonNull(controller.claim(binding,prepared));controller.verifyClaim(binding,prepared,claim);
            require(claim.reservation().equals(prepared.reserveReceipt()),"Bootstrap claim reservation differs");
            if(claim.state()==ClaimState.PROVED_UNSTARTED){positiveRefusal=true;throw unavailable("Actual bootstrap claim proved unstarted",false);}
            if(claim.state()!=ClaimState.STARTED)throw unavailable("Actual bootstrap START unresolved",true);

            // Fresh native bytes and actual exclusive claim established before the first store.
            for(Region region:regions(prepared))zero(controller,prepared,region,check);
            writeTables(limits,prepared,keys,controller,claim,check);
            byte[] prefix=encode(ledger(binding,limits,prepared,keys.size()),controller);
            controller.write(prepared,claim,prepared.ledger(),8,Arrays.copyOfRange(prefix,8,prefix.length));
            controller.fence(prepared,claim);
            controller.write(prepared,claim,prepared.ledger(),0,Arrays.copyOf(prefix,8)); // magic last
            controller.fence(prepared,claim);
            verifyTables(limits,prepared,keys,controller,check);
            byte[] actual=read(controller,prepared,prepared.ledger(),0,prefix.length);same(prefix,actual);
            var decoded=R8NativeSidecars.decode(LEDGER,actual,0);
            R8NativeSidecars.Gate gate=R8NativeSidecars.verifyLedger(decoded,prepared.ledger().address(),limits,ledgerAuthority(controller,prepared,keys.size()));
            require(!gate.closed()&&gate.remaining()==binding.stepAllowance(),"Actual initial ledger gate is not the untouched admitted lease allowance");
            Publication published=Objects.requireNonNull(controller.publish(binding,prepared,claim));controller.verifyPublication(binding,prepared,claim,published);
            require(published.reservation().equals(prepared.reserveReceipt())&&published.started().equals(claim.evidence())&&!published.observed().equals(claim.evidence())&&published.backingIdentity().equals(prepared.sharedBackingIdentity())&&published.ledgerAddress().equals(prepared.ledger().address())&&published.ledgerCharge()==prepared.ledger().charge(),"Actual bootstrap publication lineage differs");
            return new Result(prepared,published);
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
            if(!claimAttempted||positiveRefusal){
                try{controller.cancelUnstarted(binding,prepared,positiveRefusal?claim:null);}
                catch(RuntimeException|R8ExecutionGuard.GuardFailure settlement){throw unknown(controller,binding,prepared,claim,failure,settlement);}
                if(failure instanceof R8ExecutionGuard.GuardFailure guard)throw guard;
                throw unavailable("Ledger bootstrap refused before START: "+failure.getMessage(),false);
            }
            throw unknown(controller,binding,prepared,claim,failure,null);
        }
    }
    private static R8ExecutionGuard.GuardFailure unknown(Controller controller,Binding binding,Admission admission,Claim claim,Throwable failure,Throwable settlement){
        var result=unavailable("Actual shared ledger bootstrap unresolved; protected custody must be held",true);result.addSuppressed(failure);if(settlement!=null)result.addSuppressed(settlement);
        try{controller.holdUnknown(binding,admission,claim);}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){result.addSuppressed(hold);}return result;
    }
    private static List<CounterKey> keys(Binding binding){
        Set<CounterKey> keys=new HashSet<>();for(Metric metric:Metric.values())if(metric!=Metric.PER_PATH_FILE_COUNT)keys.add(new CounterKey(metric,binding.runtime().ledgerId()));
        for(long scope:binding.nativeRootScopes().values()){positive(scope);require(keys.add(new CounterKey(Metric.PER_PATH_FILE_COUNT,scope)),"Duplicate actual native root counter scope");}
        return keys.stream().sorted(Comparator.comparingInt((CounterKey k)->k.metric().code).thenComparingLong(CounterKey::scopeIdentity)).toList();
    }
    private static void validate(Binding binding,Limits limits,Admission a,List<CounterKey> keys,Controller controller){
        require(a.ledger().bytes()==R8NativeSidecars.stride(LEDGER)&&a.initialCounters().keySet().equals(Set.copyOf(keys)),"Actual ledger prefix or counter population differs");
        validateTable(a.counters(),COUNTER,keys.size());validateTable(a.depths(),DEPTH,a.frames().size());validateTable(a.denials(),DENIAL,0);
        require(a.depths().capacity()<=limits.counters().get(Metric.NATIVE_THREADS)&&a.denials().capacity()==a.denialSlots().size()&&a.denials().capacity()>0&&a.denials().capacity()<=0xffffff,"Actual worker or denial slot capacity differs");
        Map<Long,Allocation> charges=new HashMap<>();List<Region> regions=regions(a);
        for(int i=0;i<regions.size();i++){
            Region r=regions.get(i);Allocation allocation=r.allocation();Allocation previous=charges.putIfAbsent(r.charge(),allocation);require(previous==null||previous.equals(allocation),"Actual bootstrap charge identity collision");
            controller.protectedExtent(r.address(),n(r.bytes()),8,n(r.charge()));
            for(int j=0;j<i;j++){Region other=regions.get(j);require(r.address().compareTo(end(other.address(),other.bytes()))>=0||other.address().compareTo(end(r.address(),r.bytes()))>=0,"Overlapping protected ledger subregions");}
        }
        Set<String> allocationKeys=new HashSet<>();long charged=0;List<Allocation> seen=new ArrayList<>();for(Allocation allocation:charges.values()){
            require(allocationKeys.add(allocation.mappingIdentity()+"/"+allocation.allocation()+"/"+allocation.generation()),"Duplicate charge for actual bootstrap allocation");
            for(Allocation prior:seen)require(allocation.base().compareTo(end(prior.base(),prior.mappedBytes()))>=0||prior.base().compareTo(end(allocation.base(),allocation.mappedBytes()))>=0,"Overlapping distinct bootstrap charge extents");
            seen.add(allocation);charged=Math.addExact(charged,allocation.chargedBytes());
        }
        Counter heap=a.initialCounters().get(new CounterKey(Metric.NATIVE_HEAP,binding.runtime().ledgerId()));require(charged<=heap.used(),"Actual bootstrap physical charges omitted from native heap accounting");
        Set<Long> ids=new HashSet<>();for(CounterKey key:keys){Counter counter=a.initialCounters().get(key);require(ids.add(counter.id())&&counter.id()<a.nextIdentity(),"Actual bootstrap counter identity reused or outside monotone namespace");bound(counter.used(),counter.reserved(),counter.unknown(),limits.counters().get(key.metric()));}
        Set<Worker> workers=new HashSet<>();Set<Integer> workerDenials=new HashSet<>();
        for(int i=0;i<a.frames().size();i++){
            Frame frame=a.frames().get(i);require(frame.ordinal()==i&&workers.add(frame.worker())&&workerDenials.add(frame.denialOrdinal())&&frame.denialOrdinal()<a.denials().capacity()&&a.denialSlots().get(frame.denialOrdinal()).id()==frame.denialSlot(),"Actual worker row/denial slot association differs");
            if(i>0){Worker prior=a.frames().get(i-1).worker();require(prior.id()<frame.worker().id()||prior.id()==frame.worker().id()&&prior.generation()<frame.worker().generation(),"Actual worker depth rows not sorted");}
            bound(frame.current(),frame.reserved(),frame.unknown(),limits.framesPerThread());
        }
        for(int i=0;i<a.denialSlots().size();i++){DenialSlot slot=a.denialSlots().get(i);require(slot.ordinal()==i&&ids.add(slot.id())&&slot.id()<a.nextIdentity(),"Actual denial slot identity reused or outside monotone namespace");}
        Counter threads=a.initialCounters().get(new CounterKey(Metric.NATIVE_THREADS,binding.runtime().ledgerId()));require(a.frames().size()<=Math.addExact(threads.used(),threads.reserved()),"Registered worker rows lack actual thread accounting");
        controller.commonLedger(n(binding.runtime().runtimeInstance()),n(binding.runtime().ledgerId()),n(binding.runtime().generation()),n(binding.runtime().authorityId()));
    }
    private static void validateTable(TableGrant t,String kind,int used){
        require(t.descriptor().bytes()==R8NativeSidecars.stride(TABLE)&&t.capacity()>=used,"Actual ledger table descriptor/used capacity differs");
        if(t.capacity()>0)require(t.backing().bytes()==Math.multiplyExact((long)t.capacity(),R8NativeSidecars.stride(kind)),"Actual ledger table byte extent differs");
    }
    private static List<Region> regions(Admission a){List<Region> regions=new ArrayList<>();regions.add(a.ledger());for(TableGrant table:List.of(a.counters(),a.depths(),a.denials())){regions.add(table.descriptor());if(table.backing()!=null)regions.add(table.backing());}return List.copyOf(regions);}
    private static void bound(long used,long reserved,long unknown,long limit){require(used<=limit&&reserved<=limit-used&&unknown<=limit-used-reserved,"Actual initial resource state exceeds approved limit");}
    private static RecordImage ledger(Binding b,Limits limits,Admission a,int count){var r=b.runtime();return image(LEDGER,n(R8ManagedMeter.LEDGER_MAGIC_LE),n(1),n(R8NativeSidecars.stride(LEDGER)),n(r.runtimeInstance()),n(r.ledgerId()),n(r.generation()),n(r.authorityId()),R8NativeSidecars.packGate(new R8NativeSidecars.Gate(b.stepAllowance(),0,0,false),limits.steps()),n(limits.steps()),ZERO,a.counters().descriptor().address(),n(count),a.depths().descriptor().address(),n(a.depths().capacity()),a.denials().descriptor().address(),n(a.denials().capacity()),n(a.nextIdentity()),n(a.stopSignal()),n(a.ledger().charge()));}
    private static RecordImage table(TableGrant grant,String kind,int used){return image(TABLE,n(R8NativeSidecars.enumCode("ENUM_TABLE",kind)),n(grant.generation()),grant.backing()==null?ZERO:grant.backing().address(),n(used),n(grant.capacity()),n(R8NativeSidecars.stride(kind)),grant.backing()==null?ZERO:n(grant.backing().bytes()),grant.backing()==null?ZERO:n(grant.backing().charge()),ZERO,ZERO);}
    private static RecordImage counter(CounterKey key,Counter count,Limits limits,long charge){Metric metric=key.metric();return image(COUNTER,n(count.id()),n(metric.code),n(key.scopeIdentity()),n(limits.counters().get(metric)),n(count.used()),n(count.reserved()),n(count.unknown()),n(metric.cumulative?2:1),n(charge));}
    private static RecordImage frame(Frame f,Limits limits){return image(DEPTH,n(f.worker().id()),n(f.worker().generation()),n(f.current()),n(f.reserved()),n(limits.framesPerThread()),n(f.unknown()));}
    private static byte[] unusedDenial(DenialSlot slot){
        // Capacity-reserved cell only. No diagnostic/reason exists until the actual denial producer writes it.
        byte[] bytes=new byte[R8NativeSidecars.stride(DENIAL)];ByteBuffer out=ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        out.putLong(R8NativeSidecars.fieldOffset(DENIAL,"slot_id"),slot.id());out.putLong(R8NativeSidecars.fieldOffset(DENIAL,"evidence_state"),R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","NOT_STARTED"));return bytes;
    }
    private static RecordImage image(String kind,BigInteger... values){var shape=R8NativeSidecars.geometry(kind);require(shape.fields().size()==values.length,"Native record geometry differs");Map<String,BigInteger> fields=new LinkedHashMap<>();for(int i=0;i<values.length;i++)fields.put(shape.fields().get(i).name(),values[i]);return new RecordImage(shape,fields);}
    private static byte[] encode(RecordImage image,Controller controller){return R8NativeSidecars.encode(image,controller);}
    private static R8NativeSidecars.Authority ledgerAuthority(Controller c,Admission a,int counters){
        return new R8NativeSidecars.Authority(){
            @Override public void identity(RecordImage image,R8NativeSidecars.Field field,BigInteger id){c.identity(image,field,id);}
            @Override public void reference(RecordImage image,R8NativeSidecars.Field field,String domain,BigInteger id){c.reference(image,field,domain,id);}
            @Override public void pointer(RecordImage image,R8NativeSidecars.Field field,BigInteger address){c.pointer(image,field,address);}
            @Override public void protectedExtent(BigInteger address,BigInteger extent,int alignment,BigInteger charge){c.protectedExtent(address,extent,alignment,charge);}
            @Override public void processIdentity(BigInteger runtime,BigInteger generation,BigInteger scope){c.processIdentity(runtime,generation,scope);}
            @Override public void commonLedger(BigInteger runtime,BigInteger ledger,BigInteger generation,BigInteger authority){c.commonLedger(runtime,ledger,generation,authority);}
            @Override public R8NativeSidecars.ObservedRecord ledgerDescriptor(RecordImage ledger,BigInteger at,String field){
                TableGrant grant;RecordImage expected;
                switch(field){
                    case "counter_table"->{grant=a.counters();expected=table(grant,COUNTER,counters);}
                    case "depth_table"->{grant=a.depths();expected=table(grant,DEPTH,a.frames().size());}
                    case "denial_cells"->{grant=a.denials();expected=table(grant,DENIAL,0);}
                    default->throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Unexpected actual ledger descriptor identity");
                }
                require(grant.descriptor().address().equals(at),"Actual ledger descriptor address differs");
                R8NativeSidecars.ObservedRecord actual=Objects.requireNonNull(c.ledgerDescriptor(ledger,at,field));
                require(actual.charge().equals(n(grant.descriptor().charge())),"Actual ledger descriptor charge differs");same(encode(expected,c),actual.bytes());return actual;
            }
        };
    }
    private static void writeTables(Limits limits,Admission a,List<CounterKey> keys,Controller c,Claim start,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        for(int i=0;i<keys.size();i++){check.check();CounterKey key=keys.get(i);writeRow(c,a,start,a.counters(),i,encode(counter(key,a.initialCounters().get(key),limits,a.counters().backing().charge()),c));}
        for(Frame frame:a.frames()){check.check();writeRow(c,a,start,a.depths(),frame.ordinal(),encode(frame(frame,limits),c));}
        for(DenialSlot slot:a.denialSlots()){check.check();writeRow(c,a,start,a.denials(),slot.ordinal(),unusedDenial(slot));}
        c.write(a,start,a.counters().descriptor(),0,encode(table(a.counters(),COUNTER,keys.size()),c));
        c.write(a,start,a.depths().descriptor(),0,encode(table(a.depths(),DEPTH,a.frames().size()),c));
        c.write(a,start,a.denials().descriptor(),0,encode(table(a.denials(),DENIAL,0),c));
    }
    private static void verifyTables(Limits limits,Admission a,List<CounterKey> keys,Controller c,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        for(int i=0;i<keys.size();i++){check.check();CounterKey key=keys.get(i);verifyRow(c,a,a.counters(),i,encode(counter(key,a.initialCounters().get(key),limits,a.counters().backing().charge()),c));}
        for(Frame frame:a.frames()){check.check();verifyRow(c,a,a.depths(),frame.ordinal(),encode(frame(frame,limits),c));}
        for(DenialSlot slot:a.denialSlots()){check.check();verifyRow(c,a,a.denials(),slot.ordinal(),unusedDenial(slot));}
        zeroTail(c,a,a.counters(),keys.size(),COUNTER,check);zeroTail(c,a,a.depths(),a.frames().size(),DEPTH,check);
        same(encode(table(a.counters(),COUNTER,keys.size()),c),read(c,a,a.counters().descriptor(),0,R8NativeSidecars.stride(TABLE)));
        same(encode(table(a.depths(),DEPTH,a.frames().size()),c),read(c,a,a.depths().descriptor(),0,R8NativeSidecars.stride(TABLE)));
        same(encode(table(a.denials(),DENIAL,0),c),read(c,a,a.denials().descriptor(),0,R8NativeSidecars.stride(TABLE)));
    }
    private static void writeRow(Controller c,Admission a,Claim s,TableGrant t,int ordinal,byte[] bytes)throws R8ExecutionGuard.GuardFailure{c.write(a,s,t.backing(),Math.multiplyExact((long)ordinal,bytes.length),bytes);}
    private static void verifyRow(Controller c,Admission a,TableGrant t,int ordinal,byte[] bytes)throws R8ExecutionGuard.GuardFailure{same(bytes,read(c,a,t.backing(),Math.multiplyExact((long)ordinal,bytes.length),bytes.length));}
    private static void zeroTail(Controller c,Admission a,TableGrant t,int used,String kind,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{if(t.backing()!=null)zero(c,a,t.backing(),Math.multiplyExact((long)used,R8NativeSidecars.stride(kind)),check);}
    private static void zero(Controller c,Admission a,Region r,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{zero(c,a,r,0,check);}
    private static void zero(Controller c,Admission a,Region r,long offset,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        while(offset<r.bytes()){check.check();int count=(int)Math.min(8192,r.bytes()-offset);for(byte value:read(c,a,r,offset,count))require(value==0,"Nonzero fresh or unused protected backing; refuse overwrite");offset+=count;}
    }
    private static byte[] read(Controller c,Admission a,Region r,long offset,int bytes)throws R8ExecutionGuard.GuardFailure{
        require(offset>=0&&bytes>0&&offset<=r.bytes()-bytes,"Protected readback extent differs");byte[] actual=Objects.requireNonNull(c.read(a,r,offset,bytes));require(actual.length==bytes,"Actual protected readback size differs");return actual;
    }
    private static void same(byte[] expected,byte[] actual){require(Arrays.equals(expected,actual),"Actual protected ledger readback differs from initialized value");}
    private static BigInteger n(long value){require(value>=0,"Negative native u64 value");return BigInteger.valueOf(value);}
    private static BigInteger end(BigInteger base,long bytes){BigInteger end=base.add(n(bytes));require(end.compareTo(MAX)<=0,"Protected address extent overflows u64");return end;}
    private static void address(BigInteger value){require(value!=null&&value.signum()>0&&value.compareTo(MAX)<=0&&!value.testBit(0)&&!value.testBit(1)&&!value.testBit(2),"Actual aligned protected mapping address unavailable");}
    private static void positive(long value){require(value>0,"Actual protected identity unavailable");}
    private static void text(String value){require(value!=null&&!value.isBlank(),"Actual protected mapping identity unavailable");}
    private static void require(boolean ok,String message){if(!ok)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private static R8ExecutionGuard.GuardFailure unavailable(String message,boolean uncertain){return new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE",message,uncertain);}
}
