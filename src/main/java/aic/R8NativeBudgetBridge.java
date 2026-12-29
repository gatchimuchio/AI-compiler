package aic;

import aic.R8EffectBroker.FileAllowance;
import aic.R8EffectBroker.ManagedHold;
import aic.R8EffectBroker.ManagedObservation;
import aic.R8ManagedMeter.Metric;
import java.math.BigDecimal;
import java.util.*;

/** One run-wide reservation for cumulative effects also metered in the actual native ledger. */
final class R8NativeBudgetBridge {
    static final class Prior {
        private final String leaseId,runId,guardIdentity;private final R8GuardChannel.Ref action;private final R8NativeBudgetBridge owner;
        private final Map<String,Long> used,reserved,rootUsed,rootReserved;
        private Prior(R8NativeBudgetBridge owner,R8EffectBroker.Lease lease,Map<String,Long> used,Map<String,Long> reserved,Map<String,Long> rootUsed,Map<String,Long> rootReserved){this.owner=owner;this.leaseId=lease.id;runId=Json.text(lease.plan.identity().get("run_id"));guardIdentity=lease.reservation.guardIdentity();action=lease.plan.ref();this.used=Map.copyOf(used);this.reserved=Map.copyOf(reserved);this.rootUsed=Map.copyOf(rootUsed);this.rootReserved=Map.copyOf(rootReserved);}
        Map<String,Long> used(){return used;}Map<String,Long> reserved(){return reserved;}Map<String,Long> rootUsed(){return rootUsed;}Map<String,Long> rootReserved(){return rootReserved;}
        boolean matches(R8ProtectedNativeManagedPlan.LeaseIdentity actual){return leaseId.equals(actual.leaseId())&&runId.equals(actual.runId())&&guardIdentity.equals(actual.guardIdentity())&&action.equals(actual.action());}
        Current current(){return owner.current(this);}
    }
    record Current(Map<String,Long> used,Map<String,Long> reserved,Map<String,Long> rootUsed,Map<String,Long> rootReserved){Current{used=Map.copyOf(used);reserved=Map.copyOf(reserved);rootUsed=Map.copyOf(rootUsed);rootReserved=Map.copyOf(rootReserved);}}
    private final R8Budget budget;
    private Prior prior;
    private final Map<String,Long> ceilings;
    private final R8Budget.Reservation common;
    private final Map<String,R8Budget.FileReservation> files=new LinkedHashMap<>();
    private final Map<String,Long> fileRootBounds=new LinkedHashMap<>();private long fileTotalBound;
    private final Map<String,Long> observed=new LinkedHashMap<>(),observedFiles=new LinkedHashMap<>();
    private boolean terminal,connected;

    private R8NativeBudgetBridge(R8Budget budget,Map<String,Long> ceilings,R8Budget.Reservation common){this.budget=budget;this.ceilings=Map.copyOf(ceilings);this.common=common;}

    static R8NativeBudgetBridge reserve(R8Budget budget,R8EffectBroker.Lease lease){
        R8EffectBroker.ReservationPlan reservation=lease.reservation;
        require(reservation.managed()!=null&&reservation.managed().mode()==R8EffectBroker.ManagedMode.PROTECTED_NATIVE,"Actual native common budget reservation requires protected native plan");
        Map<String,Long> nativeBounds=reservation.managed().bounds();Map<String,Long> commonBounds=new LinkedHashMap<>();
        for(Metric metric:Metric.values())if(metric.cumulative&&!metric.actorMetric()&&metric!=Metric.PER_PATH_FILE_COUNT&&metric!=Metric.TOTAL_FILE_COUNT&&nativeBounds.containsKey(metric.field))commonBounds.put(metric.field,nativeBounds.get(metric.field));
        synchronized(budget){
            Map<String,Object> snapshot=budget.snapshot();require(!Boolean.TRUE.equals(snapshot.get("uncertain"))&&!Boolean.TRUE.equals(snapshot.get("actual_known_violation")),"Actual run-wide accounting unavailable");
            R8NativeBudgetBridge actual=new R8NativeBudgetBridge(budget,commonBounds,budget.reserve(commonBounds,BigDecimal.ZERO));
            actual.prior=new Prior(actual,lease,amounts(snapshot.get("used")),amounts(snapshot.get("reserved")),amounts(snapshot.get("files_by_root_used")),amounts(snapshot.get("files_by_root_reserved")));
            try{
                if(reservation.filesManaged()){
                    long total=0;Map<String,Long> roots=new LinkedHashMap<>();for(FileAllowance file:reservation.files()){
                        total=Math.addExact(total,file.maximumEntries());for(String root:file.coveringRoots())roots.merge(root,file.maximumEntries(),Math::addExact);
                    }
                    long maximumRoot=roots.values().stream().mapToLong(Long::longValue).max().orElse(0);
                    require(nativeBounds.getOrDefault(Metric.TOTAL_FILE_COUNT.field,-1L)==total&&nativeBounds.getOrDefault(Metric.PER_PATH_FILE_COUNT.field,-1L)==maximumRoot,"Native managed file bounds differ from common rooted reservations");
                    for(FileAllowance file:reservation.files())actual.files.put(file.slotId(),budget.reserveFileEntries(file.coveringRoots(),file.maximumEntries()));
                    actual.fileRootBounds.putAll(roots);actual.fileTotalBound=total;
                }
                return actual;
            }catch(RuntimeException failure){try{actual.settle(R8Budget.Settlement.PROVEN_UNSENT);}catch(RuntimeException settlement){failure.addSuppressed(settlement);}throw failure;}
        }
    }

    Prior prior(){return prior;}

    /** Observe actual bootstrap writes and I/O before the native reservation is applied. Exclude only its still-unspent common hold. */
    private Current current(Prior source){synchronized(budget){
        require(source==prior&&!connected&&!terminal,"Actual native common quota prior may no longer be reobserved before reservation");
        Map<String,Object> snapshot=budget.snapshot();require(!Boolean.TRUE.equals(snapshot.get("uncertain"))&&!Boolean.TRUE.equals(snapshot.get("actual_known_violation")),"Actual initial common budget reobservation unavailable");
        Map<String,Long> held=amounts(snapshot.get("reserved")),rootHeld=amounts(snapshot.get("files_by_root_reserved"));for(var item:ceilings.entrySet())subtract(held,item.getKey(),item.getValue());
        if(fileTotalBound!=0)subtract(held,Metric.TOTAL_FILE_COUNT.field,fileTotalBound);for(var item:fileRootBounds.entrySet())subtract(rootHeld,item.getKey(),item.getValue());
        return new Current(amounts(snapshot.get("used")),held,amounts(snapshot.get("files_by_root_used")),rootHeld);
    }}

    /** Only an independently checked native receipt is allowed to consume the same held common allowance. */
    ManagedHold connect(ManagedHold actual){Objects.requireNonNull(actual);synchronized(budget){require(!connected&&!terminal,"Actual native common quota already connected or closed");connected=true;}return new ManagedHold(){
        @Override public void observe(ManagedObservation observation,String id){actual.observe(observation,id);R8NativeBudgetBridge.this.observe(observation);}
        @Override public void finishKnownUnused(String id){actual.finishKnownUnused(id);settle(R8Budget.Settlement.KNOWN_COMPLETE);}
        @Override public void holdUnknown(String id){try{actual.holdUnknown(id);}finally{unknown();}}
    };}

    private void observe(ManagedObservation actual){synchronized(budget){
        require(!terminal&&actual.actualLedgerEvidence()!=null&&actual.referenceDelta()==null,"Actual native receipt unavailable for common quota observation");
        for(String field:ceilings.keySet()){
            Long value=actual.cumulativeCounters().get(field);long previous=observed.getOrDefault(field,0L);
            require(value!=null&&value>=previous&&value<=ceilings.get(field),"Actual native cumulative quota differs from common reservation");
        }
        require(actual.cumulativeFileEntries().keySet().equals(files.keySet()),"Actual native file receipt differs from common rooted reservations");
        for(String slot:files.keySet())require(actual.cumulativeFileEntries().get(slot)>=observedFiles.getOrDefault(slot,0L),"Actual native file entry count regressed");
        for(String field:ceilings.keySet()){
            long value=actual.cumulativeCounters().get(field),delta=value-observed.getOrDefault(field,0L);if(delta!=0){budget.observeConsumption(common,field,delta);observed.put(field,value);}
        }
        for(String slot:files.keySet()){
            long value=actual.cumulativeFileEntries().get(slot),delta=value-observedFiles.getOrDefault(slot,0L);if(delta!=0){budget.consumeFileEntries(files.get(slot),delta);observedFiles.put(slot,value);}
        }
    }}

    void unknown(){settle(R8Budget.Settlement.UNKNOWN);}
    private void settle(R8Budget.Settlement mode){synchronized(budget){
        if(terminal){require(mode==R8Budget.Settlement.UNKNOWN,"Native common reservation already settled");return;}
        terminal=true;RuntimeException failure=null;
        for(R8Budget.FileReservation file:files.values())try{budget.settleFileEntries(file,mode);}catch(RuntimeException error){if(failure==null)failure=error;else failure.addSuppressed(error);}
        try{budget.settle(common,mode,mode==R8Budget.Settlement.UNKNOWN?null:BigDecimal.ZERO);}catch(RuntimeException error){if(failure==null)failure=error;else failure.addSuppressed(error);}
        if(failure!=null)throw failure;
    }}
    private static Map<String,Long> amounts(Object raw){Map<String,Long> values=new LinkedHashMap<>();Json.object(raw).forEach((key,value)->{require(value instanceof Long n&&n>=0,"Actual budget counter snapshot differs");values.put(key,(Long)value);});return values;}
    private static void subtract(Map<String,Long> amounts,String key,long bound){long held=amounts.getOrDefault(key,0L);require(held>=bound,"Actual native common hold unavailable in budget snapshot");amounts.put(key,held-bound);}
    private static void require(boolean value,String message){if(!value)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
