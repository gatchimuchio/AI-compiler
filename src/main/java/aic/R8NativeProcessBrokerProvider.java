package aic;

import static aic.R8EffectBroker.*;
import java.math.BigDecimal;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/** Actual process-effect adapter between the common D20 lease and a measured native child domain. */
final class R8NativeProcessBrokerProvider implements Provider {
    record Output(String slot,String artifactId,String mediaType,long extent,long writes,long entries){
        Output{if(slot==null||slot.isBlank()||artifactId==null||artifactId.isBlank()||mediaType==null||mediaType.isBlank()||extent<0||writes<0||entries<=0)throw invalid("Invalid reserved native output slot");}
    }
    record Admission(R8HostProviders.Launch launch,ReservationPlan reservation,List<Output> outputs,R8NativeSigning.Scope signingScope){
        Admission{Objects.requireNonNull(launch);Objects.requireNonNull(reservation);outputs=List.copyOf(outputs);}
        Admission(R8HostProviders.Launch launch,ReservationPlan reservation,List<Output> outputs){this(launch,reservation,outputs,null);}
    }
    /** Resolve only registered actual product-side launch and reservation metadata, independently of worker assertions. */
    interface Authority { Admission resolve(Plan plan,R8Policy.Grant grant,long deadline); }
    private static final class Active {
        final Admission admission;final Map<String,R8PrivateStage.Reservation> slots=new LinkedHashMap<>();
        Lease lease;volatile R8NativeGuardedProcess.Running running;R8ExecutionGuard.Outcome outcome;
        Observation terminal;R8GuardChannel.Ref terminalRef,resultRef;boolean unusedProved;Instant firstObservedAt;
        Active(Admission admission){this.admission=admission;}
    }
    private final R8HostProviders.Bound host;private final Supplier<R8GuardSupervisor> supervisor;
    private final R8PrivateStage stage;private final Authority authority;private final Provider other;
    private final Map<R8GuardChannel.Ref,Active> plans=new LinkedHashMap<>();private final Map<String,Active> leases=new LinkedHashMap<>();
    private volatile boolean closed;
    R8NativeProcessBrokerProvider(R8HostProviders.Bound host,Supplier<R8GuardSupervisor> supervisor,R8PrivateStage stage,Authority authority,Provider other){
        this.host=Objects.requireNonNull(host);this.supervisor=Objects.requireNonNull(supervisor);this.stage=Objects.requireNonNull(stage);this.authority=Objects.requireNonNull(authority);this.other=other;
    }
    private static AicException invalid(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean condition,String reason){if(!condition)throw invalid(reason);}
    private static boolean supported(Operation operation){return Set.of(Operation.LINK,Operation.SIGN,Operation.EXECUTE,Operation.VERIFY).contains(operation);}
    private Provider delegate(){if(other==null)throw invalid("Actual non-native effect provider unavailable");return other;}
    private R8GuardSupervisor supervisor(){return Objects.requireNonNull(supervisor.get());}
    private static void same(Object expected,Object actual,String label){require(Objects.equals(expected,actual),"Actual native "+label+" differs");}
    private synchronized Active active(Lease lease){Active active=leases.get(lease.id);require(active!=null&&active.lease==lease,"Actual native effect lease unavailable");return active;}
    @Override public void attachBroker(R8EffectBroker broker){if(other!=null)other.attachBroker(broker);}
    @Override public synchronized ReservationPlan prepare(Plan plan,R8Policy.Grant grant,long deadline){
        if(!supported(plan.operation()))return delegate().prepare(plan,grant,deadline);
        require(!closed&&deadline-System.nanoTime()>0,"Native effect admissions closed or expired");
        Admission admitted=authority.resolve(plan,grant,deadline);R8Policy.Action permission=R8Policy.Action.valueOf(plan.operation().name());
        grant.require(permission);same(permission,admitted.reservation().permission(),"permission");same(plan.identity().get("run_id"),admitted.launch().runId(),"run");same(plan.operationId(),admitted.launch().operationId(),"operation");
        ReservationPlan reservation=admitted.reservation();require(reservation.endpoint()==null&&reservation.maximumCost().signum()==0,"Native process has unsupported endpoint or cost reservation");
        require((permission==R8Policy.Action.SIGN)==(admitted.signingScope()!=null),"Actual SIGN copy/identity scope differs from admitted operation");
        if(permission==R8Policy.Action.EXECUTE||permission==R8Policy.Action.VERIFY)require(reservation.managed()!=null&&reservation.managed().mode()==ManagedMode.PROTECTED_NATIVE,"Actual native runtime protected managed admission missing");
        long bytes=0,writes=0;Map<String,Output> outputs=new LinkedHashMap<>();
        for(Output output:admitted.outputs()){
            require(outputs.putIfAbsent(output.slot(),output)==null,"Repeated native output slot");
            bytes=Math.addExact(bytes,output.extent());writes=Math.addExact(writes,output.writes());
            FileAllowance allowance=reservation.files().stream().filter(file->file.slotId().equals(output.slot())).findFirst().orElseThrow(()->invalid("Native output lacks pre-admitted file allowance"));
            same(stage.directory().resolve(output.slot()).normalize(),allowance.path(),"output path");require(allowance.writeSlot()&&!allowance.existing()&&allowance.maximumEntries()>=output.entries(),"Native output allowance differs from slot reservation");
        }
        require(bytes<=reservation.bound("total_artifact_bytes")&&writes<=reservation.bound("filesystem_write_bytes"),"Native output slot bounds exceed common effect lease");
        Output stdout=outputs.values().stream().filter(output->stage.directory().resolve(output.slot()).equals(admitted.launch().stdout())).findFirst().orElseThrow(()->invalid("Native stdout lacks an exact controlled output slot"));
        Output stderr=outputs.values().stream().filter(output->stage.directory().resolve(output.slot()).equals(admitted.launch().stderr())).findFirst().orElseThrow(()->invalid("Native stderr lacks an exact controlled output slot"));
        require(stdout.extent()<=reservation.bound("stdout_bytes")&&stderr.extent()<=reservation.bound("stderr_bytes")
                &&Math.addExact(stdout.extent(),stderr.extent())<=reservation.bound("io_bytes")
                &&Math.addExact(stdout.extent(),stderr.extent())<=admitted.launch().outputLimit(),"Native stream slots lack exact independently counted stdout/stderr/io reservations");
        for(FileAllowance file:reservation.files())if(file.writeSlot())require(outputs.containsKey(file.slotId()),"Native process write permission has no controlled output slot");
        Set<String> effects=reservation.effects().keySet().stream().map(EffectKey::effectId).collect(java.util.stream.Collectors.toUnmodifiableSet());same(effects,admitted.launch().effects(),"allowed typed service effect population");
        same(host.grant,grant,"installed host grant");
        R8Product.Stage stageKind=permission==R8Policy.Action.LINK||permission==R8Policy.Action.SIGN?R8Product.Stage.LINK:R8Product.Stage.EXECUTE;host.spec(permission,stageKind,admitted.launch());
        require(plans.putIfAbsent(plan.ref(),new Active(admitted))==null,"Native action plan already admitted");return reservation;
    }
    @Override public Observation start(Lease lease,ReservationPlan reservation,long deadline){
        if(!supported(lease.plan.operation()))return delegate().start(lease,reservation,deadline);
        Active actual;
        synchronized(this){require(!closed,"Native effect admissions closed");actual=plans.get(lease.plan.ref());require(actual!=null&&actual.lease==null,"Repeated or unknown native activation");same(actual.admission.reservation(),reservation,"frozen reservation");actual.lease=lease;leases.put(lease.id,actual);}
        actual.running=R8NativeGuardedProcess.activate(supervisor(),host,lease,actual.admission.launch(),deadline,actual.admission.outputs(),actual.admission.signingScope(),()->{
            for(Output output:actual.admission.outputs())actual.slots.put(output.slot(),stage.reserveNativeSlot(lease,output.slot(),output.extent(),output.writes(),output.entries()));
        },()->closed);
        R8NativeGuardedProcess.Start start=actual.running.first(deadline);
        if(start.firstObservedSample()!=null){actual.firstObservedAt=start.observedAt();return observation(lease,0,R8GuardChannel.Effect.START_OBSERVED,Map.of(),Map.of(),Map.of(),List.of());}
        actual.outcome=start.terminalBeforeSample();
        boolean signMayHaveCopied=lease.plan.operation()==Operation.SIGN&&Boolean.TRUE.equals(actual.outcome.evidence().get("native_arm_attempted"));
        R8GuardChannel.Effect effect=!signMayHaveCopied&&actual.outcome.status()==R8ExecutionGuard.Status.BLOCKED&&!actual.outcome.started()&&actual.outcome.stop()==null?R8GuardChannel.Effect.PROVED_UNSTARTED:R8GuardChannel.Effect.UNKNOWN;
        actual.terminal=observation(lease,0,effect,Map.of(),Map.of(),Map.of(),List.of());actual.unusedProved=effect==R8GuardChannel.Effect.PROVED_UNSTARTED;actual.terminalRef=retainTerminal(actual);return actual.terminal;
    }
    private static Observation observation(Lease lease,long sequence,R8GuardChannel.Effect effect,Map<String,Long> counters,Map<String,Long> files,Map<EffectKey,Usage> effects,List<R8GuardedWriteReceipt> writes){
        return new Observation(lease.id+"-native-"+sequence,Json.text(lease.plan.identity().get("run_id")),lease.plan.operationId(),lease.plan.ref().artifactId(),lease.id,lease.plan.actorId(),lease.reservation.guardIdentity(),sequence,effect,counters,files,effects,writes,null);
    }
    @Override public R8GuardChannel.Ref observeModel(Lease lease,long deadline){return delegate().observeModel(lease,deadline);}
    @Override public R8GuardChannel.Ref observeNativeProcess(Lease lease,String phase,long deadline){
        if(!supported(lease.plan.operation()))return delegate().observeNativeProcess(lease,phase,deadline);
        Active actual=active(lease);
        synchronized(actual){
            if("RESULT".equals(phase))return materialize(actual);
            if(actual.terminalRef!=null)return actual.terminalRef;
            actual.outcome=actual.running.terminal(deadline);
            try{observeTerminal(actual);}catch(RuntimeException unavailable){actual.terminal=observation(lease,1,R8GuardChannel.Effect.UNKNOWN,Map.of(),Map.of(),Map.of(),List.of());actual.unusedProved=false;}
            actual.terminalRef=retainTerminal(actual);return actual.terminalRef;
        }
    }
    private void observeTerminal(Active active){
        Lease lease=active.lease;R8ExecutionGuard.Outcome actual=active.outcome;
        require(actual.started()&&actual.stop()!=null&&actual.stop().complete()&&actual.stop().quiescent(),"Actual native terminal containment observation unavailable");
        if(lease.reservation.managed()!=null&&host.grant.host()==R8Product.Host.MACOS){
            R8GuardChannel.Ref outcome=R8GuardChannel.Ref.read(actual.stop().evidence().get("actual_native_outcome_terminal_ref"));
            supervisor().verifyControllerNativeProof(outcome);Map<String,Object> terminal=supervisor().readNativeAdmissionContent(outcome);
            require("ACTUAL_DARWIN_NATIVE_OUTCOME_TERMINAL".equals(terminal.get("kind"))
                    &&lease.id.equals(terminal.get("lease_id"))
                    &&lease.plan.operationId().equals(terminal.get("operation_id"))
                    &&Boolean.TRUE.equals(terminal.get("actual_complete_prefix")),
                    "Actual Darwin shared outcome prefix is not bound to this terminal native lease");
            R8GuardChannel.Ref receipts=R8GuardChannel.Ref.read(actual.stop().evidence().get("actual_native_receipt_terminal_ref"));
            supervisor().verifyControllerNativeProof(receipts);Map<String,Object> receiptTerminal=supervisor().readNativeAdmissionContent(receipts);
            require("ACTUAL_DARWIN_NATIVE_PRIVATE_RECEIPT_TERMINAL".equals(receiptTerminal.get("kind"))
                    &&lease.id.equals(receiptTerminal.get("lease_id"))
                    &&lease.plan.operationId().equals(receiptTerminal.get("operation_id"))
                    &&Objects.equals(actual.stop().evidence().get("actual_native_terminal_boundary_ref"),receiptTerminal.get("actual_native_terminal_boundary_ref"))
                    &&Objects.equals(actual.stop().evidence().get("actual_native_backing_terminal_capture_ref"),receiptTerminal.get("actual_wait4_backing_capture_ref"))
                    &&Boolean.TRUE.equals(receiptTerminal.get("actual_all_target_actors_retired"))
                    &&Boolean.TRUE.equals(receiptTerminal.get("actual_receipts_closed"))
                    &&Boolean.TRUE.equals(receiptTerminal.get("all_native_receipts_known_and_retained"))
                    &&Boolean.TRUE.equals(receiptTerminal.get("native_receipt_admissions_closed"))
                    &&Boolean.FALSE.equals(receiptTerminal.get("actual_managed_settlement_verified")),
                    "Actual Darwin private receipt closure is not bound to this terminal native lease");
        }
        Map<String,Object> broker=Json.object(actual.stop().evidence().get("effectBroker"));Map<String,Object> counters=Json.object(broker.get("observations"));
        same(lease.id,counters.get("leaseId"),"terminal lease");same(lease.plan.ref().artifactId(),counters.get("actionId"),"terminal action");same(lease.plan.actorId(),counters.get("actorId"),"terminal actor");
        active.lease.bindNativeProcessTerminal(actual);
        Map<String,Long> count=amounts(counters.get("cumulativeCounters")),files=amounts(counters.get("cumulativeFileEntries"));Map<EffectKey,Usage> effects=new LinkedHashMap<>();
        for(Object entry:Json.array(counters.get("cumulativeEffects"))){Map<String,Object> effect=Json.object(entry);EffectKey key=new EffectKey(Json.text(effect.get("effectId")),Json.text(effect.get("serviceId")),(String)effect.get("resourceId"));require(effects.putIfAbsent(key,new Usage(exactAmount(effect.get("uses")),exactAmount(effect.get("bytes"))))==null,"Repeated actual native effect count");}
        List<R8GuardedWriteReceipt> writes=new ArrayList<>();for(Object receipt:Json.array(broker.get("writeReceipts")))writes.add(readReceipt(Json.object(receipt)));
        Set<String> allowedSlots=lease.reservation.files().stream().map(FileAllowance::slotId).collect(java.util.stream.Collectors.toUnmodifiableSet());
        require(count.keySet().equals(lease.reservation.counters().keySet())&&files.keySet().equals(lease.reservation.filesManaged()?Set.of():allowedSlots)&&effects.keySet().equals(lease.reservation.effects().keySet()),"Incomplete actual native cumulative accounting");
        ManagedObservation managed=null;boolean managedUnusedProved=false;
        if(lease.reservation.managed()!=null){
            if(host.grant.host()==R8Product.Host.WINDOWS&&lease.reservation.managed() instanceof R8ProtectedNativeManagedPlan nativePlan){
                Object exitFact=actual.evidence().get("terminal_exit");if(!(exitFact instanceof Map<?,?>))exitFact=Json.obj("kind","UNKNOWN","reason","Actual Windows typed terminal exit evidence unavailable");
                Map<String,Object> terminalFacts=Json.obj("status",actual.status().name(),"started",actual.started(),
                        "terminal_exit",exitFact,"stop_complete",actual.stop().complete(),
                        "stop_quiescent",actual.stop().quiescent(),"broker_state",broker.get("state"),"actual_stop",actual.stop().evidence());
                Map<String,Long> managedFiles=amounts(counters.getOrDefault("managedCumulativeFileEntries",Map.of()));
                R8NativeManagedLedgerBacking.WindowsTerminal terminal;
                try{terminal=nativePlan.windowsTerminal(lease,terminalFacts,count,managedFiles);}
                catch(R8ExecutionGuard.GuardFailure failure){AicException unavailable=new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Windows managed terminal observation unresolved");unavailable.addSuppressed(failure);throw unavailable;}
                require(terminal.commonCounters().equals(count),"Actual Windows managed terminal common counter population differs");
                require(terminal.managedCounters().keySet().containsAll(lease.reservation.managed().cumulativeFields())
                        &&terminal.managedFiles().keySet().equals(lease.reservation.filesManaged()?allowedSlots:Set.of()),"Actual Windows protected managed terminal count population incomplete");
                managed=new ManagedObservation(terminal.actualLedger(),null,terminal.managedCounters(),terminal.managedFiles());
                managedUnusedProved=terminal.unusedProved();
            }else{
                R8GuardChannel.Ref actualLedger=R8GuardChannel.Ref.read(counters.get("managedLedgerRef"));supervisor().verifyNativeAdmissionReference(actualLedger);
                Map<String,Long> managedCounters=amounts(counters.get("managedCumulativeCounters")),managedFiles=amounts(counters.get("managedCumulativeFileEntries"));
                require(managedCounters.keySet().containsAll(lease.reservation.managed().cumulativeFields())&&managedFiles.keySet().equals(lease.reservation.filesManaged()?allowedSlots:Set.of()),"Actual protected native managed count population incomplete");
                managed=new ManagedObservation(actualLedger,null,managedCounters,managedFiles);
            }
        }
        Object exitFact=actual.evidence().get("terminal_exit");String state=Json.text(broker.get("state"));boolean windowsExitKnown=host.grant.host()!=R8Product.Host.WINDOWS
                ||actual.status()==R8ExecutionGuard.Status.TIMEOUT||actual.status()==R8ExecutionGuard.Status.LIMIT_EXCEEDED
                ||exitFact instanceof Map<?,?> exit&&exit.get("kind") instanceof String kind&&Set.of("NORMAL_EXIT","TRAP","SIGNAL","EXCEPTION").contains(kind);
        R8GuardChannel.Effect terminal=actual.status()==R8ExecutionGuard.Status.UNKNOWN||state.equals("UNKNOWN")||!windowsExitKnown?R8GuardChannel.Effect.UNKNOWN:state.equals("KNOWN_COMPLETE")&&actual.status()==R8ExecutionGuard.Status.COMPLETE?R8GuardChannel.Effect.COMPLETED:R8GuardChannel.Effect.PARTIAL;
        active.unusedProved=(managedUnusedProved||Boolean.TRUE.equals(counters.get("unusedProved")))&&terminal!=R8GuardChannel.Effect.UNKNOWN;
        Observation common=observation(lease,1,terminal,count,files,effects,writes);
        active.terminal=new Observation(common.observationId(),common.runId(),common.operationId(),common.actionId(),common.leaseId(),common.actorId(),common.guardIdentity(),common.sequence(),common.effect(),count,files,effects,writes,managed);
    }
    private static long exactAmount(Object value){
        if(value instanceof Number number){long actual=new BigDecimal(number.toString()).longValueExact();require(actual>=0,"Negative actual native cumulative amount");return actual;}
        return R8Budget.unsigned(value);
    }
    private static Map<String,Long> amounts(Object value){Map<String,Long> result=new LinkedHashMap<>();Json.object(value).forEach((field,amount)->result.put(field,exactAmount(amount)));return Map.copyOf(result);}
    private static Long optionalNumber(Object n){return n==null?null:exactAmount(n);}
    private static R8GuardedWriteReceipt readReceipt(Map<String,Object> r){
        return new R8GuardedWriteReceipt(Json.text(r.get("runId")),Json.text(r.get("operationId")),Json.text(r.get("actionId")),Json.text(r.get("leaseId")),Json.text(r.get("slotId")),Path.of(Json.text(r.get("path"))),(String)r.get("fileEntryIdentity"),optionalNumber(r.get("allocatedBytes")),exactAmount(r.get("physicalWriteOperations")),exactAmount(r.get("physicalWriteBytes")),exactAmount(r.get("cumulativeCreatedEntries")),optionalNumber(r.get("finalFileBytes")),(String)r.get("finalFileSha256"),R8GuardedWriteReceipt.State.valueOf(Json.text(r.get("state"))),Json.text(r.get("producerGuardIdentity")),Json.text(r.get("observationId")));
    }
    private R8GuardChannel.Ref retainTerminal(Active active){
        R8ExecutionGuard.Outcome outcome=active.outcome;R8HostProviders.Launch launch=active.admission.launch();
        List<String> argv=new ArrayList<>(List.of(launch.executionPath().toString()));argv.addAll(launch.arguments());Map<String,Object> environment=new LinkedHashMap<>();
        launch.environment().entrySet().stream().sorted(Map.Entry.comparingByKey()).forEach(e->environment.put(e.getKey(),Archive.sha256(e.getValue().getBytes(java.nio.charset.StandardCharsets.UTF_8))));
        List<Map<String,Object>> samples=outcome.samples().stream().map(sample->Json.obj("monotonic_ns",Long.toString(sample.monotonicNs()),"cpu_ms",Long.toString(sample.cpuMs()),"rss_bytes",Long.toString(sample.rssBytes()),"process_count",Integer.toString(sample.processCount()),"process_ids",sample.processIds().stream().map(String::valueOf).toList(),"complete",sample.complete(),"evidence",sample.evidence())).toList();
        R8GuardChannel.Ref terminal=supervisor().retainMetadata("native-process-terminal",Json.obj("schema","AIC.NativeProcessTerminal/1","lease_id",active.lease.id,"action_id",active.lease.plan.ref().artifactId(),"operation_id",outcome.operationId(),"run_id",outcome.runId(),"effect",active.terminal.effect().name(),"guard_status",outcome.status().name(),"started",outcome.started(),"observed_exit_code",outcome.exitCode(),"started_observed_at",active.firstObservedAt==null?null:active.firstObservedAt.toString(),"observed_end_at",active.running.terminalObservedAt()==null?null:active.running.terminalObservedAt().toString(),"actual_argv",argv,"working_directory",launch.workingDirectory().toString(),"environment_value_hashes",environment,"actual_program_sha256",launch.executable().sha256(),"provider_id",host.providerId(),"actual_evidence",outcome.evidence(),"actual_samples",samples,"actual_stop",outcome.stop()==null?null:outcome.stop().evidence(),"actual_counters",active.terminal.actualCounters(),"actual_file_entries",active.terminal.actualFileEntries(),"unused_proved",active.unusedProved));
        supervisor().registerNativeCompileTerminal(active.lease,terminal);return terminal;
    }
    @Override public Observation observe(Lease lease,R8GuardChannel.Ref eventRef,R8GuardChannel.Effect expected){
        if(!supported(lease.plan.operation()))return delegate().observe(lease,eventRef,expected);Active a=active(lease);synchronized(a){same(a.terminalRef,eventRef,"terminal observation occurrence");same(a.terminal.effect(),expected,"effect result");return a.terminal;}
    }
    @Override public SettlementObservation finalizeSettlement(Lease lease,R8GuardChannel.Ref ref){
        if(!supported(lease.plan.operation()))return delegate().finalizeSettlement(lease,ref);Active a=active(lease);synchronized(a){same(a.terminalRef,ref,"actual settlement evidence");Observation terminal=a.terminal;return new SettlementObservation(lease.id+"-native-settlement",terminal.runId(),terminal.operationId(),terminal.actionId(),terminal.leaseId(),terminal.actorId(),terminal.guardIdentity(),terminal.observationId(),terminal.effect(),a.unusedProved,BigDecimal.ZERO);}
    }
    private R8GuardChannel.Ref materialize(Active active){
        if(active.resultRef!=null)return active.resultRef;List<Object> results=new ArrayList<>();
        for(Output output:active.admission.outputs()){
            R8PrivateStage.Reservation slot=active.slots.get(output.slot());Lease lease=active.lease;
            if(active.terminal.effect()==R8GuardChannel.Effect.PROVED_UNSTARTED){stage.cancelSettledNativeSlot(lease,slot);continue;}
            R8GuardedWriteReceipt receipt=active.terminal.writes().stream().filter(r->r.slotId().equals(slot.slot())).findFirst().orElse(null);
            if(receipt==null){stage.cancelSettledAbsentNativeSlot(lease,slot);continue;}
            R8PrivateStage.Prepared retained=stage.acceptSettledNativeSlot(lease,slot,active.outcome,receipt);
            R8GuardChannel.Ref actual=supervisor().register(stage,retained,output.artifactId(),output.mediaType(),false);supervisor().registerSettledNativeOutput(actual,active.terminalRef,receipt,lease);results.add(Json.obj("slot",slot.slot(),"ref",actual.wire(),"actual_write_receipt",receipt.evidence()));
        }
        active.resultRef=supervisor().retainMetadata("native-process-result",Json.obj("schema","AIC.NativeProcessResult/1","lease_id",active.lease.id,"terminal_ref",active.terminalRef.wire(),"outputs",results));return active.resultRef;
    }
    @Override public void closeAdmissions(String reason){
        List<Active> current;synchronized(this){closed=true;current=List.copyOf(leases.values());}
        for(Active active:current){R8NativeGuardedProcess.Running running=active.running;if(running!=null)running.requestStop();}
        if(other!=null)other.closeAdmissions(reason);
    }
}
