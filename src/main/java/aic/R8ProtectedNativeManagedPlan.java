package aic;

import aic.R8EffectBroker.Lease;
import aic.R8EffectBroker.ManagedHold;
import aic.R8EffectBroker.ManagedMode;
import aic.R8EffectBroker.ManagedObservation;
import aic.R8GuardChannel.Ref;
import aic.R8ManagedMeter.CounterKey;
import aic.R8ManagedMeter.Limits;
import aic.R8ManagedMeter.Metric;
import aic.R8ManagedMeter.RunIdentity;
import aic.R8NativeSidecars.RecordImage;

import java.math.BigInteger;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** Actual protected native D20 reservation, observation and settlement verifier. */
final class R8ProtectedNativeManagedPlan implements R8EffectBroker.ManagedPlan {
    @FunctionalInterface interface ProtectedReader {
        /** Read an independently verified controller-produced occurrence, never a worker claim. */
        byte[] read(Ref ref);
    }
    record Worker(long id,long generation){Worker{require(id>0&&generation>0,"Actual native worker identity unavailable");}}
    record Amount(long held,long spent,long live,long unknown){
        Amount{require(held>=0&&spent>=0&&live>=0&&unknown>=0,"Negative protected lease amount");}
        long total(){return Math.addExact(Math.addExact(held,spent),Math.addExact(live,unknown));}
    }
    record Binding(R8EffectBroker.Plan plan,String guardIdentity,R8Policy.Grant grant,RunIdentity runtime,
                   Ref actualControllerAdmission,Map<CounterKey,Long> demand,Map<Worker,Long> frameDemand,
                   Map<String,Long> nativeRootScopes,long stepAllowance){
        Binding{
            Objects.requireNonNull(plan);text(guardIdentity);Objects.requireNonNull(grant);Objects.requireNonNull(runtime);Objects.requireNonNull(actualControllerAdmission);
            demand=nonnegative(demand);frameDemand=nonnegative(frameDemand);nativeRootScopes=positiveScopes(nativeRootScopes);
            require(stepAllowance>=0,"Invalid protected step allowance");
        }
    }
    /** Controller-verified final native receipt, available only after accepted settlement. */
    record TerminalProof(String leaseId,Ref settlement,Ref snapshot,Ref stepEvidence,long admittedSteps,
                         long remainingSteps,boolean gateClosed,int gateReason,String denialWinner,boolean liveLeaseResourcesRemain){
        TerminalProof{Objects.requireNonNull(settlement);Objects.requireNonNull(snapshot);Objects.requireNonNull(stepEvidence);text(leaseId);Objects.requireNonNull(denialWinner);}
        boolean resourceDenial(){return gateClosed&&Set.of(R8ManagedMeter.GateReason.STEP_LIMIT.code,R8ManagedMeter.GateReason.CPU_LIMIT.code,
                R8ManagedMeter.GateReason.RSS_LIMIT.code,R8ManagedMeter.GateReason.HEAP_LIMIT.code,R8ManagedMeter.GateReason.THREAD_LIMIT.code).contains(gateReason);}
        Map<String,Object> wire(){return Json.obj("lease_id",leaseId,"settlement_ref",settlement.wire(),"actual_snapshot_ref",snapshot.wire(),"step_evidence_ref",stepEvidence.wire(),
                "admitted_steps",Long.toString(admittedSteps),"remaining_steps",Long.toString(remainingSteps),"gate_closed",gateClosed,
                "gate_reason",Integer.toString(gateReason),"denial_winner",denialWinner,"live_lease_resources_remain",liveLeaseResourcesRemain);}
    }
    record LeaseIdentity(String runId,String sessionId,String operationId,String actorId,String leaseId,String guardIdentity,
                         Ref action,Ref binding,Ref authorization,Ref resourceProfile){
        LeaseIdentity{for(String value:List.of(runId,sessionId,operationId,actorId,leaseId,guardIdentity))text(value);Objects.requireNonNull(action);Objects.requireNonNull(binding);Objects.requireNonNull(authorization);Objects.requireNonNull(resourceProfile);}
        Map<String,Object> wire(){return Json.obj("run_id",runId,"session_id",sessionId,"operation_id",operationId,"actor_id",actorId,"lease_id",leaseId,"guard_identity",guardIdentity,"action_plan_ref",action.wire(),"binding_ref",binding.wire(),"authorization_ref",authorization.wire(),"resource_profile_ref",resourceProfile.wire());}
    }
    enum Transition { RESERVE, OBSERVE, SETTLE, UNKNOWN }

    /** The installed native controller owns the actual serialized reservation and lease-local receipt provenance. */
    interface NativeBacking {
        Receipt reserve(LeaseIdentity lease,Binding binding,R8NativeBudgetBridge.Prior actualCommonPrior,List<R8EffectBroker.FileAllowance> actualFiles,long deadlineNanos);
        Receipt observation(LeaseIdentity lease,Ref actualReceipt,String observationId);
        Receipt settleKnownUnused(LeaseIdentity lease,String nativeReservation,String settlementId,Ref previousReceipt);
        Receipt holdUnknown(LeaseIdentity lease,String nativeReservation,String observationId,Ref previousReceipt);
        /** Independently prove the recorded lease-local allocation/retirement and admission ordinals in the actual protected backing. */
        void verifyReceipt(LeaseIdentity lease,Binding binding,Receipt receipt);
        /** Access the actual captured stable native memory view, not a Java reference-meter snapshot. */
        NativeCapture capture(LeaseIdentity lease,Ref actualSnapshot);
        /** Called only after the independent managed-plan verification has accepted the final release. */
        void acceptVerifiedSettlement(LeaseIdentity lease,Binding binding,Receipt settlement);
    }
    interface NativeCapture extends R8NativeSidecars.Authority {
        Ref snapshotRef();
        /** Establish protected readback identity, mapping/generation and coherent transaction boundary for this capture. */
        void verifyCaptured(LeaseIdentity lease,Ref controllerAdmission);
        byte[] read(BigInteger address,int bytes,BigInteger charge);
    }
    /** Backend supplies actual retained receipt; the verifier checks these typed fields against its protected bytes. */
    record Receipt(Ref evidence,Transition transition,String observationId,String nativeReservation,Ref priorReceipt,
                   Ref beforeSnapshot,Ref afterSnapshot,Map<CounterKey,Amount> counters,Map<Worker,Amount> frames,
                   Map<String,Long> fileEntries,long admittedSteps,Ref actualStepEvidence,boolean unusedProved){
        Receipt{
            Objects.requireNonNull(evidence);Objects.requireNonNull(transition);text(observationId);text(nativeReservation);
            Objects.requireNonNull(beforeSnapshot);Objects.requireNonNull(afterSnapshot);counters=Map.copyOf(counters);frames=Map.copyOf(frames);fileEntries=nonnegative(fileEntries);
            require(admittedSteps>=0,"Invalid protected lease step amount");Objects.requireNonNull(actualStepEvidence);
        }
    }
    private record Counter(BigInteger id,BigInteger charge,long limit,long used,long reserved,long unknown){}
    private record Depth(long limit,long used,long reserved,long unknown){}
    private record Table(String pointer,String kind,BigInteger address,BigInteger charge,Ref descriptor,Ref backing){}
    private record Snapshot(Ref ref,BigInteger address,RecordImage ledger,R8NativeSidecars.Gate gate,
                            Map<CounterKey,Counter> counters,Map<Worker,Depth> depths,BigInteger winner){
        long remaining(){return gate.remaining();}
    }

    private final Binding binding;
    private final NativeBacking backing;
    private final ProtectedReader reader;
    private final Limits limits;
    private final Map<String,Long> cumulativeBounds;
    private final Set<CounterKey> expectedCounterPopulation;
    private final AtomicBoolean attempted=new AtomicBoolean();
    private volatile TerminalProof terminalProof;

    R8ProtectedNativeManagedPlan(Binding binding,NativeBacking backing,ProtectedReader reader){
        this.binding=Objects.requireNonNull(binding);this.backing=Objects.requireNonNull(backing);this.reader=Objects.requireNonNull(reader);
        limits=Limits.fromCaps(binding.grant().profile()::cap);RunIdentity runtime=binding.runtime();
        require(binding.stepAllowance()<=limits.steps(),"Lease step allowance outside actual approved limit");
        require(binding.plan().identity().get("run_id") instanceof String&&binding.plan().authorization().sha256().equals(binding.grant().authorizationDigest()),"Actual native plan authorization or run identity differs");
        Set<CounterKey> population=new LinkedHashSet<>();for(Metric metric:Metric.values())if(metric!=Metric.PER_PATH_FILE_COUNT)population.add(new CounterKey(metric,runtime.ledgerId()));
        binding.nativeRootScopes().values().forEach(scope->population.add(new CounterKey(Metric.PER_PATH_FILE_COUNT,scope)));
        expectedCounterPopulation=Set.copyOf(population);
        require(population.containsAll(binding.demand().keySet()),"Protected counter demand contains an unadmitted native scope");
        Map<String,Long> bounds=new LinkedHashMap<>();binding.demand().forEach((key,amount)->{
            require(amount<=limits.counters().get(key.metric()),"Protected lease counter demand exceeds approved limit");
            if(key.metric().cumulative){if(key.metric()==Metric.PER_PATH_FILE_COUNT)bounds.merge(key.metric().field,amount,Math::max);else bounds.put(key.metric().field,amount);}
        });
        require(bounds.containsKey(Metric.PER_PATH_FILE_COUNT.field)==bounds.containsKey(Metric.TOTAL_FILE_COUNT.field),"Managed file accounting requires exact total and per-root admission");
        binding.frameDemand().forEach((worker,amount)->require(amount<=limits.framesPerThread(),"Protected frame demand exceeds per-thread limit"));
        cumulativeBounds=Map.copyOf(bounds);verifyAdmission();
    }
    @Override public ManagedMode mode(){return ManagedMode.PROTECTED_NATIVE;}
    @Override public Set<String> cumulativeFields(){return cumulativeBounds.keySet();}
    @Override public Map<String,Long> bounds(){return cumulativeBounds;}
    Binding actualGuardBinding(){return binding;}
    TerminalProof terminalProof(Lease actual){
        require(actual.plan.equals(binding.plan())&&actual.reservation.managed()==this,"Actual terminal proof lease differs");
        TerminalProof proof=terminalProof;require(proof!=null&&actual.id.equals(proof.leaseId()),"Actual protected native settlement proof unavailable");return proof;
    }

    boolean supportsWindowsStartup(){return binding.grant().host()==R8Product.Host.WINDOWS&&backing instanceof R8NativeManagedLedgerBacking actual&&actual.supportsWindowsStartup();}
    boolean supportsDarwinStartup(){return binding.grant().host()==R8Product.Host.MACOS&&backing instanceof R8NativeManagedLedgerBacking actual&&actual.supportsDarwinStartup();}
    boolean supportsLinuxStartup(){return binding.grant().host()==R8Product.Host.LINUX&&backing instanceof R8NativeManagedLedgerBacking actual&&actual.supportsLinuxStartup();}
    List<R8LinuxProtectedMapping.ManagerTransfer> beginLinuxManagerTransfer(Lease actual,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(supportsLinuxStartup()&&attempted.get()&&actual.plan.equals(binding.plan())&&actual.reservation.managed()==this&&actual.reservation.guardIdentity().equals(binding.guardIdentity()),"Actual Linux manager transfer managed plan or lease differs");
        return ((R8NativeManagedLedgerBacking)backing).beginLinuxManagerTransfer(leaseIdentity(actual),check);
    }
    R8GuardChannel.Ref prepareLinuxTarget(Lease actual,R8ProtectedActorAuthority authority,R8ExecutionGuard.Pending pending,R8SymbolJson.Checkpoint launchCheck)throws R8ExecutionGuard.GuardFailure{
        require(supportsLinuxStartup()&&attempted.get()&&actual.plan.equals(binding.plan())&&actual.reservation.managed()==this&&actual.reservation.guardIdentity().equals(binding.guardIdentity()),"Actual Linux startup managed plan or lease differs");return ((R8NativeManagedLedgerBacking)backing).prepareLinuxTarget(leaseIdentity(actual),authority,pending,launchCheck);
    }
    R8NativeManagedLedgerBacking.LinuxTerminal linuxTerminal(Lease actual,Map<String,Object> exit,Map<String,Long> counters,Map<String,Long> files)throws R8ExecutionGuard.GuardFailure{
        require(supportsLinuxStartup()&&attempted.get()&&actual.plan.equals(binding.plan())&&actual.reservation.managed()==this&&actual.reservation.guardIdentity().equals(binding.guardIdentity()),"Actual Linux managed terminal scope differs");return ((R8NativeManagedLedgerBacking)backing).linuxTerminal(leaseIdentity(actual),exit,counters,files);
    }
    R8NativeManagedLedgerBacking.WindowsTerminal windowsTerminal(Lease actual,Map<String,Object> outcome,Map<String,Long> counters,Map<String,Long> files)throws R8ExecutionGuard.GuardFailure{
        require(supportsWindowsStartup()&&attempted.get()&&actual.plan.equals(binding.plan())&&actual.reservation.managed()==this&&actual.reservation.guardIdentity().equals(binding.guardIdentity()),"Actual Windows managed terminal scope differs");return ((R8NativeManagedLedgerBacking)backing).windowsTerminal(leaseIdentity(actual),outcome,counters,files);
    }
    void captureLinuxBeforeExit(Lease actual,R8LinuxRuntimeTransactions.LiveExitReader reader)throws R8ExecutionGuard.GuardFailure{
        require(supportsLinuxStartup()&&attempted.get()&&actual.plan.equals(binding.plan())&&actual.reservation.managed()==this&&actual.reservation.guardIdentity().equals(binding.guardIdentity()),"Actual Linux live terminal receipt capture scope differs");((R8NativeManagedLedgerBacking)backing).captureLinuxBeforeExit(leaseIdentity(actual),reader);
    }
    int drainLinuxAtStop(Lease actual,R8LinuxRuntimeTransactions.LiveExitReader reader)throws R8ExecutionGuard.GuardFailure{
        require(supportsLinuxStartup()&&attempted.get()&&actual.plan.equals(binding.plan())&&actual.reservation.managed()==this&&actual.reservation.guardIdentity().equals(binding.guardIdentity()),"Actual Linux live receipt drain scope differs");return ((R8NativeManagedLedgerBacking)backing).drainLinuxAtStop(leaseIdentity(actual),reader);
    }
    R8GuardChannel.Ref prepareWindowsTarget(Lease actual,R8ProtectedActorAuthority authority,R8ExecutionGuard.Pending pending,R8SymbolJson.Checkpoint launchCheck)throws R8ExecutionGuard.GuardFailure{
        require(supportsWindowsStartup()&&attempted.get()&&actual.plan.equals(binding.plan())&&actual.reservation.managed()==this&&actual.reservation.guardIdentity().equals(binding.guardIdentity()),"Actual Windows startup managed plan or lease differs");
        var ready=((R8NativeManagedLedgerBacking)backing).prepareWindowsTarget(leaseIdentity(actual),authority,pending,launchCheck);
        return ready.actualNativeStartupEndpoint();
    }
    R8GuardChannel.Ref prepareDarwinTarget(Lease actual,R8ProtectedActorAuthority authority,R8ExecutionGuard.Pending pending,R8SymbolJson.Checkpoint launchCheck)throws R8ExecutionGuard.GuardFailure{
        require(supportsDarwinStartup()&&attempted.get()&&actual.plan.equals(binding.plan())&&actual.reservation.managed()==this&&actual.reservation.guardIdentity().equals(binding.guardIdentity()),"Actual Darwin startup managed plan or lease differs");return ((R8NativeManagedLedgerBacking)backing).prepareDarwinTarget(leaseIdentity(actual),authority,pending,launchCheck);
    }
    private LeaseIdentity leaseIdentity(Lease lease){return new LeaseIdentity(Json.text(lease.plan.identity().get("run_id")),lease.plan.sessionId(),lease.plan.operationId(),lease.plan.actorId(),lease.id,binding.guardIdentity(),lease.plan.ref(),lease.plan.binding(),lease.plan.authorization(),lease.plan.resourceProfile());}

    @Override public ManagedHold reserve(Lease lease,long deadline){
        Objects.requireNonNull(lease);require(System.nanoTime()-deadline<0&&Instant.now().isBefore(binding.grant().expiry()),"Protected native lease admission deadline expired");
        require(lease.plan.equals(binding.plan())&&lease.reservation.managed()==this&&lease.reservation.guardIdentity().equals(binding.guardIdentity()),"Protected managed plan does not belong to the actual effect lease");
        verifyAdmission();verifyFileAllowance(lease);require(attempted.compareAndSet(false,true),"Protected native reservation already attempted");
        LeaseIdentity identity=leaseIdentity(lease);
        // This is the only reservation effect. If its receipt is lost, the effect broker retains UNKNOWN and never retries.
        Receipt actual=Objects.requireNonNull(backing.reserve(identity,binding,lease.nativeBudgetPrior(),lease.reservation.files(),deadline));
        verifyReceipt(identity,actual,Transition.RESERVE,null,null,null);
        Snapshot before=snapshot(identity,actual.beforeSnapshot()),after=snapshot(identity,actual.afterSnapshot());
        verifyReservation(actual,before,after);verifyFiles(lease.reservation.files(),actual);return new Hold(identity,lease.reservation.files(),actual,after);
    }

    private final class Hold implements ManagedHold {
        private final LeaseIdentity lease;
        private final List<R8EffectBroker.FileAllowance> files;
        private Receipt previous;
        private Snapshot latest;
        private Map<CounterKey,Amount> effectiveCounters;
        private boolean rootAccountingApplied;
        private boolean uncertain,settlementAttempted,unknownAttempted,settled;
        private final Set<String> observations=new HashSet<>();
        Hold(LeaseIdentity lease,List<R8EffectBroker.FileAllowance> files,Receipt actual,Snapshot snapshot){this.lease=lease;this.files=List.copyOf(files);previous=actual;latest=snapshot;effectiveCounters=actual.counters();observations.add(actual.observationId());}

        /** Preserve the original RESERVE receipt lineage across independently observed pre-payload root accounting. */
        private void applyRootAccounting(){
            if(rootAccountingApplied||!(backing instanceof R8NativeManagedLedgerBacking actualBacking))return;
            R8NativeBootstrapHeap.RootAccountingResult root=actualBacking.observedRootAccounting(lease);if(root==null)return;
            require(previous.transition()==Transition.RESERVE&&root.bootstrapPrimaryThreadConsumed()==1,"Actual root accounting must follow its original reservation");
            Map<String,Object> proof=metadata(root.completion());
            String rootKind=switch(binding.grant().host()){case WINDOWS->"ACTUAL_NATIVE_WINDOWS_ROOT_LEDGER_ACCOUNTING_COMPLETE";case MACOS->"ACTUAL_NATIVE_DARWIN_ROOT_LEDGER_ACCOUNTING_COMPLETE";case LINUX->"ACTUAL_NATIVE_LINUX_ROOT_LEDGER_ACCOUNTING_COMPLETE";};
            require(rootKind.equals(proof.get("kind"))&&binding.plan().identity().equals(proof.get("identity"))&&lease.leaseId().equals(proof.get("lease_id"))
                    &&previous.evidence().wire().equals(proof.get("actual_reservation_receipt_ref"))&&root.before().snapshotRef().wire().equals(proof.get("before_snapshot_ref"))&&root.after().snapshotRef().wire().equals(proof.get("after_snapshot_ref"))
                    &&root.beforeFullSha256().equals(proof.get("before_full_backing_sha256"))&&root.afterFullSha256().equals(proof.get("actual_full_backing_sha256"))&&Boolean.TRUE.equals(proof.get("all_other_ledger_bytes_verified_preserved")),"Actual root accounting proof belongs to another reservation");
            Snapshot before=snapshot(lease,root.before().snapshotRef()),after=snapshot(lease,root.after().snapshotRef());
            require(before.address().equals(latest.address())&&before.ledger().equals(latest.ledger())&&before.gate().equals(latest.gate())&&before.counters().equals(latest.counters())&&before.depths().equals(latest.depths())&&before.winner().equals(latest.winner()),"Actual root accounting did not follow the last physically reserved ledger capture");
            require(before.address().equals(after.address())&&before.ledger().equals(after.ledger())&&before.gate().equals(after.gate())&&before.depths().equals(after.depths())&&before.winner().equals(after.winner())&&before.counters().keySet().equals(after.counters().keySet()),"Actual pre-payload root accounting changed protected ledger state outside counters");
            CounterKey process=runKey(Metric.PROCESS_TREE_LIMIT),child=runKey(Metric.CHILD_COUNT),thread=runKey(Metric.NATIVE_THREADS);
            require(root.leaseConsumed().keySet().equals(Set.of(process))||root.leaseConsumed().keySet().equals(Set.of(process,child)),"Actual root conversion lease population differs");
            Map<CounterKey,Amount> converted=new LinkedHashMap<>(effectiveCounters);Map<CounterKey,Long> completeDelta=new LinkedHashMap<>(root.leaseConsumed());completeDelta.put(thread,root.bootstrapPrimaryThreadConsumed());
            for(var entry:before.counters().entrySet()){
                Counter a=entry.getValue(),b=after.counters().get(entry.getKey());long delta=completeDelta.getOrDefault(entry.getKey(),0L);
                require(a.id().equals(b.id())&&a.charge().equals(b.charge())&&a.limit()==b.limit()&&delta>=0&&delta<=1&&a.reserved()>=delta&&b.used()==Math.addExact(a.used(),delta)&&b.reserved()==a.reserved()-delta&&a.unknown()==b.unknown(),"Actual observed root conversion differs from held native counter bytes");
            }
            root.leaseConsumed().forEach((key,amount)->{Amount old=converted.get(key);require(amount==1&&old!=null&&old.held()>=amount&&old.unknown()==0&&key.metric().cumulative,"Actual lease root accounting does not consume its existing held amount");converted.put(key,new Amount(old.held()-amount,Math.addExact(old.spent(),amount),old.live(),old.unknown()));});
            // The independently pre-admitted thread slot changes actual native gauge state without spending a second lease hold.
            effectiveCounters=Map.copyOf(converted);latest=after;rootAccountingApplied=true;
        }

        @Override public synchronized void observe(ManagedObservation observation,String observationId){
            require(!settled&&!uncertain&&!settlementAttempted&&observation.referenceDelta()==null&&observation.actualLedgerEvidence()!=null,"Actual protected native observation required");
            require(observations.add(observationId),"Duplicate protected managed observation");
            try{
                applyRootAccounting();
                Receipt actual=Objects.requireNonNull(backing.observation(lease,observation.actualLedgerEvidence(),observationId));
                require(actual.evidence().equals(observation.actualLedgerEvidence()),"Managed observation receipt is not the actual supplied occurrence");
                verifyReceipt(lease,actual,Transition.OBSERVE,previous,observationId,previous.nativeReservation());
                Snapshot before=snapshot(lease,actual.beforeSnapshot()),after=snapshot(lease,actual.afterSnapshot());
                verifyContinuation(latest,before);verifyObserved(actual,latest,before,after,previous,effectiveCounters);
                require(observation.cumulativeCounters().equals(cumulative(actual))&&observation.cumulativeFileEntries().equals(actual.fileEntries()),"Managed observation does not match protected native cumulative receipt");
                verifyFiles(files,actual);previous=actual;latest=after;effectiveCounters=actual.counters();
            }catch(RuntimeException failure){uncertain=true;throw failure;}
        }

        @Override public synchronized void finishKnownUnused(String settlementId){
            require(!settled&&!uncertain&&!settlementAttempted&&!unknownAttempted&&observations.add(settlementId),"Protected native settlement unavailable or already attempted");
            settlementAttempted=true;
            try{
                applyRootAccounting();
                Receipt terminal=Objects.requireNonNull(backing.settleKnownUnused(lease,previous.nativeReservation(),settlementId,previous.evidence()));
                verifyReceipt(lease,terminal,Transition.SETTLE,previous,settlementId,previous.nativeReservation());
                Snapshot before=snapshot(lease,terminal.beforeSnapshot()),after=snapshot(lease,terminal.afterSnapshot());
                verifyContinuation(latest,before);verifyRelease(terminal,before,after,previous,effectiveCounters);verifyFiles(files,terminal);
                backing.acceptVerifiedSettlement(lease,binding,terminal);
                boolean live=terminal.counters().values().stream().anyMatch(amount->amount.live()!=0)||terminal.frames().values().stream().anyMatch(amount->amount.live()!=0);
                previous=terminal;latest=after;effectiveCounters=terminal.counters();settled=true;
                terminalProof=new TerminalProof(lease.leaseId(),terminal.evidence(),terminal.afterSnapshot(),terminal.actualStepEvidence(),terminal.admittedSteps(),
                        after.remaining(),after.gate().closed(),after.gate().reason(),after.winner().toString(),live);
            }catch(RuntimeException failure){uncertain=true;throw failure;}
        }

        @Override public synchronized void holdUnknown(String observationId){
            if(settled||unknownAttempted)return;
            unknownAttempted=true;uncertain=true;
            applyRootAccounting();
            // Lost settlement is never redelivered. The native controller must preserve outstanding holds even if the last actual receipt is unavailable.
            Receipt possiblyUnknown=Objects.requireNonNull(backing.holdUnknown(lease,previous.nativeReservation(),observationId,previous.evidence()));
            verifyReceipt(lease,possiblyUnknown,Transition.UNKNOWN,previous,observationId,previous.nativeReservation());
            Snapshot before=snapshot(lease,possiblyUnknown.beforeSnapshot()),after=snapshot(lease,possiblyUnknown.afterSnapshot());
            verifyContinuation(latest,before);verifyUnknown(possiblyUnknown,before,after,previous,effectiveCounters);verifyFiles(files,possiblyUnknown);
            previous=possiblyUnknown;latest=after;effectiveCounters=possiblyUnknown.counters();
        }
    }

    private void verifyAdmission(){
        Map<String,Object> actual=metadata(binding.actualControllerAdmission());
        require("AIC.ProtectedNativeManagedAdmission/1".equals(actual.get("schema"))&&"ADMITTED".equals(actual.get("state"))
                &&binding.plan().identity().get("run_id").equals(actual.get("run_id"))&&binding.plan().operationId().equals(actual.get("operation_id"))
                &&binding.plan().actorId().equals(actual.get("actor_id"))&&binding.guardIdentity().equals(actual.get("guard_identity"))
                &&binding.plan().ref().wire().equals(actual.get("action_plan_ref"))&&binding.plan().binding().wire().equals(actual.get("binding_ref"))
                &&binding.plan().authorization().wire().equals(actual.get("authorization_ref"))&&binding.plan().resourceProfile().wire().equals(actual.get("resource_profile_ref"))
                &&runtimeWire(binding.runtime()).equals(actual.get("runtime_identity"))&&limitsWire().equals(actual.get("actual_limits"))
                &&demandWire(binding.demand()).equals(actual.get("counter_demand"))&&frameDemandWire(binding.frameDemand()).equals(actual.get("frame_demand"))
                &&decimalMap(binding.nativeRootScopes()).equals(actual.get("native_root_scopes"))&&Long.toString(binding.stepAllowance()).equals(actual.get("step_allowance")),"Actual protected native pre-admission differs from lease scope or resource limits");
        require(Boolean.TRUE.equals(actual.get("native_backing_protected"))&&Boolean.TRUE.equals(actual.get("lease_local_receipts_protected")),"Actual protected native backing/lease-local enforcement unavailable");
        // The backing's actual controller/host mapping proof is separately retained and protected.
        metadata(Ref.read(actual.get("actual_native_backing_ref")));metadata(Ref.read(actual.get("actual_containment_ref")));
    }
    private void verifyFileAllowance(Lease lease){
        if(!cumulativeBounds.containsKey(Metric.TOTAL_FILE_COUNT.field))return;
        Map<Long,Long> required=new LinkedHashMap<>();long total=0;
        for(var file:lease.reservation.files()){
            total=Math.addExact(total,file.maximumEntries());for(String root:file.coveringRoots()){
                Long scope=binding.nativeRootScopes().get(root);require(scope!=null,"Actual file allowance lacks exact native root counter identity");required.merge(scope,file.maximumEntries(),Math::addExact);
            }
        }
        require(total==binding.demand().getOrDefault(runKey(Metric.TOTAL_FILE_COUNT),-1L),"Actual total file allowance differs from native reservation");
        Map<Long,Long> demand=new LinkedHashMap<>();binding.demand().forEach((key,value)->{if(key.metric()==Metric.PER_PATH_FILE_COUNT)demand.put(key.scopeIdentity(),value);});
        require(required.equals(demand),"Actual per-root file allowances differ from native reservation");
    }
    private void verifyFiles(List<R8EffectBroker.FileAllowance> files,Receipt receipt){
        if(!cumulativeBounds.containsKey(Metric.TOTAL_FILE_COUNT.field)){require(receipt.fileEntries().isEmpty(),"Unexpected native-managed file counts");return;}
        Set<String> slots=new HashSet<>();Map<Long,Long> expected=new LinkedHashMap<>();long total=0;
        for(var file:files){slots.add(file.slotId());long actual=receipt.fileEntries().getOrDefault(file.slotId(),0L);require(actual<=file.maximumEntries(),"Actual rooted file consumption exceeds admission");total=Math.addExact(total,actual);
            for(String root:file.coveringRoots())expected.merge(binding.nativeRootScopes().get(root),actual,Math::addExact);
        }
        require(slots.equals(receipt.fileEntries().keySet())&&receipt.counters().get(runKey(Metric.TOTAL_FILE_COUNT)).spent()==total,"Actual total native file consumption differs from observed slots");
        for(var root:expected.entrySet())require(receipt.counters().get(new CounterKey(Metric.PER_PATH_FILE_COUNT,root.getKey())).spent()==root.getValue(),"Actual per-root native file consumption differs from observed slots");
    }

    private void verifyReceipt(LeaseIdentity identity,Receipt actual,Transition kind,Receipt previous,String observation,String token){
        require(actual.transition()==kind&&(observation==null||observation.equals(actual.observationId()))&&(token==null||token.equals(actual.nativeReservation()))
                &&Objects.equals(actual.priorReceipt(),previous==null?null:previous.evidence()),"Actual protected native receipt lineage differs");
        require(actual.counters().keySet().equals(binding.demand().keySet())&&actual.frames().keySet().equals(binding.frameDemand().keySet())&&actual.admittedSteps()<=binding.stepAllowance(),"Actual protected lease receipt population exceeds admission");
        actual.counters().forEach((key,value)->{require(value.total()<=binding.demand().get(key)&&(!key.metric().cumulative||value.live()==0)&&(key.metric().cumulative||value.spent()==0),"Actual protected lease counter composition differs");});
        actual.frames().forEach((worker,value)->require(value.spent()==0&&value.total()<=binding.frameDemand().get(worker),"Actual lease frame composition differs"));
        Map<String,Object> expected=Json.obj("schema","AIC.ProtectedNativeManagedReceipt/1","lease",identity.wire(),"actual_controller_admission_ref",binding.actualControllerAdmission().wire(),
                "runtime_identity",runtimeWire(binding.runtime()),"transition",kind.name(),"observation_id",actual.observationId(),"native_reservation",actual.nativeReservation(),
                "prior_receipt_ref",wire(actual.priorReceipt()),"before_snapshot_ref",actual.beforeSnapshot().wire(),"after_snapshot_ref",actual.afterSnapshot().wire(),
                "lease_counters",amountWire(actual.counters()),"lease_frames",frameAmountWire(actual.frames()),"file_entries",decimalMap(actual.fileEntries()),
                "admitted_steps",Long.toString(actual.admittedSteps()),"actual_step_evidence_ref",actual.actualStepEvidence().wire(),"unused_proved",actual.unusedProved());
        require(expected.equals(metadata(actual.evidence())),"Actual controller-produced native receipt differs from claimed transition");
        Map<String,Object> steps=metadata(actual.actualStepEvidence());
        require("AIC.ProtectedNativeStepReceipt/1".equals(steps.get("schema"))&&identity.wire().equals(steps.get("lease"))&&runtimeWire(binding.runtime()).equals(steps.get("runtime_identity"))
                &&actual.observationId().equals(steps.get("observation_id"))&&actual.nativeReservation().equals(steps.get("native_reservation"))&&kind.name().equals(steps.get("transition"))
                &&actual.beforeSnapshot().wire().equals(steps.get("before_snapshot_ref"))&&actual.afterSnapshot().wire().equals(steps.get("after_snapshot_ref"))
                &&Long.toString(actual.admittedSteps()).equals(steps.get("admitted_steps")),"Actual semantic step receipt differs from protected native lease transition");
        // A receipt is not a proof of its own native origin. The installed controller validates the actual native lease row, serialized mutation and step history.
        backing.verifyReceipt(identity,binding,actual);
    }

    private Snapshot snapshot(LeaseIdentity lease,Ref ref){
        Map<String,Object> proof=metadata(ref);require("AIC.ProtectedNativeManagedSnapshot/1".equals(proof.get("schema"))&&lease.wire().equals(proof.get("lease"))
                &&runtimeWire(binding.runtime()).equals(proof.get("runtime_identity"))&&binding.actualControllerAdmission().wire().equals(proof.get("actual_controller_admission_ref")),"Actual native snapshot belongs to another lease or runtime");
        BigInteger address=word(proof.get("ledger_address"));Ref rootBytes=Ref.read(proof.get("ledger_bytes_ref"));BigInteger rootCharge=word(proof.get("ledger_charge"));
        NativeCapture nativeView=Objects.requireNonNull(backing.capture(lease,ref));require(ref.equals(nativeView.snapshotRef()),"Actual native capture identity differs");nativeView.verifyCaptured(lease,binding.actualControllerAdmission());
        byte[] root=readNative(nativeView,address,R8ManagedMeter.LEDGER_HEADER_BYTES,rootCharge,rootBytes);RecordImage ledger=R8NativeSidecars.decode("LedgerDirectoryPrefix",root,0);
        require(runtimeMatches(ledger)&&rootCharge.equals(ledger.word("charge_id")),"Actual protected ledger identity/charge differs");
        Map<String,Table> tables=new LinkedHashMap<>();for(Object raw:Json.array(proof.get("tables"))){Map<String,Object> row=Json.object(raw);Table table=new Table(Json.text(row.get("pointer_field")),Json.text(row.get("record_kind")),word(row.get("descriptor_address")),word(row.get("descriptor_charge")),Ref.read(row.get("descriptor_ref")),Ref.read(row.get("backing_ref")));require(tables.putIfAbsent(table.pointer(),table)==null,"Duplicate actual native ledger table capture");}
        require(tables.keySet().equals(Set.of("counter_table","depth_table","denial_cells")),"Actual protected ledger table population differs");
        Map<String,RecordImage> descriptors=new LinkedHashMap<>();
        R8NativeSidecars.Authority authority=new R8NativeSidecars.Authority(){
            @Override public void identity(RecordImage i,R8NativeSidecars.Field f,BigInteger id){nativeView.identity(i,f,id);}
            @Override public void reference(RecordImage i,R8NativeSidecars.Field f,String d,BigInteger id){nativeView.reference(i,f,d,id);}
            @Override public void pointer(RecordImage i,R8NativeSidecars.Field f,BigInteger p){nativeView.pointer(i,f,p);}
            @Override public void protectedExtent(BigInteger p,BigInteger n,int alignment,BigInteger c){nativeView.protectedExtent(p,n,alignment,c);}
            @Override public void processIdentity(BigInteger r,BigInteger g,BigInteger s){nativeView.processIdentity(r,g,s);}
            @Override public void commonLedger(BigInteger r,BigInteger l,BigInteger g,BigInteger a){nativeView.commonLedger(r,l,g,a);}
            @Override public R8NativeSidecars.ObservedRecord ledgerDescriptor(RecordImage i,BigInteger at,String field){
                Table table=tables.get(field);require(table!=null&&table.address().equals(at),"Actual native ledger descriptor address differs");
                byte[] bytes=readNative(nativeView,at,80,table.charge(),table.descriptor());R8NativeSidecars.ObservedRecord actual=nativeView.ledgerDescriptor(i,at,field);
                require(actual!=null&&actual.charge().equals(table.charge())&&Arrays.equals(actual.bytes(),bytes),"Actual protected descriptor readbacks differ");
                descriptors.put(field,R8NativeSidecars.decode("TableDescriptor",bytes,0));return actual;
            }
        };
        R8NativeSidecars.Gate gate=R8NativeSidecars.verifyLedger(ledger,address,limits,authority);
        Map<CounterKey,Counter> counters=decodeCounters(tables.get("counter_table"),descriptors.get("counter_table"),nativeView,authority);
        Map<Worker,Depth> depths=decodeDepths(tables.get("depth_table"),descriptors.get("depth_table"),nativeView,authority);
        BigInteger winner=decodeDenials(ledger,gate,tables.get("denial_cells"),descriptors.get("denial_cells"),nativeView,authority);
        require(counters.keySet().equals(expectedCounterPopulation),"Actual native counter population differs from protected run/profile");
        return new Snapshot(ref,address,ledger,gate,Map.copyOf(counters),Map.copyOf(depths),winner);
    }
    private Map<CounterKey,Counter> decodeCounters(Table table,RecordImage descriptor,NativeCapture view,R8NativeSidecars.Authority authority){
        byte[] bytes=tableBytes(table,descriptor,"BudgetCounterRecord",view);int used=usedCount(descriptor,table.kind());Map<CounterKey,Counter> result=new LinkedHashMap<>();Set<BigInteger> ids=new HashSet<>();
        for(int i=0;i<used;i++){
            RecordImage row=R8NativeSidecars.decode(table.kind(),bytes,Math.multiplyExact(i,R8ManagedMeter.COUNTER_RECORD_BYTES));R8NativeSidecars.verifyBudgetCounter(row,authority);
            long code=value(row,"metric_code");Metric metric=Arrays.stream(Metric.values()).filter(m->m.code==code).findFirst().orElseThrow(()->invalid("Actual protected counter metric unknown"));
            CounterKey key=new CounterKey(metric,value(row,"scope_identity"));require(value(row,"limit")==limits.counters().get(metric)&&ids.add(row.word("counter_id")),"Actual protected counter exact limit or identity differs");
            require(result.putIfAbsent(key,new Counter(row.word("counter_id"),row.word("charge_id"),value(row,"limit"),value(row,"used"),value(row,"reserved"),value(row,"unknown_hold")))==null,"Duplicate native metric and scope row");
        }
        return result;
    }
    private Map<Worker,Depth> decodeDepths(Table table,RecordImage descriptor,NativeCapture view,R8NativeSidecars.Authority authority){
        byte[] bytes=tableBytes(table,descriptor,"FrameDepthRecord",view);int used=usedCount(descriptor,table.kind());Map<Worker,Depth> result=new LinkedHashMap<>();
        for(int i=0;i<used;i++){
            RecordImage row=R8NativeSidecars.decode(table.kind(),bytes,Math.multiplyExact(i,R8ManagedMeter.FRAME_DEPTH_RECORD_BYTES));R8NativeSidecars.verify(row,authority);
            Worker worker=new Worker(value(row,"worker_id"),value(row,"worker_generation"));require(value(row,"limit")==limits.framesPerThread()&&result.putIfAbsent(worker,new Depth(value(row,"limit"),value(row,"current_depth"),value(row,"reserved_depth"),value(row,"unknown_hold")))==null,"Protected native worker depth exact bound or identity differs");
        }
        return result;
    }
    private BigInteger decodeDenials(RecordImage ledger,R8NativeSidecars.Gate gate,Table table,RecordImage descriptor,NativeCapture view,R8NativeSidecars.Authority authority){
        byte[] bytes=tableBytes(table,descriptor,"DenialCellRecord",view);if(!gate.closed())return BigInteger.ZERO;
        int offset=Math.multiplyExact(gate.denialSlot()-1,R8ManagedMeter.DENIAL_CELL_RECORD_BYTES);RecordImage row=R8NativeSidecars.decode(table.kind(),bytes,offset);R8NativeSidecars.verify(row,authority);
        require(row.word("owner_actor").signum()>0&&row.word("actor_generation").signum()>0&&value(row,"gate_reason")==gate.reason()
                &&row.word("observed_gate_word").equals(ledger.word("step_gate"))&&"KNOWN".equals(R8NativeSidecars.enumValue("ENUM_EVENT_OBSERVATION",row.word("evidence_state"))),"Actual selected protected step denial winner unresolved");
        if(gate.reason()==R8ManagedMeter.GateReason.STEP_LIMIT.code)require(row.word("semantic_site").signum()>0&&value(row,"event_sequence")>0,"Actual step-limit winner lacks a semantic occurrence identity");
        return row.word("slot_id");
    }
    private byte[] tableBytes(Table table,RecordImage descriptor,String kind,NativeCapture view){
        require(table!=null&&descriptor!=null&&table.kind().equals(kind),"Actual native table geometry differs");
        long bytes=value(descriptor,"backing_extent");require(bytes<=binding.grant().profile().cap("artifact_bytes")&&bytes<=Integer.MAX_VALUE-8L,"Actual native table extent exceeds protected readback bound");
        if(bytes==0)return readBytes(table.backing(),0);
        return readNative(view,descriptor.word("base"),(int)bytes,descriptor.word("charge_id"),table.backing());
    }
    private byte[] readNative(NativeCapture nativeView,BigInteger address,int size,BigInteger charge,Ref retained){
        require(address.signum()>0&&charge.signum()>0&&size>0,"Actual native protected readback identity unavailable");nativeView.protectedExtent(address,BigInteger.valueOf(size),8,charge);
        byte[] raw=readBytes(retained,size),actual=Objects.requireNonNull(nativeView.read(address,size,charge));require(Arrays.equals(raw,actual),"Actual native mapped bytes differ from retained protected capture");return actual;
    }

    private void verifyReservation(Receipt actual,Snapshot before,Snapshot after){
        require(!actual.unusedProved()&&actual.admittedSteps()==0&&actual.fileEntries().values().stream().allMatch(v->v==0)&&!before.gate().closed()&&!after.gate().closed()&&after.remaining()>=binding.stepAllowance(),"Actual protected reservation step/unused state differs");
        for(var row:binding.demand().entrySet())require(actual.counters().get(row.getKey()).equals(new Amount(row.getValue(),0,0,0)),"Actual native counter reservation does not hold exact demand");
        for(var row:binding.frameDemand().entrySet())require(actual.frames().get(row.getKey()).equals(new Amount(row.getValue(),0,0,0)),"Actual native frame reservation does not hold exact demand");
        verifyAtomicDelta(before,after,Map.of(),actual.counters(),Map.of(),actual.frames());
    }
    private void verifyObserved(Receipt actual,Snapshot lastObserved,Snapshot before,Snapshot after,Receipt prior,Map<CounterKey,Amount> effectiveCounters){
        require(!actual.unusedProved()&&actual.admittedSteps()>=prior.admittedSteps()&&actual.admittedSteps()-prior.admittedSteps()<=lastObserved.remaining()-after.remaining(),"Actual protected step admission does not fit observed shared gate decrement");
        actual.fileEntries().forEach((slot,n)->require(n>=prior.fileEntries().getOrDefault(slot,0L),"Regressed native file observation"));
        verifyLeaseEvolution(prior,actual,effectiveCounters,false);verifyAtomicDelta(before,after,effectiveCounters,actual.counters(),prior.frames(),actual.frames());
    }
    private void verifyRelease(Receipt terminal,Snapshot before,Snapshot after,Receipt prior,Map<CounterKey,Amount> effectiveCounters){
        require(terminal.unusedProved()&&terminal.admittedSteps()==prior.admittedSteps()&&terminal.fileEntries().equals(prior.fileEntries()),"Actual native unused proof differs from prior observation");
        terminal.counters().forEach((key,n)->{Amount old=effectiveCounters.get(key);require(n.held()==0&&n.unknown()==0&&old.unknown()==0&&n.spent()==old.spent()&&n.live()==old.live(),"Native reservation settlement released consumed or uncertain capacity");});
        terminal.frames().forEach((key,n)->{Amount old=prior.frames().get(key);require(n.held()==0&&n.unknown()==0&&old.unknown()==0&&n.live()==old.live(),"Native frame settlement released live or uncertain capacity");});
        verifyAtomicDelta(before,after,effectiveCounters,terminal.counters(),prior.frames(),terminal.frames());
    }
    private void verifyUnknown(Receipt actual,Snapshot before,Snapshot after,Receipt prior,Map<CounterKey,Amount> effectiveCounters){
        require(!actual.unusedProved()&&actual.admittedSteps()>=prior.admittedSteps(),"Actual unknown native settlement claims unused authority");
        verifyLeaseEvolution(prior,actual,effectiveCounters,true);
        actual.counters().forEach((key,n)->require(n.held()==0&&n.total()>=effectiveCounters.get(key).total(),"Unknown native settlement lost outstanding capacity"));
        actual.frames().forEach((key,n)->require(n.held()==0&&n.total()>=prior.frames().get(key).total(),"Unknown native frame settlement lost outstanding capacity"));
        verifyAtomicDelta(before,after,effectiveCounters,actual.counters(),prior.frames(),actual.frames());
    }
    private static void verifyLeaseEvolution(Receipt prior,Receipt next,Map<CounterKey,Amount> effectiveCounters,boolean unknown){
        next.counters().forEach((key,n)->{Amount old=effectiveCounters.get(key);require(n.spent()>=old.spent()&&n.unknown()>=old.unknown()&&(!unknown?n.unknown()==old.unknown():true)&&(!key.metric().cumulative||n.total()==old.total()),"Actual native counter receipt regression or premature cumulative credit");});
        next.frames().forEach((key,n)->require(n.unknown()>=prior.frames().get(key).unknown(),"Actual native frame unknown hold regressed"));
    }

    /** Exact serialized native effect transaction deltas, including untouched global rows. */
    private void verifyAtomicDelta(Snapshot before,Snapshot after,Map<CounterKey,Amount> oldCounters,Map<CounterKey,Amount> newCounters,
                                   Map<Worker,Amount> oldFrames,Map<Worker,Amount> newFrames){
        verifyContinuation(before,after);
        for(var entry:before.counters().entrySet()){
            Counter a=entry.getValue(),b=after.counters().get(entry.getKey());Amount old=oldCounters.getOrDefault(entry.getKey(),zero()),next=newCounters.getOrDefault(entry.getKey(),zero());
            require(a.id().equals(b.id())&&a.charge().equals(b.charge())&&a.limit()==b.limit()&&difference(b.used(),a.used())==difference(sum(next.spent(),next.live()),sum(old.spent(),old.live()))
                    &&difference(b.reserved(),a.reserved())==difference(next.held(),old.held())&&difference(b.unknown(),a.unknown())==difference(next.unknown(),old.unknown()),"Actual native protected counter mutation differs from lease receipt");
        }
        Set<Worker> workers=new HashSet<>(before.depths().keySet());workers.addAll(after.depths().keySet());for(Worker worker:workers){
            Depth a=before.depths().getOrDefault(worker,new Depth(limits.framesPerThread(),0,0,0)),b=after.depths().getOrDefault(worker,new Depth(limits.framesPerThread(),0,0,0));
            Amount old=oldFrames.getOrDefault(worker,zero()),next=newFrames.getOrDefault(worker,zero());
            require(difference(b.used(),a.used())==difference(next.live(),old.live())&&difference(b.reserved(),a.reserved())==difference(next.held(),old.held())&&difference(b.unknown(),a.unknown())==difference(next.unknown(),old.unknown()),"Actual native frame-depth mutation differs from lease receipt");
        }
    }
    private static void verifyContinuation(Snapshot prior,Snapshot next){
        require(prior.ledger().word("charge_id").equals(next.ledger().word("charge_id"))&&prior.counters().keySet().equals(next.counters().keySet())
                &&next.ledger().word("next_identity").compareTo(prior.ledger().word("next_identity"))>=0
                &&next.remaining()<=prior.remaining()&&(!prior.gate().closed()||next.ledger().word("step_gate").equals(prior.ledger().word("step_gate"))&&next.winner().equals(prior.winner()))
                &&(next.gate().closed()?next.winner().signum()>0:next.winner().signum()==0),"Actual native shared ledger identity or step gate regressed");
        for(var counter:prior.counters().entrySet())if(counter.getKey().metric().cumulative)require(next.counters().get(counter.getKey()).used()>=counter.getValue().used(),"Actual cumulative native run counter regressed");
    }
    private Map<String,Long> cumulative(Receipt actual){Map<String,Long> counts=new LinkedHashMap<>();actual.counters().forEach((key,value)->{if(key.metric().cumulative){if(key.metric()==Metric.PER_PATH_FILE_COUNT)counts.merge(key.metric().field,value.spent(),Math::max);else counts.put(key.metric().field,value.spent());}});return Map.copyOf(counts);}
    private boolean runtimeMatches(RecordImage ledger){RunIdentity id=binding.runtime();return value(ledger,"runtime_instance")==id.runtimeInstance()&&value(ledger,"run_ledger_identity")==id.ledgerId()&&value(ledger,"ledger_generation")==id.generation()&&value(ledger,"authority_id")==id.authorityId();}
    private CounterKey runKey(Metric metric){return new CounterKey(metric,binding.runtime().ledgerId());}
    private Map<String,Object> limitsWire(){Map<String,Object> counters=new LinkedHashMap<>();for(Metric m:Metric.values())counters.put(m.field,Long.toString(limits.counters().get(m)));return Json.obj("native_steps",Long.toString(limits.steps()),"native_stack_depth",Long.toString(limits.framesPerThread()),"counters",counters);}
    private static Map<String,Object> runtimeWire(RunIdentity id){return Json.obj("runtime_instance",Long.toString(id.runtimeInstance()),"run_ledger_identity",Long.toString(id.ledgerId()),"ledger_generation",Long.toString(id.generation()),"authority_id",Long.toString(id.authorityId()));}
    private static String key(CounterKey k){return k.metric().field+"/"+k.scopeIdentity();}
    private static String key(Worker k){return k.id()+"/"+k.generation();}
    private static Map<String,Object> demandWire(Map<CounterKey,Long> source){Map<String,Object> wire=new LinkedHashMap<>();source.forEach((k,v)->wire.put(key(k),Long.toString(v)));return wire;}
    private static Map<String,Object> frameDemandWire(Map<Worker,Long> source){Map<String,Object> wire=new LinkedHashMap<>();source.forEach((k,v)->wire.put(key(k),Long.toString(v)));return wire;}
    private static Map<String,Object> amount(Amount n){return Json.obj("held",Long.toString(n.held()),"spent",Long.toString(n.spent()),"live",Long.toString(n.live()),"unknown",Long.toString(n.unknown()));}
    private static Map<String,Object> amountWire(Map<CounterKey,Amount> source){Map<String,Object> result=new LinkedHashMap<>();source.forEach((k,v)->result.put(key(k),amount(v)));return result;}
    private static Map<String,Object> frameAmountWire(Map<Worker,Amount> source){Map<String,Object> result=new LinkedHashMap<>();source.forEach((k,v)->result.put(key(k),amount(v)));return result;}
    private static Map<String,Object> decimalMap(Map<String,Long> source){Map<String,Object> result=new LinkedHashMap<>();source.forEach((k,v)->result.put(k,Long.toString(v)));return result;}
    private static Object wire(Ref ref){return ref==null?null:ref.wire();}
    private static Amount zero(){return new Amount(0,0,0,0);}
    private static long sum(long a,long b){return Math.addExact(a,b);}
    private static long difference(long a,long b){return Math.subtractExact(a,b);}
    private static long value(RecordImage row,String key){return row.word(key).longValueExact();}
    private static int usedCount(RecordImage row,String kind){int used=row.word("used_count").intValueExact();require(used>=0&&used<=row.word("capacity_count").longValueExact()&&row.word("record_stride").intValueExact()==R8NativeSidecars.stride(kind),"Actual native table used extent differs");return used;}
    private static BigInteger word(Object value){String s=Json.text(value);require(s.length()<=20&&s.matches("0|[1-9][0-9]*"),"Actual protected native word invalid");BigInteger n=new BigInteger(s);require(n.bitLength()<=64,"Actual protected native word exceeds u64");return n;}
    private byte[] readBytes(Ref ref,int expected){require(ref.sizeBytes()==expected,"Actual protected native retained extent differs");byte[] bytes=Objects.requireNonNull(reader.read(ref));require(bytes.length==expected&&Archive.sha256(bytes).equals(ref.sha256()),"Actual protected native retained bytes differ");return bytes;}
    private Map<String,Object> metadata(Ref ref){require(ref!=null&&"application/json".equals(ref.mediaType())&&ref.sizeBytes()<=binding.grant().profile().cap("per_file_bytes"),"Actual protected controller metadata extent differs");return Json.object(Json.parse(readBytes(ref,Math.toIntExact(ref.sizeBytes()))));}
    private static <K> Map<K,Long> nonnegative(Map<K,Long> source){Map<K,Long> values=Map.copyOf(source);values.forEach((key,value)->require(value>=0,"Negative protected resource allowance"));return values;}
    private static Map<String,Long> positiveScopes(Map<String,Long> values){Map<String,Long> result=Map.copyOf(values);Set<Long> seen=new HashSet<>();result.forEach((name,id)->{text(name);require(id>0&&seen.add(id),"Duplicate or invalid actual native root scope");});return result;}
    private static void text(String value){require(value!=null&&!value.isBlank()&&value.length()<=4096,"Actual protected native identity unavailable");}
    private static void require(boolean ok,String detail){if(!ok)throw invalid(detail);}
    private static AicException invalid(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
