package aic;

import aic.R8ManagedMeter.CounterKey;
import aic.R8ManagedMeter.Metric;
import aic.R8ManagedMeter.RunIdentity;
import aic.R8GuardChannel.Ref;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ProtectedNativeManagedPlan.LeaseIdentity;
import aic.R8ProtectedNativeManagedPlan.Worker;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;
import java.util.function.Supplier;

/** Product managed admission bridge from the independently admitted native runtime to the real ledger backend. */
final class R8NativeManagedAuthority implements R8NativeProcessAuthority.ManagedAuthority {
    /** Run-wide budget, worker and ledger admission shared by the installed host producers. */
    static final class RunAdmission {
        record Context(RunAdmission owner,R8EffectBroker.Plan plan,R8HostProviders.Launch launch,
                       R8GuardSupervisor guard,R8GuardChannel.Scope scope,R8ActorLedger.Snapshot actors,long stepAllowance,long deadline){}
        record Selected(Binding binding,Worker worker,Map<String,Long> commonBounds){Selected{commonBounds=Map.copyOf(commonBounds);}}
        private final R8Policy.Grant grant;
        private final R8HostProviders.Bound host;
        private final R8ProtectedActorAuthority actors;
        private final Supplier<R8GuardSupervisor> supervisor;
        private final Set<String> operations=new HashSet<>();
        private long nextIdentity=1,remainingSteps;
        private boolean stepGateClosed;
        private String outstanding;
        private Ref priorStepSettlement;

        RunAdmission(R8Policy.Grant grant,R8HostProviders.Bound host,R8ProtectedActorAuthority actors,Supplier<R8GuardSupervisor> supervisor){
            require(grant==host.grant,"Actual native managed admission host grant differs");
            this.grant=grant;this.host=host;this.actors=Objects.requireNonNull(actors);this.supervisor=Objects.requireNonNull(supervisor);
            remainingSteps=grant.profile().cap("native_steps");
        }
        synchronized Context context(R8EffectBroker.Plan plan,R8HostProviders.Launch launch,R8Policy.Grant actual,long deadline){
            require(actual==grant&&System.nanoTime()-deadline<0&&Instant.now().isBefore(grant.expiry())&&Set.of(R8EffectBroker.Operation.EXECUTE,R8EffectBroker.Operation.VERIFY).contains(plan.operation())&&launch.kind()==R8HostProviders.LaunchKind.NATIVE_ARTIFACT&&launch.domain()==R8ExecutionGuard.Domain.NATIVE&&plan.operationId().equals(launch.operationId()),"Actual native selection scope differs");
            require(outstanding==null&&!operations.contains(plan.operationId()),"Previous native lease settlement or its physical custody remains unresolved, or operation already selected");
            if(stepGateClosed||remainingSteps==0)throw new AicException("E_RESOURCE_LIMIT","Actual run-wide native step admission gate closed");
            R8GuardSupervisor guard=Objects.requireNonNull(supervisor.get());var scope=guard.nativeAdmissionScope();
            require(scope.identity().equals(plan.identity())&&scope.authorization().equals(plan.authorization())&&scope.resourceProfile().equals(plan.resourceProfile())&&scope.workerBinding().equals(plan.binding()),"Actual native selection is outside live guard scope");
            host.spec(R8Policy.Action.valueOf(plan.operation().name()),R8Product.Stage.EXECUTE,launch);
            var snapshot=actors.ledger().snapshot();require(snapshot.runId().equals(launch.runId())&&!snapshot.unresolved()&&!snapshot.admissionsClosed()&&!snapshot.knownLimitViolation()&&!snapshot.nativeDelegated()&&snapshot.reservations().isEmpty(),"Actual prior protected actor accounting unavailable");
            require(snapshot.processLimit()-snapshot.processSpent()>=1&&snapshot.childLimit()-snapshot.childSpent()>=1&&launch.processLimit()>=1,"Actual root process/child capacity exhausted");
            return new Context(this,plan,launch,guard,scope,snapshot,remainingSteps,deadline);
        }

        synchronized Selected admit(Context actual,R8EffectBroker.Plan plan,R8HostProviders.Launch launch,Map<String,Long> bounds,List<R8EffectBroker.FileAllowance> files,Ref installation,Ref containment){
            require(actual.owner()==this&&actual.plan().equals(plan)&&actual.launch().equals(launch)&&System.nanoTime()-actual.deadline()<0&&Instant.now().isBefore(grant.expiry())&&outstanding==null&&!stepGateClosed&&actual.stepAllowance()==remainingSteps&&remainingSteps>0&&!operations.contains(plan.operationId()),"Actual native admission was changed before selection");
            var guard=actual.guard();require(guard==supervisor.get()&&actual.scope().equals(guard.nativeAdmissionScope())&&actual.actors().equals(actors.ledger().snapshot()),"Actual guard or prior participant population changed before selection");
            guard.verifyControllerNativeProof(installation);guard.verifyControllerNativeProof(containment);
            var snapshot=actual.actors();
            RunIdentity runtime=new RunIdentity(identity(),identity(),identity(),identity());Worker worker=new Worker(identity(),identity());
            Map<String,Long> rootScopes=new TreeMap<>();for(var file:files)for(String root:file.coveringRoots())rootScopes.computeIfAbsent(root,key->identity());
            Map<CounterKey,Long> demand=new LinkedHashMap<>();for(Metric metric:Metric.values())if(metric.cumulative&&!metric.actorMetric()&&metric!=Metric.PER_PATH_FILE_COUNT&&metric!=Metric.TOTAL_FILE_COUNT&&bounds.containsKey(metric.field))demand.put(new CounterKey(metric,runtime.ledgerId()),bounds.get(metric.field));
            demand.put(new CounterKey(Metric.PROCESS_TREE_LIMIT,runtime.ledgerId()),(long)(snapshot.processLimit()-snapshot.processSpent()-snapshot.processHeld()));
            demand.put(new CounterKey(Metric.CHILD_COUNT,runtime.ledgerId()),(long)(snapshot.childLimit()-snapshot.childSpent()-snapshot.childHeld()));
            // Heap and primary native thread are accounted by the independently protected bootstrap.
            demand.put(new CounterKey(Metric.NATIVE_HEAP,runtime.ledgerId()),0L);demand.put(new CounterKey(Metric.NATIVE_THREADS,runtime.ledgerId()),0L);
            if(!files.isEmpty()){long total=0;for(var file:files){total=Math.addExact(total,file.maximumEntries());for(String root:file.coveringRoots())demand.merge(new CounterKey(Metric.PER_PATH_FILE_COUNT,rootScopes.get(root)),file.maximumEntries(),Math::addExact);}demand.put(new CounterKey(Metric.TOTAL_FILE_COUNT,runtime.ledgerId()),total);}
            Map<Worker,Long> frames=Map.of(worker,0L);var limits=R8ManagedMeter.Limits.fromCaps(grant.profile()::cap);
            require(demand.entrySet().stream().allMatch(e->e.getValue()>=0&&e.getValue()<=limits.counters().get(e.getKey().metric())),"Actual selected native lease counter bounds exceed admission");
            Map<String,Object> limitCounters=new LinkedHashMap<>(),demandWire=new LinkedHashMap<>(),rootWire=new LinkedHashMap<>();
            limits.counters().forEach((k,v)->limitCounters.put(k.field,Long.toString(v)));demand.forEach((k,v)->demandWire.put(k.metric().field+"/"+k.scopeIdentity(),Long.toString(v)));rootScopes.forEach((k,v)->rootWire.put(k,Long.toString(v)));
            String guardId=Json.text(guard.readNativeAdmissionMetadata(plan.binding(),"DP20_RevisedGuardProtocol.schema.json","GuardBinding").get("binding_id"));
            Ref admission=guard.retainMetadata(grant.host().name().toLowerCase(Locale.ROOT)+"-protected-native-admission",Json.obj("schema","AIC.ProtectedNativeManagedAdmission/1","state","ADMITTED","run_id",launch.runId(),"operation_id",plan.operationId(),"actor_id",plan.actorId(),"guard_identity",guardId,"action_plan_ref",plan.ref().wire(),"binding_ref",plan.binding().wire(),"authorization_ref",plan.authorization().wire(),"resource_profile_ref",plan.resourceProfile().wire(),"runtime_identity",runtimeWire(runtime),"actual_limits",Json.obj("native_steps",Long.toString(limits.steps()),"native_stack_depth",Long.toString(limits.framesPerThread()),"counters",limitCounters),"counter_demand",demandWire,"frame_demand",Map.of(worker.id()+"/"+worker.generation(),"0"),"native_root_scopes",rootWire,"step_allowance",Long.toString(remainingSteps),"native_backing_protected",true,"lease_local_receipts_protected",true,"actual_native_backing_ref",installation.wire(),"actual_containment_ref",containment.wire(),"prior_step_settlement_ref",priorStepSettlement==null?null:priorStepSettlement.wire()));
            Binding binding=new Binding(plan,guardId,grant,runtime,admission,demand,frames,rootScopes,remainingSteps);
            Map<String,Long> common=new LinkedHashMap<>(bounds);for(CounterKey key:demand.keySet())if(key.metric().cumulative)common.remove(key.metric().field);
            operations.add(plan.operationId());outstanding=plan.operationId();return new Selected(binding,worker,common);
        }

        synchronized long identity(){long selected=nextIdentity;nextIdentity=Math.addExact(nextIdentity,1);return selected;}
        synchronized void settlementAccepted(Binding binding,LeaseIdentity lease,R8ProtectedNativeManagedPlan.Receipt settlement,R8NativeSidecars.Gate gate,long observedNext){
            require(Objects.equals(outstanding,binding.plan().operationId())&&lease.operationId().equals(outstanding)&&lease.action().equals(binding.plan().ref())&&settlement.transition()==R8ProtectedNativeManagedPlan.Transition.SETTLE&&settlement.unusedProved()&&gate!=null&&gate.remaining()>=0&&gate.remaining()<=remainingSteps&&binding.stepAllowance()==remainingSteps&&observedNext>=nextIdentity,"Actual accepted cumulative native step settlement differs");
            var guard=Objects.requireNonNull(supervisor.get());guard.verifyControllerNativeProof(settlement.evidence());
            String name=grant.host().name();Ref carried=guard.retainMetadata(name.toLowerCase(Locale.ROOT)+"-native-step-allowance-carry",Json.obj("kind","ACTUAL_"+name+"_RUN_NATIVE_STEP_CARRY","identity",binding.plan().identity(),"closed_lease_id",lease.leaseId(),"actual_verified_settlement_ref",settlement.evidence().wire(),"actual_final_snapshot_ref",settlement.afterSnapshot().wire(),"prior_step_allowance",Long.toString(remainingSteps),"actual_remaining_steps",Long.toString(gate.remaining()),"actual_gate_closed",gate.closed(),"actual_gate_reason",Integer.toString(gate.reason()),"actual_next_identity",Long.toString(observedNext),"prior_step_settlement_ref",priorStepSettlement==null?null:priorStepSettlement.wire()));
            remainingSteps=gate.remaining();stepGateClosed=gate.closed();nextIdentity=observedNext;priorStepSettlement=carried;outstanding=null;
        }
        static Map<String,Object> runtimeWire(RunIdentity r){return Json.obj("runtime_instance",Long.toString(r.runtimeInstance()),"run_ledger_identity",Long.toString(r.ledgerId()),"ledger_generation",Long.toString(r.generation()),"authority_id",Long.toString(r.authorityId()));}
    }
    record Registration(Binding binding,R8NativeManagedLedgerBacking.Bootstrap actualBootstrap){Registration{Objects.requireNonNull(binding);Objects.requireNonNull(actualBootstrap);}}
    @FunctionalInterface interface AdmissionProducer {
        Registration admit(R8EffectBroker.Plan plan,R8HostProviders.Launch launch,R8Policy.Grant grant,Map<String,Long> verifiedBounds,List<R8EffectBroker.FileAllowance> verifiedFiles,Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> verifiedEffects,long deadline);
    }
    record LinuxSelection(Binding binding,R8LinuxStartupCoordinator.InstalledSource source){LinuxSelection{Objects.requireNonNull(binding);Objects.requireNonNull(source);}}
    @FunctionalInterface interface LinuxSelectionProducer {
        LinuxSelection admit(R8EffectBroker.Plan plan,R8HostProviders.Launch launch,R8Policy.Grant grant,Map<String,Long> bounds,List<R8EffectBroker.FileAllowance> files,Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> effects,long deadline);
    }
    static AdmissionProducer linux(Supplier<R8GuardSupervisor> supervisor,R8HostProviders.Bound host,LinuxSelectionProducer installed){
        Objects.requireNonNull(supervisor);Objects.requireNonNull(host);Objects.requireNonNull(installed);require(host.grant.host()==R8Product.Host.LINUX,"Actual Linux runtime installation host differs");
        return (plan,launch,grant,bounds,files,effects,deadline)->{LinuxSelection selected=Objects.requireNonNull(installed.admit(plan,launch,grant,bounds,files,effects,deadline));require(selected.binding().plan().equals(plan)&&selected.binding().grant()==grant&&grant==host.grant,"Actual Linux protected runtime selection differs from native effect");return new Registration(selected.binding(),new R8LinuxStartupCoordinator(selected.binding(),Objects.requireNonNull(supervisor.get()),host,selected.source()));};
    }
    record WindowsSelection(Binding binding,WindowsLeaseSource actualLeaseSource,RunAdmission admission){WindowsSelection{Objects.requireNonNull(binding);Objects.requireNonNull(actualLeaseSource);Objects.requireNonNull(admission);}}
    @FunctionalInterface interface WindowsSelectionProducer {
        WindowsSelection admit(R8EffectBroker.Plan plan,R8HostProviders.Launch launch,R8Policy.Grant grant,Map<String,Long> verifiedBounds,List<R8EffectBroker.FileAllowance> verifiedFiles,Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> verifiedEffects,long deadline);
    }
    /** Root and pin proofs bind the real lease, which does not exist at initial plan admission. */
    record WindowsLeaseSourceMaterial(Path privateRoot,Ref actualExclusiveRoot,Ref actualApprovedPins,R8NativeMappedLedgerFactory.Windows windows,
                                      R8WindowsStartupCoordinator.InstalledSource installed,R8SymbolJson.Checkpoint check){
        WindowsLeaseSourceMaterial{for(Object value:List.of(privateRoot,actualExclusiveRoot,actualApprovedPins,windows,installed,check))Objects.requireNonNull(value);require(privateRoot.isAbsolute()&&privateRoot.equals(privateRoot.normalize()),"Actual Windows startup private root is not normalized");}
    }
    @FunctionalInterface interface WindowsLeaseSource {
        WindowsLeaseSourceMaterial materialize(LeaseIdentity lease,Binding binding,R8NativeBudgetBridge.Prior actualPrior,List<R8EffectBroker.FileAllowance> files,long deadline)throws R8ExecutionGuard.GuardFailure;
    }
    static AdmissionProducer windows(Supplier<R8GuardSupervisor> supervisor,R8HostProviders.Bound host,WindowsSelectionProducer installed){
        Objects.requireNonNull(supervisor);Objects.requireNonNull(host);Objects.requireNonNull(installed);
        require(host.grant.host()==R8Product.Host.WINDOWS,"Actual Windows runtime installation host differs");
        return (plan,launch,grant,bounds,files,effects,deadline)->{
            WindowsSelection selected=Objects.requireNonNull(installed.admit(plan,launch,grant,bounds,files,effects,deadline));
            require(selected.binding().plan().equals(plan)&&selected.binding().grant()==grant&&grant==host.grant,"Actual Windows startup admission differs from selected native effect");
            return new Registration(selected.binding(),new DeferredWindowsBootstrap(supervisor,host,selected));
        };
    }
    private static final class DeferredWindowsBootstrap implements R8NativeManagedLedgerBacking.WindowsBootstrap {
        private final Supplier<R8GuardSupervisor> supervisors;private final R8HostProviders.Bound host;private final WindowsSelection selection;
        private R8WindowsStartupCoordinator coordinator;private boolean attempted;
        DeferredWindowsBootstrap(Supplier<R8GuardSupervisor> supervisors,R8HostProviders.Bound host,WindowsSelection selection){this.supervisors=supervisors;this.host=host;this.selection=selection;}
        @Override public synchronized R8NativeManagedLedgerBacking.Prepared prepare(LeaseIdentity lease,Binding binding,R8NativeBudgetBridge.Prior prior,List<R8EffectBroker.FileAllowance> files,long deadline)throws R8ExecutionGuard.GuardFailure{
            require(!attempted&&selection.binding().equals(binding)&&prior.matches(lease)&&System.nanoTime()-deadline<0,"Actual Windows startup source scope or one-shot lease differs");attempted=true;
            R8GuardSupervisor guard=Objects.requireNonNull(supervisors.get());WindowsLeaseSourceMaterial source=Objects.requireNonNull(selection.actualLeaseSource().materialize(lease,binding,prior,List.copyOf(files),deadline));
            guard.verifyControllerNativeProof(source.actualExclusiveRoot());guard.verifyControllerNativeProof(source.actualApprovedPins());
            binding.grant().requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,source.privateRoot(),true);
            coordinator=new R8WindowsStartupCoordinator(binding,guard,host,source.privateRoot(),source.actualExclusiveRoot(),source.actualApprovedPins(),source.windows(),source.installed(),source.check());
            return coordinator.prepare(lease,binding,prior,files,deadline);
        }
        @Override public synchronized R8WindowsStartupCoordinator coordinator(){return coordinator;}
        @Override public synchronized void settlementAccepted(LeaseIdentity lease,R8ProtectedNativeManagedPlan.Receipt settlement,R8NativeSidecars.Gate finalGate,long nextIdentity){
            require(coordinator!=null&&selection.binding().plan().operationId().equals(lease.operationId()),"Actual Windows run-wide native settlement owner unavailable");
            selection.admission().settlementAccepted(selection.binding(),lease,settlement,finalGate,nextIdentity);
        }
    }
    record DarwinSelection(Binding binding,DarwinLeaseSource actualLeaseSource,RunAdmission admission){DarwinSelection{Objects.requireNonNull(binding);Objects.requireNonNull(actualLeaseSource);Objects.requireNonNull(admission);}}
    @FunctionalInterface interface DarwinSelectionProducer {
        DarwinSelection admit(R8EffectBroker.Plan plan,R8HostProviders.Launch launch,R8Policy.Grant grant,Map<String,Long> verifiedBounds,List<R8EffectBroker.FileAllowance> verifiedFiles,Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> verifiedEffects,long deadline);
    }
    @FunctionalInterface interface DarwinLeaseSource {
        R8MacStartupCoordinator.InstalledSource materialize(LeaseIdentity lease,Binding binding,R8NativeBudgetBridge.Prior actualPrior,List<R8EffectBroker.FileAllowance> files,long deadline)throws R8ExecutionGuard.GuardFailure;
    }
    /** Bind the installed Darwin native startup source to the same managed-ledger admission used by other hosts. */
    static AdmissionProducer darwin(Supplier<R8GuardSupervisor> supervisor,R8HostProviders.Bound host,DarwinSelectionProducer installed){
        Objects.requireNonNull(supervisor);Objects.requireNonNull(host);Objects.requireNonNull(installed);
        require(host.grant.host()==R8Product.Host.MACOS,"Actual Darwin runtime installation host differs");
        return (plan,launch,grant,bounds,files,effects,deadline)->{
            DarwinSelection selected=Objects.requireNonNull(installed.admit(plan,launch,grant,bounds,files,effects,deadline));
            require(selected.binding().plan().equals(plan)&&selected.binding().grant()==grant&&grant==host.grant,"Actual Darwin startup admission differs from selected native effect");
            return new Registration(selected.binding(),new DeferredDarwinBootstrap(supervisor,host,selected));
        };
    }
    private static final class DeferredDarwinBootstrap implements R8NativeManagedLedgerBacking.DarwinBootstrap {
        private final Supplier<R8GuardSupervisor> supervisors;private final R8HostProviders.Bound host;private final DarwinSelection selection;
        private R8MacStartupCoordinator coordinator;private boolean attempted;
        DeferredDarwinBootstrap(Supplier<R8GuardSupervisor> supervisors,R8HostProviders.Bound host,DarwinSelection selection){this.supervisors=supervisors;this.host=host;this.selection=selection;}
        @Override public synchronized R8NativeManagedLedgerBacking.Prepared prepare(LeaseIdentity lease,Binding binding,R8NativeBudgetBridge.Prior prior,List<R8EffectBroker.FileAllowance> files,long deadline)throws R8ExecutionGuard.GuardFailure{
            require(!attempted&&selection.binding().equals(binding)&&prior.matches(lease)&&System.nanoTime()-deadline<0,"Actual Darwin startup source scope or one-shot lease differs");attempted=true;
            R8GuardSupervisor guard=Objects.requireNonNull(supervisors.get());
            R8MacStartupCoordinator.InstalledSource source=Objects.requireNonNull(selection.actualLeaseSource().materialize(lease,binding,prior,List.copyOf(files),deadline));
            coordinator=new R8MacStartupCoordinator(binding,guard,host,source,selection.admission());
            return coordinator.prepare(lease,binding,prior,files,deadline);
        }
        private R8MacStartupCoordinator coordinator(){if(coordinator==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin startup coordinator unavailable");return coordinator;}
        @Override public synchronized R8MacRuntimeBackings runtimeBackings(){return coordinator().runtimeBackings();}
        @Override public synchronized R8NativeManagedLedgerBacking.DarwinLoaderMaterial initializeTarget(R8NativeManagedLedgerBacking.Prepared prepared,LeaseIdentity lease,R8NativeLocalLedgerReservation.Result reservation,R8MacProtectedMapping.TargetView ledger,R8MacRootLedgerAccounting.Result accounting,R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            return coordinator().initializeTarget(prepared,lease,reservation,ledger,accounting,gate,root,check);
        }
        @Override public synchronized R8GuardChannel.Ref completeTarget(R8NativeManagedLedgerBacking.Prepared prepared,LeaseIdentity lease,R8NativeLocalLedgerReservation.Result reservation,R8MacProtectedMapping.TargetView ledger,R8MacRootLedgerAccounting.Result accounting,R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8NativeManagedLedgerBacking.DarwinLoaderMaterial material,R8GuardChannel.Ref actualAnchorPublication,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            return coordinator().completeTarget(prepared,lease,reservation,ledger,accounting,gate,root,material,actualAnchorPublication,check);
        }
        @Override public synchronized void settlementAccepted(LeaseIdentity lease,R8ProtectedNativeManagedPlan.Receipt settlement,R8NativeSidecars.Gate finalGate,long nextIdentity){
            coordinator().settlementAccepted(lease,settlement,finalGate,nextIdentity);
        }
    }
    private final Supplier<R8GuardSupervisor> supervisor;private final AdmissionProducer producer;
    R8NativeManagedAuthority(Supplier<R8GuardSupervisor> supervisor,AdmissionProducer producer){this.supervisor=Objects.requireNonNull(supervisor);this.producer=Objects.requireNonNull(producer);}
    @Override public R8EffectBroker.ManagedPlan authorize(R8EffectBroker.Plan plan,R8HostProviders.Launch launch,R8Policy.Grant grant,Map<String,Long> bounds,List<R8EffectBroker.FileAllowance> files,Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> effects,long deadline){
        require(System.nanoTime()-deadline<0&&Set.of(R8EffectBroker.Operation.EXECUTE,R8EffectBroker.Operation.VERIFY).contains(plan.operation())&&plan.operationId().equals(launch.operationId())&&plan.identity().get("run_id").equals(launch.runId()),"Actual protected native runtime admission scope differs");
        R8GuardSupervisor guard=Objects.requireNonNull(supervisor.get());var scope=guard.nativeAdmissionScope();require(scope.identity().equals(plan.identity())&&scope.authorization().equals(plan.authorization())&&scope.resourceProfile().equals(plan.resourceProfile())&&scope.workerBinding().equals(plan.binding()),"Actual guarded worker native runtime scope differs");
        Registration actual=Objects.requireNonNull(producer.admit(plan,launch,grant,bounds,files,effects,deadline));Binding binding=actual.binding();require(binding.plan().equals(plan)&&binding.grant()==grant,"Actual independently admitted managed runtime differs from native launch plan");guard.verifyControllerNativeProof(binding.actualControllerAdmission());
        for(Metric metric:Metric.values())if(metric.cumulative&&!metric.actorMetric()&&metric!=Metric.PER_PATH_FILE_COUNT&&metric!=Metric.TOTAL_FILE_COUNT&&bounds.containsKey(metric.field))require(Objects.equals(bounds.get(metric.field),binding.demand().get(new CounterKey(metric,binding.runtime().ledgerId()))),"Actual native leased cumulative amount differs from verified launch bound: "+metric.field);
        Map<Long,Long> rooted=new LinkedHashMap<>();long total=0;for(var file:files){total=Math.addExact(total,file.maximumEntries());for(String root:file.coveringRoots()){Long id=binding.nativeRootScopes().get(root);require(id!=null,"Actual native output root scope not assigned");rooted.merge(id,file.maximumEntries(),Math::addExact);}}
        if(!files.isEmpty()){require(binding.demand().getOrDefault(new CounterKey(Metric.TOTAL_FILE_COUNT,binding.runtime().ledgerId()),-1L)==total,"Actual total file entry reservation differs");Map<Long,Long> actualRoots=new LinkedHashMap<>();binding.demand().forEach((k,v)->{if(k.metric()==Metric.PER_PATH_FILE_COUNT)actualRoots.put(k.scopeIdentity(),v);});require(rooted.equals(actualRoots),"Actual per-root file reservation differs");}
        R8NativeManagedLedgerBacking backing=new R8NativeManagedLedgerBacking(binding,actual.actualBootstrap());
        require(grant.host()!=R8Product.Host.WINDOWS||backing.supportsWindowsStartup(),"Actual Windows native admission does not contain an installed guarded startup source");
        require(grant.host()!=R8Product.Host.MACOS||backing.supportsDarwinStartup(),"Actual Darwin native admission does not contain an installed guarded startup source");
        require(grant.host()!=R8Product.Host.LINUX||backing.supportsLinuxStartup(),"Actual Linux native admission does not contain an installed guarded startup source");
        return new R8ProtectedNativeManagedPlan(binding,backing,ref->{guard.verifyControllerNativeProof(ref);return guard.readNativeAdmissionBytes(ref);});
    }
    private static void require(boolean ok,String message){if(!ok)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
