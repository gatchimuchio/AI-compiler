package aic;

import aic.R8ManagedMeter.CounterKey;
import aic.R8ManagedMeter.Metric;
import aic.R8GuardChannel.Ref;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ProtectedNativeManagedPlan.LeaseIdentity;
import java.nio.file.Path;
import java.util.*;
import java.util.function.Supplier;

/** Product managed admission bridge from the independently admitted native runtime to the real ledger backend. */
final class R8NativeManagedAuthority implements R8NativeProcessAuthority.ManagedAuthority {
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
    record WindowsSelection(Binding binding,WindowsLeaseSource actualLeaseSource){WindowsSelection{Objects.requireNonNull(binding);Objects.requireNonNull(actualLeaseSource);}}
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
