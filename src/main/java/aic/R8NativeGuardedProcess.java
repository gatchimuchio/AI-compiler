package aic;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;

/** Actual native-process activation under an admitted D20 effect lease. */
final class R8NativeGuardedProcess {
    record Start(R8ExecutionGuard.Sample firstObservedSample,R8ExecutionGuard.Outcome terminalBeforeSample,Instant observedAt){
        Start{Objects.requireNonNull(observedAt);if((firstObservedSample==null)==(terminalBeforeSample==null))throw new IllegalArgumentException("Exactly one actual start evidence source required");}
    }
    static final class Running {
        private final CompletableFuture<Start> first=new CompletableFuture<>();
        private final CompletableFuture<R8ExecutionGuard.Outcome> terminal=new CompletableFuture<>();
        private final AtomicBoolean stop=new AtomicBoolean();
        private volatile Instant terminalObservedAt;
        private Running(){ }
        Start first(long deadline){return await(first,deadline);}
        R8ExecutionGuard.Outcome terminal(long deadline){return await(terminal,deadline);}
        Instant terminalObservedAt(){return terminalObservedAt;}
        void requestStop(){stop.set(true);}
        private <T> T await(CompletableFuture<T> future,long deadline){
            try{long remaining=deadline-System.nanoTime();if(remaining<=0&&!future.isDone())throw new TimeoutException();return future.get(Math.max(0,remaining),TimeUnit.NANOSECONDS);}
            catch(InterruptedException interrupted){Thread.currentThread().interrupt();requestStop();throw unknown("Native process observation interrupted");}
            catch(ExecutionException|TimeoutException failure){requestStop();throw unknown("Native process observation unavailable");}
        }
    }
    private R8NativeGuardedProcess(){ }
    private static AicException unknown(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean condition,String reason){if(!condition)throw unknown(reason);}

    /** The caller is the D20 provider start method, after admission/reservation. */
    static Running activate(R8GuardSupervisor supervisor,R8HostProviders.Bound host,R8EffectBroker.Lease lease,
                            R8HostProviders.Launch launch,long startDeadline,List<R8NativeProcessBrokerProvider.Output> outputSlots,R8NativeSigning.Scope signingScope,
                            Runnable prepareOutputSlots,BooleanSupplier admissionClosed){
        Objects.requireNonNull(supervisor);Objects.requireNonNull(host);Objects.requireNonNull(lease);Objects.requireNonNull(launch);
        R8Policy.Action permission=switch(lease.plan.operation()){
            case LINK->R8Policy.Action.LINK;case SIGN->R8Policy.Action.SIGN;case EXECUTE->R8Policy.Action.EXECUTE;case VERIFY->R8Policy.Action.VERIFY;
            default->throw unknown("Effect lease does not admit a native linker or consumer process");
        };
        R8Product.Stage stage=switch(permission){case LINK,SIGN->R8Product.Stage.LINK;case EXECUTE,VERIFY->R8Product.Stage.EXECUTE;default->throw unknown("Missing native operation stage");};
        R8HostProviders.LaunchKind launchRole=switch(permission){case LINK->R8HostProviders.LaunchKind.LINK_TOOL;case SIGN->R8HostProviders.LaunchKind.SIGN_TOOL;case EXECUTE,VERIFY->R8HostProviders.LaunchKind.NATIVE_ARTIFACT;default->throw unknown("Missing native launch role");};
        require(launch.kind()==launchRole,"Native launch role differs from admitted effect");
        require(!admissionClosed.getAsBoolean()&&startDeadline-System.nanoTime()>0&&Instant.now().isBefore(Instant.parse(lease.plan.expiresAt())),"Actual native process admission closed or start deadline expired");
        boolean windowsConsumer=host.grant.host()==R8Product.Host.WINDOWS&&launchRole==R8HostProviders.LaunchKind.NATIVE_ARTIFACT;
        boolean darwinConsumer=host.grant.host()==R8Product.Host.MACOS&&launchRole==R8HostProviders.LaunchKind.NATIVE_ARTIFACT;
        boolean linuxConsumer=host.grant.host()==R8Product.Host.LINUX&&launchRole==R8HostProviders.LaunchKind.NATIVE_ARTIFACT;
        R8ProtectedNativeManagedPlan nativeManaged=(windowsConsumer||darwinConsumer||linuxConsumer)&&lease.reservation.managed() instanceof R8ProtectedNativeManagedPlan actual?actual:null;
        require(!windowsConsumer||nativeManaged!=null&&nativeManaged.supportsWindowsStartup(),"Actual installed Windows startup source unavailable");
        require(!darwinConsumer||nativeManaged!=null&&nativeManaged.supportsDarwinStartup(),"Actual installed Darwin startup source unavailable");
        require(!linuxConsumer||nativeManaged!=null&&nativeManaged.supportsLinuxStartup(),"Actual installed Linux startup source unavailable");
        R8ExecutionGuard.Spec selected=host.spec(permission,stage,launch);
        // The actual OS adapter receives the same lease identity, not a child-supplied assertion.
        Map<String,Object> control=new LinkedHashMap<>(selected.control());control.put("effectLeaseId",lease.id);control.put("effectActionId",lease.plan.ref().artifactId());control.put("effectActorId",lease.plan.actorId());
        control.put("actualNativeEffectLease",lease);control.put("actualNativeOutputSlots",List.copyOf(outputSlots));
        if(signingScope!=null)control.put("actualNativeSignScope",signingScope);
        control.put("actualActorAuthority",supervisor.nativeActorAuthority());
        if(linuxConsumer||windowsConsumer||darwinConsumer)control.put("actualGuardSupervisor",supervisor);
        R8ExecutionGuard.Spec spec=new R8ExecutionGuard.Spec(selected.runId(),selected.operationId(),selected.domain(),selected.argv(),selected.workingDirectory(),selected.stdin(),selected.stdout(),selected.stderr(),selected.environment(),selected.approvedRoot(),selected.wallMs(),selected.cpuMs(),selected.rssBytes(),selected.processLimit(),selected.outputLimit(),selected.allowedEffects(),control);
        lease.claimNativeProcessActivation(permission,spec.runId(),spec.operationId());
        Objects.requireNonNull(prepareOutputSlots).run();
        R8ExecutionGuard.MonitorControl additional=supervisor.additionalMonitorControl(spec,lease,launch,startDeadline);Running running=new Running();
        Thread monitor=new Thread(()->{
            try{
                R8ExecutionGuard.MonitorControl tracking=new R8ExecutionGuard.MonitorControl(){
                    @Override public void armedForRelease(R8ExecutionGuard.Pending actual)throws R8ExecutionGuard.GuardFailure{additional.armedForRelease(actual);}
                    @Override public boolean nativeStartupRequired(){return windowsConsumer||darwinConsumer||linuxConsumer;}
                    @Override public R8GuardChannel.Ref beforeNativeRelease(R8ExecutionGuard.Pending pending)throws R8ExecutionGuard.GuardFailure{
                        require(nativeManaged!=null&&(windowsConsumer||darwinConsumer||linuxConsumer)&&spec.domain()==R8ExecutionGuard.Domain.NATIVE,"Actual suspended native consumer startup unavailable");
                        R8SymbolJson.Checkpoint check=()->require(startDeadline-System.nanoTime()>0&&!stopRequested(),"Actual native startup release deadline or admission closed");
                        check.check();R8GuardChannel.Ref endpoint=windowsConsumer?nativeManaged.prepareWindowsTarget(lease,supervisor.nativeActorAuthority(),pending,check):darwinConsumer?nativeManaged.prepareDarwinTarget(lease,supervisor.nativeActorAuthority(),pending,check):nativeManaged.prepareLinuxTarget(lease,supervisor.nativeActorAuthority(),pending,check);check.check();supervisor.recordNativeStartupEndpoint(lease,endpoint);return endpoint;
                    }
                    @Override public void released(R8ExecutionGuard.Session session){additional.released(session);}
                    @Override public void started(R8ExecutionGuard.Sample sample){additional.started(sample);running.first.complete(new Start(sample,null,Instant.now()));}
                    @Override public void observed(R8ExecutionGuard.Sample sample){additional.observed(sample);}
                    @Override public boolean stopRequested(){return running.stop.get()||admissionClosed.getAsBoolean()||additional.stopRequested()||!Instant.now().isBefore(Instant.parse(lease.plan.expiresAt()));}
                };
                R8ExecutionGuard.Outcome actual=R8ExecutionGuard.executeNative(host.provider(),spec,tracking,startDeadline);
                supervisor.observeAdditionalOperation(actual);
                running.terminalObservedAt=Instant.now();running.terminal.complete(actual);running.first.complete(new Start(null,actual,running.terminalObservedAt));
            }catch(RuntimeException|LinkageError failure){running.requestStop();running.first.completeExceptionally(failure);running.terminal.completeExceptionally(failure);}
        },"aic-native-monitor-"+spec.operationId());
        monitor.setDaemon(true);monitor.start();return running;
    }
}
