package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeProcessBrokerProvider.Output;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/** Construct the guarded physical launch for the exact linked executable and declared input route. */
final class R8NativeExecutableLaunch implements R8NativeRunCoordinator.LaunchProducer {
    record Profiles(ContentRef target,Map<String,Object> targetProfile,Map<String,Object> hostProfile,
                    ContentRef provider,ContentRef resources,Map<String,Object> resourceIdentity,
                    ContentRef authorization,ContentRef guard,ContentRef abiPlan) {
        Profiles {
            for(Object value:List.of(target,targetProfile,hostProfile,provider,resources,resourceIdentity,authorization,guard,abiPlan))
                Objects.requireNonNull(value);
            targetProfile=Map.copyOf(targetProfile);hostProfile=Map.copyOf(hostProfile);resourceIdentity=Map.copyOf(resourceIdentity);
        }
    }
    record Settings(Profiles profiles,Path executable,Path root,Path directory,List<String> arguments,
                    ContentRef argumentPlan,Map<String,String> environment,List<R8EffectBroker.RootNeed> roots,
                    Output stdout,Output stderr,Map<String,Long> counters,Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> effects,
                    List<String> controls,ContentRef permission,Instant expiry,long wallMs,long cpuMs,long rssBytes,
                    int processLimit,long outputLimit,R8MacGuard.HostIsolation macIsolation,long startDeadline,long terminalDeadline,
                    String prefix) {
        Settings {
            for(Object value:List.of(profiles,executable,root,directory,argumentPlan,stdout,stderr,permission,expiry,prefix))
                Objects.requireNonNull(value);
            arguments=List.copyOf(arguments);environment=Map.copyOf(environment);roots=List.copyOf(roots);
            counters=Map.copyOf(counters);effects=Map.copyOf(effects);controls=List.copyOf(controls);
            require(executable.isAbsolute()&&executable.equals(executable.normalize())&&root.isAbsolute()
                    &&root.equals(root.normalize())&&directory.isAbsolute()&&directory.equals(directory.normalize())
                    &&directory.startsWith(root)&&!prefix.isBlank()&&!roots.isEmpty()&&!controls.isEmpty()
                    &&wallMs>0&&cpuMs>0&&rssBytes>0&&processLimit>0&&outputLimit>0&&terminalDeadline-startDeadline>=0,
                    "Invalid guarded executable launch scope");
        }
    }
    private final R8EvidenceStore store;
    private final R8Policy.Grant grant;
    private final Settings settings;
    private final R8SymbolJson.Checkpoint check;

    R8NativeExecutableLaunch(R8EvidenceStore store,R8Policy.Grant grant,Settings settings,R8SymbolJson.Checkpoint check) {
        this.store=Objects.requireNonNull(store);this.grant=Objects.requireNonNull(grant);
        this.settings=Objects.requireNonNull(settings);this.check=Objects.requireNonNull(check);
    }
    private static void require(boolean condition,String detail) {
        if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);
    }
    private Path output(Output slot) {
        Path path=settings.root().resolve(R8EvidenceStore.relative(slot.slot())).normalize();
        require(path.startsWith(settings.root())&&!path.equals(settings.root()),"Native output outside guarded root");
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,path,false);
        return path;
    }
    @Override public R8NativeRunCoordinator.Launch prepare(R8StageJournal.Operation operation,ContentRef executable,ContentRef input) {
        check.check();store.checkpointGuarded();store.verifyPresent(executable);store.verifyPresent(input);
        require(operation.stage()==R8Product.Stage.EXECUTE&&grant.operation()==R8Product.Operation.RUN
                &&grant.target()!=null,"Actual ordinary native execution scope required");
        var p=settings.profiles();store.requireGuardedAdmission(p.guard(),p.authorization(),p.resources());
        require(grant.authorizationDigest().equals(p.authorization().sha256())
                &&p.resources().sha256().equals(p.resourceIdentity().get("sha256"))
                &&grant.target().id.equals(p.targetProfile().get("id"))&&grant.host().id.equals(p.hostProfile().get("id")),
                "Actual executable launch profile differs from authorization");
        Map<String,Object> provider=store.readJson(p.provider());
        require("AIC.GuardProviderProfile/1".equals(provider.get("schema"))&&grant.host().id.equals(provider.get("host_id")),
                "Actual executable launch provider differs");
        var architecture=R8HostProviders.Architecture.valueOf(Json.text(provider.get("architecture")));
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,settings.executable(),true);
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,settings.root(),true);
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,settings.directory(),true);
        for(var root:settings.roots())grant.requireRoot(root.access(),root.path(),root.existing());
        Path stdin=settings.argumentPlan().present()?null:store.bundleRoot().resolve(R8EvidenceStore.relative(input.location())).normalize();
        if(stdin!=null)grant.requireRoot(R8Policy.RootAccess.READ_ONLY,stdin,true);
        Path stdout=output(settings.stdout()),stderr=output(settings.stderr());
        require(!stdout.equals(stderr)&&!settings.stdout().artifactId().equals(settings.stderr().artifactId()),
                "Native output slots must be distinct");
        var pin=new R8HostProviders.PinnedFile(settings.executable(),executable.sha256(),executable.sizeBytes());
        Set<String> effects=settings.effects().keySet().stream().map(R8EffectBroker.EffectKey::effectId).collect(Collectors.toUnmodifiableSet());
        var launch=new R8HostProviders.Launch(store.identity().runId(),operation.id(),R8HostProviders.LaunchKind.NATIVE_ARTIFACT,
                R8ExecutionGuard.Domain.NATIVE,pin,settings.executable(),architecture,settings.arguments(),settings.directory(),stdin,
                stdout,stderr,settings.environment(),settings.root(),effects,settings.wallMs(),settings.cpuMs(),settings.rssBytes(),
                settings.processLimit(),settings.outputLimit(),settings.macIsolation());
        ContentRef binding=stdin!=null?R8NativeRunnerPreparation.bindStdin(store,input,launch,grant.profile(),settings.prefix()+"-input",check)
                :R8NativeRunnerPreparation.bindArguments(store,input,launch,settings.argumentPlan(),grant.profile(),settings.prefix()+"-input",check);
        var scope=new R8NativeRunnerPreparation.Scope(p.target(),p.targetProfile(),p.hostProfile(),p.provider(),p.resources(),
                p.resourceIdentity(),p.authorization(),p.guard(),p.abiPlan(),binding);
        var admission=new R8NativeProcessClient.LaunchAdmission(launch,settings.roots(),List.of(settings.stdout(),settings.stderr()),
                settings.counters(),settings.effects(),settings.controls(),settings.permission(),settings.expiry());
        return new R8NativeRunCoordinator.Launch(scope,admission,settings.startDeadline(),settings.terminalDeadline());
    }
}
