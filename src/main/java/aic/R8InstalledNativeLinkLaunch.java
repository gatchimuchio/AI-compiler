package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeProcessBrokerProvider.Output;
import aic.R8EffectBroker.RootNeed;
import java.nio.file.Path;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Launch producer for the ordinary worker's two guarded tool probes and one frozen link command. */
final class R8InstalledNativeLinkLaunch {
    private static final String RAW="application/octet-stream";
    private static final List<String> COUNTERS=List.of("stdout_bytes","stderr_bytes","io_bytes","total_artifact_bytes","filesystem_write_bytes");
    record Material(R8HostProviders.ApprovedProgram linker,R8NativeToolQualification.ProbeGrant version,
                    R8NativeToolQualification.ProbeGrant options,Path destination,Path mapDestination,
                    long logicalBase,long maximumBytes,R8NativeLinkCoordinator.LaunchProducer launch,
                    long startDeadline,long terminalDeadline){}
    private record Capacity(Path root,Map<String,Object> remaining,long wallMs,long cpuMs,long rssBytes,int processLimit,
                            long fileEntriesAvailable,R8MacGuard.HostIsolation macIsolation){
        long available(String field){return R8Budget.unsigned(remaining.get(field));}
    }

    private R8InstalledNativeLinkLaunch(){}

    static Material prepare(R8EvidenceStore store,R8GuardWorker.Session worker,R8Policy.Grant grant,
                            ContentRef target,ContentRef providerProfile,String prefix){
        store.checkpointGuarded();store.verifyPresent(target);store.requireGuardProviderProfile(providerProfile);
        grant.require(R8Policy.Action.LINK);grant.require(R8Policy.Action.WRITE_STAGING);
        var host=R8NativeLinkPreparation.hostInputs(store,grant,providerProfile);
        require(host.programs().size()==1,"Exactly one actual target-scoped approved linker must be selected before qualification");
        var linker=host.programs().keySet().iterator().next();
        require(linker.architecture()==host.nativeArchitecture(),"Actual linker must execute on the admitted host CPU");
        String workerOperation=Json.text(worker.launchPlan().get("operation_id"));
        Capacity initial=observe(store,worker,grant,linker,workerOperation,prefix+"-qualification-capacity");
        Path root=initial.root();require(root.equals(worker.metadataRoot())&&root.startsWith(host.workingRoot()),"Actual guarded link root differs from approved installation's working root");
        var profile=grant.profile();long streamFile=Math.min(profile.cap("per_file_bytes"),profile.cap("artifact_bytes"));
        // Two qualification requirements are frozen together. Both have independent stream
        // allowances, with capacity retained for the subsequent actual linker occurrence.
        long common=Math.min(streamFile,Math.min(initial.available("io_bytes"),Math.min(initial.available("total_artifact_bytes"),initial.available("filesystem_write_bytes")))/6);
        long stdout=Math.min(common,initial.available("stdout_bytes")/3),stderr=Math.min(common,initial.available("stderr_bytes")/3);
        require(stdout>0&&stderr>0,"No actual stream capacity for the two guarded linker probes");
        var roots=List.of(new RootNeed(worker.scope().authorization(),R8Policy.RootAccess.CREATE_PRIVATE,root,true));
        Instant expiry=grant.expiry();long deadline=worker.deadline();
        var version=probe(store,grant,initial,roots,prefix+"-tool-version",R8NativeLinkPreparation.versionArgs(grant.target()).get(0),stdout,stderr,expiry,deadline);
        var options=probe(store,grant,initial,roots,prefix+"-tool-options",R8NativeLinkPreparation.helpArgs(grant.target()).get(0),stdout,stderr,expiry,deadline);
        Path destination=root.resolve(prefix+"-linked-image"),map=root.resolve(prefix+"-linked-map");
        fresh(grant,root,destination);fresh(grant,root,map);
        // The selection layout uses relative coordinates. Actual loaded virtual addresses are
        // reobserved from the linker map and image, independently of this logical origin.
        long maximumBytes=Math.min(512L*1024*1024,profile.cap("total_artifact_bytes"));
        R8NativeLinkCoordinator.LaunchProducer launch=(prepared,operation)->{
            store.checkpointGuarded();var command=prepared.command();
            require(operation.stage()==R8Product.Stage.LINK&&command.target()==grant.target()&&command.destination().equals(destination)
                    &&command.mapDestination().equals(map)&&command.tool().executable().equals(linker.executionPath()),"Frozen command differs from prepared actual linker scope");
            Capacity remaining=observe(store,worker,grant,linker,operation.id(),prefix+"-link-capacity");
            require(remaining.root().equals(root),"Actual link output root changed");
            long outputBudget=Math.min(remaining.available("filesystem_write_bytes"),remaining.available("total_artifact_bytes"));
            long streams=Math.min(remaining.available("io_bytes"),outputBudget/2);
            long out=Math.min(streamFile,Math.min(remaining.available("stdout_bytes"),streams/2));
            long err=Math.min(streamFile,Math.min(remaining.available("stderr_bytes"),streams/2));
            long fileBudget=outputBudget-Math.addExact(out,err);
            long mapBytes=Math.min(profile.cap("per_file_bytes"),Math.min(profile.cap("artifact_bytes"),fileBudget/2));
            long imageBytes=Math.min(profile.cap("artifact_bytes"),fileBudget-mapBytes);
            require(out>0&&err>0&&mapBytes>0&&imageBytes>0,"Actual native linker output capacity unavailable");
            Output stdoutSlot=output(grant,root,root.resolve(prefix+"-link-stdout"),prefix+"-link-stdout",out);
            Output stderrSlot=output(grant,root,root.resolve(prefix+"-link-stderr"),prefix+"-link-stderr",err);
            Output image=output(grant,root,destination,prefix+"-image",imageBytes),linkMap=output(grant,root,map,prefix+"-map",mapBytes);
            List<Output> outputSlots=List.of(stdoutSlot,stderrSlot,image,linkMap);
            Map<String,Long> counters=counts(stdoutSlot,stderrSlot,outputSlots);
            var process=new R8HostProviders.Launch(store.identity().runId(),operation.id(),R8HostProviders.LaunchKind.LINK_TOOL,R8ExecutionGuard.Domain.COMPILER,
                    linker.file(),linker.executionPath(),host.nativeArchitecture(),command.arguments(),root,null,
                    root.resolve(stdoutSlot.slot()),root.resolve(stderrSlot.slot()),Map.of(),root,Set.of(),
                    remaining.wallMs(),remaining.cpuMs(),remaining.rssBytes(),remaining.processLimit(),Math.addExact(out,err),remaining.macIsolation());
            var admission=new R8NativeProcessClient.LaunchAdmission(process,roots,outputSlots,counters,Map.of(),controls(grant,counters),
                    ContentRef.notCreated("LINK operation has no separately invoked native service"),expiry);
            return new R8NativeLinkCoordinator.Launch(admission,deadline,deadline);
        };
        return new Material(linker,version,options,destination,map,0,maximumBytes,launch,deadline,deadline);
    }

    /** The signer has a fresh lease, an immutable original and a separately metered copy/mutation slot. */
    static R8NativeProcessClient.LaunchAdmission signingAdmission(R8EvidenceStore store,R8GuardWorker.Session worker,
            R8Policy.Grant grant,R8HostProviders.ApprovedProgram signer,Map<String,Object> signerProfile,
            ContentRef original,Path destination,String parentOperation,String operation,String prefix){
        grant.require(R8Policy.Action.SIGN);store.verifyPresent(original);
        Capacity capacity=observe(store,worker,grant,signer,parentOperation,prefix+"-capacity");
        Path root=capacity.root(),source=root.resolve(R8EvidenceStore.relative(original.location())).normalize();
        require(root.equals(source.getParent())&&!source.equals(destination),"Original SIGN image outside actual private slot namespace");
        grant.requireRoot(R8Policy.RootAccess.READ_ONLY,source,true);fresh(grant,root,destination);
        var profile=grant.profile();long old=original.sizeBytes();
        long outputBytes=capacity.available("total_artifact_bytes"),writes=capacity.available("filesystem_write_bytes");
        require(old>0&&old<=profile.cap("artifact_bytes")&&outputBytes>=old&&writes>=old,
                "Actual signer copy exceeds resource capacity");
        // Keep part of the remaining physical capacity available to the guard/evidence producer and signature growth.
        long streamLimit=Math.min(capacity.available("io_bytes"),Math.min(outputBytes-old,writes-old)/4);
        long streamFile=Math.min(profile.cap("per_file_bytes"),profile.cap("artifact_bytes"));
        long out=Math.min(streamFile,Math.min(capacity.available("stdout_bytes"),streamLimit/2));
        long err=Math.min(streamFile,Math.min(capacity.available("stderr_bytes"),streamLimit/2));
        long streams=Math.addExact(out,err);
        long extent=Math.min(profile.cap("artifact_bytes"),old+(outputBytes-old-streams)/2);
        long writeLimit=old+(writes-old-streams)/2;
        require(out>0&&err>0&&extent>=old&&writeLimit>=old&&capacity.fileEntriesAvailable()>=6,
                "Actual guarded signing stream, mutation or entry reservation unavailable");
        long entries=(capacity.fileEntriesAvailable()-2)/2;
        Output stdout=output(grant,root,root.resolve(prefix+"-stdout"),prefix+"-stdout",out),
                stderr=output(grant,root,root.resolve(prefix+"-stderr"),prefix+"-stderr",err);
        Output signed=new Output(destination.getFileName().toString(),prefix+"-signed-image",RAW,extent,writeLimit,entries);
        List<Output> slots=List.of(stdout,stderr,signed);Map<String,Long> counters=counts(stdout,stderr,slots);
        var roots=List.of(new RootNeed(worker.scope().authorization(),R8Policy.RootAccess.CREATE_PRIVATE,root,true),
                new RootNeed(worker.scope().authorization(),R8Policy.RootAccess.READ_ONLY,source,true));
        var launch=new R8HostProviders.Launch(store.identity().runId(),operation,R8HostProviders.LaunchKind.SIGN_TOOL,
                R8ExecutionGuard.Domain.COMPILER,signer.file(),signer.executionPath(),signer.architecture(),
                R8NativeSigning.signerArguments(grant.target(),signerProfile,destination),root,null,
                root.resolve(stdout.slot()),root.resolve(stderr.slot()),Map.of(),root,Set.of(),capacity.wallMs(),capacity.cpuMs(),
                capacity.rssBytes(),capacity.processLimit(),streams,capacity.macIsolation());
        return new R8NativeProcessClient.LaunchAdmission(launch,roots,slots,counters,Map.of(),controls(grant,counters),
                ContentRef.notCreated("SIGN has its separate authorized operation and no native service effect"),grant.expiry());
    }

    private static R8NativeToolQualification.ProbeGrant probe(R8EvidenceStore store,R8Policy.Grant grant,Capacity capacity,
            List<RootNeed> roots,String id,String argument,long stdout,long stderr,Instant expiry,long deadline){
        Path root=capacity.root();Output out=output(grant,root,root.resolve(id+"-stdout"),id+"-stdout",stdout),err=output(grant,root,root.resolve(id+"-stderr"),id+"-stderr",stderr);
        Map<String,Long> counters=counts(out,err,List.of(out,err));
        return new R8NativeToolQualification.ProbeGrant(id,argument,root,root,out,err,Map.of(),roots,counters,controls(grant,counters),
                capacity.wallMs(),capacity.cpuMs(),capacity.rssBytes(),capacity.processLimit(),Math.addExact(stdout,stderr),capacity.macIsolation(),expiry,deadline,deadline);
    }

    private static Capacity observe(R8EvidenceStore store,R8GuardWorker.Session worker,R8Policy.Grant grant,
                                    R8HostProviders.ApprovedProgram linker,String operation,String prefix){
        ContentRef request=store.putNativeLinkCapacityScope(prefix+"-request",operation);
        R8GuardChannel.Response response=worker.request(R8GuardChannel.Command.OBSERVE,Json.obj("binding_ref",worker.scope().workerBinding().wire(),
                "operation_id",operation,"observation_scope_ref",store.guardRef(request).wire()),worker.deadline());
        R8GuardChannel.Ref actual=R8GuardChannel.Ref.read(response.body().get("observation_ref"));
        ContentRef registered=store.registerGuarded(actual,true,null);Map<String,Object> row=store.readJson(registered);
        require("AIC.NativeLinkCapacity/1".equals(row.get("schema"))&&worker.scope().identity().equals(row.get("identity"))
                &&worker.scope().workerBinding().wire().equals(row.get("binding_ref"))&&operation.equals(row.get("operation_id"))
                &&store.guardRef(request).wire().equals(row.get("scope_ref")),"Actual native link capacity observation mismatch");
        Path root=Path.of(Json.text(row.get("root")));
        require(worker.metadataRoot().equals(root)&&R8Policy.stableDirectoryIdentity(root).equals(row.get("root_identity")),"Actual private link root identity mismatch");
        R8MacGuard.HostIsolation isolation=null;
        if(grant.host()==R8Product.Host.MACOS){
            Map<String,Object> mac=Json.object(row.get("mac_isolation"));Map<String,String> refs=new LinkedHashMap<>();
            Json.object(mac.get("actual_evidence_refs")).forEach((key,value)->refs.put(key,Json.text(value)));
            isolation=new R8MacGuard.HostIsolation(Json.text(mac.get("os_version")),Json.text(mac.get("sdk_identity")),root,Json.text(mac.get("sandbox_sha256")),linker.file().sha256(),refs);
        }
        Map<String,Object> remaining=Json.object(row.get("remaining"));require(remaining.keySet().equals(Set.copyOf(COUNTERS)),"Actual LINK resource observation population differs");
        return new Capacity(root,remaining,R8Budget.unsigned(row.get("wall_ms")),R8Budget.unsigned(row.get("cpu_ms")),R8Budget.unsigned(row.get("rss_bytes")),Math.toIntExact(R8Budget.unsigned(row.get("process_limit"))),R8Budget.unsigned(row.get("file_entries_available")),isolation);
    }

    private static void fresh(R8Policy.Grant grant,Path root,Path path){
        require(root.equals(path.getParent()),"Actual native link output slot escapes private stage root");
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,path,false);
    }
    private static Output output(R8Policy.Grant grant,Path root,Path path,String id,long extent){
        fresh(grant,root,path);return new Output(path.getFileName().toString(),id,RAW,extent,extent,1);
    }
    private static Map<String,Long> counts(Output stdout,Output stderr,List<Output> output){
        return Map.of("stdout_bytes",stdout.extent(),"stderr_bytes",stderr.extent(),"io_bytes",Math.addExact(stdout.extent(),stderr.extent()),
                "total_artifact_bytes",output.stream().mapToLong(Output::extent).reduce(0L,Math::addExact),
                "filesystem_write_bytes",output.stream().mapToLong(Output::writes).reduce(0L,Math::addExact));
    }
    private static List<String> controls(R8Policy.Grant grant,Map<String,Long> counters){
        var fields=new java.util.HashSet<>(Set.of("id","version","approval_ref","allowed_ops","filesystem_roots","authorization_expiry",
                "process_tree_limit","child_count","aggregate_stage_budgets","per_stage_wall","per_stage_cpu","per_stage_memory","artifact_bytes",
                "total_artifact_bytes","filesystem_write_bytes","per_path_file_count","total_file_count","stdout_bytes","stderr_bytes","io_bytes",
                "compile_cpu_time","compile_peak_memory","compile_wall_time"));fields.addAll(counters.keySet());
        var inventory=R8ControlInventory.from(grant);inventory.requireScope(fields,Set.of(R8Product.Stage.LINK));
        return inventory.definitions().stream().filter(d->fields.contains(d.field())&&(!d.scope().startsWith("STAGE:")||d.scope().equals("STAGE:LINK")))
                .map(R8ControlInventory.Definition::id).toList();
    }
    private static void require(boolean condition,String detail){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
