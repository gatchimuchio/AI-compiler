package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeLinkPreparation.HostInputs;
import aic.R8NativeLinkPreparation.Probe;
import aic.R8NativeLinkPreparation.ToolWitness;
import aic.R8NativeProcessBrokerProvider.Output;
import aic.R8EffectBroker.RootNeed;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;

/** Worker-side producer of the two actual guarded native linker qualification occurrences. */
final class R8NativeToolQualification {
    private R8NativeToolQualification(){}
    /** All root, control, stream and resource ceilings are supplied from the actual approved run. */
    record ProbeGrant(String operationId,String argument,Path approvedRoot,Path workingDirectory,
                      Output stdout,Output stderr,Map<String,String> environment,List<RootNeed> roots,
                      Map<String,Long> counters,List<String> controls,long wallMs,long cpuMs,long rssBytes,int processLimit,
                      long outputLimit,R8MacGuard.HostIsolation macIsolation,Instant expiry,long startDeadline,long terminalDeadline){
        ProbeGrant{
            text(operationId);text(argument);path(approvedRoot);path(workingDirectory);Objects.requireNonNull(stdout);Objects.requireNonNull(stderr);
            environment=Map.copyOf(environment);roots=List.copyOf(roots);counters=Map.copyOf(counters);controls=List.copyOf(controls);Objects.requireNonNull(expiry);
            require(wallMs>0&&cpuMs>0&&rssBytes>0&&processLimit>0&&outputLimit>0&&terminalDeadline-startDeadline>=0,"Finite actual linker probe bounds required");
        }
    }
    enum State { QUALIFIED, BLOCKED, FAILED, UNKNOWN }
    record Qualification(State state,ToolWitness witness,List<Probe> observations,ContentRef cause,String diagnostic){
        Qualification{Objects.requireNonNull(state);observations=List.copyOf(observations);Objects.requireNonNull(cause);text(diagnostic);require((state==State.QUALIFIED)==(witness!=null),"Actual linker witness requires two qualified observations");}
    }
    private record Prepared(ProbeGrant grant,R8NativeProcessClient.Plan action,String prefix){ }

    /** No fallback switches, direct OS invocation or retry. Initial choices are validated together before either probe starts. */
    static Qualification qualify(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation linkOperation,
                                  R8NativeProcessClient client,HostInputs host,R8HostProviders.ApprovedProgram program,
                                  ContentRef target,ProbeGrant version,ProbeGrant options,String prefix,R8SymbolJson.Checkpoint check){
        Objects.requireNonNull(store);Objects.requireNonNull(journal);Objects.requireNonNull(linkOperation);Objects.requireNonNull(client);Objects.requireNonNull(host);Objects.requireNonNull(program);Objects.requireNonNull(target);Objects.requireNonNull(version);Objects.requireNonNull(options);Objects.requireNonNull(check);text(prefix);
        List<Probe> observed=new ArrayList<>();ContentRef cause=host.proof();ContentRef executable;Prepared versionWork,optionsWork;
        try{
            active(store,journal,linkOperation,check);R8Policy.Grant grant=host.grant();grant.require(R8Policy.Action.LINK);grant.require(R8Policy.Action.WRITE_STAGING);
            require(grant.target()!=null&&program.role()==R8HostProviders.ProgramRole.LINK_TOOL&&program.architecture()==host.nativeArchitecture()&&host.programs().containsKey(program),"Linker is absent from actual host-approved program population");
            require(R8NativeLinkPreparation.versionArgs(grant.target()).contains(version.argument())&&R8NativeLinkPreparation.helpArgs(grant.target()).contains(options.argument()),"Selected qualification arguments differ from adopted tool family");
            require(!version.operationId().equals(options.operationId())&&!version.operationId().equals(linkOperation.id())&&!options.operationId().equals(linkOperation.id()),"Each actual qualification requires its own physical effect occurrence");
            require(version.approvedRoot().equals(options.approvedRoot()),"Two probes must use the actual run's same guarded output root");
            distinctOutputs(store,version,options,prefix);preflight(store,host,program,version);preflight(store,host,program,options);
            store.verifyPresent(host.proof());store.verifyPresent(target);Map<String,Object> targetRow=store.readJson(target);
            require(grant.target().id.equals(targetRow.getOrDefault("target_id",targetRow.get("id"))),"Actual selected qualification target reference differs");
            executable=R8NativeLinkPreparation.linkerExecutable(store,host,program);store.verifyPresent(executable);
            require(executable.sha256().equals(program.file().sha256())&&executable.sizeBytes()==program.file().sizeBytes(),"Actual retained linker executable differs from approved image");
            // Freeze both intended invocations before either guarded process is admitted.
            String actor=client.physicalActorId();text(actor);
            versionWork=prepare(store,client,linkOperation,host,program,target,version,actor,prefix+"-version");
            optionsWork=prepare(store,client,linkOperation,host,program,target,options,actor,prefix+"-options");
        }catch(RuntimeException unavailable){return failure(State.BLOCKED,observed,cause,unavailable.getMessage());}
        for(Prepared work:List.of(versionWork,optionsWork)){
            cause=work.action().payload();boolean attempted=false;
            try{
                active(store,journal,linkOperation,check);deadline(work.grant());
                require(work.action().actorId().equals(client.physicalActorId()),"Actual qualification worker changed");
                attempted=true;R8NativeProcessClient.Result actual=client.execute(work.action(),work.prefix()+"-process",work.grant().startDeadline(),work.grant().terminalDeadline(),(plan,action,start)->journal.recordNativeStart(linkOperation,action,plan.reservation(),start));
                Probe probe=new Probe(actual,work.grant().stdout().slot(),work.grant().stderr().slot());observed.add(probe);cause=actual.terminal();
                recordEvents(journal,linkOperation,actual);
                if(actual.effect()==R8GuardChannel.Effect.PROVED_UNSTARTED)return failure(State.BLOCKED,observed,cause,"Actual linker probe was proved unstarted");
                if(actual.effect()!=R8GuardChannel.Effect.COMPLETED)return failure(State.UNKNOWN,observed,cause,"Actual linker probe completion unresolved");
                String text=rawText(store,host,program,work,actual,check);
                if(work==versionWork)R8NativeLinkPreparation.version(host.grant().target(),text);
                else if(!R8NativeLinkPreparation.hasMapOption(host.grant().target(),text))return failure(State.FAILED,observed,cause,"Actual installed linker help lacks the adopted map option");
            }catch(RuntimeException unavailable){
                // execute may have issued START. Any lost receipt prevents another probe or a substitute command.
                boolean knownComplete=observed.size()>0&&observed.get(observed.size()-1).actual().terminal().equals(cause)&&observed.get(observed.size()-1).actual().effect()==R8GuardChannel.Effect.COMPLETED;
                State state=!attempted?State.BLOCKED:knownComplete&&unavailable instanceof AicException a&&a.code().equals("E_LINK")?State.FAILED:State.UNKNOWN;
                return failure(state,observed,cause,unavailable.getMessage());
            }
        }
        require(observed.size()==2,"Exact qualification observation population differs");
        ToolWitness witness=new ToolWitness(host,program,executable,observed.get(0),observed.get(1));
        return new Qualification(State.QUALIFIED,witness,observed,cause,"Actual guarded version and map-option probes observed and settled");
    }
    private static Prepared prepare(R8EvidenceStore store,R8NativeProcessClient client,R8StageJournal.Operation operation,HostInputs host,
                                    R8HostProviders.ApprovedProgram program,ContentRef target,ProbeGrant grant,String actor,String prefix){
        List<String> argv=List.of(program.executionPath().toString(),grant.argument());
        ContentRef payload=store.putNativeToolQualification(prefix+"-payload",Json.obj("kind","NATIVE_TOOL_QUALIFICATION","identity",store.identity().wire(),"program_sha256",program.file().sha256(),"argv",argv));
        var launch=new R8HostProviders.Launch(store.identity().runId(),grant.operationId(),R8HostProviders.LaunchKind.LINK_TOOL,R8ExecutionGuard.Domain.COMPILER,
                program.file(),program.executionPath(),host.nativeArchitecture(),List.of(grant.argument()),grant.workingDirectory(),null,
                outputPath(grant,grant.stdout()),outputPath(grant,grant.stderr()),grant.environment(),grant.approvedRoot(),Set.of(),grant.wallMs(),grant.cpuMs(),grant.rssBytes(),grant.processLimit(),grant.outputLimit(),grant.macIsolation());
        List<ContentRef> roots=rootRefs(store,grant.roots());
        ContentRef reserved=client.propose(prefix+"-proposal",operation.id(),launch,grant.roots(),List.of(grant.stdout(),grant.stderr()),grant.counters(),Map.of());
        var action=new R8NativeProcessClient.Plan(grant.operationId(),actor,operation.attemptId(),R8EffectBroker.Operation.LINK,payload,target,reserved,
                ContentRef.notCreated("Linker qualification has LINK/root scope and no separately invoked native service"),roots,grant.controls(),grant.expiry());
        return new Prepared(grant,action,prefix);
    }
    private static void preflight(R8EvidenceStore store,HostInputs host,R8HostProviders.ApprovedProgram program,ProbeGrant p){
        R8Policy.Grant grant=host.grant();R8Budget.Profile budget=grant.profile();deadline(p);
        require(!p.expiry().isAfter(grant.expiry()),"Qualification expires beyond actual authorization");
        require(p.workingDirectory().startsWith(p.approvedRoot()),"Actual linker work directory escapes guarded probe root");
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,p.approvedRoot(),true);grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,p.workingDirectory(),true);
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,outputPath(p,p.stdout()),false);grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,outputPath(p,p.stderr()),false);
        require(!p.roots().isEmpty()&&p.controls().size()==new HashSet<>(p.controls()).size()&&!p.controls().isEmpty(),"Actual qualification root/control scope unavailable");
        for(RootNeed root:p.roots())grant.requireRoot(root.access(),root.path(),root.existing());rootRefs(store,p.roots());
        require(p.roots().stream().anyMatch(r->r.access()==R8Policy.RootAccess.CREATE_PRIVATE&&r.existing()&&p.approvedRoot().startsWith(r.path())),"Actual private output root lacks declared guarded root need");
        require(p.wallMs()<=Math.min(budget.cap("compile_wall_time"),budget.stageCap("per_stage_wall",R8Product.Stage.LINK))&&p.cpuMs()<=Math.min(budget.cap("compile_cpu_time"),budget.stageCap("per_stage_cpu",R8Product.Stage.LINK))&&p.rssBytes()<=Math.min(budget.cap("compile_peak_memory"),budget.stageCap("per_stage_memory",R8Product.Stage.LINK))&&p.processLimit()<=budget.cap("process_tree_limit"),"Actual qualification process bounds exceed LINK profile");
        long extent=Math.addExact(p.stdout().extent(),p.stderr().extent()),writes=Math.addExact(p.stdout().writes(),p.stderr().writes());
        for(Output output:List.of(p.stdout(),p.stderr()))require(output.entries()==1&&output.extent()<=budget.cap("per_file_bytes")&&output.extent()<=budget.cap("artifact_bytes")&&output.writes()>=output.extent(),"Actual raw qualification stream slot bounds differ");
        require(p.outputLimit()<=Math.min(budget.cap("io_bytes"),Math.addExact(budget.cap("stdout_bytes"),budget.cap("stderr_bytes")))&&extent<=p.outputLimit(),"Qualification stream capacity exceeds actual guard output bound");
        Map<String,Long> required=Map.of("stdout_bytes",p.stdout().extent(),"stderr_bytes",p.stderr().extent(),"io_bytes",extent,"total_artifact_bytes",extent,"filesystem_write_bytes",writes);
        require(!p.counters().containsKey("total_file_count")&&!p.counters().containsKey("per_path_file_count"),"File creation is accounted by exact guarded output slots");
        p.counters().forEach((field,amount)->require(amount>=0&&amount<=budget.cap(field),"Qualification counter bound exceeds actual profile: "+field));
        required.forEach((field,amount)->require(p.counters().containsKey(field)&&p.counters().get(field)>=amount,"Actual qualification reservation lacks counter capacity: "+field));
        if(grant.host()==R8Product.Host.MACOS)require(p.macIsolation()!=null&&p.macIsolation().approvedRoot().equals(p.approvedRoot())&&p.macIsolation().executableSha256().equals(program.file().sha256()),"Actual Darwin qualification isolation binding differs");
    }
    private static void distinctOutputs(R8EvidenceStore store,ProbeGrant first,ProbeGrant second,String prefix){
        Set<Path> paths=new HashSet<>();Set<String> ids=new HashSet<>();for(ContentRef ref:store.references())if(ref.present())ids.add(ref.artifactId());
        for(String suffix:List.of("-version-payload","-version-proposal","-options-payload","-options-proposal"))require(ids.add(prefix+suffix),"Actual qualification metadata artifact ID already used");
        for(ProbeGrant probe:List.of(first,second))for(Output output:List.of(probe.stdout(),probe.stderr()))require(paths.add(outputPath(probe,output))&&ids.add(output.artifactId()),"Qualification output path/identity repeated or previously retained");
    }
    private static List<ContentRef> rootRefs(R8EvidenceStore store,List<RootNeed> roots){
        Map<R8GuardChannel.Ref,ContentRef> resolved=new LinkedHashMap<>();for(RootNeed root:roots){
            if(resolved.containsKey(root.scope()))continue;ContentRef match=store.references().stream().filter(ContentRef::present).filter(ref->ref.artifactId().equals(root.scope().artifactId())&&store.guardRef(ref).equals(root.scope())).findFirst().orElseThrow(()->invalid("Root need lacks actual registered scope reference"));
            store.verifyPresent(match);resolved.put(root.scope(),match);
        }return List.copyOf(resolved.values());
    }
    static void recordEvents(R8StageJournal journal,R8StageJournal.Operation operation,R8NativeProcessClient.Result actual){
        journal.event(operation,R8StageJournal.EventKind.RESOURCE_RESERVED,actual.reservation());
        journal.event(operation,R8StageJournal.EventKind.EFFECT_OBSERVED,actual.terminal());
        if(actual.settlement().present())journal.event(operation,R8StageJournal.EventKind.RESOURCE_RELEASED,actual.settlement());
    }
    private static String rawText(R8EvidenceStore store,HostInputs host,R8HostProviders.ApprovedProgram program,Prepared work,R8NativeProcessClient.Result actual,R8SymbolJson.Checkpoint check){
        for(ContentRef evidence:List.of(actual.action(),actual.reservation(),actual.lease(),actual.start(),actual.terminal(),actual.settlement(),actual.actualOutputRecord()))store.verifyPresent(evidence);
        Map<String,Object> terminal=store.readJson(actual.terminal()),settlement=store.readJson(actual.settlement()),output=store.readJson(actual.actualOutputRecord());
        require("AIC.NativeProcessTerminal/1".equals(terminal.get("schema"))&&"COMPLETED".equals(terminal.get("effect"))&&"COMPLETE".equals(terminal.get("guard_status"))&&Boolean.TRUE.equals(terminal.get("started"))&&terminal.get("observed_exit_code") instanceof Number&&work.grant().operationId().equals(terminal.get("operation_id"))&&store.identity().runId().equals(terminal.get("run_id"))&&program.file().sha256().equals(terminal.get("actual_program_sha256"))&&host.providerId().equals(terminal.get("provider_id"))&&List.of(program.executionPath().toString(),work.grant().argument()).equals(terminal.get("actual_argv")),"Actual qualification terminal scope differs");
        Map<String,Object> environment=new LinkedHashMap<>();work.grant().environment().forEach((key,value)->environment.put(key,Archive.sha256(value.getBytes(StandardCharsets.UTF_8))));
        require(work.grant().workingDirectory().toString().equals(terminal.get("working_directory"))&&environment.equals(terminal.get("environment_value_hashes")),"Actual qualification environment/work directory differs");
        require("SETTLED".equals(settlement.get("state"))&&!Boolean.TRUE.equals(settlement.get("unknown"))&&Objects.equals(terminal.get("lease_id"),settlement.get("lease_id")),"Actual qualification settlement unavailable");
        require("AIC.NativeProcessResult/1".equals(output.get("schema"))&&Objects.equals(terminal.get("lease_id"),output.get("lease_id"))&&store.guardRef(actual.terminal()).wire().equals(output.get("terminal_ref"))&&Json.array(output.get("outputs")).size()==2,"Actual qualification output record scope differs");
        require(actual.outputs().keySet().equals(Set.of(work.grant().stdout().slot(),work.grant().stderr().slot())),"Actual qualification raw output population differs");StringBuilder text=new StringBuilder();
        for(Output expected:List.of(work.grant().stdout(),work.grant().stderr())){
            check.check();ContentRef raw=actual.outputs().get(expected.slot());store.verifyPresent(raw);require(raw.artifactId().equals(expected.artifactId())&&raw.sizeBytes()<=expected.extent()&&expected.mediaType().equals(raw.mediaType())&&Json.array(output.get("outputs")).stream().map(Json::object).anyMatch(row->expected.slot().equals(row.get("slot"))&&store.guardRef(raw).wire().equals(row.get("ref"))),"Actual qualification stream differs from reserved slot and protected readback");
            text.append(new String(store.readVerified(raw),StandardCharsets.UTF_8)).append('\n');
        }
        return text.toString();
    }
    private static void active(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,R8SymbolJson.Checkpoint check){check.check();store.checkpointGuarded();var view=journal.view(operation);require(operation.stage()==R8Product.Stage.LINK&&Set.of(R8StageJournal.Status.READY,R8StageJournal.Status.RUNNING).contains(view.status()),"Actual admitted LINK operation required for native qualification");store.verifyPresent(view.latestStageRef());}
    private static void deadline(ProbeGrant p){if(!Instant.now().isBefore(p.expiry())||p.startDeadline()-System.nanoTime()<=0||p.terminalDeadline()-System.nanoTime()<=0)throw new AicException("E_DEADLINE","Native qualification deadline expired before START");}
    private static Path outputPath(ProbeGrant p,Output output){Path slot=Path.of(output.slot());require(!slot.isAbsolute()&&slot.getNameCount()==1&&slot.equals(slot.normalize())&&!slot.toString().equals(".")&&!slot.toString().equals(".."),"Actual qualification output slot is not a single relative name");Path result=p.approvedRoot().resolve(slot).normalize();require(p.approvedRoot().equals(result.getParent()),"Actual qualification output escapes approved root");return result;}
    private static Qualification failure(State state,List<Probe> observed,ContentRef cause,String diagnostic){return new Qualification(state,null,observed,cause,diagnostic==null||diagnostic.isBlank()?"Actual linker qualification unavailable":diagnostic);}
    private static void path(Path path){require(path!=null&&path.isAbsolute()&&path.equals(path.normalize()),"Exact native qualification path required");}
    private static void text(String value){require(value!=null&&!value.isBlank()&&value.indexOf(0)<0,"Actual qualification identity/argument unavailable");}
    private static AicException invalid(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private static void require(boolean ok,String message){if(!ok)throw invalid(message);}
}
