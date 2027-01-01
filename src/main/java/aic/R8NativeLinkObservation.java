package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8Product.ArtifactKind;
import aic.R8Product.Target;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Reconciles the admitted command and actual settled files with an independent linked-image reader. */
final class R8NativeLinkObservation {
    record Structure(ContentRef image,ContentRef map,ContentRef observation,ContentRef dependencies,ContentRef invocation){ }
    private R8NativeLinkObservation(){ }
    private static AicException invalid(String reason){return new AicException("E_LINK",reason);}
    private static void require(boolean condition,String reason){if(!condition)throw invalid(reason);}
    private static void same(Object expected,Object actual,String detail){require(Objects.equals(expected,actual),detail);}
    private static boolean windows(Target target){return target==Target.T_WX||target==Target.T_WA;}
    private static boolean elf(Target target){return target==Target.T_LX||target==Target.T_LA||target==Target.T_LR;}
    private static ContentRef retain(R8EvidenceStore store,R8Budget.Profile budget,String id,Object value){return store.putBytes(id,"application/json",Json.canonicalBytes(value,budget.cap("per_file_bytes")));}
    static Structure inspect(R8EvidenceStore store,R8NativeLinkCommand.Command command,ContentRef plan,R8NativeProcessClient.Result actual,
                             List<R8NativeDependencyClosure.LockedImage> dependencies,ContentRef actualStage,R8Budget.Profile budget,String prefix,R8SymbolJson.Checkpoint check){
        check.check();store.checkpointGuarded();store.verifyPresent(plan);store.verifyPresent(actualStage);Map<String,Object> planned=store.readJson(plan);
        R8Schema.ofAsset(R8NativeLinkCommand.SCHEMA).validate("LinkPlan",planned);same(command.argv(),planned.get("argv"),"Actual native link command differs from retained link plan");
        same(command.target().id,Json.object(planned.get("target_profile")).get("id"),"Actual native link target differs");same(command.kind().name(),planned.get("artifact_kind"),"Actual native link artifact kind differs");
        Map<String,Object> artifactProfile=R8NativeLinkCommand.artifactProfile(command.target(),command.kind());
        Map<String,Object> action=store.readJson(actual.action());same(store.guardRef(plan).wire(),action.get("typed_payload_ref"),"Actual native effect was not admitted for this link plan");
        require(actual.effect()==R8GuardChannel.Effect.COMPLETED&&actual.actualOutputRecord().present(),"Actual native linker has no complete settled output");
        Map<String,Object> terminal=store.readJson(actual.terminal());same("AIC.NativeProcessTerminal/1",terminal.get("schema"),"Actual native process terminal schema differs");same("COMPLETE",terminal.get("guard_status"),"Actual native linker guard did not complete");same(true,terminal.get("started"),"Actual linker start unobserved");
        require(terminal.get("observed_exit_code") instanceof Number exit&&exit.longValue()==0&&exit.doubleValue()==0.0,"Actual native linker returned unsuccessful or unknown status");
        same(command.argv(),terminal.get("actual_argv"),"Actual executed native linker arguments differ");same(command.tool().executableBytes().sha256(),terminal.get("actual_program_sha256"),"Actual native linker executable bytes differ");
        ContentRef image=actual.outputs().get(command.destination().getFileName().toString()),map=actual.outputs().get(command.mapDestination().getFileName().toString());
        require(image!=null&&map!=null&&!image.equals(map),"Actual native image or linker map output is missing");store.verifyPresent(image);store.verifyPresent(map);
        R8NativeDependencyClosure.Result closure=R8NativeDependencyClosure.inspect(store,command.target(),command.kind(),image,dependencies,budget,prefix+"-dependencies",check);
        verifyLoaderAndExports(command,closure.imageObservation());
        ContentRef observation=retain(store,budget,prefix+"-image-observation",Json.obj("kind","NativeLinkedImageObservation","target_artifact_profile",artifactProfile,"link_plan_ref",plan.wire(),"image_ref",image.wire(),"link_map_ref",map.wire(),"actual_terminal_ref",actual.terminal().wire(),"actual_settlement_ref",actual.settlement().wire(),"actual_output_record_ref",actual.actualOutputRecord().wire(),"actual_dependency_closure_ref",closure.evidence().wire(),"actual_observation",closure.imageObservation()));
        ContentRef invocation=retainInvocation(store,command,actual,actualStage,budget,prefix);
        return new Structure(image,map,observation,closure.evidence(),invocation);
    }
    static ContentRef retainInvocation(R8EvidenceStore store,R8NativeLinkCommand.Command command,R8NativeProcessClient.Result actual,ContentRef actualStage,R8Budget.Profile budget,String prefix){
        store.verifyPresent(actualStage);Map<String,Object> terminal=store.readJson(actual.terminal());same("AIC.NativeProcessTerminal/1",terminal.get("schema"),"Actual native tool terminal occurrence unavailable");same(command.argv(),terminal.get("actual_argv"),"Actual native tool argv differs");same(command.tool().executableBytes().sha256(),terminal.get("actual_program_sha256"),"Actual native tool executable differs");
        Map<String,Object> tool=store.readJson(command.tool().identity());R8Schema.ofAsset(R8EvidenceStore.EVIDENCE_SCHEMA).validate("ToolIdentity",tool);
        same(command.tool().executableBytes().wire(),tool.get("binary"),"Actual D19 tool identity binary differs");
        ContentRef env=retain(store,budget,prefix+"-environment",Json.obj("actual_terminal_ref",actual.terminal().wire(),"working_directory",terminal.get("working_directory"),"environment_value_hashes",terminal.get("environment_value_hashes"),"provider_id",terminal.get("provider_id")));
        List<ContentRef> inputs=new ArrayList<>();for(R8NativeLinkCommand.Input input:command.orderedInputs())inputs.add(input.artifact());if(command.startup().exportFile()!=null)inputs.add(command.startup().exportFile().artifact());
        return store.putJson(prefix+"-invocation",R8EvidenceStore.EVIDENCE_SCHEMA,"ToolInvocation",Json.obj("invocation_id",terminal.get("operation_id"),"tool",tool,"argv",command.argv(),"working_directory",R8EvidenceStore.known(terminal.get("working_directory")),"input_refs",inputs.stream().map(ContentRef::wire).toList(),"output_refs",actual.outputs().values().stream().map(ContentRef::wire).toList(),"environment_ref",env.wire(),"stage_ref",actualStage.wire()));
    }
    private static void verifyLoaderAndExports(R8NativeLinkCommand.Command command,Map<String,Object> image){
        Target target=command.target();boolean shared=command.kind()==ArtifactKind.SHARED_LIBRARY;
        Map<String,Object> loader=Json.object(image.get("loader"));
        if(elf(target)){
            Map<String,Object> row=R8NativeLinkCommand.artifactProfile(target,command.kind());
            Object interpreter=Json.object(row.get("target_specific_args")).get("interpreter");same(shared?null:interpreter,loader.get("interpreter"),"Native ELF interpreter differs from frozen target");
            require(loader.get("rpath")==null&&loader.get("runpath")==null,"Native ELF image contains ambient dynamic search path");if(shared)same(command.startup().imageName(),loader.get("soname"),"Native ELF SONAME differs");
        }else if(windows(target)){
            if(shared){Object name=loader.get("export_library");require(name==null&&command.startup().exports().isEmpty()||name instanceof String actual&&command.startup().imageName().toLowerCase(Locale.ROOT).equals(actual.toLowerCase(Locale.ROOT)),"Native PE export library identity differs");}
        }else{
            require(Json.array(loader.get("rpaths")).isEmpty(),"Native Mach-O image contains an unapproved runtime search path");
            if(shared)same(command.startup().imageName(),loader.get("install_name"),"Native Mach-O install name differs");
        }
        List<Map<String,Object>> observed=new ArrayList<>();Set<String> versionNodes=new LinkedHashSet<>();
        if(elf(target))for(Object definition:Json.array(loader.getOrDefault("version_definitions",List.of()))){List<Object> names=Json.array(Json.object(definition).get("names"));if(!names.isEmpty())versionNodes.add(Json.text(names.get(0)));}
        for(Object value:Json.array(image.get("exports"))){Map<String,Object> row=Json.object(value);
            // A native ELF version-definition ABS marker is independently identified separately from a public function/data symbol.
            if(elf(target)&&"65521".equals(row.get("section_index"))&&"0".equals(row.get("value"))&&"0".equals(row.get("size"))&&versionNodes.contains(row.get("name")))continue;
            observed.add(row);
        }
        List<Map<String,Object>> remaining=new ArrayList<>(observed);
        for(R8NativeLinkCommand.Export expected:command.startup().exports()){
            List<Map<String,Object>> matching=remaining.stream().filter(row->{
                if(windows(target)){Object name=row.get("name");return Objects.equals(expected.noName()?null:expected.name(),name)&&(expected.ordinal()==null||Integer.toString(expected.ordinal()).equals(row.get("ordinal")))&&row.get("forwarder")==null;}
                if(elf(target))return expected.name().equals(row.get("name"))&&Objects.equals(expected.version(),row.get("version"));
                if(expected.machReexport())return exactMachReexport(row,expected,loader);
                return expected.name().equals(row.get("name"))&&row.get("provider")==null&&row.get("resolver")==null;
            }).toList();require(matching.size()==1,"Native public export absent or ambiguous: "+expected.name());remaining.remove(matching.get(0));
        }
        require(remaining.isEmpty(),"Native image exposes symbols outside the exact approved export declarations");
    }
    private static boolean exactMachReexport(Map<String,Object> row,R8NativeLinkCommand.Export expected,Map<String,Object> loader){
        if(!expected.name().equals(row.get("name"))||!expected.providerInstallName().equals(row.get("provider"))
                ||!expected.providerName().equals(row.get("import_name"))||row.get("resolver")!=null
                ||!(row.get("provider_ordinal") instanceof String ordinal)||!ordinal.matches("[1-9][0-9]*"))return false;
        int index;try{index=Integer.parseInt(ordinal)-1;}catch(NumberFormatException failure){return false;}
        List<Object> dependencies=Json.array(loader.getOrDefault("dependency_commands",List.of()));
        if(index<0||index>=dependencies.size())return false;
        Map<String,Object> dependency=Json.object(dependencies.get(index));
        return ordinal.equals(dependency.get("ordinal"))&&expected.providerInstallName().equals(dependency.get("name"));
    }
}
