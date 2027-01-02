package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8Product.ArtifactKind;
import aic.R8Product.Target;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** D15 exact native linker arguments and explicit export files from the adopted target rows. */
final class R8NativeLinkCommand {
    static final String SCHEMA="DP15_NativeContracts.candidate.schema.json";
    private static final String TABLE="DP15_FinalTargetArtifactBindings.jsonl";
    private R8NativeLinkCommand(){ }
    private static AicException invalid(String detail){return new AicException("E_LINK",detail);}
    private static void require(boolean value,String detail){if(!value)throw invalid(detail);}
    private static void same(Object expected,Object actual,String detail){require(Objects.equals(expected,actual),detail);}
    private static void fact(boolean value,String detail){if(!value)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    private static final class TargetArtifactProfiles {
        private static final Map<String,Map<String,Object>> ALL=load();
        private static Map<String,Map<String,Object>> load(){
            List<Map<String,Object>> rows=R8Product.current().linesAsset(TABLE);
            Map<String,Map<String,Object>> profiles=new LinkedHashMap<>();
            for(Map<String,Object> row:rows){
                Target target=Target.from(Json.text(row.get("target")));
                ArtifactKind kind;
                try{kind=ArtifactKind.valueOf(Json.text(row.get("artifact_kind")));}
                catch(IllegalArgumentException failure){throw invalid("Unregistered DP15 target artifact kind");}
                String id=target.id+"/"+kind.name();same(id,row.get("id"),"DP15 target artifact profile identity differs");
                same(switch(kind){case OBJECT->"INTERNAL_OBJECT";case STATIC_LIBRARY->"INTERNAL_STATIC_ARCHIVE";case EXE,SHARED_LIBRARY->"OS_NATIVE_LINKER";},
                        row.get("link_mode"),"DP15 target artifact link mode differs");
                same(switch(kind){case OBJECT->"OBJECT_CONSUMER";case STATIC_LIBRARY->"STATIC_LIBRARY_CONSUMER";case EXE->"EXE";case SHARED_LIBRARY->"SHARED_LIBRARY_CONSUMER";},
                        row.get("RunAdmission_artifact_kind"),"DP15 run admission artifact mapping differs");
                require(row.get("profile_version") instanceof String version&&!version.isBlank(),"DP15 target artifact profile version is unavailable");
                Map<String,Object> format=Json.object(row.get("format"));require(format.get("family") instanceof String family&&!family.isBlank(),"DP15 target object format is unavailable");
                same(expectedFormatFamily(target,kind),format.get("family"),"DP15 target artifact format family differs from its target and artifact kind");
                Map<String,Object> abi=Json.object(row.get("abi_ref")),wireAbi=Json.object(row.get("wire_abi_ref"));
                same("DP09-ABI-"+target.id,abi.get("id"),"DP15 target ABI reference differs");same("DP09-ABI-"+target.id,wireAbi.get("id"),"DP15 target wire ABI reference differs");
                require(row.get("target_specific_args") instanceof Map<?,?>&&row.get("candidate_native_link_argv") instanceof List<?>,"DP15 target-specific linker profile is incomplete");
                require(row.get("build_route") instanceof String buildRoute&&!buildRoute.isBlank()
                        &&row.get("native_consumer_route") instanceof String consumerRoute&&!consumerRoute.isBlank(),
                        "DP15 artifact build or native consumer route is unavailable");
                require(row.get("witness_required") instanceof List<?> witness&&!witness.isEmpty(),"DP15 artifact native observation requirements are unavailable");
                require(row.get("preflight") instanceof String preflight&&!preflight.isBlank()
                        &&row.get("preflight_policy") instanceof String policy&&!policy.isBlank(),"DP15 artifact preflight contract is unavailable");
                same("NOT_RUN",row.get("quality"),"DP15 artifact profile quality state was changed during construction");
                same("UNKNOWN",row.get("native_witness"),"DP15 native witness state was changed during construction");
                require(profiles.putIfAbsent(id,java.util.Collections.unmodifiableMap(new LinkedHashMap<>(row)))==null,"Duplicate DP15 target artifact profile");
            }
            Set<String> expected=new LinkedHashSet<>();for(Target target:Target.values())for(ArtifactKind kind:ArtifactKind.values())expected.add(target.id+"/"+kind.name());
            require(profiles.keySet().equals(expected),"DP15 target artifact profile matrix is incomplete or contains an extra profile");
            return Map.copyOf(profiles);
        }
    }
    private static String expectedFormatFamily(Target target,ArtifactKind kind){
        return switch(kind){
            case OBJECT -> switch(target){
                case T_LX,T_LA,T_LR -> "ELF64";
                case T_WX,T_WA -> "COFF";
                case T_MX,T_MA -> "MACH_O64";
            };
            case STATIC_LIBRARY -> switch(target){
                case T_LX,T_LA,T_LR -> "SYSTEM_V_AR";
                case T_WX,T_WA -> "COFF_ARCHIVE";
                case T_MX,T_MA -> "DARWIN_BSD_AR";
            };
            case EXE,SHARED_LIBRARY -> switch(target){
                case T_LX,T_LA,T_LR -> "ELF64";
                case T_WX,T_WA -> "PE32_PLUS";
                case T_MX,T_MA -> "MACH_O64";
            };
        };
    }
    private static String expectedObjectReaderFormat(Target target){
        return switch(target){
            case T_LX,T_LA,T_LR -> "ELF64_RELA";
            case T_WX,T_WA -> "COFF";
            case T_MX,T_MA -> "MACHO64";
        };
    }
    private static boolean admittedArchiveReaderFormat(Target target,Object observed){
        if(!(observed instanceof String format))return false;
        return switch(target){
            case T_LX,T_LA,T_LR -> Set.of("ELF_SVR4_GNU","ELF_SVR4_GNU_SYM64").contains(format);
            case T_WX,T_WA -> Set.of("COFF_DUAL_LINKER","COFF_DUAL_LINKER_IMPORT_DEPENDENCY").contains(format);
            case T_MX,T_MA -> Set.of("MACH_BSD_ALIGNED","MACH_BSD_ALIGNED_RANLIB64").contains(format);
        };
    }
    static Map<String,Object> artifactProfile(Target target,ArtifactKind kind){
        Objects.requireNonNull(target);Objects.requireNonNull(kind);
        Map<String,Object> profile=TargetArtifactProfiles.ALL.get(target.id+"/"+kind.name());
        require(profile!=null,"DP15 target artifact profile is not registered");
        return profile;
    }
    private static String path(Path value){require(value!=null&&value.isAbsolute()&&value.equals(value.normalize()),"Native linker path must be absolute and normalized");String result=value.toString();require(result.indexOf(0)<0,"NUL in native linker path");return result;}
    private static String atom(String value){require(value!=null&&!value.isBlank()&&value.codePoints().noneMatch(Character::isISOControl),"Invalid exact native linker symbol or image identity");return value;}

    record Input(String id,String role,ContentRef artifact,Path argumentPath,ContentRef pathBinding){
        Input{
            atom(id);require(Set.of("OBJECT","ARCHIVE","RUNTIME_OBJECT","CRT","LOCKED_LIBRARY","IMPORT_LIBRARY","SDK_STUB","EXPORT_MAP").contains(role),"Unregistered native linker input role");
            Objects.requireNonNull(artifact);Objects.requireNonNull(pathBinding);path(argumentPath);
        }
        Map<String,Object> wire(){return Json.obj("input_id",id,"role",role,"artifact_ref",artifact.wire(),"argument_path",path(argumentPath),"actual_path_binding_ref",pathBinding.wire());}
    }
    record Tool(Path executable,ContentRef identity,ContentRef executableBytes,ContentRef actualQualification){
        Tool{path(executable);Objects.requireNonNull(identity);Objects.requireNonNull(executableBytes);Objects.requireNonNull(actualQualification);}
    }
    record Export(String name,String targetName,String version,Integer ordinal,boolean noName,ContentRef actualDeclaration,
                  String nativeArtifactFormat,String providerName,String providerDependencyId,String providerInstallName,String declarationId,
                  String exportKind){
        Export{
            atom(name);atom(targetName);if(version!=null)atom(version);Objects.requireNonNull(actualDeclaration);
            require(Set.of("CODE","DATA","TLS").contains(exportKind),"Native export lacks its exact code, data, or TLS kind");
            require(ordinal==null||ordinal>0&&ordinal<=65535,"Native exported ordinal outside exact PE range");require(!noName||ordinal!=null,"NONAME export lacks actual ordinal");
            require((nativeArtifactFormat==null)==(providerName==null)&&(providerName==null)==(providerDependencyId==null)
                    &&(providerDependencyId==null)==(providerInstallName==null)&&(providerInstallName==null)==(declarationId==null),
                    "Native artifact re-export identity is partial");
            require(nativeArtifactFormat==null||Set.of("PE_FORWARDER","MACHO_REEXPORT").contains(nativeArtifactFormat),"Unsupported native artifact re-export format");
            if(providerName!=null){atom(providerName);atom(providerInstallName);atom(declarationId);}
        }
        boolean nativeArtifactReexport(){return nativeArtifactFormat!=null;}
        boolean peForwarder(){return "PE_FORWARDER".equals(nativeArtifactFormat);}
        boolean machReexport(){return "MACHO_REEXPORT".equals(nativeArtifactFormat);}
        Map<String,Object> wire(){return Json.obj("name",name,"target_name",targetName,"version",version,"ordinal",ordinal==null?null:Integer.toString(ordinal),"noname",noName,"export_kind",exportKind,
                "declaration_ref",actualDeclaration.wire(),"native_artifact_format",nativeArtifactFormat,"provider_name",providerName,
                "provider_dependency_id",providerDependencyId,"provider_install_name",providerInstallName,"declared_export_id",declarationId);}
    }
    record Startup(String entry,String imageName,Path sdkRoot,ContentRef sdkIdentity,ContentRef loaderIdentity,
                   ContentRef startupAndExport,List<Export> exports,Input exportFile){
        Startup{if(entry!=null)atom(entry);if(imageName!=null)atom(imageName);if(sdkRoot!=null)path(sdkRoot);for(ContentRef ref:List.of(sdkIdentity,loaderIdentity,startupAndExport))Objects.requireNonNull(ref);exports=List.copyOf(exports);}
    }
    record Command(Target target,ArtifactKind kind,Tool tool,List<String> arguments,List<Input> orderedInputs,Startup startup,Path destination,Path mapDestination){
        Command{arguments=List.copyOf(arguments);orderedInputs=List.copyOf(orderedInputs);path(destination);path(mapDestination);require(!destination.equals(mapDestination),"Native image and contribution map require distinct output slots");}
        List<String> argv(){List<String> all=new ArrayList<>();all.add(path(tool.executable()));all.addAll(arguments);return List.copyOf(all);}
    }
    record LinkEvidence(ContentRef dependencyLock,ContentRef ordersAndSymbols,ContentRef sectionPlan,ContentRef relocations,ContentRef runtimeRegistry,
                        Map<String,Object> resourceProfile,ContentRef authorization,ContentRef guardProof){
        LinkEvidence{for(ContentRef ref:List.of(dependencyLock,ordersAndSymbols,sectionPlan,relocations,runtimeRegistry,authorization,guardProof))Objects.requireNonNull(ref);resourceProfile=Map.copyOf(resourceProfile);}
    }

    private static byte[] verifyCurrentInput(R8EvidenceStore store,Input input){
        store.verifyPresent(input.artifact());Map<String,Object> binding=store.readJson(input.pathBinding());
        require("LINK_INPUT_PATH".equals(binding.get("kind"))&&input.artifact().wire().equals(binding.get("source_ref"))&&path(input.argumentPath()).equals(binding.get("execution_path")),"Actual native linker input path binding differs from locked artifact");
        ContentRef actual=ContentRef.read(binding.get("actual_file_observation_ref"));store.verifyPresent(actual);
        Map<String,Object> readback=store.readJson(actual);require("ACTUAL_LINK_INPUT_FILE_READBACK".equals(readback.get("kind"))&&input.artifact().wire().equals(readback.get("source_ref")),"Actual native linker input readback is not bound to its locked artifact");
        Map<String,Object> file=Json.object(readback.get("actual_file"));Path observedPath=Path.of(Json.text(file.get("physical_path")));
        String fileIdentity=Json.text(file.get("file_identity")),rootIdentity=Json.text(file.get("root_identity"));
        require(path(observedPath).equals(path(input.argumentPath()))&&!fileIdentity.isBlank()&&!rootIdentity.isBlank()
                &&R8Budget.unsigned(file.get("size_bytes"))==input.artifact().sizeBytes()
                &&input.artifact().sha256().equals(file.get("sha256")),"Actual native linker input file observation differs from its exact locked path, identity, extent, or bytes");
        store.checkpointGuarded();String currentIdentity=R8FileIdentity.identity(observedPath);
        byte[] currentBytes=R8FileIdentity.read(observedPath,input.artifact().sizeBytes());
        require(fileIdentity.equals(currentIdentity)&&currentBytes.length==input.artifact().sizeBytes()
                &&input.artifact().sha256().equals(Archive.sha256(currentBytes))
                &&fileIdentity.equals(R8FileIdentity.identity(observedPath)),
                "Actual native linker input changed after its retained readback or differs from locked bytes");
        store.checkpointGuarded();
        return currentBytes;
    }
    static void verifyCurrentInputs(R8EvidenceStore store,Command command){
        for(Input input:command.orderedInputs())verifyCurrentInput(store,input);
        if(command.startup().exportFile()!=null)verifyCurrentInput(store,command.startup().exportFile());
    }
    private static void verifyInput(R8EvidenceStore store,Input input,Target target){
        byte[] currentBytes=verifyCurrentInput(store,input);
        if(input.role().equals("OBJECT")||input.role().equals("RUNTIME_OBJECT")){
            Map<String,Object> observed=switch(target){
                case T_LX,T_LA,T_LR->R8Elf64Object.read(target,currentBytes,input.artifact().sizeBytes(),store::checkpointGuarded);
                case T_WX,T_WA->R8CoffObject.read(target,currentBytes,input.artifact().sizeBytes(),store::checkpointGuarded);
                case T_MX,T_MA->R8MachO64Object.read(target,currentBytes,input.artifact().sizeBytes(),store::checkpointGuarded);
            };
            same(target.id,observed.get("target"),"Actual generated object does not match selected DP15 target profile");
            same(expectedObjectReaderFormat(target),observed.get("format"),"Actual generated object reader format differs from its selected DP15 target profile");
        }else if(input.role().equals("ARCHIVE")){
            Map<String,Object> observed=R8NativeArchive.read(target,currentBytes,input.artifact().sizeBytes(),store::checkpointGuarded);
            same(target.id,observed.get("target"),"Actual static archive does not match selected DP15 target profile");
            require(admittedArchiveReaderFormat(target,observed.get("format_profile")),"Actual static archive reader format differs from its selected DP15 target profile");
        }else if(input.role().equals("IMPORT_LIBRARY")){
            require(target==Target.T_WX||target==Target.T_WA,"Actual import library is assigned to a non-PE target");
            Map<String,Object> observed=R8NativeArchive.read(target,currentBytes,input.artifact().sizeBytes(),store::checkpointGuarded);
            same(target.id,observed.get("target"),"Actual PE import library does not match selected DP15 target profile");
            same("COFF_DUAL_LINKER_IMPORT_DEPENDENCY",observed.get("format"),"Actual PE import library lacks the exact dual-index import archive profile");
            require(Json.array(observed.get("members")).stream().map(Json::object).allMatch(member->"SHORT_IMPORT".equals(member.get("member_kind"))),
                    "Actual PE import library contains a non-import member");
        }
    }
    private static void verifyTool(R8EvidenceStore store,Tool tool,Target target){
        store.verifyPresent(tool.identity());store.verifyPresent(tool.executableBytes());Map<String,Object> identity=store.readJson(tool.identity());
        R8Schema.ofAsset(R8EvidenceStore.EVIDENCE_SCHEMA).validate("ToolIdentity",identity);Map<String,Object> identityPath=Json.object(identity.get("path")),identityVersion=Json.object(identity.get("version"));
        Map<String,Object> proof=store.readJson(tool.actualQualification());
        fact("ADMITTED_NATIVE_LINKER".equals(proof.get("kind"))&&target.id.equals(proof.get("target_id"))&&path(tool.executable()).equals(proof.get("execution_path"))&&tool.executableBytes().wire().equals(proof.get("actual_executable_ref")),"Actual installed target linker qualification unavailable");
        fact("KNOWN".equals(identityPath.get("state"))&&path(tool.executable()).equals(identityPath.get("value"))
                &&tool.executableBytes().wire().equals(identity.get("binary")),"Actual native linker identity does not bind its exact path and executable bytes");
        fact("OBSERVED".equals(proof.get("state"))&&proof.get("actual_version") instanceof String version&&!version.isBlank()
                &&"KNOWN".equals(identityVersion.get("state"))&&version.equals(identityVersion.get("value")),"Actual installed linker version has no matching identity observation");
        R8GuardChannel.Ref versionTerminal=R8GuardChannel.Ref.read(proof.get("version_terminal_ref")),versionOutput=R8GuardChannel.Ref.read(proof.get("version_output_record_ref"));
        R8GuardChannel.Ref optionTerminal=R8GuardChannel.Ref.read(proof.get("map_option_terminal_ref")),optionOutput=R8GuardChannel.Ref.read(proof.get("map_option_output_record_ref"));
        fact(!versionTerminal.equals(optionTerminal)&&!versionOutput.equals(optionOutput),"Actual native linker version and option probes are not distinct retained observations");
        store.verifyPresent(ContentRef.read(proof.get("actual_installation_ref")));
    }

    /** Construct only exact approved standard linker flag populations; no source compiler is invoked. */
    static Command create(R8EvidenceStore store,Target target,ArtifactKind kind,Tool tool,List<Input> ordered,Startup startup,Path destination,Path mapDestination){
        require(kind==ArtifactKind.EXE||kind==ArtifactKind.SHARED_LIBRARY,"Native tool link applies only to executable/shared image");
        artifactProfile(target,kind);
        verifyTool(store,tool,target);store.verifyPresent(startup.startupAndExport());
        Set<String> seen=new LinkedHashSet<>();require(!ordered.isEmpty(),"Native link input population is empty");
        for(Input input:ordered){require(seen.add(input.id())&&!input.role().equals("EXPORT_MAP"),"Repeated or invalid actual ordered native input");verifyInput(store,input,target);}
        require(ordered.stream().anyMatch(i->i.role().equals("OBJECT")),"Native link requires actual AICompiler object bytes");
        boolean shared=kind==ArtifactKind.SHARED_LIBRARY,elf=target==Target.T_LX||target==Target.T_LA||target==Target.T_LR,windows=target==Target.T_WX||target==Target.T_WA;
        if(shared){atom(startup.imageName());require(startup.exportFile()!=null&&startup.exportFile().role().equals("EXPORT_MAP")&&seen.add(startup.exportFile().id()),"Shared native image requires distinct exact export file");verifyInput(store,startup.exportFile(),target);byte[] actual=store.readVerified(startup.exportFile().artifact()),required=exportBytes(store,target,startup.imageName(),startup.exports());require(java.util.Arrays.equals(actual,required),"Actual linker export file differs from approved export declarations");}
        else require(startup.exports().isEmpty()&&startup.exportFile()==null,"Executable native link carries unexpected dynamic export declarations");
        if(elf){
            fact(startup.loaderIdentity().present(),"Actual selected ELF loader identity unavailable");store.verifyPresent(startup.loaderIdentity());
            require(shared||"_start".equals(startup.entry()),"Actual PIE startup does not bind exact _start");
        }else if(windows){
            fact(startup.sdkIdentity().present(),"Actual selected Windows SDK/CRT identity unavailable");store.verifyPresent(startup.sdkIdentity());
            require(shared?startup.entry()!=null:"mainCRTStartup".equals(startup.entry()),"Actual Windows startup symbol differs from adopted entry contract");
        }else{
            fact(startup.sdkIdentity().present()&&startup.loaderIdentity().present()&&startup.sdkRoot()!=null,"Actual selected Apple SDK/loader binding unavailable");store.verifyPresent(startup.sdkIdentity());store.verifyPresent(startup.loaderIdentity());
            require(shared||"_main".equals(startup.entry()),"Actual Mach-O startup does not bind exact _main");
        }
        Map<String,Object> qualification=store.readJson(tool.actualQualification());
        List<String> arguments=exactArguments(target,kind,startup.entry(),startup.imageName(),startup.sdkRoot(),startup.exportFile()==null?null:startup.exportFile().argumentPath(),startup.exports(),ordered.stream().map(Input::argumentPath).toList(),destination,mapDestination,qualification);
        return new Command(target,kind,tool,arguments,ordered,startup,destination,mapDestination);
    }

    /** Reconstructed again by the trusted controller from actual retained inputs and installed tool qualification. */
    static List<String> exactArguments(Target target,ArtifactKind kind,String entry,String imageName,Path sdkRoot,Path exports,List<Export> declarations,
                                       List<Path> ordered,Path destination,Path mapDestination,Map<String,Object> qualification){
        require(kind==ArtifactKind.EXE||kind==ArtifactKind.SHARED_LIBRARY,"Native tool link applies only to executable/shared image");
        boolean shared=kind==ArtifactKind.SHARED_LIBRARY,elf=target==Target.T_LX||target==Target.T_LA||target==Target.T_LR,windows=target==Target.T_WX||target==Target.T_WA;
        require(!ordered.isEmpty()&&!destination.equals(mapDestination),"Native link requires exact inputs and distinct outputs");
        if(shared){atom(imageName);path(exports);}else require(exports==null,"Executable link contains an undeclared export file");
        Set<String> reexportIds=new LinkedHashSet<>();
        for(Export declaration:declarations)if(declaration.nativeArtifactReexport()){
            require(shared&&(declaration.peForwarder()?windows:(target==Target.T_MX||target==Target.T_MA))
                    &&reexportIds.add(declaration.declarationId()),"Native artifact re-export does not match its exact shared-library target or repeats a declaration");
            if(declaration.peForwarder())require(declaration.targetName().equals(declaration.providerInstallName()+"."+declaration.providerName()),
                    "PE forwarder target differs from its exact provider module and symbol");
            if(declaration.machReexport())require(declaration.targetName().equals(declaration.providerName()),
                    "Mach-O re-export alias source differs from its exact provider native symbol");
        }
        if(elf)require(shared||"_start".equals(entry),"Actual ELF startup entry differs");else if(windows)require(shared?entry!=null:"mainCRTStartup".equals(entry),"Actual Windows startup entry differs");else{path(sdkRoot);require(shared||"_main".equals(entry),"Actual Mach startup entry differs");}
        Map<String,Object> row=artifactProfile(target,kind);
        require("OS_NATIVE_LINKER".equals(row.get("link_mode")),"Artifact target row has no admitted native linker");Map<String,Object> args=Json.object(row.get("target_specific_args"));
        Map<String,String> values=new LinkedHashMap<>();
        values.put("<output>",path(destination));
        if(elf){values.put("<emulation>",Json.text(args.get("emulation")));values.put("<approved_interpreter>",Json.text(args.get("interpreter")));if(shared){values.put("<approved_name>",imageName);values.put("<exact_exports_file>",path(exports));}}
        else if(windows){values.put("<machine>",Json.text(args.get("machine")));if(shared){values.put("<exact_approved_DLL_CRT_entry>",entry);values.put("<explicit_exports>",path(exports));}}
        else{values.put("<arch>",Json.text(args.get("arch")));values.put("<exact_approved_SDK>",path(sdkRoot));if(shared){values.put("<approved_install_name>",imageName);values.put("<exact_exports_file>",path(exports));}}
        String mapFlag=elf?"-Map=":windows?"/MAP:":"-map";
        String mapFormat=elf?"GNU_LD_MAP/1":windows?"MSVC_LINK_MAP/1":"LD64_MAP/1";
        fact(mapFlag.equals(qualification.get("actual_link_map_option"))&&mapFormat.equals(qualification.get("actual_link_map_format")),"Actual native linker map option and format qualification unavailable");
        List<String> arguments=new ArrayList<>();boolean addedInputs=false,extraAdded=false,sawMachExportList=false,insertedMachAliases=false;
        for(Object raw:Json.array(row.get("candidate_native_link_argv"))){
            String token=Json.text(raw);
            if(token.startsWith("<ordered_")||token.startsWith("<generated_objects_")){
                require(!addedInputs,"Native linker profile repeats ordered input population");
                if(elf||windows)arguments.add(mapFlag+path(mapDestination));else{arguments.add(mapFlag);arguments.add(path(mapDestination));}
                for(Path input:ordered)arguments.add(path(input));addedInputs=true;continue;
            }
            if(elf&&token.equals("-o")){
                require(!extraAdded,"Native linker target extra-option placement repeated");for(Object flag:Json.array(args.get("extra_flags")))arguments.add(Json.text(flag));extraAdded=true;
            }
            if((target==Target.T_MX||target==Target.T_MA)&&shared&&token.equals("<exact_exports_file>"))sawMachExportList=true;
            if((target==Target.T_MX||target==Target.T_MA)&&shared&&token.equals("-fixup_chains")){
                require(sawMachExportList&&!insertedMachAliases,"Mach-O re-export aliases must follow the exact public export list and precede fixup chains");
                List<Export> aliases=declarations.stream().filter(Export::machReexport).filter(d->!d.name().equals(d.targetName()))
                        .sorted(java.util.Comparator.comparing(Export::declarationId)).toList();
                for(Export alias:aliases){arguments.add("-alias");arguments.add(alias.providerName());arguments.add(alias.name());}
                insertedMachAliases=true;
            }
            for(var substitution:values.entrySet())token=token.replace(substitution.getKey(),substitution.getValue());
            require(!token.contains("<")&&!token.contains(">")&&token.indexOf(0)<0,"Unbound native linker template argument");arguments.add(token);
        }
        require(addedInputs&&(!elf||extraAdded),"Actual native linker arguments omit adopted target input or extra-option population");
        require((target!=Target.T_MX&&target!=Target.T_MA)||!shared||insertedMachAliases,"Mach-O shared linker profile has no exact alias insertion boundary");
        return List.copyOf(arguments);
    }

    /** Materialize an explicit export script from actual approved declarations, with no ambient exports. */
    static byte[] exportBytes(R8EvidenceStore store,Target target,String image,List<Export> exports){
        for(Export export:exports){
            store.verifyPresent(export.actualDeclaration());Map<String,Object> declaration=store.readJson(export.actualDeclaration());
            verifyExportDeclaration(export,declaration);
        }
        return renderExports(target,image,exports);
    }
    static void verifyExportDeclaration(Export export,Map<String,Object> declaration){
        if("ACTUAL_NATIVE_MACHO_REEXPORT_EXPORT".equals(declaration.get("kind"))){
            Map<String,Object> artifact=Json.object(declaration.get("provider_artifact_ref"));
            Map<String,Object> providerExport=Json.object(declaration.get("provider_native_export"));
            List<Object> actual=Json.array(declaration.get("actual_declarations"));
            require(export.machReexport()&&"SELECTED".equals(declaration.get("state"))
                    &&Set.of("T-MX","T-MA").contains(declaration.get("target"))
                    &&export.name().equals(declaration.get("native_name"))&&export.targetName().equals(declaration.get("actual_symbol_name"))
                    &&Objects.equals(export.version(),declaration.get("version"))&&export.version()==null&&export.ordinal()==null
                    &&declaration.get("ordinal")==null&&!export.noName()&&Boolean.FALSE.equals(declaration.get("noname"))
                    &&export.declarationId().equals(declaration.get("declared_export_id"))
                    &&export.providerName().equals(declaration.get("provider_native_name"))
                    &&export.providerDependencyId().equals(declaration.get("provider_dependency_id"))
                    &&export.providerInstallName().equals(declaration.get("provider_install_name"))
                    &&export.targetName().equals(export.providerName())&&export.providerName().equals(providerExport.get("name"))
                    &&providerExport.get("address")!=null&&providerExport.get("provider")==null&&providerExport.get("resolver")==null
                    &&declaration.get("provider_resolution_ref")!=null&&declaration.get("provider_dependency_lock_ref")!=null
                    &&declaration.get("provider_native_declaration_ref")!=null&&declaration.get("d10_reexport_declaration_ref")!=null
                    &&Objects.equals(artifact.get("sha256"),declaration.get("provider_sha256"))
                    &&export.exportKind().equals(declaration.get("export_kind"))
                    &&declaration.get("selected_symbol")!=null&&declaration.get("selected_object_ref")!=null
                    &&declaration.get("selected_object_observation_ref")!=null&&declaration.get("actual_selection_ref")!=null
                    &&actual.size()==1&&Objects.equals(Json.object(actual.get(0)).get("symbol"),declaration.get("selected_symbol"))
                    &&Json.object(actual.get(0)).get("declaration_ref")!=null&&Json.object(actual.get(0)).get("original_symbol_plan_ref")!=null,
                    "Mach-O re-export proof does not bind one selected import to its exact locked provider export");
            return;
        }
        if("ACTUAL_NATIVE_PE_FORWARDER_EXPORT".equals(declaration.get("kind"))){
            Map<String,Object> artifact=Json.object(declaration.get("provider_artifact_ref"));
            Map<String,Object> providerExport=Json.object(declaration.get("provider_native_export"));
            List<Object> actual=Json.array(declaration.get("actual_declarations"));
            require(export.peForwarder()&&"SELECTED".equals(declaration.get("state"))&&Set.of("T-WX","T-WA").contains(declaration.get("target"))
                    &&export.name().equals(declaration.get("native_name"))&&export.targetName().equals(declaration.get("actual_symbol_name"))
                    &&export.declarationId().equals(declaration.get("declared_export_id"))&&export.providerName().equals(declaration.get("forwarder_name"))
                    &&export.providerDependencyId().equals(declaration.get("provider_dependency_id"))&&export.providerInstallName().equals(declaration.get("forwarder_module"))
                    &&export.targetName().equals(declaration.get("forwarder_target"))
                    &&export.targetName().equals(declaration.get("forwarder_module")+"."+declaration.get("forwarder_name"))
                    &&Objects.equals(export.version(),declaration.get("version"))&&export.version()==null&&export.ordinal()==null
                    &&declaration.get("ordinal")==null&&!export.noName()&&Boolean.FALSE.equals(declaration.get("noname"))
                    &&declaration.get("selected_symbol")!=null&&declaration.get("selected_object_ref")!=null
                    &&declaration.get("selected_object_observation_ref")!=null&&declaration.get("actual_selection_ref")!=null
                    &&actual.size()==1&&Objects.equals(Json.object(actual.get(0)).get("symbol"),declaration.get("selected_symbol"))
                    &&Json.object(actual.get(0)).get("declaration_ref")!=null&&Json.object(actual.get(0)).get("original_symbol_plan_ref")!=null
                    &&declaration.get("provider_dependency_id") instanceof String dependency&&!dependency.isBlank()
                    &&declaration.get("provider_resolution_ref")!=null&&declaration.get("provider_dependency_lock_ref")!=null
                    &&declaration.get("import_library_ref")!=null&&declaration.get("import_library_resolution_ref")!=null
                    &&declaration.get("d10_forwarder_declaration_ref")!=null&&declaration.get("provider_native_declaration_ref")!=null
                    &&Objects.equals(artifact.get("sha256"),declaration.get("provider_sha256"))
                    &&Objects.equals(declaration.get("forwarder_name"),providerExport.get("name"))
                    &&Set.of("CODE","DATA").contains(providerExport.get("kind"))&&export.exportKind().equals(providerExport.get("kind"))
                    &&export.exportKind().equals(declaration.get("export_kind")),
                    "Actual PE forwarder export proof does not bind one selected declaration to one locked direct provider export");
            return;
        }
        require("ACTUAL_NATIVE_PUBLIC_EXPORT".equals(declaration.get("kind"))&&"SELECTED".equals(declaration.get("state"))
                &&declaration.get("selected_symbol")!=null&&declaration.get("selected_object_ref")!=null
                &&declaration.get("actual_selection_ref")!=null&&!Json.array(declaration.get("actual_declarations")).isEmpty()
                &&export.exportKind().equals(declaration.get("export_kind"))
                &&export.name().equals(declaration.get("native_name"))&&export.targetName().equals(declaration.get("actual_symbol_name"))
                &&Objects.equals(export.version(),declaration.get("version"))&&Objects.equals(export.ordinal()==null?null:Integer.toString(export.ordinal()),declaration.get("ordinal"))
                &&Boolean.valueOf(export.noName()).equals(declaration.get("noname")),"Actual native export declaration differs from retained public linkage");
    }
    static byte[] renderExports(Target target,String image,List<Export> exports){
        atom(image);Set<String> keys=new LinkedHashSet<>();Set<Integer> ordinals=new LinkedHashSet<>();
        for(Export export:exports){
            require(keys.add(export.name()+"\u0000"+Objects.toString(export.version(),"")),"Duplicate actual native export identity");if(export.ordinal()!=null)require(ordinals.add(export.ordinal()),"Duplicate PE export ordinal");
        }
        StringBuilder result=new StringBuilder();switch(target){
            case T_LX,T_LA,T_LR->{
                Map<String,List<Export>> groups=new LinkedHashMap<>();for(Export export:exports){require(export.ordinal()==null&&!export.noName()&&export.name().equals(export.targetName()),"ELF native export requires actual exact symbol name, no PE ordinal or hidden alias synthesis");String version=export.version()==null?"":export.version();groups.computeIfAbsent(version,unused->new ArrayList<>()).add(export);}
                require(groups.isEmpty()||!groups.containsKey("")||groups.size()==1,"ELF versioned and anonymous export nodes need an exact approved version script plan");
                if(groups.isEmpty())result.append("{ local: *; };\n");else {int remaining=groups.size();for(var entry:groups.entrySet()){
                    if(!entry.getKey().isEmpty()){require(entry.getKey().matches("[A-Za-z_][A-Za-z0-9_.-]*"),"Native ELF version node cannot be represented by adopted script contract");result.append(entry.getKey()).append(' ');}
                    result.append("{ global:\n");for(Export export:entry.getValue())result.append("  ").append(quoted(export.name())).append(";\n");if(--remaining==0)result.append(" local: *;");result.append(" };\n");
                }}
            }
            case T_WX,T_WA->{
                require(image.matches("[A-Za-z0-9_.-]+"),"Invalid exact PE library image name");result.append("LIBRARY ").append(image).append("\nEXPORTS\n");
                for(Export export:exports){require(export.version()==null,"PE export cannot substitute ELF symbol version");require(Set.of("CODE","DATA").contains(export.exportKind()),"PE export cannot represent the selected TLS symbol through a data export");result.append("  ").append(peName(export.name()));if(!export.name().equals(export.targetName()))result.append('=').append(peName(export.targetName()));if(export.ordinal()!=null)result.append(" @").append(export.ordinal());if(export.noName())result.append(" NONAME");if(export.exportKind().equals("DATA"))result.append(" DATA");result.append('\n');}
            }
            case T_MX,T_MA->{for(Export export:exports){require(export.version()==null&&export.ordinal()==null&&!export.noName()
                    &&(export.machReexport()||export.name().equals(export.targetName()))&&!export.name().matches(".*[\\s*?\\[\\]]+.*"),
                    "Mach-O export list requires exact literal public symbol name");result.append(export.name()).append('\n');}}
        }
        return result.toString().getBytes(StandardCharsets.UTF_8);
    }
    private static String quoted(String name){atom(name);return '"'+name.replace("\\","\\\\").replace("\"","\\\"")+'"';}
    private static String peName(String name){require(name.matches("[A-Za-z0-9_.$?@-]+"),"PE export name requires exact native DEF token encoding");return name;}

    static ContentRef retainPlan(R8EvidenceStore store,String id,Command command,Map<String,Object> targetProfile,LinkEvidence evidence){
        for(ContentRef ref:List.of(evidence.dependencyLock(),evidence.ordersAndSymbols(),evidence.sectionPlan(),evidence.relocations(),evidence.runtimeRegistry(),evidence.authorization(),evidence.guardProof()))store.verifyPresent(ref);
        require(command.target().id.equals(targetProfile.get("id")),"Link plan target differs from native command");
        List<Map<String,Object>> objects=command.orderedInputs().stream().filter(i->Set.of("OBJECT","ARCHIVE","RUNTIME_OBJECT").contains(i.role())).map(i->i.artifact().wire()).toList();
        Map<String,Object> wire=Json.obj("schema","AIC.LinkPlan/2","identity",store.identity().wire(),"target_profile",targetProfile,"artifact_kind",command.kind().name(),"input_objects",objects,"dependency_lock",evidence.dependencyLock().wire(),"orders_and_symbols_ref",evidence.ordersAndSymbols().wire(),"section_plan_ref",evidence.sectionPlan().wire(),"relocations_ref",evidence.relocations().wire(),"runtime_registry_ref",evidence.runtimeRegistry().wire(),"startup_and_export_ref",command.startup().startupAndExport().wire(),"mode","OS_NATIVE_LINKER","linker_tool_ref",command.tool().identity().wire(),"argv",command.argv(),"sdk_and_loader_refs",List.of(command.startup().sdkIdentity().wire(),command.startup().loaderIdentity().wire()),"resource_profile",evidence.resourceProfile(),"authorization_ref",evidence.authorization().wire(),"guard_proof_ref",evidence.guardProof().wire(),"output_ref",ContentRef.notCreated("Native image has not been produced").wire(),"destination_slot",command.destination().getFileName().toString());
        return store.putJson(id,SCHEMA,"LinkPlan",wire);
    }
}
