package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Typed custody requests in the existing D02 input references.
 * No value in these documents is a runtime handle or an authorization. */
final class R8NativeEntryInput {
    private R8NativeEntryInput(){}
    record FileNeed(String slotId,Path relative,R8Policy.RootAccess access,boolean existing){
        FileNeed{
            require(slotId.matches("[A-Za-z0-9._-]+")&&!slotId.equals(".")&&!slotId.equals(".."),"Invalid protected input file slot");
            require(!relative.isAbsolute()&&relative.getNameCount()>0&&relative.equals(relative.normalize())&&!relative.startsWith("..")
                    &&!relative.toString().isBlank()&&!relative.toString().equals("."),"Exact nonempty root-relative file path required");
            require(access!=R8Policy.RootAccess.COMMIT_DESTINATION&&(existing||access==R8Policy.RootAccess.CREATE_PRIVATE),"Invalid protected file access");
        }
        Path path(Path root){return root.resolve(relative);}
    }
    record Source(String parameterId,String typeId,String kind,String effectDomain,String resourceId,Path root,
                  String rootIdentity,R8Policy.RootAccess rootAccess,List<FileNeed> files){
        Source{files=List.copyOf(files);}
    }
    record Binding(String parameterId,String typeId,String valueSha256){}
    record Plan(String entryId,String signatureSha256,List<Binding> protectedArguments){
        Plan{protectedArguments=List.copyOf(protectedArguments);}
    }
    static boolean supports(Type t){return t.kind()==TypeKind.EFFECT_TOKEN||t.kind()==TypeKind.CAPABILITY_HANDLE&&Set.of("ROOT","CONSOLE").contains(t.field("kind_id"));}
    static Source parseSource(Map<String,Object> row){
        require(row.keySet().equals(Set.of("schema","parameter_id","type_id","kind","effect_domain","resource_id","root_path","root_identity","root_access","files"))
                &&"AIC.RuntimeEntryValue/1".equals(row.get("schema")),"Invalid typed protected entry source");
        String parameter=text(row,"parameter_id"),type=text(row,"type_id"),kind=text(row,"kind"),domain=text(row,"effect_domain"),
                resource=text(row,"resource_id"),path=text(row,"root_path"),identity=text(row,"root_identity"),access=text(row,"root_access");
        require(!parameter.isBlank()&&!type.isBlank(),"Protected entry parameter or TypeId missing");
        List<FileNeed> files=new ArrayList<>();Set<String> slots=new HashSet<>();Set<Path> paths=new HashSet<>();
        for(Object value:Json.array(row.get("files"))){
            Map<String,Object> file=Json.object(value);
            require(file.keySet().equals(Set.of("slot_id","relative_path","access","existing"))&&file.get("existing") instanceof Boolean,"Invalid typed protected file scope");
            FileNeed need=new FileNeed(text(file,"slot_id"),exactPath(text(file,"relative_path")),rootAccess(text(file,"access")),(Boolean)file.get("existing"));
            require(slots.add(need.slotId())&&paths.add(need.relative()),"Duplicate protected file scope");
            files.add(need);
        }
        if("EFFECT_TOKEN".equals(kind)){
            require(!domain.isBlank()&&resource.isEmpty()&&path.isEmpty()&&identity.isEmpty()&&access.isEmpty()&&files.isEmpty(),"Effect token request cannot contain a capability or resource");
            return new Source(parameter,type,kind,domain,resource,null,identity,null,files);
        }
        if("CONSOLE".equals(kind)){
            require(domain.isEmpty()&&!resource.isBlank()&&path.isEmpty()&&identity.isEmpty()&&access.isEmpty()&&files.isEmpty(),"Invalid protected CONSOLE source");
            return new Source(parameter,type,kind,domain,resource,null,identity,null,files);
        }
        require("ROOT".equals(kind)&&domain.isEmpty()&&!resource.isBlank()&&!path.isBlank()&&!identity.isBlank()&&!access.isBlank(),"Invalid protected ROOT source");
        Path root=exactPath(path);R8Policy.RootAccess rootAccess=rootAccess(access);
        require(root.isAbsolute()&&root.equals(root.normalize())&&rootAccess!=R8Policy.RootAccess.COMMIT_DESTINATION,"Exact approved service root required");
        require(rootAccess!=R8Policy.RootAccess.READ_ONLY||files.stream().allMatch(f->f.access()==R8Policy.RootAccess.READ_ONLY),"Read-only ROOT cannot request file mutation");
        return new Source(parameter,type,kind,domain,resource,root,identity,rootAccess,files);
    }
    static Plan parsePlan(Map<String,Object> row){
        require(row.keySet().equals(Set.of("schema","entry_id","signature_sha256","protected_arguments"))
                &&"AIC.RuntimeEntryInitialization/1".equals(row.get("schema")),"Invalid typed runtime-entry initialization");
        String entry=text(row,"entry_id"),signature=text(row,"signature_sha256");
        require(!entry.isBlank()&&digest(signature),"Invalid runtime-entry identity");
        List<Binding> bindings=new ArrayList<>();Set<String> ids=new HashSet<>();
        for(Object value:Json.array(row.get("protected_arguments"))){
            Map<String,Object> item=Json.object(value);require(item.keySet().equals(Set.of("parameter_id","type_id","value_sha256")),"Invalid protected argument binding");
            var binding=new Binding(text(item,"parameter_id"),text(item,"type_id"),text(item,"value_sha256"));
            require(!binding.parameterId().isBlank()&&!binding.typeId().isBlank()&&digest(binding.valueSha256())&&ids.add(binding.parameterId()),"Invalid or repeated protected parameter binding");
            bindings.add(binding);
        }
        require(!bindings.isEmpty(),"Runtime-entry initialization has no protected operands");return new Plan(entry,signature,bindings);
    }
    static void validateType(Source source,Type type){
        require(supports(type)&&type.id().equals(source.typeId()),"Protected entry TypeId differs");
        if(type.kind()==TypeKind.EFFECT_TOKEN){
            require("EFFECT_TOKEN".equals(source.kind())&&type.field("effect_domain").equals(source.effectDomain()),"Protected effect token domain differs");
        }else{
            var capability=R8ServiceRegistry.capability(type);
            require(source.kind().equals(capability.kind()),"Protected capability kind differs");
            if("ROOT".equals(capability.kind()))require(source.rootAccess()!=R8Policy.RootAccess.READ_ONLY||Set.of("OPEN_R","IDENTIFY").containsAll(capability.rights()),"ROOT rights exceed read-only authority");
        }
    }
    static void validateRoot(Source source,R8Policy.Grant grant){validateRoot(source,grant,null);}
    static void validateRoot(Source source,R8Policy.Grant grant,Type type){
        grant.require(R8Policy.Action.EXECUTE);
        if("EFFECT_TOKEN".equals(source.kind()))return;
        if("CONSOLE".equals(source.kind())){
            Set<String> services=grant.effectPermits().stream().filter(permit->permit.resourceIds().contains(source.resourceId()))
                    .map(R8Policy.EffectPermit::serviceId).filter(service->Set.of("io.console.read","io.console.write").contains(service))
                    .collect(java.util.stream.Collectors.toSet());
            boolean scoped=!services.isEmpty();
            if(type!=null){
                validateType(source,type);var capability=R8ServiceRegistry.capability(type);Set<String> rights=capability.rights();
                require(!rights.isEmpty()&&Set.of("READ","WRITE").containsAll(rights),"Protected CONSOLE capability must declare only exact READ/WRITE rights");
                Set<String> required=new HashSet<>();if(rights.contains("READ"))required.add("io.console.read");if(rights.contains("WRITE"))required.add("io.console.write");
                require(services.containsAll(required),"Actual console effect grant does not cover the exact capability rights");
            }
            require(scoped,"Actual console stream identity is outside the exact admitted console effect scope");return;
        }
        Path root=source.root();
        grant.requireRoot(source.rootAccess(),root,true);
        require(Files.isDirectory(root,LinkOption.NOFOLLOW_LINKS)&&R8Policy.stableDirectoryIdentity(root).equals(source.rootIdentity()),"Actual protected ROOT identity differs from approved input");
        require(grant.effectPermits().stream().anyMatch(e->e.resourceIds().contains(source.resourceId())),"Actual ROOT effect resource is outside approved scope");
        for(FileNeed file:source.files()){
            Path path=file.path(root);
            grant.requireRoot(file.access(),path,file.existing());
            require(file.existing()?Files.isRegularFile(path,LinkOption.NOFOLLOW_LINKS):!Files.exists(path,LinkOption.NOFOLLOW_LINKS),"Exact selected service file presence differs from input");
        }
    }
    static void verifyPlan(Plan plan,String entryId,ContentRef signature,List<Binding> actual){
        require(plan.entryId().equals(entryId)&&plan.signatureSha256().equals(signature.sha256())&&plan.protectedArguments().equals(actual),"Runtime-entry initialization does not bind exact signature and protected input sources");
    }
    static boolean isPlan(Map<String,Object> state){return "KNOWN".equals(state.get("state"));}
    private static boolean digest(String s){return s.matches("[0-9a-f]{64}");}
    private static String text(Map<String,Object> row,String key){return Json.text(row.get(key));}
    private static Path exactPath(String text){
        try{
            Path path=Path.of(text);
            require(path.toString().equals(text),"Protected input path must retain its exact spelling");return path;
        }catch(java.nio.file.InvalidPathException failure){throw new AicException("E_INPUT","Invalid protected input path");}
    }
    private static R8Policy.RootAccess rootAccess(String text){
        try{return R8Policy.RootAccess.valueOf(text);}catch(IllegalArgumentException failure){throw new AicException("E_INPUT","Invalid protected ROOT access");}
    }
    private static void require(boolean condition,String detail){if(!condition)throw new AicException("E_INPUT",detail);}
}
