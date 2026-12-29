package aic;

import aic.R8Product.Target;
import aic.R8SymbolJson.Checkpoint;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Bounded readback of the actual Apple text-based dylib stub header and target/install-name identity. */
final class R8MachSdkStub {
    private R8MachSdkStub(){}
    record Document(int version,String installName,List<String> targets,String currentVersion,String compatibilityVersion){
        Document{targets=List.copyOf(targets);}
        Map<String,Object> wire(){return Json.obj("tbd_version",version,"install_name",installName,"targets",targets,"current_version",currentVersion,"compatibility_version",compatibilityVersion);}
    }
    record Observation(String installName,String target,List<Document> documents){
        Observation{documents=List.copyOf(documents);}
        Map<String,Object> wire(){return Json.obj("kind","SDK_TEXT_STUB_OBSERVATION","actual_install_name",installName,"actual_target",target,"documents",documents.stream().map(Document::wire).toList());}
    }
    static Observation read(Target target,String installName,byte[] bytes,long maximum,Checkpoint check){
        require(target==Target.T_MX||target==Target.T_MA,"SDK text stub requires a Mach-O target");require(installName!=null&&installName.startsWith("/")&&safeInstallName(installName),"Missing exact SDK install name");
        require(bytes!=null&&bytes.length>0&&bytes.length<=maximum,"SDK text stub exceeds actual bounded extent");
        String text;try{text=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();}
        catch(java.nio.charset.CharacterCodingException failure){throw invalid("Actual SDK text stub is not UTF-8");}
        require(!text.contains("\u0000"),"NUL in actual SDK text stub");String[] lines=text.split("\\r?\\n",-1);List<Document> documents=new ArrayList<>();Map<String,String> fields=null;String tag=null;
        for(int i=0;i<lines.length;i++){
            check.check();String line=lines[i];if(line.isBlank()||line.stripLeading().startsWith("#"))continue;
            if(line.startsWith("---")){
                if(fields!=null)documents.add(document(tag,fields));tag=line.substring(3).strip();require(Set.of("!tapi-tbd","!tapi-tbd-v2","!tapi-tbd-v3","!tapi-tbd-v4").contains(tag),"Unsupported actual SDK text stub document tag");fields=new LinkedHashMap<>();continue;
            }
            if(line.equals("...")){require(fields!=null,"SDK text stub document terminator has no header");documents.add(document(tag,fields));fields=null;tag=null;continue;}
            require(fields!=null,"SDK text stub text outside actual document");if(Character.isWhitespace(line.charAt(0)))continue;
            int colon=line.indexOf(':');require(colon>0,"Malformed actual SDK text stub top-level field");String key=line.substring(0,colon).strip(),value=line.substring(colon+1).strip();
            if(!Set.of("tbd-version","install-name","targets","archs","platform","current-version","compatibility-version").contains(key))continue;
            if(key.equals("targets")||key.equals("archs")){
                require(value.startsWith("["),"SDK stub target field is not an admitted literal flow list");StringBuilder list=new StringBuilder(value);
                while(list.indexOf("]")<0){check.check();require(++i<lines.length&&!lines[i].startsWith("---")&&!lines[i].equals("..."),"Unterminated actual SDK target list");list.append(' ').append(lines[i].strip());}
                value=list.toString();
            }
            require(fields.putIfAbsent(key,value)==null,"Duplicate actual SDK text stub identity field: "+key);
        }
        if(fields!=null)documents.add(document(tag,fields));String architecture=target==Target.T_MX?"x86_64-macos":"arm64-macos";
        List<Document> matches=documents.stream().filter(d->d.installName().equals(installName)&&d.targets().contains(architecture)).toList();
        require(matches.size()==1,"Actual SDK text stub does not contain exactly one admitted macOS target/install-name document");
        return new Observation(installName,architecture,documents);
    }
    private static Document document(String tag,Map<String,String> fields){
        int version=switch(tag){case "!tapi-tbd-v2"->2;case "!tapi-tbd-v3"->3;case "!tapi-tbd-v4"->4;default->{String raw=fields.get("tbd-version");require(raw!=null&&scalar(raw).equals("4"),"Unsupported actual SDK text stub tbd-version");yield 4;}};
        if(fields.containsKey("tbd-version"))require(scalar(fields.get("tbd-version")).equals(Integer.toString(version)),"SDK text stub tag/version disagreement");
        require(fields.containsKey("install-name"),"Actual SDK stub install name missing");String name=scalar(fields.get("install-name"));require(safeInstallName(name),"Actual SDK stub install name is not an exact native path");
        List<String> targets;
        if(version==4){require(fields.containsKey("targets")&&!fields.containsKey("archs")&&!fields.containsKey("platform"),"Actual tbd-v4 target representation differs");targets=list(fields.get("targets"));}
        else{require(fields.containsKey("archs")&&fields.containsKey("platform")&&!fields.containsKey("targets"),"Legacy actual SDK stub lacks exact target identity");String platform=scalar(fields.get("platform"));require(Set.of("macosx","macos").contains(platform),"Legacy SDK stub does not target macOS");targets=list(fields.get("archs")).stream().map(a->a+"-macos").toList();}
        require(!targets.isEmpty()&&new HashSet<>(targets).size()==targets.size(),"Duplicate or empty actual SDK target population");
        String current=fields.containsKey("current-version")?version(fields.get("current-version")):null,compat=fields.containsKey("compatibility-version")?version(fields.get("compatibility-version")):null;
        return new Document(version,name,targets,current,compat);
    }
    private static String version(String raw){String value=scalar(raw);require(value.matches("[0-9]+(?:\\.[0-9]+){0,2}"),"Invalid actual SDK stub library version");return value;}
    private static List<String> list(String raw){int close=raw.indexOf(']');require(raw.startsWith("[")&&close>0&&(raw.substring(close+1).strip().isEmpty()||raw.substring(close+1).strip().startsWith("#")),"SDK text stub flow list boundary invalid");List<String> result=new ArrayList<>();for(String entry:raw.substring(1,close).split(",",-1)){String value=scalar(entry.strip());require(value.matches("[A-Za-z0-9_.-]+"),"Unadmitted SDK stub literal target token");result.add(value);}return List.copyOf(result);}
    private static String scalar(String raw){String text=raw.strip();if(text.startsWith("'")||text.startsWith("\"")){char quote=text.charAt(0);int end=text.indexOf(quote,1);require(end>0,"Unterminated actual SDK stub scalar");String rest=text.substring(end+1).strip();require(rest.isEmpty()||rest.startsWith("#"),"Actual SDK identity scalar contains unadmitted syntax");return text.substring(1,end);}int comment=text.indexOf('#');if(comment>=0)text=text.substring(0,comment).strip();require(!text.isEmpty()&&text.codePoints().noneMatch(Character::isISOControl)&&!text.contains("&")&&!text.contains("*")&&!text.contains("!"),"SDK identity scalar is not literal");return text;}
    private static boolean safeInstallName(String value){return value.startsWith("/")&&!value.contains("\\")&&!value.contains("\u0000")&&value.codePoints().noneMatch(Character::isISOControl)&&Arrays.stream(value.split("/",-1)).noneMatch(p->p.equals("..")||p.equals("."));}
    private static void require(boolean value,String detail){if(!value)throw invalid(detail);}
    private static AicException invalid(String detail){return new AicException("E_LINK",detail);}
}
