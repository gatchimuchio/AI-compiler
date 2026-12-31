package aic;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.UserPrincipal;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Independently provisioned immutable approval ledger, outside any request-supplied root. */
final class R8LocalApprovalLedger implements R8Policy.ApprovalResolver {
    static final String DEPLOYMENT_DIRECTORY=".aic-guard-deployment";
    private static final String LEDGER="approval-ledger.json";
    private static final long MAX_METADATA=16_777_216;
    private static final LinkOption NOFOLLOW=LinkOption.NOFOLLOW_LINKS;
    private final Path root,index;
    private final UserPrincipal owner;
    private final String rootIdentity,indexIdentity,indexSha256;

    private R8LocalApprovalLedger(Path root,UserPrincipal owner)throws IOException{
        this.root=root;this.owner=owner;verifyOwned(root,true);
        rootIdentity=R8FileIdentity.identity(root);index=root.resolve(LEDGER);verifyOwned(index,false);
        indexIdentity=R8FileIdentity.identity(index);indexSha256=Archive.sha256(read(index));
    }
    /** Anchor in the actual installed product JAR rather than a bootstrap locator. */
    static R8LocalApprovalLedger openInstalled(){
        try{
            Path jar=Path.of(R8LocalApprovalLedger.class.getProtectionDomain().getCodeSource().getLocation().toURI()).toRealPath();
            if(!Files.isRegularFile(jar,NOFOLLOW))throw denied("Installed product JAR required for independent approval acquisition");
            Path root=jar.getParent().resolve(DEPLOYMENT_DIRECTORY);R8LocalApprovalLedger ledger=new R8LocalApprovalLedger(root,Files.getOwner(jar,NOFOLLOW));
            ledger.verifyOwned(jar.getParent(),true);ledger.verifyOwned(jar,false);return ledger;
        }catch(AicException e){throw e;}catch(Exception e){throw denied("Independently installed owner approval ledger unavailable");}
    }
    /** Acquire independently installed Windows system-module pins with Java NIO before native binding. */
    static R8LocalApprovalLedger openSupervisor(R8HostProviders.Installation installation){
        if(!(installation.facilities() instanceof R8HostProviders.WindowsFacilities claimed))return openInstalled();
        try{
            if(R8Product.Host.current()!=R8Product.Host.WINDOWS)throw denied("Windows system authority on other host");
            Path jar=Path.of(R8LocalApprovalLedger.class.getProtectionDomain().getCodeSource().getLocation().toURI()).toRealPath();
            UserPrincipal owner=Files.getOwner(jar,NOFOLLOW);Path root=jar.getParent().resolve(DEPLOYMENT_DIRECTORY),index=root.resolve(LEDGER);
            verifyOwned(jar.getParent(),true,owner);verifyOwned(jar,false,owner);verifyOwned(root,true,owner);verifyOwned(index,false,owner);
            byte[] initial=readBeforeNativeBinding(index,owner);
            Map<String,Object> document=fields(Json.parse(initial),"schema","records","windows_system_libraries");
            if(!"AIC.OwnerApprovalLedger/1".equals(document.get("schema")))throw denied("Unsupported trusted Windows installation ledger");
            Map<String,Object> binding=fields(document.get("windows_system_libraries"),"system_directory","directory_owner","directory_write_principals","modules");
            Path system=Path.of(str(binding,"system_directory"));
            if(!system.isAbsolute()||!system.equals(system.normalize())||!system.equals(system.toRealPath())||!Files.isDirectory(system,NOFOLLOW)
                    ||!system.getFileName().toString().equalsIgnoreCase("System32"))throw denied("Independently provisioned system-directory identity unavailable");
            String windows=System.getenv("SystemRoot");
            if(windows==null||!Path.of(windows,"System32").toRealPath().equals(system))throw denied("Actual system-directory environment differs from installed authority");
            verifyWindowsAcl(system,str(binding,"directory_owner"),binding.get("directory_write_principals"));
            Map<String,Object> modules=fields(binding.get("modules"),"kernel32.dll","advapi32.dll","psapi.dll");
            R8HostProviders.PinnedFile kernel=systemModule(system,"kernel32.dll",modules.get("kernel32.dll"));
            R8HostProviders.PinnedFile advapi=systemModule(system,"advapi32.dll",modules.get("advapi32.dll"));
            R8HostProviders.PinnedFile psapi=systemModule(system,"psapi.dll",modules.get("psapi.dll"));
            if(!kernel.equals(claimed.kernel32())||!advapi.equals(claimed.advapi())||!psapi.equals(claimed.psapi()))throw denied("Caller system-library pins differ from independent installed authority");
            // Only the independent installed kernel pin may drive the first native load.
            R8FileIdentity.bindWindows(kernel.path(),kernel.sha256());
            R8LocalApprovalLedger ledger=openInstalled();
            if(!ledger.indexSha256.equals(Archive.sha256(initial)))throw denied("Approval ledger changed across trusted native initialization");
            return ledger;
        }catch(AicException e){throw e;}catch(Exception e){throw denied("Independently provisioned Windows system-library authority unavailable");}
    }
    Path root(){return root;}
    String rootIdentity(){return rootIdentity;}
    private static AicException denied(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private void verifyOwned(Path path,boolean directory)throws IOException{verifyOwned(path,directory,owner);}
    private static void verifyOwned(Path path,boolean directory,UserPrincipal owner)throws IOException{
        if(!path.equals(path.toRealPath())||Files.isSymbolicLink(path)||!owner.equals(Files.getOwner(path,NOFOLLOW))
                ||(directory?!Files.isDirectory(path,NOFOLLOW):!Files.isRegularFile(path,NOFOLLOW)))throw denied("Owner ledger identity or type invalid");
        PosixFileAttributeView posix=Files.getFileAttributeView(path,PosixFileAttributeView.class,NOFOLLOW);
        if(posix!=null){
            Set<PosixFilePermission> p=posix.readAttributes().permissions();
            if(p.contains(PosixFilePermission.GROUP_WRITE)||p.contains(PosixFilePermission.OTHERS_WRITE))throw denied("Owner ledger permits another writer");return;
        }
        AclFileAttributeView acl=Files.getFileAttributeView(path,AclFileAttributeView.class,NOFOLLOW);
        if(acl==null||!acl.getOwner().equals(owner))throw denied("Actual owner ledger ACL unavailable");
        Set<AclEntryPermission> writes=Set.of(AclEntryPermission.WRITE_DATA,AclEntryPermission.APPEND_DATA,AclEntryPermission.WRITE_ATTRIBUTES,
                AclEntryPermission.WRITE_NAMED_ATTRS,AclEntryPermission.DELETE,AclEntryPermission.DELETE_CHILD,AclEntryPermission.WRITE_ACL,AclEntryPermission.WRITE_OWNER);
        if(acl.getAcl().stream().anyMatch(a->a.type()==AclEntryType.ALLOW&&!a.principal().equals(owner)&&a.permissions().stream().anyMatch(writes::contains)))
            throw denied("Owner ledger ACL permits another writer");
    }
    private static byte[] readBeforeNativeBinding(Path path,UserPrincipal owner)throws IOException{
        verifyOwned(path,false,owner);BasicFileAttributes before=Files.readAttributes(path,BasicFileAttributes.class,NOFOLLOW);
        if(before.size()<1||before.size()>MAX_METADATA)throw denied("Trusted installation metadata extent unavailable");
        byte[] bytes;try(var in=Files.newInputStream(path,NOFOLLOW)){bytes=in.readNBytes((int)before.size()+1);}
        verifyOwned(path,false,owner);BasicFileAttributes after=Files.readAttributes(path,BasicFileAttributes.class,NOFOLLOW);
        if(bytes.length!=before.size()||after.size()!=before.size()||!before.lastModifiedTime().equals(after.lastModifiedTime())
                ||!Objects.equals(before.fileKey(),after.fileKey()))throw denied("Trusted installation metadata changed during pre-native read");
        return bytes;
    }
    private static R8HostProviders.PinnedFile systemModule(Path system,String name,Object value)throws IOException{
        Map<String,Object> m=fields(value,"path","sha256","size_bytes","owner","write_principals");
        Path path=Path.of(str(m,"path"));
        if(!path.equals(system.resolve(name).toRealPath())||!system.equals(path.getParent())||!path.equals(path.toRealPath())
                ||!path.getFileName().toString().equalsIgnoreCase(name)||!Files.isRegularFile(path,NOFOLLOW))throw denied("Actual installed Windows system-module path differs");
        verifyWindowsAcl(path,str(m,"owner"),m.get("write_principals"));
        R8HostProviders.PinnedFile pin=new R8HostProviders.PinnedFile(path,str(m,"sha256"),R8Budget.unsigned(m.get("size_bytes")));
        R8GuardLauncher.readPinnedMetadata(pin);return pin;
    }
    private static void verifyWindowsAcl(Path path,String expectedOwner,Object expectedWriters)throws IOException{
        AclFileAttributeView acl=Files.getFileAttributeView(path,AclFileAttributeView.class,NOFOLLOW);
        if(acl==null||!expectedOwner.equals(acl.getOwner().getName()))throw denied("Installed Windows system-object owner differs");
        List<String> declared=Json.array(expectedWriters).stream().map(Json::text).toList();Set<String> expected=Set.copyOf(declared);
        if(declared.isEmpty()||expected.size()!=declared.size()||expected.stream().anyMatch(String::isBlank))throw denied("Installed Windows system-object write authority unavailable");
        Set<AclEntryPermission> writes=Set.of(AclEntryPermission.WRITE_DATA,AclEntryPermission.APPEND_DATA,AclEntryPermission.WRITE_ATTRIBUTES,
                AclEntryPermission.WRITE_NAMED_ATTRS,AclEntryPermission.DELETE,AclEntryPermission.DELETE_CHILD,AclEntryPermission.WRITE_ACL,AclEntryPermission.WRITE_OWNER);
        Set<String> actual=new HashSet<>();for(var e:acl.getAcl())if(e.type()==AclEntryType.ALLOW&&e.permissions().stream().anyMatch(writes::contains))actual.add(e.principal().getName());
        if(!expected.equals(actual))throw denied("Installed Windows system-object writer identity differs");
    }
    private byte[] read(Path path){return R8FileIdentity.read(path,MAX_METADATA);}
    private Path protectedMember(String relative)throws IOException{
        Path name=Path.of(relative);if(name.isAbsolute()||name.getNameCount()!=1||!name.equals(name.normalize())||relative.equals(LEDGER))throw denied("Invalid installed approval member identity");
        Path p=root.resolve(name);verifyOwned(root,true);if(!rootIdentity.equals(R8FileIdentity.identity(root)))throw denied("Installed approval root changed");
        verifyOwned(p,false);return p;
    }
    byte[] readProtectedRef(R8GuardChannel.Ref ref){
        try{
            Path claimed=Path.of(ref.location());if(!claimed.isAbsolute()||!root.equals(claimed.getParent()))throw denied("Independent control evidence outside deployment root");
            byte[] bytes=read(protectedMember(claimed.getFileName().toString()));
            if(bytes.length!=ref.sizeBytes()||!Archive.sha256(bytes).equals(ref.sha256()))throw denied("Independent control evidence bytes changed");return bytes;
        }catch(IOException e){throw denied("Independent control evidence unavailable");}
    }
    /** Append a product-observed control receipt without changing the installed approval index. */
    R8GuardChannel.Ref retainLinuxControlReceipt(String name,Object actual){
        if(R8Product.Host.current()!=R8Product.Host.LINUX||!name.matches("[a-z0-9-]{1,64}"))throw denied("Actual Linux control receipt scope unavailable");
        byte[] bytes=Json.canonicalBytes(actual,MAX_METADATA);String id="control-"+name+"-"+java.util.UUID.randomUUID();
        Path path=root.resolve(id+".json");
        try{
            verifyOwned(root,true);verifyOwned(index,false);
            if(!rootIdentity.equals(R8FileIdentity.identity(root))||!indexIdentity.equals(R8FileIdentity.identity(index))||!indexSha256.equals(Archive.sha256(read(index))))throw denied("Actual deployment identity changed");
            try(var file=java.nio.channels.FileChannel.open(path,Set.of(java.nio.file.StandardOpenOption.CREATE_NEW,java.nio.file.StandardOpenOption.WRITE,NOFOLLOW),
                    java.nio.file.attribute.PosixFilePermissions.asFileAttribute(Set.of(PosixFilePermission.OWNER_READ,PosixFilePermission.OWNER_WRITE)))){
                java.nio.ByteBuffer data=java.nio.ByteBuffer.wrap(bytes);while(data.hasRemaining())if(file.write(data)<=0)throw denied("Actual control receipt write stalled");file.force(true);
            }
            verifyOwned(path,false);R8GuardChannel.Ref ref=new R8GuardChannel.Ref(id,Archive.sha256(bytes),bytes.length,"application/json",path.toString());
            if(!java.util.Arrays.equals(bytes,readProtectedRef(ref)))throw denied("Actual control receipt readback differs");return ref;
        }catch(IOException failure){throw denied("Actual control receipt could not be retained");}
    }
    record ResolvedApproval(R8Policy.ApprovalEvidence evidence,Path path) {
        R8GuardLauncher.ApprovalSource locator(R8Policy.ApprovalKey expected){
            byte[] bytes=evidence.bytes();
            return new R8GuardLauncher.ApprovalSource(expected,evidence.scopeRole(),
                    new R8HostProviders.PinnedFile(path,Archive.sha256(bytes),bytes.length),
                    evidence.sourceIdentity(),evidence.authorizationDigest());
        }
    }
    record DependencyApproval(R8Policy.ApprovalKey key,String role,ResolvedApproval approval){}

    /** Enumerate only independently installed lock approvals for the exact current authorization. */
    List<DependencyApproval> dependencyApprovals(byte[] authorization){
        return scopedApprovals(authorization,Set.of("DEPENDENCY_LOCK:"));
    }
    /** Retain only independently acquired approval records applicable to this
     * authorization. Request scope roles are already defined by DP02. */
    List<DependencyApproval> requestApprovals(byte[] authorization){
        return scopedApprovals(authorization,Set.of("REQUEST_SCOPE:","REQUEST_SOURCE:","ORACLE_SOURCE:"));
    }
    List<DependencyApproval> scopedApprovals(byte[] authorization,Set<String> roles){
        String digest=Archive.sha256(authorization);List<DependencyApproval> result=new java.util.ArrayList<>();
        try{
            verifyOwned(root,true);verifyOwned(index,false);
            if(!rootIdentity.equals(R8FileIdentity.identity(root))||!indexIdentity.equals(R8FileIdentity.identity(index)))throw denied("Approval ledger generation changed");
            byte[] actualIndex=read(index);if(!indexSha256.equals(Archive.sha256(actualIndex)))throw denied("Immutable approval ledger changed during run");
            Map<String,Object> ledger=R8Product.Host.current()==R8Product.Host.WINDOWS
                    ?fields(Json.parse(actualIndex),"schema","records","windows_system_libraries")
                    :fields(Json.parse(actualIndex),"schema","records");
            if(!"AIC.OwnerApprovalLedger/1".equals(ledger.get("schema")))throw denied("Unsupported independently provisioned approval ledger version");
            for(Object value:Json.array(ledger.get("records"))){
                Map<String,Object> row=fields(value,"record_id","sha256","authority","approval_purpose","authorization_sha256","scope_role","task_id","request_revision","subject","request_purpose","member","source_identity");
                String role=str(row,"scope_role");if(!digest.equals(row.get("authorization_sha256"))||roles.stream().noneMatch(role::startsWith))continue;
                var key=new R8Policy.ApprovalKey(str(row,"record_id"),str(row,"sha256"),str(row,"authority"),str(row,"approval_purpose"));
                result.add(new DependencyApproval(key,role,resolveLocated(key,authorization,role)));
            }
            return List.copyOf(result);
        }catch(IOException failure){throw denied("Actual dependency approval enumeration unavailable");}
    }
    /** A private installation description is still subject to the independent, scoped host-control approval. */
    R8HostProviders.Installation installation(R8Product.Host host,R8Product.Target target){
        try{
            Path file=protectedMember("installation-"+host.id+"-"+target.id+".json");
            return R8GuardLauncher.decodeInstallation(Json.parse(read(file)));
        }catch(IOException e){throw denied("Independently installed host/target configuration unavailable");}
    }
    /** Acquire profiles registered by exact digest; the caller checks ID/version and operation grant. */
    Path profile(String sha256){
        if(!sha256.matches("[0-9a-f]{64}"))throw denied("Invalid exact profile digest");
        try{return protectedMember("profile-"+sha256+".json");}
        catch(IOException e){throw denied("Independently installed exact profile unavailable");}
    }
    @Override public R8Policy.ApprovalEvidence resolve(R8Policy.ApprovalKey expected,byte[] authorization,String role){
        return resolveLocated(expected,authorization,role).evidence();
    }
    ResolvedApproval resolveLocated(R8Policy.ApprovalKey expected,byte[] authorization,String role){
        Objects.requireNonNull(expected);String digest=Archive.sha256(authorization);
        Map<String,Object> auth=Json.object(Json.parse(authorization));
        try{
            verifyOwned(root,true);verifyOwned(index,false);
            if(!rootIdentity.equals(R8FileIdentity.identity(root))||!indexIdentity.equals(R8FileIdentity.identity(index)))throw denied("Approval ledger generation changed");
            byte[] actualIndex=read(index);if(!indexSha256.equals(Archive.sha256(actualIndex)))throw denied("Immutable approval ledger changed during run");
            Map<String,Object> m=R8Product.Host.current()==R8Product.Host.WINDOWS
                    ?fields(Json.parse(actualIndex),"schema","records","windows_system_libraries")
                    :fields(Json.parse(actualIndex),"schema","records");
            if(!"AIC.OwnerApprovalLedger/1".equals(m.get("schema")))throw denied("Unsupported independently provisioned approval ledger version");
            Set<List<String>> seen=new HashSet<>();Map<String,List<String>> records=new java.util.HashMap<>();Map<String,Object> selected=null;
            Map<String,String> revisionScopes=new java.util.HashMap<>();
            for(Object v:Json.array(m.get("records"))){
                Map<String,Object> r=fields(v,"record_id","sha256","authority","approval_purpose","authorization_sha256","scope_role","task_id","request_revision","subject","request_purpose","member","source_identity");
                for(String field:r.keySet())if(str(r,field).isBlank())throw denied("Empty independent approval record field");
                for(String field:List.of("sha256","authorization_sha256","source_identity"))if(!str(r,field).matches("[0-9a-f]{64}"))throw denied("Invalid independent approval digest or source identity");
                if(R8Budget.unsigned(r.get("request_revision"))<=0)throw denied("Invalid owner approval revision");
                List<String> immutable=List.of(str(r,"sha256"),str(r,"authority"),str(r,"approval_purpose"),str(r,"member"),str(r,"source_identity"));
                List<String> prior=records.putIfAbsent(str(r,"record_id"),immutable);if(prior!=null&&!prior.equals(immutable))throw denied("Immutable owner approval record identity conflict");
                List<String> key=List.of(str(r,"record_id"),str(r,"sha256"),str(r,"authority"),str(r,"approval_purpose"),str(r,"authorization_sha256"),str(r,"scope_role"));
                if(!seen.add(key))throw denied("Ambiguous independent approval ledger record");
                if(role.startsWith("REQUEST_SCOPE:")&&Objects.equals(auth.get("task_id"),r.get("task_id"))
                        &&Objects.equals(auth.get("request_revision"),r.get("request_revision"))
                        &&str(r,"scope_role").startsWith("REQUEST_SCOPE:")){
                    String[] scope=str(r,"scope_role").split(":",-1);
                    if(scope.length!=3||!Set.of("RAW_INTAKE","CONFIRMED_OPERATION").contains(scope[1])
                            ||!scope[2].matches("[0-9a-f]{64}"))throw denied("Malformed independent request revision scope");
                    String previous=revisionScopes.putIfAbsent(scope[1],scope[2]);
                    if(previous!=null&&!previous.equals(scope[2]))
                        throw new AicException("E_PERMISSION","Immutable task revision binds conflicting request scope fingerprints");
                }
                if(key.equals(List.of(expected.recordId(),expected.digest(),expected.authority(),expected.purpose(),digest,role)))selected=r;
            }
            if(selected==null)throw denied("Actual owner ledger approval absent");
            if(!Objects.equals(auth.get("task_id"),selected.get("task_id"))||!Objects.equals(auth.get("request_revision"),selected.get("request_revision"))
                    ||!Objects.equals(auth.get("subject"),selected.get("subject"))||!Objects.equals(auth.get("purpose"),selected.get("request_purpose")))throw denied("Actual owner approval task/subject/revision/purpose differs");
            Path file=protectedMember(str(selected,"member"));String source=R8FileIdentity.identity(file);
            byte[] bytes=read(file);if(!source.equals(str(selected,"source_identity"))||!source.equals(R8FileIdentity.identity(file))||!expected.digest().equals(Archive.sha256(bytes)))throw denied("Actual immutable approval source differs");
            return new ResolvedApproval(new R8Policy.ApprovalEvidence(bytes,digest,role,source),file);
        }catch(IOException e){throw denied("Actual owner approval acquisition failed");}
    }
    private static Map<String,Object> fields(Object value,String... keys){Map<String,Object> m=Json.object(value);if(!m.keySet().equals(Set.of(keys)))throw denied("Strict independent approval ledger shape differs");return m;}
    private static String str(Map<String,Object> m,String key){return Json.text(m.get(key));}
}
