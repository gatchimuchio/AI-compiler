package aic;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;

/** Explicit independently installed secret source. The credential never enters an evidence record,
 * environment, operation plan, prompt, command line or public response. */
final class R8InstalledModelCredential implements R8ModelTransport.SecretAccess {
    private static final LinkOption NOFOLLOW=LinkOption.NOFOLLOW_LINKS;
    private final Path path;private final String identity,owner,modified;private final long extent;private final Set<String> readers;
    private final R8Policy.Grant grant;
    private R8InstalledModelCredential(Path path,String identity,String owner,String modified,long extent,Set<String> readers,R8Policy.Grant grant){
        this.path=path;this.identity=identity;this.owner=owner;this.modified=modified;this.extent=extent;this.readers=readers;this.grant=grant;
    }
    private static AicException unavailable(){return new AicException("E_MODEL_CONFIG","Actual independently installed model credential unavailable");}
    private static String text(Map<String,Object> row,String key){return Json.text(row.get(key));}
    static R8InstalledModelCredential resolve(Map<String,Object> record,R8Policy.Grant grant){
        if(!record.keySet().equals(Set.of("schema","authorization_sha256","provider_id","path","file_identity","owner","modified_at","size_bytes","read_principals"))
                ||!"AIC.InstalledModelCredentialLocator/1".equals(record.get("schema"))||!R8ModelTransport.PROVIDER.equals(record.get("provider_id"))
                ||!grant.authorizationDigest().equals(record.get("authorization_sha256")))throw unavailable();
        Path path=Path.of(text(record,"path"));if(!path.isAbsolute()||!path.equals(path.normalize()))throw unavailable();
        long extent=R8Budget.unsigned(record.get("size_bytes"));if(extent<4||extent>1026)throw unavailable();
        Set<String> readers=Set.copyOf(Json.array(record.get("read_principals")).stream().map(Json::text).toList());if(readers.isEmpty()||!readers.contains(text(record,"owner")))throw unavailable();
        var result=new R8InstalledModelCredential(path,text(record,"file_identity"),text(record,"owner"),text(record,"modified_at"),extent,readers,grant);
        result.requireCurrent();return result;
    }
    @Override public void requireCurrent(){
        try{
            if(!java.time.Instant.now().isBefore(grant.expiry())||grant.permittedActions().stream().noneMatch(a->Set.of(R8Policy.Action.MODEL_INTAKE,R8Policy.Action.MODEL_GENERATE,R8Policy.Action.MODEL_EDIT,R8Policy.Action.MODEL_REPAIR).contains(a)))throw unavailable();
            if(!path.equals(path.toRealPath())||!Files.isRegularFile(path,NOFOLLOW)||!identity.equals(R8FileIdentity.identity(path))||!owner.equals(Files.getOwner(path,NOFOLLOW).getName()))throw unavailable();
            BasicFileAttributes actual=Files.readAttributes(path,BasicFileAttributes.class,NOFOLLOW);
            if(actual.size()!=extent||!modified.equals(actual.lastModifiedTime().toString()))throw unavailable();
            var posix=Files.getFileAttributeView(path,PosixFileAttributeView.class,NOFOLLOW);
            if(posix!=null){var attrs=posix.readAttributes();var p=attrs.permissions();if(p.contains(PosixFilePermission.GROUP_WRITE)||p.contains(PosixFilePermission.OTHERS_WRITE)||p.contains(PosixFilePermission.OTHERS_READ)||p.contains(PosixFilePermission.OTHERS_EXECUTE))throw unavailable();
                Set<String> actualReaders=new java.util.HashSet<>();if(p.contains(PosixFilePermission.OWNER_READ))actualReaders.add(owner);if(p.contains(PosixFilePermission.GROUP_READ))actualReaders.add("group:"+attrs.group().getName());if(!readers.equals(actualReaders))throw unavailable();}
            else{
                var acl=Files.getFileAttributeView(path,AclFileAttributeView.class,NOFOLLOW);if(acl==null)throw unavailable();
                Set<AclEntryPermission> writes=Set.of(AclEntryPermission.WRITE_DATA,AclEntryPermission.APPEND_DATA,AclEntryPermission.WRITE_ACL,AclEntryPermission.WRITE_OWNER,AclEntryPermission.DELETE,AclEntryPermission.WRITE_ATTRIBUTES);
                if(acl.getAcl().stream().anyMatch(entry->entry.type()==AclEntryType.ALLOW&&!entry.principal().getName().equals(owner)&&entry.permissions().stream().anyMatch(writes::contains)))throw unavailable();
                Set<String> actualReaders=acl.getAcl().stream().filter(entry->entry.type()==AclEntryType.ALLOW&&entry.permissions().contains(AclEntryPermission.READ_DATA)).map(entry->entry.principal().getName()).collect(java.util.stream.Collectors.toUnmodifiableSet());if(!readers.equals(actualReaders))throw unavailable();
            }
        }catch(java.io.IOException|IllegalArgumentException failure){throw unavailable();}
    }
    @Override public char[] readApprovedOpenAiCredential(){
        requireCurrent();byte[] bytes=null;
        try(var in=Files.newInputStream(path,NOFOLLOW)){
            bytes=in.readNBytes(Math.toIntExact(extent)+1);requireCurrent();if(bytes.length!=extent)throw unavailable();
            int n=bytes.length;if(n>0&&bytes[n-1]=='\n')n--;if(n>0&&bytes[n-1]=='\r')n--;
            char[] result=new char[n];boolean valid=n>=4&&n<=1024;
            for(int i=0;i<n;i++){int c=Byte.toUnsignedInt(bytes[i]);valid&=c<128;result[i]=(char)c;}
            if(!valid){Arrays.fill(result,'\0');throw unavailable();}return result;
        }catch(java.io.IOException failure){throw unavailable();}
        finally{if(bytes!=null)Arrays.fill(bytes,(byte)0);}
    }
}
