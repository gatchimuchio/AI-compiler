package aic;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.UserPrincipal;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import static java.nio.file.attribute.AclEntryPermission.*;

/** Pure Java ACL construction used in the qualified supervisor and the non-FFM worker. */
final class R8WorkerFileAcl {
    private R8WorkerFileAcl(){}
    static final Set<AclEntryPermission> OWNER=Set.copyOf(EnumSet.allOf(AclEntryPermission.class));
    static final Set<AclEntryPermission> DIRECTORY=Set.of(LIST_DIRECTORY,ADD_FILE,EXECUTE,
            READ_ATTRIBUTES,READ_NAMED_ATTRS,READ_ACL,SYNCHRONIZE);
    static final Set<AclEntryPermission> READ=Set.of(READ_DATA,READ_ATTRIBUTES,READ_NAMED_ATTRS,READ_ACL,SYNCHRONIZE);
    static final Set<AclEntryPermission> WRITE=Set.of(READ_DATA,WRITE_DATA,APPEND_DATA,READ_ATTRIBUTES,WRITE_ATTRIBUTES,
            READ_NAMED_ATTRS,WRITE_NAMED_ATTRS,READ_ACL,SYNCHRONIZE);
    static AicException blocked(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    static AclFileAttributeView view(Path path){
        AclFileAttributeView view=Files.getFileAttributeView(path,AclFileAttributeView.class,LinkOption.NOFOLLOW_LINKS);
        if(view==null)throw blocked("Actual Windows ACL view unavailable");
        return view;
    }
    private static AclEntry allow(UserPrincipal principal,Set<AclEntryPermission> permissions){
        return AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(principal)
                .setPermissions(permissions).setFlags(Set.of()).build();
    }
    static FileAttribute<List<AclEntry>> attribute(UserPrincipal owner,UserPrincipal worker,Set<AclEntryPermission> permissions) {
        if(owner.equals(worker))throw blocked("Distinct actual package principal required");
        List<AclEntry> entries=List.of(allow(owner,OWNER),allow(worker,permissions));
        return new FileAttribute<>() {
            @Override public String name(){return "acl:acl";}
            @Override public List<AclEntry> value(){return entries;}
        };
    }
    static List<AclEntry> ownerOnly(UserPrincipal owner){return List.of(allow(owner,OWNER));}
    static boolean exactOwnerOnly(List<AclEntry> rows,UserPrincipal owner){
        EnumSet<AclEntryPermission> rights=EnumSet.noneOf(AclEntryPermission.class);
        for(AclEntry row:rows){
            if(row.type()!=AclEntryType.ALLOW||!row.principal().equals(owner))return false;
            if(!row.flags().contains(AclEntryFlag.INHERIT_ONLY))rights.addAll(row.permissions());
        }
        return rights.equals(OWNER);
    }
    static boolean exact(List<AclEntry> rows,UserPrincipal owner,UserPrincipal worker,Set<AclEntryPermission> permissions){
        if(rows.size()<2||owner.equals(worker))return false;
        EnumSet<AclEntryPermission> effectiveOwner=EnumSet.noneOf(AclEntryPermission.class);
        boolean foundWorker=false;
        for(AclEntry row:rows){
            if(row.type()!=AclEntryType.ALLOW)return false;
            if(row.principal().equals(owner)){
                if(!row.flags().contains(AclEntryFlag.INHERIT_ONLY))effectiveOwner.addAll(row.permissions());
            }else if(row.principal().equals(worker)&&row.flags().isEmpty()&&row.permissions().equals(permissions)&&!foundWorker)foundWorker=true;
            else return false;
        }
        return effectiveOwner.equals(OWNER)&&foundWorker;
    }
    /** Called only by the worker inside its independently authenticated private run directory. */
    static FileAttribute<List<AclEntry>> workerFileAttribute(Path directory) {
        try{
            var identity=Files.readAttributes(directory,java.nio.file.attribute.BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
            if(!identity.isDirectory()||identity.isSymbolicLink()||identity.isOther()||!directory.equals(directory.toRealPath()))
                throw blocked("Actual private worker directory unavailable");
            var view=view(directory);UserPrincipal owner=view.getOwner(),worker=null;
            List<AclEntry> rows=view.getAcl();
            for(AclEntry e:rows)if(!e.principal().equals(owner)){
                if(worker!=null)throw blocked("Unexpected private worker ACL principal");
                worker=e.principal();
            }
            if(worker==null||!exact(rows,owner,worker,DIRECTORY))throw blocked("Actual worker directory ACL differs");
            if(!rows.equals(view.getAcl())||!owner.equals(view.getOwner()))throw blocked("Worker directory ACL changed");
            return attribute(owner,worker,WRITE);
        }catch(IOException e){throw blocked("Actual private worker ACL unavailable");}
    }
}
