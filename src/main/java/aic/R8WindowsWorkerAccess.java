package aic;

import java.io.IOException;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.UserPrincipal;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import jdk.incubator.foreign.CLinker;
import jdk.incubator.foreign.FunctionDescriptor;
import jdk.incubator.foreign.MemoryAccess;
import jdk.incubator.foreign.MemoryAddress;
import jdk.incubator.foreign.MemorySegment;
import jdk.incubator.foreign.ResourceScope;
import jdk.incubator.foreign.SymbolLookup;

import static java.nio.file.attribute.AclEntryPermission.*;
import static aic.R8WorkerFileAcl.*;

/** Exact approved Windows AppContainer access for a newly created private run stage. */
final class R8WindowsWorkerAccess {
    private final UserPrincipal owner,worker;
    private final Path root;
    private final String rootIdentity;
    private final R8Policy.Grant grant;
    private final List<AclEntry> rootAcl;

    private R8WindowsWorkerAccess(UserPrincipal owner,UserPrincipal worker,Path root,String identity,R8Policy.Grant grant,List<AclEntry> rootAcl) {
        if(owner.equals(worker))throw blocked("Actual package and owner must be distinct principals");
        this.owner=owner;this.worker=worker;this.root=root;this.rootIdentity=identity;this.grant=grant;this.rootAcl=List.copyOf(rootAcl);
    }

    static R8WindowsWorkerAccess fromBound(R8HostProviders.Bound bound,Path authorizedRoot) {
        Objects.requireNonNull(bound);Objects.requireNonNull(authorizedRoot);
        if(bound.grant.host()!=R8Product.Host.WINDOWS
                ||!(bound.prepared.install.facilities() instanceof R8HostProviders.WindowsFacilities windows))
            throw blocked("Actual approved Windows package control unavailable");
        bound.grant.require(R8Policy.Action.WRITE_STAGING);
        Path root=bound.grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,authorizedRoot,true);
        Archive.directoryAttributes(root);String identity=R8FileIdentity.identity(root);
        try {
            var view=view(root);UserPrincipal owner=view.getOwner(),worker=null;
            List<AclEntry> rows=view.getAcl();
            SidLookup lookup=null;
            for(AclEntry row:rows){
                if(row.type()!=AclEntryType.ALLOW||row.principal().equals(owner))continue;
                String name=row.principal().getName();
                boolean packageSid=windows.appContainerSid().equalsIgnoreCase(name);
                if(!packageSid){
                    if(lookup==null)lookup=new SidLookup(windows.advapi());
                    packageSid=lookup.matches(name,windows.appContainerSid());
                }
                if(packageSid){
                    if(worker!=null&&!worker.equals(row.principal()))throw blocked("Package principal identity ambiguous");
                    worker=row.principal();
                }
            }
            if(worker==null)throw blocked("Approved package SID absent from actual root ACL");
            final UserPrincipal actualWorker=worker;
            for(AclEntry row:rows)if(row.type()==AclEntryType.ALLOW&&!row.principal().equals(owner)
                    &&(row.flags().contains(AclEntryFlag.FILE_INHERIT)||row.flags().contains(AclEntryFlag.DIRECTORY_INHERIT)))
                throw blocked("Actual root ACL would inherit non-owner access into private stage");
            boolean traverse=rows.stream().anyMatch(row->row.type()==AclEntryType.ALLOW
                    &&row.principal().equals(actualWorker)&&row.permissions().containsAll(Set.of(LIST_DIRECTORY,EXECUTE,READ_ATTRIBUTES)));
            if(!traverse)throw blocked("Actual package cannot traverse approved root");
            if(!identity.equals(R8FileIdentity.identity(root))||!rows.equals(view.getAcl())||!owner.equals(view.getOwner()))
                throw blocked("Approved root ACL or identity changed during binding");
            return new R8WindowsWorkerAccess(owner,actualWorker,root,identity,bound.grant,rows);
        }catch(IOException|UnsupportedOperationException e){throw blocked("Cannot bind actual package access to approved root");}
    }

    private void verifyRoot(){
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,root,true);
        if(!rootIdentity.equals(R8FileIdentity.identity(root)))throw blocked("Approved Windows root identity changed");
        try{var actual=view(root);if(!owner.equals(actual.getOwner())||!rootAcl.equals(actual.getAcl()))
            throw blocked("Approved root ACL changed");}
        catch(IOException e){throw blocked("Approved root ACL cannot be re-observed");}
    }
    private Path underRoot(Path path,boolean existing){
        verifyRoot();Path actual=grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,path,existing);
        if(!actual.startsWith(root)||actual.equals(root))throw blocked("Worker access restricted to generated private descendant");
        return actual;
    }
    FileAttribute<List<AclEntry>> directoryAttribute(){verifyRoot();return attribute(owner,worker,DIRECTORY);}
    FileAttribute<List<AclEntry>> controllerFileAttribute(){verifyRoot();return attribute(owner,worker,READ);}
    static FileAttribute<List<AclEntry>> workerFileAttribute(Path directory){return R8WorkerFileAcl.workerFileAttribute(directory);}
    boolean directoryMatches(Path path) {
        try{
            Path actual=underRoot(path,true);Archive.directoryAttributes(actual);
            String identity=R8FileIdentity.identity(actual);var view=view(actual);
            boolean matches=owner.equals(view.getOwner())&&exact(view.getAcl(),owner,worker,DIRECTORY);
            return matches&&identity.equals(R8FileIdentity.identity(actual));
        }catch(IOException|RuntimeException e){return false;}
    }
    boolean fileMatches(Path path) {
        try{
            Path actual=underRoot(path,true);Archive.fileAttributes(actual);
            String identity=R8FileIdentity.identity(actual);var view=view(actual);
            List<AclEntry> rows=view.getAcl();
            return owner.equals(view.getOwner())&&(exact(rows,owner,worker,READ)||exact(rows,owner,worker,WRITE))
                    &&identity.equals(R8FileIdentity.identity(actual));
        }catch(IOException|RuntimeException e){return false;}
    }
    /** Remove only the actual qualified package's write ACE after immutable worker completion. */
    void sealFile(Path path) {
        Path actual=underRoot(path,true);Archive.fileAttributes(actual);
        String identity=R8FileIdentity.identity(actual);
        try{
            var view=view(actual);List<AclEntry> current=view.getAcl();
            if(!owner.equals(view.getOwner())||!(exact(current,owner,worker,WRITE)||exact(current,owner,worker,READ)))
                throw blocked("Private file ACL differs before sealing");
            if(!exact(current,owner,worker,READ))view.setAcl(attribute(owner,worker,READ).value());
            if(!owner.equals(view.getOwner())||!exact(view.getAcl(),owner,worker,READ)
                    ||!identity.equals(R8FileIdentity.identity(actual)))
                throw blocked("Actual sealed file ACL or identity readback differs");
        }catch(IOException|UnsupportedOperationException e){throw blocked("Cannot seal exact approved package file ACL");}
    }
    boolean ownerFileMatches(Path path){return ownerMatches(path,false);}
    boolean ownerDirectoryMatches(Path path){return ownerMatches(path,true);}
    private boolean ownerMatches(Path path,boolean directory){
        try{
            Path actual=underRoot(path,true);
            if(directory)Archive.directoryAttributes(actual);else Archive.fileAttributes(actual);
            String identity=R8FileIdentity.identity(actual);var view=view(actual);
            return owner.equals(view.getOwner())&&exactOwnerOnly(view.getAcl(),owner)&&identity.equals(R8FileIdentity.identity(actual));
        }catch(IOException|RuntimeException e){return false;}
    }
    void revokeFile(Path path){revoke(path,false);}
    void revokeDirectory(Path path){revoke(path,true);}
    /** Caller has independently established complete process/descendant quiescence. */
    private void revoke(Path path,boolean directory){
        Path actual=underRoot(path,true);
        if(directory)Archive.directoryAttributes(actual);else Archive.fileAttributes(actual);
        String identity=R8FileIdentity.identity(actual);
        try{
            var view=view(actual);List<AclEntry> current=view.getAcl();
            boolean shared=directory?exact(current,owner,worker,DIRECTORY):exact(current,owner,worker,READ)||exact(current,owner,worker,WRITE);
            if(!owner.equals(view.getOwner())||!shared&&!exactOwnerOnly(current,owner))
                throw blocked("Actual generated path ACL differs before revocation");
            if(shared)view.setAcl(ownerOnly(owner));
            if(!owner.equals(view.getOwner())||!exactOwnerOnly(view.getAcl(),owner)||!identity.equals(R8FileIdentity.identity(actual)))
                throw blocked("Actual package revocation readback or stable identity differs");
        }catch(IOException|UnsupportedOperationException e){throw blocked("Cannot revoke actual generated path package access");}
    }
    boolean sameBinding(Path candidateRoot){
        try{return root.equals(candidateRoot)&&rootIdentity.equals(R8FileIdentity.identity(candidateRoot));}
        catch(RuntimeException e){return false;}
    }

    /** Native SID lookup is supervisor-only; the unprivileged worker uses R8WorkerFileAcl. */
    private static final class SidLookup {
        private static final MemoryAddress NULL=MemoryAddress.NULL;
        private final MethodHandle lookup,expected,equals,free,lastError;
        SidLookup(R8HostProviders.PinnedFile advapi) {
            if(!Set.of("amd64","x86_64","aarch64","arm64").contains(System.getProperty("os.arch","").toLowerCase(java.util.Locale.ROOT))
                    ||!advapi.path().getFileName().toString().equalsIgnoreCase("advapi32.dll")
                    ||advapi.sizeBytes()>32L*1024*1024)throw blocked("Actual Windows 64-bit SID lookup ABI unavailable");
            verifyPin(advapi);System.load(advapi.path().toString());
            CLinker linker=CLinker.getInstance();
            if(CLinker.C_INT.byteSize()!=4||CLinker.C_LONG.byteSize()!=4||CLinker.C_POINTER.byteSize()!=8||CLinker.C_DOUBLE.byteSize()!=8)throw blocked("Actual Windows SID lookup LLP64 ABI geometry differs");
            lookup=linker.downcallHandle(symbol("LookupAccountNameW"),
                    MethodType.methodType(int.class,MemoryAddress.class,MemoryAddress.class,MemoryAddress.class,
                            MemoryAddress.class,MemoryAddress.class,MemoryAddress.class,MemoryAddress.class),
                    FunctionDescriptor.of(CLinker.C_INT,CLinker.C_POINTER,CLinker.C_POINTER,CLinker.C_POINTER,
                            CLinker.C_POINTER,CLinker.C_POINTER,CLinker.C_POINTER,CLinker.C_POINTER));
            expected=linker.downcallHandle(symbol("ConvertStringSidToSidW"),
                    MethodType.methodType(int.class,MemoryAddress.class,MemoryAddress.class),
                    FunctionDescriptor.of(CLinker.C_INT,CLinker.C_POINTER,CLinker.C_POINTER));
            equals=linker.downcallHandle(symbol("EqualSid"),MethodType.methodType(int.class,MemoryAddress.class,MemoryAddress.class),
                    FunctionDescriptor.of(CLinker.C_INT,CLinker.C_POINTER,CLinker.C_POINTER));
            free=linker.downcallHandle(symbol("LocalFree"),MethodType.methodType(MemoryAddress.class,MemoryAddress.class),
                    FunctionDescriptor.of(CLinker.C_POINTER,CLinker.C_POINTER));
            lastError=linker.downcallHandle(symbol("GetLastError"),MethodType.methodType(int.class),FunctionDescriptor.of(CLinker.C_INT));
            verifyPin(advapi);
        }
        private static MemoryAddress symbol(String name){
            return SymbolLookup.loaderLookup().lookup(name).orElseThrow(()->blocked("Actual pinned Win32 SID symbol missing: "+name));
        }
        private static void verifyPin(R8HostProviders.PinnedFile file){
            if(Archive.fileAttributes(file.path()).size()!=file.sizeBytes()
                    ||!Archive.sha256(R8FileIdentity.read(file.path(),file.sizeBytes())).equals(file.sha256()))
                throw blocked("Pinned SID library digest/size differs");
        }
        private static MemorySegment mem(long bytes,long alignment,ResourceScope s){
            return MemorySegment.allocateNative(bytes,alignment,s).fill((byte)0);
        }
        private static MemorySegment wide(String value,ResourceScope s){
            if(value==null||value.indexOf(0)>=0||value.length()>32767)throw blocked("Actual account identity invalid");
            MemorySegment segment=mem((value.length()+1L)*2,2,s);
            for(int i=0;i<value.length();i++)MemoryAccess.setShortAtOffset(segment,2L*i,(short)value.charAt(i));
            return segment;
        }
        boolean matches(String actualName,String approvedSid){
            try(ResourceScope s=ResourceScope.newConfinedScope()){
                MemorySegment name=wide(actualName,s),expectedSlot=mem(8,8,s);
                int converted=(int)expected.invokeExact(wide(approvedSid,s).address(),expectedSlot.address());
                if(converted==0)throw blocked("Approved package SID cannot be converted");
                MemoryAddress approved=MemoryAccess.getAddress(expectedSlot);
                if(approved.equals(NULL))throw blocked("Approved package SID absent");
                try{
                    MemorySegment sidLength=mem(4,4,s),domainLength=mem(4,4,s),use=mem(4,4,s);
                    int probe=(int)lookup.invokeExact(NULL,name.address(),NULL,sidLength.address(),NULL,domainLength.address(),use.address());
                    if(probe!=0||((int)lastError.invokeExact())!=122)return false;
                    long sidBytes=Integer.toUnsignedLong(MemoryAccess.getInt(sidLength));
                    long domainChars=Integer.toUnsignedLong(MemoryAccess.getInt(domainLength));
                    if(sidBytes<=0||sidBytes>1024||domainChars>32768)return false;
                    MemorySegment actual=mem(sidBytes,8,s),domain=mem(Math.max(2,domainChars*2),2,s);
                    int result=(int)lookup.invokeExact(NULL,name.address(),actual.address(),sidLength.address(),
                            domain.address(),domainLength.address(),use.address());
                    if(result==0)return false;
                    return (int)equals.invokeExact(actual.address(),approved)!=0;
                }finally{MemoryAddress released=(MemoryAddress)free.invokeExact(approved);if(!released.equals(NULL))throw blocked("Actual SID buffer release failed");}
            }catch(AicException e){throw e;}
            catch(Throwable e){throw blocked("Actual approved SID comparison unavailable");}
        }
    }
}
