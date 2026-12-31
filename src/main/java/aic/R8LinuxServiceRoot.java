package aic;

import aic.R8GuardChannel.Ref;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Map;

/** Actual controller-owned file scope, separate from compiler evidence.
 * The user's independently acquired request selects an existing directory. */
final class R8LinuxServiceRoot {
    private R8LinuxServiceRoot(){}

    static String verify(R8GuardSupervisor supervisor,R8Policy.Grant grant,Ref containmentRef,
                         Path root,String expectedIdentity,R8Policy.RootAccess access){
        supervisor.verifyControllerNativeProof(containmentRef);
        Map<String,Object> containment=supervisor.readNativeAdmissionContent(containmentRef);
        require("ACTUAL_LINUX_NATIVE_SELECTION_CONTAINMENT".equals(containment.get("kind")),"Actual Linux service containment proof differs");
        Ref installationRef=Ref.read(containment.get("actual_installation_ref"));
        supervisor.verifyControllerNativeProof(installationRef);
        Map<String,Object> installation=supervisor.readNativeAdmissionContent(installationRef);
        require("ACTUAL_LINUX_NATIVE_CONTROLLER_INSTALLATION".equals(installation.get("kind"))
                &&grant.authorizationDigest().equals(installation.get("authorization_sha256"))
                &&grant.target().id.equals(installation.get("target_id")),"Actual Linux controller installation for service root differs");
        Map<String,Object> controller=Json.object(installation.get("actual_controller_root"));
        Path privateRoot=Path.of(Json.text(controller.get("path"))),stage=Path.of(Json.text(containment.get("actual_root")));
        long uid=R8Budget.unsigned(controller.get("uid")),sandbox=R8Budget.unsigned(controller.get("sandbox_uid"));
        require(uid!=sandbox&&Long.toString(ProcessHandle.current().pid()).equals(controller.get("actual_supervisor_pid")),"Actual controller and sandbox ownership are not separated");
        require(root.isAbsolute()&&root.equals(root.normalize())&&root.startsWith(privateRoot)&&!root.equals(privateRoot)
                &&!root.startsWith(stage)&&!stage.startsWith(root),"Actual service root overlaps compiler evidence or is outside the approved controller directory");
        grant.requireRoot(access,root,true);
        try{
            require(privateRoot.equals(privateRoot.toRealPath())&&Archive.privateDirectory(privateRoot,true)
                    &&R8Policy.stableDirectoryIdentity(privateRoot).equals(controller.get("identity")),"Actual installed controller directory changed");
            require(((Number)Files.getAttribute(privateRoot,"unix:uid",LinkOption.NOFOLLOW_LINKS)).longValue()==uid,"Actual controller directory ownership changed");
            require(root.equals(root.toRealPath())&&Archive.privateDirectory(root,true)
                    &&((Number)Files.getAttribute(root,"unix:uid",LinkOption.NOFOLLOW_LINKS)).longValue()==uid,"Actual dedicated service directory is not controller-private");
            String actual=R8Policy.stableDirectoryIdentity(root);
            require(actual.equals(expectedIdentity),"Actual protected service root identity changed");
            return actual;
        }catch(IOException failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual dedicated Linux service root observation unavailable");}
    }
    private static void require(boolean condition,String detail){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
