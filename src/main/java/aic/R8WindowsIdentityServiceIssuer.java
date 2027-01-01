package aic;

import java.util.Set;
import java.util.function.Supplier;

/** Windows D20_BROKER identity-only selection of the shared private service compiler. */
final class R8WindowsIdentityServiceIssuer {
    private final R8LinuxStreamServiceIssuer compiler;
    static boolean supports(R8NativeServiceConstruction.Context source){
        return source.grant().host()==R8Product.Host.WINDOWS&&Set.of(R8Product.Target.T_WX,R8Product.Target.T_WA).contains(source.grant().target())
                &&"file.identity.observe".equals(source.binding().serviceId());
    }
    R8WindowsIdentityServiceIssuer(R8NativeServiceConstruction.Context source,R8NativeCompilerMaterial.Installation installation,long site,Supplier<String> ids){
        compiler=R8LinuxStreamServiceIssuer.windowsIdentity(source,installation,site,ids);
    }
    R8NativeCompilation.ServiceInputs inputs(){return compiler.inputs();}
    R8NativeSelector.FunctionBody body(){return compiler.body();}
}
