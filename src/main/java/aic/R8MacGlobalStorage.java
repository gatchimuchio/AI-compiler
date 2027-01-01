package aic;

import aic.R8GuardChannel.Ref;
import aic.R8Product.Target;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Observes admitted typed globals in the held Darwin image before startup is released. */
final class R8MacGlobalStorage {
    private R8MacGlobalStorage() {}

    static List<R8LinuxGlobalStorage.Observed> observe(R8MacStartupCoordinator.Target target,
            List<R8LinuxGlobalStorage.Source> sources,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure {
        if(sources.isEmpty())return List.of();
        var local=target.local();var binding=local.binding();var supervisor=local.supervisor();var gate=target.gate();
        try{
            require(binding.grant().host()==R8Product.Host.MACOS&&Set.of(Target.T_MX,Target.T_MA).contains(binding.grant().target()),
                    "Actual Darwin static image observation requires an admitted macOS target");
            supervisor.nativeActorAuthority().verifyNativeGate(binding.plan().operationId(),gate.proof());
            Map<String,Object> request=supervisor.readNativeAdmissionContent(binding.plan().payload());
            Ref executable=Ref.read(request.get("executable_or_loader_ref"));Map<String,Object> image=gate.observeImage(target.root());
            long actualBase=R8Budget.unsigned(image.get("actual_image_base"));
            long preferredBase=R8Budget.unsigned(image.get("linked_image_base"));
            require(actualBase>0&&preferredBase>0,"Actual Darwin image bases are unavailable");
            List<R8LinuxGlobalStorage.Observed> result=new ArrayList<>();long imageCap=binding.grant().profile().cap("artifact_bytes");
            for(var source:sources){
                check.check();supervisor.verifyNativeAdmissionReference(source.image());
                require(source.image().equals(executable),"Actual Darwin static source is outside the admitted main image");
                long physical=source.physicalBytes();
                require(source.virtualAddress()>=preferredBase&&physical>0&&physical<=imageCap&&physical<=binding.grant().profile().cap("per_file_bytes")
                        &&physical<=Integer.MAX_VALUE-8L&&source.alignment()>0&&(source.alignment()&(source.alignment()-1))==0,
                        "Actual Darwin static initializer extent or alignment exceeds the admitted image bounds");
                long address=Math.addExact(actualBase,Math.subtractExact(source.virtualAddress(),preferredBase));
                require(address%source.alignment()==0,"Actual Darwin loaded global alignment differs from its link record");
                var region=gate.observeStoppedRegion(target.root(),address);
                require(region!=null&&region.includes(address,physical)&&(region.protection()&1)!=0&&(region.protection()&4)==0
                        &&(!source.writable()||(region.protection()&2)!=0),"Actual Darwin global does not occupy readable non-executable storage");
                Path expectedPath=supervisor.nativeAdmissionPath(source.image()).toRealPath();
                Path mappedPath=Path.of(gate.observeStoppedMappedFile(target.root(),address)).toRealPath();
                require(expectedPath.equals(mappedPath),"Actual Darwin global mapping belongs to another image");
                if(source.initializer()!=null){
                    supervisor.verifyNativeAdmissionReference(source.initializer());
                    require(source.initializer().sizeBytes()==source.bytes()&&source.initializer().sizeBytes()<=binding.grant().profile().cap("per_file_bytes")
                            &&source.initializer().sizeBytes()<=Integer.MAX_VALUE,"Actual Darwin retained initializer exceeds its admitted readback extent");
                }
                byte[] expected=source.initializer()==null?new byte[Math.toIntExact(source.bytes())]:supervisor.readNativeArtifactBytes(source.initializer());
                byte[] physicalRead=gate.observeStoppedBytes(target.root(),address,Math.toIntExact(physical));
                check.check();byte[] repeated=gate.observeStoppedBytes(target.root(),address,Math.toIntExact(physical));
                require(Arrays.equals(physicalRead,repeated),"Actual stopped Darwin global changed during observation");
                byte[] read=source.bytes()==0?new byte[0]:physicalRead;
                require(expected.length==source.bytes()&&Arrays.equals(expected,read)&&(source.bytes()!=0||physicalRead.length==1&&physicalRead[0]==0),
                        "Actual stopped Darwin global bytes differ from the typed initializer");
                BigInteger end=BigInteger.valueOf(address).add(BigInteger.valueOf(physical));
                for(var prior:result){BigInteger priorStart=BigInteger.valueOf(prior.address()),priorEnd=priorStart.add(BigInteger.valueOf(prior.source().physicalBytes()));
                    require(end.compareTo(priorStart)<=0||BigInteger.valueOf(address).compareTo(priorEnd)>=0,
                            "Actual Darwin static allocations overlap in the admitted image");}
                Ref readback=supervisor.retainNativeWitnessBytes("darwin-native-global-initializer-readback","application/octet-stream",read);
                Ref emptyAnchor=source.bytes()==0?supervisor.retainNativeWitnessBytes("darwin-native-empty-global-anchor-readback","application/octet-stream",physicalRead):null;
                Ref evidence=supervisor.retainMetadata("darwin-native-global-loaded-storage",Json.obj(
                        "kind","ACTUAL_DARWIN_NATIVE_GLOBAL_STORAGE_OBSERVATION","identity",binding.plan().identity(),
                        "lease_id",local.lease().leaseId(),"actual_root_gate_ref",gate.proof().evidence().wire(),
                        "actual_loader_entry_stop_ref",gate.actualLoaderStop().wire(),"actual_image_ref",source.image().wire(),
                        "actual_global_plan_ref",source.plan().wire(),"actual_static_template_ref",source.template().wire(),
                        "actual_link_contribution_ref",source.contribution().wire(),"module",source.module().wire(),
                        "global_id",source.global(),"actual_symbol_id",source.symbol(),"actual_native_name",source.nativeName(),
                        "actual_linked_va",Long.toString(source.virtualAddress()),"actual_preferred_image_base",Long.toString(preferredBase),
                        "actual_image_base",Long.toString(actualBase),"actual_address",Long.toString(address),
                        "actual_bytes",Long.toString(source.bytes()),"actual_physical_extent",Long.toString(physical),
                        "actual_alignment",Long.toString(source.alignment()),"actual_image_sha256",source.image().sha256(),
                        "actual_initializer_ref",source.initializer()==null?null:source.initializer().wire(),
                        "actual_readback_ref",readback.wire(),"actual_empty_anchor_ref",emptyAnchor==null?null:emptyAnchor.wire(),
                        "actual_initializer_matched",true,"payload_unstarted",true));
                result.add(new R8LinuxGlobalStorage.Observed(source,address,evidence,read));
            }
            return List.copyOf(result);
        }catch(IOException|RuntimeException|LinkageError failure){
            var unavailable=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin protected global load registration unresolved",true);
            unavailable.addSuppressed(failure);throw unavailable;
        }
    }

    private static void require(boolean condition,String message){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
