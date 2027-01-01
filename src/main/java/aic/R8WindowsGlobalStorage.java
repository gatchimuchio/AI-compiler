package aic;

import aic.R8GuardChannel.Ref;
import aic.R8Product.ArtifactKind;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Correlates retained typed global declarations with the pinned, stopped Windows PE image. */
final class R8WindowsGlobalStorage {
    private R8WindowsGlobalStorage() {}

    static List<R8LinuxGlobalStorage.Observed> observe(R8WindowsStartupCoordinator.TargetScope target,
            List<R8LinuxGlobalStorage.Source> sources,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure {
        if(sources.isEmpty())return List.of();
        var local=target.local();var binding=local.preallocation().binding();var supervisor=local.preallocation().supervisor();var gate=target.gate();
        try{
            require(Set.of(Target.T_WX,Target.T_WA).contains(binding.grant().target()),"Actual Windows static image observer requires an admitted Windows target");
            supervisor.nativeActorAuthority().verifyNativeGate(binding.plan().operationId(),gate.proof());
            Map<String,Object> request=supervisor.readNativeAdmissionContent(binding.plan().payload());
            Ref executable=ref(request.get("executable_or_loader_ref"));
            long imageCap=binding.grant().profile().cap("artifact_bytes");
            List<R8LinuxGlobalStorage.Observed> result=new ArrayList<>();
            for(var source:sources){
                check.check();Ref actualImage=source.image();boolean mainImage=actualImage.equals(executable);
                supervisor.verifyNativeAdmissionReference(actualImage);
                require(actualImage.sizeBytes()<=imageCap&&actualImage.sizeBytes()<=Integer.MAX_VALUE,
                        "Actual admitted Windows image exceeds the bounded static-source readback extent");
                byte[] image=supervisor.readNativeArtifactBytes(actualImage);
                require(image.length==actualImage.sizeBytes(),"Actual admitted Windows image readback extent differs from its retained reference");
                ArtifactKind kind=mainImage?ArtifactKind.EXE:ArtifactKind.SHARED_LIBRARY;
                Map<String,Object> structure=R8NativeImageReader.read(binding.grant().target(),kind,image,imageCap,check);
                require("PE32PLUS".equals(structure.get("format"))&&Archive.sha256(image).equals(actualImage.sha256()),
                        "Actual retained Windows static source is not the exact admitted PE image");
                long preferredBase=R8Budget.unsigned(Json.object(structure.get("loader")).get("image_base"));
                List<Map<String,Object>> regions=Json.array(structure.get("regions")).stream().map(Json::object).toList();
                long physical=source.physicalBytes();
                require(source.virtualAddress()>=preferredBase&&source.virtualAddress()-preferredBase<=0xffff_ffffL&&physical>0
                        &&physical<=binding.grant().profile().cap("per_file_bytes")&&physical<=Integer.MAX_VALUE-8L,
                        "Actual Windows static initializer extent exceeds the guarded image readback bound");
                long rva=source.virtualAddress()-preferredBase;
                List<Map<String,Object>> selected=regions.stream().filter(region->{
                    long start=R8Budget.unsigned(region.get("address")),extent=R8Budget.unsigned(region.get("memory_bytes"));
                    return !"HEADERS".equals(region.get("id"))&&rva>=start&&rva-start<=extent&&physical<=extent-(rva-start)
                            &&Boolean.TRUE.equals(region.get("read"))&&!Boolean.TRUE.equals(region.get("execute"))
                            &&Boolean.valueOf(source.writable()).equals(region.get("write"));
                }).toList();
                require(selected.size()==1,"Actual Windows static object lacks one exact non-executable PE section extent");
                R8WindowsGuard.NativeRootGate.StaticImageObservation mapped=gate.observeStoppedImageRva(target.root(),actualImage,mainImage,rva,Math.toIntExact(physical),source.writable(),check);
                require(mapped.rva()==rva&&mapped.imageSha256().equals(actualImage.sha256())
                        &&mapped.address().mod(BigInteger.valueOf(source.alignment())).signum()==0,
                        "Actual stopped Windows static image address or alignment differs from retained link evidence");
                if(source.initializer()!=null){
                    supervisor.verifyNativeAdmissionReference(source.initializer());
                    require(source.initializer().sizeBytes()==source.bytes()
                                    &&source.initializer().sizeBytes()<=binding.grant().profile().cap("per_file_bytes")
                                    &&source.initializer().sizeBytes()<=Integer.MAX_VALUE,
                            "Actual retained Windows initializer exceeds its admitted bounded readback extent");
                }
                byte[] expected=source.initializer()==null?new byte[Math.toIntExact(source.bytes())]:supervisor.readNativeArtifactBytes(source.initializer());
                require(expected.length==source.bytes(),"Actual retained Windows static initializer extent differs");
                byte[] physicalRead=mapped.bytes();byte[] read=source.bytes()==0?new byte[0]:physicalRead;
                require(Arrays.equals(expected,read)&&(source.bytes()!=0||physicalRead.length==1&&physicalRead[0]==0),
                        "Actual stopped Windows global bytes differ from the admitted typed initializer");
                BigInteger address=mapped.address(),end=address.add(BigInteger.valueOf(physical));
                for(var prior:result){BigInteger priorEnd=BigInteger.valueOf(prior.address()).add(BigInteger.valueOf(prior.source().physicalBytes()));
                    require(end.compareTo(BigInteger.valueOf(prior.address()))<=0||address.compareTo(priorEnd)>=0,
                            "Actual Windows static allocations overlap in the admitted image");}
                Ref readback=supervisor.retainNativeWitnessBytes("windows-native-global-initializer-readback","application/octet-stream",read);
                Ref emptyAnchor=source.bytes()==0?supervisor.retainNativeWitnessBytes("windows-native-empty-global-anchor-readback","application/octet-stream",physicalRead):null;
                Ref evidence=supervisor.retainMetadata("windows-native-global-loaded-storage",Json.obj(
                        "kind","ACTUAL_WINDOWS_NATIVE_GLOBAL_STORAGE_OBSERVATION","identity",binding.plan().identity(),
                        "lease_id",local.preallocation().lease().leaseId(),"actual_root_gate_ref",gate.proof().evidence().wire(),
                        "actual_loader_entry_stop_ref",gate.actualLoaderStop().wire(),"actual_image_ref",actualImage.wire(),"actual_image_artifact_kind",kind.name(),
                        "actual_global_plan_ref",source.plan().wire(),"actual_static_template_ref",source.template().wire(),
                        "actual_link_contribution_ref",source.contribution().wire(),"module",source.module().wire(),
                        "global_id",source.global(),"actual_symbol_id",source.symbol(),"actual_native_name",source.nativeName(),
                        "actual_linked_va",Long.toString(source.virtualAddress()),"actual_preferred_image_base",Long.toString(preferredBase),
                        "actual_linked_rva",Long.toString(rva),"actual_address",address.toString(),
                        "actual_bytes",Long.toString(source.bytes()),"actual_physical_extent",Long.toString(physical),
                        "actual_alignment",Long.toString(source.alignment()),"actual_image_sha256",mapped.imageSha256(),
                        "actual_image_file_id",mapped.fileId(),"actual_pe_region",selected.get(0),"actual_pages",mapped.pages(),
                        "actual_initializer_ref",source.initializer()==null?null:source.initializer().wire(),
                        "actual_readback_ref",readback.wire(),"actual_empty_anchor_ref",emptyAnchor==null?null:emptyAnchor.wire(),
                        "actual_initializer_matched",true,"payload_unstarted",true));
                result.add(new R8LinuxGlobalStorage.Observed(source,address.longValueExact(),evidence,read));
            }
            return List.copyOf(result);
        }catch(RuntimeException|LinkageError failure){
            var unavailable=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Windows protected global load registration unresolved",true);
            unavailable.addSuppressed(failure);throw unavailable;
        }
    }

    private static Ref ref(Object raw){
        var value=R8EvidenceStore.ContentRef.read(raw);
        require(value.present(),"Actual retained Windows image reference unavailable");
        return new Ref(value.artifactId(),value.sha256(),value.sizeBytes(),value.mediaType(),value.location());
    }
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
