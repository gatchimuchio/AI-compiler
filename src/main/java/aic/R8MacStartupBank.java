package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Region;
import java.util.Arrays;
import java.util.Objects;

/** The guarded Darwin typed startup input uses its actual charged backing.
 * Protected handles require independent entry issuance before mapping. */
final class R8MacStartupBank {
    private final R8NativeBootstrapHeap heap;
    private final R8GuardSupervisor supervisor;
    private final R8MacRuntimeBackings backings;
    private final R8NativeStartupBank.Material material;
    private final Ref materialRef;
    private final Region region;
    private final long observation;
    private Ref published;

    private R8MacStartupBank(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8MacRuntimeBackings backings,
                             R8NativeStartupBank.Material material,Ref materialRef,Region region,long observation){
        this.heap=heap;this.supervisor=supervisor;this.backings=backings;this.material=material;this.materialRef=materialRef;this.region=region;this.observation=observation;
    }

    static R8NativeStartupBank.Material selected(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor){
        Ref source=R8LinuxStartupBank.materialRef(heap,supervisor);
        var result=R8NativeStartupBank.readMaterial(content(source),supervisor.readNativeAdmissionContent(source));
        require(result.protectedArguments().isEmpty(),"Actual Darwin protected ROOT/token startup issuance unavailable");return result;
    }

    static R8MacStartupBank prepare(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8MacRuntimeBackings backings,
                                    R8NativeStartupBank.Material material,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        if(material.absent())return null;
        Ref source=guarded(material.proof());require(material.protectedArguments().isEmpty()&&source.equals(R8LinuxStartupBank.materialRef(heap,supervisor)),"Actual Darwin startup material differs from admitted input");
        long extent=Math.addExact(material.frameBytes(),material.bitmapBytes());require(extent>0&&material.frameBytes()<=heap.binding().grant().profile().cap("per_file_bytes")&&material.bitmapBytes()<=heap.binding().grant().profile().cap("per_file_bytes"),"Actual Darwin startup input exceeds admitted extent");
        Region region=backings.allocate("STARTUP_INPUT_BANK",extent,Math.toIntExact(material.alignment()),check);
        return new R8MacStartupBank(heap,supervisor,backings,material,source,region,heap.allocateIdentity());
    }

    synchronized Ref publish(R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord actor,R8NativeRuntimeTablesBootstrap.WorkerRoot worker,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(published==null&&worker!=null&&gate.proof().root().equals(actor),"Actual Darwin startup input publication occurrence differs");
        supervisor.verifyControllerNativeProof(worker.actualObservation());byte[] payload=supervisor.readNativeAdmissionBytes(guarded(material.payload())),marks=supervisor.readNativeAdmissionBytes(guarded(material.bitmap()));
        require(marks.length==material.bitmapBytes()&&Archive.sha256(marks).equals(material.bitmap().sha256()),"Actual Darwin startup bitmap differs");
        long frameAddress=region.address().longValueExact(),bitmapAddress=marks.length==0?0:Math.addExact(frameAddress,material.frameBytes());
        byte[] frame=R8NativeStartupBank.targetFrame(material,payload,bitmapAddress,heap.binding().runtime().runtimeInstance());
        Ref reserve=supervisor.retainMetadata("darwin-native-startup-bank-reservation",Json.obj("kind","ACTUAL_DARWIN_STARTUP_BANK_RESERVATION","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"actual_root_gate_ref",gate.proof().evidence().wire(),"actual_runtime_root_ref",worker.actualObservation().wire(),"allocation_ref",region.allocation().receipt().wire(),"actual_role_assignment_ref",backings.role(region).wire(),"startup_bank_ref",materialRef.wire(),"observation_id",Long.toString(observation)));
        var claim=backings.claim(reserve,java.util.List.of(region),check);backings.write(claim,region,0,frame);if(marks.length>0)backings.write(claim,region,frame.length,marks);backings.fence(claim);
        require(Arrays.equals(frame,backings.read(region,0,frame.length,check))&&(marks.length==0||Arrays.equals(marks,backings.read(region,frame.length,marks.length,check))),"Actual Darwin initialized startup input bytes differ");
        Ref initialize=backings.publish(claim,check).publication();Ref sealed=backings.sealInputBank(region,check);supervisor.verifyControllerNativeProof(sealed);var actual=supervisor.readNativeAdmissionContent(sealed);
        require("1".equals(actual.get("actual_current_protection"))&&"1".equals(actual.get("actual_maximum_protection")),"Actual Darwin startup frame lacks read-only maximum protection");
        Ref mapping=supervisor.retainMetadata("darwin-native-startup-target-bank",Json.obj("kind","ACTUAL_NATIVE_STARTUP_TARGET_BANK_MAPPING","state","OBSERVED","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"actual_root_gate_ref",gate.proof().evidence().wire(),"actual_runtime_root_ref",worker.actualObservation().wire(),"startup_bank_ref",materialRef.wire(),"actual_target_view_ref",backings.freshView(region).wire(),"actual_initialization_ref",initialize.wire(),"actual_read_only_view_ref",sealed.wire(),"allocation_ref",region.allocation().receipt().wire(),"target_read_only",true,"payload_held",true,"frame_address",Long.toString(frameAddress),"frame_bytes",Long.toString(material.frameBytes()),"bitmap_address",Long.toString(bitmapAddress),"bitmap_bytes",Long.toString(material.bitmapBytes())));
        published=R8NativeStartupBank.observeMapping(supervisor,gate.proof(),worker,heap.binding().runtime().runtimeInstance(),materialRef,mapping,observation,(address,bytes)->{
            long offset=Math.subtractExact(address,frameAddress);require(bytes>0&&offset>=0&&offset<=region.bytes()-bytes,"Actual Darwin startup input readback outside exact region");return backings.read(region,offset,Math.toIntExact(bytes),check);
        },check);return published;
    }
    private static ContentRef content(Ref ref){return ContentRef.present(ref.artifactId(),ref.mediaType(),ref.sizeBytes(),ref.sha256(),ref.location());}
    private static Ref guarded(ContentRef ref){require(ref.present(),"Actual Darwin startup source content unavailable");return new Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());}
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
