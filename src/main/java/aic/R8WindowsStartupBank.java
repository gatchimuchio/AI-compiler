package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Publication;
import aic.R8NativeLedgerBootstrap.Region;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/** Typed value input bank in an owner-only, precharged Win32 section.
 * The guarded target first receives a read-only view; no target-supplied
 * address, raw handle, or expected oracle value becomes an input byte. */
final class R8WindowsStartupBank {
    private final R8NativeBootstrapHeap heap;
    private final R8GuardSupervisor supervisor;
    private final R8WindowsProtectedMapping mapping;
    private final R8NativeStartupBank.Material material;
    private final Ref materialRef,role;
    private final Region region;
    private final long frameOffset,bitmapOffset,observation;
    private R8WindowsProtectedMapping.TargetView target;
    private Ref published;

    private R8WindowsStartupBank(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8WindowsProtectedMapping mapping,
                                 R8NativeStartupBank.Material material,Ref materialRef,Ref role,Region region,long frameOffset,long bitmapOffset,long observation){
        this.heap=heap;this.supervisor=supervisor;this.mapping=mapping;this.material=material;this.materialRef=materialRef;this.role=role;
        this.region=region;this.frameOffset=frameOffset;this.bitmapOffset=bitmapOffset;this.observation=observation;
    }

    static R8WindowsStartupBank prepare(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8WindowsStartupAllocator allocator,
                                        Ref materialRef,R8NativeStartupBank.Material material,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        if(material.absent())return null;
        require(material.protectedArguments().isEmpty(),"Actual Windows protected root/token entry authority unavailable");
        require(material.proof().wire().equals(content(materialRef).wire()),"Actual Windows startup material identity differs");
        long extent=Math.addExact(Math.addExact(material.frameBytes(),material.bitmapBytes()),material.alignment()-1);
        long cap=heap.binding().grant().profile().cap("native_heap");
        long chargeCeiling=Math.min(cap,Math.multiplyExact(Math.floorDiv(Math.addExact(extent,65535),65536),65536));
        require(extent<=chargeCeiling&&material.frameBytes()<=heap.binding().grant().profile().cap("per_file_bytes")&&material.bitmapBytes()<=Integer.MAX_VALUE,"Actual startup bank extent exceeds admitted storage");
        byte[] payload=supervisor.readNativeAdmissionBytes(guarded(material.payload())),marks=supervisor.readNativeAdmissionBytes(guarded(material.bitmap()));
        require(marks.length==material.bitmapBytes()&&Archive.sha256(marks).equals(material.bitmap().sha256()),"Actual admitted startup bitmap differs");
        R8WindowsProtectedMapping mapping=allocator.allocateAdditional(extent,chargeCeiling,check);
        Allocation a=mapping.localAllocation();long base=a.base().longValueExact(),frameOffset=(-base)&(material.alignment()-1),bitmapOffset=Math.addExact(frameOffset,material.frameBytes());
        require(base>0&&Math.addExact(bitmapOffset,material.bitmapBytes())<=a.mappedBytes(),"Actual Windows bank frame or bitmap is outside the precharged section");
        Region region=new Region(a,a.base(),a.mappedBytes());long bitmapAddress=marks.length==0?0:Math.addExact(base,bitmapOffset);
        byte[] frame=R8NativeStartupBank.targetFrame(material,payload,bitmapAddress,heap.binding().runtime().runtimeInstance());
        long observation=heap.allocateIdentity();
        Ref role=supervisor.retainMetadata("windows-native-startup-bank-role",scope(heap,"ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT",Json.obj(
                "allocation_ref",a.receipt().wire(),"role","STARTUP_INPUT_BANK","startup_bank_ref",materialRef.wire(),"actual_precharged_bytes",Long.toString(a.chargedBytes()))));
        heap.assignBootstrapRole(heap.reservationFor(a),role);
        Ref reservation=supervisor.retainMetadata("windows-startup-bank-initialization",scope(heap,"ACTUAL_WINDOWS_STARTUP_BANK_LOCAL_RESERVATION",Json.obj(
                "allocation_ref",a.receipt().wire(),"actual_role_assignment_ref",role.wire(),"startup_bank_ref",materialRef.wire(),"observation_id",Long.toString(observation))));
        var claim=heap.beginInitialization(reservation,List.of(a));mapping.begin(claim,check);
        // Verify the actual virgin section, including padding, before inserting typed data.
        for(long offset=0;offset<region.bytes();){check.check();int count=(int)Math.min(65536L,region.bytes()-offset);byte[] before=mapping.read(claim,region,offset,count);
            require(Arrays.equals(before,new byte[count]),"Actual fresh startup bank contains data");offset+=count;}
        mapping.write(claim,region,frameOffset,frame);
        if(marks.length>0)mapping.write(claim,region,bitmapOffset,marks);
        mapping.fence(claim);
        require(Arrays.equals(frame,mapping.read(claim,region,frameOffset,frame.length))&&(marks.length==0||Arrays.equals(marks,mapping.read(claim,region,bitmapOffset,marks.length))),"Actual initialized startup-side frame or marks differ");
        MessageDigest digest=sha256();
        for(long offset=0;offset<region.bytes();){check.check();int count=(int)Math.min(65536L,region.bytes()-offset);digest.update(mapping.read(claim,region,offset,count));offset+=count;}
        String full=java.util.HexFormat.of().formatHex(digest.digest());
        Ref observed=supervisor.retainMetadata("windows-startup-bank-local-publication",scope(heap,"ACTUAL_WINDOWS_STARTUP_BANK_LOCAL_PUBLICATION",Json.obj(
                "allocation_ref",a.receipt().wire(),"actual_role_assignment_ref",role.wire(),"startup_bank_ref",materialRef.wire(),"actual_claim_ref",claim.evidence().wire(),
                "frame_address",Long.toString(Math.addExact(base,frameOffset)),"frame_bytes",Long.toString(frame.length),"bitmap_address",Long.toString(bitmapAddress),"bitmap_bytes",Long.toString(marks.length),
                "actual_frame_sha256",Archive.sha256(frame),"actual_bitmap_sha256",Archive.sha256(marks),"actual_full_backing_sha256",full)));
        mapping.finishLocal(claim,new Publication(reservation,claim.evidence(),observed,a.mappingIdentity(),a.base(),a.charge()),check);
        return new R8WindowsStartupBank(heap,supervisor,mapping,material,materialRef,role,region,frameOffset,bitmapOffset,observation);
    }

    Map<Allocation,Ref> roles(){return Map.of(region.allocation(),role);}

    synchronized void mapTarget(R8WindowsStartupAllocator allocator,R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(target==null,"Actual Windows input-bank target mapping already attempted");
        target=allocator.mapInputBank(mapping,role,gate,root,check);
    }

    synchronized Ref publish(R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8NativeRuntimeTablesBootstrap.WorkerRoot worker,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(target!=null&&published==null&&worker!=null,"Actual Windows read-only startup-bank view or worker unavailable");
        heap.verifyWindowsTargetView(heap.reservationFor(region.allocation()),target.observed(),gate.proof());
        var actual=target.actual();long base=actual.address().longValueExact(),frame=Math.addExact(base,frameOffset),bitmap=material.bitmapBytes()==0?0:Math.addExact(base,bitmapOffset);
        require(actual.allocationProtect()==2&&actual.currentProtect()==2,"Actual Windows startup bank is not mapped read-only");
        Ref physical=supervisor.retainMetadata("windows-native-startup-target-bank",scope(heap,"ACTUAL_NATIVE_STARTUP_TARGET_BANK_MAPPING",Json.obj(
                "state","OBSERVED","target_read_only",true,"payload_held",true,"actual_root_gate_ref",gate.proof().evidence().wire(),"actual_runtime_root_ref",worker.actualObservation().wire(),
                "startup_bank_ref",materialRef.wire(),"actual_target_view_ref",target.observed().wire(),"allocation_ref",region.allocation().receipt().wire(),
                "frame_address",Long.toString(frame),"frame_bytes",Long.toString(material.frameBytes()),"bitmap_address",Long.toString(bitmap),"bitmap_bytes",Long.toString(material.bitmapBytes()))));
        published=R8NativeStartupBank.observeMapping(supervisor,gate.proof(),worker,heap.binding().runtime().runtimeInstance(),materialRef,physical,observation,(address,bytes)->{
            long offset=Math.subtractExact(address,base);require(bytes>0&&offset>=0&&offset<=region.bytes()-bytes,"Actual typed startup read escaped mapped section");
            return mapping.readInitializedTarget(gate,root,target.observed(),region,offset,Math.toIntExact(bytes),check);
        },check);
        return published;
    }

    private static Map<String,Object> scope(R8NativeBootstrapHeap heap,String kind,Map<String,Object> facts){var out=Json.obj("kind",kind,"identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId());out.putAll(facts);return out;}
    private static Ref guarded(ContentRef ref){require(ref.present(),"Actual Windows startup material ref unavailable");return new Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());}
    private static ContentRef content(Ref ref){return ContentRef.present(ref.artifactId(),ref.mediaType(),ref.sizeBytes(),ref.sha256(),ref.location());}
    private static MessageDigest sha256(){try{return MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException impossible){throw new AssertionError(impossible);}}
    private static void require(boolean valid,String detail){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
