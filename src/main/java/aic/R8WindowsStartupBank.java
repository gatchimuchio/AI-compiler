package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Publication;
import aic.R8NativeLedgerBootstrap.Region;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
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
    private R8NativeStartupBank.Material resolvedMaterial;private Ref resolvedRef,issuanceProof;private boolean initialized;

    private R8WindowsStartupBank(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8WindowsProtectedMapping mapping,
                                 R8NativeStartupBank.Material material,Ref materialRef,Ref role,Region region,long frameOffset,long bitmapOffset,long observation){
        this.heap=heap;this.supervisor=supervisor;this.mapping=mapping;this.material=material;this.materialRef=materialRef;this.role=role;
        this.region=region;this.frameOffset=frameOffset;this.bitmapOffset=bitmapOffset;this.observation=observation;
    }

    static R8WindowsStartupBank prepare(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8WindowsStartupAllocator allocator,
                                        Ref materialRef,R8NativeStartupBank.Material material,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        if(material.absent())return null;
        require(material.proof().wire().equals(content(materialRef).wire()),"Actual Windows startup material identity differs");
        long extent=Math.addExact(Math.addExact(material.frameBytes(),material.bitmapBytes()),material.alignment()-1);
        long cap=heap.binding().grant().profile().cap("native_heap");
        long chargeCeiling=Math.min(cap,Math.multiplyExact(Math.floorDiv(Math.addExact(extent,65535),65536),65536));
        require(extent<=chargeCeiling&&material.frameBytes()<=heap.binding().grant().profile().cap("per_file_bytes")&&material.bitmapBytes()<=Integer.MAX_VALUE,"Actual startup bank extent exceeds admitted storage");
        R8WindowsProtectedMapping mapping=allocator.allocateAdditional(extent,chargeCeiling,check);
        Allocation a=mapping.localAllocation();long base=a.base().longValueExact(),frameOffset=(-base)&(material.alignment()-1),bitmapOffset=Math.addExact(frameOffset,material.frameBytes());
        require(base>0&&Math.addExact(bitmapOffset,material.bitmapBytes())<=a.mappedBytes(),"Actual Windows bank frame or bitmap is outside the precharged section");
        Region region=new Region(a,a.base(),a.mappedBytes());
        long observation=heap.allocateIdentity();
        Ref role=supervisor.retainMetadata("windows-native-startup-bank-role",scope(heap,"ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT",Json.obj(
                "allocation_ref",a.receipt().wire(),"role","STARTUP_INPUT_BANK","startup_bank_ref",materialRef.wire(),"actual_precharged_bytes",Long.toString(a.chargedBytes()))));
        heap.assignBootstrapRole(heap.reservationFor(a),role);
        var bank=new R8WindowsStartupBank(heap,supervisor,mapping,material,materialRef,role,region,frameOffset,bitmapOffset,observation);
        if(material.protectedArguments().isEmpty())bank.initialize(material,materialRef,null,check);
        return bank;
    }

    boolean needsResolution(){return !material.protectedArguments().isEmpty();}
    private void initialize(R8NativeStartupBank.Material actual,Ref actualRef,R8ProtectedActorAuthority.NativeGate gate,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!initialized&&target==null&&actual.frameBytes()==material.frameBytes()&&actual.bitmapBytes()==material.bitmapBytes(),"Actual Windows startup bank initialization repeated or extent differs");
        Allocation a=region.allocation();long base=a.base().longValueExact();byte[] payload=supervisor.readNativeAdmissionBytes(guarded(actual.payload())),marks=supervisor.readNativeAdmissionBytes(guarded(actual.bitmap()));
        require(marks.length==actual.bitmapBytes()&&Archive.sha256(marks).equals(actual.bitmap().sha256()),"Actual admitted startup bitmap differs");long bitmapAddress=marks.length==0?0:Math.addExact(base,bitmapOffset);
        byte[] frame=R8NativeStartupBank.targetFrame(actual,payload,bitmapAddress,heap.binding().runtime().runtimeInstance());
        Ref reservation=supervisor.retainMetadata("windows-startup-bank-initialization",scope(heap,"ACTUAL_WINDOWS_STARTUP_BANK_LOCAL_RESERVATION",Json.obj(
                "allocation_ref",a.receipt().wire(),"actual_role_assignment_ref",role.wire(),"startup_bank_ref",actualRef.wire(),"actual_startup_template_ref",materialRef.wire(),"actual_root_gate_ref",gate==null?null:gate.evidence().wire(),"observation_id",Long.toString(observation))));
        var claim=gate==null?heap.beginInitialization(reservation,List.of(a)):heap.beginGatedInitialization(reservation,List.of(a),gate);mapping.begin(claim,check);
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
                "allocation_ref",a.receipt().wire(),"actual_role_assignment_ref",role.wire(),"startup_bank_ref",actualRef.wire(),"actual_claim_ref",claim.evidence().wire(),
                "frame_address",Long.toString(Math.addExact(base,frameOffset)),"frame_bytes",Long.toString(frame.length),"bitmap_address",Long.toString(bitmapAddress),"bitmap_bytes",Long.toString(marks.length),
                "actual_frame_sha256",Archive.sha256(frame),"actual_bitmap_sha256",Archive.sha256(marks),"actual_full_backing_sha256",full)));
        mapping.finishLocal(claim,new Publication(reservation,claim.evidence(),observed,a.mappingIdentity(),a.base(),a.charge()),check);
        resolvedMaterial=actual;resolvedRef=actualRef;initialized=true;
    }

    Map<Allocation,Ref> roles(){return Map.of(region.allocation(),role);}

    synchronized void mapTarget(R8WindowsStartupAllocator allocator,R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(initialized&&target==null,"Actual Windows input-bank not initialized or target mapping already attempted");
        target=allocator.mapInputBank(mapping,role,gate,root,check);
    }

    /** Resolve only the exact held, independently observed ROOT/token holes.
     * The bank's first target view remains read-only even in this deferred path. */
    synchronized void resolve(R8WindowsGuard.NativeRootGate gate,R8NativeRuntimeTablesBootstrap.WorkerRoot root,List<R8WindowsEntryIssuance.Issued> issued,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(needsResolution()&&!initialized&&target==null&&issued.size()==material.protectedArguments().size(),"Actual protected Windows startup issuance population differs");
        byte[] payload=supervisor.readNativeAdmissionBytes(guarded(material.payload())),bitmap=supervisor.readNativeAdmissionBytes(guarded(material.bitmap()));var seen=new HashSet<Long>();List<Object> proofs=new ArrayList<>();
        for(int i=0;i<issued.size();i++){
            check.check();var issue=issued.get(i);var argument=material.protectedArguments().get(i);supervisor.verifyControllerNativeProof(issue.proof());var source=supervisor.readNativeAdmissionContent(issue.proof());
            require(issue.descriptorId()>0&&seen.add(issue.descriptorId())&&issue.actor()==root.actor()&&issue.actorGeneration()==root.actorGeneration()&&issue.parameterId().equals(argument.parameterId())&&issue.typeId().equals(argument.typeId())&&issue.kind().equals(argument.kind())
                    &&"ACTUAL_WINDOWS_ENTRY_ISSUANCE".equals(source.get("kind"))&&heap.binding().plan().identity().equals(source.get("identity"))&&heap.lease().leaseId().equals(source.get("lease_id"))&&gate.proof().evidence().wire().equals(source.get("actual_root_gate_ref"))&&root.actualObservation().wire().equals(source.get("actual_runtime_root_ref"))&&materialRef.wire().equals(source.get("actual_startup_template_ref"))&&guarded(argument.source()).wire().equals(source.get("actual_source_ref"))&&guarded(argument.plan()).wire().equals(source.get("actual_plan_ref"))&&Long.toString(issue.descriptorId()).equals(source.get("actual_descriptor_id")),"Actual Windows issued protected descriptor differs from held template argument");
            int offset=Math.toIntExact(argument.offset());byte[] descriptor=ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(issue.descriptorId()).array();for(int j=0;j<8;j++){int at=offset+j,bit=1<<(at&7);require(payload[at]==0&&(bitmap[at/8]&bit)==0,"Actual protected Windows argument hole was already populated");payload[at]=descriptor[j];bitmap[at/8]=(byte)(bitmap[at/8]|bit);}proofs.add(issue.proof().wire());
        }
        issuanceProof=supervisor.retainMetadata("windows-entry-issuance-population",scope(heap,"ACTUAL_WINDOWS_ENTRY_ISSUANCE_POPULATION",Json.obj("actual_root_gate_ref",gate.proof().evidence().wire(),"actual_runtime_root_ref",root.actualObservation().wire(),"actual_startup_template_ref",materialRef.wire(),"actual_issues",proofs)));
        Ref actualPayload=supervisor.retainNativeWitnessBytes("windows-resolved-startup-argument-payload","application/octet-stream",payload),actualBitmap=supervisor.retainNativeWitnessBytes("windows-resolved-startup-argument-bitmap","application/octet-stream",bitmap);
        Map<String,Object> resolved=new LinkedHashMap<>(supervisor.readNativeAdmissionContent(materialRef));resolved.put("payload_ref",content(actualPayload).wire());resolved.put("bitmap_ref",content(actualBitmap).wire());resolved.put("actual_startup_template_ref",materialRef.wire());resolved.put("actual_entry_issuance_refs",proofs);resolved.put("actual_entry_issuance_population_ref",issuanceProof.wire());
        Ref ref=supervisor.retainMetadata("windows-resolved-startup-bank-material",resolved);initialize(R8NativeStartupBank.readMaterial(content(ref),supervisor.readNativeAdmissionContent(ref)),ref,gate.proof(),check);
    }

    synchronized Ref publish(R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8NativeRuntimeTablesBootstrap.WorkerRoot worker,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(initialized&&resolvedMaterial!=null&&resolvedRef!=null&&target!=null&&published==null&&worker!=null,"Actual Windows read-only startup-bank view or worker unavailable");
        heap.verifyWindowsTargetView(heap.reservationFor(region.allocation()),target.observed(),gate.proof());
        var actual=target.actual();long base=actual.address().longValueExact(),frame=Math.addExact(base,frameOffset),bitmap=resolvedMaterial.bitmapBytes()==0?0:Math.addExact(base,bitmapOffset);
        require(actual.allocationProtect()==2&&actual.currentProtect()==2,"Actual Windows startup bank is not mapped read-only");
        Ref physical=supervisor.retainMetadata("windows-native-startup-target-bank",scope(heap,"ACTUAL_NATIVE_STARTUP_TARGET_BANK_MAPPING",Json.obj(
                "state","OBSERVED","target_read_only",true,"payload_held",true,"actual_root_gate_ref",gate.proof().evidence().wire(),"actual_runtime_root_ref",worker.actualObservation().wire(),
                "startup_bank_ref",resolvedRef.wire(),"actual_target_view_ref",target.observed().wire(),"allocation_ref",region.allocation().receipt().wire(),
                "frame_address",Long.toString(frame),"frame_bytes",Long.toString(resolvedMaterial.frameBytes()),"bitmap_address",Long.toString(bitmap),"bitmap_bytes",Long.toString(resolvedMaterial.bitmapBytes()))));
        published=R8NativeStartupBank.observeMapping(supervisor,gate.proof(),worker,heap.binding().runtime().runtimeInstance(),resolvedRef,physical,observation,(address,bytes)->{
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
