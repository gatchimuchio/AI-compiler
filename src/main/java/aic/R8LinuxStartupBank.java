package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.util.*;

/** Physical read-only target input-bank backed by a separately precharged memfd. */
final class R8LinuxStartupBank {
    private final R8NativeBootstrapHeap heap;
    private final R8GuardSupervisor supervisor;
    private final R8LinuxProtectedMapping storage;
    private final R8NativeStartupBank.Material material;
    private final Ref materialRef;
    private final long frameOffset,bitmapOffset,observation;
    private boolean transferred,published;
    private Ref resolvedMaterial,issuanceProof;
    private R8LinuxStartupBank(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8LinuxProtectedMapping storage,R8NativeStartupBank.Material material,Ref materialRef,long frameOffset,long bitmapOffset,long observation){this.heap=heap;this.supervisor=supervisor;this.storage=storage;this.material=material;this.materialRef=materialRef;this.frameOffset=frameOffset;this.bitmapOffset=bitmapOffset;this.observation=observation;}
    private static Ref guarded(Object raw){ContentRef ref=ContentRef.read(raw);require(ref.present(),"Actual native startup source content unavailable");return new Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());}
    /** Read the exact worker-selected typed material through the actual action's
     * confirmed input binding. No oracle expectation enters the target bank. */
    static Ref materialRef(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor){
        var lease=heap.lease();var plan=heap.binding().plan();require(plan.ref().equals(lease.action()),"Actual startup argument plan lease differs");
        var admit=supervisor.readNativeAdmissionContent(plan.payload());var runner=supervisor.readNativeAdmissionContent(guarded(admit.get("runner_ref")));var input=supervisor.readNativeAdmissionContent(guarded(runner.get("input_binding_ref")));
        var argument=supervisor.readNativeAdmissionContent(guarded(input.get("typed_argument_plan_ref")));require("ACTUAL_NATIVE_ARGUMENT_MATERIALIZATION".equals(argument.get("kind"))&&Objects.equals(admit.get("input_ref"),argument.get("input_ref"))&&Objects.equals(admit.get("argv"),argument.get("argv")),"Actual startup argument materialization differs from the admitted native input");
        Ref material=guarded(argument.get("startup_bank_ref"));var row=supervisor.readNativeAdmissionContent(material);require(Objects.equals(row.get("entry_ref"),argument.get("entry_ref"))&&Objects.equals(row.get("signature_ref"),argument.get("signature_ref")),"Actual startup bank entry/signature scope differs");return material;
    }
    /** Called before initializing the common ledger, so all bank pages are charged
     * in its actual initial native heap accounting. */
    static R8LinuxStartupBank prepare(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8HostProviders.Bound host,Path root,Ref rootProof,Ref pinProof,
                                      R8HostProviders.PinnedFile libc,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Ref ref=materialRef(heap,supervisor);var material=R8NativeStartupBank.readMaterial(ContentRef.present(ref.artifactId(),ref.mediaType(),ref.sizeBytes(),ref.sha256(),ref.location()),supervisor.readNativeAdmissionContent(ref));
        if(material.absent())return null;
        long extent=Math.addExact(Math.addExact(material.frameBytes(),material.bitmapBytes()),material.alignment()-1);Ref admission=R8NativeMappingAuthorities.retainHostAdmission(heap,supervisor,host,root,rootProof,pinProof);
        var action=R8Policy.Action.valueOf(heap.binding().plan().operation().name());var request=new R8LinuxProtectedMapping.Request(heap.binding(),action,root,libc,admission,extent,R8LinuxProtectedMapping.roundedCharge(extent));
        R8LinuxProtectedMapping mapping=R8LinuxProtectedMapping.create(request,R8NativeMappingAuthorities.linux(heap,supervisor,host),check);var allocated=mapping.localAllocation();long base=allocated.base().longValueExact(),offset=(-base)&(material.alignment()-1),bitmap=Math.addExact(offset,material.frameBytes());
        require(Math.addExact(bitmap,material.bitmapBytes())<=allocated.mappedBytes(),"Actual allocated input bank alignment/extent unavailable");
        Ref role=supervisor.retainMetadata("linux-native-startup-bank-role",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",allocated.receipt().wire(),"role","STARTUP_INPUT_BANK","startup_bank_ref",ref.wire(),"actual_precharged_bytes",Long.toString(allocated.chargedBytes())));heap.assignBootstrapRole(heap.reservationFor(allocated),role);
        return new R8LinuxStartupBank(heap,supervisor,mapping,material,ref,offset,bitmap,heap.allocateIdentity());
    }
    synchronized R8LinuxProtectedMapping.ManagerTransfer beginTransfer(R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{require(!transferred,"Actual startup bank manager transfer already attempted");transferred=true;return storage.beginInputBankTransfer(heap,supervisor,check);}
    R8NativeStartupBank.Material material(){return material;}
    Ref materialRef(){return materialRef;}
    synchronized Ref resolvedMaterialRef(){return Objects.requireNonNull(resolvedMaterial,"Actual held startup bank material not published");}
    synchronized Ref issuanceProof(){return issuanceProof;}
    synchronized Ref publish(R8LinuxGuard.NativeRootGate gate,R8NativeRuntimeTablesBootstrap.WorkerRoot root,List<R8LinuxEntryIssuance.Issued> issued,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(transferred&&!published,"Actual startup bank transfer not available");published=true;
        var selected=resolve(gate,root,issued,check);Ref actual=storage.publishInputBank(heap,supervisor,gate,root,selected,resolvedMaterial,frameOffset,bitmapOffset,check);
        return R8NativeStartupBank.observeMapping(supervisor,gate.proof(),root,heap.binding().runtime().runtimeInstance(),resolvedMaterial,actual,observation,(address,bytes)->{try{byte[] data=new byte[Math.toIntExact(bytes)];for(int offset=0;offset<data.length;){check.check();int count=Math.min(65536,data.length-offset);byte[] read=gate.read(Math.addExact(address,offset),count);System.arraycopy(read,0,data,offset,count);offset+=count;}return data;}catch(java.io.IOException failure){var error=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual startup bank held-process readback unavailable",true);error.addSuppressed(failure);throw error;}},check);
    }
    private R8NativeStartupBank.Material resolve(R8LinuxGuard.NativeRootGate gate,R8NativeRuntimeTablesBootstrap.WorkerRoot root,List<R8LinuxEntryIssuance.Issued> issued,R8SymbolJson.Checkpoint check){
        require(issued.size()==material.protectedArguments().size(),"Actual protected input issuance population differs");
        if(issued.isEmpty()){resolvedMaterial=materialRef;return material;}
        byte[] payload=supervisor.readNativeAdmissionBytes(guarded(material.payload().wire())),bitmap=supervisor.readNativeAdmissionBytes(guarded(material.bitmap().wire()));
        var seen=new HashSet<Long>();var proofs=new ArrayList<Object>();
        for(int i=0;i<issued.size();i++){
            check.check();var issue=issued.get(i);var arg=material.protectedArguments().get(i);
            supervisor.verifyControllerNativeProof(issue.proof());var actual=supervisor.readNativeAdmissionContent(issue.proof());
            require(issue.descriptorId()>0&&seen.add(issue.descriptorId())&&issue.actor()==root.actor()&&issue.generation()==root.actorGeneration()
                    &&issue.parameterId().equals(arg.parameterId())&&issue.typeId().equals(arg.typeId())&&issue.kind().equals(arg.kind())
                    &&"ACTUAL_LINUX_ENTRY_ISSUANCE".equals(actual.get("kind"))&&heap.lease().leaseId().equals(actual.get("lease_id"))
                    &&heap.binding().plan().identity().equals(actual.get("identity"))&&gate.proof().evidence().wire().equals(actual.get("actual_root_gate_ref"))
                    &&root.actualObservation().wire().equals(actual.get("actual_runtime_root_ref"))&&materialRef.wire().equals(actual.get("actual_startup_template_ref"))
                    &&guarded(arg.source().wire()).wire().equals(actual.get("actual_source_ref"))&&guarded(arg.plan().wire()).wire().equals(actual.get("actual_plan_ref"))
                    &&Long.toString(issue.descriptorId()).equals(actual.get("actual_descriptor_id")),"Actual protected startup descriptor or issuance proof differs");
            int offset=Math.toIntExact(arg.offset());byte[] descriptor=ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(issue.descriptorId()).array();
            for(int j=0;j<8;j++){int at=offset+j,bit=1<<(at&7);require(payload[at]==0&&(bitmap[at/8]&bit)==0,"Actual protected startup argument hole was already populated");payload[at]=descriptor[j];bitmap[at/8]=(byte)(bitmap[at/8]|bit);}
            proofs.add(issue.proof().wire());
        }
        issuanceProof=supervisor.retainMetadata("linux-entry-issuance-population",Json.obj("kind","ACTUAL_LINUX_ENTRY_ISSUANCE_POPULATION","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),
                "actual_root_gate_ref",gate.proof().evidence().wire(),"actual_runtime_root_ref",root.actualObservation().wire(),"actual_startup_template_ref",materialRef.wire(),"actual_issues",proofs));
        Ref actualPayload=supervisor.retainNativeWitnessBytes("linux-resolved-startup-argument-payload","application/octet-stream",payload),actualBitmap=supervisor.retainNativeWitnessBytes("linux-resolved-startup-argument-bitmap","application/octet-stream",bitmap);
        Map<String,Object> row=new LinkedHashMap<>(supervisor.readNativeAdmissionContent(materialRef));
        row.put("payload_ref",content(actualPayload).wire());row.put("bitmap_ref",content(actualBitmap).wire());row.put("actual_startup_template_ref",materialRef.wire());
        row.put("actual_entry_issuance_refs",proofs);row.put("actual_entry_issuance_population_ref",issuanceProof.wire());
        resolvedMaterial=supervisor.retainMetadata("linux-resolved-startup-bank-material",row);
        return R8NativeStartupBank.readMaterial(content(resolvedMaterial),supervisor.readNativeAdmissionContent(resolvedMaterial));
    }
    private static ContentRef content(Ref ref){return ContentRef.present(ref.artifactId(),ref.mediaType(),ref.sizeBytes(),ref.sha256(),ref.location());}
    synchronized void retireTerminal(Ref boundary,Ref history,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{require(published,"Actual target startup bank publication unavailable");storage.retireTerminal(heap,supervisor,boundary,history,check);}
    synchronized void retireUnexposed(R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{require(!transferred&&!published,"Actual unexposed startup bank unavailable");storage.retire(heap.localRetirement(heap.reservationFor(storage.localAllocation())),check);}
    synchronized void holdTerminalUnknown(){try{storage.hold();}catch(R8ExecutionGuard.GuardFailure ignored){/* retain unresolved custody */}}
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
