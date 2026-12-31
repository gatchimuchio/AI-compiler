package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Admission;
import aic.R8NativeLedgerBootstrap.Claim;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeLedgerBootstrap.TableGrant;
import aic.R8NativeSidecars.Field;
import aic.R8NativeSidecars.ObservedRecord;
import aic.R8NativeSidecars.RecordImage;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ProtectedNativeManagedPlan.LeaseIdentity;
import java.math.BigInteger;
import java.util.*;

/** Actual independently retained capture under the exclusive initial physical ledger claim. */
final class R8NativeInitialLedgerCapture implements R8ProtectedNativeManagedPlan.NativeCapture {
    private record Bytes(Region region,Ref evidence){}
    private record Table(String pointer,String kind,Bytes descriptor,Bytes backing){}
    private final Binding binding;private final LeaseIdentity lease;private final R8GuardSupervisor supervisor;private final R8NativeLocalLedgerController controller;
    private final Ref snapshot,boundary;private final String boundaryKind;private final Map<String,Table> tables;private final Map<BigInteger,Bytes> extents;

    private R8NativeInitialLedgerCapture(Binding b,LeaseIdentity lease,R8GuardSupervisor supervisor,R8NativeLocalLedgerController controller,Ref snapshot,Ref boundary,String boundaryKind,Bytes prefix,Map<String,Table> tables){
        this.binding=b;this.lease=lease;this.supervisor=supervisor;this.controller=controller;this.snapshot=snapshot;this.boundary=boundary;this.boundaryKind=boundaryKind;this.tables=Map.copyOf(tables);
        Map<BigInteger,Bytes> all=new LinkedHashMap<>();all.put(prefix.region().address(),prefix);for(Table table:tables.values()){require(all.putIfAbsent(table.descriptor().region().address(),table.descriptor())==null,"Actual initial ledger descriptor aliases another extent");if(table.backing().region()!=null)require(all.putIfAbsent(table.backing().region().address(),table.backing())==null,"Actual initial ledger backing aliases another extent");}extents=Map.copyOf(all);
    }

    static R8NativeInitialLedgerCapture capture(Binding b,LeaseIdentity lease,R8GuardSupervisor s,R8NativeLocalLedgerController c,Admission a,Claim claim,Ref actualLocalPublication,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        c.verifyClaim(b,a,claim);c.fence(a,claim);s.verifyControllerNativeProof(actualLocalPublication);
        long limit=b.grant().profile().cap("per_file_bytes");require(a.ledger().bytes()<=limit,"Actual initial ledger capture exceeds per-file limit");for(TableGrant grant:List.of(a.counters(),a.depths(),a.denials()))require(grant.descriptor().bytes()<=limit&&(grant.backing()==null||grant.backing().bytes()<=limit),"Actual initial ledger table capture exceeds per-file limit");
        Bytes prefix=readback(s,c,a,a.ledger(),check);Map<String,Table> tables=new LinkedHashMap<>();
        table(s,c,a,check,tables,"counter_table","BudgetCounterRecord",a.counters());table(s,c,a,check,tables,"depth_table","FrameDepthRecord",a.depths());table(s,c,a,check,tables,"denial_cells","DenialCellRecord",a.denials());
        // Check that the captured bytes are the same physical occurrence and content as the local publication source.
        c.fence(a,claim);Map<String,Object> publication=s.readNativeAdmissionContent(actualLocalPublication);Map<String,Object> hashes=Json.object(publication.get("local_region_sha256"));
        same(s,c,a,prefix,hashes,check);for(Table table:tables.values()){same(s,c,a,table.descriptor(),hashes,check);if(table.backing().region()!=null)same(s,c,a,table.backing(),hashes,check);}
        c.verifyClaim(b,a,claim);c.fence(a,claim);
        Ref boundary=s.retainMetadata("native-ledger-initial-capture-boundary",Json.obj("kind","ACTUAL_NATIVE_INITIAL_LEDGER_CAPTURE","identity",b.plan().identity(),"lease_id",lease.leaseId(),"actual_controller_admission_ref",b.actualControllerAdmission().wire(),"initialization_reservation_ref",claim.reservation().wire(),"initialization_start_ref",claim.evidence().wire(),"local_publication_ref",actualLocalPublication.wire(),"actual_exclusive_initial_readback",true,"actual_target_mapping_state","NOT_OBSERVED"));
        return finish(b,lease,s,c,a,prefix,tables,boundary,"ACTUAL_NATIVE_INITIAL_LEDGER_CAPTURE");
    }

    private static R8NativeInitialLedgerCapture finish(Binding b,LeaseIdentity lease,R8GuardSupervisor s,R8NativeLocalLedgerController c,Admission a,Bytes prefix,Map<String,Table> tables,Ref boundary,String kind){
        var runtime=b.runtime();Ref manifest=s.retainMetadata("native-ledger-byte-capture",Json.obj("schema","AIC.ProtectedNativeManagedSnapshot/1","lease",lease.wire(),"runtime_identity",Json.obj("runtime_instance",Long.toString(runtime.runtimeInstance()),"run_ledger_identity",Long.toString(runtime.ledgerId()),"ledger_generation",Long.toString(runtime.generation()),"authority_id",Long.toString(runtime.authorityId())),"actual_controller_admission_ref",b.actualControllerAdmission().wire(),"ledger_address",a.ledger().address().toString(),"ledger_charge",Long.toString(a.ledger().charge()),"ledger_bytes_ref",prefix.evidence().wire(),"tables",tables.values().stream().map(t->Json.obj("pointer_field",t.pointer(),"record_kind",t.kind(),"descriptor_address",t.descriptor().region().address().toString(),"descriptor_charge",Long.toString(t.descriptor().region().charge()),"descriptor_ref",t.descriptor().evidence().wire(),"backing_ref",t.backing().evidence().wire())).toList(),"actual_capture_boundary_ref",boundary.wire()));
        return new R8NativeInitialLedgerCapture(b,lease,s,c,manifest,boundary,kind,prefix,tables);
    }

    /** Capture actual bytes within one already authenticated local reservation mutation. */
    static R8NativeInitialLedgerCapture captureReservation(Binding b,LeaseIdentity lease,R8GuardSupervisor s,R8NativeLocalLedgerController c,Admission a,R8NativeBootstrapHeap.LocalLedgerTransaction transaction,R8NativeLedgerReservationAccess.Access access,String phase,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Set<String> allowed=transaction.kind()==R8NativeBootstrapHeap.LocalTransactionKind.RESERVE?Set.of("BEFORE_RESERVE","AFTER_RESERVE"):Set.of("BEFORE_SETTLE","AFTER_SETTLE");
        require(allowed.contains(phase)&&transaction.allocation().equals(a.ledger().allocation()),"Actual local native ledger transaction capture scope differs");
        return captureTransaction(b,lease,s,c,a,transaction.evidence(),transaction.readRegions(),access,phase,"ACTUAL_NATIVE_LOCAL_LEDGER_RESERVATION_CAPTURE","NOT_OBSERVED",Map.of(),check);
    }
    /** Actual controller-side shared-view capture under the exact suspended native root accounting claim.
     * Full same-backing target byte observation is independently retained by the physical mapper. */
    static R8NativeInitialLedgerCapture captureRootAccounting(Binding b,LeaseIdentity lease,R8GuardSupervisor s,R8NativeLocalLedgerController c,Admission a,R8NativeBootstrapHeap.RootAccountingTransaction transaction,R8NativeLedgerReservationAccess.Access access,String phase,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(Set.of("BEFORE_ROOT_ACCOUNTING","AFTER_ROOT_ACCOUNTING").contains(phase)&&transaction.allocation().equals(a.ledger().allocation()),"Actual native root accounting capture scope differs");
        s.nativeActorAuthority().verifyNativeGate(b.plan().operationId(),transaction.gate());
        String kind=switch(transaction.gate().phase()){case "SUSPENDED_NATIVE_IMAGE"->"ACTUAL_NATIVE_WINDOWS_ROOT_LEDGER_CAPTURE";case "SUSPENDED_DARWIN_IMAGE"->"ACTUAL_NATIVE_DARWIN_ROOT_LEDGER_CAPTURE";case "SUSPENDED_LINUX_IMAGE"->"ACTUAL_NATIVE_LINUX_ROOT_LEDGER_CAPTURE";default->throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual suspended root ledger capture unavailable");};
        return captureTransaction(b,lease,s,c,a,transaction.evidence(),transaction.readRegions(),access,phase,kind,"OBSERVED_SUSPENDED_NATIVE_ROOT",
                Json.obj("actual_root_gate_ref",transaction.gate().evidence().wire(),"actual_root_birth_ref",transaction.gate().root().birth().observation().wire(),
                        "actual_ledger_reservation_completion_ref",transaction.reserveCompletion().wire(),"initial_target_view_ref",transaction.originalTargetView().wire()),check);
    }
    private static R8NativeInitialLedgerCapture captureTransaction(Binding b,LeaseIdentity lease,R8GuardSupervisor s,R8NativeLocalLedgerController c,Admission a,Ref transaction,List<Region> regions,R8NativeLedgerReservationAccess.Access access,String phase,String kind,String targetState,Map<String,Object> additional,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        s.verifyControllerNativeProof(transaction);access.fence();Map<Region,Bytes> all=new LinkedHashMap<>();long limit=b.grant().profile().cap("per_file_bytes");
        for(Region region:regions){require(region.bytes()<=limit&&region.bytes()<=Integer.MAX_VALUE-8L,"Actual native reservation capture extent exceeds admitted limit");byte[] bytes=read(access,region,check);all.put(region,new Bytes(region,s.retainNativeWitnessBytes("native-ledger-reservation-bytes","application/octet-stream",bytes)));}
        access.fence();for(var entry:all.entrySet())require(Arrays.equals(s.readNativeAdmissionBytes(entry.getValue().evidence()),read(access,entry.getKey(),check)),"Actual local native ledger changed during reservation capture");
        Map<String,Table> tables=new LinkedHashMap<>();for(String pointer:List.of("counter_table","depth_table","denial_cells")){
            TableGrant grant=switch(pointer){case "counter_table"->a.counters();case "depth_table"->a.depths();default->a.denials();};String tableKind=switch(pointer){case "counter_table"->"BudgetCounterRecord";case "depth_table"->"FrameDepthRecord";default->"DenialCellRecord";};Bytes descriptor=all.get(grant.descriptor());require(descriptor!=null,"Actual local native reservation lost table descriptor");RecordImage row=R8NativeSidecars.decode("TableDescriptor",s.readNativeAdmissionBytes(descriptor.evidence()),0);R8NativeSidecars.verify(row,c);
            Bytes backing=grant.backing()==null?new Bytes(null,s.retainNativeWitnessBytes("native-ledger-reservation-empty","application/octet-stream",new byte[0])):all.get(grant.backing());require(backing!=null,"Actual local native reservation lost table backing");tables.put(pointer,new Table(pointer,tableKind,descriptor,backing));
        }
        access.fence();Map<String,Object> proof=Json.obj("kind",kind,"identity",b.plan().identity(),"lease_id",lease.leaseId(),"actual_controller_admission_ref",b.actualControllerAdmission().wire(),"transaction_ref",transaction.wire(),"phase",phase,"actual_exclusive_initial_readback",true,"actual_target_mapping_state",targetState);
        proof.putAll(additional);Ref boundary=s.retainMetadata("native-ledger-reservation-capture-boundary",proof);
        return finish(b,lease,s,c,a,Objects.requireNonNull(all.get(a.ledger())),tables,boundary,kind);
    }
    private static byte[] read(R8NativeLedgerReservationAccess.Access access,Region region,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{byte[] out=new byte[Math.toIntExact(region.bytes())];for(int offset=0;offset<out.length;){check.check();int count=Math.min(8192,out.length-offset);byte[] actual=access.read(region,offset,count);require(actual.length==count,"Actual native reservation byte readback differs");System.arraycopy(actual,0,out,offset,count);offset+=count;}return out;}

    private static void table(R8GuardSupervisor s,R8NativeLocalLedgerController c,Admission a,R8SymbolJson.Checkpoint k,Map<String,Table> tables,String pointer,String kind,TableGrant grant)throws R8ExecutionGuard.GuardFailure{
        Bytes descriptor=readback(s,c,a,grant.descriptor(),k);RecordImage row=R8NativeSidecars.decode("TableDescriptor",s.readNativeAdmissionBytes(descriptor.evidence()),0);R8NativeSidecars.verify(row,c);
        require(row.word("record_stride").equals(BigInteger.valueOf(R8NativeSidecars.stride(kind)))&&row.word("capacity_count").equals(BigInteger.valueOf(grant.capacity())),"Actual initial native table geometry differs");
        Bytes backing;if(grant.backing()==null){require(row.word("backing_extent").signum()==0,"Actual initial empty table geometry differs");backing=new Bytes(null,s.retainNativeWitnessBytes("native-ledger-initial-empty","application/octet-stream",new byte[0]));}
        else{require(grant.backing().address().equals(row.word("base"))&&BigInteger.valueOf(grant.backing().bytes()).equals(row.word("backing_extent"))&&BigInteger.valueOf(grant.backing().charge()).equals(row.word("charge_id")),"Actual initial table backing extent differs");backing=readback(s,c,a,grant.backing(),k);}
        tables.put(pointer,new Table(pointer,kind,descriptor,backing));
    }
    private static Bytes readback(R8GuardSupervisor s,R8NativeLocalLedgerController c,Admission a,Region region,R8SymbolJson.Checkpoint k)throws R8ExecutionGuard.GuardFailure{
        byte[] raw=read(c,a,region,k);return new Bytes(region,s.retainNativeWitnessBytes("native-ledger-initial-bytes","application/octet-stream",raw));
    }
    private static byte[] read(R8NativeLocalLedgerController c,Admission a,Region region,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(region.bytes()<=Integer.MAX_VALUE-8L,"Actual initial capture exceeds Java byte array extent");c.protectedExtent(region.address(),BigInteger.valueOf(region.bytes()),8,BigInteger.valueOf(region.charge()));byte[] out=new byte[Math.toIntExact(region.bytes())];for(int offset=0;offset<out.length;){check.check();int n=Math.min(8192,out.length-offset);byte[] actual=c.read(a,region,offset,n);require(actual.length==n,"Actual initial ledger capture readback length differs");System.arraycopy(actual,0,out,offset,n);offset+=n;}return out;
    }
    private static void same(R8GuardSupervisor s,R8NativeLocalLedgerController c,Admission a,Bytes bytes,Map<String,Object> hashes,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        byte[] raw=s.readNativeAdmissionBytes(bytes.evidence());require(Archive.sha256(raw).equals(hashes.get(bytes.region().address().toString()))&&Arrays.equals(raw,read(c,a,bytes.region(),check)),"Actual initial protected ledger changed during capture");
    }

    @Override public Ref snapshotRef(){return snapshot;}
    @Override public void verifyCaptured(LeaseIdentity actual,Ref controllerAdmission){require(lease.equals(actual)&&binding.actualControllerAdmission().equals(controllerAdmission),"Captured local ledger belongs to another action");supervisor.verifyControllerNativeProof(snapshot);supervisor.verifyControllerNativeProof(boundary);Map<String,Object> proof=supervisor.readNativeAdmissionContent(boundary);require(boundaryKind.equals(proof.get("kind"))&&binding.plan().identity().equals(proof.get("identity"))&&lease.leaseId().equals(proof.get("lease_id"))&&Boolean.TRUE.equals(proof.get("actual_exclusive_initial_readback")),"Actual local native capture boundary differs");}
    @Override public byte[] read(BigInteger address,int bytes,BigInteger charge){Bytes found=extents.get(address);require(found!=null&&bytes==found.region().bytes()&&charge.equals(BigInteger.valueOf(found.region().charge())),"Actual captured initial ledger extent differs");return supervisor.readNativeAdmissionBytes(found.evidence());}
    @Override public void identity(RecordImage image,Field field,BigInteger id){controller.identity(image,field,id);}
    @Override public void reference(RecordImage image,Field field,String domain,BigInteger id){controller.reference(image,field,domain,id);}
    @Override public void pointer(RecordImage image,Field field,BigInteger address){controller.pointer(image,field,address);}
    @Override public void protectedExtent(BigInteger address,BigInteger extent,int alignment,BigInteger charge){Bytes bytes=extents.get(address);require(bytes!=null&&extent.equals(BigInteger.valueOf(bytes.region().bytes())),"Actual independently captured initial ledger extent unavailable");controller.protectedExtent(address,extent,alignment,charge);}
    @Override public void processIdentity(BigInteger runtime,BigInteger generation,BigInteger scope){controller.processIdentity(runtime,generation,scope);}
    @Override public void commonLedger(BigInteger runtime,BigInteger ledger,BigInteger generation,BigInteger authority){controller.commonLedger(runtime,ledger,generation,authority);}
    @Override public ObservedRecord ledgerDescriptor(RecordImage ledger,BigInteger address,String pointer){Table table=tables.get(pointer);require(table!=null&&table.descriptor().region().address().equals(address),"Actual captured initial ledger descriptor differs");return new ObservedRecord(supervisor.readNativeAdmissionBytes(table.descriptor().evidence()),BigInteger.valueOf(table.descriptor().region().charge()));}
    private static void require(boolean condition,String message){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
