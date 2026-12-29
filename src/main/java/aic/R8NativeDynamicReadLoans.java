package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeValueFrame.EntryFrames;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Protected per-frame inventory of ordinary loans created by observed nested dynamic reads. */
final class R8NativeDynamicReadLoans {
    private static final long MAGIC=0x00314f5244434941L;
    private static final int HEADER=152,STRIDE=264;
    private static final int USED=120,CAPACITY=128,STATE=136,CLOSURE=144;
    private static final int EVENT=0,OBSERVATION=8,SITE=16,ARRAY=24,ARRAY_ALLOCATION=32,ARRAY_GENERATION=40,ARRAY_LEASE=48,INDEX=56,
            CELL=64,PATH=72,PATH_GENERATION=80,ORIGINAL=88,SUCCESSOR=96,TYPE=104,ALLOCATION=112,GENERATION=120,LEASE=128,
            PARENT=136,LOWER=144,UPPER=152,GRANT=160,RECIPIENT_LIFETIME=168,GROUP=176,ENTRY_TICKET=184,FRAME_RECEIPT=192,CAPTURE=200,PARAMETER=208,PIECE=216,SOURCE_LOAN_RECEIPT=224,LIFETIME_PROOF=232,SOURCE_POLICY_PROOF=240,LEASE_PROOF=248,SOURCE_KIND=256;
    private static final long OPEN=1,RETIRED=2,UNKNOWN=3;
    private static final String L="LeaseRecord",A="AllocationHeader";
    private R8NativeDynamicReadLoans(){}
    record Binding(Reg slice,Reg generation,Reg charge,Reg frameReceipt){Binding{for(Reg r:List.of(slice,generation,charge,frameReceipt))Objects.requireNonNull(r);}}
    record FrameBinding(Binding actual,FunctionEntry retainedEntry){
        FrameBinding{if((actual==null)==(retainedEntry==null))throw invalid("Exact entered or retained nested read registry binding required");}
    }
    record Registry(Binding binding,Reg base,Reg used,Reg capacity,Reg extent){}
    record Origin(Reg present,Reg rootLease,Reg arrayLease,Reg ticket,Reg frameReceipt,Reg captureEvidence,Reg parameter,Reg piece,Reg originalReceipt,Reg group,
                  Reg originalDescriptor,Reg originalType,Reg referentAllocation,Reg referentGeneration,Reg originalParent,Reg lower,Reg upper,Reg readEvent,Reg readObservation,
                  Reg lifetimeEvidence,Reg sourcePolicyEvidence,Reg leaseEvidence,Reg sourceKind){}
    record CloseReservation(Runtime runtime,R8NativeScopeRetirement.Closure closure,Binding registry,Reg atomicGate,Reg evidence,CloseAuthority authority){}
    record CloseResult(Reg status,Reg observation){}
    record Settlement(Reg event,Reg originalGroup,Reg lease,Reg allocation,Reg generation,Reg holder,Reg state,Reg successor,Reg type,Reg terminal,Reg evidence){}
    interface CloseAuthority {
        Settlement settledLocked(R8WordBuilder b,CloseReservation reservation,Reg retainedRow,Label unknown);
        R8NativeCallBorrow.Start startLocked(R8WordBuilder b,CloseReservation reservation,Registry registry,Reg retireCount,Label unknown);
        R8NativeCallBorrow.PreparedReceipt prepareReceiptLocked(R8WordBuilder b,CloseReservation reservation,Registry registry,Reg actualStart,Label unknown);
        void commitReceiptLocked(R8WordBuilder b,R8NativeCallBorrow.PreparedReceipt receipt);
        Reg refused(R8WordBuilder b,CloseReservation reservation,Reg actualNoStart);
        Reg unresolved(R8WordBuilder b,CloseReservation reservation,Reg actualStart);
    }
    static boolean needed(FunctionEntry entry){
        return entry.function().nodes().values().stream().anyMatch(n->n.resultType()!=null&&R8NativeDynamicOrdinaryRead.needs(entry.graph(),n.resultType())&&
                (n.opId().equals("dynamic_array.get")||n.opId().equals("load")&&(R8NativeDynamicLoanEntry.needsCapture(entry)||R8NativeOrdinaryLoanEntry.needsCapture(entry))&&"COPY".equals(R8TypedCore.text(n.attributes(),"transfer"))));
    }
    static void same(R8WordBuilder b,Binding a,Binding c,Label invalid){
        List<Reg> x=List.of(a.slice(),a.generation(),a.charge(),a.frameReceipt()),y=List.of(c.slice(),c.generation(),c.charge(),c.frameReceipt());
        for(int i=0;i<x.size();i++)equal(b,x.get(i),y.get(i),invalid);
    }
    private static Registry registry(R8WordBuilder b,NativeContext context,Reg directory,Binding binding,Reg scope,Long functionIndex,Label invalid){
        var actual=R8NativeActorLowering.closingIdentity(b,context,true,invalid);equal(b,actual.actorScope(),scope,invalid);
        Table slice=slice(b,directory,binding.slice(),"BYTE",invalid);equal(b,slice.used(),slice.extent(),invalid);
        equal(b,field(b,slice.descriptor(),"SliceDescriptor","generation"),binding.generation(),invalid);
        equal(b,field(b,slice.descriptor(),"SliceDescriptor","charge_id"),binding.charge(),invalid);
        nonzero(b,binding.frameReceipt(),invalid);nonzero(b,binding.charge(),invalid);pointer(b,slice.base(),8,invalid);
        atMost(b,b.literal(HEADER),slice.extent(),invalid);
        Reg base=slice.base();constant(b,loadWord(b,base,0),MAGIC,invalid);constant(b,loadWord(b,base,8),1,invalid);constant(b,loadWord(b,base,16),HEADER,invalid);
        var owner=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),scope,invalid);
        expectedField(b,owner,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),invalid);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),actual.actor(),invalid);
        List<Reg> expected=List.of(actual.runtimeInstance(),actual.runLedger(),actual.ledgerGeneration(),actual.authority(),actual.actor(),actual.actorGeneration(),scope,
                field(b,owner,"OwnerScopeRecord","scope_identity"),field(b,owner,"OwnerScopeRecord","lifetime_id"),actual.frameSlot());
        for(int i=0;i<expected.size();i++)equal(b,loadWord(b,base,24+8L*i),expected.get(i),invalid);
        if(functionIndex==null)nonzero(b,loadWord(b,base,104),invalid);else constant(b,loadWord(b,base,104),functionIndex,invalid);
        equal(b,loadWord(b,base,112),binding.frameReceipt(),invalid);constant(b,loadWord(b,base,STATE),OPEN,invalid);constant(b,loadWord(b,base,CLOSURE),0,invalid);
        Reg used=loadWord(b,base,USED),capacity=loadWord(b,base,CAPACITY);atMost(b,used,capacity,invalid);
        equal(b,checkedAdd(b,b.literal(HEADER),checkedMultiply(b,capacity,STRIDE,invalid),invalid),slice.extent(),invalid);
        verifyBacking(b,directory,slice,binding,invalid);
        return new Registry(binding,base,used,capacity,slice.extent());
    }
    private static void disjoint(R8WordBuilder b,Table registry,Reg base,Reg extent,Label invalid){
        Reg end=checkedAdd(b,registry.base(),registry.extent(),invalid),other=checkedAdd(b,base,extent,invalid);
        constant(b,and(b,not(b,eq(b,extent,b.literal(0))),and(b,ult(b,registry.base(),other),ult(b,base,end))),0,invalid);
    }
    private static void verifyBacking(R8WordBuilder b,Reg directory,Table registry,Binding binding,Label invalid){
        disjoint(b,registry,directory,b.literal(R8NativeSidecars.stride("MemoryDirectoryPrefix")+19L*R8NativeSidecars.stride("TableDescriptor")),invalid);
        for(var definition:R8Product.current().linesAsset("DP08_FinalNativeSidecarLayout.jsonl"))if(definition.containsKey("table_ordinal")){
            Table table=table(b,directory,Json.text(definition.get("id")),invalid);disjoint(b,registry,table.base(),table.extent(),invalid);
        }
        Table allocations=table(b,directory,A,invalid),slices=table(b,directory,"SliceDescriptor",invalid);Reg i=b.literal(0);
        Label scan=b.label("nested-read-registry-allocation-disjoint"),next=b.label("nested-read-registry-other-allocation"),ready=b.label("nested-read-registry-allocations-clear");
        b.mark(scan);b.branchZero(ult(b,i,allocations.used()),ready);Reg allocation=row(b,allocations,i,invalid);
        b.branchZero(not(b,eq(b,field(b,allocation,A,"state"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED")))),next);
        disjoint(b,registry,field(b,allocation,A,"physical_base"),field(b,allocation,A,"charged_extent_bytes"),invalid);b.mark(next);b.move(i,checkedAdd(b,i,b.literal(1),invalid));b.jump(scan);b.mark(ready);
        b.literal(i,0);Label scanSlices=b.label("nested-read-registry-slice-disjoint"),nextSlice=b.label("nested-read-registry-other-slice"),done=b.label("nested-read-registry-slices-clear");
        b.mark(scanSlices);b.branchZero(ult(b,i,slices.used()),done);Reg slice=row(b,slices,i,invalid);
        b.branchZero(not(b,eq(b,field(b,slice,"SliceDescriptor","slice_id"),binding.slice())),nextSlice);
        b.branchZero(not(b,eq(b,field(b,slice,"SliceDescriptor","state"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED")))),nextSlice);
        disjoint(b,registry,field(b,slice,"SliceDescriptor","base"),field(b,slice,"SliceDescriptor","backing_extent"),invalid);
        b.mark(nextSlice);b.move(i,checkedAdd(b,i,b.literal(1),invalid));b.jump(scanSlices);b.mark(done);
    }
    private static Reg freeze(R8WordBuilder b,Reg value){Reg result=b.fresh();b.move(result,value);return result;}
    static Binding capture(R8WordBuilder b,Environment env,FunctionEntry entry,EntryFrames frames,Binding binding,Label unknown){
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);Label failed=b.label("nested-read-frame-registry-unknown"),ready=b.label("nested-read-frame-registry-captured");
        acquire(b,gate);Registry actual=registry(b,env.context(),directory,binding,env.scope(),entry.functionIndex(),failed);
        equal(b,frames.instance(),loadWord(b,actual.base(),24),failed);constant(b,actual.used(),0,failed);
        Binding captured=new Binding(freeze(b,binding.slice()),freeze(b,binding.generation()),freeze(b,binding.charge()),freeze(b,binding.frameReceipt()));
        release(b,gate);b.jump(ready);b.mark(failed);release(b,gate);b.jump(unknown);b.mark(ready);return captured;
    }
    static Registry forReadLocked(R8WordBuilder b,Environment env,Reg directory,Binding binding,Label unknown){
        var current=env.dynamicReadFrame();if(current==null)throw invalid("Actual nested-read registry not bound to the accepted private frame");
        Long index=null;if(current.actual()!=null)same(b,current.actual(),binding,unknown);else index=current.retainedEntry().functionIndex();
        return registry(b,env.context(),directory,binding,env.scope(),index,unknown);
    }
    private static Reg at(R8WordBuilder b,Registry registry,Reg index,Label unknown){
        require(b,ult(b,index,registry.capacity()),unknown);Reg offset=checkedAdd(b,b.literal(HEADER),checkedMultiply(b,index,STRIDE,unknown),unknown);
        atMost(b,b.literal(STRIDE),checkedSubtract(b,registry.extent(),offset,unknown),unknown);Reg row=checkedAdd(b,registry.base(),offset,unknown);b.pointer(row,"HEAP");return row;
    }
    static void reserve(R8WordBuilder b,Registry registry,Reg count,Label capacity,Label unknown){
        atMost(b,checkedAdd(b,registry.used(),count,unknown),registry.capacity(),capacity);
    }
    static void appendLocked(R8WordBuilder b,Registry registry,Reg next,R8NativeDynamicOrdinaryRead.Grant selected,R8NativeDynamicOrdinaryRead.Receipt actual,
                             Reg site,Reg group,boolean ordinarySource,Label unknown){
        Reg row=at(b,registry,next,unknown);List<Reg> values=List.of(selected.event(),selected.observation(),site,selected.arrayDescriptor(),selected.arrayAllocation(),selected.arrayGeneration(),
                selected.arrayLease(),selected.index(),actual.cell(),selected.path(),selected.pathGeneration(),actual.original(),actual.successor(),selected.type(),actual.allocation(),actual.generation(),
                actual.lease(),actual.originalLease(),selected.referentLower(),selected.referentUpper(),selected.authorization(),selected.recipientLifetime(),group,selected.entryTicket(),selected.frameReceipt(),selected.captureEvidence(),selected.parameterOrdinal(),selected.pieceOrdinal(),selected.sourceLoanReceipt(),selected.lifetimeEvidence(),selected.sourcePolicyEvidence(),selected.leaseEvidence(),b.literal(ordinarySource?1:0));
        for(int i=0;i<values.size();i++)b.storeWord(row,8L*i,values.get(i));b.move(next,checkedAdd(b,next,b.literal(1),unknown));
    }
    static void publishCount(R8WordBuilder b,Registry registry,Reg next,Label unknown){
        equal(b,loadWord(b,registry.base(),USED),registry.used(),unknown);atMost(b,next,registry.capacity(),unknown);b.storeWord(registry.base(),USED,next);
    }
    static void markUnknown(R8WordBuilder b,Registry registry){b.storeWord(registry.base(),STATE,b.literal(UNKNOWN));}
    static void holdFrameUnknownLocked(R8WordBuilder b,Environment env,Reg directory,Binding binding,Label unknown){markUnknown(b,forReadLocked(b,env,directory,binding,unknown));}
    private static Reg currentLease(R8WordBuilder b,Registry registry,Reg row,Reg directory,Label unknown){
        for(int off:List.of(EVENT,OBSERVATION,SITE,ARRAY,ARRAY_ALLOCATION,ARRAY_GENERATION,ARRAY_LEASE,CELL,PATH,PATH_GENERATION,ORIGINAL,SUCCESSOR,TYPE,ALLOCATION,GENERATION,LEASE,GRANT,RECIPIENT_LIFETIME,GROUP,ENTRY_TICKET,FRAME_RECEIPT,CAPTURE,SOURCE_LOAN_RECEIPT,LIFETIME_PROOF,SOURCE_POLICY_PROOF,LEASE_PROOF))
            nonzero(b,loadWord(b,row,off),unknown);
        atMost(b,loadWord(b,row,SOURCE_KIND),b.literal(1),unknown);equal(b,loadWord(b,row,RECIPIENT_LIFETIME),loadWord(b,registry.base(),88),unknown);equal(b,loadWord(b,row,FRAME_RECEIPT),registry.binding().frameReceipt(),unknown);
        atMost(b,loadWord(b,row,LOWER),loadWord(b,row,UPPER),unknown);constant(b,eq(b,loadWord(b,row,ORIGINAL),loadWord(b,row,SUCCESSOR)),0,unknown);
        Reg lease=lookup(b,table(b,directory,L,unknown),loadWord(b,row,LEASE),unknown);
        equal(b,field(b,lease,L,"allocation_id"),loadWord(b,row,ALLOCATION),unknown);equal(b,field(b,lease,L,"generation"),loadWord(b,row,GENERATION),unknown);
        constant(b,field(b,lease,L,"shared_scope"),0,unknown);expectedField(b,lease,L,"access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"),unknown);
        return lease;
    }
    /** Match actual descendant ancestry of a previously published ordinary read to one exact retained whole-array entry source. */
    static Origin originLocked(R8WordBuilder b,Environment env,Reg directory,Binding binding,Reference source,Label unknown){
        Registry registry=forReadLocked(b,env,directory,binding,unknown);
        Origin selected=new Origin(b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0));
        Reg i=b.literal(0);Label scan=b.label("nested-read-origin-scan"),next=b.label("nested-read-origin-other"),done=b.label("nested-read-origin-proven");
        b.mark(scan);b.branchZero(ult(b,i,registry.used()),done);Reg row=at(b,registry,i,unknown);
        b.branchZero(and(b,eq(b,loadWord(b,row,ALLOCATION),source.allocationId()),eq(b,loadWord(b,row,GENERATION),source.generation())),next);
        b.branchZero(R8NativeOrdinaryStorageView.ancestor(b,directory,source,loadWord(b,row,LEASE),unknown),next);
        currentLease(b,registry,row,directory,unknown);constant(b,selected.present(),0,unknown);b.literal(selected.present(),1);
        List<Reg> out=List.of(selected.rootLease(),selected.arrayLease(),selected.ticket(),selected.frameReceipt(),selected.captureEvidence(),selected.parameter(),selected.piece(),selected.originalReceipt(),selected.group(),
                selected.originalDescriptor(),selected.originalType(),selected.referentAllocation(),selected.referentGeneration(),selected.originalParent(),selected.lower(),selected.upper(),selected.readEvent(),selected.readObservation(),
                selected.lifetimeEvidence(),selected.sourcePolicyEvidence(),selected.leaseEvidence(),selected.sourceKind());
        int[] offsets={LEASE,ARRAY_LEASE,ENTRY_TICKET,FRAME_RECEIPT,CAPTURE,PARAMETER,PIECE,SOURCE_LOAN_RECEIPT,GROUP,
                ORIGINAL,TYPE,ALLOCATION,GENERATION,PARENT,LOWER,UPPER,EVENT,OBSERVATION,LIFETIME_PROOF,SOURCE_POLICY_PROOF,LEASE_PROOF,SOURCE_KIND};
        for(int n=0;n<offsets.length;n++)b.move(out.get(n),loadWord(b,row,offsets[n]));
        b.mark(next);b.move(i,checkedAdd(b,i,b.literal(1),unknown));b.jump(scan);b.mark(done);return selected;
    }
    private static void settled(R8WordBuilder b,Environment env,Reg directory,CloseReservation reservation,Reg row,Reg lease,Label denied,Label unknown){
        Reg state=field(b,lease,L,"state");require(b,binary(b,"OR",eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"))),eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED")))),unknown);
        Settlement proof=Objects.requireNonNull(reservation.authority().settledLocked(b,reservation,row,unknown));
        List<Reg> supplied=List.of(proof.event(),proof.originalGroup(),proof.lease(),proof.allocation(),proof.generation(),proof.holder(),proof.state(),proof.terminal());
        List<Reg> expected=List.of(loadWord(b,row,EVENT),loadWord(b,row,GROUP),loadWord(b,row,LEASE),loadWord(b,row,ALLOCATION),loadWord(b,row,GENERATION),field(b,lease,L,"holder_scope"),state,reservation.closure().terminalEvidence());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),denied);nonzero(b,proof.evidence(),denied);
        Label released=b.label("nested-read-loan-already-released"),done=b.label("nested-read-loan-settlement-verified");
        b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"))),released);
        constant(b,eq(b,proof.holder(),env.scope()),0,denied);Reference successor=reference(b,directory,proof.successor(),proof.type(),denied,unknown);
        equal(b,successor.leaseId(),proof.lease(),denied);equal(b,successor.allocationId(),proof.allocation(),denied);equal(b,successor.generation(),proof.generation(),denied);
        equal(b,field(b,successor.descriptor(),"DescriptorHeader","scope_id"),proof.holder(),denied);
        atMost(b,loadWord(b,row,LOWER),successor.lower(),denied);atMost(b,successor.upper(),loadWord(b,row,UPPER),denied);
        b.jump(done);b.mark(released);constant(b,proof.successor(),0,denied);constant(b,proof.type(),0,denied);b.mark(done);
    }
    static CloseResult close(R8WordBuilder b,Environment env,FunctionEntry entry,Binding entered,CloseReservation reservation,Label invalid){
        Runtime rt=Objects.requireNonNull(reservation.runtime());CloseAuthority authority=Objects.requireNonNull(reservation.authority());
        if(!rt.context().equals(env.context()))throw invalid("Actual nested-read frame closure context differs");
        equal(b,rt.actor(),env.actor(),invalid);equal(b,rt.scope(),env.scope(),invalid);same(b,entered,reservation.registry(),invalid);
        nonzero(b,reservation.evidence(),invalid);Reg directory=directory(b,env.context(),invalid),gate=directoryLock(b,directory),atomic=reservation.atomicGate();pointer(b,atomic,4,invalid);constant(b,eq(b,atomic,gate),0,invalid);
        Reg status=b.literal(2),observation=b.literal(0),actualStart=b.literal(0),retireCount=b.literal(0);
        Label denied=b.label("nested-read-close-not-started"),uncertain=b.label("nested-read-close-preflight-unknown"),postStart=b.label("nested-read-close-unresolved"),done=b.label("nested-read-close-result");
        acquire(b,atomic);acquire(b,gate);R8NativeScopeRetirement.verifyFrameClosureLocked(b,rt,directory,reservation.closure(),denied,uncertain);
        Registry registry=registry(b,env.context(),directory,entered,env.scope(),entry.functionIndex(),uncertain);
        R8NativeArenaAllocator.requireRetirementScratchDisjointFreeLocked(b,rt,directory,new R8NativeRaceLowering.Region(registry.base(),registry.capacity(),registry.extent(),entered.charge()),uncertain);
        Reg i=b.literal(0),prior=b.literal(0);Label preflight=b.label("nested-read-close-worklist"),next=b.label("nested-read-close-next"),settled=b.label("nested-read-close-settled"),ready=b.label("nested-read-close-preflight-complete");
        b.mark(preflight);b.branchZero(ult(b,i,registry.used()),ready);Reg retained=at(b,registry,i,uncertain),lease=currentLease(b,registry,retained,directory,uncertain);
        require(b,ult(b,prior,loadWord(b,retained,LEASE)),uncertain);b.move(prior,loadWord(b,retained,LEASE));
        Reg owns=eq(b,field(b,lease,L,"holder_scope"),env.scope()),live=eq(b,field(b,lease,L,"state"),b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE")));
        b.branchZero(and(b,owns,live),settled);
        equal(b,field(b,lease,L,"parent_lease"),loadWord(b,retained,PARENT),denied);
        equal(b,field(b,lease,L,"lower"),loadWord(b,retained,LOWER),denied);equal(b,field(b,lease,L,"upper"),loadWord(b,retained,UPPER),denied);
        R8NativeScopeRetirement.prepareFrameLeaseLocked(b,rt,directory,reservation.closure(),loadWord(b,retained,ALLOCATION),loadWord(b,retained,GENERATION),loadWord(b,retained,LEASE),field(b,lease,L,"access"),loadWord(b,retained,GRANT),denied,uncertain);
        b.move(retireCount,checkedAdd(b,retireCount,b.literal(1),uncertain));b.jump(next);
        b.mark(settled);settled(b,env,directory,reservation,retained,lease,denied,uncertain);
        b.mark(next);b.move(i,checkedAdd(b,i,b.literal(1),uncertain));b.jump(preflight);b.mark(ready);
        R8NativeCallBorrow.Start start=Objects.requireNonNull(authority.startLocked(b,reservation,registry,retireCount,postStart));b.move(actualStart,start.evidence());nonzero(b,actualStart,postStart);
        Label admitted=b.label("nested-read-close-admitted");b.branchZero(start.status(),admitted);constant(b,start.status(),1,postStart);b.jump(denied);b.mark(admitted);
        b.literal(i,0);Label commit=b.label("nested-read-close-publish"),skip=b.label("nested-read-close-already-settled"),committed=b.label("nested-read-close-published");
        b.mark(commit);b.branchZero(ult(b,i,registry.used()),committed);Reg original=at(b,registry,i,postStart),current=currentLease(b,registry,original,directory,postStart);
        b.branchZero(and(b,eq(b,field(b,current,L,"holder_scope"),env.scope()),eq(b,field(b,current,L,"state"),b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE")))),skip);
        var prepared=R8NativeScopeRetirement.prepareFrameLeaseLocked(b,rt,directory,reservation.closure(),loadWord(b,original,ALLOCATION),loadWord(b,original,GENERATION),loadWord(b,original,LEASE),field(b,current,L,"access"),loadWord(b,original,GRANT),postStart,postStart);
        R8NativeScopeRetirement.commitFrameLeaseLocked(b,rt,directory,prepared,postStart);
        b.mark(skip);b.move(i,checkedAdd(b,i,b.literal(1),postStart));b.jump(commit);b.mark(committed);
        var receipt=Objects.requireNonNull(authority.prepareReceiptLocked(b,reservation,registry,actualStart,postStart));nonzero(b,receipt.identity(),postStart);pointer(b,receipt.row(),8,postStart);
        authority.commitReceiptLocked(b,receipt);b.storeWord(registry.base(),CLOSURE,receipt.identity());b.storeWord(registry.base(),STATE,b.literal(RETIRED));release(b,gate);release(b,atomic);
        b.literal(status,0);b.move(observation,receipt.identity());b.jump(done);
        b.mark(denied);release(b,gate);release(b,atomic);b.move(observation,authority.refused(b,reservation,actualStart));Label refused=b.label("nested-read-close-refusal-known");b.branchZero(observation,refused);b.literal(status,3);b.jump(done);b.mark(refused);b.move(observation,authority.unresolved(b,reservation,actualStart));b.jump(done);
        b.mark(postStart);markUnknown(b,registry);b.mark(uncertain);release(b,gate);release(b,atomic);b.move(observation,authority.unresolved(b,reservation,actualStart));b.mark(done);return new CloseResult(status,observation);
    }
}
