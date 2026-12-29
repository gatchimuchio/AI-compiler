package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8ModuleLifecycle.Entry;
import aic.R8ModuleLifecycle.Phase;
import aic.R8NativeFrameAdmission.Region;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeModuleLifecycleLowering.BoundPlan;
import aic.R8NativeModuleLifecycleLowering.Instance;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static aic.R8NativeGuardLowering.*;

/** Initialize the adopted private module lifecycle backing using actual native stores, before user entry. */
final class R8NativeLifecycleRegistry {
    private static final long MAGIC=word("AICLIFE1".getBytes(StandardCharsets.US_ASCII),0);
    private R8NativeLifecycleRegistry(){ }
    private record Row(byte[] digest,long phase,long initializer){Row{digest=digest.clone();}}
    /** Actual pre-reserved, process-owned protected metadata backing; never exposed as a language descriptor. */
    record Reservation(Instance instance,Region header,Region rows,Reg reservation,Reg startupAdmission,Reg publicationSlot){
        Reservation{Objects.requireNonNull(instance);Objects.requireNonNull(header);for(Reg value:List.of(reservation,startupAdmission,publicationSlot))Objects.requireNonNull(value);}
    }
    /** Status 0 is an observed single START claim, 3 is positively unstarted, all others unresolved. */
    record Claim(Reg status,Reg reservation,Reg instance,Reg generation,Reg publicationSlot,Reg observation){
        Claim{for(Reg value:List.of(status,reservation,instance,generation,publicationSlot,observation))Objects.requireNonNull(value);}
    }
    record Publication(Reg reservation,Reg instance,Reg generation,Reg publicationSlot,Reg start,Reg observation){
        Publication{for(Reg value:List.of(reservation,instance,generation,publicationSlot,start,observation))Objects.requireNonNull(value);}
    }
    interface Authority {
        /** Actual loader/guard identity and all backing+evidence limits must be admitted, reserved and observed before allocation. */
        Reservation reserve(R8WordBuilder b,NativeContext context,Root root,BoundPlan plan,long headerExtent,long rowExtent,Label denied,Label unknown);
        /** Actual local protected one-shot registration claim under the already-held directory gate; no external provider call. */
        Claim claimLocked(R8WordBuilder b,NativeContext context,Root root,BoundPlan plan,Reservation reserved,Label unknown);
        /** Actual visible registration of the exact fully initialized instance under the same gate; no user entry between writing and publishing. */
        Publication publishLocked(R8WordBuilder b,NativeContext context,Root root,BoundPlan plan,Reservation reserved,Claim claim,Label unknown);
        /** Return unused reservation only with an independently established positively unstarted occurrence. */
        Reg cancelUnstarted(R8WordBuilder b,NativeContext context,Root root,BoundPlan plan,Reservation reserved,Reg refusal,Label unknown);
        /** Hold the actual attempted registration and every possibly written region; no reset or retry. A null attempted
         * claim requires reobservation from the exact reservation because the claim outcome registers were not established. */
        void holdLocked(R8WordBuilder b,NativeContext context,Root root,BoundPlan plan,Reservation reserved,Claim attempted);
    }
    private static AicException invalid(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean ok,String reason){if(!ok)throw invalid(reason);}
    private static List<Row> rows(BoundPlan plan){
        Map<String,Integer> init=new LinkedHashMap<>();Set<String> occurrences=new HashSet<>();List<Row> result=new ArrayList<>();
        for(Entry entry:plan.resolved.lifecycle().init()){
            require(entry.phase()==Phase.INIT&&occurrences.add(entry.occurrenceId())&&entry.predecessors().stream().allMatch(init::containsKey),"Exact stable lifecycle initializer order differs");int i=result.size();init.put(entry.occurrenceId(),i);result.add(new Row(digest(entry),1,i));
        }
        for(Entry entry:plan.resolved.lifecycle().fini()){
            require(entry.phase()==Phase.FINI&&occurrences.add(entry.occurrenceId())&&entry.predecessors().size()==1&&init.containsKey(entry.predecessors().get(0)),"Exact lifecycle finalizer initializer ownership differs");result.add(new Row(digest(entry),2,init.get(entry.predecessors().get(0))));
        }
        require(init.size()==plan.initCount&&result.size()==plan.rows.size(),"Exact retained registry population differs");
        return List.copyOf(result);
    }
    private static byte[] digest(Entry entry){String id=entry.occurrenceId();require(id.matches("init-[0-9a-f]{64}"),"Exact retained lifecycle occurrence ID unavailable");return HexFormat.of().parseHex(id.substring(5));}

    /** Startup provider's actual root and reservation are independent of user-provided pointers. */
    static Instance initialize(R8WordBuilder b,NativeContext context,Root root,BoundPlan plan,Authority authority,Label denied,Label unknown){
        Objects.requireNonNull(authority);require(plan.graph.target()==b.target(),"Actual startup lifecycle target differs");List<Row> rows=rows(plan);long extent=Math.multiplyExact((long)rows.size(),R8NativeModuleLifecycleLowering.ROW_BYTES);
        R8NativeFrameAdmission.verifyRoot(b,context,root,denied);Reservation reserved=Objects.requireNonNull(authority.reserve(b,context,root,plan,R8NativeModuleLifecycleLowering.HEADER_BYTES,extent,denied,unknown));Instance instance=reserved.instance();
        Reg refusal=b.fresh("lifecycle-registry-unstarted-observation");b.literal(refusal,0);Label reject=b.label("startup-lifecycle-registry-preflight-refusal"),lockedReject=b.label("startup-lifecycle-registry-locked-refusal"),claimUnknown=b.label("startup-lifecycle-registry-claim-unresolved"),lockedUnknown=b.label("startup-lifecycle-registry-unresolved"),claimed=b.label("startup-lifecycle-registry-start-observed"),claimRejected=b.label("startup-lifecycle-registry-known-unstarted"),done=b.label("startup-lifecycle-registry-ready");
        Reg finalEvidence=b.fresh("startup-lifecycle-publication-observed");b.literal(finalEvidence,0);
        validateInstance(b,context,root,reserved,extent,reject);Reg gate=directoryLock(b,root.directory());acquire(b,gate);
        R8NativeFrameAdmission.verifyRoot(b,context,root,lockedReject);validateScope(b,context,root,instance,lockedReject);
        validateRegionLocked(b,root,reserved.header(),R8NativeModuleLifecycleLowering.HEADER_BYTES,lockedReject);
        if(extent!=0)validateRegionLocked(b,root,reserved.rows(),extent,lockedReject);
        disjoint(b,instance.registry(),R8NativeModuleLifecycleLowering.HEADER_BYTES,instance.rows(),extent,lockedReject);
        // Fresh actual backing must never be taken from a previously published lifecycle header.
        constant(b,loadWord(b,instance.registry(),0),0,lockedReject);constant(b,loadWord(b,instance.registry(),152),0,lockedReject);
        Claim attempted=Objects.requireNonNull(authority.claimLocked(b,context,root,plan,reserved,claimUnknown));
        equal(b,attempted.reservation(),reserved.reservation(),lockedUnknown);equal(b,attempted.instance(),instance.identity(),lockedUnknown);equal(b,attempted.generation(),instance.generation(),lockedUnknown);equal(b,attempted.publicationSlot(),reserved.publicationSlot(),lockedUnknown);nonzero(b,attempted.observation(),lockedUnknown);
        b.branchZero(not(b,eq(b,attempted.status(),b.literal(0))),claimed);b.branchZero(not(b,eq(b,attempted.status(),b.literal(3))),claimRejected);b.jump(lockedUnknown);
        b.mark(claimRejected);b.move(refusal,attempted.observation());release(b,gate);b.jump(reject);
        b.mark(claimed);
        // Every header and row field is initialized explicitly; magic is published last.
        Reg[] header=header(b,instance,plan,rows.size(),extent);for(int i=1;i<header.length;i++)b.storeWord(instance.registry(),8L*i,header[i]);
        for(int r=0;r<rows.size();r++){Reg[] words=rowWords(b,rows.get(r));Reg base=rowAddress(b,instance,r);for(int i=0;i<words.length;i++)b.storeWord(base,8L*i,words[i]);}
        physicalFence(b);b.storeWord(instance.registry(),0,header[0]);physicalFence(b);
        for(int i=0;i<header.length;i++)equal(b,loadWord(b,instance.registry(),8L*i),header[i],lockedUnknown);
        for(int r=0;r<rows.size();r++){Reg[] words=rowWords(b,rows.get(r));Reg base=rowAddress(b,instance,r);for(int i=0;i<words.length;i++)equal(b,loadWord(b,base,8L*i),words[i],lockedUnknown);}
        Publication published=Objects.requireNonNull(authority.publishLocked(b,context,root,plan,reserved,attempted,lockedUnknown));equal(b,published.reservation(),reserved.reservation(),lockedUnknown);equal(b,published.instance(),instance.identity(),lockedUnknown);equal(b,published.generation(),instance.generation(),lockedUnknown);equal(b,published.publicationSlot(),reserved.publicationSlot(),lockedUnknown);equal(b,published.start(),attempted.observation(),lockedUnknown);nonzero(b,published.observation(),lockedUnknown);constant(b,eq(b,published.observation(),attempted.observation()),0,lockedUnknown);b.move(finalEvidence,published.observation());physicalFence(b);release(b,gate);b.jump(done);
        b.mark(lockedReject);release(b,gate);b.jump(reject);
        b.mark(claimUnknown);authority.holdLocked(b,context,root,plan,reserved,null);physicalFence(b);release(b,gate);b.jump(unknown);
        b.mark(lockedUnknown);authority.holdLocked(b,context,root,plan,reserved,attempted);physicalFence(b);release(b,gate);b.jump(unknown);
        b.mark(reject);Reg cancelled=Objects.requireNonNull(authority.cancelUnstarted(b,context,root,plan,reserved,refusal,unknown));nonzero(b,cancelled,unknown);b.jump(denied);
        b.mark(done);return new Instance(instance.registry(),instance.registryExtent(),instance.headerCharge(),instance.rows(),instance.rowsExtent(),instance.rowsCharge(),instance.identity(),instance.generation(),instance.runtimeInstance(),instance.runLedger(),instance.ledgerGeneration(),instance.authority(),instance.authorization(),instance.actor(),instance.actorGeneration(),instance.actorScope(),finalEvidence);
    }
    private static Reg rowAddress(R8WordBuilder b,Instance instance,int ordinal){Reg base=add(b,instance.rows(),b.literal(Math.multiplyExact((long)ordinal,R8NativeModuleLifecycleLowering.ROW_BYTES)));b.pointer(base,"HEAP");return base;}
    private static void validateScope(R8WordBuilder b,NativeContext context,Root root,Instance instance,Label bad){
        var current=R8NativeActorLowering.privateFrameRows(b,context,bad);equal(b,current.ledger(),root.ledger(),bad);equal(b,current.actor(),root.actor(),bad);equal(b,current.actorGeneration(),root.actorGeneration(),bad);equal(b,current.worker(),root.worker(),bad);equal(b,current.workerGeneration(),root.workerGeneration(),bad);equal(b,current.activeScope(),instance.actorScope(),bad);
    }
    private static void validateInstance(R8WordBuilder b,NativeContext context,Root root,Reservation r,long extent,Label bad){
        Instance instance=r.instance();for(Reg id:List.of(r.reservation(),r.startupAdmission(),r.publicationSlot(),instance.identity(),instance.generation(),instance.authorization(),instance.actorScope(),instance.instanceEvidence()))nonzero(b,id,bad);
        equal(b,instance.runtimeInstance(),root.instance(),bad);equal(b,instance.runLedger(),root.run(),bad);equal(b,instance.ledgerGeneration(),root.generation(),bad);equal(b,instance.authority(),root.authority(),bad);equal(b,instance.actor(),root.actor(),bad);equal(b,instance.actorGeneration(),root.actorGeneration(),bad);
        validateScope(b,context,root,instance,bad);
        equal(b,instance.registry(),r.header().address(),bad);equal(b,instance.headerCharge(),r.header().charge(),bad);constant(b,instance.registryExtent(),R8NativeModuleLifecycleLowering.HEADER_BYTES,bad);
        constant(b,instance.rowsExtent(),extent,bad);if(extent==0){require(r.rows()==null,"Empty lifecycle population must not allocate fake row backing");constant(b,instance.rows(),0,bad);constant(b,instance.rowsCharge(),0,bad);}else{require(r.rows()!=null,"Actual lifecycle row backing reservation unavailable");equal(b,instance.rows(),r.rows().address(),bad);equal(b,instance.rowsCharge(),r.rows().charge(),bad);}
    }
    private static void validateRegionLocked(R8WordBuilder b,Root root,Region actual,long extent,Label bad){
        require(actual.space().equals("HEAP")&&actual.scopeKind().equals("HEAP_OWNER"),"Lifecycle metadata backing must be protected process-owned heap lifetime");
        nonzero(b,actual.regionContract(),bad);
        R8NativeFrameAdmission.verifyBackingLocked(b,root,actual,extent,8,true,bad);
    }
    private static void disjoint(R8WordBuilder b,Reg first,long firstBytes,Reg second,long secondBytes,Label bad){if(secondBytes==0)return;Reg firstEnd=checkedAdd(b,first,b.literal(firstBytes),bad),secondEnd=checkedAdd(b,second,b.literal(secondBytes),bad);constant(b,and(b,ult(b,first,secondEnd),ult(b,second,firstEnd)),0,bad);}
    private static Reg[] header(R8WordBuilder b,Instance actual,BoundPlan plan,int count,long extent){
        byte[] digest=HexFormat.of().parseHex(plan.resolved.initPlan().sha256());return new Reg[]{b.literal(MAGIC),b.literal(1),b.literal(R8NativeModuleLifecycleLowering.HEADER_BYTES),actual.runtimeInstance(),actual.runLedger(),actual.ledgerGeneration(),actual.authority(),actual.identity(),actual.generation(),b.literal(word(digest,0)),b.literal(word(digest,8)),b.literal(word(digest,16)),b.literal(word(digest,24)),actual.rows(),b.literal(count),b.literal(R8NativeModuleLifecycleLowering.ROW_BYTES),b.literal(extent),actual.rowsCharge(),b.literal(1),b.literal(0),actual.headerCharge(),actual.authorization()};
    }
    private static Reg[] rowWords(R8WordBuilder b,Row row){byte[] digest=row.digest();return new Reg[]{b.literal(word(digest,0)),b.literal(word(digest,8)),b.literal(word(digest,16)),b.literal(word(digest,24)),b.literal(row.phase()),b.literal(row.initializer()),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0)};}
}
