package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.CallBorrowCandidate;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.OrdinaryGroupClaim;
import aic.R8NativeArenaAllocator.OrdinaryGroupMember;
import aic.R8NativeArenaAllocator.OrdinaryGroupProof;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.Environment;
import aic.R8TypedCore.Type;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Exact fixed-path ordinary MOVE groups. The original unique lease changes holder once; no child lease is fabricated. */
final class R8NativeFixedBorrowGroup {
    private R8NativeFixedBorrowGroup(){}

    /** Protected committed receipt material, independently retained with the actual entered argument path. */
    record Receipt(Reg group,Reg sourceControl,Reg recipientControl,Reg lease,Reg populationEvidence,Reg destinationEvidence,Reg controlType,Reg controlCell){
        List<Reg> words(){return List.of(group,sourceControl,recipientControl,lease,populationEvidence,destinationEvidence,controlType,controlCell);}
    }
    static Receipt empty(R8WordBuilder b){
        return new Receipt(zero(b),zero(b),zero(b),zero(b),zero(b),zero(b),zero(b),zero(b));
    }
    private static Reg zero(R8WordBuilder b){Reg r=b.fresh();b.literal(r,0);return r;}
    static boolean control(Type type){return "ORDINARY".equals(type.field("access_mode"))&&List.of("BORROW_READ","BORROW_WRITE").contains(type.field("ownership"));}
    static boolean dependent(Type type){return "ORDINARY".equals(type.field("access_mode"))&&"NONOWNING".equals(type.field("ownership"));}
    static Reg selected(R8WordBuilder b,Receipt receipt){return not(b,eq(b,receipt.group(),b.literal(0)));}
    static Reg same(R8WordBuilder b,Receipt a,Receipt c){
        Reg result=and(b,selected(b,a),selected(b,c));
        for(int i=0;i<a.words().size();i++)result=and(b,result,eq(b,a.words().get(i),c.words().get(i)));
        return result;
    }
    /** Source selection uses the actual pre-reserved identity range without consuming its shared cursor before admission. */
    record Range(IdentityRange actual,IdentityRange shadow,Reg start){}
    static Range reserve(R8WordBuilder b,IdentityRange actual){
        Reg start=b.fresh(),cursor=b.fresh();b.move(start,actual.cursor());b.move(cursor,start);
        return new Range(actual,new IdentityRange(cursor,actual.end()),start);
    }
    record Path(Type type,Reg source,Reg allocation,Reg generation,Reg target,OrdinaryGroupMember member,Receipt receipt,Reg predicted){}
    record Prepared(Range range,List<Path> paths,OrdinaryGroupProof proof){
        Prepared{paths=List.copyOf(paths);}
    }
    /** Called for the actual present source after the protected grant lookup; absent path receipts remain explicitly zero. */
    static Path choose(R8WordBuilder b,Range range,Environment env,Reg directory,Type type,Reg source,Reg present,Reg allocation,Reg generation,
                       Reg sourceLease,Reg recipientActor,Reg recipientScope,Reg target,Receipt receipt,boolean moving,boolean sourceFrameSurvives,
                       OrdinaryGroupClaim claim,Label denied,Label invalid){
        Reg first=zero(b),end=zero(b),predicted=zero(b);
        Label independent=b.label("fixed-ordinary-independent"),ready=b.label("fixed-ordinary-group-selected");
        if(claim==null)b.jump(independent);else{
            b.branchZero(claim.group(),independent);
            if(!moving||!control(type)&&!dependent(type))b.jump(denied);
            nonzero(b,sourceLease,denied);equal(b,claim.lease(),sourceLease,denied);
            for(Reg evidence:List.of(claim.control(),claim.populationEvidence(),claim.destinationEvidence()))nonzero(b,evidence,invalid);
            b.move(receipt.group(),claim.group());b.move(receipt.sourceControl(),claim.control());b.move(receipt.lease(),claim.lease());
            b.move(receipt.populationEvidence(),claim.populationEvidence());b.move(receipt.destinationEvidence(),claim.destinationEvidence());
            b.move(first,range.shadow().block(b,b.literal(12),denied));b.move(end,range.shadow().cursor());b.jump(ready);
        }
        b.mark(independent);
        if(claim!=null)for(Reg absent:List.of(claim.control(),claim.lease(),claim.populationEvidence(),claim.destinationEvidence()))constant(b,absent,0,denied);
        if(moving&&control(type))b.jump(denied);b.mark(ready);
        var shape=new R8NativeManagedLowering.ValueShape(type,List.of(new R8NativeManagedLowering.Piece(source,0,64)));
        var member=new OrdinaryGroupMember(present,shape,recipientActor,recipientScope,sourceLease,b.literal(0),new IdentityRange(first,end),claim,true,sourceFrameSurvives);
        return new Path(type,source,allocation,generation,target,member,receipt,predicted);
    }
    /** Verify the original descriptor and preserved controlling lease; extent, rights and access go into the exact path grant. */
    static CallBorrowCandidate candidate(R8WordBuilder b,Environment env,Reg directory,Path path,Label denied,Label invalid){
        var ref=reference(b,directory,path.source(),env.index(b,path.type()),denied,invalid);
        Reg lease=lookup(b,table(b,directory,"LeaseRecord",invalid),path.member().lease(),invalid);
        nonzero(b,path.member().lease(),denied);equal(b,ref.leaseId(),path.member().lease(),denied);
        equal(b,field(b,ref.descriptor(),"DescriptorHeader","owner_actor_id"),env.actor(),denied);
        equal(b,field(b,ref.descriptor(),"DescriptorHeader","scope_id"),env.scope(),denied);
        return new CallBorrowCandidate(ref,path.source(),env.index(b,path.type()),path.member().actor(),path.member().scope(),ref.rights(),field(b,lease,"LeaseRecord","access"),ref.leaseId());
    }
    /** All present ordinary selections are included so a path outside the declared group cannot also use its lease. */
    static Prepared stage(R8WordBuilder b,Runtime rt,Environment env,Reg directory,Range range,List<Path> paths,Label denied,Label invalid){
        List<OrdinaryGroupMember> members=paths.stream().map(Path::member).toList();
        OrdinaryGroupProof proof=R8NativeArenaAllocator.stageOrdinaryGroupLocked(b,rt,directory,env,members,denied,denied,invalid);
        for(Path path:paths){
            Label absent=b.label("fixed-ordinary-group-predict-inactive");b.branchZero(path.receipt().group(),absent);
            b.move(path.predicted(),R8NativeArenaAllocator.stageOrdinaryGroupedLocked(b,rt,directory,env,proof,path.member(),denied,denied,invalid));b.mark(absent);
        }
        for(Path path:paths){
            Label inactive=b.label("fixed-ordinary-group-control-inactive");b.branchZero(path.receipt().group(),inactive);
            Reg matches=zero(b);
            for(Path control:paths)if(control(control.type())){
                Label other=b.label("fixed-ordinary-group-other-control");b.branchZero(control.receipt().group(),other);
                b.branchZero(eq(b,control.receipt().group(),path.receipt().group()),other);
                equal(b,control.source(),path.receipt().sourceControl(),denied);equal(b,control.receipt().lease(),path.receipt().lease(),denied);
                b.move(path.receipt().recipientControl(),control.predicted());b.move(path.receipt().controlType(),env.index(b,control.type()));b.move(matches,checkedAdd(b,matches,b.literal(1),invalid));b.mark(other);
            }
            constant(b,matches,1,denied);nonzero(b,path.receipt().recipientControl(),invalid);b.mark(inactive);
        }
        return new Prepared(range,paths,proof);
    }
    /** Actual START has been observed and the directory gate is held. Reconcile before the first descriptor mutation. */
    static void commit(R8WordBuilder b,Runtime rt,Environment env,Reg directory,Prepared prepared,Label unknown){
        if(prepared==null)return;
        equal(b,prepared.range().actual().cursor(),prepared.range().start(),unknown);
        List<OrdinaryGroupMember> members=prepared.paths().stream().map(Path::member).toList();
        OrdinaryGroupProof actual=R8NativeArenaAllocator.stageOrdinaryGroupLocked(b,rt,directory,env,members,unknown,unknown,unknown);
        for(Path path:prepared.paths()){
            Label absent=b.label("fixed-ordinary-group-reobserve-inactive");b.branchZero(path.receipt().group(),absent);
            equal(b,path.predicted(),R8NativeArenaAllocator.stageOrdinaryGroupedLocked(b,rt,directory,env,actual,path.member(),unknown,unknown,unknown),unknown);b.mark(absent);
        }
        b.move(prepared.range().actual().cursor(),prepared.range().shadow().cursor());
        for(boolean controls:List.of(false,true))for(Path path:prepared.paths()){
            if(control(path.type())!=controls)continue;
            Label absent=b.label("fixed-ordinary-group-publish-inactive");b.branchZero(path.receipt().group(),absent);
            b.move(path.target(),path.predicted());
            Reg published=R8NativeArenaAllocator.publishOrdinaryGroupedLocked(b,rt,directory,env,actual,path.member(),unknown);
            equal(b,published,path.target(),unknown);b.mark(absent);
        }
        R8NativeArenaAllocator.retireOrdinaryGroupedDependentsLocked(b,rt,directory,env,actual,unknown);
    }
    static void consumeMixedRange(R8WordBuilder b,Range range,Label unknown){
        equal(b,range.actual().cursor(),range.start(),unknown);b.move(range.actual().cursor(),range.shadow().cursor());
    }
    /** A started, partially observed group keeps the exact allocation, lease and remaining live source/recipient descriptors UNKNOWN. */
    static void hold(R8WordBuilder b,Reg directory,Prepared prepared,Label unknown){
        if(prepared!=null)holdPaths(b,directory,prepared.paths(),unknown);
    }
    static void holdPaths(R8WordBuilder b,Reg directory,List<Path> paths,Label unknown){
        for(Path path:paths){
            Label absent=b.label("fixed-ordinary-group-hold-inactive");b.branchZero(path.receipt().group(),absent);
            Reg allocation=lookup(b,table(b,directory,"AllocationHeader",unknown),path.allocation(),unknown);
            equal(b,field(b,allocation,"AllocationHeader","generation"),path.generation(),unknown);
            setField(b,allocation,"AllocationHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));
            Reg lease=lookup(b,table(b,directory,"LeaseRecord",unknown),path.receipt().lease(),unknown);
            equal(b,field(b,lease,"LeaseRecord","allocation_id"),path.allocation(),unknown);equal(b,field(b,lease,"LeaseRecord","generation"),path.generation(),unknown);
            setField(b,lease,"LeaseRecord","state",b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN")));
            for(Reg identity:List.of(path.source(),path.target())){
                Label next=b.label("fixed-ordinary-group-hold-descriptor");b.branchZero(identity,next);
                Reg descriptor=lookup(b,table(b,directory,"DescriptorHeader",unknown),identity,next);
                b.branchZero(eq(b,field(b,descriptor,"DescriptorHeader","state"),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"))),next);
                setField(b,descriptor,"DescriptorHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")));b.mark(next);
            }
            b.mark(absent);
        }
    }
}
