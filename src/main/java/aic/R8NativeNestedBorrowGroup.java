package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.OwnerGrant;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeGuardLowering.Reference;
import aic.R8NativeGuardLowering.Table;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeOwnerForest.ExternalCell;
import aic.R8NativeRaceLowering.Region;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Runtime-variable protected-cell population of one or more explicitly admitted unique ordinary lease transfers. */
final class R8NativeNestedBorrowGroup {
    private static final int CELL=0,SOURCE=8,TYPE=16,SOURCE_LEASE=40,ROLE=88,FIRST=30*8,END=31*8,GROUP=33*8,CONTROL=34*8,POPULATION=35*8,DESTINATION=36*8;
    private static final int WORDS=40,PREDICTED=40*8,TARGET=41*8,TARGET_LEASE=42*8,TARGET_PATH=43*8,TARGET_VIEW=44*8,OBSERVATION=45*8,HANDOFF=46*8,REOBSERVED=47*8;
    static final int STRIDE=48*8;
    record Grant(R8NativeNestedLinearViews.Grant cell,Reg group,Reg control,Reg populationEvidence,Reg destinationEvidence,Reg observedBoundary){
        Grant{Objects.requireNonNull(cell);for(Reg required:List.of(group,control,populationEvidence,destinationEvidence,observedBoundary))Objects.requireNonNull(required);}
    }
    interface Authority {Grant material(R8WordBuilder b,ExternalCell cell,Type type,OwnerGrant owner,boolean retained,Reg observation,Label unavailable,Label invalid);}
    record Material(Region rows,Region freeScratch,Authority authority){Material{Objects.requireNonNull(rows);Objects.requireNonNull(freeScratch);Objects.requireNonNull(authority);}}
    static Material material(OwnerGrant owner){var linear=owner.forest().linearMaterial();return linear==null?null:linear.group();}
    private enum Mode { STORED,ACTOR_FRAME,PRIVATE_CALL,PRIVATE_RETURN,TERMINAL,REGISTERED_STORAGE }
    static final class Plan {
        private final Material material;private final Reg count,storedCount;private final Mode mode;
        private List<Fixed> fixed=List.of();private R8NativeFixedBorrowGroup.Range fixedRange;private boolean fixedAppended;
        private Plan(Material material,Reg count,Reg storedCount,Mode mode){this.material=material;this.count=count;this.storedCount=storedCount;this.mode=mode;}
        Material material(){return material;}Reg count(){return count;}Reg storedCount(){return fixedAppended?storedCount:count;}
        boolean frameBoundary(){return mode==Mode.ACTOR_FRAME||mode==Mode.PRIVATE_CALL||mode==Mode.PRIVATE_RETURN;}
        boolean sourceFrameSurvives(){return mode==Mode.ACTOR_FRAME||mode==Mode.PRIVATE_CALL;}boolean hasFixed(){return fixedAppended;}
    }
    record FixedSource(R8NativeFixedBorrowGroup.Path path,int ordinal,int piece,Reg occurrence,Reg sourceGeneration,Reg sourceLifetime,
                       Reg recipientGeneration,Reg recipientLifetime,Reg authority,Reg lifetimeEvidence,Reg leaseEvidence,Reg reservation){}
    private record Fixed(FixedSource source,Reg row){}
    static boolean combined(Plan plan){return plan!=null&&plan.mode!=Mode.STORED;}
    /** A proof exists only after the independently enumerated complete actual descriptor and stored-path population was reconciled. */
    static final class Proof {
        private final Plan plan;
        private Proof(Plan plan){this.plan=plan;}
        Plan plan(){return plan;}
    }
    record Member(Reg row,ValueShape value,Reg actor,Reg scope,Reg lease,Reg sourceCell,IdentityRange identities){}
    interface Action {void apply(Member member);}
    private R8NativeNestedBorrowGroup(){}
    private static Reg code(R8WordBuilder b,String family,String name){return b.literal(R8NativeSidecars.enumCode(family,name));}
    static void sameMaterial(R8WordBuilder b,Material before,Material after,Label invalid){
        if((before==null)!=(after==null))throw invalid("Nested ordinary group reservation presence differs");if(before==null)return;
        for(var pair:List.of(List.of(before.rows(),after.rows()),List.of(before.freeScratch(),after.freeScratch()))){var old=pair.get(0);var actual=pair.get(1);equal(b,old.base(),actual.base(),invalid);equal(b,old.capacity(),actual.capacity(),invalid);equal(b,old.extent(),actual.extent(),invalid);equal(b,old.chargeId(),actual.chargeId(),invalid);}
    }
    private static void disjoint(R8WordBuilder b,Region first,Region second,Label invalid){
        if(second==null)return;Label done=b.label("nested-group-scratch-disjoint");b.branchZero(first.extent(),done);b.branchZero(second.extent(),done);constant(b,and(b,ult(b,first.base(),checkedAdd(b,second.base(),second.extent(),invalid)),ult(b,second.base(),checkedAdd(b,first.base(),first.extent(),invalid))),0,invalid);b.mark(done);
    }
    static void geometry(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant owner,Material material,Region copied,Label invalid){
        if(material==null)return;var forest=owner.forest();Region rows=material.rows(),scratch=material.freeScratch();R8NativeOwnerForest.externalScratchGeometry(b,directory,forest,rows,STRIDE,invalid);
        R8NativeOwnerForest.externalScratchGeometry(b,directory,forest,new Region(scratch.base(),scratch.extent(),scratch.extent(),scratch.chargeId()),1,invalid);
        disjoint(b,rows,scratch,invalid);for(Region external:List.of(rows,scratch)){disjoint(b,external,copied,invalid);if(forest.linearMaterial()!=null)disjoint(b,external,forest.linearMaterial().receipts(),invalid);if(forest.rawMaterial()!=null)disjoint(b,external,forest.rawMaterial().receipts(),invalid);R8NativeArenaAllocator.requireRetirementScratchDisjointFreeLocked(b,rt,directory,external,invalid);}
    }
    static Plan begin(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant owner,Material material,Region copied,Label invalid){
        return begin(b,rt,directory,owner,material,copied,false,invalid);
    }
    static Plan begin(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant owner,Material material,Region copied,boolean actorMixed,Label invalid){
        return begin(b,rt,directory,owner,material,copied,actorMixed?Mode.ACTOR_FRAME:Mode.STORED,invalid);
    }
    static Plan beginTerminal(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant owner,Material material,Region copied,Label invalid){
        return begin(b,rt,directory,owner,material,copied,Mode.TERMINAL,invalid);
    }
    static Plan beginPrivate(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant owner,Material material,Region copied,boolean returning,Label invalid){
        return begin(b,rt,directory,owner,material,copied,returning?Mode.PRIVATE_RETURN:Mode.PRIVATE_CALL,invalid);
    }
    static Plan beginRegistered(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant owner,Material material,Region copied,Label invalid){
        return begin(b,rt,directory,owner,material,copied,Mode.REGISTERED_STORAGE,invalid);
    }
    private static Plan begin(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant owner,Material material,Region copied,Mode mode,Label invalid){
        if(material==null)return null;geometry(b,rt,directory,owner,material,copied,invalid);Reg count=b.fresh(),stored=b.fresh();b.literal(count,0);b.literal(stored,0);return new Plan(material,count,stored,mode);
    }
    static Reg row(R8WordBuilder b,Plan plan,Reg index,Label invalid){require(b,ult(b,index,plan.material().rows().capacity()),invalid);return checkedAdd(b,plan.material().rows().base(),checkedMultiply(b,index,STRIDE,invalid),invalid);}
    private static Reg find(R8WordBuilder b,Plan plan,Reg cell,Label invalid){
        Reg index=b.fresh(),found=b.fresh();b.literal(index,0);b.literal(found,0);if(plan==null)return found;
        Label scan=b.label("nested-group-cell-scan"),next=b.label("nested-group-cell-next"),done=b.label("nested-group-cell-found");b.mark(scan);b.branchZero(ult(b,index,plan.count()),done);Reg row=row(b,plan,index,invalid);b.branchZero(eq(b,loadWord(b,row,CELL),cell),next);constant(b,found,0,invalid);b.move(found,row);b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);return found;
    }
    private static List<Reg> snapshot(ExternalCell c){return List.of(c.cellId(),c.sourceDescriptor(),c.typeIndex(),c.allocationId(),c.generation(),c.sourceLease(),c.containerAllocation(),c.containerGeneration(),c.pathSlice(),c.lower(),c.upper(),c.role(),c.referenceOffset(),c.referenceLower(),c.referenceUpper(),c.rights(),c.lifetime());}
    private static List<Reg> fields(R8WordBuilder b,Runtime rt,OwnerGrant owner,ExternalCell cell,Grant grant,Label unavailable,Label invalid){
        var g=Objects.requireNonNull(grant.cell());if(g.shared()!=null)throw invalid("Ordinary lease group cannot acquire shared authority");List<Reg> expected=snapshot(cell),actual=snapshot(g.cell());for(int i=0;i<expected.size();i++)equal(b,expected.get(i),actual.get(i),invalid);
        List<Reg> found=List.of(g.sourceActor(),g.sourceScope(),g.sourceGeneration(),g.recipientActor(),g.recipientGeneration(),g.recipientScope(),g.recipientLifetime(),g.boundaryIdentity(),g.authorityEvidence());List<Reg> bound=List.of(rt.actor(),rt.scope(),owner.sourceActorGeneration(),owner.recipientActor(),owner.recipientActorGeneration(),owner.recipientScope(),owner.recipientLifetime(),owner.boundaryIdentity(),owner.authorityEvidence());for(int i=0;i<found.size();i++)equal(b,found.get(i),bound.get(i),invalid);
        equal(b,g.recipientLease(),cell.sourceLease(),invalid);nonzero(b,g.recipientLease(),invalid);for(Reg proof:List.of(grant.group(),grant.control(),grant.populationEvidence(),grant.destinationEvidence(),g.scopeEvidence(),g.lifetimeEvidence(),g.leaseEvidence(),g.evidence()))nonzero(b,proof,unavailable);
        List<Reg> words=new ArrayList<>(expected);words.addAll(found);words.addAll(List.of(g.scopeEvidence(),g.lifetimeEvidence(),g.leaseEvidence(),g.recipientLease(),g.identities().cursor(),g.identities().end(),g.evidence(),grant.group(),grant.control(),grant.populationEvidence(),grant.destinationEvidence()));
        var binding=g.storageBinding();if(binding==null)words.addAll(List.of(b.literal(0),b.literal(0),b.literal(0)));else words.addAll(List.of(binding.custodyEvidence(),binding.memoryReservation(),binding.memoryObservation()));if(words.size()!=WORDS)throw invalid("Nested lease group receipt fields differ");return words;
    }
    private interface TypedAction {void apply(Type type);}
    private static void ordinaryType(R8WordBuilder b,Environment env,Reg typeIndex,TypedAction action,Label noOrdinary){
        Label done=b.label("nested-group-ordinary-type-ready");for(Type type:env.graph().types().values())if(type.kind()==TypeKind.REFERENCE&&"ORDINARY".equals(type.field("access_mode"))&&!"OWNER".equals(type.field("ownership"))&&env.nativeTypeIndices().containsKey(type.id())){Label next=b.label("nested-group-other-type");b.branchZero(eq(b,typeIndex,env.index(b,type)),next);action.apply(type);b.jump(done);b.mark(next);}b.jump(noOrdinary);b.mark(done);
    }
    /** Return true only for an actually selected ordinary group cell; other external references keep their existing route. */
    static Reg collect(R8WordBuilder b,Environment env,Runtime rt,OwnerGrant owner,Plan plan,ExternalCell cell,Label capacity,Label unavailable,Label invalid){
        Reg selected=b.fresh();b.literal(selected,0);if(plan==null)return selected;Label done=b.label("nested-group-collection-ready");
        ordinaryType(b,env,cell.typeIndex(),type->{Grant grant=Objects.requireNonNull(plan.material().authority().material(b,cell,type,owner,false,b.literal(0),unavailable,invalid));Label independent=b.label("nested-group-independent-cell");b.branchZero(grant.group(),independent);
            constant(b,grant.observedBoundary(),0,invalid);constant(b,find(b,plan,cell.cellId(),invalid),0,invalid);Reg row=row(b,plan,plan.count(),capacity);List<Reg> fields=fields(b,rt,owner,cell,grant,unavailable,invalid);for(int i=0;i<fields.size();i++)b.storeWord(row,8L*i,fields.get(i));for(int offset=PREDICTED;offset<STRIDE;offset+=8)b.storeWord(row,offset,b.literal(0));b.move(plan.count(),checkedAdd(b,plan.count(),b.literal(1),invalid));b.literal(selected,1);b.mark(independent);
        },done);b.mark(done);return selected;
    }
    /** Reconcile every actually rediscovered selected path with its exact original material before any grouped publication. */
    static Reg observe(R8WordBuilder b,Environment env,Runtime rt,OwnerGrant owner,Plan plan,Material actual,ExternalCell cell,Reg observation,Label unknown){
        Reg selected=b.fresh();b.literal(selected,0);if(plan==null)return selected;Label done=b.label("nested-group-observation-ready");
        ordinaryType(b,env,cell.typeIndex(),type->{Grant grant=Objects.requireNonNull(actual.authority().material(b,cell,type,owner,true,observation,unknown,unknown));Reg retained=find(b,plan,cell.cellId(),unknown);Label independent=b.label("nested-group-observe-independent");b.branchZero(retained,independent);nonzero(b,grant.group(),unknown);equal(b,grant.observedBoundary(),observation,unknown);constant(b,loadWord(b,retained,REOBSERVED),0,unknown);
            List<Reg> fields=fields(b,rt,owner,cell,grant,unknown,unknown);for(int i=0;i<fields.size();i++)equal(b,loadWord(b,retained,8L*i),fields.get(i),unknown);b.storeWord(retained,REOBSERVED,observation);b.literal(selected,1);b.jump(done);b.mark(independent);constant(b,grant.group(),0,unknown);
        },done);b.mark(done);return selected;
    }
    /** Exact fixed SSA rows use CELL=0. Fields 37..39 bind the original ordinal, piece and source occurrence. */
    private static List<Reg> fixedFields(R8WordBuilder b,Environment env,Runtime rt,Reg directory,OwnerGrant owner,Plan plan,FixedSource selected,Label denied,Label invalid){
        var path=selected.path();var member=path.member();var receipt=path.receipt();
        var actual=R8NativeFixedBorrowGroup.candidate(b,env,directory,path,denied,invalid);Reference ref=actual.source();
        equal(b,ref.allocationId(),path.allocation(),invalid);equal(b,ref.generation(),path.generation(),invalid);
        equal(b,actual.parent(),receipt.lease(),denied);equal(b,member.actor(),owner.recipientActor(),denied);equal(b,member.scope(),owner.recipientScope(),denied);
        equal(b,selected.sourceGeneration(),owner.sourceActorGeneration(),denied);equal(b,selected.recipientGeneration(),owner.recipientActorGeneration(),denied);equal(b,selected.recipientLifetime(),owner.recipientLifetime(),denied);
        Reg source=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),rt.scope(),invalid);equal(b,field(b,source,"OwnerScopeRecord","lifetime_id"),selected.sourceLifetime(),denied);
        for(Reg proof:List.of(selected.occurrence(),selected.authority(),selected.lifetimeEvidence(),selected.leaseEvidence(),selected.reservation()))nonzero(b,proof,denied);
        int role=R8NativeFixedBorrowGroup.control(path.type())?R8NativeOwnerForest.BORROW_CONTROL:path.type().copyable()?R8NativeOwnerForest.COPY_VIEW:R8NativeOwnerForest.LINEAR_VIEW;
        Reg cellId=b.fresh(),container=b.fresh(),containerGeneration=b.fresh(),cellPath=b.fresh(),cellLower=b.fresh(),cellUpper=b.fresh();
        for(Reg absent:List.of(cellId,container,containerGeneration,cellPath,cellLower,cellUpper))b.literal(absent,0);
        Label ssa=b.label("mixed-ordinary-direct-source-ssa");b.branchZero(member.sourceCell(),ssa);
        if(plan.mode!=Mode.REGISTERED_STORAGE)b.jump(denied);
        String c="TypedCellRecord";Reg cell=member.sourceCell();b.move(cellId,field(b,cell,c,"cell_id"));equal(b,lookup(b,table(b,directory,c,invalid),cellId,invalid),cell,invalid);
        expectedField(b,cell,c,"value_state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"),denied);expectedField(b,cell,c,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED"),denied);
        equal(b,field(b,cell,c,"descriptor_id"),path.source(),denied);equal(b,field(b,cell,c,"type_index"),env.index(b,path.type()),denied);equal(b,field(b,cell,c,"owner_scope"),rt.scope(),denied);
        b.move(container,field(b,cell,c,"allocation_id"));b.move(containerGeneration,field(b,cell,c,"generation"));b.move(cellPath,field(b,cell,c,"path_slice"));b.move(cellLower,field(b,cell,c,"lower"));b.move(cellUpper,field(b,cell,c,"upper"));b.mark(ssa);
        return List.of(cellId,path.source(),env.index(b,path.type()),ref.allocationId(),ref.generation(),receipt.lease(),container,containerGeneration,cellPath,cellLower,cellUpper,b.literal(role),ref.offset(),ref.lower(),ref.upper(),ref.rights(),ref.life(),
                rt.actor(),rt.scope(),selected.sourceGeneration(),member.actor(),selected.recipientGeneration(),member.scope(),selected.recipientLifetime(),owner.boundaryIdentity(),selected.authority(),
                selected.occurrence(),selected.lifetimeEvidence(),selected.leaseEvidence(),receipt.lease(),member.identities().cursor(),member.identities().end(),selected.reservation(),
                receipt.group(),receipt.sourceControl(),receipt.populationEvidence(),receipt.destinationEvidence(),b.literal(selected.ordinal()),b.literal(selected.piece()),selected.occurrence());
    }
    static void appendFixed(R8WordBuilder b,Environment env,Runtime rt,Reg directory,OwnerGrant owner,Plan plan,R8NativeFixedBorrowGroup.Range range,List<FixedSource> sources,Label capacity,Label denied,Label invalid){
        if(plan==null||plan.mode!=Mode.ACTOR_FRAME)throw invalid("Actual mixed actor frame preparation required");
        appendFixedRows(b,env,rt,directory,owner,plan,Objects.requireNonNull(range),sources,capacity,denied,invalid);
    }
    static void appendFixedTerminal(R8WordBuilder b,Environment env,Runtime rt,Reg directory,OwnerGrant owner,Plan plan,List<FixedSource> sources,Label capacity,Label denied,Label invalid){
        if(plan==null||plan.mode!=Mode.TERMINAL)throw invalid("Actual mixed terminal escrow preparation required");
        appendFixedRows(b,env,rt,directory,owner,plan,null,sources,capacity,denied,invalid);
    }
    static void appendFixedPrivate(R8WordBuilder b,Environment env,Runtime rt,Reg directory,OwnerGrant owner,Plan plan,R8NativeFixedBorrowGroup.Range range,List<FixedSource> sources,Label capacity,Label denied,Label invalid){
        if(plan==null||!(plan.mode==Mode.PRIVATE_CALL||plan.mode==Mode.PRIVATE_RETURN))throw invalid("Actual mixed private owner/frame preparation required");
        appendFixedRows(b,env,rt,directory,owner,plan,Objects.requireNonNull(range),sources,capacity,denied,invalid);
    }
    static void appendRegistered(R8WordBuilder b,Environment env,Runtime rt,Reg directory,OwnerGrant owner,Plan plan,List<FixedSource> sources,Label capacity,Label denied,Label invalid){
        if(plan==null||plan.mode!=Mode.REGISTERED_STORAGE)throw invalid("Actual mixed registered storage preparation required");
        appendFixedRows(b,env,rt,directory,owner,plan,null,sources,capacity,denied,invalid);
    }
    private static void appendFixedRows(R8WordBuilder b,Environment env,Runtime rt,Reg directory,OwnerGrant owner,Plan plan,R8NativeFixedBorrowGroup.Range range,List<FixedSource> sources,Label capacity,Label denied,Label invalid){
        if(plan.hasFixed())throw invalid("Exact single mixed ordinary group preparation required");
        b.move(plan.storedCount,plan.count());List<Fixed> bindings=new ArrayList<>();
        for(FixedSource selected:sources){
            var path=selected.path();Reg address=b.fresh();b.literal(address,0);Label absent=b.label("mixed-ordinary-fixed-inactive");
            b.branchZero(path.receipt().group(),absent);Reg target=row(b,plan,plan.count(),capacity);
            List<Reg> words=fixedFields(b,env,rt,directory,owner,plan,selected,denied,invalid);
            if(words.size()!=WORDS)throw invalid("Mixed actor ordinary fixed receipt fields differ");
            for(int i=0;i<words.size();i++)b.storeWord(target,i*8L,words.get(i));for(int offset=PREDICTED;offset<STRIDE;offset+=8)b.storeWord(target,offset,b.literal(0));
            b.move(address,target);b.move(plan.count(),checkedAdd(b,plan.count(),b.literal(1),invalid));b.mark(absent);bindings.add(new Fixed(selected,address));
        }
        plan.fixed=List.copyOf(bindings);plan.fixedRange=range;plan.fixedAppended=true;
        // An independently selected path cannot retain a source lease being moved through a mixed group.
        for(Fixed selected:plan.fixed){
            var path=selected.source().path();Label inactive=b.label("mixed-ordinary-fixed-selection-inactive");b.branchZero(path.member().active(),inactive);
            Reg i=b.fresh();b.literal(i,0);Label scan=b.label("mixed-ordinary-fixed-selection"),next=b.label("mixed-ordinary-fixed-other-lease"),done=b.label("mixed-ordinary-fixed-checked");
            Reference original=reference(b,directory,path.source(),env.index(b,path.type()),denied,invalid);
            b.mark(scan);b.branchZero(ult(b,i,plan.count()),done);Reg member=row(b,plan,i,invalid);b.branchZero(eq(b,loadWord(b,member,SOURCE_LEASE),original.leaseId()),next);
            nonzero(b,selected.row(),denied);equal(b,path.receipt().group(),loadWord(b,member,GROUP),denied);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);b.mark(inactive);
        }
    }
    static void bindFixedPredictions(R8WordBuilder b,Plan plan,Label denied,Label invalid){
        if(!combined(plan))return;
        for(Fixed fixed:plan.fixed){
            var path=fixed.source().path();Label absent=b.label("mixed-ordinary-fixed-prediction-absent");b.branchZero(fixed.row(),absent);b.move(path.predicted(),loadWord(b,fixed.row(),PREDICTED));
            Reg i=b.fresh(),controls=b.fresh();b.literal(i,0);b.literal(controls,0);Label scan=b.label("mixed-ordinary-fixed-control"),next=b.label("mixed-ordinary-fixed-next-control"),done=b.label("mixed-ordinary-fixed-control-ready");
            b.mark(scan);b.branchZero(ult(b,i,plan.count()),done);Reg row=row(b,plan,i,invalid);b.branchZero(and(b,groupMatch(b,fixed.row(),row),eq(b,loadWord(b,row,ROLE),b.literal(R8NativeOwnerForest.BORROW_CONTROL))),next);
            b.move(path.receipt().recipientControl(),loadWord(b,row,PREDICTED));b.move(path.receipt().controlType(),loadWord(b,row,TYPE));
            Reg controlCell=loadWord(b,row,CELL);
            if(plan.mode==Mode.REGISTERED_STORAGE){Reg selectedCell=b.fresh();b.literal(selectedCell,0);Label direct=b.label("registered-mixed-direct-control-cell");b.branchZero(ult(b,i,plan.storedCount()),direct);b.move(selectedCell,controlCell);b.mark(direct);controlCell=selectedCell;}
            b.move(path.receipt().controlCell(),controlCell);b.move(controls,checkedAdd(b,controls,b.literal(1),invalid));b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);constant(b,controls,1,denied);nonzero(b,path.receipt().recipientControl(),invalid);b.mark(absent);
        }
    }
    static void observeFixed(R8WordBuilder b,Environment env,Runtime rt,Reg directory,OwnerGrant owner,Plan plan,Reg observation,Label unknown){
        if(!combined(plan))return;
        for(Fixed fixed:plan.fixed){
            Label absent=b.label("mixed-ordinary-fixed-observe-absent");b.branchZero(fixed.row(),absent);
            List<Reg> values=fixedFields(b,env,rt,directory,owner,plan,fixed.source(),unknown,unknown);
            for(int i=0;i<values.size();i++)equal(b,loadWord(b,fixed.row(),i*8),values.get(i),unknown);
            constant(b,loadWord(b,fixed.row(),REOBSERVED),0,unknown);b.storeWord(fixed.row(),REOBSERVED,observation);b.mark(absent);
        }
    }
    static void bindFixedPublished(R8WordBuilder b,Plan plan,Reg observation,Label unknown){
        if(!combined(plan))return;
        if(plan.frameBoundary())R8NativeFixedBorrowGroup.consumeMixedRange(b,plan.fixedRange,unknown);
        for(Fixed fixed:plan.fixed){
            Label absent=b.label("mixed-ordinary-fixed-publish-absent");b.branchZero(fixed.row(),absent);
            equal(b,loadWord(b,fixed.row(),OBSERVATION),observation,unknown);var path=fixed.source().path();
            if(!plan.frameBoundary()){
                equal(b,loadWord(b,fixed.row(),FIRST),path.member().identities().cursor(),unknown);
                equal(b,loadWord(b,fixed.row(),END),path.member().identities().end(),unknown);
                path.member().identities().block(b,b.literal(12),unknown);
            }
            equal(b,loadWord(b,fixed.row(),TARGET_LEASE),path.receipt().lease(),unknown);equal(b,loadWord(b,fixed.row(),TARGET),path.predicted(),unknown);
            b.move(path.target(),path.predicted());b.mark(absent);
        }
    }
    /** After actual owner-forest rewrite, independently reconcile every live recipient and its exact selected cell. */
    static void verifyPublishedPopulation(R8WordBuilder b,Reg directory,Plan plan,Reg observation,Label unknown){
        if(plan==null)return;String d="DescriptorHeader",l="LeaseRecord",c="TypedCellRecord",a="AllocationHeader";
        Table descriptors=table(b,directory,d,unknown),cells=table(b,directory,c,unknown);
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("mixed-ordinary-published-population"),next=b.label("mixed-ordinary-published-next"),done=b.label("mixed-ordinary-published-ready");
        b.mark(scan);b.branchZero(ult(b,i,plan.count()),done);Reg selected=row(b,plan,i,unknown),source=loadWord(b,selected,SOURCE),target=loadWord(b,selected,TARGET),leaseId=loadWord(b,selected,SOURCE_LEASE);
        equal(b,loadWord(b,selected,OBSERVATION),observation,unknown);equal(b,target,loadWord(b,selected,PREDICTED),unknown);nonzero(b,target,unknown);
        equal(b,loadWord(b,selected,TARGET_LEASE),leaseId,unknown);Reg old=lookup(b,descriptors,source,unknown);expectedField(b,old,d,"state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED"),unknown);
        Reference current=reference(b,directory,target,loadWord(b,selected,TYPE),unknown,unknown);
        List<Reg> actual=List.of(current.allocationId(),current.generation(),current.leaseId(),current.offset(),current.lower(),current.upper(),current.rights(),current.life(),field(b,current.descriptor(),d,"owner_actor_id"),field(b,current.descriptor(),d,"scope_id"));
        int[] retainedFields={3,4,5,12,13,14,15,16,20,22};for(int k=0;k<actual.size();k++)equal(b,actual.get(k),loadWord(b,selected,retainedFields[k]*8),unknown);
        Reg lease=lookup(b,table(b,directory,l,unknown),leaseId,unknown);expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),unknown);
        equal(b,field(b,lease,l,"allocation_id"),current.allocationId(),unknown);equal(b,field(b,lease,l,"generation"),current.generation(),unknown);
        equal(b,field(b,lease,l,"holder_scope"),loadWord(b,selected,22*8),unknown);constant(b,field(b,lease,l,"shared_scope"),0,unknown);constant(b,field(b,lease,l,"pin_count"),0,unknown);
        Reg access=field(b,lease,l,"access");require(b,binary(b,"OR",eq(b,access,code(b,"ENUM_LEASE_ACCESS","READ")),eq(b,access,code(b,"ENUM_LEASE_ACCESS","WRITE"))),unknown);
        Label storedControl=b.label("mixed-ordinary-published-cell-ready");Reg cellId=loadWord(b,selected,CELL);b.branchZero(cellId,storedControl);
        // Direct destructive registered load retains its original source cell until the outer admitted cell mutation.
        if(plan.mode==Mode.REGISTERED_STORAGE)b.branchZero(ult(b,i,plan.storedCount()),storedControl);
        Reg cell=lookup(b,cells,cellId,unknown);expectedField(b,cell,c,"value_state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"),unknown);expectedField(b,cell,c,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED"),unknown);
        equal(b,field(b,cell,c,"descriptor_id"),target,unknown);equal(b,field(b,cell,c,"type_index"),loadWord(b,selected,TYPE),unknown);equal(b,field(b,cell,c,"allocation_id"),loadWord(b,selected,6*8),unknown);
        equal(b,field(b,cell,c,"generation"),loadWord(b,selected,7*8),unknown);equal(b,field(b,cell,c,"path_slice"),loadWord(b,selected,8*8),unknown);equal(b,field(b,cell,c,"lower"),loadWord(b,selected,9*8),unknown);equal(b,field(b,cell,c,"upper"),loadWord(b,selected,10*8),unknown);
        equal(b,field(b,cell,c,"owner_scope"),loadWord(b,selected,22*8),unknown);Reg container=lookup(b,table(b,directory,a,unknown),field(b,cell,c,"allocation_id"),unknown);
        expectedField(b,container,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),unknown);equal(b,field(b,container,a,"generation"),field(b,cell,c,"generation"),unknown);
        equal(b,field(b,container,a,"owner_actor_id"),loadWord(b,selected,20*8),unknown);equal(b,field(b,container,a,"scope_id"),loadWord(b,selected,22*8),unknown);
        R8NativeAddressLowering.contains(b,slice(b,directory,field(b,container,a,"cell_table_ref"),"ID_WORD",unknown),cellId,unknown);b.mark(storedControl);
        // Only the unique actual control triggers the whole same-lease population scan.
        b.branchZero(eq(b,loadWord(b,selected,ROLE),b.literal(R8NativeOwnerForest.BORROW_CONTROL)),next);
        Reg j=b.fresh();b.literal(j,0);Label ds=b.label("mixed-ordinary-live-recipient-descriptors"),dn=b.label("mixed-ordinary-live-recipient-next"),dd=b.label("mixed-ordinary-live-recipient-ready");
        b.mark(ds);b.branchZero(ult(b,j,descriptors.used()),dd);Reg header=R8NativeGuardLowering.row(b,descriptors,j,unknown),state=field(b,header,d,"state");
        b.branchZero(eq(b,field(b,header,d,"value_kind"),code(b,"TYPE_KIND_CODE","reference")),dn);b.branchZero(binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","LIVE")),eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN"))),dn);
        Reg payload=fixedPayload(b,directory,header,"REFERENCE_PAYLOAD",unknown);b.branchZero(eq(b,field(b,payload,"ReferencePayload","lease_id"),leaseId),dn);constant(b,state,R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),unknown);
        Reg descriptor=field(b,header,d,"descriptor_id");constant(b,publishedTargetCount(b,plan,selected,descriptor,null,unknown),1,unknown);
        Reg k=b.fresh();b.literal(k,0);Label cs=b.label("mixed-ordinary-live-recipient-cells"),cn=b.label("mixed-ordinary-live-recipient-cell-next"),cd=b.label("mixed-ordinary-live-recipient-cells-ready");
        b.mark(cs);b.branchZero(ult(b,k,cells.used()),cd);Reg actualCell=R8NativeGuardLowering.row(b,cells,k,unknown);b.branchZero(eq(b,field(b,actualCell,c,"descriptor_id"),descriptor),cn);
        Reg cellState=field(b,actualCell,c,"value_state");constant(b,eq(b,cellState,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,unknown);b.branchZero(eq(b,cellState,code(b,"ENUM_VALUE_STATE","VALID")),cn);
        constant(b,publishedTargetCount(b,plan,selected,descriptor,field(b,actualCell,c,"cell_id"),unknown),1,unknown);b.mark(cn);b.move(k,add(b,k,b.literal(1)));b.jump(cs);b.mark(cd);
        b.mark(dn);b.move(j,add(b,j,b.literal(1)));b.jump(ds);b.mark(dd);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static Reg publishedTargetCount(R8WordBuilder b,Plan plan,Reg group,Reg target,Reg cell,Label unknown){
        Reg i=b.fresh(),count=b.fresh();b.literal(i,0);b.literal(count,0);Label scan=b.label("mixed-ordinary-target-selection"),done=b.label("mixed-ordinary-target-count");
        b.mark(scan);b.branchZero(ult(b,i,plan.count()),done);Reg row=row(b,plan,i,unknown),selected=and(b,groupMatch(b,group,row),eq(b,loadWord(b,row,TARGET),target));
        if(cell!=null)selected=and(b,selected,eq(b,loadWord(b,row,CELL),cell));b.move(count,checkedAdd(b,count,selected,unknown));b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);return count;
    }
    static void hold(R8WordBuilder b,Reg directory,Plan plan,Label unknown){
        if(plan==null)return;
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("mixed-ordinary-group-hold"),done=b.label("mixed-ordinary-group-held");
        b.mark(scan);b.branchZero(ult(b,i,plan.count()),done);Reg row=row(b,plan,i,unknown);
        String a="AllocationHeader",l="LeaseRecord",d="DescriptorHeader";Reg alloc=lookup(b,table(b,directory,a,unknown),loadWord(b,row,3*8),unknown),lease=lookup(b,table(b,directory,l,unknown),loadWord(b,row,SOURCE_LEASE),unknown);
        equal(b,field(b,alloc,a,"generation"),loadWord(b,row,4*8),unknown);equal(b,field(b,lease,l,"allocation_id"),loadWord(b,row,3*8),unknown);equal(b,field(b,lease,l,"generation"),loadWord(b,row,4*8),unknown);
        setField(b,alloc,a,"state",code(b,"ENUM_ALLOC_STATE","UNKNOWN"));setField(b,lease,l,"state",code(b,"ENUM_LEASE_STATE","UNKNOWN"));
        for(int identity:new int[]{SOURCE,TARGET,PREDICTED}){
            Label next=b.label("mixed-ordinary-group-hold-other-descriptor");Reg id=loadWord(b,row,identity);b.branchZero(id,next);Reg descriptor=lookup(b,table(b,directory,d,unknown),id,next);
            b.branchZero(eq(b,field(b,descriptor,d,"state"),code(b,"ENUM_VALUE_STATE","LIVE")),next);setField(b,descriptor,d,"state",code(b,"ENUM_VALUE_STATE","UNKNOWN"));b.mark(next);
        }
        b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static Reg groupMatch(R8WordBuilder b,Reg a,Reg c){Reg match=b.fresh();b.literal(match,1);for(int field:new int[]{GROUP,CONTROL,SOURCE_LEASE,POPULATION,DESTINATION,20*8,21*8,22*8,23*8,24*8,25*8,29*8})b.move(match,and(b,match,eq(b,loadWord(b,a,field),loadWord(b,c,field))));return match;}
    static void disjointRange(R8WordBuilder b,Plan plan,IdentityRange candidate,Label invalid){
        disjointRange(b,plan,candidate,false,invalid);
    }
    static Reg storedLogicalViews(R8WordBuilder b,Reg directory,Plan plan,Label invalid){
        Reg count=b.fresh();b.literal(count,0);if(plan==null)return count;
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("nested-group-stored-logical-views"),done=b.label("nested-group-stored-logical-count");
        b.mark(scan);b.branchZero(ult(b,i,plan.storedCount()),done);Reg row=row(b,plan,i,invalid);Reference ref=reference(b,directory,loadWord(b,row,SOURCE),loadWord(b,row,TYPE),invalid,invalid);
        b.move(count,checkedAdd(b,count,not(b,eq(b,field(b,ref.payload(),"ReferencePayload","logical_view_id"),b.literal(0))),invalid));b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);return count;
    }
    static void disjointStoredRange(R8WordBuilder b,Plan plan,IdentityRange candidate,Label invalid){
        disjointRange(b,plan,candidate,true,invalid);
    }
    private static void disjointRange(R8WordBuilder b,Plan plan,IdentityRange candidate,boolean storedOnly,Label invalid){
        if(plan==null)return;Reg i=b.fresh();b.literal(i,0);Label scan=b.label("nested-group-range-scan"),done=b.label("nested-group-ranges-ready");b.mark(scan);b.branchZero(ult(b,i,storedOnly?plan.storedCount():plan.count()),done);Reg row=row(b,plan,i,invalid);R8NativeScopedForestShares.disjoint(b,new R8NativeScopedForestShares.ActiveRange(b.literal(1),candidate),new R8NativeScopedForestShares.ActiveRange(b.literal(1),new IdentityRange(loadWord(b,row,FIRST),loadWord(b,row,END))),invalid);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    /** The stored-only group may not silently omit a separate active SSA boundary member. */
    static void disjointTop(R8WordBuilder b,Reg directory,Plan plan,List<R8NativeOwnerForest.TopAlias> aliases,Label denied,Label invalid){
        if(plan==null)return;for(var alias:aliases){Label absent=b.label("nested-group-top-inactive");b.branchZero(alias.active(),absent);Reference ref=reference(b,directory,alias.descriptor(),alias.typeIndex(),denied,invalid);Reg i=b.fresh();b.literal(i,0);Label scan=b.label("nested-group-top-lease-scan"),done=b.label("nested-group-top-lease-distinct");b.mark(scan);b.branchZero(ult(b,i,plan.count()),done);Reg row=row(b,plan,i,invalid);constant(b,eq(b,loadWord(b,row,SOURCE_LEASE),ref.leaseId()),0,denied);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);b.mark(absent);}
    }
    static Proof verifyPopulation(R8WordBuilder b,Environment env,Runtime rt,Reg directory,Plan plan,IdentityRange owners,Region copied,Reg copiedCount, R8NativeNestedLinearViews.Material linear,Reg linearCount,List<R8NativeScopedForestShares.ActiveRange> excluded,Reg observation,Label unavailable,Label denied,Label invalid){
        if(plan==null)return null;String d="DescriptorHeader",p="ReferencePayload",c="TypedCellRecord";Table descriptors=table(b,directory,d,invalid),cells=table(b,directory,c,invalid);Reg i=b.fresh();b.literal(i,0);
        Label scan=b.label("nested-group-population-scan"),next=b.label("nested-group-population-next"),done=b.label("nested-group-population-ready");b.mark(scan);b.branchZero(ult(b,i,plan.count()),done);Reg item=row(b,plan,i,invalid);if(observation!=null)equal(b,loadWord(b,item,REOBSERVED),observation,invalid);
        Reg src=loadWord(b,item,SOURCE),lease=loadWord(b,item,SOURCE_LEASE),type=loadWord(b,item,TYPE),role=loadWord(b,item,ROLE);nonzero(b,lease,denied);Reference source=reference(b,directory,src,type,denied,invalid);equal(b,source.leaseId(),lease,invalid);equal(b,field(b,source.descriptor(),d,"owner_actor_id"),rt.actor(),denied);equal(b,field(b,source.descriptor(),d,"scope_id"),rt.scope(),denied);
        Reg control=eq(b,role,b.literal(R8NativeOwnerForest.BORROW_CONTROL));Label dependent=b.label("nested-group-population-dependent"),controlReady=b.label("nested-group-control-role-ready");b.branchZero(control,dependent);equal(b,src,loadWord(b,item,CONTROL),denied);b.jump(controlReady);b.mark(dependent);constant(b,eq(b,src,loadWord(b,item,CONTROL)),0,denied);b.mark(controlReady);
        IdentityRange ids=new IdentityRange(loadWord(b,item,FIRST),loadWord(b,item,END));R8NativeScopedForestShares.disjoint(b,new R8NativeScopedForestShares.ActiveRange(b.literal(1),ids),new R8NativeScopedForestShares.ActiveRange(b.literal(1),owners),invalid);for(var range:excluded)R8NativeScopedForestShares.disjoint(b,new R8NativeScopedForestShares.ActiveRange(b.literal(1),ids),range,invalid);if(copied!=null)R8NativeActorOwnerTransport.distinctRange(b,copied,copiedCount,owners,ids,invalid);R8NativeNestedLinearViews.disjointRange(b,linear,linearCount,ids,invalid);
        Reg j=b.fresh(),controls=b.fresh();b.literal(j,0);b.literal(controls,0);Label groups=b.label("nested-group-control-scan"),gn=b.label("nested-group-control-next"),gd=b.label("nested-group-control-count");b.mark(groups);b.branchZero(ult(b,j,plan.count()),gd);Reg other=row(b,plan,j,invalid);Reg match=groupMatch(b,item,other);Label distinct=b.label("nested-group-claim-distinct");b.branchZero(eq(b,loadWord(b,item,GROUP),loadWord(b,other,GROUP)),distinct);nonzero(b,match,denied);b.mark(distinct);b.move(controls,add(b,controls,and(b,match,eq(b,loadWord(b,other,ROLE),b.literal(R8NativeOwnerForest.BORROW_CONTROL)))));
        b.branchZero(ult(b,j,i),gn);Reg duplicate=and(b,match,eq(b,src,loadWord(b,other,SOURCE)));Reg bothCopy=and(b,eq(b,role,b.literal(R8NativeOwnerForest.COPY_VIEW)),eq(b,loadWord(b,other,ROLE),b.literal(R8NativeOwnerForest.COPY_VIEW)));constant(b,and(b,duplicate,not(b,bothCopy)),0,denied);R8NativeScopedForestShares.disjoint(b,new R8NativeScopedForestShares.ActiveRange(b.literal(1),ids),new R8NativeScopedForestShares.ActiveRange(b.literal(1),new IdentityRange(loadWord(b,other,FIRST),loadWord(b,other,END))),invalid);b.mark(gn);b.move(j,add(b,j,b.literal(1)));b.jump(groups);b.mark(gd);constant(b,controls,1,denied);
        b.branchZero(control,next);Reg di=b.fresh();b.literal(di,0);Label ds=b.label("nested-group-descriptor-scan"),dn=b.label("nested-group-descriptor-next"),dd=b.label("nested-group-descriptors-ready");b.mark(ds);b.branchZero(ult(b,di,descriptors.used()),dd);Reg header=R8NativeGuardLowering.row(b,descriptors,di,invalid),state=field(b,header,d,"state");b.branchZero(eq(b,field(b,header,d,"value_kind"),code(b,"TYPE_KIND_CODE","reference")),dn);b.branchZero(binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","LIVE")),eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN"))),dn);Reg payload=fixedPayload(b,directory,header,"REFERENCE_PAYLOAD",invalid);b.branchZero(eq(b,field(b,payload,p,"lease_id"),lease),dn);constant(b,state,R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),invalid);
        Reg descriptor=field(b,header,d,"descriptor_id");nonzero(b,selectedDescriptor(b,plan,item,descriptor,null,invalid),denied);Reg ci=b.fresh();b.literal(ci,0);Label cs=b.label("nested-group-protected-path-scan"),cn=b.label("nested-group-protected-path-next"),cd=b.label("nested-group-protected-paths-ready");b.mark(cs);b.branchZero(ult(b,ci,cells.used()),cd);Reg cell=R8NativeGuardLowering.row(b,cells,ci,invalid);b.branchZero(eq(b,field(b,cell,c,"descriptor_id"),descriptor),cn);Reg cellState=field(b,cell,c,"value_state");constant(b,eq(b,cellState,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalid);b.branchZero(eq(b,cellState,code(b,"ENUM_VALUE_STATE","VALID")),cn);constant(b,selectedDescriptor(b,plan,item,descriptor,field(b,cell,c,"cell_id"),invalid),1,denied);b.mark(cn);b.move(ci,add(b,ci,b.literal(1)));b.jump(cs);b.mark(cd);b.mark(dn);b.move(di,add(b,di,b.literal(1)));b.jump(ds);b.mark(dd);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);return new Proof(plan);
    }
    private static Reg selectedDescriptor(R8WordBuilder b,Plan plan,Reg group,Reg descriptor,Reg cellId,Label invalid){
        Reg i=b.fresh(),count=b.fresh();b.literal(i,0);b.literal(count,0);Label scan=b.label("nested-group-selection-scan"),done=b.label("nested-group-selection-ready");b.mark(scan);b.branchZero(ult(b,i,plan.count()),done);Reg row=row(b,plan,i,invalid);Reg match=and(b,groupMatch(b,group,row),eq(b,descriptor,loadWord(b,row,SOURCE)));if(cellId!=null)match=and(b,match,eq(b,cellId,loadWord(b,row,CELL)));b.move(count,add(b,count,match));b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);return count;
    }
    static void members(R8WordBuilder b,Environment env,Reg directory,Proof proof,boolean controls,Action action,Label invalid){
        if(proof!=null)previewMembers(b,env,directory,proof.plan(),controls,action,invalid);
    }
    /** Reserved selected rows only, for the independently verified physical prefix; no semantic proof is produced. */
    static void previewMembers(R8WordBuilder b,Environment env,Reg directory,Plan plan,boolean controls,Action action,Label invalid){
        if(plan==null)return;Reg i=b.fresh();b.literal(i,0);Label scan=b.label("nested-group-member-scan"),next=b.label("nested-group-member-next"),done=b.label("nested-group-members-ready");b.mark(scan);b.branchZero(ult(b,i,plan.count()),done);Reg row=row(b,plan,i,invalid);Reg control=eq(b,loadWord(b,row,ROLE),b.literal(R8NativeOwnerForest.BORROW_CONTROL));b.branchZero(controls?control:not(b,control),next);
        ordinaryType(b,env,loadWord(b,row,TYPE),type->{Reg value=loadWord(b,row,SOURCE);ValueShape shape=new ValueShape(type,List.of(new Piece(value,0,64,List.of())));Reg cell=b.fresh();b.literal(cell,0);Reg cellId=loadWord(b,row,CELL);Label ssa=b.label("mixed-ordinary-member-ssa");b.branchZero(cellId,ssa);b.move(cell,lookup(b,table(b,directory,"TypedCellRecord",invalid),cellId,invalid));b.mark(ssa);action.apply(new Member(row,shape,loadWord(b,row,20*8),loadWord(b,row,22*8),loadWord(b,row,29*8),cell,new IdentityRange(loadWord(b,row,FIRST),loadWord(b,row,END))));},invalid);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    static void prediction(R8WordBuilder b,Member member,Reg predicted){b.storeWord(member.row(),PREDICTED,predicted);}
    static void reobservePrediction(R8WordBuilder b,Member member,Reg predicted,Label invalid){equal(b,loadWord(b,member.row(),PREDICTED),predicted,invalid);}
    static void published(R8WordBuilder b,Reg directory,Member member,Reg target,Reg observation,OwnerGrant owner,Label unknown){
        Reg row=member.row();equal(b,target,loadWord(b,row,PREDICTED),unknown);equal(b,loadWord(b,row,REOBSERVED),observation,unknown);Reference successor=reference(b,directory,target,loadWord(b,row,TYPE),unknown,unknown);equal(b,successor.leaseId(),member.lease(),unknown);b.storeWord(row,TARGET,target);b.storeWord(row,TARGET_LEASE,successor.leaseId());b.storeWord(row,TARGET_PATH,field(b,successor.payload(),"ReferencePayload","reference_identity"));b.storeWord(row,TARGET_VIEW,field(b,successor.payload(),"ReferencePayload","logical_view_id"));b.storeWord(row,OBSERVATION,observation);b.storeWord(row,HANDOFF,owner.handoffEvent());
    }
    static Reg needsRetirement(R8WordBuilder b,Proof proof,Member member,Label invalid){
        Reg i=b.fresh(),first=b.fresh();b.literal(i,0);b.literal(first,1);Label scan=b.label("nested-group-retire-dedup"),done=b.label("nested-group-retire-selected");b.mark(scan);b.branchZero(ult(b,i,proof.plan().count()),done);Reg row=row(b,proof.plan(),i,invalid);b.branchZero(not(b,eq(b,row,member.row())),done);Reg duplicate=and(b,groupMatch(b,row,member.row()),eq(b,loadWord(b,row,SOURCE),member.value().single()));b.move(first,and(b,first,not(b,duplicate)));b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);return first;
    }
    static Reg retainedCell(R8WordBuilder b,Plan plan,Reg cell,Label invalid){return find(b,plan,cell,invalid);}
    static R8NativeOwnerForest.LinearReceipt receipt(R8WordBuilder b,Reg row,Reg cell,Reg source,Reg type,Reg observation,Label invalid){
        nonzero(b,row,invalid);equal(b,loadWord(b,row,CELL),cell,invalid);equal(b,loadWord(b,row,SOURCE),source,invalid);equal(b,loadWord(b,row,TYPE),type,invalid);equal(b,loadWord(b,row,OBSERVATION),observation,invalid);nonzero(b,observation,invalid);nonzero(b,loadWord(b,row,TARGET),invalid);
        return new R8NativeOwnerForest.LinearReceipt(cell,source,type,loadWord(b,row,6*8),loadWord(b,row,7*8),loadWord(b,row,8*8),loadWord(b,row,9*8),loadWord(b,row,10*8),loadWord(b,row,3*8),loadWord(b,row,4*8),loadWord(b,row,5*8),loadWord(b,row,12*8),loadWord(b,row,13*8),loadWord(b,row,14*8),loadWord(b,row,15*8),loadWord(b,row,16*8),loadWord(b,row,17*8),loadWord(b,row,18*8),loadWord(b,row,20*8),loadWord(b,row,21*8),loadWord(b,row,22*8),loadWord(b,row,23*8),loadWord(b,row,TARGET),loadWord(b,row,TARGET_LEASE),loadWord(b,row,TARGET_PATH),loadWord(b,row,TARGET_VIEW),loadWord(b,row,HANDOFF),loadWord(b,row,25*8),observation);
    }
    private static void moveReceipt(R8WordBuilder b,List<Reg> output,R8NativeOwnerForest.LinearReceipt receipt){
        List<Reg> fields=List.of(receipt.containerAllocation(),receipt.containerGeneration(),receipt.pathSlice(),receipt.lower(),receipt.upper(),receipt.allocation(),receipt.generation(),receipt.sourceLease(),receipt.offset(),receipt.referenceLower(),receipt.referenceUpper(),receipt.rights(),receipt.lifetime(),receipt.sourceActor(),receipt.sourceScope(),receipt.recipientActor(),receipt.recipientGeneration(),receipt.recipientScope(),receipt.recipientLifetime(),receipt.targetDescriptor(),receipt.targetLease(),receipt.targetPath(),receipt.targetView(),receipt.handoffEvent(),receipt.authorityEvidence(),receipt.observation());for(int i=0;i<fields.size();i++)b.move(output.get(i),fields.get(i));
    }
    /** Actual group receipts take precedence only for their independently selected stored paths. */
    static R8NativeOwnerForest.LinearRebindAuthority retained(Plan plan,Reg observation,R8NativeOwnerForest.LinearRebindAuthority fallback){
        if(plan==null)return fallback;
        return (b,directory,cell,source,type,owner,unavailable,invalid)->{
            Reg grouped=find(b,plan,cell,invalid);List<Reg> words=new ArrayList<>();for(int i=0;i<26;i++)words.add(b.fresh());Label independent=b.label("nested-group-retained-independent"),done=b.label("nested-group-retained-ready");b.branchZero(grouped,independent);moveReceipt(b,words,receipt(b,grouped,cell,source,type,observation,invalid));b.jump(done);b.mark(independent);
            if(fallback==null)b.jump(unavailable);else{var actual=Objects.requireNonNull(fallback.lookup(b,directory,cell,source,type,owner,unavailable,invalid));equal(b,actual.cell(),cell,invalid);equal(b,actual.sourceDescriptor(),source,invalid);equal(b,actual.typeIndex(),type,invalid);moveReceipt(b,words,actual);}b.mark(done);
            return new R8NativeOwnerForest.LinearReceipt(cell,source,type,words.get(0),words.get(1),words.get(2),words.get(3),words.get(4),words.get(5),words.get(6),words.get(7),words.get(8),words.get(9),words.get(10),words.get(11),words.get(12),words.get(13),words.get(14),words.get(15),words.get(16),words.get(17),words.get(18),words.get(19),words.get(20),words.get(21),words.get(22),words.get(23),words.get(24),words.get(25));
        };
    }
}
