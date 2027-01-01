package aic;

import aic.R8MachineIR.Reg;
import aic.R8MachineIR.Label;
import aic.R8NativeGuardLowering.Access;
import aic.R8NativeGuardLowering.Reference;
import aic.R8NativeGuardLowering.Table;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Preflighted private native mutation mechanics shared by generated DP08/DP11 transitions. */
final class R8NativeMemoryTransaction {
    /** An actual table or fixed payload selected and checked before staging; expected values bind the original generation. */
    record RecordEdit(Reg address,String record,Map<String,Reg> expected,Map<String,Reg> replacement){
        RecordEdit{
            Objects.requireNonNull(address);Objects.requireNonNull(record);expected=Map.copyOf(expected);replacement=Map.copyOf(replacement);
            if(expected.isEmpty()||replacement.isEmpty()||!expected.keySet().containsAll(replacement.keySet()))
                throw invalid("Protected replacement requires original values for all changed fields");
            for(String field:expected.keySet())R8NativeSidecars.fieldOffset(record,field);
        }
    }
    /** A copy source and destination have already resolved actual region/lease/owner bounds. */
    record ByteEdit(Reg destination,Reg destinationExtent,Reg source,Reg sourceExtent,Reg count,boolean overlapAllowed){
        ByteEdit{Objects.requireNonNull(destination);Objects.requireNonNull(destinationExtent);Objects.requireNonNull(source);Objects.requireNonNull(sourceExtent);Objects.requireNonNull(count);}
    }
    record Staged(List<RecordEdit> records,List<ByteEdit> bytes,Reg reservation,Reg observation){
        Staged{records=List.copyOf(records);bytes=List.copyOf(bytes);Objects.requireNonNull(reservation);Objects.requireNonNull(observation);}
    }
    /** This is a compiler-side result of actual preflight emission, valid only for the current lock/pin scope. */
    record AccessPlan(Reference reference,Access access,Reg cell,Reg currentClock,boolean read,boolean write){}
    private record PreparedByte(ByteEdit edit,Reg reverse){}
    static final class Prepared {
        private final Staged staged;private final List<PreparedByte> bytes;private boolean used;
        private Prepared(Staged staged,List<PreparedByte> bytes){this.staged=staged;this.bytes=List.copyOf(bytes);}
    }
    private R8NativeMemoryTransaction(){}

    static AccessPlan preflight(R8WordBuilder b,Reg directory,Reg descriptorId,Reg referenceType,Reg pointeeType,Reg actor,Reg scope,
                                Reg size,long alignment,Reg currentClock,boolean read,boolean write,Label referenceFailure,Label race,Label invalid){
        nonzero(b,currentClock,invalid);
        Reference ref=reference(b,directory,descriptorId,referenceType,referenceFailure);
        require(b,not(b,eq(b,field(b,ref.allocation(),"AllocationHeader","kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","EXTERN_REGION")))),referenceFailure);
        Access access=access(b,directory,ref,actor,scope,size,alignment,write,false,referenceFailure);
        Reg cell=typedCell(b,directory,ref,pointeeType,size,read,referenceFailure);
        if(read)initialized(b,directory,access,referenceFailure);
        racePreflight(b,directory,ref,size,currentClock,write,race,invalid);
        return new AccessPlan(ref,access,cell,currentClock,read,write);
    }
    /** Ordinary guarded typed access; the caller owns the actual directory gate before entering. */
    static AccessPlan ordinaryPreflight(R8WordBuilder b,Reg directory,Reg descriptorId,Reg referenceType,Reg pointeeType,Reg actor,Reg scope,
                                        Reg size,long alignment,boolean read,boolean write,boolean plainCopy,boolean requiresTypedCell,boolean move,
                                        Label referenceFailure,Label ownership,Label uninitialized,Label invalid){
        return ordinaryPreflight(b,directory,descriptorId,referenceType,pointeeType,actor,scope,size,alignment,read,write,plainCopy,requiresTypedCell,move,false,referenceFailure,ownership,uninitialized,invalid);
    }
    static AccessPlan ordinaryPreflight(R8WordBuilder b,Reg directory,Reg descriptorId,Reg referenceType,Reg pointeeType,Reg actor,Reg scope,
                                        Reg size,long alignment,boolean read,boolean write,boolean plainCopy,boolean requiresTypedCell,boolean move,boolean projectedGlobalMove,
                                        Label referenceFailure,Label ownership,Label uninitialized,Label invalid){
        Reference ref=reference(b,directory,descriptorId,referenceType,referenceFailure,invalid);
        require(b,not(b,eq(b,field(b,ref.allocation(),"AllocationHeader","kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","EXTERN_REGION")))),referenceFailure);
        if(projectedGlobalMove){
            if(!move||!read||!write||!requiresTypedCell)throw invalid("Projected global transfer requires destructive typed load");
            Reg kind=field(b,ref.allocation(),"AllocationHeader","kind");
            require(b,binary(b,"OR",eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","STATIC"))),
                    eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","TLS")))),ownership);
            constant(b,field(b,ref.allocation(),"AllocationHeader","rights_mask"),3,ownership);constant(b,ref.rights(),3,ownership);
            noActiveGlobalLeases(b,directory,ref,ownership,invalid);
        }
        return typedPreflight(b,directory,ref,pointeeType,actor,scope,size,alignment,read,write,plainCopy,requiresTypedCell,move,projectedGlobalMove,referenceFailure,ownership,uninitialized,invalid);
    }
    /** A registered mutable owner projection alone does not imply that its exclusive custody is still available. */
    static void noActiveGlobalLeases(R8WordBuilder b,Reg directory,Reference ref,Label ownership,Label invalid){
        constant(b,ref.leaseId(),0,ownership);
        Table ids=slice(b,directory,field(b,ref.allocation(),"AllocationHeader","lease_table_ref"),"ID_WORD",invalid),leases=table(b,directory,"LeaseRecord",invalid);
        Reg i=b.fresh(),prior=b.fresh();b.literal(i,0);b.literal(prior,0);
        Label scan=b.label("global-move-lease-scan"),done=b.label("global-move-leases-clear");
        b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);Reg id=loadWord(b,row(b,ids,i,invalid),0);
        require(b,ult(b,prior,id),invalid);b.move(prior,id);Reg lease=lookup(b,leases,id,invalid);
        equal(b,field(b,lease,"LeaseRecord","allocation_id"),ref.allocationId(),invalid);equal(b,field(b,lease,"LeaseRecord","generation"),ref.generation(),invalid);
        Reg state=field(b,lease,"LeaseRecord","state");require(b,binary(b,"OR",eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"))),
                eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED")))),invalid);
        constant(b,state,R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED"),ownership);constant(b,field(b,lease,"LeaseRecord","pin_count"),0,ownership);
        advanceIndex(b,i);b.jump(scan);b.mark(done);
    }
    /** The caller has resolved the actual declared global's allocation/owner/root path; no logical ref TypeId is synthesized. */
    static AccessPlan registeredGlobalPreflight(R8WordBuilder b,Reg directory,Reference ref,Reg pointeeType,Reg actor,Reg scope,
                                                Reg size,long alignment,boolean read,boolean write,boolean plainCopy,boolean requiresTypedCell,
                                                Label referenceFailure,Label ownership,Label uninitialized,Label invalid){
        if(ref.registeredPath()==null)throw invalid("Actual globally registered root path required");constant(b,ref.leaseId(),0,invalid);
        return typedPreflight(b,directory,ref,pointeeType,actor,scope,size,alignment,read,write,plainCopy,requiresTypedCell,false,false,referenceFailure,ownership,uninitialized,invalid);
    }
    private static AccessPlan typedPreflight(R8WordBuilder b,Reg directory,Reference ref,Reg pointeeType,Reg actor,Reg scope,
                                             Reg size,long alignment,boolean read,boolean write,boolean plainCopy,boolean requiresTypedCell,boolean move,boolean projectedGlobalMove,
                                             Label referenceFailure,Label ownership,Label uninitialized,Label invalid){
        ordinaryAuthority(b,directory,ref,actor,scope,size,write,ownership,invalid);
        if(move){
            expectedField(b,ref.allocation(),"AllocationHeader","shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),ownership);
            if(projectedGlobalMove){
                Label worker=b.label("registered-move-worker-owner");
                b.branchZero(not(b,eq(b,field(b,ref.allocation(),"AllocationHeader","kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","TLS")))),worker);
                equal(b,field(b,ref.allocation(),"AllocationHeader","owner_actor_id"),actor,ownership);b.mark(worker);
            }else equal(b,field(b,ref.allocation(),"AllocationHeader","owner_actor_id"),actor,ownership);
            constant(b,ref.leaseId(),0,ownership);
            constant(b,field(b,ref.allocation(),"AllocationHeader","pin_count"),0,ownership);
        }
        Access access=ordinaryAccess(b,directory,ref,actor,scope,size,alignment,write,referenceFailure);
        if(ref.registeredPath()==null){
            Reg viewId=field(b,ref.payload(),"ReferencePayload","logical_view_id");Label direct=b.label("ordinary-direct-typed-view");
            b.branchZero(viewId,direct);Reg view=lookup(b,table(b,directory,"LogicalViewRecord",invalid),viewId,invalid);
            equal(b,field(b,view,"LogicalViewRecord","allocation_id"),ref.allocationId(),invalid);
            equal(b,field(b,view,"LogicalViewRecord","generation"),ref.generation(),invalid);
            equal(b,field(b,view,"LogicalViewRecord","element_type"),pointeeType,invalid);
            require(b,ult(b,field(b,view,"LogicalViewRecord","index"),field(b,view,"LogicalViewRecord","count")),referenceFailure);b.mark(direct);
        }
        Reg cell=!requiresTypedCell?b.literal(0):typedCell(b,directory,ref,pointeeType,size,read,!read,read?uninitialized:referenceFailure,invalid);
        if(write&&!move)guardPlainOverwrite(b,directory,ref,size,ownership,invalid);
        if(read&&!plainCopy)initialized(b,directory,access,uninitialized,invalid);
        return new AccessPlan(ref,access,cell,b.literal(0),read,write);
    }
    /** Plain COPY requires the logical value pieces, never arbitrary representation padding. */
    static void initializedPlainPieces(R8WordBuilder b,Reg directory,AccessPlan actual,R8NativeManagedLowering.Environment environment,R8NativeManagedLowering.ValueShape shape,Label uninitialized,Label invalid){
        Access whole=actual.access();
        for(var piece:shape.pieces()){
            if((piece.bitOffset()&7)!=0||(piece.bitWidth()&7)!=0)throw invalid("Exact byte-aligned plain logical pieces required");
            Reg relative=b.literal(piece.bitOffset()/8),count=b.literal(piece.bitWidth()/8);
            atMost(b,count,checkedSubtract(b,whole.size(),relative,invalid),invalid);
            Access part=new Access(checkedAdd(b,whole.address(),relative,invalid),checkedAdd(b,whole.offset(),relative,invalid),count,whole.allocation(),whole.initMap());
            initialized(b,directory,part,uninitialized,invalid);
            if(boolPiece(environment,shape.type(),piece))boolRepresentation(b,directory,actual.reference(),environment,shape.type(),piece,part.offset(),whole.size(),uninitialized,invalid);
        }
    }
    private record PathKey(Reg kind,Reg value){}
    private static R8TypedCore.Type child(R8NativeManagedLowering.Environment env,R8TypedCore.Type parent,R8LegalIR.PathStep step){
        return switch(parent.kind()){
            case ARRAY,VECTOR->env.graph().types().get(parent.elementTypeId());
            case RECORD,TUPLE->env.graph().types().get(parent.components().stream().filter(c->c.id().equals(step.id())).findFirst().orElseThrow(()->invalid("Exact logical component path differs")).typeId());
            default->throw invalid("Plain scalar piece path exceeds declared type");
        };
    }
    private static boolean boolPiece(R8NativeManagedLowering.Environment env,R8TypedCore.Type root,R8NativeManagedLowering.Piece piece){
        R8TypedCore.Type current=root;for(var step:piece.path())current=child(env,current,step);return current.kind()==R8TypedCore.TypeKind.BOOL;
    }
    /** A valid scalar bool cell, or a valid enclosing plain typed value, proves canonical representation without reading an unadmitted byte. */
    private static void boolRepresentation(R8WordBuilder b,Reg directory,Reference ref,R8NativeManagedLowering.Environment env,R8TypedCore.Type root,
                                           R8NativeManagedLowering.Piece piece,Reg offset,Reg fullSize,Label guard,Label invalid){
        List<PathKey> suffix=new ArrayList<>();R8TypedCore.Type current=root;Table typeTable=table(b,directory,"TypeLayoutRecord",invalid);
        for(var step:piece.path()){
            if(current.kind()==R8TypedCore.TypeKind.ARRAY||current.kind()==R8TypedCore.TypeKind.VECTOR){
                suffix.add(new PathKey(b.literal(R8NativeSidecars.enumCode("ENUM_PATH_KIND","INDEX")),b.literal(new java.math.BigInteger(step.index()))));
            }else{
                Reg layout=lookup(b,typeTable,env.index(b,current),invalid);
                Reg identity=R8NativeArenaAllocator.identity(b,directory,field(b,layout,"TypeLayoutRecord","nominal_type_id"),field(b,layout,"TypeLayoutRecord","kind"),step.id(),invalid);
                String kind=current.kind()==R8TypedCore.TypeKind.RECORD?"FIELD":"POSITION";
                suffix.add(new PathKey(b.literal(R8NativeSidecars.enumCode("ENUM_PATH_KIND",kind)),identity));
            }
            current=child(env,current,step);
        }
        if(current.kind()!=R8TypedCore.TypeKind.BOOL||piece.bitWidth()!=8)throw invalid("Exact logical bool leaf geometry differs");
        String cell="TypedCellRecord";Table basePath=referencePath(b,directory,ref,invalid),cells=table(b,directory,cell,invalid),ids=slice(b,directory,field(b,ref.allocation(),"AllocationHeader","cell_table_ref"),"ID_WORD",invalid);
        Reg typeIndex=env.index(b,current),end=checkedAdd(b,offset,b.literal(1),invalid),pathCount=checkedAdd(b,basePath.used(),b.literal(suffix.size()),invalid);
        Reg i=b.fresh(),found=b.fresh();b.literal(i,0);b.literal(found,0);Label scan=b.label("bool-piece-cells"),next=b.label("bool-piece-next"),finish=b.label("bool-piece-ready"),proven=b.label("bool-piece-representation");
        b.mark(scan);b.branchZero(ult(b,i,ids.used()),finish);Reg item=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,item,cell,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,item,cell,"generation"),ref.generation(),invalid);
        b.branchZero(eq(b,field(b,item,cell,"type_index"),typeIndex),next);b.branchZero(and(b,eq(b,field(b,item,cell,"lower"),offset),eq(b,field(b,item,cell,"upper"),end)),next);
        Table path=slice(b,directory,field(b,item,cell,"path_slice"),"PATH_STEP",invalid);b.branchZero(eq(b,path.used(),pathCount),next);b.branchZero(pathPrefix(b,basePath,path,invalid),next);
        for(int j=0;j<suffix.size();j++){
            Reg step=row(b,path,add(b,basePath.used(),b.literal(j)),invalid);PathKey expected=suffix.get(j);
            b.branchZero(eq(b,field(b,step,"PathStepRecord","step_kind"),expected.kind()),next);b.branchZero(eq(b,field(b,step,"PathStepRecord","value_lo"),expected.value()),next);
            b.branchZero(eq(b,field(b,step,"PathStepRecord","value_hi"),b.literal(0)),next);b.branchZero(eq(b,field(b,step,"PathStepRecord","tag_type_index"),b.literal(0)),next);
        }
        Reg state=field(b,item,cell,"value_state");require(b,not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")))),invalid);
        b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),next);
        expectedField(b,item,cell,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED"),guard);constant(b,found,0,invalid);b.literal(found,1);
        b.mark(next);advanceIndex(b,i);b.jump(scan);b.mark(finish);b.branchZero(not(b,found),proven);
        typedCell(b,directory,ref,env.index(b,root),fullSize,true,false,guard,invalid);b.mark(proven);
    }
    static AccessPlan bytePreflight(R8WordBuilder b,Reg directory,Reg descriptorId,Reg referenceType,Reg actor,Reg scope,Reg size,boolean write,
                                    Label referenceFailure,Label ownership,Label invalid){
        Reference ref=reference(b,directory,descriptorId,referenceType,referenceFailure,invalid);
        require(b,not(b,eq(b,field(b,ref.allocation(),"AllocationHeader","kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","EXTERN_REGION")))),referenceFailure);
        ordinaryAuthority(b,directory,ref,actor,scope,size,write,ownership,invalid);
        Access access=ordinaryAccess(b,directory,ref,actor,scope,size,1,write,referenceFailure);
        return new AccessPlan(ref,access,b.literal(0),b.literal(0),!write,write);
    }
    /** Scalar lane derived from the actual base descriptor only after its mask is active. No new user descriptor is minted. */
    static AccessPlan vectorLanePreflight(R8WordBuilder b,Reg directory,Reference base,Reg offset,Reg laneType,Reg vectorType,
                                          Reg actor,Reg scope,Reg size,long alignment,int ordinal,boolean vectorBase,boolean boolLane,boolean write,
                                          Label guard,Label invalid){
        Reference lane=new Reference(base.descriptor(),base.allocation(),base.payload(),base.allocationId(),base.generation(),offset,base.lower(),base.upper(),base.rights(),base.leaseId(),base.life());
        ordinaryAuthority(b,directory,lane,actor,scope,size,write,guard,invalid);
        Access access=ordinaryAccess(b,directory,lane,actor,scope,size,alignment,write,guard);
        Reg cell=laneCell(b,directory,base,lane,laneType,size,ordinal,vectorBase,write,guard,invalid);
        if(write)guardPlainOverwrite(b,directory,lane,size,guard,invalid);
        else {
            initialized(b,directory,access,guard,invalid);
            if(boolLane){
                Label proven=b.label("bool-lane-typed-proof");b.branchZero(eq(b,cell,b.literal(0)),proven);
                if(vectorBase){
                    // A fully valid enclosing plain vector also proves its canonical scalar representation.
                    Reg layout=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),vectorType,invalid);
                    typedCell(b,directory,base,vectorType,field(b,layout,"TypeLayoutRecord","size_bytes"),true,guard);
                }else b.jump(guard);
                b.mark(proven);
            }
        }
        return new AccessPlan(lane,access,cell,b.literal(0),!write,write);
    }
    /** Exact lane records may use the base path, its indexed child, or the corresponding actual stream index. */
    private static Reg laneCell(R8WordBuilder b,Reg directory,Reference base,Reference lane,Reg laneType,Reg size,int ordinal,boolean vectorBase,
                                boolean write,Label guard,Label invalid){
        String k="TypedCellRecord";Table ids=slice(b,directory,field(b,base.allocation(),"AllocationHeader","cell_table_ref"),"ID_WORD",invalid),cells=table(b,directory,k,invalid),basePath=referencePath(b,directory,base,invalid);
        Reg expectedIndex=b.fresh();b.literal(expectedIndex,ordinal);
        if(!vectorBase){
            Label rootPath=b.label("lane-cell-stream-root");b.branchZero(basePath.used(),rootPath);
            Reg last=row(b,basePath,sub(b,basePath.used(),b.literal(1)),invalid);
            b.branchZero(eq(b,field(b,last,"PathStepRecord","step_kind"),b.literal(R8NativeSidecars.enumCode("ENUM_PATH_KIND","INDEX"))),rootPath);
            b.move(expectedIndex,checkedAdd(b,field(b,last,"PathStepRecord","value_lo"),b.literal(ordinal),guard));b.mark(rootPath);
            Reg view=field(b,base.payload(),"ReferencePayload","logical_view_id");Label noView=b.label("lane-cell-direct-stream");b.branchZero(view,noView);
            Reg row=lookup(b,table(b,directory,"LogicalViewRecord",invalid),view,invalid);b.move(expectedIndex,checkedAdd(b,field(b,row,"LogicalViewRecord","index"),b.literal(ordinal),guard));b.mark(noView);
        }
        Reg i=b.fresh(),found=b.fresh(),foundLive=b.fresh(),end=checkedAdd(b,lane.offset(),size,invalid);for(Reg r:List.of(i,found,foundLive))b.literal(r,0);
        Label scan=b.label("lane-cell-scan"),next=b.label("lane-cell-next"),done=b.label("lane-cell-ready");b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);
        Reg item=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,item,k,"allocation_id"),base.allocationId(),invalid);equal(b,field(b,item,k,"generation"),base.generation(),invalid);
        b.branchZero(eq(b,field(b,item,k,"type_index"),laneType),next);b.branchZero(eq(b,field(b,item,k,"lower"),lane.offset()),next);b.branchZero(eq(b,field(b,item,k,"upper"),end),next);
        Table candidate=slice(b,directory,field(b,item,k,"path_slice"),"PATH_STEP",invalid);
        Reg match=b.fresh();b.literal(match,0);Label indexed=b.label("lane-cell-indexed"),sibling=b.label("lane-cell-stream-index"),pathReady=b.label("lane-cell-path-ready");
        if(!vectorBase){b.branchZero(samePath(b,basePath,candidate,invalid),indexed);b.literal(match,1);b.jump(pathReady);}
        b.mark(indexed);b.branchZero(eq(b,candidate.used(),checkedAdd(b,basePath.used(),b.literal(1),invalid)),sibling);
        b.branchZero(pathPrefix(b,basePath,candidate,invalid),sibling);
        Reg child=row(b,candidate,basePath.used(),invalid);b.move(match,indexStep(b,child,expectedIndex));b.jump(pathReady);
        b.mark(sibling);
        if(!vectorBase){
            b.branchZero(basePath.used(),pathReady);b.branchZero(eq(b,basePath.used(),candidate.used()),pathReady);
            Reg last=sub(b,basePath.used(),b.literal(1)),baseLast=row(b,basePath,last,invalid),otherLast=row(b,candidate,last,invalid);
            b.branchZero(eq(b,field(b,baseLast,"PathStepRecord","step_kind"),b.literal(R8NativeSidecars.enumCode("ENUM_PATH_KIND","INDEX"))),pathReady);
            Table prefix=new Table(basePath.descriptor(),basePath.base(),last,basePath.capacity(),basePath.extent(),basePath.kind(),basePath.stride());
            b.branchZero(pathPrefix(b,prefix,candidate,invalid),pathReady);b.move(match,indexStep(b,otherLast,expectedIndex));
        }
        b.mark(pathReady);b.branchZero(match,next);Reg state=field(b,item,k,"value_state");
        require(b,not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")))),invalid);
        Label nonLive=b.label("lane-cell-not-live");b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),nonLive);
        constant(b,foundLive,0,invalid);b.literal(foundLive,1);b.move(found,item);
        if(!write)expectedField(b,item,k,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED"),guard);
        b.jump(next);b.mark(nonLive);
        if(write){b.branchZero(not(b,foundLive),next);b.move(found,item);}
        b.mark(next);advanceIndex(b,i);b.jump(scan);b.mark(done);return found;
    }
    static Reg vectorRootCell(R8WordBuilder b,Reg directory,Reference base,Reg vectorType,Reg size,Label guard,Label invalid){
        return laneCell(b,directory,base,base,vectorType,size,0,false,true,guard,invalid);
    }
    private static void advanceIndex(R8WordBuilder b,Reg index){b.move(index,add(b,index,b.literal(1)));}
    private static Reg indexStep(R8WordBuilder b,Reg step,Reg expected){
        String path="PathStepRecord";return and(b,eq(b,field(b,step,path,"step_kind"),b.literal(R8NativeSidecars.enumCode("ENUM_PATH_KIND","INDEX"))),
                and(b,eq(b,field(b,step,path,"value_lo"),expected),and(b,eq(b,field(b,step,path,"value_hi"),b.literal(0)),eq(b,field(b,step,path,"tag_type_index"),b.literal(0)))));
    }
    record RawCells(Reg base,Reg count){}
    /** Stage exact affected live typed cells; raw byte writes cannot transfer owner or recreate a typed proof. */
    static RawCells prepareRawCells(R8WordBuilder b,Reg directory,AccessPlan plan,R8NativeRaceLowering.Region scratch,Label unavailable,Label ownership,Label invalid){
        Reference ref=plan.reference();Reg end=checkedAdd(b,ref.offset(),plan.access().size(),invalid),i=b.fresh(),used=b.fresh();b.literal(i,0);b.literal(used,0);
        String cell="TypedCellRecord";Table cells=table(b,directory,cell,invalid),types=table(b,directory,"TypeLayoutRecord",invalid);
        Table ids=slice(b,directory,field(b,ref.allocation(),"AllocationHeader","cell_table_ref"),"ID_WORD",invalid);
        equal(b,checkedMultiply(b,scratch.capacity(),8,invalid),scratch.extent(),invalid);
        Label loop=b.label("raw-cell-preflight"),next=b.label("raw-cell-preflight-next"),done=b.label("raw-cell-preflight-done");
        b.mark(loop);b.branchZero(ult(b,i,ids.used()),done);Reg item=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,item,cell,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,item,cell,"generation"),ref.generation(),invalid);
        Reg lower=field(b,item,cell,"lower"),upper=field(b,item,cell,"upper"),state=field(b,item,cell,"value_state");
        atMost(b,lower,upper,invalid);atMost(b,upper,field(b,ref.allocation(),"AllocationHeader","size_bytes"),invalid);
        b.branchZero(and(b,and(b,ult(b,ref.offset(),upper),ult(b,lower,end)),ult(b,lower,upper)),next);
        require(b,not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")))),invalid);
        b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),next);
        Reg type=lookup(b,types,field(b,item,cell,"type_index"),invalid);
        constant(b,and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(128)),0,ownership);
        constant(b,field(b,item,cell,"owner_scope"),0,ownership);
        require(b,ult(b,used,scratch.capacity()),unavailable);b.storeWord(add(b,scratch.base(),binary(b,"SHL",used,b.literal(3))),0,item);b.move(used,add(b,used,b.literal(1)));
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);return new RawCells(scratch.base(),used);
    }
    static void invalidateRawCells(R8WordBuilder b,RawCells plan){
        String cell="TypedCellRecord";Reg i=b.fresh();b.literal(i,0);Label loop=b.label("raw-cell-invalidate"),done=b.label("raw-cell-invalidated");
        b.mark(loop);b.branchZero(ult(b,i,plan.count()),done);Reg item=loadWord(b,add(b,plan.base(),binary(b,"SHL",i,b.literal(3))),0);
        setField(b,item,cell,"value_state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","INVALIDATED")));
        setField(b,item,cell,"initialized",b.literal(R8NativeSidecars.enumCode("ENUM_INIT_STATE","UNINITIALIZED")));
        for(String name:List.of("active_member","tag_present","tag_type","tag_lo","tag_hi","owner_scope","descriptor_id"))setField(b,item,cell,name,b.literal(0));
        b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    /** Destructive plain typed load stages every affected live logical cell, including zero-stride paths. */
    static RawCells preparePlainMoveCells(R8WordBuilder b,Reg directory,AccessPlan plan,R8NativeRaceLowering.Region scratch,Label unavailable,Label ownership,Label invalid){
        Reference ref=plan.reference();String k="TypedCellRecord";Table cells=table(b,directory,k,invalid),types=table(b,directory,"TypeLayoutRecord",invalid);
        Table ids=slice(b,directory,field(b,ref.allocation(),"AllocationHeader","cell_table_ref"),"ID_WORD",invalid),selectedPath=referencePath(b,directory,ref,invalid);
        equal(b,checkedMultiply(b,scratch.capacity(),8,invalid),scratch.extent(),invalid);Label noScratch=b.label("plain-move-no-scratch");
        b.branchZero(scratch.capacity(),noScratch);pointer(b,scratch.base(),8,invalid);nonzero(b,scratch.chargeId(),invalid);checkedAdd(b,scratch.base(),scratch.extent(),invalid);b.mark(noScratch);
        Reg end=checkedAdd(b,ref.offset(),plan.access().size(),invalid),i=b.fresh(),used=b.fresh(),selected=b.fresh();for(Reg r:List.of(i,used,selected))b.literal(r,0);
        Label scan=b.label("plain-move-cell-preflight"),next=b.label("plain-move-cell-next"),done=b.label("plain-move-cells-ready");
        b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);Reg item=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,item,k,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,item,k,"generation"),ref.generation(),invalid);
        Reg lo=field(b,item,k,"lower"),hi=field(b,item,k,"upper"),state=field(b,item,k,"value_state");atMost(b,lo,hi,invalid);
        Table path=slice(b,directory,field(b,item,k,"path_slice"),"PATH_STEP",invalid);
        Reg ancestor=pathPrefix(b,path,selectedPath,invalid),descendant=pathPrefix(b,selectedPath,path,invalid);
        Reg overlap=and(b,and(b,ult(b,ref.offset(),hi),ult(b,lo,end)),and(b,not(b,eq(b,plan.access().size(),b.literal(0))),ult(b,lo,hi)));
        Reg encloses=and(b,not(b,ult(b,lo,ref.offset())),not(b,ult(b,end,hi))),enclosed=and(b,not(b,ult(b,ref.offset(),lo)),not(b,ult(b,hi,end)));
        b.branchZero(binary(b,"OR",overlap,binary(b,"OR",and(b,ancestor,enclosed),and(b,descendant,encloses))),next);
        require(b,not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")))),invalid);
        b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),next);
        Reg type=lookup(b,types,field(b,item,k,"type_index"),invalid);constant(b,and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(128)),0,ownership);constant(b,field(b,item,k,"owner_scope"),0,ownership);
        b.move(selected,binary(b,"OR",selected,eq(b,item,plan.cell())));require(b,ult(b,used,scratch.capacity()),unavailable);
        b.storeWord(add(b,scratch.base(),binary(b,"SHL",used,b.literal(3))),0,item);advanceIndex(b,used);
        b.mark(next);advanceIndex(b,i);b.jump(scan);b.mark(done);nonzero(b,selected,invalid);return new RawCells(scratch.base(),used);
    }
    static void applyPlainMove(R8WordBuilder b,AccessPlan access,R8NativeManagedLowering.ValueShape result,BitmapPlan bitmap,RawCells cells){
        for(var piece:result.pieces()){
            if((piece.bitOffset()&7)!=0||(piece.bitWidth()&7)!=0)throw invalid("Exact plain move scalar pieces required");
            Reg word=b.fresh();b.literal(word,0);for(int byteIndex=0;byteIndex<piece.bitWidth()/8;byteIndex++){
                Reg value=loadByte(b,access.access().address(),piece.bitOffset()/8+byteIndex);if(byteIndex!=0)value=binary(b,"SHL",value,b.literal(8L*byteIndex));
                b.move(word,binary(b,"OR",word,value));
            }b.move(piece.register(),word);
        }
        markBytes(b,bitmap,false);
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("plain-move-cell-commit"),done=b.label("plain-move-cell-committed");
        b.mark(loop);b.branchZero(ult(b,i,cells.count()),done);Reg cell=loadWord(b,add(b,cells.base(),binary(b,"SHL",i,b.literal(3))),0);
        setField(b,cell,"TypedCellRecord","value_state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED")));
        setField(b,cell,"TypedCellRecord","initialized",b.literal(R8NativeSidecars.enumCode("ENUM_INIT_STATE","UNINITIALIZED")));
        advanceIndex(b,i);b.jump(loop);b.mark(done);
    }
    /** Plain bytes cannot retire a live linear value through an overlapping differently typed reference. */
    private static void guardPlainOverwrite(R8WordBuilder b,Reg directory,Reference ref,Reg size,Label denied,Label invalid){
        String cell="TypedCellRecord";Table cells=table(b,directory,cell,invalid),types=table(b,directory,"TypeLayoutRecord",invalid);
        Table ids=slice(b,directory,field(b,ref.allocation(),"AllocationHeader","cell_table_ref"),"ID_WORD",invalid),targetPath=referencePath(b,directory,ref,invalid);
        Reg end=checkedAdd(b,ref.offset(),size,invalid),i=b.fresh();b.literal(i,0);
        Label loop=b.label("ordinary-store-owner-scan"),next=b.label("ordinary-store-owner-next"),done=b.label("ordinary-store-owner-ready");
        b.mark(loop);b.branchZero(ult(b,i,ids.used()),done);Reg item=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,item,cell,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,item,cell,"generation"),ref.generation(),invalid);
        Reg state=field(b,item,cell,"value_state"),type=lookup(b,types,field(b,item,cell,"type_index"),invalid);
        require(b,not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")))),invalid);
        b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),next);
        b.branchZero(and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(128)),next);
        Reg lo=field(b,item,cell,"lower"),hi=field(b,item,cell,"upper");atMost(b,lo,hi,invalid);
        Table ownerPath=slice(b,directory,field(b,item,cell,"path_slice"),"PATH_STEP",invalid);
        Reg ancestor=pathPrefix(b,ownerPath,targetPath,invalid),descendant=pathPrefix(b,targetPath,ownerPath,invalid);
        Reg overlap=and(b,and(b,ult(b,ref.offset(),hi),ult(b,lo,end)),and(b,not(b,eq(b,size,b.literal(0))),ult(b,lo,hi)));
        Reg enclosed=and(b,not(b,ult(b,ref.offset(),lo)),not(b,ult(b,hi,end))),encloses=and(b,not(b,ult(b,lo,ref.offset())),not(b,ult(b,end,hi)));
        Reg affected=binary(b,"OR",overlap,and(b,binary(b,"OR",ancestor,descendant),binary(b,"OR",enclosed,encloses)));
        b.branchZero(affected,next);
        // A proper enclosing owner remains live when only its plain member changes. A whole owner or overlapping sibling may not be discarded.
        require(b,and(b,ancestor,and(b,enclosed,ult(b,ownerPath.used(),targetPath.used()))),denied);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    private static Reg pathPrefix(R8WordBuilder b,Table prefix,Table path,Label invalid){
        Reg result=b.fresh(),i=b.fresh();b.literal(result,0);b.literal(i,0);
        Label scan=b.label("ordinary-path-prefix"),same=b.label("ordinary-path-prefix-match"),done=b.label("ordinary-path-prefix-end");
        b.branchZero(not(b,ult(b,path.used(),prefix.used())),done);b.mark(scan);b.branchZero(ult(b,i,prefix.used()),same);
        Reg left=row(b,prefix,i,invalid),right=row(b,path,i,invalid);
        for(int offset=0;offset<R8NativeSidecars.stride("PathStepRecord");offset+=8)b.branchZero(eq(b,loadWord(b,left,offset),loadWord(b,right,offset)),done);
        b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(same);b.literal(result,1);b.mark(done);return result;
    }
    private static void ordinaryAuthority(R8WordBuilder b,Reg directory,Reference ref,Reg actor,Reg scope,Reg size,boolean write,Label denied,Label invalid){
        String allocation="AllocationHeader",descriptor="DescriptorHeader",lease="LeaseRecord";
        if(ref.registeredPath()==null){
            equal(b,field(b,ref.descriptor(),descriptor,"owner_actor_id"),actor,denied);equal(b,field(b,ref.descriptor(),descriptor,"scope_id"),scope,denied);
            equal(b,field(b,ref.payload(),"ReferencePayload","owner_actor_id"),actor,denied);
        }
        Table owners=table(b,directory,"OwnerScopeRecord",invalid);
        Reg holder=lookup(b,owners,scope,invalid),original=lookup(b,owners,field(b,ref.allocation(),allocation,"scope_id"),invalid);
        equal(b,field(b,holder,"OwnerScopeRecord","actor_id"),actor,invalid);
        equal(b,field(b,original,"OwnerScopeRecord","actor_id"),field(b,ref.allocation(),allocation,"owner_actor_id"),invalid);
        equal(b,field(b,original,"OwnerScopeRecord","lifetime_id"),ref.life(),invalid);
        Reg end=checkedAdd(b,ref.offset(),size,invalid),mode=field(b,ref.allocation(),allocation,"shared_mode");
        require(b,not(b,eq(b,mode,b.literal(R8NativeSidecars.enumCode("ENUM_SHARED_MODE","ATOMIC_ONLY")))),denied);
        require(b,binary(b,"OR",eq(b,mode,b.literal(R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"))),eq(b,mode,b.literal(R8NativeSidecars.enumCode("ENUM_SHARED_MODE","MUTEX_PROTECTED")))),invalid);
        Reg rights=write?b.literal(3):b.literal(1);equal(b,and(b,ref.rights(),rights),rights,denied);
        Table leases=table(b,directory,lease,invalid);
        Table ids=slice(b,directory,field(b,ref.allocation(),allocation,"lease_table_ref"),"ID_WORD",invalid);
        Reg i=b.fresh(),prior=b.fresh(),currentSeen=b.fresh();b.literal(i,0);b.literal(prior,0);b.move(currentSeen,eq(b,ref.leaseId(),b.literal(0)));
        Label loop=b.label("ordinary-lease-check"),next=b.label("ordinary-lease-next"),done=b.label("ordinary-lease-ready");
        b.mark(loop);b.branchZero(ult(b,i,ids.used()),done);Reg id=loadWord(b,row(b,ids,i,invalid),0);
        require(b,ult(b,prior,id),invalid);b.move(prior,id);Reg entry=lookup(b,leases,id,invalid);
        equal(b,field(b,entry,lease,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,entry,lease,"generation"),ref.generation(),invalid);
        Reg lo=field(b,entry,lease,"lower"),hi=field(b,entry,lease,"upper"),state=field(b,entry,lease,"state");
        atMost(b,lo,hi,invalid);atMost(b,hi,field(b,ref.allocation(),allocation,"size_bytes"),invalid);
        Label otherLease=b.label("ordinary-other-lease");b.branchZero(eq(b,id,ref.leaseId()),otherLease);
        require(b,not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN")))),invalid);
        constant(b,state,R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);b.literal(currentSeen,1);b.mark(otherLease);
        b.branchZero(and(b,ult(b,ref.offset(),hi),and(b,ult(b,lo,end),not(b,eq(b,size,b.literal(0))))),next);
        require(b,not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN")))),invalid);
        b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"))),next);
        if(!write){b.branchZero(not(b,eq(b,field(b,entry,lease,"access"),b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ")))),next);}
        Reg child=b.fresh(),visited=b.fresh();b.move(child,ref.leaseId());b.literal(visited,0);
        Label ancestors=b.label("ordinary-lease-ancestors"),parent=b.label("ordinary-lease-parent");
        b.mark(ancestors);b.branchZero(child,denied);b.branchZero(not(b,eq(b,child,id)),next);
        require(b,ult(b,visited,leases.used()),invalid);Reg nested=lookup(b,leases,child,invalid);
        equal(b,field(b,nested,lease,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,nested,lease,"generation"),ref.generation(),invalid);
        b.move(child,field(b,nested,lease,"parent_lease"));b.move(visited,add(b,visited,b.literal(1)));b.jump(ancestors);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);nonzero(b,currentSeen,invalid);
    }
    static RecordEdit fieldEdit(R8WordBuilder b,Reg record,String kind,Map<String,Reg> replacement){
        Map<String,Reg> before=new LinkedHashMap<>();for(String field:replacement.keySet())before.put(field,field(b,record,kind,field));
        return new RecordEdit(record,kind,before,replacement);
    }
    /** Validate every original record and every physical copy range before the first user-region or protected-state mutation. */
    static void commit(R8WordBuilder b,Staged staged,Label preflightFailure){
        apply(b,prepare(b,staged,preflightFailure));
    }
    static Prepared prepare(R8WordBuilder b,Staged staged,Label preflightFailure){
        nonzero(b,staged.reservation(),preflightFailure);nonzero(b,staged.observation(),preflightFailure);
        List<Reg> editedAddresses=new ArrayList<>();
        for(RecordEdit edit:staged.records()){
            pointer(b,edit.address(),8,preflightFailure);
            checkedAdd(b,edit.address(),b.literal(R8NativeSidecars.stride(edit.record())),preflightFailure);
            for(var expectation:edit.expected().entrySet())equal(b,field(b,edit.address(),edit.record(),expectation.getKey()),expectation.getValue(),preflightFailure);
            for(String field:edit.replacement().keySet()){
                Reg address=checkedAdd(b,edit.address(),b.literal(R8NativeSidecars.fieldOffset(edit.record(),field)),preflightFailure);
                for(Reg prior:editedAddresses)constant(b,eq(b,address,prior),0,preflightFailure);
                editedAddresses.add(address);
            }
        }
        List<PreparedByte> copies=new ArrayList<>();
        for(ByteEdit edit:staged.bytes()){
            atMost(b,edit.count(),edit.destinationExtent(),preflightFailure);atMost(b,edit.count(),edit.sourceExtent(),preflightFailure);
            Reg dstEnd=checkedAdd(b,edit.destination(),edit.count(),preflightFailure),srcEnd=checkedAdd(b,edit.source(),edit.count(),preflightFailure);
            Reg overlap=and(b,not(b,eq(b,edit.count(),b.literal(0))),and(b,ult(b,edit.destination(),srcEnd),ult(b,edit.source(),dstEnd)));
            if(!edit.overlapAllowed())constant(b,overlap,0,preflightFailure);
            copies.add(new PreparedByte(edit,and(b,overlap,ult(b,edit.source(),edit.destination()))));
        }
        return new Prepared(staged,copies);
    }
    static void apply(R8WordBuilder b,Prepared prepared){
        if(prepared.used)throw invalid("Actual staged memory mutation already emitted");prepared.used=true;
        // All checks and actual reservation are complete; no failing guard is permitted in the write sequence.
        for(PreparedByte item:prepared.bytes){
            ByteEdit edit=item.edit();Label forward=b.label("staged-copy-forward"),done=b.label("staged-copy-observed");
            b.branchZero(item.reverse(),forward);copyCommitted(b,edit.destination(),edit.source(),edit.count(),true);b.jump(done);
            b.mark(forward);copyCommitted(b,edit.destination(),edit.source(),edit.count(),false);b.mark(done);
        }
        for(RecordEdit edit:prepared.staged.records())for(var replacement:edit.replacement().entrySet())
            setField(b,edit.address(),edit.record(),replacement.getKey(),replacement.getValue());
    }
    private static void copyCommitted(R8WordBuilder b,Reg dst,Reg src,Reg size,boolean backward){
        Reg i=b.fresh();if(backward)b.move(i,size);else b.literal(i,0);
        Label loop=b.label("staged-copy"),done=b.label("staged-copy-done");
        b.mark(loop);
        if(backward){b.branchZero(i,done);b.move(i,sub(b,i,b.literal(1)));}
        else b.branchZero(ult(b,i,size),done);
        b.storeByte(add(b,dst,i),0,loadByte(b,add(b,src,i),0));
        if(!backward)b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    /** Lookup exact declared bitmap backing before the staged typed-store commit; UNKNOWN bits are not inferred. */
    record BitmapPlan(Table initialized,Table known,Reg offset,Reg count){}
    static BitmapPlan bitmapPlan(R8WordBuilder b,Reg directory,Access access,Label fail){
        String map="InitMapRecord";
        Reg size=field(b,access.initMap(),map,"byte_size"),offset=access.offset(),count=access.size();
        atMost(b,count,checkedSubtract(b,size,offset,fail),fail);
        Reg bitBytes=add(b,binary(b,"LSHR",size,b.literal(3)),not(b,eq(b,and(b,size,b.literal(7)),b.literal(0))));
        Table initialized=slice(b,directory,field(b,access.initMap(),map,"initialized_bits"),"INIT_BITMAP",fail);
        equal(b,initialized.used(),bitBytes,fail);
        // The knownness map, where present, is an exact protected slice. For a known map no separate backing is needed.
        Reg knownId=field(b,access.initMap(),map,"known_bits");
        Label allKnown=b.label("bitmap-all-known"),ready=b.label("bitmap-known-ready");
        Reg base=b.fresh(),used=b.fresh(),extent=b.fresh(),capacity=b.fresh(),descriptor=b.fresh();
        b.branchZero(knownId,allKnown);
        Table known=slice(b,directory,knownId,"INIT_BITMAP",fail);equal(b,known.used(),bitBytes,fail);
        b.move(base,known.base());b.move(used,known.used());b.move(extent,known.extent());b.move(capacity,known.capacity());b.move(descriptor,known.descriptor());b.jump(ready);
        b.mark(allKnown);expectedField(b,access.initMap(),map,"evidence",R8NativeSidecars.enumCode("ENUM_INIT_EVIDENCE","KNOWN"),fail);
        for(Reg r:List.of(base,used,extent,capacity,descriptor))b.literal(r,0);
        b.mark(ready);return new BitmapPlan(initialized,new Table(descriptor,base,used,capacity,extent,"INIT_BITMAP",1),offset,count);
    }
    /** A staged store sets both initialized and knownness bytes after actual complete write. */
    static void markBytes(R8WordBuilder b,BitmapPlan plan,boolean initialized){
        Reg i=b.fresh();b.literal(i,0);
        Label loop=b.label("bitmap-commit"),skip=b.label("bitmap-known-absent"),done=b.label("bitmap-commit-done");
        b.mark(loop);b.branchZero(ult(b,i,plan.count()),done);
        Reg index=add(b,plan.offset(),i),byteOffset=binary(b,"LSHR",index,b.literal(3)),shift=and(b,index,b.literal(7));
        Reg mask=binary(b,"SHL",b.literal(1),shift),address=add(b,plan.initialized().base(),byteOffset),previous=loadByte(b,address,0);
        Reg value=initialized?binary(b,"OR",previous,mask):and(b,previous,binary(b,"XOR",mask,b.literal(0xff)));
        b.storeByte(address,0,value);
        b.branchZero(plan.known().base(),skip);Reg knownAddress=add(b,plan.known().base(),byteOffset);
        b.storeByte(knownAddress,0,binary(b,"OR",loadByte(b,knownAddress,0),mask));
        b.mark(skip);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    record RawCopy(Access source,Access destination,BitmapPlan sourceMap,BitmapPlan destinationMap,Reg reverse){}
    static RawCopy prepareRawCopy(R8WordBuilder b,Reg directory,AccessPlan source,AccessPlan destination,boolean overlapAllowed,Label overlapFailure,Label invalid){
        Access src=source.access(),dst=destination.access();equal(b,src.size(),dst.size(),invalid);
        Reg srcEnd=checkedAdd(b,src.address(),src.size(),invalid),dstEnd=checkedAdd(b,dst.address(),dst.size(),invalid);
        Reg overlaps=and(b,not(b,eq(b,src.size(),b.literal(0))),and(b,ult(b,src.address(),dstEnd),ult(b,dst.address(),srcEnd)));
        Reg sameAllocation=and(b,eq(b,source.reference().allocationId(),destination.reference().allocationId()),eq(b,source.reference().generation(),destination.reference().generation()));
        require(b,binary(b,"OR",not(b,overlaps),sameAllocation),invalid);
        if(!overlapAllowed)constant(b,overlaps,0,overlapFailure);
        BitmapPlan sourceMap=bitmapPlan(b,directory,src,invalid),destinationMap=bitmapPlan(b,directory,dst,invalid);
        // An unknown initialization bit cannot be converted to a normal result by a raw copy. Known uninitialized bytes remain uninitialized.
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("raw-copy-knownness"),done=b.label("raw-copy-knownness-ready");
        b.branchZero(sourceMap.known().base(),done);b.mark(scan);b.branchZero(ult(b,i,sourceMap.count()),done);
        nonzero(b,bitmapBit(b,sourceMap.known().base(),add(b,sourceMap.offset(),i)),invalid);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
        return new RawCopy(src,dst,sourceMap,destinationMap,and(b,overlaps,ult(b,src.address(),dst.address())));
    }
    private static Reg bitmapBit(R8WordBuilder b,Reg base,Reg index){
        Reg offset=binary(b,"LSHR",index,b.literal(3)),mask=binary(b,"SHL",b.literal(1),and(b,index,b.literal(7)));
        return not(b,eq(b,and(b,loadByte(b,add(b,base,offset),0),mask),b.literal(0)));
    }
    private static void bitmapSet(R8WordBuilder b,Reg base,Reg index,Reg initialized){
        Reg offset=binary(b,"LSHR",index,b.literal(3)),mask=binary(b,"SHL",b.literal(1),and(b,index,b.literal(7))),address=add(b,base,offset),old=loadByte(b,address,0);
        Reg clear=and(b,old,binary(b,"XOR",mask,b.literal(0xff))),bit=binary(b,"MULLO",mask,initialized);
        b.storeByte(address,0,binary(b,"OR",clear,bit));
    }
    /** Exact preflighted lane map addresses; only selected lane bytes become initialized. */
    static void initializeLane(R8WordBuilder b,Reg initializedBase,Reg knownBase,Reg offset,Reg count,Reg cell){
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("lane-init-commit"),known=b.label("lane-init-known"),done=b.label("lane-init-ready"),skipCell=b.label("lane-cell-unchanged");
        b.mark(loop);b.branchZero(ult(b,i,count),done);Reg index=add(b,offset,i);bitmapSet(b,initializedBase,index,b.literal(1));
        b.branchZero(knownBase,known);bitmapSet(b,knownBase,index,b.literal(1));b.mark(known);advanceIndex(b,i);b.jump(loop);b.mark(done);
        b.branchZero(cell,skipCell);markPlainCell(b,cell);b.mark(skipCell);
    }
    static void markPlainCell(R8WordBuilder b,Reg cell){
        setField(b,cell,"TypedCellRecord","value_state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID")));
        setField(b,cell,"TypedCellRecord","initialized",b.literal(R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED")));
    }
    record PlainStoreCells(Reg base,Reg count){}
    /** Refresh only exact declared plain descendants; raw aliases are invalidated and enclosing owner paths stay live. */
    static PlainStoreCells preparePlainStoreCells(R8WordBuilder b,Reg directory,AccessPlan access,R8NativeManagedLowering.Environment env,
                                                  R8TypedCore.Type valueType,R8NativeRaceLowering.Region scratch,Label unavailable,Label ownership,Label invalid){
        var recipe=R8NativeCellLowering.zeroPlan(env,valueType);if(recipe==null)throw invalid("Exact plain typed descendant recipe unavailable");
        var bound=R8NativeCellLowering.bind(b,env,directory,recipe,invalid);
        Reference ref=access.reference();String k="TypedCellRecord";Table cells=table(b,directory,k,invalid),types=table(b,directory,"TypeLayoutRecord",invalid);
        Table ids=slice(b,directory,field(b,ref.allocation(),"AllocationHeader","cell_table_ref"),"ID_WORD",invalid),basePath=referencePath(b,directory,ref,invalid);
        equal(b,checkedMultiply(b,scratch.capacity(),8,invalid),scratch.extent(),invalid);Label noScratch=b.label("plain-store-no-scratch");
        b.branchZero(scratch.capacity(),noScratch);pointer(b,scratch.base(),8,invalid);nonzero(b,scratch.chargeId(),invalid);checkedAdd(b,scratch.base(),scratch.extent(),invalid);b.mark(noScratch);
        Reg end=checkedAdd(b,ref.offset(),access.access().size(),invalid),i=b.fresh(),used=b.fresh();b.literal(i,0);b.literal(used,0);
        Label scan=b.label("plain-store-cell-preflight"),next=b.label("plain-store-cell-next"),done=b.label("plain-store-cells-ready");
        b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);Reg item=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,item,k,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,item,k,"generation"),ref.generation(),invalid);b.branchZero(not(b,eq(b,item,access.cell())),next);
        Reg lo=field(b,item,k,"lower"),hi=field(b,item,k,"upper"),state=field(b,item,k,"value_state"),typeIndex=field(b,item,k,"type_index");atMost(b,lo,hi,invalid);
        Table path=slice(b,directory,field(b,item,k,"path_slice"),"PATH_STEP",invalid);
        Reg ancestor=pathPrefix(b,path,basePath,invalid),descendant=pathPrefix(b,basePath,path,invalid);
        Reg overlap=and(b,and(b,ult(b,ref.offset(),hi),ult(b,lo,end)),and(b,not(b,eq(b,access.access().size(),b.literal(0))),ult(b,lo,hi)));
        Reg encloses=and(b,not(b,ult(b,lo,ref.offset())),not(b,ult(b,end,hi))),enclosed=and(b,not(b,ult(b,ref.offset(),lo)),not(b,ult(b,hi,end)));
        b.branchZero(binary(b,"OR",overlap,binary(b,"OR",and(b,ancestor,enclosed),and(b,descendant,encloses))),next);
        require(b,not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")))),invalid);
        Label notDescendant=b.label("plain-store-no-declared-descendant"),staged=b.label("plain-store-cell-staged");Reg action=b.fresh();b.literal(action,0);
        b.branchZero(descendant,notDescendant);
        Reg declared=declaredCell(b,bound,path,basePath.used(),ref.offset(),typeIndex,lo,hi,invalid);
        b.branchZero(declared,notDescendant);
        // Aggregate replacement retains historical cell identities. Revive only
        // the exact current typed cell chosen by the same ordinary selection
        // rule as the root, never every obsolete cell with a matching path.
        Label current=b.label("plain-store-current-descendant");
        Reg fresh=binary(b,"OR",eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNINITIALIZED"))));b.branchZero(not(b,fresh),current);
        Reference descendantRef=new Reference(ref.descriptor(),ref.allocation(),ref.payload(),ref.allocationId(),ref.generation(),lo,ref.lower(),ref.upper(),ref.rights(),ref.leaseId(),ref.life(),field(b,item,k,"path_slice"));
        Reg selected=typedCell(b,directory,descendantRef,typeIndex,checkedSubtract(b,hi,lo,invalid),false,true,ownership,invalid);b.branchZero(eq(b,item,selected),next);b.mark(current);b.literal(action,1);
        for(String field:List.of("active_member","tag_present","tag_type","tag_lo","tag_hi","owner_scope","descriptor_id"))constant(b,field(b,item,k,field),0,invalid);
        b.jump(staged);b.mark(notDescendant);
        // Proper containing typed paths remain valid when one declared plain component is replaced.
        b.branchZero(not(b,and(b,ancestor,and(b,enclosed,ult(b,path.used(),basePath.used())))),next);
        b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),next);
        Reg type=lookup(b,types,typeIndex,invalid);constant(b,and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(128)),0,ownership);constant(b,field(b,item,k,"owner_scope"),0,ownership);
        b.mark(staged);Reg words=checkedAdd(b,used,b.literal(2),invalid);atMost(b,words,scratch.capacity(),unavailable);
        Reg slot=add(b,scratch.base(),binary(b,"SHL",used,b.literal(3)));b.storeWord(slot,0,item);b.storeWord(slot,8,action);b.move(used,words);
        b.mark(next);advanceIndex(b,i);b.jump(scan);b.mark(done);return new PlainStoreCells(scratch.base(),binary(b,"LSHR",used,b.literal(1)));
    }
    private static Reg declaredCell(R8WordBuilder b,R8NativeCellLowering.Bound bound,Table path,Reg position,Reg offset,Reg actualType,Reg lower,Reg upper,Label invalid){
        Reg result=b.fresh();b.literal(result,0);Label children=b.label("plain-store-declared-child"),done=b.label("plain-store-declared-result");
        b.branchZero(eq(b,position,path.used()),children);
        b.move(result,and(b,eq(b,bound.type(),actualType),and(b,eq(b,offset,lower),eq(b,checkedAdd(b,offset,b.literal(bound.plan().size()),invalid),upper))));b.jump(done);
        b.mark(children);
        for(var child:bound.children()){
            Label next=b.label("plain-store-declared-next");Reg step=row(b,path,position,invalid);var expected=child.step();
            b.branchZero(eq(b,field(b,step,"PathStepRecord","step_kind"),expected.kind()),next);
            b.branchZero(eq(b,field(b,step,"PathStepRecord","value_hi"),expected.high()),next);b.branchZero(eq(b,field(b,step,"PathStepRecord","tag_type_index"),expected.tagType()),next);
            Reg index=b.literal(0);if(child.child().pathKind().equals("INDEX")){
                index=field(b,step,"PathStepRecord","value_lo");b.branchZero(ult(b,index,b.literal(child.child().repeat())),next);
            }else b.branchZero(eq(b,field(b,step,"PathStepRecord","value_lo"),expected.low()),next);
            Reg nestedOffset=checkedAdd(b,checkedAdd(b,offset,b.literal(child.child().offset()),invalid),checkedMultiply(b,index,child.child().stride(),invalid),invalid);
            Reg matched=declaredCell(b,child.target(),path,add(b,position,b.literal(1)),nestedOffset,actualType,lower,upper,invalid);
            b.branchZero(matched,next);b.literal(result,1);b.jump(done);b.mark(next);
        }
        b.mark(done);return result;
    }
    static void applyPlainStoreCells(R8WordBuilder b,PlainStoreCells plan){
        String k="TypedCellRecord";Reg i=b.fresh();b.literal(i,0);Label scan=b.label("plain-store-cell-publish"),invalidate=b.label("plain-store-cell-invalidate"),next=b.label("plain-store-cell-publish-next"),done=b.label("plain-store-cells-published");
        b.mark(scan);b.branchZero(ult(b,i,plan.count()),done);Reg slot=add(b,plan.base(),binary(b,"SHL",i,b.literal(4))),cell=loadWord(b,slot,0);
        b.branchZero(loadWord(b,slot,8),invalidate);markPlainCell(b,cell);b.jump(next);
        b.mark(invalidate);setField(b,cell,k,"value_state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","INVALIDATED")));setField(b,cell,k,"initialized",b.literal(R8NativeSidecars.enumCode("ENUM_INIT_STATE","UNINITIALIZED")));
        for(String name:List.of("active_member","tag_present","tag_type","tag_lo","tag_hi","owner_scope","descriptor_id"))setField(b,cell,k,name,b.literal(0));
        b.mark(next);advanceIndex(b,i);b.jump(scan);b.mark(done);
    }
    /** A plain TLS service uses this exact staged transaction so no fallible memory guard follows DP10 effect start. */
    record PlainTransaction(AccessPlan access,R8NativeManagedLowering.ValueShape value,Prepared mutation,BitmapPlan bitmap,PlainStoreCells storeCells,boolean write){}
    static PlainTransaction preparePlainTransaction(R8WordBuilder b,Reg directory,AccessPlan access,R8NativeManagedLowering.Environment env,
                                                    R8NativeManagedLowering.ValueShape value,Reg reservation,Reg observation,R8NativeRaceLowering.Region scratch,
                                                    boolean write,Label unavailable,Label ownership,Label invalid){
        if(!R8NativeOrdinaryDispatch.supportsPlain(env.graph(),value.type()))throw invalid("Actual plain value layout required");
        var layout=env.layouts().get(value.type().id());long size=layout.size().longValueExact();constant(b,access.access().size(),size,invalid);
        List<RecordEdit> edits=new ArrayList<>();List<ByteEdit> bytes=new ArrayList<>();BitmapPlan bitmap=null;PlainStoreCells cells=null;
        if(write){
            cells=preparePlainStoreCells(b,directory,access,env,value.type(),scratch,unavailable,ownership,invalid);
            if(size!=0){
                Reg staging=b.scratch(size,layout.alignment().longValueExact()).base(),i=b.fresh();b.literal(i,0);Label clear=b.label("plain-transaction-padding"),ready=b.label("plain-transaction-padding-ready");
                b.mark(clear);b.branchZero(ult(b,i,b.literal(size)),ready);b.storeByte(add(b,staging,i),0,b.literal(0));advanceIndex(b,i);b.jump(clear);b.mark(ready);
                for(var piece:value.pieces()){
                    if((piece.bitOffset()&7)!=0||(piece.bitWidth()&7)!=0)throw invalid("Exact plain transaction piece geometry required");
                    for(int at=0;at<piece.bitWidth()/8;at++){Reg word=at==0?piece.register():binary(b,"LSHR",piece.register(),b.literal(at*8L));b.storeByte(staging,piece.bitOffset()/8+at,word);}
                }
                bytes.add(new ByteEdit(access.access().address(),b.literal(size),staging,b.literal(size),b.literal(size),false));
            }
            edits.add(fieldEdit(b,access.cell(),"TypedCellRecord",Map.of("initialized",b.literal(R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED")),"value_state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID")))));
            bitmap=bitmapPlan(b,directory,access.access(),invalid);
        }
        Prepared mutation=prepare(b,new Staged(edits,bytes,reservation,observation),invalid);
        return new PlainTransaction(access,value,mutation,bitmap,cells,write);
    }
    static void commitPlainTransaction(R8WordBuilder b,PlainTransaction plan){
        if(!plan.write()){
            for(var piece:plan.value().pieces()){
                if((piece.bitOffset()&7)!=0||(piece.bitWidth()&7)!=0)throw invalid("Exact plain read piece geometry required");
                Reg word=b.fresh();b.literal(word,0);for(int at=0;at<piece.bitWidth()/8;at++){
                    Reg value=loadByte(b,plan.access().access().address(),piece.bitOffset()/8+at);if(at!=0)value=binary(b,"SHL",value,b.literal(8L*at));b.move(word,binary(b,"OR",word,value));
                }b.move(piece.register(),word);
            }
        }
        apply(b,plan.mutation());if(plan.write()){markBytes(b,plan.bitmap(),true);applyPlainStoreCells(b,plan.storeCells());}
    }
    /** Each old source byte and the corresponding old initialization bit are consumed before writing that destination index. */
    static void applyRawCopy(R8WordBuilder b,RawCopy copy){
        Label forward=b.label("raw-copy-forward"),done=b.label("raw-copy-done");b.branchZero(copy.reverse(),forward);
        rawCopyDirection(b,copy,true);b.jump(done);b.mark(forward);rawCopyDirection(b,copy,false);b.mark(done);
    }
    private static void rawCopyDirection(R8WordBuilder b,RawCopy copy,boolean backward){
        Reg i=b.fresh();if(backward)b.move(i,copy.source().size());else b.literal(i,0);
        Label loop=b.label("raw-copy-bytes-and-init"),skipKnown=b.label("raw-copy-known-all"),done=b.label("raw-copy-bytes-done");b.mark(loop);
        if(backward){b.branchZero(i,done);b.move(i,sub(b,i,b.literal(1)));}else b.branchZero(ult(b,i,copy.source().size()),done);
        Reg sourceIndex=add(b,copy.sourceMap().offset(),i),destinationIndex=add(b,copy.destinationMap().offset(),i);
        Reg bit=bitmapBit(b,copy.sourceMap().initialized().base(),sourceIndex),value=loadByte(b,add(b,copy.source().address(),i),0);
        b.storeByte(add(b,copy.destination().address(),i),0,value);bitmapSet(b,copy.destinationMap().initialized().base(),destinationIndex,bit);
        b.branchZero(copy.destinationMap().known().base(),skipKnown);bitmapSet(b,copy.destinationMap().known().base(),destinationIndex,b.literal(1));b.mark(skipKnown);
        if(!backward)b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    static void applyRawFill(R8WordBuilder b,Access destination,BitmapPlan bitmap,Reg pattern){
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("raw-fill"),done=b.label("raw-fill-done");b.mark(loop);
        b.branchZero(ult(b,i,destination.size()),done);b.storeByte(add(b,destination.address(),i),0,pattern);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
        markBytes(b,bitmap,true);
    }
    static void applyRawStore(R8WordBuilder b,Access destination,BitmapPlan bitmap,Reg source){
        copyCommitted(b,destination.address(),source,destination.size(),false);markBytes(b,bitmap,true);
    }
    /** Every newly inserted row is a complete typed protected record. Keys are the frozen per-table tuple. */
    record NewRecord(String kind,Map<String,Reg> fields){
        NewRecord{
            Objects.requireNonNull(kind);fields=Map.copyOf(fields);
            if(!fields.keySet().equals(R8NativeSidecars.geometry(kind).fields().stream().map(R8NativeSidecars.Field::name).collect(java.util.stream.Collectors.toSet())))
                throw invalid("Incomplete native staged metadata record "+kind);
        }
    }
    private record Insertion(NewRecord record,Reg index,Reg destination,Reg moveDestination,Reg moveBytes){}
    static final class PreparedInsertion {
        private final Table table;private final List<Insertion> insertions;private final Reg finalUsed;private boolean used;
        private PreparedInsertion(Table table,List<Insertion> insertions,Reg finalUsed){this.table=table;this.insertions=List.copyOf(insertions);this.finalUsed=finalUsed;}
        Reg singleAddress(){if(insertions.size()!=1)throw invalid("Actual single prepared metadata insertion required");return insertions.get(0).destination();}
    }
    private static Reg less(R8WordBuilder b,List<Reg> a,List<Reg> c){
        Reg less=b.literal(0),same=b.literal(1);
        for(int i=0;i<a.size();i++){less=binary(b,"OR",less,and(b,same,ult(b,a.get(i),c.get(i))));same=and(b,same,eq(b,a.get(i),c.get(i)));}
        return less;
    }
    private static Reg same(R8WordBuilder b,List<Reg> a,List<Reg> c){
        Reg equal=b.literal(1);for(int i=0;i<a.size();i++)equal=and(b,equal,eq(b,a.get(i),c.get(i)));return equal;
    }
    /** Capacity is the actual preallocated, charged table capacity; no metadata growth is inferred. */
    static PreparedInsertion prepareInsertion(R8WordBuilder b,Table table,List<String> keyFields,List<NewRecord> sorted,Label fail){
        if(sorted.isEmpty()||keyFields.isEmpty())throw invalid("Exact nonempty native table insertion required");
        Reg finalUsed=checkedAdd(b,table.used(),b.literal(sorted.size()),fail);atMost(b,finalUsed,table.capacity(),fail);
        List<List<Reg>> keys=new ArrayList<>();
        for(NewRecord value:sorted){
            if(!value.kind().equals(table.kind()))throw invalid("Native insertion record/table differs");
            List<Reg> key=keyFields.stream().map(value.fields()::get).toList();
            if(key.stream().anyMatch(Objects::isNull))throw invalid("Unknown protected insertion key");
            if(!keys.isEmpty())require(b,less(b,keys.get(keys.size()-1),key),fail);keys.add(key);
        }
        List<Insertion> result=new ArrayList<>();
        // Largest first; subsequent, smaller keys keep their original insertion indices.
        for(int k=sorted.size()-1;k>=0;k--){
            List<Reg> key=keys.get(k);Reg index=b.fresh();b.literal(index,0);
            Label scan=b.label("metadata-insert-scan"),advance=b.label("metadata-insert-next"),found=b.label("metadata-insert-found");
            b.mark(scan);b.branchZero(ult(b,index,table.used()),found);
            Reg existing=row(b,table,index,fail);List<Reg> existingKey=keyFields.stream().map(field->field(b,existing,table.kind(),field)).toList();
            constant(b,same(b,existingKey,key),0,fail);b.branchZero(less(b,existingKey,key),found);
            b.jump(advance);b.mark(advance);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(found);
            Reg used=add(b,table.used(),b.literal(sorted.size()-1-k));
            Reg bytes=checkedMultiply(b,checkedSubtract(b,used,index,fail),table.stride(),fail);
            Reg offset=checkedMultiply(b,index,table.stride(),fail),destination=checkedAdd(b,table.base(),offset,fail);
            Reg move=checkedAdd(b,destination,b.literal(table.stride()),fail);
            atMost(b,bytes,checkedSubtract(b,table.extent(),checkedAdd(b,offset,b.literal(table.stride()),fail),fail),fail);
            result.add(new Insertion(sorted.get(k),index,destination,move,bytes));
        }
        return new PreparedInsertion(table,result,finalUsed);
    }
    static void applyInsertion(R8WordBuilder b,PreparedInsertion prepared){
        if(prepared.used)throw invalid("Actual metadata insertion already emitted");prepared.used=true;
        for(Insertion item:prepared.insertions){
            copyCommitted(b,item.moveDestination(),item.destination(),item.moveBytes(),true);
            for(R8NativeSidecars.Field field:R8NativeSidecars.geometry(item.record().kind()).fields())
                setField(b,item.destination(),item.record().kind(),field.name(),item.record().fields().get(field.name()));
        }
        setField(b,prepared.table.descriptor(),"TableDescriptor","used_count",prepared.finalUsed);
    }
}
