package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Component;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Function;
import aic.R8SymbolCodec.RecordValue;
import aic.R8TypedCore.ParamSpec;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Exact typed, active shared-reference paths for private frame and gated actor boundaries. */
final class R8NativeSharedBoundary {
    private R8NativeSharedBoundary(){}
    record ReturnSpec(Function function,RecordValue policy,String sourceKind,String sourceId,RecordValue lifetimePolicy,RecordValue syncPolicy){}
    record Leaf(int argumentOrdinal,int pieceOrdinal,List<R8LegalIR.PathStep> path,Type type,ValueShape source,Reg active,ReturnSpec returned,boolean controlMove,boolean viewMove){
        Leaf(int argumentOrdinal,int pieceOrdinal,List<R8LegalIR.PathStep> path,Type type,ValueShape source,Reg active){this(argumentOrdinal,pieceOrdinal,path,type,source,active,null,false,false);}
        Leaf(int argumentOrdinal,int pieceOrdinal,List<R8LegalIR.PathStep> path,Type type,ValueShape source,Reg active,ReturnSpec returned,boolean controlMove){this(argumentOrdinal,pieceOrdinal,path,type,source,active,returned,controlMove,false);}
        Leaf{path=List.copyOf(path);if(argumentOrdinal<0||pieceOrdinal<0||source.type()!=type||source.pieces().size()!=1)throw invalid("Exact shared carrier path required");
            if(controlMove&&(!control(type)||!type.linear()||!type.movable()||returned!=null)||viewMove&&(!movableView(type)||returned!=null)||controlMove&&viewMove)throw invalid("Exact unique shared control or dependent view MOVE required");}
    }
    record Plan(int ordinal,ParamSpec parameter,Slot original,Slot snapshot,List<Leaf> leaves,ReturnSpec returned,boolean movedReturn){
        Plan(int ordinal,ParamSpec parameter,Slot original,Slot snapshot,List<Leaf> leaves){this(ordinal,parameter,original,snapshot,leaves,null,false);}
        Plan(int ordinal,ParamSpec parameter,Slot original,Slot snapshot,List<Leaf> leaves,ReturnSpec returned){this(ordinal,parameter,original,snapshot,leaves,returned,false);}
        Plan{leaves=List.copyOf(leaves);if((parameter==null?0:1)+(returned==null?0:1)+(movedReturn?1:0)!=1)throw invalid("Exactly one actual parameter or declared return boundary required");}
    }
    /** One mechanical replacement for each active leaf. Inactive alternatives carry no descriptor or observation. */
    record Replacement(Leaf leaf,Reg descriptor,Reg observation){}
    private static boolean qualified(Type type){return type.kind()==TypeKind.REFERENCE&&Set.of("ATOMIC","MUTEX_PROTECTED").contains(type.field("access_mode"));}
    private static boolean control(Type type){return type.kind()==TypeKind.REFERENCE&&type.field("ownership").equals("SHARED_SYNC");}
    private static boolean movableView(Type type){return qualified(type)&&type.field("ownership").equals("NONOWNING")&&type.field("rights").equals("RW")&&type.linear()&&type.movable();}
    static boolean needsTransport(Slot source){return source.pieces().stream().anyMatch(piece->qualified(piece.type())||control(piece.type()));}
    static boolean containsControl(Slot source){return source.pieces().stream().anyMatch(piece->control(piece.type()));}
    private static int member(Type type,String id){
        for(int i=0;i<type.components().size();i++)if(type.components().get(i).id().equals(id))return i;
        throw invalid("Exact aggregate selector member is absent");
    }
    private static List<Reg> selectors(Slot slot,List<R8LegalIR.PathStep> prefix,String kind){
        List<Reg> selected=new ArrayList<>();
        for(int i=0;i<slot.pieces().size();i++){
            var path=slot.pieces().get(i).path();
            if(path.size()==prefix.size()+1&&path.subList(0,prefix.size()).equals(prefix)&&path.get(prefix.size()).kind().equals(kind))selected.add(slot.registers().get(i));
        }
        return List.copyOf(selected);
    }
    private static Reg variantMatches(R8WordBuilder b,Graph graph,Slot snapshot,List<R8LegalIR.PathStep> prefix,Type type,Component member){
        int width=graph.type(type.field("tag_type")).width();List<Reg> tags=selectors(snapshot,prefix,"VARIANT_TAG");
        if(tags.size()!=(width+63)/64||member.tag()==null)throw invalid("Exact aggregate variant discriminator required");
        BigInteger bits=member.tag().and(BigInteger.ONE.shiftLeft(width).subtract(BigInteger.ONE));Reg match=b.literal(1);
        for(int i=0;i<tags.size();i++)match=and(b,match,eq(b,tags.get(i),b.literal(bits.shiftRight(i*64).and(R8NativeNumerics.MASK64))));
        return match;
    }
    /** snapshotActive already validated active outer selectors before reading nested selectors. Inactive snapshot registers are known zero. */
    static Reg activePath(R8WordBuilder b,Graph graph,Slot snapshot,List<R8LegalIR.PathStep> path,Type expected){
        Type current=snapshot.type();List<R8LegalIR.PathStep> prefix=new ArrayList<>();Reg active=b.literal(1);
        for(var step:path){
            switch(step.kind()){
                case "UNION_MEMBER"->{
                    if(current.kind()!=TypeKind.UNION)throw invalid("Union path does not name its exact owner");int index=member(current,step.id());
                    List<Reg> selector=selectors(snapshot,prefix,"UNION_ACTIVE_IDENTITY");if(selector.size()!=1)throw invalid("Exact union active identity unavailable");
                    active=and(b,active,eq(b,selector.get(0),b.literal(index+1)));current=graph.type(current.components().get(index).typeId());
                }
                case "VARIANT_PAYLOAD"->{
                    if(current.kind()!=TypeKind.VARIANT)throw invalid("Variant path does not name its exact owner");Component alternative=current.components().get(member(current,step.id()));
                    active=and(b,active,variantMatches(b,graph,snapshot,prefix,current,alternative));current=graph.type(alternative.typeId());
                }
                case "ARRAY","VECTOR"->{
                    if(!current.kind().name().equals(step.kind())||!current.elementTypeId().equals(step.id()))throw invalid("Exact repeated shared component path differs");current=graph.type(current.elementTypeId());
                }
                case "RECORD_FIELD","TUPLE_POSITION"->{
                    if(step.kind().equals("RECORD_FIELD")&&current.kind()!=TypeKind.RECORD||step.kind().equals("TUPLE_POSITION")&&current.kind()!=TypeKind.TUPLE)throw invalid("Exact shared aggregate field owner differs");
                    current=graph.type(current.components().get(member(current,step.id())).typeId());
                }
                default->throw invalid("Shared carrier path may identify active payload leaves only");
            }
            prefix.add(step);
        }
        if(current==null||!current.id().equals(expected.id()))throw invalid("Path does not name its exact leaf TypeId");
        return active;
    }
    static Plan plan(R8WordBuilder b,Environment env,int ordinal,ParamSpec parameter,Slot source,Label invalid){
        Objects.requireNonNull(parameter);if(ordinal<0||!source.type().id().equals(parameter.type().id()))throw invalid("Exact private parameter TypeId differs");
        boolean shared=needsTransport(source);if(shared&&!Set.of("BORROW","SHARE_SYNC","MOVE","COPY").contains(parameter.passMode()))throw invalid("Shared argument requires its explicit scoped parameter policy");
        Slot snapshot=new Slot(source.id(),source.type(),source.pieces(),R8NativeValueLowering.snapshotActive(b,env.graph(),source,invalid));
        List<Leaf> leaves=new ArrayList<>();
        for(int i=0;i<source.pieces().size();i++){
            var piece=source.pieces().get(i);Type type=piece.type();
            if(!control(type)&&!qualified(type))continue;
            Reg active=activePath(b,env.graph(),snapshot,piece.path(),type);
            if(R8TypedCore.bool(type.definition(),"nullable"))active=and(b,active,not(b,eq(b,snapshot.registers().get(i),b.literal(0))));
            // A new shared user scope requires the expressly admitted synchronization/borrow policy.
            if(parameter.passMode().equals("COPY")){constant(b,active,0,invalid);continue;}
            if(control(type)){
                if(!parameter.passMode().equals("MOVE")){constant(b,active,0,invalid);continue;}
                if(!type.linear()||!type.movable()||piece.bitWidth()!=64)throw invalid("Shared lease control MOVE must consume the exact unique control carrier");
                ValueShape value=new ValueShape(type,List.of(new Piece(snapshot.registers().get(i),0,64,List.of())));
                leaves.add(new Leaf(ordinal,i,piece.path(),type,value,active,null,true));continue;
            }
            if(parameter.passMode().equals("MOVE")){
                if(!movableView(type)){constant(b,active,0,invalid);continue;}
                if(piece.bitWidth()!=64)throw invalid("Exact linear shared view word required");
                ValueShape value=new ValueShape(type,List.of(new Piece(snapshot.registers().get(i),0,64,List.of())));leaves.add(new Leaf(ordinal,i,piece.path(),type,value,active,null,false,true));continue;
            }
            if(!type.field("ownership").equals("NONOWNING")||piece.bitWidth()!=64)throw invalid("Shared argument must carry an exact nonowner descriptor word");
            if(parameter.passMode().equals("BORROW")&&R8TypedCore.text(parameter.borrowPolicy(),"kind").equals("READ")&&!type.field("rights").equals("RO"))
                throw invalid("Read loan cannot widen the recipient's shared reference rights");
            ValueShape value=new ValueShape(type,List.of(new Piece(snapshot.registers().get(i),0,64,List.of())));
            leaves.add(new Leaf(ordinal,i,piece.path(),type,value,active));
        }
        return new Plan(ordinal,parameter,source,snapshot,leaves);
    }
    /** A returned synchronization reference is bound to the actual declared result policy, never a synthetic parameter. */
    static Plan planReturn(R8WordBuilder b,Environment env,Function function,Slot source,Label invalid){
        if(function==null||env.graph().functions().get(function.id())!=function||function.signature().resultType()!=source.type()||!qualified(source.type())||!source.type().field("ownership").equals("NONOWNING"))
            throw invalid("Exact accepted nonowning synchronization-reference result required");
        RecordValue attributes=R8TypedCore.record(function.syntax().field("attributes")),policy=R8TypedCore.record(attributes.field("result_policy"));
        if(!R8TypedCore.text(policy,"kind").equals("RETURN_SYNC_REFERENCE"))throw invalid("Declared RETURN_SYNC_REFERENCE result policy required");
        String sourceKind=R8TypedCore.text(policy,"source_kind"),sourceId=R8TypedCore.text(policy,"source_id");
        switch(sourceKind){
            case "PARAMETER"->{if(function.signature().parameters().stream().noneMatch(parameter->parameter.id().equals(sourceId)))throw invalid("Declared returned source parameter absent");}
            case "GLOBAL"->{if(!env.graph().globals().containsKey(sourceId))throw invalid("Declared returned source global absent");}
            case "REGISTERED_REGION"->{}
            default->throw invalid("Unknown declared synchronization-return source");
        }
        ReturnSpec returned=new ReturnSpec(function,policy,sourceKind,sourceId,R8TypedCore.record(policy.field("lifetime_policy_ref")),R8TypedCore.record(policy.field("sync_policy_ref")));
        if(source.pieces().size()!=1||source.pieces().get(0).bitWidth()!=64||!source.pieces().get(0).path().isEmpty())throw invalid("Exact reference return must be one protected carrier");
        Slot snapshot=new Slot(source.id(),source.type(),source.pieces(),R8NativeValueLowering.snapshotActive(b,env.graph(),source,invalid));
        Reg active=R8TypedCore.bool(source.type().definition(),"nullable")?not(b,eq(b,snapshot.registers().get(0),b.literal(0))):b.literal(1);
        Leaf leaf=new Leaf(0,0,List.of(),source.type(),snapshot.managed(),active,returned,false);
        return new Plan(0,null,source,snapshot,List.of(leaf),returned);
    }
    /** A normal MOVE result or an explicitly escaping typed exception can rebind only the actual unique control holder. */
    static Plan planMoveReturn(R8WordBuilder b,Environment env,Function function,Slot source,boolean typedException,Label invalid){
        if(env.graph().functions().get(function.id())!=function||source==null)throw invalid("Actual declared shared control return required");
        if(!typedException){RecordValue policy=R8TypedCore.record(R8TypedCore.record(function.syntax().field("attributes")).field("result_policy"));if(!R8TypedCore.text(policy,"kind").equals("MOVE")||function.signature().resultType()!=source.type())throw invalid("Exact MOVE result policy required for a returned shared control");}
        Slot snapshot=new Slot(source.id(),source.type(),source.pieces(),R8NativeValueLowering.snapshotActive(b,env.graph(),source,invalid));List<Leaf> leaves=new ArrayList<>();
        for(int i=0;i<source.pieces().size();i++){
            var piece=source.pieces().get(i);Type type=piece.type();if(!control(type)&&!qualified(type))continue;
            Reg active=activePath(b,env.graph(),snapshot,piece.path(),type);Reg descriptor=snapshot.registers().get(i);
            if(R8TypedCore.bool(type.definition(),"nullable"))active=and(b,active,not(b,eq(b,descriptor,b.literal(0))));
            if(!control(type)&&!movableView(type)){constant(b,active,0,invalid);continue;}
            if(!type.linear()||!type.movable()||piece.bitWidth()!=64)throw invalid("Exact movable unique shared control or view word required");
            ValueShape value=new ValueShape(type,List.of(new Piece(descriptor,0,64,List.of())));leaves.add(new Leaf(0,i,piece.path(),type,value,active,null,control(type),movableView(type)));
        }
        return new Plan(0,null,source,snapshot,leaves,null,true);
    }
    /** An ordinary copied result or borrowed ordinary result must not manufacture a new shared user in the receiving scope. */
    static void rejectUndeclaredReturn(R8WordBuilder b,Environment env,Slot source,Label invalid){
        if(!needsTransport(source))return;Slot snapshot=new Slot(source.id(),source.type(),source.pieces(),R8NativeValueLowering.snapshotActive(b,env.graph(),source,invalid));
        for(int i=0;i<source.pieces().size();i++){
            var piece=source.pieces().get(i);Type type=piece.type();if(!qualified(type)&&!control(type))continue;
            Reg active=activePath(b,env.graph(),snapshot,piece.path(),type);if(R8TypedCore.bool(type.definition(),"nullable"))active=and(b,active,not(b,eq(b,snapshot.registers().get(i),b.literal(0))));constant(b,active,0,invalid);
        }
    }
    /** An active MOVE consumes its original SSA carrier, so no other active path may use that descriptor. */
    private static void uniqueSharedMoves(R8WordBuilder b,List<Plan> arguments,Label denied,Label invalid){
        int bound=arguments.stream().flatMap(plan->plan.leaves().stream()).filter(leaf->leaf.controlMove()||leaf.viewMove()).mapToInt(leaf->1).sum();if(bound==0)return;
        Reg scratch=b.scratch(Math.multiplyExact(8L,bound),8).base(),used=b.literal(0);
        for(Plan argument:arguments)for(Leaf leaf:argument.leaves())if(leaf.controlMove()||leaf.viewMove()){
            Label inactive=b.label("control-move-inactive"),scan=b.label("control-move-unique"),insert=b.label("control-move-record");
            b.branchZero(leaf.active(),inactive);Reg descriptor=leaf.source().single(),index=b.literal(0);nonzero(b,descriptor,denied);
            b.mark(scan);b.branchZero(ult(b,index,used),insert);Reg prior=loadWord(b,checkedAdd(b,scratch,checkedMultiply(b,index,8,invalid),invalid),0);
            require(b,not(b,eq(b,prior,descriptor)),denied);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(insert);
            require(b,ult(b,used,b.literal(bound)),invalid);b.storeWord(checkedAdd(b,scratch,checkedMultiply(b,used,8,invalid),invalid),0,descriptor);b.move(used,add(b,used,b.literal(1)));b.mark(inactive);
        }
        for(Plan argument:arguments)for(Leaf leaf:argument.leaves())if(!leaf.controlMove()&&!leaf.viewMove()){
            Label inactive=b.label("shared-copy-source-inactive"),scan=b.label("shared-copy-check-moved-source");b.branchZero(leaf.active(),inactive);Reg descriptor=leaf.source().single(),index=b.literal(0);
            b.mark(scan);b.branchZero(ult(b,index,used),inactive);Reg prior=loadWord(b,checkedAdd(b,scratch,checkedMultiply(b,index,8,invalid),invalid),0);require(b,not(b,eq(b,prior,descriptor)),denied);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(inactive);
        }
    }
    record FrameBatch(List<Plan> arguments,List<R8NativeSharedTransport.PendingFrame> pending){FrameBatch{arguments=List.copyOf(arguments);pending=List.copyOf(pending);}}
    record FrameResults(List<List<Replacement>> replacements){FrameResults{replacements=replacements.stream().map(List::copyOf).toList();}}
    static List<R8NativeScopedForestShares.ActiveRange> ranges(FrameBatch batch){
        if(batch==null)return List.of();return batch.pending().stream().map(item->new R8NativeScopedForestShares.ActiveRange(item.leaf().active(),item.identities())).toList();
    }
    static Reg activeDescriptorCount(R8WordBuilder b,FrameBatch batch){
        Reg count=b.literal(0);if(batch!=null)for(var pending:batch.pending())b.move(count,add(b,count,pending.leaf().active()));return count;
    }
    /** A stored copy and fixed copy may coexist; an exact shared descriptor used by any MOVE must be unique. */
    static void distinctStoredSharedSource(R8WordBuilder b,FrameBatch batch,Reg storedSource,Reg storedMoving,Label denied){
        if(batch==null)return;for(var item:batch.pending()){
            var leaf=item.leaf();Reg moving=leaf.controlMove()||leaf.viewMove()?b.literal(1):storedMoving;
            constant(b,and(b,leaf.active(),and(b,moving,eq(b,leaf.source().single(),storedSource))),0,denied);
        }
    }
    /** Reserve top shared frame paths without acquiring the common transaction's physical gates. */
    static FrameBatch reserveFrame(R8WordBuilder b,Environment env,R8NativeSharedTransport.FrameAdmission frame,List<Plan> arguments,
                                   R8NativeSharedTransport.FrameAuthority authority,Label unavailable,Label denied,Label unknown){
        uniqueSharedMoves(b,arguments,denied,unknown);List<R8NativeSharedTransport.PendingFrame> pending=new ArrayList<>();
        for(Plan argument:arguments)for(Leaf leaf:argument.leaves()){
            Label inactive=b.label("frame-share-reservation-inactive");b.branchZero(leaf.active(),inactive);pending.add(R8NativeSharedTransport.reserveFrame(b,env,frame,leaf,authority,unavailable,unknown));b.mark(inactive);
        }
        return new FrameBatch(arguments,pending);
    }
    static void stageFrameLocked(R8WordBuilder b,Environment env,R8NativeSharedTransport.FrameAdmission frame,FrameBatch batch,Runtime common,Reg directory,Reg atomicGate,R8NativeActorMetadataPrefix.State prefix,Label unavailable,Label denied,Label unknown){
        if(batch==null)return;for(var item:batch.pending()){
            Label inactive=b.label("common-frame-share-stage-inactive");b.branchZero(item.leaf().active(),inactive);R8NativeSharedTransport.stageFrameLocked(b,env,frame,item,common,directory,atomicGate,prefix,unavailable,denied,unknown);b.mark(inactive);
        }
    }
    static void reobserveFrameLocked(R8WordBuilder b,Environment env,R8NativeSharedTransport.FrameAdmission frame,FrameBatch batch,R8NativeSharedTransport.FrameAuthority authority,Runtime common,Reg directory,Reg atomicGate,R8NativeActorMetadataPrefix.State prefix,Reg startEvidence,Label unknown){
        if(batch==null)return;for(var item:batch.pending()){
            Label inactive=b.label("common-frame-share-reobserve-inactive");b.branchZero(item.leaf().active(),inactive);R8NativeSharedTransport.reobserveFrameLocked(b,env,frame,item,authority,common,directory,atomicGate,prefix,startEvidence,unknown);b.mark(inactive);
        }
    }
    static FrameResults commitFrameLocked(R8WordBuilder b,Environment env,R8NativeSharedTransport.FrameAdmission frame,FrameBatch batch,R8NativeSharedTransport.FrameAuthority authority,Runtime common,Reg directory,Reg atomicGate,Reg startEvidence,Label unknown){
        if(batch==null)return new FrameResults(List.of());List<List<Replacement>> arguments=new ArrayList<>();int prior=0;
        for(Plan argument:batch.arguments()){
            List<Replacement> replacements=new ArrayList<>();for(Leaf leaf:argument.leaves()){
                var pending=batch.pending().get(prior++);if(pending.leaf()!=leaf)throw invalid("Exact shared common frame receipt path differs");
                Reg descriptor=b.literal(0),observation=b.literal(0);Label inactive=b.label("common-frame-share-publication-inactive");b.branchZero(leaf.active(),inactive);
                var actual=R8NativeSharedTransport.commitFrameLocked(b,env,frame,pending,authority,common,directory,atomicGate,startEvidence,unknown);
                b.move(descriptor,actual.actual().descriptorId());b.move(observation,actual.observation());b.mark(inactive);replacements.add(new Replacement(leaf,descriptor,observation));
            }arguments.add(List.copyOf(replacements));
        }
        if(prior!=batch.pending().size())throw invalid("Unused common frame share reservation");return new FrameResults(arguments);
    }
    /** The actual current frame ticket owns settlement of every retained reservation if the batch cannot complete. */
    static FrameBatch stageFrame(R8WordBuilder b,Environment env,R8NativeSharedTransport.FrameAdmission frame,List<Plan> arguments,
                                 R8NativeSharedTransport.FrameAuthority authority,Label unavailable,Label denied,Label unknown){
        uniqueSharedMoves(b,arguments,denied,unknown);List<R8NativeSharedTransport.PendingFrame> pending=new ArrayList<>();
        for(Plan argument:arguments)for(Leaf leaf:argument.leaves()){
            Label inactive=b.label("frame-share-inactive-preflight");b.branchZero(leaf.active(),inactive);
            pending.add(R8NativeSharedTransport.stageFrame(b,env,frame,leaf,authority,unavailable,denied,unknown));b.mark(inactive);
        }
        return new FrameBatch(arguments,pending);
    }
    /** Materialize only the retained active leaves after all stage preconditions/reservations exist. */
    static FrameResults commitFrame(R8WordBuilder b,Environment env,R8NativeSharedTransport.FrameAdmission frame,FrameBatch batch,
                                    R8NativeSharedTransport.FrameAuthority authority,Label unavailable,Label denied,Label unknown){
        List<List<Replacement>> arguments=new ArrayList<>();int prior=0;Reg published=b.literal(0);
        Label capacity=b.label("frame-share-capacity-unavailable"),refused=b.label("frame-share-batch-refused"),finished=b.label("frame-share-batch-complete");
        for(Plan argument:batch.arguments()){
            List<Replacement> replacements=new ArrayList<>();
            for(Leaf leaf:argument.leaves()){
                var pending=batch.pending().get(prior++);if(pending.leaf()!=leaf)throw invalid("Actual frame share preflight order differs");
                Reg descriptor=b.literal(0),observation=b.literal(0);Label inactive=b.label("frame-share-inactive-commit");b.branchZero(leaf.active(),inactive);
                var actual=R8NativeSharedTransport.commitFrame(b,env,frame,pending,authority,capacity,refused,unknown);
                b.move(descriptor,actual.actual().descriptorId());b.move(observation,actual.observation());b.literal(published,1);b.mark(inactive);
                replacements.add(new Replacement(leaf,descriptor,observation));
            }
            arguments.add(List.copyOf(replacements));
        }
        if(prior!=batch.pending().size())throw invalid("Unused private share preflight record");
        b.jump(finished);
        // An already published view must be held/settled through the protected frame closure. Do not claim prestart refusal or replay it.
        b.mark(capacity);b.branchZero(published,unavailable);b.jump(unknown);
        b.mark(refused);b.branchZero(published,denied);b.jump(unknown);b.mark(finished);
        return new FrameResults(arguments);
    }
    record SpawnBatch(List<Plan> arguments,List<R8NativeSharedTransport.PendingStart> pending){SpawnBatch{arguments=List.copyOf(arguments);pending=List.copyOf(pending);}}
    static SpawnBatch stageSpawn(R8WordBuilder b,Environment env,R8NativeActorServices.Runtime authority,R8NativeActorServices.Spawn spawn,
                                 List<Plan> arguments,Label denied,Label unknown){
        uniqueSharedMoves(b,arguments,denied,unknown);List<R8NativeSharedTransport.PendingStart> pending=new ArrayList<>();
        for(Plan argument:arguments)for(Leaf leaf:argument.leaves()){
            Label inactive=b.label("actor-share-inactive-preflight");b.branchZero(leaf.active(),inactive);
            var selected=new R8NativeSharedTransport.SpawnArgument(argument.ordinal(),argument.original(),argument.parameter(),leaf);
            var reservation=Objects.requireNonNull(authority.reserveSharedArgument(b,spawn,selected,denied,unknown));
            pending.add(R8NativeSharedTransport.stageSpawn(b,env,spawn,selected,reservation,denied,unknown));b.mark(inactive);
        }
        return new SpawnBatch(arguments,pending);
    }
    /** No child entry/handle exposure occurs before every active path has its new recipient descriptor. */
    static List<R8NativeSharedTransport.PublishedStart> commitSpawnLocked(R8WordBuilder b,Environment env,R8NativeActorServices.Spawn spawn,
                                                                  R8NativeActorServices.StartProof start,SpawnBatch batch,Reg directory,Label unknown){
        List<R8NativeSharedTransport.PublishedStart> shared=new ArrayList<>();int prior=0;
        for(Plan argument:batch.arguments())for(Leaf leaf:argument.leaves()){
            var pending=batch.pending().get(prior++);if(pending.argument().leaf()!=leaf)throw invalid("Exact actor share preflight order differs");
            List<Reg> fields=new ArrayList<>();for(int i=0;i<7;i++)fields.add(b.literal(0));
            Label inactive=b.label("actor-share-inactive-commit");b.branchZero(leaf.active(),inactive);
            var actual=R8NativeSharedTransport.completeSpawnLocked(b,env,spawn,pending,start,directory,unknown).actual();
            List<Reg> values=List.of(actual.descriptorId(),actual.leaseId(),actual.sharedScopeId(),actual.allocationId(),actual.generation(),actual.atomicLocationId(),actual.initializationEvent());
            for(int i=0;i<fields.size();i++)b.move(fields.get(i),values.get(i));b.mark(inactive);
            if(actual.controlMove()!=leaf.controlMove()||actual.viewMove()!=leaf.viewMove())throw invalid("Actual gated shared transition differs from explicit MOVE policy");
            var observed=new R8NativeArenaAllocator.SharedViewTransition(fields.get(0),fields.get(1),fields.get(2),fields.get(3),fields.get(4),fields.get(5),fields.get(6),leaf.controlMove(),leaf.viewMove());
            shared.add(new R8NativeSharedTransport.PublishedStart(pending,observed));
        }
        if(prior!=batch.pending().size())throw invalid("Unused actor share preflight record");return List.copyOf(shared);
    }
    private static int destinationIndex(Slot prepared,Leaf expected){
        List<Integer> matches=new ArrayList<>();
        for(int j=0;j<prepared.pieces().size();j++){
            var piece=prepared.pieces().get(j);if(piece.path().equals(expected.path())&&piece.type().id().equals(expected.type().id())&&piece.bitWidth()==64)matches.add(j);
        }
        if(matches.size()!=1)throw invalid("Exact recipient aggregate shared carrier occurrence absent or ambiguous");return matches.get(0);
    }
    private static void verifyUntransported(R8WordBuilder b,Graph graph,Plan plan,Slot receiving,Label unknown){
        for(int i=0;i<plan.snapshot().pieces().size();i++){
            var source=plan.snapshot().pieces().get(i);if(!qualified(source.type())&&!control(source.type()))continue;int ordinal=i;
            if(plan.leaves().stream().anyMatch(leaf->leaf.pieceOrdinal()==ordinal))continue;
            int target=-1;for(int j=0;j<receiving.pieces().size();j++){var piece=receiving.pieces().get(j);if(piece.type().id().equals(source.type().id())&&piece.path().equals(source.path())&&piece.bitWidth()==source.bitWidth()){if(target>=0)throw invalid("Ambiguous untransported shared path");target=j;}}
            if(target<0)throw invalid("Missing untransported shared path");equal(b,activePath(b,graph,plan.snapshot(),source.path(),source.type()),activePath(b,graph,receiving,source.path(),source.type()),unknown);
            constant(b,plan.snapshot().registers().get(i),0,unknown);constant(b,receiving.registers().get(target),0,unknown);
        }
    }
    /** Build the actual argument slot bank from minted child views; the subsequent envelope receipt binds this bank. */
    static List<Slot> replaceSpawn(R8WordBuilder b,Graph graph,SpawnBatch batch,List<Slot> prepared,List<R8NativeSharedTransport.PublishedStart> shared,Label unknown){
        List<Slot> result=new ArrayList<>(prepared);int prior=0;
        for(Plan argument:batch.arguments()){
            if(argument.ordinal()<0||argument.ordinal()>=result.size())throw invalid("Actual staged actor argument slot absent");
            Slot target=result.get(argument.ordinal());if(!argument.original().type().id().equals(target.type().id()))throw invalid("Actual staged actor argument TypeId differs");
            List<Reg> staged=new ArrayList<>(R8NativeValueLowering.snapshotActive(b,graph,target,unknown));Slot output=new Slot(target.id(),target.type(),target.pieces(),staged);verifyUntransported(b,graph,argument,output,unknown);
            for(Leaf leaf:argument.leaves()){
                if(prior>=shared.size())throw invalid("Missing actual actor shared path result");var actual=shared.get(prior++);if(actual.pending().argument().leaf()!=leaf)throw invalid("Actor shared path result population differs");
                int index=destinationIndex(target,leaf);Reg selected=activePath(b,graph,output,leaf.path(),leaf.type());equal(b,selected,activePath(b,graph,argument.snapshot(),leaf.path(),leaf.type()),unknown);
                Label inactive=b.label("actor-share-rebind-inactive"),done=b.label("actor-share-rebind");b.branchZero(leaf.active(),inactive);
                nonzero(b,actual.actual().descriptorId(),unknown);nonzero(b,actual.actual().leaseId(),unknown);nonzero(b,actual.actual().sharedScopeId(),unknown);
                b.move(staged.get(index),actual.actual().descriptorId());b.jump(done);
                b.mark(inactive);constant(b,actual.actual().descriptorId(),0,unknown);constant(b,staged.get(index),0,unknown);b.mark(done);
            }
            result.set(argument.ordinal(),output);
        }
        if(prior!=shared.size())throw invalid("Unused actual actor shared path result");return List.copyOf(result);
    }
    /** Verify the provider-staged aggregate's active selectors and replace only its exact protected leaf carriers. */
    static Slot replace(R8WordBuilder b,Graph graph,Plan actual,Slot prepared,List<Replacement> replacements,Label unknown){
        if(!actual.original().type().id().equals(prepared.type().id())||replacements.size()!=actual.leaves().size())throw invalid("Actual shared boundary slot type/replacement population differs");
        List<Reg> staged=new ArrayList<>(R8NativeValueLowering.snapshotActive(b,graph,prepared,unknown));
        Slot output=new Slot(prepared.id(),prepared.type(),prepared.pieces(),staged);verifyUntransported(b,graph,actual,output,unknown);
        for(int i=0;i<actual.leaves().size();i++){
            Leaf expected=actual.leaves().get(i);Replacement observed=replacements.get(i);if(observed.leaf()!=expected)throw invalid("Actual shared replacement path order differs");
            int index=destinationIndex(prepared,expected);Reg selected=activePath(b,graph,output,expected.path(),expected.type());equal(b,selected,activePath(b,graph,actual.snapshot(),expected.path(),expected.type()),unknown);
            Label inactive=b.label("shared-boundary-inactive-replacement"),done=b.label("shared-boundary-replacement");
            b.branchZero(expected.active(),inactive);nonzero(b,observed.descriptor(),unknown);nonzero(b,observed.observation(),unknown);
            b.move(staged.get(index),observed.descriptor());b.jump(done);
            b.mark(inactive);constant(b,observed.descriptor(),0,unknown);constant(b,observed.observation(),0,unknown);constant(b,staged.get(index),0,unknown);b.mark(done);
        }
        return output;
    }
}
