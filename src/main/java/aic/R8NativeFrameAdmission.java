package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorLowering.PrivateFrameRows;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.Compiled;
import aic.R8NativeHelperPlans.FrameShape;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeValueFrame.AuthorizedCall;
import aic.R8NativeValueFrame.EntryFrames;
import aic.R8NativeValueFrame.Regions;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Validate real provider-supplied private call material against adopted native guard and ownership rows. */
final class R8NativeFrameAdmission {
    private static final String ALLOCATION="AllocationHeader",SCOPE="OwnerScopeRecord",DEPTH="FrameDepthRecord",LEDGER="LedgerDirectoryPrefix";
    private R8NativeFrameAdmission(){}
    /** These addresses must have been read by the actual admitted runtime root provider, before user pointers are touched. */
    record Root(Reg context,Reg instance,Reg ledger,Reg directory,Reg actors,Reg services,Reg outcomes,Reg guard,
                Reg run,Reg generation,Reg authority,Reg processScope,Reg actor,Reg actorGeneration,Reg worker,Reg workerGeneration,Reg observation,
                R8NativeLoaderRoot.StackAdmission stack,R8NativeLoaderRoot.InputAdmission startupInput){
        Root(Reg context,Reg instance,Reg ledger,Reg directory,Reg actors,Reg services,Reg outcomes,Reg guard,
             Reg run,Reg generation,Reg authority,Reg processScope,Reg actor,Reg actorGeneration,Reg worker,Reg workerGeneration,Reg observation,
             R8NativeLoaderRoot.StackAdmission stack){
            this(context,instance,ledger,directory,actors,services,outcomes,guard,run,generation,authority,processScope,actor,actorGeneration,worker,workerGeneration,observation,stack,null);
        }
        Root(Reg context,Reg instance,Reg ledger,Reg directory,Reg actors,Reg services,Reg outcomes,Reg guard,
             Reg run,Reg generation,Reg authority,Reg processScope,Reg actor,Reg actorGeneration,Reg worker,Reg workerGeneration,Reg observation){
            this(context,instance,ledger,directory,actors,services,outcomes,guard,run,generation,authority,processScope,actor,actorGeneration,worker,workerGeneration,observation,null);
        }
        Root{for(Reg r:List.of(context,instance,ledger,directory,actors,services,outcomes,guard,run,generation,authority,processScope,actor,actorGeneration,worker,workerGeneration,observation))Objects.requireNonNull(r);}
    }
    /** Exact frame subrange identity from the actual independent protected allocation/reservation material. */
    record Region(String space,String scopeKind,Reg address,Reg allocation,Reg generation,Reg scope,Reg scopeIdentity,
                  Reg lifetime,Reg charge,Reg regionContract,Reg receipt,Reg actualCallerScopeKind){
        Region(String space,String scopeKind,Reg address,Reg allocation,Reg generation,Reg scope,Reg scopeIdentity,
               Reg lifetime,Reg charge,Reg regionContract,Reg receipt){
            this(space,scopeKind,address,allocation,generation,scope,scopeIdentity,lifetime,charge,regionContract,receipt,null);
        }
        Region{
            if(!List.of("STACK","HEAP").contains(space)||!List.of("FUNCTION_FRAME","THREAD","MODULE","HEAP_OWNER","CALLER").contains(scopeKind)
                    ||scopeKind.equals("CALLER")!=(actualCallerScopeKind!=null))throw invalid("Unadmitted native private frame region or scope kind");
            for(Reg r:List.of(address,allocation,generation,scope,scopeIdentity,lifetime,charge,regionContract,receipt))Objects.requireNonNull(r);
        }
        Reg scopeCode(R8WordBuilder b){return actualCallerScopeKind==null?b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND",scopeKind)):actualCallerScopeKind;}
    }
    record Frames(Region arguments,Region argumentsBitmap,Region result,Region resultBitmap){
        Frames{Objects.requireNonNull(arguments);Objects.requireNonNull(result);}
    }
    /** Actual provider reservation: no new fabricated native receipt row or identity derived from a pointer. */
    record FrameTicket(Reg ticket,Reg reservation,Reg startObservation,Reg argumentsObservation,Reg parentScope,
                       Reg recipientScope,Reg recipientIdentity,Reg recipientLifetime,Reg parentDepth,Reg reservedBefore,Reg unknownHold){
        FrameTicket{for(Reg r:List.of(ticket,reservation,startObservation,argumentsObservation,parentScope,recipientScope,recipientIdentity,recipientLifetime,parentDepth,reservedBefore,unknownHold))Objects.requireNonNull(r);}
    }
    record EntryMaterial(Root root,Frames frames,FrameTicket ticket,Reg planAddress,Reg functionIndex){
        EntryMaterial{Objects.requireNonNull(root);Objects.requireNonNull(frames);Objects.requireNonNull(ticket);Objects.requireNonNull(planAddress);Objects.requireNonNull(functionIndex);}
    }
    record HelperMaterial(Root root,Frames frames,Reg planAddress,Reg frameReservation,Reg sourceSite,Reg sourceSlot,Reg sourceOrdinal){
        HelperMaterial{for(Reg r:List.of(planAddress,frameReservation,sourceSite,sourceSlot,sourceOrdinal))Objects.requireNonNull(r);Objects.requireNonNull(root);Objects.requireNonNull(frames);}
    }
    @FunctionalInterface interface EntrySource {EntryMaterial actual(R8WordBuilder b,NativeContext context,FunctionEntry entry,Label refused);}
    @FunctionalInterface interface VerifiedInvocation {void reobserve(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryMaterial actual,Label refused);}
    @FunctionalInterface interface HelperSource {HelperMaterial actual(R8WordBuilder b,NativeContext context,Compiled plan,Label refused);}
    private record Authorized(EntryMaterial material,FunctionEntry entry,Regions regions){}
    /** Actual finite immutable C16 CallPlan address membership and registered backing admission. */
    static final class EntryAuthority implements R8NativeValueFrame.FunctionAdmission {
        private final FunctionEntry entry;private final List<R8NativePlanProducer.Call> candidates;private final EntrySource source;private final VerifiedInvocation invocation;private final Supplier<String> ids;
        private final Map<R8WordBuilder,Authorized> bindings=new IdentityHashMap<>();
        EntryAuthority(FunctionEntry entry,List<R8NativePlanProducer.Call> candidates,EntrySource source,VerifiedInvocation invocation,Supplier<String> ids){
            this.entry=entry;this.candidates=List.copyOf(candidates);this.source=Objects.requireNonNull(source);this.invocation=Objects.requireNonNull(invocation);this.ids=Objects.requireNonNull(ids);
            for(var candidate:candidates)if(candidate.actual().entry()!=entry)throw invalid("Native caller-plan candidate targets another exact FunctionEntry");
        }
        @Override public AuthorizedCall authorize(R8WordBuilder b,NativeContext context,FunctionEntry actual,Label refused){
            if(actual!=entry||bindings.containsKey(b))throw invalid("Actual immutable private entry admission occurrence differs");
            EntryMaterial material=Objects.requireNonNull(source.actual(b,context,entry,refused));Root root=material.root();verifyRoot(b,context,root,refused);
            equal(b,material.planAddress(),context.plan(),refused);constant(b,material.functionIndex(),entry.functionIndex(),refused);
            List<Reg> digest=new java.util.ArrayList<>();for(int j=0;j<4;j++){Reg word=b.fresh("verified-callsite-digest");b.literal(word,0);digest.add(word);}
            Label matched=b.label("immutable-call-plan-matched");
            for(var candidate:candidates){
                Reg address=b.fresh("admitted-call-plan-address");R8NativeSymbolAddress.emitPrivate(b,address,candidate.address(),ids,refused);
                Label next=b.label("next-admitted-call-plan");b.branchZero(eq(b,context.plan(),address),next);
                byte[] expected=java.util.HexFormat.of().parseHex(candidate.actual().callsite().sha256());for(int j=0;j<4;j++)b.literal(digest.get(j),word(expected,j*8));
                b.jump(matched);b.mark(next);
            }
            b.jump(refused);b.mark(matched);
            verifyReserved(b,context,root,material.ticket(),true,refused);
            Regions regions=verifyFrames(b,context,root,material.frames(),entry.args(),entry.result(),refused);
            invocation.reobserve(b,context,entry,material,refused);
            bindings.put(b,new Authorized(material,entry,regions));return new AuthorizedCall(digest,regions);
        }
        /** Invoke only after the existing product frame transport has validated actual arguments/loan custody. */
        void enter(R8WordBuilder b,NativeContext context,EntryFrames actual,Label unknown){
            Authorized bound=bound(b);EntryMaterial material=bound.material();equal(b,actual.instance(),material.root().instance(),unknown);
            equal(b,actual.arguments().base(),material.frames().arguments().address(),unknown);equal(b,actual.result().base(),material.frames().result().address(),unknown);
            requireShape(actual.arguments().shape(),entry.args());requireShape(actual.result().shape(),entry.result());
            verifyFrames(b,context,material.root(),material.frames(),entry.args(),entry.result(),unknown);
            // The material receipt belongs to already committed actual argument custody, not a fabricated success.
            nonzero(b,material.ticket().argumentsObservation(),unknown);enterDepth(b,context,material.root(),material.ticket(),unknown);
        }
        void leaveKnown(R8WordBuilder b,NativeContext context,Reg actualRetirementStatus,Reg actualRetirementObservation,Label unknown){
            Authorized actual=bound(b);leaveDepth(b,context,actual.material().root(),actual.material().ticket(),actualRetirementStatus,actualRetirementObservation,unknown);
        }
        EntryMaterial material(R8WordBuilder b){return bound(b).material();}
        private Authorized bound(R8WordBuilder b){Authorized actual=bindings.get(b);if(actual==null)throw invalid("Actual checked private frame entry is unavailable");return actual;}
        private void requireShape(FrameShape actual,FrameShape expected){if(actual!=expected)throw invalid("Actual frame transport lost its retained typed shape");}
    }
    /** A helper uses its original source occurrence and separately reserved physical frame; it never increments semantic depth. */
    static Regions helper(R8WordBuilder b,NativeContext context,R8NativePlanProducer.Helper selected,HelperSource source,long expectedSite,Supplier<String> ids,Label refused){
        HelperMaterial material=Objects.requireNonNull(source.actual(b,context,selected.actual(),refused));
        verifyRoot(b,context,material.root(),refused);Reg address=b.fresh("admitted-helper-plan-address");R8NativeSymbolAddress.emitPrivate(b,address,selected.address(),ids,refused);
        equal(b,context.plan(),address,refused);equal(b,context.plan(),material.planAddress(),refused);nonzero(b,material.frameReservation(),refused);
        var current=R8NativeActorLowering.currentIdentity(b,context,refused);constant(b,material.sourceSite(),expectedSite,refused);
        equal(b,current.frameSlot(),material.sourceSlot(),refused);equal(b,current.admissionOrdinal(),material.sourceOrdinal(),refused);
        Reg occurrence=R8NativeActorLowering.privateFrameOccurrence(b,context,current.frameDepth(),refused);
        equal(b,field(b,occurrence,"StepOccurrenceRecord","semantic_site"),material.sourceSite(),refused);
        return verifyFrames(b,context,material.root(),material.frames(),selected.actual().args(),selected.actual().result(),refused);
    }
    static void verifyRoot(R8WordBuilder b,NativeContext context,Root root,Label refused){
        nonzero(b,root.observation(),refused);pointer(b,root.context(),8,refused);equal(b,context.context(),root.context(),refused);
        b.pointer(context.context(),"HEAP");checkedAdd(b,context.context(),b.literal(112),refused);
        nonzero(b,root.instance(),refused);equal(b,loadWord(b,context.context(),48),root.instance(),refused);
        List<Reg> expected=List.of(root.ledger(),root.directory(),root.actors(),root.services(),root.outcomes(),root.guard());
        for(int j=0;j<expected.size();j++){pointer(b,expected.get(j),8,refused);equal(b,loadWord(b,context.context(),64+8L*j),expected.get(j),refused);}
        Reg ledger=ledger(b,context,refused),directory=directory(b,context,refused);
        equal(b,ledger,root.ledger(),refused);equal(b,directory,root.directory(),refused);
        equal(b,field(b,ledger,LEDGER,"run_ledger_identity"),root.run(),refused);equal(b,field(b,ledger,LEDGER,"ledger_generation"),root.generation(),refused);equal(b,field(b,ledger,LEDGER,"authority_id"),root.authority(),refused);
        equal(b,field(b,directory,"MemoryDirectoryPrefix","process_scope"),root.processScope(),refused);
        PrivateFrameRows current=R8NativeActorLowering.privateFrameRows(b,context,refused);verifyActor(b,current,root,refused);
    }
    private static void verifyActor(R8WordBuilder b,PrivateFrameRows rows,Root root,Label bad){
        equal(b,rows.ledger(),root.ledger(),bad);equal(b,rows.actor(),root.actor(),bad);equal(b,rows.actorGeneration(),root.actorGeneration(),bad);equal(b,rows.worker(),root.worker(),bad);equal(b,rows.workerGeneration(),root.workerGeneration(),bad);
    }
    private static Regions verifyFrames(R8WordBuilder b,NativeContext context,Root root,Frames actual,FrameShape args,FrameShape result,Label refusal){
        return verifyFrames(b,context,root,actual,args,result,false,refusal);
    }
    private static Regions verifyFrames(R8WordBuilder b,NativeContext context,Root root,Frames actual,FrameShape args,FrameShape result,boolean fresh,Label refusal){
        Reg directory=root.directory(),gate=directoryLock(b,directory);Label bad=b.label("private-frame-registered-region-invalid"),ready=b.label("private-frame-registered-regions-ready");
        acquire(b,gate);
        equal(b,context.arguments(),actual.arguments().address(),bad);equal(b,context.stagedResult(),actual.result().address(),bad);
        region(b,directory,root,actual.arguments(),args.totalBytes(),args.alignment(),fresh,bad);
        region(b,directory,root,actual.result(),result.totalBytes(),result.alignment(),true,bad);
        b.pointer(context.arguments(),actual.arguments().space());b.pointer(context.stagedResult(),actual.result().space());
        Reg aBitmap=bitmap(b,directory,root,actual.argumentsBitmap(),args.initBitmapBytes(),fresh,bad),rBitmap=bitmap(b,directory,root,actual.resultBitmap(),result.initBitmapBytes(),true,bad);
        // Header reads are valid only after the actual frame allocation and exact offset have been admitted.
        if(!fresh){equal(b,loadWord(b,context.arguments(),48),aBitmap,bad);equal(b,loadWord(b,context.stagedResult(),48),rBitmap,bad);}
        disjoint(b,actual.arguments().address(),args.totalBytes(),actual.result().address(),result.totalBytes(),bad);
        disjoint(b,actual.arguments().address(),args.totalBytes(),aBitmap,args.initBitmapBytes(),bad);
        disjoint(b,actual.arguments().address(),args.totalBytes(),rBitmap,result.initBitmapBytes(),bad);
        disjoint(b,actual.result().address(),result.totalBytes(),aBitmap,args.initBitmapBytes(),bad);
        disjoint(b,actual.result().address(),result.totalBytes(),rBitmap,result.initBitmapBytes(),bad);
        disjoint(b,aBitmap,args.initBitmapBytes(),rBitmap,result.initBitmapBytes(),bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(refusal);b.mark(ready);
        return new Regions(actual.arguments().space(),actual.argumentsBitmap()==null?actual.arguments().space():actual.argumentsBitmap().space(),
                actual.result().space(),actual.resultBitmap()==null?actual.result().space():actual.resultBitmap().space());
    }
    /** Actual caller reservation owns these four disjoint regions until the private boundary is settled. */
    static void verifyFreshCallerFrames(R8WordBuilder b,NativeContext context,Root root,Frames actual,FunctionEntry entry,Label refused){
        verifyRoot(b,context,root,refused);verifyFrames(b,context,root,actual,entry.args(),entry.result(),true,refused);
    }
    static EntryFrames initializeCallerFrames(R8WordBuilder b,NativeContext context,Root root,Frames actual,FunctionEntry entry,Label refused){
        return initializeCallerFrames(b,context,root,actual,entry.args(),entry.result(),refused);
    }
    static EntryFrames initializeCallerFrames(R8WordBuilder b,NativeContext context,Root root,Frames actual,FrameShape input,FrameShape output,Label refused){
        verifyRoot(b,context,root,refused);
        Regions regions=verifyFrames(b,context,root,actual,input,output,true,refused);
        Reg aBitmap=actual.argumentsBitmap()==null?b.literal(0):actual.argumentsBitmap().address();
        Reg rBitmap=actual.resultBitmap()==null?b.literal(0):actual.resultBitmap().address();
        var args=R8NativeValueFrame.initializeFrame(b,input,context.arguments(),aBitmap,root.instance(),regions.args(),regions.argsBitmap(),refused);
        var result=R8NativeValueFrame.initializeFrame(b,output,context.stagedResult(),rBitmap,root.instance(),regions.result(),regions.resultBitmap(),refused);
        return new EntryFrames(root.instance(),args,result);
    }
    private static Reg bitmap(R8WordBuilder b,Reg directory,Root root,Region actual,long size,boolean write,Label bad){
        if(size==0){if(actual!=null)throw invalid("An empty private raw bitmap must have the canonical absent backing, not an invented allocation");return b.literal(0);}
        if(actual==null)throw invalid("Exact independently admitted frame bitmap region required");
        region(b,directory,root,actual,size,1,write,bad);return actual.address();
    }
    private static void region(R8WordBuilder b,Reg directory,Root root,Region actual,long size,long alignment,boolean write,Label bad){
        if(size<=0)throw invalid("Invalid nonempty private frame extent");
        nonzero(b,actual.receipt(),bad);nonzero(b,actual.allocation(),bad);nonzero(b,actual.generation(),bad);nonzero(b,actual.charge(),bad);nonzero(b,actual.lifetime(),bad);
        pointer(b,actual.address(),alignment,bad);b.pointer(actual.address(),actual.space());
        Reg allocation=lookup(b,table(b,directory,ALLOCATION,bad),actual.allocation(),bad);equal(b,field(b,allocation,ALLOCATION,"generation"),actual.generation(),bad);
        expectedField(b,allocation,ALLOCATION,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND",actual.space()),bad);expectedField(b,allocation,ALLOCATION,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),bad);
        expectedField(b,allocation,ALLOCATION,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),bad);
        equal(b,field(b,allocation,ALLOCATION,"owner_actor_id"),root.actor(),bad);equal(b,field(b,allocation,ALLOCATION,"scope_id"),actual.scope(),bad);equal(b,field(b,allocation,ALLOCATION,"lifetime_id"),actual.lifetime(),bad);
        equal(b,field(b,allocation,ALLOCATION,"charge_id"),actual.charge(),bad);equal(b,field(b,allocation,ALLOCATION,"region_contract_id"),actual.regionContract(),bad);
        long rights=write?3:1;constant(b,and(b,field(b,allocation,ALLOCATION,"rights_mask"),b.literal(rights)),rights,bad);
        Reg scopeCode=actual.scopeCode(b);
        if(actual.actualCallerScopeKind()!=null)require(b,binary(b,"OR",eq(b,scopeCode,b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","THREAD"))),
                eq(b,scopeCode,b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME")))),bad);
        scope(b,directory,root.actor(),actual.scope(),actual.scopeIdentity(),actual.lifetime(),scopeCode,bad);
        Reg base=field(b,allocation,ALLOCATION,"physical_base"),extent=field(b,allocation,ALLOCATION,"size_bytes"),charged=field(b,allocation,ALLOCATION,"charged_extent_bytes");
        pointer(b,base,1,bad);atMost(b,extent,charged,bad);
        Reg end=checkedAdd(b,base,extent,bad);atMost(b,base,actual.address(),bad);atMost(b,checkedAdd(b,actual.address(),b.literal(size),bad),end,bad);
    }
    static void verifyRegisteredBacking(R8WordBuilder b,Root root,Region actual,long size,long alignment,boolean write,Label refused){
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("runtime-owned-backing-invalid"),ready=b.label("runtime-owned-backing-ready");
        acquire(b,gate);region(b,root.directory(),root,actual,size,alignment,write,bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(refused);b.mark(ready);
    }
    /** Receipt directory already holds this same memory-directory gate. */
    static void verifyBackingLocked(R8WordBuilder b,Root root,Region actual,long size,long alignment,boolean write,Label refused){
        region(b,root.directory(),root,actual,size,alignment,write,refused);
    }
    private static void scope(R8WordBuilder b,Reg directory,Reg actor,Reg id,Reg identity,Reg lifetime,String kind,Label bad){
        scope(b,directory,actor,id,identity,lifetime,b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND",kind)),bad);
    }
    private static void scope(R8WordBuilder b,Reg directory,Reg actor,Reg id,Reg identity,Reg lifetime,Reg kind,Label bad){
        nonzero(b,id,bad);nonzero(b,identity,bad);nonzero(b,lifetime,bad);Reg row=lookup(b,table(b,directory,SCOPE,bad),id,bad);
        equal(b,field(b,row,SCOPE,"actor_id"),actor,bad);equal(b,field(b,row,SCOPE,"scope_kind"),kind,bad);
        equal(b,field(b,row,SCOPE,"scope_identity"),identity,bad);equal(b,field(b,row,SCOPE,"lifetime_id"),lifetime,bad);
    }
    private static void disjoint(R8WordBuilder b,Reg a,long size,Reg c,long extent,Label bad){
        if(size==0||extent==0)return;Reg end=checkedAdd(b,a,b.literal(size),bad),other=checkedAdd(b,c,b.literal(extent),bad);
        constant(b,and(b,ult(b,a,other),ult(b,c,end)),0,bad);
    }
    private static void verifyReserved(R8WordBuilder b,NativeContext context,Root root,FrameTicket ticket,boolean started,Label bad){
        for(Reg proof:List.of(ticket.ticket(),ticket.reservation()))nonzero(b,proof,bad);
        if(started){nonzero(b,ticket.startObservation(),bad);nonzero(b,ticket.argumentsObservation(),bad);}
        else {constant(b,ticket.startObservation(),0,bad);constant(b,ticket.argumentsObservation(),0,bad);}
        require(b,not(b,eq(b,ticket.parentScope(),ticket.recipientScope())),bad);
        // The recipient scope is allocated by the real protected producer, before any frame publication.
        Reg gate=directoryLock(b,root.directory());Label rejected=b.label("private-frame-recipient-scope-invalid"),accepted=b.label("private-frame-recipient-scope-valid");
        acquire(b,gate);scope(b,root.directory(),root.actor(),ticket.recipientScope(),ticket.recipientIdentity(),ticket.recipientLifetime(),"FUNCTION_FRAME",rejected);
        parentScope(b,root,ticket.parentScope(),rejected);
        release(b,gate);b.jump(accepted);b.mark(rejected);release(b,gate);b.jump(bad);b.mark(accepted);
        PrivateFrameRows current=R8NativeActorLowering.privateFrameRows(b,context,bad);verifyActor(b,current,root,bad);equal(b,current.activeScope(),ticket.parentScope(),bad);
        equal(b,field(b,current.depthRow(),DEPTH,"current_depth"),ticket.parentDepth(),bad);equal(b,field(b,current.depthRow(),DEPTH,"unknown_hold"),ticket.unknownHold(),bad);
        Reg expected=started?checkedAdd(b,ticket.reservedBefore(),b.literal(1),bad):ticket.reservedBefore();equal(b,field(b,current.depthRow(),DEPTH,"reserved_depth"),expected,bad);
    }
    private static void parentScope(R8WordBuilder b,Root root,Reg parent,Label bad){
        Reg row=lookup(b,table(b,root.directory(),SCOPE,bad),parent,bad);
        equal(b,field(b,row,SCOPE,"actor_id"),root.actor(),bad);nonzero(b,field(b,row,SCOPE,"scope_identity"),bad);nonzero(b,field(b,row,SCOPE,"lifetime_id"),bad);
        Reg kind=field(b,row,SCOPE,"scope_kind"),managed=b.literal(0);
        for(String allowed:List.of("FUNCTION_FRAME","THREAD","MODULE","HEAP_OWNER"))managed=b.binary("OR",managed,eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND",allowed))));
        require(b,managed,bad);
    }
    /** Caller reserves actual depth only after independently admitted recipient scope and stack grant exist. */
    static void reserveDepth(R8WordBuilder b,NativeContext context,Root root,FrameTicket before,Label refused){
        verifyRoot(b,context,root,refused);verifyReserved(b,context,root,before,false,refused);
        Reg gate=ledgerLock(b,root.ledger());Label bad=b.label("private-depth-reserve-refused"),done=b.label("private-depth-reserved");
        acquire(b,gate);PrivateFrameRows rows=R8NativeActorLowering.privateFrameRows(b,context,bad);verifyActor(b,rows,root,bad);equal(b,rows.activeScope(),before.parentScope(),bad);
        verifyDepth(b,rows,before,false,bad);atMost(b,checkedAdd(b,checkedAdd(b,before.parentDepth(),before.reservedBefore(),bad),b.literal(1),bad),rows.occurrenceCapacity(),bad);
        reserveFrame(b,rows.depthRow(),bad);physicalFence(b);release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(refused);b.mark(done);
    }
    private static void verifyDepth(R8WordBuilder b,PrivateFrameRows rows,FrameTicket ticket,boolean reserved,Label bad){
        equal(b,field(b,rows.depthRow(),DEPTH,"current_depth"),ticket.parentDepth(),bad);
        equal(b,field(b,rows.depthRow(),DEPTH,"reserved_depth"),reserved?checkedAdd(b,ticket.reservedBefore(),b.literal(1),bad):ticket.reservedBefore(),bad);
        equal(b,field(b,rows.depthRow(),DEPTH,"unknown_hold"),ticket.unknownHold(),bad);
    }
    private static void enterDepth(R8WordBuilder b,NativeContext context,Root root,FrameTicket ticket,Label unknown){
        verifyRoot(b,context,root,unknown);verifyReserved(b,context,root,ticket,true,unknown);
        Reg gate=ledgerLock(b,root.ledger());Label bad=b.label("private-depth-entry-invalid"),done=b.label("private-depth-entered");
        acquire(b,gate);PrivateFrameRows rows=R8NativeActorLowering.privateFrameRows(b,context,bad);verifyActor(b,rows,root,bad);equal(b,rows.activeScope(),ticket.parentScope(),bad);
        verifyDepth(b,rows,ticket,true,bad);Reg depth=checkedAdd(b,ticket.parentDepth(),b.literal(1),bad),slot=R8NativeActorLowering.privateFrameOccurrence(b,context,depth,bad);
        Reg state=field(b,slot,"StepOccurrenceRecord","evidence_state");
        require(b,b.binary("OR",eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","KNOWN"))),eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","NOT_STARTED")))),bad);
        settleFrame(b,rows.depthRow(),true,false,bad);
        b.storeWord(rows.actorRow(),R8NativeActorLowering.offset(R8NativeActorLowering.ACTOR,"actor_scope"),ticket.recipientScope());
        physicalFence(b);release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);
    }
    /** Known actual retirement only. Unresolved frames retain their existing current-depth and recipient scope. */
    static void leaveDepth(R8WordBuilder b,NativeContext context,Root root,FrameTicket ticket,Reg actualStatus,Reg actualObservation,Label unknown){
        verifyRoot(b,context,root,unknown);constant(b,actualStatus,0,unknown);nonzero(b,actualObservation,unknown);
        Reg ownerGate=directoryLock(b,root.directory());Label ownerBad=b.label("private-parent-scope-invalid"),ownerReady=b.label("private-parent-scope-ready");
        acquire(b,ownerGate);parentScope(b,root,ticket.parentScope(),ownerBad);release(b,ownerGate);b.jump(ownerReady);b.mark(ownerBad);release(b,ownerGate);b.jump(unknown);b.mark(ownerReady);
        Reg gate=ledgerLock(b,root.ledger());Label bad=b.label("private-depth-closure-invalid"),done=b.label("private-depth-closed");
        acquire(b,gate);PrivateFrameRows rows=R8NativeActorLowering.privateFrameRows(b,context,bad);verifyActor(b,rows,root,bad);equal(b,rows.activeScope(),ticket.recipientScope(),bad);
        equal(b,field(b,rows.depthRow(),DEPTH,"current_depth"),checkedAdd(b,ticket.parentDepth(),b.literal(1),bad),bad);
        equal(b,field(b,rows.depthRow(),DEPTH,"reserved_depth"),ticket.reservedBefore(),bad);equal(b,field(b,rows.depthRow(),DEPTH,"unknown_hold"),ticket.unknownHold(),bad);
        leaveFrame(b,rows.depthRow(),bad);b.storeWord(rows.actorRow(),R8NativeActorLowering.offset(R8NativeActorLowering.ACTOR,"actor_scope"),ticket.parentScope());
        physicalFence(b);release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);
    }
    /** Actual unentered call's independent terminal observation settles its reserved depth exactly once. */
    static void settleUnentered(R8WordBuilder b,NativeContext context,Root root,FrameTicket ticket,Reg observation,boolean unresolved,Label unknown){
        verifyRoot(b,context,root,unknown);nonzero(b,observation,unknown);
        Reg gate=ledgerLock(b,root.ledger());Label bad=b.label("private-unentered-depth-invalid"),done=b.label("private-unentered-depth-settled");
        acquire(b,gate);PrivateFrameRows rows=R8NativeActorLowering.privateFrameRows(b,context,bad);verifyActor(b,rows,root,bad);equal(b,rows.activeScope(),ticket.parentScope(),bad);verifyDepth(b,rows,ticket,true,bad);
        settleFrame(b,rows.depthRow(),false,unresolved,bad);physicalFence(b);release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);
    }
    static void callerRestored(R8WordBuilder b,NativeContext context,Root root,FrameTicket ticket,Label unknown){
        verifyRoot(b,context,root,unknown);Reg gate=ledgerLock(b,root.ledger());Label bad=b.label("private-caller-depth-not-restored"),done=b.label("private-caller-depth-restored");
        acquire(b,gate);PrivateFrameRows rows=R8NativeActorLowering.privateFrameRows(b,context,bad);verifyActor(b,rows,root,bad);
        equal(b,rows.activeScope(),ticket.parentScope(),bad);verifyDepth(b,rows,ticket,false,bad);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);
    }
    /** After protected child-terminal reconciliation, distinguish an unentered reservation from actual restored/held frames. */
    static void failedReturn(R8WordBuilder b,NativeContext context,Root root,FrameTicket ticket,Reg actualObservation,boolean unresolved,Label unknown){
        verifyRoot(b,context,root,unknown);nonzero(b,actualObservation,unknown);Reg gate=ledgerLock(b,root.ledger());
        Label bad=b.label("private-child-terminal-depth-invalid"),entered=b.label("private-child-terminal-entered"),restored=b.label("private-child-terminal-restored"),done=b.label("private-child-terminal-depth-settled");
        acquire(b,gate);PrivateFrameRows rows=R8NativeActorLowering.privateFrameRows(b,context,bad);verifyActor(b,rows,root,bad);
        Reg depth=field(b,rows.depthRow(),DEPTH,"current_depth"),reserved=field(b,rows.depthRow(),DEPTH,"reserved_depth"),held=field(b,rows.depthRow(),DEPTH,"unknown_hold");
        b.branchZero(eq(b,depth,ticket.parentDepth()),entered);equal(b,rows.activeScope(),ticket.parentScope(),bad);
        b.branchZero(eq(b,reserved,checkedAdd(b,ticket.reservedBefore(),b.literal(1),bad)),restored);
        equal(b,held,ticket.unknownHold(),bad);settleFrame(b,rows.depthRow(),false,unresolved,bad);physicalFence(b);b.jump(done);
        b.mark(restored);equal(b,reserved,ticket.reservedBefore(),bad);equal(b,held,ticket.unknownHold(),bad);b.jump(done);
        b.mark(entered);
        if(unresolved){require(b,ult(b,ticket.parentDepth(),depth),bad);require(b,not(b,eq(b,rows.activeScope(),ticket.parentScope())),bad);atMost(b,ticket.unknownHold(),held,bad);b.jump(done);}
        else b.jump(bad);
        b.mark(done);release(b,gate);Label ready=b.label("private-child-terminal-depth-ready");b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
}
