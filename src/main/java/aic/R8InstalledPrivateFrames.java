package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeFrameAdmission.*;
import aic.R8NativeFunctionTransport.*;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.*;
import aic.R8NativePrivateFrameStorage.CallIdentity;
import aic.R8NativePrivateReceipts.*;
import aic.R8NativeProtectedCalls.*;
import aic.R8NativeRuntimeRoot.WorkerSlot;
import aic.R8NativeSelector.Admission;
import java.util.*;
import static aic.R8NativeGuardLowering.*;

/** Installed product frame authority. The process receipt grant is read from
 * the independently published guarded target mappings, before TLS is trusted. */
final class R8InstalledPrivateFrames implements R8NativeCompilerMaterial.Frames,ReceiptMaterial {
    private static final long MAGIC=0x0031544552434941L; // AICRET1\0
    private static final long HEADER=96,EVENT=120;
    private static final long INITIALIZE=1,ATTACH=2,DETACH=3;
    private static final long STARTED=1,KNOWN=2;
    static long minimumStartupRetentionBytes(){return HEADER+3*EVENT;}
    static long minimumTicketRetentionBytes(int slots){return Math.addExact(minimumStartupRetentionBytes(),Math.multiplyExact((long)slots,R8NativePrivatePhaseRetention.ticketBytes()));}
    private final R8NativeCompilerMaterial.Installation installation;
    private final R8EvidenceStore store;
    private final Map<R8WordBuilder,Reg> startupIdentity=new IdentityHashMap<>();
    private final Map<R8WordBuilder,Reg> attachIdentity=new IdentityHashMap<>();
    private final Map<R8WordBuilder,Reg> detachIdentity=new IdentityHashMap<>();
    private final Map<R8WordBuilder,Reg> startupPublication=new IdentityHashMap<>();
    private final Map<R8WordBuilder,Reg> attachPublication=new IdentityHashMap<>();
    private final Map<R8WordBuilder,Reg> detachPublication=new IdentityHashMap<>();
    private final Map<R8WordBuilder,Reg> retirementEvidence=new IdentityHashMap<>();
    private record PhysicalPreparation(R8NativeSemanticReceiptAdmission.Facts facts,Reg retention,CallIdentity identities,R8NativePlanProducer.Call compiled){}
    private final Map<R8WordBuilder,Map<String,PhysicalPreparation>> physicalPreparations=new IdentityHashMap<>();
    private record AdapterPreparation(Root root,R8NativePlanProducer.Call compiled,Reg plan,SourceKind kind,Reg sourceObservation,
                                      R8NativeAdapterReceiptAdmission.Facts facts,Reg retention,R8NativePrivateFrameStorage.Reservation storage){}
    private final Map<R8WordBuilder,Map<String,AdapterPreparation>> adapterPreparations=new IdentityHashMap<>();
    private R8NativePrivateReceiptStartup startup;

    R8InstalledPrivateFrames(R8NativeCompilerMaterial.Installation installation,R8EvidenceStore store){
        this.installation=Objects.requireNonNull(installation);this.store=Objects.requireNonNull(store);
        store.verifyPresent(installation.installedReceiptProvider());store.verifyPresent(installation.guard());
    }
    @Override public ContentRef installedProvider(){return installation.installedReceiptProvider();}
    @Override public ReceiptMaterial receipts(){return this;}
    @Override public void registerReceiptEndpoint(R8NativePrivateReceiptStartup actual,ContentRef registration){
        store.verifyPresent(registration);if(startup!=null)throw unavailable("Actual private receipt endpoint already registered");startup=Objects.requireNonNull(actual);
    }
    @Override public void registerOwningExternalCallback(FunctionCall actual,ContentRef registration){throw unavailable("Actual external callback receipt grant unavailable");}
    @Override public void registerOwningExternalSemanticCall(FunctionCall actual,ContentRef registration){throw unavailable("Actual external semantic receipt grant unavailable");}
    @Override public void registerOwningExternalLifecycle(FunctionCall actual,ContentRef registration){throw unavailable("Actual external lifecycle receipt grant unavailable");}
    @Override public Map<Role,EntryRegion> entryRegions(FunctionEntry entry){
        EnumMap<Role,EntryRegion> roles=new EnumMap<>(Role.class);EntryRegion kind=new EntryRegion("HEAP","CALLER");
        roles.put(Role.ARGUMENT_FRAME,kind);roles.put(Role.RESULT_FRAME,kind);
        if(entry.args().initBitmapBytes()>0)roles.put(Role.ARGUMENT_BITMAP,kind);
        if(entry.result().initBitmapBytes()>0)roles.put(Role.RESULT_BITMAP,kind);return Map.copyOf(roles);
    }
    @Override public R8NativeRuntimeRoot.Authority companionAuthority(){return installation.root().authority();}
    private static AicException unavailable(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    private static NativeContext context(R8WordBuilder b,Root root){Reg zero=b.literal(0);return new NativeContext(root.context(),zero,zero,zero);}
    private static R8NativeOperationGuardRoot.ReceiptGrant grant(R8WordBuilder b,Root root,Label unknown){return R8NativeOperationGuardRoot.privateReceipts(b,root,unknown);}
    private static R8NativeArenaAllocator.IdentityRange identities(R8WordBuilder b,Root root,long count,Label unknown){
        NativeContext context=context(b,root);var rows=R8NativeActorLowering.privateFrameRows(b,context,unknown);
        var runtime=new R8NativeArenaAllocator.Runtime(context,R8NativeOperationGuardRoot.validatedArenaDirectory(b,context,unknown),root.actor(),rows.activeScope());
        return R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(count),unknown);
    }
    private static void extent(R8WordBuilder b,R8NativeOperationGuardRoot.ReceiptGrant g,Label unknown){
        atMost(b,b.literal(HEADER),g.retentionBytes(),unknown);
        atMost(b,b.literal(minimumStartupRetentionBytes()),g.retentionBytes(),unknown);
    }
    static void header(R8WordBuilder b,Root root,R8NativeOperationGuardRoot.ReceiptGrant g,Label unknown){
        extent(b,g,unknown);Reg base=g.retention();constant(b,loadWord(b,base,0),MAGIC,unknown);constant(b,loadWord(b,base,8),1,unknown);
        equal(b,loadWord(b,base,16),g.retentionBytes(),unknown);equal(b,loadWord(b,base,24),root.instance(),unknown);
        equal(b,loadWord(b,base,32),root.run(),unknown);equal(b,loadWord(b,base,40),root.generation(),unknown);
        equal(b,loadWord(b,base,48),root.authority(),unknown);equal(b,loadWord(b,base,56),g.directory().retentionAuthority(),unknown);
        equal(b,loadWord(b,base,64),g.directory().retentionCharge(),unknown);equal(b,loadWord(b,base,72),g.slots(),unknown);
        atMost(b,checkedAdd(b,b.literal(HEADER),checkedMultiply(b,loadWord(b,base,80),EVENT,unknown),unknown),g.retentionBytes(),unknown);
    }
    private static Reg append(R8WordBuilder b,Root root,R8NativeOperationGuardRoot.ReceiptGrant g,long kind,Reg identity,Reg source,Reg slot,Reg other,Reg publication,Reg reserved,Label unknown){
        header(b,root,g,unknown);Reg base=g.retention(),used=loadWord(b,base,80),offset=checkedAdd(b,b.literal(HEADER),checkedMultiply(b,used,EVENT,unknown),unknown);
        atMost(b,checkedAdd(b,offset,b.literal(EVENT),unknown),g.retentionBytes(),unknown);Reg row=checkedAdd(b,base,offset,unknown);
        nonzero(b,identity,unknown);nonzero(b,source,unknown);nonzero(b,publication,unknown);require(b,not(b,eq(b,identity,publication)),unknown);
        for(long off=0;off<EVENT;off+=8)constant(b,loadWord(b,row,off),0,unknown);
        List<Reg> words=List.of(identity,b.literal(kind),b.literal(STARTED),root.worker(),root.workerGeneration(),root.actor(),root.actorGeneration(),g.directory().identity(),source,slot,other,root.observation(),g.directory().admissionObservation(),publication,reserved);
        for(int i=0;i<words.size();i++)b.storeWord(row,8L*i,words.get(i));
        physicalFence(b);b.storeWord(base,80,checkedAdd(b,used,b.literal(1),unknown));physicalFence(b);return row;
    }
    private static Reg find(R8WordBuilder b,Root root,R8NativeOperationGuardRoot.ReceiptGrant g,long kind,Reg identity,Label unknown){
        header(b,root,g,unknown);Reg index=b.literal(0),found=b.literal(0),used=loadWord(b,g.retention(),80);
        Label loop=b.label("native-private-retention-search"),next=b.label("native-private-retention-next"),done=b.label("native-private-retention-found");
        b.mark(loop);b.branchZero(ult(b,index,used),done);Reg row=checkedAdd(b,g.retention(),checkedAdd(b,b.literal(HEADER),checkedMultiply(b,index,EVENT,unknown),unknown),unknown);
        b.branchZero(eq(b,loadWord(b,row,0),identity),next);constant(b,loadWord(b,row,8),kind,unknown);
        constant(b,found,0,unknown);equal(b,loadWord(b,row,24),root.worker(),unknown);equal(b,loadWord(b,row,32),root.workerGeneration(),unknown);
        equal(b,loadWord(b,row,56),g.directory().identity(),unknown);b.move(found,row);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(loop);b.mark(done);nonzero(b,found,unknown);return found;
    }
    @Override public R8NativePrivateReceiptStartup.InitialAdmission reserveInitial(R8WordBuilder b,Root root,R8NativeRuntimeRoot.Endpoint endpoint,WorkerSlot slot,Reg guardedStartup,Label refused){
        var g=grant(b,root,refused);extent(b,g,refused);nonzero(b,guardedStartup,refused);var ids=identities(b,root,6,refused);
        startupIdentity.put(b,ids.next(b,refused));attachIdentity.put(b,ids.next(b,refused));detachIdentity.put(b,ids.next(b,refused));
        startupPublication.put(b,ids.next(b,refused));attachPublication.put(b,ids.next(b,refused));detachPublication.put(b,ids.next(b,refused));
        retirementEvidence.put(b,guardedStartup);return new R8NativePrivateReceiptStartup.InitialAdmission(g.directory(),guardedStartup,root.instance(),root.run(),root.generation(),root.authority(),root.processScope(),root.worker(),root.workerGeneration(),root.observation(),g.retention(),g.retentionBytes(),g.directory().retentionCharge(),g.directory().admissionObservation());
    }
    private static DirectoryGrant processDirectory(R8WordBuilder b,Root root,Label refused){
        var g=grant(b,root,refused);header(b,root,g,refused);constant(b,loadWord(b,g.retention(),88),KNOWN,refused);return g.directory();
    }
    @Override public DirectoryGrant actual(R8WordBuilder b,Root root,WorkerSlot slot,Label refused){
        var g=grant(b,root,refused);Reg gate=directoryLock(b,root.directory());Label bad=b.label("private-worker-receipt-admission-invalid"),ready=b.label("private-worker-receipt-admitted");
        acquire(b,gate);header(b,root,g,bad);constant(b,loadWord(b,g.retention(),88),KNOWN,bad);
        Reg index=b.literal(0),matches=b.literal(0),used=loadWord(b,g.retention(),80);Label loop=b.label("private-current-attachment"),next=b.label("private-current-attachment-next"),done=b.label("private-current-attachment-found");
        b.mark(loop);b.branchZero(ult(b,index,used),done);Reg row=checkedAdd(b,g.retention(),checkedAdd(b,b.literal(HEADER),checkedMultiply(b,index,EVENT,bad),bad),bad);
        b.branchZero(eq(b,loadWord(b,row,8),b.literal(ATTACH)),next);b.branchZero(eq(b,loadWord(b,row,16),b.literal(KNOWN)),next);
        b.branchZero(eq(b,loadWord(b,row,24),root.worker()),next);b.branchZero(eq(b,loadWord(b,row,32),root.workerGeneration()),next);
        equal(b,loadWord(b,row,72),slot.address(),bad);equal(b,loadWord(b,row,56),g.directory().identity(),bad);
        nonzero(b,loadWord(b,row,104),bad);equal(b,loadWord(b,slot.address(),0),g.directory().address(),bad);
        b.move(matches,add(b,matches,b.literal(1)));b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(loop);b.mark(done);constant(b,matches,1,bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(refused);b.mark(ready);return g.directory();
    }
    @Override public DirectoryGrant admittedProcess(R8WordBuilder b,Root root,WorkerSlot slot,Reg workerAdmission,Label refused){
        DirectoryGrant result=processDirectory(b,root,refused);nonzero(b,workerAdmission,refused);
        var ids=identities(b,root,4,refused);attachIdentity.put(b,ids.next(b,refused));detachIdentity.put(b,ids.next(b,refused));
        attachPublication.put(b,ids.next(b,refused));detachPublication.put(b,ids.next(b,refused));retirementEvidence.put(b,workerAdmission);return result;
    }
    @Override public Reg claimInitializationLocked(R8WordBuilder b,Handle handle,Label unknown){
        Root root=handle.root();var g=grant(b,root,unknown);extent(b,g,unknown);Reg base=g.retention(),start=Objects.requireNonNull(startupIdentity.get(b));
        for(long off=0;off<HEADER;off+=8)constant(b,loadWord(b,base,off),0,unknown);
        List<Reg> words=List.of(b.literal(MAGIC),b.literal(1),g.retentionBytes(),root.instance(),root.run(),root.generation(),root.authority(),g.directory().retentionAuthority(),g.directory().retentionCharge(),g.slots(),b.literal(0),b.literal(STARTED));
        for(int i=1;i<words.size();i++)b.storeWord(base,8L*i,words.get(i));physicalFence(b);b.storeWord(base,0,words.get(0));physicalFence(b);
        append(b,root,g,INITIALIZE,start,Objects.requireNonNull(retirementEvidence.get(b)),b.literal(0),b.literal(0),Objects.requireNonNull(startupPublication.get(b)),b.literal(0),unknown);return start;
    }
    @Override public Reg publishInitializationLocked(R8WordBuilder b,Handle handle,Reg start,Label unknown){
        var g=grant(b,handle.root(),unknown);R8NativePrivateReceipts.validateLocked(b,handle,unknown);
        Reg row=find(b,handle.root(),g,INITIALIZE,start,unknown);constant(b,loadWord(b,row,16),STARTED,unknown);constant(b,loadWord(b,g.retention(),88),STARTED,unknown);
        Reg publication=loadWord(b,row,104);nonzero(b,publication,unknown);
        b.storeWord(row,16,b.literal(KNOWN));physicalFence(b);b.storeWord(g.retention(),88,b.literal(KNOWN));physicalFence(b);return publication;
    }
    @Override public Reg claimAttachmentLocked(R8WordBuilder b,Handle handle,WorkerSlot slot,Label unknown){
        var g=grant(b,handle.root(),unknown);constant(b,loadWord(b,g.retention(),88),KNOWN,unknown);
        Reg start=Objects.requireNonNull(attachIdentity.get(b)),detach=Objects.requireNonNull(detachIdentity.get(b));constant(b,loadWord(b,slot.address(),0),0,unknown);
        append(b,handle.root(),g,ATTACH,start,Objects.requireNonNull(retirementEvidence.get(b)),slot.address(),detach,Objects.requireNonNull(attachPublication.get(b)),Objects.requireNonNull(detachPublication.get(b)),unknown);return start;
    }
    @Override public void publishAttachmentLocked(R8WordBuilder b,Handle handle,WorkerSlot slot,Reg start,Label unknown){
        var g=grant(b,handle.root(),unknown);Reg row=find(b,handle.root(),g,ATTACH,start,unknown);constant(b,loadWord(b,row,16),STARTED,unknown);
        equal(b,loadWord(b,row,72),slot.address(),unknown);equal(b,loadWord(b,slot.address(),0),handle.grant().address(),unknown);
        physicalFence(b);b.storeWord(row,16,b.literal(KNOWN));physicalFence(b);
    }
    @Override public Reg claimDetachmentLocked(R8WordBuilder b,Handle handle,WorkerSlot slot,Reg retirement,Label unknown){
        var g=grant(b,handle.root(),unknown);header(b,handle.root(),g,unknown);Reg index=b.literal(0),selected=b.literal(0),used=loadWord(b,g.retention(),80);
        Label loop=b.label("private-attachment-scan"),next=b.label("private-attachment-next"),done=b.label("private-attachment-selected");b.mark(loop);b.branchZero(ult(b,index,used),done);
        Reg row=checkedAdd(b,g.retention(),checkedAdd(b,b.literal(HEADER),checkedMultiply(b,index,EVENT,unknown),unknown),unknown);
        b.branchZero(eq(b,loadWord(b,row,8),b.literal(ATTACH)),next);b.branchZero(eq(b,loadWord(b,row,24),handle.root().worker()),next);b.branchZero(eq(b,loadWord(b,row,32),handle.root().workerGeneration()),next);
        equal(b,loadWord(b,row,72),slot.address(),unknown);constant(b,loadWord(b,row,16),KNOWN,unknown);constant(b,selected,0,unknown);b.move(selected,row);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(loop);b.mark(done);nonzero(b,selected,unknown);
        Reg detach=loadWord(b,selected,80);nonzero(b,detach,unknown);append(b,handle.root(),g,DETACH,detach,retirement,slot.address(),loadWord(b,selected,0),loadWord(b,selected,112),b.literal(0),unknown);
        b.storeWord(selected,16,b.literal(3));physicalFence(b);return detach;
    }
    @Override public void publishDetachmentLocked(R8WordBuilder b,Handle handle,WorkerSlot slot,Reg start,Label unknown){
        var g=grant(b,handle.root(),unknown);Reg row=find(b,handle.root(),g,DETACH,start,unknown);constant(b,loadWord(b,row,16),STARTED,unknown);
        equal(b,loadWord(b,row,72),slot.address(),unknown);constant(b,loadWord(b,slot.address(),0),0,unknown);physicalFence(b);b.storeWord(row,16,b.literal(KNOWN));physicalFence(b);
    }
    @Override public DirectoryGrant reserveGrowth(R8WordBuilder b,Root root,Handle previous,Reg capacity,Reg resource,Label unknown){throw unavailable("Actual target receipt growth grant absent from the installed mapping population");}
    @Override public Reg claimGrowthLocked(R8WordBuilder b,Handle previous,Handle next,Label unknown){throw unavailable("Actual admitted receipt growth grant unavailable");}
    @Override public Reg publishGrowthLocked(R8WordBuilder b,Handle previous,Handle next,Reg start,Label unknown){throw unavailable("Actual admitted receipt growth grant unavailable");}
    @Override public Reg releasePreviousTable(R8WordBuilder b,Handle previous,Handle next,Reg publication,Label unknown){throw unavailable("Actual prior receipt table retirement grant unavailable");}
    @Override public PhysicalAdmission admitPhysicalFrame(R8WordBuilder b,NativeContext caller,Root root,R8LegalIR.Operation operation,Candidate selected,R8NativePlanProducer.Call compiled,Reg plan,Admission admission,CallIdentity ids,Label refused){
        if(startup==null)throw unavailable("Actual private receipt endpoint has not been registered");
        var handle=startup.current(b,root,refused);
        var facts=R8NativeSemanticReceiptAdmission.observe(b,caller,root,handle,operation,selected,compiled,plan,admission,ids,refused);
        Reg retention=reserveTicketRetention(b,caller,root,ids,facts.sourceObservation(),refused);
        var pending=physicalPreparations.computeIfAbsent(b,ignored->new LinkedHashMap<>());
        if(pending.putIfAbsent(ids.ticket().register().name(),new PhysicalPreparation(facts,retention,ids,compiled))!=null)
            throw unavailable("Repeated native private frame reservation");
        return new PhysicalAdmission(retention,facts.stackGrant());
    }
    @Override public Calling call(R8WordBuilder b,NativeContext caller,Root root,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,Admission admission,Label refused){throw unavailable("Actual protected owner and loan frame reservation unavailable");}
    @Override public R8NativePrivateReceipts.Reservation outgoing(R8WordBuilder b,NativeContext caller,Root root,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,Calling actual,R8NativePrivateFrameStorage.Reservation physical,Reg plan,Admission admission,Label refused){
        var pending=physicalPreparations.get(b);
        var admitted=pending==null?null:pending.remove(prepared.actualTicket().register().name());
        if(physical==null||admitted==null||admitted.compiled().actual()!=selected.plan()||admission.operation()!=operation||actual!=physical.calling())
            throw unavailable("Actual protected outgoing call and physical allocation reservation unavailable");
        var facts=admitted.facts();var source=facts.source();
        equal(b,physical.beforeEffectObservation(),admitted.retention(),refused);
        equal(b,actual.ticket().ticket(),admitted.identities().ticket(),refused);
        equal(b,actual.ticket().reservation(),admitted.identities().resourceReservation(),refused);
        equal(b,physical.module(),facts.module(),refused);
        equal(b,source.actorScope(),actual.ticket().parentScope(),refused);
        var origin=new Source(SourceKind.SEMANTIC_CALL,source.authority(),facts.site(),source.frameSlot(),source.occurrenceSequence(),
                source.admissionOrdinal(),facts.sourceObservation(),facts.parentTicket(),physical.parentIdentity(),physical.parentLifetime());
        var callee=new Callee(selected.plan(),plan,facts.module(),facts.generation(),facts.cleanup(),facts.continuation(),b.literal(0));
        return new R8NativePrivateReceipts.Reservation(new Ticket(prepared.actualTicket(),physical.generation()),actual.ticket(),origin,callee,
                facts.stackGrant(),admitted.retention(),physical.backing());
    }
    /** Exact source-bound precharged root native adapter. The emitted function is still invoked through the ordinary protected CallPlan. */
    Calling prepareAdapter(R8WordBuilder b,Root root,R8NativePlanProducer.Call call,Reg plan,SourceKind kind,Reg sourceObservation,Label refused,Label unknown){
        if(startup==null)throw unavailable("Actual native receipt endpoint unavailable");
        long lifecyclePhase=verifyAdapterPlan(call.actual(),kind);
        FunctionEntry entry=call.actual().entry();
        boolean startupProtected=kind==SourceKind.ADMITTED_STARTUP_ENTRY&&R8NativeStartupBank.entryArguments(entry);
        if((!startupProtected&&entry.args().slots().stream().anyMatch(slot->!R8NativeFunctionTransport.plainType(entry.graph(),slot.type())))||entry.result().slots().stream().anyMatch(slot->!R8NativeFunctionTransport.plainType(entry.graph(),slot.type())))
            throw unavailable("Actual native adapter argument/result custody provider unavailable");
        Reg zero=b.literal(0);NativeContext caller=new NativeContext(root.context(),plan,zero,zero);
        var ids=R8NativePrivateFrameStorage.callIdentity(b,caller,root,refused);
        var facts=R8NativeAdapterReceiptAdmission.observe(b,caller,root,call,plan,kind,lifecyclePhase,sourceObservation,ids,refused);
        Reg retention=R8NativePrivatePhaseRetention.reserveAdapter(b,caller,root,grant(b,root,refused),ids,sourceObservation,kind,facts.observation(),
                identities(b,root,R8NativePrivatePhaseRetention.ticketBytes()/EVENT,refused),refused);
        var storage=R8NativePrivateFrameStorage.reserveAdapter(b,caller,root,entry,ids,retention,plan,facts.observation(),refused,unknown);
        var pending=adapterPreparations.computeIfAbsent(b,ignored->new LinkedHashMap<>());
        if(pending.putIfAbsent(ids.ticket().register().name(),new AdapterPreparation(root,call,plan,kind,sourceObservation,facts,retention,storage))!=null)
            throw unavailable("Repeated native adapter frame reservation");
        return storage.calling();
    }
    private long verifyAdapterPlan(FunctionCall call,SourceKind kind){
        store.verifyPresent(call.authority().source());Map<String,Object> actual=store.readJson(call.authority().source());
        boolean admitted=switch(kind){
            case ADMITTED_NATIVE_EXPORT,ADMITTED_STARTUP_ENTRY->"AIC.NativeRegisteredIncoming/1".equals(actual.get("schema"))
                    &&"COMPILE_PLAN".equals(actual.get("state"))
                    &&(kind==SourceKind.ADMITTED_NATIVE_EXPORT?"NATIVE_EXPORT_WRAPPER":"STARTUP").equals(actual.get("kind"))
                    &&call.authority().siteId().equals(actual.get("site_id"))
                    &&call.entry().function().id().equals(actual.get("function_id"))&&call.entry().ref().wire().equals(actual.get("function_entry_ref"));
            case ADMITTED_MODULE_LIFECYCLE->call.authority().siteId().equals(actual.get("occurrence_id"))
                    &&call.entry().function().id().equals(actual.get("function_id"))&&call.entry().function().signature().id().equals(actual.get("signature_id"))
                    &&Set.of("INIT","FINI").contains(actual.get("phase"));
            default->false;
        };
        if(!admitted)throw unavailable("Actual registered typed root adapter CallPlan source differs from selected source");
        return kind==SourceKind.ADMITTED_MODULE_LIFECYCLE?("INIT".equals(actual.get("phase"))?1:2):0;
    }
    private AdapterPreparation prepared(R8WordBuilder b,Reg ticket){
        var pending=adapterPreparations.get(b);var actual=pending==null?null:pending.get(ticket.register().name());
        if(actual==null)throw unavailable("Actual installed root adapter reservation unavailable");
        return actual;
    }
    @Override public R8NativePrivateReceipts.Reservation adapter(R8WordBuilder b,NativeContext caller,Root root,FunctionCall call,Calling actual,Reg plan,SourceKind kind,Reg observation,Label refused){
        var prepared=prepared(b,actual.ticket().ticket());var facts=prepared.facts();var physical=prepared.storage();
        if(prepared.compiled().actual()!=call||prepared.kind()!=kind||!physical.calling().equals(actual))
            throw unavailable("Actual root adapter and admitted backing differ");
        equal(b,root.context(),prepared.root().context(),refused);equal(b,plan,prepared.plan(),refused);
        equal(b,observation,prepared.sourceObservation(),refused);equal(b,physical.module(),facts.module(),refused);
        Reg zero=b.literal(0);FrameTicket frame=actual.ticket();
        var origin=new Source(kind,facts.authority(),facts.observation(),zero,zero,zero,observation,zero,physical.parentIdentity(),physical.parentLifetime());
        var callee=new Callee(call,plan,facts.module(),facts.generation(),facts.cleanup(),facts.continuation(),zero);
        return new R8NativePrivateReceipts.Reservation(new Ticket(frame.ticket(),physical.generation()),frame,origin,callee,facts.stackGrant(),prepared.retention(),physical.backing());
    }
    /** A fixed, copyable argument packet has no managed custody mutation. Both observations still
     * come from the exact reserved protected ticket phase log and are published under its existing gate. */
    FrameTicket startAdapter(R8WordBuilder b,NativeContext context,FrameTicket ticket,R8NativeCallBorrow.ArgumentReceipt receipt,Label unknown){
        var actual=prepared(b,ticket.ticket());Root root=actual.root();Handle handle=startup.current(b,root,unknown);
        equal(b,context.context(),root.context(),unknown);equal(b,context.plan(),actual.plan(),unknown);
        Reg gate=handle.gate();Label bad=b.label("adapter-argument-custody-unresolved"),ready=b.label("adapter-argument-custody-known");acquire(b,gate);
        Ticket selected=new Ticket(ticket.ticket(),actual.storage().generation());var g=grant(b,root,bad);
        Reg start=R8NativePrivatePhaseRetention.adapterArgumentObservationLocked(b,handle,g,context,selected,Phase.DEPTH_RESERVED,bad);
        receipt.observe(b,root.directory(),gate,true,start,bad);
        Reg committed=R8NativePrivatePhaseRetention.adapterArgumentObservationLocked(b,handle,g,context,selected,Phase.ARGUMENT_START,bad);
        receipt.observe(b,root.directory(),gate,false,committed,bad);
        Reg row=R8NativePrivateReceipts.observationRowLocked(b,handle,selected,bad);
        equal(b,R8NativePrivateReceipts.observationWord(b,row,"argument_start"),start,bad);
        equal(b,R8NativePrivateReceipts.observationWord(b,row,"argument_custody_committed"),committed,bad);
        equal(b,R8NativePrivateReceipts.observationWord(b,row,"phase"),R8NativePrivateReceipts.phaseValue(b,Phase.ARGUMENTS_COMMITTED),bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
        return new FrameTicket(ticket.ticket(),ticket.reservation(),start,committed,ticket.parentScope(),ticket.recipientScope(),ticket.recipientIdentity(),ticket.recipientLifetime(),ticket.parentDepth(),ticket.reservedBefore(),ticket.unknownHold());
    }
    record StartupStarted(FrameTicket ticket,List<R8NativeValueLowering.Slot> arguments){StartupStarted{arguments=List.copyOf(arguments);}}
    StartupStarted startStartupAdapter(R8WordBuilder b,NativeContext context,FrameTicket ticket,List<R8NativeValueLowering.Slot> arguments,R8NativeCallBorrow.ArgumentReceipt receipt,Label unknown){
        var actual=prepared(b,ticket.ticket());Root root=actual.root();FunctionEntry entry=actual.compiled().actual().entry();
        if(actual.kind()!=SourceKind.ADMITTED_STARTUP_ENTRY||!R8NativeStartupBank.entryArguments(entry))throw unavailable("Exact startup entry adapter required");
        long count=R8NativeStartupBank.protectedCount(entry);
        if(count==0)return new StartupStarted(startAdapter(b,context,ticket,receipt,unknown),arguments);
        R8NativeFrameAdmission.verifyRoot(b,context,root,unknown);
        equal(b,context.context(),root.context(),unknown);equal(b,context.plan(),actual.plan(),unknown);
        var scope=R8NativeActorLowering.privateFrameRows(b,context,unknown);equal(b,scope.activeScope(),ticket.parentScope(),unknown);
        var runtime=new R8NativeArenaAllocator.Runtime(context,R8NativeOperationGuardRoot.validatedArenaDirectory(b,context,unknown),root.actor(),scope.activeScope());
        var identities=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(count),unknown);
        Handle handle=startup.current(b,root,unknown);Reg gate=handle.gate();Label bad=b.label("startup-protected-argument-custody-unresolved"),ready=b.label("startup-protected-argument-custody-known");acquire(b,gate);
        var transfer=R8NativeStartupBank.prepareProtectedTransfer(b,root,ticket,entry,arguments,identities,bad);
        Ticket selected=new Ticket(ticket.ticket(),actual.storage().generation());var g=grant(b,root,bad);
        Reg start=R8NativePrivatePhaseRetention.adapterArgumentObservationLocked(b,handle,g,context,selected,Phase.DEPTH_RESERVED,bad);
        receipt.observe(b,root.directory(),gate,true,start,bad);
        R8NativeStartupBank.commitProtectedTransfer(b,root,ticket,transfer,bad);
        Reg committed=R8NativePrivatePhaseRetention.adapterArgumentObservationLocked(b,handle,g,context,selected,Phase.ARGUMENT_START,bad);
        receipt.observe(b,root.directory(),gate,false,committed,bad);
        Reg row=R8NativePrivateReceipts.observationRowLocked(b,handle,selected,bad);
        equal(b,R8NativePrivateReceipts.observationWord(b,row,"argument_start"),start,bad);equal(b,R8NativePrivateReceipts.observationWord(b,row,"argument_custody_committed"),committed,bad);
        equal(b,R8NativePrivateReceipts.observationWord(b,row,"phase"),R8NativePrivateReceipts.phaseValue(b,Phase.ARGUMENTS_COMMITTED),bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
        return new StartupStarted(new FrameTicket(ticket.ticket(),ticket.reservation(),start,committed,ticket.parentScope(),ticket.recipientScope(),ticket.recipientIdentity(),ticket.recipientLifetime(),ticket.parentDepth(),ticket.reservedBefore(),ticket.unknownHold()),transfer.arguments());
    }
    /** The wrapper may consume only the actual one-shot claimed terminal observation. */
    Reg observeAdapterReturn(R8WordBuilder b,Root root,FrameTicket ticket,Reg status,Label unknown){
        var actual=prepared(b,ticket.ticket());equal(b,root.context(),actual.root().context(),unknown);
        Handle handle=startup.current(b,root,unknown);Reg gate=handle.gate();Label bad=b.label("adapter-callee-terminal-unresolved"),ready=b.label("adapter-callee-terminal-observed");acquire(b,gate);
        Reg row=R8NativePrivateReceipts.observationRowLocked(b,handle,new Ticket(ticket.ticket(),actual.storage().generation()),bad);
        equal(b,R8NativePrivateReceipts.observationWord(b,row,"phase"),R8NativePrivateReceipts.phaseValue(b,Phase.CALLER_RECONCILE_PENDING),bad);
        equal(b,R8NativePrivateReceipts.observationWord(b,row,"terminal_status"),status,bad);
        Reg terminal=R8NativePrivateReceipts.observationWord(b,row,"callee_terminal");nonzero(b,terminal,bad);
        nonzero(b,R8NativePrivateReceipts.observationWord(b,row,"caller_claim"),bad);
        nonzero(b,R8NativePrivateReceipts.observationWord(b,row,"caller_reconciliation_start"),bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);return terminal;
    }
    /** Fixed-value caller reconciliation retains an exact readback of the claimed typed packet
     * before protected release starts. The source is a native boundary event, not a semantic step. */
    Reg finishAdapter(R8WordBuilder b,Root root,FrameTicket ticket,Reg origin,Reg expectedTerminal,Label unknown){
        var actual=prepared(b,ticket.ticket());equal(b,root.context(),actual.root().context(),unknown);
        Frames frames=actual.storage().calling().frames();var entry=actual.compiled().actual().entry();
        NativeContext context=new NativeContext(root.context(),actual.plan(),frames.arguments().address(),frames.result().address());
        var runtime=new R8NativeArenaAllocator.Runtime(context,R8NativeOperationGuardRoot.validatedArenaDirectory(b,context,unknown),root.actor(),ticket.parentScope());
        var events=R8NativeOperationEvents.reserveAdapterMemory(b,runtime,R8NativeOperationEvents.roots(b,context,unknown),root,actual.facts().observation(),1,unknown,unknown);
        var handle=startup.current(b,root,unknown);Reg gate=handle.gate();Label bad=b.label("adapter-return-reconciliation-unresolved"),ready=b.label("adapter-return-reconciled");acquire(b,gate);
        Reg row=R8NativePrivateReceipts.observationRowLocked(b,handle,new Ticket(ticket.ticket(),actual.storage().generation()),bad);
        equal(b,R8NativePrivateReceipts.observationWord(b,row,"phase"),R8NativePrivateReceipts.phaseValue(b,Phase.CALLER_RECONCILE_PENDING),bad);
        constant(b,R8NativePrivateReceipts.observationWord(b,row,"terminal_status"),0,bad);
        equal(b,R8NativePrivateReceipts.observationWord(b,row,"callee_terminal"),expectedTerminal,bad);nonzero(b,expectedTerminal,bad);
        equal(b,R8NativePrivateReceipts.observationWord(b,row,"terminal_origin"),origin,bad);
        Reg staged=R8NativePrivateReceipts.observationWord(b,row,"result_packet_staged");nonzero(b,staged,bad);
        var result=frames.result();var bitmap=frames.resultBitmap();
        R8NativeFrameAdmission.verifyBackingLocked(b,root,result,entry.result().totalBytes(),entry.result().alignment(),true,bad);
        if(bitmap!=null)R8NativeFrameAdmission.verifyBackingLocked(b,root,bitmap,entry.result().initBitmapBytes(),1,true,bad);
        var packet=R8NativeValueFrame.bindFrame(b,entry.result(),result.address(),root.instance(),result.space(),bitmap==null?result.space():bitmap.space(),bad);
        if(bitmap!=null)equal(b,packet.bitmap(),bitmap.address(),bad);else constant(b,packet.bitmap(),0,bad);
        var header=R8NativeValueFrame.readPacketHeader(b,packet,bad);equal(b,header.origin(),origin,bad);
        Reg event=R8NativeOperationEvents.memoryRow(b,events,bad),observation=loadWord(b,event,0);
        R8NativeOperationEvents.publishMemory(b,events,event,R8NativeOperationEvents.PRIVATE_ADAPTER_RECONCILIATION,
                List.of(ticket.ticket(),ticket.reservation(),expectedTerminal,staged,origin,result.allocation(),result.address(),
                        b.literal(entry.result().totalBytes()),header.kind(),header.typeIndex()),bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);return observation;
    }
    Reg reserveTicketRetention(R8WordBuilder b,NativeContext context,Root root,R8NativePrivateFrameStorage.CallIdentity ids,Reg sourceObservation,Label refused){
        return R8NativePrivatePhaseRetention.reserve(b,context,root,grant(b,root,refused),ids,sourceObservation,identities(b,root,R8NativePrivatePhaseRetention.ticketBytes()/EVENT,refused),refused);
    }
    @Override public EntryProof incoming(R8WordBuilder b,NativeContext received,Root root,FunctionEntry entry,EntryMaterial actual,Label refused){
        Handle handle=Objects.requireNonNull(startup,"Actual native receipt endpoint unavailable").current(b,root,refused);Reg gate=handle.gate();Label bad=b.label("private-entry-proof-unresolved"),ready=b.label("private-entry-proof-read");acquire(b,gate);
        EntryProof proof=R8NativePrivateReceipts.incomingProofLocked(b,handle,received,actual,entry,bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(refused);b.mark(ready);return proof;
    }
    @Override public PhaseEvidence phaseLocked(R8WordBuilder b,Handle handle,NativeContext context,Ticket ticket,Phase from,Phase to,Map<String,Reg> facts,Label unknown){return R8NativePrivatePhaseRetention.begin(b,handle,grant(b,handle.root(),unknown),context,ticket,from,to,facts,this,unknown);}
    @Override public PhaseEvidence unknownLocked(R8WordBuilder b,Handle handle,NativeContext context,Ticket ticket,Reg prior,Label unknown){return R8NativePrivatePhaseRetention.unknown(b,handle,grant(b,handle.root(),unknown),context,ticket,prior,unknown);}
    @Override public void reservationLocked(R8WordBuilder b,Handle handle,R8NativePrivateReceipts.Reservation actual,Label refused){R8NativePrivatePhaseRetention.bindLocked(b,handle,grant(b,handle.root(),refused),actual,refused);}
    @Override public void entryLocked(R8WordBuilder b,Handle handle,Ticket ticket,EntryProof actual,Label unknown){R8NativePrivatePhaseRetention.checkIncomingLocked(b,handle,grant(b,handle.root(),unknown),ticket,actual,unknown);}
    @Override public void transitionLocked(R8WordBuilder b,Handle handle,Ticket ticket,Phase from,Phase to,Reg observation,Map<String,Reg> observed,Label unknown){R8NativePrivatePhaseRetention.transitionLocked(b,handle,grant(b,handle.root(),unknown),ticket,from,to,observation,observed,unknown);}
    @Override public void holdUnknownLocked(R8WordBuilder b,Handle handle,Ticket ticket,Reg prior,Reg observation,Map<String,Reg> observed,Label unknown){R8NativePrivatePhaseRetention.holdLocked(b,handle,grant(b,handle.root(),unknown),ticket,prior,observation,observed,unknown);}
    @Override public void roleReleaseLocked(R8WordBuilder b,Handle handle,Ticket ticket,Role role,Reg observation,Label unknown){R8NativePrivatePhaseRetention.releaseLocked(b,handle,grant(b,handle.root(),unknown),ticket,role,observation,unknown);}
    @Override public Reg releaseRole(R8WordBuilder b,NativeContext context,Root root,Ticket ticket,RoleBacking role,Label unknown){
        var actual=prepared(b,ticket.id());
        if(!actual.storage().backing().contains(role))throw unavailable("Actual installed adapter release role differs from its reservation");
        equal(b,root.context(),actual.root().context(),unknown);equal(b,ticket.generation(),actual.storage().generation(),unknown);
        return R8NativePrivateFrameStorage.releaseAdapterRole(b,context,root,role,actual.facts().observation(),unknown);
    }
}
