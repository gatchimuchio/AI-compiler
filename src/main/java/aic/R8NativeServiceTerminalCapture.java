package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeHelperPlans.FrameShape;
import aic.R8NativeServiceTerminalRegistry.*;
import aic.R8NativeServiceTerminalStatePublisher.Occurrence;
import aic.R8NativeServiceTerminalStatePublisher.Phase;
import aic.R8NativeValueFrame.FrameAccess;
import aic.R8NativeValueLowering.Slot;
import java.util.*;
import static aic.R8NativeGuardLowering.*;
import static aic.R8NativeServiceTerminalRegistry.*;

/** Actual non-owning typed value capture in the previously reserved D19/native evidence custody. */
final class R8NativeServiceTerminalCapture {
    private R8NativeServiceTerminalCapture(){}
    /** The real retention authority supplies this registered backing. No address is synthesized from an observation ID. */
    record Material(Region frame,Region bitmap,Reg retentionTicket,Reg captureReservation,Reg immutableEvidenceIdentity,boolean initialized){
        Material{for(Object value:List.of(frame,bitmap,retentionTicket,captureReservation,immutableEvidenceIdentity))Objects.requireNonNull(value);}
    }
    record Captured(Reg bindingReceipt,Reg actualObservation,Reg immutableEvidenceIdentity){
        Captured{for(Reg value:List.of(bindingReceipt,actualObservation,immutableEvidenceIdentity))Objects.requireNonNull(value);}
    }
    interface Authority {
        /** Resolve the actual pre-action retention reservation, non-owning frame, bitmap and independently pinned descriptor data. */
        Material actualLocked(R8WordBuilder b,Occurrence source,Locked locked,Slot assembled,Label unresolved);
        /** Verify prior physical custody, zero/fresh state, non-aliasing and exact admitted typed-content source proofs. */
        void verifyNonOwningCaptureLocked(R8WordBuilder b,Occurrence source,Locked locked,Material material,Slot assembled,Label unresolved);
        /** Observes actual written data, including any previously captured immutable bytes/string/descriptor sources. */
        Captured observeReadbackLocked(R8WordBuilder b,Occurrence source,Locked locked,Material material,FrameAccess frame,Slot readback,Label unresolved);
    }

    static Captured capture(R8WordBuilder b,Occurrence source,Authority actual,Reg claimBinding,Reg event,Slot assembled,Label unresolved){
        Objects.requireNonNull(actual);Objects.requireNonNull(assembled);Root root=source.root();FrameShape shape=source.prepared().context().helper().result();
        if(shape.slots().size()!=1||shape.initBitmapBytes()<=0)throw invalid("Actual terminal capture requires exact EffectOutcome frame with initialization bitmap");
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("terminal-typed-capture-invalid"),done=b.label("terminal-typed-capture-observed");acquire(b,gate);
        Locked locked=lookupLocked(b,root,source.prepared(),source.provider(),source.authority(),source.current(),source.source(),source.ticket(),Phase.CLAIMED.name(),bad);
        equal(b,locked.ticket().get("consumer_claim_receipt_id"),claimBinding,bad);constant(b,locked.ticket().get("typed_projection_capture_receipt_id"),0,bad);
        constant(b,locked.ticket().get("publication_kind"),0,bad);constant(b,locked.ticket().get("result_publication_receipt_id"),0,bad);constant(b,locked.ticket().get("suppression_receipt_id"),0,bad);
        receiptLocked(b,root,source.prepared(),source.provider(),source.authority(),source.ticket(),locked,claimBinding,"CONSUMER_CLAIM",event,bad);
        receiptLocked(b,root,source.prepared(),source.provider(),source.authority(),source.ticket(),locked,source.authority().eventIdentityReceiptLocked(b,root,source.ticket(),event,bad),"EVENT_IDENTITY_PUBLICATION",event,bad);
        Material material=Objects.requireNonNull(actual.actualLocked(b,source,locked,assembled,bad));equal(b,material.retentionTicket(),source.ticket().retentionTicket(),bad);
        nonzero(b,material.captureReservation(),bad);nonzero(b,material.immutableEvidenceIdentity(),bad);
        verifyAdmittedRegionLocked(b,root,material.frame(),b.literal(shape.totalBytes()),shape.alignment(),bad);
        verifyAdmittedRegionLocked(b,root,material.bitmap(),b.literal(shape.initBitmapBytes()),1,bad);
        for(Region region:List.of(material.frame(),material.bitmap()))constant(b,and(b,region.rights(),b.literal(3)),3,bad);
        disjoint(b,material.frame(),material.bitmap(),bad);
        // All capture writes must be independent of the protected terminal records and previously reserved roles.
        for(int i=1;i<=10;i++)checkRoleDisjoint(b,source,locked,i,material,event,bad);
        for(Region region:List.of(material.frame(),material.bitmap())){
            disjointBounds(b,region,root.services(),b.literal(R8NativeServiceTerminalGeometry.layout("directory").bytes()),bad);
            disjointBounds(b,region,locked.directory().get("provider_base"),locked.directory().get("provider_extent"),bad);
            disjointBounds(b,region,locked.provider().get("ticket_base"),locked.provider().get("ticket_extent"),bad);
            disjointBounds(b,region,locked.provider().get("receipt_base"),locked.provider().get("receipt_extent"),bad);
            Region provider=Objects.requireNonNull(source.authority().backingLocked(b,root,"PROVIDER_ROOT",locked.provider().get("provider_root_backing_receipt"),bad));
            equal(b,provider.allocation(),locked.provider().get("provider_root_allocation_id"),bad);equal(b,provider.generation(),locked.provider().get("provider_root_generation"),bad);equal(b,provider.offset(),locked.provider().get("provider_root_offset"),bad);verifyAdmittedRegionLocked(b,root,provider,locked.provider().get("provider_root_extent"),8,bad);disjoint(b,region,provider,bad);
        }
        actual.verifyNonOwningCaptureLocked(b,source,locked,material,assembled,bad);
        R8NativeValueFrame.validateCanonicalInactiveRegisters(b,source.prepared().context().accepted().graph(),shape,List.of(assembled),bad);
        FrameAccess frame;if(material.initialized()){
            frame=R8NativeValueFrame.bindFrame(b,shape,material.frame().address(),root.instance(),material.frame().space(),material.bitmap().space(),bad);equal(b,frame.bitmap(),material.bitmap().address(),bad);R8NativeValueFrame.requireEmpty(b,frame,bad);
        }else{
            virgin(b,material.frame(),bad);virgin(b,material.bitmap(),bad);
            frame=R8NativeValueFrame.initializeFrame(b,shape,material.frame().address(),material.bitmap().address(),root.instance(),material.frame().space(),material.bitmap().space(),bad);
        }
        R8NativeValueFrame.storeFrame(b,source.prepared().context().accepted().graph(),frame,List.of(assembled),bad);physicalFence(b);
        FrameAccess observed=R8NativeValueFrame.bindFrame(b,shape,material.frame().address(),root.instance(),material.frame().space(),material.bitmap().space(),bad);equal(b,observed.bitmap(),material.bitmap().address(),bad);
        Slot readback=R8NativeValueFrame.loadFrame(b,source.prepared().context().accepted().graph(),observed,bad).get(0);
        if(readback.type()!=assembled.type()||!readback.pieces().equals(assembled.pieces()))throw invalid("Actual terminal capture readback lost typed source geometry");
        for(int i=0;i<readback.registers().size();i++)equal(b,readback.registers().get(i),assembled.registers().get(i),bad);
        Captured captured=Objects.requireNonNull(actual.observeReadbackLocked(b,source,locked,material,observed,readback,bad));
        equal(b,captured.immutableEvidenceIdentity(),material.immutableEvidenceIdentity(),bad);nonzero(b,captured.actualObservation(),bad);
        // The independent registrar may have published a new receipt-table row. Re-resolve generation and used extent before lookup.
        Locked retained=lookupLocked(b,root,source.prepared(),source.provider(),source.authority(),source.current(),source.source(),source.ticket(),Phase.CLAIMED.name(),bad);
        equal(b,retained.ticket().get("consumer_claim_receipt_id"),claimBinding,bad);constant(b,retained.ticket().get("typed_projection_capture_receipt_id"),0,bad);
        Receipt proof=receiptLocked(b,root,source.prepared(),source.provider(),source.authority(),source.ticket(),retained,captured.bindingReceipt(),"TYPED_PROJECTION_CAPTURE",event,bad);
        equal(b,proof.get("actual_observation_identity"),captured.actualObservation(),bad);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);return captured;
    }
    private static void checkRoleDisjoint(R8WordBuilder b,Occurrence source,Locked locked,int ordinal,Material capture,Reg event,Label bad){
        Fields tuple=R8NativeServiceTerminalRegistry.role(b,locked,ordinal,bad);Label absent=b.label("terminal-capture-role-not-assigned"),released=b.label("terminal-capture-role-released"),done=b.label("terminal-capture-role-disjoint");
        atMost(b,tuple.get("present"),b.literal(1),bad);if(ordinal<=4)constant(b,tuple.get("present"),1,bad);else b.branchZero(tuple.get("present"),absent);
        // Only an independently observed completed early release is safe to omit. Intent/unknown never means disjoint.
        if(ordinal<=6)constant(b,tuple.get("release_state"),0,bad);else b.branchZero(eq(b,tuple.get("release_state"),b.literal(0)),released);
        String name=switch(ordinal){case 1->"CONTROL_FRAME";case 2->"CONTROL_BITMAP";case 3->"EVIDENCE_FRAME";case 4->"EVIDENCE_BITMAP";case 5->"CARRIER_FRAME";case 6->"CARRIER_BITMAP";case 7->"OBSERVER_ARGS";case 8->"OBSERVER_ARGS_BITMAP";case 9->"OBSERVER_RESULT";case 10->"OBSERVER_RESULT_BITMAP";default->throw invalid("Actual terminal capture role outside adopted population");};
        receiptLocked(b,source.root(),source.prepared(),source.provider(),source.authority(),source.ticket(),locked,tuple.get("backing_receipt_id"),"ROLE_BACKING_ADMISSION",event,bad);
        Region region=Objects.requireNonNull(source.authority().backingLocked(b,source.root(),name,tuple.get("backing_receipt_id"),bad));
        equal(b,region.receipt(),tuple.get("backing_receipt_id"),bad);equal(b,region.allocation(),tuple.get("allocation_id"),bad);equal(b,region.generation(),tuple.get("allocation_generation"),bad);equal(b,region.offset(),tuple.get("subrange_offset"),bad);equal(b,region.extent(),tuple.get("extent_bytes"),bad);equal(b,region.charge(),tuple.get("charge_id"),bad);
        equal(b,region.owner(),tuple.get("owner_actor"),bad);equal(b,region.scope(),tuple.get("owner_scope"),bad);equal(b,region.scopeIdentity(),tuple.get("scope_identity"),bad);equal(b,region.lifetime(),tuple.get("lifetime_id"),bad);equal(b,region.rights(),tuple.get("required_rights"),bad);constant(b,tuple.get("space_code"),region.space().equals("HEAP")?1:2,bad);
        verifyAdmittedRegionLocked(b,source.root(),region,tuple.get("extent_bytes"),1,bad);disjoint(b,capture.frame(),region,bad);disjoint(b,capture.bitmap(),region,bad);b.jump(done);
        b.mark(released);if(ordinal<=6)b.jump(bad);else{constant(b,tuple.get("release_state"),2,bad);Reg intent=tuple.get("release_intent_receipt_id"),observed=tuple.get("release_observed_receipt_id");require(b,not(b,eq(b,intent,observed)),bad);
            receiptLocked(b,source.root(),source.prepared(),source.provider(),source.authority(),source.ticket(),locked,intent,"ROLE_RELEASE_INTENT_OR_OBSERVATION",event,bad);receiptLocked(b,source.root(),source.prepared(),source.provider(),source.authority(),source.ticket(),locked,observed,"ROLE_RELEASE_INTENT_OR_OBSERVATION",event,bad);b.jump(done);}
        b.mark(absent);if(ordinal<=4)b.jump(bad);else absentRole(b,locked,ordinal,bad);b.mark(done);
    }
    private static void disjointBounds(R8WordBuilder b,Region region,Reg base,Reg extent,Label bad){Reg end=checkedAdd(b,region.address(),region.extent(),bad),other=checkedAdd(b,base,extent,bad);constant(b,and(b,ult(b,region.address(),other),ult(b,base,end)),0,bad);}
    private static void virgin(R8WordBuilder b,Region region,Label bad){
        Reg offset=b.fresh("terminal-capture-virgin-offset");b.literal(offset,0);Label loop=b.label("terminal-capture-virgin-read"),done=b.label("terminal-capture-virgin-confirmed");
        b.mark(loop);b.branchZero(ult(b,offset,region.extent()),done);constant(b,loadByte(b,add(b,region.address(),offset),0),0,bad);b.binary("ADD",offset,offset,b.literal(1));b.jump(loop);b.mark(done);
    }
}
