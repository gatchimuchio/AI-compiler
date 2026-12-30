package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorLowering.IdentityCurrent;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeHelperPlans.FrameShape;
import aic.R8NativeServiceTerminalGeometry.Prepared;
import aic.R8NativeServiceTerminalReceipt.Snapshot;
import aic.R8NativeServiceTerminalRegistry.*;
import aic.R8NativeValueFrame.FrameAccess;
import aic.R8NativeValueLowering.Slot;
import java.util.*;
import static aic.R8NativeGuardLowering.*;
import static aic.R8NativeServiceTerminalRegistry.*;

/** Provider-side protected writes of the adopted terminal phases; actual installed observation sources remain authoritative. */
final class R8NativeServiceTerminalStatePublisher {
    private static final String TICKET="ticket_row";
    private R8NativeServiceTerminalStatePublisher(){}
    enum Phase {RESERVED,START_INTENT,START_OBSERVED,TERMINAL_PREPARED,TERMINAL_COMMITTED,CLAIMED,PUBLICATION_PENDING,RESULT_PUBLISHED,NO_EXECUTABLE_PUBLICATION,DURABLY_RETAINED,RELEASE_PENDING,RETIRED,UNKNOWN_HELD}
    /** Methods ending Locked resolve already available protected observations, never initiate an effect or wait for external evidence. */
    interface Authority extends PhysicalRegistry {
        void verifyStartIntentLocked(R8WordBuilder b,Occurrence source,Locked locked,Reg actualGuardIntent,Label unresolved);
        void verifyTerminalSourceLocked(R8WordBuilder b,Occurrence source,Locked locked,Fields actual,Reg actualSourceReceipt,Label unresolved);
        /** Resolve the independently reserved receipt ID and coherent-frame publication authority before the first staged write. */
        void verifyCommitReservationLocked(R8WordBuilder b,Occurrence source,Locked locked,Reg actualCommitReservation,Reg reservedCommitBinding,Label unresolved);
        void verifyCommitReadbackLocked(R8WordBuilder b,Occurrence source,Locked locked,FrameAccess evidence,Fields actual,Receipt commit,Label unresolved);
        void verifyClaimLocked(R8WordBuilder b,Occurrence source,Locked locked,Receipt claim,Label unresolved);
        void verifyPublicationIntentLocked(R8WordBuilder b,Occurrence source,Locked locked,Receipt claim,Receipt capture,Receipt intent,Label unresolved);
        void verifyPublishedBackingLocked(R8WordBuilder b,Occurrence source,Locked locked,FrameAccess published,Label unresolved);
        void verifyVisibilityLocked(R8WordBuilder b,Occurrence source,Locked locked,Fields actual,Receipt visibility,int publicationKind,FrameAccess published,List<Slot> publishedReadback,Label unresolved);
        void verifyDurableAckLocked(R8WordBuilder b,Occurrence source,Locked locked,Receipt ack,Receipt serviceObservation,Reg actualAck,Label unresolved);
        void verifyReleaseAdmissionLocked(R8WordBuilder b,Occurrence source,Locked locked,Receipt ack,Label unresolved);
        void verifyRoleReleaseIntentLocked(R8WordBuilder b,Occurrence source,Locked locked,int role,Fields backing,Receipt intent,Label unresolved);
        void verifyRoleReleaseObservedLocked(R8WordBuilder b,Occurrence source,Locked locked,int role,Fields backing,Receipt intent,Receipt observation,Reg chargeRelease,Label unresolved);
        void verifyControlClosureLocked(R8WordBuilder b,Occurrence source,Locked locked,Label unresolved);
        void verifyRetirementLocked(R8WordBuilder b,Occurrence source,Locked locked,Receipt retirement,Label unresolved);
        void verifyUnknownLocked(R8WordBuilder b,Occurrence source,Locked locked,Reg actualObservation,Reg rawCapture,Label unresolved);
    }
    record Occurrence(Root root,Prepared prepared,Provider provider,IdentityCurrent current,Snapshot source,Authority authority){
        Occurrence{for(Object value:List.of(root,prepared,provider,current,source,authority))Objects.requireNonNull(value);if(source.terminalTicket()==null)throw invalid("Actual terminal publisher lacks adopted pre-reserved source ticket");}
        Ticket ticket(){return source.terminalTicket();}
    }
    /** Actual source words from the installed terminal observer and a reserved future commit receipt identity. */
    record Candidate(Fields evidence,Reg sourceReceipt,Reg commitReservation,Reg commitBinding){
        Candidate{for(Object value:List.of(evidence,sourceReceipt,commitReservation,commitBinding))Objects.requireNonNull(value);}
    }
    private record Frames(Region controlRegion,Region controlBitmap,Region evidenceRegion,Region evidenceBitmap,FrameAccess control,FrameAccess evidence,Fields controlWords){}

    static void startIntent(R8WordBuilder b,Occurrence source,Reg actualGuardIntent,Label unresolved){
        Reg gate=directoryLock(b,source.root().directory());Label bad=b.label("terminal-start-intent-unavailable"),done=b.label("terminal-start-intent-published");acquire(b,gate);
        Locked locked=locked(b,source,Phase.RESERVED,bad);Frames frames=frames(b,source,locked,bad);
        nonzero(b,actualGuardIntent,bad);source.authority().verifyStartIntentLocked(b,source,locked,actualGuardIntent,bad);
        constant(b,frames.controlWords().get("start_observation_id"),0,bad);publishPhase(b,source,locked,frames,Phase.START_INTENT,bad);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
    }
    static void startObserved(R8WordBuilder b,Occurrence source,Reg actualStartReceipt,Label unresolved){
        Reg gate=directoryLock(b,source.root().directory());Label bad=b.label("terminal-start-observation-invalid"),done=b.label("terminal-start-observed-published");acquire(b,gate);
        Locked locked=locked(b,source,Phase.START_INTENT,bad);Frames frames=frames(b,source,locked,bad);
        constant(b,frames.controlWords().get("start_observation_id"),0,bad);
        receipt(b,source,locked,actualStartReceipt,"START",null,bad);
        writeControl(b,source,frames,"start_observation_id",actualStartReceipt,bad);publishPhase(b,source,locked,frames,Phase.START_OBSERVED,bad);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
    }
    /** A coherent candidate is staged once. Its reserved commit ID is not yet an observed terminal commit receipt. */
    static void prepareTerminal(R8WordBuilder b,Occurrence source,Phase actualPrior,Candidate candidate,Label unresolved){
        if(!Set.of(Phase.RESERVED,Phase.START_INTENT,Phase.START_OBSERVED).contains(actualPrior))throw invalid("Unadmitted native service terminal preparation transition");
        Reg gate=directoryLock(b,source.root().directory());Label bad=b.label("terminal-prepare-invalid"),done=b.label("terminal-prepared-published");acquire(b,gate);
        Locked locked=locked(b,source,actualPrior,bad);Frames frames=frames(b,source,locked,bad);Fields actual=candidate.evidence();
        verifyCandidateFields(b,source,locked,frames,actual,candidate,actualPrior,bad);
        source.authority().verifyTerminalSourceLocked(b,source,locked,actual,candidate.sourceReceipt(),bad);
        source.authority().verifyCommitReservationLocked(b,source,locked,candidate.commitReservation(),candidate.commitBinding(),bad);
        List<Slot> slots=wordSlots(source.prepared().evidence(),actual);R8NativeValueFrame.storeFrame(b,source.prepared().context().accepted().graph(),frames.evidence(),slots,bad);
        Fields readback=readWords(b,source,frames.evidence(),bad);compare(b,actual,readback,bad);physicalFence(b);
        setTicket(b,locked,"transition_observation_id",actual.get("terminal_observation_id"),bad);setTicket(b,locked,"terminal_receipt_id",actual.get("terminal_receipt_id"),bad);
        writeControl(b,source,frames,"transition_observation_id",actual.get("terminal_observation_id"),bad);writeControl(b,source,frames,"terminal_receipt_id",actual.get("terminal_receipt_id"),bad);
        publishPhase(b,source,locked,frames,Phase.TERMINAL_PREPARED,bad);release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
    }
    /** The actual commit receipt must already have been independently observed after full frame readback. */
    static void commitTerminal(R8WordBuilder b,Occurrence source,Candidate candidate,Reg actualCommitReceipt,Label unresolved){
        Reg gate=directoryLock(b,source.root().directory());Label bad=b.label("terminal-commit-invalid"),done=b.label("terminal-committed-published");acquire(b,gate);
        Locked locked=locked(b,source,Phase.TERMINAL_PREPARED,bad);Frames frames=frames(b,source,locked,bad);Fields actual=readWords(b,source,frames.evidence(),bad);
        compare(b,candidate.evidence(),actual,bad);equal(b,candidate.commitBinding(),actualCommitReceipt,bad);equal(b,actual.get("provider_terminal_commit_receipt_id"),actualCommitReceipt,bad);
        equal(b,locked.ticket().get("terminal_receipt_id"),actual.get("terminal_receipt_id"),bad);equal(b,locked.ticket().get("transition_observation_id"),actual.get("terminal_observation_id"),bad);
        Receipt committed=receipt(b,source,locked,actualCommitReceipt,"TERMINAL_COMMIT",actual.get("effect_event_id"),bad);
        source.authority().verifyCommitReadbackLocked(b,source,locked,frames.evidence(),actual,committed,bad);
        setTicket(b,locked,"terminal_commit_receipt_id",actualCommitReceipt,bad);writeControl(b,source,frames,"terminal_commit_receipt_id",actualCommitReceipt,bad);
        publishPhase(b,source,locked,frames,Phase.TERMINAL_COMMITTED,bad);release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
    }
    /** Claim cannot be repeated and never records a result visibility fact. */
    static void claim(R8WordBuilder b,Occurrence source,Reg actualClaim,Label unresolved){
        Reg gate=directoryLock(b,source.root().directory());Label bad=b.label("terminal-consumer-claim-invalid"),done=b.label("terminal-consumer-claimed");acquire(b,gate);
        Locked locked=locked(b,source,Phase.TERMINAL_COMMITTED,bad);Frames frames=frames(b,source,locked,bad);Reg event=readWords(b,source,frames.evidence(),bad).get("effect_event_id");
        for(String name:List.of("consumer_claim_receipt_id","typed_projection_capture_receipt_id","publication_kind","result_publication_receipt_id","suppression_receipt_id"))constant(b,locked.ticket().get(name),0,bad);
        Receipt claim=receipt(b,source,locked,actualClaim,"CONSUMER_CLAIM",event,bad);source.authority().verifyClaimLocked(b,source,locked,claim,bad);
        setTicket(b,locked,"consumer_claim_receipt_id",actualClaim,bad);writeControl(b,source,frames,"consumer_claim_receipt_id",actualClaim,bad);publishPhase(b,source,locked,frames,Phase.CLAIMED,bad);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
    }
    static void publicationIntent(R8WordBuilder b,Occurrence source,Reg actualClaim,Reg actualProjectionCapture,Reg actualIntent,Label unresolved){
        Reg gate=directoryLock(b,source.root().directory());Label bad=b.label("terminal-publication-intent-invalid"),done=b.label("terminal-publication-intent-observed");acquire(b,gate);
        Locked locked=locked(b,source,Phase.CLAIMED,bad);Frames frames=frames(b,source,locked,bad);Reg event=readWords(b,source,frames.evidence(),bad).get("effect_event_id");
        equal(b,locked.ticket().get("consumer_claim_receipt_id"),actualClaim,bad);constant(b,locked.ticket().get("typed_projection_capture_receipt_id"),0,bad);
        constant(b,locked.ticket().get("publication_kind"),0,bad);constant(b,locked.ticket().get("result_publication_receipt_id"),0,bad);constant(b,locked.ticket().get("suppression_receipt_id"),0,bad);
        Receipt claim=receipt(b,source,locked,actualClaim,"CONSUMER_CLAIM",event,bad),capture=receipt(b,source,locked,actualProjectionCapture,"TYPED_PROJECTION_CAPTURE",event,bad),intent=receipt(b,source,locked,actualIntent,"PUBLICATION_INTENT",event,bad);
        source.authority().verifyPublicationIntentLocked(b,source,locked,claim,capture,intent,bad);
        setTicket(b,locked,"typed_projection_capture_receipt_id",actualProjectionCapture,bad);writeControl(b,source,frames,"projection_capture_receipt_id",actualProjectionCapture,bad);publishPhase(b,source,locked,frames,Phase.PUBLICATION_PENDING,bad);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
    }
    /** Physical result bytes and bitmap have already been stored. Independently read them before publishing visibility. */
    static void publicationObserved(R8WordBuilder b,Occurrence source,Reg actualIntent,Reg actualPublication,int publicationKind,FrameAccess published,List<Slot> staged,Label unresolved){
        if(!Set.of(1,2).contains(publicationKind)||published.shape()!=source.prepared().context().helper().result())throw invalid("Actual native result visibility kind or frame differs");
        Reg gate=directoryLock(b,source.root().directory());Label bad=b.label("terminal-publication-observation-invalid"),done=b.label("terminal-publication-observed");acquire(b,gate);
        Locked locked=locked(b,source,Phase.PUBLICATION_PENDING,bad);Frames frames=frames(b,source,locked,bad);Fields actual=readWords(b,source,frames.evidence(),bad);Reg event=actual.get("effect_event_id");
        Receipt claim=receipt(b,source,locked,locked.ticket().get("consumer_claim_receipt_id"),"CONSUMER_CLAIM",event,bad),capture=receipt(b,source,locked,locked.ticket().get("typed_projection_capture_receipt_id"),"TYPED_PROJECTION_CAPTURE",event,bad),intent=receipt(b,source,locked,actualIntent,"PUBLICATION_INTENT",event,bad);
        source.authority().verifyPublicationIntentLocked(b,source,locked,claim,capture,intent,bad);
        constant(b,locked.ticket().get("publication_kind"),0,bad);constant(b,locked.ticket().get("result_publication_receipt_id"),0,bad);constant(b,locked.ticket().get("suppression_receipt_id"),0,bad);
        if(publicationKind==2)constant(b,actual.get("outcome_tag"),4,bad);else require(b,not(b,eq(b,actual.get("outcome_tag"),b.literal(4))),bad);
        source.authority().verifyPublishedBackingLocked(b,source,locked,published,bad);
        List<Slot> readback=R8NativeValueFrame.loadFrame(b,source.prepared().context().accepted().graph(),published,bad);compareSlots(b,readback,staged,bad);
        Receipt publication=receipt(b,source,locked,actualPublication,"PUBLICATION",event,bad);source.authority().verifyVisibilityLocked(b,source,locked,actual,publication,publicationKind,published,readback,bad);
        setTicket(b,locked,"publication_kind",b.literal(publicationKind),bad);writeControl(b,source,frames,"publication_kind",b.literal(publicationKind),bad);
        setTicket(b,locked,"result_publication_receipt_id",actualPublication,bad);writeControl(b,source,frames,"result_publication_receipt_id",actualPublication,bad);publishPhase(b,source,locked,frames,Phase.RESULT_PUBLISHED,bad);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
    }
    /** Suppression is a positive independently observed no-publication disposition, never inferred from an error. */
    static void suppressionObserved(R8WordBuilder b,Occurrence source,Phase prior,Reg actualSuppression,Reg actualCapture,Label unresolved){
        if(!Set.of(Phase.TERMINAL_COMMITTED,Phase.CLAIMED,Phase.PUBLICATION_PENDING).contains(prior))throw invalid("Unadmitted terminal suppression phase");
        Reg gate=directoryLock(b,source.root().directory());Label bad=b.label("terminal-suppression-observation-invalid"),done=b.label("terminal-suppression-observed");acquire(b,gate);
        Locked locked=locked(b,source,prior,bad);Frames frames=frames(b,source,locked,bad);Fields actual=readWords(b,source,frames.evidence(),bad);Reg event=actual.get("effect_event_id");
        constant(b,locked.ticket().get("publication_kind"),0,bad);constant(b,locked.ticket().get("result_publication_receipt_id"),0,bad);constant(b,locked.ticket().get("suppression_receipt_id"),0,bad);
        Reg priorCapture=locked.ticket().get("typed_projection_capture_receipt_id");Label fresh=b.label("terminal-suppression-capture-fresh");b.branchZero(priorCapture,fresh);equal(b,priorCapture,actualCapture,bad);b.mark(fresh);
        receipt(b,source,locked,actualCapture,"TYPED_PROJECTION_CAPTURE",event,bad);Receipt suppression=receipt(b,source,locked,actualSuppression,"SUPPRESSION",event,bad);
        source.authority().verifyVisibilityLocked(b,source,locked,actual,suppression,3,null,List.of(),bad);
        setTicket(b,locked,"typed_projection_capture_receipt_id",actualCapture,bad);writeControl(b,source,frames,"projection_capture_receipt_id",actualCapture,bad);
        setTicket(b,locked,"publication_kind",b.literal(3),bad);writeControl(b,source,frames,"publication_kind",b.literal(3),bad);
        setTicket(b,locked,"suppression_receipt_id",actualSuppression,bad);writeControl(b,source,frames,"suppression_receipt_id",actualSuppression,bad);publishPhase(b,source,locked,frames,Phase.NO_EXECUTABLE_PUBLICATION,bad);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
    }
    static void durableAck(R8WordBuilder b,Occurrence source,Phase prior,Reg actualAck,Reg ackBinding,Reg serviceObservationBinding,Label unresolved){
        if(!Set.of(Phase.RESULT_PUBLISHED,Phase.NO_EXECUTABLE_PUBLICATION).contains(prior))throw invalid("Actual durable acknowledgement cannot precede visibility or suppression proof");
        Reg gate=directoryLock(b,source.root().directory());Label bad=b.label("terminal-durable-ack-invalid"),done=b.label("terminal-durable-ack-observed");acquire(b,gate);
        Locked locked=locked(b,source,prior,bad);Frames frames=frames(b,source,locked,bad);Fields actual=readWords(b,source,frames.evidence(),bad);Reg event=actual.get("effect_event_id");
        nonzero(b,actualAck,bad);constant(b,locked.ticket().get("durable_ack_id"),0,bad);
        receipt(b,source,locked,locked.ticket().get("typed_projection_capture_receipt_id"),"TYPED_PROJECTION_CAPTURE",event,bad);
        if(prior==Phase.RESULT_PUBLISHED)receipt(b,source,locked,locked.ticket().get("result_publication_receipt_id"),"PUBLICATION",event,bad);else receipt(b,source,locked,locked.ticket().get("suppression_receipt_id"),"SUPPRESSION",event,bad);
        Receipt ack=receipt(b,source,locked,ackBinding,"RETENTION_ACK",event,bad),observation=receipt(b,source,locked,serviceObservationBinding,"SERVICE_OBSERVATION",event,bad);
        source.authority().verifyDurableAckLocked(b,source,locked,ack,observation,actualAck,bad);
        setTicket(b,locked,"durable_ack_id",actualAck,bad);writeControl(b,source,frames,"retention_ack_id",actualAck,bad);publishPhase(b,source,locked,frames,Phase.DURABLY_RETAINED,bad);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
    }
    static void beginRelease(R8WordBuilder b,Occurrence source,Reg actualEvent,Reg ackBinding,Label unresolved){
        Reg gate=directoryLock(b,source.root().directory());Label bad=b.label("terminal-release-admission-invalid"),done=b.label("terminal-release-admitted");acquire(b,gate);
        Locked locked=locked(b,source,Phase.DURABLY_RETAINED,bad);Frames frames=frames(b,source,locked,bad);Fields actual=readWords(b,source,frames.evidence(),bad);
        equal(b,actualEvent,actual.get("effect_event_id"),bad);nonzero(b,locked.ticket().get("durable_ack_id"),bad);
        Receipt ack=receipt(b,source,locked,ackBinding,"RETENTION_ACK",actualEvent,bad);source.authority().verifyReleaseAdmissionLocked(b,source,locked,ack,bad);
        publishPhase(b,source,locked,frames,Phase.RELEASE_PENDING,bad);release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
    }
    /** Physically freeing a resource happens outside this gate and must have its own actual reserved release intent. */
    static void roleReleaseIntent(R8WordBuilder b,Occurrence source,Phase prior,int ordinal,Reg actualEvent,Reg actualIntent,Label unresolved){
        releasePhase(prior,ordinal);Reg gate=directoryLock(b,source.root().directory());Label bad=b.label("terminal-role-release-intent-invalid"),done=b.label("terminal-role-release-intent-recorded");acquire(b,gate);
        Locked locked=locked(b,source,prior,bad);Fields role=R8NativeServiceTerminalRegistry.role(b,locked,ordinal,bad);constant(b,role.get("present"),1,bad);constant(b,role.get("release_state"),0,bad);
        for(String name:List.of("release_intent_receipt_id","release_observed_receipt_id","charge_release_receipt_id"))constant(b,role.get(name),0,bad);
        receipt(b,source,locked,role.get("backing_receipt_id"),"ROLE_BACKING_ADMISSION",actualEvent,bad);
        Receipt intent=receipt(b,source,locked,actualIntent,"ROLE_RELEASE_INTENT_OR_OBSERVATION",actualEvent,bad);
        if(ordinal<=2){
            for(int previous=3;previous<=10;previous++)closedRole(b,source,locked,previous,actualEvent,bad);
            if(ordinal==1)closedRole(b,source,locked,2,actualEvent,bad);source.authority().verifyControlClosureLocked(b,source,locked,bad);
        }
        source.authority().verifyRoleReleaseIntentLocked(b,source,locked,ordinal,role,intent,bad);
        setRole(b,locked,ordinal,"release_intent_receipt_id",actualIntent,bad);physicalFence(b);setRole(b,locked,ordinal,"release_state",b.literal(1),bad);physicalFence(b);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
    }
    /** Resolve actual release and charge disposition only once. A retention pin never releases the owner's allocation charge. */
    static void roleReleaseObserved(R8WordBuilder b,Occurrence source,Phase prior,int ordinal,Reg actualEvent,Reg actualIntent,Reg actualObservation,Reg actualChargeRelease,Label unresolved){
        releasePhase(prior,ordinal);Reg gate=directoryLock(b,source.root().directory());Label bad=b.label("terminal-role-release-observation-invalid"),done=b.label("terminal-role-release-observed");acquire(b,gate);
        Locked locked=locked(b,source,prior,bad);Fields role=R8NativeServiceTerminalRegistry.role(b,locked,ordinal,bad);constant(b,role.get("present"),1,bad);constant(b,role.get("release_state"),1,bad);
        equal(b,role.get("release_intent_receipt_id"),actualIntent,bad);constant(b,role.get("release_observed_receipt_id"),0,bad);constant(b,role.get("charge_release_receipt_id"),0,bad);
        require(b,not(b,eq(b,actualIntent,actualObservation)),bad);
        Receipt intent=receipt(b,source,locked,actualIntent,"ROLE_RELEASE_INTENT_OR_OBSERVATION",actualEvent,bad),observation=receipt(b,source,locked,actualObservation,"ROLE_RELEASE_INTENT_OR_OBSERVATION",actualEvent,bad);
        verifyChargeDisposition(b,source,locked,role,actualChargeRelease,actualEvent,bad);
        source.authority().verifyRoleReleaseObservedLocked(b,source,locked,ordinal,role,intent,observation,actualChargeRelease,bad);
        setRole(b,locked,ordinal,"release_observed_receipt_id",actualObservation,bad);setRole(b,locked,ordinal,"charge_release_receipt_id",actualChargeRelease,bad);physicalFence(b);setRole(b,locked,ordinal,"release_state",b.literal(2),bad);physicalFence(b);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
    }
    static void roleReleaseUnknown(R8WordBuilder b,Occurrence source,Phase prior,int ordinal,Reg actualEvent,Reg actualIntent,Reg actualUnknownObservation,Reg rawCaptureReceipt,Label unresolved){
        releasePhase(prior,ordinal);Reg gate=directoryLock(b,source.root().directory());Label bad=b.label("terminal-role-release-unknown-unavailable"),done=b.label("terminal-role-release-unknown-held");acquire(b,gate);
        Locked locked=locked(b,source,prior,bad);Fields role=R8NativeServiceTerminalRegistry.role(b,locked,ordinal,bad);constant(b,role.get("present"),1,bad);constant(b,role.get("release_state"),1,bad);
        equal(b,role.get("release_intent_receipt_id"),actualIntent,bad);receipt(b,source,locked,actualIntent,"ROLE_RELEASE_INTENT_OR_OBSERVATION",actualEvent,bad);
        constant(b,role.get("release_observed_receipt_id"),0,bad);constant(b,role.get("charge_release_receipt_id"),0,bad);
        verifyUnknown(b,source,locked,actualUnknownObservation,rawCaptureReceipt,bad);
        setRole(b,locked,ordinal,"release_state",b.literal(3),bad);physicalFence(b);holdUnknownLocked(b,source,locked,prior,actualUnknownObservation,rawCaptureReceipt,bad);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
    }
    /** Final closure uses the surviving ticket and independently retained evidence. Control and its bitmap are already retired. */
    static void retireTicket(R8WordBuilder b,Occurrence source,Reg actualEvent,Reg actualRetirement,Reg ackBinding,Label unresolved){
        Reg gate=directoryLock(b,source.root().directory());Label bad=b.label("terminal-ticket-retirement-invalid"),done=b.label("terminal-ticket-retired");acquire(b,gate);
        Locked locked=locked(b,source,Phase.RELEASE_PENDING,bad);nonzero(b,actualEvent,bad);nonzero(b,locked.ticket().get("durable_ack_id"),bad);constant(b,locked.ticket().get("ticket_retirement_receipt_id"),0,bad);
        receipt(b,source,locked,ackBinding,"RETENTION_ACK",actualEvent,bad);
        for(int i=1;i<=10;i++)closedRole(b,source,locked,i,actualEvent,bad);
        Receipt actual=receipt(b,source,locked,actualRetirement,"TICKET_RETIREMENT",actualEvent,bad);source.authority().verifyRetirementLocked(b,source,locked,actual,bad);
        setTicket(b,locked,"ticket_retirement_receipt_id",actualRetirement,bad);physicalFence(b);setTicket(b,locked,"phase",b.literal(R8NativeServiceTerminalGeometry.phase(Phase.RETIRED.name())),bad);physicalFence(b);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
    }
    private static void releasePhase(Phase prior,int ordinal){
        if(ordinal<1||ordinal>10)throw invalid("Actual terminal release role outside adopted population");
        if(ordinal<=4){if(prior!=Phase.RELEASE_PENDING)throw invalid("Terminal authoritative frame release precedes durable acknowledgement");}
        else if(ordinal<=6){if(!Set.of(Phase.RESULT_PUBLISHED,Phase.NO_EXECUTABLE_PUBLICATION,Phase.DURABLY_RETAINED,Phase.RELEASE_PENDING).contains(prior))throw invalid("Terminal carrier release precedes actual capture and visibility/suppression");}
        else if(!Set.of(Phase.TERMINAL_COMMITTED,Phase.CLAIMED,Phase.PUBLICATION_PENDING,Phase.RESULT_PUBLISHED,Phase.NO_EXECUTABLE_PUBLICATION,Phase.DURABLY_RETAINED,Phase.RELEASE_PENDING).contains(prior))throw invalid("Terminal observer frame release precedes actual readback or positive no-read proof");
    }
    private static void closedRole(R8WordBuilder b,Occurrence source,Locked locked,int ordinal,Reg actualEvent,Label bad){
        Fields role=R8NativeServiceTerminalRegistry.role(b,locked,ordinal,bad);Label absent=b.label("terminal-unallocated-role"),done=b.label("terminal-release-role-closed");
        if(ordinal>4)b.branchZero(role.get("present"),absent);
        constant(b,role.get("present"),1,bad);constant(b,role.get("release_state"),2,bad);Reg intent=role.get("release_intent_receipt_id"),observed=role.get("release_observed_receipt_id");require(b,not(b,eq(b,intent,observed)),bad);
        receipt(b,source,locked,intent,"ROLE_RELEASE_INTENT_OR_OBSERVATION",actualEvent,bad);receipt(b,source,locked,observed,"ROLE_RELEASE_INTENT_OR_OBSERVATION",actualEvent,bad);
        verifyChargeDisposition(b,source,locked,role,role.get("charge_release_receipt_id"),actualEvent,bad);b.jump(done);
        b.mark(absent);if(ordinal>4)absentRole(b,locked,ordinal,bad);else b.jump(bad);b.mark(done);
    }
    private static void verifyChargeDisposition(R8WordBuilder b,Occurrence source,Locked locked,Fields role,Reg charge,Reg event,Label bad){
        Reg retirement=role.get("retirement_kind");Label pinned=b.label("terminal-retention-pin-release"),done=b.label("terminal-release-charge-verified");
        b.branchZero(eq(b,retirement,b.literal(1)),pinned);receipt(b,source,locked,charge,"ROLE_CHARGE_RELEASE",event,bad);b.jump(done);
        b.mark(pinned);constant(b,retirement,2,bad);constant(b,charge,0,bad);b.mark(done);
    }
    /** An actual uncertain observation may be held from any still-live phase. This never recreates a terminal result or releases backing. */
    static void holdUnknown(R8WordBuilder b,Occurrence source,Phase actualPrior,Reg actualUnknownObservation,Reg rawCaptureReceipt,Label unresolved){
        if(Set.of(Phase.RETIRED,Phase.UNKNOWN_HELD).contains(actualPrior))throw invalid("Actual service terminal unknown hold cannot restart a closed ticket");
        Reg gate=directoryLock(b,source.root().directory());Label bad=b.label("terminal-unknown-hold-invalid"),done=b.label("terminal-unknown-held");acquire(b,gate);
        Locked locked=locked(b,source,actualPrior,bad);verifyUnknown(b,source,locked,actualUnknownObservation,rawCaptureReceipt,bad);
        holdUnknownLocked(b,source,locked,actualPrior,actualUnknownObservation,rawCaptureReceipt,bad);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(done);
    }
    private static void verifyUnknown(R8WordBuilder b,Occurrence source,Locked locked,Reg observation,Reg rawCapture,Label bad){
        nonzero(b,observation,bad);Label absent=b.label("terminal-raw-capture-unavailable");b.branchZero(rawCapture,absent);receipt(b,source,locked,rawCapture,"RAW_CAPTURE",null,bad);b.mark(absent);
        source.authority().verifyUnknownLocked(b,source,locked,observation,rawCapture,bad);
    }
    private static void holdUnknownLocked(R8WordBuilder b,Occurrence source,Locked locked,Phase actualPrior,Reg actualUnknownObservation,Reg rawCaptureReceipt,Label bad){
        // Preserve a previously retained actual raw capture when a subsequent uncertain operation cannot capture additional data.
        Reg capture=b.fresh("retained-unknown-raw-capture");b.move(capture,locked.ticket().get("raw_capture_receipt_id"));Label noNewCapture=b.label("terminal-no-new-raw-capture");b.branchZero(rawCaptureReceipt,noNewCapture);b.move(capture,rawCaptureReceipt);b.mark(noNewCapture);
        setTicket(b,locked,"raw_capture_receipt_id",capture,bad);
        // The authoritative ticket survives missing/torn control, and UNKNOWN cannot require the evidence that was lost.
        Label unavailableControl=b.label("terminal-unknown-control-unavailable"),mirrored=b.label("terminal-unknown-control-mirror-complete");
        Fields controlRole=R8NativeServiceTerminalRegistry.role(b,locked,1,unavailableControl),bitmapRole=R8NativeServiceTerminalRegistry.role(b,locked,2,unavailableControl);
        b.branchZero(and(b,eq(b,controlRole.get("release_state"),b.literal(0)),eq(b,bitmapRole.get("release_state"),b.literal(0))),unavailableControl);
        Prepared prepared=source.prepared();Region control=backing(b,source,locked,1,"CONTROL_FRAME",prepared.control().totalBytes(),prepared.control().alignment(),unavailableControl),bitmap=backing(b,source,locked,2,"CONTROL_BITMAP",prepared.control().initBitmapBytes(),1,unavailableControl);disjoint(b,control,bitmap,unavailableControl);
        FrameAccess frame=R8NativeValueFrame.bindFrame(b,prepared.control(),control.address(),source.root().instance(),control.space(),bitmap.space(),unavailableControl);equal(b,frame.bitmap(),bitmap.address(),unavailableControl);
        Fields words=readWords(b,source,frame,unavailableControl);equal(b,words.get("ticket_id"),source.ticket().id(),unavailableControl);equal(b,words.get("record_generation"),source.ticket().generation(),unavailableControl);constant(b,words.get("phase"),R8NativeServiceTerminalGeometry.phase(actualPrior.name()),unavailableControl);
        writeControl(b,source,frame,"raw_capture_receipt_id",capture,unavailableControl);writeControl(b,source,frame,"unknown_observation_id",actualUnknownObservation,unavailableControl);physicalFence(b);
        writeControl(b,source,frame,"phase",b.literal(R8NativeServiceTerminalGeometry.phase(Phase.UNKNOWN_HELD.name())),unavailableControl);b.jump(mirrored);
        b.mark(unavailableControl);b.mark(mirrored);physicalFence(b);setTicket(b,locked,"phase",b.literal(R8NativeServiceTerminalGeometry.phase(Phase.UNKNOWN_HELD.name())),bad);physicalFence(b);
    }

    private static Locked locked(R8WordBuilder b,Occurrence source,Phase phase,Label bad){
        return lookupLocked(b,source.root(),source.prepared(),source.provider(),source.authority(),source.current(),source.source(),source.ticket(),phase.name(),bad);
    }
    private static Receipt receipt(R8WordBuilder b,Occurrence source,Locked locked,Reg id,String role,Reg event,Label bad){
        return receiptLocked(b,source.root(),source.prepared(),source.provider(),source.authority(),source.ticket(),locked,id,role,event,bad);
    }
    private static Frames frames(R8WordBuilder b,Occurrence source,Locked locked,Label bad){
        Prepared prepared=source.prepared();Region control=backing(b,source,locked,1,"CONTROL_FRAME",prepared.control().totalBytes(),prepared.control().alignment(),bad),controlBitmap=backing(b,source,locked,2,"CONTROL_BITMAP",prepared.control().initBitmapBytes(),1,bad);
        Region evidence=backing(b,source,locked,3,"EVIDENCE_FRAME",prepared.evidence().totalBytes(),prepared.evidence().alignment(),bad),evidenceBitmap=backing(b,source,locked,4,"EVIDENCE_BITMAP",prepared.evidence().initBitmapBytes(),1,bad);
        List<Region> members=List.of(control,controlBitmap,evidence,evidenceBitmap);for(int i=0;i<members.size();i++)for(int j=0;j<i;j++)disjoint(b,members.get(i),members.get(j),bad);
        FrameAccess c=R8NativeValueFrame.bindFrame(b,prepared.control(),control.address(),source.root().instance(),control.space(),controlBitmap.space(),bad),e=R8NativeValueFrame.bindFrame(b,prepared.evidence(),evidence.address(),source.root().instance(),evidence.space(),evidenceBitmap.space(),bad);
        equal(b,c.bitmap(),controlBitmap.address(),bad);equal(b,e.bitmap(),evidenceBitmap.address(),bad);
        Fields words=readWords(b,source,c,bad);constant(b,words.get("format_version"),1,bad);
        for(String name:List.of("ticket_id","record_generation","provider_registration_id","provider_generation","runtime_instance","run_ledger_identity","ledger_generation","authority_id","actor_id","actor_generation","worker_id","worker_generation","semantic_outcome_reservation_id","semantic_outcome_sequence","reservation_receipt_id","phase","terminal_commit_receipt_id","consumer_claim_receipt_id","actor_scope","source_site","semantic_sequence","admission_ordinal","provider_admission_id","transition_observation_id","terminal_receipt_id","publication_kind","result_publication_receipt_id","suppression_receipt_id","raw_capture_receipt_id"))equal(b,words.get(name),locked.ticket().get(name),bad);
        equal(b,words.get("original_token_id"),locked.ticket().get("source_token_id"),bad);equal(b,words.get("retention_ack_id"),locked.ticket().get("durable_ack_id"),bad);equal(b,words.get("retirement_receipt_id"),locked.ticket().get("ticket_retirement_receipt_id"),bad);equal(b,words.get("projection_capture_receipt_id"),locked.ticket().get("typed_projection_capture_receipt_id"),bad);
        verifyRegionWords(b,words,"evidence_frame",evidence,bad);verifyRegionWords(b,words,"bitmap",evidenceBitmap,bad);
        return new Frames(control,controlBitmap,evidence,evidenceBitmap,c,e,words);
    }
    private static void verifyRegionWords(R8WordBuilder b,Fields words,String prefix,Region actual,Label bad){
        equal(b,words.get(prefix+"_allocation_id"),actual.allocation(),bad);equal(b,words.get(prefix+"_allocation_generation"),actual.generation(),bad);equal(b,words.get(prefix+"_extent"),actual.extent(),bad);equal(b,words.get(prefix+"_charge_id"),actual.charge(),bad);equal(b,words.get(prefix+"_backing_receipt"),actual.receipt(),bad);
    }
    private static Region backing(R8WordBuilder b,Occurrence source,Locked locked,int ordinal,String role,long extent,long alignment,Label bad){
        Region actual=requiredRoleLocked(b,source.root(),source.prepared(),source.provider(),source.authority(),source.ticket(),locked,ordinal,role,extent,alignment,bad);constant(b,and(b,actual.rights(),b.literal(3)),3,bad);return actual;
    }
    private static Fields readWords(R8WordBuilder b,Occurrence source,FrameAccess frame,Label bad){
        List<Slot> loaded=R8NativeValueFrame.loadFrame(b,source.prepared().context().accepted().graph(),frame,bad);Map<String,Reg> words=new LinkedHashMap<>();
        for(int i=0;i<loaded.size();i++){var slot=frame.shape().slots().get(i);if(slot.pieces().size()!=1||slot.pieces().get(0).piece().bitWidth()!=64||words.putIfAbsent(slot.logical().id(),loaded.get(i).registers().get(0))!=null)throw invalid("Actual terminal publisher requires exact u64 word frame");}
        return new Fields(words);
    }
    private static List<Slot> wordSlots(FrameShape shape,Fields words){
        List<Slot> result=new ArrayList<>();Set<String> seen=new HashSet<>();for(var slot:shape.slots()){
            if(slot.pieces().size()!=1||slot.pieces().get(0).piece().bitWidth()!=64||!seen.add(slot.logical().id()))throw invalid("Actual terminal candidate word shape differs");
            result.add(new Slot(slot.logical(),slot.type(),List.of(slot.pieces().get(0).piece()),List.of(words.get(slot.logical().id()))));
        }if(!seen.equals(words.values().keySet()))throw invalid("Actual terminal candidate has missing or unsolicited fields");return List.copyOf(result);
    }
    private static void compare(R8WordBuilder b,Fields expected,Fields actual,Label bad){
        if(!expected.values().keySet().equals(actual.values().keySet()))throw invalid("Actual terminal candidate readback field population differs");expected.values().forEach((name,value)->equal(b,value,actual.get(name),bad));
    }
    private static void compareSlots(R8WordBuilder b,List<Slot> expected,List<Slot> actual,Label bad){
        if(expected.size()!=actual.size())throw invalid("Actual terminal result frame slot population differs");
        for(int i=0;i<expected.size();i++){Slot a=expected.get(i),c=actual.get(i);if(a.type()!=c.type()||!a.pieces().equals(c.pieces())||a.registers().size()!=c.registers().size())throw invalid("Actual terminal result readback typed pieces differ");for(int j=0;j<a.registers().size();j++)equal(b,a.registers().get(j),c.registers().get(j),bad);}
    }
    private static void verifyCandidateFields(R8WordBuilder b,Occurrence source,Locked locked,Frames frames,Fields data,Candidate candidate,Phase actualPrior,Label bad){
        constant(b,data.get("format_version"),1,bad);constant(b,data.get("detail_kind"),source.prepared().profile().code(),bad);constant(b,data.get("detail_word_count"),source.prepared().detailWords(),bad);constant(b,data.get("error_word_count"),source.prepared().error().words(),bad);constant(b,data.get("count_unit_code"),source.prepared().countUnit().code(),bad);
        equal(b,data.get("error_projection_identity"),locked.actualProvider().errorProjection(),bad);
        for(String name:List.of("ticket_id","record_generation","provider_registration_id","provider_generation","runtime_instance","run_ledger_identity","ledger_generation","authority_id","actor_id","actor_generation","actor_scope","worker_id","worker_generation","source_site","semantic_sequence","admission_ordinal","semantic_outcome_reservation_id","semantic_outcome_sequence","reservation_receipt_id","provider_admission_id"))equal(b,data.get(name),locked.ticket().get(name),bad);
        equal(b,data.get("original_token_id"),source.source().token(),bad);equal(b,data.get("original_sequence"),source.source().sequence(),bad);equal(b,data.get("original_predecessor"),source.source().predecessor(),bad);equal(b,data.get("effect_domain"),source.source().domain(),bad);
        equal(b,data.get("service_observation_retention_ticket_id"),locked.ticket().get("retention_ticket_id"),bad);equal(b,data.get("start_observation_receipt_id"),frames.controlWords().get("start_observation_id"),bad);equal(b,data.get("event_sequence"),data.get("admission_ordinal"),bad);
        Reg event=data.get("effect_event_id"),tag=data.get("outcome_tag");nonzero(b,event,bad);atMost(b,tag,b.literal(4),bad);
        Reg projection=data.get("result_projection_identity"),carrier=data.get("result_carrier_kind");atMost(b,carrier,b.literal(3),bad);
        Label notComplete=b.label("terminal-candidate-not-completed"),noPayload=b.label("terminal-candidate-no-payload"),projected=b.label("terminal-candidate-projection-verified");b.branchZero(eq(b,tag,b.literal(0)),notComplete);
        if(source.prepared().normal().present()){equal(b,projection,locked.actualProvider().normalProjection(),bad);nonzero(b,carrier,bad);b.jump(projected);}else b.jump(noPayload);
        b.mark(notComplete);b.branchZero(eq(b,tag,b.literal(2)),noPayload);
        if(source.prepared().partial().present()){equal(b,projection,locked.actualProvider().partialProjection(),bad);nonzero(b,carrier,bad);b.jump(projected);}else b.jump(bad);
        b.mark(noPayload);constant(b,projection,0,bad);constant(b,carrier,0,bad);b.mark(projected);
        if(actualPrior==Phase.START_OBSERVED){constant(b,data.get("start_code"),R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","STARTED"),bad);nonzero(b,data.get("start_observation_receipt_id"),bad);require(b,not(b,eq(b,tag,b.literal(3))),bad);}
        else{constant(b,data.get("start_observation_receipt_id"),0,bad);Reg noStart=eq(b,data.get("start_code"),b.literal(R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","NOT_STARTED"))),unknown=eq(b,data.get("start_code"),b.literal(R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","UNKNOWN")));require(b,b.binary("OR",noStart,and(b,unknown,eq(b,tag,b.literal(4)))),bad);}
        for(String name:List.of("transition_observation_id","terminal_receipt_id","terminal_commit_receipt_id","consumer_claim_receipt_id","result_publication_receipt_id","suppression_receipt_id","typed_projection_capture_receipt_id","durable_ack_id","ticket_retirement_receipt_id"))constant(b,locked.ticket().get(name),0,bad);
        equal(b,data.get("terminal_observation_source_receipt_id"),candidate.sourceReceipt(),bad);equal(b,data.get("provider_terminal_commit_receipt_id"),candidate.commitBinding(),bad);nonzero(b,candidate.commitReservation(),bad);nonzero(b,candidate.commitBinding(),bad);
        receipt(b,source,locked,data.get("terminal_receipt_id"),"TERMINAL",event,bad);Receipt actualSource=receipt(b,source,locked,candidate.sourceReceipt(),"TERMINAL_SOURCE_OBSERVATION",event,bad);equal(b,actualSource.get("actual_observation_identity"),data.get("terminal_observation_id"),bad);
        receipt(b,source,locked,source.authority().eventIdentityReceiptLocked(b,source.root(),source.ticket(),event,bad),"EVENT_IDENTITY_PUBLICATION",event,bad);
        receipt(b,source,locked,data.get("typed_result_receipt_id"),"TYPED_RESULT",event,bad);receipt(b,source,locked,data.get("input_values_receipt_id"),"INPUT_VALUES",event,bad);
    }
    private static void writeControl(R8WordBuilder b,Occurrence source,Frames frames,String name,Reg value,Label bad){
        writeControl(b,source,frames.control(),name,value,bad);
    }
    private static void writeControl(R8WordBuilder b,Occurrence source,FrameAccess frame,String name,Reg value,Label bad){
        var slot=source.prepared().control().slots().stream().filter(s->s.logical().id().equals(name)).findFirst().orElseThrow(()->invalid("Missing adopted terminal control update field "+name));
        if(slot.pieces().size()!=1||slot.pieces().get(0).piece().bitWidth()!=64)throw invalid("Actual terminal control update is not exact u64");long offset=slot.pieces().get(0).offset();
        b.storeWord(frame.base(),offset,value);equal(b,loadWord(b,frame.base(),offset),value,bad);
    }
    private static void setTicket(R8WordBuilder b,Locked locked,String name,Reg value,Label bad){
        long offset=R8NativeServiceTerminalGeometry.layout(TICKET).offset(name);b.storeWord(locked.ticketAddress(),offset,value);equal(b,loadWord(b,locked.ticketAddress(),offset),value,bad);
    }
    private static void setRole(R8WordBuilder b,Locked locked,int ordinal,String name,Reg value,Label bad){
        long offset=Math.addExact(R8NativeServiceTerminalGeometry.layout(TICKET).bytes(),Math.addExact(Math.multiplyExact(ordinal-1L,R8NativeServiceTerminalGeometry.layout("role_backing").stride()),R8NativeServiceTerminalGeometry.layout("role_backing").offset(name)));
        b.storeWord(locked.ticketAddress(),offset,value);equal(b,loadWord(b,locked.ticketAddress(),offset),value,bad);
    }
    private static void publishPhase(R8WordBuilder b,Occurrence source,Locked locked,Frames frames,Phase phase,Label bad){
        Reg value=b.literal(R8NativeServiceTerminalGeometry.phase(phase.name()));physicalFence(b);writeControl(b,source,frames,"phase",value,bad);physicalFence(b);setTicket(b,locked,"phase",value,bad);physicalFence(b);
    }
}
