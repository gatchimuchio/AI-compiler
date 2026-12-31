package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.FunctionCall;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeHelperPlans.PacketChoice;
import aic.R8NativeSelector.Admission;
import aic.R8NativeSelector.Continuation;
import aic.R8NativeValueFrame.EntryFrames;
import aic.R8NativeValueFrame.FrameAccess;
import aic.R8NativeValueFrame.PacketHeader;
import aic.R8NativeValueLowering.Registers;
import aic.R8NativeValueLowering.Slot;
import aic.R8SymbolCodec.RecordValue;
import aic.R8SymbolCodec.Value;
import aic.R8TypedCore.*;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Concrete private AIC function transport; protected effect/ownership operations are explicit authority bindings. */
final class R8NativeFunctionTransport {
    enum Cause { NORMAL_RETURN,RETURN_ERROR,TYPED_EXCEPTION }
    record EntryBinding(R8NativeSelector.FunctionBinding function,byte[] runtimeProfileDigest,long liveMask,R8NativeValueFrame.FunctionAdmission admission){
        EntryBinding{Objects.requireNonNull(function);runtimeProfileDigest=runtimeProfileDigest.clone();if(runtimeProfileDigest.length!=32||liveMask==0)throw invalid("Actual native runtime profile required");Objects.requireNonNull(admission);}
        @Override public byte[] runtimeProfileDigest(){return runtimeProfileDigest.clone();}
    }
    record Candidate(FunctionCall plan,R8NativePrivateCalls.CallTarget target,R8NativeSymbolAddress.Binding planAddress){Candidate{Objects.requireNonNull(plan);Objects.requireNonNull(target);Objects.requireNonNull(planAddress);}}
    record IndirectIdentity(R8NativeActorResultTransport.FunctionGrant descriptor,Reg calleeModule,Reg calleeGeneration,Reg calleeFunction){IndirectIdentity{for(Object value:List.of(descriptor,calleeModule,calleeGeneration,calleeFunction))Objects.requireNonNull(value);}}
    record Resolution(List<Candidate> candidates,Reg selectedIndex,Reg selectedOrdinal,Reg selectedPlanAddress,IndirectIdentity indirectIdentity){
        Resolution(List<Candidate> candidates,Reg selectedIndex){this(candidates,selectedIndex,null,null,null);}
        Resolution{candidates=List.copyOf(candidates);if(candidates.isEmpty()||selectedIndex==null&&candidates.size()!=1||(selectedOrdinal==null)!=(selectedPlanAddress==null)||(selectedOrdinal==null)!=(indirectIdentity==null)||selectedOrdinal!=null&&selectedIndex==null)throw invalid("Actual finite private callee resolution required");}
    }
    record VariadicPack(ContentRef ref,int fixedCount,Slot pack,List<Slot> elements,boolean dynamic){VariadicPack{elements=List.copyOf(elements);Objects.requireNonNull(ref);Objects.requireNonNull(pack);}}
    record CarrierFrameResult(List<R8NativePrivateCarrierTransfer.Receipt> receipts,List<R8NativeCapabilityLoan.Receipt> loans,Reg moved,Reg borrowed,Reg observation){CarrierFrameResult{receipts=List.copyOf(receipts);loans=List.copyOf(loans);}}
    interface CarrierFrameObserver {
        Reg startLocked(R8WordBuilder b,R8NativePrivateCarrierTransfer.Combined actual,Reg ticket,Label denied,Label unknown);
        Reg committed(R8WordBuilder b,R8NativePrivateCarrierTransfer.Combined actual,Reg start,Reg ticket,Label unknown);
        Reg committedLocked(R8WordBuilder b,R8NativePrivateCarrierTransfer.Combined actual,Reg start,Reg ticket,Label unknown);
        Reg notStarted(R8WordBuilder b,Reg ticket,Label unknown);
        void unresolved(R8WordBuilder b,Reg ticket);
    }
    record CarrierFrame(R8NativeSharedTransport.FrameAdmission admission,R8NativePrivateCarrierTransfer.Material material,R8NativeCapabilityLoan.Material loanMaterial,Reg monitorGate,Reg ticket,CarrierFrameObserver observer){CarrierFrame{Objects.requireNonNull(admission);Objects.requireNonNull(material);Objects.requireNonNull(monitorGate);Objects.requireNonNull(ticket);Objects.requireNonNull(observer);}}
    record OwnerFrameResult(R8NativeArenaAllocator.ForestObservation forest,List<Reg> replacements,Reg receipt){OwnerFrameResult{replacements=List.copyOf(replacements);}}
    interface OwnerFrameObserver {
        /** Protected no-external-effect start after the independently discovered population and exact stored-cell preflight are retained. */
        Reg startLocked(R8WordBuilder b,R8NativeScopedForestShares.Pending actual,Reg frameTicket,Label denied,Label unknown);
        /** A single actual protected START for owner and ordinary argument custody under the same frame grant. */
        R8NativeCallBorrow.Start startCombinedArgumentsLocked(R8WordBuilder b,R8NativeScopedForestShares.Pending owner,R8NativeCallBorrow.Frame frame,R8NativeCallBorrow.Reservation reservation,
                                                              List<R8NativeCallBorrow.LoanReceipt> loans,Reg activeCount,Label unknown);
        R8NativeCallBorrow.Start startCombinedReturnLocked(R8WordBuilder b,R8NativeScopedForestShares.Pending owner,R8NativeCallBorrow.Frame frame,R8NativeCallBorrow.CopyReturnReservation reservation,
                                                           R8NativeCallBorrow.CopyReturnPlan plan,List<R8NativeCallBorrow.CopyReturnReceipt> copies,Reg activeCount,Label unknown);
        Reg topOccurrenceLocked(R8WordBuilder b,Reg frameTicket,R8NativePrivateMixedOwner.Top source,Label unavailable,Label unknown);
        Reg committed(R8WordBuilder b,R8NativeOwnerForest.Prepared actual,Reg start,Reg frameTicket,Label unknown);
        Reg notStarted(R8WordBuilder b,Reg frameTicket,Label unknown);
        void unresolved(R8WordBuilder b,Reg frameTicket);
    }
    record OwnerFrame(R8NativeArenaAllocator.Runtime runtime,R8NativeArenaAllocator.OwnerGrant grant,R8NativeArenaAllocator.IdentityRange identities,Reg atomicGate,Reg ticket,R8NativeScopedForestShares.Material sharedCells,OwnerFrameObserver observer,R8NativeOwnerForest.TopAliasAuthority topAuthority){
        OwnerFrame{Objects.requireNonNull(runtime);Objects.requireNonNull(grant);Objects.requireNonNull(identities);Objects.requireNonNull(atomicGate);Objects.requireNonNull(ticket);Objects.requireNonNull(observer);}
        OwnerFrame(R8NativeArenaAllocator.Runtime runtime,R8NativeArenaAllocator.OwnerGrant grant,R8NativeArenaAllocator.IdentityRange identities,Reg atomicGate,Reg ticket,R8NativeScopedForestShares.Material sharedCells,OwnerFrameObserver observer){this(runtime,grant,identities,atomicGate,ticket,sharedCells,observer,null);}
    }
    record PreparedCall(List<Slot> arguments,Reg actualTicket,ContentRef variadicPlan,R8NativeSharedBoundary.FrameResults sharedReceipts,OwnerFrameResult ownerReceipt,R8NativeCallBorrow.Result borrowReceipt,R8NativeDynamicLoan.Result dynamicLoanReceipt,CarrierFrameResult carrierReceipt){
        PreparedCall(List<Slot> arguments,Reg actualTicket){this(arguments,actualTicket,null,null,null,null,null,null);}
        PreparedCall(List<Slot> arguments,Reg actualTicket,ContentRef variadicPlan){this(arguments,actualTicket,variadicPlan,null,null,null,null,null);}
        PreparedCall(List<Slot> arguments,Reg actualTicket,ContentRef variadicPlan,R8NativeSharedBoundary.FrameResults sharedReceipts){this(arguments,actualTicket,variadicPlan,sharedReceipts,null,null,null,null);}
        PreparedCall(List<Slot> arguments,Reg actualTicket,ContentRef variadicPlan,R8NativeSharedBoundary.FrameResults sharedReceipts,OwnerFrameResult ownerReceipt){this(arguments,actualTicket,variadicPlan,sharedReceipts,ownerReceipt,null,null,null);}
        PreparedCall(List<Slot> arguments,Reg actualTicket,ContentRef variadicPlan,R8NativeSharedBoundary.FrameResults sharedReceipts,OwnerFrameResult ownerReceipt,R8NativeCallBorrow.Result borrowReceipt){this(arguments,actualTicket,variadicPlan,sharedReceipts,ownerReceipt,borrowReceipt,null,null);}
        PreparedCall(List<Slot> arguments,Reg actualTicket,ContentRef variadicPlan,R8NativeSharedBoundary.FrameResults sharedReceipts,OwnerFrameResult ownerReceipt,R8NativeCallBorrow.Result borrowReceipt,R8NativeDynamicLoan.Result dynamicLoanReceipt){this(arguments,actualTicket,variadicPlan,sharedReceipts,ownerReceipt,borrowReceipt,dynamicLoanReceipt,null);}
        PreparedCall{arguments=List.copyOf(arguments);Objects.requireNonNull(actualTicket);}
    }
    record BorrowFrame(R8NativeCallBorrow.Frame frame,R8NativeCallBorrow.Reservation reservation){BorrowFrame{Objects.requireNonNull(frame);Objects.requireNonNull(reservation);}}
    record DynamicLoanFrame(R8NativeCallBorrow.Frame frame,R8NativeDynamicLoan.Reservation reservation){DynamicLoanFrame{Objects.requireNonNull(frame);Objects.requireNonNull(reservation);}}
    record ArgumentFrame(BorrowFrame common,SharedFrame shared,OwnerFrame owner,DynamicLoanFrame dynamic,CarrierFrame carrier,Reg preparation){
        ArgumentFrame{Objects.requireNonNull(common);Objects.requireNonNull(preparation);}
    }
    record BorrowReturnFrame(R8NativeCallBorrow.Frame frame,R8NativeCallBorrow.ReturnReservation reservation){BorrowReturnFrame{Objects.requireNonNull(frame);Objects.requireNonNull(reservation);}}
    record CopyReturnFrame(R8NativeCallBorrow.Frame frame,R8NativeCallBorrow.CopyReturnReservation reservation){CopyReturnFrame{Objects.requireNonNull(frame);Objects.requireNonNull(reservation);}}
    record ReturnTransactionFrame(CopyReturnFrame common,SharedFrame shared,OwnerFrame owner,CarrierFrame carrier,Reg preparation){
        ReturnTransactionFrame{Objects.requireNonNull(common);Objects.requireNonNull(preparation);}
    }
    record SharedFrame(R8NativeSharedTransport.FrameAdmission admission,R8NativeSharedTransport.FrameAuthority authority){SharedFrame{Objects.requireNonNull(admission);Objects.requireNonNull(authority);}}
    enum PreparedFailure { VARIADIC_PACK,SHARED_FRAME,OWNER_FRAME,BORROW_FRAME,DYNAMIC_LOAN_FRAME,CARRIER_FRAME }
    record FrameRetirement(R8NativeArenaAllocator.Runtime runtime,R8NativeScopeRetirement.Closure closure,R8NativeScopeRetirement.Reservation reservation,R8NativeArenaAllocator.IdentityRange identities,Reg atomicGate,R8NativeScopeRetirement.Observer observer){FrameRetirement{Objects.requireNonNull(runtime);Objects.requireNonNull(closure);Objects.requireNonNull(reservation);Objects.requireNonNull(identities);Objects.requireNonNull(atomicGate);Objects.requireNonNull(observer);}}
    record CapabilityEntryMaterial(R8NativeCapabilityLoan.Frame frame,R8NativeCapabilityLoan.Layout layout,Reg monitorGate,Reg monitorEvidence,R8NativeCapabilityLoan.EntryAuthority authority){CapabilityEntryMaterial{Objects.requireNonNull(frame);Objects.requireNonNull(layout);Objects.requireNonNull(monitorGate);Objects.requireNonNull(monitorEvidence);Objects.requireNonNull(authority);}}
    record EnteredCapability(R8NativeCapabilityLoan.Entry entry,R8NativeCapabilityLoan.Layout layout){}
    interface CapabilityCloseObserver {
        Reg committedLocked(R8WordBuilder b,R8NativeCapabilityLoan.Entry entry,R8NativeCapabilityLoan.Terminal terminal,Reg observed,Label unknown);
        void unresolvedLocked(R8WordBuilder b,R8NativeCapabilityLoan.Entry entry,R8NativeCapabilityLoan.Terminal terminal);
    }
    record CapabilityCloseMaterial(R8NativeCapabilityLoan.Terminal terminal,Reg monitorGate,Reg monitorEvidence,R8NativeCapabilityLoan.ReleaseAuthority authority,CapabilityCloseObserver observer){CapabilityCloseMaterial{Objects.requireNonNull(terminal);Objects.requireNonNull(monitorGate);Objects.requireNonNull(monitorEvidence);Objects.requireNonNull(authority);Objects.requireNonNull(observer);}}
    record ImmutableLoanClosure(R8NativeImmutableLoanEntry.Closure closure,List<R8NativeImmutableLoanEntry.CloseLoan> loans){ImmutableLoanClosure{Objects.requireNonNull(closure);loans=List.copyOf(loans);}}
    record OrdinaryLoanClosure(R8NativeCallBorrow.CloseReservation reservation,List<R8NativeCallBorrow.CloseLoan> loans){OrdinaryLoanClosure{Objects.requireNonNull(reservation);loans=List.copyOf(loans);}}
    record DynamicLoanClosure(R8NativeDynamicLoan.CloseReservation reservation,List<R8NativeDynamicLoan.CloseLoan> loans){DynamicLoanClosure{Objects.requireNonNull(reservation);loans=List.copyOf(loans);}}
    record RetirementResult(Reg attempted,R8NativeScopeRetirement.Outcome actual){}
    @FunctionalInterface interface ManagedEnvironment {R8NativeManagedLowering.Environment actual(R8WordBuilder b,NativeContext context,Label unknown);}
    @FunctionalInterface interface PackAllocation {
        void emit(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,VariadicPack pack,Label blocked,Label unknown);
    }
    /** A status other than zero carries an independently observed caller terminal identity. */
    record Terminal(Reg status,Reg callerObservation){Terminal{Objects.requireNonNull(status);Objects.requireNonNull(callerObservation);}}
    record Received(Slot value,Reg origin,Reg actualObservation){Received{Objects.requireNonNull(origin);Objects.requireNonNull(actualObservation);}}
    record ExitPrepared(Slot value,Reg origin,Reg ticket,Terminal terminal,R8NativeSharedBoundary.FrameResults sharedReturn,OwnerFrameResult ownerReturn,R8NativeCallBorrow.ReturnResult borrowReturn,R8NativeCallBorrow.CopyReturnResult copyReturn,CarrierFrameResult carrierReturn){
        ExitPrepared(Slot value,Reg origin,Reg ticket,Terminal terminal){this(value,origin,ticket,terminal,null,null,null,null,null);}
        ExitPrepared(Slot value,Reg origin,Reg ticket,Terminal terminal,R8NativeSharedBoundary.FrameResults sharedReturn){this(value,origin,ticket,terminal,sharedReturn,null,null,null,null);}
        ExitPrepared(Slot value,Reg origin,Reg ticket,Terminal terminal,R8NativeSharedBoundary.FrameResults sharedReturn,OwnerFrameResult ownerReturn){this(value,origin,ticket,terminal,sharedReturn,ownerReturn,null,null,null);}
        ExitPrepared(Slot value,Reg origin,Reg ticket,Terminal terminal,R8NativeSharedBoundary.FrameResults sharedReturn,OwnerFrameResult ownerReturn,R8NativeCallBorrow.ReturnResult borrowReturn){this(value,origin,ticket,terminal,sharedReturn,ownerReturn,borrowReturn,null,null);}
        ExitPrepared(Slot value,Reg origin,Reg ticket,Terminal terminal,R8NativeSharedBoundary.FrameResults sharedReturn,OwnerFrameResult ownerReturn,R8NativeCallBorrow.ReturnResult borrowReturn,R8NativeCallBorrow.CopyReturnResult copyReturn){this(value,origin,ticket,terminal,sharedReturn,ownerReturn,borrowReturn,copyReturn,null);}
        ExitPrepared{Objects.requireNonNull(origin);Objects.requireNonNull(ticket);Objects.requireNonNull(terminal);}
    }
    record Routed(Slot value,Reg origin){Routed{Objects.requireNonNull(value);Objects.requireNonNull(origin);}}
    @FunctionalInterface interface Cleanup {
        R8NativeCleanupLowering.ExitResult emit(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,R8CallRuntime.Cause cause,List<String> policies,Label unknown);
    }
    interface Environment {
        /** Entered frame source-gate denial holds actual unresolved frame resources without starting user cleanup. Return UNKNOWN; retain the original denial observation. */
        Reg holdDeniedFrame(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,Reg originalStatus,Label invalid);
        /** Reobserve actual caller-committed parameter custody; product frame admission owns the single depth/scope entry. */
        List<Slot> enter(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,List<Slot> decoded,Label preflightFailure,Label unknown);
        R8NativeDynamicReadLoans.Binding enteredDynamicReadRegistry(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,Label unknown);
        R8NativeOrdinaryLoanEntry.Authority enteredOrdinaryLoans(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,List<Slot> actual,Label unknown);
        R8NativeImmutableLoanEntry.Authority enteredImmutableLoans(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,List<Slot> actual,Label unknown);
        R8NativeDynamicLoanEntry.Authority enteredDynamicLoans(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,List<Slot> actual,Label unknown);
        CapabilityEntryMaterial enteredCapabilityLoans(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,List<R8NativePrivateCarrierTransfer.Leaf> actual,Label unknown);
        /** For VALUE callees, validates the live exact descriptor and returns actual protected function registry index. */
        Resolution resolve(R8WordBuilder b,NativeContext context,Function caller,R8LegalIR.Operation operation,Signature expected,RecordValue callee,Slot descriptor,Admission admission,Label invalid);
        /** Reserve the complete private call and stage fixed arguments; the admitted tail stays live until product pack materialization. */
        PreparedCall prepare(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Candidate selected,List<Slot> operands,VariadicPack variadic,List<R8NativeSharedBoundary.Plan> shared,List<R8NativeOwnerBoundary.Plan> owners,List<R8NativeCallBorrow.Plan> borrows,List<R8NativeDynamicLoan.Plan> dynamicLoans,List<R8NativePrivateCarrierTransfer.Plan> carriers,Admission admission,Label invalid);
        /** Bind the actual product-created pack and original fixed arguments to the selected recipient frame. */
        PreparedCall attachVariadic(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,VariadicPack actual,Admission admission,Label invalid);
        /** One actual pre-reserved recipient frame and complete argument custody reservation, before any argument publisher. */
        ArgumentFrame argumentTransaction(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,
                                          List<R8NativeSharedBoundary.Plan> shared,List<R8NativeOwnerBoundary.Plan> owners,List<R8NativeCallBorrow.Plan> ordinary,
                                          List<R8NativeDynamicLoan.Plan> dynamic,List<R8NativePrivateCarrierTransfer.Plan> carriers,
                                          Admission admission,Label unavailable,Label unknown);
        /** Actual pre-admitted recipient scope and per-leaf authority for the same-actor private call. */
        SharedFrame shareFrame(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,List<R8NativeSharedBoundary.Plan> shared,Admission admission,Label unavailable,Label unknown);
        OwnerFrame ownerFrame(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,List<R8NativeOwnerBoundary.Plan> owners,Admission admission,Label unavailable,Label unknown);
        OwnerFrame combinedOwnerFrame(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,List<R8NativeOwnerBoundary.Plan> owners,List<R8NativeCallBorrow.Plan> ordinary,Admission admission,Label unavailable,Label unknown);
        BorrowFrame borrowFrame(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,List<R8NativeCallBorrow.Plan> borrows,Admission admission,Label unavailable,Label unknown);
        DynamicLoanFrame dynamicLoanFrame(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,List<R8NativeDynamicLoan.Plan> loans,Admission admission,Label unavailable,Label unknown);
        CarrierFrame carrierFrame(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,List<R8NativePrivateCarrierTransfer.Plan> carriers,Admission admission,Label unavailable,Label unknown);
        /** Reconcile exact staged argument/pack/view reservations or retain them if the unstarted call boundary is unresolved. */
        Reg reconcilePreparedFailure(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,VariadicPack actual,PreparedFailure phase,boolean unknown,Admission admission,Label invalid);
        Terminal finishPreparedFailure(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,VariadicPack actual,PreparedFailure phase,boolean unknown,Reg observation,R8NativeCleanupLowering.ExitResult cleanup,RetirementResult retirement,Admission admission,Label invalid);
        void start(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,R8NativeCallFrames.Staging staging,Reg planAddress,Admission admission,Label invalid);
        /** Reconcile the exact observed callee and its ownership/loans before caller cleanup. Does not close the caller frame. */
        Reg reconcileFailedCall(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,Reg actualCalleeStatus,int classification,Admission admission,Label invalid);
        /** Link the reconciled callee and actual caller cleanup to the original caller occurrence, then close or retain its frame. */
        Terminal finishFailedCall(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,int classification,Reg calleeObservation,R8NativeCleanupLowering.ExitResult cleanup,RetirementResult retirement,Admission admission,Label invalid);
        /** Actual callee result/owner transfer, loan return and origin identity proof. Payload is rebound into caller's logical graph. */
        Received receive(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,PacketHeader packet,PacketChoice choice,Slot decoded,Admission admission,Label invalid);
        /** Publish a checked logical result or edge payload, including any required owner/custody reshape. */
        Slot publish(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Slot source,Slot projected,Slot destination,Reg actualOrigin,Admission admission,Label invalid);
        /** Ordered actual cleanup, escape verification, owner/borrow transfer and terminal frame plan. */
        ExitPrepared prepareExit(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,Cause cause,Slot original,Slot payload,Reg origin,R8NativeCleanupLowering.ExitResult cleanup,R8NativeSharedBoundary.Plan sharedReturn,R8NativeOwnerBoundary.Plan ownerReturn,R8NativeCallBorrow.ReturnPlan borrowReturn,R8NativeCallBorrow.CopyReturnPlan copyReturn,R8NativePrivateCarrierTransfer.Plan carrierReturn,Admission admission,Label invalid);
        SharedFrame shareReturnFrame(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,R8NativeSharedBoundary.Plan returned,Cause cause,Admission admission,Label unavailable,Label unknown);
        OwnerFrame ownerReturnFrame(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,R8NativeOwnerBoundary.Plan returned,Admission admission,Label unavailable,Label unknown);
        OwnerFrame combinedOwnerReturnFrame(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,R8NativeOwnerBoundary.Plan returned,R8NativeCallBorrow.CopyReturnPlan ordinary,Admission admission,Label unavailable,Label unknown);
        BorrowReturnFrame borrowReturnFrame(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,R8NativeCallBorrow.ReturnPlan returned,Admission admission,Label unavailable,Label unknown);
        Reg reconcileReturnBorrowFailure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,R8NativeCallBorrow.ReturnPlan returned,boolean unknown,Admission admission,Label invalid);
        Terminal finishReturnBorrowFailure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,R8NativeCallBorrow.ReturnPlan returned,boolean unknown,Reg observation,RetirementResult retirement,Admission admission,Label invalid);
        CopyReturnFrame copyReturnFrame(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,R8NativeCallBorrow.CopyReturnPlan returned,Admission admission,Label unavailable,Label unknown);
        ReturnTransactionFrame returnTransaction(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,
                                                  R8NativeCallBorrow.CopyReturnPlan returned,R8NativeSharedBoundary.Plan shared,R8NativeOwnerBoundary.Plan owner,
                                                  R8NativePrivateCarrierTransfer.Plan carrier,Cause cause,Admission admission,Label unavailable,Label unknown);
        CarrierFrame carrierReturnFrame(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,R8NativePrivateCarrierTransfer.Plan returned,Cause cause,Admission admission,Label unavailable,Label unknown);
        Reg reconcileReturnCarrierFailure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,R8NativePrivateCarrierTransfer.Plan returned,Cause cause,boolean unknown,Admission admission,Label invalid);
        Terminal finishReturnCarrierFailure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,R8NativePrivateCarrierTransfer.Plan returned,Cause cause,boolean unknown,Reg observation,RetirementResult retirement,Admission admission,Label invalid);
        Reg reconcileReturnCopyFailure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,R8NativeCallBorrow.CopyReturnPlan returned,Cause cause,boolean unknown,Admission admission,Label invalid);
        Terminal finishReturnCopyFailure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,R8NativeCallBorrow.CopyReturnPlan returned,Cause cause,boolean unknown,Reg observation,RetirementResult retirement,Admission admission,Label invalid);
        Reg reconcileReturnOwnerFailure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,R8NativeOwnerBoundary.Plan returned,Cause cause,boolean unknown,Admission admission,Label invalid);
        Terminal finishReturnOwnerFailure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,R8NativeOwnerBoundary.Plan returned,Cause cause,boolean unknown,Reg observation,RetirementResult retirement,Admission admission,Label invalid);
        Reg reconcileReturnShareFailure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,R8NativeSharedBoundary.Plan returned,Cause cause,boolean unknown,Admission admission,Label invalid);
        Terminal finishReturnShareFailure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,ExitPrepared prepared,R8NativeSharedBoundary.Plan returned,Cause cause,boolean unknown,Reg observation,RetirementResult retirement,Admission admission,Label invalid);
        /** Admit the exact current frame after actual escape, owner and loan settlement. Provider retains all closure evidence and reserves scratch. */
        CapabilityCloseMaterial capabilityLoanClosure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,R8LegalIR.Operation operation,R8CallRuntime.Cause cause,Slot primaryValue,Reg terminalEvidence,R8NativeCleanupLowering.ExitResult cleanup,EnteredCapability entered,Admission admission,Label unknown);
        ImmutableLoanClosure immutableLoanClosure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,R8LegalIR.Operation operation,R8CallRuntime.Cause cause,Slot primaryValue,Reg terminalEvidence,R8NativeCleanupLowering.ExitResult cleanup,R8NativeImmutableLoanEntry.EntryRows entered,Admission admission,Label unknown);
        OrdinaryLoanClosure ordinaryLoanClosure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,R8LegalIR.Operation operation,R8CallRuntime.Cause cause,Slot primaryValue,Reg terminalEvidence,R8NativeCleanupLowering.ExitResult cleanup,R8NativeOrdinaryLoanEntry.EntryRows entered,Admission admission,Label invalid);
        DynamicLoanClosure dynamicLoanClosure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,R8LegalIR.Operation operation,R8CallRuntime.Cause cause,Slot primaryValue,Reg terminalEvidence,R8NativeCleanupLowering.ExitResult cleanup,R8NativeCallBorrow.CloseResult ordinaryClosure,List<R8NativeDynamicLoan.Plan> actual,Admission admission,Label invalid);
        R8NativeDynamicReadLoans.CloseReservation dynamicReadClosure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,R8LegalIR.Operation operation,R8CallRuntime.Cause cause,Slot primaryValue,Reg terminalEvidence,R8NativeCleanupLowering.ExitResult cleanup,R8NativeDynamicReadLoans.Binding retained,Admission admission,Label unknown);
        FrameRetirement frameRetirement(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,R8LegalIR.Operation operation,R8CallRuntime.Cause cause,Slot primaryValue,Reg terminalEvidence,R8NativeCleanupLowering.ExitResult cleanup,R8NativeDynamicReadLoans.CloseResult dynamicReadClosure,R8NativeImmutableLoanEntry.CloseResult immutableLoanClosure,Reg capabilityLoanClosure,R8NativeCallBorrow.CloseResult ordinaryLoanClosure,R8NativeDynamicLoan.CloseResult dynamicLoanClosure,Admission admission,Label invalid);
        Terminal finishRetirementFailure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,Cause cause,ExitPrepared prepared,RetirementResult retirement,Admission admission,Label invalid);
        Terminal finishExit(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,Cause cause,ExitPrepared prepared,RetirementResult retirement,Admission admission,Label invalid);
        /** Actual raise/resume scope exit and selected packet origin; no guessed origin or repeated cleanup. */
        Routed routeException(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,Slot exception,Edge localEdge,R8NativeCleanupLowering.ExitResult cleanup,Admission admission,Label invalid);
        Slot landingPad(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Slot incoming,Slot destination,Admission admission,Label invalid);
        R8NativeActorResultTransport.FunctionGrant functionAddress(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Signature signature,R8NativeProtectedCalls.FunctionAddressPlan plan,Admission admission,Label invalid);
        /** Finalize a frame whose original trap or blocked occurrence has already been independently journaled and settled. */
        Reg finishObservedFailure(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,R8LegalIR.Operation operation,R8CallRuntime.Cause primary,R8NativeCleanupLowering.ExitResult cleanup,RetirementResult retirement,Admission admission,Label invalid);
        /** The cooperative task stop is tied to an actual acknowledged request and this already settled BLOCKED source. */
        void verifyObservedCancellation(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,Admission admission,Reg actualStopIntent,Reg blockedSourceObservation,Label unknown);
        Reg finishObservedCancellation(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,Admission admission,Reg actualStopIntent,Reg blockedSourceObservation,R8NativeCleanupLowering.ExitResult cleanup,RetirementResult retirement,Label unknown);
        /** Preserve the original cause and typed payload; close or hold the actual frame on non-successful cleanup. */
        Terminal cleanupTerminal(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,R8LegalIR.Operation operation,R8CallRuntime.Cause primary,Slot primaryValue,Reg primaryOrigin,R8NativeCleanupLowering.ExitResult cleanup,RetirementResult retirement,Admission admission,Label invalid);
    }
    private record DepthExit(Reg attempted,Reg status,Reg observation,Reg cleanupObservation){}
    private record Entered(FunctionEntry entry,EntryFrames frames,List<Slot> arguments,R8NativeOrdinaryLoanEntry.EntryRows ordinaryLoans,R8NativeImmutableLoanEntry.EntryRows immutableLoans,R8NativeDynamicLoanEntry.EntryRows dynamicLoans,EnteredCapability capabilityLoans,R8NativeDynamicReadLoans.Binding dynamicReadRegistry,DepthExit depthExit){Entered{arguments=List.copyOf(arguments);}}
    private final Graph graph;private final R8LogicalLayout.Layouts layouts;private final Map<String,FunctionEntry> entries;private final R8NativeProtectedCalls protectedCalls;private final Environment authority;private final Cleanup cleanup;private final PackAllocation packs;private final ManagedEnvironment managed;private final Supplier<String> ids;private final R8SymbolJson.Checkpoint checkpoint;
    private final Map<String,EntryBinding> bindings=new LinkedHashMap<>();private final Map<R8WordBuilder,Entered> active=new java.util.IdentityHashMap<>();
    R8NativeFunctionTransport(Graph graph,R8LogicalLayout.Layouts layouts,Map<String,FunctionEntry> entries,R8NativeProtectedCalls protectedCalls,Environment authority,Cleanup cleanup,PackAllocation packs,ManagedEnvironment managed,Supplier<String> ids,R8SymbolJson.Checkpoint checkpoint){this.graph=Objects.requireNonNull(graph);this.layouts=Objects.requireNonNull(layouts);this.entries=Map.copyOf(entries);this.protectedCalls=Objects.requireNonNull(protectedCalls);this.authority=authority;this.cleanup=Objects.requireNonNull(cleanup);this.packs=Objects.requireNonNull(packs);this.managed=Objects.requireNonNull(managed);this.ids=Objects.requireNonNull(ids);this.checkpoint=Objects.requireNonNull(checkpoint);if(layouts.graph()!=graph||!this.entries.keySet().equals(graph.functions().keySet()))throw invalid("Actual accepted function entry population differs");for(var item:this.entries.entrySet())if(item.getValue().graph()!=graph||item.getValue().function()!=graph.functions().get(item.getKey()))throw invalid("Private entry bound to different graph/function");}
    /** The product owns plain packet/depth/receipt paths. A specialized transport provider is
     * consulted only by the actual operation that needs its independently installed authority. */
    private Environment authority(){
        if(authority==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual specialized native function transport authority unavailable");
        return authority;
    }
    private FunctionEntry entry(Function function){FunctionEntry entry=entries.get(function.id());if(entry==null||entry.function()!=function)throw invalid("Actual local function entry unavailable");return entry;}
    private EntryBinding bound(Function function){return bindings.computeIfAbsent(function.id(),id->{FunctionEntry actual=entry(function);EntryBinding binding=Objects.requireNonNull(protectedCalls.entry(actual));if(!binding.function().signature().equals(actual.signature()))throw invalid("Private function machine signature differs from the actual retained entry plan");return binding;});}
    R8NativeSelector.FunctionBinding binding(Function function){return bound(function).function();}
    private Entered entered(R8WordBuilder b){Entered value=active.get(b);if(value==null)throw invalid("Actual private source frame entry was not constructed");return value;}
    boolean hasEnteredFrame(R8WordBuilder builder){return active.containsKey(builder);}
    /** Called only after the original frame's semantic terminal occurrence has been observed and settled. */
    void finalizeFrame(R8WordBuilder b,NativeContext context,int status,Label unknown){
        if(status==2){protectedCalls.holdEntered(b,context,unknown);return;}Entered frame=entered(b);DepthExit depth=frame.depthExit();
        protectedCalls.closeKnown(b,context,frame.entry(),depth.attempted(),depth.status(),depth.observation(),depth.cleanupObservation(),status,unknown);
    }
    R8NativeOrdinaryLoanEntry.EntryRows ordinaryEntryRows(R8WordBuilder builder){return entered(builder).ordinaryLoans();}
    R8NativeDynamicLoanEntry.EntryRows dynamicEntryRows(R8WordBuilder builder){return entered(builder).dynamicLoans();}
    R8NativeDynamicReadLoans.Binding dynamicReadRegistry(R8WordBuilder builder){return entered(builder).dynamicReadRegistry();}
    void enter(R8WordBuilder b,Function function,Registers values,NativeContext context,Label preflightFailure,Label unknown){checkpoint.check();FunctionEntry entry=entry(function);EntryBinding binding=bound(function);if(active.containsKey(b))throw invalid("Duplicate private function entry construction");EntryFrames frames=R8NativeValueFrame.validateFunctionEntry(b,context,entry,binding.runtimeProfileDigest(),binding.liveMask(),binding.admission(),preflightFailure);List<Slot> decoded=R8NativeValueFrame.loadFrame(b,graph,frames.arguments(),preflightFailure);
        // The exact committed packet/entry receipt was independently checked above. Plain copyable
        // values have no dependent runtime identity to adopt from the caller.
        boolean startupProtected=R8NativeStartupBank.entryArguments(entry)&&R8NativeStartupBank.protectedCount(entry)>0;
        List<Slot> actual;
        if(decoded.stream().allMatch(value->plain(graph,value)))actual=decoded;
        else if(startupProtected){protectedCalls.verifyStartupProtectedEntry(b,entry,decoded,unknown);actual=decoded;}
        else actual=List.copyOf(authority().enter(b,context,entry,frames,decoded,preflightFailure,unknown));
        if(actual.size()!=decoded.size())throw invalid("Actual private entry argument population differs");for(int i=0;i<actual.size();i++){preservePacket(b,graph,decoded.get(i),actual.get(i),unknown);Slot destination=values.get(decoded.get(i).id().kind(),decoded.get(i).id().id());copy(b,actual.get(i),destination);}protectedCalls.enter(b,context,entry,frames,unknown);R8NativeOrdinaryLoanEntry.EntryRows loans=null;if(R8NativeOrdinaryLoanEntry.needsCapture(entry,actual)){var env=managed.actual(b,context,unknown);loans=R8NativeOrdinaryLoanEntry.capture(b,env,entry,frames,actual,Objects.requireNonNull(authority().enteredOrdinaryLoans(b,context,entry,frames,actual,unknown)),unknown);}R8NativeImmutableLoanEntry.EntryRows immutableLoans=null;if(R8NativeImmutableLoanEntry.needsCapture(entry,actual)){var env=managed.actual(b,context,unknown);immutableLoans=R8NativeImmutableLoanEntry.capture(b,env,entry,frames,actual,Objects.requireNonNull(authority().enteredImmutableLoans(b,context,entry,frames,actual,unknown)),unknown);}R8NativeDynamicLoanEntry.EntryRows dynamicLoans=null;if(R8NativeDynamicLoanEntry.needsCapture(entry,actual)){var env=managed.actual(b,context,unknown);dynamicLoans=R8NativeDynamicLoanEntry.capture(b,env,entry,frames,actual,Objects.requireNonNull(authority().enteredDynamicLoans(b,context,entry,frames,actual,unknown)),unknown);}EnteredCapability capabilityLoans=captureCapabilityLoans(b,context,entry,frames,actual,unknown);R8NativeDynamicReadLoans.Binding dynamicReadRegistry=null;
        if(R8NativeDynamicReadLoans.needed(entry)){var env=managed.actual(b,context,unknown);var material=Objects.requireNonNull(authority().enteredDynamicReadRegistry(b,context,entry,frames,unknown));dynamicReadRegistry=R8NativeDynamicReadLoans.capture(b,env,entry,frames,material,unknown);}
        protectedCalls.entryReady(b,context,unknown);
        DepthExit depthExit=new DepthExit(b.literal(0),b.literal(2),b.literal(0),b.literal(0));active.put(b,new Entered(entry,frames,actual,loans,immutableLoans,dynamicLoans,capabilityLoans,dynamicReadRegistry,depthExit));}
    private EnteredCapability captureCapabilityLoans(R8WordBuilder b,NativeContext context,FunctionEntry entry,EntryFrames frames,List<Slot> entered,Label unknown){
        List<R8NativePrivateCarrierTransfer.Leaf> loans=new ArrayList<>();R8NativeManagedLowering.Environment env=null;List<ParamSpec> parameters=entry.function().signature().parameters();
        for(int i=0;i<parameters.size();i++){ParamSpec parameter=parameters.get(i);Slot source=entered.get(i);if(!parameter.passMode().equals("BORROW")||!R8NativePrivateCarrierTransfer.needsTransport(source))continue;
            if(env==null)env=managed.actual(b,context,unknown);var plan=R8NativePrivateCarrierTransfer.plan(b,env,i,parameter,source,unknown);for(var leaf:plan.leaves())if(R8NativeCapabilityLoan.supports(leaf))loans.add(leaf);
        }if(loans.isEmpty())return null;
        CapabilityEntryMaterial material=Objects.requireNonNull(authority().enteredCapabilityLoans(b,context,entry,frames,loans,unknown));Reg directory=directory(b,context,unknown),gate=directoryLock(b,directory);pointer(b,material.monitorGate(),4,unknown);constant(b,eq(b,material.monitorGate(),gate),0,unknown);
        Label uncertain=b.label("capability-entry-loan-unresolved"),ready=b.label("capability-entry-loan-ready");acquire(b,material.monitorGate());acquire(b,gate);
        var actual=R8NativeCapabilityLoan.captureLocked(b,env,directory,entry,frames,material.frame(),loans,material.layout(),material.monitorEvidence(),material.authority(),uncertain);release(b,gate);release(b,material.monitorGate());b.jump(ready);
        b.mark(uncertain);release(b,gate);release(b,material.monitorGate());b.jump(unknown);b.mark(ready);return new EnteredCapability(actual,material.layout());
    }
    Reg holdGateDenial(R8WordBuilder b,NativeContext context,Reg originalStatus,Label invalid){
        Entered state=entered(b);
        if(plainFrame(state)){
            nonzero(b,originalStatus,invalid);atMost(b,originalStatus,b.literal(2),invalid);
            // The original denial is already journaled by the actor authority. Retain the actual entered receipt and scope.
            protectedCalls.holdEntered(b,context,invalid);return b.literal(2);
        }
        Reg actual=Objects.requireNonNull(authority().holdDeniedFrame(b,context,state.entry(),state.frames(),originalStatus,invalid));constant(b,actual,2,invalid);protectedCalls.holdEntered(b,context,invalid);return actual;
    }
    /** Protected boundary preparation may rebind authenticated handles, but cannot alter logical scalar bits or active selectors. */
    static void preserveBits(R8WordBuilder b,Graph graph,Slot source,Slot receiving,Label invalid){
        if(source==null||receiving==null){if(source!=receiving)throw invalid("Exact boundary value/void population differs");return;}
        Slot recipient=boundaryRebind(graph,source,receiving);
        List<Reg> before=R8NativeValueLowering.snapshotActive(b,graph,source,invalid),after=R8NativeValueLowering.snapshotActive(b,graph,recipient,invalid);
        for(int i=0;i<source.pieces().size();i++){
            var piece=source.pieces().get(i);
            boolean unionSelector=!piece.path().isEmpty()&&piece.path().get(piece.path().size()-1).kind().equals("UNION_ACTIVE_IDENTITY");
            if(unionSelector||piece.type().kind()==TypeKind.RAW_PTR||!piece.representation().equals("PROTECTED_DESCRIPTOR"))equal(b,before.get(i),after.get(i),invalid);
            else if(piece.type().kind()==TypeKind.REFERENCE&&R8TypedCore.bool(piece.type().definition(),"nullable"))require(b,binary(b,"OR",not(b,eq(b,before.get(i),b.literal(0))),eq(b,after.get(i),b.literal(0))),invalid);
        }
    }
    /** The sealed private frame already names actual receiving carriers. Entry/receipt can bind them, but cannot substitute another protected handle or data word. */
    static void preservePacket(R8WordBuilder b,Graph graph,Slot source,Slot receiving,Label invalid){
        if(source==null||receiving==null){if(source!=receiving)throw invalid("Actual sealed packet value/void differs");return;}
        Slot recipient=boundaryRebind(graph,source,receiving);
        List<Reg> before=R8NativeValueLowering.snapshotActive(b,graph,source,invalid),after=R8NativeValueLowering.snapshotActive(b,graph,recipient,invalid);
        for(int i=0;i<before.size();i++)equal(b,before.get(i),after.get(i),invalid);
    }
    private static Slot boundaryRebind(Graph graph,Slot source,Slot receiving){
        if(source.type()==receiving.type())return R8NativeValueFrame.rebind(receiving,source.id(),source.type(),source.pieces());
        if(!plain(graph,source)||!plain(graph,receiving)||!sameType(source.type(),receiving.type())||source.pieces().size()!=receiving.pieces().size())
            throw invalid("Actual cross-module boundary nominal type differs");
        for(int i=0;i<source.pieces().size();i++){
            var a=source.pieces().get(i);var c=receiving.pieces().get(i);
            if(!sameType(a.type(),c.type())||a.byteOffset()!=c.byteOffset()||a.bitWidth()!=c.bitWidth()||!a.path().equals(c.path())||!a.representation().equals(c.representation()))throw invalid("Actual cross-module boundary piece differs");
        }
        return new Slot(source.id(),source.type(),source.pieces(),receiving.registers());
    }
    private static void copy(R8WordBuilder b,Slot source,Slot destination){Slot mapped=R8NativeValueFrame.rebind(source,destination.id(),destination.type(),destination.pieces());R8NativeValueLowering.copy(b,destination.registers(),mapped.registers());}
    static boolean plainType(Graph graph,Type type){
        if(type==null||!type.copyable()||type.linear())return false;
        return switch(type.kind()){
            case BOOL,INT,FLOAT->true;
            case VECTOR,ARRAY->plainType(graph,graph.type(type.elementTypeId()));
            case RECORD,TUPLE,UNION,VARIANT->type.components().stream().allMatch(c->c.typeId()==null||plainType(graph,graph.type(c.typeId())));
            default->false;
        };
    }
    private static boolean plain(Graph graph,Slot value){return value==null||plainType(graph,value.type());}
    private boolean plainFrame(Entered current){
        // Selection is about custody that crosses the private-call boundary.
        // The exit still reads the actual scope inventory under the protected
        // directory/atomic gates before publishing empty-scope retirement.
        return current.ordinaryLoans()==null&&current.immutableLoans()==null&&current.dynamicLoans()==null&&current.capabilityLoans()==null&&current.dynamicReadRegistry()==null
                &&(current.arguments().stream().allMatch(slot->plain(graph,slot))||R8NativeStartupBank.entryArguments(current.entry())&&R8NativeStartupBank.protectedCount(current.entry())>0);
    }
    /** Only the known observed cleanup and protected scope-inventory result authorize a physical
     * trapped completion. An unavailable observation remains unresolved, never successful. */
    private static Terminal plainFailure(R8WordBuilder b,R8NativeCleanupLowering.ExitResult cleanup,RetirementResult retirement,Label unknown){
        Reg status=b.literal(2),observation=b.fresh("plain-frame-failure-evidence");b.move(observation,cleanup.observation());
        Label unresolved=b.label("plain-frame-failure-unresolved"),ready=b.label("plain-frame-failure-classified");
        b.branchZero(ult(b,cleanup.status(),b.literal(2)),unresolved);b.branchZero(eq(b,retirement.attempted(),b.literal(1)),unresolved);b.branchZero(eq(b,retirement.actual().status(),b.literal(0)),unresolved);
        b.literal(status,1);b.move(observation,retirement.actual().observation());b.jump(ready);b.mark(unresolved);b.jump(ready);b.mark(ready);
        nonzero(b,observation,unknown);return new Terminal(status,observation);
    }
    /** Rebind only independently resolved plain values across module-local type registries.
     * The destination pieces are produced by the caller's accepted FunctionEntry. */
    private Slot plainResult(Function caller,Graph owner,Slot source){
        if(source==null||owner==graph)return source;
        Type type=graph.type(source.type().id());if(!plainType(owner,source.type())||!plainType(graph,type)||!sameType(source.type(),type))throw invalid("Exact cross-module plain result type differs");
        var pieces=entry(caller).transportPieces(source.id(),type);
        if(pieces.size()!=source.pieces().size())throw invalid("Actual cross-module plain result piece count differs");
        List<Reg> words=new ArrayList<>();
        for(int i=0;i<pieces.size();i++){
            var a=source.pieces().get(i);var target=pieces.get(i);checkpoint.check();
            if(!sameType(a.type(),target.type())||a.byteOffset()!=target.byteOffset()||a.bitWidth()!=target.bitWidth()||!a.path().equals(target.path())||!a.representation().equals(target.representation()))throw invalid("Actual cross-module plain result representation differs");
            words.add(source.registers().get(i));
        }
        return new Slot(source.id(),type,pieces,words);
    }
    private static boolean sameType(Type a,Type c){return c!=null&&a.id().equals(c.id())&&a.kind()==c.kind()&&R8ForeignBinding.wire(a.syntax()).equals(R8ForeignBinding.wire(c.syntax()));}
    private static String attrId(Node node,String name){Value v=R8SymbolCodec.content(node.attributes().field(name));return v instanceof RecordValue r?R8TypedCore.text(r,"id"):R8TypedCore.text(v);}
    private Signature signature(Node node){Signature expected=graph.signatures().get(attrId(node,node.opId().equals("call.indirect")?"expected_signature":"signature"));if(expected==null||!"DP09-PRIVATE-CALL".equals(expected.abi())||!expected.abi().equals(expected.callingConvention()))throw invalid("Actual private callable signature absent");return expected;}
    private static List<Slot> arguments(Node node,Registers values){List<Slot> result=new ArrayList<>();for(Value v:R8TypedCore.seq(node.operands().get(1)))result.add(values.reference(R8TypedCore.record(v)));return List.copyOf(result);}
    private void candidate(Candidate selected,R8LegalIR.Operation operation,Signature expected,String calleeKind){FunctionCall call=selected.plan();Signature actual=call.entry().function().signature();if(!actual.id().equals(expected.id())||!R8ForeignBinding.signatureHash(actual,checkpoint).equals(R8ForeignBinding.signatureHash(expected,checkpoint))||call.entry().graph().target()!=graph.target()||!call.authority().siteId().equals(operation.id()))throw invalid("Actual selected private callsite/signature differs");R8AbiEvidence.CalleeKind mode=switch(calleeKind){case "FUNCTION"->R8AbiEvidence.CalleeKind.AIC_DIRECT;case "IMPORT"->R8AbiEvidence.CalleeKind.AIC_IMPORT;case "VALUE"->R8AbiEvidence.CalleeKind.AIC_INDIRECT;default->throw invalid("Unknown private callee identity kind");};if(call.authority().calleeKind()!=mode||selected.planAddress().request().target()!=graph.target()||!selected.planAddress().request().addressSpace().equals("STATIC")||selected.planAddress().request().addend().signum()!=0)throw invalid("Actual private plan address/callee authority differs");}
    private void terminal(R8WordBuilder b,Terminal actual,Continuation continuation,Label invalid,boolean allowComplete){if(actual==null)throw invalid("Actual caller terminal observation unavailable");Label complete=b.label("call-terminal-completed"),trapped=b.label("call-terminal-trapped"),unknown=b.label("call-terminal-unknown");if(allowComplete)b.branchZero(actual.status(),complete);b.branchZero(b.binary("XOR",actual.status(),b.literal(1)),trapped);b.branchZero(b.binary("XOR",actual.status(),b.literal(2)),unknown);b.jump(invalid);
        b.mark(trapped);nonzero(b,actual.callerObservation(),invalid);continuation.observedCallTerminal(1,actual.callerObservation(),false);b.mark(unknown);nonzero(b,actual.callerObservation(),invalid);continuation.observedCallTerminal(2,actual.callerObservation(),true);if(allowComplete){b.mark(complete);nonzero(b,actual.callerObservation(),invalid);}
    }
    private static RecordValue unwind(Signature signature){return R8TypedCore.record(signature.syntax().field("unwind_policy"));}
    private static RecordValue returns(Signature signature){return R8TypedCore.record(unwind(signature).field("return_error"));}
    private Component alternative(Type variant,BigInteger tag){if(variant==null||variant.kind()!=TypeKind.VARIANT)throw invalid("Actual declared return/error carrier must be a variant");return variant.components().stream().filter(c->tag.equals(c.tag())).findFirst().orElseThrow(()->invalid("Exact variant alternative tag absent"));}
    private static boolean rootTag(R8LegalIR.Piece p){return p.path().size()==1&&p.path().get(0).kind().equals("VARIANT_TAG");}
    private Reg tagEquals(R8WordBuilder b,Slot variant,BigInteger tag){Type type=variant.type();Type tagType=graph.type(type.field("tag_type"));if(type.kind()!=TypeKind.VARIANT||tagType==null)throw invalid("Exact variant selector unavailable");BigInteger bits=tag.and(BigInteger.ONE.shiftLeft(tagType.width()).subtract(BigInteger.ONE));long offset=layouts.get(type.id()).variant().tagOffset().longValueExact();Reg equal=b.literal(1);int count=0;for(int i=0;i<variant.pieces().size();i++){var p=variant.pieces().get(i);if(rootTag(p)){int shift=Math.toIntExact(Math.multiplyExact(Math.subtractExact(p.byteOffset(),offset),8));equal=and(b,equal,eq(b,variant.registers().get(i),b.literal(bits.shiftRight(shift).and(R8NativeNumerics.MASK64))));count+=p.bitWidth();}}if(count!=tagType.width())throw invalid("Actual complete variant tag pieces unavailable");return equal;}
    private Slot fresh(R8WordBuilder b,Slot shape){List<Reg> words=new ArrayList<>();for(var p:shape.pieces()){Reg reg=b.fresh("private-projection");b.literal(reg,0);words.add(reg);}return new Slot(shape.id(),shape.type(),shape.pieces(),words);}
    private Slot packetSlot(R8WordBuilder b,FunctionEntry entry,PacketChoice choice){if(choice.slotIndex()<0)return null;var shape=entry.result().slots().get(choice.slotIndex());List<Reg> words=new ArrayList<>();for(var p:shape.pieces()){Reg word=b.fresh("private-completion");b.literal(word,0);words.add(word);}return new Slot(shape.logical(),shape.type(),shape.pieces().stream().map(R8NativeHelperPlans.PieceShape::piece).toList(),words);}
    private static boolean member(R8LegalIR.Piece p,Component alternative){return !p.path().isEmpty()&&p.path().get(0).kind().equals("VARIANT_PAYLOAD")&&p.path().get(0).id().equals(alternative.id())&&p.path().get(0).activeTag().equals(alternative.tag().toString());}
    private static List<R8LegalIR.PathStep> tail(R8LegalIR.Piece p){return p.path().subList(1,p.path().size());}
    /** Project only the proven active variant alternative, including nested protected identity pieces. */
    private Slot project(R8WordBuilder b,Slot source,Component selected,Slot destination){if(!destination.type().id().equals(selected.typeId()))throw invalid("Projected variant exact payload TypeId differs");long offset=layouts.get(source.type().id()).variant().payloadOffset().longValueExact();Slot out=fresh(b,destination);
        for(int j=0;j<out.pieces().size();j++){var expected=out.pieces().get(j);int found=-1;for(int i=0;i<source.pieces().size();i++){var p=source.pieces().get(i);if(member(p,selected)&&tail(p).equals(expected.path())&&p.type()==expected.type()&&p.bitWidth()==expected.bitWidth()&&p.byteOffset()==Math.addExact(offset,expected.byteOffset())){if(found>=0)throw invalid("Duplicate exact active variant projection");found=i;}}if(found<0)throw invalid("Actual active variant projection piece missing");b.move(out.registers().get(j),source.registers().get(found));}return out;
    }
    private void setTag(R8WordBuilder b,Slot target,BigInteger tag){Type tagType=graph.type(target.type().field("tag_type"));BigInteger bits=tag.and(BigInteger.ONE.shiftLeft(tagType.width()).subtract(BigInteger.ONE));long offset=layouts.get(target.type().id()).variant().tagOffset().longValueExact();for(int i=0;i<target.pieces().size();i++)if(rootTag(target.pieces().get(i))){int shift=Math.toIntExact(Math.multiplyExact(target.pieces().get(i).byteOffset()-offset,8));b.literal(target.registers().get(i),bits.shiftRight(shift).and(R8NativeNumerics.MASK64));}}
    /** Construct a declared active carrier; other payload register words remain inactive. */
    private Slot construct(R8WordBuilder b,Slot source,Slot destination,BigInteger tag){Slot out=fresh(b,destination);Component selected=alternative(out.type(),tag);if(source==null||!source.type().id().equals(selected.typeId()))throw invalid("Actual constructed variant payload TypeId differs");long offset=layouts.get(out.type().id()).variant().payloadOffset().longValueExact();setTag(b,out,tag);int copied=0;
        for(int j=0;j<out.pieces().size();j++){var target=out.pieces().get(j);if(!member(target,selected))continue;int found=-1;for(int i=0;i<source.pieces().size();i++){var p=source.pieces().get(i);if(tail(target).equals(p.path())&&p.type()==target.type()&&p.bitWidth()==target.bitWidth()&&target.byteOffset()==Math.addExact(offset,p.byteOffset())){if(found>=0)throw invalid("Ambiguous exact variant construction piece");found=i;}}if(found<0)throw invalid("Actual variant construction piece missing");b.move(out.registers().get(j),source.registers().get(found));copied++;}if(copied!=source.pieces().size())throw invalid("Actual active variant payload piece count differs");return out;
    }
    private Slot constructFromProjection(R8WordBuilder b,Slot source,Component selected,Slot destination,BigInteger targetTag){Slot out=fresh(b,destination);Component targetAlternative=alternative(out.type(),targetTag);if(!Objects.equals(selected.typeId(),targetAlternative.typeId()))throw invalid("Exact tagged error projection type differs");long sourceOffset=layouts.get(source.type().id()).variant().payloadOffset().longValueExact(),destOffset=layouts.get(out.type().id()).variant().payloadOffset().longValueExact();setTag(b,out,targetTag);
        for(int j=0;j<out.pieces().size();j++){var target=out.pieces().get(j);if(!member(target,targetAlternative))continue;int found=-1;for(int i=0;i<source.pieces().size();i++){var p=source.pieces().get(i);if(member(p,selected)&&tail(p).equals(tail(target))&&p.type()==target.type()&&p.bitWidth()==target.bitWidth()&&p.byteOffset()-sourceOffset==target.byteOffset()-destOffset){if(found>=0)throw invalid("Ambiguous exact error carrier projection");found=i;}}if(found<0)throw invalid("Actual tagged error payload piece missing");b.move(out.registers().get(j),source.registers().get(found));}return out;
    }
    private static String parentScope(Map<String,RecordValue> scopes,String id){Value parent=R8TypedCore.option(scopes.get(id).field("parent_scope_id"));return parent==null?null:R8TypedCore.text(parent);}
    private static List<String> cleanupPolicies(Function function,Node node,R8CallRuntime.Cause cause,Edge local){
        RecordValue attributes=R8TypedCore.record(function.syntax().field("attributes"));Map<String,RecordValue> scopes=R8TypedCore.index(attributes,"handler_scopes","E_TYPE");String current=null;
        if(cause==R8CallRuntime.Cause.TYPED_UNWIND&&node.opId().equals("resume")){String unwound=R8TypedCore.text(node.attributes(),"unwind_scope");if(!scopes.containsKey(unwound))throw invalid("Exact resume handler cleanup scope absent");current=parentScope(scopes,unwound);}
        else if(cause==R8CallRuntime.Cause.TYPED_UNWIND&&node.opId().equals("exception.raise")){String declared=R8TypedCore.text(node.attributes(),"handler_scope");if(scopes.containsKey(declared))current=declared;}
        else{int greatest=-1;for(var item:scopes.entrySet())if(R8TypedCore.set(item.getValue(),"protected_block_ids").contains(node.blockId())){int depth=0;Set<String> seen=new LinkedHashSet<>();for(String id=item.getKey();id!=null;id=parentScope(scopes,id)){if(!seen.add(id))throw invalid("Cleanup handler scope cycle");depth++;}if(depth>greatest){greatest=depth;current=item.getKey();}}}
        List<String> result=new ArrayList<>();boolean matched=local==null;for(String id=current;id!=null;id=parentScope(scopes,id)){RecordValue scope=scopes.get(id);result.add(R8TypedCore.text(scope,"cleanup_policy_id"));if(local!=null&&R8TypedCore.records(scope,"handlers").stream().anyMatch(handler->R8TypedCore.text(handler,"handler_block_id").equals(local.targetBlock())&&R8TypedCore.text(handler,"exception_type").equals(local.payloadType().id()))){matched=true;break;}}
        if(!matched)throw invalid("Selected local exception edge lacks exact exited cleanup scope");if(local==null){List<RecordValue> frame=R8TypedCore.records(attributes,"cleanup_policies").stream().filter(policy->R8TypedCore.text(policy,"scope_kind").equals("FUNCTION_FRAME")).toList();if(frame.size()>1)throw invalid("Ambiguous function-frame cleanup policy");if(!frame.isEmpty())result.add(R8TypedCore.text(frame.get(0),"id"));}return List.copyOf(result);
    }
    private R8NativeCleanupLowering.ExitResult emitCleanup(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,R8CallRuntime.Cause cause,Edge local,Label invalid){
        return Objects.requireNonNull(cleanup.emit(b,context,function,operation,cause,cleanupPolicies(function,operation.node(),cause,local),invalid));
    }
    private Reg closeCapabilityLoans(R8WordBuilder b,NativeContext context,Entered current,R8NativeManagedLowering.Environment env,R8LegalIR.Operation operation,R8CallRuntime.Cause cause,Slot primaryValue,Reg terminalEvidence,R8NativeCleanupLowering.ExitResult cleanup,Admission admission,Label unknown){
        if(current.capabilityLoans()==null)return null;EnteredCapability entered=current.capabilityLoans();CapabilityCloseMaterial material=Objects.requireNonNull(authority().capabilityLoanClosure(b,context,current.entry(),current.frames(),operation,cause,primaryValue,terminalEvidence,cleanup,entered,admission,unknown));
        equal(b,material.terminal().evidence(),terminalEvidence,unknown);Reg directory=directory(b,context,unknown),gate=directoryLock(b,directory);pointer(b,material.monitorGate(),4,unknown);constant(b,eq(b,material.monitorGate(),gate),0,unknown);
        Label uncertain=b.label("capability-frame-release-unresolved"),ready=b.label("capability-frame-release-known");acquire(b,material.monitorGate());acquire(b,gate);
        Reg observed=R8NativeCapabilityLoan.closeLocked(b,env,directory,entered.entry(),material.terminal(),entered.layout(),material.monitorEvidence(),material.authority(),uncertain);
        Reg receipt=material.observer().committedLocked(b,entered.entry(),material.terminal(),observed,uncertain);nonzero(b,receipt,uncertain);release(b,gate);release(b,material.monitorGate());b.jump(ready);
        b.mark(uncertain);material.observer().unresolvedLocked(b,entered.entry(),material.terminal());release(b,gate);release(b,material.monitorGate());b.jump(unknown);b.mark(ready);return receipt;
    }
    private R8NativeCallBorrow.CloseResult closeOrdinaryLoans(R8WordBuilder b,NativeContext context,Entered current,R8NativeManagedLowering.Environment env,R8LegalIR.Operation operation,R8CallRuntime.Cause cause,Slot primaryValue,Reg terminalEvidence,R8NativeCleanupLowering.ExitResult cleanup,Admission admission,Label invalid){
        if(current.ordinaryLoans()==null)return null;OrdinaryLoanClosure material=Objects.requireNonNull(authority().ordinaryLoanClosure(b,context,current.entry(),current.frames(),operation,cause,primaryValue,terminalEvidence,cleanup,current.ordinaryLoans(),admission,invalid));
        equal(b,material.reservation().closure().terminalEvidence(),terminalEvidence,invalid);List<R8NativeCallBorrow.CloseLoan> loans=R8NativeOrdinaryLoanEntry.validateClose(b,current.ordinaryLoans(),material.reservation(),material.loans(),invalid);
        return R8NativeCallBorrow.close(b,env,material.reservation(),loans,invalid);
    }
    private R8NativeDynamicLoan.CloseResult closeDynamicLoans(R8WordBuilder b,NativeContext context,Entered current,R8NativeManagedLowering.Environment env,R8LegalIR.Operation operation,R8CallRuntime.Cause cause,Slot primaryValue,Reg terminalEvidence,R8NativeCleanupLowering.ExitResult cleanup,R8NativeCallBorrow.CloseResult ordinaryClosure,Admission admission,Label invalid){
        List<R8NativeDynamicLoan.Plan> plans=dynamicLoanArguments(b,context,current.entry().function().signature(),current.arguments(),invalid);if(plans.isEmpty()){if(current.dynamicLoans()!=null)throw invalid("Unexpected retained dynamic loan population");return null;}if(current.dynamicLoans()==null)throw invalid("Actual entered dynamic loan receipts required before closure");
        DynamicLoanClosure material=Objects.requireNonNull(authority().dynamicLoanClosure(b,context,current.entry(),current.frames(),operation,cause,primaryValue,terminalEvidence,cleanup,ordinaryClosure,plans,admission,invalid));
        var expected=plans.stream().flatMap(plan->plan.leaves().stream()).toList();if(material.loans().size()!=expected.size())throw invalid("Actual dynamic loan closure population differs from entered argument bank");
        List<R8NativeDynamicLoan.CloseLoan> loans=new ArrayList<>();
        for(int i=0;i<expected.size();i++){
            var leaf=expected.get(i);var actual=material.loans().get(i);if(actual.borrowed().type()!=leaf.source().type())throw invalid("Actual dynamic loan closure TypeId differs");equal(b,actual.active(),leaf.active(),invalid);
            Label inactive=b.label("dynamic-frame-exit-inactive-loan");b.branchZero(leaf.active(),inactive);equal(b,actual.descriptor(),leaf.source().word(0,64),invalid);
            for(int offset=0;offset<192;offset+=64)equal(b,actual.borrowed().word(offset,64),leaf.source().word(offset,64),invalid);nonzero(b,actual.originalReceipt(),invalid);b.mark(inactive);
            loans.add(new R8NativeDynamicLoan.CloseLoan(leaf.source(),actual.descriptor(),actual.lease(),actual.allocation(),actual.generation(),actual.originalReceipt(),leaf.active()));
        }
        equal(b,material.reservation().closure().terminalEvidence(),terminalEvidence,invalid);
        loans=R8NativeDynamicLoanEntry.validateClose(b,current.dynamicLoans(),material.reservation(),loans,invalid);return R8NativeDynamicLoan.close(b,env,material.reservation(),loans,invalid);
    }
    private R8NativeDynamicReadLoans.CloseResult closeDynamicReadLoans(R8WordBuilder b,NativeContext context,Entered current,R8NativeManagedLowering.Environment env,R8LegalIR.Operation operation,R8CallRuntime.Cause cause,Slot primaryValue,Reg terminalEvidence,R8NativeCleanupLowering.ExitResult cleanup,Admission admission,Label invalid){
        if(current.dynamicReadRegistry()==null)return null;
        var material=Objects.requireNonNull(authority().dynamicReadClosure(b,context,current.entry(),current.frames(),operation,cause,primaryValue,terminalEvidence,cleanup,current.dynamicReadRegistry(),admission,invalid));
        equal(b,material.closure().terminalEvidence(),terminalEvidence,invalid);
        return R8NativeDynamicReadLoans.close(b,env,current.entry(),current.dynamicReadRegistry(),material,invalid);
    }
    private RetirementResult retireKnownFrame(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,R8CallRuntime.Cause cause,Slot primaryValue,Reg terminalEvidence,R8NativeCleanupLowering.ExitResult cleanup,Admission admission,Label invalid){
        // UNKNOWN can retain an owned packet/entry/loan, so no logical retirement begins in that branch.
        Reg attempted=b.literal(0),status=b.literal(2),observation=b.literal(0),storage=b.literal(0),aliases=b.literal(0);Label done=b.label("private-frame-retirement-final");
        if(cleanup!=null){b.branchZero(ult(b,cleanup.status(),b.literal(2)),done);Entered current=entered(b);
            if(plainFrame(current)&&plain(graph,primaryValue)){
                var actual=protectedCalls.retirePlainScope(b,context,terminalEvidence,cleanup.observation(),current.entry(),current.arguments(),cause==R8CallRuntime.Cause.NORMAL_RETURN,cleanup.status(),invalid);
                b.literal(attempted,1);b.move(status,actual.status());b.move(observation,actual.observation());b.move(storage,actual.storageCount());b.move(aliases,actual.aliasCount());
            }else{
            R8NativeManagedLowering.Environment env=managed.actual(b,context,invalid);
            R8NativeDynamicReadLoans.CloseResult dynamicReadClosure=closeDynamicReadLoans(b,context,current,env,operation,cause,primaryValue,terminalEvidence,cleanup,admission,invalid);
            if(dynamicReadClosure!=null){Label loansClosed=b.label("frame-nested-read-loans-closed");b.literal(attempted,1);b.move(status,dynamicReadClosure.status());b.move(observation,dynamicReadClosure.observation());b.branchZero(dynamicReadClosure.status(),loansClosed);b.jump(done);b.mark(loansClosed);nonzero(b,dynamicReadClosure.observation(),invalid);}
            R8NativeImmutableLoanEntry.CloseResult immutableClosure=null;
            if(current.immutableLoans()!=null){Label uncertain=b.label("frame-immutable-loans-unresolved"),closed=b.label("frame-immutable-loans-closed");
                ImmutableLoanClosure material=Objects.requireNonNull(authority().immutableLoanClosure(b,context,current.entry(),current.frames(),operation,cause,primaryValue,terminalEvidence,cleanup,current.immutableLoans(),admission,uncertain));
                immutableClosure=R8NativeImmutableLoanEntry.validateClose(b,current.immutableLoans(),material.closure(),material.loans(),terminalEvidence,uncertain);b.jump(closed);
                b.mark(uncertain);b.literal(attempted,1);b.literal(status,2);b.jump(done);b.mark(closed);nonzero(b,immutableClosure.observation(),invalid);
            }
            Reg capabilityClosure=null;if(current.capabilityLoans()!=null){Label uncertain=b.label("frame-capability-loans-unresolved"),closed=b.label("frame-capability-loans-closed");capabilityClosure=closeCapabilityLoans(b,context,current,env,operation,cause,primaryValue,terminalEvidence,cleanup,admission,uncertain);b.jump(closed);b.mark(uncertain);b.literal(attempted,1);b.literal(status,2);b.jump(done);b.mark(closed);nonzero(b,capabilityClosure,invalid);}
            R8NativeCallBorrow.CloseResult ordinaryClosure=closeOrdinaryLoans(b,context,current,env,operation,cause,primaryValue,terminalEvidence,cleanup,admission,invalid);
            if(ordinaryClosure!=null){Label loansClosed=b.label("frame-ordinary-loans-closed");b.literal(attempted,1);b.move(status,ordinaryClosure.status());b.move(observation,ordinaryClosure.observation());b.branchZero(ordinaryClosure.status(),loansClosed);b.jump(done);b.mark(loansClosed);nonzero(b,ordinaryClosure.observation(),invalid);}
            R8NativeDynamicLoan.CloseResult dynamicClosure=closeDynamicLoans(b,context,current,env,operation,cause,primaryValue,terminalEvidence,cleanup,ordinaryClosure,admission,invalid);
            if(dynamicClosure!=null){Label loansClosed=b.label("frame-dynamic-loans-closed");b.literal(attempted,1);b.move(status,dynamicClosure.status());b.move(observation,dynamicClosure.observation());b.branchZero(dynamicClosure.status(),loansClosed);b.jump(done);b.mark(loansClosed);nonzero(b,dynamicClosure.observation(),invalid);}
            FrameRetirement material=Objects.requireNonNull(authority().frameRetirement(b,context,current.entry(),current.frames(),operation,cause,primaryValue,terminalEvidence,cleanup,dynamicReadClosure,immutableClosure,capabilityClosure,ordinaryClosure,dynamicClosure,admission,invalid));
            if(!context.equals(material.runtime().context()))throw invalid("Actual frame retirement runtime context differs");equal(b,material.runtime().actor(),env.actor(),invalid);equal(b,material.runtime().scope(),env.scope(),invalid);
            var actual=R8NativeScopeRetirement.frame(b,material.runtime(),env,material.closure(),material.reservation(),material.identities(),material.atomicGate(),material.observer(),invalid);
            b.literal(attempted,1);b.move(status,actual.status());b.move(observation,actual.observation());b.move(storage,actual.storageCount());b.move(aliases,actual.aliasCount());
            }
        }
        b.mark(done);DepthExit retained=entered(b).depthExit();b.move(retained.attempted(),attempted);b.move(retained.status(),status);b.move(retained.observation(),observation);if(cleanup!=null)b.move(retained.cleanupObservation(),cleanup.observation());else b.literal(retained.cleanupObservation(),0);return new RetirementResult(attempted,new R8NativeScopeRetirement.Outcome(status,observation,storage,aliases));
    }
    private R8NativeCleanupLowering.ExitResult closeCleanup(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,R8CallRuntime.Cause cause,Edge local,Slot primaryValue,Reg primaryOrigin,Admission admission,Continuation continuation,Label invalid){
        var actual=emitCleanup(b,context,function,operation,cause,local,invalid);Label closed=b.label("native-cleanup-closed");b.branchZero(actual.status(),closed);
        var success=actual;if(local!=null){
            // The original exception would have stayed in the frame. A known secondary failure instead requires the remaining frame scopes to be settled; closed entries are never invoked again.
            Reg status=b.fresh("local-cleanup-failure-status"),observation=b.fresh("local-cleanup-failure-observation"),secondary=b.fresh("local-cleanup-failure-secondary");b.move(status,actual.status());b.move(observation,actual.observation());b.move(secondary,actual.secondaryFailure());Label retained=b.label("partial-cleanup-retained"),full=b.label("remaining-frame-cleanup-retained");b.branchZero(eq(b,status,b.literal(1)),retained);
            var extension=emitCleanup(b,context,function,operation,cause,null,invalid);b.move(observation,extension.observation());b.branchZero(extension.status(),full);b.move(status,extension.status());b.mark(full);b.mark(retained);actual=new R8NativeCleanupLowering.ExitResult(status,observation,secondary);
        }
        // Any known secondary cleanup failure has a distinct terminal result; it cannot publish an ordinary packet or edge.
        Entered state=entered(b);RetirementResult retired=retireKnownFrame(b,context,operation,cause,primaryValue,actual.observation(),actual,admission,invalid);Terminal stopped=plainFrame(state)&&plain(graph,primaryValue)?plainFailure(b,actual,retired,invalid):Objects.requireNonNull(authority().cleanupTerminal(b,context,state.entry(),state.frames(),operation,cause,primaryValue,primaryOrigin,actual,retired,admission,invalid));
        Label observed=b.label("cleanup-terminal-known"),bound=b.label("cleanup-terminal-bound");b.branchZero(b.binary("XOR",stopped.status(),b.literal(2)),bound);b.jump(observed);b.mark(observed);equal(b,stopped.status(),actual.status(),invalid);Label checkRetirement=b.label("cleanup-known-retirement-required");b.branchZero(eq(b,actual.status(),b.literal(1)),checkRetirement);constant(b,retired.attempted(),1,invalid);constant(b,retired.actual().status(),0,invalid);b.mark(checkRetirement);b.mark(bound);
        terminal(b,stopped,continuation,invalid,false);b.mark(closed);nonzero(b,success.observation(),invalid);return success;
    }
    private static R8CallRuntime.Cause knownFailureCause(int status){return switch(status){case 1,3->R8CallRuntime.Cause.TRAP_EXIT;default->throw invalid("Actual known invoked child failure status required");};}
    private void checkKnownFailureClosure(R8WordBuilder b,int primary,Reg terminal,R8NativeCleanupLowering.ExitResult cleanup,RetirementResult retirement,Label invalid){
        Label unresolved=b.label("known-failure-cleanup-unresolved"),done=b.label("known-failure-cleanup-terminal");b.branchZero(ult(b,cleanup.status(),b.literal(2)),unresolved);b.branchZero(retirement.attempted(),unresolved);b.branchZero(eq(b,retirement.actual().status(),b.literal(0)),unresolved);nonzero(b,cleanup.observation(),invalid);nonzero(b,retirement.actual().observation(),invalid);equal(b,terminal,b.literal(primary),invalid);b.jump(done);b.mark(unresolved);equal(b,terminal,b.literal(2),invalid);b.mark(done);
    }
    /** The original source trap/blocked observation is already settled. Cleanup and closure must not settle it again. */
    Reg observedFailureExit(R8WordBuilder b,NativeContext context,Admission admission,R8CallRuntime.Cause cause,Label invalid){
        int primary=switch(cause){case TRAP_EXIT,BLOCKED->1;default->throw invalid("Actual observed trap or blocked entered frame exit required");};Entered state=entered(b);R8LegalIR.Operation operation=admission.operation();Function function=state.entry().function();if(operation.node()==null||function.node(operation.node().id())!=operation.node())throw invalid("Actual observed failure source belongs to another frame");
        var actual=emitCleanup(b,context,function,operation,cause,null,invalid);RetirementResult retired=retireKnownFrame(b,context,operation,cause,null,actual.observation(),actual,admission,invalid);Reg terminal=plainFrame(state)?plainFailure(b,actual,retired,invalid).status():Objects.requireNonNull(authority().finishObservedFailure(b,context,state.entry(),state.frames(),operation,cause,actual,retired,admission,invalid));checkKnownFailureClosure(b,primary,terminal,actual,retired,invalid);return terminal;
    }
    Reg observedCancellationExit(R8WordBuilder b,NativeContext context,Admission admission,Reg actualStopIntent,Reg blockedSourceObservation,Label unknown){
        Entered state=entered(b);R8LegalIR.Operation operation=admission.operation();Function function=state.entry().function();if(operation.node()==null||function.node(operation.node().id())!=operation.node())throw invalid("Actual cooperative cancellation source belongs to another frame");nonzero(b,actualStopIntent,unknown);nonzero(b,blockedSourceObservation,unknown);
        if(authority==null&&plainFrame(state)){
            // A non-task installation can establish no positive task cancellation closure here.
            // If a stop intent nevertheless reaches this boundary, retain rather than infer cleanup.
            protectedCalls.holdEntered(b,context,unknown);return b.literal(2);
        }
        authority().verifyObservedCancellation(b,context,state.entry(),state.frames(),admission,actualStopIntent,blockedSourceObservation,unknown);
        var cleanup=emitCleanup(b,context,function,operation,R8CallRuntime.Cause.BLOCKED,null,unknown);RetirementResult retired=retireKnownFrame(b,context,operation,R8CallRuntime.Cause.BLOCKED,null,cleanup.observation(),cleanup,admission,unknown);
        Reg terminal=Objects.requireNonNull(authority().finishObservedCancellation(b,context,state.entry(),state.frames(),admission,actualStopIntent,blockedSourceObservation,cleanup,retired,unknown));checkKnownFailureClosure(b,1,terminal,cleanup,retired,unknown);return terminal;
    }
    private static R8CallRuntime.Cause cleanupCause(Cause cause){return switch(cause){case NORMAL_RETURN->R8CallRuntime.Cause.NORMAL_RETURN;case RETURN_ERROR->R8CallRuntime.Cause.RETURN_ERROR;case TYPED_EXCEPTION->R8CallRuntime.Cause.TYPED_UNWIND;};}
    private void returnShareFailure(R8WordBuilder b,NativeContext context,Entered state,ExitPrepared prepared,R8NativeSharedBoundary.Plan returned,Cause cause,boolean unresolved,R8NativeCleanupLowering.ExitResult cleanup,Admission admission,Continuation continuation,Label invalid){
        Reg evidence=authority().reconcileReturnShareFailure(b,context,state.entry(),state.frames(),prepared,returned,cause,unresolved,admission,invalid);nonzero(b,evidence,invalid);
        RetirementResult retired=unresolved?null:retireKnownFrame(b,context,admission.operation(),cleanupCause(cause),returned.original(),evidence,cleanup,admission,invalid);
        Terminal stopped=Objects.requireNonNull(authority().finishReturnShareFailure(b,context,state.entry(),state.frames(),prepared,returned,cause,unresolved,evidence,retired,admission,invalid));if(unresolved)equal(b,stopped.status(),b.literal(2),invalid);else checkKnownFailureClosure(b,1,stopped.status(),cleanup,retired,invalid);terminal(b,stopped,continuation,invalid,false);
    }
    private ExitPrepared shareReturn(R8WordBuilder b,NativeContext context,Entered state,ExitPrepared prepared,R8NativeSharedBoundary.Plan returned,Cause cause,R8NativeCleanupLowering.ExitResult cleanup,Admission admission,Continuation continuation,Label invalid){
        if(prepared.sharedReturn()!=null)throw invalid("Provider may not substitute a synchronization-reference return before product transport");if(returned==null)return prepared;
        Label refused=b.label("private-return-share-not-started"),unresolved=b.label("private-return-share-unresolved"),ready=b.label("private-return-share-ready");
        R8NativeManagedLowering.Environment env=managed.actual(b,context,unresolved);SharedFrame frame=Objects.requireNonNull(authority().shareReturnFrame(b,context,state.entry(),state.frames(),prepared,returned,cause,admission,refused,unresolved));
        if(frame.admission().occurrence()!=admission)throw invalid("Actual shared return occurrence differs");equal(b,frame.admission().frameTicket(),prepared.ticket(),unresolved);
        var staged=R8NativeSharedBoundary.stageFrame(b,env,frame.admission(),List.of(returned),frame.authority(),refused,refused,unresolved);var actual=R8NativeSharedBoundary.commitFrame(b,env,frame.admission(),staged,frame.authority(),refused,refused,unresolved);
        Slot value=R8NativeSharedBoundary.replace(b,graph,returned,prepared.value(),actual.replacements().get(0),unresolved);
        b.jump(ready);b.mark(refused);returnShareFailure(b,context,state,prepared,returned,cause,false,cleanup,admission,continuation,invalid);b.mark(unresolved);returnShareFailure(b,context,state,prepared,returned,cause,true,cleanup,admission,continuation,invalid);b.mark(ready);return new ExitPrepared(value,prepared.origin(),prepared.ticket(),prepared.terminal(),actual);
    }
    private void returnOwnerFailure(R8WordBuilder b,NativeContext context,Entered state,ExitPrepared prepared,R8NativeOwnerBoundary.Plan returned,Cause cause,boolean unresolved,R8NativeCleanupLowering.ExitResult cleanup,Admission admission,Continuation continuation,Label invalid){
        Reg evidence=authority().reconcileReturnOwnerFailure(b,context,state.entry(),state.frames(),prepared,returned,cause,unresolved,admission,invalid);nonzero(b,evidence,invalid);RetirementResult retired=unresolved?null:retireKnownFrame(b,context,admission.operation(),cleanupCause(cause),returned.snapshot(),evidence,cleanup,admission,invalid);Terminal stopped=Objects.requireNonNull(authority().finishReturnOwnerFailure(b,context,state.entry(),state.frames(),prepared,returned,cause,unresolved,evidence,retired,admission,invalid));if(unresolved)equal(b,stopped.status(),b.literal(2),invalid);else checkKnownFailureClosure(b,1,stopped.status(),cleanup,retired,invalid);terminal(b,stopped,continuation,invalid,false);
    }
    private ExitPrepared transferReturnOwners(R8WordBuilder b,NativeContext context,Entered state,ExitPrepared prepared,R8NativeOwnerBoundary.Plan returned,Cause cause,R8NativeCleanupLowering.ExitResult cleanup,Admission admission,Continuation continuation,Label invalid){
        if(prepared.ownerReturn()!=null)throw invalid("Provider cannot substitute actual returned owner group");if(returned==null)return prepared;Label denied=b.label("private-return-owner-not-started"),unresolved=b.label("private-return-owner-unresolved"),ready=b.label("private-return-owner-ready");
        OwnerFrame frame=Objects.requireNonNull(authority().ownerReturnFrame(b,context,state.entry(),state.frames(),prepared,returned,admission,denied,unresolved));OwnerGroup group=ownerGroup(b,context,admission,frame,prepared.ticket(),List.of(returned),denied,unresolved);Slot value=R8NativeOwnerBoundary.replace(b,graph,List.of(returned),List.of(prepared.value()),group.actual(),unresolved).get(0);
        b.jump(ready);b.mark(denied);if(prepared.sharedReturn()!=null){Reg published=b.literal(0);for(var row:prepared.sharedReturn().replacements())for(var leaf:row)published=b.binary("OR",published,leaf.descriptor());Label clear=b.label("return-owner-no-earlier-shared-view");b.branchZero(published,clear);b.jump(unresolved);b.mark(clear);}returnOwnerFailure(b,context,state,prepared,returned,cause,false,cleanup,admission,continuation,invalid);b.mark(unresolved);returnOwnerFailure(b,context,state,prepared,returned,cause,true,cleanup,admission,continuation,invalid);b.mark(ready);return new ExitPrepared(value,prepared.origin(),prepared.ticket(),prepared.terminal(),prepared.sharedReturn(),group.receipt());
    }
    private void returnBorrowFailure(R8WordBuilder b,NativeContext context,Entered state,ExitPrepared prepared,Slot original,R8NativeCallBorrow.ReturnPlan returned,boolean unresolved,R8NativeCleanupLowering.ExitResult cleanup,Admission admission,Continuation continuation,Label invalid){
        Reg evidence=authority().reconcileReturnBorrowFailure(b,context,state.entry(),state.frames(),prepared,returned,unresolved,admission,invalid);nonzero(b,evidence,invalid);
        RetirementResult retired=unresolved?null:retireKnownFrame(b,context,admission.operation(),R8CallRuntime.Cause.NORMAL_RETURN,original,evidence,cleanup,admission,invalid);
        Terminal stopped=Objects.requireNonNull(authority().finishReturnBorrowFailure(b,context,state.entry(),state.frames(),prepared,returned,unresolved,evidence,retired,admission,invalid));
        if(unresolved)equal(b,stopped.status(),b.literal(2),invalid);else checkKnownFailureClosure(b,1,stopped.status(),cleanup,retired,invalid);terminal(b,stopped,continuation,invalid,false);
    }
    private ExitPrepared borrowReturn(R8WordBuilder b,NativeContext context,Entered state,ExitPrepared prepared,Slot original,R8NativeCallBorrow.ReturnPlan returned,R8NativeCleanupLowering.ExitResult cleanup,Admission admission,Continuation continuation,Label invalid){
        if(prepared.borrowReturn()!=null)throw invalid("Provider cannot substitute actual returned loan");if(returned==null)return prepared;
        Label denied=b.label("private-return-loan-not-started"),unresolved=b.label("private-return-loan-unresolved"),haveResult=b.label("private-return-loan-result"),heldUnknown=b.label("private-return-loan-held"),ready=b.label("private-return-loan-ready");
        var env=managed.actual(b,context,unresolved);BorrowReturnFrame material=Objects.requireNonNull(authority().borrowReturnFrame(b,context,state.entry(),state.frames(),prepared,returned,admission,denied,unresolved));
        if(material.frame().occurrence()!=admission)throw invalid("Actual return loan occurrence differs");equal(b,material.frame().ticket(),prepared.ticket(),unresolved);
        var callReceipt=protectedCalls.returnReceipt(b,context,unresolved);
        var actual=R8NativeCallBorrow.emitReturn(b,env,material.frame(),material.reservation().withCallReceipt(callReceipt),returned,prepared.value(),unresolved);b.branchZero(actual.status(),haveResult);
        ExitPrepared held=new ExitPrepared(prepared.value(),prepared.origin(),prepared.ticket(),prepared.terminal(),prepared.sharedReturn(),prepared.ownerReturn(),actual);
        b.branchZero(eq(b,actual.status(),b.literal(3)),heldUnknown);nonzero(b,actual.observation(),heldUnknown);returnBorrowFailure(b,context,state,held,original,returned,false,cleanup,admission,continuation,invalid);
        b.mark(heldUnknown);returnBorrowFailure(b,context,state,held,original,returned,true,cleanup,admission,continuation,invalid);b.mark(haveResult);nonzero(b,actual.observation(),heldUnknown);b.jump(ready);
        b.mark(denied);returnBorrowFailure(b,context,state,prepared,original,returned,false,cleanup,admission,continuation,invalid);b.mark(unresolved);returnBorrowFailure(b,context,state,prepared,original,returned,true,cleanup,admission,continuation,invalid);b.mark(ready);
        return new ExitPrepared(actual.value(),prepared.origin(),prepared.ticket(),prepared.terminal(),prepared.sharedReturn(),prepared.ownerReturn(),actual);
    }
    private void returnCopyFailure(R8WordBuilder b,NativeContext context,Entered state,ExitPrepared prepared,R8NativeCallBorrow.CopyReturnPlan returned,Cause cause,boolean unresolved,R8NativeCleanupLowering.ExitResult cleanup,Admission admission,Continuation continuation,Label invalid){
        Reg evidence=authority().reconcileReturnCopyFailure(b,context,state.entry(),state.frames(),prepared,returned,cause,unresolved,admission,invalid);nonzero(b,evidence,invalid);
        RetirementResult retired=unresolved?null:retireKnownFrame(b,context,admission.operation(),cleanupCause(cause),returned.original(),evidence,cleanup,admission,invalid);
        Terminal stopped=Objects.requireNonNull(authority().finishReturnCopyFailure(b,context,state.entry(),state.frames(),prepared,returned,cause,unresolved,evidence,retired,admission,invalid));
        if(unresolved)equal(b,stopped.status(),b.literal(2),invalid);else checkKnownFailureClosure(b,1,stopped.status(),cleanup,retired,invalid);terminal(b,stopped,continuation,invalid,false);
    }
    private ExitPrepared transferReturn(R8WordBuilder b,NativeContext context,Entered state,ExitPrepared prepared,R8NativeCallBorrow.CopyReturnPlan returned,
                                        R8NativeSharedBoundary.Plan shared,R8NativeOwnerBoundary.Plan owner,R8NativePrivateCarrierTransfer.Plan carrier,
                                        Cause cause,R8NativeCleanupLowering.ExitResult cleanup,Admission admission,Continuation continuation,Label invalid){
        if(returned==null)throw invalid("Actual complete scoped result plan required");
        Label denied=b.label("private-result-not-started"),unresolved=b.label("private-result-unresolved"),haveResult=b.label("private-result-known"),heldUnknown=b.label("private-result-held"),ready=b.label("private-result-ready");
        var env=managed.actual(b,context,unresolved).withOrdinaryLoans(state.ordinaryLoans()).withDynamicLoans(state.dynamicLoans()).withDynamicReadFrame(state.dynamicReadRegistry());
        var actual=Objects.requireNonNull(authority().returnTransaction(b,context,state.entry(),state.frames(),prepared,returned,shared,owner,carrier,cause,admission,denied,unresolved));
        if((actual.shared()==null)!=(shared==null)||(actual.owner()==null)!=(owner==null)||(actual.carrier()==null)!=(carrier==null))throw invalid("Actual complete scoped result transaction population differs");
        var common=actual.common();if(common.frame().occurrence()!=admission)throw invalid("Actual complete result occurrence differs");
        equal(b,common.frame().ticket(),prepared.ticket(),unresolved);equal(b,returned.origin(),prepared.origin(),unresolved);nonzero(b,actual.preparation(),unresolved);
        Slot source=returned.original(),recipient=R8NativeValueFrame.rebind(prepared.value(),source.id(),source.type(),source.pieces());
        var mixed=actual.owner()==null?null:new R8NativePrivateMixedOwner.Material(actual.owner(),List.of(owner),true,graph);
        var material=new R8NativePrivateArgumentBoundary.Material(actual.shared(),shared==null?List.of():List.of(shared),null,List.of(),
                actual.carrier(),carrier==null?List.of():List.of(carrier),graph,actual.preparation(),mixed);
        var callReceipt=protectedCalls.returnReceipt(b,context,unresolved);
        var result=R8NativeCallBorrow.emitScopedReturn(b,env,common.frame(),common.reservation(),returned,recipient,mixed,material,callReceipt,unresolved);b.branchZero(result.status(),haveResult);
        ExitPrepared held=new ExitPrepared(prepared.value(),prepared.origin(),prepared.ticket(),prepared.terminal(),null,null,null,result);
        b.branchZero(eq(b,result.status(),b.literal(3)),heldUnknown);nonzero(b,result.observation(),heldUnknown);
        returnCopyFailure(b,context,state,held,returned,cause,false,cleanup,admission,continuation,invalid);
        b.mark(heldUnknown);returnCopyFailure(b,context,state,held,returned,cause,true,cleanup,admission,continuation,invalid);
        b.mark(haveResult);nonzero(b,result.observation(),heldUnknown);b.jump(ready);
        b.mark(denied);returnCopyFailure(b,context,state,prepared,returned,cause,false,cleanup,admission,continuation,invalid);
        b.mark(unresolved);returnCopyFailure(b,context,state,prepared,returned,cause,true,cleanup,admission,continuation,invalid);b.mark(ready);
        return new ExitPrepared(result.value(),prepared.origin(),prepared.ticket(),prepared.terminal(),result.sharedReceipt(),result.ownerReceipt(),null,result,result.carrierReceipt());
    }
    private static Reg priorReturnPublication(R8WordBuilder b,ExitPrepared prepared){
        Reg actual=b.literal(0);if(prepared.sharedReturn()!=null)for(var row:prepared.sharedReturn().replacements())for(var leaf:row)actual=binary(b,"OR",actual,leaf.descriptor());
        if(prepared.ownerReturn()!=null)actual=binary(b,"OR",actual,prepared.ownerReturn().forest().owners());if(prepared.borrowReturn()!=null)actual=binary(b,"OR",actual,prepared.borrowReturn().descriptor());
        if(prepared.copyReturn()!=null)for(var leaf:prepared.copyReturn().copies())actual=binary(b,"OR",actual,leaf.descriptor());return actual;
    }
    private void returnCarrierFailure(R8WordBuilder b,NativeContext context,Entered state,ExitPrepared prepared,R8NativePrivateCarrierTransfer.Plan returned,Cause cause,boolean unresolved,R8NativeCleanupLowering.ExitResult cleanup,Admission admission,Continuation continuation,Label invalid){
        Reg evidence=authority().reconcileReturnCarrierFailure(b,context,state.entry(),state.frames(),prepared,returned,cause,unresolved,admission,invalid);nonzero(b,evidence,invalid);
        RetirementResult retired=unresolved?null:retireKnownFrame(b,context,admission.operation(),cleanupCause(cause),returned.snapshot(),evidence,cleanup,admission,invalid);
        Terminal stopped=Objects.requireNonNull(authority().finishReturnCarrierFailure(b,context,state.entry(),state.frames(),prepared,returned,cause,unresolved,evidence,retired,admission,invalid));if(unresolved)equal(b,stopped.status(),b.literal(2),invalid);else checkKnownFailureClosure(b,1,stopped.status(),cleanup,retired,invalid);terminal(b,stopped,continuation,invalid,false);
    }
    private ExitPrepared carrierReturn(R8WordBuilder b,NativeContext context,Entered state,ExitPrepared prepared,R8NativePrivateCarrierTransfer.Plan returned,Cause cause,R8NativeCleanupLowering.ExitResult cleanup,Admission admission,Continuation continuation,Label invalid){
        if(prepared.carrierReturn()!=null)throw invalid("Provider cannot substitute actual returned carrier");if(returned==null)return prepared;
        Label denied=b.label("private-return-carrier-not-started"),unresolved=b.label("private-return-carrier-unresolved"),ready=b.label("private-return-carrier-ready");CarrierFrame frame=Objects.requireNonNull(authority().carrierReturnFrame(b,context,state.entry(),state.frames(),prepared,returned,cause,admission,denied,unresolved));
        CarrierGroup group=carrierGroup(b,context,admission,frame,prepared.ticket(),List.of(returned),denied,unresolved);Slot value=R8NativePrivateCarrierTransfer.replaceCombined(b,graph,List.of(prepared.value()),group.actual(),unresolved).get(0);b.jump(ready);
        b.mark(denied);Label clear=b.label("return-carrier-no-earlier-publication");b.branchZero(priorReturnPublication(b,prepared),clear);b.jump(unresolved);b.mark(clear);returnCarrierFailure(b,context,state,prepared,returned,cause,false,cleanup,admission,continuation,invalid);b.mark(unresolved);returnCarrierFailure(b,context,state,prepared,returned,cause,true,cleanup,admission,continuation,invalid);b.mark(ready);
        return new ExitPrepared(value,prepared.origin(),prepared.ticket(),prepared.terminal(),prepared.sharedReturn(),prepared.ownerReturn(),prepared.borrowReturn(),prepared.copyReturn(),group.receipt());
    }
    private void exit(R8WordBuilder b,NativeContext context,Cause cause,Slot original,Slot value,Reg origin,Admission admission,Continuation continuation,Label invalid){exit(b,context,cause,original,value,origin,null,admission,continuation,invalid);}
    private void exit(R8WordBuilder b,NativeContext context,Cause cause,Slot original,Slot value,Reg origin,R8NativeCleanupLowering.ExitResult alreadyClosed,Admission admission,Continuation continuation,Label invalid){Entered state=entered(b);var actualCleanup=alreadyClosed==null?closeCleanup(b,context,state.entry().function(),admission.operation(),cleanupCause(cause),null,original,origin,admission,continuation,invalid):alreadyClosed;PacketChoice choice=cause==Cause.TYPED_EXCEPTION?state.entry().result().packet().exception(value.type().id()):state.entry().result().packet().normal();R8NativeSharedBoundary.Plan returned=null;R8NativeOwnerBoundary.Plan ownerReturn=null;R8NativeCallBorrow.ReturnPlan borrowed=null;R8NativeCallBorrow.CopyReturnPlan copied=null;R8NativePrivateCarrierTransfer.Plan carrier=null;RecordValue resultPolicy=R8TypedCore.record(R8TypedCore.record(state.entry().function().syntax().field("attributes")).field("result_policy"));if(cause==Cause.NORMAL_RETURN&&R8TypedCore.text(resultPolicy,"kind").equals("RETURN_SYNC_REFERENCE"))returned=R8NativeSharedBoundary.planReturn(b,managed.actual(b,context,invalid),state.entry().function(),original,invalid);else if(value!=null&&R8NativeSharedBoundary.needsTransport(value)){var sharedEnv=managed.actual(b,context,invalid);if(cause==Cause.TYPED_EXCEPTION||R8TypedCore.text(resultPolicy,"kind").equals("MOVE"))returned=R8NativeSharedBoundary.planMoveReturn(b,sharedEnv,state.entry().function(),value,cause==Cause.TYPED_EXCEPTION,invalid);else R8NativeSharedBoundary.rejectUndeclaredReturn(b,sharedEnv,value,invalid);}if(cause==Cause.NORMAL_RETURN&&R8TypedCore.text(resultPolicy,"kind").equals("RETURN_BORROW"))borrowed=R8NativeCallBorrow.planReturn(b,managed.actual(b,context,invalid),state.entry().function(),original,state.arguments(),state.ordinaryLoans(),state.dynamicLoans(),state.dynamicReadRegistry(),invalid);if(value!=null){if(cause==Cause.TYPED_EXCEPTION){if(R8NativeCallBorrow.needsMoveReturn(value))copied=R8NativeCallBorrow.planMoveException(b,managed.actual(b,context,invalid),state.entry().function(),value,origin,invalid);}else if(R8TypedCore.text(resultPolicy,"kind").equals("COPY")&&R8NativeCallBorrow.needsCopyReturn(value))copied=R8NativeCallBorrow.planCopyReturn(b,managed.actual(b,context,invalid),state.entry().function(),value,invalid);else if(R8TypedCore.text(resultPolicy,"kind").equals("MOVE")&&R8NativeCallBorrow.needsMoveReturn(value))copied=R8NativeCallBorrow.planMoveReturn(b,managed.actual(b,context,invalid),state.entry().function(),value,invalid);}if(value!=null&&R8NativePrivateCarrierTransfer.needsTransport(value)){String mode=cause==Cause.TYPED_EXCEPTION?"MOVE":R8TypedCore.text(resultPolicy,"kind");if(!Set.of("COPY","MOVE").contains(mode))throw invalid("Exact private carrier return policy required");carrier=R8NativePrivateCarrierTransfer.plan(b,managed.actual(b,context,invalid),0,value,mode,invalid);}if(value!=null&&R8NativeOwnerBoundary.needsTransport(value)&&(cause==Cause.TYPED_EXCEPTION||R8TypedCore.text(resultPolicy,"kind").equals("MOVE")))ownerReturn=R8NativeOwnerBoundary.plan(b,managed.actual(b,context,invalid),0,value,invalid);boolean directPlain=plainFrame(state)&&plain(graph,value)&&returned==null&&ownerReturn==null&&borrowed==null&&copied==null&&carrier==null;ExitPrepared prepared=directPlain?protectedCalls.preparePlainExit(b,context,value,origin,invalid):Objects.requireNonNull(authority().prepareExit(b,context,state.entry(),state.frames(),cause,original,value,origin,actualCleanup,returned,ownerReturn,borrowed,copied,carrier,admission,invalid));if(prepared.sharedReturn()!=null||prepared.ownerReturn()!=null||prepared.borrowReturn()!=null||prepared.copyReturn()!=null||prepared.carrierReturn()!=null)throw invalid("Prepared private exit may not substitute product return receipts");terminal(b,prepared.terminal(),continuation,invalid,true);nonzero(b,prepared.ticket(),invalid);equal(b,prepared.origin(),origin,invalid);preserveBits(b,graph,value,prepared.value(),invalid);if(!directPlain)protectedCalls.returnPrepared(b,context,invalid);if(borrowed!=null){
            if(returned!=null||ownerReturn!=null||copied!=null||carrier!=null)throw invalid("RETURN_BORROW requires exact single reference payload");
            prepared=borrowReturn(b,context,state,prepared,original,borrowed,actualCleanup,admission,continuation,invalid);
        }else if(cause==Cause.NORMAL_RETURN&&R8TypedCore.text(resultPolicy,"kind").equals("RETURN_SYNC_REFERENCE")){
            if(ownerReturn!=null||copied!=null||carrier!=null)throw invalid("RETURN_SYNC_REFERENCE requires exact single synchronized reference payload");
            copied=R8NativeCallBorrow.planSyncResult(b,managed.actual(b,context,invalid),state.entry().function(),value,invalid);
            prepared=transferReturn(b,context,state,prepared,copied,returned,null,null,cause,actualCleanup,admission,continuation,invalid);
        }else if(returned!=null||ownerReturn!=null||copied!=null||carrier!=null){
            if(copied==null){
                var env=managed.actual(b,context,invalid);
                copied=cause==Cause.TYPED_EXCEPTION?R8NativeCallBorrow.planMoveException(b,env,state.entry().function(),value,origin,invalid):
                    R8TypedCore.text(resultPolicy,"kind").equals("MOVE")?R8NativeCallBorrow.planMoveReturn(b,env,state.entry().function(),value,invalid):
                            R8NativeCallBorrow.planCopyReturn(b,env,state.entry().function(),value,invalid);
            }
            prepared=transferReturn(b,context,state,prepared,copied,returned,ownerReturn,carrier,cause,actualCleanup,admission,continuation,invalid);
        }else protectedCalls.emptyReturn(b,context,invalid);
        RetirementResult retired=retireKnownFrame(b,context,admission.operation(),cleanupCause(cause),prepared.value(),prepared.ticket(),actualCleanup,admission,invalid);constant(b,retired.attempted(),1,invalid);Label success=b.label("private-frame-retirement-accepted");b.branchZero(retired.actual().status(),success);Terminal refused;if(directPlain){refused=new Terminal(b.literal(2),retired.actual().observation());}else refused=Objects.requireNonNull(authority().finishRetirementFailure(b,context,state.entry(),state.frames(),cause,prepared,retired,admission,invalid));Label held=b.label("private-frame-retirement-held");b.branchZero(eq(b,refused.status(),b.literal(2)),held);equal(b,refused.status(),retired.actual().status(),invalid);b.mark(held);terminal(b,refused,continuation,invalid,false);b.mark(success);nonzero(b,retired.actual().observation(),invalid);R8NativeValueFrame.storePacket(b,graph,state.frames().result(),choice,prepared.value(),prepared.origin(),invalid);Reg packetObservation=protectedCalls.resultPacketReady(b,context,state.frames().result(),choice,prepared.value(),prepared.origin(),invalid);Terminal actual=directPlain?new Terminal(b.literal(0),packetObservation):authority().finishExit(b,context,state.entry(),state.frames(),cause,prepared,retired,admission,invalid);terminal(b,actual,continuation,invalid,true);}
    void leave(R8WordBuilder b,Function function,NativeContext context,Slot result,Admission admission,Continuation continuation,Label invalid){if(entered(b).entry().function()!=function)throw invalid("Actual return frame/function differs");Type expected=function.signature().resultType();if((result==null)!=(expected==null||expected.isVoid())||result!=null&&result.type()!=expected)throw invalid("Actual normal return TypeId/void differs");RecordValue policy=returns(function.signature());if(result!=null&&R8TypedCore.text(policy,"kind").equals("TYPED_RESULT_VARIANT")){BigInteger tag=new BigInteger(R8TypedCore.text(policy,"error_tag"));Label normal=b.label("return-normal"),done=b.label("return-completed");b.branchZero(tagEquals(b,result,tag),normal);exit(b,context,Cause.RETURN_ERROR,result,result,b.literal(0),admission,continuation,invalid);b.jump(done);b.mark(normal);exit(b,context,Cause.NORMAL_RETURN,result,result,b.literal(0),admission,continuation,invalid);b.mark(done);}else exit(b,context,Cause.NORMAL_RETURN,result,result,b.literal(0),admission,continuation,invalid);}
    private Edge edge(Function function,Node node,String id,PayloadKind kind,Type payload){Edge edge=function.edges().get(id);if(edge==null||!edge.sourceBlock().equals(node.blockId())||edge.payloadKind()!=kind||!Objects.equals(edge.payloadType(),payload))throw invalid("Actual selected CFG edge/payload differs from accepted source");return edge;}
    private void publish(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Slot original,Slot projected,Slot destination,Reg origin,Admission admission,Label invalid){if(destination==null){if(original!=null||projected!=null)throw invalid("Void selected result carries a payload");return;}if(original==null||projected==null)throw invalid("Actual selected payload unavailable");
        Slot bound=plain(graph,original)&&plain(graph,projected)&&plain(graph,destination)?projected:Objects.requireNonNull(authority().publish(b,context,operation,original,projected,destination,origin,admission,invalid));copy(b,bound,destination);}
    private void edgeResult(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Registers values,Edge edge,Slot original,Slot projected,Reg origin,Admission admission,Continuation continuation,Label invalid){Slot destination=edge.payloadKind()==PayloadKind.NONE?null:values.payload(edge.id());publish(b,context,operation,original,projected,destination,origin,admission,invalid);continuation.completedEdge(edge.id());}
    private BigInteger caseTag(RecordValue delivery,String cause,String typeId){RecordValue found=null;for(RecordValue item:R8TypedCore.records(delivery,"cases"))if(cause.equals(R8TypedCore.text(item,"cause"))&&typeId.equals(R8TypedCore.text(item,"payload_type"))){if(found!=null)throw invalid("Ambiguous exact invoke error carrier case");found=item;}if(found==null)throw invalid("Actual typed invoke error case missing");return new BigInteger(R8TypedCore.text(found,"tag"));}
    private void errorEdge(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,Registers values,Signature expected,Slot original,Component projectedError,Reg origin,Admission admission,Continuation continuation,Label invalid){
        Node node=operation.node();RecordValue delivery=R8TypedCore.record(unwind(expected).field("invoke_error_payload"));String kind=R8TypedCore.text(delivery,"kind"),cause=projectedError==null?"TYPED_EXCEPTION":"RETURN_ERROR";Type payload=projectedError==null?original.type():graph.type(projectedError.typeId());String edgeId=R8TypedCore.text(node.attributes(),"error_edge");
        if(kind.equals("TAGGED_OUTCOME")){Type carrier=graph.type(R8TypedCore.text(delivery,"carrier_variant_type"));Edge edge=edge(function,node,edgeId,PayloadKind.ERROR_OUTCOME,carrier);Slot destination=values.payload(edge.id());BigInteger tag=caseTag(delivery,cause,payload.id());Slot actual=projectedError==null?construct(b,original,destination,tag):constructFromProjection(b,original,projectedError,destination,tag);edgeResult(b,context,operation,values,edge,original,actual,origin,admission,continuation,invalid);}
        else{if(!kind.equals(cause))throw invalid("Actual invoke error cause outside declared edge contract");PayloadKind selected=projectedError==null?PayloadKind.EXCEPTION:PayloadKind.RETURN_ERROR;Edge edge=edge(function,node,edgeId,selected,payload);Slot destination=values.payload(edge.id());Slot actual=projectedError==null?R8NativeValueFrame.rebind(original,destination.id(),destination.type(),destination.pieces()):project(b,original,projectedError,destination);edgeResult(b,context,operation,values,edge,original,actual,origin,admission,continuation,invalid);}
    }
    private void normalInvoke(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,Registers values,Signature expected,Slot actual,Reg origin,Admission admission,Continuation continuation,Label invalid){RecordValue policy=returns(expected);
        if(actual!=null&&R8TypedCore.text(policy,"kind").equals("TYPED_RESULT_VARIANT")&&R8TypedCore.text(policy,"invoke_delivery").equals("ERROR_EDGE")){BigInteger tag=new BigInteger(R8TypedCore.text(policy,"error_tag"));Component error=alternative(actual.type(),tag);Label normal=b.label("invoke-normal-result");b.branchZero(tagEquals(b,actual,tag),normal);errorEdge(b,context,function,operation,values,expected,actual,error,origin,admission,continuation,invalid);b.mark(normal);}
        Edge edge=edge(function,operation.node(),R8TypedCore.text(operation.node().attributes(),"success_edge"),actual==null?PayloadKind.NONE:PayloadKind.NORMAL,actual==null?null:actual.type());Slot destination=actual==null?null:values.payload(edge.id());Slot projected=actual==null?null:R8NativeValueFrame.rebind(actual,destination.id(),destination.type(),destination.pieces());edgeResult(b,context,operation,values,edge,actual,projected,origin,admission,continuation,invalid);
    }
    private void completion(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,Registers values,Signature expected,Candidate selected,PreparedCall prepared,FrameAccess result,PacketHeader header,PacketChoice choice,Admission admission,Continuation continuation,Label join,Label invalid){
        Graph owner=selected.plan().entry().graph();Slot decoded=R8NativeValueFrame.loadPacketChoice(b,owner,result,header,choice,invalid);Slot actual;Reg origin;
        if(plain(owner,decoded)&&prepared.variadicPlan()==null&&prepared.sharedReceipts()==null&&prepared.ownerReceipt()==null&&prepared.borrowReceipt()==null&&prepared.dynamicLoanReceipt()==null&&prepared.carrierReceipt()==null&&prepared.arguments().stream().allMatch(value->plain(owner,value))){
            actual=plainResult(function,owner,decoded);origin=header.origin();
            if((choice.typeId()==null)!=(actual==null)||actual!=null&&graph.type(choice.typeId())!=actual.type())throw invalid("Actual caller completion TypeId differs from selected packet");
            // The independently admitted packet has already been read and the selected result has no
            // protected identity. The receipt authority observes and settles the actual caller frame.
            protectedCalls.settlePlainReturn(b,context,prepared,invalid);
        }else{
            Received observed=Objects.requireNonNull(authority().receive(b,context,operation,selected,prepared,header,choice,decoded,admission,invalid));actual=observed.value();origin=observed.origin();
            if((choice.typeId()==null)!=(actual==null)||actual!=null&&graph.type(choice.typeId())!=actual.type())throw invalid("Actual caller completion TypeId differs from selected packet");
            nonzero(b,observed.actualObservation(),invalid);equal(b,origin,header.origin(),invalid);preservePacket(b,owner,decoded,actual,invalid);protectedCalls.settleReturned(b,context,prepared,observed.actualObservation(),invalid);
        }
        if(choice.exception()){
            if(operation.opcode().equals("invoke"))errorEdge(b,context,function,operation,values,expected,actual,null,origin,admission,continuation,invalid);
            else{exit(b,context,Cause.TYPED_EXCEPTION,actual,actual,origin,admission,continuation,invalid);continuation.terminal(0,"COMPLETED",null,null);}return;
        }
        if(operation.opcode().equals("invoke")){normalInvoke(b,context,function,operation,values,expected,actual,origin,admission,continuation,invalid);return;}
        Slot destination=operation.node().resultType()==null?null:values.value(operation.node().id());if((destination==null)!=(actual==null))throw invalid("Actual private call result/void differs");Slot projected=actual==null?null:R8NativeValueFrame.rebind(actual,destination.id(),destination.type(),destination.pieces());publish(b,context,operation,actual,projected,destination,origin,admission,invalid);b.jump(join);
    }
    private Slot privateShape(R8WordBuilder b,Function function,String site,String label,Type type){
        R8LegalIR.LogicalId logical=new R8LegalIR.LogicalId(function.id(),"PRIVATE_VARIADIC",site+"/"+label);List<R8LegalIR.Piece> pieces=entry(function).transportPieces(logical,type);List<Reg> registers=new ArrayList<>();for(var ignored:pieces){Reg reg=b.fresh("variadic-carrier");b.literal(reg,0);registers.add(reg);}return new Slot(logical,type,pieces,registers);
    }
    private void insertVariadicElement(R8WordBuilder b,Slot pack,Slot value,R8LegalIR.PathStep path,long offset){
        int copied=0;for(int i=0;i<pack.pieces().size();i++){
            var to=pack.pieces().get(i);if(to.path().isEmpty()||!to.path().get(0).equals(path))continue;
            int found=-1;for(int j=0;j<value.pieces().size();j++){var from=value.pieces().get(j);if(from.type()==to.type()&&from.bitWidth()==to.bitWidth()&&from.byteOffset()+offset==to.byteOffset()&&from.path().equals(to.path().subList(1,to.path().size()))){if(found!=-1)throw invalid("Ambiguous variadic element carrier piece");found=j;}}
            if(found<0)throw invalid("Missing exact variadic element carrier piece");b.move(pack.registers().get(i),value.registers().get(found));copied++;
        }if(copied!=value.pieces().size())throw invalid("Incomplete typed variadic pack element projection");
    }
    /** A private caller transports the already promoted logical values. Native C conversion is performed only by the admitted native adapter or explicit source instructions. */
    private static void requirePostPromoted(Slot source,RecordValue policy){
        if(!R8TypedCore.text(policy,"kind").equals("C_ABI_VARIADIC"))return;
        Type type=source.type();if(type.kind()==TypeKind.BOOL||type.kind()==TypeKind.INT&&type.width()<32||type.kind()==TypeKind.FLOAT&&type.width()==32)throw invalid("A C default promotion must be authored and completed before the private call argument is bound");
    }
    private VariadicPack variadic(R8WordBuilder b,Function function,R8LegalIR.Operation operation,Signature expected,Candidate selected,List<Slot> operands){
        RecordValue policy=R8TypedCore.record(expected.syntax().field("variadic_policy"));String mode=R8TypedCore.text(policy,"kind");int fixed=expected.parameters().size();
        if(operands.size()<fixed)throw invalid("Private call lacks its fixed parameter prefix");for(int i=0;i<fixed;i++)if(!expected.parameters().get(i).type().equals(operands.get(i).type()))throw invalid("Private fixed argument TypeId differs");
        if(mode.equals("FIXED")){if(operands.size()!=fixed)throw invalid("Fixed private call contains surplus arguments");return null;}
        RecordValue binding=R8TypedCore.record(policy.field("callee_binding"));if(!Set.of("TYPED_VARIADIC","C_ABI_VARIADIC").contains(mode)||!R8TypedCore.text(binding,"kind").equals("TYPED_PACK"))throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Native cursor entry must bind its exact separately admitted D09 adapter");
        String packId=R8TypedCore.text(binding,"pack_param_id"),packType=R8TypedCore.text(binding,"pack_type"),elementType=R8TypedCore.text(binding,"element_variant_type");Type pack=graph.type(packType),element=graph.type(elementType);
        if(pack==null||element==null||element.kind()!=TypeKind.VARIANT)throw invalid("Exact typed variadic pack and element TypeIds required");
        var target=selected.plan().entry();if(target.args().slots().size()!=fixed+1||!target.args().slots().get(fixed).logical().id().equals(packId)||!target.args().slots().get(fixed).type().id().equals(packType))throw invalid("Actual selected callee pack frame slot differs");
        int count=operands.size()-fixed;Value maximum=R8TypedCore.option(policy.field("max_extra_args"));if(maximum!=null&&R8CoreTypes.unsigned(maximum,64).compareTo(BigInteger.valueOf(count))<0)throw invalid("Actual typed variadic argument count exceeds declared bound");
        Set<String> permitted=R8TypedCore.set(policy,"extra_types");List<Slot> tagged=new ArrayList<>();List<Map<String,Object>> rows=new ArrayList<>();
        for(int i=0;i<count;i++){
            Slot source=operands.get(fixed+i);if(!permitted.contains(source.type().id()))throw invalid("Actual variadic argument TypeId outside signature");
            requirePostPromoted(source,policy);Slot actual=source;List<Component> matches=element.components().stream().filter(c->actual.type().id().equals(c.typeId())).toList();if(matches.size()!=1)throw invalid("Typed variadic element requires one exact variant tag for the actual TypeId");Component alternative=matches.get(0);
            Slot carrier=privateShape(b,function,operation.id(),"element-"+i,element);Slot value=construct(b,actual,carrier,alternative.tag());tagged.add(value);
            rows.add(Json.obj("ordinal",Integer.toString(i),"source_logical_id",source.id().id(),"source_type",source.type().id(),"actual_type",actual.type().id(),"carrier_type",element.id(),"variant_member",alternative.id(),"variant_tag",alternative.tag().toString(),"linear",source.type().linear()));
        }
        Slot materialized=privateShape(b,function,operation.id(),"pack",pack);boolean dynamic=pack.kind()==TypeKind.DYNAMIC_ARRAY;
        var layout=layouts.get(pack.id());if(dynamic){if(!pack.elementTypeId().equals(element.id())||!R8NativeAggregateDynamic.supports(graph,element))throw invalid("Typed dynamic variadic pack element has no storable tagged representation");}
        else if(pack.kind()==TypeKind.ARRAY){if(!pack.elementTypeId().equals(element.id())||!layout.repeat().count().equals(BigInteger.valueOf(count)))throw invalid("Fixed variadic array arity and element TypeId differ");for(int i=0;i<count;i++)insertVariadicElement(b,materialized,tagged.get(i),new R8LegalIR.PathStep("ARRAY",element.id(),Integer.toString(i),""),Math.multiplyExact(layout.repeat().stride().longValueExact(),i));}
        else if(Set.of(TypeKind.RECORD,TypeKind.TUPLE).contains(pack.kind())){List<R8LogicalLayout.Slot> fields=layout.slots().stream().filter(slot->slot.typeId()!=null).toList();if(fields.size()!=count)throw invalid("Fixed structural variadic pack arity differs");for(int i=0;i<count;i++){var field=fields.get(i);if(!field.typeId().equals(element.id()))throw invalid("Fixed structural variadic pack field TypeId differs");insertVariadicElement(b,materialized,tagged.get(i),new R8LegalIR.PathStep(field.kind(),field.id(),"",""),field.offset().longValueExact());}}
        else throw invalid("Typed variadic pack requires admitted dynamic or fixed structural representation");
        ContentRef evidence=entry(function).retainVariadic(Json.obj("kind","PrivateTypedVariadicPack/1","source_operation",operation.id(),"callsite_ref",selected.plan().callsite().wire(),"binding_plan_ref",selected.plan().authority().variadicBinding().wire(),"entry_ref",target.ref().wire(),"pack_param_id",packId,"pack_type",packType,"element_variant_type",elementType,"fixed_count",Integer.toString(fixed),"actual_extra_count",Integer.toString(count),"dynamic",dynamic,"elements",rows));
        return new VariadicPack(evidence,fixed,materialized,tagged,dynamic);
    }
    private void preparedFailure(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,VariadicPack actual,PreparedFailure phase,boolean unresolved,Admission admission,Continuation continuation,Label invalid){
        protectedCalls.beginPreparedFailure(b,context,prepared,unresolved,invalid);
        Reg observation=authority().reconcilePreparedFailure(b,context,operation,selected,prepared,actual,phase,unresolved,admission,invalid);nonzero(b,observation,invalid);protectedCalls.preparedFailure(b,context,prepared,observation,unresolved,invalid);
        R8NativeCleanupLowering.ExitResult cleanup=unresolved?null:emitCleanup(b,context,function,operation,R8CallRuntime.Cause.BLOCKED,null,invalid);
        RetirementResult retirement=unresolved?null:retireKnownFrame(b,context,operation,R8CallRuntime.Cause.BLOCKED,null,observation,cleanup,admission,invalid);Terminal stopped=Objects.requireNonNull(authority().finishPreparedFailure(b,context,operation,selected,prepared,actual,phase,unresolved,observation,cleanup,retirement,admission,invalid));if(unresolved)equal(b,stopped.status(),b.literal(2),invalid);else checkKnownFailureClosure(b,1,stopped.status(),cleanup,retirement,invalid);terminal(b,stopped,continuation,invalid,false);
    }
    private record OwnerGroup(R8NativeOwnerForest.Prepared actual,OwnerFrameResult receipt){}
    private OwnerGroup ownerGroup(R8WordBuilder b,NativeContext context,Admission admission,OwnerFrame frame,Reg expectedTicket,List<R8NativeOwnerBoundary.Plan> plans,Label refused,Label unresolved){
        R8NativeManagedLowering.Environment env=managed.actual(b,context,unresolved);var runtime=frame.runtime();var grant=frame.grant();var actor=R8NativeActorLowering.currentIdentity(b,context,unresolved);
        if(!context.equals(runtime.context()))throw invalid("Private owner group runtime context differs");equal(b,runtime.actor(),env.actor(),unresolved);equal(b,runtime.scope(),env.scope(),unresolved);equal(b,frame.ticket(),expectedTicket,unresolved);equal(b,grant.recipientActor(),env.actor(),unresolved);equal(b,grant.sourceActorGeneration(),actor.actorGeneration(),unresolved);equal(b,grant.recipientActorGeneration(),actor.actorGeneration(),unresolved);equal(b,actor.admissionOrdinal(),admission.ordinal(),unresolved);equal(b,actor.actorId(),admission.slot().actorId(),unresolved);equal(b,actor.actorGeneration(),admission.slot().actorGeneration(),unresolved);equal(b,actor.occurrenceSequence(),admission.slot().eventSequence(),unresolved);nonzero(b,grant.handoffEvent(),unresolved);require(b,not(b,eq(b,grant.recipientScope(),env.scope())),unresolved);constant(b,grant.recipientScopeKind(),R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),unresolved);
        List<R8NativeOwnerForest.Root> roots=R8NativeOwnerBoundary.roots(plans);if(roots.isEmpty())throw invalid("Actual owner group has no admitted root carrier");
        Reg directory=directory(b,context,unresolved),gate=directoryLock(b,directory);pointer(b,frame.atomicGate(),4,unresolved);constant(b,eq(b,gate,frame.atomicGate()),0,unresolved);
        Label denied=b.label("frame-owner-group-not-started"),unknown=b.label("frame-owner-group-unresolved"),done=b.label("frame-owner-group-committed");acquire(b,frame.atomicGate());acquire(b,gate);
        // Bind the stored shared views to this exact private boundary, never to a guessed future actor event.
        var scope=new R8NativeSharedTransport.FrameAdmission(admission,frame.ticket(),grant.recipientScope(),grant.recipientScopeIdentity(),grant.recipientLifetime(),grant.boundaryIdentity(),grant.authorityEvidence());
        var pending=R8NativeScopedForestShares.stageLocked(b,env,runtime,directory,roots,grant,frame.identities(),frame.atomicGate(),frame.sharedCells(),scope,denied,denied,denied,unknown);
        Reg start=frame.observer().startLocked(b,pending,frame.ticket(),denied,unknown);nonzero(b,start,unknown);equal(b,start,grant.handoffEvent(),unknown);
        var rebound=R8NativeScopedForestShares.publishLocked(b,pending,start,unknown);
        // The directory may have shifted during view publication. Rebuild the exact group from the current protected rows.
        var actual=R8NativeOwnerForest.stageLocked(b,env,runtime,directory,roots,rebound,frame.identities(),unknown,unknown,unknown,unknown,unknown);
        equal(b,actual.observation().owners(),pending.owners(),unknown);R8NativeOwnerForest.commitLocked(b,actual);release(b,gate);release(b,frame.atomicGate());Reg receipt=frame.observer().committed(b,actual,start,frame.ticket(),unresolved);nonzero(b,receipt,unresolved);b.jump(done);
        b.mark(denied);release(b,gate);release(b,frame.atomicGate());nonzero(b,frame.observer().notStarted(b,frame.ticket(),unresolved),unresolved);b.jump(refused);b.mark(unknown);release(b,gate);release(b,frame.atomicGate());frame.observer().unresolved(b,frame.ticket());b.jump(unresolved);b.mark(done);return new OwnerGroup(actual,new OwnerFrameResult(actual.observation(),actual.replacements(),receipt));
    }
    private List<R8NativeOwnerBoundary.Plan> ownerArguments(R8WordBuilder b,NativeContext context,Signature signature,List<Slot> operands,Label invalid){
        R8NativeManagedLowering.Environment env=null;List<R8NativeOwnerBoundary.Plan> result=new ArrayList<>();for(int i=0;i<signature.parameters().size();i++){Slot source=operands.get(i);if(signature.parameters().get(i).passMode().equals("MOVE")&&R8NativeOwnerBoundary.needsTransport(source)){if(env==null)env=managed.actual(b,context,invalid);result.add(R8NativeOwnerBoundary.plan(b,env,i,source,invalid));}}return List.copyOf(result);
    }
    private List<R8NativeOwnerBoundary.Plan> callOwnerPlans(R8WordBuilder b,NativeContext context,VariadicPack pack,List<R8NativeOwnerBoundary.Plan> fixed,Label invalid){
        List<R8NativeOwnerBoundary.Plan> plans=new ArrayList<>(fixed);
        if(pack!=null&&R8NativeOwnerBoundary.needsTransport(pack.pack()))plans.add(R8NativeOwnerBoundary.plan(b,managed.actual(b,context,invalid),pack.fixedCount(),pack.pack(),invalid));
        return List.copyOf(plans);
    }
    private PreparedCall transferCallOwners(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,VariadicPack pack,List<R8NativeOwnerBoundary.Plan> fixed,Admission admission,Continuation continuation,Label invalid){
        if(prepared.ownerReceipt()!=null)throw invalid("Provider cannot substitute product owner-forest transfer");List<R8NativeOwnerBoundary.Plan> plans=callOwnerPlans(b,context,pack,fixed,invalid);if(plans.isEmpty())return prepared;
        Label denied=b.label("private-owner-frame-not-started"),unresolved=b.label("private-owner-frame-unresolved"),ready=b.label("private-owner-frame-ready");OwnerFrame frame=Objects.requireNonNull(authority().ownerFrame(b,context,operation,selected,prepared,plans,admission,denied,unresolved));
        OwnerGroup group=ownerGroup(b,context,admission,frame,prepared.actualTicket(),plans,denied,unresolved);List<Slot> values=R8NativeOwnerBoundary.replace(b,selected.plan().entry().graph(),plans,prepared.arguments(),group.actual(),unresolved);
        b.jump(ready);b.mark(denied);
        // Source view publication may already have occurred; a later root refusal cannot be reported as a pristine prestart.
        if(prepared.sharedReceipts()!=null){Reg published=b.literal(0);for(var row:prepared.sharedReceipts().replacements())for(var leaf:row)published=b.binary("OR",published,leaf.descriptor());Label clear=b.label("owner-frame-no-published-shares");b.branchZero(published,clear);b.jump(unresolved);b.mark(clear);}
        preparedFailure(b,context,function,operation,selected,prepared,pack,PreparedFailure.OWNER_FRAME,false,admission,continuation,invalid);b.mark(unresolved);preparedFailure(b,context,function,operation,selected,prepared,pack,PreparedFailure.OWNER_FRAME,true,admission,continuation,invalid);b.mark(ready);
        return new PreparedCall(values,prepared.actualTicket(),prepared.variadicPlan(),prepared.sharedReceipts(),group.receipt());
    }
    private List<R8NativeSharedBoundary.Plan> sharedArguments(R8WordBuilder b,NativeContext context,Signature signature,List<Slot> operands,Label invalid){
        R8NativeManagedLowering.Environment env=null;List<R8NativeSharedBoundary.Plan> result=new ArrayList<>();
        for(int i=0;i<signature.parameters().size();i++){Slot source=operands.get(i);ParamSpec parameter=signature.parameters().get(i);if(R8NativeSharedBoundary.needsTransport(source)){if(env==null)env=managed.actual(b,context,invalid);result.add(R8NativeSharedBoundary.plan(b,env,i,parameter,source,invalid));}}
        return List.copyOf(result);
    }
    private PreparedCall shareArguments(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,VariadicPack pack,List<R8NativeSharedBoundary.Plan> plans,Admission admission,Continuation continuation,Label invalid){
        if(prepared.sharedReceipts()!=null)throw invalid("Provider may not replace a shared carrier before product transport");if(plans.isEmpty())return prepared;
        Label refused=b.label("private-share-not-started"),unresolved=b.label("private-share-unresolved"),ready=b.label("private-share-ready");
        R8NativeManagedLowering.Environment env=managed.actual(b,context,unresolved);SharedFrame frame=Objects.requireNonNull(authority().shareFrame(b,context,operation,selected,prepared,plans,admission,refused,unresolved));
        if(frame.admission().occurrence()!=admission)throw invalid("Actual shared frame call occurrence differs");equal(b,frame.admission().frameTicket(),prepared.actualTicket(),unresolved);
        var staged=R8NativeSharedBoundary.stageFrame(b,env,frame.admission(),plans,frame.authority(),refused,refused,unresolved);var actual=R8NativeSharedBoundary.commitFrame(b,env,frame.admission(),staged,frame.authority(),refused,refused,unresolved);
        List<Slot> arguments=new ArrayList<>(prepared.arguments());for(int i=0;i<plans.size();i++){var plan=plans.get(i);arguments.set(plan.ordinal(),R8NativeSharedBoundary.replace(b,selected.plan().entry().graph(),plan,arguments.get(plan.ordinal()),actual.replacements().get(i),unresolved));}
        b.jump(ready);b.mark(refused);preparedFailure(b,context,function,operation,selected,prepared,pack,PreparedFailure.SHARED_FRAME,false,admission,continuation,invalid);b.mark(unresolved);preparedFailure(b,context,function,operation,selected,prepared,pack,PreparedFailure.SHARED_FRAME,true,admission,continuation,invalid);b.mark(ready);return new PreparedCall(arguments,prepared.actualTicket(),prepared.variadicPlan(),actual);
    }
    private List<R8NativeCallBorrow.Plan> borrowedArguments(R8WordBuilder b,NativeContext context,Signature signature,List<Slot> operands,Label invalid){
        R8NativeManagedLowering.Environment env=null;List<R8NativeCallBorrow.Plan> result=new ArrayList<>();
        for(int i=0;i<signature.parameters().size();i++){
            ParamSpec parameter=signature.parameters().get(i);Slot source=operands.get(i);
            if(R8NativeCallBorrow.needsTransport(parameter,source)){if(env==null)env=managed.actual(b,context,invalid);result.add(R8NativeCallBorrow.plan(b,env,i,parameter,source,invalid));}
        }
        return List.copyOf(result);
    }
    private PreparedCall borrowArguments(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,VariadicPack pack,List<R8NativeCallBorrow.Plan> plans,List<R8NativeOwnerBoundary.Plan> owners,Admission admission,Continuation continuation,Label invalid){
        if(prepared.borrowReceipt()!=null)throw invalid("Provider cannot substitute product call loan publication");if(plans.isEmpty())return prepared;
        Label denied=b.label("private-call-loan-not-started"),unresolved=b.label("private-call-loan-unresolved"),ready=b.label("private-call-loan-ready"),haveResult=b.label("private-call-loan-result");
        var env=managed.actual(b,context,unresolved);BorrowFrame material=Objects.requireNonNull(authority().borrowFrame(b,context,operation,selected,prepared,plans,admission,denied,unresolved));
        if(material.frame().occurrence()!=admission)throw invalid("Actual call loan occurrence differs");equal(b,material.frame().ticket(),prepared.actualTicket(),unresolved);
        R8NativePrivateMixedOwner.Material mixed=null;
        if(!owners.isEmpty()){OwnerFrame owner=Objects.requireNonNull(authority().combinedOwnerFrame(b,context,operation,selected,prepared,owners,plans,admission,denied,unresolved));mixed=new R8NativePrivateMixedOwner.Material(owner,owners,false,selected.plan().entry().graph());}
        var actual=R8NativeCallBorrow.emit(b,env,material.frame(),material.reservation(),prepared.arguments(),plans,mixed,unresolved);
        b.branchZero(actual.status(),haveResult);
        PreparedCall held=new PreparedCall(prepared.arguments(),prepared.actualTicket(),prepared.variadicPlan(),prepared.sharedReceipts(),prepared.ownerReceipt(),actual);
        Label heldUnknown=b.label("private-call-loan-result-unknown");b.branchZero(eq(b,actual.status(),b.literal(3)),heldUnknown);nonzero(b,actual.observation(),heldUnknown);
        // If a prior owner or shared transfer was observed, a later pre-start refusal is no longer a pristine frame refusal.
        if(prepared.ownerReceipt()!=null)b.jump(heldUnknown);else{
            if(prepared.sharedReceipts()!=null){Reg published=b.literal(0);for(var row:prepared.sharedReceipts().replacements())for(var leaf:row)published=b.binary("OR",published,leaf.descriptor());Label clear=b.label("loan-no-earlier-view");b.branchZero(published,clear);b.jump(heldUnknown);b.mark(clear);}
            preparedFailure(b,context,function,operation,selected,held,pack,PreparedFailure.BORROW_FRAME,false,admission,continuation,invalid);
        }
        b.mark(heldUnknown);preparedFailure(b,context,function,operation,selected,held,pack,PreparedFailure.BORROW_FRAME,true,admission,continuation,invalid);
        b.mark(haveResult);nonzero(b,actual.observation(),heldUnknown);b.jump(ready);b.mark(denied);if(prepared.ownerReceipt()!=null||prepared.sharedReceipts()!=null)b.jump(unresolved);else preparedFailure(b,context,function,operation,selected,prepared,pack,PreparedFailure.BORROW_FRAME,false,admission,continuation,invalid);b.mark(unresolved);preparedFailure(b,context,function,operation,selected,prepared,pack,PreparedFailure.BORROW_FRAME,true,admission,continuation,invalid);b.mark(ready);
        return new PreparedCall(actual.arguments(),prepared.actualTicket(),prepared.variadicPlan(),prepared.sharedReceipts(),actual.ownerReceipt()==null?prepared.ownerReceipt():actual.ownerReceipt(),actual);
    }
    private List<R8NativeDynamicLoan.Plan> dynamicLoanArguments(R8WordBuilder b,NativeContext context,Signature signature,List<Slot> operands,Label invalid){
        R8NativeManagedLowering.Environment env=null;List<R8NativeDynamicLoan.Plan> result=new ArrayList<>();
        for(int i=0;i<signature.parameters().size();i++){
            ParamSpec parameter=signature.parameters().get(i);Slot source=operands.get(i);
            if(R8NativeDynamicLoan.needsTransport(parameter,source)){if(env==null)env=managed.actual(b,context,invalid);result.add(R8NativeDynamicLoan.plan(b,env,i,parameter,source,invalid));}
        }
        return List.copyOf(result);
    }
    private PreparedCall dynamicLoanArguments(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,VariadicPack pack,List<R8NativeDynamicLoan.Plan> plans,Admission admission,Continuation continuation,Label invalid){
        if(prepared.dynamicLoanReceipt()!=null)throw invalid("Provider cannot substitute product dynamic loan publication");if(plans.isEmpty())return prepared;
        Label denied=b.label("private-dynamic-loan-not-started"),unresolved=b.label("private-dynamic-loan-unresolved"),ready=b.label("private-dynamic-loan-ready"),haveResult=b.label("private-dynamic-loan-result"),heldUnknown=b.label("private-dynamic-loan-held");
        var env=managed.actual(b,context,unresolved);DynamicLoanFrame material=Objects.requireNonNull(authority().dynamicLoanFrame(b,context,operation,selected,prepared,plans,admission,denied,unresolved));
        if(material.frame().occurrence()!=admission)throw invalid("Actual dynamic loan occurrence differs");equal(b,material.frame().ticket(),prepared.actualTicket(),unresolved);
        var actual=R8NativeDynamicLoan.emit(b,env,material.frame(),material.reservation(),prepared.arguments(),plans,unresolved);b.branchZero(actual.status(),haveResult);
        PreparedCall held=new PreparedCall(prepared.arguments(),prepared.actualTicket(),prepared.variadicPlan(),prepared.sharedReceipts(),prepared.ownerReceipt(),prepared.borrowReceipt(),actual);
        b.branchZero(eq(b,actual.status(),b.literal(3)),heldUnknown);nonzero(b,actual.observation(),heldUnknown);
        if(prepared.ownerReceipt()!=null||prepared.borrowReceipt()!=null)b.jump(heldUnknown);else{
            if(prepared.sharedReceipts()!=null){Reg published=b.literal(0);for(var row:prepared.sharedReceipts().replacements())for(var leaf:row)published=b.binary("OR",published,leaf.descriptor());Label clear=b.label("dynamic-loan-no-earlier-share");b.branchZero(published,clear);b.jump(heldUnknown);b.mark(clear);}
            preparedFailure(b,context,function,operation,selected,held,pack,PreparedFailure.DYNAMIC_LOAN_FRAME,false,admission,continuation,invalid);
        }
        b.mark(heldUnknown);preparedFailure(b,context,function,operation,selected,held,pack,PreparedFailure.DYNAMIC_LOAN_FRAME,true,admission,continuation,invalid);b.mark(haveResult);nonzero(b,actual.observation(),heldUnknown);b.jump(ready);
        b.mark(denied);if(prepared.ownerReceipt()!=null||prepared.sharedReceipts()!=null||prepared.borrowReceipt()!=null)b.jump(unresolved);else preparedFailure(b,context,function,operation,selected,prepared,pack,PreparedFailure.DYNAMIC_LOAN_FRAME,false,admission,continuation,invalid);b.mark(unresolved);preparedFailure(b,context,function,operation,selected,prepared,pack,PreparedFailure.DYNAMIC_LOAN_FRAME,true,admission,continuation,invalid);b.mark(ready);
        return new PreparedCall(actual.arguments(),prepared.actualTicket(),prepared.variadicPlan(),prepared.sharedReceipts(),prepared.ownerReceipt(),prepared.borrowReceipt(),actual);
    }
    private record CarrierGroup(R8NativePrivateCarrierTransfer.Combined actual,CarrierFrameResult receipt){}
    private CarrierGroup carrierGroup(R8WordBuilder b,NativeContext context,Admission admission,CarrierFrame frame,Reg expectedTicket,List<R8NativePrivateCarrierTransfer.Plan> plans,Label refused,Label unresolved){
        if(frame.admission().occurrence()!=admission)throw invalid("Actual private carrier transfer occurrence differs");equal(b,frame.ticket(),expectedTicket,unresolved);equal(b,frame.admission().frameTicket(),frame.ticket(),unresolved);
        var env=managed.actual(b,context,unresolved);Reg directory=directory(b,context,unresolved),gate=directoryLock(b,directory);pointer(b,frame.monitorGate(),4,unresolved);constant(b,eq(b,frame.monitorGate(),gate),0,unresolved);
        Label denied=b.label("carrier-frame-not-started"),unknown=b.label("carrier-frame-unresolved"),done=b.label("carrier-frame-committed");acquire(b,frame.monitorGate());acquire(b,gate);
        var actual=R8NativePrivateCarrierTransfer.stageCombinedLocked(b,env,admission.operation().node(),directory,plans,frame.admission(),frame.material(),frame.loanMaterial(),denied,denied,denied,unknown);
        Reg start=frame.observer().startLocked(b,actual,frame.ticket(),denied,unknown);nonzero(b,start,unknown);Reg committed=R8NativePrivateCarrierTransfer.commitCombinedLocked(b,directory,actual,start,unknown);nonzero(b,committed,unknown);equal(b,committed,start,unknown);
        release(b,gate);release(b,frame.monitorGate());Reg receipt=frame.observer().committed(b,actual,start,frame.ticket(),unresolved);nonzero(b,receipt,unresolved);b.jump(done);
        b.mark(denied);release(b,gate);release(b,frame.monitorGate());nonzero(b,frame.observer().notStarted(b,frame.ticket(),unresolved),unresolved);b.jump(refused);b.mark(unknown);release(b,gate);release(b,frame.monitorGate());frame.observer().unresolved(b,frame.ticket());b.jump(unresolved);b.mark(done);
        return new CarrierGroup(actual,new CarrierFrameResult(actual.receipts(),actual.loanReceipts(),actual.moved(),actual.borrowed(),receipt));
    }
    private List<R8NativePrivateCarrierTransfer.Plan> carrierArguments(R8WordBuilder b,NativeContext context,Signature signature,List<Slot> operands,Label invalid){
        R8NativeManagedLowering.Environment env=null;List<R8NativePrivateCarrierTransfer.Plan> plans=new ArrayList<>();for(int i=0;i<signature.parameters().size();i++){
            Slot source=operands.get(i);if(R8NativePrivateCarrierTransfer.needsTransport(source)){if(env==null)env=managed.actual(b,context,invalid);plans.add(R8NativePrivateCarrierTransfer.plan(b,env,i,signature.parameters().get(i),source,invalid));}
        }return List.copyOf(plans);
    }
    private static Reg priorCallPublication(R8WordBuilder b,PreparedCall prepared){
        Reg actual=b.literal(0);if(prepared.sharedReceipts()!=null)for(var row:prepared.sharedReceipts().replacements())for(var leaf:row)actual=binary(b,"OR",actual,leaf.descriptor());
        if(prepared.ownerReceipt()!=null)actual=binary(b,"OR",actual,prepared.ownerReceipt().forest().owners());
        if(prepared.borrowReceipt()!=null)for(var leaf:prepared.borrowReceipt().loans())actual=binary(b,"OR",actual,leaf.descriptor());
        if(prepared.dynamicLoanReceipt()!=null)for(var leaf:prepared.dynamicLoanReceipt().loans())actual=binary(b,"OR",actual,leaf.descriptor());return actual;
    }
    private PreparedCall carrierArguments(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,VariadicPack pack,List<R8NativePrivateCarrierTransfer.Plan> initial,Admission admission,Continuation continuation,Label invalid){
        if(prepared.carrierReceipt()!=null)throw invalid("Provider cannot substitute actual carrier boundary");List<R8NativePrivateCarrierTransfer.Plan> plans=new ArrayList<>(initial);
        if(pack!=null&&!pack.dynamic()&&R8NativePrivateCarrierTransfer.needsTransport(pack.pack()))plans.add(R8NativePrivateCarrierTransfer.plan(b,managed.actual(b,context,invalid),pack.fixedCount(),pack.pack(),pack.pack().type().linear()?"MOVE":"COPY",invalid));
        if(plans.isEmpty())return prepared;Label denied=b.label("private-carrier-frame-refused"),unresolved=b.label("private-carrier-frame-unresolved"),ready=b.label("private-carrier-frame-ready");
        CarrierFrame frame=Objects.requireNonNull(authority().carrierFrame(b,context,operation,selected,prepared,plans,admission,denied,unresolved));CarrierGroup group=carrierGroup(b,context,admission,frame,prepared.actualTicket(),plans,denied,unresolved);
        List<Slot> values=R8NativePrivateCarrierTransfer.replaceCombined(b,selected.plan().entry().graph(),prepared.arguments(),group.actual(),unresolved);b.jump(ready);b.mark(denied);Label clear=b.label("carrier-no-earlier-boundary-publication");b.branchZero(priorCallPublication(b,prepared),clear);b.jump(unresolved);b.mark(clear);
        preparedFailure(b,context,function,operation,selected,prepared,pack,PreparedFailure.CARRIER_FRAME,false,admission,continuation,invalid);b.mark(unresolved);preparedFailure(b,context,function,operation,selected,prepared,pack,PreparedFailure.CARRIER_FRAME,true,admission,continuation,invalid);b.mark(ready);
        return new PreparedCall(values,prepared.actualTicket(),prepared.variadicPlan(),prepared.sharedReceipts(),prepared.ownerReceipt(),prepared.borrowReceipt(),prepared.dynamicLoanReceipt(),group.receipt());
    }
    private PreparedCall transferArguments(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,Candidate selected,
                                           PreparedCall prepared,VariadicPack pack,List<R8NativeSharedBoundary.Plan> shares,List<R8NativeOwnerBoundary.Plan> owners,
                                           List<R8NativeCallBorrow.Plan> ordinary,List<R8NativeDynamicLoan.Plan> dynamic,List<R8NativePrivateCarrierTransfer.Plan> carriers,
                                           Admission admission,Continuation continuation,Label invalid){
        if(shares.isEmpty()&&owners.isEmpty()&&ordinary.isEmpty()&&dynamic.isEmpty()&&carriers.isEmpty()){
            protectedCalls.emptyArguments(b,context,prepared,invalid);return prepared;
        }
        Label denied=b.label("private-arguments-not-started"),unresolved=b.label("private-arguments-unresolved"),known=b.label("private-arguments-committed"),done=b.label("private-arguments-ready");
        var env=managed.actual(b,context,unresolved);
        ArgumentFrame actual=Objects.requireNonNull(authority().argumentTransaction(b,context,operation,selected,prepared,shares,owners,ordinary,dynamic,carriers,admission,denied,unresolved));
        if((actual.shared()==null)!=shares.isEmpty()||(actual.owner()==null)!=owners.isEmpty()||(actual.dynamic()==null)!=dynamic.isEmpty()||(actual.carrier()==null)!=carriers.isEmpty())throw invalid("Actual complete argument transaction population differs");
        var common=actual.common();if(common.frame().occurrence()!=admission)throw invalid("Actual complete private argument occurrence differs");
        equal(b,common.frame().ticket(),prepared.actualTicket(),unresolved);nonzero(b,actual.preparation(),unresolved);
        var targetGraph=selected.plan().entry().graph();
        var mixed=actual.owner()==null?null:new R8NativePrivateMixedOwner.Material(actual.owner(),owners,false,targetGraph);
        var material=new R8NativePrivateArgumentBoundary.Material(actual.shared(),shares,actual.dynamic(),dynamic,actual.carrier(),carriers,targetGraph,actual.preparation(),mixed);
        var receipt=protectedCalls.argumentReceipt(b,context,prepared,unresolved);
        var result=R8NativeCallBorrow.emit(b,env,common.frame(),common.reservation(),prepared.arguments(),ordinary,mixed,material,receipt,unresolved);
        b.branchZero(result.status(),known);
        PreparedCall held=new PreparedCall(prepared.arguments(),prepared.actualTicket(),prepared.variadicPlan(),null,null,result);
        Label heldUnknown=b.label("private-arguments-held");b.branchZero(eq(b,result.status(),b.literal(3)),heldUnknown);nonzero(b,result.observation(),heldUnknown);
        preparedFailure(b,context,function,operation,selected,held,pack,PreparedFailure.BORROW_FRAME,false,admission,continuation,invalid);
        b.mark(heldUnknown);preparedFailure(b,context,function,operation,selected,held,pack,PreparedFailure.BORROW_FRAME,true,admission,continuation,invalid);
        b.mark(known);nonzero(b,result.observation(),heldUnknown);b.jump(done);
        b.mark(denied);preparedFailure(b,context,function,operation,selected,prepared,pack,PreparedFailure.BORROW_FRAME,false,admission,continuation,invalid);
        b.mark(unresolved);preparedFailure(b,context,function,operation,selected,prepared,pack,PreparedFailure.BORROW_FRAME,true,admission,continuation,invalid);b.mark(done);
        return new PreparedCall(result.arguments(),prepared.actualTicket(),prepared.variadicPlan(),result.sharedReceipt(),result.ownerReceipt(),result,
                result.dynamicReceipt(),result.carrierReceipt());
    }

    private void invokeCandidate(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,Registers values,Signature expected,Candidate selected,List<Slot> operands,Admission admission,Continuation continuation,Label join,Reg selectedPlanAddress,IndirectIdentity selectedIdentity,Label invalid){
        FunctionCall call=selected.plan();FunctionEntry target=call.entry();Reg immutablePlan=b.fresh("validated-private-call-plan");R8NativeSymbolAddress.emitPrivate(b,immutablePlan,selected.planAddress(),ids,invalid);if(selectedPlanAddress!=null)equal(b,immutablePlan,selectedPlanAddress,invalid);R8NativePrivateCalls.CallTarget actualTarget=protectedCalls.semanticTarget(b,selected,invalid);VariadicPack pack=variadic(b,function,operation,expected,selected,operands);List<R8NativeSharedBoundary.Plan> sharePlans=sharedArguments(b,context,expected,operands,invalid);List<R8NativeOwnerBoundary.Plan> ownerPlans=ownerArguments(b,context,expected,operands,invalid);List<R8NativeCallBorrow.Plan> borrowPlans=borrowedArguments(b,context,expected,operands,invalid);List<R8NativeDynamicLoan.Plan> dynamicPlans=dynamicLoanArguments(b,context,expected,operands,invalid);List<R8NativePrivateCarrierTransfer.Plan> carrierPlans=carrierArguments(b,context,expected,operands,invalid);boolean directPlain=target.graph()==graph&&pack==null&&sharePlans.isEmpty()&&ownerPlans.isEmpty()&&borrowPlans.isEmpty()&&dynamicPlans.isEmpty()&&carrierPlans.isEmpty()
                &&operands.stream().allMatch(value->plain(graph,value));
        PreparedCall prepared;
        if(directPlain){
            if(operands.size()!=target.args().slots().size())throw invalid("Exact plain call argument population differs");
            List<Slot> incoming=new ArrayList<>();
            for(int i=0;i<operands.size();i++){
                var shape=target.args().slots().get(i);
                incoming.add(R8NativeValueFrame.rebind(operands.get(i),shape.logical(),shape.type(),shape.pieces().stream().map(R8NativeHelperPlans.PieceShape::piece).toList()));
            }
            prepared=protectedCalls.preparePlain(b,context,operation,selected,incoming,immutablePlan,admission,invalid);
        }else prepared=Objects.requireNonNull(authority().prepare(b,context,operation,selected,operands,pack,sharePlans,ownerPlans,borrowPlans,dynamicPlans,carrierPlans,admission,invalid));nonzero(b,prepared.actualTicket(),invalid);if(prepared.sharedReceipts()!=null||prepared.ownerReceipt()!=null||prepared.borrowReceipt()!=null||prepared.dynamicLoanReceipt()!=null||prepared.carrierReceipt()!=null)throw invalid("Prepared private call may not substitute product boundary receipts");
        if(pack!=null){
            if(!pack.ref().equals(prepared.variadicPlan())||prepared.arguments().size()!=pack.fixedCount())throw invalid("Prepared private call does not bind the exact typed pack plan");
            if(pack.dynamic()){
                Label denied=b.label("variadic-pack-not-started"),unresolved=b.label("variadic-pack-unresolved"),materialized=b.label("variadic-pack-bound");packs.emit(b,context,operation,pack,denied,unresolved);b.jump(materialized);
                b.mark(denied);preparedFailure(b,context,function,operation,selected,prepared,pack,PreparedFailure.VARIADIC_PACK,false,admission,continuation,invalid);b.mark(unresolved);preparedFailure(b,context,function,operation,selected,prepared,pack,PreparedFailure.VARIADIC_PACK,true,admission,continuation,invalid);b.mark(materialized);
            }
            PreparedCall completed=Objects.requireNonNull(authority().attachVariadic(b,context,operation,selected,prepared,pack,admission,invalid));if(!pack.ref().equals(completed.variadicPlan()))throw invalid("Actual attached pack lineage differs");equal(b,completed.actualTicket(),prepared.actualTicket(),invalid);if(completed.sharedReceipts()!=null||completed.ownerReceipt()!=null||completed.borrowReceipt()!=null||completed.dynamicLoanReceipt()!=null||completed.carrierReceipt()!=null)throw invalid("Variadic attachment cannot substitute product boundary receipts");prepared=completed;
        }else if(prepared.variadicPlan()!=null)throw invalid("Fixed call contains unexpected typed variadic material");
        if(prepared.arguments().size()!=target.args().slots().size())throw invalid("Actual final private argument population differs");for(int i=0;i<expected.parameters().size();i++)preserveBits(b,graph,operands.get(i),prepared.arguments().get(i),invalid);if(pack!=null)preserveBits(b,graph,pack.pack(),prepared.arguments().get(pack.fixedCount()),invalid);        var completeOwners=callOwnerPlans(b,context,pack,ownerPlans,invalid);
        List<R8NativePrivateCarrierTransfer.Plan> completeCarriers=new ArrayList<>(carrierPlans);
        if(pack!=null&&!pack.dynamic()&&R8NativePrivateCarrierTransfer.needsTransport(pack.pack()))
            completeCarriers.add(R8NativePrivateCarrierTransfer.plan(b,managed.actual(b,context,invalid),pack.fixedCount(),pack.pack(),pack.pack().type().linear()?"MOVE":"COPY",invalid));

        var registered=protectedCalls.reserve(b,context,operation,selected,prepared,immutablePlan,admission,selectedIdentity,invalid);R8NativeCallFrames.Staging staged=new R8NativeCallFrames.Staging(registered.frames().arguments(),registered.frames().result(),registered.frames().instance());
        prepared=transferArguments(b,context,function,operation,selected,prepared,pack,sharePlans,completeOwners,borrowPlans,dynamicPlans,completeCarriers,admission,continuation,invalid);
        Label packetUnknown=b.label("private-started-argument-packet-unresolved"),packetReady=b.label("private-argument-packet-ready");
        R8NativeValueFrame.storeFrame(b,target.graph(),staged.arguments(),prepared.arguments(),packetUnknown);
        protectedCalls.argumentPacketReady(b,context,prepared,target.graph(),packetUnknown);
        if(directPlain)protectedCalls.startPlainCall(b,context,prepared,immutablePlan,packetUnknown);
        else authority().start(b,context,operation,selected,prepared,staged,immutablePlan,admission,packetUnknown);
        protectedCalls.invocationIntent(b,context,prepared,packetUnknown);b.jump(packetReady);
        b.mark(packetUnknown);
        if(directPlain){protectedCalls.beginPreparedFailure(b,context,prepared,true,invalid);continuation.terminal(2,"UNKNOWN",null,null);}
        else preparedFailure(b,context,function,operation,selected,prepared,pack,PreparedFailure.BORROW_FRAME,true,admission,continuation,invalid);
        b.mark(packetReady);
        Reg observed=R8NativePrivateCalls.emit(b,actualTarget,new R8NativePrivateCalls.Pointers(context.context(),immutablePlan,staged.arguments().base(),staged.result().base()),ids);Label completed=b.label("private-call-returned"),trapped=b.label("private-call-trapped"),unknown=b.label("private-call-unknown"),blocked=b.label("private-call-blocked");R8NativePrivateCalls.dispatchStatus(b,observed,new R8NativePrivateCalls.StatusEdges(completed,trapped,unknown,blocked));
        b.mark(trapped);failedCall(b,context,function,operation,selected,prepared,observed,1,admission,continuation,invalid,directPlain);b.mark(unknown);failedCall(b,context,function,operation,selected,prepared,observed,2,admission,continuation,invalid,directPlain);b.mark(blocked);failedCall(b,context,function,operation,selected,prepared,observed,3,admission,continuation,invalid,directPlain);b.mark(completed);protectedCalls.claimReturned(b,context,prepared,observed,0,invalid);
        FrameAccess returned=R8NativeValueFrame.bindFrame(b,target.result(),staged.result().base(),staged.instance(),staged.result().frameSpace(),staged.result().bitmapSpace(),invalid);equal(b,returned.bitmap(),staged.result().bitmap(),invalid);R8NativeValueFrame.disjoint(b,staged.arguments(),returned,invalid);PacketHeader packet=R8NativeValueFrame.readPacketHeader(b,returned,invalid);protectedCalls.verifyClaimedPacket(b,prepared,packet.origin(),invalid);List<PacketChoice> choices=target.result().packet().choices();List<Label> destinations=new ArrayList<>();for(PacketChoice choice:choices){Label label=b.label("private-completion-choice");destinations.add(label);Reg match=and(b,eq(b,packet.kind(),b.literal(choice.code())),eq(b,packet.typeIndex(),b.literal(choice.typeIndex())));b.branchZero(not(b,match),label);}b.jump(invalid);
        for(int i=0;i<choices.size();i++){b.mark(destinations.get(i));completion(b,context,function,operation,values,expected,selected,prepared,returned,packet,choices.get(i),admission,continuation,join,invalid);}
    }
    private void failedCall(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,Candidate selected,PreparedCall prepared,Reg status,int classification,Admission admission,Continuation continuation,Label invalid,boolean directPlain){
        protectedCalls.beginFailedReturn(b,context,prepared,status,classification,invalid);
        if(directPlain&&plainFrame(entered(b))){
            Reg child=protectedCalls.reconcilePlainCall(b,context,prepared,status,classification,invalid);nonzero(b,child,invalid);
            protectedCalls.failedReturn(b,context,prepared,child,classification,invalid);
            if(classification==2||classification==1){
                // The child terminal receipt does not itself identify the trapped semantic diagnostic.
                // Keep the caller's frame and report unresolved source outcome until that evidence is available.
                continuation.terminal(2,"UNKNOWN",null,null);return;
            }
            var cleanup=emitCleanup(b,context,function,operation,R8CallRuntime.Cause.BLOCKED,null,invalid);
            var retirement=retireKnownFrame(b,context,operation,R8CallRuntime.Cause.BLOCKED,null,child,cleanup,admission,invalid);
            Label known=b.label("plain-call-blocked-closed");Terminal closure=plainFailure(b,cleanup,retirement,invalid);
            b.branchZero(b.binary("XOR",closure.status(),b.literal(1)),known);continuation.terminal(2,"UNKNOWN",null,null);
            b.mark(known);continuation.terminal(1,"BLOCKED",null,null);return;
        }
        Reg child=Objects.requireNonNull(authority().reconcileFailedCall(b,context,operation,selected,prepared,status,classification,admission,invalid));nonzero(b,child,invalid);protectedCalls.failedReturn(b,context,prepared,child,classification,invalid);
        R8NativeCleanupLowering.ExitResult actual=classification==2?null:emitCleanup(b,context,function,operation,knownFailureCause(classification),null,invalid);
        RetirementResult retirement=classification==2?null:retireKnownFrame(b,context,operation,knownFailureCause(classification),null,child,actual,admission,invalid);Terminal stopped=Objects.requireNonNull(authority().finishFailedCall(b,context,operation,selected,prepared,classification,child,actual,retirement,admission,invalid));if(classification==2)equal(b,stopped.status(),b.literal(2),invalid);else checkKnownFailureClosure(b,1,stopped.status(),actual,retirement,invalid);terminal(b,stopped,continuation,invalid,false);
    }
    private void call(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,Registers values,Admission admission,Continuation continuation,Label invalid){Node node=operation.node();Signature expected=signature(node);RecordValue callee=R8TypedCore.record(node.operands().get(0));String kind=R8TypedCore.text(callee,"kind");Slot descriptor=kind.equals("VALUE")?values.reference(callee):null;List<Slot> operands=arguments(node,values);boolean importedAlias=kind.equals("FUNCTION")&&protectedCalls.importedFunctionAlias(operation);Resolution observed=kind.equals("FUNCTION")&&!importedAlias?null:Objects.requireNonNull(authority().resolve(b,context,function,operation,expected,callee,descriptor,admission,invalid));Resolution resolved=protectedCalls.resolve(b,operation,kind,observed,invalid);Set<ContentRef> seen=new LinkedHashSet<>();for(Candidate selected:resolved.candidates()){candidate(selected,operation,expected,importedAlias?"IMPORT":kind);if(!seen.add(selected.plan().ref()))throw invalid("Ambiguous duplicate actual private CallPlan identity");if(kind.equals("FUNCTION")&&!importedAlias&&!selected.plan().entry().function().id().equals(R8TypedCore.text(callee,"id")))throw invalid("Direct function declaration identity differs");}
        if(kind.equals("VALUE")&&(resolved.selectedIndex()==null||resolved.selectedOrdinal()==null||resolved.selectedPlanAddress()==null||resolved.indirectIdentity()==null))throw invalid("Indirect private call requires actual protected selected function, candidate and immutable CallPlan identity");if(!kind.equals("VALUE")&&resolved.candidates().size()!=1)throw invalid("Direct private call must resolve one admitted definition");Label join=node.opId().equals("invoke")?null:b.label("direct-call-completed");
        if(resolved.selectedIndex()==null)invokeCandidate(b,context,function,operation,values,expected,resolved.candidates().get(0),operands,admission,continuation,join,null,null,invalid);
        else{List<Label> labels=new ArrayList<>();for(int i=0;i<resolved.candidates().size();i++){Label label=b.label("actual-private-callee");labels.add(label);b.branchZero(b.binary("XOR",resolved.selectedOrdinal(),b.literal(i+1L)),label);}b.jump(invalid);for(int i=0;i<labels.size();i++){b.mark(labels.get(i));Candidate selected=resolved.candidates().get(i);constant(b,resolved.selectedIndex(),selected.plan().entry().functionIndex(),invalid);protectedCalls.verifyIndirect(b,managed.actual(b,context,invalid),Objects.requireNonNull(descriptor).managed(),selected,resolved.indirectIdentity(),invalid);invokeCandidate(b,context,function,operation,values,expected,selected,operands,admission,continuation,join,resolved.selectedPlanAddress(),resolved.indirectIdentity(),invalid);}}
        if(join!=null)b.mark(join);
    }
    void runtime(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Registers values,Admission admission,Continuation continuation,Label invalid){checkpoint.check();Function function=entered(b).entry().function();Node node=operation.node();if(node==null||function.node(node.id())!=node||admission.operation()!=operation)throw invalid("Actual private runtime source/admission differs");switch(node.opId()){
        case "call.direct","call.indirect"->call(b,context,function,operation,values,admission,continuation,invalid);
        case "function.address"->{Signature signature=signature(node);Slot destination=values.value(node.id());if(destination.type().kind()!=TypeKind.FUNCTION_REF||destination.registers().size()!=1)throw invalid("Actual function address protected descriptor type differs");var plan=protectedCalls.functionAddressPlan(operation,signature);var descriptor=Objects.requireNonNull(authority().functionAddress(b,context,operation,signature,plan,admission,invalid));protectedCalls.verifyFunctionAddress(b,managed.actual(b,context,invalid),destination,plan,descriptor,invalid);}
        case "exception.landing_pad"->{List<Slot> inputs=values.operands(node);if(inputs.size()!=1)throw invalid("Exact landing pad packet required");Slot destination=values.value(node.id());Slot actual=Objects.requireNonNull(authority().landingPad(b,context,operation,inputs.get(0),destination,admission,invalid));copy(b,actual,destination);}
        default->throw invalid("Private function transport has no actual runtime operation: "+node.opId());
    }}
    void control(R8WordBuilder b,NativeContext context,Function function,R8LegalIR.Operation operation,R8NativeHelperPlans.Compiled plan,Registers values,Admission admission,Continuation continuation,Label invalid){checkpoint.check();if(!operation.helpers().contains(plan.ref())||!operation.algorithm().equals(plan.algorithm()))throw invalid("Selected actual control plan differs");if(entered(b).entry().function()!=function||operation.node()==null||function.node(operation.node().id())!=operation.node()||admission.operation()!=operation)throw invalid("Actual private terminator source/admission differs");Node node=operation.node();switch(node.opId()){
        case "invoke"->call(b,context,function,operation,values,admission,continuation,invalid);
        case "error.return"->{List<Slot> inputs=values.operands(node);if(inputs.size()!=1)throw invalid("Exact typed return-error payload required");RecordValue policy=returns(function.signature());if(!R8TypedCore.text(policy,"kind").equals("TYPED_RESULT_VARIANT"))throw invalid("No declared typed return error policy");Slot source=inputs.get(0);if(!source.type().id().equals(R8TypedCore.text(policy,"payload_type")))throw invalid("Actual return error payload TypeId differs");FunctionEntry entry=entered(b).entry();Slot result=packetSlot(b,entry,entry.result().packet().normal());Slot variant=construct(b,source,result,new BigInteger(R8TypedCore.text(policy,"error_tag")));exit(b,context,Cause.RETURN_ERROR,source,variant,b.literal(0),admission,continuation,invalid);continuation.terminal(0,"COMPLETED",null,null);}
        case "exception.raise","resume"->{List<Slot> operands=values.operands(node);if(operands.size()!=1)throw invalid("Exact typed exception operand required");Slot source=operands.get(0);Value selected=R8TypedCore.option(node.attributes().field("handler_edge"));Edge local=null;if(selected!=null)local=edge(function,node,R8TypedCore.text(selected),PayloadKind.EXCEPTION,source.type());var cleaned=closeCleanup(b,context,function,operation,R8CallRuntime.Cause.TYPED_UNWIND,local,source,b.literal(0),admission,continuation,invalid);Routed routed=Objects.requireNonNull(authority().routeException(b,context,function,operation,source,local,cleaned,admission,invalid));if(routed.value().type()!=source.type())throw invalid("Actual routed exception TypeId differs");nonzero(b,routed.origin(),invalid);
            if(local!=null){Slot destination=values.payload(local.id());Slot projected=R8NativeValueFrame.rebind(routed.value(),destination.id(),destination.type(),destination.pieces());edgeResult(b,context,operation,values,local,routed.value(),projected,routed.origin(),admission,continuation,invalid);}else{exit(b,context,Cause.TYPED_EXCEPTION,source,routed.value(),routed.origin(),cleaned,admission,continuation,invalid);continuation.terminal(0,"COMPLETED",null,null);}}
        case "trap"->b.trap(attrId(node,"trap_kind"),null);
        default->throw invalid("Private function transport has no actual control operation: "+node.opId());
    }}
}
