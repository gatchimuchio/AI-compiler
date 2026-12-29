package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativePrivateReceipts.DirectoryGrant;
import aic.R8NativePrivateReceipts.Handle;
import aic.R8NativePrivateReceipts.Publication;
import java.util.Objects;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Actual companion TLS storage and guarded native receipt directory startup, growth and worker attachment. */
final class R8NativePrivateReceiptStartup {
    private final R8NativeRuntimeRoot.Endpoint runtime,companion;
    private final Provider provider;
    private final Supplier<String> ids;

    /** Provider owns actual DP20 resource admission and accounting, including retention, old+new physical backing and exclusive starts. */
    interface Provider extends R8NativePrivateReceipts.DirectorySource,R8NativePrivateReceipts.BootstrapAuthority {
        R8NativeRuntimeRoot.Authority companionAuthority();
        DirectoryGrant reserveInitial(R8WordBuilder b,Root root,R8NativeRuntimeRoot.Endpoint endpoint,Reg guardedStartup,Label refused);
        DirectoryGrant admittedProcess(R8WordBuilder b,Root root,R8NativeRuntimeRoot.WorkerSlot slot,Reg workerAdmission,Label refused);
        DirectoryGrant reserveGrowth(R8WordBuilder b,Root root,Handle previous,Reg capacity,Reg resourceReservation,Label refused);
    }

    private R8NativePrivateReceiptStartup(R8NativeRuntimeRoot.Endpoint runtime,R8NativeRuntimeRoot.Endpoint companion,Provider provider,Supplier<String> ids){
        this.runtime=Objects.requireNonNull(runtime);this.companion=Objects.requireNonNull(companion);this.provider=Objects.requireNonNull(provider);this.ids=Objects.requireNonNull(ids);
    }
    /** Product, rather than a host fixture, emits the exact independent worker TLS cell with the adopted supplement as source. */
    static R8NativePrivateReceiptStartup register(R8NativePlanProducer producer,R8NativeRuntimeRoot.Endpoint runtime,String moduleId,Provider provider,Supplier<String> ids,R8SymbolJson.Checkpoint check){
        check.check();ContentRef source=producer.store().putBytes(ids.get(),"application/json",R8Product.current().asset("DP15_PrivateCallReceiptSupplement.json"));
        String symbol=runtime.storage().addressSymbol()+"-private-call-directory";
        var own=R8NativeRuntimeRoot.register(producer.store(),producer.sections(),runtime.target(),moduleId,symbol,source,runtime.profile(),runtime.loaderContract(),runtime.resolver(),runtime.tlsIndex(),producer.budget(),ids.get(),runtime.liveMask(),check);
        if(own.storage().addressSymbol().equals(runtime.storage().addressSymbol())||own.storage().templateSymbol().equals(runtime.storage().templateSymbol()))throw new AicException("E_LOWERING","Private receipt directory companion must have independent native TLS storage");
        return new R8NativePrivateReceiptStartup(runtime,own,provider,ids);
    }
    R8NativeRuntimeRoot.Endpoint endpoint(){return companion;}
    private void root(R8WordBuilder b,Root root,Label invalid){
        Reg absent=b.literal(0);R8NativeFrameAdmission.verifyRoot(b,new NativeContext(root.context(),absent,absent,absent),root,invalid);
        if(b.target()!=runtime.target())throw new AicException("E_LOWERING","Actual private receipt root target differs");
    }
    /** Initial process directory starts only after real RuntimeContext/worker, ledger and memory directory publication. */
    Publication initializeProcess(R8WordBuilder b,Root root,Reg guardedStartup,Label refused){
        root(b,root,refused);nonzero(b,guardedStartup,refused);
        var slot=R8NativeRuntimeRoot.slot(b,companion,provider.companionAuthority(),ids,refused);R8NativeRuntimeRoot.worker(b,slot,root,refused);constant(b,loadWord(b,slot.address(),0),0,refused);
        DirectoryGrant material=Objects.requireNonNull(provider.reserveInitial(b,root,companion,guardedStartup,refused));
        Publication publication=R8NativePrivateReceipts.initialize(b,root,material,provider,refused);
        R8NativePrivateReceipts.attachWorker(b,publication.handle(),slot,provider,refused);return publication;
    }
    /** Different workers attach the already published process directory through their own actual TLS cells. */
    Handle attachWorker(R8WordBuilder b,Root root,Reg workerAdmission,Label unknown){
        root(b,root,unknown);nonzero(b,workerAdmission,unknown);
        var slot=R8NativeRuntimeRoot.slot(b,companion,provider.companionAuthority(),ids,unknown);R8NativeRuntimeRoot.worker(b,slot,root,unknown);
        DirectoryGrant material=Objects.requireNonNull(provider.admittedProcess(b,root,slot,workerAdmission,unknown));Handle handle=R8NativePrivateReceipts.admittedDirectory(b,root,material,unknown);
        R8NativePrivateReceipts.attachWorker(b,handle,slot,provider,unknown);return handle;
    }
    /** All routine call lookups reobserve current worker, TLS pointer, actual extent, charge and table generation. */
    Handle current(R8WordBuilder b,Root root,Label unknown){
        return R8NativePrivateReceipts.current(b,root,companion,provider.companionAuthority(),provider,ids,unknown);
    }
    Publication grow(R8WordBuilder b,Root root,Reg selectedCapacity,Reg completeResourceReservation,Label unknown){
        Handle previous=current(b,root,unknown);require(b,ult(b,previous.grant().capacity(),selectedCapacity),unknown);nonzero(b,completeResourceReservation,unknown);
        DirectoryGrant selected=Objects.requireNonNull(provider.reserveGrowth(b,root,previous,selectedCapacity,completeResourceReservation,unknown));equal(b,selected.capacity(),selectedCapacity,unknown);
        return R8NativePrivateReceipts.grow(b,previous,selected,provider,unknown);
    }
    void detachWorker(R8WordBuilder b,Root root,Reg actualRetirement,Label unknown){
        Handle handle=current(b,root,unknown);var slot=R8NativeRuntimeRoot.slot(b,companion,provider.companionAuthority(),ids,unknown);R8NativePrivateReceipts.detachWorker(b,handle,slot,actualRetirement,provider,unknown);
    }
}
