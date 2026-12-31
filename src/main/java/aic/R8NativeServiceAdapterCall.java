package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.*;
import aic.R8NativeFrameAdmission.Frames;
import aic.R8NativeFrameAdmission.Region;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.FrameShape;
import aic.R8NativeServiceConstruction.Context;
import aic.R8NativeServiceConstruction.RegisteredSymbol;
import aic.R8NativeValueFrame.FrameAccess;
import aic.R8NativeValueLowering.Slot;
import aic.R8Product.Target;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static aic.R8NativeGuardLowering.*;

/** Exact registered four-pointer native service adapter, with actual immutable plan and protected frame custody. */
final class R8NativeServiceAdapterCall {
    record Source(ContentRef actualTransportContract,ContentRef immutablePlanBytes,FrameShape arguments,FrameShape result,
                  ContentRef guardPlan,long liveMask,Authority authority){
        Source{for(Object value:List.of(actualTransportContract,immutablePlanBytes,arguments,result,guardPlan,authority))Objects.requireNonNull(value);if(liveMask==0)throw unavailable("Actual native adapter live mask unavailable");}
    }
    record Registered(Context context,RegisteredSymbol callable,Source source,List<String> inputIds,List<String> outputIds,R8NativeSymbolAddress.Binding address,byte[] plan,ContentRef publication){
        Registered{Objects.requireNonNull(context);Objects.requireNonNull(callable);Objects.requireNonNull(source);inputIds=List.copyOf(inputIds);outputIds=List.copyOf(outputIds);Objects.requireNonNull(address);Objects.requireNonNull(publication);plan=plan.clone();}
        @Override public byte[] plan(){return plan.clone();}
    }
    record Reservation(Frames frames,Reg status,Reg reservation,Reg observation,Reg actor,Reg actorGeneration,Reg worker,Reg workerGeneration,Reg sourceSite,Reg sourceOrdinal){
        Reservation{Objects.requireNonNull(frames);for(Reg r:List.of(status,reservation,observation,actor,actorGeneration,worker,workerGeneration,sourceSite,sourceOrdinal))Objects.requireNonNull(r);}
    }
    record Start(Reg status,Reg reservation,Reg observation,Reg startIdentity){Start{for(Reg r:List.of(status,reservation,observation,startIdentity))Objects.requireNonNull(r);}}
    record Returned(Reg status,Reg reservation,Reg startIdentity,Reg observation,Reg nativeStatus,Reg frameObserved){Returned{for(Reg r:List.of(status,reservation,startIdentity,observation,nativeStatus,frameObserved))Objects.requireNonNull(r);}}
    record Release(Reg status,Reg observation){Release{Objects.requireNonNull(status);Objects.requireNonNull(observation);}}
    /** Actual provider owns runtime pre-admission, start/return/retirement observations and protected registered backing. */
    interface Authority {
        void verifyInstallation(Context context,RegisteredSymbol actual,Source source);
        Reservation reserve(R8WordBuilder b,NativeContext caller,Root root,Registered actual,R8NativeSelector.Admission original,Reg planAddress,Label unresolved);
        Start start(R8WordBuilder b,NativeContext caller,Root root,Registered actual,Reservation actualReservation,FrameAccess arguments,FrameAccess result,Label unresolved);
        Returned observe(R8WordBuilder b,NativeContext caller,Root root,Registered actual,Reservation actualReservation,Start start,Reg nativeStatus,Label unresolved);
        Release release(R8WordBuilder b,NativeContext caller,Root root,Registered actual,Reservation actualReservation,Returned observed,Label unresolved);
    }
    private R8NativeServiceAdapterCall(){}

    /** Register only actual supplied immutable plan bytes and a verified registered callable. No unapproved endpoint is invented. */
    static Registered register(Context context,RegisteredSymbol symbol,Source source,List<String> inputs,List<String> outputs,String prefix){
        context.checkpoint().check();var store=context.store();
        for(ContentRef ref:List.of(source.actualTransportContract(),source.immutablePlanBytes(),source.arguments().ref(),source.result().ref(),source.guardPlan(),symbol.registration(),symbol.symbol().signature(),symbol.definition()))present(store,ref);
        source.authority().verifyInstallation(context,symbol,source);
        frame(store,context,source.arguments(),inputs.size());frame(store,context,source.result(),outputs.size());
        require(new HashSet<>(inputs).size()==inputs.size()&&new HashSet<>(outputs).size()==outputs.size(),"Actual native adapter word identities are not unique");
        if(symbol.role()==R8NativeServiceConstruction.SymbolRole.RESULT_ASSEMBLER)verifyTypedResult(context,source.result());
        Map<String,Object> contract=store.readJson(source.actualTransportContract());
        require("AIC.NativeServiceAdapterTransport/1".equals(contract.get("schema"))&&"REGISTERED".equals(contract.get("state"))&&"DP09-PRIVATE-CALL".equals(contract.get("private_abi"))&&context.grant().target().id.equals(contract.get("target"))
                &&context.binding().ref().wire().equals(contract.get("service_binding_ref"))&&context.helper().ref().wire().equals(contract.get("source_helper_ref"))&&symbol.registration().wire().equals(contract.get("callable_registration_ref"))&&source.immutablePlanBytes().wire().equals(contract.get("immutable_plan_ref"))&&source.arguments().ref().wire().equals(contract.get("argument_layout_ref"))&&source.result().ref().wire().equals(contract.get("result_layout_ref"))&&source.guardPlan().wire().equals(contract.get("guard_plan_ref"))&&context.runtimeProfile().wire().equals(contract.get("runtime_profile_ref"))&&inputs.equals(contract.get("argument_value_ids"))&&outputs.equals(contract.get("result_value_ids"))&&Long.toUnsignedString(source.liveMask()).equals(contract.get("live_mask")),"Actual registered service adapter transport differs from typed provider/frames");
        byte[] plan=store.readVerified(source.immutablePlanBytes());require(plan.length==R8NativeHelperPlans.PLAN_BYTES&&"application/octet-stream".equals(source.immutablePlanBytes().mediaType()),"Actual immutable private adapter HelperPlan extent differs");ByteBuffer header=ByteBuffer.wrap(plan).order(ByteOrder.LITTLE_ENDIAN);
        require(header.getInt(0)==1&&header.getInt(4)==plan.length&&header.getLong(8)==context.helper().opcodeOrdinal()&&header.getLong(144)==source.arguments().totalBytes()&&header.getLong(152)==source.result().totalBytes()&&hash(plan,16,symbol.symbol().signature())&&hash(plan,48,source.arguments().ref())&&hash(plan,80,source.result().ref())&&hash(plan,112,source.guardPlan()),"Actual native adapter HelperPlan signature/layout/resource identity differs");
        Map<String,Object> abi=Json.object(store.readJson(context.helper().signature()).get("target_abi"));
        if(symbol.symbol().dependency().present()){
            require(Set.of("IMPORT","GLOBAL","WEAK").contains(symbol.symbol().binding()),"Actual installed adapter dependency has invalid native binding");
            present(store,symbol.symbol().dependency());context.sections().registerRuntimeRootDependency(symbol.symbol(),false);
        }
        // A defined product body has already been independently verified by the product symbol registry. The caller uses that same symbol ID.
        String section=context.sections().sectionId("RODATA","ORDINARY"),identity="native-service-adapter-plan-"+Archive.sha256((context.grant().target().id+"/"+context.accepted().graph().moduleId()+"/"+symbol.registration().artifactId()).getBytes(StandardCharsets.UTF_8));
        ContentRef placement=retain(context,prefix+"-preplacement",Json.obj("kind","NATIVE_PREPLACEMENT_SYMBOL_PLAN","symbol_id",identity,"definition","LOCAL_DEFINITION","section_id",section,"declaration_ref",source.actualTransportContract().wire(),"actual_payload_ref",source.immutablePlanBytes().wire(),"payload_extent",Long.toString(plan.length),"payload_alignment","8","source_kind","SERVICE_ADAPTER_HELPER_PLAN","actual_coordinate","PENDING_PLACEMENT"));
        var spec=new R8NativeSectionProducer.SymbolSpec(identity,"aic_immutable_"+Archive.sha256(identity.getBytes(StandardCharsets.UTF_8)),"LOCAL","DEFAULT","OBJECT",placement,ContentRef.notCreated("Local immutable service adapter plan"),ContentRef.notCreated("Data plan has no function signature"),true,Json.obj("immutable_native_plan","SERVICE_ADAPTER_HELPER_PLAN","preplacement_ref",placement.wire()),abi);
        context.sections().registerData(new R8NativeSectionProducer.DataSpec(section,"RODATA","ORDINARY",8,plan.length,source.immutablePlanBytes(),null,placement,List.of(new R8NativeSectionProducer.DataEntity(spec,0,plan.length,8)),List.of(),Map.of(),Map.of(),List.of()));
        var request=new R8NativeSymbolAddress.Request(context.grant().target(),context.accepted().graph().moduleId(),source.actualTransportContract().artifactId(),identity,R8NativeSymbolAddress.Route.DIRECT_LOCAL,"STATIC",BigInteger.ZERO);
        ContentRef addressProof=retain(context,prefix+"-address",Json.obj("kind","NativeSymbolAddressBinding","request",request.wire(),"declaration_ref",source.actualTransportContract().wire(),"symbol_plan_ref",placement.wire(),"linkage_authority_ref",symbol.registration().wire(),"resolution","LOCAL_DEFINITION"));
        var address=R8NativeSymbolAddress.bind(store,request,actual->{require(actual.equals(request),"Immutable native service plan address request differs");return addressProof;});
        ContentRef publication=retain(context,prefix+"-registration",Json.obj("kind","NATIVE_SERVICE_ADAPTER_REGISTRATION","state","COMPILE_PLAN","callable_registration_ref",symbol.registration().wire(),"actual_transport_ref",source.actualTransportContract().wire(),"immutable_plan_symbol_id",identity,"immutable_plan_address_ref",addressProof.wire(),"actual_plan_bytes_ref",source.immutablePlanBytes().wire(),"runtime_call","NOT_RUN"));
        return new Registered(context,symbol,source,inputs,outputs,address,plan,publication);
    }

    /** Product emits one real registered private call. Actual result and retirement are observed before exposing any destination register. */
    static void emit(R8WordBuilder b,NativeContext caller,R8NativeProtectedCalls protectedCalls,R8NativeSelector.Admission original,Registered registered,List<Reg> input,List<Reg> output,Label unresolved){
        Context context=registered.context();Source source=registered.source();require(b.target()==context.grant().target()&&original.operation()==context.operation(),"Actual native adapter source/target differs");
        List<Slot> args=slots(source.arguments(),input),results=slots(source.result(),output);Root root=protectedCalls.root(b,caller.context(),unresolved);
        Reg plan=b.fresh("registered-service-adapter-plan");R8NativeSymbolAddress.emitPrivate(b,plan,registered.address(),()->b.label("service-adapter-plan-fixup").labelId(),unresolved);
        var current=R8NativeActorLowering.currentIdentity(b,caller,unresolved);equal(b,current.admissionOrdinal(),original.ordinal(),unresolved);equal(b,current.frameSlot(),field(b,original.slot().occurrenceRecord(),"StepOccurrenceRecord","slot_id"),unresolved);
        Reservation admitted=Objects.requireNonNull(source.authority().reserve(b,caller,root,registered,original,plan,unresolved));
        constant(b,admitted.status(),0,unresolved);nonzero(b,admitted.reservation(),unresolved);nonzero(b,admitted.observation(),unresolved);equal(b,admitted.actor(),root.actor(),unresolved);equal(b,admitted.actorGeneration(),root.actorGeneration(),unresolved);equal(b,admitted.worker(),root.worker(),unresolved);equal(b,admitted.workerGeneration(),root.workerGeneration(),unresolved);equal(b,admitted.sourceSite(),original.slot().semanticSite(),unresolved);equal(b,admitted.sourceOrdinal(),original.ordinal(),unresolved);
        Frames frames=admitted.frames();verifyBacking(b,root,frames,source.arguments(),source.result(),unresolved);
        // Check disjoint protected extents before initializing any fresh admitted storage.
        List<Extent> regions=extents(frames,source.arguments(),source.result(),b);for(int i=0;i<regions.size();i++)for(int j=0;j<i;j++)disjoint(b,regions.get(i),regions.get(j),unresolved);
        // The enclosing accepted helper has already admitted its exact frame spaces and headers.
        List<Extent> callerRegions=List.of(new Extent(caller.arguments(),context.helper().args().totalBytes()),new Extent(loadWord(b,caller.arguments(),48),context.helper().args().initBitmapBytes()),new Extent(caller.stagedResult(),context.helper().result().totalBytes()),new Extent(loadWord(b,caller.stagedResult(),48),context.helper().result().initBitmapBytes()),new Extent(root.context(),112));
        for(Extent region:regions)for(Extent existing:callerRegions)disjoint(b,region,existing,unresolved);
        FrameAccess arguments=initialize(b,source.arguments(),frames.arguments(),frames.argumentsBitmap(),root.instance(),unresolved),result=initialize(b,source.result(),frames.result(),frames.resultBitmap(),root.instance(),unresolved);
        NativeContext adapter=new NativeContext(caller.context(),plan,arguments.base(),result.base());
        validateHelper(b,adapter,new HelperShape(HexFormat.of().parseHex(context.runtimeProfile().sha256()),registered.plan(),source.arguments().payloadStart(),source.result().payloadStart(),source.liveMask()),unresolved);
        R8NativeValueFrame.storeFrame(b,context.accepted().graph(),arguments,args,unresolved);
        Start start=Objects.requireNonNull(source.authority().start(b,caller,root,registered,admitted,arguments,result,unresolved));constant(b,start.status(),0,unresolved);equal(b,start.reservation(),admitted.reservation(),unresolved);nonzero(b,start.observation(),unresolved);nonzero(b,start.startIdentity(),unresolved);
        String relocation=relocation(b.target());var target=new R8NativePrivateCalls.CallTarget(new Symbol(registered.callable().symbol().id(),b.label("registered-service-adapter-call-relocation").labelId()),relocation);
        Reg status=R8NativePrivateCalls.emit(b,target,new R8NativePrivateCalls.Pointers(caller.context(),plan,arguments.base(),result.base()),()->b.label("registered-service-adapter-pair").labelId());
        Returned returned=Objects.requireNonNull(source.authority().observe(b,caller,root,registered,admitted,start,status,unresolved));equal(b,returned.reservation(),admitted.reservation(),unresolved);equal(b,returned.startIdentity(),start.startIdentity(),unresolved);equal(b,returned.nativeStatus(),status,unresolved);nonzero(b,returned.observation(),unresolved);constant(b,returned.status(),0,unresolved);constant(b,status,0,unresolved);constant(b,returned.frameObserved(),1,unresolved);
        FrameAccess observed=R8NativeValueFrame.bindFrame(b,source.result(),result.base(),root.instance(),result.frameSpace(),result.bitmapSpace(),unresolved);equal(b,observed.bitmap(),result.bitmap(),unresolved);R8NativeValueFrame.disjoint(b,arguments,observed,unresolved);
        List<Slot> staged=R8NativeValueFrame.loadFrame(b,context.accepted().graph(),observed,unresolved);
        Release release=Objects.requireNonNull(source.authority().release(b,caller,root,registered,admitted,returned,unresolved));constant(b,release.status(),0,unresolved);nonzero(b,release.observation(),unresolved);
        for(int i=0;i<results.size();i++)R8NativeValueLowering.copy(b,results.get(i).registers(),staged.get(i).registers());
    }
    /** A stopped-controller transaction on precharged registered transport-only frames.
     * The controller owns ticket admission or effect execution; the native caller
     * consumes only its observed response. A missing/unresolved callback cannot
     * authorize an external effect or synthesize a typed result. */
    static List<Reg> emitController(R8WordBuilder b,NativeContext caller,Root root,R8NativeSelector.Admission original,Registered registered,Frames frames,List<Reg> input,Label unresolved){
        Context context=registered.context();Source source=registered.source();require(b.target()==context.grant().target()&&original.operation()==context.operation(),"Actual guarded controller adapter occurrence differs");
        var current=R8NativeActorLowering.currentIdentity(b,caller,unresolved);equal(b,current.admissionOrdinal(),original.ordinal(),unresolved);equal(b,current.frameSlot(),field(b,original.slot().occurrenceRecord(),"StepOccurrenceRecord","slot_id"),unresolved);
        Reg plan=b.fresh("controller-service-adapter-plan");R8NativeSymbolAddress.emitPrivate(b,plan,registered.address(),()->b.label("controller-service-plan-relocation").labelId(),unresolved);
        verifyBacking(b,root,frames,source.arguments(),source.result(),unresolved);List<Extent> extents=extents(frames,source.arguments(),source.result(),b);for(int i=0;i<extents.size();i++)for(int j=0;j<i;j++)disjoint(b,extents.get(i),extents.get(j),unresolved);
        for(Extent region:extents)for(Extent existing:List.of(new Extent(caller.arguments(),context.helper().args().totalBytes()),new Extent(loadWord(b,caller.arguments(),48),context.helper().args().initBitmapBytes()),new Extent(caller.stagedResult(),context.helper().result().totalBytes()),new Extent(loadWord(b,caller.stagedResult(),48),context.helper().result().initBitmapBytes()),new Extent(root.context(),112)))disjoint(b,region,existing,unresolved);
        FrameAccess arguments=initialize(b,source.arguments(),frames.arguments(),frames.argumentsBitmap(),root.instance(),unresolved),result=initialize(b,source.result(),frames.result(),frames.resultBitmap(),root.instance(),unresolved);
        var adapter=new NativeContext(caller.context(),plan,arguments.base(),result.base());validateHelper(b,adapter,new HelperShape(HexFormat.of().parseHex(context.runtimeProfile().sha256()),registered.plan(),source.arguments().payloadStart(),source.result().payloadStart(),source.liveMask()),unresolved);
        R8NativeValueFrame.storeFrame(b,context.accepted().graph(),arguments,slots(source.arguments(),input),unresolved);
        var target=new R8NativePrivateCalls.CallTarget(new Symbol(registered.callable().symbol().id(),b.label("controller-service-adapter-call-relocation").labelId()),relocation(b.target()));Reg status=R8NativePrivateCalls.emit(b,target,new R8NativePrivateCalls.Pointers(caller.context(),plan,arguments.base(),result.base()),()->b.label("controller-service-adapter-pair").labelId());constant(b,status,0,unresolved);
        FrameAccess observed=R8NativeValueFrame.bindFrame(b,source.result(),result.base(),root.instance(),result.frameSpace(),result.bitmapSpace(),unresolved);equal(b,observed.bitmap(),result.bitmap(),unresolved);R8NativeValueFrame.disjoint(b,arguments,observed,unresolved);
        return R8NativeValueFrame.loadFrame(b,context.accepted().graph(),observed,unresolved).stream().flatMap(slot->slot.registers().stream()).toList();
    }
    private static void verifyBacking(R8WordBuilder b,Root root,Frames f,FrameShape args,FrameShape result,Label refused){
        R8NativeFrameAdmission.verifyRegisteredBacking(b,root,f.arguments(),args.totalBytes(),args.alignment(),true,refused);R8NativeFrameAdmission.verifyRegisteredBacking(b,root,f.result(),result.totalBytes(),result.alignment(),true,refused);
        verifyBitmap(b,root,f.argumentsBitmap(),args.initBitmapBytes(),refused);verifyBitmap(b,root,f.resultBitmap(),result.initBitmapBytes(),refused);
    }
    private static void verifyBitmap(R8WordBuilder b,Root root,Region bitmap,long size,Label refused){require((bitmap==null)==(size==0),"Actual registered adapter bitmap presence differs");if(size>0)R8NativeFrameAdmission.verifyRegisteredBacking(b,root,bitmap,size,1,true,refused);}
    private static FrameAccess initialize(R8WordBuilder b,FrameShape shape,Region frame,Region bitmap,Reg instance,Label refused){return R8NativeValueFrame.initializeFrame(b,shape,frame.address(),bitmap==null?b.literal(0):bitmap.address(),instance,frame.space(),bitmap==null?frame.space():bitmap.space(),refused);}
    private record Extent(Reg base,long bytes){}
    private static List<Extent> extents(Frames frames,FrameShape args,FrameShape result,R8WordBuilder b){return List.of(new Extent(frames.arguments().address(),args.totalBytes()),new Extent(frames.argumentsBitmap()==null?b.literal(0):frames.argumentsBitmap().address(),args.initBitmapBytes()),new Extent(frames.result().address(),result.totalBytes()),new Extent(frames.resultBitmap()==null?b.literal(0):frames.resultBitmap().address(),result.initBitmapBytes()));}
    private static void disjoint(R8WordBuilder b,Extent a,Extent other,Label refused){if(a.bytes()==0||other.bytes()==0)return;Reg end=checkedAdd(b,a.base(),b.literal(a.bytes()),refused),prior=checkedAdd(b,other.base(),b.literal(other.bytes()),refused);constant(b,and(b,ult(b,a.base(),prior),ult(b,other.base(),end)),0,refused);}
    private static List<Slot> slots(FrameShape frame,List<Reg> registers){List<Slot> slots=new ArrayList<>();int at=0;for(var shape:frame.slots()){int end=Math.addExact(at,shape.pieces().size());require(end<=registers.size(),"Actual adapter protected frame register population differs");slots.add(new Slot(shape.logical(),shape.type(),shape.pieces().stream().map(p->p.piece()).toList(),registers.subList(at,end)));at=end;}require(at==registers.size(),"Actual adapter protected frame has surplus native input/result registers");return List.copyOf(slots);}
    private static void frame(R8EvidenceStore store,Context c,FrameShape frame,int words){Map<String,Object> document=store.readJson(frame.ref());require(frame.packet()==null&&"AIC.ValueFrameLayout/1".equals(document.get("schema"))&&frame.role().equals(document.get("role"))&&Long.toString(frame.totalBytes()).equals(document.get("total_bytes"))&&Long.toString(frame.payloadStart()).equals(document.get("payload_start"))&&Long.toString(frame.alignment()).equals(document.get("alignment_bytes"))&&Long.toString(frame.initBitmapBytes()).equals(document.get("init_bitmap_bytes"))&&frame.slots().stream().map(s->s.wire()).toList().equals(document.get("slots"))&&frame.pieces().size()==words,"Actual registered service adapter frame geometry/content differs");
        require(frame.totalBytes()>=frame.payloadStart()&&frame.payloadStart()>=64&&frame.alignment()>0&&(frame.alignment()&(frame.alignment()-1))==0,"Actual registered adapter alignment/extent differs");for(var slot:frame.slots()){require(c.accepted().graph().type(slot.type().id())==slot.type()&&slot.typeIndex()==c.registry().type(slot.type().id())&&slot.layout().equals(c.layouts().reference(slot.type().id())),"Actual adapter type/index/layout absent from retained accepted graph");present(store,slot.layout());for(var piece:slot.pieces())present(store,piece.piece().ownership());}}
    private static void verifyTypedResult(Context c,FrameShape frame){
        require(frame.slots().size()==2,"Actual result assembler must return status and typed EffectOutcome slots");var status=frame.slots().get(0);var actual=frame.slots().get(1);var expected=c.helper().result().slots().get(0);
        require(status.type().kind()==R8TypedCore.TypeKind.INT&&!status.type().signed()&&Set.of(8,16,32,64).contains(status.type().width())&&status.pieces().size()==1&&actual.type().equals(expected.type())&&actual.pieces().size()==expected.pieces().size(),"Actual native result assembler status/outcome type differs");
        for(int i=0;i<actual.pieces().size();i++){var x=actual.pieces().get(i).piece();var y=expected.pieces().get(i).piece();require(x.type().equals(y.type())&&x.byteOffset()==y.byteOffset()&&x.bitWidth()==y.bitWidth()&&x.representation().equals(y.representation())&&x.path().equals(y.path()),"Actual result assembler typed outcome piece order differs");}
    }
    private static boolean hash(byte[] plan,int offset,ContentRef ref){return Arrays.equals(Arrays.copyOfRange(plan,offset,offset+32),HexFormat.of().parseHex(ref.sha256()));}
    private static String relocation(Target t){return switch(t){case T_LX->"R_X86_64_PLT32";case T_LA->"R_AARCH64_CALL26";case T_LR->"R_RISCV_CALL";case T_WX->"IMAGE_REL_AMD64_REL32";case T_WA->"IMAGE_REL_ARM64_BRANCH26";case T_MX->"X86_64_RELOC_BRANCH";case T_MA->"ARM64_RELOC_BRANCH26";};}
    private static ContentRef retain(Context c,String id,Object document){c.checkpoint().check();return c.store().putBytes(id,"application/json",Json.canonicalBytes(document,c.grant().profile().cap("per_file_bytes"),Math.toIntExact(c.grant().profile().cap("parse_depth")),c.checkpoint()::check));}
    private static void present(R8EvidenceStore store,ContentRef ref){require(ref!=null&&ref.present(),"Actual native service adapter evidence unavailable");store.verifyPresent(ref);}
    private static AicException unavailable(String text){return new AicException("E_ENFORCEMENT_UNAVAILABLE",text);}
    private static void require(boolean condition,String text){if(!condition)throw unavailable(text);}
}
