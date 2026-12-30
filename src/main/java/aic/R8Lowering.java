package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.*;
import aic.R8NativeSelector.FunctionBody;
import aic.R8TypedCore.Function;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;

/** The D12 normal lowering stage: accepted typed IR to immutable, placed machine instructions. */
final class R8Lowering {
    record Sections(List<ContentRef> sections,List<ContentRef> globals,List<ContentRef> imports,List<ContentRef> exceptions,
                    Map<String,Long> initialBytes,Map<String,R8BranchPlacement.DataField> fields,
                    Map<String,R8BranchPlacement.DataLabel> dataLabels,List<Fixup> dataFixups,
                    List<R8DirectEncoder.SectionInput> inputPlans){
        Sections{sections=List.copyOf(sections);globals=List.copyOf(globals);imports=List.copyOf(imports);exceptions=List.copyOf(exceptions);initialBytes=Map.copyOf(initialBytes);fields=Map.copyOf(fields);dataLabels=Map.copyOf(dataLabels);dataFixups=List.copyOf(dataFixups);inputPlans=List.copyOf(inputPlans);if(!inputPlans.stream().map(R8DirectEncoder.SectionInput::planRef).toList().equals(sections))throw defect("Actual initial section plan references differ");}
    }
    record FrameRequirements(R8AbiFramePlan.EntryAlignment entry,long stackBound,long pageBytes,long outgoingBytes,long outgoingAlignment,
                             ContentRef entryProof,ContentRef cleanup,ContentRef continuation,R8NativeFrameLowering.ProbeBinding probe,boolean framePointer){
        FrameRequirements{Objects.requireNonNull(entry);Objects.requireNonNull(entryProof);Objects.requireNonNull(cleanup);Objects.requireNonNull(continuation);if(stackBound<0||outgoingBytes<0||outgoingAlignment<=0||pageBytes<=0)throw defect("Invalid actual guarded frame requirements");}
    }
    interface NativeAuthority {
        R8LegalIR.HelperAuthority plans();
        void prepareStatic(R8AggregateDomain.StaticData data,R8ConstantData.ConstantPool constants);
        R8NativeSelector.Boundary functions(R8LegalIR.Result legal,R8LoweringPasses.Prepared prepared);
        List<FunctionBody> helpers(R8LegalIR.Result legal,R8LoweringPasses.Prepared prepared);
        Sections sections(R8LegalIR.Result legal,R8AggregateDomain.StaticData data,List<FunctionBody> functions);
        FrameRequirements frame(FunctionBody body);
    }
    record Result(R8LegalIR.Result legal,R8LoweringPasses.Result machine,R8AggregateDomain.StaticData data,Sections sections,Map<String,R8AbiFramePlan.Plan> frames,Map<String,ContentRef> frameDemands,ContentRef provenance,ContentRef buildIdentity,ContentRef buildRecord){
        Result{frames=Map.copyOf(frames);frameDemands=Map.copyOf(frameDemands);}
    }
    /** Actual retained legalization and prepared passes, prior to resolved-program native call registration and machine selection. */
    static final class PreparedModule {
        private final R8Lowering owner;private final R8AggregateDomain.StaticData data;private final R8LoweringPasses.Prepared passes;private boolean finished;
        private PreparedModule(R8Lowering owner,R8AggregateDomain.StaticData data,R8LoweringPasses.Prepared passes){this.owner=owner;this.data=data;this.passes=passes;}
        R8LegalIR.Result legal(){return owner.legal;}R8LoweringPasses.Prepared passes(){return passes;}
        synchronized Result select(R8NativeSelector.Boundary boundary){if(finished)throw defect("Actual prepared native module selection already started");finished=true;return owner.select(data,passes,Objects.requireNonNull(boundary));}
    }
    private final R8EvidenceStore store;
    private final R8StageJournal journal;
    private final R8StageJournal.Operation operation;
    private final R8SemanticValidation.Accepted accepted;
    private final R8AggregateDomain domain;
    private final R8Budget budget;
    private final ContentRef resource,resourceProfile,staticLifecycle,buildIdentity;
    private final Map<String,Object> profile,optimization;
    private final List<ContentRef> profiles;
    private final R8ConstantData.RelocationResolver relocations;
    private final NativeAuthority authority;
    private final R8SymbolJson.Checkpoint checkpoint;
    private final String prefix;
    private final Map<String,FunctionBody> bodies=new LinkedHashMap<>();
    private final Map<String,R8AbiFramePlan.Plan> frames=new LinkedHashMap<>();
    private final Map<String,ContentRef> frameDemands=new LinkedHashMap<>();
    private final Map<String,FrameRequirements> requirements=new LinkedHashMap<>();
    private final AtomicLong next=new AtomicLong();
    private R8LegalIR.Result legal;
    private static AicException defect(String message){return new AicException("E_LOWERING",message);}
    private R8Lowering(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,R8SemanticValidation.Accepted accepted,R8AggregateDomain domain,R8Budget budget,
                       ContentRef resource,ContentRef resourceProfile,Map<String,Object> profile,Map<String,Object> optimization,ContentRef staticLifecycle,List<ContentRef> profiles,
                       R8ConstantData.RelocationResolver relocations,NativeAuthority authority,ContentRef buildIdentity,String prefix,R8SymbolJson.Checkpoint checkpoint){
        this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);this.operation=Objects.requireNonNull(operation);this.accepted=Objects.requireNonNull(accepted);this.domain=Objects.requireNonNull(domain);this.budget=Objects.requireNonNull(budget);this.resource=Objects.requireNonNull(resource);this.resourceProfile=Objects.requireNonNull(resourceProfile);this.profile=Map.copyOf(profile);this.optimization=Map.copyOf(optimization);this.staticLifecycle=Objects.requireNonNull(staticLifecycle);this.profiles=List.copyOf(profiles);this.relocations=Objects.requireNonNull(relocations);this.authority=Objects.requireNonNull(authority);this.buildIdentity=Objects.requireNonNull(buildIdentity);this.prefix=prefix;this.checkpoint=checkpoint;
        if(operation.stage()!=R8Product.Stage.LOWER||journal.view(operation).status()!=R8StageJournal.Status.RUNNING)throw defect("Actual running LOWER stage required");
        store.verifyPresent(resource);store.verifyPresent(resourceProfile);store.verifyPresent(staticLifecycle);store.verifyPresent(buildIdentity);for(ContentRef ref:profiles)store.verifyPresent(ref);
    }
    static Result build(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,R8SemanticValidation.Accepted accepted,R8AggregateDomain domain,R8Budget budget,
                        ContentRef resource,ContentRef resourceProfile,Map<String,Object> profile,Map<String,Object> optimization,ContentRef staticLifecycle,List<ContentRef> profiles,
                        R8ConstantData.RelocationResolver relocations,NativeAuthority authority,ContentRef buildIdentity,String prefix,R8SymbolJson.Checkpoint checkpoint){
        PreparedModule actual=prepare(store,journal,operation,accepted,domain,budget,resource,resourceProfile,profile,optimization,staticLifecycle,profiles,relocations,authority,buildIdentity,prefix,checkpoint);return actual.select(authority.functions(actual.legal(),actual.passes()));
    }
    static PreparedModule prepare(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,R8SemanticValidation.Accepted accepted,R8AggregateDomain domain,R8Budget budget,
                                  ContentRef resource,ContentRef resourceProfile,Map<String,Object> profile,Map<String,Object> optimization,ContentRef staticLifecycle,List<ContentRef> profiles,
                                  R8ConstantData.RelocationResolver relocations,NativeAuthority authority,ContentRef buildIdentity,String prefix,R8SymbolJson.Checkpoint checkpoint){
        return new R8Lowering(store,journal,operation,accepted,domain,budget,resource,resourceProfile,profile,optimization,staticLifecycle,profiles,relocations,authority,buildIdentity,prefix,checkpoint).prepare();
    }
    private String id(String part){return prefix+"-"+part+"-"+next.getAndIncrement();}
    private ContentRef evidence(String part,Object value){checkpoint.check();return store.putBytes(id(part),"application/json",Json.canonicalBytes(value,budget.profile().cap("per_file_bytes"),Math.toIntExact(budget.profile().cap("parse_depth")),checkpoint::check));}
    private void addBody(FunctionBody body){
        checkpoint.check();MachineFunction function=body.function();store.verifyPresent(function.signatureRef());store.verifyPresent(function.frameRef());if(bodies.putIfAbsent(function.id(),body)!=null)throw defect("Duplicate native machine function identity");
    }
    private List<Map<String,Object>> wire(List<ContentRef> values){return values.stream().map(ContentRef::wire).toList();}
    private R8RegisterAllocation.FrameBinding planFrame(MachineFunction function,List<R8AbiFramePlan.SlotDemand> spills,List<String> used,R8SymbolJson.Checkpoint check){
        check.check();FunctionBody body=bodies.get(function.id());if(body==null||frames.containsKey(function.id()))throw defect("Actual unique native frame body missing");
        FrameRequirements requested=authority.frame(body);Objects.requireNonNull(requested);for(ContentRef proof:List.of(requested.entryProof(),requested.cleanup(),requested.continuation()))store.verifyPresent(proof);
        if(!requested.entry().admittedBoundaryRef().equals(requested.entryProof().artifactId()))throw defect("Exact entry alignment proof differs");
        long outgoing=Math.max(requested.outgoingBytes(),R8NativePrivateCalls.homeBytes(accepted.graph().target()));R8NativeCursorEntry.Layout cursor=body.cursorPlan()==null?null:R8NativeCursorEntry.layout(body.cursorPlan(),outgoing);long scratchOffset=cursor==null?Math.addExact(outgoing,15)&-16L:cursor.scratchOffset();
        if(scratchOffset!=body.scratchOffset())throw defect("Native scratch location differs from exact outgoing-area bound");
        String scratchSlot=id("scratch-slot");List<R8AbiFramePlan.SlotDemand> demands=new ArrayList<>();if(cursor!=null)demands.addAll(cursor.demands());demands.add(new R8AbiFramePlan.SlotDemand(scratchSlot,R8AbiFramePlan.SlotKind.LOCAL,body.scratchBytes(),16,null,function.frameRef().artifactId()));demands.addAll(spills);
        String source=function.blocks().stream().flatMap(b->b.instructions().stream()).flatMap(i->i.sourceIds().stream()).findFirst().orElseThrow(()->defect("Native frame lacks actual source binding"));
        var request=new R8AbiFramePlan.Request(accepted.graph().target(),Json.text(legal.target().get("sha256")),function.id(),function.signatureRef().sha256(),source,id("frame-begin"),id("frame-end"),List.of(body.returnLabel()),requested.entry(),demands,used,true,false,requested.framePointer(),outgoing,requested.outgoingAlignment(),requested.stackBound(),requested.pageBytes(),requested.probe()==null?null:requested.probe().helperRef(),requested.cleanup().artifactId(),requested.continuation().artifactId());
        var plan=R8AbiFramePlan.plan(request,check);if(plan.slot(scratchSlot).offset()!=body.scratchOffset()||plan.slot(scratchSlot).size()!=body.scratchBytes())throw defect("Planned native scratch geometry differs from selected actual MIR");if(cursor!=null)cursor.requireFrame(plan);
        ContentRef ref=evidence("frame-plan",Json.obj("frame_plan_id",plan.id(),"function_id",function.id(),"target",accepted.graph().target().id,"abi_hash",plan.abiHash(),"native_bytes",Long.toString(plan.nativeBytes()),"outgoing_bytes",Long.toString(plan.outgoingBytes()),"stack_alignment",Long.toString(plan.alignment()),"entry_cfa",plan.entryCfa().wire(),"entry_proof",requested.entryProof().wire(),"signature_ref",function.signatureRef().wire(),"scratch_slot",scratchSlot,"frame_requirements_ref",function.frameRef().wire(),"cursor_plan_id",cursor==null?null:cursor.cursor().id(),"slots",plan.slots().stream().map(R8AbiFramePlan.Slot::wire).toList(),"prologue",plan.prologue().stream().map(R8AbiFramePlan.Event::template).toList(),"epilogues",plan.epilogues().stream().map(e->Json.obj("entry_label",e.entryLabel(),"events",e.events().stream().map(R8AbiFramePlan.Event::template).toList())).toList(),"probe_kind",plan.probe().kind().name(),"cleanup",requested.cleanup().wire(),"continuation",requested.continuation().wire()));
        ContentRef demand=evidence("native-frame-resource-plan",Json.obj("kind","NATIVE_FRAME_RESOURCE_PLAN","state","ADMITTED_PLAN","function_id",function.id(),"frame_plan_id",plan.id(),"planned_stack_bytes",Long.toString(plan.nativeBytes()),"admitted_stack_bound_bytes",Long.toString(requested.stackBound()),"frame_plan_ref",ref.wire(),"entry_proof_ref",requested.entryProof().wire(),"resource_profile_ref",resourceProfile.wire(),"resource_ledger_ref",resource.wire(),"native_runtime_reservation","NOT_RUN"));
        frames.put(function.id(),plan);frameDemands.put(function.id(),demand);requirements.put(function.id(),requested);return new R8RegisterAllocation.FrameBinding(plan,ref);
    }
    private PreparedModule prepare(){
        R8AggregateDomain.StaticData data=domain.retainStatic(accepted,journal,operation,budget,staticLifecycle,resource,profiles,relocations,checkpoint);
        authority.prepareStatic(data,domain.constants(accepted));
        legal=R8LegalIR.build(store,accepted,domain.layouts(accepted),budget.profile(),resource,authority.plans(),id("legal"),checkpoint);
        R8LoweringPasses.Prepared prepared=R8LoweringPasses.prepare(store,legal,accepted,domain.constants(accepted),budget.profile(),resourceProfile,profile,optimization,id("passes"),checkpoint);
        return new PreparedModule(this,data,prepared);
    }
    private Result select(R8AggregateDomain.StaticData data,R8LoweringPasses.Prepared prepared,R8NativeSelector.Boundary boundary){
        for(Function function:accepted.graph().functions().values()){
            checkpoint.check();addBody(R8NativeSelector.select(legal,prepared,accepted,domain.constants(accepted),boundary,function,checkpoint));
        }
        for(FunctionBody helper:authority.helpers(legal,prepared))addBody(helper);
        Sections sections=authority.sections(legal,data,List.copyOf(bodies.values()));
        for(List<ContentRef> population:List.of(sections.sections(),sections.globals(),sections.imports(),sections.exceptions()))for(ContentRef ref:population)store.verifyPresent(ref);
        List<Fixup> fixups=new ArrayList<>(sections.dataFixups());List<MachineFunction> functions=new ArrayList<>();List<Map<String,Object>> registerMaps=new ArrayList<>();
        for(FunctionBody body:bodies.values()){
            functions.add(body.function());fixups.addAll(body.fixups());registerMaps.add(Json.obj("function_id",body.function().id(),"piece_registers",body.valueRegisters(),"entry_label",body.entryLabel(),"return_label",body.returnLabel(),"scratch_bytes",Long.toString(body.scratchBytes()),"scratch_offset",Long.toString(body.scratchOffset())));
        }
        ContentRef registers=evidence("virtual-piece-map",Json.obj("legal_ir_ref",legal.ref().wire(),"source_map_ref",legal.sourceMap().wire(),"functions",registerMaps));
        var selected=new R8MachineIR.Module(legal.target(),accepted.typedRef(),legal.semantic(),"VIRTUAL",sections.sections(),functions,sections.globals(),sections.imports(),sections.exceptions(),registers,List.of(),prepared.passRecords(),fixups);
        var machine=R8LoweringPasses.complete(prepared,selected,this::planFrame,plan->{FrameRequirements actual=requirements.get(plan.request().functionId());if(actual==null||frames.get(plan.request().functionId())!=plan)throw defect("Probe binding does not match exact frame occurrence");return plan.probe().kind()==R8AbiFramePlan.ProbeKind.NATIVE_HELPER?actual.probe():null;},sections.initialBytes(),sections.fields(),sections.dataLabels(),()->id("machine"),checkpoint);
        ContentRef maps=evidence("node-meter-map",Json.obj("original_source_map_ref",legal.sourceMap().wire(),"selected_piece_map_ref",registers.wire(),"machine_source_map_ref",machine.sourceMap().wire(),"charge_map_ref",machine.chargeMap().wire()));
        ContentRef relocation=evidence("relocations",Json.obj("mir_ref",machine.mirRef().wire(),"actual_symbolic_fixups",machine.mir().symbolicFixups().stream().map(Fixup::wire).toList(),"actual_relocation_intents",machine.mir().relocationIntents(),"branch_layout_plan",machine.branchPlan().wire()));
        ContentRef provenance=evidence("lower-provenance",Json.obj("build_identity_ref",buildIdentity.wire(),"typed_ir_ref",accepted.typedRef().wire(),"legal_ir_ref",legal.ref().wire(),"static_data_ref",data.evidence().wire(),"mir_ref",machine.mirRef().wire(),"actual_pass_records",wire(machine.passRecords()),"allocation_plans",wire(machine.allocationPlans()),"frame_evidence",machine.frameEvidence().wire(),"frame_resource_demand_refs",wire(List.copyOf(frameDemands.values())),"branch_plan",machine.branchPlan().wire(),"maps_ref",maps.wire(),"relocation_ref",relocation.wire(),"resource_profile_ref",resourceProfile.wire(),"resource_ledger_ref",resource.wire()));
        journal.bind(operation,R8StageJournal.Role.MIR,"LEGALIZED_IR",machine.mirRef(),List.of(accepted.typedRef(),legal.ref(),data.evidence()),profiles);
        journal.bind(operation,R8StageJournal.Role.SOURCE_MAP,"METER_AND_NODE_MAP",maps,List.of(accepted.typedRef(),machine.mirRef()),profiles);
        journal.bind(operation,R8StageJournal.Role.RELOCATION,"SYMBOLIC_RELOCS",relocation,List.of(machine.mirRef(),data.evidence()),profiles);
        ContentRef buildRecord=R8BuildProvenance.retainStage(store,id("build-record"),buildIdentity,operation,List.of(machine.mirRef(),maps,relocation,data.evidence()),provenance);
        journal.bind(operation,R8StageJournal.Role.BUILD_RECORD,"ACTUAL_PROVENANCE",buildRecord,List.of(machine.mirRef(),maps,relocation,resource,provenance,buildIdentity),profiles);
        return new Result(legal,machine,data,sections,frames,frameDemands,provenance,buildIdentity,buildRecord);
    }
}
