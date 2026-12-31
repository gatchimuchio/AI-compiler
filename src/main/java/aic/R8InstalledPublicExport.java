package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeCompilerMaterial.*;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativePublicWrapper.*;
import aic.R8NativeValueLowering.Slot;
import aic.R8SymbolCodec.RecordValue;
import aic.R8TypedCore.*;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Installed native export conversion and guarded fixed-value boundary. */
final class R8InstalledPublicExport implements R8NativePublicWrapper.Provider {
    private final R8InstalledPrivateFrames frames;
    private R8InstalledPublicExport(R8InstalledPrivateFrames frames){this.frames=frames;}
    private static AicException unavailable(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    private static void require(boolean actual,String detail){if(!actual)throw unavailable(detail);}
    private static void same(Object wanted,Object actual,String detail){require(Objects.equals(wanted,actual),detail);}
    private static ContentRef retain(R8EvidenceStore store,Installation installation,Supplier<String> ids,Object document){
        var budget=installation.grant().profile();
        return store.putBytes(ids.get(),"application/json",Json.canonicalBytes(document,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),store::checkpointGuarded));
    }
    private static boolean plain(Graph graph,Type type){
        if(type==null||type.isVoid())return true;
        if(!type.copyable()||type.linear())return false;
        return switch(type.kind()){
            case BOOL,INT,FLOAT->true;
            case ARRAY,VECTOR->plain(graph,graph.type(type.elementTypeId()));
            case RECORD,TUPLE,VARIANT->type.components().stream().allMatch(c->c.typeId()==null||plain(graph,graph.type(c.typeId())));
            default->false;
        };
    }
    private static final class Sources {
        final R8EvidenceStore store;final List<ContentRef> refs;final Map<String,Object> target;
        Sources(R8EvidenceStore store,Installation installation){
            this.store=store;this.target=R8ModuleResolver.profileRef(installation.grant().target().id,R8Product.current().target(installation.grant().target()).version(),installation.target());
            store.requireGuardProviderProfile(installation.stack().providerProfile());
            var profile=store.readJson(installation.stack().providerProfile());
            List<ContentRef> admitted=new ArrayList<>();
            for(Object raw:Json.array(profile.get("source_evidence_refs"))){
                var pinned=R8GuardChannel.Ref.read(raw);
                if(!pinned.artifactId().startsWith("native-target-export-")||!pinned.mediaType().equals("application/json"))continue;
                var existing=store.references().stream().filter(r->r.artifactId().equals(pinned.artifactId())).toList();
                require(existing.size()<=1,"Ambiguous approved export source");
                ContentRef actual=existing.isEmpty()?store.registerGuarded(pinned,true,null):existing.get(0);
                same(pinned,store.guardRef(actual),"Actual export source differs from independently guarded pin");store.verifyPresent(actual);
                admitted.add(actual);
            }
            refs=List.copyOf(admitted);
        }
        ContentRef byProfile(RecordValue profile){
            ProfileRef expected=ProfileRef.read(R8ForeignBinding.wire(profile));
            var selected=refs.stream().filter(ref->ref.sha256().equals(expected.sha256())).toList();
            require(selected.size()==1,"Exact independently admitted native export conversion profile unavailable: "+expected.id());
            var doc=store.readJson(selected.get(0));same(expected.id(),doc.get("id"),"Native export conversion profile ID differs");same(expected.version(),doc.get("version"),"Native export conversion profile version differs");return selected.get(0);
        }
        ContentRef resolve(Object raw){
            ContentRef requested=ContentRef.read(raw);require(requested.present(),"Actual admitted native export evidence descriptor unavailable");
            var matches=refs.stream().filter(r->r.sha256().equals(requested.sha256())&&r.sizeBytes()==requested.sizeBytes()&&r.mediaType().equals(requested.mediaType())).toList();
            require(matches.size()==1,"Exact independently admitted native export related source unavailable");return matches.get(0);
        }
        R8AbiLayout.Plan layout(Installation installation,R8NativeHelperPlans.FunctionEntry entry,Type type,RecordValue profile,Supplier<String> ids){
            ContentRef conversion=byProfile(profile);Map<String,Object> map=store.readJson(conversion);
            same("NativeTypeConversion",map.get("kind"),"Actual approved native export conversion kind differs");
            same(type.id(),map.get("logical_type_id"),"Actual export conversion TypeId differs");
            same(R8ForeignBinding.wire(type.syntax()),map.get("logical_type"),"Actual export conversion logical declaration differs");
            var declarationRefs=refs.stream().filter(ref->{
                Map<String,Object> doc=store.readJson(ref);
                return "NativeAbiLayoutDeclaration".equals(doc.get("kind"))&&target.equals(doc.get("target_profile"))&&Objects.equals(map.get("native_type_identity"),Json.object(doc.get("native_type")).get("identity"));
            }).toList();
            require(declarationRefs.size()==1,"Exact native export physical declaration unavailable or ambiguous");
            ContentRef declaration=declarationRefs.get(0);Map<String,Object> declared=store.readJson(declaration);
            ContentRef compiler=resolve(declared.get("compiler_identity_ref"));
            R8AbiLayout.Binding binding=new R8AbiLayout.Binding(type.id(),declaration(Json.object(declared.get("native_type"))),
                    mapping(Json.object(map.get("mapping"))),declaration,compiler,conversion);
            return R8AbiLayout.admit(entry.graph(),type,entry.layouts().get(type.id()),binding,store,(g,t,l,nativeType,actual)->{
                same(entry.graph(),g,"Native export conversion actual graph differs");same(type,t,"Native export conversion actual type differs");same(binding,actual,"Native export conversion binding changed");
                same(declared.get("native_type"),nativeType.wire(),"Independent native declaration fields, width, padding or alignment differ");
                // Approved conversion and source assertions were selected from the guard-pinned population above; its layout and all conversion steps are independently verified by D09.
                store.verifyPresent(compiler);
            },installation.grant().profile(),ids.get()+"-export-layout",store::checkpointGuarded);
        }
        private R8AbiLayout.Mapping mapping(Map<String,Object> raw){
            require(raw.keySet().equals(java.util.Set.of("logical_type_id","native_path","conversion","children","boundary_contract")),"Exact native conversion mapping fields differ");
            List<R8AbiLayout.FieldMap> children=new ArrayList<>();
            for(Object value:Json.array(raw.get("children"))){Map<String,Object> child=Json.object(value);require(child.keySet().equals(java.util.Set.of("logical_id","mapped")),"Exact native conversion child fields differ");children.add(new R8AbiLayout.FieldMap(Json.text(child.get("logical_id")),mapping(Json.object(child.get("mapped")))));}
            return new R8AbiLayout.Mapping(Json.text(raw.get("logical_type_id")),Json.array(raw.get("native_path")).stream().map(Json::text).toList(),R8AbiLayout.Conversion.valueOf(Json.text(raw.get("conversion"))),children,raw.get("boundary_contract")==null?null:resolve(raw.get("boundary_contract")));
        }
    }
    private static BigInteger number(Object value){return new BigInteger(value.toString());}
    private static R8AbiLayout.Declaration declaration(Map<String,Object> raw){
        List<R8AbiLayout.MemberDeclaration> members=new ArrayList<>();
        for(Object value:Json.array(raw.get("members"))){
            var member=Json.object(value);Object low=member.get("bit_low"),width=member.get("bit_width");
            members.add(new R8AbiLayout.MemberDeclaration(Json.text(member.get("id")),declaration(Json.object(member.get("type"))),
                    number(member.get("offset")),low==null?null:number(low).intValueExact(),width==null?null:number(width).intValueExact()));
        }
        return new R8AbiLayout.Declaration(Json.text(raw.get("identity")),R8AbiLayout.Kind.valueOf(Json.text(raw.get("kind"))),number(raw.get("size")),number(raw.get("alignment")),number(raw.get("bits")).intValueExact(),Boolean.TRUE.equals(raw.get("signed")),
                raw.get("element")==null?null:declaration(Json.object(raw.get("element"))),raw.get("count")==null?null:number(raw.get("count")),members,raw.get("pack")==null?null:number(raw.get("pack")),raw.get("align_override")==null?null:number(raw.get("align_override")),Boolean.TRUE.equals(raw.get("zero_size_extension")));
    }
    private static RecordValue conversion(RecordValue attributes){
        var value=R8TypedCore.option(attributes.field("extern_conversion_ref"));require(value!=null,"Explicit independently approved export ABI conversion required");return R8TypedCore.record(value);
    }
    static ExportAdapter adapter(R8EvidenceStore store,Installation installation,Expected expected,R8InstalledPrivateFrames frames,ContentRef resources,Supplier<String> ids){
        require(expected.key().kind()==R8NativeCompilerPreflight.IncomingKind.NATIVE_EXPORT_WRAPPER&&expected.export()!=null,"Actual native export declaration unavailable");
        store.requireGuardedAdmission(installation.guard(),installation.authorization(),resources);
        var entry=expected.entry();var function=entry.function();var signature=function.signature();var graph=entry.graph();
        var attributes=R8TypedCore.record(function.syntax().field("attributes"));
        same(installation.grant().target(),graph.target(),"Native export selected target differs");
        same("DP09-ABI-"+graph.target().id,signature.abi(),"Native export signature must declare exact physical ABI");
        same(signature.abi(),signature.callingConvention(),"Native export calling convention differs");
        same("FIXED",R8TypedCore.text(R8TypedCore.record(signature.syntax().field("variadic_policy")),"kind"),"Actual export cursor/variadic custody provider unavailable");
        require(signature.effects().isEmpty()&&function.effects().isEmpty(),"Actual effectful native public caller contract unavailable");
        var unwind=R8TypedCore.record(signature.syntax().field("unwind_policy"));
        require(R8TypedCore.set(unwind,"escaping_exception_types").isEmpty(),"Actual exported typed exceptional escape contract unavailable");
        require(signature.parameters().stream().allMatch(p->plain(graph,p.type())&&p.passMode().equals("COPY"))&&plain(graph,signature.resultType()),"Actual managed native public value/custody unavailable");
        same(signature.resultType()==null||signature.resultType().isVoid()?"VOID":"COPY",R8TypedCore.text(R8TypedCore.record(attributes.field("result_policy")),"kind"),"Actual exported result custody provider unavailable");
        var sources=new Sources(store,installation);
        List<R8AbiLayout.Plan> inputs=new ArrayList<>();List<R8AbiClassifier.Argument> arguments=new ArrayList<>();
        for(ParamSpec parameter:signature.parameters()){
            var params=R8TypedCore.records(function.syntax(),"params").stream().filter(actual->{
                var binding=R8TypedCore.record(R8TypedCore.record(actual.field("attributes")).field("binding"));
                return "FIXED".equals(R8TypedCore.text(binding,"kind"))&&parameter.id().equals(R8TypedCore.text(binding,"signature_param_id"));
            }).toList();
            require(params.size()==1,"Exact public export parameter binding differs");
            var plan=sources.layout(installation,entry,parameter.type(),conversion(R8TypedCore.record(params.get(0).field("attributes"))),ids);
            inputs.add(plan);arguments.add(R8AbiClassifier.argument(parameter.id(),plan));
        }
        Type resultType=signature.resultType();
        R8AbiLayout.Plan result=resultType==null||resultType.isVoid()?null:sources.layout(installation,entry,resultType,conversion(attributes),ids);
        var abi=R8AbiClassifier.plan(graph.target(),arguments,result==null?null:R8AbiClassifier.argument("result",result),arguments.size(),false,store::checkpointGuarded);
        require(abi.copies().isEmpty()&&abi.hiddenReturn()==null,"Actual public registered external argument copy/hidden result buffer authority unavailable");
        ContentRef placement=retain(store,installation,ids,R8NativeForeignService.nativePlacement(abi));
        ContentRef physical=retain(store,installation,ids,Json.obj("kind","NATIVE_EXPORT_PHYSICAL_SIGNATURE","state","COMPILE_PLAN","target",graph.target().id,
                "abi_profile_ref",installation.abi().wire(),"actual_function_entry_ref",entry.ref().wire(),"signature_ref",entry.signature().wire(),
                "export_id",expected.export().id(),"actual_export_declaration",R8ForeignBinding.wire(expected.export().syntax()),"actual_native_placement_ref",placement.wire()));
        ContentRef conversion=retain(store,installation,ids,Json.obj("kind","NATIVE_PUBLIC_EXPORT_CONVERSION_PLAN","state","COMPILE_PLAN","physical_signature_ref",physical.wire(),
                "inputs",inputs.stream().map(p->p.evidence().wire()).toList(),"result",result==null?null:result.evidence().wire(),"actual_native_placement_ref",placement.wire(),"authorization",installation.authorization().wire()));
        ContentRef failure=retain(store,installation,ids,Json.obj("kind","NATIVE_PUBLIC_EXPORT_FAILURE_CONTRACT","state","COMPILE_PLAN","actual_export_declaration",R8ForeignBinding.wire(expected.export().syntax()),
                "actual_installation_root_ref",installation.root().installedProvider().wire(),"guard_ref",installation.guard().wire(),"runtime_profile_ref",installation.runtime().wire(),
                "failure_policy","NONRETURNING_GUARDED_HOLD_PENDING_INDEPENDENT_STOP","requires_guarded_isolated_native_call",true,"native_failure_observation","NOT_RUN",
                "design_contract_sha256",Archive.sha256(R8Product.current().asset("DP15_NativeExceptionBridgeContract.jsonl"))));
        ContentRef cleanup=retain(store,installation,ids,Json.obj("kind","NATIVE_FIXED_VALUE_EXPORT_CLEANUP","state","COMPILE_PLAN","actual_conversion_ref",conversion.wire(),"actual_private_entry_ref",entry.ref().wire(),"ownership","FIXED_VALUE_NO_CUSTODY","actual_receipt_provider_ref",installation.installedReceiptProvider().wire()));
        ContentRef continuation=retain(store,installation,ids,Json.obj("kind","NATIVE_FIXED_VALUE_EXPORT_CONTINUATION","state","COMPILE_PLAN","actual_conversion_ref",conversion.wire(),"actual_failure_contract_ref",failure.wire(),"normal_result","OBSERVED_RESULT_PACKET_ONLY"));
        List<ResultCase> resultCases=new ArrayList<>();
        for(var choice:entry.result().packet().choices()){
            require(!choice.exception(),"Actual public typed exception mapping unavailable");
            ContentRef proof=retain(store,installation,ids,Json.obj("kind","NATIVE_PUBLIC_DIRECT_RESULT","state","COMPILE_PLAN","packet_kind",choice.kind(),"packet_type",choice.typeId(),
                    "actual_conversion_ref",conversion.wire(),"actual_continuation_ref",continuation.wire()));
            resultCases.add(new ResultCase(choice.kind(),choice.typeId(),ReturnRoute.DIRECT,null,proof));
        }
        return new ExportAdapter(new AdapterFrame(physical,cleanup,continuation,false),conversion,placement,failure,abi,inputs,result,resultCases,null,new R8InstalledPublicExport(frames));
    }

    @Override public Admission admit(R8WordBuilder b,Binding binding,Root root,Reg actualPlan,Reg frameBase,Reg frameExtent,Label denied,Label unknown){
        var stack=root.stack();require(stack!=null,"Actual independently admitted public native stack unavailable");
        pointer(b,frameBase,16,denied);nonzero(b,frameExtent,denied);atMost(b,frameExtent,b.literal(binding.frame().stackBound()),denied);
        nonzero(b,stack.grantId(),denied);nonzero(b,stack.observation(),denied);pointer(b,stack.lower(),8,denied);nonzero(b,stack.extent(),denied);
        Reg stackEnd=checkedAdd(b,stack.lower(),stack.extent(),denied),entrySp=checkedAdd(b,frameBase,frameExtent,denied);
        atMost(b,stack.lower(),frameBase,denied);atMost(b,entrySp,stackEnd,denied);b.pointer(entrySp,"STACK");
        Reg entryExtent=checkedSubtract(b,stackEnd,entrySp,denied);
        long required=Math.addExact(binding.abi().entryStackBias().longValueExact(),binding.abi().stackBytes().longValueExact());
        atMost(b,b.literal(required),entryExtent,denied);
        aligned(b,checkedAdd(b,entrySp,b.literal(binding.abi().entryStackBias().longValueExact()),denied),binding.abi().stackAlignment().longValueExact(),denied);
        Reg absent=b.literal(0);NativeContext context=new NativeContext(root.context(),actualPlan,absent,absent);
        R8NativeFrameAdmission.verifyRoot(b,context,root,denied);
        Reg stepGate=field(b,root.ledger(),"LedgerDirectoryPrefix","step_gate");
        constant(b,and(b,stepGate,b.literal(0xffffffff00000000L)),0,denied);
        nonzero(b,stepGate,denied);atMost(b,stepGate,field(b,root.ledger(),"LedgerDirectoryPrefix","semantic_step_limit"),denied);
        var actor=R8NativeActorLowering.privateFrameRows(b,context,denied);
        var runtime=new R8NativeArenaAllocator.Runtime(context,R8NativeOperationGuardRoot.validatedArenaDirectory(b,context,denied),root.actor(),actor.activeScope());
        var roots=R8NativeOperationEvents.roots(b,context,denied);
        var event=R8NativeOperationEvents.reserveAdapterMemory(b,runtime,roots,root,root.observation(),1,denied,unknown);
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("native-export-admission-unobserved"),ready=b.label("native-export-admitted");
        acquire(b,gate);Reg row=R8NativeOperationEvents.memoryRow(b,event,bad),observation=loadWord(b,row,0),reservation=loadWord(b,row,8);
        nonzero(b,observation,bad);nonzero(b,reservation,bad);
        List<Reg> facts=List.of(actualPlan,stack.grantId(),stack.observation(),frameBase,frameExtent,entrySp,entryExtent,b.literal(binding.call().actual().entry().functionIndex()),b.literal(required));
        R8NativeOperationEvents.publishMemory(b,event,row,110,facts,bad);
        constant(b,loadWord(b,row,80),R8NativeOperationEvents.KNOWN,bad);constant(b,loadWord(b,row,72),110,bad);
        for(int i=0;i<facts.size();i++)equal(b,loadWord(b,row,R8NativeOperationEvents.MEMORY_PAYLOAD+8L*i),facts.get(i),bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
        return new Admission(root,new R8NativeAbiTransfer.EntryAdmission(binding.exportProof(),binding.placement(),frameBase,frameExtent,entrySp,entryExtent,observation,reservation,stack.grantId()));
    }
    @Override public Prepared prepare(R8WordBuilder b,Binding binding,Admission admission,Reg actualPlan,R8NativeAbiTransfer.Arguments arguments,List<Slot> decoded,Label denied,Label unknown){
        var actual=frames.prepareAdapter(b,admission.root(),binding.call(),actualPlan,R8NativePrivateReceipts.SourceKind.ADMITTED_NATIVE_EXPORT,admission.physical().callerObservation(),denied,unknown);
        return new Prepared(actual.frames(),actual.ticket(),decoded);
    }
    @Override public Started start(R8WordBuilder b,Binding binding,Admission admission,Prepared prepared,NativeContext context,R8NativeValueFrame.EntryFrames entry,R8NativeCallBorrow.ArgumentReceipt receipt,Label unknown){
        var ticket=frames.startAdapter(b,context,prepared.ticket(),receipt,unknown);
        return new Started(ticket,ticket.argumentsObservation(),prepared.arguments());
    }
    @Override public Returned observeReturn(R8WordBuilder b,Binding binding,Admission admission,Prepared prepared,Started start,NativeContext context,Reg status,Label unknown){
        return new Returned(status,frames.observeAdapterReturn(b,admission.root(),prepared.ticket(),status,unknown));
    }
    @Override public Finished finish(R8WordBuilder b,Binding binding,Admission admission,Prepared prepared,Started start,Returned returned,R8NativeHelperPlans.PacketChoice choice,ResultCase selected,Reg origin,Slot value,Label unknown){
        constant(b,returned.status(),0,unknown);require(selected.route()==ReturnRoute.DIRECT&&!choice.exception(),"Actual typed native wrapper alternative authority unavailable");
        return new Finished(value,frames.finishAdapter(b,admission.root(),prepared.ticket(),origin,returned.evidence(),unknown));
    }
    /** Never issue a synthetic return or use an unadmitted pointer to signal termination.
     * The generated entry is usable in a guarded isolated process; its independent resource
     * guard observes and contains this nonreturning failure path. */
    @Override public void terminate(R8WordBuilder b,Binding binding,Reg status,String cause){
        Label hold=b.label("native-export-guard-containment");b.jump(hold);b.mark(hold);b.jump(hold);
    }
    @Override public void unexpectedTerminalReturn(R8WordBuilder b,Binding binding){
        terminate(b,binding,b.literal(2),"GUARD_TERMINAL_RETURNED");
    }
    @Override public R8NativeAbiTransfer.CopyRegion admit(R8WordBuilder b,R8AbiClassifier.Copy copy,Reg pointer,boolean write,Label denied,Label unknown){throw unavailable("Actual native public copy region admission unavailable");}
    @Override public Reg start(R8WordBuilder b,R8NativeAbiTransfer.CopyRegion region,Label denied,Label unknown){throw unavailable("Actual native public copy-out observation unavailable");}
    @Override public void complete(R8WordBuilder b,R8NativeAbiTransfer.CopyRegion region,Reg actualStart,Label unknown){throw unavailable("Actual native public copy-out completion unavailable");}
    @Override public R8NativeCursorDecode.UnionChoice unionChoice(R8WordBuilder b,R8NativeAbiTransfer.Image image,R8AbiLayout.Plan plan,Type union,List<R8LegalIR.PathStep> path,ContentRef contract,Label denied,Label unknown){throw unavailable("Actual native public union discriminator unavailable");}
    @Override public R8NativeCursorDecode.BridgeValue decodeBridge(R8WordBuilder b,R8NativeAbiTransfer.Image image,R8AbiLayout.Plan plan,R8AbiLayout.ConversionStep step,List<R8LegalIR.PathStep> path,long offset,long width,Label unknown){throw unavailable("Actual native public managed input conversion unavailable");}
    @Override public R8NativeCursorDecode.UnionChoice encodeUnion(R8WordBuilder b,R8AbiLayout.Plan plan,Type union,List<R8LegalIR.PathStep> path,Reg selected,ContentRef contract,Label denied,Label unknown){throw unavailable("Actual native public union output selector unavailable");}
    @Override public R8NativeCursorDecode.NativeBridge encodeBridge(R8WordBuilder b,R8AbiLayout.Plan plan,R8AbiLayout.ConversionStep step,List<R8LegalIR.PathStep> path,R8NativeManagedLowering.ValueShape value,Label denied,Label unknown){throw unavailable("Actual native public managed output conversion unavailable");}
}
