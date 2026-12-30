package aic;

import aic.R8MachineIR.*;
import aic.R8NativeSelector.FunctionBody;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/** Bounded Windows C initializer for process data reachable through native exports. */
final class R8NativeWindowsStaticInitializer {
    private R8NativeWindowsStaticInitializer(){}

    static FunctionBody select(R8LegalIR.Result legal,R8NativeSectionProducer sections,
                               R8NativeCompilerPreflight preflight,aic.R8EvidenceStore.ContentRef typedIr,Supplier<String> ids,R8SymbolJson.Checkpoint check){
        check.check();
        var plan=sections.staticImportInitialization();
        var target=legal.graph().target();
        require(plan.owner()==legal.graph()&&plan.loaderRequired()&&
                (target==R8Product.Target.T_WX||target==R8Product.Target.T_WA),"Actual Windows initializer source differs");
        String body="native-static-import-loader-"+plan.evidence().sha256();
        String section=sections.sectionId("CODE","ORDINARY");
        var signature=sections.evidence("static-import-loader-signature",Json.obj(
                "schema","AIC.NativeWindowsCrtInitializerSignature/1","target_abi",sections.nativeAbi(),
                "typed_ir_ref",typedIr.wire(),
                "static_import_plan_ref",plan.evidence().wire(),"arguments",List.of(),"result","I32",
                "calling_convention","TARGET_NATIVE_C","invocation","CRT_XIU"));
        var cleanup=sections.evidence("static-import-loader-cleanup",Json.obj(
                "kind","NATIVE_CRT_INITIALIZER_CLEANUP","plan_ref",plan.evidence().wire(),"body_id",body,
                "owned_resources",List.of(),"external_effects",List.of()));
        var continuation=sections.evidence("static-import-loader-continuation",Json.obj(
                "kind","NATIVE_CRT_INITIALIZER_CONTINUATION","plan_ref",plan.evidence().wire(),"body_id",body,
                "success","RETURN_ZERO","unresolved","RETURN_NONZERO","retry","NOT_PERMITTED"));
        var frame=preflight.adapter(body,"STATIC_IMPORT_INITIALIZER",signature,plan.evidence(),cleanup,continuation,false);
        var symbol=new R8NativeSectionProducer.SymbolSpec(body,"aic_"+plan.evidence().sha256(),
                "LOCAL","DEFAULT","FUNCTION",plan.evidence(),aic.R8EvidenceStore.ContentRef.notCreated("No native dependency"),
                signature,true,Json.obj("native_windows_crt_initializer",true));
        Map<String,String> declarations=new java.util.LinkedHashMap<>();
        for(var operation:legal.operations()){
            check.check();
            if(operation.opcode().equals("global.declare"))
                require(declarations.putIfAbsent(operation.source().original(),operation.id())==null,
                        "Duplicate actual static import global declaration");
        }
        var sourceIds=new java.util.LinkedHashSet<String>();
        for(var entry:plan.entries()){
            check.check();String declaration=declarations.get(entry.globalId());
            require(declaration!=null,"Actual static import global declaration missing");sourceIds.add(declaration);
        }
        List<String> sources=List.copyOf(sourceIds);
        Label epilogue=new Label(body+"-return",section,null),unknown=new Label(body+"-unresolved",section,null);
        Reg scratch=new Reg(new Register("VIRTUAL",body+"-scratch","GPR",64)),status=R8NativePrivateCalls.status(target);
        R8WordBuilder b=new R8WordBuilder(target,body,section,sources,scratch,status,epilogue,null,null,check);
        long offset=Math.addExact(Math.max(frame.frame().outgoingBytes(),R8NativePrivateCalls.homeBytes(target)),15)&-16L;
        R8NativeActorWorkerThunk.scratchBase(b,scratch,offset);
        R8NativeStaticImportInitialization.emitLoader(b,plan,ids,unknown);
        b.move(status,b.literal(0));b.jump(epilogue);
        b.mark(unknown);b.status(1);
        b.mark(epilogue);b.terminate();
        var output=b.finish();long scratchBytes=Math.max(16,output.scratchBytes());
        require(Math.addExact(offset,scratchBytes)<=frame.frame().stackBound(),"Actual Windows initializer exceeds its admitted stack bound");
        sections.registerStaticImportLoader(body,symbol,frame.frame());
        return new FunctionBody(new MachineFunction(body,signature,sections.nativeAbi(),frame.frameRequirements(),output.blocks()),
                scratchBytes,offset,output.fixups(),Map.of(),body+"-entry",epilogue.labelId());
    }
    private static void require(boolean condition,String message){if(!condition)throw invalid(message);}
    private static AicException invalid(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
