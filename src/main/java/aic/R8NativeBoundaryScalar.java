package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Mem;
import aic.R8MachineIR.Reg;
import aic.R8MachineIR.Register;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Actual ordered scalar external-region operations for an independently admitted D10 boundary. */
final class R8NativeBoundaryScalar {
    private static final Set<String> SERVICES=Set.of("raw.load","raw.store","load.volatile","store.volatile");
    static boolean supports(String service){return SERVICES.contains(service);}
    static boolean writes(String service){return service.equals("raw.store")||service.equals("store.volatile");}
    static int width(Type type){if(type.kind()==TypeKind.BOOL)return 8;if(type.kind()==TypeKind.INT||type.kind()==TypeKind.FLOAT)return type.width();throw invalid("External scalar must have a declared scalar representation");}
    private static boolean x86(R8WordBuilder b){return switch(b.target()){case T_LX,T_WX,T_MX->true;default->false;};}
    private static boolean arm(R8WordBuilder b){return switch(b.target()){case T_LA,T_WA,T_MA->true;default->false;};}
    private static Mem memory(Reg address,int bits,String space){return new Mem(address.register(),null,1,BigInteger.ZERO,bits,bits/8,space,"BASE_ONLY");}
    static final class BoundProvider {
        final R8NativeServiceLowering.SelectedRecipe recipe;final ContentRef descriptor;final Type type;final long alignment,typeIndex,pointerTypeIndex;final List<Integer> pieces;
        private BoundProvider(R8NativeServiceLowering.SelectedRecipe recipe,ContentRef descriptor,Type type,long alignment,long typeIndex,long pointerTypeIndex,List<Integer> pieces){this.recipe=recipe;this.descriptor=descriptor;this.type=type;this.alignment=alignment;this.typeIndex=typeIndex;this.pointerTypeIndex=pointerTypeIndex;this.pieces=List.copyOf(pieces);}
    }
    static BoundProvider bind(R8EvidenceStore store,R8NativeServiceLowering.SelectedRecipe recipe,ContentRef ref,Type type,long alignment,long typeIndex,long pointerTypeIndex){
        if(!supports(recipe.serviceId())||!recipe.route().equals("MANAGED_BOUNDARY_KERNEL"))throw invalid("Exact adopted external scalar service recipe required");
        store.verifyPresent(ref);Map<String,Object> proof=store.readJson(ref);int width=width(type);
        if(!"NativeBoundaryScalarProvider/1".equals(proof.get("kind"))||!recipe.serviceId().equals(proof.get("service_id"))||!recipe.target().id.equals(proof.get("target"))||!recipe.recipeRef().wire().equals(proof.get("selected_route_ref"))||!type.id().equals(proof.get("type_id"))||!Integer.toString(width).equals(proof.get("width_bits"))||!Long.toString(alignment).equals(proof.get("alignment_bytes")))throw invalid("Actual external scalar provider binding differs");
        List<Integer> pieces=Json.array(proof.get("ordered_piece_widths")).stream().map(x->Integer.valueOf(Json.text(x))).toList();List<Integer> expected=width==128?List.of(64,64):List.of(width);
        boolean admittedWide=width==128&&pieces.equals(List.of(128))&&recipe.target()!=R8Product.Target.T_LR;
        if(!List.of(8,16,32,64,128).contains(width)||!pieces.equals(expected)&&!admittedWide)throw invalid("Exact ordered scalar access representation unavailable");
        for(String field:List.of("actual_guard_ref","registered_region_policy_ref","physical_access_plan_ref","start_observer_ref","piece_observer_ref","terminal_observer_ref","reservation_plan_ref","token_plan_ref"))store.verifyPresent(ContentRef.read(proof.get(field)));
        if(typeIndex<=0||pointerTypeIndex<=0)throw invalid("Actual protected scalar/pointer TypeId indices required");return new BoundProvider(recipe,ref,type,alignment,typeIndex,pointerTypeIndex,pieces);
    }
    record Request(NativeContext context,Reg actor,Reg actorScope,Reg pointer,Reg capability,Reg token,List<Reg> input){Request{for(Object x:List.of(context,actor,actorScope,pointer,capability,token))Objects.requireNonNull(x);input=List.copyOf(input);}}
    /** A protected immutable live pin, exact address and reservation selected by the authenticated runtime. */
    record Admission(Reg address,Reg lower,Reg upper,Reg rights,Reg actor,Reg scope,Reg typeIndex,Reg referenceTypeIndex,
                     Reg rawProofId,Reg rawScope,Reg rawAuthority,Reg rawGeneration,Reg rawTargetProfile,Reg regionIdentity,Reg pinObservation,Reg reservation,Reg capability,Reg token){
        Admission{for(Reg r:List.of(address,lower,upper,rights,actor,scope,typeIndex,referenceTypeIndex,rawProofId,rawScope,rawAuthority,rawGeneration,rawTargetProfile,regionIdentity,pinObservation,reservation,capability,token))Objects.requireNonNull(r);}
    }
    record Terminal(Reg status,Reg outcome,Reg observation,Reg completed){Terminal{for(Reg r:List.of(status,outcome,observation,completed))Objects.requireNonNull(r);}}
    record Result(Reg status,Reg outcome,Reg observation,Reg completed,List<Reg> bits){Result{bits=List.copyOf(bits);}}
    interface Runtime {
        BoundProvider provider();
        Admission admit(R8WordBuilder b,Request request,Label denied,Label unknown);
        /** Record actual start and consume the exact live input token before the first machine access. Zero means observed started, one observed unstarted, other unknown. */
        Reg start(R8WordBuilder b,Request request,Admission admission);
        /** Record the actual completed physical piece, in exact order; interruption retains the start and all prior observations. */
        Reg piece(R8WordBuilder b,Request request,Admission admission,int index,int width,List<Reg> actualBits);
        Terminal complete(R8WordBuilder b,Request request,Admission admission,List<Reg> observedBits);
        Terminal reject(R8WordBuilder b,Request request,boolean unresolved);
        Terminal unresolved(R8WordBuilder b,Request request,Admission admission);
        Terminal noncanonical(R8WordBuilder b,Request request,Admission admission,List<Reg> observedBits);
    }
    private R8NativeBoundaryScalar(){}
    static Reg load(R8WordBuilder b,Reg address,int width,String space){
        Reg value=b.fresh("external-scalar-read");Mem memory=memory(address,width,space);
        if(x86(b)){
            if(width==8||width==16)b.direct(width==8?"movzx.b/8->64":"movzx.w/16->64",Map.of("dest",value,"src",memory));
            else b.direct("mov.r_rm/"+width+"/RM",Map.of("dest",b.view(value,width),"src",memory));
        }else if(arm(b))b.direct("ldr."+(width/8)+".unsignedoff",Map.of("address",memory,"rt",b.view(value,width==64?64:32)));
        else b.direct(switch(width){case 8->"lbu";case 16->"lhu";case 32->"lwu";case 64->"ld";default->throw invalid("Unknown exact scalar read width");},Map.of("rd",value,"address",memory));
        return value;
    }
    static void store(R8WordBuilder b,Reg address,int width,String space,Reg value){
        Mem memory=memory(address,width,space);
        if(x86(b))b.direct("mov.r_rm/"+width+"/MR",Map.of("dest",memory,"src",b.view(value,width)));
        else if(arm(b))b.direct("str."+(width/8)+".unsignedoff",Map.of("address",memory,"rt",b.view(value,width==64?64:32)));
        else b.direct(switch(width){case 8->"sb";case 16->"sh";case 32->"sw";case 64->"sd";default->throw invalid("Unknown exact scalar write width");},Map.of("address",memory,"rs2",value));
    }
    private static Reg vector(R8WordBuilder b){return new Reg(new Register("VIRTUAL",b.fresh("external-wide-carrier").register().name(),x86(b)?"XMM":"VREG",128));}
    private static void wideTransfer(R8WordBuilder b,boolean load,Reg vector,Reg address,String space,int alignment){
        Mem mem=new Mem(address.register(),null,1,BigInteger.ZERO,128,alignment,space,"BASE_ONLY");
        if(x86(b))b.direct(load?"sse2.movdqu.load/128/RM":"sse2.movdqu.store/128/MR",load?Map.of("dest",vector,"src",mem):Map.of("dest",mem,"src",vector));
        else if(arm(b))b.direct(load?"ldr.q.unsignedoff":"str.q.unsignedoff",Map.of("address",mem,"rt",vector));
        else throw invalid("No adopted single 128-bit physical form on selected target");
    }
    static List<Reg> wide(R8WordBuilder b,boolean writing,Reg address,String space,int alignment,List<Reg> input){
        return wide(b,writing,address,space,alignment,input,b.scratch(16,16).base());
    }
    static List<Reg> wide(R8WordBuilder b,boolean writing,Reg address,String space,int alignment,List<Reg> input,Reg scratch){
        Reg carrier=vector(b);
        if(writing){b.storeWord(scratch,0,input.get(0));b.storeWord(scratch,8,input.get(1));wideTransfer(b,true,carrier,scratch,"STACK",16);wideTransfer(b,false,carrier,address,space,alignment);return List.copyOf(input);}
        wideTransfer(b,true,carrier,address,space,alignment);wideTransfer(b,false,carrier,scratch,"STACK",16);return List.of(b.loadWord(scratch,0),b.loadWord(scratch,8));
    }
    private static void preflight(R8WordBuilder b,BoundProvider provider,Request request,Admission a,Reg directory,Reg gate,Label denied,Label lockedUnknown){
        String service=provider.recipe.serviceId();boolean writing=writes(service),raw=service.startsWith("raw.");long bytes=width(provider.type)/8;
        equal(b,a.capability(),request.capability(),denied);equal(b,a.token(),request.token(),denied);equal(b,a.actor(),request.actor(),denied);equal(b,a.scope(),request.actorScope(),denied);
        constant(b,a.typeIndex(),provider.typeIndex,denied);constant(b,a.referenceTypeIndex(),provider.pointerTypeIndex,denied);nonzero(b,a.pinObservation(),denied);nonzero(b,a.reservation(),denied);nonzero(b,a.regionIdentity(),denied);
        atMost(b,a.lower(),a.address(),denied);atMost(b,b.literal(bytes),checkedSubtract(b,a.upper(),a.address(),denied),denied);aligned(b,a.address(),provider.alignment,denied);constant(b,and(b,a.rights(),b.literal(writing?3:1)),writing?3:1,denied);
        acquire(b,gate);
        if(raw){
            equal(b,a.address(),request.pointer(),lockedUnknown);Reg proof=lookup(b,table(b,directory,"RawProofRecord",lockedUnknown),a.rawProofId(),lockedUnknown);
            expectedField(b,proof,"RawProofRecord","width_bits",64,lockedUnknown);equal(b,field(b,proof,"RawProofRecord","address_bits"),a.address(),lockedUnknown);
            for(var field:List.of(Map.entry("unsafe_scope",a.rawScope()),Map.entry("authority_record",a.rawAuthority()),Map.entry("generation",a.rawGeneration()),Map.entry("target_profile",a.rawTargetProfile()))){nonzero(b,field.getValue(),lockedUnknown);equal(b,field(b,proof,"RawProofRecord",field.getKey()),field.getValue(),lockedUnknown);}
        }else{
            Reference ref=reference(b,directory,request.pointer(),a.referenceTypeIndex(),lockedUnknown);Reg allocation=ref.allocation();expectedField(b,allocation,"AllocationHeader","kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","EXTERN_REGION"),lockedUnknown);
            equal(b,field(b,allocation,"AllocationHeader","region_contract_id"),a.regionIdentity(),lockedUnknown);nonzero(b,field(b,allocation,"AllocationHeader","pin_count"),lockedUnknown);
            Access access=access(b,directory,ref,a.actor(),a.scope(),b.literal(bytes),provider.alignment,writing,false,lockedUnknown);equal(b,access.address(),a.address(),lockedUnknown);
        }
        release(b,gate);
    }
    static Result emit(R8WordBuilder b,Runtime runtime,Request request){
        BoundProvider provider=Objects.requireNonNull(runtime.provider());String service=provider.recipe.serviceId();if(!supports(service)||provider.recipe.target()!=b.target())throw invalid("Actual scalar provider target/service differs");
        boolean writing=writes(service);int logicalWords=(width(provider.type)+63)/64;if(request.input().size()!=(writing?logicalWords:0))throw invalid("Actual ordered scalar input pieces differ");
        Label denied=b.label("external-scalar-not-started"),unknown=b.label("external-scalar-admission-unknown"),nativeUnknown=b.label("external-scalar-effect-unknown"),lockedUnknown=b.label("external-scalar-guard-unknown"),invalidBits=b.label("external-scalar-noncanonical"),done=b.label("external-scalar-observed");
        Reg status=b.fresh("external-scalar-status"),outcome=b.fresh("external-scalar-outcome"),observation=b.fresh("external-scalar-observation"),completed=b.fresh("external-scalar-completed");List<Reg> bits=new ArrayList<>();if(!writing)for(int i=0;i<logicalWords;i++){Reg r=b.fresh("external-scalar-output");b.literal(r,0);bits.add(r);}
        Admission admitted=runtime.admit(b,request,denied,unknown);Reg dir=directory(b,request.context(),unknown),gate=directoryLock(b,dir);preflight(b,provider,request,admitted,dir,gate,denied,lockedUnknown);
        if(writing&&provider.type.kind()==TypeKind.BOOL)atMost(b,request.input().get(0),b.literal(1),denied);
        Reg start=runtime.start(b,request,admitted);Label started=b.label("external-scalar-started");b.branchZero(start,started);b.branchZero(eq(b,start,b.literal(1)),nativeUnknown);b.jump(denied);b.mark(started);physicalFence(b);
        String space=service.startsWith("raw.")?"USER_REGION":"REGISTERED_EXTERN";List<Reg> actual=new ArrayList<>();int offset=0;
        for(int i=0;i<provider.pieces.size();i++){
            int width=provider.pieces.get(i);Reg address=offset==0?admitted.address():add(b,admitted.address(),b.literal(offset));List<Reg> value;
            if(width==128)value=wide(b,writing,address,space,Math.toIntExact(Math.min(16,provider.alignment)),request.input());
            else if(writing){Reg word=request.input().get(i);store(b,address,width,space,word);value=List.of(word);}else value=List.of(load(b,address,width,space));
            physicalFence(b);actual.addAll(value);constant(b,runtime.piece(b,request,admitted,i,width,value),0,nativeUnknown);offset+=width/8;
        }
        physicalFence(b);if(!writing&&provider.type.kind()==TypeKind.BOOL)atMost(b,actual.get(0),b.literal(1),invalidBits);
        Terminal terminal=runtime.complete(b,request,admitted,actual);copy(b,status,outcome,observation,completed,terminal);atMost(b,completed,b.literal(1),nativeUnknown);atMost(b,status,b.literal(3),nativeUnknown);
        Label incomplete=b.label("external-scalar-incomplete");b.branchZero(completed,incomplete);constant(b,status,0,nativeUnknown);nonzero(b,observation,nativeUnknown);
        if(!writing)for(int i=0;i<bits.size();i++)b.move(bits.get(i),actual.get(i));b.mark(incomplete);b.jump(done);
        if(!writing&&provider.type.kind()==TypeKind.BOOL){b.mark(invalidBits);copy(b,status,outcome,observation,completed,runtime.noncanonical(b,request,admitted,actual));constant(b,completed,0,nativeUnknown);b.jump(done);}
        b.mark(nativeUnknown);copy(b,status,outcome,observation,completed,runtime.unresolved(b,request,admitted));b.literal(status,2);b.literal(completed,0);b.jump(done);
        b.mark(lockedUnknown);release(b,gate);b.jump(unknown);
        b.mark(denied);copy(b,status,outcome,observation,completed,runtime.reject(b,request,false));b.literal(completed,0);b.jump(done);
        b.mark(unknown);copy(b,status,outcome,observation,completed,runtime.reject(b,request,true));b.literal(status,2);b.literal(completed,0);b.jump(done);
        b.mark(done);return new Result(status,outcome,observation,completed,bits);
    }
    private static void copy(R8WordBuilder b,Reg status,Reg outcome,Reg observation,Reg completed,Terminal result){b.move(status,result.status());b.move(outcome,result.outcome());b.move(observation,result.observation());b.move(completed,result.completed());}
}
